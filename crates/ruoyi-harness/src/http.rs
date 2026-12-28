//! 原生 HTTP 执行器（对齐 `tools_http.go` 的核心能力）：
//! 在 Rust 内直接发请求（走统一出口/代理配置）、结构化回执、任务级 cookie 会话（可跨请求复用，持久化由服务端负责）。

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

// ==================== 按 host 共享限速池 ====================
//
// 进程内所有原生 HTTP 请求（agent 工具 / 手工请求）打同一 host 时共享最小间隔，
// 无论多少 worker / 工具并发都自动限速，防止并发打爆目标触发 WAF 封禁。
// 默认每 host 最小间隔 300ms（≈3.3 req/s），可用环境变量 RUOYI_HOST_MIN_INTERVAL_MS
// 或 set_host_min_interval_ms 调整（0 = 关闭）。

static HOST_MIN_INTERVAL_MS: AtomicU64 = AtomicU64::new(300);
static HOST_JITTER_PCT: AtomicU64 = AtomicU64::new(35);
static JITTER_COUNTER: AtomicU64 = AtomicU64::new(0);
static HOST_RATE_INIT: OnceLock<()> = OnceLock::new();
static HOST_RATE_LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();

/// 统一 HTTP 身份钩子：由上层（ruoyi-server）注入，在 send_http 构造请求头前统一应用档位策略，
/// 确保 session_login / 流量重放 / 手工发包等所有原生 HTTP 出口不会绕过 UA/身份档位。
type HttpIdentityHook = fn(&mut Vec<(String, String)>);
static HTTP_IDENTITY_HOOK: OnceLock<std::sync::RwLock<Option<HttpIdentityHook>>> = OnceLock::new();

pub fn set_http_identity_hook(hook: Option<HttpIdentityHook>) {
    let lock = HTTP_IDENTITY_HOOK.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut g) = lock.write() {
        *g = hook;
    }
}

pub fn apply_http_identity_hook(headers: &mut Vec<(String, String)>) {
    let f = HTTP_IDENTITY_HOOK
        .get()
        .and_then(|l| l.read().ok().and_then(|g| *g));
    if let Some(hook) = f {
        hook(headers);
    }
}

// ==================== iPhone Safari TLS/HTTP2 传输桥（curl_cffi safari270_ios） ====================

static SAFARI_TLS_ENABLED: AtomicBool = AtomicBool::new(false);
static SAFARI_PYTHON: OnceLock<String> = OnceLock::new();
static SAFARI_PROBE_BACKOFF_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
static SAFARI_BOOTSTRAP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SAFARI_BRIDGE_PY: &str = include_str!("safari_bridge.py");
const SAFARI_CURL_CFFI_VERSION: &str = "0.17.1";

fn safari_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 由服务端 settings 同步：是否让原生 send_http 优先走 curl_cffi 的 Safari 27 TLS/HTTP2 栈。
pub fn set_safari_tls_enabled(enabled: bool) {
    SAFARI_TLS_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn safari_tls_enabled() -> bool {
    SAFARI_TLS_ENABLED.load(Ordering::Relaxed)
}

fn safari_venv_dir() -> std::path::PathBuf {
    if let Ok(d) = std::env::var("RUOYI_SAFARI_VENV_DIR") {
        if !d.trim().is_empty() {
            return std::path::PathBuf::from(d.trim());
        }
    }
    std::env::temp_dir().join("ruoyi-safari-venv")
}

fn safari_venv_python() -> std::path::PathBuf {
    let dir = safari_venv_dir();
    if cfg!(windows) {
        dir.join("Scripts").join("python.exe")
    } else {
        dir.join("bin").join("python")
    }
}

fn system_python_bin() -> String {
    if let Ok(p) = std::env::var("RUOYI_PYTHON_BIN") {
        if !p.trim().is_empty() {
            return p.trim().to_string();
        }
    }
    if cfg!(windows) {
        "python".to_string()
    } else {
        "python3".to_string()
    }
}

async fn run_quiet(cmd: &mut tokio::process::Command, timeout: Duration) -> bool {
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    match tokio::time::timeout(timeout, cmd.status()).await {
        Ok(Ok(st)) => st.success(),
        _ => false,
    }
}

async fn python_has_curl_cffi(py: &str) -> bool {
    let check = format!(
        "import curl_cffi; v=tuple(int(x) for x in curl_cffi.__version__.split('.')[:2]); assert v >= (0, 17), v"
    );
    run_quiet(
        tokio::process::Command::new(py).arg("-c").arg(check),
        Duration::from_secs(6),
    )
    .await
}

/// 查找已具备 curl_cffi (>=0.17) 的 Python 解释器；只做快速 import 探测，不在请求线程跑 pip。
async fn ready_safari_python(force_probe: bool) -> Option<String> {
    if let Some(p) = SAFARI_PYTHON.get() {
        return Some(p.clone());
    }
    let now = safari_now_ms();
    if !force_probe && now < SAFARI_PROBE_BACKOFF_UNTIL_MS.load(Ordering::Relaxed) {
        return None;
    }
    let mut candidates = Vec::new();
    let venv_py = safari_venv_python();
    if venv_py.exists() {
        candidates.push(venv_py.display().to_string());
    }
    candidates.push(system_python_bin());
    for cand in candidates {
        if python_has_curl_cffi(&cand).await {
            let _ = SAFARI_PYTHON.set(cand.clone());
            return Some(cand);
        }
    }
    SAFARI_PROBE_BACKOFF_UNTIL_MS.store(safari_now_ms() + 15_000, Ordering::Relaxed);
    None
}

/// 准备 iPhone Safari TLS 传输运行时（安装到独立 venv，不污染系统 Python；仅在正式服务端启动时预热）。
pub async fn ensure_safari_runtime() -> Option<String> {
    if let Some(p) = ready_safari_python(true).await {
        return Some(p);
    }
    let _guard = SAFARI_BOOTSTRAP_LOCK.lock().await;
    if let Some(p) = ready_safari_python(true).await {
        return Some(p);
    }

    let sys_py = system_python_bin();
    let venv_dir = safari_venv_dir();
    let venv_py_path = safari_venv_python();
    let mut venv_created = venv_py_path.exists();
    if !venv_created {
        let ok = run_quiet(
            tokio::process::Command::new(&sys_py)
                .arg("-m")
                .arg("venv")
                .arg(&venv_dir),
            Duration::from_secs(90),
        )
        .await;
        venv_created = ok && venv_py_path.exists();
    }

    if venv_created {
        let vp = venv_py_path.display().to_string();
        let mut cmd = tokio::process::Command::new(&vp);
        cmd.arg("-m")
            .arg("pip")
            .arg("install")
            .arg("--quiet")
            .arg("--disable-pip-version-check")
            .arg("--no-input")
            .arg(format!("curl_cffi=={SAFARI_CURL_CFFI_VERSION}"));
        let ok = run_quiet(&mut cmd, Duration::from_secs(240)).await;
        if ok && python_has_curl_cffi(&vp).await {
            SAFARI_PROBE_BACKOFF_UNTIL_MS.store(0, Ordering::Relaxed);
            let _ = SAFARI_PYTHON.set(vp.clone());
            tracing::info!("safari270_ios TLS bridge runtime ready in dedicated venv");
            return Some(vp);
        }
    }

    // 无 venv 模块的环境（精简容器）回退到系统 pip；兼容 PEP 668 与不支持该参数的旧 pip。
    for extra in [
        vec!["--user", "--break-system-packages"],
        vec!["--break-system-packages"],
        Vec::new(),
    ] {
        let mut cmd = tokio::process::Command::new(&sys_py);
        cmd.arg("-m")
            .arg("pip")
            .arg("install")
            .arg("--quiet")
            .arg("--disable-pip-version-check")
            .arg("--no-input");
        for e in &extra {
            cmd.arg(e);
        }
        cmd.arg(format!("curl_cffi=={SAFARI_CURL_CFFI_VERSION}"));
        if run_quiet(&mut cmd, Duration::from_secs(240)).await
            && python_has_curl_cffi(&sys_py).await
        {
            SAFARI_PROBE_BACKOFF_UNTIL_MS.store(0, Ordering::Relaxed);
            let _ = SAFARI_PYTHON.set(sys_py.clone());
            tracing::info!("safari270_ios TLS bridge runtime ready via system pip");
            return Some(sys_py);
        }
    }
    tracing::warn!(
        "curl_cffi safari270_ios runtime unavailable; falling back to reqwest with Safari headers"
    );
    None
}

fn host_rate_map() -> &'static Mutex<HashMap<String, Instant>> {
    HOST_RATE_LAST.get_or_init(|| Mutex::new(HashMap::new()))
}

fn init_host_interval_from_env() {
    HOST_RATE_INIT.get_or_init(|| {
        if let Ok(v) = std::env::var("RUOYI_HOST_MIN_INTERVAL_MS") {
            if let Ok(ms) = v.trim().parse::<u64>() {
                HOST_MIN_INTERVAL_MS.store(ms, Ordering::Relaxed);
            }
        }
        if let Ok(v) = std::env::var("RUOYI_HTTP_JITTER_PCT") {
            if let Ok(p) = v.trim().parse::<u64>() {
                HOST_JITTER_PCT.store(p.min(80), Ordering::Relaxed);
            }
        }
    });
}

/// 调整全局每 host 最小间隔（毫秒）；0 表示关闭限速。
pub fn set_host_min_interval_ms(ms: u64) {
    HOST_MIN_INTERVAL_MS.store(ms, Ordering::Relaxed);
}

/// 调整限速间隔的正向抖动百分比（0..=80，默认 35）。抖动只会增加间隔，不突破最小间隔硬约束。
pub fn set_host_jitter_pct(pct: u64) {
    HOST_JITTER_PCT.store(pct.min(80), Ordering::Relaxed);
}

pub fn host_jitter_pct() -> u64 {
    init_host_interval_from_env();
    HOST_JITTER_PCT.load(Ordering::Relaxed)
}

/// 计算带正向随机抖动的间隔毫秒数：始终落在 `[base_ms, base_ms + base_ms*jitter_pct/100]` 区间内。
/// 平均间隔 ≥ base_ms（平均速率 ≤ 配置上限），相邻间隔不再恒等（消除节拍式 metronomic 特征）。
pub fn jitter_delta_ms(base_ms: u64, jitter_pct: u64, random_u64: u64) -> u64 {
    let jp = jitter_pct.min(80);
    let span = base_ms.saturating_mul(jp) / 100;
    let extra = if span == 0 {
        0
    } else {
        random_u64 % (span + 1)
    };
    base_ms.saturating_add(extra)
}

fn next_jitter_rand(host: &str) -> u64 {
    // SplitMix64 混合单调纳秒时钟、原子序号与 host 哈希，无需引入 rand crate。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut z = nanos
        ^ JITTER_COUNTER.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed)
        ^ (host.len() as u64).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

pub fn host_min_interval_ms() -> u64 {
    init_host_interval_from_env();
    HOST_MIN_INTERVAL_MS.load(Ordering::Relaxed)
}

/// 从 URL 提取归一化 host（小写、去端口；IPv6 字面量保留方括号内地址）。
pub fn host_of_url(url: &str) -> String {
    let rest = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let h = if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => &host_port[..=end],
            None => host_port,
        }
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    h.trim().to_lowercase()
}

/// 阻塞直到该 host 距上一次请求预约时间 ≥ 最小间隔（并发安全：预约未来槽位）。
pub async fn host_wait_url(url: &str) {
    let interval_ms = host_min_interval_ms();
    if interval_ms == 0 {
        return;
    }
    let host = host_of_url(url);
    if host.is_empty() {
        return;
    }
    let interval = Duration::from_millis(interval_ms);
    let wait = {
        let mut map = match host_rate_map().lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        // 简单清理：映射过大时移除已过期的条目
        if map.len() > 4096 {
            let now = Instant::now();
            map.retain(|_, t| *t + interval > now);
        }
        let now = Instant::now();
        let delta_ms = jitter_delta_ms(interval_ms, host_jitter_pct(), next_jitter_rand(&host));
        let delta = Duration::from_millis(delta_ms);
        let next = match map.get(&host) {
            Some(last) => (*last + delta).max(now),
            None => now,
        };
        map.insert(host, next);
        next.saturating_duration_since(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_s: u64,
}

impl HttpRequestSpec {
    pub fn new(method: &str, url: &str) -> Self {
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: vec![],
            body: None,
            timeout_s: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpReceipt {
    pub url: String,
    pub method: String,
    pub status_code: i64,
    pub headers: Vec<(String, String)>,
    pub set_cookies: Vec<String>,
    /// 截断后的响应正文（最多 64KB，用于回执与流量存储）
    pub body: String,
    pub body_len: usize,
    pub body_sha256: String,
    pub elapsed_ms: u64,
    /// 实际承载请求的传输栈（curl_cffi:safari270_ios 或 reqwest/rustls）。
    #[serde(default = "default_reqwest_transport")]
    pub transport: String,
}

fn default_reqwest_transport() -> String {
    "reqwest/rustls".to_string()
}

const MAX_BODY: usize = 64 * 1024;

#[derive(Deserialize)]
struct BridgeResponseMeta {
    status: i64,
    headers: Vec<(String, String)>,
}

/// 通过本地 Python `curl_cffi`（`impersonate="safari270_ios"`）发送请求：
/// TLS ClientHello（JA3/JA4）、ALPN 与 HTTP/2 SETTINGS/优先级/头序均按 iOS Safari 27 建模。
async fn send_http_via_safari_bridge(
    py: &str,
    method: &str,
    spec: &HttpRequestSpec,
    headers: &[(String, String)],
    proxy: Option<&str>,
) -> Result<HttpReceipt, String> {
    use tokio::io::AsyncWriteExt;

    let timeout_s = spec.timeout_s.clamp(1, 120);
    let payload = serde_json::json!({
        "method": method,
        "url": spec.url,
        "headers": headers,
        "body": spec.body,
        "timeout": timeout_s,
        "proxy": proxy.unwrap_or(""),
    })
    .to_string();

    let mut cmd = tokio::process::Command::new(py);
    cmd.arg("-c")
        .arg(SAFARI_BRIDGE_PY)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 Safari 桥失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        tokio::spawn(async move {
            let _ = stdin.write_all(payload.as_bytes()).await;
        });
    }

    let out = tokio::time::timeout(
        Duration::from_secs(timeout_s + 20),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| format!("Safari 桥请求超时（{timeout_s}s）"))?
    .map_err(|e| format!("Safari 桥进程异常: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Safari 桥返回非零退出码 {:?}: {}",
            out.status.code(),
            err.chars().take(300).collect::<String>()
        ));
    }
    let nl = out
        .stdout
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| "Safari 桥输出缺少响应头分隔符".to_string())?;
    let meta: BridgeResponseMeta = serde_json::from_slice(&out.stdout[..nl])
        .map_err(|e| format!("Safari 桥响应头解析失败: {e}"))?;
    let full = &out.stdout[nl + 1..];
    let body_len = full.len();
    let body_sha256 = sha256_hex(full);
    let body = String::from_utf8_lossy(&full[..full.len().min(MAX_BODY)]).to_string();
    let mut set_cookies = Vec::new();
    for (k, v) in &meta.headers {
        if k.eq_ignore_ascii_case("set-cookie") {
            set_cookies.push(v.clone());
        }
    }
    Ok(HttpReceipt {
        url: spec.url.clone(),
        method: method.to_string(),
        status_code: meta.status,
        headers: meta.headers,
        set_cookies,
        body,
        body_len,
        body_sha256,
        elapsed_ms: 0,
        transport: "curl_cffi:safari270_ios".to_string(),
    })
}

/// 发送一次原生 HTTP 请求；`cookie_header` 非空时自动附带 `Cookie` 头；
/// `proxy` 非空时通过指定代理（http/socks5）出网（出口回执 / 代理池）。
pub async fn send_http(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
) -> Result<HttpReceipt, String> {
    let method = reqwest::Method::from_bytes(spec.method.trim().to_uppercase().as_bytes())
        .map_err(|e| format!("非法 HTTP 方法 {}: {e}", spec.method))?;
    // 按 host 共享限速池：多 worker 并发同目标自动限速（默认 300ms/host）
    host_wait_url(&spec.url).await;
    let started = Instant::now();
    let mut identity_headers = spec.headers.clone();
    apply_http_identity_hook(&mut identity_headers);
    if let Some(cookie) = cookie_header {
        if !cookie.is_empty() {
            identity_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Cookie"));
            identity_headers.push(("Cookie".to_string(), cookie.to_string()));
        }
    }

    // iphone_safari 档位：优先走 curl_cffi safari270_ios 的真实 Safari TLS/JA4 + HTTP/2 栈。
    // 运行时未就绪时先用已统一的 Safari UA/请求头回退 reqwest（ensure_safari_runtime 已在后台预热）。
    if safari_tls_enabled() {
        if let Some(py) = ready_safari_python(false).await {
            match send_http_via_safari_bridge(&py, method.as_str(), spec, &identity_headers, proxy)
                .await
            {
                Ok(mut r) => {
                    r.elapsed_ms = started.elapsed().as_millis() as u64;
                    return Ok(r);
                }
                Err(e) => {
                    tracing::warn!("safari270_ios bridge failed, fallback to reqwest: {e}");
                }
            }
        }
    }

    let timeout = std::time::Duration::from_secs(spec.timeout_s.clamp(1, 120));
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true);
    if let Some(proxy_url) = proxy {
        if !proxy_url.trim().is_empty() {
            let p = reqwest::Proxy::all(proxy_url.trim())
                .map_err(|e| format!("非法代理地址 {proxy_url}: {e}"))?;
            builder = builder.proxy(p);
        }
    }
    let client = builder
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let mut headers = HeaderMap::new();
    for (k, v) in &identity_headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    let mut req = client.request(method.clone(), &spec.url).headers(headers);
    if let Some(body) = &spec.body {
        req = req.body(body.clone());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP 请求失败: {e}"))?;
    let status = resp.status().as_u16() as i64;
    let mut out_headers = Vec::new();
    let mut set_cookies = Vec::new();
    for (name, value) in resp.headers().iter() {
        let v = value.to_str().unwrap_or("").to_string();
        out_headers.push((name.as_str().to_string(), v.clone()));
        if name.as_str().eq_ignore_ascii_case("set-cookie") {
            set_cookies.push(v);
        }
    }
    let full = resp
        .bytes()
        .await
        .map_err(|e| format!("读取响应体失败: {e}"))?;
    let body_len = full.len();
    let body_sha256 = sha256_hex(&full);
    let body = String::from_utf8_lossy(&full[..full.len().min(MAX_BODY)]).to_string();
    Ok(HttpReceipt {
        url: spec.url.clone(),
        method: method.as_str().to_string(),
        status_code: status,
        headers: out_headers,
        set_cookies,
        body,
        body_len,
        body_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
        transport: default_reqwest_transport(),
    })
}

/// 判断响应是否更像「代理层失败」而非目标业务响应：
/// - 407 Proxy Authentication Required（代理要求认证）
/// - 403 + `x-content-type-options: nosniff` + 纯文本 `Forbidden`/空正文（Go 代理/网关拒绝）
/// - 501/502/503/504 + 小体积纯文本/空正文（免费代理/网关自身错误，非目标 HTML 错误页）
///
/// 免费代理池常见返回 `Forbidden\n`（Go `http.Error` 风格）或 502/503/504 纯文本，
/// 若不做识别，目标请求会被误判为 403/50x 导致登录/接口测试全盘失败。
pub fn looks_like_proxy_failure(r: &HttpReceipt) -> bool {
    let small_plain = r.body_len <= 256 && !r.body.contains('<');
    match r.status_code {
        407 => true,
        403 => {
            let nosniff = r.headers.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("x-content-type-options")
                    && v.trim().eq_ignore_ascii_case("nosniff")
            });
            let body = r.body.trim();
            nosniff && (body.is_empty() || body.eq_ignore_ascii_case("forbidden"))
        }
        501..=504 => small_plain,
        _ => false,
    }
}

/// 带直连回退的 HTTP 发送：先按 `proxy` 出网；若命中代理层失败特征（或代理连接失败），
/// 自动直连重试一次。返回 `(回执, 代理失败原因)`：走代理成功时原因为 `None`。
pub async fn send_http_resilient(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
) -> Result<(HttpReceipt, Option<String>), String> {
    send_http_resilient_policy(spec, cookie_header, proxy, true).await
}

/// 带严格出口策略的 HTTP 发送：`allow_direct_fallback = false` 时，代理连接失败或代理层错误
/// 一律返回 `[egress_strict]` 错误，绝不直连泄露真实出口 IP。
pub async fn send_http_resilient_policy(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
    allow_direct_fallback: bool,
) -> Result<(HttpReceipt, Option<String>), String> {
    let Some(p) = proxy.filter(|p| !p.trim().is_empty()) else {
        return send_http(spec, cookie_header, None)
            .await
            .map(|r| (r, None));
    };
    match send_http(spec, cookie_header, Some(p)).await {
        Ok(r) if !looks_like_proxy_failure(&r) => Ok((r, None)),
        Ok(r) => {
            let reason = format!("出口代理 {p} 返回疑似代理层错误 HTTP {}", r.status_code);
            if !allow_direct_fallback {
                return Err(format!(
                    "[egress_strict] 出口代理不可用，已按严格出口策略拒绝直连：{reason}"
                ));
            }
            match send_http(spec, cookie_header, None).await {
                Ok(d) => Ok((d, Some(reason))),
                Err(e) => Err(format!("{reason}；直连重试失败: {e}")),
            }
        }
        Err(e) => {
            let reason = format!("出口代理 {p} 请求失败: {e}");
            if !allow_direct_fallback {
                return Err(format!(
                    "[egress_strict] 出口代理不可用，已按严格出口策略拒绝直连：{reason}"
                ));
            }
            match send_http(spec, cookie_header, None).await {
                Ok(d) => Ok((d, Some(reason))),
                Err(e2) => Err(format!("{reason}；直连重试失败: {e2}")),
            }
        }
    }
}

/// 把 `Set-Cookie` 响应头合并进 cookie 列表（按 name 覆盖，保留 path 之外的最小语义）。
pub fn merge_set_cookies(jar: &mut Vec<(String, String)>, set_cookies: &[String]) {
    for sc in set_cookies {
        if let Some(pair) = sc.split(';').next() {
            if let Some((k, v)) = pair.split_once('=') {
                let name = k.trim().to_string();
                let value = v.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if let Some(existing) = jar.iter_mut().find(|(n, _)| *n == name) {
                    existing.1 = value;
                } else {
                    jar.push((name, value));
                }
            }
        }
    }
}

pub fn cookie_header(jar: &[(String, String)]) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// 从 `username/password` 字段构造表单或 JSON 登录请求体。
pub fn build_login_body(
    username: &str,
    password: &str,
    user_field: &str,
    pass_field: &str,
    as_json: bool,
) -> (String, String) {
    let uf = if user_field.is_empty() {
        "username"
    } else {
        user_field
    };
    let pf = if pass_field.is_empty() {
        "password"
    } else {
        pass_field
    };
    if as_json {
        (
            "application/json".to_string(),
            serde_json::json!({ uf: username, pf: password }).to_string(),
        )
    } else {
        let encoded = format!(
            "{}={}&{}={}",
            urlencode(uf),
            urlencode(username),
            urlencode(pf),
            urlencode(password)
        );
        ("application/x-www-form-urlencoded".to_string(), encoded)
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_delta_never_below_minimum_and_varies() {
        let base = 300;
        let jp = 35;
        let max = base + base * jp / 100;
        let mut seen = std::collections::HashSet::new();
        for i in 0..500u64 {
            let d = jitter_delta_ms(base, jp, i.wrapping_mul(0x9e3779b97f4a7c15));
            assert!(d >= base && d <= max, "delta {d} outside [{base}, {max}]");
            seen.insert(d);
        }
        assert!(
            seen.len() > 50,
            "jitter should produce diverse intervals, got {}",
            seen.len()
        );
        assert_eq!(jitter_delta_ms(base, 0, 12345), base);
    }

    #[test]
    fn proxy_failure_signatures() {
        let mk = |code: i64, headers: Vec<(&str, &str)>, body: &str| HttpReceipt {
            url: "http://example.test/".into(),
            method: "GET".into(),
            status_code: code,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            set_cookies: vec![],
            body: body.to_string(),
            body_len: body.len(),
            body_sha256: String::new(),
            elapsed_ms: 1,
            transport: default_reqwest_transport(),
        };
        // Go 风格代理拒绝：403 + nosniff + 纯文本 Forbidden
        assert!(looks_like_proxy_failure(&mk(
            403,
            vec![
                ("content-type", "text/plain; charset=utf-8"),
                ("x-content-type-options", "nosniff")
            ],
            "Forbidden\n"
        )));
        // 目标自己的 HTML/JSON 403 不是代理层失败
        assert!(!looks_like_proxy_failure(&mk(
            403,
            vec![("content-type", "text/html")],
            "<html>Forbidden</html>"
        )));
        assert!(!looks_like_proxy_failure(&mk(
            403,
            vec![],
            "{\"code\":403,\"msg\":\"无权限\"}"
        )));
        assert!(looks_like_proxy_failure(&mk(407, vec![], "")));
        assert!(looks_like_proxy_failure(&mk(502, vec![], "Bad Gateway")));
        assert!(!looks_like_proxy_failure(&mk(
            502,
            vec![("content-type", "text/html")],
            "<html>502 Bad Gateway</html>"
        )));
        assert!(!looks_like_proxy_failure(&mk(404, vec![], "Not Found")));
        assert!(!looks_like_proxy_failure(&mk(200, vec![], "ok")));
    }

    #[test]
    fn cookie_jar_merges_and_formats() {
        let mut jar = Vec::new();
        merge_set_cookies(
            &mut jar,
            &["JSESSIONID=abc123; Path=/; HttpOnly".to_string()],
        );
        merge_set_cookies(&mut jar, &["theme=dark; Path=/".to_string()]);
        merge_set_cookies(&mut jar, &["JSESSIONID=xyz789; Path=/".to_string()]);
        assert_eq!(cookie_header(&jar), "JSESSIONID=xyz789; theme=dark");
        let (ct, body) = build_login_body("admin", "p@ss word", "", "", false);
        assert_eq!(ct, "application/x-www-form-urlencoded");
        assert_eq!(body, "username=admin&password=p%40ss+word");
        let (ct2, body2) = build_login_body("admin", "123", "user", "pass", true);
        assert_eq!(ct2, "application/json");
        assert_eq!(body2, "{\"pass\":\"123\",\"user\":\"admin\"}");
    }
}
