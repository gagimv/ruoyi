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
static RANDOM_FP_ENABLED: AtomicBool = AtomicBool::new(false);
static SAFARI_PYTHON: OnceLock<String> = OnceLock::new();
static SAFARI_PROBE_BACKOFF_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
static SAFARI_BOOTSTRAP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SAFARI_BRIDGE_PY: &str = concat!(
    include_str!("fp_random_gen.py"),
    "\n",
    include_str!("safari_bridge.py")
);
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

/// 由服务端 settings 同步：`random` 档位下每次桥接请求独立随机 TLS/JA3/JA4/Akamai/UA。
/// 仅影响 `ruoyi_harness::http` 出向目标请求；LLM 渠道客户端不经过此开关。
pub fn set_random_fp_enabled(enabled: bool) {
    RANDOM_FP_ENABLED.store(enabled, Ordering::Relaxed);
}

pub fn random_fp_enabled() -> bool {
    RANDOM_FP_ENABLED.load(Ordering::Relaxed)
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
    #[serde(default)]
    impersonate: Option<String>,
    #[serde(default)]
    ua: Option<String>,
}

/// 通过本地 Python `curl_cffi` 浏览器档案桥发送请求：
/// `impersonate` 指定浏览器 TLS/HTTP2 档案（如 safari270_ios / chrome142 / firefox155），或为 `random` 触发随机档案；
/// `ua` 非空时覆盖 User-Agent（用于承接浏览器拿到的 cf_clearance，与 UA 严格一致）。
/// 返回 `(回执, 实际承载的 impersonate 档案, 实际发送的 UA)`，供保险库记录真实绑定身份。
async fn send_http_via_profile_bridge(
    py: &str,
    method: &str,
    spec: &HttpRequestSpec,
    headers: &[(String, String)],
    proxy: Option<&str>,
    impersonate: &str,
    ua: Option<&str>,
) -> Result<(HttpReceipt, String, Option<String>), String> {
    use tokio::io::AsyncWriteExt;

    let timeout_s = spec.timeout_s.clamp(1, 120);
    let payload = serde_json::json!({
        "method": method,
        "url": spec.url,
        "headers": headers,
        "body": spec.body,
        "timeout": timeout_s,
        "proxy": proxy.unwrap_or(""),
        "impersonate": impersonate,
        "ua": ua,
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
        .map_err(|e| format!("启动浏览器 TLS 桥失败: {e}"))?;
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
    .map_err(|_| format!("浏览器 TLS 桥请求超时（{timeout_s}s）"))?
    .map_err(|e| format!("浏览器 TLS 桥进程异常: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "浏览器 TLS 桥返回非零退出码 {:?}: {}",
            out.status.code(),
            err.chars().take(300).collect::<String>()
        ));
    }
    let nl = out
        .stdout
        .iter()
        .position(|b| *b == b'\n')
        .ok_or_else(|| "浏览器 TLS 桥输出缺少响应头分隔符".to_string())?;
    let meta: BridgeResponseMeta = serde_json::from_slice(&out.stdout[..nl])
        .map_err(|e| format!("浏览器 TLS 桥响应头解析失败: {e}"))?;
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
    let actual_profile = meta
        .impersonate
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| impersonate.to_string());
    let actual_ua = meta.ua.clone();
    let receipt = HttpReceipt {
        url: spec.url.clone(),
        method: method.to_string(),
        status_code: meta.status,
        headers: meta.headers,
        set_cookies,
        body,
        body_len,
        body_sha256,
        elapsed_ms: 0,
        transport: format!("curl_cffi:{actual_profile}"),
    };
    Ok((receipt, actual_profile, actual_ua))
}

/// 指定单一 curl_cffi 档案（或 `random` 随机档案）发一次桥接请求（不走 reqwest 回退，确保 UA 与 JA4 同族）。
async fn send_http_bridge_once(
    spec: &HttpRequestSpec,
    cookie_header_value: Option<&str>,
    proxy: Option<&str>,
    profile: &str,
    ua: Option<&str>,
) -> Result<(HttpReceipt, String, Option<String>), String> {
    reqwest::Method::from_bytes(spec.method.trim().to_uppercase().as_bytes())
        .map_err(|e| format!("非法 HTTP 方法 {}: {e}", spec.method))?;
    let py = ready_safari_python(false)
        .await
        .ok_or_else(|| "curl_cffi 桥运行时未就绪".to_string())?;
    host_wait_url(&spec.url).await;
    let started = Instant::now();
    let mut base = spec.headers.clone();
    // Safari 默认档案沿用全局身份钩子（与历史 send_http 行为一致）；其余档案交给 Python 按各自浏览器族构造原生头。
    if profile == "safari270_ios" && ua.is_none() {
        apply_http_identity_hook(&mut base);
    } else if profile == "random" || profile == "random_browser" {
        // random 档由 Python 侧统一产出与随机 UA 同族的全套浏览器头，剥离外层可能预注入的 UA/Client Hints
        base.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            lk != "user-agent" && !lk.starts_with("sec-ch-ua")
        });
    } else {
        base.retain(|(k, _)| !k.eq_ignore_ascii_case("user-agent"));
    }
    base.retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
    if let Some(c) = cookie_header_value.filter(|s| !s.trim().is_empty()) {
        base.push(("Cookie".to_string(), c.to_string()));
    }
    let mut out = send_http_via_profile_bridge(
        &py,
        spec.method.trim().to_uppercase().as_str(),
        spec,
        &base,
        proxy,
        profile,
        ua,
    )
    .await?;
    out.0.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(out)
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

    // iphone_safari / random 档位：优先走 curl_cffi 浏览器 TLS/JA4 + HTTP/2 栈。
    // random 档每次子进程独立生成新 TLS/JA3/JA4/Akamai/UA，握手偶发 SSL_ERROR_SYSCALL 时换新随机 spec 重试最多 3 次。
    // 运行时未就绪时先用已统一的 UA/请求头回退 reqwest（ensure_safari_runtime 已在后台预热）。
    if safari_tls_enabled() {
        if let Some(py) = ready_safari_python(false).await {
            if random_fp_enabled() {
                let mut last_err = String::new();
                for attempt in 0..3 {
                    match send_http_via_profile_bridge(
                        &py,
                        method.as_str(),
                        spec,
                        &identity_headers,
                        proxy,
                        "random",
                        None,
                    )
                    .await
                    {
                        Ok((mut r, _, _)) => {
                            r.elapsed_ms = started.elapsed().as_millis() as u64;
                            return Ok(r);
                        }
                        Err(e) => {
                            last_err = e;
                            tracing::debug!(
                                "random fp bridge attempt {} failed: {last_err}",
                                attempt + 1
                            );
                        }
                    }
                }
                tracing::warn!("random fp bridge failed 3 times, fallback to reqwest: {last_err}");
            } else {
                match send_http_via_profile_bridge(
                    &py,
                    method.as_str(),
                    spec,
                    &identity_headers,
                    proxy,
                    "safari270_ios",
                    None,
                )
                .await
                {
                    Ok((mut r, _, _)) => {
                        r.elapsed_ms = started.elapsed().as_millis() as u64;
                        return Ok(r);
                    }
                    Err(e) => {
                        tracing::warn!("safari270_ios bridge failed, fallback to reqwest: {e}");
                    }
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

// ==================== Cloudflare 挑战识别、Clearance 保险库与多档案自适应发送 ====================

/// Cloudflare 边缘响应分类（区分「可通过 TLS 档案/浏览器通过的交互式挑战」与「换出口才有意义的 IP 封禁」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CfChallengeKind {
    ManagedChallenge,
    JsChallenge,
    Turnstile,
    /// error code: 1010 — 按浏览器/TLS 签名封禁，换 TLS 档案或真浏览器可解
    TlsBan,
    /// error code: 1005/1006/1007 — IP/ASN 封禁，必须换出口 IP
    IpBlock,
    /// 429 / error code: 1015 — 边缘限速
    RateLimited,
    /// error code: 1020 / Attention Required — WAF 自定义规则拦截（非 JS 挑战页）
    WafBlock,
}

impl CfChallengeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ManagedChallenge => "managed_challenge",
            Self::JsChallenge => "js_challenge",
            Self::Turnstile => "turnstile",
            Self::TlsBan => "tls_ban",
            Self::IpBlock => "ip_block",
            Self::RateLimited => "rate_limited",
            Self::WafBlock => "waf_block",
        }
    }

    /// 是否属于可通过换 TLS 档案或 Camoufox 浏览器执行 JS 解开的交互式挑战。
    pub fn is_interactive_challenge(&self) -> bool {
        matches!(
            self,
            Self::ManagedChallenge | Self::JsChallenge | Self::Turnstile | Self::TlsBan
        )
    }

    /// 是否属于换 TLS 档案无意义、必须优先换出口 IP 的边缘封禁/限速。
    pub fn is_ip_bound_block(&self) -> bool {
        matches!(self, Self::IpBlock | Self::RateLimited)
    }
}

fn header_val_lower(headers: &[(String, String)], name: &str) -> String {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default()
}

fn title_lower(body: &str) -> String {
    let low = body.to_ascii_lowercase();
    let Some(s) = low.find("<title") else {
        return String::new();
    };
    let Some(gt) = low[s..].find('>').map(|i| s + i + 1) else {
        return String::new();
    };
    let Some(e) = low[gt..].find("</title>").map(|i| gt + i) else {
        return String::new();
    };
    low[gt..e].trim().to_string()
}

/// 精确识别 Cloudflare JS/Managed/Turnstile 挑战页、TLS 签名封禁、IP 封禁、限速与 WAF 拦截页。
/// 普通业务页面即使嵌入 Turnstile 登录组件（`turnstile/v0/api.js`）或提到 Cloudflare 字样也不会误判为拦截。
pub fn detect_cf_challenge(
    status: i64,
    headers: &[(String, String)],
    body: &str,
) -> Option<CfChallengeKind> {
    let cf_mitigated = header_val_lower(headers, "cf-mitigated");
    let server = header_val_lower(headers, "server");
    let has_cf_ray = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cf-ray"));
    let b = if body.len() > 128 * 1024 {
        &body[..128 * 1024]
    } else {
        body
    };
    let bl = b.to_ascii_lowercase();
    let is_cf = cf_mitigated == "challenge"
        || server.contains("cloudflare")
        || has_cf_ray
        || bl.contains("/cdn-cgi/");

    if status == 429 && is_cf {
        return Some(CfChallengeKind::RateLimited);
    }
    if bl.contains("error code: 1015") && is_cf {
        return Some(CfChallengeKind::RateLimited);
    }

    // 明确的交互式挑战特征优先于通用错误模板文本
    if cf_mitigated == "challenge" {
        if bl.contains("challenges.cloudflare.com/turnstile/") && !bl.contains("_cf_chl_opt") {
            return Some(CfChallengeKind::Turnstile);
        }
        return Some(CfChallengeKind::ManagedChallenge);
    }
    if bl.contains("window._cf_chl_opt") || bl.contains("__cf_chl_opt") {
        return Some(CfChallengeKind::ManagedChallenge);
    }
    if bl.contains("/cdn-cgi/challenge-platform/") {
        if bl.contains("jschl") || bl.contains("js-challenge") {
            return Some(CfChallengeKind::JsChallenge);
        }
        return Some(CfChallengeKind::ManagedChallenge);
    }
    if is_cf {
        let t = title_lower(b);
        if t.starts_with("just a moment")
            || t.contains("checking your browser before accessing")
            || ((t.contains("请稍候") || t.contains("請稍候")) && bl.contains("cloudflare"))
        {
            return Some(CfChallengeKind::JsChallenge);
        }
    }

    // IP / ASN / 签名 / WAF 封禁页
    if bl.contains("error code: 1005")
        || bl.contains("error code: 1006")
        || bl.contains("error code: 1007")
    {
        return Some(CfChallengeKind::IpBlock);
    }
    if bl.contains("error code: 1010") {
        return Some(CfChallengeKind::TlsBan);
    }
    if bl.contains("error code: 1020")
        || bl.contains("sorry, you have been blocked")
        || (is_cf && title_lower(b).contains("attention required! | cloudflare"))
    {
        return Some(CfChallengeKind::WafBlock);
    }
    None
}

/// 解析请求头里的 Cookie 字符串为键值对列表（用于合并而非盲目拼接）。
pub fn parse_cookie_pairs(header: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for part in header.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let name = k.trim();
        if name.is_empty() {
            continue;
        }
        out.push((name.to_string(), v.trim().to_string()));
    }
    out
}

/// 按 Cookie 名合并键值对（`add` 覆盖 `jar` 中同名项）。
pub fn merge_named_cookies(jar: &mut Vec<(String, String)>, add: &[(String, String)]) {
    for (k, v) in add {
        if k.trim().is_empty() {
            continue;
        }
        if let Some(existing) = jar.iter_mut().find(|(n, _)| n == k) {
            existing.1 = v.clone();
        } else {
            jar.push((k.clone(), v.clone()));
        }
    }
}

/// URL 的源键（scheme://host:port），保险库按源隔离 Cookie/UA/档案，绝不跨站串 Cookie。
pub fn origin_key_of(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    let port = u.port_or_known_default()?;
    if host.contains(':') {
        Some(format!("{}://[{}]:{}", u.scheme(), host, port))
    } else {
        Some(format!("{}://{}:{}", u.scheme(), host, port))
    }
}

#[derive(Debug, Clone)]
pub struct ClearanceEntry {
    pub cookies: Vec<(String, String)>,
    pub profile: String,
    pub ua: Option<String>,
    pub expires_at_ms: u64,
}

static CLEARANCE_VAULT: OnceLock<Mutex<HashMap<String, ClearanceEntry>>> = OnceLock::new();
const CLEARANCE_VAULT_TTL_MS: u64 = 20 * 60 * 1000;

fn vault_map() -> &'static Mutex<HashMap<String, ClearanceEntry>> {
    CLEARANCE_VAULT.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 仅 Cloudflare 边缘风控 Cookie 允许进入按源共享的 Clearance 保险库；
/// 应用业务会话 Cookie（如 JSESSIONID/sid/session）严禁跨请求或无 session 共享（防越权串号）。
pub fn is_cf_edge_cookie(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    n.starts_with("cf_") || n.starts_with("__cf") || n.starts_with("_cf")
}

fn only_cf_edge_cookies(pairs: &[(String, String)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .filter(|(k, _)| is_cf_edge_cookie(k))
        .cloned()
        .collect()
}

/// 读取目标源当前仍有效的 Clearance/边缘风控 Cookie/档案绑定（不含业务会话 Cookie）。
pub fn clearance_vault_get(url: &str) -> Option<ClearanceEntry> {
    let key = origin_key_of(url)?;
    let now = safari_now_ms();
    let g = vault_map().lock().ok()?;
    let e = g.get(&key)?;
    if e.expires_at_ms <= now {
        return None;
    }
    let mut out = e.clone();
    out.cookies = only_cf_edge_cookies(&out.cookies);
    // 不含任何 CF 边缘 Cookie 的条目没有 Clearance 价值，不能用来绑定/锁定指纹档案
    if out.cookies.is_empty() {
        return None;
    }
    Some(out)
}

/// 记录目标源的 Cloudflare 边缘风控 Cookie（滚动续期 20 分钟；业务会话 Cookie 自动忽略）；
/// `profile` 为 Some 时同步锁定配套 TLS 档案与精确 UA。
pub fn clearance_vault_record(
    url: &str,
    cookies: &[(String, String)],
    profile: Option<(&str, Option<&str>)>,
) {
    let Some(key) = origin_key_of(url) else {
        return;
    };
    let cf_only = only_cf_edge_cookies(cookies);
    // 无 CF 边缘 Cookie 时不建条目也不刷新绑定：否则普通站点一次 200 就会把 random 档锁死在固定 UA/档案上
    if cf_only.is_empty() {
        return;
    }
    if let Ok(mut g) = vault_map().lock() {
        let now = safari_now_ms();
        let entry = g.entry(key).or_insert_with(|| ClearanceEntry {
            cookies: Vec::new(),
            profile: "safari270_ios".to_string(),
            ua: None,
            expires_at_ms: now + CLEARANCE_VAULT_TTL_MS,
        });
        merge_named_cookies(&mut entry.cookies, &cf_only);
        if let Some((p, u)) = profile {
            entry.profile = p.to_string();
            entry.ua = u.map(|s| s.to_string());
        }
        entry.expires_at_ms = now + CLEARANCE_VAULT_TTL_MS;
    }
}

/// 删除目标源指定 Cookie（例如出口 IP 轮换后必须丢弃旧 IP 绑定的 cf_clearance）。
pub fn clearance_vault_remove_cookie(url: &str, name: &str) {
    let Some(key) = origin_key_of(url) else {
        return;
    };
    if let Ok(mut g) = vault_map().lock() {
        if let Some(entry) = g.get_mut(&key) {
            entry.cookies.retain(|(k, _)| k != name);
        }
    }
}

pub fn clearance_vault_clear(url: &str) {
    let Some(key) = origin_key_of(url) else {
        return;
    };
    if let Ok(mut g) = vault_map().lock() {
        g.remove(&key);
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveHttpOptions {
    pub enabled: bool,
    pub allow_direct_fallback: bool,
    pub profiles: Vec<String>,
    pub max_profile_attempts: usize,
}

impl Default for AdaptiveHttpOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_direct_fallback: true,
            profiles: vec![
                "safari270_ios".to_string(),
                "chrome142".to_string(),
                "firefox155".to_string(),
            ],
            max_profile_attempts: 3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdaptiveHttpResult {
    pub receipt: HttpReceipt,
    pub challenge: Option<String>,
    pub profiles_tried: Vec<String>,
    pub proxy_used: Option<String>,
    pub egress_fallback_reason: Option<String>,
    pub used_vault: bool,
}

/// 多档案自适应 HTTP 发送：
/// - 关闭时完全走原 `send_http_resilient_policy`（单次、原回退语义不变）；
/// - 开启且 Safari TLS 桥就绪时，先查按源绑定的 Clearance 保险库（复用 cf_clearance/__cf_bm/UA/档案）；
/// - 遇到交互式挑战时在同一出口 IP 上轮换一致的 TLS 档案（UA/sec-ch-ua/头序随档案自动匹配），并接力累积 `Set-Cookie`；
/// - 遇到 IP 封禁/限速立刻停止档案轮换交上层换代理出口；遇到代理/桥整体失败回退原弹性发送策略（尊重 strict_proxy）。
pub async fn send_http_adaptive(
    spec: &HttpRequestSpec,
    cookie_header_value: Option<&str>,
    proxy: Option<&str>,
    opts: &AdaptiveHttpOptions,
) -> Result<AdaptiveHttpResult, String> {
    let legacy_once = |r: HttpReceipt, fb: Option<String>| AdaptiveHttpResult {
        challenge: detect_cf_challenge(r.status_code, &r.headers, &r.body)
            .map(|k| k.as_str().to_string()),
        profiles_tried: Vec::new(),
        receipt: r,
        proxy_used: proxy.map(|s| s.to_string()),
        egress_fallback_reason: fb,
        used_vault: false,
    };

    if !opts.enabled || !safari_tls_enabled() || ready_safari_python(false).await.is_none() {
        let (r, fb) = send_http_resilient_policy(
            spec,
            cookie_header_value,
            proxy,
            opts.allow_direct_fallback,
        )
        .await?;
        return Ok(legacy_once(r, fb));
    }

    let vault = clearance_vault_get(&spec.url);
    let max_attempts = opts.max_profile_attempts.clamp(1, 4);
    let random_mode = random_fp_enabled();
    let mut candidates: Vec<(String, Option<String>)> = Vec::new();
    if let Some(v) = &vault {
        // cf_clearance 绑定 IP+UA+TLS 指纹：有保险库条目时优先用保险库绑定的具体档案与 UA
        candidates.push((v.profile.clone(), v.ua.clone()));
    }
    if random_mode {
        // random 档其余候选全部填 `random`（不去重：每个槽位都是一次全新的随机 JA3/JA4/TLS/UA）
        while candidates.len() < max_attempts {
            candidates.push(("random".to_string(), None));
        }
    } else {
        candidates.push(("safari270_ios".to_string(), None));
        for p in &opts.profiles {
            let clean: String = p
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if clean.is_empty() {
                continue;
            }
            if !candidates.iter().any(|(c, _)| *c == clean) {
                candidates.push((clean, None));
            }
        }
        candidates.truncate(max_attempts);
    }

    let vault_cookies: Vec<(String, String)> = vault
        .as_ref()
        .map(|v| v.cookies.clone())
        .unwrap_or_default();
    let caller_cookies: Vec<(String, String)> = cookie_header_value
        .map(parse_cookie_pairs)
        .unwrap_or_default();
    let mut attempt_sc_jar: Vec<(String, String)> = Vec::new();
    let mut last_receipt: Option<HttpReceipt> = None;
    let mut last_kind: Option<CfChallengeKind> = None;
    let mut summaries: Vec<String> = Vec::new();
    let bridge_proxy = proxy.map(|s| s.to_string());

    for (profile, ua) in &candidates {
        // 合并优先级：保险库 Cookie < 本轮历次 Set-Cookie（如 __cf_bm 更新） < 调用方显式会话 Cookie
        let mut jar = vault_cookies.clone();
        merge_named_cookies(&mut jar, &attempt_sc_jar);
        merge_named_cookies(&mut jar, &caller_cookies);
        let ch = if jar.is_empty() {
            None
        } else {
            Some(cookie_header(&jar))
        };
        match send_http_bridge_once(
            spec,
            ch.as_deref(),
            bridge_proxy.as_deref(),
            profile,
            ua.as_deref(),
        )
        .await
        {
            Ok((r, actual_profile, actual_ua)) => {
                merge_set_cookies(&mut attempt_sc_jar, &r.set_cookies);
                let kind = detect_cf_challenge(r.status_code, &r.headers, &r.body);
                let label = if random_mode && profile == "random" {
                    format!("random({actual_profile})")
                } else {
                    profile.clone()
                };
                summaries.push(match &kind {
                    None => format!("{label}:{}(ok)", r.status_code),
                    Some(k) => format!("{label}:{}({})", r.status_code, k.as_str()),
                });
                if kind.is_none() {
                    let mut all_c = vault_cookies.clone();
                    merge_named_cookies(&mut all_c, &attempt_sc_jar);
                    // 随机候选成功时回写保险库必须记录实际使用的 profile 与 UA，而不是字面 "random"
                    let vault_pair = if profile == "random" || profile == "random_browser" {
                        (
                            actual_profile.as_str(),
                            actual_ua.as_deref().or(ua.as_deref()),
                        )
                    } else {
                        (profile.as_str(), ua.as_deref())
                    };
                    clearance_vault_record(&spec.url, &all_c, Some(vault_pair));
                    return Ok(AdaptiveHttpResult {
                        receipt: r,
                        challenge: None,
                        profiles_tried: summaries,
                        proxy_used: bridge_proxy,
                        egress_fallback_reason: None,
                        used_vault: vault.is_some(),
                    });
                }
                let k = kind.unwrap_or(CfChallengeKind::ManagedChallenge);
                last_kind = Some(k);
                last_receipt = Some(r);
                if k.is_ip_bound_block() {
                    // IP/ASN 封禁或边缘限速：换 TLS 档案在同一 IP 上无意义，立即交上层轮换出口 IP
                    break;
                }
            }
            Err(e) => {
                let short: String = e.chars().take(120).collect();
                summaries.push(format!("{profile}:bridge_err({short})"));
            }
        }
    }

    if let Some(r) = last_receipt {
        let mut all_c = vault_cookies.clone();
        merge_named_cookies(&mut all_c, &attempt_sc_jar);
        clearance_vault_record(&spec.url, &all_c, None);
        return Ok(AdaptiveHttpResult {
            receipt: r,
            challenge: last_kind.map(|k| k.as_str().to_string()),
            profiles_tried: summaries,
            proxy_used: bridge_proxy,
            egress_fallback_reason: None,
            used_vault: vault.is_some(),
        });
    }

    // 所有桥尝试均因进程/代理错误未拿到任何响应：回退原弹性发送（严格遵循 strict_proxy）
    let (r, fb) =
        send_http_resilient_policy(spec, cookie_header_value, proxy, opts.allow_direct_fallback)
            .await?;
    Ok(AdaptiveHttpResult {
        challenge: detect_cf_challenge(r.status_code, &r.headers, &r.body)
            .map(|k| k.as_str().to_string()),
        profiles_tried: summaries,
        receipt: r,
        proxy_used: proxy.map(|s| s.to_string()),
        egress_fallback_reason: fb,
        used_vault: false,
    })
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

    #[test]
    fn cf_challenge_detection_distinguishes_interstitial_from_ip_and_waf() {
        let cf_hdrs = vec![
            ("server".to_string(), "cloudflare".to_string()),
            ("cf-ray".to_string(), "9abc-SJC".to_string()),
        ];
        let mut mit_hdrs = cf_hdrs.clone();
        mit_hdrs.push(("cf-mitigated".to_string(), "challenge".to_string()));
        assert_eq!(
            detect_cf_challenge(403, &mit_hdrs, "<html>challenge</html>"),
            Some(CfChallengeKind::ManagedChallenge)
        );
        assert_eq!(
            detect_cf_challenge(
                503,
                &cf_hdrs,
                "<title>Just a moment...</title><script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1\"></script>"
            ),
            Some(CfChallengeKind::ManagedChallenge)
        );
        assert_eq!(
            detect_cf_challenge(
                403,
                &cf_hdrs,
                "<html><title>Error</title><p>error code: 1006</p><div class=\"cf-error-details\"></div></html>"
            ),
            Some(CfChallengeKind::IpBlock)
        );
        assert_eq!(
            detect_cf_challenge(
                403,
                &cf_hdrs,
                "<title>Attention Required! | Cloudflare</title><p>error code: 1020</p>"
            ),
            Some(CfChallengeKind::WafBlock)
        );
        assert_eq!(
            detect_cf_challenge(403, &cf_hdrs, "error code: 1010"),
            Some(CfChallengeKind::TlsBan)
        );
        assert_eq!(
            detect_cf_challenge(429, &cf_hdrs, "rate limited"),
            Some(CfChallengeKind::RateLimited)
        );
        // 正常业务页含 Turnstile 登录组件脚本但无挑战平台编排页 → 不误判
        assert_eq!(
            detect_cf_challenge(
                200,
                &cf_hdrs,
                "<html><title>Sign in</title><script src=\"https://challenges.cloudflare.com/turnstile/v0/api.js\"></script><div class=\"cf-turnstile\"></div><p>Powered by Cloudflare</p></html>"
            ),
            None
        );
        assert_eq!(
            detect_cf_challenge(200, &[], "{\"ok\":true,\"note\":\"behind cloudflare\"}"),
            None
        );
    }

    #[test]
    fn clearance_vault_isolation_and_cookie_merge() {
        let u = "https://Vault-Test.Example.com:443/login";
        clearance_vault_clear(u);
        assert!(clearance_vault_get(u).is_none());
        clearance_vault_record(
            u,
            &[
                ("cf_clearance".into(), "old".into()),
                ("__cf_bm".into(), "bm1".into()),
                ("JSESSIONID".into(), "business-session-must-not-leak".into()),
                ("sid".into(), "app-session-cookie".into()),
            ],
            Some(("chrome142", None)),
        );
        assert!(is_cf_edge_cookie("cf_clearance"));
        assert!(is_cf_edge_cookie("__cf_bm"));
        assert!(is_cf_edge_cookie("_cfuvid"));
        assert!(!is_cf_edge_cookie("JSESSIONID"));
        assert!(!is_cf_edge_cookie("session"));
        let e = clearance_vault_get(u).expect("vault entry");
        assert_eq!(e.profile, "chrome142");
        assert_eq!(e.cookies.len(), 2);
        // 同源大小写规范化命中
        assert!(clearance_vault_get("https://vault-test.example.com/other").is_some());
        // 不同源不共享
        assert!(clearance_vault_get("https://other.example.com/").is_none());

        clearance_vault_remove_cookie(u, "cf_clearance");
        let e2 = clearance_vault_get(u).expect("entry still there");
        assert!(e2.cookies.iter().all(|(k, _)| k != "cf_clearance"));
        assert!(e2.cookies.iter().any(|(k, _)| k == "__cf_bm"));

        let mut pairs = parse_cookie_pairs("a=1; b=x=y; empty=");
        assert_eq!(pairs.len(), 3);
        assert_eq!(pairs[1].1, "x=y");
        merge_named_cookies(&mut pairs, &[("b".to_string(), "new".to_string())]);
        assert_eq!(cookie_header(&pairs), "a=1; b=new; empty=");

        clearance_vault_clear(u);
        assert!(clearance_vault_get(u).is_none());

        // 仅业务 Cookie 或无 Cookie 的响应不得写入保险库（防止 random 档被普通站点锁死固定指纹）
        let plain = "https://plain-non-cf.example.com/";
        clearance_vault_clear(plain);
        clearance_vault_record(
            plain,
            &[("biz_sid".into(), "abc".into())],
            Some(("chrome142", Some("FixedUA"))),
        );
        assert!(clearance_vault_get(plain).is_none());
    }
}
