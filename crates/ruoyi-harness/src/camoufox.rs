//! Camoufox（camoufox/camoucat 双命名空间兼容）反检测浏览器桥的运行时与进程管理。
//!
//! - 浏览器在宿主机独立 Python 子进程中运行（Camoufox 为 Firefox 159 内核，C++ 层指纹伪造，
//!   非 headless Chrome 一次性 `--dump-dom`，无 `--virtual-time-budget` 破坏挑战计时问题）。
//! - 强制关闭上游遥测（`telemetry=False` 参数 + `CAMOUCAT_TELEMETRY=0`/`CAMOUFOX_TELEMETRY=0`/`DO_NOT_TRACK=1` 环境变量）。
//! - 页面内所有 http(s) 请求/跳转/子资源通过本模块启动的 127.0.0.1 临时回环回调交给上层
//!   `scope_guard` 精确裁决（fail-closed），不会为执行 JS 挑战而出界访问非授权资产。
//! - 浏览器二进制预装由部署步骤（或显式允许时的后台预热任务）完成；单次工具调用绝不同步下载 1GB+ 二进制。

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const CAMOUFOX_BRIDGE_PY: &str = include_str!("camoufox_bridge.py");
const CAMOUCAT_PY_VERSION: &str = "0.5.12";
const CAMOUFOX_SHIM_PY_VERSION: &str = "0.5.11";
const CURL_CFFI_VERSION: &str = "0.17.1";

#[derive(Debug, Clone, Serialize)]
pub struct CamoufoxRenderRequest {
    pub url: String,
    pub engine: String,
    pub allow_chromium_fallback: bool,
    pub proxy: Option<String>,
    pub timeout_s: u64,
    pub challenge_wait_s: u64,
    pub settle_ms: u64,
    pub screenshot: bool,
    pub screenshot_path: Option<String>,
    pub headless: serde_json::Value,
    pub locale: String,
    pub os_name: String,
    pub seed_cookies: Vec<(String, String)>,
    pub extra_headers: Vec<(String, String)>,
    /// 显式指定执行 Python（测试或定制运行时使用；None 自动探测 camoufox/camoucat 运行时）
    #[serde(skip_serializing)]
    pub python_bin_override: Option<String>,
    /// 子进程专属 PYTHONPATH（测试注入 fake 模块，不修改全局环境）
    #[serde(skip_serializing)]
    pub extra_pythonpath: Option<String>,
}

impl Default for CamoufoxRenderRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            engine: "camoufox".to_string(),
            allow_chromium_fallback: true,
            proxy: None,
            timeout_s: 35,
            challenge_wait_s: 25,
            settle_ms: 1500,
            screenshot: false,
            screenshot_path: None,
            headless: serde_json::json!(true),
            locale: "en-US".to_string(),
            os_name: host_os_key().to_string(),
            seed_cookies: Vec::new(),
            extra_headers: Vec::new(),
            python_bin_override: None,
            extra_pythonpath: None,
        }
    }
}

pub fn host_os_key() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CamoufoxRenderResult {
    pub ok: bool,
    pub engine: String,
    pub final_url: String,
    pub title: String,
    pub status_code: i64,
    pub user_agent: String,
    pub cookies: Vec<(String, String)>,
    pub cf_clearance: bool,
    pub challenge_detected: bool,
    pub challenge_solved: bool,
    pub challenge_kind: Option<String>,
    pub ip_block: bool,
    pub proxy_error: bool,
    pub dom: String,
    pub dom_len: usize,
    pub screenshot_path: Option<String>,
    pub screenshot_ok: bool,
    pub click_attempts: u64,
    pub blocked_out_of_scope: u64,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub camoufox_error: Option<String>,
}

pub type ScopeCheckFn = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// 127.0.0.1 临时 Scope 回环 HTTP 回调服务（随实例 Drop 立刻停止并回收线程）。
pub struct ScopeCheckBridge {
    pub url: String,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ScopeCheckBridge {
    pub fn start(checker: ScopeCheckFn) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // 非阻塞 listener 在 Windows 上 accept 出的流会继承非阻塞标志；
                        // Python urllib 分开发送 header/body，必须设回阻塞+超时模式完整读取。
                        stream.set_nonblocking(false).ok();
                        handle_scope_conn(&mut stream, &checker);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        });
        Ok(Self {
            url: format!("http://{addr}/check"),
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ScopeCheckBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_scope_conn(stream: &mut std::net::TcpStream, checker: &ScopeCheckFn) {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let mut header_end: Option<usize> = None;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.len() > 300 * 1024 {
                    break;
                }
                if header_end.is_none() {
                    if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                    }
                }
                if let Some(he) = header_end {
                    let clen = content_length_of(&buf[..he]);
                    if buf.len() >= he + clen {
                        break;
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => break,
        }
    }

    let allow = if let Some(he) = header_end {
        let clen = content_length_of(&buf[..he]).min(256 * 1024);
        if buf.len() >= he {
            let body = &buf[he..(he + clen).min(buf.len())];
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
                if let Some(u) = v.get("url").and_then(|x| x.as_str()) {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| checker(u)))
                        .unwrap_or(false)
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    let body = if allow {
        b"{\"allow\":true}".as_slice()
    } else {
        b"{\"allow\":false}".as_slice()
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn content_length_of(headers: &[u8]) -> usize {
    let s = String::from_utf8_lossy(headers);
    for line in s.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().unwrap_or(0).min(256 * 1024);
            }
        }
    }
    0
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn venv_python_in(dir: &std::path::Path) -> PathBuf {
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

fn browser_venv_install_dir() -> PathBuf {
    if let Ok(d) = std::env::var("RUOYI_BROWSER_VENV") {
        if !d.trim().is_empty() {
            return PathBuf::from(d.trim());
        }
    }
    std::env::temp_dir().join("ruoyi-browser-venv")
}

fn candidate_python_bins() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_dir = |dir: PathBuf| {
        let p = venv_python_in(&dir);
        if p.exists() {
            let s = p.display().to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    if let Ok(d) = std::env::var("RUOYI_BROWSER_VENV") {
        if !d.trim().is_empty() {
            push_dir(PathBuf::from(d.trim()));
        }
    }
    push_dir(browser_venv_install_dir());
    if !cfg!(windows) {
        push_dir(PathBuf::from("/opt/ruoyi-browser-venv"));
    }
    if let Ok(d) = std::env::var("RUOYI_SAFARI_VENV_DIR") {
        if !d.trim().is_empty() {
            push_dir(PathBuf::from(d.trim()));
        }
    }
    push_dir(std::env::temp_dir().join("ruoyi-safari-venv"));

    let sys = system_python_bin();
    if !out.contains(&sys) {
        out.push(sys);
    }
    for extra in ["python3", "python"] {
        if !out.iter().any(|x| x == extra) {
            out.push(extra.to_string());
        }
    }
    out
}

static PY_PROBE_CACHE: OnceLock<Mutex<(Option<String>, u64)>> = OnceLock::new();
static BOOTSTRAP_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static FETCH_RUNNING: AtomicBool = AtomicBool::new(false);

fn probe_cache() -> &'static Mutex<(Option<String>, u64)> {
    PY_PROBE_CACHE.get_or_init(|| Mutex::new((None, 0)))
}

async fn run_probe(py: &str, script: &str, timeout_s: u64) -> bool {
    let mut cmd = tokio::process::Command::new(py);
    cmd.arg("-c").arg(script);
    cmd.env("CAMOUCAT_TELEMETRY", "0")
        .env("CAMOUFOX_TELEMETRY", "0")
        .env("DO_NOT_TRACK", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    matches!(
        tokio::time::timeout(Duration::from_secs(timeout_s), cmd.status()).await,
        Ok(Ok(st)) if st.success()
    )
}

async fn python_has_camoufox(py: &str) -> bool {
    const CHECK: &str = "import importlib.util as u; assert (u.find_spec('camoucat') or u.find_spec('camoufox')) is not None; import playwright.sync_api";
    run_probe(py, CHECK, 6).await
}

async fn binary_installed(py: &str) -> bool {
    const CHECK: &str = "from camoucat.pkgman import camoucat_path, launch_path\nimport os\np=launch_path(camoucat_path(download_if_missing=False))\nassert os.path.isfile(p), p";
    static CACHE: OnceLock<Mutex<(String, bool, u64)>> = OnceLock::new();
    let now = now_ms();
    if let Some(c) = CACHE.get() {
        if let Ok(g) = c.lock() {
            if g.0 == py && now < g.2 {
                return g.1;
            }
        }
    }
    let ok = run_probe(py, CHECK, 6).await;
    if let Ok(mut g) = CACHE
        .get_or_init(|| Mutex::new((String::new(), false, 0)))
        .lock()
    {
        *g = (py.to_string(), ok, now + 60_000);
    }
    ok
}

/// 自动下载浏览器/依赖开关：仅在显式设置 `RUOYI_CAMOUFOX_AUTO_INSTALL` 或宿主安装开关 `RUOYI_ALLOW_INSTALL=true` 时开启。
pub fn auto_install_enabled() -> bool {
    for k in ["RUOYI_CAMOUFOX_AUTO_INSTALL", "RUOYI_ALLOW_INSTALL"] {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if t == "1" || t.eq_ignore_ascii_case("true") {
                return true;
            }
        }
    }
    false
}

/// 快速探测具备 camoufox/camoucat + playwright 的 Python 解释器（带正/负缓存）。
pub async fn ready_camoufox_python(force: bool) -> Option<String> {
    let now = now_ms();
    if !force {
        if let Ok(g) = probe_cache().lock() {
            let ttl = if g.0.is_some() { 60_000 } else { 15_000 };
            if now < g.1 + ttl {
                return g.0.clone();
            }
        }
    }
    for cand in candidate_python_bins() {
        if python_has_camoufox(&cand).await {
            if let Ok(mut g) = probe_cache().lock() {
                *g = (Some(cand.clone()), now);
            }
            return Some(cand);
        }
    }
    if let Ok(mut g) = probe_cache().lock() {
        *g = (None, now);
    }
    None
}

async fn ensure_venv_with_packages() -> Option<String> {
    let _guard = BOOTSTRAP_LOCK
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await;
    if let Some(p) = ready_camoufox_python(true).await {
        return Some(p);
    }
    if !auto_install_enabled() {
        return None;
    }
    let dir = browser_venv_install_dir();
    let py_path = venv_python_in(&dir);
    let py_str = py_path.display().to_string();
    if !py_path.exists() {
        let mut cmd = tokio::process::Command::new(system_python_bin());
        cmd.arg("-m").arg("venv").arg(&dir);
        let ok = run_status_quiet(&mut cmd, 120).await;
        if !ok || !py_path.exists() {
            return None;
        }
    }
    let mut pip = tokio::process::Command::new(&py_str);
    pip.arg("-m")
        .arg("pip")
        .arg("install")
        .arg("--quiet")
        .arg("--disable-pip-version-check")
        .arg("--no-input")
        .arg(format!("curl_cffi=={CURL_CFFI_VERSION}"))
        .arg(format!("camoucat=={CAMOUCAT_PY_VERSION}"))
        .arg(format!("camoufox=={CAMOUFOX_SHIM_PY_VERSION}"));
    let ok = run_status_quiet(&mut pip, 420).await;
    if ok && python_has_camoufox(&py_str).await {
        if let Ok(mut g) = probe_cache().lock() {
            *g = (Some(py_str.clone()), now_ms());
        }
        return Some(py_str);
    }
    None
}

async fn run_status_quiet(cmd: &mut tokio::process::Command, timeout_s: u64) -> bool {
    cmd.env("PIP_DISABLE_PIP_VERSION_CHECK", "1")
        .env("CAMOUCAT_TELEMETRY", "0")
        .env("CAMOUFOX_TELEMETRY", "0")
        .env("DO_NOT_TRACK", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    matches!(
        tokio::time::timeout(Duration::from_secs(timeout_s), cmd.status()).await,
        Ok(Ok(st)) if st.success()
    )
}

async fn fetch_browser_binary(py: &str) {
    if binary_installed(py).await {
        return;
    }
    if !auto_install_enabled() || FETCH_RUNNING.swap(true, Ordering::Relaxed) {
        return;
    }
    let py_owned = py.to_string();
    tokio::spawn(async move {
        let _guard = FetchFlagGuard;
        // 先安装包（若尚未安装到该解释器环境）
        let mut fetch = tokio::process::Command::new(&py_owned);
        fetch.arg("-m").arg("camoucat").arg("fetch");
        let _ = run_status_quiet(&mut fetch, 600).await;
        if let Ok(mut g) = probe_cache().lock() {
            *g = (None, 0);
        }
    });
}

struct FetchFlagGuard;
impl Drop for FetchFlagGuard {
    fn drop(&mut self) {
        FETCH_RUNNING.store(false, Ordering::Relaxed);
    }
}

/// 服务端启动时后台预热 Camoufox（绝不阻塞服务启动；若包已装但浏览器二进制未拉取且允许自动安装则后台拉取）。
pub fn spawn_background_prewarm() {
    tokio::spawn(async move {
        // 优先尝试直接找到已有解释器并后台补拉浏览器二进制
        if let Some(py) = ready_camoufox_python(true).await {
            fetch_browser_binary(&py).await;
            return;
        }
        if auto_install_enabled() {
            let _ = ensure_venv_with_packages().await;
            if let Some(py) = ready_camoufox_python(true).await {
                fetch_browser_binary(&py).await;
            }
        }
    });
}

/// 运行一次 Camoufox/Chromium 浏览器渲染（可选接入精确 Scope 回调）。
/// 浏览器子进程拥有独立进程组（Unix），硬超时由脚本内 watchdog 整组清理并由 Rust tokio 超时兜底。
pub async fn run_camoufox(
    req: &CamoufoxRenderRequest,
    scope_checker: Option<ScopeCheckFn>,
) -> Result<CamoufoxRenderResult, String> {
    if req.url.trim().is_empty() {
        return Err("camoufox url 不能为空".to_string());
    }

    let py = match &req.python_bin_override {
        Some(p) if !p.trim().is_empty() => p.trim().to_string(),
        _ => match ready_camoufox_python(false).await {
            Some(p) => p,
            None => ensure_venv_with_packages().await.ok_or_else(|| {
                "未检测到 Camoufox/camoucat Python 运行时（请通过部署预装或设置 RUOYI_CAMOUFOX_AUTO_INSTALL=true）".to_string()
            })?,
        },
    };

    // 非测试覆盖解释器且 camoucat 浏览器二进制尚未安装时，后台触发补拉但本次不阻塞下载。
    if req.python_bin_override.is_none() && !binary_installed(&py).await {
        fetch_browser_binary(&py).await;
    }

    let bridge_guard = match scope_checker {
        Some(checker) => Some(
            ScopeCheckBridge::start(checker)
                .map_err(|e| format!("启动 Scope 回环校验服务失败: {e}"))?,
        ),
        None => None,
    };

    // 每次调用使用 UUID 保证结果文件全局唯一：同进程并发调用即使同毫秒启动也绝不共用 result_path（防跨任务 Cookie/DOM 串台）
    let nonce = format!("{}-{}", std::process::id(), uuid::Uuid::new_v4().simple());
    let result_path = std::env::temp_dir().join(format!("ruoyi-camoufox-{nonce}.json"));
    let timeout_s = req.timeout_s.clamp(10, 90);
    let challenge_wait_s = req.challenge_wait_s.min(60);

    let mut payload = serde_json::to_value(req).map_err(|e| e.to_string())?;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            "scope_check_url".to_string(),
            serde_json::json!(bridge_guard.as_ref().map(|b| b.url.as_str()).unwrap_or("")),
        );
        obj.insert(
            "result_path".to_string(),
            serde_json::json!(result_path.to_string_lossy().to_string()),
        );
        obj.insert("timeout_s".to_string(), serde_json::json!(timeout_s));
        obj.insert(
            "challenge_wait_s".to_string(),
            serde_json::json!(challenge_wait_s),
        );
    }

    let mut cmd = tokio::process::Command::new(&py);
    cmd.arg("-c")
        .arg(CAMOUFOX_BRIDGE_PY)
        .env("CAMOUCAT_TELEMETRY", "0")
        .env("CAMOUFOX_TELEMETRY", "0")
        .env("DO_NOT_TRACK", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(pp) = &req.extra_pythonpath {
        cmd.env("PYTHONPATH", pp);
    }
    #[cfg(unix)]
    cmd.process_group(0);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);

    let hard_budget = Duration::from_secs(timeout_s + challenge_wait_s + 65);
    let out_res = run_python_json_file(cmd, payload.to_string(), &result_path, hard_budget).await;
    drop(bridge_guard);
    let _ = std::fs::remove_file(&result_path);
    out_res
}

async fn run_python_json_file(
    mut cmd: tokio::process::Command,
    payload: String,
    result_path: &std::path::Path,
    budget: Duration,
) -> Result<CamoufoxRenderResult, String> {
    use tokio::io::AsyncWriteExt;

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 Camoufox 桥 Python 失败: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        tokio::spawn(async move {
            let _ = stdin.write_all(payload.as_bytes()).await;
        });
    }

    let waited = tokio::time::timeout(budget, child.wait_with_output()).await;
    match waited {
        Ok(Ok(out)) => {
            // 优先读结果文件（完全隔离第三方 stdout 噪声）；若进程异常退出未落盘则回退解析 stdout
            if let Ok(bytes) = std::fs::read(result_path) {
                if let Ok(r) = serde_json::from_slice::<CamoufoxRenderResult>(&bytes) {
                    return Ok(r);
                }
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(start) = stdout.find('{') {
                if let Ok(r) = serde_json::from_str::<CamoufoxRenderResult>(&stdout[start..]) {
                    return Ok(r);
                }
            }
            let err = String::from_utf8_lossy(&out.stderr);
            Err(format!(
                "Camoufox 桥未返回有效结果（退出码 {:?}）: {}",
                out.status.code(),
                err.chars().take(300).collect::<String>()
            ))
        }
        Ok(Err(e)) => Err(format!("Camoufox 桥进程等待失败: {e}")),
        Err(_) => {
            // child 随 kill_on_drop 终止；清理可能残留的结果文件
            let _ = std::fs::remove_file(result_path);
            Err("Camoufox 浏览器桥整体超时，已终止子进程".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    fn scope_bridge_roundtrip_allows_and_denies() {
        let bridge = ScopeCheckBridge::start(Arc::new(|u: &str| u.contains("allowed.test")))
            .expect("bind bridge");
        let call = |u: &str| -> bool {
            let host_port = bridge
                .url
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap()
                .to_string();
            let mut s = TcpStream::connect(host_port).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let body = serde_json::json!({ "url": u }).to_string();
            let req = format!(
                "POST /check HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(req.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out.contains("\"allow\":true")
        };
        assert!(call("https://allowed.test/a"));
        assert!(!call("https://evil.test/"));
        assert!(!call("http://not-allowed.invalid/"));
    }
}
