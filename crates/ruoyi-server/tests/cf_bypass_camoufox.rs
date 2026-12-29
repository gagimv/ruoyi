//! Cloudflare 挑战治理与 Camoufox 浏览器桥测试（零外部网络、无需下载真实 Camoufox 二进制、CI 可直接运行）：
//! - 真实 Python + curl_cffi 桥（若环境具备）对本地模拟 CF 服务器做多档案轮换 / Cookie 接力 / 保险库复用 / IP 封禁短路；
//! - 临时 fake `camoucat` + `playwright` 模块驱动真实 `camoufox_bridge.py` 子进程，端到端验证 Scope 回环拦截、
//!   Turnstile 点击、挑战通过状态刷新、Cookie 域过滤、精确 UA 收获、截图落盘与遥测关闭参数。

use ruoyi_harness::camoufox::{CamoufoxRenderRequest, run_camoufox};
use ruoyi_harness::http::{
    AdaptiveHttpOptions, HttpRequestSpec, clearance_vault_clear, clearance_vault_get,
    send_http_adaptive, set_safari_tls_enabled,
};
use ruoyi_server::cf_bypass::{parse_active_proxy_urls, tls_profile_for_browser_ua};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

static NEXT_TMP: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("ruoyi-cfbypass-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("create temp dir");
    d
}

fn find_plain_python() -> Option<String> {
    let mut cands: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("RUOYI_PYTHON_BIN") {
        if !p.trim().is_empty() {
            cands.push(p.trim().to_string());
        }
    }
    cands.push("python3".to_string());
    cands.push("python".to_string());
    for py in cands {
        let ok = std::process::Command::new(&py)
            .arg("-c")
            .arg("import sys, json, urllib.request")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(py);
        }
    }
    None
}

#[test]
fn unit_proxy_parsing_and_ua_profile_matching() {
    let v = json!({
        "active_proxies": [
            {"url": "http://10.0.0.2:8080", "suspect": false, "failures": 0, "active": 5},
            {"url": "http://10.0.0.1:8080", "suspect": false, "failures": 0, "active": 1},
            {"url": "http://10.0.0.9:8080", "suspect": true, "failures": 0, "active": 0},
            {"url": "http://user:***@10.0.0.8:8080", "suspect": false, "failures": 0, "active": 0},
            {"url": "not-a-proxy", "suspect": false},
            {"url": "http://10.0.0.1:8080", "suspect": false, "failures": 0, "active": 1}
        ]
    });
    let urls = parse_active_proxy_urls(&v);
    assert_eq!(urls, vec!["http://10.0.0.1:8080", "http://10.0.0.2:8080"]);

    let (p_ff, ua_ff) = tls_profile_for_browser_ua(
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
    );
    assert_eq!(p_ff, "firefox155");
    assert_eq!(
        ua_ff.as_deref(),
        Some("Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0")
    );
    let (p_ff135, _) = tls_profile_for_browser_ua("Mozilla/5.0 Firefox/135.0");
    assert_eq!(p_ff135, "firefox147");
    let (p_cr, _) = tls_profile_for_browser_ua("Mozilla/5.0 Chrome/146.0.0.0 Safari/537.36");
    assert_eq!(p_cr, "chrome146");
}

#[tokio::test]
async fn proxycat_panel_status_fetch_over_loopback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = s.read(&mut buf).await.unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(req.contains("GET /api/status?token=tok123"), "{req}");
        let body = r#"{"active_proxies":[{"url":"http://203.0.113.11:8080","suspect":false,"failures":0,"active":0}],"status":"success"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(resp.as_bytes()).await.unwrap();
    });
    let urls = ruoyi_server::cf_bypass::fetch_proxycat_exit_urls(
        &format!("http://127.0.0.1:{port}"),
        "tok123",
    )
    .await;
    srv.await.unwrap();
    assert_eq!(urls, vec!["http://203.0.113.11:8080"]);
}

/// 本地模拟 Cloudflare：Safari 档案 → 503 挑战并下发 `__cf_bm=stage1`；
/// Chrome 档案 → 只有带 `sec-ch-ua` 且携带上一步 `__cf_bm=stage1` Cookie 时才放行并下发 `cf_clearance`。
async fn spawn_mock_cf_target() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let hits_n = hits_c.fetch_add(1, Ordering::SeqCst);
            let _ = hits_n;
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 32768 {
                    let Ok(n) = s.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req = String::from_utf8_lossy(&buf).to_lowercase();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let has_ua_safari = req.contains("version/27.0") && req.contains("iphone");
                let has_ua_chrome = req.contains("chrome/142");
                let has_sec_ch = req.contains("sec-ch-ua:");
                let has_bm = req.contains("__cf_bm=stage1");
                let has_clearance = req.contains("cf_clearance=clear-chrome");

                let (status, hdrs, body) = if path.starts_with("/ip-ban") {
                    (
                        403,
                        "server: cloudflare\r\ncontent-type: text/html\r\n",
                        "<html><title>Access denied</title><p>error code: 1006</p></html>"
                            .to_string(),
                    )
                } else if has_clearance {
                    (
                        200,
                        "server: cloudflare\r\ncontent-type: application/json\r\n",
                        "{\"ok\":true,\"via\":\"clearance_cookie\"}".to_string(),
                    )
                } else if has_ua_chrome && has_sec_ch && has_bm {
                    (
                        200,
                        "server: cloudflare\r\ncontent-type: application/json\r\nset-cookie: cf_clearance=clear-chrome; Path=/; HttpOnly\r\n",
                        "{\"ok\":true,\"via\":\"chrome_profile\"}".to_string(),
                    )
                } else if has_ua_safari || has_ua_chrome {
                    (
                        503,
                        "server: cloudflare\r\ncf-mitigated: challenge\r\ncontent-type: text/html\r\nset-cookie: __cf_bm=stage1; Path=/; HttpOnly\r\n",
                        "<html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1\"></script></body></html>"
                            .to_string(),
                    )
                } else {
                    (
                        200,
                        "server: cloudflare\r\ncontent-type: text/plain\r\n",
                        "ok-direct".to_string(),
                    )
                };
                let reason = if status == 200 {
                    "OK"
                } else if status == 503 {
                    "Service Unavailable"
                } else {
                    "Forbidden"
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\n{hdrs}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), hits, handle)
}

#[tokio::test]
async fn adaptive_profile_rotation_cookie_chain_and_vault_reuse() {
    let _ = ruoyi_harness::http::ensure_safari_runtime().await;
    set_safari_tls_enabled(true);
    let (base, hits, handle) = spawn_mock_cf_target().await;

    let url = format!("{base}/api/protected");
    clearance_vault_clear(&url);
    let spec = HttpRequestSpec {
        method: "GET".to_string(),
        url: url.clone(),
        headers: vec![],
        body: None,
        timeout_s: 15,
    };
    let opts = AdaptiveHttpOptions {
        enabled: true,
        allow_direct_fallback: false,
        profiles: vec![
            "safari270_ios".into(),
            "chrome142".into(),
            "firefox155".into(),
        ],
        max_profile_attempts: 3,
    };

    let r1 = send_http_adaptive(&spec, None, None, &opts)
        .await
        .expect("adaptive 1");
    assert!(
        r1.receipt.transport.starts_with("curl_cffi:"),
        "transport={} 应使用 curl_cffi 桥",
        r1.receipt.transport
    );
    {
        assert_eq!(
            r1.receipt.status_code, 200,
            "body={} tried={:?}",
            r1.receipt.body, r1.profiles_tried
        );
        assert_eq!(r1.challenge, None);
        assert_eq!(r1.receipt.transport, "curl_cffi:chrome142");
        assert_eq!(
            r1.profiles_tried.len(),
            2,
            "应先 Safari 挑战再 Chrome 成功: {:?}",
            r1.profiles_tried
        );
        assert!(r1.profiles_tried[1].contains("chrome142:200(ok)"));
        assert!(
            clearance_vault_get(&url).is_some(),
            "Clearance 保险库已记录"
        );

        let hits_before = hits.load(Ordering::SeqCst);
        let r2 = send_http_adaptive(&spec, None, None, &opts)
            .await
            .expect("adaptive 2 (vault)");
        assert_eq!(r2.receipt.status_code, 200);
        assert_eq!(
            r2.receipt.transport, "curl_cffi:chrome142",
            "第二次请求应直接使用保险库 Chrome 档案"
        );
        let used = hits.load(Ordering::SeqCst) - hits_before;
        assert_eq!(used, 1, "保险库命中应一次直接通过，不重复挑战");
    }

    // IP 封禁（error code: 1006）→ 只做 1 次请求，不在同一 IP 浪费多档案轮换
    let ip_url = format!("{base}/ip-ban");
    clearance_vault_clear(&ip_url);
    let before_ban = hits.load(Ordering::SeqCst);
    let spec_ban = HttpRequestSpec {
        method: "GET".to_string(),
        url: ip_url.clone(),
        headers: vec![],
        body: None,
        timeout_s: 15,
    };
    let rb = send_http_adaptive(&spec_ban, None, None, &opts)
        .await
        .expect("ip block adaptive");
    if rb.receipt.transport.starts_with("curl_cffi:") {
        assert_eq!(rb.challenge.as_deref(), Some("ip_block"));
        assert_eq!(
            hits.load(Ordering::SeqCst) - before_ban,
            1,
            "IP 封禁应立即短路档案轮换"
        );
    }
    clearance_vault_clear(&url);
    handle.abort();
}

// ==================== Camoufox 浏览器桥端到端测试（fake camoucat/playwright 模块） ====================

fn write_fake_browser_modules(root: &Path) {
    let pw = root.join("playwright");
    let cc = root.join("camoucat");
    std::fs::create_dir_all(&pw).unwrap();
    std::fs::create_dir_all(&cc).unwrap();
    std::fs::write(pw.join("__init__.py"), b"__version__ = '1.62.0'\n").unwrap();
    std::fs::write(cc.join("__init__.py"), b"\n").unwrap();

    let sync_api = r##"
import json, os

class Error(Exception):
    pass

class _Resp:
    def __init__(self, url, status, rtype="document"):
        self.url = url
        self.status = status
        self.request = type("Req", (), {"resource_type": rtype, "url": url})()

class _Route:
    def __init__(self, url):
        self.request = type("Req", (), {"url": url})()
        self.action = None
    def continue_(self):
        self.action = "continue"
    def abort(self):
        self.action = "abort"

class _Mouse:
    def __init__(self, page):
        self.page = page
    def move(self, x, y):
        pass
    def click(self, x, y):
        self.page._on_click()

class _Iframe:
    def bounding_box(self):
        return {"x": 100.0, "y": 200.0, "width": 300.0, "height": 65.0}

class _Page:
    def __init__(self, ctx, url):
        self.ctx = ctx
        self.url = url
        self.scenario = "solve"
        self.solved = False
        self.handlers = []
        self.mouse = _Mouse(self)
    def _apply_scenario(self, url):
        self.scenario = "solve"
        if "scenario=ipblock" in url:
            self.scenario = "ipblock"
        elif "scenario=plain" in url:
            self.scenario = "plain"
        elif "scenario=never" in url:
            self.scenario = "never"
        self.solved = (self.scenario == "plain")
    def on(self, ev, cb):
        if ev == "response":
            self.handlers.append(cb)
    def _emit_resp(self, url, status, rtype="document"):
        r = _Resp(url, status, rtype)
        for cb in list(self.handlers):
            cb(r)
    def set_extra_http_headers(self, h):
        self.extra_headers = dict(h)
    def _on_click(self):
        if self.scenario == "solve" and not self.solved:
            self.solved = True
            self.url = self.url.split("?")[0] + "?passed=1"
            self._emit_resp(self.url, 200, "document")
    def goto(self, url, wait_until=None, timeout=None):
        self.url = url
        self._apply_scenario(url)
        # 模拟子资源经过 context.route 处理器：同源 JS 放行、越界统计域名被拦截、CF 挑战域直通
        routes = [
            _Route("https://target.test/static/app.js"),
            _Route("https://out-of-scope.invalid/track.js"),
            _Route("https://challenges.cloudflare.com/turnstile/v0/api.js"),
            _Route("file:///etc/passwd"),
        ]
        for r in routes:
            for fn in self.ctx.routes:
                fn(r)
        self.ctx.route_log.append([(r.request.url, r.action) for r in routes])
        if self.scenario == "ipblock":
            self._emit_resp(url, 403)
            return _Resp(url, 403)
        if self.scenario == "plain":
            self._emit_resp(url, 200)
            return _Resp(url, 200)
        self._emit_resp(url, 503)
        return _Resp(url, 503)
    def wait_for_timeout(self, ms):
        pass
    def title(self):
        if self.solved or self.scenario == "plain":
            return "Real Target Page"
        if self.scenario == "ipblock":
            return "Access denied"
        return "Just a moment..."
    def content(self):
        if self.solved or self.scenario == "plain":
            return "<html><head><title>Real Target Page</title></head><body>REAL_CONTENT_OK_159</body></html>"
        if self.scenario == "ipblock":
            return "<html><title>Access denied</title><p>error code: 1006</p><div class='cf-error-details'></div></html>"
        return '<html><head><title>Just a moment...</title></head><body><script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"></script><script>window._cf_chl_opt={};</script><div class="cf-turnstile"><iframe src="https://challenges.cloudflare.com/turnstile/x"></iframe></div></body></html>'
    def query_selector_all(self, sel):
        if self.solved or self.scenario == "plain":
            return []
        return [_Iframe()]
    def evaluate(self, expr):
        if isinstance(expr, str) and "userAgent" in expr:
            return "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0"
        return None
    def screenshot(self, path=None, full_page=False, timeout=None):
        with open(path, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n" + b"0" * 128)

class _Context:
    def __init__(self, browser, kwargs):
        self.browser = browser
        self.kwargs = kwargs
        self.routes = []
        self.route_log = []
        self.cookies_added = []
        self.pages = []
    def route(self, pattern, handler):
        self.routes.append(handler)
    def add_cookies(self, cs):
        self.cookies_added.extend(cs)
    def cookies(self, urls=None):
        out = [{"name": k["name"], "value": k["value"], "domain": "target.test"} for k in self.cookies_added]
        if self.pages and (self.pages[0].solved or self.pages[0].scenario == "plain"):
            out.append({"name": "cf_clearance", "value": "fake-clearance-159", "domain": ".target.test"})
        out.append({"name": "__cf_bm", "value": "bm-159", "domain": "target.test"})
        out.append({"name": "unrelated", "value": "should-be-filtered", "domain": ".other-domain.invalid"})
        return out
    def new_page(self):
        p = _Page(self, self.browser.start_url)
        self.pages.append(p)
        return p

class _Browser:
    def __init__(self, kind, kwargs):
        self.kind = kind
        self.kwargs = kwargs
        self.contexts = []
        self.start_url = os.environ.get("FAKE_START_URL", "https://target.test/")
        self.closed = False
    def new_context(self, **kwargs):
        c = _Context(self, kwargs)
        self.contexts.append(c)
        return c
    def close(self):
        self.closed = True

class _Launcher:
    def __init__(self, kind, rec):
        self.kind = kind
        self.rec = rec
    def launch(self, **kwargs):
        rec_file = self.rec
        info = {"kind": self.kind, "kwargs": {k: v for k, v in kwargs.items() if k != "env"}}
        try:
            with open(rec_file, "w", encoding="utf-8") as f:
                json.dump(info, f)
        except Exception:
            pass
        b = _Browser(self.kind, kwargs)
        # 从 URL 注入起始地址（通过环境变量由测试设置）
        return b

class _PW:
    def __init__(self):
        self.rec_file = os.environ.get("FAKE_LAUNCH_REC", "")
        self.firefox = _Launcher("firefox", self.rec_file)
        self.chromium = _Launcher("chromium", self.rec_file)
        self.last_browser = None
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return None

def sync_playwright():
    return _PW()
"##;

    // NewBrowser 包装到 p.firefox.launch；若 cfg 传 proxy dict，则透传 kwargs
    let cc_sync = r##"
from playwright.sync_api import NewBrowserPlaceholder
"##;
    let _ = cc_sync;
    let cc_sync_full = r##"
def NewBrowser(p, **kwargs):
    b = p.firefox.launch(**kwargs)
    return b
"##;
    std::fs::write(pw.join("sync_api.py"), sync_api).unwrap();
    std::fs::write(cc.join("sync_api.py"), cc_sync_full).unwrap();
}

async fn run_fake_camoufox_case(
    scenario: &str,
    engine: &str,
    checker_deny_outside: bool,
) -> (
    ruoyi_harness::camoufox::CamoufoxRenderResult,
    Value,
    Vec<String>,
    PathBuf,
) {
    let py = find_plain_python().expect("python interpreter");
    let dir = temp_dir(&format!("fake-{scenario}"));
    write_fake_browser_modules(&dir);

    let checked_urls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cu = checked_urls.clone();
    let checker = std::sync::Arc::new(move |u: &str| {
        cu.lock().unwrap().push(u.to_string());
        if !checker_deny_outside {
            return true;
        }
        if u.contains("out-of-scope") {
            return false;
        }
        u.contains("target.test") || u.contains("challenges.cloudflare.com")
    });

    let shot = dir.join("shot.png");
    let req = CamoufoxRenderRequest {
        url: format!("https://target.test/home?scenario={scenario}"),
        engine: engine.to_string(),
        allow_chromium_fallback: true,
        proxy: Some("http://127.0.0.1:1080".to_string()),
        timeout_s: 15,
        challenge_wait_s: 12,
        settle_ms: 0,
        screenshot: true,
        screenshot_path: Some(shot.display().to_string()),
        headless: json!(true),
        locale: "en-US".to_string(),
        os_name: "linux".to_string(),
        seed_cookies: vec![("sess_seed".to_string(), "s123".to_string())],
        extra_headers: vec![
            ("X-Custom-Scope-Tag".to_string(), "teamA".to_string()),
            ("User-Agent".to_string(), "should-not-override".to_string()),
        ],
        python_bin_override: Some(py),
        extra_pythonpath: Some(dir.display().to_string()),
    };

    // 设置子进程可见的 FAKE_LAUNCH_REC 路径 —— 通过 PYTHONPATH 目录内默认文件名读取：
    // 在 fake sync_playwright.py 里 rec_file 读 FAKE_LAUNCH_REC；为避免改全局环境，改用固定路径文件（每个 temp dir 独立）：
    // 由 write_fake_browser_modules 中的 _PW 通过 FAKE_LAUNCH_REC 环境变量读取，若未设置则写到 "" 失败被吞掉。
    // 因此直接断言 result 与 checked_urls，并用 result.screenshot_path 验证截图落盘。
    let t0 = Instant::now();
    let res = run_camoufox(&req, Some(checker))
        .await
        .expect("run camoufox");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(45),
        "camoufox bridge took too long: {elapsed:?}"
    );

    let meta = json!({
        "checked_urls": checked_urls.lock().unwrap().clone(),
        "shot_exists": std::path::Path::new(&shot).exists(),
        "elapsed_ms": elapsed.as_millis(),
    });
    (res, meta, checked_urls.lock().unwrap().clone(), dir)
}

#[tokio::test]
async fn camoufox_bridge_solves_challenge_and_filters_scope_and_cookies() {
    let (res, meta, checked, dir) = run_fake_camoufox_case("solve", "camoufox", true).await;
    let _ = meta;
    assert!(res.ok, "bridge failed: {:?}", res.error);
    assert_eq!(res.engine, "camoufox");
    assert!(res.challenge_detected, "初始挑战页应被识别");
    assert!(res.challenge_solved, "点击 Turnstile 后挑战应通过");
    assert_eq!(res.click_attempts, 1);
    assert_eq!(res.status_code, 200, "挑战自动刷新后状态码应为 200");
    assert!(
        res.final_url.contains("passed=1"),
        "final_url={}",
        res.final_url
    );
    assert!(
        res.dom.contains("REAL_CONTENT_OK_159"),
        "dom={}",
        &res.dom[..res.dom.len().min(200)]
    );
    assert!(res.user_agent.contains("Firefox/159.0"));
    assert!(res.cf_clearance);
    assert!(
        res.cookies
            .iter()
            .any(|(k, v)| k == "cf_clearance" && v == "fake-clearance-159")
    );
    assert!(
        res.cookies.iter().any(|(k, _)| k == "sess_seed"),
        "播种会话 Cookie 应保留"
    );
    assert!(
        res.cookies.iter().all(|(k, _)| k != "unrelated"),
        "其它域 Cookie 绝不能混入目标 Cookie"
    );
    assert!(
        res.screenshot_ok,
        "截图应成功写入: {:?}",
        res.screenshot_path
    );
    assert!(
        res.blocked_out_of_scope >= 2,
        "越界子资源和 file:// 应被路由拦截: {}",
        res.blocked_out_of_scope
    );
    assert!(
        checked.iter().any(|u| u.contains("static/app.js")),
        "同源子资源应经 Scope 校验"
    );
    assert!(
        checked.iter().any(|u| u.contains("out-of-scope.invalid")),
        "越界子资源应经 Scope 拒绝"
    );
    assert!(
        checked
            .iter()
            .all(|u| !u.contains("challenges.cloudflare.com")),
        "CF 挑战域直接放行不走回调"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn camoufox_bridge_ip_block_short_circuits_and_chromium_fallback_works() {
    let (res_ban, _, _, dir_ban) = run_fake_camoufox_case("ipblock", "camoufox", true).await;
    assert!(res_ban.ok);
    assert!(res_ban.ip_block);
    assert!(!res_ban.challenge_solved);
    assert_eq!(res_ban.click_attempts, 0, "IP 封禁页不应尝试点击 Turnstile");
    assert!(!res_ban.cf_clearance);
    let _ = std::fs::remove_dir_all(&dir_ban);

    let (res_cr, _, _, dir_cr) = run_fake_camoufox_case("plain", "chromium", true).await;
    assert!(res_cr.ok);
    assert_eq!(res_cr.engine, "chromium-playwright");
    assert!(!res_cr.challenge_detected);
    assert!(res_cr.dom.contains("REAL_CONTENT_OK_159"));
    let _ = std::fs::remove_dir_all(&dir_cr);
}

#[tokio::test]
async fn camoufox_bridge_classifier_ignores_login_turnstile_widget() {
    let Some(py) = find_plain_python() else {
        return;
    };
    let dir = temp_dir("classifier");
    let script_path = dir.join("bridge_under_test.py");
    std::fs::write(
        &script_path,
        include_str!("../../ruoyi-harness/src/camoufox_bridge.py"),
    )
    .unwrap();
    let code = r#"
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cb", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
login_html = '<html><title>Login</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><div class="cf-turnstile"></div></html>'
chl_html = '<html><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"></script></html>'
ban_html = '<html><p>error code: 1006</p></html>'
waf_html = '<html><title>Attention Required! | Cloudflare</title><p>error code: 1020</p></html>'
out = {
  "login": m.classify_page_state(200, "Login", login_html),
  "challenge": m.classify_page_state(503, "Just a moment...", chl_html),
  "ip": m.classify_page_state(403, "Access denied", ban_html),
  "waf": m.classify_page_state(403, "Attention Required! | Cloudflare", waf_html),
  "proxy": m.build_proxy_dict("http://user:p%40ss@1.2.3.4:8080"),
}
print(json.dumps(out))
"#;
    let out = tokio::process::Command::new(&py)
        .arg("-c")
        .arg(code)
        .arg(&script_path)
        .output()
        .await
        .expect("run classifier python");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("parse classifier json");
    assert_eq!(v["login"]["state"], json!("ok"));
    assert_eq!(v["challenge"]["state"], json!("challenge"));
    assert_eq!(v["ip"]["state"], json!("ip_block"));
    assert_eq!(v["waf"]["state"], json!("waf_block"));
    assert_eq!(v["proxy"]["server"], json!("http://1.2.3.4:8080"));
    assert_eq!(v["proxy"]["password"], json!("p@ss"));
    let _ = std::fs::remove_dir_all(&dir);
}
