//! Cloudflare JS/Managed/Turnstile 挑战综合治理与浏览器会话协同。
//!
//! 针对「经常性被 Cloudflare JS 挑战页拦截」的四层根因做端到端处理：
//! 1. **出口 IP 不稳定/信誉差**：ProxyCat 本地端口按连接在多上游出口间做负载分摊，导致同一任务连续请求
//!    换出口 IP，`cf_clearance`/`__cf_bm`（绑定出口 IP）随之失效。这里从 ProxyCat 面板 `/api/status`
//!    （或显式 `biz_proxy` 代理池）解析真实上游出口 URL，按目标 host 固定同一个上游出口，遇到 IP 封禁
//!    或持续挑战才在池内轮换。全程保持代理出口（`strict_proxy` 开启时绝不直连泄露真实 IP）。
//! 2. **UA 与 TLS/JA4 不一致**：reqwest/rustls 套 Safari UA、桌面 Chrome 套 iPhone UA、扫描器 Go 栈套浏览器 UA
//!    都会被 Cloudflare 交叉校验直接判为机器人。这里统一走 `curl_cffi` 多档案真 TLS 栈（Safari/Chrome/Firefox
//!    各自原生 UA、Client Hints、Sec-Fetch、HTTP/2 SETTINGS 与头序），桥故障绝不回退成 rustls 冒充浏览器。
//! 3. **无 Cookie 会话延续**：Cloudflare 下发的 `__cf_bm` 等风控 Cookie 原先只有显式 `session` 才保存。
//!    这里用进程内按源隔离的 Clearance 保险库自动承接与续期（不写库、不污染命名会话）。
//! 4. **真浏览器环境与协同**：`browser_render` 与自动挑战升级改用 Camoufox（C++ 层指纹伪造、Juggler 驱动无 CDP
//!    webdriver 特征、拟人鼠标、关闭遥测），解出 `cf_clearance` 后连同精确 UA 与匹配的 `curl_cffi` Firefox/Chrome
//!    TLS 档案一起交给 `http_request` 桥重放原请求（同出口 IP + 同 UA + 同 Cookie + 同 TLS 族 → clearance 直接生效）。

use ruoyi_harness::camoufox::{
    CamoufoxRenderRequest, CamoufoxRenderResult, ScopeCheckFn, run_camoufox,
};
use ruoyi_harness::http::{
    AdaptiveHttpOptions, HttpReceipt, HttpRequestSpec, clearance_vault_get, clearance_vault_record,
    clearance_vault_remove_cookie, cookie_header, merge_named_cookies, parse_cookie_pairs,
    send_http_adaptive,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct CfBypassSettings {
    pub enabled: bool,
    pub auto_browser: bool,
    pub browser_engine: String,
    pub headless: Value,
    pub max_profile_attempts: usize,
    pub max_proxy_rotations: u32,
    pub challenge_wait_s: u64,
    pub proxy_pin: bool,
    pub profiles: Vec<String>,
}

impl CfBypassSettings {
    pub fn from_state(state: &AppState) -> Self {
        let s = state.settings.lock();
        let get_str = |k: &str, def: &str| {
            s.get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| def.to_string())
        };
        let bool_of = |k: &str, def: bool| {
            s.get(k)
                .map(|v| {
                    let t = v.trim();
                    !(t == "false" || t == "0" || t.eq_ignore_ascii_case("off") || t == "否")
                })
                .unwrap_or(def)
        };
        let num_of = |k: &str, def: i64, lo: i64, hi: i64| {
            s.get(k)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(def)
                .clamp(lo, hi)
        };
        let profiles_raw = get_str(
            "biz.cf_bypass.profiles",
            "safari270_ios,chrome142,firefox155",
        );
        let profiles: Vec<String> = profiles_raw
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .take(4)
            .collect();
        let headless_mode = get_str("biz.cf_bypass.headless_mode", "true");
        let headless = match headless_mode.as_str() {
            "false" | "headed" => json!(false),
            "virtual" => json!("virtual"),
            _ => json!(true),
        };
        Self {
            enabled: bool_of("biz.cf_bypass.enabled", true),
            auto_browser: bool_of("biz.cf_bypass.auto_browser", true),
            browser_engine: get_str("biz.cf_bypass.browser_engine", "camoufox"),
            headless,
            max_profile_attempts: num_of("biz.cf_bypass.max_profile_attempts", 3, 1, 4) as usize,
            max_proxy_rotations: num_of("biz.cf_bypass.max_proxy_rotations", 2, 0, 5) as u32,
            challenge_wait_s: num_of("biz.cf_bypass.challenge_wait_s", 25, 5, 60) as u64,
            proxy_pin: bool_of("biz.cf_bypass.proxy_pin", true),
            profiles: if profiles.is_empty() {
                vec![
                    "safari270_ios".into(),
                    "chrome142".into(),
                    "firefox155".into(),
                ]
            } else {
                profiles
            },
        }
    }
}

fn fnv1a64(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn percent_encode_q(v: &str) -> String {
    let mut out = String::new();
    for b in v.as_bytes() {
        let ok = b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~');
        if ok {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn proxy_cfg_value(config: &str, key: &str) -> Option<String> {
    let mut in_server = false;
    for line in config.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            in_server = t.eq_ignore_ascii_case("[Server]");
            continue;
        }
        if !in_server || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn proxycat_local_port() -> u16 {
    std::env::var("PROXYCAT_LOCAL_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(1080)
}

fn proxycat_panel_port() -> u16 {
    std::env::var("PROXYCAT_PANEL_PORT")
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(5001)
}

fn is_local_proxy_url(base_proxy: Option<&str>) -> bool {
    let Some(p) = base_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let lower = p.to_ascii_lowercase();
    let is_loop = lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("socks5://127.0.0.1:")
        || lower.starts_with("socks5://localhost:");
    if !is_loop {
        return false;
    }
    // 端口等于 ProxyCat 监听端口（默认 1080），或本机存在 ProxyCat 进程标记
    let default_port = format!(":{}", proxycat_local_port());
    if lower.contains(&default_port) {
        return true;
    }
    std::path::Path::new("/tmp/proxycat.pid").exists()
}

fn proxycat_panel_and_token() -> Option<(String, String)> {
    let panel = format!("http://127.0.0.1:{}", proxycat_panel_port());
    if let Ok(t) = std::env::var("PROXYCAT_TOKEN") {
        if !t.trim().is_empty() {
            return Some((panel, t.trim().to_string()));
        }
    }
    let ini = std::fs::read_to_string("/opt/proxycat/config/config.ini").ok()?;
    let tok = proxy_cfg_value(&ini, "token")?;
    if tok.is_empty() {
        return None;
    }
    Some((panel, tok))
}

/// 从 ProxyCat `/api/status` JSON 中提取当前在用的上游出口 URL（剔除脱敏掩码、优先健康非 suspect 出口）。
pub fn parse_active_proxy_urls(v: &Value) -> Vec<String> {
    let arr = v
        .get("active_proxies")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default();
    let clean_item = |it: &Value| -> Option<(bool, i64, i64, String)> {
        let url = it.get("url")?.as_str()?.trim().to_string();
        let ul = url.to_ascii_lowercase();
        if !(ul.starts_with("http://") || ul.starts_with("https://") || ul.starts_with("socks5://"))
        {
            return None;
        }
        if url.contains("***") || url.contains("...") {
            return None;
        }
        let suspect = it.get("suspect").and_then(|x| x.as_bool()).unwrap_or(false);
        let failures = it.get("failures").and_then(|x| x.as_i64()).unwrap_or(0);
        let active = it.get("active").and_then(|x| x.as_i64()).unwrap_or(0);
        Some((suspect, failures, active, url))
    };
    let mut rows: Vec<_> = arr.iter().filter_map(clean_item).collect();
    let non_suspect: Vec<_> = rows.iter().filter(|r| !r.0).cloned().collect();
    if !non_suspect.is_empty() {
        rows = non_suspect;
    }
    rows.sort_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)).then(a.3.cmp(&b.3)));
    let mut out = Vec::new();
    for (_, _, _, url) in rows {
        if !out.contains(&url) {
            out.push(url);
        }
    }
    out
}

/// 直接从指定 ProxyCat 面板拉取活动上游出口（不经过任何代理、短超时，可独立测试）。
pub async fn fetch_proxycat_exit_urls(panel_base: &str, token: &str) -> Vec<String> {
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(2500))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let url = format!(
        "{}/api/status?token={}",
        panel_base.trim_end_matches('/'),
        percent_encode_q(token)
    );
    let Ok(resp) = client.get(&url).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(v) = resp.json::<Value>().await else {
        return Vec::new();
    };
    parse_active_proxy_urls(&v)
}

static EXIT_CACHE: OnceLock<Mutex<(Vec<String>, u64)>> = OnceLock::new();

fn epoch_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

async fn proxycat_exit_urls_cached() -> Vec<String> {
    let now = epoch_ms();
    let cache = EXIT_CACHE.get_or_init(|| Mutex::new((Vec::new(), 0)));
    if let Ok(g) = cache.lock() {
        if !g.0.is_empty() && now < g.1 {
            return g.0.clone();
        }
    }
    if let Some((panel, token)) = proxycat_panel_and_token() {
        let urls = fetch_proxycat_exit_urls(&panel, &token).await;
        if !urls.is_empty() {
            if let Ok(mut g) = cache.lock() {
                *g = (urls.clone(), now + 20_000);
            }
            return urls;
        }
    }
    Vec::new()
}

/// 候选上游出口列表：优先显式 `biz_proxy` 启用池，其次 ProxyCat 当前活动上游出口。
pub async fn candidate_exit_proxies(
    state: &AppState,
    base_proxy: Option<&str>,
    cfg: &CfBypassSettings,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(rows) = state.db.query_json(
        "SELECT url FROM biz_proxy WHERE enabled = 1 ORDER BY latency_ms ASC, proxy_id ASC LIMIT 64",
        &[],
    ) {
        for r in rows {
            if let Some(u) = r.get("url").and_then(|x| x.as_str()).map(str::trim) {
                if !u.is_empty() && !out.iter().any(|x| x == u) {
                    out.push(u.to_string());
                }
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    if cfg.proxy_pin && is_local_proxy_url(base_proxy) {
        let urls = proxycat_exit_urls_cached().await;
        if !urls.is_empty() {
            return urls;
        }
    }
    if let Some(b) = base_proxy.map(str::trim).filter(|s| !s.is_empty()) {
        return vec![b.to_string()];
    }
    Vec::new()
}

struct PinEntry {
    proxy: String,
    bad: Vec<String>,
    expires_at_ms: u64,
}

fn pin_map() -> &'static Mutex<HashMap<String, PinEntry>> {
    static MAP: OnceLock<Mutex<HashMap<String, PinEntry>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

const PIN_TTL_MS: u64 = 8 * 60 * 1000;

fn pin_host_of(url: &str) -> Option<String> {
    let u = reqwest::Url::parse(url).ok()?;
    u.host_str().map(|s| s.to_ascii_lowercase())
}

/// 按目标 host 固定同一个上游代理出口（同一站点的 HTTP 请求与浏览器共享出口 IP，使 clearance 绑定有效）。
pub async fn effective_proxy_for(
    state: &AppState,
    url: &str,
    base_proxy: Option<&str>,
    cfg: &CfBypassSettings,
) -> Option<String> {
    let cands = candidate_exit_proxies(state, base_proxy, cfg).await;
    if cands.is_empty() {
        return base_proxy.map(|s| s.to_string());
    }
    if !cfg.proxy_pin || !is_local_proxy_url(base_proxy) {
        // 非 ProxyCat 本地中转（如显式 biz_proxy 单出口/固定出口）：仍按 host 在池中稳定挑选，避免乱跳
        if !cfg.proxy_pin || cands.len() <= 1 {
            return base_proxy
                .map(|s| s.to_string())
                .or_else(|| cands.first().cloned());
        }
    }
    let Some(host) = pin_host_of(url) else {
        return base_proxy.map(|s| s.to_string());
    };
    let now = epoch_ms();
    if let Ok(mut m) = pin_map().lock() {
        if let Some(entry) = m.get(&host) {
            if entry.expires_at_ms > now {
                return Some(entry.proxy.clone());
            }
        }
        let idx = (fnv1a64(&host) as usize) % cands.len();
        let chosen = cands[idx].clone();
        m.insert(
            host,
            PinEntry {
                proxy: chosen.clone(),
                bad: Vec::new(),
                expires_at_ms: now + PIN_TTL_MS,
            },
        );
        return Some(chosen);
    }
    base_proxy.map(|s| s.to_string())
}

/// 在可用出口池内轮换到当前目标尚未失败的其它上游出口；无备选时返回 None。
pub async fn rotate_proxy_for(
    state: &AppState,
    url: &str,
    base_proxy: Option<&str>,
    cfg: &CfBypassSettings,
) -> Option<String> {
    let cands = candidate_exit_proxies(state, base_proxy, cfg).await;
    if cands.len() <= 1 {
        return None;
    }
    let host = pin_host_of(url)?;
    let now = epoch_ms();
    if let Ok(mut m) = pin_map().lock() {
        let cur = m.get(&host).map(|e| e.proxy.clone()).unwrap_or_default();
        let old_bad = m.get(&host).map(|e| e.bad.clone()).unwrap_or_default();
        let mut bad = old_bad;
        bad.push(cur.clone());
        let cur_idx = cands
            .iter()
            .position(|c| *c == cur)
            .unwrap_or(cands.len() - 1);
        let mut chosen: Option<String> = None;
        for step in 1..=cands.len() {
            let idx = (cur_idx + step) % cands.len();
            if !bad.iter().any(|b| *b == cands[idx]) {
                chosen = Some(cands[idx].clone());
                break;
            }
        }
        // 全部试过一轮仍被封 → 清空 bad 列表继续轮换
        if chosen.is_none() {
            chosen = Some(cands[(cur_idx + 1) % cands.len()].clone());
            bad.clear();
        }
        let chosen = chosen.unwrap_or_else(|| cands[0].clone());
        m.insert(
            host,
            PinEntry {
                proxy: chosen.clone(),
                bad,
                expires_at_ms: now + PIN_TTL_MS,
            },
        );
        return Some(chosen);
    }
    None
}

/// 根据浏览器回报的精确 UA 选择 TLS 兼容的 curl_cffi 档案（Camoufox Firefox 159 → firefox155 NSS 同代 JA4）。
pub fn tls_profile_for_browser_ua(ua: &str) -> (String, Option<String>) {
    let u = ua.trim();
    if u.is_empty() {
        return ("safari270_ios".to_string(), None);
    }
    if let Some(pos) = u.find("Firefox/") {
        let maj: String = u[pos + 8..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let n = maj.parse::<u32>().unwrap_or(159);
        let prof = if n >= 154 { "firefox155" } else { "firefox147" };
        return (prof.to_string(), Some(u.to_string()));
    }
    if let Some(pos) = u.find("Chrome/") {
        let maj: String = u[pos + 7..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        let n = maj.parse::<u32>().unwrap_or(142);
        let prof = if n >= 146 {
            "chrome146"
        } else if n >= 136 {
            "chrome136"
        } else {
            "chrome142"
        };
        return (prof.to_string(), Some(u.to_string()));
    }
    ("safari270_ios".to_string(), Some(u.to_string()))
}

pub struct TargetHttpContext {
    pub task_id: i64,
    pub actor: String,
    pub session: String,
    pub allow_browser_solve: bool,
}

pub struct TargetHttpOutcome {
    pub receipt: HttpReceipt,
    pub challenge: Option<String>,
    pub profiles_tried: Vec<String>,
    pub proxy_used: Option<String>,
    pub proxy_rotations: u32,
    pub browser_used: bool,
    pub browser_solved: bool,
    pub delivered_by: String,
    pub harvested_cf_clearance: bool,
    pub browser_engine: Option<String>,
    pub egress_fallback_used: bool,
    pub egress_fallback_reason: Option<String>,
    pub notes: Vec<String>,
}

impl TargetHttpOutcome {
    pub fn cf_bypass_json(&self) -> Value {
        if !self.browser_used
            && self.proxy_rotations == 0
            && self.profiles_tried.len() <= 1
            && self.notes.is_empty()
        {
            return Value::Null;
        }
        json!({
            "challenge": self.challenge,
            "profilesTried": self.profiles_tried,
            "proxyRotations": self.proxy_rotations,
            "browserUsed": self.browser_used,
            "browserSolved": self.browser_solved,
            "browserEngine": self.browser_engine,
            "deliveredBy": self.delivered_by,
            "cfClearanceHarvested": self.harvested_cf_clearance,
            "notes": self.notes,
        })
    }
}

fn merge_session_jar(state: &AppState, task_id: i64, session: &str, pairs: &[(String, String)]) {
    if session.is_empty() || pairs.is_empty() {
        return;
    }
    let mut jar = crate::routes::tools::load_cookies(state, task_id, session);
    merge_named_cookies(&mut jar, pairs);
    crate::routes::tools::save_cookies(state, task_id, session, &jar);
}

fn sc_strings_to_pairs(list: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for sc in list {
        if let Some(p) = sc.split(';').next() {
            if let Some((k, v)) = p.split_once('=') {
                if !k.trim().is_empty() {
                    out.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
        }
    }
    out
}

fn scope_checker_for(state: &AppState, task_id: i64) -> ScopeCheckFn {
    let st = state.clone();
    std::sync::Arc::new(move |u: &str| crate::routes::tools::scope_guard(&st, task_id, u).is_ok())
}

pub type BrowserSolverFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<CamoufoxRenderResult, String>> + Send>,
>;
pub type BrowserRunnerHook = std::sync::Arc<
    dyn Fn(CamoufoxRenderRequest, ScopeCheckFn) -> BrowserSolverFuture + Send + Sync,
>;

static BROWSER_RUNNER_HOOK: OnceLock<std::sync::RwLock<Option<BrowserRunnerHook>>> =
    OnceLock::new();

/// 自定义浏览器执行器注入（默认 None 走内置 Camoufox/Chromium 桥；测试或外接浏览器集群可通过此钩子替换）。
pub fn set_cf_browser_runner_hook(hook: Option<BrowserRunnerHook>) {
    let lock = BROWSER_RUNNER_HOOK.get_or_init(|| std::sync::RwLock::new(None));
    if let Ok(mut g) = lock.write() {
        *g = hook;
    }
}

async fn invoke_browser(
    req: &CamoufoxRenderRequest,
    checker: ScopeCheckFn,
) -> Result<CamoufoxRenderResult, String> {
    let f = BROWSER_RUNNER_HOOK
        .get()
        .and_then(|l| l.read().ok().and_then(|g| g.clone()));
    if let Some(h) = f {
        return h(req.clone(), checker).await;
    }
    run_camoufox(req, Some(checker)).await
}

fn browser_req_from_base(
    url: &str,
    proxy: Option<String>,
    cfg: &CfBypassSettings,
) -> CamoufoxRenderRequest {
    CamoufoxRenderRequest {
        url: url.to_string(),
        engine: "camoufox".to_string(),
        allow_chromium_fallback: false,
        proxy,
        timeout_s: 35,
        challenge_wait_s: cfg.challenge_wait_s,
        settle_ms: 1200,
        screenshot: false,
        screenshot_path: None,
        headless: cfg.headless.clone(),
        locale: "en-US".to_string(),
        os_name: ruoyi_harness::camoufox::host_os_key().to_string(),
        seed_cookies: Vec::new(),
        extra_headers: Vec::new(),
        python_bin_override: None,
        extra_pythonpath: None,
    }
}

/// 统一的目标 HTTP 发送入口：多档案自适应 + 按源 Clearance 保险库 + 出口固定/轮换 + Camoufox 自动解挑战回填。
pub async fn send_target_http(
    state: &AppState,
    spec: &HttpRequestSpec,
    cookie_header_val: Option<&str>,
    ctx: &TargetHttpContext,
) -> Result<TargetHttpOutcome, String> {
    let cfg = CfBypassSettings::from_state(state);
    let base_proxy = crate::routes::tools::pick_proxy(state).map_err(|e| e.msg)?;
    let allow_direct_fallback = !crate::routes::tools::strict_proxy_enabled(state);

    if !cfg.enabled {
        let opts = AdaptiveHttpOptions {
            enabled: false,
            allow_direct_fallback,
            ..Default::default()
        };
        let r = send_http_adaptive(spec, cookie_header_val, base_proxy.as_deref(), &opts).await?;
        let sc_pairs = sc_strings_to_pairs(&r.receipt.set_cookies);
        merge_session_jar(state, ctx.task_id, &ctx.session, &sc_pairs);
        return Ok(TargetHttpOutcome {
            receipt: r.receipt,
            challenge: r.challenge,
            profiles_tried: r.profiles_tried,
            proxy_used: r.proxy_used,
            proxy_rotations: 0,
            browser_used: false,
            browser_solved: false,
            delivered_by: "bridge".to_string(),
            harvested_cf_clearance: false,
            browser_engine: None,
            egress_fallback_used: r.egress_fallback_reason.is_some(),
            egress_fallback_reason: r.egress_fallback_reason,
            notes: Vec::new(),
        });
    }

    let mut pinned_proxy = effective_proxy_for(state, &spec.url, base_proxy.as_deref(), &cfg).await;
    let mut notes: Vec<String> = Vec::new();
    let mut profiles_tried: Vec<String> = Vec::new();
    let mut proxy_rotations: u32 = 0;
    let mut browser_used = false;
    let mut browser_solved = false;
    let mut browser_engine: Option<String> = None;
    let mut harvested_cf_clearance = false;
    let mut browser_launches: u32 = 0;
    let mut egress_fallback_used = false;
    let mut egress_fallback_reason: Option<String> = None;

    let caller_cookie_pairs: Vec<(String, String)> = cookie_header_val
        .map(parse_cookie_pairs)
        .unwrap_or_default();

    let max_rot = cfg.max_proxy_rotations;
    for round in 0..=max_rot {
        let ad_opts = AdaptiveHttpOptions {
            enabled: true,
            allow_direct_fallback,
            profiles: cfg.profiles.clone(),
            max_profile_attempts: cfg.max_profile_attempts,
        };
        let res =
            send_http_adaptive(spec, cookie_header_val, pinned_proxy.as_deref(), &ad_opts).await?;
        for s in &res.profiles_tried {
            if !profiles_tried.contains(s) {
                profiles_tried.push(s.clone());
            }
        }
        if res.egress_fallback_reason.is_some() {
            egress_fallback_used = true;
            if egress_fallback_reason.is_none() {
                egress_fallback_reason = res.egress_fallback_reason.clone();
            }
        }

        if res.challenge.is_none() {
            merge_session_jar(
                state,
                ctx.task_id,
                &ctx.session,
                &sc_strings_to_pairs(&res.receipt.set_cookies),
            );
            let ch = res.challenge.clone();
            return Ok(TargetHttpOutcome {
                receipt: res.receipt,
                challenge: ch,
                profiles_tried,
                proxy_used: pinned_proxy,
                proxy_rotations,
                browser_used,
                browser_solved,
                delivered_by: if browser_used {
                    "bridge_after_browser".to_string()
                } else {
                    "bridge".to_string()
                },
                harvested_cf_clearance,
                browser_engine,
                egress_fallback_used,
                egress_fallback_reason,
                notes,
            });
        }

        let ch_kind = res.challenge.clone().unwrap_or_default();
        let challenge_receipt = res.receipt.clone();

        // 交互式挑战：启动一次 Camoufox 浏览器过挑战，收获 Cookie + 精确 UA 并回填桥重放原请求
        let is_interactive = matches!(
            ch_kind.as_str(),
            "managed_challenge" | "js_challenge" | "turnstile" | "tls_ban"
        );
        if is_interactive
            && cfg.auto_browser
            && ctx.allow_browser_solve
            && browser_launches < 2
            && !egress_fallback_used
        {
            browser_launches += 1;
            browser_used = true;
            let mut seed = clearance_vault_get(&spec.url)
                .map(|v| v.cookies)
                .unwrap_or_default();
            merge_named_cookies(&mut seed, &caller_cookie_pairs);
            let mut breq = browser_req_from_base(&spec.url, pinned_proxy.clone(), &cfg);
            breq.seed_cookies = seed;
            breq.extra_headers = spec.headers.clone();

            let checker = scope_checker_for(state, ctx.task_id);
            let mut bres = invoke_browser(&breq, checker.clone()).await;

            // 浏览器代理解析/连接失败且非 strict_proxy 时允许一次直连重试（显式记录 egress_fallback）
            if let Ok(br) = &bres {
                if br.proxy_error && allow_direct_fallback && pinned_proxy.is_some() {
                    let mut breq2 = breq.clone();
                    breq2.proxy = None;
                    let r2 = invoke_browser(&breq2, checker).await;
                    if r2.is_ok() {
                        egress_fallback_used = true;
                        let reason = format!(
                            "Camoufox 经出口代理请求失败，按非严格出口策略直连打开挑战页: {}",
                            br.error.clone().unwrap_or_default()
                        );
                        if egress_fallback_reason.is_none() {
                            egress_fallback_reason = Some(reason.clone());
                        }
                        notes.push("browser_direct_egress_fallback".to_string());
                        bres = r2;
                    }
                }
            }

            match bres {
                Ok(br) => {
                    browser_engine = Some(br.engine.clone());
                    crate::engine::record_activity(
                        state,
                        ctx.task_id,
                        "cf_browser_solve",
                        &ctx.actor,
                        &format!(
                            "Cloudflare {} → {} 浏览器尝试解挑战：solved={} cfClearance={} proxyErr={}",
                            ch_kind,
                            br.engine,
                            br.challenge_solved,
                            br.cf_clearance,
                            br.proxy_error
                        ),
                        json!({
                            "url": &spec.url,
                            "engine": &br.engine,
                            "challengeKind": &ch_kind,
                            "challengeSolved": br.challenge_solved,
                            "cfClearance": br.cf_clearance,
                            "proxyError": br.proxy_error,
                            "clickAttempts": br.click_attempts,
                            "blockedOutOfScope": br.blocked_out_of_scope,
                        }),
                    );

                    if br.proxy_error {
                        notes.push("browser_proxy_error".to_string());
                    }

                    let browser_ok_page = br.ok
                        && !br.challenge_detected
                        && !br.ip_block
                        && br.challenge_kind.as_deref() != Some("waf_block");
                    if !br.cookies.is_empty() {
                        let pairs = br.cookies.clone();
                        if br.cf_clearance || browser_ok_page {
                            let (prof, ua) = tls_profile_for_browser_ua(&br.user_agent);
                            let mut merged = clearance_vault_get(&spec.url)
                                .map(|v| v.cookies)
                                .unwrap_or_default();
                            merge_named_cookies(&mut merged, &pairs);
                            clearance_vault_record(
                                &spec.url,
                                &merged,
                                Some((prof.as_str(), ua.as_deref())),
                            );
                        } else {
                            clearance_vault_record(&spec.url, &pairs, None);
                        }
                        merge_session_jar(state, ctx.task_id, &ctx.session, &pairs);
                    }

                    // 用刚收获的 clearance + 精确 UA + 对应 TLS 档案重放原 HTTP 请求（保持原始 method/body/headers）
                    if browser_ok_page || br.cf_clearance {
                        let replay_opts = AdaptiveHttpOptions {
                            enabled: true,
                            allow_direct_fallback: false, // 必须走同一出口 IP 回放，绝不换 IP 直连
                            profiles: cfg.profiles.clone(),
                            max_profile_attempts: cfg.max_profile_attempts,
                        };
                        if let Ok(rr) = send_http_adaptive(
                            spec,
                            cookie_header_val,
                            pinned_proxy.as_deref(),
                            &replay_opts,
                        )
                        .await
                        {
                            for s in &rr.profiles_tried {
                                if !profiles_tried.contains(s) {
                                    profiles_tried.push(s.clone());
                                }
                            }
                            if rr.challenge.is_none() {
                                browser_solved = true;
                                harvested_cf_clearance = br.cf_clearance;
                                merge_session_jar(
                                    state,
                                    ctx.task_id,
                                    &ctx.session,
                                    &sc_strings_to_pairs(&rr.receipt.set_cookies),
                                );
                                notes.push("clearance_replay_ok".to_string());
                                return Ok(TargetHttpOutcome {
                                    receipt: rr.receipt,
                                    challenge: None,
                                    profiles_tried,
                                    proxy_used: pinned_proxy,
                                    proxy_rotations,
                                    browser_used,
                                    browser_solved,
                                    delivered_by: "bridge_after_browser".to_string(),
                                    harvested_cf_clearance,
                                    browser_engine,
                                    egress_fallback_used,
                                    egress_fallback_reason,
                                    notes,
                                });
                            }
                        }

                        // 浏览器内已成功但桥重放仍被边缘指纹拦（如特定 HTTP/3/会话绑定）：GET/HEAD 直接交付浏览器渲染结果
                        let method_up = spec.method.trim().to_uppercase();
                        if (method_up == "GET" || method_up == "HEAD")
                            && browser_ok_page
                            && !br.dom.trim().is_empty()
                        {
                            let status = if br.status_code > 0 {
                                br.status_code
                            } else {
                                200
                            };
                            let sc_raw: Vec<String> =
                                br.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
                            let body_len = br.dom.len();
                            let body = ruoyi_core::crypto::sha256_hex(br.dom.as_bytes());
                            browser_solved = browser_solved || br.challenge_solved;
                            harvested_cf_clearance = br.cf_clearance || harvested_cf_clearance;
                            notes.push("delivered_from_browser_dom".to_string());
                            return Ok(TargetHttpOutcome {
                                receipt: HttpReceipt {
                                    url: spec.url.clone(),
                                    method: spec.method.clone(),
                                    status_code: status,
                                    headers: vec![(
                                        "content-type".to_string(),
                                        "text/html; charset=utf-8".to_string(),
                                    )],
                                    set_cookies: sc_raw,
                                    body: br.dom,
                                    body_len,
                                    body_sha256: body,
                                    elapsed_ms: br.elapsed_ms,
                                    transport: format!("camoufox:{}", br.engine),
                                },
                                challenge: None,
                                profiles_tried,
                                proxy_used: pinned_proxy,
                                proxy_rotations,
                                browser_used,
                                browser_solved,
                                delivered_by: "browser".to_string(),
                                harvested_cf_clearance,
                                browser_engine,
                                egress_fallback_used,
                                egress_fallback_reason,
                                notes,
                            });
                        }
                    }
                }
                Err(e) => {
                    notes.push(format!(
                        "browser_err: {}",
                        e.chars().take(100).collect::<String>()
                    ));
                }
            }
        }

        // 尚未解决：在池内轮换到另一个上游出口 IP 再试（每次换 IP 前清理旧 IP 的 cf_clearance）
        if round < max_rot && !egress_fallback_used {
            if let Some(next_proxy) =
                rotate_proxy_for(state, &spec.url, base_proxy.as_deref(), &cfg).await
            {
                if pinned_proxy.as_deref() != Some(next_proxy.as_str()) {
                    clearance_vault_remove_cookie(&spec.url, "cf_clearance");
                    pinned_proxy = Some(next_proxy);
                    proxy_rotations += 1;
                    notes.push(format!("proxy_rotated:{round}"));
                    continue;
                }
            }
        }

        // 无法继续轮换：返回最后一次真实回执
        merge_session_jar(
            state,
            ctx.task_id,
            &ctx.session,
            &sc_strings_to_pairs(&challenge_receipt.set_cookies),
        );
        let mut final_profiles = profiles_tried.clone();
        if final_profiles.is_empty() {
            final_profiles.push(format!(
                "{}:{}",
                challenge_receipt.transport, challenge_receipt.status_code
            ));
        }
        return Ok(TargetHttpOutcome {
            receipt: challenge_receipt,
            challenge: Some(ch_kind),
            profiles_tried: final_profiles,
            proxy_used: pinned_proxy,
            proxy_rotations,
            browser_used,
            browser_solved,
            delivered_by: "bridge".to_string(),
            harvested_cf_clearance,
            browser_engine,
            egress_fallback_used,
            egress_fallback_reason,
            notes,
        });
    }

    Err("CF 挑战编排循环异常结束".to_string())
}

pub struct BrowserRenderTaskParams {
    pub task_id: i64,
    pub actor: String,
    pub url: String,
    pub engine: String,
    pub solve_challenge: bool,
    pub screenshot: bool,
    pub shot_path: String,
    pub session: String,
    pub timeout_s: u64,
    pub wait_ms: u64,
    pub seed_cookies: Vec<(String, String)>,
    pub extra_headers: Vec<(String, String)>,
}

/// 共享的 `browser_render` 执行器（Agent 工具与手工 REST 路由共用）：
/// 默认 Camoufox，原生路由级 Scope 拦截，使用与 `http_request` 相同的上游固定出口，自动承接并回写 Cookie。
pub async fn run_browser_render_task(
    state: &AppState,
    params: &BrowserRenderTaskParams,
) -> Result<(CamoufoxRenderResult, Value), String> {
    crate::routes::tools::scope_guard(state, params.task_id, &params.url).map_err(|e| e.msg)?;
    let cfg = CfBypassSettings::from_state(state);
    let base_proxy = crate::routes::tools::pick_proxy(state).map_err(|e| e.msg)?;
    let strict_proxy = crate::routes::tools::strict_proxy_enabled(state);
    let mut proxy = effective_proxy_for(state, &params.url, base_proxy.as_deref(), &cfg).await;

    let settle_ms = if params.wait_ms == 0 {
        1500
    } else {
        params.wait_ms.clamp(500, 8000)
    };
    let timeout_s = params.timeout_s.clamp(15, 90);
    let challenge_wait_s = if params.solve_challenge {
        cfg.challenge_wait_s
    } else {
        0
    };

    let mut req = CamoufoxRenderRequest {
        url: params.url.clone(),
        // 平台硬约束：Agent/REST 浏览器渲染只允许 Camoufox，禁止回退 Chromium 内核
        engine: "camoufox".to_string(),
        allow_chromium_fallback: false,
        proxy: proxy.clone(),
        timeout_s,
        challenge_wait_s,
        settle_ms,
        screenshot: params.screenshot,
        screenshot_path: if params.screenshot {
            Some(params.shot_path.clone())
        } else {
            None
        },
        headless: cfg.headless.clone(),
        locale: "en-US".to_string(),
        os_name: ruoyi_harness::camoufox::host_os_key().to_string(),
        seed_cookies: params.seed_cookies.clone(),
        extra_headers: params.extra_headers.clone(),
        python_bin_override: None,
        extra_pythonpath: None,
    };

    let checker = scope_checker_for(state, params.task_id);
    let mut res = invoke_browser(&req, checker.clone()).await?;
    let mut direct_fallback = false;
    let mut proxy_rotations = 0u32;

    // 代理连接失败（上游节点超时/网关错误，区别于目标站 403/挑战）时，先在候选代理池内轮换到未试过的上游出口重试；
    // strict_proxy 开启时绝不因代理故障自动直连泄露真实出口 IP。
    while res.proxy_error && proxy_rotations < cfg.max_proxy_rotations {
        let Some(next_proxy) =
            rotate_proxy_for(state, &params.url, base_proxy.as_deref(), &cfg).await
        else {
            break;
        };
        if proxy.as_deref() == Some(next_proxy.as_str()) {
            break;
        }
        clearance_vault_remove_cookie(&params.url, "cf_clearance");
        proxy = Some(next_proxy.clone());
        req.proxy = Some(next_proxy);
        proxy_rotations += 1;
        res = invoke_browser(&req, checker.clone()).await?;
    }

    if res.proxy_error && !strict_proxy && proxy.is_some() {
        // 非严格出口策略：池内轮换后代理仍失败才允许直连一次并显式告警（与 http_request 的 egress_fallback 一致）
        req.proxy = None;
        let r2 = invoke_browser(&req, checker).await?;
        if r2.ok || !r2.proxy_error {
            direct_fallback = true;
            let reason = format!(
                "browser_render 出口代理轮换后仍不可用，已绕过代理直连重试（出口 IP 已暴露给目标）：{}",
                res.error.clone().unwrap_or_default()
            );
            crate::routes::tools::record_egress_fallback(
                state,
                params.task_id,
                &params.actor,
                proxy.as_deref(),
                &reason,
            );
            res = r2;
        }
    }

    if res.proxy_error {
        return Err(format!(
            "浏览器经出口代理连接目标失败{}（已尝试代理池轮换 {} 次）: {}",
            if strict_proxy {
                "（strict_proxy 已开启，拒绝直连）"
            } else {
                ""
            },
            proxy_rotations,
            res.error.clone().unwrap_or_default()
        ));
    }

    // 最终落地 URL 必须仍在 Scope 内（路由拦截已 fail-closed，这里用 Rust scope_guard 再复核一次）
    let final_check_url = if res.final_url.trim().is_empty() {
        params.url.clone()
    } else {
        res.final_url.clone()
    };
    crate::routes::tools::scope_guard(state, params.task_id, &final_check_url).map_err(|e| {
        format!(
            "[scope_blocked] 浏览器渲染落地 URL 未通过 Scope 复核（{}），结果不予返回",
            e.msg
        )
    })?;

    // Cookie 与指纹身份写回保险库 + 指定命名会话
    if !res.cookies.is_empty() {
        if res.cf_clearance || (res.ok && !res.challenge_detected && !res.ip_block) {
            let (prof, ua) = tls_profile_for_browser_ua(&res.user_agent);
            let mut merged = clearance_vault_get(&params.url)
                .map(|v| v.cookies)
                .unwrap_or_default();
            merge_named_cookies(&mut merged, &res.cookies);
            clearance_vault_record(&params.url, &merged, Some((prof.as_str(), ua.as_deref())));
        } else {
            clearance_vault_record(&params.url, &res.cookies, None);
        }
        merge_session_jar(state, params.task_id, &params.session, &res.cookies);
    }

    let meta = json!({
        "engine": res.engine,
        "proxyRotations": proxy_rotations,
        "camoufoxFallback": res.camoufox_error.is_some(),
        "camoufoxError": res.camoufox_error,
        "finalUrl": res.final_url,
        "title": res.title,
        "statusCode": res.status_code,
        "cfClearance": res.cf_clearance,
        "challengeDetected": res.challenge_detected,
        "challengeSolved": res.challenge_solved,
        "challengeKind": res.challenge_kind,
        "ipBlock": res.ip_block,
        "clickAttempts": res.click_attempts,
        "blockedOutOfScope": res.blocked_out_of_scope,
        "screenshotOk": res.screenshot_ok,
        "harvestedCookies": res.cookies.len(),
        "ua": res.user_agent,
        "directEgressFallback": direct_fallback,
    });
    Ok((res, meta))
}

/// 手工 REST 接口用于单请求测试 Clearance 保险库命中状态。
pub fn vault_status_for_url(url: &str) -> Value {
    match clearance_vault_get(url) {
        Some(v) => json!({
            "cached": true,
            "profile": v.profile,
            "hasCustomUa": v.ua.is_some(),
            "cookieNames": v.cookies.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            "expiresInSec": v.expires_at_ms.saturating_sub(epoch_ms()) / 1000,
        }),
        None => json!({ "cached": false }),
    }
}

/// 把 Cookie 列表拼成请求头值（兼容调用方）。
pub fn cookies_to_header(pairs: &[(String, String)]) -> String {
    cookie_header(pairs)
}
