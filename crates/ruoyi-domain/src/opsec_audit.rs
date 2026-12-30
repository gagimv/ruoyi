//! OPSEC 2.0 流量身份一致性纯函数：HTTP Profile 请求头策略与 UA/TLS 栈/JA4 一致性审计。
//!
//! 背景（参考 ThreatDefence/agentic-attack-detections `lab/tls-fingerprints/` 与 `docs/tls-client-fingerprints.md`）：
//! 蓝队在 CDN/WAF 日志里会把同一行的 User-Agent 与 JA3/JA4 对照——UA 声称 Chrome 而 JA4 属于
//! Python/OpenSSL、Go crypto/tls、Node/OpenSSL 或 curl/OpenSSL 时，会被判为“脚本冒充浏览器”。
//! 因此伪造 UA 必须与底层传输栈一致；需要真浏览器身份时优先走平台沙箱 Chromium `browser_render`。

use serde_json::{Value, json};
use std::hash::{Hash, Hasher};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// 全平台统一的 iPhone Safari 27 User-Agent（与 curl_cffi `safari270_ios` 默认 UA 逐字一致）。
pub const IPHONE_SAFARI_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1";
pub const IPHONE_SAFARI_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";
pub const IPHONE_SAFARI_ACCEPT_LANGUAGE: &str = "en-US,en;q=0.9";
/// curl_cffi / curl-impersonate 的 iOS Safari 27 TLS + HTTP/2 仿真目标。
pub const SAFARI_TLS_IMPERSONATE: &str = "safari270_ios";
/// 实测 `safari270_ios` 的 JA4 指纹（tls.peet.ws 验证）。
pub const SAFARI_270_IOS_JA4: &str = "t13d2013h2_a09f3c656075_7f0f34a4126d";

/// 是否为随机浏览器指纹档位（每次请求随机 TLS/JA3/JA4/Akamai/UA，LLM 渠道不使用此档位）。
pub fn is_random_fp_profile(profile: &str) -> bool {
    let p = profile.trim();
    p.eq_ignore_ascii_case("random") || p.eq_ignore_ascii_case("random_browser")
}

/// 与 `fp_random_gen.py` 的 `RANDOM_UA_POOL` 一致的 25 个真实浏览器 UA（Chrome/Safari/Firefox 桌面与移动）。
pub const RANDOM_UA_POOL: &[&str] = &[
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:147.0) Gecko/20100101 Firefox/147.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15.0; rv:155.0) Gecko/20100101 Firefox/155.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 15.0; rv:160.0) Gecko/20100101 Firefox/160.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:147.0) Gecko/20100101 Firefox/147.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) Gecko/20100101 Firefox/147.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:160.0) Gecko/20100101 Firefox/160.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1",
];

/// 纯 Rust 随机浏览器 UA（零新 crate 依赖；纳秒时间 + 原子序号 + 线程 ID 混合哈希取模）。
pub fn random_browser_ua() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    nanos.hash(&mut h);
    seq.hash(&mut h);
    std::thread::current().id().hash(&mut h);
    let idx = (h.finish() % RANDOM_UA_POOL.len() as u64) as usize;
    RANDOM_UA_POOL[idx].to_string()
}

fn is_chromium_client_hint(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("sec-ch-ua")
}

const STACKS_JSON: &str = include_str!("../assets/tls_client_stacks.json");

pub fn tls_stack_reference() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| serde_json::from_str(STACKS_JSON).expect("tls_client_stacks.json valid"))
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
}

/// AAD 规则库中出现工具指纹命中的攻击代理/扫描器/脚本客户端 UA 标识片段（小写子串匹配）。
/// 刻意排除普通 Chrome/Firefox/Safari 片段，避免误伤正常浏览器 UA。
const AGENTIC_UA_MARKERS: &[&str] = &[
    "hexstrike",
    "artex",
    "cybermes",
    "clearwing",
    "blitzstrike",
    "nyxstrike",
    "neurosploit",
    "cyberstrikeai",
    "pentagi",
    "pensar-apex",
    "pentest-ai",
    "pentestai.xyz",
    "pentesterflow",
    "pentestcopilot",
    "pentestswarm",
    "pentest-harness",
    "decepticon",
    "lazyown",
    "redamon",
    "agent-zero/",
    "agentic-bug-hunter",
    "autopt/",
    "aria-x/",
    "luan1aoagent/",
    "0security",
    "security-http-framework/",
    "security-browseragent/",
    "compatible exploit",
    "recon-agent",
    "bug-bounty-research",
    "numasec",
    "xalgorix",
    "scopeweaver",
    "spa-api-recon",
    "openhack",
    "pentestcode",
    "ruoyi",
    "sqlmap",
    "nuclei",
    "nikto",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "wpscan",
    "ffuf",
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "go-http-client",
];

/// 判断给定 User-Agent 是否带 AAD 规则库收录的工具/攻击代理/脚本客户端指纹。
pub fn is_agentic_fingerprint_ua(ua: &str) -> bool {
    let low = ua.trim().to_ascii_lowercase();
    !low.is_empty() && AGENTIC_UA_MARKERS.iter().any(|m| low.contains(m))
}

/// 应用原生 HTTP 身份档位到 headers：
/// - `iphone_safari`：强制把所有 User-Agent 覆盖为 `IPHONE_SAFARI_UA`（忽略显式/配置 UA），
///   清除 `sec-ch-ua*` Chromium Client Hints，补 Safari 导航 `Accept` / `Accept-Language`；
///   配合进程内 `curl_cffi` `safari270_ios` 桥接获得同代 Safari TLS/JA4 与 HTTP/2 指纹；
/// - `inherit`：仅当 `configured_ua`（`biz.opsec.user_agent`）非空时补单一 UA；为空则不改动；
/// - `browser_coherent`：补 UA（优先 `configured_ua`，空则用内置 iPhone Safari UA）以及缺失的 `Accept` / `Accept-Language`；
///   不补 `Sec-Fetch-*`；
/// - `browser_coherent_strict`：在 `browser_coherent` 基础上，若显式传入的 `User-Agent` 命中已知攻击代理/扫描工具指纹，
///   强制替换为干净 UA（去重保留单个 UA），普通自定义 UA 保留；
/// - `custom:<UA>`：补指定自定义 UA。
pub fn apply_http_profile(
    profile: &str,
    configured_ua: &str,
    headers: &mut Vec<(String, String)>,
) -> Option<String> {
    let builtin_ua = IPHONE_SAFARI_UA;
    let profile = profile.trim();
    if profile.eq_ignore_ascii_case("iphone_safari") {
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, v)| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let is_xrw = has_header(headers, "X-Requested-With");
        // 表单 POST 属浏览器导航提交；JSON/其它非表单带 Content-Type 请求或显式 AJAX 头按 fetch(XHR) 处理。
        let is_fetch = (headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            && content_type != "application/x-www-form-urlencoded")
            || is_xrw;

        headers.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            lk != "user-agent"
                && !is_chromium_client_hint(k)
                && !lk.starts_with("sec-fetch-")
                && lk != "sec-fetch-user"
                && lk != "upgrade-insecure-requests"
                && lk != "priority"
                && lk != "connection"
                && lk != "keep-alive"
                && lk != "proxy-connection"
                && lk != "upgrade"
                && lk != "http2-settings"
        });
        headers.push(("User-Agent".to_string(), IPHONE_SAFARI_UA.to_string()));
        let generic_accept = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Accept"))
            .map(|(_, v)| v.trim() == "*/*")
            .unwrap_or(true);
        if is_fetch {
            headers.push(("Sec-Fetch-Dest".to_string(), "empty".to_string()));
            headers.push(("Sec-Fetch-Mode".to_string(), "cors".to_string()));
            headers.push(("Sec-Fetch-Site".to_string(), "same-origin".to_string()));
            if generic_accept {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Accept"));
                headers.push(("Accept".to_string(), "*/*".to_string()));
            }
        } else {
            headers.push(("Sec-Fetch-Dest".to_string(), "document".to_string()));
            headers.push(("Sec-Fetch-Mode".to_string(), "navigate".to_string()));
            headers.push((
                "Sec-Fetch-Site".to_string(),
                if has_header(headers, "Referer") {
                    "same-origin".to_string()
                } else {
                    "none".to_string()
                },
            ));
            headers.push(("Upgrade-Insecure-Requests".to_string(), "1".to_string()));
            if generic_accept {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Accept"));
                headers.push(("Accept".to_string(), IPHONE_SAFARI_ACCEPT.to_string()));
            }
        }
        if !has_header(headers, "Accept-Language") {
            headers.push((
                "Accept-Language".to_string(),
                IPHONE_SAFARI_ACCEPT_LANGUAGE.to_string(),
            ));
        }
        return Some(IPHONE_SAFARI_UA.to_string());
    }
    if is_random_fp_profile(profile) {
        // random 档：强制覆盖所有调用方/配置 UA 为随机真实浏览器 UA，并清理跨族头（供 reqwest 兜底与直连 reqwest 点使用）。
        // 走 curl_cffi 桥时 Python 侧还会再独立随机一套完整 TLS/JA3/JA4/Akamai/UA 并覆盖这里的头。
        let ua = random_browser_ua();
        let ul = ua.to_ascii_lowercase();
        let is_ff = ul.contains("firefox/");
        let is_chrome = !is_ff && ul.contains("chrome/");
        let content_type = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, v)| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
            .unwrap_or_default();
        let is_xrw = has_header(headers, "X-Requested-With");
        let is_fetch = (headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            && content_type != "application/x-www-form-urlencoded")
            || is_xrw;
        headers.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            lk != "user-agent"
                && !is_chromium_client_hint(k)
                && !lk.starts_with("sec-fetch-")
                && lk != "upgrade-insecure-requests"
                && lk != "priority"
                && lk != "connection"
                && lk != "keep-alive"
                && lk != "proxy-connection"
                && lk != "upgrade"
                && lk != "http2-settings"
        });
        headers.push(("User-Agent".to_string(), ua.clone()));
        let generic_accept = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Accept"))
            .map(|(_, v)| v.trim() == "*/*")
            .unwrap_or(true);
        if is_fetch {
            headers.push(("Sec-Fetch-Dest".to_string(), "empty".to_string()));
            headers.push(("Sec-Fetch-Mode".to_string(), "cors".to_string()));
            headers.push(("Sec-Fetch-Site".to_string(), "same-origin".to_string()));
            if generic_accept {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Accept"));
                headers.push(("Accept".to_string(), "*/*".to_string()));
            }
        } else {
            headers.push(("Sec-Fetch-Dest".to_string(), "document".to_string()));
            headers.push(("Sec-Fetch-Mode".to_string(), "navigate".to_string()));
            headers.push((
                "Sec-Fetch-Site".to_string(),
                if has_header(headers, "Referer") {
                    "same-origin".to_string()
                } else {
                    "none".to_string()
                },
            ));
            headers.push(("Upgrade-Insecure-Requests".to_string(), "1".to_string()));
            if generic_accept {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Accept"));
                let nav_accept = if is_ff {
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"
                } else {
                    IPHONE_SAFARI_ACCEPT
                };
                headers.push(("Accept".to_string(), nav_accept.to_string()));
            }
        }
        if !has_header(headers, "Accept-Language") {
            headers.push((
                "Accept-Language".to_string(),
                if is_ff {
                    "en-US,en;q=0.5".to_string()
                } else {
                    IPHONE_SAFARI_ACCEPT_LANGUAGE.to_string()
                },
            ));
        }
        if is_chrome {
            let ver = ua
                .split("Chrome/")
                .nth(1)
                .and_then(|s| s.split('.').next())
                .unwrap_or("142");
            let plat = if ul.contains("windows") {
                "\"Windows\""
            } else if ul.contains("mac os") || ul.contains("macintosh") {
                "\"macOS\""
            } else if ul.contains("android") {
                "\"Android\""
            } else {
                "\"Linux\""
            };
            let mob = if ul.contains("android") || ul.contains("mobile") {
                "?1"
            } else {
                "?0"
            };
            headers.push((
                "sec-ch-ua".to_string(),
                format!("\"Chromium\";v=\"{ver}\", \"Google Chrome\";v=\"{ver}\", \"Not_A Brand\";v=\"99\""),
            ));
            headers.push(("sec-ch-ua-mobile".to_string(), mob.to_string()));
            headers.push(("sec-ch-ua-platform".to_string(), plat.to_string()));
        }
        return Some(ua);
    }
    let strict = profile.eq_ignore_ascii_case("browser_coherent_strict");
    let browser_mode = strict || profile.eq_ignore_ascii_case("browser_coherent");

    if has_header(headers, "User-Agent") {
        let existing = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        if !(strict && is_agentic_fingerprint_ua(&existing)) {
            return Some(existing);
        }
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("User-Agent"));
    }

    let clean_cfg_ua = if strict && is_agentic_fingerprint_ua(configured_ua) {
        ""
    } else {
        configured_ua.trim()
    };

    let ua_to_set: Option<String> = if let Some(custom) = profile.strip_prefix("custom:") {
        let c = custom.trim();
        if c.is_empty() {
            None
        } else {
            Some(c.to_string())
        }
    } else if browser_mode {
        let u = if clean_cfg_ua.is_empty() {
            builtin_ua.to_string()
        } else {
            clean_cfg_ua.to_string()
        };
        Some(u)
    } else {
        // inherit / 未知值：仅使用显式配置的 UA（空则不注入）
        if clean_cfg_ua.is_empty() {
            None
        } else {
            Some(clean_cfg_ua.to_string())
        }
    };

    if let Some(u) = ua_to_set {
        headers.push(("User-Agent".to_string(), u.clone()));
        if browser_mode {
            if !has_header(headers, "Accept") {
                headers.push((
                    "Accept".to_string(),
                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8".to_string(),
                ));
            }
            if !has_header(headers, "Accept-Language") {
                headers.push((
                    "Accept-Language".to_string(),
                    "zh-CN,zh;q=0.9,en;q=0.8".to_string(),
                ));
            }
        }
        return Some(u);
    }
    None
}

/// 将传输栈标识归类到参考指纹家族。
/// 返回 (family_key, family_label, sample_ja4s, reference_alpns, matched_note)。
fn classify_transport(transport: &str) -> (&'static str, Vec<String>, String) {
    let t = transport.trim().to_ascii_lowercase();
    let doc = tls_stack_reference();
    let find_family = |pred: &dyn Fn(&Value) -> bool| -> Vec<String> {
        let mut out = Vec::new();
        if let Some(arr) = doc["families"].as_array() {
            for f in arr {
                if pred(f) {
                    for j in f["ja4"].as_array().into_iter().flatten() {
                        if let Some(s) = j.as_str() {
                            if !out.iter().any(|x| x == s) {
                                out.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }
        out.truncate(4);
        out
    };

    if t.starts_with("curl_cffi:") || t == "curl_cffi" {
        let sub = t.rsplit(':').next().unwrap_or("");
        if sub.starts_with("firefox") {
            (
                "firefox_tls",
                vec![
                    "t13d1517h2_8daaf6152771_3cbfd9057e0d".to_string(),
                    "t13d1717h2_5b57614c22b0_3cbfd9057e0d".to_string(),
                ],
                format!("curl_cffi {sub}（Firefox NSS ClientHello + HTTP/2）"),
            )
        } else if sub.starts_with("chrome") || sub.starts_with("edge") {
            (
                "chromium",
                vec!["t13d1516h2_8daaf6152771_d8a2da3f94cd".to_string()],
                format!("curl_cffi {sub}（Chrome BoringSSL 族 ClientHello + HTTP/2）"),
            )
        } else {
            (
                "safari_tls",
                vec![SAFARI_270_IOS_JA4.to_string()],
                "curl_cffi safari（Safari ClientHello + HTTP/2）".to_string(),
            )
        }
    } else if t.contains("chromium")
        || t.contains("browser_render")
        || t.contains("playwright")
        || t == "browser"
    {
        let ja4 = find_family(&|f| {
            f["stack"]
                .as_str()
                .unwrap_or("")
                .contains("Chromium (browser")
        });
        ("chromium", ja4, "BoringSSL (Chromium)".to_string())
    } else if t.contains("camoufox") || t.contains("camoucat") {
        (
            "firefox",
            vec![
                "t13d1517h2_8daaf6152771_3cbfd9057e0d".to_string(),
                "t13d1717h2_5b57614c22b0_3cbfd9057e0d".to_string(),
            ],
            "Firefox NSS（Camoufox 反检测浏览器）".to_string(),
        )
    } else if t.contains("python")
        || t.contains("httpx")
        || t.contains("requests")
        || t.contains("aiohttp")
        || t.contains("urllib")
    {
        let ja4 = find_family(&|f| f["stack"].as_str().unwrap_or("").contains("Python"));
        (
            "python",
            ja4,
            "OpenSSL (Python httpx/requests/aiohttp)".to_string(),
        )
    } else if t.contains("golang") || t == "go" || t.contains("net/http") || t.contains("nuclei") {
        let ja4 = find_family(&|f| f["stack"].as_str().unwrap_or("").contains("Go"));
        ("go", ja4, "Go crypto/tls".to_string())
    } else if t.contains("node") || t.contains("axios") || t.contains("undici") {
        let ja4 = find_family(&|f| f["stack"].as_str().unwrap_or("").contains("Node.js"));
        ("node", ja4, "OpenSSL (Node.js undici/axios)".to_string())
    } else if t.contains("curl_cffi")
        || t.contains("safari270_ios")
        || t.contains("safari_ios")
        || t == "safari_tls"
    {
        (
            "safari_tls",
            vec![SAFARI_270_IOS_JA4.to_string()],
            "curl_cffi safari270_ios（iOS Safari 27 ClientHello + HTTP/2）".to_string(),
        )
    } else if t.contains("curl") {
        let ja4 = find_family(&|f| f["family"].as_str().unwrap_or("") == "OpenSSL default (curl)");
        ("curl", ja4, "OpenSSL default (curl)".to_string())
    } else if t.contains("reqwest") || t.contains("rustls") || t == "native" || t.is_empty() {
        (
            "rustls",
            Vec::new(),
            "Rust reqwest/rustls（上游未实测其 JA4，标为参考缺口）".to_string(),
        )
    } else {
        ("other", Vec::new(), transport.to_string())
    }
}

/// UA 声称的客户端家族。
pub fn classify_user_agent_family(ua: &str) -> &'static str {
    let u = ua.trim().to_ascii_lowercase();
    if u.is_empty() {
        return "empty";
    }
    if u.contains("headlesschrome") {
        return "headless_chrome";
    }
    if u.contains("chrome/") && u.contains("safari/") {
        return "chrome";
    }
    if u.contains("firefox/") {
        return "firefox";
    }
    if u.contains("safari/") && u.contains("version/") {
        return "safari";
    }
    if u.starts_with("python-") || u.starts_with("python/") {
        return "python";
    }
    if u.starts_with("curl/") {
        return "curl";
    }
    if u.starts_with("go-http-client/") {
        return "go";
    }
    if u == "node" || u.starts_with("axios/") || u.starts_with("undici") {
        return "node";
    }
    if u.contains("sqlmap")
        || u.contains("nikto")
        || u.contains("nuclei")
        || u.contains("gobuster")
        || u.contains("ffuf")
        || u.contains("dirsearch")
    {
        return "scanner";
    }
    "other"
}

/// 生成 UA / 传输栈 / 请求头一致性审计报告（纯函数，离线）。
pub fn opsec_consistency_report(
    user_agent: &str,
    transport: &str,
    header_names: Option<&[String]>,
) -> Value {
    let (tfam, ja4s, tlabel) = classify_transport(transport);
    let ufam = classify_user_agent_family(user_agent);
    let mut issues: Vec<Value> = Vec::new();

    let ua_is_browser = matches!(ufam, "chrome" | "firefox" | "safari");
    let transport_is_browser = matches!(tfam, "chromium" | "firefox" | "firefox_tls");
    let transport_is_safari = tfam == "safari_tls";
    let transport_is_script = matches!(tfam, "python" | "go" | "node" | "curl");

    if ua_is_browser && transport_is_script {
        issues.push(json!({
            "severity": "high",
            "code": "ua_browser_but_script_tls_stack",
            "detail": format!("User-Agent 声称 {ufam} 浏览器，但底层传输栈为 {tlabel}：CDN/WAF 对照同一行日志的 UA 与 JA4/JA3 会直接识别为脚本冒充浏览器"),
            "transportTypicalJa4": ja4s,
            "referenceAlpn": if tfam == "go" { vec!["h2", "http/1.1"] } else if tfam == "python" { vec!["http/1.1"] } else { vec!["h2", "http/1.1"] },
        }));
    }

    if transport_is_script
        && matches!(
            ufam,
            "curl" | "python" | "go" | "node" | "scanner" | "other"
        )
        && ua_is_browser == false
    {
        if matches!(ufam, "curl" | "python" | "go" | "node" | "scanner") {
            issues.push(json!({
                "severity": "medium",
                "code": "tool_default_ua_fingerprint",
                "detail": format!("当前 UA 属于客户端库或扫描器默认 UA（家族 {ufam}），蓝队 Sigma/Suricata UA 规则可直接识别为自动化工具（诚实一致，但特征明显）"),
            }));
        }
    }

    // UA 截断在 (KHTML, like Gecko) 前（AAD 行为规则列出的多框架共享线索）
    let trimmed_ua = user_agent.trim();
    if (trimmed_ua.starts_with("Mozilla/5.0") || trimmed_ua.contains("AppleWebKit"))
        && !trimmed_ua.contains("KHTML")
        && !trimmed_ua.contains("Firefox/")
        && tfam != "rustls"
    {
        issues.push(json!({
            "severity": "medium",
            "code": "ua_truncated_before_khtml",
            "detail": "User-Agent 缺少 `(KHTML, like Gecko)` 片段（疑似客户端 UA 拼接被截断），属于多框架共享的异常 UA 线索",
        }));
    }

    if let Some(hnames) = header_names {
        let has = |n: &str| hnames.iter().any(|h| h.eq_ignore_ascii_case(n));
        if ua_is_browser && (!has("Accept") || !has("Accept-Language")) {
            issues.push(json!({
                "severity": "low",
                "code": "browser_ua_missing_accept_headers",
                "detail": format!("UA 声称浏览器，但请求头缺少 {}（浏览器导航请求通常同时携带）", if !has("Accept") { "Accept" } else { "Accept-Language" }),
            }));
        }
        if !transport_is_browser
            && !transport_is_safari
            && hnames
                .iter()
                .any(|h| h.to_ascii_lowercase().starts_with("sec-fetch-"))
        {
            issues.push(json!({
                "severity": "low",
                "code": "sec_fetch_headers_on_non_browser",
                "detail": "非浏览器传输栈携带 Sec-Fetch-* 头，与真实浏览器发起上下文不一致",
            }));
        }
    }

    let mut recommendations = Vec::new();
    if ua_is_browser && transport_is_script {
        recommendations.push("若目标依赖浏览器指纹校验：改用沙箱 browser_render（Chromium，真实 BoringSSL JA4 + h2 ALPN + 浏览器头序）承载关键请求，而不是在脚本栈上改 UA。".to_string());
        recommendations.push(format!("若继续使用当前脚本栈（{tlabel}）：把 UA 改成与该栈一致的真实客户端标识（或符合目标的合法 API 客户端标识），避免 Chrome UA 与 {tfam} JA4 自相矛盾。"));
    }
    if ua_is_browser && tfam == "rustls" {
        recommendations.push("原生 reqwest/rustls 与浏览器 UA 的 JA4 不同：开启 iphone_safari 档位后原生 http_request 会走 curl_cffi safari270_ios（iOS Safari 27 ClientHello + HTTP/2 指纹），浏览器交互再用 browser_render。".to_string());
    }
    if issues.is_empty() {
        recommendations.push("UA 与声明的传输栈未发现明显矛盾。".to_string());
    }

    json!({
        "userAgentFamily": ufam,
        "transportFamily": tfam,
        "transportTlsLabel": tlabel,
        "transportTypicalJa4": ja4s,
        "issues": issues,
        "consistent": !issues.iter().any(|i| i["severity"] == "high" || i["severity"] == "medium"),
        "recommendations": recommendations,
        "referenceNote": "JA4/JA3 来自上游对客户端库默认设置的实测参考表（ThreatDefence AAD fingerprints.csv）；仅作栈家族参考，不代表具体框架唯一指纹；reqwest/rustls 未在上游表内实测。",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_user_agent_never_overwritten() {
        let mut h = vec![("user-agent".to_string(), "CustomUA/1.0".to_string())];
        let out = apply_http_profile("browser_coherent", "OtherUA", &mut h);
        assert_eq!(out.as_deref(), Some("CustomUA/1.0"));
        // strict 档位同样保留非工具指纹的自定义 UA
        let out2 = apply_http_profile("browser_coherent_strict", "OtherUA", &mut h);
        assert_eq!(out2.as_deref(), Some("CustomUA/1.0"));
        assert_eq!(
            h.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .count(),
            1
        );
    }

    #[test]
    fn profiles_behave_as_specified() {
        let mut h = Vec::new();
        assert_eq!(apply_http_profile("inherit", "", &mut h), None);
        assert!(h.is_empty());

        let mut h2 = Vec::new();
        let ua = apply_http_profile("browser_coherent", "", &mut h2);
        assert_eq!(ua.as_deref(), Some(IPHONE_SAFARI_UA));
        assert!(has_header(&h2, "Accept"));
        assert!(has_header(&h2, "Accept-Language"));
        assert!(!has_header(&h2, "Sec-Fetch-Site"));

        let mut h3 = Vec::new();
        assert_eq!(
            apply_http_profile("custom:MyAgent/2.0", "", &mut h3).as_deref(),
            Some("MyAgent/2.0")
        );
    }

    #[test]
    fn strict_profile_neutralizes_agentic_uas() {
        for bad in [
            "HexStrike-HTTP-Framework/1.0",
            "sqlmap/1.9.2#stable",
            "python-requests/2.32.3",
            "curl/8.10.1",
            "ARTEX-worker/0.9",
        ] {
            assert!(is_agentic_fingerprint_ua(bad), "{bad} should be flagged");
            let mut h = vec![("user-agent".to_string(), bad.to_string())];
            let ua = apply_http_profile("browser_coherent_strict", "", &mut h);
            assert_eq!(ua.as_deref(), Some(IPHONE_SAFARI_UA));
            assert_eq!(
                h.iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                    .count(),
                1
            );
            assert!(has_header(&h, "Accept") && has_header(&h, "Accept-Language"));
        }
        assert!(!is_agentic_fingerprint_ua(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ));
        // 配置的默认 UA 本身是工具指纹时也回退内置干净 UA
        let mut h2 = Vec::new();
        let ua2 = apply_http_profile(
            "browser_coherent_strict",
            "HexStrike-HTTP-Framework/1.0",
            &mut h2,
        );
        assert_eq!(ua2.as_deref(), Some(IPHONE_SAFARI_UA));
    }

    #[test]
    fn random_profile_randomizes_ua_and_keeps_family_headers_coherent() {
        assert!(is_random_fp_profile("random"));
        assert!(is_random_fp_profile("RANDOM_BROWSER"));
        assert!(!is_random_fp_profile("iphone_safari"));
        assert!(!is_random_fp_profile("randomX"));

        let mut seen_uas = std::collections::HashSet::new();
        for _ in 0..50 {
            let mut h = vec![
                ("User-Agent".to_string(), "sqlmap/1.9".to_string()),
                (
                    "sec-ch-ua".to_string(),
                    "\"Chromium\";v=\"126\"".to_string(),
                ),
                ("Content-Type".to_string(), "application/json".to_string()),
            ];
            let ua = apply_http_profile("random", "ConfiguredBot/9.0", &mut h).expect("random ua");
            assert!(RANDOM_UA_POOL.contains(&ua.as_str()), "pool ua: {ua}");
            assert_ne!(ua, "ConfiguredBot/9.0");
            assert!(!is_agentic_fingerprint_ua(&ua));
            let wire_ua = h
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
                .map(|(_, v)| v.clone())
                .expect("single UA header");
            assert_eq!(wire_ua, ua);
            assert_eq!(
                h.iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
                    .count(),
                1
            );
            assert!(h.iter().all(|(_, v)| !v.contains("sqlmap")));
            assert_eq!(
                h.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("Sec-Fetch-Dest"))
                    .map(|(_, v)| v.as_str()),
                Some("empty")
            );
            assert!(
                h.iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("Accept-Language"))
            );

            let ul = ua.to_ascii_lowercase();
            if ul.contains("firefox/") {
                assert!(
                    h.iter()
                        .all(|(k, _)| !k.to_ascii_lowercase().starts_with("sec-ch-ua"))
                );
            } else if ul.contains("chrome/") {
                let hint = h
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua"))
                    .map(|(_, v)| v.as_str())
                    .expect("chrome UA must carry matching sec-ch-ua");
                assert!(hint.contains("\"Chromium\";v=\""), "{hint}");
            } else {
                assert!(
                    h.iter()
                        .all(|(k, _)| !k.to_ascii_lowercase().starts_with("sec-ch-ua"))
                );
            }
            seen_uas.insert(ua);
        }
        assert!(
            seen_uas.len() >= 5,
            "expected diverse random UAs, got {seen_uas:?}"
        );

        // iphone_safari / custom 行为完全不受 random 影响
        let mut fixed = vec![("User-Agent".to_string(), "Other/1".to_string())];
        assert_eq!(
            apply_http_profile("iphone_safari", "", &mut fixed).as_deref(),
            Some(IPHONE_SAFARI_UA)
        );
    }

    #[test]
    fn iphone_safari_profile_forces_all_uas_and_safari_headers() {
        let mut h = vec![
            ("User-Agent".to_string(), "CustomBenign/9.9".to_string()),
            (
                "sec-ch-ua".to_string(),
                "\"Chromium\";v=\"126\"".to_string(),
            ),
            ("SEC-CH-UA-Mobile".to_string(), "?1".to_string()),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        let out = apply_http_profile("iphone_safari", "OtherUA/1.0", &mut h);
        assert_eq!(out.as_deref(), Some(IPHONE_SAFARI_UA));
        assert_eq!(
            h.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .count(),
            1
        );
        assert!(!h.iter().any(|(k, _)| is_chromium_client_hint(k)));
        assert!(
            h.iter()
                .any(|(k, v)| k == "Accept" && v == IPHONE_SAFARI_ACCEPT)
        );

        let r = opsec_consistency_report(
            IPHONE_SAFARI_UA,
            "curl_cffi:safari270_ios",
            Some(
                &[
                    "Accept".into(),
                    "Accept-Language".into(),
                    "Sec-Fetch-Dest".into(),
                ][..],
            ),
        );
        assert_eq!(r["consistent"], json!(true), "{r}");
        assert_eq!(r["transportTypicalJa4"][0], json!(SAFARI_270_IOS_JA4));
    }

    #[test]
    fn iphone_safari_fetch_vs_navigation_headers_are_coherent() {
        // 无 Content-Type 的 GET：按 Safari 页面导航发头（含 Upgrade-Insecure-Requests 与 Sec-Fetch-Mode: navigate）
        let mut nav = vec![("Accept".to_string(), "*/*".to_string())];
        apply_http_profile("iphone_safari", "", &mut nav);
        let nav_get = |name: &str| {
            nav.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        assert_eq!(nav_get("Sec-Fetch-Dest"), "document");
        assert_eq!(nav_get("Sec-Fetch-Mode"), "navigate");
        assert_eq!(nav_get("Sec-Fetch-Site"), "none");
        assert_eq!(nav_get("Upgrade-Insecure-Requests"), "1");
        assert_eq!(nav_get("Accept"), IPHONE_SAFARI_ACCEPT);

        // JSON POST：按 Safari fetch() 发头（不得带导航的 Upgrade-Insecure-Requests / navigate 模式）
        let mut xhr = vec![("Content-Type".to_string(), "application/json".to_string())];
        apply_http_profile("iphone_safari", "", &mut xhr);
        let xhr_get = |name: &str| {
            xhr.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        assert_eq!(xhr_get("Sec-Fetch-Dest"), "empty");
        assert_eq!(xhr_get("Sec-Fetch-Mode"), "cors");
        assert_eq!(xhr_get("Upgrade-Insecure-Requests"), "");
        assert!(
            !xhr.iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Upgrade-Insecure-Requests"))
        );

        // 表单 POST 属于导航提交而非 XHR
        let mut form = vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )];
        apply_http_profile("iphone_safari", "", &mut form);
        assert!(
            form.iter()
                .any(|(k, v)| k == "Sec-Fetch-Mode" && v == "navigate")
        );
        assert!(
            form.iter()
                .any(|(k, v)| k == "Upgrade-Insecure-Requests" && v == "1")
        );
    }

    #[test]
    fn chrome_ua_on_python_stack_flagged_with_reference_ja4() {
        let r = opsec_consistency_report(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
            "python-httpx",
            None,
        );
        assert_eq!(r["consistent"], json!(false));
        assert!(
            r["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["code"] == "ua_browser_but_script_tls_stack")
        );
        assert!(
            r["transportTypicalJa4"]
                .as_array()
                .map(|a| !a.is_empty())
                .unwrap_or(false)
        );
    }

    #[test]
    fn browser_on_chromium_is_consistent_and_truncated_ua_flagged() {
        let r = opsec_consistency_report(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            "chromium",
            Some(&["Accept".into(), "Accept-Language".into()][..]),
        );
        assert_eq!(r["consistent"], json!(true));

        let r2 = opsec_consistency_report("Mozilla/5.0 (Windows NT 10.0;", "curl", None);
        assert!(
            r2["issues"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["code"] == "ua_truncated_before_khtml")
        );
    }
}

#[cfg(test)]
mod cf_transport_tests {
    use super::*;

    #[test]
    fn curl_cffi_multi_profile_and_camoufox_transports_match_browser_ua() {
        let hdrs = [
            "Accept".into(),
            "Accept-Language".into(),
            "Sec-Fetch-Dest".into(),
        ];
        let ff_ua =
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0";
        let r1 = opsec_consistency_report(ff_ua, "curl_cffi:firefox155", Some(&hdrs));
        assert_eq!(r1["consistent"], json!(true), "{r1}");
        assert_eq!(r1["transportFamily"], json!("firefox_tls"));

        let cr_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36";
        let r2 = opsec_consistency_report(cr_ua, "curl_cffi:chrome142", Some(&hdrs));
        assert_eq!(r2["consistent"], json!(true), "{r2}");
        assert_eq!(r2["transportFamily"], json!("chromium"));

        let r3 = opsec_consistency_report(ff_ua, "camoufox:camoufox", Some(&hdrs));
        assert_eq!(r3["consistent"], json!(true), "{r3}");
        assert_eq!(r3["transportFamily"], json!("firefox"));
        assert!(
            r3["issues"]
                .as_array()
                .map(|a| a.is_empty())
                .unwrap_or(false)
        );
    }
}
