//! 执行器层流量身份统一（对齐 `opsec`）：提示词层引导模型带统一 UA，这里做兜底——
//! 对已知扫描器命令在真正执行前补齐平台统一浏览器 UA（不改 python/未知命令；
//! 命令中已有 `User-Agent`/`-A` 时不动），保证同一任务内工具特征一致。
//!
//! 注意：命令可能是复合 shell（`cd /tmp && curl ... | head -40`）。早期实现把
//! `-A '<UA>'` 追加到整条命令末尾，会把它拼到 `head`/`ls`/`grep` 上导致命令直接
//! 报错（`head: unexpected argument '-A'`），模型看到失败后反复改写重试，直接跑偏。
//! 现在按 shell 段（引号感知）定位真正的 curl/wget/扫描器命令词，只在对应子命令
//! 内注入参数。

use regex::Regex;
use std::sync::OnceLock;

pub const DEFAULT_USER_AGENT: &str = ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA;
pub const DEFAULT_ACCEPT_LANGUAGE: &str = ruoyi_domain::opsec_audit::IPHONE_SAFARI_ACCEPT_LANGUAGE;
pub const DEFAULT_ACCEPT: &str = ruoyi_domain::opsec_audit::IPHONE_SAFARI_ACCEPT;

/// 进程级 HTTP 身份运行时配置（profile, configured_ua）：供 `ruoyi_harness::http` 的全局身份钩子读取，
/// 使 `session_login`、流量重放、手工发包等所有走 `send_http` 的原生请求共享同一 `http_profile` 策略。
static HTTP_IDENTITY_RUNTIME: std::sync::OnceLock<std::sync::RwLock<(String, String)>> =
    std::sync::OnceLock::new();

fn http_identity_runtime() -> &'static std::sync::RwLock<(String, String)> {
    HTTP_IDENTITY_RUNTIME
        .get_or_init(|| std::sync::RwLock::new(("random".to_string(), String::new())))
}

/// 在正式服务端启动时后台预热 curl_cffi `safari270_ios` Python venv（避免首个请求承担 pip 安装耗时）。
pub fn spawn_safari_runtime_warmup() {
    ruoyi_harness::camoufox::spawn_background_prewarm();
    tokio::spawn(async move {
        let _ = ruoyi_harness::http::ensure_safari_runtime().await;
    });
}

/// 纯映射：HTTP 身份档位 -> `(是否启用 curl_cffi TLS 桥, 是否启用每请求随机指纹)`。
pub fn bridge_flags_for_profile(profile: &str) -> (bool, bool) {
    let is_random = ruoyi_domain::opsec_audit::is_random_fp_profile(profile);
    (
        profile.eq_ignore_ascii_case("iphone_safari") || is_random,
        is_random,
    )
}

/// 从 settings 快照同步 HTTP 身份档位、统一 UA 与限速抖动到全局运行时。
/// 注意：`random` 仅作用于非 LLM 目标出向请求（http_request / session_login / 重放 / bash shim）；
/// LLM 渠道（`llm.rs`）使用渠道自带 client/UA，绝不读取这里的随机 UA 或指纹开关。
pub fn sync_http_identity_from_map(map: &std::collections::HashMap<String, String>) {
    let profile = map
        .get("biz.opsec.http_profile")
        .cloned()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "random".to_string());
    let (bridge_tls, random_fp) = bridge_flags_for_profile(&profile);
    ruoyi_harness::http::set_random_fp_enabled(random_fp);
    ruoyi_harness::http::set_safari_tls_enabled(bridge_tls);
    let ua = map.get("biz.opsec.user_agent").cloned().unwrap_or_default();
    if let Ok(mut g) = http_identity_runtime().write() {
        *g = (profile, ua);
    }
    if let Some(jp) = map
        .get("biz.opsec.http_jitter_pct")
        .and_then(|v| v.parse::<u64>().ok())
    {
        ruoyi_harness::http::set_host_jitter_pct(jp.min(80));
    }
}

/// 注入到 `ruoyi_harness::http` 的全局身份钩子回调。
pub fn http_identity_hook(headers: &mut Vec<(String, String)>) {
    let cfg = http_identity_runtime()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| ("inherit".to_string(), String::new()));
    ruoyi_domain::opsec_audit::apply_http_profile(&cfg.0, &cfg.1, headers);
}

/// 与 `http_profile` 对齐的统一 UA：iphone_safari 档位恒用内置 Safari UA，忽略其它渠道配置的 `user_agent`。
pub fn unified_user_agent(settings: &std::collections::HashMap<String, String>) -> String {
    let profile = settings
        .get("biz.opsec.http_profile")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("random");
    if profile.eq_ignore_ascii_case("iphone_safari") {
        return DEFAULT_USER_AGENT.to_string();
    }
    if ruoyi_domain::opsec_audit::is_random_fp_profile(profile) {
        return ruoyi_domain::opsec_audit::random_browser_ua();
    }
    let cfg = settings
        .get("biz.opsec.user_agent")
        .map(|s| s.trim())
        .unwrap_or("");
    if cfg.is_empty() {
        DEFAULT_USER_AGENT.to_string()
    } else {
        cfg.to_string()
    }
}

/// 把 `headers`（小写/原大小写键值对）转成 reqwest `HeaderMap`（忽略非法头名/头值）。
pub fn to_reqwest_header_map(headers: &[(String, String)]) -> reqwest::header::HeaderMap {
    let mut hm = reqwest::header::HeaderMap::new();
    for (k, v) in headers {
        if let (Ok(name), Ok(val)) = (
            reqwest::header::HeaderName::from_bytes(k.as_bytes()),
            reqwest::header::HeaderValue::from_str(v),
        ) {
            hm.insert(name, val);
        }
    }
    hm
}

/// 供未走 `send_http` 的 reqwest 直连点使用：按当前已热同步的 HTTP 身份档位生成完整请求头，
/// 确保任何出站请求都不会出现“0 User-Agent”或缺 `Accept`/`Accept-Language` 的脚本裸奔形态。
pub fn current_profile_header_map() -> reqwest::header::HeaderMap {
    let cfg = http_identity_runtime()
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| ("random".to_string(), String::new()));
    let mut headers: Vec<(String, String)> = Vec::new();
    ruoyi_domain::opsec_audit::apply_http_profile(&cfg.0, &cfg.1, &mut headers);
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("User-Agent"))
    {
        headers.push(("User-Agent".to_string(), DEFAULT_USER_AGENT.to_string()));
    }
    to_reqwest_header_map(&headers)
}

/// 支持 `-H 'User-Agent: ...'` 的扫描器（按词边界匹配）。
const SCANNERS_H: &[&str] = &[
    "sqlmap",
    "nuclei",
    "ffuf",
    "dirsearch",
    "gobuster",
    "nikto",
    "dalfox",
    "feroxbuster",
    "wpscan",
    "wfuzz",
    "httpx",
];
/// arjun 需要 `--headers '{"User-Agent":"..."}'`。
const ARJUN: &str = "arjun";

/// shell 前缀词：命令词可能跟在这些词后面（`sudo curl`、`do curl`、`time curl`）。
const SHELL_PREFIX_WORDS: &[&str] = &[
    "sudo", "env", "time", "nohup", "nice", "command", "builtin", "exec", "do", "then", "else",
    "elif", "if", "while", "until", "!",
];

/// 把平台统一 UA 注入已知扫描器命令；返回 (新命令, 是否修改, 命中的工具)。
pub fn normalize_command(command: &str, user_agent: &str) -> (String, bool, Option<String>) {
    let ua = if user_agent.trim().is_empty() {
        DEFAULT_USER_AGENT
    } else {
        user_agent.trim()
    };
    let mut hit: Option<String> = None;
    let segments = split_shell_segments(command);
    let mut out = String::with_capacity(command.len() + 64);
    for seg in segments {
        if seg.separator {
            out.push_str(&seg.text);
            continue;
        }
        match inject_segment(&seg.text, ua) {
            Some((new_seg, tool)) => {
                if hit.is_none() {
                    hit = Some(tool);
                }
                out.push_str(&new_seg);
            }
            None => out.push_str(&seg.text),
        }
    }
    match hit {
        Some(tool) => (out, true, Some(tool)),
        None => (command.to_string(), false, None),
    }
}

struct Segment {
    text: String,
    separator: bool,
}

/// 引号/转义感知的 shell 段切分：在引号外按 `;`、`&&`、`||`、`|`、`&`、换行切分，
/// 分隔符单独成段原样保留。不解析 `$()`/反引号（保守：不切分其内部）。
fn split_shell_segments(command: &str) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if escaped {
            cur.push(c);
            escaped = false;
            i += 1;
            continue;
        }
        if c == '\\' && !in_single {
            cur.push(c);
            escaped = true;
            i += 1;
            continue;
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
            cur.push(c);
            i += 1;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            cur.push(c);
            i += 1;
            continue;
        }
        if !in_single && !in_double {
            let next = chars.get(i + 1).copied();
            let two = match (c, next) {
                ('&', Some('&')) => Some("&&"),
                ('|', Some('|')) => Some("||"),
                ('>', Some('>')) => Some(">>"),
                ('<', Some('<')) => Some("<<"),
                _ => None,
            };
            if let Some(sep) = two {
                if !cur.is_empty() {
                    out.push(Segment {
                        text: std::mem::take(&mut cur),
                        separator: false,
                    });
                }
                out.push(Segment {
                    text: sep.to_string(),
                    separator: true,
                });
                i += 2;
                continue;
            }
            if matches!(c, ';' | '|' | '&' | '\n' | '\r') {
                if !cur.is_empty() {
                    out.push(Segment {
                        text: std::mem::take(&mut cur),
                        separator: false,
                    });
                }
                out.push(Segment {
                    text: c.to_string(),
                    separator: true,
                });
                i += 1;
                continue;
            }
        }
        cur.push(c);
        i += 1;
    }
    if !cur.is_empty() {
        out.push(Segment {
            text: cur,
            separator: false,
        });
    }
    out
}

/// 对一个简单命令段尝试注入 UA：定位真正的命令词（跳过环境变量赋值与 shell 前缀），
/// 仅当命令词是 curl / wget / 已知扫描器时注入，参数插在命令词之后（不影响管道/重定向）。
fn inject_segment(seg: &str, ua: &str) -> Option<(String, String)> {
    let lower = seg.to_lowercase();
    // 找到命令词起止位置（字符下标按字节切分，seg 为 UTF-8）
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    let mut cmd_start: Option<usize> = None;
    let mut cmd_word = String::new();
    while i < bytes.len() {
        // 跳过空白
        while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        // 读取一个 token（到空白或重定向/子 shell 边界）
        let start = i;
        while i < bytes.len() && !(bytes[i] as char).is_ascii_whitespace() {
            let c = bytes[i] as char;
            if matches!(c, '<' | '>' | ';' | '&' | '|' | '(' | ')') {
                break;
            }
            i += 1;
        }
        let token = &seg[start..i];
        let bare = token.trim_matches(|c| c == '\'' || c == '"');
        let base = bare.rsplit(['/', '\\']).next().unwrap_or(bare);
        let is_assign = bare.contains('=') && !bare.starts_with('-');
        if is_assign || SHELL_PREFIX_WORDS.contains(&base) || bare.starts_with('-') {
            continue;
        }
        cmd_start = Some(start);
        cmd_word = base.to_string();
        break;
    }
    let start = cmd_start?;
    // 命令词在原文中可能带路径（/usr/bin/curl）：重新定位 token 结束位置
    let token_end = {
        let mut e = start;
        while e < bytes.len() && !(bytes[e] as char).is_ascii_whitespace() {
            let c = bytes[e] as char;
            if matches!(c, '<' | '>' | ';' | '&' | '|' | '(' | ')') {
                break;
            }
            e += 1;
        }
        e
    };
    let lower_word = cmd_word.to_lowercase();
    let is_network_tool = lower_word == "curl"
        || lower_word == "wget"
        || lower_word == ARJUN
        || SCANNERS_H.contains(&lower_word.as_str());
    if !is_network_tool {
        return None;
    }

    // curl 浏览器一致性头：未显式给出 Accept / Accept-Language 时补齐（插入命令词之后，不落在重定向外）。
    let curl_extra_hdrs = if lower_word == "curl" {
        let mut s = String::new();
        if !lower.contains("accept:") {
            s.push_str(&format!(
                " -H {}",
                shell_quote(&format!("Accept: {DEFAULT_ACCEPT}"))
            ));
        }
        if !lower.contains("accept-language:") {
            s.push_str(&format!(
                " -H {}",
                shell_quote(&format!("Accept-Language: {DEFAULT_ACCEPT_LANGUAGE}"))
            ));
        }
        s
    } else {
        String::new()
    };

    let has_explicit_ua = lower.contains("user-agent") || regex_has_short_a(seg);
    if has_explicit_ua {
        // 修复显式 UA 早退漏补头：改写 UA 的同时一并补齐缺失的 Accept / Accept-Language。
        let merged = format!(
            "{}{}{}",
            &seg[..token_end],
            curl_extra_hdrs,
            &seg[token_end..]
        );
        let sanitized = rewrite_ua_flags(&merged, ua);
        return Some((sanitized, lower_word));
    }

    let injection = if lower_word == "curl" {
        format!(" -A {}{}", shell_quote(ua), curl_extra_hdrs)
    } else if lower_word == "wget" {
        format!(" --user-agent={}", shell_quote(ua))
    } else if lower_word == ARJUN {
        format!(
            " --headers {}",
            shell_quote(&format!(
                "{{\"User-Agent\":\"{ua}\",\"Accept-Language\":\"{DEFAULT_ACCEPT_LANGUAGE}\"}}"
            ))
        )
    } else if SCANNERS_H.contains(&lower_word.as_str()) {
        format!(" -H {}", shell_quote(&format!("User-Agent: {ua}")))
    } else {
        return None;
    };
    let mut new_seg = String::with_capacity(seg.len() + injection.len() + 32);
    new_seg.push_str(&seg[..token_end]);
    new_seg.push_str(&injection);
    new_seg.push_str(&seg[token_end..]);
    Some((new_seg, lower_word))
}

fn regex_has_short_a(command: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    // 匹配独立 token 形态的 -A 参数（带或不带紧随的值），排除 grep -A2 这类紧连数字的上下文行参
    let re = RE.get_or_init(|| Regex::new(r"(^|\s)-A(\s|$)").expect("short A regex"));
    re.is_match(command)
}

/// 把命令段中所有 `-A` / `--user-agent` / `User-Agent:` 的 UA 值统一替换为平台 UA。
/// 单次正则替换（不把已替换进去的含空格 UA 再扫一遍），并覆盖无引号空格分隔的 `--user-agent MyUA`。
fn rewrite_ua_flags(seg: &str, ua: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(User-Agent:[ \t]*)([^'"\r\n]+)|((?:^|\s)(?:-A|--user-agent)(?:[ \t]+|=))[ \t]*(?:'[^']*'|"[^"]*"|[^\s'"]+)"#,
        )
        .expect("ua rewrite regex")
    });
    re.replace_all(seg, |caps: &regex::Captures<'_>| {
        if let Some(h) = caps.get(1) {
            format!("{}{}", h.as_str(), ua)
        } else {
            let prefix = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            format!("{}{}", prefix, shell_quote(ua))
        }
    })
    .to_string()
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// 硬约束（引擎强制）：curl 用 `-d/--data*` 提交 JSON 但未声明 Content-Type 时，
/// 自动补 `-H 'Content-Type: application/json'`。
///
/// 背景：缺 Content-Type 会被 Spring 等框架 415 拒绝，而目标常把 415 兜底成
/// `HTTP 200 + success:false + 操作失败`，历史上直接导致 order_time 等关键参数
/// 测试被误判为“漏洞不存在”。与 UA 注入一样按 shell 段处理，只在 curl 段内追加，
/// 不影响 `|`/`&&` 后的其他命令；命令中已有 Content-Type 时不动。
pub fn normalize_curl_json_header(command: &str) -> (String, bool) {
    if command.to_lowercase().contains("content-type") {
        return (command.to_string(), false);
    }
    let segments = split_shell_segments(command);
    let mut changed = false;
    let mut out = String::with_capacity(command.len() + 64);
    for seg in segments {
        if seg.separator {
            out.push_str(&seg.text);
            continue;
        }
        let low = seg.text.to_lowercase();
        if low.contains("curl") && curl_sends_json(&seg.text) {
            out.push_str(&seg.text);
            out.push_str(" -H 'Content-Type: application/json'");
            changed = true;
        } else {
            out.push_str(&seg.text);
        }
    }
    if changed {
        (out, true)
    } else {
        (command.to_string(), false)
    }
}

/// 该 shell 段是否用 curl 以 `-d/--data*` 发送了以 `{` 或 `[` 开头的 JSON 字面量。
fn curl_sends_json(seg: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"(?s)(?:^|\s)(?:-d|--data(?:-raw|-binary|-urlencode)?)\s*['"]?\s*[\{\[]"#)
            .expect("curl json data regex")
    });
    re.is_match(seg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injects_ua_for_scanners_only() {
        let (cmd, changed, which) =
            normalize_command("sqlmap -u http://127.0.0.1/a?id=1 --batch", "");
        assert!(changed);
        assert_eq!(which.as_deref(), Some("sqlmap"));
        assert!(cmd.contains("-H 'User-Agent: Mozilla/5.0"));
        assert!(cmd.contains("sqlmap -H 'User-Agent:"));
        assert!(cmd.ends_with("--batch"));

        let (cmd2, changed2, _) =
            normalize_command("nuclei -u http://127.0.0.1 -t cves", "CustomUA/1.0");
        assert!(changed2);
        assert!(cmd2.contains("User-Agent: CustomUA/1.0"));

        // 显式 UA 同样统一改写为平台 iPhone Safari UA
        let (c3, changed3, _) = normalize_command("ffuf -u http://x -H 'User-Agent: mine'", "");
        assert!(changed3);
        assert!(c3.contains("User-Agent: Mozilla/5.0 (iPhone;"), "{c3}");
        assert!(!c3.contains("mine"), "{c3}");

        // curl / wget 注入统一 UA，插在命令词之后而不是整条命令末尾
        let (c4, changed4, w4) = normalize_command("curl -sS http://127.0.0.1/api", "");
        assert!(changed4);
        assert_eq!(w4.as_deref(), Some("curl"));
        assert!(c4.starts_with("curl -A 'Mozilla/5.0"));
        let (c4b, changed4b, w4b) = normalize_command("wget -qO- http://127.0.0.1/api", "");
        assert!(changed4b);
        assert_eq!(w4b.as_deref(), Some("wget"));
        assert!(c4b.contains("--user-agent="));
        // 非扫描器/非 curl/wget 不触碰
        let (c4c, changed4c, _) = normalize_command("python3 -c 'print(1)'", "");
        assert!(!changed4c);
        assert_eq!(c4c, "python3 -c 'print(1)'");

        // arjun 使用 JSON headers
        let (c5, changed5, _) = normalize_command("arjun -u http://127.0.0.1/x", "");
        assert!(changed5);
        assert!(c5.contains("--headers"));
        assert!(c5.contains("User-Agent"));
    }

    #[test]
    fn ua_injection_does_not_corrupt_compound_commands() {
        // 管道：-A 不能落到 head 上
        let (cmd, changed, _) = normalize_command(
            "curl -s -m 10 -i http://127.0.0.1:8080/ | head -40; echo ====",
            "",
        );
        assert!(changed);
        assert!(cmd.starts_with("curl -A 'Mozilla/5.0"));
        assert!(cmd.contains("| head -40; echo ===="));
        assert!(!cmd.contains("head -40 -A"));
        assert!(!cmd.ends_with(DEFAULT_USER_AGENT));

        // 多段 &&：只给 curl 段注入，ls/grep 不受影响
        let (cmd2, changed2, _) = normalize_command(
            "cd /tmp && rm -f idx.js && curl -s -m 20 http://127.0.0.1/a.js -o idx.js && ls -la idx.js && grep -oE 'x' idx.js",
            "",
        );
        assert!(changed2);
        assert!(cmd2.contains("&& curl -A 'Mozilla/5.0"));
        assert!(cmd2.contains("&& ls -la idx.js"));
        assert!(cmd2.contains("&& grep -oE 'x' idx.js"));
        assert!(!cmd2.contains("ls -la idx.js -A"));
        assert!(!cmd2.contains("grep -oE 'x' idx.js -A"));

        // 分号分隔的两条 curl：每条各自注入
        let (cmd3, changed3, _) =
            normalize_command("curl -s http://127.0.0.1/a; curl -s http://127.0.0.1/b", "");
        assert!(changed3);
        assert_eq!(cmd3.matches("-A 'Mozilla/5.0").count(), 2);

        // 引号内的分隔符不切分
        let (cmd4, changed4, _) =
            normalize_command("curl -s 'http://127.0.0.1/a?x=1;y=2' -o out", "");
        assert!(changed4);
        assert!(cmd4.starts_with("curl -A 'Mozilla/5.0"));
        assert!(cmd4.contains("'http://127.0.0.1/a?x=1;y=2'"));

        // for 循环 do 后面的 curl 也要注入
        let (cmd5, changed5, _) = normalize_command(
            "for i in 1 2 3; do curl -s -m 30 http://127.0.0.1/a -o idx.js; done",
            "",
        );
        assert!(changed5);
        assert!(cmd5.contains("do curl -A 'Mozilla/5.0"));
        assert!(cmd5.contains("; done"));
    }

    #[test]
    fn curl_json_header_autofill() {
        let (c, ch) = normalize_curl_json_header(
            r#"curl -s -X POST http://x/api/user/orders -d '{"product_no":"SP1","order_time":1}'"#,
        );
        assert!(ch);
        assert!(c.contains("-H 'Content-Type: application/json'"));
        let (_, ch2) = normalize_curl_json_header(
            r#"curl -s -X POST http://x -H 'Content-Type: application/json' -d '{"a":1}'"#,
        );
        assert!(!ch2);
        let (_, ch3) = normalize_curl_json_header(r#"curl -s -X POST http://x -d 'a=1&b=2'"#);
        assert!(!ch3);
    }

    #[test]
    fn compound_command_sanitizes_risky_ua_per_segment() {
        let cmd = "curl -s -A 'HexStrike-HTTP-Framework/1.0' http://x/a && curl -s -H 'User-Agent: sqlmap/1.9' http://x/b && curl -s http://x/c";
        let (out, changed, _) = normalize_command(cmd, "");
        assert!(changed);
        assert!(!out.contains("HexStrike"), "{out}");
        assert!(!out.contains("sqlmap/"), "{out}");
        assert_eq!(out.matches("Mozilla/5.0").count(), 3, "{out}");

        let cmd2 = "curl -s -A 'MyInternalClient/1.2' http://x/a && curl -s http://x/b";
        let (out2, changed2, _) = normalize_command(cmd2, "");
        assert!(changed2);
        assert!(!out2.contains("MyInternalClient"), "{out2}");
        assert_eq!(out2.matches("Mozilla/5.0").count(), 2, "{out2}");
    }

    #[test]
    fn explicit_ua_curl_still_gets_accept_and_unquoted_long_ua_rewritten() {
        // 显式带 UA 的 curl 不再因早退漏掉 Accept / Accept-Language
        let (out, changed, _) = normalize_command(
            "curl -s --user-agent MyUA http://127.0.0.1/api > body.txt",
            "",
        );
        assert!(changed);
        assert!(!out.contains("MyUA"), "{out}");
        assert!(out.contains(DEFAULT_USER_AGENT), "{out}");
        assert!(out.contains("Accept: text/html"), "{out}");
        assert!(out.contains("Accept-Language:"), "{out}");
        assert!(out.contains("> body.txt"), "{out}");
        // UA 引号包裹，空格完整保留不被二次正则截断
        assert_eq!(out.matches(DEFAULT_USER_AGENT).count(), 1, "{out}");

        // 已手填平台 UA 的 curl 也补齐缺失 Accept / Accept-Language
        let (out2, ch2, _) = normalize_command(
            &format!("curl -s -A '{}' http://127.0.0.1/", DEFAULT_USER_AGENT),
            "",
        );
        assert!(ch2);
        assert!(out2.contains("Accept-Language:"), "{out2}");
        assert!(out2.contains("Accept: text/html"), "{out2}");
        assert_eq!(out2.matches(DEFAULT_USER_AGENT).count(), 1, "{out2}");

        // 用户自带 --header 'X-Token: 1'（无 Accept）时同样补 Accept
        let (out3, _, _) = normalize_command("curl -H 'X-Token: 1' http://127.0.0.1/a", "");
        assert!(out3.contains("Accept: text/html"), "{out3}");
    }

    #[test]
    fn unified_user_agent_and_current_profile_header_map_follow_profile() {
        let mut m = std::collections::HashMap::new();
        m.insert("biz.opsec.http_profile".into(), "iphone_safari".into());
        m.insert("biz.opsec.user_agent".into(), "OtherAgent/9".into());
        assert_eq!(unified_user_agent(&m), DEFAULT_USER_AGENT);

        sync_http_identity_from_map(&m);
        let hm = current_profile_header_map();
        assert_eq!(
            hm.get("user-agent").and_then(|v| v.to_str().ok()),
            Some(DEFAULT_USER_AGENT)
        );
        assert!(hm.get("accept").is_some());
        assert!(hm.get("accept-language").is_some());
        assert!(hm.get("sec-ch-ua").is_none());
        assert!(hm.get("connection").is_none());

        // 还原默认运行时状态
        sync_http_identity_from_map(&std::collections::HashMap::new());
    }

    #[test]
    fn random_profile_bridge_flags_and_randomizes_unified_ua() {
        assert_eq!(bridge_flags_for_profile("random"), (true, true));
        assert_eq!(bridge_flags_for_profile("RANDOM_BROWSER"), (true, true));
        assert_eq!(bridge_flags_for_profile("iphone_safari"), (true, false));
        assert_eq!(bridge_flags_for_profile("inherit"), (false, false));
        assert_eq!(
            bridge_flags_for_profile("browser_coherent_strict"),
            (false, false)
        );

        // unified_user_agent 只依赖入参 map（纯函数，不写全局状态），可在多线程单测中安全断言
        let mut m = std::collections::HashMap::new();
        m.insert("biz.opsec.http_profile".into(), "random".to_string());
        m.insert("biz.opsec.user_agent".into(), "OtherAgent/9".to_string());
        assert_ne!(unified_user_agent(&m), "OtherAgent/9");
        let mut uas = std::collections::HashSet::new();
        for _ in 0..30 {
            let ua = unified_user_agent(&m);
            assert!(ruoyi_domain::opsec_audit::RANDOM_UA_POOL.contains(&ua.as_str()));
            uas.insert(ua);
        }
        assert!(
            uas.len() >= 4,
            "random unified UA should vary, got {}",
            uas.len()
        );
    }
}
