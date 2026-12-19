//! 执行器层流量身份统一（对齐 Pojun `opsec`）：提示词层引导模型带统一 UA，这里做兜底——
//! 对已知扫描器命令在真正执行前补齐平台统一浏览器 UA（不改 curl/python/未知命令；
//! 命令中已有 `User-Agent`/`-A` 时不动），保证同一任务内工具特征一致。

use regex::Regex;
use std::sync::OnceLock;

pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
pub const DEFAULT_ACCEPT_LANGUAGE: &str = "zh-CN,zh;q=0.9,en;q=0.8";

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

fn scanner_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)(^|[\s;&|(`])(sqlmap|nuclei|ffuf|dirsearch|gobuster|nikto|dalfox|feroxbuster|wpscan|wfuzz|httpx|arjun)(\s|$)").expect("opsec regex"))
}

/// 把平台统一 UA 注入已知扫描器命令；返回 (新命令, 是否修改, 命中的扫描器)。
pub fn normalize_command(command: &str, user_agent: &str) -> (String, bool, Option<String>) {
    let ua = if user_agent.trim().is_empty() {
        DEFAULT_USER_AGENT
    } else {
        user_agent.trim()
    };
    let lower = command.to_lowercase();
    // 已有显式 UA 时不覆盖（尊重模型/用户设置）
    if lower.contains("user-agent") || lower.contains("--user-agent") || regex_has_short_a(command)
    {
        return (command.to_string(), false, None);
    }
    let Some(cap) = scanner_re().captures(command) else {
        // curl / wget：补充统一浏览器 UA（已有显式 UA 时不覆盖）
        let lower_cmd = command.to_lowercase();
        let has_word = |w: &str| {
            lower_cmd
                .split(|c: char| c.is_whitespace() || c == ';' || c == '&' || c == '|')
                .any(|x| x == w)
        };
        if has_word("curl") {
            return (
                format!("{command} -A {}", shell_quote(ua)),
                true,
                Some("curl".into()),
            );
        }
        if has_word("wget") {
            return (
                format!("{command} --user-agent={}", shell_quote(ua)),
                true,
                Some("wget".into()),
            );
        }
        return (command.to_string(), false, None);
    };
    let scanner = cap
        .get(2)
        .map(|m| m.as_str().to_lowercase())
        .unwrap_or_default();
    let injected = if scanner == ARJUN {
        format!(
            "{command} --headers {}",
            shell_quote(&format!(
                "{{\"User-Agent\":\"{ua}\",\"Accept-Language\":\"{DEFAULT_ACCEPT_LANGUAGE}\"}}"
            ))
        )
    } else if SCANNERS_H.contains(&scanner.as_str()) {
        format!("{command} -H {}", shell_quote(&format!("User-Agent: {ua}")))
    } else {
        return (command.to_string(), false, None);
    };
    (injected, true, Some(scanner))
}

fn regex_has_short_a(command: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(^|\s)-A(\s|$)").expect("short A regex"));
    re.is_match(command)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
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
        assert!(cmd.starts_with("sqlmap -u http://127.0.0.1/a?id=1 --batch"));

        let (cmd2, changed2, _) =
            normalize_command("nuclei -u http://127.0.0.1 -t cves", "CustomUA/1.0");
        assert!(changed2);
        assert!(cmd2.contains("User-Agent: CustomUA/1.0"));

        // 已有 UA 不重复注入
        let (_, changed3, _) = normalize_command("ffuf -u http://x -H 'User-Agent: mine'", "");
        assert!(!changed3);

        // curl / wget 注入统一 UA
        let (c4, changed4, w4) = normalize_command("curl -sS http://127.0.0.1/api", "");
        assert!(changed4);
        assert_eq!(w4.as_deref(), Some("curl"));
        assert!(c4.contains("-A 'Mozilla/5.0"));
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
}
