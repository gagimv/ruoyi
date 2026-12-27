//! 从 shell 命令中抽取网络连接目标（host / IP / CIDR），供执行前 Scope / RoE 硬闸使用。
//!
//! 设计移植并增强自 Decepticon（Apache-2.0）`middleware/_command_targets.py`：
//! - fail-closed：未命中精确工具提取器时，对命令段内所有形似主机/IP/CIDR 的 token 做兜底扫描，
//!   宁可多抽交范围校验拒绝，也不因未知工具漏放；
//! - 精确排除选项值（如 nmap 的 `-iL targets.txt -oA out`、ssh 的 `-i key.pem`），避免把本地文件名当目标；
//! - 防 URL userinfo 绕过（`http://in-scope@evil.com/` 取真实连接主机 `evil.com`）；
//! - 非标准 IPv4 归一（packed integer `2852039166`、hex `0xa9fea9fe`、八进制补零 `0251.0376...`、短八位组 `127.1`）
//!   统一按 libc `inet_aton` 语义还原为标准点分十进制，防绕过 IP 黑名单/云元数据保护；
//! - 按 shell 分隔符（`; | || && & 换行`）逐段处理（优于只识别首命令的工具匹配），支持 `bash -c` 内层递归；
//! - 只抽取外层连接目标：对 `curl 'http://target/fetch?url=http://169.254.169.254/'` 这类 SSRF 测试 URL，
//!   抽取的是 `target`（外层连接主机）而非查询参数里的内层 URL，避免误拦合法的 SSRF 验证。

use regex::Regex;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::OnceLock;

/// 不会同时是已委派 DNS TLD 的本地文件扩展名（宁可多抽不可漏抽：`.sh/.py/.md/.zip` 等真实 TLD 绝不在此列）。
const NON_TARGET_EXTENSIONS: &[&str] = &[
    "pem", "key", "crt", "csr", "cer", "der", "p12", "pfx", "txt", "log", "json", "yaml", "yml",
    "conf", "cfg", "ini", "toml", "csv", "tsv", "xml", "html", "htm", "rst", "rb", "ps1", "bat",
    "pcap", "pcapng", "bin", "out", "tmp", "bak", "lst", "db", "sqlite", "sqlite3", "gz", "tar",
    "7z", "rar",
];

const SCRIPT_EXTS: &[&str] = &[
    ".py", ".sh", ".bash", ".rb", ".pl", ".php", ".js", ".mjs", ".ts", ".ps1", ".lua", ".r",
];

fn ip_in_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){3}(?:/\d{1,3})?").unwrap()
    })
}

fn parse_inet_part(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        u64::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// libc `inet_aton` 语义的宽松 IPv4 解析（返回 32 位整数）。调用方负责 1 段形式的端口阈值判断。
pub fn inet_aton_u32(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 4 || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for p in &parts {
        if p.starts_with('-') || p.starts_with('+') || p.contains(char::is_whitespace) {
            return None;
        }
        vals.push(parse_inet_part(p)?);
    }
    let v = match vals.len() {
        4 => {
            if vals.iter().any(|&x| x > 0xff) {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            (vals[0] << 24) | (vals[1] << 16) | vals[2]
        }
        2 => {
            if vals[0] > 0xff || vals[1] > 0xffffff {
                return None;
            }
            (vals[0] << 24) | vals[1]
        }
        _ => {
            if vals[0] > 0xffffffff {
                return None;
            }
            vals[0]
        }
    };
    Some(v as u32)
}

fn u32_to_ipv4(v: u32) -> String {
    Ipv4Addr::new(
        ((v >> 24) & 0xff) as u8,
        ((v >> 16) & 0xff) as u8,
        ((v >> 8) & 0xff) as u8,
        (v & 0xff) as u8,
    )
    .to_string()
}

/// 将 IP 字面量归一为规范字符串（IPv4 点分十进制 / IPv6 压缩形式）；支持 packed/hex/octal/short IPv4。
pub fn canonical_ip_literal(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.starts_with('[') && s.ends_with(']') {
        s = &s[1..s.len() - 1];
    }
    if s.is_empty() {
        return None;
    }
    if let Ok(v6) = Ipv6Addr::from_str(s) {
        return Some(v6.to_string());
    }
    if let Ok(v4) = Ipv4Addr::from_str(s) {
        return Some(v4.to_string());
    }
    let lower = s.to_ascii_lowercase();
    let is_hex = lower.starts_with("0x");
    let as_int = if s.contains('.') {
        None
    } else if is_hex {
        u64::from_str_radix(&lower[2..], 16).ok()
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        s.parse::<u64>().ok()
    } else {
        None
    };
    // 1 段数字仅在 hex 或 >=2^24 时视为 packed IPv4，避免把端口号 `8080` 变成 IP。
    let should_try_inet = s.contains('.') || is_hex || as_int.is_some_and(|v| v >= (1u64 << 24));
    if should_try_inet {
        if let Some(v) = inet_aton_u32(s) {
            return Some(u32_to_ipv4(v));
        }
    }
    None
}

/// 解析 IPv4/IPv6 CIDR token（`ip/prefix`），返回 `(规范基址, 前缀长度)`。
pub fn canonical_cidr(raw: &str) -> Option<(String, u8)> {
    let (ip_s, prefix_s) = raw.trim().split_once('/')?;
    if !prefix_s.chars().all(|c| c.is_ascii_digit()) || prefix_s.is_empty() {
        return None;
    }
    let p: u8 = prefix_s.parse().ok()?;
    let canon_ip = canonical_ip_literal(ip_s)?;
    if let Ok(v4) = Ipv4Addr::from_str(&canon_ip) {
        if p > 32 {
            return None;
        }
        let net_u32 = u32::from(v4) & if p == 0 { 0 } else { u32::MAX << (32 - p) };
        return Some((format!("{}/{}", u32_to_ipv4(net_u32), p), p));
    }
    if let Ok(v6) = Ipv6Addr::from_str(&canon_ip) {
        if p > 128 {
            return None;
        }
        let mask: u128 = if p == 0 { 0 } else { u128::MAX << (128 - p) };
        let net = Ipv6Addr::from(u128::from(v6) & mask);
        return Some((format!("{}/{}", net, p), p));
    }
    None
}

fn strip_scheme_and_authority(raw: &str) -> String {
    let s = raw.trim();
    let rest = match s.find("://") {
        Some(i) => &s[i + 3..],
        None => s,
    };
    let auth_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    rest[..auth_end].to_string()
}

/// 规范化主机字符串：去 scheme、userinfo、端口、IPv6 方括号、尾随点并小写；保留 `*.` 前缀。
pub fn canon_host(raw: &str) -> String {
    let auth = strip_scheme_and_authority(raw);
    let no_user = auth.rsplit('@').next().unwrap_or(&auth);
    let host = if no_user.starts_with('[') {
        no_user
            .find(']')
            .map(|i| no_user[1..i].to_string())
            .unwrap_or_else(|| no_user.to_string())
    } else if no_user.matches(':').count() == 1 {
        no_user.split(':').next().unwrap_or("").to_string()
    } else {
        no_user.to_string()
    };
    let wildcard = host.starts_with("*.");
    let trimmed = if wildcard { &host[2..] } else { &host };
    let lower = trimmed.trim_end_matches('.').to_ascii_lowercase();
    let canon = canonical_ip_literal(&lower).unwrap_or(lower);
    if wildcard {
        format!("*.{canon}")
    } else {
        canon
    }
}

/// 是否像合法目标主机（host / IP / CIDR）；排除本地文件路径、非 TLD 文件扩展与纯数字末段版本号。
pub fn is_valid_target_host(canon: &str) -> bool {
    if canon.len() < 3 || canon.len() > 253 || canon.starts_with(['-', '*']) {
        return false;
    }
    if canon.contains('/') {
        return canonical_cidr(canon).is_some();
    }
    if canonical_ip_literal(canon).is_some() {
        return true;
    }
    if canon.starts_with("./")
        || canon.starts_with("~/")
        || canon.contains('\\')
        || canon.chars().any(char::is_whitespace)
    {
        return false;
    }
    if !canon.contains('.') {
        return false;
    }
    if !canon
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return false;
    }
    let labels: Vec<&str> = canon.split('.').collect();
    for l in &labels {
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') {
            return false;
        }
    }
    let last = labels[labels.len() - 1];
    if last.len() < 2 || last.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if NON_TARGET_EXTENSIONS.contains(&last) {
        return false;
    }
    true
}

/// 判断是否为云元数据服务主机（直接由 Runner/沙箱访问会泄露宿主云凭据，默认禁止）。
pub fn is_cloud_metadata_host(raw_host: &str) -> bool {
    let h = canon_host(raw_host);
    matches!(
        h.as_str(),
        "169.254.169.254"
            | "fd00:ec2::254"
            | "100.100.100.200"
            | "metadata.google.internal"
            | "metadata.azure.com"
    )
}

/// POSIX 风格轻量 shell 分词：按分隔符切段，处理单/双引号与反斜杠转义；引号未闭合时退回空白分词（fail-closed）。
fn split_shell_segments(command: &str) -> Vec<Vec<String>> {
    let mut segs: Vec<Vec<String>> = Vec::new();
    let mut cur_seg: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = command.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    let flush_tok = |cur: &mut String, seg: &mut Vec<String>, has: &mut bool| {
        if *has || !cur.is_empty() {
            seg.push(std::mem::take(cur));
            *has = false;
        }
    };
    let flush_seg = |seg: &mut Vec<String>, segs: &mut Vec<Vec<String>>| {
        if !seg.is_empty() {
            segs.push(std::mem::take(seg));
        }
    };

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(&n) = chars.peek() {
                    if matches!(n, '"' | '\\' | '$' | '`') {
                        cur.push(chars.next().unwrap_or(n));
                    } else {
                        cur.push('\\');
                    }
                } else {
                    cur.push('\\');
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    has_token = true;
                }
            }
            ' ' | '\t' | '\r' => {
                flush_tok(&mut cur, &mut cur_seg, &mut has_token);
            }
            '\n' | ';' => {
                flush_tok(&mut cur, &mut cur_seg, &mut has_token);
                flush_seg(&mut cur_seg, &mut segs);
            }
            '|' | '&' => {
                flush_tok(&mut cur, &mut cur_seg, &mut has_token);
                if chars.peek() == Some(&c) {
                    chars.next();
                }
                flush_seg(&mut cur_seg, &mut segs);
            }
            '(' | ')' => {
                flush_tok(&mut cur, &mut cur_seg, &mut has_token);
                flush_seg(&mut cur_seg, &mut segs);
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    flush_tok(&mut cur, &mut cur_seg, &mut has_token);
    flush_seg(&mut cur_seg, &mut segs);
    if in_single || in_double {
        // 引号未闭合：退回纯空白切分，确保不因为解析失败返回空目标而 fail-open。
        let words: Vec<String> = command.split_whitespace().map(str::to_string).collect();
        return vec![words];
    }
    segs
}

fn base_tool_name(tok: &str) -> String {
    tok.rsplit(['/', '\\'])
        .next()
        .unwrap_or(tok)
        .to_ascii_lowercase()
}

fn option_takes_value(opt: &str, known: &[&str]) -> bool {
    if opt.contains('=') {
        return false;
    }
    known.contains(&opt)
}

/// 从 shell token 的 URL authority 提取真实连接主机（仅外层 URL，不递归抽取查询参数里的嵌套 URL）。
fn extract_url_authority_host(token: &str) -> Option<String> {
    let pos = token.find("://")?;
    let scheme = &token[..pos];
    if scheme.is_empty()
        || !scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let h = canon_host(&token[pos..]);
    if is_valid_target_host(&h) {
        Some(h)
    } else {
        None
    }
}

fn push_candidate(out: &mut BTreeSet<String>, raw: &str) {
    let t = raw
        .trim()
        .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'))
        .to_string();
    if t.is_empty() {
        return;
    }
    if t.contains('/') && canonical_cidr(&t).is_some() {
        if let Some((cidr, _)) = canonical_cidr(&t) {
            out.insert(cidr);
        }
        return;
    }
    let c = canon_host(&t);
    if is_valid_target_host(&c) {
        out.insert(c);
    }
}

fn segment_leading_tool(tokens: &[String]) -> String {
    let mut i = 0;
    while i < tokens.len() {
        let t = &tokens[i];
        i += 1;
        if t.starts_with('-') {
            continue;
        }
        if t.contains('=') && !t.contains("://") {
            let key = t.split('=').next().unwrap_or("");
            if key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            {
                continue; // 环境变量前缀 FOO=bar
            }
        }
        let b = base_tool_name(t);
        if matches!(b.as_str(), "sudo" | "nohup" | "env" | "stdbuf") {
            continue;
        }
        if b == "timeout" {
            // 跳过 timeout 的时长参数
            if i < tokens.len() && tokens[i].chars().next().is_some_and(|c| c.is_ascii_digit()) {
                i += 1;
            }
            continue;
        }
        return b;
    }
    String::new()
}

fn looks_like_script_arg(tok: &str) -> bool {
    let l = tok.to_ascii_lowercase();
    SCRIPT_EXTS.iter().any(|e| l.ends_with(e))
        && !l.contains("://")
        && l.split('/').next_back().is_some_and(|n| n.contains('.'))
}

fn non_target_mask(tokens: &[String], tool: &str) -> Vec<bool> {
    // Header / UA / Cookie / POST body / 表单 / 代理等参数值不是目标主机（里面常有 Chrome/126.0.0.0 版本号、IP 或邮箱）
    let mut non_target_opts: Vec<&str> = vec![
        "-H",
        "--header",
        "-A",
        "--user-agent",
        "-b",
        "--cookie",
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "-F",
        "--form",
        "--form-string",
        "-X",
        "--request",
        "-e",
        "--referer",
        "--proxy",
        "--proxy-user",
        "--proxy-header",
        "--connect-to",
    ];
    if tool == "curl" {
        non_target_opts.push("-x");
    }
    let mut mask = vec![false; tokens.len()];
    let mut i = 0;
    while i < tokens.len() {
        if non_target_opts.contains(&tokens[i].as_str()) {
            mask[i] = true;
            if i + 1 < tokens.len() {
                mask[i + 1] = true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    mask
}

fn process_segment(tokens: &[String], depth: usize, out: &mut BTreeSet<String>) {
    if tokens.is_empty() || depth > 4 {
        return;
    }
    let tool = segment_leading_tool(tokens);
    let mask = non_target_mask(tokens, &tool);

    // 1) 非掩码 token 的 URL 外层 authority 与 `bash -c` 内层命令
    for (i, t) in tokens.iter().enumerate() {
        if mask[i] {
            continue;
        }
        if let Some(h) = extract_url_authority_host(t) {
            out.insert(h);
        } else if let Some(eq) = t.find('=') {
            let val = &t[eq + 1..];
            if val.contains("://") {
                if let Some(h) = extract_url_authority_host(val) {
                    out.insert(h);
                }
            }
        }
    }
    if matches!(tool.as_str(), "bash" | "sh" | "zsh" | "dash") {
        for pair in tokens.windows(2) {
            if pair[0] == "-c" || pair[0] == "-lc" {
                for sub in split_shell_segments(&pair[1]) {
                    process_segment(&sub, depth + 1, out);
                }
            }
        }
    }

    // 2) 非掩码、非 URL token 中的显式 IP / CIDR 字面量（避免把 SSRF URL 查询串/Header/UA/Body 里的 IP 当目标）
    for (i, t) in tokens.iter().enumerate() {
        if mask[i] || t.contains("://") {
            continue;
        }
        for m in ip_in_token_re().find_iter(t) {
            push_candidate(out, m.as_str());
        }
    }

    // 3) 精确工具提取器（跳过选项值）；未命中时走 fail-closed token 兜底
    let tool_args_start = tokens
        .iter()
        .position(|t| base_tool_name(t) == tool && !t.contains('='))
        .map(|i| i + 1)
        .unwrap_or(0);

    if matches!(tool.as_str(), "nmap" | "masscan" | "rustscan" | "naabu") {
        const SKIP_OPTS: &[&str] = &[
            "-iL",
            "--input-file",
            "-o",
            "-oA",
            "-oN",
            "-oG",
            "-oX",
            "-oS",
            "-p",
            "--ports",
            "--script",
            "--script-args",
            "-D",
            "--decoy",
            "-S",
            "--source-ip",
            "-g",
            "--source-port",
            "--spoof-mac",
            "--max-rate",
            "--min-rate",
            "--max-retries",
            "--host-timeout",
            "--scan-delay",
            "--max-scan-delay",
            "--top-ports",
            "--exclude",
            "--excludefile",
            "-e",
            "--interface",
            "--proxies",
            "--dns-servers",
            "--max-parallelism",
            "--min-parallelism",
            "-T",
            "-T0",
            "-T1",
            "-T2",
            "-T3",
            "-T4",
            "-T5",
            "-s",
            "--servicetype",
        ];
        let mut skip = false;
        for tok in &tokens[tool_args_start..] {
            if skip {
                skip = false;
                continue;
            }
            if tok.starts_with('-') {
                if option_takes_value(tok, SKIP_OPTS) {
                    skip = true;
                }
                continue;
            }
            push_candidate(out, tok);
        }
        return;
    }

    if matches!(tool.as_str(), "ssh" | "scp" | "sftp") {
        const SSH_SKIP_OPTS: &[&str] = &[
            "-i", "-p", "-P", "-o", "-l", "-L", "-R", "-W", "-b", "-c", "-D", "-E", "-F", "-I",
            "-J", "-m", "-O", "-S", "-w", "-B",
        ];
        let mut skip = false;
        for tok in &tokens[tool_args_start..] {
            if skip {
                skip = false;
                continue;
            }
            if tok.starts_with('-') {
                if option_takes_value(tok, SSH_SKIP_OPTS) {
                    skip = true;
                }
                continue;
            }
            push_candidate(out, tok);
        }
        return;
    }

    let is_impacket = tool.starts_with("impacket-")
        || [
            "psexec.py",
            "wmiexec.py",
            "smbexec.py",
            "atexec.py",
            "secretsdump.py",
            "getuserspns.py",
            "getnpusers.py",
        ]
        .iter()
        .any(|n| tool.ends_with(n));
    if is_impacket {
        for tok in &tokens[tool_args_start..] {
            if let Some(at) = tok.rfind('@') {
                let host_part = &tok[at + 1..];
                push_candidate(out, host_part.split(':').next().unwrap_or(host_part));
            }
        }
        // impacket 同时可能有目标位置参数
    }

    // fail-closed 兜底扫描：所有 host/IP/CIDR 形 token（解释器脚本文件名参数除外）
    let interpreter_skip_script = matches!(
        tool.as_str(),
        "python"
            | "python3"
            | "python2"
            | "perl"
            | "ruby"
            | "php"
            | "node"
            | "nodejs"
            | "bash"
            | "sh"
            | "zsh"
    ) || tool.starts_with("python");
    let mut skipped_script = false;
    for (idx, tok) in tokens.iter().enumerate() {
        if mask[idx] {
            continue;
        }
        let mut t = tok.as_str();
        if t.starts_with('-') {
            // 仅对明确的 target/url/host 参数取 `=value`，其余 `--data=...` / `--user-agent=...` 一律忽略
            if let Some((key, val)) = t.split_once('=') {
                if [
                    "--url",
                    "--target",
                    "--host",
                    "--domain",
                    "--server",
                    "--rhost",
                    "--target-host",
                    "-target",
                ]
                .contains(&key)
                    && !val.starts_with('-')
                {
                    t = val;
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else if t.starts_with("./")
            || t.starts_with("../")
            || t.starts_with('/')
            || t.starts_with('~')
        {
            continue;
        }
        if interpreter_skip_script && !skipped_script && looks_like_script_arg(t) {
            skipped_script = true;
            continue;
        }
        if let Some(at) = t.rfind('@') {
            t = &t[at + 1..];
        }
        // 拆 host:port 复合（非 IPv6、非 CIDR）；保留 CIDR
        if t.contains('/') && canonical_cidr(t).is_none() {
            t = t.split('/').next().unwrap_or(t);
        }
        if t.matches(':').count() == 1 && !t.contains("://") {
            let mut it = t.splitn(2, ':');
            let h = it.next().unwrap_or("");
            let p = it.next().unwrap_or("");
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
                t = h;
            } else if !p.is_empty() && p.contains('.') {
                // --resolve host:ip 形式
                push_candidate(out, h);
                push_candidate(out, p);
                continue;
            }
        }
        push_candidate(out, t);
    }
}

/// 从任意 shell 命令抽取候选连接目标（host / IP / CIDR），返回去重排序后的规范字符串列表。
pub fn extract_command_targets(command: &str) -> Vec<String> {
    if command.trim().is_empty() {
        return Vec::new();
    }
    let mut out = BTreeSet::new();
    for seg in split_shell_segments(command) {
        process_segment(&seg, 0, &mut out);
    }
    out.into_iter().collect()
}

/// 抽取脚本正文（Python/Bash/PowerShell 源码）中的网络目标：
/// 仅收集 `http(s)://` URL 的权威主机与非标准编码可归一的裸 IP 字面量，不把 Python 标识符/文件名误判为主机，
/// 用于拦截把越界目标藏在 `python script.py` 文件内容里的 scope 绕过。
pub fn extract_script_targets(script: &str) -> Vec<String> {
    if script.trim().is_empty() {
        return Vec::new();
    }
    let url_re = regex::Regex::new(r#"(?i)https?://[a-z0-9._~%+:@\[\]\-]+"#).unwrap();
    let ip_tok_re =
        regex::Regex::new(r"(?i)\b(?:\d{1,3}(?:\.\d{1,3}){3}|0x[0-9a-f]{5,8}|\d{8,10})\b").unwrap();
    let mut out = std::collections::BTreeSet::new();
    for m in url_re.find_iter(script) {
        let h = canon_host(m.as_str());
        if !h.is_empty() {
            out.insert(h);
        }
    }
    for m in ip_tok_re.find_iter(script) {
        if let Some(ip) = canonical_ip_literal(m.as_str()) {
            out.insert(ip);
        }
    }
    out.into_iter().collect()
}

/// 判断字符串是否为 IPv4/IPv6 地址（非域名）。
pub fn is_ip_address(s: &str) -> bool {
    canonical_ip_literal(s)
        .and_then(|c| IpAddr::from_str(&c).ok())
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_targets_extract_urls_and_noncanonical_ips_only() {
        let py = r#"
import requests, socket
# fetch metadata and out of scope host
requests.get("http://169.254.169.254/latest/meta-data/")
requests.get('https://user:pw@Evil.Example.com:8443/x')
socket.inet_aton("\x7f\x00\x00\x01")
x = "2852039166"
notes = "notes.py" # must not be treated as host
"#;
        let t = extract_script_targets(py);
        assert!(t.contains(&"169.254.169.254".to_string()), "{t:?}");
        assert!(t.contains(&"evil.example.com".to_string()), "{t:?}");
        assert!(!t.contains(&"notes.py".to_string()), "{t:?}");
        assert!(extract_script_targets("print('hello world')").is_empty());
        assert!(extract_script_targets("").is_empty());
        // packed IP 2852039166 = 169.254.169.254
        assert!(t.contains(&"169.254.169.254".to_string()));
    }

    #[test]
    fn noncanonical_ipv4_forms_canonicalize() {
        assert_eq!(
            canonical_ip_literal("2852039166").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(
            canonical_ip_literal("0xa9fea9fe").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(
            canonical_ip_literal("0251.0376.0251.0376").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(canonical_ip_literal("127.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(
            canonical_ip_literal("0xa9.0xfe.0xa9.0xfe").as_deref(),
            Some("169.254.169.254")
        );
        assert_eq!(
            canonical_ip_literal("8080"),
            None,
            "port must not become packed IP"
        );
        assert_eq!(
            canonical_ip_literal("10.0.0.5").as_deref(),
            Some("10.0.0.5")
        );
        assert_eq!(canonical_ip_literal("[::1]").as_deref(), Some("::1"));
    }

    #[test]
    fn canon_host_handles_userinfo_ipv6_ports_and_wildcards() {
        assert_eq!(
            canon_host("https://user:pass@Evil.Example.com:8443/a?b=1"),
            "evil.example.com"
        );
        assert_eq!(canon_host("http://in-scope@evil.com/"), "evil.com");
        assert_eq!(canon_host("http://[2001:0db8::1]:8080/x"), "2001:db8::1");
        assert_eq!(canon_host("http://2852039166/latest/"), "169.254.169.254");
        assert_eq!(canon_host("*.Example.COM"), "*.example.com");
    }

    #[test]
    fn url_authority_not_poisoned_by_nested_ssrf_param() {
        let t = extract_command_targets(
            "curl -s 'http://target.example.com/fetch?url=http://169.254.169.254/'",
        );
        assert_eq!(t, vec!["target.example.com".to_string()]);
        let direct = extract_command_targets("curl -s http://2852039166/latest/meta-data/");
        assert_eq!(direct, vec!["169.254.169.254".to_string()]);
        assert!(is_cloud_metadata_host(&direct[0]));
        let curl_with_ua = extract_command_targets(
            "curl -A 'Mozilla/5.0 (Windows NT 10.0) Chrome/126.0.0.0 Safari/537.36' -H 'X-Forwarded-For: 8.8.8.8' -d 'contact=admin@body.test' http://127.0.0.1:8080/x",
        );
        assert_eq!(curl_with_ua, vec!["127.0.0.1".to_string()]);
    }

    #[test]
    fn nmap_and_ssh_skip_option_values_and_files() {
        let t = extract_command_targets(
            "nmap -Pn -iL targets.txt -oA scan.priv -p 80,443 --script http-title 10.0.0.5 app.corp.com",
        );
        assert!(t.contains(&"10.0.0.5".to_string()));
        assert!(t.contains(&"app.corp.com".to_string()));
        assert!(
            !t.iter()
                .any(|x| x.contains("targets") || x.contains("scan.priv"))
        );

        let s = extract_command_targets("ssh -i key.pem -p 2222 root@jump.example.com uptime");
        assert_eq!(s, vec!["jump.example.com".to_string()]);

        // 未知工具裸主机必须被 fail-closed 兜底抓到
        let u = extract_command_targets("nc evil.com 443");
        assert!(u.contains(&"evil.com".to_string()));
        // 分段命令：前段命中 nmap 也不能让后段漏检
        let chained = extract_command_targets("nmap -Pn 10.0.0.1; ping sneaky.example.org");
        assert!(chained.contains(&"10.0.0.1".to_string()));
        assert!(chained.contains(&"sneaky.example.org".to_string()));
    }

    #[test]
    fn python_script_filename_not_mistaken_for_host_and_cidr_kept() {
        let t = extract_command_targets("python3 exploit.py http://victim.example.com/api");
        assert!(!t.contains(&"exploit.py".to_string()));
        assert!(t.contains(&"victim.example.com".to_string()));
        let c = extract_command_targets("nmap 10.20.0.0/24");
        assert!(c.contains(&"10.20.0.0/24".to_string()));
        let local = extract_command_targets("ls -la /tmp && cat notes.txt");
        assert!(
            local.is_empty(),
            "local-only command has no network targets: {local:?}"
        );
    }

    #[test]
    fn bash_dash_c_and_env_assignment_extracted() {
        let t = extract_command_targets("FOO=bar bash -lc 'curl http://inner.example.net/hook'");
        assert!(t.contains(&"inner.example.net".to_string()));
        assert!(!t.iter().any(|x| x == "bar" || x == "foo"));
        assert!(!is_ip_address("example.com"));
        assert!(is_ip_address("10.1.1.1"));
    }
}
