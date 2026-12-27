//! 范围控制（迁移自 S 系列不变量）。
//!
//! - **授权谓词**：`state == "approved" && source != "auto"`
//! - **覆盖谓词**：`state == "approved" || state == "coverage"`
//! - Agent 申请的范围默认落 `pending`（`source="agent"`），批准前不放行；
//! - 拒绝公共后缀与过宽网段（IPv4 前缀 < 16 拒绝）；
//! - 支持前导通配符 `*.example.com`：按实际递归匹配所有层级的子域名
//!   （`a.example.com`、`a.b.example.com`、`a.b.c.example.com` …），
//!   同时包含根域名本身。其它形式的通配符（如 `foo.*.com`）一律拒绝。

use crate::models::ScopeEntry;

pub const PUBLIC_SUFFIXES: &[&str] = &[
    "com", "cn", "net", "org", "gov", "edu", "mil", "io", "co", "me", "cc", "tv", "info", "biz",
    "top", "xyz", "site", "online", "shop", "app", "dev", "cloud", "ai", "gov.cn", "edu.cn",
    "org.cn", "net.cn", "com.cn", "ac.cn", "mil.cn", "com.hk", "com.tw", "co.jp", "co.uk",
];

/// 授权谓词：只有运营者批准且非自动来源的范围才可用于发送请求/写回锚点。
pub fn is_authorized(state: &str, source: &str) -> bool {
    state == "approved" && source != "auto"
}

/// 覆盖谓词：已批准范围 + 覆盖率标记条目。
pub fn is_covered(state: &str) -> bool {
    state == "approved" || state == "coverage"
}

/// 校验范围条目的合法性；返回规范化后的目标字符串。
///
/// 仅接受前导通配符 `*.example.com`（域名/主机类型），表示根域名及其所有层级子域名；
/// 其它形式的 `*` 一律拒绝。CIDR / URL 类型不接受通配符。
pub fn validate_scope_entry(target: &str, scope_type: &str) -> Result<String, String> {
    let t = target.trim().to_lowercase();
    if t.is_empty() {
        return Err("范围目标不能为空".into());
    }
    // 只允许 `*.` 前导通配符，且剩余部分不能再出现 `*`。
    let (wildcard, base) = if let Some(rest) = t.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') {
            return Err("范围目标只允许 *.example.com 形式的前导通配符".into());
        }
        (true, rest.to_string())
    } else {
        if t.contains('*') {
            return Err("范围目标只允许 *.example.com 形式的前导通配符".into());
        }
        (false, t.clone())
    };
    match scope_type {
        "cidr" => {
            if wildcard {
                return Err("CIDR 范围不支持通配符".into());
            }
            validate_cidr(&base)?;
            Ok(base)
        }
        "domain" => {
            let d = normalize_host(&base);
            validate_domain(&d)?;
            Ok(if wildcard { format!("*.{d}") } else { d })
        }
        "host" => {
            let h = normalize_host(&base);
            if parse_ipv4(&h).is_some() {
                if wildcard {
                    return Err("IP 主机范围不支持通配符".into());
                }
                Ok(h)
            } else {
                validate_domain(&h)?;
                Ok(if wildcard { format!("*.{h}") } else { h })
            }
        }
        "url" => {
            if wildcard {
                return Err("URL 范围不支持通配符".into());
            }
            let h = extract_host(&base).ok_or_else(|| "URL 缺少合法主机名".to_string())?;
            if parse_ipv4(&h).is_none() {
                validate_domain(&h)?;
            }
            Ok(base)
        }
        other => Err(format!("不支持的范围类型: {other}")),
    }
}

/// host 是否命中范围目标。前导通配符 `*.example.com` 递归匹配
/// `a.example.com` / `a.b.example.com` / `a.b.c.example.com` 等所有层级，
/// 并包含根域名本身；非通配符保持原有精确或后缀匹配语义。
fn host_matches_target(host: &str, target: &str, include_subdomains: bool) -> bool {
    let t = normalize_host(target);
    if t.is_empty() {
        return false;
    }
    if let Some(base) = t.strip_prefix("*.") {
        let base = base.trim_end_matches('.');
        return !base.is_empty() && (host == base || host.ends_with(&format!(".{base}")));
    }
    if host == t {
        return true;
    }
    include_subdomains && host.ends_with(&format!(".{t}"))
}

pub fn normalize_host(raw: &str) -> String {
    // 统一走 canon_host（正确处理 userinfo@、IPv6 [::1]:port、非标准 IP 归一），并保留 `*.` 通配前缀。
    crate::command_targets::canon_host(raw)
}

pub fn extract_host(url: &str) -> Option<String> {
    let s = url.trim();
    if s.is_empty() {
        return None;
    }
    let rest = s.split("://").nth(1).unwrap_or(s);
    let host = rest
        .split('/')
        .next()?
        .split('?')
        .next()?
        .split('#')
        .next()?;
    let host = host.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[').to_string()
    } else {
        host.split(':').next()?.to_string()
    };
    let host = host.trim().to_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

fn validate_domain(d: &str) -> Result<(), String> {
    if d.is_empty() || d.len() > 253 {
        return Err("域名长度非法".into());
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2 {
        return Err("域名至少需要两级标签".into());
    }
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err("域名标签非法".into());
    }
    if PUBLIC_SUFFIXES.contains(&d) {
        return Err(format!("拒绝公共后缀或过宽域名: {d}"));
    }
    // 检查后缀是否为公共后缀（如 example.com 允许，com.cn 拒绝；a.com.cn 允许）
    let tld = labels[labels.len() - 1];
    if PUBLIC_SUFFIXES.contains(&tld)
        && labels.len() == 2
        && matches!(tld, "com" | "cn" | "net" | "org")
    {
        // 例如 "example.com" 合法；"com.cn" 已被上面拦截
    }
    if labels.len() == 2
        && PUBLIC_SUFFIXES.contains(&labels[1])
        && matches!(
            labels[0],
            "gov" | "edu" | "org" | "net" | "com" | "ac" | "mil"
        )
    {
        return Err(format!("拒绝公共后缀: {d}"));
    }
    Ok(())
}

fn validate_cidr(c: &str) -> Result<(), String> {
    let Some((ip, prefix)) = c.split_once('/') else {
        return Err("CIDR 需要形如 10.0.0.0/24".into());
    };
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| "CIDR 前缀长度非法".to_string())?;
    if ip.contains(':') {
        if prefix < 48 {
            return Err(format!("IPv6 网段过宽（/{prefix} < /48），拒绝"));
        }
        if prefix > 128 {
            return Err("IPv6 前缀超过 /128".into());
        }
        return Ok(());
    }
    if parse_ipv4(ip).is_none() {
        return Err("CIDR 的 IP 部分非法".into());
    }
    if prefix < 16 {
        return Err(format!("IPv4 网段过宽（/{prefix} < /16），拒绝"));
    }
    if prefix > 32 {
        return Err("IPv4 前缀超过 /32".into());
    }
    Ok(())
}

pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = 0u32;
    for p in parts {
        let n: u8 = p.parse().ok()?;
        out = (out << 8) | n as u32;
    }
    Some(out)
}

pub fn cidr_contains(cidr: &str, ip: &str) -> bool {
    let Some((net, prefix)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    if prefix == 0 || prefix > 32 {
        return false;
    }
    let (Some(net), Some(ip)) = (parse_ipv4(net), parse_ipv4(ip)) else {
        return false;
    };
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    };
    (net & mask) == (ip & mask)
}

/// 判断主机是否落在任务已授权范围内（只认授权谓词）。
/// 对 IP 字面量先做非标准编码归一（packed/hex/八进制/短地址），防 `http://2852039166` 绕过 CIDR 黑名单。
pub fn scope_allows_host(entries: &[ScopeEntry], host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() {
        return false;
    }
    let canon_ip = crate::command_targets::canonical_ip_literal(&h).unwrap_or_else(|| h.clone());
    let ip = parse_ipv4(&canon_ip);
    for e in entries {
        if !is_authorized(&e.state, &e.source) {
            continue;
        }
        let target = e.target.trim().to_lowercase();
        match e.scope_type.as_str() {
            "host" => {
                let th = crate::command_targets::canonical_ip_literal(&target)
                    .unwrap_or_else(|| target.clone());
                if host_matches_target(&canon_ip, &th, false)
                    || host_matches_target(&h, &target, false)
                {
                    return true;
                }
            }
            "domain" => {
                if host_matches_target(&h, &target, true) {
                    return true;
                }
            }
            "cidr" => {
                if let Some(ip) = ip {
                    if cidr_contains(&target, &format_ipv4(ip)) {
                        return true;
                    }
                }
                if target.contains(':') && ipv6_cidr_contains(&target, &canon_ip) {
                    return true;
                }
            }
            "url" => {
                if let Some(uh) = extract_host(&target) {
                    let uh_canon =
                        crate::command_targets::canonical_ip_literal(&uh).unwrap_or(uh.clone());
                    if uh == h || uh_canon == canon_ip {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn ipv6_cidr_contains(cidr: &str, ip: &str) -> bool {
    use std::net::Ipv6Addr;
    use std::str::FromStr;
    let Some((net_s, p_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(p) = p_s.parse::<u32>() else {
        return false;
    };
    if p > 128 {
        return false;
    }
    let (Ok(net), Ok(addr)) = (Ipv6Addr::from_str(net_s), Ipv6Addr::from_str(ip)) else {
        return false;
    };
    let mask: u128 = if p == 0 { 0 } else { u128::MAX << (128 - p) };
    (u128::from(net) & mask) == (u128::from(addr) & mask)
}

/// 判断 CIDR 目标（如 `10.20.0.0/24`）是否被任务已授权范围完整覆盖。
/// 规则：前缀 >= 32/128（单 IP）按主机判定；否则要求存在一条已授权 CIDR 网段完整包含该目标网段。
/// 判断 IP 地址是否落在指定 CIDR 网段内（支持 IPv4/IPv6）。
pub fn cidr_contains_any(cidr: &str, ip: &str) -> bool {
    if cidr.contains(':') {
        ipv6_cidr_contains(cidr, ip)
    } else {
        cidr_contains(cidr, ip)
    }
}

pub fn scope_allows_cidr(entries: &[ScopeEntry], cidr: &str) -> bool {
    let Some((base_ip, prefix)) = crate::command_targets::canonical_cidr(cidr).map(|(s, p)| {
        let ip = s.split('/').next().unwrap_or("").to_string();
        (ip, p)
    }) else {
        return false;
    };
    if (prefix == 32 && base_ip.contains('.')) || (prefix == 128 && base_ip.contains(':')) {
        return scope_allows_host(entries, &base_ip);
    }
    entries.iter().any(|e| {
        if !is_authorized(&e.state, &e.source) || e.scope_type != "cidr" {
            return false;
        }
        let Some((s_net, s_p)) = e
            .target
            .split_once('/')
            .and_then(|(n, ps)| ps.parse::<u8>().ok().map(|p| (n.trim().to_string(), p)))
        else {
            return false;
        };
        if base_ip.contains('.') && !s_net.contains(':') {
            if s_p > 32 || s_p > prefix {
                return false;
            }
            let (Some(sn), Some(ti)) = (parse_ipv4(&s_net), parse_ipv4(&base_ip)) else {
                return false;
            };
            let mask: u32 = if s_p == 0 { 0 } else { u32::MAX << (32 - s_p) };
            (sn & mask) == (ti & mask)
        } else if base_ip.contains(':') && s_net.contains(':') {
            s_p <= 128 && s_p <= prefix && {
                let net_str = format!("{s_net}/{s_p}");
                ipv6_cidr_contains(&net_str, &base_ip)
            }
        } else {
            false
        }
    })
}

fn format_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(target: &str, ty: &str, state: &str, source: &str) -> ScopeEntry {
        ScopeEntry {
            scope_id: 1,
            task_id: 1,
            target: target.into(),
            scope_type: ty.into(),
            state: state.into(),
            source: source.into(),
            ..Default::default()
        }
    }

    #[test]
    fn authorization_predicate_excludes_auto_and_pending() {
        assert!(is_authorized("approved", "manual"));
        assert!(is_authorized("approved", "agent"));
        assert!(!is_authorized("approved", "auto"));
        assert!(!is_authorized("pending", "agent"));
        assert!(!is_authorized("coverage", "manual"));
        assert!(is_covered("coverage"));
    }

    #[test]
    fn scope_validation_rejects_public_suffix_and_broad_cidr() {
        assert!(validate_scope_entry("example.com", "domain").is_ok());
        assert!(validate_scope_entry("api.example.com", "domain").is_ok());
        assert!(validate_scope_entry("com", "domain").is_err());
        assert!(validate_scope_entry("com.cn", "domain").is_err());
        // 前导通配符合法；其它形式/公共后缀通配非法
        assert_eq!(
            validate_scope_entry("*.example.com", "domain").unwrap(),
            "*.example.com"
        );
        assert!(validate_scope_entry("*.com", "domain").is_err());
        assert!(validate_scope_entry("foo.*.example.com", "domain").is_err());
        assert!(validate_scope_entry("foo*.example.com", "domain").is_err());
        assert!(validate_scope_entry("*.example.com", "cidr").is_err());
        assert!(validate_scope_entry("10.0.0.0/24", "cidr").is_ok());
        assert!(validate_scope_entry("10.0.0.0/8", "cidr").is_err());
        assert!(validate_scope_entry("0.0.0.0/0", "cidr").is_err());
        assert!(validate_scope_entry("http://shop.example.com:8080/a", "url").is_ok());
    }

    #[test]
    fn scope_wildcard_matches_all_subdomain_levels() {
        let entries = vec![entry("*.qiumeiapp.com", "domain", "approved", "manual")];
        assert!(scope_allows_host(&entries, "qiumeiapp.com"));
        assert!(scope_allows_host(&entries, "www.qiumeiapp.com"));
        assert!(scope_allows_host(&entries, "a.b.qiumeiapp.com"));
        assert!(scope_allows_host(&entries, "a.b.c.d.qiumeiapp.com"));
        assert!(!scope_allows_host(&entries, "evilqiumeiapp.com"));
        assert!(!scope_allows_host(&entries, "qiumeiapp.com.evil.com"));
    }

    #[test]
    fn scope_allows_host_matches_domain_cidr_and_url() {
        let entries = vec![
            entry("example.com", "domain", "approved", "manual"),
            entry("10.10.0.0/16", "cidr", "approved", "manual"),
            entry("http://api.foo.cn/login", "url", "approved", "agent"),
            entry("pending.example.org", "domain", "pending", "agent"),
            entry("auto.example.net", "domain", "approved", "auto"),
        ];
        assert!(scope_allows_host(&entries, "shop.example.com"));
        assert!(scope_allows_host(&entries, "example.com"));
        assert!(scope_allows_host(&entries, "10.10.3.4"));
        assert!(scope_allows_host(&entries, "api.foo.cn"));
        assert!(!scope_allows_host(&entries, "pending.example.org"));
        assert!(!scope_allows_host(&entries, "auto.example.net"));
        assert!(!scope_allows_host(&entries, "evil.com"));
        assert!(!scope_allows_host(&entries, "10.11.0.1"));
        // 非标准编码 IP 同样归一后匹配 CIDR
        assert!(scope_allows_host(&entries, "http://0xa0a0304/")); // hex 0xa0a0304 = 10.10.3.4
        assert!(!scope_allows_host(&entries, "http://2852039166/")); // packed 169.254.169.254 不在 10.10.0.0/16 内
    }

    #[test]
    fn cidr_scope_containment_and_ipv6_host_normalize() {
        let entries = vec![
            entry("10.20.0.0/16", "cidr", "approved", "manual"),
            entry("::1", "host", "approved", "manual"),
        ];
        assert!(scope_allows_cidr(&entries, "10.20.1.0/24"));
        assert!(scope_allows_cidr(&entries, "10.20.1.5/32"));
        assert!(!scope_allows_cidr(&entries, "10.21.0.0/16"));
        assert!(!scope_allows_cidr(&entries, "10.16.0.0/12"));
        assert!(scope_allows_host(&entries, "[::1]"));
        assert_eq!(
            normalize_host("https://root@[2001:db8::2]:443/x"),
            "2001:db8::2"
        );
        assert_eq!(normalize_host("*.Example.com"), "*.example.com");
    }
}
