//! 范围控制（迁移自 Pojun S 系列不变量）。
//!
//! - **授权谓词**：`state == "approved" && source != "auto"`
//! - **覆盖谓词**：`state == "approved" || state == "coverage"`
//! - Agent 申请的范围默认落 `pending`（`source="agent"`），批准前不放行；
//! - 拒绝公共后缀、通配符与过宽网段（IPv4 前缀 < 16 拒绝）。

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
pub fn validate_scope_entry(target: &str, scope_type: &str) -> Result<String, String> {
    let t = target.trim().to_lowercase();
    if t.is_empty() {
        return Err("范围目标不能为空".into());
    }
    if t == "*" || t.contains('*') {
        return Err("范围目标不允许使用通配符".into());
    }
    match scope_type {
        "cidr" => {
            validate_cidr(&t)?;
            Ok(t)
        }
        "domain" => {
            let d = normalize_host(&t);
            validate_domain(&d)?;
            Ok(d)
        }
        "host" => {
            let h = normalize_host(&t);
            if parse_ipv4(&h).is_some() {
                Ok(h)
            } else {
                validate_domain(&h)?;
                Ok(h)
            }
        }
        "url" => {
            let h = extract_host(&t).ok_or_else(|| "URL 缺少合法主机名".to_string())?;
            if parse_ipv4(&h).is_none() {
                validate_domain(&h)?;
            }
            Ok(t)
        }
        other => Err(format!("不支持的范围类型: {other}")),
    }
}

pub fn normalize_host(raw: &str) -> String {
    let s = raw.trim().to_lowercase();
    let s = s.split("://").nth(1).unwrap_or(&s).to_string();
    let s = s.split('/').next().unwrap_or("").to_string();
    let s = s.split(':').next().unwrap_or("").to_string();
    s.trim_end_matches('.').to_string()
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
pub fn scope_allows_host(entries: &[ScopeEntry], host: &str) -> bool {
    let h = normalize_host(host);
    if h.is_empty() {
        return false;
    }
    let ip = parse_ipv4(&h);
    for e in entries {
        if !is_authorized(&e.state, &e.source) {
            continue;
        }
        let target = e.target.trim().to_lowercase();
        match e.scope_type.as_str() {
            "host" => {
                let t = normalize_host(&target);
                if t == h {
                    return true;
                }
            }
            "domain" => {
                let t = normalize_host(&target);
                if h == t || h.ends_with(&format!(".{t}")) {
                    return true;
                }
            }
            "cidr" => {
                if let Some(ip) = ip {
                    if cidr_contains(&target, &format_ipv4(ip)) {
                        return true;
                    }
                }
            }
            "url" => {
                if let Some(uh) = extract_host(&target) {
                    if uh == h {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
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
        assert!(validate_scope_entry("*.example.com", "domain").is_err());
        assert!(validate_scope_entry("10.0.0.0/24", "cidr").is_ok());
        assert!(validate_scope_entry("10.0.0.0/8", "cidr").is_err());
        assert!(validate_scope_entry("0.0.0.0/0", "cidr").is_err());
        assert!(validate_scope_entry("http://shop.example.com:8080/a", "url").is_ok());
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
    }
}
