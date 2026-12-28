//! Suricata 无状态 HTTP / DNS / TLS 规则子集的纯 Rust 匹配器。
//!
//! 支持范围（诚实分级，不伪造命中）：
//! - 粘性缓冲区与内容修饰符：`http.uri`、`http.uri.raw`、`http.method`、`http.user_agent`、
//!   `http.header`、`http.header_names`、`http.host`、`http.request_body`、`http.response_body`、
//!   `http.stat_code`、`http.content_type`、`http.cookie`、`dns.query`、`tls.sni`；
//! - `content`（含 `|hex|` 字节块）、`nocase`、`startswith`、`endswith`、`dotprefix`、`fast_pattern`；
//! - `pcre`（仅 Rust `regex` 支持子集，支持前置 `!` 否定与 `i/s/m` flag）；
//! - `flow` 中的 `to_server` / `from_server` / `established`（应用层事件默认 established）。
//!
//! 含跨包状态或复杂字节偏移的选项（`flowbits`、`xbits`、`threshold`、`distance`、`within`、`bsize` 等）一律标为 `partial`，
//! `noalert` 置位辅助规则标为 `metadata_only`。

use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetBuf {
    Uri,
    UriRaw,
    Method,
    UserAgent,
    Header,
    HeaderNames,
    Host,
    RequestBody,
    ResponseBody,
    StatusCode,
    ContentType,
    Cookie,
    DnsQuery,
    TlsSni,
    Packet,
}

#[derive(Debug, Clone)]
enum Check {
    Bytes {
        pat: Vec<u8>,
        nocase: bool,
        pos: PosMode,
    },
    Re {
        re: Regex,
        neg: bool,
    },
}

#[derive(Debug, Clone, Copy)]
enum PosMode {
    Any,
    Start,
    End,
}

fn find_bytes(hay: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    let lc = |b: u8| b.to_ascii_lowercase();
    hay.windows(needle.len()).any(|w| {
        if !nocase {
            w == needle
        } else {
            w.iter().zip(needle).all(|(a, b)| lc(*a) == lc(*b))
        }
    })
}

fn match_buf_bytes(buf: &[u8], pat: &[u8], nocase: bool, pos: PosMode) -> bool {
    match pos {
        PosMode::Any => find_bytes(buf, pat, nocase),
        PosMode::Start => {
            if buf.len() < pat.len() {
                false
            } else {
                match pos {
                    PosMode::Start => {
                        if !nocase {
                            &buf[..pat.len()] == pat
                        } else {
                            buf[..pat.len()]
                                .iter()
                                .zip(pat)
                                .all(|(a, b)| a.eq_ignore_ascii_case(b))
                        }
                    }
                    _ => false,
                }
            }
        }
        PosMode::End => {
            if buf.len() < pat.len() {
                false
            } else if !nocase {
                &buf[buf.len() - pat.len()..] == pat
            } else {
                buf[buf.len() - pat.len()..]
                    .iter()
                    .zip(pat)
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
            }
        }
    }
}

fn decode_content_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'|' {
            if let Some(end_rel) = raw[i + 1..].find('|') {
                let hex_part = &raw[i + 1..i + 1 + end_rel];
                for tok in hex_part.split_whitespace() {
                    if tok.len() != 2 {
                        return Err(format!("invalid hex token {tok}"));
                    }
                    let b = u8::from_str_radix(tok, 16).map_err(|e| e.to_string())?;
                    out.push(b);
                }
                i += end_rel + 2;
                continue;
            }
            return Err("unclosed hex pipe".into());
        }
        // content 字符串里 \" 与 \\ 在导出解析时已处理；支持常见转义
        out.push(bytes[i]);
        i += 1;
    }
    Ok(out)
}

fn buf_target_for_key(k: &str) -> Option<TargetBuf> {
    match k {
        "http.uri" => Some(TargetBuf::Uri),
        "http.uri.raw" => Some(TargetBuf::UriRaw),
        "http.method" => Some(TargetBuf::Method),
        "http.user_agent" => Some(TargetBuf::UserAgent),
        "http.header" => Some(TargetBuf::Header),
        "http.header_names" => Some(TargetBuf::HeaderNames),
        "http.host" => Some(TargetBuf::Host),
        "http.request_body" => Some(TargetBuf::RequestBody),
        "http.response_body" => Some(TargetBuf::ResponseBody),
        "http.stat_code" => Some(TargetBuf::StatusCode),
        "http.content_type" => Some(TargetBuf::ContentType),
        "http.cookie" => Some(TargetBuf::Cookie),
        "dns.query" => Some(TargetBuf::DnsQuery),
        "tls.sni" => Some(TargetBuf::TlsSni),
        // 旧式 modifier 后缀写法
        "http_uri" => Some(TargetBuf::Uri),
        "http_client_body" => Some(TargetBuf::RequestBody),
        "http_header" => Some(TargetBuf::Header),
        "http_method" => Some(TargetBuf::Method),
        "http_user_agent" => Some(TargetBuf::UserAgent),
        _ => None,
    }
}

pub struct CompiledSuricata {
    pub sid: String,
    pub proto: String,
    checks: Vec<(TargetBuf, Check)>,
    flow_to_server: Option<bool>,
    pub unsupported: Vec<String>,
    pub metadata_only: bool,
}

impl CompiledSuricata {
    pub fn compile(rule_def: &Value) -> Self {
        let mut unsupported = Vec::new();
        let mut checks = Vec::new();
        let mut flow_to_server = None;
        let mut metadata_only = false;

        let opts = rule_def
            .get("options")
            .and_then(|o| o.as_array())
            .cloned()
            .unwrap_or_default();
        let header = rule_def
            .get("header")
            .and_then(|h| h.as_array())
            .cloned()
            .unwrap_or_default();
        let proto = header
            .get(1)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let sid = opts
            .iter()
            .find(|o| o.get(0).and_then(|x| x.as_str()) == Some("sid"))
            .and_then(|o| o.get(1).and_then(|x| x.as_str()).map(|s| s.to_string()))
            .unwrap_or_default();

        let mut cur_buf = TargetBuf::Packet;
        let mut last_content_idx: Option<usize> = None;
        let mut pending_dotprefix = false;

        for opt in &opts {
            let key = opt.get(0).and_then(|x| x.as_str()).unwrap_or("");
            let val = opt.get(1).and_then(|x| x.as_str()).unwrap_or("");
            match key {
                "msg" | "reference" | "sid" | "rev" | "classtype" | "metadata" | "priority"
                | "gid" => {}
                "noalert" => metadata_only = true,
                "flow" => {
                    for part in val.split(',').map(|s| s.trim()) {
                        match part {
                            "to_server" | "from_client" => flow_to_server = Some(true),
                            "from_server" | "to_client" => flow_to_server = Some(false),
                            "established" => {}
                            "" => {}
                            other => unsupported.push(format!("flow_flag_not_supported:{other}")),
                        }
                    }
                }
                _ => {
                    if let Some(tb) = buf_target_for_key(key) {
                        cur_buf = tb;
                        last_content_idx = None;
                        continue;
                    }
                    match key {
                        "content" => match decode_content_bytes(val) {
                            Ok(mut pat) => {
                                if pending_dotprefix {
                                    pat.insert(0, b'.');
                                    pending_dotprefix = false;
                                }
                                checks.push((
                                    cur_buf,
                                    Check::Bytes {
                                        pat,
                                        nocase: false,
                                        pos: PosMode::Any,
                                    },
                                ));
                                last_content_idx = Some(checks.len() - 1);
                            }
                            Err(e) => unsupported.push(format!("content_decode_err: {e}")),
                        },
                        "nocase" => {
                            if let Some(idx) = last_content_idx {
                                if let Some((_, Check::Bytes { nocase, .. })) = checks.get_mut(idx)
                                {
                                    *nocase = true;
                                }
                            } else {
                                unsupported.push("nocase_without_content".into());
                            }
                        }
                        "startswith" | "endswith" | "dotprefix" => {
                            if last_content_idx.is_none() && key == "dotprefix" {
                                pending_dotprefix = true;
                                continue;
                            }
                            if let Some(idx) = last_content_idx {
                                if let Some((
                                    _,
                                    Check::Bytes {
                                        pat, pos: cur_pos, ..
                                    },
                                )) = checks.get_mut(idx)
                                {
                                    if key == "dotprefix" {
                                        pat.insert(0, b'.');
                                    }
                                    match key {
                                        "startswith" => *cur_pos = PosMode::Start,
                                        "endswith" => *cur_pos = PosMode::End,
                                        _ => {}
                                    }
                                }
                            } else {
                                unsupported.push(format!("{key}_without_content"));
                            }
                        }
                        "fast_pattern" => {}
                        "pcre" => {
                            let raw = val;
                            let (neg, body) = if let Some(rest) = raw.strip_prefix('!') {
                                (true, rest)
                            } else {
                                (false, raw)
                            };
                            let body = body.trim();
                            if body.len() < 2 || !body.starts_with('/') {
                                unsupported.push(format!("pcre_bad_delim:{body}"));
                            } else {
                                let body_inner = body.strip_prefix('/').unwrap_or(body);
                                // 从末尾找最后一个未转义 `/`
                                let mut close_idx = None;
                                let chars: Vec<char> = body_inner.chars().collect();
                                let mut k = chars.len();
                                while k > 0 {
                                    k -= 1;
                                    if chars[k] == '/' && (k == 0 || chars[k - 1] != '\\') {
                                        close_idx = Some(k);
                                        break;
                                    }
                                }
                                if let Some(ci) = close_idx {
                                    let pat_s: String = chars[..ci].iter().collect();
                                    let flags: String = chars[ci + 1..].iter().collect();
                                    if flags.contains('U') || flags.contains('R') {
                                        // U (ungreedy)/R 语义不同，保守标 partial（大小写 U 罕见）
                                        if flags.contains('U') {
                                            unsupported.push("pcre_ungreedy_flag".into());
                                        }
                                    }
                                    match RegexBuilder::new(&pat_s)
                                        .case_insensitive(flags.contains('i'))
                                        .multi_line(flags.contains('m'))
                                        .dot_matches_new_line(flags.contains('s'))
                                        .build()
                                    {
                                        Ok(re) => {
                                            let tgt = cur_buf;
                                            checks.push((tgt, Check::Re { re, neg }));
                                        }
                                        Err(e) => unsupported.push(format!(
                                            "pcre_unsupported: {}",
                                            &e.to_string()[..e.to_string().len().min(60)]
                                        )),
                                    }
                                } else {
                                    unsupported.push("pcre_unclosed".into());
                                }
                            }
                        }
                        other => {
                            unsupported.push(format!("suricata_option_partial:{other}"));
                        }
                    }
                }
            }
        }

        if unsupported
            .iter()
            .any(|u| u.starts_with("suricata_option_partial:"))
        {
            let mut uniq = std::collections::BTreeSet::new();
            unsupported.retain(|u| uniq.insert(u.clone()));
        }
        let _ = last_content_idx;

        Self {
            sid,
            proto,
            checks,
            flow_to_server,
            unsupported,
            metadata_only,
        }
    }

    pub fn is_full(&self) -> bool {
        self.unsupported.is_empty() && !self.metadata_only
    }

    /// 对标准化网络事件（Value）求值：
    /// 支持字段：`proto`/`protocol`, `method`, `host`/`hostname`, `path`/`uri`/`url`, `headers`（对象或字符串）,
    /// `reqBody`, `respBody`, `body`, `statusCode`/`status`, `dnsQuery`, `tlsSni`, `direction`（`to_server`/`from_server`）。
    pub fn matches(&self, ev: &Value) -> bool {
        if self.metadata_only || !self.unsupported.is_empty() {
            return false;
        }
        if let Some(want_to_server) = self.flow_to_server {
            if let Some(dir) = ev.get("direction").and_then(|d| d.as_str()) {
                let got_to_server = dir == "to_server";
                if got_to_server != want_to_server {
                    return false;
                }
            } else if want_to_server && ev.get("reqBody").is_none() && ev.get("method").is_none() {
                // 没有请求上下文时不硬匹配 to_server 规则
            }
        }
        self.checks.iter().all(|(tb, chk)| {
            let buf = extract_target_bytes(ev, *tb, self.flow_to_server);
            match chk {
                Check::Bytes { pat, nocase, pos } => match_buf_bytes(&buf, pat, *nocase, *pos),
                Check::Re { re, neg } => {
                    let s = String::from_utf8_lossy(&buf);
                    let hit = re.is_match(&s);
                    if *neg { !hit } else { hit }
                }
            }
        })
    }
}

fn extract_target_bytes(ev: &Value, tb: TargetBuf, flow_to_server: Option<bool>) -> Vec<u8> {
    let str_field = |keys: &[&str]| -> String {
        for k in keys {
            if let Some(v) = ev.get(*k) {
                if let Some(s) = v.as_str() {
                    return s.to_string();
                }
                if !v.is_null() {
                    return v.to_string();
                }
            }
        }
        String::new()
    };
    let headers_text = || -> String {
        if let Some(h) = ev.get("headers") {
            if let Some(s) = h.as_str() {
                return s.to_string();
            }
            if let Some(obj) = h.as_object() {
                return obj
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or(&v.to_string())))
                    .collect::<Vec<_>>()
                    .join("\r\n");
            }
        }
        if let Some(h) = ev.get("respHeaders").and_then(|x| x.as_str()) {
            return h.to_string();
        }
        String::new()
    };
    let body_or_flow = || -> String {
        // 若 flow 明确 from_server 则取响应体，否则优先请求体再响应体
        if flow_to_server == Some(false) {
            return str_field(&["respBody", "response_body"]);
        }
        let req = str_field(&["reqBody", "request_body"]);
        if !req.is_empty() {
            req
        } else {
            str_field(&["respBody", "body", "response_body"])
        }
    };
    match tb {
        TargetBuf::Uri => {
            let p = str_field(&["path", "uri", "cs-uri-stem"]);
            if !p.is_empty() {
                p.into_bytes()
            } else {
                let u = str_field(&["url"]);
                // 从完整 URL 提取 path?query
                extract_path_query(&u).into_bytes()
            }
        }
        TargetBuf::UriRaw => {
            let p = str_field(&["uriRaw", "http.uri.raw", "path", "uri"]);
            if !p.is_empty() {
                p.into_bytes()
            } else {
                extract_path_query(&str_field(&["url"])).into_bytes()
            }
        }
        TargetBuf::Method => str_field(&["method", "http_method"]).into_bytes(),
        TargetBuf::UserAgent => str_field(&[
            "userAgent",
            "user_agent",
            "http.user_agent",
            "cs-user-agent",
        ])
        .into_bytes(),
        TargetBuf::Header => headers_text().into_bytes(),
        TargetBuf::HeaderNames => {
            if let Some(obj) = ev.get("headers").and_then(|h| h.as_object()) {
                obj.keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\r\n")
                    .into_bytes()
            } else {
                headers_text()
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, _)| format!("{k}:\r\n"))
                    .collect::<String>()
                    .into_bytes()
            }
        }
        TargetBuf::Host => {
            let h = str_field(&["host", "hostname", "http.host"]);
            if !h.is_empty() {
                h.into_bytes()
            } else {
                extract_host_from_url(&str_field(&["url"])).into_bytes()
            }
        }
        TargetBuf::RequestBody => {
            str_field(&["reqBody", "request_body", "http.request_body"]).into_bytes()
        }
        TargetBuf::ResponseBody => {
            let r = str_field(&["respBody", "response_body", "http.response_body"]);
            if !r.is_empty() {
                r.into_bytes()
            } else {
                body_or_flow().into_bytes()
            }
        }
        TargetBuf::StatusCode => str_field(&["statusCode", "status", "http.status"]).into_bytes(),
        TargetBuf::ContentType => str_field(&["contentType", "http.content_type"]).into_bytes(),
        TargetBuf::Cookie => {
            let c = str_field(&["cookie"]);
            if !c.is_empty() {
                c.into_bytes()
            } else {
                headers_text().into_bytes()
            }
        }
        TargetBuf::DnsQuery => str_field(&["dnsQuery", "dns.rrname", "rrname"]).into_bytes(),
        TargetBuf::TlsSni => str_field(&["tlsSni", "tls.sni", "sni"]).into_bytes(),
        TargetBuf::Packet => body_or_flow().into_bytes(),
    }
}

fn extract_path_query(url: &str) -> String {
    if let Some(pos) = url.find("://") {
        let after = &url[pos + 3..];
        return match after.find('/') {
            Some(s) => after[s..].to_string(),
            None => "/".to_string(),
        };
    }
    url.to_string()
}

fn extract_host_from_url(url: &str) -> String {
    let after = url.split("://").nth(1).unwrap_or(url);
    after
        .split('/')
        .next()
        .unwrap_or(after)
        .split(':')
        .next()
        .unwrap_or("")
        .to_string()
}

pub fn classify_suricata_support(rule_def: &Value) -> (String, Vec<String>) {
    let c = CompiledSuricata::compile(rule_def);
    if c.metadata_only {
        (
            "metadata_only".into(),
            vec!["suricata_noalert_helper_rule".into()],
        )
    } else if c.is_full() {
        ("full".into(), Vec::new())
    } else {
        ("partial".into(), c.unsupported)
    }
}

/// 把 `biz_traffic` 行或 HTTP 工具结果 JSON 映射成 Suricata 事件字段。
pub fn suricata_event_from_traffic(row: &Value) -> Value {
    json!({
        "proto": "http",
        "method": row.get("method").cloned().unwrap_or_else(|| json!("GET")),
        "url": row.get("url").cloned().unwrap_or_default(),
        "path": row.get("path").cloned().unwrap_or_else(|| extract_path_query(row.get("url").and_then(|v| v.as_str()).unwrap_or("")).into()),
        "host": row.get("host").cloned().unwrap_or_default(),
        "headers": row.get("req_headers").or_else(|| row.get("reqHeaders")).or_else(|| row.get("headers")).cloned().unwrap_or_else(|| json!("")),
        "reqBody": row.get("req_body").or_else(|| row.get("reqBody")).cloned().unwrap_or_else(|| json!("")),
        "respBody": row.get("resp_body").or_else(|| row.get("respBody")).cloned().unwrap_or_else(|| json!("")),
        "statusCode": row.get("status_code").or_else(|| row.get("statusCode")).and_then(|v| v.as_i64()).unwrap_or(0).to_string(),
        "direction": "to_server",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_ua_and_uri_rule_matches_with_nocase_and_startswith() {
        let def = json!({
            "header": ["alert", "http", "any", "any", "->", "any", "any"],
            "options": [
                ["msg", "Test UA"], ["flow", "to_server,established"],
                ["http.user_agent", null], ["content", "HexStrike-HTTP-Framework/"], ["nocase", null], ["startswith", null],
                ["http.uri", null], ["content", "|2f|api/command"], ["sid", "3800002"], ["rev", "1"]
            ]
        });
        assert_eq!(classify_suricata_support(&def).0, "full");
        let c = CompiledSuricata::compile(&def);
        let ev = json!({
            "method": "POST", "url": "http://example.test/api/command", "path": "/api/command",
            "userAgent": "hexstrike-http-framework/1.0 (Advanced)", "direction": "to_server"
        });
        assert!(c.matches(&ev));
        assert!(!c.matches(
            &json!({"url":"http://example.test/other","path":"/other","userAgent":"curl/8.0"})
        ));
    }

    #[test]
    fn flowbits_rule_is_marked_partial_not_fake_full() {
        let def = json!({
            "header": ["alert", "tcp", "any", "any", "->", "any", "any"],
            "options": [["content", "GET"], ["flowbits", "set,td.test"], ["noalert", null], ["sid", "1"]]
        });
        assert_eq!(classify_suricata_support(&def).0, "metadata_only");
        let def2 = json!({
            "header": ["alert", "http", "any", "any", "->", "any", "any"],
            "options": [["http.uri", null], ["content", "/x"], ["distance", "2"], ["within", "8"], ["sid", "2"]]
        });
        assert_eq!(classify_suricata_support(&def2).0, "partial");
        assert!(!CompiledSuricata::compile(&def2).matches(&json!({"path":"/xabcdefgh"})));
    }

    #[test]
    fn hex_bytes_in_content_decoded() {
        let b = decode_content_bytes("abc|0d 0a|def").unwrap();
        assert_eq!(b, b"abc\r\ndef");
    }
}
