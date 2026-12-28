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
use serde_json::{json, Value};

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
        neg: bool,
    },
    Re {
        re: Regex,
        neg: bool,
    },
}

/// Suricata 规则头（协议、源/目的地址表达式、端口表达式、双向箭头）约束。
/// 字面量 IP/CIDR 条件在事件缺少对应 IP 时一律不匹配（避免空 IP 误命中）。
#[derive(Debug, Clone)]
struct HeaderConstraint {
    proto: String,
    src_spec: Option<String>,
    dst_spec: Option<String>,
    sport_spec: Option<String>,
    dport_spec: Option<String>,
    bidirectional: bool,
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
    header: HeaderConstraint,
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
        let opt_spec = |idx: usize| -> Option<String> {
            header
                .get(idx)
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && *s != "any" && !s.starts_with('$'))
                .map(|s| s.to_string())
        };
        let header_constraint = HeaderConstraint {
            proto: proto.clone(),
            src_spec: opt_spec(2),
            sport_spec: opt_spec(3),
            dst_spec: opt_spec(5),
            dport_spec: opt_spec(6),
            bidirectional: header.get(4).and_then(|v| v.as_str()) == Some("<>"),
        };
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
                        "content" => {
                            let (neg, raw_content) = match val.strip_prefix('!') {
                                Some(rest) => (true, rest.trim_start()),
                                None => (false, val),
                            };
                            match decode_content_bytes(raw_content) {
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
                                            neg,
                                        },
                                    ));
                                    last_content_idx = Some(checks.len() - 1);
                                }
                                Err(e) => unsupported.push(format!("content_decode_err: {e}")),
                            }
                        }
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

        // 纯头规则只有在头里带了具体 IP/端口约束时才可求值；全 any/$MACRO 且零 content 的规则没有可判条件
        if checks.is_empty()
            && header_constraint.src_spec.is_none()
            && header_constraint.dst_spec.is_none()
            && header_constraint.sport_spec.is_none()
            && header_constraint.dport_spec.is_none()
        {
            unsupported.push("header_only_unconstrained_no_checks".into());
        }

        Self {
            sid,
            proto,
            checks,
            flow_to_server,
            header: header_constraint,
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
        if !self.proto_matches(ev) || !self.header_matches(ev) {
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
                Check::Bytes {
                    pat,
                    nocase,
                    pos,
                    neg,
                } => {
                    let hit = match_buf_bytes(&buf, pat, *nocase, *pos);
                    if *neg {
                        !hit
                    } else {
                        hit
                    }
                }
                Check::Re { re, neg } => {
                    let s = String::from_utf8_lossy(&buf);
                    let hit = re.is_match(&s);
                    if *neg {
                        !hit
                    } else {
                        hit
                    }
                }
            }
        })
    }

    fn proto_matches(&self, ev: &Value) -> bool {
        let ev_proto = ev
            .get("proto")
            .or_else(|| ev.get("protocol"))
            .and_then(|v| v.as_str())
            .unwrap_or("http")
            .to_ascii_lowercase();
        match self.header.proto.to_ascii_lowercase().as_str() {
            "" | "http" => matches!(ev_proto.as_str(), "http" | "https"),
            "tcp" => matches!(ev_proto.as_str(), "http" | "https" | "tcp"),
            "ip" => matches!(
                ev_proto.as_str(),
                "http" | "https" | "tcp" | "udp" | "ip" | "dns" | "tls"
            ),
            "dns" => {
                ev_proto == "dns"
                    || ev
                        .get("dnsQuery")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .len()
                        > 0
            }
            "tls" => {
                ev_proto == "tls"
                    || ev
                        .get("tlsSni")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .len()
                        > 0
            }
            other => ev_proto == other,
        }
    }

    fn header_matches(&self, ev: &Value) -> bool {
        let (src_ip, dst_ip, sport, dport) = event_endpoint_info(ev);
        let match_src = |spec: &str| -> bool { eval_ip_spec(spec, src_ip.as_deref()) };
        let match_dst = |spec: &str| -> bool { eval_ip_spec(spec, dst_ip.as_deref()) };
        let forward_ip = self
            .header
            .src_spec
            .as_deref()
            .map(match_src)
            .unwrap_or(true)
            && self
                .header
                .dst_spec
                .as_deref()
                .map(match_dst)
                .unwrap_or(true);
        let forward_port = self
            .header
            .sport_spec
            .as_deref()
            .map(|s| eval_port_expr(s, sport))
            .unwrap_or(true)
            && self
                .header
                .dport_spec
                .as_deref()
                .map(|s| eval_port_expr(s, dport))
                .unwrap_or(true);
        if forward_ip && forward_port {
            return true;
        }
        if self.header.bidirectional {
            let rev_ip = self
                .header
                .src_spec
                .as_deref()
                .map(match_dst)
                .unwrap_or(true)
                && self
                    .header
                    .dst_spec
                    .as_deref()
                    .map(match_src)
                    .unwrap_or(true);
            let rev_port = self
                .header
                .sport_spec
                .as_deref()
                .map(|s| eval_port_expr(s, dport))
                .unwrap_or(true)
                && self
                    .header
                    .dport_spec
                    .as_deref()
                    .map(|s| eval_port_expr(s, sport))
                    .unwrap_or(true);
            return rev_ip && rev_port;
        }
        false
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
        TargetBuf::UserAgent => {
            let u = str_field(&[
                "userAgent",
                "user_agent",
                "http.user_agent",
                "cs-user-agent",
            ]);
            if !u.is_empty() {
                u.into_bytes()
            } else {
                header_value_from_ev(ev, "User-Agent").into_bytes()
            }
        }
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
        TargetBuf::ContentType => {
            let c = str_field(&["contentType", "http.content_type"]);
            if !c.is_empty() {
                c.into_bytes()
            } else {
                header_value_from_ev(ev, "Content-Type").into_bytes()
            }
        }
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
        TargetBuf::Packet => {
            if flow_to_server == Some(false) {
                body_or_flow().into_bytes()
            } else {
                // Suricata 默认 payload buffer 为完整 TCP 载荷：请求行 + 请求头 + 请求体
                let method = str_field(&["method", "http_method"]);
                let uri = str_field(&["path", "uri", "cs-uri-stem"]);
                let headers = headers_text();
                let body = body_or_flow();
                format!("{method} {uri} HTTP/1.1\r\n{headers}\r\n\r\n{body}").into_bytes()
            }
        }
    }
}

fn header_value_from_ev(ev: &Value, name: &str) -> String {
    if let Some(h) = ev.get("headers") {
        if let Some(obj) = h.as_object() {
            for (k, v) in obj {
                if k.eq_ignore_ascii_case(name) {
                    return v.as_str().unwrap_or(&v.to_string()).to_string();
                }
            }
        } else if let Some(s) = h.as_str() {
            for line in s.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case(name) {
                        return v.trim().to_string();
                    }
                }
            }
        }
    }
    String::new()
}

/// 按顶层逗号切分 Suricata `[a,b,!c]` 列表（忽略嵌套括号内部逗号）。
fn split_top_level_commas(inner: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in inner.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(inner[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < inner.len() {
        out.push(inner[start..].trim());
    }
    out.into_iter().filter(|s| !s.is_empty()).collect()
}

fn parse_cidr_or_ip(token: &str, ip: std::net::IpAddr) -> bool {
    if let Some((net_s, prefix_s)) = token.split_once('/') {
        let Ok(net) = net_s.trim().parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_s.trim().parse::<u32>() else {
            return false;
        };
        match (ip, net) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(n)) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                (u32::from(a) & mask) == (u32::from(n) & mask)
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(n)) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                (u128::from(a) & mask) == (u128::from(n) & mask)
            }
            _ => false,
        }
    } else {
        token
            .parse::<std::net::IpAddr>()
            .map(|n| n == ip)
            .unwrap_or(false)
    }
}

/// Suricata 列表语义：正项求并集，括号内的 `!x` 项作为正项排除集；若全是负项则取全集减排除集。
fn eval_suricata_list(parts: Vec<&str>, mut eval_atom: impl FnMut(&str) -> bool) -> bool {
    let mut has_pos = false;
    let mut pos_hit = false;
    for p in &parts {
        if !p.trim_start().starts_with('!') {
            has_pos = true;
            if eval_atom(p) {
                pos_hit = true;
            }
        }
    }
    let mut neg_hit = false;
    for p in &parts {
        let t = p.trim_start();
        if let Some(rest) = t.strip_prefix('!') {
            if eval_atom(rest) {
                neg_hit = true;
            }
        }
    }
    if has_pos {
        pos_hit && !neg_hit
    } else {
        !neg_hit
    }
}

fn eval_ip_spec_inner(expr: &str, ip: Option<std::net::IpAddr>) -> bool {
    let s = expr.trim();
    if s.is_empty() || s == "any" || s.starts_with('$') {
        return true;
    }
    if let Some(rest) = s.strip_prefix('!') {
        return !eval_ip_spec_inner(rest, ip);
    }
    if s.starts_with('[') && s.ends_with(']') {
        return eval_suricata_list(split_top_level_commas(&s[1..s.len() - 1]), |item| {
            eval_ip_spec_inner(item, ip)
        });
    }
    match ip {
        Some(addr) => parse_cidr_or_ip(s, addr),
        None => false,
    }
}

fn eval_ip_spec(expr: &str, ip: Option<&str>) -> bool {
    let parsed = ip.and_then(|s| s.trim().parse::<std::net::IpAddr>().ok());
    // 若事件没有 IP 字段但 URL host 是字面量 IP，交由 event_endpoint_info 提供；此处仍严格按 ip 判定
    eval_ip_spec_inner(expr, parsed)
}

fn eval_port_expr(expr: &str, port: Option<u16>) -> bool {
    let s = expr.trim();
    if s.is_empty() || s == "any" || s.starts_with('$') {
        return true;
    }
    if let Some(rest) = s.strip_prefix('!') {
        return !eval_port_expr(rest, port);
    }
    if s.starts_with('[') && s.ends_with(']') {
        return eval_suricata_list(split_top_level_commas(&s[1..s.len() - 1]), |item| {
            eval_port_expr(item, port)
        });
    }
    if let Some((lo_s, hi_s)) = s.split_once(':') {
        let Some(p) = port else { return false };
        let lo = if lo_s.trim().is_empty() {
            0u16
        } else {
            match lo_s.trim().parse::<u16>() {
                Ok(v) => v,
                Err(_) => return false,
            }
        };
        let hi = if hi_s.trim().is_empty() {
            u16::MAX
        } else {
            match hi_s.trim().parse::<u16>() {
                Ok(v) => v,
                Err(_) => return false,
            }
        };
        return p >= lo && p <= hi;
    }
    match (s.parse::<u16>(), port) {
        (Ok(want), Some(p)) => want == p,
        _ => false,
    }
}

fn extract_port_from_url(url: &str) -> Option<u16> {
    let after = url.split("://").nth(1).unwrap_or(url);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        return rest[close + 1..].strip_prefix(':')?.parse().ok();
    }
    authority.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

fn event_endpoint_info(ev: &Value) -> (Option<String>, Option<String>, Option<u16>, Option<u16>) {
    let url = ev.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let get_u16 = |keys: &[&str]| -> Option<u16> {
        for k in keys {
            if let Some(v) = ev.get(*k) {
                if let Some(n) = v.as_u64() {
                    if n <= 65535 {
                        return Some(n as u16);
                    }
                }
                if let Some(n) = v.as_str().and_then(|s| s.parse::<u64>().ok()) {
                    if n <= 65535 {
                        return Some(n as u16);
                    }
                }
            }
        }
        None
    };
    let get_str = |keys: &[&str]| -> Option<String> {
        for k in keys {
            if let Some(s) = ev.get(*k).and_then(|v| v.as_str()) {
                if !s.trim().is_empty() {
                    return Some(s.trim().to_string());
                }
            }
        }
        None
    };
    let host = ev
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| extract_host_from_url(url));
    let dst_ip = get_str(&["dst_ip", "dstIp", "dstIpAddress"]).or_else(|| {
        if host.parse::<std::net::IpAddr>().is_ok() {
            Some(host.clone())
        } else {
            None
        }
    });
    let src_ip = get_str(&["src_ip", "srcIp", "srcIpAddress"]);
    let sport = get_u16(&["src_port", "srcPort"]);
    let ev_proto = ev
        .get("proto")
        .or_else(|| ev.get("protocol"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let dport = get_u16(&["dst_port", "dstPort"]).or_else(|| {
        extract_port_from_url(url).or_else(|| {
            let u = url.to_ascii_lowercase();
            if u.starts_with("https://") {
                Some(443)
            } else if u.starts_with("http://") || ev_proto == "http" || ev_proto == "https" {
                Some(80)
            } else if ev_proto == "dns" {
                Some(53)
            } else {
                None
            }
        })
    });
    (src_ip, dst_ip, sport, dport)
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
    let url = row
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let headers_val = row
        .get("req_headers")
        .or_else(|| row.get("reqHeaders"))
        .or_else(|| row.get("headers"))
        .cloned()
        .unwrap_or_else(|| json!(""));
    let ev_for_hdr = json!({ "headers": headers_val.clone() });
    let ua = row
        .get("userAgent")
        .or_else(|| row.get("user_agent"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| header_value_from_ev(&ev_for_hdr, "User-Agent"));
    let host_hdr = header_value_from_ev(&ev_for_hdr, "Host");
    let host = row
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .or(if host_hdr.is_empty() {
            None
        } else {
            Some(host_hdr)
        })
        .unwrap_or_else(|| extract_host_from_url(&url));
    let content_type = header_value_from_ev(&ev_for_hdr, "Content-Type");
    let direction = row
        .get("direction")
        .and_then(|v| v.as_str())
        .filter(|s| *s == "to_server" || *s == "from_server")
        .unwrap_or("to_server");
    let mut ev = json!({
        "proto": row.get("proto").and_then(|v| v.as_str()).unwrap_or("http"),
        "method": row.get("method").cloned().unwrap_or_else(|| json!("GET")),
        "url": url,
        "path": row.get("path").cloned().unwrap_or_else(|| extract_path_query(&url).into()),
        "host": host,
        "userAgent": ua,
        "contentType": content_type,
        "headers": headers_val,
        "reqBody": row.get("req_body").or_else(|| row.get("reqBody")).cloned().unwrap_or_else(|| json!("")),
        "respBody": row.get("resp_body").or_else(|| row.get("respBody")).cloned().unwrap_or_else(|| json!("")),
        "statusCode": row.get("status_code").or_else(|| row.get("statusCode")).and_then(|v| v.as_i64()).unwrap_or(0).to_string(),
        "direction": direction,
    });
    if let Some(obj) = ev.as_object_mut() {
        for (src_keys, dst_key) in [
            (&["src_ip", "srcIp"][..], "src_ip"),
            (&["dst_ip", "dstIp"][..], "dst_ip"),
            (&["src_port", "srcPort"][..], "src_port"),
            (&["dst_port", "dstPort"][..], "dst_port"),
        ] {
            for k in src_keys {
                if let Some(v) = row.get(*k) {
                    if !v.is_null() {
                        obj.insert(dst_key.to_string(), v.clone());
                        break;
                    }
                }
            }
        }
    }
    ev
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

    #[test]
    fn ip_header_rules_never_match_without_or_wrong_ip() {
        let def = json!({
            "header": ["alert", "ip", "$HOME_NET", "any", "->", "[149.102.251.167]", "any"],
            "options": [["msg", "TD CLPZ test"], ["sid", "3813480"], ["rev", "3"]]
        });
        assert_eq!(classify_suricata_support(&def).0, "full");
        let c = CompiledSuricata::compile(&def);
        // 无 dst_ip 的预览请求：绝不能命中
        let pv = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://target.example/", "headers": {"User-Agent": "curl/8.10"}
        }));
        assert!(!c.matches(&pv));
        // URL 直接是目标 IP 且命中该段：应命中
        let pv_hit = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://149.102.251.167/", "headers": {}
        }));
        assert!(c.matches(&pv_hit));
        // 其他 IP：不命中
        let pv_miss = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://93.184.216.34/", "headers": {}
        }));
        assert!(!c.matches(&pv_miss));
        // inbound 规则（攻击源 IP 在 src 位）不因我们的出站目的 IP 相等而误报
        let inb = json!({
            "header": ["alert", "ip", "[149.102.251.167]", "any", "->", "$HOME_NET", "any"],
            "options": [["msg", "inbound"], ["sid", "3813481"]]
        });
        assert!(!CompiledSuricata::compile(&inb).matches(&pv_hit));
    }

    #[test]
    fn suricata_ua_comes_from_traffic_headers_and_negated_content_works() {
        let def = json!({
            "header": ["alert", "http", "any", "any", "->", "any", "any"],
            "options": [
                ["msg", "UA rule"], ["http.user_agent", null],
                ["content", "sqlmap/"], ["nocase", null], ["sid", "1"]
            ]
        });
        let ev = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://target.example/",
            "req_headers": {"User-Agent": "sqlmap/1.9.2", "Content-Type": "text/plain"}
        }));
        assert!(CompiledSuricata::compile(&def).matches(&ev));
        let benign_ev = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://target.example/",
            "headers": {"User-Agent": "Mozilla/5.0 Chrome/126.0.0.0"}
        }));
        assert!(!CompiledSuricata::compile(&def).matches(&benign_ev));

        // 否定 content：不含 "bot" 时才命中
        let neg_full = json!({
            "header": ["alert", "http", "any", "any", "->", "any", "any"],
            "options": [["msg", "neg"], ["http.user_agent", null], ["content", "!bot"]]
        });
        assert_eq!(classify_suricata_support(&neg_full).0, "full");
        let nc = CompiledSuricata::compile(&neg_full);
        assert!(nc.matches(&benign_ev));
        let bot_ev = suricata_event_from_traffic(&json!({
            "method": "GET", "url": "http://target.example/",
            "headers": {"User-Agent": "badbot/1.0"}
        }));
        assert!(!nc.matches(&bot_ev));
    }

    #[test]
    fn complex_port_list_and_dns_proto_are_respected() {
        let def = json!({
            "header": ["alert", "tcp", "any", "any", "->", "any", "[1:1023,![21,22,80]]"],
            "options": [["msg", "port"], ["content", "x"], ["sid", "2"]]
        });
        let c = CompiledSuricata::compile(&def);
        let mk = |url: &str| {
            suricata_event_from_traffic(&json!({"method":"GET","url":url,"reqBody":"x"}))
        };
        assert!(c.matches(&mk("http://target.example:444/")));
        assert!(!c.matches(&mk("http://target.example:80/")));
        assert!(!c.matches(&mk("http://target.example:8080/")));

        let dns_rule = json!({
            "header": ["alert", "dns", "any", "any", "->", "any", "53"],
            "options": [["msg", "dns"], ["dns.query", null], ["content", "evil"], ["sid", "3"]]
        });
        let dns_ev = json!({"proto":"dns","dnsQuery":"evil.com","direction":"to_server"});
        assert!(CompiledSuricata::compile(&dns_rule).matches(&dns_ev));
        assert!(!CompiledSuricata::compile(&dns_rule).matches(&mk("http://target.example:53/evil")));
    }
}
