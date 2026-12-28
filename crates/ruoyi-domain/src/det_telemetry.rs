//! 多源遥测日志归一化为离线规则评估事件（纯函数，无 IO、无外部 crate）。
//!
//! 支持：CloudTrail（含 `{"Records":[...]}` 包装）、Sysmon EVTX JSON（`EventData.Data` 展平）、
//! Suricata `eve.json`（`http`/`dns`/`tls` 子对象字段映射）、Zeek JSON 访问日志与通用 JSONL。
//! 注意：归一化只是字段映射，绝不伪造缺失字段；映射不出时间戳时返回 None，由调用方显式标注时间基准。

use crate::det_sigma::lookup_event_field;
use serde_json::{Map, Value, json};

/// 公历 Gregorian 天数（Howard Hinnant days_from_civil 算法）——把 civil 日期换算为距 1970-01-01 天数。
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as i64;
    let m_i = m as i64;
    let doy = (153 * (m_i + if m_i > 2 { -3 } else { 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// 解析 ISO8601 或 `YYYY-MM-DD HH:MM:SS` 时间字符串为 Unix 毫秒（无时区后缀按 UTC 处理）。
pub fn parse_iso_ms(s: &str) -> Option<i64> {
    let t = s.trim();
    if t.len() < 19 {
        return None;
    }
    let b = t.as_bytes();
    let year: i64 = t.get(0..4)?.parse().ok()?;
    let month: u32 = t.get(5..7)?.parse().ok()?;
    let day: u32 = t.get(8..10)?.parse().ok()?;
    let hour: i64 = t.get(11..13)?.parse().ok()?;
    let minute: i64 = t.get(14..16)?.parse().ok()?;
    let sec: i64 = t.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || sec > 60
        || b.get(4) != Some(&b'-')
    {
        return None;
    }
    let mut ms =
        (((days_from_civil(year, month, day) * 24 + hour) * 60 + minute) * 60 + sec) * 1000;
    // 毫秒小数（可选）
    let rest = &t[19..];
    if let Some(frac) = rest.strip_prefix('.') {
        let digits: String = frac
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .take(3)
            .collect();
        if !digits.is_empty() {
            let mut n: i64 = digits.parse().unwrap_or(0);
            for _ in digits.len()..3 {
                n *= 10;
            }
            ms += n;
        }
    }
    // 时区偏移（±HH:MM 或 Z）
    if let Some(tz_pos) = t[19..].find(['+', '-']) {
        let tz = &t[19 + tz_pos..];
        let hh: i64 = tz.get(1..3).and_then(|x| x.parse().ok()).unwrap_or(0);
        let mm: i64 = tz.get(4..6).and_then(|x| x.parse().ok()).unwrap_or(0);
        let offset = (hh * 60 + mm) * 60_000;
        if tz.starts_with('+') {
            ms -= offset;
        } else {
            ms += offset;
        }
    }
    Some(ms)
}

/// 从事件字段中提取 Unix 毫秒时间戳（ts 浮点秒、timestamp/@timestamp/eventTime 等）。
pub fn event_ts_ms(ev: &Value) -> Option<i64> {
    for k in [
        "ts",
        "timestamp",
        "@timestamp",
        "eventTime",
        "EventTime",
        "time",
        "create_time",
        "createTime",
    ] {
        if let Some(v) = ev.get(k).or_else(|| lookup_event_field(ev, k)) {
            if let Some(n) = v.as_f64() {
                if n > 1_000_000_000.0 {
                    return Some((n * 1000.0) as i64);
                }
            }
            if let Some(n) = v.as_i64() {
                if n > 100_000_000_000 {
                    return Some(n);
                } else if n > 1_000_000_000 {
                    return Some(n * 1000);
                }
            }
            if let Some(s) = v.as_str() {
                if let Some(ms) = parse_iso_ms(s) {
                    return Some(ms);
                }
                if let Ok(f) = s.parse::<f64>() {
                    if f > 1_000_000_000.0 {
                        return Some((f * 1000.0) as i64);
                    }
                }
            }
        }
    }
    None
}

fn parse_headers_field(v: Option<&Value>) -> Value {
    match v {
        Some(Value::Object(_)) => v.cloned().unwrap_or_else(|| json!({})),
        Some(Value::String(s)) => {
            serde_json::from_str::<Value>(s)
                .ok()
                .filter(|x| x.is_object())
                .unwrap_or_else(|| {
                    // 形如 "K: V\r\n" 的文本头也转成对象
                    let mut m = Map::new();
                    for line in s.lines() {
                        if let Some((k, val)) = line.split_once(':') {
                            m.insert(k.trim().to_string(), json!(val.trim()));
                        }
                    }
                    Value::Object(m)
                })
        }
        _ => json!({}),
    }
}

/// `biz_traffic` 行 → Web/HTTP Sigma 事件（合并请求与响应字段）。
pub fn traffic_to_sigma_event(row: &Value) -> Value {
    let method = row.get("method").and_then(|v| v.as_str()).unwrap_or("GET");
    let url = row.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let req_h = parse_headers_field(row.get("req_headers").or_else(|| row.get("reqHeaders")));
    let req_b = row
        .get("req_body")
        .or_else(|| row.get("reqBody"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut ev = crate::det_engine::http_request_to_sigma_event(method, url, &req_h, req_b);
    let status = row
        .get("status_code")
        .or_else(|| row.get("statusCode"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let resp_h = parse_headers_field(row.get("resp_headers").or_else(|| row.get("respHeaders")));
    let ct = resp_h
        .as_object()
        .into_iter()
        .flatten()
        .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        .map(|(_, v)| v.as_str().unwrap_or("").to_string())
        .unwrap_or_default();
    if let Some(obj) = ev.as_object_mut() {
        obj.insert("sc-status".into(), json!(status));
        obj.insert("sc-status-code".into(), json!(status));
        obj.insert("status_code".into(), json!(status));
        obj.insert("statusCode".into(), json!(status));
        obj.insert("sc-content-type".into(), json!(ct.clone()));
        obj.insert("content_type".into(), json!(ct.clone()));
        obj.insert("http.response.status_code".into(), json!(status));
        obj.insert("http.response.content_type".into(), json!(ct));
    }
    ev
}

fn merge_flatten_sysmon(ev: &Value) -> Value {
    let root = ev.get("Event").unwrap_or(ev);
    let mut out = ev.as_object().cloned().unwrap_or_default();
    let sys = root.get("System");
    if let Some(sys) = sys {
        if let Some(id) = sys.get("EventID").and_then(|v| v.as_i64()) {
            out.insert("EventID".into(), json!(id));
        } else if let Some(eid) = sys.get("EventID") {
            out.insert("EventID".into(), eid.clone());
        }
        if let Some(cn) = sys.get("Computer") {
            out.insert("Computer".into(), cn.clone());
        }
    }
    let data_arr = root
        .get("EventData")
        .and_then(|d| d.get("Data"))
        .or_else(|| root.get("EventData"))
        .and_then(|d| d.as_array());
    if let Some(arr) = data_arr {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let name = obj
                    .get("Name")
                    .or_else(|| obj.get("@Name"))
                    .or_else(|| obj.get("name"))
                    .and_then(|v| v.as_str());
                let val = obj
                    .get("Value")
                    .or_else(|| obj.get("#text"))
                    .or_else(|| obj.get("#cdata-section"))
                    .or_else(|| obj.get("value"));
                if let (Some(n), Some(v)) = (name, val) {
                    out.insert(n.to_string(), v.clone());
                }
            }
        }
    }
    Value::Object(out)
}

fn normalize_single_event(ev: &Value, source_kind: &str) -> Value {
    let mut out = ev.clone();
    // Sysmon EVTX JSON 包装
    if ev.get("Event").is_some() || ev.get("EventData").is_some() {
        out = merge_flatten_sysmon(ev);
    }
    let kind = source_kind.to_ascii_lowercase();
    let et = ev.get("event_type").and_then(|v| v.as_str()).unwrap_or("");
    // Suricata eve.json 映射
    if kind == "eve" || !et.is_empty() {
        let mut obj = out.as_object().cloned().unwrap_or_default();
        for sub in ["http", "dns", "tls"] {
            if let Some(o) = ev.get(sub).and_then(|v| v.as_object()) {
                for (k, val) in o {
                    obj.entry(format!("{sub}.{k}"))
                        .or_insert_with(|| val.clone());
                    obj.entry(k.clone()).or_insert_with(|| val.clone());
                }
            }
        }
        if let Some(http) = ev.get("http").and_then(|h| h.as_object()) {
            if let Some(m) = http.get("http_method") {
                obj.entry("method".to_string()).or_insert_with(|| m.clone());
                obj.entry("cs-method".to_string())
                    .or_insert_with(|| m.clone());
            }
            if let Some(u) = http.get("http_uri").or_else(|| http.get("url")) {
                obj.entry("uri".to_string()).or_insert_with(|| u.clone());
                obj.entry("cs-uri".to_string()).or_insert_with(|| u.clone());
                obj.entry("cs-uri-stem".to_string()).or_insert_with(|| {
                    json!(u.as_str().unwrap_or("").split('?').next().unwrap_or("/"))
                });
            }
            if let Some(ua) = http.get("http_user_agent") {
                obj.entry("user_agent".to_string())
                    .or_insert_with(|| ua.clone());
                obj.entry("cs-user-agent".to_string())
                    .or_insert_with(|| ua.clone());
            }
            if let Some(st) = http.get("status") {
                obj.entry("statusCode".to_string())
                    .or_insert_with(|| st.clone());
                obj.entry("status_code".to_string())
                    .or_insert_with(|| st.clone());
                obj.entry("sc-status".to_string())
                    .or_insert_with(|| st.clone());
            }
        }
        out = Value::Object(obj);
    } else if kind == "zeek" || ev.get("id.orig_h").is_some() {
        // Zeek http JSON 日志常见字段映射到 Sigma web/proxy 别名
        let mut obj = out.as_object().cloned().unwrap_or_default();
        let map_pairs = [
            ("method", "cs-method"),
            ("uri", "cs-uri"),
            ("user_agent", "cs-user-agent"),
            ("status_code", "sc-status"),
            ("host", "host"),
            ("id.resp_h", "dst"),
        ];
        for (from_k, to_k) in map_pairs {
            if let Some(v) = obj.get(from_k).cloned() {
                obj.entry(to_k.to_string()).or_insert(v);
            }
        }
        out = Value::Object(obj);
    }
    out
}

/// 解析日志文本为统一事件序列（最多 `max_events` 条，防超大文件打爆内存）。
/// 返回 `(events, format_detected)`。
pub fn normalize_log_text(
    text: &str,
    source_kind: &str,
    max_events: usize,
) -> Result<(Vec<Value>, String), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), "empty".into()));
    }
    let mut raw_events: Vec<Value> = Vec::new();
    let mut detected = source_kind.to_string();

    if trimmed.starts_with('[') {
        let arr: Vec<Value> =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON array 解析失败: {e}"))?;
        raw_events = arr;
        detected = if source_kind == "auto" {
            "json_array".into()
        } else {
            detected
        };
    } else if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(recs) = v.get("Records").and_then(|r| r.as_array()) {
                raw_events = recs.clone();
                detected = "cloudtrail".into();
            } else {
                // 可能是单个 JSON 或 JSONL（单行整个 JSON 解析成功说明只有一行）
                raw_events.push(v);
            }
        }
    }

    if raw_events.is_empty() {
        for (line_no, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            if raw_events.len() >= max_events.max(1) {
                break;
            }
            let v: Value = serde_json::from_str(l)
                .map_err(|e| format!("第 {} 行不是合法 JSON: {e}", line_no + 1))?;
            raw_events.push(v);
        }
        if detected == source_kind && source_kind == "auto" {
            detected = "jsonl".into();
        }
    }

    let mut out = Vec::new();
    for ev in raw_events.into_iter().take(max_events) {
        if let Some(recs) = ev.get("Records").and_then(|r| r.as_array()) {
            for r in recs {
                if out.len() < max_events {
                    out.push(normalize_single_event(r, "cloudtrail"));
                }
            }
            if detected == "jsonl" || detected == "auto" {
                detected = "cloudtrail".into();
            }
            continue;
        }
        out.push(normalize_single_event(&ev, &detected));
    }
    Ok((out, detected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamp_parsing_with_timezone_and_utc() {
        let a = parse_iso_ms("2026-01-01T00:00:00Z").unwrap();
        let b = parse_iso_ms("2026-01-01 08:00:00+08:00").unwrap();
        assert_eq!(a, b);
        assert_eq!(a, 1767225600000);
    }

    #[test]
    fn cloudtrail_records_and_sysmon_eventdata_unwrapped() {
        let ct = r#"{"Records":[{"eventSource":"s3.amazonaws.com","eventName":"GetObject","eventTime":"2026-01-01T00:00:00Z"}]}"#;
        let (evs, kind) = normalize_log_text(ct, "auto", 100).unwrap();
        assert_eq!(kind, "cloudtrail");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0]["eventName"], json!("GetObject"));

        let sysmon = json!({
            "Event": {
                "System": {"EventID": 1},
                "EventData": {"Data": [{"Name": "CommandLine", "Value": "hexstrike_server.py"}, {"Name": "Image", "Value": "python.exe"}]}
            }
        }).to_string();
        let (evs2, _) = normalize_log_text(&sysmon, "sysmon", 10).unwrap();
        assert_eq!(evs2[0]["CommandLine"], json!("hexstrike_server.py"));
        assert_eq!(evs2[0]["EventID"], json!(1));
    }

    #[test]
    fn suricata_eve_http_fields_mapped() {
        let line = r#"{"event_type":"http","timestamp":"2026-01-01T00:00:00Z","src_ip":"1.2.3.4","http":{"http_method":"GET","http_uri":"/health","http_user_agent":"curl/8.0","status":200}}"#;
        let (evs, _) = normalize_log_text(line, "auto", 10).unwrap();
        assert_eq!(evs[0]["cs-user-agent"], json!("curl/8.0"));
        assert_eq!(evs[0]["cs-method"], json!("GET"));
        assert!(evs[0].get("http.http_uri").is_some());
    }
}
