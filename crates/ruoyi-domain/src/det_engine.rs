//! 离线检测规则统一门面：执行支持度分级、事件回放、发包前静态预检与外部 SIEM 导出。
//!
//! 上游来源：ThreatDefence/agentic-attack-detections（MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors）。

use crate::{det_nuclei_fp, det_sigma, det_suricata, det_yara};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const UPSTREAM_LICENSE_TEXT: &str = include_str!("../assets/aad_upstream_license.txt");

/// 解压 `.ndjson.gz` 种子为 JSON Value 列表（ruoyi-store 直接调用，避免 store 层新增 flate2 依赖）。
pub fn decode_gz_ndjson(gz: &[u8]) -> Result<Vec<Value>, String> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    let mut s = String::new();
    GzDecoder::new(gz)
        .read_to_string(&mut s)
        .map_err(|e| format!("gunzip failed: {e}"))?;
    let mut out = Vec::new();
    for (i, line) in s.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| format!("ndjson line {} parse error: {e}", i + 1))?;
        out.push(v);
    }
    Ok(out)
}

/// 统一判定规则的本地执行支持度：`full` / `partial` / `metadata_only`。
pub fn classify_rule(format: &str, definition: &Value, raw_text: &str) -> (String, Vec<String>) {
    match format {
        "sigma" => det_sigma::classify_sigma_support(definition),
        "sigma_correlation" => det_sigma::classify_correlation_support(definition),
        "suricata" => det_suricata::classify_suricata_support(definition),
        "yara" => det_yara::classify_yara_support(raw_text),
        "nuclei_fp" => det_nuclei_fp::classify_nuclei_fp_support(definition),
        other => (
            "metadata_only".into(),
            vec![format!("format_metadata_only:{other}")],
        ),
    }
}

/// 对结构化日志/HTTP 事件执行规则（仅 full 规则返回确定性结果；partial/metadata_only 返回 false）。
pub fn eval_rule_on_event(format: &str, definition: &Value, event: &Value) -> bool {
    match format {
        "sigma" => {
            let c = det_sigma::CompiledSigma::compile(definition);
            c.matches(event)
        }
        "suricata" => {
            let c = det_suricata::CompiledSuricata::compile(definition);
            c.matches(event)
        }
        _ => false,
    }
}

pub fn eval_yara_on_bytes(raw_text: &str, data: &[u8]) -> bool {
    det_yara::CompiledYara::compile(raw_text).matches(data)
}

fn extract_path_and_query(url: &str) -> (String, String) {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let path_q = match rest.find('/') {
        Some(i) => rest[i..].to_string(),
        None => "/".to_string(),
    };
    let path_only = path_q.split('?').next().unwrap_or("/").to_string();
    (path_q, path_only)
}

fn header_lookup(headers: &Value, name: &str) -> String {
    if let Some(obj) = headers.as_object() {
        for (k, v) in obj {
            if k.eq_ignore_ascii_case(name) {
                return v
                    .as_str()
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| v.to_string());
            }
        }
    } else if let Some(text) = headers.as_str() {
        for line in text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(name) {
                    return v.trim().to_string();
                }
            }
        }
    }
    String::new()
}

/// 从一次 HTTP 请求构造 Web/Proxy Sigma 事件（字段别名覆盖 IIS/代理/通用 Web 常见命名）。
pub fn http_request_to_sigma_event(method: &str, url: &str, headers: &Value, body: &str) -> Value {
    let (path_q, path_only) = extract_path_and_query(url);
    let ua = header_lookup(headers, "User-Agent");
    let host = header_lookup(headers, "Host");
    let host = if host.is_empty() {
        url.split("://")
            .nth(1)
            .unwrap_or(url)
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .to_string()
    } else {
        host
    };
    let cookie = header_lookup(headers, "Cookie");
    let referer = header_lookup(headers, "Referer");
    let mut ev = json!({
        "cs-uri": path_q,
        "c-uri": path_q,
        "RequestUri": path_q,
        "url": url,
        "cs-uri-stem": path_only,
        "c-uri-stem": path_only,
        "RequestPath": path_only,
        "uri": path_q,
        "path": path_only,
        "cs-method": method,
        "c-method": method,
        "RequestMethod": method,
        "http_method": method,
        "method": method,
        "cs-user-agent": ua,
        "c-user-agent": ua,
        "UserAgent": ua,
        "user_agent": ua,
        "userAgent": ua,
        "http.user_agent": ua,
        "http.request.method": method,
        "http.request.uri": path_q,
        "http.url": url,
        "url.path": path_only,
        "url.query": path_q.split_once('?').map(|x| x.1).unwrap_or(""),
        "http.request.body.content": body,
        "reqBody": body,
        "request_body": body,
        "body": body,
        "dst": host,
        "hostname": host,
        "host": host,
        "http.host": host,
        "Cookie": cookie,
        "http.cookie": cookie,
        "cs(Cookie)": cookie,
        "Referer": referer,
        "cs(Referer)": referer,
    });
    if let Some(obj) = ev.as_object_mut() {
        let query = path_q.split_once('?').map(|x| x.1).unwrap_or("");
        for (k, v) in [
            ("c-useragent", json!(ua)),
            ("http_user_agent", json!(ua)),
            ("cs-uri-query", json!(query)),
            ("cs-host", json!(host)),
            ("cs-referer", json!(referer)),
        ] {
            obj.insert(k.to_string(), v);
        }
    }
    ev
}

fn today_date_str() -> String {
    ruoyi_core::time::now_string().chars().take(10).collect()
}

fn is_ip_review_expired(ioc: &Value, today: &str) -> bool {
    let rb = ioc
        .get("reviewBy")
        .or_else(|| ioc.get("review_by"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    !rb.is_empty() && rb < today
}

/// 发包前静态暴露度预检（纯函数，离线）。
///
/// `rules` 元素需含字段：`ruleUid`/`id`、`format`、`title`、`level`、`confidence`、`framework`、`definition`（对象）、`rawText`。
/// `iocs` 元素为 IOC 记录。`include_low` 默认 false（Low 置信与 serviceHost 仅作显式上下文，不混入主命中）。
pub fn preview_http_request(
    method: &str,
    url: &str,
    headers: &Value,
    body: &str,
    rules: &[Value],
    iocs: &[Value],
    include_low: bool,
) -> Value {
    let ev = http_request_to_sigma_event(method, url, headers, body);
    let sur_ev = det_suricata::suricata_event_from_traffic(&json!({
        "method": method, "url": url, "host": header_lookup(headers, "Host"),
        "headers": headers, "reqBody": body, "statusCode": 0,
    }));
    let mut rule_hits = Vec::new();
    for r in rules {
        if r.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) == 0 {
            continue;
        }
        if r.get("executionSupport")
            .or_else(|| r.get("execution_support"))
            .and_then(|v| v.as_str())
            .unwrap_or("full")
            != "full"
        {
            continue;
        }
        let fmt = r.get("format").and_then(|v| v.as_str()).unwrap_or("");
        let def = r
            .get("definition")
            .or_else(|| r.get("definitionJson"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        let hit = match fmt {
            "sigma" => det_sigma::CompiledSigma::compile(&def).matches(&ev),
            "suricata" => det_suricata::CompiledSuricata::compile(&def).matches(&sur_ev),
            _ => false,
        };
        if hit {
            rule_hits.push(json!({
                "ruleUid": r.get("ruleUid").or_else(|| r.get("rule_uid")).cloned().unwrap_or_default(),
                "format": fmt,
                "title": r.get("title").cloned().unwrap_or_default(),
                "level": r.get("level").cloned().unwrap_or_default(),
                "confidence": r.get("confidence").cloned().unwrap_or_default(),
                "framework": r.get("framework").cloned().unwrap_or_default(),
            }));
        }
    }

    let today = today_date_str();
    let ua = header_lookup(headers, "User-Agent").to_ascii_lowercase();
    let (path_q, _) = extract_path_and_query(url);
    let url_low = url.to_ascii_lowercase();
    let host_low = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let headers_text: String = headers
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or(&v.to_string())))
        .collect::<Vec<_>>()
        .join("\n")
        .to_ascii_lowercase();

    let mut ioc_hits = Vec::new();
    for ioc in iocs {
        let conf = ioc
            .get("confidence")
            .and_then(|v| v.as_str())
            .unwrap_or("medium");
        let is_srv = ioc
            .get("serviceHost")
            .or_else(|| ioc.get("service_host"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !include_low && (conf == "low" || is_srv) {
            continue;
        }
        if is_ip_review_expired(ioc, &today) {
            continue;
        }
        let ty = ioc.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let val = ioc
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if val.is_empty() {
            continue;
        }
        let vl = val.to_ascii_lowercase();
        let matched = match ty {
            "user_agent" => !ua.is_empty() && ua.contains(&vl),
            "uri_string" => val.len() >= 4 && path_q.to_ascii_lowercase().contains(&vl),
            "url" => url_low.contains(&vl),
            "domain" => host_low == vl || host_low.ends_with(&format!(".{vl}")),
            "ipv4" | "ipv6" => host_low == vl,
            "http_header" => val.len() >= 6 && headers_text.contains(&vl),
            _ => false,
        };
        if matched {
            ioc_hits.push(json!({
                "type": ty,
                "value": val,
                "confidence": conf,
                "framework": ioc.get("framework").cloned().unwrap_or_default(),
                "sourceUrl": ioc.get("sourceUrl").or_else(|| ioc.get("source_url")).cloned().unwrap_or_default(),
            }));
        }
    }

    // 排序：按 level 严重度优先（critical/high > medium > low）
    rule_hits.sort_by(|a, b| {
        let rank = |r: &Value| match r["level"].as_str().unwrap_or("medium") {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            _ => 3,
        };
        rank(a).cmp(&rank(b))
    });

    let high_count = rule_hits
        .iter()
        .filter(|h| h["level"] == "high" || h["level"] == "critical")
        .count();
    json!({
        "request": {"method": method, "url": url},
        "ruleHitsCount": rule_hits.len(),
        "highLevelRuleHitsCount": high_count,
        "iocHitsCount": ioc_hits.len(),
        "ruleHits": rule_hits.into_iter().take(100).collect::<Vec<_>>(),
        "iocHits": ioc_hits.into_iter().take(100).collect::<Vec<_>>(),
        "note": "仅基于本地规则与 IOC 对请求侧静态特征回放（不含响应侧/主机 EDR/目标时序基线）：命中表示请求携带了公开规则识别的特征，不等于目标 SOC 必然产生告警；IOC 中的 IP 按 review_by 与 serviceHost 做了过滤。",
    })
}

/// 导出 STIX 2.1 Bundle（确定性 UUID，零外部依赖）。
pub fn build_stix21_bundle(iocs: &[Value]) -> Value {
    fn det_uuid(prefix: &str, seed: &str) -> String {
        let hex = crate::skill_audit::skill_content_sha256(&format!("{prefix}:{seed}"));
        format!(
            "{prefix}--{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }
    let esc_stix = |s: &str| s.replace('\\', "\\\\").replace('\'', "\\'");
    let mut objects = Vec::new();
    let ns = ruoyi_core::time::now_string();
    let now = format!("{}Z", ns.replacen(" ", "T", 1));
    for ioc in iocs {
        let val = ioc.get("value").and_then(|v| v.as_str()).unwrap_or("");
        let ty = ioc.get("type").and_then(|v| v.as_str()).unwrap_or("string");
        if val.is_empty() {
            continue;
        }
        let uid = ioc
            .get("iocUid")
            .or_else(|| ioc.get("ioc_uid"))
            .and_then(|v| v.as_str())
            .unwrap_or(val);
        let (pattern_type, pattern) = match ty {
            "ipv4" => ("stix", format!("[ipv4-addr:value = '{}']", esc_stix(val))),
            "ipv6" => ("stix", format!("[ipv6-addr:value = '{}']", esc_stix(val))),
            "domain" => ("stix", format!("[domain-name:value = '{}']", esc_stix(val))),
            "url" => ("stix", format!("[url:value = '{}']", esc_stix(val))),
            "sha256" => (
                "stix",
                format!("[file:hashes.'SHA-256' = '{}']", esc_stix(val)),
            ),
            "md5" => ("stix", format!("[file:hashes.MD5 = '{}']", esc_stix(val))),
            "file_name" => ("stix", format!("[file:name = '{}']", esc_stix(val))),
            "file_path" => ("stix", format!("[file:path = '{}']", esc_stix(val))),
            _ => ("x-ruoyi-indicator-value", val.to_string()),
        };
        let score = match ioc
            .get("confidence")
            .and_then(|v| v.as_str())
            .unwrap_or("medium")
        {
            "high" => 90,
            "low" => 25,
            _ => 60,
        };
        let mut obj = json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": det_uuid("indicator", uid),
            "created": now,
            "modified": now,
            "name": format!("{ty}: {}", &val[..val.len().min(100)]),
            "pattern_type": pattern_type,
            "pattern": pattern,
            "valid_from": now,
            "labels": ["agentic-attack-detection", ty],
            "confidence": score,
            "x_ioc_type": ty,
            "x_framework": ioc.get("framework").cloned().unwrap_or_else(|| json!("")),
            "x_service_host": ioc.get("serviceHost").or_else(|| ioc.get("service_host")).and_then(|v| v.as_bool()).unwrap_or(false),
        });
        if let Some(rb) = ioc
            .get("reviewBy")
            .or_else(|| ioc.get("review_by"))
            .and_then(|v| v.as_str())
        {
            if !rb.is_empty() {
                obj["x_review_by"] = json!(rb);
            }
        }
        let src_url = ioc
            .get("sourceUrl")
            .or_else(|| ioc.get("source_url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !src_url.is_empty() {
            obj["external_references"] = json!([{"source_name": ioc.get("source").and_then(|v| v.as_str()).unwrap_or("ThreatDefence AAD"), "url": src_url}]);
        }
        objects.push(obj);
    }
    let bid = det_uuid("bundle", &today_date_str());
    json!({
        "type": "bundle",
        "id": bid,
        "spec_version": "2.1",
        "x_source": "ThreatDefence/agentic-attack-detections (MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors)",
        "x_license": "MIT",
        "objects": objects,
    })
}

pub fn export_suricata_rules(rows: &[Value]) -> String {
    let mut lines: Vec<&str> = rows
        .iter()
        .filter_map(|r| {
            r.get("rawText")
                .or_else(|| r.get("raw_text"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.trim().is_empty())
        .collect();
    lines.sort();
    lines.dedup();
    let mut s = String::from(
        "# Exported by ruoyi-main (source: ThreatDefence/agentic-attack-detections, MIT License)\n",
    );
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

pub fn export_sigma_yaml(rows: &[Value]) -> String {
    let mut blocks: Vec<&str> = rows
        .iter()
        .filter_map(|r| {
            r.get("rawText")
                .or_else(|| r.get("raw_text"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.trim().is_empty())
        .collect();
    blocks.sort();
    blocks.dedup();
    format!(
        "# Exported by ruoyi-main (source: ThreatDefence/agentic-attack-detections, MIT License)\n{}\n",
        blocks.join("\n---\n")
    )
}

/// 规则按 ATT&CK / ATLAS 标签聚合统计（用于紫队覆盖矩阵展示）。
pub fn summarize_techniques(rows: &[Value]) -> BTreeMap<String, usize> {
    let mut map = BTreeMap::new();
    for r in rows {
        for t in r
            .get("techniques")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
        {
            *map.entry(t.to_string()).or_insert(0) += 1;
        }
    }
    map
}

/// MITRE ATLAS 钉版表（ThreatDefence 上游钉版版本 2026.11，235 个技术含子技术）。
pub fn atlas_pinned() -> &'static Value {
    static V: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/atlas_techniques_pinned.json"))
            .expect("valid atlas pinned json")
    })
}

pub fn atlas_pinned_version() -> String {
    atlas_pinned()
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// 校验 ATLAS 技术编号（如 `AML.T0075` / `aml.t0075`）是否存在于钉版表中，返回不在钉版表中的编号列表。
pub fn validate_atlas_ids(ids: &[String]) -> Vec<String> {
    let techs = atlas_pinned().get("techniques").and_then(|t| t.as_object());
    let mut unknown = Vec::new();
    for raw in ids {
        let norm = raw.trim().to_ascii_uppercase();
        let exists = techs.map(|m| m.contains_key(&norm)).unwrap_or(false);
        if !exists {
            unknown.push(raw.clone());
        }
    }
    unknown
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::collections::BTreeMap as Map;
    use std::io::Read;

    fn read_seed(name: &str, gz: &[u8]) -> Vec<Value> {
        let _ = name;
        let mut s = String::new();
        GzDecoder::new(gz).read_to_string(&mut s).unwrap();
        s.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn production_seed_support_inventory_and_assertions() {
        let seeds = [
            (
                "sigma",
                &include_bytes!("../assets/det_sigma_seed.ndjson.gz")[..],
            ),
            (
                "suricata",
                &include_bytes!("../assets/det_suricata_seed.ndjson.gz")[..],
            ),
            (
                "yara",
                &include_bytes!("../assets/det_yara_seed.ndjson.gz")[..],
            ),
            (
                "nuclei_fp",
                &include_bytes!("../assets/det_nuclei_fp_seed.ndjson.gz")[..],
            ),
        ];
        let mut summary = String::new();
        for (fmt_label, gz) in seeds {
            let rows = read_seed(fmt_label, gz);
            let mut cnt = Map::new();
            let mut partial_reasons = Map::new();
            for r in &rows {
                let f = r["format"].as_str().unwrap_or(fmt_label);
                let def = &r["definition"];
                let raw = r["rawText"].as_str().unwrap_or("");
                let (sup, reasons) = classify_rule(f, def, raw);
                *cnt.entry(sup.clone()).or_insert(0) += 1;
                if sup != "full" {
                    for rs in reasons.iter().take(2) {
                        let k = rs
                            .split('(')
                            .next()
                            .unwrap_or(rs)
                            .split(':')
                            .next()
                            .unwrap_or(rs)
                            .to_string();
                        *partial_reasons.entry(k).or_insert(0) += 1;
                    }
                }
            }
            summary.push_str(&format!(
                "{fmt_label}: total={} {:?}\n   top non-full reasons: {:?}\n",
                rows.len(),
                cnt,
                partial_reasons.iter().take(8).collect::<Vec<_>>()
            ));
        }
        println!("SEED INVENTORY:\n{summary}");

        // 具体比例硬断言（基于当前真实分级实测值下浮小余量），防止后续改动悄悄降低可执行覆盖率
        let count_full = |gz: &[u8]| -> (usize, usize) {
            let rows = read_seed("s", gz);
            let mut full = 0;
            for r in &rows {
                let (sup, _) = classify_rule(
                    r["format"].as_str().unwrap_or(""),
                    &r["definition"],
                    r["rawText"].as_str().unwrap_or(""),
                );
                if sup == "full" {
                    full += 1;
                }
            }
            (full, rows.len())
        };
        let (sigma_full, sigma_tot) =
            count_full(&include_bytes!("../assets/det_sigma_seed.ndjson.gz")[..]);
        assert!(
            sigma_full >= 424 && sigma_tot == 425,
            "sigma full regression: {sigma_full}/{sigma_tot}"
        );
        let (sur_full, sur_tot) =
            count_full(&include_bytes!("../assets/det_suricata_seed.ndjson.gz")[..]);
        assert!(
            sur_full >= 850 && sur_tot == 970,
            "suricata full regression: {sur_full}/{sur_tot}"
        );
        let (yar_full, yar_tot) =
            count_full(&include_bytes!("../assets/det_yara_seed.ndjson.gz")[..]);
        assert!(
            yar_full >= 155 && yar_tot == 211,
            "yara full regression: {yar_full}/{yar_tot}"
        );
        let (nuc_full, nuc_tot) =
            count_full(&include_bytes!("../assets/det_nuclei_fp_seed.ndjson.gz")[..]);
        assert_eq!(
            (nuc_full, nuc_tot),
            (8, 8),
            "all 8 exposure fingerprint templates must be full"
        );

        let iocs = read_seed(
            "iocs",
            &include_bytes!("../assets/det_iocs_seed.ndjson.gz")[..],
        );
        assert_eq!(iocs.len(), 2030);

        // ATLAS 钉版表校验：版本 2026.11、235 个条目、种子里的全部 ATLAS 标签都在钉版表中
        assert_eq!(atlas_pinned_version(), "2026.11");
        assert_eq!(atlas_pinned()["techniques"].as_object().unwrap().len(), 235);
        let mut all_atlas_tags: Vec<String> = Vec::new();
        for r in read_seed(
            "s",
            &include_bytes!("../assets/det_sigma_seed.ndjson.gz")[..],
        ) {
            for t in r["atlasTechniques"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
            {
                all_atlas_tags.push(t.to_string());
            }
        }
        assert!(all_atlas_tags.len() >= 10);
        assert!(
            validate_atlas_ids(&all_atlas_tags).is_empty(),
            "unknown ATLAS tags vs pinned table"
        );
    }

    #[test]
    fn preview_request_matches_high_conf_ua_and_skips_service_hosts() {
        let rules = vec![json!({
            "ruleUid": "sigma:1", "format": "sigma", "title": "Test UA", "level": "high", "enabled": 1, "executionSupport": "full",
            "definition": {"detection": {"selection": {"cs-user-agent|contains": "hexstrike"}, "condition": "selection"}}
        })];
        let iocs = vec![
            json!({"type":"domain","value":"update.pentagi.com","confidence":"low","serviceHost":true}),
            json!({"type":"user_agent","value":"myscanneragent/","confidence":"high"}),
        ];
        let out = preview_http_request(
            "GET",
            "https://target.example/api",
            &json!({"User-Agent": "myscanneragent/1.0"}),
            "",
            &rules,
            &iocs,
            false,
        );
        assert_eq!(out["ruleHitsCount"], json!(0)); // UA 是 myscanneragent 不是 hexstrike
        assert_eq!(out["iocHitsCount"], json!(1));
        // 把 UA 换成 hexstrike 则命中 Sigma
        let out2 = preview_http_request(
            "GET",
            "https://target.example/api",
            &json!({"User-Agent": "HexStrike-HTTP-Framework/1.0"}),
            "",
            &rules,
            &iocs,
            false,
        );
        assert_eq!(out2["ruleHitsCount"], json!(1));
    }

    #[test]
    fn preview_maps_proxy_aliases_and_evaluates_suricata_user_agent() {
        let ev = http_request_to_sigma_event(
            "GET",
            "https://deutz-diagnose.de/zz9911b/c.php?h=abc&t=v1",
            &json!({"User-Agent": "ARTEX-worker/0.9"}),
            "",
        );
        assert_eq!(ev["c-useragent"], json!("ARTEX-worker/0.9"));
        assert_eq!(ev["cs-host"], json!("deutz-diagnose.de"));
        assert_eq!(ev["cs-uri-query"], json!("h=abc&t=v1"));

        // 使用 cs-host / c-useragent 的 Sigma 代理规则可通过预览命中
        let rules = vec![
            json!({
                "ruleUid": "sigma:host", "format": "sigma", "title": "Host match", "level": "high", "enabled": 1, "executionSupport": "full",
                "definition": {"detection": {"selection": {"cs-host": "deutz-diagnose.de"}, "condition": "selection"}}
            }),
            json!({
                "ruleUid": "suricata:ua", "format": "suricata", "title": "UA suricata", "level": "high", "enabled": 1, "executionSupport": "full",
                "definition": {
                    "header": ["alert", "http", "any", "any", "->", "any", "any"],
                    "options": [["msg", "UA suricata"], ["http.user_agent", null], ["content", "ARTEX-worker/"], ["sid", "999001"]]
                }
            }),
            json!({
                "ruleUid": "suricata:ip", "format": "suricata", "title": "IP intel", "level": "medium", "enabled": 1, "executionSupport": "full",
                "definition": {
                    "header": ["alert", "ip", "$HOME_NET", "any", "->", "[149.102.251.167]", "any"],
                    "options": [["msg", "IP intel"], ["sid", "999002"]]
                }
            }),
        ];
        let out = preview_http_request(
            "GET",
            "https://deutz-diagnose.de/zz9911b/c.php?h=abc&t=v1",
            &json!({"User-Agent": "ARTEX-worker/0.9"}),
            "",
            &rules,
            &[],
            false,
        );
        // Sigma host + Suricata UA 命中，纯 IP 情报规则不因空 IP 误命中
        assert_eq!(out["ruleHitsCount"], json!(2));
        assert_eq!(out["highLevelRuleHitsCount"], json!(2));
    }

    #[test]
    fn stix_and_suricata_export_shapes() {
        let iocs = vec![
            json!({"iocUid":"x1","type":"ipv4","value":"203.0.113.5","confidence":"high","framework":"artex","reviewBy":"2027-01-01"}),
        ];
        let b = build_stix21_bundle(&iocs);
        assert_eq!(b["type"], json!("bundle"));
        assert_eq!(
            b["objects"][0]["pattern"],
            json!("[ipv4-addr:value = '203.0.113.5']")
        );
        let sur = export_suricata_rules(&[
            json!({"rawText":"alert http any any -> any any (msg:\"t\"; sid:1; rev:1;)"}),
        ]);
        assert!(sur.contains("sid:1;"));
    }
}
