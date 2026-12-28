//! 离线规则回放与发包前预检核心逻辑（Agent 工具与 REST `/business/det/*` 共用）。
//!
//! 纯本地计算：只读 PostgreSQL 规则/IOC/流量表与任务工作区内指定 JSONL 文件，**不发任何出站网络请求**。

use ruoyi_domain::det_engine;
use ruoyi_domain::det_sigma::{CompiledSigma, CorrBaseHit, eval_correlation};
use ruoyi_domain::det_suricata::CompiledSuricata;
use ruoyi_domain::det_telemetry::{
    event_ts_ms, normalize_log_text, parse_iso_ms, traffic_to_sigma_event,
};
use ruoyi_store::Db;
use ruoyi_store::det as store;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;

enum PreparedRule {
    Sigma {
        meta: Value,
        compiled: CompiledSigma,
        sigma_id: String,
    },
    Suricata {
        meta: Value,
        compiled: CompiledSuricata,
    },
}

fn a_str<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn a_i64(v: &Value, k: &str, def: i64) -> i64 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(def)
}

fn level_rank(level: &str) -> i64 {
    match level {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn min_level_ok(rule_level: &str, min_level: &str) -> bool {
    if min_level.is_empty() {
        return true;
    }
    level_rank(rule_level) >= level_rank(min_level)
}

fn safe_ref_excerpt(ev: &Value) -> String {
    let cand = [
        "CommandLine",
        "url",
        "uri",
        "cs-uri",
        "path",
        "cs-uri-stem",
        "TargetFilename",
        "Image",
    ]
    .iter()
    .filter_map(|k| ev.get(*k).and_then(|v| v.as_str()))
    .find(|s| !s.trim().is_empty())
    .unwrap_or("");
    let clean: String = cand.chars().filter(|c| !c.is_control()).take(120).collect();
    clean
}

/// 发包前规则静态预检（支持 `url`+`headers` HTTP 预检 与 `command` 命令行 Sigma 预检）。
pub fn run_preview(db: &Db, args: &Value) -> Result<Value, String> {
    let include_low = args
        .get("include_low")
        .or_else(|| args.get("includeLow"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let url = a_str(args, "url").trim().to_string();
    let method = {
        let m = a_str(args, "method").trim().to_uppercase();
        if m.is_empty() { "GET".into() } else { m }
    };
    let body = a_str(args, "body").to_string();
    let mut headers = args
        .get("headers")
        .filter(|h| h.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));

    let command = a_str(args, "command").trim().to_string();
    let mut http_part = Value::Null;
    if !url.is_empty() || command.starts_with("curl ") {
        let eff_url = if !url.is_empty() {
            url.clone()
        } else {
            extract_curl_url(&command).unwrap_or_default()
        };
        if command.starts_with("curl ") && url.is_empty() {
            // 简易提取 curl -A / -H User-Agent
            if let Some(ua) = extract_curl_header_value(&command, "-A") {
                headers["User-Agent"] = json!(ua);
            }
            if let Some(h) = extract_curl_header_value(&command, "-H") {
                if let Some((k, v)) = h.split_once(':') {
                    headers[k.trim()] = json!(v.trim());
                }
            }
        }
        if !eff_url.is_empty() {
            let rules = store::load_replay_rules(db, &[], 5000).map_err(|e| e.to_string())?;
            let iocs =
                store::load_preview_iocs(db, include_low, 20000).map_err(|e| e.to_string())?;
            http_part = det_engine::preview_http_request(
                &method,
                &eff_url,
                &headers,
                &body,
                &rules,
                &iocs,
                include_low,
            );
        }
    }

    let mut command_part = Value::Null;
    if !command.is_empty() {
        let cmd_rules = store::load_replay_rules(db, &["sigma".to_string()], 5000)
            .map_err(|e| e.to_string())?;
        let ev = json!({"CommandLine": command, "Image": "", "ParentImage": "", "ParentCommandLine": ""});
        let mut hits = Vec::new();
        for r in &cmd_rules {
            let c = CompiledSigma::compile(&r["definition"]);
            if c.matches(&ev) {
                hits.push(json!({
                    "ruleUid": r["ruleUid"], "title": r["title"], "level": r["level"],
                    "framework": r["framework"], "confidence": r["confidence"],
                }));
            }
        }
        command_part = json!({
            "command": command,
            "hitsCount": hits.len(),
            "hits": hits.into_iter().take(50).collect::<Vec<_>>(),
            "note": "命令行按 process_creation Sigma 事件回放（仅匹配 CommandLine 相关条件），与真实主机 EDR 的 ParentImage/权限上下文可能有差异。",
        });
    }

    if http_part.is_null() && command_part.is_null() {
        return Err("请提供 url 或 command 至少一项".into());
    }
    Ok(json!({
        "httpPreview": http_part,
        "commandPreview": command_part,
        "note": "离线静态预检结果：基于本机内置规则库对请求侧/命令行字面特征回放，用于评估该动作携带的已知指纹暴露度，不代表目标实际告警策略。",
    }))
}

fn extract_curl_url(cmd: &str) -> Option<String> {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r#"https?://[^\s'"`]+"#).expect("curl url re"));
    re.find(cmd).map(|m| m.as_str().to_string())
}

fn extract_curl_header_value(cmd: &str, flag: &str) -> Option<String> {
    let needle = format!("{flag} ");
    let pos = cmd.find(&needle)?;
    let rest = cmd[pos + needle.len()..].trim_start();
    let trimmed = rest.trim_matches(|c| c == '"' || c == '\'');
    Some(
        trimmed
            .split('"')
            .next()
            .unwrap_or(trimmed)
            .split('\'')
            .next()
            .unwrap_or(trimmed)
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string(),
    )
}

fn log_to_suricata_event(ev: &Value) -> Value {
    json!({
        "proto": ev.get("proto").and_then(|v| v.as_str()).unwrap_or("http"),
        "method": ev.get("method").or_else(|| ev.get("cs-method")).or_else(|| ev.get("http_method")).cloned().unwrap_or_else(|| json!("GET")),
        "url": ev.get("url").or_else(|| ev.get("cs-uri")).or_else(|| ev.get("uri")).cloned().unwrap_or_else(|| json!("")),
        "path": ev.get("path").or_else(|| ev.get("uri")).or_else(|| ev.get("cs-uri-stem")).cloned().unwrap_or_else(|| json!("")),
        "host": ev.get("host").or_else(|| ev.get("hostname")).cloned().unwrap_or_else(|| json!("")),
        "userAgent": ev.get("userAgent").or_else(|| ev.get("user_agent")).or_else(|| ev.get("cs-user-agent")).cloned().unwrap_or_else(|| json!("")),
        "headers": ev.get("headers").cloned().unwrap_or_else(|| json!("")),
        "reqBody": ev.get("reqBody").cloned().unwrap_or_else(|| json!("")),
        "respBody": ev.get("respBody").or_else(|| ev.get("body")).cloned().unwrap_or_else(|| json!("")),
        "statusCode": ev.get("statusCode").or_else(|| ev.get("status_code")).or_else(|| ev.get("sc-status")).cloned().unwrap_or_else(|| json!(0)),
        "dnsQuery": ev.get("dns.rrname").or_else(|| ev.get("rrname")).or_else(|| ev.get("dnsQuery")).cloned().unwrap_or_else(|| json!("")),
        "tlsSni": ev.get("tls.sni").or_else(|| ev.get("sni")).or_else(|| ev.get("tlsSni")).cloned().unwrap_or_else(|| json!("")),
        "direction": "to_server",
    })
}

/// 本地离线遥测回放（traffic：任务 `biz_traffic`；logs：`logsText` 或 `workdir` 内 JSONL `path`）。
pub fn run_replay(db: &Db, workdir: &Path, args: &Value) -> Result<Value, String> {
    let source = {
        let s = a_str(args, "source").trim().to_lowercase();
        if s.is_empty() { "traffic".into() } else { s }
    };
    let task_id = a_i64(args, "task_id", a_i64(args, "taskId", 0));
    let max_events = a_i64(args, "limit_events", 10000).clamp(1, 50000) as usize;
    let max_hits = a_i64(args, "max_hits", 300).clamp(1, 2000) as usize;
    let format_filter = a_str(args, "format").trim().to_lowercase();
    let fw_filter = a_str(args, "framework").trim().to_lowercase();
    let min_level = a_str(args, "min_level").trim().to_lowercase();

    let mut formats = Vec::new();
    if format_filter == "sigma" {
        formats.push("sigma".to_string());
    } else if format_filter == "suricata" {
        formats.push("suricata".to_string());
    }

    let all_rules = store::load_replay_rules(db, &formats, 6000).map_err(|e| e.to_string())?;
    let mut prepared = Vec::new();
    for r in &all_rules {
        let level = r["level"].as_str().unwrap_or("medium");
        if !min_level_ok(level, &min_level) {
            continue;
        }
        let fw = r["framework"].as_str().unwrap_or("").to_lowercase();
        if !fw_filter.is_empty() && !fw.contains(&fw_filter) {
            continue;
        }
        let fmt = r["format"].as_str().unwrap_or("");
        match fmt {
            "sigma" => {
                let c = CompiledSigma::compile(&r["definition"]);
                if c.is_full() {
                    prepared.push(PreparedRule::Sigma {
                        meta: r.clone(),
                        compiled: c,
                        sigma_id: r["sigmaId"].as_str().unwrap_or("").to_string(),
                    });
                }
            }
            "suricata" => {
                let c = CompiledSuricata::compile(&r["definition"]);
                if c.is_full() {
                    prepared.push(PreparedRule::Suricata {
                        meta: r.clone(),
                        compiled: c,
                    });
                }
            }
            _ => {}
        }
    }
    let rules_evaluated = prepared.len();

    // 构造统一事件序列（同时持有 sigma_ev 与 sur_ev 视图，避免每条规则重复转换）
    struct EvEntry {
        sigma_ev: Value,
        sur_ev: Value,
        evidence_ref: Value,
        ts_ms: i64,
    }
    let mut entries: Vec<EvEntry> = Vec::new();
    let source_desc: String;
    let time_basis: String;

    if source == "traffic" {
        if task_id <= 0 {
            return Err("source=traffic 需要有效 task_id".into());
        }
        let rows = db
            .query_json(
                "SELECT * FROM biz_traffic WHERE task_id = ? ORDER BY traffic_id ASC LIMIT ?",
                &[json!(task_id), json!(max_events as i64)],
            )
            .map_err(|e| e.to_string())?;
        for (idx, row) in rows.iter().enumerate() {
            let sigma_ev = traffic_to_sigma_event(row);
            let sur_ev = ruoyi_domain::det_suricata::suricata_event_from_traffic(row);
            let ts = row
                .get("create_time")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms);
            let ts_ms = ts.unwrap_or((idx as i64 + 1) * 1000);
            let tid = row.get("traffic_id").and_then(|v| v.as_i64()).unwrap_or(0);
            entries.push(EvEntry {
                sigma_ev,
                sur_ev,
                evidence_ref: json!({"kind": "traffic", "trafficId": tid}),
                ts_ms,
            });
        }
        if !rows.is_empty()
            && rows[0]
                .get("create_time")
                .and_then(|v| v.as_str())
                .and_then(parse_iso_ms)
                .is_none()
        {
            time_basis = "sequence_fallback（缺少可解析 create_time，按序号间隔 1s 估算）".into();
        } else {
            time_basis = "biz_traffic.create_time".into();
        }
        source_desc = format!("biz_traffic task_id={task_id}");
    } else if source == "logs" {
        let logs_text = {
            let direct = a_str(args, "logsText");
            let direct2 = a_str(args, "logs_text");
            if !direct.is_empty() {
                direct.to_string()
            } else if !direct2.is_empty() {
                direct2.to_string()
            } else {
                let p = a_str(args, "path").trim();
                if p.is_empty() {
                    return Err("source=logs 需要 logsText 或工作区内 path".into());
                }
                let base = workdir
                    .canonicalize()
                    .map_err(|e| format!("workdir canonicalize: {e}"))?;
                let real = base
                    .join(p)
                    .canonicalize()
                    .map_err(|e| format!("日志文件不存在: {e}"))?;
                if !real.starts_with(&base) {
                    return Err("[path_escape_blocked] 日志路径越出指定工作目录".into());
                }
                let meta = std::fs::metadata(&real).map_err(|e| e.to_string())?;
                if meta.len() > 20 * 1024 * 1024 {
                    return Err("日志文件超过 20MB，请切分后再回放".into());
                }
                std::fs::read_to_string(&real).map_err(|e| format!("读取日志失败: {e}"))?
            }
        };
        let src_kind = {
            let k = a_str(args, "sourceKind");
            if k.is_empty() { "auto" } else { k }
        };
        let (evs, detected) = normalize_log_text(&logs_text, src_kind, max_events)?;
        for (idx, ev) in evs.into_iter().enumerate() {
            let ts = event_ts_ms(&ev).unwrap_or((idx as i64 + 1) * 1000);
            let sur_ev = log_to_suricata_event(&ev);
            entries.push(EvEntry {
                sigma_ev: ev,
                sur_ev,
                evidence_ref: json!({"kind": "log", "lineIndex": idx + 1}),
                ts_ms: ts,
            });
        }
        time_basis = "日志内事件时间字段，缺失处按序号 1s 步长".to_string();
        source_desc = format!("logs ({detected})");
    } else {
        return Err(format!("未知 source '{source}'，支持 traffic / logs"));
    }

    let events_evaluated = entries.len();
    let mut hits: Vec<Value> = Vec::new();
    let mut corr_inputs: Vec<CorrBaseHit> = Vec::new();
    let mut by_rule: BTreeMap<String, Value> = BTreeMap::new();
    let mut tech_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_matches = 0usize;
    let mut truncated = false;

    for ev in &entries {
        for pr in &prepared {
            let matched = match pr {
                PreparedRule::Sigma {
                    compiled,
                    sigma_id,
                    meta,
                } => {
                    let m = compiled.matches(&ev.sigma_ev);
                    if m && corr_inputs.len() < 50000 {
                        corr_inputs.push(CorrBaseHit {
                            rule_sigma_id: sigma_id.clone(),
                            ts_ms: ev.ts_ms,
                            event: ev.sigma_ev.clone(),
                        });
                    }
                    let _ = meta;
                    m
                }
                PreparedRule::Suricata { compiled, .. } => compiled.matches(&ev.sur_ev),
            };
            if !matched {
                continue;
            }
            total_matches += 1;
            if hits.len() >= max_hits {
                truncated = true;
            }
            let meta = match pr {
                PreparedRule::Sigma { meta, .. } | PreparedRule::Suricata { meta, .. } => meta,
            };
            let uid = meta["ruleUid"].as_str().unwrap_or("").to_string();
            let techs: Vec<String> = meta["techniques"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            let atlas: Vec<String> = meta["atlasTechniques"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
            let entry = by_rule.entry(uid.clone()).or_insert_with(|| {
                json!({
                    "ruleUid": uid,
                    "format": meta["format"],
                    "title": meta["title"],
                    "level": meta["level"],
                    "confidence": meta["confidence"],
                    "framework": meta["framework"],
                    "matchCount": 0,
                    "techniques": techs,
                    "atlasTechniques": atlas,
                    "sampleEvidence": [],
                })
            });
            let mc = entry["matchCount"].as_u64().unwrap_or(0) + 1;
            entry["matchCount"] = json!(mc);
            if let Some(arr) = entry["sampleEvidence"].as_array_mut() {
                if arr.len() < 3 {
                    arr.push(ev.evidence_ref.clone());
                }
            }
            for t in &techs {
                *tech_counts.entry(t.clone()).or_insert(0) += 1;
            }
            for t in &atlas {
                *tech_counts.entry(t.clone()).or_insert(0) += 1;
            }
            if hits.len() < max_hits {
                let ev_ref = &ev.sigma_ev;
                hits.push(json!({
                    "ruleUid": meta["ruleUid"],
                    "title": meta["title"],
                    "level": meta["level"],
                    "format": meta["format"],
                    "evidenceRef": ev.evidence_ref,
                    "excerpt": safe_ref_excerpt(ev_ref),
                }));
            }
        }
        if total_matches > 200_000 {
            truncated = true;
            break;
        }
    }

    // 关联规则（Sigma correlation）
    let mut correlation_hits = Vec::new();
    if args
        .get("include_correlation")
        .or_else(|| args.get("includeCorrelation"))
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
    {
        if let Ok(corr_rules) = store::load_correlation_rules(db) {
            for cr in &corr_rules {
                let out = eval_correlation(&cr["definition"], &corr_inputs);
                if out.is_empty() {
                    continue;
                }
                correlation_hits.push(json!({
                    "ruleUid": cr["ruleUid"],
                    "title": cr["title"],
                    "level": cr["level"],
                    "framework": cr["framework"],
                    "bursts": out.into_iter().take(20).collect::<Vec<_>>(),
                }));
            }
        }
    }

    let mut summary_by_rule: Vec<Value> = by_rule.into_values().collect();
    summary_by_rule.sort_by(|a, b| {
        b["matchCount"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["matchCount"].as_u64().unwrap_or(0))
    });

    let mut techniques_top: Vec<Value> = tech_counts
        .into_iter()
        .map(|(t, c)| json!({"technique": t, "hits": c}))
        .collect();
    techniques_top.sort_by(|a, b| {
        b["hits"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["hits"].as_u64().unwrap_or(0))
    });

    Ok(json!({
        "source": source_desc,
        "eventsEvaluated": events_evaluated,
        "rulesEvaluated": rules_evaluated,
        "totalMatches": total_matches,
        "triggeredRulesCount": summary_by_rule.len(),
        "hitsTruncated": truncated,
        "maxHitsReturned": max_hits,
        "timeBasis": time_basis,
        "summaryByRule": summary_by_rule.into_iter().take(100).collect::<Vec<_>>(),
        "hits": hits,
        "correlationHits": correlation_hits,
        "techniqueHitTop": techniques_top.into_iter().take(30).collect::<Vec<_>>(),
        "note": "本地离线回放仅覆盖 execution_support='full' 的规则；partial 规则（跨包 flowbits/复杂 PCRE/YARA uint 等）不参与本地回放，可在真实 SIEM 中用导出文件执行。证据引用（trafficId / lineIndex）可回溯原始记录。",
    }))
}

/// 导出 STIX 2.1 / Suricata .rules / Sigma YAML 文本（REST 与 Agent 工具共用）。
pub fn run_export(db: &Db, args: &Value) -> Result<Value, String> {
    let kind = a_str(args, "kind").trim().to_lowercase();
    let (fname, content) = match kind.as_str() {
        "suricata" => {
            let rows = store::load_all_full_rules_for_export(db, "suricata", 5000)
                .map_err(|e| e.to_string())?;
            let fw = a_str(args, "framework").trim();
            let filtered: Vec<Value> = if fw.is_empty() {
                rows
            } else {
                rows.into_iter()
                    .filter(|r| r["framework"].as_str().unwrap_or("").contains(fw))
                    .collect()
            };
            (
                "agentic-attack-detections.rules".to_string(),
                det_engine::export_suricata_rules(&filtered),
            )
        }
        "sigma" => {
            let rows = store::load_all_full_rules_for_export(db, "sigma", 5000)
                .map_err(|e| e.to_string())?;
            (
                "agentic-attack-detections.sigma.yml".to_string(),
                det_engine::export_sigma_yaml(&rows),
            )
        }
        _ => {
            let q = json!({
                "framework": a_str(args, "framework"),
                "confidence": a_str(args, "confidence"),
                "limit": 5000,
            });
            let res = store::list_iocs(db, &q).map_err(|e| e.to_string())?;
            let items: Vec<Value> = res["items"].as_array().cloned().unwrap_or_default();
            (
                "agentic-attack-indicators.stix2.1.json".to_string(),
                det_engine::build_stix21_bundle(&items).to_string(),
            )
        }
    };
    Ok(json!({
        "filename": fname,
        "bytes": content.len(),
        "sha256": ruoyi_core::crypto::sha256_hex(content.as_bytes()),
        "content": content,
        "license": "Upstream content: MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors",
    }))
}
