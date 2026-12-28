//! AI 攻防检测与 OPSEC 自评工具集（ThreatDefence agentic-attack-detections 优化批次 B–D）。
//!
//! 副作用边界：
//! - 只读离线工具（检索/预检/本地回放/导出）全部进入 `FORCED_READONLY_TOOLS`，不发任何出站包；
//! - `ai_console_identify` 会真实发送 HTTP GET 指纹探测，**不放进只读集**：执行前走 `guard_eval`（拦截/审批）
//!   与 `scope_guard_paced`，且每一个请求 URL 单独过 Scope 闸与限速。

use super::*;
use ruoyi_domain::{det_nuclei_fp, opsec_audit};
use ruoyi_store::det as det_store;

pub(super) fn det_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "opsec_consistency_check",
            "Offline audit of User-Agent vs underlying HTTP/TLS stack (JA4/JA3/ALPN family reference) and header coherence. Flags script stacks pretending to be browsers; recognizes curl_cffi safari270_ios as native iOS Safari 27 TLS/HTTP2 transport.",
            json!({
                "user_agent": {"type": "string", "description": "User-Agent 字符串（留空表示未发送 UA）"},
                "transport": {"type": "string", "description": "底层客户端/传输栈：curl_cffi:safari270_ios / reqwest/rustls / curl / python / httpx / go / node / chromium / browser_render"},
                "headers": {"type": "object", "description": "可选请求头键值对象（用于检查 Accept/Accept-Language/Sec-Fetch 一致性）"}
            }),
            &[],
        ),
        tool(
            "det_rule_search",
            "Search the built-in agentic-attack detections rule library (Sigma, Suricata, YARA, correlation, exposure fingerprint templates) by keyword, format, framework, level, ATT&CK/ATLAS technique and local execution support (full/partial/metadata_only).",
            json!({
                "q": {"type": "string", "description": "关键词（匹配标题/规则原文/rule_uid/框架名）"},
                "format": {"type": "string", "description": "sigma / sigma_correlation / suricata / yara / nuclei_fp"},
                "framework": {"type": "string", "description": "框架标签（如 artex / hexstrike / behaviors / general）"},
                "level": {"type": "string", "description": "critical / high / medium / low"},
                "execution_support": {"type": "string", "description": "full（本地可执行）/ partial / metadata_only"},
                "technique": {"type": "string", "description": "MITRE ATT&CK（如 T1190）或 ATLAS（AML.T0075）编号"},
                "limit": {"type": "integer", "description": "默认 30，最大 100"},
                "offset": {"type": "integer"}
            }),
            &[],
        ),
        tool(
            "det_rule_get",
            "Get full definition, raw rule text, tags and unsupported reasons of one detection rule by rule_uid (e.g. sigma:<uuid>, suricata:<sid>, yara:<name>, nuclei_fp:<id>).",
            json!({"rule_uid": {"type": "string"}}),
            &["rule_uid"],
        ),
        tool(
            "det_ioc_search",
            "Search the 2,030 sourced IOC records from ThreatDefence AAD (confidence high/medium/low, 180-day review_by for IPs, and service_host flag for vendor/model API domains). IOCs are reference context, not automatic block rules.",
            json!({
                "q": {"type": "string", "description": "值/context/框架关键词"},
                "type": {"type": "string", "description": "user_agent / ipv4 / domain / uri_string / sha256 / file_path 等"},
                "confidence": {"type": "string", "description": "high / medium / low"},
                "framework": {"type": "string"},
                "exclude_service": {"type": "boolean", "description": "true 时过滤 serviceHost（厂商更新/模型 API 域名）"},
                "active_only": {"type": "boolean", "description": "true 时仅看未过 review_by 期的 IOC"},
                "limit": {"type": "integer", "description": "默认 30，最大 200"}
            }),
            &[],
        ),
        tool(
            "opsec_preview",
            "Offline pre-flight detection preview: before sending a request or running a command, evaluate which built-in web/command Sigma and stateless Suricata rules and high/medium IOCs its User-Agent, URI, headers, body or CommandLine would match. Sends ZERO network packets.",
            json!({
                "method": {"type": "string", "description": "HTTP 方法，默认 GET"},
                "url": {"type": "string", "description": "待评估的目标 URL（HTTP 预检）"},
                "headers": {"type": "object", "description": "HTTP 请求头对象"},
                "body": {"type": "string"},
                "command": {"type": "string", "description": "可选 bash/curl 命令（额外按 process_creation Sigma 规则回放命令行）"},
                "include_low": {"type": "boolean", "description": "是否包含 Low 置信 IOC（默认 false）"}
            }),
            &[],
        ),
        tool(
            "det_replay",
            "Offline replay of local detection rules against this task's recorded biz_traffic HTTP traffic or a workspace JSONL log file (CloudTrail / Sysmon JSON / Suricata eve.json / Zeek JSON). Pure local computation, no network requests. Returns triggered rules, evidence references (trafficId/lineIndex) and correlation bursts.",
            json!({
                "source": {"type": "string", "description": "traffic（默认，回放当前任务 biz_traffic）/ logs（回放日志）"},
                "sourceKind": {"type": "string", "description": "auto / cloudtrail / sysmon / auditd / eve / zeek（source=logs 时有效）"},
                "path": {"type": "string", "description": "工作区内 JSONL 文件相对路径（source=logs）"},
                "logsText": {"type": "string", "description": "直接粘贴的 JSONL 日志文本（source=logs）"},
                "format": {"type": "string", "description": "sigma / suricata / 留空两者"},
                "framework": {"type": "string"},
                "min_level": {"type": "string", "description": "minimum level filter: low/medium/high/critical"},
                "limit_events": {"type": "integer", "description": "默认 10000"},
                "max_hits": {"type": "integer", "description": "明细命中返回上限，默认 300"}
            }),
            &[],
        ),
        tool(
            "det_export",
            "Export selected IOCs as a STIX 2.1 bundle JSON or detection rules as Suricata .rules / Sigma YAML bundle text for external SIEM/IDS (Sentinel, Splunk, Elastic, Suricata) use.",
            json!({
                "kind": {"type": "string", "description": "stix（默认）/ suricata / sigma"},
                "framework": {"type": "string", "description": "可选过滤某个框架 IOC/规则"},
                "confidence": {"type": "string", "description": "可选过滤置信度（仅 stix）"}
            }),
            &[],
        ),
        tool(
            "ai_console_identify",
            "Identify exposed AI attack-framework consoles (HexStrike, ARTEX, Cairn, PentAGI, CyberStrikeAI, Agent Zero, Hermes, PentestSwarm) on an AUTHORIZED in-scope base URL using 8 non-rename fingerprint templates. Enforces scope_guard_paced, intercept approval and per-URL scope check. An exposed console is not proof of malicious use, and Basic-realm hits are probable only.",
            json!({
                "url": {"type": "string", "description": "授权范围内目标 BaseURL（必填）"},
                "framework": {"type": "string", "description": "可选只测特定框架指纹（如 hexstrike / artex / cairn）"},
                "max_requests": {"type": "integer", "description": "请求上限，默认 16，最大 40"},
                "timeout_s": {"type": "integer", "description": "单请求超时秒，默认 12"}
            }),
            &["url"],
        ),
    ]
}

pub(super) fn is_det_tool(tool: &str) -> bool {
    matches!(
        tool,
        "opsec_consistency_check"
            | "det_rule_search"
            | "det_rule_get"
            | "det_ioc_search"
            | "opsec_preview"
            | "det_replay"
            | "det_export"
            | "ai_console_identify"
    )
}

fn i64_or(v: &Value, k: &str, d: i64) -> i64 {
    v.get(k).and_then(|x| x.as_i64()).unwrap_or(d)
}

fn compact_rule_summary(r: &Value) -> Value {
    json!({
        "ruleUid": r["ruleUid"],
        "format": r["format"],
        "title": r["title"],
        "level": r["level"],
        "confidence": r["confidence"],
        "framework": r["framework"],
        "executionSupport": r["executionSupport"],
        "techniques": r["techniques"],
        "atlasTechniques": r["atlasTechniques"],
        "unsupportedReasons": r["unsupportedReasons"],
        "sigmaId": r["sigmaId"],
    })
}

pub(super) async fn dispatch_det(
    ex: &AgentToolExecutor,
    tool: &str,
    args: &Value,
) -> Result<String, String> {
    match tool {
        "opsec_consistency_check" => {
            let ua = a_str(args, "user_agent");
            let transport = {
                let t = a_str(args, "transport");
                if t.trim().is_empty() {
                    "reqwest".to_string()
                } else {
                    t
                }
            };
            let hnames: Vec<String> = args
                .get("headers")
                .and_then(|v| v.as_object())
                .map(|m| m.keys().cloned().collect())
                .unwrap_or_default();
            let has_headers_param = args.get("headers").and_then(|v| v.as_object()).is_some();
            let r = opsec_audit::opsec_consistency_report(
                &ua,
                &transport,
                if has_headers_param {
                    Some(&hnames[..])
                } else {
                    None
                },
            );
            Ok(wrap_untrusted(tool, &r.to_string()))
        }
        "det_rule_search" => {
            let q = json!({
                "q": a_str(args, "q"),
                "format": a_str(args, "format"),
                "framework": a_str(args, "framework"),
                "level": a_str(args, "level"),
                "executionSupport": a_str(args, "execution_support"),
                "technique": a_str(args, "technique"),
                "limit": a_i64(args, "limit").clamp(1, 100).max(30),
                "offset": a_i64(args, "offset").max(0),
            });
            let res = det_store::list_rules(&ex.state.db, &q).map_err(|e| e.to_string())?;
            let items: Vec<Value> = res["items"]
                .as_array()
                .into_iter()
                .flatten()
                .map(compact_rule_summary)
                .collect();
            Ok(wrap_untrusted(tool, &json!({"total": res["total"], "items": items, "note": "execution_support='full' 的规则可由 det_replay / opsec_preview 本地直接执行；partial 可用 det_rule_get 看原文与原因。"}).to_string()))
        }
        "det_rule_get" => {
            let uid = a_str(args, "rule_uid");
            let r = det_store::get_rule(&ex.state.db, &uid).map_err(|e| e.to_string())?;
            match r {
                Some(v) => Ok(wrap_untrusted(tool, &v.to_string())),
                None => Err(format!("规则不存在：{uid}")),
            }
        }
        "det_ioc_search" => {
            let q = json!({
                "q": a_str(args, "q"),
                "type": a_str(args, "type"),
                "confidence": a_str(args, "confidence"),
                "framework": a_str(args, "framework"),
                "excludeService": if args.get("exclude_service").and_then(|v| v.as_bool()).unwrap_or(false) { "true" } else { "" },
                "activeOnly": if args.get("active_only").and_then(|v| v.as_bool()).unwrap_or(false) { "true" } else { "" },
                "limit": a_i64(args, "limit").clamp(1, 200).max(30),
            });
            let res = det_store::list_iocs(&ex.state.db, &q).map_err(|e| e.to_string())?;
            let items: Vec<Value> = res["items"].as_array().into_iter().flatten().map(|it| {
                json!({
                    "iocUid": it["iocUid"], "type": it["type"], "value": it["value"],
                    "confidence": it["confidence"], "framework": it["framework"],
                    "reviewBy": it["reviewBy"], "serviceHost": it["serviceHost"],
                    "sourceUrl": it["sourceUrl"],
                    "context": it["context"].as_str().unwrap_or("").chars().take(200).collect::<String>(),
                })
            }).collect();
            Ok(wrap_untrusted(
                tool,
                &json!({"total": res["total"], "items": items}).to_string(),
            ))
        }
        "opsec_preview" => {
            let r = crate::det_replay::run_preview(&ex.state.db, args)?;
            Ok(wrap_untrusted(tool, &r.to_string()))
        }
        "det_replay" => {
            let mut a = args.clone();
            // Agent 工具严格锁定在自身任务上下文，防止跨任务数据读取
            if a.get("source")
                .and_then(|v| v.as_str())
                .unwrap_or("traffic")
                == "traffic"
            {
                a["task_id"] = json!(ex.task_id);
            }
            let r = crate::det_replay::run_replay(&ex.state.db, &ex.workdir, &a)?;
            record_activity(
                &ex.state,
                ex.task_id,
                "det_replay",
                &ex.actor,
                &format!(
                    "离线规则回放：{} 事件 × {} 规则，触发 {} 条规则",
                    r["eventsEvaluated"].as_u64().unwrap_or(0),
                    r["rulesEvaluated"].as_u64().unwrap_or(0),
                    r["triggeredRulesCount"].as_u64().unwrap_or(0)
                ),
                json!({"source": r["source"], "totalMatches": r["totalMatches"]}),
            );
            Ok(wrap_untrusted(tool, &r.to_string()))
        }
        "det_export" => {
            let r = crate::det_replay::run_export(&ex.state.db, args)?;
            Ok(wrap_untrusted(tool, &r.to_string()))
        }
        "ai_console_identify" => {
            let base_url = a_str(args, "url").trim().trim_end_matches('/').to_string();
            if base_url.is_empty() {
                return Err("url is required".into());
            }
            crate::routes::tools::scope_guard_paced(&ex.state, ex.task_id, &base_url)
                .await
                .map_err(|e| e.msg)?;
            let approval_id = args
                .get("approval_id")
                .or_else(|| args.get("approvalId"))
                .and_then(|v| v.as_i64());
            let outcome = ex
                .guard_eval(
                    "ai_console_identify",
                    "http",
                    &format!("AI console fingerprint GET probes on {base_url}"),
                    true,
                    approval_id,
                )
                .await?;
            if outcome.action == "block" {
                return Err(format!("被拦截：{}", outcome.reason));
            }
            if outcome.action == "ask" {
                return Err(format!(
                    "{}（待审批 pendingId={}）：请运营者在审批队列处理，批准后携带 approval_id 重试",
                    outcome.reason,
                    outcome.pending_id.unwrap_or(0)
                ));
            }

            let tpls = det_store::load_all_full_rules_for_export(&ex.state.db, "nuclei_fp", 100)
                .map_err(|e| e.to_string())?;
            let fw_filter = a_str(args, "framework").trim().to_lowercase();
            let max_req = i64_or(args, "max_requests", 16).clamp(1, 40);
            let timeout_s = i64_or(args, "timeout_s", 12).clamp(1, 60) as u64;

            // (framework, template_title, block_value, planned_req)
            struct Planned {
                framework: String,
                title: String,
                block: Value,
                method: String,
                url: String,
            }
            let mut planned: Vec<Planned> = Vec::new();
            for t in &tpls {
                let fw = t["framework"].as_str().unwrap_or("").to_string();
                if !fw_filter.is_empty() && !fw.to_lowercase().contains(&fw_filter) {
                    continue;
                }
                let def = &t["definition"];
                for blk in det_nuclei_fp::nuclei_http_blocks(def) {
                    let reqs = det_nuclei_fp::nuclei_plan_block_requests(&blk, &base_url);
                    for r in reqs {
                        if planned.len() as i64 >= max_req {
                            break;
                        }
                        planned.push(Planned {
                            framework: fw.clone(),
                            title: t["title"].as_str().unwrap_or("").to_string(),
                            block: blk.clone(),
                            method: r.method,
                            url: r.url,
                        });
                    }
                    if planned.len() as i64 >= max_req {
                        break;
                    }
                }
                if planned.len() as i64 >= max_req {
                    break;
                }
            }

            let proxy = crate::routes::tools::pick_proxy(&ex.state).map_err(|e| e.msg)?;
            let allow_fallback = !crate::routes::tools::strict_proxy_enabled(&ex.state);
            let default_ua = {
                let u = ex
                    .state
                    .settings
                    .lock()
                    .get("biz.opsec.user_agent")
                    .cloned()
                    .unwrap_or_default();
                if u.trim().is_empty() {
                    crate::opsec::DEFAULT_USER_AGENT.to_string()
                } else {
                    u
                }
            };

            let mut matches_out = Vec::new();
            let mut requests_sent = 0usize;
            let mut errors = Vec::new();

            for p in planned {
                // 每个真实请求的 URL 独立过 Scope 闸与限速
                if let Err(e) =
                    crate::routes::tools::scope_guard_paced(&ex.state, ex.task_id, &p.url).await
                {
                    errors.push(format!("{} scope blocked: {}", p.url, e.msg));
                    continue;
                }
                let spec = HttpRequestSpec {
                    method: p.method.clone(),
                    url: p.url.clone(),
                    headers: vec![
                        ("User-Agent".into(), default_ua.clone()),
                        ("Accept".into(), "*/*".into()),
                    ],
                    body: None,
                    timeout_s,
                };
                match ruoyi_harness::http::send_http_resilient_policy(
                    &spec,
                    None,
                    proxy.as_deref(),
                    allow_fallback,
                )
                .await
                {
                    Ok((receipt, _)) => {
                        requests_sent += 1;
                        let headers_text = receipt
                            .headers
                            .iter()
                            .map(|(k, v)| format!("{k}: {v}"))
                            .collect::<Vec<_>>()
                            .join("\r\n");
                        let matched = det_nuclei_fp::nuclei_match_block(
                            &p.block,
                            &p.url,
                            receipt.status_code,
                            &headers_text,
                            &receipt.body,
                        );
                        let tid = crate::routes::tools::persist_traffic_with_role(
                            &ex.state,
                            ex.task_id,
                            "",
                            &spec,
                            &receipt,
                            "",
                            "ai_console_identify",
                            "supporting",
                        )
                        .unwrap_or(0);
                        if matched {
                            let mnames: Vec<String> = p
                                .block
                                .get("matchers")
                                .and_then(|m| m.as_array())
                                .into_iter()
                                .flatten()
                                .filter_map(|m| {
                                    m.get("name")
                                        .and_then(|n| n.as_str())
                                        .map(|s| s.to_string())
                                })
                                .collect();
                            let probable = mnames.iter().any(|n| n.contains("probable"));
                            matches_out.push(json!({
                                "framework": p.framework,
                                "templateTitle": p.title,
                                "url": p.url,
                                "statusCode": receipt.status_code,
                                "trafficId": tid,
                                "probableOnly": probable,
                                "evidenceNote": if probable { "命中 probable 级指纹（如 Basic realm 名），可能是同名正常服务，需结合非改名特征复核" } else { "命中非改名依赖页面/健康检查特征" },
                            }));
                        }
                    }
                    Err(e) => errors.push(format!("{} error: {}", p.url, &e[..e.len().min(100)])),
                }
            }

            let mut confirmed_fw: Vec<String> = Vec::new();
            let mut probable_fw: Vec<String> = Vec::new();
            for m in &matches_out {
                let f = m["framework"].as_str().unwrap_or("").to_string();
                if m["probableOnly"].as_bool().unwrap_or(false) {
                    if !probable_fw.contains(&f) {
                        probable_fw.push(f);
                    }
                } else if !confirmed_fw.contains(&f) {
                    confirmed_fw.push(f);
                }
            }

            record_activity(
                &ex.state,
                ex.task_id,
                "ai_console_identify",
                &ex.actor,
                &format!(
                    "AI 控制台指纹识别 {base_url}：发送 {requests_sent} 个请求，命中特征框架 {} 个",
                    confirmed_fw.len()
                ),
                json!({"confirmed": confirmed_fw, "probableOnly": probable_fw, "requestsSent": requests_sent}),
            );

            Ok(wrap_untrusted(tool, &json!({
                "baseUrl": base_url,
                "requestsSent": requests_sent,
                "confirmedFrameworks": confirmed_fw,
                "probableOnlyFrameworks": probable_fw,
                "matches": matches_out,
                "errors": errors.into_iter().take(10).collect::<Vec<_>>(),
                "note": "公网或目标内网存在 AI 控制台不等于正在遭受攻击（安全团队/研究者也会使用这些工具，且公开地址可能是蜜罐）。Basic auth realm 名称仅为 probable。",
            }).to_string()))
        }
        _ => Err(format!("unknown det tool {tool}")),
    }
}

// 在模块内引用引擎类型别名（保持上面代码可读）
use ruoyi_harness::http::HttpRequestSpec;
