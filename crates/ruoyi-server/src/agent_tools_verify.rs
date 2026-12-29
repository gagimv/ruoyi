//! Decepticon 移植批次 2 工具：独立验证闭环（正负对照 PoC 实跑 + 内容哈希绑定 verdict）
//! 与覆盖台账 `surface × risk_area` frontier + 收尾硬门禁。
//!
//! - 正负对照命令统一走 `run_bash`（已接入 `command_scope_guard`、出口代理与沙箱），不绕过安全闸；
//! - verdict 只能由 `verify_finding` 写入，`report_finding` / `triage_finding` 不得改写；
//! - 收尾门禁默认关闭（`biz.verify.required=true` 才强制），保护既有流程与测试。

use super::*;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_domain::verify::{
    ControlRun, CoverageCellView, FindingContent, coverage_cell_key, evaluate_controls,
    finding_content_hash, finish_gate_violations, parse_result_kind, parse_verification_status,
    validate_coverage_cell,
};

pub(super) fn verify_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "verify_finding",
            "Independent verification of a finding. Optionally runs a positive PoC command and a competing benign negative-control command in the sandbox; verdict=verified requires the positive to hit success_patterns AND the negative NOT to hit them (plus negative_patterns if given). Binds verdict to finding content hash; content edits invalidate the verdict.",
            json!({
                "finding_id": {"type": "integer"},
                "verdict": {"type": "string", "enum": ["verified", "false_positive", "unverified"], "description": "Optional when poc_command is given (derived from controls and cross-checked)"},
                "rationale": {"type": "string", "description": "Verification rationale (required for verified/false_positive unless derived from controls)"},
                "poc_command": {"type": "string", "description": "Positive reproduction command executed via guarded bash"},
                "negative_command": {"type": "string", "description": "Negative control command (competing benign explanation) executed via guarded bash"},
                "success_patterns": {"type": "array", "items": {"type": "string"}, "description": "Substrings that prove the positive signal"},
                "negative_patterns": {"type": "array", "items": {"type": "string"}, "description": "Optional substrings expected in the negative control output"},
                "result_kind": {"type": "string", "enum": ["vulnerability", "negative_result", "observation", "hypothesis"]},
                "timeout_s": {"type": "integer"}
            }),
            &["finding_id"],
        ),
        tool(
            "coverage_cell_update",
            "Upsert a coverage ledger cell keyed by surface x risk_area (x vector x actor). state=tested requires outcome (reported/no_issue_found/ruled_out/not_applicable/needs_follow_up); negative outcomes need evidence_ref or note; waived needs waive_reason.",
            json!({
                "surface": {"type": "string", "description": "e.g. /api/orders, checkout-web, ad-dc01"},
                "risk_area": {"type": "string", "description": "e.g. idor, ssti, ssrf, authz"},
                "vector": {"type": "string"},
                "actor": {"type": "string"},
                "state": {"type": "string", "enum": ["untested", "running", "tested", "waived"]},
                "outcome": {"type": "string", "enum": ["reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"]},
                "note": {"type": "string"},
                "evidence_ref": {"type": "string"},
                "waive_reason": {"type": "string"}
            }),
            &["surface", "risk_area"],
        ),
        tool(
            "coverage_status",
            "Show coverage ledger summary (counts by state/outcome, frontier cells) and finish-gate violations.",
            json!({}),
            &[],
        ),
    ]
}

fn str_arr(args: &Value, key: &str) -> Vec<String> {
    args.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// 判断 `run_bash` 回执是否被安全闸拦截（scope / program / roe / egress / exec 未配置）。
fn blocked_reason(r: &Receipt) -> Option<String> {
    let stderr = r.stderr.trim();
    if r.return_code != 0
        && (stderr.contains("[scope_blocked]")
            || stderr.contains("[program_blocked]")
            || stderr.contains("[roe_blocked]")
            || stderr.contains("[egress_strict]")
            || stderr.contains("[exec]"))
    {
        return Some(stderr.to_string());
    }
    None
}

/// 收尾门禁开关：`biz.verify.required = true` 时强制（默认关闭）。
pub(crate) fn verify_gate_enabled(state: &AppState) -> bool {
    state
        .settings
        .lock()
        .get("biz.verify.required")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1"))
        .unwrap_or(false)
}

/// 未通过独立验证的漏洞型发现数：除 `verification_status='verified'` 外，还要求库内 `verdict_content_hash`
/// 与当前内容重算哈希一致（防御直接 SQL/绕过 update_finding 的篡改）。
fn unverified_vulnerability_count(state: &AppState, task_id: i64) -> i64 {
    state
        .db
        .query_json(
            "SELECT title, cwe, severity, evidence_level AS evidenceLevel, summary, detail, remediation, COALESCE(cvss_vector,'') AS vec, COALESCE(verification_status,'unverified') AS vs, COALESCE(verdict_content_hash,'') AS vh FROM biz_finding WHERE task_id = ? AND COALESCE(result_kind,'vulnerability') = 'vulnerability' AND status <> 'false_positive'",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            if r["vs"].as_str().unwrap_or("unverified") != "verified" {
                return true;
            }
            let bound = r["vh"].as_str().unwrap_or("");
            if bound.is_empty() {
                return true;
            }
            let cur = finding_content_hash(&FindingContent {
                title: r["title"].as_str().unwrap_or("").to_string(),
                cwe: r["cwe"].as_str().unwrap_or("").to_string(),
                severity: r["severity"].as_str().unwrap_or("").to_string(),
                evidence_level: r["evidenceLevel"].as_str().unwrap_or("").to_string(),
                summary: r["summary"].as_str().unwrap_or("").to_string(),
                detail: r["detail"].as_str().unwrap_or("").to_string(),
                remediation: r["remediation"].as_str().unwrap_or("").to_string(),
                cvss_vector: r["vec"].as_str().unwrap_or("").to_string(),
            });
            cur != bound
        })
        .count() as i64
}

fn load_coverage_cells(state: &AppState, task_id: i64) -> Vec<Value> {
    state
        .db
        .query_json(
            "SELECT cell_id AS id, surface, risk_area AS riskArea, vector, actor, state, outcome, note, evidence_ref AS evidenceRef, waive_reason AS waiveReason, update_time AS updateTime FROM biz_coverage_cell WHERE task_id = ? ORDER BY cell_id ASC",
            &[json!(task_id)],
        )
        .unwrap_or_default()
}

/// 收尾硬门禁：内网域渗透最高权限必要项默认硬生效（独立于 biz.verify.required）；
/// 独立验证/覆盖门禁仅在 `biz.verify.required=true` 时生效，返回 Err 即拒绝收官。
pub(crate) fn enforce_finish_gate(state: &AppState, task_id: i64) -> Result<(), String> {
    crate::intranet_gate::enforce_privilege_gate(state, task_id)?;
    if !verify_gate_enabled(state) {
        return Ok(());
    }
    let cells: Vec<CoverageCellView> = load_coverage_cells(state, task_id)
        .into_iter()
        .map(|c| CoverageCellView {
            surface: c["surface"].as_str().unwrap_or("").to_string(),
            risk_area: c["riskArea"].as_str().unwrap_or("").to_string(),
            state: c["state"].as_str().unwrap_or("").to_string(),
            outcome: c["outcome"].as_str().unwrap_or("").to_string(),
        })
        .collect();
    let unverified = unverified_vulnerability_count(state, task_id);
    let violations = finish_gate_violations(&cells, unverified);
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "独立验证/覆盖收尾门禁未通过（biz.verify.required=true）：{}",
            violations.join("；")
        ))
    }
}

impl AgentToolExecutor {
    async fn tool_verify_finding(&self, args: &Value, call_id: &str) -> Result<String, String> {
        let fid = a_i64(args, "finding_id");
        if fid <= 0 {
            return Err("finding_id 必填".into());
        }
        let f = self
            .state
            .db
            .get_finding(fid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("漏洞 #{fid} 不存在"))?;
        if self.task_id > 0 && f.task_id != self.task_id {
            return Err(format!("漏洞 #{fid} 不属于当前任务，禁止跨任务验证"));
        }
        let actor_key = self.effective_agent_key().to_string();
        let independent =
            actor_key == "verifier" || (!f.create_by.is_empty() && f.create_by != self.actor);
        if verify_gate_enabled(&self.state) && actor_key != "verifier" {
            return Err(format!(
                "独立验证闭环已开启（biz.verify.required=true）：仅 verifier 角色可给出验证结论，当前角色 {actor_key}"
            ));
        }
        let row = self
            .state
            .db
            .query_one(
                "SELECT cvss, cvss_vector AS vec, result_kind AS kind, verification_status AS vs FROM biz_finding WHERE finding_id = ?",
                &[json!(fid)],
            )
            .ok()
            .flatten()
            .unwrap_or(Value::Null);
        let cvss_score = row["cvss"].as_f64().unwrap_or(0.0);
        let mut cvss_vector = row["vec"].as_str().unwrap_or("").to_string();
        let cur_kind = row["kind"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("vulnerability")
            .to_string();

        let poc = a_str(args, "poc_command");
        let neg_cmd = a_str(args, "negative_command");
        let verdict_arg = a_str(args, "verdict");
        let mut rationale = a_str(args, "rationale");
        let mut controls = Value::Null;
        let verdict: String;

        if !poc.trim().is_empty() {
            let success_patterns = str_arr(args, "success_patterns");
            if success_patterns.is_empty() {
                return Err(
                    "提供 poc_command 时 success_patterns 必填（至少一条可判定阳性信号）".into(),
                );
            }
            let negative_patterns = str_arr(args, "negative_patterns");
            let timeout_s = args
                .get("timeout_s")
                .and_then(|v| v.as_u64())
                .unwrap_or(120)
                .clamp(1, 600);
            let pos_r = self
                .run_bash(
                    &format!("{call_id}-pos"),
                    "verify_finding",
                    args,
                    &poc,
                    timeout_s,
                )
                .await;
            if let Some(why) = blocked_reason(&pos_r) {
                return Err(format!("阳性对照命令未执行：{why}"));
            }
            let neg_r = if !neg_cmd.trim().is_empty() {
                let r = self
                    .run_bash(
                        &format!("{call_id}-neg"),
                        "verify_finding",
                        args,
                        &neg_cmd,
                        timeout_s,
                    )
                    .await;
                if let Some(why) = blocked_reason(&r) {
                    return Err(format!("阴性对照命令未执行：{why}"));
                }
                Some(r)
            } else {
                None
            };
            let pos = ControlRun {
                stdout: pos_r.stdout.clone(),
                stderr: pos_r.stderr.clone(),
                return_code: pos_r.return_code as i64,
            };
            let neg = neg_r.as_ref().map(|r| ControlRun {
                stdout: r.stdout.clone(),
                stderr: r.stderr.clone(),
                return_code: r.return_code as i64,
            });
            let ev = evaluate_controls(&pos, neg.as_ref(), &success_patterns, &negative_patterns);
            controls = json!({
                "positive": {
                    "returnCode": pos.return_code,
                    "matched": ev.positive_matched,
                    "stdoutSha256": sha256_hex(pos.stdout.as_bytes()),
                    "stderrSha256": sha256_hex(pos.stderr.as_bytes()),
                },
                "negative": neg.as_ref().map(|n| json!({
                    "returnCode": n.return_code,
                    "matched": ev.negative_matched,
                    "successMatched": ev.negative_success_matched,
                    "stdoutSha256": sha256_hex(n.stdout.as_bytes()),
                    "stderrSha256": sha256_hex(n.stderr.as_bytes()),
                })),
                "discriminating": ev.discriminating,
                "reason": ev.reason,
            });
            verdict = ev.verdict.clone();
            if rationale.trim().is_empty() {
                rationale = ev.reason.clone();
            }
            if !verdict_arg.trim().is_empty() {
                let claimed = parse_verification_status(&verdict_arg)?;
                if claimed != verdict.as_str() {
                    return Err(format!(
                        "传入 verdict={claimed} 与正负对照实证判定 {verdict} 不一致（{}）；拒绝覆盖实证结论",
                        ev.reason
                    ));
                }
            }
        } else {
            if verdict_arg.trim().is_empty() {
                return Err(
                    "verdict 必填（未提供 poc_command 时须显式给出 verified/false_positive/unverified）".into(),
                );
            }
            verdict = parse_verification_status(&verdict_arg)?.to_string();
            if verdict != "unverified" && rationale.trim().is_empty() {
                return Err("rationale 必填：verified / false_positive 必须说明验证依据".into());
            }
        }

        let new_kind = {
            let k = a_str(args, "result_kind");
            if k.trim().is_empty() {
                cur_kind.clone()
            } else {
                parse_result_kind(&k)?.to_string()
            }
        };
        if new_kind != "vulnerability" && (cvss_score != 0.0 || !cvss_vector.trim().is_empty()) {
            return Err(format!(
                "result_kind={new_kind} 为非漏洞结果，不得携带 CVSS 分数/向量（当前 cvss={cvss_score}）；请先清除或改为 vulnerability"
            ));
        }
        if verdict == "false_positive" && (cvss_score != 0.0 || !cvss_vector.trim().is_empty()) {
            // false_positive 不允许携带 CVSS：自动清零并置 status=false_positive；本地向量同步清空保证哈希与库内一致
            let _ = self.state.db.execute(
                "UPDATE biz_finding SET cvss = 0, cvss_vector = '', status = 'false_positive' WHERE finding_id = ?",
                &[json!(fid)],
            );
            cvss_vector.clear();
        }
        let content_hash = finding_content_hash(&FindingContent {
            title: f.title.clone(),
            cwe: f.cwe.clone(),
            severity: f.severity.clone(),
            evidence_level: f.evidence_level.clone(),
            summary: f.summary.clone(),
            detail: f.detail.clone(),
            remediation: f.remediation.clone(),
            cvss_vector,
        });
        let bound_hash = if verdict == "unverified" {
            String::new()
        } else {
            content_hash.clone()
        };
        let verified_by_intent = if self.intent_id > 0 {
            self.intent_id
        } else {
            0
        };
        self.state
            .db
            .execute(
                "UPDATE biz_finding SET verification_status = ?, verification_rationale = ?, verified_by = ?, verified_by_intent_id = ?, verdict_content_hash = ?, result_kind = ?, update_time = ? WHERE finding_id = ?",
                &[
                    json!(verdict),
                    json!(rationale),
                    json!(self.actor),
                    json!(verified_by_intent),
                    json!(bound_hash),
                    json!(new_kind),
                    json!(now_string()),
                    json!(fid),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "finding_verified",
            &self.actor,
            &format!(
                "漏洞 #{} 独立验证结论：{}（{}）{}",
                fid,
                verdict,
                crate::context::truncate_bytes(&rationale, 100),
                if independent {
                    ""
                } else {
                    " [非独立/自证]"
                }
            ),
            json!({
                "findingId": fid,
                "verificationStatus": verdict,
                "independent": independent,
                "verdictContentHash": bound_hash,
                "controls": controls,
            }),
        );
        Ok(json!({
            "findingId": fid,
            "verificationStatus": verdict,
            "verificationRationale": rationale,
            "independent": independent,
            "resultKind": new_kind,
            "verdictContentHash": bound_hash,
            "contentHash": content_hash,
            "controls": controls,
        })
        .to_string())
    }

    fn tool_coverage_cell_update(&self, args: &Value) -> Result<String, String> {
        let surface = a_str(args, "surface");
        let risk_area = a_str(args, "risk_area");
        if surface.trim().is_empty() || risk_area.trim().is_empty() {
            return Err(
                "surface 与 risk_area 必填（覆盖台账按 surface × risk_area 建单元）".into(),
            );
        }
        let vector = a_str(args, "vector");
        let actor = {
            let a = a_str(args, "actor");
            if a.trim().is_empty() {
                self.actor.clone()
            } else {
                a
            }
        };
        let state_arg = {
            let s = a_str(args, "state");
            if s.trim().is_empty() {
                "tested".to_string()
            } else {
                s
            }
        };
        let outcome = a_str(args, "outcome");
        let note = a_str(args, "note");
        let evidence_ref = a_str(args, "evidence_ref");
        let waive_reason = a_str(args, "waive_reason");
        let (st, oc) =
            validate_coverage_cell(&state_arg, &outcome, &note, &evidence_ref, &waive_reason)
                .map_err(|e| format!("覆盖单元校验失败：{e}"))?;
        let key = coverage_cell_key(&surface, &risk_area, &vector, &actor);
        let now = now_string();
        self.state
            .db
            .execute(
                "INSERT INTO biz_coverage_cell (task_id, cell_key, surface, risk_area, vector, actor, state, outcome, note, evidence_ref, waive_reason, create_by, create_time, update_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (task_id, cell_key) DO UPDATE SET state = EXCLUDED.state, outcome = EXCLUDED.outcome, note = EXCLUDED.note, evidence_ref = EXCLUDED.evidence_ref, waive_reason = EXCLUDED.waive_reason, update_time = EXCLUDED.update_time",
                &[
                    json!(self.task_id),
                    json!(key),
                    json!(surface.trim()),
                    json!(risk_area.trim()),
                    json!(vector.trim()),
                    json!(actor.trim()),
                    json!(st),
                    json!(oc),
                    json!(note.trim()),
                    json!(evidence_ref.trim()),
                    json!(waive_reason.trim()),
                    json!(self.actor),
                    json!(now),
                    json!(now),
                ],
            )
            .map_err(|e| e.to_string())?;
        record_activity(
            &self.state,
            self.task_id,
            "coverage_cell_updated",
            &self.actor,
            &format!(
                "覆盖台账：{} × {} → {} {}",
                crate::context::truncate_bytes(&surface, 40),
                crate::context::truncate_bytes(&risk_area, 40),
                st,
                oc
            ),
            json!({
                "cellKey": key,
                "surface": surface.trim(),
                "riskArea": risk_area.trim(),
                "state": st,
                "outcome": oc,
            }),
        );
        Ok(json!({
            "cellKey": key,
            "surface": surface.trim(),
            "riskArea": risk_area.trim(),
            "vector": vector.trim(),
            "actor": actor.trim(),
            "state": st,
            "outcome": oc,
        })
        .to_string())
    }

    fn tool_coverage_status(&self) -> Result<String, String> {
        let cells = load_coverage_cells(&self.state, self.task_id);
        let mut by_state = serde_json::Map::new();
        let mut by_outcome = serde_json::Map::new();
        let mut frontier: Vec<Value> = Vec::new();
        for c in &cells {
            let st = c["state"].as_str().unwrap_or("").to_string();
            *by_state.entry(st.clone()).or_insert_with(|| json!(0)) =
                json!(by_state.get(&st).and_then(|v| v.as_i64()).unwrap_or(0) + 1);
            let oc = c["outcome"].as_str().unwrap_or("").to_string();
            if !oc.is_empty() {
                *by_outcome.entry(oc.clone()).or_insert_with(|| json!(0)) =
                    json!(by_outcome.get(&oc).and_then(|v| v.as_i64()).unwrap_or(0) + 1);
            }
            if st == "untested" || st == "running" || oc == "needs_follow_up" {
                frontier.push(c.clone());
            }
        }
        let views: Vec<CoverageCellView> = cells
            .iter()
            .map(|c| CoverageCellView {
                surface: c["surface"].as_str().unwrap_or("").to_string(),
                risk_area: c["riskArea"].as_str().unwrap_or("").to_string(),
                state: c["state"].as_str().unwrap_or("").to_string(),
                outcome: c["outcome"].as_str().unwrap_or("").to_string(),
            })
            .collect();
        let unverified = unverified_vulnerability_count(&self.state, self.task_id);
        let violations = finish_gate_violations(&views, unverified);
        Ok(json!({
            "total": cells.len(),
            "byState": Value::Object(by_state),
            "byOutcome": Value::Object(by_outcome),
            "frontier": frontier,
            "unverifiedFindings": unverified,
            "gateEnabled": verify_gate_enabled(&self.state),
            "gateViolations": violations,
            "cells": cells,
        })
        .to_string())
    }

    pub(super) async fn dispatch_verify_tool(
        &self,
        tool_name: &str,
        args: &Value,
        call_id: &str,
    ) -> Result<String, String> {
        match tool_name {
            "verify_finding" => self.tool_verify_finding(args, call_id).await,
            "coverage_cell_update" => self.tool_coverage_cell_update(args),
            "coverage_status" => self.tool_coverage_status(),
            _ => Err(format!("unknown verify tool {tool_name}")),
        }
    }
}
