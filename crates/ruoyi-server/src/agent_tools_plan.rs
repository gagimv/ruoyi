//! Decepticon 移植批次 3 工具：版本化 OPPLAN DAG 整图提交（`commit_plan_dag`）、
//! 事实撤销传递失效（`revoke_fact`）、事实核实录入（`record_plan_fact`）
//! 与 WORKFLOW 快照按角色切片（`workflow_guide`）。

use super::*;
use ruoyi_domain::plan_dag::{PlanFactDecl, PlanNode, node_ready, prepare_revoke, validate_plan};
use ruoyi_domain::workflow;
use std::collections::{HashMap, HashSet};

pub(super) fn plan_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "commit_plan_dag",
            "Commit a versioned OPPLAN DAG (whole-graph submit with expected_revision optimistic lock, CAS-first so failed submissions write nothing). Nodes may depend on others via depends_on (AND), any_of (alternative groups, group-level OR) and required_fact_ids (verified facts declared in facts). Facts with evidence_ref (or explicit verified=true) are verified immediately; use verified=false for expected preconditions that must later be confirmed via record_plan_fact. Rejects duplicate keys, self-loops, cycles, missing refs and missing fact producers.",
            json!({
                "expected_revision": {"type": "integer", "description": "Current plan revision of the task (stale submissions are rejected)"},
                "facts": {"type": "array", "items": {"type": "object", "properties": {"fact_key": {"type": "string"}, "title": {"type": "string"}, "evidence_ref": {"type": "string"}, "verified": {"type": "boolean"}}}},
                "nodes": {"type": "array", "items": {"type": "object", "properties": {
                    "stable_key": {"type": "string"},
                    "summary": {"type": "string"},
                    "depends_on": {"type": "array", "items": {"type": "string"}},
                    "any_of": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}},
                    "required_fact_ids": {"type": "array", "items": {"type": "string"}},
                    "agent_key": {"type": "string"}
                }}}
            }),
            &["expected_revision", "nodes"],
        ),
        tool(
            "revoke_fact",
            "Revoke a plan fact: mark it unverified and transitively invalidate downstream plan nodes (depends_on chains; any_of nodes survive while another branch is intact). Bumps plan_revision via CAS before mutating rows.",
            json!({
                "fact_key": {"type": "string"},
                "reason": {"type": "string"},
                "expected_revision": {"type": "integer"}
            }),
            &["fact_key", "reason"],
        ),
        tool(
            "record_plan_fact",
            "Record/confirm a plan fact as verified from real observation evidence (evidence_ref required, e.g. evidence id / finding id / receipt hash). Unlocks downstream DAG nodes whose required_fact_ids depend on this fact.",
            json!({
                "fact_key": {"type": "string"},
                "title": {"type": "string"},
                "evidence_ref": {"type": "string"}
            }),
            &["fact_key", "evidence_ref"],
        ),
        tool(
            "workflow_guide",
            "Get the role-sliced workflow guide (Common + Agent: <role>) from the task's immutable workflow snapshot (pinned once per task; tampered snapshots are rejected).",
            json!({"role": {"type": "string", "description": "Role section to compile (default: current agent)"}}),
            &[],
        ),
    ]
}

fn json_str_arr(v: Option<&Value>) -> Vec<String> {
    v.and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|i| i.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_json_arr_col(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

fn parse_any_of_col(raw: &str) -> Vec<Vec<String>> {
    serde_json::from_str::<Vec<Vec<String>>>(raw).unwrap_or_default()
}

/// 事实声明的最终 verified 取值（纯逻辑，便于单测覆盖）。
pub(crate) fn resolve_fact_verified(f: &PlanFactDecl) -> Result<bool, String> {
    if f.fact_key.trim().is_empty() {
        return Err("facts 中存在空 fact_key".into());
    }
    let fv = f.verified.unwrap_or(!f.evidence_ref.trim().is_empty());
    if fv && f.evidence_ref.trim().is_empty() {
        return Err(format!(
            "事实 {} 标记 verified=true 必须提供 evidence_ref（证据编号/回执哈希）",
            f.fact_key.trim()
        ));
    }
    Ok(fv)
}

/// 惰性 pin 任务工作流快照（`WHERE workflow_snapshot = ''` 只写一次，并发/续跑沿用旧 pin）。
pub(crate) fn ensure_workflow_snapshot(state: &AppState, task_id: i64) -> Result<Value, String> {
    let row = state
        .db
        .query_one(
            "SELECT workflow_key AS wk, workflow_version AS wv, workflow_snapshot AS ws FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("任务 #{task_id} 不存在"))?;
    let existing = row["ws"].as_str().unwrap_or("");
    if !existing.trim().is_empty() {
        let snap: Value =
            serde_json::from_str(existing).map_err(|e| format!("工作流快照损坏：{e}"))?;
        workflow::verify_snapshot(&snap)?;
        return Ok(snap);
    }
    let key = {
        let k = row["wk"].as_str().unwrap_or("").trim().to_string();
        if k.is_empty() {
            "red-team".to_string()
        } else {
            k
        }
    };
    let ver = row["wv"].as_str().unwrap_or("").trim().to_string();
    let wf = state
        .db
        .query_one(
            "SELECT workflow_key AS wk, version AS v, purpose AS p, source AS s, sha256 AS h, content AS c FROM biz_workflow WHERE workflow_key = ? AND purpose = 'execution' AND enabled = 1 AND (? = '' OR version = ?) ORDER BY workflow_id DESC LIMIT 1",
            &[json!(key), json!(ver), json!(ver)],
        )
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("未找到启用中的工作流 {key} v{ver}（purpose=execution）"))?;
    let content = wf["c"].as_str().unwrap_or("");
    let snap = workflow::build_snapshot(
        wf["wk"].as_str().unwrap_or(&key),
        wf["v"].as_str().unwrap_or("1"),
        wf["p"].as_str().unwrap_or("execution"),
        wf["s"].as_str().unwrap_or("builtin"),
        content,
    );
    // 服务端校验内置 sha256（防库内被篡改）
    let db_sha = wf["h"].as_str().unwrap_or("");
    if !db_sha.is_empty() && snap["sha256"].as_str().unwrap_or("") != db_sha {
        return Err("工作流内容与登记的 sha256 不一致，拒绝 pin（可能被篡改）".into());
    }
    let snap_str = snap.to_string();
    let _ = state.db.execute(
        "UPDATE biz_task SET workflow_snapshot = ?, workflow_key = ?, workflow_version = ?, update_time = ? WHERE task_id = ? AND (workflow_snapshot = '' OR workflow_snapshot = ?)",
        &[
            json!(snap_str),
            json!(snap["workflowKey"]),
            json!(snap["version"]),
            json!(now_string()),
            json!(task_id),
            json!(snap_str),
        ],
    );
    // 并发下可能别的实例已 pin 了别的快照：以库内为准
    let ws2 = state
        .db
        .query_one(
            "SELECT workflow_snapshot AS ws FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["ws"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    if !ws2.trim().is_empty() {
        let pinned: Value =
            serde_json::from_str(&ws2).map_err(|e| format!("工作流快照损坏：{e}"))?;
        workflow::verify_snapshot(&pinned)?;
        return Ok(pinned);
    }
    Ok(snap)
}

/// 计算当前任务 DAG 下处于 open/pending 且依赖已满足的 stable_key frontier。
fn current_ready_keys(state: &AppState, task_id: i64) -> Vec<String> {
    let rows = state
        .db
        .query_json(
            "SELECT stable_key AS k, state, depends_on AS d, any_of AS a, required_fact_ids AS r FROM biz_intent WHERE task_id = ? AND stable_key <> ''",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    let mut done: HashSet<String> = HashSet::new();
    let mut nodes = Vec::new();
    for r in &rows {
        let k = r["k"].as_str().unwrap_or("").to_string();
        if k.is_empty() {
            continue;
        }
        if r["state"].as_str().unwrap_or("") == "done" {
            done.insert(k.clone());
        }
        nodes.push((
            k,
            r["state"].as_str().unwrap_or("").to_string(),
            PlanNode {
                stable_key: r["k"].as_str().unwrap_or("").to_string(),
                depends_on: parse_json_arr_col(r["d"].as_str().unwrap_or("[]")),
                any_of: parse_any_of_col(r["a"].as_str().unwrap_or("[]")),
                required_fact_ids: parse_json_arr_col(r["r"].as_str().unwrap_or("[]")),
                ..Default::default()
            },
        ));
    }
    let verified_facts: HashSet<String> = state
        .db
        .query_json(
            "SELECT fact_key AS k FROM biz_plan_fact WHERE task_id = ? AND verified = 1",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["k"].as_str().map(|s| s.to_string()))
        .collect();
    let mut ready: Vec<String> = nodes
        .iter()
        .filter(|(_, st, n)| {
            matches!(st.as_str(), "open" | "pending") && node_ready(n, &done, &verified_facts)
        })
        .map(|(k, _, _)| k.clone())
        .collect();
    ready.sort();
    ready
}

impl AgentToolExecutor {
    fn tool_commit_plan_dag(&self, args: &Value) -> Result<String, String> {
        let expected = a_i64(args, "expected_revision");
        let cur_rev = self
            .state
            .db
            .query_i64(
                "SELECT COALESCE(plan_revision, 0) FROM biz_task WHERE task_id = ?",
                &[json!(self.task_id)],
            )
            .unwrap_or(0);
        if expected != cur_rev {
            return Err(format!(
                "plan_revision 过期：expected={expected}，current={cur_rev}；请重新读取计划后整图提交"
            ));
        }
        let facts: Vec<PlanFactDecl> = args
            .get("facts")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|f| PlanFactDecl {
                        fact_key: f["fact_key"].as_str().unwrap_or("").trim().to_string(),
                        title: f["title"].as_str().unwrap_or("").to_string(),
                        evidence_ref: f["evidence_ref"].as_str().unwrap_or("").to_string(),
                        verified: f.get("verified").and_then(|v| v.as_bool()),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let nodes: Vec<PlanNode> = args
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|n| PlanNode {
                        stable_key: n["stable_key"].as_str().unwrap_or("").trim().to_string(),
                        summary: n["summary"].as_str().unwrap_or("").trim().to_string(),
                        depends_on: json_str_arr(n.get("depends_on")),
                        any_of: n
                            .get("any_of")
                            .and_then(|v| v.as_array())
                            .map(|groups| {
                                groups
                                    .iter()
                                    .map(|g| json_str_arr(Some(g)))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default(),
                        required_fact_ids: json_str_arr(n.get("required_fact_ids")),
                        agent_key: n["agent_key"].as_str().unwrap_or("").trim().to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        // 增量重规划：required_fact_ids 可引用库内已存在且未撤销的事实（不必每次重复声明 facts）。
        let mut validation_facts = facts.clone();
        let declared_keys: std::collections::HashSet<String> = facts
            .iter()
            .map(|f| f.fact_key.trim().to_string())
            .collect();
        if let Ok(rows) = self.state.db.query_json(
            "SELECT fact_key FROM biz_plan_fact WHERE task_id = ? AND COALESCE(revoked_reason, '') = ''",
            &[json!(self.task_id)],
        ) {
            for r in rows {
                let k = r["fact_key"].as_str().unwrap_or("").trim().to_string();
                if !k.is_empty() && !declared_keys.contains(&k) {
                    validation_facts.push(PlanFactDecl {
                        fact_key: k,
                        title: String::new(),
                        evidence_ref: "existing_unrevoked".into(),
                        verified: Some(false),
                    });
                }
            }
        }
        validate_plan(&nodes, &validation_facts)
            .map_err(|e| format!("OPPLAN DAG 校验失败：{e}"))?;
        let mut fact_flags: Vec<bool> = Vec::with_capacity(facts.len());
        for f in &facts {
            fact_flags.push(resolve_fact_verified(f)?);
        }

        // 首次整图提交即 pin 任务工作流快照（续跑沿用旧 pin）
        let _ = ensure_workflow_snapshot(&self.state, self.task_id);

        let new_rev = cur_rev + 1;
        let now = now_string();
        // CAS 前置：先原子抢占 plan_revision，失败则 0 写入（杜绝旧实现“先插节点最后 CAS 失败留半图脏数据”）。
        let cas_ok = self
            .state
            .db
            .execute(
                "UPDATE biz_task SET plan_revision = ?, update_time = ? WHERE task_id = ? AND COALESCE(plan_revision, 0) = ?",
                &[json!(new_rev), json!(now), json!(self.task_id), json!(cur_rev)],
            )
            .unwrap_or(0);
        if cas_ok != 1 {
            return Err("plan_revision CAS 冲突：计划已被并发修改，未写入任何节点/事实".into());
        }

        // 事实 upsert（verified 由证据/显式参数决定）
        for (f, fv) in facts.iter().zip(fact_flags.iter()) {
            self.state
                .db
                .execute(
                    "INSERT INTO biz_plan_fact (task_id, fact_key, title, verified, evidence_ref, revoked_reason, notes, plan_revision, create_time, update_time) VALUES (?, ?, ?, ?, ?, '', '', ?, ?, ?) ON CONFLICT (task_id, fact_key) DO UPDATE SET title = EXCLUDED.title, verified = EXCLUDED.verified, evidence_ref = EXCLUDED.evidence_ref, revoked_reason = CASE WHEN EXCLUDED.verified = 1 THEN '' ELSE biz_plan_fact.revoked_reason END, plan_revision = EXCLUDED.plan_revision, update_time = EXCLUDED.update_time",
                    &[
                        json!(self.task_id),
                        json!(f.fact_key),
                        json!(f.title),
                        json!(if *fv { 1 } else { 0 }),
                        json!(f.evidence_ref),
                        json!(new_rev),
                        json!(now),
                        json!(now),
                    ],
                )
                .map_err(|e| e.to_string())?;
        }

        // 已有意图索引：未变更 open/pending 节点保持原 plan_revision（幂等且不打断在途领取快照）；
        // 内容变更的 open/pending 节点 bump 到 new_rev（引擎旧快照 CAS 领取将失败，防执行过期计划）。
        let existing_rows: Vec<Value> = self
            .state
            .db
            .query_json(
                "SELECT intent_id AS id, stable_key AS k, state, summary, COALESCE(agent_key,'') AS ak, depends_on AS d, any_of AS a, required_fact_ids AS rf, COALESCE(stop_reason,'') AS sr FROM biz_intent WHERE task_id = ? AND stable_key <> ''",
                &[json!(self.task_id)],
            )
            .unwrap_or_default();
        let mut by_key: HashMap<String, Value> = HashMap::new();
        for r in existing_rows {
            let k = r["k"].as_str().unwrap_or("").to_string();
            if !k.is_empty() {
                by_key.insert(k, r);
            }
        }
        let assets = self
            .state
            .db
            .list_assets_by_task(self.task_id)
            .unwrap_or_default();
        let asset_ids: Vec<i64> = assets.iter().map(|a| a.asset_id).collect();
        let mut created: Vec<Value> = Vec::new();
        let mut updated: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for n in &nodes {
            if let Some(row) = by_key.get(&n.stable_key) {
                let st = row["state"].as_str().unwrap_or("");
                let deps_same =
                    parse_json_arr_col(row["d"].as_str().unwrap_or("[]")) == n.depends_on;
                let any_same = parse_any_of_col(row["a"].as_str().unwrap_or("[]")) == n.any_of;
                let rf_same =
                    parse_json_arr_col(row["rf"].as_str().unwrap_or("[]")) == n.required_fact_ids;
                let summary_same = row["summary"].as_str().unwrap_or("") == n.summary;
                let ak_same =
                    n.agent_key.is_empty() || row["ak"].as_str().unwrap_or("") == n.agent_key;
                if matches!(st, "open" | "pending")
                    && deps_same
                    && any_same
                    && rf_same
                    && summary_same
                    && ak_same
                {
                    skipped.push(n.stable_key.clone());
                    continue;
                }
                let changed_sql = if st == "blocked"
                    && row["sr"].as_str().unwrap_or("") == "fact_revoked"
                {
                    // 因事实撤销而 blocked 的节点在新计划中重新被声明 → 复活为 open
                    "UPDATE biz_intent SET summary = ?, state = 'open', invalidated_reason = '', stop_reason = '', plan_revision = ?, depends_on = ?, any_of = ?, required_fact_ids = ?, agent_key = CASE WHEN ? <> '' THEN ? ELSE agent_key END, update_time = ? WHERE intent_id = ? AND state = 'blocked'"
                } else if matches!(st, "open" | "pending") {
                    "UPDATE biz_intent SET summary = ?, plan_revision = ?, depends_on = ?, any_of = ?, required_fact_ids = ?, agent_key = CASE WHEN ? <> '' THEN ? ELSE agent_key END, update_time = ? WHERE intent_id = ? AND state IN ('open','pending')"
                } else {
                    skipped.push(n.stable_key.clone());
                    continue;
                };
                let id = row["id"].as_i64().unwrap_or(0);
                self.state
                    .db
                    .execute(
                        changed_sql,
                        &[
                            json!(n.summary),
                            json!(new_rev),
                            json!(json!(n.depends_on).to_string()),
                            json!(json!(n.any_of).to_string()),
                            json!(json!(n.required_fact_ids).to_string()),
                            json!(n.agent_key),
                            json!(n.agent_key),
                            json!(now),
                            json!(id),
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                updated.push(n.stable_key.clone());
                continue;
            }
            let id = self
                .state
                .db
                .create_intent(&Intent {
                    task_id: self.task_id,
                    summary: n.summary.clone(),
                    state: "open".into(),
                    asset_ids: asset_ids.clone(),
                    parents: vec![],
                    yields: vec![],
                    tokens: 0,
                    worker: String::new(),
                    ..Default::default()
                })
                .map_err(|e| e.to_string())?;
            self.state
                .db
                .execute(
                    "UPDATE biz_intent SET stable_key = ?, plan_revision = ?, depends_on = ?, any_of = ?, required_fact_ids = ?, agent_key = CASE WHEN ? <> '' THEN ? ELSE agent_key END, update_time = ? WHERE intent_id = ?",
                    &[
                        json!(n.stable_key),
                        json!(new_rev),
                        json!(json!(n.depends_on).to_string()),
                        json!(json!(n.any_of).to_string()),
                        json!(json!(n.required_fact_ids).to_string()),
                        json!(n.agent_key),
                        json!(n.agent_key),
                        json!(now),
                        json!(id),
                    ],
                )
                .map_err(|e| e.to_string())?;
            created.push(json!({ "stableKey": n.stable_key, "intentId": id }));
        }
        let ready = current_ready_keys(&self.state, self.task_id);
        record_activity(
            &self.state,
            self.task_id,
            "plan_dag_committed",
            &self.actor,
            &format!(
                "提交 OPPLAN DAG v{new_rev}：新增 {}、更新 {}、未变 {} 个节点，ready {} 个",
                created.len(),
                updated.len(),
                skipped.len(),
                ready.len()
            ),
            json!({ "planRevision": new_rev, "created": created, "updated": updated, "skipped": skipped, "ready": ready }),
        );
        Ok(json!({
            "planRevision": new_rev,
            "created": created,
            "updated": updated,
            "skipped": skipped,
            "ready": ready,
            "facts": facts.len(),
        })
        .to_string())
    }

    fn tool_revoke_fact(&self, args: &Value) -> Result<String, String> {
        let fact_key = a_str(args, "fact_key").trim().to_string();
        let reason = a_str(args, "reason").trim().to_string();
        if fact_key.is_empty() {
            return Err("fact_key 必填".into());
        }
        if reason.is_empty() {
            return Err("reason 必填：撤销事实必须说明依据".into());
        }
        let cur_rev = self
            .state
            .db
            .query_i64(
                "SELECT COALESCE(plan_revision, 0) FROM biz_task WHERE task_id = ?",
                &[json!(self.task_id)],
            )
            .unwrap_or(0);
        if args.get("expected_revision").is_some() && a_i64(args, "expected_revision") != cur_rev {
            return Err(format!(
                "plan_revision 过期：expected={}，current={cur_rev}",
                a_i64(args, "expected_revision")
            ));
        }
        let Some(fact_row) = self
            .state
            .db
            .query_one(
                "SELECT verified, revoked_reason AS rr FROM biz_plan_fact WHERE task_id = ? AND fact_key = ?",
                &[json!(self.task_id), json!(fact_key)],
            )
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("事实 {fact_key} 不存在（需先在 commit_plan_dag 的 facts 中声明）"));
        };
        if fact_row["verified"].as_i64().unwrap_or(1) == 0
            && !fact_row["rr"].as_str().unwrap_or("").is_empty()
        {
            return Ok(json!({
                "planRevision": cur_rev,
                "revokedFact": fact_key,
                "alreadyRevoked": true,
                "invalidated": [],
            })
            .to_string());
        }
        let rows = self
            .state
            .db
            .query_json(
                "SELECT intent_id AS id, stable_key AS k, state, depends_on AS d, any_of AS a, required_fact_ids AS r FROM biz_intent WHERE task_id = ? AND stable_key <> ''",
                &[json!(self.task_id)],
            )
            .unwrap_or_default();
        let mut nodes: Vec<PlanNode> = Vec::new();
        let mut done: HashSet<String> = HashSet::new();
        for r in &rows {
            let k = r["k"].as_str().unwrap_or("").to_string();
            if k.is_empty() {
                continue;
            }
            if r["state"].as_str().unwrap_or("") == "done" {
                done.insert(k.clone());
            }
            nodes.push(PlanNode {
                stable_key: k,
                depends_on: parse_json_arr_col(r["d"].as_str().unwrap_or("[]")),
                any_of: parse_any_of_col(r["a"].as_str().unwrap_or("[]")),
                required_fact_ids: parse_json_arr_col(r["r"].as_str().unwrap_or("[]")),
                ..Default::default()
            });
        }
        let outcome = prepare_revoke(&fact_key, &nodes, &done);
        let new_rev = cur_rev + 1;
        let now = now_string();
        // CAS 前置：抢占 revision 失败则不修改事实与意图
        let cas_ok = self
            .state
            .db
            .execute(
                "UPDATE biz_task SET plan_revision = ?, update_time = ? WHERE task_id = ? AND COALESCE(plan_revision, 0) = ?",
                &[json!(new_rev), json!(now), json!(self.task_id), json!(cur_rev)],
            )
            .unwrap_or(0);
        if cas_ok != 1 {
            return Err("plan_revision CAS 冲突：计划已被并发修改，事实撤销未生效".into());
        }
        self.state
            .db
            .execute(
                "UPDATE biz_plan_fact SET verified = 0, revoked_reason = ?, plan_revision = ?, update_time = ? WHERE task_id = ? AND fact_key = ?",
                &[json!(reason), json!(new_rev), json!(now), json!(self.task_id), json!(fact_key)],
            )
            .map_err(|e| e.to_string())?;
        let mut invalidated: Vec<Value> = Vec::new();
        for rn in &outcome.invalidated {
            let n = self
                .state
                .db
                .execute(
                    "UPDATE biz_intent SET state = CASE WHEN state IN ('open','pending') THEN 'blocked' ELSE state END, invalidated_reason = ?, stop_reason = 'fact_revoked', plan_revision = ?, update_time = ? WHERE task_id = ? AND stable_key = ? AND state <> 'done'",
                    &[json!(rn.reason), json!(new_rev), json!(now), json!(self.task_id), json!(rn.stable_key)],
                )
                .unwrap_or(0);
            if n > 0 {
                invalidated.push(
                    json!({ "stableKey": rn.stable_key, "reason": rn.reason, "affected": n }),
                );
            }
        }
        record_activity(
            &self.state,
            self.task_id,
            "plan_fact_revoked",
            &self.actor,
            &format!(
                "撤销事实 {fact_key}：传递失效 {} 个计划节点（v{new_rev}）",
                invalidated.len()
            ),
            json!({ "factKey": fact_key, "reason": reason, "planRevision": new_rev, "invalidated": invalidated }),
        );
        Ok(json!({
            "planRevision": new_rev,
            "revokedFact": fact_key,
            "invalidated": invalidated,
        })
        .to_string())
    }

    fn tool_record_plan_fact(&self, args: &Value) -> Result<String, String> {
        let fact_key = a_str(args, "fact_key").trim().to_string();
        let title = a_str(args, "title").trim().to_string();
        let evidence_ref = a_str(args, "evidence_ref").trim().to_string();
        if fact_key.is_empty() {
            return Err("fact_key 必填".into());
        }
        if evidence_ref.is_empty() {
            return Err("evidence_ref 必填：核实计划事实必须给出证据编号/回执哈希".into());
        }
        let now = now_string();
        self.state
            .db
            .execute(
                "INSERT INTO biz_plan_fact (task_id, fact_key, title, verified, evidence_ref, revoked_reason, notes, plan_revision, create_time, update_time) VALUES (?, ?, ?, 1, ?, '', '', 0, ?, ?) ON CONFLICT (task_id, fact_key) DO UPDATE SET title = CASE WHEN EXCLUDED.title <> '' THEN EXCLUDED.title ELSE biz_plan_fact.title END, verified = 1, evidence_ref = EXCLUDED.evidence_ref, revoked_reason = '', update_time = EXCLUDED.update_time",
                &[
                    json!(self.task_id),
                    json!(fact_key),
                    json!(title),
                    json!(evidence_ref),
                    json!(now),
                    json!(now),
                ],
            )
            .map_err(|e| e.to_string())?;
        let ready = current_ready_keys(&self.state, self.task_id);
        record_activity(
            &self.state,
            self.task_id,
            "plan_fact_recorded",
            &self.actor,
            &format!(
                "核实计划事实 {fact_key}（证据 {evidence_ref}），当前 ready {} 个节点",
                ready.len()
            ),
            json!({ "factKey": fact_key, "evidenceRef": evidence_ref, "ready": ready }),
        );
        Ok(json!({
            "factKey": fact_key,
            "verified": true,
            "ready": ready,
        })
        .to_string())
    }

    fn tool_workflow_guide(&self, args: &Value) -> Result<String, String> {
        let role = {
            let r = a_str(args, "role");
            if r.trim().is_empty() {
                self.effective_agent_key().to_string()
            } else {
                r
            }
        };
        let snap = ensure_workflow_snapshot(&self.state, self.task_id)?;
        let text = workflow::compile_role_prompt(&snap, &role)?;
        Ok(json!({
            "workflowKey": snap["workflowKey"],
            "version": snap["version"],
            "purpose": snap["purpose"],
            "sha256": snap["sha256"],
            "role": role,
            "stages": workflow::stage_names(&snap),
            "guide": text,
        })
        .to_string())
    }

    pub(super) fn dispatch_plan_tool(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<String, String> {
        match tool_name {
            "commit_plan_dag" => self.tool_commit_plan_dag(args),
            "revoke_fact" => self.tool_revoke_fact(args),
            "record_plan_fact" => self.tool_record_plan_fact(args),
            "workflow_guide" => self.tool_workflow_guide(args),
            _ => Err(format!("unknown plan tool {tool_name}")),
        }
    }
}
