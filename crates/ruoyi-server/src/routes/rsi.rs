//! Agent RSI Harness 自进化 HTTP 接口。
//!
//! 权限分层（均复用 `sys_menu` 已存在的权限点）：
//! - 只读查询：`business:harness:query`；
//! - 评估执行、进化 run 控制、任务级 Propose–Probe–Compose：`business:harness:run`；
//! - 手动版本提案、晋升、回滚、lessons 与评测集维护：`business:agent:edit`（改变 Agent 运行策略）。

use crate::auth::{CurrentUser, require};
use crate::routes::business::ensure_task_visible;
use crate::rsi as svc;
use crate::state::AppState;
use crate::util::{ApiResp, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_domain::rsi as rcore;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};

fn body_i64(v: &Value, k: &str, d: i64) -> i64 {
    v.get(k)
        .and_then(|x| {
            x.as_i64()
                .or_else(|| x.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(d)
}

fn body_u32(v: &Value, k: &str, d: u32) -> u32 {
    body_i64(v, k, d as i64).max(0) as u32
}

fn body_f64(v: &Value, k: &str, d: f64) -> f64 {
    v.get(k).and_then(|x| x.as_f64()).unwrap_or(d)
}

fn body_str(v: &Value, k: &str, d: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or(d).to_string()
}

fn load_version_row(state: &AppState, vid: i64) -> Result<Value, ApiError> {
    state
        .db
        .query_one(
            "SELECT version_id AS \"versionId\", lineage_id AS \"lineageId\", parent_id AS \"parentId\", generation, label, genome, genome_hash AS \"genomeHash\", status, origin, edits_json AS \"editsJson\", critic_json AS \"criticJson\", gates_json AS \"gatesJson\", eval_json AS \"evalJson\", heldout_json AS \"heldoutJson\", notes, create_by AS \"createBy\", create_time AS \"createTime\", activate_time AS \"activateTime\" FROM biz_harness_version WHERE version_id = ?",
            &[json!(vid)],
        )
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found(format!("版本 #{vid} 不存在")))
}

fn hydrate_version(state: &AppState, mut v: Value) -> Value {
    let parse_field = |obj: &mut serde_json::Map<String, Value>, key: &str, camel: &str| {
        if let Some(Value::String(s)) = obj.get(key).cloned() {
            let parsed: Value = serde_json::from_str(&s).unwrap_or(Value::Null);
            obj.insert(camel.to_string(), parsed);
        }
    };
    if let Some(o) = v.as_object_mut() {
        parse_field(o, "genome", "genomeObj");
        parse_field(o, "editsJson", "edits");
        parse_field(o, "criticJson", "critic");
        parse_field(o, "gatesJson", "gates");
        parse_field(o, "evalJson", "eval");
        parse_field(o, "heldoutJson", "heldout");
        let gid = o.get("genomeObj").cloned().unwrap_or(Value::Null);
        let _ = serde_json::from_value::<rcore::HarnessGenome>(gid);
        let parent_id = o.get("parentId").and_then(|x| x.as_i64()).unwrap_or(0);
        if parent_id > 0 {
            if let Ok(Some(prow)) = state.db.query_one(
                "SELECT genome FROM biz_harness_version WHERE version_id = ?",
                &[json!(parent_id)],
            ) {
                if let (Some(cur_s), Some(par_s)) = (
                    o.get("genome").and_then(|x| x.as_str()),
                    prow["genome"].as_str(),
                ) {
                    if let (Ok(cur), Ok(par)) = (
                        serde_json::from_str::<rcore::HarnessGenome>(cur_s),
                        serde_json::from_str::<rcore::HarnessGenome>(par_s),
                    ) {
                        o.insert(
                            "diffVsParent".into(),
                            serde_json::to_value(rcore::diff_genomes(&par, &cur, ""))
                                .unwrap_or_else(|_| json!([])),
                        );
                    }
                }
            }
        }
    }
    v
}

pub async fn rsi_lineages(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    svc::ensure_rsi_seed(&state).map_err(ApiError::error)?;
    let rows = state
        .db
        .query_json(
            "SELECT l.lineage_id AS \"lineageId\", l.active_version_id AS \"activeVersionId\", l.s_best AS \"sBest\", l.auto_promote AS \"autoPromote\", l.updated_at AS \"updatedAt\", \
             v.label AS \"activeLabel\", v.generation, v.genome_hash AS \"genomeHash\" \
             FROM biz_harness_lineage l LEFT JOIN biz_harness_version v ON v.version_id = l.active_version_id ORDER BY l.lineage_id",
            &[],
        )
        .map_err(db_err)?;
    let mut enriched = Vec::new();
    for mut r in rows {
        if let Some(o) = r.as_object_mut() {
            let ap = o.get("autoPromote").and_then(|v| v.as_i64()).unwrap_or(0);
            o.insert("autoPromote".into(), json!(ap != 0));
            let av = o
                .get("activeVersionId")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if let Ok(Some(vr)) = state.db.query_one(
                "SELECT genome FROM biz_harness_version WHERE version_id = ?",
                &[json!(av)],
            ) {
                if let Some(gs) = vr["genome"].as_str() {
                    if let Ok(g) = serde_json::from_str::<rcore::HarnessGenome>(gs) {
                        o.insert(
                            "genome".into(),
                            serde_json::to_value(&g).unwrap_or(Value::Null),
                        );
                    }
                }
            }
        }
        enriched.push(r);
    }
    json_ok(RuoYi::ok_data(json!({"lineages": enriched})))
}

pub async fn rsi_lineage_detail(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(lineage_id): Path<String>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let lid = lineage_id;
    let info = state
        .db
        .query_one("SELECT lineage_id, active_version_id, s_best, auto_promote, updated_at FROM biz_harness_lineage WHERE lineage_id = ?", &[json!(lid)])
        .map_err(db_err)?
        .ok_or_else(|| ApiError::not_found(format!("谱系 {lid} 不存在")))?;
    let av = info["active_version_id"].as_i64().unwrap_or(0);
    let versions = state
        .db
        .query_json(
            "SELECT version_id AS \"versionId\", parent_id AS \"parentId\", generation, label, genome_hash AS \"genomeHash\", status, origin, eval_json AS \"evalJson\", heldout_json AS \"heldoutJson\", create_by AS \"createBy\", create_time AS \"createTime\" FROM biz_harness_version WHERE lineage_id = ? ORDER BY version_id DESC LIMIT 80",
            &[json!(lid)],
        )
        .map_err(db_err)?;
    let hist_rows = state.db.query_json(
        "SELECT round, variant, edit_id AS \"editId\", component, hypothesis, delta_s AS \"deltaS\", delta_c AS \"deltaC\", accepted, outcome, s_score AS \"s\", c_cost AS \"c\", detail, create_time AS \"createTime\" FROM biz_rsi_history WHERE lineage_id = ? ORDER BY history_id DESC LIMIT 120",
        &[json!(lid)],
    ).map_err(db_err)?;
    let all_hist = svc::load_lineage_history(&state, &lid);
    let t_now = all_hist.iter().map(|r| r.round).max().unwrap_or(0) + 1;
    let summary = rcore::summarize_history(&all_hist, t_now, 5, &[0.5, 0.5, 0.5], 3, 0.01, 2);
    let runs = state.db.query_json(
        "SELECT run_key AS \"runKey\", lineage_id AS \"lineageId\", total_rounds AS \"totalRounds\", current_round AS \"currentRound\", status, mode, trajectory_json AS \"trajectoryJson\", s_star AS \"sStar\", update_time AS \"updateTime\" FROM biz_rsi_run WHERE lineage_id = ? ORDER BY create_time DESC, run_key DESC LIMIT 30",
        &[json!(lid)],
    ).map_err(db_err)?;
    let lessons = state.db.query_json(
        "SELECT lesson_id AS \"lessonId\", lineage_id AS \"lineageId\", component, lesson, evidence_json AS \"evidenceJson\", support_count AS \"supportCount\", status, create_by AS \"createBy\", create_time AS \"createTime\" FROM biz_harness_lesson WHERE lineage_id = ? OR lineage_id = 'default' ORDER BY lesson_id DESC LIMIT 60",
        &[json!(lid)],
    ).map_err(db_err)?;
    let active_genome = state
        .db
        .query_one(
            "SELECT genome FROM biz_harness_version WHERE version_id = ?",
            &[json!(av)],
        )
        .map_err(db_err)?
        .and_then(|r| {
            r["genome"]
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
        });
    let _ = av;
    json_ok(RuoYi::ok_data(json!({
        "lineage": info,
        "activeGenome": active_genome,
        "versions": versions,
        "history": hist_rows,
        "historySummary": summary,
        "runs": runs,
        "lessons": lessons,
        "components": rcore::K,
        "structuralComponents": rcore::K_STR,
    })))
}

pub async fn rsi_version_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(version_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let v = load_version_row(&state, version_id)?;
    let h = hydrate_version(&state, v);
    let evals = state.db.query_json(
        "SELECT eval_id AS \"evalId\", split, mode, s_score AS \"s\", c_cost AS \"c\", n_expected AS \"nExpected\", missing, detail_json AS \"detailJson\", create_by AS \"createBy\", create_time AS \"createTime\" FROM biz_rsi_eval_run WHERE version_id = ? ORDER BY eval_id DESC LIMIT 30",
        &[json!(version_id)],
    ).map_err(db_err)?;
    json_ok(RuoYi::ok_data(json!({"version": h, "evaluations": evals})))
}

pub async fn rsi_version_preview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let base_vid = body_i64(&body, "baseVersionId", 0);
    let base_g = if base_vid > 0 {
        let row = state
            .db
            .query_one(
                "SELECT genome FROM biz_harness_version WHERE version_id = ?",
                &[json!(base_vid)],
            )
            .map_err(db_err)?;
        row.and_then(|r| serde_json::from_str(r["genome"].as_str().unwrap_or("{}")).ok())
            .unwrap_or_default()
    } else {
        rcore::HarnessGenome::default()
    };
    let patch = body.get("patch").cloned().unwrap_or_else(|| body.clone());
    match base_g.merge_patch(&patch) {
        Ok(g) => {
            let edits = rcore::diff_genomes(&base_g, &g, &body_str(&body, "hypothesis", ""));
            let catalog: BTreeSet<String> = crate::agent_tools::domain_tool_specs()
                .iter()
                .filter_map(|s| {
                    s.pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect();
            let gates = svc::tree_gates(&state, &g, &catalog);
            let pre = rcore::precheck_genome(&base_g, &g, &edits, edits.len().max(1) as u32, &[]);
            json_ok(RuoYi::ok_data(
                json!({"ok": pre.is_empty() && g.validate().is_ok(), "genome": g, "edits": edits, "precheck": pre, "gates": gates}),
            ))
        }
        Err(e) => json_ok(RuoYi::ok_data(json!({"ok": false, "error": e}))),
    }
}

pub async fn rsi_version_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let lid = {
        let s = body_str(&body, "lineageId", "default");
        if s.trim().is_empty() {
            "default".to_string()
        } else {
            s
        }
    };
    let parent_id = body_i64(&body, "parentVersionId", 0);
    let base_row = if parent_id > 0 {
        state.db.query_one("SELECT genome, generation FROM biz_harness_version WHERE version_id = ? AND lineage_id = ?", &[json!(parent_id), json!(lid)]).map_err(db_err)?
    } else {
        let av = state
            .db
            .query_one(
                "SELECT active_version_id FROM biz_harness_lineage WHERE lineage_id = ?",
                &[json!(lid)],
            )
            .map_err(db_err)?
            .and_then(|r| r["active_version_id"].as_i64())
            .unwrap_or(0);
        if av > 0 {
            state
                .db
                .query_one(
                    "SELECT genome, generation FROM biz_harness_version WHERE version_id = ?",
                    &[json!(av)],
                )
                .map_err(db_err)?
        } else {
            None
        }
    };
    let base_g: rcore::HarnessGenome = base_row
        .as_ref()
        .and_then(|r| serde_json::from_str(r["genome"].as_str().unwrap_or("{}")).ok())
        .unwrap_or_default();
    let gen_num = base_row
        .as_ref()
        .and_then(|r| r["generation"].as_i64())
        .unwrap_or(0)
        + 1;
    let patch = body
        .get("patch")
        .cloned()
        .or_else(|| body.get("genome").cloned())
        .unwrap_or_else(|| json!({}));
    let g = base_g.merge_patch(&patch).map_err(ApiError::bad_request)?;
    if let Err(errs) = g.validate() {
        return Err(ApiError::bad_request(format!(
            "genome 参数校验失败：{}",
            errs.join("；")
        )));
    }
    let hyp = body_str(&body, "hypothesis", "手动提交 Harness 参数调整");
    let edits = rcore::diff_genomes(&base_g, &g, &hyp);
    let pre = rcore::precheck_genome(&base_g, &g, &edits, edits.len().max(1) as u32, &[]);
    let catalog: BTreeSet<String> = crate::agent_tools::domain_tool_specs()
        .iter()
        .filter_map(|s| {
            s.pointer("/function/name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .collect();
    let tg = svc::tree_gates(&state, &g, &catalog);
    let tree_ok = ["smoke", "activation", "routing"]
        .iter()
        .all(|k| tg.get(*k).copied() == Some(true));
    let critic = json!({"verdict": if pre.is_empty() { "accept" } else { "reject" }, "reasons": pre, "mode": "deterministic"});
    let label = body_str(&body, "label", "手动候选版本");
    let status = if pre.is_empty() && tree_ok {
        "candidate"
    } else {
        "rejected"
    };
    let vid = svc::insert_version(
        &state, &lid, parent_id, gen_num, &label, &g, &edits, status, "manual",
        &critic, &json!({"review": pre.is_empty(), "smoke": tg.get("smoke"), "activation": tg.get("activation"), "routing": tg.get("routing")}),
        &json!({}), &hyp, &user.user_name,
    ).map_err(ApiError::error)?;
    let mut eval_summary = Value::Null;
    if status == "candidate"
        && body
            .get("evaluate")
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
    {
        let ev = svc::evaluate_version(&state, vid, "evolve", "sim", 0, 1, &user.user_name)
            .await
            .map_err(ApiError::error)?;
        eval_summary = json!({"S": ev.aggregate.s, "C": ev.aggregate.c, "evalId": ev.eval_id});
    }
    json_ok(RuoYi::ok_msg_data(
        "候选版本已创建",
        json!({"versionId": vid, "status": status, "precheck": pre, "gates": tg, "eval": eval_summary}),
    ))
}

pub async fn rsi_version_evaluate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(version_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    let split = body_str(&body, "split", "evolve");
    if !["evolve", "heldout", "opsec"].contains(&split.as_str()) {
        return Err(ApiError::bad_request(
            "split 仅支持 evolve / heldout / opsec（opsec 为 AAD 抗蜜饵与低噪专项评测集，不参与晋升门禁）",
        ));
    }
    let mode = body_str(&body, "mode", "sim");
    let live_task_id = body_i64(&body, "liveTaskId", 0);
    if mode == "live" {
        require(&user, "business:task:run")?;
        if live_task_id <= 0 {
            return Err(ApiError::bad_request("live 模式必须提供 liveTaskId"));
        }
        ensure_task_visible(&state, &user, live_task_id)?;
    }
    let k = body_u32(&body, "k", 1).clamp(1, 5);
    let ev = svc::evaluate_version(
        &state,
        version_id,
        &split,
        &mode,
        live_task_id,
        k,
        &user.user_name,
    )
    .await
    .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(json!({
        "evalId": ev.eval_id, "versionId": version_id, "split": split, "mode": mode,
        "S": ev.aggregate.s, "C": ev.aggregate.c, "nExpected": ev.aggregate.n_expected, "missing": ev.aggregate.missing,
        "meta": ev.meta_means, "behaviours": ev.behaviours
    })))
}

pub async fn rsi_version_promote(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(version_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let r = svc::promote_version(
        &state,
        version_id,
        &format!("user:{}", user.user_name),
        true,
        true,
        None,
    )
    .await
    .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_msg_data(
        "Harness 版本已晋升生效（新启动的执行立即使用；在跑任务按 pin 保持稳定）",
        r,
    ))
}

pub async fn rsi_lineage_rollback(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(lineage_id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let to_vid = body.get("toVersionId").and_then(|v| v.as_i64());
    let r = svc::rollback_lineage(
        &state,
        &lineage_id,
        to_vid,
        &format!("user:{}", user.user_name),
    )
    .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_msg_data("Harness 已回滚", r))
}

pub async fn rsi_runs_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let rows = state.db.query_json(
        "SELECT run_key AS \"runKey\", lineage_id AS \"lineageId\", total_rounds AS \"totalRounds\", current_round AS \"currentRound\", status, mode, config_json AS \"configJson\", trajectory_json AS \"trajectoryJson\", s_star AS \"sStar\", stop_requested AS \"stopRequested\", create_by AS \"createBy\", create_time AS \"createTime\", update_time AS \"updateTime\" FROM biz_rsi_run ORDER BY update_time DESC LIMIT 50",
        &[],
    ).map_err(db_err)?;
    json_ok(RuoYi::ok_data(json!({"runs": rows})))
}

pub async fn rsi_run_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    let mode = body_str(&body, "mode", "sim");
    let live_task_id = body_i64(&body, "liveTaskId", 0);
    if mode == "live" {
        require(&user, "business:task:run")?;
        if live_task_id <= 0 {
            return Err(ApiError::bad_request("live 模式必须提供 liveTaskId"));
        }
        ensure_task_visible(&state, &user, live_task_id)?;
    }
    let mut p = svc::RunParams::default();
    p.lineage_id = body_str(&body, "lineageId", "default");
    p.total_rounds = body_u32(&body, "totalRounds", 5).clamp(1, 100);
    p.k_candidates = body_u32(&body, "kCandidates", body_u32(&body, "k", 3)).clamp(1, 12);
    p.b_min = body_u32(&body, "bMin", 1).max(1);
    p.b_max = body_u32(&body, "bMax", 3).max(p.b_min);
    p.delta = body_f64(&body, "delta", 0.01).max(0.0);
    p.cost_cfg.beta0 = body_f64(&body, "beta0", 0.15);
    p.cost_cfg.beta1 = body_f64(&body, "beta1", 2.0);
    p.mode = mode;
    p.live_task_id = live_task_id;
    p.use_llm_proposer = body
        .get("useLlmProposer")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    p.use_llm_critic = body
        .get("useLlmCritic")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    p.promote = body
        .get("promote")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let run_key = {
        let s = body_str(&body, "runKey", "");
        if s.trim().is_empty() {
            format!("run-{}", now_string().replace(['-', ':', ' ', '.'], ""))
        } else {
            s.trim().to_string()
        }
    };
    let r =
        svc::create_run(&state, &run_key, &p, &user.user_name).map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_msg_data("进化 run 已创建", r))
}

pub async fn rsi_run_step(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(run_key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    let rounds = body_u32(&body, "rounds", 1).clamp(1, 20);
    let mut results = Vec::new();
    let mut done = false;
    for _ in 0..rounds {
        let r = svc::run_round(&state, &run_key, &format!("user:{}", user.user_name))
            .await
            .map_err(ApiError::bad_request)?;
        let is_done = r["done"].as_bool().unwrap_or(false);
        results.push(r);
        if is_done {
            done = true;
            break;
        }
    }
    json_ok(RuoYi::ok_data(
        json!({"done": done, "roundsRun": results.len(), "results": results}),
    ))
}

pub async fn rsi_run_execute_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(run_key): Path<String>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_rsi_run WHERE run_key = ?",
            &[json!(run_key)],
        )
        .map_err(db_err)?;
    if exists == 0 {
        return Err(ApiError::not_found("进化 run 不存在"));
    }
    let st = state.clone();
    let rk = run_key.clone();
    let actor = format!("user:{}", user.user_name);
    tokio::spawn(async move {
        loop {
            let should_stop = st
                .db
                .query_one(
                    "SELECT stop_requested, status FROM biz_rsi_run WHERE run_key = ?",
                    &[json!(rk)],
                )
                .ok()
                .flatten()
                .map(|r| r["stop_requested"].as_i64().unwrap_or(0) != 0)
                .unwrap_or(true);
            if should_stop {
                break;
            }
            match svc::run_round(&st, &rk, &actor).await {
                Ok(r) => {
                    if r["done"].as_bool().unwrap_or(false) {
                        break;
                    }
                    // 默认 autoPromote=false 时连续跑多个轮次会产生多条并行候选分支，这正是 RRSI 的候选探索行为。
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                Err(e) => {
                    let _ = st.db.execute(
                        "UPDATE biz_rsi_run SET status = ?, update_time = ? WHERE run_key = ?",
                        &[json!(format!("error: {e}")), json!(now_string()), json!(rk)],
                    );
                    break;
                }
            }
        }
    });
    json_ok(RuoYi::ok_msg_data(
        "已在后台连续执行剩余进化轮次（可随时调用 stop 停止）",
        json!({"runKey": run_key, "started": true}),
    ))
}

pub async fn rsi_run_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(run_key): Path<String>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    state.db.execute("UPDATE biz_rsi_run SET stop_requested = 1, status = 'stopped', update_time = ? WHERE run_key = ?", &[json!(now_string()), json!(run_key)]).map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "已请求停止进化 run",
        json!({"runKey": run_key}),
    ))
}

pub async fn rsi_refine(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:run")?;
    let lid = body_str(&body, "lineageId", "default");
    let scenario = body_str(&body, "scenario", "generic");
    let instruction = body_str(&body, "instruction", "");
    if instruction.trim().is_empty() {
        return Err(ApiError::bad_request(
            "instruction（当前任务描述/探针内容）不能为空",
        ));
    }
    let patches: Vec<Value> = body
        .get("extraPatches")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let r = svc::refine_task_harness(
        &state,
        &lid,
        &scenario,
        &instruction,
        &patches,
        &user.user_name,
    )
    .await
    .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn rsi_cases_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    svc::ensure_rsi_seed(&state).map_err(ApiError::error)?;
    let rows = state.db.query_json("SELECT case_id AS \"caseId\", case_key AS \"caseKey\", suite, name, agent_key AS \"agentKey\", scenario, prompt, expected_tools AS \"expectedTools\", rubric, weight, enabled FROM biz_rsi_eval_case ORDER BY suite, case_id", &[]).map_err(db_err)?;
    json_ok(RuoYi::ok_data(json!({"cases": rows})))
}

pub async fn rsi_case_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let suite = body_str(&body, "suite", "evolve");
    let name = body_str(&body, "name", "");
    let prompt = body_str(&body, "prompt", "");
    if name.trim().is_empty() || prompt.trim().is_empty() {
        return Err(ApiError::bad_request("name 与 prompt 必填"));
    }
    let case_key = {
        let s = body_str(&body, "caseKey", "");
        if s.is_empty() {
            format!(
                "custom-{}",
                uuid::Uuid::new_v4()
                    .simple()
                    .to_string()
                    .chars()
                    .take(8)
                    .collect::<String>()
            )
        } else {
            s
        }
    };
    let expected = body
        .get("expectedTools")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let id = state
        .db
        .insert(
            "biz_rsi_eval_case",
            &[
                ("case_key", json!(case_key)),
                ("suite", json!(suite)),
                ("name", json!(name)),
                ("agent_key", json!(body_str(&body, "agentKey", "worker"))),
                ("scenario", json!(body_str(&body, "scenario", "generic"))),
                ("prompt", json!(prompt)),
                ("expected_tools", json!(expected.to_string())),
                (
                    "rubric",
                    json!(
                        body.get("rubric")
                            .cloned()
                            .unwrap_or_else(|| json!({}))
                            .to_string()
                    ),
                ),
                ("weight", json!(body_f64(&body, "weight", 1.0))),
                ("enabled", json!(1)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "评测用例已添加",
        json!({"caseId": id, "caseKey": case_key}),
    ))
}

pub async fn rsi_case_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(case_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .execute(
            "UPDATE biz_rsi_eval_case SET enabled = 0 WHERE case_id = ?",
            &[json!(case_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "评测用例已停用",
        json!({"caseId": case_id}),
    ))
}

pub async fn rsi_lessons_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let lid = q.get("lineageId").cloned().unwrap_or_default();
    let rows = if lid.is_empty() {
        state.db.query_json("SELECT lesson_id AS \"lessonId\", lineage_id AS \"lineageId\", component, lesson, support_count AS \"supportCount\", status, create_by AS \"createBy\", create_time AS \"createTime\" FROM biz_harness_lesson ORDER BY lesson_id DESC LIMIT 200", &[])
    } else {
        state.db.query_json("SELECT lesson_id AS \"lessonId\", lineage_id AS \"lineageId\", component, lesson, support_count AS \"supportCount\", status, create_by AS \"createBy\", create_time AS \"createTime\" FROM biz_harness_lesson WHERE lineage_id = ? ORDER BY lesson_id DESC LIMIT 200", &[json!(lid)])
    }.map_err(db_err)?;
    json_ok(RuoYi::ok_data(json!({"lessons": rows})))
}

pub async fn rsi_lesson_create(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let lesson = body_str(&body, "lesson", "");
    if lesson.trim().is_empty() {
        return Err(ApiError::bad_request("lesson 内容不能为空"));
    }
    let comp = body_str(&body, "component", "prompt");
    if !rcore::is_valid_component(&comp) {
        return Err(ApiError::bad_request(format!(
            "component 必须是合法组件之一：{:?}",
            rcore::K
        )));
    }
    let id = state
        .db
        .insert(
            "biz_harness_lesson",
            &[
                ("lineage_id", json!(body_str(&body, "lineageId", "default"))),
                ("component", json!(comp)),
                ("lesson", json!(lesson)),
                (
                    "evidence_json",
                    json!(
                        body.get("evidence")
                            .cloned()
                            .unwrap_or_else(|| json!({}))
                            .to_string()
                    ),
                ),
                ("support_count", json!(1)),
                ("status", json!("active")),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "经验 lesson 已添加",
        json!({"lessonId": id}),
    ))
}

pub async fn rsi_lesson_toggle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(lesson_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let st = body_str(&body, "status", "archived");
    if !["active", "archived"].contains(&st.as_str()) {
        return Err(ApiError::bad_request("status 仅支持 active / archived"));
    }
    state
        .db
        .execute(
            "UPDATE biz_harness_lesson SET status = ?, update_time = ? WHERE lesson_id = ?",
            &[json!(st), json!(now_string()), json!(lesson_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "经验状态已更新",
        json!({"lessonId": lesson_id, "status": st}),
    ))
}

pub async fn rsi_auto_promote_toggle(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(lineage_id): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let en = body
        .get("autoPromote")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let n = state
        .db
        .execute(
            "UPDATE biz_harness_lineage SET auto_promote = ?, updated_at = ? WHERE lineage_id = ?",
            &[
                json!(if en { 1 } else { 0 }),
                json!(now_string()),
                json!(lineage_id),
            ],
        )
        .map_err(db_err)?;
    if n == 0 {
        return Err(ApiError::not_found("谱系不存在"));
    }
    json_ok(RuoYi::ok_msg_data(
        if en {
            "已开启该谱系自动晋升（候选仍须全部通过安全/泛化门禁）"
        } else {
            "已关闭自动晋升（晋升需人工审批）"
        },
        json!({"lineageId": lineage_id, "autoPromote": en}),
    ))
}

pub async fn rsi_rebase_preview(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:harness:query")?;
    let before = body_str(&body, "diffBefore", "");
    let after = body_str(&body, "diffAfter", &before);
    let (reuse, rerun) = rcore::gates_after_rebase(&before, &after);
    json_ok(RuoYi::ok_data(
        json!({"reusableGates": reuse, "mustRerunGates": rerun, "rule": "变更局部门禁 review 在 diff 字节相同时可复用；树级门禁 smoke/activation/routing 在 rebase 后必须重跑"}),
    ))
}
