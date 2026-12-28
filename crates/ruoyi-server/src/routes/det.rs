//! AI 攻防检测（AAD 移植）REST 接口。
//!
//! 统一挂在受 `auth_middleware` 保护的业务路由组下（前端经网关剥离 `/api` 后访问 `/business/det/...`）：
//! - 查询/预检/回放/导出：`business:task:query`，回放指定 `taskId` 时过 `ensure_task_visible`；
//! - AI 控制台在线指纹探测：`business:task:run` + `ensure_task_visible`，复用 `AgentToolExecutor::execute`
//!   内部的 Scope 硬闸、审批与流量落库；
//! - 自定义导入与在线同步：`business:task:edit`。

use crate::auth::{CurrentUser, require};
use crate::det_replay;
use crate::routes::business::ensure_task_visible;
use crate::state::AppState;
use crate::util::{ApiResp, json_ok};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_domain::det_engine;
use ruoyi_harness::ToolExecutor;
use ruoyi_store::det as store;
use serde_json::{Value, json};
use std::collections::HashMap;

fn q_to_value(q: &HashMap<String, String>) -> Value {
    let mut m = serde_json::Map::new();
    for (k, v) in q {
        m.insert(k.clone(), json!(v));
    }
    Value::Object(m)
}

fn compact_rule(r: &Value) -> Value {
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
        "sourceUrl": r["sourceUrl"],
    })
}

pub async fn det_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let st = store::det_stats(&state.db).map_err(|e| ApiError::bad_request(e.to_string()))?;
    json_ok(RuoYi::ok_data(json!({
        "stats": st,
        "licenseText": det_engine::UPSTREAM_LICENSE_TEXT,
    })))
}

pub async fn det_rules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let res = store::list_rules(&state.db, &q_to_value(&q))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let items: Vec<Value> = res["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(compact_rule)
        .collect();
    json_ok(RuoYi::ok_data(json!({
        "total": res["total"],
        "items": items,
        "limit": res["limit"],
        "offset": res["offset"],
    })))
}

pub async fn det_rule_by_uid(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(rule_uid): Path<String>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    match store::get_rule(&state.db, &rule_uid).map_err(|e| ApiError::bad_request(e.to_string()))? {
        Some(r) => json_ok(RuoYi::ok_data(r)),
        None => Err(ApiError::not_found(format!("规则不存在：{rule_uid}"))),
    }
}

pub async fn det_rule_detail_query(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let uid = q.get("uid").cloned().unwrap_or_default();
    match store::get_rule(&state.db, &uid).map_err(|e| ApiError::bad_request(e.to_string()))? {
        Some(r) => json_ok(RuoYi::ok_data(r)),
        None => Err(ApiError::not_found(format!("规则不存在：{uid}"))),
    }
}

pub async fn det_iocs(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let res = store::list_iocs(&state.db, &q_to_value(&q))
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    json_ok(RuoYi::ok_data(res))
}

pub async fn det_preview(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let r = det_replay::run_preview(&state.db, &body).map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn det_replay_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let source = body
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("traffic");
    let task_id = body
        .get("taskId")
        .or_else(|| body.get("task_id"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    if source == "traffic" {
        if task_id <= 0 {
            return Err(ApiError::bad_request("source=traffic 需要 taskId"));
        }
        ensure_task_visible(&state, &user, task_id)?;
    } else if task_id > 0 {
        ensure_task_visible(&state, &user, task_id)?;
    }
    // REST 下日志文件路径严格限制在专用目录内，也可直接传 logsText
    let workdir = state.config.data_dir.join("det_replay_uploads");
    std::fs::create_dir_all(&workdir).ok();
    let r = det_replay::run_replay(&state.db, &workdir, &body).map_err(ApiError::bad_request)?;
    if task_id > 0 {
        crate::engine::record_activity(
            &state,
            task_id,
            "det_replay",
            &user.user_name,
            &format!(
                "REST 离线规则回放：{} 条规则触发",
                r["triggeredRulesCount"].as_u64().unwrap_or(0)
            ),
            json!({"source": r["source"], "eventsEvaluated": r["eventsEvaluated"]}),
        );
    }
    json_ok(RuoYi::ok_data(r))
}

pub async fn det_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let r = det_replay::run_export(&state.db, &body).map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn det_identify(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    let task_id = body.get("taskId").and_then(|v| v.as_i64()).unwrap_or(0);
    if task_id <= 0 {
        return Err(ApiError::bad_request(
            "AI 控制台在线指纹探测必须指定授权上下文任务 taskId",
        ));
    }
    ensure_task_visible(&state, &user, task_id)?;
    let workdir = std::env::temp_dir().join(format!("ruoyi-det-identify-{task_id}"));
    std::fs::create_dir_all(&workdir).ok();
    let ex = crate::agent_tools::AgentToolExecutor::new(
        state.clone(),
        task_id,
        workdir,
        user.user_name.clone(),
        0,
        true,
    );
    let r = ex
        .execute("rest-det-identify", "ai_console_identify", &body)
        .await;
    if r.return_code != 0 {
        return Err(ApiError::bad_request(if r.stderr.is_empty() {
            r.stdout
        } else {
            r.stderr
        }));
    }
    json_ok(RuoYi::ok_data(json!({
        "raw": r.stdout,
        "returnCode": r.return_code,
    })))
}

pub async fn det_import_custom(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let bundle = body.get("bundle").cloned().unwrap_or(body);
    let r = store::import_custom_bundle(&state.db, &bundle)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn det_sync_status(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(crate::det_sync::sync_status()))
}

pub async fn det_sync_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let r = crate::det_sync::start_sync(state, &body).map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn det_sync_stop(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    json_ok(RuoYi::ok_data(crate::det_sync::request_stop()))
}
