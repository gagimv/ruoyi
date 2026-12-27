//! 专家 Agent 可见与调用 HTTP 接口。
//!
//! - `GET /business/experts`：`business:agent:list`，返回每个专家的有效工具集、HexBrain 工具可见数、路由关键词、开放直调标记等；
//! - `GET /business/experts/{agent_key}`：`business:agent:list`，单个专家详情；
//! - `POST /business/experts/{agent_key}/invoke`：`business:task:run` + `ensure_task_visible` 数据范围校验；
//! - `GET /business/experts/{agent_key}/invocations`：`business:agent:list` + 按数据范围过滤任务可见记录；
//! - `PUT /business/agents/{agent_key}/invoke-config`：`business:agent:edit`，设置 `invokeExpose` 与 `routeKeywords`（专家路由关键词）。

use crate::auth::{CurrentUser, require};
use crate::expert as svc;
use crate::routes::business::ensure_task_visible;
use crate::state::AppState;
use crate::util::{ApiResp, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use serde_json::{Value, json};
use std::collections::HashMap;

pub async fn experts_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let include_disabled = q
        .get("includeDisabled")
        .map(|s| s == "true" || s == "1")
        .unwrap_or(true);
    let items = svc::list_experts_overview(&state, include_disabled);
    let hb_agents = items.iter().filter(|i| i["source"] == "hexbrain").count();
    json_ok(RuoYi::ok_data(json!({
        "total": items.len(),
        "hexbrainExperts": hb_agents,
        "items": items,
        "maxDepth": svc::MAX_EXPERT_DEPTH,
    })))
}

pub async fn expert_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let p = svc::get_expert_profile(&state, &key).map_err(ApiError::not_found)?;
    json_ok(RuoYi::ok_data(p))
}

pub async fn expert_invoke(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:run")?;
    let task_id = body
        .get("taskId")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(0);
    if task_id <= 0 {
        return Err(ApiError::bad_request(
            "taskId 必填且必须为正整数（专家调用在指定任务上下文中执行并继承其 Scope）",
        ));
    }
    ensure_task_visible(&state, &user, task_id)?;
    let instruction = body
        .get("instruction")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if instruction.trim().is_empty() {
        return Err(ApiError::bad_request("instruction 不能为空"));
    }
    let context = body
        .get("context")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let max_turns = body
        .get("maxTurns")
        .and_then(|v| v.as_u64())
        .unwrap_or(6)
        .clamp(1, 16) as u32;
    let timeout_secs = body
        .get("timeoutSecs")
        .and_then(|v| v.as_u64())
        .unwrap_or(180)
        .clamp(15, 600);

    let r = svc::invoke_expert(
        &state,
        svc::InvokeExpertParams {
            task_id,
            agent_key: key,
            instruction,
            context,
            max_turns,
            timeout_secs,
            caller: format!("http:{}", user.user_name),
            depth: 0,
            chain: Vec::new(),
        },
    )
    .await
    .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_data(r))
}

pub async fn expert_invocations(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let task_filter = q.get("taskId").and_then(|s| s.parse::<i64>().ok());
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(30)
        .clamp(1, 200);
    let rows = svc::list_invocations(&state, Some(&key), task_filter, 200);
    // 数据范围过滤：仅返回当前用户可见任务下的调用记录
    let filtered: Vec<Value> = rows
        .into_iter()
        .filter(|r| {
            let tid = r["taskId"].as_i64().unwrap_or(0);
            ensure_task_visible(&state, &user, tid).is_ok()
        })
        .take(limit as usize)
        .collect();
    json_ok(RuoYi::ok_data(json!({"items": filtered})))
}

pub async fn expert_invoke_config_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let exists = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_agent WHERE agent_key = ?",
            &[json!(key)],
        )
        .map_err(db_err)?;
    if exists == 0 {
        return Err(ApiError::not_found(format!("专家 `{key}` 不存在")));
    }
    let mut sets = Vec::new();
    let mut params = Vec::new();
    if let Some(b) = body
        .get("invokeExpose")
        .and_then(|v| v.as_bool().or_else(|| v.as_i64().map(|n| n != 0)))
    {
        sets.push("invoke_expose = ?");
        params.push(json!(if b { 1 } else { 0 }));
    }
    if let Some(kws) = body.get("routeKeywords") {
        let arr: Vec<String> = match kws {
            Value::Array(a) => a
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .take(40)
                .collect(),
            Value::String(s) => s
                .split([',', '，', ' '])
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .take(40)
                .collect(),
            _ => Vec::new(),
        };
        sets.push("route_keywords = ?");
        params.push(json!(
            serde_json::to_string(&arr).unwrap_or_else(|_| "[]".into())
        ));
    }
    if !sets.is_empty() {
        sets.push("update_time = ?");
        params.push(json!(now_string()));
        params.push(json!(key));
        let sql = format!(
            "UPDATE biz_agent SET {} WHERE agent_key = ?",
            sets.join(", ")
        );
        state.db.execute(&sql, &params).map_err(db_err)?;
    }
    let p = svc::get_expert_profile(&state, &key).map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_msg_data("专家直调与路由配置已保存", p))
}
