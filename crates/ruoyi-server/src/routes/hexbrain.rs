//! HexBrain 情报库 HTTP 接口（REST 11 工具语义 + 数据导入 + 在线同步管理 + logo 静态提供）。
//!
//! 路由前缀（均在受保护业务组下，反代剥离 `/api` 后路径为 `/business/hexbrain/...`）：
//! - 读接口统一 `business:task:query`；
//! - 数据导入与同步控制统一 `business:task:edit`（与平台 `vulnintel_sync` 权限一致）；
//! - `GET /business/hexbrain/public-logo/{file}` 挂公开路由组（无鉴权静态图片，文件名严格白名单校验防穿越）。

use crate::auth::{CurrentUser, require};
use crate::hexbrain_sync;
use crate::state::AppState;
use crate::util::{ApiResp, db_err, json_ok};
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_domain::hexbrain as hb;
use ruoyi_store::hexbrain as store;
use serde_json::{Value, json};
use std::collections::HashMap;

fn args_from_query(q: &HashMap<String, String>) -> Value {
    let mut obj = serde_json::Map::new();
    for (k, v) in q {
        obj.insert(k.clone(), json!(v));
    }
    Value::Object(obj)
}

fn run_short(
    db: &ruoyi_store::Db,
    data_dir: &std::path::Path,
    short_name: &str,
    args: &Value,
) -> ApiResp {
    match store::run_tool(db, data_dir, short_name, args) {
        Ok(v) => json_ok(RuoYi::ok_data(v)),
        Err(e) => Err(ApiError::bad_request(e)),
    }
}

pub async fn hb_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(hexbrain_sync::sync_status(&state)))
}

pub async fn hb_tools(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    json_ok(RuoYi::ok_data(json!({
        "tools": hb::mcp_tool_defs(),
        "instructions": hb::INSTRUCTIONS,
    })))
}

/// 统一工具调用：`POST /business/hexbrain/tools/{tool}`（body 为工具参数对象）。
pub async fn hb_tool_call_post(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let name = if tool_name.starts_with("hexbrain_") {
        tool_name
    } else {
        format!("hexbrain_{tool_name}")
    };
    if !hb::is_hexbrain_tool(&name) {
        return Err(ApiError::bad_request(format!(
            "未知 HexBrain 工具 `{name}`"
        )));
    }
    run_short(&state.db, &state.config.data_dir, &name, &body)
}

/// 统一工具调用 GET 变体（便于直接浏览器测试）。
pub async fn hb_tool_call_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(tool_name): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let name = if tool_name.starts_with("hexbrain_") {
        tool_name
    } else {
        format!("hexbrain_{tool_name}")
    };
    if !hb::is_hexbrain_tool(&name) {
        return Err(ApiError::bad_request(format!(
            "未知 HexBrain 工具 `{name}`"
        )));
    }
    run_short(
        &state.db,
        &state.config.data_dir,
        &name,
        &args_from_query(&q),
    )
}

// ---------- 11 个语义化 REST 端点（对齐原版 `/api/v1/<tool without prefix>`） ----------

pub async fn hb_classes(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_list_classes",
        &json!({}),
    )
}

pub async fn hb_reports_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_search_reports",
        &args_from_query(&q),
    )
}

pub async fn hb_reports_post(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_search_reports",
        &body,
    )
}

pub async fn hb_report_by_id(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut a = args_from_query(&q);
    a["id"] = json!(id);
    run_short(&state.db, &state.config.data_dir, "hexbrain_get_report", &a)
}

pub async fn hb_playbook(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_get_testing_playbook",
        &args_from_query(&q),
    )
}

pub async fn hb_program_history(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_get_program_history",
        &args_from_query(&q),
    )
}

pub async fn hb_bypasses(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_find_bypasses",
        &args_from_query(&q),
    )
}

pub async fn hb_payloads(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_find_payloads",
        &args_from_query(&q),
    )
}

pub async fn hb_plan_post(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_plan_tests",
        &body,
    )
}

pub async fn hb_plan_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_plan_tests",
        &args_from_query(&q),
    )
}

pub async fn hb_cves_post(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_find_cves",
        &body,
    )
}

pub async fn hb_cves_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut a = args_from_query(&q);
    if let Some(techs) = q.get("technologies") {
        a["technologies"] = json!(
            techs
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        );
    }
    run_short(&state.db, &state.config.data_dir, "hexbrain_find_cves", &a)
}

pub async fn hb_cve_by_id(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_get_cve",
        &json!({"id": id}),
    )
}

pub async fn hb_surface(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    run_short(
        &state.db,
        &state.config.data_dir,
        "hexbrain_get_attack_surface",
        &args_from_query(&q),
    )
}

/// 项目列表（含 handle、logo 路径、报告数、子域统计），供前端卡片与 logo 展示。
pub async fn hb_programs_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let kw = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(100)
        .clamp(1, 500);
    let rows = if kw.is_empty() {
        state.db.query_json(
            "SELECT program_name AS name, MAX(program) AS handle, COUNT(*) AS reports FROM biz_hb_report WHERE program_name <> '' GROUP BY program_name ORDER BY reports DESC LIMIT ?",
            &[json!(limit)],
        )
    } else {
        state.db.query_json(
            "SELECT program_name AS name, MAX(program) AS handle, COUNT(*) AS reports FROM biz_hb_report WHERE program_name LIKE ? ESCAPE '\\' GROUP BY program_name ORDER BY reports DESC LIMIT ?",
            &[json!(hb::like_pattern(&kw)), json!(limit)],
        )
    }.map_err(db_err)?;
    let prog_meta: std::collections::HashMap<String, Value> = state
        .db
        .query_json(
            "SELECT name, handle, logo_url, logo_file FROM biz_hb_program",
            &[],
        )
        .unwrap_or_default()
        .into_iter()
        .map(|p| (p["name"].as_str().unwrap_or("").to_string(), p))
        .collect();
    let asset_meta: std::collections::HashMap<String, i64> = state
        .db
        .query_json("SELECT handle, total FROM biz_hb_program_asset", &[])
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            (
                a["handle"].as_str().unwrap_or("").to_string(),
                a["total"].as_i64().unwrap_or(0),
            )
        })
        .collect();
    let items: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            let name = r["name"].as_str().unwrap_or("").to_string();
            let handle = r["handle"].as_str().unwrap_or("").to_string();
            let pm = prog_meta.get(&name);
            let h = pm
                .and_then(|m| m["handle"].as_str().filter(|s| !s.is_empty()))
                .unwrap_or(&handle)
                .to_string();
            let logo = pm
                .map(|m| m["logo_file"].clone())
                .unwrap_or_else(|| json!(""));
            let subs = asset_meta.get(&h).copied().unwrap_or(0);
            if let Some(o) = r.as_object_mut() {
                o.insert("handle".into(), json!(h));
                o.insert("logoFile".into(), logo);
                o.insert("subdomains".into(), json!(subs));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(json!({"programs": items})))
}

/// 外部 JSON bundle 导入（`reports`/`techniques`/`cves`/`programAssets`）。
pub async fn hb_import(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let bundle = body.get("bundle").cloned().unwrap_or_else(|| body.clone());
    let replace_tech = body
        .get("replaceTechniques")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let r = store::import_bundle(&state.db, &state.config.data_dir, &bundle, replace_tech)
        .map_err(ApiError::bad_request)?;
    json_ok(RuoYi::ok_msg_data("HexBrain 数据导入完成", r))
}

/// 启动在线同步任务（后台异步执行）：
/// body: `{ kind: "details"|"payloads"|"cves"|"subdomains"|"logos"|"index", max?: n, gapMs?: ms, withNucleiZip?: bool, full?: bool, autoResume?: bool }`
pub async fn hb_sync_start(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let kind = body
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if ![
        "details",
        "payloads",
        "cves",
        "subdomains",
        "logos",
        "index",
    ]
    .contains(&kind.as_str())
    {
        return Err(ApiError::bad_request(format!(
            "非法同步类型 `{kind}`，仅支持 details / payloads / cves / subdomains / logos / index"
        )));
    }
    match hexbrain_sync::spawn_task_sync(state.clone(), &kind, body.clone()) {
        Ok(()) => json_ok(RuoYi::ok_msg_data(
            "HexBrain 同步已在后台启动",
            json!({"started": true, "kind": kind, "status": hexbrain_sync::sync_status(&state)}),
        )),
        Err(e) => Err(ApiError::bad_request(e)),
    }
}

/// 立即停止某类同步任务（kind 空或 "all" 停止全部；kind="details" 同时关闭自动续传标记，除非 keepAuto=true）。
pub async fn hb_sync_stop(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let kind = body
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("details");
    let mut stopped = Vec::new();
    let kinds: Vec<&str> = if kind == "all" {
        vec![
            "details",
            "payloads",
            "cves",
            "subdomains",
            "logos",
            "index",
        ]
    } else {
        vec![kind]
    };
    for k in kinds {
        if k == "details" {
            let keep_auto = body
                .get("keepAuto")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            hexbrain_sync::stop_details_sync(&state, !keep_auto);
            stopped.push("details");
        } else if hexbrain_sync::cancel_loop(k) {
            stopped.push(k);
        }
    }
    json_ok(RuoYi::ok_msg_data(
        "已请求停止同步任务",
        json!({"stoppedKinds": stopped}),
    ))
}

/// 同步执行一小批全文抓取（用户手动点一次拉一批；小步快跑、不阻塞后台循环锁）。
pub async fn hb_sync_details_batch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if hexbrain_sync::is_loop_running("details") {
        return Err(ApiError::bad_request(
            "后台全文同步正在运行中，无需再手动拉取单批；请查看进度面板",
        ));
    }
    let max_count = body
        .get("max")
        .and_then(|v| v.as_u64())
        .unwrap_or(20)
        .clamp(1, 200) as usize;
    let gap_ms = body.get("gapMs").and_then(|v| v.as_u64()).unwrap_or(1100);
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = hexbrain_sync::run_details_batch(&state, max_count, gap_ms, flag).await;
    json_ok(RuoYi::ok_data(
        json!({"result": r, "status": hexbrain_sync::sync_status(&state)}),
    ))
}

/// 公开静态 logo 读取（供前端 `<img>` 直接加载，无鉴权；文件名为严格白名单字符）。
pub async fn public_logo(State(state): State<AppState>, Path(file): Path<String>) -> Response {
    match store::logo_file_path(&state.config.data_dir, &file) {
        Some(p) => match std::fs::read(&p) {
            Ok(bytes) => {
                let mime = match p.extension().and_then(|s| s.to_str()).unwrap_or("") {
                    "png" => "image/png",
                    "svg" => "image/svg+xml",
                    "gif" => "image/gif",
                    "webp" => "image/webp",
                    _ => "image/jpeg",
                };
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, mime),
                        (header::CACHE_CONTROL, "public, max-age=86400"),
                    ],
                    bytes,
                )
                    .into_response()
            }
            Err(_) => StatusCode::NOT_FOUND.into_response(),
        },
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
