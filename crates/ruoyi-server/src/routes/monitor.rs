//! 系统监控接口：操作日志、登录日志、在线用户、定时任务、服务器监控、缓存监控。
//! 同时提供操作日志记录中间件（自动记录非 GET 请求）。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, client_ip, csv_response, db_err, json_ok};
use axum::extract::{Path, Query, Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::query::PageQuery;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Instant;

// ==================== 操作日志中间件 ====================
pub async fn oper_log_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let user = req.extensions().get::<CurrentUser>().cloned();
    let ip = client_ip(req.headers());
    let started = Instant::now();
    let resp = next.run(req).await;
    if method != Method::GET && method != Method::OPTIONS {
        if let Some(u) = user {
            let title = title_for(&path);
            let btype = match method.as_str() {
                "POST" => 1,
                "PUT" => 2,
                "DELETE" => 3,
                _ => 0,
            };
            let status = if resp.status().is_success() { 0 } else { 1 };
            let _ = state.db.insert_oper_log(
                title,
                btype,
                &format!("ruoyi_server::routes::{}", module_of(&path)),
                method.as_str(),
                &u.user_name,
                &u.dept_name,
                &path,
                &ip,
                &query,
                "{}",
                status,
                "",
                started.elapsed().as_millis() as i64,
            );
        }
    }
    resp
}

fn title_for(path: &str) -> &'static str {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match (segs.first().copied(), segs.get(1).copied()) {
        (Some("system"), Some("user")) => "用户管理",
        (Some("system"), Some("role")) => "角色管理",
        (Some("system"), Some("menu")) => "菜单管理",
        (Some("system"), Some("dept")) => "部门管理",
        (Some("system"), Some("post")) => "岗位管理",
        (Some("system"), Some("dict")) => "字典管理",
        (Some("system"), Some("config")) => "参数管理",
        (Some("system"), Some("notice")) => "通知公告",
        (Some("monitor"), Some("operlog")) => "操作日志",
        (Some("monitor"), Some("logininfor")) => "登录日志",
        (Some("monitor"), Some("online")) => "在线用户",
        (Some("monitor"), Some("job")) => "定时任务",
        (Some("monitor"), Some("cache")) => "缓存监控",
        (Some("tool"), Some("gen")) => "代码生成",
        (Some("common"), _) => "文件管理",
        (Some("business"), Some("task")) => "渗透任务",
        (Some("business"), Some("goal")) => "任务目标",
        (Some("business"), Some("intent")) => "探索意图",
        (Some("business"), Some("asset")) => "资产管理",
        (Some("business"), Some("finding")) => "漏洞管理",
        (Some("business"), Some("evidence")) => "证据管理",
        (Some("business"), Some("scope")) => "范围管理",
        (Some("business"), Some("intercept")) => "拦截规则",
        (Some("business"), Some("agent")) => "智能体管理",
        (Some("business"), Some("llm")) => "LLM 通道",
        (Some("business"), Some("conversation")) => "会话管理",
        (Some("business"), Some("report")) => "报告管理",
        (Some("business"), Some("harness")) => "Harness 决策图",
        (Some("business"), Some("babel")) => "BabelTele 通信",
        (Some("logout"), _) => "退出登录",
        _ => "其他操作",
    }
}

fn module_of(path: &str) -> String {
    path.trim_start_matches('/').replace('/', "::")
}

fn all_page(mut p: PageQuery) -> PageQuery {
    p.page_num = 1;
    p.page_size = 1000;
    p
}

// ==================== 操作日志 ====================
pub async fn operlog_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:operlog:list")?;
    let page = PageQuery::from_map(&q);
    let (rows, total) = state.db.list_oper_logs(&page).map_err(db_err)?;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn operlog_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "monitor:operlog:remove")?;
    state
        .db
        .delete_oper_logs(&parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn operlog_clean(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:operlog:remove")?;
    state.db.clean_oper_logs().map_err(db_err)?;
    json_ok(RuoYi::ok_msg("清空成功"))
}

pub async fn operlog_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "monitor:operlog:export")?;
    let page = all_page(PageQuery::from_map(&q));
    let (rows, _) = state.db.list_oper_logs(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["operId"].to_string(),
                r["title"].as_str().unwrap_or("").into(),
                r["requestMethod"].as_str().unwrap_or("").into(),
                r["operName"].as_str().unwrap_or("").into(),
                r["operUrl"].as_str().unwrap_or("").into(),
                r["operIp"].as_str().unwrap_or("").into(),
                r["status"].to_string(),
                r["operTime"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "oper_log.csv",
        &[
            "日志编号",
            "系统模块",
            "请求方式",
            "操作人员",
            "请求地址",
            "操作地址",
            "状态",
            "操作时间",
        ],
        &data,
    ))
}

// ==================== 登录日志 ====================
pub async fn logininfor_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:logininfor:list")?;
    let page = PageQuery::from_map(&q);
    let (rows, total) = state.db.list_login_infos(&page).map_err(db_err)?;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn logininfor_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "monitor:logininfor:remove")?;
    state
        .db
        .delete_login_infos(&parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn logininfor_clean(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:logininfor:remove")?;
    state.db.clean_login_infos().map_err(db_err)?;
    json_ok(RuoYi::ok_msg("清空成功"))
}

pub async fn logininfor_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "monitor:logininfor:export")?;
    let page = all_page(PageQuery::from_map(&q));
    let (rows, _) = state.db.list_login_infos(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["infoId"].to_string(),
                r["userName"].as_str().unwrap_or("").into(),
                r["ipaddr"].as_str().unwrap_or("").into(),
                r["browser"].as_str().unwrap_or("").into(),
                r["os"].as_str().unwrap_or("").into(),
                r["status"].as_str().unwrap_or("").into(),
                r["msg"].as_str().unwrap_or("").into(),
                r["loginTime"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "login_log.csv",
        &[
            "访问编号",
            "用户名称",
            "登录地址",
            "浏览器",
            "操作系统",
            "登录状态",
            "提示消息",
            "登录时间",
        ],
        &data,
    ))
}

pub async fn logininfor_unlock(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(user_name): Path<String>,
) -> ApiResp {
    require(&user, "monitor:logininfor:unlock")?;
    let _ = state.db.insert_login_info(
        &user_name,
        "127.0.0.1",
        "system",
        "system",
        "0",
        "账户解锁成功",
    );
    json_ok(RuoYi::ok_msg("解锁成功"))
}

// ==================== 在线用户 ====================
pub async fn online_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:online:list")?;
    let filter_name = q.get("userName").cloned().unwrap_or_default();
    let filter_ip = q.get("ipaddr").cloned().unwrap_or_default();
    let rows: Vec<Value> = state
        .tokens
        .list()
        .into_iter()
        .filter(|s| filter_name.is_empty() || s.user_name.contains(&filter_name))
        .filter(|s| filter_ip.is_empty() || s.ipaddr.contains(&filter_ip))
        .map(|s| serde_json::to_value(s).unwrap_or(Value::Null))
        .collect();
    let total = rows.len() as i64;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn online_force_logout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(token_id): Path<String>,
) -> ApiResp {
    require(&user, "monitor:online:forceLogout")?;
    match state.tokens.remove(&token_id) {
        Some(_) => json_ok(RuoYi::ok_msg("强退成功")),
        None => Err(ApiError::not_found("在线用户不存在或已下线")),
    }
}

// ==================== 定时任务 ====================
pub async fn job_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "monitor:job:list")?;
    let page = PageQuery::from_map(&q);
    let (rows, total) = state.db.list_jobs(&page).map_err(db_err)?;
    json_ok(RuoYi::table(Value::Array(rows), total))
}

pub async fn job_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(job_id): Path<i64>,
) -> ApiResp {
    require(&user, "monitor:job:query")?;
    match state.db.get_job(job_id).map_err(db_err)? {
        Some(v) => json_ok(RuoYi::ok_data(v)),
        None => Err(ApiError::not_found("任务不存在")),
    }
}

pub async fn job_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "monitor:job:add")?;
    state
        .db
        .create_job(&body, &user.user_name)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("新增成功"))
}

pub async fn job_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "monitor:job:edit")?;
    state
        .db
        .update_job(&body, &user.user_name)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn job_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "monitor:job:remove")?;
    state.db.delete_jobs(&parse_ids(&ids)).map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn job_change_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "monitor:job:changeStatus")?;
    state
        .db
        .change_job_status(
            body_i64(&body, "jobId"),
            &body_str(&body, "status"),
            &user.user_name,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态修改成功"))
}

pub async fn job_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "monitor:job:changeStatus")?;
    let job_id = body_i64(&body, "jobId");
    let Some(job) = state.db.get_job(job_id).map_err(db_err)? else {
        return Err(ApiError::not_found("任务不存在"));
    };
    let target = job
        .get("invokeTarget")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    // 内置任务执行：清理过期会话
    if target.contains("cleanExpiredSessions") {
        let cleaned = state.tokens.clean_expired();
        json_ok(RuoYi::ok_msg(&format!(
            "执行成功，清理过期会话 {cleaned} 个"
        )))
    } else {
        json_ok(RuoYi::ok_msg("执行成功"))
    }
}

pub async fn job_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "monitor:job:export")?;
    let page = all_page(PageQuery::from_map(&q));
    let (rows, _) = state.db.list_jobs(&page).map_err(db_err)?;
    let data: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                r["jobId"].to_string(),
                r["jobName"].as_str().unwrap_or("").into(),
                r["jobGroup"].as_str().unwrap_or("").into(),
                r["invokeTarget"].as_str().unwrap_or("").into(),
                r["cronExpression"].as_str().unwrap_or("").into(),
                r["status"].as_str().unwrap_or("").into(),
            ]
        })
        .collect();
    Ok(csv_response(
        "jobs.csv",
        &[
            "任务编号",
            "任务名称",
            "任务组名",
            "调用目标字符串",
            "cron 执行表达式",
            "状态",
        ],
        &data,
    ))
}

// ==================== 服务器监控 ====================
pub async fn server_info(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:server:list")?;
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let uptime_s = state.started_at.elapsed().as_secs();
    let configs = state
        .db
        .list_configs(&PageQuery {
            page_num: 1,
            page_size: 1,
            ..Default::default()
        })
        .map(|(r, t)| (r.len(), t))
        .unwrap_or((0, 0));
    let info = json!({
        "cpu": { "cpuNum": cpus, "total": cpus * 100, "sys": 0, "used": 0, "wait": 0, "free": cpus * 100 },
        "mem": { "total": 0, "used": 0, "free": 0, "usage": 0.0 },
        "jvm": {
            "name": "ruoyi-rust",
            "version": env!("CARGO_PKG_VERSION"),
            "home": std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_default(),
            "startTime": state.started_time,
            "runTime": format!("{} 天 {} 小时 {} 分钟", uptime_s / 86400, (uptime_s % 86400) / 3600, (uptime_s % 3600) / 60),
            "runtime": "rustc/tokio/axum",
            "inputArgs": std::env::args().collect::<Vec<_>>(),
            "configCount": configs.1
        },
        "sys": {
            "computerName": std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "ruoyi-host".into()),
            "computerIp": "127.0.0.1",
            "osName": std::env::consts::OS,
            "osArch": std::env::consts::ARCH,
            "userDir": std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default()
        },
        "sysFiles": [{
            "dirName": state.config.data_dir.display().to_string(),
            "sysTypeName": "本地数据目录",
            "typeName": "data",
            "total": "0",
            "free": "0",
            "used": "0",
            "usage": 0.0
        }]
    });
    json_ok(RuoYi::ok_extra(info))
}

// ==================== 缓存监控 ====================
const CACHE_NAMES: &[&str] = &[
    "login_tokens",
    "sys_config",
    "sys_dict",
    "captcha_codes",
    "babeltele_stats",
];

pub async fn cache_info(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    let sessions = state.tokens.list().len() as i64;
    let configs = state.db.count("sys_config", "", &[]).unwrap_or(0);
    let dicts = state.db.count("sys_dict_type", "", &[]).unwrap_or(0);
    let captchas = state.captcha.keys().len() as i64;
    let babel = state.bus.stats();
    let info = json!({
        "info": {
            "redis_version": "ruoyi-inmemory/1.0",
            "redis_mode": "standalone(rust in-memory)",
            "tcp_port": 0,
            "connected_clients": sessions,
            "uptime_in_days": state.started_at.elapsed().as_secs() / 86400,
            "used_memory_human": format!("{} bytes (logical)", state.bus.history().len() * 512)
        },
        "dbSize": sessions + configs + dicts + captchas,
        "commandStats": [
            { "name": "login_tokens", "value": sessions },
            { "name": "sys_config", "value": configs },
            { "name": "sys_dict", "value": dicts },
            { "name": "captcha_codes", "value": captchas },
            { "name": "babeltele_messages", "value": babel.sent }
        ],
        "memoryInfo": {
            "used_memory": sessions + configs + dicts + captchas,
            "used_memory_human": format!("{} keys", sessions + configs + dicts + captchas)
        }
    });
    json_ok(RuoYi::ok_extra(info))
}

pub async fn cache_names(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    json_ok(RuoYi::ok_data(json!(CACHE_NAMES)))
}

pub async fn cache_keys(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cache_name): Path<String>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    let keys: Vec<String> = match cache_name.as_str() {
        "login_tokens" => state.tokens.keys(),
        "sys_config" => state
            .db
            .query_json(
                "SELECT config_key AS k FROM sys_config ORDER BY config_id",
                &[],
            )
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.get("k").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect(),
        "sys_dict" => state
            .db
            .query_json(
                "SELECT dict_type AS k FROM sys_dict_type ORDER BY dict_id",
                &[],
            )
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.get("k").and_then(|v| v.as_str()).map(|s| s.to_string()))
            .collect(),
        "captcha_codes" => state.captcha.keys(),
        "babeltele_stats" => vec!["summary".into()],
        _ => return Err(ApiError::bad_request(format!("未知缓存名称: {cache_name}"))),
    };
    json_ok(RuoYi::ok_data(json!(keys)))
}

pub async fn cache_value(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((cache_name, cache_key)): Path<(String, String)>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    let value: Value = match cache_name.as_str() {
        "login_tokens" => match state.tokens.get(&cache_key) {
            Some(s) => serde_json::to_value(s).unwrap_or(Value::Null),
            None => Value::Null,
        },
        "sys_config" => state
            .db
            .config_by_key(&cache_key)
            .ok()
            .flatten()
            .map(|v| json!(v))
            .unwrap_or(Value::Null),
        "sys_dict" => json!(state.db.dict_data_by_type(&cache_key).unwrap_or_default()),
        "captcha_codes" => json!(state.captcha.value(&cache_key).unwrap_or_default()),
        "babeltele_stats" => serde_json::to_value(state.bus.stats()).unwrap_or(Value::Null),
        _ => return Err(ApiError::bad_request(format!("未知缓存名称: {cache_name}"))),
    };
    json_ok(RuoYi::ok_extra(json!({
        "cacheName": cache_name,
        "cacheKey": cache_key,
        "cacheValue": value
    })))
}

pub async fn cache_clear_name(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(cache_name): Path<String>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    match cache_name.as_str() {
        "login_tokens" => {
            state.tokens.clear();
        }
        "captcha_codes" => state.captcha.clear(),
        _ => {}
    }
    json_ok(RuoYi::ok_msg("清理成功"))
}

pub async fn cache_clear_key(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path((cache_name, cache_key)): Path<(String, String)>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    match cache_name.as_str() {
        "login_tokens" => {
            state.tokens.remove(&cache_key);
        }
        "captcha_codes" => {
            state.captcha.remove(&cache_key);
        }
        _ => {}
    }
    json_ok(RuoYi::ok_msg("清理成功"))
}

pub async fn cache_clear_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "monitor:cache:list")?;
    state.tokens.clear();
    state.captcha.clear();
    json_ok(RuoYi::ok_msg("清理成功"))
}

#[allow(dead_code)]
fn _unused() -> Response {
    ().into_response()
}
