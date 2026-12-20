//! 全局资产拦截黑名单、系统工具清单、任务分类管理。

use axum::Json;
use axum::extract::{Extension, Path, State};
use ruoyi_core::response::RuoYi;
use ruoyi_core::time::now_string;
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};

// ==================== 资产拦截（全局黑名单） ====================

pub const ASSET_RULE_TYPES: &[&str] = &[
    "domain_fuzzy",
    "domain_exact",
    "ip",
    "cidr",
    "url",
    "keyword",
];

/// 从原始目标/URL 中提取小写主机名（IPv4 保留原样）。
pub fn target_host(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains("://") {
        ruoyi_domain::scope::extract_host(s)
            .unwrap_or_default()
            .to_lowercase()
    } else {
        ruoyi_domain::scope::normalize_host(s)
    }
}

fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    for p in parts {
        let n: u32 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        v = (v << 8) | n;
    }
    Some(v)
}

fn ipv4_in_cidr(host: &str, cidr: &str) -> bool {
    let Some((net, bits)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(bits) = bits.parse::<u32>() else {
        return false;
    };
    if bits > 32 {
        return false;
    }
    let (Some(h), Some(n)) = (parse_ipv4(host), parse_ipv4(net)) else {
        return false;
    };
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    (h & mask) == (n & mask)
}

/// 单条规则匹配：rule_type + pattern 对 host / url 是否命中。
pub fn rule_matches(rule_type: &str, pattern: &str, host: &str, url: &str) -> bool {
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    let h = host.to_lowercase();
    let u = url.to_lowercase();
    match rule_type {
        "domain_fuzzy" => {
            let bare = p.trim_start_matches('.');
            let suffix = format!(".{bare}");
            !h.is_empty() && (h == bare || h.ends_with(&suffix))
        }
        "domain_exact" => !h.is_empty() && h == p,
        "ip" => !h.is_empty() && h == p,
        "cidr" => ipv4_in_cidr(&h, &p),
        "url" => !u.is_empty() && u.contains(&p),
        "keyword" => (!h.is_empty() && h.contains(&p)) || (!u.is_empty() && u.contains(&p)),
        _ => false,
    }
}

/// 检查主机/URL 是否命中全局资产拦截黑名单；命中返回规则信息。
pub fn host_blocked(db: &ruoyi_store::db::Db, host: &str, url: &str) -> Option<Value> {
    let rows = db
        .query_json(
            "SELECT rule_id AS ruleId, rule_type AS ruleType, pattern, remark FROM biz_asset_intercept_rule WHERE enabled <> 0 ORDER BY rule_id",
            &[],
        )
        .ok()?;
    for r in rows {
        let rt = r["ruleType"].as_str().unwrap_or("");
        let pat = r["pattern"].as_str().unwrap_or("");
        if rule_matches(rt, pat, host, url) {
            return Some(json!({
                "ruleId": r["ruleId"],
                "ruleType": rt,
                "pattern": pat,
                "remark": r["remark"]
            }));
        }
    }
    None
}

/// URL 级别检查：提取主机后查黑名单。
pub fn url_blocked(db: &ruoyi_store::db::Db, url: &str) -> Option<Value> {
    let host = target_host(url);
    host_blocked(db, &host, url)
}

/// 规则命中后的可读原因。
pub fn blocked_reason(rule: &Value) -> String {
    format!(
        "命中资产拦截规则 {}「{}」{}",
        rule["ruleType"].as_str().unwrap_or(""),
        rule["pattern"].as_str().unwrap_or(""),
        rule["remark"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| format!("（{s}）"))
            .unwrap_or_default()
    )
}

pub async fn asset_intercept_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT rule_id AS ruleId, rule_type AS ruleType, pattern, remark, enabled, builtin, create_time AS createTime, update_time AS updateTime FROM biz_asset_intercept_rule ORDER BY builtin DESC, rule_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(o) = r.as_object_mut() {
                let en = o.get("enabled").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                let bi = o.get("builtin").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                o.insert("enabled".into(), json!(en));
                o.insert("builtin".into(), json!(bi));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn asset_intercept_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let rule_type = {
        let t = body_str(&body, "ruleType");
        if t.is_empty() {
            "domain_fuzzy".into()
        } else {
            t
        }
    };
    if !ASSET_RULE_TYPES.contains(&rule_type.as_str()) {
        return Err(ruoyi_core::response::ApiError::bad_request(format!(
            "不支持的规则类型: {rule_type}（可选 domain_fuzzy/domain_exact/ip/cidr/url/keyword）"
        )));
    }
    let pattern = body_str(&body, "pattern").trim().to_string();
    if pattern.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request(
            "pattern 不能为空",
        ));
    }
    let now = now_string();
    let id = state
        .db
        .insert(
            "biz_asset_intercept_rule",
            &[
                ("rule_type", json!(rule_type)),
                ("pattern", json!(pattern)),
                ("remark", json!(body_str(&body, "remark"))),
                (
                    "enabled",
                    json!(if body
                        .get("enabled")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true)
                    {
                        1
                    } else {
                        0
                    }),
                ),
                ("builtin", json!(0)),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "ruleId": id })))
}

pub async fn asset_intercept_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let rule_type = body_str(&body, "ruleType");
    if !rule_type.is_empty() && !ASSET_RULE_TYPES.contains(&rule_type.as_str()) {
        return Err(ruoyi_core::response::ApiError::bad_request(format!(
            "不支持的规则类型: {rule_type}"
        )));
    }
    let mut fields: Vec<(&str, Value)> = Vec::new();
    if !rule_type.is_empty() {
        fields.push(("rule_type", json!(rule_type)));
    }
    let pattern = body_str(&body, "pattern").trim().to_string();
    if !pattern.is_empty() {
        fields.push(("pattern", json!(pattern)));
    }
    if body.get("remark").is_some() {
        fields.push(("remark", json!(body_str(&body, "remark"))));
    }
    if let Some(en) = body.get("enabled").and_then(|v| v.as_bool()) {
        fields.push(("enabled", json!(if en { 1 } else { 0 })));
    }
    fields.push(("update_time", json!(now_string())));
    state
        .db
        .update(
            "biz_asset_intercept_rule",
            "rule_id",
            body_i64(&body, "ruleId"),
            &fields,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn asset_intercept_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let id_vec: Vec<i64> = parse_ids(&ids)
        .into_iter()
        .filter(|id| {
            state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_asset_intercept_rule WHERE rule_id = ? AND builtin = 1",
                    &[json!(id)],
                )
                .unwrap_or(0)
                == 0
        })
        .collect();
    if id_vec.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request(
            "内置规则不可删除（可停用）",
        ));
    }
    state
        .db
        .delete_ids("biz_asset_intercept_rule", "rule_id", &id_vec)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn asset_intercept_change_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    state
        .db
        .update(
            "biz_asset_intercept_rule",
            "rule_id",
            body_i64(&body, "ruleId"),
            &[
                ("enabled", json!(if enabled { 1 } else { 0 })),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("状态已更新"))
}

pub async fn asset_intercept_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let value = body_str(&body, "value");
    let host = target_host(&value);
    let url = if value.contains("://") {
        value.clone()
    } else {
        String::new()
    };
    let hit = host_blocked(&state.db, &host, &url);
    json_ok(RuoYi::ok_data(json!({
        "host": host,
        "blocked": hit.is_some(),
        "rule": hit,
        "reason": hit.as_ref().map(blocked_reason).unwrap_or_default()
    })))
}

// ==================== 系统工具清单（只读） ====================

pub async fn system_tools_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut specs = crate::agent_tools::domain_tool_specs();
    let rows = state
        .db
        .query_json(
            "SELECT tool, COUNT(*) AS calls FROM biz_tool_audit GROUP BY tool",
            &[],
        )
        .unwrap_or_default();
    let mut counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for r in rows {
        if let Some(name) = r["tool"].as_str() {
            counts.insert(name.to_string(), r["calls"].as_i64().unwrap_or(0));
        }
    }
    for s in specs.iter_mut() {
        if let Some(obj) = s.get_mut("function").and_then(|f| f.as_object_mut()) {
            let name = obj
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            obj.insert(
                "calls".into(),
                json!(counts.get(&name).copied().unwrap_or(0)),
            );
            obj.insert("system".into(), json!(true));
            obj.insert("enabled".into(), json!(true));
        }
    }
    let total = specs.len();
    json_ok(RuoYi::ok_data(json!({ "total": total, "tools": specs })))
}

// ==================== 任务分类管理 ====================

pub async fn task_category_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let name = body_str(&body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request("name 不能为空"));
    }
    let now = now_string();
    let id = state
        .db
        .insert(
            "biz_task_category",
            &[
                ("name", json!(name)),
                ("sort", json!(body_i64(&body, "sort"))),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now)),
                ("update_time", json!(now)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "categoryId": id })))
}

pub async fn task_category_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ruoyi_core::response::ApiError::bad_request("name 不能为空"));
    }
    let fields: Vec<(&str, Value)> = vec![
        ("name", json!(name)),
        ("sort", json!(body_i64(&body, "sort"))),
        ("remark", json!(body_str(&body, "remark"))),
        ("update_time", json!(now_string())),
    ];
    state
        .db
        .update(
            "biz_task_category",
            "category_id",
            body_i64(&body, "categoryId"),
            &fields,
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn task_category_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_task_category", "category_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}
