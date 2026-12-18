//! 平台化扩展接口（二）：技能包、MCP、自定义工具、通知、漏洞情报、知识库、任务模板/归档、
//! LLM 通道池、探索图谱/覆盖/前沿/活动流、评测自检、MFA/会话吊销/初始化。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok, mask_key};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use ruoyi_core::totp;
use ruoyi_domain::{
    Goal, Intent, ScopeEntry, Task, builtin_intel, judge_heuristic, validate_finding,
};
use ruoyi_harness::ModelProvider;
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;

fn page_limit(q: &HashMap<String, String>, default: i64, max: i64) -> i64 {
    q.get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(1, max)
}

// ==================== 技能包 ====================

pub async fn skill_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(c) = q.get("category") {
        if !c.trim().is_empty() {
            where_sql.push_str(" AND category = ?");
            params.push(json!(c.trim()));
        }
    }
    if let Some(k) = q.get("keyword") {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (name LIKE ? OR description LIKE ?)");
            params.push(json!(format!("%{}%", k.trim())));
            params.push(json!(format!("%{}%", k.trim())));
        }
    }
    let sql = format!(
        "SELECT skill_id AS skillId, name, category, description, content, enabled, create_time AS createTime, update_time AS updateTime FROM biz_skill WHERE {where_sql} ORDER BY skill_id"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn skill_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_skill",
            &[
                ("name", json!(name)),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "skillId": id })))
}

pub async fn skill_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .update(
            "biz_skill",
            "skill_id",
            body_i64(&body, "skillId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn skill_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .delete_ids("biz_skill", "skill_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/skill/match — 按意图文本做关键词路由，返回最匹配的技能包（top 3）
pub async fn skill_match(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let text = body_str(&body, "text").to_lowercase();
    if text.is_empty() {
        return Err(ApiError::bad_request("text 不能为空"));
    }
    let rows = state
        .db
        .query_json("SELECT skill_id AS skillId, name, category, description, content, enabled FROM biz_skill WHERE enabled = 1", &[])
        .map_err(db_err)?;
    let mut scored: Vec<(i64, Value)> = rows
        .into_iter()
        .map(|r| {
            let name = r["name"].as_str().unwrap_or("").to_lowercase();
            let desc = r["description"].as_str().unwrap_or("").to_lowercase();
            let content = r["content"].as_str().unwrap_or("").to_lowercase();
            let category = r["category"].as_str().unwrap_or("").to_lowercase();
            let mut score = 0i64;
            for token in name.split(['-', '_']).filter(|t| t.len() >= 2) {
                if text.contains(token) {
                    score += 6;
                }
            }
            // 中文关键词（2 字滑窗）命中
            let chars: Vec<char> = desc.chars().collect();
            for w in chars.windows(2) {
                let kw: String = w.iter().collect();
                if kw.chars().all(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) && text.contains(&kw)
                {
                    score += 2;
                }
            }
            for kw in [
                "越权",
                "注入",
                "小程序",
                "apk",
                "云",
                "域",
                "报告",
                "证据",
                "源码",
                "接口",
                "api",
                "web",
            ] {
                if text.contains(kw)
                    && (name.contains(kw)
                        || desc.contains(kw)
                        || content.contains(kw)
                        || category.contains(kw))
                {
                    score += 5;
                }
            }
            (score, r)
        })
        .filter(|(s, _)| *s > 0)
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0));
    let top: Vec<Value> = scored
        .into_iter()
        .take(3)
        .map(|(s, r)| json!({ "skill": r, "score": s }))
        .collect();
    let task_id = body_i64(&body, "taskId");
    for t in &top {
        if let Some(name) = t.pointer("/skill/name").and_then(|v| v.as_str()) {
            let _ = state.db.insert(
                "biz_skill_usage",
                &[
                    ("agent_key", json!(body_str(&body, "agentKey"))),
                    ("skill_name", json!(name)),
                    ("task_id", json!(task_id)),
                    ("calls", json!(1)),
                    ("last_used", json!(now_string())),
                ],
            );
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(top)))
}

// ==================== MCP ====================

/// 13 个内置 MCP 预设（对齐 Pojun 内置资产清单）
pub fn mcp_presets() -> Vec<Value> {
    let mk = |name: &str, transport: &str, command: &str, url: &str, desc: &str| json!({ "name": name, "transport": transport, "command": command, "url": url, "description": desc });
    vec![
        mk(
            "FOFA 资产测绘",
            "stdio",
            "npx -y fofa-mcp",
            "",
            "FOFA 语法检索与资产测绘（含 one-fox 通道）",
        ),
        mk(
            "Quake 360",
            "stdio",
            "npx -y quake-mcp",
            "",
            "360 Quake 网络空间测绘",
        ),
        mk(
            "Censys",
            "stdio",
            "npx -y censys-mcp",
            "",
            "Censys 资产与证书检索",
        ),
        mk(
            "ZoomEye",
            "stdio",
            "npx -y zoomeye-mcp",
            "",
            "知道创宇 ZoomEye 空间测绘",
        ),
        mk(
            "Playwright 浏览器",
            "stdio",
            "npx -y @playwright/mcp@latest",
            "",
            "浏览器自动化与页面取证",
        ),
        mk(
            "Chrome DevTools",
            "stdio",
            "npx -y chrome-devtools-mcp",
            "",
            "Chrome DevTools 协议调试",
        ),
        mk(
            "Burp Suite",
            "http",
            "",
            "http://127.0.0.1:9876/mcp",
            "Burp Suite MCP 扩展",
        ),
        mk(
            "Fetch 网页抓取",
            "stdio",
            "uvx mcp-server-fetch",
            "",
            "网页内容抓取与转 Markdown",
        ),
        mk(
            "Sequential Thinking",
            "stdio",
            "npx -y @modelcontextprotocol/server-sequential-thinking",
            "",
            "结构化分步推理",
        ),
        mk(
            "Memory 知识库",
            "stdio",
            "npx -y @modelcontextprotocol/server-memory",
            "",
            "知识图谱记忆",
        ),
        mk(
            "Filesystem",
            "stdio",
            "npx -y @modelcontextprotocol/server-filesystem /tmp",
            "",
            "受限文件系统访问",
        ),
        mk(
            "HexStrike 工具桥",
            "stdio",
            "hexstrike-mcp",
            "",
            "150+ 安全工具桥接",
        ),
        mk(
            "Context7 文档检索",
            "http",
            "",
            "https://mcp.context7.com/mcp",
            "开源库文档检索",
        ),
    ]
}

fn decode_mcp_row(mut r: Value) -> Value {
    if let Some(obj) = r.as_object_mut() {
        if let Some(Value::String(s)) = obj.get("tools").cloned() {
            obj.insert(
                "tools".into(),
                serde_json::from_str(&s).unwrap_or(json!([])),
            );
        }
        let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
        obj.insert("enabled".into(), json!(en));
    }
    r
}

const MCP_COLS: &str = "server_id AS serverId, name, transport, command, args, url, headers, enabled, status, last_check AS lastCheck, last_ok AS lastOk, last_error AS lastError, last_latency_ms AS lastLatencyMs, tool_count AS toolCount, cooldown_until AS cooldownUntil, tools, create_time AS createTime, update_time AS updateTime";

pub async fn mcp_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let rows = state
        .db
        .query_json(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server ORDER BY server_id"),
            &[],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(
        rows.into_iter().map(decode_mcp_row).collect(),
    )))
}

pub async fn mcp_presets_handler(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    json_ok(RuoYi::ok_data(Value::Array(mcp_presets())))
}

pub async fn mcp_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_mcp_server",
            &[
                ("name", json!(name)),
                (
                    "transport",
                    json!(if body_str(&body, "transport").is_empty() {
                        "stdio".into()
                    } else {
                        body_str(&body, "transport")
                    }),
                ),
                ("command", json!(body_str(&body, "command"))),
                ("args", json!(body_str(&body, "args"))),
                ("url", json!(body_str(&body, "url"))),
                ("headers", json!(body_str(&body, "headers"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("status", json!("configured")),
                ("tools", json!([])),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "serverId": id })))
}

pub async fn mcp_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .update(
            "biz_mcp_server",
            "server_id",
            body_i64(&body, "serverId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("transport", json!(body_str(&body, "transport"))),
                ("command", json!(body_str(&body, "command"))),
                ("args", json!(body_str(&body, "args"))),
                ("url", json!(body_str(&body, "url"))),
                ("headers", json!(body_str(&body, "headers"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn mcp_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .delete_ids("biz_mcp_server", "server_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/mcp/{id}/test — 探测 MCP 服务（http 走 JSON-RPC tools/list；stdio 标记 configured）
pub async fn mcp_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let Some(row) = state
        .db
        .query_one(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server WHERE server_id = ?"),
            &[json!(server_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("MCP 服务不存在"));
    };
    let transport = row["transport"].as_str().unwrap_or("stdio").to_string();
    let url = row["url"].as_str().unwrap_or("").to_string();
    let (status, tools, detail) = if transport == "http" && !url.is_empty() {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .build()
            .map_err(|e| ApiError::error(e.to_string()))?;
        let mut req = client
            .post(&url)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} }));
        if let Ok(Value::Object(map)) =
            serde_json::from_str::<Value>(row["headers"].as_str().unwrap_or("{}"))
        {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    req = req.header(k, s);
                }
            }
        }
        match req.send().await {
            Ok(resp) => {
                let status_code = resp.status().as_u16();
                match resp.json::<Value>().await {
                    Ok(v) => {
                        let tools = v
                            .pointer("/result/tools")
                            .and_then(|t| t.as_array())
                            .cloned()
                            .unwrap_or_default();
                        (
                            if status_code < 400 {
                                "ok".to_string()
                            } else {
                                "failed".to_string()
                            },
                            tools,
                            format!("HTTP {status_code}"),
                        )
                    }
                    Err(e) => ("failed".to_string(), vec![], format!("响应解析失败: {e}")),
                }
            }
            Err(e) => ("failed".to_string(), vec![], format!("请求失败: {e}")),
        }
    } else if transport == "stdio" {
        let cmd = row["command"].as_str().unwrap_or("");
        if cmd.trim().is_empty() {
            ("failed".to_string(), vec![], "缺少 command".to_string())
        } else {
            (
                "configured".to_string(),
                vec![],
                format!("stdio 服务已配置（{cmd}），需在具备该命令的运行环境执行"),
            )
        }
    } else {
        ("failed".to_string(), vec![], "缺少 url".to_string())
    };
    let now_str = now_string();
    let tool_count = tools.len() as i64;
    let cooldown = if status == "ok" {
        0
    } else {
        ruoyi_core::time::now_ts() + 600
    };
    state
        .db
        .update(
            "biz_mcp_server",
            "server_id",
            server_id,
            &[
                ("status", json!(status)),
                ("last_check", json!(now_str)),
                (
                    "last_ok",
                    json!(if status == "ok" {
                        now_str.clone()
                    } else {
                        String::new()
                    }),
                ),
                (
                    "last_error",
                    json!(if status == "ok" {
                        String::new()
                    } else {
                        detail.clone()
                    }),
                ),
                ("last_latency_ms", json!(0)),
                ("tool_count", json!(tool_count)),
                ("cooldown_until", json!(cooldown)),
                ("tools", json!(tools)),
                ("update_time", json!(now_str)),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "serverId": server_id, "status": status, "toolsCount": tools.len(), "detail": detail }),
    ))
}

pub async fn mcp_tools(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(server_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let row = state
        .db
        .query_one(
            &format!("SELECT {MCP_COLS} FROM biz_mcp_server WHERE server_id = ?"),
            &[json!(server_id)],
        )
        .map_err(db_err)?;
    match row {
        Some(r) => json_ok(RuoYi::ok_data(decode_mcp_row(r))),
        None => Err(ApiError::not_found("MCP 服务不存在")),
    }
}

// ==================== 自定义工具 ====================

pub async fn custom_tool_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:agent:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT tool_id AS toolId, name, description, kind, definition, enabled, create_time AS createTime, update_time AS updateTime FROM biz_custom_tool ORDER BY tool_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("definition").cloned() {
                    obj.insert(
                        "definition".into(),
                        serde_json::from_str(&s).unwrap_or(json!({})),
                    );
                }
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn custom_tool_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_custom_tool",
            &[
                ("name", json!(name)),
                ("description", json!(body_str(&body, "description"))),
                (
                    "kind",
                    json!(if body_str(&body, "kind").is_empty() {
                        "http".into()
                    } else {
                        body_str(&body, "kind")
                    }),
                ),
                (
                    "definition",
                    json!(body.get("definition").cloned().unwrap_or(json!({}))),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "toolId": id })))
}

pub async fn custom_tool_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .update(
            "biz_custom_tool",
            "tool_id",
            body_i64(&body, "toolId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("description", json!(body_str(&body, "description"))),
                ("kind", json!(body_str(&body, "kind"))),
                (
                    "definition",
                    json!(body.get("definition").cloned().unwrap_or(json!({}))),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn custom_tool_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    state
        .db
        .delete_ids("biz_custom_tool", "tool_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn custom_tool_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(tool_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:agent:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT kind, definition FROM biz_custom_tool WHERE tool_id = ?",
            &[json!(tool_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("自定义工具不存在"));
    };
    let def: Value = row["definition"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| row["definition"].clone());
    let kind = row["kind"].as_str().unwrap_or("http");
    if kind == "http" {
        let url = def["url"].as_str().unwrap_or("").to_string();
        if url.is_empty() {
            return Err(ApiError::bad_request("definition.url 不能为空"));
        }
        let method = def["method"].as_str().unwrap_or("GET").to_uppercase();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .build()
            .map_err(|e| ApiError::error(e.to_string()))?;
        let req = if method == "POST" {
            client.post(&url).json(&def["body"])
        } else {
            client.get(&url)
        };
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let text = resp.text().await.unwrap_or_default();
                json_ok(RuoYi::ok_data(
                    json!({ "ok": status < 400, "statusCode": status, "response": text.chars().take(500).collect::<String>() }),
                ))
            }
            Err(e) => json_ok(RuoYi::ok_data(
                json!({ "ok": false, "error": e.to_string() }),
            )),
        }
    } else {
        json_ok(RuoYi::ok_data(
            json!({ "ok": true, "note": "script 类型自定义工具需在宿主环境执行", "definition": def, "input": body }),
        ))
    }
}

// ==================== 通知渠道 ====================

pub async fn notify_channel_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT channel_id AS channelId, name, kind, config, enabled, min_interval_s AS minIntervalS, last_sent_at AS lastSentAt, create_time AS createTime FROM biz_notify_channel ORDER BY channel_id", &[])
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("config").cloned() {
                    let parsed: Value = serde_json::from_str(&s).unwrap_or(json!({}));
                    let plain = crate::secret::decrypt_json_secrets(&state.config, &parsed);
                    obj.insert("config".into(), crate::secret::mask_json_secrets(&plain));
                }
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn notify_channel_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let name = body_str(&body, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("name 不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "webhook".into() } else { k }
    };
    if !matches!(
        kind.as_str(),
        "webhook" | "feishu" | "dingtalk" | "wecom" | "email" | "telegram"
    ) {
        return Err(ApiError::bad_request(
            "kind 仅支持 webhook/feishu/dingtalk/wecom/email/telegram",
        ));
    }
    let id = state
        .db
        .insert(
            "biz_notify_channel",
            &[
                ("name", json!(name)),
                ("kind", json!(kind)),
                (
                    "config",
                    json!(
                        crate::secret::encrypt_json_secrets(
                            &state.config,
                            &body.get("config").cloned().unwrap_or(json!({}))
                        )
                        .to_string()
                    ),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                (
                    "min_interval_s",
                    json!(
                        body.get("minIntervalS")
                            .or_else(|| body.get("min_interval_s"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0)
                    ),
                ),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    crate::audit::record(
        &state,
        &user.user_name,
        "notify_channel_add",
        &id.to_string(),
        json!({ "name": name, "kind": kind }),
    );
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "channelId": id })))
}

pub async fn notify_channel_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_notify_channel",
            "channel_id",
            body_i64(&body, "channelId"),
            &[
                ("name", json!(body_str(&body, "name"))),
                ("kind", json!(body_str(&body, "kind"))),
                (
                    "config",
                    json!(
                        crate::secret::encrypt_json_secrets(
                            &state.config,
                            &body.get("config").cloned().unwrap_or(json!({}))
                        )
                        .to_string()
                    ),
                ),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                (
                    "min_interval_s",
                    json!(
                        body.get("minIntervalS")
                            .or_else(|| body.get("min_interval_s"))
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0)
                    ),
                ),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn notify_channel_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_notify_channel", "channel_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

async fn send_email_notify(config: &Value, title: &str, content: &str) -> (String, String) {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
    let host = config["smtpHost"].as_str().unwrap_or("").trim();
    let port = config["smtpPort"].as_u64().unwrap_or(587) as u16;
    let from = config["from"].as_str().unwrap_or("").trim();
    let to_raw = config["to"].as_str().unwrap_or("").trim();
    if host.is_empty() || from.is_empty() || to_raw.is_empty() {
        return (
            "queued".to_string(),
            "未配置 smtpHost/from/to，已入队".to_string(),
        );
    }
    let from_addr = match from.parse() {
        Ok(a) => a,
        Err(e) => return ("failed".to_string(), format!("发件人地址无效: {e}")),
    };
    let mut builder = Message::builder().from(from_addr).subject(title);
    for addr in to_raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        match addr.parse() {
            Ok(a) => builder = builder.to(a),
            Err(e) => return ("failed".to_string(), format!("收件人地址无效 {addr}: {e}")),
        }
    }
    let email = match builder
        .header(ContentType::TEXT_PLAIN)
        .body(content.to_string())
    {
        Ok(m) => m,
        Err(e) => return ("failed".to_string(), e.to_string()),
    };
    let use_tls = config["tls"].as_bool().unwrap_or(port == 587);
    let user = config["username"].as_str().unwrap_or("");
    let pass = config["password"].as_str().unwrap_or("");
    let transport = if use_tls {
        let mut b = match AsyncSmtpTransport::<Tokio1Executor>::relay(host) {
            Ok(b) => b.port(port),
            Err(e) => return ("failed".to_string(), format!("SMTP 配置错误: {e}")),
        };
        if !user.is_empty() {
            b = b.credentials(Credentials::new(user.to_string(), pass.to_string()));
        }
        b.build()
    } else {
        let mut b = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host).port(port);
        if !user.is_empty() {
            b = b.credentials(Credentials::new(user.to_string(), pass.to_string()));
        }
        b.build()
    };
    match transport.send(email).await {
        Ok(_) => ("sent".to_string(), format!("SMTP 已发送至 {to_raw}")),
        Err(e) => ("failed".to_string(), format!("SMTP 发送失败: {e}")),
    }
}

pub(crate) async fn send_notify(
    channel_kind: &str,
    config: &Value,
    title: &str,
    content: &str,
) -> (String, String) {
    if channel_kind == "email" {
        return send_email_notify(config, title, content).await;
    }
    let (url, payload) = if channel_kind == "telegram" {
        let token = config["botToken"].as_str().unwrap_or("");
        let chat_id = config["chatId"].as_str().unwrap_or("");
        if token.is_empty() || chat_id.is_empty() {
            return (
                "queued".to_string(),
                "未配置 telegram botToken/chatId，已入队".to_string(),
            );
        }
        let api_base = config["apiBase"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.telegram.org")
            .trim_end_matches('/');
        (
            format!("{api_base}/bot{token}/sendMessage"),
            json!({ "chat_id": chat_id, "text": format!("{title}\n{content}"), "disable_web_page_preview": true }),
        )
    } else {
        let url = config["url"].as_str().unwrap_or("");
        if url.is_empty() {
            return (
                "queued".to_string(),
                "未配置 webhook url，已入队".to_string(),
            );
        }
        let payload = match channel_kind {
            "dingtalk" | "wecom" => {
                json!({ "msgtype": "text", "text": { "content": format!("{title}\n{content}") } })
            }
            "feishu" => {
                json!({ "msg_type": "text", "content": { "text": format!("{title}\n{content}") } })
            }
            _ => json!({ "title": title, "content": content }),
        };
        (url.to_string(), payload)
    };
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => return ("failed".to_string(), e.to_string()),
    };
    match client.post(&url).json(&payload).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            if code < 400 {
                ("sent".to_string(), format!("HTTP {code}"))
            } else {
                ("failed".to_string(), format!("HTTP {code}"))
            }
        }
        Err(e) => ("failed".to_string(), e.to_string()),
    }
}

/// 引擎任务完成时向启用的通知渠道派发消息（best-effort）。
pub async fn dispatch_notifications(
    state: &AppState,
    task_id: i64,
    title: &str,
    content: &str,
) -> Result<usize, ApiError> {
    let rows = state
        .db
        .query_json("SELECT channel_id AS id, kind, config, min_interval_s AS minIntervalS, last_sent_at AS lastSentAt FROM biz_notify_channel WHERE enabled = 1", &[])
        .map_err(db_err)?;
    let mut sent = 0usize;
    for r in rows {
        let id = r["id"].as_i64().unwrap_or(0);
        let kind = r["kind"].as_str().unwrap_or("webhook");
        let cfg: Value = r["config"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
            .unwrap_or(json!({}));
        let min_interval = r["minIntervalS"].as_i64().unwrap_or(0);
        let last_sent = r["lastSentAt"].as_i64().unwrap_or(0);
        let now = ruoyi_core::time::now_ts();
        let (status, error) = if min_interval > 0 && last_sent > 0 && now - last_sent < min_interval
        {
            (
                "queued".to_string(),
                format!("渠道限流：最小间隔 {min_interval}s，已入队等待"),
            )
        } else {
            let res = send_notify(kind, &cfg, title, content).await;
            if res.0 == "sent" {
                let _ = state.db.execute(
                    "UPDATE biz_notify_channel SET last_sent_at = ? WHERE channel_id = ?",
                    &[json!(now), json!(id)],
                );
            }
            res
        };
        if status == "sent" {
            sent += 1;
        }
        let _ = state.db.insert(
            "biz_notify_delivery",
            &[
                ("channel_id", json!(id)),
                ("task_id", json!(task_id)),
                ("title", json!(title)),
                ("content", json!(content)),
                ("status", json!(status)),
                ("error", json!(error)),
                ("attempts", json!(0)),
                ("last_attempt_at", json!(now)),
                ("create_time", json!(now_string())),
            ],
        );
    }
    Ok(sent)
}

/// 后台重试队列中的通知投递：遵守渠道最小发送间隔与单条退避（30s × 重试次数），最多重试 5 次。
pub async fn retry_queued_notifications(state: &AppState) -> usize {
    let now = ruoyi_core::time::now_ts();
    let rows = state
        .db
        .query_json(
            "SELECT d.delivery_id AS id, d.channel_id AS cid, d.title, d.content, d.attempts AS attempts, d.last_attempt_at AS lastAttempt, c.kind, c.config, c.min_interval_s AS minIntervalS, c.last_sent_at AS lastSentAt FROM biz_notify_delivery d JOIN biz_notify_channel c ON c.channel_id = d.channel_id WHERE d.status = 'queued' AND d.attempts < 5 AND c.enabled = 1 ORDER BY d.delivery_id ASC LIMIT 20",
            &[],
        )
        .unwrap_or_default();
    let mut sent = 0usize;
    for r in rows {
        let id = r["id"].as_i64().unwrap_or(0);
        let min_interval = r["minIntervalS"].as_i64().unwrap_or(0);
        let last_sent = r["lastSentAt"].as_i64().unwrap_or(0);
        let attempts = r["attempts"].as_i64().unwrap_or(0);
        let last_attempt = r["lastAttempt"].as_i64().unwrap_or(0);
        if min_interval > 0 && last_sent > 0 && now - last_sent < min_interval {
            continue;
        }
        if attempts > 0 && last_attempt > 0 && now - last_attempt < 30 * attempts {
            continue;
        }
        let kind = r["kind"].as_str().unwrap_or("webhook");
        let cfg: Value = r["config"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
            .unwrap_or(json!({}));
        let title = r["title"].as_str().unwrap_or("");
        let content = r["content"].as_str().unwrap_or("");
        let (status, error) = send_notify(kind, &cfg, title, content).await;
        if status == "sent" {
            sent += 1;
            let _ = state.db.execute(
                "UPDATE biz_notify_channel SET last_sent_at = ? WHERE channel_id = ?",
                &[json!(now), json!(r["cid"])],
            );
        }
        let new_attempts = attempts + 1;
        let new_status = if status == "failed" && new_attempts >= 5 {
            "failed".to_string()
        } else {
            status.clone()
        };
        let _ = state.db.execute(
            "UPDATE biz_notify_delivery SET status = ?, error = ?, attempts = ?, last_attempt_at = ? WHERE delivery_id = ?",
            &[json!(new_status), json!(error), json!(new_attempts), json!(now), json!(id)],
        );
    }
    sent
}

pub async fn notify_channel_test(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(channel_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT kind, config FROM biz_notify_channel WHERE channel_id = ?",
            &[json!(channel_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("通知渠道不存在"));
    };
    let kind = row["kind"].as_str().unwrap_or("webhook");
    let cfg: Value = row["config"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
        .unwrap_or(json!({}));
    let (status, error) = send_notify(
        kind,
        &cfg,
        "ruoyi 通知渠道测试",
        "这是一条来自 ruoyi（若依）的测试消息。",
    )
    .await;
    let id = state
        .db
        .insert(
            "biz_notify_delivery",
            &[
                ("channel_id", json!(channel_id)),
                ("task_id", json!(0)),
                ("title", json!("通知渠道测试")),
                ("content", json!("这是一条来自 ruoyi（若依）的测试消息。")),
                ("status", json!(status)),
                ("error", json!(error)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(
        json!({ "deliveryId": id, "status": status, "detail": error }),
    ))
}

pub async fn notify_delivery_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let limit = page_limit(&q, 50, 200);
    let rows = state
        .db
        .query_json(
            "SELECT delivery_id AS deliveryId, channel_id AS channelId, task_id AS taskId, title, content, status, error, attempts, last_attempt_at AS lastAttemptAt, create_time AS createTime FROM biz_notify_delivery ORDER BY delivery_id DESC LIMIT ?",
            &[json!(limit)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn notify_delivery_retry(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(delivery_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT d.channel_id AS cid, d.task_id AS tid, d.title, d.content, c.kind, c.config FROM biz_notify_delivery d LEFT JOIN biz_notify_channel c ON c.channel_id = d.channel_id WHERE d.delivery_id = ?",
            &[json!(delivery_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("投递记录不存在"));
    };
    let kind = row["kind"].as_str().unwrap_or("webhook");
    let cfg: Value = row["config"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .map(|v| crate::secret::decrypt_json_secrets(&state.config, &v))
        .unwrap_or(json!({}));
    let title = row["title"].as_str().unwrap_or("");
    let content = row["content"].as_str().unwrap_or("");
    let (status, error) = send_notify(kind, &cfg, title, content).await;
    state
        .db
        .update(
            "biz_notify_delivery",
            "delivery_id",
            delivery_id,
            &[("status", json!(status)), ("error", json!(error))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "已重试",
        json!({ "deliveryId": delivery_id, "status": status, "detail": error }),
    ))
}

// ==================== 漏洞情报 ====================

pub async fn vulnintel_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(k) = q.get("keyword") {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (cve ILIKE ? OR title ILIKE ? OR summary ILIKE ?)");
            for _ in 0..3 {
                params.push(json!(format!("%{}%", k.trim())));
            }
        }
    }
    if let Some(s) = q.get("severity") {
        if !s.trim().is_empty() {
            where_sql.push_str(" AND severity = ?");
            params.push(json!(s.trim()));
        }
    }
    let sql = format!(
        "SELECT intel_id AS intelId, cve, title, severity, source, published, summary, poc_available AS pocAvailable, epss, ghsa, poc_url AS pocUrl, nuclei_template AS nucleiTemplate, create_time AS createTime FROM biz_vuln_intel WHERE {where_sql} ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 ELSE 2 END DESC, intel_id DESC"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let poc = obj
                    .get("pocAvailable")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    != 0;
                obj.insert("pocAvailable".into(), json!(poc));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

fn builtin_intel_values() -> Vec<Value> {
    builtin_intel()
        .into_iter()
        .map(|it| json!({ "cve": it.cve, "title": it.title, "severity": it.severity, "source": it.source, "published": it.published, "summary": it.summary, "pocAvailable": it.poc_available }))
        .collect()
}

/// 拉取并解析外部漏洞情报：NVD API 2.0 / CISA KEV / GitHub Advisory / 通用数组。
async fn fetch_external_intel(url: &str, source: &str) -> Result<Vec<Value>, ApiError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("ruoyi/1.0 (+vulnintel sync)")
        .build()
        .map_err(|e| ApiError::error(e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| ApiError::error(format!("拉取漏洞情报失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ApiError::error(format!(
            "情报源返回 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let v: Value = resp
        .json()
        .await
        .map_err(|e| ApiError::error(format!("情报源返回非 JSON: {e}")))?;
    let mut out: Vec<Value> = Vec::new();
    if let Some(arr) = v.get("vulnerabilities").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(cve) = item.get("cve") {
                // NVD API 2.0 结构
                let id = cve
                    .get("id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                if id.is_empty() {
                    continue;
                }
                let summary = cve
                    .get("descriptions")
                    .and_then(|d| d.as_array())
                    .and_then(|a| {
                        a.iter()
                            .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    })
                    .and_then(|x| x.get("value").and_then(|s| s.as_str()))
                    .unwrap_or("")
                    .to_string();
                let severity = cve
                    .pointer("/metrics/cvssMetricV31/0/cvssData/baseSeverity")
                    .or_else(|| cve.pointer("/metrics/cvssMetricV2/0/baseSeverity"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("medium")
                    .to_lowercase();
                let published = cve
                    .get("published")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .chars()
                    .take(10)
                    .collect::<String>();
                out.push(json!({ "cve": id, "title": summary.chars().take(80).collect::<String>(), "severity": severity, "source": "NVD", "published": published, "summary": summary, "pocAvailable": false }));
            } else if let Some(cve_id) = item.get("cveID").and_then(|x| x.as_str()) {
                // CISA KEV 结构
                out.push(json!({
                    "cve": cve_id,
                    "title": item.get("vulnerabilityName").and_then(|x| x.as_str()).unwrap_or(""),
                    "severity": "high",
                    "source": "CISA-KEV",
                    "published": item.get("dateAdded").and_then(|x| x.as_str()).unwrap_or(""),
                    "summary": item.get("shortDescription").and_then(|x| x.as_str()).unwrap_or(""),
                    "pocAvailable": true
                }));
            }
        }
    } else if let Some(arr) = v.as_array() {
        // GitHub Advisory 风格数组
        for item in arr {
            let id = item
                .get("cve_id")
                .and_then(|x| x.as_str())
                .or_else(|| item.get("ghsa_id").and_then(|x| x.as_str()))
                .unwrap_or("");
            if id.is_empty() {
                continue;
            }
            out.push(json!({
                "cve": id,
                "title": item.get("summary").and_then(|x| x.as_str()).unwrap_or(""),
                "severity": item.get("severity").and_then(|x| x.as_str()).unwrap_or("medium").to_lowercase(),
                "source": if source.is_empty() { "GHSA" } else { source },
                "published": item.get("published_at").and_then(|x| x.as_str()).unwrap_or("").chars().take(10).collect::<String>(),
                "summary": item.get("description").and_then(|x| x.as_str()).unwrap_or(""),
                "pocAvailable": false
            }));
        }
    }
    if out.is_empty() {
        return Err(ApiError::bad_request(
            "无法识别情报格式（支持 NVD API 2.0 / CISA KEV / GHSA 数组 / entries）",
        ));
    }
    Ok(out)
}

/// POST /business/vulnintel/sync — 导入/覆盖情报条目：
/// - `entries`：直接提供条目数组；`source: nvd|kev|ghsa` 或 `url`：从外部情报源拉取解析；都不传则补种内置样例。
pub async fn vulnintel_sync(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mut upserted = 0usize;
    let source = body_str(&body, "source").to_lowercase();
    let url = body_str(&body, "url");
    let entries: Vec<Value> = if let Some(arr) = body.get("entries").and_then(|v| v.as_array()) {
        if !arr.is_empty() {
            arr.clone()
        } else {
            builtin_intel_values()
        }
    } else if !url.is_empty() || matches!(source.as_str(), "nvd" | "kev" | "ghsa") {
        let fetch_url = if !url.is_empty() {
            url.clone()
        } else {
            match source.as_str() {
                "kev" => "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".to_string(),
                "ghsa" => "https://api.github.com/advisories?per_page=20".to_string(),
                _ => "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=20".to_string(),
            }
        };
        fetch_external_intel(&fetch_url, &source).await?
    } else {
        builtin_intel_values()
    };
    state
        .vulnintel_cancel
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut cancelled = false;
    for e in entries {
        if state
            .vulnintel_cancel
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            cancelled = true;
            break;
        }
        let cve = body_str(&e, "cve");
        if cve.is_empty() {
            continue;
        }
        let existing = state
            .db
            .query_one(
                "SELECT intel_id AS id FROM biz_vuln_intel WHERE cve = ?",
                &[json!(cve)],
            )
            .map_err(db_err)?;
        let cols = [
            ("title", json!(body_str(&e, "title"))),
            (
                "severity",
                json!(if body_str(&e, "severity").is_empty() {
                    "medium".into()
                } else {
                    body_str(&e, "severity")
                }),
            ),
            ("source", json!(body_str(&e, "source"))),
            ("published", json!(body_str(&e, "published"))),
            ("summary", json!(body_str(&e, "summary"))),
            (
                "poc_available",
                json!(
                    e.get("pocAvailable")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                ),
            ),
            (
                "epss",
                json!(e.get("epss").and_then(|v| v.as_f64()).unwrap_or(0.0)),
            ),
            ("ghsa", json!(body_str(&e, "ghsa"))),
            ("poc_url", json!(body_str(&e, "pocUrl"))),
            (
                "references_json",
                json!(e.get("references").cloned().unwrap_or(json!([]))),
            ),
            ("nuclei_template", json!(body_str(&e, "nucleiTemplate"))),
            ("version_start", json!(body_str(&e, "versionStart"))),
            ("version_end", json!(body_str(&e, "versionEnd"))),
            ("cpe", json!(body_str(&e, "cpe"))),
            (
                "cvss",
                json!(e.get("cvss").and_then(|v| v.as_f64()).unwrap_or(0.0)),
            ),
        ];
        if let Some(row) = existing {
            state
                .db
                .update(
                    "biz_vuln_intel",
                    "intel_id",
                    row["id"].as_i64().unwrap_or(0),
                    &cols,
                )
                .map_err(db_err)?;
        } else {
            let mut all: Vec<(&str, Value)> = vec![("cve", json!(cve))];
            all.extend_from_slice(&cols);
            all.push(("create_time", json!(now_string())));
            state.db.insert("biz_vuln_intel", &all).map_err(db_err)?;
        }
        upserted += 1;
    }
    let total = state.db.count("biz_vuln_intel", "", &[]).map_err(db_err)?;
    // 记录同步水位（source / url / 数量 / 错误）
    let state_source = if source.is_empty() {
        if url.is_empty() {
            "builtin".to_string()
        } else {
            "custom-url".to_string()
        }
    } else {
        source.clone()
    };
    let now = now_string();
    let exists = state
        .db
        .query_one(
            "SELECT source FROM biz_vuln_sync_state WHERE source = ?",
            &[json!(state_source)],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        let _ = state.db.execute(
            "UPDATE biz_vuln_sync_state SET last_sync = ?, last_url = ?, last_count = ?, last_error = '' WHERE source = ?",
            &[json!(now), json!(url), json!(upserted as i64), json!(state_source)],
        );
    } else {
        let _ = state.db.insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!(state_source)),
                ("last_sync", json!(now)),
                ("last_url", json!(url)),
                ("last_count", json!(upserted as i64)),
                ("last_error", json!("")),
            ],
        );
    }
    json_ok(RuoYi::ok_msg_data(
        &format!(
            "情报同步{}，写入/更新 {upserted} 条",
            if cancelled { "已取消" } else { "完成" }
        ),
        json!({ "upserted": upserted, "total": total, "source": state_source, "cancelled": cancelled }),
    ))
}

// ==================== 知识库 ====================

pub async fn knowledge_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND (task_id IS NULL OR task_id = ?)");
        params.push(json!(t));
    }
    let kw = q.get("keyword").or_else(|| q.get("q"));
    if let Some(k) = kw {
        if !k.trim().is_empty() {
            where_sql.push_str(" AND (title LIKE ? OR content LIKE ? OR tags LIKE ?)");
            for _ in 0..3 {
                params.push(json!(format!("%{}%", k.trim())));
            }
        }
    }
    let sql = format!(
        "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, content, tags, source, create_time AS createTime, update_time AS updateTime FROM biz_knowledge WHERE {where_sql} ORDER BY knowledge_id DESC LIMIT 200"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    if let Some(k) = kw {
        if !k.trim().is_empty() {
            let _ = state.db.insert(
                "biz_kb_retrieval_log",
                &[
                    ("query", json!(k.trim())),
                    ("hits", json!(rows.len() as i64)),
                    ("create_time", json!(now_string())),
                ],
            );
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn knowledge_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let title = body_str(&body, "title");
    if title.is_empty() {
        return Err(ApiError::bad_request("title 不能为空"));
    }
    let task_id = body.get("taskId").and_then(|v| v.as_i64());
    let id = state
        .db
        .insert(
            "biz_knowledge",
            &[
                (
                    "task_id",
                    match task_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                ("title", json!(title)),
                ("content", json!(body_str(&body, "content"))),
                ("tags", json!(body_str(&body, "tags"))),
                (
                    "source",
                    json!(if body_str(&body, "source").is_empty() {
                        user.user_name.clone()
                    } else {
                        body_str(&body, "source")
                    }),
                ),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "knowledgeId": id })))
}

pub async fn knowledge_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_knowledge",
            "knowledge_id",
            body_i64(&body, "knowledgeId"),
            &[
                ("title", json!(body_str(&body, "title"))),
                ("content", json!(body_str(&body, "content"))),
                ("tags", json!(body_str(&body, "tags"))),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn knowledge_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_knowledge", "knowledge_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== 任务模板 / 归档 ====================

pub async fn task_template_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT template_id AS templateId, template_name AS templateName, category, description, goal_template AS goalTemplate, target_template AS targetTemplate, mode, babel_tier AS babelTier, playbook, builtin, create_time AS createTime FROM biz_task_template ORDER BY template_id",
            &[],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("playbook").cloned() {
                    obj.insert(
                        "playbook".into(),
                        serde_json::from_str(&s).unwrap_or(json!([])),
                    );
                }
                let b = obj.get("builtin").and_then(|v| v.as_i64()).unwrap_or(0) != 0;
                obj.insert("builtin".into(), json!(b));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn task_template_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let name = body_str(&body, "templateName");
    if name.is_empty() {
        return Err(ApiError::bad_request("templateName 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_task_template",
            &[
                ("template_name", json!(name)),
                ("category", json!(body_str(&body, "category"))),
                ("description", json!(body_str(&body, "description"))),
                ("goal_template", json!(body_str(&body, "goalTemplate"))),
                ("target_template", json!(body_str(&body, "targetTemplate"))),
                (
                    "mode",
                    json!(if body_str(&body, "mode").is_empty() {
                        "mock".into()
                    } else {
                        body_str(&body, "mode")
                    }),
                ),
                (
                    "babel_tier",
                    json!(if body_str(&body, "babelTier").is_empty() {
                        "BT-L2".into()
                    } else {
                        body_str(&body, "babelTier")
                    }),
                ),
                (
                    "playbook",
                    json!(body.get("playbook").cloned().unwrap_or(json!([]))),
                ),
                ("builtin", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "templateId": id })))
}

pub async fn task_template_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:remove")?;
    state
        .db
        .delete_ids("biz_task_template", "template_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/task/from-template — 套用 Playbook 模板建任务（阶段即初始意图）
pub async fn task_from_template(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let template_id = body_i64(&body, "templateId");
    let Some(tpl) = state
        .db
        .query_one(
            "SELECT template_name AS n, category AS c, description AS d, goal_template AS g, target_template AS t, mode, babel_tier AS bt, playbook FROM biz_task_template WHERE template_id = ?",
            &[json!(template_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("任务模板不存在"));
    };
    let target = {
        let t = body_str(&body, "target");
        if t.is_empty() {
            tpl["t"]
                .as_str()
                .unwrap_or("http://127.0.0.1:8080")
                .to_string()
        } else {
            t
        }
    };
    let goal = {
        let g = body_str(&body, "goal");
        if g.is_empty() {
            tpl["g"].as_str().unwrap_or("").to_string()
        } else {
            g
        }
    };
    let task_name = {
        let n = body_str(&body, "taskName");
        if n.is_empty() {
            format!(
                "{} - {}",
                tpl["n"].as_str().unwrap_or("Playbook"),
                now_string()
            )
        } else {
            n
        }
    };
    let mode = {
        let m = body_str(&body, "mode");
        if m.is_empty() {
            tpl["mode"].as_str().unwrap_or("mock").to_string()
        } else {
            m
        }
    };
    let dept_id = state
        .db
        .query_i64(
            "SELECT COALESCE(dept_id,0) FROM sys_user WHERE user_name = ?",
            &[json!(user.user_name)],
        )
        .unwrap_or(0);
    let task = Task {
        task_name,
        target: target.clone(),
        goal: goal.clone(),
        status: "pending".into(),
        mode,
        category: tpl["c"].as_str().unwrap_or("默认").to_string(),
        babel_tier: tpl["bt"].as_str().unwrap_or("BT-L2").to_string(),
        ..Default::default()
    };
    let task_id = state
        .db
        .create_task(&task, &user.user_name)
        .map_err(db_err)?;
    let _ = state.db.execute(
        "UPDATE biz_task SET dept_id = ? WHERE task_id = ?",
        &[json!(dept_id), json!(task_id)],
    );
    state
        .db
        .create_goal(&Goal {
            task_id,
            title: format!("完成 Playbook「{}」目标", tpl["n"].as_str().unwrap_or("")),
            acceptance: "达成各阶段意图并取得 L3 证据（高危及以上）".into(),
            status: "pending".into(),
            sort: 1,
            ..Default::default()
        })
        .map_err(db_err)?;
    let scope_type = if target.starts_with("http://") || target.starts_with("https://") {
        "url"
    } else if target.contains('/') {
        "cidr"
    } else if target.matches('.').count() == 3
        && target.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        "host"
    } else {
        "domain"
    };
    if let Ok(normalized) = ruoyi_domain::validate_scope_entry(&target, scope_type) {
        state
            .db
            .create_scope(&ScopeEntry {
                task_id,
                target: normalized,
                scope_type: scope_type.into(),
                state: "approved".into(),
                source: "manual".into(),
                remark: format!("由模板 #{} 创建时登记", template_id),
                create_by: user.user_name.clone(),
                ..Default::default()
            })
            .map_err(db_err)?;
    }
    let playbook: Vec<String> = tpl["playbook"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    for step in &playbook {
        state
            .db
            .create_intent(&Intent {
                task_id,
                summary: step.clone(),
                state: "open".into(),
                worker: String::new(),
                ..Default::default()
            })
            .map_err(db_err)?;
    }
    crate::engine::record_activity(
        &state,
        task_id,
        "task_from_template",
        &user.user_name,
        &format!(
            "套用模板「{}」创建任务，预置 {} 个阶段意图",
            tpl["n"].as_str().unwrap_or(""),
            playbook.len()
        ),
        json!({"templateId": template_id}),
    );
    json_ok(RuoYi::ok_msg_data(
        "任务已创建（已预置 Playbook 阶段意图）",
        json!({ "taskId": task_id, "intents": playbook.len() }),
    ))
}

pub async fn task_archive(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.engine.get(task_id).is_some() {
        return Err(ApiError::warn("任务引擎正在运行，无法归档"));
    }
    state
        .db
        .execute(
            "UPDATE biz_task SET archived = 1, archive_time = ?, update_time = ? WHERE task_id = ?",
            &[json!(now_string()), json!(now_string()), json!(task_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("任务已归档"))
}

pub async fn task_restore(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .execute("UPDATE biz_task SET archived = 0, archive_time = '', update_time = ? WHERE task_id = ?", &[json!(now_string()), json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("任务已恢复"))
}

pub async fn task_archives(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT task_id AS taskId, task_name AS taskName, target, status, mode, category, babel_tier AS babelTier, finding_count AS findingCount, archive_time AS archiveTime, create_time AS createTime FROM biz_task WHERE archived = 1 ORDER BY archive_time DESC",
            &[],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== LLM 通道池 ====================

pub async fn llm_pool_status(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    json_ok(RuoYi::ok_data(crate::llm::pool_status(&state)?))
}

pub async fn llm_pool_reset(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    state.llm_pool.reset();
    let _ = state.db.execute(
        "UPDATE biz_llm_profile SET fail_count = 0, cooldown_until = 0",
        &[],
    );
    json_ok(RuoYi::ok_msg("通道池运行态已重置（熔断/轮询游标清零）"))
}

pub async fn llm_records(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let limit = page_limit(&q, 50, 200);
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    if let Some(a) = q.get("agent") {
        if !a.trim().is_empty() {
            where_sql.push_str(" AND agent = ?");
            params.push(json!(a.trim()));
        }
    }
    let raw = q
        .get("raw")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let raw_cols = if raw {
        ", request_json AS requestJson, response_json AS responseJson"
    } else {
        ""
    };
    let sql = format!(
        "SELECT call_id AS callId, task_id AS taskId, agent, role, profile_id AS profileId, profile_name AS profileName, model, status, error, prompt_tokens AS promptTokens, completion_tokens AS completionTokens, total_tokens AS totalTokens, latency_ms AS latencyMs, cost_usd AS costUsd{raw_cols}, create_time AS createTime FROM biz_llm_call WHERE {where_sql} ORDER BY call_id DESC LIMIT ?"
    );
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn llm_quota_refresh(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let n = state
        .db
        .execute("UPDATE biz_llm_profile SET quota_used = 0", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg(&format!("已重置 {n} 个通道的已用配额")))
}

pub async fn llm_test(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let profiles = crate::llm::load_pool(&state)?;
    if profiles.is_empty() {
        return Err(ApiError::warn("未配置可用的 LLM 通道"));
    }
    let target = if let Some(pid) = body.get("profileId").and_then(|v| v.as_i64()) {
        profiles
            .into_iter()
            .find(|p| p.profile_id == pid)
            .ok_or_else(|| ApiError::not_found("LLM 通道不存在"))?
    } else {
        profiles.into_iter().next().unwrap()
    };
    if target.base_url.trim().is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": true, "mock": true, "detail": "Mock 通道（离线确定性模型），无需网络" }),
        ));
    }
    let provider =
        ruoyi_harness::OpenAiCompatProvider::new(&target.base_url, &target.api_key, &target.model);
    let req = ruoyi_harness::ModelRequest {
        model: target.model.clone(),
        system: "You are a connectivity probe. Reply with OK only.".into(),
        messages: vec![ruoyi_harness::TranscriptMessage::user("ping")],
        tools: vec![],
    };
    match provider.complete(req).await {
        Ok(resp) => json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": true, "mock": false, "reply": resp.content.chars().take(120).collect::<String>(), "usage": resp.usage }),
        )),
        Err(e) => json_ok(RuoYi::ok_data(
            json!({ "profileId": target.profile_id, "ok": false, "error": e }),
        )),
    }
}

// ==================== 探索图谱 / 覆盖 / 前沿 / 活动 ====================

pub async fn graph_exploration(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or_else(|| ApiError::bad_request("缺少 taskId"))?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let mut nodes = vec![json!({ "id": "root", "kind": "root", "label": "任务目标" })];
    let mut edges = Vec::new();
    for it in &intents {
        nodes.push(json!({ "id": format!("intent-{}", it.intent_id), "kind": "intent", "label": it.summary, "state": it.state, "tokens": it.tokens, "worker": it.worker }));
        if it.parents.is_empty() {
            edges.push(json!({ "from": "root", "to": format!("intent-{}", it.intent_id), "relation": "spawns" }));
        } else {
            for p in &it.parents {
                edges.push(json!({ "from": format!("intent-{p}"), "to": format!("intent-{}", it.intent_id), "relation": "derives" }));
            }
        }
    }
    let done_intent = intents
        .iter()
        .find(|i| i.state == "done")
        .map(|i| format!("intent-{}", i.intent_id))
        .unwrap_or_else(|| "root".into());
    for f in &findings {
        nodes.push(json!({ "id": format!("finding-{}", f.finding_id), "kind": "finding", "label": f.title, "severity": f.severity, "evidenceLevel": f.evidence_level }));
        edges.push(json!({ "from": done_intent, "to": format!("finding-{}", f.finding_id), "relation": "yields" }));
    }
    // 合并持久化探索图（双图节点/边/锚点）
    let persisted = crate::context::graph_json(&state, task_id);
    let g_nodes = persisted["nodes"].as_array().cloned().unwrap_or_default();
    let g_edges = persisted["edges"].as_array().cloned().unwrap_or_default();
    for n in &g_nodes {
        nodes.push(json!({
            "id": format!("g-{}", n["nodeId"].as_i64().unwrap_or(0)),
            "kind": n["kind"],
            "label": n["label"],
            "anchorAssetId": n["anchorAssetId"],
            "props": n["props"]
        }));
    }
    let node_id_map: std::collections::HashMap<i64, String> = g_nodes
        .iter()
        .map(|n| {
            (
                n["nodeId"].as_i64().unwrap_or(0),
                format!("g-{}", n["nodeId"].as_i64().unwrap_or(0)),
            )
        })
        .collect();
    for e in &g_edges {
        let src = node_id_map
            .get(&e["srcId"].as_i64().unwrap_or(0))
            .cloned()
            .unwrap_or_else(|| "root".into());
        let dst = node_id_map
            .get(&e["dstId"].as_i64().unwrap_or(0))
            .cloned()
            .unwrap_or_else(|| "root".into());
        edges.push(json!({ "from": src, "to": dst, "relation": e["kind"] }));
    }
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "nodes": nodes,
        "edges": edges,
        "anchors": persisted["anchors"],
        "graphNodes": g_nodes,
        "graphEdges": g_edges
    })))
}

pub async fn task_coverage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let mut matrix = Vec::new();
    let mut covered_assets = 0;
    for a in &assets {
        let covering: Vec<i64> = intents
            .iter()
            .filter(|i| i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id))
            .map(|i| i.intent_id)
            .collect();
        let done: Vec<i64> = intents
            .iter()
            .filter(|i| {
                (i.asset_ids.is_empty() || i.asset_ids.contains(&a.asset_id)) && i.state == "done"
            })
            .map(|i| i.intent_id)
            .collect();
        let finding_count = findings.iter().filter(|f| f.asset_id == a.asset_id).count();
        let covered = !done.is_empty();
        if covered {
            covered_assets += 1;
        }
        matrix.push(json!({
            "assetId": a.asset_id,
            "host": a.host,
            "port": a.port,
            "status": a.status,
            "inScope": a.in_scope,
            "covered": covered,
            "intents": covering,
            "doneIntents": done,
            "findings": finding_count
        }));
    }
    let total = assets.len().max(1);
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "assetTotal": assets.len(),
        "coveredAssets": covered_assets,
        "coverageRatio": ((covered_assets as f64 / total as f64) * 1000.0).round() / 1000.0,
        "matrix": matrix
    })))
}

pub async fn task_frontier(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let intents = state.db.list_intents(task_id, None).map_err(db_err)?;
    let open: Vec<&Intent> = intents
        .iter()
        .filter(|i| i.state == "open" || i.state == "pending")
        .collect();
    let assets = state.db.list_assets_by_task(task_id).map_err(db_err)?;
    let findings = state.db.list_findings_by_task(task_id).map_err(db_err)?;
    let tested: Vec<i64> = findings.iter().map(|f| f.asset_id).collect();
    let untested: Vec<Value> = assets.iter().filter(|a| !tested.contains(&a.asset_id)).map(|a| json!({ "assetId": a.asset_id, "host": a.host, "port": a.port, "status": a.status })).collect();
    json_ok(RuoYi::ok_data(json!({
        "taskId": task_id,
        "openIntents": open,
        "untestedAssets": untested,
        "frontierSize": open.len() + untested.len()
    })))
}

pub async fn activity_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let since = q
        .get("since")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = page_limit(&q, 100, 500);
    let rows = state
        .db
        .query_json(
            "SELECT activity_id AS activityId, task_id AS taskId, seq, kind, actor, message, payload, create_time AS createTime FROM biz_activity WHERE task_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?",
            &[json!(task_id), json!(since), json!(limit)],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                if let Some(Value::String(s)) = obj.get("payload").cloned() {
                    obj.insert(
                        "payload".into(),
                        serde_json::from_str(&s).unwrap_or(json!({})),
                    );
                }
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== 评测与质量回归自检 ====================

pub async fn eval_scenarios(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let scenarios = [
        (
            "scope_authorization",
            "授权谓词：approved 且 source≠auto 才放行，pending/auto 拒绝",
        ),
        (
            "scope_validation",
            "范围校验：拒绝公共后缀、通配符与过宽网段",
        ),
        (
            "evidence_gate",
            "证据门槛：high/critical 需 L3，L1 不可登记漏洞",
        ),
        (
            "intercept_rules",
            "拦截规则：通配匹配与 block > ask > log 优先级",
        ),
        (
            "intercept_judge",
            "启发式安全裁判：破坏性命令 block，写操作 ask",
        ),
        (
            "babeltele_compile",
            "BabelTele 编译：硬数据保真 1.0 + 压缩 + 三层审计通过",
        ),
        (
            "babeltele_agent_guard",
            "Agent 通道护栏：纯中文自然语言散文拒收",
        ),
        (
            "babeltele_report_exempt",
            "报告通道豁免：中文自然语言通过、英文拒收",
        ),
        (
            "harness_gdr_ccs",
            "Harness EDG + GDR/CCS：3 次替换、节省 Token > 50%",
        ),
        (
            "goal_gate",
            "目标闸门：L2 证据不满足越权目标，L3+high 才达成",
        ),
    ];
    let list: Vec<Value> = scenarios
        .iter()
        .map(|(n, d)| json!({ "name": n, "description": d }))
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "total": list.len(), "scenarios": list }),
    ))
}

/// POST /business/eval/run — 确定性自检（不依赖外部模型/网络）
pub async fn eval_run(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut results: Vec<Value> = Vec::new();
    let mut check = |name: &str, passed: bool, detail: String| {
        results.push(json!({ "name": name, "passed": passed, "detail": detail }));
    };

    // 1 scope_authorization
    let ok1 = ruoyi_domain::is_authorized("approved", "manual")
        && !ruoyi_domain::is_authorized("approved", "auto")
        && !ruoyi_domain::is_authorized("pending", "agent");
    check(
        "scope_authorization",
        ok1,
        "approved+manual=true, approved+auto=false, pending+agent=false".into(),
    );

    // 2 scope_validation
    let ok2 = ruoyi_domain::validate_scope_entry("example.com", "domain").is_ok()
        && ruoyi_domain::validate_scope_entry("com.cn", "domain").is_err()
        && ruoyi_domain::validate_scope_entry("10.0.0.0/8", "cidr").is_err();
    check(
        "scope_validation",
        ok2,
        "example.com ok; com.cn / 10.0.0.0/8 rejected".into(),
    );

    // 3 evidence gate
    let ok3 = validate_finding("high", "L2").is_err()
        && validate_finding("high", "L3").is_ok()
        && validate_finding("low", "L1").is_err();
    check("evidence_gate", ok3, "high needs L3, L1 rejected".into());

    // 4 intercept rules
    let rules = state.db.list_rules(None).unwrap_or_default();
    let d_block = ruoyi_domain::check_command(&rules, None, "rm -rf / --no-preserve-root");
    let d_allow = ruoyi_domain::check_command(&rules, None, "curl -s http://127.0.0.1:8080/health");
    check(
        "intercept_rules",
        d_block.action == "block" && d_allow.action == "allow",
        format!("rm -rf / => {}, curl => {}", d_block.action, d_allow.action),
    );

    // 5 judge
    let ok5 = judge_heuristic("command", "rm -rf /").action == "block"
        && judge_heuristic("command", "DELETE FROM users").action == "ask";
    check(
        "intercept_judge",
        ok5,
        "destructive => block, write => ask".into(),
    );

    // 6 babeltele compile
    let ch = ruoyi_babeltele::BabelChannel::default();
    let src = "请对 http://10.0.0.1:8080/api/users?userId=7 进行未授权访问测试，目标是读取其他用户的密码，并且不要修改任何业务数据。";
    let env = ch.seal_agent("eval-1", "planner", "worker", src, None);
    let (ok6, detail6) = match &env {
        Ok(e) => {
            let m = e.metadata();
            (
                m.source_tokens > m.encoded_tokens
                    && ruoyi_babeltele::AuditGateway::audit(e).passed,
                format!(
                    "tokens {} -> {}, anchors {}",
                    m.source_tokens,
                    m.encoded_tokens,
                    m.anchors.len()
                ),
            )
        }
        Err(e) => (false, format!("seal failed: {e}")),
    };
    check("babeltele_compile", ok6, detail6);

    // 7 agent channel rejects plain Chinese prose
    let plain = "我们已经完成了对目标系统的初步检查，目前没有发现明显的高危漏洞，建议继续深入测试其他接口。";
    let forged = ruoyi_babeltele::BabelEnvelope::new(
        "agent/message",
        "eval-forged",
        ruoyi_babeltele::BtMetadata {
            content_encoding: ruoyi_babeltele::CONTENT_ENCODING.into(),
            bt_tier: "BT-L2".into(),
            compressor_model: "none".into(),
            source_sha256: ruoyi_core::crypto::sha256_hex(plain.as_bytes()),
            source_tokens: 100,
            encoded_tokens: 100,
            anchors: vec![],
            natural_language_exempt: None,
            channel: "agent".into(),
            from: "worker".into(),
            to: "planner".into(),
        },
        plain,
    );
    let audit_forged = ruoyi_babeltele::AuditGateway::audit(&forged);
    check(
        "babeltele_agent_guard",
        !audit_forged.passed && !audit_forged.tier3_guardrail.passed,
        audit_forged.tier3_guardrail.detail,
    );

    // 8 report exemption
    let report_text =
        "## 测试报告\n本次授权测试共确认 2 个高危漏洞，证据等级 L3，修复建议为增加资源归属校验。";
    let ok_report = ch
        .seal_report("eval-r1", "reporter", "user", report_text)
        .is_ok();
    let bad_report = ch
        .seal_report("eval-r2", "reporter", "user", "ok done")
        .is_err();
    check(
        "babeltele_report_exempt",
        ok_report && bad_report,
        "Chinese report accepted; non-Chinese rejected".into(),
    );

    // 9 harness GDR/CCS
    let workdir = state.config.data_dir.join("eval-harness");
    let opts = ruoyi_harness::RunOptions::new(0, "eval 越权测试", &workdir)
        .with_tier(ruoyi_babeltele::Tier::L2);
    let provider = ruoyi_harness::MockProvider::default_pentest_script();
    let executor = ruoyi_harness::MockBashExecutor::new();
    let (ok9, detail9) = match ruoyi_harness::HarnessRuntime::run(&provider, &executor, &opts).await
    {
        Ok(rep) => (
            rep.ledger.fast_substitutions == 3
                && rep.certificates.len() == 3
                && rep.ledger.saving_ratio() > 0.5,
            format!(
                "slow={} fast={} saved={} ratio={:.2}",
                rep.ledger.slow_model_calls,
                rep.ledger.fast_substitutions,
                rep.ledger.saved_tokens,
                rep.ledger.saving_ratio()
            ),
        ),
        Err(e) => (false, format!("harness run failed: {e}")),
    };
    check("harness_gdr_ccs", ok9, detail9);

    // 10 goal gate
    let goals = vec![Goal {
        goal_id: 1,
        title: "验证用户查询接口是否存在水平越权".into(),
        ..Default::default()
    }];
    let low = vec![ruoyi_domain::Finding {
        severity: "high".into(),
        evidence_level: "L2".into(),
        status: "confirmed".into(),
        ..Default::default()
    }];
    let high = vec![ruoyi_domain::Finding {
        severity: "high".into(),
        evidence_level: "L3".into(),
        status: "confirmed".into(),
        ..Default::default()
    }];
    let g_low = ruoyi_domain::evaluate_goal_gate(&goals, &low, &[], 1);
    let g_high = ruoyi_domain::evaluate_goal_gate(&goals, &high, &[], 1);
    check(
        "goal_gate",
        !g_low[0].met && g_high[0].met,
        format!("L2 => {}, L3 => {}", g_low[0].met, g_high[0].met),
    );

    let passed = results
        .iter()
        .filter(|r| r["passed"].as_bool().unwrap_or(false))
        .count();
    let total = results.len();
    json_ok(RuoYi::ok_data(
        json!({ "passed": passed, "total": total, "allPassed": passed == total, "results": results }),
    ))
}

// ==================== MFA / 会话吊销 / 首次初始化 ====================

pub async fn mfa_status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s, mfa_enabled AS e FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let enabled = row["e"].as_i64().unwrap_or(0) != 0;
    let configured = !row["s"].as_str().unwrap_or("").is_empty();
    json_ok(RuoYi::ok_data(
        json!({ "enabled": enabled, "configured": configured, "userId": user.user_id }),
    ))
}

pub async fn mfa_setup(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let secret = totp::generate_secret();
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_secret", json!(secret)), ("mfa_enabled", json!(0))],
        )
        .map_err(db_err)?;
    let url = totp::otpauth_url("ruoyi", &user.user_name, &secret);
    json_ok(RuoYi::ok_data(
        json!({ "secret": secret, "otpauthUrl": url, "note": "请用验证器扫码/录入后调用 /business/mfa/enable 并提交 6 位验证码" }),
    ))
}

pub async fn mfa_enable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let code = body_str(&body, "code");
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    let secret = row["s"].as_str().unwrap_or("").to_string();
    if secret.is_empty() {
        return Err(ApiError::bad_request(
            "请先调用 /business/mfa/setup 生成密钥",
        ));
    }
    if !totp::verify_totp(&secret, &code) {
        return Err(ApiError::bad_request("验证码错误或已过期"));
    }
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_enabled", json!(1))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("MFA 已启用"))
}

pub async fn mfa_disable(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let row = state
        .db
        .query_one(
            "SELECT mfa_secret AS s, mfa_enabled AS e FROM sys_user WHERE user_id = ?",
            &[json!(user.user_id)],
        )
        .map_err(db_err)?
        .unwrap_or_else(|| json!({}));
    if row["e"].as_i64().unwrap_or(0) != 0 {
        let code = body_str(&body, "code");
        if !totp::verify_totp(row["s"].as_str().unwrap_or(""), &code) {
            return Err(ApiError::bad_request("关闭 MFA 需要提供有效的 6 位验证码"));
        }
    }
    state
        .db
        .update(
            "sys_user",
            "user_id",
            user.user_id,
            &[("mfa_enabled", json!(0)), ("mfa_secret", json!(""))],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("MFA 已关闭"))
}

pub async fn session_revoke_all(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let n = state.tokens.remove_by_user(user.user_id);
    json_ok(RuoYi::ok_msg_data(
        &format!("已吊销该用户全部登录会话（{n} 个）"),
        json!({ "revoked": n }),
    ))
}

pub async fn session_revoke_current(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    state.tokens.remove(&user.token_id);
    json_ok(RuoYi::ok_msg("当前会话已吊销，请重新登录"))
}

pub async fn auth_status(State(state): State<AppState>) -> ApiResp {
    let initialized = state
        .db
        .config_by_key("sys.account.initialized")
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false);
    json_ok(RuoYi::ok_data(json!({
        "initialized": initialized,
        "defaultAdmin": "admin",
        "hint": if initialized { "系统已完成初始化" } else { "首次部署可调用 POST /auth/init 设置管理员密码（默认 admin/admin123 仅用于演示）" }
    })))
}

pub async fn auth_init(State(state): State<AppState>, Json(body): Json<Value>) -> ApiResp {
    let initialized = state
        .db
        .config_by_key("sys.account.initialized")
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false);
    if initialized {
        return Err(ApiError::warn("系统已完成初始化，不能重复初始化"));
    }
    let password = body_str(&body, "password");
    if password.chars().count() < 8 {
        return Err(ApiError::bad_request("管理员密码长度至少 8 位"));
    }
    state
        .db
        .update(
            "sys_user",
            "user_id",
            1,
            &[
                (
                    "password",
                    json!(ruoyi_core::crypto::hash_password(&password)),
                ),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let exists = state
        .db
        .query_one(
            "SELECT config_id AS id FROM sys_config WHERE config_key = 'sys.account.initialized'",
            &[],
        )
        .map_err(db_err)?;
    if exists.is_some() {
        state.db.execute("UPDATE sys_config SET config_value = 'true' WHERE config_key = 'sys.account.initialized'", &[]).map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "sys_config",
                &[
                    ("config_name", json!("系统初始化完成标记")),
                    ("config_key", json!("sys.account.initialized")),
                    ("config_value", json!("true")),
                    ("config_type", json!("Y")),
                    ("create_by", json!("system")),
                    ("create_time", json!(now_string())),
                    ("remark", json!("首次 /auth/init 设置管理员密码后自动写入")),
                ],
            )
            .map_err(db_err)?;
    }
    state.tokens.remove_by_user(1);
    json_ok(RuoYi::ok_msg("管理员密码已初始化，请使用新密码登录"))
}

#[allow(dead_code)]
fn _unused(s: &str) -> String {
    mask_key(s)
}

/// GET /business/knowledge/search?q= — 全文检索（PostgreSQL simple 配置 tsvector + ILIKE 混合打分，兼容中文子串）
pub async fn knowledge_search(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let query = q.get("q").cloned().unwrap_or_default().trim().to_string();
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    if query.is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "query": "", "hits": 0, "rows": [] }),
        ));
    }
    let like = format!("%{query}%");
    let rows = state
        .db
        .query_json(
            "SELECT knowledge_id AS knowledgeId, task_id AS taskId, title, content, tags, source, create_time AS createTime, update_time AS updateTime, (CASE WHEN title ILIKE ? THEN 3 ELSE 0 END + CASE WHEN tags ILIKE ? THEN 2 ELSE 0 END + CASE WHEN content ILIKE ? THEN 1 ELSE 0 END + CASE WHEN to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(content,'')) @@ plainto_tsquery('simple', ?) THEN 2 ELSE 0 END) AS score FROM biz_knowledge WHERE title ILIKE ? OR tags ILIKE ? OR content ILIKE ? OR to_tsvector('simple', COALESCE(title,'') || ' ' || COALESCE(content,'')) @@ plainto_tsquery('simple', ?) ORDER BY score DESC, knowledge_id DESC LIMIT ?",
            &[json!(like), json!(like), json!(like), json!(query), json!(like), json!(like), json!(like), json!(query), json!(limit)],
        )
        .map_err(db_err)?;
    let hits = rows.len();
    let _ = state.db.insert(
        "biz_kb_retrieval_log",
        &[
            ("query", json!(query)),
            ("hits", json!(hits as i64)),
            ("create_time", json!(now_string())),
        ],
    );
    json_ok(RuoYi::ok_data(
        json!({ "query": query, "hits": hits, "rows": rows }),
    ))
}
