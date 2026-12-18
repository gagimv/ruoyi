//! MCP 客户端（对齐 Pojun `mcphttp` / `mcp-servers`）：支持 HTTP JSON-RPC 与 stdio 子进程两种传输的
//! `tools/list` 刷新与 `tools/call` 调用；供 `routes::p1` 的刷新/调用接口与 Agent 的 `mcp_call` 工具复用。

use crate::state::AppState;
use crate::util::db_err;
use ruoyi_core::response::ApiError;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub struct McpServerRow {
    pub id: i64,
    pub name: String,
    pub transport: String,
    pub url: String,
    pub command: String,
    pub args: String,
    pub headers: String,
}

pub fn load_server(state: &AppState, server_id: i64) -> Result<McpServerRow, ApiError> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT server_id AS id, name, transport, url, command, args, headers FROM biz_mcp_server WHERE server_id = ?",
            &[json!(server_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("MCP 服务不存在"));
    };
    Ok(McpServerRow {
        id: server_id,
        name: row["name"].as_str().unwrap_or("").to_string(),
        transport: row["transport"].as_str().unwrap_or("stdio").to_string(),
        url: row["url"].as_str().unwrap_or("").to_string(),
        command: row["command"].as_str().unwrap_or("").to_string(),
        args: row["args"].as_str().unwrap_or("").to_string(),
        headers: row["headers"].as_str().unwrap_or("{}").to_string(),
    })
}

fn header_pairs(headers: &str) -> Vec<(String, String)> {
    match serde_json::from_str::<Value>(headers) {
        Ok(Value::Object(map)) => map
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())))
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_args(args: &str) -> Vec<String> {
    let t = args.trim();
    if t.is_empty() {
        return Vec::new();
    }
    if t.starts_with('[') {
        if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(t) {
            return arr
                .into_iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect();
        }
    }
    t.split_whitespace().map(|s| s.to_string()).collect()
}

async fn http_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(&row.url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP MCP 请求失败：{e}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text)
        .unwrap_or_else(|_| json!({ "raw": crate::context::truncate_bytes(&text, 2000) }));
    if status >= 400 {
        return Err(format!(
            "HTTP MCP 返回 {status}：{}",
            crate::context::truncate_bytes(&text, 300)
        ));
    }
    if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP 错误：{err}"));
    }
    Ok(parsed)
}

async fn write_line(stdin: &mut tokio::process::ChildStdin, v: &Value) -> Result<(), String> {
    let line = format!("{v}\n");
    stdin
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())
}

async fn read_response(
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    want_id: i64,
) -> Result<Value, String> {
    loop {
        let line = tokio::time::timeout(Duration::from_secs(15), reader.next_line())
            .await
            .map_err(|_| "stdio MCP 响应超时".to_string())?
            .map_err(|e| e.to_string())?;
        let Some(line) = line else {
            return Err("stdio MCP 进程提前退出".to_string());
        };
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<Value>(t) {
            if v.get("id").and_then(|x| x.as_i64()) == Some(want_id) {
                return Ok(v);
            }
        }
    }
}

async fn stdio_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    if row.command.trim().is_empty() {
        return Err("stdio MCP 缺少 command".into());
    }
    let args = parse_args(&row.args);
    let mut cmd = if cfg!(windows) {
        let mut c = tokio::process::Command::new("cmd.exe");
        c.arg("/C").arg(&row.command).args(&args);
        c
    } else {
        let mut c = tokio::process::Command::new(&row.command);
        c.args(&args);
        c
    };
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 stdio MCP 失败：{e}"))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "无法写入 MCP stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 MCP stdout".to_string())?;
    let mut reader = BufReader::new(stdout).lines();
    // 1) initialize
    write_line(&mut stdin, &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"ruoyi","version":"1.0"}}})).await?;
    let init = read_response(&mut reader, 1).await?;
    if let Some(err) = init.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP initialize 错误：{err}"));
    }
    let _ = write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    // 2) 实际请求
    write_line(
        &mut stdin,
        &json!({"jsonrpc":"2.0","id":2,"method":method,"params":params}),
    )
    .await?;
    let resp = read_response(&mut reader, 2).await?;
    let _ = child.kill().await;
    if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP 错误：{err}"));
    }
    Ok(resp)
}

fn mcp_timeout() -> Duration {
    let secs = std::env::var("RUOYI_MCP_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(20)
        .clamp(1, 120);
    Duration::from_secs(secs)
}

fn resolve_endpoint(base: &str, endpoint: &str) -> String {
    if endpoint.starts_with("http://") || endpoint.starts_with("https://") {
        return endpoint.to_string();
    }
    if let Ok(u) = reqwest::Url::parse(base) {
        if let Ok(joined) = u.join(endpoint) {
            return joined.to_string();
        }
    }
    endpoint.to_string()
}

/// SSE 传输（MCP 2024-11-05）：GET 建立事件流 → 等待 `event: endpoint` 给出 POST 地址 → POST JSON-RPC → 从流中读取同 id 响应。
async fn sse_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    use futures_util::StreamExt;
    if row.url.trim().is_empty() {
        return Err("SSE MCP 缺少 url".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(mcp_timeout().as_secs() + 5))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.get(&row.url).header("Accept", "text/event-stream");
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("SSE MCP 连接失败：{e}"))?;
    if !resp.status().is_success() {
        return Err(format!("SSE MCP 返回 HTTP {}", resp.status().as_u16()));
    }
    let mut stream = resp.bytes_stream();
    let mut buf = String::new();
    let mut ev_name = String::new();
    let mut data_lines: Vec<String> = Vec::new();
    let mut posted = false;
    let mut endpoint: Option<String> = None;
    let deadline = tokio::time::Instant::now() + mcp_timeout();
    let result = tokio::time::timeout_at(deadline, async {
        while let Some(chunk) = stream.next().await {
            let bytes = chunk.map_err(|e| format!("SSE MCP 流读取失败：{e}"))?;
            buf.push_str(&String::from_utf8_lossy(&bytes));
            while let Some(pos) = buf.find('\n') {
                let line = buf[..pos].trim_end_matches('\r').to_string();
                buf.drain(..pos + 1);
                if let Some(rest) = line.strip_prefix("event:") {
                    ev_name = rest.trim().to_string();
                    continue;
                }
                if let Some(rest) = line.strip_prefix("data:") {
                    data_lines.push(rest.trim().to_string());
                    continue;
                }
                if line.is_empty() && !data_lines.is_empty() {
                    let data = data_lines.join("\n");
                    let ev = std::mem::take(&mut ev_name);
                    data_lines.clear();
                    if ev == "endpoint" {
                        let ep = resolve_endpoint(&row.url, data.trim());
                        endpoint = Some(ep.clone());
                        let mut preq = client.post(&ep).json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
                        for (k, v) in header_pairs(&row.headers) {
                            preq = preq.header(k, v);
                        }
                        let presp = preq.send().await.map_err(|e| format!("SSE MCP POST 失败：{e}"))?;
                        let pstatus = presp.status();
                        let ctype = presp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        let ptext = presp.text().await.unwrap_or_default();
                        posted = true;
                        if pstatus.is_success() && ctype.contains("application/json") {
                            if let Ok(v) = serde_json::from_str::<Value>(&ptext) {
                                if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                    return Ok(v);
                                }
                            }
                        } else if !pstatus.is_success() {
                            return Err(format!("SSE MCP POST 返回 HTTP {}", pstatus.as_u16()));
                        }
                    } else if posted {
                        if let Ok(v) = serde_json::from_str::<Value>(&data) {
                            if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                return Ok(v);
                            }
                        }
                    }
                }
            }
        }
        Err::<Value, String>("SSE MCP 流已关闭且未收到响应".into())
    })
    .await;
    match result {
        Ok(v) => {
            let resp = v?;
            if let Some(err) = resp.get("error").filter(|e| !e.is_null()) {
                return Err(format!("MCP 错误：{err}"));
            }
            Ok(resp)
        }
        Err(_) => Err(format!(
            "SSE MCP 超时（{}s）{}",
            mcp_timeout().as_secs(),
            if endpoint.is_some() {
                "，已取消等待"
            } else {
                ""
            }
        )),
    }
}

/// Streamable HTTP 传输（MCP 2025-03-26）：POST 同时声明接受 JSON 或 SSE 流；支持响应头 `Mcp-Session-Id`。
async fn streamable_rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    use futures_util::StreamExt;
    if row.url.trim().is_empty() {
        return Err("Streamable HTTP MCP 缺少 url".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(mcp_timeout().as_secs() + 5))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client
        .post(&row.url)
        .header("Accept", "application/json, text/event-stream")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
    for (k, v) in header_pairs(&row.headers) {
        req = req.header(k, v);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Streamable HTTP MCP 请求失败：{e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let t = resp.text().await.unwrap_or_default();
        return Err(format!(
            "Streamable HTTP MCP 返回 HTTP {}：{}",
            status.as_u16(),
            crate::context::truncate_bytes(&t, 300)
        ));
    }
    let ctype = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parsed: Value = if ctype.contains("text/event-stream") {
        let mut stream = resp.bytes_stream();
        let mut buf = String::new();
        let mut found: Option<Value> = None;
        let deadline = tokio::time::Instant::now() + mcp_timeout();
        let _ = tokio::time::timeout_at(deadline, async {
            while let Some(chunk) = stream.next().await {
                let Ok(bytes) = chunk else { break };
                buf.push_str(&String::from_utf8_lossy(&bytes));
                while let Some(pos) = buf.find('\n') {
                    let line = buf[..pos].trim().to_string();
                    buf.drain(..pos + 1);
                    if let Some(rest) = line.strip_prefix("data:") {
                        if let Ok(v) = serde_json::from_str::<Value>(rest.trim()) {
                            if v.get("id").and_then(|x| x.as_i64()) == Some(1) {
                                found = Some(v);
                                return;
                            }
                        }
                    }
                }
            }
        })
        .await;
        found.ok_or_else(|| "Streamable HTTP MCP 流式响应超时或为空".to_string())?
    } else {
        let text = resp
            .text()
            .await
            .map_err(|e| format!("Streamable HTTP MCP 读取失败：{e}"))?;
        serde_json::from_str::<Value>(&text)
            .unwrap_or_else(|_| json!({ "raw": crate::context::truncate_bytes(&text, 2000) }))
    };
    if let Some(err) = parsed.get("error").filter(|e| !e.is_null()) {
        return Err(format!("MCP 错误：{err}"));
    }
    Ok(parsed)
}

async fn rpc(row: &McpServerRow, method: &str, params: Value) -> Result<Value, String> {
    let transport = row.transport.trim().to_lowercase();
    match transport.as_str() {
        "http" | "jsonrpc" => {
            if row.url.trim().is_empty() {
                return Err("HTTP MCP 缺少 url".into());
            }
            http_rpc(row, method, params).await
        }
        "sse" => sse_rpc(row, method, params).await,
        "streamable-http" | "streamable_http" | "http-stream" => {
            streamable_rpc(row, method, params).await
        }
        _ => stdio_rpc(row, method, params).await,
    }
}

/// 刷新 MCP 工具列表（tools/list）并更新 `biz_mcp_server` 的状态/工具数/延迟/冷却。
pub async fn refresh(state: &AppState, server_id: i64) -> Result<Value, ApiError> {
    let row = load_server(state, server_id)?;
    let started = std::time::Instant::now();
    let result = rpc(&row, "tools/list", json!({})).await;
    let now = ruoyi_core::time::now_ts();
    match result {
        Ok(v) => {
            let tools = v
                .pointer("/result/tools")
                .and_then(|t| t.as_array())
                .cloned()
                .unwrap_or_default();
            let tool_count = tools.len() as i64;
            let _ = state.db.execute(
                "UPDATE biz_mcp_server SET status = 'ok', tools = ?, tool_count = ?, last_ok = ?, last_error = '', last_latency_ms = ?, cooldown_until = 0, update_time = ? WHERE server_id = ?",
                &[json!(tools), json!(tool_count), json!(now), json!(started.elapsed().as_millis() as i64), json!(ruoyi_core::time::now_string()), json!(server_id)],
            );
            Ok(json!({
                "serverId": server_id,
                "name": row.name,
                "transport": row.transport,
                "ok": true,
                "status": "ok",
                "toolCount": tool_count,
                "tools": tools,
                "latencyMs": started.elapsed().as_millis() as i64
            }))
        }
        Err(e) => {
            let _ = state.db.execute(
                "UPDATE biz_mcp_server SET status = 'failed', last_error = ?, last_latency_ms = ?, cooldown_until = ?, update_time = ? WHERE server_id = ?",
                &[json!(crate::context::truncate_bytes(&e, 500)), json!(started.elapsed().as_millis() as i64), json!(now + 30), json!(ruoyi_core::time::now_string()), json!(server_id)],
            );
            Ok(json!({
                "serverId": server_id,
                "name": row.name,
                "transport": row.transport,
                "ok": false,
                "status": "failed",
                "toolCount": 0,
                "error": e,
                "latencyMs": started.elapsed().as_millis() as i64
            }))
        }
    }
}

/// 调用 MCP 工具（tools/call），返回统一结构（含 ok/result/error/latencyMs）。
pub async fn call_tool(
    state: &AppState,
    server_id: i64,
    tool: &str,
    arguments: Value,
) -> Result<Value, ApiError> {
    let row = load_server(state, server_id)?;
    let started = std::time::Instant::now();
    let res = rpc(
        &row,
        "tools/call",
        json!({ "name": tool, "arguments": arguments }),
    )
    .await;
    match res {
        Ok(v) => Ok(json!({
            "ok": true,
            "serverId": server_id,
            "serverName": row.name,
            "transport": row.transport,
            "tool": tool,
            "latencyMs": started.elapsed().as_millis() as i64,
            "result": v.get("result").cloned().unwrap_or(v)
        })),
        Err(e) => Ok(json!({
            "ok": false,
            "serverId": server_id,
            "serverName": row.name,
            "transport": row.transport,
            "tool": tool,
            "latencyMs": started.elapsed().as_millis() as i64,
            "error": e
        })),
    }
}

/// 按服务名调用（供 Agent `mcp_call` 工具使用；只允许启用的服务）。
pub async fn call_by_name(
    state: &AppState,
    server_name: &str,
    tool: &str,
    arguments: Value,
) -> Result<String, String> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT server_id AS id FROM biz_mcp_server WHERE name = ? AND enabled = 1",
            &[json!(server_name)],
        )
        .map_err(|e| e.to_string())?
    else {
        return Err(format!("MCP 服务「{server_name}」不存在或未启用"));
    };
    let id = row["id"].as_i64().unwrap_or(0);
    let v = call_tool(state, id, tool, arguments)
        .await
        .map_err(|e| e.msg)?;
    Ok(v.to_string())
}
