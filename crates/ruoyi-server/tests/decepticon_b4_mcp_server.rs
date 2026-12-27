//! Decepticon 移植批次 4 专项回归：
//! 对外 Engagement MCP Server（`POST /api/mcp` JSON-RPC 2.0）：
//! - 未认证 401；登录后 initialize / tools/list / tools/call 全链路；
//! - 创建任务、下发提示、状态、计划 DAG、增量转录（after_seq）、漏洞、审批 CAS、取消任务；
//! - 通知（无 id）返回 202；未知方法返回 -32601；stdio 复用同一 handle_jsonrpc。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_core::time::now_string;
use ruoyi_server::build_router;
use ruoyi_server::routes::mcp_server::handle_jsonrpc;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::sync::Mutex;
use tower::ServiceExt;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn fresh_state(tag: &str) -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-dcb4-{tag}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("connect ruoyi_test");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    db.execute(
        "UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'",
        &[],
    )
    .unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        data_enc_key: format!("dcb4-test-master-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

async fn http_req(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b
            .header("Content-Type", "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    (status, v)
}

async fn mcp_call(app: &Router, token: &str, tool: &str, args: Value) -> Value {
    let (st, v) = http_req(
        app,
        Method::POST,
        "/api/mcp",
        Some(token),
        Some(json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": args}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mcp http failed: {v}");
    assert_eq!(v["jsonrpc"], "2.0");
    let text = v["result"]["content"][0]["text"].as_str().unwrap_or("");
    json!({
        "isError": v["result"]["isError"],
        "text": text,
        "parsed": serde_json::from_str::<Value>(text).unwrap_or(Value::Null),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4_mcp_http_endpoint_auth_and_tools_roundtrip() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, _dir) = fresh_state("http");
    let app = build_router(state.clone());

    // 1) 未认证访问必须被鉴权中间件拒绝（若依风格：HTTP 200 + 业务 code=401，绝不进入 JSON-RPC 处理器）
    let (_, unauth) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        None,
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})),
    )
    .await;
    assert_eq!(unauth["code"], 401, "未认证 MCP 必须拒绝: {unauth}");
    assert!(
        unauth.get("result").is_none(),
        "未认证不得返回 JSON-RPC result"
    );
    // 伪造/无效 token 同样拒绝
    let (_, bad_tok) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        Some("rypat_invalid_token_for_test"),
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"})),
    )
    .await;
    assert_eq!(bad_tok["code"], 401, "无效 token 必须拒绝: {bad_tok}");

    // 登录
    let (_, login_v) = http_req(
        &app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "admin123"})),
    )
    .await;
    let token = login_v["token"].as_str().expect("login token").to_string();

    // 2) initialize
    let (st, init) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        Some(&token),
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init["result"]["serverInfo"]["name"], "ruoyi-engagement");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    // 3) 通知（无 id）→ 202
    let (st, _) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        Some(&token),
        Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);

    // 4) tools/list 含 10 个工具
    let (_, list) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        Some(&token),
        Some(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})),
    )
    .await;
    let names: Vec<String> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap_or("").to_string())
        .collect();
    for n in [
        "ruoyi_list_tasks",
        "ruoyi_start_task",
        "ruoyi_send_message",
        "ruoyi_task_status",
        "ruoyi_task_plan",
        "ruoyi_transcript",
        "ruoyi_findings",
        "ruoyi_intercept_pending",
        "ruoyi_intercept_decide",
        "ruoyi_cancel_task",
        "ruoyi_list_experts",
        "ruoyi_call_expert",
        "ruoyi_hexbrain",
    ] {
        assert!(
            names.contains(&n.to_string()),
            "tools/list missing {n}: {names:?}"
        );
    }

    // 5) 未知方法 → -32601
    let (_, unk) = http_req(
        &app,
        Method::POST,
        "/api/mcp",
        Some(&token),
        Some(json!({"jsonrpc": "2.0", "id": 9, "method": "nope/whatever"})),
    )
    .await;
    assert_eq!(unk["error"]["code"], -32601);

    // 6) ruoyi_start_task → 创建任务
    let started = mcp_call(
        &app,
        &token,
        "ruoyi_start_task",
        json!({"target": "app.example.com", "goal": "越权测试"}),
    )
    .await;
    assert_eq!(started["isError"], false, "start failed: {started}");
    let tid = started["parsed"]["taskId"].as_i64().expect("taskId");
    assert!(tid > 0);
    assert_eq!(started["parsed"]["status"], "running");
    let goal_cnt = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_goal WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert!(goal_cnt >= 1, "MCP 建任务必须初始化默认 goal");
    let scope_cnt = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_scope WHERE task_id = ? AND state = 'approved'",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert!(scope_cnt >= 1, "MCP 建任务必须登记 approved scope");
    let ws = state
        .db
        .query_one(
            "SELECT workflow_snapshot FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert!(
        !ws["workflow_snapshot"].as_str().unwrap_or("").is_empty(),
        "引擎启动应 pin 工作流快照"
    );

    // 7) ruoyi_list_tasks 可见新任务
    let lt = mcp_call(&app, &token, "ruoyi_list_tasks", json!({"limit": 5})).await;
    assert_eq!(lt["isError"], false);
    assert!(
        lt["parsed"]["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["taskId"].as_i64() == Some(tid)),
        "list_tasks={lt}"
    );

    // 8) ruoyi_send_message 写 hint 并唤醒
    let msg = mcp_call(
        &app,
        &token,
        "ruoyi_send_message",
        json!({"task_id": tid, "content": "重点测订单接口 IDOR", "kind": "steer"}),
    )
    .await;
    assert_eq!(msg["isError"], false, "msg={msg}");
    let hint_id = msg["parsed"]["hintId"].as_i64().unwrap();
    let hint_row = state
        .db
        .query_one(
            "SELECT kind, content, actor FROM biz_task_hint WHERE hint_id = ?",
            &[json!(hint_id)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(hint_row["kind"], "steer");
    assert_eq!(hint_row["content"], "重点测订单接口 IDOR");
    assert!(hint_row["actor"].as_str().unwrap().starts_with("mcp:"));

    // 9) ruoyi_task_status / task_plan / transcript / findings
    let ts = mcp_call(&app, &token, "ruoyi_task_status", json!({"task_id": tid})).await;
    assert_eq!(ts["isError"], false);
    assert_eq!(ts["parsed"]["task"]["taskId"].as_i64(), Some(tid));
    assert!(ts["parsed"]["intentsByState"].is_array());

    let tp = mcp_call(&app, &token, "ruoyi_task_plan", json!({"task_id": tid})).await;
    assert_eq!(tp["isError"], false);
    assert_eq!(tp["parsed"]["planRevision"].as_i64(), Some(0));
    assert!(tp["parsed"]["goals"].is_array());

    // 造两条 activity 验证 after_seq 增量游标
    for i in 1..=3 {
        state
            .db
            .insert(
                "biz_activity",
                &[
                    ("task_id", json!(tid)),
                    ("seq", json!(i)),
                    ("kind", json!("test_evt")),
                    ("actor", json!("tester")),
                    ("message", json!(format!("event {i}"))),
                    ("payload", json!("{}")),
                    ("create_time", json!(now_string())),
                ],
            )
            .unwrap();
    }
    let tr1 = mcp_call(
        &app,
        &token,
        "ruoyi_transcript",
        json!({"task_id": tid, "after_seq": 0, "limit": 10}),
    )
    .await;
    assert_eq!(tr1["isError"], false, "tr1={tr1}");
    let entries1 = tr1["parsed"]["entries"].as_array().unwrap();
    assert!(entries1.len() >= 3, "entries={entries1:?}");
    let last_seq = tr1["parsed"]["lastSeq"].as_i64().unwrap();
    let tr2 = mcp_call(
        &app,
        &token,
        "ruoyi_transcript",
        json!({"task_id": tid, "after_seq": last_seq, "limit": 10}),
    )
    .await;
    assert_eq!(tr2["isError"], false);
    assert_eq!(
        tr2["parsed"]["entries"].as_array().unwrap().len(),
        0,
        "增量游标后不应重复返回"
    );

    let fd = mcp_call(&app, &token, "ruoyi_findings", json!({"task_id": tid})).await;
    assert_eq!(fd["isError"], false);
    assert!(fd["parsed"]["findings"].is_array());

    // 10) 审批单：pending → approve → 二次 CAS 拒绝
    let pid = state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid)),
                ("kind", json!("command")),
                ("payload", json!("curl http://app.example.com")),
                ("payload_hash", json!("hash1")),
                ("rule_name", json!("test-rule")),
                ("state", json!("pending")),
                ("requested_by", json!("worker-1")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let pend = mcp_call(
        &app,
        &token,
        "ruoyi_intercept_pending",
        json!({"task_id": tid}),
    )
    .await;
    assert_eq!(pend["isError"], false);
    assert!(
        pend["parsed"]["pending"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["approvalId"].as_i64() == Some(pid)),
        "pending={pend}"
    );
    let dec = mcp_call(
        &app,
        &token,
        "ruoyi_intercept_decide",
        json!({"approval_id": pid, "decision": "approve", "remark": "ok"}),
    )
    .await;
    assert_eq!(dec["isError"], false, "dec={dec}");
    assert_eq!(dec["parsed"]["state"], "approved");
    let row = state
        .db
        .query_one(
            "SELECT state, decided_by FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row["state"], "approved");
    assert!(row["decided_by"].as_str().unwrap().starts_with("mcp:"));
    let dec2 = mcp_call(
        &app,
        &token,
        "ruoyi_intercept_decide",
        json!({"approval_id": pid, "decision": "reject"}),
    )
    .await;
    assert_eq!(dec2["isError"], true, "CAS 二次审批必须失败: {dec2}");
    assert!(dec2["text"].as_str().unwrap().contains("CAS"));

    // 10.5) 传输与 Streamable HTTP 规范检查：GET 405 + Allow、DELETE 200、SSE Accept、坏 JSON -32700、协议头校验、Mcp-Session-Id
    let (get_st, _) = http_req(&app, Method::GET, "/api/mcp", Some(&token), None).await;
    assert_eq!(get_st, StatusCode::METHOD_NOT_ALLOWED);
    // /mcp（前置反代剥离 /api 前缀后的实际到达路径）与 /api/mcp 必须等价且同样强制鉴权
    let (unauth_mcp_st, unauth_mcp) = http_req(
        &app,
        Method::POST,
        "/mcp",
        None,
        Some(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})),
    )
    .await;
    assert_eq!(unauth_mcp_st, StatusCode::OK);
    assert_eq!(unauth_mcp["code"], 401, "/mcp 未认证必须拒绝: {unauth_mcp}");
    let (get_mcp_st, _) = http_req(&app, Method::GET, "/mcp", Some(&token), None).await;
    assert_eq!(get_mcp_st, StatusCode::METHOD_NOT_ALLOWED);
    let (ping_mcp_st, ping_mcp) = http_req(
        &app,
        Method::POST,
        "/mcp",
        Some(&token),
        Some(json!({"jsonrpc":"2.0","id":78,"method":"ping"})),
    )
    .await;
    assert_eq!(ping_mcp_st, StatusCode::OK);
    assert_eq!(ping_mcp["result"], json!({}));
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/mcp")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);
    let sse_req = Request::builder()
        .method(Method::POST)
        .uri("/api/mcp")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .header("Accept", "text/event-stream")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":77,"method":"ping"}).to_string(),
        ))
        .unwrap();
    let sse_resp = app.clone().oneshot(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let ctype = sse_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(ctype.contains("text/event-stream"), "ctype={ctype}");
    let sse_bytes = sse_resp.into_body().collect().await.unwrap().to_bytes();
    let sse_text = String::from_utf8_lossy(&sse_bytes);
    assert!(
        sse_text.contains("event: message") && sse_text.contains("data:"),
        "sse={sse_text}"
    );
    let bad_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/mcp")
                .header("Authorization", format!("Bearer {token}"))
                .header("Content-Type", "application/json")
                .body(Body::from("{not json"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    let (pv_st, pv_v) = {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/mcp")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Content-Type", "application/json")
                    .header("MCP-Protocol-Version", "1999-01-01")
                    .body(Body::from(
                        json!({"jsonrpc":"2.0","id":78,"method":"ping"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = r.status();
        let b = r.into_body().collect().await.unwrap().to_bytes();
        (st, serde_json::from_slice::<Value>(&b).unwrap())
    };
    assert_eq!(pv_st, StatusCode::BAD_REQUEST);
    assert_eq!(pv_v["error"]["code"], -32600);
    let init_hdr = app.clone().oneshot(Request::builder().method(Method::POST).uri("/api/mcp")
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .body(Body::from(json!({"jsonrpc":"2.0","id":79,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}).to_string())).unwrap()).await.unwrap();
    assert!(
        init_hdr.headers().get("mcp-session-id").is_some(),
        "initialize 应返回 Mcp-Session-Id"
    );
    assert_eq!(init_hdr.status(), StatusCode::OK);
    let init_hb = init_hdr.into_body().collect().await.unwrap().to_bytes();
    let init_hv: Value = serde_json::from_slice(&init_hb).unwrap();
    assert_eq!(init_hv["result"]["protocolVersion"], "2024-11-05");

    // 写权限粒度：business:report:list 不足以调用任何写工具（stdio 层函数级验证）
    {
        let biz_limited = ruoyi_server::auth::CurrentUser {
            user_id: 9,
            user_name: "report-only".into(),
            nick_name: "".into(),
            dept_id: 0,
            dept_name: "".into(),
            token_id: "t9".into(),
            roles: vec![],
            permissions: vec!["business:report:list".into()],
            admin: false,
        };
        for (tname, targs) in [
            (
                "ruoyi_start_task",
                json!({"target":"a.example.com","goal":"g"}),
            ),
            ("ruoyi_send_message", json!({"task_id":tid,"content":"x"})),
            (
                "ruoyi_intercept_decide",
                json!({"approval_id":1,"decision":"approve"}),
            ),
            ("ruoyi_cancel_task", json!({"task_id":tid})),
        ] {
            let r = handle_jsonrpc(&state, &biz_limited, &json!({"jsonrpc":"2.0","id":90,"method":"tools/call","params":{"name":tname,"arguments":targs}})).await.unwrap();
            assert_eq!(
                r["result"]["isError"], true,
                "{tname} 必须拒绝 report-only 权限用户"
            );
        }
    }

    // 数据范围隔离：data_scope='5'（仅本人创建）角色用户不能读/取消他人任务
    {
        state.db.execute("INSERT INTO sys_role (role_name, role_key, data_scope, status, del_flag) VALUES ('仅本人','only_self','5','0','0')", &[]).unwrap();
        let rid = state
            .db
            .query_i64(
                "SELECT role_id FROM sys_role WHERE role_key = 'only_self' LIMIT 1",
                &[],
            )
            .unwrap();
        state
            .db
            .execute(
                "INSERT INTO sys_user_role (user_id, role_id) VALUES (88, ?)",
                &[json!(rid)],
            )
            .unwrap();
        let other_tid = state
            .db
            .create_task(
                &ruoyi_domain::Task {
                    task_name: "alice-task".into(),
                    target: "alice.example.com".into(),
                    goal: "g".into(),
                    ..Default::default()
                },
                "alice",
            )
            .unwrap();
        let self_scoped = ruoyi_server::auth::CurrentUser {
            user_id: 88,
            user_name: "bob".into(),
            nick_name: "".into(),
            dept_id: 0,
            dept_name: "".into(),
            token_id: "t88".into(),
            roles: vec!["only_self".into()],
            permissions: vec!["business:task:edit".into()],
            admin: false,
        };
        let denied = handle_jsonrpc(&state, &self_scoped, &json!({"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"ruoyi_task_status","arguments":{"task_id":other_tid}}})).await.unwrap();
        assert_eq!(denied["result"]["isError"], true, "越数据范围读取必须拒绝");
        let lst = handle_jsonrpc(&state, &self_scoped, &json!({"jsonrpc":"2.0","id":92,"method":"tools/call","params":{"name":"ruoyi_list_tasks","arguments":{}}})).await.unwrap();
        let txt = lst["result"]["content"][0]["text"].as_str().unwrap_or("");
        assert!(
            !txt.contains("alice-task"),
            "list_tasks 不得泄露他人任务: {txt}"
        );
    }

    // 非法 message kind 拒绝
    let bad_kind = mcp_call(
        &app,
        &token,
        "ruoyi_send_message",
        json!({"task_id": tid, "content": "hi", "kind": "bogus"}),
    )
    .await;
    assert_eq!(bad_kind["isError"], true);

    // 11) 取消任务（先确保处于 running 状态使 CAS 确定性命中）
    state
        .db
        .execute(
            "UPDATE biz_task SET status = 'running' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    let cancel = mcp_call(
        &app,
        &token,
        "ruoyi_cancel_task",
        json!({"task_id": tid, "reason": "operator stop"}),
    )
    .await;
    assert_eq!(cancel["isError"], false, "cancel={cancel}");
    assert_eq!(cancel["parsed"]["cancelled"], true);
    let trow = state
        .db
        .query_one(
            "SELECT status, stop_reason AS sr FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(trow["status"], "stopped");
    assert_eq!(trow["sr"], "operator stop");

    // 关键隔离收尾：ruoyi_start_task 真实拉起了后台引擎循环，仅改 DB status 不足以阻止
    // 正在收尾的 Mock worker 继续执行 ensure_findings（会占用新 sequence 的 finding_id=1）。
    // 必须显式 stop 并轮询等待 registry 中全部引擎句柄退出后，才允许释放 TEST_LOCK 进入下一用例的 reset_schema。
    for rid in state.engine.running_ids() {
        state.engine.stop(rid);
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while state.engine.running_count() > 0 && std::time::Instant::now() < deadline {
        for rid in state.engine.running_ids() {
            state.engine.stop(rid);
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(
        state.engine.running_count(),
        0,
        "引擎后台循环未在超时内退出，禁止进入下一测试用例"
    );
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b4_stdio_handler_parity_and_write_permission_gate() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, _dir) = fresh_state("stdio");
    // stdio 复用同一 handle_jsonrpc：本地管理员上下文
    let admin = ruoyi_server::auth::CurrentUser {
        user_id: 1,
        user_name: "mcp-stdio".into(),
        nick_name: "MCP stdio".into(),
        dept_id: 0,
        dept_name: String::new(),
        token_id: "mcp-stdio".into(),
        roles: vec!["admin".into()],
        permissions: vec!["*:*:*".into()],
        admin: true,
    };
    let resp = handle_jsonrpc(
        &state,
        &admin,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
    )
    .await
    .unwrap();
    assert_eq!(resp["result"]["protocolVersion"], "2025-03-26");
    // 通知返回 None
    assert!(
        handle_jsonrpc(
            &state,
            &admin,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .await
        .is_none()
    );

    // 只读用户（无 business 权限）可读不可写
    let readonly = ruoyi_server::auth::CurrentUser {
        user_id: 2,
        user_name: "viewer".into(),
        nick_name: "Viewer".into(),
        dept_id: 0,
        dept_name: String::new(),
        token_id: "pat-x".into(),
        roles: vec!["viewer".into()],
        permissions: vec!["system:user:list".into()],
        admin: false,
    };
    let list = handle_jsonrpc(&state, &readonly, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "ruoyi_list_tasks", "arguments": {}}})).await.unwrap();
    assert_eq!(list["result"]["isError"], false);
    let write = handle_jsonrpc(
        &state,
        &readonly,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ruoyi_start_task", "arguments": {"target": "x.example.com", "goal": "g"}}}),
    )
    .await
    .unwrap();
    assert_eq!(write["result"]["isError"], true);
    assert!(
        write["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("权限不足")
    );

    // 完全无权限用户（无 business 前缀）写工具拒绝
    let nobody = ruoyi_server::auth::CurrentUser {
        user_id: 3,
        user_name: "nobody".into(),
        nick_name: "Nobody".into(),
        dept_id: 0,
        dept_name: String::new(),
        token_id: "pat-y".into(),
        roles: vec![],
        permissions: vec![],
        admin: false,
    };
    let write2 = handle_jsonrpc(
        &state,
        &nobody,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "ruoyi_cancel_task", "arguments": {"task_id": 1}}}),
    )
    .await
    .unwrap();
    assert_eq!(write2["result"]["isError"], true);
}
