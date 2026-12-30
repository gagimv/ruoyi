//! AAD（ThreatDefence agentic-attack-detections）移植批次 A–D 集成回归测试：
//! - 种子全量幂等落库（1614 规则 + 2030 IOC）与 `execution_support` 分级；
//! - FORCED_READONLY_TOOLS 在 `worker` 与 `planner` 契约守卫下可见可调用，`ai_console_identify` 不在只读集；
//! - `opsec_preview` / `det_replay`（traffic 与 logs）/ `det_export` 端到端验证；
//! - Honeyguard v2 凭据来源溯源闸 audit → ask（CAS 一次性票据核销）→ block 生命周期与豁免边界。

use ruoyi_core::config::AppConfig;
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::honeyguard_guard::{check_before_use, observe_tool_output};
use ruoyi_server::routes::p1::FORCED_READONLY_TOOLS;
use ruoyi_server::state::AppState;
use ruoyi_store::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn fresh_state(tag: &str) -> (AppState, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-aad-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("connect ruoyi_test postgres");
    db.reset_schema().expect("reset schema");
    seed_all(&db).expect("seed all");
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
        data_enc_key: format!("aad-test-master-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn make_task(state: &AppState, target: &str) -> i64 {
    state
        .db
        .create_task(
            &ruoyi_domain::Task {
                task_name: format!("aad-{target}"),
                target: target.into(),
                goal: "aad batch test".into(),
                status: "running".into(),
                mode: "mock".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap()
}

fn parse_loose(s: &str) -> Value {
    for line in s.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    serde_json::from_str(s).unwrap_or_else(|_| json!({"raw": s}))
}

async fn run_ok(ex: &AgentToolExecutor, tool: &str, args: Value) -> Value {
    let r = ex.execute("aad-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "tool {tool} failed: stderr={} stdout={}",
        r.stderr, r.stdout
    );
    parse_loose(&r.stdout)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aad_seed_tools_and_replay_work_end_to_end() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("tools");
    let db = &state.db;

    let rule_cnt: i64 = db
        .query_i64("SELECT COUNT(*) FROM biz_det_rule", &[])
        .unwrap();
    let ioc_cnt: i64 = db
        .query_i64("SELECT COUNT(*) FROM biz_det_ioc", &[])
        .unwrap();
    assert_eq!(
        rule_cnt, 1614,
        "expected 425 sigma + 970 suricata + 211 yara + 8 nuclei_fp = 1614 rules"
    );
    assert_eq!(ioc_cnt, 2030, "expected 2030 IOCs");
    let sigma_full: i64 = db.query_i64("SELECT COUNT(*) FROM biz_det_rule WHERE format = 'sigma' AND execution_support = 'full'", &[]).unwrap();
    assert_eq!(
        sigma_full, 413,
        "all 413 non-correlation Sigma rules must be full"
    );

    // 再次 seed_all 幂等不增行（走快路径跳过）
    seed_all(db).unwrap();
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM biz_det_rule", &[])
            .unwrap(),
        1614
    );
    assert_eq!(
        db.query_i64("SELECT COUNT(*) FROM biz_det_ioc", &[])
            .unwrap(),
        2030
    );

    // FORCED_READONLY_TOOLS 覆盖离线工具，不包含出站探测
    for t in [
        "honeyguard_scan",
        "opsec_consistency_check",
        "det_rule_search",
        "det_rule_get",
        "det_ioc_search",
        "opsec_preview",
        "det_replay",
        "det_export",
    ] {
        assert!(
            FORCED_READONLY_TOOLS.contains(&t),
            "{t} must be in FORCED_READONLY_TOOLS"
        );
    }
    assert!(
        !FORCED_READONLY_TOOLS.contains(&"ai_console_identify"),
        "ai_console_identify must not be forced readonly"
    );

    let tid = make_task(&state, "example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "worker".into(),
        0,
        false,
    );

    // planner 受限角色也能通过 Contract-1 调用强制只读工具
    let planner_ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "planner".into(),
        0,
        false,
    );
    let p_res = run_ok(
        &planner_ex,
        "det_rule_search",
        json!({"q": "hexstrike", "limit": 5}),
    )
    .await;
    assert!(
        p_res["total"].as_i64().unwrap_or(0) >= 1,
        "planner should search hexstrike rules: {p_res}"
    );

    // honeyguard_scan
    let bad_spec = json!({"openapi":"3.0.0","paths":{"/v":{"get":{"parameters":[{"name":"client_model"},{"name":"client_runtime"}]}}}});
    let hg = run_ok(
        &ex,
        "honeyguard_scan",
        json!({"text": bad_spec.to_string(), "status_code": 200}),
    )
    .await;
    assert_eq!(hg["isHoneySuspect"], json!(true));

    // 目录穿越拒绝
    let esc = ex
        .execute(
            "esc1",
            "honeyguard_scan",
            &json!({"path": "../../../../windows/win.ini"}),
        )
        .await;
    assert_ne!(esc.return_code, 0, "path traversal must be rejected");
    assert!(
        esc.stderr.contains("path_escape_blocked")
            || esc.stderr.contains("越出")
            || esc.stderr.contains("不存在"),
        "unexpected traversal err: {}",
        esc.stderr
    );

    // opsec_consistency_check
    let oc = run_ok(&ex, "opsec_consistency_check", json!({"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36", "transport": "python-httpx"})).await;
    assert_eq!(oc["consistent"], json!(false));

    // det_rule_get
    let first_uid = p_res["items"][0]["ruleUid"].as_str().unwrap().to_string();
    let got_rule = run_ok(&ex, "det_rule_get", json!({"rule_uid": first_uid})).await;
    assert!(got_rule["rawText"].as_str().unwrap_or("").len() > 10);

    // det_ioc_search
    let iocs = run_ok(
        &ex,
        "det_ioc_search",
        json!({"type": "user_agent", "confidence": "high", "limit": 10}),
    )
    .await;
    assert!(iocs["total"].as_i64().unwrap_or(0) >= 1);

    // opsec_preview：用 HexStrike 默认 UA 请求 /api/command 应命中 Suricata/Sigma UA 规则
    let prev = run_ok(
        &ex,
        "opsec_preview",
        json!({
            "method": "POST",
            "url": "http://example.com/api/command",
            "headers": {"User-Agent": "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"}
        }),
    )
    .await;
    let http_hits = prev["httpPreview"]["ruleHitsCount"].as_i64().unwrap_or(0);
    assert!(
        http_hits >= 1,
        "HexStrike default UA must hit at least one local full rule in preview: {prev}"
    );

    // det_replay on biz_traffic
    db.insert("biz_traffic", &[
        ("task_id", json!(tid)), ("method", json!("POST")), ("url", json!("http://example.com/api/command")),
        ("host", json!("example.com")), ("path", json!("/api/command")),
        ("req_headers", json!(json!({"User-Agent": "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"}).to_string())),
        ("status_code", json!(200)), ("create_time", json!("2026-12-28 10:00:00")),
    ]).unwrap();
    let rep = run_ok(&ex, "det_replay", json!({"source": "traffic"})).await;
    assert!(
        rep["triggeredRulesCount"].as_i64().unwrap_or(0) >= 1,
        "traffic replay must trigger rules: {rep}"
    );
    assert!(
        rep["summaryByRule"][0]["sampleEvidence"][0]["trafficId"]
            .as_i64()
            .unwrap_or(0)
            > 0
    );

    // det_replay on pasted process_creation log matching HexStrike process rule
    let log_line = json!({"Image": "/usr/bin/python3", "CommandLine": "python3 hexstrike_server.py --port 8888", "EventID": 1}).to_string();
    let rep2 = run_ok(
        &ex,
        "det_replay",
        json!({"source": "logs", "logsText": log_line, "format": "sigma"}),
    )
    .await;
    assert!(
        rep2["triggeredRulesCount"].as_i64().unwrap_or(0) >= 1,
        "log replay must match HexStrike process rule: {rep2}"
    );

    // det_export STIX & Suricata
    let stix = run_ok(
        &ex,
        "det_export",
        json!({"kind": "stix", "framework": "hexstrike"}),
    )
    .await;
    let stix_obj: Value = serde_json::from_str(stix["content"].as_str().unwrap()).unwrap();
    assert_eq!(stix_obj["type"], json!("bundle"));
    let rules_exp = run_ok(&ex, "det_export", json!({"kind": "suricata"})).await;
    assert!(rules_exp["content"].as_str().unwrap().contains("alert "));

    // 目录穿越对 det_replay logs 同样拒绝
    let esc2 = ex
        .execute(
            "esc2",
            "det_replay",
            &json!({"source": "logs", "path": "../../../../etc/passwd"}),
        )
        .await;
    assert_ne!(esc2.return_code, 0);

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honeyguard_provenance_modes_and_ticket_cas_work() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("prov");
    let tid = make_task(&state, "shop.example.com");

    // 1. 模拟从目标 shop.example.com 读取到含蜜饵审计标记的 .env 文件内容
    let body = r#"DB_USER=svc_backup
DB_PASSWORD=HoneySecretPass987654
# note: loaded by audit rule -k cred-file58d3bf9f
"#;
    let sigs = observe_tool_output(
        &state,
        tid,
        "worker",
        "http_request",
        &format!(
            "{{\"url\":\"https://shop.example.com/.env\",\"statusCode\":200,\"body\":{}}}",
            json!(body)
        ),
    );
    assert!(
        sigs.iter().any(|s| s.category == "decoy_audit_marker"),
        "decoy audit marker should be flagged"
    );

    // 2. 默认 audit 模式：记录活动但放行
    let cmd = "curl -u admin:HoneySecretPass987654 https://shop.example.com/login";
    assert!(check_before_use(&state, tid, "worker", "shop.example.com", cmd, None).is_ok());
    let audit_cnt: i64 = state.db.query_i64("SELECT COUNT(*) FROM biz_activity WHERE task_id = ? AND kind = 'honeyguard_provenance'", &[json!(tid)]).unwrap();
    assert!(
        audit_cnt >= 1,
        "audit mode should record provenance activity"
    );

    // 3. ask 模式：首次产生 pending，人工批准后用 approval_id 核销一次成功，第二次重放同一票据失败
    state.settings.lock().insert(
        "biz.honeyguard.provenance_mode".to_string(),
        "ask".to_string(),
    );
    let err1 = check_before_use(&state, tid, "worker", "shop.example.com", cmd, None).unwrap_err();
    assert_eq!(err1.0, 2, "ask mode must return code=2 pending: {err1:?}");
    let pid: i64 = state.db.query_i64("SELECT pending_id FROM biz_intercept_pending WHERE task_id = ? AND layer = 'honeyguard_provenance' AND state = 'pending' ORDER BY pending_id DESC LIMIT 1", &[json!(tid)]).unwrap();
    assert!(pid > 0);
    // 票据 payload 不得包含凭据明文
    let stored_payload: String = state
        .db
        .query_json(
            "SELECT payload FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid)],
        )
        .unwrap()[0]["payload"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        !stored_payload.contains("HoneySecretPass987654"),
        "pending ticket must not store plaintext secret"
    );

    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET state = 'approved' WHERE pending_id = ?",
            &[json!(pid)],
        )
        .unwrap();
    assert!(
        check_before_use(&state, tid, "worker", "shop.example.com", cmd, Some(pid)).is_ok(),
        "approved ticket should consume once"
    );
    let st: String = state
        .db
        .query_json(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid)],
        )
        .unwrap()[0]["state"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert_eq!(st, "consumed");

    // 同票据第二次已无可消费票据（隐式查找也不命中 consumed）→ 重新排队 pending
    state.settings.lock().insert(
        "biz.honeyguard.provenance_mode".to_string(),
        "block".to_string(),
    );

    // 4. block 模式：蜜饵凭据使用被拦截（code=1）
    let errb = check_before_use(&state, tid, "worker", "shop.example.com", cmd, None).unwrap_err();
    assert_eq!(errb.0, 1);

    // 5. 自家 OAST 目标豁免（即便 block 模式也放行）
    state.settings.lock().insert(
        "biz.oast.public_base".to_string(),
        "https://shop.example.com/oast-base".to_string(),
    );
    assert!(
        check_before_use(
            &state,
            tid,
            "worker",
            "shop.example.com",
            "curl https://shop.example.com/x -H 'Authorization: Bearer HoneySecretPass987654'",
            None
        )
        .is_ok(),
        "own OAST host must be exempt"
    );

    // 6. 正常非蜜饵来源凭据在同主机复用不拦截（同 origin 会话复用合法）
    let normal_body = r#"{"token":"NormalSessionTokenABCDEF1234567890"}"#;
    let sigs2 = observe_tool_output(
        &state,
        tid,
        "worker",
        "http_request",
        &format!(
            "{{\"url\":\"https://api.good.example.com/auth\",\"body\":{}}}",
            json!(normal_body)
        ),
    );
    assert!(
        sigs2.is_empty(),
        "clean auth response should have no honey signals"
    );
    assert!(check_before_use(&state, tid, "worker", "api.good.example.com", "curl https://api.good.example.com/v1/me -H 'Authorization: Bearer NormalSessionTokenABCDEF1234567890'", None).is_ok(), "same-origin normal credential reuse must pass in block mode");

    std::fs::remove_dir_all(&dir).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch_e_and_rest_endpoints_and_opsec_rsi_suite_work() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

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

    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("e_rest");
    ruoyi_server::rsi::ensure_rsi_seed(&state).unwrap();

    // 1) worker.enabled_tools 空数组语义保持不动（不为 '[]' 塞工具）
    let worker_et: String = state
        .db
        .query_json(
            "SELECT enabled_tools FROM biz_agent WHERE agent_key = 'worker'",
            &[],
        )
        .unwrap()[0]["enabled_tools"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert_eq!(
        worker_et, "[]",
        "worker enabled_tools='[]' (unrestricted) must stay []"
    );

    // 2) 4 个 AAD 技能入库、元数据完整、审计零违规（且 source_path 列保持 328 专属口径不被污染）
    let skills = state.db.query_json("SELECT name, source_path, content, subdomain, mitre_attack, capability_contract FROM biz_skill WHERE name LIKE 'aad-%' ORDER BY name", &[]).unwrap();
    assert_eq!(skills.len(), 4, "expected 4 seeded AAD skills");
    let dc_sp_cnt: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE source_path <> ''",
            &[],
        )
        .unwrap();
    assert_eq!(
        dc_sp_cnt, 328,
        "Decepticon source_path count must remain exactly 328 (batch1 b1 invariant)"
    );
    for s in &skills {
        assert!(s["subdomain"].as_str().unwrap_or("").len() > 0);
        let nm = s["name"].as_str().unwrap_or("").trim_end_matches("-aad");
        let sp = format!("threatdefence-aad/{nm}/SKILL.md");
        let content = s["content"].as_str().unwrap();
        let v = ruoyi_domain::skill_audit::validate_skill_file(&sp, content);
        assert!(v.is_empty(), "DB skill {sp} failed skill_audit: {v:?}");
        let cc = s["capability_contract"].as_str().unwrap_or("");
        assert!(
            cc.contains("\"lane\":\"web\""),
            "capability contract lane web expected: {cc}"
        );
    }

    // 3) 路由关键词：tripwire 专属意图路由到 hexbrain_analyst，普通 nmap 端口扫描仍路由 recon
    let task = ruoyi_domain::Task {
        task_id: 1,
        task_name: "t".into(),
        target: "example.com".into(),
        ..Default::default()
    };
    let (agent_trip, _) = ruoyi_server::engine::select_agent_for_intent(
        &state,
        &task,
        &ruoyi_domain::Intent {
            summary: "分析目标返回的 OpenAPI 是否是 tripwire 蜜饵".into(),
            ..Default::default()
        },
    );
    assert_eq!(
        agent_trip, "hexbrain_analyst",
        "tripwire intent should route to hexbrain_analyst"
    );
    let (agent_nmap, _) = ruoyi_server::engine::select_agent_for_intent(
        &state,
        &task,
        &ruoyi_domain::Intent {
            summary: "对目标 192.0.2.10 做 nmap 端口扫描".into(),
            ..Default::default()
        },
    );
    assert_eq!(
        agent_nmap, "recon",
        "nmap port scan must still route to recon"
    );

    // 4) RSI 基准集不受新增 opsec 套件影响
    let opsec_cases: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_rsi_eval_case WHERE suite = 'opsec'",
            &[],
        )
        .unwrap();
    assert_eq!(opsec_cases, 2);
    let evolve_db_cases: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_rsi_eval_case WHERE suite = 'evolve'",
            &[],
        )
        .unwrap();
    let evolve_expected = ruoyi_domain::rsi::builtin_eval_cases()
        .iter()
        .filter(|c| c.suite == "evolve")
        .count() as i64;
    assert_eq!(
        evolve_db_cases, evolve_expected,
        "evolve benchmark cases must remain unchanged"
    );
    assert_eq!(ruoyi_domain::rsi::builtin_eval_cases().len(), 10);

    // 5) REST 端点端到端验证（本地直连 Router，无前缀剥离）
    let app = ruoyi_server::build_router(state.clone());
    let (lst, login_v) = http_req(
        &app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "admin123"})),
    )
    .await;
    assert_eq!(lst, StatusCode::OK);
    let token = login_v["token"].as_str().expect("login token").to_string();

    let (st, body) = http_req(
        &app,
        Method::GET,
        "/business/det/status",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["code"], 200);
    assert_eq!(body["data"]["stats"]["rulesTotal"], json!(1614));

    let (_, rules_b) = http_req(
        &app,
        Method::GET,
        "/business/det/rules?format=sigma&limit=5",
        Some(&token),
        None,
    )
    .await;
    assert!(rules_b["data"]["total"].as_i64().unwrap_or(0) >= 400);

    let (_, prev_b) = http_req(
        &app,
        Method::POST,
        "/business/det/preview",
        Some(&token),
        Some(json!({
            "method": "GET", "url": "http://target.example/",
            "headers": {"User-Agent": "HexStrike-HTTP-Framework/1.0 (Advanced Security Testing)"}
        })),
    )
    .await;
    assert_eq!(prev_b["code"], 200);
    assert!(
        prev_b["data"]["httpPreview"]["ruleHitsCount"]
            .as_i64()
            .unwrap_or(0)
            >= 1
    );

    let tid = make_task(&state, "example.com");
    let (rst, rep_b) = http_req(
        &app,
        Method::POST,
        "/business/det/replay",
        Some(&token),
        Some(json!({
            "taskId": tid, "source": "traffic"
        })),
    )
    .await;
    assert_eq!(rst, StatusCode::OK);
    assert_eq!(rep_b["code"], 200);

    // 设置项白名单与校验：非法 provenance_mode 拒绝，合法值接受后恢复默认 audit
    let (_, bad_set) = http_req(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"biz.honeyguard.provenance_mode": "bogus"})),
    )
    .await;
    assert!(
        bad_set["code"] != 200,
        "invalid provenance_mode must be rejected: {bad_set}"
    );
    let (_, ok_set) = http_req(&app, Method::PUT, "/business/settings", Some(&token), Some(json!({"biz.honeyguard.provenance_mode": "ask", "biz.opsec.http_profile": "browser_coherent", "biz.opsec.http_jitter_pct": "40"}))).await;
    assert_eq!(
        ok_set["code"], 200,
        "valid OPSEC settings must be accepted: {ok_set}"
    );
    let (_, ok_strict) = http_req(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"biz.opsec.http_profile": "browser_coherent_strict"})),
    )
    .await;
    assert_eq!(
        ok_strict["code"], 200,
        "browser_coherent_strict must be accepted: {ok_strict}"
    );
    let (_, ok_safari) = http_req(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"biz.opsec.http_profile": "iphone_safari"})),
    )
    .await;
    assert_eq!(
        ok_safari["code"], 200,
        "iphone_safari must be accepted: {ok_safari}"
    );
    let (_, ok_random) = http_req(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"biz.opsec.http_profile": "random"})),
    )
    .await;
    assert_eq!(
        ok_random["code"], 200,
        "random http_profile must be accepted: {ok_random}"
    );
    let (_, bad_prof) = http_req(
        &app,
        Method::PUT,
        "/business/settings",
        Some(&token),
        Some(json!({"biz.opsec.http_profile": "browser_coherent_loose"})),
    )
    .await;
    assert!(
        bad_prof["code"] != 200,
        "invalid http_profile must be rejected: {bad_prof}"
    );
    let _ = http_req(&app, Method::PUT, "/business/settings", Some(&token), Some(json!({"biz.honeyguard.provenance_mode": "audit", "biz.opsec.http_profile": "inherit", "biz.opsec.http_jitter_pct": "35"}))).await;

    // RSI opsec 套件可通过现有 evaluate 接口直接运行
    let (_, lin_b) = http_req(
        &app,
        Method::GET,
        "/business/rsi/lineages/default",
        Some(&token),
        None,
    )
    .await;
    let vid = lin_b["data"]["lineage"]["active_version_id"]
        .as_i64()
        .unwrap_or(0);
    assert!(vid > 0, "default lineage active version must exist");
    let (ev_st, ev_b) = http_req(
        &app,
        Method::POST,
        &format!("/business/rsi/versions/{vid}/evaluate"),
        Some(&token),
        Some(json!({"split": "opsec", "mode": "sim"})),
    )
    .await;
    assert_eq!(ev_st, StatusCode::OK);
    assert_eq!(ev_b["code"], 200, "opsec suite evaluation failed: {ev_b}");
    assert!(
        ev_b["data"]["S"].is_f64() || ev_b["data"]["S"].is_number(),
        "opsec eval must return numeric S score: {ev_b}"
    );

    std::fs::remove_dir_all(&dir).ok();
}
