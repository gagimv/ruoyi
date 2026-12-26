//! 批次 1（P0/P1 安全与逻辑缺陷）专项回归测试：
//! 覆盖 P0-1 凭据信封加密与迁移、P0-2 CORS 同源默认（单测见 lib.rs）、P0-4 严格出口代理、
//! P0-5 Agent 范围自授权收敛与公共后缀/宽网段拒绝、P1-1 bash 白名单与 sliver 非强制、
//! P1-2 kill_work 取消与 Harness 运行时取消、P1-3 steer_work 精准一次性投递、
//! P1-4 prove_goal 证据语义与 gate 保留、4.6-1 审批票据原子 CAS、P1-6 墙钟 deadline 列。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::{seal_secret, sha256_hex};
use ruoyi_core::time::now_string;
use ruoyi_domain::{Goal, Intent, ScopeEntry, Task, validate_scope_entry};
use ruoyi_harness::http::{HttpRequestSpec, send_http_resilient_policy};
use ruoyi_harness::provider::{ModelProvider, ModelRequest, ModelResponse};
use ruoyi_harness::{BashExecutor, HarnessRuntime, RunOptions, ToolExecutor, Usage};
use ruoyi_server::agent_contract::agent_base_allowed_names;
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::routes::tools::{evaluate_action, strict_proxy_enabled};
use ruoyi_server::secret::{decrypt, encrypt};
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state(tag: &str) -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-p0p1-{tag}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        data_enc_key: format!("p0p1-test-master-key-{tag}-strong-random-material"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn make_task(state: &AppState, target: &str, title: &str) -> i64 {
    state
        .db
        .create_task(
            &Task {
                task_name: title.into(),
                target: target.into(),
                goal: "批次1回归验证".into(),
                status: "running".into(),
                mode: "mock".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap()
}

fn exec_for(
    state: &AppState,
    tid: i64,
    intent_id: i64,
    actor: &str,
    workdir: &std::path::Path,
) -> AgentToolExecutor {
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.to_path_buf(),
        actor.to_string(),
        intent_id,
        true,
    );
    if actor == "planner" {
        ex.with_allowed_tools(
            [
                "add_task_scope",
                "steer_work",
                "kill_work",
                "record_fact",
                "prove_goal",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        )
    } else {
        ex
    }
}

fn parse_out(r: &ruoyi_harness::Receipt) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(r.stdout.trim()) {
        return v;
    }
    for line in r.stdout.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    json!({})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p0_1_secret_envelope_v1_and_legacy_migration() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = AppConfig {
        data_enc_key: "master-data-key-A".into(),
        jwt_secret: "jwt-secret-current".into(),
        ..Default::default()
    };
    let sealed = ruoyi_server::datakey::seal_data(&cfg, "S3cret!密码");
    assert!(sealed.starts_with("v1:"), "{sealed}");
    assert_eq!(
        ruoyi_server::datakey::open_data(&cfg, &sealed).as_deref(),
        Ok("S3cret!密码")
    );

    // 错误密钥 / 篡改密文必须显式报错，绝不静默返回空串或密文
    let wrong = AppConfig {
        data_enc_key: "master-data-key-WRONG".into(),
        ..cfg.clone()
    };
    assert!(ruoyi_server::datakey::open_data(&wrong, &sealed).is_err());
    let mut tampered = sealed.clone().into_bytes();
    let n = tampered.len();
    tampered[n - 3] ^= 0x01;
    let tampered = String::from_utf8(tampered).unwrap();
    assert!(ruoyi_server::datakey::open_data(&cfg, &tampered).is_err());

    // 旧版 HMAC-CTR(jwt_secret) 密文读取时自动迁移为 v1:
    let (_state, _dir) = test_state("migrate");
    let st = _state;
    let legacy = seal_secret(b"jwt-secret-current", "legacy-ssh-pass");
    let cid = st
        .db
        .insert(
            "biz_credential",
            &[
                ("name", json!("p0-cred-test")),
                ("username", json!("root")),
                ("secret", json!(legacy)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let opened = ruoyi_server::datakey::open_row_secret(
        &cfg,
        &st.db,
        "biz_credential",
        "credential_id",
        cid,
        &legacy,
    )
    .unwrap();
    assert_eq!(opened, "legacy-ssh-pass");
    let after: String = st
        .db
        .query_one(
            "SELECT secret FROM biz_credential WHERE credential_id = ?",
            &[json!(cid)],
        )
        .unwrap()
        .unwrap()["secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(after.starts_with("v1:"), "迁移后应落库为 v1: {after}");
    assert_eq!(
        ruoyi_server::datakey::open_data(&cfg, &after).unwrap(),
        "legacy-ssh-pass"
    );

    // biz_llm_profile.api_key 使用 enc:v1: AES-GCM：轮换 RUOYI_JWT_SECRET 后旧密钥仍能解密（保护 #64 通道 key）
    // 历史部署未显式设置 RUOYI_JWT_SECRET（密文由默认 JWT 密钥派生），升级轮换 jwt_secret 后仍可解密
    let cfg_old = AppConfig {
        jwt_secret: ruoyi_core::crypto::DEFAULT_JWT_SECRET.into(),
        data_enc_key: "unused".into(),
        ..Default::default()
    };
    let api_key_enc = encrypt(&cfg_old, "sk-live-channel-64-key");
    assert!(api_key_enc.starts_with("enc:v1:"));
    let cfg_rotated = AppConfig {
        jwt_secret: "brand-new-jwt-secret".into(),
        data_enc_key: "new-data-key".into(),
        ..Default::default()
    };
    assert_eq!(
        decrypt(&cfg_rotated, &api_key_enc),
        "sk-live-channel-64-key"
    );
    let _ = ScopeEntry::default();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p0_4_strict_proxy_fail_closed_and_policy() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 本地直接目标监听器：统计直连命中次数
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = std::sync::Arc::new(AtomicUsize::new(0));
    let hits2 = hits.clone();
    tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = listener.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        }
    });
    let mut spec = HttpRequestSpec::new("GET", &format!("http://127.0.0.1:{port}/probe"));
    spec.timeout_s = 5;
    // 严格策略：代理不可达（127.0.0.1:1）时禁止直连
    let err = send_http_resilient_policy(&spec, None, Some("http://127.0.0.1:1"), false)
        .await
        .unwrap_err();
    assert!(err.contains("[egress_strict]"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "严格模式禁止直连绕过");

    // 非严格策略：允许回退直连并命中目标
    let (receipt, fallback) =
        send_http_resilient_policy(&spec, None, Some("http://127.0.0.1:1"), true)
            .await
            .expect("非严格回退应成功直连");
    assert_eq!(receipt.status_code, 200);
    assert!(fallback.is_some(), "回退直连应返回代理失败原因");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (_state, _dir) = test_state("proxy");
    assert!(strict_proxy_enabled(&_state), "默认应为严格出口代理");
    _state
        .settings
        .lock()
        .insert("biz.egress.strict_proxy".into(), "false".into());
    assert!(!strict_proxy_enabled(&_state));
}

#[test]
fn p0_5_scope_validation_and_auto_approve_default() {
    assert!(validate_scope_entry("com", "domain").is_err());
    assert!(validate_scope_entry("co.uk", "domain").is_err());
    assert!(validate_scope_entry("0.0.0.0/0", "cidr").is_err());
    assert!(validate_scope_entry("10.0.0.0/8", "cidr").is_err());
    assert!(validate_scope_entry("example.com", "domain").is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p0_5_and_p1_1_agent_scope_and_bash_whitelist() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state("scope-tools");
    let tid = make_task(&state, "example.com", "scope-test");

    let n = state
        .db
        .execute("UPDATE sys_config SET config_value = 'all' WHERE config_key = 'biz.scope.auto_approve'", &[])
        .unwrap();
    if n == 0 {
        state.db.execute(
            "INSERT INTO sys_config (config_name, config_key, config_value, config_type, create_time, update_time) VALUES ('scope auto approve', 'biz.scope.auto_approve', 'all', 'Y', '', '')",
            &[],
        ).unwrap();
    }
    // 即便 auto_approve 配成 all，Agent 自申请范围也绝不能拿到 approved / is_authorized
    let planner = exec_for(&state, tid, 0, "planner", &dir);
    let r = planner
        .execute(
            "t1",
            "add_task_scope",
            &json!({"target": "new.example.org", "scope_type": "domain"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let v = parse_out(&r);
    assert_eq!(v["state"], "pending", "{v}");
    let scopes = state.db.list_scopes(tid).unwrap();
    let added = scopes
        .iter()
        .find(|s| s.target == "new.example.org")
        .unwrap();
    assert_ne!(added.state, "approved");
    assert_eq!(added.source, "agent");

    // 白名单仅 http_request 时：bash 与 sliver_* 都不可见、不可执行
    state
        .db
        .insert(
            "biz_agent",
            &[
                ("agent_key", json!("p0p1-nobash")),
                ("agent_name", json!("p0p1-nobash")),
                ("enabled_tools", json!("[\"http_request\"]")),
                ("enabled", json!(1)),
            ],
        )
        .unwrap();
    let allowed = agent_base_allowed_names(&state, "p0p1-nobash", None);
    assert!(
        !allowed.contains("bash"),
        "白名单不含 bash 时绝不能放行 bash"
    );
    assert!(
        !allowed.contains("sliver_status"),
        "sliver 不应强制塞入受限白名单"
    );
    let ex = exec_for(&state, tid, 0, "worker", &dir).with_agent_key("p0p1-nobash");
    let r = ex
        .execute("t-bash", "bash", &json!({"command": "echo should_not_run"}))
        .await;
    assert_ne!(r.return_code, 0);
    assert!(r.stderr.contains("contract_blocked"), "{}", r.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_2_kill_and_p1_3_steer_delivery_and_ticket_cas() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state("steer-kill");
    let tid = make_task(&state, "127.0.0.1", "steer-kill-task");

    let mk_intent = |summary: &str| {
        state
            .db
            .create_intent(&Intent {
                task_id: tid,
                summary: summary.into(),
                state: "running".into(),
                ..Default::default()
            })
            .unwrap()
    };
    let ia = mk_intent("意图A");
    let ib = mk_intent("意图B");

    let planner = exec_for(&state, tid, 0, "planner", &dir);
    let r = planner
        .execute(
            "s1",
            "steer_work",
            &json!({"intent_id": ia, "message": "立即改测 /admin 接口"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);

    // planner consume_hints 不得吞掉 steer，也不得标 consumed=1
    let consumed = ruoyi_server::engine::consume_hints(&state, tid);
    assert!(
        consumed.iter().all(|h| h["kind"] != "steer"),
        "{consumed:?}"
    );
    let still_unconsumed: i64 = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'steer' AND consumed = 0", &[json!(tid)])
        .unwrap();
    assert_eq!(still_unconsumed, 1);

    // A 第一次工具调用：收到平台纠偏指令，原调用（record_fact）不执行
    let ex_a = exec_for(&state, tid, ia, "worker-a", &dir);
    let r1 = ex_a
        .execute(
            "a1",
            "record_fact",
            &json!({"title": "不应落库的事实A", "content": "x"}),
        )
        .await;
    assert_eq!(r1.return_code, 1);
    assert!(
        r1.stderr.contains("平台指令") && r1.stderr.contains("本次原工具调用"),
        "{}",
        r1.stderr
    );
    assert!(r1.stderr.contains("立即改测 /admin 接口"));

    // B 不受 A 的 steer 影响，正常执行
    let ex_b = exec_for(&state, tid, ib, "worker-b", &dir);
    let rb = ex_b
        .execute(
            "b1",
            "record_fact",
            &json!({"title": "意图B正常事实", "content": "ok"}),
        )
        .await;
    assert_eq!(rb.return_code, 0, "{}", rb.stderr);

    // A 第二次调用：steer 已消费，正常执行并落库
    let r2 = ex_a
        .execute(
            "a2",
            "record_fact",
            &json!({"title": "A纠偏后落库事实", "content": "y"}),
        )
        .await;
    assert_eq!(r2.return_code, 0, "{}", r2.stderr);

    // kill_work：真实终止运行中意图；后续工具调用被拒绝，DB 终态不被覆盖
    let _rx_cancel = state.register_intent_cancel(ia);
    let rk = planner
        .execute(
            "k1",
            "kill_work",
            &json!({"intent_id": ia, "reason": "方向无价值"}),
        )
        .await;
    assert_eq!(rk.return_code, 0, "{}", rk.stderr);
    assert!(
        state.intent_cancel_flag(ia),
        "kill_work 应触发运行期取消信号"
    );
    let rafter = ex_a
        .execute(
            "a3",
            "record_fact",
            &json!({"title": "被杀后不应执行", "content": "z"}),
        )
        .await;
    assert_eq!(rafter.return_code, 1);
    assert!(rafter.stderr.contains("cancelled"), "{}", rafter.stderr);
    let db_state: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intent WHERE intent_id = ?",
            &[json!(ia)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(db_state, "stopped");

    // 4.6-1 审批票据原子 CAS：8 线程并发消费同一 approved 票据，恰好 1 个 allow
    let cmd = "echo cas-ticket-p0-test-unique";
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("rule_name", json!("cas-test-ask-rule")),
                ("rule_kind", json!("command")),
                ("pattern", json!("echo cas-ticket-p0-test*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("match_type", json!("glob")),
                ("priority", json!(9999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let payload_hash = sha256_hex(cmd.as_bytes())[..16].to_string();
    let aid = state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid)),
                ("kind", json!("command")),
                ("payload", json!(cmd)),
                ("payload_hash", json!(payload_hash)),
                ("action", json!("ask")),
                ("state", json!("approved")),
                ("requested_by", json!("tester")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = state.clone();
        handles.push(std::thread::spawn(move || {
            evaluate_action(&st, tid, "command", cmd, "tester", false, Some(aid))
                .unwrap()
                .action
        }));
    }
    let mut allow_count = 0;
    for h in handles {
        let act = h.join().unwrap();
        if act == "allow" {
            allow_count += 1;
        }
    }
    assert_eq!(allow_count, 1, "审批票据必须且只能被消费一次");
}

struct SlowProvider;

#[async_trait::async_trait]
impl ModelProvider for SlowProvider {
    async fn complete(&self, _req: ModelRequest) -> Result<ModelResponse, String> {
        tokio::time::sleep(Duration::from_secs(30)).await;
        Ok(ModelResponse {
            content: "should never reach here".into(),
            tool_calls: Vec::new(),
            usage: Usage::default(),
            finish_reason: "stop".into(),
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_2_harness_runtime_cancels_slow_model_and_bash() {
    // 1) 慢模型调用 200ms 后被取消（原本 30s）
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-cancel-model-{}",
        uuid::Uuid::new_v4().simple()
    ));
    let mut opts = RunOptions::new(777001, "测试取消慢模型", dir.join("w1"));
    opts.max_turns = 3;
    opts.bash_enabled = false;
    let (tx, rx) = tokio::sync::watch::channel(false);
    opts.cancel_rx = Some(rx);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(true);
    });
    let executor = BashExecutor::new(dir.join("w1"));
    let started = std::time::Instant::now();
    let rep = tokio::time::timeout(
        Duration::from_secs(5),
        HarnessRuntime::run(&SlowProvider, &executor, &opts),
    )
    .await
    .expect("取消必须在 5 秒内生效，不能等满 30s 慢模型")
    .unwrap();
    assert_eq!(rep.status, "cancelled", "{:?}", rep.status);
    assert!(started.elapsed() < Duration::from_secs(5));

    // 2) 真实 bash 长命令 sleep 30 在取消信号发出后数秒内终止
    let mut opts2 = RunOptions::new(777002, "测试取消长 bash", dir.join("w2"));
    opts2.max_turns = 3;
    opts2.bash_enabled = true;
    let (tx2, rx2) = tokio::sync::watch::channel(false);
    opts2.cancel_rx = Some(rx2);
    struct BashThenIdle;
    #[async_trait::async_trait]
    impl ModelProvider for BashThenIdle {
        async fn complete(&self, req: ModelRequest) -> Result<ModelResponse, String> {
            if req.messages.iter().any(|m| m.role == "tool") {
                return Ok(ModelResponse {
                    content: "done".into(),
                    tool_calls: Vec::new(),
                    usage: Usage::default(),
                    finish_reason: "stop".into(),
                });
            }
            Ok(ModelResponse {
                content: "run sleep".into(),
                tool_calls: vec![ruoyi_harness::provider::ToolCall {
                    id: "call_sleep_1".into(),
                    name: "bash".into(),
                    arguments: json!({"command": "sleep 30", "timeout_s": 60}),
                }],
                usage: Usage::default(),
                finish_reason: "tool_calls".into(),
            })
        }
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = tx2.send(true);
    });
    let executor2 = BashExecutor::new(dir.join("w2"));
    let t0 = std::time::Instant::now();
    let rep2 = tokio::time::timeout(
        Duration::from_secs(8),
        HarnessRuntime::run(&BashThenIdle, &executor2, &opts2),
    )
    .await
    .expect("取消 bash 必须在 8 秒内完成");
    assert!(t0.elapsed() < Duration::from_secs(8));
    if let Ok(rep2) = rep2 {
        assert_eq!(rep2.status, "cancelled", "{}", rep2.status);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p1_4_prove_goal_fact_preserved_by_gate_and_p1_6_deadline_cols() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = test_state("prove-goal");
    let tid = make_task(&state, "127.0.0.1", "prove-goal-task");
    let gid = state
        .db
        .create_goal(&Goal {
            task_id: tid,
            title: "确认目标存在开放 HTTP 服务".into(),
            acceptance: "确认 Web 服务可达；记录开放端口".into(),
            status: "open".into(),
            goal_met: false,
            ..Default::default()
        })
        .unwrap();

    let ex = exec_for(&state, tid, 0, "planner", &dir);
    let r = ex
        .execute(
            "f1",
            "record_fact",
            &json!({"title": "HTTP 200", "content": "确认 Web 服务可达且 80 端口开放"}),
        )
        .await;
    assert_eq!(r.return_code, 0, "{}", r.stderr);
    let fact_node = parse_out(&r)["nodeId"].as_i64().unwrap();
    assert!(fact_node > 0);

    // 验收标准按分号有 2 条，但只提供 1 条未标 criterion 的 fact 证据：普通标准不应强制 high/critical 或条数>=2
    let rp = ex
        .execute(
            "p1",
            "prove_goal",
            &json!({"goal_id": gid, "reason": "一条事实同时覆盖可达与端口确认", "proofs": [{"evidence_id": fact_node}]}),
        )
        .await;
    assert_eq!(rp.return_code, 0, "{}", rp.stderr);

    // 即便 gate 关键词启发式判定未命中，显式 prove_goal（proved_at 非空）必须保留
    let _ = ruoyi_server::engine::evaluate_and_persist_gate(&state, tid);
    let g = state.db.get_goal(gid).unwrap().unwrap();
    assert!(
        g.goal_met,
        "prove_goal 后 goal_met 不得被 gate 覆盖回 false"
    );
    assert_eq!(g.status, "met");
    let proved_at: String = state
        .db
        .query_one(
            "SELECT proved_at FROM biz_goal WHERE goal_id = ?",
            &[json!(gid)],
        )
        .unwrap()
        .unwrap()["proved_at"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(!proved_at.is_empty(), "prove_goal 必须落库 proved_at");

    // P1-6 biz_task 绝对墙钟列存在可写
    state
        .db
        .execute(
            "UPDATE biz_task SET first_run_at = ?, deadline_at = ? WHERE task_id = ?",
            &[
                json!(1_700_000_000_000i64),
                json!(1_700_000_060_000i64),
                json!(tid),
            ],
        )
        .unwrap();
    let dl: i64 = state
        .db
        .query_i64(
            "SELECT deadline_at FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(dl, 1_700_000_060_000);
}
