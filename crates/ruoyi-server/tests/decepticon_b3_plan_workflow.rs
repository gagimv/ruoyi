//! Decepticon 移植批次 3 专项回归：
//! - commit_plan_dag：expected_revision 乐观锁、整图校验（重复键/自环/环/缺失引用/缺事实生产者）、
//!   前向引用允许、事实声明、ready frontier；
//! - revoke_fact：事实撤销后下游 depends_on 传递失效、any_of 存活分支保留、plan_revision 递增；
//! - workflow_guide：内置工作流种子、任务首次 pin 不可变快照、按角色切片、篡改快照拒绝。

use ruoyi_core::config::AppConfig;
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::{AgentToolExecutor, domain_tool_specs};
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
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
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-dcb3-{tag}-{}",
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
        data_enc_key: format!("dcb3-test-master-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn make_task(state: &AppState, target: &str) -> i64 {
    state
        .db
        .create_task(
            &ruoyi_domain::Task {
                task_name: format!("b3-{target}"),
                target: target.into(),
                goal: "batch3".into(),
                status: "running".into(),
                mode: "real".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap()
}

fn parse_json_loose(s: &str) -> Value {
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
    let r = ex.execute("b3-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "tool {tool} failed: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    parse_json_loose(&r.stdout)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3_plan_dag_commit_ready_and_revoke_cascade() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("plan");
    let tid = make_task(&state, "plan.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "planner".into(),
        0,
        true,
    )
    .with_agent_key("planner");

    let names: Vec<String> = domain_tool_specs()
        .iter()
        .filter_map(|s| s["function"]["name"].as_str().map(str::to_string))
        .collect();
    for n in ["commit_plan_dag", "revoke_fact", "workflow_guide"] {
        assert!(names.contains(&n.to_string()), "missing {n}");
    }

    // 过期 expected_revision 拒绝
    let stale = ex
        .execute(
            "p0",
            "commit_plan_dag",
            &json!({"expected_revision": 9, "nodes": [{"stable_key": "a", "summary": "do a"}]}),
        )
        .await;
    assert_eq!(stale.return_code, 1);
    assert!(stale.stderr.contains("过期"), "stderr={}", stale.stderr);

    // 非法图：重复键 / 环 / 缺事实生产者
    let dup = ex
        .execute(
            "p1",
            "commit_plan_dag",
            &json!({"expected_revision": 0, "nodes": [
                {"stable_key": "a", "summary": "do a"},
                {"stable_key": "a", "summary": "do a2"}
            ]}),
        )
        .await;
    assert_eq!(dup.return_code, 1);
    assert!(dup.stderr.contains("重复"), "stderr={}", dup.stderr);

    let cyc = ex
        .execute(
            "p2",
            "commit_plan_dag",
            &json!({"expected_revision": 0, "nodes": [
                {"stable_key": "a", "summary": "do a", "depends_on": ["b"]},
                {"stable_key": "b", "summary": "do b", "depends_on": ["a"]}
            ]}),
        )
        .await;
    assert_eq!(cyc.return_code, 1);
    assert!(cyc.stderr.contains("环"), "stderr={}", cyc.stderr);

    let no_prod = ex
        .execute(
            "p3",
            "commit_plan_dag",
            &json!({"expected_revision": 0, "nodes": [
                {"stable_key": "a", "summary": "do a", "required_fact_ids": ["fact-x"]}
            ]}),
        )
        .await;
    assert_eq!(no_prod.return_code, 1);
    assert!(no_prod.stderr.contains("事实"), "stderr={}", no_prod.stderr);

    // 合法整图提交（含前向引用 + any_of 存活分支）
    let ok = run_ok(
        &ex,
        "commit_plan_dag",
        json!({
            "expected_revision": 0,
            "facts": [{"fact_key": "f1", "title": "入口可达", "evidence_ref": "ev:1"}],
            "nodes": [
                {"stable_key": "n1", "summary": "prove entry", "required_fact_ids": ["f1"]},
                {"stable_key": "n2", "summary": "chain after n1", "depends_on": ["n1"]},
                {"stable_key": "n3", "summary": "alt path", "any_of": [["n1"], ["n6"]]},
                {"stable_key": "n4", "summary": "dep n1 again", "depends_on": ["n1"]},
                {"stable_key": "n5", "summary": "needs fact f1", "required_fact_ids": ["f1"]},
                {"stable_key": "n6", "summary": "independent alt", "depends_on": []}
            ]
        }),
    )
    .await;
    assert_eq!(ok["planRevision"], 1);
    let ready: Vec<String> = ok["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(ready.contains(&"n1".to_string()), "ready={ready:?}");
    assert!(ready.contains(&"n5".to_string()), "ready={ready:?}");
    assert!(ready.contains(&"n6".to_string()), "ready={ready:?}");
    assert!(!ready.contains(&"n2".to_string()), "n2 依赖 n1 未完成");

    // 幂等重试：相同 stable_key 不重复插入
    let again = run_ok(
        &ex,
        "commit_plan_dag",
        json!({
            "expected_revision": 1,
            "facts": [{"fact_key": "f1", "title": "入口可达", "evidence_ref": "ev:1"}],
            "nodes": [{"stable_key": "n1", "summary": "prove entry", "required_fact_ids": ["f1"]}]
        }),
    )
    .await;
    assert_eq!(again["created"].as_array().unwrap().len(), 0);
    assert_eq!(again["skipped"].as_array().unwrap().len(), 1);
    assert_eq!(again["planRevision"], 2);

    // 撤销事实 f1：n1/n2/n4/n5 传递失效；n3 因 any_of 仍有 n6 存活分支保留；n6 不受影响
    let rev = run_ok(
        &ex,
        "revoke_fact",
        json!({"fact_key": "f1", "reason": "入口实际不可达", "expected_revision": 2}),
    )
    .await;
    assert_eq!(rev["planRevision"], 3);
    let inv: Vec<String> = rev["invalidated"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["stableKey"].as_str().unwrap_or("").to_string())
        .collect();
    for k in ["n1", "n2", "n4", "n5"] {
        assert!(inv.contains(&k.to_string()), "应失效 {k}: {inv:?}");
    }
    assert!(
        !inv.contains(&"n3".to_string()),
        "any_of 仍有存活分支 n6 应保留: {inv:?}"
    );
    assert!(!inv.contains(&"n6".to_string()));
    let n1_row = state
        .db
        .query_one(
            "SELECT state, invalidated_reason AS ir FROM biz_intent WHERE task_id = ? AND stable_key = 'n1'",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(n1_row["state"], "blocked");
    assert!(!n1_row["ir"].as_str().unwrap_or("").is_empty());
    let n3_row = state
        .db
        .query_one(
            "SELECT state, invalidated_reason AS ir FROM biz_intent WHERE task_id = ? AND stable_key = 'n3'",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(n3_row["state"], "open");
    assert_eq!(n3_row["ir"], "");
    let fact_row = state
        .db
        .query_one(
            "SELECT verified, revoked_reason AS rr FROM biz_plan_fact WHERE task_id = ? AND fact_key = 'f1'",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(fact_row["verified"].as_i64().unwrap(), 0);
    assert_eq!(fact_row["rr"], "入口实际不可达");

    // 已撤销事实幂等
    let rev2 = run_ok(
        &ex,
        "revoke_fact",
        json!({"fact_key": "f1", "reason": "重复撤销"}),
    )
    .await;
    assert_eq!(rev2["alreadyRevoked"], true);

    // 事实重新声明后计划可继续演进（expected_revision=3）
    let ok3 = run_ok(
        &ex,
        "commit_plan_dag",
        json!({
            "expected_revision": 3,
            "facts": [{"fact_key": "f1", "title": "入口可达（新证据）", "evidence_ref": "ev:2"}],
            "nodes": [{"stable_key": "n7", "summary": "retry path", "required_fact_ids": ["f1"]}]
        }),
    )
    .await;
    assert_eq!(ok3["planRevision"], 4);
    let ready3: Vec<String> = ok3["ready"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(ready3.contains(&"n7".to_string()), "ready3={ready3:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3_workflow_snapshot_pin_and_role_slicing() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("workflow");
    let tid = make_task(&state, "wf.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();

    // 内置工作流已种入
    let wf = state
        .db
        .query_one(
            "SELECT workflow_key AS k, version AS v, purpose AS p, sha256 AS h, stages_json AS s FROM biz_workflow WHERE workflow_key = 'red-team' AND version = '2' AND purpose = 'execution'",
            &[],
        )
        .unwrap()
        .expect("builtin workflow red-team v2 should be seeded");
    assert_eq!(wf["h"].as_str().unwrap().len(), 64);
    assert!(wf["s"].as_str().unwrap().contains("verify"));

    let verifier = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "verifier".into(),
        0,
        true,
    )
    .with_agent_key("verifier");

    let g = run_ok(&verifier, "workflow_guide", json!({})).await;
    assert_eq!(g["workflowKey"], "red-team");
    assert_eq!(g["version"], "2");
    assert_eq!(g["sha256"].as_str().unwrap().len(), 64);
    let guide = g["guide"].as_str().unwrap();
    assert!(guide.contains("## Common"));
    assert!(guide.contains("## Agent: verifier"));
    assert!(guide.contains("verify_finding"));
    assert!(!guide.contains("## Agent: worker"));
    let stages: Vec<String> = g["stages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        stages,
        vec!["scope", "discover", "prove", "verify", "report"]
    );

    // 快照已 pin 到任务
    let snap_row = state
        .db
        .query_one(
            "SELECT workflow_snapshot AS ws, workflow_key AS wk, workflow_version AS wv FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap()
        .unwrap();
    let pinned: Value = serde_json::from_str(snap_row["ws"].as_str().unwrap()).unwrap();
    assert_eq!(pinned["sha256"], g["sha256"]);
    assert_eq!(snap_row["wk"], "red-team");
    assert_eq!(snap_row["wv"], "2");

    // 修改 biz_workflow 内容不影响已 pin 任务（不可变快照）
    state
        .db
        .execute(
            "UPDATE biz_workflow SET content = '## Common\nTAMPERED' WHERE workflow_key = 'red-team'",
            &[],
        )
        .unwrap();
    let g2 = run_ok(&verifier, "workflow_guide", json!({})).await;
    assert_eq!(g2["sha256"], g["sha256"]);
    assert!(g2["guide"].as_str().unwrap().contains("verify_finding"));

    // 未知角色仅返回 Common 段
    let unknown = run_ok(&verifier, "workflow_guide", json!({"role": "intruder"})).await;
    let ug = unknown["guide"].as_str().unwrap();
    assert!(ug.contains("## Common"));
    assert!(!ug.contains("## Agent:"));

    // 快照被篡改（sha 不匹配）必须拒绝
    state
        .db
        .execute(
            "UPDATE biz_task SET workflow_snapshot = ? WHERE task_id = ?",
            &[json!(r#"{"workflowKey":"red-team","version":"2","purpose":"execution","sha256":"deadbeef","content":"x"}"#), json!(tid)],
        )
        .unwrap();
    let bad = verifier
        .execute("wf-bad", "workflow_guide", &json!({}))
        .await;
    assert_eq!(bad.return_code, 1);
    assert!(bad.stderr.contains("哈希"), "stderr={}", bad.stderr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b3_unverified_fact_gating_and_cas_first_atomicity() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("fact-gate");
    let tid = make_task(&state, "dag.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "planner".into(),
        0,
        true,
    )
    .with_agent_key("planner");
    let wex = AgentToolExecutor::new(state.clone(), tid, workdir.clone(), "recon".into(), 0, true)
        .with_agent_key("recon");

    // 1) verified=false 的预期事实阻塞 required_fact_ids，record_plan_fact 附证据后解锁
    let c1 = run_ok(
        &ex,
        "commit_plan_dag",
        json!({
            "expected_revision": 0,
            "facts": [
                {"fact_key": "f_known", "title": "入口可达", "evidence_ref": "ev:1"},
                {"fact_key": "f_wait", "title": "预期拿到低权会话", "verified": false}
            ],
            "nodes": [
                {"stable_key": "n_a", "summary": "利用已知入口", "required_fact_ids": ["f_known"]},
                {"stable_key": "n_b", "summary": "拿到会话后横向", "required_fact_ids": ["f_wait"]}
            ]
        }),
    )
    .await;
    let ready1: Vec<&str> = c1["ready"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(ready1.contains(&"n_a"), "ready={ready1:?}");
    assert!(
        !ready1.contains(&"n_b"),
        "未核实事实不应放行 n_b: {ready1:?}"
    );
    assert!(state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_plan_fact WHERE task_id = ? AND fact_key = 'f_wait' AND verified = 1", &[json!(tid)])
        .unwrap_or(0) == 0);

    // 缺 evidence_ref 的 record_plan_fact 拒绝
    let bad_rec = wex
        .execute("r0", "record_plan_fact", &json!({"fact_key": "f_wait"}))
        .await;
    assert_eq!(bad_rec.return_code, 1, "stderr={}", bad_rec.stderr);
    // verified=true 但缺 evidence_ref 的 commit_plan_dag 拒绝且不递增 plan_revision
    let bad_v = ex.execute(
        "c-bad",
        "commit_plan_dag",
        &json!({"expected_revision": 1, "facts": [{"fact_key": "f_x", "verified": true}], "nodes": [{"stable_key": "nx", "summary": "x"}]}),
    ).await;
    assert_eq!(bad_v.return_code, 1, "stderr={}", bad_v.stderr);
    let rev_after_bad = state
        .db
        .query_i64(
            "SELECT COALESCE(plan_revision,0) FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert_eq!(rev_after_bad, 1, "前置校验失败不得推进 plan_revision");

    let rec = run_ok(
        &wex,
        "record_plan_fact",
        json!({"fact_key": "f_wait", "title": "已拿到低权会话", "evidence_ref": "evidence:42"}),
    )
    .await;
    let ready2: Vec<&str> = rec["ready"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        ready2.contains(&"n_b"),
        "核实事实后 n_b 应 ready: {ready2:?}"
    );

    // 2) 变更节点 bump plan_revision，未变更节点保持不变
    let c2 = run_ok(
        &ex,
        "commit_plan_dag",
        json!({
            "expected_revision": 1,
            "nodes": [
                {"stable_key": "n_a", "summary": "利用已知入口", "required_fact_ids": ["f_known"]},
                {"stable_key": "n_b", "summary": "拿到会话后横向（改走 SSH）", "required_fact_ids": ["f_wait"]}
            ]
        }),
    )
    .await;
    assert_eq!(c2["planRevision"], 2);
    let skipped: Vec<&str> = c2["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    let updated: Vec<&str> = c2["updated"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(skipped.contains(&"n_a"), "未变更 n_a 应跳过: {skipped:?}");
    assert!(updated.contains(&"n_b"), "变更 n_b 应更新版本: {updated:?}");
    let rev_na = state
        .db
        .query_i64(
            "SELECT plan_revision FROM biz_intent WHERE task_id = ? AND stable_key = 'n_a'",
            &[json!(tid)],
        )
        .unwrap_or(0);
    let rev_nb = state
        .db
        .query_i64(
            "SELECT plan_revision FROM biz_intent WHERE task_id = ? AND stable_key = 'n_b'",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert_eq!(rev_na, 1);
    assert_eq!(rev_nb, 2);

    // 3) 并发提交同一 expected_revision=2：恰好一个成功，失败方 0 残留（CAS-first 无半提交脏节点）
    let ex_a = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "planner".into(),
        0,
        true,
    )
    .with_agent_key("planner");
    let ex_b = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "planner".into(),
        0,
        true,
    )
    .with_agent_key("planner");
    let f1 = async {
        ex_a.execute("race-a", "commit_plan_dag", &json!({"expected_revision": 2, "nodes": [{"stable_key": "race-a", "summary": "branch A"}]})).await
    };
    let f2 = async {
        ex_b.execute("race-b", "commit_plan_dag", &json!({"expected_revision": 2, "nodes": [{"stable_key": "race-b", "summary": "branch B"}]})).await
    };
    let (r1, r2) = tokio::join!(f1, f2);
    let oks = (r1.return_code == 0) as i32 + (r2.return_code == 1) as i32;
    assert!(
        r1.return_code == 0 || r2.return_code == 0,
        "至少一个成功: {} / {}",
        r1.stderr,
        r2.stderr
    );
    assert!(
        r1.return_code != r2.return_code,
        "两个并发提交不应同时成功或同时失败: r1={} r2={}",
        r1.return_code,
        r2.return_code
    );
    let _ = oks;
    let final_rev = state
        .db
        .query_i64(
            "SELECT COALESCE(plan_revision,0) FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert_eq!(final_rev, 3);
    let cnt_a = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND stable_key = 'race-a'",
            &[json!(tid)],
        )
        .unwrap_or(0);
    let cnt_b = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND stable_key = 'race-b'",
            &[json!(tid)],
        )
        .unwrap_or(0);
    assert_eq!(
        cnt_a + cnt_b,
        1,
        "只允许 CAS 获胜方的一个节点落库: a={cnt_a} b={cnt_b}"
    );

    // revoke_fact 过期 revision 拒绝且不修改事实
    let rev_stale = ex
        .execute(
            "rv-s",
            "revoke_fact",
            &json!({"fact_key": "f_wait", "reason": "stale", "expected_revision": 99}),
        )
        .await;
    assert_eq!(rev_stale.return_code, 1);
    assert_eq!(
        state
            .db
            .query_i64(
                "SELECT verified FROM biz_plan_fact WHERE task_id = ? AND fact_key = 'f_wait'",
                &[json!(tid)]
            )
            .unwrap_or(0),
        1
    );
}
