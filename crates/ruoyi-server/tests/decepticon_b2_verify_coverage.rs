//! Decepticon 移植批次 2 专项回归：
//! - verify_finding：正负对照命令实跑判定（阳性命中 + 阴性不命中 → verified；无区分度/缺阴性 → unverified；
//!   传入 verdict 与实证不一致拒绝覆盖）；verdict 绑定内容哈希，report_finding 修改正文后自动失效；
//! - false_positive 自动清零 CVSS 并置 status=false_positive；非漏洞 result_kind 禁带 CVSS；
//! - coverage_cell_update / coverage_status 覆盖台账合法性校验与 frontier 统计；
//! - biz.verify.required=true 时 goal_met 收尾硬门禁（未验证漏洞 / untested 单元 / needs_follow_up 均拦截），
//!   默认关闭时不影响既有收官流程。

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
        "ruoyi-dcb2-{tag}-{}",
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
        data_enc_key: format!("dcb2-test-master-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn make_task(state: &AppState, target: &str) -> i64 {
    state
        .db
        .create_task(
            &ruoyi_domain::Task {
                task_name: format!("b2-{target}"),
                target: target.into(),
                goal: "batch2".into(),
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
    let r = ex.execute("b2-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "tool {tool} failed: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    parse_json_loose(&r.stdout)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_verify_finding_controls_content_hash_and_false_positive() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("verify");
    let tid = make_task(&state, "shop.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "verifier".into(),
        0,
        true,
    )
    .with_agent_key("verifier");

    // 工具目录包含 3 个批次 2 新工具
    let names: Vec<String> = domain_tool_specs()
        .iter()
        .filter_map(|s| s["function"]["name"].as_str().map(str::to_string))
        .collect();
    for n in ["verify_finding", "coverage_cell_update", "coverage_status"] {
        assert!(names.contains(&n.to_string()), "missing {n}");
    }

    let ok = run_ok(
        &ex,
        "report_finding",
        json!({
            "title": "订单接口水平越权读取他人订单", "severity": "high", "evidence_level": "L3",
            "asset": "shop.example.com", "cwe": "CWE-639",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "summary": "越权读取订单详情", "detail": "步骤1 步骤2", "remediation": "校验归属"
        }),
    )
    .await;
    let fid = ok["findingId"].as_i64().unwrap();
    let row0 = state
        .db
        .query_one(
            "SELECT verification_status AS vs, result_kind AS rk, verdict_content_hash AS h FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row0["vs"], "unverified");
    assert_eq!(row0["rk"], "vulnerability");

    // 1) 阳性命中 + 阴性不命中 → verified，并绑定内容哈希
    let v = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "poc_command": "echo ORDER_OF_OTHER_USER_42",
            "negative_command": "echo OWN_ORDER_ONLY",
            "success_patterns": ["ORDER_OF_OTHER_USER_42"],
            "negative_patterns": ["OWN_ORDER_ONLY"],
        }),
    )
    .await;
    assert_eq!(v["verificationStatus"], "verified", "v={v}");
    assert_eq!(v["controls"]["discriminating"], true);
    assert_eq!(v["independent"], true);
    let hash1 = v["verdictContentHash"].as_str().unwrap().to_string();
    assert_eq!(hash1.len(), 64);
    let row1 = state
        .db
        .query_one(
            "SELECT verification_status AS vs, verdict_content_hash AS h, verified_by AS by FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row1["vs"], "verified");
    assert_eq!(row1["h"].as_str().unwrap(), hash1);
    assert_eq!(row1["by"], "verifier");

    // 2) 传入 verdict 与实证判定不一致 → 拒绝覆盖
    let mismatch = ex
        .execute(
            "v-mm",
            "verify_finding",
            &json!({
                "finding_id": fid,
                "verdict": "false_positive",
                "poc_command": "echo ORDER_OF_OTHER_USER_42",
                "negative_command": "echo OWN_ORDER_ONLY",
                "success_patterns": ["ORDER_OF_OTHER_USER_42"],
                "negative_patterns": ["OWN_ORDER_ONLY"],
            }),
        )
        .await;
    assert_eq!(mismatch.return_code, 1, "mismatch={mismatch:?}");
    assert!(
        mismatch.stderr.contains("不一致"),
        "stderr={}",
        mismatch.stderr
    );

    // 3) 阴性对照也命中成功特征 → oracle 无区分度 → unverified 且清空 verdict 哈希
    let nd = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "poc_command": "echo ORDER_OF_OTHER_USER_42",
            "negative_command": "echo ORDER_OF_OTHER_USER_42",
            "success_patterns": ["ORDER_OF_OTHER_USER_42"],
        }),
    )
    .await;
    assert_eq!(nd["verificationStatus"], "unverified", "nd={nd}");
    assert_eq!(nd["controls"]["discriminating"], false);
    let row_nd = state
        .db
        .query_one(
            "SELECT verification_status AS vs, verdict_content_hash AS h FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row_nd["vs"], "unverified");
    assert_eq!(row_nd["h"], "");

    // 4) 缺阴性对照 → 不能 verified
    let no_neg = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "poc_command": "echo ORDER_OF_OTHER_USER_42",
            "success_patterns": ["ORDER_OF_OTHER_USER_42"],
        }),
    )
    .await;
    assert_eq!(no_neg["verificationStatus"], "unverified");

    // 5) 重新 verified 后，report_finding 修改正文 → 内容哈希变化使 verdict 失效
    let v2 = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "poc_command": "echo ORDER_OF_OTHER_USER_42",
            "negative_command": "echo OWN_ORDER_ONLY",
            "success_patterns": ["ORDER_OF_OTHER_USER_42"],
        }),
    )
    .await;
    assert_eq!(v2["verificationStatus"], "verified");
    let upd = run_ok(
        &ex,
        "report_finding",
        json!({
            "title": "订单接口水平越权读取他人订单", "severity": "high", "evidence_level": "L3",
            "asset": "shop.example.com", "cwe": "CWE-639",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "summary": "越权读取订单详情（更新）", "detail": "新的复现步骤 步骤3", "remediation": "校验归属"
        }),
    )
    .await;
    assert_eq!(upd["findingId"].as_i64().unwrap(), fid);
    let row_inv = state
        .db
        .query_one(
            "SELECT verification_status AS vs, verdict_content_hash AS h, verification_rationale AS r FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        row_inv["vs"], "unverified",
        "内容变更后旧 verdict 必须失效: {row_inv}"
    );
    assert_eq!(row_inv["h"], "");
    assert!(
        row_inv["r"].as_str().unwrap_or("").contains("内容变更"),
        "rationale={}",
        row_inv["r"]
    );

    // 6) 非漏洞 result_kind 禁带 CVSS
    let bad_kind = ex
        .execute(
            "v-kind",
            "verify_finding",
            &json!({
                "finding_id": fid,
                "verdict": "unverified",
                "result_kind": "negative_result",
            }),
        )
        .await;
    assert_eq!(bad_kind.return_code, 1, "bad_kind={bad_kind:?}");
    assert!(
        bad_kind.stderr.contains("CVSS"),
        "stderr={}",
        bad_kind.stderr
    );

    // 7) false_positive：清零 CVSS 并置 status=false_positive
    let fp = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "verdict": "false_positive",
            "rationale": "阴性对照同样返回数据，实际为本人订单",
        }),
    )
    .await;
    assert_eq!(fp["verificationStatus"], "false_positive");
    let row_fp = state
        .db
        .query_one(
            "SELECT cvss, cvss_vector AS v, status, verification_status AS vs FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row_fp["cvss"].as_f64().unwrap(), 0.0);
    assert_eq!(row_fp["v"], "");
    assert_eq!(row_fp["status"], "false_positive");
    assert_eq!(row_fp["vs"], "false_positive");

    // 8) verified 缺 rationale（无 poc）→ 拒绝
    let no_rat = ex
        .execute(
            "v-rat",
            "verify_finding",
            &json!({"finding_id": fid, "verdict": "verified"}),
        )
        .await;
    assert_eq!(no_rat.return_code, 1);
    assert!(no_rat.stderr.contains("rationale"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_coverage_ledger_and_finish_gate() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("coverage");
    let tid = make_task(&state, "app.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "verifier".into(),
        0,
        true,
    )
    .with_agent_key("verifier");
    let gm_ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "worker".into(),
        0,
        true,
    )
    .with_agent_key("worker");

    // 非法组合一律拒绝
    let bad1 = ex
        .execute(
            "c1",
            "coverage_cell_update",
            &json!({"surface": "/api/orders", "risk_area": "idor", "state": "tested"}),
        )
        .await;
    assert_eq!(bad1.return_code, 1, "tested 无 outcome 应拒绝");
    assert!(
        bad1.stderr.contains("outcome"),
        "stderr={} stdout={}",
        bad1.stderr,
        bad1.stdout
    );

    let bad2 = ex
        .execute(
            "c2",
            "coverage_cell_update",
            &json!({"surface": "/api/orders", "risk_area": "idor", "state": "waived"}),
        )
        .await;
    assert_eq!(bad2.return_code, 1);
    assert!(bad2.stderr.contains("waive_reason"));

    let bad3 = ex
        .execute(
            "c3",
            "coverage_cell_update",
            &json!({"surface": "/api/orders", "risk_area": "idor", "state": "tested", "outcome": "no_issue_found"}),
        )
        .await;
    assert_eq!(bad3.return_code, 1, "阴性结论需 evidence_ref 或 note");

    let bad4 = ex
        .execute(
            "c4",
            "coverage_cell_update",
            &json!({"surface": "/api/orders", "risk_area": "idor", "state": "untested", "outcome": "reported"}),
        )
        .await;
    assert_eq!(bad4.return_code, 1);

    // 合法写入
    let c1 = run_ok(
        &ex,
        "coverage_cell_update",
        json!({"surface": "/api/orders", "risk_area": "idor", "state": "tested", "outcome": "no_issue_found", "evidence_ref": "traffic:12"}),
    )
    .await;
    assert_eq!(c1["outcome"], "no_issue_found");
    let c2 = run_ok(
        &ex,
        "coverage_cell_update",
        json!({"surface": "/checkout", "risk_area": "ssti", "state": "untested"}),
    )
    .await;
    assert_eq!(c2["state"], "untested");
    // 幂等 upsert 同一 cell 不新增行
    let _ = run_ok(
        &ex,
        "coverage_cell_update",
        json!({"surface": "/api/orders", "risk_area": "idor", "state": "tested", "outcome": "ruled_out", "note": "仅返回本人数据"}),
    )
    .await;
    let cells_n: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_coverage_cell WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(cells_n, 2, "同一 cell upsert 不应新增行");

    let st = run_ok(&ex, "coverage_status", json!({})).await;
    assert_eq!(st["total"], 2);
    assert_eq!(st["gateEnabled"], false);
    assert_eq!(st["frontier"].as_array().unwrap().len(), 1);
    assert!(!st["gateViolations"].as_array().unwrap().is_empty());

    // 登记一条未验证漏洞
    let f = run_ok(
        &ex,
        "report_finding",
        json!({
            "title": "结算页模板注入导致命令执行", "severity": "high", "evidence_level": "L3",
            "asset": "app.example.com", "summary": "SSTI 可执行命令", "detail": "d", "remediation": "r"
        }),
    )
    .await;
    let fid = f["findingId"].as_i64().unwrap();

    // 门禁默认关闭：goal_met 不被覆盖台账/未验证漏洞拦截
    let gm0 = run_ok(
        &gm_ex,
        "goal_met",
        json!({"reason": "门禁关闭时允许直接收官"}),
    )
    .await;
    assert_eq!(gm0["status"], "completed");
    // 复位为 running 继续验证开启门禁场景
    state
        .db
        .execute(
            "UPDATE biz_task SET status = 'running' WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();

    // 开启门禁
    state
        .settings
        .lock()
        .insert("biz.verify.required".to_string(), "true".to_string());
    let blocked = gm_ex
        .execute("g1", "goal_met", &json!({"reason": "尝试收官"}))
        .await;
    assert_eq!(blocked.return_code, 1, "门禁开启后应拦截: {blocked:?}");
    assert!(blocked.stderr.contains("门禁"), "stderr={}", blocked.stderr);
    assert!(
        blocked.stderr.contains("untested"),
        "stderr={}",
        blocked.stderr
    );
    assert!(
        blocked.stderr.contains("未通过独立验证"),
        "stderr={}",
        blocked.stderr
    );

    // 门禁开启时非 verifier 角色不得写 verdict
    let worker = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "worker".into(),
        0,
        true,
    )
    .with_agent_key("worker");
    let not_verifier = worker
        .execute(
            "w1",
            "verify_finding",
            &json!({"finding_id": fid, "verdict": "verified", "rationale": "自证"}),
        )
        .await;
    assert_eq!(not_verifier.return_code, 1);
    assert!(not_verifier.stderr.contains("verifier"));

    // 完成覆盖 + 独立验证后放行
    let _ = run_ok(
        &ex,
        "coverage_cell_update",
        json!({"surface": "/checkout", "risk_area": "ssti", "state": "tested", "outcome": "reported", "note": format!("finding #{fid}")}),
    )
    .await;
    let v = run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid,
            "verdict": "verified",
            "rationale": "在隔离环境复现了模板求值并执行了 id 命令",
        }),
    )
    .await;
    assert_eq!(v["verificationStatus"], "verified");
    let st2 = run_ok(&ex, "coverage_status", json!({})).await;
    assert_eq!(st2["gateEnabled"], true);
    assert!(
        st2["gateViolations"].as_array().unwrap().is_empty(),
        "st2={st2}"
    );
    let gm = run_ok(&gm_ex, "goal_met", json!({"reason": "覆盖与验证闭环完成"})).await;
    assert_eq!(gm["status"], "completed");

    // 任务级联删除覆盖 biz_coverage_cell
    state.db.delete_tasks(&[tid]).unwrap();
    let left: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_coverage_cell WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(left, 0, "delete_tasks 必须级联清理 biz_coverage_cell");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b2_verdict_invalidation_via_update_finding_and_gate_hash_guard() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("verdict-invalidate");
    let tid = make_task(&state, "verify.example.com");
    let workdir = dir.join("work");
    std::fs::create_dir_all(&workdir).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        workdir.clone(),
        "verifier".into(),
        0,
        true,
    )
    .with_agent_key("verifier");

    // 1) verified 后经 update_finding 修改 severity -> 自动失效回 unverified 并清空哈希
    let v1 = run_ok(
        &ex,
        "report_finding",
        json!({
            "title": "XSS 反射", "severity": "medium", "summary": "反射点 A",
            "detail": "curl 可复现", "remediation": "编码", "evidence_level": "L3",
            "result_kind": "vulnerability"
        }),
    )
    .await;
    let fid1 = v1["findingId"].as_i64().unwrap();
    run_ok(
        &ex,
        "verify_finding",
        json!({
            "finding_id": fid1, "verdict": "verified", "rationale": "PoC 命中",
            "cvss_vector": ""
        }),
    )
    .await;
    let mut f = state.db.get_finding(fid1).unwrap().unwrap();
    f.severity = "high".into();
    state.db.update_finding(&f).unwrap();
    let row = state.db.query_one(
        "SELECT verification_status AS vs, verdict_content_hash AS vh FROM biz_finding WHERE finding_id = ?",
        &[json!(fid1)],
    ).unwrap().unwrap();
    assert_eq!(row["vs"], "unverified");
    assert_eq!(row["vh"], "");

    // 2) false_positive 清零 cvss_vector 后绑定哈希与库内当前内容一致
    let v2 = run_ok(
        &ex,
        "report_finding",
        json!({
            "title": "误报 CSRF", "severity": "critical", "summary": "疑似 CSRF",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "evidence_level": "L3", "result_kind": "vulnerability"
        }),
    )
    .await;
    let fid2 = v2["findingId"].as_i64().unwrap();
    run_ok(
        &ex,
        "verify_finding",
        json!({"finding_id": fid2, "verdict": "false_positive", "rationale": "实测有 SameSite 防护"}),
    )
    .await;
    let r2 = state.db.query_one(
        "SELECT cvss, cvss_vector AS vec, status, verification_status AS vs, verdict_content_hash AS vh, title, cwe, severity, evidence_level AS el, summary, detail, remediation FROM biz_finding WHERE finding_id = ?",
        &[json!(fid2)],
    ).unwrap().unwrap();
    assert_eq!(r2["vs"], "false_positive");
    assert_eq!(r2["status"], "false_positive");
    let expected_hash =
        ruoyi_domain::verify::finding_content_hash(&ruoyi_domain::verify::FindingContent {
            title: r2["title"].as_str().unwrap().into(),
            cwe: r2["cwe"].as_str().unwrap().into(),
            severity: r2["severity"].as_str().unwrap().into(),
            evidence_level: r2["el"].as_str().unwrap().into(),
            summary: r2["summary"].as_str().unwrap().into(),
            detail: r2["detail"].as_str().unwrap().into(),
            remediation: r2["remediation"].as_str().unwrap().into(),
            cvss_vector: r2["vec"].as_str().unwrap().into(),
        });
    assert_eq!(r2["vh"].as_str().unwrap(), expected_hash);

    // 3) 绕过 update_finding 直接 SQL 篡改 verified finding 内容 → 门禁按重算哈希判为未验证
    run_ok(
        &ex,
        "verify_finding",
        json!({"finding_id": fid2, "verdict": "verified", "rationale": "复核成立"}),
    )
    .await;
    state
        .db
        .execute(
            "UPDATE biz_finding SET summary = '被直接 SQL 篡改的内容' WHERE finding_id = ?",
            &[json!(fid2)],
        )
        .unwrap();
    state
        .settings
        .lock()
        .insert("biz.verify.required".into(), "true".into());
    let st = run_ok(&ex, "coverage_status", json!({})).await;
    assert_eq!(st["gateEnabled"], true);
    assert!(
        st["unverifiedFindings"].as_i64().unwrap_or(0) >= 1,
        "门禁哈希防篡改统计: {st}"
    );
}
