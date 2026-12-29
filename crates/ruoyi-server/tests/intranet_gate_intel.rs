//! 内网域渗透「最高权限必要项代码级硬约束」+「受阻时 HexBrain / 漏洞情报提取经验重试」PG 集成测试。
//! 仅连本地 `ruoyi_test`（`RUOYI_TEST_PG_DSN` 可覆盖），串行执行并清理临时任务。

use axum::Json;
use axum::extract::State;
use ruoyi_domain::models::{Goal, Intent, ScopeEntry, Task};
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::auth::CurrentUser;
use ruoyi_server::context::build_index;
use ruoyi_server::engine::{evaluate_and_persist_gate, planner_allowed_tools};
use ruoyi_server::intent_intel;
use ruoyi_server::intranet_gate::{
    self, PRIVILEGE_GATE_GOAL_TITLE, enforce_privilege_gate, ensure_privilege_goal,
    evaluate_privilege_gate, is_privilege_gate_goal_title,
};
use ruoyi_server::routes::business::task_control;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state(tag: &str) -> (AppState, std::path::PathBuf) {
    assert!(
        test_dsn().contains("ruoyi_test"),
        "安全保护：测试只允许连接 ruoyi_test 库"
    );
    let dir =
        std::env::temp_dir().join(format!("ruoyi-ig-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = ruoyi_core::config::AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        public_base_url: String::new(),
        data_enc_key: format!("intranet-gate-test-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    let db = Db::connect(&test_dsn()).expect("连接本地 ruoyi_test 失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    (AppState::new(db, cfg), dir)
}

fn admin_user() -> CurrentUser {
    CurrentUser {
        user_id: 1,
        user_name: "admin".into(),
        nick_name: "admin".into(),
        dept_id: 100,
        dept_name: "root".into(),
        token_id: "ig-test-token".into(),
        roles: vec!["admin".into()],
        permissions: vec!["*:*:*".into()],
        admin: true,
    }
}

fn make_intranet_task(state: &AppState, name: &str, target: &str, cidr: &str) -> i64 {
    let tid = state
        .db
        .create_task(
            &Task {
                task_name: name.into(),
                target: target.into(),
                goal: "内网域渗透评估：取得域内主机最高权限并验证".into(),
                description: "授权内网域渗透测试".into(),
                category: "内网渗透".into(),
                status: "running".into(),
                mode: "real".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap();
    state
        .db
        .create_scope(&ScopeEntry {
            task_id: tid,
            target: cidr.into(),
            scope_type: "cidr".into(),
            state: "approved".into(),
            source: "manual".into(),
            create_by: "admin".into(),
            ..Default::default()
        })
        .unwrap();
    tid
}

fn insert_audit(
    state: &AppState,
    task_id: i64,
    tool: &str,
    args: Value,
    result: &str,
    status: &str,
) {
    state
        .db
        .insert(
            "biz_tool_audit",
            &[
                ("task_id", json!(task_id)),
                ("agent", json!("worker-1")),
                ("tool", json!(tool)),
                ("arguments", json!(args.to_string())),
                ("result", json!(result)),
                ("status", json!(status)),
                ("latency_ms", json!(12)),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
}

fn task_status(state: &AppState, task_id: i64) -> String {
    state.db.get_task(task_id).unwrap().unwrap().status
}

fn find_priv_goal(state: &AppState, task_id: i64) -> Option<Goal> {
    state
        .db
        .list_goals(task_id)
        .unwrap()
        .into_iter()
        .find(|g| g.title.trim() == PRIVILEGE_GATE_GOAL_TITLE)
}

#[tokio::test]
async fn b1_intranet_privilege_gate_blocks_all_completed_paths_and_unlocks_on_real_root() {
    let _guard = TEST_LOCK.lock().await;
    let (state, dir) = test_state("b1");
    let tid = make_intranet_task(
        &state,
        "企业内网域渗透验收",
        "10.10.10.0/24",
        "10.10.10.0/24",
    );

    assert!(intranet_gate::is_intranet_domain_task(
        &state.db.get_task(tid).unwrap().unwrap()
    ));
    assert!(planner_allowed_tools(&state).contains("intel_rescue_intent"));

    // 1. 必要项目标幂等注入
    let gid = ensure_privilege_goal(&state, tid).expect("应自动创建权限必要项目标");
    assert_eq!(
        ensure_privilege_goal(&state, tid),
        Some(gid),
        "重复 ensure 不得创建重复目标"
    );
    assert!(enforce_privilege_gate(&state, tid).is_err());

    // 2. 即便有人伪造 proved_at 或调用启发式闸门，权限必要项也不得被标 met
    state
        .db
        .execute(
            "UPDATE biz_goal SET proved_at = ?, goal_met = 1, status = 'met' WHERE goal_id = ?",
            &[json!(ruoyi_core::time::now_string()), json!(gid)],
        )
        .unwrap();
    let (gate, all_met) = evaluate_and_persist_gate(&state, tid);
    assert!(!all_met, "无真实权限证据时 all_met 必须为 false");
    let g_row = gate
        .iter()
        .find(|g| is_privilege_gate_goal_title(&g.title))
        .unwrap();
    assert!(!g_row.met, "权限必要项不得被 proved_at 伪造为 met");
    assert!(!find_priv_goal(&state, tid).unwrap().goal_met);

    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("wd"),
        "worker-1".into(),
        0,
        false,
    );
    let ex_planner = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("wd"),
        "planner".into(),
        0,
        false,
    )
    .with_allowed_tools(
        [
            "prove_goal",
            "goal_met",
            "set_goals",
            "update_goal",
            "intel_rescue_intent",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    );

    // 3. 真实执行一个本地打印 uid=0 的 bash 命令：走完整 run_shell_core -> biz_tool_audit，但绝不能算作目标机 root
    let _ = ex
        .execute(
            "call-local-id",
            "bash",
            &json!({"command": "echo 'uid=0(root) gid=0(root)'"}),
        )
        .await;
    assert!(
        enforce_privilege_gate(&state, tid).is_err(),
        "本地沙箱/宿主输出 uid=0(root) 绝不能作为目标机 root 证据"
    );

    // 4. 尝试用 prove_goal 伪造权限必要项 → 拒绝
    let pr = ex_planner
        .execute("call-prove", "prove_goal", &json!({"goal_id": gid, "reason": "我觉得我已经 root 了", "proofs": [{"evidence_id": 1}]}))
        .await;
    assert_ne!(pr.return_code, 0, "prove_goal 不得绕过权限硬闸");
    assert!(
        pr.stderr.contains("intranet_privilege_gate"),
        "prove_goal 拒绝原因必须来自权限硬闸: {}",
        pr.stderr
    );

    // 5. 尝试 goal_met 整体收官 → 拒绝
    let gm = ex_planner
        .execute(
            "call-goal-met",
            "goal_met",
            &json!({"reason": "直接宣布完成"}),
        )
        .await;
    assert_ne!(gm.return_code, 0, "goal_met 不得绕过权限硬闸");

    // 6. REST task_control complete → 拒绝，任务状态仍非 completed
    let tc = task_control(
        State(state.clone()),
        axum::Extension(admin_user()),
        Json(json!({"taskId": tid, "action": "complete"})),
    )
    .await;
    assert!(
        tc.is_err(),
        "REST task_control complete 在无权限证据时必须拒绝"
    );
    assert_ne!(task_status(&state, tid), "completed");

    // 7. LLM 尝试通过 set_goals(replace=true) 抹掉权限必要项 / update_goal 改名 → 硬闸依旧生效且目标自动回补
    let sg = ex_planner
        .execute(
            "call-set-goals",
            "set_goals",
            &json!({"replace": true, "goals": ["只写一份普通报告"]}),
        )
        .await;
    assert_eq!(sg.return_code, 0, "set_goals 本身可执行: {}", sg.stderr);
    assert!(
        find_priv_goal(&state, tid).is_some(),
        "set_goals 后权限必要项应自动回补"
    );
    assert!(
        enforce_privilege_gate(&state, tid).is_err(),
        "即使 goal 表被改，硬闸依据任务类型仍独立生效"
    );
    let cur_gid = find_priv_goal(&state, tid).unwrap().goal_id;
    let ug = ex_planner
        .execute(
            "call-update-goal",
            "update_goal",
            &json!({"goal_id": cur_gid, "title": "普通目标"}),
        )
        .await;
    assert_ne!(ug.return_code, 0, "update_goal 不得篡改权限必要项目标标题");

    // 8. 未授权范围外主机的 root 证据（10.99.99.99 不在 10.10.10.0/24 内）不计入
    insert_audit(
        &state,
        tid,
        "ssh_exec",
        json!({"host": "10.99.99.99", "username": "root", "command": "id"}),
        r#"<UNTRUSTED_TOOL_OUTPUT tool="ssh">{"returnCode":0,"stdout":"uid=0(root) gid=0(root)\n","stderr":""}</UNTRUSTED_TOOL_OUTPUT>"#,
        "ok",
    );
    assert!(
        enforce_privilege_gate(&state, tid).is_err(),
        "Scope 外主机的 root 不得计入验收"
    );

    // 9. returnCode != 0 的伪造 stdout 不算
    insert_audit(
        &state,
        tid,
        "ssh_exec",
        json!({"host": "10.10.10.8", "username": "root", "command": "id"}),
        r#"{"returnCode":255,"stdout":"uid=0(root)"}"#,
        "ok",
    );
    assert!(enforce_privilege_gate(&state, tid).is_err());

    // 10. 授权目标 10.10.10.8 上真实 ssh_exec id 返回 uid=0(root) → 硬闸放行
    insert_audit(
        &state,
        tid,
        "ssh_exec",
        json!({"host": "10.10.10.8", "username": "root", "command": "id"}),
        r#"<UNTRUSTED_TOOL_OUTPUT tool="ssh">{"tool":"ssh","command":"ssh ...","returnCode":0,"stdout":"uid=0(root) gid=0(root) groups=0(root)\n","stderr":""}</UNTRUSTED_TOOL_OUTPUT>"#,
        "ok",
    );
    assert!(
        enforce_privilege_gate(&state, tid).is_ok(),
        "拿到目标 root 真实回执后硬闸必须放行"
    );
    let pst = evaluate_privilege_gate(&state, tid);
    assert!(pst.satisfied && pst.evidences[0].host == "10.10.10.8");

    // 11. 通过必要项 prove_goal 后整体 completed 正常放行（或 REST complete 正常放行）
    let (gate_now, _) = evaluate_and_persist_gate(&state, tid);
    let pg_now = gate_now
        .iter()
        .find(|g| is_privilege_gate_goal_title(&g.title))
        .unwrap();
    assert!(pg_now.met, "拿到 root 后权限必要项目标自身必须为 met");
    // 把第 7 步人为加入的普通目标标为 met 后再验证整体 all_met
    state.db.execute("UPDATE biz_goal SET goal_met = 1, status = 'met', proved_at = ? WHERE task_id = ? AND title <> ?", &[json!(ruoyi_core::time::now_string()), json!(tid), json!(PRIVILEGE_GATE_GOAL_TITLE)]).unwrap();
    let (_, all_met_now) = evaluate_and_persist_gate(&state, tid);
    assert!(
        all_met_now,
        "权限必要项与普通目标均 met 后 all_met 应为 true"
    );
    let tc_ok = task_control(
        State(state.clone()),
        axum::Extension(admin_user()),
        Json(json!({"taskId": tid, "action": "complete"})),
    )
    .await;
    assert!(
        tc_ok.is_ok(),
        "有真实 root 证据后 task_control complete 应放行"
    );
    assert_eq!(task_status(&state, tid), "completed");

    let _ = state.db.delete_tasks(&[tid]);
    assert_eq!(task_status_or_404(&state, tid), None);
}

fn task_status_or_404(state: &AppState, task_id: i64) -> Option<String> {
    state.db.get_task(task_id).ok().flatten().map(|t| t.status)
}

#[tokio::test]
async fn b2_intranet_windows_admin_c2_and_non_intranet_isolation() {
    let _guard = TEST_LOCK.lock().await;
    let (state, _dir) = test_state("b2");

    // Windows 目标：Administrator 必须精确匹配，Administrators 组名不算
    let tid_win = make_intranet_task(&state, "Windows 域渗透", "10.20.0.0/24", "10.20.0.0/24");
    insert_audit(
        &state,
        tid_win,
        "bash",
        json!({"command": "psexec \\\\10.20.0.15 -u CORP\\\\Administrator whoami /groups"}),
        "rc=0 stdout=BUILTIN\\Administrators Alias S-1-5-32-544\nCORP\\Administrator\n stderr=",
        "ok",
    );
    // whoami /groups 含组名但 stdout 独立一行 CORP\Administrator？上面 stdout 有 CORP\Administrator 行——换成普通域用户组测试负例
    state
        .db
        .execute(
            "DELETE FROM biz_tool_audit WHERE task_id = ?",
            &[json!(tid_win)],
        )
        .unwrap();
    insert_audit(
        &state,
        tid_win,
        "bash",
        json!({"command": "ssh user@10.20.0.15 'whoami /groups'"}),
        "rc=0 stdout=BUILTIN\\Administrators Alias S-1-5-32-544\nCORP\\zhangsan\n stderr=",
        "ok",
    );
    assert!(
        enforce_privilege_gate(&state, tid_win).is_err(),
        "普通域用户 + Administrators 组名不得判为 administrator"
    );

    // 真实远程 whoami 输出 dc01\administrator → 放行
    insert_audit(
        &state,
        tid_win,
        "bash",
        json!({"command": "evil-winrm -i 10.20.0.16 -u Administrator -p x 'whoami'"}),
        "rc=0 stdout=win-dc01\\administrator\n stderr=",
        "ok",
    );
    // evil-winrm -i 10.20.0.16 无 @，取命令中第一个 IPv4 → 10.20.0.16
    let st_w = evaluate_privilege_gate(&state, tid_win);
    assert!(
        st_w.satisfied,
        "Windows administrator 远程回执应命中: {}",
        st_w.summary
    );
    assert_eq!(st_w.evidences[0].required_priv, "Administrator");

    // C2 implant 回传证据：remote_addr 在 Scope 内 → 命中；不在 Scope 内 → 不命中
    let tid_c2 = make_intranet_task(&state, "C2 内网域渗透", "10.30.0.0/24", "10.30.0.0/24");
    let sid = state
        .db
        .insert(
            "biz_c2_session",
            &[
                ("implant_id", json!("impl-1")),
                ("remote_addr", json!("10.30.0.44:52311")),
                ("status", json!("active")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_c2_task",
            &[
                ("session_id", json!(sid)),
                ("command", json!("id")),
                ("status", json!("done")),
                ("output", json!("uid=0(root) gid=0(root) groups=0(root)\n")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();
    assert!(
        enforce_privilege_gate(&state, tid_c2).is_ok(),
        "C2 在授权范围内主机 root 回传应满足硬闸"
    );

    // 非内网任务（普通 Web 渗透）不受最高权限硬闸限制
    let tid_web = state
        .db
        .create_task(
            &Task {
                task_name: "普通 Web 站点测试".into(),
                target: "https://web.example.com".into(),
                category: "Web 渗透".into(),
                goal: "测试 XSS".into(),
                status: "running".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap();
    assert!(ensure_privilege_goal(&state, tid_web).is_none());
    assert!(enforce_privilege_gate(&state, tid_web).is_ok());
    let tc_web = task_control(
        State(state.clone()),
        axum::Extension(admin_user()),
        Json(json!({"taskId": tid_web, "action": "complete"})),
    )
    .await;
    assert!(tc_web.is_ok(), "非内网任务 complete 不受权限硬闸影响");
}

#[tokio::test]
async fn b3_intel_rescue_tool_auto_spawn_bounded_and_context_injected() {
    let _guard = TEST_LOCK.lock().await;
    let (state, dir) = test_state("b3");
    let tid = make_intranet_task(
        &state,
        "内网域渗透-受阻情报救援",
        "10.40.0.0/24",
        "10.40.0.0/24",
    );

    // 插入一条可确定性命中的相似漏洞情报（独特产品标识 zxqtomcat 便于断言精确命中）
    state
        .db
        .insert(
            "biz_vuln_intel",
            &[
                ("cve", json!("CVE-2099-42424")),
                (
                    "title",
                    json!("Zxqtomcat Manager Unauthorized Remote Command Execution"),
                ),
                ("severity", json!("critical")),
                ("source", json!("NVD,KEV")),
                ("published", json!("2026-01-01")),
                (
                    "summary",
                    json!("zxqtomcat manager default credential war upload RCE exploit"),
                ),
                ("poc_available", json!(1)),
                ("cvss", json!(9.8)),
                ("epss", json!(0.91)),
                ("product", json!("zxqtomcat")),
                ("create_time", json!(ruoyi_core::time::now_string())),
            ],
        )
        .unwrap();

    let ex = AgentToolExecutor::new(state.clone(), tid, dir.clone(), "worker-1".into(), 0, false)
        .with_allowed_tools(["intel_rescue_intent".to_string()].into_iter().collect());

    // 1. Agent 工具 intel_rescue_intent 联合返回 HexBrain 相似报告与漏洞情报
    let r = ex
        .execute(
            "call-intel-rescue",
            "intel_rescue_intent",
            &json!({
                "obstacle": "zxqtomcat manager war 上传被拦截 access denied 权限绕过失败",
                "context": "目标 zxqtomcat 9.0 manager/html 401/403",
            }),
        )
        .await;
    assert_eq!(
        r.return_code, 0,
        "intel_rescue_intent 执行失败: {}",
        r.stderr
    );
    let v: Value = serde_json::from_str(&r.stdout).expect("返回应为 JSON");
    assert!(
        v["experienceBrief"].as_str().unwrap_or("").len() > 200,
        "经验简报不能为空"
    );
    assert!(
        v["suggestions"]
            .as_array()
            .map(|a| a.len() >= 4)
            .unwrap_or(false)
    );
    assert_eq!(v["privilegeGateRequired"].as_bool(), Some(true));
    assert_eq!(v["privilegeGateSatisfied"].as_bool(), Some(false));
    let vulns = v["similarVulns"].as_array().unwrap();
    assert!(
        vulns
            .iter()
            .any(|x| x["cve"].as_str() == Some("CVE-2099-42424")),
        "应命中漏洞情报库中的相似应用漏洞 CVE-2099-42424，实际: {vulns:?}"
    );

    // 2. 自动救援：派生 state='open'、parents 指向原意图、plan_revision 与任务一致的新意图
    let origin_id = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "尝试 zxqtomcat manager 弱口令与 war 上传 getshell 并提权".into(),
            state: "exhausted".into(),
            stop_reason: "max_turns".into(),
            worker: "worker-1".into(),
            ..Default::default()
        })
        .unwrap();
    let origin = state.db.get_intent(origin_id).unwrap().unwrap();
    let first = intent_intel::spawn_rescue_intent(
        &state,
        tid,
        Some(&origin),
        "zxqtomcat war 上传被 WAF 拦截，连续失败",
        &origin.summary,
    );
    assert!(first.is_some(), "首次受阻救援应成功创建新意图");
    let (new_id, _rep) = first.unwrap();
    assert_ne!(new_id, origin_id);
    let new_it = state.db.get_intent(new_id).unwrap().unwrap();
    assert_eq!(new_it.state, "open", "救援新意图必须为 open 供调度领取");
    assert_eq!(new_it.parents, vec![origin_id]);
    assert!(
        new_it
            .summary
            .contains(&format!("[intel-rescue:origin={origin_id}]"))
    );
    assert!(new_it.summary.contains("HexBrain"));
    let task_rev: i64 = state
        .db
        .query_i64(
            "SELECT COALESCE(plan_revision,0) FROM biz_task WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap_or(0);
    let it_rev: i64 = state
        .db
        .query_i64(
            "SELECT COALESCE(plan_revision,0) FROM biz_intent WHERE intent_id = ?",
            &[json!(new_id)],
        )
        .unwrap_or(-1);
    assert_eq!(
        it_rev, task_rev,
        "救援意图 plan_revision 必须与任务一致以便 DAG 领取"
    );

    // 3. 防无限循环：有在途同根救援意图时不重复派；在途标记结束后，同根谱系总数不超过 max_per_origin(默认 2)
    assert!(
        intent_intel::spawn_rescue_intent(&state, tid, Some(&origin), "再次受阻", "tomcat")
            .is_none(),
        "已有在途救援意图时不得重复派单"
    );
    // 把 new_id 标为 done（模拟跑完仍未成功）→ 允许第 2 次救援（默认上限 2）
    state
        .db
        .execute(
            "UPDATE biz_intent SET state = 'done' WHERE intent_id = ?",
            &[json!(new_id)],
        )
        .unwrap();
    let second = intent_intel::spawn_rescue_intent(
        &state,
        tid,
        Some(&origin),
        "zxqtomcat 仍被拦截",
        "tomcat",
    );
    assert!(
        second.is_some(),
        "未达默认每根 2 次上限时应允许第二次不同路线救援"
    );
    let (second_id, _) = second.unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intent SET state = 'exhausted' WHERE intent_id = ?",
            &[json!(second_id)],
        )
        .unwrap();
    // 已达 max_per_origin=2 → 第 3 次必须拒绝
    assert!(
        intent_intel::spawn_rescue_intent(&state, tid, Some(&origin), "第三次", "tomcat").is_none(),
        "超过 max_per_origin 上限后必须停止派生，防死循环烧 token"
    );

    // 4. 救援经验已写入活动流水并出现在 planner/worker 共用的 build_index 中
    let lines = intent_intel::recent_rescue_context_lines(&state, tid, 2);
    assert!(
        lines.len() >= 2,
        "recent_rescue_context_lines 应返回经验摘要"
    );
    let idx = build_index(&state, tid);
    assert!(
        idx.contains("受阻情报救援经验"),
        "build_index 应包含受阻情报救援经验段落: {}",
        &idx[..idx.len().min(500)]
    );
    assert!(
        idx.contains("最高权限验收代码硬约束"),
        "build_index 应包含最高权限硬约束状态"
    );

    // 5. REST /business/tool/intel-rescue 手工情报分析接口（与线上验收同一入口）
    let rest_res = ruoyi_server::routes::tools::intel_rescue_manual(
        State(state.clone()),
        axum::Extension(admin_user()),
        Json(json!({"taskId": tid, "obstacle": "zxqtomcat war upload blocked", "context": "zxqtomcat"})),
    )
    .await;
    assert!(rest_res.is_ok(), "REST intel-rescue 应成功");
    let rest_val = rest_res.unwrap().0;
    assert_eq!(
        rest_val["code"].as_i64(),
        Some(200),
        "REST code 应为 200: {rest_val}"
    );
    assert!(
        rest_val["data"]["similarVulns"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        "REST 返回应包含漏洞情报命中"
    );
    assert_eq!(
        rest_val["data"]["privilegeGateRequired"].as_bool(),
        Some(true)
    );

    // 清理测试任务（级联清理审计/活动/目标/意图）
    let _ = state.db.delete_tasks(&[tid]);
}
