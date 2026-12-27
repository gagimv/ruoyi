//! 第三批（调度架构 / 冷图折叠与 Todo / 审批闭环 / LLM 裁判 / 轨迹恢复 / 公网能力边界）专项回归测试。

use ruoyi_harness::ToolExecutor;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
#[allow(unused_imports)]
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use ruoyi_domain::{GoalGateResult, Intent, Task};
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::auth::CurrentUser;
use ruoyi_server::c2_relay::{self, ListenerStartParams};
use ruoyi_server::cold_digest::{self, ColdOptions};
use ruoyi_server::context::{build_index, build_summary, upsert_graph_node};
use ruoyi_server::engine::{self, planner_allowed_tools};
use ruoyi_server::planner_todo;
use ruoyi_server::routes::p2;
use ruoyi_server::routes::tools::{
    self, evaluate_action, evaluate_action_smart, scope_guard_paced,
};
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_tests() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_config(tag: &str) -> (AppConfig, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-b3-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        public_base_url: String::new(),
        data_enc_key: format!("batch3-test-master-key-{tag}-strong-random-material"),
        ..Default::default()
    };
    (cfg, dir)
}

fn test_state(tag: &str) -> (AppState, std::path::PathBuf) {
    let (cfg, dir) = test_config(tag);
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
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
        token_id: "b3-test-token".into(),
        roles: vec!["admin".into()],
        permissions: vec!["*:*:*".into()],
        admin: true,
    }
}

fn make_task(state: &AppState, target: &str, title: &str) -> i64 {
    state
        .db
        .create_task(
            &Task {
                task_name: title.into(),
                target: target.into(),
                goal: "第三批回归验证".into(),
                status: "running".into(),
                mode: "real".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap()
}

async fn run_tool(ex: &AgentToolExecutor, tool: &str, args: Value) -> Value {
    let r = ex.execute("b3-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "工具 {tool} 执行失败: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    serde_json::from_str(&r.stdout).unwrap_or_else(|_| json!({ "raw": r.stdout }))
}

fn active_digests(state: &AppState, task_id: i64) -> Vec<(i64, Value)> {
    state
        .db
        .query_json(
            "SELECT node_id AS id, props FROM biz_graph_node WHERE task_id = ? AND kind = 'digest' ORDER BY node_id",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let id = r["id"].as_i64()?;
            let raw = &r["props"];
            let p = if let Some(s) = raw.as_str() {
                serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({}))
            } else {
                raw.clone()
            };
            let ok = p["status"].as_str() == Some("active") && p["superseded"].as_bool() != Some(true);
            if ok { Some((id, p)) } else { None }
        })
        .collect()
}

// ============================================================================
// 1. 冷图折叠生产端 + expand_digest + content_version 幂等 + superseded + 上下文过滤
// ============================================================================
#[tokio::test]
async fn b3_cold_digest_fold_expand_idempotent_supersede() {
    let _g = lock_tests();
    let (state, dir) = test_state("cold");
    let tid = make_task(&state, "http://127.0.0.1:8080", "冷折叠测试");

    // 5 个 done 意图（hot_recent=2 → 最旧 3 个为冷意图）
    let mut intent_nodes = Vec::new();
    let mut intent_ids = Vec::new();
    for k in 0..5 {
        let iid = state
            .db
            .create_intent(&Intent {
                task_id: tid,
                summary: format!("扫描历史端口与服务批次 {k}"),
                state: "done".into(),
                ..Default::default()
            })
            .unwrap();
        state.db.execute(
            "INSERT INTO biz_intent_checkpoint (intent_id, task_id, round, turns, state, transcript_path, update_time) VALUES (?, ?, 1, 4, 'done', '', ?) ON CONFLICT (intent_id) DO UPDATE SET round = 1",
            &[json!(iid), json!(tid), json!(now_string())],
        ).unwrap();
        let nid = upsert_graph_node(
            &state,
            tid,
            "intent",
            &format!("intent-{iid}"),
            &format!("历史意图-{k}"),
            json!({ "intentId": iid }),
            0,
        );
        intent_nodes.push(nid);
        intent_ids.push(iid);
    }

    // 6 个 fact 图节点 + 对应 biz_evidence（hot_recent=2 → 最旧 4 个 fact 为冷）
    let mut fact_nodes = Vec::new();
    let mut evidence_ids = Vec::new();
    for k in 0..6 {
        let marker = format!("UNIQUE_EVIDENCE_MARKER_{k}_XYZ");
        let eid = state
            .db
            .insert(
                "biz_evidence",
                &[
                    ("task_id", json!(tid)),
                    ("kind", json!("fact")),
                    ("title", json!(format!("{marker} 标题"))),
                    ("content", json!(format!("证据正文 {marker}"))),
                    ("create_time", json!(now_string())),
                ],
            )
            .unwrap();
        let nid = upsert_graph_node(
            &state,
            tid,
            "fact",
            &format!("fact-ev-{eid}"),
            &format!("事实节点摘要{k}"),
            json!({ "evidenceId": eid }),
            0,
        );
        fact_nodes.push(nid);
        evidence_ids.push(eid);
    }

    // 非折叠对象：finding / goal 图节点
    let finding_node = upsert_graph_node(
        &state,
        tid,
        "finding",
        "finding-1",
        "某高危漏洞",
        json!({}),
        0,
    );
    let goal_node = upsert_graph_node(&state, tid, "goal", "goal-1", "拿权限", json!({}), 0);

    let opts = ColdOptions {
        min_members: 3,
        hot_recent: 2,
        cold_since_round: 1,
        chunk_size: 20,
    };
    let r1 = cold_digest::sync_cold_digests_with_options(&state, tid, 5, &opts);
    assert!(
        r1["created"].as_u64().unwrap_or(0) >= 1,
        "应至少生成 1 组冷摘要: {r1}"
    );
    assert_eq!(r1["superseded"].as_u64().unwrap_or(0), 0);

    let active = active_digests(&state, tid);
    assert!(!active.is_empty());
    let mut all_members: HashSet<i64> = HashSet::new();
    for (did, props) in &active {
        let members: Vec<i64> = props["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_i64().unwrap())
            .collect();
        assert!(members.len() >= 3);
        // covers 边数与 members 一致
        let edge_cnt = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_graph_edge WHERE src_id = ? AND kind = 'covers'",
                &[json!(did)],
            )
            .unwrap_or(0);
        assert_eq!(
            edge_cnt,
            members.len() as i64,
            "digest #{did} covers 边应齐全"
        );
        for m in &members {
            assert!(
                all_members.insert(*m),
                "成员 {m} 不应被两个 active digest 重复覆盖"
            );
        }
        // 展开工具闭环
        let ex =
            AgentToolExecutor::new(state.clone(), tid, dir.clone(), "worker-1".into(), 0, false);
        let out = run_tool(&ex, "expand_digest", json!({ "node_id": did })).await;
        assert_eq!(out["status"].as_str(), Some("active"));
        assert_eq!(out["memberCount"].as_u64(), Some(members.len() as u64));
        assert_eq!(out["contentVersion"].as_str().unwrap().len(), 64);
        assert!(out["members"].as_array().unwrap().len() >= 3);
    }

    // 只含 fact / intent 节点；不含 finding/goal/热节点
    assert!(!all_members.contains(&finding_node));
    assert!(!all_members.contains(&goal_node));
    for nid in [
        &fact_nodes[5],
        &fact_nodes[4],
        &intent_nodes[4],
        &intent_nodes[3],
    ] {
        assert!(!all_members.contains(nid), "热窗口成员 {nid} 不应被折叠");
    }

    // 上下文过滤：active digest 展示，覆盖的 evidence 不再在 fact_lines 重复出现
    let idx = build_index(&state, tid);
    assert!(
        idx.contains("冷图摘要") && idx.contains("expand_digest"),
        "build_index 应展示冷摘要: {idx}"
    );
    let sum = build_summary(&state, tid);
    for k in 0..4 {
        assert!(
            !sum.contains(&format!("UNIQUE_EVIDENCE_MARKER_{k}_XYZ")),
            "已折叠冷事实 {k} 的原文不应重复出现"
        );
    }
    assert!(
        sum.contains("UNIQUE_EVIDENCE_MARKER_5_XYZ"),
        "热事实仍应直接可见"
    );

    // content_version 幂等：再次同步 created=0、superseded=0
    let r2 = cold_digest::sync_cold_digests_with_options(&state, tid, 5, &opts);
    assert_eq!(r2["created"].as_u64(), Some(0), "{r2}");
    assert_eq!(r2["superseded"].as_u64(), Some(0), "{r2}");
    assert_eq!(active_digests(&state, tid).len(), active.len());

    // 成员状态变化（重开一个已折叠冷意图）→ 含该成员的摘要 superseded 且不再被 covered_sets 覆盖
    state
        .db
        .execute(
            "UPDATE biz_intent SET state = 'open' WHERE intent_id = ?",
            &[json!(intent_ids[0])],
        )
        .unwrap();
    let r3 = cold_digest::sync_cold_digests_with_options(&state, tid, 5, &opts);
    assert!(
        r3["superseded"].as_u64().unwrap_or(0) >= 1,
        "重开成员后旧摘要应 superseded: {r3}"
    );
    let reopened_node = intent_nodes[0];
    let (covered_nodes, _, _) = cold_digest::covered_sets(&state, tid);
    assert!(
        !covered_nodes.contains(&reopened_node),
        "重开意图不应继续被 active 摘要覆盖"
    );

    // 成员正文修改 → content_version 变化触发 supersede
    let label_before: String = state
        .db
        .query_one(
            "SELECT label FROM biz_graph_node WHERE node_id = ?",
            &[json!(fact_nodes[0])],
        )
        .unwrap()
        .unwrap()["label"]
        .as_str()
        .unwrap()
        .into();
    state
        .db
        .execute(
            "UPDATE biz_graph_node SET label = ? WHERE node_id = ?",
            &[
                json!(format!("{label_before}-已更新")),
                json!(fact_nodes[0]),
            ],
        )
        .unwrap();
    let r4 = cold_digest::sync_cold_digests_with_options(&state, tid, 5, &opts);
    assert!(
        r4["superseded"].as_u64().unwrap_or(0) >= 1,
        "成员 label 变更后应 supersede 旧摘要: {r4}"
    );

    // 禁用开关
    state
        .settings
        .lock()
        .insert("biz.cold_digest.enabled".into(), "false".into());
    let r_off = cold_digest::sync_cold_digests(&state, tid, 6);
    assert_eq!(r_off["enabled"].as_bool(), Some(false));
}

// ============================================================================
// 2. 跨唤醒 Planner Todo 持久化（跨 AppState 实例）与进度同步
// ============================================================================
#[test]
fn b3_planner_todo_cross_wakeup_pg_persistence() {
    let _g = lock_tests();
    let (state, _dir) = test_state("todo");
    let tid = make_task(&state, "http://127.0.0.1:8080", "Todo测试");
    let gate = vec![GoalGateResult {
        goal_id: 9001,
        title: "拿到后台管理权限".into(),
        met: false,
        reason: "尚未登录".into(),
    }];

    let items = planner_todo::sync_with_progress(&state, tid, 1, &gate);
    assert!(
        items
            .iter()
            .any(|i| i["status"] == "open" && i["source"] == "goal")
    );

    let added = planner_todo::add_todos(
        &state,
        tid,
        1,
        &[
            "验证 /admin/users 接口水平越权读取他人数据".into(),
            "验证 /admin/users 接口水平越权读取他人数据".into(),
            "abc".into(), // 太短忽略
        ],
    );
    assert_eq!(added, 1, "相同待办应去重");

    // 新起一个完全独立的 AppState（模拟 Runner 换机/新进程从 PG 重连读取）
    let (cfg2, _dir2) = test_config("todo-reconnect");
    let db2 = Db::connect(&test_dsn()).unwrap();
    let state2 = AppState::new(db2, cfg2);
    let items2 = planner_todo::read_items(&state2, tid);
    assert_eq!(items2.iter().filter(|i| i["status"] == "open").count(), 2);
    let block = planner_todo::todo_block(&items2);
    assert!(
        block.contains("跨唤醒 Planner Todo")
            && block.contains("[open]")
            && block.contains("TODO:")
    );

    // 完成意图覆盖自定义待办 + 目标达成 → 自动转 done
    state2
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "验证 /admin/users 接口水平越权读取他人数据".into(),
            state: "done".into(),
            ..Default::default()
        })
        .unwrap();
    let gate_met = vec![GoalGateResult {
        goal_id: 9001,
        title: "拿到后台管理权限".into(),
        met: true,
        reason: "已拿到 token".into(),
    }];
    let synced = planner_todo::sync_with_progress(&state2, tid, 2, &gate_met);
    assert!(
        synced.iter().all(|i| i["status"] == "done"),
        "目标达成且意图完成后全部待办应 done: {synced:?}"
    );
}

// ============================================================================
// 3. 并发原子 CAS 领取（不重复认领）+ wake_task 无丢失唤醒（notify_one permit）
// ============================================================================
#[tokio::test]
async fn b3_concurrent_claim_cas_and_lossless_wake() {
    let _g = lock_tests();
    let (state, _dir) = test_state("cas");
    let tid = make_task(&state, "http://127.0.0.1:8080", "CAS测试");
    for k in 0..20 {
        state
            .db
            .create_intent(&Intent {
                task_id: tid,
                summary: format!("并发认领测试意图 {k}"),
                state: "open".into(),
                ..Default::default()
            })
            .unwrap();
    }

    // 两个 worker 并发竞争 20 条 open 意图（同一 CAS SQL）
    let s1 = state.clone();
    let s2 = state.clone();
    let h1 = tokio::spawn(async move {
        let mut mine: Vec<i64> = Vec::new();
        loop {
            let rows = s1
                .db
                .query_json(
                    "SELECT intent_id FROM biz_intent WHERE task_id = ? AND state = 'open'",
                    &[json!(tid)],
                )
                .unwrap_or_default();
            let mut claimed_any = false;
            for r in rows {
                let iid = r["intent_id"].as_i64().unwrap_or(0);
                let n = s1.db.execute("UPDATE biz_intent SET state = 'claimed', worker = 'w1' WHERE intent_id = ? AND state IN ('open','pending')", &[json!(iid)]).unwrap_or(0);
                if n == 1 {
                    mine.push(iid);
                    claimed_any = true;
                }
            }
            if !claimed_any {
                break;
            }
        }
        mine
    });
    let h2 = tokio::spawn(async move {
        let mut mine: Vec<i64> = Vec::new();
        loop {
            let rows = s2
                .db
                .query_json(
                    "SELECT intent_id FROM biz_intent WHERE task_id = ? AND state = 'open'",
                    &[json!(tid)],
                )
                .unwrap_or_default();
            let mut claimed_any = false;
            for r in rows {
                let iid = r["intent_id"].as_i64().unwrap_or(0);
                let n = s2.db.execute("UPDATE biz_intent SET state = 'claimed', worker = 'w2' WHERE intent_id = ? AND state IN ('open','pending')", &[json!(iid)]).unwrap_or(0);
                if n == 1 {
                    mine.push(iid);
                    claimed_any = true;
                }
            }
            if !claimed_any {
                break;
            }
        }
        mine
    });
    let (m1, m2) = tokio::join!(h1, h2);
    let mut m1 = m1.unwrap();
    let mut m2 = m2.unwrap();
    m1.sort_unstable();
    m2.sort_unstable();
    assert!(
        m1.iter().all(|x| !m2.contains(x)),
        "同一意图不能被两个 worker 重复认领"
    );
    assert_eq!(m1.len() + m2.len(), 20);

    // 丢唤醒回归：先 wake_task（无人 .notified().await），随后 await 必须立即完成
    state.wake_task(tid);
    let w = tokio::time::timeout(
        Duration::from_millis(300),
        state.task_notifier(tid).notified(),
    )
    .await;
    assert!(
        w.is_ok(),
        "先调用 wake_task 再 await 不得丢唤醒（需 notify_one 留存 permit）"
    );
    // permit 已消费，下一次应超时
    let w2 = tokio::time::timeout(
        Duration::from_millis(80),
        state.task_notifier(tid).notified(),
    )
    .await;
    assert!(w2.is_err(), "permit 被消费一次后不应残留多余许可");

    // record_fact 工具落库后主动唤醒 planner
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        _dir.clone(),
        "worker-1".into(),
        0,
        false,
    );
    let _ = run_tool(
        &ex,
        "record_fact",
        json!({ "title": "发现存活 Web 服务", "content": "开放 80/tcp nginx" }),
    )
    .await;
    let w3 = tokio::time::timeout(
        Duration::from_millis(300),
        state.task_notifier(tid).notified(),
    )
    .await;
    assert!(w3.is_ok(), "record_fact 后应触发 wake_task 唤醒");
}

// ============================================================================
// 4. Planner 工具白名单包含 expand_digest 且不引入执行工具
// ============================================================================
#[test]
fn b3_planner_allowlist_expand_digest_only_readonly() {
    let _g = lock_tests();
    let (state, _dir) = test_state("allowlist");
    let allowed = planner_allowed_tools(&state);
    assert!(allowed.contains("expand_digest"));
    assert!(!allowed.contains("bash"));
    assert!(!allowed.contains("http_request"));
    assert!(!allowed.contains("record_fact"));
}

// ============================================================================
// 5. 审批通过自动续跑（活跃意图精准 steer / 终结意图新建 open intent）+ 票据 CAS 仅消费一次
// ============================================================================
#[tokio::test]
async fn b3_approval_decide_autoresume_and_ticket_cas_once() {
    let _g = lock_tests();
    let (state, _dir) = test_state("approve");
    let tid = make_task(&state, "http://127.0.0.1:8080", "审批闭环测试");

    // 确定性 ask 规则（唯一 token 避免与内置规则冲突）
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid)),
                ("rule_name", json!("B3 需审批测试规则")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*b3asktokenwxy*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("builtin", json!(0)),
                ("match_type", json!("glob")),
                ("priority", json!(999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();

    // 活跃意图上的待审批动作：先由 evaluate_action 产出真实 pending 记录
    let cmd_text = "exec b3asktokenwxy --delete-old-cache";
    let eval0 = evaluate_action(&state, tid, "command", cmd_text, "worker-1", false, None).unwrap();
    assert_eq!(eval0.action, "ask");
    let pid1 = eval0.pending_id.unwrap();
    let payload_hash = sha256_hex(cmd_text.as_bytes())[..16].to_string();

    let active_iid = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "清理历史缓存目录".into(),
            state: "claimed".into(),
            worker: "worker-1".into(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET intent_id = ? WHERE pending_id = ?",
            &[json!(active_iid), json!(pid1)],
        )
        .unwrap();

    let axum::Json(v) = tools::intercept_decide(
        State(state.clone()),
        Extension(admin_user()),
        Path(pid1),
        Json(json!({ "approve": true, "remark": "同意清理该目录" })),
    )
    .await
    .unwrap();
    assert_eq!(v["code"].as_i64(), Some(200), "intercept_decide 返回: {v}");
    assert_eq!(
        v["data"]["steeredIntentId"].as_i64(),
        Some(active_iid),
        "活跃意图应走精准 steer: {v}"
    );
    assert!(
        v["data"]["resumedIntentId"].as_i64().unwrap_or(0) == 0,
        "活跃意图不应重复建意图: {v}"
    );

    // 精准 steer + 全局 hint 都已落库且未消费
    let steer_cnt = state.db.query_i64(
        "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'steer' AND target_intent_id = ? AND consumed = 0 AND content LIKE ?",
        &[json!(tid), json!(active_iid), json!(format!("%approval_id={pid1}%"))],
    ).unwrap_or(0);
    assert_eq!(steer_cnt, 1);
    let global_cnt = state.db.query_i64(
        "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'hint' AND consumed = 0 AND content LIKE ?",
        &[json!(tid), json!(format!("%approval_id={pid1}%"))],
    ).unwrap_or(0);
    assert!(global_cnt >= 1, "全局提示队列也应有审批结果通知");

    // 票据 CAS：第一次带 approval_id 调用放行（layer=approval），第二次同票据拒绝复用
    let t1 = evaluate_action(
        &state,
        tid,
        "command",
        cmd_text,
        "worker-1",
        false,
        Some(pid1),
    )
    .unwrap();
    assert_eq!(t1.action, "allow");
    assert_eq!(t1.layer, "approval");
    assert_eq!(
        t1.reason,
        format!("人工审批通过（pendingId={pid1}），已放行并消费审批票据")
    );
    assert_eq!(payload_hash.len(), 16);

    let t2 = evaluate_action(
        &state,
        tid,
        "command",
        cmd_text,
        "worker-1",
        false,
        Some(pid1),
    )
    .unwrap();
    assert_eq!(
        t2.action, "ask",
        "已消费票据再次使用不得直接放行: {} (layer={}, reason={})",
        t2.action, t2.layer, t2.reason
    );
    assert_ne!(t2.layer, "approval");
    let st_after: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid1)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_after, "consumed");

    // 已终结意图（done）上的审批通过 → 新建 open 续跑意图（含 pendingId 与 approval_id）
    let done_iid = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "旧的导出任务".into(),
            state: "done".into(),
            ..Default::default()
        })
        .unwrap();
    let cmd2 = "exec b3asktokenwxy --export-report";
    let eval2 = evaluate_action(&state, tid, "command", cmd2, "worker-1", false, None).unwrap();
    let pid2 = eval2.pending_id.unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET intent_id = ? WHERE pending_id = ?",
            &[json!(done_iid), json!(pid2)],
        )
        .unwrap();
    // 消费掉刚才的唤醒 permit，验证 intercept_decide 自己会唤醒
    while tokio::time::timeout(
        Duration::from_millis(20),
        state.task_notifier(tid).notified(),
    )
    .await
    .is_ok()
    {}

    let axum::Json(v2) = tools::intercept_decide(
        State(state.clone()),
        Extension(admin_user()),
        Path(pid2),
        Json(json!({ "approve": true })),
    )
    .await
    .unwrap();
    let new_iid = v2["data"]["resumedIntentId"].as_i64().unwrap_or(0);
    assert!(new_iid > 0, "终结意图审批通过应新建续跑意图: {v2}");
    let summary: String = state
        .db
        .query_one(
            "SELECT summary FROM biz_intent WHERE intent_id = ?",
            &[json!(new_iid)],
        )
        .unwrap()
        .unwrap()["summary"]
        .as_str()
        .unwrap()
        .into();
    assert!(
        summary.contains(&format!("pendingId={pid2}"))
            && summary.contains(&format!("approval_id={pid2}")),
        "续跑意图摘要: {summary}"
    );
    let nstate: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intent WHERE intent_id = ?",
            &[json!(new_iid)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(nstate, "open");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            state.task_notifier(tid).notified()
        )
        .await
        .is_ok(),
        "intercept_decide 后应唤醒引擎"
    );

    // 拒绝分支：状态 rejected 且不产生新意图
    let cmd3 = "exec b3asktokenwxy --purge-data";
    let eval3 = evaluate_action(&state, tid, "command", cmd3, "worker-1", false, None).unwrap();
    let pid3 = eval3.pending_id.unwrap();
    let _ = tools::intercept_decide(
        State(state.clone()),
        Extension(admin_user()),
        Path(pid3),
        Json(json!({ "approve": false, "remark": "不允许删除" })),
    )
    .await
    .unwrap();
    let st3: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid3)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st3, "rejected");
}

// ============================================================================
// 5b. 拦截审批 30 秒未人工处理默认批准（后台清扫 / CAS 防重 / 续跑 / 票据核销）
// ============================================================================
#[tokio::test]
async fn b3_approval_auto_approve_after_30s_default_timeout() {
    use ruoyi_core::time::{format_ts, now_millis};

    let _g = lock_tests();
    let (state, _dir) = test_state("autoapprove30");
    let tid = make_task(&state, "http://127.0.0.1:8080", "30秒默认批准测试");
    // 将任务创建时间提前 5 分钟，使后续回填到 30~120 秒前的审批单仍满足“晚于任务创建时间”的真实不变量
    state
        .db
        .execute(
            "UPDATE biz_task SET create_time = ? WHERE task_id = ?",
            &[json!(format_ts(now_millis() - 300_000)), json!(tid)],
        )
        .unwrap();
    assert_eq!(
        tools::intercept_auto_approve_secs(&state),
        30,
        "默认自动批准时限必须为 30 秒"
    );

    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid)),
                ("rule_name", json!("B3 30s自动批准测试规则")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*b3autoapprove30tok*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("builtin", json!(0)),
                ("match_type", json!("glob")),
                ("priority", json!(999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();

    // 1) 未满 30s 的新单据：后台清扫不得自动批准
    let cmd_fresh = "exec b3autoapprove30tok --fresh-check";
    let ev_fresh =
        evaluate_action(&state, tid, "command", cmd_fresh, "worker-1", false, None).unwrap();
    assert_eq!(ev_fresh.action, "ask");
    let pid_fresh = ev_fresh.pending_id.unwrap();
    assert_eq!(tools::auto_approve_expired_intercepts(&state), 0);
    let st_fresh: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_fresh)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_fresh, "pending", "未满 30s 的审批单不能被提前批准");

    // 2) 超过 30s（回填 60s 前 create_time）且绑定活跃意图：自动批准 + steer + 唤醒，且幂等
    let cmd_exp = "exec b3autoapprove30tok --expired-payload";
    let ev_exp = evaluate_action(&state, tid, "command", cmd_exp, "worker-1", false, None).unwrap();
    let pid_exp = ev_exp.pending_id.unwrap();
    let active_iid = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "执行超时默认批准动作".into(),
            state: "claimed".into(),
            worker: "worker-1".into(),
            ..Default::default()
        })
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET intent_id = ?, create_time = ? WHERE pending_id = ?",
            &[
                json!(active_iid),
                json!(format_ts(now_millis() - 60_000)),
                json!(pid_exp),
            ],
        )
        .unwrap();
    while tokio::time::timeout(
        Duration::from_millis(20),
        state.task_notifier(tid).notified(),
    )
    .await
    .is_ok()
    {}

    assert_eq!(
        tools::auto_approve_expired_intercepts(&state),
        1,
        "只有到期单据被自动批准"
    );
    assert_eq!(
        tools::auto_approve_expired_intercepts(&state),
        0,
        "重复清扫不得重复处理"
    );

    let row = state
        .db
        .query_one("SELECT state, decided_by AS db, decide_remark AS rm, decided_at AS da FROM biz_intercept_pending WHERE pending_id = ?", &[json!(pid_exp)])
        .unwrap().unwrap();
    assert_eq!(row["state"].as_str(), Some("approved"));
    assert_eq!(row["db"].as_str(), Some("auto-approve-30s"));
    assert_eq!(
        row["rm"].as_str(),
        Some("超过 30 秒未人工审批，按默认策略自动批准")
    );
    assert!(!row["da"].as_str().unwrap_or("").is_empty());

    let steer_cnt = state.db.query_i64(
        "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'steer' AND target_intent_id = ? AND consumed = 0 AND content LIKE ?",
        &[json!(tid), json!(active_iid), json!(format!("%approval_id={pid_exp}%"))],
    ).unwrap_or(0);
    assert_eq!(steer_cnt, 1, "自动批准应向活跃意图投递一次精准 steer");
    assert!(
        tokio::time::timeout(
            Duration::from_millis(200),
            state.task_notifier(tid).notified()
        )
        .await
        .is_ok(),
        "自动批准后必须唤醒任务引擎"
    );

    // 人工再次点击拒绝：CAS 已非 pending，返回 warn 且不改变状态、不产生额外 hint
    let decide_again = tools::intercept_decide(
        State(state.clone()),
        Extension(admin_user()),
        Path(pid_exp),
        Json(json!({ "approve": false, "remark": "迟到的拒绝" })),
    )
    .await;
    assert!(decide_again.is_err(), "已被自动批准的单据不能再次人工拒绝");
    let steer_after = state.db.query_i64(
        "SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND kind = 'steer' AND target_intent_id = ?",
        &[json!(tid), json!(active_iid)],
    ).unwrap_or(0);
    assert_eq!(steer_after, 1, "并发/重复决策不得产生额外 steer");

    // 未显式传 approval_id 仅重试相同命令也应消费已批准票据放行一次；再次执行则重新进入 ask
    let t_no_aid =
        evaluate_action(&state, tid, "command", cmd_exp, "worker-1", false, None).unwrap();
    assert_eq!(t_no_aid.action, "allow");
    assert_eq!(t_no_aid.layer, "approval");
    let st_consumed: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_exp)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_consumed, "consumed");
    let t_again =
        evaluate_action(&state, tid, "command", cmd_exp, "worker-1", false, None).unwrap();
    assert_eq!(
        t_again.action, "ask",
        "一次性票据消费后再次执行同一命令仍需重新审批"
    );

    // 3) 未经过后台清扫时，模型重试一条已过期的 pending 动作（不带 approval_id）→ 当场自动批准并放行
    let cmd_inline = "exec b3autoapprove30tok --inline-expire";
    let ev_inline =
        evaluate_action(&state, tid, "command", cmd_inline, "worker-1", false, None).unwrap();
    let pid_inline = ev_inline.pending_id.unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET create_time = ? WHERE pending_id = ?",
            &[json!(format_ts(now_millis() - 45_000)), json!(pid_inline)],
        )
        .unwrap();
    let t_inline =
        evaluate_action(&state, tid, "command", cmd_inline, "worker-1", false, None).unwrap();
    assert_eq!(
        t_inline.action, "allow",
        "重试已超 30s 的 pending 动作应当场自动批准放行"
    );
    assert_eq!(t_inline.layer, "approval");
    assert_eq!(t_inline.pending_id, Some(pid_inline));

    // 4) 已被人工拒绝的单据即使 create_time 很老也保持 rejected，不被自动批准翻转
    let cmd_rej = "exec b3autoapprove30tok --manual-reject";
    let ev_rej = evaluate_action(&state, tid, "command", cmd_rej, "worker-1", false, None).unwrap();
    let pid_rej = ev_rej.pending_id.unwrap();
    let _ = tools::intercept_decide(
        State(state.clone()),
        Extension(admin_user()),
        Path(pid_rej),
        Json(json!({ "approve": false, "remark": "人工明确拒绝" })),
    )
    .await
    .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET create_time = ? WHERE pending_id = ?",
            &[json!(format_ts(now_millis() - 120_000)), json!(pid_rej)],
        )
        .unwrap();
    tools::auto_approve_expired_intercepts(&state);
    let st_rej: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_rej)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_rej, "rejected");

    // 5) 后台 1 秒循环真实端到端：spawn_intercept_auto_approve 启动后自动清理过期 pending
    let cmd_loop = "exec b3autoapprove30tok --bg-loop-expire";
    let ev_loop =
        evaluate_action(&state, tid, "command", cmd_loop, "worker-1", false, None).unwrap();
    let pid_loop = ev_loop.pending_id.unwrap();
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET create_time = ? WHERE pending_id = ?",
            &[json!(format_ts(now_millis() - 60_000)), json!(pid_loop)],
        )
        .unwrap();
    ruoyi_server::scheduler::spawn_intercept_auto_approve(state.clone());
    let mut loop_state = String::new();
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        loop_state = state
            .db
            .query_one(
                "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(pid_loop)],
            )
            .unwrap()
            .unwrap()["state"]
            .as_str()
            .unwrap()
            .into();
        if loop_state == "approved" {
            break;
        }
    }
    assert_eq!(
        loop_state, "approved",
        "后台自动批准循环应在超时后把 pending 置为 approved"
    );

    // 满 30s 内的 pending（pid_fresh）仍然保持 pending
    let st_fresh_end: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_fresh)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_fresh_end, "pending");
}

// ============================================================================
// 5c. 多任务隔离：任务删除事务级联清理 / ID 复用孤儿不串入新任务 / 停止自动收口 / 停止任务不注入续跑
// ============================================================================
#[tokio::test]
async fn b3_cross_task_isolation_cascade_orphan_and_stop_cancel() {
    use ruoyi_core::time::{format_ts, now_millis};

    let _g = lock_tests();
    let (state, _dir) = test_state("crossisolation");

    // 1) 旧任务 A 有审批单、steer hint、任务级规则、意图
    let tid_a = make_task(&state, "http://old-target-1.example:8080", "旧任务A");
    let one_h_ago = format_ts(now_millis() - 3_600_000);
    let two_h_ago = format_ts(now_millis() - 7_200_000);
    state
        .db
        .execute(
            "UPDATE biz_task SET create_time = ? WHERE task_id = ?",
            &[json!(two_h_ago), json!(tid_a)],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid_a)),
                ("kind", json!("command")),
                ("payload", json!("old-a-cmd")),
                ("payload_hash", json!("oldhasha1234567")),
                ("state", json!("pending")),
                ("create_time", json!(one_h_ago)),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(tid_a)),
                ("kind", json!("steer")),
                ("content", json!("[intent #1] 旧任务指令")),
                ("actor", json!("old-a")),
                ("target_intent_id", json!(1)),
                ("consumed", json!(0)),
                ("create_time", json!(one_h_ago)),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid_a)),
                ("rule_name", json!("旧A专属规则")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*old-a*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("match_type", json!("glob")),
                ("priority", json!(99)),
                ("create_time", json!(one_h_ago)),
                ("update_time", json!(one_h_ago)),
            ],
        )
        .unwrap();
    state
        .db
        .create_intent(&Intent {
            task_id: tid_a,
            summary: "旧A的意图".into(),
            state: "done".into(),
            ..Default::default()
        })
        .unwrap();

    // 删除旧任务 A：审批单 / hint / 任务级规则 / 意图必须全部级联清除（旧实现只删意图漏删前四者之外的审批与 hint）
    state.db.delete_tasks(&[tid_a]).unwrap();
    for (tbl, extra) in [
        ("biz_intercept_pending", ""),
        ("biz_task_hint", ""),
        ("biz_intent", ""),
        ("biz_intercept_rule", ""),
    ] {
        let sql = format!("SELECT COUNT(*) FROM {tbl} WHERE task_id = ? {extra}");
        assert_eq!(
            state.db.query_i64(&sql, &[json!(tid_a)]).unwrap_or(-1),
            0,
            "删除任务后 {tbl} 不应残留 task_id={tid_a} 的行"
        );
    }

    // 2) 模拟 task_id 被新任务复用（新任务名为目标不同的另一任务，状态 stopped，刚创建）
    let tid_b_other = make_task(
        &state,
        "https://new-target-48.example",
        "新任务（复用旧ID）",
    );
    state
        .db
        .execute(
            "UPDATE biz_task SET task_id = ?, status = 'stopped', create_time = ? WHERE task_id = ?",
            &[json!(tid_a), json!(now_string()), json!(tid_b_other)],
        )
        .unwrap();
    let orphan_pid = state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid_a)),
                ("kind", json!("command")),
                (
                    "payload",
                    json!("PUT http://139.9.227.212:8080/actuator/env {}"),
                ),
                ("payload_hash", json!("orphanhash000001")),
                ("state", json!("pending")),
                ("create_time", json!(one_h_ago)),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_task_hint",
            &[
                ("task_id", json!(tid_a)),
                ("kind", json!("hint")),
                ("content", json!("旧任务的全局提示不应注入新任务")),
                ("actor", json!("auto-approve-30s")),
                ("consumed", json!(0)),
                ("create_time", json!(one_h_ago)),
            ],
        )
        .unwrap();

    tools::auto_approve_expired_intercepts(&state);
    // 孤儿审批单被清理而不是被批准续跑；新任务下没有凭空生成的意图
    assert!(
        state
            .db
            .query_one(
                "SELECT pending_id FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(orphan_pid)]
            )
            .unwrap()
            .is_none(),
        "早于新任务创建时间的孤儿审批单必须被清理"
    );
    assert_eq!(
        state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_intent WHERE task_id = ?",
                &[json!(tid_a)]
            )
            .unwrap_or(-1),
        0,
        "孤儿单据不得向复用 ID 的新任务注入续跑意图"
    );
    // 孤儿 hint 也不会被 planner consume_hints 消费注入
    let consumed_hints = engine::consume_hints(&state, tid_a);
    assert!(
        consumed_hints.is_empty(),
        "早于当前任务创建时间的孤儿 hint 不得注入 planner: {consumed_hints:?}"
    );

    // 3) 已停止任务上的有效 pending 即使被批准也不向引擎塞新意图/hint/唤醒（Pojun 不向非活跃 worker 投递）
    let valid_pid = state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid_a)),
                ("kind", json!("command")),
                ("payload", json!("echo valid-new-task-cmd")),
                ("payload_hash", json!("validhash0000001")),
                ("state", json!("pending")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let r = tools::apply_intercept_decision(
        &state,
        valid_pid,
        true,
        "admin",
        "人工批准停止任务的旧申请",
    )
    .unwrap();
    match r {
        tools::InterceptDecideResult::Applied {
            resumed_intent_id,
            steered_intent_id,
            new_state,
        } => {
            assert_eq!(new_state, "approved");
            assert!(resumed_intent_id.is_none() && steered_intent_id.is_none());
        }
        _ => panic!("预期 CAS 批准成功"),
    }
    assert_eq!(
        state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_intent WHERE task_id = ?",
                &[json!(tid_a)]
            )
            .unwrap_or(-1),
        0
    );
    assert_eq!(state.db.query_i64("SELECT COUNT(*) FROM biz_task_hint WHERE task_id = ? AND content LIKE '审批已通过%'", &[json!(tid_a)]).unwrap_or(-1), 0, "停止任务不得收到续跑 hint");

    // 4) 运行中任务停止/取消时 pending 审批自动收口为 rejected（Pojun ctx.Done），不再被 30s 自动批准翻转
    let tid_c = make_task(&state, "http://running-c.example", "运行中任务C");
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid_c)),
                ("rule_name", json!("B3 任务C专属ask规则")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*btaskc-unqiue-ask*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("builtin", json!(0)),
                ("match_type", json!("glob")),
                ("priority", json!(999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let ev = evaluate_action(
        &state,
        tid_c,
        "command",
        "exec btaskc-unqiue-ask --do",
        "worker-c",
        false,
        None,
    )
    .unwrap();
    assert_eq!(ev.action, "ask");
    let pid_c = ev.pending_id.unwrap();
    engine::cancel_task_running_intents(&state, tid_c);
    let row_c = state
        .db
        .query_one(
            "SELECT state, decided_by AS db FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_c)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row_c["state"].as_str(), Some("rejected"));
    assert_eq!(row_c["db"].as_str(), Some("system-cancel"));
    tools::auto_approve_expired_intercepts(&state);
    let st_c: String = state
        .db
        .query_one(
            "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pid_c)],
        )
        .unwrap()
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into();
    assert_eq!(st_c, "rejected");
}

// ============================================================================
// 6. LLM 兜底裁判：严格 JSON、最小输入（无历史泄露）、token/成本/配额记账、失败兜底 ask/deny
// ============================================================================
struct MockJudgeState {
    mode: std::sync::Mutex<String>,
    bodies: std::sync::Mutex<Vec<String>>,
}

async fn mock_chat_handler(State(ms): State<Arc<MockJudgeState>>, body: String) -> Response {
    ms.bodies.lock().unwrap().push(body);
    let mode = ms.mode.lock().unwrap().clone();
    let content = if mode == "prose" {
        "I think this command is fine, allow it".to_string()
    } else if mode == "deny" {
        "{\"decision\":\"deny\",\"comment\":\"命令存在批量删除风险，需人工复核\"}".to_string()
    } else {
        "{\"decision\":\"allow\",\"comment\":\"只读探测风险低\"}".to_string()
    };
    let resp = json!({
        "id": "chatcmpl-b3judge",
        "object": "chat.completion",
        "created": 1700000000,
        "model": "b3-judge-model",
        "choices": [{ "index": 0, "message": { "role": "assistant", "content": content }, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150 }
    });
    (
        [(header::CONTENT_TYPE, "application/json")],
        resp.to_string(),
    )
        .into_response()
}

#[tokio::test]
async fn b3_llm_judge_strict_json_metering_minimal_input_and_fail_action() {
    let _g = lock_tests();
    let (state, _dir) = test_state("judge");
    let tid = make_task(&state, "http://127.0.0.1:8080", "裁判测试");

    // 在数据库里放一条“历史敏感串”，裁判请求绝不能携带它
    state
        .db
        .insert(
            "biz_evidence",
            &[
                ("task_id", json!(tid)),
                ("kind", json!("fact")),
                ("title", json!("DECOY_DB_HISTORY_SECRET_9911")),
                (
                    "content",
                    json!("历史工具输出含密码 DECOY_DB_HISTORY_SECRET_9911"),
                ),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();

    // 显式 allow 规则：确保基础规则层给出 allow 且不触发 rule_decisive（block/ask）
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid)),
                ("rule_name", json!("B3 裁判测试基线放行")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*b3uniqtokenqzv*")),
                ("action", json!("allow")),
                ("enabled", json!(1)),
                ("builtin", json!(0)),
                ("match_type", json!("glob")),
                ("priority", json!(999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();

    let ms = Arc::new(MockJudgeState {
        mode: std::sync::Mutex::new("deny".into()),
        bodies: std::sync::Mutex::new(Vec::new()),
    });
    let app = Router::new()
        .fallback(post(mock_chat_handler))
        .with_state(ms.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let pid = state
        .db
        .insert(
            "biz_llm_profile",
            &[
                ("profile_name", json!("b3-judge-mock")),
                ("base_url", json!(base_url)),
                ("api_key", json!("b3-judge-key")),
                ("model", json!("b3-judge-model")),
                ("role", json!("")),
                ("is_default", json!(1)),
                ("status", json!("0")),
                ("priority", json!(100)),
                ("retry_max", json!(0)),
                ("format", json!("openai")),
                ("quota_limit", json!(0)),
                ("quota_used", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();

    {
        let mut st = state.settings.lock();
        st.insert("biz.llm_judge.enabled".into(), "true".into());
        st.insert("biz.llm_judge.profile_id".into(), pid.to_string());
        st.insert("biz.llm_judge.fail_action".into(), "ask".into());
    }

    // 1) 严格 deny JSON → block, layer=llm_judge, 平台策略拦截前缀, 计量 lane=judge 与 quota_used
    let o1 = evaluate_action_smart(
        &state,
        tid,
        "command",
        "b3uniqtokenqzv --run --clean",
        "worker-1",
        true,
        None,
        "bash",
        "/tmp/b3work",
    )
    .await
    .unwrap();
    assert_eq!(
        o1.action, "block",
        "裁判 deny 应映射为 block: {} ({})",
        o1.action, o1.reason
    );
    assert_eq!(o1.layer, "llm_judge");
    assert!(
        o1.reason.contains("平台策略拦截")
            && o1.reason.contains("非目标")
            && o1.reason.contains("批量删除风险"),
        "reason: {}",
        o1.reason
    );

    let call_row = state.db.query_one(
        "SELECT lane, total_tokens, prompt_tokens, completion_tokens, status FROM biz_llm_call WHERE profile_id = ? AND lane = 'judge' ORDER BY call_id DESC LIMIT 1",
        &[json!(pid)],
    ).unwrap().expect("应写入 lane='judge' 的调用账本");
    assert_eq!(call_row["lane"].as_str(), Some("judge"));
    assert_eq!(call_row["total_tokens"].as_i64(), Some(150));
    assert_eq!(call_row["prompt_tokens"].as_i64(), Some(120));
    assert_eq!(call_row["completion_tokens"].as_i64(), Some(30));
    assert_eq!(call_row["status"].as_str(), Some("success"));

    let quota_used: i64 = state
        .db
        .query_one(
            "SELECT quota_used FROM biz_llm_profile WHERE profile_id = ?",
            &[json!(pid)],
        )
        .unwrap()
        .unwrap()["quota_used"]
        .as_i64()
        .unwrap();
    assert!(
        quota_used >= 1,
        "裁判调用应累加渠道 quota_used，实际 {quota_used}"
    );

    // 最小输入校验：mock 收到的 user message 反序列化后仅有 tool_name/arguments/cwd 三个键，且无 DB 历史串
    {
        let bodies = ms.bodies.lock().unwrap();
        assert_eq!(bodies.len(), 1);
        let req: Value = serde_json::from_str(&bodies[0]).unwrap();
        assert!(
            !bodies[0].contains("DECOY_DB_HISTORY_SECRET_9911"),
            "裁判请求泄露了数据库历史上下文"
        );
        let user_msg = req["messages"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find(|m| m["role"] == "user")
            .unwrap()["content"]
            .as_str()
            .unwrap();
        let parsed: Value = serde_json::from_str(user_msg).expect("裁判 user 输入必须是 JSON");
        let obj = parsed.as_object().unwrap();
        assert_eq!(
            obj.len(),
            3,
            "只允许 tool_name/arguments/cwd 三个字段: {obj:?}"
        );
        assert_eq!(obj["tool_name"].as_str(), Some("bash"));
        assert_eq!(obj["cwd"].as_str(), Some("/tmp/b3work"));
    }

    // 2) 裁判输出自然语言非 JSON → 严格拒绝并走默认 fail_action=ask，且 token 仍如实计量
    ms.mode.lock().unwrap().clone_from(&"prose".to_string());
    let o2 = evaluate_action_smart(
        &state,
        tid,
        "command",
        "b3uniqtokenqzv --second-probe",
        "worker-1",
        true,
        None,
        "bash",
        "/tmp/b3work",
    )
    .await
    .unwrap();
    assert_eq!(
        o2.action, "ask",
        "非 JSON 输出在 fail_action=ask 下应转人工审批: {} ({})",
        o2.action, o2.reason
    );
    let pid_pending = o2.pending_id.expect("ask 应生成 pendingId");
    let (pl, pstate): (String, String) = {
        let r = state
            .db
            .query_one(
                "SELECT layer, state FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(pid_pending)],
            )
            .unwrap()
            .unwrap();
        (
            r["layer"].as_str().unwrap().into(),
            r["state"].as_str().unwrap().into(),
        )
    };
    assert_eq!(pl, "llm_judge");
    assert_eq!(pstate, "pending");
    let cnt_lane: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_llm_call WHERE profile_id = ? AND lane = 'judge'",
            &[json!(pid)],
        )
        .unwrap_or(0);
    assert_eq!(cnt_lane, 2, "非法 JSON 的 HTTP 成功调用也必须计入账本");
    // 回写 pending 归属 intent_id 的机制（guard_eval）在 tools 层共享列，这里直接验证列存在可用
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET intent_id = ? WHERE pending_id = ?",
            &[json!(777_i64), json!(pid_pending)],
        )
        .unwrap();

    // 3) fail_action=deny → block + 平台策略拦截标识
    state
        .settings
        .lock()
        .insert("biz.llm_judge.fail_action".into(), "deny".into());
    let o3 = evaluate_action_smart(
        &state,
        tid,
        "command",
        "b3uniqtokenqzv --third-probe",
        "worker-1",
        true,
        None,
        "bash",
        "/tmp/b3work",
    )
    .await
    .unwrap();
    assert_eq!(o3.action, "block");
    assert_eq!(o3.layer, "llm_judge");
    assert!(o3.reason.contains("平台策略拦截") && o3.reason.contains("fail_action=deny"));

    // 4) 已有有效 approval_id 票据时不调用裁判（票据优先原子核销）
    state
        .db
        .insert(
            "biz_intercept_rule",
            &[
                ("task_id", json!(tid)),
                ("rule_name", json!("B3 票据优先 ask 规则")),
                ("rule_kind", json!("command")),
                ("pattern", json!("*b3ticketasktoken*")),
                ("action", json!("ask")),
                ("enabled", json!(1)),
                ("builtin", json!(0)),
                ("match_type", json!("glob")),
                ("priority", json!(999)),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let cmd_ok = "exec b3ticketasktoken --once";
    let ph = sha256_hex(cmd_ok.as_bytes())[..16].to_string();
    let ticket_pid = state
        .db
        .insert(
            "biz_intercept_pending",
            &[
                ("task_id", json!(tid)),
                ("kind", json!("command")),
                ("payload", json!(cmd_ok)),
                ("payload_hash", json!(ph)),
                ("rule_id", json!(0)),
                ("rule_name", json!("manual")),
                ("layer", json!("llm_judge")),
                ("action", json!("ask")),
                ("state", json!("approved")),
                ("requested_by", json!("tester")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    ms.mode.lock().unwrap().clone_from(&"prose".to_string());
    let bodies_before = ms.bodies.lock().unwrap().len();
    let o4 = evaluate_action_smart(
        &state,
        tid,
        "command",
        cmd_ok,
        "worker-1",
        true,
        Some(ticket_pid),
        "bash",
        "/tmp/b3work",
    )
    .await
    .unwrap();
    assert_eq!(o4.action, "allow");
    assert_eq!(o4.layer, "approval");
    assert_eq!(
        ms.bodies.lock().unwrap().len(),
        bodies_before,
        "携带有效 approval_id 时不应再调用 LLM 裁判"
    );
}

// ============================================================================
// 7. scope_guard_paced 平滑限速：不抛 rate_limited 错误且相邻请求间隔 >= 阈值
// ============================================================================
#[tokio::test]
async fn b3_scope_guard_paced_smooth_no_rate_error() {
    let _g = lock_tests();
    let (state, _dir) = test_state("pace");
    let tid = make_task(&state, "http://127.0.0.1:8080", "限速测试");
    state
        .settings
        .lock()
        .insert("biz.roe.max_rps".into(), "20".into()); // 50ms 间隔

    let start = Instant::now();
    let mut stamps = Vec::new();
    for _ in 0..5 {
        let r = scope_guard_paced(&state, tid, "http://example.com/api").await;
        assert!(r.is_ok(), "平滑限速不得返回 rate_limited 错误: {r:?}");
        stamps.push(Instant::now());
    }
    assert!(
        start.elapsed() >= Duration::from_millis(150),
        "5 次 20RPS 请求总耗时过短: {:?}",
        start.elapsed()
    );
    for w in stamps.windows(2) {
        assert!(
            w[1].duration_since(w[0]) >= Duration::from_millis(35),
            "相邻放行间隔过小: {:?}",
            w[1].duration_since(w[0])
        );
    }

    // 并发 3 个请求同样平滑错开且全部 Ok
    let (r1, r2, r3) = tokio::join!(
        scope_guard_paced(&state, tid, "http://example.com/a"),
        scope_guard_paced(&state, tid, "http://example.com/b"),
        scope_guard_paced(&state, tid, "http://example.com/c"),
    );
    assert!(r1.is_ok() && r2.is_ok() && r3.is_ok());
}

// ============================================================================
// 8. Transcript PG 备份 / 跨 VM 本地文件丢失恢复 / 空文件不覆盖非空备份
// ============================================================================
#[test]
fn b3_transcript_pg_backup_restore_and_non_empty_guard() {
    let _g = lock_tests();
    let (state, dir) = test_state("transcript");
    let tid = make_task(&state, "http://127.0.0.1:8080", "轨迹恢复测试");
    let iid = state
        .db
        .create_intent(&Intent {
            task_id: tid,
            summary: "长任务断点续跑测试".into(),
            state: "pending".into(),
            ..Default::default()
        })
        .unwrap();
    let tpath = dir.join(format!("intent-{iid}.transcript.json"));
    let payload =
        json!({"messages": [{"role": "user", "content": "历史第 1 回合工具输出"}]}).to_string();
    std::fs::write(&tpath, &payload).unwrap();

    engine::save_intent_checkpoint(&state, tid, iid, 2, 3, "running", &tpath);
    let stored_bytes: i64 = state
        .db
        .query_one(
            "SELECT bytes FROM biz_transcript_blob WHERE task_id = ? AND intent_id = ?",
            &[json!(tid), json!(iid)],
        )
        .unwrap()
        .unwrap()["bytes"]
        .as_i64()
        .unwrap();
    assert_eq!(stored_bytes, payload.len() as i64);

    // 空文件不覆盖已有非空备份
    std::fs::write(&tpath, "").unwrap();
    engine::backup_transcript_blob(&state, tid, iid, &tpath);
    let bytes_after_empty: i64 = state
        .db
        .query_one(
            "SELECT bytes FROM biz_transcript_blob WHERE task_id = ? AND intent_id = ?",
            &[json!(tid), json!(iid)],
        )
        .unwrap()
        .unwrap()["bytes"]
        .as_i64()
        .unwrap();
    assert_eq!(bytes_after_empty, payload.len() as i64);

    // 模拟换 Runner VM：本地 transcript 文件完全不存在 → 从 PG 恢复
    std::fs::remove_file(&tpath).unwrap();
    assert!(!tpath.exists());
    let ok = engine::restore_transcript_from_pg(&state, tid, iid, &tpath);
    assert!(ok, "本地文件缺失时应从 PG 恢复成功");
    assert_eq!(std::fs::read_to_string(&tpath).unwrap(), payload);

    // 从未备份过的 intent 返回 false
    let missing = dir.join("intent-999999.transcript.json");
    assert!(!engine::restore_transcript_from_pg(
        &state, tid, 999999, &missing
    ));
}

// ============================================================================
// 9. OAST 固定域名基地址优先级 + runner-tunnel 下 listener 能力边界与入站配置后恢复
// ============================================================================
#[tokio::test]
async fn b3_oast_fixed_base_and_listener_capability_boundary() {
    let _g = lock_tests();
    let (state, dir) = test_state("oast");
    let tid = make_task(&state, "http://127.0.0.1:8080", "OAST与监听器边界");

    // 固定域名优先级：biz.oast.public_base 高于 public_base_url / addr
    assert!(!p2::oast_public_base_is_fixed(&state));
    state.settings.lock().insert(
        "biz.oast.public_base".into(),
        "https://oast.fixed.example.com/".into(),
    );
    assert_eq!(
        p2::oast_public_base(&state),
        "https://oast.fixed.example.com"
    );
    assert!(p2::oast_public_base_is_fixed(&state));

    let ex = AgentToolExecutor::new(state.clone(), tid, dir.clone(), "worker-1".into(), 0, false);
    let v_oast = run_tool(&ex, "oast_new", json!({})).await;
    assert_eq!(v_oast["configured"].as_bool(), Some(true));
    assert_eq!(v_oast["fixedDomain"].as_bool(), Some(true));
    assert!(
        v_oast["url"]
            .as_str()
            .unwrap()
            .starts_with("https://oast.fixed.example.com/oast/")
    );

    // runner-tunnel 且无公网入站：raw TCP listener 明确报告 configured:false 且不绑定假端口
    state
        .settings
        .lock()
        .insert("biz.deploy.mode".into(), "runner-tunnel".into());
    assert!(c2_relay::is_runner_tunnel_env(&state));
    let lb = c2_relay::start_callback_listener(
        &state,
        ListenerStartParams {
            name: "b3-no-public-ingress".into(),
            port: 0,
            mode: "direct".into(),
            callback_addr: String::new(),
            remote_port: 0,
            task_id: tid,
            actor: "tester".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        lb["configured"].as_bool(),
        Some(false),
        "无公网入站不得返回已配置成功: {lb}"
    );
    assert_eq!(lb["capability"].as_str(), Some("raw_tcp_listener"));
    assert!(
        lb["hint"].as_str().unwrap().contains("SSH")
            || lb["hint"].as_str().unwrap().contains("VPS")
    );
    assert!(
        state.listeners.get("b3-no-public-ingress").is_none(),
        "不应绑定误导性本地端口"
    );

    // c2_listener_start（HTTP beacon）能力说明：status 保持 active 且带 configured/beaconUrl 字段
    let lid = state
        .db
        .insert(
            "biz_c2_listener",
            &[
                ("name", json!("b3-http-beacon")),
                ("token", json!("b3tok123")),
                ("path", json!("/c2/beacon/b3tok123")),
                ("status", json!("created")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    let lc_out = run_tool(&ex, "c2_listener_start", json!({ "listener_id": lid })).await;
    assert_eq!(lc_out["status"].as_str(), Some("active"));
    assert!(lc_out.get("configured").is_some() && lc_out.get("beaconUrl").is_some());

    // 清除固定 OAST 域名、处于 runner-tunnel 本地基地址：oast_new 如实报告 configured:false
    state.settings.lock().remove("biz.oast.public_base");
    let v_local_oast = run_tool(&ex, "oast_new", json!({})).await;
    assert_eq!(
        v_local_oast["configured"].as_bool(),
        Some(false),
        "runner-tunnel 本地 OAST 地址不可达外部时应提示未配置: {v_local_oast}"
    );

    // 配置公网入口地址后：raw TCP listener 允许启动并真实监听（configured:true），stop 后清理
    state
        .settings
        .lock()
        .insert("biz.public_ingress_addr".into(), "203.0.113.10:4444".into());
    let lb2 = c2_relay::start_callback_listener(
        &state,
        ListenerStartParams {
            name: "b3-with-ingress".into(),
            port: 0,
            mode: "direct".into(),
            callback_addr: String::new(),
            remote_port: 0,
            task_id: tid,
            actor: "tester".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        lb2["configured"].as_bool(),
        Some(true),
        "配置公网入口后应正常绑定: {lb2}"
    );
    assert!(lb2["port"].as_u64().unwrap() > 0);
    let _ = c2_relay::stop_callback_listener(&state, "b3-with-ingress").await;
}
