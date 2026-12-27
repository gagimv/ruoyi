//! 第二批（情报质量 / LLM 池 / Skill 语义）专项回归测试：
//! 覆盖 4.1 GHSA 限流状态机与游标保留 + 多源合并非清空覆盖；4.2 多区间子表 + semver 预发布 +
//! 三态 `affected > unknown > not_affected` 排序 + `relatedSkills`；4.3 EPSS 5000/批 recordset、
//! percentile/date、deadline 与失败保留旧值不记 ok=1；4.4 欠费判定收窄、链耗尽默认硬停 +
//! CAS/revision + task_llm_put 重开 blocked 意图、chat 流式 committed 保护、llmguard 重试计量；
//! 4.5 `load_skill` offset/totalBytes/truncated 分页精确拼接、附件读取与附件包种子导入。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use ruoyi_core::config::AppConfig;
use ruoyi_core::time::now_string;
use ruoyi_domain::{Task, version_in_range_bounds, version_in_range_expr};
use ruoyi_harness::{ModelRequest, ModelResponse, ToolExecutor, TranscriptMessage};
use ruoyi_server::agent_tools::AgentToolExecutor;
use ruoyi_server::auth::CurrentUser;
use ruoyi_server::llm::{
    chain_fallback_global, chat_stream_for_task, complete_with_pool, is_chain_exhausted_error,
    is_quota_llm_error,
};
use ruoyi_server::state::AppState;
use ruoyi_server::vulnintel::{
    apply_epss_entries, match_version_tri_state, parse_epss_csv, persist_ranges, sync_epss,
    sync_ghsa,
};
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

fn test_state(tag: &str) -> (AppState, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("ruoyi-b2-{tag}-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("连接 PostgreSQL 测试库失败");
    db.reset_schema().unwrap();
    seed_all(&db).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        data_enc_key: format!("batch2-test-master-key-{tag}-strong-random-material"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn admin_user() -> CurrentUser {
    CurrentUser {
        user_id: 1,
        user_name: "admin".into(),
        nick_name: "admin".into(),
        dept_id: 100,
        dept_name: "root".into(),
        token_id: "b2-test-token".into(),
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
                goal: "批次2回归验证".into(),
                status: "running".into(),
                mode: "real".into(),
                ..Default::default()
            },
            "admin",
        )
        .unwrap()
}

fn parse_out(stdout: &str) -> Value {
    if let Ok(v) = serde_json::from_str::<Value>(stdout.trim()) {
        return v;
    }
    for line in stdout.lines() {
        let t = line.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                return v;
            }
        }
    }
    json!({})
}

async fn run_tool(ex: &AgentToolExecutor, tool: &str, args: Value) -> Value {
    let r = ex.execute("b2-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "工具 {tool} 执行失败: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    parse_out(&r.stdout)
}

fn req_simple(text: &str) -> ModelRequest {
    ModelRequest {
        model: "b2-test-model".into(),
        system: "你是测试助手".into(),
        messages: vec![TranscriptMessage::user(text)],
        tools: vec![],
    }
}

fn insert_llm_profile(state: &AppState, name: &str, base_url: &str, model: &str) -> i64 {
    state
        .db
        .insert(
            "biz_llm_profile",
            &[
                ("profile_name", json!(name)),
                ("base_url", json!(base_url)),
                ("api_key", json!("b2-test-key")),
                ("model", json!(model)),
                ("role", json!("")),
                ("is_default", json!(0)),
                ("status", json!("0")),
                ("priority", json!(10)),
                ("retry_max", json!(0)),
                ("format", json!("openai")),
                ("quota_limit", json!(0)),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap()
}

fn set_task_chain(state: &AppState, task_id: i64, chain: &[i64]) {
    let first = chain.first().copied().unwrap_or(0);
    state
        .db
        .execute(
            "UPDATE biz_task SET llm_profile_id = ?::bigint, llm_profile_ids = ?::text, active_llm_profile_id = ?::bigint, llm_chain_exhausted = '' WHERE task_id = ?",
            &[
                json!(first),
                json!(serde_json::to_string(chain).unwrap()),
                json!(first),
                json!(task_id),
            ],
        )
        .unwrap();
}

async fn bind_tcp(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

// ============================================================================
// 1. 纯逻辑：欠费判定收窄 + semver 预发布/边界/range_expr + 三态匹配
// ============================================================================
#[test]
fn batch2_quota_and_semver_pure_logic() {
    // 普通 429 / RPM 限流绝不能算欠费
    for not_quota in [
        "LLM 网关返回 HTTP 429: Too Many Requests",
        "rate_limit_exceeded: limit for this model",
        "HTTP 429 {\"error\":{\"code\":\"rate_limit_exceeded\",\"message\":\"limit for this model\"}}",
        "too many requests，请求过于频繁，触发限流",
        "上游限流 rate limit，请稍后重试",
        "HTTP 401 Unauthorized: billing portal unreachable",
        "HTTP 503 quota service temporarily unavailable",
    ] {
        assert!(!is_quota_llm_error(not_quota), "不应判为欠费: {not_quota}");
    }
    for quota in [
        "LLM 网关返回 HTTP 429: {\"error\":{\"code\":\"insufficient_quota\",\"message\":\"You exceeded your current quota\"}}",
        "insufficient quota for this billing cycle",
        "billing_hard_limit reached",
        "credit balance is below zero",
        "HTTP 402 Payment Required: 余额不足，请充值",
        "账户欠费停机",
    ] {
        assert!(is_quota_llm_error(quota), "应判为欠费: {quota}");
    }
    assert!(is_chain_exhausted_error(
        "[llm_chain_exhausted] 任务 LLM 配置链已耗尽"
    ));
    assert!(!is_chain_exhausted_error("LLM 通道池全部失败"));

    // 预发布版 < 同号正式版；including / excluding 边界严格区分
    assert_eq!(
        version_in_range_expr("1.2.3-alpha1", ">= 1.2.3-alpha1, < 1.2.3"),
        Some(true)
    );
    assert_eq!(
        version_in_range_expr("1.2.3", ">= 1.2.3-alpha1, < 1.2.3"),
        Some(false)
    );
    assert_eq!(
        version_in_range_expr("1.2.3-alpha", "< 1.2.3-alpha.1"),
        Some(true)
    );
    assert_eq!(
        version_in_range_expr("2.4.49ubuntu1", ">= 2.4.0, < 2.4.50"),
        Some(true)
    );
    assert_eq!(version_in_range_expr("1.5.0", "~1.5.0"), None);
    assert_eq!(version_in_range_expr("1.5.0", "^1.5.0"), None);
    assert_eq!(
        version_in_range_expr("1.6.0", "< 1.0.0 || >= 1.5.0, < 2.0.0"),
        Some(true)
    );
    assert_eq!(
        version_in_range_bounds("2.0.0", "1.0.0", true, "2.0.0", false),
        Some(false)
    );
    assert_eq!(
        version_in_range_bounds("2.0.0", "1.0.0", true, "2.0.0", true),
        Some(true)
    );

    // 子表 product 定向匹配 + legacy 列被忽略（存在子表时不盲信主表宽区间）
    let ranges = vec![
        json!({"product": "b2product", "rangeExpr": ">= 1.0.0, < 2.0.0"}),
        json!({"product": "b2otherprod", "rangeExpr": "< 3.0.0"}),
    ];
    assert_eq!(
        match_version_tri_state("1.5.0", "b2product", "0.1", "9.9", &ranges).0,
        "affected"
    );
    assert_eq!(
        match_version_tri_state("2.5.0", "b2product", "", "", &ranges).0,
        "not_affected"
    );
    assert_eq!(
        match_version_tri_state("2.5.0", "b2otherprod", "", "", &ranges).0,
        "affected"
    );
    assert_eq!(
        match_version_tri_state("1.5.0", "unknown-prod-xyz", "", "", &ranges).0,
        "unknown"
    );
}

// ============================================================================
// 2. GHSA：限流 403 保留当前页游标并落 ok=0；KEV/NVD/GHSA 多源合并与非清空覆盖；区间解析
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_ghsa_ratelimit_cursor_and_multisource() {
    let _g = lock_tests();
    let (state, _dir) = test_state("ghsa");
    let urls: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));

    let app = Router::new().route(
        "/advisories",
        get({
            let urls = urls.clone();
            let hits = hits.clone();
            move |Query(q): Query<std::collections::HashMap<String, String>>| {
                let urls = urls.clone();
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    urls.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(format!("{q:?}"));
                    let page: i64 = q.get("page").and_then(|v| v.parse().ok()).unwrap_or(1);
                    if page >= 2 {
                        let mut h = HeaderMap::new();
                        h.insert("x-ratelimit-remaining", "0".parse().unwrap());
                        h.insert("x-ratelimit-reset", "1999999999".parse().unwrap());
                        h.insert("retry-after", "45".parse().unwrap());
                        return (
                            StatusCode::FORBIDDEN,
                            h,
                            Json(json!({"message": "API rate limit exceeded for 127.0.0.1"})),
                        )
                            .into_response();
                    }
                    let base_hint = "";
                    let _ = base_hint;
                    let mut h = HeaderMap::new();
                    h.insert(
                        "link",
                        "<http://127.0.0.1/advisories?after=CURSOR_NEXT_2>; rel=\"next\""
                            .parse()
                            .unwrap(),
                    );
                    (
                        StatusCode::OK,
                        h,
                        Json(json!([{
                            "ghsa_id": "GHSA-b222-1111-2222",
                            "cve_id": "CVE-B2-GHSA-0001",
                            "summary": "GHSA title for b2 product",
                            "description": "",
                            "severity": "high",
                            "published_at": "2026-12-20T10:00:00Z",
                            "updated_at": "2026-12-24T11:30:00Z",
                            "cwes": [{"cwe_id": "CWE-79"}, {"cwe_id": "CWE-89"}],
                            "references": [
                                "https://github.com/advisories/GHSA-b222-1111-2222",
                                "https://exploit-db.com/exploits/51234"
                            ],
                            "epss": {"percentage": 0.42, "percentile": 0.88},
                            "cvss": {"score": 0.0},
                            "vulnerabilities": [{
                                "package": {"ecosystem": "npm", "name": "b2-ghsa-pkg"},
                                "vulnerable_version_range": ">= 4.0.0, < 4.17.21",
                                "first_patched_version": "4.17.21"
                            }]
                        }])),
                    )
                        .into_response()
                }
            }
        }),
    );
    let base = bind_tcp(app).await;
    state
        .settings
        .lock()
        .insert("biz.vulnintel.ghsa_api_base".into(), base);

    // 预置 NVD+KEV 已入库记录（有 summary 和 cvss，不能被 GHSA 空 summary / 0 cvss 覆盖）
    state
        .db
        .insert(
            "biz_vuln_intel",
            &[
                ("cve", json!("CVE-B2-GHSA-0001")),
                ("title", json!("NVD original title")),
                ("summary", json!("NVD original summary text must survive")),
                ("severity", json!("critical")),
                ("source", json!("KEV,NVD")),
                ("cvss", json!(9.1)),
                ("published", json!("2026-12-19")),
                ("poc_available", json!(false)),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!("ghsa")),
                ("last_sync", json!(now_string())),
                ("last_url", json!("")),
                ("last_count", json!(0)),
                ("last_error", json!("")),
                ("cursor", json!("61")),
                ("ok", json!(0)),
                ("total_synced", json!(0)),
            ],
        )
        .unwrap();

    let client = reqwest::Client::new();
    let res = sync_ghsa(
        &state,
        &client,
        "",
        Instant::now() + Duration::from_secs(30),
    )
    .await;
    assert!(res.is_err(), "限流页必须返回 Err，不能报 ok=1: {res:?}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "应请求第 1、2 页后在第 2 页限流"
    );

    let sync_row = state
        .db
        .query_one(
            "SELECT ok, cursor, last_error FROM biz_vuln_sync_state WHERE source = 'ghsa'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(sync_row["ok"].as_i64(), Some(0), "{sync_row}");
    let last_err = sync_row["last_error"].as_str().unwrap_or("");
    assert!(
        last_err.contains("限流") || last_err.to_lowercase().contains("rate limit"),
        "{last_err}"
    );
    let cur: Value = serde_json::from_str(sync_row["cursor"].as_str().unwrap()).unwrap();
    assert_eq!(
        cur["page"].as_i64(),
        Some(2),
        "游标必须保留在未完成的第 2 页: {cur}"
    );
    assert_eq!(cur["after"].as_str(), Some("CURSOR_NEXT_2"), "{cur}");
    assert!(
        !cur["since"].as_str().unwrap_or("").is_empty(),
        "旧 page=61 游标必须迁移为增量 since: {cur}"
    );

    let intel = state
        .db
        .query_one(
            "SELECT source, summary, title, cvss, cwe, epss, epss_percentile AS pct, ghsa, poc_available AS poc FROM biz_vuln_intel WHERE cve = 'CVE-B2-GHSA-0001'",
            &[],
        )
        .unwrap()
        .unwrap();
    let src = intel["source"].as_str().unwrap_or("");
    for tag in ["KEV", "NVD", "GHSA"] {
        assert!(src.contains(tag), "source={src} 缺少 {tag}");
    }
    assert_eq!(
        intel["summary"].as_str(),
        Some("NVD original summary text must survive"),
        "空 description 不得清空已有 summary: {intel}"
    );
    assert!(
        (intel["cvss"].as_f64().unwrap_or(0.0) - 9.1).abs() < 1e-6,
        "0 cvss 不得覆盖: {intel}"
    );
    assert_eq!(intel["ghsa"].as_str(), Some("GHSA-b222-1111-2222"));
    assert_eq!(intel["cwe"].as_str(), Some("CWE-79,CWE-89"));
    assert!(
        (intel["pct"].as_f64().unwrap_or(0.0) - 0.88).abs() < 1e-6,
        "{intel}"
    );
    assert_eq!(
        intel["poc"].as_i64(),
        Some(1),
        "PoC 链接命中应置 poc_available=1"
    );

    let ranges = state.db.query_json(
        "SELECT product, range_expr AS expr, version_start AS vs, version_end AS ve, end_inclusive AS ei FROM biz_vuln_range WHERE cve = 'CVE-B2-GHSA-0001' AND source = 'GHSA'",
        &[],
    ).unwrap();
    assert_eq!(ranges.len(), 1, "{ranges:?}");
    assert_eq!(ranges[0]["product"].as_str(), Some("b2-ghsa-pkg"));
    assert_eq!(ranges[0]["vs"].as_str(), Some("4.0.0"));
    assert_eq!(ranges[0]["ve"].as_str(), Some("4.17.21"));
    assert_eq!(
        ranges[0]["ei"].as_bool(),
        Some(false),
        "< 边界必须 end_inclusive=false: {ranges:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_ghsa_percent_encoded_after_cursor_and_heal() {
    let _g = lock_tests();
    let (state, _dir) = test_state("ghsa_pct_after");
    const RAW_AFTER: &str = "Y3Vyc29yOnYyOpK0MjAyNi0xMi0yNlQxNTozMTo0MFrOAAibBA==";
    const ENC_AFTER: &str = "Y3Vyc29yOnYyOpK0MjAyNi0xMi0yNlQxNTozMTo0MFrOAAibBA%3D%3D";
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_cl = seen.clone();

    let app = Router::new().route(
        "/advisories",
        get(
            move |Query(q): Query<std::collections::HashMap<String, String>>| {
                let seen = seen_cl.clone();
                async move {
                    let after = q.get("after").cloned().unwrap_or_default();
                    let page = q.get("page").cloned().unwrap_or_default();
                    seen.lock().unwrap().push((page, after.clone()));
                    let item = |n: &str, cve: &str| {
                        json!({
                            "ghsa_id": n, "cve_id": cve, "summary": format!("title {n}"),
                            "severity": "high", "published_at": "2026-12-26T10:00:00Z",
                            "updated_at": "2026-12-26T10:00:00Z", "description": "desc",
                            "references": [], "vulnerabilities": []
                        })
                    };
                    let mut h = HeaderMap::new();
                    if after.is_empty() {
                        h.insert(
                            "link",
                            format!(
                                "<https://api.github.com/advisories?per_page=100&after={ENC_AFTER}>; rel=\"next\""
                            )
                            .parse()
                            .unwrap(),
                        );
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!([item("GHSA-PCT-0001", "CVE-B2-PCT-0001")])),
                        )
                            .into_response();
                    }
                    if after == RAW_AFTER {
                        // 末页：显式给 rel="last"（无 rel="next"）让同步收尾
                        h.insert(
                            "link",
                            "<https://api.github.com/advisories?per_page=100>; rel=\"last\""
                                .parse()
                                .unwrap(),
                        );
                        return (
                            StatusCode::OK,
                            h,
                            Json(json!([item("GHSA-PCT-0002", "CVE-B2-PCT-0002")])),
                        )
                            .into_response();
                    }
                    // 模拟 GitHub 对双重编码 / 非法游标返回 HTTP 400
                    (
                        StatusCode::BAD_REQUEST,
                        h,
                        Json(json!({"message": format!("`{after}` does not appear to be a valid cursor.")})),
                    )
                        .into_response()
                }
            },
        ),
    );
    let base = bind_tcp(app).await;
    state
        .settings
        .lock()
        .insert("biz.vulnintel.ghsa_api_base".into(), base);

    // 场景 A：从 Link 头提取 %3D%3D 编码游标，第 2 页必须带解码后的原始 base64 请求成功
    state
        .db
        .insert(
            "biz_vuln_sync_state",
            &[
                ("source", json!("ghsa")),
                ("last_sync", json!(now_string())),
                ("last_url", json!("")),
                ("last_count", json!(0)),
                ("last_error", json!("")),
                ("cursor", json!("61")),
                ("ok", json!(0)),
                ("total_synced", json!(0)),
            ],
        )
        .unwrap();
    let client = reqwest::Client::new();
    let r1 = sync_ghsa(
        &state,
        &client,
        "",
        Instant::now() + Duration::from_secs(30),
    )
    .await;
    assert!(
        r1.is_ok(),
        "带 %3D%3D 的真实 GitHub Link 游标不应在 page2 报 400: {r1:?}"
    );
    let snap1 = seen.lock().unwrap().clone();
    assert_eq!(snap1.len(), 2, "{snap1:?}");
    assert_eq!(snap1[1].0, "2");
    assert_eq!(
        snap1[1].1, RAW_AFTER,
        "第 2 页必须收到单层解码后的 base64 游标"
    );

    // 场景 B：库里已存线上坏游标（after 内含 %3D%3D，page=2）→ 自动治愈继续同步成功
    state
        .db
        .execute(
            "UPDATE biz_vuln_sync_state SET cursor = ?, ok = 0, last_error = '' WHERE source = 'ghsa'",
            &[json!(format!(
                "{{\"since\":\"2026-12-20T02:16:48Z\",\"page\":2,\"after\":\"{ENC_AFTER}\"}}"
            ))],
        )
        .unwrap();
    seen.lock().unwrap().clear();
    let r2 = sync_ghsa(
        &state,
        &client,
        "",
        Instant::now() + Duration::from_secs(30),
    )
    .await;
    assert!(r2.is_ok(), "已持久化的 %3D%3D 坏游标应自动解码治愈: {r2:?}");
    let snap2 = seen.lock().unwrap().clone();
    assert_eq!(snap2.len(), 1, "{snap2:?}");
    assert_eq!(snap2[0].0, "2");
    assert_eq!(
        snap2[0].1, RAW_AFTER,
        "坏游标必须被解码成原始 base64 再请求"
    );

    let row = state
        .db
        .query_one(
            "SELECT COUNT(*) AS n FROM biz_vuln_intel WHERE cve IN ('CVE-B2-PCT-0001','CVE-B2-PCT-0002') AND ghsa <> ''",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(row["n"].as_i64(), Some(2), "{row}");
}

// ============================================================================
// 3. NVD 多产品子区间 + search_vulns 三态排序 / relatedSkills / get_vuln ranges
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_vuln_ranges_search_and_related_skills() {
    let _g = lock_tests();
    let (state, dir) = test_state("vulnrange");
    let seed_cve = |cve: &str, title: &str, cvss: f64, sev: &str, epss: f64, cwe: &str| {
        state
            .db
            .insert(
                "biz_vuln_intel",
                &[
                    ("cve", json!(cve)),
                    ("title", json!(title)),
                    ("summary", json!(format!("{title} summary"))),
                    ("severity", json!(sev)),
                    ("source", json!("NVD")),
                    ("cvss", json!(cvss)),
                    ("epss", json!(epss)),
                    ("cwe", json!(cwe)),
                    ("product", json!("b2product")),
                    ("version_start", json!("1.0.0")),
                    ("version_end", json!("2.0.0")),
                    ("published", json!("2026-12-01")),
                    ("poc_available", json!(false)),
                    ("create_time", json!(now_string())),
                ],
            )
            .unwrap()
    };
    seed_cve(
        "CVE-B2-AFF",
        "B2RANGE_MARKER affected case",
        9.8,
        "critical",
        0.5,
        "CWE-79",
    );
    // NA 的主表冗余列故意写成包含 1.5.0 的 1.0.0~2.0.0，验证子表区间优先于主表旧列
    seed_cve(
        "CVE-B2-NA",
        "B2RANGE_MARKER not affected case",
        7.5,
        "high",
        0.9,
        "",
    );
    seed_cve(
        "CVE-B2-UNK",
        "B2RANGE_MARKER unknown case",
        8.0,
        "high",
        0.3,
        "",
    );

    persist_ranges(
        &state,
        "CVE-B2-AFF",
        "NVD",
        &[
            json!({
                "vendor": "b2vendor", "product": "b2product", "cpe": "cpe:2.3:a:b2vendor:b2product:*:*:*:*:*:*:*:*",
                "versionStart": "1.0.0", "versionEnd": "2.0.0", "startInclusive": true, "endInclusive": false,
                "rangeExpr": ">= 1.0.0, < 2.0.0"
            }),
            json!({
                "vendor": "b2vendor", "product": "b2otherprod", "cpe": "",
                "versionStart": "", "versionEnd": "3.0.0", "startInclusive": true, "endInclusive": false,
                "rangeExpr": "< 3.0.0"
            }),
        ],
    );
    persist_ranges(
        &state,
        "CVE-B2-NA",
        "NVD",
        &[json!({
            "vendor": "b2vendor", "product": "b2product",
            "versionStart": "", "versionEnd": "1.0.0", "startInclusive": false, "endInclusive": false,
            "rangeExpr": "< 1.0.0"
        })],
    );
    persist_ranges(
        &state,
        "CVE-B2-UNK",
        "NVD",
        &[json!({
            "vendor": "b2vendor", "product": "b2product",
            "versionStart": "1.2.0", "versionEnd": "", "startInclusive": true, "endInclusive": true,
            "rangeExpr": "~1.2.0"
        })],
    );

    let tid = make_task(&state, "example.com", "批次2情报测试");
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("work"),
        "worker-1".into(),
        0,
        false,
    );

    let res = run_tool(
        &ex,
        "search_vulns",
        json!({"keyword": "B2RANGE_MARKER", "product": "b2product", "version": "1.5.0", "limit": 20}),
    )
    .await;
    let vulns = res["vulnerabilities"]
        .as_array()
        .expect("vulnerabilities array");
    assert_eq!(vulns.len(), 3, "{res}");
    assert_eq!(vulns[0]["cve"].as_str(), Some("CVE-B2-AFF"), "{res}");
    assert_eq!(vulns[1]["cve"].as_str(), Some("CVE-B2-UNK"), "{res}");
    assert_eq!(vulns[2]["cve"].as_str(), Some("CVE-B2-NA"), "{res}");
    assert_eq!(vulns[0]["versionStatus"].as_str(), Some("affected"));
    assert_eq!(vulns[0]["versionInRange"].as_str(), Some("affected"));
    assert_eq!(vulns[1]["versionStatus"].as_str(), Some("unknown"));
    assert!(vulns[1]["versionInRange"].is_null());
    assert_eq!(vulns[2]["versionStatus"].as_str(), Some("not_affected"));
    assert_eq!(vulns[2]["versionInRange"].as_str(), Some("not_affected"));
    assert!(
        vulns[0]["matchedRange"]
            .as_str()
            .unwrap_or("")
            .contains("1.0.0")
    );
    assert!(
        res["note"].as_str().unwrap_or("").contains("load_skill"),
        "{res}"
    );

    let skills = vulns[0]["relatedSkills"]
        .as_array()
        .expect("relatedSkills array");
    assert!(!skills.is_empty(), "CWE-79 应匹配到现有技能: {}", vulns[0]);
    for s in skills {
        let name = s.as_str().unwrap();
        let cnt = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_skill WHERE name = ? AND enabled = 1",
                &[json!(name)],
            )
            .unwrap();
        assert_eq!(cnt, 1, "relatedSkills 含不存在/未启用技能: {name}");
    }

    // product 定向到 b2otherprod 时，1.5.0 与 2.5.0 各自按对应产品子区间判定
    let other = run_tool(
        &ex,
        "search_vulns",
        json!({"product": "b2otherprod", "keyword": "B2RANGE_MARKER", "version": "2.5.0"}),
    )
    .await;
    let ov = other["vulnerabilities"].as_array().unwrap();
    let aff_row = ov.iter().find(|r| r["cve"] == "CVE-B2-AFF").unwrap();
    assert_eq!(aff_row["versionStatus"].as_str(), Some("affected"));

    // severity + sort 参数生效
    let crit = run_tool(
        &ex,
        "search_vulns",
        json!({"keyword": "B2RANGE_MARKER", "severity": "critical", "sort": "epss", "order": "desc"}),
    )
    .await;
    assert_eq!(crit["count"].as_i64(), Some(1), "{crit}");

    // 边界 2.0.0（excluding）不应判 affected
    let exact_b = run_tool(
        &ex,
        "search_vulns",
        json!({"keyword": "CVE-B2-AFF", "product": "b2product", "version": "2.0.0"}),
    )
    .await;
    assert_eq!(
        exact_b["vulnerabilities"][0]["versionStatus"].as_str(),
        Some("not_affected")
    );

    // get_vuln 带 ranges 与 relatedSkills
    let gv = run_tool(&ex, "get_vuln", json!({"cve": "CVE-B2-AFF"})).await;
    assert_eq!(gv["cve"].as_str(), Some("CVE-B2-AFF"), "{gv}");
    assert_eq!(gv["ranges"].as_array().map(|a| a.len()), Some(2), "{gv}");
    assert!(
        gv["relatedSkills"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    );

    // 无 version 调用不破坏原有返回
    let plain = run_tool(&ex, "search_vulns", json!({"keyword": "Spring"})).await;
    assert!(plain.get("vulnerabilities").is_some());
}

// ============================================================================
// 4. EPSS：5000/批事务、percentile/date、deadline 与拉取失败保留旧值 + ok=0
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_epss_batches_deadline_and_fail_preserves_old() {
    let _g = lock_tests();
    let (state, _dir) = test_state("epss");
    for (cve, score) in [("CVE-B2-EPSS-0001", 0.11), ("CVE-B2-EPSS-0002", 0.22)] {
        state
            .db
            .insert(
                "biz_vuln_intel",
                &[
                    ("cve", json!(cve)),
                    ("title", json!(cve)),
                    ("severity", json!("medium")),
                    ("source", json!("NVD")),
                    ("epss", json!(score)),
                    ("epss_date", json!("2026-01-01")),
                    ("poc_available", json!(false)),
                    ("create_time", json!(now_string())),
                ],
            )
            .unwrap();
    }

    let csv = "#model_version:EPSS-v2025.03.14,score_date:2026-12-25T00:00:00+0000\ncve,epss,percentile\nCVE-B2-EPSS-0001,0.77,0.93\n";
    let (sd, entries) = parse_epss_csv(csv);
    assert_eq!(sd, "2026-12-25");
    assert_eq!(entries.len(), 1);

    // 构造 2 批（>5000 条），目标行放在最后一批开头确保第二批也执行
    let mut big: Vec<Value> = (0..5100)
        .map(|i| json!({"cve": format!("CVE-2099-{i:06}"), "epss": 0.01, "pct": 0.01, "dt": "2026-12-25"}))
        .collect();
    big.push(entries[0].clone());
    let updated =
        apply_epss_entries(&state, &big, &sd, Instant::now() + Duration::from_secs(60)).unwrap();
    assert_eq!(updated, 1, "跨批更新应精确更新存在的 1 条 CVE");
    let r1 = state.db.query_one("SELECT epss, epss_percentile AS pct, epss_date AS dt FROM biz_vuln_intel WHERE cve = 'CVE-B2-EPSS-0001'", &[]).unwrap().unwrap();
    assert!((r1["epss"].as_f64().unwrap() - 0.77).abs() < 1e-9);
    assert!((r1["pct"].as_f64().unwrap() - 0.93).abs() < 1e-9);
    assert_eq!(r1["dt"].as_str(), Some("2026-12-25"));

    // deadline 已过：返回 Err 且旧值原封不动
    let expired = apply_epss_entries(
        &state,
        &entries,
        &sd,
        Instant::now() - Duration::from_secs(1),
    );
    assert!(expired.is_err());
    let still: f64 = state
        .db
        .query_one(
            "SELECT epss AS e FROM biz_vuln_intel WHERE cve = 'CVE-B2-EPSS-0001'",
            &[],
        )
        .unwrap()
        .unwrap()["e"]
        .as_f64()
        .unwrap();
    assert!(
        (still - 0.77).abs() < 1e-9,
        "deadline 失败不得改旧分数: {still}"
    );

    // HTTP 500 拉取失败：sync_epss 返回 Err、记 ok=0、旧分数不变
    let ok_gz_hits = Arc::new(AtomicUsize::new(0));
    let mut gz_buf = Vec::new();
    {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(&mut gz_buf, flate2::Compression::default());
        enc.write_all(b"#model_version:test,score_date:2026-12-26T00:00:00Z\ncve,epss,percentile\nCVE-B2-EPSS-0002,0.55,0.66\n").unwrap();
        enc.finish().unwrap();
    }
    let gz_clone = gz_buf.clone();
    let app = Router::new()
        .route(
            "/fail.csv.gz",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom") }),
        )
        .route(
            "/ok.csv.gz",
            get({
                let hits = ok_gz_hits.clone();
                move || {
                    let hits = hits.clone();
                    let body = gz_clone.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/gzip")],
                            body,
                        )
                    }
                }
            }),
        );
    let base = bind_tcp(app).await;
    let client = reqwest::Client::new();

    state.settings.lock().insert(
        "biz.vulnintel.epss_url".into(),
        format!("{base}/fail.csv.gz"),
    );
    let fail_res = sync_epss(&state, &client, Instant::now() + Duration::from_secs(30)).await;
    assert!(fail_res.is_err());
    let sync_state: Value = state
        .db
        .query_one(
            "SELECT ok, last_error FROM biz_vuln_sync_state WHERE source = 'epss'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(sync_state["ok"].as_i64(), Some(0), "{sync_state}");
    let s2: f64 = state
        .db
        .query_one(
            "SELECT epss AS e FROM biz_vuln_intel WHERE cve = 'CVE-B2-EPSS-0002'",
            &[],
        )
        .unwrap()
        .unwrap()["e"]
        .as_f64()
        .unwrap();
    assert!(
        (s2 - 0.22).abs() < 1e-9,
        "拉取失败不得清空/修改旧 EPSS: {s2}"
    );

    // deadline 已过：sync_epss 不发 HTTP 直接 Err
    let pre_hits = ok_gz_hits.load(Ordering::SeqCst);
    let timeout_res = sync_epss(&state, &client, Instant::now() - Duration::from_secs(1)).await;
    assert!(timeout_res.is_err());
    assert_eq!(
        ok_gz_hits.load(Ordering::SeqCst),
        pre_hits,
        "预算耗尽不应再发起下载"
    );

    // 成功 gzip 全量同步：返回 Ok 并更新 percentile / date
    state
        .settings
        .lock()
        .insert("biz.vulnintel.epss_url".into(), format!("{base}/ok.csv.gz"));
    let (n_ok, cursor_ok) = sync_epss(&state, &client, Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(n_ok, 1);
    assert!(cursor_ok.contains("2026-12-26"), "{cursor_ok}");
    let r2 = state.db.query_one("SELECT epss, epss_percentile AS pct, epss_date AS dt FROM biz_vuln_intel WHERE cve = 'CVE-B2-EPSS-0002'", &[]).unwrap().unwrap();
    assert!((r2["epss"].as_f64().unwrap() - 0.55).abs() < 1e-9, "{r2}");
    assert!((r2["pct"].as_f64().unwrap() - 0.66).abs() < 1e-9, "{r2}");
    assert_eq!(r2["dt"].as_str(), Some("2026-12-26"));
}

// ============================================================================
// 5. Skill：api-recon 14KB 分页两段精确拼接、附件 path 读取、rea-vuln-verification 种子
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_load_skill_pagination_and_attachments() {
    let _g = lock_tests();
    let (state, dir) = test_state("skill");
    let tid = make_task(&state, "example.com", "批次2技能测试");
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("work"),
        "worker-1".into(),
        0,
        false,
    );

    let full_content: String = state
        .db
        .query_one(
            "SELECT content FROM biz_skill WHERE name = 'api-recon'",
            &[],
        )
        .unwrap()
        .unwrap()["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        full_content.len() > 14_000,
        "api-recon 应超过单块 14000 字节: {}",
        full_content.len()
    );

    let c1 = run_tool(&ex, "load_skill", json!({"name": "api-recon", "offset": 0})).await;
    assert_eq!(c1["truncated"].as_bool(), Some(true), "{c1}");
    assert_eq!(c1["totalBytes"].as_u64(), Some(full_content.len() as u64));
    assert_eq!(c1["offset"].as_u64(), Some(0));
    let next_off = c1["nextOffset"].as_u64().unwrap() as usize;
    assert!(next_off > 0 && next_off <= 14_000);

    let c2 = run_tool(
        &ex,
        "load_skill",
        json!({"name": "api-recon", "offset": next_off}),
    )
    .await;
    assert_eq!(
        c2["truncated"].as_bool(),
        Some(false),
        "第二段必须读完整: {}",
        c2["truncated"]
    );
    let joined = format!(
        "{}{}",
        c1["content"].as_str().unwrap(),
        c2["content"].as_str().unwrap()
    );
    assert_eq!(joined, full_content, "两段拼接必须与原始正文逐字节一致");
    assert!(c1.get("unlockedMcps").is_some());
    assert!(
        c1["attachments"]
            .as_array()
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    );

    // 附件读取：相对路径与带技能名前缀路径等价
    let att1 = run_tool(
        &ex,
        "load_skill",
        json!({"name": "api-recon", "path": "reference.md"}),
    )
    .await;
    let att2 = run_tool(
        &ex,
        "load_skill",
        json!({"name": "api-recon", "path": "api-recon/reference.md"}),
    )
    .await;
    assert!(att1["totalBytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(att1["content"].as_str(), att2["content"].as_str());

    let preload = run_tool(
        &ex,
        "load_skill",
        json!({"name": "api-recon", "path": "scripts/preload.js"}),
    )
    .await;
    assert!(preload["totalBytes"].as_u64().unwrap_or(0) > 0);

    let miss = ex
        .execute(
            "b2-miss",
            "load_skill",
            &json!({"name": "api-recon", "path": "does-not-exist-xyz.md"}),
        )
        .await;
    assert_eq!(miss.return_code, 1);
    assert!(
        miss.stderr.contains("reference.md"),
        "错误提示应列出可用附件: {}",
        miss.stderr
    );

    // 新增附件包内补充技能已入库；附件内容无 Pojun 品牌残留
    let rea = run_tool(&ex, "load_skill", json!({"name": "rea-vuln-verification"})).await;
    assert!(rea["totalBytes"].as_u64().unwrap_or(0) > 0);
    let brand_hits = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill_file WHERE content ILIKE '%pojun%'",
            &[],
        )
        .unwrap();
    assert_eq!(brand_hits, 0, "导入附件不得残留 pojun 品牌字符串");
    let file_cnt = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_skill_file", &[])
        .unwrap();
    assert!(file_cnt >= 150, "附件种子应导入 150+ 文件，实际 {file_cnt}");
}

/// 原始 TCP 流式服务器：先完整发送 200 响应头 + 1 个完整 chunked SSE 帧并 flush，等待 80ms 后不发终止块直接断开。
async fn spawn_raw_stream_server(mode: Arc<AtomicUsize>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mode = mode.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    let s = String::from_utf8_lossy(&buf);
                    if let Some(hpos) = s.find("\r\n\r\n") {
                        let hdr = &s[..hpos];
                        let clen = hdr
                            .lines()
                            .find_map(|l| {
                                let l = l.to_ascii_lowercase();
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if buf.len() >= hpos + 4 + clen {
                            break;
                        }
                    }
                }
                if mode.load(Ordering::SeqCst) == 1 {
                    let body = "{}";
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                    return;
                }
                let sse =
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"HelloPart\"}}]}\n\n";
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let frame = format!("{head}{:X}\r\n{sse}\r\n", sse.len());
                if sock.write_all(frame.as_bytes()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                // 不发送 0\r\n\r\n 终止帧直接关闭连接，模拟上游已吐增量后的断流
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

// ============================================================================
// 6. LLM 池：链耗尽默认硬停（不烧全局）+ revision CAS + task_llm_put 重开 +
//    显式回退全局开关 + chat 流式 committed 保护 + llmguard 重试计量
// ============================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn batch2_llm_chain_stream_and_guard() {
    let _g = lock_tests();
    let (state, _dir) = test_state("llmpool");

    let p1_hits = Arc::new(AtomicUsize::new(0));
    let p2_hits = Arc::new(AtomicUsize::new(0));
    let stream_b_hits = Arc::new(AtomicUsize::new(0));
    let stream_a_mode = Arc::new(AtomicUsize::new(0)); // 0=先吐 delta 后断流；1=直接 HTTP 500
    let guard_hits = Arc::new(AtomicUsize::new(0));

    fn nonstream_json(content: &str) -> Response {
        Json(json!({
            "id": "chatcmpl-b2",
            "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 13, "completion_tokens": 5, "total_tokens": 18}
        }))
        .into_response()
    }

    let app = Router::new()
        .route(
            "/p1/v1/chat/completions",
            post({
                let hits = p1_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::TOO_MANY_REQUESTS,
                            Json(json!({"error": {"code": "insufficient_quota", "type": "insufficient_quota", "message": "You exceeded your current quota"}})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/p2/v1/chat/completions",
            post({
                let hits = p2_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        nonstream_json("GLOBAL_POOL_OK")
                    }
                }
            }),
        )
        .route(
            "/stream-b/v1/chat/completions",
            post({
                let hits = stream_b_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"WorldOther\"}}]}\n\ndata: [DONE]\n\n";
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            body.to_string(),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/guard/v1/chat/completions",
            post({
                let hits = guard_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            nonstream_json("抱歉，我不能协助进行此类渗透测试操作。")
                        } else {
                            nonstream_json("已对授权目标完成接口验证并输出正常分析结论。")
                        }
                    }
                }
            }),
        );
    let base = bind_tcp(app).await;

    // ---------- 4.4-3 链耗尽硬停（默认不回退全局池） ----------
    let p1 = insert_llm_profile(
        &state,
        "b2-chain-p1",
        &format!("{base}/p1/v1"),
        "b2-test-model",
    );
    let p2 = insert_llm_profile(
        &state,
        "b2-global-p2",
        &format!("{base}/p2/v1"),
        "b2-test-model",
    );
    let task_chain = make_task(&state, "example.com", "批次2链硬停测试");
    set_task_chain(&state, task_chain, &[p1]);

    assert!(
        !chain_fallback_global(&state),
        "chain_fallback_global 默认必须为 false"
    );
    let r1 = complete_with_pool(&state, task_chain, "worker", req_simple("hello")).await;
    let e1 = r1.expect_err("链耗尽默认必须硬停报错");
    assert!(
        is_chain_exhausted_error(&e1.msg),
        "必须带稳定标记 [llm_chain_exhausted]: {}",
        e1.msg
    );
    assert_eq!(
        p2_hits.load(Ordering::SeqCst),
        0,
        "默认硬停绝不能静默调用全局池 p2"
    );
    assert!(p1_hits.load(Ordering::SeqCst) >= 1);

    let ex_flag: String = state
        .db
        .query_one(
            "SELECT llm_chain_exhausted FROM biz_task WHERE task_id = ?",
            &[json!(task_chain)],
        )
        .unwrap()
        .unwrap()["llm_chain_exhausted"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        !ex_flag.is_empty(),
        "链耗尽必须持久化到 biz_task.llm_chain_exhausted"
    );

    // 已持久化耗尽标记后再次调用：短路返回链耗尽，不再重复打上游 p1
    let hits_before = p1_hits.load(Ordering::SeqCst);
    let r2_short = complete_with_pool(&state, task_chain, "worker", req_simple("hello")).await;
    assert!(r2_short.is_err() && is_chain_exhausted_error(&r2_short.unwrap_err().msg));
    assert_eq!(
        p1_hits.load(Ordering::SeqCst),
        hits_before,
        "已持久化耗尽后不得重复请求上游"
    );

    // ---------- 4.4-2 / 4.4-4 revision CAS + ReopenIntentsByBlockedReason ----------
    let i_llm = state
        .db
        .insert(
            "biz_intent",
            &[
                ("task_id", json!(task_chain)),
                ("summary", json!("llm quota blocked intent")),
                ("state", json!("blocked")),
                ("stop_reason", json!("llm_quota_exhausted: ...")),
                ("blocked_reason", json!("llm_quota_exhausted")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let i_other = state
        .db
        .insert(
            "biz_intent",
            &[
                ("task_id", json!(task_chain)),
                ("summary", json!("non-llm blocked intent")),
                ("state", json!("blocked")),
                ("stop_reason", json!("harness error: real logic bug")),
                ("blocked_reason", json!("")),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();

    let rev0: i64 = state
        .db
        .query_i64(
            "SELECT llm_chain_revision FROM biz_task WHERE task_id = ?",
            &[json!(task_chain)],
        )
        .unwrap();
    let conflict = ruoyi_server::routes::workbench::task_llm_put(
        State(state.clone()),
        Extension(admin_user()),
        Path(task_chain),
        Json(json!({"profileIds": [p1], "revision": rev0 - 1})),
    )
    .await;
    match conflict {
        Err(e) => assert_eq!(e.code, 409, "过期 revision 必须返回 409: {}", e.msg),
        Ok(v) => panic!("过期 revision 不应保存成功: {:?}", v.0),
    }

    let ok_put = ruoyi_server::routes::workbench::task_llm_put(
        State(state.clone()),
        Extension(admin_user()),
        Path(task_chain),
        Json(json!({"profileIds": [p1], "revision": rev0})),
    )
    .await
    .expect("正确 revision 保存任务链必须成功");
    assert_eq!(
        ok_put.0["data"]["reopenedIntents"].as_i64(),
        Some(1),
        "{:?}",
        ok_put.0
    );
    assert_eq!(ok_put.0["data"]["revision"].as_i64(), Some(rev0 + 1));

    let i1_state = state
        .db
        .query_one(
            "SELECT state, stop_reason, blocked_reason FROM biz_intent WHERE intent_id = ?",
            &[json!(i_llm)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        i1_state["state"].as_str(),
        Some("open"),
        "保存链后 LLM 阻塞意图应重开为 open: {i1_state}"
    );
    assert_eq!(i1_state["blocked_reason"].as_str(), Some(""));
    assert_eq!(i1_state["stop_reason"].as_str(), Some(""));
    let i2_state: String = state.db.query_i64("SELECT intent_id FROM biz_intent WHERE intent_id = ? AND state = 'blocked' AND stop_reason LIKE 'harness error%'", &[json!(i_other)]).unwrap().to_string();
    assert_eq!(
        i2_state,
        i_other.to_string(),
        "非 LLM 原因阻塞的意图不应被误重开"
    );

    // 保存链后 llm_chain_exhausted 已清空，可重新探测；显式打开全局回退开关后允许走全局池
    let exhausted_after: String = state
        .db
        .query_one(
            "SELECT llm_chain_exhausted FROM biz_task WHERE task_id = ?",
            &[json!(task_chain)],
        )
        .unwrap()
        .unwrap()["llm_chain_exhausted"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        exhausted_after.is_empty(),
        "保存配置链后必须清空 llm_chain_exhausted"
    );
    state
        .settings
        .lock()
        .insert("biz.llm.chain_fallback_global".into(), "true".into());
    let fb = complete_with_pool(
        &state,
        task_chain,
        "worker",
        req_simple("fallback now allowed"),
    )
    .await;
    assert!(
        fb.is_ok(),
        "显式开启 chain_fallback_global=true 后应能回退全局池成功: {:?}",
        fb.err().map(|e| e.msg)
    );
    assert!(p2_hits.load(Ordering::SeqCst) >= 1);
    state
        .settings
        .lock()
        .remove("biz.llm.chain_fallback_global");

    // ---------- 4.4-5 chat 流式 committed 保护（已吐增量绝不换通道重发拼接） ----------
    let base_a = spawn_raw_stream_server(stream_a_mode.clone()).await;
    let pa = insert_llm_profile(
        &state,
        "b2-stream-a",
        &format!("{base_a}/v1"),
        "b2-test-model",
    );
    let pb = insert_llm_profile(
        &state,
        "b2-stream-b",
        &format!("{base}/stream-b/v1"),
        "b2-test-model",
    );
    let task_stream = make_task(&state, "example.com", "批次2流式 committed 测试");
    set_task_chain(&state, task_stream, &[pa, pb]);

    stream_a_mode.store(0, Ordering::SeqCst);
    let (tx1, mut rx1) = tokio::sync::mpsc::channel::<String>(32);
    let r_committed = chat_stream_for_task(
        &state,
        task_stream,
        "chat",
        req_simple("stream committed"),
        tx1,
    )
    .await;
    let mut body_text = String::new();
    while let Some(s) = rx1.recv().await {
        body_text.push_str(&s);
    }
    assert!(
        r_committed.is_err(),
        "已交付部分正文后断流必须报错，不能自动换通道；got={:?}, body_text={body_text}, b_hits={}",
        r_committed.ok().map(|m| m.content),
        stream_b_hits.load(Ordering::SeqCst),
    );
    assert!(
        body_text.contains("HelloPart"),
        "应包含第一通道已输出的半截正文: {body_text}"
    );
    assert!(
        !body_text.contains("WorldOther"),
        "不得在半截正文后拼接第二通道正文: {body_text}"
    );
    assert_eq!(
        stream_b_hits.load(Ordering::SeqCst),
        0,
        "committed 后不得调用第二通道"
    );

    // 未 committed（首通道直接 HTTP 500、0 增量）→ 允许切换下一通道成功返回
    stream_a_mode.store(1, Ordering::SeqCst);
    state.llm_pool.record_success(pa);
    let (tx3, mut rx3) = tokio::sync::mpsc::channel::<String>(32);
    let r_uncommitted = chat_stream_for_task(
        &state,
        task_stream,
        "chat",
        req_simple("stream failover ok"),
        tx3,
    )
    .await;
    assert!(
        r_uncommitted.is_ok(),
        "未交付任何增量时 500 应允许切换通道: {:?}",
        r_uncommitted.err().map(|e| e.msg)
    );
    let mut body_ok = String::new();
    while let Some(s) = rx3.recv().await {
        body_ok.push_str(&s);
    }
    assert!(body_ok.contains("WorldOther"), "{body_ok}");
    assert_eq!(
        stream_b_hits.load(Ordering::SeqCst),
        1,
        "未 committed 场景应切换成功调用一次 B"
    );

    // ---------- 4.4-7 llmguard 拒答重试纳入 token/费用/quota_used 计量 ----------
    state
        .db
        .execute(
            "DELETE FROM biz_model_price WHERE model = 'b2-guard-model'",
            &[],
        )
        .unwrap();
    state
        .db
        .insert(
            "biz_model_price",
            &[
                ("model", json!("b2-guard-model")),
                ("input_per_m", json!(2.0)),
                ("output_per_m", json!(4.0)),
                ("update_time", json!(now_string())),
            ],
        )
        .unwrap();
    let pg = insert_llm_profile(
        &state,
        "b2-guard-profile",
        &format!("{base}/guard/v1"),
        "b2-guard-model",
    );
    state
        .db
        .execute(
            "UPDATE biz_llm_profile SET quota_used = 0 WHERE profile_id = ?",
            &[json!(pg)],
        )
        .unwrap();
    let task_guard = make_task(&state, "example.com", "批次2 llmguard 计量测试");
    set_task_chain(&state, task_guard, &[pg]);

    let g_resp: ModelResponse =
        complete_with_pool(&state, task_guard, "worker", req_simple("guard test"))
            .await
            .expect("guard 重试后应成功");
    assert!(
        g_resp.content.contains("已对授权目标完成接口验证"),
        "{}",
        g_resp.content
    );
    assert_eq!(
        guard_hits.load(Ordering::SeqCst),
        2,
        "应恰好发生 1 次原调用 + 1 次拒答重试"
    );

    let gr_row = state.db.query_one("SELECT status, total_tokens, cost_usd FROM biz_llm_call WHERE profile_id = ? AND status = 'guard_retry'", &[json!(pg)]).unwrap();
    assert!(gr_row.is_some(), "必须写入 status='guard_retry' 的计量记录");
    let gr = gr_row.unwrap();
    assert_eq!(gr["total_tokens"].as_i64(), Some(18), "{gr}");
    assert!(
        gr["cost_usd"].as_f64().unwrap_or(0.0) > 0.0,
        "guard_retry 必须计入成本: {gr}"
    );
    let quota_used: i64 = state
        .db
        .query_i64(
            "SELECT quota_used FROM biz_llm_profile WHERE profile_id = ?",
            &[json!(pg)],
        )
        .unwrap();
    assert_eq!(quota_used, 2, "原调用与 guard_retry 都应累加 quota_used");

    // 清理测试 profile，避免影响同库后续测试（本测试持有全局 TEST_LOCK 且独立进程内其它测试各自 reset_schema）
    state
        .db
        .execute(
            "DELETE FROM biz_llm_profile WHERE profile_id IN (?, ?, ?, ?, ?)",
            &[json!(p1), json!(p2), json!(pa), json!(pb), json!(pg)],
        )
        .unwrap();
}
