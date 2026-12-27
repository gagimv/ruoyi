//! Decepticon 移植批次 1 专项回归：
//! - 328 个技能 frontmatter 元数据回填与 16 个参考附件入库、按名/路径读取及磁盘同步；
//! - skill_audit 元数据列、load_skill 按 subdomain / mitre_id 过滤、能力契约返回与正文 totalBytes 不变；
//! - 官方 CVSS 3.1 工具与 report_finding 向量等级一致性强制校验、报告质量检查；
//! - ADCS / IAM / S3 / user-data / tfstate / K8s / binary 离线分析工具与目录穿越拒绝；
//! - search_tools 跨 MCP 工具检索与 HTTP 技能接口元数据返回。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_core::time::now_string;
use ruoyi_harness::ToolExecutor;
use ruoyi_server::agent_tools::{AgentToolExecutor, domain_tool_specs};
use ruoyi_server::build_router;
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
        "ruoyi-dcb1-{tag}-{}",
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
        data_enc_key: format!("dcb1-test-master-key-{tag}-0123456789abcdef"),
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

fn make_task(state: &AppState, target: &str) -> i64 {
    state
        .db
        .create_task(
            &ruoyi_domain::Task {
                task_name: format!("b1-{target}"),
                target: target.into(),
                goal: "batch1".into(),
                status: "running".into(),
                mode: "mock".into(),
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
    let r = ex.execute("b1-call", tool, &args).await;
    assert_eq!(
        r.return_code, 0,
        "tool {tool} failed: stdout={} stderr={}",
        r.stdout, r.stderr
    );
    parse_json_loose(&r.stdout)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_skill_meta_backfilled_attachments_seeded_and_loadable() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("skillmeta");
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

    let dc_count: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE source_path <> ''",
            &[],
        )
        .unwrap();
    assert_eq!(dc_count, 328, "应有 328 个来源路径已回填的 Decepticon 技能");
    // 连续重复 seed_all 幂等验证：source_path 技能总数与技能表总行数都不得翻倍
    let total_before: i64 = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_skill", &[])
        .unwrap();
    seed_all(&state.db).unwrap();
    let dc_after: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE source_path <> ''",
            &[],
        )
        .unwrap();
    let total_after: i64 = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_skill", &[])
        .unwrap();
    assert_eq!(dc_after, 328);
    assert_eq!(
        total_after, total_before,
        "重复 seed_all 不得重复插入技能行"
    );
    // 原有内置同名技能 waf-bypass 未被覆盖，Decepticon 同名技能以 waf-bypass-dc 补齐
    let dc_wb = state
        .db
        .query_one(
            "SELECT name FROM biz_skill WHERE source_path = 'standard/exploit/web/waf-bypass/SKILL.md'",
            &[],
        )
        .unwrap()
        .unwrap();
    assert_eq!(dc_wb["name"], "waf-bypass-dc");

    let missing_meta: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE source_path <> '' AND (subdomain = '' OR when_to_use = '' OR content_sha256 = '')",
            &[],
        )
        .unwrap();
    assert_eq!(
        missing_meta, 0,
        "回填技能不得缺 subdomain/when_to_use/content_sha256"
    );

    let meta_seed_count = ruoyi_domain::skill_audit::decepticon_skill_meta_seed().len();
    assert_eq!(meta_seed_count, 328);

    // 附件入库数量 = 16，且可在 load_skill 通过附件路径读到
    let dc_att: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_skill_file f JOIN biz_skill s ON s.name = f.skill_name WHERE s.source_path <> '' AND f.file_path <> 'SKILL.md'",
            &[],
        )
        .unwrap();
    assert_eq!(dc_att, 16, "应导入 16 个技能内附件");

    let att = run_ok(
        &ex,
        "load_skill",
        json!({"name": "defense-evasion", "path": "references/amsi-bypass-techniques.md"}),
    )
    .await;
    assert!(
        att["totalBytes"].as_u64().unwrap_or(0) > 1000,
        "amsi reference should be readable: {att}"
    );
    assert_eq!(att["path"], "references/amsi-bypass-techniques.md");

    // 别名 subdomain 过滤：reverser → reverse-engineering，能检索到逆向技能且遵守 enabled_skills 绑定语义
    let by_sub = run_ok(
        &ex,
        "load_skill",
        json!({"subdomain": "reverser", "query": "reverser"}),
    )
    .await;
    assert!(
        by_sub["matches"].as_array().unwrap().len() > 0,
        "alias subdomain filter should find matches"
    );

    // mitre_id 过滤：T1190 应有命中
    let by_mitre = run_ok(&ex, "load_skill", json!({"mitre_id": "T1190"})).await;
    let m_arr = by_mitre["matches"].as_array().unwrap();
    assert!(
        !m_arr.is_empty(),
        "mitre T1190 should match imported skills: {by_mitre}"
    );
    assert!(m_arr[0]["mitreAttack"].is_array());

    // 顶层含 capability_contract 的技能（如 web 目录导入名 web 或 ad）返回契约块且 totalBytes 仍等于正文长度
    let row_web = state
        .db
        .query_one(
            "SELECT name, content FROM biz_skill WHERE capability_contract <> '' LIMIT 1",
            &[],
        )
        .unwrap()
        .expect("at least one skill has capability_contract");
    let sname = row_web["name"].as_str().unwrap();
    let orig_len = row_web["content"].as_str().unwrap().len();
    let loaded = run_ok(&ex, "load_skill", json!({"name": sname})).await;
    assert_eq!(loaded["totalBytes"].as_u64(), Some(orig_len as u64));
    assert_eq!(loaded["content"].as_str().unwrap().len(), orig_len);
    assert!(loaded["capabilityContract"].is_object());
    assert!(
        loaded["capabilityContractText"]
            .as_str()
            .unwrap()
            .contains("阴性对照")
    );

    // 前端目录树同步附件落盘：直接调用 HTTP handler 或验证 ensure_skill_dir 效果（经 /business/skills 读取）
    let app = build_router(state.clone());
    let (_, login_v) = http_req(
        &app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username":"admin","password":"admin123"})),
    )
    .await;
    let token = login_v["token"].as_str().expect("login token").to_string();
    let (st, skills_v) = http_req(
        &app,
        Method::GET,
        "/business/skill/list",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(skills_v["code"], 200);
    let list = skills_v["data"].as_array().unwrap();
    let item = list
        .iter()
        .find(|s| s["name"] == sname)
        .expect("skill in list");
    assert!(item["subdomain"].is_string());
    assert!(item["mitreAttack"].is_array());

    // 用户自定义 frontmatter 技能：skill_add 解析并入库元数据
    let custom_md = "---\nname: custom-xyz-skill\ndescription: custom test skill\nmetadata:\n  subdomain: web-exploitation\n  when_to_use: custom trigger kw\n  mitre_attack:\n    - T1190\n---\n# Custom\nbody text\n";
    let (_, add_v) = http_req(&app, Method::POST, "/business/skill", Some(&token), Some(json!({
        "name": "custom-xyz-skill", "category": "custom", "description": "custom", "content": custom_md
    }))).await;
    assert_eq!(add_v["code"], 200, "skill_add failed: {add_v}");
    let crow = state.db.query_one("SELECT subdomain, when_to_use AS w, mitre_attack AS ma FROM biz_skill WHERE name = 'custom-xyz-skill'", &[]).unwrap().unwrap();
    assert_eq!(crow["subdomain"], "web-exploitation");
    assert_eq!(crow["w"], "custom trigger kw");
    assert_eq!(crow["ma"], "[\"T1190\"]");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_cvss_tool_report_finding_gate_and_quality_check() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("cvss");
    let tid = make_task(&state, "shop.example.com");
    std::fs::create_dir_all(dir.join("work")).unwrap();
    let ex = AgentToolExecutor::new(
        state.clone(),
        tid,
        dir.join("work"),
        "worker".into(),
        0,
        false,
    );

    let cs = run_ok(
        &ex,
        "cvss_score",
        json!({"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}),
    )
    .await;
    assert_eq!(cs["base_score"], 7.5);
    assert_eq!(cs["base_severity"], "High");
    assert_eq!(cs["severity"], "high");

    // 向量算 7.5 High 却传 critical → 拒绝且不落库
    let bad = ex.execute("f-bad", "report_finding", &json!({
        "title": "信息泄露读取敏感配置", "severity": "critical", "evidence_level": "L3",
        "asset": "shop.example.com", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "summary": "读取配置"
    })).await;
    assert_eq!(bad.return_code, 1);
    assert!(
        bad.stderr.contains("CVSS 等级不一致"),
        "stderr={}",
        bad.stderr
    );
    let cnt_bad: i64 = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_finding WHERE task_id = ?",
            &[json!(tid)],
        )
        .unwrap();
    assert_eq!(cnt_bad, 0);

    // 匹配 high + L3 + traffic 绑定证据后通过并持久化 cvss/cvss_vector
    let ok = run_ok(&ex, "report_finding", json!({
        "title": "读取内网敏感配置", "severity": "high", "evidence_level": "L3",
        "asset": "shop.example.com", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "summary": "SSRF 读取配置详情", "detail": "步骤...", "remediation": "限制访问"
    })).await;
    assert_eq!(ok["severity"], "high");
    assert_eq!(ok["cvss"], 7.5);
    let fid = ok["findingId"].as_i64().unwrap();
    let dbf = state
        .db
        .query_one(
            "SELECT cvss, cvss_vector AS v FROM biz_finding WHERE finding_id = ?",
            &[json!(fid)],
        )
        .unwrap()
        .unwrap();
    assert_eq!(dbf["cvss"].as_f64().unwrap(), 7.5);
    assert_eq!(
        dbf["v"].as_str().unwrap(),
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    );

    // 尚无证据引用时质量门禁应拒绝
    let q_no_ev = run_ok(
        &ex,
        "check_finding_quality",
        json!({"finding_id": fid, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}),
    )
    .await;
    assert_eq!(q_no_ev["valid"], false, "无证据引用应被质量门禁拦下");
    // 关联一条证据后正向通过
    let eid = state
        .db
        .insert(
            "biz_evidence",
            &[
                ("task_id", json!(tid)),
                ("finding_id", json!(fid)),
                ("kind", json!("note")),
                ("title", json!("SSRF 回显")),
                ("content", json!("internal metadata response")),
                ("create_time", json!(now_string())),
            ],
        )
        .unwrap();
    state
        .db
        .execute(
            "UPDATE biz_finding SET evidence_ids = ? WHERE finding_id = ?",
            &[json!(json!([eid]).to_string()), json!(fid)],
        )
        .unwrap();
    let q = run_ok(
        &ex,
        "check_finding_quality",
        json!({"finding_id": fid, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}),
    )
    .await;
    assert_eq!(q["valid"], true, "quality errors: {q}");

    let badq = run_ok(&ex, "check_finding_quality", json!({
        "title": "IDOR", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", "result_kind": "negative_result"
    })).await;
    assert_eq!(badq["valid"], false);

    // 技能内容 schema 校验工具
    let audit_bad = run_ok(&ex, "audit_skill_content", json!({
        "name": "bad1",
        "content": "---\nname: bad1\ndescription: x\nmetadata:\n  subdomain: not-a-domain\n  when_to_use: test\n---\nbody"
    })).await;
    assert_eq!(audit_bad["valid"], false);
    assert!(
        audit_bad["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["rule"] == "R-bad-subdomain")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn b1_offline_analyzer_tools_and_workdir_sandbox_boundary() {
    let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, dir) = fresh_state("offline");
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

    // 工具目录包含全部 10 个新工具
    let cat_names: Vec<String> = domain_tool_specs()
        .iter()
        .filter_map(|s| s["function"]["name"].as_str().map(str::to_string))
        .collect();
    for n in [
        "cvss_score",
        "check_finding_quality",
        "audit_skill_content",
        "adcs_analyze",
        "iam_policy_audit",
        "s3_buckets_from_text",
        "user_data_secrets",
        "tfstate_audit",
        "k8s_audit",
        "binary_identify",
    ] {
        assert!(
            cat_names.contains(&n.to_string()),
            "domain_tool_specs missing {n}"
        );
    }

    let adcs = run_ok(&ex, "adcs_analyze", json!({"certipy_json": json!({
        "Certificate Templates": {"V": {"Certificate Name Flag": ["ENROLLEE_SUPPLIES_SUBJECT"], "Extended Key Usage": ["Client Authentication"], "Enrollment Rights": ["Domain Users"]}}
    }).to_string()})).await;
    assert_eq!(adcs["ok"], true);
    assert_eq!(adcs["findings"][0]["esc"], "ESC1");

    let iam = run_ok(&ex, "iam_policy_audit", json!({"policy_json": r#"{"Statement":{"Effect":"Allow","Action":"iam:CreateAccessKey","Resource":"*"}}"#})).await;
    assert_eq!(iam["ok"], true);
    assert_eq!(iam["count"], 1);

    let s3 = run_ok(
        &ex,
        "s3_buckets_from_text",
        json!({"text": "bucket at s3://corp-logs-prod/2026/log.gz"}),
    )
    .await;
    assert_eq!(s3["buckets"][0], "corp-logs-prod");

    let tf = run_ok(&ex, "tfstate_audit", json!({"tfstate_json": json!({
        "version": 4, "resources": [{"mode":"managed","type":"aws_instance","name":"web","instances":[{"attributes":{"password":"supersecret99"}}]}]
    }).to_string()})).await;
    assert_eq!(tf["secrets_found"], 1);

    let k8s = run_ok(&ex, "k8s_audit", json!({"manifest": "kind: Pod\nmetadata:\n  name: p1\nspec:\n  hostPID: true\n  containers:\n    - name: c\n      securityContext:\n        privileged: true\n"})).await;
    assert_eq!(k8s["ok"], true);
    assert!(k8s["count"].as_i64().unwrap() >= 2);

    // binary_identify：写入最小 ELF64 到任务工作目录，支持 /workspace/... 容器路径读取
    let mut elf = vec![0u8; 0x100];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC → non-PIE
    elf[0x12..0x14].copy_from_slice(&0x3eu16.to_le_bytes());
    elf[0x18..0x20].copy_from_slice(&0x401000u64.to_le_bytes());
    std::fs::write(workdir.join("sample.bin"), &elf).unwrap();
    let bin = run_ok(
        &ex,
        "binary_identify",
        json!({"path": "/workspace/sample.bin"}),
    )
    .await;
    assert_eq!(bin["format"], "elf");
    assert_eq!(bin["architecture"], "x86_64");
    assert_eq!(bin["entryPoint"], "0x401000");
    assert_eq!(bin["pie"], false);

    // 跨任务目录穿越必须被拒绝（../ 指向任务目录外文件）
    std::fs::write(dir.join("outside_tf.json"), r#"{"version":4}"#).unwrap();
    let escape = ex
        .execute(
            "esc",
            "tfstate_audit",
            &json!({"path": "../outside_tf.json"}),
        )
        .await;
    assert_eq!(
        escape.return_code, 1,
        "directory traversal must be refused: {escape:?}"
    );

    // search_tools 能跨授权 MCP 服务搜到具体工具，且不污染领域 unlocked 工具集
    state.db.insert("biz_mcp_server", &[
        ("name", json!("ghidra-lab")), ("transport", json!("stdio")), ("enabled", json!(1)),
        ("tools", json!(json!([{"name": "ghidra_xref_query_unique", "description": "query cross references in decompiled binary", "inputSchema": {"type":"object"}}]).to_string())),
        ("visibility_agents", json!("[]")),
        ("create_time", json!(now_string())), ("update_time", json!(now_string())),
    ]).unwrap();
    ex.grants.unlock_mcps(["ghidra-lab".to_string()]);
    let st = run_ok(
        &ex,
        "search_tools",
        json!({"query": "ghidra_xref_query_unique cross references"}),
    )
    .await;
    let mt = st["mcpTools"].as_array().unwrap();
    assert!(
        mt.iter()
            .any(|t| t["server"] == "ghidra-lab" && t["tool"] == "ghidra_xref_query_unique"),
        "mcpTools={mt:?}"
    );
    assert!(
        !st["unlocked"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "ghidra_xref_query_unique")
    );
}
