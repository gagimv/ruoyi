//! HuggingFace 持久化 PG 集成测试：
//! 内置真实 HTTP 协议级模拟 HuggingFace 服务端（repos/create、LFS batch/PUT/verify、NDJSON commit、/resolve 下载），
//! 验证 <5G 单 .gguf 加密、>阈值分包压缩多 .gguf、公开仓库 private=false、仅提交密文无路径/明文泄露、
//! 跨 Runner（同 DB 新空 data_dir）自动回源恢复、本地为空绝不删远端、显式删除同步删远端、无 DB 行仅靠远端加密清单灾难恢复、
//! Token 落库加密、biz.hf.key_hex 兜底密钥跨实例、篡改对象拒绝落盘。
//! 仅连本地 `ruoyi_test`（`RUOYI_TEST_PG_DSN` 可覆盖），测试间通过 `TEST_LOCK` 串行。

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, Request as HttpRequest, StatusCode};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_server::build_router;
use ruoyi_server::hf_persist::HfConfig;
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MOCK_TOKEN: &str = "hf_unit_write_token_abc123xyz";

#[derive(Default)]
struct MockHfState {
    repo_created: bool,
    repo_private: bool,
    repos_create_payloads: Vec<Value>,
    lfs_blobs: HashMap<String, Vec<u8>>,
    repo_files: HashMap<String, Vec<u8>>,
    non_gguf_paths: Vec<String>,
    non_ndjson_commits: usize,
    inline_file_commits: usize,
    lfs_puts: usize,
    commits: usize,
    saw_basic_transfer: bool,
    deleted_paths: Vec<String>,
}

#[derive(Clone)]
struct MockShared {
    inner: Arc<Mutex<MockHfState>>,
    base_url: Arc<Mutex<String>>,
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn json_resp(status: StatusCode, v: Value) -> Response {
    (status, axum::Json(v)).into_response()
}

fn auth_ok(h: &HeaderMap) -> bool {
    h.get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s == format!("Bearer {MOCK_TOKEN}"))
        .unwrap_or(false)
}

async fn mock_hf_handler(State(ms): State<MockShared>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let body = match to_bytes(req.into_body(), 128 * 1024 * 1024).await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json!({"message": "body too large"}),
            );
        }
    };
    let base = ms.base_url.lock().unwrap().clone();

    if method == Method::GET && path == "/api/models" {
        return json_resp(StatusCode::OK, json!([]));
    }
    if method == Method::GET && path == "/api/whoami-v2" {
        if !auth_ok(&headers) {
            return json_resp(StatusCode::UNAUTHORIZED, json!({"error": "bad token"}));
        }
        return json_resp(
            StatusCode::OK,
            json!({"name": "hf-tester", "fullname": "Mock HF User"}),
        );
    }
    if method == Method::POST && path == "/api/repos/create" {
        if !auth_ok(&headers) {
            return json_resp(StatusCode::UNAUTHORIZED, json!({"error": "bad token"}));
        }
        let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
        let mut st = ms.inner.lock().unwrap();
        st.repo_created = true;
        st.repo_private = v["private"].as_bool().unwrap_or(true);
        st.repos_create_payloads.push(v.clone());
        return json_resp(
            StatusCode::OK,
            json!({"url": format!("{base}/datasets/{}", v["name"].as_str().unwrap_or("repo"))}),
        );
    }
    // 仓库信息：/api/datasets/<ns>/<name>
    if method == Method::GET
        && (path.starts_with("/api/datasets/")
            || path.starts_with("/api/models/")
            || path.starts_with("/api/spaces/"))
        && !path.contains("/resolve/")
        && path.matches('/').count() == 4
    {
        let st = ms.inner.lock().unwrap();
        if !st.repo_created {
            return json_resp(
                StatusCode::NOT_FOUND,
                json!({"error": "Repository Not Found"}),
            );
        }
        return json_resp(
            StatusCode::OK,
            json!({"private": st.repo_private, "sha": "mocksha123"}),
        );
    }
    if method == Method::POST && path.ends_with(".git/info/lfs/objects/batch") {
        if !auth_ok(&headers) {
            return json_resp(StatusCode::UNAUTHORIZED, json!({"error": "bad token"}));
        }
        let v: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
        let has_basic = v["transfers"]
            .as_array()
            .map(|a| a.iter().any(|x| x.as_str() == Some("basic")))
            .unwrap_or(false);
        let mut st = ms.inner.lock().unwrap();
        st.saw_basic_transfer = st.saw_basic_transfer || has_basic;
        let mut out_objs = Vec::new();
        for obj in v["objects"].as_array().cloned().unwrap_or_default() {
            let oid = obj["oid"].as_str().unwrap_or("").to_string();
            let size = obj["size"].as_u64().unwrap_or(0);
            if st.lfs_blobs.contains_key(&oid) {
                // 已存在 LFS 对象：不返回 actions，客户端直接秒传跳过
                out_objs.push(json!({ "oid": oid, "size": size }));
            } else {
                out_objs.push(json!({
                    "oid": oid,
                    "size": size,
                    "actions": {
                        "upload": { "href": format!("{base}/lfs-put/{oid}"), "header": { "Content-Type": "application/octet-stream" } },
                        "verify": { "href": format!("{base}/lfs-verify/{oid}"), "header": {} }
                    }
                }));
            }
        }
        return json_resp(StatusCode::OK, json!({ "objects": out_objs }));
    }
    if method == Method::PUT && path.starts_with("/lfs-put/") {
        // 模拟真实 AWS S3 预签名 PUT：拒绝 Transfer-Encoding: chunked（501 NotImplemented），并要求精确 Content-Length
        if headers.get("transfer-encoding").is_some() {
            return json_resp(
                StatusCode::NOT_IMPLEMENTED,
                json!({"Code": "NotImplemented", "Message": "A header you provided implies functionality that is not implemented", "Header": "Transfer-Encoding"}),
            );
        }
        let cl = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok());
        if cl != Some(body.len()) {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json!({"Code": "InvalidContentLength", "Message": format!("content-length {:?} != body {}", cl, body.len())}),
            );
        }
        let oid = path.trim_start_matches("/lfs-put/").to_string();
        let mut st = ms.inner.lock().unwrap();
        st.lfs_blobs.insert(oid, body);
        st.lfs_puts += 1;
        return StatusCode::OK.into_response();
    }
    if method == Method::POST && path.starts_with("/lfs-verify/") {
        return json_resp(StatusCode::OK, json!({"ok": true}));
    }
    if method == Method::POST && path.contains("/commit/") {
        if !auth_ok(&headers) {
            return json_resp(StatusCode::UNAUTHORIZED, json!({"error": "bad token"}));
        }
        let ct = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = String::from_utf8_lossy(&body).to_string();
        let mut lines_parsed: Vec<Value> = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let v: Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json!({"message": format!("invalid NDJSON line: {e}")}),
                    );
                }
            };
            lines_parsed.push(v);
        }
        let mut st = ms.inner.lock().unwrap();
        if !ct.contains("application/x-ndjson") {
            st.non_ndjson_commits += 1;
            return json_resp(
                StatusCode::BAD_REQUEST,
                json!({"message": "expected application/x-ndjson"}),
            );
        }
        let mut ops_add: Vec<(String, Vec<u8>)> = Vec::new();
        let mut ops_del: Vec<String> = Vec::new();
        for item in lines_parsed {
            match item["key"].as_str().unwrap_or("") {
                "header" => {}
                "lfsFile" => {
                    let p = item["value"]["path"].as_str().unwrap_or("").to_string();
                    let oid = item["value"]["oid"].as_str().unwrap_or("").to_string();
                    let size = item["value"]["size"].as_u64().unwrap_or(0);
                    if !p.ends_with(".gguf") {
                        st.non_gguf_paths.push(p.clone());
                    }
                    let Some(blob) = st.lfs_blobs.get(&oid).cloned() else {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            json!({"message": format!("LFS object {oid} not pre-uploaded")}),
                        );
                    };
                    if blob.len() as u64 != size {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            json!({"message": "LFS size mismatch"}),
                        );
                    }
                    ops_add.push((p, blob));
                }
                "deletedFile" => {
                    let p = item["value"]["path"].as_str().unwrap_or("").to_string();
                    ops_del.push(p);
                }
                "file" => {
                    st.inline_file_commits += 1;
                }
                other => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json!({"message": format!("unknown commit op {other}")}),
                    );
                }
            }
        }
        // 应用原子提交（模拟 git commit 全或无）
        st.commits += 1;
        for (p, blob) in ops_add {
            st.repo_files.insert(p, blob);
        }
        for p in ops_del {
            if st.repo_files.remove(&p).is_some() {
                st.deleted_paths.push(p);
            }
        }
        let oid = format!("commitoid{:04}", st.commits);
        return json_resp(
            StatusCode::OK,
            json!({"commitUrl": format!("{base}/commit/{oid}"), "commitOid": oid, "commitMessage": "test", "commitDescription": ""}),
        );
    }
    if method == Method::GET && path.contains("/resolve/") {
        let after = &path[path.find("/resolve/").unwrap() + "/resolve/".len()..];
        let Some((_rev, rest)) = after.split_once('/') else {
            return json_resp(StatusCode::NOT_FOUND, json!({}));
        };
        let repo_path = rest
            .split('/')
            .map(pct_decode)
            .collect::<Vec<_>>()
            .join("/");
        let st = ms.inner.lock().unwrap();
        if let Some(b) = st.repo_files.get(&repo_path) {
            return (
                StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
                b.clone(),
            )
                .into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    }
    json_resp(
        StatusCode::NOT_FOUND,
        json!({"error": format!("unhandled mock route {method} {path}")}),
    )
}

async fn start_mock_hf() -> (String, MockShared, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let shared = MockShared {
        inner: Arc::new(Mutex::new(MockHfState::default())),
        base_url: Arc::new(Mutex::new(base.clone())),
    };
    let app = Router::new()
        .fallback(mock_hf_handler)
        .with_state(shared.clone());
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, shared, h)
}

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn make_state(tag: &str, reset_db: bool, data_key: &str) -> (AppState, std::path::PathBuf) {
    assert!(
        test_dsn().contains("ruoyi_test"),
        "只允许连 ruoyi_test 测试库"
    );
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-hf-test-{tag}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = AppConfig {
        pg_dsn: test_dsn(),
        data_dir: dir.join("data"),
        captcha_enabled: false,
        allow_mock_execution: true,
        data_enc_key: data_key.into(),
        ..Default::default()
    };
    let db = Db::connect(&test_dsn()).expect("connect ruoyi_test");
    if reset_db {
        db.reset_schema().unwrap();
        seed_all(&db).unwrap();
        db.execute("UPDATE sys_config SET config_value = 'false' WHERE config_key = 'sys.account.captchaEnabled'", &[]).unwrap();
    }
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    (AppState::new(db, cfg), dir)
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let ct = if body.is_some() {
        Some("application/json")
    } else {
        None
    };
    let (st, bytes) = call_raw(
        app,
        method,
        uri,
        token,
        ct,
        body.map(|v| v.to_string().into_bytes()),
    )
    .await;
    let v = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).to_string()}));
    (st, v)
}

async fn call_raw(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    ct: Option<&str>,
    body: Option<Vec<u8>>,
) -> (StatusCode, Vec<u8>) {
    let mut b = HttpRequest::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("Authorization", format!("Bearer {t}"));
    }
    if let Some(c) = ct {
        b = b.header("Content-Type", c);
    }
    let req = b.body(Body::from(body.unwrap_or_default())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, bytes)
}

async fn login(app: &Router) -> String {
    let (_, v) = call(
        app,
        Method::POST,
        "/login",
        None,
        Some(json!({"username": "admin", "password": "admin123"})),
    )
    .await;
    v["token"]
        .as_str()
        .or_else(|| v["data"]["token"].as_str())
        .unwrap_or_else(|| panic!("login failed: {v}"))
        .to_string()
}

fn multipart(filename: &str, data: &[u8]) -> (String, Vec<u8>) {
    let boundary = "----RuoyiHfTestBoundary42";
    let mut body = Vec::new();
    body.extend_from_slice(format!("--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

async fn configure_hf(app: &Router, token: &str, base: &str, threshold: i64) -> Value {
    let (st, v) = call(
        app,
        Method::POST,
        "/business/hf-persist/config",
        Some(token),
        Some(json!({
            "enabled": true,
            "token": MOCK_TOKEN,
            "repoId": "mockuser/ruoyi-persist-public",
            "repoType": "dataset",
            "endpoint": base,
            "prefix": "ruoyi-persist",
            "splitThresholdBytes": threshold
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "save_config http failed: {v}");
    assert_eq!(v["code"], json!(200), "save_config body failed: {v}");
    v
}

fn disable_auto_scan(state: &AppState) {
    state
        .settings
        .lock()
        .insert("biz.hf.auto_scan".into(), "false".into());
    state
        .db
        .execute(
            "INSERT INTO sys_config (config_name, config_key, config_value, config_type, create_by, create_time) VALUES ('HF 自动扫描', 'biz.hf.auto_scan', 'false', 'N', 'test', '2026-01-01 00:00:00') ON CONFLICT (config_key) DO UPDATE SET config_value = 'false'",
            &[],
        )
        .unwrap();
}

#[tokio::test]
async fn h1_small_and_large_persist_and_cross_runner_hydration_and_deletion() {
    let _g = TEST_LOCK.lock().await;
    let (state1, dir1) = make_state("h1a", true, "hf-h1-shared-data-key-0123456789abcdef");
    disable_auto_scan(&state1);
    let app1 = build_router(state1.clone());
    let tok1 = login(&app1).await;

    let (mock_base, mock, mock_task) = start_mock_hf().await;
    let _ = configure_hf(&app1, &tok1, &mock_base, 262_144).await;
    disable_auto_scan(&state1); // save_config 后重申，保持后台不自动跑

    // 创建 Web 测试任务（非内网，避免与内网权限硬闸交叉）
    let (_, tv) = call(&app1, Method::POST, "/business/task", Some(&tok1), Some(json!({
        "taskName": "HF-PERSIST-H1", "goal": "验证 HF 持久化", "target": "hf-test.example.com", "category": "Web 渗透"
    }))).await;
    assert_eq!(tv["code"], json!(200), "create task failed: {tv}");
    let tid = tv["data"]["taskId"].as_i64().unwrap_or(0);
    assert!(tid > 0);

    // 1. 过程文件（小文件 < 阈值 -> 单 .gguf）
    let proc_marker = b"PROC_SECRET_MARKER_7a6b5c_UNIQUE";
    let mut proc_data = Vec::new();
    for _ in 0..2500 {
        proc_data.extend_from_slice(proc_marker);
        proc_data.extend_from_slice(b"\n");
    }
    let proc_rel = format!("tasks/{tid}/loot/evidence_notes.txt");
    let proc_abs = state1.config.data_dir.join(&proc_rel);
    std::fs::create_dir_all(proc_abs.parent().unwrap()).unwrap();
    std::fs::write(&proc_abs, &proc_data).unwrap();

    // 2. 任务上传附件（700KB >= 阈值 256KB -> 分包压缩加密为多个 .gguf）
    let up_marker = b"UPLOAD_SECRET_MARKER_9z8y7x_UNIQUE";
    let mut up_data = Vec::new();
    let mut seed = 0x12345678u32;
    while up_data.len() < 700 * 1024 {
        for _ in 0..32 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            up_data.push((seed >> 24) as u8);
        }
        up_data.extend_from_slice(up_marker);
    }
    let up_rel = format!("tasks/{tid}/uploads/big_payload.bin");
    let up_abs = state1.config.data_dir.join(&up_rel);
    std::fs::create_dir_all(up_abs.parent().unwrap()).unwrap();
    std::fs::write(&up_abs, &up_data).unwrap();
    let up_sha = sha256_hex(&up_data);

    // 3. 证据附件：通过真实 REST multipart 上传（覆盖 artifact_upload 即时入队钩子）
    let ev_marker = b"EVIDENCE_FILE_SECRET_123456_UNIQUE";
    let mut ev_data = Vec::new();
    for _ in 0..600 {
        ev_data.extend_from_slice(ev_marker);
    }
    let (ct_mp, mp_body) = multipart("poc-evidence.txt", &ev_data);
    let (st_ev, ev_v) = call_raw(
        &app1,
        Method::POST,
        &format!("/business/task/{tid}/artifacts"),
        Some(&tok1),
        Some(&ct_mp),
        Some(mp_body),
    )
    .await;
    assert_eq!(st_ev, StatusCode::OK);
    let ev_v: Value = serde_json::from_slice(&ev_v).unwrap();
    assert_eq!(ev_v["code"], json!(200), "artifact upload failed: {ev_v}");
    let artifact_id = ev_v["data"]["artifactId"].as_i64().unwrap_or(0);
    assert!(artifact_id > 0);

    // 4. 先验证 artifact_upload 即时后台入队钩子自身就把证据附件同步到了 HF（无需手动触发 sync）
    let mut artifact_auto_synced = false;
    for _ in 0..80 {
        let r = state1
            .db
            .query_one(
                "SELECT status FROM biz_hf_object WHERE rel_path LIKE ? AND status = 'synced'",
                &[json!(format!("artifacts/{tid}/%"))],
            )
            .unwrap();
        if r.is_some() && !mock.inner.lock().unwrap().repo_files.is_empty() {
            artifact_auto_synced = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    }
    assert!(
        artifact_auto_synced,
        "artifact_upload 应自动在后台把证据附件同步到 HF"
    );

    // 连接测试（自动建仓，private=false）+ 同步上传剩余过程文件/上传附件
    let (_, test_v) = call(
        &app1,
        Method::POST,
        "/business/hf-persist/test",
        Some(&tok1),
        Some(json!({})),
    )
    .await;
    assert_eq!(test_v["code"], json!(200), "hf test conn failed: {test_v}");
    assert_eq!(test_v["data"]["whoami"]["name"], json!("hf-tester"));
    assert_eq!(test_v["data"]["repo"]["private"], json!(false));

    let (_, sync_v) = call(
        &app1,
        Method::POST,
        "/business/hf-persist/sync",
        Some(&tok1),
        Some(json!({"force": true, "maxItems": 100})),
    )
    .await;
    assert_eq!(sync_v["code"], json!(200), "sync failed: {sync_v}");
    assert_eq!(sync_v["data"]["active"], json!(true));
    assert_eq!(
        sync_v["data"]["failed"],
        json!(0),
        "sync had failures: {sync_v}"
    );
    for must_rel in [&proc_rel, &up_rel] {
        let row = state1
            .db
            .query_one(
                "SELECT status, manifest FROM biz_hf_object WHERE rel_path = ?",
                &[json!(must_rel)],
            )
            .unwrap();
        assert!(
            row.is_some() && row.unwrap()["status"].as_str() == Some("synced"),
            "文件 {must_rel} 必须已同步到 HF"
        );
    }

    // 5. 校验远端公开仓库里只有 .gguf 密文，仓库创建为 private=false，且大文件是多 .gguf 分片
    {
        let st = mock.inner.lock().unwrap();
        assert!(!st.repos_create_payloads.is_empty());
        assert!(
            st.repos_create_payloads
                .iter()
                .all(|p| p["private"] == json!(false)),
            "repos/create 必须带 private=false: {:?}",
            st.repos_create_payloads
        );
        assert!(!st.repo_private, "公开仓库私有标志必须为 false");
        assert!(!st.repo_files.is_empty());
        assert!(
            st.non_gguf_paths.is_empty(),
            "禁止非 .gguf 后缀提交: {:?}",
            st.non_gguf_paths
        );
        assert_eq!(st.non_ndjson_commits, 0, "commit 必须全部使用 NDJSON");
        assert_eq!(
            st.inline_file_commits, 0,
            "所有 .gguf 必须走 LFS 而非内联明文 base64"
        );
        assert!(st.saw_basic_transfer);
        for (k, v) in &st.repo_files {
            assert!(k.ends_with(".gguf"), "远端存在非 .gguf 文件: {k}");
            assert!(
                v.starts_with(b"RHF1GGUF"),
                "远端 .gguf 必须是我们的加密信封: {k}"
            );
            assert!(
                !contains_subslice(v, proc_marker),
                "{k} 泄露了过程文件明文标记"
            );
            assert!(
                !contains_subslice(v, up_marker),
                "{k} 泄露了上传附件明文标记"
            );
            assert!(
                !contains_subslice(v, ev_marker),
                "{k} 泄露了证据附件明文标记"
            );
        }
    }
    let (_, objs_v) = call(
        &app1,
        Method::GET,
        "/business/hf-persist/objects?limit=100",
        Some(&tok1),
        None,
    )
    .await;
    let items = objs_v["data"]["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let up_item = items
        .iter()
        .find(|x| x["relPath"].as_str() == Some(up_rel.as_str()))
        .expect("upload rel in hf objects")
        .clone();
    assert_eq!(
        up_item["isMultipart"],
        json!(true),
        "大文件必须走分包: {up_item}"
    );
    assert!(up_item["partCount"].as_i64().unwrap_or(0) >= 2);
    let proc_item = items
        .iter()
        .find(|x| x["relPath"].as_str() == Some(proc_rel.as_str()))
        .expect("proc rel in hf objects")
        .clone();
    assert_eq!(
        proc_item["isMultipart"],
        json!(false),
        "小文件不应分包: {proc_item}"
    );
    assert_eq!(proc_item["partCount"], json!(1));
    {
        let st = mock.inner.lock().unwrap();
        let part_paths = up_item["repoPaths"].as_array().unwrap();
        for rp in part_paths {
            let p = rp.as_str().unwrap();
            let bytes = st.repo_files.get(p).expect("part present in mock repo");
            if !p.contains(".manifest.") {
                assert!(
                    (bytes.len() as i64) < 262_144,
                    "每个分包加密后字节数 {} 必须小于阈值 262144",
                    bytes.len()
                );
            }
        }
    }

    // 6. 模拟 Runner 接棒：新 AppState（共享同一个 PG，不重置库）+ 全新空白 data_dir，Secrets（jwt/data key）不变
    let (state2, dir2) = make_state("h1b", false, "hf-h1-shared-data-key-0123456789abcdef");
    assert!(
        HfConfig::from_state(&state2).active(),
        "新接棒实例应直接从 DB sys_config 读到 HF 配置并自动解密 token"
    );
    assert_eq!(HfConfig::from_state(&state2).token, MOCK_TOKEN);
    let app2 = build_router(state2.clone());
    let tok2 = login(&app2).await;

    assert!(
        !state2.config.data_dir.join(&up_rel).exists(),
        "新机器本地初始不应有上传附件"
    );
    // 6a. workspace/list 自动回源
    let (_, wl_v) = call(
        &app2,
        Method::GET,
        &format!("/business/workspace/list?taskId={tid}&path=uploads"),
        Some(&tok2),
        None,
    )
    .await;
    assert_eq!(wl_v["code"], json!(200), "workspace list failed: {wl_v}");
    assert!(
        std::fs::read(state2.config.data_dir.join(&up_rel))
            .map(|b| sha256_hex(&b) == up_sha)
            .unwrap_or(false),
        "list 后 big_payload.bin 应已自动从 HF 回源且 sha256 一致"
    );

    // 6b. workspace/read 读取过程文件自动回源
    let (_, wr_v) = call(
        &app2,
        Method::GET,
        &format!("/business/workspace/read?taskId={tid}&path=loot/evidence_notes.txt"),
        Some(&tok2),
        None,
    )
    .await;
    assert_eq!(wr_v["code"], json!(200), "workspace read failed: {wr_v}");
    let content = wr_v["data"]["content"].as_str().unwrap_or("");
    assert!(
        content.contains("PROC_SECRET_MARKER_7a6b5c_UNIQUE"),
        "恢复后的过程文件内容必须完整包含原标记"
    );

    // 6c. 证据附件下载自动回源（返回原始二进制字节）
    let (st_dl, dl_bytes) = call_raw(
        &app2,
        Method::GET,
        &format!("/business/artifact/{artifact_id}/download"),
        Some(&tok2),
        None,
        None,
    )
    .await;
    assert_eq!(st_dl, StatusCode::OK);
    assert_eq!(
        dl_bytes, ev_data,
        "证据附件跨接棒下载必须与原始字节完全一致"
    );

    // 7. 新 Runner 本地为空时执行 sync（即使 force=true）也绝不删除远端已有对象！
    let (state3, dir3) = make_state("h1c", false, "hf-h1-shared-data-key-0123456789abcdef");
    let app3 = build_router(state3.clone());
    let tok3 = login(&app3).await;
    let remote_count_before = mock.inner.lock().unwrap().repo_files.len();
    let (_, s3v) = call(
        &app3,
        Method::POST,
        "/business/hf-persist/sync",
        Some(&tok3),
        Some(json!({"force": true})),
    )
    .await;
    assert_eq!(
        s3v["data"]["uploaded"],
        json!(0),
        "空白机器本地无文件不应上传: {s3v}"
    );
    assert_eq!(
        mock.inner.lock().unwrap().repo_files.len(),
        remote_count_before,
        "本地为空跑 sync 绝不允许删掉远端已持久化的文件"
    );

    // 8. 显式删除工作区文件：远端对应 .gguf 必须被同步删除
    let proc_blob_path: String = {
        let paths = proc_item["repoPaths"].as_array().unwrap();
        paths
            .iter()
            .map(|x| x.as_str().unwrap())
            .find(|s| !s.contains(".manifest."))
            .unwrap()
            .to_string()
    };
    assert!(
        mock.inner
            .lock()
            .unwrap()
            .repo_files
            .contains_key(&proc_blob_path)
    );
    let (_, del_v) = call(
        &app2,
        Method::DELETE,
        &format!("/business/workspace/delete?taskId={tid}&path=loot/evidence_notes.txt"),
        Some(&tok2),
        None,
    )
    .await;
    assert_eq!(del_v["code"], json!(200), "delete failed: {del_v}");
    assert!(
        !mock
            .inner
            .lock()
            .unwrap()
            .repo_files
            .contains_key(&proc_blob_path),
        "显式删除后远端对应 .gguf 应从仓库移除"
    );

    // 9. 灾难恢复：删掉 DB 索引行 + 删除本地文件，仅凭 HF 上的加密清单 .gguf 也能恢复多分包文件
    state2
        .db
        .execute(
            "DELETE FROM biz_hf_object WHERE rel_path = ?",
            &[json!(up_rel)],
        )
        .unwrap();
    let _ = std::fs::remove_file(state2.config.data_dir.join(&up_rel));
    let (_, rest_v) = call(
        &app2,
        Method::POST,
        "/business/hf-persist/restore",
        Some(&tok2),
        Some(json!({"path": up_rel, "force": true})),
    )
    .await;
    assert_eq!(
        rest_v["code"],
        json!(200),
        "manifest-only restore failed: {rest_v}"
    );
    assert_eq!(rest_v["data"]["present"], json!(true));
    assert_eq!(
        sha256_hex(&std::fs::read(state2.config.data_dir.join(&up_rel)).unwrap()),
        up_sha,
        "仅凭 HF 加密清单恢复的 >阈值多分包文件 sha256 必须完全一致"
    );

    // 清理测试数据与临时目录
    let _ = state1.db.delete_tasks(&[tid]);
    let _ = state1.db.execute("DELETE FROM biz_hf_object", &[]);
    mock_task.abort();
    for d in [dir1, dir2, dir3] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn h2_switch_encrypted_token_key_hex_fallback_and_tamper_rejection() {
    let _g = TEST_LOCK.lock().await;
    // data_enc_key 留空：验证对象密钥走 DB sys_config 的 biz.hf.key_hex 跨实例持久化
    let (state1, dir1) = make_state("h2a", true, "");
    disable_auto_scan(&state1);
    state1
        .settings
        .lock()
        .insert("biz.hf.enabled".into(), "false".into());
    let app1 = build_router(state1.clone());
    let tok1 = login(&app1).await;
    let (mock_base, mock, mock_task) = start_mock_hf().await;

    // 开关关闭时：即使给了 token/repoId 也不上传
    state1
        .settings
        .lock()
        .insert("biz.hf.token".into(), MOCK_TOKEN.into());
    state1.settings.lock().insert(
        "biz.hf.repo_id".into(),
        "mockuser/ruoyi-persist-public".into(),
    );
    assert!(!HfConfig::from_state(&state1).active());
    let (_, sv0) = call(
        &app1,
        Method::POST,
        "/business/hf-persist/sync",
        Some(&tok1),
        Some(json!({"force": true})),
    )
    .await;
    assert_eq!(sv0["data"]["active"], json!(false));
    assert!(
        mock.inner.lock().unwrap().repo_files.is_empty(),
        "开关关闭时绝不能向 HF 上传任何对象"
    );

    // 通过通用 PUT /business/settings 配置 biz.hf.*（验证 EDITABLE_KEYS 放行 + token 落库加密）
    let (_, cfg_v) = call(
        &app1,
        Method::PUT,
        "/business/settings",
        Some(&tok1),
        Some(json!({
            "items": {
                "biz.hf.enabled": "true",
                "biz.hf.token": MOCK_TOKEN,
                "biz.hf.repo_id": "mockuser/ruoyi-persist-public",
                "biz.hf.repo_type": "dataset",
                "biz.hf.endpoint": mock_base,
                "biz.hf.split_threshold_bytes": "262144"
            }
        })),
    )
    .await;
    // biz.hf.split_threshold_bytes 不在 EDITABLE_KEYS 时会被 skipped，其余键必须保存
    assert_eq!(cfg_v["code"], json!(200), "PUT settings failed: {cfg_v}");
    assert!(
        HfConfig::from_state(&state1).active(),
        "启用后 HfConfig 应为 active"
    );
    let row = state1
        .db
        .query_one(
            "SELECT config_value AS v FROM sys_config WHERE config_key = 'biz.hf.token'",
            &[],
        )
        .unwrap()
        .unwrap();
    let stored_v = row["v"].as_str().unwrap_or("");
    assert_ne!(
        stored_v, MOCK_TOKEN,
        "biz.hf.token 在 sys_config 中不得以明文存储"
    );
    assert!(crate::secret_check_not_plain(stored_v), "密文格式校验");
    assert_eq!(
        HfConfig::from_state(&state1).token,
        MOCK_TOKEN,
        "内存配置应能正确解密 token"
    );

    // 非法 repo_type 校验拦截
    let (_, bad_v) = call(
        &app1,
        Method::PUT,
        "/business/settings",
        Some(&tok1),
        Some(json!({
            "items": { "biz.hf.repo_type": "invalid-type" }
        })),
    )
    .await;
    assert_ne!(
        bad_v["code"],
        json!(200),
        "非法 biz.hf.repo_type 必须被校验拒绝"
    );

    // 上传一个小证据文件（默认阈值因为 splitThreshold 不在 settings 内，临时用 config 接口调成 256KB 或直接用小阈值 config）
    let _ = configure_hf(&app1, &tok1, &mock_base, 262_144).await;
    disable_auto_scan(&state1);
    let rel = "upload/2026/12/29/handoff-test-doc.txt";
    let marker = b"TAMPER_CHECK_MARKER_XYZ_00112233";
    let mut data = Vec::new();
    for _ in 0..120 {
        data.extend_from_slice(marker);
    }
    let abs = state1.config.data_dir.join(rel);
    std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
    std::fs::write(&abs, &data).unwrap();
    let data_sha = sha256_hex(&data);

    let (_, sv) = call(
        &app1,
        Method::POST,
        "/business/hf-persist/sync",
        Some(&tok1),
        Some(json!({"force": true, "paths": [rel]})),
    )
    .await;
    assert_eq!(sv["data"]["uploaded"], json!(1), "单文件指定上传失败: {sv}");
    assert!(!sv["data"]["items"][0]["isMultipart"].as_bool().unwrap());

    // 新 Runner（同样无 RUOYI_DATA_KEY）从 DB biz.hf.key_hex 派生出相同对象密钥恢复文件
    let (state2, dir2) = make_state("h2b", false, "");
    let app2 = build_router(state2.clone());
    let tok2 = login(&app2).await;
    let (_, rv1) = call(
        &app2,
        Method::POST,
        "/business/hf-persist/restore",
        Some(&tok2),
        Some(json!({"path": rel, "force": true})),
    )
    .await;
    assert_eq!(
        rv1["code"],
        json!(200),
        "biz.hf.key_hex 模式新实例恢复失败: {rv1}"
    );
    assert_eq!(
        sha256_hex(&std::fs::read(state2.config.data_dir.join(rel)).unwrap()),
        data_sha
    );

    // 篡改远端 .gguf 对象一个字节 -> 下载 sha256 与 LFS oid 不符 / GCM tag 不符，必须拒绝且不在本地留下损坏文件
    let tamper_path: String = {
        let row = state1
            .db
            .query_one(
                "SELECT repo_paths FROM biz_hf_object WHERE rel_path = ?",
                &[json!(rel)],
            )
            .unwrap()
            .unwrap();
        let arr: Vec<String> = serde_json::from_str(row["repo_paths"].as_str().unwrap()).unwrap();
        arr.into_iter().find(|p| !p.contains(".manifest.")).unwrap()
    };
    {
        let mut st = mock.inner.lock().unwrap();
        let b = st.repo_files.get_mut(&tamper_path).unwrap();
        let last = b.len() - 20;
        b[last] ^= 0x55;
    }
    let local2 = state2.config.data_dir.join(rel);
    std::fs::remove_file(&local2).unwrap();
    let (_, rv2) = call(
        &app2,
        Method::POST,
        "/business/hf-persist/restore",
        Some(&tok2),
        Some(json!({"path": rel, "force": true})),
    )
    .await;
    assert_ne!(
        rv2["code"],
        json!(200),
        "被篡改的远端对象必须恢复失败: {rv2}"
    );
    assert!(
        !local2.exists(),
        "校验失败绝不把不完整/损坏数据落盘成正式文件"
    );

    let _ = state1.db.execute("DELETE FROM biz_hf_object", &[]);
    mock_task.abort();
    for d in [dir1, dir2] {
        let _ = std::fs::remove_dir_all(d);
    }
}

// 本地辅助：确认 token 存储值不是明文
fn secret_check_not_plain(s: &str) -> bool {
    s.starts_with("enc:") || s.starts_with("v1:") || s.len() > 40
}
