//! PG 集成测试：验证代理池出口固定/池内轮换，以及「HTTP 遇到 CF JS 挑战 → 浏览器解出 cf_clearance
//! → 以匹配 UA 的 curl_cffi 档案回填桥重放原请求打通目标 → 二次请求直接复用保险库」完整闭环，
//! 以及 `/business/tool/browser` 手工浏览器渲染把 Cookie 写回命名会话与流量库。

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use ruoyi_core::config::AppConfig;
use ruoyi_harness::camoufox::CamoufoxRenderResult;
use ruoyi_harness::http::{clearance_vault_clear, set_safari_tls_enabled};
use ruoyi_server::build_router;
use ruoyi_server::cf_bypass::{
    BrowserRunnerHook, CfBypassSettings, effective_proxy_for, set_cf_browser_runner_hook,
};
use ruoyi_server::state::AppState;
use ruoyi_store::db::Db;
use ruoyi_store::seed::seed_all;
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

static TEST_LOCK: Mutex<()> = Mutex::new(());

const CAMOU_UA: &str =
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0";

fn test_dsn() -> String {
    std::env::var("RUOYI_TEST_PG_DSN").unwrap_or_else(|_| {
        "postgres://postgres:postgres@127.0.0.1:5432/ruoyi_test?sslmode=disable".into()
    })
}

fn test_state() -> (AppState, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ruoyi-cf-pg-test-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Db::connect(&test_dsn()).expect("connect test pg");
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
        ..Default::default()
    };
    (AppState::new(db, cfg), dir)
}

async fn call(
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
    let v: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes).to_string()}));
    (status, v)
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

/// 只有同时满足「精确 Camoufox UA + cf_clearance=browser-minted Cookie」才放行的模拟 CF 目标。
async fn spawn_strict_cf_target() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h2 = hits.clone();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            h2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 32768 {
                    match s.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf).to_lowercase();
                let ua_ok = req.contains("firefox/159.0") && req.contains("rv:159.0");
                let ck_ok = req.contains("cf_clearance=browser-minted");
                let (status, extra, body) = if ua_ok && ck_ok {
                    (
                        200,
                        "content-type: application/json\r\n",
                        "{\"flag\":\"cf_bypassed_ok\"}".to_string(),
                    )
                } else {
                    (
                        503,
                        "content-type: text/html\r\ncf-mitigated: challenge\r\nset-cookie: __cf_bm=bm-from-challenge; Path=/\r\n",
                        "<html><head><title>Just a moment...</title></head><body><script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1\"></script></body></html>"
                            .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nserver: cloudflare\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), hits, handle)
}

#[tokio::test]
async fn pg_proxy_pin_and_rotate_within_pool() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (state, _dir) = test_state();
    for (i, port) in [39011u32, 39012, 39013].into_iter().enumerate() {
        state
            .db
            .execute(
                "INSERT INTO biz_proxy (url, kind, status, latency_ms, enabled, create_time) VALUES (?, 'http', 'ok', ?, 1, '')",
                &[json!(format!("http://127.0.0.1:{port}")), json!(100 + i as i64)],
            )
            .unwrap();
    }
    let cfg = CfBypassSettings::from_state(&state);
    assert!(cfg.enabled);
    let target = "http://pin-host.example.com/path";
    let base = state
        .settings
        .lock()
        .get("biz.egress.global_proxy")
        .cloned();
    let _ = base;

    let p1 = effective_proxy_for(&state, target, None, &cfg)
        .await
        .unwrap();
    for _ in 0..5 {
        let again = effective_proxy_for(&state, target, None, &cfg)
            .await
            .unwrap();
        assert_eq!(again, p1, "同一目标 host 的出口必须固定不变");
    }
    // 用 effective_proxy_for 首次返回的代理作为 base_proxy 旋转测试时，biz_proxy 池非空应走池内轮换
    let next = ruoyi_server::cf_bypass::rotate_proxy_for(&state, target, Some(&p1), &cfg).await;
    assert!(next.is_some());
    assert_ne!(next.unwrap(), p1, "轮换必须换到池内另一个出口");

    // 仅 1 个代理时无法轮换 → None（不凭空直连或乱造代理）
    state.db.execute("DELETE FROM biz_proxy", &[]).unwrap();
    state
        .db
        .execute(
            "INSERT INTO biz_proxy (url, kind, status, latency_ms, enabled, create_time) VALUES ('http://127.0.0.1:39099', 'http', 'ok', 10, 1, '')",
            &[],
        )
        .unwrap();
    let only = ruoyi_server::cf_bypass::rotate_proxy_for(
        &state,
        "http://pin-host.example.com/",
        Some("http://127.0.0.1:39099"),
        &cfg,
    )
    .await;
    assert!(only.is_none());
    state.db.execute("DELETE FROM biz_proxy", &[]).unwrap();
}

#[tokio::test]
async fn pg_http_challenge_browser_solve_replay_and_cookie_session() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = ruoyi_harness::http::ensure_safari_runtime().await;
    set_safari_tls_enabled(true);

    let (state, dir) = test_state();
    {
        let mut s = state.settings.lock();
        s.insert("biz.opsec.http_profile".into(), "iphone_safari".into());
        s.insert("biz.cf_bypass.enabled".into(), "true".into());
        s.insert("biz.scope.enforce".into(), "true".into());
        s.insert("biz.cf_bypass.auto_browser".into(), "true".into());
        s.insert("biz.cf_bypass.max_profile_attempts".into(), "3".into());
        s.insert("biz.egress.global_proxy".into(), "".into());
    }
    let app = build_router(state.clone());
    let token = login(&app).await;

    let (base, hits, srv) = spawn_strict_cf_target().await;
    let url = format!("{base}/dashboard");

    let (st, task_v) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({"taskName": "CF-BYPASS-E2E", "goal": "验证 CF 挑战闭环（本地模拟）", "target": "127.0.0.1"})),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create task failed: {task_v}");
    let task_id = task_v["data"]["taskId"].as_i64().unwrap_or(0);
    assert!(task_id > 0, "taskId missing: {task_v}");

    clearance_vault_clear(&url);
    let solver_calls = Arc::new(AtomicUsize::new(0));
    let sc = solver_calls.clone();
    let scope_ok_seen = Arc::new(Mutex::new(Vec::new()));
    let so = scope_ok_seen.clone();

    let hook: BrowserRunnerHook = Arc::new(move |req, checker| {
        let sc = sc.clone();
        let so = so.clone();
        Box::pin(async move {
            sc.fetch_add(1, Ordering::SeqCst);
            let allow_same = checker(&req.url);
            let deny_outside = !checker("https://definitely-outside-scope.invalid/beacon.js");
            so.lock().unwrap().push((allow_same, deny_outside));

            if req.screenshot {
                if let Some(p) = &req.screenshot_path {
                    let mut bytes = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
                    bytes.extend_from_slice(&[0u8; 256]);
                    let _ = std::fs::write(p, bytes);
                }
            }
            Ok(CamoufoxRenderResult {
                ok: true,
                engine: "camoufox".into(),
                final_url: req.url.clone(),
                title: "Dashboard - Real".into(),
                status_code: 200,
                user_agent: CAMOU_UA.to_string(),
                cookies: vec![
                    ("cf_clearance".into(), "browser-minted".into()),
                    ("sess_from_browser".into(), "s777".into()),
                ],
                cf_clearance: true,
                challenge_detected: true,
                challenge_solved: true,
                challenge_kind: None,
                dom: "<html><body>Browser Rendered cf_bypassed_ok</body></html>".into(),
                dom_len: 49,
                screenshot_ok: req.screenshot,
                screenshot_path: if req.screenshot {
                    req.screenshot_path
                } else {
                    None
                },
                elapsed_ms: 120,
                ..Default::default()
            })
        })
    });
    set_cf_browser_runner_hook(Some(hook));

    // 第一次 http_request：直连桥档案全部被挑战（因为没有浏览器 cookie+UA）→ 触发浏览器求解 → 桥以 firefox155 + Camoufox UA + clearance 重放成功
    let (st1, r1) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": task_id, "method": "GET", "url": url, "useJudge": false, "timeoutS": 20})),
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "tool/http HTTP err: {r1}");
    assert_eq!(r1["code"], json!(200), "tool/http body: {r1}");
    assert_eq!(r1["data"]["statusCode"], json!(200), "body={r1}");
    assert_eq!(
        r1["data"]["transport"],
        json!("curl_cffi:firefox155"),
        "应以 firefox155 TLS 档案 + Camoufox 159 UA 回放: {r1}"
    );
    assert_eq!(r1["data"]["deliveredBy"], json!("bridge_after_browser"));
    assert!(
        r1["data"]["body"]
            .as_str()
            .unwrap_or("")
            .contains("cf_bypassed_ok")
    );
    assert_eq!(
        solver_calls.load(Ordering::SeqCst),
        1,
        "第一次挑战只启动一次浏览器"
    );

    // 第二次同源请求：直接命中 Clearance 保险库，无需再次启动浏览器
    let (_, r2) = call(
        &app,
        Method::POST,
        "/business/tool/http",
        Some(&token),
        Some(json!({"taskId": task_id, "method": "GET", "url": url, "useJudge": false, "timeoutS": 20})),
    )
    .await;
    assert_eq!(r2["data"]["statusCode"], json!(200));
    assert_eq!(r2["data"]["deliveredBy"], json!("bridge"));
    assert_eq!(
        solver_calls.load(Ordering::SeqCst),
        1,
        "保险库复用不应再启动浏览器"
    );

    // 手工浏览器渲染路由：Cookie 写入命名会话 + 截图落盘
    let (stb, rb) = call(
        &app,
        Method::POST,
        "/business/tool/browser",
        Some(&token),
        Some(json!({"taskId": task_id, "url": url, "session": "web_sess", "screenshot": true, "useJudge": false})),
    )
    .await;
    assert_eq!(stb, StatusCode::OK, "tool/browser failed: {rb}");
    assert_eq!(rb["code"], json!(200), "tool/browser body: {rb}");
    assert_eq!(rb["data"]["cfClearance"], json!(true));
    assert_eq!(rb["data"]["engine"], json!("camoufox"));
    let shot_p = rb["data"]["screenshotPath"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        !shot_p.is_empty() && std::path::Path::new(&shot_p).exists(),
        "截图文件应存在"
    );

    let ck_rows = state
        .db
        .query_json(
            "SELECT cookies FROM biz_http_session WHERE task_id = ? AND session_name = 'web_sess'",
            &[json!(task_id)],
        )
        .unwrap_or_default();
    assert!(!ck_rows.is_empty(), "命名会话 web_sess 应已写入 Cookie");
    let ck_str = ck_rows[0]["cookies"].to_string();
    assert!(
        ck_str.contains("cf_clearance"),
        "会话 Cookie 包含 cf_clearance: {ck_str}"
    );

    // Scope 回调断言：同源请求放行、越界域名拒绝
    {
        let seen = scope_ok_seen.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(
            seen.iter().all(|(a, d)| *a && *d),
            "Scope 回调应放行目标、拦截越界域名: {seen:?}"
        );
    }

    // 清理钩子与保险库，确保不影响后续测试进程
    set_cf_browser_runner_hook(None);
    clearance_vault_clear(&url);
    srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = hits;
}

#[tokio::test]
async fn b3_browser_proxy_error_rotates_pool_without_direct_leak() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_cf_browser_runner_hook(None);

    let (state, _dir) = test_state();
    {
        let mut s = state.settings.lock();
        s.insert("biz.scope.enforce".into(), "true".into());
        s.insert("biz.scope.auto_approve".into(), "off".into());
        s.insert("biz.egress.strict_proxy".into(), "true".into());
        s.insert(
            "biz.egress.global_proxy".into(),
            "http://127.0.0.1:1080".into(),
        );
        s.insert("biz.cf_bypass.max_proxy_rotations".into(), "3".into());
        s.insert("biz.cf_bypass.proxy_pin".into(), "true".into());
        s.insert("biz.cf_bypass.auto_browser".into(), "false".into());
    }
    for url in [
        "http://127.0.0.1:18201",
        "http://127.0.0.1:18202",
        "http://127.0.0.1:18203",
        "http://127.0.0.1:18204",
    ] {
        state
            .db
            .insert(
                "biz_proxy",
                &[
                    ("url", json!(url)),
                    ("enabled", json!(1)),
                    ("status", json!("ok")),
                ],
            )
            .unwrap();
    }

    let app = build_router(state.clone());
    let token = login(&app).await;
    let (st, task_v) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "BROWSER-PROXY-ROT",
            "goal": "验证浏览器代理失败池内轮换不直连",
            "target": "proxy-rotate-test.example.com",
            "category": "Web 渗透"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create task failed: {task_v}");
    assert_eq!(task_v["code"], json!(200), "create task body: {task_v}");
    let task_id = task_v["data"]["taskId"].as_i64().unwrap_or(0);

    // 场景 1：首个被粘性选中的代理一律报 NS_ERROR_PROXY_GATEWAY_TIMEOUT，换到其它代理即成功 → 必须池内轮换后拿到 200 且不直连
    let seen: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_h = seen.clone();
    let first_proxy: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let fp_h = first_proxy.clone();
    let hook: BrowserRunnerHook = Arc::new(move |req, _checker| {
        let seen_h = seen_h.clone();
        let fp_h = fp_h.clone();
        Box::pin(async move {
            seen_h.lock().unwrap().push(req.proxy.clone());
            let is_first_bad = {
                let mut guard = fp_h.lock().unwrap();
                if guard.is_none() {
                    *guard = req.proxy.clone();
                }
                req.proxy.is_some() && *guard == req.proxy
            };
            if !is_first_bad && req.proxy.is_some() {
                Ok(CamoufoxRenderResult {
                    ok: true,
                    engine: "camoufox".into(),
                    final_url: req.url.clone(),
                    status_code: 200,
                    title: "Proxy Rotated OK".into(),
                    user_agent: CAMOU_UA.to_string(),
                    dom: "<html>ok</html>".into(),
                    dom_len: 15,
                    ..Default::default()
                })
            } else {
                Ok(CamoufoxRenderResult {
                    proxy_error: true,
                    error: Some("NS_ERROR_PROXY_GATEWAY_TIMEOUT".into()),
                    engine: "camoufox".into(),
                    ..Default::default()
                })
            }
        })
    });
    set_cf_browser_runner_hook(Some(hook));

    let (st1, r1) = call(
        &app,
        Method::POST,
        "/business/tool/browser",
        Some(&token),
        Some(json!({
            "taskId": task_id, "url": "http://proxy-rotate-test.example.com/index",
            "engine": "camoufox", "useJudge": false, "solveChallenge": false, "screenshot": false, "timeoutS": 20
        })),
    )
    .await;
    set_cf_browser_runner_hook(None);
    assert_eq!(st1, StatusCode::OK, "browser request HTTP failed: {r1}");
    assert_eq!(
        r1["code"],
        json!(200),
        "expected rotated browser success, got: {r1}"
    );
    assert_eq!(r1["data"]["engine"], json!("camoufox"));
    assert_eq!(r1["data"]["statusCode"], json!(200));
    let rots = r1["data"]["browserMeta"]["proxyRotations"]
        .as_u64()
        .unwrap_or(0);
    assert!(rots >= 1, "proxyRotations should be >=1, got {rots}");
    {
        let v = seen.lock().unwrap();
        assert!(
            v.iter().all(|p| p.is_some()),
            "strict_proxy 下浏览器绝不允许直连 proxy=None: {v:?}"
        );
        let fp = first_proxy.lock().unwrap().clone();
        assert!(
            fp.is_some() && v.last() != Some(&fp),
            "末次代理应不同于首个失败代理: last={:?} first={:?}",
            v.last(),
            fp
        );
    }

    // 场景 2：全部代理节点都超时 → strict_proxy 开启时必须明确失败，且绝不直连（proxy 永远非 None）
    let seen2: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen2_h = seen2.clone();
    let hook2: BrowserRunnerHook = Arc::new(move |req, _checker| {
        let seen2_h = seen2_h.clone();
        Box::pin(async move {
            seen2_h.lock().unwrap().push(req.proxy.clone());
            Ok(CamoufoxRenderResult {
                proxy_error: true,
                error: Some("NS_ERROR_PROXY_GATEWAY_TIMEOUT".into()),
                engine: "camoufox".into(),
                ..Default::default()
            })
        })
    });
    set_cf_browser_runner_hook(Some(hook2));
    let (_st2, r2) = call(
        &app,
        Method::POST,
        "/business/tool/browser",
        Some(&token),
        Some(json!({
            "taskId": task_id, "url": "http://proxy-rotate-test.example.com/index2",
            "engine": "camoufox", "useJudge": false, "solveChallenge": false, "screenshot": false, "timeoutS": 20
        })),
    )
    .await;
    set_cf_browser_runner_hook(None);
    assert_ne!(
        r2["code"],
        json!(200),
        "全部代理失败时 strict_proxy 必须返回错误: {r2}"
    );
    assert!(
        r2["msg"].as_str().unwrap_or("").contains("strict_proxy"),
        "错误信息应说明 strict_proxy 拒绝直连: {r2}"
    );
    {
        let v = seen2.lock().unwrap();
        assert!(v.len() >= 2, "全失败前应先尝试池内轮换: {v:?}");
        assert!(
            v.iter().all(|p| p.is_some()),
            "strict_proxy 下全失败也不允许直连: {v:?}"
        );
    }
}

#[tokio::test]
async fn b4_camoufox_hard_constraint_and_chromium_removed() {
    use ruoyi_harness::ToolExecutor;

    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    set_cf_browser_runner_hook(None);
    let (state, dir) = test_state();
    {
        let mut s = state.settings.lock();
        s.insert("biz.egress.strict_proxy".into(), "false".into());
        s.insert("biz.egress.global_proxy".into(), "".into());
        s.insert("biz.cf_bypass.auto_browser".into(), "false".into());
    }
    // hostenv_recipes.json 也不含 chromium 配方
    let recipes: Value =
        serde_json::from_str(include_str!("../assets/hostenv_recipes.json")).unwrap();
    assert!(
        recipes.get("chromium").is_none(),
        "hostenv_recipes.json 不得包含 chromium"
    );

    let app = build_router(state.clone());
    let token = login(&app).await;

    // 1. /business/hostenv/catalog 列表（截图页数据源）已无 chromium，Agent 上下文摘要也不含 chromium
    let (st_c, c_v) = call(
        &app,
        Method::GET,
        "/business/hostenv/catalog?refresh=1",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    assert_eq!(c_v["code"], json!(200), "catalog body: {c_v}");
    assert_eq!(
        c_v["data"]["total"].as_u64(),
        Some(107),
        "catalog total 应为 107: {}",
        c_v["data"]["total"]
    );
    let list = c_v["data"]["tools"]
        .as_array()
        .or_else(|| c_v["data"]["items"].as_array());
    let tools_arr = list.expect("catalog 应返回 tools 数组");
    assert!(
        tools_arr
            .iter()
            .all(|t| t["name"].as_str() != Some("chromium")),
        "hostenv 列表不得再出现 chromium"
    );
    ruoyi_server::hostenv::warm_cache(&state).await;
    let summary_txt = ruoyi_server::hostenv::cached_summary_text(&state, 3400);
    assert!(
        !summary_txt.contains("chromium ——"),
        "Agent 上下文宿主工具摘要不得包含 chromium 可用项: {summary_txt}"
    );
    assert!(
        summary_txt.contains("Camoufox"),
        "Agent 宿主工具摘要应提示统一使用 Camoufox"
    );

    // 2. REST 单个与批量安装 chromium 均被拒绝
    let (_st_i, iv) = call(
        &app,
        Method::POST,
        "/business/hostenv/install",
        Some(&token),
        Some(json!({"tool": "chromium", "action": "install"})),
    )
    .await;
    assert_ne!(iv["code"], json!(200), "安装 chromium 必须被拒绝: {iv}");
    assert!(iv["msg"].as_str().unwrap_or("").contains("Camoufox"));
    let (_st_b, bv) = call(
        &app,
        Method::POST,
        "/business/hostenv/install-batch",
        Some(&token),
        Some(json!({"tools": ["nmap", "chromium"]})),
    )
    .await;
    let skipped = bv["data"]["skipped"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        skipped
            .iter()
            .any(|x| x["tool_id"].as_str() == Some("chromium")),
        "批量安装 chromium 应进入 skipped: {bv}"
    );
    // 清理批量测试刚入队的 nmap job，避免后台线程真实执行安装
    state
        .db
        .execute("DELETE FROM biz_host_job WHERE status = 'queued'", &[])
        .unwrap();

    // 3. 即使模型/调用方显式传 engine="chromium"，浏览器执行器收到的仍是 camoufox 且 allow_chromium_fallback=false
    let captured: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_h = captured.clone();
    let hook: BrowserRunnerHook = Arc::new(move |req, _checker| {
        let cap_h = cap_h.clone();
        Box::pin(async move {
            cap_h
                .lock()
                .unwrap()
                .push((req.engine.clone(), req.allow_chromium_fallback));
            Ok(CamoufoxRenderResult {
                ok: true,
                engine: "camoufox".into(),
                final_url: req.url.clone(),
                status_code: 200,
                user_agent: CAMOU_UA.to_string(),
                dom: "<html>camoufox-only</html>".into(),
                dom_len: 23,
                ..Default::default()
            })
        })
    });
    set_cf_browser_runner_hook(Some(hook));

    let (st_t, tv) = call(
        &app,
        Method::POST,
        "/business/task",
        Some(&token),
        Some(json!({
            "taskName": "CAMOUFOX-LOCK-TEST", "goal": "验证浏览器硬约束 Camoufox",
            "target": "camoufox-lock-test.example.com", "category": "Web 渗透"
        })),
    )
    .await;
    assert_eq!(tv["code"], json!(200), "create task failed: {tv}");
    let task_id = tv["data"]["taskId"].as_i64().unwrap_or(0);
    let _ = st_t;

    let (_st_br, br_v) = call(
        &app, Method::POST, "/business/tool/browser", Some(&token),
        Some(json!({
            "taskId": task_id, "url": "http://camoufox-lock-test.example.com/", "engine": "chromium",
            "useJudge": false, "solveChallenge": true, "screenshot": false, "timeoutS": 20
        })),
    ).await;
    set_cf_browser_runner_hook(None);
    assert_eq!(br_v["code"], json!(200), "browser render failed: {br_v}");
    assert_eq!(br_v["data"]["engine"], json!("camoufox"));
    {
        let v = captured.lock().unwrap();
        assert_eq!(v.len(), 1, "应只调用一次浏览器引擎");
        assert_eq!(
            v[0].0, "camoufox",
            "模型传 chromium 也必须强制改成 camoufox"
        );
        assert!(
            !v[0].1,
            "allow_chromium_fallback 必须为 false（禁止回退 Chromium）"
        );
    }

    // 4. bash 直接调 chromium 命令被 run_shell_core 前置硬闸拦截，非浏览器同名文本不误伤
    let ex = ruoyi_server::agent_tools::AgentToolExecutor::new(
        state.clone(),
        task_id,
        dir.join("wd"),
        "worker-1".into(),
        0,
        false,
    )
    .with_allowed_tools(["bash".to_string()].into_iter().collect());
    let r_ch = ex.execute("c-chromium", "bash", &json!({"command": "chromium --headless --dump-dom http://camoufox-lock-test.example.com/"})).await;
    assert_eq!(r_ch.return_code, 1, "bash 调 chromium 必须被拒绝: {r_ch:?}");
    assert!(
        r_ch.stderr.contains("camoufox_only"),
        "拒绝原因应引导使用 Camoufox: {}",
        r_ch.stderr
    );
}
