use ruoyi_harness::http::{HttpRequestSpec, send_http};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_capture_server() -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            let n = sock.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let s = String::from_utf8_lossy(&buf);
            if s.contains("\r\n\r\n") {
                break;
            }
        }
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        String::from_utf8_lossy(&buf).to_string()
    });
    (format!("http://{addr}/login"), h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_profile_rewrites_risky_ua_on_wire_for_all_send_http_callers() {
    // 与 build_router 相同的钩子注册方式
    let mut m = HashMap::new();
    m.insert(
        "biz.opsec.http_profile".to_string(),
        "browser_coherent_strict".to_string(),
    );
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(Some(ruoyi_server::opsec::http_identity_hook));

    let (url, srv) = spawn_capture_server().await;
    // 模拟未接 http_profile 的其它原生调用点（如流量重放/session_login），显式带 HexStrike UA
    let mut spec = HttpRequestSpec::new("GET", &url);
    spec.headers = vec![
        (
            "User-Agent".to_string(),
            "HexStrike-HTTP-Framework/1.0".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    let r = send_http(&spec, None, None).await.expect("send_http");
    assert_eq!(r.status_code, 200);
    let raw = srv.await.unwrap();
    assert!(
        !raw.to_ascii_lowercase().contains("hexstrike"),
        "on-wire leaked HexStrike UA: {raw}"
    );
    assert!(
        raw.contains("Chrome/126.0.0.0"),
        "expected clean Chrome UA on wire, got: {raw}"
    );
    assert!(
        raw.to_ascii_lowercase().contains("accept-language:"),
        "expected Accept-Language header: {raw}"
    );

    // 普通自定义 UA 在 strict 下不被误伤
    let (url2, srv2) = spawn_capture_server().await;
    let mut spec2 = HttpRequestSpec::new("GET", &url2);
    spec2.headers = vec![(
        "User-Agent".to_string(),
        "InternalApiClient/3.1".to_string(),
    )];
    let r2 = send_http(&spec2, None, None).await.expect("send_http 2");
    assert_eq!(r2.status_code, 200);
    let raw2 = srv2.await.unwrap();
    assert!(
        raw2.contains("User-Agent: InternalApiClient/3.1")
            || raw2.contains("user-agent: InternalApiClient/3.1"),
        "custom benign UA should be kept: {raw2}"
    );

    // 还原 inherit 避免影响同进程其它测试
    m.insert("biz.opsec.http_profile".to_string(), "inherit".to_string());
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(None);
}
