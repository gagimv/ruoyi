use ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA;
use ruoyi_harness::http::{HttpRequestSpec, send_http};
use std::collections::HashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_server_with_response(
    response: &'static [u8],
) -> (String, tokio::task::JoinHandle<String>) {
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
                // 对带 Content-Length 的 POST 继续读到请求体收齐
                if let Some(idx) = s.find("\r\n\r\n") {
                    let headers = &s[..idx];
                    let need = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if buf.len() >= idx + 4 + need {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        let _ = sock.write_all(response).await;
        String::from_utf8_lossy(&buf).to_string()
    });
    (format!("http://{addr}/login"), h)
}

async fn spawn_capture_server() -> (String, tokio::task::JoinHandle<String>) {
    spawn_server_with_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn iphone_safari_profile_forces_ua_headers_and_bridge_on_wire() {
    let mut m = HashMap::new();
    m.insert(
        "biz.opsec.http_profile".to_string(),
        "iphone_safari".to_string(),
    );
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(Some(ruoyi_server::opsec::http_identity_hook));

    let (url, srv) = spawn_capture_server().await;
    let mut spec = HttpRequestSpec::new("GET", &url);
    spec.headers = vec![
        (
            "User-Agent".to_string(),
            "HexStrike-HTTP-Framework/1.0".to_string(),
        ),
        (
            "sec-ch-ua".to_string(),
            "\"Chromium\";v=\"126\"".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    let r = send_http(&spec, None, None).await.expect("send_http");
    assert_eq!(r.status_code, 200);
    let raw = srv.await.unwrap();
    let low = raw.to_ascii_lowercase();
    assert!(!low.contains("hexstrike"), "leaked HexStrike UA: {raw}");
    assert!(
        !low.contains("sec-ch-ua"),
        "leaked Chromium client hint: {raw}"
    );
    assert!(
        low.contains("iphone os 18_7"),
        "expected iPhone UA on wire: {raw}"
    );
    assert!(raw.contains("Version/27.0 Mobile/15E148 Safari/604.1"));
    assert!(
        low.contains("accept-language:"),
        "expected Accept-Language: {raw}"
    );

    // 非工具指纹的普通自定义 UA 在 iphone_safari 下同样强制覆盖为指定 UA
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
        !raw2.contains("InternalApiClient/3.1")
            && raw2.contains("Version/27.0 Mobile/15E148 Safari/604.1"),
        "all UAs must be unified on wire: {raw2}"
    );

    // 若指定了带 curl_cffi>=0.17 的 Python，则额外验证 curl_cffi:safari270_ios 桥接本身（含二进制体与多 Set-Cookie）
    if std::env::var("RUOYI_PYTHON_BIN")
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
    {
        let py = ruoyi_harness::http::ensure_safari_runtime()
            .await
            .expect("curl_cffi runtime ready");
        eprintln!("safari bridge python = {py}");
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nConnection: close\r\nContent-Length: 5\r\n\r\n\x00\xffA\nB";
        let (url3, srv3) = spawn_server_with_response(resp).await;
        let mut spec3 = HttpRequestSpec::new("POST", &url3);
        spec3.body = Some("plain-body".to_string());
        spec3.headers = vec![
            ("User-Agent".to_string(), "sqlmap/1.9".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ];
        let r3 = send_http(&spec3, Some("sid=abc123"), None)
            .await
            .expect("bridge send_http");
        let raw3 = srv3.await.unwrap();
        assert_eq!(
            r3.transport, "curl_cffi:safari270_ios",
            "should use Safari TLS bridge: {r3:?}"
        );
        assert_eq!(r3.status_code, 200);
        assert_eq!(r3.body_len, 5);
        assert_eq!(
            r3.set_cookies.len(),
            2,
            "multi Set-Cookie preserved: {r3:?}"
        );
        assert!(
            raw3.contains("Version/27.0 Mobile/15E148 Safari/604.1"),
            "{raw3}"
        );
        assert!(!raw3.contains("sqlmap"), "{raw3}");
        assert!(
            raw3.to_ascii_lowercase().contains("cookie: sid=abc123"),
            "{raw3}"
        );
        assert_eq!(
            r3.body_sha256,
            ruoyi_core::crypto::sha256_hex(b"\x00\xffA\nB")
        );
        assert_eq!(
            r3.body,
            String::from_utf8_lossy(b"\x00\xffA\nB").to_string()
        );
    }

    assert_eq!(IPHONE_SAFARI_UA.len(), "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1".len());

    // 还原 inherit 避免影响同进程其它测试
    m.insert("biz.opsec.http_profile".to_string(), "inherit".to_string());
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(None);
}
