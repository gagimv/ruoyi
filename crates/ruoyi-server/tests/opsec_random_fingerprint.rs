//! random 指纹档位本地抓包回归测试（DB-free、仅打 127.0.0.1，不依赖外网）：
//! - 验证 `random` 档下 `send_http` 连续多次请求在线上产生不同 UA、不同传输档案；
//! - 对走 curl_cffi 桥的请求逐一核对 `transport`（实际 impersonate）与线上 UA、sec-ch-ua 严格同族；
//! - 验证明文 HTTP 不发出 h2c 升级头（Upgrade / HTTP2-Settings），Cookie 正常透传；
//! - 验证 `iphone_safari` 固定档行为不受 random 开关影响。

use ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA;
use ruoyi_harness::http::{HttpRequestSpec, send_http};
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

async fn start_capture_server(n: usize) -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for _ in 0..n {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_secs(20), listener.accept()).await
            else {
                break;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    let read =
                        tokio::time::timeout(Duration::from_millis(1500), sock.read(&mut chunk))
                            .await;
                    match read {
                        Ok(Ok(k)) if k > 0 => {
                            buf.extend_from_slice(&chunk[..k]);
                            if let Ok(s) = std::str::from_utf8(&buf) {
                                if s.contains("\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
                let raw = String::from_utf8_lossy(&buf).to_string();
                let body = b"{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = tx.send(raw);
            });
        }
    });
    (format!("http://{addr}"), rx)
}

fn header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .lines()
        .skip(1)
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case(name) {
                Some(v.trim())
            } else {
                None
            }
        })
}

fn fam_of_transport(t: &str) -> &'static str {
    if t.contains("firefox") {
        "firefox"
    } else if t.contains("safari") {
        "safari"
    } else {
        "chrome"
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_profile_changes_ua_transport_and_keeps_headers_coherent() {
    let mut m = HashMap::new();
    m.insert("biz.opsec.http_profile".to_string(), "random".to_string());
    m.insert(
        "biz.opsec.user_agent".to_string(),
        "FixedBot/1.0".to_string(),
    );
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(Some(ruoyi_server::opsec::http_identity_hook));

    assert!(ruoyi_harness::http::random_fp_enabled());
    assert!(ruoyi_harness::http::safari_tls_enabled());

    const N: usize = 12;
    let (base, mut rx) = start_capture_server(N).await;
    let mut receipts = Vec::new();
    for i in 0..N {
        let mut spec = HttpRequestSpec::new("GET", &format!("{base}/fp/{i}"));
        spec.headers = vec![
            ("User-Agent".to_string(), "sqlmap/1.9".to_string()),
            (
                "sec-ch-ua".to_string(),
                "\"Chromium\";v=\"120\"".to_string(),
            ),
            ("Accept".to_string(), "*/*".to_string()),
        ];
        let r = send_http(&spec, Some("sid=random-test"), None)
            .await
            .expect("send_http random");
        assert_eq!(r.status_code, 200, "transport={}", r.transport);
        receipts.push(r);
    }

    let mut uas = HashSet::new();
    let mut transports = HashSet::new();
    let mut bridge_count = 0usize;
    for (i, r) in receipts.iter().enumerate() {
        let raw = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("capture timeout")
            .expect("capture channel");
        let ua = header(&raw, "User-Agent").expect("UA on wire").to_string();
        assert_ne!(ua, "FixedBot/1.0");
        assert!(!ua.contains("sqlmap"), "caller UA must not leak: {raw}");
        assert!(ua.contains("Mozilla/5.0"), "browser UA expected: {ua}");
        assert!(!raw.contains("FixedBot/1.0"));
        assert_eq!(header(&raw, "Cookie"), Some("sid=random-test"), "{raw}");
        assert!(header(&raw, "Upgrade").is_none(), "no h2c upgrade: {raw}");
        assert!(
            header(&raw, "HTTP2-Settings").is_none(),
            "no h2c settings: {raw}"
        );

        if r.transport.starts_with("curl_cffi:") {
            bridge_count += 1;
            // random 基线池含 12 个具体浏览器档案（含 safari270_ios），抽中任意一个都合法，只要线上 JA3/JA4 随机且 UA 同族
            assert_ne!(
                r.transport, "curl_cffi:random",
                "transport must record concrete base profile"
            );
            let tfam = fam_of_transport(&r.transport);
            match tfam {
                "firefox" => {
                    assert!(
                        ua.contains("Firefox/"),
                        "firefox profile UA mismatch {ua} vs {}",
                        r.transport
                    );
                    assert!(
                        header(&raw, "sec-ch-ua").is_none(),
                        "firefox must not send sec-ch-ua: {raw}"
                    );
                }
                "safari" => {
                    assert!(
                        ua.contains("Safari/") && !ua.contains("Chrome/"),
                        "safari profile UA mismatch {ua} vs {}",
                        r.transport
                    );
                    assert!(
                        header(&raw, "sec-ch-ua").is_none(),
                        "safari must not send sec-ch-ua: {raw}"
                    );
                }
                _ => {
                    assert!(
                        ua.contains("Chrome/"),
                        "chrome profile UA mismatch {ua} vs {}",
                        r.transport
                    );
                    let ch = header(&raw, "sec-ch-ua").unwrap_or("");
                    let ver = ua
                        .split("Chrome/")
                        .nth(1)
                        .and_then(|s| s.split('.').next())
                        .unwrap_or("");
                    assert!(
                        ch.contains(&format!("v=\"{ver}\"")),
                        "sec-ch-ua {ch} must match UA version {ver}"
                    );
                }
            }
        }
        let _ = i;
        uas.insert(ua);
        transports.insert(r.transport.clone());
    }

    assert!(
        uas.len() >= 3,
        "expected varying on-wire UAs, got {}: {uas:?}",
        uas.len()
    );
    if bridge_count >= N {
        assert!(
            transports.len() >= 2,
            "expected multiple concrete browser transports, got {transports:?}"
        );
    }

    // 切回 iphone_safari：random 立即关闭且恢复固定 Safari UA
    m.insert(
        "biz.opsec.http_profile".to_string(),
        "iphone_safari".to_string(),
    );
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    assert!(!ruoyi_harness::http::random_fp_enabled());

    let mut fixed_h = Vec::new();
    let fixed_ua = ruoyi_domain::opsec_audit::apply_http_profile("iphone_safari", "", &mut fixed_h);
    assert_eq!(fixed_ua.as_deref(), Some(IPHONE_SAFARI_UA));

    ruoyi_harness::http::set_http_identity_hook(None);
    let mut reset = HashMap::new();
    reset.insert("biz.opsec.http_profile".to_string(), "inherit".to_string());
    ruoyi_server::opsec::sync_http_identity_from_map(&reset);
}
