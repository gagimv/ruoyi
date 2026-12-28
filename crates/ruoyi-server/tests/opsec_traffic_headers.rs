//! 流量特征与请求头复查回归测试（DB-free）：
//! 覆盖 send_http 的 iphone_safari 导航/JSON POST 头一致性、无 h2c 升级头、Python urllib 的
//! sitecustomize UA 统一，以及可选 curl_cffi 环境下 curl shim 的 Safari 传输与参数回退不重复发包。

use ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA;
use ruoyi_harness::http::{HttpRequestSpec, send_http};
use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct Captured {
    raw: String,
}

/// 启动本地 HTTP 抓包服务器：返回 (base_url, receiver, JoinHandle)。
/// 每连接完整读取请求头与 Content-Length 请求体后回 200 JSON（带 Connection: close）。
async fn start_capture_server(
    expected_requests: usize,
) -> (String, mpsc::UnboundedReceiver<Captured>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for _ in 0..expected_requests {
            let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(Duration::from_secs(20), listener.accept()).await
            else {
                break;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                loop {
                    if tokio::time::Instant::now() > deadline {
                        break;
                    }
                    let read =
                        tokio::time::timeout(Duration::from_millis(1500), sock.read(&mut chunk))
                            .await;
                    match read {
                        Ok(Ok(n)) if n > 0 => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Ok(s) = std::str::from_utf8(&buf) {
                                if let Some(idx) = s.find("\r\n\r\n") {
                                    let need = s[..idx]
                                        .lines()
                                        .filter_map(|l| l.split_once(':'))
                                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                                        .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                                        .unwrap_or(0);
                                    if buf.len() >= idx + 4 + need {
                                        break;
                                    }
                                }
                            }
                        }
                        _ => break,
                    }
                }
                let raw = String::from_utf8_lossy(&buf).to_string();
                let body = b"{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
                let _ = tx.send(Captured { raw });
            });
        }
    });
    (format!("http://{addr}"), rx)
}

fn find_header<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let head = raw.split("\r\n\r\n").next().unwrap_or("");
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim());
            }
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_http_iphone_safari_nav_vs_json_post_headers_on_wire() {
    let mut m = HashMap::new();
    m.insert(
        "biz.opsec.http_profile".to_string(),
        "iphone_safari".to_string(),
    );
    m.insert(
        "biz.opsec.user_agent".to_string(),
        "ShouldNotLeak/1.0".to_string(),
    );
    ruoyi_server::opsec::sync_http_identity_from_map(&m);
    ruoyi_harness::http::set_http_identity_hook(Some(ruoyi_server::opsec::http_identity_hook));

    // 1) GET 导航（显式带 sqlmap UA + sec-ch-ua + */* Accept）必须全部规整为 Safari 导航头
    let (base, mut rx) = start_capture_server(2).await;
    let mut spec = HttpRequestSpec::new("GET", &format!("{base}/index.html"));
    spec.headers = vec![
        ("User-Agent".to_string(), "sqlmap/1.9".to_string()),
        (
            "sec-ch-ua".to_string(),
            "\"Chromium\";v=\"126\"".to_string(),
        ),
        ("Accept".to_string(), "*/*".to_string()),
    ];
    let r1 = send_http(&spec, None, None).await.expect("send GET");
    assert_eq!(r1.status_code, 200);
    let raw1 = rx.recv().await.expect("captured GET").raw;
    assert_eq!(
        find_header(&raw1, "User-Agent"),
        Some(IPHONE_SAFARI_UA),
        "{raw1}"
    );
    assert!(find_header(&raw1, "sec-ch-ua").is_none(), "{raw1}");
    assert_eq!(
        find_header(&raw1, "Sec-Fetch-Dest"),
        Some("document"),
        "{raw1}"
    );
    assert_eq!(
        find_header(&raw1, "Sec-Fetch-Mode"),
        Some("navigate"),
        "{raw1}"
    );
    assert_eq!(
        find_header(&raw1, "Upgrade-Insecure-Requests"),
        Some("1"),
        "{raw1}"
    );
    assert!(find_header(&raw1, "Accept-Language").is_some(), "{raw1}");
    assert!(find_header(&raw1, "Upgrade").is_none(), "{raw1}");
    assert!(find_header(&raw1, "HTTP2-Settings").is_none(), "{raw1}");

    // 2) JSON POST 必须呈 Safari fetch 形态（不带导航的 Upgrade-Insecure-Requests / document 模式）
    let mut spec2 = HttpRequestSpec::new("POST", &format!("{base}/api/login"));
    spec2.headers = vec![
        ("User-Agent".to_string(), "python-requests/2.32".to_string()),
        ("Content-Type".to_string(), "application/json".to_string()),
    ];
    spec2.body = Some("{\"u\":\"admin\"}".to_string());
    let r2 = send_http(&spec2, None, None).await.expect("send POST");
    assert_eq!(r2.status_code, 200);
    let raw2 = rx.recv().await.expect("captured POST").raw;
    assert_eq!(
        find_header(&raw2, "User-Agent"),
        Some(IPHONE_SAFARI_UA),
        "{raw2}"
    );
    assert_eq!(
        find_header(&raw2, "Sec-Fetch-Dest"),
        Some("empty"),
        "{raw2}"
    );
    assert_eq!(find_header(&raw2, "Sec-Fetch-Mode"), Some("cors"), "{raw2}");
    assert!(
        find_header(&raw2, "Upgrade-Insecure-Requests").is_none(),
        "fetch must not carry Upgrade-Insecure-Requests: {raw2}"
    );

    // 还原全局钩子，不影响其它测试
    ruoyi_harness::http::set_http_identity_hook(None);
    ruoyi_server::opsec::sync_http_identity_from_map(&HashMap::new());
}

fn find_python() -> Option<String> {
    if let Ok(p) = std::env::var("RUOYI_PYTHON_BIN") {
        if !p.trim().is_empty() {
            return Some(p.trim().to_string());
        }
    }
    for cand in ["python3", "python"] {
        if let Ok(o) = std::process::Command::new(cand)
            .arg("-c")
            .arg("import sys; print(sys.version_info[0])")
            .stderr(Stdio::null())
            .output()
        {
            if o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "3" {
                return Some(cand.to_string());
            }
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn python_sitecustomize_unifies_urllib_ua() {
    let Some(py) = find_python() else {
        eprintln!("skip: no python3/python interpreter found");
        return;
    };
    let workdir =
        std::env::temp_dir().join(format!("ruoyi-shim-it-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&workdir).unwrap();
    let shim =
        ruoyi_server::opsec_shim::prepare_shim_dir(&workdir, IPHONE_SAFARI_UA).expect("shim");

    let (base, mut rx) = start_capture_server(1).await;
    let url = format!("{base}/py-urllib");
    let py_code = format!(
        "import urllib.request; r = urllib.request.urlopen({:?}, timeout=10); assert r.status == 200; r.read()",
        url
    );
    let shim_str = shim.to_string_lossy().to_string();
    let out = tokio::process::Command::new(&py)
        .arg("-c")
        .arg(&py_code)
        .env("PYTHONPATH", &shim_str)
        .env("RECON_UA", "OtherBot/1.0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("spawn python");

    assert!(
        out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = rx.recv().await.expect("captured urllib").raw;
    assert_eq!(
        find_header(&raw, "User-Agent"),
        Some(IPHONE_SAFARI_UA),
        "urllib UA must be unified: {raw}"
    );
    assert!(find_header(&raw, "Accept-Language").is_some(), "{raw}");

    let _ = std::fs::remove_dir_all(&workdir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn curl_shim_safari_transport_when_curl_cffi_available() {
    let Some(py) = find_python() else {
        return;
    };
    let probe = tokio::process::Command::new(&py)
        .arg("-c")
        .arg("import curl_cffi")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    if !matches!(probe, Ok(s) if s.success()) {
        eprintln!("skip: curl_cffi not installed for {py} (bridge covered in production warmup)");
        return;
    }

    let workdir = std::env::temp_dir().join(format!(
        "ruoyi-curlshim-it-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&workdir).unwrap();
    let shim =
        ruoyi_server::opsec_shim::prepare_shim_dir(&workdir, IPHONE_SAFARI_UA).expect("shim");
    let curl_py = shim.join("safari_curl.py");

    // 1) POST JSON 经 shim 发包：带 Safari UA、fetch 头、无 Upgrade-Insecure-Requests / h2c 头，-w http_code 正常
    let (base, mut rx) = start_capture_server(1).await;
    let url = format!("{base}/api");
    let out = tokio::process::Command::new(&py)
        .arg(&curl_py)
        .arg("-sS")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-A")
        .arg("sqlmap/1.0")
        .arg("-d")
        .arg("{\"x\":1}")
        .arg("-w")
        .arg(" CODE:%{http_code}")
        .arg(&url)
        .env("PYTHONPATH", shim.to_string_lossy().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run safari_curl.py");
    assert!(
        out.status.success(),
        "safari_curl rc={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(stdout.ends_with(" CODE:200"), "write-out wrong: {stdout}");
    assert!(stdout.contains("{\"ok\":true}"), "{stdout}");
    let raw = rx.recv().await.expect("captured curl").raw;
    assert_eq!(
        find_header(&raw, "User-Agent"),
        Some(IPHONE_SAFARI_UA),
        "{raw}"
    );
    assert_eq!(find_header(&raw, "Sec-Fetch-Dest"), Some("empty"), "{raw}");
    assert!(
        find_header(&raw, "Upgrade-Insecure-Requests").is_none(),
        "{raw}"
    );
    assert!(find_header(&raw, "Upgrade").is_none(), "{raw}");
    assert!(find_header(&raw, "HTTP2-Settings").is_none(), "{raw}");

    // 2) 不支持的高级参数必须在发包前以 93 退出（不发出任何 HTTP 请求，杜绝重复打目标）
    let out2 = tokio::process::Command::new(&py)
        .arg(&curl_py)
        .arg("-F")
        .arg("file=@x.bin")
        .arg(format!("{base}/multipart"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .expect("run multipart preflight");
    assert_eq!(
        out2.status.code(),
        Some(ruoyi_server::opsec_shim::CURL_UNSUPPORTED_EXIT),
        "unsupported flags must exit 93 pre-flight: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    // 3) 启动器脚本语法有效（POSIX sh -n）
    #[cfg(unix)]
    {
        let curl_script = shim.join("curl");
        let check = tokio::process::Command::new("sh")
            .arg("-n")
            .arg(&curl_script)
            .output()
            .await
            .expect("sh -n");
        assert!(check.status.success());
    }

    let _ = std::fs::remove_dir_all(&workdir);
}
