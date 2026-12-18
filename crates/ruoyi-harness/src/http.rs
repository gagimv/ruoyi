//! 原生 HTTP 执行器（对齐 Pojun `tools_http.go` 的核心能力）：
//! 在 Rust 内直接发请求（走统一出口/代理配置）、结构化回执、任务级 cookie 会话（可跨请求复用，持久化由服务端负责）。

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpRequestSpec {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub timeout_s: u64,
}

impl HttpRequestSpec {
    pub fn new(method: &str, url: &str) -> Self {
        Self {
            method: method.to_string(),
            url: url.to_string(),
            headers: vec![],
            body: None,
            timeout_s: 15,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpReceipt {
    pub url: String,
    pub method: String,
    pub status_code: i64,
    pub headers: Vec<(String, String)>,
    pub set_cookies: Vec<String>,
    /// 截断后的响应正文（最多 64KB，用于回执与流量存储）
    pub body: String,
    pub body_len: usize,
    pub body_sha256: String,
    pub elapsed_ms: u64,
}

const MAX_BODY: usize = 64 * 1024;

/// 发送一次原生 HTTP 请求；`cookie_header` 非空时自动附带 `Cookie` 头；
/// `proxy` 非空时通过指定代理（http/socks5）出网（出口回执 / 代理池）。
pub async fn send_http(
    spec: &HttpRequestSpec,
    cookie_header: Option<&str>,
    proxy: Option<&str>,
) -> Result<HttpReceipt, String> {
    let method = reqwest::Method::from_bytes(spec.method.trim().to_uppercase().as_bytes())
        .map_err(|e| format!("非法 HTTP 方法 {}: {e}", spec.method))?;
    let timeout = std::time::Duration::from_secs(spec.timeout_s.clamp(1, 120));
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .danger_accept_invalid_certs(true);
    if let Some(proxy_url) = proxy {
        if !proxy_url.trim().is_empty() {
            let p = reqwest::Proxy::all(proxy_url.trim())
                .map_err(|e| format!("非法代理地址 {proxy_url}: {e}"))?;
            builder = builder.proxy(p);
        }
    }
    let client = builder
        .build()
        .map_err(|e| format!("构造 HTTP 客户端失败: {e}"))?;
    let mut headers = HeaderMap::new();
    for (k, v) in &spec.headers {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            headers.insert(name, val);
        }
    }
    if let Some(cookie) = cookie_header {
        if !cookie.is_empty() {
            if let Ok(val) = HeaderValue::from_str(cookie) {
                headers.insert(reqwest::header::COOKIE, val);
            }
        }
    }
    let started = Instant::now();
    let mut req = client.request(method.clone(), &spec.url).headers(headers);
    if let Some(body) = &spec.body {
        req = req.body(body.clone());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP 请求失败: {e}"))?;
    let status = resp.status().as_u16() as i64;
    let mut out_headers = Vec::new();
    let mut set_cookies = Vec::new();
    for (name, value) in resp.headers().iter() {
        let v = value.to_str().unwrap_or("").to_string();
        out_headers.push((name.as_str().to_string(), v.clone()));
        if name.as_str().eq_ignore_ascii_case("set-cookie") {
            set_cookies.push(v);
        }
    }
    let full = resp
        .bytes()
        .await
        .map_err(|e| format!("读取响应体失败: {e}"))?;
    let body_len = full.len();
    let body_sha256 = sha256_hex(&full);
    let body = String::from_utf8_lossy(&full[..full.len().min(MAX_BODY)]).to_string();
    Ok(HttpReceipt {
        url: spec.url.clone(),
        method: method.as_str().to_string(),
        status_code: status,
        headers: out_headers,
        set_cookies,
        body,
        body_len,
        body_sha256,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// 把 `Set-Cookie` 响应头合并进 cookie 列表（按 name 覆盖，保留 path 之外的最小语义）。
pub fn merge_set_cookies(jar: &mut Vec<(String, String)>, set_cookies: &[String]) {
    for sc in set_cookies {
        if let Some(pair) = sc.split(';').next() {
            if let Some((k, v)) = pair.split_once('=') {
                let name = k.trim().to_string();
                let value = v.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if let Some(existing) = jar.iter_mut().find(|(n, _)| *n == name) {
                    existing.1 = value;
                } else {
                    jar.push((name, value));
                }
            }
        }
    }
}

pub fn cookie_header(jar: &[(String, String)]) -> String {
    jar.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// 从 `username/password` 字段构造表单或 JSON 登录请求体。
pub fn build_login_body(
    username: &str,
    password: &str,
    user_field: &str,
    pass_field: &str,
    as_json: bool,
) -> (String, String) {
    let uf = if user_field.is_empty() {
        "username"
    } else {
        user_field
    };
    let pf = if pass_field.is_empty() {
        "password"
    } else {
        pass_field
    };
    if as_json {
        (
            "application/json".to_string(),
            serde_json::json!({ uf: username, pf: password }).to_string(),
        )
    } else {
        let encoded = format!(
            "{}={}&{}={}",
            urlencode(uf),
            urlencode(username),
            urlencode(pf),
            urlencode(password)
        );
        ("application/x-www-form-urlencoded".to_string(), encoded)
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_jar_merges_and_formats() {
        let mut jar = Vec::new();
        merge_set_cookies(
            &mut jar,
            &["JSESSIONID=abc123; Path=/; HttpOnly".to_string()],
        );
        merge_set_cookies(&mut jar, &["theme=dark; Path=/".to_string()]);
        merge_set_cookies(&mut jar, &["JSESSIONID=xyz789; Path=/".to_string()]);
        assert_eq!(cookie_header(&jar), "JSESSIONID=xyz789; theme=dark");
        let (ct, body) = build_login_body("admin", "p@ss word", "", "", false);
        assert_eq!(ct, "application/x-www-form-urlencoded");
        assert_eq!(body, "username=admin&password=p%40ss+word");
        let (ct2, body2) = build_login_body("admin", "123", "user", "pass", true);
        assert_eq!(ct2, "application/json");
        assert_eq!(body2, "{\"pass\":\"123\",\"user\":\"admin\"}");
    }
}
