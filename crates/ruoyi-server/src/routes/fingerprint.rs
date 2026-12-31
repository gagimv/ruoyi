//! 指纹库 Web API：状态（规则按来源计数/FOFA 就绪/结果统计）、规则名、识别结果浏览、
//! 上游规则更新（热加载）、手动指纹扫描、自学习规则写入与 FOFA/Quake 外部反查。
//! 响应全部遵循若依格式（`code/msg/data` 或 `code/rows/total` 由 `RuoYi` 统一封装）。

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::{Extension, Json};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::now_string;
use serde_json::{Value, json};

use crate::auth::{CurrentUser, require};
use crate::fingerprint::{
    self, FpMatch, FpRule, SOURCE_LEARNED, Snapshot, StatsQuery, external_creds,
};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};

const UPDATE_PERM: &str = "business:task:query";

fn upstream_guard() -> &'static tokio::sync::Mutex<()> {
    static G: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    G.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn http_client(timeout_secs: u64) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(15))
        .user_agent("Mozilla/5.0 (compatible; FpRuleUpdater/1.0)")
        .build()
        .map_err(|e| format!("HTTP 客户端构建失败: {e}"))
}

/// GET /business/fingerprint/status
pub async fn status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let tid = q.get("task").and_then(|v| v.parse::<i64>().ok());
    let db = state.db.clone();
    let st_state = state.clone();
    let st = tokio::task::spawn_blocking(move || {
        fingerprint::stats_json(&db, &st_state, &StatsQuery { task_id: tid })
    })
    .await
    .map_err(|e| ApiError::error(format!("统计任务失败: {e}")))?;
    json_ok(RuoYi::ok_data(st))
}

/// GET /business/fingerprint/rules?source=default|upstream|learned
pub async fn rules(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let src = q.get("source").cloned().unwrap_or_default();
    let db = state.db.clone();
    let s2 = src.clone();
    let names = tokio::task::spawn_blocking(move || fingerprint::rule_names(&db, &s2))
        .await
        .map_err(|e| ApiError::error(format!("读取规则失败: {e}")))?;
    let count = names.len();
    json_ok(RuoYi::ok_data(
        json!({ "source": src, "count": count, "names": names }),
    ))
}

/// GET /business/fingerprint/results?task=&limit=&component=&target=
pub async fn results(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q.get("task").and_then(|v| v.parse::<i64>().ok());
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(200);
    let comp = q.get("component").cloned().unwrap_or_default();
    let target = q.get("target").cloned().unwrap_or_default();
    let rows = fingerprint::results_json(&state.db, task_id, limit, &comp, &target);
    let count = rows.len();
    json_ok(RuoYi::ok_data(json!({ "count": count, "results": rows })))
}

/// GET /business/fingerprint/exp-queue
pub async fn exp_queue(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let items = fingerprint::exp_queue_json(&state.db);
    let count = items.len();
    json_ok(RuoYi::ok_data(
        json!({ "count": count, "items": items, "note": "EXP 队列只取 high/medium 置信度组件" }),
    ))
}

async fn run_upstream_update(state: &AppState) -> Result<Value, String> {
    let _guard = upstream_guard()
        .try_lock()
        .map_err(|_| "上游规则更新正在进行中，请稍后查看".to_string())?;
    let client = http_client(150)?;
    let resp = client
        .get(fingerprint::UPSTREAM_TARBALL_URL)
        .send()
        .await
        .map_err(|e| format!("下载上游规则包失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("下载上游规则包失败: HTTP {}", resp.status()));
    }
    if resp.content_length().unwrap_or(0) > 96 * 1024 * 1024 {
        return Err("上游规则包过大（>96MB）".into());
    }
    let gz_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("读取上游规则包失败: {e}"))?;
    if gz_bytes.len() > 96 * 1024 * 1024 {
        return Err("上游规则包过大（>96MB）".into());
    }

    let db = state.db.clone();
    let parsed = tokio::task::spawn_blocking(move || -> Result<(usize, usize, usize), String> {
        let files = fingerprint::extract_upstream_yaml_from_tar_gz(&gz_bytes)?;
        let file_count = files.len();
        if file_count == 0 {
            return Err("上游包内未找到 web-fingerprint YAML 规则文件".into());
        }
        let rules = fingerprint::rules_from_upstream_files(&files);
        if rules.is_empty() {
            return Err("上游规则文件均未解析出有效 Web 规则，已保留原有规则".into());
        }
        let n = fingerprint::replace_upstream_rules(&db, rules)
            .map_err(|e| format!("写入上游规则失败: {e}"))?;
        Ok((file_count, n, n))
    })
    .await
    .map_err(|e| format!("解析上游规则异常: {e}"))??;

    let lib = fingerprint::current_library(&state.db);
    Ok(json!({
        "ok": true,
        "loaded": lib.loaded,
        "upstreamRules": parsed.1,
        "files": parsed.0,
    }))
}

/// POST /business/fingerprint/update —— 从上游 FingerprintHub 拉取规则并热加载。
pub async fn update(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, UPDATE_PERM)?;
    match run_upstream_update(&state).await {
        Ok(v) => json_ok(RuoYi::ok_data(v)),
        Err(err) => {
            let cur = fingerprint::current_library(&state.db).loaded;
            json_ok(RuoYi::ok_data(
                json!({ "ok": false, "loaded": cur, "error": err }),
            ))
        }
    }
}

fn parse_str_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                vec![]
            } else {
                vec![s.trim().to_string()]
            }
        }
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn build_rule_from_body(body: &Value, source: &str) -> Result<FpRule, ApiError> {
    let name = body_str(body, "name").trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad_request("规则名称 name 不能为空"));
    }
    if name.len() > 200 {
        return Err(ApiError::bad_request("规则名称过长"));
    }
    let product = {
        let p = body_str(body, "product").trim().to_string();
        if p.is_empty() { name.clone() } else { p }
    };
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    if let Some(hm) = body.get("headers").and_then(|v| v.as_object()) {
        for (k, v) in hm {
            if let Some(vs) = v.as_str() {
                headers.insert(k.clone(), vs.to_string());
            }
        }
    }
    let favicon_mmh3: Vec<i32> = match body.get("faviconMmh3").or_else(|| body.get("favicon_mmh3"))
    {
        Some(Value::Number(n)) => n.as_i64().map(|x| x as i32).into_iter().collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_i64())
            .map(|x| x as i32)
            .collect(),
        _ => Vec::new(),
    };
    let status_code: Vec<i64> = match body.get("statusCode").or_else(|| body.get("status_code")) {
        Some(Value::Number(n)) => n.as_i64().into_iter().collect(),
        Some(Value::Array(arr)) => arr.iter().filter_map(|x| x.as_i64()).collect(),
        _ => Vec::new(),
    };
    let mut r = FpRule {
        name,
        product,
        vendor: body_str(body, "vendor").trim().to_string(),
        category: {
            let c = body_str(body, "category").trim().to_string();
            if c.is_empty() { "custom".into() } else { c }
        },
        source: source.to_string(),
        headers,
        body: parse_str_list(body.get("body")),
        body_regex: parse_str_list(body.get("bodyRegex").or_else(|| body.get("body_regex"))),
        title: body_str(body, "title").trim().to_string(),
        favicon_mmh3,
        favicon_md5: parse_str_list(body.get("faviconMd5")),
        status_code,
        version_regex: body
            .get("versionRegex")
            .and_then(|v| v.as_str())
            .or_else(|| body.get("version_regex").and_then(|v| v.as_str()))
            .unwrap_or("")
            .trim()
            .to_string(),
        header_contains: parse_str_list(body.get("headerContains")),
        header_regex: parse_str_list(body.get("headerRegex")),
    };
    r.version_regex = r.version_regex.trim().to_string();
    // 校验正则合法性，避免写入坏正则
    for rx in &r.body_regex {
        regex::Regex::new(rx)
            .map_err(|e| ApiError::bad_request(format!("bodyRegex 非法正则: {e}")))?;
    }
    if !r.title.is_empty() {
        regex::Regex::new(&r.title)
            .map_err(|e| ApiError::bad_request(format!("title 非法正则: {e}")))?;
    }
    let has_feature = !r.body.is_empty()
        || !r.body_regex.is_empty()
        || !r.headers.is_empty()
        || !r.title.is_empty()
        || !r.header_contains.is_empty()
        || !r.header_regex.is_empty()
        || !r.favicon_mmh3.is_empty()
        || !r.status_code.is_empty();
    if !has_feature {
        return Err(ApiError::bad_request(
            "至少需要一项匹配特征（body / headers / title / bodyRegex / faviconMmh3 等）",
        ));
    }
    Ok(r)
}

/// POST /business/fingerprint/learn —— 写入自学习规则并热加载。
pub async fn learn(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, UPDATE_PERM)?;
    let r = build_rule_from_body(&body, SOURCE_LEARNED)?;
    fingerprint::upsert_learned_rule(&state.db, &r).map_err(db_err)?;
    let loaded = fingerprint::current_library(&state.db).loaded;
    json_ok(RuoYi::ok_msg_data(
        "自学习规则已写入并热加载",
        json!({ "ok": true, "name": r.name, "loaded": loaded }),
    ))
}

/// POST /business/fingerprint/scan —— 对指定 URL（须通过 scope 守卫）执行确定性指纹扫描并落库。
pub async fn scan(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut target = body_str(&body, "url").trim().to_string();
    if target.is_empty() {
        return Err(ApiError::bad_request("请填写要扫描的目标 URL"));
    }
    if !target.starts_with("http://") && !target.starts_with("https://") {
        target = format!("http://{target}");
    }
    let task_id = body_i64(&body, "taskId").max(0);
    crate::routes::tools::scope_guard_paced(&state, task_id, &target)
        .await
        .map_err(|e| ApiError::bad_request(e.msg))?;

    let spec = ruoyi_harness::http::HttpRequestSpec {
        method: "GET".into(),
        url: target.clone(),
        headers: Vec::new(),
        body: None,
        timeout_s: 12,
    };
    let tctx = crate::cf_bypass::TargetHttpContext {
        task_id,
        actor: user.user_name.clone(),
        session: String::new(),
        allow_browser_solve: false,
    };
    let t = crate::cf_bypass::send_target_http(&state, &spec, None, &tctx)
        .await
        .map_err(|e| ApiError::warn(format!("目标探测失败: {e}")))?;
    let r = &t.receipt;
    let snap = Snapshot {
        target: &r.url,
        status: r.status_code,
        headers: &r.headers,
        set_cookies: &r.set_cookies,
        body: &r.body,
        favicon: None,
    };
    let lib = fingerprint::current_library(&state.db);
    let matches = fingerprint::match_snapshot(&lib, &snap);
    let saved = fingerprint::save_matches(&state.db, task_id, &matches);
    let hm = matches
        .iter()
        .filter(|m| m.confidence == "high" || m.confidence == "medium")
        .count();
    json_ok(RuoYi::ok_data(json!({
        "ok": true,
        "target": r.url,
        "statusCode": r.status_code,
        "count": matches.len(),
        "highMediumCount": hm,
        "saved": saved,
        "matches": matches,
    })))
}

fn build_external_queries(body: &Value, fofa: bool) -> String {
    let q = body_str(body, "query").trim().to_string();
    if !q.is_empty() {
        return q;
    }
    let icon = body_i64(body, "faviconMmh3");
    if icon != 0 {
        return if fofa {
            format!("icon_hash=\"{icon}\"")
        } else {
            format!("favicon:\"{icon}\"")
        };
    }
    let prod = body_str(body, "product").trim().to_string();
    if !prod.is_empty() {
        return if fofa {
            format!("body=\"{prod}\"")
        } else {
            format!("app:\"{prod}\"")
        };
    }
    String::new()
}

async fn run_fofa(
    client: &reqwest::Client,
    creds: &fingerprint::ExternalCreds,
    query: &str,
    limit: usize,
) -> Result<Vec<(String, String, String)>, String> {
    let url = fingerprint::fofa_search_url(creds, query, limit);
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("FOFA 请求失败: {e}"))?;
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("FOFA 响应解析失败: {e}"))?;
    fingerprint::parse_fofa_response(&v)
}

async fn run_quake(
    client: &reqwest::Client,
    creds: &fingerprint::ExternalCreds,
    query: &str,
    limit: usize,
) -> Result<Vec<(String, String, String)>, String> {
    let body = fingerprint::quake_request_body(query, limit);
    let resp = client
        .post("https://quake.360.net/api/v3/search/quake_service")
        .header("X-QuakeToken", &creds.quake_key)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("Quake 请求失败: {e}"))?;
    let v: Value = resp
        .json()
        .await
        .map_err(|e| format!("Quake 响应解析失败: {e}"))?;
    fingerprint::parse_quake_response(&v)
}

/// POST /business/fingerprint/lookup-external —— 使用 FOFA / Quake 反查同源资产并写入指纹中间层表（source=external）。
pub async fn lookup_external(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let creds = external_creds(&state);
    let engine = {
        let e = body_str(&body, "engine").trim().to_ascii_lowercase();
        if e.is_empty() { "auto".to_string() } else { e }
    };
    if !creds.external_ready() {
        return Err(ApiError::bad_request(
            "尚未配置 FOFA / Quake 凭据：请在「系统配置」设置 biz.fingerprint.fofa_email 与 biz.fingerprint.fofa_api_key，或 biz.fingerprint.quake_token",
        ));
    }
    let limit = body_i64(&body, "limit").max(1).clamp(1, 50) as usize;
    let task_id = body_i64(&body, "taskId").max(0);
    let icon = body_i64(&body, "faviconMmh3");
    let client = http_client(30).map_err(ApiError::warn)?;

    let mut rows: Vec<FpMatch> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    if engine == "auto" || engine == "fofa" {
        if creds.fofa_ready() {
            let q = build_external_queries(&body, true);
            if !q.is_empty() {
                match run_fofa(&client, &creds, &q, limit).await {
                    Ok(hits) => {
                        for (target, comp, ver) in hits {
                            rows.push(FpMatch {
                                target,
                                component: comp,
                                vendor: String::new(),
                                category: "external".into(),
                                version: ver,
                                confidence: "medium".into(),
                                evidence: vec!["engine:fofa".into(), format!("query:{q}")],
                                source: "external".into(),
                                favicon_mmh3: icon,
                            });
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        } else if engine == "fofa" {
            errors.push("FOFA 未配置 email/api_key".into());
        }
    }
    if engine == "auto" || engine == "quake" {
        if creds.quake_ready() {
            let q = build_external_queries(&body, false);
            if !q.is_empty() {
                match run_quake(&client, &creds, &q, limit).await {
                    Ok(hits) => {
                        for (target, comp, ver) in hits {
                            rows.push(FpMatch {
                                target,
                                component: comp,
                                vendor: String::new(),
                                category: "external".into(),
                                version: ver,
                                confidence: "medium".into(),
                                evidence: vec!["engine:quake".into(), format!("query:{q}")],
                                source: "external".into(),
                                favicon_mmh3: icon,
                            });
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
        } else if engine == "quake" {
            errors.push("Quake 未配置 token".into());
        }
    }
    let saved = fingerprint::save_matches(&state.db, task_id, &rows);
    let count = rows.len();
    json_ok(RuoYi::ok_data(json!({
        "count": count,
        "saved": saved,
        "results": rows,
        "errors": errors,
        "createTime": now_string(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_rule_from_body_validates_and_parses() {
        let ok = build_rule_from_body(
            &json!({ "name": "CustomA", "body": "marker-x", "title": "Custom A" }),
            "learned",
        )
        .expect("valid rule");
        assert_eq!(ok.product, "CustomA");
        assert_eq!(ok.body, vec!["marker-x"]);
        assert_eq!(ok.category, "custom");

        assert!(build_rule_from_body(&json!({ "body": "x" }), "learned").is_err());
        assert!(build_rule_from_body(&json!({ "name": "NoFeat" }), "learned").is_err());
        assert!(
            build_rule_from_body(&json!({ "name": "BadRe", "bodyRegex": "[" }), "learned").is_err()
        );
        assert!(
            build_rule_from_body(&json!({ "name": "BadTitle", "title": "(" }), "learned").is_err()
        );
    }

    #[test]
    fn external_queries_prefer_explicit_then_icon_then_product() {
        assert_eq!(
            build_external_queries(&json!({ "query": "app:\"x\"" }), true),
            "app:\"x\""
        );
        assert_eq!(
            build_external_queries(&json!({ "faviconMmh3": -123 }), true),
            "icon_hash=\"-123\""
        );
        assert_eq!(
            build_external_queries(&json!({ "faviconMmh3": -123 }), false),
            "favicon:\"-123\""
        );
        assert_eq!(
            build_external_queries(&json!({ "product": "nginx" }), true),
            "body=\"nginx\""
        );
        assert_eq!(
            build_external_queries(&json!({ "product": "nginx" }), false),
            "app:\"nginx\""
        );
        assert_eq!(build_external_queries(&json!({}), true), "");
    }
}
