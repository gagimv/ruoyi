//! LLM 厂商知识层 HTTP 接口（对齐 Pojun `/api/llm/{presets,model-meta,url-hint,models,check,probe}`）。
//! 全部挂载在 /business/llm/* 下，沿用管理面鉴权。

use axum::Json;
use axum::extract::{Extension, Query, State};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};

use ruoyi_core::response::RuoYi;

use crate::auth::CurrentUser;
use crate::llm_knowledge as k;
use crate::state::AppState;
use crate::util::{ApiResp, body_str, json_ok};

/// GET /business/llm/presets — 32 个厂商预设
pub async fn llm_presets(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
) -> ApiResp {
    let _ = state;
    json_ok(RuoYi::ok_data(json!({ "presets": k::presets() })))
}

/// GET /business/llm/model-meta?model=xxx&format=openai
pub async fn llm_model_meta(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    let _ = state;
    let model = q.get("model").cloned().unwrap_or_default();
    let format = q.get("format").cloned().unwrap_or_else(|| "openai".into());
    json_ok(RuoYi::ok_data(k::model_meta(&model, &format)))
}

/// POST /business/llm/url-hint — 纯本地归一与协议建议
pub async fn llm_url_hint(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let _ = state;
    let format = body_str(&body, "format");
    let base = body_str(&body, "baseUrl").replace("\\/", "/");
    let model = body_str(&body, "model");
    json_ok(RuoYi::ok_data(k::url_hint(&format, &base, &model)))
}

fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn auth_headers(format: &str, key: &str) -> Vec<(&'static str, String)> {
    if format == "anthropic" {
        vec![
            ("x-api-key", key.to_string()),
            ("anthropic-version", "2023-06-01".into()),
        ]
    } else {
        vec![("Authorization", format!("Bearer {}", key))]
    }
}

fn models_endpoint(format: &str, base: &str) -> String {
    let b = base.trim_end_matches('/');
    match format {
        "anthropic" => format!("{}/v1/models", b),
        _ => format!("{}/models", b),
    }
}

/// POST /business/llm/models — 在线拉取模型列表，失败回退预置
pub async fn llm_models(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let _ = state;
    let format = body_str(&body, "format");
    let base = body_str(&body, "baseUrl").replace("\\/", "/");
    let key = body_str(&body, "apiKey");
    let preset_id = body_str(&body, "presetId");
    let norm = k::normalize_base_url(&format, &base);
    let effective = norm
        .get("normalized")
        .and_then(|v| v.as_str())
        .unwrap_or(&base);
    let client = build_client();
    let mut last_err = String::new();
    let mut result: Option<Vec<String>> = None;

    if !effective.is_empty() && !key.is_empty() {
        let url = models_endpoint(&format, effective);
        let mut req = client.get(&url);
        for (h, v) in auth_headers(&format, &key) {
            req = req.header(h, v);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => {
                    let models: Vec<String> = v
                        .get("data")
                        .and_then(|d| d.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| {
                                    m.get("id").and_then(|x| x.as_str()).map(str::to_string)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if !models.is_empty() {
                        result = Some(models);
                    } else {
                        last_err = "返回空模型列表".into();
                    }
                }
                Err(e) => last_err = format!("解析响应失败：{e}"),
            },
            Ok(resp) => last_err = format!("HTTP {}", resp.status()),
            Err(e) => last_err = e.to_string(),
        }
    } else {
        last_err = "缺少 Base URL 或 Key".into();
    }

    if let Some(models) = result {
        return json_ok(RuoYi::ok_data(
            json!({ "ok": true, "models": models, "source": "fetched" }),
        ));
    }
    let fallback = k::preset_models(&preset_id);
    if !fallback.is_empty() {
        json_ok(RuoYi::ok_data(
            json!({ "ok": true, "models": fallback, "source": "preset", "note": format!("在线拉取失败（{}），已显示预置模型", last_err) }),
        ))
    } else {
        json_ok(RuoYi::ok_data(
            json!({ "ok": false, "models": [], "error": last_err }),
        ))
    }
}

/// POST /business/llm/check — 连通分诊（拉模型列表 + 错误分类讲人话）
pub async fn llm_check(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let _ = state;
    let format = body_str(&body, "format");
    let base = body_str(&body, "baseUrl").replace("\\/", "/");
    let key = body_str(&body, "apiKey");
    let norm = k::normalize_base_url(&format, &base);
    let effective = norm
        .get("normalized")
        .and_then(|v| v.as_str())
        .unwrap_or(&base);
    if effective.is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "ok": false, "status_class": "missing_key", "error_human": "未配置 Base URL" }),
        ));
    }
    if key.is_empty() {
        return json_ok(RuoYi::ok_data(
            json!({ "ok": false, "status_class": "missing_key", "error_human": "未填 API Key，无法调用" }),
        ));
    }
    let client = build_client();
    let url = models_endpoint(&format, effective);
    let mut req = client.get(&url);
    for (h, v) in auth_headers(&format, &key) {
        req = req.header(h, v);
    }
    let started = Instant::now();
    match req.send().await {
        Ok(resp) => {
            let code = resp.status().as_u16() as i64;
            if resp.status().is_success() {
                let models: Vec<String> = resp
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("data").and_then(|d| d.as_array()).cloned())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| {
                                m.get("id").and_then(|x| x.as_str()).map(str::to_string)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                json_ok(RuoYi::ok_data(
                    json!({ "ok": true, "status_class": "ok", "models": models, "latency_ms": started.elapsed().as_millis() as i64 }),
                ))
            } else {
                let (class, human) = k::humanize_check_error(Some(code), "");
                json_ok(RuoYi::ok_data(
                    json!({ "ok": false, "status_class": class, "error_human": human, "status_code": code, "latency_ms": started.elapsed().as_millis() as i64 }),
                ))
            }
        }
        Err(e) => {
            let mut msg = e.to_string();
            if e.is_timeout() {
                msg = format!("连接超时：{msg}");
            }
            let (class, human) = k::humanize_check_error(None, &msg);
            json_ok(RuoYi::ok_data(
                json!({ "ok": false, "status_class": class, "error_human": human, "error": msg, "latency_ms": started.elapsed().as_millis() as i64 }),
            ))
        }
    }
}

/// POST /business/llm/probe — 自动探测可用组合（当前协议 + 备选协议 + 归一地址）
/// 纯只读，不发写库；最多 4 组、每组 8s，返回最佳组合供前端一键修正。
pub async fn llm_probe(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    let _ = state;
    let format = body_str(&body, "format");
    let base = body_str(&body, "baseUrl").replace("\\/", "/");
    let key = body_str(&body, "apiKey");
    let model = body_str(&body, "model");

    let mut combos: Vec<(String, String)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let norm = k::normalize_base_url(&format, &base);
    let normalized = norm
        .get("normalized")
        .and_then(|v| v.as_str())
        .unwrap_or(&base)
        .trim_end_matches('/');
    if !normalized.is_empty() && !combos.iter().any(|(_, b)| b == normalized) {
        combos.push((format.clone(), normalized.to_string()));
        seen.insert(normalized.to_string());
    }
    if let Some(alt) = norm
        .get("suggested_format")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty() && *s != format)
    {
        let alt_norm = k::normalize_base_url(alt, &base);
        let alt_base = alt_norm
            .get("normalized")
            .and_then(|v| v.as_str())
            .unwrap_or(&base)
            .trim_end_matches('/')
            .to_string();
        if !alt_base.is_empty() && seen.insert(alt_base.clone()) && combos.len() < 4 {
            combos.push((alt.to_string(), alt_base));
        }
    }
    // 原始地址兜底
    if !base.is_empty() && seen.insert(base.trim_end_matches('/').to_string()) && combos.len() < 4 {
        combos.push((format.clone(), base.trim_end_matches('/').to_string()));
    }

    let client = build_client();
    let mut attempts = Vec::new();
    let mut best: Option<Value> = None;
    for (provider, b) in combos {
        let url = models_endpoint(&provider, &b);
        let mut req = client.get(&url);
        for (h, v) in auth_headers(&provider, &key) {
            req = req.header(h, v);
        }
        let started = Instant::now();
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                let count = resp
                    .json::<Value>()
                    .await
                    .ok()
                    .and_then(|v| v.get("data").and_then(|d| d.as_array()).map(|a| a.len()))
                    .unwrap_or(0);
                attempts.push(json!({ "provider": provider, "base_url": b, "stage": "models", "ok": true, "models_count": count }));
                if best.is_none() {
                    best = Some(
                        json!({ "provider": provider, "base_url": b, "latency_ms": started.elapsed().as_millis() as i64, "reply": "" }),
                    );
                }
                break;
            }
            Ok(resp) => {
                let (class, human) =
                    k::humanize_check_error(Some(resp.status().as_u16() as i64), "");
                attempts.push(json!({ "provider": provider, "base_url": b, "stage": "models", "ok": false, "status_code": resp.status().as_u16(), "error_class": class, "error": human }));
            }
            Err(e) => {
                let msg = e.to_string();
                let (class, human) = k::humanize_check_error(None, &msg);
                attempts.push(json!({ "provider": provider, "base_url": b, "stage": "models", "ok": false, "error_class": class, "error": human }));
            }
        }
    }
    let suggestion = best.as_ref().map(|b| {
        json!({
            "provider": b["provider"], "base_url": b["base_url"], "reason": "探测到可用组合"
        })
    });
    let ok = best.is_some();
    json_ok(RuoYi::ok_data(json!({
        "ok": ok,
        "normalized": normalized,
        "best": best.unwrap_or_else(|| json!({ "provider": format, "base_url": base, "latency_ms": 0, "reply": "" })),
        "attempts": attempts,
        "suggestion": suggestion,
        "model": model,
    })))
}
