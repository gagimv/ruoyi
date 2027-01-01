//! 平台工具与治理接口：原生 HTTP 工具 + cookie 会话、流量记录/回放、证据附件、漏洞流量绑定/复测/回归/谱系、
//! 拦截审批队列（规则 + 启发式安全裁判）、凭据池、操作约束、Program Profile、公司范围、工作区文件、宿主环境体检。

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_i64, body_str, db_err, json_ok};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{format_ts, now_millis, now_string};
use ruoyi_domain::{
    check_asset, check_command, check_http, judge_heuristic, scope_allows_host, validate_finding,
    validate_scope_entry,
};
use ruoyi_harness::http::{
    HttpReceipt, HttpRequestSpec, build_login_body, cookie_header, merge_set_cookies,
    send_http_resilient,
};
use ruoyi_store::db::parse_ids;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};

// ==================== 通用辅助 ====================

pub(crate) fn parse_headers(v: Option<&Value>) -> Vec<(String, String)> {
    match v {
        Some(Value::Object(map)) => map
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    v.as_str()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| v.to_string()),
                )
            })
            .collect(),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|x| {
                let a = x.as_array()?;
                Some((
                    a.first()?.as_str()?.to_string(),
                    a.get(1)?.as_str()?.to_string(),
                ))
            })
            .collect(),
        _ => vec![],
    }
}

pub(crate) fn host_of_url(url: &str) -> String {
    ruoyi_domain::scope::extract_host(url).unwrap_or_default()
}

pub(crate) fn path_of_url(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    match rest.find('/') {
        Some(i) => rest[i..].split('?').next().unwrap_or("/").to_string(),
        None => "/".to_string(),
    }
}

fn host_pattern_match(host: &str, pattern: &str) -> bool {
    let h = scope_host_canon(host);
    let p = pattern.trim().to_lowercase();
    if p.is_empty() {
        return false;
    }
    if p == "*" {
        return true;
    }
    if p.contains('/') {
        return ruoyi_domain::cidr_contains_any(&p, &h);
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return h == suffix || h.ends_with(&format!(".{suffix}"));
    }
    h == p
}

pub(crate) fn scope_host_canon(host: &str) -> String {
    let h = ruoyi_domain::scope::normalize_host(host);
    ruoyi_domain::canonical_ip_literal(&h).unwrap_or(h)
}

pub(crate) fn program_profile_of(state: &AppState, task_id: i64) -> Option<Value> {
    state
        .db
        .query_one(
            "SELECT profile_id AS profileId, task_id AS taskId, program_name AS programName, platform, allowed_hosts AS allowedHosts, denied_hosts AS deniedHosts, max_concurrent AS maxConcurrent, window_start AS windowStart, window_end AS windowEnd, dry_run AS dryRun, rps, allow_race AS allowRace, bug_bounty AS bugBounty, recheck_redirect AS recheckRedirect, remark FROM biz_program_profile WHERE task_id = ?",
            &[json!(task_id)],
        )
        .ok()
        .flatten()
}

/// Program Profile 自动附加请求头（X-Bug-Bounty 等）。
pub(crate) fn program_extra_headers(state: &AppState, task_id: i64) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(pp) = program_profile_of(state, task_id) {
        let bb = pp["bugBounty"].as_str().unwrap_or("").trim().to_string();
        let platform = pp["platform"].as_str().unwrap_or("").trim().to_string();
        let program = pp["programName"].as_str().unwrap_or("").trim().to_string();
        let value = if !bb.is_empty() {
            bb
        } else if !platform.is_empty() && !program.is_empty() {
            format!("{platform}/{program}")
        } else if !program.is_empty() {
            program
        } else {
            String::new()
        };
        if !value.is_empty() {
            out.push(("X-Bug-Bounty".into(), value));
        }
    }
    out
}

pub(crate) fn program_max_concurrent(state: &AppState, task_id: i64) -> i64 {
    let program = program_profile_of(state, task_id)
        .map(|pp| pp["maxConcurrent"].as_i64().unwrap_or(2))
        .unwrap_or(0);
    // 资源并发限制开启时，单任务 HTTP 并发同时受 biz.resource.concurrency_limit 约束
    let (enabled, _workers, limit) = crate::engine::resource_limits(state);
    if enabled && limit > 0 {
        if program > 0 {
            program.min(limit)
        } else {
            limit
        }
    } else {
        program
    }
}

/// 范围强制开关。
///
/// 默认关闭（开放授权）：用户输入的所有目标——任意 IPv4 / IPv6 主机、域名、URL——都视为
/// 已授权，不要求任务先登记并批准 scope。需要恢复严格范围校验时，设置系统设置
/// `biz.scope.enforce = "true"`，或环境变量 `RUOYI_SCOPE_ENFORCE=1` / `true`。
pub fn scope_enforced(state: &AppState) -> bool {
    if std::env::var("RUOYI_SCOPE_ENFORCE")
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
    {
        return true;
    }
    state
        .settings
        .lock()
        .get("biz.scope.enforce")
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// 请求发出前的硬校验：任务授权范围 + Program Profile（denied/allowed/dry-run/时间窗口）。
/// 默认开放授权（scope_enforced=false）时跳过任务 scope 与 RoE require_scope 检查，
/// 任意 IPv4/IPv6/域名均视为已授权；Program Profile 的显式拒绝名单 / dry-run / 时间窗仍然生效。
fn scope_guard_precheck(
    state: &AppState,
    task_id: i64,
    url_or_host: &str,
) -> Result<(String, f64), ApiError> {
    let enforce = scope_enforced(state);
    let cidr_token = if url_or_host.contains("://") {
        None
    } else {
        ruoyi_domain::canonical_cidr(url_or_host).map(|(c, _)| c)
    };
    let host = if url_or_host.contains("://") {
        scope_host_canon(&host_of_url(url_or_host))
    } else {
        scope_host_canon(&ruoyi_domain::scope::normalize_host(url_or_host))
    };
    if host.is_empty() {
        return Err(ApiError::bad_request("无法解析目标主机"));
    }
    let mut pp_rps = 0.0f64;
    if let Some(pp) = program_profile_of(state, task_id) {
        pp_rps = pp["rps"].as_f64().unwrap_or(0.0);
        let denied: Vec<String> = pp["deniedHosts"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        if denied.iter().any(|p| host_pattern_match(&host, p)) {
            let _ = state.db.insert_scope_violation(
                task_id,
                &host,
                "Program Profile 拒绝名单命中，请求未发出",
            );
            return Err(ApiError::forbidden(format!(
                "[program_blocked] 主机 {host} 命中 Program Profile 拒绝名单，请求未发出"
            )));
        }
        let allowed: Vec<String> = pp["allowedHosts"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        if !allowed.is_empty() && !allowed.iter().any(|p| host_pattern_match(&host, p)) {
            let _ = state.db.insert_scope_violation(
                task_id,
                &host,
                "不在 Program Profile 允许名单，请求未发出",
            );
            return Err(ApiError::forbidden(format!(
                "[program_blocked] 主机 {host} 不在 Program Profile 允许名单，请求未发出"
            )));
        }
        if pp["dryRun"].as_i64().unwrap_or(0) != 0 {
            return Err(ApiError::forbidden(
                "[program_blocked] Program Profile 处于 dry-run 模式，仅允许登记不允许发包",
            ));
        }
        let ws = pp["windowStart"].as_str().unwrap_or("");
        let we = pp["windowEnd"].as_str().unwrap_or("");
        if !ws.is_empty() && !we.is_empty() {
            let now = now_string();
            if now < ws.to_string() || now > we.to_string() {
                return Err(ApiError::forbidden(format!(
                    "[program_blocked] 当前时间不在 Program Profile 测试窗口（{ws} ~ {we}）内"
                )));
            }
        }
        // 目标级 RPS 在函数末尾与 RoE 全局限速合并取更严格者统一执行
    }
    // RoE 全局授权时间窗（fail-closed：配置了时间窗就必须在窗口内）
    let (roe_ws, roe_we, roe_require_scope, roe_max_rps) = {
        let st = state.settings.lock();
        let g = |k: &str| st.get(k).cloned().unwrap_or_default();
        (
            g("biz.roe.window_start"),
            g("biz.roe.window_end"),
            g("biz.roe.require_scope") != "false",
            g("biz.roe.max_rps").parse::<f64>().unwrap_or(0.0),
        )
    };
    if !roe_ws.is_empty() && !roe_we.is_empty() {
        let now = now_string();
        if now < roe_ws || now > roe_we {
            let _ = state.db.insert_scope_violation(
                task_id,
                &host,
                &format!("当前时间不在 RoE 授权时间窗（{roe_ws} ~ {roe_we}）"),
            );
            return Err(ApiError::forbidden(format!(
                "[roe_blocked] 当前时间 {now} 不在 RoE 授权时间窗（{roe_ws} ~ {roe_we}）内，请求未发出"
            )));
        }
    }
    let scopes = state.db.list_scopes(task_id).map_err(db_err)?;
    let has_scope = scopes
        .iter()
        .any(|s| ruoyi_domain::is_authorized(&s.state, &s.source));
    if enforce && roe_require_scope && !has_scope {
        let _ = state.db.insert_scope_violation(
            task_id,
            &host,
            "任务尚无已批准范围，RoE fail-closed 拒绝发包",
        );
        return Err(ApiError::forbidden(format!(
            "[roe_blocked] 任务尚无已批准 scope（RoE fail-closed），目标 {host} 请求未发出：请先由运营者登记并批准范围，或关闭 biz.roe.require_scope"
        )));
    }
    let scope_ok = match &cidr_token {
        Some(c) => ruoyi_domain::scope_allows_cidr(&scopes, c),
        None => scope_allows_host(&scopes, &host),
    };
    if enforce && has_scope && !scope_ok {
        let shown = cidr_token.as_deref().unwrap_or(&host);
        let _ = state
            .db
            .insert_scope_violation(task_id, shown, "不在本任务已批准范围，请求未发出");
        return Err(ApiError::forbidden(format!(
            "[scope_blocked] 目标 {host} 不在本任务已授权 scope 内：请求未发出，请先由运营者批准范围"
        )));
    }
    // 限速（硬约束）：Program Profile 的 rps 与 RoE 全局 max_rps 同时配置时取更严格者
    let eff_rps = if pp_rps > 0.0 && roe_max_rps > 0.0 {
        pp_rps.min(roe_max_rps)
    } else if pp_rps > 0.0 {
        pp_rps
    } else {
        roe_max_rps
    };
    Ok((host, eff_rps))
}

/// 进程内 per-task 平滑限速占位：按“下次可发时间”串行预约并递增间隔，不再把限速当报错甩给 LLM。
fn reserve_rate_slot_ms(state: &AppState, task_id: i64, eff_rps: f64) -> i64 {
    let min_gap_ms = ((1000.0 / eff_rps).ceil() as i64).max(1);
    let now_ms = ruoyi_core::time::now_millis();
    let mut map = state.rate_limit.lock();
    let start_ms = now_ms.max(map.get(&task_id).copied().unwrap_or(0));
    map.insert(task_id, start_ms + min_gap_ms);
    start_ms
}

pub fn scope_guard(state: &AppState, task_id: i64, url_or_host: &str) -> Result<String, ApiError> {
    let (host, eff_rps) = scope_guard_precheck(state, task_id, url_or_host)?;
    if eff_rps > 0.0 {
        // 同步包装器：只预约下一发送槽位（互不撞车），不抛 rate_limited 错误。
        let _ = reserve_rate_slot_ms(state, task_id, eff_rps);
    }
    Ok(host)
}

/// 平滑排队限速版本：预约本任务的下一个发送时间点并原地异步 sleep 至该时间点（并发请求自动错开间隔）。
/// 纯函数：xorshift64* → Box-Muller → lognormal 槽位间隔乘子（钳制 [0.9, 2.5]）。
/// 乘子下限 0.9 保证相邻预约间隔不会跌破基础间隔的 90%，上限 2.5 防止长尾过度拖慢任务。
/// 返回 (multiplier, next_rng_state)。
pub fn lognormal_interval_multiplier(sigma: f64, mut state: u64) -> (f64, u64) {
    if sigma <= 0.0 {
        return (1.0, state);
    }
    let next_u64 = |s: &mut u64| -> u64 {
        let mut x = *s;
        if x == 0 {
            x = 0x9E37_79B9_7F4A_7C15;
        }
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *s = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let u1 = ((next_u64(&mut state) >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let u2 = ((next_u64(&mut state) >> 11) as f64 + 0.5) / ((1u64 << 53) as f64);
    let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
    let sample = (sigma * z).exp().clamp(0.9, 2.5);
    (sample, state)
}

fn rhythm_jitter_sigma(state: &AppState) -> f64 {
    let sigma_raw = state
        .settings
        .lock()
        .get("biz.opsec.rhythm_jitter")
        .cloned();
    let sigma = match sigma_raw.as_deref().map(str::trim) {
        Some("0") | Some("false") | Some("off") => 0.0,
        Some(v) => v.parse::<f64>().unwrap_or(0.35),
        None => 0.35, // 默认对目标限速槽位间隔做 lognormal 抖动
    };
    sigma.clamp(0.0, 1.0)
}

pub async fn scope_guard_paced(
    state: &AppState,
    task_id: i64,
    url_or_host: &str,
) -> Result<String, ApiError> {
    let (host, eff_rps) = scope_guard_precheck(state, task_id, url_or_host)?;
    if eff_rps > 0.0 {
        // 目标侧 lognormal 节奏抖动：直接抖动「预约槽位间隔」（区别于 BaiZe 只抖动 LLM 限流器），
        // 不压缩最小放行间隔（乘子下限 0.9），避免预约后额外 sleep 被下一槽位追赶压扁间隔。
        let sigma = rhythm_jitter_sigma(state);
        let eff_rps_jit = if sigma > 0.0 {
            static JITTER_RNG: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(0x1234_5678_9ABC_DEF1);
            let s0 = JITTER_RNG
                .fetch_add(0x9E37_79B9_7F4A_7C15, std::sync::atomic::Ordering::Relaxed)
                ^ (ruoyi_core::time::now_millis() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let (mult, next_s) = lognormal_interval_multiplier(sigma, s0);
            JITTER_RNG.store(next_s, std::sync::atomic::Ordering::Relaxed);
            eff_rps / mult
        } else {
            eff_rps
        };
        let start_ms = reserve_rate_slot_ms(state, task_id, eff_rps_jit);
        let now_ms = ruoyi_core::time::now_millis();
        if start_ms > now_ms {
            tokio::time::sleep(std::time::Duration::from_millis((start_ms - now_ms) as u64)).await;
        }
    }
    Ok(host)
}

/// 是否允许 Runner/沙箱本地直连云元数据服务（默认禁止，防宿主云凭据泄露；
/// 不影响通过目标 URL 参数触发的目标侧 SSRF 测试）。可用 `biz.security.allow_cloud_metadata=true`
/// 或环境变量 `RUOYI_ALLOW_CLOUD_METADATA=1` 显式开启。
pub fn allow_cloud_metadata(state: &AppState) -> bool {
    if let Ok(v) = std::env::var("RUOYI_ALLOW_CLOUD_METADATA") {
        let t = v.trim();
        if t == "1" || t.eq_ignore_ascii_case("true") {
            return true;
        }
    }
    state
        .settings
        .lock()
        .get("biz.security.allow_cloud_metadata")
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Shell / 脚本 / 后台作业执行前的统一 Scope 与 RoE 硬闸（与 `http_request` 的 `scope_guard_precheck` 完全同源）：
/// - 按 shell 分词抽取真实连接目标（含分号/管道各段、`bash -c`、URL userinfo 与 packed/hex/octal IP 归一）；
/// - Program Profile 拒绝/允许名单、dry-run、时间窗与 RoE 时间窗、`biz.scope.enforce` 授权谓词全量生效；
/// - 直连云元数据端点默认硬拒（与 Scope 开关无关）；
/// - 平滑限速只预约一次命令批次槽位，不对批量目标逐个累加 sleep。
pub async fn command_scope_guard(
    state: &AppState,
    task_id: i64,
    command: &str,
) -> Result<Vec<String>, ApiError> {
    let targets = ruoyi_domain::extract_command_targets(command);
    guard_target_list(state, task_id, targets).await
}

/// 自定义脚本正文（Python/Bash 源码）Scope/RoE/云元数据检查：与命令行文本分开抽取，
/// 防止 `python script.py` 命令行无目标而正文越界。
pub async fn script_scope_guard(
    state: &AppState,
    task_id: i64,
    script_text: &str,
) -> Result<(), ApiError> {
    let targets = ruoyi_domain::extract_script_targets(script_text);
    guard_target_list(state, task_id, targets).await?;
    Ok(())
}

async fn guard_target_list(
    state: &AppState,
    task_id: i64,
    targets: Vec<String>,
) -> Result<Vec<String>, ApiError> {
    if targets.is_empty() {
        return Ok(targets);
    }
    if !allow_cloud_metadata(state) {
        if let Some(meta) = targets
            .iter()
            .find(|t| ruoyi_domain::is_cloud_metadata_host(t))
        {
            let msg = format!(
                "[scope_blocked] 命令直连云元数据端点 {meta} 已被默认安全策略拦截（防宿主/Runner 云凭据泄露；目标侧 SSRF 请通过目标 URL 参数触发；确需授权可设 biz.security.allow_cloud_metadata=true）"
            );
            let _ = state.db.insert_scope_violation(task_id, meta, &msg);
            crate::engine::record_activity(
                state,
                task_id,
                "command_scope_blocked",
                "command_scope_guard",
                &msg,
                json!({ "target": meta, "reason": "cloud_metadata_direct" }),
            );
            return Err(ApiError::forbidden(msg));
        }
    }
    let mut eff_rps = 0.0f64;
    for target in &targets {
        let (_h, rps) = match scope_guard_precheck(state, task_id, target) {
            Ok(ok) => ok,
            Err(e) => {
                crate::engine::record_activity(
                    state,
                    task_id,
                    "command_scope_blocked",
                    "command_scope_guard",
                    &e.msg,
                    json!({ "target": target, "code": e.code }),
                );
                return Err(e);
            }
        };
        if rps > 0.0 && (eff_rps <= 0.0 || rps < eff_rps) {
            eff_rps = rps;
        }
    }
    if eff_rps > 0.0 {
        let start_ms = reserve_rate_slot_ms(state, task_id, eff_rps);
        let now_ms = ruoyi_core::time::now_millis();
        if start_ms > now_ms {
            tokio::time::sleep(std::time::Duration::from_millis((start_ms - now_ms) as u64)).await;
        }
    }
    Ok(targets)
}

/// 全局出口代理：优先取设置页保存的 `biz.egress.global_proxy`，其次取启动期环境变量
/// `RUOYI_GLOBAL_PROXY`（部署时指向本机 ProxyCat 代理池）。仅当代理池 `biz_proxy` 为空时生效。
/// 出口严格代理开关（`biz.egress.strict_proxy` / `RUOYI_EGRESS_STRICT_PROXY`，默认 true）：
/// 显式配置了代理（代理池或全局代理）但代理不可达时，禁止自动回退直连泄露真实出口 IP。
pub fn strict_proxy_enabled(state: &AppState) -> bool {
    if let Ok(v) = std::env::var("RUOYI_EGRESS_STRICT_PROXY") {
        let t = v.trim();
        if t == "1" || t.eq_ignore_ascii_case("true") {
            return true;
        }
        if t == "0" || t.eq_ignore_ascii_case("false") {
            return false;
        }
    }
    state
        .settings
        .lock()
        .get("biz.egress.strict_proxy")
        .map(|v| {
            let t = v.trim();
            !(t == "false" || t == "0" || t.eq_ignore_ascii_case("off"))
        })
        .unwrap_or(true)
}

pub fn global_proxy(state: &AppState) -> Option<String> {
    let stored = state
        .settings
        .lock()
        .get("biz.egress.global_proxy")
        .cloned()
        .unwrap_or_default();
    let v = if stored.trim().is_empty() {
        state.config.global_proxy.clone()
    } else {
        stored
    };
    let v = v.trim().to_string();
    if v.is_empty() { None } else { Some(v) }
}

/// 选择代理池出口：未配置代理池返回全局出口代理（空则直连）；配置了但全部停用/熔断则失败关闭（fail-closed）。
pub fn pick_proxy(state: &AppState) -> Result<Option<String>, ApiError> {
    let total = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_proxy", &[])
        .unwrap_or(0);
    if total == 0 {
        return Ok(global_proxy(state));
    }
    let enabled = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_proxy WHERE enabled = 1", &[])
        .unwrap_or(0);
    if enabled == 0 {
        return Err(ApiError::error(
            "[egress_blocked] 代理池已配置但全部熔断/停用，请求未发出",
        ));
    }
    let row = state
        .db
        .query_one("SELECT url FROM biz_proxy WHERE enabled = 1 ORDER BY latency_ms ASC, proxy_id ASC LIMIT 1", &[])
        .map_err(db_err)?;
    Ok(row.and_then(|r| r["url"].as_str().map(|s| s.to_string())))
}

/// 代理请求失败时累计熔断计数（连续 3 次失败自动停用）。
pub fn record_proxy_failure(state: &AppState, proxy_url: &str) {
    let _ = state.db.execute(
        "UPDATE biz_proxy SET fail_count = fail_count + 1, last_check = ? WHERE url = ?",
        &[json!(now_string()), json!(proxy_url)],
    );
    let _ = state.db.execute(
        "UPDATE biz_proxy SET enabled = 0, status = 'failed' WHERE url = ? AND fail_count >= 3",
        &[json!(proxy_url)],
    );
}

/// 出口代理回退时调用：累计代理失败并写活动流水，便于线上诊断代理池健康度。
pub fn record_egress_fallback(
    state: &AppState,
    task_id: i64,
    actor: &str,
    proxy: Option<&str>,
    reason: &str,
) {
    if let Some(p) = proxy {
        record_proxy_failure(state, p);
    }
    crate::engine::record_activity(
        state,
        task_id,
        "egress_fallback",
        actor,
        &format!("出口代理不可用，已自动直连重试：{reason}"),
        json!({ "reason": reason }),
    );
}

pub struct EvalOutcome {
    pub action: String,
    pub layer: String,
    pub rule_id: i64,
    pub rule_name: String,
    pub reason: String,
    pub pending_id: Option<i64>,
}

/// 三层拦截求值：规则 → 启发式安全裁判 → ask 审批队列（支持携带已批准 approvalId 一次性放行）。
type DecisionTuple = (String, String, i64, String, String);

fn base_decision(
    state: &AppState,
    task_id: i64,
    kind: &str,
    text: &str,
    use_judge: bool,
) -> Result<DecisionTuple, ApiError> {
    let rules = state.db.list_rules(Some(task_id)).map_err(db_err)?;
    let (action, layer, rule_id, rule_name, reason) = match kind {
        "command" => {
            let d = check_command(&rules, Some(task_id), text);
            if d.matched {
                (
                    d.action.clone(),
                    "rule".to_string(),
                    d.rule_id,
                    d.rule_name.clone(),
                    d.reason.clone(),
                )
            } else if use_judge {
                let v = judge_heuristic(kind, text);
                (v.action, "judge".into(), 0, String::new(), v.reason)
            } else {
                (
                    "allow".into(),
                    "rule".into(),
                    0,
                    String::new(),
                    String::new(),
                )
            }
        }
        "http" => {
            let d = check_http(&rules, Some(task_id), "", text, "");
            let target = text.split_whitespace().nth(1).unwrap_or("");
            if d.matched {
                (
                    d.action.clone(),
                    "rule".to_string(),
                    d.rule_id,
                    d.rule_name.clone(),
                    d.reason.clone(),
                )
            } else if let Some(hit) = crate::asset_guard::url_blocked(&state.db, target) {
                (
                    "block".to_string(),
                    "asset_guard".to_string(),
                    hit["ruleId"].as_i64().unwrap_or(0),
                    "资产拦截黑名单".to_string(),
                    crate::asset_guard::blocked_reason(&hit),
                )
            } else if use_judge {
                let v = judge_heuristic(kind, text);
                (v.action, "judge".into(), 0, String::new(), v.reason)
            } else {
                (
                    "allow".into(),
                    "rule".into(),
                    0,
                    String::new(),
                    String::new(),
                )
            }
        }
        _ => {
            let d = check_asset(&rules, Some(task_id), text);
            let host = crate::asset_guard::target_host(text);
            let url = if text.contains("://") { text } else { "" };
            if d.matched {
                (
                    d.action.clone(),
                    "rule".to_string(),
                    d.rule_id,
                    d.rule_name.clone(),
                    d.reason.clone(),
                )
            } else if let Some(hit) = crate::asset_guard::host_blocked(&state.db, &host, url) {
                (
                    "block".to_string(),
                    "asset_guard".to_string(),
                    hit["ruleId"].as_i64().unwrap_or(0),
                    "资产拦截黑名单".to_string(),
                    crate::asset_guard::blocked_reason(&hit),
                )
            } else if use_judge {
                let v = judge_heuristic(kind, text);
                (v.action, "judge".into(), 0, String::new(), v.reason)
            } else {
                (
                    "allow".into(),
                    "rule".into(),
                    0,
                    String::new(),
                    String::new(),
                )
            }
        }
    };
    // 新增的内置正则策略中 action=judge 表示交给安全裁判研判：
    // 这里把 judge 解析为 judge_heuristic 的实际裁决（破坏性命令 block、写操作 ask），
    // 否则下游只识别 block/ask，judge 会被当成放行。
    let (action, layer, reason) = if action == "judge" {
        let v = judge_heuristic(kind, text);
        (v.action, "judge".to_string(), v.reason)
    } else {
        (action, layer, reason)
    };
    Ok((action, layer, rule_id, rule_name, reason))
}

fn apply_decision(
    state: &AppState,
    task_id: i64,
    kind: &str,
    text: &str,
    actor: &str,
    (action, layer, rule_id, rule_name, reason): DecisionTuple,
    approval_id: Option<i64>,
) -> Result<EvalOutcome, ApiError> {
    if action == "block" {
        return Ok(EvalOutcome {
            action,
            layer,
            rule_id,
            rule_name,
            reason,
            pending_id: None,
        });
    }
    if action == "ask" {
        let payload_hash = sha256_hex(text.as_bytes())[..16].to_string();
        if let Some(aid) = approval_id {
            if let Some(row) = state
                .db
                .query_one("SELECT state, payload_hash AS h, task_id AS tid FROM biz_intercept_pending WHERE pending_id = ?", &[json!(aid)])
                .map_err(db_err)?
            {
                if row["state"].as_str() == Some("approved") && row["h"].as_str() == Some(payload_hash.as_str()) && row["tid"].as_i64() == Some(task_id) {
                    let affected = state
                        .db
                        .execute("UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?", &[json!(now_string()), json!(aid), json!(payload_hash), json!(task_id)])
                        .unwrap_or(0);
                    if affected != 1 {
                        return Ok(EvalOutcome {
                            action: "ask".into(),
                            layer,
                            rule_id,
                            rule_name,
                            reason: format!("审批票据 #{aid} 已被并发请求消费或失效，请重新申请审批"),
                            pending_id: None,
                        });
                    }
                    return Ok(EvalOutcome {
                        action: "allow".into(),
                        layer: "approval".into(),
                        rule_id,
                        rule_name,
                        reason: format!("人工审批通过（pendingId={aid}），已放行并消费审批票据"),
                        pending_id: Some(aid),
                    });
                }
                return Ok(EvalOutcome {
                    action: "ask".into(),
                    layer,
                    rule_id,
                    rule_name,
                    reason: format!("审批票据 #{aid} 无效、已使用或与当前动作不匹配，请重新申请审批"),
                    pending_id: None,
                });
            }
        }
        // 模型重试同一动作但未显式携带 approval_id 时：若已有未消费的 approved 票据（人工或 30s 自动批准），
        // 按精确 (task_id, payload_hash) 原子消费放行，避免已批准的同一动作再次落入 pending 重新等待 30s。
        if approval_id.is_none() {
            if let Some(approved) = state
                .db
                .query_one(
                    "SELECT pending_id AS id, decided_by AS decidedBy FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'approved' ORDER BY pending_id ASC LIMIT 1",
                    &[json!(task_id), json!(payload_hash)],
                )
                .map_err(db_err)?
            {
                let aid = approved["id"].as_i64().unwrap_or(0);
                if aid > 0 {
                    let affected = state
                        .db
                        .execute("UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?", &[json!(now_string()), json!(aid), json!(payload_hash), json!(task_id)])
                        .unwrap_or(0);
                    if affected == 1 {
                        return Ok(EvalOutcome {
                            action: "allow".into(),
                            layer: "approval".into(),
                            rule_id,
                            rule_name,
                            reason: format!("审批已通过（pendingId={aid}），相同动作自动核销审批票据放行一次"),
                            pending_id: Some(aid),
                        });
                    }
                }
            }
        }
        // 复用同一动作的待审批记录；若该 pending 已超过自动批准时限，立即自动批准并当场核销放行
        if let Some(existing) = state
            .db
            .query_one(
                "SELECT pending_id AS id, create_time AS createTime FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'pending' ORDER BY pending_id DESC LIMIT 1",
                &[json!(task_id), json!(payload_hash)],
            )
            .map_err(db_err)?
        {
            let pid = existing["id"].as_i64().unwrap_or(0);
            let ct = existing["createTime"].as_str().unwrap_or("");
            if is_intercept_expired(state, ct) && pid > 0 {
                if let Ok(InterceptDecideResult::Applied { .. }) =
                    apply_intercept_decision(state, pid, true, "auto-approve-30s", &auto_approve_remark(state))
                {
                    let affected = state
                        .db
                        .execute("UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?", &[json!(now_string()), json!(pid), json!(payload_hash), json!(task_id)])
                        .unwrap_or(0);
                    if affected == 1 {
                        return Ok(EvalOutcome {
                            action: "allow".into(),
                            layer: "approval".into(),
                            rule_id,
                            rule_name,
                            reason: format!("超过 {} 秒未人工审批已默认批准（pendingId={pid}），本次直接放行并消费票据", intercept_auto_approve_secs(state)),
                            pending_id: Some(pid),
                        });
                    }
                }
            }
            return Ok(EvalOutcome { action: "ask".into(), layer, rule_id, rule_name, reason, pending_id: Some(pid) });
        }
        let pid = state
            .db
            .insert(
                "biz_intercept_pending",
                &[
                    ("task_id", json!(task_id)),
                    ("kind", json!(kind)),
                    ("payload", json!(text)),
                    ("payload_hash", json!(payload_hash)),
                    ("rule_id", json!(rule_id)),
                    ("rule_name", json!(rule_name)),
                    ("layer", json!(layer)),
                    ("action", json!("ask")),
                    ("state", json!("pending")),
                    ("requested_by", json!(actor)),
                    ("create_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
        return Ok(EvalOutcome {
            action: "ask".into(),
            layer,
            rule_id,
            rule_name,
            reason,
            pending_id: Some(pid),
        });
    }
    Ok(EvalOutcome {
        action: "allow".into(),
        layer,
        rule_id,
        rule_name,
        reason,
        pending_id: None,
    })
}

pub fn evaluate_action(
    state: &AppState,
    task_id: i64,
    kind: &str,
    text: &str,
    actor: &str,
    use_judge: bool,
    approval_id: Option<i64>,
) -> Result<EvalOutcome, ApiError> {
    let d = base_decision(state, task_id, kind, text, use_judge)?;
    apply_decision(state, task_id, kind, text, actor, d, approval_id)
}

/// 异步增强评估：规则未命中且开启 `biz.llm_judge.enabled` 时调用 LLM 兜底裁判（严格 JSON，不喂历史输出）。
pub async fn evaluate_action_smart(
    state: &AppState,
    task_id: i64,
    kind: &str,
    text: &str,
    actor: &str,
    use_judge: bool,
    approval_id: Option<i64>,
    tool_name: &str,
    cwd: &str,
) -> Result<EvalOutcome, ApiError> {
    let mut d = base_decision(state, task_id, kind, text, use_judge)?;
    let rule_decisive = (d.2 > 0 && d.1 == "rule" && matches!(d.0.as_str(), "block" | "ask"))
        || d.1 == "asset_guard";
    if approval_id.is_none()
        && !rule_decisive
        && crate::llm_judge::llm_judge_enabled(state)
        && crate::llm_judge::is_controlled_tool(kind, tool_name)
    {
        let tname = if tool_name.trim().is_empty() {
            kind
        } else {
            tool_name.trim()
        };
        let next = match crate::llm_judge::judge_action(state, task_id, tname, text, cwd).await {
            Ok((verdict, comment)) => match verdict.as_str() {
                "allow" => (
                    "allow".into(),
                    "llm_judge".into(),
                    0,
                    String::new(),
                    comment,
                ),
                "ask" => ("ask".into(), "llm_judge".into(), 0, String::new(), comment),
                _ => (
                    "block".into(),
                    "llm_judge".into(),
                    0,
                    "LLM 策略裁判".into(),
                    format!("[平台策略拦截，非目标 WAF/防御] {comment}"),
                ),
            },
            Err(err) => match crate::llm_judge::fail_action(state).as_str() {
                "allow" => (
                    "allow".into(),
                    "llm_judge".into(),
                    0,
                    String::new(),
                    format!("LLM 裁判异常，按 fail_action=allow 放行：{err}"),
                ),
                "deny" => (
                    "block".into(),
                    "llm_judge".into(),
                    0,
                    "LLM 策略裁判".into(),
                    format!(
                        "[平台策略拦截，非目标 WAF/防御] LLM 裁判异常，按 fail_action=deny 拒绝：{err}"
                    ),
                ),
                _ => (
                    "ask".into(),
                    "llm_judge".into(),
                    0,
                    String::new(),
                    format!("LLM 裁判异常，按 fail_action=ask 转人工审批：{err}"),
                ),
            },
        };
        d = next;
    }
    apply_decision(state, task_id, kind, text, actor, d, approval_id)
}

pub(crate) fn load_cookies(state: &AppState, task_id: i64, session: &str) -> Vec<(String, String)> {
    if session.is_empty() {
        return vec![];
    }
    state
        .db
        .query_one(
            "SELECT cookies FROM biz_http_session WHERE task_id = ? AND session_name = ?",
            &[json!(task_id), json!(session)],
        )
        .ok()
        .flatten()
        .and_then(|r| {
            r["cookies"]
                .as_str()
                .and_then(|s| serde_json::from_str::<Vec<(String, String)>>(s).ok())
        })
        .unwrap_or_default()
}

pub(crate) fn save_cookies(
    state: &AppState,
    task_id: i64,
    session: &str,
    jar: &[(String, String)],
) {
    if session.is_empty() {
        return;
    }
    let _ = state.db.delete_where(
        "biz_http_session",
        "task_id = ? AND session_name = ?",
        &[json!(task_id), json!(session)],
    );
    let _ = state.db.insert(
        "biz_http_session",
        &[
            ("task_id", json!(task_id)),
            ("session_name", json!(session)),
            ("cookies", json!(jar)),
            ("updated_at", json!(now_string())),
        ],
    );
}

pub(crate) fn persist_traffic(
    state: &AppState,
    task_id: i64,
    session: &str,
    spec: &HttpRequestSpec,
    receipt: &HttpReceipt,
    req_body_for_store: &str,
    source: &str,
) -> Result<i64, ApiError> {
    persist_traffic_with_role(
        state,
        task_id,
        session,
        spec,
        receipt,
        req_body_for_store,
        source,
        "",
    )
}

pub(crate) fn persist_traffic_with_role(
    state: &AppState,
    task_id: i64,
    session: &str,
    spec: &HttpRequestSpec,
    receipt: &HttpReceipt,
    req_body_for_store: &str,
    source: &str,
    evidence_role: &str,
) -> Result<i64, ApiError> {
    state
        .db
        .insert(
            "biz_traffic",
            &[
                ("task_id", json!(task_id)),
                ("session", json!(session)),
                ("method", json!(receipt.method)),
                ("url", json!(receipt.url)),
                ("host", json!(host_of_url(&receipt.url))),
                ("path", json!(path_of_url(&receipt.url))),
                ("status_code", json!(receipt.status_code)),
                ("req_headers", json!(spec.headers)),
                ("req_body", json!(req_body_for_store)),
                ("resp_headers", json!(receipt.headers)),
                ("resp_body", json!(receipt.body)),
                ("resp_sha256", json!(receipt.body_sha256)),
                ("elapsed_ms", json!(receipt.elapsed_ms)),
                ("source", json!(source)),
                ("evidence_role", json!(evidence_role)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)
}

fn traffic_rows(rows: Vec<Value>) -> Vec<Value> {
    rows.into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                for key in ["reqHeaders", "respHeaders"] {
                    if let Some(Value::String(s)) = obj.get(key).cloned() {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&s) {
                            obj.insert(key.to_string(), parsed);
                        }
                    }
                }
            }
            r
        })
        .collect()
}

// ==================== 原生 HTTP 工具 ====================

/// POST /business/tool/http
pub async fn http_request(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let method = {
        let m = body_str(&body, "method");
        if m.is_empty() { "GET".into() } else { m }
    };
    let url = body_str(&body, "url");
    if task_id <= 0 || url.is_empty() {
        return Err(ApiError::bad_request("taskId 与 url 不能为空"));
    }
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    scope_guard_paced(&state, task_id, &url).await?;
    let req_body = body_str(&body, "body");
    let use_judge = body
        .get("useJudge")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let approval_id = body.get("approvalId").and_then(|v| v.as_i64());
    let text = format!("{method} {url} {req_body}");
    let outcome = evaluate_action_smart(
        &state,
        task_id,
        "http",
        &text,
        &user.user_name,
        use_judge,
        approval_id,
        "http_request",
        "",
    )
    .await?;
    if outcome.action == "block" {
        return Err(ApiError::warn(format!("被拦截：{}", outcome.reason)));
    }
    if outcome.action == "ask" {
        return Err(ApiError::warn(format!(
            "{}（待审批 pendingId={}）：请运营者在审批队列处理，批准后携带 approvalId 重试",
            outcome.reason,
            outcome.pending_id.unwrap_or(0)
        )));
    }
    let session = body_str(&body, "session");
    let mut headers = parse_headers(body.get("headers"));
    for (k, v) in program_extra_headers(&state, task_id) {
        if !headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(&k)) {
            headers.push((k, v));
        }
    }
    // 硬约束（引擎强制）：写请求带 body 但未声明 Content-Type 时自动补齐，避免目标 415 被兜底成"操作失败"。
    let has_body = body
        .get("body")
        .map(|v| !(v.is_null() || v.as_str().map(|s| s.is_empty()).unwrap_or(false)))
        .unwrap_or(false);
    let mut auto_content_type: Option<String> = None;
    if has_body
        && matches!(
            method.to_uppercase().as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE"
        )
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        let trimmed = req_body.trim_start();
        let ct = if trimmed.starts_with('{') || trimmed.starts_with('[') {
            "application/json"
        } else if req_body.contains('=') && !trimmed.starts_with('<') {
            "application/x-www-form-urlencoded"
        } else {
            "application/json"
        };
        headers.push(("Content-Type".to_string(), ct.to_string()));
        auto_content_type = Some(ct.to_string());
    }
    let spec = HttpRequestSpec {
        method: method.clone(),
        url: url.clone(),
        headers,
        body: if body.get("body").map(|v| v.is_null()).unwrap_or(true) {
            None
        } else {
            Some(req_body.clone())
        },
        timeout_s: body.get("timeoutS").and_then(|v| v.as_u64()).unwrap_or(15),
    };
    let proxy = pick_proxy(&state)?;
    let jar = load_cookies(&state, task_id, &session);
    let cookie = if jar.is_empty() {
        None
    } else {
        Some(cookie_header(&jar))
    };
    let maxc = program_max_concurrent(&state, task_id);
    if !state.try_acquire_slot(task_id, maxc) {
        return Err(ApiError::warn(format!(
            "[concurrency_limited] Program Profile 并发上限 {maxc}，请稍后重试"
        )));
    }
    let allow_browser_solve = body
        .get("autoSolveChallenge")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let tctx = crate::cf_bypass::TargetHttpContext {
        task_id,
        actor: user.user_name.clone(),
        session: session.clone(),
        allow_browser_solve,
    };
    let send_res =
        crate::cf_bypass::send_target_http(&state, &spec, cookie.as_deref(), &tctx).await;
    state.release_slot(task_id);
    let t_out = match send_res {
        Ok(o) => o,
        Err(e) => {
            if let Some(p) = proxy.as_deref() {
                record_proxy_failure(&state, p);
            }
            return Err(ApiError::error(format!("HTTP 请求失败: {e}")));
        }
    };
    if let Some(reason) = &t_out.egress_fallback_reason {
        record_egress_fallback(&state, task_id, &user.user_name, proxy.as_deref(), reason);
    }
    let receipt = &t_out.receipt;
    let cf_bypass_meta = t_out.cf_bypass_json();
    let delivered_by = t_out.delivered_by.clone();
    let traffic_id = persist_traffic(
        &state,
        task_id,
        &session,
        &spec,
        receipt,
        &req_body,
        "native_http",
    )?;
    crate::engine::record_activity(
        &state,
        task_id,
        "http_request",
        &user.user_name,
        &format!("{method} {url} → HTTP {}", receipt.status_code),
        json!({"trafficId": traffic_id, "statusCode": receipt.status_code}),
    );
    let diagnosis =
        crate::agent_tools::diagnose_http_response(&method, receipt.status_code, &receipt.body);
    let mut data = json!({
        "trafficId": traffic_id,
        "method": receipt.method,
        "url": receipt.url,
        "statusCode": receipt.status_code,
        "headers": receipt.headers,
        "setCookies": receipt.set_cookies,
        "body": receipt.body,
        "bodyLen": receipt.body_len,
        "bodySha256": receipt.body_sha256,
        "elapsedMs": receipt.elapsed_ms,
        "transport": receipt.transport,
        "deliveredBy": delivered_by,
        "session": session,
        "layer": outcome.layer,
        "action": outcome.action,
        "autoContentType": auto_content_type,
        "diagnosis": if diagnosis.is_empty() { Value::Null } else { json!(diagnosis) }
    });
    if !cf_bypass_meta.is_null() {
        data["cfBypass"] = cf_bypass_meta;
    }
    if t_out.egress_fallback_used {
        data["egressWarning"] =
            json!("本次请求绕过代理直连，出口 IP 已暴露给目标（egress_fallback）");
    }
    json_ok(RuoYi::ok_data(data))
}

/// POST /business/tool/intel-rescue — 受阻情报联合分析（本地 HexBrain 情报 + 漏洞情报 NVD/KEV/EPSS/PoC，纯只读不发目标网络包）。
pub async fn intel_rescue_manual(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    if task_id > 0 && state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let obstacle = {
        let s = body_str(&body, "obstacle");
        if s.is_empty() {
            body_str(&body, "blockedBy")
        } else {
            s
        }
    };
    let context = {
        let s = body_str(&body, "context");
        if s.is_empty() {
            body_str(&body, "query")
        } else {
            s
        }
    };
    let report = crate::intent_intel::build_intel_rescue_report(
        &state.db,
        &state.config.data_dir,
        task_id.max(0),
        &obstacle,
        &context,
    );
    let mut data = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    let priv_st = if task_id > 0 {
        crate::intranet_gate::evaluate_privilege_gate(&state, task_id)
    } else {
        crate::intranet_gate::PrivilegeGateStatus {
            required: false,
            satisfied: true,
            evidences: Vec::new(),
            summary: "未指定任务（全局情报检索）".into(),
        }
    };
    if let Some(obj) = data.as_object_mut() {
        obj.insert("privilegeGateRequired".into(), json!(priv_st.required));
        obj.insert("privilegeGateSatisfied".into(), json!(priv_st.satisfied));
        obj.insert("privilegeGateSummary".into(), json!(priv_st.summary));
    }
    json_ok(RuoYi::ok_data(data))
}

/// POST /business/tool/browser — Camoufox 反检测浏览器手工渲染（JS 挑战求解、Cookie/cf_clearance 回写与截图）。
pub async fn browser_render_manual(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let url = body_str(&body, "url");
    if task_id <= 0 || url.is_empty() {
        return Err(ApiError::bad_request("taskId 与 url 不能为空"));
    }
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(ApiError::bad_request("url 需为 http(s) URL"));
    }
    scope_guard_paced(&state, task_id, &url).await?;
    let use_judge = body
        .get("useJudge")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let approval_id = body.get("approvalId").and_then(|v| v.as_i64());
    let text = format!("GET {url}");
    let outcome = evaluate_action_smart(
        &state,
        task_id,
        "http",
        &text,
        &user.user_name,
        use_judge,
        approval_id,
        "browser_render",
        "",
    )
    .await?;
    if outcome.action == "block" {
        return Err(ApiError::warn(format!("被拦截：{}", outcome.reason)));
    }
    if outcome.action == "ask" {
        return Err(ApiError::warn(format!(
            "{}（待审批 pendingId={}）：请运营者在审批队列处理，批准后携带 approvalId 重试",
            outcome.reason,
            outcome.pending_id.unwrap_or(0)
        )));
    }

    let screenshot = body
        .get("screenshot")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let file_name = format!("browser-{}.png", ruoyi_core::time::now_millis());
    let workdir = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string());
    let _ = std::fs::create_dir_all(&workdir);
    let shot_path = workdir.join(&file_name).to_string_lossy().to_string();

    let session = body_str(&body, "session");
    let seed_cookies = if session.is_empty() {
        Vec::new()
    } else {
        load_cookies(&state, task_id, &session)
    };
    let mut extra_headers = parse_headers(body.get("headers"));
    for (k, v) in program_extra_headers(&state, task_id) {
        if !extra_headers
            .iter()
            .any(|(hk, _)| hk.eq_ignore_ascii_case(&k))
        {
            extra_headers.push((k, v));
        }
    }
    let solve_challenge = body
        .get("solveChallenge")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let wait_ms = body.get("waitMs").and_then(|v| v.as_u64()).unwrap_or(1500);
    let timeout_s = body
        .get("timeoutS")
        .and_then(|v| v.as_u64())
        .unwrap_or(35)
        .clamp(15, 90);

    let params = crate::cf_bypass::BrowserRenderTaskParams {
        task_id,
        actor: user.user_name.clone(),
        url: url.clone(),
        engine: body_str(&body, "engine"),
        solve_challenge,
        screenshot,
        shot_path: shot_path.clone(),
        session: session.clone(),
        timeout_s,
        wait_ms,
        seed_cookies,
        extra_headers,
    };
    let (res, meta) = crate::cf_bypass::run_browser_render_task(&state, &params)
        .await
        .map_err(ApiError::error)?;

    let status = if res.status_code > 0 {
        res.status_code
    } else {
        200
    };
    let spec = HttpRequestSpec::new("GET", &url);
    let sc_raw: Vec<String> = res
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let receipt = ruoyi_harness::http::HttpReceipt {
        url: spec.url.clone(),
        method: "GET".to_string(),
        status_code: status,
        headers: vec![(
            "content-type".to_string(),
            "text/html; charset=utf-8".to_string(),
        )],
        set_cookies: sc_raw,
        body_len: res.dom.len(),
        body_sha256: ruoyi_core::crypto::sha256_hex(res.dom.as_bytes()),
        body: crate::context::truncate_bytes(&res.dom, 64 * 1024),
        elapsed_ms: res.elapsed_ms,
        transport: format!("camoufox:{}", res.engine),
    };
    let traffic_id = persist_traffic(
        &state,
        task_id,
        &session,
        &spec,
        &receipt,
        "",
        "native_browser",
    )?;
    crate::engine::record_activity(
        &state,
        task_id,
        "browser_render",
        &user.user_name,
        &format!("browser_render({}) {} → HTTP {}", res.engine, url, status),
        json!({"trafficId": traffic_id, "statusCode": status, "cfClearance": res.cf_clearance}),
    );

    json_ok(RuoYi::ok_data(json!({
        "trafficId": traffic_id,
        "engine": res.engine,
        "statusCode": status,
        "url": url,
        "finalUrl": res.final_url,
        "title": res.title,
        "ua": res.user_agent,
        "cfClearance": res.cf_clearance,
        "challengeDetected": res.challenge_detected,
        "challengeSolved": res.challenge_solved,
        "challengeKind": res.challenge_kind,
        "cookiesHarvested": res.cookies.len(),
        "session": session,
        "body": crate::context::truncate_bytes(&res.dom, 32 * 1024),
        "bodyLen": res.dom_len,
        "elapsedMs": res.elapsed_ms,
        "screenshotPath": if res.screenshot_ok { res.screenshot_path } else { None },
        "browserMeta": meta,
    })))
}

/// POST /business/tool/http/login — 表单/JSON 登录并把 Set-Cookie 存入任务级 cookie 会话（后续请求自动复用）
pub async fn http_login(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let url = body_str(&body, "url");
    let username = body_str(&body, "username");
    let password = body_str(&body, "password");
    let session = {
        let s = body_str(&body, "sessionName");
        if s.is_empty() { "default".into() } else { s }
    };
    if task_id <= 0 || url.is_empty() || username.is_empty() {
        return Err(ApiError::bad_request("taskId、url、username 不能为空"));
    }
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    scope_guard_paced(&state, task_id, &url).await?;
    let login_text = format!("POST {url} login");
    let outcome = evaluate_action_smart(
        &state,
        task_id,
        "http",
        &login_text,
        &user.user_name,
        true,
        body.get("approvalId").and_then(|v| v.as_i64()),
        "http_login",
        "",
    )
    .await?;
    if outcome.action == "block" {
        return Err(ApiError::warn(format!("被拦截：{}", outcome.reason)));
    }
    if outcome.action == "ask" {
        return Err(ApiError::warn(format!(
            "登录请求待审批 pendingId={}",
            outcome.pending_id.unwrap_or(0)
        )));
    }
    let (ct, req_body) = build_login_body(
        &username,
        &password,
        &body_str(&body, "userField"),
        &body_str(&body, "passField"),
        body.get("asJson")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    );
    let mut login_headers = vec![("Content-Type".to_string(), ct)];
    for (k, v) in program_extra_headers(&state, task_id) {
        login_headers.push((k, v));
    }
    let spec = HttpRequestSpec {
        method: "POST".into(),
        url: url.clone(),
        headers: login_headers,
        body: Some(req_body),
        timeout_s: 15,
    };
    let proxy = pick_proxy(&state)?;
    let maxc = program_max_concurrent(&state, task_id);
    if !state.try_acquire_slot(task_id, maxc) {
        return Err(ApiError::warn(format!(
            "[concurrency_limited] Program Profile 并发上限 {maxc}，请稍后重试"
        )));
    }
    let receipt = match send_http_resilient(&spec, None, proxy.as_deref()).await {
        Ok((r, fallback)) => {
            if let Some(reason) = fallback {
                record_egress_fallback(&state, task_id, &user.user_name, proxy.as_deref(), &reason);
            }
            r
        }
        Err(e) => {
            state.release_slot(task_id);
            if let Some(p) = proxy.as_deref() {
                record_proxy_failure(&state, p);
            }
            return Err(ApiError::error(format!("登录请求失败: {e}")));
        }
    };
    state.release_slot(task_id);
    let mut jar = load_cookies(&state, task_id, &session);
    let before = jar.len();
    merge_set_cookies(&mut jar, &receipt.set_cookies);
    save_cookies(&state, task_id, &session, &jar);
    let traffic_id = persist_traffic(
        &state,
        task_id,
        &session,
        &spec,
        &receipt,
        "username=***&password=***",
        "native_http",
    )?;
    let ok = (200..400).contains(&receipt.status_code);
    crate::engine::record_activity(
        &state,
        task_id,
        "http_login",
        &user.user_name,
        &format!(
            "登录 {url} → HTTP {}（会话 {session}，cookie {} 个）",
            receipt.status_code,
            jar.len()
        ),
        json!({"trafficId": traffic_id, "session": session}),
    );
    json_ok(RuoYi::ok_data(json!({
        "trafficId": traffic_id,
        "session": session,
        "statusCode": receipt.status_code,
        "success": ok,
        "cookiesCount": jar.len(),
        "newCookies": jar.len().saturating_sub(before),
        "setCookies": receipt.set_cookies,
        "body": receipt.body
    })))
}

// ==================== 流量记录 / 回放 ====================

/// GET /business/traffic/list?taskId=&host=&limit=
pub async fn traffic_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    if let Some(h) = q.get("host") {
        if !h.trim().is_empty() {
            where_sql.push_str(" AND host LIKE ?");
            params.push(json!(format!("%{}%", h.trim())));
        }
    }
    if let Some(s) = q.get("status").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND status_code = ?");
        params.push(json!(s));
    }
    let limit = q
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let sql = format!(
        "SELECT traffic_id AS trafficId, task_id AS taskId, session, method, url, host, path, status_code AS statusCode, req_headers AS reqHeaders, req_body AS reqBody, resp_headers AS respHeaders, resp_body AS respBody, resp_sha256 AS respSha256, elapsed_ms AS elapsedMs, source, create_time AS createTime FROM biz_traffic WHERE {where_sql} ORDER BY traffic_id DESC LIMIT ?"
    );
    params.push(json!(limit));
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(traffic_rows(rows))))
}

/// GET /business/traffic/hosts?taskId=
pub async fn traffic_hosts(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rows = state
        .db
        .query_json("SELECT host, COUNT(*) AS cnt, MAX(create_time) AS lastSeen FROM biz_traffic WHERE task_id = ? GROUP BY host ORDER BY cnt DESC", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// GET /business/traffic/{traffic_id}
pub async fn traffic_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(traffic_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let row = state
        .db
        .query_one(
            "SELECT traffic_id AS trafficId, task_id AS taskId, session, method, url, host, path, status_code AS statusCode, req_headers AS reqHeaders, req_body AS reqBody, resp_headers AS respHeaders, resp_body AS respBody, resp_sha256 AS respSha256, elapsed_ms AS elapsedMs, source, create_time AS createTime FROM biz_traffic WHERE traffic_id = ?",
            &[json!(traffic_id)],
        )
        .map_err(db_err)?;
    let Some(mut row) = row else {
        return Err(ApiError::not_found("流量记录不存在"));
    };
    if let Some(obj) = row.as_object_mut() {
        for key in ["reqHeaders", "respHeaders"] {
            if let Some(Value::String(s)) = obj.get(key).cloned() {
                if let Ok(parsed) = serde_json::from_str::<Value>(&s) {
                    obj.insert(key.to_string(), parsed);
                }
            }
        }
    }
    json_ok(RuoYi::ok_data(row))
}

/// POST /business/traffic/{traffic_id}/replay — 重放一次请求并生成新的流量记录
pub async fn traffic_replay(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(traffic_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one(
            "SELECT task_id AS taskId, session, method, url, req_headers AS reqHeaders, req_body AS reqBody FROM biz_traffic WHERE traffic_id = ?",
            &[json!(traffic_id)],
        )
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("流量记录不存在"));
    };
    let task_id = row["taskId"].as_i64().unwrap_or(0);
    let url = row["url"].as_str().unwrap_or("").to_string();
    let method = row["method"].as_str().unwrap_or("GET").to_string();
    let session = row["session"].as_str().unwrap_or("").to_string();
    scope_guard_paced(&state, task_id, &url).await?;
    let replay_text = format!("{method} {url}");
    let outcome = evaluate_action_smart(
        &state,
        task_id,
        "http",
        &replay_text,
        &user.user_name,
        true,
        body.get("approvalId").and_then(|v| v.as_i64()),
        "traffic_replay",
        "",
    )
    .await?;
    if outcome.action != "allow" {
        return Err(ApiError::warn(format!(
            "重放被拦截/待审批：{}（pendingId={}）",
            outcome.reason,
            outcome.pending_id.unwrap_or(0)
        )));
    }
    let headers: Vec<(String, String)> = row["reqHeaders"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    let req_body = row["reqBody"].as_str().unwrap_or("").to_string();
    let spec = HttpRequestSpec {
        method,
        url,
        headers,
        body: if req_body.is_empty() {
            None
        } else {
            Some(req_body.clone())
        },
        timeout_s: 15,
    };
    let proxy = pick_proxy(&state)?;
    let mut jar = load_cookies(&state, task_id, &session);
    let cookie = if jar.is_empty() {
        None
    } else {
        Some(cookie_header(&jar))
    };
    let receipt = match send_http_resilient(&spec, cookie.as_deref(), proxy.as_deref()).await {
        Ok((r, fallback)) => {
            if let Some(reason) = fallback {
                record_egress_fallback(&state, task_id, &user.user_name, proxy.as_deref(), &reason);
            }
            r
        }
        Err(e) => {
            if let Some(p) = proxy.as_deref() {
                record_proxy_failure(&state, p);
            }
            return Err(ApiError::error(format!("重放请求失败: {e}")));
        }
    };
    if !session.is_empty() && !receipt.set_cookies.is_empty() {
        merge_set_cookies(&mut jar, &receipt.set_cookies);
        save_cookies(&state, task_id, &session, &jar);
    }
    let new_id = persist_traffic(
        &state, task_id, &session, &spec, &receipt, &req_body, "replay",
    )?;
    json_ok(RuoYi::ok_data(json!({
        "trafficId": new_id,
        "replayedFrom": traffic_id,
        "statusCode": receipt.status_code,
        "body": receipt.body,
        "bodySha256": receipt.body_sha256,
        "elapsedMs": receipt.elapsed_ms
    })))
}

/// DELETE /business/traffic/{traffic_id}
pub async fn traffic_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(traffic_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_traffic", "traffic_id", &[traffic_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// DELETE /business/traffic/task/{task_id}
pub async fn traffic_clear_task(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_where("biz_traffic", "task_id = ?", &[json!(task_id)])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已清空任务流量"))
}

// ==================== 漏洞-流量绑定 / 复测 / 回归 / 谱系 ====================

/// GET /business/finding/{finding_id}/traffic
pub async fn finding_traffic_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT b.binding_id AS bindingId, b.finding_id AS findingId, b.traffic_id AS trafficId, b.note, b.role, b.snapshot_sha256 AS snapshotSha256, b.version, b.create_time AS createTime, t.method, t.url, t.status_code AS statusCode, t.resp_sha256 AS respSha256, t.evidence_role AS evidenceRole FROM biz_finding_traffic b LEFT JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id DESC",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/finding/{finding_id}/traffic
pub async fn finding_traffic_bind(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let traffic_id = body_i64(&body, "trafficId");
    if traffic_id <= 0 {
        return Err(ApiError::bad_request("trafficId 不能为空"));
    }
    if state
        .db
        .query_one(
            "SELECT traffic_id AS id FROM biz_traffic WHERE traffic_id = ?",
            &[json!(traffic_id)],
        )
        .map_err(db_err)?
        .is_none()
    {
        return Err(ApiError::not_found("流量记录不存在"));
    }
    let role = ruoyi_domain::normalize_traffic_role(&body_str(&body, "role"));
    let snapshot = state
        .db
        .query_one(
            "SELECT resp_sha256 AS sha FROM biz_traffic WHERE traffic_id = ?",
            &[json!(traffic_id)],
        )
        .map_err(db_err)?
        .and_then(|r| r["sha"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    let prev_ver = state
        .db
        .query_i64(
            "SELECT COALESCE(MAX(version),0) FROM biz_finding_traffic WHERE finding_id = ?",
            &[json!(finding_id)],
        )
        .unwrap_or(0);
    let version = prev_ver + 1;
    let id = state
        .db
        .insert(
            "biz_finding_traffic",
            &[
                ("finding_id", json!(finding_id)),
                ("task_id", json!(f.task_id)),
                ("traffic_id", json!(traffic_id)),
                ("note", json!(body_str(&body, "note"))),
                ("role", json!(role)),
                ("snapshot_sha256", json!(snapshot)),
                ("version", json!(version)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    let _ = state.db.execute(
        "UPDATE biz_traffic SET evidence_role = ? WHERE traffic_id = ?",
        &[json!(role), json!(traffic_id)],
    );
    json_ok(RuoYi::ok_msg_data(
        "绑定成功",
        json!({ "bindingId": id, "role": role, "snapshotSha256": snapshot, "version": version }),
    ))
}

/// DELETE /business/finding-traffic/{binding_id}
pub async fn finding_traffic_unbind(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(binding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    state
        .db
        .delete_ids("biz_finding_traffic", "binding_id", &[binding_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("解绑成功"))
}

/// GET /business/finding/{finding_id}/retests
pub async fn finding_retests_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT retest_id AS retestId, finding_id AS findingId, task_id AS taskId, status, evidence_level AS evidenceLevel, note, create_by AS createBy, create_time AS createTime FROM biz_finding_retest WHERE finding_id = ? ORDER BY retest_id DESC",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/finding/{finding_id}/retests — 登记复测并同步漏洞状态/证据等级
pub async fn finding_retest_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:finding:edit")?;
    let Some(mut f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let status = {
        let s = body_str(&body, "status");
        if s.is_empty() { "retested".into() } else { s }
    };
    if !matches!(
        status.as_str(),
        "draft" | "confirmed" | "retested" | "false_positive"
    ) {
        return Err(ApiError::bad_request(
            "status 仅支持 draft/confirmed/retested/false_positive",
        ));
    }
    let level = {
        let l = body_str(&body, "evidenceLevel");
        if l.is_empty() {
            f.evidence_level.clone()
        } else {
            l
        }
    };
    validate_finding(&f.severity, &level).map_err(ApiError::bad_request)?;
    f.status = status.clone();
    f.evidence_level = level.clone();
    state.db.update_finding(&f).map_err(db_err)?;
    let id = state
        .db
        .insert(
            "biz_finding_retest",
            &[
                ("finding_id", json!(finding_id)),
                ("task_id", json!(f.task_id)),
                ("status", json!(status)),
                ("evidence_level", json!(level)),
                ("note", json!(body_str(&body, "note"))),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    crate::engine::record_activity(
        &state,
        f.task_id,
        "finding_retest",
        &user.user_name,
        &format!("漏洞 #{} 复测登记：{}（{}）", finding_id, status, level),
        json!({"findingId": finding_id, "retestId": id}),
    );
    json_ok(RuoYi::ok_msg_data(
        "复测已登记",
        json!({ "retestId": id, "findingStatus": status, "evidenceLevel": level }),
    ))
}

/// GET /business/finding/{finding_id}/regression — 确定性回归检查
pub async fn finding_regression(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let evs = state
        .db
        .list_evidences(Some(f.task_id), Some(finding_id))
        .map_err(db_err)?;
    let ev_count = evs
        .iter()
        .filter(|e| f.evidence_ids.contains(&e.evidence_id) || e.finding_id == Some(finding_id))
        .count();
    let bindings = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_finding_traffic WHERE finding_id = ?",
            &[json!(finding_id)],
        )
        .unwrap_or(0);
    let level_ok = ruoyi_domain::triage::level_rank(&f.evidence_level) >= 2;
    let sev_ok = !matches!(f.severity.as_str(), "critical" | "high")
        || ruoyi_domain::triage::level_rank(&f.evidence_level) >= 3;
    let checks = json!([
        { "name": "evidence_level_gate", "passed": level_ok && sev_ok, "detail": format!("证据等级 {} / 定级 {}", f.evidence_level, f.severity) },
        { "name": "evidence_present", "passed": ev_count > 0, "detail": format!("关联证据 {} 条", ev_count) },
        { "name": "traffic_bound_or_optional", "passed": true, "detail": format!("绑定流量 {} 条", bindings) },
        { "name": "fingerprint_present", "passed": !f.fingerprint.is_empty(), "detail": format!("指纹 {}", f.fingerprint) }
    ]);
    let passed = level_ok && sev_ok && ev_count > 0 && !f.fingerprint.is_empty();
    json_ok(RuoYi::ok_data(json!({
        "findingId": finding_id,
        "passed": passed,
        "checks": checks,
        "fingerprint": f.fingerprint,
        "retests": state.db.query_i64("SELECT COUNT(*) FROM biz_finding_retest WHERE finding_id = ?", &[json!(finding_id)]).unwrap_or(0)
    })))
}

/// GET /business/finding/{finding_id}/lineage — 漏洞谱系（证据/流量/复测/意图/同指纹关联）
pub async fn finding_lineage(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(finding_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:finding:query")?;
    let Some(f) = state.db.get_finding(finding_id).map_err(db_err)? else {
        return Err(ApiError::not_found("漏洞不存在"));
    };
    let evidences = state
        .db
        .list_evidences(Some(f.task_id), Some(finding_id))
        .map_err(db_err)?;
    let traffic = state
        .db
        .query_json(
            "SELECT b.binding_id AS bindingId, b.traffic_id AS trafficId, b.note, t.method, t.url, t.status_code AS statusCode, t.create_time AS createTime FROM biz_finding_traffic b LEFT JOIN biz_traffic t ON t.traffic_id = b.traffic_id WHERE b.finding_id = ? ORDER BY b.binding_id",
            &[json!(finding_id)],
        )
        .map_err(db_err)?;
    let retests = state
        .db
        .query_json("SELECT retest_id AS retestId, status, evidence_level AS evidenceLevel, note, create_by AS createBy, create_time AS createTime FROM biz_finding_retest WHERE finding_id = ? ORDER BY retest_id DESC", &[json!(finding_id)])
        .map_err(db_err)?;
    let intents = state.db.list_intents(f.task_id, None).map_err(db_err)?;
    let related = if f.fingerprint.is_empty() {
        vec![]
    } else {
        state
            .db
            .query_json("SELECT finding_id AS findingId, task_id AS taskId, title, severity, status FROM biz_finding WHERE fingerprint = ? AND finding_id <> ?", &[json!(f.fingerprint), json!(finding_id)])
            .map_err(db_err)?
    };
    json_ok(RuoYi::ok_data(json!({
        "finding": f,
        "evidences": evidences,
        "trafficBindings": traffic,
        "retests": retests,
        "intents": intents,
        "relatedByFingerprint": related
    })))
}

// ==================== 证据附件 artifacts ====================

/// 附件配额（可后台配置）：`biz.artifact.max_count` 与 `biz.artifact.max_bytes`。
/// 默认均为 0（不限制数量与容量）；只有显式配置为大于 0 时才执行配额检查。
pub fn artifact_quota(state: &AppState) -> (i64, i64) {
    let g = |k: &str| {
        state
            .settings
            .lock()
            .get(k)
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|v| *v >= 0)
            .unwrap_or(0)
    };
    (g("biz.artifact.max_count"), g("biz.artifact.max_bytes"))
}

/// POST /business/task/{task_id}/artifacts — multipart 上传（字段 file，可选字段 findingId）
pub async fn artifact_upload(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResp {
    require(&user, "business:evidence:add")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = crate::routes::common::parse_multipart(&ct, &body)?;
    let part = parts
        .iter()
        .find(|p| p.name == "file" && p.filename.is_some())
        .or_else(|| parts.iter().find(|p| p.filename.is_some()))
        .ok_or_else(|| ApiError::bad_request("缺少文件字段 file"))?;
    let filename = part
        .filename
        .clone()
        .unwrap_or_else(|| "artifact.bin".into());
    let finding_id = parts
        .iter()
        .find(|p| p.name == "findingId")
        .and_then(|p| String::from_utf8_lossy(&p.data).trim().parse::<i64>().ok());
    let count = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_artifact WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    let used = state
        .db
        .query_i64(
            "SELECT COALESCE(SUM(size),0)::BIGINT FROM biz_artifact WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    let (max_count, max_bytes) = artifact_quota(&state);
    if (max_count > 0 && count >= max_count)
        || (max_bytes > 0 && used + part.data.len() as i64 > max_bytes)
    {
        return Err(ApiError::warn(format!(
            "附件配额不足：当前 {count}/{max_count} 个，已用 {used} / {max_bytes} 字节；可在系统设置调整 biz.artifact.max_count / biz.artifact.max_bytes，或删除旧附件释放配额"
        )));
    }
    let ext = FsPath::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            e.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(10)
                .collect::<String>()
        })
        .unwrap_or_default();
    let new_name = if ext.is_empty() {
        uuid::Uuid::new_v4().simple().to_string()
    } else {
        format!("{}.{}", uuid::Uuid::new_v4().simple(), ext)
    };
    let rel_dir = format!("artifacts/{task_id}");
    let dir = state.config.data_dir.join(&rel_dir);
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(format!("创建附件目录失败: {e}")))?;
    std::fs::write(dir.join(&new_name), &part.data)
        .map_err(|e| ApiError::error(format!("写入附件失败: {e}")))?;
    let stored_path = format!("{rel_dir}/{new_name}");
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.starts_with("multipart/"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            mime_guess::from_path(&filename)
                .first_or_octet_stream()
                .to_string()
        });
    let kind = if content_type.starts_with("image/") {
        "screenshot"
    } else if filename.ends_with(".log") || filename.ends_with(".txt") {
        "log"
    } else {
        "file"
    };
    // 配置了 S3/MinIO 时同步上传对象（失败不阻断本地保存，记录告警日志）
    match crate::storage::put(&stored_path, &part.data, &content_type).await {
        Ok(true) => state.logs.push(
            "info",
            "storage",
            &format!("附件已上传对象存储：{stored_path}"),
        ),
        Ok(false) => {}
        Err(e) => state.logs.push(
            "warn",
            "storage",
            &format!("附件上传对象存储失败（保留本地副本）：{e}"),
        ),
    }
    crate::hf_persist::enqueue_kick(&state, vec![stored_path.clone()]);
    let sha = sha256_hex(&part.data);
    let id = state
        .db
        .insert(
            "biz_artifact",
            &[
                ("task_id", json!(task_id)),
                (
                    "finding_id",
                    match finding_id {
                        Some(v) => json!(v),
                        None => Value::Null,
                    },
                ),
                ("filename", json!(filename)),
                ("stored_path", json!(stored_path)),
                ("content_type", json!(content_type)),
                ("size", json!(part.data.len() as i64)),
                ("sha256", json!(sha)),
                ("kind", json!(kind)),
                ("create_by", json!(user.user_name)),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "上传成功",
        json!({ "artifactId": id, "filename": filename, "size": part.data.len(), "sha256": sha, "contentType": content_type, "kind": kind, "findingId": finding_id }),
    ))
}

/// GET /business/task/{task_id}/artifacts
pub async fn artifact_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:evidence:list")?;
    let mut sql = String::from(
        "SELECT artifact_id AS artifactId, task_id AS taskId, finding_id AS findingId, filename, content_type AS contentType, size, sha256, kind, create_by AS createBy, create_time AS createTime FROM biz_artifact WHERE task_id = ?",
    );
    let mut params = vec![json!(task_id)];
    if let Some(fid) = q.get("findingId").and_then(|v| v.parse::<i64>().ok()) {
        sql.push_str(" AND finding_id = ?");
        params.push(json!(fid));
    }
    sql.push_str(" ORDER BY artifact_id DESC");
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    let used = state
        .db
        .query_i64(
            "SELECT COALESCE(SUM(size),0)::BIGINT FROM biz_artifact WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    let (max_count, max_bytes) = artifact_quota(&state);
    json_ok(RuoYi::ok_data(
        json!({ "rows": rows, "quota": { "count": rows.len(), "maxCount": max_count, "usedBytes": used, "maxBytes": max_bytes } }),
    ))
}

/// GET /business/artifact/{artifact_id}/download
pub async fn artifact_download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
) -> Result<Response, ApiError> {
    require(&user, "business:evidence:list")?;
    let Some(row) = state
        .db
        .query_one("SELECT stored_path AS p, filename AS f, content_type AS c FROM biz_artifact WHERE artifact_id = ?", &[json!(artifact_id)])
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("附件不存在"));
    };
    let rel = row["p"].as_str().unwrap_or("");
    if rel.contains("..") {
        return Err(ApiError::bad_request("非法附件路径"));
    }
    let name = row["f"].as_str().unwrap_or("artifact.bin");
    let ct = row["c"]
        .as_str()
        .unwrap_or("application/octet-stream")
        .to_string();
    // 配置 S3 时优先读对象存储，回退本地 data_dir
    let mut data_opt: Option<Vec<u8>> = None;
    if crate::storage::from_env().is_some() {
        if let Ok(v) = crate::storage::get(rel).await {
            data_opt = v;
        }
    }
    let data = match data_opt {
        Some(b) => b,
        None => {
            let _ = crate::hf_persist::ensure_rel(&state, rel).await;
            let path = state.config.data_dir.join(rel);
            std::fs::read(&path).map_err(|_| ApiError::not_found("附件文件已丢失"))?
        }
    };
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, ct),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        data,
    )
        .into_response())
}

/// PATCH /business/artifact/{artifact_id} — 修改归属（绑定/解绑 finding）
pub async fn artifact_patch(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:evidence:add")?;
    let finding = body.get("findingId");
    let val = match finding {
        Some(Value::Null) => Value::Null,
        Some(v) => json!(v.as_i64().unwrap_or(0)),
        None => return Err(ApiError::bad_request("缺少 findingId（可传 null 解绑）")),
    };
    state
        .db
        .update(
            "biz_artifact",
            "artifact_id",
            artifact_id,
            &[("finding_id", val)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("归属已更新"))
}

/// DELETE /business/artifact/{artifact_id}
pub async fn artifact_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(artifact_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:evidence:remove")?;
    if let Some(row) = state
        .db
        .query_one(
            "SELECT stored_path AS p FROM biz_artifact WHERE artifact_id = ?",
            &[json!(artifact_id)],
        )
        .map_err(db_err)?
    {
        if let Some(rel) = row["p"].as_str() {
            if !rel.contains("..") {
                let _ = std::fs::remove_file(state.config.data_dir.join(rel));
                let _ = crate::storage::delete(rel).await;
                crate::hf_persist::delete_remote_rels(&state, &[rel.to_string()]).await;
            }
        }
    }
    state
        .db
        .delete_ids("biz_artifact", "artifact_id", &[artifact_id])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// GET /business/task/{task_id}/artifacts/export — 附件整包下载（zip：artifacts/<name> + manifest.json）
pub async fn artifact_export_zip(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> Result<Response, ApiError> {
    require(&user, "business:evidence:list")?;
    let rows = state
        .db
        .query_json(
            "SELECT artifact_id AS artifactId, task_id AS taskId, finding_id AS findingId, filename, stored_path, content_type, size, sha256, kind, create_by AS createBy, create_time AS createTime FROM biz_artifact WHERE task_id = ? ORDER BY artifact_id",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    if rows.is_empty() {
        return Err(ApiError::not_found("该任务没有证据附件"));
    }
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut manifest: Vec<Value> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for r in &rows {
        let rel = r["stored_path"].as_str().unwrap_or("");
        if rel.is_empty() || rel.contains("..") {
            continue;
        }
        let mut data: Option<Vec<u8>> = None;
        if crate::storage::from_env().is_some() {
            if let Ok(v) = crate::storage::get(rel).await {
                data = v;
            }
        }
        if data.is_none() {
            let _ = crate::hf_persist::ensure_rel(&state, rel).await;
            data = std::fs::read(state.config.data_dir.join(rel)).ok();
        }
        let Some(data) = data else { continue };
        let orig = r["filename"].as_str().unwrap_or("artifact.bin").to_string();
        let cnt = seen.entry(orig.clone()).or_insert(0);
        *cnt += 1;
        let name = if *cnt == 1 {
            orig.clone()
        } else {
            let ext = FsPath::new(&orig)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| format!(".{s}"))
                .unwrap_or_default();
            let stem = orig.strip_suffix(&ext).unwrap_or(&orig);
            format!("{}-{}{}", stem, *cnt, ext)
        };
        let entry_name = format!("artifacts/{name}");
        manifest.push(json!({
            "id": r["artifactId"], "findingId": r["findingId"], "file": entry_name, "name": orig,
            "kind": r["kind"], "mime": r["content_type"], "sizeBytes": r["size"], "sha256": r["sha256"],
            "createBy": r["createBy"], "createdAt": r["createTime"]
        }));
        files.push((entry_name, data));
    }
    if files.is_empty() {
        return Err(ApiError::not_found("附件文件均已丢失，无法打包"));
    }
    let count = files.len();
    let mf = json!({
        "taskId": task_id,
        "exportedAt": now_string(),
        "artifactCount": count,
        "policy": "证据保真：附件按原始字节打包，不脱敏不改写；sha256 见各条目清单。",
        "artifacts": manifest
    });
    files.push((
        "manifest.json".to_string(),
        serde_json::to_vec_pretty(&mf).unwrap_or_default(),
    ));
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    let bytes = ruoyi_domain::build_stored_zip(&refs);
    crate::audit::record(
        &state,
        &user.user_name,
        "artifact_export_zip",
        &task_id.to_string(),
        json!({ "count": count }),
    );
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"task-{task_id}-artifacts.zip\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

// ==================== 凭据池 ====================

/// GET /business/credential/list?taskId=
pub async fn credential_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rows = state
        .db
        .query_json(
            "SELECT credential_id AS credentialId, task_id AS taskId, name, role, username, login_url AS loginUrl, status, remark, create_time AS createTime, update_time AS updateTime FROM biz_credential WHERE task_id = ? ORDER BY credential_id",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    let mut rows = rows;
    for r in rows.iter_mut() {
        if let Some(obj) = r.as_object_mut() {
            obj.insert("secret".into(), json!("********"));
        }
    }
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// POST /business/credential
pub async fn credential_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let name = body_str(&body, "name");
    if task_id <= 0 || name.is_empty() {
        return Err(ApiError::bad_request("taskId 与凭据名称不能为空"));
    }
    let secret_plain = body_str(&body, "secret");
    let sealed = crate::datakey::seal_data(&state.config, &secret_plain);
    let id = state
        .db
        .insert(
            "biz_credential",
            &[
                ("task_id", json!(task_id)),
                ("name", json!(name)),
                ("role", json!(body_str(&body, "role"))),
                ("username", json!(body_str(&body, "username"))),
                ("secret", json!(sealed)),
                ("login_url", json!(body_str(&body, "loginUrl"))),
                ("status", json!("unchecked")),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "credentialId": id }),
    ))
}

/// PUT /business/credential
pub async fn credential_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let id = body_i64(&body, "credentialId");
    let mut cols: Vec<(&str, Value)> = vec![
        ("name", json!(body_str(&body, "name"))),
        ("role", json!(body_str(&body, "role"))),
        ("username", json!(body_str(&body, "username"))),
        ("login_url", json!(body_str(&body, "loginUrl"))),
        ("remark", json!(body_str(&body, "remark"))),
        ("update_time", json!(now_string())),
    ];
    let secret = body_str(&body, "secret");
    if !secret.is_empty() && !secret.contains("****") {
        cols.push((
            "secret",
            json!(crate::datakey::seal_data(&state.config, &secret)),
        ));
    }
    state
        .db
        .update("biz_credential", "credential_id", id, &cols)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

/// DELETE /business/credential/{ids}
pub async fn credential_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_credential", "credential_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

/// POST /business/credential/{credential_id}/check — 用凭据真实发一次登录请求并复用 cookie 会话
pub async fn credential_check(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(credential_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let Some(row) = state
        .db
        .query_one("SELECT task_id AS taskId, name, username, secret, login_url AS loginUrl FROM biz_credential WHERE credential_id = ?", &[json!(credential_id)])
        .map_err(db_err)?
    else {
        return Err(ApiError::not_found("凭据不存在"));
    };
    let task_id = row["taskId"].as_i64().unwrap_or(0);
    let username = row["username"].as_str().unwrap_or("").to_string();
    let sealed = row["secret"].as_str().unwrap_or("");
    let password = crate::datakey::open_row_secret(
        &state.config,
        &state.db,
        "biz_credential",
        "credential_id",
        credential_id,
        sealed,
    )
    .map_err(ApiError::warn)?;
    let url = {
        let u = row["loginUrl"].as_str().unwrap_or("").to_string();
        if u.is_empty() {
            let target = state
                .db
                .get_task(task_id)
                .ok()
                .flatten()
                .map(|t| t.target)
                .unwrap_or_default();
            format!("{}/login", target.trim_end_matches('/'))
        } else {
            u
        }
    };
    let result = async {
        scope_guard_paced(&state, task_id, &url).await?;
        let (ct, req_body) = build_login_body(&username, &password, "", "", false);
        let spec = HttpRequestSpec {
            method: "POST".into(),
            url: url.clone(),
            headers: vec![("Content-Type".into(), ct)],
            body: Some(req_body),
            timeout_s: 15,
        };
        let proxy = pick_proxy(&state)?;
        let (receipt, fallback) = send_http_resilient(&spec, None, proxy.as_deref())
            .await
            .map_err(ApiError::error)?;
        if let Some(reason) = fallback {
            record_egress_fallback(&state, task_id, &user.user_name, proxy.as_deref(), &reason);
        }
        let session = format!("cred-{credential_id}");
        let mut jar = load_cookies(&state, task_id, &session);
        merge_set_cookies(&mut jar, &receipt.set_cookies);
        save_cookies(&state, task_id, &session, &jar);
        let traffic_id = persist_traffic(
            &state,
            task_id,
            &session,
            &spec,
            &receipt,
            "username=***&password=***",
            "native_http",
        )?;
        let ok = (200..400).contains(&receipt.status_code);
        Ok::<_, ApiError>((ok, receipt.status_code, jar.len(), traffic_id, session))
    }
    .await;
    match result {
        Ok((ok, status, cookies, traffic_id, session)) => {
            let st = if ok { "ok" } else { "failed" };
            let _ = state.db.update(
                "biz_credential",
                "credential_id",
                credential_id,
                &[("status", json!(st)), ("update_time", json!(now_string()))],
            );
            crate::engine::record_activity(
                &state,
                task_id,
                "credential_check",
                &user.user_name,
                &format!(
                    "凭据「{}」登录自检：HTTP {}（{}）",
                    row["name"].as_str().unwrap_or(""),
                    status,
                    st
                ),
                json!({"credentialId": credential_id}),
            );
            json_ok(RuoYi::ok_data(
                json!({ "credentialId": credential_id, "status": st, "statusCode": status, "cookiesCount": cookies, "trafficId": traffic_id, "session": session }),
            ))
        }
        Err(e) => {
            let _ = state.db.update(
                "biz_credential",
                "credential_id",
                credential_id,
                &[
                    ("status", json!("failed")),
                    ("update_time", json!(now_string())),
                ],
            );
            Err(e)
        }
    }
}

// ==================== 操作约束 ====================

pub async fn constraint_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rows = state
        .db
        .query_json(
            "SELECT constraint_id AS constraintId, task_id AS taskId, kind, content, enabled, create_time AS createTime FROM biz_constraint WHERE task_id = ? ORDER BY constraint_id",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    let rows: Vec<Value> = rows
        .into_iter()
        .map(|mut r| {
            if let Some(obj) = r.as_object_mut() {
                let en = obj.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1) != 0;
                obj.insert("enabled".into(), json!(en));
            }
            r
        })
        .collect();
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn constraint_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let content = body_str(&body, "content");
    if task_id <= 0 || content.is_empty() {
        return Err(ApiError::bad_request("taskId 与约束内容不能为空"));
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "note".into() } else { k }
    };
    let id = state
        .db
        .insert(
            "biz_constraint",
            &[
                ("task_id", json!(task_id)),
                ("kind", json!(kind)),
                ("content", json!(content)),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
                ("create_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "constraintId": id }),
    ))
}

pub async fn constraint_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_constraint",
            "constraint_id",
            body_i64(&body, "constraintId"),
            &[
                ("kind", json!(body_str(&body, "kind"))),
                ("content", json!(body_str(&body, "content"))),
                (
                    "enabled",
                    json!(
                        body.get("enabled")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(true)
                    ),
                ),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn constraint_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .delete_ids("biz_constraint", "constraint_id", &parse_ids(&ids))
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

// ==================== Program Profile ====================

pub async fn program_profile_get(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    match program_profile_of(&state, task_id) {
        Some(mut v) => {
            if let Some(obj) = v.as_object_mut() {
                for k in ["allowedHosts", "deniedHosts"] {
                    if let Some(Value::String(s)) = obj.get(k).cloned() {
                        obj.insert(k.to_string(), serde_json::from_str(&s).unwrap_or(json!([])));
                    }
                }
                let dry = obj.get("dryRun").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
                obj.insert("dryRun".into(), json!(dry));
                let ar = obj.get("allowRace").and_then(|x| x.as_i64()).unwrap_or(0) != 0;
                obj.insert("allowRace".into(), json!(ar));
                let rr = obj
                    .get("recheckRedirect")
                    .and_then(|x| x.as_i64())
                    .unwrap_or(1)
                    != 0;
                obj.insert("recheckRedirect".into(), json!(rr));
                let rps = obj.get("rps").and_then(|x| x.as_f64()).unwrap_or(0.0);
                obj.insert("rps".into(), json!(rps));
            }
            json_ok(RuoYi::ok_data(v))
        }
        None => json_ok(RuoYi::ok_data(json!({
            "taskId": task_id, "programName": "", "platform": "", "allowedHosts": [], "deniedHosts": [], "maxConcurrent": 2, "windowStart": "", "windowEnd": "", "dryRun": false, "rps": 0.0, "allowRace": false, "bugBounty": "", "recheckRedirect": true, "remark": ""
        }))),
    }
}

pub async fn program_profile_put(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(task_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let allowed = body.get("allowedHosts").cloned().unwrap_or(json!([]));
    let denied = body.get("deniedHosts").cloned().unwrap_or(json!([]));
    let dry = body
        .get("dryRun")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let existing = state
        .db
        .query_one(
            "SELECT profile_id AS id FROM biz_program_profile WHERE task_id = ?",
            &[json!(task_id)],
        )
        .map_err(db_err)?;
    if let Some(row) = existing {
        let id = row["id"].as_i64().unwrap_or(0);
        state
            .db
            .update(
                "biz_program_profile",
                "profile_id",
                id,
                &[
                    ("program_name", json!(body_str(&body, "programName"))),
                    ("platform", json!(body_str(&body, "platform"))),
                    ("allowed_hosts", json!(allowed)),
                    ("denied_hosts", json!(denied)),
                    (
                        "max_concurrent",
                        json!(body_i64(&body, "maxConcurrent").max(1)),
                    ),
                    ("window_start", json!(body_str(&body, "windowStart"))),
                    ("window_end", json!(body_str(&body, "windowEnd"))),
                    ("dry_run", json!(dry)),
                    (
                        "rps",
                        json!(body.get("rps").and_then(|v| v.as_f64()).unwrap_or(0.0)),
                    ),
                    (
                        "allow_race",
                        json!(
                            body.get("allowRace")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        ),
                    ),
                    ("bug_bounty", json!(body_str(&body, "bugBounty"))),
                    (
                        "recheck_redirect",
                        json!(
                            body.get("recheckRedirect")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true)
                        ),
                    ),
                    ("remark", json!(body_str(&body, "remark"))),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    } else {
        state
            .db
            .insert(
                "biz_program_profile",
                &[
                    ("task_id", json!(task_id)),
                    ("program_name", json!(body_str(&body, "programName"))),
                    ("platform", json!(body_str(&body, "platform"))),
                    ("allowed_hosts", json!(allowed)),
                    ("denied_hosts", json!(denied)),
                    (
                        "max_concurrent",
                        json!(body_i64(&body, "maxConcurrent").max(1)),
                    ),
                    ("window_start", json!(body_str(&body, "windowStart"))),
                    ("window_end", json!(body_str(&body, "windowEnd"))),
                    ("dry_run", json!(dry)),
                    (
                        "rps",
                        json!(body.get("rps").and_then(|v| v.as_f64()).unwrap_or(0.0)),
                    ),
                    (
                        "allow_race",
                        json!(
                            body.get("allowRace")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false)
                        ),
                    ),
                    ("bug_bounty", json!(body_str(&body, "bugBounty"))),
                    (
                        "recheck_redirect",
                        json!(
                            body.get("recheckRedirect")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(true)
                        ),
                    ),
                    ("remark", json!(body_str(&body, "remark"))),
                    ("update_time", json!(now_string())),
                ],
            )
            .map_err(db_err)?;
    }
    json_ok(RuoYi::ok_msg("Program Profile 已保存"))
}

// ==================== 公司范围 ====================

pub async fn company_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json("SELECT company_id AS companyId, company_name AS companyName, remark, create_time AS createTime, update_time AS updateTime FROM biz_company ORDER BY company_id", &[])
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn company_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:add")?;
    let name = body_str(&body, "companyName");
    if name.is_empty() {
        return Err(ApiError::bad_request("companyName 不能为空"));
    }
    let id = state
        .db
        .insert(
            "biz_company",
            &[
                ("company_name", json!(name)),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data("新增成功", json!({ "companyId": id })))
}

pub async fn company_edit(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_company",
            "company_id",
            body_i64(&body, "companyId"),
            &[
                ("company_name", json!(body_str(&body, "companyName"))),
                ("remark", json!(body_str(&body, "remark"))),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("修改成功"))
}

pub async fn company_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(ids): Path<String>,
) -> ApiResp {
    require(&user, "business:task:remove")?;
    let id_vec = parse_ids(&ids);
    for id in &id_vec {
        state
            .db
            .delete_where("biz_company_scope", "company_id = ?", &[json!(id)])
            .map_err(db_err)?;
    }
    state
        .db
        .delete_ids("biz_company", "company_id", &id_vec)
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("删除成功"))
}

pub async fn company_scope_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(company_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let rows = state
        .db
        .query_json(
            "SELECT scope_id AS scopeId, company_id AS companyId, target, scope_type AS scopeType, state, source, remark, create_time AS createTime FROM biz_company_scope WHERE company_id = ? ORDER BY scope_id",
            &[json!(company_id)],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

pub async fn company_scope_add(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(company_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let scope_type = {
        let t = body_str(&body, "scopeType");
        if t.is_empty() { "domain".into() } else { t }
    };
    let target = validate_scope_entry(&body_str(&body, "target"), &scope_type)
        .map_err(ApiError::bad_request)?;
    let source = {
        let s = body_str(&body, "source");
        if s.is_empty() { "manual".into() } else { s }
    };
    let state_val = if source == "agent" {
        "pending"
    } else {
        "approved"
    };
    let id = state
        .db
        .insert(
            "biz_company_scope",
            &[
                ("company_id", json!(company_id)),
                ("target", json!(target)),
                ("scope_type", json!(scope_type)),
                ("state", json!(state_val)),
                ("source", json!(source)),
                ("remark", json!(body_str(&body, "remark"))),
                ("create_time", json!(now_string())),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg_data(
        "新增成功",
        json!({ "scopeId": id, "state": state_val }),
    ))
}

pub async fn company_scope_approve(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(scope_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_company_scope",
            "scope_id",
            scope_id,
            &[
                ("state", json!("approved")),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("审批通过"))
}

pub async fn company_scope_reject(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(scope_id): Path<i64>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    state
        .db
        .update(
            "biz_company_scope",
            "scope_id",
            scope_id,
            &[
                ("state", json!("rejected")),
                ("update_time", json!(now_string())),
            ],
        )
        .map_err(db_err)?;
    json_ok(RuoYi::ok_msg("已拒绝"))
}

// ==================== 拦截审批队列 ====================

/// POST /business/intercept/evaluate — 三层拦截求值（规则 + 启发式安全裁判 + 待审批）
pub async fn intercept_evaluate(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:list")?;
    let task_id = body_i64(&body, "taskId");
    if task_id > 0 {
        crate::routes::business::ensure_task_visible(&state, &user, task_id)?;
    }
    let kind = {
        let k = body_str(&body, "kind");
        if k.is_empty() { "command".into() } else { k }
    };
    let text = match kind.as_str() {
        "http" => format!(
            "{} {} {}",
            body_str(&body, "method"),
            body_str(&body, "url"),
            body_str(&body, "body")
        ),
        "asset" => body_str(&body, "value"),
        _ => body_str(&body, "command"),
    };
    let use_judge = body
        .get("useJudge")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let approval_id = body.get("approvalId").and_then(|v| v.as_i64());
    let o = evaluate_action(
        &state,
        task_id,
        &kind,
        &text,
        &user.user_name,
        use_judge,
        approval_id,
    )?;
    json_ok(RuoYi::ok_data(json!({
        "action": o.action,
        "layer": o.layer,
        "ruleId": o.rule_id,
        "ruleName": o.rule_name,
        "reason": o.reason,
        "pendingId": o.pending_id
    })))
}

/// GET /business/intercept/pending?taskId=&state=pending
pub async fn intercept_pending_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:intercept:list")?;
    let state_filter = q.get("state").cloned().unwrap_or_else(|| "pending".into());
    if state_filter == "pending" {
        // 查询待审批前先同步清扫一次超 30s 的记录，保证前端列表与历史看到的状态一致
        auto_approve_expired_intercepts(&state);
    }
    let mut where_sql = String::from("state = ?");
    let mut params = vec![json!(state_filter)];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    let sql = format!(
        "SELECT pending_id AS pendingId, task_id AS taskId, kind, payload, payload_hash AS payloadHash, rule_id AS ruleId, rule_name AS ruleName, layer, action, state, requested_by AS requestedBy, decided_by AS decidedBy, decide_remark AS decideRemark, create_time AS createTime, decided_at AS decidedAt FROM biz_intercept_pending WHERE {where_sql} ORDER BY pending_id DESC LIMIT 100"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

/// 默认拦截审批自动批准时限（秒）：超过该时间未人工审批则默认批准。
pub const INTERCEPT_AUTO_APPROVE_DEFAULT_SECS: i64 = 30;

/// 自动批准超时时长（秒）：默认 30 秒；可用环境变量 `RUOYI_INTERCEPT_AUTO_APPROVE_SECS`
/// 或系统设置 `biz.intercept.auto_approve_secs` 覆盖，`<=0` 表示关闭自动批准。
pub fn intercept_auto_approve_secs(state: &AppState) -> i64 {
    let raw = std::env::var("RUOYI_INTERCEPT_AUTO_APPROVE_SECS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            state
                .settings
                .lock()
                .get("biz.intercept.auto_approve_secs")
                .cloned()
                .filter(|s| !s.trim().is_empty())
        });
    raw.and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(INTERCEPT_AUTO_APPROVE_DEFAULT_SECS)
}

fn auto_approve_remark(state: &AppState) -> String {
    format!(
        "超过 {} 秒未人工审批，按默认策略自动批准",
        intercept_auto_approve_secs(state)
    )
}

fn is_intercept_expired(state: &AppState, create_time: &str) -> bool {
    let secs = intercept_auto_approve_secs(state);
    if secs <= 0 || create_time.trim().is_empty() {
        return false;
    }
    // create_time 与 format_ts 均为本地时间 "YYYY-MM-DD HH:MM:SS"，字典序即时间序
    let cutoff = format_ts(now_millis() - secs * 1000);
    create_time <= cutoff.as_str()
}

/// 拦截审批决策结果：区分本次原子决策成功、已被并发处理、记录不存在三种情况。
pub enum InterceptDecideResult {
    Applied {
        new_state: &'static str,
        resumed_intent_id: Option<i64>,
        steered_intent_id: Option<i64>,
    },
    AlreadyDecided(String),
    NotFound,
}

/// 原子 CAS 审批决策核心（人工点击与 30s 超时自动批准共用）：
/// `UPDATE ... WHERE pending_id = ? AND state = 'pending'` 保证并发下只有一个决策生效，
/// 只有生效的那一方才会写 hint/steer/续跑意图并唤醒引擎，杜绝重复触发执行。
pub fn apply_intercept_decision(
    state: &AppState,
    pending_id: i64,
    approve: bool,
    actor: &str,
    remark: &str,
) -> Result<InterceptDecideResult, ApiError> {
    let Some(row) = state
        .db
        .query_one(
            "SELECT state, task_id AS tid, kind, payload, payload_hash AS phash, intent_id AS iid, create_time AS ctime FROM biz_intercept_pending WHERE pending_id = ?",
            &[json!(pending_id)],
        )
        .map_err(db_err)?
    else {
        return Ok(InterceptDecideResult::NotFound);
    };
    if row["state"].as_str() != Some("pending") {
        return Ok(InterceptDecideResult::AlreadyDecided(
            row["state"].as_str().unwrap_or("").to_string(),
        ));
    }
    let new_state: &'static str = if approve { "approved" } else { "rejected" };
    let affected = state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET state = ?, decided_by = ?, decide_remark = ?, decided_at = ? WHERE pending_id = ? AND state = 'pending'",
            &[
                json!(new_state),
                json!(actor),
                json!(remark),
                json!(now_string()),
                json!(pending_id),
            ],
        )
        .map_err(db_err)?;
    if affected != 1 {
        let cur = state
            .db
            .query_one(
                "SELECT state FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(pending_id)],
            )
            .ok()
            .flatten()
            .and_then(|r| r["state"].as_str().map(|s| s.to_string()))
            .unwrap_or_else(|| "unknown".into());
        return Ok(InterceptDecideResult::AlreadyDecided(cur));
    }
    let tid = row["tid"].as_i64().unwrap_or(0);

    // 跨任务隔离门控（参照原设计 HandleAsk 绑定调用 worker 的 taskID 语义）：
    // 只有任务当前确实存在、状态为 running、且审批单创建时间不早于该任务的创建时间（排除 task_id 复用遗留的孤儿单据），
    // 才允许向引擎投递 hint/steer、新建续跑意图或唤醒任务。绝不向已停止/已删除/无关任务注入新工作。
    let can_resume = if approve && tid > 0 {
        state
            .db
            .query_one(
                "SELECT status, create_time AS createTime FROM biz_task WHERE task_id = ?",
                &[json!(tid)],
            )
            .ok()
            .flatten()
            .map(|t| {
                let st = t["status"].as_str().unwrap_or("");
                let t_ct = t["createTime"].as_str().unwrap_or("");
                let p_ct = row["ctime"].as_str().unwrap_or("");
                st == "running" && (p_ct.is_empty() || t_ct.is_empty() || p_ct >= t_ct)
            })
            .unwrap_or(false)
    } else {
        false
    };

    // 审批通过自动续跑：票据消费仍走原子 CAS + payload_hash 完全一致校验。
    // 原意图活跃 → 定向 steer + 全局 hint + 唤醒引擎；原意图终态/未知 → 新建 frontier open 意图自动执行。
    let mut resumed_intent_id: Option<i64> = None;
    let mut steered_intent_id: Option<i64> = None;
    if can_resume {
        let kind = row["kind"].as_str().unwrap_or("command");
        let payload = row["payload"].as_str().unwrap_or("");
        let phash = row["phash"].as_str().unwrap_or("");
        let arg_hint = if kind == "http" {
            "http_request(method=..., url=..., body=..., approval_id=...)"
        } else {
            "bash(command=..., approval_id=...)"
        };
        let preview = crate::context::truncate_bytes(payload, 1500);
        let instruction = format!(
            "审批已通过（pendingId={pending_id}，approval_id={pending_id}，payloadHash={phash}）。审批票据已就绪，仅对【与原始完全一致的动作参数】放行一次（CAS 原子消费）。请立即用 {arg_hint} 并携带 approval_id={pending_id} 重试刚才被拦的动作；原始 payload（必须与 approval_id 对应的原始参数一致）：\n{preview}"
        );

        let orig_iid = row["iid"].as_i64().unwrap_or(0);
        let orig_intent = if orig_iid > 0 {
            state
                .db
                .query_one(
                    "SELECT intent_id AS id, state FROM biz_intent WHERE intent_id = ? AND task_id = ?",
                    &[json!(orig_iid), json!(tid)],
                )
                .ok()
                .flatten()
        } else {
            None
        };
        let orig_state = orig_intent
            .as_ref()
            .and_then(|r| r["state"].as_str())
            .unwrap_or("");

        // 全局 planner hint（下一轮 consume_hints 注入）
        let _ = state.db.insert(
            "biz_task_hint",
            &[
                ("task_id", json!(tid)),
                ("kind", json!("hint")),
                ("content", json!(instruction)),
                ("actor", json!(actor)),
                ("consumed", json!(0)),
                ("create_time", json!(now_string())),
            ],
        );

        if matches!(orig_state, "claimed" | "open" | "pending") {
            // 原意图仍在执行：投递定向 steer（下次工具调用前拦截提示携带 approval_id 重试），不新建重复意图。
            let steer_text = format!(
                "[intent #{orig_iid}] {instruction}（本次工具调用若被 steer 提示跳过，请在下一条工具调用立即按上述参数带 approval_id 重试）"
            );
            let _ = state.db.insert(
                "biz_task_hint",
                &[
                    ("task_id", json!(tid)),
                    ("kind", json!("steer")),
                    ("content", json!(steer_text)),
                    ("actor", json!(actor)),
                    ("target_intent_id", json!(orig_iid)),
                    ("consumed", json!(0)),
                    ("create_time", json!(now_string())),
                ],
            );
            steered_intent_id = Some(orig_iid);
        } else {
            // 原意图已终态或未知：新建「执行已批准操作 pendingId=...」意图进 frontier
            let dup = state
                .db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND state IN ('open','pending','claimed') AND summary LIKE ?",
                    &[json!(tid), json!(format!("%pendingId={pending_id}%"))],
                )
                .unwrap_or(0);
            if dup == 0 {
                let summary = format!(
                    "执行已批准操作 pendingId={pending_id}（approval_id={pending_id}）：用 {arg_hint} 重试 {kind} 动作，参数须严格匹配原始 payload：{preview}",
                );
                let id = state
                    .db
                    .create_intent(&ruoyi_domain::Intent {
                        task_id: tid,
                        summary,
                        state: "open".into(),
                        ..Default::default()
                    })
                    .unwrap_or(0);
                if id > 0 {
                    resumed_intent_id = Some(id);
                }
            }
        }
        crate::engine::record_activity(
            state,
            tid,
            "intercept_auto_resume",
            "engine",
            &format!(
                "审批 #{} 已批准，自动触发续跑（steer 目标 {:?} / 新意图 {:?}）",
                pending_id, steered_intent_id, resumed_intent_id
            ),
            json!({
                "pendingId": pending_id,
                "steeredIntentId": steered_intent_id,
                "resumedIntentId": resumed_intent_id,
            }),
        );
    }
    if can_resume {
        state.wake_task(tid);
    }

    crate::engine::record_activity(
        state,
        tid,
        "intercept_decide",
        actor,
        &format!(
            "审批 #{pending_id} → {}{}",
            if approve { "批准" } else { "拒绝" },
            if remark.is_empty() {
                String::new()
            } else {
                format!("（{remark}）")
            }
        ),
        json!({"pendingId": pending_id, "approve": approve, "remark": remark}),
    );
    Ok(InterceptDecideResult::Applied {
        new_state,
        resumed_intent_id,
        steered_intent_id,
    })
}

/// 任务停止/取消/完成时，将其名下仍待审批的单据原子收口为 rejected（对齐参考实现 HandleAsk `<-ctx.Done()` 分支）。
/// 防止旧运行遗留的 pending 在超时自动批准或后续重跑中被错误执行。
pub fn cancel_pending_intercepts_for_task(state: &AppState, task_id: i64, reason: &str) -> u64 {
    if task_id <= 0 {
        return 0;
    }
    state
        .db
        .execute(
            "UPDATE biz_intercept_pending SET state = 'rejected', decided_by = 'system-cancel', decide_remark = ?, decided_at = ? WHERE task_id = ? AND state = 'pending'",
            &[json!(reason), json!(now_string()), json!(task_id)],
        )
        .unwrap_or(0)
}

/// 将超过自动批准时限（默认 30 秒）仍处于 `pending` 的拦截审批单自动置为批准并触发续跑。
/// 通过 `apply_intercept_decision` 的原子 CAS 保证多实例/并发下同一单据只生效一次；
/// 孤儿单据（所属 task_id 不存在或早于当前任务创建时间）直接清理，绝不批准或续跑进新任务。
pub fn auto_approve_expired_intercepts(state: &AppState) -> usize {
    let _ = state.db.execute(
        "DELETE FROM biz_intercept_pending p WHERE p.task_id > 0 AND NOT EXISTS (SELECT 1 FROM biz_task t WHERE t.task_id = p.task_id AND t.create_time <= p.create_time)",
        &[],
    );
    let secs = intercept_auto_approve_secs(state);
    if secs <= 0 {
        return 0;
    }
    let cutoff = format_ts(now_millis() - secs * 1000);
    let rows = state
        .db
        .query_json(
            "SELECT pending_id AS id FROM biz_intercept_pending WHERE state = 'pending' AND create_time <> '' AND create_time <= ? ORDER BY pending_id ASC LIMIT 20",
            &[json!(cutoff)],
        )
        .unwrap_or_default();
    let remark = auto_approve_remark(state);
    let mut approved = 0usize;
    for r in rows {
        let pid = r["id"].as_i64().unwrap_or(0);
        if pid <= 0 {
            continue;
        }
        if let Ok(InterceptDecideResult::Applied { .. }) =
            apply_intercept_decision(state, pid, true, "auto-approve-30s", &remark)
        {
            approved += 1;
        }
    }
    if approved > 0 {
        state.logs.push(
            "info",
            "intercept",
            &format!("{approved} 条拦截审批超过 {secs} 秒未人工处理，已默认批准并触发续跑"),
        );
    }
    approved
}

/// POST /business/intercept/pending/{pending_id}/decide — {approve: bool, remark?}
pub async fn intercept_decide(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Path(pending_id): Path<i64>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:intercept:edit")?;
    // 人工点击前先做一次超时清扫：若本条已超 30 秒被默认批准，提示前端刷新而不是报错误导
    auto_approve_expired_intercepts(&state);
    let approve = body
        .get("approve")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match apply_intercept_decision(
        &state,
        pending_id,
        approve,
        &user.user_name,
        &body_str(&body, "remark"),
    )? {
        InterceptDecideResult::NotFound => Err(ApiError::not_found("审批记录不存在")),
        InterceptDecideResult::AlreadyDecided(cur) => Err(ApiError::warn(format!(
            "该审批已处理（当前状态：{cur}），不能重复决策"
        ))),
        InterceptDecideResult::Applied {
            new_state,
            resumed_intent_id,
            steered_intent_id,
        } => json_ok(RuoYi::ok_msg_data(
            if approve {
                "已批准并触发续跑"
            } else {
                "已拒绝"
            },
            json!({
                "pendingId": pending_id,
                "state": new_state,
                "resumedIntentId": resumed_intent_id,
                "steeredIntentId": steered_intent_id,
            }),
        )),
    }
}

/// GET /business/intercept/history?taskId=
pub async fn intercept_history(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:intercept:list")?;
    let mut where_sql = String::from("state <> 'pending'");
    let mut params: Vec<Value> = vec![];
    if let Some(t) = q.get("taskId").and_then(|v| v.parse::<i64>().ok()) {
        where_sql.push_str(" AND task_id = ?");
        params.push(json!(t));
    }
    let sql = format!(
        "SELECT pending_id AS pendingId, task_id AS taskId, kind, payload, rule_id AS ruleId, rule_name AS ruleName, layer, action, state, requested_by AS requestedBy, decided_by AS decidedBy, decide_remark AS decideRemark, create_time AS createTime, decided_at AS decidedAt FROM biz_intercept_pending WHERE {where_sql} ORDER BY pending_id DESC LIMIT 100"
    );
    let rows = state.db.query_json(&sql, &params).map_err(db_err)?;
    json_ok(RuoYi::ok_data(Value::Array(rows)))
}

// ==================== 工作区文件（对齐原设计 workspace.go） ====================

/// 在线读取/编辑上限：超过后只返回 too_large 标记，引导下载查看（与原设计 maxWorkspaceRead 一致）。
const WS_MAX_READ: u64 = 2 * 1024 * 1024;
/// 单次上传上限。
const WS_MAX_UPLOAD: usize = 128 * 1024 * 1024;

/// 工作空间根目录 = 任务隔离工作目录（data_dir/tasks/{task_id}），与终端、Agent 产物同根。
fn ws_root(state: &AppState, task_id: i64) -> Result<PathBuf, ApiError> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("缺少任务 ID"));
    }
    if state.db.get_task(task_id).map_err(db_err)?.is_none() {
        return Err(ApiError::not_found("任务不存在"));
    }
    let root = state
        .config
        .data_dir
        .join("tasks")
        .join(task_id.to_string());
    std::fs::create_dir_all(&root).map_err(|e| ApiError::error(format!("创建工作区失败: {e}")))?;
    Ok(root)
}

/// 把用户提供的相对路径解析到任务工作目录内，返回 (根真实路径, 绝对路径, 规范化相对路径)。
/// 词法校验（拒绝 `..`、盘符、NUL）+ 符号链接真实路径校验，防止通过软链越出工作目录。
fn ws_resolve(
    state: &AppState,
    task_id: i64,
    rel: &str,
) -> Result<(PathBuf, PathBuf, String), ApiError> {
    let root = ws_root(state, task_id)?;
    let root_real = root.canonicalize().unwrap_or_else(|_| root.clone());
    let raw = rel.trim().replace('\\', "/");
    let raw = raw.trim_start_matches('/');
    if raw.contains('\0') || raw.contains(':') {
        return Err(ApiError::bad_request("非法路径"));
    }
    let segs: Vec<&str> = raw
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.contains(&"..") {
        return Err(ApiError::bad_request("非法路径"));
    }
    let clean_rel = segs.join("/");
    let abs = if clean_rel.is_empty() {
        root.clone()
    } else {
        root.join(&clean_rel)
    };
    if !abs.starts_with(&root) {
        return Err(ApiError::bad_request("非法路径"));
    }
    // 已存在目标按真实路径校验；新目标校验最近存在的父目录（软链父目录会解析到根外）。
    let anchor = if abs.exists() {
        abs.canonicalize().ok()
    } else {
        let mut cur = abs.parent().map(|p| p.to_path_buf());
        let mut found = None;
        while let Some(p) = cur {
            if p.exists() {
                found = p.canonicalize().ok();
                break;
            }
            cur = p.parent().map(|x| x.to_path_buf());
        }
        found
    };
    match anchor {
        Some(real) if real.starts_with(&root_real) => {}
        _ => return Err(ApiError::bad_request("非法路径")),
    }
    Ok((root_real, abs, clean_rel))
}

/// 绝对路径转回工作空间相对路径（正斜杠）。
fn ws_rel(root_real: &FsPath, abs: &FsPath) -> String {
    abs.strip_prefix(root_real)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

/// 目录项 JSON：兼容原版 dir/mtime 字段，同时保留旧前端使用的 isDir。
fn ws_entry_json(root_real: &FsPath, path: &FsPath) -> Option<Value> {
    let meta = std::fs::metadata(path).ok()?;
    let name = path.file_name()?.to_string_lossy().to_string();
    let dir = meta.is_dir();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    Some(json!({
        "name": name,
        "path": ws_rel(root_real, path),
        "dir": dir,
        "isDir": dir,
        "size": if dir { 0 } else { meta.len() },
        "mtime": mtime
    }))
}

/// GET /business/workspace/list?taskId=&path=
pub async fn workspace_list(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rel = q.get("path").cloned().unwrap_or_default();
    let (root_real, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    crate::hf_persist::hydrate_task(&state, task_id).await;
    if !path.exists() {
        return Err(ApiError::not_found("路径不存在"));
    }
    if !path.is_dir() {
        return Err(ApiError::bad_request("不是目录"));
    }
    let mut entries = Vec::new();
    for entry in
        std::fs::read_dir(&path).map_err(|e| ApiError::error(format!("读取目录失败: {e}")))?
    {
        let Ok(e) = entry else { continue };
        let p = e.path();
        // 指向工作目录之外的软链不列出
        if let Ok(real) = p.canonicalize() {
            if !real.starts_with(&root_real) {
                continue;
            }
        }
        if let Some(v) = ws_entry_json(&root_real, &p) {
            entries.push(v);
        }
    }
    // 目录在前，各自按名称（忽略大小写）排序
    entries.sort_by(|a, b| {
        let ad = a["dir"].as_bool().unwrap_or(false);
        let bd = b["dir"].as_bool().unwrap_or(false);
        bd.cmp(&ad).then_with(|| {
            let an = a["name"].as_str().unwrap_or("").to_lowercase();
            let bn = b["name"].as_str().unwrap_or("").to_lowercase();
            an.cmp(&bn)
        })
    });
    json_ok(RuoYi::ok_data(
        json!({ "path": clean_rel, "entries": entries }),
    ))
}

/// GET /business/workspace/read?taskId=&path= — 文本内联查看/编辑；二进制或超大返回标记。
pub async fn workspace_read(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rel = q.get("path").cloned().unwrap_or_default();
    let (_, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("是目录，不能作为文件读取"));
    }
    crate::hf_persist::hydrate_task(&state, task_id).await;
    let meta = std::fs::metadata(&path).map_err(|_| ApiError::not_found("文件不存在"))?;
    if meta.is_dir() {
        return Err(ApiError::bad_request("是目录，不能作为文件读取"));
    }
    if meta.len() > WS_MAX_READ {
        return json_ok(RuoYi::ok_data(json!({
            "path": clean_rel, "size": meta.len(), "binary": true, "too_large": true
        })));
    }
    let data = std::fs::read(&path).map_err(|e| ApiError::error(format!("读取失败: {e}")))?;
    if data.contains(&0) || std::str::from_utf8(&data).is_err() {
        return json_ok(RuoYi::ok_data(json!({
            "path": clean_rel, "size": meta.len(), "binary": true
        })));
    }
    let content = String::from_utf8_lossy(&data).to_string();
    json_ok(RuoYi::ok_data(json!({
        "path": clean_rel, "size": meta.len(), "binary": false, "content": content
    })))
}

/// POST /business/workspace/write {taskId, path, content} — 新建/覆盖文本文件。
pub async fn workspace_write(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let rel = body_str(&body, "path");
    let (_, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("非法路径"));
    }
    if path.is_dir() {
        return Err(ApiError::bad_request("目标是目录"));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| ApiError::error(format!("创建目录失败: {e}")))?;
    }
    std::fs::write(&path, body_str(&body, "content").as_bytes())
        .map_err(|e| ApiError::error(format!("写入失败: {e}")))?;
    crate::hf_persist::enqueue_kick(&state, vec![format!("tasks/{task_id}/{clean_rel}")]);
    json_ok(RuoYi::ok_msg_data("写入成功", json!({ "path": clean_rel })))
}

/// POST /business/workspace/mkdir {taskId, path}
pub async fn workspace_mkdir(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = body_i64(&body, "taskId");
    let rel = body_str(&body, "path");
    let (_, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("非法路径"));
    }
    std::fs::create_dir_all(&path).map_err(|e| ApiError::error(format!("创建目录失败: {e}")))?;
    json_ok(RuoYi::ok_msg_data("创建成功", json!({ "path": clean_rel })))
}

/// DELETE /business/workspace/delete?taskId=&path= — 删除文件或目录树（根目录不可删）。
pub async fn workspace_delete(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rel = q.get("path").cloned().unwrap_or_default();
    let (_, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("不允许删除工作区根目录"));
    }
    if !path.exists() {
        return Err(ApiError::not_found("路径不存在"));
    }
    if path.is_dir() {
        std::fs::remove_dir_all(&path).map_err(|e| ApiError::error(format!("删除失败: {e}")))?;
    } else {
        std::fs::remove_file(&path).map_err(|e| ApiError::error(format!("删除失败: {e}")))?;
    }
    crate::hf_persist::delete_remote_subtree(&state, &format!("tasks/{task_id}/{clean_rel}")).await;
    json_ok(RuoYi::ok_msg("删除成功"))
}

fn ws_ascii_filename(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_ascii() && !matches!(c, '"' | '\\' | '\r' | '\n' | ';') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.trim().is_empty() {
        "download.bin".into()
    } else {
        s
    }
}

fn ws_percent_encode(name: &str) -> String {
    let mut out = String::new();
    for b in name.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'.' | b'_' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// GET /business/workspace/download?taskId=&path= — 以附件形式下载文件。
pub async fn workspace_download(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    require(&user, "business:task:query")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let rel = q.get("path").cloned().unwrap_or_default();
    let (_, path, clean_rel) = ws_resolve(&state, task_id, &rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("是目录，不能下载"));
    }
    crate::hf_persist::hydrate_task(&state, task_id).await;
    let meta = std::fs::metadata(&path).map_err(|_| ApiError::not_found("文件不存在"))?;
    if meta.is_dir() {
        return Err(ApiError::bad_request("是目录，不能下载"));
    }
    let data = std::fs::read(&path).map_err(|e| ApiError::error(format!("读取失败: {e}")))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "download.bin".into());
    let cd = format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ws_ascii_filename(&name),
        ws_percent_encode(&name)
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header(CONTENT_DISPOSITION, cd)
        .header(axum::http::header::CONTENT_LENGTH, data.len().to_string())
        .body(Body::from(data))
        .map_err(|e| ApiError::error(e.to_string()))
}

/// POST /business/workspace/upload?taskId=&path=<dir> — multipart 表单字段 file（可多个）。
pub async fn workspace_upload(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let task_id = q
        .get("taskId")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let dir_rel = q.get("path").cloned().unwrap_or_default();
    let (_, dir_abs, clean_dir) = ws_resolve(&state, task_id, &dir_rel)?;
    if !dir_abs.is_dir() {
        return Err(ApiError::bad_request("目标目录不存在"));
    }
    if body.len() > WS_MAX_UPLOAD {
        return Err(ApiError::bad_request(format!(
            "上传超出大小限制（{} MB）",
            WS_MAX_UPLOAD / 1024 / 1024
        )));
    }
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = crate::routes::common::parse_multipart(&ct, &body)?;
    let mut saved: Vec<String> = Vec::new();
    for p in parts.iter().filter(|p| p.filename.is_some()) {
        let fname = p.filename.clone().unwrap_or_default().replace('\\', "/");
        let name = fname.rsplit('/').next().unwrap_or("").trim().to_string();
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains(':')
            || name.contains('\0')
        {
            continue;
        }
        let target_rel = if clean_dir.is_empty() {
            name.clone()
        } else {
            format!("{clean_dir}/{name}")
        };
        let (_, dest, rel_norm) = ws_resolve(&state, task_id, &target_rel)?;
        if dest.is_dir() {
            return Err(ApiError::bad_request(format!("存在同名目录：{name}")));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| ApiError::error(format!("创建目录失败: {e}")))?;
        }
        std::fs::write(&dest, &p.data)
            .map_err(|e| ApiError::error(format!("保存失败 {name}: {e}")))?;
        crate::hf_persist::enqueue_kick(&state, vec![format!("tasks/{task_id}/{rel_norm}")]);
        saved.push(rel_norm);
    }
    if saved.is_empty() {
        return Err(ApiError::bad_request("缺少上传文件(表单字段 file)"));
    }
    let n = saved.len();
    json_ok(RuoYi::ok_msg_data(
        "上传成功",
        json!({ "uploaded": n, "files": saved }),
    ))
}

// ==================== 宿主环境体检 ====================

/// GET /business/hostenv/status — 检测常用渗透工具是否可用
pub async fn hostenv_status(
    State(_state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let tools = [
        "bash",
        "curl",
        "python3",
        "node",
        "git",
        "nmap",
        "sqlmap",
        "nuclei",
        "ffuf",
        "subfinder",
        "httpx",
        "jq",
        "openssl",
        "nc",
    ];
    let mut list = Vec::new();
    for tool in tools {
        if tool == "bash" && cfg!(windows) {
            let exists = FsPath::new(r"C://Program Files//Git//bin//bash.exe").exists();
            list.push(json!({ "name": tool, "available": exists, "version": if exists { "Git Bash" } else { "" } }));
            continue;
        }
        let mut cmd = tokio::process::Command::new(tool);
        cmd.arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let available = match tokio::time::timeout(
            std::time::Duration::from_millis(1500),
            cmd.output(),
        )
        .await
        {
            Ok(Ok(out)) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                let first = text
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(80)
                    .collect::<String>();
                list.push(json!({ "name": tool, "available": out.status.success() || !first.is_empty(), "version": first }));
                continue;
            }
            _ => false,
        };
        list.push(json!({ "name": tool, "available": available, "version": "" }));
    }
    let available = list
        .iter()
        .filter(|t| t["available"].as_bool().unwrap_or(false))
        .count();
    json_ok(RuoYi::ok_data(
        json!({ "tools": list, "available": available, "total": list.len() }),
    ))
}

#[cfg(test)]
mod lognormal_jitter_tests {
    use super::lognormal_interval_multiplier;

    #[test]
    fn interval_multiplier_is_bounded_and_varied() {
        assert_eq!(lognormal_interval_multiplier(0.0, 12345), (1.0, 12345));
        let mut s = 0xDEAD_BEEF_CAFE_1234u64;
        let mut sum = 0f64;
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..10_000 {
            let (m, next) = lognormal_interval_multiplier(0.35, s);
            s = next;
            assert!((0.9..=2.5).contains(&m), "乘子必须落在 [0.9, 2.5]: {m}");
            sum += m;
            distinct.insert((m * 1000.0).round() as i64);
        }
        assert!(distinct.len() > 200, "抖动间隔乘子应有足够多样性");
        let mean = sum / 10_000.0;
        assert!(mean > 0.95 && mean < 1.35, "平均乘子应在合理区间: {mean}");
    }
}
