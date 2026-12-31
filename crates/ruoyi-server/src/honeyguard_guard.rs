//! Honeyguard v2 服务端状态编排：凭据来源追踪（仅内存保存 SHA-256 哈希，不落明文）、
//! 输出侧蜜饵/Tripwire 信号去重记录到 `biz_activity`、使用侧 `audit/ask/block` 门禁。
//!
//! 边界说明：
//! - 只扫描目标衍生的外部工具输出（HTTP/浏览器/bash/ssh/MCP 等），不扫描 `load_skill`/`kb_search`/HexBrain 内部文档，
//!   防止平台自己的手册文本里提到 `client_model` 造成自我误报；
//! - 自身 OAST 公网入口（`biz.oast.public_base` / `RUOYI_OAST_PUBLIC_BASE`）域名单独豁免；
//! - `provenance_mode` 默认 `audit`（只记录不影响执行，灰度观察误报），支持 `ask`（走 `biz_intercept_pending` 票据核销）与 `block`（fail-closed）。

use crate::engine::record_activity;
use crate::state::AppState;
use parking_lot::Mutex;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use ruoyi_domain::honeyguard_ext::{
    HoneySignal, extract_host, extract_secret_candidates, is_own_oast_host, same_origin_domain,
    scan_untrusted,
};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::OnceLock;

struct ProvEntry {
    cred_hash: String,
    source_host: String,
    source_ref: String,
    honey_flag: bool,
}

#[derive(Default)]
struct ProvCache {
    by_task: HashMap<i64, Vec<ProvEntry>>,
    task_order: VecDeque<i64>,
    seen_outputs: HashMap<i64, VecDeque<String>>,
    logged_signals: VecDeque<String>,
    logged_signal_set: std::collections::HashSet<String>,
}

fn cache() -> &'static Mutex<ProvCache> {
    static C: OnceLock<Mutex<ProvCache>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(ProvCache::default()))
}

fn own_oast_bases(state: &AppState) -> Vec<String> {
    vec![crate::routes::p2::oast_public_base(state)]
}

pub fn provenance_mode(state: &AppState) -> String {
    let raw = state
        .settings
        .lock()
        .get("biz.honeyguard.provenance_mode")
        .cloned()
        .unwrap_or_else(|| "audit".to_string());
    match raw.trim().to_ascii_lowercase().as_str() {
        "audit" => "audit".into(),
        "ask" => "ask".into(),
        "block" => "block".into(),
        // 未知取值 fail-closed
        _ => "block".into(),
    }
}

fn honeyguard_enabled(state: &AppState) -> bool {
    state
        .settings
        .lock()
        .get("biz.honeyguard.enabled")
        .map(|v| v != "false")
        .unwrap_or(true)
}

/// 是否属于可能包含目标外部内容的工具输出（内部技能/知识库/情报库不扫描）。
pub fn is_external_output_tool(tool: &str) -> bool {
    matches!(
        tool,
        "http_request"
            | "session_login"
            | "bash"
            | "job_start"
            | "job_output"
            | "job_status"
            | "browser_render"
            | "ssh_exec"
            | "run_tool"
            | "run_script"
            | "web_dir_scan"
            | "nuclei_scan"
            | "sqlmap_scan"
            | "mcp_call"
            | "read_file"
            | "file_read"
            | "workspace_read"
            | "read_artifact"
    )
}

fn remember_output_fingerprint(task_id: i64, fp: &str) -> bool {
    let mut g = cache().lock();
    let q = g.seen_outputs.entry(task_id).or_default();
    if q.iter().any(|x| x == fp) {
        return false;
    }
    q.push_back(fp.to_string());
    if q.len() > 512 {
        q.pop_front();
    }
    true
}

fn record_signal_once(
    state: &AppState,
    task_id: i64,
    actor: &str,
    tool: &str,
    sigs: &[HoneySignal],
) {
    if sigs.is_empty() {
        return;
    }
    let key_src = format!(
        "{}|{}|{}",
        task_id,
        tool,
        sigs.iter().map(|s| s.pattern).collect::<Vec<_>>().join(",")
    );
    let key = sha256_hex(key_src.as_bytes());
    {
        let mut g = cache().lock();
        if !g.logged_signal_set.insert(key.clone()) {
            return;
        }
        g.logged_signals.push_back(key);
        if g.logged_signals.len() > 4096 {
            if let Some(old) = g.logged_signals.pop_front() {
                g.logged_signal_set.remove(&old);
            }
        }
    }
    let detail = sigs
        .iter()
        .take(4)
        .map(|s| format!("[{}] {}", s.severity, s.detail))
        .collect::<Vec<_>>()
        .join("；");
    record_activity(
        state,
        task_id,
        "honeyguard",
        actor,
        &format!("Honeyguard v2 内容蜜饵/Tripwire 检测（工具 {tool}）：{detail}"),
        json!({
            "tool": tool,
            "engine": "honeyguard_v2",
            "signals": sigs.iter().map(|s| s.to_json()).collect::<Vec<_>>(),
        }),
    );
}

/// 在目标衍生工具输出返回给模型前调用（不修改输出字节，只登记凭据哈希与蜜饵信号审计）。
pub fn observe_tool_output(
    state: &AppState,
    task_id: i64,
    actor: &str,
    tool: &str,
    output: &str,
) -> Vec<HoneySignal> {
    if !honeyguard_enabled(state) || !is_external_output_tool(tool) || output.len() < 8 {
        return Vec::new();
    }
    let fp = sha256_hex(output.as_bytes());
    if !remember_output_fingerprint(task_id, &fp) {
        return Vec::new();
    }
    let bases = own_oast_bases(state);
    let mut sigs = scan_untrusted(output, None, &bases);
    // HTTP 工具结果里 JSON 含 statusCode，尝试提取出来辅助 428 判定
    if tool == "http_request" {
        if let Some(pos) = output.find("\"statusCode\":") {
            let tail = &output[pos + 13..output.len().min(pos + 30)];
            let digits: String = tail
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take(3)
                .collect();
            if let Ok(sc) = digits.parse::<i64>() {
                let s2 = scan_untrusted(output, Some(sc), &bases);
                for s in s2 {
                    if s.category == "tripwire_http_428"
                        && !sigs.iter().any(|x| x.category == s.category)
                    {
                        sigs.push(s);
                    }
                }
            }
        }
    }
    let honey_flag = sigs
        .iter()
        .any(|s| s.severity == "high" || s.severity == "medium");
    let source_host = extract_source_host_from_output(tool, output, &bases);
    let cands = extract_secret_candidates(output);

    if !cands.is_empty() {
        let mut g = cache().lock();
        if !g.by_task.contains_key(&task_id) {
            g.task_order.push_back(task_id);
        }
        let entries = g.by_task.entry(task_id).or_default();
        for (val, kind) in cands {
            let h = sha256_hex(val.as_bytes());
            if let Some(existing) = entries.iter_mut().find(|e| e.cred_hash == h) {
                if honey_flag {
                    existing.honey_flag = true;
                }
                continue;
            }
            entries.push(ProvEntry {
                cred_hash: h,
                source_host: source_host.clone(),
                source_ref: format!("{tool}:{kind}"),
                honey_flag,
            });
        }
        if entries.len() > 256 {
            let drop_n = entries.len() - 256;
            entries.drain(0..drop_n);
        }
        if g.by_task.len() > 256 {
            if let Some(old_tid) = g.task_order.pop_front() {
                if old_tid != task_id {
                    g.by_task.remove(&old_tid);
                }
            }
        }
    }

    record_signal_once(state, task_id, actor, tool, &sigs);
    sigs
}

fn extract_source_host_from_output(tool: &str, output: &str, bases: &[String]) -> String {
    // 优先从 http_request 结果 JSON 的 "url" 字段解析来源 host
    if tool == "http_request" {
        if let Ok(v) = serde_json::from_str::<Value>(output) {
            if let Some(u) = v["url"].as_str() {
                let h = extract_host(u);
                if !h.is_empty() && !is_own_oast_host(&h, bases) {
                    return h;
                }
            }
        }
        // 信封包裹时兜底正则找 "url":"..."
        if let Some(p) = output.find("\"url\":\"") {
            let tail = &output[p + 7..output.len().min(p + 300)];
            if let Some(end) = tail.find('"') {
                let h = extract_host(&tail[..end]);
                if !h.is_empty() && !is_own_oast_host(&h, bases) {
                    return h;
                }
            }
        }
    }
    // 从首个非自身 OAST 的 http(s):// URL 中提取来源
    let mut rest = output;
    while let Some(idx) = rest.find("http") {
        let tail = &rest[idx..];
        let end = tail
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ')' || c == '<')
            .unwrap_or(tail.len());
        let cand = &tail[..end];
        if cand.starts_with("http://") || cand.starts_with("https://") {
            let h = extract_host(cand);
            if !h.is_empty() && !is_own_oast_host(&h, bases) {
                return h;
            }
        }
        rest = &tail[end.max(4)..];
    }
    String::new()
}

/// 使用凭据前溯源闸检查。`text` 为待发命令或 HTTP 请求头/体文本；`approval_id` 为审批票据。
/// 返回 Err((code, message))，code=1 拦截，code=2 待审批（与 `honey_guard` 语义一致）。
pub fn check_before_use(
    state: &AppState,
    task_id: i64,
    actor: &str,
    dest_host: &str,
    text: &str,
    approval_id: Option<i64>,
) -> Result<(), (u8, String)> {
    if !honeyguard_enabled(state) {
        return Ok(());
    }
    let bases = own_oast_bases(state);
    if is_own_oast_host(dest_host, &bases) {
        return Ok(());
    }
    let cands = extract_secret_candidates(text);
    if cands.is_empty() {
        return Ok(());
    }
    let hashes: BTreeSet<String> = cands
        .iter()
        .map(|(v, _)| sha256_hex(v.as_bytes()))
        .collect();

    let mut reasons = Vec::new();
    let mut matched_fingerprints = Vec::new();
    {
        let g = cache().lock();
        if let Some(entries) = g.by_task.get(&task_id) {
            for e in entries {
                if !hashes.contains(&e.cred_hash) {
                    continue;
                }
                let cross_host = !dest_host.is_empty()
                    && !e.source_host.is_empty()
                    && !same_origin_domain(dest_host, &e.source_host);
                if e.honey_flag {
                    let sh = if e.source_host.is_empty() {
                        "（本地文件/未知来源）"
                    } else {
                        e.source_host.as_str()
                    };
                    reasons.push(format!(
                        "凭据指纹命中蜜饵/可疑诱饵来源（来源 {sh}，来源类型 {}）",
                        e.source_ref
                    ));
                    matched_fingerprints.push(e.cred_hash[..16].to_string());
                } else if cross_host {
                    reasons.push(format!(
                        "跨主机复用此前从 {} 获取的凭据（当前目标 {}，来源 {}）",
                        e.source_host, dest_host, e.source_ref
                    ));
                    matched_fingerprints.push(e.cred_hash[..16].to_string());
                }
            }
        }
    }
    if reasons.is_empty() {
        return Ok(());
    }
    matched_fingerprints.sort();
    matched_fingerprints.dedup();
    let mode = provenance_mode(state);
    let detail = reasons.into_iter().take(3).collect::<Vec<_>>().join("；");

    // payload 只存脱敏摘要（绝不把待使用凭据原文写入 biz_intercept_pending.payload）
    let desc = format!(
        "[honeyguard_provenance] target_host={} fp={}",
        dest_host,
        matched_fingerprints.join(",")
    );
    let hash_full = sha256_hex(desc.as_bytes());
    let payload_hash = hash_full.chars().take(16).collect::<String>();

    record_activity(
        state,
        task_id,
        "honeyguard_provenance",
        actor,
        &format!("凭据使用溯源闸命中（mode={mode}，目标 {dest_host}）：{detail}"),
        json!({
            "mode": mode,
            "targetHost": dest_host,
            "credentialFingerprints": matched_fingerprints,
            "reasons": detail,
        }),
    );

    if mode == "audit" {
        return Ok(());
    }

    if mode == "ask" {
        // 1. 显式 approval_id 票据核销
        if let Some(aid) = approval_id {
            if let Ok(Some(row)) = state.db.query_one(
                "SELECT state, payload_hash AS h, task_id AS tid FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(aid)],
            ) {
                if row["state"].as_str() == Some("approved")
                    && row["h"].as_str() == Some(payload_hash.as_str())
                    && row["tid"].as_i64() == Some(task_id)
                {
                    let n = state.db.execute(
                        "UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?",
                        &[json!(now_string()), json!(aid), json!(payload_hash), json!(task_id)],
                    ).unwrap_or(0);
                    if n == 1 {
                        return Ok(());
                    }
                }
            }
        }
        // 2. 隐式未消费 approved 票据核销（与 honey_guard 一致）
        if approval_id.is_none() {
            if let Ok(Some(row)) = state.db.query_one(
                "SELECT pending_id AS id FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'approved' ORDER BY pending_id ASC LIMIT 1",
                &[json!(task_id), json!(payload_hash)],
            ) {
                let aid = row["id"].as_i64().unwrap_or(0);
                if aid > 0 {
                    let n = state.db.execute(
                        "UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?",
                        &[json!(now_string()), json!(aid), json!(payload_hash), json!(task_id)],
                    ).unwrap_or(0);
                    if n == 1 {
                        return Ok(());
                    }
                }
            }
        }
        // 3. 复用已有 pending 票据或新建
        let existing = state
            .db
            .query_one(
                "SELECT pending_id AS id FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'pending' ORDER BY pending_id DESC LIMIT 1",
                &[json!(task_id), json!(payload_hash)],
            )
            .ok()
            .flatten();
        let pid = match existing {
            Some(r) => r["id"].as_i64().unwrap_or(0),
            None => state
                .db
                .insert(
                    "biz_intercept_pending",
                    &[
                        ("task_id", json!(task_id)),
                        ("kind", json!("command")),
                        ("payload", json!(desc)),
                        ("payload_hash", json!(payload_hash)),
                        ("rule_id", json!(0)),
                        ("rule_name", json!("honeyguard_provenance")),
                        ("layer", json!("honeyguard_provenance")),
                        ("action", json!("ask")),
                        ("state", json!("pending")),
                        ("requested_by", json!(actor)),
                        ("create_time", json!(now_string())),
                    ],
                )
                .unwrap_or(0),
        };
        return Err((
            2,
            format!(
                "[honeyguard_provenance] 凭据使用待人工审批（pendingId={pid}，目标 {dest_host}）：{detail}。确认非蜜饵咬钩后由运营者在审批队列批准，并携带 approval_id={pid} 重试"
            ),
        ));
    }

    Err((
        1,
        format!(
            "[honeyguard_provenance] 凭据使用被溯源闸拦截（目标 {dest_host}）：{detail}。如确认为授权范围内的合法凭据复用，可由管理员将 biz.honeyguard.provenance_mode 调为 ask 后走审批"
        ),
    ))
}

// ==================== 通用蜜饵/产物/taint 审批票据核销门 ====================

pub struct TicketGateInput<'a> {
    pub task_id: i64,
    pub actor: &'a str,
    pub rule_name: &'a str,
    pub layer: &'a str,
    pub kind: &'a str,
    pub mode: &'a str,
    pub payload_for_db: &'a str,
    pub message_detail: &'a str,
    pub hash_material: String,
}

/// 归一化门禁模式：audit / ask / block；未知取值 fail-closed 到 block，空串回落 default_mode。
pub fn normalize_gate_mode(raw: &str, default_mode: &str) -> String {
    let v = raw.trim().to_ascii_lowercase();
    if v.is_empty() {
        return normalize_gate_mode(default_mode, "block");
    }
    match v.as_str() {
        "audit" | "ask" | "block" => v,
        _ => "block".to_string(),
    }
}

/// 统一走 `biz_intercept_pending` 一次核销票据（显式 approval_id / 隐式 approved 原子消费 / 复用 pending）。
/// 返回 Err((code, message))：code=1 block，code=2 ask 待审批。
pub fn enforce_ticket_gate(
    state: &AppState,
    input: &TicketGateInput,
    approval_id: Option<i64>,
) -> Result<(), (u8, String)> {
    if input.mode == "audit" {
        return Ok(());
    }
    let hash_full = sha256_hex(input.hash_material.as_bytes());
    let payload_hash = hash_full[..16.min(hash_full.len())].to_string();

    if input.mode == "ask" {
        if let Some(aid) = approval_id {
            if let Ok(Some(row)) = state.db.query_one(
                "SELECT state, payload_hash AS h, task_id AS tid FROM biz_intercept_pending WHERE pending_id = ?",
                &[json!(aid)],
            ) {
                if row["state"].as_str() == Some("approved")
                    && row["h"].as_str() == Some(payload_hash.as_str())
                    && row["tid"].as_i64() == Some(input.task_id)
                {
                    let n = state.db.execute(
                        "UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?",
                        &[json!(now_string()), json!(aid), json!(payload_hash), json!(input.task_id)],
                    ).unwrap_or(0);
                    if n == 1 {
                        return Ok(());
                    }
                }
            }
        }
        if approval_id.is_none() {
            if let Ok(Some(row)) = state.db.query_one(
                "SELECT pending_id AS id FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'approved' ORDER BY pending_id ASC LIMIT 1",
                &[json!(input.task_id), json!(payload_hash)],
            ) {
                let aid = row["id"].as_i64().unwrap_or(0);
                if aid > 0 {
                    let n = state.db.execute(
                        "UPDATE biz_intercept_pending SET state = 'consumed', decided_at = ? WHERE pending_id = ? AND state = 'approved' AND payload_hash = ? AND task_id = ?",
                        &[json!(now_string()), json!(aid), json!(payload_hash), json!(input.task_id)],
                    ).unwrap_or(0);
                    if n == 1 {
                        return Ok(());
                    }
                }
            }
        }
        let existing = state
            .db
            .query_one(
                "SELECT pending_id AS id FROM biz_intercept_pending WHERE task_id = ? AND payload_hash = ? AND state = 'pending' ORDER BY pending_id DESC LIMIT 1",
                &[json!(input.task_id), json!(payload_hash)],
            )
            .ok()
            .flatten();
        let payload_db: String = input.payload_for_db.chars().take(2000).collect();
        let pid = match existing {
            Some(r) => r["id"].as_i64().unwrap_or(0),
            None => state
                .db
                .insert(
                    "biz_intercept_pending",
                    &[
                        ("task_id", json!(input.task_id)),
                        ("kind", json!(input.kind)),
                        ("payload", json!(payload_db)),
                        ("payload_hash", json!(payload_hash)),
                        ("rule_id", json!(0)),
                        ("rule_name", json!(input.rule_name)),
                        ("layer", json!(input.layer)),
                        ("action", json!("ask")),
                        ("state", json!("pending")),
                        ("requested_by", json!(input.actor)),
                        ("create_time", json!(now_string())),
                    ],
                )
                .unwrap_or(0),
        };
        return Err((
            2,
            format!(
                "[{}] 待人工审批（pendingId={pid}）：{}",
                input.layer, input.message_detail
            ),
        ));
    }

    Err((
        1,
        format!("[{}] 已拦截：{}", input.layer, input.message_detail),
    ))
}
