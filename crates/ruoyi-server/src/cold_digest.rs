//! 冷图压缩（cold-digest）生产端与摘要索引：
//! - 把超过热窗口（及可选 cold_since_round 轮次条件）的冷 `intent`（done/exhausted）/ `fact` 图节点折叠为 `kind='digest'` 节点；
//! - 写入 `props.members`（成员 node_id 列表）与 `covers` 边（`digest --covers--> member`），与 `expand_digest(node_id)` 完全兼容；
//! - `content_version` 哈希签名缓存 + 确定性 `node_key` 幂等复用；成员状态/内容变化或成员不再满足冷条件时旧摘要 `superseded`；
//! - 绝不折叠 `finding` / `goal` / `hint` / `asset` 节点。

use crate::context::{add_graph_edge, truncate_bytes, upsert_graph_node};
use crate::state::AppState;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdOptions {
    pub min_members: usize,
    pub hot_recent: usize,
    pub cold_since_round: i64,
    pub chunk_size: usize,
}

fn setting_i64(state: &AppState, key: &str, default: i64, lo: i64, hi: i64) -> i64 {
    state
        .settings
        .lock()
        .get(key)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(lo, hi)
}

pub fn options_from_settings(state: &AppState) -> ColdOptions {
    let min_members = setting_i64(state, "biz.cold_digest.min_members", 12, 2, 200) as usize;
    let chunk_size = setting_i64(
        state,
        "biz.cold_digest.chunk_size",
        24,
        min_members as i64,
        200,
    ) as usize;
    ColdOptions {
        min_members,
        hot_recent: setting_i64(state, "biz.cold_digest.hot_recent", 10, 2, 200) as usize,
        cold_since_round: setting_i64(state, "biz.cold_digest.since_round", 2, 0, 100),
        chunk_size,
    }
}

fn is_superseded(props: &Value) -> bool {
    props.get("status").and_then(|s| s.as_str()) == Some("superseded")
        || props
            .get("superseded")
            .and_then(|b| b.as_bool())
            .unwrap_or(false)
}

fn member_ids_of(props: &Value) -> Vec<i64> {
    props
        .get("members")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| {
                    x.as_i64()
                        .or_else(|| x.get("id").and_then(|v| v.as_i64()))
                        .or_else(|| x.get("nodeId").and_then(|v| v.as_i64()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_props(raw: &Value) -> Value {
    raw.as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .unwrap_or_else(|| {
            if raw.is_object() {
                raw.clone()
            } else {
                json!({})
            }
        })
}

struct ColdContext {
    task_id: i64,
    current_round: i64,
    opts: ColdOptions,
    intent_states: HashMap<i64, String>,
    ck_rounds: HashMap<i64, i64>,
    hot_intent_ids: HashSet<i64>,
    hot_fact_node_ids: HashSet<i64>,
}

impl ColdContext {
    fn is_cold_member(&self, kind: &str, node_id: i64, props: &Value) -> bool {
        match kind {
            "fact" => !self.hot_fact_node_ids.contains(&node_id),
            "intent" => {
                let iid = props.get("intentId").and_then(|v| v.as_i64()).unwrap_or(0);
                if iid <= 0 || self.hot_intent_ids.contains(&iid) {
                    return false;
                }
                let st = self
                    .intent_states
                    .get(&iid)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                if !matches!(st, "done" | "exhausted") {
                    return false;
                }
                if self.opts.cold_since_round > 0 {
                    if let Some(ck_r) = self.ck_rounds.get(&iid) {
                        return *ck_r <= self.current_round - self.opts.cold_since_round;
                    }
                }
                true
            }
            // 永不折叠 finding / goal / hint / asset 等节点
            _ => false,
        }
    }

    fn member_signature_and_summary(
        &self,
        state: &AppState,
        member_ids: &[i64],
    ) -> Option<(String, String, Vec<i64>)> {
        let mut ordered_ids: Vec<i64> = member_ids.to_vec();
        ordered_ids.sort_unstable();
        ordered_ids.dedup();
        if ordered_ids.is_empty() {
            return None;
        }
        let mut canon: Vec<Value> = Vec::new();
        let mut brief: Vec<String> = Vec::new();
        for mid in &ordered_ids {
            let row = state
                .db
                .query_one(
                    "SELECT node_id AS id, kind, label, props FROM biz_graph_node WHERE node_id = ? AND task_id = ?",
                    &[json!(mid), json!(self.task_id)],
                )
                .ok()
                .flatten()?;
            let kind = row["kind"].as_str().unwrap_or("").to_string();
            if !matches!(kind.as_str(), "fact" | "intent") {
                return None;
            }
            let label = row["label"].as_str().unwrap_or("").to_string();
            let p = parse_props(&row["props"]);
            if !self.is_cold_member(&kind, *mid, &p) {
                return None;
            }
            canon.push(json!({ "id": mid, "kind": kind, "label": label, "props": p }));
            if brief.len() < 10 {
                brief.push(format!("{kind}:{}", truncate_bytes(&label, 70)));
            }
        }
        let hash = sha256_hex(serde_json::to_string(&canon).unwrap_or_default().as_bytes());
        let mut summary = format!("共 {} 项冷节点：{}", ordered_ids.len(), brief.join("；"));
        summary = truncate_bytes(&summary, 600);
        Some((hash, summary, ordered_ids))
    }
}

fn active_digest_rows(state: &AppState, task_id: i64) -> Vec<(i64, Value)> {
    state
        .db
        .query_json(
            "SELECT node_id AS id, props FROM biz_graph_node WHERE task_id = ? AND kind = 'digest' ORDER BY node_id ASC",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let id = r["id"].as_i64().unwrap_or(0);
            let p = parse_props(&r["props"]);
            if id > 0 && !is_superseded(&p) {
                Some((id, p))
            } else {
                None
            }
        })
        .collect()
}

/// 当前被 active digest 覆盖的图节点 / intent_id / evidence_id 集合（供态势摘要过滤已折叠冷节点）。
pub fn covered_sets(state: &AppState, task_id: i64) -> (HashSet<i64>, HashSet<i64>, HashSet<i64>) {
    let mut member_set: HashSet<i64> = HashSet::new();
    for (_, p) in active_digest_rows(state, task_id) {
        for m in member_ids_of(&p) {
            member_set.insert(m);
        }
    }
    let mut node_ids = HashSet::new();
    let mut intent_ids = HashSet::new();
    let mut evidence_ids = HashSet::new();
    if member_set.is_empty() {
        return (node_ids, intent_ids, evidence_ids);
    }
    for r in state
        .db
        .query_json(
            "SELECT node_id AS id, props FROM biz_graph_node WHERE task_id = ? AND kind IN ('intent','fact')",
            &[json!(task_id)],
        )
        .unwrap_or_default()
    {
        let id = r["id"].as_i64().unwrap_or(0);
        if !member_set.contains(&id) {
            continue;
        }
        node_ids.insert(id);
        let mp = parse_props(&r["props"]);
        if let Some(v) = mp.get("intentId").and_then(|v| v.as_i64()) {
            intent_ids.insert(v);
        }
        if let Some(v) = mp.get("evidenceId").and_then(|v| v.as_i64()) {
            evidence_ids.insert(v);
        }
    }
    (node_ids, intent_ids, evidence_ids)
}

/// 供 `build_index` / `build_summary` 展示的 active digest 行（不含 superseded）。
pub fn active_digest_lines(state: &AppState, task_id: i64, limit: usize) -> Vec<String> {
    state
        .db
        .query_json(
            "SELECT node_id AS id, label, props FROM biz_graph_node WHERE task_id = ? AND kind = 'digest' ORDER BY node_id DESC",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let p = parse_props(&r["props"]);
            if is_superseded(&p) {
                return None;
            }
            let id = r["id"].as_i64().unwrap_or(0);
            let cnt = member_ids_of(&p).len();
            let ver = p["contentVersion"].as_str().unwrap_or("");
            let short_ver: String = ver.chars().take(8).collect();
            let summary = p["summaryText"].as_str().unwrap_or("");
            Some(format!(
                "digest#{}（成员 {} 项，v{}）：{} [用 expand_digest(node_id={}) 展开]",
                id,
                cnt,
                short_ver,
                truncate_bytes(summary, 180),
                id
            ))
        })
        .take(limit.max(1))
        .collect()
}

/// 按设置读取阈值并同步冷摘要。
pub fn sync_cold_digests(state: &AppState, task_id: i64, current_round: i64) -> Value {
    let enabled = state
        .settings
        .lock()
        .get("biz.cold_digest.enabled")
        .map(|v| !(v.trim() == "false" || v.trim() == "0"))
        .unwrap_or(true);
    if !enabled {
        return json!({ "enabled": false, "created": 0, "superseded": 0 });
    }
    let opts = options_from_settings(state);
    sync_cold_digests_with_options(state, task_id, current_round, &opts)
}

pub fn sync_cold_digests_with_options(
    state: &AppState,
    task_id: i64,
    current_round: i64,
    opts: &ColdOptions,
) -> Value {
    // 热窗口：最新 N 个非 open/pending 终态 intent 与最新 N 个 fact 图节点保持原文可见
    let mut done_like_intents: Vec<i64> = state
        .db
        .query_json(
            "SELECT intent_id AS id FROM biz_intent WHERE task_id = ? AND state IN ('done','exhausted') ORDER BY intent_id DESC",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["id"].as_i64())
        .collect();
    let hot_intent_ids: HashSet<i64> = done_like_intents
        .drain(..)
        .take(opts.hot_recent.max(1))
        .collect();
    let hot_fact_node_ids: HashSet<i64> = state
        .db
        .query_json(
            "SELECT node_id AS id FROM biz_graph_node WHERE task_id = ? AND kind = 'fact' ORDER BY node_id DESC LIMIT ?",
            &[json!(task_id), json!(opts.hot_recent.max(1) as i64)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["id"].as_i64())
        .collect();
    let intent_states: HashMap<i64, String> = state
        .db
        .list_intents(task_id, None)
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.intent_id, i.state))
        .collect();
    let ck_rounds: HashMap<i64, i64> = state
        .db
        .query_json(
            "SELECT intent_id AS iid, round FROM biz_intent_checkpoint WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| Some((r["iid"].as_i64()?, r["round"].as_i64().unwrap_or(0))))
        .collect();

    let ctx = ColdContext {
        task_id,
        current_round,
        opts: *opts,
        intent_states,
        ck_rounds,
        hot_intent_ids,
        hot_fact_node_ids,
    };

    let mut covered: HashSet<i64> = HashSet::new();
    let mut cache: HashMap<String, i64> = HashMap::new();
    let mut superseded_count = 0usize;

    // 1) 校验既有 active digest：成员变更/不再满足冷条件/content_version 不一致 → superseded
    for (digest_id, mut props) in active_digest_rows(state, task_id) {
        let mids = member_ids_of(&props);
        let fresh_sig = ctx.member_signature_and_summary(state, &mids);
        let hash_ok = fresh_sig
            .as_ref()
            .map(|(h, _, _)| Some(h.as_str()) == props["contentVersion"].as_str())
            .unwrap_or(false);
        if hash_ok {
            if let Some((_, _, ordered)) = &fresh_sig {
                for m in ordered {
                    covered.insert(*m);
                }
            }
            cache.insert(
                props["contentVersion"].as_str().unwrap_or("").to_string(),
                digest_id,
            );
        } else {
            props["status"] = json!("superseded");
            props["superseded"] = json!(true);
            props["supersededAt"] = json!(now_string());
            let _ = state.db.execute(
                "UPDATE biz_graph_node SET props = ? WHERE node_id = ? AND task_id = ?",
                &[json!(props.to_string()), json!(digest_id), json!(task_id)],
            );
            superseded_count += 1;
        }
    }

    // 2) 收集未被覆盖的冷节点
    let candidates: Vec<i64> = state
        .db
        .query_json(
            "SELECT node_id AS id, kind, props FROM biz_graph_node WHERE task_id = ? AND kind IN ('fact','intent') ORDER BY node_id ASC",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let id = r["id"].as_i64()?;
            if covered.contains(&id) {
                return None;
            }
            let kind = r["kind"].as_str().unwrap_or("");
            let p = parse_props(&r["props"]);
            if ctx.is_cold_member(kind, id, &p) {
                Some(id)
            } else {
                None
            }
        })
        .collect();

    // 3) 按 chunk_size 分组折叠（仅折叠满 min_members 的组，剩余少量热候选留待下次）
    let mut created = 0usize;
    let chunk_size = opts.chunk_size.max(opts.min_members).max(1);
    for chunk in candidates.chunks(chunk_size) {
        if chunk.len() < opts.min_members {
            continue;
        }
        let Some((hash, summary_text, ordered_ids)) =
            ctx.member_signature_and_summary(state, chunk)
        else {
            continue;
        };
        if cache.contains_key(&hash) {
            continue;
        }
        let node_key = format!("digest-{}", &hash[..16]);
        let existed = state
            .db
            .query_one(
                "SELECT node_id AS id FROM biz_graph_node WHERE task_id = ? AND kind = 'digest' AND node_key = ?",
                &[json!(task_id), json!(node_key)],
            )
            .ok()
            .flatten()
            .and_then(|r| r["id"].as_i64())
            .unwrap_or(0);
        let label = format!(
            "冷摘要（{} 个冷 intent/fact 节点，hash {}）",
            ordered_ids.len(),
            &hash[..8]
        );
        let props = json!({
            "status": "active",
            "superseded": false,
            "members": ordered_ids,
            "contentVersion": hash,
            "summaryText": summary_text,
            "count": ordered_ids.len(),
            "createdRound": current_round,
        });
        let digest_id = upsert_graph_node(state, task_id, "digest", &node_key, &label, props, 0);
        if digest_id <= 0 {
            continue;
        }
        for mid in &ordered_ids {
            add_graph_edge(state, task_id, digest_id, *mid, "covers");
        }
        cache.insert(hash, digest_id);
        if existed == 0 {
            created += 1;
        }
    }

    let active_after = active_digest_rows(state, task_id).len() as i64;
    let out = json!({
        "enabled": true,
        "created": created,
        "superseded": superseded_count,
        "active": active_after,
        "round": current_round,
    });
    if created > 0 || superseded_count > 0 {
        crate::engine::record_activity(
            state,
            task_id,
            "cold_digest",
            "engine",
            &format!(
                "冷图压缩：新增 {} 个 active digest，淘汰 {} 个过期摘要（当前 active={}）",
                created, superseded_count, active_after
            ),
            out.clone(),
        );
    }
    out
}
