//! 巴别语翻译层（提示词与对话链路）：把进入 LLM 的任务目标/描述、人工纠偏、用户消息与跨 Agent 收件箱统一编码为
//! BabelTele 中间表示（`content_encoding=babeltele/1.0`），并落库与发出可折叠的中文说明横幅活动。
//!
//! 设计边界：
//! - 面向人类 UI 展示的任务标题/描述、审批单、报告正文与漏洞详情保持原文/中文自然语言（协议豁免）；
//! - 凡进入 LLM 上下文的「对话与指令输入」（任务 goal/description、operator hint、chat message、Agent 间来信）
//!   均走 BabelTele 编码，锚点实体保留率由 `compile_with_fallback` + `fidelity_check` 保证为 100%。

use ruoyi_babeltele::Tier;
use ruoyi_babeltele::compiler::compile_with_fallback;
use ruoyi_babeltele::envelope::BabelEnvelope;
use ruoyi_babeltele::fidelity::est_tokens;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use ruoyi_domain::Task;
use serde_json::{Value, json};

use crate::engine::record_activity;
use crate::state::AppState;

pub const BANNER_TITLE: &str = "巴别语翻译层已启用：任务提示词已重编码为 BabelTele 中间表示";
pub const KEY_PROMPT_ENABLED: &str = "biz.babel.prompt_enabled";
pub const KEY_CONVO_ENFORCE: &str = "biz.babel.conversation_enforce";

fn setting_bool(state: &AppState, key: &str, default: bool) -> bool {
    let raw = state
        .settings
        .lock()
        .get(key)
        .cloned()
        .unwrap_or_else(|| default.to_string());
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "false" | "0" | "off" | "no"
    )
}

pub fn prompt_enabled(state: &AppState) -> bool {
    setting_bool(state, KEY_PROMPT_ENABLED, true)
}

pub fn conversation_enforce(state: &AppState) -> bool {
    setting_bool(state, KEY_CONVO_ENFORCE, true)
}

pub fn task_tier(state: &AppState, task: &Task) -> Tier {
    Tier::parse(&task.babel_tier)
        .or_else(|| Tier::parse(&state.config.babeltele_tier))
        .unwrap_or(Tier::L2)
}

/// 纯函数：按给定档位编码文本（保证硬锚点 100% 保留）。
pub fn encode_text(text: &str, tier: Tier) -> String {
    if text.trim().is_empty() {
        return text.to_string();
    }
    compile_with_fallback(text, tier).0
}

/// 纯函数：编码一段进入 LLM 的说明性输入（如人工纠偏），空串原样返回。
pub fn encode_optional(text: &str, tier: Tier) -> String {
    if text.trim().is_empty() {
        String::new()
    } else {
        encode_text(text, tier)
    }
}

/// 纯函数：组装横幅的 `detail` 文本（与参考样式一致：`【说明】` + 目标/描述巴别语块）。
pub fn build_banner_detail(babel_goal: &str, babel_desc: &str) -> String {
    let mut out = String::from("【说明】\n");
    if !babel_goal.trim().is_empty() {
        out.push_str("目标（巴别语）：\n");
        out.push_str(babel_goal.trim());
        out.push('\n');
    }
    if !babel_desc.trim().is_empty() {
        if !babel_goal.trim().is_empty() {
            out.push('\n');
        }
        out.push_str("描述（巴别语）：\n");
        out.push_str(babel_desc.trim());
    }
    out
}

/// 纯函数：判断总线接收者是否应当投递给当前 Agent 的收件箱。
pub fn receiver_matches(agent_key: &str, receiver: &str) -> bool {
    let ak = agent_key.trim().to_ascii_lowercase();
    let rc = receiver.trim().to_ascii_lowercase();
    if rc.is_empty() {
        return false;
    }
    if rc == ak || matches!(rc.as_str(), "all" | "*" | "broadcast") {
        return true;
    }
    let ak_is_planner_side = matches!(ak.as_str(), "planner" | "mainagent" | "reporter");
    !ak_is_planner_side && rc.starts_with("worker") && !rc.contains("planner")
}

/// 纯函数：从 Babel 信封 JSON 中取出真实编码正文（非解码后中文近似文本）。
pub fn envelope_babel_body(env_val: &Value) -> Option<String> {
    let env = BabelEnvelope::from_value(env_val).ok()?;
    if !env.has_babeltele_encoding() {
        return None;
    }
    let txt = env.joined_text().trim().to_string();
    if txt.is_empty() { None } else { Some(txt) }
}

/// 纯函数：把若干已封装消息渲染为注入 LLM 的收件箱块（按时间正序）。
pub fn format_inbox_block(items: &[(String, String, String)]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n\n【BabelTele 收件箱】content_encoding=babeltele/1.0；以下为其他 Agent 发来的巴别语消息正文，请按巴别语语义理解并处理：\n",
    );
    for (from, tier, body) in items {
        out.push_str(&format!(
            "<BabelTele from=\"{from}\" bt_tier=\"{tier}\" content_encoding=\"babeltele/1.0\">\n{body}\n</BabelTele>\n"
        ));
    }
    out
}

pub fn inbox_babel_block(state: &AppState, task_id: i64, agent_key: &str) -> String {
    if !conversation_enforce(state) {
        return String::new();
    }
    let rows = state
        .db
        .list_babel_messages(Some(task_id), 60)
        .unwrap_or_default();
    let mut items: Vec<(String, String, String)> = rows
        .into_iter()
        .filter(|r| r.channel == "agent" && r.sender != agent_key)
        .filter(|r| receiver_matches(agent_key, &r.receiver))
        .filter_map(|r| envelope_babel_body(&r.envelope).map(|b| (r.sender, r.tier, b)))
        .take(8)
        .collect();
    items.reverse();
    format_inbox_block(&items)
}

fn upsert_task_babel(
    state: &AppState,
    task_id: i64,
    src_sha: &str,
    bg: &str,
    bd: &str,
    tier: &str,
    tok_src: i64,
    tok_dst: i64,
) -> Result<(), String> {
    state
        .db
        .execute(
            "INSERT INTO biz_task_babel (task_id, src_sha, babel_goal, babel_desc, tier, tokens_src, tokens_dst, banner_emitted, update_time) VALUES (?,?,?,?,?,?,?,0,?) \
             ON CONFLICT (task_id) DO UPDATE SET src_sha = EXCLUDED.src_sha, babel_goal = EXCLUDED.babel_goal, babel_desc = EXCLUDED.babel_desc, tier = EXCLUDED.tier, tokens_src = EXCLUDED.tokens_src, tokens_dst = EXCLUDED.tokens_dst, banner_emitted = CASE WHEN biz_task_babel.src_sha = EXCLUDED.src_sha THEN biz_task_babel.banner_emitted ELSE 0 END, update_time = EXCLUDED.update_time",
            &[
                json!(task_id),
                json!(src_sha),
                json!(bg),
                json!(bd),
                json!(tier),
                json!(tok_src),
                json!(tok_dst),
                json!(now_string()),
            ],
        )
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn source_hash(goal: &str, desc: &str) -> String {
    sha256_hex(format!("{goal}\u{1}{desc}").as_bytes())
}

/// 计算（或复用缓存）任务的巴别语 goal/description；`emit_banner=true` 时按 prompt 版本幂等发出横幅活动。
pub fn ensure_task_babel(state: &AppState, task: &Task, emit_banner: bool) -> (String, String) {
    let tier = task_tier(state, task);
    if !prompt_enabled(state) {
        return (task.goal.clone(), task.description.clone());
    }
    let src_sha = source_hash(&task.goal, &task.description);
    if let Ok(Some(row)) = state.db.query_one(
        "SELECT src_sha AS srcSha, babel_goal AS babelGoal, babel_desc AS babelDesc, tier AS btTier, tokens_src AS ts, tokens_dst AS td FROM biz_task_babel WHERE task_id = ?",
        &[json!(task.task_id)],
    ) {
        if row["srcSha"].as_str().unwrap_or("") == src_sha {
            if emit_banner {
                let row_tier = row["btTier"].as_str().unwrap_or("").to_string();
                let used_tier = Tier::parse(&row_tier).unwrap_or(tier);
                emit_banner_once(
                    state,
                    task.task_id,
                    row_tier,
                    used_tier,
                    Some(json!({ "ts": row["ts"].as_i64().unwrap_or(0), "td": row["td"].as_i64().unwrap_or(0) })),
                );
            }
            return (
                row["babelGoal"].as_str().unwrap_or("").to_string(),
                row["babelDesc"].as_str().unwrap_or("").to_string(),
            );
        }
    }
    let bg = encode_text(&task.goal, tier);
    let bd = encode_text(&task.description, tier);
    let tok_src = (est_tokens(&task.goal) + est_tokens(&task.description)) as i64;
    let tok_dst = (est_tokens(&bg) + est_tokens(&bd)) as i64;
    let _ = upsert_task_babel(
        state,
        task.task_id,
        &src_sha,
        &bg,
        &bd,
        tier.as_str(),
        tok_src,
        tok_dst,
    );
    if emit_banner {
        emit_banner_once(
            state,
            task.task_id,
            tier.as_str().to_string(),
            tier,
            Some(json!({ "ts": tok_src, "td": tok_dst })),
        );
    }
    (bg, bd)
}

fn emit_banner_once(
    state: &AppState,
    task_id: i64,
    row_tier: String,
    tier: Tier,
    tok_row: Option<Value>,
) {
    let Ok(Some(row)) = state.db.query_one(
        "SELECT babel_goal AS bg, babel_desc AS bd, banner_emitted AS emitted FROM biz_task_babel WHERE task_id = ?",
        &[json!(task_id)],
    ) else {
        return;
    };
    if row["emitted"].as_i64().unwrap_or(0) != 0 {
        return;
    }
    let bg = row["bg"].as_str().unwrap_or("").to_string();
    let bd = row["bd"].as_str().unwrap_or("").to_string();
    if bg.is_empty() && bd.is_empty() {
        return;
    }
    // 原子占用本次 prompt 版本的横幅发送权，避免并发启动重复发多条
    let changed = state.db.execute(
        "UPDATE biz_task_babel SET banner_emitted = 1 WHERE task_id = ? AND banner_emitted = 0",
        &[json!(task_id)],
    );
    if changed.ok() != Some(1) {
        return;
    }
    let detail = build_banner_detail(&bg, &bd);
    let ts = tok_row.as_ref().and_then(|v| v["ts"].as_i64()).unwrap_or(0);
    let td = tok_row.as_ref().and_then(|v| v["td"].as_i64()).unwrap_or(0);
    let used_tier = if row_tier.is_empty() {
        tier.as_str().to_string()
    } else {
        row_tier
    };
    record_activity(
        state,
        task_id,
        "babel_prompt",
        "planner",
        BANNER_TITLE,
        json!({
            "summary": BANNER_TITLE,
            "detail": detail,
            "babelGoal": bg,
            "babelDesc": bd,
            "tier": used_tier,
            "contentEncoding": "babeltele/1.0",
            "sourceTokens": ts,
            "encodedTokens": td,
        }),
    );
}

/// 返回进入 LLM prompt 使用的 `(goal, description, babel_enabled)`。
pub fn prompt_goal_desc(state: &AppState, task: &Task) -> (String, String, bool) {
    if !prompt_enabled(state) {
        return (task.goal.clone(), task.description.clone(), false);
    }
    let (g, d) = ensure_task_babel(state, task, true);
    (g, d, true)
}

/// 返回进入 LLM prompt 使用的操作者指令/纠偏文本（开启翻译层时编码为巴别语）。
pub fn operator_directive(state: &AppState, text: &str, tier: Tier) -> String {
    if prompt_enabled(state) {
        encode_optional(text, tier)
    } else {
        text.to_string()
    }
}

/// 纯函数：为面向人类展示回复的信封附上巴别语表示，使每条会话记录均带有可审计的 BabelTele 载荷。
pub fn human_display_envelope(note: &str, babel_body: &str, tier: Tier, extra: Value) -> Value {
    let mut obj = json!({
        "schema": "human-chat/1.0",
        "note": note,
        "contentEncoding": "babeltele/1.0",
        "bt_tier": tier.as_str(),
        "babel": babel_body,
    });
    if let (Some(dst), Value::Object(src)) = (obj.as_object_mut(), extra) {
        for (k, v) in src {
            dst.insert(k, v);
        }
    }
    obj
}

#[cfg(test)]
mod tests {
    use super::*;
    use ruoyi_babeltele::channel::BabelChannel;

    #[test]
    fn banner_detail_matches_reference_layout() {
        let d = build_banner_detail("root | 10.0.0.1", "port:80->8080");
        assert_eq!(
            d,
            "【说明】\n目标（巴别语）：\nroot | 10.0.0.1\n\n描述（巴别语）：\nport:80->8080"
        );
        let only_goal = build_banner_detail("g", "");
        assert_eq!(only_goal, "【说明】\n目标（巴别语）：\ng\n");
        let only_desc = build_banner_detail("", "d");
        assert_eq!(only_desc, "【说明】\n描述（巴别语）：\nd");
    }

    #[test]
    fn encode_preserves_urls_ips_and_ids() {
        let src = "请帮我测试 https://cpo1.s17.xrea.com/img/new.php 的提权，webshell 密码是 z，参数 z，目标是拿到 root 权限，并且不要删除日志。";
        let enc = encode_text(src, Tier::L2);
        assert!(
            enc.contains("https://cpo1.s17.xrea.com/img/new.php"),
            "{enc}"
        );
        assert!(enc.contains("z"), "{enc}");
        assert!(enc.contains("root"), "{enc}");
        let ch = BabelChannel::default();
        let env = ch
            .seal_agent("t-babel", "user", "mainagent", &enc, Some(Tier::L2))
            .expect("encode result must be sealable on agent channel");
        assert_eq!(env.metadata().content_encoding, "babeltele/1.0");
    }

    #[test]
    fn receiver_and_envelope_helpers() {
        assert!(receiver_matches("worker", "worker-1"));
        assert!(receiver_matches("recon", "worker"));
        assert!(receiver_matches("planner", "planner"));
        assert!(receiver_matches("worker-2", "*"));
        assert!(receiver_matches("worker-2", "all"));
        assert!(receiver_matches("mainagent", "broadcast"));
        assert!(!receiver_matches("mainagent", "planner"));
        assert!(!receiver_matches("planner", "worker-1"));
        assert!(!receiver_matches("worker", ""));

        let ch = BabelChannel::default();
        let env = ch
            .seal_agent(
                "id1",
                "planner",
                "worker",
                "扫描 10.0.0.5 并回报端口",
                Some(Tier::L2),
            )
            .expect("seal");
        let body = envelope_babel_body(&env.to_value()).expect("babel body");
        assert!(body.contains("10.0.0.5"));
        assert!(!env.joined_text().is_empty());
        assert!(envelope_babel_body(&json!({"schema": "plain"})).is_none());

        let block = format_inbox_block(&[("planner".into(), "BT-L2".into(), body.clone())]);
        assert!(block.contains("babeltele/1.0"));
        assert!(block.contains(&body));
        assert!(format_inbox_block(&[]).is_empty());

        let he = human_display_envelope("note", "bbody", Tier::L2, json!({ "stopped": true }));
        assert_eq!(he["babel"], "bbody");
        assert_eq!(he["contentEncoding"], "babeltele/1.0");
        assert_eq!(he["stopped"], true);
        assert_eq!(encode_optional("   ", Tier::L2), "");
        assert_eq!(encode_text("", Tier::L2), "");
    }
}
