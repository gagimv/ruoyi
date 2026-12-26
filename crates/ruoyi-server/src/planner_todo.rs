//! 跨唤醒持久化 Planner Todo（存于 `biz_task.planner_todo` JSON 字段，随 PG 同步跨接棒保留）。
//!
//! 每次 `plan_round` 输入注入当前 open/done 待办，并同步未达成目标状态；
//! Planner LLM 可额外输出 `TODO: <具体待办>` 行追加/更新跨轮待办（不会作为探索意图派发）。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use ruoyi_domain::GoalGateResult;
use serde_json::{Value, json};

const MAX_OPEN_ITEMS: usize = 24;
const MAX_DONE_ITEMS: usize = 8;

fn norm_text(s: &str) -> String {
    s.trim()
        .trim_start_matches(['-', '*', '•'])
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_ascii_punctuation())
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn read_items(state: &AppState, task_id: i64) -> Vec<Value> {
    let raw = state
        .db
        .query_one(
            "SELECT COALESCE(planner_todo, '') AS t FROM biz_task WHERE task_id = ?",
            &[json!(task_id)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["t"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return Vec::new();
    };
    let arr = v
        .get("items")
        .and_then(|x| x.as_array())
        .or_else(|| v.as_array());
    arr.map(|a| a.to_vec()).unwrap_or_default()
}

pub fn save_items(state: &AppState, task_id: i64, items: &[Value]) {
    let mut open: Vec<Value> = Vec::new();
    let mut done: Vec<Value> = Vec::new();
    for it in items {
        if it["status"].as_str() == Some("done") {
            done.push(it.clone());
        } else {
            open.push(it.clone());
        }
    }
    let trimmed_open = open.len().saturating_sub(MAX_OPEN_ITEMS);
    if trimmed_open > 0 {
        open.drain(0..trimmed_open);
    }
    if done.len() > MAX_DONE_ITEMS {
        let drop_n = done.len() - MAX_DONE_ITEMS;
        done.drain(0..drop_n);
    }
    open.append(&mut done);
    let payload = json!({ "items": open, "updatedAt": now_string() });
    let _ = state.db.execute(
        "UPDATE biz_task SET planner_todo = ?, planner_todo_updated_at = ? WHERE task_id = ?",
        &[
            json!(payload.to_string()),
            json!(now_string()),
            json!(task_id),
        ],
    );
}

/// 合并 planner 输出的 `TODO:` 文本到持久待办（按归一化文本去重），返回新增条数。
pub fn add_todos(state: &AppState, task_id: i64, round: i64, texts: &[String]) -> usize {
    let mut items = read_items(state, task_id);
    let mut added = 0usize;
    for t in texts {
        let clean = t.trim();
        if clean.chars().count() < 4 {
            continue;
        }
        let nt = norm_text(clean);
        if nt.is_empty() {
            continue;
        }
        let dup = items.iter().any(|it| {
            let et = norm_text(it["text"].as_str().unwrap_or(""));
            it["status"].as_str() != Some("done")
                && (et == nt || (nt.chars().count() >= 8 && et.contains(&nt)))
        });
        if !dup {
            items.push(json!({
                "text": crate::context::truncate_bytes(clean, 240),
                "status": "open",
                "source": "planner",
                "createdRound": round,
            }));
            added += 1;
        }
    }
    if added > 0 {
        save_items(state, task_id, &items);
    }
    added
}

/// 同步未达成目标与已完成意图进度到 Todo 列表，返回最新条目（供 `plan_round` 注入）。
pub fn sync_with_progress(
    state: &AppState,
    task_id: i64,
    round: i64,
    gate: &[GoalGateResult],
) -> Vec<Value> {
    let mut items = read_items(state, task_id);
    let done_summaries: Vec<String> = state
        .db
        .query_json(
            "SELECT summary FROM biz_intent WHERE task_id = ? AND state = 'done' ORDER BY intent_id DESC LIMIT 200",
            &[json!(task_id)],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["summary"].as_str().map(norm_text))
        .collect();

    // 目标类待办：按 goalId 对齐当前 gate 状态
    for g in gate {
        let pos = items.iter().position(|it| {
            it.get("source").and_then(|s| s.as_str()) == Some("goal")
                && it.get("goalId").and_then(|v| v.as_i64()) == Some(g.goal_id)
        });
        if let Some(i) = pos {
            if g.met {
                items[i]["status"] = json!("done");
                items[i]["doneRound"] = json!(round);
            } else {
                items[i]["status"] = json!("open");
                items[i]["text"] = json!(crate::context::truncate_bytes(
                    &format!("目标「{}」：{}", g.title, g.reason),
                    240,
                ));
            }
        } else if !g.met {
            items.push(json!({
                "text": crate::context::truncate_bytes(&format!("目标「{}」：{}", g.title, g.reason), 240),
                "status": "open",
                "source": "goal",
                "goalId": g.goal_id,
                "createdRound": round,
            }));
        }
    }

    // planner 自定义待办：若已被 done 意图正文明确覆盖则标 done
    for it in &mut items {
        if it["status"].as_str() == Some("done")
            || it.get("source").and_then(|s| s.as_str()) == Some("goal")
        {
            continue;
        }
        let nt = norm_text(it["text"].as_str().unwrap_or(""));
        if nt.chars().count() >= 8
            && done_summaries
                .iter()
                .any(|ds| ds.contains(&nt) || nt.contains(ds))
        {
            it["status"] = json!("done");
            it["doneRound"] = json!(round);
        }
    }

    save_items(state, task_id, &items);
    items
}

pub fn todo_block(items: &[Value]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut lines = Vec::new();
    for it in items
        .iter()
        .filter(|x| x["status"].as_str() != Some("done"))
        .take(16)
    {
        lines.push(format!(
            "  - [open] {}",
            crate::context::truncate_bytes(it["text"].as_str().unwrap_or(""), 160)
        ));
    }
    for it in items
        .iter()
        .rev()
        .filter(|x| x["status"].as_str() == Some("done"))
        .take(4)
    {
        lines.push(format!(
            "  - [done] {}",
            crate::context::truncate_bytes(it["text"].as_str().unwrap_or(""), 120)
        ));
    }
    if lines.is_empty() {
        return String::new();
    }
    format!(
        "【跨唤醒 Planner Todo（PG 持久化，跨轮/跨 Runner 接棒保留；已完成项无需重复规划）】：\n{}\n（如需记录后续必做待办，可在输出意图之外另起一行写 `TODO: <具体待办>`）",
        lines.join("\n")
    )
}
