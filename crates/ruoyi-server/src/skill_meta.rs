//! 技能 frontmatter 元数据落库与 API 序列化辅助（供工具与 REST 接口复用）。

use ruoyi_domain::skill_audit::{
    parse_frontmatter, skill_content_sha256, summarize_frontmatter, validate_skill_file,
};
use ruoyi_store::db::Db;
use serde_json::{Value, json};

/// 解析内容 frontmatter 生成可更新列；始终包含 `content_sha256`。
/// 无 frontmatter 时只更新 `content_sha256`（不清空已有元数据列）。
pub fn meta_columns_for_content(content: &str) -> Vec<(&'static str, Value)> {
    let mut cols: Vec<(&'static str, Value)> =
        vec![("content_sha256", json!(skill_content_sha256(content)))];
    if let Ok((fm, _)) = parse_frontmatter(content) {
        let s = summarize_frontmatter(&fm);
        cols.extend([
            ("subdomain", json!(s.subdomain)),
            ("when_to_use", json!(s.when_to_use)),
            (
                "mitre_attack",
                json!(serde_json::to_string(&s.mitre_attack).unwrap_or_else(|_| "[]".into())),
            ),
            (
                "tags",
                json!(serde_json::to_string(&s.tags).unwrap_or_else(|_| "[]".into())),
            ),
            (
                "capability_contract",
                json!(
                    s.capability_contract
                        .map(|v| v.to_string())
                        .unwrap_or_default()
                ),
            ),
            (
                "safety_critical",
                json!(if s.safety_critical { 1 } else { 0 }),
            ),
        ]);
    }
    cols
}

/// 在 SKILL.md 内容变更落库后同步刷新 frontmatter 元数据列（按技能名）。
pub fn refresh_skill_meta_by_name(db: &Db, name: &str, content: &str) {
    if let Ok((fm, _)) = parse_frontmatter(content) {
        let s = summarize_frontmatter(&fm);
        let _ = db.execute(
            "UPDATE biz_skill SET content_sha256 = ?, subdomain = ?, when_to_use = ?, mitre_attack = ?, tags = ?, capability_contract = ?, safety_critical = ? WHERE name = ?",
            &[
                json!(skill_content_sha256(content)),
                json!(s.subdomain),
                json!(s.when_to_use),
                json!(serde_json::to_string(&s.mitre_attack).unwrap_or_else(|_| "[]".into())),
                json!(serde_json::to_string(&s.tags).unwrap_or_else(|_| "[]".into())),
                json!(s.capability_contract.map(|v| v.to_string()).unwrap_or_default()),
                json!(if s.safety_critical { 1 } else { 0 }),
                json!(name),
            ],
        );
    } else {
        let _ = db.execute(
            "UPDATE biz_skill SET content_sha256 = ? WHERE name = ?",
            &[json!(skill_content_sha256(content)), json!(name)],
        );
    }
}

/// 若 content 含 frontmatter，则按规范路径做 `skill_audit` 校验并返回违规摘要（非阻断提示）。
pub fn audit_warnings_for_content(name: &str, content: &str) -> Vec<Value> {
    if parse_frontmatter(content).is_err() {
        return Vec::new();
    }
    let safe_name: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let path = format!("skills/custom/{safe_name}/SKILL.md");
    validate_skill_file(&path, content)
        .into_iter()
        .map(|v| json!({"rule": v.rule_id.as_str(), "detail": v.detail}))
        .collect()
}

/// 将 SQL 查询出的 JSON 行中的 JSON 文本列转为结构化数组/对象，并统一 camelCase 键。
pub fn enrich_skill_row_json(row: &mut Value) {
    if let Some(obj) = row.as_object_mut() {
        for key in ["mitreAttack", "mitre_attack"] {
            if let Some(Value::String(s)) = obj.get(key).cloned() {
                let parsed: Value = serde_json::from_str(&s).unwrap_or_else(|_| json!([]));
                obj.insert("mitreAttack".into(), parsed);
                break;
            }
        }
        if let Some(Value::String(s)) = obj.get("tags").cloned() {
            let parsed: Value = serde_json::from_str(&s).unwrap_or_else(|_| json!([]));
            obj.insert("tags".into(), parsed);
        }
        for key in ["capabilityContract", "capability_contract"] {
            if let Some(v) = obj.get(key).cloned() {
                let parsed = match v {
                    Value::String(s) if s.trim().is_empty() => Value::Null,
                    Value::String(s) => serde_json::from_str(&s).unwrap_or(Value::Null),
                    other => other,
                };
                obj.insert("capabilityContract".into(), parsed);
                break;
            }
        }
        if let Some(Value::String(s)) = obj.get("safetyCritical").cloned() {
            obj.insert("safetyCritical".into(), json!(s == "1"));
        } else if let Some(v) = obj.get("safety_critical").cloned() {
            let b = v.as_i64() == Some(1) || v.as_bool() == Some(true);
            obj.insert("safetyCritical".into(), json!(b));
        }
    }
}
