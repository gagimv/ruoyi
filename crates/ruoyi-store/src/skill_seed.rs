//! Decepticon 导入技能的元数据回填与附件补种（幂等，绝不覆盖用户修改的技能正文）。

use crate::db::{Db, StoreError};
use ruoyi_domain::skill_audit::{
    decepticon_skill_attachments_seed, decepticon_skill_meta_seed, skill_content_sha256,
};
use serde_json::json;

/// 从导入时添加的 `> 分类：... · 来源：Decepticon（Apache-2.0）· 路径：<rel>/SKILL.md` 头行提取源相对路径。
pub fn extract_decepticon_source_path(content: &str) -> Option<String> {
    let marker = "路径：";
    let pos = content.find(marker)?;
    let rest = &content[pos + marker.len()..];
    let tok = rest.split_whitespace().next().unwrap_or("");
    if tok.ends_with("/SKILL.md") && !tok.contains("..") && !tok.contains('\\') {
        Some(tok.to_string())
    } else {
        None
    }
}

pub fn backfill_decepticon_skill_meta_and_files(db: &Db) -> Result<(), StoreError> {
    // 1) 先回填存量行 source_path 与 content_sha256（必须先于按 source_path 判存补种，否则存量 327 行会被误判缺失而重复插入）
    let rows = db.query_json(
        "SELECT skill_id, content, source_path, content_sha256 FROM biz_skill",
        &[],
    )?;
    for r in &rows {
        let id = r["skill_id"].as_i64().unwrap_or(0);
        let content = r["content"].as_str().unwrap_or("");
        let existing_sp = r["source_path"].as_str().unwrap_or("");
        let existing_hash = r["content_sha256"].as_str().unwrap_or("");
        if existing_sp.is_empty() {
            if let Some(sp) = extract_decepticon_source_path(content) {
                let h = skill_content_sha256(content);
                db.execute(
                    "UPDATE biz_skill SET source_path = ?, content_sha256 = CASE WHEN content_sha256 = '' THEN ? ELSE content_sha256 END WHERE skill_id = ?",
                    &[json!(sp), json!(h), json!(id)],
                )?;
            } else if existing_hash.is_empty() {
                db.execute(
                    "UPDATE biz_skill SET content_sha256 = ? WHERE skill_id = ?",
                    &[json!(skill_content_sha256(content)), json!(id)],
                )?;
            }
        } else if existing_hash.is_empty() {
            db.execute(
                "UPDATE biz_skill SET content_sha256 = ? WHERE skill_id = ?",
                &[json!(skill_content_sha256(content)), json!(id)],
            )?;
        }
    }

    // 2) 再补全被同名内置技能遮蔽的 Decepticon 技能（例如 Decepticon `waf-bypass` 与内置 `waf-bypass` 重名）：
    // 此时存量行均已有 source_path，按 source_path 判存幂等；仅真正缺失者以 `<name>-dc` 落库，绝不覆盖既有内置技能。
    for sk in ruoyi_domain::decepticon_raw_skills() {
        let Some(sp) = extract_decepticon_source_path(&sk.content) else {
            continue;
        };
        let has_sp = db.query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE source_path = ?",
            &[json!(sp)],
        )?;
        if has_sp > 0 {
            continue;
        }
        let name_taken = db.query_i64(
            "SELECT COUNT(*) FROM biz_skill WHERE name = ?",
            &[json!(sk.name)],
        )?;
        let insert_name = if name_taken == 0 {
            sk.name.clone()
        } else {
            format!("{}-dc", sk.name)
        };
        let now = ruoyi_core::time::now_string();
        let h = skill_content_sha256(&sk.content);
        db.insert(
            "biz_skill",
            &[
                ("name", json!(insert_name)),
                ("category", json!(sk.category)),
                ("description", json!(sk.description)),
                ("content", json!(sk.content)),
                ("enabled", json!(sk.enabled)),
                ("source_path", json!(sp)),
                ("content_sha256", json!(h)),
                ("create_time", json!(now.clone())),
                ("update_time", json!(now)),
            ],
        )?;
    }

    // 2) 按 source_path 精确回填 frontmatter 元数据（重命名过的技能名也能匹配；正文 content 不动）
    for m in decepticon_skill_meta_seed() {
        let sp = m["sourcePath"].as_str().unwrap_or("");
        if sp.is_empty() {
            continue;
        }
        let mitre = serde_json::to_string(&m["mitreAttack"]).unwrap_or_else(|_| "[]".into());
        let tags = serde_json::to_string(&m["tags"]).unwrap_or_else(|_| "[]".into());
        let cc = match m.get("capabilityContract").filter(|v| !v.is_null()) {
            Some(v) => serde_json::to_string(v).unwrap_or_default(),
            None => String::new(),
        };
        let sc = if m["safetyCritical"].as_bool().unwrap_or(false) {
            1
        } else {
            0
        };
        db.execute(
            "UPDATE biz_skill SET subdomain = ?, when_to_use = ?, mitre_attack = ?, tags = ?, capability_contract = ?, safety_critical = ? WHERE source_path = ?",
            &[
                json!(m["subdomain"].as_str().unwrap_or("")),
                json!(m["whenToUse"].as_str().unwrap_or("")),
                json!(mitre),
                json!(tags),
                json!(cc),
                json!(sc),
                json!(sp),
            ],
        )?;
    }

    // 3) 补齐 16 个技能内附件到 biz_skill_file（已存在的同名附件不覆盖，尊重用户编辑）
    for a in decepticon_skill_attachments_seed() {
        let dir = a["skillSourceDir"].as_str().unwrap_or("");
        let fp = a["filePath"].as_str().unwrap_or("");
        let content = a["content"].as_str().unwrap_or("");
        if dir.is_empty() || fp.is_empty() {
            continue;
        }
        let source_file = format!("{dir}/SKILL.md");
        let row = db.query_one(
            "SELECT name FROM biz_skill WHERE source_path = ? ORDER BY skill_id LIMIT 1",
            &[json!(source_file)],
        )?;
        let Some(row) = row else {
            continue;
        };
        let skill_name = row["name"].as_str().unwrap_or("").to_string();
        if skill_name.is_empty() {
            continue;
        }
        let exists = db.query_i64(
            "SELECT COUNT(*) FROM biz_skill_file WHERE skill_name = ? AND file_path = ?",
            &[json!(skill_name), json!(fp)],
        )?;
        if exists == 0 {
            let now = ruoyi_core::time::now_string();
            db.insert(
                "biz_skill_file",
                &[
                    ("skill_name", json!(skill_name)),
                    ("file_path", json!(fp)),
                    ("content", json!(content)),
                    ("size", json!(content.len() as i64)),
                    ("create_time", json!(now.clone())),
                    ("update_time", json!(now)),
                ],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_path_extractor_parses_header_line_only() {
        assert_eq!(
            extract_decepticon_source_path(
                "# T\n> 分类：AD · 来源：Decepticon（Apache-2.0）· 路径：standard/ad/coercer/SKILL.md\nbody"
            ),
            Some("standard/ad/coercer/SKILL.md".to_string())
        );
        assert_eq!(extract_decepticon_source_path("# 普通正文无来源头"), None);
    }
}
