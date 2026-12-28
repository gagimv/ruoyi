//! 检测规则库与 IOC 库的种子落库与只读查询（ThreatDefence agentic-attack-detections 移植资产）。
//!
//! 所有表（`biz_det_rule` / `biz_det_ioc` / `biz_det_meta`）均为无 `task_id` 的全局资产表。
//! 种子为 gzip 压缩的 NDJSON 文件（存于 `ruoyi-domain/assets/`，gzip `mtime=0` 可重复构建），
//! 落库前由 `ruoyi_domain::det_engine::classify_rule` 现场计算 `execution_support`，保证 DB 标记与 Rust 引擎能力严格一致。

use crate::db::{Db, StoreError};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::time::now_string;
use ruoyi_domain::det_engine;
use serde_json::{Value, json};

const SIGMA_SEED_GZ: &[u8] = include_bytes!("../../ruoyi-domain/assets/det_sigma_seed.ndjson.gz");
const SURICATA_SEED_GZ: &[u8] =
    include_bytes!("../../ruoyi-domain/assets/det_suricata_seed.ndjson.gz");
const YARA_SEED_GZ: &[u8] = include_bytes!("../../ruoyi-domain/assets/det_yara_seed.ndjson.gz");
const NUCLEI_FP_SEED_GZ: &[u8] =
    include_bytes!("../../ruoyi-domain/assets/det_nuclei_fp_seed.ndjson.gz");
const IOC_SEED_GZ: &[u8] = include_bytes!("../../ruoyi-domain/assets/det_iocs_seed.ndjson.gz");

fn meta_get(db: &Db, key: &str) -> Option<String> {
    db.query_json(
        "SELECT meta_val AS v FROM biz_det_meta WHERE meta_key = ?",
        &[json!(key)],
    )
    .ok()
    .and_then(|r| r.into_iter().next())
    .and_then(|r| r["v"].as_str().map(|s| s.to_string()))
}

fn meta_set(db: &Db, key: &str, val: &str) -> Result<(), StoreError> {
    db.execute(
        "INSERT INTO biz_det_meta (meta_key, meta_val, update_time) VALUES (?, ?, ?) \
         ON CONFLICT (meta_key) DO UPDATE SET meta_val = EXCLUDED.meta_val, update_time = EXCLUDED.update_time",
        &[json!(key), json!(val), json!(now_string())],
    )?;
    Ok(())
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn obj_or_empty(v: &Value, k: &str) -> Value {
    v.get(k)
        .filter(|x| x.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}))
}

fn arr_or_empty(v: &Value, k: &str) -> Value {
    v.get(k)
        .filter(|x| x.is_array())
        .cloned()
        .unwrap_or_else(|| json!([]))
}

fn seed_hash() -> String {
    let mut all = Vec::new();
    for part in [
        SIGMA_SEED_GZ,
        SURICATA_SEED_GZ,
        YARA_SEED_GZ,
        NUCLEI_FP_SEED_GZ,
        IOC_SEED_GZ,
    ] {
        all.extend_from_slice(part);
    }
    sha256_hex(&all)
}

const RULE_UPSERT_SQL: &str = "INSERT INTO biz_det_rule (rule_uid, format, framework, title, level, confidence, status, logsource, definition_json, raw_text, tags_json, techniques, atlas_techniques, sigma_id, stem, execution_support, unsupported_reasons, source_url, content_sha256, enabled, create_time, update_time) \
        SELECT rule_uid, format, framework, title, level, confidence, status, logsource, definition_json, raw_text, tags_json, techniques, atlas_techniques, sigma_id, stem, execution_support, unsupported_reasons, source_url, content_sha256, enabled, create_time, update_time \
        FROM json_to_recordset(?::json) AS x(rule_uid text, format text, framework text, title text, level text, confidence text, status text, logsource text, definition_json text, raw_text text, tags_json text, techniques text, atlas_techniques text, sigma_id text, stem text, execution_support text, unsupported_reasons text, source_url text, content_sha256 text, enabled bigint, create_time text, update_time text) \
        ON CONFLICT (rule_uid) DO UPDATE SET \
        format=EXCLUDED.format, framework=EXCLUDED.framework, title=EXCLUDED.title, level=EXCLUDED.level, confidence=EXCLUDED.confidence, \
        status=EXCLUDED.status, logsource=EXCLUDED.logsource, definition_json=EXCLUDED.definition_json, raw_text=EXCLUDED.raw_text, \
        tags_json=EXCLUDED.tags_json, techniques=EXCLUDED.techniques, atlas_techniques=EXCLUDED.atlas_techniques, \
        sigma_id=EXCLUDED.sigma_id, stem=EXCLUDED.stem, execution_support=EXCLUDED.execution_support, unsupported_reasons=EXCLUDED.unsupported_reasons, \
        source_url=EXCLUDED.source_url, content_sha256=EXCLUDED.content_sha256, update_time=EXCLUDED.update_time";

const IOC_UPSERT_SQL: &str = "INSERT INTO biz_det_ioc (ioc_uid, type, value, confidence, framework, context, actor, source, source_url, reported, review_by, service_host, enabled, create_time) \
        SELECT ioc_uid, type, value, confidence, framework, context, actor, source, source_url, reported, review_by, service_host, enabled, create_time \
        FROM json_to_recordset(?::json) AS x(ioc_uid text, type text, value text, confidence text, framework text, context text, actor text, source text, source_url text, reported text, review_by text, service_host bigint, enabled bigint, create_time text) \
        ON CONFLICT (ioc_uid) DO UPDATE SET \
        type=EXCLUDED.type, value=EXCLUDED.value, confidence=EXCLUDED.confidence, framework=EXCLUDED.framework, context=EXCLUDED.context, \
        actor=EXCLUDED.actor, source=EXCLUDED.source, source_url=EXCLUDED.source_url, reported=EXCLUDED.reported, review_by=EXCLUDED.review_by, \
        service_host=EXCLUDED.service_host";

fn rule_db_item(r: &Value) -> Value {
    let fmt = s(r, "format");
    let def = obj_or_empty(r, "definition");
    let raw = s(r, "rawText");
    let (sup, reasons) = det_engine::classify_rule(&fmt, &def, &raw);
    let now = now_string();
    json!({
        "rule_uid": s(r, "ruleUid"),
        "format": fmt,
        "framework": s(r, "framework"),
        "title": s(r, "title"),
        "level": s(r, "level"),
        "confidence": s(r, "confidence"),
        "status": s(r, "status"),
        "logsource": obj_or_empty(r, "logsource").to_string(),
        "definition_json": def.to_string(),
        "raw_text": raw,
        "tags_json": arr_or_empty(r, "tags").to_string(),
        "techniques": arr_or_empty(r, "techniques").to_string(),
        "atlas_techniques": arr_or_empty(r, "atlasTechniques").to_string(),
        "sigma_id": s(r, "sigmaId"),
        "stem": s(r, "stem"),
        "execution_support": sup,
        "unsupported_reasons": json!(reasons).to_string(),
        "source_url": s(r, "sourceUrl"),
        "content_sha256": if s(r, "contentSha256").is_empty() { sha256_hex(raw.as_bytes()) } else { s(r, "contentSha256") },
        "enabled": 1,
        "create_time": now,
        "update_time": now_string(),
    })
}

pub fn ensure_det_seed(db: &Db) -> Result<(), StoreError> {
    let sh = seed_hash();
    let meta_flag = meta_get(db, "aad_seed_sha");
    let cur_rules = db.count("biz_det_rule", "", &[]).unwrap_or(0);
    let cur_iocs = db.count("biz_det_ioc", "", &[]).unwrap_or(0);
    if meta_flag.as_deref() == Some(sh.as_str()) && cur_rules >= 1500 && cur_iocs >= 2000 {
        return Ok(());
    }

    let mut sigma = det_engine::decode_gz_ndjson(SIGMA_SEED_GZ).map_err(StoreError::Other)?;
    let mut suricata = det_engine::decode_gz_ndjson(SURICATA_SEED_GZ).map_err(StoreError::Other)?;
    let mut yara = det_engine::decode_gz_ndjson(YARA_SEED_GZ).map_err(StoreError::Other)?;
    let mut nuclei = det_engine::decode_gz_ndjson(NUCLEI_FP_SEED_GZ).map_err(StoreError::Other)?;
    let mut all_rules = Vec::new();
    all_rules.append(&mut sigma);
    all_rules.append(&mut suricata);
    all_rules.append(&mut yara);
    all_rules.append(&mut nuclei);

    let items: Vec<Value> = all_rules.iter().map(rule_db_item).collect();
    for chunk in items.chunks(400) {
        db.execute(RULE_UPSERT_SQL, &[Value::Array(chunk.to_vec())])?;
    }

    let iocs = det_engine::decode_gz_ndjson(IOC_SEED_GZ).map_err(StoreError::Other)?;
    let now = now_string();
    let ioc_items: Vec<Value> = iocs
        .iter()
        .map(|r| {
            json!({
                "ioc_uid": s(r, "iocUid"),
                "type": s(r, "type"),
                "value": s(r, "value"),
                "confidence": s(r, "confidence"),
                "framework": s(r, "framework"),
                "context": s(r, "context"),
                "actor": s(r, "actor"),
                "source": s(r, "source"),
                "source_url": s(r, "sourceUrl"),
                "reported": s(r, "reported"),
                "review_by": s(r, "reviewBy"),
                "service_host": if r.get("serviceHost").and_then(|v| v.as_bool()).unwrap_or(false) { 1 } else { 0 },
                "enabled": 1,
                "create_time": now,
            })
        })
        .collect();
    for chunk in ioc_items.chunks(800) {
        db.execute(IOC_UPSERT_SQL, &[Value::Array(chunk.to_vec())])?;
    }

    meta_set(db, "aad_seed_sha", &sh)?;
    meta_set(db, "aad_seed_at", &now)?;
    Ok(())
}

fn parse_json_text(raw: &str, default: Value) -> Value {
    if raw.is_empty() {
        return default;
    }
    serde_json::from_str::<Value>(raw).unwrap_or(default)
}

pub fn map_rule_row(row: &Value) -> Value {
    let def_raw = row
        .get("definition_json")
        .and_then(|v| v.as_str())
        .unwrap_or("{}");
    json!({
        "ruleUid": row.get("rule_uid").cloned().unwrap_or_default(),
        "format": row.get("format").cloned().unwrap_or_default(),
        "framework": row.get("framework").cloned().unwrap_or_default(),
        "title": row.get("title").cloned().unwrap_or_default(),
        "level": row.get("level").cloned().unwrap_or_default(),
        "confidence": row.get("confidence").cloned().unwrap_or_default(),
        "status": row.get("status").cloned().unwrap_or_default(),
        "logsource": parse_json_text(row.get("logsource").and_then(|v| v.as_str()).unwrap_or("{}"), json!({})),
        "definition": parse_json_text(def_raw, json!({})),
        "rawText": row.get("raw_text").cloned().unwrap_or_default(),
        "tags": parse_json_text(row.get("tags_json").and_then(|v| v.as_str()).unwrap_or("[]"), json!([])),
        "techniques": parse_json_text(row.get("techniques").and_then(|v| v.as_str()).unwrap_or("[]"), json!([])),
        "atlasTechniques": parse_json_text(row.get("atlas_techniques").and_then(|v| v.as_str()).unwrap_or("[]"), json!([])),
        "sigmaId": row.get("sigma_id").cloned().unwrap_or_default(),
        "executionSupport": row.get("execution_support").cloned().unwrap_or_default(),
        "unsupportedReasons": parse_json_text(row.get("unsupported_reasons").and_then(|v| v.as_str()).unwrap_or("[]"), json!([])),
        "sourceUrl": row.get("source_url").cloned().unwrap_or_default(),
        "contentSha256": row.get("content_sha256").cloned().unwrap_or_default(),
        "enabled": row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1),
    })
}

pub fn map_ioc_row(row: &Value) -> Value {
    json!({
        "iocUid": row.get("ioc_uid").cloned().unwrap_or_default(),
        "type": row.get("type").cloned().unwrap_or_default(),
        "value": row.get("value").cloned().unwrap_or_default(),
        "confidence": row.get("confidence").cloned().unwrap_or_default(),
        "framework": row.get("framework").cloned().unwrap_or_default(),
        "context": row.get("context").cloned().unwrap_or_default(),
        "actor": row.get("actor").cloned().unwrap_or_default(),
        "source": row.get("source").cloned().unwrap_or_default(),
        "sourceUrl": row.get("source_url").cloned().unwrap_or_default(),
        "reported": row.get("reported").cloned().unwrap_or_default(),
        "reviewBy": row.get("review_by").cloned().unwrap_or_default(),
        "serviceHost": row.get("service_host").and_then(|v| v.as_i64()).unwrap_or(0) != 0,
        "enabled": row.get("enabled").and_then(|v| v.as_i64()).unwrap_or(1),
    })
}

fn qstr<'a>(q: &'a Value, k: &str) -> &'a str {
    q.get(k).and_then(|v| v.as_str()).unwrap_or("").trim()
}

fn qi64(q: &Value, k: &str, default: i64) -> i64 {
    if let Some(n) = q.get(k).and_then(|v| v.as_i64()) {
        return n;
    }
    qstr(q, k).parse::<i64>().unwrap_or(default)
}

pub fn list_rules(db: &Db, q: &Value) -> Result<Value, StoreError> {
    let mut where_parts = vec!["1=1".to_string()];
    let mut params = Vec::new();
    for (key, col) in [
        ("format", "format"),
        ("framework", "framework"),
        ("level", "level"),
        ("executionSupport", "execution_support"),
    ] {
        let v = qstr(q, key);
        if !v.is_empty() {
            where_parts.push(format!("{col} = ?"));
            params.push(json!(v));
        }
    }
    let kw = qstr(q, "q");
    if !kw.is_empty() {
        where_parts.push(
            "(title ILIKE ? OR raw_text ILIKE ? OR rule_uid ILIKE ? OR framework ILIKE ?)"
                .to_string(),
        );
        let like = format!("%{kw}%");
        for _ in 0..4 {
            params.push(json!(like));
        }
    }
    let tech = qstr(q, "technique");
    if !tech.is_empty() {
        where_parts.push("(techniques ILIKE ? OR atlas_techniques ILIKE ?)".to_string());
        let like = format!("%{}%", tech.to_uppercase());
        params.push(json!(like.clone()));
        params.push(json!(like));
    }
    let enabled_only = qstr(q, "enabledOnly");
    if enabled_only == "true" || enabled_only == "1" {
        where_parts.push("enabled = 1".into());
    }
    let where_sql = where_parts.join(" AND ");
    let total = db.query_i64(
        &format!("SELECT COUNT(*) FROM biz_det_rule WHERE {where_sql}"),
        &params,
    )?;
    let limit = qi64(q, "limit", 100).clamp(1, 500);
    let offset = qi64(q, "offset", 0).max(0);
    let mut lp = params.clone();
    lp.push(json!(limit));
    lp.push(json!(offset));
    let rows = db.query_json(
        &format!("SELECT * FROM biz_det_rule WHERE {where_sql} ORDER BY CASE level WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, rule_uid LIMIT ? OFFSET ?"),
        &lp,
    )?;
    Ok(json!({
        "total": total,
        "items": rows.iter().map(map_rule_row).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    }))
}

pub fn get_rule(db: &Db, rule_uid: &str) -> Result<Option<Value>, StoreError> {
    let rows = db.query_json(
        "SELECT * FROM biz_det_rule WHERE rule_uid = ?",
        &[json!(rule_uid)],
    )?;
    Ok(rows.first().map(map_rule_row))
}

pub fn list_iocs(db: &Db, q: &Value) -> Result<Value, StoreError> {
    let mut where_parts = vec!["enabled = 1".to_string()];
    let mut params = Vec::new();
    for (key, col) in [
        ("type", "type"),
        ("confidence", "confidence"),
        ("framework", "framework"),
    ] {
        let v = qstr(q, key);
        if !v.is_empty() {
            where_parts.push(format!("{col} = ?"));
            params.push(json!(v));
        }
    }
    if qstr(q, "excludeService") == "true" {
        where_parts.push("service_host = 0".into());
    }
    if qstr(q, "activeOnly") == "true" {
        where_parts.push("(review_by = '' OR review_by >= ?)".to_string());
        params.push(json!(now_string().chars().take(10).collect::<String>()));
    }
    let kw = qstr(q, "q");
    if !kw.is_empty() {
        where_parts.push("(value ILIKE ? OR context ILIKE ? OR framework ILIKE ?)".to_string());
        let like = format!("%{kw}%");
        for _ in 0..3 {
            params.push(json!(like));
        }
    }
    let where_sql = where_parts.join(" AND ");
    let total = db.query_i64(
        &format!("SELECT COUNT(*) FROM biz_det_ioc WHERE {where_sql}"),
        &params,
    )?;
    let limit = qi64(q, "limit", 100).clamp(1, 1000);
    let offset = qi64(q, "offset", 0).max(0);
    let mut lp = params.clone();
    lp.push(json!(limit));
    lp.push(json!(offset));
    let rows = db.query_json(
        &format!("SELECT * FROM biz_det_ioc WHERE {where_sql} ORDER BY CASE confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, type, value LIMIT ? OFFSET ?"),
        &lp,
    )?;
    Ok(json!({
        "total": total,
        "items": rows.iter().map(map_ioc_row).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    }))
}

/// 加载用于离线预检/回放的规则（带 parsed definition 与 executionSupport 字段）。
pub fn load_replay_rules(
    db: &Db,
    formats: &[String],
    limit: i64,
) -> Result<Vec<Value>, StoreError> {
    let mut where_sql = "enabled = 1 AND execution_support = 'full'".to_string();
    let mut params = Vec::new();
    if !formats.is_empty() {
        let holders: Vec<String> = (0..formats.len()).map(|_| "?".to_string()).collect();
        where_sql.push_str(&format!(" AND format IN ({})", holders.join(",")));
        for f in formats {
            params.push(json!(f));
        }
    }
    params.push(json!(limit.clamp(1, 5000)));
    let rows = db.query_json(
        &format!("SELECT * FROM biz_det_rule WHERE {where_sql} ORDER BY rule_uid LIMIT ?"),
        &params,
    )?;
    Ok(rows.iter().map(map_rule_row).collect())
}

/// 加载指定 correlation 规则定义（correlation 单独处理，不混入普通回放）。
pub fn load_correlation_rules(db: &Db) -> Result<Vec<Value>, StoreError> {
    let rows = db.query_json("SELECT * FROM biz_det_rule WHERE enabled = 1 AND format = 'sigma_correlation' AND execution_support = 'full'", &[])?;
    Ok(rows.iter().map(map_rule_row).collect())
}

pub fn load_all_full_rules_for_export(
    db: &Db,
    format: &str,
    max: i64,
) -> Result<Vec<Value>, StoreError> {
    let rows = if format.is_empty() {
        db.query_json(
            "SELECT * FROM biz_det_rule WHERE enabled = 1 ORDER BY format, rule_uid LIMIT ?",
            &[json!(max.clamp(1, 10000))],
        )?
    } else {
        db.query_json(
            "SELECT * FROM biz_det_rule WHERE enabled = 1 AND format = ? ORDER BY rule_uid LIMIT ?",
            &[json!(format), json!(max.clamp(1, 10000))],
        )?
    };
    Ok(rows.iter().map(map_rule_row).collect())
}

pub fn load_preview_iocs(db: &Db, include_low: bool, max: i64) -> Result<Vec<Value>, StoreError> {
    let today = now_string().chars().take(10).collect::<String>();
    let sql = if include_low {
        "SELECT * FROM biz_det_ioc WHERE enabled = 1 AND service_host = 0 AND (review_by = '' OR review_by >= ?) LIMIT ?"
    } else {
        "SELECT * FROM biz_det_ioc WHERE enabled = 1 AND service_host = 0 AND confidence <> 'low' AND (review_by = '' OR review_by >= ?) LIMIT ?"
    };
    let rows = db.query_json(sql, &[json!(today), json!(max.clamp(1, 10000))])?;
    Ok(rows.iter().map(map_ioc_row).collect())
}

/// 导入用户自定义或在线同步的规则与 IOC bundle（非静默：逐条记录失败原因）。
pub fn import_custom_bundle(db: &Db, bundle: &Value) -> Result<Value, StoreError> {
    let mut rules_upserted = 0i64;
    let mut iocs_upserted = 0i64;
    let mut errors: Vec<String> = Vec::new();
    let now = now_string();

    let mut rule_items: Vec<Value> = Vec::new();
    if let Some(arr) = bundle.get("rules").and_then(|v| v.as_array()) {
        for (idx, item) in arr.iter().enumerate() {
            let mut normalized = if item.is_string() {
                let raw = item.as_str().unwrap_or("");
                match ruoyi_domain::skill_audit::parse_yaml_subset(raw) {
                    Ok(def) => json!({"rawText": raw, "definition": def}),
                    Err(e) => {
                        errors.push(format!("rule #{idx} YAML 解析失败: {e}"));
                        continue;
                    }
                }
            } else {
                item.clone()
            };
            let raw = s(&normalized, "rawText");
            let mut def = normalized
                .get("definition")
                .filter(|v| v.is_object())
                .cloned();
            if def.is_none() && !raw.is_empty() {
                match ruoyi_domain::skill_audit::parse_yaml_subset(&raw) {
                    Ok(v) => def = Some(v),
                    Err(e) => {
                        errors.push(format!(
                            "rule #{idx} 缺少 definition 且 rawText YAML 解析失败: {e}"
                        ));
                        continue;
                    }
                }
            }
            let def = def.unwrap_or_else(|| json!({}));
            let fmt = {
                let f = s(&normalized, "format");
                if f.is_empty() {
                    if def.get("correlation").is_some() {
                        "sigma_correlation".into()
                    } else if def.get("detection").is_some() {
                        "sigma".into()
                    } else {
                        "sigma".into()
                    }
                } else {
                    f
                }
            };
            let title = {
                let t = s(&normalized, "title");
                if t.is_empty() {
                    def.get("title")
                        .and_then(|v| v.as_str())
                        .unwrap_or("imported rule")
                        .to_string()
                } else {
                    t
                }
            };
            let uid = {
                let u = s(&normalized, "ruleUid");
                if u.is_empty() {
                    format!(
                        "custom:{fmt}:{}",
                        &sha256_hex(normalized.to_string().as_bytes())[..16]
                    )
                } else {
                    u
                }
            };
            let techs = arr_or_empty(&normalized, "techniques");
            let raw_txt = if raw.is_empty() { def.to_string() } else { raw };
            let r_for_item = json!({
                "ruleUid": uid, "format": fmt, "framework": if s(&normalized, "framework").is_empty() { "custom".to_string() } else { s(&normalized, "framework") },
                "title": title, "level": if s(&normalized, "level").is_empty() { "medium".to_string() } else { s(&normalized, "level") },
                "confidence": if s(&normalized, "confidence").is_empty() { "medium".to_string() } else { s(&normalized, "confidence") },
                "status": "active", "logsource": normalized.get("logsource").cloned().unwrap_or_else(|| json!({})),
                "definition": def, "rawText": raw_txt, "tags": arr_or_empty(&normalized, "tags"),
                "techniques": techs, "atlasTechniques": arr_or_empty(&normalized, "atlasTechniques"),
                "sigmaId": s(&normalized, "sigmaId"), "stem": s(&normalized, "stem"), "sourceUrl": s(&normalized, "sourceUrl"),
            });
            normalized = r_for_item;
            rule_items.push(rule_db_item(&normalized));
        }
        for chunk in rule_items.chunks(400) {
            match db.execute(RULE_UPSERT_SQL, &[Value::Array(chunk.to_vec())]) {
                Ok(_) => rules_upserted += chunk.len() as i64,
                Err(e) => errors.push(format!("rules 批量入库失败: {e}")),
            }
        }
    }

    let mut ioc_items: Vec<Value> = Vec::new();
    if let Some(arr) = bundle.get("iocs").and_then(|v| v.as_array()) {
        for (idx, item) in arr.iter().enumerate() {
            let val = s(item, "value");
            let ty = if s(item, "type").is_empty() {
                "string".into()
            } else {
                s(item, "type")
            };
            if val.is_empty() {
                errors.push(format!("ioc #{idx} 缺少 value"));
                continue;
            }
            let fw = s(item, "framework");
            let src = s(item, "sourceUrl");
            let uid = {
                let u = s(item, "iocUid");
                if u.is_empty() {
                    sha256_hex(format!("{ty}|{}|{fw}|{src}", val.to_lowercase()).as_bytes())[..24]
                        .to_string()
                } else {
                    u
                }
            };
            let conf = {
                let c = s(item, "confidence").to_lowercase();
                if matches!(c.as_str(), "high" | "medium" | "low") {
                    c
                } else {
                    "medium".into()
                }
            };
            ioc_items.push(json!({
                "ioc_uid": uid, "type": ty, "value": val, "confidence": conf, "framework": fw,
                "context": s(item, "context"), "actor": s(item, "actor"), "source": s(item, "source"),
                "source_url": src, "reported": s(item, "reported"), "review_by": s(item, "reviewBy"),
                "service_host": if item.get("serviceHost").and_then(|v| v.as_bool()).unwrap_or(false) { 1 } else { 0 },
                "enabled": 1, "create_time": now,
            }));
        }
        for chunk in ioc_items.chunks(800) {
            match db.execute(IOC_UPSERT_SQL, &[Value::Array(chunk.to_vec())]) {
                Ok(_) => iocs_upserted += chunk.len() as i64,
                Err(e) => errors.push(format!("iocs 批量入库失败: {e}")),
            }
        }
    }

    Ok(json!({
        "rulesUpserted": rules_upserted,
        "iocsUpserted": iocs_upserted,
        "errorCount": errors.len(),
        "errors": errors.into_iter().take(30).collect::<Vec<_>>(),
    }))
}

pub fn det_stats(db: &Db) -> Result<Value, StoreError> {
    let by_format = db.query_json(
        "SELECT format, execution_support AS support, COUNT(*) AS count FROM biz_det_rule GROUP BY format, execution_support ORDER BY format, execution_support",
        &[],
    )?;
    let ioc_conf = db.query_json(
        "SELECT confidence, COUNT(*) AS count FROM biz_det_ioc WHERE enabled = 1 GROUP BY confidence",
        &[],
    )?;
    let iocs_total = db.query_i64("SELECT COUNT(*) FROM biz_det_ioc WHERE enabled = 1", &[])?;
    let service_iocs = db.query_i64(
        "SELECT COUNT(*) FROM biz_det_ioc WHERE enabled = 1 AND service_host = 1",
        &[],
    )?;
    let rules_total = db.query_i64("SELECT COUNT(*) FROM biz_det_rule WHERE enabled = 1", &[])?;
    Ok(json!({
        "rulesTotal": rules_total,
        "rulesBreakdown": by_format,
        "iocsTotal": iocs_total,
        "iocsByConfidence": ioc_conf,
        "serviceHostIocs": service_iocs,
        "seedAt": meta_get(db, "aad_seed_at").unwrap_or_default(),
        "upstreamSource": "ThreatDefence/agentic-attack-detections (MIT License, Copyright (c) 2026 ThreatDefence Pty Ltd and contributors)",
    }))
}
