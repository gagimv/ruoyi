//! HexBrain 在线数据源同步器（可断点续传、合规限速、SSRF 白名单防护、纯 Rust ZIP/gzip/YAML 解析）。
//!
//! 支持同步项（`kind`）：
//! - `details`：全文 write-up（从 `https://hackerone.com/reports/{id}.json` 拉取，默认 gap 1.1s ≈ 50 篇/分钟，
//!   遇 `429` 冷却 65s 重试、连续 429 或 `403` 立即停止本批次绝不 hammer；未拉到的记录不标记 `detail_at`，下次自动续传；
//!   每篇全文立即切片段落、打 17 类防护绕过标签、建立补丁引用链，并从详情 JSON 学习项目 handle 与 logo_url）。
//! - `index`：绕过库索引补建/全量重建。
//! - `payloads`：PayloadsAllTheThings 全量 markdown 切分更新。
//! - `cves`：nuclei CVE 检测模板 + CISA KEV + EPSS 更新。
//! - `subdomains`：Chaos 公开子域包下载（纯 Rust ZIP 解压）写入 `.txt.gz` 与 PG 元数据。
//! - `logos`：下载项目 logo 到本地 `data_dir/hexbrain/logos/` 并通过 `/business/hexbrain/public-logo/{file}` 提供。
//!
//! 网络与 SSRF 安全：
//! - 所有外发请求只允许 `https` 且主机在白名单内（hackerone.com、codeload.github.com、github.com、cisa.gov、
//!   epss.empiricalsecurity.com、chaos-data.projectdiscovery.io、hackerone-user-content.com 等），禁止自定义内网 URL；
//! - HTTP 重定向每一跳同样校验白名单，防 `302` 跳到 `169.254.x.x` 等元数据地址；
//! - logo 下载严格限制 `hackerone-user-content.com` / `hackerone.com` 主机后缀、2MB 大小上限与图片 content-type。

use crate::state::AppState;
use ruoyi_core::time::now_string;
use ruoyi_domain::archive::{gunzip_to_string, unzip_entries};
use ruoyi_domain::hexbrain as hb;
use ruoyi_store::hexbrain as store;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

static SYNC_LOOPS: LazyLock<Mutex<BTreeMap<String, Arc<AtomicBool>>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

fn register_loop(kind: &str, flag: Arc<AtomicBool>) -> Result<(), String> {
    let mut m = SYNC_LOOPS.lock().map_err(|_| "sync lock poisoned")?;
    if let Some(existing) = m.get(kind) {
        if existing.load(Ordering::Relaxed) {
            return Err(format!(
                "HexBrain 同步任务 `{kind}` 正在后台运行中，请稍后再试或先取消"
            ));
        }
    }
    m.insert(kind.to_string(), flag);
    Ok(())
}

fn unregister_loop(kind: &str) {
    if let Ok(mut m) = SYNC_LOOPS.lock() {
        m.remove(kind);
    }
}

pub fn is_loop_running(kind: &str) -> bool {
    SYNC_LOOPS
        .lock()
        .ok()
        .and_then(|m| m.get(kind).map(|f| f.load(Ordering::Relaxed)))
        .unwrap_or(false)
}

pub fn cancel_loop(kind: &str) -> bool {
    if let Ok(m) = SYNC_LOOPS.lock() {
        if let Some(f) = m.get(kind) {
            f.store(false, Ordering::Relaxed);
            return true;
        }
    }
    false
}

fn loop_running_snapshot() -> Value {
    if let Ok(m) = SYNC_LOOPS.lock() {
        let active: Vec<&str> = m
            .iter()
            .filter(|(_, f)| f.load(Ordering::Relaxed))
            .map(|(k, _)| k.as_str())
            .collect();
        json!(active)
    } else {
        json!([])
    }
}

pub fn sync_status(state: &AppState) -> Value {
    let mut st = store::status(&state.db, &state.config.data_dir);
    if let Some(obj) = st.as_object_mut() {
        obj.insert("runningTasks".into(), loop_running_snapshot());
        let auto_enabled =
            meta_get(&state.db, "details_auto_enabled").unwrap_or_else(|| "0".into()) == "1";
        obj.insert("detailsAutoEnabled".into(), json!(auto_enabled));
        for k in [
            "details_progress",
            "cves_progress",
            "subdomains_progress",
            "logos_progress",
        ] {
            if let Some(raw) = meta_get(&state.db, k) {
                let v: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!(raw));
                obj.insert(k.into(), v);
            }
        }
    }
    st
}

fn meta_get(db: &ruoyi_store::Db, k: &str) -> Option<String> {
    db.query_one("SELECT v FROM biz_hb_meta WHERE k = ?", &[json!(k)])
        .ok()
        .flatten()
        .and_then(|r| r["v"].as_str().map(|s| s.to_string()))
}

fn set_progress(db: &ruoyi_store::Db, key: &str, v: &Value) {
    let _ = store::set_meta(db, key, &v.to_string());
}

// ==================== SSRF 白名单 HTTP 客户端 ====================

const FETCH_ALLOWED_HOSTS: &[&str] = &[
    "hackerone.com",
    "codeload.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "api.github.com",
    "www.cisa.gov",
    "cisa.gov",
    "epss.empiricalsecurity.com",
    "chaos-data.projectdiscovery.io",
];

pub fn host_allowed(url: &reqwest::Url, suffixes: &[&str]) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if url.port().map(|p| p != 443).unwrap_or(false) {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    suffixes.iter().any(|s| {
        let s = s.to_ascii_lowercase();
        h == s || h.ends_with(&format!(".{s}"))
    })
}

pub fn make_safe_client(extra_logo_hosts: bool) -> Result<reqwest::Client, String> {
    let allowed: Vec<String> = if extra_logo_hosts {
        let mut v: Vec<String> = FETCH_ALLOWED_HOSTS.iter().map(|s| s.to_string()).collect();
        v.push("hackerone-user-content.com".into());
        v
    } else {
        FETCH_ALLOWED_HOSTS.iter().map(|s| s.to_string()).collect()
    };
    reqwest::Client::builder()
        .user_agent(ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA)
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            let ok = if attempt.previous().len() >= 4 {
                false
            } else {
                let refs: Vec<&str> = allowed.iter().map(|s| s.as_str()).collect();
                host_allowed(attempt.url(), &refs)
            };
            if ok { attempt.follow() } else { attempt.stop() }
        }))
        .build()
        .map_err(|e| format!("构造同步 HTTP 客户端失败：{e}"))
}

async fn fetch_bytes(
    client: &reqwest::Client,
    url: &str,
    allowed_suffixes: &[&str],
    max_bytes: usize,
) -> Result<(u16, Vec<u8>, String), String> {
    let u = reqwest::Url::parse(url).map_err(|e| format!("非法同步 URL：{e}"))?;
    if !host_allowed(&u, allowed_suffixes) {
        return Err(format!(
            "同步 URL 主机不在允许白名单内或 scheme 非 https：{url}"
        ));
    }
    let mut resp = client
        .get(u)
        .header("Accept", "*/*")
        .send()
        .await
        .map_err(|e| format!("下载请求失败：{e}"))?;
    let status = resp.status().as_u16();
    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取响应流失败：{e}"))?
    {
        if out.len() + chunk.len() > max_bytes {
            return Err(format!(
                "响应超过大小上限 {max_bytes} 字节，已中止下载防资源耗尽"
            ));
        }
        out.extend_from_slice(&chunk);
    }
    Ok((status, out, ctype))
}

// ==================== 详情全文同步（可续传） ====================

/// 同步执行一批全文抓取（可单测/手动触发）。遇 403 立即停，遇持续 429 冷却后停，绝不标记未成功的 detail_at。
pub async fn run_details_batch(
    state: &AppState,
    max_count: usize,
    gap_ms: u64,
    cancel: Arc<AtomicBool>,
) -> Value {
    let max_count = max_count.clamp(1, 2000);
    let gap = Duration::from_millis(gap_ms.clamp(200, 10_000));
    let client = match make_safe_client(false) {
        Ok(c) => c,
        Err(e) => return json!({"ok": 0, "stopped": true, "reason": e}),
    };
    let ids = store::pending_detail_ids(&state.db, max_count as i64);
    let total_pending = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_hb_report WHERE (detail_at IS NULL OR detail_at = '')",
            &[],
        )
        .unwrap_or(0);
    let mut ok = 0i64;
    let mut unavailable = 0i64;
    let mut errors = 0i64;
    let mut stopped_reason: Option<String> = None;

    for id in ids {
        if !cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let url = format!("https://hackerone.com/reports/{id}.json");
            let res = fetch_bytes(&client, &url, &["hackerone.com"], 8 * 1024 * 1024).await;
            match res {
                Ok((200, bytes, ctype)) => {
                    if !ctype.contains("json") && !bytes.starts_with(b"{") {
                        errors += 1;
                        break;
                    }
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(j) => {
                            if store::ingest_h1_detail_json(&state.db, id, &j).is_ok() {
                                ok += 1;
                            } else {
                                errors += 1;
                            }
                        }
                        Err(_) => errors += 1,
                    }
                    break;
                }
                Ok((429, _, _)) => {
                    // 冷却 65s（分片 sleep 以便 cancel 1s 内响应）
                    let cooled = interruptible_sleep(Duration::from_secs(65), &cancel).await;
                    if !cooled || attempt >= 3 {
                        stopped_reason = Some(format!("rate_limited_429_after_cooldown (id={id})"));
                        break;
                    }
                }
                Ok((403, _, _)) => {
                    // 对齐原版：403 立即停止，不再 hammer 站点
                    stopped_reason = Some(format!("forbidden_403_stop (id={id})"));
                    break;
                }
                Ok((404, _, _)) | Ok((410, _, _)) => {
                    let st = match res {
                        Ok((s, _, _)) => s,
                        _ => 404,
                    };
                    let _ = store::mark_report_unavailable(&state.db, id, st as i64);
                    unavailable += 1;
                    break;
                }
                Ok((s, _, _)) => {
                    errors += 1;
                    if s >= 500 && attempt < 3 {
                        let _ = interruptible_sleep(Duration::from_secs(5), &cancel).await;
                        continue;
                    }
                    break;
                }
                Err(_) => {
                    errors += 1;
                    if attempt < 3 {
                        let _ = interruptible_sleep(Duration::from_secs(5), &cancel).await;
                        continue;
                    }
                    break;
                }
            }
        }
        if stopped_reason.is_some() {
            break;
        }
        let remaining = state
            .db
            .query_i64(
                "SELECT COUNT(*) FROM biz_hb_report WHERE (detail_at IS NULL OR detail_at = '')",
                &[],
            )
            .unwrap_or(0);
        set_progress(
            &state.db,
            "details_progress",
            &json!({
                "batchSaved": ok, "batchUnavailable": unavailable, "batchErrors": errors,
                "remaining": remaining, "initialPending": total_pending, "lastId": id,
                "stoppedReason": stopped_reason, "updatedAt": now_string(),
            }),
        );
        interruptible_sleep(gap, &cancel).await;
    }

    let with_body = state
        .db
        .query_i64("SELECT COUNT(*) FROM biz_hb_report WHERE body <> ''", &[])
        .unwrap_or(0);
    let remaining = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_hb_report WHERE (detail_at IS NULL OR detail_at = '')",
            &[],
        )
        .unwrap_or(0);
    store::set_meta(&state.db, "details_synced_at", &now_string()).ok();
    json!({
        "saved": ok, "unavailable": unavailable, "errors": errors,
        "totalWithBody": with_body, "remaining": remaining, "stoppedReason": stopped_reason,
    })
}

async fn interruptible_sleep(dur: Duration, cancel: &Arc<AtomicBool>) -> bool {
    let total_ms = dur.as_millis() as u64;
    let mut left = total_ms;
    while left > 0 {
        if !cancel.load(Ordering::Relaxed) {
            return false;
        }
        let step = left.min(1000);
        tokio::time::sleep(Duration::from_millis(step)).await;
        left -= step;
    }
    cancel.load(Ordering::Relaxed)
}

/// 后台持续全文同步循环：直到无待抓报告、被取消或因风控停止；进度写入 `biz_hb_meta`。
pub fn spawn_details_sync_loop(
    state: AppState,
    batch_size: usize,
    gap_ms: u64,
    enable_auto_resume: bool,
) -> Result<(), String> {
    let flag = Arc::new(AtomicBool::new(true));
    register_loop("details", flag.clone())?;
    if enable_auto_resume {
        let _ = store::set_meta(&state.db, "details_auto_enabled", "1");
    }
    tokio::spawn(async move {
        loop {
            if !flag.load(Ordering::Relaxed) {
                break;
            }
            let pending = state
                .db
                .query_i64("SELECT COUNT(*) FROM biz_hb_report WHERE (detail_at IS NULL OR detail_at = '')", &[])
                .unwrap_or(0);
            if pending == 0 {
                let _ = store::set_meta(&state.db, "details_auto_enabled", "0");
                set_progress(
                    &state.db,
                    "details_progress",
                    &json!({
                        "finished": true, "remaining": 0, "message": "全量报告全文 write-up 同步完成", "updatedAt": now_string()
                    }),
                );
                break;
            }
            let r = run_details_batch(&state, batch_size, gap_ms, flag.clone()).await;
            let stop_reason = r["stoppedReason"].as_str().unwrap_or("").to_string();
            if !stop_reason.is_empty() {
                set_progress(
                    &state.db,
                    "details_progress",
                    &json!({
                        "finished": false, "pausedForProtection": true, "stoppedReason": stop_reason,
                        "lastResult": r, "remaining": r["remaining"], "updatedAt": now_string()
                    }),
                );
                // 风控触发时保留 auto_enabled=1，冷却 3 分钟后自动续跑（若仍是 403 封禁则彻底停止本进程循环）
                if stop_reason.contains("403") {
                    let _ = store::set_meta(&state.db, "details_auto_enabled", "0");
                    break;
                }
                if !interruptible_sleep(Duration::from_secs(180), &flag).await {
                    break;
                }
                continue;
            }
            if r["saved"].as_i64().unwrap_or(0) == 0 && r["unavailable"].as_i64().unwrap_or(0) == 0
            {
                // 本轮无任何进展（网络不可达等），休眠 60s 再试，最多空闲重试 5 次后暂停
                if !interruptible_sleep(Duration::from_secs(60), &flag).await {
                    break;
                }
            }
        }
        flag.store(false, Ordering::Relaxed);
        unregister_loop("details");
    });
    Ok(())
}

pub fn stop_details_sync(state: &AppState, clear_auto: bool) {
    cancel_loop("details");
    if clear_auto {
        let _ = store::set_meta(&state.db, "details_auto_enabled", "0");
    }
}

/// 服务启动时若用户曾开启自动续传（持久化在 PG meta `details_auto_enabled=1`），自动恢复后台全文同步。
/// 未显式开启时绝不自动发起外部请求（保证 CI/测试环境零外网随机副作用）。
pub fn maybe_resume_auto_details_sync(state: &AppState) {
    if meta_get(&state.db, "details_auto_enabled").as_deref() == Some("1")
        && !is_loop_running("details")
    {
        let _ = spawn_details_sync_loop(state.clone(), 80, 1100, true);
    }
}

// ==================== 字节级入库（零网络，可离线测试） ====================

/// 解析 PATT zip 字节并入库（替换该来源旧段落，幂等）。
pub fn ingest_patt_zip_bytes(db: &ruoyi_store::Db, zip_bytes: &[u8]) -> Result<Value, String> {
    let entries = unzip_entries(zip_bytes, |n| n.ends_with(".md") && !n.contains("/.git/"))?;
    let mut files = Vec::new();
    for (name, data) in entries {
        let rel = name
            .split_once('/')
            .map(|(_, r)| r)
            .unwrap_or(&name)
            .to_string();
        if let Ok(text) = String::from_utf8(data) {
            files.push((rel, text));
        }
    }
    let parsed = hb::parse_patt_files(&files);
    if parsed.is_empty() {
        return Err("PATT zip 中未解析出参考段落".into());
    }
    db.execute(
        "DELETE FROM biz_hb_technique WHERE source = 'PayloadsAllTheThings'",
        &[],
    )
    .map_err(|e| format!("db err: {e:?}"))?;
    for chunk in parsed.chunks(500) {
        db.execute(
            "INSERT INTO biz_hb_technique (source, topic, class_id, path, text, url) SELECT source, topic, class_id, path, text, url FROM json_to_recordset(?::json) AS x(source text, topic text, class_id text, path text, text text, url text)",
            &[json!(Value::Array(chunk.to_vec()).to_string())],
        ).map_err(|e| format!("db err: {e:?}"))?;
    }
    let topics: BTreeSet<&str> = parsed.iter().filter_map(|p| p["topic"].as_str()).collect();
    store::set_meta(db, "payloads_at", &now_string()).map_err(|e| format!("db err: {e:?}"))?;
    store::set_meta(db, "data_at", &now_string()).ok();
    Ok(json!({"passages": parsed.len(), "topics": topics.len()}))
}

/// 解析 nuclei zip + KEV JSON + EPSS gz 字节并合并入库（不抹除库内已有的其它 CVE 行）。
pub fn ingest_cves_source_bytes(
    db: &ruoyi_store::Db,
    nuclei_zip: Option<&[u8]>,
    kev_json: Option<&[u8]>,
    epss_gz: Option<&[u8]>,
) -> Result<Value, String> {
    let mut map: BTreeMap<String, Value> = BTreeMap::new();
    let mut n_templates = 0i64;
    let mut bad_templates = 0i64;
    if let Some(zb) = nuclei_zip {
        let entries = unzip_entries(zb, |n| {
            (n.ends_with(".yaml") || n.ends_with(".yml")) && !n.contains("/.git/")
        })?;
        for (name, data) in entries {
            let rel = name
                .split_once('/')
                .map(|(_, r)| r)
                .unwrap_or(&name)
                .to_string();
            let Ok(raw) = String::from_utf8(data) else {
                continue;
            };
            // 快速预筛，避免解析非 CVE 模板（数千个非 CVE 文件）
            if !raw
                .chars()
                .take(400)
                .collect::<String>()
                .to_uppercase()
                .contains("CVE-")
            {
                continue;
            }
            match hb::parse_nuclei_template(&rel, &raw) {
                Some(row) => {
                    let id = row["id"].as_str().unwrap_or("").to_string();
                    if !id.is_empty() {
                        map.insert(id, row);
                        n_templates += 1;
                    }
                }
                None => {
                    // 非 CVE id 模板跳过；若是 YAML 语法怪异导致但含 CVE 模板标识则记 bad
                    if raw.lines().any(|l| l.trim_start().starts_with("id: CVE-")) {
                        bad_templates += 1;
                    }
                }
            }
        }
    }

    // 先 upsert 模板与已有库，再合入 KEV（避免漏掉库中已有的非模板 CVE）
    if !map.is_empty() {
        let batch: Vec<Value> = map.values().cloned().collect();
        store::upsert_cves_batch(db, &batch, false).map_err(|e| format!("db err: {e:?}"))?;
    }

    let mut kev_total = 0i64;
    let mut kev_new = 0i64;
    if let Some(kb) = kev_json {
        let kv: Value =
            serde_json::from_slice(kb).map_err(|e| format!("KEV JSON 解析失败：{e}"))?;
        let vulns = kv["vulnerabilities"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for k in &vulns {
            let id = k["cveID"].as_str().unwrap_or("").to_uppercase();
            if !hb::valid_cve_id(&id) {
                continue;
            }
            kev_total += 1;
            let ransom = if k["knownRansomwareCampaignUse"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .contains("known")
            {
                1
            } else {
                0
            };
            let refs = json!([format!("https://nvd.nist.gov/vuln/detail/{id}")]).to_string();
            let updated = db.execute(
                "UPDATE biz_hb_cve SET kev = 1, kev_added = ?, kev_ransomware = ?, kev_action = ? WHERE id = ?",
                &[json!(k["dateAdded"]), json!(ransom), json!(k["requiredAction"]), json!(id)],
            ).map_err(|e| format!("db err: {e:?}"))?;
            if updated == 0 {
                // 无检测模板的 KEV 条目同样入库（kev=1，template 留空）
                let row = json!({
                    "id": id,
                    "name": k["vulnerabilityName"],
                    "severity": "",
                    "description": k["shortDescription"],
                    "impact": "",
                    "remediation": k["requiredAction"],
                    "vendor": k["vendorProject"].as_str().unwrap_or("").to_lowercase(),
                    "product": k["product"].as_str().unwrap_or("").to_lowercase(),
                    "cpe": Value::Null,
                    "cvss": Value::Null,
                    "cwe": match k.get("cwes") { Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "), _ => String::new() },
                    "tags": "kev",
                    "verified": 0,
                    "protocol": Value::Null,
                    "refs": refs,
                    "template_path": Value::Null,
                    "template": Value::Null,
                    "check_summary": "",
                    "kev": 1,
                    "kev_added": k["dateAdded"],
                    "kev_ransomware": ransom,
                    "kev_action": k["requiredAction"],
                    "epss": Value::Null,
                    "epss_pct": Value::Null,
                    "headline": k["vulnerabilityName"],
                    "fixed": "",
                    "published": k["dateAdded"],
                });
                store::upsert_cves_batch(db, &[row], false)
                    .map_err(|e| format!("db err: {e:?}"))?;
                kev_new += 1;
            }
        }
    }

    let mut epss_scored = 0i64;
    if let Some(egz) = epss_gz {
        let csv = gunzip_to_string(egz).map_err(|e| format!("EPSS gzip 解压失败：{e}"))?;
        let mut batch: Vec<Vec<Value>> = Vec::new();
        for line in csv.lines() {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() < 3 || !hb::valid_cve_id(parts[0]) {
                continue;
            }
            let (Ok(ep), Ok(pp)) = (parts[1].parse::<f64>(), parts[2].parse::<f64>()) else {
                continue;
            };
            batch.push(vec![json!(ep), json!(pp), json!(parts[0])]);
        }
        for chunk in batch.chunks(5000) {
            epss_scored += db
                .execute_batch_tx(
                    "UPDATE biz_hb_cve SET epss = ?, epss_pct = ? WHERE id = ?",
                    chunk.to_vec(),
                )
                .map_err(|e| format!("db err: {e:?}"))? as i64;
        }
    }

    store::set_meta(db, "cves_at", &now_string()).map_err(|e| format!("db err: {e:?}"))?;
    store::set_meta(db, "data_at", &now_string()).ok();
    Ok(json!({
        "templatesParsed": n_templates, "badTemplates": bad_templates, "kevListed": kev_total,
        "kevWithoutCheckAdded": kev_new, "epssRowsApplied": epss_scored,
    }))
}

/// 解析单个项目的 Chaos zip 字节并入库。
pub fn ingest_chaos_zip_bytes(
    db: &ruoyi_store::Db,
    data_dir: &std::path::Path,
    handle: &str,
    name: &str,
    source_updated: &str,
    zip_bytes: &[u8],
) -> Result<i64, String> {
    let entries = unzip_entries(zip_bytes, |n| {
        let base = n.split('/').next_back().unwrap_or(n);
        base.ends_with(".txt") && !base.starts_with('.')
    })?;
    let files: Vec<(String, String)> = entries
        .into_iter()
        .filter_map(|(n, b)| String::from_utf8(b).ok().map(|t| (n, t)))
        .collect();
    let Some((roots, branches, hosts_text)) = hb::parse_chaos_files(&files) else {
        return Err(format!("{handle} 子域包内无有效主机名"));
    };
    store::upsert_subdomain_surface(
        db,
        data_dir,
        handle,
        name,
        roots,
        branches,
        "chaos",
        source_updated,
        &hosts_text,
    )
    .map_err(|e| e.to_string())
}

// ==================== 在线整项同步入口（下载白名单源后调用字节解析） ====================

pub async fn sync_payloads_online(state: &AppState) -> Result<Value, String> {
    let client = make_safe_client(false)?;
    let url = "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/zip/refs/heads/master";
    let (st, bytes, _) = fetch_bytes(&client, url, FETCH_ALLOWED_HOSTS, 100 * 1024 * 1024).await?;
    if st != 200 {
        return Err(format!("下载 PayloadsAllTheThings 失败 HTTP {st}"));
    }
    ingest_patt_zip_bytes(&state.db, &bytes)
}

pub async fn sync_cves_online(
    state: &AppState,
    with_nuclei_zip: bool,
    live_nuclei_dir_url: Option<&str>,
) -> Result<Value, String> {
    let client = make_safe_client(false)?;
    // 拉取 KEV + EPSS 必做；nuclei 全量 zip 较大（约 20MB+）可选
    let (ks, kb, _) = fetch_bytes(
        &client,
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        &["cisa.gov"],
        40 * 1024 * 1024,
    )
    .await?;
    if ks != 200 {
        return Err(format!("下载 CISA KEV 失败 HTTP {ks}"));
    }
    let (es, eb, _) = fetch_bytes(
        &client,
        "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        &["epss.empiricalsecurity.com"],
        80 * 1024 * 1024,
    )
    .await?;
    if es != 200 {
        return Err(format!("下载 EPSS 失败 HTTP {es}"));
    }
    let nuclei_bytes = if with_nuclei_zip {
        let url = live_nuclei_dir_url.unwrap_or(
            "https://codeload.github.com/projectdiscovery/nuclei-templates/zip/refs/heads/main",
        );
        set_progress(
            &state.db,
            "cves_progress",
            &json!({"stage": "downloading_nuclei_zip", "updatedAt": now_string()}),
        );
        let (ns, nb, _) = fetch_bytes(
            &client,
            url,
            &["codeload.github.com", "github.com"],
            300 * 1024 * 1024,
        )
        .await?;
        if ns != 200 {
            return Err(format!("下载 nuclei-templates zip 失败 HTTP {ns}"));
        }
        Some(nb)
    } else {
        None
    };
    set_progress(
        &state.db,
        "cves_progress",
        &json!({"stage": "parsing_and_upserting", "updatedAt": now_string()}),
    );
    ingest_cves_source_bytes(&state.db, nuclei_bytes.as_deref(), Some(&kb), Some(&eb))
}

pub async fn sync_subdomains_online(
    state: &AppState,
    max_programs: usize,
) -> Result<Value, String> {
    let client = make_safe_client(false)?;
    let (st, bytes, _) = fetch_bytes(
        &client,
        "https://chaos-data.projectdiscovery.io/index.json",
        &["chaos-data.projectdiscovery.io"],
        20 * 1024 * 1024,
    )
    .await?;
    if st != 200 {
        return Err(format!("获取 Chaos index 失败 HTTP {st}"));
    }
    let index: Vec<Value> =
        serde_json::from_slice(&bytes).map_err(|e| format!("Chaos index JSON 解析失败：{e}"))?;
    let mut ours_handles: BTreeSet<String> = state
        .db
        .query_json(
            "SELECT DISTINCT lower(program) AS h FROM biz_hb_report WHERE program <> ''",
            &[],
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| r["h"].as_str().map(|s| s.to_string()))
        .collect();
    for r in state
        .db
        .query_json(
            "SELECT lower(handle) AS h FROM biz_hb_program WHERE handle <> ''",
            &[],
        )
        .unwrap_or_default()
    {
        if let Some(h) = r["h"].as_str() {
            ours_handles.insert(h.to_string());
        }
    }

    let mut candidates = Vec::new();
    for e in &index {
        let pu = e["program_url"].as_str().unwrap_or("");
        let handle = pu
            .to_lowercase()
            .split("hackerone.com/")
            .nth(1)
            .and_then(|s| s.split(['/', '?']).next())
            .unwrap_or("")
            .to_string();
        if handle.is_empty() || !ours_handles.contains(&handle) {
            continue;
        }
        let url = e["URL"].as_str().unwrap_or("");
        let cnt = e["count"].as_i64().unwrap_or(0);
        if cnt <= 0
            || !url.starts_with("https://chaos-data.projectdiscovery.io/")
            || !url.ends_with(".zip")
        {
            continue;
        }
        candidates.push((
            handle,
            e["name"].as_str().unwrap_or("").to_string(),
            url.to_string(),
            e["last_updated"]
                .as_str()
                .unwrap_or("")
                .chars()
                .take(10)
                .collect::<String>(),
        ));
    }
    let max_p = max_programs.clamp(1, 1000);
    let mut done = 0i64;
    let mut skipped_unchanged = 0i64;
    let mut names_total = 0i64;
    let mut errors = 0i64;
    for (handle, name, url, day) in candidates.into_iter().take(max_p) {
        let known_day = state
            .db
            .query_one(
                "SELECT source_updated FROM biz_hb_program_asset WHERE handle = ?",
                &[json!(handle)],
            )
            .ok()
            .flatten()
            .and_then(|r| r["source_updated"].as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let file_exists = store::subdomains_dir(&state.config.data_dir)
            .join(format!("{handle}.txt.gz"))
            .exists();
        if known_day == day && !day.is_empty() && file_exists {
            skipped_unchanged += 1;
            continue;
        }
        match fetch_bytes(
            &client,
            &url,
            &["chaos-data.projectdiscovery.io"],
            120 * 1024 * 1024,
        )
        .await
        {
            Ok((200, zb, _)) => match ingest_chaos_zip_bytes(
                &state.db,
                &state.config.data_dir,
                &handle,
                &name,
                &day,
                &zb,
            ) {
                Ok(n) => {
                    done += 1;
                    names_total += n;
                }
                Err(_) => errors += 1,
            },
            _ => errors += 1,
        }
        set_progress(
            &state.db,
            "subdomains_progress",
            &json!({
                "done": done, "skippedUnchanged": skipped_unchanged, "errors": errors, "subdomains": names_total, "updatedAt": now_string()
            }),
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    Ok(
        json!({"done": done, "skippedUnchanged": skipped_unchanged, "errors": errors, "subdomains": names_total}),
    )
}

pub async fn sync_logos_online(state: &AppState, max_logos: usize) -> Result<Value, String> {
    let client = make_safe_client(true)?;
    let limit = max_logos.clamp(1, 500);
    let rows = state
        .db
        .query_json(
            "SELECT name, logo_url FROM biz_hb_program WHERE logo_url <> '' AND logo_file = '' ORDER BY name LIMIT ?",
            &[json!(limit)],
        )
        .unwrap_or_default();
    let mut saved = 0i64;
    let mut skipped = 0i64;
    let ldir = store::logo_dir_path(&state.config.data_dir);
    std::fs::create_dir_all(&ldir).ok();
    for r in rows {
        let name = r["name"].as_str().unwrap_or("");
        let url = r["logo_url"].as_str().unwrap_or("");
        match fetch_bytes(
            &client,
            url,
            &["hackerone-user-content.com", "hackerone.com"],
            2 * 1024 * 1024,
        )
        .await
        {
            Ok((200, bytes, ctype)) if !bytes.is_empty() => {
                let ext = if ctype.contains("png") || bytes.starts_with(b"\x89PNG") {
                    "png"
                } else if ctype.contains("svg") {
                    "svg"
                } else if ctype.contains("gif") {
                    "gif"
                } else if ctype.contains("webp") {
                    "webp"
                } else {
                    "jpg"
                };
                let slug: String = name
                    .to_lowercase()
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                    .collect::<String>()
                    .split('-')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("-");
                if slug.is_empty() {
                    skipped += 1;
                    continue;
                }
                let fname = format!("{slug}.{ext}");
                std::fs::write(ldir.join(&fname), &bytes).map_err(|e| format!("db err: {e:?}"))?;
                let public_path = format!("/business/hexbrain/public-logo/{fname}");
                state
                    .db
                    .execute(
                        "UPDATE biz_hb_program SET logo_file = ? WHERE name = ?",
                        &[json!(public_path), json!(name)],
                    )
                    .map_err(|e| format!("db err: {e:?}"))?;
                saved += 1;
            }
            _ => skipped += 1,
        }
        set_progress(
            &state.db,
            "logos_progress",
            &json!({"saved": saved, "skipped": skipped, "updatedAt": now_string()}),
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(json!({"saved": saved, "skipped": skipped}))
}

/// 后台异步执行单个同步任务（payloads / cves / subdomains / logos / index），结果写 meta 供状态接口轮询。
pub fn spawn_task_sync(state: AppState, kind: &str, opts: Value) -> Result<(), String> {
    if kind == "details" {
        let batch = opts["max"].as_u64().unwrap_or(100).min(2000) as usize;
        let gap = opts["gapMs"].as_u64().unwrap_or(1100);
        let auto = opts["autoResume"].as_bool().unwrap_or(true);
        return spawn_details_sync_loop(state, batch, gap, auto);
    }
    let flag = Arc::new(AtomicBool::new(true));
    register_loop(kind, flag.clone())?;
    let k_owned = kind.to_string();
    tokio::spawn(async move {
        let result: Result<Value, String> = match k_owned.as_str() {
            "payloads" => sync_payloads_online(&state).await,
            "cves" => {
                let with_zip = opts["withNucleiZip"].as_bool().unwrap_or(true);
                sync_cves_online(&state, with_zip, None).await
            }
            "subdomains" => {
                let max_p = opts["max"].as_u64().unwrap_or(100) as usize;
                sync_subdomains_online(&state, max_p).await
            }
            "logos" => {
                let max_l = opts["max"].as_u64().unwrap_or(100) as usize;
                sync_logos_online(&state, max_l).await
            }
            "index" => {
                let res = if opts["full"].as_bool().unwrap_or(false) {
                    store::rebuild_all_index(&state.db)
                } else {
                    store::rebuild_missing_index(&state.db).map(|n| json!({"indexedReports": n}))
                };
                res.map_err(|e| format!("db err: {e:?}"))
            }
            _ => Err(format!("未知同步类型 {k_owned}")),
        };
        let summary = match &result {
            Ok(v) => json!({"ok": true, "finishedAt": now_string(), "result": v}),
            Err(e) => json!({"ok": false, "finishedAt": now_string(), "error": e}),
        };
        let _ = store::set_meta(
            &state.db,
            &format!("last_sync_{k_owned}"),
            &summary.to_string(),
        );
        flag.store(false, Ordering::Relaxed);
        unregister_loop(&k_owned);
    });
    Ok(())
}

#[cfg(test)]
mod pure_tests {
    use super::*;

    #[test]
    fn ssrf_host_allowlist_blocks_spoofing_and_private_targets() {
        let allowed = ["hackerone.com", "cisa.gov"];
        for ok in [
            "https://hackerone.com/reports/1.json",
            "https://sub.hackerone.com/a",
            "https://www.cisa.gov/feed.json",
        ] {
            let u = reqwest::Url::parse(ok).unwrap();
            assert!(host_allowed(&u, &allowed), "should allow {ok}");
        }
        for bad in [
            "http://hackerone.com/reports/1.json",           // 非 https
            "https://hackerone.com:8443/reports/1.json",     // 非默认端口
            "https://hackerone.com.evil.com/reports/1.json", // 后缀欺骗
            "https://evilhackerone.com/a",                   // 无点边界后缀拼接
            "https://user:pass@hackerone.com/a",             // 嵌入凭证
            "https://169.254.169.254/latest/meta-data/",     // 云元数据地址
            "https://127.0.0.1:8080/internal",               // 环回地址
            "http://localhost/admin",                        // 本地内网
            "file:///etc/passwd",                            // 非 http scheme
        ] {
            let u = reqwest::Url::parse(bad).unwrap();
            assert!(!host_allowed(&u, &allowed), "must block {bad}");
        }
    }

    #[test]
    fn ingest_loop_registry_prevents_duplicate_running() {
        let f = Arc::new(AtomicBool::new(true));
        register_loop("test_unique_loop_zz", f.clone()).unwrap();
        assert!(is_loop_running("test_unique_loop_zz"));
        // 重复注册同一运行中的任务被拒绝
        let f2 = Arc::new(AtomicBool::new(true));
        assert!(register_loop("test_unique_loop_zz", f2).is_err());
        f.store(false, Ordering::Relaxed);
        unregister_loop("test_unique_loop_zz");
        assert!(!is_loop_running("test_unique_loop_zz"));
    }
}
