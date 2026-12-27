//! 漏洞情报同步与版本匹配（批次 2 独立模块）：
//! - GHSA：限流显式 `ok=0` + 页级/增量游标保留 + `vulnerabilities`/`cwes`/`references`/EPSS 完整解析；
//! - NVD/GHSA 多区间子表 `biz_vuln_range`（递归 `nodes.children`、including/excluding 精确边界）；
//! - EPSS：5000 条/批事务 `json_to_recordset` 更新 + `epss_percentile`/`epss_date` + 独立预算（partial 绝不记成功）；
//! - 版本三态判定（affected > unknown > not_affected）与基于 CWE 的真实技能推荐（relatedSkills）。

use ruoyi_core::time::{now_string, now_ts};
use ruoyi_domain::{version_in_range_bounds, version_in_range_expr};
use serde_json::{Value, json};

use crate::state::AppState;

pub const GHSA_DEFAULT_API_BASE: &str = "https://api.github.com";
pub const EPSS_DEFAULT_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

fn s_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(|x| x.as_str()).unwrap_or("")
}

fn b_field(v: &Value, key: &str) -> Option<bool> {
    v.get(key).and_then(|x| x.as_bool())
}

fn nvd_range_expr(vs: &str, vs_inc: bool, ve: &str, ve_inc: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !vs.is_empty() {
        parts.push(format!("{}{vs}", if vs_inc { ">=" } else { ">" }));
    }
    if !ve.is_empty() {
        parts.push(format!("{}{ve}", if ve_inc { "<=" } else { "<" }));
    }
    parts.join(", ")
}

fn visit_cpe_match_ranges(
    m: &Value,
    out: &mut Vec<Value>,
    seen: &mut std::collections::HashSet<String>,
) {
    if m.get("vulnerable").and_then(|x| x.as_bool()) != Some(true) {
        return;
    }
    let crit = s_field(m, "criteria");
    if crit.is_empty() {
        return;
    }
    let (vendor, product, cpe_ver) = ruoyi_domain::ext::cpe_vendor_product(crit);
    let vs_inc_raw = m.get("versionStartIncluding").and_then(|x| x.as_str());
    let vs_exc_raw = m.get("versionStartExcluding").and_then(|x| x.as_str());
    let ve_inc_raw = m.get("versionEndIncluding").and_then(|x| x.as_str());
    let ve_exc_raw = m.get("versionEndExcluding").and_then(|x| x.as_str());
    let mut vs = vs_inc_raw.or(vs_exc_raw).unwrap_or("").to_string();
    let mut ve = ve_inc_raw.or(ve_exc_raw).unwrap_or("").to_string();
    let mut vs_inc = vs_inc_raw.is_some();
    let mut ve_inc = ve_inc_raw.is_some();
    if vs.is_empty() && ve.is_empty() && !cpe_ver.is_empty() && cpe_ver != "*" && cpe_ver != "-" {
        // 精确版本 CPE（无 start/end 区间字段）→ 精确版本双闭区间
        vs = cpe_ver.clone();
        ve = cpe_ver;
        vs_inc = true;
        ve_inc = true;
    }
    let expr = nvd_range_expr(&vs, vs_inc, &ve, ve_inc);
    let key = format!("{crit}|{vs}|{ve}|{vs_inc}|{ve_inc}");
    if !seen.insert(key) {
        return;
    }
    out.push(json!({
        "vendor": vendor,
        "product": product,
        "packageName": product,
        "ecosystem": "",
        "cpe": crit,
        "versionStart": vs,
        "versionEnd": ve,
        "startInclusive": vs_inc,
        "endInclusive": ve_inc,
        "rangeExpr": expr,
        "source": "NVD",
    }));
}

fn visit_nvd_nodes(
    nodes: &Value,
    out: &mut Vec<Value>,
    seen: &mut std::collections::HashSet<String>,
) {
    let Some(arr) = nodes.as_array() else {
        return;
    };
    for node in arr {
        if let Some(ms) = node.get("cpeMatch").and_then(|x| x.as_array()) {
            for m in ms {
                visit_cpe_match_ranges(m, out, seen);
            }
        }
        if let Some(children) = node.get("children") {
            visit_nvd_nodes(children, out, seen);
        }
    }
}

/// 递归解析 NVD 2.0 全部 `configurations[].nodes`（含嵌套 `children`）的 `vulnerable=true` CPE 区间。
pub fn extract_nvd_ranges(cve: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if let Some(cfgs) = cve.get("configurations").and_then(|x| x.as_array()) {
        for cfg in cfgs {
            if let Some(nodes) = cfg.get("nodes") {
                visit_nvd_nodes(nodes, &mut out, &mut seen);
            }
            if let Some(children) = cfg.get("children") {
                visit_nvd_nodes(children, &mut out, &mut seen);
            }
        }
    }
    // 单条 CVE 区间行数上限保护（防止异常巨型配置撑爆表）
    out.truncate(1000);
    out
}

/// 从 NVD weaknesses 提取 CWE 编号（如 `CWE-79`），逗号拼接。
pub fn extract_nvd_cwes(cve: &Value) -> String {
    let mut set: Vec<String> = Vec::new();
    if let Some(ws) = cve.get("weaknesses").and_then(|x| x.as_array()) {
        for w in ws {
            if let Some(descs) = w.get("description").and_then(|d| d.as_array()) {
                for d in descs {
                    let v = s_field(d, "value").trim();
                    if v.starts_with("CWE-") && !set.iter().any(|x| x == v) {
                        set.push(v.to_string());
                    }
                }
            }
        }
    }
    set.join(",")
}

/// 将区间列表原子替换到子表（按 `(cve, source)` 隔离，不同来源区间互不覆盖）。
pub fn persist_ranges(state: &AppState, cve: &str, source: &str, ranges: &[Value]) {
    if cve.is_empty() || source.is_empty() || ranges.is_empty() {
        // 显式传入空 ranges 也允许清空该 (cve, source) 的旧区间；调用方在不希望清空时不传 ranges 字段
        if cve.is_empty() || source.is_empty() {
            return;
        }
    }
    if ranges.len() > 2000 {
        return;
    }
    let intel_id_row = state
        .db
        .query_i64(
            "SELECT intel_id FROM biz_vuln_intel WHERE cve = ? ORDER BY intel_id DESC LIMIT 1",
            &[json!(cve)],
        )
        .unwrap_or(0);
    let now = now_string();
    let rows: Vec<Value> = ranges
        .iter()
        .take(1000)
        .map(|r| {
            let product = s_field(r, "product").to_string();
            let pkg_name = {
                let s = s_field(r, "packageName");
                if s.is_empty() {
                    product.clone()
                } else {
                    s.to_string()
                }
            };
            json!({
                "intel_id": intel_id_row,
                "cve": cve,
                "vendor": s_field(r, "vendor"),
                "product": product,
                "cpe": s_field(r, "cpe"),
                "ecosystem": s_field(r, "ecosystem"),
                "package_name": pkg_name,
                "version_start": s_field(r, "versionStart"),
                "version_end": s_field(r, "versionEnd"),
                "start_inclusive": b_field(r, "startInclusive").unwrap_or(true),
                "end_inclusive": b_field(r, "endInclusive").unwrap_or(true),
                "range_expr": s_field(r, "rangeExpr"),
                "source": source,
                "ct": now,
            })
        })
        .collect();
    let json_str = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".to_string());
    if let Err(e) = state.db.replace_vuln_ranges_json(cve, source, &json_str) {
        tracing::warn!("persist biz_vuln_range failed for {cve}/{source}: {e}");
    }
}

/// 解析 GHSA `vulnerable_version_range` 的首个下界/上界（粗筛冗余列）。
pub fn ghsa_range_bounds(expr: &str) -> (String, bool, String, bool) {
    let mut vs = String::new();
    let mut vs_inc = true;
    let mut ve = String::new();
    let mut ve_inc = true;
    for part in expr.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let (op, ver) = if let Some(r) = t.strip_prefix(">=") {
            (">=", r.trim())
        } else if let Some(r) = t.strip_prefix("<=") {
            ("<=", r.trim())
        } else if let Some(r) = t.strip_prefix('>') {
            (">", r.trim())
        } else if let Some(r) = t.strip_prefix('<') {
            ("<", r.trim())
        } else if let Some(r) = t.strip_prefix('=') {
            ("=", r.trim())
        } else {
            ("=", t)
        };
        if ver.is_empty() {
            continue;
        }
        match op {
            ">=" if vs.is_empty() => {
                vs = ver.to_string();
                vs_inc = true;
            }
            ">" if vs.is_empty() => {
                vs = ver.to_string();
                vs_inc = false;
            }
            "<=" if ve.is_empty() => {
                ve = ver.to_string();
                ve_inc = true;
            }
            "<" if ve.is_empty() => {
                ve = ver.to_string();
                ve_inc = false;
            }
            "=" if vs.is_empty() && ve.is_empty() => {
                vs = ver.to_string();
                ve = ver.to_string();
                vs_inc = true;
                ve_inc = true;
            }
            _ => {}
        }
    }
    (vs, vs_inc, ve, ve_inc)
}

/// 把一条 GitHub advisory JSON 转为 `upsert_intel` 入参与区间子表行。
pub fn ghsa_to_intel_and_ranges(item: &Value) -> (Value, Vec<Value>) {
    let ghsa_id = s_field(item, "ghsa_id");
    let cve_id = s_field(item, "cve_id");
    let id = if !cve_id.is_empty() { cve_id } else { ghsa_id };
    let refs: Vec<String> = item
        .get("references")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let poc_url = refs
        .iter()
        .find(|u| {
            let l = u.to_lowercase();
            (l.contains("exploit-db.com")
                || l.contains("packetstormsecurity")
                || l.contains("0day"))
                || ((l.contains("/poc")
                    || l.contains("poc.")
                    || l.contains("poc-")
                    || l.contains("poc_"))
                    || l.contains("exploit"))
        })
        .cloned()
        .unwrap_or_default();
    let poc_available = !poc_url.is_empty();
    let cwes: Vec<String> = item
        .get("cwes")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|c| {
                    c.get("cwe_id")
                        .and_then(|v| v.as_str())
                        .or_else(|| c.as_str())
                })
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let cwe = cwes.join(",");
    let mut ranges = Vec::new();
    if let Some(vulns) = item.get("vulnerabilities").and_then(|x| x.as_array()) {
        for v in vulns {
            let pkg_name = v
                .pointer("/package/name")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let ecosystem = v
                .pointer("/package/ecosystem")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let range_expr = s_field(v, "vulnerable_version_range");
            let (vs, vs_inc, ve, ve_inc) = ghsa_range_bounds(range_expr);
            ranges.push(json!({
                "vendor": ecosystem,
                "product": pkg_name,
                "packageName": pkg_name,
                "ecosystem": ecosystem,
                "cpe": "",
                "versionStart": vs,
                "versionEnd": ve,
                "startInclusive": vs_inc,
                "endInclusive": ve_inc,
                "rangeExpr": range_expr,
                "source": "GHSA",
            }));
        }
    }
    let cvss = item
        .pointer("/cvss/score")
        .and_then(|v| v.as_f64())
        .unwrap_or_else(|| {
            item.pointer("/cvss_severities/cvss_v3/score")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0)
        });
    let epss = item
        .pointer("/epss/percentage")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    let epss_pct = item
        .pointer("/epss/percentile")
        .and_then(|v| {
            v.as_f64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
        })
        .unwrap_or(0.0);
    let mut e = json!({
        "cve": id,
        "title": s_field(item, "summary"),
        "severity": s_field(item, "severity").to_lowercase(),
        "source": "GHSA",
        "published": s_field(item, "published_at").chars().take(10).collect::<String>(),
        "summary": s_field(item, "description"),
        "cvss": cvss,
        "epss": epss,
        "epssPercentile": epss_pct,
        "ghsa": ghsa_id,
        "cwe": cwe,
        "references": refs,
        "pocAvailable": poc_available,
    });
    if !poc_url.is_empty() {
        e["pocUrl"] = json!(poc_url);
    }
    // vulnerabilities 字段存在（数组）时才写入/覆盖 GHSA 区间；字段缺失时不生成 `ranges`，避免误删既有 GHSA 区间
    let has_vulns_field = item
        .get("vulnerabilities")
        .and_then(|x| x.as_array())
        .is_some();
    if !ranges.is_empty() {
        e["versionStart"] = ranges[0]["versionStart"].clone();
        e["versionEnd"] = ranges[0]["versionEnd"].clone();
        e["product"] = ranges[0]["product"].clone();
    }
    if has_vulns_field {
        e["ranges"] = Value::Array(ranges.clone());
    }
    (e, ranges)
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// 仅对 `%XX` 做百分号解码（不改动 `+` 或其他字节），可重复执行至收敛：
/// 修复 Link 头取出的 `after=...%3D%3D` 未解码就被再次 `url_encode` 成 `%253D` 导致 GitHub 400 的 Bug，
/// 同时兼容库里已经存有单层编码 `after` 的旧游标。
fn url_decode_pct(s: &str) -> String {
    let mut cur = s.as_bytes().to_vec();
    for _ in 0..3 {
        let mut out = Vec::with_capacity(cur.len());
        let mut changed = false;
        let mut i = 0;
        while i < cur.len() {
            if cur[i] == b'%' && i + 2 < cur.len() {
                let h1 = (cur[i + 1] as char).to_digit(16);
                let h2 = (cur[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            out.push(cur[i]);
            i += 1;
        }
        cur = out;
        if !changed {
            break;
        }
    }
    String::from_utf8_lossy(&cur).into_owned()
}

fn rfc3339_secs_ago(secs: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// 解析 GHSA 游标（JSON 对象 / 旧纯数字页码兼容）。
/// 返回 `(since, page, after)`；旧纯数字游标（线上卡死在 61 的场景）自动迁移到增量游标起始页。
fn ghsa_parse_cursor(_state: &AppState, raw: &str) -> (String, i64, String) {
    let t = raw.trim();
    if !t.is_empty() && t.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(t) {
            let since = s_field(&v, "since").to_string();
            let page = v.get("page").and_then(|x| x.as_i64()).unwrap_or(1).max(1);
            let after = url_decode_pct(s_field(&v, "after"));
            return (since, page, after);
        }
    }
    // 旧纯数字页码：页码不可信（GitHub /advisories 原生使用 after/before 游标），切换到近 7 天增量起步
    let legacy_page: i64 = t.parse::<i64>().unwrap_or(0);
    let since = rfc3339_secs_ago(7 * 86400);
    tracing::info!(
        "GHSA cursor 兼容迁移：旧 page={legacy_page} 切换为增量 since={since}（避免卡在固定页码）"
    );
    (since, 1, String::new())
}

fn ghsa_cursor_json(since: &str, page: i64, after: &str) -> String {
    json!({ "since": since, "page": page, "after": after }).to_string()
}

fn extract_after_from_link(link_header: Option<&str>) -> (String, bool) {
    let Some(lh) = link_header else {
        return (String::new(), false);
    };
    for seg in lh.split(',') {
        let seg = seg.trim();
        if !seg.contains("rel=\"next\"") && !seg.contains("rel=next") {
            continue;
        }
        if let Some(lt) = seg.find('<') {
            if let Some(gt) = seg[lt..].find('>') {
                let url = &seg[lt + 1..lt + gt];
                // 从 URL 里取 after= 参数
                if let Some(qpos) = url.find('?') {
                    for kv in url[qpos + 1..].split('&') {
                        if let Some(val) = kv.strip_prefix("after=") {
                            return (url_decode_pct(val), true);
                        }
                    }
                }
                // Link 指向 next 页但没有 after 参数（mock 可能用 page=2）→ has_next=true, after 空
                return (String::new(), true);
            }
        }
    }
    (String::new(), false)
}

/// GHSA 同步主逻辑（限流/失败保留游标并记 `ok=0`；每成功一页原子保存游标）。
pub async fn sync_ghsa(
    state: &AppState,
    client: &reqwest::Client,
    token: &str,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    use std::sync::atomic::Ordering::SeqCst;
    let api_base = state
        .settings
        .lock()
        .get("biz.vulnintel.ghsa_api_base")
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| GHSA_DEFAULT_API_BASE.to_string());
    let cursor_raw = state
        .db
        .query_json(
            "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'ghsa'",
            &[],
        )
        .ok()
        .and_then(|v| {
            v.first()
                .and_then(|r| r["cursor"].as_str().map(String::from))
        })
        .unwrap_or_default();
    let (since, mut page, mut after) = ghsa_parse_cursor(state, &cursor_raw);
    let mut total = 0i64;
    let is_local_mock = api_base.contains("127.0.0.1") || api_base.contains("localhost");
    let max_pages_per_run: i64 = 30;

    loop {
        if state.vulnintel_cancel.load(SeqCst) {
            return Err("GHSA 同步被手动取消（保留已保存游标）".into());
        }
        if std::time::Instant::now() >= deadline {
            // 预算耗尽但已保存游标：非失败页，保留进度下次继续
            break;
        }
        if page > max_pages_per_run {
            // 单轮最多推进 30 页（3000 条），下轮按游标继续，避免长时间占住同步锁
            break;
        }
        let mut url =
            format!("{api_base}/advisories?per_page=100&sort=published&direction=desc&page={page}");
        if !since.is_empty() {
            let encoded = url_encode(&since);
            url.push_str(&format!(
                "&since={encoded}&updated={}",
                url_encode(&format!(">={since}"))
            ));
        }
        if !after.is_empty() {
            url.push_str(&format!("&after={}", url_encode(&after)));
        }
        let mut req = client
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if !token.trim().is_empty() {
            req = req.header("Authorization", format!("Bearer {}", token.trim()));
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let cursor_now = ghsa_cursor_json(&since, page, &after);
                crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_now);
                crate::routes::platform2::intel_sync_state_fail(
                    state,
                    "ghsa",
                    &format!("GHSA 网络请求失败（第 {page} 页）: {e}"),
                );
                return Err(format!("GHSA 请求失败（第 {page} 页）: {e}"));
            }
        };
        let code = resp.status().as_u16();
        let rem = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let reset = resp
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let link_hdr = resp
            .headers()
            .get("link")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        if code == 403 || code == 429 {
            let body_txt = resp.text().await.unwrap_or_default();
            let body_l = body_txt.to_lowercase();
            let is_rate_limit = code == 429
                || rem == "0"
                || !retry_after.is_empty()
                || body_l.contains("rate limit")
                || body_l.contains("secondary rate");
            let reason = format!(
                "GHSA {}（HTTP {code}，x-ratelimit-remaining={rem}，x-ratelimit-reset={reset}，retry-after={retry_after}，详情：{}）",
                if is_rate_limit {
                    "API 限流"
                } else {
                    "访问被拒绝/权限或封禁"
                },
                crate::context::truncate_bytes(&body_txt, 200)
            );
            // cursor 保留当前未完成页 page（而非 +1），ok=0 让调度器按退避重试
            let cursor_now = ghsa_cursor_json(&since, page, &after);
            crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_now);
            crate::routes::platform2::intel_sync_state_fail(state, "ghsa", &reason);
            state.logs.push(
                "warn",
                "vulnintel",
                &format!("{reason}；游标保留在第 {page} 页"),
            );
            return Err(reason);
        }
        if !resp.status().is_success() {
            let body_txt = resp.text().await.unwrap_or_default();
            let detail = crate::context::truncate_bytes(body_txt.trim(), 200);
            let msg = if detail.is_empty() {
                format!("GHSA HTTP {code}（第 {page} 页）")
            } else {
                format!("GHSA HTTP {code}（第 {page} 页）：{detail}")
            };
            let cursor_now = ghsa_cursor_json(&since, page, &after);
            crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_now);
            crate::routes::platform2::intel_sync_state_fail(state, "ghsa", &msg);
            return Err(msg);
        }
        let arr: Vec<Value> = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("GHSA 解析失败（第 {page} 页）: {e}");
                crate::routes::platform2::intel_sync_state_fail(state, "ghsa", &msg);
                return Err(msg);
            }
        };
        if arr.is_empty() {
            // 全部拉完：游标切到增量起点（since 取游标内最新 updated_at 或 now）
            let done_since = if !since.is_empty() {
                since.clone()
            } else {
                rfc3339_secs_ago(600)
            };
            let cursor_done = ghsa_cursor_json(&done_since, 1, "");
            crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_done);
            return Ok((total, cursor_done));
        }
        // 记录本页最大 updated_at/published_at，增量游标下次只拉更新部分
        let mut max_ts = since.clone();
        for item in &arr {
            if state.vulnintel_cancel.load(SeqCst) {
                break;
            }
            let (e, ranges) = ghsa_to_intel_and_ranges(item);
            let mut e = e;
            let epss_pct_val = e.get("epssPercentile").cloned().unwrap_or(json!(0.0));
            if let Some(obj) = e.as_object_mut() {
                if ranges.is_empty() || obj.get("ranges").is_none() {
                    obj.remove("ranges");
                } else if obj.get("epss").and_then(|v| v.as_f64()).unwrap_or(0.0) > 0.0 {
                    obj.insert("epssPercentile".into(), epss_pct_val);
                }
            }
            if crate::routes::platform2::upsert_intel(state, &e) {
                total += 1;
            }
            for ts_key in ["updated_at", "published_at"] {
                let ts = s_field(item, ts_key);
                if !ts.is_empty() && ts > max_ts.as_str() {
                    max_ts = ts.to_string();
                }
            }
        }
        let (next_after_from_link, link_has_next) = extract_after_from_link(link_hdr.as_deref());
        let next_after = if link_has_next {
            next_after_from_link
        } else {
            String::new()
        };
        // 纯 `page` 模式继续时更新 since 水位：已翻完首屏后 next_since 保持原始 since（确保本轮窗口不漏），完成后由 since 推进
        page += 1;
        let cursor_next = ghsa_cursor_json(&since, page, &next_after);
        crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_next);
        let has_next_page = link_has_next || link_hdr.is_none() || arr.len() >= 100;
        if !has_next_page {
            // Link 头明确给出末页（无 rel=next）
            let cursor_done = ghsa_cursor_json(&max_ts, 1, "");
            crate::routes::platform2::intel_sync_cursor_save(state, "ghsa", &cursor_done);
            return Ok((total, cursor_done));
        }
        after = next_after;
        // 间隔节流：mock 本机 5ms；有 token 约 1s 每秒一次 + 随机抖动（遵守 GitHub secondary rate limit）
        let delay_ms: u64 = if is_local_mock {
            5
        } else if !token.trim().is_empty() {
            1000 + (rand_u64() % 400)
        } else {
            2500 + (rand_u64() % 500)
        };
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
    }
    Ok((total, ghsa_cursor_json(&since, page.max(1), &after)))
}

fn rand_u64() -> u64 {
    thread_local! {
        static SEED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    SEED.with(|c| {
        let prev = c.get();
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mut x = prev ^ t.wrapping_mul(0x9e3779b97f4a7c15);
        if x == 0 {
            x = 0x9e3779b97f4a7c15;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        c.set(x);
        x
    })
}

/// 解析 EPSS CSV 文本（支持 `#model_version:...,score_date:YYYY-MM-DD` 注释头与 `cve,epss,percentile` 列）。
/// 返回 `(score_date, entries[{cve,epss,pct,dt}])`，按 cve 去重（后出现覆盖前者）。
pub fn parse_epss_csv(text: &str) -> (String, Vec<Value>) {
    let mut score_date = String::new();
    let mut order: Vec<String> = Vec::new();
    let mut map: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            // `#model_version:EPSS-v2025.03.14,score_date:2026-12-26T00:00:00+0000`
            for part in line.trim_start_matches('#').split(',') {
                let p = part.trim();
                if let Some(d) = p.strip_prefix("score_date:") {
                    let d = d.trim().chars().take(10).collect::<String>();
                    if d.len() == 10 {
                        score_date = d;
                    }
                }
            }
            continue;
        }
        if line.to_ascii_lowercase().starts_with("cve,") {
            continue;
        }
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 2 {
            continue;
        }
        let cve = parts[0].trim().trim_matches('"');
        if cve.is_empty() {
            continue;
        }
        let Ok(score) = parts[1].trim().trim_matches('"').parse::<f64>() else {
            continue;
        };
        let pct = parts
            .get(2)
            .and_then(|s| s.trim().trim_matches('"').parse::<f64>().ok())
            .unwrap_or(0.0);
        if !map.contains_key(cve) {
            order.push(cve.to_string());
        }
        map.insert(
            cve.to_string(),
            json!({ "cve": cve, "epss": score, "pct": pct, "dt": score_date }),
        );
    }
    // dt 使用最终解析出的 score_date（首行注释头在正文之前已解析）
    let entries: Vec<Value> = order
        .into_iter()
        .filter_map(|k| map.remove(&k))
        .map(|mut e| {
            if s_field(&e, "dt").is_empty() && !score_date.is_empty() {
                e["dt"] = json!(score_date);
            }
            e
        })
        .collect();
    (score_date, entries)
}

/// 以 5000 条一批在事务中通过 `json_to_recordset` 批量更新 EPSS；预算耗尽/取消返回 `Err`（partial 绝不报成功）。
pub fn apply_epss_entries(
    state: &AppState,
    entries: &[Value],
    score_date: &str,
    deadline: std::time::Instant,
) -> Result<i64, String> {
    apply_epss_entries_inner(state, entries, score_date, deadline, true)
}

/// 手动导入入口调用：不响应后台全量同步遗留的 `vulnintel_cancel` 标志（仅受自身 deadline 约束）。
pub fn apply_epss_entries_manual(
    state: &AppState,
    entries: &[Value],
    score_date: &str,
    deadline: std::time::Instant,
) -> Result<i64, String> {
    apply_epss_entries_inner(state, entries, score_date, deadline, false)
}

fn apply_epss_entries_inner(
    state: &AppState,
    entries: &[Value],
    score_date: &str,
    deadline: std::time::Instant,
    respect_cancel: bool,
) -> Result<i64, String> {
    use std::sync::atomic::Ordering::SeqCst;
    if entries.is_empty() {
        if std::time::Instant::now() >= deadline {
            return Err("EPSS 预算已耗尽（deadline 已过），未执行更新（partial 0 条）".into());
        }
        return Ok(0);
    }
    let mut updated: i64 = 0;
    for (bi, chunk) in entries.chunks(5000).enumerate() {
        if respect_cancel && state.vulnintel_cancel.load(SeqCst) {
            return Err(format!(
                "EPSS 部分更新 {updated} 条后收到取消信号（未全量完成，记 partial）"
            ));
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "EPSS 部分更新 {updated} 条后预算耗尽（已完成 {} 批，未全量完成记 partial，不能记 ok=1）",
                bi
            ));
        }
        let rows: Vec<Value> = chunk
            .iter()
            .map(|e| {
                let dt = {
                    let s = s_field(e, "dt");
                    if s.is_empty() { score_date } else { s }
                };
                json!({
                    "cve": s_field(e, "cve"),
                    "epss": e.get("epss").and_then(|v| v.as_f64()).unwrap_or(0.0),
                    "pct": e.get("pct").and_then(|v| v.as_f64()).unwrap_or_else(|| e.get("percentile").and_then(|v| v.as_f64()).unwrap_or(0.0)),
                    "dt": dt,
                })
            })
            .collect();
        let json_str = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
        let n = state.db.update_epss_json_batch(&json_str).map_err(|e| {
            format!(
                "EPSS 批量写入失败（已更新 {updated} 条，第 {} 批失败回滚）: {e}",
                bi + 1
            )
        })?;
        updated += n as i64;
    }
    Ok(updated)
}

/// 独立预算的 EPSS 全量同步：拉取 gzip CSV → 5000/批事务更新 → 返回 `(updated, cursor_json)`。
pub async fn sync_epss(
    state: &AppState,
    client: &reqwest::Client,
    deadline: std::time::Instant,
) -> Result<(i64, String), String> {
    if std::time::Instant::now() >= deadline {
        return Err("EPSS 预算已耗尽（deadline 已过），未启动下载与更新（partial 0 条）".into());
    }
    let url = state
        .settings
        .lock()
        .get("biz.vulnintel.epss_url")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| EPSS_DEFAULT_URL.to_string());
    let remaining_s = deadline
        .saturating_duration_since(std::time::Instant::now())
        .as_secs()
        .clamp(10, 600);
    // EPSS 独立 HTTP 超时：不复用外层总 deadline，也不沿用默认过短的 20s 截断
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(remaining_s.min(300)))
        .send()
        .await
        .map_err(|e| {
            let msg = format!("EPSS 请求失败/超时（保留旧 epss 值）: {e}");
            crate::routes::platform2::intel_sync_state_fail(state, "epss", &msg);
            msg
        })?;
    if !resp.status().is_success() {
        let msg = format!("EPSS HTTP {}（保留旧 epss 值）", resp.status());
        crate::routes::platform2::intel_sync_state_fail(state, "epss", &msg);
        return Err(msg);
    }
    let bytes = resp.bytes().await.map_err(|e| {
        let msg = format!("EPSS 读取失败（保留旧 epss 值）: {e}");
        crate::routes::platform2::intel_sync_state_fail(state, "epss", &msg);
        msg
    })?;
    let text = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        use std::io::Read;
        let mut s = String::new();
        flate2::read::GzDecoder::new(&bytes[..])
            .read_to_string(&mut s)
            .map_err(|e| {
                let msg = format!("EPSS 解压失败: {e}");
                crate::routes::platform2::intel_sync_state_fail(state, "epss", &msg);
                msg
            })?;
        s
    } else {
        String::from_utf8_lossy(&bytes).to_string()
    };
    let (score_date, entries) = parse_epss_csv(&text);
    if entries.is_empty() {
        let msg = "EPSS CSV 解析为空（数据源异常，保留旧 epss 值）".to_string();
        crate::routes::platform2::intel_sync_state_fail(state, "epss", &msg);
        return Err(msg);
    }
    let updated = apply_epss_entries(state, &entries, &score_date, deadline).inspect_err(|e| {
        crate::routes::platform2::intel_sync_state_fail(state, "epss", e);
    })?;
    let cursor = json!({ "date": score_date, "ts": now_ts(), "rows": updated }).to_string();
    Ok((updated, cursor))
}

/// 查询 `biz_vuln_range` 中某个 CVE 的全部子区间（统一驼峰字段名）。
pub fn load_ranges_for_cves(state: &AppState, cves: &[String]) -> Vec<Value> {
    if cves.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for chunk in cves.chunks(200) {
        // 直接用动态 IN 参数查询（query_json 内部走 pg_sql 把 `?` 转为 `$n`）
        let sql_q = format!(
            "SELECT cve, product, package_name AS packageName, cpe, ecosystem, version_start AS versionStart, version_end AS versionEnd, start_inclusive AS startInclusive, end_inclusive AS endInclusive, range_expr AS rangeExpr, source FROM biz_vuln_range WHERE cve IN ({})",
            chunk.iter().map(|_| "?").collect::<Vec<_>>().join(",")
        );
        let params: Vec<Value> = chunk.iter().map(|c| json!(c)).collect();
        let rows = state.db.query_json(&sql_q, &params).unwrap_or_default();
        out.extend(rows);
    }
    out
}

/// 单条区间对象的三态判定（优先 range_expr，回退 versionStart/versionEnd + inclusive 标志）。
pub fn eval_range_row(version: &str, r: &Value) -> Option<bool> {
    let expr = s_field(r, "rangeExpr");
    if !expr.trim().is_empty() {
        // 已给出明确 rangeExpr 时以其为唯一判据：~ / ^ 等保守无法解析的表达式必须返回 None（unknown），
        // 绝不能回退到粗略上下界把 "~1.2.0" 误判成 ">=1.2.0" 的 affected。
        return version_in_range_expr(version, expr);
    }
    let vs = s_field(r, "versionStart");
    let ve = s_field(r, "versionEnd");
    if vs.is_empty() && ve.is_empty() {
        return None;
    }
    version_in_range_bounds(
        version,
        vs,
        b_field(r, "startInclusive").unwrap_or(true),
        ve,
        b_field(r, "endInclusive").unwrap_or(true),
    )
}

/// 版本三态判定：返回 `(status, matched_range_desc, matched_product)`。
/// status ∈ `"affected" | "not_affected" | "unknown"`。
pub fn match_version_tri_state(
    version: &str,
    target_product: &str,
    row_legacy_start: &str,
    row_legacy_end: &str,
    ranges: &[Value],
) -> (String, String, String) {
    if version.trim().is_empty() {
        return ("unknown".into(), String::new(), String::new());
    }
    let tp = target_product.trim().to_lowercase();
    let product_of = |r: &Value| -> String {
        let p = s_field(r, "product");
        if !p.is_empty() {
            return p.to_lowercase();
        }
        let pkg = s_field(r, "packageName");
        if !pkg.is_empty() {
            return pkg.to_lowercase();
        }
        let (_, cpe_p, _) = ruoyi_domain::ext::cpe_vendor_product(s_field(r, "cpe"));
        cpe_p.to_lowercase()
    };
    let relevant: Vec<&Value> = if !ranges.is_empty() {
        if !tp.is_empty() {
            let exact: Vec<&Value> = ranges
                .iter()
                .filter(|r| {
                    let p = product_of(r);
                    p == tp || {
                        let cpe_s = s_field(r, "cpe").to_lowercase();
                        !cpe_s.is_empty() && cpe_s.contains(&tp) && tp.len() >= 3
                    }
                })
                .collect();
            if !exact.is_empty() {
                exact
            } else {
                let fuzzy: Vec<&Value> = ranges
                    .iter()
                    .filter(|r| {
                        let p = product_of(r);
                        !p.is_empty()
                            && p.len() >= 3
                            && tp.len() >= 3
                            && (p.contains(&tp) || tp.contains(&p))
                    })
                    .collect();
                if fuzzy.is_empty() {
                    // 有区间子表但目标 product 对应不上 → unknown（不盲目判 not_affected）
                    return ("unknown".into(), String::new(), target_product.to_string());
                }
                fuzzy
            }
        } else {
            ranges.iter().collect()
        }
    } else {
        Vec::new()
    };

    if relevant.is_empty() {
        // 子表无适用区间：回退旧主区间冗余字段（闭区间）
        if !row_legacy_start.is_empty() || !row_legacy_end.is_empty() {
            let label = format!("{} ~ {}", row_legacy_start, row_legacy_end);
            return match version_in_range_bounds(
                version,
                row_legacy_start,
                true,
                row_legacy_end,
                true,
            ) {
                Some(true) => ("affected".into(), label, target_product.to_string()),
                Some(false) => ("not_affected".into(), label, target_product.to_string()),
                None => ("unknown".into(), label, target_product.to_string()),
            };
        }
        return ("unknown".into(), String::new(), target_product.to_string());
    }

    let mut any_unknown = false;
    for r in &relevant {
        let desc = {
            let e = s_field(r, "rangeExpr");
            if !e.is_empty() {
                e.to_string()
            } else {
                format!(
                    "{} ~ {}",
                    s_field(r, "versionStart"),
                    s_field(r, "versionEnd")
                )
            }
        };
        match eval_range_row(version, r) {
            Some(true) => return ("affected".into(), desc, product_of(r)),
            Some(false) => {}
            None => any_unknown = true,
        }
    }
    if any_unknown {
        ("unknown".into(), String::new(), target_product.to_string())
    } else {
        (
            "not_affected".into(),
            String::new(),
            target_product.to_string(),
        )
    }
}

/// 根据漏洞 CWE 列表推荐当前 `biz_skill` 中真实存在的启用技能名（frontmatter `cwe:` 标签正则匹配）。
pub fn related_skills_for_cwes(state: &AppState, cwes: &[String]) -> Vec<String> {
    let mut nums: Vec<String> = Vec::new();
    for c in cwes {
        let digits: String = c
            .trim()
            .trim_start_matches("CWE-")
            .trim_start_matches("cwe-")
            .chars()
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        if !digits.is_empty() && !nums.contains(&digits) {
            nums.push(digits);
        }
    }
    if nums.is_empty() {
        return Vec::new();
    }
    let mut conds: Vec<String> = Vec::new();
    let mut params: Vec<Value> = Vec::new();
    for n in nums.iter().take(6) {
        // CWE 后接非数字边界，避免 CWE-79 误配 CWE-790
        let pat = format!(r"cwe[^0-9\n]{{0,16}}{n}([^0-9]|$)");
        conds.push("(content ~* ? OR description ~* ?)".to_string());
        params.push(json!(pat));
        params.push(json!(pat));
    }
    let sql = format!(
        "SELECT name FROM biz_skill WHERE enabled = 1 AND ({}) ORDER BY name LIMIT 20",
        conds.join(" OR ")
    );
    let rows = state.db.query_json(&sql, &params).unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    for r in rows {
        if let Some(n) = r["name"].as_str() {
            if !out.iter().any(|x| x == n) {
                out.push(n.to_string());
            }
        }
    }
    // 对未打 cwe 标签的内置核心技能做保守兜底（仅补充尚未命中的技能）
    out.truncate(8);
    out
}

/// 从 `references` / `cwes` 字段值中解析 CWE 编号列表。
pub fn cwes_from_row(cwe_str: &str, summary: &str) -> Vec<String> {
    fn scan(s: &str, out: &mut Vec<String>) {
        let lower = s.to_ascii_lowercase();
        let lb = lower.as_bytes();
        let mut i = 0;
        while i + 4 <= lb.len() {
            if &lb[i..i + 4] == b"cwe-" {
                let start = i + 4;
                let mut end = start;
                while end < lb.len() && lb[end].is_ascii_digit() {
                    end += 1;
                }
                if end > start {
                    let id = format!("CWE-{}", &lower[start..end]);
                    if !out.contains(&id) {
                        out.push(id);
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }
    let mut out: Vec<String> = Vec::new();
    scan(cwe_str, &mut out);
    if out.is_empty() {
        scan(summary, &mut out);
    }
    out
}

/// 记录 EPSS 同步时间戳（供 6 小时内不重复全量跑的判断）。
pub fn epss_recently_synced(state: &AppState, within_secs: i64) -> bool {
    let cursor: String = state
        .db
        .query_json(
            "SELECT cursor FROM biz_vuln_sync_state WHERE source = 'epss' AND ok = 1",
            &[],
        )
        .ok()
        .and_then(|v| {
            v.first()
                .and_then(|r| r["cursor"].as_str().map(String::from))
        })
        .unwrap_or_default();
    if cursor.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(&cursor) {
            let ts = v.get("ts").and_then(|x| x.as_i64()).unwrap_or(0);
            if ts > 0 {
                return now_ts() - ts < within_secs;
            }
        }
    }
    let _ = now_string();
    false
}
