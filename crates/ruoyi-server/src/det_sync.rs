//! AAD 规则与 IOC 手动在线同步（默认绝不自动启动，CI/测试零外网副作用）。
//!
//! 安全设计：
//! - URL 由服务端固定拼装为 `https://codeload.github.com/ThreatDefence/agentic-attack-detections/tar.gz/refs/heads/{branch}`，
//!   `branch` 仅允许 `[A-Za-z0-9._/-]` 且拒绝 `..` 与前导 `/`，不接受任意 host 参数，从源头消除 SSRF；
//! - 重定向最多 3 跳且逐跳要求 `https` 且 host 属于 GitHub 官方分发域白名单；
//! - 下载压缩体上限 64MB，流式分块累加超限立即中止；解压纯 Rust `flate2` gzip + 手写 ustar/PAX/GNU 长名 tar 读取，
//!   白名单目录（`iocs/indicators.csv`、`tools/build_feeds.py`、`*sigma*.yml/yaml`、`*.rules`、`*.yar`、`exposure/nuclei/*`），
//!   单文件与总解压字节上限、最大文件数上限、路径拒绝 `..`/绝对路径；
//! - **预检门禁（preflight）**：解析出的总规则数与 Sigma 数达不到下限（如在线包结构变更或 YAML 子集大量不兼容）时，
//!   直接报错退出，**绝不修改数据库现有资产**；仅当预检通过后调用 `import_custom_bundle` 幂等 upsert；
//! - 支持随时 `request_stop()` 协作式停止，停止时同样不写半成品库。

use flate2::read::GzDecoder;
use parking_lot::Mutex;
use ruoyi_domain::det_engine;
use ruoyi_store::Db;
use ruoyi_store::det as store;
use serde_json::{Value, json};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

struct SyncShared {
    running: AtomicBool,
    stop: AtomicBool,
    status: Mutex<Value>,
}

fn shared() -> &'static Arc<SyncShared> {
    static S: OnceLock<Arc<SyncShared>> = OnceLock::new();
    S.get_or_init(|| {
        Arc::new(SyncShared {
            running: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            status: Mutex::new(json!({
                "running": false, "lastState": "never_started", "progress": "", "updatedAt": "",
            })),
        })
    })
}

fn set_status(patch: Value) {
    let mut st = shared().status.lock();
    if let Some(obj) = st.as_object_mut() {
        if let Some(p) = patch.as_object() {
            for (k, v) in p {
                obj.insert(k.clone(), v.clone());
            }
        }
        obj.insert("updatedAt".into(), json!(ruoyi_core::time::now_string()));
        obj.insert(
            "running".into(),
            json!(shared().running.load(Ordering::Relaxed)),
        );
    }
}

pub fn sync_status() -> Value {
    shared().status.lock().clone()
}

pub fn request_stop() -> Value {
    if shared().running.load(Ordering::Relaxed) {
        shared().stop.store(true, Ordering::Relaxed);
        set_status(json!({"progress": "已请求停止，当前步骤完成后安全中止（不写半成品数据）"}));
    }
    sync_status()
}

pub fn validate_branch(branch: &str) -> Result<String, String> {
    let b = branch.trim();
    if b.is_empty() {
        return Ok("main".to_string());
    }
    if b.len() > 64
        || b.starts_with('/')
        || b.contains("..")
        || !b
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
    {
        return Err(format!(
            "非法分支名 '{b}'（仅允许字母数字与 . _ - /，且不得含 ..）"
        ));
    }
    Ok(b.to_string())
}

pub fn start_sync(state: crate::state::AppState, args: &Value) -> Result<Value, String> {
    if shared().running.load(Ordering::Relaxed) {
        return Err("已有 AAD 同步任务正在运行".into());
    }
    let branch = validate_branch(
        args.get("branch")
            .and_then(|v| v.as_str())
            .unwrap_or("main"),
    )?;
    shared().running.store(true, Ordering::Relaxed);
    shared().stop.store(false, Ordering::Relaxed);
    set_status(
        json!({"lastState": "running", "branch": branch.as_str(), "progress": "准备下载 GitHub tarball"}),
    );

    let sh = shared().clone();
    let branch_for_task = branch.clone();
    tokio::spawn(async move {
        let res = run_online_sync(&state.db, &branch_for_task, &sh.stop).await;
        sh.running.store(false, Ordering::Relaxed);
        match res {
            Ok(summary) => set_status(json!({
                "lastState": "success",
                "progress": format!("同步完成：规则/IOC 已更新"),
                "summary": summary,
            })),
            Err(e) if e.contains("cancelled_by_operator") => set_status(json!({
                "lastState": "stopped",
                "progress": "已被操作者停止，数据库保留原有资产未写半成品",
            })),
            Err(e) => set_status(json!({
                "lastState": "failed",
                "progress": format!("同步失败（数据库保留原有资产）：{e}"),
                "error": e,
            })),
        }
    });

    Ok(json!({"started": true, "branch": branch}))
}

fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 3 {
            return attempt.error("too many redirects (max 3)");
        }
        let u = attempt.url();
        if u.scheme() != "https" {
            return attempt.error("redirect to non-https blocked");
        }
        let host = u.host_str().unwrap_or("").to_ascii_lowercase();
        let ok = matches!(
            host.as_str(),
            "codeload.github.com"
                | "github.com"
                | "objects.githubusercontent.com"
                | "release-assets.githubusercontent.com"
        );
        if ok {
            attempt.follow()
        } else {
            attempt.error(format!("redirect to non-whitelisted host blocked: {host}"))
        }
    })
}

async fn download_tarball(branch: &str, stop: &AtomicBool) -> Result<Vec<u8>, String> {
    let url = format!(
        "https://codeload.github.com/ThreatDefence/agentic-attack-detections/tar.gz/refs/heads/{branch}"
    );
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .redirect(redirect_policy())
        .user_agent(ruoyi_domain::opsec_audit::IPHONE_SAFARI_UA)
        .build()
        .map_err(|e| format!("http client build: {e}"))?;
    let mut resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub tarball 返回 HTTP {}", resp.status()));
    }
    let mut buf: Vec<u8> = Vec::with_capacity(24 * 1024 * 1024);
    const MAX_DL: usize = 64 * 1024 * 1024;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("stream read error: {e}"))?
    {
        if stop.load(Ordering::Relaxed) {
            return Err("cancelled_by_operator".into());
        }
        if buf.len() + chunk.len() > MAX_DL {
            return Err("压缩包超过 64MB 安全上限，中止".into());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn run_online_sync(db: &Db, branch: &str, stop: &AtomicBool) -> Result<Value, String> {
    set_status(json!({"progress": format!("正在从 GitHub 下载 {branch} tarball（上限 64MB）")}));
    let gz_bytes = download_tarball(branch, stop).await?;

    set_status(json!({"progress": "下载完成，正在纯 Rust 流式解压并解析规则/IOC"}));
    let entries = parse_tar_gz(&gz_bytes)?;
    let bundle = extract_bundle_from_tar_entries(&entries)?;

    if stop.load(Ordering::Relaxed) {
        return Err("cancelled_by_operator".into());
    }

    // Preflight 门禁：防止解析失败或上游目录大改时把空库/残次库写进去
    let rules_n = bundle["rules"].as_array().map(|a| a.len()).unwrap_or(0);
    let iocs_n = bundle["iocs"].as_array().map(|a| a.len()).unwrap_or(0);
    let sigma_n = bundle["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| r["format"].as_str().unwrap_or("").starts_with("sigma"))
        .count();
    if rules_n < 1000 || iocs_n < 800 || sigma_n < 200 {
        return Err(format!(
            "预检门禁拦截：解析结果规则 {rules_n}（Sigma {sigma_n}）/ IOC {iocs_n} 低于安全下限（rules>=1000, iocs>=800, sigma>=200），疑似上游结构变化或 YAML 子集不兼容。数据库未做任何修改。详情: {}",
            bundle["parseErrors"]
        ));
    }

    set_status(
        json!({"progress": format!("预检通过（规则 {rules_n}，其中 Sigma {sigma_n}；IOC {iocs_n}），正在幂等入库")}),
    );
    let imported = store::import_custom_bundle(db, &bundle).map_err(|e| e.to_string())?;
    Ok(json!({
        "branch": branch,
        "parsedRules": rules_n,
        "parsedSigma": sigma_n,
        "parsedIocs": iocs_n,
        "skippedYamlCount": bundle["skippedYamlCount"],
        "importResult": imported,
        "note": "在线同步的 Sigma YAML 由零依赖子集解析器读取，少量语法超子集的文件在 skippedYamlCount 中如实报告，绝不伪造解析成功。",
    }))
}

// ---------------- 纯 Rust tar.gz 解析与白名单提取 ----------------

fn octal_field(b: &[u8]) -> u64 {
    // tar 数值字段以第一个 NUL 或空格结尾，之后全为填充字节
    let end = b
        .iter()
        .position(|c| *c == 0 || *c == b' ')
        .unwrap_or(b.len());
    let s: String = b[..end]
        .iter()
        .map(|c| *c as char)
        .filter(|c| c.is_ascii_digit())
        .collect();
    u64::from_str_radix(s.trim(), 8).unwrap_or(0)
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).to_string()
}

/// 解析 tar.gz 为内存条目（白名单路径前缀过滤 + 严格大小/数量上限 + 防路径穿越）。
pub fn parse_tar_gz(gz: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut raw = Vec::new();
    GzDecoder::new(gz)
        .take(512 * 1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| format!("gzip 解压失败: {e}"))?;
    parse_tar_bytes(&raw)
}

fn wanted_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.contains("..") || path.contains('\\') {
        return false;
    }
    let parts: Vec<&str> = path.split('/').collect();
    // GitHub codeload tarball 第一级是 `<repo>-<branch>/`
    if parts.len() < 2 {
        return false;
    }
    let rel = parts[1..].join("/");
    if rel == "iocs/indicators.csv" || rel == "tools/build_feeds.py" {
        return true;
    }
    if rel.starts_with("retired/") || rel.starts_with("generated/") {
        return false;
    }
    if rel.starts_with("exposure/nuclei/") && (rel.ends_with(".yaml") || rel.ends_with(".yml")) {
        return true;
    }
    let is_sigma_dir = (rel.starts_with("frameworks/") && rel.contains("/sigma/"))
        || rel.starts_with("behaviors/sigma/")
        || rel.starts_with("general/sigma/");
    if is_sigma_dir && (rel.ends_with(".yml") || rel.ends_with(".yaml")) {
        return true;
    }
    if rel.ends_with(".rules") && (rel.starts_with("frameworks/") || rel.starts_with("behaviors/"))
    {
        return true;
    }
    if rel.ends_with(".yar") && (rel.starts_with("frameworks/") || rel.starts_with("behaviors/")) {
        return true;
    }
    false
}

pub fn parse_tar_bytes(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pos = 0usize;
    let mut long_name: Option<String> = None;
    let mut pax_path: Option<String> = None;
    let mut total_bytes = 0usize;
    let mut visited_files = 0usize;

    while pos + 512 <= raw.len() {
        let hdr = &raw[pos..pos + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let typeflag = hdr[156];
        let size = octal_field(&hdr[124..136]) as usize;
        if size > 64 * 1024 * 1024 {
            return Err("tar 单条目超过 64MB 上限，疑似损坏包".into());
        }
        let data_start = pos + 512;
        if data_start + size > raw.len() {
            return Err("tar 条目数据越界".into());
        }
        let data = &raw[data_start..data_start + size];
        pos = data_start + size.div_ceil(512) * 512;

        if typeflag == b'L' {
            let name = String::from_utf8_lossy(data)
                .trim_matches('\0')
                .trim()
                .to_string();
            long_name = Some(name);
            continue;
        }
        if typeflag == b'x' || typeflag == b'g' {
            if typeflag == b'x' {
                let txt = String::from_utf8_lossy(data);
                for rec in txt.split('\n') {
                    if let Some((_, kv)) = rec.split_once(' ') {
                        if let Some(p) = kv.strip_prefix("path=") {
                            pax_path = Some(p.trim_end_matches('\0').to_string());
                        }
                    }
                }
            }
            continue;
        }

        visited_files += 1;
        if visited_files > 100_000 {
            return Err("tar 条目数超过 100,000 安全上限".into());
        }
        if typeflag != b'0' && typeflag != b'\0' {
            continue;
        }
        let name = if let Some(n) = pax_path.take().or_else(|| long_name.take()) {
            n
        } else {
            let base = cstr(&hdr[0..100]);
            let prefix = cstr(&hdr[345..500]);
            if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            }
        };
        if !wanted_path(&name) {
            continue;
        }
        total_bytes += size;
        if total_bytes > 512 * 1024 * 1024 || out.len() > 20_000 {
            return Err("tar 白名单解压总量超过 512MB / 20,000 文件上限".into());
        }
        out.push((name, data.to_vec()));
    }
    Ok(out)
}

// ---------------- CSV / 内容解析为 bundle ----------------

/// RFC4180 子集 CSV 解析（支持引号包裹与双引号转义、逗号/换行）。
pub fn parse_csv_text(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_q = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if in_q {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_q = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => in_q = true,
            ',' => {
                row.push(std::mem::take(&mut field));
            }
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|s| !s.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|s| !s.is_empty()) {
            rows.push(row);
        }
    }
    rows
}

fn rel_path_of(full: &str) -> &str {
    full.split_once('/').map(|(_, r)| r).unwrap_or(full)
}

fn sha(s: &str) -> String {
    ruoyi_core::crypto::sha256_hex(s.as_bytes())
}

fn split_yara_rules_text(text: &str) -> Vec<(String, String)> {
    // 简易状态机按 `rule <ident>` 平衡花括号切分（忽略注释中的规则名与字符串内的括号）
    let clean = strip_comments_yara(text);
    let mut out = Vec::new();
    // strip_comments_yara 将注释逐字节替换为空格（换行除外），保持 clean 与原文字节长度及偏移严格一致
    let bytes = clean.as_bytes();
    let orig = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 4 <= bytes.len()
            && &bytes[i..i + 4] == b"rule"
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')
        {
            let mut j = i + 4;
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            let nstart = j;
            while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j == nstart {
                i += 4;
                continue;
            }
            let name: String = clean[nstart..j].to_string();
            let mut k = j;
            while k < bytes.len() && bytes[k] != b'{' {
                k += 1;
            }
            if k >= bytes.len() {
                break;
            }
            let mut depth = 0usize;
            let mut in_s = false;
            let mut esc = false;
            let mut end_pos = None;
            while k < bytes.len() {
                let b = bytes[k];
                if in_s {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_s = false;
                    }
                } else if b == b'"' {
                    in_s = true;
                } else if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_pos = Some(k + 1);
                        break;
                    }
                }
                k += 1;
            }
            if let Some(e) = end_pos {
                let start_byte = i;
                let raw_block = String::from_utf8_lossy(&orig[start_byte..e]).to_string();
                out.push((name, raw_block));
                i = e;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn strip_comments_yara(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let mut in_s = false;
    let mut esc = false;
    while i < b.len() {
        if in_s {
            if esc {
                esc = false;
            } else if b[i] == b'\\' {
                esc = true;
            } else if b[i] == b'"' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if b[i] == b'"' {
            in_s = true;
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < b.len() && !(b[j] == b'*' && b[j + 1] == b'/') {
                j += 1;
            }
            let end = (j + 2).min(b.len());
            for byte in &mut out[i..end] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
            i = end;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'/' {
            let mut j = i + 2;
            while j < b.len() && b[j] != b'\n' {
                j += 1;
            }
            for byte in &mut out[i..j] {
                *byte = b' ';
            }
            i = j;
            continue;
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 从解压出的白名单 tar 条目构建 `import_custom_bundle` 可用的 bundle（纯函数、可单测）。
pub fn extract_bundle_from_tar_entries(entries: &[(String, Vec<u8>)]) -> Result<Value, String> {
    let mut rules: Vec<Value> = Vec::new();
    let mut iocs: Vec<Value> = Vec::new();
    let mut skipped_yaml_count = 0usize;
    let mut parse_errors: Vec<String> = Vec::new();
    let mut service_hosts: std::collections::BTreeSet<String> = Default::default();

    for (path, bytes) in entries {
        let rel = rel_path_of(path);
        if rel == "tools/build_feeds.py" {
            let txt = String::from_utf8_lossy(bytes);
            if let Some(p) = txt.find("SERVICE_HOSTS") {
                let tail = &txt[p..txt.len().min(p + 3000)];
                if let (Some(a), Some(b)) = (tail.find('{'), tail.find('}')) {
                    let inner = &tail[a + 1..b];
                    for m in inner.split('"').skip(1).step_by(2) {
                        if m.contains('.') {
                            service_hosts.insert(m.to_string());
                        }
                    }
                }
            }
        }
    }

    for (path, bytes) in entries {
        let rel = rel_path_of(path);
        let text = String::from_utf8_lossy(bytes).to_string();
        if rel == "iocs/indicators.csv" {
            let rows = parse_csv_text(&text);
            if let Some(header) = rows.first() {
                let col = |name: &str| header.iter().position(|h| h.trim() == name);
                for r in rows.iter().skip(1) {
                    let get = |idx: Option<usize>| {
                        idx.and_then(|i| r.get(i)).map(|s| s.as_str()).unwrap_or("")
                    };
                    let val = get(col("value"));
                    let ty = get(col("type"));
                    if val.is_empty() {
                        continue;
                    }
                    let fw = get(col("framework"));
                    let src = get(col("source_url"));
                    let is_srv =
                        ty == "domain" && service_hosts.contains(val.to_ascii_lowercase().as_str());
                    iocs.push(json!({
                        "iocUid": sha(&format!("{}|{}|{}|{}", ty, val.to_lowercase(), fw, src))[..24].to_string(),
                        "type": ty, "value": val,
                        "confidence": if get(col("confidence")).is_empty() { "medium" } else { get(col("confidence")) },
                        "framework": fw, "context": get(col("context")), "actor": get(col("actor")),
                        "source": get(col("source")), "sourceUrl": src, "reported": get(col("reported")),
                        "reviewBy": get(col("review_by")), "serviceHost": is_srv,
                    }));
                }
            }
        } else if rel.starts_with("exposure/nuclei/") {
            match ruoyi_domain::skill_audit::parse_yaml_subset(&text) {
                Ok(def) => {
                    let info = def.get("info").cloned().unwrap_or_else(|| json!({}));
                    let nid = def
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("nuclei")
                        .to_string();
                    let fw = info
                        .get("metadata")
                        .and_then(|m| m.get("framework"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&nid)
                        .to_string();
                    rules.push(json!({
                        "ruleUid": format!("nuclei_fp:{nid}"), "format": "nuclei_fp", "framework": fw,
                        "title": info.get("name").and_then(|v| v.as_str()).unwrap_or(&nid),
                        "level": info.get("severity").and_then(|v| v.as_str()).unwrap_or("medium"),
                        "definition": def, "rawText": text, "tags": [], "techniques": [], "atlasTechniques": [],
                    }));
                }
                Err(e) => parse_errors.push(format!("nuclei {rel}: {e}")),
            }
        } else if rel.ends_with(".rules") {
            let fw = rel
                .split('/')
                .nth(1)
                .filter(|_| rel.starts_with("frameworks/"))
                .unwrap_or("behaviors")
                .to_string();
            for line in text.lines() {
                let s = line.trim();
                if !s.starts_with("alert ") {
                    continue;
                }
                let parsed = parse_suricata_rule_line(s);
                if let Some((sid, def, msg)) = parsed {
                    let meta_txt = def["options"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|o| o[0] == "metadata")
                        .filter_map(|o| o[1].as_str())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let conf = if meta_txt.to_lowercase().contains("confidence high")
                        || meta_txt.to_lowercase().contains("confidence, high")
                    {
                        "high"
                    } else if meta_txt.to_lowercase().contains("confidence low") {
                        "low"
                    } else {
                        "medium"
                    };
                    rules.push(json!({
                        "ruleUid": format!("suricata:{sid}"), "format": "suricata", "framework": fw,
                        "title": msg, "level": conf, "confidence": conf, "logsource": {"product": "network"},
                        "definition": def, "rawText": s, "tags": [], "techniques": [], "atlasTechniques": [],
                    }));
                }
            }
        } else if rel.ends_with(".yar") {
            let fw = if rel.starts_with("frameworks/") {
                rel.split('/').nth(1).unwrap_or("").to_string()
            } else {
                "behaviors".into()
            };
            for (name, block) in split_yara_rules_text(&text) {
                let (sup, reasons) = det_engine::classify_rule("yara", &json!({}), &block);
                if sup == "metadata_only" && !reasons.is_empty() {
                    continue;
                }
                rules.push(json!({
                    "ruleUid": format!("yara:{name}"), "format": "yara", "framework": fw,
                    "title": name, "level": "medium", "confidence": "medium",
                    "definition": {"ruleName": name}, "rawText": block, "tags": [], "techniques": [], "atlasTechniques": [],
                }));
            }
        } else if rel.ends_with(".yml") || rel.ends_with(".yaml") {
            // Sigma：逐 `---` 多文档切分后用零依赖 YAML 子集解析；失败文件如实计入 skipped
            let docs_text: Vec<&str> = text.split("\n---").collect();
            let mut parsed_any = false;
            for dt in docs_text {
                if !dt.contains("detection:") && !dt.contains("correlation:") {
                    continue;
                }
                match ruoyi_domain::skill_audit::parse_yaml_subset(
                    dt.trim_start_matches("---").trim(),
                ) {
                    Ok(def)
                        if def.is_object()
                            && (def.get("detection").is_some()
                                || def.get("correlation").is_some()) =>
                    {
                        parsed_any = true;
                        let is_corr =
                            def.get("correlation").is_some() && def.get("detection").is_none();
                        let id = def
                            .get("id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let uid_id = if id.is_empty() {
                            sha(&text)[..16].to_string()
                        } else {
                            id.clone()
                        };
                        let tags_arr = def
                            .get("tags")
                            .and_then(|t| t.as_array())
                            .cloned()
                            .unwrap_or_default();
                        let mut techs = Vec::new();
                        let mut atlas = Vec::new();
                        for t in &tags_arr {
                            if let Some(ts) = t.as_str() {
                                let tl = ts.to_lowercase();
                                if let Some(rest) = tl.strip_prefix("attack.t") {
                                    techs.push(format!("T{}", rest.to_uppercase()));
                                } else if let Some(rest) = tl.strip_prefix("atlas.aml.t") {
                                    atlas.push(format!("AML.T{}", rest.to_uppercase()));
                                }
                            }
                        }
                        let fw = if rel.starts_with("frameworks/") {
                            rel.split('/').nth(1).unwrap_or("").to_string()
                        } else if rel.starts_with("behaviors/") {
                            "behaviors".into()
                        } else {
                            "general".into()
                        };
                        rules.push(json!({
                            "ruleUid": format!("{}:{}", if is_corr { "sigma_corr" } else { "sigma" }, uid_id),
                            "format": if is_corr { "sigma_correlation" } else { "sigma" },
                            "framework": fw,
                            "title": def.get("title").and_then(|v| v.as_str()).unwrap_or("Sigma rule"),
                            "level": def.get("level").and_then(|v| v.as_str()).unwrap_or("medium"),
                            "confidence": def.get("level").and_then(|v| v.as_str()).unwrap_or("medium"),
                            "status": def.get("status").and_then(|v| v.as_str()).unwrap_or("experimental"),
                            "logsource": def.get("logsource").cloned().unwrap_or_else(|| json!({})),
                            "definition": def,
                            "rawText": dt.trim().to_string(),
                            "tags": tags_arr, "techniques": techs, "atlasTechniques": atlas,
                            "sigmaId": id,
                        }));
                    }
                    _ => {}
                }
            }
            if !parsed_any {
                skipped_yaml_count += 1;
                if parse_errors.len() < 20 {
                    parse_errors.push(format!("sigma yaml 未解析出规则: {rel}"));
                }
            }
        }
    }

    // 按 ruleUid 去重（后写覆盖先写，保持最后一次出现的上游版本）
    let mut dedup_rules = std::collections::BTreeMap::new();
    for r in rules {
        if let Some(u) = r["ruleUid"].as_str() {
            dedup_rules.insert(u.to_string(), r);
        }
    }
    let rules_out: Vec<Value> = dedup_rules.into_values().collect();

    let mut dedup_iocs = std::collections::BTreeMap::new();
    for i in iocs {
        if let Some(u) = i["iocUid"].as_str() {
            dedup_iocs.insert(u.to_string(), i);
        }
    }
    let iocs_out: Vec<Value> = dedup_iocs.into_values().collect();

    Ok(json!({
        "rules": rules_out,
        "iocs": iocs_out,
        "skippedYamlCount": skipped_yaml_count,
        "parseErrors": parse_errors,
    }))
}

fn parse_suricata_rule_line(line: &str) -> Option<(String, Value, String)> {
    let lp = line.find('(')?;
    let rp = line.rfind(')')?;
    let header: Vec<String> = line[..lp]
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    let inner = &line[lp + 1..rp];
    let mut opts: Vec<Value> = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut esc = false;
    let mut segs = Vec::new();
    for c in inner.chars() {
        if esc {
            cur.push(c);
            esc = false;
            continue;
        }
        if c == '\\' {
            cur.push(c);
            esc = true;
            continue;
        }
        if c == '"' {
            in_q = !in_q;
            cur.push(c);
            continue;
        }
        if c == ';' && !in_q {
            segs.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        segs.push(cur);
    }
    let mut msg = String::new();
    let mut sid = String::new();
    for seg in segs {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let (k, v) = match s.split_once(':') {
            Some((k, v)) => {
                let mut val = v.trim().to_string();
                if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
                    val = val[1..val.len() - 1]
                        .replace("\\\"", "\"")
                        .replace("\\\\", "\\");
                }
                (k.trim().to_string(), Value::String(val))
            }
            None => (s.to_string(), Value::Null),
        };
        if k == "msg" {
            msg = v.as_str().unwrap_or("").to_string();
        }
        if k == "sid" {
            sid = v.as_str().unwrap_or("").to_string();
        }
        opts.push(json!([k, v]));
    }
    if sid.is_empty() {
        return None;
    }
    Some((sid, json!({"header": header, "options": opts}), msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_validation_and_csv_parser() {
        assert_eq!(validate_branch("").unwrap(), "main");
        assert_eq!(validate_branch("release-2.11").unwrap(), "release-2.11");
        assert!(validate_branch("../../evil").is_err());
        assert!(validate_branch("a;b").is_err());

        let csv = "type,value,confidence\r\nuser_agent,\"HexStrike,\"\"UA\"\"\",high\r\nipv4,1.2.3.4,low\n";
        let rows = parse_csv_text(csv);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][1], "HexStrike,\"UA\"");
        assert_eq!(rows[2][1], "1.2.3.4");
    }

    #[test]
    fn tar_parser_blocks_traversal_and_extracts_wanted() {
        // 构造两个 ustar 512 头块：一个白名单规则文件，一个 ../evil 文件
        fn mk_hdr(name: &str, size: usize) -> [u8; 512] {
            let mut h = [0u8; 512];
            let nb = name.as_bytes();
            h[..nb.len()].copy_from_slice(nb);
            h[100..108].copy_from_slice(b"0000644\0");
            h[156] = b'0';
            let sz = format!("{:011o}\0", size);
            h[124..136].copy_from_slice(sz.as_bytes());
            h
        }
        let body = b"alert http any any -> any any (msg:\"t\"; content:\"HexStrike\"; sid:3800999; rev:1;)\n";
        let mut raw = Vec::new();
        raw.extend_from_slice(&mk_hdr(
            "pkg-main/frameworks/hexstrike/suricata/t.rules",
            body.len(),
        ));
        raw.extend_from_slice(body);
        raw.resize(raw.len() + (512 - body.len() % 512) % 512, 0);
        raw.extend_from_slice(&mk_hdr("pkg-main/../evil.txt", 4));
        raw.extend_from_slice(b"evil");
        raw.resize(raw.len() + 508, 0);
        raw.extend_from_slice(&[0u8; 1024]);

        let entries = parse_tar_bytes(&raw).unwrap();
        assert_eq!(entries.len(), 1, "only wanted non-traversal path extracted");
        let bundle = extract_bundle_from_tar_entries(&entries).unwrap();
        assert_eq!(bundle["rules"].as_array().unwrap().len(), 1);
        assert_eq!(bundle["rules"][0]["ruleUid"], json!("suricata:3800999"));
        let (sup, _) = det_engine::classify_rule("suricata", &bundle["rules"][0]["definition"], "");
        assert_eq!(sup, "full");
    }
}
