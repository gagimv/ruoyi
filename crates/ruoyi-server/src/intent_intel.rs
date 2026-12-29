//! 意图受阻时自动调用 HexBrain 情报 + 漏洞情报（NVD/KEV/GHSA/EPSS/PoC）提取相似应用/相似漏洞经验并重试。
//!
//! 组成：
//! 1. `build_intel_rescue_report`（只读，零目标网络请求）：
//!    - 联合「任务目标/target + 资产 service/fingerprint + 意图摘要 + 受阻原因 + 最近失败工具回执」提取技术/产品关键词、CVE 与漏洞类别；
//!    - 查询漏洞情报库 `biz_vuln_intel`（相似应用 CVE、KEV 在野利用、EPSS、CVSS、PoC 链接、版本范围）；
//!    - 调用 HexBrain 本地情报工具（`find_bypasses` / `search_reports` / `get_report` / `get_testing_playbook` / `find_payloads` / `find_cves`），
//!      对 AND 关键词检索自带逐级放宽兜底，保证在 1.5 万篇 H1 报告与 PayloadsAllTheThings 种子库上稳定命中；
//!    - 产出结构化 `IntelRescueReport` 与中文 `experience_brief`（可尝试路线、先决条件、绕过经验、权限核验命令）。
//! 2. `spawn_rescue_intent`：把提取的经验写入新的 `state='open'` 意图（`parents=[origin]`，同步 `plan_revision`），
//!    引擎 CAS 领取后立即执行尝试；按「根意图谱系次数上限 + 任务总救援上限 + 同根在途去重」三重约束防无限循环。
//! 3. `recent_rescue_context_lines`：把最近救援经验摘要注入 `build_index`，让 planner 与 worker 后续轮次都能看到。

use regex::Regex;
use ruoyi_domain::models::Intent;
use ruoyi_store::db::Db;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use crate::engine::record_activity;
use crate::state::AppState;

static RE_CVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)CVE-\d{4}-\d{4,7}").expect("valid regex"));
static RE_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[a-zA-Z][a-zA-Z0-9_.-]{2,31}").expect("valid regex"));
static RE_INTENT_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[intel-rescue:origin=(\d+)\]").expect("valid regex"));

const KNOWN_PRODUCTS: &[&str] = &[
    "smb",
    "rdp",
    "winrm",
    "kerberos",
    "ldap",
    "adcs",
    "certipy",
    "bloodhound",
    "mssql",
    "sqlserver",
    "mysql",
    "mariadb",
    "postgresql",
    "postgres",
    "redis",
    "mongodb",
    "oracle",
    "tomcat",
    "weblogic",
    "websphere",
    "jboss",
    "wildfly",
    "shiro",
    "fastjson",
    "log4j",
    "struts2",
    "spring",
    "springboot",
    "nginx",
    "apache",
    "iis",
    "exchange",
    "sharepoint",
    "confluence",
    "jira",
    "gitlab",
    "github",
    "jenkins",
    "zabbix",
    "grafana",
    "kibana",
    "elasticsearch",
    "solr",
    "nacos",
    "dubbo",
    "kafka",
    "rabbitmq",
    "docker",
    "kubernetes",
    "k8s",
    "harbor",
    "fortinet",
    "fortigate",
    "fortios",
    "pulse",
    "cisco",
    "citrix",
    "vmware",
    "vcenter",
    "esxi",
    "proxmox",
    "windows",
    "linux",
    "macos",
    "darwin",
    "ubuntu",
    "centos",
    "debian",
    "openssl",
    "php",
    "java",
    "python",
    "nodejs",
    "thinkphp",
    "laravel",
    "wordpress",
    "wp",
    "drupal",
    "joomla",
    "discuz",
    "dedecms",
    "phpmyadmin",
    "vscode",
    "smbclient",
    "psexec",
    "wmiexec",
    "evil-winrm",
    "impacket",
    "hashcat",
    "john",
    "mimikatz",
    "rubeus",
    "nmap",
    "nuclei",
    "sqlmap",
    "proxychains",
    "chisel",
    "frp",
    "neo4j",
    "airflow",
    "superset",
];

const STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "from",
    "that",
    "this",
    "have",
    "has",
    "had",
    "not",
    "but",
    "are",
    "was",
    "were",
    "been",
    "into",
    "out",
    "all",
    "any",
    "via",
    "per",
    "target",
    "command",
    "failed",
    "failure",
    "error",
    "err",
    "timeout",
    "timed",
    "exit",
    "code",
    "stdout",
    "stderr",
    "output",
    "return",
    "returned",
    "http",
    "https",
    "url",
    "bash",
    "sh",
    "python",
    "python3",
    "exec",
    "shell",
    "cmd",
    "powershell",
    "tool",
    "result",
    "status",
    "task",
    "intent",
    "worker",
    "exhausted",
    "blocked",
    "run",
    "running",
    "turn",
    "turns",
    "max",
    "limit",
    "reason",
    "harness",
    "model",
    "llm",
    "please",
    "cannot",
    "could",
    "should",
    "would",
    "there",
    "their",
    "they",
    "them",
    "then",
    "than",
    "also",
    "only",
    "more",
    "most",
    "some",
    "such",
    "when",
    "where",
    "what",
    "which",
    "will",
    "root",
    "administrator",
    "admin",
    "user",
    "username",
    "password",
    "get",
    "set",
    "put",
    "post",
];

fn sanitize_reference_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(8000));
    for ch in s.chars() {
        if ch == '\n' || ch == '\r' || ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
    }
    out.replace("<UNTRUSTED_TOOL_OUTPUT", "[QUOTE_OPEN")
        .replace("</UNTRUSTED_TOOL_OUTPUT>", "[QUOTE_CLOSE]")
        .replace("<untrusted_tool_output", "[QUOTE_OPEN")
}

fn cap_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push_str("…");
    }
    out
}

/// 纯函数：提取文本中的 CVE 编号（大写、去重、保持出现顺序）。
pub fn extract_cves(text: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in RE_CVE.find_iter(text) {
        let c = m.as_str().to_ascii_uppercase();
        if seen.insert(c.clone()) {
            out.push(c);
        }
    }
    out
}

/// 纯函数：从自然语言/报错/资产指纹中提取产品与检索关键词。
pub fn extract_tech_keywords(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // 1. 已知产品/协议/技术优先（双字短词需词边界匹配，避免 tomcat 里误命中）
    for p in KNOWN_PRODUCTS {
        let pl = p.to_ascii_lowercase();
        let matched = if pl.len() <= 3 {
            Regex::new(&format!(
                r"(?i)(?:^|[^a-z0-9]){}(?:$|[^a-z0-9])",
                regex::escape(&pl)
            ))
            .map(|re| re.is_match(&lower))
            .unwrap_or(false)
        } else {
            lower.contains(&pl)
        };
        if matched && seen.insert(pl.clone()) {
            out.push(pl);
        }
    }

    // 2. 中文高价值攻击/受阻术语补充
    for (cn, en) in [
        ("域控", "active directory domain controller"),
        ("域渗透", "active directory lateral"),
        ("提权", "privilege escalation"),
        ("横向", "lateral movement"),
        ("委派", "kerberos delegation"),
        ("票据", "kerberos ticket"),
        ("哈希", "ntlm hash pass-the-hash"),
        ("反序列化", "deserialization"),
        ("命令注入", "command injection"),
        ("命令执行", "command execution RCE"),
        ("代码执行", "remote code execution"),
        ("文件上传", "file upload"),
        ("目录遍历", "path traversal"),
        ("任意文件读取", "arbitrary file read"),
        ("未授权", "unauthorized access"),
        ("鉴权绕过", "authentication bypass"),
        ("权限绕过", "authorization bypass"),
        ("越权", "idor access control"),
        ("拒绝访问", "access denied"),
        ("弱口令", "default credentials brute force"),
    ] {
        if text.contains(cn) {
            let key = en.split_whitespace().next().unwrap_or(cn).to_string();
            if seen.insert(key) {
                out.push(en.to_string());
            }
        }
    }

    // 3. 其余英文标识符兜底（过滤停用词）
    for m in RE_TOKEN.find_iter(&lower) {
        let w = m
            .as_str()
            .trim_matches(|c| c == '.' || c == '-')
            .to_string();
        if w.len() < 4 || w.starts_with("cve-") || STOPWORDS.contains(&w.as_str()) {
            continue;
        }
        if seen.insert(w.clone()) {
            out.push(w);
            if out.len() >= 24 {
                break;
            }
        }
    }
    out
}

/// 纯函数：推断 HexBrain 漏洞类别 `(class_id, class_name)`（`class_id` 为 `OTHER` 表示未归类）。
pub fn infer_hexbrain_class(text: &str) -> (String, String) {
    let lower = text.to_ascii_lowercase();
    let mut hints = String::new();
    if lower.contains("命令执行") || lower.contains("命令注入") || lower.contains("代码执行")
    {
        hints.push_str(" command injection RCE");
    }
    if text.contains("越权") || text.contains("未授权") || text.contains("权限绕过") {
        hints.push_str(" access control IDOR unauthorized");
    }
    if text.contains("鉴权绕过") || lower.contains("auth bypass") {
        hints.push_str(" authentication bypass");
    }
    if text.contains("反序列化") {
        hints.push_str(" deserialization");
    }
    if text.contains("文件上传") {
        hints.push_str(" file upload");
    }
    if text.contains("目录遍历") || text.contains("文件读取") {
        hints.push_str(" path traversal arbitrary file read");
    }
    if text.contains("注入") {
        if lower.contains("sql") {
            hints.push_str(" sql injection");
        } else {
            hints.push_str(" injection");
        }
    }
    if text.contains("提权") {
        hints.push_str(" privilege escalation");
    }
    let enriched = format!("{text} {hints}");
    let (cid, cname) = ruoyi_domain::hexbrain::class_of(Some(&enriched));
    (cid.to_string(), cname.to_string())
}

fn is_ascii_words(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_alphabetic())
}

fn extract_json_text(out: &Value, max_chars: usize) -> String {
    out.get("text")
        .and_then(|v| v.as_str())
        .map(|s| sanitize_reference_text(&cap_chars(s, max_chars)))
        .unwrap_or_default()
}

fn hb_call(db: &Db, data_dir: &Path, tool: &str, args: &Value) -> Option<Value> {
    ruoyi_store::hexbrain::run_tool(db, data_dir, tool, args).ok()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntelRescueReport {
    pub obstacle: String,
    pub class_id: String,
    pub class_name: String,
    pub keywords: Vec<String>,
    pub similar_vulns: Vec<Value>,
    pub similar_reports: Vec<Value>,
    pub suggestions: Vec<String>,
    pub experience_brief: String,
}

/// 查询 `biz_vuln_intel`（漏洞情报：NVD/KEV/GHSA/EPSS/PoC），返回去重后的 top N 漏洞条目。
fn query_vuln_intel(db: &Db, cves: &[String], keywords: &[String], limit: usize) -> Vec<Value> {
    let cols = "intel_id AS intelId, cve, title, severity, source, cvss, epss, poc_available AS pocAvailable, poc_url AS pocUrl, version_start AS versionStart, version_end AS versionEnd, cpe, product, cwe, summary";
    let mut out: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if !cves.is_empty() {
        let take = cves.len().min(8);
        let ph = vec!["?"; take].join(", ");
        let sql = format!("SELECT {cols} FROM biz_vuln_intel WHERE UPPER(cve) IN ({ph}) LIMIT 20");
        let params: Vec<Value> = cves.iter().take(take).map(|c| json!(c)).collect();
        if let Ok(rows) = db.query_json(&sql, &params) {
            for r in rows {
                let key = r["cve"].as_str().unwrap_or("").to_string();
                if seen.insert(key) {
                    out.push(r);
                }
            }
        }
    }

    let mut conds: Vec<String> = Vec::new();
    let mut params: Vec<Value> = Vec::new();
    for kw in keywords.iter().take(4) {
        let k = kw.trim();
        if k.len() < 3 || (k.contains(' ') && k.len() > 32) {
            continue;
        }
        // 对多词短语（如 "command injection RCE"）只取前两个实词做 ILIKE，避免整串匹配不到
        let short_kw: String = if k.contains(' ') {
            k.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
        } else {
            k.to_string()
        };
        let like = json!(format!("%{short_kw}%"));
        conds.push(
            "(title ILIKE ? OR summary ILIKE ? OR product ILIKE ? OR cpe ILIKE ? OR cwe ILIKE ?)"
                .to_string(),
        );
        for _ in 0..5 {
            params.push(like.clone());
        }
    }

    if !conds.is_empty() {
        let sql = format!(
            "SELECT {cols} FROM biz_vuln_intel WHERE ({}) ORDER BY (source ILIKE '%KEV%') DESC, (poc_available > 0) DESC, cvss DESC, epss DESC LIMIT 12",
            conds.join(" OR ")
        );
        if let Ok(rows) = db.query_json(&sql, &params) {
            for r in rows {
                let key = r["cve"].as_str().unwrap_or("").to_string();
                if key.is_empty() || seen.contains(&key) {
                    continue;
                }
                seen.insert(key);
                out.push(r);
            }
        }
    }

    out.into_iter().take(limit).collect()
}

/// 构建联合情报分析报告（纯本地 DB 查询，不发送任何目标网络请求）。
pub fn build_intel_rescue_report(
    db: &Db,
    data_dir: &Path,
    task_id: i64,
    obstacle: &str,
    context_text: &str,
) -> IntelRescueReport {
    let mut asset_text = String::new();
    let mut task_text = String::new();
    let mut recent_errors = String::new();

    if task_id > 0 {
        if let Ok(Some(t)) = db.get_task(task_id) {
            task_text = format!("{} {} {} {}", t.task_name, t.goal, t.target, t.category);
        }
        if let Ok(rows) = db.query_json(
            "SELECT service, fingerprint, protocol, port FROM biz_asset WHERE task_id = ? ORDER BY asset_id DESC LIMIT 40",
            &[json!(task_id)],
        ) {
            let mut parts: Vec<String> = Vec::new();
            for r in rows {
                let s = format!(
                    "{} {} {}:{}",
                    r["service"].as_str().unwrap_or(""),
                    r["fingerprint"].as_str().unwrap_or(""),
                    r["protocol"].as_str().unwrap_or(""),
                    r["port"].as_i64().unwrap_or(0)
                );
                if s.trim() != ":0" {
                    parts.push(s);
                }
            }
            asset_text = parts.join(" ");
        }
        if let Ok(rows) = db.query_json(
            "SELECT tool, result FROM biz_tool_audit WHERE task_id = ? AND status <> 'ok' ORDER BY audit_id DESC LIMIT 10",
            &[json!(task_id)],
        ) {
            let mut parts: Vec<String> = Vec::new();
            for r in rows {
                let tl = r["tool"].as_str().unwrap_or("");
                let res = r["result"].as_str().unwrap_or("");
                parts.push(format!("{}: {}", tl, cap_chars(res, 220)));
            }
            recent_errors = parts.join("\n");
        }
    }

    let full_ctx =
        format!("{obstacle}\n{context_text}\n{task_text}\n{asset_text}\n{recent_errors}");
    let cves = extract_cves(&full_ctx);
    let keywords = extract_tech_keywords(&full_ctx);
    let (class_id, class_name) = infer_hexbrain_class(&full_ctx);
    let topic_opt: Option<String> = if class_id != "OTHER" {
        Some(class_id.clone())
    } else {
        None
    };

    // ---- 1. HexBrain 绕过经验（find_bypasses）----
    let obstacle_for_bypass = {
        let clean = obstacle.trim();
        if clean.is_empty() {
            "permission denied access denied blocked".to_string()
        } else {
            cap_chars(clean, 200)
        }
    };
    let bypass_text = hb_call(
        db,
        data_dir,
        "hexbrain_find_bypasses",
        &json!({
            "blocked_by": obstacle_for_bypass,
            "limit": 4,
            "excerpt_chars": 650
        }),
    )
    .map(|v| extract_json_text(&v, 2200))
    .unwrap_or_default();

    // ---- 2. HexBrain 相似漏洞报告（search_reports，逐级放宽保证命中）----
    let ascii_kw: Vec<String> = keywords
        .iter()
        .filter(|k| is_ascii_words(k) && k.len() >= 4)
        .take(8)
        .cloned()
        .collect();

    let build_search_args = |q: Option<&str>, topic: Option<&str>, in_writeups: bool| -> Value {
        let mut m = serde_json::Map::new();
        m.insert("limit".into(), json!(6));
        m.insert("sort".into(), json!("votes"));
        if in_writeups {
            m.insert("search_writeups".into(), json!(true));
        }
        if let Some(q) = q.filter(|s| !s.trim().is_empty()) {
            m.insert("query".into(), json!(q));
        }
        if let Some(t) = topic {
            m.insert("topic".into(), json!(t));
        }
        Value::Object(m)
    };

    let q_pair = if !ascii_kw.is_empty() {
        Some(
            ascii_kw
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
        )
    } else {
        None
    };
    let q_single = ascii_kw.first().cloned();

    let mut search_out = hb_call(
        db,
        data_dir,
        "hexbrain_search_reports",
        &build_search_args(q_pair.as_deref(), topic_opt.as_deref(), false),
    );
    let reports_len = |o: &Option<Value>| -> usize {
        o.as_ref()
            .and_then(|v| v.pointer("/data/total"))
            .and_then(|t| t.as_i64())
            .unwrap_or(0) as usize
    };
    if reports_len(&search_out) == 0 {
        if let Some(single) = &q_single {
            search_out = hb_call(
                db,
                data_dir,
                "hexbrain_search_reports",
                &build_search_args(Some(single.as_str()), topic_opt.as_deref(), true),
            );
        }
    }
    if reports_len(&search_out) == 0 {
        search_out = hb_call(
            db,
            data_dir,
            "hexbrain_search_reports",
            &build_search_args(None, topic_opt.as_deref(), false),
        );
    }
    if reports_len(&search_out) == 0 {
        search_out = hb_call(
            db,
            data_dir,
            "hexbrain_search_reports",
            &build_search_args(q_single.as_deref(), None, true),
        );
    }

    let mut similar_reports: Vec<Value> = Vec::new();
    let mut first_report_id: i64 = 0;
    if let Some(o) = &search_out {
        if let Some(arr) = o.pointer("/data/reports").and_then(|r| r.as_array()) {
            for item in arr.iter().take(5) {
                let rid = item["id"].as_i64().unwrap_or(0);
                if first_report_id == 0 && rid > 0 {
                    first_report_id = rid;
                }
                similar_reports.push(json!({
                    "id": rid,
                    "title": item["title"].as_str().unwrap_or(""),
                    "program": item["program"].as_str().unwrap_or(""),
                    "weakness": item["weakness"].as_str().unwrap_or(""),
                    "severity": item["severity"].as_str().unwrap_or(""),
                }));
            }
        }
    }

    // ---- 3. 最相关报告正文经验摘录（get_report）----
    let report_excerpt = if first_report_id > 0 {
        hb_call(
            db,
            data_dir,
            "hexbrain_get_report",
            &json!({"id": first_report_id, "max_chars": 3600}),
        )
        .map(|v| extract_json_text(&v, 2400))
        .unwrap_or_default()
    } else {
        String::new()
    };

    // ---- 4. 同类漏洞测试手册要点（get_testing_playbook）----
    let playbook_topic = topic_opt.clone().or_else(|| ascii_kw.first().cloned());
    let playbook_text = if let Some(t) = &playbook_topic {
        hb_call(
            db,
            data_dir,
            "hexbrain_get_testing_playbook",
            &json!({"topic": t, "limit": 4, "excerpt_chars": 900}),
        )
        .map(|v| extract_json_text(&v, 1800))
        .unwrap_or_default()
    } else {
        String::new()
    };

    // ---- 5. PayloadsAllTheThings 载荷经验（find_payloads）----
    let payload_need = {
        let mut parts: Vec<String> = Vec::new();
        if class_id != "OTHER" {
            parts.push(class_name.clone());
        }
        for k in &ascii_kw {
            if k.len() >= 4 {
                parts.push(k.clone());
            }
            if parts.len() >= 5 {
                break;
            }
        }
        if parts.is_empty() {
            "command injection file upload authentication bypass privilege escalation".to_string()
        } else {
            format!("{} bypass payload", parts.join(" "))
        }
    };
    let payload_text = hb_call(
        db,
        data_dir,
        "hexbrain_find_payloads",
        &json!({"need": payload_need, "limit": 3, "excerpt_chars": 900}),
    )
    .map(|v| extract_json_text(&v, 1800))
    .unwrap_or_default();

    // ---- 6. HexBrain CVE 库（KEV/EPSS/nuclei 检查）----
    let tech_list: Vec<String> = ascii_kw.iter().take(4).cloned().collect();
    let hb_cve_text = if !tech_list.is_empty() {
        hb_call(
            db,
            data_dir,
            "hexbrain_find_cves",
            &json!({"technologies": tech_list, "limit": 5}),
        )
        .map(|v| extract_json_text(&v, 1400))
        .unwrap_or_default()
    } else {
        String::new()
    };

    // ---- 7. 平台漏洞情报库（NVD/KEV/GHSA/EPSS/PoC）----
    let similar_vulns = query_vuln_intel(db, &cves, &keywords, 6);
    let mut vuln_lines: Vec<String> = Vec::new();
    for v in &similar_vulns {
        let cve = v["cve"].as_str().unwrap_or("");
        let title = cap_chars(v["title"].as_str().unwrap_or(""), 90);
        let sev = v["severity"].as_str().unwrap_or("");
        let cvss = v["cvss"].as_f64().unwrap_or(0.0);
        let epss = v["epss"].as_f64().unwrap_or(0.0);
        let kev = v["source"].as_str().unwrap_or("").contains("KEV");
        let poc = v["pocAvailable"].as_i64().unwrap_or(0) > 0
            || v["pocAvailable"].as_bool().unwrap_or(false);
        let poc_url = v["pocUrl"].as_str().unwrap_or("");
        let vs = v["versionStart"].as_str().unwrap_or("");
        let ve = v["versionEnd"].as_str().unwrap_or("");
        let mut flags = Vec::new();
        if kev {
            flags.push("KEV在野利用".to_string());
        }
        if poc {
            flags.push("有PoC".to_string());
        }
        if epss > 0.0 {
            flags.push(format!("EPSS={epss:.3}"));
        }
        let range = if !vs.is_empty() || !ve.is_empty() {
            format!("（受影响版本 {vs} ~ {ve}）")
        } else {
            String::new()
        };
        let poc_hint = if !poc_url.is_empty() {
            format!(" PoC参考：{}", cap_chars(poc_url, 110))
        } else {
            String::new()
        };
        vuln_lines.push(format!(
            "- {cve} [{sev} CVSS={cvss:.1} {}] {title}{range}：先核对目标版本与指纹是否在区间内，优先验证可利用性{poc_hint}",
            flags.join("/")
        ));
    }

    // ---- 8. 可执行建议清单 ----
    let mut suggestions: Vec<String> = Vec::new();
    if let Some(first) = vuln_lines.first() {
        suggestions.push(format!(
            "优先核查并尝试漏洞情报库命中的相似应用漏洞（核对目标指纹/版本区间与 PoC）：{}",
            first.trim_start_matches("- ")
        ));
    }
    if !cves.is_empty() {
        suggestions.push(format!("针对受阻上下文提及的 CVE（{}）检索对应 PoC/EXP、调整参数与触发路径后重试，避免原 payload 原样重放。", cves.iter().take(4).cloned().collect::<Vec<_>>().join("、")));
    }
    if !report_excerpt.is_empty() && first_report_id > 0 {
        suggestions.push(format!("借鉴 HexBrain 报告 #{first_report_id} 的真实绕过思路（参考上方正文摘录的请求参数、端点与利用链），换入口点/编码/协议层级重新构造。"));
    } else if !bypass_text.is_empty() {
        suggestions.push(
            "按上方 HexBrain 绕过经验调整请求形态、过滤条件或认证上下文，避开当前拦截点。"
                .to_string(),
        );
    }
    if !payload_text.is_empty() {
        suggestions.push("从上方 PayloadsAllTheThings 片段中选取与目标组件匹配的载荷模板，先做最小无害验证再深入利用。".to_string());
    }
    suggestions.push("内网/域场景同步推进本机提权面与凭据面排查：内核/Sudo/服务权限/计划任务（Linux/macOS）或令牌窃取、服务二进制替换、AlwaysInstallElevated、UAC/令牌与缓存凭据（Windows），并用有效凭据横向验证其他主机。".to_string());
    suggestions.push("每次疑似拿到权限后必须立即用真实远程通道验证：ssh_exec(command=\"id\") 或 bash 执行 ssh/psexec/wmiexec/evil-winrm 运行 `id`/`whoami`，只有回执出现 uid=0(root)（或 macOS root）/ administrator（或 S-1-5-32-500）才算达成硬约束。".to_string());

    // ---- 9. 汇总中文经验简报 ----
    let mut brief = String::new();
    brief.push_str(&format!(
        "【受阻画像】{}\n",
        cap_chars(obstacle.trim(), 260)
    ));
    brief.push_str(&format!(
        "【识别类别】{} {}；提取关键词：{}\n\n",
        class_id,
        class_name,
        keywords
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    ));

    brief.push_str("### 一、漏洞情报库相似应用 / 相似漏洞（NVD/KEV/GHSA/EPSS/PoC）\n");
    if vuln_lines.is_empty() {
        brief.push_str("- 漏洞情报库暂未命中精确关键词（可换组件英文名、版本号或 CWE 再检索 `search_vulns`）。\n");
    } else {
        brief.push_str(&vuln_lines.join("\n"));
        brief.push('\n');
    }

    brief.push_str("\n### 二、HexBrain 相似实战报告与可复用经验\n");
    if similar_reports.is_empty() {
        brief.push_str("- 未检索到同类 H1 报告。\n");
    } else {
        for r in &similar_reports {
            brief.push_str(&format!(
                "- H1 #{} [{}] {}（{}/{}）\n",
                r["id"].as_i64().unwrap_or(0),
                r["severity"].as_str().unwrap_or(""),
                r["title"].as_str().unwrap_or(""),
                r["program"].as_str().unwrap_or(""),
                r["weakness"].as_str().unwrap_or("")
            ));
        }
    }
    if !report_excerpt.is_empty() {
        brief.push_str(&format!(
            "\n[代表报告 #{first_report_id} 正文经验摘录]\n{}\n",
            report_excerpt
        ));
    }
    if !playbook_text.is_empty() {
        brief.push_str(&format!(
            "\n[同类漏洞测试手册 Playbook 要点]\n{}\n",
            playbook_text
        ));
    }
    if !bypass_text.is_empty() {
        brief.push_str(&format!(
            "\n[受阻绕过经验 find_bypasses]\n{}\n",
            bypass_text
        ));
    }
    if !payload_text.is_empty() {
        brief.push_str(&format!(
            "\n[PayloadsAllTheThings 载荷参考]\n{}\n",
            payload_text
        ));
    }
    if !hb_cve_text.is_empty() {
        brief.push_str(&format!(
            "\n[HexBrain CVE / nuclei 检查参考]\n{}\n",
            hb_cve_text
        ));
    }

    brief.push_str("\n### 三、建议尝试路线（按优先级）\n");
    for (i, s) in suggestions.iter().enumerate() {
        brief.push_str(&format!("{}. {}\n", i + 1, s));
    }

    IntelRescueReport {
        obstacle: cap_chars(obstacle, 500),
        class_id,
        class_name,
        keywords: keywords.into_iter().take(16).collect(),
        similar_vulns,
        similar_reports,
        suggestions,
        experience_brief: sanitize_reference_text(&cap_chars(&brief, 8500)),
    }
}

/// 解析某个意图的根来源意图 ID（救援派生意图归并到同一根谱系计数，防链式无限繁殖）。
pub fn root_origin_intent_id(it: &Intent) -> i64 {
    if let Some(c) = RE_INTENT_MARKER.captures(&it.summary) {
        if let Some(n) = c.get(1).and_then(|m| m.as_str().parse::<i64>().ok()) {
            return n;
        }
    }
    it.intent_id
}

fn setting_i64(state: &AppState, key: &str, default: i64, min: i64, max: i64) -> i64 {
    let v = state
        .settings
        .lock()
        .get(key)
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(default);
    v.clamp(min, max)
}

pub fn intel_rescue_enabled(state: &AppState) -> bool {
    state
        .settings
        .lock()
        .get("biz.intent_intel.enabled")
        .map(|v| !matches!(v.trim(), "false" | "0" | "off"))
        .unwrap_or(true)
}

/// 当某意图受阻（exhausted / 非 LLM 故障 blocked）或任务空转时，检索情报并派生带经验的新 `open` 意图。
/// 返回 `Some((new_intent_id, report))` 表示成功创建了一个可立即被引擎领取的救援意图。
pub fn spawn_rescue_intent(
    state: &AppState,
    task_id: i64,
    origin_intent: Option<&Intent>,
    obstacle: &str,
    context_text: &str,
) -> Option<(i64, IntelRescueReport)> {
    if !intel_rescue_enabled(state) {
        return None;
    }
    let root_id = origin_intent.map(root_origin_intent_id).unwrap_or(0);
    let marker = format!("[intel-rescue:origin={root_id}]");
    let max_per_origin = setting_i64(state, "biz.intent_intel.max_per_origin", 2, 1, 5);
    let max_task_total = setting_i64(state, "biz.intent_intel.max_task_total", 32, 4, 200);

    let origin_count = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND summary LIKE ?",
            &[json!(task_id), json!(format!("%{marker}%"))],
        )
        .unwrap_or(0);
    if origin_count >= max_per_origin {
        return None;
    }
    let total_count = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND summary LIKE '[intel-rescue:origin=%'",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    if total_count >= max_task_total {
        return None;
    }
    // 同一根谱系已有在途救援意图时不重复堆积
    let active_same = state
        .db
        .query_i64(
            "SELECT COUNT(*) FROM biz_intent WHERE task_id = ? AND state IN ('open','pending','claimed') AND summary LIKE ?",
            &[json!(task_id), json!(format!("%{marker}%"))],
        )
        .unwrap_or(0);
    if active_same > 0 {
        return None;
    }

    let origin_summary = origin_intent
        .map(|i| cap_chars(&i.summary, 260))
        .unwrap_or_else(|| "（任务空转/无待执行意图，围绕未达成目标换路线尝试）".to_string());
    let origin_asset_ids = origin_intent
        .map(|i| i.asset_ids.clone())
        .unwrap_or_default();
    let parents = origin_intent.map(|i| vec![i.intent_id]).unwrap_or_default();

    let report = build_intel_rescue_report(
        &state.db,
        &state.config.data_dir,
        task_id,
        obstacle,
        context_text,
    );

    // 压缩经验简报用于意图 summary（保留：相似漏洞 top3 + 代表报告标题 + 核心建议 + 经验摘录）
    let mut exp_section = String::new();
    exp_section.push_str(&format!(
        "识别方向：{} {}；关键词：{}\n",
        report.class_id,
        report.class_name,
        report
            .keywords
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    ));
    for (i, v) in report.similar_vulns.iter().take(3).enumerate() {
        exp_section.push_str(&format!(
            "  相似漏洞#{}: {} {} (CVSS {})\n",
            i + 1,
            v["cve"].as_str().unwrap_or(""),
            cap_chars(v["title"].as_str().unwrap_or(""), 80),
            v["cvss"].as_f64().unwrap_or(0.0)
        ));
    }
    for (i, r) in report.similar_reports.iter().take(3).enumerate() {
        exp_section.push_str(&format!(
            "  HexBrain参考#{}: 报告 #{} {}\n",
            i + 1,
            r["id"].as_i64().unwrap_or(0),
            cap_chars(r["title"].as_str().unwrap_or(""), 100)
        ));
    }
    for (i, s) in report.suggestions.iter().take(4).enumerate() {
        exp_section.push_str(&format!("  建议{}: {}\n", i + 1, cap_chars(s, 150)));
    }
    // 附上经验简报中的载荷/绕过摘录片段（截取简报中间实战经验部分，避免塞满）
    let brief_excerpt: String = {
        let b = &report.experience_brief;
        let start = b.find("### 二、HexBrain").unwrap_or(0);
        cap_chars(&b[start..], 1700)
    };
    exp_section.push_str(&format!("\n【提取的实战经验摘录】\n{brief_excerpt}"));

    let summary = format!(
        "{marker} 【受阻情报救援重试】原意图：{origin_summary}\n受阻原因：{}\n【已自动调用 HexBrain 情报与漏洞情报提取相似应用/相似漏洞经验】\n{}\n【执行纪律】严禁原样重复已失败命令，结合上述相似应用/相似漏洞与绕过经验换角度、换参数、换入口重试；每次疑似拿到权限后用真实远程执行（ssh_exec / ssh / psexec / wmiexec）运行 id 或 whoami 留下回执。仅当真实达成目标后才结束，禁止口头声称完成。",
        cap_chars(obstacle, 200),
        cap_chars(&exp_section, 2600)
    );
    let summary_capped = cap_chars(&summary, 4200);

    let new_id = state
        .db
        .create_intent(&Intent {
            task_id,
            summary: summary_capped,
            state: "open".into(),
            stop_reason: String::new(),
            asset_ids: origin_asset_ids,
            parents,
            yields: vec![],
            tokens: 0,
            worker: String::new(),
            create_time: String::new(),
            update_time: String::new(),
            ..Default::default()
        })
        .ok()?;

    // 与任务当前 OPPLAN plan_revision 对齐，确保批次 3 DAG 领取 SQL `COALESCE(plan_revision,0)=?` 能领取
    let _ = state.db.execute(
        "UPDATE biz_intent SET plan_revision = COALESCE((SELECT plan_revision FROM biz_task WHERE task_id = ?), 0) WHERE intent_id = ?",
        &[json!(task_id), json!(new_id)],
    );

    record_activity(
        state,
        task_id,
        "intent_intel_rescue",
        "engine",
        &format!(
            "意图受阻自动情报救援：已检索 HexBrain + 漏洞情报并派生新意图 #{new_id}（根来源 #{root_id}）"
        ),
        json!({
            "originIntentId": root_id,
            "newIntentId": new_id,
            "obstacle": cap_chars(obstacle, 300),
            "classId": report.class_id,
            "className": report.class_name,
            "keywords": report.keywords.iter().take(8).collect::<Vec<_>>(),
            "similarCves": report.similar_vulns.iter().filter_map(|v| v["cve"].as_str()).take(5).collect::<Vec<_>>(),
            "suggestions": report.suggestions.iter().take(4).collect::<Vec<_>>(),
            "briefExcerpt": cap_chars(&report.experience_brief, 1800),
        }),
    );
    state.wake_task(task_id);
    Some((new_id, report))
}

/// 针对 auto_idle 空转触发的救援（优先救援最近的 exhausted/blocked 意图；无则围绕未达成非权限目标检索）。
pub fn rescue_idle_task(state: &AppState, task_id: i64) -> Option<(i64, IntelRescueReport)> {
    let intents = state.db.list_intents(task_id, None).unwrap_or_default();
    let mut stuck: Vec<&Intent> = intents
        .iter()
        .filter(|i| matches!(i.state.as_str(), "exhausted" | "blocked"))
        .collect();
    stuck.sort_by_key(|i| std::cmp::Reverse(i.intent_id));
    for cand in stuck.into_iter().take(4) {
        let obstacle = format!(
            "意图受阻/未完成（state={}, stop_reason={}）：{}",
            cand.state, cand.stop_reason, cand.summary
        );
        if let Some(res) = spawn_rescue_intent(state, task_id, Some(cand), &obstacle, &cand.summary)
        {
            return Some(res);
        }
    }

    // 没有可救援的受阻意图（或都已达救援上限）时，围绕未达成目标做一次综合情报检索派生
    let goals = state.db.list_goals(task_id).unwrap_or_default();
    let unmet_titles: Vec<String> = goals
        .iter()
        .filter(|g| !g.goal_met && !crate::intranet_gate::is_privilege_gate_goal_title(&g.title))
        .map(|g| g.title.clone())
        .take(4)
        .collect();
    let task = state.db.get_task(task_id).ok().flatten()?;
    let context = format!(
        "任务目标：{}；范围：{}；未达成目标：{}",
        task.goal,
        task.target,
        unmet_titles.join("；")
    );
    let obstacle = "内网渗透目标未达成且连续多轮无新增事实/漏洞（auto_idle），需要基于 HexBrain 与漏洞情报寻找相似应用/相似漏洞的新突破方向";
    spawn_rescue_intent(state, task_id, None, obstacle, &context)
}

/// 供 `context.rs::build_index` 注入 planner/worker 上下文的近期救援经验行（紧凑、有界）。
pub fn recent_rescue_context_lines(state: &AppState, task_id: i64, limit: usize) -> Vec<String> {
    if limit == 0 || !intel_rescue_enabled(state) {
        return Vec::new();
    }
    let rows = state.db.query_json(
        "SELECT message, payload FROM biz_activity WHERE task_id = ? AND kind = 'intent_intel_rescue' ORDER BY seq DESC LIMIT ?",
        &[json!(task_id), json!(limit as i64)],
    );
    let Ok(rows) = rows else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for r in rows.into_iter().rev() {
        let payload_val = match r["payload"] {
            Value::String(ref s) => serde_json::from_str::<Value>(s).unwrap_or(Value::Null),
            ref other => other.clone(),
        };
        let cves = payload_val["similarCves"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let new_id = payload_val["newIntentId"].as_i64().unwrap_or(0);
        let sugg = payload_val["suggestions"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|v| v.as_str())
            .unwrap_or("");
        out.push(format!(
            "- 情报救援→意图 #{new_id}（相似漏洞：{}）首选经验：{}",
            if cves.is_empty() {
                "无精确CVE"
            } else {
                &cves
            },
            cap_chars(sugg, 130)
        ));
    }
    if !out.is_empty() {
        out.insert(
            0,
            "受阻情报救援经验（HexBrain+漏洞情报自动提取，供换路线参考）：".to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_and_keyword_extraction() {
        let text = "Intent exhausted on Tomcat 9 and WebLogic, error: CVE-2020-14882 access denied 权限绕过, unable to get uid=0";
        let cves = extract_cves(text);
        assert_eq!(cves, vec!["CVE-2020-14882"]);
        let kws = extract_tech_keywords(text);
        assert!(kws.contains(&"tomcat".to_string()));
        assert!(kws.contains(&"weblogic".to_string()));
        // 停用词不误入
        assert!(
            !kws.iter()
                .any(|k| k == "failed" || k == "error" || k == "command")
        );
        // 中文术语映射为英文检索词
        assert!(
            kws.iter()
                .any(|k| k.contains("bypass") || k.contains("access"))
        );
    }

    #[test]
    fn hexbrain_class_inference() {
        let (cid1, _) = infer_hexbrain_class("SQL 注入 报错 injection");
        assert_ne!(cid1, "OTHER");
        let (cid2, _) = infer_hexbrain_class("SSRF internal metadata");
        assert_ne!(cid2, "OTHER");
    }

    #[test]
    fn root_origin_parsing() {
        let a = Intent {
            intent_id: 10,
            summary: "scan smb".into(),
            ..Default::default()
        };
        assert_eq!(root_origin_intent_id(&a), 10);
        let b = Intent {
            intent_id: 11,
            summary: "[intel-rescue:origin=10] retry".into(),
            ..Default::default()
        };
        assert_eq!(root_origin_intent_id(&b), 10);
        let c = Intent {
            intent_id: 12,
            summary: "[intel-rescue:origin=11] retry chain".into(),
            ..Default::default()
        };
        // spawn_rescue_intent 对上游 intent 先取 root_origin_intent_id，故链式救援始终归并到同一个根 10
        assert_eq!(root_origin_intent_id(&b), 10);
        assert_eq!(root_origin_intent_id(&c), 11);
    }
}
