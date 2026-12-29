//! 内网域渗透验收最高权限代码级硬约束。
//!
//! 规则（代码级硬约束，非提示词软约束）：
//! - 适用任务：`category` 含内网/域渗透/intranet，或任务名/目标/描述明确含内网域渗透/域渗透/内网渗透。
//! - 必要验收项：自动向 `biz_goal` 幂等注入唯一标题的「必要项：目标机最高权限验收」目标，并在所有
//!   `completed` 收官路径（`prove_goal`、`goal_met`、引擎自主收官、REST `task_control complete`、同步 run）上强制校验。
//! - 权限要求（按目标 OS 类推）：
//!   - Linux → 必须拿到 `root`（`uid=0(...)` / `id -u` 全 0 / `whoami` 精确为 `root`）；
//!   - Windows → 必须拿到 `Administrator` 权限（`whoami` 精确行为 `administrator` 或 `<domain>\administrator`，或 SID `S-1-5-32-500`）；
//!   - macOS 及其他 Unix/BSD 等 → 类推最高权限 `root`。
//! - 证据可信性（防 LLM 口头声称或本地沙箱 `id` 误判）：
//!   - 只读取引擎自身写入的执行审计 `biz_tool_audit`（`status='ok'`）与 C2 implant 回传 `biz_c2_task`（`status='done'`）；
//!   - `record_fact` / `prove_goal` 传入的自由文本绝不作为权限证据；权限目标行的 `goal_met` 只由真实证据驱动；
//!   - `bash` 本地执行的 `id`/`whoami` 不算数（命令必须包含远端执行通道 `ssh`/`psexec`/`wmiexec`/`evil-winrm` 等并解析出目标 host）；
//!   - `ssh_exec` 取参数里的远端 `host`，要求回执含 `stdout` 字段且 `returnCode`（若存在）为 0；`command` 为空时按默认 `id; hostname` 判定；
//!   - 命中主机必须在任务批准 Scope（`approved AND source<>'auto'`）、登记资产或 `task.target` 内，未授权主机的 root 不计入验收。

use regex::Regex;
use ruoyi_domain::models::{Goal, Task};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::sync::LazyLock;

use crate::state::AppState;

pub const PRIVILEGE_GATE_GOAL_TITLE: &str =
    "必要项：目标机最高权限验收（Linux/macOS 取 root，Windows 取 Administrator）";

const PRIVILEGE_GATE_GOAL_ACCEPTANCE: &str = "【代码级硬约束】Linux 必须拿到 root（真实远程执行回执 id 显示 uid=0(root) 或 whoami 为 root），Windows 必须拿到 administrator 权限（whoami 实测 administrator 账号或 S-1-5-32-500），macOS 等其他 Unix 系统类推 root。无真实目标机权限证据严禁任务 completed/验收收官；受阻时须先调用 HexBrain 情报与漏洞情报分析相似应用/相似漏洞并提取经验后重试。";

static RE_ID_CMD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s;|&('"`])id(?:[\s;|)&'"`]|$)"#).expect("valid regex")
});
static RE_UID0: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"uid=0\(([^)\s]{1,64})\)").expect("valid regex"));
static RE_WIN_ADMIN_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*([a-z0-9._-]+\\)?administrator[ \t]*\r?$").expect("valid regex")
});
static RE_AT_HOST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@([a-zA-Z0-9._:-]+|\[[0-9a-fA-F:]+\])").expect("valid regex"));
static RE_IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b").expect("valid regex"));
static RE_STDOUT_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""stdout"\s*:\s*"((?:[^"\\]|\\.)*)"#).expect("valid regex"));

/// 判断任务是否属于内网域渗透（决定硬闸适用范围）。
pub fn is_intranet_domain_task(task: &Task) -> bool {
    let cat_l = task.category.to_lowercase();
    if cat_l.contains("内网")
        || cat_l.contains("域渗透")
        || cat_l.contains("intranet")
        || cat_l.contains("active directory")
    {
        return true;
    }
    let blob = format!("{} {} {}", task.task_name, task.goal, task.description).to_lowercase();
    blob.contains("内网域渗透")
        || blob.contains("域渗透")
        || blob.contains("内网渗透")
        || blob.contains("intranet pentest")
        || blob.contains("domain pentest")
}

/// 硬闸开关（默认开启；仅运营者通过 settings 设置 `biz.intranet.privilege_gate=false` 可全局关闭，Agent 工具无权限改 settings）。
pub fn privilege_gate_applies(state: &AppState, task: &Task) -> bool {
    let enabled = state
        .settings
        .lock()
        .get("biz.intranet.privilege_gate")
        .map(|v| {
            let t = v.trim();
            !(t == "false" || t == "0" || t.eq_ignore_ascii_case("off"))
        })
        .unwrap_or(true);
    enabled && is_intranet_domain_task(task)
}

fn is_priv_probe_command(command: &str) -> bool {
    let c = command.to_ascii_lowercase();
    c.contains("whoami") || RE_ID_CMD.is_match(&c)
}

fn os_hint(command: &str, output: &str) -> String {
    let blob = format!("{command}\n{output}").to_ascii_lowercase();
    if blob.contains("darwin") || blob.contains("sw_vers") || blob.contains("macos") {
        "macos".to_string()
    } else {
        "linux".to_string()
    }
}

fn short_snippet(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// 纯函数：从「权限探测命令 + 命令标准输出」中判定是否拿到对应 OS 的最高权限。
/// 返回值 `(os, required_priv, account, proof_snippet)`。
pub fn parse_privilege_probe_output(
    command: &str,
    output_text: &str,
) -> Option<(String, String, String, String)> {
    let cmd_l = command.to_ascii_lowercase();
    if !is_priv_probe_command(&cmd_l) {
        return None;
    }
    let capped: String = output_text.trim().chars().take(8000).collect();
    if capped.is_empty() {
        return None;
    }

    // 1) Unix root：id 输出 uid=0(...)
    if let Some(c) = RE_UID0.captures(&capped) {
        let acc = c.get(1).map(|m| m.as_str()).unwrap_or("root").to_string();
        let line = capped
            .lines()
            .find(|l| l.contains("uid=0("))
            .unwrap_or("uid=0(root)");
        return Some((
            os_hint(command, &capped),
            "root".to_string(),
            acc,
            short_snippet(line, 120),
        ));
    }

    // 2) Unix root：id -u 输出所有非空行均为 0
    if (cmd_l.contains("id -u") || cmd_l.contains("id -ur"))
        && capped.lines().filter(|l| !l.trim().is_empty()).count() > 0
        && capped
            .lines()
            .filter(|l| !l.trim().is_empty())
            .all(|l| l.trim() == "0")
    {
        return Some((
            os_hint(command, &capped),
            "root".to_string(),
            "root".to_string(),
            "id -u -> 0".to_string(),
        ));
    }

    // 3) Windows administrator / Unix whoami=root（要求命令含 whoami）
    if cmd_l.contains("whoami") {
        if let Some(c) = RE_WIN_ADMIN_LINE.captures(&capped) {
            let full = c
                .get(0)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_else(|| "administrator".to_string());
            return Some((
                "windows".to_string(),
                "Administrator".to_string(),
                full,
                "whoami -> administrator".to_string(),
            ));
        }
        if capped.contains("S-1-5-32-500") {
            return Some((
                "windows".to_string(),
                "Administrator".to_string(),
                "Administrator".to_string(),
                "SID S-1-5-32-500 (Built-in Administrator)".to_string(),
            ));
        }
        if capped
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case("root"))
        {
            return Some((
                os_hint(command, &capped),
                "root".to_string(),
                "root".to_string(),
                "whoami -> root".to_string(),
            ));
        }
    }
    None
}

fn unescape_json_fragment(raw: &str) -> String {
    if let Ok(serde_json::Value::String(s)) = serde_json::from_str(&format!("\"{}\"", raw)) {
        return s;
    }
    raw.replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace("\\r", "\n")
        .replace("\\t", "\t")
        .replace("\\\"", "\"")
        .replace("\\/", "/")
        .replace("\\\\", "\\")
}

/// 从工具审计 `result` 字段提取「标准输出文本 + 返回码」。
/// 兼容 `bash` 的 `rc=N stdout=... stderr=...`、完整或 4000 字节截断后的 JSON 回执（`stdout`/`output`/`returnCode`）、纯文本回显。
/// 绝不把 `stderr` 混入 stdout。
pub fn extract_stdout_from_audit_result(result_raw: &str) -> (Option<i64>, String) {
    let t = result_raw.trim_start();
    if let Some(rest) = t.strip_prefix("rc=") {
        let rc_num: i64 = rest
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<i64>().ok())
            .unwrap_or(-1);
        if let Some(idx) = rest.find(" stdout=") {
            let after = &rest[idx + 8..];
            if let Some((stdout_part, _)) = after.rsplit_once(" stderr=") {
                return (Some(rc_num), stdout_part.to_string());
            }
            return (Some(rc_num), after.to_string());
        }
    }

    if let (Some(s), Some(e)) = (result_raw.find('{'), result_raw.rfind('}')) {
        if e > s {
            if let Ok(v) = serde_json::from_str::<Value>(&result_raw[s..=e]) {
                let rc = ["returnCode", "return_code", "exitCode"]
                    .iter()
                    .find_map(|k| v.get(*k).and_then(|x| x.as_i64()));
                let mut texts: Vec<String> = Vec::new();
                for obj in [Some(&v), v.get("data")] {
                    if let Some(o) = obj.and_then(|x| x.as_object()) {
                        for key in ["stdout", "output"] {
                            if let Some(sv) = o.get(key).and_then(|x| x.as_str()) {
                                if !sv.trim().is_empty() {
                                    texts.push(sv.to_string());
                                }
                            }
                        }
                    }
                }
                if !texts.is_empty() {
                    return (rc, texts.join("\n"));
                }
                if rc.is_some() {
                    return (rc, String::new());
                }
            }
        }
    }

    // 截断 JSON 兜底：正则抓 `"stdout":"..."` 片段并反转义
    let mut fragments: Vec<String> = Vec::new();
    for c in RE_STDOUT_KEY.captures_iter(result_raw) {
        if let Some(m) = c.get(1) {
            let s = unescape_json_fragment(m.as_str());
            if !s.trim().is_empty() {
                fragments.push(s);
            }
        }
    }
    if !fragments.is_empty() {
        return (None, fragments.join("\n"));
    }
    (None, result_raw.to_string())
}

/// 从 JSON 或截断 JSON 参数中提取字符串字段（`biz_tool_audit.arguments` 落库上限 2000 字节，可能截断尾部引号）。
fn arg_string(args_raw: &str, key: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(args_raw) {
        if let Some(s) = v.get(key).and_then(|x| x.as_str()) {
            return s.to_string();
        }
    }
    let pat = format!(r#""{key}"\s*:\s*"((?:[^"\\]|\\.)*)"#);
    if let Ok(re) = Regex::new(&pat) {
        if let Some(c) = re.captures(args_raw) {
            if let Some(m) = c.get(1) {
                return unescape_json_fragment(m.as_str());
            }
        }
    }
    String::new()
}

fn valid_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| p.parse::<u8>().is_ok() && !p.is_empty())
}

fn strip_port(h: &str) -> String {
    let t = h.trim();
    if t.starts_with('[') {
        if let Some(end) = t.find(']') {
            return t[1..end].to_string();
        }
    }
    if let Some((host, port)) = t.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !host.contains(':') {
            return host.to_string();
        }
    }
    t.to_string()
}

/// 判断 shell 命令是否属于「对远端主机执行命令」（排除本地沙箱/宿主机 `id`），并提取远端目标 host。
pub fn command_remote_target_host(command: &str) -> Option<String> {
    let cl = command.to_ascii_lowercase();
    let markers = [
        "ssh ",
        "ssh.exe ",
        "sshpass ",
        "ssh2 ",
        "psexec",
        "wmiexec",
        "smbexec",
        "atexec",
        "evil-winrm",
        "winrm ",
        "winrs ",
        "nxc ",
        "netexec ",
        "crackmapexec",
    ];
    if !markers.iter().any(|m| cl.contains(m)) {
        return None;
    }
    if let Some(c) = RE_AT_HOST.captures(command) {
        let raw = c.get(1).map(|m| m.as_str()).unwrap_or("");
        let h = strip_port(raw);
        if !h.is_empty() {
            return Some(h);
        }
    }
    for c in RE_IPV4.captures_iter(command) {
        if let Some(m) = c.get(1) {
            if valid_ipv4(m.as_str()) {
                return Some(m.as_str().to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeEvidence {
    pub host: String,
    pub os: String,
    pub required_priv: String,
    pub account: String,
    pub source_tool: String,
    pub proof: String,
    pub ref_id: i64,
}

/// 纯函数：解析一行工具执行审计是否包含最高权限证据（不做 Scope 过滤，由上层统一做主机范围过滤）。
pub fn evidence_from_tool_row(
    tool: &str,
    args_raw: &str,
    result_raw: &str,
    audit_id: i64,
) -> Option<PrivilegeEvidence> {
    let tl = tool.trim().to_ascii_lowercase();

    if tl == "ssh_exec" {
        let host = strip_port(&arg_string(args_raw, "host"));
        if host.is_empty() {
            return None;
        }
        let mut cmd = arg_string(args_raw, "command");
        if cmd.trim().is_empty() {
            cmd = "id; hostname".to_string();
        }
        let (rc, out) = extract_stdout_from_audit_result(result_raw);
        // ssh_exec 结果必须为真实 JSON 回执（含 returnCode 或 stdout 键），防自定义同名工具纯文本伪造
        let has_json_shape =
            result_raw.contains("\"returnCode\"") || result_raw.contains("\"stdout\"");
        if !has_json_shape || rc.map(|c| c != 0).unwrap_or(false) {
            return None;
        }
        let (os, req, acc, proof) = parse_privilege_probe_output(&cmd, &out)?;
        return Some(PrivilegeEvidence {
            host,
            os,
            required_priv: req,
            account: acc,
            source_tool: "ssh_exec".into(),
            proof,
            ref_id: audit_id,
        });
    }

    if tl == "bash"
        || tl == "run_bash"
        || tl == "run_tool"
        || result_raw.trim_start().starts_with("rc=")
    {
        let mut cmd = arg_string(args_raw, "command");
        if cmd.trim().is_empty() {
            cmd = arg_string(args_raw, "cmd");
        }
        let host = command_remote_target_host(&cmd)?;
        let (rc, out) = extract_stdout_from_audit_result(result_raw);
        if rc.map(|c| c != 0).unwrap_or(false) {
            return None;
        }
        let (os, req, acc, proof) = parse_privilege_probe_output(&cmd, &out)?;
        return Some(PrivilegeEvidence {
            host,
            os,
            required_priv: req,
            account: acc,
            source_tool: tl,
            proof,
            ref_id: audit_id,
        });
    }

    None
}

/// `task.target` 边界安全匹配（避免 10.0.0.1 误命中 10.0.0.10）。
fn target_mentions_host(target: &str, host: &str) -> bool {
    let hl = host.trim().to_ascii_lowercase();
    if hl.is_empty() {
        return false;
    }
    let mut hay = target.to_ascii_lowercase();
    if let Ok(u) = reqwest::Url::parse(target.trim()) {
        if let Some(h) = u.host_str() {
            if h.eq_ignore_ascii_case(&hl) {
                return true;
            }
        }
        hay = u.to_string();
    }
    for tok in hay.split(|c: char| {
        !c.is_ascii_alphanumeric()
            && c != '.'
            && c != '-'
            && c != ':'
            && c != '_'
            && c != '['
            && c != ']'
    }) {
        let clean = tok.trim_matches(|c| c == '[' || c == ']');
        let clean = strip_port(clean);
        if clean.eq_ignore_ascii_case(&hl) {
            return true;
        }
    }
    false
}

fn host_in_task_scope(state: &AppState, task: &Task, host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let scopes = state.db.list_scopes(task.task_id).unwrap_or_default();
    if ruoyi_domain::scope::scope_allows_host(&scopes, &h) {
        return true;
    }
    if target_mentions_host(&task.target, &h) {
        return true;
    }
    if let Ok(assets) = state.db.list_assets_by_task(task.task_id) {
        for a in assets {
            if a.host.eq_ignore_ascii_case(&h) || a.ip.eq_ignore_ascii_case(&h) {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivilegeGateStatus {
    pub required: bool,
    pub satisfied: bool,
    pub evidences: Vec<PrivilegeEvidence>,
    pub summary: String,
}

/// 汇总当前任务已验证的最高权限证据（按 host+account 去重）。
pub fn evaluate_privilege_gate(state: &AppState, task_id: i64) -> PrivilegeGateStatus {
    let Some(task) = state.db.get_task(task_id).ok().flatten() else {
        return PrivilegeGateStatus {
            required: false,
            satisfied: true,
            evidences: Vec::new(),
            summary: "任务不存在".into(),
        };
    };
    if !privilege_gate_applies(state, &task) {
        return PrivilegeGateStatus {
            required: false,
            satisfied: true,
            evidences: Vec::new(),
            summary: "非内网域渗透任务，最高权限硬闸不适用".into(),
        };
    }

    let mut raw_evs: Vec<PrivilegeEvidence> = Vec::new();
    if let Ok(rows) = state.db.query_json(
        "SELECT audit_id, tool, arguments, result FROM biz_tool_audit WHERE task_id = ? AND status = 'ok' ORDER BY audit_id DESC LIMIT 1500",
        &[json!(task_id)],
    ) {
        for r in rows {
            let tool = r["tool"].as_str().unwrap_or("");
            let args = r["arguments"].as_str().unwrap_or("");
            let res = r["result"].as_str().unwrap_or("");
            let aid = r["audit_id"].as_i64().unwrap_or(0);
            if let Some(ev) = evidence_from_tool_row(tool, args, res, aid) {
                raw_evs.push(ev);
            }
        }
    }

    // C2 implant 真实回传输出（按远端地址 host 绑定，且必须在当前任务 Scope/资产内，防跨任务串证据）
    if let Ok(rows) = state.db.query_json(
        "SELECT t.task_id AS cid, t.command AS cmd, t.output AS out, s.remote_addr AS raddr \
         FROM biz_c2_task t JOIN biz_c2_session s ON t.session_id = s.session_id \
         WHERE t.status = 'done' ORDER BY t.task_id DESC LIMIT 500",
        &[],
    ) {
        for r in rows {
            let cmd = r["cmd"].as_str().unwrap_or("");
            let out = r["out"].as_str().unwrap_or("");
            if !is_priv_probe_command(cmd) {
                continue;
            }
            let raddr = r["raddr"].as_str().unwrap_or("");
            let host = strip_port(raddr);
            if host.is_empty() {
                continue;
            }
            if let Some((os, req, acc, proof)) = parse_privilege_probe_output(cmd, out) {
                raw_evs.push(PrivilegeEvidence {
                    host,
                    os,
                    required_priv: req,
                    account: acc,
                    source_tool: "c2_task".into(),
                    proof,
                    ref_id: r["cid"].as_i64().unwrap_or(0),
                });
            }
        }
    }

    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut evidences: Vec<PrivilegeEvidence> = Vec::new();
    for ev in raw_evs {
        if !host_in_task_scope(state, &task, &ev.host) {
            continue;
        }
        let key = (
            ev.host.to_ascii_lowercase(),
            ev.account.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            evidences.push(ev);
        }
    }

    let satisfied = !evidences.is_empty();
    let summary = if satisfied {
        let items: Vec<String> = evidences
            .iter()
            .map(|e| format!("{}({}/{})", e.host, e.account, e.required_priv))
            .collect();
        format!("最高权限验收证据已达成：{}", items.join("、"))
    } else {
        "内网域渗透验收必要硬约束未满足：尚未在授权目标主机上取得最高权限证据。Linux 必须拿到 root（uid=0(root)），Windows 必须拿到 administrator 权限（whoami 实测 administrator 或 S-1-5-32-500），macOS 等其他 Unix 类推 root；需通过 ssh_exec / 远程 shell（bash 中 ssh、psexec、wmiexec 等）/ run_tool / C2 执行 id 或 whoami 留下真实回执。受阻时请先调用 intel_rescue_intent（引擎也会在受阻时自动触发）检索 HexBrain 情报与漏洞情报提取相似应用/漏洞经验后再尝试。".to_string()
    };

    PrivilegeGateStatus {
        required: true,
        satisfied,
        evidences,
        summary,
    }
}

/// 硬闸校验：适用于内网域渗透且权限未达标时返回 Err。
pub fn enforce_privilege_gate(state: &AppState, task_id: i64) -> Result<(), String> {
    let st = evaluate_privilege_gate(state, task_id);
    if st.required && !st.satisfied {
        Err(format!("[intranet_privilege_gate] {}", st.summary))
    } else {
        Ok(())
    }
}

/// 幂等注入必要验收目标行（已存在同标题行则不重复创建；返回 goal_id）。
pub fn ensure_privilege_goal(state: &AppState, task_id: i64) -> Option<i64> {
    let task = state.db.get_task(task_id).ok().flatten()?;
    if !privilege_gate_applies(state, &task) {
        return None;
    }
    if let Ok(goals) = state.db.list_goals(task_id) {
        for g in goals {
            if g.title.trim() == PRIVILEGE_GATE_GOAL_TITLE {
                return Some(g.goal_id);
            }
        }
    }
    let max_sort = state
        .db
        .query_i64(
            "SELECT COALESCE(MAX(sort), 0) FROM biz_goal WHERE task_id = ?",
            &[json!(task_id)],
        )
        .unwrap_or(0);
    let now = ruoyi_core::time::now_string();
    let gid = state
        .db
        .create_goal(&Goal {
            task_id,
            title: PRIVILEGE_GATE_GOAL_TITLE.to_string(),
            acceptance: PRIVILEGE_GATE_GOAL_ACCEPTANCE.to_string(),
            status: "pending".to_string(),
            goal_met: false,
            sort: max_sort + 1,
            create_time: now.clone(),
            update_time: now,
            ..Default::default()
        })
        .ok()?;
    Some(gid)
}

/// 同步权限必要项 goal 行的状态（唯一依据真实权限证据；LLM 的 prove_goal / 启发式均不能伪造它）。
/// 返回最新硬闸状态。
pub fn sync_privilege_goal_state(state: &AppState, task_id: i64) -> PrivilegeGateStatus {
    let st = evaluate_privilege_gate(state, task_id);
    if st.required {
        if let Some(gid) = ensure_privilege_goal(state, task_id) {
            let now = ruoyi_core::time::now_string();
            let proved_at = if st.satisfied {
                now.clone()
            } else {
                String::new()
            };
            let proof_evidence = if st.satisfied {
                serde_json::to_string(&st.evidences).unwrap_or_else(|_| "[]".into())
            } else {
                String::new()
            };
            let _ = state.db.update(
                "biz_goal",
                "goal_id",
                gid,
                &[
                    ("goal_met", json!(if st.satisfied { 1 } else { 0 })),
                    ("status", json!(if st.satisfied { "met" } else { "unmet" })),
                    ("proved_at", json!(proved_at)),
                    (
                        "proof_evidence",
                        json!(crate::context::truncate_bytes(&proof_evidence, 3500)),
                    ),
                    ("update_time", json!(now)),
                ],
            );
        }
    }
    st
}

/// 供收官 finalize 等直接更新 goal 的位置判断标题归属。
pub fn is_privilege_gate_goal_title(title: &str) -> bool {
    title.trim() == PRIVILEGE_GATE_GOAL_TITLE
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_task(category: &str, name: &str, goal: &str, desc: &str) -> Task {
        Task {
            category: category.into(),
            task_name: name.into(),
            goal: goal.into(),
            description: desc.into(),
            ..Default::default()
        }
    }

    #[test]
    fn intranet_task_identification() {
        assert!(is_intranet_domain_task(&mk_task("内网渗透", "T1", "g", "")));
        assert!(is_intranet_domain_task(&mk_task(
            "内网域渗透",
            "T1",
            "g",
            ""
        )));
        assert!(is_intranet_domain_task(&mk_task(
            "默认",
            "某企业内网域渗透",
            "拿域控",
            ""
        )));
        assert!(!is_intranet_domain_task(&mk_task(
            "Web 渗透",
            "T1",
            "测 SQL 注入",
            ""
        )));
    }

    #[test]
    fn privilege_parser_linux_windows_macos_exact() {
        let r1 =
            parse_privilege_probe_output("id", "uid=0(root) gid=0(root) groups=0(root)").unwrap();
        assert_eq!(r1.0, "linux");
        assert_eq!(r1.1, "root");
        assert_eq!(r1.2, "root");

        assert!(parse_privilege_probe_output("id -u", "0\n").is_some());
        assert!(parse_privilege_probe_output("id -u", "1000\n").is_none());

        assert!(parse_privilege_probe_output("whoami", "root\n").is_some());
        assert!(parse_privilege_probe_output("whoami", "ubuntu\n").is_none());

        let mac = parse_privilege_probe_output("sw_vers; id", "Darwin\nuid=0(root) gid=0(wheel)")
            .unwrap();
        assert_eq!(mac.0, "macos");
        assert_eq!(mac.1, "root");

        let w1 = parse_privilege_probe_output("whoami", "win-dc01\\administrator\r\n").unwrap();
        assert_eq!(w1.0, "windows");
        assert_eq!(w1.1, "Administrator");
        assert_eq!(w1.2, "win-dc01\\administrator");

        let w2 = parse_privilege_probe_output("whoami", "CORP\\Administrator").unwrap();
        assert_eq!(w2.2, "CORP\\Administrator");

        assert!(parse_privilege_probe_output("whoami", "corp\\zhangsan\n").is_none());
        assert!(
            parse_privilege_probe_output(
                "whoami /groups",
                "BUILTIN\\Administrators Alias S-1-5-32-544\nNT AUTHORITY\\INTERACTIVE"
            )
            .is_none()
        );
        assert!(
            parse_privilege_probe_output("net user administrator", "User name administrator")
                .is_none()
        );
        assert!(
            parse_privilege_probe_output("cat /etc/passwd", "root:x:0:0:root:/root:/bin/bash")
                .is_none()
        );
    }

    #[test]
    fn audit_result_extraction_handles_wrapped_truncated_and_rc_formats() {
        // bash rc= 格式（stdout 自身含 " stderr=" 时按最后一个分隔）
        let (rc, out) = extract_stdout_from_audit_result(
            "rc=0 stdout=uid=0(root) stderr=foo stderr= bar stderr=",
        );
        assert_eq!(rc, Some(0));
        assert_eq!(out, "uid=0(root) stderr=foo stderr= bar");

        // ssh_exec wrap_untrusted JSON 且带转义换行
        let wrapped = r#"<UNTRUSTED_TOOL_OUTPUT tool="ssh">{"tool":"ssh","command":"ssh dc whoami","returnCode":0,"stdout":"dc01\\administrator\r\n","stderr":""}</UNTRUSTED_TOOL_OUTPUT>"#;
        let (rc2, out2) = extract_stdout_from_audit_result(wrapped);
        assert_eq!(rc2, Some(0));
        assert_eq!(out2, "dc01\\administrator\r\n");
        assert!(parse_privilege_probe_output("whoami", &out2).is_some());

        // 截断 JSON（末尾无闭合引号与大括号）也能取出 stdout 行
        let truncated = r#"{"tool":"ssh","command":"ssh x whoami","returnCode":0,"stdout":"CORP\\administrator\r\nmore"#;
        let (_, out3) = extract_stdout_from_audit_result(truncated);
        assert!(parse_privilege_probe_output("whoami", &out3).is_some());

        // stderr 里的 uid=0 不算数
        let stderr_only =
            r#"{"returnCode":1,"stdout":"","stderr":"sudo: uid=0(root) not allowed"}"#;
        let (rc4, out4) = extract_stdout_from_audit_result(stderr_only);
        assert_eq!(rc4, Some(1));
        assert!(out4.is_empty());
    }

    #[test]
    fn tool_row_evidence_rejects_local_sandbox_root() {
        assert!(
            evidence_from_tool_row(
                "bash",
                r#"{"command":"id"}"#,
                "rc=0 stdout=uid=0(root) gid=0(root) stderr=",
                1
            )
            .is_none()
        );

        let ev = evidence_from_tool_row(
            "bash",
            r#"{"command":"ssh -o StrictHostKeyChecking=no root@10.0.0.8 'id'"}"#,
            "rc=0 stdout=uid=0(root) gid=0(root) groups=0(root) stderr=",
            2,
        )
        .unwrap();
        assert_eq!(ev.host, "10.0.0.8");
        assert_eq!(ev.required_priv, "root");

        // ssh_exec 默认命令回显 hostname 而非 uid=0 → 不算
        let ev2 = evidence_from_tool_row(
            "ssh_exec",
            r#"{"host":"192.168.1.20","username":"Administrator","command":""}"#,
            r#"{"returnCode":0,"stdout":"192.168.1.20\n"}"#,
            3,
        );
        assert!(ev2.is_none());

        let ev3 = evidence_from_tool_row(
            "ssh_exec",
            r#"{"host":"192.168.1.10","username":"Administrator","command":"whoami"}"#,
            r#"<UNTRUSTED_TOOL_OUTPUT tool="ssh">{"returnCode":0,"stdout":"dc01\\administrator\n","stderr":""}</UNTRUSTED_TOOL_OUTPUT>"#,
            4,
        )
        .unwrap();
        assert_eq!(ev3.os, "windows");
        assert_eq!(ev3.account, "dc01\\administrator");

        // returnCode != 0 不算数
        assert!(
            evidence_from_tool_row(
                "ssh_exec",
                r#"{"host":"192.168.1.11","username":"root","command":"id"}"#,
                r#"{"returnCode":255,"stdout":"uid=0(root)"}"#,
                5,
            )
            .is_none()
        );

        // run_tool 远程 nxc/ssh 执行
        let ev6 = evidence_from_tool_row(
            "run_tool",
            r#"{"command":"nxc smb 10.0.0.9 -x whoami"}"#,
            r#"{"returnCode":0,"stdout":"CORP\\Administrator\n"}"#,
            6,
        )
        .unwrap();
        assert_eq!(ev6.host, "10.0.0.9");
        assert_eq!(ev6.os, "windows");
    }

    #[test]
    fn target_host_boundary_matching() {
        assert!(target_mentions_host("10.0.0.5", "10.0.0.5"));
        assert!(!target_mentions_host("10.0.0.10", "10.0.0.1"));
        assert!(target_mentions_host(
            "http://dc01.corp.local:8080/",
            "dc01.corp.local"
        ));
        assert!(target_mentions_host(
            "targets: 10.0.0.5, 10.0.0.6",
            "10.0.0.6"
        ));
    }
}
