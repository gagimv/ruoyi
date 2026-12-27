//! 独立验证闭环与覆盖台账纯函数（Decepticon 移植批次 2）。
//!
//! 思想来源（Apache-2.0）：Decepticon `finding_verifier` / `validate_workspace_finding`
//! / `finding_quality.py` / `coverage_ledger.py` / `finish_gate.rs`，按 ruoyi 数据模型重写为纯函数：
//! - `verification_status`（verified / false_positive / unverified）、`result_kind`
//!   （vulnerability / negative_result / observation / hypothesis）与 `report_status` 相互独立；
//! - 正负对照执行判定：阳性必须命中 `success_patterns`，阴性必须不命中 `success_patterns`
//!   （且若给了 `negative_patterns` 则必须命中）；阳性阴性同时命中说明 oracle 无区分度，
//!   结论只能是 `unverified`，不能冒充 `verified`；
//! - 漏洞内容哈希绑定 verdict：内容变更后旧 verdict 自动失效（回到 `unverified`）；
//! - 覆盖台账 `surface × risk_area (+ vector/actor)` frontier cell 的状态/结果合法性，
//!   以及收尾硬门禁违规项计算。

use ruoyi_core::crypto::sha256_hex;
use serde::{Deserialize, Serialize};

pub const RESULT_KINDS: &[&str] = &[
    "vulnerability",
    "negative_result",
    "observation",
    "hypothesis",
];
pub const VERIFICATION_STATUSES: &[&str] = &["unverified", "verified", "false_positive"];
pub const REPORT_STATUSES: &[&str] = &[
    "draft",
    "triaged",
    "reported",
    "accepted",
    "rejected",
    "duplicate",
    "informational",
];
pub const PROGRAM_ELIGIBILITIES: &[&str] = &[
    "unknown",
    "eligible",
    "ineligible",
    "out_of_scope",
    "duplicate",
];
pub const NOVELTY_STATUSES: &[&str] = &["unknown", "novel", "known", "duplicate"];
pub const COVERAGE_STATES: &[&str] = &["untested", "running", "tested", "waived"];
pub const COVERAGE_OUTCOMES: &[&str] = &[
    "reported",
    "no_issue_found",
    "ruled_out",
    "not_applicable",
    "needs_follow_up",
];

fn parse_enum(value: &str, allowed: &[&'static str], field: &str) -> Result<&'static str, String> {
    let v = value.trim().to_ascii_lowercase();
    for a in allowed {
        if *a == v {
            return Ok(*a);
        }
    }
    Err(format!(
        "{field} 非法（{value}），仅允许 {}",
        allowed.join("/")
    ))
}

pub fn parse_result_kind(v: &str) -> Result<&'static str, String> {
    parse_enum(v, RESULT_KINDS, "result_kind")
}

pub fn parse_verification_status(v: &str) -> Result<&'static str, String> {
    parse_enum(v, VERIFICATION_STATUSES, "verification_status")
}

pub fn parse_report_status(v: &str) -> Result<&'static str, String> {
    parse_enum(v, REPORT_STATUSES, "report_status")
}

pub fn parse_program_eligibility(v: &str) -> Result<&'static str, String> {
    parse_enum(v, PROGRAM_ELIGIBILITIES, "program_eligibility")
}

pub fn parse_novelty_status(v: &str) -> Result<&'static str, String> {
    parse_enum(v, NOVELTY_STATUSES, "novelty_status")
}

pub fn parse_coverage_state(v: &str) -> Result<&'static str, String> {
    parse_enum(v, COVERAGE_STATES, "state")
}

pub fn parse_coverage_outcome(v: &str) -> Result<&'static str, String> {
    parse_enum(v, COVERAGE_OUTCOMES, "outcome")
}

/// 漏洞内容快照（用于 verdict 绑定的内容哈希）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FindingContent {
    pub title: String,
    pub cwe: String,
    pub severity: String,
    pub evidence_level: String,
    pub summary: String,
    pub detail: String,
    pub remediation: String,
    pub cvss_vector: String,
}

/// 规范化后的漏洞内容哈希：任一正文/定级/向量字段变化都会改变哈希，使旧 verdict 失效。
pub fn finding_content_hash(c: &FindingContent) -> String {
    let norm = [
        c.title.trim().to_lowercase(),
        c.cwe.trim().to_uppercase(),
        c.severity.trim().to_lowercase(),
        c.evidence_level.trim().to_uppercase(),
        c.summary.trim().to_string(),
        c.detail.trim().to_string(),
        c.remediation.trim().to_string(),
        c.cvss_vector.trim().to_string(),
    ]
    .join("\u{1f}");
    sha256_hex(norm.as_bytes())
}

/// 一次对照命令的执行结果。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ControlRun {
    pub stdout: String,
    pub stderr: String,
    pub return_code: i64,
}

impl ControlRun {
    fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }
}

/// 正负对照判定结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlEvaluation {
    /// verified | false_positive | unverified
    pub verdict: String,
    /// 阳性/阴性是否具有区分度（阴性未命中 success_patterns 且阳性命中）
    pub discriminating: bool,
    pub positive_matched: Vec<String>,
    pub negative_matched: Vec<String>,
    pub negative_success_matched: Vec<String>,
    pub reason: String,
}

fn match_patterns(haystack: &str, patterns: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in patterns {
        let p = p.trim();
        if !p.is_empty() && haystack.contains(p) && !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// 评估阳性 PoC 与（可选）竞争良性解释的阴性对照。
///
/// - 阳性：`return_code == 0` 且至少命中一个 `success_patterns`；
/// - 阴性（提供时）：不得命中任何 `success_patterns`；若提供了 `negative_patterns` 则须至少命中一个；
/// - 阳性未命中 → `unverified`（未复现，不能断言漏洞存在或不存在）；
/// - 阴性命中 success 模式 → 无区分度 → `unverified`；
/// - 缺阴性对照 → 最多 `unverified`（独立验证要求阴性对照）。
pub fn evaluate_controls(
    positive: &ControlRun,
    negative: Option<&ControlRun>,
    success_patterns: &[String],
    negative_patterns: &[String],
) -> ControlEvaluation {
    let pos_matched = match_patterns(&positive.combined(), success_patterns);
    let mut result = ControlEvaluation {
        verdict: "unverified".into(),
        discriminating: false,
        positive_matched: pos_matched.clone(),
        negative_matched: Vec::new(),
        negative_success_matched: Vec::new(),
        reason: String::new(),
    };
    if success_patterns.iter().all(|p| p.trim().is_empty()) {
        result.reason = "success_patterns 为空：没有可判定的阳性信号，无法验证".into();
        return result;
    }
    if positive.return_code != 0 || pos_matched.is_empty() {
        result.reason = format!(
            "阳性复现未命中：return_code={}，命中成功特征 {} 条（需 rc=0 且命中至少 1 条）",
            positive.return_code,
            pos_matched.len()
        );
        return result;
    }
    let Some(neg) = negative else {
        result.reason = "阳性复现命中，但缺少阴性对照（竞争良性解释），不能判为 verified".into();
        return result;
    };
    let neg_matched = match_patterns(&neg.combined(), negative_patterns);
    let neg_success = match_patterns(&neg.combined(), success_patterns);
    let neg_matched_empty = neg_matched.is_empty();
    result.negative_matched = neg_matched;
    result.negative_success_matched = neg_success.clone();
    if !neg_success.is_empty() {
        result.reason = format!(
            "阴性对照同样命中成功特征（{}）：oracle 无区分度，不能判定漏洞成立",
            neg_success.join(" | ")
        );
        return result;
    }
    if !negative_patterns.iter().all(|p| p.trim().is_empty()) && neg_matched_empty {
        result.reason = "阴性对照未命中任何 negative_patterns，对照未按预期生效".into();
        return result;
    }
    result.verdict = "verified".into();
    result.discriminating = true;
    result.reason = "阳性复现命中成功特征，阴性对照未命中成功特征，对照具备区分度".into();
    result
}

/// 覆盖台账 cell 主键（surface × risk_area × vector × actor 归一）。
pub fn coverage_cell_key(surface: &str, risk_area: &str, vector: &str, actor: &str) -> String {
    let parts = [surface, risk_area, vector, actor].map(|s| {
        s.trim()
            .to_lowercase()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    });
    format!("{}|{}|{}|{}", parts[0], parts[1], parts[2], parts[3])
}

/// 覆盖台账 cell 写入前的合法性校验。
pub fn validate_coverage_cell(
    state: &str,
    outcome: &str,
    note: &str,
    evidence_ref: &str,
    waive_reason: &str,
) -> Result<(&'static str, &'static str), String> {
    let st = parse_coverage_state(state)?;
    let oc = if outcome.trim().is_empty() {
        ""
    } else {
        parse_coverage_outcome(outcome)?
    };
    match st {
        "untested" | "running" => {
            if !oc.is_empty() {
                return Err(format!("state={st} 的覆盖单元不得填写 outcome"));
            }
        }
        "tested" => {
            if oc.is_empty() {
                return Err("state=tested 必须填写 outcome（reported/no_issue_found/ruled_out/not_applicable/needs_follow_up）".into());
            }
            match oc {
                "no_issue_found" | "ruled_out" | "not_applicable" => {
                    if evidence_ref.trim().is_empty() && note.trim().is_empty() {
                        return Err(format!(
                            "outcome={oc} 为阴性/不适用结论，必须提供 evidence_ref 或说明性 note"
                        ));
                    }
                }
                "needs_follow_up" if note.trim().is_empty() => {
                    return Err("outcome=needs_follow_up 必须填写 note 说明待跟进事项".into());
                }
                _ => {}
            }
        }
        "waived" if waive_reason.trim().is_empty() => {
            return Err("state=waived 必须填写 waive_reason（豁免审批留痕）".into());
        }
        _ => {}
    }
    Ok((st, oc))
}

/// 覆盖台账一行（供收尾门禁计算）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CoverageCellView {
    pub surface: String,
    pub risk_area: String,
    pub state: String,
    pub outcome: String,
}

/// 收尾硬门禁违规项：空数组 = 通过。
/// - 不得存在 untested / running 的 frontier 单元；
/// - 不得存在 needs_follow_up 未闭环单元；
/// - `unverified_findings` 为尚未独立验证通过的漏洞型 finding 数（必须为 0）；
/// - 显式开启门禁时台账不得为空。
pub fn finish_gate_violations(cells: &[CoverageCellView], unverified_findings: i64) -> Vec<String> {
    let mut out = Vec::new();
    if cells.is_empty() {
        out.push(
            "覆盖台账为空：需先用 coverage_cell_update 登记 surface × risk_area 覆盖单元".into(),
        );
    }
    let untested: Vec<String> = cells
        .iter()
        .filter(|c| c.state == "untested" || c.state == "running")
        .map(|c| format!("{} × {}", c.surface, c.risk_area))
        .collect();
    if !untested.is_empty() {
        out.push(format!(
            "仍有 {} 个覆盖单元未完成测试（untested/running）：{}",
            untested.len(),
            untested
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("；")
        ));
    }
    let follow: Vec<String> = cells
        .iter()
        .filter(|c| c.state == "tested" && c.outcome == "needs_follow_up")
        .map(|c| format!("{} × {}", c.surface, c.risk_area))
        .collect();
    if !follow.is_empty() {
        out.push(format!(
            "仍有 {} 个覆盖单元处于 needs_follow_up：{}",
            follow.len(),
            follow
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("；")
        ));
    }
    if unverified_findings > 0 {
        out.push(format!(
            "仍有 {unverified_findings} 个漏洞型发现未通过独立验证（verification_status<>verified），请先调用 verify_finding"
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_hash_changes_when_content_changes() {
        let a = FindingContent {
            title: "SSRF".into(),
            cwe: "cwe-918".into(),
            severity: "high".into(),
            evidence_level: "L3".into(),
            summary: "s".into(),
            detail: "d".into(),
            remediation: "r".into(),
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".into(),
        };
        let b = FindingContent {
            title: "SSRF".into(),
            cwe: "CWE-918".into(),
            severity: "HIGH".into(),
            evidence_level: "l3".into(),
            summary: "s".into(),
            detail: "d".into(),
            remediation: "r".into(),
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".into(),
        };
        assert_eq!(finding_content_hash(&a), finding_content_hash(&b));
        let mut c = b.clone();
        c.detail = "d2".into();
        assert_ne!(finding_content_hash(&a), finding_content_hash(&c));
    }

    #[test]
    fn controls_require_discriminating_negative() {
        let pats = vec!["root:x:0:0".to_string()];
        let neg_pats = vec!["error".to_string()];
        let pos = ControlRun {
            stdout: "root:x:0:0:/root".into(),
            stderr: String::new(),
            return_code: 0,
        };
        let neg = ControlRun {
            stdout: "no such file error".into(),
            stderr: String::new(),
            return_code: 1,
        };
        let ok = evaluate_controls(&pos, Some(&neg), &pats, &neg_pats);
        assert_eq!(ok.verdict, "verified");
        assert!(ok.discriminating);

        // 缺阴性对照 → 不能 verified
        let no_neg = evaluate_controls(&pos, None, &pats, &neg_pats);
        assert_eq!(no_neg.verdict, "unverified");
        assert!(!no_neg.discriminating);

        // 阴性也命中成功特征 → 无区分度
        let bad_neg = ControlRun {
            stdout: "root:x:0:0".into(),
            stderr: String::new(),
            return_code: 0,
        };
        let nd = evaluate_controls(&pos, Some(&bad_neg), &pats, &neg_pats);
        assert_eq!(nd.verdict, "unverified");
        assert!(!nd.discriminating);
        assert!(!nd.negative_success_matched.is_empty());

        // 阳性未命中
        let bad_pos = ControlRun {
            stdout: "forbidden".into(),
            stderr: String::new(),
            return_code: 0,
        };
        let np = evaluate_controls(&bad_pos, Some(&neg), &pats, &neg_pats);
        assert_eq!(np.verdict, "unverified");

        // 空 success_patterns 无法判定
        let empty = evaluate_controls(&pos, Some(&neg), &[], &neg_pats);
        assert_eq!(empty.verdict, "unverified");
    }

    #[test]
    fn coverage_cell_validation_rules() {
        assert!(validate_coverage_cell("untested", "", "", "", "").is_ok());
        assert!(validate_coverage_cell("untested", "reported", "", "", "").is_err());
        assert!(validate_coverage_cell("tested", "", "", "", "").is_err());
        assert!(validate_coverage_cell("tested", "no_issue_found", "", "", "").is_err());
        assert!(validate_coverage_cell("tested", "no_issue_found", "no issue", "", "").is_ok());
        assert!(validate_coverage_cell("tested", "no_issue_found", "", "ev-1", "").is_ok());
        assert!(validate_coverage_cell("tested", "needs_follow_up", "", "", "").is_err());
        assert!(validate_coverage_cell("tested", "needs_follow_up", "todo", "", "").is_ok());
        assert!(validate_coverage_cell("waived", "", "", "", "").is_err());
        assert!(validate_coverage_cell("waived", "", "", "", "risk accepted").is_ok());
        assert!(validate_coverage_cell("bogus", "", "", "", "").is_err());
        assert!(validate_coverage_cell("tested", "bogus", "x", "", "").is_err());
    }

    #[test]
    fn finish_gate_violations_collects_all_blockers() {
        let cells = vec![
            CoverageCellView {
                surface: "api".into(),
                risk_area: "idor".into(),
                state: "tested".into(),
                outcome: "no_issue_found".into(),
            },
            CoverageCellView {
                surface: "web".into(),
                risk_area: "ssti".into(),
                state: "untested".into(),
                outcome: "".into(),
            },
        ];
        let v = finish_gate_violations(&cells, 2);
        assert_eq!(v.len(), 2);
        assert!(v[0].contains("untested"));
        assert!(v[1].contains("2 个漏洞型发现"));

        let ok = vec![CoverageCellView {
            surface: "api".into(),
            risk_area: "idor".into(),
            state: "tested".into(),
            outcome: "no_issue_found".into(),
        }];
        assert!(finish_gate_violations(&ok, 0).is_empty());
        assert!(!finish_gate_violations(&[], 0).is_empty());
    }

    #[test]
    fn enums_parse_strictly() {
        assert_eq!(parse_result_kind("Vulnerability").unwrap(), "vulnerability");
        assert!(parse_result_kind("nope").is_err());
        assert_eq!(parse_verification_status("verified").unwrap(), "verified");
        assert!(parse_verification_status("confirmed").is_err());
        assert_eq!(parse_report_status("triaged").unwrap(), "triaged");
        assert!(parse_report_status("confirmed").is_err());
        assert_eq!(parse_novelty_status("novel").unwrap(), "novel");
        assert_eq!(
            coverage_cell_key(" API ", "IDOR", "http", "Worker"),
            "api|idor|http|worker"
        );
    }
}
