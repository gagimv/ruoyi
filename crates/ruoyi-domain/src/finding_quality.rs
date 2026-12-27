//! 机器可验证的漏洞报告 / 证据结构检查（不做“漏洞是否真实”的主观猜测）。
//!
//! 规则思想移植自 Decepticon（Apache-2.0）`tools/reporting/finding_quality.py` 并映射到 ruoyi 模型：
//! - `result_kind`（vulnerability / negative_result / observation）与 `verification_status`
//!   （verified / false_positive / unverified）分离；非漏洞或 false_positive 不得携带 CVSS 向量/分数；
//! - 提供 CVSS 向量时必须与重算分数、severity 等级严格一致（阻止“嘴上说 Critical，向量算出来只有 4.3”）；
//! - 已验证漏洞必须有落库证据引用、Summary/详情与 Remediation，且验证结论需附 verification_rationale。

use crate::cvss::{score_vector, severity_code};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FindingQualityInput {
    pub title: String,
    pub severity: String,
    /// vulnerability | negative_result | observation
    pub result_kind: String,
    /// verified | false_positive | unverified | "" (未走独立验证流程)
    pub verification_status: String,
    pub verification_rationale: String,
    pub cvss_vector: String,
    pub cvss_score: f64,
    pub evidence_count: i64,
    pub traffic_binding_count: i64,
    pub summary: String,
    pub detail: String,
    pub remediation: String,
    /// 收尾成稿门禁（true 时要求 remediation / detail 等完整段落字段非空）
    pub for_report_complete: bool,
}

/// 返回错误列表（空数组 = 通过所有机器可验证不变量）。
pub fn check_finding_quality(input: &FindingQualityInput) -> Vec<String> {
    let mut errors = Vec::new();
    let kind = if input.result_kind.trim().is_empty() {
        "vulnerability"
    } else {
        input.result_kind.trim()
    };
    if !["vulnerability", "negative_result", "observation"].contains(&kind) {
        errors.push(format!(
            "result_kind 非法（{kind}），仅允许 vulnerability/negative_result/observation"
        ));
    }
    let verdict = input.verification_status.trim();
    if !verdict.is_empty() && !["verified", "false_positive", "unverified"].contains(&verdict) {
        errors.push(format!(
            "verification_status 非法（{verdict}），仅允许 verified/false_positive/unverified"
        ));
    }
    if verdict == "verified" && input.verification_rationale.trim().is_empty() {
        errors.push("verification_status=verified 时必须填写非空 verification_rationale".into());
    }
    if input.title.trim().chars().count() < 2 {
        errors.push("漏洞标题不能为空且至少 2 个字符".into());
    }

    let non_vuln = kind != "vulnerability" || verdict == "false_positive";
    if non_vuln && (!input.cvss_vector.trim().is_empty() || input.cvss_score != 0.0) {
        errors.push(
            "非漏洞（observation/negative_result）或 false_positive 结果不得携带 CVSS 分数或向量"
                .into(),
        );
    }

    if !input.cvss_vector.trim().is_empty() {
        match score_vector(input.cvss_vector.trim()) {
            Ok(sc) => {
                let expected_score = sc["environmental_score"]
                    .as_f64()
                    .or_else(|| sc["base_score"].as_f64())
                    .unwrap_or(0.0);
                if (input.cvss_score - expected_score).abs() > 1e-6 {
                    errors.push(format!(
                        "CVSS 分数 ({}) 与向量重算分数 ({expected_score}) 不一致；请使用 cvss_score 计算值",
                        input.cvss_score
                    ));
                }
                if severity_code(expected_score) != input.severity.trim().to_ascii_lowercase() {
                    errors.push(format!(
                        "severity ({}) 与 CVSS 向量对应等级 ({}) 不一致",
                        input.severity,
                        severity_code(expected_score)
                    ));
                }
            }
            Err(e) => errors.push(format!("CVSS 3.1 向量非法：{e}")),
        }
    }

    if kind == "vulnerability" {
        if input.evidence_count + input.traffic_binding_count <= 0 {
            errors.push(
                "漏洞必须至少关联一条已保存证据（evidence）或流量证据绑定（traffic binding）"
                    .into(),
            );
        }
        if input.summary.trim().is_empty() {
            errors.push("漏洞摘要（summary）不能为空".into());
        }
        if input.for_report_complete {
            if input.detail.trim().is_empty() {
                errors.push("成稿报告必须填写漏洞详情与独立复现步骤（detail）".into());
            }
            if input.remediation.trim().is_empty() {
                errors.push("成稿报告必须填写修复建议（remediation）".into());
            }
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_base() -> FindingQualityInput {
        FindingQualityInput {
            title: "SSRF 可读取内网元数据".into(),
            severity: "high".into(),
            result_kind: "vulnerability".into(),
            verification_status: "verified".into(),
            verification_rationale: "正向请求返回角色凭据，阴性对照无凭据".into(),
            cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".into(),
            cvss_score: 7.5,
            evidence_count: 1,
            traffic_binding_count: 1,
            summary: "SSRF 读取内网".into(),
            detail: "复现步骤".into(),
            remediation: "限制出站".into(),
            for_report_complete: true,
        }
    }

    #[test]
    fn valid_vulnerability_passes_and_inconsistencies_fail() {
        assert!(check_finding_quality(&valid_base()).is_empty());

        let mut bad_score = valid_base();
        bad_score.cvss_score = 9.8;
        assert!(
            check_finding_quality(&bad_score)
                .iter()
                .any(|e| e.contains("不一致"))
        );

        let mut bad_sev = valid_base();
        bad_sev.severity = "critical".into();
        assert!(
            check_finding_quality(&bad_sev)
                .iter()
                .any(|e| e.contains("severity"))
        );

        let mut neg_with_cvss = valid_base();
        neg_with_cvss.result_kind = "negative_result".into();
        assert!(
            check_finding_quality(&neg_with_cvss)
                .iter()
                .any(|e| e.contains("CVSS"))
        );

        let mut no_ev = valid_base();
        no_ev.evidence_count = 0;
        no_ev.traffic_binding_count = 0;
        assert!(
            check_finding_quality(&no_ev)
                .iter()
                .any(|e| e.contains("证据"))
        );

        let mut no_rat = valid_base();
        no_rat.verification_rationale = " ".into();
        assert!(
            check_finding_quality(&no_rat)
                .iter()
                .any(|e| e.contains("verification_rationale"))
        );

        let mut neg_ok = valid_base();
        neg_ok.result_kind = "negative_result".into();
        neg_ok.cvss_vector.clear();
        neg_ok.cvss_score = 0.0;
        neg_ok.severity = "info".into();
        neg_ok.evidence_count = 0;
        assert!(check_finding_quality(&neg_ok).is_empty());
    }
}
