//! Decepticon 移植批次 1 工具：CVSS 3.1 计算、报告结构质量检查、技能内容校验，
//! 以及 ADCS / 云 IAM / S3 / user-data / tfstate / K8s / 二进制初筛纯离线分析工具。
//!
//! 全部工具均为本地确定性计算，不发外部网络请求；读取任务文件严格限制在任务 `workdir` 内。

use super::agent_tools_ext::a_bool;
use super::*;
use ruoyi_domain::ad_offline;
use ruoyi_domain::binary_offline;
use ruoyi_domain::cloud_offline;
use ruoyi_domain::cvss;
use ruoyi_domain::finding_quality::{FindingQualityInput, check_finding_quality};
use ruoyi_domain::skill_audit;
use std::io::Read;

pub(super) fn audit_tool_specs() -> Vec<Value> {
    vec![
        tool(
            "cvss_score",
            "Compute official CVSS 3.1 score and severity band from a vector (compute, don't guess). Supports Base, Temporal and Environmental metrics.",
            json!({"vector": {"type": "string", "description": "e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}),
            &["vector"],
        ),
        tool(
            "check_finding_quality",
            "Check machine-verifiable finding/report invariants: CVSS vector vs score/severity consistency, result_kind vs CVSS, verification rationale and saved evidence references.",
            json!({
                "finding_id": {"type": "integer", "description": "Optional task finding id to inspect"},
                "cvss_vector": {"type": "string"},
                "result_kind": {"type": "string"},
                "verification_rationale": {"type": "string"},
                "for_report_complete": {"type": "boolean"}
            }),
            &[],
        ),
        tool(
            "audit_skill_content",
            "Validate SKILL.md YAML frontmatter against canonical skill schema (subdomain aliases, MITRE formats, attribution, capability_contract, required fields).",
            json!({
                "name": {"type": "string"},
                "content": {"type": "string", "description": "Full SKILL.md text with --- frontmatter"}
            }),
            &["content"],
        ),
        tool(
            "adcs_analyze",
            "Offline ADCS ESC1-ESC13 rule analysis from `certipy find -json` JSON output (no BloodHound CE required).",
            json!({"certipy_json": {"type": "string", "description": "certipy find --json output JSON string"}}),
            &["certipy_json"],
        ),
        tool(
            "iam_policy_audit",
            "Audit an AWS IAM policy JSON for wildcard actions/resources, NotAction near-wildcards and Rhino-style privilege escalation primitives.",
            json!({"policy_json": {"type": "string"}}),
            &["policy_json"],
        ),
        tool(
            "s3_buckets_from_text",
            "Extract S3 bucket names referenced in arbitrary text/URLs (s3://, virtual-hosted and path-style URLs).",
            json!({"text": {"type": "string"}}),
            &["text"],
        ),
        tool(
            "user_data_secrets",
            "Scan EC2 user-data / cloud-init text for embedded secret patterns (AKIA keys, private keys, tokens, password literals).",
            json!({"text": {"type": "string"}}),
            &["text"],
        ),
        tool(
            "tfstate_audit",
            "Audit a Terraform state file for plaintext secrets, sensitive outputs and resource/provider metadata (pass tfstate_json or task workspace path).",
            json!({"tfstate_json": {"type": "string"}, "path": {"type": "string", "description": "Task workspace relative path or container /workspace path"}}),
            &[],
        ),
        tool(
            "k8s_audit",
            "Audit Kubernetes manifests (JSON or --- separated YAML) for wildcard RBAC, privileged containers, host namespaces, dangerous hostPath/capabilities and literal secrets.",
            json!({"manifest": {"type": "string"}}),
            &["manifest"],
        ),
        tool(
            "binary_identify",
            "Identify ELF/PE/Mach-O binary architecture, bitness, entry point, NX/PIE/RELRO/Canary mitigations and packer entropy hints from task workspace file (offline, instant).",
            json!({"path": {"type": "string", "description": "Relative path under task workspace or container /workspace path"}}),
            &["path"],
        ),
    ]
}

impl AgentToolExecutor {
    /// 将工作目录相对路径或容器内 `/workspace/...` 路径解析为宿主任务目录内的真实文件（防目录穿越）。
    fn resolve_audit_path(&self, raw: &str) -> Result<std::path::PathBuf, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("path 不能为空".into());
        }
        let base =
            std::fs::canonicalize(&self.workdir).map_err(|e| format!("任务工作目录不可用: {e}"))?;
        let rel = trimmed
            .strip_prefix("/workspace/")
            .map(str::to_string)
            .or_else(|| {
                if trimmed == "/workspace" {
                    Some(String::new())
                } else {
                    None
                }
            });
        let candidate = match rel {
            Some(r) => base.join(r),
            None => {
                let p = std::path::Path::new(trimmed);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base.join(p)
                }
            }
        };
        let canon = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("任务工作目录内未找到文件 {trimmed}: {e}"))?;
        if !canon.starts_with(&base) {
            return Err(format!(
                "path {trimmed} 不在当前任务工作目录内，已拒绝跨任务读取"
            ));
        }
        Ok(canon)
    }

    pub(super) fn dispatch_audit_tool(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Result<String, String> {
        match tool_name {
            "cvss_score" => Ok(cvss::cvss_score_value(&a_str(args, "vector")).to_string()),
            "check_finding_quality" => {
                let fid = a_i64(args, "finding_id");
                let mut input = FindingQualityInput::default();
                if fid > 0 {
                    let mut f = self
                        .state
                        .db
                        .get_finding(fid)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("漏洞 #{fid} 不存在"))?;
                    if self.task_id > 0 && f.task_id != self.task_id {
                        return Err(format!("漏洞 #{fid} 不属于当前任务，禁止跨任务检查"));
                    }
                    if f.evidence_ids.is_empty() {
                        if let Some(row) = self
                            .state
                            .db
                            .query_one(
                                "SELECT evidence_ids AS ids FROM biz_finding WHERE finding_id = ?",
                                &[json!(fid)],
                            )
                            .unwrap_or(None)
                        {
                            let ids_str = row["ids"].as_str().unwrap_or("[]");
                            if let Ok(ids) = serde_json::from_str::<Vec<i64>>(ids_str) {
                                f.evidence_ids = ids;
                            }
                        }
                    }
                    let bound = self
                        .state
                        .db
                        .query_i64(
                            "SELECT COUNT(*) FROM biz_finding_traffic WHERE finding_id = ?",
                            &[json!(fid)],
                        )
                        .unwrap_or(0);
                    input.title = f.title;
                    input.severity = f.severity;
                    input.verification_status = "verified".into();
                    input.verification_rationale = "已绑定证据复核".into();
                    input.evidence_count = f.evidence_ids.len() as i64;
                    input.traffic_binding_count = bound;
                    input.summary = f.summary;
                    input.detail = f.detail;
                    input.remediation = f.remediation;
                    let cv_col = self
                        .state
                        .db
                        .query_one(
                            "SELECT cvss, cvss_vector AS vec FROM biz_finding WHERE finding_id = ?",
                            &[json!(fid)],
                        )
                        .unwrap_or(None);
                    if let Some(r) = cv_col {
                        input.cvss_score = r["cvss"].as_f64().unwrap_or(0.0);
                        input.cvss_vector = r["vec"].as_str().unwrap_or("").to_string();
                    }
                }
                if args.get("cvss_vector").is_some() {
                    input.cvss_vector = a_str(args, "cvss_vector");
                    if let Ok(sc) = cvss::score_vector(&input.cvss_vector) {
                        input.cvss_score = sc["environmental_score"].as_f64().unwrap_or(0.0);
                    }
                }
                if args.get("result_kind").is_some() {
                    input.result_kind = a_str(args, "result_kind");
                }
                if args.get("verification_rationale").is_some() {
                    input.verification_rationale = a_str(args, "verification_rationale");
                }
                if args.get("for_report_complete").is_some() {
                    input.for_report_complete = a_bool(args, "for_report_complete");
                }
                let errors = check_finding_quality(&input);
                Ok(json!({
                    "valid": errors.is_empty(),
                    "ok": errors.is_empty(),
                    "errors": errors,
                })
                .to_string())
            }
            "audit_skill_content" => {
                let name = {
                    let n = a_str(args, "name");
                    if n.trim().is_empty() {
                        "custom".into()
                    } else {
                        n.trim().to_string()
                    }
                };
                let safe: String = name
                    .chars()
                    .filter(|c| c.is_alphanumeric() || *c == '-' || *c == '_')
                    .collect();
                let content = a_str(args, "content");
                let path = format!("skills/custom/{safe}/SKILL.md");
                let violations = skill_audit::validate_skill_file(&path, &content);
                let errors: Vec<Value> = violations
                    .iter()
                    .map(|v| json!({"rule": v.rule_id.as_str(), "detail": v.detail}))
                    .collect();
                Ok(json!({
                    "valid": violations.is_empty(),
                    "count": violations.len(),
                    "violations": errors,
                })
                .to_string())
            }
            "adcs_analyze" => Ok(wrap_untrusted(
                "adcs_analyze",
                &ad_offline::analyze_adcs(&a_str(args, "certipy_json")).to_string(),
            )),
            "iam_policy_audit" => Ok(wrap_untrusted(
                "iam_policy_audit",
                &cloud_offline::iam_policy_audit(&a_str(args, "policy_json")).to_string(),
            )),
            "s3_buckets_from_text" => Ok(wrap_untrusted(
                "s3_buckets_from_text",
                &cloud_offline::s3_buckets_from_text(&a_str(args, "text")).to_string(),
            )),
            "user_data_secrets" => Ok(wrap_untrusted(
                "user_data_secrets",
                &cloud_offline::user_data_secrets(&a_str(args, "text")).to_string(),
            )),
            "tfstate_audit" => {
                let raw_json = a_str(args, "tfstate_json");
                let text = if !raw_json.trim().is_empty() {
                    raw_json
                } else {
                    let p = self.resolve_audit_path(&a_str(args, "path"))?;
                    let f = std::fs::File::open(&p).map_err(|e| format!("读取失败: {e}"))?;
                    let mut buf = String::new();
                    f.take(16 * 1024 * 1024)
                        .read_to_string(&mut buf)
                        .map_err(|e| format!("读取 tfstate 失败: {e}"))?;
                    buf
                };
                Ok(wrap_untrusted(
                    "tfstate_audit",
                    &cloud_offline::tfstate_audit(&text).to_string(),
                ))
            }
            "k8s_audit" => Ok(wrap_untrusted(
                "k8s_audit",
                &cloud_offline::k8s_audit(&a_str(args, "manifest")).to_string(),
            )),
            "binary_identify" => {
                let raw_path = a_str(args, "path");
                let p = self.resolve_audit_path(&raw_path)?;
                let meta = std::fs::metadata(&p).map_err(|e| format!("stat 失败: {e}"))?;
                if !meta.is_file() {
                    return Err("path 必须指向文件".into());
                }
                let f = std::fs::File::open(&p).map_err(|e| format!("打开文件失败: {e}"))?;
                let mut buf = Vec::new();
                f.take(64 * 1024)
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("读取样本失败: {e}"))?;
                let v = binary_offline::identify_binary_bytes(&buf, meta.len(), &raw_path);
                Ok(wrap_untrusted("binary_identify", &v.to_string()))
            }
            _ => Err(format!("unknown audit tool {tool_name}")),
        }
    }
}
