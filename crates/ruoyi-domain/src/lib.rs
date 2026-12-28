//! ruoyi-domain — ruoyi 业务领域层（纯逻辑，无 IO）。
//!
//! 核心不变量：
//! - 范围控制：授权谓词 = `state='approved' AND source<>'auto'`；覆盖谓词 = `state IN ('approved','coverage')`
//! - 拦截规则：命令 / HTTP / 资产三类确定性匹配（block > ask > log）+ 启发式安全裁判（第三层）
//! - 证据分级：L1–L4 阶梯；critical/high 必须达到 L3 才允许上报
//! - 中文交付：报告撰写与漏洞详情使用中文自然语言（BabelTele 通道豁免）；支持轻量 OOXML（.docx）导出

pub mod ad_offline;
pub mod archive;
pub mod binary_offline;
pub mod builtin;
pub mod cloud_offline;
pub mod command_targets;
pub mod cvss;
pub mod det_engine;
pub mod det_nuclei_fp;
pub mod det_sigma;
pub mod det_suricata;
pub mod det_telemetry;
pub mod det_yara;
pub mod docx;
pub mod ext;
pub mod finding_quality;
pub mod hexbrain;
pub mod honeyguard_ext;
pub mod intercept;
pub mod models;
pub mod models_ext;
pub mod opsec_audit;
pub mod plan_dag;
pub mod report;
pub mod rsi;
pub mod scope;
pub mod skill_audit;
pub mod triage;
pub mod verify;
pub mod workflow;

pub use ad_offline::analyze_adcs;
pub use binary_offline::{identify_binary_bytes, shannon_entropy};
pub use builtin::{
    builtin_intel, builtin_knowledge, builtin_skills, builtin_templates, decepticon_raw_skills,
};
pub use cloud_offline::{
    iam_policy_audit, k8s_audit, s3_buckets_from_text, tfstate_audit, user_data_secrets,
};
pub use command_targets::{
    canon_host, canonical_cidr, canonical_ip_literal, extract_command_targets,
    extract_script_targets, is_cloud_metadata_host,
};
pub use cvss::{
    cvss_score_value, score_vector as score_cvss_vector, severity_code as cvss_severity_code,
};
pub use docx::{
    DocxBlock, blocks_to_docx, build_stored_zip, markdown_to_docx, markdown_to_html,
    read_stored_entry,
};
pub use ext::{
    GoalGateResult, JudgeVerdict, PlannedIntent, compare_version_str, evaluate_acceptance,
    evaluate_goal_gate, heuristic_plan, judge_heuristic, version_in_range, version_in_range_bounds,
    version_in_range_expr,
};
pub use finding_quality::{FindingQualityInput, check_finding_quality};
pub use intercept::{
    InterceptDecision, check_asset, check_command, check_http, injection_warning, wrap_untrusted,
};
pub use models::*;
pub use models_ext::*;
pub use report::{ReportDraft, generate_report, render_finding_detail_cn};
pub use scope::{
    cidr_contains_any, is_authorized, is_covered, scope_allows_cidr, scope_allows_host,
    validate_scope_entry,
};
pub use skill_audit::{
    SkillMetaSummary, parse_frontmatter, render_contract_block, skill_content_sha256,
    summarize_frontmatter, validate_skill_corpus, validate_skill_file,
};
pub use triage::{
    TRAFFIC_ROLES, fingerprint, normalize_traffic_role, severity_label_cn, validate_finding,
};
