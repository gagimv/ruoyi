//! WORKFLOW.md 业务工作流与 SKILL.md 知识分层（Decepticon 移植批次 3）。
//!
//! - 服务端按 `(workflow_key, version, purpose)` 选择内置工作流（拒绝用户传任意文件路径）；
//! - 任务首次启用时把全文 + key/version/purpose + SHA-256 写入 `biz_task.workflow_snapshot`（不可变 pin）；
//! - 装配提示词时按角色切片：`## Common` 段落所有人可见，`## Agent: <role>` 仅对应角色可见；
//! - 核心流程理念：`discover` 是条件性取证分支（已有源码/PoC/立足点可记录来源并跳过），
//!   但 `prove → 独立 verify → report` 绝不跳过；零候选时产出显式“零发现覆盖说明”。

use ruoyi_core::crypto::sha256_hex;
use serde_json::{Value, json};

pub const BUILTIN_RED_TEAM_V2: &str = r#"# red-team v2

## Common
阶段顺序：scope → discover → prove → verify → report。
- scope：确认授权范围（approved scope / RoE / Program Profile）与禁止项，越界一律停手并上报。
- discover：条件性取证分支。若运营者已提供源码、PoC、凭据或现成立足点，可记录来源后跳过冗余 discover，但**绝不跳过 prove → 独立 verify → report**；跳过阶段不得伪造侦察摘要。
- prove：对每个候选发现执行最小化阳性复现，并准备针对竞争良性解释的阴性对照。
- verify：由 verifier 独立执行正负对照（verify_finding），证明者不得自证；阳性阴性都命中说明 oracle 无区分度，只能判 unverified。
- report：只统计独立验证通过的 vulnerability；零候选时产出显式“零发现覆盖说明”，不得编造漏洞；每个覆盖单元登记 coverage_cell_update（含 no_issue_found 等阴性结果）。
- 收尾前确认 attack chaining 组合已考虑，覆盖台账无 untested/running/needs_follow_up。

## Agent: planner
按阶段顺序编排意图 DAG：scope/discover 可并行，prove 依赖 discover 或运营者提供的来源，verify 依赖 prove，report 依赖 verify。
使用 commit_plan_dag 整图提交（带 expected_revision 乐观锁），事实被撤销时用 revoke_fact 触发下游传递失效。

## Agent: worker
领取 ready 意图后按对应阶段执行：discover 做资产/服务/入口枚举；prove 必须产出可复现证据并调用 report_finding（带 cvss_vector 时用 cvss_score 核对）；不要把未验证猜想登记为 confirmed 漏洞。

## Agent: verifier
只做独立复核：加载待验证 finding，用 verify_finding 运行阳性 PoC 与阴性对照，或给出明确 rationale；不得改写漏洞正文后仍沿用旧 verdict（内容变化会自动失效）。

## Agent: reporter
基于已验证结论成稿：只纳入 verification_status=verified 的 vulnerability；阴性/无问题结果写入覆盖台账而非漏洞列表；不得修改 verdict。
"#;

pub fn builtin_workflows() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    vec![("red-team", "2", "execution", BUILTIN_RED_TEAM_V2)]
}

/// 构造不可变快照 JSON（含内容 SHA-256 与元数据）。
pub fn build_snapshot(
    workflow_key: &str,
    version: &str,
    purpose: &str,
    source: &str,
    content: &str,
) -> Value {
    let sha = sha256_hex(content.as_bytes());
    json!({
        "workflowKey": workflow_key,
        "version": version,
        "purpose": purpose,
        "source": source,
        "sha256": sha,
        "content": content,
    })
}

/// 校验快照 JSON 完整性（sha256 与 content 一致、key/version 非空）。
pub fn verify_snapshot(snapshot: &Value) -> Result<(), String> {
    let key = snapshot["workflowKey"].as_str().unwrap_or("");
    let version = snapshot["version"].as_str().unwrap_or("");
    let content = snapshot["content"].as_str().unwrap_or("");
    let sha = snapshot["sha256"].as_str().unwrap_or("");
    if key.trim().is_empty() || version.trim().is_empty() || content.trim().is_empty() {
        return Err("工作流快照缺少 workflowKey/version/content".into());
    }
    let actual = sha256_hex(content.as_bytes());
    if actual != sha {
        return Err(format!(
            "工作流快照哈希不匹配（pin={sha}，重算={actual}），快照可能被篡改"
        ));
    }
    Ok(())
}

/// 按角色切片编译工作流提示词：`## Common` + `## Agent: <role>`。
/// 未知角色只返回 Common 段；快照非法时返回 Err。
pub fn compile_role_prompt(snapshot: &Value, role: &str) -> Result<String, String> {
    verify_snapshot(snapshot)?;
    let key = snapshot["workflowKey"].as_str().unwrap_or("");
    let version = snapshot["version"].as_str().unwrap_or("");
    let purpose = snapshot["purpose"].as_str().unwrap_or("execution");
    let sha = snapshot["sha256"].as_str().unwrap_or("");
    let content = snapshot["content"].as_str().unwrap_or("");
    let want_role = role.trim().to_ascii_lowercase();
    let mut out = String::new();
    out.push_str(&format!(
        "【业务工作流】{key} v{version}（purpose={purpose}, sha256={sha}）\n"
    ));
    let mut section = String::new();
    let mut kept_any = false;
    let mut common_buf = String::new();
    let mut role_buf = String::new();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            section = rest.trim().to_ascii_lowercase();
            continue;
        }
        if section == "common" {
            common_buf.push_str(line);
            common_buf.push('\n');
        } else if let Some(r) = section.strip_prefix("agent:") {
            if r.trim() == want_role {
                role_buf.push_str(line);
                role_buf.push('\n');
            }
        }
    }
    if !common_buf.trim().is_empty() {
        out.push_str("## Common\n");
        out.push_str(common_buf.trim_end());
        out.push('\n');
        kept_any = true;
    }
    if !role_buf.trim().is_empty() {
        out.push_str(&format!("## Agent: {}\n", role.trim()));
        out.push_str(role_buf.trim_end());
        out.push('\n');
        kept_any = true;
    }
    if !kept_any {
        out.push_str("(工作流快照无适用段落)\n");
    }
    Ok(out)
}

/// 列出工作流阶段标签（按 Common 段中的“阶段顺序：a → b → c”解析）。
pub fn stage_names(snapshot: &Value) -> Vec<String> {
    let content = snapshot["content"].as_str().unwrap_or("");
    for line in content.lines() {
        let l = line.trim();
        if let Some(rest) = l
            .strip_prefix("阶段顺序：")
            .or_else(|| l.strip_prefix("阶段顺序:"))
        {
            return rest
                .split('→')
                .map(|s| {
                    s.trim()
                        .trim_end_matches(['。', '.', ',', '，', ';', '；'])
                        .to_string()
                })
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip_and_role_slicing() {
        let snap = build_snapshot("red-team", "2", "execution", "builtin", BUILTIN_RED_TEAM_V2);
        assert!(verify_snapshot(&snap).is_ok());
        let stages = stage_names(&snap);
        assert_eq!(
            stages,
            vec!["scope", "discover", "prove", "verify", "report"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>()
        );
        let verifier = compile_role_prompt(&snap, "verifier").unwrap();
        assert!(verifier.contains("## Common"));
        assert!(verifier.contains("## Agent: verifier"));
        assert!(verifier.contains("verify_finding"));
        assert!(!verifier.contains("## Agent: worker"));
        let worker = compile_role_prompt(&snap, "worker").unwrap();
        assert!(worker.contains("## Agent: worker"));
        assert!(worker.contains("report_finding"));
        assert!(!worker.contains("## Agent: verifier"));
        let unknown = compile_role_prompt(&snap, "intruder").unwrap();
        assert!(unknown.contains("## Common"));
        assert!(!unknown.contains("## Agent:"));

        // 篡改快照必须被拒绝
        let mut bad = snap.clone();
        bad["content"] = json!("tampered");
        assert!(verify_snapshot(&bad).is_err());
        assert!(compile_role_prompt(&bad, "worker").is_err());
    }
}
