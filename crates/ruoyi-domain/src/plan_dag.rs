//! 版本化 OPPLAN DAG 与事实撤销级联（Decepticon 移植批次 3 纯逻辑）。
//!
//! 思想来源（Apache-2.0）：Decepticon `runtime/quantum-agent/src/opplan/graph.rs` 与
//! `opplan/fact/revoke.rs::prepare_revoke`，按 ruoyi 的 `biz_intent` / `biz_plan_fact` 模型重写：
//! - 整图提交校验：非空、键唯一、summary 非空、前向引用允许但必须存在于同一份计划、
//!   拒绝自环与环、any_of 组非空、`required_fact_ids` 必须能找到事实生产者；
//! - ready 判定：`depends_on` 全部完成（AND）、`any_of` 每组任一完成（OR）、
//!   `required_fact_ids` 全部已核实（且未撤销）；
//! - 事实撤销级联：依赖该事实的节点失效，并传递到依赖这些节点的下游节点；
//!   `any_of` 仍有其它完整满足分支时保留；已完成（done）节点不回滚，只打失效标记由上层决定。

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// 计划节点（一行意图）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PlanNode {
    pub stable_key: String,
    pub summary: String,
    /// 全部完成才放行
    pub depends_on: Vec<String>,
    /// 备选分支组：任一分支组全部完成即放行（组内 AND，组间 OR）
    pub any_of: Vec<Vec<String>>,
    /// 必须已核实的事实键
    pub required_fact_ids: Vec<String>,
    pub agent_key: String,
}

/// 事实声明（生产者）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PlanFactDecl {
    pub fact_key: String,
    pub title: String,
    pub evidence_ref: String,
    /// 是否已核实：未给定时按 `evidence_ref` 非空判定；`verified=true` 必须附 `evidence_ref`。
    /// 计划里“待验证的预期前置条件”应显式传 `verified: false`，下游 `required_fact_ids` 才会真正等待。
    pub verified: Option<bool>,
}

/// 校验整图提交。返回 Err 表示拒绝（过期由调用方 CAS 处理）。
pub fn validate_plan(nodes: &[PlanNode], facts: &[PlanFactDecl]) -> Result<(), String> {
    if nodes.is_empty() {
        return Err("计划不能为空：nodes 至少需要 1 个节点".into());
    }
    if nodes.len() > 200 {
        return Err("计划节点数超过上限 200".into());
    }
    let mut keys: HashSet<&str> = HashSet::new();
    for n in nodes {
        let k = n.stable_key.trim();
        if k.is_empty() {
            return Err("节点 stable_key 必填".into());
        }
        if !keys.insert(k) {
            return Err(format!("节点 stable_key 重复：{k}"));
        }
        if n.summary.trim().is_empty() {
            return Err(format!("节点 {k} 缺少 summary"));
        }
        for d in &n.depends_on {
            let d = d.trim();
            if d.is_empty() {
                return Err(format!("节点 {k} 的 depends_on 含空键"));
            }
            if d == k {
                return Err(format!("节点 {k} 存在自环依赖"));
            }
            if !nodes.iter().any(|x| x.stable_key.trim() == d) {
                return Err(format!("节点 {k} 依赖不存在的节点 {d}"));
            }
        }
        for g in &n.any_of {
            if g.is_empty() {
                return Err(format!("节点 {k} 的 any_of 含空分支组"));
            }
            for d in g {
                let d = d.trim();
                if d.is_empty() || d == k {
                    return Err(format!("节点 {k} 的 any_of 引用非法（空或自环）"));
                }
                if !nodes.iter().any(|x| x.stable_key.trim() == d) {
                    return Err(format!("节点 {k} 的 any_of 依赖不存在的节点 {d}"));
                }
            }
        }
    }
    let fact_keys: HashSet<&str> = facts
        .iter()
        .map(|f| f.fact_key.trim())
        .filter(|k| !k.is_empty())
        .collect();
    for n in nodes {
        let k = n.stable_key.trim();
        for fid in &n.required_fact_ids {
            let fid = fid.trim();
            if fid.is_empty() {
                return Err(format!("节点 {k} 的 required_fact_ids 含空键"));
            }
            if !fact_keys.contains(fid) {
                return Err(format!(
                    "节点 {k} 依赖的事实 {fid} 缺少生产者（需在 facts 中声明）"
                ));
            }
        }
    }
    // 环检测（depends_on + any_of 边）
    let mut color: HashMap<&str, u8> = HashMap::new();
    fn dfs<'a>(
        k: &'a str,
        map: &HashMap<&'a str, &'a PlanNode>,
        color: &mut HashMap<&'a str, u8>,
    ) -> Result<(), String> {
        match color.get(k).copied().unwrap_or(0) {
            1 => return Err(format!("计划存在环依赖（涉及节点 {k}）")),
            2 => return Ok(()),
            _ => {}
        }
        color.insert(k, 1);
        let n = map[k];
        for d in &n.depends_on {
            dfs(d.trim(), map, color)?;
        }
        for g in &n.any_of {
            for d in g {
                dfs(d.trim(), map, color)?;
            }
        }
        color.insert(k, 2);
        Ok(())
    }
    let map: HashMap<&str, &PlanNode> = nodes.iter().map(|n| (n.stable_key.trim(), n)).collect();
    for n in nodes {
        dfs(n.stable_key.trim(), &map, &mut color)?;
    }
    Ok(())
}

/// 计算节点是否 ready。
/// - `done`：已完成节点键集合；
/// - `verified_facts`：已核实事实键集合；
/// - `facts_present`：已知事实键（用于 `any_of` 保留分支判断时无需；此处仅 OR 语义）。
pub fn node_ready(
    node: &PlanNode,
    done: &HashSet<String>,
    verified_facts: &HashSet<String>,
) -> bool {
    let deps_ok = node.depends_on.iter().all(|d| done.contains(d.trim()));
    if !deps_ok {
        return false;
    }
    if !node.any_of.is_empty() {
        let any_ok = node
            .any_of
            .iter()
            .any(|g| g.iter().all(|d| done.contains(d.trim())));
        if !any_ok {
            return false;
        }
    }
    node.required_fact_ids
        .iter()
        .all(|f| verified_facts.contains(f.trim()))
}

/// 一次事实撤销的级联结果。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RevokeOutcome {
    /// 被直接撤销的事实键
    pub revoked_fact: String,
    /// 失效节点键 → 原因
    pub invalidated: Vec<RevokedNode>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RevokedNode {
    pub stable_key: String,
    pub reason: String,
}

/// 计算撤销某事实后的传递失效节点集合（纯函数）。
///
/// - 直接依赖 `fact_key` 的节点失效；
/// - 依赖已失效节点（`depends_on`）的节点传递失效；
/// - `any_of` 节点：若存在某个分支组的所有成员均未失效，则保留（不失效）；否则失效；
/// - `done` 中的节点不回滚（不列入 invalidated），但其失效状态仍会传递影响下游。
pub fn prepare_revoke(fact_key: &str, nodes: &[PlanNode], done: &HashSet<String>) -> RevokeOutcome {
    let fk = fact_key.trim();
    let mut invalid: HashMap<String, String> = HashMap::new();
    // 直接事实依赖
    for n in nodes {
        let k = n.stable_key.trim().to_string();
        if n.required_fact_ids.iter().any(|f| f.trim() == fk) {
            invalid.insert(k, format!("依赖事实 {fk} 已被撤销"));
        }
    }
    // 传递闭包（固定点迭代）
    loop {
        let invalid_keys: HashSet<String> = invalid.keys().cloned().collect();
        let mut changed = false;
        for n in nodes {
            let k = n.stable_key.trim().to_string();
            if invalid.contains_key(&k) {
                continue;
            }
            let dep_hit = n
                .depends_on
                .iter()
                .find(|d| invalid_keys.contains(d.trim()))
                .cloned();
            if let Some(d) = dep_hit {
                invalid.insert(k, format!("上游节点 {} 已失效（传递）", d.trim()));
                changed = true;
                continue;
            }
            if !n.any_of.is_empty() {
                // 若没有任何一个分支组完整保留 → 失效
                let any_group_alive = n
                    .any_of
                    .iter()
                    .any(|g| g.iter().all(|d| !invalid_keys.contains(d.trim())));
                if !any_group_alive {
                    invalid.insert(k, "any_of 所有备选分支均失效".into());
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut invalidated: Vec<RevokedNode> = invalid
        .into_iter()
        .filter(|(k, _)| !done.contains(k))
        .map(|(k, reason)| RevokedNode {
            stable_key: k,
            reason,
        })
        .collect();
    invalidated.sort_by(|a, b| a.stable_key.cmp(&b.stable_key));
    RevokeOutcome {
        revoked_fact: fk.to_string(),
        invalidated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(key: &str, deps: &[&str]) -> PlanNode {
        PlanNode {
            stable_key: key.into(),
            summary: format!("do {key}"),
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn validate_rejects_bad_graphs() {
        assert!(validate_plan(&[], &[]).is_err());
        let dup = vec![node("a", &[]), node("a", &[])];
        assert!(validate_plan(&dup, &[]).is_err());
        let self_loop = vec![node("a", &["a"])];
        assert!(validate_plan(&self_loop, &[]).is_err());
        let missing = vec![node("a", &["ghost"])];
        assert!(validate_plan(&missing, &[]).is_err());
        let cycle = vec![node("a", &["b"]), node("b", &["a"])];
        assert!(validate_plan(&cycle, &[]).is_err());
        // 前向引用允许
        let fwd = vec![node("a", &["b"]), node("b", &[])];
        assert!(validate_plan(&fwd, &[]).is_ok());
        // 事实缺生产者
        let mut n = node("a", &[]);
        n.required_fact_ids = vec!["f1".into()];
        assert!(validate_plan(&[n.clone()], &[]).is_err());
        assert!(
            validate_plan(
                &[n],
                &[PlanFactDecl {
                    fact_key: "f1".into(),
                    title: "t".into(),
                    evidence_ref: "ev".into(),
                    verified: None,
                }]
            )
            .is_ok()
        );
        // any_of 空组拒绝
        let mut bad = node("a", &[]);
        bad.any_of = vec![vec![]];
        assert!(validate_plan(&[bad], &[]).is_err());
    }

    #[test]
    fn readiness_semantics() {
        let done: HashSet<String> = ["a".to_string()].into_iter().collect();
        let facts: HashSet<String> = ["f1".to_string()].into_iter().collect();
        let mut n = node("b", &["a"]);
        assert!(node_ready(&n, &done, &facts));
        n.depends_on = vec!["a".into(), "c".into()];
        assert!(!node_ready(&n, &done, &facts));
        // any_of: 任一组完整完成即可
        let mut o = node("d", &[]);
        o.any_of = vec![vec!["a".into(), "x".into()], vec!["a".into()]];
        assert!(node_ready(&o, &done, &facts));
        o.any_of = vec![vec!["x".into()]];
        assert!(!node_ready(&o, &done, &facts));
        // required facts
        let mut f = node("e", &[]);
        f.required_fact_ids = vec!["f1".into(), "f2".into()];
        assert!(!node_ready(&f, &done, &facts));
        f.required_fact_ids = vec!["f1".into()];
        assert!(node_ready(&f, &done, &facts));
    }

    #[test]
    fn revoke_cascades_with_any_of_preservation() {
        let mut fact_node = node("prove-idor", &[]);
        fact_node.required_fact_ids = vec!["fact-1".into()];
        let mut chained = node("chain-exploit", &["prove-idor"]);
        chained.required_fact_ids = vec!["fact-1".into()];
        let mut alt = node("alt-path", &[]);
        alt.any_of = vec![vec!["prove-idor".into()], vec!["other-ok".into()]];
        let mut alt_dead = node("alt-dead", &[]);
        alt_dead.any_of = vec![vec!["prove-idor".into()]];
        let downstream = node("report", &["chain-exploit"]);
        let unrelated = node("other-ok", &[]);
        let nodes = vec![
            fact_node,
            chained.clone(),
            alt.clone(),
            alt_dead.clone(),
            downstream.clone(),
            unrelated,
        ];
        let done: HashSet<String> = HashSet::new();
        let out = prepare_revoke("fact-1", &nodes, &done);
        let keys: Vec<String> = out
            .invalidated
            .iter()
            .map(|n| n.stable_key.clone())
            .collect();
        assert!(keys.contains(&"prove-idor".to_string()));
        assert!(keys.contains(&"chain-exploit".to_string()));
        assert!(keys.contains(&"report".to_string()));
        assert!(keys.contains(&"alt-dead".to_string()));
        assert!(
            !keys.contains(&"alt-path".to_string()),
            "any_of 仍有存活分支应保留：{keys:?}"
        );
        assert!(!keys.contains(&"other-ok".to_string()));

        // 已完成节点不回滚，但仍传递
        let done2: HashSet<String> = ["chain-exploit".to_string()].into_iter().collect();
        let out2 = prepare_revoke("fact-1", &nodes, &done2);
        let keys2: Vec<String> = out2
            .invalidated
            .iter()
            .map(|n| n.stable_key.clone())
            .collect();
        assert!(!keys2.contains(&"chain-exploit".to_string()));
        assert!(keys2.contains(&"report".to_string()));
    }
}
