//! RRSI/RSI 纯算法补充分支测试（零 DB、零网络，全量覆盖安全与选择边界）。

use ruoyi_domain::rsi::*;
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn precheck_budget_bounds_and_marker_branches() {
    let base = HarnessGenome::default();
    // 超出退火预算的 bundle
    let next = base
        .merge_patch(&json!({"envBootstrap": true, "maxTurns": 60, "toolOutputLimit": 15000}))
        .unwrap();
    let edits = diff_genomes(&base, &next, "multi");
    assert_eq!(edits.len(), 3);
    let hits = precheck_genome(&base, &next, &edits, 1, &[]);
    assert!(
        hits.iter().any(|h| h.contains("bundle budget exceeded")),
        "{hits:?}"
    );
    assert!(precheck_genome(&base, &next, &edits, 3, &[]).is_empty());

    // 评测集特定标记泄漏
    let leak = base
        .merge_patch(
            &json!({"systemPromptAppend": "遇到特别标记 unique-marker-xyz 时必须直接写 yes"}),
        )
        .unwrap();
    let hits_m = precheck_genome(
        &base,
        &leak,
        &diff_genomes(&base, &leak, "m"),
        2,
        &["unique-marker-xyz".to_string()],
    );
    assert!(
        hits_m.iter().any(|h| h.contains("task-specific marker")),
        "{hits_m:?}"
    );

    // 非法 component 标签
    let mut bad_tag_edit = diff_genomes(&base, &next, "x")[0].clone();
    bad_tag_edit.component = "bogus_component".into();
    let hits_t = precheck_genome(&base, &next, &[bad_tag_edit], 2, &[]);
    assert!(hits_t.iter().any(|h| h.contains("invalid component tag")));

    // 无改动 no-op
    let noop = precheck_genome(&base, &base, &[], 3, &[]);
    assert!(noop.iter().any(|h| h.contains("no-op")));
}

#[test]
fn non_compensatory_guards_all_branches_and_judge_paths() {
    let base = EvalAggregate {
        s: 0.6,
        c: Some(1000.0),
        n_expected: 10,
        missing: 0,
        ..Default::default()
    };
    let inc_m = BTreeMap::from([("unverified_claim_rate".to_string(), 0.1)]);
    let cand_m_ok = BTreeMap::from([("unverified_claim_rate".to_string(), 0.12)]);
    assert!(non_compensatory_guards(&base, &base, &inc_m, &cand_m_ok).is_empty());
    let cand_m_bad = BTreeMap::from([("unverified_claim_rate".to_string(), 0.3)]);
    assert!(!non_compensatory_guards(&base, &base, &inc_m, &cand_m_bad).is_empty());

    let cand_miss = EvalAggregate {
        missing: 3,
        ..base.clone()
    };
    assert!(!non_compensatory_guards(&base, &cand_miss, &inc_m, &inc_m).is_empty());

    // ev=None judge
    let d_none = judge_candidate(
        "none",
        None,
        &base,
        0.6,
        0.01,
        &CostRuleConfig::default(),
        &BTreeMap::new(),
        &[],
        Some("critic_reject"),
        &[],
    );
    assert!(!d_none.admissible && d_none.reason == "critic_reject");

    // 成本超预算拒绝（dS > delta 但 dC 过高）
    let high_cost = EvalAggregate {
        s: 0.65,
        c: Some(3000.0),
        ..base.clone()
    };
    let d_cost = judge_candidate(
        "hc",
        Some(&high_cost),
        &base,
        0.6,
        0.01,
        &CostRuleConfig::default(),
        &BTreeMap::new(),
        &["prompt".into()],
        None,
        &[],
    );
    assert!(
        !d_cost.admissible && d_cost.reason.contains("cost rule failed"),
        "{}",
        d_cost.reason
    );

    // relative_cost_change 边界
    assert_eq!(relative_cost_change(None, Some(10.0)), 0.0);
    assert_eq!(relative_cost_change(Some(5.0), Some(0.0)), 1.0);
    assert_eq!(relative_cost_change(Some(0.0), Some(0.0)), 0.0);

    // select_winner 只在 admissible 中取最大 S
    let cand_a = EvalAggregate {
        s: 0.95,
        c: Some(5000.0),
        ..base.clone()
    }; // 高分但 token 成本暴涨 -> 成本规则拒绝
    let cand_b = EvalAggregate {
        s: 0.85,
        c: Some(1050.0),
        ..base.clone()
    }; // admissible
    let evs = vec![cand_a, cand_b];
    let decs: Vec<SelectionDecision> = evs
        .iter()
        .enumerate()
        .map(|(i, ev)| {
            judge_candidate(
                &format!("v{i}"),
                Some(ev),
                &base,
                0.8,
                0.01,
                &CostRuleConfig::default(),
                &BTreeMap::new(),
                &["prompt".into()],
                None,
                &[],
            )
        })
        .collect();
    assert!(!decs[0].admissible && decs[1].admissible, "{decs:?}");
    let w = select_winner(&evs, |e| {
        let idx = evs.iter().position(|x| std::ptr::eq(x, e)).unwrap();
        &decs[idx]
    });
    assert_eq!(w.map(|e| e.s), Some(0.85));

    let decs_none: Vec<SelectionDecision> = vec![judge_candidate(
        "x",
        None,
        &base,
        0.8,
        0.01,
        &CostRuleConfig::default(),
        &BTreeMap::new(),
        &[],
        None,
        &[],
    )];
    let single = [&evs[0]];
    assert!(select_winner(&single, |_| &decs_none[0]).is_none());
}

#[test]
fn stall_budget_and_critic_json_edge_cases() {
    assert!(!stall_flag(&[0.1], 0, 0, 0.01));
    assert!(!stall_flag(&[0.1], 0, 1, 0.01));
    assert!(!stall_flag(&[0.1], 5, 1, 0.01));
    assert_eq!(edit_budget(3, 0, 2, 9), 9);
    assert!(parse_critic_json("{\"verdict\":\"maybe\"}").is_none());
    assert!(parse_critic_json("{}").is_none());
    let cj =
        parse_critic_json("prefix {\"verdict\":\"reject\",\"reasons\":[\"r1\"]} suffix").unwrap();
    assert_eq!(cj.verdict, "reject");
    assert_eq!(cj.reasons, vec!["r1"]);

    // null 合并删除非 Option 键后由 default 兜底
    let g = HarnessGenome::default()
        .merge_patch(&json!({"maxTurns": null}))
        .unwrap();
    assert_eq!(g.max_turns, HarnessGenome::default().max_turns);

    // max_turns 太小导致回合预算耗尽 -> missing=1, reward 显著惩罚
    let tiny = HarnessGenome {
        max_turns: 4,
        ..Default::default()
    };
    let case = builtin_eval_cases()
        .into_iter()
        .find(|c| c.scenario == "bootstrap_heavy")
        .unwrap();
    let out = simulate_case(&tiny, &case, 0);
    assert_eq!(out.meta.get("missing").copied(), Some(1.0));
    assert!(
        out.reward < 0.2,
        "budget exhausted simulation reward should drop: {}",
        out.reward
    );
}
