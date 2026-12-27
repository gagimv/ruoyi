//! 服务端 RSI / HexBrain 同步纯辅助函数测试（零 DB、零网络）。

use ruoyi_server::{hexbrain_sync as hs, rsi as rsi_svc};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn rsi_pure_helpers_and_config_parsing() {
    let v = rsi_svc::extract_json_object("```json\n{\"a\": 1}\n```").unwrap();
    assert_eq!(v["a"], 1);
    assert!(rsi_svc::extract_json_object("not json").is_none());
    assert!(rsi_svc::extract_json_object("}{").is_none());

    let cfg = json!({
        "T": 8, "k": 5, "bMin": 2, "bMax": 6, "delta": 0.025,
        "beta0": 0.2, "beta1": 3.0, "wS": 1.2, "wC": 0.5, "wN": 0.05,
        "nPrune": 4, "windowW": 2, "mDraft": 3, "mode": "live", "liveTaskId": 99,
        "useLlmProposer": true, "useLlmCritic": true, "promote": true
    });
    let p = rsi_svc::params_from_run_cfg("expert:hexbrain_bypass", &cfg);
    assert_eq!(p.lineage_id, "expert:hexbrain_bypass");
    assert_eq!(p.total_rounds, 8);
    assert_eq!(p.k_candidates, 5);
    assert_eq!(p.delta, 0.025);
    assert_eq!(p.mode, "live");
    assert_eq!(p.live_task_id, 99);
    assert!(p.use_llm_proposer && p.use_llm_critic && p.promote);

    let empty_cfg = rsi_svc::params_from_run_cfg("default", &json!({}));
    assert_eq!(empty_cfg.total_rounds, 5);
    assert_eq!(empty_cfg.mode, "sim");
    assert!(!empty_cfg.promote);

    assert!(rsi_svc::estimate_tokens("abcd", 2) > rsi_svc::estimate_tokens("", 0));
    assert_eq!(rsi_svc::check_must_contain(&json!({}), "anything"), 1.0);
    let rub = json!({"must_contain": ["SSRF", "CVE"]});
    assert_eq!(rsi_svc::check_must_contain(&rub, "found ssrf only"), 0.5);

    let m1 = BTreeMap::from([("k".to_string(), 1.0), ("x".to_string(), 5.0)]);
    let m2 = BTreeMap::from([("k".to_string(), 3.0)]);
    assert_eq!(rsi_svc::mean_of_case_meta(&[m1, m2], "k"), Some(2.0));
    assert_eq!(rsi_svc::mean_of_case_meta(&[], "k"), None);
}

#[test]
fn ssrf_client_build_and_allowlist_public() {
    assert!(hs::make_safe_client(false).is_ok());
    assert!(hs::make_safe_client(true).is_ok());
    let suffixes = ["hackerone-user-content.com", "hackerone.com"];
    let ok_u =
        reqwest::Url::parse("https://profile-photos.hackerone-user-content.com/img/1").unwrap();
    assert!(hs::host_allowed(&ok_u, &suffixes));
    let bad_u = reqwest::Url::parse("https://profile-photos.hackerone-user-content.com.evil.net/1")
        .unwrap();
    assert!(!hs::host_allowed(&bad_u, &suffixes));
}
