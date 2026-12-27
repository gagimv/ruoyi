//! 确定性 CVSS 3.1 评分（官方 FIRST.org §7 公式，Base + Temporal + Environmental）。
//!
//! 移植自 Decepticon（Apache-2.0）`tools/reporting/cvss.py`（纯公式部分，无工具框架依赖）：
//! - “计算而不是猜测（compute, don't claim）”：只接受向量，由向量算出分数与等级区间；
//! - 使用规范 §7.4 整数安全的 `roundup`（`int_input % 10000 == 0` 判定，避免 `math.ceil` 浮点精度误进位）；
//! - 严格拒绝空向量、重复指标、未知指标、非法枚举值与缺失必填 Base 指标，绝不回落到默认猜测值。

use serde_json::{Value, json};
use std::collections::BTreeMap;

const BASE_ORDER: &[&str] = &["AV", "AC", "PR", "UI", "S", "C", "I", "A"];
const TEMPORAL_ORDER: &[&str] = &["E", "RL", "RC"];
const ENV_ORDER: &[&str] = &[
    "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
];

fn metric_value(table: &[(&str, f64)], key: &str) -> f64 {
    table
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| *v)
        .unwrap_or(0.0)
}

fn av_val(k: &str) -> f64 {
    metric_value(&[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)], k)
}
fn ac_val(k: &str) -> f64 {
    metric_value(&[("L", 0.77), ("H", 0.44)], k)
}
fn pr_unchanged(k: &str) -> f64 {
    metric_value(&[("N", 0.85), ("L", 0.62), ("H", 0.27)], k)
}
fn pr_changed(k: &str) -> f64 {
    metric_value(&[("N", 0.85), ("L", 0.68), ("H", 0.5)], k)
}
fn ui_val(k: &str) -> f64 {
    metric_value(&[("N", 0.85), ("R", 0.62)], k)
}
fn cia_val(k: &str) -> f64 {
    metric_value(&[("H", 0.56), ("L", 0.22), ("N", 0.0)], k)
}
fn e_val(k: &str) -> f64 {
    metric_value(
        &[
            ("X", 1.0),
            ("H", 1.0),
            ("F", 0.97),
            ("P", 0.94),
            ("U", 0.91),
        ],
        k,
    )
}
fn rl_val(k: &str) -> f64 {
    metric_value(
        &[
            ("X", 1.0),
            ("U", 1.0),
            ("W", 0.97),
            ("T", 0.96),
            ("O", 0.95),
        ],
        k,
    )
}
fn rc_val(k: &str) -> f64 {
    metric_value(&[("X", 1.0), ("C", 1.0), ("R", 0.96), ("U", 0.92)], k)
}
fn req_val(k: &str) -> f64 {
    metric_value(&[("X", 1.0), ("H", 1.5), ("M", 1.0), ("L", 0.5)], k)
}

fn allowed_values(key: &str) -> Option<&'static [&'static str]> {
    Some(match key {
        "AV" => &["N", "A", "L", "P"],
        "AC" => &["L", "H"],
        "PR" => &["N", "L", "H"],
        "UI" => &["N", "R"],
        "S" => &["U", "C"],
        "C" | "I" | "A" => &["H", "L", "N"],
        "E" => &["X", "H", "F", "P", "U"],
        "RL" => &["X", "U", "W", "T", "O"],
        "RC" => &["X", "C", "R", "U"],
        "CR" | "IR" | "AR" => &["X", "H", "M", "L"],
        "MAV" => &["N", "A", "L", "P", "X"],
        "MAC" => &["L", "H", "X"],
        "MPR" => &["N", "L", "H", "X"],
        "MUI" => &["N", "R", "X"],
        "MS" => &["U", "C", "X"],
        "MC" | "MI" | "MA" => &["H", "L", "N", "X"],
        _ => return None,
    })
}

/// 解析并严格校验 CVSS 3.0/3.1 向量字符串为指标字典。
pub fn parse_vector(vector: &str) -> Result<BTreeMap<String, String>, String> {
    let trimmed = vector.trim();
    if trimmed.is_empty() {
        return Err("empty CVSS vector".into());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if !parts[0].eq_ignore_ascii_case("CVSS:3.0") && !parts[0].eq_ignore_ascii_case("CVSS:3.1") {
        return Err(format!(
            "vector must start with 'CVSS:3.0/' or 'CVSS:3.1/' (got '{}')",
            parts[0]
        ));
    }
    let mut metrics: BTreeMap<String, String> = BTreeMap::new();
    for part in &parts[1..] {
        let Some((k, v)) = part.split_once(':') else {
            return Err(format!("malformed metric {part:?} (expected KEY:VALUE)"));
        };
        let key = k.to_ascii_uppercase();
        let val = v.to_ascii_uppercase();
        if metrics.contains_key(&key) {
            return Err(format!("duplicate metric key {key:?}"));
        }
        let Some(allowed) = allowed_values(&key) else {
            return Err(format!("unknown metric key {key:?}"));
        };
        if !allowed.contains(&val.as_str()) {
            return Err(format!("illegal value {val:?} for metric {key:?}"));
        }
        metrics.insert(key, val);
    }
    let missing: Vec<&str> = BASE_ORDER
        .iter()
        .copied()
        .filter(|k| !metrics.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "missing mandatory base metric(s): {}",
            missing.join(", ")
        ));
    }
    Ok(metrics)
}

/// CVSS 3.1 规范 §7.4 Roundup：保留一位小数向上取整（整数运算消抖）。
pub fn roundup(value: f64) -> f64 {
    let int_input = (value * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input as f64 / 10_000.0).floor() as i64 + 1) as f64 / 10.0
    }
}

pub fn severity_band(score: f64) -> &'static str {
    if score >= 9.0 {
        "Critical"
    } else if score >= 7.0 {
        "High"
    } else if score >= 4.0 {
        "Medium"
    } else if score >= 0.1 {
        "Low"
    } else {
        "None"
    }
}

/// 映射到 ruoyi `biz_finding.severity` 枚举（`info/low/medium/high/critical`）。
pub fn severity_code(score: f64) -> &'static str {
    match severity_band(score) {
        "Critical" => "critical",
        "High" => "high",
        "Medium" => "medium",
        "Low" => "low",
        _ => "info",
    }
}

pub fn base_score(m: &BTreeMap<String, String>) -> f64 {
    let scope_changed = m.get("S").map(String::as_str) == Some("C");
    let pr = if scope_changed {
        pr_changed(m["PR"].as_str())
    } else {
        pr_unchanged(m["PR"].as_str())
    };
    let exploitability = 8.22 * av_val(&m["AV"]) * ac_val(&m["AC"]) * pr * ui_val(&m["UI"]);
    let iss = 1.0 - (1.0 - cia_val(&m["C"])) * (1.0 - cia_val(&m["I"])) * (1.0 - cia_val(&m["A"]));
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return 0.0;
    }
    let raw = (if scope_changed { 1.08 } else { 1.0 }) * (impact + exploitability);
    roundup(raw.min(10.0))
}

fn mget<'a>(m: &'a BTreeMap<String, String>, k: &str, d: &'static str) -> &'a str {
    m.get(k).map(String::as_str).unwrap_or(d)
}

fn mkey<'a>(m: &'a BTreeMap<String, String>, k: &str, base: &str) -> &'a str {
    let v = mget(m, k, "X");
    if v == "X" { m[base].as_str() } else { v }
}

pub fn environmental_score(m: &BTreeMap<String, String>) -> f64 {
    let m_av = mkey(m, "MAV", "AV");
    let m_ac = mkey(m, "MAC", "AC");
    let m_pr = mkey(m, "MPR", "PR");
    let m_ui = mkey(m, "MUI", "UI");
    let m_s = mkey(m, "MS", "S");
    let m_c = mkey(m, "MC", "C");
    let m_i = mkey(m, "MI", "I");
    let m_a = mkey(m, "MA", "A");
    let scope_changed = m_s == "C";
    let pr = if scope_changed {
        pr_changed(m_pr)
    } else {
        pr_unchanged(m_pr)
    };
    let cr = req_val(mget(m, "CR", "X"));
    let ir = req_val(mget(m, "IR", "X"));
    let ar = req_val(mget(m, "AR", "X"));
    let miss = (1.0
        - (1.0 - cia_val(m_c) * cr) * (1.0 - cia_val(m_i) * ir) * (1.0 - cia_val(m_a) * ar))
        .min(0.915);
    let m_impact = if scope_changed {
        7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02).powi(13)
    } else {
        6.42 * miss
    };
    if m_impact <= 0.0 {
        return 0.0;
    }
    let m_exploit = 8.22 * av_val(m_av) * ac_val(m_ac) * pr * ui_val(m_ui);
    let raw = (if scope_changed { 1.08 } else { 1.0 }) * (m_impact + m_exploit);
    let temporal =
        e_val(mget(m, "E", "X")) * rl_val(mget(m, "RL", "X")) * rc_val(mget(m, "RC", "X"));
    roundup(roundup(raw.min(10.0)) * temporal)
}

/// 完整计算向量分数；失败返回中文/英文可定位错误字符串，不抛异常。
pub fn score_vector(vector: &str) -> Result<Value, String> {
    let metrics = parse_vector(vector)?;
    let base = base_score(&metrics);
    let has_env = TEMPORAL_ORDER
        .iter()
        .chain(ENV_ORDER.iter())
        .any(|k| metrics.contains_key(*k));
    let env = if has_env {
        environmental_score(&metrics)
    } else {
        base
    };
    let normalized = {
        let mut parts = vec!["CVSS:3.1".to_string()];
        for k in BASE_ORDER
            .iter()
            .chain(TEMPORAL_ORDER.iter())
            .chain(ENV_ORDER.iter())
        {
            if let Some(v) = metrics.get(*k) {
                parts.push(format!("{k}:{v}"));
            }
        }
        parts.join("/")
    };
    Ok(json!({
        "valid": true,
        "normalized_vector": normalized,
        "base_score": base,
        "base_severity": severity_band(base),
        "severity": severity_code(base),
        "environmental_score": env,
        "environmental_severity": severity_band(env),
        "has_environmental": has_env,
        "metrics": metrics,
    }))
}

/// 供工具直接返回的结构：非法向量返回 `{valid:false, error}` 字典而非错误码异常。
pub fn cvss_score_value(vector: &str) -> Value {
    match score_vector(vector) {
        Ok(v) => v,
        Err(e) => json!({"valid": false, "error": e}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors_match_first_calculator_values() {
        for (vector, expected, band) in [
            (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                9.8,
                "Critical",
            ),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
            (
                "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
                4.3,
                "Medium",
            ),
            (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H",
                9.6,
                "Critical",
            ),
        ] {
            let out = score_vector(vector).unwrap();
            assert_eq!(out["base_score"].as_f64().unwrap(), expected, "{vector}");
            assert_eq!(out["base_severity"].as_str().unwrap(), band);
        }
        let v30 = score_vector("CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N").unwrap();
        assert_eq!(v30["base_score"], 4.3);
        let ordered = score_vector("CVSS:3.1/S:U/A:N/I:N/C:L/UI:N/PR:L/AC:L/AV:N").unwrap();
        assert_eq!(
            ordered["normalized_vector"].as_str().unwrap(),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
        );
    }

    #[test]
    fn environmental_and_bands_and_errors() {
        let low_req =
            score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L").unwrap();
        assert_eq!(low_req["has_environmental"], true);
        assert!(low_req["environmental_score"].as_f64().unwrap() < 9.8);
        let med_req =
            score_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N/CR:M/IR:H/AR:H").unwrap();
        assert_eq!(med_req["environmental_score"], 4.3);

        for (s, b) in [
            (0.0, "None"),
            (0.1, "Low"),
            (3.9, "Low"),
            (4.0, "Medium"),
            (6.9, "Medium"),
            (7.0, "High"),
            (8.9, "High"),
            (9.0, "Critical"),
        ] {
            assert_eq!(severity_band(s), b);
        }
        assert_eq!(severity_code(0.0), "info");
        assert_eq!(severity_code(8.8), "high");

        for bad in [
            "",
            "AV:N/AC:L",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/XX:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ] {
            let v = cvss_score_value(bad);
            assert_eq!(v["valid"], false, "{bad}");
            assert!(v["error"].is_string());
        }
    }

    #[test]
    fn roundup_avoids_float_ceil_bug() {
        assert!((roundup(4.0) - 4.0).abs() < 1e-9);
        assert!((roundup(4.02) - 4.1).abs() < 1e-9);
        assert!((roundup(8.0) - 8.0).abs() < 1e-9);
        assert!((roundup(0.001) - 0.1).abs() < 1e-9);
    }
}
