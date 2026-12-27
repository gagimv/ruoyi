//! Active Directory Certificate Services（ADCS）离线规则分析（ESC1–ESC13）。
//!
//! 规则移植自 Decepticon（Apache-2.0）`tools/ad/adcs.py` 的纯函数 `analyze_adcs_templates`
//! （粘贴 `certipy find --json` 结果即可分析；不依赖 BloodHound CE，也不弹 deprecated 告警）。
//! 仅做规则匹配，不自动改图或提升漏洞等级，返回项供 Agent 复核。

use serde_json::{Value, json};

const LOW_PRIV_NAMES: &[&str] = &[
    "domain users",
    "authenticated users",
    "everyone",
    "domain computers",
    "users",
    "pre-windows 2000 compatible access",
];

fn lower_strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        Some(Value::String(s)) => vec![s.trim().to_ascii_lowercase()],
        _ => Vec::new(),
    }
}

fn has_low_priv(v: Option<&Value>) -> bool {
    lower_strings(v)
        .iter()
        .any(|r| LOW_PRIV_NAMES.contains(&r.as_str()))
}

fn has_auth_eku(ekus: &[String]) -> bool {
    ekus.iter().any(|e| {
        e.contains("client authentication")
            || e.contains("smart card logon")
            || e.contains("pkinit client authentication")
            || e.contains("any purpose")
    })
}

fn flag_u64(v: Option<&Value>) -> u64 {
    match v {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => {
            let t = s.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                t.parse::<u64>().unwrap_or(0)
            }
        }
        _ => 0,
    }
}

fn finding(template: &str, esc: &str, severity: &str, detail: &str) -> Value {
    json!({
        "template": template,
        "esc": esc,
        "severity": severity,
        "detail": detail,
    })
}

fn template_analysis(name: &str, t: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let flags = lower_strings(t.get("Enrollment Flag"));
    let cert_name_flag = lower_strings(t.get("Certificate Name Flag"));
    let ekus = lower_strings(t.get("Extended Key Usage"));
    let enroll = t.get("Enrollment Rights");
    let write_owner = t.get("Write Owner Principals");
    let write_dacl = t.get("Write Dacl Principals");
    let write_prop = t.get("Write Property Principals");

    let supplies_subject = cert_name_flag
        .iter()
        .any(|f| f.contains("supplies_subject") || f.contains("supplies subject"));
    let auth_eku = has_auth_eku(&ekus);
    let any_purpose = ekus
        .iter()
        .any(|e| e.contains("any purpose") || e.contains("smart card"));
    let manager_approval = flags.iter().any(|f| f.contains("manager approval"));
    let auth_sigs = flag_u64(t.get("Authorized Signatures Required")) > 0;

    if supplies_subject && auth_eku && has_low_priv(enroll) && !manager_approval && !auth_sigs {
        out.push(finding(
            name,
            "ESC1",
            "critical",
            "模板允许低权限主体指定 SAN（ENROLLEE_SUPPLIES_SUBJECT）且含客户端认证 EKU、无审批/签名要求：可通过 altSubjectName=Administrator 冒用任意域账户。",
        ));
    }
    if any_purpose && has_low_priv(enroll) {
        out.push(finding(
            name,
            "ESC2",
            "high",
            "Any Purpose EKU 对低权限主体开放注册：证书可用于代码签名、智能卡登录与客户端认证。",
        ));
    }
    if ekus.iter().any(|e| e.contains("certificate request agent")) && has_low_priv(enroll) {
        out.push(finding(
            name,
            "ESC3",
            "high",
            "证书申请代理 EKU（Certificate Request Agent）对低权限主体开放：存在注册代理滥用风险。",
        ));
    }
    if has_low_priv(write_dacl) || has_low_priv(write_owner) || has_low_priv(write_prop) {
        out.push(finding(
            name,
            "ESC4",
            "high",
            "模板 ACL 授予低权限组 WriteOwner/WriteDacl/WriteProperty：攻击者可改写模板为 ESC1/ESC2 后再注册。",
        ));
    }
    let enroll_flags = flag_u64(t.get("msPKI-Enrollment-Flag"));
    if t.get("no_security_extension").and_then(Value::as_bool) == Some(true)
        || (enroll_flags & 0x80000) != 0
    {
        if auth_eku {
            out.push(finding(
                name,
                "ESC9",
                "high",
                "CT_FLAG_NO_SECURITY_EXTENSION 置位且含认证 EKU：当 StrongCertificateBindingEnforcement < 2 时可能通过 UPN/DNS 映射冒用身份。",
            ));
        }
    }
    let issuance = t
        .get("issuance_policies")
        .or_else(|| t.get("msPKI-Certificate-Policy"));
    let has_issuance = !lower_strings(issuance).is_empty();
    if has_issuance {
        let enroll_eff = t.get("enrollment_rights").or(enroll);
        if has_low_priv(enroll_eff) {
            if let Some(link) = t
                .get("oid_group_link")
                .or_else(|| t.get("msDS-OIDToGroupLink"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                out.push(finding(
                    name,
                    "ESC13",
                    "high",
                    &format!("签发策略 OID 绑定到组 '{link}'（msDS-OIDToGroupLink）：注册该模板证书即可获得对应组权限。"),
                ));
            }
        }
    }
    out
}

fn ca_analysis(name: &str, ca: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let san_flags = lower_strings(ca.get("User Specified SAN"));
    if san_flags.iter().any(|f| f.contains("enabled"))
        || ca
            .get("EDITF_ATTRIBUTESUBJECTALTNAME2")
            .and_then(Value::as_bool)
            == Some(true)
    {
        out.push(finding(
            name,
            "ESC6",
            "critical",
            "CA 开启 EDITF_ATTRIBUTESUBJECTALTNAME2：任意用户可在证书请求中附带他人 SAN，存在全域身份冒用风险。",
        ));
    }
    let endpoints = lower_strings(
        ca.get("Web Enrollment")
            .or_else(|| ca.get("Enrollment Endpoints")),
    );
    if endpoints.iter().any(|ep| ep.contains("http://")) {
        out.push(finding(
            name,
            "ESC8",
            "high",
            "CA Web Enrollment 存在明文 HTTP 端点：NTLM Relay 候选目标（配合 PetitPotam/PrinterBug 强制认证可接管账户）。",
        ));
    }
    let manage_ca = ca.get("ManageCA Principals");
    let manage_certs = ca.get("ManageCertificates Principals");
    let ca_access = ca.get("Access Rights");
    if has_low_priv(manage_ca) {
        out.push(finding(
            name,
            "ESC7",
            "high",
            "CA ACL 缺陷：低权限主体拥有 ManageCA 权限，可开启 EDITF_ATTRIBUTESUBJECTALTNAME2 或添加证书官员。",
        ));
    }
    if has_low_priv(manage_certs) {
        out.push(finding(
            name,
            "ESC7",
            "high",
            "CA ACL 缺陷：低权限主体拥有 ManageCertificates 权限，可自行批准挂起的证书申请。",
        ));
    }
    if has_low_priv(ca_access) && !has_low_priv(manage_ca) && !has_low_priv(manage_certs) {
        out.push(finding(
            name,
            "ESC7",
            "high",
            "CA ACL 缺陷：低权限主体拥有 CA 访问权限（Access Rights）。",
        ));
    }
    let mapping = ca
        .get("certificate_mapping_methods")
        .or_else(|| ca.get("CertificateMappingMethods"));
    let m = flag_u64(mapping);
    if (m & 0x4) != 0 {
        out.push(finding(
            name,
            "ESC10",
            "high",
            "CertificateMappingMethods 包含 UPN 映射（0x4）：可通过 UPN 不匹配进行证书身份冒用。",
        ));
    }
    let if_enc = ca
        .get("enforce_encryption_icpr")
        .or_else(|| ca.get("IF_ENFORCEENCRYPTICERTREQUEST"));
    if let Some(v) = if_enc {
        let disabled = v.as_bool() == Some(false) || v.as_i64() == Some(0);
        if disabled {
            out.push(finding(
                name,
                "ESC11",
                "high",
                "IF_ENFORCEENCRYPTICERTREQUEST 未启用：可对 RPC 证书注册（ICPR）端点实施 NTLM Relay。",
            ));
        }
    }
    out
}

/// 分析 Certipy JSON（支持字符串或已解析对象），返回按严重度排序的结构化发现列表。
pub fn analyze_adcs(certipy_json: &str) -> Value {
    let data: Value = match serde_json::from_str(certipy_json) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("certipy output must be JSON: {e}"),
                "findings": [],
                "count": 0,
            });
        }
    };
    let empty = json!({});
    let templates = data
        .get("Certificate Templates")
        .unwrap_or(&empty)
        .as_object()
        .cloned()
        .unwrap_or_default();
    let cas = data
        .get("Certificate Authorities")
        .unwrap_or(&empty)
        .as_object()
        .cloned()
        .unwrap_or_default();

    let mut findings = Vec::new();
    let mut t_names: Vec<&String> = templates.keys().collect();
    t_names.sort();
    for name in t_names {
        findings.extend(template_analysis(name, &templates[name]));
    }
    let mut c_names: Vec<&String> = cas.keys().collect();
    c_names.sort();
    for name in c_names {
        findings.extend(ca_analysis(name, &cas[name]));
    }
    let sev_rank = |f: &Value| match f["severity"].as_str().unwrap_or("") {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        _ => 3,
    };
    findings.sort_by_key(sev_rank);
    json!({
        "ok": true,
        "count": findings.len(),
        "templatesScanned": templates.len(),
        "casScanned": cas.len(),
        "findings": findings,
        "note": "离线规则匹配结果需结合独立验证确认实际可利用性；后续可配合 bh_ingest / BloodHound 做路径级复核",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_esc1_4_9_and_ca_esc6_7_8_10_11() {
        let input = json!({
            "Certificate Templates": {
                "VulnUser": {
                    "Enrollment Flag": [],
                    "Certificate Name Flag": ["ENROLLEE_SUPPLIES_SUBJECT"],
                    "Extended Key Usage": ["Client Authentication"],
                    "Enrollment Rights": ["Domain Users"],
                    "msPKI-Enrollment-Flag": "0x80000",
                    "issuance_policies": "1.3.6.1.4.1.test",
                    "msDS-OIDToGroupLink": "CN=Privileged"
                },
                "AclBad": {
                    "Enrollment Rights": ["Domain Users"],
                    "Write Dacl Principals": ["Domain Users"],
                    "Extended Key Usage": ["Any Purpose"]
                }
            },
            "Certificate Authorities": {
                "CA1": {
                    "User Specified SAN": ["Enabled"],
                    "Web Enrollment": ["http://ca/certsrv/"],
                    "ManageCA Principals": ["Authenticated Users"],
                    "CertificateMappingMethods": "0x4",
                    "IF_ENFORCEENCRYPTICERTREQUEST": false
                }
            }
        })
        .to_string();
        let res = analyze_adcs(&input);
        assert_eq!(res["ok"], true);
        let f = res["findings"].as_array().unwrap();
        let es: Vec<&str> = f.iter().filter_map(|x| x["esc"].as_str()).collect();
        for want in [
            "ESC1", "ESC9", "ESC13", "ESC2", "ESC4", "ESC6", "ESC8", "ESC7", "ESC10", "ESC11",
        ] {
            assert!(es.contains(&want), "missing {want} in {es:?}");
        }
        assert_eq!(f[0]["severity"], "critical");
        assert_eq!(analyze_adcs("not json")["ok"], false);
    }

    #[test]
    fn manager_approval_blocks_esc1_and_deny_all_clean() {
        let t = json!({"Certificate Templates": {"Safe": {
            "Certificate Name Flag": ["Enrollee Supplies Subject"],
            "Extended Key Usage": ["Client Authentication"],
            "Enrollment Rights": ["Domain Users"],
            "Enrollment Flag": ["Manager Approval"]
        }}})
        .to_string();
        let r = analyze_adcs(&t);
        assert_eq!(r["count"], 0);
    }
}
