//! 云与容器配置纯离线分析器：IAM 提权原语、S3 桶名抽取、EC2 user-data 泄密、
//! Terraform state 明文秘密/敏感输出、Kubernetes 清单 RBAC 与容器逃逸面。
//!
//! 规则移植自 Decepticon（Apache-2.0）`tools/cloud/{aws,terraform,k8s}.py` 的纯分析函数
//! （其中 K8s 额外支持 YAML 多文档输入，使用本 crate 的无依赖 `skill_audit::parse_yaml_subset`）。
//! 所有正则去除了 Rust `regex` 不支持的 lookbehind，改用捕获组/边界分组实现。

use crate::skill_audit::parse_yaml_subset;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use std::sync::OnceLock;

fn as_list(v: Option<&Value>) -> Vec<&Value> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a.iter().collect(),
        Some(other) => vec![other],
    }
}

fn to_string_list(v: Option<&Value>) -> Vec<String> {
    as_list(v)
        .into_iter()
        .map(|x| match x {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .collect()
}

fn privesc_primitive(act: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match act {
        "iam:createaccesskey" => (
            "critical",
            "IAM CreateAccessKey privilege escalation",
            "可为任意用户（含管理员）创建 AccessKey，导致账户接管。",
        ),
        "iam:updateloginprofile" => (
            "critical",
            "IAM UpdateLoginProfile privilege escalation",
            "可重置任意用户（含管理员）控制台密码，导致控制台接管。",
        ),
        "iam:putuserpolicy" => (
            "critical",
            "IAM PutUserPolicy privilege escalation",
            "可为任意用户挂载内联策略，直接赋予任意权限。",
        ),
        "iam:attachuserpolicy" => (
            "critical",
            "IAM AttachUserPolicy privilege escalation",
            "可为任意用户挂载托管策略（如 AdministratorAccess）。",
        ),
        "iam:attachrolepolicy" => (
            "critical",
            "IAM AttachRolePolicy privilege escalation",
            "可为任意角色挂载托管策略，实现角色接管。",
        ),
        "iam:putrolepolicy" => (
            "critical",
            "IAM PutRolePolicy privilege escalation",
            "可为任意角色写入内联策略，授予任意权限。",
        ),
        "iam:createpolicyversion" => (
            "high",
            "IAM CreatePolicyVersion with SetAsDefault",
            "可将托管策略的默认版本替换为攻击者构造的版本。",
        ),
        "iam:passrole" => (
            "high",
            "iam:PassRole primitive",
            "与计算服务（Lambda/EC2/ECS）配合时可传递高权限角色。",
        ),
        "sts:assumerole" => (
            "medium",
            "sts:AssumeRole grant",
            "若目标角色信任策略允许当前调用者，可直接扮演角色接管权限。",
        ),
        "lambda:createfunction" => (
            "high",
            "lambda:CreateFunction primitive",
            "配合 iam:PassRole 可创建绑定高权限执行角色的 Lambda 函数。",
        ),
        "lambda:updatefunctioncode" => (
            "high",
            "lambda:UpdateFunctionCode primitive",
            "可替换受信任 Lambda 代码，用于持久化与横向移动。",
        ),
        "ec2:runinstances" => (
            "high",
            "ec2:RunInstances primitive",
            "可通过实例配置文件启动挂载任意角色的 EC2，经元数据获取角色凭据。",
        ),
        _ => return None,
    })
}

/// IAM Policy JSON 提权与过宽权限审计。
pub fn iam_policy_audit(policy_json: &str) -> Value {
    let data: Value = match serde_json::from_str(policy_json) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("policy must be valid JSON: {e}"),
                "findings": [],
            });
        }
    };
    let mut findings = Vec::new();
    let mut idx = 0usize;
    for stmt in as_list(data.get("Statement")) {
        let effect = stmt
            .get("Effect")
            .and_then(Value::as_str)
            .unwrap_or("Allow")
            .to_ascii_lowercase();
        if effect != "allow" {
            continue;
        }
        let raw_res: Vec<Value> = match stmt.get("Resource") {
            Some(Value::Array(arr)) => arr.clone(),
            Some(other) => vec![other.clone()],
            None => vec![Value::String("*".into())],
        };
        let broad = raw_res.iter().any(|r| r.as_str() == Some("*"));

        let actions: Vec<String> = if let Some(a) = stmt.get("Action") {
            to_string_list(Some(a))
        } else if let Some(na) = stmt.get("NotAction") {
            if broad {
                idx += 1;
                let excluded = to_string_list(Some(na)).join(", ");
                findings.push(json!({
                    "id": format!("iam-{idx:04}"),
                    "severity": "high",
                    "title": "Allow NotAction on all resources (near-wildcard)",
                    "detail": format!("Effect=Allow 配 NotAction 且 Resource=* 等价于放行除 {excluded} 外的一切操作（近似 * 权限）"),
                    "action": "*",
                    "resource": "*",
                }));
            }
            continue;
        } else {
            vec!["*".to_string()]
        };
        for action in &actions {
            let act = action.to_ascii_lowercase();
            for r in &raw_res {
                let res_s = match r {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                if act == "*" && res_s == "*" {
                    idx += 1;
                    findings.push(json!({
                        "id": format!("iam-{idx:04}"),
                        "severity": "critical",
                        "title": "Wildcard Action on Wildcard Resource",
                        "detail": "Effect=Allow, Action=*, Resource=*：账户级完全接管权限。",
                        "action": act,
                        "resource": res_s,
                    }));
                    continue;
                }
                if act.ends_with(":*") && res_s == "*" {
                    idx += 1;
                    findings.push(json!({
                        "id": format!("iam-{idx:04}"),
                        "severity": "high",
                        "title": format!("Wildcard {act} on all resources"),
                        "detail": format!("服务 {} 的全部动作在 Resource=* 上开放。", act.split(':').next().unwrap_or("")),
                        "action": act,
                        "resource": res_s,
                    }));
                }
                let stripped = act.trim_matches('*');
                if let Some((sev, title, detail)) = privesc_primitive(stripped) {
                    idx += 1;
                    findings.push(json!({
                        "id": format!("iam-{idx:04}"),
                        "severity": sev,
                        "title": title,
                        "detail": detail,
                        "action": act,
                        "resource": res_s,
                    }));
                }
            }
        }
    }
    json!({
        "ok": true,
        "count": findings.len(),
        "findings": findings,
        "note": "基于 Rhino Security Labs 权限提升原语矩阵的静态匹配；提权链需结合 PassRole 计算服务与信任策略复核",
    })
}

/// 从任意文本中抽取 S3 桶名（s3:// 路径式、虚拟主机式、path-style HTTPS）。
pub fn s3_buckets_from_text(text: &str) -> Value {
    static R1: OnceLock<Regex> = OnceLock::new();
    static R2: OnceLock<Regex> = OnceLock::new();
    static R3: OnceLock<Regex> = OnceLock::new();
    let r1 = R1.get_or_init(|| {
        Regex::new(r"(?i)s3://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(?:/|$)").unwrap()
    });
    let r2 = R2.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^a-z0-9.\-])([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[-.][a-z0-9-]+)?\.amazonaws\.com").unwrap()
    });
    let r3 = R3.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[^a-z0-9.\-])s3(?:[-.][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(?:/|$)").unwrap()
    });
    let mut names: Vec<String> = Vec::new();
    for re in [r1, r2, r3] {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                let n = m
                    .as_str()
                    .to_ascii_lowercase()
                    .trim_end_matches('.')
                    .to_string();
                if !n.is_empty() && n != "s3" && !names.contains(&n) {
                    names.push(n);
                }
            }
        }
    }
    json!({"count": names.len(), "buckets": names})
}

/// EC2 user-data / Cloud-Init 文本中的密钥与口令模式扫描。
pub fn user_data_secrets(text: &str) -> Value {
    let pats: Vec<(&str, Regex, usize)> = vec![
        (
            "aws_access_key",
            Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            0,
        ),
        (
            "aws_secret_key",
            Regex::new(r"(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{40})(?:$|[^A-Za-z0-9+/])").unwrap(),
            1,
        ),
        (
            "ssh_private_key",
            Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap(),
            0,
        ),
        (
            "github_token",
            Regex::new(r"ghp_[A-Za-z0-9]{36}").unwrap(),
            0,
        ),
        (
            "slack_token",
            Regex::new(r"xox[baprs]-[A-Za-z0-9\-]{10,}").unwrap(),
            0,
        ),
        (
            "password_literal",
            Regex::new(r#"(?i)(password|passwd|pwd)\s*[:=]\s*[^\s"']{6,}"#).unwrap(),
            0,
        ),
    ];
    let mut items = Vec::new();
    for (kind, re, grp) in pats {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(grp).or_else(|| caps.get(0)) {
                let snippet: String = m.as_str().chars().take(80).collect();
                items.push(json!({"kind": kind, "snippet": snippet}));
            }
        }
    }
    json!({"count": items.len(), "matches": items, "note": "匹配结果仅为候选敏感片段，使用前请做非破坏性只读验证"})
}

fn tf_secret_keys() -> &'static HashSet<&'static str> {
    static S: OnceLock<HashSet<&'static str>> = OnceLock::new();
    S.get_or_init(|| {
        [
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "private_key",
            "aws_secret_access_key",
            "client_secret",
            "connection_string",
            "jwt_secret",
            "db_password",
            "master_password",
        ]
        .into_iter()
        .collect()
    })
}

fn walk_tf_secrets(
    obj: &Value,
    resource: &str,
    path: &str,
    secrets: &mut Vec<Value>,
    findings: &mut Vec<Value>,
) {
    match obj {
        Value::Object(map) => {
            for (k, v) in map {
                let kp = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if tf_secret_keys().contains(&k.to_ascii_lowercase().as_str()) {
                    if let Some(s) = v.as_str() {
                        if !s.is_empty() {
                            let snippet: String = s.chars().take(80).collect();
                            secrets.push(
                                json!({"resource": resource, "keyPath": kp, "snippet": snippet}),
                            );
                            findings.push(json!({
                                "kind": "plaintext_secret",
                                "resource": resource,
                                "detail": format!("{kp} 包含明文秘密值"),
                                "severity": "high",
                            }));
                        }
                    }
                }
                walk_tf_secrets(v, resource, &kp, secrets, findings);
            }
        }
        Value::Array(arr) => {
            for (i, item) in arr.iter().enumerate() {
                walk_tf_secrets(item, resource, &format!("{path}[{i}]"), secrets, findings);
            }
        }
        _ => {}
    }
}

/// Terraform state JSON 审计：敏感输出明文、资源属性明文秘密、后端与 provider 信息。
pub fn tfstate_audit(tfstate_json: &str) -> Value {
    let payload: Value = match serde_json::from_str(tfstate_json) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("invalid tfstate JSON: {e}"),
                "findings": [{"kind":"parse-error","resource":"-","detail":"Invalid JSON","severity":"medium"}],
            });
        }
    };
    let mut findings = Vec::new();
    let mut secrets = Vec::new();
    let mut sensitive_outputs = Vec::new();
    let mut output_names = Vec::new();
    if let Some(outputs) = payload.get("outputs").and_then(Value::as_object) {
        for (name, meta) in outputs {
            output_names.push(Value::String(name.clone()));
            if meta.get("sensitive").and_then(Value::as_bool) == Some(true) {
                sensitive_outputs.push(Value::String(name.clone()));
                findings.push(json!({
                    "kind": "sensitive_output",
                    "resource": format!("output.{name}"),
                    "detail": "标记为 sensitive 的输出仍以明文存储在 state 文件中。",
                    "severity": "high",
                }));
            }
        }
    }
    let mut providers: BTreeSet<String> = BTreeSet::new();
    let mut resource_count = 0i64;
    if let Some(resources) = payload.get("resources").and_then(Value::as_array) {
        for r in resources {
            if let Some(p) = r
                .get("provider")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                providers.insert(p.to_string());
            }
            let mode = r.get("mode").and_then(Value::as_str).unwrap_or("?");
            let ty = r.get("type").and_then(Value::as_str).unwrap_or("?");
            let name = r.get("name").and_then(Value::as_str).unwrap_or("?");
            let full = format!("{mode}.{ty}.{name}");
            resource_count += 1;
            if let Some(insts) = r.get("instances").and_then(Value::as_array) {
                for inst in insts {
                    if let Some(attrs) = inst.get("attributes") {
                        walk_tf_secrets(attrs, &full, "", &mut secrets, &mut findings);
                    }
                }
            }
        }
    }
    output_names.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
    json!({
        "ok": true,
        "version": payload.get("version").cloned().unwrap_or(Value::Null),
        "terraform_version": payload.get("terraform_version").cloned().unwrap_or(Value::Null),
        "backend": payload.get("backend").and_then(|b| b.get("type")).cloned().unwrap_or(Value::Null),
        "resources": resource_count,
        "providers": providers.into_iter().collect::<Vec<_>>(),
        "outputs": output_names,
        "sensitive_outputs": sensitive_outputs,
        "secrets_found": secrets.len(),
        "secretsPreview": secrets,
        "findings": findings,
        "note": "tfstate 中的秘密片段已截断展示，落报告时请脱敏并验证是否为真实可用凭据",
    })
}

fn k8s_documents(parsed: &Value) -> Vec<&Value> {
    match parsed {
        Value::Array(arr) => arr.iter().filter(|v| v.is_object()).collect(),
        Value::Object(_) => {
            if parsed.get("kind").and_then(Value::as_str) == Some("List") {
                return parsed
                    .get("items")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter(|v| v.is_object()).collect())
                    .unwrap_or_default();
            }
            vec![parsed]
        }
        _ => Vec::new(),
    }
}

fn k8s_pod_spec(doc: &Value) -> Option<&Value> {
    let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("");
    let spec = doc.get("spec");
    if kind == "Pod" {
        return spec.filter(|s| s.is_object());
    }
    if [
        "Deployment",
        "StatefulSet",
        "DaemonSet",
        "Job",
        "ReplicaSet",
        "CronJob",
    ]
    .contains(&kind)
    {
        if let Some(t) = spec
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"))
            .filter(|s| s.is_object())
        {
            return Some(t);
        }
        if let Some(t) = spec
            .and_then(|s| s.get("jobTemplate"))
            .and_then(|jt| jt.get("spec"))
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"))
            .filter(|s| s.is_object())
        {
            return Some(t);
        }
    }
    None
}

fn k8s_containers(pod: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    for key in ["containers", "initContainers"] {
        if let Some(arr) = pod.get(key).and_then(Value::as_array) {
            out.extend(arr.iter().filter(|c| c.is_object()));
        }
    }
    out
}

/// Kubernetes 清单审计（接受 JSON 字符串，或 `---` 分隔的 YAML 多文档字符串）。
pub fn k8s_audit(manifest_text: &str) -> Value {
    let trimmed = manifest_text.trim();
    if trimmed.is_empty() {
        return json!({"ok": false, "error": "manifest 内容为空", "findings": []});
    }
    let parsed: Value = if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        v
    } else {
        // YAML 多文档解析
        let mut docs = Vec::new();
        let mut cur = String::new();
        for line in manifest_text.lines() {
            if line.trim() == "---" {
                if !cur.trim().is_empty() {
                    if let Ok(v) = parse_yaml_subset(&cur) {
                        if !v.is_null() {
                            docs.push(v);
                        }
                    }
                }
                cur.clear();
            } else {
                cur.push_str(line);
                cur.push('\n');
            }
        }
        if !cur.trim().is_empty() {
            match parse_yaml_subset(&cur) {
                Ok(v) => {
                    if !v.is_null() {
                        docs.push(v);
                    }
                }
                Err(e) => {
                    return json!({
                        "ok": false,
                        "error": format!("manifest 既不是合法 JSON 也不是可解析 YAML: {e}"),
                        "findings": [],
                    });
                }
            }
        }
        Value::Array(docs)
    };

    let dangerous_caps = [
        "SYS_ADMIN",
        "SYS_PTRACE",
        "NET_ADMIN",
        "NET_RAW",
        "SYS_MODULE",
        "DAC_READ_SEARCH",
    ];
    let dangerous_paths = [
        "/",
        "/var/run/docker.sock",
        "/var/lib/kubelet",
        "/proc",
        "/etc",
        "/root",
        "/var",
    ];
    let mut findings = Vec::new();
    let mut idx = 0usize;
    for doc in k8s_documents(&parsed) {
        let kind = doc.get("kind").and_then(Value::as_str).unwrap_or("Unknown");
        let meta = doc.get("metadata");
        let name = meta
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("?");
        let ns = meta
            .and_then(|m| m.get("namespace"))
            .cloned()
            .unwrap_or(Value::Null);
        let push = |f: &mut Vec<Value>, idx: &mut usize, sev: &str, title: String, detail: &str| {
            *idx += 1;
            f.push(json!({
                "id": format!("k8s-{idx:04}"),
                "severity": sev,
                "kind": kind,
                "name": name,
                "namespace": ns,
                "title": title,
                "detail": detail,
            }));
        };

        if kind == "ClusterRole" || kind == "Role" {
            if let Some(rules) = doc.get("rules").and_then(Value::as_array) {
                for rule in rules {
                    let verbs: Vec<String> = to_string_list(rule.get("verbs"))
                        .into_iter()
                        .map(|v| v.to_ascii_lowercase())
                        .collect();
                    let resources = to_string_list(rule.get("resources"));
                    if verbs.iter().any(|v| v == "*") && resources.iter().any(|r| r == "*") {
                        push(
                            &mut findings,
                            &mut idx,
                            "critical",
                            "Wildcard RBAC rule".into(),
                            "verbs=* 且 resources=*，等价于集群管理员权限。",
                        );
                    } else if verbs.iter().any(|v| v == "*")
                        && resources.iter().any(|r| r == "secrets")
                    {
                        push(
                            &mut findings,
                            &mut idx,
                            "high",
                            "Wildcard verbs on secrets".into(),
                            "对 secrets 拥有全部动词权限，可读取/修改范围内全部秘密。",
                        );
                    } else if verbs.iter().any(|v| v == "impersonate") {
                        push(
                            &mut findings,
                            &mut idx,
                            "high",
                            "Impersonation allowed".into(),
                            "允许 impersonate 动词，可冒用其它主体身份。",
                        );
                    }
                }
            }
        }

        let Some(pod) = k8s_pod_spec(doc) else {
            continue;
        };
        for flag in ["hostNetwork", "hostPID", "hostIPC"] {
            if pod.get(flag).and_then(Value::as_bool) == Some(true) {
                push(
                    &mut findings,
                    &mut idx,
                    "high",
                    format!("{flag} enabled"),
                    "Pod 共享宿主机命名空间，扩大容器逃逸面。",
                );
            }
        }
        if let Some(vols) = pod.get("volumes").and_then(Value::as_array) {
            for vol in vols {
                if let Some(path) = vol
                    .get("hostPath")
                    .and_then(|h| h.get("path"))
                    .and_then(Value::as_str)
                {
                    if dangerous_paths.contains(&path)
                        || path.starts_with("/var/run/")
                        || path.starts_with("/proc/")
                        || path.starts_with("/dev/")
                    {
                        let sev = if path.contains("docker.sock") {
                            "critical"
                        } else {
                            "high"
                        };
                        push(
                            &mut findings,
                            &mut idx,
                            sev,
                            format!("hostPath volume at {path}"),
                            "挂载宿主机敏感目录，可直接读写宿主文件系统（常见容器逃逸路径）。",
                        );
                    }
                }
            }
        }
        for c in k8s_containers(pod) {
            let empty_sc = json!({});
            let sc = c.get("securityContext").unwrap_or(&empty_sc);
            let cname = c.get("name").and_then(Value::as_str).unwrap_or("?");
            if sc.get("privileged").and_then(Value::as_bool) == Some(true) {
                push(
                    &mut findings,
                    &mut idx,
                    "critical",
                    format!("Container {cname} privileged"),
                    "privileged: true 授予全部设备与内核能力，极易逃逸。",
                );
            }
            if sc.get("allowPrivilegeEscalation").and_then(Value::as_bool) == Some(true) {
                push(
                    &mut findings,
                    &mut idx,
                    "medium",
                    format!("Container {cname} allowPrivilegeEscalation"),
                    "allowPrivilegeEscalation: true 允许 setuid 二进制在容器内提权。",
                );
            }
            let run_as_zero = sc.get("runAsUser").and_then(Value::as_i64) == Some(0);
            let nonroot_false = sc.get("runAsNonRoot").and_then(Value::as_bool) == Some(false)
                && sc.get("runAsUser").is_none();
            if run_as_zero || nonroot_false {
                push(
                    &mut findings,
                    &mut idx,
                    "medium",
                    format!("Container {cname} runs as root"),
                    "容器默认以 root 身份运行且未强制 runAsNonRoot。",
                );
            }
            let caps: Vec<String> =
                to_string_list(sc.get("capabilities").and_then(|cp| cp.get("add")))
                    .into_iter()
                    .map(|s| s.to_ascii_uppercase())
                    .collect();
            let dangerous: Vec<&String> = caps
                .iter()
                .filter(|c| dangerous_caps.contains(&c.as_str()))
                .collect();
            if !dangerous.is_empty() {
                let names: Vec<&str> = dangerous.iter().map(|s| s.as_str()).collect();
                push(
                    &mut findings,
                    &mut idx,
                    "high",
                    format!("Dangerous capabilities: {}", names.join(", ")),
                    "授予高危 Linux capabilities（如 SYS_ADMIN/SYS_PTRACE），常用于容器逃逸。",
                );
            }
            if let Some(envs) = c.get("env").and_then(Value::as_array) {
                for env in envs {
                    let val = env.get("value").and_then(Value::as_str).unwrap_or("");
                    let ename = env.get("name").and_then(Value::as_str).unwrap_or("");
                    let lower = ename.to_ascii_lowercase();
                    if !val.is_empty()
                        && ["password", "secret", "token", "key", "api"]
                            .iter()
                            .any(|k| lower.contains(k))
                    {
                        push(
                            &mut findings,
                            &mut idx,
                            "medium",
                            format!("Env var {ename} has literal value"),
                            "疑似秘密环境变量使用明文 value，建议改用 valueFrom.secretKeyRef。",
                        );
                    }
                }
            }
        }
    }
    json!({
        "ok": true,
        "count": findings.len(),
        "documentsScanned": k8s_documents(&parsed).len(),
        "findings": findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iam_notaction_and_primitives_and_deny_skipped() {
        let p = json!({"Statement": [
            {"Effect": "Deny", "Action": "*", "Resource": "*"},
            {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "iam:CreateAccessKey"], "Resource": "*"},
            {"Effect": "Allow", "NotAction": "s3:GetObject", "Resource": "*"}
        ]})
        .to_string();
        let r = iam_policy_audit(&p);
        assert_eq!(r["ok"], true);
        let arr = r["findings"].as_array().unwrap();
        assert_eq!(
            arr.iter().filter(|f| f["severity"] == "critical").count(),
            1
        ); // CreateAccessKey critical
        assert!(
            arr.iter()
                .any(|f| f["title"].as_str().unwrap_or("").contains("NotAction"))
        );
        let wild =
            iam_policy_audit(r#"{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}"#);
        assert_eq!(wild["count"], 1);
        assert_eq!(wild["findings"][0]["severity"], "critical");
        assert_eq!(iam_policy_audit("bad")["ok"], false);
    }

    #[test]
    fn s3_and_user_data_extractors_work() {
        let s3 = s3_buckets_from_text(
            "aws s3 ls s3://my-bucket-01/ and https://assets-prod.s3.amazonaws.com/a.txt and https://s3-us-west-2.amazonaws.com/path-bucket/x",
        );
        let b = s3["buckets"].as_array().unwrap();
        assert!(b.iter().any(|x| x == "my-bucket-01"));
        assert!(b.iter().any(|x| x == "assets-prod"));
        assert!(b.iter().any(|x| x == "path-bucket"));

        let u = user_data_secrets(
            "export PASSWORD=supersecret123\naws_key=AKIAIOSFODNN7EXAMPLE\n-----BEGIN RSA PRIVATE KEY-----",
        );
        assert!(u["count"].as_i64().unwrap() >= 3);
    }

    #[test]
    fn tfstate_detects_secrets_and_sensitive_outputs() {
        let tf = json!({
            "version": 4,
            "terraform_version": "1.7.0",
            "outputs": {"db_pass": {"value": "x", "sensitive": true}},
            "resources": [{
                "mode": "managed", "type": "aws_db_instance", "name": "main", "provider": "registry.terraform.io/hashicorp/aws",
                "instances": [{"attributes": {"password": "P@ssw0rd12345", "port": 5432, "nested": {"api_key": "abcdef123456"}}}]
            }]
        }).to_string();
        let r = tfstate_audit(&tf);
        assert_eq!(r["ok"], true);
        assert_eq!(r["sensitive_outputs"].as_array().unwrap().len(), 1);
        assert_eq!(r["secrets_found"], 2);
        assert_eq!(tfstate_audit("bad")["ok"], false);
    }

    #[test]
    fn k8s_yaml_and_rbac_pod_checks() {
        let yml = r#"
kind: Deployment
metadata:
  name: evil-pod
  namespace: default
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: dock
          hostPath:
            path: /var/run/docker.sock
      containers:
        - name: app
          securityContext:
            privileged: true
            capabilities:
              add: [SYS_ADMIN]
          env:
            - name: DB_PASSWORD
              value: plain-secret-1
---
kind: ClusterRole
metadata:
  name: adminish
rules:
  - verbs: ["*"]
    resources: ["*"]
"#;
        let r = k8s_audit(yml);
        assert_eq!(r["ok"], true, "err={}", r["error"]);
        assert_eq!(r["documentsScanned"], 2);
        assert!(
            r["count"].as_i64().unwrap() >= 5,
            "findings={}",
            r["findings"]
        );
        assert_eq!(k8s_audit("").as_object().unwrap()["ok"], json!(false));
    }
}
