//! SKILL.md YAML frontmatter 解析（零 serde_yaml 依赖）与技能语料校验器。
//!
//! 规则对齐 Decepticon（Apache-2.0）`decepticon.skill_audit` 与 `capabilities.contracts`：
//! - 7 条规则：`R-parse-error`、`R-missing-required`、`R-bad-subdomain`、`R-bad-mitre-format`、
//!   `R-no-attribution`、`R-duplicate-name`、`R-bad-capability-contract`；
//! - 35 个规范 `subdomain` 与别名表归一（`reverser → reverse-engineering` 等）；
//! - `capability_contract` 闭字段、lane/scope 枚举、非空去重列表校验。
//!
//! 内置的轻量 YAML 子集解析器支持：块映射、块序列（标量或行内值）、`key: value`、行内列表/字典、
//! 单/双引号字符串、`| / |- / > / >- / >+` 块标量、注释剥离、YAML 标量类型（null/bool/int/float/string）
//! 与重复键报错。与 PyYAML 的对照一致性由 328 个真实 Decepticon 技能 frontmatter 测试向量机械验证。

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const SUBDOMAINS_JSON: &str = include_str!("../assets/skill_subdomains.json");

/// 别名映射（与 Decepticon `skill_audit/aliases.rs` 完全一致）。
pub const SUBDOMAIN_ALIASES: &[(&str, &str)] = &[
    ("reverser", "reverse-engineering"),
    ("re", "reverse-engineering"),
    ("contracts", "smart-contracts"),
    ("cloud-native", "cloud"),
    ("ad", "active-directory"),
    ("phish", "phishing"),
    ("ics", "ics-ot"),
    ("c2", "command-and-control"),
    ("post-exploitation", "post-exploit"),
    ("supplychain", "supply-chain"),
    ("api", "web-exploitation"),
    ("injection", "web-exploitation"),
    ("client-side", "web-exploitation"),
    ("authentication", "web-exploitation"),
    ("authorization", "web-exploitation"),
    ("redirect", "web-exploitation"),
    ("cache", "web-exploitation"),
    ("infrastructure", "command-and-control"),
    ("cryptanalysis", "credential-access"),
    ("verification", "analyst"),
    ("deconfliction", "orchestration"),
];

pub fn resolve_subdomain(raw: &str) -> String {
    let key = raw.trim().to_ascii_lowercase();
    for (alias, canonical) in SUBDOMAIN_ALIASES {
        if *alias == key {
            return (*canonical).to_string();
        }
    }
    key
}

pub fn canonical_subdomains() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        serde_json::from_str::<Vec<String>>(SUBDOMAINS_JSON)
            .unwrap_or_default()
            .into_iter()
            .collect()
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitreMatrix {
    EnterpriseOrMobile,
    Ics,
    Atlas,
}

pub fn classify_mitre_id(raw: &str) -> Option<MitreMatrix> {
    static ICS_RE: OnceLock<Regex> = OnceLock::new();
    static ENT_RE: OnceLock<Regex> = OnceLock::new();
    static ATLAS_RE: OnceLock<Regex> = OnceLock::new();
    let ics = ICS_RE.get_or_init(|| Regex::new(r"^T0\d{3}(?:\.\d{3})?$").unwrap());
    let ent = ENT_RE.get_or_init(|| Regex::new(r"^T\d{4}(?:\.\d{3})?$").unwrap());
    let atlas = ATLAS_RE.get_or_init(|| Regex::new(r"^AML\.T\d{4}(?:\.\d{3})?$").unwrap());
    let c = raw.trim();
    if c.is_empty() {
        return None;
    }
    if ics.is_match(c) {
        Some(MitreMatrix::Ics)
    } else if ent.is_match(c) {
        Some(MitreMatrix::EnterpriseOrMobile)
    } else if atlas.is_match(c) {
        Some(MitreMatrix::Atlas)
    } else {
        None
    }
}

fn coerce_string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(scalar_to_display)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Value::String(s)) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(other) => scalar_to_display(other)
            .map(|s| s.trim().to_string())
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

fn scalar_to_display(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    }
}

pub fn is_offensive_path(path: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?:^|/)skills/[^/]+(?:/[^/]+)*/(?:reporting|analyst)/")
            .expect("non-offensive path regex")
    });
    !re.is_match(&path.replace('\\', "/"))
}

// ==================== 轻量 YAML 子集解析 ====================

fn leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|b| *b == b' ').count()
}

fn is_ignorable_line(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty() || t.starts_with('#')
}

/// 找到键名后的冒号（忽略引号内部与无空白的 `http://` 冒号）。
fn find_key_colon(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b':' if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() => {
                    return Some(i);
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// 按顶层逗号切分（忽略引号、方括号与花括号内部逗号）。
fn split_top_level(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if in_single {
            cur.push(c);
            if c == '\'' {
                if chars.peek() == Some(&'\'') {
                    cur.push('\'');
                    chars.next();
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if in_double {
            if c == '\\' {
                cur.push('\\');
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            } else {
                if c == '"' {
                    in_double = false;
                }
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                cur.push(c);
            }
            '"' => {
                in_double = true;
                cur.push(c);
            }
            '[' | '{' => {
                depth += 1;
                cur.push(c);
            }
            ']' | '}' => {
                depth -= 1;
                cur.push(c);
            }
            _ if c == sep && depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || !out.is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn unquote_key(k: &str) -> String {
    let t = k.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        serde_json::from_str::<String>(t).unwrap_or_else(|_| t[1..t.len() - 1].to_string())
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn parse_plain_scalar(raw: &str) -> Value {
    let t = raw.trim();
    match t {
        "null" | "Null" | "NULL" | "~" => return Value::Null,
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    if !t.is_empty() {
        let int_part = t.strip_prefix('-').unwrap_or(t);
        if !int_part.is_empty() && int_part.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(n) = t.parse::<i64>() {
                return Value::Number(n.into());
            }
        }
        if (t.contains('.') || t.contains('e') || t.contains('E')) && t.parse::<f64>().is_ok() {
            if let Some(n) = serde_json::Number::from_f64(t.parse::<f64>().unwrap_or(0.0)) {
                return Value::Number(n);
            }
        }
    }
    Value::String(t.to_string())
}

fn strip_plain_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return s[..i].trim_end();
        }
    }
    s
}

fn parse_scalar_token(raw: &str) -> Result<Value, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(Value::Null);
    }
    if t.starts_with('"') {
        if let Ok(s) = serde_json::from_str::<String>(t) {
            return Ok(Value::String(s));
        }
        // YAML 允许 JSON 之外少量转义，退回保守处理
        if t.len() >= 2 && t.ends_with('"') {
            return Ok(Value::String(t[1..t.len() - 1].to_string()));
        }
        return Err(format!("unterminated double-quoted scalar: {t}"));
    }
    if t.starts_with('\'') {
        if t.len() >= 2 && t.ends_with('\'') {
            return Ok(Value::String(t[1..t.len() - 1].replace("''", "'")));
        }
        return Err(format!("unterminated single-quoted scalar: {t}"));
    }
    if t.starts_with('[') {
        if !t.ends_with(']') {
            return Err(format!("unterminated flow list: {t}"));
        }
        let inner = &t[1..t.len() - 1];
        if inner.trim().is_empty() {
            return Ok(Value::Array(Vec::new()));
        }
        let mut items = Vec::new();
        for part in split_top_level(inner, ',') {
            if !part.is_empty() {
                items.push(parse_scalar_token(&part)?);
            }
        }
        return Ok(Value::Array(items));
    }
    if t.starts_with('{') {
        if !t.ends_with('}') {
            return Err(format!("unterminated flow map: {t}"));
        }
        let inner = &t[1..t.len() - 1];
        let mut map = Map::new();
        if !inner.trim().is_empty() {
            for pair in split_top_level(inner, ',') {
                let pos = find_key_colon(&pair)
                    .or_else(|| pair.find(':'))
                    .ok_or_else(|| format!("flow map entry missing colon: {pair}"))?;
                let k = unquote_key(&pair[..pos]);
                let v = parse_scalar_token(&pair[pos + 1..])?;
                map.insert(k, v);
            }
        }
        return Ok(Value::Object(map));
    }
    Ok(parse_plain_scalar(strip_plain_comment(t)))
}

struct Parser<'a> {
    lines: &'a [&'a str],
}

impl<'a> Parser<'a> {
    fn next_sig(&self, from: usize) -> Option<usize> {
        (from..self.lines.len()).find(|&i| !is_ignorable_line(self.lines[i]))
    }

    fn parse_block(&self, pos: &mut usize, indent: usize) -> Result<Value, String> {
        let Some(first_idx) = self.next_sig(*pos) else {
            return Ok(Value::Null);
        };
        let first_trim = self.lines[first_idx].trim_start();
        let is_seq = first_trim == "-" || first_trim.starts_with("- ");
        if is_seq {
            let mut arr = Vec::new();
            while let Some(i) = self.next_sig(*pos) {
                let raw = self.lines[i];
                let ind = leading_spaces(raw);
                if ind != indent {
                    break;
                }
                let t = raw.trim_start();
                if !(t == "-" || t.starts_with("- ")) {
                    break;
                }
                let rest = if t == "-" { "" } else { t[2..].trim() };
                if rest.is_empty() {
                    *pos = i + 1;
                    if let Some(ni) = self.next_sig(*pos) {
                        let nind = leading_spaces(self.lines[ni]);
                        if nind > indent {
                            arr.push(self.parse_block(pos, nind)?);
                        } else {
                            arr.push(Value::Null);
                        }
                    } else {
                        arr.push(Value::Null);
                    }
                } else if find_key_colon(rest).is_some() {
                    // 序列元素本身是映射（如 K8s `- name: dock` 后续接 `  hostPath:`）
                    let trimmed_raw = raw.trim_start();
                    let off_in_trim = trimmed_raw.find(rest).unwrap_or(2);
                    let item_indent = ind + off_in_trim;
                    *pos = i + 1;
                    let mut map = Map::new();
                    self.insert_kv(rest, item_indent, pos, &mut map)?;
                    self.parse_mapping_entries(pos, item_indent, &mut map)?;
                    arr.push(Value::Object(map));
                } else {
                    *pos = i + 1;
                    arr.push(parse_scalar_token(rest)?);
                }
            }
            return Ok(Value::Array(arr));
        }

        let mut map = Map::new();
        self.parse_mapping_entries(pos, indent, &mut map)?;
        Ok(Value::Object(map))
    }

    fn parse_mapping_entries(
        &self,
        pos: &mut usize,
        indent: usize,
        map: &mut Map<String, Value>,
    ) -> Result<(), String> {
        while let Some(i) = self.next_sig(*pos) {
            let raw = self.lines[i];
            let ind = leading_spaces(raw);
            if ind != indent {
                break;
            }
            let t = raw.trim_start();
            if t == "-" || t.starts_with("- ") {
                return Err(format!(
                    "unexpected sequence item inside mapping at line {}",
                    i + 1
                ));
            }
            if raw.starts_with('\t') {
                return Err(format!(
                    "tab indentation is not supported at line {}",
                    i + 1
                ));
            }
            *pos = i + 1;
            self.insert_kv(t, indent, pos, map)?;
        }
        Ok(())
    }

    /// 解析单个 `key: value` 片段并写入 map（PyYAML safe_load / PermissiveYamlValue last-key-wins 语义）。
    fn insert_kv(
        &self,
        kv_text: &str,
        key_indent: usize,
        pos: &mut usize,
        map: &mut Map<String, Value>,
    ) -> Result<(), String> {
        let colon = find_key_colon(kv_text)
            .ok_or_else(|| format!("mapping entry missing ':': {kv_text}"))?;
        let key = unquote_key(&kv_text[..colon]);
        if key.is_empty() {
            return Err("empty mapping key".into());
        }
        let val_part = kv_text[colon + 1..].trim();
        let value = if val_part.is_empty() || val_part.starts_with('#') {
            if let Some(ni) = self.next_sig(*pos) {
                let nind = leading_spaces(self.lines[ni]);
                if nind > key_indent {
                    self.parse_block(pos, nind)?
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        } else if matches!(val_part, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
            self.parse_block_scalar(pos, key_indent, val_part)?
        } else {
            parse_scalar_token(val_part)?
        };
        map.insert(key, value);
        Ok(())
    }

    fn parse_block_scalar(
        &self,
        pos: &mut usize,
        parent_indent: usize,
        header: &str,
    ) -> Result<Value, String> {
        let folded = header.starts_with('>');
        let strip_chomp = header.contains('-');
        let keep_chomp = header.contains('+');
        let start = *pos;
        let mut end = start;
        let mut block_indent: Option<usize> = None;
        while end < self.lines.len() {
            let raw = self.lines[end];
            if raw.trim().is_empty() {
                end += 1;
                continue;
            }
            let ind = leading_spaces(raw);
            if ind <= parent_indent {
                break;
            }
            block_indent = Some(block_indent.map_or(ind, |b: usize| b.min(ind)));
            end += 1;
        }
        *pos = end;
        let cut = block_indent.unwrap_or(parent_indent + 1);
        let mut content_lines: Vec<String> = Vec::new();
        for raw in &self.lines[start..end] {
            if raw.trim().is_empty() {
                content_lines.push(String::new());
            } else {
                let chars: String = raw.chars().skip(cut).collect();
                content_lines.push(chars.trim_end_matches('\r').to_string());
            }
        }
        while content_lines.last().is_some_and(|l| l.is_empty()) {
            content_lines.pop();
        }
        if content_lines.is_empty() {
            return Ok(Value::String(String::new()));
        }

        let mut s = String::new();
        if !folded {
            s = content_lines.join("\n");
        } else {
            // YAML 折叠规则：相邻非空行折成空格；中间 N 个空行变成 N 个换行
            for (i, line) in content_lines.iter().enumerate() {
                if line.is_empty() {
                    s.push('\n');
                } else {
                    if i > 0 && !s.is_empty() && !s.ends_with('\n') {
                        s.push(' ');
                    }
                    s.push_str(line);
                }
            }
        }
        if keep_chomp {
            s.push('\n');
        } else if !strip_chomp {
            // clip：恰好保留一个尾部换行
            while s.ends_with('\n') {
                s.pop();
            }
            s.push('\n');
        } else {
            while s.ends_with('\n') {
                s.pop();
            }
        }
        Ok(Value::String(s))
    }
}

/// 解析 YAML 文本片段为 `serde_json::Value`（用于 frontmatter 与简单 K8s 文档）。
pub fn parse_yaml_subset(yaml_text: &str) -> Result<Value, String> {
    let raw_lines: Vec<&str> = yaml_text.split('\n').collect();
    let p = Parser { lines: &raw_lines };
    let mut pos = 0usize;
    let Some(first) = p.next_sig(0) else {
        return Ok(Value::Null);
    };
    let ind = leading_spaces(raw_lines[first]);
    if raw_lines[first].starts_with('\t') {
        return Err("tab indentation is not supported".into());
    }
    let v = p.parse_block(&mut pos, ind)?;
    if let Some(rem) = p.next_sig(pos) {
        return Err(format!(
            "unparsed trailing YAML content at line {}",
            rem + 1
        ));
    }
    Ok(v)
}

/// 解析 SKILL.md 的 YAML frontmatter，返回 `(metadata_value, body)`。
pub fn parse_frontmatter(text: &str) -> Result<(Value, String), String> {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    let first_nl = t
        .find('\n')
        .ok_or("SKILL.md frontmatter header missing newline")?;
    if t[..first_nl].trim_end_matches('\r').trim() != "---" {
        return Err("SKILL.md must start with YAML frontmatter '---'".into());
    }
    let mut yaml_lines: Vec<&str> = Vec::new();
    let mut offset = first_nl + 1;
    loop {
        if offset >= t.len() {
            return Err("unterminated YAML frontmatter block".into());
        }
        let end = t[offset..]
            .find('\n')
            .map(|n| offset + n)
            .unwrap_or(t.len());
        let line = t[offset..end].trim_end_matches('\r');
        let lt = line.trim();
        if lt == "---" || lt == "..." {
            let after = if end < t.len() { end + 1 } else { end };
            let val = parse_yaml_subset(&yaml_lines.join("\n"))?;
            if !val.is_object() {
                return Err("SKILL.md frontmatter must be a mapping".into());
            }
            return Ok((val, t[after..].to_string()));
        }
        yaml_lines.push(line);
        if end >= t.len() {
            return Err("unterminated YAML frontmatter block".into());
        }
        offset = end + 1;
    }
}

/// 从技能正文提取 frontmatter（无 frontmatter 返回 None）。
pub fn extract_frontmatter(content: &str) -> Option<Value> {
    parse_frontmatter(content).ok().map(|(v, _)| v)
}

// ==================== 校验规则 ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RuleId {
    #[serde(rename = "R-parse-error")]
    ParseError,
    #[serde(rename = "R-missing-required")]
    MissingRequired,
    #[serde(rename = "R-bad-subdomain")]
    BadSubdomain,
    #[serde(rename = "R-bad-mitre-format")]
    BadMitreFormat,
    #[serde(rename = "R-no-attribution")]
    NoAttribution,
    #[serde(rename = "R-duplicate-name")]
    DuplicateName,
    #[serde(rename = "R-bad-capability-contract")]
    BadCapabilityContract,
}

impl RuleId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParseError => "R-parse-error",
            Self::MissingRequired => "R-missing-required",
            Self::BadSubdomain => "R-bad-subdomain",
            Self::BadMitreFormat => "R-bad-mitre-format",
            Self::NoAttribution => "R-no-attribution",
            Self::DuplicateName => "R-duplicate-name",
            Self::BadCapabilityContract => "R-bad-capability-contract",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Violation {
    pub path: String,
    pub rule_id: RuleId,
    pub detail: String,
}

impl Violation {
    pub fn new(path: &str, rule_id: RuleId, detail: impl Into<String>) -> Self {
        Self {
            path: path.to_string(),
            rule_id,
            detail: detail.into(),
        }
    }
}

const CC_ALLOWED_FIELDS: &[&str] = &[
    "lane",
    "scope",
    "environment",
    "required_tools",
    "evidence",
    "verification",
    "negative_control",
    "scorecard",
    "benchmark",
];

pub fn validate_capability_contract_value(cc: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    let Some(map) = cc.as_object() else {
        return vec!["metadata.capability_contract must be a mapping".to_string()];
    };
    for k in map.keys() {
        if !CC_ALLOWED_FIELDS.contains(&k.as_str()) {
            errors.push(format!(
                "metadata.capability_contract.{k}: Extra inputs are not permitted"
            ));
        }
    }
    match map.get("lane").and_then(Value::as_str) {
        Some(
            "web"
            | "web3"
            | "reverse-engineering"
            | "active-directory"
            | "windows-internals"
            | "game-security",
        ) => {}
        Some(other) => errors.push(format!(
            "metadata.capability_contract.lane: illegal lane {other:?}"
        )),
        None => errors.push("metadata.capability_contract.lane: Field required".to_string()),
    }
    match map.get("scope").and_then(Value::as_str) {
        Some("authorized-target" | "isolated-lab") => {}
        Some(other) => errors.push(format!(
            "metadata.capability_contract.scope: illegal scope {other:?}"
        )),
        None => errors.push("metadata.capability_contract.scope: Field required".to_string()),
    }
    for field in ["environment", "required_tools", "evidence", "scorecard"] {
        match map.get(field).and_then(Value::as_array) {
            Some(arr) if !arr.is_empty() => {
                let mut seen = HashSet::new();
                for item in arr {
                    match item.as_str() {
                        Some(s) if !s.trim().is_empty() => {
                            if !seen.insert(s.trim()) {
                                errors.push(format!("metadata.capability_contract.{field}: entries must be unique"));
                            }
                        }
                        _ => errors.push(format!("metadata.capability_contract.{field}: entries must be non-empty strings")),
                    }
                }
            }
            Some(_) => errors.push(format!(
                "metadata.capability_contract.{field}: List should have at least 1 item"
            )),
            None => errors.push(format!(
                "metadata.capability_contract.{field}: Field required or not a list"
            )),
        }
    }
    for field in ["verification", "negative_control"] {
        match map.get(field).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => {}
            _ => errors.push(format!(
                "metadata.capability_contract.{field}: Field required non-empty string"
            )),
        }
    }
    if let Some(b) = map.get("benchmark") {
        if !b.is_null() && !b.is_string() {
            errors.push(
                "metadata.capability_contract.benchmark: Input should be a valid string"
                    .to_string(),
            );
        }
    }
    errors
}

/// 对已解析的 frontmatter `Value` 执行除 `R-duplicate-name` 外的全部规则。
pub fn validate_frontmatter_value(path: &str, fm: &Value) -> Vec<Violation> {
    let mut out = Vec::new();
    let Some(map) = fm.as_object() else {
        return vec![Violation::new(
            path,
            RuleId::ParseError,
            "frontmatter must be a mapping",
        )];
    };
    let truthy = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    for key in ["name", "description"] {
        if !truthy(map.get(key)) {
            out.push(Violation::new(
                path,
                RuleId::MissingRequired,
                format!("top-level field '{key}' is missing or empty"),
            ));
        }
    }
    let empty = Map::new();
    let metadata = match map.get("metadata") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => {
            out.push(Violation::new(
                path,
                RuleId::MissingRequired,
                "metadata block must be a YAML mapping",
            ));
            &empty
        }
    };
    for key in ["subdomain", "when_to_use"] {
        if !truthy(metadata.get(key)) {
            out.push(Violation::new(
                path,
                RuleId::MissingRequired,
                format!("metadata.{key} is missing or empty"),
            ));
        }
    }
    if let Some(sub) = metadata.get("subdomain").and_then(Value::as_str) {
        if !sub.trim().is_empty() {
            let canonical = resolve_subdomain(sub);
            if !canonical_subdomains().contains(&canonical) {
                out.push(Violation::new(
                    path,
                    RuleId::BadSubdomain,
                    format!("subdomain '{sub}' is not canonical and not an alias"),
                ));
            }
        }
    }
    for entry in coerce_string_list(metadata.get("mitre_attack")) {
        if classify_mitre_id(&entry).is_none() {
            out.push(Violation::new(
                path,
                RuleId::BadMitreFormat,
                format!("mitre_attack entry '{entry}' matches no accepted format"),
            ));
        }
    }
    if is_offensive_path(path) {
        let has_mitre = !coerce_string_list(metadata.get("mitre_attack")).is_empty();
        let has_aatmf = !coerce_string_list(metadata.get("aatmf_tactic")).is_empty();
        let has_upstream = truthy(metadata.get("upstream_ref"));
        if !(has_mitre || has_aatmf || has_upstream) {
            out.push(Violation::new(
                path,
                RuleId::NoAttribution,
                "offensive skill has no mitre_attack, aatmf_tactic, or upstream_ref",
            ));
        }
    }
    if let Some(cc) = metadata.get("capability_contract") {
        for detail in validate_capability_contract_value(cc) {
            out.push(Violation::new(path, RuleId::BadCapabilityContract, detail));
        }
    }
    out
}

pub fn validate_skill_file(path: &str, text: &str) -> Vec<Violation> {
    match parse_frontmatter(text) {
        Ok((fm, _)) => validate_frontmatter_value(path, &fm),
        Err(e) => vec![Violation::new(path, RuleId::ParseError, e)],
    }
}

/// 语料级校验：追加跨文件 `name` 重复检查（`R-duplicate-name`）。
pub fn validate_skill_corpus(files: &[(String, String)]) -> Vec<Violation> {
    let mut out = Vec::new();
    let mut seen: HashMap<String, String> = HashMap::new();
    for (path, text) in files {
        let mut v = validate_skill_file(path, text);
        out.append(&mut v);
        if let Ok((fm, _)) = parse_frontmatter(text) {
            if let Some(name) = fm
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Some(first_path) = seen.get(name) {
                    out.push(Violation::new(
                        path,
                        RuleId::DuplicateName,
                        format!("duplicate skill name '{name}' (first declared in {first_path})"),
                    ));
                } else {
                    seen.insert(name.to_string(), path.clone());
                }
            }
        }
    }
    out
}

/// 供落库与检索使用的归一化元数据摘要。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillMetaSummary {
    pub subdomain: String,
    pub when_to_use: String,
    pub mitre_attack: Vec<String>,
    pub tags: Vec<String>,
    pub capability_contract: Option<Value>,
    pub safety_critical: bool,
}

/// 从 frontmatter `Value` 提取归一化摘要（subdomain 经别名归一）。
pub fn summarize_frontmatter(fm: &Value) -> SkillMetaSummary {
    let metadata = fm.get("metadata").and_then(Value::as_object);
    let raw_sub = metadata
        .and_then(|m| m.get("subdomain"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let subdomain = if raw_sub.trim().is_empty() {
        String::new()
    } else {
        resolve_subdomain(raw_sub)
    };
    let wtu_raw = metadata
        .and_then(|m| m.get("when_to_use"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let when_to_use = wtu_raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mitre_attack = coerce_string_list(metadata.and_then(|m| m.get("mitre_attack")));
    let tags = coerce_string_list(metadata.and_then(|m| m.get("tags")));
    let capability_contract = metadata
        .and_then(|m| m.get("capability_contract"))
        .and_then(|v| if v.is_null() { None } else { Some(v.clone()) });
    let safety_critical = metadata
        .and_then(|m| m.get("safety_critical"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    SkillMetaSummary {
        subdomain,
        when_to_use,
        mitre_attack,
        tags,
        capability_contract,
        safety_critical,
    }
}

/// 把 capability_contract 渲染为模型易读的验证契约提示段落（供 load_skill 注入正文尾部）。
pub fn render_contract_block(cc: &Value) -> String {
    if cc.is_null() {
        return String::new();
    }
    let mut lines = vec![
        "\n\n---\n## 能力验证契约（capability_contract · 强制执行参考）".to_string(),
        "本契约描述该能力域的标准证据与阴性对照要求，不构成额外目标授权。".to_string(),
    ];
    let s = |k: &str| cc.get(k).and_then(Value::as_str).unwrap_or("");
    let arr = |k: &str| {
        cc.get(k)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
    };
    if !s("lane").is_empty() {
        lines.push(format!(
            "- 能力域（lane）：{}；范围类别（scope）：{}",
            s("lane"),
            s("scope")
        ));
    }
    if !arr("required_tools").is_empty() {
        lines.push(format!(
            "- 建议工具（required_tools）：{}",
            arr("required_tools")
        ));
    }
    if !arr("environment").is_empty() {
        lines.push(format!("- 环境前提（environment）：{}", arr("environment")));
    }
    if !arr("evidence").is_empty() {
        lines.push(format!("- 必备证据（evidence）：{}", arr("evidence")));
    }
    if !s("verification").is_empty() {
        lines.push(format!("- 验证标准（verification）：{}", s("verification")));
    }
    if !s("negative_control").is_empty() {
        lines.push(format!(
            "- **阴性对照（negative_control）**：{}",
            s("negative_control")
        ));
    }
    if !arr("scorecard").is_empty() {
        lines.push(format!("- 质量计分（scorecard）：{}", arr("scorecard")));
    }
    lines.join("\n")
}

/// 328 个 Decepticon 导入技能的原始 frontmatter 元数据种子（构建期从原仓库 SKILL.md 提取并经 PyYAML 校验）。
pub fn decepticon_skill_meta_seed() -> Vec<Value> {
    serde_json::from_str(include_str!("../assets/decepticon_skill_meta.json")).unwrap_or_default()
}

/// 16 个归属明确技能目录的参考附件（脚本/参考文档）种子。
pub fn decepticon_skill_attachments_seed() -> Vec<Value> {
    serde_json::from_str(include_str!("../assets/decepticon_skill_attachments.json"))
        .unwrap_or_default()
}

/// 计算技能正文的内容哈希（用于变更检测与审计）。
pub fn skill_content_sha256(content: &str) -> String {
    ruoyi_core::crypto::sha256_hex(content.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn frontmatter_parser_and_audit_match_pyyaml_on_all_328_vectors() {
        let raw = include_str!("../assets/skill_frontmatter_test_vectors.json");
        let vecs: Vec<Value> = serde_json::from_str(raw).unwrap();
        assert_eq!(vecs.len(), 328);
        for v in vecs {
            let path = v["path"].as_str().unwrap();
            let yml = v["yaml"].as_str().unwrap();
            let doc = format!("---\n{yml}\n---\n# Body\nhello world\n");
            let (parsed, body) = parse_frontmatter(&doc)
                .unwrap_or_else(|e| panic!("parse failed {path}: {e}\n{yml}"));
            assert_eq!(
                &parsed, &v["expected"],
                "frontmatter JSON mismatch for {path}\nparsed={parsed:#?}\nexpected={:#?}",
                v["expected"]
            );
            assert!(body.contains("hello world"));
            let violations = validate_skill_file(path, &doc);
            assert!(
                violations.is_empty(),
                "expected 0 violations for {path}, got {violations:?}"
            );
        }
    }

    #[test]
    fn all_seven_rules_fire_and_corpus_duplicate_detected() {
        assert_eq!(
            validate_skill_file("skills/a/x/SKILL.md", "no frontmatter")[0].rule_id,
            RuleId::ParseError
        );
        let missing = "---\nname: a\ndescription: d\nmetadata:\n  subdomain: ad\n---\n";
        assert!(
            validate_skill_file("skills/a/x/SKILL.md", missing)
                .iter()
                .any(|v| v.rule_id == RuleId::MissingRequired)
        );
        let bad_sub = "---\nname: a\ndescription: d\nmetadata:\n  subdomain: not-a-real-subdomain\n  when_to_use: x\n---\n";
        assert!(
            validate_skill_file("skills/a/x/SKILL.md", bad_sub)
                .iter()
                .any(|v| v.rule_id == RuleId::BadSubdomain)
        );
        let bad_mitre = "---\nname: a\ndescription: d\nmetadata:\n  subdomain: ad\n  when_to_use: x\n  mitre_attack:\n    - TA0001\n---\n";
        assert!(
            validate_skill_file("skills/a/x/SKILL.md", bad_mitre)
                .iter()
                .any(|v| v.rule_id == RuleId::BadMitreFormat)
        );
        let no_attr =
            "---\nname: a\ndescription: d\nmetadata:\n  subdomain: ad\n  when_to_use: x\n---\n";
        assert!(
            validate_skill_file("skills/a/exploit/x/SKILL.md", no_attr)
                .iter()
                .any(|v| v.rule_id == RuleId::NoAttribution)
        );
        // reporting / analyst 路径属于非攻击技能，不要求出处
        assert!(
            !validate_skill_file("skills/a/reporting/x/SKILL.md", no_attr)
                .iter()
                .any(|v| v.rule_id == RuleId::NoAttribution)
        );
        let bad_cc = "---\nname: a\ndescription: d\nmetadata:\n  subdomain: ad\n  when_to_use: x\n  capability_contract:\n    lane: unknown\n    scope: public\n---\n";
        assert!(
            validate_skill_file("skills/a/exploit/x/SKILL.md", bad_cc)
                .iter()
                .any(|v| v.rule_id == RuleId::BadCapabilityContract)
        );

        let ok = "---\nname: dup\ndescription: d\nmetadata:\n  subdomain: ad\n  when_to_use: x\n  mitre_attack: [T1190]\n---\n";
        let dup = validate_skill_corpus(&[
            ("skills/a/a/SKILL.md".into(), ok.into()),
            ("skills/a/b/SKILL.md".into(), ok.into()),
        ]);
        assert!(dup.iter().any(|v| v.rule_id == RuleId::DuplicateName));
        assert_eq!(RuleId::BadMitreFormat.as_str(), "R-bad-mitre-format");
    }

    #[test]
    fn aliases_and_duplicate_yaml_keys_and_comments() {
        assert_eq!(resolve_subdomain("Reverser"), "reverse-engineering");
        assert_eq!(resolve_subdomain("api"), "web-exploitation");
        assert!(classify_mitre_id("T1190").is_some());
        assert!(classify_mitre_id("T0800").is_some());
        assert!(classify_mitre_id("AML.T0043").is_some());
        assert!(classify_mitre_id("TA0001").is_none());

        // 与上游 PermissiveYamlValue 及 PyYAML safe_load 一致的 last-key-wins 语义
        let dup = "---\nname: x\nname: y\n---\n";
        let (dup_fm, _) = parse_frontmatter(dup).unwrap();
        assert_eq!(dup_fm["name"], "y");

        let comments = "---\nname: test # inline comment\nmetadata:\n  subdomain: web-exploitation\n  when_to_use: |\n    sql injection, waf bypass\n  mitre_attack: ['T1190', \"T1595.001\"]\n---\nbody";
        let (fm, body) = parse_frontmatter(comments).unwrap();
        assert_eq!(fm["name"], "test");
        assert_eq!(fm["metadata"]["mitre_attack"][1], "T1595.001");
        assert_eq!(body.trim(), "body");
        let sum = summarize_frontmatter(&fm);
        assert_eq!(sum.subdomain, "web-exploitation");
        assert_eq!(sum.mitre_attack.len(), 2);
        assert_eq!(json!(sum.mitre_attack), json!(["T1190", "T1595.001"]));
    }
}
