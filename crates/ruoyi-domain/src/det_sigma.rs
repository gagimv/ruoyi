//! 纯 Rust 离线 Sigma 编译与求值器（零外部进程、零新 crate）。
//!
//! 语义对齐上游 `tests/sigma/run_tests.py`（pySigma 子集）：
//! - 普通字符串默认忽略大小写、整串全匹配（未转义 `*`/`?` 为通配符，反斜杠转义字面量）；
//! - `re` 修饰符为正则子串搜索（`regex::Regex` 支持内联 `(?i)` 等；不支持后顾/反向引用）；
//! - `condition` 支持 `and`/`or`/`not`/括号、`1 of sel_*`、`all of sel_*`、`1 of them`、`all of them`；
//! - 遇到不支持的修饰符或正则语法时**绝不静默跳过**：写入 `unsupported` 列表，外层据此把规则标为 `partial`。

use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
enum Pat {
    Wildcard(Regex),
    Re(Regex),
    Num(f64),
    Bool(bool),
    Null,
    Cidr { net: u128, mask: u128, v6: bool },
}

impl Pat {
    fn matches(&self, actual: Option<&Value>) -> bool {
        match self {
            Pat::Null => actual.map(|v| v.is_null()).unwrap_or(true),
            _ => {
                let a = match actual {
                    Some(v) if !v.is_null() => v,
                    _ => return false,
                };
                match self {
                    Pat::Wildcard(re) | Pat::Re(re) => {
                        let s = value_to_match_str(a);
                        re.is_match(&s)
                    }
                    Pat::Num(n) => a
                        .as_f64()
                        .or_else(|| a.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
                        .map(|x| (x - n).abs() < 1e-9)
                        .unwrap_or(false),
                    Pat::Bool(b) => a
                        .as_bool()
                        .or_else(|| {
                            a.as_str()
                                .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                                    "true" | "1" => Some(true),
                                    "false" | "0" => Some(false),
                                    _ => None,
                                })
                        })
                        .map(|x| x == *b)
                        .unwrap_or(false),
                    Pat::Cidr { net, mask, v6 } => parse_ip_u128(a.as_str().unwrap_or(""))
                        .filter(|(_, is6)| is6 == v6)
                        .map(|(ip, _)| (ip & mask) == *net)
                        .unwrap_or(false),
                    Pat::Null => false,
                }
            }
        }
    }
}

fn value_to_match_str(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        other => other.to_string(),
    }
}

fn parse_ip_u128(s: &str) -> Option<(u128, bool)> {
    let s = s.trim();
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        return Some((u32::from(v4) as u128, false));
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        return Some((u128::from(v6), true));
    }
    None
}

fn parse_cidr(s: &str) -> Option<(u128, u128, bool)> {
    let (ip_s, prefix_s) = s.trim().split_once('/')?;
    let prefix: u32 = prefix_s.trim().parse().ok()?;
    let (ip, v6) = parse_ip_u128(ip_s)?;
    if !v6 {
        if prefix > 32 {
            return None;
        }
        let mask: u128 = if prefix == 0 {
            0
        } else {
            (0xFFFF_FFFFu32 << (32 - prefix)) as u128
        };
        let net = (ip & mask) as u32 as u128;
        return Some((net, mask, false));
    }
    if prefix > 128 {
        return None;
    }
    let mask: u128 = if prefix == 0 {
        0
    } else {
        !0u128 << (128 - prefix)
    };
    Some((ip & mask, mask, true))
}

/// Sigma 字符串（非 `re` 修饰符）转 Rust 正则源码（带 `^...$` 全匹配锚点，未转义 `*`/`?` 为通配符）。
fn sigma_string_body_regex(val: &str) -> String {
    let mut out = String::new();
    let mut chars = val.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek().copied() {
                Some(next) if next == '*' || next == '?' || next == '\\' => {
                    chars.next();
                    out.push_str(&regex::escape(&next.to_string()));
                }
                _ => out.push_str("\\\\"),
            },
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            _ => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    out
}

fn sigma_string_to_regex_src(val: &str) -> String {
    format!("^(?:{})$", sigma_string_body_regex(val))
}

fn wildcard_name_match(pat: &str, name: &str) -> bool {
    // `*` 匹配任意序列，`?` 匹配单字符（用于 selection 名称前缀匹配，如 `1 of selection_*`）
    let mut re = String::from("^");
    for c in pat.chars() {
        match c {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            _ => re.push_str(&regex::escape(&c.to_string())),
        }
    }
    re.push('$');
    Regex::new(&re).map(|r| r.is_match(name)).unwrap_or(false)
}

fn compile_pat_for_value(
    val: &Value,
    is_re: bool,
    is_cidr: bool,
    re_ci: bool,
    unsupported: &mut Vec<String>,
) -> Vec<Pat> {
    match val {
        Value::Null => vec![Pat::Null],
        Value::Number(n) => vec![Pat::Num(n.as_f64().unwrap_or(f64::NAN))],
        Value::Bool(b) => vec![Pat::Bool(*b)],
        Value::String(s) => {
            if is_re {
                // 默认大小写敏感，除非正则自带 (?i) 或规则使用 |re|i 修饰符
                match RegexBuilder::new(s).case_insensitive(re_ci).build() {
                    Ok(re) => vec![Pat::Re(re)],
                    Err(e) => {
                        unsupported
                            .push(format!("regex_unsupported({}): {e}", &s[..s.len().min(40)]));
                        Vec::new()
                    }
                }
            } else if is_cidr {
                match parse_cidr(s) {
                    Some((net, mask, v6)) => vec![Pat::Cidr { net, mask, v6 }],
                    None => {
                        unsupported.push(format!("invalid_cidr: {s}"));
                        Vec::new()
                    }
                }
            } else {
                let src = sigma_string_to_regex_src(s);
                match RegexBuilder::new(&src)
                    .case_insensitive(true)
                    .dot_matches_new_line(true)
                    .build()
                {
                    Ok(re) => vec![Pat::Wildcard(re)],
                    Err(e) => {
                        unsupported.push(format!("pattern_regex_err: {e}"));
                        Vec::new()
                    }
                }
            }
        }
        Value::Array(items) => {
            let mut out = Vec::new();
            for it in items {
                out.extend(compile_pat_for_value(
                    it,
                    is_re,
                    is_cidr,
                    re_ci,
                    unsupported,
                ));
            }
            out
        }
        other => {
            let lit = sigma_string_to_regex_src(&other.to_string());
            RegexBuilder::new(&lit)
                .case_insensitive(true)
                .dot_matches_new_line(true)
                .build()
                .map(|re| vec![Pat::Wildcard(re)])
                .unwrap_or_default()
        }
    }
}

#[derive(Debug, Clone)]
enum SelNode {
    And(Vec<SelNode>),
    Or(Vec<SelNode>),
    Field {
        field: String,
        all: bool,
        matchers: Vec<Pat>,
    },
    AlwaysFalse,
}

impl SelNode {
    fn eval(&self, event: &Value) -> bool {
        match self {
            SelNode::And(nodes) => nodes.iter().all(|n| n.eval(event)),
            SelNode::Or(nodes) => nodes.iter().any(|n| n.eval(event)),
            SelNode::Field {
                field,
                all,
                matchers,
            } => {
                let actual = lookup_event_field(event, field);
                let check_one = |m: &Pat| -> bool {
                    if let Some(a) = actual {
                        if let Some(arr) = a.as_array() {
                            return arr.iter().any(|item| m.matches(Some(item)));
                        }
                    }
                    m.matches(actual)
                };
                if *all {
                    matchers.iter().all(check_one)
                } else {
                    matchers.iter().any(check_one)
                }
            }
            SelNode::AlwaysFalse => false,
        }
    }
}

fn selection_from_value(val: &Value, unsupported: &mut Vec<String>) -> SelNode {
    match val {
        Value::Object(map) => {
            let mut nodes = Vec::new();
            for (fspec, v) in map {
                let mut parts = fspec.split('|');
                let field = parts.next().unwrap_or("").to_string();
                let mut mods = Vec::new();
                for p in parts {
                    for sub in p.split('|') {
                        if !sub.is_empty() {
                            mods.push(sub.to_ascii_lowercase());
                        }
                    }
                }
                let mut all = false;
                let mut is_re = false;
                let mut is_cidr = false;
                let mut case_sensitive = false;
                let mut re_ci = false;
                let mut windash = false;
                for m in &mods {
                    match m.as_str() {
                        "contains" | "startswith" | "endswith" => {}
                        "all" => all = true,
                        "re" => is_re = true,
                        "cidr" => is_cidr = true,
                        "windash" => windash = true,
                        "cased" => {
                            case_sensitive = true;
                            re_ci = false;
                        }
                        "i" => {
                            case_sensitive = false;
                            re_ci = true;
                        }
                        other => {
                            unsupported.push(format!("modifier_not_supported:{other} ({field})"))
                        }
                    }
                }
                let node = field_value_node(
                    &field,
                    v,
                    all,
                    is_re,
                    is_cidr,
                    case_sensitive,
                    re_ci,
                    windash,
                    &mods,
                    unsupported,
                );
                nodes.push(node);
            }
            SelNode::And(nodes)
        }
        Value::Array(arr) => {
            let nodes: Vec<SelNode> = arr
                .iter()
                .map(|x| selection_from_value(x, unsupported))
                .collect();
            SelNode::Or(nodes)
        }
        Value::String(s) => {
            // 关键字列表形态（少见）：在常见命令行/URI 字段中搜索
            SelNode::Field {
                field: "CommandLine".into(),
                all: false,
                matchers: vec![Pat::Wildcard(
                    Regex::new(&format!(".*{}.*", regex::escape(s))).expect("kw"),
                )],
            }
        }
        _ => SelNode::AlwaysFalse,
    }
}

fn field_value_node(
    field: &str,
    v: &Value,
    all: bool,
    is_re: bool,
    is_cidr: bool,
    case_sensitive: bool,
    re_ci: bool,
    windash: bool,
    mods: &[String],
    unsupported: &mut Vec<String>,
) -> SelNode {
    let vals: Vec<&Value> = match v {
        Value::Array(arr) => arr.iter().collect(),
        other => vec![other],
    };
    let mut matchers = Vec::new();
    for item in vals {
        if is_re {
            matchers.extend(compile_pat_for_value(item, true, false, re_ci, unsupported));
        } else if is_cidr {
            matchers.extend(compile_pat_for_value(item, false, true, false, unsupported));
        } else if let Some(s) = item.as_str() {
            let mut body = sigma_string_body_regex(s);
            if windash {
                // Sigma windash：Windows 开关前缀 `/` 与 `-` 等价，并兼容 Unicode 横线 `–` / `—`
                let mut w = String::new();
                for ch in body.chars() {
                    if ch == '-' || ch == '/' || ch == '–' || ch == '—' {
                        w.push_str("[-/–—]");
                    } else {
                        w.push(ch);
                    }
                }
                body = w;
            }
            let mut pat_src = format!("^(?:{body})$");
            for m in mods {
                if m == "contains" {
                    pat_src = format!("^(?:.*{body}.*)$");
                } else if m == "startswith" {
                    pat_src = format!("^(?:{body}.*)$");
                } else if m == "endswith" {
                    pat_src = format!("^(?:.*{body})$");
                }
            }
            match RegexBuilder::new(&pat_src)
                .case_insensitive(!case_sensitive)
                .dot_matches_new_line(true)
                .build()
            {
                Ok(re) => matchers.push(Pat::Wildcard(re)),
                Err(e) => unsupported.push(format!("pattern_regex_err: {e}")),
            }
        } else {
            matchers.extend(compile_pat_for_value(
                item,
                false,
                false,
                false,
                unsupported,
            ));
        }
    }
    SelNode::Field {
        field: field.to_string(),
        all,
        matchers,
    }
}

/// 按字段名查事件值：先精确扁平键（如 `userIdentity.type`），再按 `.` 嵌套下钻。
pub fn lookup_event_field<'a>(event: &'a Value, field: &str) -> Option<&'a Value> {
    if let Some(obj) = event.as_object() {
        if let Some(v) = obj.get(field) {
            return Some(v);
        }
    }
    if field.contains('.') {
        let mut cur = event;
        for part in field.split('.') {
            cur = cur.get(part)?;
        }
        return Some(cur);
    }
    None
}

// ---------------- 条件 AST ----------------

#[derive(Debug, Clone)]
enum CondAst {
    Ref(String),
    Quant { kind: QKind, target: QTarget },
    Not(Box<CondAst>),
    And(Vec<CondAst>),
    Or(Vec<CondAst>),
}

#[derive(Debug, Clone)]
enum QKind {
    All,
    Min(usize),
}

#[derive(Debug, Clone)]
enum QTarget {
    Them,
    Pattern(String),
}

fn tokenize_cond(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if c == '(' || c == ')' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            out.push(c.to_string());
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

struct CondParser<'a> {
    toks: &'a [String],
    pos: usize,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }
    fn next(&mut self) -> Option<&'a str> {
        let t = self.peek();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn parse_expr(&mut self, err: &mut Vec<String>) -> CondAst {
        let mut left = self.parse_and(err);
        while self.peek() == Some("or") {
            self.next();
            let right = self.parse_and(err);
            left = match left {
                CondAst::Or(mut v) => {
                    v.push(right);
                    CondAst::Or(v)
                }
                other => CondAst::Or(vec![other, right]),
            };
        }
        left
    }
    fn parse_and(&mut self, err: &mut Vec<String>) -> CondAst {
        let mut left = self.parse_unary(err);
        while self.peek() == Some("and") {
            self.next();
            let right = self.parse_unary(err);
            left = match left {
                CondAst::And(mut v) => {
                    v.push(right);
                    CondAst::And(v)
                }
                other => CondAst::And(vec![other, right]),
            };
        }
        left
    }
    fn parse_unary(&mut self, err: &mut Vec<String>) -> CondAst {
        if self.peek() == Some("not") {
            self.next();
            return CondAst::Not(Box::new(self.parse_unary(err)));
        }
        self.parse_primary(err)
    }
    fn parse_primary(&mut self, err: &mut Vec<String>) -> CondAst {
        match self.next() {
            Some("(") => {
                let inner = self.parse_expr(err);
                if self.peek() == Some(")") {
                    self.next();
                } else {
                    err.push("missing_closing_paren".into());
                }
                inner
            }
            Some(t) if t == "all" || t.parse::<usize>().is_ok() => {
                let kind = if t == "all" {
                    QKind::All
                } else {
                    QKind::Min(t.parse::<usize>().unwrap_or(1))
                };
                if self.peek() == Some("of") {
                    self.next();
                    let target = match self.next() {
                        Some("them") => QTarget::Them,
                        Some(p) => QTarget::Pattern(p.to_string()),
                        None => {
                            err.push("missing_quantifier_target".into());
                            QTarget::Them
                        }
                    };
                    CondAst::Quant { kind, target }
                } else {
                    err.push(format!("unexpected_number_token:{t}"));
                    CondAst::Ref(t.to_string())
                }
            }
            Some(t) => CondAst::Ref(t.to_string()),
            None => {
                err.push("unexpected_end_of_condition".into());
                CondAst::Ref("__invalid__".into())
            }
        }
    }
}

// ---------------- 编译后的规则 ----------------

pub struct CompiledSigma {
    selections: BTreeMap<String, SelNode>,
    conditions: Vec<CondAst>,
    pub unsupported: Vec<String>,
}

impl CompiledSigma {
    pub fn compile(rule_def: &Value) -> Self {
        let mut unsupported = Vec::new();
        let mut selections: BTreeMap<String, SelNode> = BTreeMap::new();
        let mut cond_exprs: Vec<String> = Vec::new();

        if let Some(det) = rule_def.get("detection").and_then(|d| d.as_object()) {
            for (k, v) in det {
                if k == "condition" {
                    match v {
                        Value::String(s) => cond_exprs.push(s.clone()),
                        Value::Array(arr) => {
                            for item in arr {
                                if let Some(s) = item.as_str() {
                                    cond_exprs.push(s.to_string());
                                }
                            }
                        }
                        _ => unsupported.push("invalid_condition_type".into()),
                    }
                    continue;
                }
                selections.insert(k.clone(), selection_from_value(v, &mut unsupported));
            }
        } else {
            unsupported.push("missing_detection_block".into());
        }

        let mut conditions = Vec::new();
        for c in &cond_exprs {
            let toks = tokenize_cond(c);
            let mut p = CondParser {
                toks: &toks,
                pos: 0,
            };
            let ast = p.parse_expr(&mut unsupported);
            if p.pos < p.toks.len() {
                unsupported.push(format!("trailing_condition_tokens: {:?}", &p.toks[p.pos..]));
            }
            conditions.push(ast);
        }
        if conditions.is_empty() {
            unsupported.push("empty_condition".into());
        }

        // 校验条件里引用的选择确实存在（通配引用允许匹配 0 个吗？上游 pySigma 会报错或匹配失败，这里检查非通配引用）
        fn check_refs(ast: &CondAst, sels: &BTreeMap<String, SelNode>, unsup: &mut Vec<String>) {
            match ast {
                CondAst::Ref(name) => {
                    if !sels.contains_key(name) {
                        unsup.push(format!("condition_unknown_selection:{name}"));
                    }
                }
                CondAst::Quant { kind: _, target } => {
                    if let QTarget::Pattern(p) = target {
                        if !sels.keys().any(|k| wildcard_name_match(p, k)) {
                            unsup.push(format!("condition_empty_wildcard:{p}"));
                        }
                    }
                }
                CondAst::Not(a) => check_refs(a, sels, unsup),
                CondAst::And(v) | CondAst::Or(v) => {
                    for a in v {
                        check_refs(a, sels, unsup);
                    }
                }
            }
        }
        for c in &conditions {
            check_refs(c, &selections, &mut unsupported);
        }

        Self {
            selections,
            conditions,
            unsupported,
        }
    }

    pub fn is_full(&self) -> bool {
        self.unsupported.is_empty()
    }

    pub fn matches(&self, event: &Value) -> bool {
        if !self.is_full() {
            return false;
        }
        self.conditions.iter().any(|c| self.eval_cond(c, event))
    }

    fn eval_cond(&self, ast: &CondAst, event: &Value) -> bool {
        match ast {
            CondAst::Ref(name) => self
                .selections
                .get(name)
                .map(|s| s.eval(event))
                .unwrap_or(false),
            CondAst::Quant { kind, target } => {
                let names: Vec<&String> = match target {
                    QTarget::Them => self.selections.keys().collect(),
                    QTarget::Pattern(p) => self
                        .selections
                        .keys()
                        .filter(|k| wildcard_name_match(p, k))
                        .collect(),
                };
                if names.is_empty() {
                    return false;
                }
                let hits = names
                    .iter()
                    .filter(|n| {
                        self.selections
                            .get(**n)
                            .map(|s| s.eval(event))
                            .unwrap_or(false)
                    })
                    .count();
                match kind {
                    QKind::All => hits == names.len(),
                    QKind::Min(min) => hits >= *min,
                }
            }
            CondAst::Not(a) => !self.eval_cond(a, event),
            CondAst::And(v) => v.iter().all(|a| self.eval_cond(a, event)),
            CondAst::Or(v) => v.iter().any(|a| self.eval_cond(a, event)),
        }
    }
}

pub fn classify_sigma_support(rule_def: &Value) -> (String, Vec<String>) {
    let c = CompiledSigma::compile(rule_def);
    if c.is_full() {
        ("full".into(), Vec::new())
    } else {
        let mut u = c.unsupported;
        u.sort();
        u.dedup();
        ("partial".into(), u)
    }
}

// ---------------- Sigma correlation（value_count / event_count / temporal） ----------------

#[derive(Debug, Clone)]
pub struct CorrBaseHit {
    pub rule_sigma_id: String,
    pub ts_ms: i64,
    pub event: Value,
}

pub fn parse_timespan_ms(s: &str) -> Option<i64> {
    let t = s.trim().to_ascii_lowercase();
    if t.len() < 2 {
        return None;
    }
    let (num, unit) = t.split_at(t.len() - 1);
    let n: i64 = num.parse().ok()?;
    match unit {
        "s" => Some(n * 1000),
        "m" => Some(n * 60_000),
        "h" => Some(n * 3_600_000),
        "d" => Some(n * 86_400_000),
        _ => None,
    }
}

pub fn classify_correlation_support(corr_def: &Value) -> (String, Vec<String>) {
    let corr = match corr_def.get("correlation").or(Some(corr_def)) {
        Some(c) if c.is_object() => c,
        _ => return ("partial".into(), vec!["missing_correlation".into()]),
    };
    let ty = corr.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let mut unsup = Vec::new();
    if !matches!(ty, "value_count" | "event_count") {
        unsup.push(format!("correlation_type_not_supported:{ty}"));
    }
    if corr
        .get("timespan")
        .and_then(|v| v.as_str())
        .and_then(parse_timespan_ms)
        .is_none()
    {
        unsup.push("correlation_invalid_timespan".into());
    }
    let rules = corr
        .get("rules")
        .and_then(|r| r.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if rules == 0 {
        unsup.push("correlation_empty_rules".into());
    }
    if unsup.is_empty() {
        ("full".into(), unsup)
    } else {
        ("partial".into(), unsup)
    }
}

/// 在基础规则命中流上评估 correlation 规则，返回聚合命中摘要。
pub fn eval_correlation(corr_def: &Value, base_hits: &[CorrBaseHit]) -> Vec<Value> {
    if classify_correlation_support(corr_def).0 != "full" {
        return Vec::new();
    }
    let corr = corr_def.get("correlation").unwrap_or(corr_def);
    let ty = corr.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let wanted: BTreeSet<String> = corr
        .get("rules")
        .and_then(|r| r.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    let group_by: Vec<String> = corr
        .get("group-by")
        .and_then(|g| g.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    let span_ms = corr
        .get("timespan")
        .and_then(|v| v.as_str())
        .and_then(parse_timespan_ms)
        .unwrap_or(600_000);
    let cond = corr.get("condition").cloned().unwrap_or_else(|| json!({}));
    let gte = cond.get("gte").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
    let count_field = cond
        .get("field")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    // 按 group-by 分组
    let mut groups: BTreeMap<String, (Vec<Value>, Vec<&CorrBaseHit>)> = BTreeMap::new();
    for h in base_hits
        .iter()
        .filter(|h| wanted.contains(&h.rule_sigma_id))
    {
        let vals: Vec<Value> = group_by
            .iter()
            .map(|f| {
                lookup_event_field(&h.event, f)
                    .cloned()
                    .unwrap_or(Value::Null)
            })
            .collect();
        let key = serde_json::to_string(&vals).unwrap_or_else(|_| "[]".into());
        let entry = groups.entry(key).or_insert_with(|| (vals, Vec::new()));
        entry.1.push(h);
    }

    let mut out = Vec::new();
    for (key, (vals, mut hits)) in groups {
        hits.sort_by_key(|h| h.ts_ms);
        let mut best: Option<(usize, usize)> = None; // (i, j) inclusive slice
        for i in 0..hits.len() {
            let t0 = hits[i].ts_ms;
            for j in i..hits.len() {
                if hits[j].ts_ms - t0 > span_ms {
                    break;
                }
                let window = &hits[i..=j];
                let ok = if ty == "value_count" {
                    let fld = count_field.as_deref().unwrap_or("");
                    let distinct: BTreeSet<String> = window
                        .iter()
                        .map(|h| {
                            lookup_event_field(&h.event, fld)
                                .map(value_to_match_str)
                                .unwrap_or_default()
                        })
                        .collect();
                    distinct.len() >= gte
                } else {
                    window.len() >= gte
                };
                if ok {
                    best = Some((i, j));
                    break;
                }
            }
            if let Some((bi, bj)) = best {
                if bj > i {
                    break;
                }
                let _ = (bi, bj);
            }
        }
        if let Some((i, j)) = best {
            let slice = &hits[i..=j];
            let cnt = if ty == "value_count" {
                let fld = count_field.as_deref().unwrap_or("");
                slice
                    .iter()
                    .map(|h| {
                        lookup_event_field(&h.event, fld)
                            .map(value_to_match_str)
                            .unwrap_or_default()
                    })
                    .collect::<BTreeSet<_>>()
                    .len()
            } else {
                slice.len()
            };
            let ids: BTreeSet<&str> = slice.iter().map(|h| h.rule_sigma_id.as_str()).collect();
            out.push(json!({
                "groupKey": key,
                "groupBy": group_by.iter().zip(vals.iter()).map(|(k, v)| (k.clone(), v.clone())).collect::<serde_json::Map<String, Value>>(),
                "count": cnt,
                "windowStartMs": slice[0].ts_ms,
                "windowEndMs": slice[slice.len() - 1].ts_ms,
                "matchedSigmaIds": ids.into_iter().collect::<Vec<_>>(),
            }));
        }
    }
    out
}

#[cfg(test)]
mod upstream_fixtures_tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    fn load_sigma_seed() -> Vec<Value> {
        let gz = include_bytes!("../assets/det_sigma_seed.ndjson.gz");
        let mut s = String::new();
        GzDecoder::new(&gz[..])
            .read_to_string(&mut s)
            .expect("gunzip sigma seed");
        s.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).expect("ndjson line"))
            .collect()
    }

    #[test]
    fn sigma_full_rules_pass_all_upstream_fixtures_and_empty_event() {
        let doc: Value =
            serde_json::from_str(include_str!("../assets/det_sigma_fixtures_test.json"))
                .expect("fixtures json");
        let seed = load_sigma_seed();
        let mut by_stem: BTreeMap<String, Value> = BTreeMap::new();
        if let Some(ret) = doc["retiredSigma"].as_object() {
            for (k, v) in ret {
                by_stem.insert(k.clone(), v.clone());
            }
        }
        for r in seed {
            if r["format"] == "sigma" {
                let st = r["stem"].as_str().unwrap_or("").to_string();
                by_stem.insert(st, r["definition"].clone());
            }
        }

        let fixtures = doc["sigmaFixtures"].as_object().expect("sigmaFixtures");
        assert_eq!(fixtures.len(), 372, "expected 372 upstream fixture files");
        let mut total_cases = 0usize;
        let mut full_files = 0usize;
        let mut partial_files = Vec::new();
        let mut failures: Vec<String> = Vec::new();

        for (stem, entry) in fixtures {
            let _sid = entry["sigmaId"].as_str().unwrap_or("");
            let rule_def = by_stem
                .get(stem)
                .unwrap_or_else(|| panic!("missing rule for fixture stem {stem}"));
            let compiled = CompiledSigma::compile(rule_def);
            let cases = entry["cases"].as_array().expect("cases array");

            if !compiled.is_full() {
                partial_files.push((stem.clone(), compiled.unsupported.clone()));
                continue;
            }
            full_files += 1;

            // 空事件求值不 panic
            let _ = compiled.matches(&json!({}));

            let mut seen_true = false;
            let mut seen_false = false;
            for c in cases {
                total_cases += 1;
                let expected = c["expected"].as_bool().unwrap_or(false);
                let ev = &c["event"];
                let got = compiled.matches(ev);
                if expected {
                    seen_true = true;
                } else {
                    seen_false = true;
                }
                if got != expected {
                    failures.push(format!(
                        "{stem} case {:?}: expected {expected} got {got} ev={ev}",
                        c["name"]
                    ));
                }
            }
            assert!(
                seen_true && seen_false,
                "fixture {stem} must have both true and false cases"
            );
        }
        assert!(
            failures.is_empty(),
            "Sigma fixture failures ({}):\n{}",
            failures.len(),
            failures
                .iter()
                .take(40)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );

        // 至少 70% 的普通规则可被纯 Rust 完整执行（先统计打印实际 full 比例）
        let pct = full_files as f64 * 100.0 / fixtures.len() as f64;
        println!(
            "Sigma fixtures: full_files={full_files}/{} ({pct:.1}%), cases_verified={total_cases}, partial_files={}",
            fixtures.len(),
            partial_files.len()
        );
        assert!(
            pct >= 70.0,
            "expected >=70% Sigma rules to be executable in pure Rust, got {pct:.1}%. partial sample: {:?}",
            &partial_files[..partial_files.len().min(10)]
        );
    }

    #[test]
    fn sigma_benign_noise_report_on_full_rules() {
        let doc: Value =
            serde_json::from_str(include_str!("../assets/det_sigma_fixtures_test.json")).unwrap();
        let benign = doc["benignEvents"].as_array().unwrap();
        let seed = load_sigma_seed();
        let mut total_hits = 0usize;
        let mut hit_rules = BTreeSet::new();
        for r in seed {
            if r["format"] != "sigma" {
                continue;
            }
            let c = CompiledSigma::compile(&r["definition"]);
            if !c.is_full() {
                continue;
            }
            for (i, ev) in benign.iter().enumerate() {
                if c.matches(ev) {
                    total_hits += 1;
                    hit_rules.insert(format!("{}(benign#{})", r["ruleUid"], i));
                }
            }
        }
        println!(
            "Benign noise on full Sigma rules: hits={total_hits}, detail={:?}",
            hit_rules
        );
        // 与上游 noise_check.py 基准一致：full 规则在良性语料上必须零误报
        assert_eq!(
            total_hits, 0,
            "noise detected on benign corpus: {hit_rules:?}"
        );
    }

    #[test]
    fn correlation_value_count_window_works() {
        let rule = json!({
            "correlation": {
                "type": "value_count",
                "rules": ["r1"],
                "group-by": ["user"],
                "timespan": "10m",
                "condition": {"gte": 3, "field": "target"}
            }
        });
        assert_eq!(classify_correlation_support(&rule).0, "full");
        let hits = vec![
            CorrBaseHit {
                rule_sigma_id: "r1".into(),
                ts_ms: 0,
                event: json!({"user":"u1","target":"a"}),
            },
            CorrBaseHit {
                rule_sigma_id: "r1".into(),
                ts_ms: 60_000,
                event: json!({"user":"u1","target":"b"}),
            },
            CorrBaseHit {
                rule_sigma_id: "r1".into(),
                ts_ms: 120_000,
                event: json!({"user":"u1","target":"c"}),
            },
            // 不同用户不应混入
            CorrBaseHit {
                rule_sigma_id: "r1".into(),
                ts_ms: 120_000,
                event: json!({"user":"u2","target":"x"}),
            },
        ];
        let out = eval_correlation(&rule, &hits);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["count"], json!(3));
        assert_eq!(out[0]["groupBy"]["user"], json!("u1"));
    }
}
