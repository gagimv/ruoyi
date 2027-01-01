//! Nuclei 暴露面指纹模板子集（纯 Rust 离线/在线识别 AI 框架控制台）。
//!
//! 支持 `http` 块里的 `method` / `path`（`{{BaseURL}}`、`{{RootURL}}` 变量替换）与
//! `matchers`（`type: word | regex | status`，`part: body | header | all`，`condition: and | or`，
//! `case-insensitive`），块级 `matchers-condition`。其它 Nuclei 高级特性显式标 `partial` 不执行。

use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, RwLock};

static FP_REGEX_CACHE: LazyLock<RwLock<HashMap<String, Arc<Regex>>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

fn cached_regex(pat: &str) -> Option<Arc<Regex>> {
    if let Ok(map) = FP_REGEX_CACHE.read() {
        if let Some(re) = map.get(pat) {
            return Some(Arc::clone(re));
        }
    }
    let compiled = Arc::new(Regex::new(pat).ok()?);
    if let Ok(mut map) = FP_REGEX_CACHE.write() {
        if map.len() >= 5000 {
            map.clear();
        }
        map.insert(pat.to_string(), Arc::clone(&compiled));
    }
    Some(compiled)
}

#[derive(Debug, Clone)]
pub struct FpPlanItem {
    pub method: String,
    pub url: String,
}

pub fn nuclei_http_blocks(def: &Value) -> Vec<Value> {
    def.get("http")
        .or_else(|| def.get("requests"))
        .and_then(|h| h.as_array())
        .cloned()
        .unwrap_or_default()
}

/// 提取模板计划发起的只读请求列表（默认限制 32 条防膨胀）。
pub fn nuclei_plan_requests(def: &Value, base_url: &str) -> Vec<FpPlanItem> {
    let base = base_url.trim().trim_end_matches('/');
    let root = {
        let after = base.split("://").nth(1).unwrap_or(base);
        let host = after.split('/').next().unwrap_or(after);
        let scheme = base.split("://").next().unwrap_or("http");
        format!("{scheme}://{host}")
    };
    let mut out = Vec::new();
    for blk in nuclei_http_blocks(def) {
        let method = blk
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_uppercase();
        let paths: Vec<String> = blk
            .get("path")
            .and_then(|p| p.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        for p in paths {
            let u = p.replace("{{BaseURL}}", base).replace("{{RootURL}}", &root);
            if !out
                .iter()
                .any(|it: &FpPlanItem| it.method == method && it.url == u)
            {
                out.push(FpPlanItem {
                    method: method.clone(),
                    url: u,
                });
            }
            if out.len() >= 32 {
                return out;
            }
        }
    }
    out
}

/// 生成单个 `http` 块的计划请求列表（保证与块索引一一对应）。
pub fn nuclei_plan_block_requests(blk: &Value, base_url: &str) -> Vec<FpPlanItem> {
    let base = base_url.trim().trim_end_matches('/');
    let root = {
        let after = base.split("://").nth(1).unwrap_or(base);
        let host = after.split('/').next().unwrap_or(after);
        let scheme = base.split("://").next().unwrap_or("http");
        format!("{scheme}://{host}")
    };
    let method = blk
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("GET")
        .to_uppercase();
    let mut out = Vec::new();
    if let Some(paths) = blk.get("path").and_then(|p| p.as_array()) {
        for p in paths.iter().filter_map(|v| v.as_str()) {
            let u = p.replace("{{BaseURL}}", base).replace("{{RootURL}}", &root);
            if !out
                .iter()
                .any(|it: &FpPlanItem| it.method == method && it.url == u)
            {
                out.push(FpPlanItem {
                    method: method.clone(),
                    url: u,
                });
            }
        }
    }
    out
}

/// 判断给定的单条 HTTP 请求结果是否命中某个 `http` 块的 matchers。
pub fn nuclei_match_block(
    blk: &Value,
    url: &str,
    status_code: i64,
    headers_text: &str,
    body: &str,
) -> bool {
    let paths: Vec<String> = blk
        .get("path")
        .and_then(|p| p.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if !paths.is_empty() {
        // 检查响应来源 url 的路径后缀与模板 path 替换后的路径一致（或直接检查所有 planned URL 调用方已对齐）
        let u_path = url
            .split("://")
            .nth(1)
            .and_then(|s| s.find('/').map(|i| s[i..].to_string()))
            .unwrap_or_else(|| url.to_string());
        let _ = u_path;
        // 不强制按 path 过滤（调用方按计划请求并一一对应传入块结果），因此不在这里做字符串误伤
    }

    let matchers = blk
        .get("matchers")
        .and_then(|m| m.as_array())
        .cloned()
        .unwrap_or_default();
    if matchers.is_empty() {
        return false;
    }
    let block_and = blk
        .get("matchers-condition")
        .and_then(|v| v.as_str())
        .map(|s| s.eq_ignore_ascii_case("and"))
        .unwrap_or(false);

    let eval_one = |m: &Value| -> bool {
        let ty = m.get("type").and_then(|v| v.as_str()).unwrap_or("word");
        let part = m.get("part").and_then(|v| v.as_str()).unwrap_or("body");
        let ci = m
            .get("case-insensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let hay = match part {
            "header" | "headers" => headers_text.to_string(),
            "all" => format!("{headers_text}\n{body}"),
            _ => body.to_string(),
        };
        let inner_and = m
            .get("condition")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case("and"))
            .unwrap_or(false);

        let mut results: Vec<bool> = Vec::new();
        match ty {
            "word" => {
                if let Some(words) = m.get("words").and_then(|w| w.as_array()) {
                    // 循环不变量外提：大小写不敏感时只对响应正文 lowercase 一次
                    let hay_lower = if ci {
                        hay.to_ascii_lowercase()
                    } else {
                        String::new()
                    };
                    for w in words.iter().filter_map(|v| v.as_str()) {
                        if ci {
                            results.push(hay_lower.contains(&w.to_ascii_lowercase()));
                        } else {
                            results.push(hay.contains(w));
                        }
                    }
                }
            }
            "regex" => {
                if let Some(res) = m.get("regex").and_then(|r| r.as_array()) {
                    for r in res.iter().filter_map(|v| v.as_str()) {
                        let pat = if ci {
                            format!("(?i){r}")
                        } else {
                            r.to_string()
                        };
                        results.push(
                            cached_regex(&pat)
                                .map(|re| re.is_match(&hay))
                                .unwrap_or(false),
                        );
                    }
                }
            }
            "status" => {
                if let Some(sts) = m.get("status").and_then(|s| s.as_array()) {
                    for st in sts {
                        if let Some(n) = st.as_i64() {
                            results.push(n == status_code);
                        }
                    }
                }
            }
            "dsl" => {
                if let Some(exprs) = m.get("dsl").and_then(|d| d.as_array()) {
                    for e in exprs.iter().filter_map(|v| v.as_str()) {
                        results.push(eval_dsl_expr(e, status_code, headers_text, body));
                    }
                }
            }
            _ => results.push(false),
        }
        if results.is_empty() {
            return false;
        }
        if inner_and {
            results.iter().all(|b| *b)
        } else {
            results.iter().any(|b| *b)
        }
    };

    if block_and {
        matchers.iter().all(eval_one)
    } else {
        matchers.iter().any(eval_one)
    }
}

pub fn classify_nuclei_fp_support(def: &Value) -> (String, Vec<String>) {
    let blocks = nuclei_http_blocks(def);
    if blocks.is_empty() {
        return (
            "metadata_only".into(),
            vec!["no_http_block_in_template".into()],
        );
    }
    let mut unsup = Vec::new();
    for blk in &blocks {
        if blk.get("raw").is_some() {
            unsup.push("raw_http_request_not_supported".into());
        }
        let method = blk
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("GET")
            .to_uppercase();
        if method != "GET" && method != "HEAD" && method != "POST" {
            unsup.push(format!("http_method_unsupported:{method}"));
        }
        if blk.get("body").is_some() || blk.get("headers").is_some() {
            // body/headers 在计划器里未附带，标 partial 防只读探测偏离模板
            unsup.push("custom_body_or_headers_in_fp_template".into());
        }
        for m in blk
            .get("matchers")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let t = m.get("type").and_then(|v| v.as_str()).unwrap_or("word");
            if !matches!(t, "word" | "regex" | "status") {
                if t == "dsl" {
                    if let Some(exprs) = m.get("dsl").and_then(|d| d.as_array()) {
                        for e in exprs.iter().filter_map(|v| v.as_str()) {
                            if !dsl_expr_supported(e) {
                                unsup.push(format!(
                                    "dsl_expr_not_supported:{}",
                                    &e[..e.len().min(50)]
                                ));
                            }
                        }
                    }
                } else {
                    unsup.push(format!("matcher_type_not_supported:{t}"));
                }
            }
        }
    }
    if unsup.is_empty() {
        ("full".into(), unsup)
    } else {
        unsup.sort();
        unsup.dedup();
        ("partial".into(), unsup)
    }
}

pub fn nuclei_fp_match_whole(
    def: &Value,
    status_code: i64,
    headers_text: &str,
    body: &str,
) -> Vec<Value> {
    let mut matched = Vec::new();
    for (idx, blk) in nuclei_http_blocks(def).iter().enumerate() {
        if nuclei_match_block(blk, "", status_code, headers_text, body) {
            let matched_names: Vec<&str> = blk
                .get("matchers")
                .and_then(|m| m.as_array())
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("name").and_then(|n| n.as_str()))
                .collect();
            let probable = matched_names.iter().any(|n| n.contains("probable"));
            matched.push(json!({
                "blockIndex": idx,
                "templateName": def.get("id").cloned().unwrap_or_default(),
                "matcherNames": matched_names,
                "probableOnly": probable,
                "note": if probable { "仅命中 probable 级指纹（如 Basic auth realm 名），与同名正常服务存在歧义，非确定指纹" } else { "命中非改名依赖指纹特征" },
            }));
        }
    }
    matched
}

// ---------------- 极简安全 DSL 表达式求值（仅支持 status_code 比较、contains、regex、&&、||、括号） ----------------

fn tokenize_dsl(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '"' {
            let mut s = String::from("\"");
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    s.push(chars[i]);
                    s.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if chars[i] == '"' {
                    s.push('"');
                    i += 1;
                    break;
                }
                s.push(chars[i]);
                i += 1;
            }
            out.push(s);
            continue;
        }
        if i + 1 < chars.len() && (c == '&' || c == '|') && chars[i + 1] == c {
            out.push(format!("{c}{c}"));
            i += 2;
            continue;
        }
        if c == '(' || c == ')' || c == ',' || c == '=' || c == '!' {
            let mut tok = c.to_string();
            if i + 1 < chars.len() && chars[i + 1] == '=' && (c == '=' || c == '!') {
                tok.push('=');
                i += 1;
            }
            out.push(tok);
            i += 1;
            continue;
        }
        let st = i;
        while i < chars.len() && !chars[i].is_whitespace() && !"(),=!&|\"".contains(chars[i]) {
            i += 1;
        }
        if st == i {
            out.push(c.to_string());
            i += 1;
        } else {
            out.push(chars[st..i].iter().collect());
        }
    }
    out
}

fn unquote_dsl(s: &str) -> String {
    let t = s.trim_matches('"');
    let mut out = String::new();
    let mut chars = t.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(next) => out.push(next),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn eval_regex_arg(pat: &str, text: &str) -> bool {
    Regex::new(pat).map(|re| re.is_match(text)).unwrap_or(false)
}

struct DslParser<'a> {
    toks: Vec<String>,
    pos: usize,
    ok: bool,
    status: i64,
    headers: &'a str,
    body: &'a str,
}

impl<'a> DslParser<'a> {
    fn peek(&self) -> Option<&str> {
        self.toks.get(self.pos).map(|s| s.as_str())
    }
    fn next(&mut self) -> Option<String> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }
    fn expr(&mut self) -> bool {
        let mut v = self.and_expr();
        while self.peek() == Some("||") {
            self.next();
            let r = self.and_expr();
            v = v || r;
        }
        v
    }
    fn and_expr(&mut self) -> bool {
        let mut v = self.unary();
        while self.peek() == Some("&&") {
            self.next();
            let r = self.unary();
            v = v && r;
        }
        v
    }
    fn unary(&mut self) -> bool {
        if self.peek() == Some("!") {
            self.next();
            return !self.unary();
        }
        self.primary()
    }
    fn primary(&mut self) -> bool {
        match self.next() {
            Some(t) if t == "(" => {
                let v = self.expr();
                if self.peek() == Some(")") {
                    self.next();
                } else {
                    self.ok = false;
                }
                v
            }
            Some(t) if t == "status_code" => {
                let op = self.next().unwrap_or_default();
                let num = self
                    .next()
                    .and_then(|n| n.parse::<i64>().ok())
                    .unwrap_or(-1);
                match op.as_str() {
                    "==" => self.status == num,
                    "!=" => self.status != num,
                    _ => {
                        self.ok = false;
                        false
                    }
                }
            }
            Some(t) if t == "contains" || t == "regex" => {
                if self.peek() == Some("(") {
                    self.next();
                } else {
                    self.ok = false;
                    return false;
                }
                let a1 = self.next().unwrap_or_default();
                let arg1_is_str = a1.starts_with('"');
                let arg1 = unquote_dsl(&a1);
                let mut part = "body".to_string();
                if t == "contains" {
                    // contains(body, "substr") 或 contains(header, "substr") 也支持 contains("substr") 默认 body
                    if self.peek() == Some(",") {
                        self.next();
                        let a2 = self.next().unwrap_or_default();
                        let hay = match a1.as_str() {
                            "body" => self.body.to_string(),
                            "header" => self.headers.to_string(),
                            _ => {
                                self.ok = false;
                                String::new()
                            }
                        };
                        let needle = unquote_dsl(&a2);
                        if self.peek() == Some(")") {
                            self.next();
                        } else {
                            self.ok = false;
                        }
                        hay.contains(&needle)
                    } else if arg1_is_str {
                        if self.peek() == Some(")") {
                            self.next();
                        } else {
                            self.ok = false;
                        }
                        self.body.contains(&arg1)
                    } else {
                        self.ok = false;
                        false
                    }
                } else {
                    // regex(pattern, header|body) 或 regex(pattern)
                    if self.peek() == Some(",") {
                        self.next();
                        part = self.next().unwrap_or_else(|| "body".into());
                    }
                    if self.peek() == Some(")") {
                        self.next();
                    } else {
                        self.ok = false;
                    }
                    let hay = match part.as_str() {
                        "header" => self.headers,
                        "body" => self.body,
                        _ => {
                            self.ok = false;
                            ""
                        }
                    };
                    let pat = if arg1.contains("\\\"") { &arg1 } else { &arg1 };
                    eval_regex_arg(pat, hay)
                }
            }
            _ => {
                self.ok = false;
                false
            }
        }
    }
}

fn eval_dsl_expr(src: &str, status: i64, headers: &str, body: &str) -> bool {
    let toks = tokenize_dsl(src);
    let mut p = DslParser {
        toks,
        pos: 0,
        ok: true,
        status,
        headers,
        body,
    };
    let v = p.expr();
    if !p.ok || p.pos != p.toks.len() {
        false
    } else {
        v
    }
}

fn dsl_expr_supported(src: &str) -> bool {
    // 先用 dummy 数据试跑一遍并检查 AST 合法性（同时检查正则语法合法性）
    let toks = tokenize_dsl(src);
    let mut p = DslParser {
        toks,
        pos: 0,
        ok: true,
        status: 200,
        headers: "",
        body: "",
    };
    // 检查所有字符串参数里的正则（regex(...) 第一个参数）语法有效
    let mut i = 0;
    while i < p.toks.len() {
        if p.toks[i] == "regex" {
            if i + 2 >= p.toks.len() {
                return false;
            }
            let pat = unquote_dsl(&p.toks[i + 2]);
            if Regex::new(&pat).is_err() {
                return false;
            }
        }
        i += 1;
    }
    let _ = p.expr();
    p.ok && p.pos == p.toks.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nuclei_plan_and_word_match() {
        let def = json!({
            "id": "hexstrike-server",
            "http": [{
                "method": "GET",
                "path": ["{{BaseURL}}/health"],
                "matchers": [{"type": "word", "part": "body", "words": ["HexStrike AI Tools API Server is operational"]}]
            }]
        });
        assert_eq!(classify_nuclei_fp_support(&def).0, "full");
        let plan = nuclei_plan_requests(&def, "https://demo.local:8888/");
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].url, "https://demo.local:8888/health");
        assert!(nuclei_match_block(
            &def["http"][0],
            &plan[0].url,
            200,
            "content-type: text/plain",
            "HexStrike AI Tools API Server is operational"
        ));
        assert!(!nuclei_match_block(
            &def["http"][0],
            &plan[0].url,
            200,
            "content-type: text/plain",
            "OK"
        ));
    }
}
