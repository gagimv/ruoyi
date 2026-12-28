//! YARA 子集纯 Rust 匹配器（文本 `ascii`/`wide`/`nocase`/`fullword`、纯字节 hex 串、简单正则字符串与布尔/量词条件）。
//!
//! 诚实分级：遇到 `base64`、带 `[n-m]` 跳数的复杂 hex、或条件里使用未支持的结构（`for ... in`、`pe.`/`elf.` 模块等）
//! 一律标 `partial` 并写明原因，不返回伪造命中。

use regex::bytes::{Regex, RegexBuilder};

#[derive(Debug, Clone)]
enum YPat {
    Bytes {
        pat: Vec<u8>,
        nocase: bool,
        fullword: bool,
    },
    Hex {
        pat: Vec<Option<u8>>,
    },
    Re(Regex),
}

impl YPat {
    fn matches(&self, data: &[u8]) -> bool {
        match self {
            YPat::Bytes {
                pat,
                nocase,
                fullword,
            } => {
                if pat.is_empty() || pat.len() > data.len() {
                    return false;
                }
                for start in 0..=data.len() - pat.len() {
                    let w = &data[start..start + pat.len()];
                    let eq = if !*nocase {
                        w == &pat[..]
                    } else {
                        w.iter()
                            .zip(pat.iter())
                            .all(|(a, b)| a.eq_ignore_ascii_case(b))
                    };
                    if eq {
                        if *fullword {
                            let before_ok = start == 0 || !is_word_char(data[start - 1]);
                            let end = start + pat.len();
                            let after_ok = end >= data.len() || !is_word_char(data[end]);
                            if !(before_ok && after_ok) {
                                continue;
                            }
                        }
                        return true;
                    }
                }
                false
            }
            YPat::Hex { pat } => {
                if pat.is_empty() || pat.len() > data.len() {
                    return false;
                }
                for start in 0..=data.len() - pat.len() {
                    if pat
                        .iter()
                        .zip(&data[start..start + pat.len()])
                        .all(|(p, b)| p.map(|x| x == *b).unwrap_or(true))
                    {
                        return true;
                    }
                }
                false
            }
            YPat::Re(re) => re.find(data).is_some(),
        }
    }
}

fn is_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[derive(Debug, Clone)]
enum YCond {
    Str(String), // "$a" or wildcard "$a*"
    Bool(bool),
    Not(Box<YCond>),
    And(Vec<YCond>),
    Or(Vec<YCond>),
    Quant {
        min: usize,
        all: bool,
        pattern: Option<String>,
    }, // over them or $prefix*
    QuantGroup {
        min: usize,
        all: bool,
        names: Vec<String>,
    },
    FilesizeCmp {
        op: String,
        bytes: u64,
    },
}

pub struct CompiledYara {
    pub rule_name: String,
    patterns: Vec<(String, YPat)>,
    cond: Option<YCond>,
    pub unsupported: Vec<String>,
}

impl CompiledYara {
    pub fn compile(rule_raw: &str) -> Self {
        let clean = strip_yara_comments(rule_raw);
        let mut unsupported = Vec::new();
        let mut patterns = Vec::new();

        let mut strings_body = String::new();
        let mut cond_body = String::new();
        if let Some((_, after_s)) = find_keyword_section(&clean, "strings", 0) {
            let end = ["condition", "meta"]
                .iter()
                .filter_map(|sec| find_keyword_section(&clean, sec, after_s))
                .map(|(kw_start, _)| kw_start)
                .min()
                .unwrap_or(clean.len());
            strings_body = clean[after_s..end].to_string();
        }
        if let Some((_, after_c)) = find_keyword_section(&clean, "condition", 0) {
            let end = clean.rfind('}').unwrap_or(clean.len()).max(after_c);
            let raw_cond = clean[after_c..end].trim();
            cond_body = raw_cond.to_string();
        } else {
            unsupported.push("missing_condition_section".into());
        }

        let rule_name = clean
            .split_whitespace()
            .collect::<Vec<_>>()
            .windows(2)
            .find(|w| w[0] == "rule")
            .map(|w| w[1].to_string())
            .unwrap_or_else(|| "unnamed".into());

        // 解析 strings 条目（按 `$name =` 起始分割，可跨行 hex/regex）
        let mut i = 0usize;
        let sb = strings_body.as_bytes();
        while i < sb.len() {
            if sb[i] == b'$' {
                let start = i;
                i += 1;
                while i < sb.len() && (sb[i].is_ascii_alphanumeric() || sb[i] == b'_') {
                    i += 1;
                }
                let sname: String = strings_body[start..i].to_string();
                while i < sb.len() && (sb[i].is_ascii_whitespace()) {
                    i += 1;
                }
                if i >= sb.len() || sb[i] != b'=' {
                    continue;
                }
                i += 1;
                while i < sb.len() && sb[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= sb.len() {
                    break;
                }
                if sb[i] == b'"' {
                    i += 1;
                    let mut txt = String::new();
                    let mut esc = false;
                    while i < sb.len() {
                        let ch = sb[i] as char;
                        if esc {
                            match ch {
                                'n' => txt.push('\n'),
                                't' => txt.push('\t'),
                                'r' => txt.push('\r'),
                                '"' => txt.push('"'),
                                '\\' => txt.push('\\'),
                                'x' if i + 2 < sb.len() => {
                                    if let Ok(v) =
                                        u8::from_str_radix(&strings_body[i + 1..i + 3], 16)
                                    {
                                        txt.push(v as char);
                                        i += 2;
                                    } else {
                                        txt.push('x');
                                    }
                                }
                                other => {
                                    txt.push('\\');
                                    txt.push(other);
                                }
                            }
                            esc = false;
                            i += 1;
                            continue;
                        }
                        if ch == '\\' {
                            esc = true;
                            i += 1;
                            continue;
                        }
                        if ch == '"' {
                            i += 1;
                            break;
                        }
                        txt.push(ch);
                        i += 1;
                    }
                    // 行内修饰符直到换行或下一个 `$` 定义
                    let mstart = i;
                    while i < sb.len() && sb[i] != b'\n' {
                        if sb[i] == b'$' {
                            let mut j = i + 1;
                            while j < sb.len() && (sb[j].is_ascii_alphanumeric() || sb[j] == b'_') {
                                j += 1;
                            }
                            let rest: String = strings_body[j..sb.len().min(j + 10)].to_string();
                            if rest.trim_start().starts_with('=') {
                                break;
                            }
                        }
                        i += 1;
                    }
                    let mtxt = strings_body[mstart..i].to_string();
                    let mods: Vec<&str> = mtxt.split_whitespace().collect();
                    let mut wide = false;
                    let mut ascii = false;
                    let mut nocase = false;
                    let mut fullword = false;
                    for m in mods {
                        match m {
                            "ascii" => ascii = true,
                            "wide" => wide = true,
                            "nocase" => nocase = true,
                            "fullword" => fullword = true,
                            "" => {}
                            other => {
                                unsupported.push(format!("yara_string_modifier:{other} on {sname}"))
                            }
                        }
                    }
                    let use_ascii = ascii || !wide;
                    if use_ascii {
                        patterns.push((
                            sname.clone(),
                            YPat::Bytes {
                                pat: txt.as_bytes().to_vec(),
                                nocase,
                                fullword,
                            },
                        ));
                    }
                    if wide {
                        let mut wb = Vec::new();
                        for u in txt.encode_utf16() {
                            wb.extend_from_slice(&u.to_le_bytes());
                        }
                        patterns.push((
                            sname.clone(),
                            YPat::Bytes {
                                pat: wb,
                                nocase,
                                fullword,
                            },
                        ));
                    }
                } else if sb[i] == b'{' {
                    let endb = strings_body[i + 1..].find('}').map(|p| i + 1 + p);
                    if let Some(eb) = endb {
                        let hex_txt = &strings_body[i + 1..eb];
                        let mut pat = Vec::new();
                        let mut bad = false;
                        for tok in hex_txt.split_whitespace() {
                            if tok == "??" {
                                pat.push(None);
                            } else if tok.contains('-') || tok.contains('[') {
                                bad = true;
                            } else if tok.len() == 2 {
                                match u8::from_str_radix(tok, 16) {
                                    Ok(b) => pat.push(Some(b)),
                                    Err(_) => bad = true,
                                }
                            } else if !tok.is_empty() {
                                bad = true;
                            }
                        }
                        if bad || pat.is_empty() {
                            unsupported.push(format!("yara_complex_hex:{sname}"));
                        } else {
                            patterns.push((sname.clone(), YPat::Hex { pat }));
                        }
                        i = eb + 1;
                    } else {
                        i += 1;
                    }
                } else if sb[i] == b'/' {
                    i += 1;
                    let mut re_src = String::new();
                    let mut esc = false;
                    let mut in_class = false;
                    while i < sb.len() {
                        let ch = sb[i] as char;
                        if esc {
                            re_src.push('\\');
                            re_src.push(ch);
                            esc = false;
                            i += 1;
                            continue;
                        }
                        if ch == '\\' {
                            esc = true;
                            i += 1;
                            continue;
                        }
                        if ch == '[' {
                            in_class = true;
                        } else if ch == ']' {
                            in_class = false;
                        } else if ch == '/' && !in_class {
                            i += 1;
                            break;
                        }
                        re_src.push(ch);
                        i += 1;
                    }
                    let mstart = i;
                    while i < sb.len() && sb[i] != b'\n' {
                        i += 1;
                    }
                    let mods = strings_body[mstart..i].to_string().to_ascii_lowercase();
                    let ci = mods.split_whitespace().any(|w| w == "nocase");
                    let mod_pat = if ci { format!("(?i){re_src}") } else { re_src };
                    match RegexBuilder::new(&mod_pat).build() {
                        Ok(re) => patterns.push((sname.clone(), YPat::Re(re))),
                        Err(e) => unsupported.push(format!(
                            "yara_regex_err:{sname}: {}",
                            &e.to_string()[..e.to_string().len().min(40)]
                        )),
                    }
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }

        let cond = if !cond_body.trim().is_empty() {
            let mut p = YParser::new(&cond_body);
            let c = p.parse_or();
            if p.pos < p.toks.len() {
                p.unsup.push(format!(
                    "yara_condition_trailing:{:?}",
                    &p.toks[p.pos..p.toks.len().min(p.pos + 5)]
                ));
            }
            unsupported.extend(p.unsup);
            Some(c)
        } else {
            None
        };

        Self {
            rule_name,
            patterns,
            cond,
            unsupported,
        }
    }

    pub fn is_full(&self) -> bool {
        self.unsupported.is_empty() && self.cond.is_some() && !self.patterns.is_empty()
    }

    pub fn matches(&self, data: &[u8]) -> bool {
        if !self.is_full() {
            return false;
        }
        let mut res: Vec<(String, bool)> = Vec::new();
        for (name, p) in &self.patterns {
            let hit = p.matches(data);
            if let Some(entry) = res.iter_mut().find(|(n, _)| n == name) {
                // 同名 ascii/wide 双形态：任一命中即真
                entry.1 = entry.1 || hit;
            } else {
                res.push((name.clone(), hit));
            }
        }
        self.cond
            .as_ref()
            .map(|c| eval_ycond(c, &res, data.len()))
            .unwrap_or(false)
    }
}

fn eval_ycond(c: &YCond, results: &[(String, bool)], data_len: usize) -> bool {
    match c {
        YCond::Str(name) => results.iter().any(|(n, h)| name_matches(name, n) && *h),
        YCond::Bool(b) => *b,
        YCond::Not(a) => !eval_ycond(a, results, data_len),
        YCond::And(v) => v.iter().all(|x| eval_ycond(x, results, data_len)),
        YCond::Or(v) => v.iter().any(|x| eval_ycond(x, results, data_len)),
        YCond::Quant { min, all, pattern } => {
            let p = pattern.as_deref().unwrap_or("them");
            let selected: Vec<bool> = results
                .iter()
                .filter(|(n, _)| {
                    if p == "them" || p == "$*" || p == "*" {
                        true
                    } else if let Some(pre) = p.strip_suffix('*') {
                        n.starts_with(pre)
                    } else {
                        n == p
                    }
                })
                .map(|(_, h)| *h)
                .collect();
            let hits = selected.iter().filter(|h| **h).count();
            if *all {
                !selected.is_empty() && hits == selected.len()
            } else {
                hits >= *min
            }
        }
        YCond::QuantGroup { min, all, names } => {
            let selected: Vec<bool> = results
                .iter()
                .filter(|(n, _)| names.iter().any(|pat| name_matches(pat, n)))
                .map(|(_, h)| *h)
                .collect();
            let hits = selected.iter().filter(|h| **h).count();
            if *all {
                !selected.is_empty() && hits == selected.len()
            } else {
                hits >= *min
            }
        }
        YCond::FilesizeCmp { op, bytes } => {
            let n = data_len as u64;
            match op.as_str() {
                "<" => n < *bytes,
                "<=" => n <= *bytes,
                ">" => n > *bytes,
                ">=" => n >= *bytes,
                "==" => n == *bytes,
                "!=" => n != *bytes,
                _ => false,
            }
        }
    }
}

fn name_matches(pat: &str, name: &str) -> bool {
    if let Some(pre) = pat.strip_suffix('*') {
        name.starts_with(pre)
    } else {
        pat == name
    }
}

fn strip_yara_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    let mut in_s = false;
    let mut in_re = false;
    let mut esc = false;
    while i < chars.len() {
        let c = chars[i];
        if in_s {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if in_re {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '/' {
                in_re = false;
            }
            i += 1;
            continue;
        }
        if i + 1 < chars.len() && c == '/' && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                if chars[i] == '\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if i + 1 < chars.len() && c == '/' && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '"' {
            in_s = true;
        } else if c == '/' {
            let prev: String = out
                .chars()
                .rev()
                .take(20)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let p = prev.trim_end();
            if p.ends_with('=') || p.ends_with('(') || p.ends_with(',') {
                in_re = true;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// 在字符串字面量之外查找 `kw` 后接 `:` 的位置，返回冒号后的字节偏移（字符串感知）。
fn find_keyword_section(text: &str, kw: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let kb = kw.as_bytes();
    // 必须从字节 0 连续跟踪引号状态，防止从字符串内部起步导致引号奇偶翻转
    let mut i = 0usize;
    let start_match = from.min(bytes.len());
    let mut in_s = false;
    let mut esc = false;
    while i < bytes.len() {
        if in_s {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                in_s = false;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_s = true;
            i += 1;
            continue;
        }
        if i >= start_match && i + kb.len() <= bytes.len() && &bytes[i..i + kb.len()] == kb {
            // 前一个字符不能是标识符字符（防 `mycondition:` 误中）
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let mut j = i + kb.len();
            while j < bytes.len() && (bytes[j] as char).is_whitespace() {
                j += 1;
            }
            if prev_ok && j < bytes.len() && bytes[j] == b':' {
                return Some((i, j + 1));
            }
        }
        i += 1;
    }
    None
}

// 条件词法与递归下降解析
struct YParser {
    toks: Vec<String>,
    pos: usize,
    unsup: Vec<String>,
}

impl YParser {
    fn new(src: &str) -> Self {
        Self {
            toks: tokenize_ycond(src),
            pos: 0,
            unsup: Vec::new(),
        }
    }
    fn push_err(&mut self, msg: String) {
        self.unsup.push(msg);
    }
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
    fn parse_or(&mut self) -> YCond {
        let mut l = self.parse_and();
        while self.peek() == Some("or") {
            self.next();
            let r = self.parse_and();
            l = YCond::Or(vec![l, r]);
        }
        l
    }
    fn parse_and(&mut self) -> YCond {
        let mut l = self.parse_unary();
        while self.peek() == Some("and") {
            self.next();
            let r = self.parse_unary();
            l = YCond::And(vec![l, r]);
        }
        l
    }
    fn parse_unary(&mut self) -> YCond {
        match self.peek() {
            Some("not") => {
                self.next();
                YCond::Not(Box::new(self.parse_unary()))
            }
            _ => self.parse_primary(),
        }
    }
    fn parse_primary(&mut self) -> YCond {
        match self.next() {
            Some(t) if t == "(" => {
                let inner = self.parse_or();
                if self.peek() == Some(")") {
                    self.next();
                } else {
                    self.push_err("yara_missing_paren".into());
                }
                inner
            }
            Some(t) if t == "all" || t == "any" || t.parse::<usize>().is_ok() => {
                let is_all = t == "all";
                let min_n = t.parse::<usize>().unwrap_or(1);
                if self.peek() == Some("of") {
                    self.next();
                    if self.peek() == Some("(") {
                        self.next();
                        let mut names = Vec::new();
                        let mut bad = false;
                        while let Some(tt) = self.next() {
                            if tt == ")" {
                                break;
                            }
                            if tt == "," {
                                continue;
                            }
                            if tt.starts_with('$') && !tt.contains('[') && !tt.contains('(') {
                                names.push(tt);
                            } else {
                                bad = true;
                            }
                        }
                        if bad || names.is_empty() {
                            self.push_err("yara_of_group_complex_item".into());
                            return YCond::Bool(false);
                        }
                        return YCond::QuantGroup {
                            min: if is_all { 0 } else { min_n },
                            all: is_all,
                            names,
                        };
                    }
                    let target = self.next().unwrap_or_else(|| "them".into());
                    let pat = if target == "them" { None } else { Some(target) };
                    YCond::Quant {
                        min: if is_all { 0 } else { min_n },
                        all: is_all,
                        pattern: pat,
                    }
                } else {
                    self.push_err(format!("yara_bad_quantifier_token:{t}"));
                    YCond::Bool(false)
                }
            }
            Some(t) if t == "true" => YCond::Bool(true),
            Some(t) if t == "false" => YCond::Bool(false),
            Some(t) if t == "filesize" => {
                let op = self.next().unwrap_or_default();
                let val_tok = self.next().unwrap_or_else(|| "0".into());
                let mut unit_mult = 1u64;
                let num_str: String = val_tok.chars().take_while(|c| c.is_ascii_digit()).collect();
                if val_tok.len() > num_str.len() {
                    unit_mult = unit_factor(&val_tok[num_str.len()..].to_ascii_lowercase());
                } else if let Some(nxt) = self.peek() {
                    let u = nxt.to_ascii_lowercase();
                    if u == "kb" || u == "mb" || u == "gb" {
                        unit_mult = unit_factor(&u);
                        self.next();
                    }
                }
                let n: u64 = num_str.parse().unwrap_or(0);
                if matches!(op.as_str(), "<" | "<=" | ">" | ">=" | "==" | "!=") {
                    YCond::FilesizeCmp {
                        op,
                        bytes: n.saturating_mul(unit_mult),
                    }
                } else {
                    self.push_err("yara_bad_filesize_op".into());
                    YCond::Bool(false)
                }
            }
            Some(t) if t.starts_with('$') => YCond::Str(t),
            Some(other) => {
                self.push_err(format!("yara_condition_token_unsupported:{other}"));
                YCond::Bool(false)
            }
            None => {
                self.push_err("yara_condition_eof".into());
                YCond::Bool(false)
            }
        }
    }
}

fn unit_factor(u: &str) -> u64 {
    match u {
        "kb" => 1024,
        "mb" => 1024 * 1024,
        "gb" => 1024 * 1024 * 1024,
        _ => 1,
    }
}

fn tokenize_ycond(src: &str) -> Vec<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if "()".contains(c) || "<>=!".contains(c) {
            let mut op = String::new();
            op.push(c);
            if i + 1 < chars.len() && chars[i + 1] == '=' {
                op.push('=');
                i += 1;
            }
            out.push(op);
            i += 1;
            continue;
        }
        if c == ',' || c == '[' || c == ']' {
            out.push(c.to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && !"(),<>=".contains(chars[i]) {
            i += 1;
        }
        let tok: String = chars[start..i].iter().collect();
        // 把 64KB 这类数字+单位拆开
        if let Some(pos) = tok.find(|c: char| !c.is_ascii_digit()) {
            if pos > 0 && tok[..pos].chars().all(|c| c.is_ascii_digit()) {
                out.push(tok[..pos].to_string());
                out.push(tok[pos..].to_string());
                continue;
            }
        }
        out.push(tok);
    }
    out
}

pub fn classify_yara_support(rule_raw: &str) -> (String, Vec<String>) {
    let c = CompiledYara::compile(rule_raw);
    if c.is_full() {
        ("full".into(), Vec::new())
    } else {
        let mut u = c.unsupported;
        u.sort();
        u.dedup();
        ("partial".into(), u)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_nocase_and_quantifier_work() {
        let rule = r#"rule Demo_Rule {
            strings:
                $a = "secret" nocase ascii
                $b = "backup"
                $c = { 41 42 43 }
            condition:
                $a and (1 of them)
        }"#;
        let (s, u) = classify_yara_support(rule);
        assert_eq!(s, "full", "unexpected unsupported: {u:?}");
        let c = CompiledYara::compile(rule);
        assert!(c.matches(b"this is a SECRET file with extra text"));
        assert!(!c.matches(b"only ordinary words here"));
    }

    #[test]
    fn filesize_and_base64_classification() {
        let ok = r#"rule F { strings: $a = "abc" condition: filesize < 64KB and $a }"#;
        let (s, u) = classify_yara_support(ok);
        assert_eq!(s, "full", "unexpected unsupported: {u:?}");
        assert!(CompiledYara::compile(ok).matches(b"xxabcxx"));
        let b64 = r#"rule B64 { strings: $a = "abc" base64 condition: $a }"#;
        assert_eq!(classify_yara_support(b64).0, "partial");
    }
}
