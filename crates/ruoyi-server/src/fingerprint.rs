//! Web 指纹库核心：规则解析（内置扁平规则 / `fingerprint:` 结构 / nuclei `http.matchers` 模板）、
//! favicon mmh3 与 MD5 摘要、多维特征匹配置信度分级（high/medium/low）、上游规则包解析、
//! 规则与识别结果落库（`biz_fp_rule` / `biz_fp_result`），以及 FOFA/Quake 外部反查。
//!
//! 置信度与优先级约定（对齐参考实现）：
//! - 命中维度 >= 2（header / body / title / favicon / status / version）→ `high`；
//! - 单命中 header / body / favicon 强维度 → `medium`；仅 title 或仅 status → `low`；
//! - 同名规则按来源优先级合并特征：`default` < `upstream` < `learned`，元数据（product/vendor/category/source）后者覆盖前者；
//! - `by_source` 统计的是合并后生效规则按 `source` 的分布，`loaded` 为合并后规则总数。

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::{Arc, OnceLock};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use flate2::read::GzDecoder;
use parking_lot::RwLock;
use regex::Regex;
use ruoyi_core::time::now_string;
use ruoyi_store::StoreError;
use ruoyi_store::db::Db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::state::AppState;

pub const SOURCE_DEFAULT: &str = "default";
pub const SOURCE_UPSTREAM: &str = "upstream";
pub const SOURCE_LEARNED: &str = "learned";

pub const UPSTREAM_TARBALL_URL: &str =
    "https://codeload.github.com/0x727/FingerprintHub/tar.gz/refs/heads/main";
pub const UPSTREAM_SUBDIR: &str = "web-fingerprint";

const BUILTIN_RULES_JSON: &str = include_str!("../assets/fingerprint/builtin_rules.json");

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct FpRule {
    pub name: String,
    pub product: String,
    pub vendor: String,
    pub category: String,
    pub source: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<String>,
    pub body_regex: Vec<String>,
    pub title: String,
    pub favicon_mmh3: Vec<i32>,
    pub favicon_md5: Vec<String>,
    pub status_code: Vec<i64>,
    pub version_regex: String,
    pub header_contains: Vec<String>,
    pub header_regex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FpMatch {
    pub target: String,
    pub component: String,
    pub vendor: String,
    pub category: String,
    pub version: String,
    pub confidence: String,
    pub evidence: Vec<String>,
    pub source: String,
    pub favicon_mmh3: i64,
}

/// 匹配输入快照（请求/响应原始事实）。
pub struct Snapshot<'a> {
    pub target: &'a str,
    pub status: i64,
    pub headers: &'a [(String, String)],
    pub set_cookies: &'a [String],
    pub body: &'a str,
    pub favicon: Option<&'a [u8]>,
}

struct CompiledRule {
    raw: FpRule,
    header_res: Vec<(String, Regex)>,
    body_res: Vec<Regex>,
    header_re_res: Vec<Regex>,
    header_contains_lc: Vec<String>,
    title_re: Option<Regex>,
    version_re: Option<Regex>,
}

impl CompiledRule {
    fn new(raw: FpRule) -> Self {
        let mut header_res = Vec::new();
        for (k, v) in &raw.headers {
            let pat = format!("(?i){v}");
            if let Ok(re) = Regex::new(&pat) {
                header_res.push((k.to_lowercase(), re));
            }
        }
        let body_res = raw
            .body_regex
            .iter()
            .filter_map(|p| Regex::new(&format!("(?is){p}")).ok())
            .collect();
        let header_re_res = raw
            .header_regex
            .iter()
            .filter_map(|p| Regex::new(&format!("(?is){p}")).ok())
            .collect();
        let header_contains_lc = raw
            .header_contains
            .iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let title_re = if raw.title.trim().is_empty() {
            None
        } else {
            Regex::new(&format!("(?i){}", raw.title)).ok()
        };
        let version_re = if raw.version_regex.trim().is_empty() {
            None
        } else {
            Regex::new(&raw.version_regex).ok()
        };
        Self {
            raw,
            header_res,
            body_res,
            header_re_res,
            header_contains_lc,
            title_re,
            version_re,
        }
    }
}

pub struct RuleLib {
    compiled: Vec<CompiledRule>,
    pub by_source: BTreeMap<String, i64>,
    pub loaded: usize,
}

// ==================== MurmurHash3 与 favicon ====================

#[inline]
fn rotl32(x: u32, r: u32) -> u32 {
    x.rotate_left(r)
}

pub fn murmur3_32(data: &[u8], seed: u32) -> i32 {
    let c1: u32 = 0xcc9e_2d51;
    let c2: u32 = 0x1b87_3593;
    let mut h: u32 = seed;
    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let j = i * 4;
        let mut k = u32::from_le_bytes([data[j], data[j + 1], data[j + 2], data[j + 3]]);
        k = k.wrapping_mul(c1);
        k = rotl32(k, 15);
        k = k.wrapping_mul(c2);
        h ^= k;
        h = rotl32(h, 13);
        h = h.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    match tail.len() {
        3 => {
            k1 ^= (tail[2] as u32) << 16;
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
        }
        2 => {
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
        }
        1 => {
            k1 ^= tail[0] as u32;
        }
        _ => {}
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(c1);
        k1 = rotl32(k1, 15);
        k1 = k1.wrapping_mul(c2);
        h ^= k1;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

pub fn wrap76(s: &str) -> String {
    if s.len() <= 76 {
        return s.to_string();
    }
    let mut out = String::new();
    let bytes = s.as_bytes();
    for (idx, chunk) in bytes.chunks(76).enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

pub fn favicon_hash(raw: &[u8]) -> i32 {
    let seq = B64.encode(raw);
    murmur3_32(wrap76(&seq).as_bytes(), 0)
}

pub fn favicon_md5_hex(raw: &[u8]) -> String {
    md5_hex(raw)
}

/// 纯 Rust MD5（RFC 1321），用于 FingerprintHub favicon md5 维度，避免新增依赖。
pub fn md5_hex(input: &[u8]) -> String {
    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcd_ab89;
    let mut c: u32 = 0x98ba_dcfe;
    let mut d: u32 = 0x1032_5476;
    let s: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let k: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut aa, mut bb, mut cc, mut dd) = (a, b, c, d);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((bb & cc) | (!bb & dd), i)
            } else if i < 32 {
                ((dd & bb) | (!dd & cc), (5 * i + 1) % 16)
            } else if i < 48 {
                (bb ^ cc ^ dd, (3 * i + 5) % 16)
            } else {
                (cc ^ (bb | !dd), (7 * i) % 16)
            };
            let tmp = dd;
            dd = cc;
            cc = bb;
            bb = bb.wrapping_add(rotl32(
                aa.wrapping_add(f).wrapping_add(k[i]).wrapping_add(m[g]),
                s[i],
            ));
            aa = tmp;
        }
        a = a.wrapping_add(aa);
        b = b.wrapping_add(bb);
        c = c.wrapping_add(cc);
        d = d.wrapping_add(dd);
    }
    let mut out = String::with_capacity(32);
    for v in [a, b, c, d] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

// ==================== 规则解析 ====================

fn push_unique(dst: &mut Vec<String>, vals: &[String]) {
    for v in vals {
        let t = v.trim();
        if !t.is_empty() && !dst.iter().any(|e| e == t) {
            dst.push(t.to_string());
        }
    }
}

fn push_unique_i64(dst: &mut Vec<i64>, vals: &[i64]) {
    for v in vals {
        if *v != 0 && !dst.contains(v) {
            dst.push(*v);
        }
    }
}

fn merge_rule(dst: &mut FpRule, src: &FpRule) {
    push_unique(&mut dst.body, &src.body);
    push_unique(&mut dst.body_regex, &src.body_regex);
    push_unique(&mut dst.header_contains, &src.header_contains);
    push_unique(&mut dst.header_regex, &src.header_regex);
    push_unique(&mut dst.favicon_md5, &src.favicon_md5);
    push_unique_i64(&mut dst.status_code, &src.status_code);
    for h in &src.favicon_mmh3 {
        if *h != 0 && !dst.favicon_mmh3.contains(h) {
            dst.favicon_mmh3.push(*h);
        }
    }
    for (k, v) in &src.headers {
        if !dst.headers.contains_key(k) {
            dst.headers.insert(k.clone(), v.clone());
        }
    }
    if dst.title.is_empty() {
        dst.title = src.title.clone();
    }
    if dst.version_regex.is_empty() {
        dst.version_regex = src.version_regex.clone();
    }
    if !src.product.trim().is_empty() {
        dst.product = src.product.clone();
    }
    if !src.vendor.trim().is_empty() {
        dst.vendor = src.vendor.clone();
    }
    if !src.category.trim().is_empty() && src.category != "unknown" {
        dst.category = src.category.clone();
    }
    if !src.source.is_empty() {
        dst.source = src.source.clone();
    }
}

fn non_empty_strings(v: Option<&serde_yaml::Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(s) = v.and_then(|x| x.as_str()) {
        if !s.trim().is_empty() {
            out.push(s.trim().to_string());
        }
    } else if let Some(arr) = v.and_then(|x| x.as_sequence()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                if !s.trim().is_empty() {
                    out.push(s.trim().to_string());
                }
            } else if item.is_number() || item.is_bool() {
                if let Ok(s) = serde_yaml::to_string(item) {
                    let t = s.trim().to_string();
                    if !t.is_empty() {
                        out.push(t);
                    }
                }
            }
        }
    }
    out
}

fn str_field<'a>(m: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    m.get(serde_yaml::Value::String(key.to_string()))
        .and_then(|v| v.as_str())
}

fn yaml_to_rule(map: &serde_yaml::Mapping, source: &str) -> Option<FpRule> {
    let name = str_field(map, "name").unwrap_or("").trim().to_string();
    if name.is_empty() {
        return None;
    }
    let product = str_field(map, "product").unwrap_or("").trim().to_string();
    let mut r = FpRule {
        name: name.clone(),
        product: if product.is_empty() { name } else { product },
        vendor: str_field(map, "vendor").unwrap_or("").trim().to_string(),
        category: str_field(map, "category")
            .unwrap_or("unknown")
            .trim()
            .to_string(),
        source: source.to_string(),
        title: str_field(map, "title").unwrap_or("").trim().to_string(),
        version_regex: str_field(map, "version_regex")
            .or_else(|| str_field(map, "versionRegex"))
            .unwrap_or("")
            .trim()
            .to_string(),
        ..Default::default()
    };
    if let Some(hm) = map.get(serde_yaml::Value::String("headers".into())) {
        if let Some(m) = hm.as_mapping() {
            for (k, v) in m {
                if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                    r.headers.insert(ks.trim().to_string(), vs.to_string());
                }
            }
        }
    }
    r.body = non_empty_strings(map.get(serde_yaml::Value::String("body".into())));
    r.body_regex = non_empty_strings(
        map.get(serde_yaml::Value::String("body_regex".into()))
            .or_else(|| map.get(serde_yaml::Value::String("bodyRegex".into()))),
    );
    r.header_contains =
        non_empty_strings(map.get(serde_yaml::Value::String("header_contains".into())));
    r.header_regex = non_empty_strings(map.get(serde_yaml::Value::String("header_regex".into())));
    let sc = non_empty_strings(
        map.get(serde_yaml::Value::String("status_code".into()))
            .or_else(|| map.get(serde_yaml::Value::String("statusCode".into()))),
    );
    r.status_code = sc.iter().filter_map(|s| s.parse::<i64>().ok()).collect();
    let mm = non_empty_strings(map.get(serde_yaml::Value::String("favicon_mmh3".into())));
    for s in mm {
        if let Ok(n) = s.parse::<i32>() {
            if n != 0 && !r.favicon_mmh3.contains(&n) {
                r.favicon_mmh3.push(n);
            }
        }
    }

    // 兼容 `fingerprint:` 列表（每个 item 是一组特征，合并进同一规则）
    if let Some(items) = map
        .get(serde_yaml::Value::String("fingerprint".into()))
        .and_then(|v| v.as_sequence())
    {
        for it in items {
            let Some(im) = it.as_mapping() else { continue };
            let mut sub = FpRule {
                source: source.to_string(),
                ..Default::default()
            };
            if let Some(hm) = im
                .get(serde_yaml::Value::String("headers".into()))
                .and_then(|v| v.as_mapping())
            {
                for (k, v) in hm {
                    if let (Some(ks), Some(vs)) = (k.as_str(), v.as_str()) {
                        sub.headers.insert(ks.to_string(), vs.to_string());
                    }
                }
            }
            sub.body = non_empty_strings(im.get(serde_yaml::Value::String("body".into())));
            if sub.title.is_empty() {
                sub.title = str_field(im, "title").unwrap_or("").to_string();
            }
            if let Some(sc) = im
                .get(serde_yaml::Value::String("statuscode".into()))
                .and_then(|v| v.as_i64())
            {
                if sc != 0 {
                    sub.status_code.push(sc);
                }
            }
            if let Some(h) = im
                .get(serde_yaml::Value::String("favicon".into()))
                .and_then(|v| v.get("hash"))
                .and_then(|v| v.as_i64())
            {
                if h != 0 && h >= i32::MIN as i64 && h <= i32::MAX as i64 {
                    sub.favicon_mmh3.push(h as i32);
                }
            }
            merge_rule(&mut r, &sub);
        }
    }
    let has_feature = !r.body.is_empty()
        || !r.body_regex.is_empty()
        || !r.headers.is_empty()
        || !r.title.is_empty()
        || !r.header_contains.is_empty()
        || !r.header_regex.is_empty()
        || !r.status_code.is_empty()
        || !r.favicon_mmh3.is_empty()
        || !r.favicon_md5.is_empty();
    if has_feature { Some(r) } else { None }
}

fn add_favicon_hash(r: &mut FpRule, hx: &str) -> bool {
    let low = hx.trim().to_ascii_lowercase();
    if low.len() == 32 && low.chars().all(|c| c.is_ascii_hexdigit()) {
        if !r.favicon_md5.contains(&low) {
            r.favicon_md5.push(low);
        }
        return true;
    }
    if let Ok(n) = low.parse::<i64>() {
        if n != 0 && n >= i32::MIN as i64 && n <= i32::MAX as i64 {
            if !r.favicon_mmh3.contains(&(n as i32)) {
                r.favicon_mmh3.push(n as i32);
            }
            return true;
        }
    }
    false
}

fn regex_and(for_header: bool, words: &[String]) -> String {
    let parts: Vec<String> = words.iter().map(|w| regex::escape(w)).collect();
    let prefix = if for_header { "(?i)" } else { "(?is)" };
    format!("{prefix}(?s).*{}", parts.join("(?s).*"))
}

/// 解析 nuclei 模板格式（FingerprintHub `web-fingerprint/`）。
pub fn parse_nuclei_rule(val: &serde_yaml::Value, source: &str) -> Option<FpRule> {
    let m = val.as_mapping()?;
    let get = |k: &str| m.get(serde_yaml::Value::String(k.into()));
    let id = get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let info = get("info").and_then(|v| v.as_mapping());
    let info_name = info
        .and_then(|im| str_field(im, "name"))
        .unwrap_or("")
        .trim()
        .to_string();
    let meta = info
        .and_then(|im| im.get(serde_yaml::Value::String("metadata".into())))
        .and_then(|v| v.as_mapping());
    let prod = meta
        .and_then(|mm| str_field(mm, "product"))
        .unwrap_or("")
        .trim()
        .to_string();
    let vendor = meta
        .and_then(|mm| str_field(mm, "vendor"))
        .unwrap_or("")
        .trim()
        .to_string();
    let tags = info.and_then(|im| str_field(im, "tags")).unwrap_or("");
    let name = if !info_name.is_empty() {
        info_name
    } else if !prod.is_empty() {
        prod.clone()
    } else if !tags.trim().is_empty() {
        tags.split(',').next().unwrap_or("").trim().to_string()
    } else {
        id
    };
    let http = get("http").and_then(|v| v.as_sequence())?;
    if name.is_empty() || http.is_empty() {
        return None;
    }
    let mut r = FpRule {
        name: name.clone(),
        product: if prod.is_empty() { name } else { prod },
        vendor,
        category: "web".into(),
        source: source.to_string(),
        ..Default::default()
    };
    let mut matched = false;
    for h in http {
        let Some(hm) = h.as_mapping() else { continue };
        let Some(matchers) = hm
            .get(serde_yaml::Value::String("matchers".into()))
            .and_then(|v| v.as_sequence())
        else {
            continue;
        };
        for mt in matchers {
            let Some(mm) = mt.as_mapping() else { continue };
            let mtype = str_field(mm, "type").unwrap_or("").to_ascii_lowercase();
            let part = str_field(mm, "part").unwrap_or("");
            let is_header = part.trim().eq_ignore_ascii_case("header");
            let and_cond = str_field(mm, "condition")
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("and");
            match mtype.as_str() {
                "word" => {
                    let words =
                        non_empty_strings(mm.get(serde_yaml::Value::String("words".into())));
                    if words.is_empty() {
                        continue;
                    }
                    if and_cond && words.len() > 1 {
                        if is_header {
                            r.header_regex.push(regex_and(true, &words));
                        } else {
                            r.body_regex.push(regex_and(false, &words));
                        }
                    } else if is_header {
                        push_unique(&mut r.header_contains, &words);
                    } else {
                        push_unique(&mut r.body, &words);
                    }
                    matched = true;
                }
                "regex" => {
                    for rx in non_empty_strings(mm.get(serde_yaml::Value::String("regex".into()))) {
                        if is_header {
                            r.header_regex.push(rx);
                        } else {
                            r.body_regex.push(rx);
                        }
                        matched = true;
                    }
                }
                "favicon" if mtype == "favicon" => {
                    for hx in non_empty_strings(mm.get(serde_yaml::Value::String("hash".into()))) {
                        if add_favicon_hash(&mut r, &hx) {
                            matched = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if matched { Some(r) } else { None }
}

/// 解析单份 YAML 文本，兼容三种格式：对象列表、单个对象（扁平 / `fingerprint:` 嵌套）、nuclei 模板。
pub fn parse_yaml_rules(bytes: &[u8], source: &str) -> Vec<FpRule> {
    let Ok(val) = serde_yaml::from_slice::<serde_yaml::Value>(bytes) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(seq) = val.as_sequence() {
        for item in seq {
            if let Some(m) = item.as_mapping() {
                if let Some(r) = yaml_to_rule(m, source) {
                    out.push(r);
                }
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(m) = val.as_mapping() {
        if let Some(r) = yaml_to_rule(m, source) {
            return vec![r];
        }
    }
    if let Some(r) = parse_nuclei_rule(&val, source) {
        return vec![r];
    }
    Vec::new()
}

pub fn builtin_rules() -> Vec<FpRule> {
    let mut rules: Vec<FpRule> = serde_json::from_str(BUILTIN_RULES_JSON).unwrap_or_default();
    for r in &mut rules {
        if r.source.trim().is_empty() {
            r.source = SOURCE_DEFAULT.to_string();
        }
    }
    rules
}

/// 按 `default → upstream → learned` 优先级合并同名规则并构建匹配库。
pub fn build_library(all_rules: &[FpRule]) -> RuleLib {
    let order = |s: &str| match s {
        SOURCE_DEFAULT => 0,
        SOURCE_UPSTREAM => 1,
        SOURCE_LEARNED => 2,
        _ => 3,
    };
    let mut sorted: Vec<&FpRule> = all_rules
        .iter()
        .filter(|r| !r.name.trim().is_empty())
        .collect();
    sorted.sort_by_key(|r| order(&r.source));
    let mut merged: Vec<(String, FpRule)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for r in sorted {
        let key = r.name.trim().to_lowercase();
        if let Some(&pos) = index.get(&key) {
            merge_rule(&mut merged[pos].1, r);
        } else {
            let mut r = r.clone();
            r.name = r.name.trim().to_string();
            if r.category.is_empty() {
                r.category = "unknown".into();
            }
            index.insert(key.clone(), merged.len());
            merged.push((key, r));
        }
    }
    let mut by_source: BTreeMap<String, i64> = BTreeMap::new();
    by_source.insert(SOURCE_DEFAULT.into(), 0);
    by_source.insert(SOURCE_UPSTREAM.into(), 0);
    by_source.insert(SOURCE_LEARNED.into(), 0);
    let compiled: Vec<CompiledRule> = merged
        .into_iter()
        .map(|(_, mut r)| {
            if r.product.trim().is_empty() {
                r.product = r.name.clone();
            }
            if r.source.trim().is_empty() {
                r.source = SOURCE_DEFAULT.to_string();
            }
            *by_source.entry(r.source.clone()).or_insert(0) += 1;
            CompiledRule::new(r)
        })
        .collect();
    let loaded = compiled.len();
    RuleLib {
        compiled,
        by_source,
        loaded,
    }
}

// ==================== 匹配引擎 ====================

pub fn extract_title(body: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
    re.captures(body)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_default()
}

fn clip_str(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    s[..end].to_string()
}

fn grade_confidence(dims: &std::collections::BTreeSet<&'static str>) -> &'static str {
    if dims.len() >= 2 {
        return "high";
    }
    for d in ["body", "favicon", "header"] {
        if dims.contains(d) {
            return "medium";
        }
    }
    "low"
}

pub fn match_snapshot(lib: &RuleLib, snap: &Snapshot<'_>) -> Vec<FpMatch> {
    let mut header_pairs: Vec<(String, String)> = snap
        .headers
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.clone()))
        .collect();
    for c in snap.set_cookies {
        header_pairs.push(("set-cookie".into(), c.clone()));
    }
    let header_blob: String = header_pairs
        .iter()
        .map(|(k, v)| format!("{k}: {v}\n"))
        .collect();
    let lower_headers = header_blob.to_lowercase();
    let lower_body = snap.body.to_lowercase();
    let title = extract_title(snap.body);
    let (fmmh3, fmd5) = match snap.favicon {
        Some(raw) if !raw.is_empty() => (favicon_hash(raw), favicon_md5_hex(raw)),
        _ => (0, String::new()),
    };

    let out = match_rules_inner(
        lib,
        snap,
        &header_pairs,
        &header_blob,
        &lower_headers,
        &lower_body,
        &title,
        fmmh3,
        &fmd5,
    );
    sort_matches(out)
}

fn match_rules_inner(
    lib: &RuleLib,
    snap: &Snapshot<'_>,
    header_pairs: &[(String, String)],
    header_blob: &str,
    lower_headers: &str,
    lower_body: &str,
    title: &str,
    favicon_mmh3: i32,
    favicon_md5: &str,
) -> Vec<FpMatch> {
    let mut out = Vec::new();
    for cr in &lib.compiled {
        let r = &cr.raw;
        let mut dims = std::collections::BTreeSet::new();
        let mut ev: Vec<String> = Vec::new();
        let mut header_hits = 0usize;

        // header 名称->值 正则维度
        if !cr.header_res.is_empty() {
            for (name, re) in &cr.header_res {
                if header_hits > 4 {
                    break;
                }
                for (hk, hv) in header_pairs {
                    if hk == name && re.is_match(hv) {
                        header_hits += 1;
                        dims.insert("header");
                        ev.push(format!("header:{}={}", name, clip_str(hv, 80)));
                        break;
                    }
                }
            }
        }
        // body 子串维度（小写包含，极快）
        let mut body_sub_hit = false;
        for s in &r.body {
            if !s.is_empty() && lower_body.contains(&s.to_lowercase()) {
                body_sub_hit = true;
                dims.insert("body");
                ev.push(format!("body~{}", clip_str(s, 60)));
                if body_hits(&ev) >= 3 {
                    break;
                }
            }
        }
        // body 正则：子串未命中时才跑（降低成本；命中子串已确定 body 维度）
        if !body_sub_hit {
            for re in &cr.body_res {
                if re.is_match(snap.body) {
                    dims.insert("body");
                    ev.push(format!("body_re~{}", clip_str(re.as_str(), 60)));
                    break;
                }
            }
        }
        // header 子串 / 正则
        if !cr.header_contains_lc.is_empty() {
            for h in &cr.header_contains_lc {
                if lower_headers.contains(h) {
                    dims.insert("header");
                    ev.push(format!("header~{}", clip_str(h, 60)));
                    break;
                }
            }
        }
        if !dims.contains("header") || cr.header_re_res.len() <= 2 {
            for re in &cr.header_re_res {
                if re.is_match(header_blob) {
                    dims.insert("header");
                    ev.push(format!("header_re~{}", clip_str(re.as_str(), 50)));
                    break;
                }
            }
        }
        // title 仅在维度不足 2 个时补充正则计算
        if dims.len() < 2 {
            if let Some(re) = &cr.title_re {
                if !title.is_empty() && re.is_match(title) {
                    dims.insert("title");
                    ev.push(format!("title~{}", clip_str(title, 80)));
                }
            }
        }
        // favicon mmh3
        if favicon_mmh3 != 0 && r.favicon_mmh3.contains(&favicon_mmh3) {
            dims.insert("favicon");
            ev.push(format!("favicon_mmh3={}", favicon_mmh3));
        }
        if !favicon_md5.is_empty() && !r.favicon_md5.is_empty() {
            for h in &r.favicon_md5 {
                if h.eq_ignore_ascii_case(favicon_md5) {
                    dims.insert("favicon");
                    ev.push(format!("favicon_md5={h}"));
                    break;
                }
            }
        }
        // status_code 弱信号：仅当尚无其他维度或候选维度不足时计入
        if !r.status_code.is_empty() && r.status_code.contains(&snap.status) {
            dims.insert("status");
            ev.push(format!("status={}", snap.status));
        }
        if dims.is_empty() {
            continue;
        }
        // 版本提取：正则第 1 捕获组，先 body 后 headers
        let mut ver = String::new();
        if let Some(vre) = &cr.version_re {
            if let Some(c) = vre.captures(snap.body) {
                ver = c
                    .get(1)
                    .or_else(|| c.get(0))
                    .map(|m| m.as_str().trim().to_string())
                    .unwrap_or_default();
            }
            if ver.is_empty() {
                if let Some(c) = vre.captures(header_blob) {
                    ver = c
                        .get(1)
                        .or_else(|| c.get(0))
                        .map(|m| m.as_str().trim().to_string())
                        .unwrap_or_default();
                }
            }
        }
        // 版本号是从已命中维度中顺带提取的属性，不单独抬升置信度维度数
        let conf = grade_confidence(&dims);
        let component = if r.product.trim().is_empty() {
            r.name.clone()
        } else {
            r.product.clone()
        };
        out.push(FpMatch {
            target: snap.target.to_string(),
            component,
            vendor: r.vendor.clone(),
            category: r.category.clone(),
            version: ver,
            confidence: conf.to_string(),
            evidence: ev,
            source: r.source.clone(),
            favicon_mmh3: favicon_mmh3 as i64,
        });
    }
    out
}

fn body_hits(ev: &[String]) -> usize {
    ev.iter().filter(|e| e.starts_with("body~")).count()
}

fn sort_matches(mut out: Vec<FpMatch>) -> Vec<FpMatch> {
    let rank = |c: &str| match c {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    };
    out.sort_by(|a, b| {
        rank(&b.confidence)
            .cmp(&rank(&a.confidence))
            .then_with(|| a.component.cmp(&b.component))
    });
    out
}

// ==================== 上游 tarball 解析（gzip + tar 纯流解析） ====================

fn parse_tar_octal(field: &[u8]) -> u64 {
    let s = field
        .iter()
        .copied()
        .take_while(|b| *b != 0)
        .filter(|b| !b.is_ascii_whitespace())
        .collect::<Vec<u8>>();
    std::str::from_utf8(&s)
        .ok()
        .and_then(|t| u64::from_str_radix(t.trim(), 8).ok())
        .unwrap_or(0)
}

/// 从 tar.gz 字节流中抽取指定子目录下全部 `.yaml` / `.yml` 文件（`MAX_DECOMPRESSED` 上限防炸弹）。
pub fn extract_upstream_yaml_from_tar_gz(
    gz_bytes: &[u8],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    const MAX_DECOMPRESSED: usize = 512 * 1024 * 1024;
    let mut dec = GzDecoder::new(gz_bytes);
    let mut raw = Vec::new();
    dec.by_ref()
        .take((MAX_DECOMPRESSED + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("解压上游规则包失败: {e}"))?;
    if raw.len() > MAX_DECOMPRESSED {
        return Err("上游规则包解压后超出 512MB 上限".into());
    }
    Ok(extract_yaml_from_tar_bytes(&raw, UPSTREAM_SUBDIR))
}

pub fn extract_yaml_from_tar_bytes(raw: &[u8], subdir: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut long_name: Option<String> = None;
    while off + 512 <= raw.len() {
        let hdr = &raw[off..off + 512];
        if hdr.iter().all(|b| *b == 0) {
            break;
        }
        let size = parse_tar_octal(&hdr[124..136]) as usize;
        let typeflag = hdr[156];
        let name_raw = &hdr[0..100];
        let prefix_raw = &hdr[345..500];
        let name_end = name_raw.iter().position(|b| *b == 0).unwrap_or(100);
        let pre_end = prefix_raw.iter().position(|b| *b == 0).unwrap_or(155);
        let name0 = String::from_utf8_lossy(&name_raw[..name_end]).to_string();
        let prefix = String::from_utf8_lossy(&prefix_raw[..pre_end]).to_string();
        let mut entry_name = if !prefix.is_empty() {
            format!("{prefix}/{name0}")
        } else {
            name0
        };
        if let Some(ln) = long_name.take() {
            entry_name = ln;
        }
        let data_start = off + 512;
        if data_start + size > raw.len() {
            break;
        }
        let data = &raw[data_start..data_start + size];
        if typeflag == b'L' {
            let ln = String::from_utf8_lossy(data)
                .trim_end_matches('\0')
                .trim_end_matches('\n')
                .to_string();
            long_name = Some(ln);
        } else if typeflag == b'0' || typeflag == 0 || typeflag == b'\n' {
            let norm = entry_name.replace('\\', "/");
            let mut hit_subdir = norm.starts_with(&format!("{subdir}/"));
            if !hit_subdir {
                // 归档带顶层目录（如 FingerprintHub-main/web-fingerprint/...）
                if let Some(pos) = norm.find(&format!("/{subdir}/")) {
                    if pos + subdir.len() < norm.len() {
                        hit_subdir = true;
                    }
                }
            }
            let lower = norm.to_ascii_lowercase();
            if hit_subdir && (lower.ends_with(".yaml") || lower.ends_with(".yml")) {
                out.push((norm, data.to_vec()));
            }
        }
        let blocks = size.div_ceil(512);
        off = data_start.saturating_add(blocks.saturating_mul(512));
    }
    out
}

pub fn rules_from_upstream_files(files: &[(String, Vec<u8>)]) -> Vec<FpRule> {
    let mut out: Vec<FpRule> = Vec::new();
    let mut idx: HashMap<String, usize> = HashMap::new();
    for (_, bytes) in files {
        for mut r in parse_yaml_rules(bytes, SOURCE_UPSTREAM) {
            r.source = SOURCE_UPSTREAM.to_string();
            let key = r.name.to_lowercase();
            if let Some(&pos) = idx.get(&key) {
                merge_rule(&mut out[pos], &r);
            } else {
                idx.insert(key, out.len());
                out.push(r);
            }
        }
    }
    out
}

// ==================== 外部 FOFA / Quake 反查 ====================

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ExternalCreds {
    pub fofa_email: String,
    pub fofa_key: String,
    pub quake_key: String,
}

impl ExternalCreds {
    pub fn fofa_ready(&self) -> bool {
        !self.fofa_key.trim().is_empty() && !self.fofa_email.trim().is_empty()
    }
    pub fn quake_ready(&self) -> bool {
        !self.quake_key.trim().is_empty()
    }
    pub fn external_ready(&self) -> bool {
        !self.fofa_key.trim().is_empty() || !self.quake_key.trim().is_empty()
    }
}

fn setting_or_env(state: &AppState, key: &str, env_keys: &[&str]) -> String {
    if let Some(v) = state.settings.lock().get(key) {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }
    if let Ok(Some(raw)) = state.db.config_by_key(key) {
        if !raw.trim().is_empty() {
            return crate::secret::decrypt(&state.config, &raw)
                .trim()
                .to_string();
        }
    }
    for ek in env_keys {
        if let Ok(v) = std::env::var(ek) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    String::new()
}

pub fn external_creds(state: &AppState) -> ExternalCreds {
    ExternalCreds {
        fofa_email: setting_or_env(state, "biz.fingerprint.fofa_email", &["FOFA_EMAIL"]),
        fofa_key: setting_or_env(
            state,
            "biz.fingerprint.fofa_api_key",
            &["FOFA_KEY", "FOFA_API_KEY"],
        ),
        quake_key: setting_or_env(
            state,
            "biz.fingerprint.quake_token",
            &["QUAKE_KEY", "QUAKE_TOKEN"],
        ),
    }
}

pub fn fofa_search_url(creds: &ExternalCreds, query: &str, limit: usize) -> String {
    let qb = B64.encode(query.as_bytes());
    format!(
        "https://fofa.info/api/v1/search/all?email={}&key={}&qbase64={}&size={}&fields=host,title,server",
        url_encode_component(&creds.fofa_email),
        url_encode_component(&creds.fofa_key),
        url_encode_component(&qb),
        limit.clamp(1, 100)
    )
}

fn url_encode_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn quake_request_body(query: &str, limit: usize) -> Value {
    json!({
        "query": query,
        "start": 0,
        "size": limit.clamp(1, 100),
        "fields": ["service.http.host", "service.http.title", "service.http.server"],
        "ignore_cache": true,
    })
}

/// 解析 FOFA `search/all` 响应为 `(target, component, version)` 列表。
pub fn parse_fofa_response(v: &Value) -> Result<Vec<(String, String, String)>, String> {
    if v.get("error").and_then(|x| x.as_bool()).unwrap_or(false) {
        return Err(format!(
            "FOFA 返回错误: {}",
            v.get("errmsg")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
        ));
    }
    let mut out = Vec::new();
    if let Some(arr) = v.get("results").and_then(|x| x.as_array()) {
        for row in arr {
            let Some(cols) = row.as_array() else { continue };
            let target = cols
                .first()
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if target.is_empty() {
                continue;
            }
            let comp = cols
                .get(2)
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let title = cols
                .get(1)
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let component = if !comp.is_empty() {
                comp
            } else if !title.is_empty() {
                title
            } else {
                "external".into()
            };
            out.push((target, component, String::new()));
        }
    }
    Ok(out)
}

pub fn parse_quake_response(v: &Value) -> Result<Vec<(String, String, String)>, String> {
    if v.get("code")
        .map(|c| c.as_i64() != Some(0) && c.as_str() != Some("0"))
        .unwrap_or(false)
    {
        return Err(format!(
            "Quake 返回错误: {}",
            v.get("message")
                .and_then(|x| x.as_str())
                .unwrap_or("unknown")
        ));
    }
    let mut out = Vec::new();
    if let Some(arr) = v.get("data").and_then(|x| x.as_array()) {
        for item in arr {
            let target = item
                .pointer("/service/http/host")
                .and_then(|x| x.as_str())
                .or_else(|| item.get("ip").and_then(|x| x.as_str()))
                .unwrap_or("")
                .trim()
                .to_string();
            if target.is_empty() {
                continue;
            }
            let comp = item
                .pointer("/service/http/server")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let title = item
                .pointer("/service/http/title")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let component = if !comp.is_empty() {
                comp
            } else if !title.is_empty() {
                title
            } else {
                "external".into()
            };
            out.push((target, component, String::new()));
        }
    }
    Ok(out)
}

// ==================== DB 持久化与运行缓存 ====================

struct CacheEntry {
    loaded_at_ms: i64,
    lib: Arc<RuleLib>,
}

fn cache_slot() -> &'static RwLock<Option<CacheEntry>> {
    static SLOT: OnceLock<RwLock<Option<CacheEntry>>> = OnceLock::new();
    SLOT.get_or_init(|| RwLock::new(None))
}

pub fn invalidate_rule_cache() {
    *cache_slot().write() = None;
}

fn seed_default_rules(db: &Db) -> Result<(), StoreError> {
    let existing = db.query_i64(
        "SELECT COUNT(*) FROM biz_fp_rule WHERE source = ?",
        &[json!(SOURCE_DEFAULT)],
    )?;
    if existing > 0 {
        return Ok(());
    }
    let builtin = builtin_rules();
    let now = now_string();
    let sql = "INSERT INTO biz_fp_rule (name, source, payload, enabled, update_time) VALUES (?,?,?,1,?) ON CONFLICT (name, source) DO NOTHING";
    let params_list: Vec<Vec<Value>> = builtin
        .iter()
        .map(|r| {
            let payload = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
            vec![
                json!(r.name),
                json!(SOURCE_DEFAULT),
                json!(payload),
                json!(now),
            ]
        })
        .collect();
    db.execute_batch_tx(sql, params_list)?;
    Ok(())
}

pub fn load_all_db_rules(db: &Db) -> Vec<FpRule> {
    seed_default_rules(db).ok();
    let rows = db
        .query_json(
            "SELECT source, payload FROM biz_fp_rule WHERE enabled = 1 ORDER BY rule_id ASC",
            &[],
        )
        .unwrap_or_default();
    let mut out = Vec::new();
    for row in rows {
        let src = row["source"].as_str().unwrap_or(SOURCE_DEFAULT).to_string();
        let payload_str = row["payload"].as_str().unwrap_or("{}");
        if let Ok(mut r) = serde_json::from_str::<FpRule>(payload_str) {
            if !r.name.trim().is_empty() {
                r.source = src;
                if r.category.is_empty() {
                    r.category = "unknown".into();
                }
                out.push(r);
            }
        }
    }
    out
}

pub fn current_library(db: &Db) -> Arc<RuleLib> {
    let now_ms = ruoyi_core::time::now_millis();
    {
        let g = cache_slot().read();
        if let Some(c) = g.as_ref() {
            if now_ms - c.loaded_at_ms < 30_000 {
                return c.lib.clone();
            }
        }
    }
    let rules = load_all_db_rules(db);
    let lib = Arc::new(build_library(&rules));
    *cache_slot().write() = Some(CacheEntry {
        loaded_at_ms: now_ms,
        lib: lib.clone(),
    });
    lib
}

pub fn rule_names(db: &Db, source: &str) -> Vec<String> {
    let all = load_all_db_rules(db);
    let mut names: Vec<String> = all
        .into_iter()
        .filter(|r| source.is_empty() || r.source == source)
        .map(|r| r.name)
        .collect();
    names.sort();
    names.dedup();
    names
}

pub fn save_matches(db: &Db, task_id: i64, matches: &[FpMatch]) -> usize {
    if matches.is_empty() {
        return 0;
    }
    let now = now_string();
    let sql = "INSERT INTO biz_fp_result (task_id, target, component, vendor, category, version, confidence, evidence, source, create_time) \
               VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT (task_id, target, component, version) DO UPDATE SET \
               confidence = CASE WHEN biz_fp_result.confidence = 'high' OR EXCLUDED.confidence = 'high' THEN 'high' \
                                 WHEN biz_fp_result.confidence = 'medium' OR EXCLUDED.confidence = 'medium' THEN 'medium' ELSE 'low' END, \
               vendor = EXCLUDED.vendor, category = EXCLUDED.category, evidence = EXCLUDED.evidence, source = EXCLUDED.source, create_time = EXCLUDED.create_time";
    let params_list: Vec<Vec<Value>> = matches
        .iter()
        .map(|m| {
            let ev = serde_json::to_string(&m.evidence).unwrap_or_else(|_| "[]".into());
            vec![
                json!(task_id),
                json!(m.target),
                json!(m.component),
                json!(m.vendor),
                json!(m.category),
                json!(m.version),
                json!(m.confidence),
                json!(ev),
                json!(m.source),
                json!(now),
            ]
        })
        .collect();
    let chunks = params_list.chunks(200);
    let mut total = 0usize;
    for c in chunks {
        match db.execute_batch_tx(sql, c.to_vec()) {
            Ok(_) => total += c.len(),
            Err(e) => tracing::warn!("[fingerprint] save_matches failed: {e}"),
        }
    }
    total
}

pub fn persist_snapshot(db: &Db, task_id: i64, matches: &[FpMatch]) {
    if matches.is_empty() {
        return;
    }
    save_matches(db, task_id, matches);
}

/// 观察一次 HTTP 响应：内存匹配 → 若有命中则后台落库并返回命中摘要。
pub fn observe_http(db: &std::sync::Arc<Db>, task_id: i64, snap: &Snapshot<'_>) -> Vec<FpMatch> {
    let lib = current_library(db);
    let m = match_snapshot(&lib, snap);
    if m.is_empty() {
        return m;
    }
    let only_hm: Vec<FpMatch> = m
        .iter()
        .filter(|x| x.confidence == "high" || x.confidence == "medium")
        .cloned()
        .collect();
    let to_save = if only_hm.is_empty() {
        m.clone()
    } else {
        only_hm.clone()
    };
    let db2 = db.clone();
    tokio::task::spawn_blocking(move || {
        persist_snapshot(&db2, task_id, &to_save);
    });
    m
}

pub fn replace_upstream_rules(db: &Db, rules: Vec<FpRule>) -> Result<usize, StoreError> {
    let n = rules.len();
    db.execute(
        "DELETE FROM biz_fp_rule WHERE source = ?",
        &[json!(SOURCE_UPSTREAM)],
    )?;
    if rules.is_empty() {
        invalidate_rule_cache();
        return Ok(0);
    }
    let now = now_string();
    let sql = "INSERT INTO biz_fp_rule (name, source, payload, enabled, update_time) VALUES (?,?,?,1,?) ON CONFLICT (name, source) DO UPDATE SET payload = EXCLUDED.payload, update_time = EXCLUDED.update_time";
    let params_list: Vec<Vec<Value>> = rules
        .iter()
        .map(|r| {
            let payload_str = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
            vec![
                json!(r.name),
                json!(SOURCE_UPSTREAM),
                json!(payload_str),
                json!(now),
            ]
        })
        .collect();
    for c in params_list.chunks(200) {
        db.execute_batch_tx(sql, c.to_vec())?;
    }
    invalidate_rule_cache();
    Ok(n)
}

pub fn upsert_learned_rule(db: &Db, r: &FpRule) -> Result<(), StoreError> {
    let payload = serde_json::to_string(r).unwrap_or_else(|_| "{}".into());
    db.execute(
        "INSERT INTO biz_fp_rule (name, source, payload, enabled, update_time) VALUES (?,?,?,1,?) ON CONFLICT (name, source) DO UPDATE SET payload = EXCLUDED.payload, enabled = 1, update_time = EXCLUDED.update_time",
        &[json!(r.name), json!(SOURCE_LEARNED), json!(payload), json!(now_string())],
    )?;
    invalidate_rule_cache();
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StatsQuery {
    pub task_id: Option<i64>,
}

pub fn stats_json(db: &Db, state: &AppState, q: &StatsQuery) -> Value {
    let lib = current_library(db);
    let creds = external_creds(state);
    let (where_sql, params) = match q.task_id {
        Some(tid) if tid > 0 => (" WHERE task_id = ?", vec![json!(tid)]),
        _ => ("", vec![]),
    };
    let total = db
        .query_i64(
            &format!("SELECT COUNT(*) FROM biz_fp_result{where_sql}"),
            &params,
        )
        .unwrap_or(0);
    let by_conf = db
        .query_json(
            &format!("SELECT confidence, COUNT(*) AS cnt FROM biz_fp_result{where_sql} GROUP BY confidence ORDER BY CASE WHEN confidence='high' THEN 0 WHEN confidence='medium' THEN 1 ELSE 2 END"),
            &params,
        )
        .unwrap_or_default()
        .into_iter()
        .map(|r| json!({ "confidence": r["confidence"], "count": r["cnt"] }))
        .collect::<Vec<_>>();
    let top_comp = db
        .query_json(
            &format!("SELECT component, COUNT(*) AS cnt FROM biz_fp_result{where_sql} GROUP BY component ORDER BY cnt DESC, component ASC LIMIT 20"),
            &params,
        )
        .unwrap_or_default()
        .into_iter()
        .map(|r| json!({ "component": r["component"], "count": r["cnt"] }))
        .collect::<Vec<_>>();
    let mut by_source = lib.by_source.clone();
    for k in [SOURCE_DEFAULT, SOURCE_UPSTREAM, SOURCE_LEARNED] {
        by_source.entry(k.into()).or_insert(0);
    }
    json!({
        "loaded": lib.loaded,
        "by_source": by_source,
        "results_total": total,
        "by_confidence": by_conf,
        "top_components": top_comp,
        "external_ready": creds.external_ready(),
        "fofa_ready": creds.fofa_ready(),
        "quake_ready": creds.quake_ready(),
        "storage": "biz_fp_rule/biz_fp_result",
    })
}

pub fn results_json(
    db: &Db,
    task_id: Option<i64>,
    limit: i64,
    component: &str,
    target: &str,
) -> Vec<Value> {
    let mut where_sql = String::from("1=1");
    let mut params: Vec<Value> = Vec::new();
    if let Some(tid) = task_id {
        if tid > 0 {
            where_sql.push_str(" AND task_id = ?");
            params.push(json!(tid));
        }
    }
    if !component.trim().is_empty() {
        where_sql.push_str(" AND component ILIKE ?");
        params.push(json!(format!("%{}%", component.trim())));
    }
    if !target.trim().is_empty() {
        where_sql.push_str(" AND target ILIKE ?");
        params.push(json!(format!("%{}%", target.trim())));
    }
    let lim = if limit <= 0 { 200 } else { limit.min(1000) };
    params.push(json!(lim));
    let rows = db
        .query_json(
            &format!("SELECT task_id AS taskId, target, component, vendor, category, version, confidence, evidence, source, create_time AS createdAt FROM biz_fp_result WHERE {where_sql} ORDER BY CASE WHEN confidence='high' THEN 0 WHEN confidence='medium' THEN 1 ELSE 2 END, result_id DESC LIMIT ?"),
            &params,
        )
        .unwrap_or_default();
    rows.into_iter()
        .map(|mut r| {
            let ev = r["evidence"]
                .as_str()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
                .unwrap_or_else(|| json!([]));
            if let Some(obj) = r.as_object_mut() {
                obj.insert("evidence".into(), ev);
            }
            r
        })
        .collect()
}

pub fn exp_queue_json(db: &Db) -> Vec<Value> {
    let rows = db
        .query_json(
            "SELECT component, MAX(version) AS version, MAX(vendor) AS vendor, COUNT(DISTINCT target) AS targets, COUNT(*) AS hits FROM biz_fp_result WHERE confidence IN ('high','medium') GROUP BY component ORDER BY hits DESC, component ASC LIMIT 100",
            &[],
        )
        .unwrap_or_default();
    rows.into_iter()
        .map(|r| {
            let comp = r["component"].as_str().unwrap_or("");
            let ver = r["version"].as_str().unwrap_or("").to_string();
            let kw = comp.to_lowercase();
            let intel_hits = db
                .query_i64(
                    "SELECT COUNT(*) FROM biz_vuln_intel WHERE LOWER(title) LIKE ? OR LOWER(cpe) LIKE ? OR LOWER(summary) LIKE ?",
                    &[json!(format!("%{kw}%")), json!(format!("%{kw}%")), json!(format!("%{kw}%"))],
                )
                .unwrap_or(0);
            let mut out = r.clone();
            if let Some(o) = out.as_object_mut() {
                o.insert("version".into(), json!(ver));
                o.insert("intelCount".into(), json!(intel_hits));
            }
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn murmur3_and_md5_known_vectors() {
        assert_eq!(murmur3_32(b"hello", 0), 613153351);
        assert_eq!(murmur3_32(b"", 0), 0);
        assert_eq!(murmur3_32(b"abc", 0), -1277324294);
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(wrap76("abc"), "abc");
        let s80 = "a".repeat(80);
        let w = wrap76(&s80);
        assert!(w.contains('\n'));
        assert_eq!(w.len(), 81);
    }

    #[test]
    fn parse_flat_and_nested_and_nuclei_yaml() {
        let flat = r#"
- name: TestCMS
  product: testcms
  vendor: t
  category: cms
  body: ["t-cms"]
  version_regex: '(?i)t-cms/([0-9.]+)'
  headers:
    X-Test: "yes"
"#;
        let r1 = parse_yaml_rules(flat.as_bytes(), "default");
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].product, "testcms");
        assert_eq!(r1[0].body, vec!["t-cms"]);

        let nested = r#"
name: Nested
product: nested
fingerprint:
  - headers: { Server: "NestedSrv" }
  - body: "nested-body"
    title: "Nested Title"
    favicon:
      hash: 123456
    statuscode: 200
"#;
        let r2 = parse_yaml_rules(nested.as_bytes(), "upstream");
        assert_eq!(r2.len(), 1);
        assert_eq!(r2[0].body, vec!["nested-body"]);
        assert!(r2[0].favicon_mmh3.contains(&123456));
        assert!(r2[0].status_code.contains(&200));
        assert!(r2[0].headers.contains_key("Server"));

        let nuclei = r#"
id: mynuclei
info:
  name: MyProduct
  tags: detect,tech
  metadata:
    product: myprod
    vendor: myvendor
http:
- method: GET
  path:
  - '{{BaseURL}}/'
  matchers:
  - type: word
    words:
    - AlphaToken
    - BetaToken
    condition: and
  - type: word
    part: header
    words:
    - MyHdrToken
  - type: regex
    regex:
    - 'ver-([0-9.]+)'
  - type: favicon
    hash:
    - '-12345678'
    - '0123456789abcdef0123456789abcdef'
"#;
        let r3 = parse_yaml_rules(nuclei.as_bytes(), "upstream");
        assert_eq!(r3.len(), 1);
        let r = &r3[0];
        assert_eq!(r.name, "MyProduct");
        assert_eq!(r.product, "myprod");
        assert_eq!(r.vendor, "myvendor");
        assert_eq!(r.source, "upstream");
        assert_eq!(r.body_regex.len(), 2); // condition:and + regex matcher
        assert!(r.header_contains.contains(&"MyHdrToken".to_string()));
        assert!(r.favicon_mmh3.contains(&-12345678));
        assert!(
            r.favicon_md5
                .contains(&"0123456789abcdef0123456789abcdef".to_string())
        );

        assert!(parse_yaml_rules(b"http:\n- path: []\n", "upstream").is_empty());
        assert!(parse_yaml_rules(b": : bad [[[ yaml", "upstream").is_empty());
    }

    #[test]
    fn match_dimensions_and_confidence_grading() {
        let rules = builtin_rules();
        assert!(rules.len() >= 50);
        let lib = build_library(&rules);
        assert_eq!(lib.loaded, rules.len());
        assert_eq!(
            lib.by_source.get(SOURCE_DEFAULT).copied(),
            Some(rules.len() as i64)
        );

        // nginx Server 头 + 版本提取 -> 单 header 维度 = medium
        let hdrs = vec![("Server".to_string(), "nginx/1.24.0".to_string())];
        let m1 = match_snapshot(
            &lib,
            &Snapshot {
                target: "http://a.local/",
                status: 200,
                headers: &hdrs,
                set_cookies: &[],
                body: "<html><title>ok</title></html>",
                favicon: None,
            },
        );
        let ngx = m1
            .iter()
            .find(|x| x.component == "nginx")
            .expect("nginx hit");
        assert_eq!(ngx.version, "1.24.0");
        assert_eq!(ngx.confidence, "medium");

        // RuoYi body 子串 + body 正则维度：均为 body 维度，title 再命中 -> high
        let body =
            "<html><head><title>若依管理系统</title></head><body>/prod-api/ ruoyi</body></html>";
        let m2 = match_snapshot(
            &lib,
            &Snapshot {
                target: "http://ry.local/",
                status: 200,
                headers: &[],
                set_cookies: &[],
                body,
                favicon: None,
            },
        );
        let ry = m2
            .iter()
            .find(|x| x.component == "ruoyi")
            .expect("ruoyi hit");
        assert_eq!(ry.confidence, "high");

        // Shiro Set-Cookie 在 set_cookies 字段里也应被识别
        let cookies = vec!["rememberMe=deleteMe; Path=/".to_string()];
        let m3 = match_snapshot(
            &lib,
            &Snapshot {
                target: "http://sh.local/",
                status: 200,
                headers: &[],
                set_cookies: &cookies,
                body: "ok",
                favicon: None,
            },
        );
        assert!(m3.iter().any(|x| x.component == "shiro"));

        // 纯 title 命中 -> low
        let rules2 = vec![FpRule {
            name: "OnlyTitle".into(),
            product: "onlytitle".into(),
            category: "x".into(),
            source: "default".into(),
            title: "Special Title".into(),
            ..Default::default()
        }];
        let lib2 = build_library(&rules2);
        let m4 = match_snapshot(
            &lib2,
            &Snapshot {
                target: "t",
                status: 404,
                headers: &[],
                set_cookies: &[],
                body: "<title>Special Title</title>",
                favicon: None,
            },
        );
        assert_eq!(m4.len(), 1);
        assert_eq!(m4[0].confidence, "low");

        // 来源覆盖合并：upstream 同名覆盖 source 并合并 body
        let custom = vec![
            FpRule {
                name: "D".into(),
                product: "d".into(),
                body: vec!["a".into()],
                source: "default".into(),
                ..Default::default()
            },
            FpRule {
                name: "d".into(),
                product: "d-up".into(),
                body: vec!["b".into()],
                source: "upstream".into(),
                ..Default::default()
            },
        ];
        let lm = build_library(&custom);
        assert_eq!(lm.loaded, 1);
        assert_eq!(lm.by_source.get("default").copied(), Some(0));
        assert_eq!(lm.by_source.get("upstream").copied(), Some(1));
    }

    fn build_tar_entry(name: &str, body: &[u8], typeflag: u8) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let copy_len = nb.len().min(100);
        hdr[..copy_len].copy_from_slice(&nb[..copy_len]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", body.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        let chksum: u32 = hdr.iter().map(|b| *b as u32).sum();
        let ck = format!("{:06o}\0 ", chksum);
        hdr[148..156].copy_from_slice(ck.as_bytes());
        let mut out = hdr.to_vec();
        out.extend_from_slice(body);
        while out.len() % 512 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn tar_gz_upstream_pipeline_and_long_names() {
        let long_dir = "FingerprintHub-main/web-fingerprint/long-category-a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q-r-s-t-u-v-w-x-y-z";
        let long_file = format!("{long_dir}/my-test-product-with-a-very-long-filename.yaml");
        let yaml1 = br#"id: zzztestxyz
info:
  name: ZzzTestXyz
  metadata: { product: zzztestxyz, vendor: zzz }
http:
- method: GET
  matchers:
  - type: word
    words: ["zzz-unique-marker-xyz"]
"#;
        let mut tar = Vec::new();
        // 非 web-fingerprint 目录必须被忽略
        let plugins = build_tar_entry("FingerprintHub-main/plugins/poc.yaml", yaml1, b'0');
        tar.extend_from_slice(&plugins);
        // GNU longname 条目（typeflag 'L'）+ 实际长路径条目
        let mut nb = long_file.as_bytes().to_vec();
        nb.push(0);
        tar.extend_from_slice(&build_tar_entry("././@LongLink", &nb, b'L'));
        tar.extend_from_slice(&build_tar_entry(
            "FingerprintHub-main/web-fingerprint/placeholder.yaml",
            yaml1,
            b'0',
        ));
        tar.extend_from_slice(&[0u8; 1024]);

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let files = extract_upstream_yaml_from_tar_gz(&gz_bytes).expect("decompress");
        assert_eq!(files.len(), 1, "only web-fingerprint files selected");
        assert!(
            files[0].0.ends_with("very-long-filename.yaml"),
            "{:?}",
            files[0].0
        );
        let rules = rules_from_upstream_files(&files);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "ZzzTestXyz");
        assert_eq!(rules[0].source, "upstream");
        assert!(extract_upstream_yaml_from_tar_gz(b"not gzip").is_err());
    }

    #[test]
    fn external_urls_and_response_parsers() {
        let c = ExternalCreds {
            fofa_email: "a@b.com".into(),
            fofa_key: "k1+k2".into(),
            quake_key: String::new(),
        };
        assert!(c.fofa_ready());
        assert!(!c.quake_ready());
        assert!(c.external_ready());
        let u = fofa_search_url(&c, "icon_hash=\"123\"", 10);
        assert!(u.contains("email=a%40b.com"));
        assert!(u.contains("key=k1%2Bk2"));
        assert!(u.contains("size=10"));

        let fofa_ok =
            json!({ "error": false, "results": [["https://a.example.com", "登录", "nginx"]] });
        let r = parse_fofa_response(&fofa_ok).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].1, "nginx");
        assert!(parse_fofa_response(&json!({ "error": true, "errmsg": "bad key" })).is_err());

        let q = json!({ "code": 0, "data": [{ "service": { "http": { "host": "https://q.example.com", "server": "IIS", "title": "t" } } }] });
        let qr = parse_quake_response(&q).unwrap();
        assert_eq!(qr[0].1, "IIS");
        assert!(parse_quake_response(&json!({ "code": 401, "message": "unauth" })).is_err());
        let qb = quake_request_body("app:\"nginx\"", 20);
        assert_eq!(qb["size"], 20);
    }
}
