//! 纯内存字节流 ZIP / gzip 解压与轻量 YAML 子集解析（零文件 IO、零外部命令依赖）。
//!
//! 线上运行镜像为 `debian:bookworm-slim`（无 `unzip`/`git`/`python3`），HexBrain 在线同步
//! PayloadsAllTheThings、nuclei-templates 与 Chaos 子域包时必须用纯 Rust 解压解析。
//! 防 zip bomb：对单个 entry 的解压字节数强制设上限（流式 `take` 截断拒绝超限）。

use flate2::read::{DeflateDecoder, GzDecoder};
use serde_json::{Map, Value, json};
use std::io::Read;

const MAX_ENTRY_BYTES: u64 = 128 * 1024 * 1024;

pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let dec = GzDecoder::new(data);
    let mut out = Vec::with_capacity(64 * 1024);
    dec.take(MAX_ENTRY_BYTES)
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip 解压失败：{e}"))?;
    Ok(out)
}

pub fn gzip_text(text: &str) -> Result<Vec<u8>, String> {
    use std::io::Write;
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    enc.finish().map_err(|e| e.to_string())
}

pub fn gunzip_to_string(data: &[u8]) -> Result<String, String> {
    let bytes = gunzip(data)?;
    String::from_utf8(bytes).map_err(|e| format!("gzip 内容非 UTF-8：{e}"))
}

fn rd_u16(buf: &[u8], off: usize) -> Result<u16, String> {
    if off + 2 > buf.len() {
        return Err("ZIP 结构越界".into());
    }
    Ok(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn rd_u32(buf: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > buf.len() {
        return Err("ZIP 结构越界".into());
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// 纯 Rust ZIP 读取器（基于中央目录定位本地头偏移，兼容 data descriptor bit-3）。
/// 支持 Stored(0) 与 Deflate(8)；跳过目录与不符合 `filter` 的条目。
pub fn unzip_entries<F>(data: &[u8], filter: F) -> Result<Vec<(String, Vec<u8>)>, String>
where
    F: Fn(&str) -> bool,
{
    if data.len() < 22 {
        return Err("ZIP 文件过小".into());
    }
    let min_pos = data.len().saturating_sub(65557);
    let mut eocd = None;
    let mut i = data.len() - 22;
    loop {
        if data.get(i..i + 4) == Some(&[0x50, 0x4b, 0x05, 0x06]) {
            eocd = Some(i);
            break;
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or("未找到 ZIP End of Central Directory")?;
    let count = rd_u16(data, eocd + 10)? as usize;
    let cd_offset = rd_u32(data, eocd + 16)? as usize;
    let mut entries = Vec::new();
    let mut pos = cd_offset;
    for _ in 0..count {
        if rd_u32(data, pos)? != 0x02014b50 {
            return Err("ZIP Central Directory 签名无效".into());
        }
        let method = rd_u16(data, pos + 10)?;
        let comp_size = rd_u32(data, pos + 20)? as usize;
        let uncomp_size = rd_u32(data, pos + 24)? as u64;
        let fn_len = rd_u16(data, pos + 28)? as usize;
        let ex_len = rd_u16(data, pos + 30)? as usize;
        let cm_len = rd_u16(data, pos + 32)? as usize;
        let local_off = rd_u32(data, pos + 42)? as usize;
        if pos + 46 + fn_len > data.len() {
            return Err("ZIP Central Directory 文件名越界".into());
        }
        let name = String::from_utf8_lossy(&data[pos + 46..pos + 46 + fn_len]).to_string();
        pos += 46 + fn_len + ex_len + cm_len;
        if name.ends_with('/') || !filter(&name) {
            continue;
        }
        if uncomp_size > MAX_ENTRY_BYTES {
            return Err(format!("ZIP 条目 {name} 解压尺寸超限"));
        }
        if rd_u32(data, local_off)? != 0x04034b50 {
            return Err(format!("ZIP 本地文件头签名无效：{name}"));
        }
        let lfn = rd_u16(data, local_off + 26)? as usize;
        let lex = rd_u16(data, local_off + 28)? as usize;
        let start = local_off + 30 + lfn + lex;
        if start + comp_size > data.len() {
            return Err(format!("ZIP 条目数据越界：{name}"));
        }
        let slice = &data[start..start + comp_size];
        let bytes = match method {
            0 => slice.to_vec(),
            8 => {
                let dec = DeflateDecoder::new(slice);
                let mut out = Vec::with_capacity(uncomp_size.min(1024 * 1024) as usize);
                dec.take(MAX_ENTRY_BYTES)
                    .read_to_end(&mut out)
                    .map_err(|e| format!("ZIP deflate 解压失败 {name}：{e}"))?;
                out
            }
            other => return Err(format!("ZIP 条目 {name} 不支持的压缩方式 {other}")),
        };
        entries.push((name, bytes));
    }
    Ok(entries)
}

// ==================== 轻量 YAML 子集解析（覆盖 nuclei 模板结构） ====================

#[derive(Debug, Clone)]
struct Line {
    indent: usize,
    text: String,
    raw: String,
}

fn strip_comment(s: &str) -> String {
    let mut in_s = false;
    let mut in_d = false;
    let mut prev = '\0';
    for (i, c) in s.char_indices() {
        if c == '\'' && !in_d {
            in_s = !in_s;
        } else if c == '"' && !in_s && prev != '\\' {
            in_d = !in_d;
        } else if c == '#' && !in_s && !in_d {
            if i == 0 || prev.is_whitespace() {
                return s[..i].trim_end().to_string();
            }
        }
        prev = c;
    }
    s.trim_end().to_string()
}

fn split_key_val(s: &str) -> Option<(&str, &str)> {
    let mut in_s = false;
    let mut in_d = false;
    for (i, c) in s.char_indices() {
        if c == '\'' && !in_d {
            in_s = !in_s;
        } else if c == '"' && !in_s {
            in_d = !in_d;
        } else if c == ':' && !in_s && !in_d {
            let next = s[i + 1..].chars().next();
            if next.map(|n| n.is_whitespace()).unwrap_or(true) {
                return Some((s[..i].trim(), s[i + 1..].trim()));
            }
        }
    }
    None
}

fn parse_scalar(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() || t == "null" || t == "~" {
        return Value::Null;
    }
    if let Some(rest) = t.strip_prefix('&') {
        if let Some(sp) = rest.find(char::is_whitespace) {
            return parse_scalar(&rest[sp + 1..]);
        }
        return Value::Null;
    }
    if t.starts_with('[') && t.ends_with(']') {
        let inner = &t[1..t.len() - 1];
        return Value::Array(
            split_flow_items(inner)
                .into_iter()
                .map(|x| parse_scalar(&x))
                .collect(),
        );
    }
    if (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
        || (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
    {
        let inner = &t[1..t.len() - 1];
        if t.starts_with('\'') {
            return Value::String(inner.replace("''", "'"));
        }
        return Value::String(inner.replace("\\\"", "\"").replace("\\n", "\n"));
    }
    match t {
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        _ => {}
    }
    if let Ok(n) = t.parse::<i64>() {
        return json!(n);
    }
    if t.contains('.') {
        if let Ok(f) = t.parse::<f64>() {
            return json!(f);
        }
    }
    Value::String(t.to_string())
}

fn split_flow_items(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_s = false;
    let mut in_d = false;
    for c in inner.chars() {
        if c == '\'' && !in_d {
            in_s = !in_s;
        } else if c == '"' && !in_s {
            in_d = !in_d;
        }
        if c == ',' && !in_s && !in_d {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn unquote_key(k: &str) -> String {
    let t = k.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        t[1..t.len().saturating_sub(1)].to_string()
    } else {
        t.to_string()
    }
}

fn skip_blank(lines: &[Line], idx: &mut usize) {
    while *idx < lines.len() && lines[*idx].indent == 9999 {
        *idx += 1;
    }
}

fn parse_block_clean(lines: &[Line], idx: &mut usize, indent: usize) -> Value {
    skip_blank(lines, idx);
    if *idx >= lines.len() || lines[*idx].indent < indent {
        return Value::Null;
    }
    let is_list = lines[*idx].indent == indent
        && (lines[*idx].text == "-" || lines[*idx].text.starts_with("- "));
    if is_list {
        let mut arr = Vec::new();
        loop {
            skip_blank(lines, idx);
            if *idx >= lines.len() || lines[*idx].indent != indent {
                break;
            }
            let txt = lines[*idx].text.clone();
            if !(txt == "-" || txt.starts_with("- ")) {
                break;
            }
            let rest = txt[1..].trim_start().to_string();
            if rest.starts_with('|') || rest.starts_with('>') {
                *idx += 1;
                let val = block_scalar_clean(lines, idx, indent, &rest);
                arr.push(val);
            } else if rest.is_empty() {
                *idx += 1;
                skip_blank(lines, idx);
                if *idx < lines.len() && lines[*idx].indent > indent {
                    let sub = lines[*idx].indent;
                    arr.push(parse_block_clean(lines, idx, sub));
                } else {
                    arr.push(Value::Null);
                }
            } else if let Some((k, v)) = split_key_val(&rest) {
                let map_indent = indent + 2;
                let mut map = Map::new();
                *idx += 1;
                insert_kv(lines, idx, &mut map, k, v, map_indent);
                loop {
                    skip_blank(lines, idx);
                    if *idx >= lines.len() || lines[*idx].indent != map_indent {
                        break;
                    }
                    let cur = lines[*idx].text.clone();
                    if cur.starts_with("- ") || cur == "-" {
                        break;
                    }
                    if let Some((ck, cv)) = split_key_val(&cur) {
                        *idx += 1;
                        insert_kv(lines, idx, &mut map, ck, cv, map_indent);
                    } else {
                        *idx += 1;
                    }
                }
                arr.push(Value::Object(map));
            } else {
                *idx += 1;
                arr.push(parse_scalar(&rest));
            }
        }
        Value::Array(arr)
    } else {
        let mut map = Map::new();
        loop {
            skip_blank(lines, idx);
            if *idx >= lines.len() || lines[*idx].indent != indent {
                break;
            }
            let cur = lines[*idx].text.clone();
            if cur.starts_with("- ") || cur == "-" {
                break;
            }
            if let Some((k, v)) = split_key_val(&cur) {
                *idx += 1;
                insert_kv(lines, idx, &mut map, k, v, indent);
            } else {
                *idx += 1;
            }
        }
        Value::Object(map)
    }
}

fn insert_kv(
    lines: &[Line],
    idx: &mut usize,
    map: &mut Map<String, Value>,
    k: &str,
    v: &str,
    indent: usize,
) {
    let key = unquote_key(k);
    if v.starts_with('|') || v.starts_with('>') {
        let val = block_scalar_clean(lines, idx, indent, v);
        map.insert(key, val);
        return;
    }
    if !v.is_empty() {
        map.insert(key, parse_scalar(v));
        return;
    }
    let mut probe = *idx;
    skip_blank(lines, &mut probe);
    if probe < lines.len() && lines[probe].indent > indent {
        *idx = probe;
        let sub = lines[*idx].indent;
        let val = parse_block_clean(lines, idx, sub);
        map.insert(key, val);
    } else if probe < lines.len()
        && lines[probe].indent == indent
        && (lines[probe].text == "-" || lines[probe].text.starts_with("- "))
    {
        *idx = probe;
        let val = parse_block_clean(lines, idx, indent);
        map.insert(key, val);
    } else {
        map.insert(key, Value::Null);
    }
}

fn block_scalar_clean(
    lines: &[Line],
    idx: &mut usize,
    parent_indent: usize,
    marker: &str,
) -> Value {
    let folded = marker.starts_with('>');
    let mut out: Vec<String> = Vec::new();
    while *idx < lines.len() {
        let l = &lines[*idx];
        if l.indent == 9999 {
            out.push(String::new());
            *idx += 1;
            continue;
        }
        if l.indent <= parent_indent {
            break;
        }
        out.push(l.raw.trim_start().to_string());
        *idx += 1;
    }
    while out.last().map(|s| s.trim().is_empty()).unwrap_or(false) {
        out.pop();
    }
    let s = if folded {
        out.join(" ")
    } else {
        out.join("\n")
    };
    Value::String(s)
}

/// 解析 YAML 子集为 JSON Value（支持嵌套 map、序列、块标量 `|`/`>`、流式数组、引号与注释）。
pub fn yaml_lite_parse(text: &str) -> Value {
    let norm = text.replace("\r", "");
    let mut lines: Vec<Line> = Vec::new();
    for raw in norm.split('\n') {
        let trimmed_start = raw.trim_start();
        if trimmed_start.starts_with("---") || trimmed_start.starts_with("...") {
            continue;
        }
        let sc = strip_comment(raw);
        let indent = sc.len() - sc.trim_start().len();
        if sc.trim().is_empty() {
            lines.push(Line {
                indent: 9999,
                text: String::new(),
                raw: String::new(),
            });
        } else {
            lines.push(Line {
                indent,
                text: sc.trim().to_string(),
                raw: raw.to_string(),
            });
        }
    }
    let mut idx = 0usize;
    skip_blank(&lines, &mut idx);
    if idx >= lines.len() {
        return json!({});
    }
    let indent = lines[idx].indent;
    parse_block_clean(&lines, &mut idx, indent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn gzip_roundtrip() {
        let text = "hello hexbrain 你好";
        let gz = gzip_text(text).unwrap();
        assert_eq!(gunzip_to_string(&gz).unwrap(), text);
    }

    #[test]
    fn zip_deflate_and_stored_entries() {
        let mut zip_bytes = Vec::new();
        let mut central = Vec::new();
        let entries: Vec<(&str, Vec<u8>, u16)> = vec![
            ("a/b.txt", b"hello stored".to_vec(), 0),
            ("c/d.txt", b"hello deflated payload".to_vec(), 8),
        ];
        for (name, data, method) in &entries {
            let local_off = zip_bytes.len() as u32;
            let (comp, crc): (Vec<u8>, u32) = if *method == 0 {
                (data.clone(), crc32_of(data))
            } else {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(data).unwrap();
                (enc.finish().unwrap(), crc32_of(data))
            };
            let csz = comp.len() as u32;
            let usz = data.len() as u32;
            zip_bytes.extend_from_slice(&0x04034b50u32.to_le_bytes());
            zip_bytes.extend_from_slice(&20u16.to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(&method.to_le_bytes());
            zip_bytes.extend_from_slice(&0u32.to_le_bytes());
            zip_bytes.extend_from_slice(&crc.to_le_bytes());
            zip_bytes.extend_from_slice(&csz.to_le_bytes());
            zip_bytes.extend_from_slice(&usz.to_le_bytes());
            zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip_bytes.extend_from_slice(&0u16.to_le_bytes());
            zip_bytes.extend_from_slice(name.as_bytes());
            zip_bytes.extend_from_slice(&comp);
            central.extend_from_slice(&0x02014b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&csz.to_le_bytes());
            central.extend_from_slice(&usz.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = zip_bytes.len() as u32;
        let cd_len = central.len() as u32;
        zip_bytes.extend_from_slice(&central);
        zip_bytes.extend_from_slice(&0x06054b50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());
        zip_bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&cd_len.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_off.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes());

        let got = unzip_entries(&zip_bytes, |n| n.ends_with(".txt")).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, b"hello stored");
        assert_eq!(got[1].1, b"hello deflated payload");
        let only_c = unzip_entries(&zip_bytes, |n| n.starts_with("c/")).unwrap();
        assert_eq!(only_c.len(), 1);
    }

    fn crc32_of(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for b in data {
            crc ^= *b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[test]
    fn yaml_lite_nuclei_sample() {
        let yaml = r#"id: CVE-2021-41773
info:
  name: Apache HTTP Server 2.4.49 - Path Traversal
  severity: high
  description: |
    Apache HTTP Server 2.4.49 is vulnerable to path traversal
    and remote code execution.
  remediation: Upgrade to 2.4.51
  reference:
    - https://example.com/advisory
  classification:
    cvss-score: 7.5
    cve-id: CVE-2021-41773
    cwe-id: CWE-22
    cpe: cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*
  metadata:
    verified: true
    vendor: apache
    product:
      - http_server
  tags: cve,cve2021,apache
http:
  - method: GET
    path:
      - "{{BaseURL}}/cgi-bin/.%2e/%2e%2e/etc/passwd"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words: ["root:x:0:0:"]
"#;
        let v = yaml_lite_parse(yaml);
        assert_eq!(v["id"], "CVE-2021-41773");
        assert_eq!(v["info"]["severity"], "high");
        assert_eq!(v["info"]["classification"]["cvss-score"], 7.5);
        assert_eq!(v["info"]["metadata"]["product"][0], "http_server");
        assert_eq!(v["info"]["metadata"]["verified"], true);
        assert!(v["info"]["tags"].is_string());
        let http0 = &v["http"][0];
        assert_eq!(http0["method"], "GET");
        assert_eq!(
            http0["path"][0],
            "{{BaseURL}}/cgi-bin/.%2e/%2e%2e/etc/passwd"
        );
        assert_eq!(http0["matchers"][0]["type"], "status");
        assert_eq!(http0["matchers"][0]["status"][0], 200);
        assert_eq!(http0["matchers"][1]["words"][0], "root:x:0:0:");
        assert_eq!(http0["matchers-condition"], "and");
    }
}
