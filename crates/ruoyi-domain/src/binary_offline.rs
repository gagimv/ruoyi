//! 二进制头部初筛与壳/熵启发式（纯字节解析，零外部依赖、对截断输入安全不 panic）。
//!
//! 格式/保护位规则移植自 Decepticon（Apache-2.0）`tools/reversing/binary.py`
//! （ELF / PE / Mach-O / Java class / WASM 魔数、机器架构、位数、大小端、入口点、
//! ELF NX(PT_GNU_STACK)/PIE(ET_DYN)/RELRO(PT_GNU_RELRO)、PE DllCharacteristics NX/ASLR），
//! 并补充基于样本字符串的 Canary（`__stack_chk_fail`）与 UPX/高香农熵加壳提示。

/// 计算字节样本的香农熵（bits/byte，0.0–8.0）。
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let n = data.len() as f64;
    let mut h = 0.0;
    for &f in &freq {
        if f > 0 {
            let p = f as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn rd_u16(data: &[u8], off: usize, little: bool) -> Option<u16> {
    let s = data.get(off..off + 2)?;
    Some(if little {
        u16::from_le_bytes([s[0], s[1]])
    } else {
        u16::from_be_bytes([s[0], s[1]])
    })
}

fn rd_u32(data: &[u8], off: usize, little: bool) -> Option<u32> {
    let s = data.get(off..off + 4)?;
    Some(if little {
        u32::from_le_bytes([s[0], s[1], s[2], s[3]])
    } else {
        u32::from_be_bytes([s[0], s[1], s[2], s[3]])
    })
}

fn rd_u64(data: &[u8], off: usize, little: bool) -> Option<u64> {
    let s = data.get(off..off + 8)?;
    Some(if little {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    } else {
        u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}

fn elf_machine_name(m: u16) -> String {
    match m {
        0x03 => "x86".into(),
        0x3e => "x86_64".into(),
        0x28 => "arm".into(),
        0xb7 => "arm64".into(),
        0x08 => "mips".into(),
        0xf3 => "riscv".into(),
        0x14 => "powerpc".into(),
        0x15 => "powerpc64".into(),
        0x2b => "sparc".into(),
        0x16 => "s390".into(),
        other => format!("unknown (0x{other:x})"),
    }
}

fn pe_machine_name(m: u16) -> String {
    match m {
        0x014c => "x86".into(),
        0x8664 => "x86_64".into(),
        0x01c0 => "arm".into(),
        0xaa64 => "arm64".into(),
        0x0200 => "ia64".into(),
        0x0166 => "mips".into(),
        other => format!("unknown (0x{other:x})"),
    }
}

fn detect_format(d: &[u8]) -> &'static str {
    // 先比更长 magic 防前缀冲突（Java class 与 macho-fat 都以 CAFEBABE 开头）
    if d.starts_with(b"\xca\xfe\xba\xbe\x00\x00\x00") {
        "java-class"
    } else if d.starts_with(b"\x7fELF") {
        "elf"
    } else if d.starts_with(b"MZ") {
        "pe"
    } else if d.starts_with(b"\xcf\xfa\xed\xfe") {
        "macho64"
    } else if d.starts_with(b"\xce\xfa\xed\xfe") {
        "macho32"
    } else if d.starts_with(b"\xca\xfe\xba\xbe") {
        "macho-fat"
    } else if d.starts_with(b"\xfe\xed\xfa\xce") {
        "macho-big"
    } else if d.starts_with(b"\xfe\xed\xfa\xcf") {
        "macho-big64"
    } else if d.starts_with(b"\x00asm") {
        "wasm"
    } else {
        "unknown"
    }
}

/// 解析样本字节（建议调用方传入前 64KB；只读、对任意短输入安全）并返回初筛结论。
pub fn identify_binary_bytes(data: &[u8], total_size: u64, path_label: &str) -> serde_json::Value {
    use serde_json::json;
    let format = detect_format(data);
    let mut arch: Option<String> = None;
    let mut bitness: Option<u32> = None;
    let mut endianness: Option<&str> = None;
    let mut entry_point: Option<u64> = None;
    let mut nx: Option<bool> = None;
    let mut pie: Option<bool> = None;
    let mut relro: Option<&str> = None;
    let mut notes: Vec<String> = Vec::new();

    if format == "elf" {
        if data.len() < 0x34 {
            notes.push("truncated ELF header".into());
        } else {
            let is64 = data[4] == 2;
            bitness = Some(if is64 { 64 } else { 32 });
            let little = data[5] == 1;
            endianness = Some(if little { "little" } else { "big" });
            let e_type = rd_u16(data, 0x10, little).unwrap_or(0);
            let e_machine = rd_u16(data, 0x12, little).unwrap_or(0);
            arch = Some(elf_machine_name(e_machine));
            entry_point = if is64 {
                rd_u64(data, 0x18, little)
            } else {
                rd_u32(data, 0x18, little).map(u64::from)
            };
            pie = Some(e_type == 3);
            let (e_phoff, e_phentsize, e_phnum) = if is64 {
                (
                    rd_u64(data, 0x20, little).unwrap_or(0) as usize,
                    rd_u16(data, 0x36, little).unwrap_or(0) as usize,
                    rd_u16(data, 0x38, little).unwrap_or(0) as usize,
                )
            } else {
                (
                    rd_u32(data, 0x1c, little).unwrap_or(0) as usize,
                    rd_u16(data, 0x2a, little).unwrap_or(0) as usize,
                    rd_u16(data, 0x2c, little).unwrap_or(0) as usize,
                )
            };
            for i in 0..e_phnum.min(64) {
                let Some(off) = e_phoff.checked_add(i.saturating_mul(e_phentsize)) else {
                    break;
                };
                if off + 8 > data.len() {
                    break;
                }
                let p_type = rd_u32(data, off, little).unwrap_or(0);
                let p_flags = if is64 {
                    rd_u32(data, off + 4, little).unwrap_or(0)
                } else {
                    rd_u32(data, off + 24, little).unwrap_or(0)
                };
                if p_type == 0x6474E551 {
                    // PT_GNU_STACK：无 PF_X(0x1) 则 NX 栈
                    nx = Some((p_flags & 0x1) == 0);
                }
                if p_type == 0x6474E552 {
                    // PT_GNU_RELRO（仅 partial，full 需查 DT_BIND_NOW）
                    relro = Some("partial");
                }
            }
            if nx.is_none() {
                notes.push(
                    "PT_GNU_STACK not found in sample (NX default depends on toolchain)".into(),
                );
            }
        }
    } else if format == "pe" {
        if data.len() < 0x40 {
            notes.push("truncated DOS header".into());
        } else {
            let pe_off = rd_u32(data, 0x3c, true).unwrap_or(0) as usize;
            if pe_off.checked_add(24).is_none_or(|end| {
                end > data.len() || data.get(pe_off..pe_off + 4) != Some(b"PE\x00\x00")
            }) {
                notes.push("no PE signature in sample".into());
            } else {
                let machine = rd_u16(data, pe_off + 4, true).unwrap_or(0);
                arch = Some(pe_machine_name(machine));
                endianness = Some("little");
                let opt = pe_off + 24;
                let magic = rd_u16(data, opt, true).unwrap_or(0);
                bitness = Some(if magic == 0x20b { 64 } else { 32 });
                entry_point = rd_u32(data, opt + 16, true).map(u64::from);
                if let Some(dll_char) = rd_u16(data, opt + 70, true) {
                    nx = Some((dll_char & 0x100) != 0);
                    pie = Some((dll_char & 0x40) != 0);
                }
            }
        }
    } else if format.starts_with("macho") {
        bitness = Some(if format.contains("64") { 64 } else { 32 });
        endianness = Some(if format.contains("big") {
            "big"
        } else {
            "little"
        });
        arch = Some("macho (arch deferred to r2/objdump)".into());
    }

    let canary = if data.is_empty() {
        None
    } else if contains_subslice(data, b"__stack_chk_fail") {
        Some(true)
    } else {
        None
    };
    let entropy = shannon_entropy(&data[..data.len().min(4096)]);
    let upx = contains_subslice(data, b"UPX!");
    let mut packer_notes = Vec::new();
    if upx {
        packer_notes.push("检测到 UPX! 标记，疑似 UPX 加壳".to_string());
    }
    if format == "elf" || format == "pe" {
        if entropy > 7.2 {
            packer_notes.push(format!("样本前 4KB 香农熵 {entropy:.2} bits/byte 偏高（>7.2），可能存在加壳/加密段，建议解包后再分析"));
        }
    }

    json!({
        "path": path_label,
        "size": total_size,
        "sampledBytes": data.len(),
        "format": format,
        "architecture": arch,
        "bitness": bitness,
        "endianness": endianness,
        "entryPoint": entry_point.map(|e| format!("0x{e:x}")),
        "nx": nx,
        "pie": pie,
        "relro": relro,
        "canary": canary,
        "entropy4k": (entropy * 100.0).round() / 100.0,
        "packerHints": packer_notes,
        "notes": notes,
        "nextSteps": match format {
            "elf" | "pe" | "macho64" | "macho32" | "macho-fat" | "macho-big" | "macho-big64" => "可使用 bin_strings / ghidra / radare2 深入分析；若 pie=false 则 ROP gadget 地址固定可利用",
            _ => "未知或非原生二进制格式，按文件类型转交对应分析工具",
        },
    })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_elf64_headers_parse_nx_pie_entry() {
        let mut buf = vec![0u8; 0x200];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // little endian
        buf[0x10..0x12].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN → PIE
        buf[0x12..0x14].copy_from_slice(&0x3eu16.to_le_bytes()); // x86_64
        buf[0x18..0x20].copy_from_slice(&0x1050u64.to_le_bytes()); // entry
        buf[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // phoff=0x40
        buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[0x38..0x3a].copy_from_slice(&2u16.to_le_bytes()); // phnum=2
        // phdr 0: PT_GNU_STACK (0x6474E551), p_flags=6 (RW, no X) → NX=true
        buf[0x40..0x44].copy_from_slice(&0x6474E551u32.to_le_bytes());
        buf[0x44..0x48].copy_from_slice(&6u32.to_le_bytes());
        // phdr 1: PT_GNU_RELRO
        let off = 0x40 + 56;
        buf[off..off + 4].copy_from_slice(&0x6474E552u32.to_le_bytes());

        let v = identify_binary_bytes(&buf, 4096, "/tmp/a.out");
        assert_eq!(v["format"], "elf");
        assert_eq!(v["architecture"], "x86_64");
        assert_eq!(v["bitness"], 64);
        assert_eq!(v["entryPoint"], "0x1050");
        assert_eq!(v["nx"], true);
        assert_eq!(v["pie"], true);
        assert_eq!(v["relro"], "partial");

        // 任意截断输入不 panic
        for n in 0..0x40 {
            let _ = identify_binary_bytes(&buf[..n], 4096, "trunc");
        }
        let empty = identify_binary_bytes(b"", 0, "empty");
        assert_eq!(empty["format"], "unknown");
    }

    #[test]
    fn minimal_pe_and_entropy_packer_hints() {
        let mut pe = vec![0u8; 0x200];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\x00\x00");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        let opt = 0x80 + 24;
        pe[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[opt + 70..opt + 72].copy_from_slice(&0x140u16.to_le_bytes()); // NX(0x100) + ASLR/PIE(0x40)
        let v = identify_binary_bytes(&pe, 8192, "a.exe");
        assert_eq!(v["format"], "pe");
        assert_eq!(v["architecture"], "x86_64");
        assert_eq!(v["nx"], true);
        assert_eq!(v["pie"], true);

        let upx = identify_binary_bytes(b"UPX! test payload", 17, "packed");
        assert!(upx["packerHints"].as_array().unwrap().len() >= 1);
        assert!(shannon_entropy(&[0u8; 64]) < 1e-9);
        let mut alternating = Vec::new();
        for _ in 0..32 {
            alternating.extend_from_slice(&[0u8, 1u8]);
        }
        assert!((shannon_entropy(&alternating) - 1.0).abs() < 0.01);
    }
}
