//! 全量明文备份导出（测试/迁移用）。
//!
//! 设计：
//! - 全量备份 `/system/backup/export` 仅限管理员（`user.admin`）执行：保持完整明文导出语义（不抽样、不脱敏），
//!   但杜绝低权限登录用户直接拖库；采用流式落盘生成 zip，避免全表全文件堆积内存。
//! - 运行期开关 `biz.backup.plaintext`（默认 true）或环境变量 `RUOYI_BACKUP_PLAINTEXT` 仅控制
//!   其它列表/导出接口的脱敏行为，不影响全量备份接口。
//! - 全量备份：导出当前 schema 所有基础表的全部行 + 数据目录中的所有文件，
//!   全部解密（AES `enc:v1:` 与 `seal_secret` 封装的凭据列）并原样输出，不脱敏。
//! - 输出为未加密的 stored zip：`manifest.json` + `db/<表>.json` + `files/<相对路径>`。

use crate::auth::CurrentUser;
use crate::state::AppState;
use crate::util::db_err;
use axum::Extension;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::response::{IntoResponse, Response};
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::ApiError;
use ruoyi_core::time::{now_string, now_ts};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

/// 明文备份/导出开关：默认开启（测试场景下不加密、不脱敏）。
/// 优先级：运行期设置 `biz.backup.plaintext`（非空时）> 环境变量 `RUOYI_BACKUP_PLAINTEXT` > 默认 true。
pub fn plain_enabled(state: &AppState) -> bool {
    if let Some(v) = state
        .settings
        .lock()
        .get("biz.backup.plaintext")
        .cloned()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
    {
        return matches!(v.as_str(), "1" | "true" | "yes" | "on");
    }
    if let Ok(v) = std::env::var("RUOYI_BACKUP_PLAINTEXT") {
        let t = v.trim().to_ascii_lowercase();
        if !t.is_empty() {
            return matches!(t.as_str(), "1" | "true" | "yes" | "on");
        }
    }
    true
}

/// 递归解密 JSON 中所有 `enc:v1:` 值，并进入 JSON 字符串（如通知渠道 config）。
/// 返回是否发生修改；无法解密的值保留原文并累计到 failures。
pub fn decrypt_deep(config: &AppConfig, v: &mut Value, failures: &mut u64) -> bool {
    match v {
        Value::String(s) => {
            if crate::secret::is_encrypted(s) {
                let plain = crate::secret::decrypt(config, s);
                if plain.is_empty() && !s.is_empty() {
                    *failures += 1;
                    return false;
                }
                *s = plain;
                return true;
            }
            let trimmed = s.trim_start();
            if trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"') {
                if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
                    if decrypt_deep(config, &mut inner, failures) {
                        if let Ok(serialized) = serde_json::to_string(&inner) {
                            *s = serialized;
                            return true;
                        }
                    }
                }
            }
            false
        }
        Value::Array(items) => {
            let mut changed = false;
            for it in items.iter_mut() {
                changed |= decrypt_deep(config, it, failures);
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for (_, val) in map.iter_mut() {
                changed |= decrypt_deep(config, val, failures);
            }
            changed
        }
        _ => false,
    }
}

/// `seal_secret` 封装的历史凭据列（base64(nonce||ciphertext)），仅对已知表/列尝试解封。
fn seal_secret_col(table: &str, column: &str) -> bool {
    matches!(
        (table, column),
        ("biz_credential", "secret") | ("biz_egress_ssh", "secret")
    )
}

fn decrypt_row(state: &AppState, table: &str, row: &mut Value, failures: &mut u64) {
    let mut changed = decrypt_deep(&state.config, row, failures);
    if let Value::Object(map) = row {
        for (k, v) in map.iter_mut() {
            if seal_secret_col(table, k) {
                if let Value::String(s) = v {
                    if !s.is_empty() && !crate::secret::is_encrypted(s) {
                        if let Ok((plain, _)) = crate::datakey::open_data_ex(&state.config, s) {
                            *s = plain;
                            changed = true;
                        }
                    }
                }
            }
        }
    }
    let _ = changed;
}

/// 流式 stored ZIP 写入器：逐个条目写入临时文件，内存中只保留中央目录元数据与单条目缓冲。
struct StoredZipFileWriter {
    out: std::io::BufWriter<std::fs::File>,
    central: Vec<u8>,
    offset: u64,
    count: u16,
}

fn put_u16(v: &mut Vec<u8>, n: u16) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn put_u32(v: &mut Vec<u8>, n: u32) {
    v.extend_from_slice(&n.to_le_bytes());
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

impl StoredZipFileWriter {
    fn create(path: &Path) -> Result<Self, ApiError> {
        let f = std::fs::File::create(path)
            .map_err(|e| ApiError::error(format!("创建备份临时文件失败: {e}")))?;
        Ok(Self {
            out: std::io::BufWriter::new(f),
            central: Vec::new(),
            offset: 0,
            count: 0,
        })
    }

    fn push(&mut self, name: &str, data: &[u8]) -> Result<(), ApiError> {
        if self.count == u16::MAX {
            return Err(ApiError::error("备份条目数量超出 ZIP32 上限"));
        }
        let crc = crc32_bytes(data);
        let name_bytes = name.as_bytes();
        let sz = data.len() as u32;
        let mut hdr = Vec::with_capacity(30);
        put_u32(&mut hdr, 0x0403_4b50);
        put_u16(&mut hdr, 20);
        put_u16(&mut hdr, 0x0800);
        put_u16(&mut hdr, 0);
        put_u16(&mut hdr, 0);
        put_u16(&mut hdr, 0x21);
        put_u32(&mut hdr, crc);
        put_u32(&mut hdr, sz);
        put_u32(&mut hdr, sz);
        put_u16(&mut hdr, name_bytes.len() as u16);
        put_u16(&mut hdr, 0);
        self.out
            .write_all(&hdr)
            .and_then(|_| self.out.write_all(name_bytes))
            .and_then(|_| self.out.write_all(data))
            .map_err(|e| ApiError::error(format!("写入备份数据失败: {e}")))?;

        let mut c = Vec::with_capacity(46);
        put_u32(&mut c, 0x0201_4b50);
        put_u16(&mut c, 20);
        put_u16(&mut c, 20);
        put_u16(&mut c, 0x0800);
        put_u16(&mut c, 0);
        put_u16(&mut c, 0);
        put_u16(&mut c, 0x21);
        put_u32(&mut c, crc);
        put_u32(&mut c, sz);
        put_u32(&mut c, sz);
        put_u16(&mut c, name_bytes.len() as u16);
        put_u16(&mut c, 0);
        put_u16(&mut c, 0);
        put_u16(&mut c, 0);
        put_u16(&mut c, 0);
        put_u32(&mut c, 0);
        put_u32(&mut c, self.offset as u32);
        c.extend_from_slice(name_bytes);
        self.central.extend_from_slice(&c);

        self.offset += (hdr.len() + name_bytes.len() + data.len()) as u64;
        self.count += 1;
        Ok(())
    }

    fn finish(mut self) -> Result<(), ApiError> {
        let cd_offset = self.offset as u32;
        let cd_size = self.central.len() as u32;
        let mut tail = std::mem::take(&mut self.central);
        put_u32(&mut tail, 0x0605_4b50);
        put_u16(&mut tail, 0);
        put_u16(&mut tail, 0);
        put_u16(&mut tail, self.count);
        put_u16(&mut tail, self.count);
        put_u32(&mut tail, cd_size);
        put_u32(&mut tail, cd_offset);
        put_u16(&mut tail, 0);
        self.out
            .write_all(&tail)
            .and_then(|_| self.out.flush())
            .map_err(|e| ApiError::error(format!("收尾备份文件失败: {e}")))?;
        Ok(())
    }
}

/// 递归遍历目录并流式写入 zip 与清单；跳过符号链接与备份自身临时文件，不再把文件内容长期驻留内存。
fn walk_files(
    root: &Path,
    base: &Path,
    prefix: &str,
    zw: &mut StoredZipFileWriter,
    manifest: &mut Vec<Value>,
    total: &mut u64,
    tmp_zip: &Path,
) -> Result<(), ApiError> {
    if !root.is_dir() {
        return Ok(());
    }
    let entries = std::fs::read_dir(root)
        .map_err(|e| ApiError::error(format!("读取备份目录失败 {}: {e}", root.display())))?;
    let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let ft = match ent.file_type() {
            Ok(ft) => ft,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        let path = ent.path();
        if path == tmp_zip {
            continue;
        }
        if ft.is_dir() {
            walk_files(&path, base, prefix, zw, manifest, total, tmp_zip)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(base)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        if rel.is_empty() || rel.contains("..") {
            continue;
        }
        let data = std::fs::read(&path)
            .map_err(|e| ApiError::error(format!("读取文件失败 {}: {e}", path.display())))?;
        *total += data.len() as u64;
        let sha = sha256_hex(&data);
        let entry = format!("{prefix}{rel}");
        manifest.push(json!({
            "path": entry,
            "size": data.len(),
            "sha256": sha,
            "source": "data_dir"
        }));
        zw.push(&entry, &data)?;
    }
    Ok(())
}

/// GET /system/backup/export（别名 /business/backup/export）
/// 输出未加密 zip：db/<table>.json + files/<path> + manifest.json，所有敏感字段已解密为明文。
/// 不接受任何“拒绝导出/抽样”开关：无视 `biz.backup.plaintext`、`RUOYI_BACKUP_MAX_BYTES`，不跳过缓存目录，全部表全部行全部文件。
/// 唯一可选参数：`files=0` 可由调用方主动只导出数据库。
pub async fn backup_export(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    if !user.admin {
        return Err(ApiError::forbidden("仅管理员可导出全量备份"));
    }
    let include_files = q
        .get("files")
        .map(|v| {
            !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            )
        })
        .unwrap_or(true);

    let tmp_path = std::env::temp_dir().join(format!(
        "ruoyi-backup-{}-{}.zip",
        std::process::id(),
        now_ts()
    ));
    let worker_path = tmp_path.clone();
    let bg_state = state.clone();
    let manifest_result = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let state = bg_state;
        let mut zw = StoredZipFileWriter::create(&worker_path)?;
        let result = (|| -> Result<Value, ApiError> {
            let table_meta = state
                .db
                .query_json(
                    "SELECT table_name AS tableName FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY table_name",
                    &[],
                )
                .map_err(db_err)?;
            let mut tables: Vec<String> = table_meta
                .into_iter()
                .filter_map(|r| r["tableName"].as_str().map(|s| s.to_string()))
                .collect();
            tables.sort();

            let mut failures: u64 = 0;
            let mut file_count: u64 = 0;
            let mut file_bytes: u64 = 0;
            let mut file_manifest: Vec<Value> = Vec::new();
            let mut manifest_tables = Map::new();

            for table in &tables {
                let ident = table.replace('"', "\"\"");
                let mut rows = state
                    .db
                    .query_json(&format!("SELECT * FROM \"{ident}\""), &[])
                    .map_err(db_err)?;
                for row in rows.iter_mut() {
                    decrypt_row(&state, table, row, &mut failures);
                }
                let count = rows.len();
                let bytes = serde_json::to_vec_pretty(&rows)
                    .map_err(|e| ApiError::error(format!("序列化 {table} 失败: {e}")))?;
                zw.push(&format!("db/{table}.json"), &bytes)?;
                drop(bytes);
                drop(rows);
                manifest_tables.insert(table.clone(), json!(count));
            }

            if include_files {
                if let Ok(entries) = std::fs::read_dir(&state.config.data_dir) {
                    let mut children: Vec<PathBuf> =
                        entries.filter_map(|e| e.ok()).map(|e| e.path()).collect();
                    children.sort();
                    for child in children {
                        if child == worker_path {
                            continue;
                        }
                        if child.is_dir() {
                            walk_files(
                                &child,
                                &state.config.data_dir,
                                "files/",
                                &mut zw,
                                &mut file_manifest,
                                &mut file_bytes,
                                &worker_path,
                            )?;
                        } else if std::fs::symlink_metadata(&child)
                            .map(|m| m.file_type().is_file())
                            .unwrap_or(false)
                        {
                            let name = child
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("")
                                .to_string();
                            if let Ok(data) = std::fs::read(&child) {
                                file_bytes += data.len() as u64;
                                let entry = format!("files/{name}");
                                file_manifest.push(json!({
                                    "path": entry,
                                    "size": data.len(),
                                    "sha256": sha256_hex(&data),
                                    "source": "data_dir"
                                }));
                                zw.push(&entry, &data)?;
                            }
                        }
                    }
                }
                let have: HashSet<String> = file_manifest
                    .iter()
                    .filter_map(|m| m["path"].as_str().map(|s| s.to_string()))
                    .collect();
                let artifact_rows = state
                    .db
                    .query_json(
                        "SELECT stored_path FROM biz_artifact WHERE stored_path IS NOT NULL AND stored_path <> '' ORDER BY artifact_id",
                        &[],
                    )
                    .unwrap_or_default();
                for r in artifact_rows {
                    let rel = r["stored_path"].as_str().unwrap_or("");
                    if rel.is_empty() || rel.contains("..") {
                        continue;
                    }
                    let entry = format!("files/{rel}");
                    if have.contains(&entry) {
                        continue;
                    }
                    let data = std::fs::read(state.config.data_dir.join(rel)).ok();
                    if let Some(data) = data {
                        file_bytes += data.len() as u64;
                        file_manifest.push(json!({
                            "path": entry,
                            "size": data.len(),
                            "sha256": sha256_hex(&data),
                            "source": "artifact"
                        }));
                        zw.push(&entry, &data)?;
                    }
                }
                file_count = file_manifest.len() as u64;
            }

            let manifest = json!({
                "format": "ruoyi-full-backup",
                "version": 1,
                "exportedAt": now_string(),
                "plaintext": true,
                "encrypted": false,
                "masked": false,
                "note": "全量明文备份（仅管理员）：所有表全部行 + 数据目录文件，AES enc:v1 与 seal_secret 凭据列已解密。请妥善保管。",
                "tables": manifest_tables,
                "filesIncluded": include_files,
                "fileCount": file_count,
                "fileBytes": file_bytes,
                "decryptFailures": failures,
                "files": file_manifest,
            });
            let mbytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
            zw.push("manifest.json", &mbytes)?;
            Ok(json!({
                "tables": manifest_tables.len(),
                "files": file_count,
                "fileBytes": file_bytes,
                "decryptFailures": failures
            }))
        })();
        let fin = zw.finish();
        match (result, fin) {
            (Ok(info), Ok(())) => Ok(info),
            (Err(e), _) | (Ok(_), Err(e)) => {
                let _ = std::fs::remove_file(&worker_path);
                Err(e)
            }
        }
    })
    .await
    .map_err(|e| ApiError::error(format!("备份任务异常: {e}")))??;

    crate::audit::record(
        &state,
        &user.user_name,
        "backup_export_full",
        "0",
        manifest_result,
    );

    let tok_file = tokio::fs::File::open(&tmp_path)
        .await
        .map_err(|e| ApiError::error(format!("打开备份文件失败: {e}")))?;
    let stream =
        futures_util::stream::unfold((tok_file, tmp_path), |(mut file, path)| async move {
            use tokio::io::AsyncReadExt;
            let mut buf = vec![0u8; 65_536];
            match file.read(&mut buf).await {
                Ok(0) => {
                    let _ = tokio::fs::remove_file(&path).await;
                    None
                }
                Ok(n) => {
                    buf.truncate(n);
                    Some((
                        Ok::<axum::body::Bytes, std::io::Error>(axum::body::Bytes::from(buf)),
                        (file, path),
                    ))
                }
                Err(e) => {
                    let _ = tokio::fs::remove_file(&path).await;
                    let _ = path;
                    Some((Err(e), (file, std::path::PathBuf::new())))
                }
            }
        });

    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, "application/zip".to_string()),
            (
                CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"ruoyi-full-backup-{}.zip\"",
                    now_ts()
                ),
            ),
        ],
        axum::body::Body::from_stream(stream),
    )
        .into_response())
}
