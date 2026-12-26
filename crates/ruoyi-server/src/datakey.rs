//! 库内凭据（`seal_secret` 字段）独立数据密钥与 `v1:` 认证加密信封封装。
//!
//! - 数据密钥来源（优先级）：
//!   1. `RUOYI_DATA_KEY`（`AppConfig.data_enc_key`）环境变量注入；
//!   2. `DATA_DIR/secret.key`（首次启动自动生成 32 字节强随机密钥，原子写入并设 0600 权限）；
//!   3. 文件系统不可写时退回进程级随机密钥并输出显著 WARN（重启后不可解，仅兜底启动）。
//! - 新密文一律为 `v1:<base64(nonce||ct||tag)>`（Encrypt-then-MAC，见 `ruoyi_core::crypto`）。
//! - 旧格式（base64(nonce||ct)，以 `jwt_secret` 加密）兼容解密；解密失败返回 `Err`，
//!   绝不静默降级为空密码或把密文当密码使用。
//! - 读取旧密文成功后可按行 CAS 写回为 `v1:`（失败保留原值）；启动后台迁移亦做全量升级。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use ruoyi_core::config::AppConfig;
use ruoyi_core::crypto::{
    DEFAULT_JWT_SECRET, open_secret, open_secret_v1, seal_secret_v1, sha256_hex,
};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::state::AppState;

static KEY_CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, Vec<u8>>> {
    KEY_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn derive_master(raw: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"ruoyi-data-master-v1:");
    h.update(raw);
    h.finalize().to_vec()
}

fn random_32() -> Vec<u8> {
    let u1 = uuid::Uuid::new_v4();
    let u2 = uuid::Uuid::new_v4();
    derive_master(format!("{u1}{u2}{}", ruoyi_core::time::now_millis()).as_bytes())
}

fn load_or_create_file_key(path: &PathBuf) -> Option<Vec<u8>> {
    if let Ok(content) = std::fs::read_to_string(path) {
        let t = content.trim();
        if t.len() == 64 {
            if let Ok(bytes) = hex::decode(t) {
                if bytes.len() == 32 {
                    return Some(bytes);
                }
            }
        }
        if !t.is_empty() {
            return Some(derive_master(t.as_bytes()));
        }
    }
    let raw = random_32();
    let hex_s = hex::encode(&raw);
    let parent = path.parent()?.to_path_buf();
    if std::fs::create_dir_all(&parent).is_err() {
        return None;
    }
    let tmp = parent.join(format!(".secret.key.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, format!("{hex_s}\n")).is_err() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        // 并发启动另一实例可能已写好：回读
        if let Ok(content) = std::fs::read_to_string(path) {
            let t = content.trim();
            if t.len() == 64 {
                if let Ok(bytes) = hex::decode(t) {
                    if bytes.len() == 32 {
                        return Some(bytes);
                    }
                }
            }
        }
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Some(raw)
}

/// 解析当前实例的数据加密主密钥（32 字节）。
pub fn resolve_data_key(config: &AppConfig) -> Vec<u8> {
    let env_key = config.data_enc_key.trim();
    let cache_key = if !env_key.is_empty() {
        format!("env:{}", sha256_hex(env_key.as_bytes()))
    } else {
        format!("file:{}", config.data_dir.join("secret.key").display())
    };
    if let Some(k) = cache().lock().ok().and_then(|m| m.get(&cache_key).cloned()) {
        return k;
    }
    let key = if !env_key.is_empty() {
        derive_master(env_key.as_bytes())
    } else {
        let path = config.data_dir.join("secret.key");
        match load_or_create_file_key(&path) {
            Some(k) => {
                tracing::warn!(
                    target: "ruoyi::security",
                    "RUOYI_DATA_KEY 未配置，已使用数据目录密钥文件 {} 加密库内凭据；无状态/多实例部署请固化 RUOYI_DATA_KEY 环境变量",
                    path.display()
                );
                k
            }
            None => {
                tracing::error!(
                    target: "ruoyi::security",
                    "无法持久化 DATA_DIR/secret.key 且未配置 RUOYI_DATA_KEY，退回进程内临时密钥（重启后新密文将无法解密）"
                );
                random_32()
            }
        }
    };
    if let Ok(mut m) = cache().lock() {
        m.insert(cache_key, key.clone());
    }
    key
}

/// 用独立数据密钥加密凭据为 `v1:` 认证信封格式。
pub fn seal_data(config: &AppConfig, plaintext: &str) -> String {
    seal_secret_v1(&resolve_data_key(config), plaintext)
}

/// 解密凭据；返回 `(明文, 是否需要重写迁移为 v1)`。
/// 解密失败（密钥错、被篡改、格式损坏）返回 `Err`，绝不返回空串冒充成功。
pub fn open_data_ex(config: &AppConfig, sealed: &str) -> Result<(String, bool), String> {
    let s = sealed.trim();
    if s.is_empty() {
        return Ok((String::new(), false));
    }
    if let Some(_rest) = s.strip_prefix("v1:") {
        return open_secret_v1(&resolve_data_key(config), s)
            .map(|pt| (pt, false))
            .ok_or_else(|| {
                "[secret_decrypt_failed] 凭据密文认证失败（RUOYI_DATA_KEY 不匹配或密文被篡改）"
                    .to_string()
            });
    }
    if crate::secret::is_encrypted(s) {
        let plain = crate::secret::decrypt(config, s);
        if plain.is_empty() {
            return Err("[secret_decrypt_failed] enc:v1 凭据密文无法解密（密钥不匹配）".into());
        }
        return Ok((plain, true));
    }
    // 旧格式 base64(nonce||ct)：依次尝试当前 jwt_secret 与历史默认 jwt_secret
    for key in [config.jwt_secret.as_bytes(), DEFAULT_JWT_SECRET.as_bytes()] {
        if let Some(pt) = open_secret(key, s) {
            return Ok((pt, true));
        }
    }
    // 兼容历史未加密明文直接入库的行：只有「不像合法密文」时才按明文返回；
    // 看起来像 base64 密文（解码后 >= 32 字节）却解不开时显式报错，绝不把密文当密码。
    let looks_ciphertext = base64::engine::general_purpose::STANDARD
        .decode(s.as_bytes())
        .map(|b| b.len() >= 32 && s.len() % 4 == 0)
        .unwrap_or(false);
    if looks_ciphertext {
        return Err(
            "[secret_decrypt_failed] 凭据密文无法解密（jwt_secret 不匹配或密文损坏）".into(),
        );
    }
    Ok((s.to_string(), true))
}

/// 解密凭据，仅返回明文或显式错误。
pub fn open_data(config: &AppConfig, sealed: &str) -> Result<String, String> {
    open_data_ex(config, sealed).map(|(p, _)| p)
}

/// 解密指定凭据行；若仍是旧格式，则用 CAS 原子重加密为 `v1:` 写回（失败不影响读取、保留原值）。
pub fn open_row_secret(
    config: &AppConfig,
    db: &ruoyi_store::Db,
    table: &str,
    pk_col: &str,
    row_id: i64,
    sealed: &str,
) -> Result<String, String> {
    let (plain, need_migrate) = open_data_ex(config, sealed)?;
    if need_migrate && row_id > 0 && !sealed.is_empty() {
        let table_ok = matches!(table, "biz_credential" | "biz_egress_ssh");
        let col = if table == "biz_egress_ssh" {
            "secret"
        } else {
            "secret"
        };
        if table_ok && matches!(pk_col, "credential_id" | "egress_id") {
            let new_sealed = seal_data(config, &plain);
            let sql = format!("UPDATE {table} SET {col} = ? WHERE {pk_col} = ? AND {col} = ?");
            if let Err(e) = db.execute(&sql, &[json!(new_sealed), json!(row_id), json!(sealed)]) {
                tracing::warn!("凭据密文迁移写回失败（保留原值）: {e}");
            }
        }
    }
    Ok(plain)
}

/// 启动后台批量迁移：把库内非 `v1:` 凭据升级为认证信封格式（逐行 CAS，失败保留原值）。
pub fn spawn_startup_migration(state: AppState) {
    if state.config.jwt_secret == DEFAULT_JWT_SECRET {
        tracing::warn!(
            target: "ruoyi::security",
            "JWT_SECRET 仍为公开默认值（仅签名会话且受 sys_session 服务端会话表约束）；建议配置 RUOYI_JWT_SECRET"
        );
    }
    tokio::spawn(async move {
        let mut total = 0u64;
        for (table, pk) in [
            ("biz_credential", "credential_id"),
            ("biz_egress_ssh", "egress_id"),
        ] {
            let sql = format!(
                "SELECT {pk} AS id, secret FROM {table} WHERE secret <> '' AND secret NOT LIKE 'v1:%' ORDER BY {pk} LIMIT 2000"
            );
            let rows = state.db.query_json(&sql, &[]).unwrap_or_default();
            for r in rows {
                let id = r["id"].as_i64().unwrap_or(0);
                let sealed = r["secret"].as_str().unwrap_or("");
                if let Ok((plain, true)) = open_data_ex(&state.config, sealed) {
                    let new_sealed = seal_data(&state.config, &plain);
                    if state
                        .db
                        .execute(
                            &format!("UPDATE {table} SET secret = ? WHERE {pk} = ? AND secret = ?"),
                            &[json!(new_sealed), json!(id), json!(sealed)],
                        )
                        .unwrap_or(0)
                        > 0
                    {
                        total += 1;
                    }
                }
            }
        }
        if total > 0 {
            tracing::info!("已将 {total} 条旧格式凭据升级为 v1: 认证加密信封格式");
            crate::engine::record_activity(
                &state,
                0,
                "secret_migrated",
                "system",
                &format!("已将 {total} 条历史凭据密文自动迁移为 v1 认证加密格式"),
                json!({ "migrated": total }),
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datakey_env_roundtrip_and_wrong_key_error() {
        let c1 = AppConfig {
            data_enc_key: "env-key-aaa".into(),
            ..Default::default()
        };
        let s = seal_data(&c1, "top-secret-pw");
        assert!(s.starts_with("v1:"));
        assert_eq!(open_data(&c1, &s).as_deref(), Ok("top-secret-pw"));

        let c2 = AppConfig {
            data_enc_key: "env-key-bbb".into(),
            ..c1.clone()
        };
        assert!(
            open_data(&c2, &s).is_err(),
            "wrong data key must fail, not empty string"
        );
    }

    #[test]
    fn legacy_jwt_sealed_migrates_and_plain_fallback_safe() {
        let cfg = AppConfig {
            data_enc_key: "env-key-migrate".into(),
            ..Default::default()
        };
        let legacy = ruoyi_core::crypto::seal_secret(cfg.jwt_secret.as_bytes(), "old-pw");
        let (plain, need) = open_data_ex(&cfg, &legacy).unwrap();
        assert_eq!(plain, "old-pw");
        assert!(need);

        // 随机 32 字节 base64 数据解不开必须报错，不能当明文密码用
        let fake_ct = base64::engine::general_purpose::STANDARD.encode([7u8; 48]);
        assert!(open_data(&cfg, &fake_ct).is_err());
        // 普通明文兼容
        assert_eq!(
            open_data(&cfg, "plain-text-pw").as_deref(),
            Ok("plain-text-pw")
        );
    }
}
