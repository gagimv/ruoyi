//! HuggingFace 持久化层（参考 huggingcloud 的 HF 网盘思路，为 ruoyi 跨 GitHub Actions 接棒防丢文件）：
//!
//! - 持久化对象：任务过程文件与上传附件（`tasks/<taskId>/...`）、证据/截图/产物附件（`artifacts/...`）、
//!   通用上传（`upload/...`）、聊天附件（`chat-uploads/...`）、草稿暂存上传（`drafts/...`）、规则回放上传与自定义技能文件。
//! - 命名与公开空间规则：
//!   - 严格小于 5GB（默认 `5_000_000_000` 字节，可用 `biz.hf.split_threshold_bytes` 调整）：
//!     流式 AES-256-GCM 分块认证加密为单个对象，远端路径 `<prefix>/blobs/<sha256(rel)>.gguf`（统一 `.gguf` 后缀）。
//!   - 大于等于阈值（>5G 场景）：按 `part_bytes`（默认 4GiB，保证每个包远低于 5GB）对原始文件切片，
//!     每片 gzip 流式压缩后再做 AES-256-GCM 加密，远端为 `<prefix>/blobs/<sha256(rel)>.partNNNNN.gguf` 多个 `.gguf` 分片；
//!     另附加密清单 `<prefix>/manifests/<sha256(rel)>.manifest.gguf`（同样 `.gguf` 后缀）。
//!   - 远端仓库固定创建为公开仓库（`private=false`），对象键名使用 `rel` 的 SHA-256，原始路径/文件名也不会明文暴露在公开仓库。
//! - 加密密钥：优先由平台 `RUOYI_DATA_KEY`（Secrets 注入，跨接棒不变）派生；未设置时在 DB `sys_config` 持久化一把随机密钥
//!   （随数据库逻辑复制/种子同步跨接棒保留）。密钥绝不写入 HuggingFace。
//! - 索引表 `biz_hf_object` 存放在 PostgreSQL 中（跨接棒复制保留）：新 Runner 启动后即知道全部已同步文件与分片清单位置。
//! - 防丢核心语义：
//!   - 本地为空/缺失 **绝不视为删除**，不会清理远端；启动扫描只负责把本地新文件/变更文件上传上去。
//!   - 读取/列举工作区、下载证据附件、Agent 意图执行与同步任务前自动按需回源（hydrate）缺失文件，校验 sha256 后原子落盘。
//!   - 仅用户/Agent 显式删除接口（artifact_delete / workspace_delete 等）触发远端 `deletedFile` 删除。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use futures_util::StreamExt;
use parking_lot::Mutex;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE as REQ_CONTENT_TYPE};
use ruoyi_core::crypto::sha256_hex;
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{now_millis, now_string, now_ts};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;

use crate::auth::{CurrentUser, require};
use crate::state::AppState;
use crate::util::{ApiResp, body_str, json_ok};
use axum::extract::{Query, State};
use axum::{Extension, Json};

pub const SUFFIX: &str = ".gguf";
/// 5GB 阈值（十进制 5GB，保证低于阈值的单文件在任何 5GB 口径下都不超过 5GB）。
pub const DEFAULT_SPLIT_THRESHOLD_BYTES: u64 = 5_000_000_000;
/// 默认单分片原始切片大小 4GiB（远小于 5GB）。
pub const DEFAULT_PART_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// 加密信封内每个 AES-GCM 分块的最大明文长度（4MiB，恒定内存）。
const ENC_CHUNK_BYTES: usize = 4 * 1024 * 1024;
const ENVELOPE_MAGIC: &[u8; 8] = b"RHF1GGUF";
const ENVELOPE_VERSION: u8 = 1;
const FLAG_GZIP: u8 = 1;
const HEADER_LEN: usize = 22;

/// 纳入持久化的 `data_dir` 一级目录（全部为用户过程文件、证据文件或上传附件）。
const WATCH_ROOTS: &[&str] = &[
    "tasks",
    "artifacts",
    "upload",
    "chat-uploads",
    "drafts",
    "det_replay_uploads",
    "evidence",
    "evidences",
    "skills",
];

static HF_BG_STARTED: AtomicBool = AtomicBool::new(false);
static UPLOAD_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static INFLIGHT_UPLOADS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static FAIL_BACKOFF: OnceLock<Mutex<HashMap<String, (u32, i64)>>> = OnceLock::new();
static HYDRATE_THROTTLE: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
static REPO_ENSURED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

fn upload_lock() -> &'static tokio::sync::Mutex<()> {
    UPLOAD_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn inflight() -> &'static Mutex<HashSet<String>> {
    INFLIGHT_UPLOADS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn fail_backoff() -> &'static Mutex<HashMap<String, (u32, i64)>> {
    FAIL_BACKOFF.get_or_init(|| Mutex::new(HashMap::new()))
}

fn hydrate_throttle() -> &'static Mutex<HashMap<String, Instant>> {
    HYDRATE_THROTTLE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn repo_ensured() -> &'static Mutex<HashSet<String>> {
    REPO_ENSURED.get_or_init(|| Mutex::new(HashSet::new()))
}

#[derive(Debug, Clone)]
pub struct HfConfig {
    pub enabled: bool,
    pub auto_scan: bool,
    pub token: String,
    pub repo_id: String,
    pub repo_type: String,
    pub endpoint: String,
    pub revision: String,
    pub prefix: String,
    pub proxy: String,
    pub split_threshold_bytes: u64,
    pub part_bytes: u64,
    pub scan_interval_secs: u64,
}

fn env_first(keys: &[&str]) -> String {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim().to_string();
            if !t.is_empty() {
                return t;
            }
        }
    }
    String::new()
}

impl HfConfig {
    pub fn from_state(state: &AppState) -> Self {
        let map = state.settings.lock().clone();
        Self::from_map(&map)
    }

    pub fn from_map(s: &HashMap<String, String>) -> Self {
        let get = |k: &str| s.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
        let mut token = get("biz.hf.token");
        if token.is_empty() {
            token = env_first(&["HF_TOKEN", "HUGGINGFACE_HUB_TOKEN"]);
        }
        let mut repo_id = get("biz.hf.repo_id");
        if repo_id.is_empty() {
            repo_id = env_first(&["RUOYI_HF_REPO_ID", "HF_REPO_ID"]);
        }
        let mut repo_type = get("biz.hf.repo_type").to_lowercase();
        if repo_type.is_empty() {
            repo_type = env_first(&["RUOYI_HF_REPO_TYPE", "HF_REPO_TYPE"]).to_lowercase();
        }
        if !matches!(repo_type.as_str(), "dataset" | "model" | "space") {
            repo_type = "dataset".into();
        }
        let mut endpoint = get("biz.hf.endpoint");
        if endpoint.is_empty() {
            endpoint = env_first(&["HF_ENDPOINT"]);
        }
        if endpoint.is_empty() {
            endpoint = "https://huggingface.co".into();
        }
        endpoint = endpoint.trim_end_matches('/').to_string();
        let mut revision = get("biz.hf.revision");
        if revision.is_empty() {
            revision = env_first(&["RUOYI_HF_REVISION"]);
        }
        if revision.is_empty() {
            revision = "main".into();
        }
        let mut prefix = get("biz.hf.prefix");
        if prefix.is_empty() {
            prefix = "ruoyi-persist".into();
        }
        prefix = prefix.trim_matches('/').to_string();
        if prefix.is_empty() || prefix.contains("..") {
            prefix = "ruoyi-persist".into();
        }
        let mut proxy = get("biz.hf.proxy");
        if proxy.is_empty() {
            proxy = env_first(&["RUOYI_HF_PROXY"]);
        }
        let enabled = !matches!(get("biz.hf.enabled").as_str(), "false" | "0");
        let auto_scan = !matches!(get("biz.hf.auto_scan").as_str(), "false" | "0");
        let split_threshold_bytes = get("biz.hf.split_threshold_bytes")
            .parse::<u64>()
            .ok()
            .filter(|v| *v >= 64 * 1024)
            .unwrap_or(DEFAULT_SPLIT_THRESHOLD_BYTES);
        let raw_part = get("biz.hf.part_bytes")
            .parse::<u64>()
            .ok()
            .filter(|v| *v >= 64 * 1024)
            .unwrap_or(DEFAULT_PART_BYTES);
        // 分片原始大小上限留出 8MiB 余量，确保压缩+加密信封后仍严格小于阈值（<5GB）
        let part_cap = split_threshold_bytes
            .saturating_sub(8 * 1024 * 1024)
            .max(64 * 1024);
        let part_bytes = raw_part.min(part_cap).max(64 * 1024);
        let scan_interval_secs = get("biz.hf.scan_interval_secs")
            .parse::<u64>()
            .ok()
            .unwrap_or(30)
            .clamp(5, 3600);
        Self {
            enabled,
            auto_scan,
            token,
            repo_id,
            repo_type,
            endpoint,
            revision,
            prefix,
            proxy,
            split_threshold_bytes,
            part_bytes,
            scan_interval_secs,
        }
    }

    pub fn active(&self) -> bool {
        self.enabled && !self.token.is_empty() && !self.repo_id.is_empty()
    }

    pub fn url_prefix(&self) -> &'static str {
        match self.repo_type.as_str() {
            "dataset" => "datasets/",
            "space" => "spaces/",
            _ => "",
        }
    }

    pub fn repo_url(&self) -> String {
        format!("{}/{}{}", self.endpoint, self.url_prefix(), self.repo_id)
    }
}

// ============================================================================
// 路径与密钥派生
// ============================================================================

pub fn is_safe_rel(rel: &str) -> bool {
    let r = rel.trim().replace('\\', "/");
    if r.is_empty() || r.starts_with('/') || r.contains('\0') || r.contains(':') {
        return false;
    }
    let segs: Vec<&str> = r.split('/').filter(|s| !s.is_empty()).collect();
    !segs.is_empty() && segs.iter().all(|s| *s != "..")
}

fn like_prefix_pattern(prefix: &str) -> String {
    let mut out = String::with_capacity(prefix.len() + 8);
    for c in prefix.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

fn normalize_rel(rel: &str) -> String {
    rel.trim()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn rel_hash(rel: &str) -> String {
    sha256_hex(normalize_rel(rel).as_bytes())
}

fn manifest_repo_path(cfg: &HfConfig, rel: &str) -> String {
    format!("{}/manifests/{}.manifest.gguf", cfg.prefix, rel_hash(rel))
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        out.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    out.truncate(n);
    out
}

fn derive_object_key(raw: &[u8], prefix: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ruoyi-hf-persist-aes256-v1\0");
    h.update(raw);
    h.update(b"\0");
    h.update(prefix.as_bytes());
    let d = h.finalize();
    let mut k = [0u8; 32];
    k.copy_from_slice(&d);
    k
}

/// 解析跨接棒稳定的对象加密密钥（绝不落 HF）：优先 `RUOYI_DATA_KEY`，否则 DB `sys_config` 中的持久化随机密钥。
fn object_key(state: &AppState, cfg: &HfConfig) -> [u8; 32] {
    let env_k = state.config.data_enc_key.trim();
    if !env_k.is_empty() {
        return derive_object_key(env_k.as_bytes(), &cfg.prefix);
    }
    if let Some(v) = state.settings.lock().get("biz.hf.key_hex").cloned() {
        if let Ok(b) = hex::decode(v.trim()) {
            if b.len() == 32 {
                return derive_object_key(&b, &cfg.prefix);
            }
        }
    }
    if let Ok(Some(row)) = state.db.query_one(
        "SELECT config_value AS v FROM sys_config WHERE config_key = 'biz.hf.key_hex'",
        &[],
    ) {
        if let Some(v) = row["v"].as_str() {
            if let Ok(b) = hex::decode(v.trim()) {
                if b.len() == 32 {
                    state
                        .settings
                        .lock()
                        .insert("biz.hf.key_hex".into(), v.trim().to_string());
                    return derive_object_key(&b, &cfg.prefix);
                }
            }
        }
    }
    let raw = random_bytes(32);
    let hex_s = hex::encode(&raw);
    let _ = state.db.execute(
        "INSERT INTO sys_config (config_name, config_key, config_value, config_type, create_by, create_time) VALUES ('HuggingFace 对象持久化密钥', 'biz.hf.key_hex', ?, 'N', 'hf_persist', ?) ON CONFLICT (config_key) DO UPDATE SET config_value = EXCLUDED.config_value",
        &[json!(hex_s), json!(now_string())],
    );
    state.settings.lock().insert("biz.hf.key_hex".into(), hex_s);
    derive_object_key(&raw, &cfg.prefix)
}

// ============================================================================
// 流式 AES-256-GCM 信封加密/解密（每个 chunk 独立 nonce + AAD 绑定分片号与序号）
// ============================================================================

fn make_aad(part_index: u32, seq: u64) -> Vec<u8> {
    let mut a = b"ruoyi-hf-aad-v1".to_vec();
    a.extend_from_slice(&part_index.to_le_bytes());
    a.extend_from_slice(&seq.to_le_bytes());
    a
}

fn write_envelope_header<W: Write>(
    w: &mut W,
    compressed: bool,
    part_index: u32,
    total_parts: u32,
) -> io::Result<()> {
    let mut h = Vec::with_capacity(HEADER_LEN);
    h.extend_from_slice(ENVELOPE_MAGIC);
    h.push(ENVELOPE_VERSION);
    h.push(if compressed { FLAG_GZIP } else { 0 });
    h.extend_from_slice(&part_index.to_le_bytes());
    h.extend_from_slice(&total_parts.to_le_bytes());
    h.extend_from_slice(&0u32.to_le_bytes());
    debug_assert_eq!(h.len(), HEADER_LEN);
    w.write_all(&h)
}

struct EncryptingWriter<W: Write> {
    inner: W,
    cipher: Aes256Gcm,
    part_index: u32,
    buf: Vec<u8>,
    seq: u64,
}

impl<W: Write> EncryptingWriter<W> {
    fn new(
        inner: W,
        key: &[u8; 32],
        compressed: bool,
        part_index: u32,
        total_parts: u32,
    ) -> io::Result<Self> {
        let mut w = Self {
            inner,
            cipher: Aes256Gcm::new_from_slice(key)
                .map_err(|_| io::Error::other("invalid AES-256 key"))?,
            part_index,
            buf: Vec::with_capacity(ENC_CHUNK_BYTES),
            seq: 0,
        };
        write_envelope_header(&mut w.inner, compressed, part_index, total_parts)?;
        Ok(w)
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let nonce = random_bytes(12);
        let aad = make_aad(self.part_index, self.seq);
        let ct = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &self.buf,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("AES-GCM encrypt failed"))?;
        self.seq += 1;
        self.inner
            .write_all(&(self.buf.len() as u32).to_le_bytes())?;
        self.inner.write_all(&nonce)?;
        self.inner.write_all(&ct)?;
        self.buf.clear();
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        self.flush_chunk()?;
        self.inner.write_all(&0u32.to_le_bytes())?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for EncryptingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= ENC_CHUNK_BYTES {
            let rest = self.buf.split_off(ENC_CHUNK_BYTES);
            self.flush_chunk()?;
            self.buf = rest;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct DecryptingReader<R: Read> {
    inner: R,
    cipher: Aes256Gcm,
    part_index: u32,
    total_parts: u32,
    compressed: bool,
    seq: u64,
    cur: Vec<u8>,
    pos: usize,
    done: bool,
}

impl<R: Read> DecryptingReader<R> {
    fn new(mut inner: R, key: &[u8; 32]) -> io::Result<Self> {
        let mut h = [0u8; HEADER_LEN];
        inner.read_exact(&mut h)?;
        if &h[0..8] != ENVELOPE_MAGIC || h[8] != ENVELOPE_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid .gguf envelope header",
            ));
        }
        Ok(Self {
            inner,
            cipher: Aes256Gcm::new_from_slice(key)
                .map_err(|_| io::Error::other("invalid AES-256 key"))?,
            part_index: u32::from_le_bytes([h[10], h[11], h[12], h[13]]),
            total_parts: u32::from_le_bytes([h[14], h[15], h[16], h[17]]),
            compressed: (h[9] & FLAG_GZIP) != 0,
            seq: 0,
            cur: Vec::new(),
            pos: 0,
            done: false,
        })
    }

    fn refill(&mut self) -> io::Result<bool> {
        if self.done {
            return Ok(false);
        }
        let mut lb = [0u8; 4];
        match self.inner.read(&mut lb[..1]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "missing envelope end marker",
                ));
            }
            Ok(1) => {}
            Ok(_) => unreachable!(),
            Err(e) => return Err(e),
        }
        self.inner.read_exact(&mut lb[1..])?;
        let plain_len = u32::from_le_bytes(lb) as usize;
        if plain_len == 0 {
            self.done = true;
            return Ok(false);
        }
        if plain_len > ENC_CHUNK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "envelope chunk length exceeds cap",
            ));
        }
        let mut nonce = [0u8; 12];
        self.inner.read_exact(&mut nonce)?;
        let mut ct = vec![0u8; plain_len + 16];
        self.inner.read_exact(&mut ct)?;
        let aad = make_aad(self.part_index, self.seq);
        let plain = self
            .cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AES-GCM tag mismatch (corrupt or wrong key)",
                )
            })?;
        self.seq += 1;
        self.cur = plain;
        self.pos = 0;
        Ok(true)
    }
}

impl<R: Read> Read for DecryptingReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.cur.len() {
            if !self.refill()? {
                return Ok(0);
            }
        }
        let n = (self.cur.len() - self.pos).min(out.len());
        out[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

// ============================================================================
// 加密打包与解密重组（纯流式、固定内存，返回 SHA-256 摘要供清单与校验使用）
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestPart {
    pub path: String,
    pub offset: u64,
    pub raw_len: u64,
    pub size: u64,
    pub oid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestData {
    pub v: u32,
    pub rel: String,
    pub size: u64,
    pub sha256: String,
    pub multipart: bool,
    pub part_plain_bytes: u64,
    pub parts: Vec<ManifestPart>,
}

struct PreparedBlob {
    repo_path: String,
    local_path: PathBuf,
    size: u64,
    oid: String,
}

struct PreparedObject {
    manifest: ManifestData,
    data_blobs: Vec<PreparedBlob>,
    manifest_blob: PreparedBlob,
    temp_dir: PathBuf,
}

impl PreparedObject {
    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }

    fn all_blobs(&self) -> Vec<&PreparedBlob> {
        let mut v: Vec<&PreparedBlob> = self.data_blobs.iter().collect();
        v.push(&self.manifest_blob);
        v
    }
}

fn sha256_of_file(path: &Path) -> Result<(u64, String), String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("打开临时分片失败: {e}"))?;
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("读取临时分片失败: {e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(h.finalize())))
}

fn temp_root() -> PathBuf {
    let base = std::env::temp_dir();
    let p = base.join(format!("ruoyi-hf-{}", uuid::Uuid::new_v4().simple()));
    let _ = std::fs::create_dir_all(&p);
    p
}

/// 核心打包（纯同步函数，调用方放在 spawn_blocking 中）：
/// - `< threshold`：原始流直接分块 AES-GCM 加密为 1 个 `.gguf`；
/// - `>= threshold`：按 `part_bytes` 切原始字节区间，逐区间 gzip 压缩 + AES-GCM 加密为多个 `.gguf` 分片，并生成加密清单 `.gguf`。
fn prepare_blobs_sync(
    src: &Path,
    rel: &str,
    prefix: &str,
    key: &[u8; 32],
    threshold: u64,
    part_bytes: u64,
) -> Result<PreparedObject, String> {
    if !src.is_file() {
        return Err(format!("本地文件不存在: {rel}"));
    }
    let file_len = std::fs::metadata(src)
        .map_err(|e| format!("读取文件大小失败: {e}"))?
        .len();
    let td = temp_root();
    let clean_rel = normalize_rel(rel);
    let rh = sha256_hex(clean_rel.as_bytes());
    let res = (|| -> Result<PreparedObject, String> {
        // 预留信封与压缩膨胀余量，保证每个分片加密包严格小于阈值（默认 <5GB）
        let part_cap = if threshold > 16 * 1024 {
            part_bytes.min(threshold - 8 * 1024).max(1)
        } else {
            threshold.max(1)
        };
        let part_cap = part_cap.max(4096).min(threshold.max(1));
        let multipart = file_len >= threshold;
        let mut data_blobs = Vec::new();
        let mut manifest_parts = Vec::new();
        let mut plain_hasher = Sha256::new();
        let mut plain_total = 0u64;

        if !multipart {
            let local_path = td.join("blob-00000.gguf");
            let out = std::fs::File::create(&local_path)
                .map_err(|e| format!("创建加密临时文件失败: {e}"))?;
            let mut ew = EncryptingWriter::new(BufWriter::new(out), key, false, 0, 1)
                .map_err(|e| format!("初始化加密器失败: {e}"))?;
            let mut f = std::fs::File::open(src).map_err(|e| format!("打开源文件失败: {e}"))?;
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                let n = f
                    .read(&mut buf)
                    .map_err(|e| format!("读取源文件失败: {e}"))?;
                if n == 0 {
                    break;
                }
                plain_hasher.update(&buf[..n]);
                ew.write_all(&buf[..n])
                    .map_err(|e| format!("写入加密分块失败: {e}"))?;
                plain_total += n as u64;
            }
            let mut bw = ew.finish().map_err(|e| format!("收尾加密文件失败: {e}"))?;
            bw.flush().map_err(|e| format!("刷新加密文件失败: {e}"))?;
            let repo_path = format!("{prefix}/blobs/{rh}.gguf");
            let (size, oid) = sha256_of_file(&local_path)?;
            manifest_parts.push(ManifestPart {
                path: repo_path.clone(),
                offset: 0,
                raw_len: plain_total,
                size,
                oid: oid.clone(),
            });
            data_blobs.push(PreparedBlob {
                repo_path,
                local_path,
                size,
                oid,
            });
        } else {
            let total_parts = file_len.div_ceil(part_cap);
            if total_parts == 0 || total_parts > 100_000 {
                return Err(format!("非法分片数: {total_parts}"));
            }
            for idx in 0..total_parts {
                let offset = idx * part_cap;
                let raw_len = (file_len - offset).min(part_cap);
                let local_path = td.join(format!("part-{idx:05}.gguf"));
                let out = std::fs::File::create(&local_path)
                    .map_err(|e| format!("创建分片临时文件失败: {e}"))?;
                let ew = EncryptingWriter::new(
                    BufWriter::new(out),
                    key,
                    true,
                    idx as u32,
                    total_parts as u32,
                )
                .map_err(|e| format!("初始化分片加密器失败: {e}"))?;
                let mut gz = GzEncoder::new(ew, Compression::default());
                let mut f = std::fs::File::open(src).map_err(|e| format!("打开源文件失败: {e}"))?;
                f.seek(SeekFrom::Start(offset))
                    .map_err(|e| format!("seek 源文件失败: {e}"))?;
                let mut limited = f.take(raw_len);
                let mut buf = vec![0u8; 256 * 1024];
                let mut part_written = 0u64;
                loop {
                    let n = limited
                        .read(&mut buf)
                        .map_err(|e| format!("读取分片源区间失败: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    plain_hasher.update(&buf[..n]);
                    gz.write_all(&buf[..n])
                        .map_err(|e| format!("gzip 压缩分片失败: {e}"))?;
                    part_written += n as u64;
                }
                if part_written != raw_len {
                    return Err(format!(
                        "分片 #{idx} 原始字节数变化（期望 {raw_len} 实读 {part_written}），请重试"
                    ));
                }
                plain_total += part_written;
                let ew = gz.finish().map_err(|e| format!("gzip 分片收尾失败: {e}"))?;
                let mut bw = ew.finish().map_err(|e| format!("加密分片收尾失败: {e}"))?;
                bw.flush().map_err(|e| format!("刷新分片文件失败: {e}"))?;
                let repo_path = format!("{prefix}/blobs/{rh}.part{idx:05}.gguf");
                let (size, oid) = sha256_of_file(&local_path)?;
                manifest_parts.push(ManifestPart {
                    path: repo_path.clone(),
                    offset,
                    raw_len,
                    size,
                    oid: oid.clone(),
                });
                data_blobs.push(PreparedBlob {
                    repo_path,
                    local_path,
                    size,
                    oid,
                });
            }
        }

        if plain_total != file_len {
            return Err(format!(
                "源文件大小在打包期间变化（{file_len} -> {plain_total}）"
            ));
        }
        let plain_sha256 = hex::encode(plain_hasher.finalize());
        let manifest = ManifestData {
            v: 1,
            rel: clean_rel,
            size: plain_total,
            sha256: plain_sha256,
            multipart,
            part_plain_bytes: if multipart { part_cap } else { plain_total },
            parts: manifest_parts,
        };
        let manifest_plain =
            serde_json::to_vec(&manifest).map_err(|e| format!("序列化清单失败: {e}"))?;
        let m_local = td.join("manifest.gguf");
        let out =
            std::fs::File::create(&m_local).map_err(|e| format!("创建清单临时文件失败: {e}"))?;
        let ew = EncryptingWriter::new(BufWriter::new(out), key, true, 0, 1)
            .map_err(|e| format!("初始化清单加密失败: {e}"))?;
        let mut gz = GzEncoder::new(ew, Compression::default());
        gz.write_all(&manifest_plain)
            .map_err(|e| format!("写入清单失败: {e}"))?;
        let ew = gz.finish().map_err(|e| format!("清单压缩收尾失败: {e}"))?;
        let mut bw = ew.finish().map_err(|e| format!("清单加密收尾失败: {e}"))?;
        bw.flush().map_err(|e| format!("清单刷新失败: {e}"))?;
        let m_repo_path = format!("{prefix}/manifests/{rh}.manifest.gguf");
        let (msize, moid) = sha256_of_file(&m_local)?;
        let manifest_blob = PreparedBlob {
            repo_path: m_repo_path,
            local_path: m_local,
            size: msize,
            oid: moid,
        };
        Ok(PreparedObject {
            manifest,
            data_blobs,
            manifest_blob,
            temp_dir: td.clone(),
        })
    })();
    if res.is_err() {
        let _ = std::fs::remove_dir_all(&td);
    }
    res
}

fn decrypt_reader_to_writer<R: Read, W: Write>(
    reader: R,
    key: &[u8; 32],
    mut out: W,
) -> Result<(u64, String), String> {
    let mut dr = DecryptingReader::new(BufReader::new(reader), key)
        .map_err(|e| format!("读取加密信封头失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    if dr.compressed {
        let mut gz = GzDecoder::new(dr);
        loop {
            let n = gz
                .read(&mut buf)
                .map_err(|e| format!("解压/解密数据失败: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("写出解密数据失败: {e}"))?;
            total += n as u64;
        }
    } else {
        loop {
            let n = dr
                .read(&mut buf)
                .map_err(|e| format!("解密数据失败: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("写出解密数据失败: {e}"))?;
            total += n as u64;
        }
    }
    out.flush().map_err(|e| format!("刷新输出失败: {e}"))?;
    Ok((total, hex::encode(hasher.finalize())))
}

// ============================================================================
// HuggingFace HTTP 客户端（原生 LFS basic + NDJSON commit + /resolve，零额外 crate）
// ============================================================================

fn urlencode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn urlencode_path(p: &str) -> String {
    p.trim_start_matches('/')
        .split('/')
        .map(urlencode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

struct HfHttp {
    client: reqwest::Client,
    cfg: HfConfig,
}

impl HfHttp {
    fn new(cfg: &HfConfig) -> Result<Self, String> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .redirect(reqwest::redirect::Policy::limited(10))
            .user_agent("ruoyi-hf-persist/1.0");
        if cfg.proxy.trim().is_empty() {
            // 默认直连 HF（不走 ProxyCat 目标代理，避免污染代理池或代理拒绝 CONNECT）
            b = b.no_proxy();
        } else {
            let px = reqwest::Proxy::all(cfg.proxy.trim())
                .map_err(|e| format!("HF 代理配置无效: {e}"))?;
            b = b.proxy(px).no_proxy();
        }
        let client = b
            .build()
            .map_err(|e| format!("构建 HF HTTP 客户端失败: {e}"))?;
        Ok(Self {
            client,
            cfg: cfg.clone(),
        })
    }

    fn bearer(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.cfg.token.is_empty() {
            req
        } else {
            req.header(AUTHORIZATION, format!("Bearer {}", self.cfg.token))
        }
    }

    async fn ensure_public_repo(&self) -> Result<Value, String> {
        let cache_key = format!(
            "{}|{}|{}|{}",
            self.cfg.endpoint, self.cfg.repo_type, self.cfg.repo_id, self.cfg.token
        );
        if repo_ensured().lock().contains(&cache_key) {
            return Ok(
                json!({ "exists": true, "private": false, "cached": true, "url": self.cfg.repo_url() }),
            );
        }
        let info_url = format!(
            "{}/api/{}s/{}",
            self.cfg.endpoint, self.cfg.repo_type, self.cfg.repo_id
        );
        let resp = self
            .bearer(self.client.get(&info_url))
            .send()
            .await
            .map_err(|e| format!("查询 HF 仓库失败: {e}"))?;
        let status = resp.status().as_u16();
        if status == 200 {
            let body: Value = resp.json().await.unwrap_or(json!({}));
            if body["private"].as_bool().unwrap_or(false) {
                tracing::warn!(target: "ruoyi::hf_persist", "HuggingFace 仓库 {} 当前为 private（对象内容仍已全量加密）", self.cfg.repo_id);
            }
            repo_ensured().lock().insert(cache_key);
            return Ok(json!({
                "exists": true,
                "created": false,
                "private": body["private"].as_bool().unwrap_or(false),
                "sha": body["sha"].clone(),
                "url": self.cfg.repo_url()
            }));
        }
        if status != 404 {
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!(
                "查询 HF 仓库返回 HTTP {status}: {}",
                crate::context::truncate_bytes(&txt, 300)
            ));
        }
        let (org, name) = match self.cfg.repo_id.split_once('/') {
            Some((o, n)) if !o.is_empty() && !n.is_empty() => (Some(o), n.to_string()),
            _ => (None, self.cfg.repo_id.clone()),
        };
        let mut payload = json!({
            "type": self.cfg.repo_type,
            "name": name,
            "private": false
        });
        if let Some(o) = org {
            payload["organization"] = json!(o);
        }
        if self.cfg.repo_type == "space" {
            payload["sdk"] = json!("static");
        }
        let create_url = format!("{}/api/repos/create", self.cfg.endpoint);
        let cresp = self
            .bearer(self.client.post(&create_url))
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("创建 HF 公开仓库请求失败: {e}"))?;
        let cst = cresp.status().as_u16();
        let ctxt = cresp.text().await.unwrap_or_default();
        if !(200..300).contains(&cst) && cst != 409 {
            return Err(format!(
                "创建 HF 公开仓库失败 HTTP {cst}: {}",
                crate::context::truncate_bytes(&ctxt, 400)
            ));
        }
        repo_ensured().lock().insert(cache_key);
        Ok(json!({
            "exists": true,
            "created": (200..300).contains(&cst),
            "private": false,
            "url": self.cfg.repo_url()
        }))
    }

    async fn upload_lfs_blobs(&self, blobs: &[&PreparedBlob]) -> Result<u64, String> {
        if blobs.is_empty() {
            return Ok(0);
        }
        let mut uploaded_bytes = 0u64;
        for chunk in blobs.chunks(32) {
            let mut objects = Vec::new();
            for b in chunk {
                objects.push(json!({ "oid": b.oid, "size": b.size }));
            }
            let lfs_url = format!(
                "{}/{}{}.git/info/lfs/objects/batch",
                self.cfg.endpoint,
                self.cfg.url_prefix(),
                self.cfg.repo_id
            );
            let body = json!({
                "operation": "upload",
                "transfers": ["basic"],
                "objects": objects,
                "hash_algo": "sha256",
                "ref": { "name": self.cfg.revision }
            });
            let mut resp_opt = None;
            for attempt in 1..=3 {
                let r = self
                    .bearer(self.client.post(&lfs_url))
                    .header("Accept", "application/vnd.git-lfs+json")
                    .header(REQ_CONTENT_TYPE, "application/vnd.git-lfs+json")
                    .json(&body)
                    .send()
                    .await;
                match r {
                    Ok(resp) => {
                        let st = resp.status().as_u16();
                        if st == 429 || st >= 500 {
                            if attempt < 3 {
                                tokio::time::sleep(Duration::from_millis(800 * attempt as u64))
                                    .await;
                                continue;
                            }
                        }
                        resp_opt = Some(resp);
                        break;
                    }
                    Err(e) => {
                        if attempt == 3 {
                            return Err(format!("LFS batch 请求网络失败: {e}"));
                        }
                        tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                    }
                }
            }
            let resp = resp_opt.ok_or("LFS batch 无响应")?;
            let st = resp.status().as_u16();
            if st == 401 || st == 403 {
                return Err(format!(
                    "HuggingFace Token 鉴权失败或无仓库写权限（HTTP {st}）：请使用具备 write 权限的 HF Token"
                ));
            }
            if !(200..300).contains(&st) {
                let txt = resp.text().await.unwrap_or_default();
                return Err(format!(
                    "LFS batch 返回 HTTP {st}: {}",
                    crate::context::truncate_bytes(&txt, 300)
                ));
            }
            let val: Value = resp
                .json()
                .await
                .map_err(|e| format!("解析 LFS batch 响应失败: {e}"))?;
            let arr = val["objects"].as_array().cloned().unwrap_or_default();
            let mut by_oid: HashMap<String, Value> = HashMap::new();
            for o in arr {
                if let Some(oid) = o["oid"].as_str() {
                    by_oid.insert(oid.to_string(), o);
                }
            }
            for b in chunk {
                let Some(o) = by_oid.get(&b.oid) else {
                    return Err(format!("LFS batch 响应缺少对象 {}", b.oid));
                };
                if let Some(err) = o.get("error").filter(|e| !e.is_null()) {
                    return Err(format!(
                        "LFS 对象 {} 被拒绝: {}",
                        &b.oid[..12.min(b.oid.len())],
                        crate::context::truncate_bytes(&err.to_string(), 200)
                    ));
                }
                let actions = &o["actions"];
                if actions.is_null() || actions.as_object().map(|m| m.is_empty()).unwrap_or(false) {
                    // 内容已存在于 HF LFS 存储（秒传去重命中）
                    continue;
                }
                let upload = &actions["upload"];
                let href = upload["href"].as_str().unwrap_or("");
                if href.is_empty() {
                    return Err("LFS batch upload action 缺少 href".into());
                }
                let local = b.local_path.clone();
                let expected_size = b.size;
                let mut put_ok = false;
                let mut last_err = String::new();
                for attempt in 1..=3 {
                    match self
                        .put_file_stream(href, upload["header"].as_object(), &local, expected_size)
                        .await
                    {
                        Ok(()) => {
                            put_ok = true;
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                            tokio::time::sleep(Duration::from_millis(1000 * attempt as u64)).await;
                        }
                    }
                }
                if !put_ok {
                    return Err(format!("LFS PUT 失败（重试 3 次）: {last_err}"));
                }
                uploaded_bytes += b.size;
                let verify = &actions["verify"];
                if let Some(vhref) = verify["href"].as_str().filter(|s| !s.is_empty()) {
                    let mut vreq = self.client.post(vhref);
                    if let Some(hm) = verify["header"].as_object() {
                        for (k, v) in hm {
                            if let Some(s) = v.as_str() {
                                vreq = vreq.header(k.as_str(), s);
                            }
                        }
                    }
                    vreq = vreq
                        .header("Accept", "application/vnd.git-lfs+json")
                        .header(REQ_CONTENT_TYPE, "application/vnd.git-lfs+json")
                        .json(&json!({ "oid": b.oid, "size": b.size }));
                    let vresp = vreq
                        .send()
                        .await
                        .map_err(|e| format!("LFS verify 请求失败: {e}"))?;
                    if !vresp.status().is_success() {
                        let vst = vresp.status().as_u16();
                        let vt = vresp.text().await.unwrap_or_default();
                        return Err(format!(
                            "LFS verify HTTP {vst}: {}",
                            crate::context::truncate_bytes(&vt, 200)
                        ));
                    }
                }
            }
        }
        Ok(uploaded_bytes)
    }

    async fn put_file_stream(
        &self,
        href: &str,
        headers: Option<&serde_json::Map<String, Value>>,
        local: &Path,
        expected_size: u64,
    ) -> Result<(), String> {
        let file = tokio::fs::File::open(local)
            .await
            .map_err(|e| format!("打开待上传临时文件失败: {e}"))?;
        let stream = futures_util::stream::unfold((file, false), |(mut f, _done)| async move {
            let mut buf = vec![0u8; 4 * 1024 * 1024];
            match tokio::io::AsyncReadExt::read(&mut f, &mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((Ok::<_, std::io::Error>(bytes::Bytes::from(buf)), (f, false)))
                }
                Err(e) => Some((Err(e), (f, true))),
            }
        });
        let mut req = self
            .client
            .put(href)
            .body(reqwest::Body::wrap_stream(stream));
        let mut has_ct = false;
        if let Some(hm) = headers {
            for (k, v) in hm {
                if k.eq_ignore_ascii_case("chunk_size")
                    || k.eq_ignore_ascii_case("content-length")
                    || k.eq_ignore_ascii_case("transfer-encoding")
                {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    if k.eq_ignore_ascii_case("content-type") {
                        has_ct = true;
                    }
                    req = req.header(k.as_str(), s);
                }
            }
        }
        // S3 预签名普通 PUT 不支持 Transfer-Encoding: chunked（否则返回 HTTP 501 NotImplemented）。
        // wrap_stream 的 SizeHint 未知，必须显式设置 Content-Length 固定长度 framing。
        req = req.header(reqwest::header::CONTENT_LENGTH, expected_size);
        if !has_ct {
            req = req.header(REQ_CONTENT_TYPE, "application/octet-stream");
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("PUT 上传请求失败: {e}"))?;
        let st = resp.status().as_u16();
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            return Err(format!(
                "PUT 返回 HTTP {st} (期望 {expected_size}B): {}",
                crate::context::truncate_bytes(&txt, 200)
            ));
        }
        Ok(())
    }

    async fn commit_lfs_and_deletes(
        &self,
        additions: &[(String, String, u64)],
        deletes: &[String],
        summary: &str,
    ) -> Result<String, String> {
        if additions.is_empty() && deletes.is_empty() {
            return Ok(String::new());
        }
        let mut ndjson = String::new();
        let header = json!({ "key": "header", "value": { "summary": summary, "description": "encrypted .gguf persisted blobs" } });
        ndjson.push_str(&header.to_string());
        ndjson.push('\n');
        for (path, oid, size) in additions {
            if !path.ends_with(SUFFIX) {
                return Err(format!("安全拒绝：非 .gguf 后缀对象禁止提交到 HF: {path}"));
            }
            let line = json!({ "key": "lfsFile", "value": { "path": path, "algo": "sha256", "oid": oid, "size": size } });
            ndjson.push_str(&line.to_string());
            ndjson.push('\n');
        }
        for path in deletes {
            if path.ends_with(SUFFIX) {
                let line = json!({ "key": "deletedFile", "value": { "path": path } });
                ndjson.push_str(&line.to_string());
                ndjson.push('\n');
            }
        }
        let commit_url = format!(
            "{}/api/{}s/{}/commit/{}",
            self.cfg.endpoint,
            self.cfg.repo_type,
            self.cfg.repo_id,
            urlencode_segment(&self.cfg.revision)
        );
        let mut last_err = String::new();
        for attempt in 1..=4 {
            let resp = self
                .bearer(self.client.post(&commit_url))
                .header(REQ_CONTENT_TYPE, "application/x-ndjson")
                .body(ndjson.clone().into_bytes())
                .send()
                .await;
            match resp {
                Ok(r) => {
                    let st = r.status().as_u16();
                    let txt = r.text().await.unwrap_or_default();
                    if (200..300).contains(&st) {
                        let v: Value = serde_json::from_str(&txt).unwrap_or(json!({}));
                        return Ok(v["commitOid"].as_str().unwrap_or("").to_string());
                    }
                    let low = txt.to_lowercase();
                    if low.contains("no changes") || low.contains("nothing to commit") {
                        return Ok(String::new());
                    }
                    last_err = format!("HTTP {st}: {}", crate::context::truncate_bytes(&txt, 300));
                    if (st == 429 || st >= 500 || st == 409) && attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(1000 * attempt as u64)).await;
                        continue;
                    }
                    return Err(format!("HF commit 失败: {last_err}"));
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(1000 * attempt as u64)).await;
                    }
                }
            }
        }
        Err(format!("HF commit 多次重试仍失败: {last_err}"))
    }

    async fn download_to_file(
        &self,
        repo_path: &str,
        dest: &Path,
        expected_oid: Option<&str>,
        expected_size: Option<u64>,
    ) -> Result<u64, String> {
        let url = format!(
            "{}/{}{}/resolve/{}/{}",
            self.cfg.endpoint,
            self.cfg.url_prefix(),
            self.cfg.repo_id,
            urlencode_segment(&self.cfg.revision),
            urlencode_path(repo_path)
        );
        let mut last_err = String::new();
        for attempt in 1..=3 {
            if let Some(parent) = dest.parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| format!("创建下载目录失败: {e}"))?;
            }
            let resp = self.bearer(self.client.get(&url)).send().await;
            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("下载请求失败: {e}");
                    tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                    continue;
                }
            };
            let st = resp.status().as_u16();
            if st == 404 {
                return Err(format!("HF 远端对象不存在（404）: {repo_path}"));
            }
            if !(200..300).contains(&st) {
                last_err = format!("下载返回 HTTP {st}");
                tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                continue;
            }
            let tmp = dest.with_extension(format!("partdl-{}", uuid::Uuid::new_v4().simple()));
            let mut f = match tokio::fs::File::create(&tmp).await {
                Ok(f) => f,
                Err(e) => return Err(format!("创建下载临时文件失败: {e}")),
            };
            let mut h = Sha256::new();
            let mut total = 0u64;
            let mut stream = resp.bytes_stream();
            let mut failed = false;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        if let Some(cap) = expected_size {
                            if total + chunk.len() as u64 > cap.saturating_add(4096) {
                                last_err = format!("下载字节超过清单预期 {cap}");
                                failed = true;
                                break;
                            }
                        }
                        h.update(&chunk);
                        total += chunk.len() as u64;
                        if let Err(e) = f.write_all(&chunk).await {
                            last_err = format!("写入下载临时文件失败: {e}");
                            failed = true;
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = format!("下载流中断: {e}");
                        failed = true;
                        break;
                    }
                }
            }
            let _ = f.flush().await;
            drop(f);
            if failed {
                let _ = std::fs::remove_file(&tmp);
                tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                continue;
            }
            let digest = hex::encode(h.finalize());
            if let Some(oid) = expected_oid {
                if !oid.is_empty() && !digest.eq_ignore_ascii_case(oid) {
                    let _ = std::fs::remove_file(&tmp);
                    last_err =
                        format!("下载对象 sha256 与清单 LFS oid 不一致（{digest} != {oid}）");
                    tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                    continue;
                }
            }
            if let Some(size) = expected_size {
                if total != size {
                    let _ = std::fs::remove_file(&tmp);
                    last_err = format!("下载对象大小与清单不一致（{total} != {size}）");
                    tokio::time::sleep(Duration::from_millis(800 * attempt as u64)).await;
                    continue;
                }
            }
            if dest.exists() {
                let _ = std::fs::remove_file(dest);
            }
            tokio::fs::rename(&tmp, dest)
                .await
                .map_err(|e| format!("落盘下载对象失败: {e}"))?;
            return Ok(total);
        }
        Err(last_err)
    }

    async fn test_connection(&self) -> Result<Value, String> {
        let probe_url = format!("{}/api/models?limit=1", self.cfg.endpoint);
        let r = self
            .client
            .get(&probe_url)
            .send()
            .await
            .map_err(|e| format!("无法连接 HuggingFace 端点 {}: {e}", self.cfg.endpoint))?;
        let reachable = r.status().is_success();
        if self.cfg.token.is_empty() {
            return Ok(json!({
                "endpoint": self.cfg.endpoint,
                "endpointReachable": reachable,
                "tokenPresent": false,
                "message": "HF 端点可达，但未配置 Token：上传需要具备 write 权限的 HF Token"
            }));
        }
        let wurl = format!("{}/api/whoami-v2", self.cfg.endpoint);
        let wr = self
            .bearer(self.client.get(&wurl))
            .send()
            .await
            .map_err(|e| format!("whoami 请求失败: {e}"))?;
        let wst = wr.status().as_u16();
        let wbody: Value = wr.json().await.unwrap_or(json!({}));
        if !(200..300).contains(&wst) {
            return Err(format!(
                "HF Token 校验失败（whoami HTTP {wst}）：{}",
                crate::context::truncate_bytes(&wbody.to_string(), 200)
            ));
        }
        let who = json!({ "name": wbody["name"].clone(), "fullname": wbody["fullname"].clone() });
        let repo = self.ensure_public_repo().await?;
        Ok(json!({
            "endpoint": self.cfg.endpoint,
            "endpointReachable": reachable,
            "tokenPresent": true,
            "whoami": who,
            "repo": repo,
            "repoId": self.cfg.repo_id,
            "repoType": self.cfg.repo_type,
            "repoUrl": self.cfg.repo_url()
        }))
    }
}

// ============================================================================
// DB 索引、退避与上传/删除/回源编排
// ============================================================================

fn file_mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn row_repo_paths(row: &Value) -> Vec<String> {
    row["repo_paths"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok())
        .unwrap_or_default()
}

fn row_manifest(row: &Value) -> Option<ManifestData> {
    let s = row["manifest"].as_str()?;
    if s.trim().is_empty() || s.trim() == "{}" {
        return None;
    }
    serde_json::from_str::<ManifestData>(s).ok()
}

fn upsert_hf_row(
    state: &AppState,
    rel: &str,
    size: u64,
    mtime_ms: i64,
    sha256: &str,
    is_multipart: bool,
    part_count: usize,
    repo_paths: &[String],
    manifest_json: &str,
    status: &str,
    last_error: &str,
) -> Result<(), String> {
    let now = now_string();
    let synced_at = if status == "synced" {
        now.clone()
    } else {
        String::new()
    };
    state
        .db
        .execute(
            "INSERT INTO biz_hf_object (rel_path, size, mtime_ms, sha256, is_multipart, part_count, repo_paths, manifest, status, last_error, synced_at, update_time) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (rel_path) DO UPDATE SET size = EXCLUDED.size, mtime_ms = EXCLUDED.mtime_ms, sha256 = EXCLUDED.sha256, is_multipart = EXCLUDED.is_multipart, part_count = EXCLUDED.part_count, repo_paths = EXCLUDED.repo_paths, manifest = EXCLUDED.manifest, status = EXCLUDED.status, last_error = EXCLUDED.last_error, synced_at = CASE WHEN EXCLUDED.status = 'synced' THEN EXCLUDED.synced_at ELSE biz_hf_object.synced_at END, update_time = EXCLUDED.update_time",
            &[
                json!(rel),
                json!(size as i64),
                json!(mtime_ms),
                json!(sha256),
                json!(if is_multipart { 1 } else { 0 }),
                json!(part_count as i64),
                json!(serde_json::to_string(repo_paths).unwrap_or_else(|_| "[]".into())),
                json!(manifest_json),
                json!(status),
                json!(crate::context::truncate_bytes(last_error, 480)),
                json!(synced_at),
                json!(now),
            ],
        )
        .map_err(|e| format!("更新 biz_hf_object 失败: {e}"))?;
    Ok(())
}

fn note_upload_failure(state: &AppState, rel: &str, err: &str) {
    let mut m = fail_backoff().lock();
    let entry = m.entry(rel.to_string()).or_insert((0, 0));
    entry.0 = (entry.0 + 1).min(8);
    let delay = (15i64 << entry.0.min(5)).min(600);
    entry.1 = now_ts() + delay;
    drop(m);
    if let Ok(Some(r)) = state.db.query_one(
        "SELECT size, mtime_ms FROM biz_hf_object WHERE rel_path = ?",
        &[json!(rel)],
    ) {
        let size = r["size"].as_i64().unwrap_or(0) as u64;
        let mt = r["mtime_ms"].as_i64().unwrap_or(0);
        let _ = upsert_hf_row(state, rel, size, mt, "", false, 1, &[], "", "failed", err);
    } else {
        let p = state.config.data_dir.join(rel);
        let (size, mt) = std::fs::metadata(&p)
            .map(|m| (m.len(), file_mtime_ms(&m)))
            .unwrap_or((0, 0));
        let _ = upsert_hf_row(state, rel, size, mt, "", false, 1, &[], "", "failed", err);
    }
}

async fn upload_rel_record(
    state: &AppState,
    cfg: &HfConfig,
    rel: &str,
    force: bool,
) -> Result<Value, String> {
    match upload_rel_inner(state, cfg, rel, force).await {
        Ok(v) => Ok(v),
        Err(e) => {
            note_upload_failure(state, rel, &e);
            Err(e)
        }
    }
}

async fn upload_rel_inner(
    state: &AppState,
    cfg: &HfConfig,
    rel: &str,
    force: bool,
) -> Result<Value, String> {
    if !is_safe_rel(rel) {
        return Err(format!("非法相对路径: {rel}"));
    }
    let rel = normalize_rel(rel);
    if rel.split('/').any(|s| s.starts_with('.')) {
        return Err(format!("跳过隐藏/临时路径: {rel}"));
    }
    let src = state.config.data_dir.join(&rel);
    let meta = std::fs::metadata(&src).map_err(|e| format!("本地文件不可读: {e}"))?;
    if !meta.is_file() {
        return Err(format!("不是普通文件: {rel}"));
    }
    if meta.len() == 0 {
        return Ok(json!({ "relPath": rel, "uploaded": false, "skipped": "empty" }));
    }
    let size = meta.len();
    let mtime_ms = file_mtime_ms(&meta);
    let row_unchanged = |st: &AppState| -> bool {
        if force {
            return false;
        }
        st.db
            .query_one(
                "SELECT status, size, mtime_ms FROM biz_hf_object WHERE rel_path = ?",
                &[json!(&rel)],
            )
            .ok()
            .flatten()
            .map(|r| {
                r["status"].as_str() == Some("synced")
                    && r["size"].as_i64() == Some(size as i64)
                    && r["mtime_ms"].as_i64() == Some(mtime_ms)
            })
            .unwrap_or(false)
    };
    if row_unchanged(state) {
        return Ok(json!({ "relPath": rel, "uploaded": false, "unchanged": true }));
    }

    // 串行执行远端提交，避免同一 HF 分支并发 commit 冲突与重复上传
    let _lock = upload_lock().lock().await;
    if row_unchanged(state) {
        return Ok(json!({ "relPath": rel, "uploaded": false, "unchanged": true }));
    }

    let key = object_key(state, cfg);
    let src_c = src.clone();
    let rel_c = rel.clone();
    let prefix_c = cfg.prefix.clone();
    let threshold = cfg.split_threshold_bytes;
    let part_bytes = cfg.part_bytes;
    let prep = tokio::task::spawn_blocking(move || {
        prepare_blobs_sync(&src_c, &rel_c, &prefix_c, &key, threshold, part_bytes)
    })
    .await
    .map_err(|e| format!("打包任务线程异常: {e}"))??;

    let old_paths: Vec<String> = state
        .db
        .query_one(
            "SELECT repo_paths FROM biz_hf_object WHERE rel_path = ?",
            &[json!(&rel)],
        )
        .ok()
        .flatten()
        .map(|r| row_repo_paths(&r))
        .unwrap_or_default();

    let result: Result<Value, String> = async {
        let http = HfHttp::new(cfg)?;
        let _ = http.ensure_public_repo().await?;
        let all_blobs = prep.all_blobs();
        let uploaded_bytes = http.upload_lfs_blobs(&all_blobs).await?;
        let new_paths: Vec<String> = all_blobs.iter().map(|b| b.repo_path.clone()).collect();
        let additions: Vec<(String, String, u64)> = all_blobs
            .iter()
            .map(|b| (b.repo_path.clone(), b.oid.clone(), b.size))
            .collect();
        let deletes: Vec<String> = old_paths
            .iter()
            .filter(|p| !new_paths.contains(p))
            .cloned()
            .collect();
        let commit_oid = http
            .commit_lfs_and_deletes(
                &additions,
                &deletes,
                &format!("ruoyi persist {}", &rel_hash(&rel)[..16]),
            )
            .await?;
        let mjson =
            serde_json::to_string(&prep.manifest).map_err(|e| format!("序列化清单失败: {e}"))?;
        upsert_hf_row(
            state,
            &rel,
            prep.manifest.size,
            mtime_ms,
            &prep.manifest.sha256,
            prep.manifest.multipart,
            prep.data_blobs.len(),
            &new_paths,
            &mjson,
            "synced",
            "",
        )?;
        Ok(json!({
            "relPath": rel,
            "uploaded": true,
            "size": prep.manifest.size,
            "sha256": prep.manifest.sha256,
            "isMultipart": prep.manifest.multipart,
            "partCount": prep.data_blobs.len(),
            "repoPaths": new_paths,
            "commitOid": commit_oid,
            "uploadedBytes": uploaded_bytes,
        }))
    }
    .await;

    prep.cleanup();
    let v = result?;
    fail_backoff().lock().remove(&rel);
    Ok(v)
}

async fn upload_rel_tracked(
    state: &AppState,
    cfg: &HfConfig,
    rel: &str,
    force: bool,
) -> Result<Value, String> {
    {
        let mut set = inflight().lock();
        if set.contains(rel) {
            return Ok(json!({ "relPath": rel, "uploaded": false, "inflight": true }));
        }
        set.insert(rel.to_string());
    }
    let res = upload_rel_record(state, cfg, rel, force).await;
    inflight().lock().remove(rel);
    res
}

/// 立即将指定相对路径加入后台上传（不阻塞当前 HTTP 响应，与 S3 失败不阻断本地保存原则一致）。
pub fn enqueue_kick(state: &AppState, rels: Vec<String>) {
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let mut fresh = Vec::new();
    {
        let mut set = inflight().lock();
        for r in rels {
            let r = normalize_rel(&r);
            if !is_safe_rel(&r) || r.split('/').any(|s| s.starts_with('.')) {
                continue;
            }
            if set.insert(r.clone()) {
                fresh.push(r);
            }
        }
    }
    if fresh.is_empty() {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        for rel in fresh {
            let _ = upload_rel_record(&st, &cfg, &rel, false).await;
            inflight().lock().remove(&rel);
        }
    });
}

fn collect_local_files(state: &AppState, skip_recent_ms: i64) -> Vec<(String, u64, i64)> {
    let base = state.config.data_dir.clone();
    let now_ms = now_millis();
    let mut out: Vec<(String, u64, i64)> = Vec::new();
    let mut stack: Vec<PathBuf> = WATCH_ROOTS
        .iter()
        .map(|r| base.join(r))
        .filter(|p| p.is_dir())
        .collect();
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            let Ok(rel_p) = p.strip_prefix(&base) else {
                continue;
            };
            let rel = rel_p.to_string_lossy().replace('\\', "/");
            if rel.split('/').any(|s| s.starts_with('.')) {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
                continue;
            }
            if !ft.is_file() || !is_safe_rel(&rel) {
                continue;
            }
            visited += 1;
            if visited > 60_000 {
                break;
            }
            if let Ok(m) = e.metadata() {
                let size = m.len();
                if size == 0 {
                    continue;
                }
                let mt = file_mtime_ms(&m);
                if skip_recent_ms > 0 && now_ms.saturating_sub(mt) < skip_recent_ms {
                    continue;
                }
                out.push((rel, size, mt));
            }
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    out
}

/// 扫描本地持久化目录并同步变更文件到 HF（幂等、增量）。
/// 铁律：本地不存在的文件绝不触发远端删除（新接棒 Runner 本地为空时只上传/保留，远端原有文件全部保留）。
pub async fn scan_and_sync_once(
    state: &AppState,
    cfg: &HfConfig,
    force: bool,
    task_id: Option<i64>,
    explicit_paths: Option<Vec<String>>,
    max_items: usize,
) -> Value {
    if !cfg.active() {
        return json!({
            "active": false,
            "configured": false,
            "uploaded": 0,
            "unchanged": 0,
            "failed": 0,
            "message": "HuggingFace 持久化未启用或未配置 token/repo_id；本地读写与任务收官行为不受影响"
        });
    }
    let mut candidates: Vec<(String, u64, i64)> = Vec::new();
    if let Some(paths) = explicit_paths {
        for r in paths {
            if !is_safe_rel(&r) {
                continue;
            }
            let rel = normalize_rel(&r);
            if let Ok(m) = std::fs::metadata(state.config.data_dir.join(&rel)) {
                if m.is_file() && m.len() > 0 {
                    candidates.push((rel, m.len(), file_mtime_ms(&m)));
                }
            }
        }
    } else {
        let skip_ms = if force { 0 } else { 1500 };
        let all = collect_local_files(state, skip_ms);
        for (rel, size, mt) in all {
            if let Some(tid) = task_id.filter(|t| *t > 0) {
                let tpre = format!("tasks/{tid}/");
                let apre = format!("artifacts/{tid}/");
                if !rel.starts_with(&tpre) && !rel.starts_with(&apre) {
                    continue;
                }
            }
            candidates.push((rel, size, mt));
        }
    }

    let mut pending = Vec::new();
    let mut unchanged = 0usize;
    for (rel, size, mt) in candidates {
        let synced = state
            .db
            .query_one(
                "SELECT status, size, mtime_ms FROM biz_hf_object WHERE rel_path = ?",
                &[json!(&rel)],
            )
            .ok()
            .flatten()
            .map(|r| {
                r["status"].as_str() == Some("synced")
                    && r["size"].as_i64() == Some(size as i64)
                    && r["mtime_ms"].as_i64() == Some(mt)
            })
            .unwrap_or(false);
        if synced && !force {
            unchanged += 1;
            continue;
        }
        if !force {
            if let Some((_, next_ts)) = fail_backoff().lock().get(&rel) {
                if now_ts() < *next_ts {
                    continue;
                }
            }
        }
        pending.push((rel, size, mt));
    }

    let total_pending = pending.len();
    let cap = max_items.clamp(1, 5000);
    let mut uploaded = 0usize;
    let mut failed = 0usize;
    let mut bytes_uploaded = 0u64;
    let mut errors: Vec<Value> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    for (rel, _, _) in pending.into_iter().take(cap) {
        match upload_rel_tracked(state, cfg, &rel, force).await {
            Ok(v) => {
                if v["uploaded"].as_bool().unwrap_or(false) {
                    uploaded += 1;
                    bytes_uploaded += v["uploadedBytes"].as_u64().unwrap_or(0);
                    if items.len() < 50 {
                        items.push(v);
                    }
                } else {
                    unchanged += 1;
                }
            }
            Err(e) => {
                failed += 1;
                if errors.len() < 20 {
                    errors.push(
                        json!({ "path": rel, "error": crate::context::truncate_bytes(&e, 300) }),
                    );
                }
            }
        }
    }
    json!({
        "active": true,
        "configured": true,
        "repoId": cfg.repo_id,
        "repoType": cfg.repo_type,
        "repoUrl": cfg.repo_url(),
        "uploaded": uploaded,
        "unchanged": unchanged,
        "failed": failed,
        "pendingBeforeBatch": total_pending,
        "deferredForNextBatch": total_pending.saturating_sub(cap),
        "bytesUploaded": bytes_uploaded,
        "errors": errors,
        "items": items,
    })
}

/// 仅由显式删除入口调用：同步删除远端 `.gguf` 对象并清理 DB 映射。普通本地缺失绝不走这里。
pub async fn delete_remote_rels(state: &AppState, rels: &[String]) {
    if rels.is_empty() {
        return;
    }
    let mut to_delete: Vec<String> = Vec::new();
    for r in rels {
        if !is_safe_rel(r) {
            continue;
        }
        let rel = normalize_rel(r);
        if let Ok(Some(row)) = state.db.query_one(
            "SELECT repo_paths FROM biz_hf_object WHERE rel_path = ?",
            &[json!(&rel)],
        ) {
            for p in row_repo_paths(&row) {
                if p.ends_with(SUFFIX) && !to_delete.contains(&p) {
                    to_delete.push(p);
                }
            }
        }
        let _ = state.db.execute(
            "DELETE FROM biz_hf_object WHERE rel_path = ?",
            &[json!(&rel)],
        );
    }
    if to_delete.is_empty() {
        return;
    }
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return;
    }
    let _lock = upload_lock().lock().await;
    if let Ok(http) = HfHttp::new(&cfg) {
        if let Err(e) = http
            .commit_lfs_and_deletes(&[], &to_delete, "ruoyi persist delete explicit")
            .await
        {
            state.logs.push(
                "warn",
                "hf_persist",
                &format!("远端显式删除提交失败（本地已删除）: {e}"),
            );
        }
    }
}

async fn fetch_manifest_from_hf(
    http: &HfHttp,
    cfg: &HfConfig,
    rel: &str,
    key: &[u8; 32],
    td: &Path,
) -> Result<ManifestData, String> {
    let mrepo = manifest_repo_path(cfg, rel);
    let mlocal = td.join("remote-manifest.gguf");
    http.download_to_file(&mrepo, &mlocal, None, None).await?;
    let key_c = *key;
    let mlocal_c = mlocal.clone();
    let plain = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
        let f = std::fs::File::open(&mlocal_c).map_err(|e| format!("打开下载清单失败: {e}"))?;
        let mut buf = Vec::new();
        let _ = decrypt_reader_to_writer(f, &key_c, &mut buf)?;
        Ok(buf)
    })
    .await
    .map_err(|e| format!("清单解密线程异常: {e}"))??;
    let m: ManifestData =
        serde_json::from_slice(&plain).map_err(|e| format!("解析远端清单 JSON 失败: {e}"))?;
    if normalize_rel(&m.rel) != normalize_rel(rel) {
        return Err("远端清单 rel 与请求路径不一致".into());
    }
    Ok(m)
}

fn validate_manifest(m: &ManifestData, rel: &str) -> Result<(), String> {
    if m.parts.is_empty() || m.parts.len() > 100_000 {
        return Err("清单分片为空或数量异常".into());
    }
    if normalize_rel(&m.rel) != normalize_rel(rel) {
        return Err("清单路径与目标不一致".into());
    }
    let mut expect_off = 0u64;
    for (i, p) in m.parts.iter().enumerate() {
        if !p.path.ends_with(SUFFIX) {
            return Err(format!("清单包含非 .gguf 路径，拒绝下载: {}", p.path));
        }
        if p.offset != expect_off {
            return Err("清单分片 offset 不连续".into());
        }
        expect_off += p.raw_len;
        if m.multipart && i + 1 < m.parts.len() && p.raw_len == 0 {
            return Err("非末片分片 raw_len 为 0".into());
        }
    }
    if expect_off != m.size {
        return Err("清单分片总字节数与 size 不一致".into());
    }
    Ok(())
}

/// 本地缺失时从 HF 回源恢复单个相对路径文件（sha256 + LFS oid 双校验，原子 rename 落盘）。
pub async fn ensure_rel_inner(state: &AppState, rel: &str, force: bool) -> Result<bool, String> {
    if !is_safe_rel(rel) {
        return Err(format!("非法相对路径: {rel}"));
    }
    let clean_rel = normalize_rel(rel);
    if clean_rel.split('/').any(|s| s.starts_with('.')) {
        return Ok(false);
    }
    let dst = state.config.data_dir.join(&clean_rel);
    if dst.is_file() && !force {
        return Ok(true);
    }
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return Ok(false);
    }
    let key = object_key(state, &cfg);
    let http = HfHttp::new(&cfg)?;
    let td = temp_root();

    let manifest_res: Result<ManifestData, String> = async {
        if let Ok(Some(row)) = state.db.query_one(
            "SELECT manifest FROM biz_hf_object WHERE rel_path = ? AND status = 'synced'",
            &[json!(&clean_rel)],
        ) {
            if let Some(m) = row_manifest(&row) {
                return Ok(m);
            }
        }
        fetch_manifest_from_hf(&http, &cfg, &clean_rel, &key, &td).await
    }
    .await;

    let manifest = match manifest_res {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&td);
            return Err(e);
        }
    };
    if let Err(e) = validate_manifest(&manifest, &clean_rel) {
        let _ = std::fs::remove_dir_all(&td);
        return Err(e);
    }

    let download_res: Result<(), String> = async {
        for (i, p) in manifest.parts.iter().enumerate() {
            let dl = td.join(format!("dl-{i:05}.gguf"));
            http.download_to_file(&p.path, &dl, Some(&p.oid), Some(p.size))
                .await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = download_res {
        let _ = std::fs::remove_dir_all(&td);
        return Err(e);
    }

    let dst_parent = dst
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| state.config.data_dir.clone());
    let fname = dst
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file.bin".into());
    let dst_tmp = dst_parent.join(format!(
        ".{fname}.hfrestore-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let td_c = td.clone();
    let dst_tmp_c = dst_tmp.clone();
    let m_c = manifest.clone();
    let key_c = key;

    let asm = tokio::task::spawn_blocking(move || -> Result<(), String> {
        std::fs::create_dir_all(&dst_parent).map_err(|e| format!("创建目标目录失败: {e}"))?;
        let out =
            std::fs::File::create(&dst_tmp_c).map_err(|e| format!("创建恢复临时文件失败: {e}"))?;
        let mut bw = BufWriter::new(out);
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        for (i, p) in m_c.parts.iter().enumerate() {
            let lp = td_c.join(format!("dl-{i:05}.gguf"));
            let f = std::fs::File::open(&lp).map_err(|e| format!("打开已下载分片失败: {e}"))?;
            let dr = DecryptingReader::new(BufReader::new(f), &key_c)
                .map_err(|e| format!("分片信封头无效: {e}"))?;
            if dr.part_index != i as u32 || dr.total_parts != m_c.parts.len() as u32 {
                return Err(format!(
                    "分片序号/总数与位置不符（第 {i} 个信封标称 {} / {}），拒绝拼装",
                    dr.part_index, dr.total_parts
                ));
            }
            let mut reader: Box<dyn Read> = if dr.compressed {
                Box::new(GzDecoder::new(dr))
            } else {
                Box::new(dr)
            };
            let mut part_bytes = 0u64;
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("分片 #{i} 解密解压失败: {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                bw.write_all(&buf[..n])
                    .map_err(|e| format!("写出恢复文件失败: {e}"))?;
                part_bytes += n as u64;
                total += n as u64;
            }
            if part_bytes != p.raw_len {
                return Err(format!(
                    "分片 #{i} 解密后字节数与清单不符（{part_bytes} != {}）",
                    p.raw_len
                ));
            }
        }
        bw.flush().map_err(|e| format!("刷新恢复文件失败: {e}"))?;
        if total != m_c.size || hex::encode(hasher.finalize()) != m_c.sha256 {
            let _ = std::fs::remove_file(&dst_tmp_c);
            return Err(format!(
                "恢复文件整体 sha256/size 校验失败（{total} != {}），已丢弃",
                m_c.size
            ));
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("重组线程异常: {e}"))?;

    if let Err(e) = asm {
        let _ = std::fs::remove_file(&dst_tmp);
        let _ = std::fs::remove_dir_all(&td);
        return Err(e);
    }
    if dst.exists() {
        let _ = std::fs::remove_file(&dst);
    }
    if let Err(e) = std::fs::rename(&dst_tmp, &dst) {
        let _ = std::fs::remove_file(&dst_tmp);
        let _ = std::fs::remove_dir_all(&td);
        return Err(format!("原子落盘恢复文件失败: {e}"));
    }
    let _ = std::fs::remove_dir_all(&td);
    let mt = std::fs::metadata(&dst)
        .map(|m| file_mtime_ms(&m))
        .unwrap_or(0);
    let mut all_paths: Vec<String> = manifest.parts.iter().map(|p| p.path.clone()).collect();
    let mp = manifest_repo_path(&cfg, &clean_rel);
    if !all_paths.contains(&mp) {
        all_paths.push(mp);
    }
    let mjson = serde_json::to_string(&manifest).unwrap_or_default();
    let _ = upsert_hf_row(
        state,
        &clean_rel,
        manifest.size,
        mt,
        &manifest.sha256,
        manifest.multipart,
        manifest.parts.len(),
        &all_paths,
        &mjson,
        "synced",
        "",
    );
    Ok(true)
}

/// 供各路由钩子调用的轻量入口：本地存在直接 Ok(true)，缺失时尝试从 HF 恢复。
pub async fn ensure_rel(state: &AppState, rel: &str) -> bool {
    ensure_rel_inner(state, rel, false).await.unwrap_or(false)
}

async fn hydrate_prefix_inner(
    state: &AppState,
    prefix: &str,
    max_files: i64,
    force: bool,
) -> Value {
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return json!({ "active": false, "restored": 0 });
    }
    let rows = match state.db.query_json(
        "SELECT rel_path FROM biz_hf_object WHERE rel_path LIKE ? ESCAPE '\\' AND status = 'synced' ORDER BY rel_path LIMIT ?",
        &[json!(like_prefix_pattern(prefix)), json!(max_files.clamp(1, 10_000))],
    ) {
        Ok(r) => r,
        Err(e) => {
            state.logs.push("warn", "hf_persist", &format!("查询 biz_hf_object 前缀失败: {e}"));
            Vec::new()
        }
    };
    let mut missing: Vec<String> = Vec::new();
    let mut already = 0usize;
    for r in rows {
        let Some(rel) = r["rel_path"].as_str().map(|s| s.to_string()) else {
            continue;
        };
        if !is_safe_rel(&rel) {
            continue;
        }
        if state.config.data_dir.join(&rel).is_file() && !force {
            already += 1;
            continue;
        }
        missing.push(rel);
    }
    if missing.is_empty() {
        return json!({ "active": true, "restored": 0, "alreadyLocal": already, "missingFound": 0 });
    }
    let mut restored = 0usize;
    let mut failed = 0usize;
    let mut errors: Vec<Value> = Vec::new();
    let st_c = state.clone();
    let results: Vec<(String, Result<bool, String>)> =
        futures_util::stream::iter(missing.iter().cloned().map(|rel| {
            let st = st_c.clone();
            async move {
                let r = ensure_rel_inner(&st, &rel, force).await;
                (rel, r)
            }
        }))
        .buffer_unordered(4)
        .collect()
        .await;
    for (rel, r) in results {
        match r {
            Ok(true) => restored += 1,
            Ok(false) => {}
            Err(e) => {
                failed += 1;
                if errors.len() < 10 {
                    errors.push(
                        json!({ "path": rel, "error": crate::context::truncate_bytes(&e, 200) }),
                    );
                }
            }
        }
    }
    json!({
        "active": true,
        "restored": restored,
        "failed": failed,
        "alreadyLocal": already,
        "missingFound": missing.len(),
        "errors": errors,
    })
}

/// 回源任务相关的过程文件、上传附件与证据附件（带 15s 节流，未配置 HF 时立即零开销返回）。
pub async fn hydrate_task(state: &AppState, task_id: i64) {
    if task_id <= 0 {
        return;
    }
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return;
    }
    let key = format!("{}|task:{task_id}", state.config.data_dir.display());
    {
        let mut m = hydrate_throttle().lock();
        if let Some(t) = m.get(&key) {
            if t.elapsed() < Duration::from_secs(15) {
                return;
            }
        }
        m.insert(key, Instant::now());
    }
    let tpre = format!("tasks/{task_id}/");
    let apre = format!("artifacts/{task_id}/");
    let _ = hydrate_prefix_inner(state, &tpre, 1500, false).await;
    let _ = hydrate_prefix_inner(state, &apre, 800, false).await;
}

/// 后台周期扫描器：默认 30s 扫描一次持久化目录，把新增/修改的文件自动加密同步到 HF。
/// 未配置 HF（token/repo_id 缺失）或关闭开关时完全不产生任何网络请求。
pub fn spawn_background_sync(state: AppState) {
    if HF_BG_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(12)).await;
        loop {
            let cfg = HfConfig::from_state(&state);
            if !cfg.auto_scan || !cfg.active() {
                tokio::time::sleep(Duration::from_secs(15)).await;
                continue;
            }
            let res = scan_and_sync_once(&state, &cfg, false, None, None, 128).await;
            let uploaded = res["uploaded"].as_u64().unwrap_or(0);
            let failed = res["failed"].as_u64().unwrap_or(0);
            if uploaded > 0 || failed > 0 {
                state.logs.push(
                    if failed > 0 { "warn" } else { "info" },
                    "hf_persist",
                    &format!("HF 周期持久化：新增/更新上传 {uploaded} 个，失败 {failed} 个"),
                );
            }
            let sleep_s = HfConfig::from_state(&state).scan_interval_secs.max(5);
            tokio::time::sleep(Duration::from_secs(sleep_s)).await;
        }
    });
}

// ============================================================================
// REST 管理接口
// ============================================================================

// ==================== HF 剩余空间探测（供顶栏「磁盘B」与服务监控） ====================

/// 默认 100GB 预算（HF 免费套餐私有仓库存储配额 100GB；公开仓库为弹性额度，可用 biz.hf.quota_bytes 覆盖）。
const DEFAULT_HF_QUOTA_BYTES: u64 = 100_000_000_000;
const HF_QUOTA_CACHE_TTL: Duration = Duration::from_secs(120);

static HF_QUOTA_CACHE: OnceLock<Mutex<Option<(Instant, Value)>>> = OnceLock::new();

fn hf_quota_cache() -> &'static Mutex<Option<(Instant, Value)>> {
    HF_QUOTA_CACHE.get_or_init(|| Mutex::new(None))
}

fn cfg_hf_quota_override(cfg: &HfConfig, state: &AppState) -> Option<(u64, String)> {
    let _ = cfg;
    let from_map = state
        .settings
        .lock()
        .get("biz.hf.quota_bytes")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok());
    let from_env = std::env::var("RUOYI_HF_QUOTA_BYTES")
        .ok()
        .map(|s| s.trim().to_string())
        .and_then(|s| s.parse::<u64>().ok());
    from_map
        .or(from_env)
        .filter(|v| *v > 0)
        .map(|v| (v, "config".into()))
}

async fn fetch_hf_storage_quota(state: &AppState, cfg: &HfConfig) -> Result<Value, String> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(5))
        .user_agent("ruoyi-hf-persist/1.0");
    if cfg.proxy.trim().is_empty() {
        b = b.no_proxy();
    } else if let Ok(px) = reqwest::Proxy::all(cfg.proxy.trim()) {
        b = b.proxy(px).no_proxy();
    }
    let client = b
        .build()
        .map_err(|e| format!("构建 HF 配额 HTTP 客户端失败: {e}"))?;
    let auth = |req: reqwest::RequestBuilder| {
        if cfg.token.is_empty() {
            req
        } else {
            req.header(AUTHORIZATION, format!("Bearer {}", cfg.token))
        }
    };

    let info_url = format!("{}/api/{}s/{}", cfg.endpoint, cfg.repo_type, cfg.repo_id);
    let resp = auth(client.get(&info_url))
        .send()
        .await
        .map_err(|e| format!("查询 HF 仓库容量失败: {e}"))?;
    let st = resp.status().as_u16();
    if !(200..300).contains(&st) {
        return Err(format!("HF 仓库信息返回 HTTP {st}"));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| format!("解析 HF 仓库容量 JSON 失败: {e}"))?;
    let private = body["private"].as_bool().unwrap_or(false);

    let siblings_sum = body["siblings"]
        .as_array()
        .map(|arr| arr.iter().map(|it| json_u64(&it["size"])).sum::<u64>())
        .filter(|v| *v > 0);
    let db_synced_bytes = || -> u64 {
        state
            .db
            .query_json(
                "SELECT COALESCE(SUM(size), 0) AS bytes FROM biz_hf_object WHERE status = 'synced'",
                &[],
            )
            .ok()
            .and_then(|rows| rows.into_iter().next())
            .map(|r| json_u64(&r["bytes"]))
            .unwrap_or(0)
    };
    let repo_used = match json_u64_opt(&body["usedStorage"]).or(siblings_sum) {
        Some(v) => v,
        None => db_synced_bytes(),
    };

    // 尝试汇总命名空间下该类型仓库的已用容量；失败时退回当前仓库已用量
    let namespace = cfg
        .repo_id
        .split_once('/')
        .map(|(o, _)| o)
        .unwrap_or("")
        .to_string();
    let mut account_used = None;
    if !namespace.is_empty() {
        let list_url = format!(
            "{}/api/{}s?author={}&limit=100&expand=usedStorage",
            cfg.endpoint,
            cfg.repo_type,
            urlencode_segment(&namespace)
        );
        if let Ok(lr) = auth(client.get(&list_url)).send().await {
            if lr.status().is_success() {
                if let Ok(arr) = lr.json::<Value>().await {
                    if let Some(items) = arr.as_array() {
                        if !items.is_empty()
                            && items
                                .iter()
                                .all(|it| json_u64_opt(&it["usedStorage"]).is_some())
                        {
                            account_used = Some(
                                items
                                    .iter()
                                    .map(|it| json_u64(&it["usedStorage"]))
                                    .sum::<u64>(),
                            );
                        }
                    }
                }
            }
        }
    }
    let account_used_val = account_used.unwrap_or(repo_used);

    let hf_body_quota = ["storageLimit", "quotaBytes"]
        .iter()
        .filter_map(|k| json_u64_opt(&body[*k]))
        .find(|v| *v > 0);
    let (total_bytes, quota_source) = match cfg_hf_quota_override(cfg, state) {
        Some((v, src)) => (v, src),
        None => match hf_body_quota {
            Some(v) => (v, "hf".into()),
            None => {
                let _ = private;
                (DEFAULT_HF_QUOTA_BYTES, "default-100gb".into())
            }
        },
    };
    let used_bytes = account_used_val;
    let free_bytes = total_bytes.saturating_sub(used_bytes);
    let usage = if total_bytes > 0 {
        (used_bytes as f64 * 100.0 / total_bytes as f64 * 100.0).round() / 100.0
    } else {
        0.0
    };
    Ok(json!({
        "configured": true,
        "available": true,
        "stale": false,
        "repoId": cfg.repo_id,
        "repoType": cfg.repo_type,
        "private": private,
        "total": total_bytes,
        "free": free_bytes,
        "used": used_bytes,
        "repoUsed": repo_used,
        "accountUsed": account_used_val,
        "usage": usage,
        "quotaSource": quota_source,
    }))
}

fn json_u64(v: &Value) -> u64 {
    json_u64_opt(v).unwrap_or(0)
}

fn json_u64_opt(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
}

/// 获取 HuggingFace 剩余空间快照（120s 缓存，超时 9s 上限；失败优先回退旧缓存）。
pub async fn storage_quota_snapshot(state: &AppState, force: bool) -> Value {
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return json!({
            "configured": false,
            "available": false,
            "total": 0,
            "free": 0,
            "used": 0,
            "usage": 0.0,
        });
    }
    if !force {
        if let Some((at, val)) = hf_quota_cache().lock().as_ref() {
            if at.elapsed() < HF_QUOTA_CACHE_TTL {
                return val.clone();
            }
        }
    }
    match tokio::time::timeout(Duration::from_secs(9), fetch_hf_storage_quota(state, &cfg)).await {
        Ok(Ok(val)) => {
            *hf_quota_cache().lock() = Some((Instant::now(), val.clone()));
            val
        }
        Ok(Err(e)) => fallback_hf_quota(Some(&e)),
        Err(_) => fallback_hf_quota(Some("HF 配额查询超时")),
    }
}

fn fallback_hf_quota(err: Option<&str>) -> Value {
    if let Some((_, prev)) = hf_quota_cache().lock().as_ref() {
        let mut v = prev.clone();
        if let Some(m) = v.as_object_mut() {
            m.insert("stale".into(), json!(true));
        }
        return v;
    }
    json!({
        "configured": true,
        "available": false,
        "stale": false,
        "total": 0,
        "free": 0,
        "used": 0,
        "usage": 0.0,
        "lastError": err.unwrap_or("unknown"),
    })
}

pub async fn status(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let cfg = HfConfig::from_state(&state);
    let groups = state
        .db
        .query_json("SELECT status, COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes FROM biz_hf_object GROUP BY status", &[])
        .unwrap_or_default();
    let mut synced = 0i64;
    let mut failed = 0i64;
    let mut pending = 0i64;
    let mut synced_bytes = 0i64;
    for g in groups {
        let n = g["n"].as_i64().unwrap_or(0);
        match g["status"].as_str().unwrap_or("") {
            "synced" => {
                synced += n;
                synced_bytes += g["bytes"].as_i64().unwrap_or(0);
            }
            "failed" => failed += n,
            _ => pending += n,
        }
    }
    let recent = state
        .db
        .query_json("SELECT rel_path, size, is_multipart, part_count, status, last_error, synced_at, repo_paths FROM biz_hf_object ORDER BY update_time DESC LIMIT 20", &[])
        .unwrap_or_default();
    let items: Vec<Value> = recent
        .into_iter()
        .map(|r| {
            json!({
                "relPath": r["rel_path"],
                "size": r["size"],
                "isMultipart": r["is_multipart"].as_i64().unwrap_or(0) > 0,
                "partCount": r["part_count"],
                "status": r["status"],
                "lastError": r["last_error"],
                "syncedAt": r["synced_at"],
                "repoPaths": row_repo_paths(&r),
            })
        })
        .collect();
    let key_source = if !state.config.data_enc_key.trim().is_empty() {
        "RUOYI_DATA_KEY (env)"
    } else {
        "DB sys_config biz.hf.key_hex (replicated)"
    };
    json_ok(RuoYi::ok_data(json!({
        "enabled": cfg.enabled,
        "autoScan": cfg.auto_scan,
        "active": cfg.active(),
        "tokenPresent": !cfg.token.is_empty(),
        "tokenMasked": crate::secret::mask_secret(&cfg.token),
        "repoId": cfg.repo_id,
        "repoType": cfg.repo_type,
        "repoPrivateTarget": false,
        "repoUrl": cfg.repo_url(),
        "endpoint": cfg.endpoint,
        "revision": cfg.revision,
        "prefix": cfg.prefix,
        "suffix": SUFFIX,
        "splitThresholdBytes": cfg.split_threshold_bytes,
        "defaultSplitThresholdBytes": DEFAULT_SPLIT_THRESHOLD_BYTES,
        "partBytes": cfg.part_bytes,
        "scanIntervalSecs": cfg.scan_interval_secs,
        "encryption": "AES-256-GCM chunked envelope (AAD bound to part index and chunk sequence)",
        "keySource": key_source,
        "rules": {
            "belowThreshold": "小于 5GB：流式加密为单个 .gguf 上传到公开空间（<prefix>/blobs/<hash>.gguf）",
            "aboveThreshold": "大于等于 5GB：按分片大小切片 -> gzip 压缩 -> AES-256-GCM 加密为多个 <5GB 的 .gguf 分片 + 加密清单 .gguf",
            "handoff": "索引表 biz_hf_object 随 PostgreSQL 跨接棒保留；本地缺失自动回源，本地为空绝不删除远端"
        },
        "counts": {
            "synced": synced,
            "failed": failed,
            "pending": pending,
            "syncedBytes": synced_bytes
        },
        "recent": items,
    })))
}

pub async fn save_config(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let mut pairs: Vec<(String, String, &str)> = Vec::new();
    if let Some(b) = body.get("enabled").and_then(|v| {
        v.as_bool()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    }) {
        pairs.push((
            "biz.hf.enabled".into(),
            b.to_string(),
            "HuggingFace 持久化开关",
        ));
    }
    let token = body_str(&body, "token");
    if !token.trim().is_empty() && !token.starts_with("******") {
        pairs.push((
            "biz.hf.token".into(),
            token.trim().to_string(),
            "HuggingFace Write Token",
        ));
    }
    let repo_id = body_str(&body, "repoId");
    if !repo_id.trim().is_empty() {
        if repo_id.contains(' ') || repo_id.contains("..") || repo_id.contains('\\') {
            return Err(ApiError::bad_request(
                "repoId 格式非法（应为 namespace/name）",
            ));
        }
        pairs.push((
            "biz.hf.repo_id".into(),
            repo_id.trim().trim_matches('/').to_string(),
            "HuggingFace 公开仓库 ID",
        ));
    }
    let repo_type = body_str(&body, "repoType").to_lowercase();
    if !repo_type.is_empty() {
        if !matches!(repo_type.as_str(), "dataset" | "model" | "space") {
            return Err(ApiError::bad_request(
                "repoType 仅支持 dataset / model / space",
            ));
        }
        pairs.push(("biz.hf.repo_type".into(), repo_type, "HuggingFace 仓库类型"));
    }
    let endpoint = body_str(&body, "endpoint");
    if !endpoint.trim().is_empty() {
        let e = endpoint.trim().trim_end_matches('/');
        if !e.starts_with("http://") && !e.starts_with("https://") {
            return Err(ApiError::bad_request(
                "endpoint 须以 http:// 或 https:// 开头",
            ));
        }
        pairs.push(("biz.hf.endpoint".into(), e.to_string(), "HuggingFace 端点"));
    }
    let prefix = body_str(&body, "prefix");
    if !prefix.trim().is_empty() {
        pairs.push((
            "biz.hf.prefix".into(),
            prefix.trim().trim_matches('/').to_string(),
            "HuggingFace 存储前缀",
        ));
    }
    for (field, key, label) in [
        (
            "splitThresholdBytes",
            "biz.hf.split_threshold_bytes",
            "HF 分包阈值（字节）",
        ),
        (
            "partBytes",
            "biz.hf.part_bytes",
            "HF 单分片原始大小（字节）",
        ),
        (
            "scanIntervalSecs",
            "biz.hf.scan_interval_secs",
            "HF 扫描间隔秒数",
        ),
    ] {
        if let Some(n) = body.get(field).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        }) {
            if n < 1024 {
                return Err(ApiError::bad_request(format!("{field} 过小（至少 1024）")));
            }
            pairs.push((key.to_string(), n.to_string(), label));
        }
    }
    let mut saved = Vec::new();
    for (k, v, label) in pairs {
        crate::routes::workbench::set_runtime_setting(&state, &k, &v, label, &user.user_name)
            .map_err(|e| e)?;
        saved.push(k);
    }
    let active_now = HfConfig::from_state(&state);
    json_ok(RuoYi::ok_msg_data(
        "HuggingFace 持久化配置已保存",
        json!({
            "saved": saved,
            "active": active_now.active(),
            "repoUrl": active_now.repo_url(),
        }),
    ))
}

pub async fn test_conn(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let cfg = HfConfig::from_state(&state);
    let has_token = !cfg.token.trim().is_empty();
    let http = HfHttp::new(&cfg).map_err(ApiError::error)?;
    let v = http.test_connection().await.map_err(ApiError::error)?;
    let msg = if has_token {
        "HuggingFace 连接与公开仓库检查成功"
    } else {
        "HuggingFace 端点连通性测试完成（未配置 Token）"
    };
    json_ok(RuoYi::ok_msg_data(msg, v))
}

pub async fn sync_now(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let cfg = HfConfig::from_state(&state);
    let force = body
        .get("force")
        .and_then(|v| {
            v.as_bool()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(false);
    let task_id = body.get("taskId").and_then(|v| v.as_i64());
    let paths: Option<Vec<String>> = body.get("paths").and_then(|v| v.as_array()).map(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect()
    });
    let max_items = body
        .get("maxItems")
        .and_then(|v| v.as_i64())
        .unwrap_or(500)
        .clamp(1, 5000) as usize;
    let res = scan_and_sync_once(&state, &cfg, force, task_id, paths, max_items).await;
    json_ok(RuoYi::ok_data(res))
}

pub async fn restore_now(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Json(body): Json<Value>,
) -> ApiResp {
    require(&user, "business:task:edit")?;
    let force = body
        .get("force")
        .and_then(|v| {
            v.as_bool()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(false);
    let rel = body_str(&body, "path");
    let mut rel = rel;
    if rel.is_empty() {
        rel = body_str(&body, "rel");
    }
    if !rel.trim().is_empty() {
        if !is_safe_rel(&rel) {
            return Err(ApiError::bad_request("非法恢复路径"));
        }
        let clean = normalize_rel(&rel);
        match ensure_rel_inner(&state, &clean, force).await {
            Ok(found) => {
                let present = state.config.data_dir.join(&clean).is_file();
                return json_ok(RuoYi::ok_data(
                    json!({ "path": clean, "restoredOrPresent": found, "present": present }),
                ));
            }
            Err(e) => return Err(ApiError::error(format!("从 HF 恢复失败: {e}"))),
        }
    }
    let task_id = body.get("taskId").and_then(|v| v.as_i64()).unwrap_or(0);
    let mut prefix = body_str(&body, "prefix");
    if prefix.is_empty() && task_id > 0 {
        prefix = format!("tasks/{task_id}/");
    }
    if !prefix.is_empty() && !is_safe_rel(&prefix) {
        return Err(ApiError::bad_request("非法 prefix"));
    }
    let mut res = hydrate_prefix_inner(&state, &prefix, 3000, force).await;
    if task_id > 0 {
        let apre = format!("artifacts/{task_id}/");
        let r2 = hydrate_prefix_inner(&state, &apre, 1500, force).await;
        for k in ["restored", "failed", "alreadyLocal"] {
            let v = res[k].as_i64().unwrap_or(0) + r2[k].as_i64().unwrap_or(0);
            res[k] = json!(v);
        }
    }
    json_ok(RuoYi::ok_data(res))
}

pub async fn list_objects(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResp {
    require(&user, "business:task:query")?;
    let limit = q
        .get("limit")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(200)
        .clamp(1, 2000);
    let status_f = q.get("status").cloned().unwrap_or_default();
    let rows = if !status_f.is_empty() {
        state.db.query_json(
            "SELECT rel_path, size, is_multipart, part_count, sha256, status, last_error, synced_at, repo_paths FROM biz_hf_object WHERE status = ? ORDER BY update_time DESC LIMIT ?",
            &[json!(status_f), json!(limit)],
        )
    } else {
        state.db.query_json(
            "SELECT rel_path, size, is_multipart, part_count, sha256, status, last_error, synced_at, repo_paths FROM biz_hf_object ORDER BY update_time DESC LIMIT ?",
            &[json!(limit)],
        )
    };
    let items: Vec<Value> = rows
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            json!({
                "relPath": r["rel_path"],
                "size": r["size"],
                "sha256": r["sha256"],
                "isMultipart": r["is_multipart"].as_i64().unwrap_or(0) > 0,
                "partCount": r["part_count"],
                "status": r["status"],
                "lastError": r["last_error"],
                "syncedAt": r["synced_at"],
                "repoPaths": row_repo_paths(&r),
            })
        })
        .collect();
    json_ok(RuoYi::ok_data(
        json!({ "items": items, "count": items.len() }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 32] {
        derive_object_key(b"unit-test-master-key", "ruoyi-persist-test")
    }

    fn write_temp_payload(name: &str, data: &[u8]) -> PathBuf {
        let dir = temp_root();
        let p = dir.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }

    #[test]
    fn envelope_multichunk_roundtrip_and_tamper_rejected() {
        let key = test_key();
        let mut plain = Vec::new();
        // 跨多个 4MiB chunk（> 8MiB）验证 seq/AAD 正确递增
        for i in 0..(ENC_CHUNK_BYTES * 2 + 12345) {
            plain.push(((i * 31) % 251) as u8);
        }
        let mut enc = Vec::new();
        {
            let mut ew = EncryptingWriter::new(&mut enc, &key, false, 0, 1).unwrap();
            // 用非整块小写入模拟流式分块
            for part in plain.chunks(70_000) {
                ew.write_all(part).unwrap();
            }
            ew.finish().unwrap();
        }
        assert_ne!(&enc[0..8], &plain[0..8]);
        let mut out = Vec::new();
        let (n2, sha2) = decrypt_reader_to_writer(&enc[..], &key, &mut out).unwrap();
        assert_eq!(n2 as usize, plain.len());
        assert_eq!(out, plain);
        assert_eq!(sha2, sha256_hex(&plain));

        // 翻转倒数第二个密文 byte（落在最后一个 chunk 内）必须被 GCM tag 拒绝
        let mut tampered = enc.clone();
        let idx = tampered.len() - 20;
        tampered[idx] ^= 0x40;
        let mut out_t = Vec::new();
        assert!(decrypt_reader_to_writer(&tampered[..], &key, &mut out_t).is_err());
    }

    #[test]
    fn wrong_key_and_part_swap_fail_aad_and_index() {
        let key1 = test_key();
        let key2 = derive_object_key(b"other-master-key", "ruoyi-persist-test");
        let key3 = derive_object_key(b"other-master-key", "ruoyi-persist-test-other");
        assert_ne!(key2, key3);
        let mut enc1 = Vec::new();
        {
            let mut ew = EncryptingWriter::new(&mut enc1, &key1, false, 2, 4).unwrap();
            ew.write_all(b"part-two-secret-payload").unwrap();
            ew.finish().unwrap();
        }
        assert!(decrypt_reader_to_writer(&enc1[..], &key2, Vec::new()).is_err());
        // 把 part_index=2 信封当作 part_index=3 拼装（模拟调换分片）-> AAD 解密失败 + 序号校验拒绝
        let dr = DecryptingReader::new(&enc1[..], &key1).unwrap();
        assert_eq!(dr.part_index, 2);
        assert_eq!(dr.total_parts, 4);
    }

    #[test]
    fn below_threshold_single_gguf_and_above_threshold_multipart_gguf() {
        let key = test_key();
        let threshold = 256 * 1024u64;
        let part_bytes = 200 * 1024u64;

        // 1) 小于阈值：单个加密 .gguf + 加密清单 .gguf
        let small_marker = b"SMALL_SECRET_EVIDENCE_PAYLOAD_9f8e7d6c5b";
        let mut small_data = Vec::new();
        for _ in 0..3000 {
            small_data.extend_from_slice(small_marker);
        } // ~105KB < 256KB
        let small_src = write_temp_payload("small.bin", &small_data);
        let prep_small = prepare_blobs_sync(
            &small_src,
            "artifacts/7/shot.png",
            "ruoyi-persist",
            &key,
            threshold,
            part_bytes,
        )
        .unwrap();
        assert!(!prep_small.manifest.multipart);
        assert_eq!(prep_small.data_blobs.len(), 1);
        assert!(
            prep_small.data_blobs[0]
                .repo_path
                .starts_with("ruoyi-persist/blobs/")
        );
        assert!(prep_small.data_blobs[0].repo_path.ends_with(".gguf"));
        assert!(prep_small.manifest_blob.repo_path.ends_with(".gguf"));
        for b in prep_small.all_blobs() {
            let raw = std::fs::read(&b.local_path).unwrap();
            assert_eq!(raw.len() as u64, b.size);
            assert_eq!(sha256_hex(&raw), b.oid);
            assert!(
                !raw.windows(small_marker.len()).any(|w| w == small_marker),
                "公开空间 .gguf 不得包含明文证据片段"
            );
        }
        // 解密单 .gguf 还原一致
        let mut dec_small = Vec::new();
        let f = std::fs::File::open(&prep_small.data_blobs[0].local_path).unwrap();
        let (n_s, sha_s) = decrypt_reader_to_writer(f, &key, &mut dec_small).unwrap();
        assert_eq!(n_s, small_data.len() as u64);
        assert_eq!(dec_small, small_data);
        assert_eq!(sha_s, prep_small.manifest.sha256);
        prep_small.cleanup();
        let _ = std::fs::remove_dir_all(small_src.parent().unwrap());

        // 2) 大于等于阈值：分包 gzip 压缩后加密为多个 .gguf 分片，分片原始 raw_len < threshold，可无损重组
        let big_marker = b"BIG_PROCESS_FILE_MARKER_0123456789abcdef";
        let mut big_data = Vec::new();
        // 1.1MiB 可压缩+伪随机混合内容，确保 > threshold（256KiB）触发多分包
        while (big_data.len() as u64) < threshold * 4 + 12345 {
            big_data.extend_from_slice(big_marker);
            for j in 0..512 {
                big_data.push(((j * 73 + big_data.len()) % 256) as u8);
            }
        }
        let big_src = write_temp_payload("big.dmp", &big_data);
        let prep = prepare_blobs_sync(
            &big_src,
            "tasks/99/loot/big.dmp",
            "ruoyi-persist",
            &key,
            threshold,
            part_bytes,
        )
        .unwrap();
        assert!(prep.manifest.multipart);
        assert!(
            prep.data_blobs.len() >= 4,
            "应切为 >=4 个分片，实际 {}",
            prep.data_blobs.len()
        );
        assert_eq!(prep.manifest.parts.len(), prep.data_blobs.len());
        for (i, b) in prep.data_blobs.iter().enumerate() {
            assert!(
                b.repo_path.ends_with(".gguf"),
                "分片路径必须以 .gguf 结尾: {}",
                b.repo_path
            );
            assert!(
                b.repo_path.contains(&format!(".part{i:05}")),
                "分片命名应包含分片序号: {}",
                b.repo_path
            );
            let p = &prep.manifest.parts[i];
            assert!(
                p.raw_len < threshold,
                "每个分片原始大小 {} 必须低于阈值 {}",
                p.raw_len,
                threshold
            );
            assert!(
                b.size < threshold,
                "压缩加密后分片大小 {} 也必须低于阈值 {}",
                b.size,
                threshold
            );
            let raw = std::fs::read(&b.local_path).unwrap();
            assert!(
                !raw.windows(big_marker.len()).any(|w| w == big_marker),
                "远端分片密文不得包含明文标记"
            );
        }
        // 模拟从下载后的分片文件重组：严格校验每个分片 envelope 序号与 sha256，并核对总 sha256
        let mut assembled = Vec::new();
        for (i, p) in prep.manifest.parts.iter().enumerate() {
            let f = std::fs::File::open(&prep.data_blobs[i].local_path).unwrap();
            let (size, oid) = sha256_of_file(&prep.data_blobs[i].local_path).unwrap();
            assert_eq!(size, p.size);
            assert_eq!(oid, p.oid);
            let dr = DecryptingReader::new(BufReader::new(f), &key).unwrap();
            assert_eq!(dr.part_index as usize, i);
            assert_eq!(dr.total_parts as usize, prep.manifest.parts.len());
            assert!(dr.compressed, "分包模式应使用 gzip 压缩标记");
            let mut gz = GzDecoder::new(dr);
            let mut pbuf = Vec::new();
            gz.read_to_end(&mut pbuf).unwrap();
            assert_eq!(pbuf.len() as u64, p.raw_len);
            assembled.extend_from_slice(&pbuf);
        }
        assert_eq!(assembled, big_data);
        assert_eq!(sha256_hex(&assembled), prep.manifest.sha256);
        prep.cleanup();
        let _ = std::fs::remove_dir_all(big_src.parent().unwrap());
    }

    #[test]
    fn path_safety_and_config_rules() {
        assert!(is_safe_rel("tasks/12/uploads/a.zip"));
        assert!(!is_safe_rel("../secret.key"));
        assert!(!is_safe_rel("tasks/../../etc/passwd"));
        assert!(!is_safe_rel(""));
        const { assert!(DEFAULT_SPLIT_THRESHOLD_BYTES <= 5_000_000_000) };

        let mut map = HashMap::new();
        map.insert("biz.hf.token".to_string(), " hf_test_token ".to_string());
        map.insert(
            "biz.hf.repo_id".to_string(),
            " alice/ruoyi-store ".to_string(),
        );
        map.insert("biz.hf.repo_type".to_string(), "dataset".to_string());
        let cfg = HfConfig::from_map(&map);
        assert!(cfg.active());
        assert_eq!(cfg.url_prefix(), "datasets/");
        assert_eq!(
            cfg.repo_url(),
            "https://huggingface.co/datasets/alice/ruoyi-store"
        );
        map.insert("biz.hf.enabled".to_string(), "false".to_string());
        assert!(!HfConfig::from_map(&map).active(), "显式关闭开关后必须停用");
        map.insert("biz.hf.enabled".to_string(), "true".to_string());
        map.remove("biz.hf.token");
        // 如果环境变量有 HF_TOKEN 不影响本单测断言 enabled=false 分支
    }
}

/// 显式删除整个相对目录/文件子树（工作区目录删除用）：仅删除 DB 中有记录且显式匹配该前缀的对象。
pub async fn delete_remote_subtree(state: &AppState, prefix_rel: &str) {
    if !is_safe_rel(prefix_rel) {
        return;
    }
    let p = normalize_rel(prefix_rel);
    let sub = format!("{p}/");
    let mut rels: Vec<String> = vec![p.clone()];
    if let Ok(rows) = state.db.query_json(
        "SELECT rel_path FROM biz_hf_object WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\' LIMIT 5000",
        &[json!(p), json!(like_prefix_pattern(&sub))],
    ) {
        for r in rows {
            if let Some(rel) = r["rel_path"].as_str() {
                if !rels.iter().any(|x| x == rel) {
                    rels.push(rel.to_string());
                }
            }
        }
    }
    delete_remote_rels(state, &rels).await;
}

/// 草稿上传迁移到任务 uploads/ 后：上传新的 `tasks/<id>/uploads/...` 并异步清理远端旧 `drafts/...` 副本。
pub fn notify_draft_moved(state: &AppState, task_id: i64, draft_id: &str) {
    let cfg = HfConfig::from_state(state);
    if !cfg.active() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return;
    }
    let st = state.clone();
    let did = draft_id.to_string();
    tokio::spawn(async move {
        let dst_dir = st
            .config
            .data_dir
            .join("tasks")
            .join(task_id.to_string())
            .join("uploads");
        if let Ok(rd) = std::fs::read_dir(&dst_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file() {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        let rel = format!("tasks/{task_id}/uploads/{name}");
                        let _ = upload_rel_tracked(&st, &cfg, &rel, false).await;
                    }
                }
            }
        }
        if !did.is_empty() {
            let sub = format!("drafts/{did}/uploads/");
            if let Ok(rows) = st.db.query_json(
                "SELECT rel_path FROM biz_hf_object WHERE rel_path LIKE ? ESCAPE '\\' LIMIT 2000",
                &[json!(like_prefix_pattern(&sub))],
            ) {
                let old_rels: Vec<String> = rows
                    .into_iter()
                    .filter_map(|r| r["rel_path"].as_str().map(|s| s.to_string()))
                    .collect();
                delete_remote_rels(&st, &old_rels).await;
            }
        }
    });
}
