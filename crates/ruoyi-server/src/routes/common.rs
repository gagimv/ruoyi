//! 文件与工具接口：`/common/upload` `/common/uploads` `/common/download` `/common/download/resource`
//! 手动解析 multipart/form-data（避免额外依赖），上传文件落到数据目录 `upload/YYYY/MM/DD/`。
use crate::auth::CurrentUser;
use crate::state::AppState;
use crate::util::{ApiResp, json_ok};
use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE, HOST};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use ruoyi_core::response::{ApiError, RuoYi};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::Path;

pub(crate) struct MultipartPart {
    pub(crate) name: String,
    pub(crate) filename: Option<String>,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_multipart(
    content_type: &str,
    body: &[u8],
) -> Result<Vec<MultipartPart>, ApiError> {
    let boundary = content_type
        .split(';')
        .filter_map(|seg| seg.trim().strip_prefix("boundary="))
        .next()
        .map(|b| b.trim_matches('"').to_string())
        .ok_or_else(|| ApiError::bad_request("缺少 multipart boundary"))?;
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = 0usize;
    // 找到第一个 boundary
    while pos < body.len() {
        let Some(rel) = find_subslice(&body[pos..], delim_bytes) else {
            break;
        };
        let start = pos + rel + delim_bytes.len();
        if start + 2 <= body.len() && &body[start..start + 2] == b"--" {
            break;
        }
        // 跳过 boundary 后的 CRLF
        let mut cursor = start;
        if cursor + 2 <= body.len() && &body[cursor..cursor + 2] == b"\r\n" {
            cursor += 2;
        }
        let Some(next_rel) = find_subslice(&body[cursor..], delim_bytes) else {
            break;
        };
        let part_end = cursor + next_rel;
        let part = &body[cursor..part_end];
        // 去掉结尾 CRLF
        let part = if part.len() >= 2 && &part[part.len() - 2..] == b"\r\n" {
            &part[..part.len() - 2]
        } else {
            part
        };
        if let Some(sep) = find_subslice(part, b"\r\n\r\n") {
            let headers_raw = String::from_utf8_lossy(&part[..sep]);
            let data = part[sep + 4..].to_vec();
            let mut name = String::new();
            let mut filename = None;
            for line in headers_raw.lines() {
                let lower = line.to_lowercase();
                if lower.starts_with("content-disposition:") {
                    for piece in line.split(';') {
                        let piece = piece.trim();
                        if let Some(v) = piece.strip_prefix("name=") {
                            name = v.trim_matches('"').to_string();
                        } else if let Some(v) = piece.strip_prefix("filename=") {
                            filename = Some(v.trim_matches('"').to_string());
                        }
                    }
                }
            }
            if !name.is_empty() || filename.is_some() {
                parts.push(MultipartPart {
                    name,
                    filename,
                    data,
                });
            }
        }
        pos = part_end;
    }
    if parts.is_empty() {
        return Err(ApiError::bad_request("未找到有效的 multipart 文件字段"));
    }
    Ok(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn sanitize_ext(filename: &str) -> String {
    Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            e.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .take(10)
                .collect::<String>()
        })
        .unwrap_or_default()
}

fn save_upload(
    state: &AppState,
    headers: &HeaderMap,
    filename: &str,
    data: &[u8],
) -> Result<Value, ApiError> {
    let now = chrono::Local::now();
    let rel_dir = format!(
        "upload/{}/{}/{}",
        now.format("%Y"),
        now.format("%m"),
        now.format("%d")
    );
    let dir = state.config.data_dir.join(&rel_dir);
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::error(format!("创建上传目录失败: {e}")))?;
    let ext = sanitize_ext(filename);
    let new_name = if ext.is_empty() {
        uuid::Uuid::new_v4().simple().to_string()
    } else {
        format!("{}.{}", uuid::Uuid::new_v4().simple(), ext)
    };
    std::fs::write(dir.join(&new_name), data)
        .map_err(|e| ApiError::error(format!("写入文件失败: {e}")))?;
    let file_name = format!("{rel_dir}/{new_name}");
    crate::hf_persist::enqueue_kick(state, vec![file_name.clone()]);
    let url = if !state.config.public_base_url.is_empty() {
        format!(
            "{}/profile/{file_name}",
            state.config.public_base_url.trim_end_matches('/')
        )
    } else {
        let host = headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(&state.config.addr);
        let proto = crate::util::forwarded_proto(headers);
        format!("{proto}://{host}/profile/{file_name}")
    };
    Ok(json!({
        "fileName": file_name,
        "newFileName": new_name,
        "originalFilename": filename,
        "url": url,
        "size": data.len()
    }))
}

/// POST /common/upload
pub async fn upload(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResp {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = parse_multipart(&ct, &body)?;
    let part = parts
        .iter()
        .find(|p| p.name == "file" && p.filename.is_some())
        .or_else(|| parts.iter().find(|p| p.filename.is_some()))
        .ok_or_else(|| ApiError::bad_request("缺少文件字段 file"))?;
    let filename = part.filename.clone().unwrap_or_else(|| "upload.bin".into());
    let info = save_upload(&state, &headers, &filename, &part.data)?;
    let mut extra = info.as_object().cloned().unwrap_or_default();
    extra.insert("msg".into(), json!("操作成功"));
    extra.insert("code".into(), json!(200));
    json_ok(Value::Object(extra))
}

/// POST /common/uploads
pub async fn uploads(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResp {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = parse_multipart(&ct, &body)?;
    let mut items = Vec::new();
    for p in parts.iter().filter(|p| p.filename.is_some()) {
        let filename = p.filename.clone().unwrap_or_else(|| "upload.bin".into());
        items.push(save_upload(&state, &headers, &filename, &p.data)?);
    }
    if items.is_empty() {
        return Err(ApiError::bad_request("未上传任何文件"));
    }
    json_ok(RuoYi::ok_extra(
        json!({ "data": items, "urls": items.iter().map(|i| i["url"].clone()).collect::<Vec<_>>() }),
    ))
}

async fn file_download(
    state: &AppState,
    file_name: &str,
    _delete: bool,
) -> Result<Response, ApiError> {
    let clean = file_name.trim().replace('\\', "/");
    if clean.is_empty() || clean.contains("..") || clean.contains(':') {
        return Err(ApiError::bad_request("非法的文件路径"));
    }
    let rel_under_root = clean.trim_start_matches('/');
    // 仅允许平台上传目录内的文件：upload/... 直接挂到 data_dir，其余裸文件名挂到 data_dir/upload。
    let rel = if rel_under_root.starts_with("upload/") {
        rel_under_root.to_string()
    } else {
        format!("upload/{rel_under_root}")
    };
    let root = state.config.data_dir.join("upload");
    let root_canon = root
        .canonicalize()
        .map_err(|_| ApiError::not_found("文件不存在"))?;
    let candidate = state.config.data_dir.join(&rel);
    let path = candidate
        .canonicalize()
        .map_err(|_| ApiError::not_found("文件不存在"))?;
    if !path.starts_with(&root_canon) || !path.is_file() {
        return Err(ApiError::not_found("文件不存在"));
    }
    let data = tokio::fs::read(&path)
        .await
        .map_err(|e| ApiError::error(format!("读取文件失败: {e}")))?;
    let name_raw = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin");
    let name: String = name_raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let mime = mime_guess::from_path(&name)
        .first_or_octet_stream()
        .to_string();
    Ok((
        StatusCode::OK,
        [
            (CONTENT_TYPE, mime),
            (
                CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        data,
    )
        .into_response())
}

/// GET /common/download?fileName=...
pub async fn download(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let file_name = q.get("fileName").cloned().unwrap_or_default();
    file_download(&state, &file_name, false).await
}

/// GET /common/download/resource?resource=...
pub async fn download_resource(
    State(state): State<AppState>,
    Extension(_user): Extension<CurrentUser>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let file_name = q
        .get("resource")
        .or_else(|| q.get("fileName"))
        .cloned()
        .unwrap_or_default();
    file_download(&state, &file_name, false).await
}
