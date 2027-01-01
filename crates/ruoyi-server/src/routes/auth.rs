//! 登录认证接口（SysLoginController 对齐）：验证码、登录、退出、用户信息、动态路由。

use crate::auth::CurrentUser;
use crate::state::{AppState, SessionInfo};
use crate::util::{
    ApiResp, body_str, client_ip, db_err, json_ok, parse_client, random_client, random_ip,
};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::header::USER_AGENT;
use axum::{Extension, Json};
use base64::Engine;
use ruoyi_core::crypto::{JwtClaims, jwt_encode, verify_password};
use ruoyi_core::response::{ApiError, RuoYi};
use ruoyi_core::time::{now_string, now_ts};
use serde::Deserialize;
use serde_json::{Value, json};

const CHARSET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// GET /captchaImage
pub async fn captcha_image(State(state): State<AppState>, headers: HeaderMap) -> ApiResp {
    let enabled = state
        .db
        .config_by_key("sys.account.captchaEnabled")
        .ok()
        .flatten()
        .map(|v| v != "false" && v != "0")
        .unwrap_or(state.config.captcha_enabled);
    if !enabled {
        return json_ok(RuoYi::ok_extra(json!({
            "captchaEnabled": false,
            "uuid": "",
            "img": ""
        })));
    }
    let rnd = uuid::Uuid::new_v4();
    let bytes = rnd.as_bytes();
    let mut code = String::new();
    for i in 0..4 {
        let idx = (bytes[i] as usize + bytes[i + 4] as usize * 31) % CHARSET.len();
        code.push(CHARSET[idx] as char);
    }
    let ip = client_ip(&headers);
    if !rl_allow(&state, &format!("cap-ip:{ip}"), 40, 60) {
        return Err(ApiError::new(429, "验证码获取过于频繁，请稍后再试"));
    }
    let uuid = state.captcha.issue(&code);
    let svg = render_captcha_svg(&code);
    let img = format!(
        "data:image/svg+xml;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(svg.as_bytes())
    );
    json_ok(RuoYi::ok_extra(json!({
        "captchaEnabled": true,
        "uuid": uuid,
        "img": img
    })))
}

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub uuid: String,
}

fn captcha_stroke_spec(ch: char) -> &'static str {
    match ch {
        '2' => "0,4 3,0 7,0 10,4 0,16 10,16",
        '3' => "0,1 7,0 10,4 4,7 10,10 7,16 0,15",
        '4' => "7,16 7,0 0,11 10,11",
        '5' => "10,0 0,0 0,7 7,7 10,10 8,15 0,16",
        '6' => "9,1 3,0 0,7 0,13 3,16 8,16 10,12 8,8 0,8",
        '7' => "0,0 10,0 3,16",
        '8' => "2,7 0,3 3,0 7,0 10,3 8,7 2,9 0,13 3,16 7,16 10,13 8,9 2,7",
        '9' => "10,8 2,8 0,4 3,0 7,0 10,4 10,9 7,16 2,15",
        'A' => "0,16 5,0 10,16;2,10 8,10",
        'B' => "0,16 0,0 7,0 10,3 7,7 0,7;7,7 10,11 7,16 0,16",
        'C' => "10,2 6,0 3,1 0,6 0,10 3,15 6,16 10,14",
        'D' => "0,4 3,0 7,0 10,4 10,12 7,16 3,16 0,12 0,4",
        'E' => "10,0 0,0 0,16 10,16;0,8 7,8",
        'F' => "10,0 0,0 0,16;0,8 7,8",
        'G' => "10,3 6,0 2,1 0,6 0,11 3,16 8,16 10,12 10,9 5,9",
        'H' => "0,0 0,16;10,0 10,16;0,8 10,8",
        'J' => "8,0 8,12 5,16 1,15 0,11",
        'K' => "0,0 0,16;9,0 0,9 10,16",
        'L' => "0,0 0,16 10,16",
        'M' => "0,16 0,0 5,8 10,0 10,16",
        'N' => "0,16 0,0 10,16 10,0",
        'P' => "0,16 0,0 7,0 10,4 7,8 0,8",
        'Q' => "0,4 3,0 7,0 10,4 10,11 7,15 3,15 0,11 0,4;6,11 11,17",
        'R' => "0,16 0,0 7,0 10,4 7,8 0,8;4,8 10,16",
        'S' => "10,2 6,0 2,1 0,4 2,7 8,9 10,12 8,15 3,16 0,14",
        'T' => "0,0 10,0;5,0 5,16",
        'U' => "0,0 0,12 3,16 7,16 10,12 10,0",
        'V' => "0,0 5,16 10,0",
        'W' => "0,0 2,16 5,7 8,16 10,0",
        'X' => "0,0 10,16;10,0 0,16",
        'Y' => "0,0 5,8 10,0;5,8 5,16",
        'Z' => "0,0 10,0 0,16 10,16",
        _ => "",
    }
}

/// 渲染防 OCR 验证码 SVG：纯矢量笔画 `<path>`（不输出 `<text>` 节点，正则无法直接提取答案），
/// 叠加随机旋转/坐标抖动/多色笔画/背景贝塞尔干扰曲线与噪点；保持 120x40 与 data:image/svg+xml 输出契约。
fn render_captcha_svg(code: &str) -> String {
    let palette = ["#263849", "#4b2e2a", "#1f4d3d", "#3d2d5c", "#5c4a1d"];
    struct CapRng(u64);
    impl CapRng {
        fn next_u32(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 16) as u32
        }
        fn unit(&mut self, max: f32) -> f32 {
            (self.next_u32() % 10_000) as f32 / 10_000.0 * max
        }
        fn pick(&mut self, arr: &[&'static str]) -> &'static str {
            arr[(self.next_u32() as usize) % arr.len()]
        }
    }
    let init_seed =
        (now_ts().max(0) as u64) ^ (uuid::Uuid::new_v4().as_u128() as u64) ^ 0x9e37_79b9_7f4a_7c15;
    let mut rng = CapRng(init_seed);
    let mut svg = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"120\" height=\"40\" viewBox=\"0 0 120 40\">",
    );
    svg.push_str("<rect width=\"120\" height=\"40\" fill=\"#f5f7fa\"/>");
    for _ in 0..20 {
        let cx = rng.unit(120.0);
        let cy = rng.unit(40.0);
        let r = 0.6 + rng.unit(0.8);
        let col = rng.pick(&palette);
        svg.push_str(&format!(
            "<circle cx=\"{cx:.2}\" cy=\"{cy:.2}\" r=\"{r:.2}\" fill=\"{col}\" opacity=\"0.28\"/>"
        ));
    }
    for _ in 0..4 {
        let x1 = rng.unit(20.0);
        let y1 = rng.unit(40.0);
        let cx1 = 20.0 + rng.unit(40.0);
        let cy1 = rng.unit(40.0);
        let cx2 = 60.0 + rng.unit(40.0);
        let cy2 = rng.unit(40.0);
        let x2 = 100.0 + rng.unit(20.0);
        let y2 = rng.unit(40.0);
        let col = rng.pick(&palette);
        svg.push_str(&format!(
            "<path d=\"M{x1:.1},{y1:.1} C{cx1:.1},{cy1:.1} {cx2:.1},{cy2:.1} {x2:.1},{y2:.1}\" stroke=\"{col}\" stroke-width=\"0.9\" fill=\"none\" opacity=\"0.42\"/>"
        ));
    }
    for (i, ch) in code.chars().enumerate() {
        let spec = captcha_stroke_spec(ch);
        if spec.is_empty() {
            continue;
        }
        let sx = 13.0 + (i as f32) * 25.0 + (rng.unit(3.0) - 1.5);
        let sy = 11.0 + (rng.unit(5.0) - 2.5);
        let rot = (rng.unit(40.0) - 20.0).to_radians();
        let (sin_r, cos_r) = rot.sin_cos();
        let scx = 0.92 + rng.unit(0.14);
        let scy = 0.92 + rng.unit(0.14);
        let col = rng.pick(&palette);
        let w = 2.3 + rng.unit(0.7);
        for seg in spec.split(';') {
            let mut d = String::from("M");
            let mut first = true;
            for pair in seg.split_whitespace() {
                let Some((xs, ys)) = pair.split_once(',') else {
                    continue;
                };
                let (Ok(px), Ok(py)) = (xs.parse::<f32>(), ys.parse::<f32>()) else {
                    continue;
                };
                let ux = (px - 5.0) * scx;
                let uy = (py - 8.0) * scy;
                let rx = ux * cos_r - uy * sin_r;
                let ry = ux * sin_r + uy * cos_r;
                let fx = sx + rx + (rng.unit(1.2) - 0.6);
                let fy = sy + ry + (rng.unit(1.2) - 0.6);
                if !first {
                    d.push_str(" L");
                }
                first = false;
                d.push_str(&format!("{fx:.1},{fy:.1}"));
            }
            if !first {
                svg.push_str(&format!(
                    "<path d=\"{d}\" stroke=\"{col}\" stroke-width=\"{w:.2}\" fill=\"none\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>"
                ));
            }
        }
    }
    for _ in 0..2 {
        let sx0 = rng.unit(15.0);
        let cy0 = rng.unit(40.0);
        let x2 = 105.0 + rng.unit(15.0);
        let col = rng.pick(&palette);
        svg.push_str(&format!(
            "<path d=\"M{sx0:.1},15 Q60,{cy0:.1} {x2:.1},22\" stroke=\"{col}\" stroke-width=\"0.8\" fill=\"none\" opacity=\"0.35\"/>"
        ));
    }
    svg.push_str("</svg>");
    svg
}

/// POST /login
pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResp {
    let ip = client_ip(&headers);
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (browser, os) = parse_client(ua);
    let username = body.username.trim().to_string();
    // 防凭据喷洒：IP 请求限速置于验证码校验之前，防止攻击者用错误验证码无限刷接口；另设 IP 维度失败累计封禁。
    if !rl_allow(&state, &format!("ip:{ip}"), 30, 300) {
        log_login(&state, &username, "1", "登录请求过于频繁");
        return Err(ApiError::new(429, "登录请求过于频繁，请稍后再试"));
    }
    let spray_block = ip_spray_blocked_secs(&state, &ip);
    if spray_block > 0 {
        log_login(&state, &username, "1", "触发防喷洒IP临时封禁");
        return Err(ApiError::new(
            429,
            format!("登录失败次数过多，当前 IP 已被临时限制，请 {spray_block} 秒后重试"),
        ));
    }

    let captcha_enabled = state
        .db
        .config_by_key("sys.account.captchaEnabled")
        .ok()
        .flatten()
        .map(|v| v != "false" && v != "0")
        .unwrap_or(state.config.captcha_enabled);
    if captcha_enabled {
        if body.uuid.trim().is_empty() || body.code.trim().is_empty() {
            note_ip_failure(&state, &ip);
            log_login(&state, &username, "1", "验证码不能为空");
            return Err(ApiError::new(500, "验证码不能为空"));
        }
        if !state.captcha.verify(&body.uuid, &body.code) {
            note_ip_failure(&state, &ip);
            log_login(&state, &username, "1", "验证码错误");
            return Err(ApiError::new(500, "验证码错误"));
        }
    }
    if username.is_empty() || body.password.is_empty() {
        return Err(ApiError::bad_request("用户名和密码不能为空"));
    }
    // 登录限速：单 IP 5 分钟内最多 30 次尝试（已前置）；单账号连续失败 5 次锁定 15 分钟
    let locked = login_locked_secs(&state, &username);
    if locked > 0 {
        log_login(&state, &username, "1", "账号已锁定");
        return Err(ApiError::new(
            429,
            format!("登录失败次数过多，账号已锁定，请 {locked} 秒后重试"),
        ));
    }
    let Some(auth) = state.db.get_user_auth(&username).map_err(db_err)? else {
        return Err(fail_login(&state, &username, &ip, "用户不存在/密码错误"));
    };
    if auth["delFlag"].as_str().unwrap_or("0") != "0" {
        log_login(&state, &username, "1", "用户已注销");
        return Err(ApiError::new(500, "用户已注销"));
    }
    let hash = auth["password"].as_str().unwrap_or("");
    if !verify_password(&body.password, hash) {
        return Err(fail_login(&state, &username, &ip, "密码错误"));
    }
    clear_login_failures(&state, &username);
    clear_ip_failures(&state, &ip);
    if auth["status"].as_str().unwrap_or("0") == "1" {
        log_login(&state, &username, "1", "用户已停用");
        return Err(ApiError::new(500, "用户已停用"));
    }
    let user_id = auth["userId"].as_i64().unwrap_or(0);
    let nick_name = auth["nickName"].as_str().unwrap_or("").to_string();
    let dept_id = auth["deptId"].as_i64().unwrap_or(0);
    let dept_name = state
        .db
        .get_dept(dept_id)
        .ok()
        .flatten()
        .and_then(|d| {
            d.get("deptName")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();

    // MFA 第二因子：启用后先返回短时挑战票据，由 POST /mfa/verify 校验 TOTP 后再签发 JWT
    let mfa_enabled = state
        .db
        .query_i64(
            "SELECT mfa_enabled FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .unwrap_or(0)
        != 0;
    if mfa_enabled {
        let mfa_token = state.mfa.issue(user_id);
        return json_ok(RuoYi::ok_extra(json!({
            "msg": "需要 MFA 验证码",
            "mfaRequired": true,
            "mfaToken": mfa_token,
            "token": Value::Null
        })));
    }
    let token = create_session_for_user(
        &state, &headers, user_id, &username, &nick_name, dept_id, &dept_name,
    )?;
    let _ = state.db.update_user_login(user_id, &ip);
    log_login(&state, &username, "0", "登录成功");
    crate::audit::record(
        &state,
        &username,
        "login_success",
        &ip,
        json!({ "browser": browser, "os": os }),
    );
    state
        .counters
        .logins
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    json_ok(RuoYi::ok_extra(json!({ "token": token })))
}

/// 为已通过认证（口令或 MFA）的用户创建 PostgreSQL 会话并签发 HS512 JWT。
pub fn create_session_for_user(
    state: &AppState,
    _headers: &HeaderMap,
    user_id: i64,
    username: &str,
    nick_name: &str,
    dept_id: i64,
    dept_name: &str,
) -> Result<String, ApiError> {
    // 在线用户（sys_session）只落库随机假 IP / 浏览器 / 系统，响应层再统一打码为 *
    let ip = random_ip();
    let (browser, os) = random_client();
    let token_id = uuid::Uuid::new_v4().simple().to_string();
    let iat = now_ts();
    let exp = iat + state.config.token_expire_minutes.max(1) * 60;
    let claims = JwtClaims {
        sub: username.to_string(),
        login_user_key: token_id.clone(),
        iat,
        exp,
    };
    let token = jwt_encode(&claims, state.config.jwt_secret.as_bytes());
    let login_time = now_string();
    state
        .tokens
        .insert(SessionInfo {
            token_id,
            user_id,
            user_name: username.to_string(),
            nick_name: nick_name.to_string(),
            dept_id,
            dept_name: dept_name.to_string(),
            ipaddr: ip,
            login_location: "内网IP".into(),
            browser,
            os,
            login_time,
            expire_at: exp,
            token: token.clone(),
        })
        .map_err(db_err)?;
    Ok(token)
}

/// POST /mfa/verify — 校验 MFA 挑战票据 + 6 位 TOTP，签发 JWT（公开接口，无需登录）
/// POST /mfa/verify — 校验 MFA 挑战票据 + 6 位 TOTP 或一次性恢复码，签发 JWT（公开接口，含 IP 限速与 5 次尝试上限）
pub async fn mfa_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResp {
    let ip = client_ip(&headers);
    if !rl_allow(&state, &format!("mfa-ip:{ip}"), 40, 300) {
        return Err(ApiError::new(429, "MFA 验证请求过于频繁，请稍后再试"));
    }
    let mfa_token = body_str(&body, "mfaToken");
    let code = body_str(&body, "code").trim().to_string();
    let Some(user_id) = state.mfa.peek(&mfa_token) else {
        return Err(ApiError::bad_request(
            "MFA 挑战票据无效或已过期，请重新登录",
        ));
    };
    let Some(row) = state
        .db
        .query_one(
            "SELECT user_name AS u, nick_name AS n, dept_id AS d, mfa_secret AS s, mfa_enabled AS me, mfa_recovery_codes AS rc, status AS st FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .map_err(db_err)?
    else {
        state.mfa.consume(&mfa_token);
        return Err(ApiError::new(500, "用户不存在"));
    };
    if row["st"].as_str().unwrap_or("0") == "1" {
        state.mfa.consume(&mfa_token);
        return Err(ApiError::new(500, "用户已停用"));
    }
    if row["me"].as_i64().unwrap_or(0) == 0 {
        state.mfa.consume(&mfa_token);
        return Err(ApiError::bad_request("该账号未启用 MFA，请重新登录"));
    }
    let raw_secret = row["s"].as_str().unwrap_or("");
    let secret = if crate::secret::is_encrypted(raw_secret) {
        crate::secret::decrypt(&state.config, raw_secret)
    } else {
        raw_secret.to_string()
    };
    let step = now_ts().max(0) as u64 / 30;
    let mut ok = false;
    let mut used_recovery = false;
    if code.chars().count() == 6 && code.chars().all(|c| c.is_ascii_digit()) {
        for delta in [-1i64, 0, 1] {
            let s = (step as i64 + delta).max(0) as u64;
            if let Some(expect) = ruoyi_core::totp::totp_code(&secret, s, 6) {
                if expect == code {
                    ok = true;
                    break;
                }
            }
        }
    }
    if !ok {
        // 一次性恢复码：库内保存 sha256 摘要 JSON 数组，命中即移除作废
        let mut hashes: Vec<String> = row["rc"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let norm = code.to_ascii_uppercase().replace(' ', "");
        if !norm.is_empty() {
            let h = ruoyi_core::crypto::sha256_hex(norm.as_bytes());
            if let Some(pos) = hashes.iter().position(|x| x == &h) {
                hashes.remove(pos);
                state
                    .db
                    .execute(
                        "UPDATE sys_user SET mfa_recovery_codes = ? WHERE user_id = ?",
                        &[json!(hashes), json!(user_id)],
                    )
                    .map_err(db_err)?;
                ok = true;
                used_recovery = true;
            }
        }
    }
    if !ok {
        let remain = state.mfa.record_fail(&mfa_token);
        log_login(
            &state,
            row["u"].as_str().unwrap_or(""),
            "1",
            "MFA 验证码错误",
        );
        if remain == 0 {
            return Err(ApiError::new(429, "MFA 验证失败次数过多，请重新登录"));
        }
        return Err(ApiError::new(
            500,
            format!("MFA 验证码错误（剩余尝试 {remain} 次）"),
        ));
    }
    state.mfa.consume(&mfa_token);
    let username = row["u"].as_str().unwrap_or("");
    let nick_name = row["n"].as_str().unwrap_or("");
    let dept_id = row["d"].as_i64().unwrap_or(0);
    let dept_name = state
        .db
        .get_dept(dept_id)
        .ok()
        .flatten()
        .and_then(|d| {
            d.get("deptName")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let token = create_session_for_user(
        &state, &headers, user_id, username, nick_name, dept_id, &dept_name,
    )?;
    let ua = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (browser, os) = parse_client(ua);
    let _ = state.db.update_user_login(user_id, &ip);
    clear_ip_failures(&state, &ip);
    log_login(
        &state,
        username,
        "0",
        if used_recovery {
            "恢复码 MFA 登录成功"
        } else {
            "MFA 登录成功"
        },
    );
    crate::audit::record(
        &state,
        username,
        "login_success_mfa",
        &ip,
        json!({ "browser": browser, "os": os, "recoveryCode": used_recovery }),
    );
    json_ok(RuoYi::ok_extra(
        json!({ "token": token, "usedRecoveryCode": used_recovery }),
    ))
}

/// POST /logout — 注销当前会话（JWT 会话立即失效）
pub async fn logout(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    state.tokens.remove(&user.token_id);
    crate::audit::record(&state, &user.user_name, "logout", &user.token_id, json!({}));
    json_ok(RuoYi::ok_msg("退出成功"))
}

/// GET /getInfo — 当前用户信息 + 角色 + 权限（平铺 user/roles/permissions）
pub async fn get_info(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let mut u = state
        .db
        .get_user(user.user_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| json!({}));
    if let Some(o) = u.as_object_mut() {
        o.insert("admin".into(), json!(user.admin));
        o.insert("userId".into(), json!(user.user_id));
        o.insert("userName".into(), json!(user.user_name));
        o.insert("nickName".into(), json!(user.nick_name));
        o.insert("deptId".into(), json!(user.dept_id));
        o.insert("deptName".into(), json!(user.dept_name));
        o.remove("password");
    }
    json_ok(RuoYi::ok_extra(json!({
        "user": u,
        "roles": user.roles,
        "permissions": user.permissions
    })))
}

/// GET /getRouters — 动态路由树（按当前用户菜单权限过滤；顶层目录 component=Layout）
pub async fn get_routers(
    State(state): State<AppState>,
    Extension(user): Extension<CurrentUser>,
) -> ApiResp {
    let ids = state
        .db
        .list_user_menu_ids(user.user_id)
        .unwrap_or_default();
    let rows = state
        .db
        .query_json(
            "SELECT menu_id AS menuId, menu_name AS menuName, parent_id AS parentId, order_num AS orderNum, path, component, menu_type AS menuType, icon, perms FROM sys_menu WHERE status = '0' AND menu_type IN ('M','C') ORDER BY parent_id ASC, order_num ASC",
            &[],
        )
        .unwrap_or_default();
    let visible: Vec<Value> = rows
        .into_iter()
        .filter(|r| ids.contains(&r["menuId"].as_i64().unwrap_or(0)))
        .collect();
    fn build(rows: &[Value], parent: i64) -> Vec<Value> {
        let mut out = Vec::new();
        for r in rows {
            if r["parentId"].as_i64().unwrap_or(0) != parent {
                continue;
            }
            let id = r["menuId"].as_i64().unwrap_or(0);
            let is_dir = r["menuType"].as_str().unwrap_or("C") == "M";
            let path = r["path"].as_str().unwrap_or("");
            let full_path = if parent == 0 && is_dir {
                format!("/{path}")
            } else {
                path.to_string()
            };
            let component = if is_dir {
                "Layout".to_string()
            } else {
                r["component"].as_str().unwrap_or("").to_string()
            };
            let children = build(rows, id);
            let mut node = json!({
                "name": format!("Menu{id}"),
                "path": full_path,
                "hidden": false,
                "component": component,
                "meta": {
                    "title": r["menuName"].as_str().unwrap_or(""),
                    "icon": r["icon"].as_str().unwrap_or(""),
                    "noCache": false
                }
            });
            if !children.is_empty() {
                if let Some(o) = node.as_object_mut() {
                    o.insert("children".into(), Value::Array(children));
                    o.insert("redirect".into(), json!("noRedirect"));
                }
            }
            out.push(node);
        }
        out
    }
    let routers = build(&visible, 0);
    json_ok(RuoYi::ok_data(Value::Array(routers)))
}

/// 校验旧口令（修改密码时使用）。
pub fn verify_old_password(state: &AppState, user_id: i64, old_pwd: &str) -> Result<(), ApiError> {
    let hash = state
        .db
        .query_one(
            "SELECT password FROM sys_user WHERE user_id = ?",
            &[json!(user_id)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["password"].as_str().map(|s| s.to_string()))
        .unwrap_or_default();
    if !verify_password(old_pwd, &hash) {
        return Err(ApiError::new(500, "修改密码失败，旧密码错误"));
    }
    Ok(())
}

/// 口令强度策略：长度 8-64，且同时包含字母与数字。
pub fn validate_password(pwd: &str) -> Result<(), String> {
    let n = pwd.chars().count();
    if !(8..=64).contains(&n) {
        return Err("密码长度需为 8-64 个字符".into());
    }
    let has_letter = pwd.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = pwd.chars().any(|c| c.is_ascii_digit());
    if !(has_letter && has_digit) {
        return Err("密码需同时包含字母与数字".into());
    }
    Ok(())
}

pub(crate) fn rl_allow(state: &AppState, key: &str, max: usize, window_s: i64) -> bool {
    let now = now_ts();
    let mut map = state.login_rl.lock();
    let e = map.entry(key.to_string()).or_default();
    e.retain(|t| now - *t < window_s);
    if e.len() >= max {
        return false;
    }
    e.push(now);
    true
}

fn login_locked_secs(state: &AppState, username: &str) -> i64 {
    let now = now_ts();
    state
        .db
        .query_one(
            "SELECT locked_until AS lu FROM sys_login_lock WHERE user_name = ?",
            &[json!(username)],
        )
        .ok()
        .flatten()
        .and_then(|r| r["lu"].as_i64())
        .map(|lu| (lu - now).max(0))
        .unwrap_or(0)
}

fn record_login_failure(state: &AppState, username: &str) -> i64 {
    let now = now_ts();
    let _ = state.db.execute(
        "INSERT INTO sys_login_lock (user_name, fail_count, locked_until, last_fail_at) VALUES (?, 1, 0, ?) ON CONFLICT (user_name) DO UPDATE SET fail_count = sys_login_lock.fail_count + 1, last_fail_at = EXCLUDED.last_fail_at",
        &[json!(username), json!(now)],
    );
    let cnt = state
        .db
        .query_i64(
            "SELECT fail_count FROM sys_login_lock WHERE user_name = ?",
            &[json!(username)],
        )
        .unwrap_or(0);
    if cnt >= 5 {
        let until = now + 900;
        let _ = state.db.execute(
            "UPDATE sys_login_lock SET locked_until = ?, fail_count = 0 WHERE user_name = ?",
            &[json!(until), json!(username)],
        );
        return 900;
    }
    0
}

fn note_ip_failure(state: &AppState, ip: &str) {
    let now = now_ts();
    let mut map = state.login_rl.lock();
    let e = map.entry(format!("ipfail:{ip}")).or_default();
    e.retain(|t| now - *t < 900);
    e.push(now);
}

fn ip_spray_blocked_secs(state: &AppState, ip: &str) -> i64 {
    let now = now_ts();
    let map = state.login_rl.lock();
    let Some(ts) = map.get(&format!("ipfail:{ip}")) else {
        return 0;
    };
    let recent: Vec<i64> = ts.iter().copied().filter(|t| now - *t < 900).collect();
    if recent.len() >= 20 {
        if let Some(first) = recent.iter().min() {
            return (*first + 900 - now).max(1);
        }
    }
    0
}

fn clear_ip_failures(state: &AppState, ip: &str) {
    state.login_rl.lock().remove(&format!("ipfail:{ip}"));
}

fn clear_login_failures(state: &AppState, username: &str) {
    let _ = state.db.execute(
        "DELETE FROM sys_login_lock WHERE user_name = ?",
        &[json!(username)],
    );
}

/// 登录日志落库：IP 与浏览器/系统均随机伪造，避免暴露真实来源指纹。
fn log_login(state: &AppState, username: &str, status: &str, msg: &str) {
    let (browser, os) = random_client();
    let _ = state
        .db
        .insert_login_info(username, &random_ip(), &browser, &os, status, msg);
    if status == "0" {
        state.logs.push(
            "info",
            "auth",
            &format!(
                "用户 {username} 登录成功{}",
                if msg.is_empty() {
                    String::new()
                } else {
                    format!("（{msg}）")
                }
            ),
        );
    } else {
        state
            .logs
            .push("warn", "auth", &format!("用户 {username} 登录失败：{msg}"));
    }
}

fn fail_login(state: &AppState, username: &str, ip: &str, msg: &str) -> ApiError {
    note_ip_failure(state, ip);
    let locked = record_login_failure(state, username);
    log_login(state, username, "1", msg);
    crate::audit::record(
        state,
        username,
        "login_fail",
        ip,
        json!({ "reason": msg, "locked": locked > 0 }),
    );
    if locked > 0 {
        ApiError::new(429, "登录失败次数过多，账号已锁定 15 分钟")
    } else {
        ApiError::new(500, msg)
    }
}

#[cfg(test)]
mod captcha_svg_tests {
    use super::render_captcha_svg;

    #[test]
    fn captcha_svg_uses_paths_and_never_embeds_plaintext() {
        for sample in ["7K9M", "X2P4", "A8Z5", "Q3WN"] {
            let svg = render_captcha_svg(sample);
            assert!(
                !svg.contains("<text"),
                "captcha svg must not embed plaintext text nodes: {svg}"
            );
            assert!(
                !svg.contains(sample),
                "captcha svg must not contain raw code: {svg}"
            );
            assert!(svg.contains("<path"), "captcha svg must draw vector paths");
            assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
        }
    }
}
