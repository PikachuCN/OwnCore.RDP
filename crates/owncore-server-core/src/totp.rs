//! RFC 6238 TOTP 绑定、Web 登录、防重放验证、关闭与桌面端快速解锁接口。

use axum::Extension;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use owncore_crypto::{SecretBytes, constant_time_eq_str, generate_secret_token_b64url, sha256_hex};
use owncore_protocol::{
    ErrorCode, SensitiveString, TotpSetupResponse, TotpUnlockRequest, TotpUnlockResponse,
    TotpVerifyRequest, TotpVerifyResponse, UserSummary, validate_username,
};
use owncore_storage::{DesktopSessionRecord, StorageError, WebSessionRecord};
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret as TotpSecret};

use crate::config::AppState;
use crate::security::{
    ApiFailure, OptionalSafeJson, RequestContext, SafeJson, WebAuthPolicy, api_ok,
    api_ok_with_cookie, authenticate_web_session, build_clear_session_cookie, build_session_cookie,
    current_unix_ts, enforce_rate_limit, extract_session_cookie, parse_optional_json, record_audit,
    user_record_to_summary, verify_web_origin,
};

const TOTP_PERIOD_SECS: u32 = 30;
const TOTP_DIGITS: u8 = 6;
const TOTP_SKEW: u16 = 1;

const DESKTOP_UNLOCK_DEFAULT_TTL_SECS: u64 = 3_600;
const DESKTOP_UNLOCK_MIN_TTL_SECS: u64 = 60;
const DESKTOP_UNLOCK_MAX_TTL_SECS: u64 = 43_200;

/// TOTP 静态密文 AAD 构造（按用户隔离）。
pub(crate) fn totp_secret_aad(user_id: &str) -> String {
    format!("owncore-totp-secret-v1:{user_id}")
}

/// 生成新的 160-bit RFC 6238 TOTP 密钥与标准 `otpauth://` URI。
pub fn generate_totp_enrollment(
    issuer: &str,
    account_name: &str,
) -> Result<(SecretBytes, TotpSetupResponse), ErrorCode> {
    let totp_secret = TotpSecret::generate();
    let raw_secret = SecretBytes::from_slice(totp_secret.as_bytes());
    let secret_base32 = totp_secret.to_base32();

    let clean_issuer = issuer.replace(':', "-");
    let clean_account = account_name.replace(':', "-");
    let totp = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_skew(TOTP_SKEW)
        .with_step_duration(u64::from(TOTP_PERIOD_SECS))
        .with_secret(totp_secret)
        .with_issuer(Some(clean_issuer.as_str()))
        .with_account_name(clean_account.as_str())
        .build()
        .map_err(|_| ErrorCode::InternalError)?;

    let otpauth_uri = totp.to_url().map_err(|_| ErrorCode::InternalError)?;

    let resp = TotpSetupResponse {
        secret_base32: SensitiveString::new(secret_base32),
        otpauth_uri: SensitiveString::new(otpauth_uri),
        issuer: clean_issuer,
        account_name: clean_account,
        period_secs: TOTP_PERIOD_SECS,
        digits: TOTP_DIGITS,
    };
    Ok((raw_secret, resp))
}

/// 校验 6 位 RFC 6238 动态码并返回命中的时间步编号（供数据库原子防重放校验）。
pub fn verify_totp_code(raw_secret: &[u8], code: &str, now_secs: u64) -> Result<i64, ErrorCode> {
    let trimmed = code.trim();
    if trimmed.len() != usize::from(TOTP_DIGITS) || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErrorCode::TotpInvalidCode);
    }

    let totp = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(TOTP_DIGITS)
        .with_skew(TOTP_SKEW)
        .with_step_duration(u64::from(TOTP_PERIOD_SECS))
        .with_secret(raw_secret.to_vec())
        .build()
        .map_err(|_| ErrorCode::InternalError)?;

    let matched_step = totp
        .check(trimmed, now_secs)
        .ok_or(ErrorCode::TotpInvalidCode)?;
    Ok(matched_step as i64)
}

#[derive(Serialize)]
struct TotpLoginResponse {
    #[serde(flatten)]
    base: TotpVerifyResponse,
    user: UserSummary,
}

#[derive(Deserialize, Default)]
pub struct TotpDisableRequest {
    #[serde(default)]
    pub code: Option<SensitiveString>,
}

#[derive(Serialize)]
struct TotpDisableResponse {
    enabled: bool,
    auth_epoch: i64,
}

/// `POST /auth/totp/setup`：为当前已登录用户初始化待确认的 TOTP 密钥（需近 5 分钟强认证且当前未启用 TOTP）。
pub async fn totp_setup(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let auth =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION).await?;
    enforce_rate_limit(&state, &ctx, "totp-setup", 10, 300).await?;

    if auth.user.totp_enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::Conflict,
            "当前账号已启用 TOTP，请先关闭现有 TOTP 后再重新绑定",
        ));
    }

    let (raw_secret, setup_resp) =
        generate_totp_enrollment(&state.config.rp_name, &auth.user.username)
            .map_err(|c| ApiFailure::new(&ctx, c, "生成 TOTP 配置失败"))?;

    let aad = totp_secret_aad(&auth.user.id);
    let cipher = state
        .seal_bytes(&aad, raw_secret.expose_secret())
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "加密保存 TOTP 密钥失败"))?;

    let now = current_unix_ts();
    state
        .storage
        .upsert_pending_totp(&auth.user.id, &cipher, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "totp.setup_initiated",
        Some(&auth.user.id),
        Some(&auth.user.username),
        None,
        None,
    )
    .await;

    Ok(api_ok(&ctx, setup_resp))
}

/// `POST /auth/totp/verify`：确认启用 TOTP 或对已登录会话执行 TOTP 强认证并签发配对审批证明。
pub async fn totp_verify(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<TotpVerifyRequest>,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::MUTATION).await?;
    enforce_rate_limit(&state, &ctx, "totp-verify", 20, 300).await?;

    let Some(totp_rec) = state
        .storage
        .get_totp(&auth.user.id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::TotpNotEnabled,
            "请先初始化 TOTP 密钥后再验证",
        ));
    };

    let aad = totp_secret_aad(&auth.user.id);
    let raw_secret = state
        .unseal_bytes(&aad, &totp_rec.secret_cipher)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "读取 TOTP 配置失败"))?;

    let now = current_unix_ts();
    let step = verify_totp_code(raw_secret.expose_secret(), req.code.expose(), now as u64)
        .map_err(|c| ApiFailure::new(&ctx, c, "TOTP 动态验证码不正确"))?;

    if !totp_rec.enabled {
        state
            .storage
            .enable_and_consume_totp_step(&auth.user.id, step)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
        record_audit(
            &state,
            &ctx,
            "totp.enabled",
            Some(&auth.user.id),
            Some(&auth.user.username),
            None,
            None,
        )
        .await;
    } else {
        state
            .storage
            .consume_totp_step(&auth.user.id, step)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
        record_audit(
            &state,
            &ctx,
            "totp.verified",
            Some(&auth.user.id),
            Some(&auth.user.username),
            req.pairing_id.as_deref(),
            None,
        )
        .await;
    }

    let approval_proof_expires_at = maybe_issue_pairing_proof(
        &state,
        &ctx,
        &auth.session.id_hash,
        req.pairing_id.as_deref(),
        req.qr_token.as_ref(),
        now,
    )
    .await?;

    Ok(api_ok(
        &ctx,
        TotpVerifyResponse {
            enabled: true,
            verified: true,
            csrf_token: Some(SensitiveString::new(auth.session.csrf_token)),
            approval_proof_expires_at,
        },
    ))
}

/// `POST /auth/totp/login`：使用已启用 TOTP 动态码完成 Web / 手机端登录。
pub async fn totp_login(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<TotpVerifyRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "totp-login", 20, 300).await?;

    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiFailure::validation(&ctx, "username", "请提供登录用户名"))?;

    let Some(user) = state
        .storage
        .get_user_by_username(username)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCredentials,
            "用户名或动态验证码无效",
        ));
    };
    if !user.enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::UserDisabled,
            "该账号已被停用",
        ));
    }

    let Some(totp_rec) = state
        .storage
        .get_totp(&user.id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::TotpNotEnabled,
            "当前账号尚未启用 TOTP 动态码",
        ));
    };
    if !totp_rec.enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::TotpNotEnabled,
            "当前账号尚未启用 TOTP 动态码",
        ));
    }

    let aad = totp_secret_aad(&user.id);
    let raw_secret = state
        .unseal_bytes(&aad, &totp_rec.secret_cipher)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "读取 TOTP 密钥失败"))?;

    let now = current_unix_ts();
    let step = verify_totp_code(raw_secret.expose_secret(), req.code.expose(), now as u64)
        .map_err(|c| ApiFailure::new(&ctx, c, "TOTP 动态验证码不正确"))?;

    state
        .storage
        .consume_totp_step(&user.id, step)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let (approval_proof_hash, approval_proof_exp) = compute_optional_pairing_proof(
        &state,
        &ctx,
        req.pairing_id.as_deref(),
        req.qr_token.as_ref(),
        now,
    )
    .await?;

    let raw_session = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成会话令牌失败"))?;
    let csrf_token = generate_secret_token_b64url(24)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成 CSRF 令牌失败"))?;
    let prev_hash = extract_session_cookie(&headers, &state.config)
        .map(|c| sha256_hex(c.expose_secret().as_bytes()));

    let session_rec = WebSessionRecord {
        id_hash: sha256_hex(raw_session.expose_secret().as_bytes()),
        user_id: user.id.clone(),
        purpose: "phone".to_string(),
        auth_epoch: user.auth_epoch,
        csrf_token: csrf_token.expose_secret().to_string(),
        approval_proof_hash,
        approval_proof_exp,
        created_at: now,
        last_seen_at: now,
        auth_at: now,
    };

    state
        .storage
        .create_web_session(&session_rec, prev_hash.as_deref())
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "totp.login",
        Some(&user.id),
        Some(&user.username),
        req.pairing_id.as_deref(),
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &user)?;
    let cookie = build_session_cookie(raw_session.expose_secret(), &state.config);
    Ok(api_ok_with_cookie(
        &ctx,
        TotpLoginResponse {
            base: TotpVerifyResponse {
                enabled: true,
                verified: true,
                csrf_token: Some(SensitiveString::new(csrf_token.expose_secret())),
                approval_proof_expires_at: approval_proof_exp,
            },
            user: user_summary,
        },
        cookie,
    ))
}

/// `POST /auth/totp/disable`：关闭当前用户的 TOTP（需近 5 分钟强认证且保留至少 1 把 Passkey）。
pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    OptionalSafeJson(req): OptionalSafeJson<TotpDisableRequest>,
) -> Result<Response, ApiFailure> {
    let auth =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION).await?;
    enforce_rate_limit(&state, &ctx, "totp-disable", 10, 300).await?;

    let now = current_unix_ts();
    if let Some(code) = req.and_then(|r| r.code)
        && !code.expose().trim().is_empty()
        && let Some(totp_rec) = state
            .storage
            .get_totp(&auth.user.id)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    {
        let aad = totp_secret_aad(&auth.user.id);
        let raw_secret = state
            .unseal_bytes(&aad, &totp_rec.secret_cipher)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "读取 TOTP 密钥失败"))?;
        let step = verify_totp_code(raw_secret.expose_secret(), code.expose(), now as u64)
            .map_err(|c| ApiFailure::new(&ctx, c, "TOTP 动态验证码不正确"))?;
        state
            .storage
            .consume_totp_step(&auth.user.id, step)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
    }

    let new_epoch = state
        .storage
        .disable_totp(&auth.user.id, now)
        .await
        .map_err(|e| match e {
            StorageError::LastCredentialForbidden => ApiFailure::new(
                &ctx,
                ErrorCode::LastPasskeyForbidden,
                "关闭 TOTP 前请至少保留 1 把已绑定的通行密钥",
            ),
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    record_audit(
        &state,
        &ctx,
        "totp.disabled",
        Some(&auth.user.id),
        Some(&auth.user.username),
        None,
        None,
    )
    .await;

    let clear_cookie = build_clear_session_cookie(&state.config);
    Ok(api_ok_with_cookie(
        &ctx,
        TotpDisableResponse {
            enabled: false,
            auth_epoch: new_epoch,
        },
        clear_cookie,
    ))
}

/// `POST /api/v1/sessions/totp-unlock`：桌面端快速 TOTP 解锁换取短期 Bearer 会话令牌。
pub async fn desktop_totp_unlock(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    SafeJson(req): SafeJson<TotpUnlockRequest>,
) -> Result<Response, ApiFailure> {
    if !state
        .storage
        .is_installed()
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::NotInstalled,
            "服务尚未完成初始化安装",
        ));
    }

    enforce_rate_limit(&state, &ctx, "totp-unlock", 20, 300).await?;

    let username = req.username.trim();
    validate_username(username)
        .map_err(|e| ApiFailure::validation(&ctx, "username", e.to_string()))?;

    let device_id = req.device_id.trim();
    if device_id.is_empty() || device_id.len() > 128 || device_id.contains('\0') {
        return Err(ApiFailure::validation(
            &ctx,
            "device_id",
            "设备标识不能为空且长度不能超过 128 字符",
        ));
    }
    let device_name = req
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(|s| s.chars().take(80).collect::<String>());

    let Some(user) = state
        .storage
        .get_user_by_username(username)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCredentials,
            "用户名或动态验证码无效",
        ));
    };
    if !user.enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::UserDisabled,
            "账号已被管理员停用",
        ));
    }

    let Some(totp_rec) = state
        .storage
        .get_totp(&user.id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::TotpNotEnabled,
            "当前账号尚未启用 TOTP 动态码",
        ));
    };
    if !totp_rec.enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::TotpNotEnabled,
            "当前账号尚未启用 TOTP 动态码",
        ));
    }

    let aad = totp_secret_aad(&user.id);
    let raw_secret = state
        .unseal_bytes(&aad, &totp_rec.secret_cipher)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "读取 TOTP 配置失败"))?;

    let now = current_unix_ts();
    let step = verify_totp_code(raw_secret.expose_secret(), req.code.expose(), now as u64)
        .map_err(|c| ApiFailure::new(&ctx, c, "TOTP 动态验证码不正确"))?;

    state
        .storage
        .consume_totp_step(&user.id, step)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let ttl = req
        .requested_ttl_secs
        .unwrap_or(DESKTOP_UNLOCK_DEFAULT_TTL_SECS)
        .clamp(DESKTOP_UNLOCK_MIN_TTL_SECS, DESKTOP_UNLOCK_MAX_TTL_SECS) as i64;
    let expires_at = now + ttl;

    let raw_token = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成桌面会话令牌失败"))?;
    let desktop_session = DesktopSessionRecord {
        token_hash: sha256_hex(raw_token.expose_secret().as_bytes()),
        user_id: user.id.clone(),
        auth_epoch: user.auth_epoch,
        device_id: device_id.to_string(),
        device_name,
        pairing_id: None,
        expires_at,
        created_at: now,
        last_seen_at: now,
    };

    state
        .storage
        .create_desktop_session(&desktop_session)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "desktop.totp_unlock",
        Some(&user.id),
        Some(&user.username),
        Some(device_id),
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &user)?;
    Ok(api_ok(
        &ctx,
        TotpUnlockResponse {
            session_token: SensitiveString::new(raw_token.expose_secret()),
            user: user_summary,
            expires_at,
            vault_kdf_params: parse_optional_json(user.vault_kdf_params_json.as_deref()),
            wrapped_vmk_passphrase: user.wrapped_vmk_passphrase,
        },
    ))
}

async fn compute_optional_pairing_proof(
    state: &AppState,
    ctx: &RequestContext,
    pairing_id: Option<&str>,
    qr_token: Option<&SensitiveString>,
    now: i64,
) -> Result<(Option<String>, Option<i64>), ApiFailure> {
    let (Some(pid), Some(qr)) = (pairing_id, qr_token) else {
        return Ok((None, None));
    };
    let pid = pid.trim();
    if pid.is_empty() || qr.expose().is_empty() {
        return Ok((None, None));
    }
    let Some(p) = state
        .storage
        .get_pairing(pid)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?
    else {
        return Ok((None, None));
    };
    let qr_hash = sha256_hex(qr.expose().as_bytes());
    if constant_time_eq_str(&qr_hash, &p.qr_hash) {
        let proof_hash = sha256_hex(format!("{pid}:{qr_hash}").as_bytes());
        return Ok((Some(proof_hash), Some(now + 120)));
    }
    Ok((None, None))
}

async fn maybe_issue_pairing_proof(
    state: &AppState,
    ctx: &RequestContext,
    session_hash: &str,
    pairing_id: Option<&str>,
    qr_token: Option<&SensitiveString>,
    now: i64,
) -> Result<Option<i64>, ApiFailure> {
    let (proof_hash, proof_exp) =
        compute_optional_pairing_proof(state, ctx, pairing_id, qr_token, now).await?;
    if let (Some(hash), Some(exp)) = (proof_hash, proof_exp) {
        state
            .storage
            .set_web_session_approval_proof(session_hash, &hash, exp, now)
            .await
            .map_err(|e| ApiFailure::from_storage(ctx, e))?;
        return Ok(Some(exp));
    }
    state
        .storage
        .refresh_web_session_auth_at(session_hash, now)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?;
    Ok(None)
}
