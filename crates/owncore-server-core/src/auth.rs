//! Web/手机端身份认证：初始化安装、无状态 WebAuthn Passkey、延迟消费恢复码与会话注销。

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use owncore_crypto::{
    constant_time_eq_str, encode_base64url, generate_id_b64url, generate_secret_token_b64url,
    generate_token_b64url, random_bytes, sha256_hex,
};
use owncore_protocol::{
    ErrorCode, InstallRequest, InstallResponse, InvitePurpose, PasskeySummary,
    RecoveryBeginRequest, RecoveryBeginResponse, RecoveryFinishRequest, RecoveryFinishResponse,
    SensitiveString, UserRole, UserSummary, WebAuthnLoginFinishRequest,
    WebAuthnLoginFinishResponse, WebAuthnLoginStartRequest, WebAuthnRegisterFinishRequest,
    WebAuthnRegisterFinishResponse, WebAuthnRegisterMode, WebAuthnRegisterStartRequest,
    WebAuthnStartResponse, validate_username,
};
use owncore_storage::{
    CompletePasskeyRegInput, NewUserRecord, PasskeyRegModeInput, StorageError,
    WebAuthnChallengeRecord, WebSessionRecord,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential,
};

use crate::config::AppState;
use crate::security::{
    ApiFailure, RequestContext, SafeJson, WEB_SESSION_IDLE_TIMEOUT_SECS, WEB_SESSION_MAX_AGE_SECS,
    WebAuthPolicy, api_ok, api_ok_with_cookie, authenticate_web_session,
    build_clear_session_cookie, build_session_cookie, current_unix_ts, enforce_rate_limit,
    extract_session_cookie, parse_optional_json, record_audit, user_record_to_summary,
    verify_web_origin,
};
use crate::totp::{totp_secret_aad, verify_totp_code};

const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_SESSION_TTL_SECS: i64 = 600;
const WEBAUTHN_CHALLENGE_TTL_SECS: i64 = 120;

/// 生成一组高熵一次性恢复码及其 SHA-256 哈希（数据库仅存哈希）。
pub fn generate_recovery_codes() -> Result<(Vec<SensitiveString>, Vec<String>), ErrorCode> {
    let mut plain = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let bytes: [u8; 12] = random_bytes().map_err(|_| ErrorCode::InternalError)?;
        let code = hex::encode(bytes);
        let hash = sha256_hex(code.as_bytes());
        plain.push(SensitiveString::new(code));
        hashes.push(hash);
    }
    Ok((plain, hashes))
}

/// 归一化恢复码（去除首尾空白、连字符与空格并转小写），便于人工抄录后精确比对。
pub fn normalize_recovery_code(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn verify_install_code(state: &AppState, provided: &SensitiveString) -> bool {
    let provided_hash = sha256_hex(provided.expose().trim().as_bytes());
    let expected_hash = sha256_hex(
        state
            .config
            .install_code()
            .expose_secret()
            .trim()
            .as_bytes(),
    );
    constant_time_eq_str(&provided_hash, &expected_hash)
}

#[derive(Serialize)]
struct AuthStatusResponse {
    installed: bool,
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<UserSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<SensitiveString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_kdf_params: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wrapped_vmk_passphrase: Option<String>,
}

#[derive(Serialize)]
struct PasskeyListResponse {
    passkeys: Vec<PasskeySummary>,
}

#[derive(Serialize)]
struct RevokePasskeyResponse {
    revoked_id: String,
    auth_epoch: i64,
}

#[derive(Serialize)]
struct RegenerateRecoveryResponse {
    recovery_codes: Vec<SensitiveString>,
}

#[derive(Serialize)]
struct LogoutResponse {
    logged_out: bool,
}

#[derive(Serialize, Deserialize)]
struct RegisterChallengeContext {
    mode: WebAuthnRegisterMode,
    user_id: String,
    username: String,
    display_name: String,
    handle: String,
    expected_epoch: i64,
    #[serde(default)]
    enrollment_token_hash: Option<String>,
    #[serde(default)]
    reset_existing: bool,
    #[serde(default)]
    recovery_session_token_hash: Option<String>,
    #[serde(default)]
    recovery_code_hash: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct LoginChallengeContext {
    #[serde(default)]
    pairing_id: Option<String>,
    #[serde(default)]
    qr_token_hash: Option<String>,
}

/// `GET /auth/status`：查询系统安装状态与当前 Web 登录态摘要。
pub async fn auth_status(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let installed = state
        .storage
        .is_installed()
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let mut authenticated = false;
    let mut user_summary = None;
    let mut csrf_token = None;
    let mut vault_kdf_params = None;
    let mut wrapped_vmk_passphrase = None;

    if installed && let Some(raw_cookie) = extract_session_cookie(&headers, &state.config) {
        let id_hash = sha256_hex(raw_cookie.expose_secret().as_bytes());
        if let Some(found) = state
            .storage
            .get_web_session(&id_hash)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        {
            let now = current_unix_ts();
            let valid = found.user.enabled
                && found.session.auth_epoch == found.user.auth_epoch
                && now - found.session.last_seen_at <= WEB_SESSION_IDLE_TIMEOUT_SECS
                && now - found.session.created_at <= WEB_SESSION_MAX_AGE_SECS;
            if valid {
                let _ = state.storage.touch_web_session(&id_hash, now).await;
                authenticated = true;
                vault_kdf_params = parse_optional_json(found.user.vault_kdf_params_json.as_deref());
                wrapped_vmk_passphrase = found.user.wrapped_vmk_passphrase.clone();
                user_summary = Some(user_record_to_summary(&ctx, &found.user)?);
                csrf_token = Some(SensitiveString::new(found.session.csrf_token));
            }
        }
    }

    Ok(api_ok(
        &ctx,
        AuthStatusResponse {
            installed,
            authenticated,
            user: user_summary,
            csrf_token,
            vault_kdf_params,
            wrapped_vmk_passphrase,
        },
    ))
}

/// `POST /auth/install`：首次初始化管理员账号并签发一次性恢复码与管理员会话。
pub async fn auth_install(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<InstallRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "install", 10, 300).await?;

    if state
        .storage
        .is_installed()
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::AlreadyInstalled,
            "服务已完成初始化安装，禁止重复安装",
        ));
    }

    if !verify_install_code(&state, &req.install_code) {
        record_audit(
            &state,
            &ctx,
            "install.rejected_code",
            None,
            None,
            None,
            None,
        )
        .await;
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidInstallCode,
            "初始化安装码不正确",
        ));
    }

    let username = req.username.trim();
    validate_username(username)
        .map_err(|e| ApiFailure::validation(&ctx, "username", e.to_string()))?;

    let display_name = sanitize_display_name(&ctx, &req.display_name, username)?;
    let vault_kdf_params_json = req
        .vault_kdf_params
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|_| ApiFailure::validation(&ctx, "vault_kdf_params", "KDF 参数格式无效"))?;

    let now = current_unix_ts();
    let user_id = Uuid::new_v4().to_string();
    let handle = generate_token_b64url(24)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成用户句柄失败"))?;
    let (recovery_codes, recovery_hashes) =
        generate_recovery_codes().map_err(|c| ApiFailure::new(&ctx, c, "生成恢复码失败"))?;

    let new_user = NewUserRecord {
        id: user_id,
        username: username.to_string(),
        display_name,
        role: UserRole::Admin,
        handle,
        vault_kdf_params_json,
        wrapped_vmk_passphrase: req.wrapped_vmk_passphrase,
        created_at: now,
    };

    let created = state
        .storage
        .install_initial_admin(&new_user, &recovery_hashes, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let (cookie, csrf_token) =
        issue_web_session(&state, &ctx, &headers, &created, "phone", None, None, now).await?;

    record_audit(
        &state,
        &ctx,
        "system.installed",
        Some(&created.id),
        Some(&created.username),
        None,
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &created)?;
    Ok(api_ok_with_cookie(
        &ctx,
        InstallResponse {
            user: user_summary,
            csrf_token,
            recovery_codes,
        },
        cookie,
    ))
}

/// `POST /auth/webauthn/register/start`：开始 Passkey 注册并持久化无状态挑战至数据库。
pub async fn webauthn_register_start(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<WebAuthnRegisterStartRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "webauthn-reg-start", 20, 300).await?;

    let now = current_unix_ts();
    let challenge_ctx = match req.mode {
        WebAuthnRegisterMode::Install => {
            if state
                .storage
                .is_installed()
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::AlreadyInstalled,
                    "服务已完成初始化安装",
                ));
            }
            let Some(ref code) = req.install_code else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InvalidInstallCode,
                    "请提供一次性初始化安装码",
                ));
            };
            if !verify_install_code(&state, code) {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InvalidInstallCode,
                    "初始化安装码不正确",
                ));
            }
            let username = req
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| ApiFailure::validation(&ctx, "username", "请提供管理员用户名"))?;
            validate_username(username)
                .map_err(|e| ApiFailure::validation(&ctx, "username", e.to_string()))?;
            let display_name = sanitize_display_name(
                &ctx,
                req.display_name.as_deref().unwrap_or(username),
                username,
            )?;
            let handle = generate_token_b64url(24)
                .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成用户句柄失败"))?;
            RegisterChallengeContext {
                mode: WebAuthnRegisterMode::Install,
                user_id: Uuid::new_v4().to_string(),
                username: username.to_string(),
                display_name,
                handle,
                expected_epoch: 1,
                enrollment_token_hash: None,
                reset_existing: false,
                recovery_session_token_hash: None,
                recovery_code_hash: None,
            }
        }
        WebAuthnRegisterMode::Invite => {
            let Some(ref raw_tok) = req.invite_token else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InviteInvalid,
                    "缺少邀请或重置令牌",
                ));
            };
            let tok_hash = sha256_hex(raw_tok.expose().trim().as_bytes());
            let Some(tok_rec) = state
                .storage
                .get_valid_enrollment_token(&tok_hash, now)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InviteInvalid,
                    "邀请链接已过期或已使用",
                ));
            };
            let Some(user) = state
                .storage
                .get_user_by_id(&tok_rec.user_id)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InviteInvalid,
                    "受邀账号不存在",
                ));
            };
            if !user.enabled {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::UserDisabled,
                    "该账号已被停用",
                ));
            }
            RegisterChallengeContext {
                mode: WebAuthnRegisterMode::Invite,
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                handle: user.handle,
                expected_epoch: user.auth_epoch,
                enrollment_token_hash: Some(tok_hash),
                reset_existing: tok_rec.purpose == InvitePurpose::Reset,
                recovery_session_token_hash: None,
                recovery_code_hash: None,
            }
        }
        WebAuthnRegisterMode::Recovery => {
            let Some(ref raw_rtok) = req.recovery_token else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::RecoverySessionExpired,
                    "缺少有效恢复会话令牌",
                ));
            };
            let rtok_hash = sha256_hex(raw_rtok.expose().trim().as_bytes());
            let Some(rsess) = state
                .storage
                .get_valid_recovery_session(&rtok_hash, now)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::RecoverySessionExpired,
                    "恢复会话已过期或无效，请重新开始恢复流程",
                ));
            };
            let Some(user) = state
                .storage
                .get_user_by_id(&rsess.user_id)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::RecoverySessionExpired,
                    "恢复目标账号不存在",
                ));
            };
            if !user.enabled || user.auth_epoch != rsess.auth_epoch {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::SessionRevoked,
                    "账号状态已变更，请重新启动恢复流程",
                ));
            }
            RegisterChallengeContext {
                mode: WebAuthnRegisterMode::Recovery,
                user_id: user.id,
                username: user.username,
                display_name: user.display_name,
                handle: user.handle,
                expected_epoch: user.auth_epoch,
                enrollment_token_hash: None,
                reset_existing: true,
                recovery_session_token_hash: Some(rtok_hash),
                recovery_code_hash: Some(rsess.recovery_code_hash),
            }
        }
        WebAuthnRegisterMode::Add => {
            let auth =
                authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION)
                    .await?;
            RegisterChallengeContext {
                mode: WebAuthnRegisterMode::Add,
                user_id: auth.user.id,
                username: auth.user.username,
                display_name: auth.user.display_name,
                handle: auth.user.handle,
                expected_epoch: auth.user.auth_epoch,
                enrollment_token_hash: None,
                reset_existing: false,
                recovery_session_token_hash: None,
                recovery_code_hash: None,
            }
        }
    };

    let existing_passkeys = if req.mode == WebAuthnRegisterMode::Install {
        Vec::new()
    } else {
        state
            .storage
            .list_passkeys_for_user(&challenge_ctx.user_id)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    };

    let exclude_creds = existing_passkeys
        .iter()
        .filter_map(|p| serde_json::from_str::<Passkey>(&p.passkey_json).ok())
        .map(|pk| pk.cred_id().clone())
        .collect::<Vec<_>>();
    let exclude_opt = if exclude_creds.is_empty() {
        None
    } else {
        Some(exclude_creds)
    };

    let user_uuid = Uuid::parse_str(&challenge_ctx.user_id)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "用户标识格式无效"))?;

    let (ccr, pk_reg) = state
        .webauthn
        .start_passkey_registration(
            user_uuid,
            &challenge_ctx.username,
            &challenge_ctx.display_name,
            exclude_opt,
        )
        .map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnVerificationFailed,
                "创建通行密钥注册挑战失败",
            )
        })?;

    let state_json = serde_json::to_string(&pk_reg)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化 WebAuthn 挑战失败"))?;
    let context_json = serde_json::to_string(&challenge_ctx)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化注册上下文失败"))?;
    let context_hash = sha256_hex(context_json.as_bytes());
    let challenge_id = generate_id_b64url()
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成挑战 ID 失败"))?;
    let expires_at = now + WEBAUTHN_CHALLENGE_TTL_SECS;

    state
        .storage
        .insert_webauthn_challenge(&WebAuthnChallengeRecord {
            id: challenge_id.clone(),
            user_id: Some(challenge_ctx.user_id),
            kind: "register".to_string(),
            state_json,
            context_json,
            context_hash,
            expires_at,
            created_at: now,
        })
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let options = serde_json::to_value(&ccr)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "编码 WebAuthn 选项失败"))?;

    Ok(api_ok(
        &ctx,
        WebAuthnStartResponse {
            challenge_id,
            options,
            expires_at,
        },
    ))
}

/// `POST /auth/webauthn/register/finish`：校验浏览器返回凭据并原子写入通行密钥。
pub async fn webauthn_register_finish(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<WebAuthnRegisterFinishRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "webauthn-reg-finish", 20, 300).await?;

    let now = current_unix_ts();
    let challenge_rec = state
        .storage
        .consume_webauthn_challenge(req.challenge_id.trim(), "register", now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        .ok_or_else(|| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnChallengeInvalid,
                "通行密钥注册挑战已过期或已使用，请重试",
            )
        })?;

    let expected_ctx_hash = sha256_hex(challenge_rec.context_json.as_bytes());
    if !constant_time_eq_str(&expected_ctx_hash, &challenge_rec.context_hash) {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::WebAuthnChallengeInvalid,
            "注册上下文完整性校验失败",
        ));
    }

    let reg_ctx: RegisterChallengeContext = serde_json::from_str(&challenge_rec.context_json)
        .map_err(|_| {
            ApiFailure::new(&ctx, ErrorCode::WebAuthnChallengeInvalid, "注册上下文损坏")
        })?;

    if reg_ctx.mode == WebAuthnRegisterMode::Add {
        let auth =
            authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION)
                .await?;
        if auth.user.id != reg_ctx.user_id {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::Forbidden,
                "注册挑战与当前登录账号不匹配",
            ));
        }
    }

    let pk_reg: PasskeyRegistration = serde_json::from_str(&challenge_rec.state_json)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::WebAuthnChallengeInvalid, "挑战状态无效"))?;

    let reg_cred: RegisterPublicKeyCredential =
        serde_json::from_value(req.credential).map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnVerificationFailed,
                "浏览器返回的通行密钥凭据格式无效",
            )
        })?;

    let passkey = state
        .webauthn
        .finish_passkey_registration(&reg_cred, &pk_reg)
        .map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnVerificationFailed,
                "通行密钥注册验证失败，请确认域名来源并重试",
            )
        })?;

    let passkey_id = encode_base64url(passkey.cred_id().as_ref());
    let passkey_json = serde_json::to_string(&passkey)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化通行密钥失败"))?;
    let label = sanitize_passkey_label(req.label.as_deref());

    let (plain_codes, code_hashes) =
        generate_recovery_codes().map_err(|c| ApiFailure::new(&ctx, c, "生成恢复码失败"))?;

    let mode_input = build_passkey_reg_mode(&ctx, &reg_ctx, now)?;
    let completed = state
        .storage
        .complete_passkey_registration(&CompletePasskeyRegInput {
            mode: mode_input,
            passkey_id,
            passkey_json,
            label,
            counter: 0,
            backed_up: true,
            replacement_recovery_hashes: code_hashes,
            now,
        })
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let (cookie, csrf_token) = issue_web_session(
        &state,
        &ctx,
        &headers,
        &completed.user,
        "phone",
        None,
        None,
        now,
    )
    .await?;

    record_audit(
        &state,
        &ctx,
        "passkey.registered",
        Some(&completed.user.id),
        Some(&completed.user.username),
        Some(&completed.passkey.id),
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &completed.user)?;
    let passkey_summary = PasskeySummary {
        id: completed.passkey.id,
        label: completed.passkey.label,
        backed_up: completed.passkey.backed_up,
        created_at: completed.passkey.created_at,
        last_used_at: completed.passkey.last_used_at,
    };

    Ok(api_ok_with_cookie(
        &ctx,
        WebAuthnRegisterFinishResponse {
            user: user_summary,
            passkey: passkey_summary,
            csrf_token,
            recovery_codes: if completed.issued_recovery_codes {
                plain_codes
            } else {
                Vec::new()
            },
        },
        cookie,
    ))
}

/// `POST /auth/webauthn/login/start`：开始 Passkey 登录并持久化挑战状态至数据库。
pub async fn webauthn_login_start(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<WebAuthnLoginStartRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "webauthn-login-start", 30, 300).await?;

    let records = if let Some(ref uname) = req.username {
        let trimmed = uname.trim();
        if trimmed.is_empty() {
            state
                .storage
                .list_all_enabled_passkeys(64)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        } else {
            let Some(user) = state
                .storage
                .get_user_by_username(trimmed)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            else {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::InvalidCredentials,
                    "未找到可用的通行密钥凭据",
                ));
            };
            if !user.enabled {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::UserDisabled,
                    "该账号已被管理员停用",
                ));
            }
            state
                .storage
                .list_passkeys_for_user(&user.id)
                .await
                .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        }
    } else {
        state
            .storage
            .list_all_enabled_passkeys(64)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    };

    let passkeys: Vec<Passkey> = records
        .iter()
        .filter_map(|r| serde_json::from_str::<Passkey>(&r.passkey_json).ok())
        .collect();
    if passkeys.is_empty() {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCredentials,
            "当前尚未绑定可用通行密钥，请改用 TOTP 或先绑定 Passkey",
        ));
    }

    let (rcr, pk_auth) = state
        .webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnVerificationFailed,
                "创建通行密钥登录挑战失败",
            )
        })?;

    let login_ctx = LoginChallengeContext {
        pairing_id: req
            .pairing_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        qr_token_hash: req
            .qr_token
            .as_ref()
            .map(|t| sha256_hex(t.expose().as_bytes())),
    };

    let now = current_unix_ts();
    let state_json = serde_json::to_string(&pk_auth)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化登录挑战失败"))?;
    let context_json = serde_json::to_string(&login_ctx)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化登录上下文失败"))?;
    let context_hash = sha256_hex(context_json.as_bytes());
    let challenge_id = generate_id_b64url()
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成挑战 ID 失败"))?;
    let expires_at = now + WEBAUTHN_CHALLENGE_TTL_SECS;

    state
        .storage
        .insert_webauthn_challenge(&WebAuthnChallengeRecord {
            id: challenge_id.clone(),
            user_id: None,
            kind: "login".to_string(),
            state_json,
            context_json,
            context_hash,
            expires_at,
            created_at: now,
        })
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let options = serde_json::to_value(&rcr)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "编码 WebAuthn 选项失败"))?;

    Ok(api_ok(
        &ctx,
        WebAuthnStartResponse {
            challenge_id,
            options,
            expires_at,
        },
    ))
}

/// `POST /auth/webauthn/login/finish`：校验浏览器断言并签发无状态 Web 会话。
pub async fn webauthn_login_finish(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<WebAuthnLoginFinishRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "webauthn-login-finish", 30, 300).await?;

    let now = current_unix_ts();
    let challenge_rec = state
        .storage
        .consume_webauthn_challenge(req.challenge_id.trim(), "login", now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        .ok_or_else(|| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnChallengeInvalid,
                "通行密钥登录挑战已过期或已使用，请重试",
            )
        })?;

    let expected_ctx_hash = sha256_hex(challenge_rec.context_json.as_bytes());
    if !constant_time_eq_str(&expected_ctx_hash, &challenge_rec.context_hash) {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::WebAuthnChallengeInvalid,
            "登录上下文完整性校验失败",
        ));
    }

    let login_ctx: LoginChallengeContext = serde_json::from_str(&challenge_rec.context_json)
        .map_err(|_| {
            ApiFailure::new(&ctx, ErrorCode::WebAuthnChallengeInvalid, "登录上下文损坏")
        })?;
    let pk_auth: PasskeyAuthentication = serde_json::from_str(&challenge_rec.state_json)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::WebAuthnChallengeInvalid, "挑战状态无效"))?;

    let cred: PublicKeyCredential = serde_json::from_value(req.credential).map_err(|_| {
        ApiFailure::new(
            &ctx,
            ErrorCode::WebAuthnVerificationFailed,
            "浏览器返回的断言格式无效",
        )
    })?;

    let auth_res = state
        .webauthn
        .finish_passkey_authentication(&cred, &pk_auth)
        .map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnVerificationFailed,
                "通行密钥签名验证失败，请重试",
            )
        })?;

    let passkey_id = encode_base64url(auth_res.cred_id().as_ref());
    let Some(pk_rec) = state
        .storage
        .get_passkey_by_id(&passkey_id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PasskeyNotFound,
            "对应的通行密钥已被吊销或不存在",
        ));
    };

    let Some(user) = state
        .storage
        .get_user_by_id(&pk_rec.user_id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCredentials,
            "账号不存在",
        ));
    };
    if !user.enabled {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::UserDisabled,
            "该账号已被管理员停用",
        ));
    }

    let mut stored_pk: Passkey = serde_json::from_str(&pk_rec.passkey_json)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "通行密钥数据损坏"))?;
    let _ = stored_pk.update_credential(&auth_res);
    let updated_json = serde_json::to_string(&stored_pk)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "更新通行密钥状态失败"))?;

    let updated_user = state
        .storage
        .update_passkey_after_auth(
            &passkey_id,
            &updated_json,
            i64::from(auth_res.counter()),
            auth_res.backup_state(),
            user.auth_epoch,
            now,
        )
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let mut approval_proof_hash = None;
    let mut approval_proof_exp = None;
    if let (Some(pid), Some(qr_hash)) = (&login_ctx.pairing_id, &login_ctx.qr_token_hash)
        && let Some(p) = state
            .storage
            .get_pairing(pid)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        && constant_time_eq_str(qr_hash, &p.qr_hash)
    {
        approval_proof_hash = Some(sha256_hex(format!("{pid}:{qr_hash}").as_bytes()));
        approval_proof_exp = Some(now + 120);
    }

    let (cookie, csrf_token) = issue_web_session(
        &state,
        &ctx,
        &headers,
        &updated_user,
        "phone",
        approval_proof_hash,
        approval_proof_exp,
        now,
    )
    .await?;

    record_audit(
        &state,
        &ctx,
        "webauthn.login",
        Some(&updated_user.id),
        Some(&updated_user.username),
        Some(&passkey_id),
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &updated_user)?;
    Ok(api_ok_with_cookie(
        &ctx,
        WebAuthnLoginFinishResponse {
            user: user_summary,
            csrf_token,
            approval_proof_expires_at: approval_proof_exp,
        },
        cookie,
    ))
}

/// `POST /auth/recovery/begin`：校验恢复码并签发短期恢复令牌，**严禁在此步骤销毁恢复码**。
pub async fn recovery_begin(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<RecoveryBeginRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "recovery-begin", 10, 300).await?;

    let username = req.username.trim();
    if username.is_empty() {
        return Err(ApiFailure::validation(&ctx, "username", "请输入用户名"));
    }

    let normalized_code = normalize_recovery_code(req.recovery_code.expose());
    if normalized_code.len() < 12 {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::RecoveryCodeInvalid,
            "账号或恢复码无效",
        ));
    }
    let code_hash = sha256_hex(normalized_code.as_bytes());

    let raw_token = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成恢复会话令牌失败"))?;
    let token_hash = sha256_hex(raw_token.expose_secret().as_bytes());
    let now = current_unix_ts();
    let expires_at = now + RECOVERY_SESSION_TTL_SECS;

    let session = state
        .storage
        .begin_recovery_session(username, &code_hash, &token_hash, expires_at, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "recovery.begun",
        Some(&session.user_id),
        Some(&session.username),
        None,
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        RecoveryBeginResponse {
            recovery_token: SensitiveString::new(raw_token.expose_secret()),
            username: session.username,
            expires_at: session.expires_at,
        },
    ))
}

/// `POST /auth/recovery/finish`：在完成新 Passkey 或 TOTP 校验后，**原子标记恢复码已消费并递增 `auth_epoch`**。
pub async fn recovery_finish(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<RecoveryFinishRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "recovery-finish", 15, 300).await?;

    let now = current_unix_ts();
    let token_hash = sha256_hex(req.recovery_token.expose().trim().as_bytes());
    let Some(rsess) = state
        .storage
        .get_valid_recovery_session(&token_hash, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::RecoverySessionExpired,
            "恢复会话已过期或无效，请重新验证恢复码",
        ));
    };

    let (plain_codes, code_hashes) =
        generate_recovery_codes().map_err(|c| ApiFailure::new(&ctx, c, "生成新恢复码失败"))?;

    let updated_user = if let (Some(challenge_id), Some(webauthn_cred)) =
        (req.challenge_id.as_deref(), req.webauthn_credential)
    {
        // 分支 A：通过新 Passkey 完成恢复重绑；任一步失败均不会消耗恢复码
        let challenge_rec = state
            .storage
            .consume_webauthn_challenge(challenge_id.trim(), "register", now)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
            .ok_or_else(|| {
                ApiFailure::new(
                    &ctx,
                    ErrorCode::WebAuthnChallengeInvalid,
                    "通行密钥挑战已过期或无效，恢复码未被消耗，请重试",
                )
            })?;

        let expected_ctx_hash = sha256_hex(challenge_rec.context_json.as_bytes());
        if !constant_time_eq_str(&expected_ctx_hash, &challenge_rec.context_hash) {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnChallengeInvalid,
                "恢复挑战上下文完整性校验失败",
            ));
        }

        let reg_ctx: RegisterChallengeContext = serde_json::from_str(&challenge_rec.context_json)
            .map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnChallengeInvalid,
                "恢复挑战上下文损坏",
            )
        })?;

        let token_matches = reg_ctx
            .recovery_session_token_hash
            .as_deref()
            .is_some_and(|h| constant_time_eq_str(h, &token_hash));
        if reg_ctx.mode != WebAuthnRegisterMode::Recovery || !token_matches {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::WebAuthnChallengeInvalid,
                "恢复挑战与当前恢复会话不匹配",
            ));
        }

        let pk_reg: PasskeyRegistration =
            serde_json::from_str(&challenge_rec.state_json).map_err(|_| {
                ApiFailure::new(&ctx, ErrorCode::WebAuthnChallengeInvalid, "挑战状态无效")
            })?;
        let reg_cred: RegisterPublicKeyCredential =
            serde_json::from_value(webauthn_cred).map_err(|_| {
                ApiFailure::new(
                    &ctx,
                    ErrorCode::WebAuthnVerificationFailed,
                    "通行密钥凭据格式无效，恢复码未被消耗",
                )
            })?;

        let passkey = state
            .webauthn
            .finish_passkey_registration(&reg_cred, &pk_reg)
            .map_err(|_| {
                ApiFailure::new(
                    &ctx,
                    ErrorCode::WebAuthnVerificationFailed,
                    "新通行密钥验证失败，恢复码未被消耗，请重试",
                )
            })?;

        let passkey_id = encode_base64url(passkey.cred_id().as_ref());
        let passkey_json = serde_json::to_string(&passkey)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "序列化通行密钥失败"))?;
        let label = sanitize_passkey_label(req.passkey_label.as_deref());

        let completed = state
            .storage
            .complete_passkey_registration(&CompletePasskeyRegInput {
                mode: PasskeyRegModeInput::Recovery {
                    user_id: rsess.user_id.clone(),
                    expected_epoch: rsess.auth_epoch,
                    recovery_session_token_hash: token_hash,
                    recovery_code_hash: rsess.recovery_code_hash,
                },
                passkey_id,
                passkey_json,
                label,
                counter: 0,
                backed_up: true,
                replacement_recovery_hashes: code_hashes,
                now,
            })
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
        completed.user
    } else if let Some(ref totp_code) = req.totp_code {
        // 分支 B：仅允许已正式启用的 TOTP 动态码完成恢复校验；校验失败不消耗恢复码
        let Some(totp_rec) = state
            .storage
            .get_totp(&rsess.user_id)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        else {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::TotpNotEnabled,
                "该账号尚未启用 TOTP，恢复码未被消耗",
            ));
        };
        if !totp_rec.enabled {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::TotpNotEnabled,
                "该账号尚未完成 TOTP 启用确认，恢复码未被消耗",
            ));
        }

        let aad = totp_secret_aad(&rsess.user_id);
        let raw_secret = state
            .unseal_bytes(&aad, &totp_rec.secret_cipher)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "读取 TOTP 密钥失败"))?;

        let step = verify_totp_code(raw_secret.expose_secret(), totp_code.expose(), now as u64)
            .map_err(|c| ApiFailure::new(&ctx, c, "TOTP 动态验证码不正确，恢复码未被消耗"))?;

        state
            .storage
            .complete_recovery_with_totp(&token_hash, step, &code_hashes, now)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    } else {
        return Err(ApiFailure::validation(
            &ctx,
            "credential",
            "请提交新通行密钥凭据或 TOTP 动态验证码以完成恢复",
        ));
    };

    let (cookie, csrf_token) = issue_web_session(
        &state,
        &ctx,
        &headers,
        &updated_user,
        "phone",
        None,
        None,
        now,
    )
    .await?;

    record_audit(
        &state,
        &ctx,
        "recovery.completed",
        Some(&updated_user.id),
        Some(&updated_user.username),
        None,
        None,
    )
    .await;

    let auth_epoch = updated_user.auth_epoch;
    let user_summary = user_record_to_summary(&ctx, &updated_user)?;
    Ok(api_ok_with_cookie(
        &ctx,
        RecoveryFinishResponse {
            user: user_summary,
            csrf_token,
            auth_epoch,
            recovery_codes: plain_codes,
        },
        cookie,
    ))
}

/// `POST /auth/recovery/regenerate`：重新生成 10 组恢复码（需近 5 分钟强认证）。
pub async fn recovery_regenerate(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let auth =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION).await?;
    enforce_rate_limit(&state, &ctx, "recovery-regen", 10, 300).await?;

    let (plain_codes, hashes) =
        generate_recovery_codes().map_err(|c| ApiFailure::new(&ctx, c, "生成恢复码失败"))?;
    let now = current_unix_ts();

    state
        .storage
        .regenerate_recovery_codes(&auth.user.id, &hashes, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "recovery.regenerated",
        Some(&auth.user.id),
        Some(&auth.user.username),
        None,
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        RegenerateRecoveryResponse {
            recovery_codes: plain_codes,
        },
    ))
}

/// `GET /auth/passkeys`：列出当前用户已绑定的全部通行密钥摘要。
pub async fn list_passkeys(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::READ).await?;
    let list = state
        .storage
        .list_passkeys_for_user(&auth.user.id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let passkeys = list
        .into_iter()
        .map(|p| PasskeySummary {
            id: p.id,
            label: p.label,
            backed_up: p.backed_up,
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        })
        .collect();

    Ok(api_ok(&ctx, PasskeyListResponse { passkeys }))
}

/// `DELETE /auth/passkeys/{id}`：吊销指定通行密钥（禁止删除最后一把认证凭据，吊销递增 `auth_epoch`）。
pub async fn delete_passkey(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(passkey_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let auth =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION).await?;

    let now = current_unix_ts();
    let new_epoch = state
        .storage
        .revoke_passkey(&auth.user.id, passkey_id.trim(), now)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                ApiFailure::new(&ctx, ErrorCode::PasskeyNotFound, "指定的通行密钥不存在")
            }
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    record_audit(
        &state,
        &ctx,
        "passkey.revoked",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(passkey_id.trim()),
        None,
    )
    .await;

    let clear_cookie = build_clear_session_cookie(&state.config);
    Ok(api_ok_with_cookie(
        &ctx,
        RevokePasskeyResponse {
            revoked_id: passkey_id,
            auth_epoch: new_epoch,
        },
        clear_cookie,
    ))
}

/// `POST /auth/logout`：注销当前 Web 会话、关闭其绑定的手机配对并清除 Cookie。
pub async fn auth_logout(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;

    if let Some(raw_cookie) = extract_session_cookie(&headers, &state.config) {
        let id_hash = sha256_hex(raw_cookie.expose_secret().as_bytes());
        if let Some(found) = state
            .storage
            .get_web_session(&id_hash)
            .await
            .map_err(|e| ApiFailure::from_storage(&ctx, e))?
        {
            let provided_csrf = headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .unwrap_or("");
            if provided_csrf.is_empty()
                || !constant_time_eq_str(provided_csrf, &found.session.csrf_token)
            {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::CsrfMismatch,
                    "CSRF 校验失败，无法注销会话",
                ));
            }
            let now = current_unix_ts();
            let _ = state.storage.delete_web_session(&id_hash, now).await;
            record_audit(
                &state,
                &ctx,
                "session.logout",
                Some(&found.user.id),
                Some(&found.user.username),
                None,
                None,
            )
            .await;
        }
    }

    let clear_cookie = build_clear_session_cookie(&state.config);
    Ok(api_ok_with_cookie(
        &ctx,
        LogoutResponse { logged_out: true },
        clear_cookie,
    ))
}

fn sanitize_display_name(
    ctx: &RequestContext,
    raw: &str,
    fallback: &str,
) -> Result<String, ApiFailure> {
    if raw.contains('\0') {
        return Err(ApiFailure::validation(
            ctx,
            "display_name",
            "显示名称含非法字符",
        ));
    }
    let trimmed = raw.trim();
    let chosen = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    Ok(chosen.chars().take(80).collect())
}

fn sanitize_passkey_label(raw: Option<&str>) -> String {
    let cleaned = raw
        .unwrap_or("")
        .trim()
        .replace('\0', "")
        .chars()
        .take(80)
        .collect::<String>();
    if cleaned.is_empty() {
        "手机通行密钥".to_string()
    } else {
        cleaned
    }
}

fn build_passkey_reg_mode(
    ctx: &RequestContext,
    reg_ctx: &RegisterChallengeContext,
    now: i64,
) -> Result<PasskeyRegModeInput, ApiFailure> {
    match reg_ctx.mode {
        WebAuthnRegisterMode::Install => Ok(PasskeyRegModeInput::Install {
            new_user: NewUserRecord {
                id: reg_ctx.user_id.clone(),
                username: reg_ctx.username.clone(),
                display_name: reg_ctx.display_name.clone(),
                role: UserRole::Admin,
                handle: reg_ctx.handle.clone(),
                vault_kdf_params_json: None,
                wrapped_vmk_passphrase: None,
                created_at: now,
            },
        }),
        WebAuthnRegisterMode::Invite => Ok(PasskeyRegModeInput::Invite {
            user_id: reg_ctx.user_id.clone(),
            expected_epoch: reg_ctx.expected_epoch,
            enrollment_token_hash: reg_ctx
                .enrollment_token_hash
                .clone()
                .ok_or_else(|| ApiFailure::new(ctx, ErrorCode::InviteInvalid, "邀请上下文缺失"))?,
            reset_existing: reg_ctx.reset_existing,
        }),
        WebAuthnRegisterMode::Recovery => Ok(PasskeyRegModeInput::Recovery {
            user_id: reg_ctx.user_id.clone(),
            expected_epoch: reg_ctx.expected_epoch,
            recovery_session_token_hash: reg_ctx.recovery_session_token_hash.clone().ok_or_else(
                || ApiFailure::new(ctx, ErrorCode::RecoverySessionExpired, "恢复上下文缺失"),
            )?,
            recovery_code_hash: reg_ctx.recovery_code_hash.clone().ok_or_else(|| {
                ApiFailure::new(ctx, ErrorCode::RecoveryCodeInvalid, "恢复码缺失")
            })?,
        }),
        WebAuthnRegisterMode::Add => Ok(PasskeyRegModeInput::Add {
            user_id: reg_ctx.user_id.clone(),
            expected_epoch: reg_ctx.expected_epoch,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
async fn issue_web_session(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    user: &owncore_storage::UserRecord,
    purpose: &str,
    approval_proof_hash: Option<String>,
    approval_proof_exp: Option<i64>,
    now: i64,
) -> Result<(axum::http::HeaderValue, SensitiveString), ApiFailure> {
    let raw_session = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::InternalError, "生成会话令牌失败"))?;
    let csrf_token = generate_secret_token_b64url(24)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::InternalError, "生成 CSRF 令牌失败"))?;
    let prev_hash = extract_session_cookie(headers, &state.config)
        .map(|c| sha256_hex(c.expose_secret().as_bytes()));

    state
        .storage
        .create_web_session(
            &WebSessionRecord {
                id_hash: sha256_hex(raw_session.expose_secret().as_bytes()),
                user_id: user.id.clone(),
                purpose: purpose.to_string(),
                auth_epoch: user.auth_epoch,
                csrf_token: csrf_token.expose_secret().to_string(),
                approval_proof_hash,
                approval_proof_exp,
                created_at: now,
                last_seen_at: now,
                auth_at: now,
            },
            prev_hash.as_deref(),
        )
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?;

    let cookie = build_session_cookie(raw_session.expose_secret(), &state.config);
    Ok((cookie, SensitiveString::new(csrf_token.expose_secret())))
}
