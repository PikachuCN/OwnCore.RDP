//! 桌面端配对协议（`/api/v1/pairings/*`）与手机端配对控制（`/pair/*`）路由实现。

use std::collections::HashSet;

use axum::Extension;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use owncore_crypto::{
    MAX_ENVELOPE_CIPHERTEXT_BYTES, constant_time_eq_str, decode_base64url, generate_id_b64url,
    generate_numeric_code_6, generate_secret_token_b64url, sha256_hex,
    validate_p256_public_key_b64,
};
use owncore_protocol::{
    ApproveBatchRequest, ApproveBatchResponse, ApproveSessionRequest, ApproveSessionResponse,
    ApprovedTicketRef, ClaimTicketRequest, ClaimTicketResponse, CreatePairingRequest,
    CreatePairingResponse, ErrorCode, PairTicketSummary, PairingHeartbeatRequest,
    PairingHeartbeatResponse, PairingSessionMode, PairingState, PairingStatus, PhoneBindRequest,
    PhoneBindResponse, PhoneEnvelope, PhoneInspectRequest, PhoneInspectResponse, PhoneVaultRef,
    ReportTicketRequest, SensitiveString, validate_host,
};
use owncore_storage::{
    DesktopSessionRecord, NewPairTicketRecord, PairTicketRecord, PairingRecord, StorageError,
    WebSessionWithUser,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::AppState;
use crate::security::{
    ApiFailure, RequestContext, SafeJson, WebAuthPolicy, api_ok, authenticate_web_session,
    current_unix_ts, enforce_rate_limit, extract_bearer_token, record_audit,
    user_record_to_summary, verify_web_origin,
};

const PAIRING_SCAN_TTL_SECS: i64 = 120;
const PAIRING_BOUND_TTL_SECS: i64 = 1_800;
const PAIRING_HEARTBEAT_TIMEOUT_SECS: i64 = 90;
const TICKET_TTL_SECS: i64 = 60;
const MAX_BATCH_APPROVE_ITEMS: usize = 64;
const SESSION_APPROVE_MIN_TTL_SECS: u64 = 60;
const SESSION_APPROVE_MAX_TTL_SECS: u64 = 43_200;
const DEFAULT_VMK_HANDOFF_TICKET_ID: &str = "vmk-handoff";

fn pairing_handoff_aad(pairing_id: &str) -> String {
    format!("owncore-pairing-handoff-v1:{pairing_id}")
}

#[derive(Serialize)]
struct HeartbeatWireResponse {
    #[serde(flatten)]
    base: PairingHeartbeatResponse,
    #[serde(skip_serializing_if = "Option::is_none")]
    handoff_ticket_id: Option<String>,
}

#[derive(Serialize)]
struct RecordedResponse {
    recorded: bool,
}

#[derive(Serialize)]
struct ClosedResponse {
    closed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<String>,
}

#[derive(Deserialize)]
pub struct PhonePairingIdRequest {
    pub pairing_id: String,
}

#[derive(Serialize)]
struct ActivePairingItem {
    pairing_id: String,
    status: PairingStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    verification_code: String,
    session_mode: PairingSessionMode,
    created_at: i64,
    expires_at: i64,
    last_seen: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_approved_until: Option<i64>,
}

#[derive(Serialize)]
struct ActivePairingsResponse {
    pairings: Vec<ActivePairingItem>,
}

/// 校验手机端提交的一次性 `PhoneEnvelope` 格式（严格检查非压缩 P-256 公钥、12B IV 与密文上限）。
fn validate_phone_envelope(ctx: &RequestContext, env: &PhoneEnvelope) -> Result<(), ApiFailure> {
    if env.version != 1 {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::EnvelopeInvalid,
            "不支持的端到端信封版本",
        ));
    }
    if validate_p256_public_key_b64(&env.public_key).is_err() {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::EnvelopeInvalid,
            "端到端信封公钥不是有效的 P-256 非压缩公钥",
        ));
    }
    let iv = decode_base64url(&env.iv)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::EnvelopeInvalid, "端到端信封 IV 编码无效"))?;
    if iv.len() != 12 {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::EnvelopeInvalid,
            "端到端信封 IV 长度必须为 12 字节",
        ));
    }
    let ct = decode_base64url(&env.ciphertext)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::EnvelopeInvalid, "端到端信封密文编码无效"))?;
    if ct.len() < 16 || ct.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::EnvelopeInvalid,
            "端到端信封密文长度超出允许范围",
        ));
    }
    Ok(())
}

fn validate_ticket_id(ctx: &RequestContext, ticket_id: &str) -> Result<(), ApiFailure> {
    if !(8..=64).contains(&ticket_id.len())
        || !ticket_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ApiFailure::validation(
            ctx,
            "ticket_id",
            "票据标识格式无效（仅允许 8..=64 位字母数字及 -/_）",
        ));
    }
    Ok(())
}

fn ticket_record_to_summary(rec: PairTicketRecord) -> PairTicketSummary {
    PairTicketSummary {
        ticket_id: rec.id,
        batch_id: rec.batch_id,
        host_id: rec.host_id.and_then(|s| Uuid::parse_str(&s).ok()),
        phone_cred_ref: rec.phone_cred_ref,
        host_name: rec.host_name,
        username: rec.username,
        status: rec.status,
        session_state: rec.session_state,
        expires_at: rec.expires_at,
        has_envelope: rec.envelope_json.is_some(),
    }
}

fn build_pairing_state(
    pairing: &PairingRecord,
    effective_status: PairingStatus,
    tickets: Vec<PairTicketRecord>,
    next_ticket_cursor: i64,
) -> PairingState {
    PairingState {
        pairing_id: pairing.id.clone(),
        status: effective_status,
        verification_code: pairing.verification_code.clone(),
        session_mode: pairing.session_mode,
        expires_at: pairing.expires_at,
        session_approved_until: pairing.session_approved_until,
        has_vmk_handoff: pairing.vmk_handoff_envelope_json.is_some(),
        next_ticket_cursor,
        tickets: tickets.into_iter().map(ticket_record_to_summary).collect(),
    }
}

async fn authenticate_pairing_client(
    state: &AppState,
    ctx: &RequestContext,
    pairing_id: &str,
    headers: &HeaderMap,
) -> Result<PairingRecord, ApiFailure> {
    let bearer = extract_bearer_token(ctx, headers)?;
    let Some(pairing) = state
        .storage
        .get_pairing(pairing_id)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?
    else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingNotFound,
            "配对会话不存在，请重新生成二维码",
        ));
    };

    let provided_hash = sha256_hex(bearer.expose_secret().as_bytes());
    if !constant_time_eq_str(&provided_hash, &pairing.client_hash) {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingAuthFailed,
            "配对客户端密钥校验失败",
        ));
    }
    Ok(pairing)
}

async fn require_phone_owned_pairing(
    state: &AppState,
    ctx: &RequestContext,
    pairing_id: &str,
    auth: &WebSessionWithUser,
    now: i64,
) -> Result<PairingRecord, ApiFailure> {
    let Some(pairing) = state
        .storage
        .get_pairing(pairing_id)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?
    else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingNotFound,
            "配对会话不存在",
        ));
    };

    if pairing.user_id.as_deref() != Some(auth.user.id.as_str()) {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingAuthFailed,
            "当前配对不属于您的账号",
        ));
    }
    let Some(ref phone_hash) = pairing.phone_hash else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingAuthFailed,
            "配对尚未完成手机绑定",
        ));
    };
    if !constant_time_eq_str(phone_hash, &auth.session.id_hash) {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingAuthFailed,
            "请使用完成配对的手机浏览器会话继续审批",
        ));
    }

    if pairing.status != PairingStatus::Paired {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingEnded,
            "配对会话已结束，请在电脑重新扫码",
        ));
    }
    if pairing.expires_at <= now || pairing.last_seen_at <= now - PAIRING_HEARTBEAT_TIMEOUT_SECS {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::PairingExpired,
            "配对会话已超时，请在电脑重新扫码",
        ));
    }
    if pairing.auth_epoch != auth.user.auth_epoch {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::SessionRevoked,
            "账号凭据已更新，当前配对已吊销",
        ));
    }

    Ok(pairing)
}

// ============================================================================
// 客户端 API：/api/v1/pairings/*
// ============================================================================

/// `POST /api/v1/pairings`：桌面端发起新的二维码配对会话。
pub async fn client_create_pairing(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    SafeJson(req): SafeJson<CreatePairingRequest>,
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
            "服务端尚未完成初始化安装",
        ));
    }
    enforce_rate_limit(&state, &ctx, "pair-create", 30, 300).await?;

    if validate_p256_public_key_b64(&req.client_public_key).is_err() {
        return Err(ApiFailure::validation(
            &ctx,
            "client_public_key",
            "客户端 P-256 非压缩公钥格式无效",
        ));
    }

    let device_name = req
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(|s| s.chars().take(80).collect::<String>());

    let now = current_unix_ts();
    let pairing_id = generate_id_b64url()
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成配对 ID 失败"))?;
    let client_secret = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成配对密钥失败"))?;
    let qr_token = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成二维码令牌失败"))?;
    let verification_code = generate_numeric_code_6()
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成核对验证码失败"))?;

    let expires_at = now + PAIRING_SCAN_TTL_SECS;
    let pairing = PairingRecord {
        id: pairing_id.clone(),
        client_hash: sha256_hex(client_secret.expose_secret().as_bytes()),
        qr_hash: sha256_hex(qr_token.expose_secret().as_bytes()),
        phone_hash: None,
        user_id: None,
        auth_epoch: 0,
        verification_code: verification_code.clone(),
        client_public_key: req.client_public_key.clone(),
        device_name,
        session_mode: req.requested_mode,
        status: PairingStatus::Pending,
        ttl_seconds: PAIRING_BOUND_TTL_SECS,
        scan_expires_at: expires_at,
        expires_at,
        last_seen_at: now,
        session_approved_until: None,
        pending_desktop_token_cipher: None,
        vmk_handoff_envelope_json: None,
        vmk_handoff_ticket_id: None,
        created_at: now,
    };

    state
        .storage
        .create_pairing(&pairing)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let qr_url = format!(
        "{}/pair#{}.{}.{}",
        state.config.origin,
        pairing_id,
        qr_token.expose_secret(),
        req.client_public_key
    );

    Ok(api_ok(
        &ctx,
        CreatePairingResponse {
            pairing_id,
            client_secret: SensitiveString::new(client_secret.expose_secret()),
            qr_token: SensitiveString::new(qr_token.expose_secret()),
            qr_url: SensitiveString::new(qr_url),
            verification_code,
            expires_at,
        },
    ))
}

/// `POST /api/v1/pairings/{id}/heartbeat`：桌面端心跳保活、游标拉取票据并一次性弹出会话令牌/VMK 交接信封。
pub async fn client_pairing_heartbeat(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(pairing_id): Path<String>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PairingHeartbeatRequest>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "pair-api", 1200, 60).await?;
    let _ = authenticate_pairing_client(&state, &ctx, &pairing_id, &headers).await?;

    if req.ticket_cursor < 0 {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCursor,
            "票据分页游标不能为负数",
        ));
    }

    let now = current_unix_ts();
    let out = state
        .storage
        .heartbeat_pairing(&pairing_id, req.ticket_cursor, 64, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let desktop_session_token = match out.popped_desktop_token_cipher {
        Some(cipher) => {
            let aad = pairing_handoff_aad(&pairing_id);
            let raw = state.unseal_bytes(&aad, &cipher).map_err(|_| {
                ApiFailure::new(&ctx, ErrorCode::InternalError, "解封桌面会话交接令牌失败")
            })?;
            let token_str = String::from_utf8(raw.expose_secret().to_vec())
                .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "交接令牌格式异常"))?;
            Some(SensitiveString::new(token_str))
        }
        None => None,
    };

    let vmk_handoff_envelope = match out.popped_vmk_handoff_envelope_json {
        Some(json_str) => serde_json::from_str::<PhoneEnvelope>(&json_str).ok(),
        None => None,
    };
    let handoff_ticket_id = if vmk_handoff_envelope.is_some() {
        out.popped_vmk_handoff_ticket_id
    } else {
        None
    };

    let user = match out.user {
        Some(ref u) => Some(user_record_to_summary(&ctx, u)?),
        None => None,
    };

    let state_dto = build_pairing_state(
        &out.pairing,
        out.effective_status,
        out.tickets,
        out.next_ticket_cursor,
    );

    Ok(api_ok(
        &ctx,
        HeartbeatWireResponse {
            base: PairingHeartbeatResponse {
                state: state_dto,
                desktop_session_token,
                vmk_handoff_envelope,
                user,
            },
            handoff_ticket_id,
        },
    ))
}

/// `POST /api/v1/pairings/{id}/claim`：原子领取审批票据并在数据库瞬间擦除 `envelope`。
pub async fn client_claim_ticket(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(pairing_id): Path<String>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<ClaimTicketRequest>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "pair-api", 1200, 60).await?;
    let pairing = authenticate_pairing_client(&state, &ctx, &pairing_id, &headers).await?;

    let ticket_id = req.ticket_id.trim();
    validate_ticket_id(&ctx, ticket_id)?;

    let now = current_unix_ts();
    let claimed = state
        .storage
        .claim_ticket(&pairing_id, ticket_id, now)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                ApiFailure::new(&ctx, ErrorCode::TicketNotFound, "审批票据不存在")
            }
            StorageError::TicketAlreadyClaimed => {
                ApiFailure::new(&ctx, ErrorCode::TicketAlreadyClaimed, "审批票据已被领取")
            }
            StorageError::TicketExpired => {
                ApiFailure::new(&ctx, ErrorCode::TicketExpired, "审批票据已过期，请重新批准")
            }
            StorageError::EpochRevoked => {
                ApiFailure::new(&ctx, ErrorCode::SessionRevoked, "配对关联账号认证已吊销")
            }
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    let envelope = match claimed.envelope_json {
        Some(raw) => Some(serde_json::from_str::<PhoneEnvelope>(&raw).map_err(|_| {
            ApiFailure::new(&ctx, ErrorCode::EnvelopeInvalid, "票据端到端信封数据损坏")
        })?),
        None => None,
    };

    record_audit(
        &state,
        &ctx,
        "pair.claimed",
        pairing.user_id.as_deref(),
        None,
        Some(ticket_id),
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        ClaimTicketResponse {
            ticket_id: claimed.ticket.id,
            host_id: claimed
                .ticket
                .host_id
                .and_then(|s| Uuid::parse_str(&s).ok()),
            phone_cred_ref: claimed.ticket.phone_cred_ref,
            host_name: claimed.ticket.host_name,
            host: claimed.ticket.host,
            port: claimed.ticket.port,
            username: claimed.ticket.username,
            domain: claimed.ticket.domain,
            envelope,
            expires_at: claimed.ticket.expires_at,
        },
    ))
}

/// `POST /api/v1/pairings/{id}/report`：桌面端回报票据对应的 RDP 会话连接状态。
pub async fn client_report_ticket(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(pairing_id): Path<String>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<ReportTicketRequest>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "pair-api", 1200, 60).await?;
    let _ = authenticate_pairing_client(&state, &ctx, &pairing_id, &headers).await?;

    let ticket_id = req.ticket_id.trim();
    validate_ticket_id(&ctx, ticket_id)?;

    state
        .storage
        .report_ticket_state(
            &pairing_id,
            ticket_id,
            req.session_state,
            req.error_code.map(|c| c.as_str()),
        )
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                ApiFailure::new(&ctx, ErrorCode::TicketNotFound, "审批票据不存在")
            }
            StorageError::InvalidState(_) => ApiFailure::new(
                &ctx,
                ErrorCode::TicketInvalidState,
                "当前票据状态不允许此回报",
            ),
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    Ok(api_ok(&ctx, RecordedResponse { recorded: true }))
}

/// `POST /api/v1/pairings/{id}/close`：桌面端主动关闭配对并擦除所有未领取票据信封。
pub async fn client_close_pairing(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(pairing_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "pair-api", 1200, 60).await?;
    let pairing = authenticate_pairing_client(&state, &ctx, &pairing_id, &headers).await?;

    let now = current_unix_ts();
    state
        .storage
        .close_pairing(&pairing_id, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "pair.closed",
        pairing.user_id.as_deref(),
        None,
        Some(&pairing_id),
        Some("client"),
    )
    .await;

    Ok(api_ok(
        &ctx,
        ClosedResponse {
            closed: true,
            pairing_id: Some(pairing_id),
        },
    ))
}

// ============================================================================
// 手机端配对控制：/pair/*
// ============================================================================

/// `POST /pair/inspect`：手机扫码后检查配对核对码与桌面公钥（登录前可调用，校验 Origin）。
pub async fn phone_inspect_pairing(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PhoneInspectRequest>,
) -> Result<Response, ApiFailure> {
    verify_web_origin(&ctx, &headers, &state.config)?;
    enforce_rate_limit(&state, &ctx, "pair-inspect", 30, 300).await?;

    let Some(pairing) = state
        .storage
        .get_pairing(req.pairing_id.trim())
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingNotFound,
            "配对二维码不存在，请重新生成",
        ));
    };

    let provided_qr_hash = sha256_hex(req.qr_token.expose().as_bytes());
    if !constant_time_eq_str(&provided_qr_hash, &pairing.qr_hash) {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingAuthFailed,
            "二维码令牌无效",
        ));
    }

    let now = current_unix_ts();
    if pairing.status != PairingStatus::Pending {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingInvalidState,
            "二维码已被处理或配对已结束",
        ));
    }
    if pairing.scan_expires_at <= now
        || pairing.expires_at <= now
        || pairing.last_seen_at <= now - PAIRING_HEARTBEAT_TIMEOUT_SECS
    {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingExpired,
            "配对二维码已过期，请在电脑端刷新",
        ));
    }

    Ok(api_ok(
        &ctx,
        PhoneInspectResponse {
            pairing_id: pairing.id,
            verification_code: pairing.verification_code,
            device_name: pairing.device_name,
            client_public_key: pairing.client_public_key,
            requested_mode: pairing.session_mode,
            expires_at: pairing.scan_expires_at,
        },
    ))
}

/// `POST /pair/bind`：手机完成 2FA 验证后绑定配对会话。
pub async fn phone_bind_pairing(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PhoneBindRequest>,
) -> Result<Response, ApiFailure> {
    let auth =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::SENSITIVE_MUTATION).await?;

    let pairing_id = req.pairing_id.trim();
    let Some(existing) = state
        .storage
        .get_pairing(pairing_id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingNotFound,
            "配对会话不存在",
        ));
    };

    let qr_hash = sha256_hex(req.qr_token.expose().as_bytes());
    if !constant_time_eq_str(&qr_hash, &existing.qr_hash) {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingAuthFailed,
            "二维码令牌不匹配",
        ));
    }

    // 强制校验针对当前二维码签发且未过期的 120s 手机审批证明（禁止无证明直接绑定）
    let now = current_unix_ts();
    let expected_proof = sha256_hex(format!("{pairing_id}:{qr_hash}").as_bytes());
    let proof_valid = match (
        auth.session.approval_proof_hash.as_deref(),
        auth.session.approval_proof_exp,
    ) {
        (Some(proof_hash), Some(proof_exp)) if proof_exp > now => {
            constant_time_eq_str(proof_hash, &expected_proof)
        }
        _ => false,
    };
    if !proof_valid {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::ApprovalProofRequired,
            "请先为当前配对二维码完成手机 Passkey 或 TOTP 身份验证",
        ));
    }

    let bound = state
        .storage
        .bind_pairing(
            pairing_id,
            &auth.user.id,
            auth.user.auth_epoch,
            &auth.session.id_hash,
            now + PAIRING_BOUND_TTL_SECS,
            now,
        )
        .await
        .map_err(|e| match e {
            StorageError::InvalidState(_) => {
                ApiFailure::new(&ctx, ErrorCode::PairingInvalidState, "配对已处理或已过期")
            }
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    record_audit(
        &state,
        &ctx,
        "pair.bound",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(pairing_id),
        None,
    )
    .await;

    let phone_refs = load_phone_vault_refs(&state, &ctx, &auth.user.id).await?;
    let (tickets, next_cursor) = state
        .storage
        .list_tickets_for_pairing(pairing_id, 0, 64, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
    let client_public_key = bound.client_public_key.clone();
    let state_dto = build_pairing_state(&bound, PairingStatus::Paired, tickets, next_cursor);

    Ok(api_ok(
        &ctx,
        PhoneBindResponse {
            state: state_dto,
            client_public_key,
            vault_owner_handle: auth.user.handle,
            phone_vault_refs: phone_refs,
        },
    ))
}

/// `POST /pair/state`：手机端查询当前已绑定配对的实时状态、活动票据与手机 Vault 元数据索引。
pub async fn phone_pairing_state(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PhonePairingIdRequest>,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::MUTATION).await?;
    let now = current_unix_ts();
    let pairing =
        require_phone_owned_pairing(&state, &ctx, req.pairing_id.trim(), &auth, now).await?;

    let phone_refs = load_phone_vault_refs(&state, &ctx, &auth.user.id).await?;
    let (tickets, next_cursor) = state
        .storage
        .list_tickets_for_pairing(&pairing.id, 0, 100, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;
    let client_public_key = pairing.client_public_key.clone();
    let state_dto = build_pairing_state(&pairing, PairingStatus::Paired, tickets, next_cursor);

    Ok(api_ok(
        &ctx,
        PhoneBindResponse {
            state: state_dto,
            client_public_key,
            vault_owner_handle: auth.user.handle,
            phone_vault_refs: phone_refs,
        },
    ))
}

/// `POST /pair/approve-session`：手机端批准桌面快速工作区会话（可选附带一次性 VMK 交接信封）。
pub async fn phone_approve_session(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<ApproveSessionRequest>,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::MUTATION).await?;
    let now = current_unix_ts();
    let pairing =
        require_phone_owned_pairing(&state, &ctx, req.pairing_id.trim(), &auth, now).await?;

    if pairing.session_mode == PairingSessionMode::ApprovalOnly {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingInvalidState,
            "当前配对处于仅逐次审批模式，不支持签发桌面快速会话",
        ));
    }

    let (vmk_envelope_json, handoff_ticket_id) = match req.vmk_handoff_envelope {
        Some(ref env) => {
            validate_phone_envelope(&ctx, env)?;
            let tid = req
                .handoff_ticket_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_VMK_HANDOFF_TICKET_ID);
            validate_ticket_id(&ctx, tid)?;
            let json = serde_json::to_string(env).map_err(|_| {
                ApiFailure::new(&ctx, ErrorCode::EnvelopeInvalid, "序列化交接信封失败")
            })?;
            (Some(json), Some(tid.to_string()))
        }
        None => (None, None),
    };

    let ttl = req
        .ttl_seconds
        .clamp(SESSION_APPROVE_MIN_TTL_SECS, SESSION_APPROVE_MAX_TTL_SECS) as i64;
    let approved_until = now + ttl;

    let raw_desktop_token = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成桌面会话令牌失败"))?;
    let pending_cipher = state
        .seal_bytes(
            &pairing_handoff_aad(&pairing.id),
            raw_desktop_token.expose_secret().as_bytes(),
        )
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "加密暂存桌面令牌失败"))?;

    let desktop_session = DesktopSessionRecord {
        token_hash: sha256_hex(raw_desktop_token.expose_secret().as_bytes()),
        user_id: auth.user.id.clone(),
        auth_epoch: auth.user.auth_epoch,
        device_id: format!("pairing:{}", pairing.id),
        device_name: pairing.device_name.clone(),
        pairing_id: Some(pairing.id.clone()),
        expires_at: approved_until,
        created_at: now,
        last_seen_at: now,
    };

    let vmk_handoff_queued = vmk_envelope_json.is_some();
    state
        .storage
        .approve_pairing_session(
            &pairing.id,
            &auth.user.id,
            auth.user.auth_epoch,
            approved_until,
            &desktop_session,
            &pending_cipher,
            vmk_envelope_json.as_deref(),
            handoff_ticket_id.as_deref(),
            now,
        )
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "pair.session_approved",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(&pairing.id),
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        ApproveSessionResponse {
            pairing_id: pairing.id,
            session_approved_until: approved_until,
            vmk_handoff_queued,
        },
    ))
}

/// `POST /pair/approve-batch`：手机端批量批准高敏或手机 Vault 主机（携带一次性端到端信封）。
pub async fn phone_approve_batch(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<ApproveBatchRequest>,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::MUTATION).await?;
    let now = current_unix_ts();
    let pairing =
        require_phone_owned_pairing(&state, &ctx, req.pairing_id.trim(), &auth, now).await?;

    if req.items.is_empty() {
        return Err(ApiFailure::validation(
            &ctx,
            "items",
            "至少选择一台主机进行审批",
        ));
    }
    if req.items.len() > MAX_BATCH_APPROVE_ITEMS {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::BatchLimitExceeded,
            "单次批量审批数量不能超过 64 台",
        ));
    }

    let batch_id = generate_id_b64url()
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成批次 ID 失败"))?;
    let expires_at = now + TICKET_TTL_SECS;

    let mut seen_ticket_ids = HashSet::with_capacity(req.items.len());
    let mut ticket_records = Vec::with_capacity(req.items.len());
    let mut ticket_refs = Vec::with_capacity(req.items.len());

    for item in req.items {
        let tid = item.ticket_id.trim();
        validate_ticket_id(&ctx, tid)?;
        if !seen_ticket_ids.insert(tid.to_string()) {
            return Err(ApiFailure::new(
                &ctx,
                ErrorCode::TicketReplayDetected,
                "批量审批中包含重复的票据标识",
            ));
        }

        let host_name = item.host_name.trim();
        if host_name.is_empty() || host_name.len() > 120 || host_name.contains('\0') {
            return Err(ApiFailure::validation(&ctx, "host_name", "主机名称无效"));
        }
        let host = item.host.trim();
        validate_host(host).map_err(|e| ApiFailure::validation(&ctx, "host", e.to_string()))?;
        if item.port == 0 {
            return Err(ApiFailure::validation(&ctx, "port", "目标端口不能为 0"));
        }
        let username = item.username.trim();
        if username.is_empty() || username.len() > 256 || username.contains('\0') {
            return Err(ApiFailure::validation(&ctx, "username", "登录用户名无效"));
        }
        let domain = item
            .domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .map(|s| s.chars().take(128).collect::<String>());

        validate_phone_envelope(&ctx, &item.envelope)?;
        let envelope_json = serde_json::to_string(&item.envelope)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::EnvelopeInvalid, "序列化信封失败"))?;

        ticket_records.push(NewPairTicketRecord {
            id: tid.to_string(),
            pairing_id: pairing.id.clone(),
            batch_id: Some(batch_id.clone()),
            host_id: item.host_id.map(|u| u.to_string()),
            phone_cred_ref: item.phone_cred_ref.clone(),
            host_name: host_name.to_string(),
            host: host.to_string(),
            port: item.port,
            username: username.to_string(),
            domain,
            envelope_json,
            expires_at,
            created_at: now,
        });
        ticket_refs.push(ApprovedTicketRef {
            ticket_id: tid.to_string(),
            host_id: item.host_id,
            phone_cred_ref: item.phone_cred_ref,
            expires_at,
        });
    }

    state
        .storage
        .approve_pairing_batch(&pairing.id, &ticket_records, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "pair.batch_approved",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(&format!("{}:{}", pairing.id, batch_id)),
        Some(&format!("count={}", ticket_refs.len())),
    )
    .await;

    Ok(api_ok(
        &ctx,
        ApproveBatchResponse {
            batch_id,
            tickets: ticket_refs,
        },
    ))
}

/// `POST /pair/close`：手机端主动断开配对（支持从当前审批页或账号活跃设备列表断开）。
pub async fn phone_close_pairing(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PhonePairingIdRequest>,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::MUTATION).await?;
    let now = current_unix_ts();
    let pairing_id = req.pairing_id.trim();

    let Some(pairing) = state
        .storage
        .get_pairing(pairing_id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?
    else {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::PairingNotFound,
            "配对会话不存在",
        ));
    };
    if pairing.user_id.as_deref() != Some(auth.user.id.as_str()) {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::Forbidden,
            "无权关闭其他用户的配对会话",
        ));
    }

    state
        .storage
        .close_pairing(pairing_id, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "pair.closed",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(pairing_id),
        Some("phone"),
    )
    .await;

    Ok(api_ok(
        &ctx,
        ClosedResponse {
            closed: true,
            pairing_id: Some(pairing_id.to_string()),
        },
    ))
}

/// `GET /pair/active`：列出当前用户全部活跃中的桌面配对设备。
pub async fn phone_active_pairings(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let auth = authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::READ).await?;
    let now = current_unix_ts();
    let list = state
        .storage
        .list_active_pairings_for_user(&auth.user.id, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let pairings = list
        .into_iter()
        .map(|p| ActivePairingItem {
            pairing_id: p.id,
            status: p.status,
            device_name: p.device_name,
            verification_code: p.verification_code,
            session_mode: p.session_mode,
            created_at: p.created_at,
            expires_at: p.expires_at,
            last_seen: p.last_seen_at,
            session_approved_until: p.session_approved_until,
        })
        .collect();

    Ok(api_ok(&ctx, ActivePairingsResponse { pairings }))
}

async fn load_phone_vault_refs(
    state: &AppState,
    ctx: &RequestContext,
    user_id: &str,
) -> Result<Vec<PhoneVaultRef>, ApiFailure> {
    let recs = state
        .storage
        .list_phone_vault_refs(user_id)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?;
    Ok(recs
        .into_iter()
        .map(|r| PhoneVaultRef {
            id: r.id,
            display_name: r.display_name,
            host: r.host,
            port: r.port,
            username: r.username,
            domain: r.domain,
            updated_at: r.updated_at,
        })
        .collect())
}
