//! 极简多用户管理后台接口（`/admin/api/*`：强制 Admin + 近 5 分钟强认证 + CSRF + Origin）。

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use owncore_crypto::{generate_secret_token_b64url, generate_token_b64url, sha256_hex};
use owncore_protocol::{
    AuditLogEntry, AuditQuery, AuditQueryResponse, ErrorCode, InvitePurpose, InviteRequest,
    InviteResponse, SensitiveString, UpdateUserRequest, UserSummary, validate_username,
};
use owncore_storage::{AuditLogFilter, NewUserRecord, StorageError};
use serde::Serialize;
use uuid::Uuid;

use crate::config::AppState;
use crate::security::{
    ApiFailure, RequestContext, SafeJson, WebAuthPolicy, api_ok, authenticate_web_session,
    current_unix_ts, enforce_rate_limit, record_audit, user_record_to_summary,
};

const INVITE_DEFAULT_TTL_SECS: u64 = 900;
const INVITE_MIN_TTL_SECS: u64 = 60;
const INVITE_MAX_TTL_SECS: u64 = 86_400;

#[derive(Serialize)]
struct AdminUsersListResponse {
    users: Vec<UserSummary>,
}

#[derive(Serialize)]
struct AdminUserResponse {
    user: UserSummary,
}

#[derive(Serialize)]
struct RevokeSessionsResponse {
    user_id: Uuid,
    auth_epoch: i64,
}

/// `GET /admin/api/users`：列出全部隔离空间用户摘要。
pub async fn admin_list_users(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let _admin =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::ADMIN_READ).await?;
    let records = state
        .storage
        .list_users()
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let mut users = Vec::with_capacity(records.len());
    for rec in &records {
        users.push(user_record_to_summary(&ctx, rec)?);
    }
    Ok(api_ok(&ctx, AdminUsersListResponse { users }))
}

/// `POST /admin/api/users/invite`：生成新成员邀请链接或既有成员重置绑定链接。
pub async fn admin_invite_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<InviteRequest>,
) -> Result<Response, ApiFailure> {
    let admin =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::ADMIN_MUTATION).await?;
    enforce_rate_limit(&state, &ctx, "admin-invite", 30, 300).await?;

    let now = current_unix_ts();
    let ttl = req
        .ttl_seconds
        .unwrap_or(INVITE_DEFAULT_TTL_SECS)
        .clamp(INVITE_MIN_TTL_SECS, INVITE_MAX_TTL_SECS) as i64;
    let expires_at = now + ttl;

    let raw_token = generate_secret_token_b64url(32)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成邀请令牌失败"))?;
    let token_hash = sha256_hex(raw_token.expose_secret().as_bytes());

    let target_user = if let Some(target_uid) = req.user_id {
        let reset = req.purpose == InvitePurpose::Reset;
        state
            .storage
            .create_enrollment_token(
                &target_uid.to_string(),
                &token_hash,
                req.purpose,
                expires_at,
                reset,
                now,
            )
            .await
            .map_err(|e| match e {
                StorageError::NotFound(_) => {
                    ApiFailure::new(&ctx, ErrorCode::UserNotFound, "目标用户不存在")
                }
                other => ApiFailure::from_storage(&ctx, other),
            })?
    } else {
        if req.purpose == InvitePurpose::Reset {
            return Err(ApiFailure::validation(
                &ctx,
                "user_id",
                "重置绑定链接必须指定目标用户 user_id",
            ));
        }
        let username = req
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ApiFailure::validation(&ctx, "username", "新建邀请用户必须提供用户名")
            })?;
        validate_username(username)
            .map_err(|e| ApiFailure::validation(&ctx, "username", e.to_string()))?;

        let display_name = req
            .display_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('\0'))
            .unwrap_or(username)
            .chars()
            .take(80)
            .collect::<String>();

        let handle = generate_token_b64url(24)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "生成用户句柄失败"))?;
        let new_user = NewUserRecord {
            id: Uuid::new_v4().to_string(),
            username: username.to_string(),
            display_name,
            role: req.role,
            handle,
            vault_kdf_params_json: None,
            wrapped_vmk_passphrase: None,
            created_at: now,
        };
        state
            .storage
            .create_invited_user(&new_user, &token_hash, expires_at, now)
            .await
            .map_err(|e| match e {
                StorageError::Conflict(_) => {
                    ApiFailure::new(&ctx, ErrorCode::UserAlreadyExists, "用户名已被占用")
                }
                other => ApiFailure::from_storage(&ctx, other),
            })?
    };

    let target_uuid = Uuid::parse_str(&target_user.id)
        .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "用户 ID 格式异常"))?;

    let action = match req.purpose {
        InvitePurpose::Invite => "admin.user_invited",
        InvitePurpose::Reset => "admin.user_reset_issued",
    };
    record_audit(
        &state,
        &ctx,
        action,
        Some(&admin.user.id),
        Some(&admin.user.username),
        Some(&target_user.id),
        None,
    )
    .await;

    let enroll_url = format!(
        "{}/enroll#{}",
        state.config.origin,
        raw_token.expose_secret()
    );
    Ok(api_ok(
        &ctx,
        InviteResponse {
            user_id: target_uuid,
            purpose: req.purpose,
            enroll_url: SensitiveString::new(enroll_url),
            expires_at,
        },
    ))
}

/// `PATCH /admin/api/users/{id}`：更新用户显示名、角色或启停状态（禁止停用/降级最后管理员）。
pub async fn admin_update_user(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<UpdateUserRequest>,
) -> Result<Response, ApiFailure> {
    let admin =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::ADMIN_MUTATION).await?;

    let uid = Uuid::parse_str(user_id.trim())
        .map_err(|_| ApiFailure::validation(&ctx, "id", "用户 ID 不是有效的 UUID"))?;

    let display_name = match req.display_name {
        Some(ref raw) => {
            if raw.contains('\0') {
                return Err(ApiFailure::validation(
                    &ctx,
                    "display_name",
                    "显示名称含非法字符",
                ));
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(ApiFailure::validation(
                    &ctx,
                    "display_name",
                    "显示名称不能为空",
                ));
            }
            Some(trimmed.chars().take(80).collect::<String>())
        }
        None => None,
    };

    let now = current_unix_ts();
    let updated = state
        .storage
        .update_user_admin(
            &uid.to_string(),
            display_name.as_deref(),
            req.role,
            req.enabled,
            now,
        )
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                ApiFailure::new(&ctx, ErrorCode::UserNotFound, "目标用户不存在")
            }
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    record_audit(
        &state,
        &ctx,
        "admin.user_updated",
        Some(&admin.user.id),
        Some(&admin.user.username),
        Some(&updated.id),
        None,
    )
    .await;

    let user_summary = user_record_to_summary(&ctx, &updated)?;
    Ok(api_ok(&ctx, AdminUserResponse { user: user_summary }))
}

/// `POST /admin/api/users/{id}/revoke-sessions`：强制递增目标用户 `auth_epoch`，立即吊销其全部会话与配对。
pub async fn admin_revoke_user_sessions(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    let admin =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::ADMIN_MUTATION).await?;

    let uid = Uuid::parse_str(user_id.trim())
        .map_err(|_| ApiFailure::validation(&ctx, "id", "用户 ID 不是有效的 UUID"))?;

    let now = current_unix_ts();
    let new_epoch = state
        .storage
        .revoke_user_sessions(&uid.to_string(), now)
        .await
        .map_err(|e| match e {
            StorageError::NotFound(_) => {
                ApiFailure::new(&ctx, ErrorCode::UserNotFound, "目标用户不存在")
            }
            other => ApiFailure::from_storage(&ctx, other),
        })?;

    record_audit(
        &state,
        &ctx,
        "admin.sessions_revoked",
        Some(&admin.user.id),
        Some(&admin.user.username),
        Some(&uid.to_string()),
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        RevokeSessionsResponse {
            user_id: uid,
            auth_epoch: new_epoch,
        },
    ))
}

/// `GET /admin/api/audit`：按条件倒序游标分页检索安全审计日志。
pub async fn admin_query_audit(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, ApiFailure> {
    let _admin =
        authenticate_web_session(&state, &ctx, &headers, WebAuthPolicy::ADMIN_READ).await?;

    let filter = AuditLogFilter {
        action: query.action.filter(|s| !s.trim().is_empty()),
        actor_user_id: query.actor_user_id.map(|u| u.to_string()),
        before_id: query.before_id,
        since_ts: query.since_ts,
        until_ts: query.until_ts,
        limit: query.limit.unwrap_or(50).clamp(1, 200),
    };

    let (records, next_before_id) = state
        .storage
        .query_audit_logs(&filter)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let entries = records
        .into_iter()
        .map(|r| AuditLogEntry {
            id: r.id,
            action: r.action,
            actor_user_id: r.actor_user_id.and_then(|s| Uuid::parse_str(&s).ok()),
            actor_username: r.actor_username,
            target_id: r.target_id,
            remote_ip: r.remote_ip,
            detail: r.detail,
            created_at: r.created_at,
        })
        .collect();

    Ok(api_ok(
        &ctx,
        AuditQueryResponse {
            entries,
            next_before_id,
        },
    ))
}
