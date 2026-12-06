//! 云端零知识 E2EE 密文同步（乐观锁 `409` 冲突）与手机 Vault 非敏感索引 API。
//!
//! 所有接口严格按认证后的 `user_id` 隔离数据空间，服务端全程盲态，无法解密任何条目内容。

use axum::Extension;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use owncore_crypto::{MAX_VAULT_CIPHERTEXT_BYTES, VAULT_NONCE_LEN, decode_base64url};
use owncore_protocol::{
    ApiEnvelope, ApiError, ErrorCode, PROTOCOL_VERSION, PhoneVaultRef, VaultChangesQuery,
    VaultChangesResponse, VaultConflictItem, VaultItemCiphertext, VaultPushRequest,
    VaultPushResponse, validate_host,
};
use owncore_storage::{PhoneVaultRefRecord, VaultItemRecord, VaultPushInputItem};
use serde::Serialize;
use uuid::Uuid;

use crate::config::AppState;
use crate::security::{
    ApiFailure, RequestContext, SafeJson, api_envelope_status, api_ok,
    authenticate_desktop_session, current_unix_ts, enforce_rate_limit, parse_optional_json,
    record_audit,
};

const MAX_VAULT_PUSH_BATCH: usize = 200;

#[derive(Serialize)]
struct PhoneRefsListResponse {
    refs: Vec<PhoneVaultRef>,
}

#[derive(Serialize)]
struct DeletePhoneRefResponse {
    deleted: bool,
    id: String,
}

fn vault_record_to_dto(
    ctx: &RequestContext,
    rec: VaultItemRecord,
) -> Result<VaultItemCiphertext, ApiFailure> {
    let id = Uuid::parse_str(&rec.id)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::InternalError, "密文条目 UUID 格式异常"))?;
    Ok(VaultItemCiphertext {
        id,
        item_type: rec.item_type,
        version: rec.version,
        ciphertext_b64: rec.ciphertext_b64,
        nonce_b64: rec.nonce_b64,
        deleted: rec.deleted,
        updated_at: rec.updated_at,
        sync_seq: Some(rec.sync_seq),
    })
}

/// `GET /api/v1/vault/changes?since=0&limit=200`：增量拉取当前用户的云端零知识密文变更。
pub async fn vault_changes(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    Query(query): Query<VaultChangesQuery>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "vault-sync", 600, 60).await?;
    let auth = authenticate_desktop_session(&state, &ctx, &headers).await?;

    if query.since < 0 {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::InvalidCursor,
            "同步游标 since 不能为负数",
        ));
    }

    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let (records, next_since, has_more) = state
        .storage
        .get_vault_changes(&auth.user.id, query.since, limit)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let mut items = Vec::with_capacity(records.len());
    for rec in records {
        items.push(vault_record_to_dto(&ctx, rec)?);
    }

    Ok(api_ok(
        &ctx,
        VaultChangesResponse {
            items,
            next_since,
            has_more,
            vault_kdf_params: parse_optional_json(auth.user.vault_kdf_params_json.as_deref()),
            wrapped_vmk_passphrase: auth.user.wrapped_vmk_passphrase,
        },
    ))
}

/// `POST /api/v1/vault/push`：批量提交密文条目（按 `version` 乐观锁更新，冲突返回 HTTP `409`）。
pub async fn vault_push(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<VaultPushRequest>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "vault-sync", 600, 60).await?;
    let auth = authenticate_desktop_session(&state, &ctx, &headers).await?;

    if req.items.len() > MAX_VAULT_PUSH_BATCH {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::BatchLimitExceeded,
            "单次推送的保险库密文条目数不能超过 200",
        ));
    }

    let mut inputs = Vec::with_capacity(req.items.len());
    for item in req.items {
        if item.expected_version < 0 {
            return Err(ApiFailure::validation(
                &ctx,
                "expected_version",
                "期望版本号不能为负数",
            ));
        }
        let nonce = decode_base64url(&item.nonce_b64).map_err(|_| {
            ApiFailure::validation(&ctx, "nonce_b64", "密文条目 Nonce Base64url 编码无效")
        })?;
        if nonce.len() != VAULT_NONCE_LEN {
            return Err(ApiFailure::validation(
                &ctx,
                "nonce_b64",
                "密文条目 Nonce 长度必须为 12 字节",
            ));
        }
        let ct = decode_base64url(&item.ciphertext_b64).map_err(|_| {
            ApiFailure::validation(&ctx, "ciphertext_b64", "密文条目 Base64url 编码无效")
        })?;
        if ct.len() < 16 || ct.len() > MAX_VAULT_CIPHERTEXT_BYTES {
            return Err(ApiFailure::validation(
                &ctx,
                "ciphertext_b64",
                "密文条目长度无效或超出上限",
            ));
        }

        inputs.push(VaultPushInputItem {
            id: item.id.to_string(),
            item_type: item.item_type,
            expected_version: item.expected_version,
            ciphertext_b64: item.ciphertext_b64,
            nonce_b64: item.nonce_b64,
            deleted: item.deleted,
        });
    }

    let now = current_unix_ts();
    let outcome = state
        .storage
        .push_vault_items(&auth.user.id, &inputs, now)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let mut accepted = Vec::with_capacity(outcome.accepted.len());
    for rec in outcome.accepted {
        accepted.push(vault_record_to_dto(&ctx, rec)?);
    }

    let mut conflicts = Vec::with_capacity(outcome.conflicts.len());
    for c in outcome.conflicts {
        let cid = Uuid::parse_str(&c.id)
            .map_err(|_| ApiFailure::new(&ctx, ErrorCode::InternalError, "冲突条目 UUID 异常"))?;
        conflicts.push(VaultConflictItem {
            id: cid,
            expected_version: c.expected_version,
            server_item: vault_record_to_dto(&ctx, c.server_item)?,
        });
    }

    let payload = VaultPushResponse {
        accepted,
        conflicts,
        latest_seq: outcome.latest_seq,
    };

    if payload.conflicts.is_empty() {
        Ok(api_ok(&ctx, payload))
    } else {
        let mut api_err = ApiError::new(
            ErrorCode::VaultConflict,
            "存在保险库乐观锁版本冲突，请拉取服务端最新密文合并后重试",
        );
        if let Ok(details) = serde_json::to_value(&payload) {
            api_err = api_err.with_details(details);
        }
        let env = ApiEnvelope {
            version: PROTOCOL_VERSION,
            request_id: ctx.request_id.clone(),
            ok: false,
            data: Some(payload),
            error: Some(api_err),
        };
        Ok(api_envelope_status(StatusCode::CONFLICT, env))
    }
}

/// `GET /api/v1/vault/phone-refs`：列出当前用户的手机 Vault 非敏感主机索引。
pub async fn list_phone_refs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "vault-sync", 600, 60).await?;
    let auth = authenticate_desktop_session(&state, &ctx, &headers).await?;

    let records = state
        .storage
        .list_phone_vault_refs(&auth.user.id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    let refs = records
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
        .collect();

    Ok(api_ok(&ctx, PhoneRefsListResponse { refs }))
}

/// `PUT /api/v1/vault/phone-refs/{id}`：创建或更新手机 Vault 非敏感主机元数据（密码永不入云）。
pub async fn put_phone_ref(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(ref_id): Path<String>,
    headers: HeaderMap,
    SafeJson(req): SafeJson<PhoneVaultRef>,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "vault-sync", 600, 60).await?;
    let auth = authenticate_desktop_session(&state, &ctx, &headers).await?;

    let id = ref_id.trim();
    if id.is_empty() || id.len() > 128 || id.contains('\0') {
        return Err(ApiFailure::validation(
            &ctx,
            "id",
            "手机 Vault 引用 ID 无效",
        ));
    }
    if !req.id.trim().is_empty() && req.id.trim() != id {
        return Err(ApiFailure::validation(
            &ctx,
            "id",
            "请求体中的 id 必须与路径参数一致",
        ));
    }

    let display_name = req.display_name.trim();
    if display_name.is_empty() || display_name.len() > 120 || display_name.contains('\0') {
        return Err(ApiFailure::validation(&ctx, "display_name", "显示名称无效"));
    }
    let host = req.host.trim();
    validate_host(host).map_err(|e| ApiFailure::validation(&ctx, "host", e.to_string()))?;
    if req.port == 0 {
        return Err(ApiFailure::validation(&ctx, "port", "端口号不能为 0"));
    }
    let username = req.username.trim();
    if username.is_empty() || username.len() > 256 || username.contains('\0') {
        return Err(ApiFailure::validation(&ctx, "username", "用户名无效"));
    }
    let domain = req
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(|s| s.chars().take(128).collect::<String>());

    let now = current_unix_ts();
    let saved = state
        .storage
        .upsert_phone_vault_ref(&PhoneVaultRefRecord {
            id: id.to_string(),
            user_id: auth.user.id.clone(),
            display_name: display_name.to_string(),
            host: host.to_string(),
            port: req.port,
            username: username.to_string(),
            domain,
            updated_at: now,
        })
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    record_audit(
        &state,
        &ctx,
        "vault.phone_ref_upserted",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(&saved.id),
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        PhoneVaultRef {
            id: saved.id,
            display_name: saved.display_name,
            host: saved.host,
            port: saved.port,
            username: saved.username,
            domain: saved.domain,
            updated_at: saved.updated_at,
        },
    ))
}

/// `DELETE /api/v1/vault/phone-refs/{id}`：删除当前用户指定的手机 Vault 元数据索引。
pub async fn delete_phone_ref(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequestContext>,
    Path(ref_id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiFailure> {
    enforce_rate_limit(&state, &ctx, "vault-sync", 600, 60).await?;
    let auth = authenticate_desktop_session(&state, &ctx, &headers).await?;

    let id = ref_id.trim();
    if id.is_empty() || id.len() > 128 {
        return Err(ApiFailure::validation(
            &ctx,
            "id",
            "手机 Vault 引用 ID 无效",
        ));
    }

    let deleted = state
        .storage
        .delete_phone_vault_ref(&auth.user.id, id)
        .await
        .map_err(|e| ApiFailure::from_storage(&ctx, e))?;

    if !deleted {
        return Err(ApiFailure::new(
            &ctx,
            ErrorCode::VaultItemNotFound,
            "指定的手机 Vault 索引不存在",
        ));
    }

    record_audit(
        &state,
        &ctx,
        "vault.phone_ref_deleted",
        Some(&auth.user.id),
        Some(&auth.user.username),
        Some(id),
        None,
    )
    .await;

    Ok(api_ok(
        &ctx,
        DeletePhoneRefResponse {
            deleted: true,
            id: id.to_string(),
        },
    ))
}
