//! 全站安全中间件、响应头注入、来源与 CSRF 校验、会话认证、限流与统一错误脱敏。

use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequest, Request, State};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ORIGIN,
    REFERRER_POLICY, RETRY_AFTER, SET_COOKIE, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use owncore_crypto::{SecretString, constant_time_eq_str, random_bytes, sha256_hex};
use owncore_protocol::{ApiEnvelope, ApiError, ErrorCode, PROTOCOL_VERSION, UserRole, UserSummary};
use owncore_storage::{
    DesktopSessionWithUser, NewAuditLogRecord, StorageError, UserRecord, WebSessionWithUser,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::config::{AppState, ServerConfig};

/// 全站统一请求体体积上限（512 KiB）。
pub const MAX_REQUEST_BODY_BYTES: usize = 512 * 1024;

/// 严格内容安全策略（禁止外部 CDN 与内联脚本）。
pub const STRICT_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'";

/// 严格权限策略（默认关闭摄像头、麦克风与定位权限）。
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=()";

/// HSTS 响应头值（HTTPS 下强制开启）。
pub const HSTS_HEADER_VALUE: &str = "max-age=63072000; includeSubDomains";

/// Web 会话空闲超时秒数（15 分钟）。
pub const WEB_SESSION_IDLE_TIMEOUT_SECS: i64 = 900;

/// Web 会话最大存活秒数（8 小时）。
pub const WEB_SESSION_MAX_AGE_SECS: i64 = 28_800;

/// 强认证近 5 分钟窗口（用于管理后台与敏感凭据变更）。
pub const RECENT_STRONG_AUTH_WINDOW_SECS: i64 = 300;

/// 每次 HTTP 请求的轻量上下文（注入至 `Request::extensions`）。
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub request_id: String,
    pub remote_ip: String,
    pub is_https: bool,
}

impl Default for RequestContext {
    fn default() -> Self {
        Self {
            request_id: generate_request_id(),
            remote_ip: "unknown".to_string(),
            is_https: false,
        }
    }
}

/// 生成 16 位十六进制请求追踪 ID。
pub fn generate_request_id() -> String {
    match random_bytes::<8>() {
        Ok(b) => hex::encode(b),
        Err(_) => "0000000000000000".to_string(),
    }
}

/// 返回当前 Unix 秒级时间戳。
pub fn current_unix_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 服务端业务错误响应封装（严禁携带第三方异常明文或敏感凭据）。
#[derive(Debug)]
pub struct ApiFailure {
    pub request_id: String,
    pub error: ApiError,
}

impl ApiFailure {
    pub fn new(ctx: &RequestContext, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            request_id: ctx.request_id.clone(),
            error: ApiError::new(code, message),
        }
    }

    pub fn validation(
        ctx: &RequestContext,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            request_id: ctx.request_id.clone(),
            error: ApiError::validation(field, message),
        }
    }

    pub fn rate_limited(ctx: &RequestContext, retry_after_secs: u64) -> Self {
        Self {
            request_id: ctx.request_id.clone(),
            error: ApiError::rate_limited("请求过于频繁，请稍后重试", retry_after_secs),
        }
    }

    pub fn from_storage(ctx: &RequestContext, err: StorageError) -> Self {
        let code = err.to_error_code();
        let msg = match err {
            StorageError::AlreadyInstalled => "服务已完成初始化安装，禁止重复安装",
            StorageError::LastAdminForbidden => "不能停用或降级最后一个活跃管理员",
            StorageError::LastCredentialForbidden => "不能移除账号最后一把有效认证凭据",
            StorageError::TotpReplay => "该动态验证码在当前时间窗口内已使用，请等待下一组验证码",
            StorageError::TicketReplay => "审批票据标识已存在，拒绝重放",
            StorageError::TicketExpired => "审批票据已过期，请在手机端重新批准",
            StorageError::TicketAlreadyClaimed => "审批票据已被领取或消费",
            StorageError::RecoveryCodeInvalid => "账号或恢复码无效",
            StorageError::EpochRevoked => "当前会话或凭据已被吊销，请重新验证身份",
            StorageError::NotFound(_) => "目标资源不存在",
            StorageError::Conflict(_) => "目标资源发生冲突或已存在",
            StorageError::InvalidState(_) => "当前状态不允许执行此操作",
            StorageError::InvalidConfig(_) | StorageError::Unsupported(_) => {
                "请求参数或服务配置无效"
            }
            StorageError::Backend(_) => {
                // 不向客户端暴露底层数据库错误细节
                tracing::error!(request_id = %ctx.request_id, "持久化存储层执行失败");
                "服务暂时不可用，请稍后重试"
            }
        };
        Self::new(ctx, code, msg)
    }
}

impl IntoResponse for ApiFailure {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.error.http_status())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let retry_after = self.error.retry_after_secs;
        let body = ApiEnvelope::err(self.request_id, self.error);
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(RETRY_AFTER, val);
        }
        resp
    }
}

/// 构造统一成功 JSON 响应（`200 OK` + `ApiEnvelope`）。
pub fn api_ok<T: Serialize>(ctx: &RequestContext, data: T) -> Response {
    (
        StatusCode::OK,
        Json(ApiEnvelope::ok(ctx.request_id.clone(), data)),
    )
        .into_response()
}

/// 构造带自定义 HTTP 状态码和额外响应头的 JSON 响应。
pub fn api_ok_with_cookie<T: Serialize>(
    ctx: &RequestContext,
    data: T,
    cookie_header: HeaderValue,
) -> Response {
    let mut resp = api_ok(ctx, data);
    resp.headers_mut().append(SET_COOKIE, cookie_header);
    resp
}

/// 构造自定义状态码的 `ApiEnvelope` 响应（例如 `409 Conflict` 携带 `VaultPushResponse`）。
pub fn api_envelope_status<T: Serialize>(status: StatusCode, envelope: ApiEnvelope<T>) -> Response {
    (status, Json(envelope)).into_response()
}

/// 安全 JSON 请求体提取器：强制 `512 KiB` 上限并将解析/超长错误统一转为脱敏 `ApiEnvelope`。
pub struct SafeJson<T>(pub T);

impl<S, T> FromRequest<S> for SafeJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiFailure;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let ctx = req
            .extensions()
            .get::<RequestContext>()
            .cloned()
            .unwrap_or_default();

        if let Some(ct) = req.headers().get(CONTENT_TYPE) {
            let ct_str = ct.to_str().unwrap_or("");
            if !ct_str.is_empty() && !ct_str.to_ascii_lowercase().starts_with("application/json") {
                return Err(ApiFailure::new(
                    &ctx,
                    ErrorCode::ValidationError,
                    "请求 Content-Type 必须为 application/json",
                ));
            }
        }

        let bytes = axum::body::to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES)
            .await
            .map_err(|_| {
                ApiFailure::new(
                    &ctx,
                    ErrorCode::PayloadTooLarge,
                    "请求体超过 512 KiB 安全上限",
                )
            })?;

        let parsed: T = serde_json::from_slice(&bytes).map_err(|_| {
            ApiFailure::new(
                &ctx,
                ErrorCode::ValidationError,
                "请求 JSON 格式不正确或缺少必要字段",
            )
        })?;
        Ok(Self(parsed))
    }
}

/// 允许空请求体或 JSON 对象（例如 `POST /auth/totp/disable`、`/auth/logout`）。
pub struct OptionalSafeJson<T>(pub Option<T>);

impl<S, T> FromRequest<S> for OptionalSafeJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiFailure;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let ctx = req
            .extensions()
            .get::<RequestContext>()
            .cloned()
            .unwrap_or_default();

        let bytes = axum::body::to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES)
            .await
            .map_err(|_| {
                ApiFailure::new(
                    &ctx,
                    ErrorCode::PayloadTooLarge,
                    "请求体超过 512 KiB 安全上限",
                )
            })?;

        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Self(None));
        }

        let parsed: T = serde_json::from_slice(&bytes).map_err(|_| {
            ApiFailure::new(&ctx, ErrorCode::ValidationError, "请求 JSON 格式不正确")
        })?;
        Ok(Self(Some(parsed)))
    }
}

/// 全站安全响应头与请求上下文注入中间件。
pub async fn security_headers_middleware(
    State(state): State<AppState>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let request_id = generate_request_id();
    let remote_ip = extract_remote_ip(&req, state.config.trust_proxy);
    let is_https = state.config.is_https()
        || (state.config.trust_proxy
            && req
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|p| p.eq_ignore_ascii_case("https")));

    req.extensions_mut().insert(RequestContext {
        request_id: request_id.clone(),
        remote_ip,
        is_https,
    });

    let mut resp = next.run(req).await;
    apply_security_headers(resp.headers_mut(), &request_id, is_https);
    resp
}

/// 向任意响应注入全站强制安全响应头。
pub fn apply_security_headers(headers: &mut HeaderMap, request_id: &str, is_https: bool) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(STRICT_CSP),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    if is_https {
        headers.insert(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(HSTS_HEADER_VALUE),
        );
    }
    if let Ok(val) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static("x-request-id"), val);
    }
}

/// `/api/v1/*` 客户端接口边界守卫：严禁携带浏览器 `Origin` 请求头与 `Cookie`。
pub async fn client_api_guard_middleware(req: Request<Body>, next: Next) -> Response {
    let ctx = req
        .extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_default();

    if req.headers().contains_key(ORIGIN) {
        return ApiFailure::new(
            &ctx,
            ErrorCode::OriginRejected,
            "客户端 API 严禁携带浏览器 Origin 请求头",
        )
        .into_response();
    }
    if req.headers().contains_key(COOKIE) {
        return ApiFailure::new(
            &ctx,
            ErrorCode::OriginRejected,
            "客户端 API 严禁携带浏览器 Cookie，请使用 Bearer 令牌",
        )
        .into_response();
    }

    next.run(req).await
}

/// 校验 Web 变更请求的 `Origin` 请求头是否严格等于 `OWNCORE_ORIGIN`。
pub fn verify_web_origin(
    ctx: &RequestContext,
    headers: &HeaderMap,
    config: &ServerConfig,
) -> Result<(), ApiFailure> {
    let origin = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if origin.is_empty() || !constant_time_eq_str(origin, &config.origin) {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::OriginRejected,
            "请求来源 Origin 校验未通过",
        ));
    }
    Ok(())
}

/// 从 `Cookie` 头提取会话令牌（生产优先 `__Host-OwnCore`，本地 HTTP 开发支持降级名 `OwnCore-Session`）。
pub fn extract_session_cookie(headers: &HeaderMap, config: &ServerConfig) -> Option<SecretString> {
    let expected_name = config.session_cookie_name();
    for val in headers.get_all(COOKIE) {
        let Ok(cookie_str) = val.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let trimmed = pair.trim();
            if let Some((name, raw_val)) = trimmed.split_once('=') {
                let name = name.trim();
                let raw_val = raw_val.trim();
                let matched =
                    name == expected_name || (!config.cookie_secure && name == "__Host-OwnCore");
                if matched && !raw_val.is_empty() {
                    return Some(SecretString::new(raw_val.to_string()));
                }
            }
        }
    }
    None
}

/// 构造登录态 `Set-Cookie` 响应头。
pub fn build_session_cookie(raw_token: &str, config: &ServerConfig) -> HeaderValue {
    let cookie = if config.cookie_secure {
        format!("__Host-OwnCore={raw_token}; Path=/; HttpOnly; Secure; SameSite=Strict")
    } else {
        format!("OwnCore-Session={raw_token}; Path=/; HttpOnly; SameSite=Strict")
    };
    HeaderValue::from_str(&cookie)
        .unwrap_or_else(|_| HeaderValue::from_static("__Host-OwnCore=; Path=/; Max-Age=0"))
}

/// 构造注销态清除 `Set-Cookie` 响应头。
pub fn build_clear_session_cookie(config: &ServerConfig) -> HeaderValue {
    let cookie = if config.cookie_secure {
        "__Host-OwnCore=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
    } else {
        "OwnCore-Session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"
    };
    HeaderValue::from_static(cookie)
}

/// 提取 `Authorization: Bearer <token>` 令牌（自动封装为 `SecretString`）。
pub fn extract_bearer_token(
    ctx: &RequestContext,
    headers: &HeaderMap,
) -> Result<SecretString, ApiFailure> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Unauthorized,
            "缺少有效的 Bearer 认证令牌",
        ));
    };
    let trimmed = token.trim();
    if trimmed.len() < 16 || trimmed.len() > 256 {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Unauthorized,
            "Bearer 认证令牌格式无效",
        ));
    }
    Ok(SecretString::new(trimmed.to_string()))
}

/// Web 会话鉴权选项。
#[derive(Clone, Copy, Debug, Default)]
pub struct WebAuthPolicy {
    pub require_origin: bool,
    pub require_csrf: bool,
    pub require_recent_auth: bool,
    pub require_admin: bool,
}

impl WebAuthPolicy {
    /// 只读登录态接口（GET）。
    pub const READ: Self = Self {
        require_origin: false,
        require_csrf: false,
        require_recent_auth: false,
        require_admin: false,
    };

    /// 普通登录态变更接口（POST/PUT/PATCH/DELETE）。
    pub const MUTATION: Self = Self {
        require_origin: true,
        require_csrf: true,
        require_recent_auth: false,
        require_admin: false,
    };

    /// 敏感登录态变更接口（需近 5 分钟强认证）。
    pub const SENSITIVE_MUTATION: Self = Self {
        require_origin: true,
        require_csrf: true,
        require_recent_auth: true,
        require_admin: false,
    };

    /// 管理后台只读接口（需 Admin + 近 5 分钟强认证）。
    pub const ADMIN_READ: Self = Self {
        require_origin: false,
        require_csrf: false,
        require_recent_auth: true,
        require_admin: true,
    };

    /// 管理后台变更接口（需 Admin + 近 5 分钟强认证 + CSRF + Origin）。
    pub const ADMIN_MUTATION: Self = Self {
        require_origin: true,
        require_csrf: true,
        require_recent_auth: true,
        require_admin: true,
    };
}

/// 统一校验 Web 会话 Cookie、用户启停、`auth_epoch`、超时、CSRF 与强认证窗口。
pub async fn authenticate_web_session(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
    policy: WebAuthPolicy,
) -> Result<WebSessionWithUser, ApiFailure> {
    if policy.require_origin {
        verify_web_origin(ctx, headers, &state.config)?;
    }

    let Some(raw_cookie) = extract_session_cookie(headers, &state.config) else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Unauthorized,
            "请先完成两步验证登录",
        ));
    };

    let id_hash = sha256_hex(raw_cookie.expose_secret().as_bytes());
    let Some(found) = state
        .storage
        .get_web_session(&id_hash)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?
    else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Unauthorized,
            "会话无效或已退出，请重新登录",
        ));
    };

    let now = current_unix_ts();
    if !found.user.enabled {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::UserDisabled,
            "账号已被管理员停用",
        ));
    }
    if found.session.auth_epoch != found.user.auth_epoch {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::SessionRevoked,
            "认证凭据已变更或会话已吊销，请重新登录",
        ));
    }
    if now - found.session.last_seen_at > WEB_SESSION_IDLE_TIMEOUT_SECS
        || now - found.session.created_at > WEB_SESSION_MAX_AGE_SECS
    {
        let _ = state.storage.delete_web_session(&id_hash, now).await;
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::SessionExpired,
            "登录会话已过期，请重新验证身份",
        ));
    }

    if policy.require_csrf {
        let provided = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        if provided.is_empty() || !constant_time_eq_str(provided, &found.session.csrf_token) {
            return Err(ApiFailure::new(
                ctx,
                ErrorCode::CsrfMismatch,
                "CSRF 校验失败，请刷新页面后重试",
            ));
        }
    }

    if policy.require_admin && found.user.role != UserRole::Admin {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Forbidden,
            "该操作仅限管理员执行",
        ));
    }

    if policy.require_recent_auth && now - found.session.auth_at > RECENT_STRONG_AUTH_WINDOW_SECS {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::ApprovalProofRequired,
            "该操作需要最近 5 分钟内的强身份验证，请重新验证后继续",
        ));
    }

    let _ = state.storage.touch_web_session(&id_hash, now).await;
    Ok(found)
}

/// 校验桌面端短期 Bearer 会话令牌（用于 `/api/v1/vault/*`）。
pub async fn authenticate_desktop_session(
    state: &AppState,
    ctx: &RequestContext,
    headers: &HeaderMap,
) -> Result<DesktopSessionWithUser, ApiFailure> {
    let bearer = extract_bearer_token(ctx, headers)?;
    let token_hash = sha256_hex(bearer.expose_secret().as_bytes());
    let Some(found) = state
        .storage
        .get_desktop_session(&token_hash)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?
    else {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::Unauthorized,
            "桌面会话令牌无效",
        ));
    };

    let now = current_unix_ts();
    if !found.user.enabled {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::UserDisabled,
            "账号已被停用",
        ));
    }
    if found.session.auth_epoch != found.user.auth_epoch {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::SessionRevoked,
            "桌面会话已因凭据变更或吊销失效，请重新验证",
        ));
    }
    if found.session.expires_at <= now {
        return Err(ApiFailure::new(
            ctx,
            ErrorCode::SessionExpired,
            "桌面会话已过期，请重新解锁",
        ));
    }

    let _ = state.storage.touch_desktop_session(&token_hash, now).await;
    Ok(found)
}

/// 执行分布式固定窗口限流校验。
pub async fn enforce_rate_limit(
    state: &AppState,
    ctx: &RequestContext,
    scope: &str,
    max_requests: u32,
    window_secs: i64,
) -> Result<(), ApiFailure> {
    let now = current_unix_ts();
    let decision = state
        .storage
        .check_rate_limit(scope, &ctx.remote_ip, max_requests, window_secs, now)
        .await
        .map_err(|e| ApiFailure::from_storage(ctx, e))?;
    if !decision.allowed {
        return Err(ApiFailure::rate_limited(ctx, decision.retry_after_secs));
    }
    Ok(())
}

/// 异步写入脱敏安全审计日志（绝不写入任何口令、令牌或密文内容）。
pub async fn record_audit(
    state: &AppState,
    ctx: &RequestContext,
    action: &str,
    actor_user_id: Option<&str>,
    actor_username: Option<&str>,
    target_id: Option<&str>,
    detail: Option<&str>,
) {
    let entry = NewAuditLogRecord {
        action: action.to_string(),
        actor_user_id: actor_user_id.map(str::to_string),
        actor_username: actor_username.map(str::to_string),
        target_id: target_id.map(str::to_string),
        remote_ip: Some(ctx.remote_ip.clone()),
        detail: detail.map(str::to_string),
        created_at: current_unix_ts(),
    };
    if let Err(err) = state.storage.insert_audit_log(&entry).await {
        tracing::warn!(request_id = %ctx.request_id, action, error = %err, "写入审计日志失败");
    }
}

/// 将存储层 `UserRecord` 转换为对外协议 `UserSummary`。
pub fn user_record_to_summary(
    ctx: &RequestContext,
    record: &UserRecord,
) -> Result<UserSummary, ApiFailure> {
    let id = Uuid::parse_str(&record.id)
        .map_err(|_| ApiFailure::new(ctx, ErrorCode::InternalError, "用户标识格式异常"))?;
    Ok(UserSummary {
        id,
        username: record.username.clone(),
        display_name: record.display_name.clone(),
        role: record.role,
        enabled: record.enabled,
        auth_epoch: record.auth_epoch,
        handle: record.handle.clone(),
        totp_enabled: record.totp_enabled,
        passkey_count: record.passkey_count,
        created_at: record.created_at,
    })
}

/// 解析用户存储的 `vault_kdf_params_json` 字符串为 JSON 值。
pub fn parse_optional_json(raw: Option<&str>) -> Option<serde_json::Value> {
    raw.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
}

/// 提取客户端真实 IP：
/// - `trust_proxy == true` 时优先读 `x-vercel-forwarded-for` 末段 -> `x-real-ip` -> `x-forwarded-for` 最右侧非空段（防前置伪造绕过限流）；
/// - 否则（或无代理头时）从 `ConnectInfo<SocketAddr>` 提取真实 TCP 对端 IP；仅在无 `ConnectInfo` 的测试场景回退 `"direct"`。
fn extract_remote_ip(req: &Request<Body>, trust_proxy: bool) -> String {
    if trust_proxy {
        let headers = req.headers();
        if let Some(ip) = extract_rightmost_header_ip(headers, "x-vercel-forwarded-for") {
            return ip;
        }
        if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let trimmed = real_ip.trim();
            if !trimmed.is_empty() {
                return trimmed.chars().take(64).collect();
            }
        }
        if let Some(ip) = extract_rightmost_header_ip(headers, "x-forwarded-for") {
            return ip;
        }
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip().to_string();
    }
    "direct".to_string()
}

fn extract_rightmost_header_ip(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(name)?.to_str().ok()?;
    let last = raw
        .split(',')
        .rev()
        .map(str::trim)
        .find(|s| !s.is_empty())?;
    Some(last.chars().take(64).collect())
}

/// 统一处理 404 未匹配路由（JSON API 返回 `ApiEnvelope`，浏览器页面按需返回）。
pub async fn fallback_not_found(req: Request<Body>) -> Response {
    let ctx = req
        .extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_default();
    let err = ApiError::new(ErrorCode::NotFound, "请求的接口或资源不存在");
    let env = ApiEnvelope {
        version: PROTOCOL_VERSION,
        request_id: ctx.request_id,
        ok: false,
        data: None::<()>,
        error: Some(err),
    };
    (StatusCode::NOT_FOUND, Json(env)).into_response()
}
