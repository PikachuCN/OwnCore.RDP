//! 统一无状态 Axum 0.8 应用路由装配（同时服务于 Vercel Serverless 与自托管 CLI）。

use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router, middleware};
use owncore_protocol::PROTOCOL_VERSION;
use serde::Serialize;

use crate::admin::{
    admin_invite_user, admin_list_users, admin_query_audit, admin_revoke_user_sessions,
    admin_update_user,
};
use crate::auth::{
    auth_install, auth_logout, auth_status, delete_passkey, list_passkeys, recovery_begin,
    recovery_finish, recovery_regenerate, webauthn_login_finish, webauthn_login_start,
    webauthn_register_finish, webauthn_register_start,
};
use crate::config::AppState;
use crate::pairings::{
    client_claim_ticket, client_close_pairing, client_create_pairing, client_pairing_heartbeat,
    client_report_ticket, phone_active_pairings, phone_approve_batch, phone_approve_session,
    phone_bind_pairing, phone_close_pairing, phone_inspect_pairing, phone_pairing_state,
};
use crate::security::{
    MAX_REQUEST_BODY_BYTES, client_api_guard_middleware, fallback_not_found,
    security_headers_middleware,
};
use crate::totp::{desktop_totp_unlock, totp_disable, totp_login, totp_setup, totp_verify};
use crate::vault_api::{
    delete_phone_ref, list_phone_refs, put_phone_ref, vault_changes, vault_push,
};
use crate::web_assets::{serve_favicon_svg, serve_js_asset, serve_spa_index, serve_style_asset};

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    protocol_version: u32,
}

async fn healthz(State(state): State<AppState>) -> impl IntoResponse {
    match state.storage.health_check().await {
        Ok(()) => (
            StatusCode::OK,
            Json(HealthResponse {
                status: "ok",
                protocol_version: PROTOCOL_VERSION,
            }),
        ),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: "degraded",
                protocol_version: PROTOCOL_VERSION,
            }),
        ),
    }
}

/// 构建全栈统一的 Axum 0.8 服务端路由。
pub fn build_router(state: AppState) -> Router {
    let client_api_router = Router::new()
        .route("/pairings", post(client_create_pairing))
        .route("/pairings/{id}/heartbeat", post(client_pairing_heartbeat))
        .route("/pairings/{id}/claim", post(client_claim_ticket))
        .route("/pairings/{id}/report", post(client_report_ticket))
        .route("/pairings/{id}/close", post(client_close_pairing))
        .route("/sessions/totp-unlock", post(desktop_totp_unlock))
        .route("/vault/changes", get(vault_changes))
        .route("/vault/push", post(vault_push))
        .route("/vault/phone-refs", get(list_phone_refs))
        .route(
            "/vault/phone-refs/{id}",
            put(put_phone_ref).delete(delete_phone_ref),
        )
        .layer(middleware::from_fn(client_api_guard_middleware));

    Router::new()
        // 健康检查
        .route("/healthz", get(healthz))
        // 客户端 API（拒绝 Origin 与 Cookie）
        .nest("/api/v1", client_api_router)
        // Web / 手机认证
        .route("/auth/status", get(auth_status))
        .route("/auth/install", post(auth_install))
        .route(
            "/auth/webauthn/register/start",
            post(webauthn_register_start),
        )
        .route(
            "/auth/webauthn/register/finish",
            post(webauthn_register_finish),
        )
        .route("/auth/webauthn/login/start", post(webauthn_login_start))
        .route("/auth/webauthn/login/finish", post(webauthn_login_finish))
        .route("/auth/totp/setup", post(totp_setup))
        .route("/auth/totp/verify", post(totp_verify))
        .route("/auth/totp/login", post(totp_login))
        .route("/auth/totp/disable", post(totp_disable))
        .route("/auth/recovery/begin", post(recovery_begin))
        .route("/auth/recovery/finish", post(recovery_finish))
        .route("/auth/recovery/regenerate", post(recovery_regenerate))
        .route("/auth/passkeys", get(list_passkeys))
        .route("/auth/passkeys/{id}", delete(delete_passkey))
        .route("/auth/logout", post(auth_logout))
        // 手机配对控制
        .route("/pair/inspect", post(phone_inspect_pairing))
        .route("/pair/bind", post(phone_bind_pairing))
        .route("/pair/state", post(phone_pairing_state))
        .route("/pair/approve-session", post(phone_approve_session))
        .route("/pair/approve-batch", post(phone_approve_batch))
        .route("/pair/close", post(phone_close_pairing))
        .route("/pair/active", get(phone_active_pairings))
        // 极简多用户管理后台
        .route("/admin/api/users", get(admin_list_users))
        .route("/admin/api/users/invite", post(admin_invite_user))
        .route("/admin/api/users/{id}", patch(admin_update_user))
        .route(
            "/admin/api/users/{id}/revoke-sessions",
            post(admin_revoke_user_sessions),
        )
        .route("/admin/api/audit", get(admin_query_audit))
        // 内嵌静态 Web SPA 页面与静态资源
        .route("/", get(serve_spa_index))
        .route("/install", get(serve_spa_index))
        .route("/enroll", get(serve_spa_index))
        .route("/recover", get(serve_spa_index))
        .route("/pair", get(serve_spa_index))
        .route("/authorize", get(serve_spa_index))
        .route("/vault", get(serve_spa_index))
        .route("/account", get(serve_spa_index))
        .route("/admin", get(serve_spa_index))
        .route("/favicon.svg", get(serve_favicon_svg))
        .route("/styles/{*path}", get(serve_style_asset))
        .route("/js/{*path}", get(serve_js_asset))
        .fallback(fallback_not_found)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers_middleware,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::{Body, to_bytes};
    use axum::http::header::{CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
    use axum::http::{Method, Request, StatusCode};
    use owncore_storage::{LibSqlStorage, StorageBackend};
    use tower::ServiceExt;

    use crate::config::{AppState, ServerConfig};

    use super::build_router;

    #[tokio::test]
    async fn router_serves_favicon_svg_with_expected_mime_and_security_headers() {
        let storage = Arc::new(LibSqlStorage::connect_memory().await.expect("memory db"));
        storage.run_migrations().await.expect("run migrations");
        let config = ServerConfig::new(
            "https://owncore.example.test",
            "owncore.example.test",
            "OwnCore.RDP",
            b"0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
            "INSTALL-TEST-CODE-2026",
            true,
        )
        .expect("server config");
        let state = AppState::new(storage, config).expect("app state");
        let router = build_router(state);

        let req = Request::builder()
            .method(Method::GET)
            .uri("/favicon.svg")
            .body(Body::empty())
            .expect("build request");
        let resp = router.oneshot(req).await.expect("router response");

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("image/svg+xml")
        );
        assert_eq!(
            resp.headers()
                .get(X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        let body = to_bytes(resp.into_body(), 16 * 1024)
            .await
            .expect("read body");
        let xml = std::str::from_utf8(&body).expect("utf-8 svg");
        assert!(xml.contains("<svg "));
        assert!(xml.contains("</svg>"));
    }
}
