//! OwnCore.RDP 服务端端到端集成测试（`tower::ServiceExt::oneshot` + 内存 `LibSqlStorage`）。
//!
//! 覆盖项：
//! - 首次初始化、全站安全响应头（CSP/HSTS/no-store/DENY/nosniff/no-referrer）与 512 KiB 体积上限；
//! - Origin / CSRF 拒绝与 `/api/v1/*` 拒绝携带 `Origin` / `Cookie`；
//! - TOTP 绑定、验证、同时间步防重放与最后凭据保护；
//! - 恢复码延迟原子消费（begin 与失败 finish 不消耗，成功 finish 原子消耗并递增 `auth_epoch`）；
//! - 16 并发票据 `claim` 仅 1 次成功、端到端信封真实解密且数据库 `envelope` 瞬间擦除；
//! - `auth_epoch` 即刻吊销 Web 会话、桌面会话、配对与未消费票据；
//! - 云端零知识 Vault 乐观锁 `409` 冲突与多用户空间严格隔离；
//! - 管理后台权限、防停用最后管理员、邀请流程、审计检索与无状态 WebAuthn 挑战持久化。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ORIGIN,
    REFERRER_POLICY, SET_COOKIE, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS,
    X_FRAME_OPTIONS,
};
use axum::http::{Method, Request, StatusCode};
use owncore_crypto::{
    P256KeyPair, RdpCredentialEnvelope, RdpEnvelopeContext, SecretString, VaultKeyHandoffEnvelope,
    VaultMasterKey, VmkHandoffContext, decrypt_rdp_credential_envelope,
    decrypt_vmk_handoff_envelope, encode_base64url, encrypt_rdp_credential_envelope,
    encrypt_vault_item, encrypt_vmk_handoff_envelope,
};
use owncore_protocol::{
    ApproveBatchItem, ApproveBatchRequest, ApproveSessionRequest, ApproveSessionResponse,
    AuditQueryResponse, ClaimTicketRequest, ClaimTicketResponse, CreatePairingRequest,
    CreatePairingResponse, ErrorCode, InstallRequest, InstallResponse, InvitePurpose,
    InviteRequest, InviteResponse, PairingHeartbeatRequest, PairingHeartbeatResponse,
    PairingSessionMode, PairingStatus, PhoneBindRequest, PhoneBindResponse, PhoneEnvelope,
    PhoneInspectRequest, PhoneInspectResponse, PhoneVaultRef, RecoveryBeginRequest,
    RecoveryBeginResponse, RecoveryFinishRequest, RecoveryFinishResponse, ReportTicketRequest,
    SensitiveString, TicketSessionState, TotpSetupResponse, TotpUnlockRequest, TotpUnlockResponse,
    TotpVerifyRequest, TotpVerifyResponse, UpdateUserRequest, UserRole, VaultChangesResponse,
    VaultItemType, VaultPushItem, VaultPushRequest, VaultPushResponse,
    WebAuthnRegisterFinishRequest, WebAuthnRegisterMode, WebAuthnRegisterStartRequest,
    WebAuthnStartResponse,
};
use owncore_server_core::{AppState, MAX_REQUEST_BODY_BYTES, ServerConfig, build_router};
use owncore_storage::{AuditLogFilter, LibSqlStorage, StorageBackend, StorageError};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret as TotpSecret};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_ORIGIN: &str = "https://owncore.example.test";
const TEST_RP_ID: &str = "owncore.example.test";
const TEST_INSTALL_CODE: &str = "INSTALL-ONE-TIME-CODE-2026";
const TEST_SESSION_SECRET: &[u8] = b"0123456789abcdef0123456789abcdef0123456789abcdef";

struct TestEnv {
    router: Router,
    storage: Arc<LibSqlStorage>,
}

async fn setup_test_env() -> TestEnv {
    setup_test_env_with_trust_proxy(false).await
}

async fn setup_test_env_with_trust_proxy(trust_proxy: bool) -> TestEnv {
    let storage = Arc::new(LibSqlStorage::connect_memory().await.expect("memory db"));
    storage.run_migrations().await.expect("run migrations");
    let config = ServerConfig::new(
        TEST_ORIGIN,
        TEST_RP_ID,
        "OwnCore.RDP",
        TEST_SESSION_SECRET.to_vec(),
        TEST_INSTALL_CODE,
        true,
    )
    .expect("server config")
    .with_trust_proxy(trust_proxy);
    let state = AppState::new(storage.clone(), config).expect("app state");
    let router = build_router(state);
    TestEnv { router, storage }
}

async fn send_req_with_ip(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
    peer_addr: Option<SocketAddr>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method).uri(uri);
    for &(k, v) in headers {
        builder = builder.header(k, v);
    }
    let mut req = builder.body(body).expect("build request");
    if let Some(addr) = peer_addr {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    router.clone().oneshot(req).await.expect("oneshot response")
}

async fn send_req(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> axum::response::Response {
    send_req_with_ip(router, method, uri, headers, body, None).await
}

async fn send_json_with_ip<T: Serialize>(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    payload: &T,
    peer_addr: Option<SocketAddr>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let raw = serde_json::to_vec(payload).expect("serialize req");
    let mut all_headers = vec![(CONTENT_TYPE.as_str(), "application/json")];
    all_headers.extend_from_slice(headers);
    let resp = send_req_with_ip(
        router,
        method,
        uri,
        &all_headers,
        Body::from(raw),
        peer_addr,
    )
    .await;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("read body");
    let json: Value = serde_json::from_slice(&bytes).expect("parse json response");
    (status, resp_headers, json)
}

async fn send_json<T: Serialize>(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    payload: &T,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    send_json_with_ip(router, method, uri, headers, payload, None).await
}

fn unwrap_envelope<T: DeserializeOwned>(json: Value) -> T {
    assert_eq!(json["ok"], true, "expected ok envelope: {json}");
    assert_eq!(json["version"], 1);
    assert!(json["request_id"].as_str().is_some_and(|s| !s.is_empty()));
    serde_json::from_value(json["data"].clone()).expect("deserialize envelope data")
}

fn extract_cookie_pair(headers: &axum::http::HeaderMap) -> String {
    let set_cookie = headers
        .get(SET_COOKIE)
        .expect("Set-Cookie present")
        .to_str()
        .expect("utf8 cookie");
    assert!(set_cookie.starts_with("__Host-OwnCore="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("SameSite=Strict"));
    set_cookie
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string()
}

fn generate_totp_for_time(base32_secret: &str, unix_secs: u64) -> String {
    let secret = TotpSecret::try_from_base32(base32_secret).expect("valid base32");
    let totp = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .build()
        .expect("build totp");
    totp.generate(unix_secs).to_string()
}

fn now_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_secs()
}

async fn install_admin(router: &Router) -> (InstallResponse, String, String) {
    let (status, headers, json) = send_json(
        router,
        Method::POST,
        "/auth/install",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &InstallRequest {
            install_code: SensitiveString::from(TEST_INSTALL_CODE),
            username: "admin".to_string(),
            display_name: "系统管理员".to_string(),
            vault_kdf_params: Some(
                serde_json::json!({"algorithm": "pbkdf2-sha256", "iterations": 600000}),
            ),
            wrapped_vmk_passphrase: Some("wrapped_vmk_demo".to_string()),
        },
    )
    .await;
    assert_eq!(status, StatusCode::OK, "install failed: {json}");
    let cookie = extract_cookie_pair(&headers);
    let data: InstallResponse = unwrap_envelope(json);
    let csrf = data.csrf_token.expose().to_string();
    (data, cookie, csrf)
}

async fn setup_and_enable_totp(
    router: &Router,
    cookie: &str,
    csrf: &str,
    activate_unix_secs: u64,
) -> String {
    let resp = send_req(
        router,
        Method::POST,
        "/auth/totp/setup",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), cookie),
            ("x-csrf-token", csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK, "totp setup failed");
    let setup_json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let totp_setup: TotpSetupResponse = unwrap_envelope(setup_json);
    let secret_b32 = totp_setup.secret_base32.expose().to_string();

    let code = generate_totp_for_time(&secret_b32, activate_unix_secs);
    let (st, _, j) = send_json(
        router,
        Method::POST,
        "/auth/totp/verify",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), cookie),
            ("x-csrf-token", csrf),
        ],
        &TotpVerifyRequest {
            code: SensitiveString::from(code),
            username: None,
            pairing_id: None,
            qr_token: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp activate failed: {j}");
    secret_b32
}

#[tokio::test]
async fn install_security_headers_spa_routes_and_boundary_rejections() {
    let env = setup_test_env().await;

    // 1. /healthz 含完整安全响应头（含严格 CSP 与 HTTPS 下的 HSTS）
    let resp = send_req(&env.router, Method::GET, "/healthz", &[], Body::empty()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers();
    assert_eq!(h.get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get(X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(h.get(X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(h.get(REFERRER_POLICY).unwrap(), "no-referrer");
    assert!(
        h.get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("script-src 'self'")
    );
    assert!(
        h.get(STRICT_TRANSPORT_SECURITY)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("max-age=")
    );

    // 2. 全部 SPA 路由返回 index.html 与完整安全头
    for spa in [
        "/",
        "/install",
        "/enroll",
        "/recover",
        "/pair",
        "/authorize",
        "/vault",
        "/account",
        "/admin",
    ] {
        let r = send_req(&env.router, Method::GET, spa, &[], Body::empty()).await;
        assert_eq!(r.status(), StatusCode::OK, "SPA route {spa} failed");
        assert!(
            r.headers()
                .get(CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        assert!(r.headers().contains_key(CONTENT_SECURITY_POLICY));
    }

    // 2b. 静态资源 /styles/* 与 /js/* 返回精确 MIME 与安全头
    let css_resp = send_req(
        &env.router,
        Method::GET,
        "/styles/app.css",
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp.headers().get(CONTENT_TYPE).unwrap(),
        "text/css; charset=utf-8"
    );
    assert!(css_resp.headers().contains_key(CONTENT_SECURITY_POLICY));
    assert!(css_resp.headers().contains_key(STRICT_TRANSPORT_SECURITY));

    let js_resp = send_req(&env.router, Method::GET, "/js/app.js", &[], Body::empty()).await;
    assert_eq!(js_resp.status(), StatusCode::OK);
    assert_eq!(
        js_resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/javascript; charset=utf-8"
    );
    assert!(js_resp.headers().contains_key(CONTENT_SECURITY_POLICY));

    // 3. /auth/status 安装前返回 installed=false
    let status_resp = send_req(&env.router, Method::GET, "/auth/status", &[], Body::empty()).await;
    assert_eq!(status_resp.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(status_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(body["data"]["installed"], false);
    assert_eq!(body["data"]["authenticated"], false);

    // 4. 错误 Origin 拒绝安装
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/install",
        &[(ORIGIN.as_str(), "https://evil.example.com")],
        &InstallRequest {
            install_code: SensitiveString::from(TEST_INSTALL_CODE),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::OriginRejected.as_str());

    // 5. 错误安装码拒绝
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/install",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &InstallRequest {
            install_code: SensitiveString::from("WRONG-CODE"),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::InvalidInstallCode.as_str());

    // 6. 正确安装成功并拒绝重复安装
    let (installed, cookie, csrf) = install_admin(&env.router).await;
    assert_eq!(installed.recovery_codes.len(), 10);
    assert_eq!(installed.user.role, UserRole::Admin);

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/install",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &InstallRequest {
            install_code: SensitiveString::from(TEST_INSTALL_CODE),
            username: "admin2".into(),
            display_name: "Admin2".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"]["code"], ErrorCode::AlreadyInstalled.as_str());

    // 7. 已登录态 POST 缺失或错误 CSRF 必须被拒绝
    let resp = send_req(
        &env.router,
        Method::POST,
        "/auth/totp/setup",
        &[(ORIGIN.as_str(), TEST_ORIGIN), (COOKIE.as_str(), &cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let err_json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], ErrorCode::CsrfMismatch.as_str());

    // 8. /api/v1/* 严禁携带 Origin 与 Cookie
    let kp = P256KeyPair::generate().expect("kp");
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &CreatePairingRequest {
            client_public_key: kp.public_key_b64url(),
            device_name: Some("PC".into()),
            protocol_version: 1,
            requested_mode: PairingSessionMode::FastSession,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::OriginRejected.as_str());

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[(COOKIE.as_str(), &cookie)],
        &CreatePairingRequest {
            client_public_key: kp.public_key_b64url(),
            device_name: Some("PC".into()),
            protocol_version: 1,
            requested_mode: PairingSessionMode::FastSession,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::OriginRejected.as_str());

    // 9. 请求体超过 512 KiB 必须拒绝（413）
    let oversized = vec![b'a'; MAX_REQUEST_BODY_BYTES + 1024];
    let resp = send_req(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[(CONTENT_TYPE.as_str(), "application/json")],
        Body::from(oversized),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 10. 正常注销成功
    let resp = send_req(
        &env.router,
        Method::POST,
        "/auth/logout",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn totp_anti_replay_and_deferred_atomic_recovery_consumption() {
    let env = setup_test_env().await;
    let (installed, cookie, csrf) = install_admin(&env.router).await;
    let first_recovery_code = installed.recovery_codes[0].expose().to_string();

    // 1. 初始化 TOTP 并验证数据库仅静态密文保存
    let resp = send_req(
        &env.router,
        Method::POST,
        "/auth/totp/setup",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let setup_json: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    let totp_setup: TotpSetupResponse = unwrap_envelope(setup_json);
    let secret_b32 = totp_setup.secret_base32.expose().to_string();

    let stored_totp = env
        .storage
        .get_totp(&installed.user.id.to_string())
        .await
        .unwrap()
        .expect("stored totp");
    assert!(!stored_totp.enabled);
    assert!(!stored_totp.secret_cipher.contains(&secret_b32));

    // 2. 用 (now - 30s) 步长激活 TOTP（留出当前步长与 +30s 步长用于后续无等待测试！）
    let base_now = now_u64();
    let code_prev_step = generate_totp_for_time(&secret_b32, base_now - 30);
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/totp/verify",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &TotpVerifyRequest {
            code: SensitiveString::from(code_prev_step.clone()),
            username: None,
            pairing_id: None,
            qr_token: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp verify failed: {j}");
    let verify_data: TotpVerifyResponse = unwrap_envelope(j);
    assert!(verify_data.enabled);
    assert!(verify_data.verified);

    // 3. 同一步长重放（Web 登录与桌面快速解锁）均必须被拦截（409 totp_replay_detected）
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/totp/login",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &TotpVerifyRequest {
            code: SensitiveString::from(code_prev_step.clone()),
            username: Some("admin".into()),
            pairing_id: None,
            qr_token: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"]["code"], ErrorCode::TotpReplayDetected.as_str());

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/sessions/totp-unlock",
        &[],
        &TotpUnlockRequest {
            username: "admin".into(),
            code: SensitiveString::from(code_prev_step),
            device_id: "win-pc-01".into(),
            device_name: Some("开发主机".into()),
            requested_ttl_secs: Some(3600),
        },
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"]["code"], ErrorCode::TotpReplayDetected.as_str());

    // 4. 禁止在无 Passkey 情况下关闭唯一认证因子 TOTP
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/totp/disable",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"]["code"], ErrorCode::LastPasskeyForbidden.as_str());

    // 5. 下一个步长（当前时间步）桌面端 TOTP 解锁成功
    let code_cur_step = generate_totp_for_time(&secret_b32, base_now);
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/sessions/totp-unlock",
        &[],
        &TotpUnlockRequest {
            username: "admin".into(),
            code: SensitiveString::from(code_cur_step),
            device_id: "win-pc-01".into(),
            device_name: Some("开发主机".into()),
            requested_ttl_secs: Some(3600),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp unlock failed: {j}");
    let unlock: TotpUnlockResponse = unwrap_envelope(j);
    let old_desktop_token = unlock.session_token.expose().to_string();

    // 6. 恢复码延迟原子消费测试：begin 不消耗、finish 失败不消耗、finish 成功原子消耗并吊销旧会话
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/recovery/begin",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryBeginRequest {
            username: "admin".into(),
            recovery_code: SensitiveString::from(first_recovery_code.clone()),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "recovery begin failed: {j}");
    let begin1: RecoveryBeginResponse = unwrap_envelope(j);

    // 6a. 提交错误的 TOTP 码导致 finish 失败 -> 恢复码绝不能被销毁
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/recovery/finish",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryFinishRequest {
            recovery_token: begin1.recovery_token.clone(),
            challenge_id: None,
            webauthn_credential: None,
            passkey_label: None,
            totp_code: Some(SensitiveString::from("000000")),
        },
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(j["error"]["code"], ErrorCode::TotpInvalidCode.as_str());

    // 6b. 再次用同一恢复码发起 begin 依然有效（证明未提前销毁！）
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/recovery/begin",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryBeginRequest {
            username: "admin".into(),
            recovery_code: SensitiveString::from(first_recovery_code.clone()),
        },
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery code was prematurely consumed!"
    );
    let begin2: RecoveryBeginResponse = unwrap_envelope(j);

    // 6c. 使用合法下一时间步（base_now + 30，在 skew=1 窗口内且大于 last_used_step）完成恢复
    let code_next_step = generate_totp_for_time(&secret_b32, base_now + 30);
    let (st, new_headers, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/recovery/finish",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryFinishRequest {
            recovery_token: begin2.recovery_token,
            challenge_id: None,
            webauthn_credential: None,
            passkey_label: None,
            totp_code: Some(SensitiveString::from(code_next_step)),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "recovery finish failed: {j}");
    let _new_cookie = extract_cookie_pair(&new_headers);
    let finished: RecoveryFinishResponse = unwrap_envelope(j);
    assert_eq!(finished.auth_epoch, 2);
    assert_eq!(finished.recovery_codes.len(), 10);

    // 6d. 完成后，原恢复码必须已被原子消耗，再次 begin 必须拒绝
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/recovery/begin",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryBeginRequest {
            username: "admin".into(),
            recovery_code: SensitiveString::from(first_recovery_code),
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::RecoveryCodeInvalid.as_str());

    // 6e. auth_epoch 递增已即刻吊销旧 Web 会话与旧桌面会话（返回精确 SessionRevoked）
    let old_web_resp = send_req(
        &env.router,
        Method::GET,
        "/auth/passkeys",
        &[(COOKIE.as_str(), &cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(old_web_resp.status(), StatusCode::UNAUTHORIZED);
    let old_web_json: Value = serde_json::from_slice(
        &to_bytes(old_web_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        old_web_json["error"]["code"],
        ErrorCode::SessionRevoked.as_str()
    );

    let old_desk_resp = send_req(
        &env.router,
        Method::GET,
        "/api/v1/vault/changes?since=0",
        &[(
            AUTHORIZATION.as_str(),
            &format!("Bearer {old_desktop_token}"),
        )],
        Body::empty(),
    )
    .await;
    assert_eq!(old_desk_resp.status(), StatusCode::UNAUTHORIZED);
    let old_desk_json: Value = serde_json::from_slice(
        &to_bytes(old_desk_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        old_desk_json["error"]["code"],
        ErrorCode::SessionRevoked.as_str()
    );
}

#[tokio::test]
async fn concurrent_claim_envelope_erasure_vmk_handoff_and_epoch_revocation() {
    let env = setup_test_env().await;
    let (installed, cookie, csrf) = install_admin(&env.router).await;
    let base_now = now_u64();
    let totp_secret = setup_and_enable_totp(&env.router, &cookie, &csrf, base_now - 30).await;

    // 1. 桌面端生成临时 P-256 密钥对并发起配对
    let desktop_kp = P256KeyPair::generate().expect("desktop kp");
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[],
        &CreatePairingRequest {
            client_public_key: desktop_kp.public_key_b64url(),
            device_name: Some("ThinkPad-Ops".into()),
            protocol_version: 1,
            requested_mode: PairingSessionMode::FastSession,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "create pairing failed: {j}");
    let created: CreatePairingResponse = unwrap_envelope(j);
    let pairing_id = created.pairing_id.clone();
    let client_bearer = format!("Bearer {}", created.client_secret.expose());

    // 2. 手机扫码 inspect -> 未完成当次二维码强审批证明直接 bind 必须拒绝（403 approval_proof_required）
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/inspect",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &PhoneInspectRequest {
            pairing_id: pairing_id.clone(),
            qr_token: created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let inspected: PhoneInspectResponse = unwrap_envelope(j);
    assert_eq!(inspected.verification_code, created.verification_code);

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/bind",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &PhoneBindRequest {
            pairing_id: pairing_id.clone(),
            qr_token: created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "bind without approval proof must be rejected: {j}"
    );
    assert_eq!(
        j["error"]["code"],
        ErrorCode::ApprovalProofRequired.as_str()
    );

    // 2b. 通过 POST /auth/totp/verify 针对当前 pairing_id + qr_token 签发 120s 审批证明
    let proof_code = generate_totp_for_time(&totp_secret, base_now);
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/totp/verify",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &TotpVerifyRequest {
            code: SensitiveString::from(proof_code),
            username: None,
            pairing_id: Some(pairing_id.clone()),
            qr_token: Some(created.qr_token.clone()),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp proof verify failed: {j}");
    let proof_resp: TotpVerifyResponse = unwrap_envelope(j);
    assert!(proof_resp.approval_proof_expires_at.is_some());

    // 2c. 用针对 pairing_id 签发的证明去绑定另一台电脑的二维码必须被拒绝（严格绑定当前二维码）
    let other_kp = P256KeyPair::generate().expect("other kp");
    let (_, _, other_j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[],
        &CreatePairingRequest {
            client_public_key: other_kp.public_key_b64url(),
            device_name: Some("Other-PC".into()),
            protocol_version: 1,
            requested_mode: PairingSessionMode::FastSession,
        },
    )
    .await;
    let other_created: CreatePairingResponse = unwrap_envelope(other_j);
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/bind",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &PhoneBindRequest {
            pairing_id: other_created.pairing_id.clone(),
            qr_token: other_created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        j["error"]["code"],
        ErrorCode::ApprovalProofRequired.as_str()
    );

    // 2d. 绑定与审批证明匹配的目标配对成功
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/bind",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &PhoneBindRequest {
            pairing_id: pairing_id.clone(),
            qr_token: created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pair bind failed: {j}");
    let bound: PhoneBindResponse = unwrap_envelope(j);
    assert_eq!(bound.state.status, PairingStatus::Paired);

    // 3. 手机批准桌面快速会话并附带端到端 VMK 交接信封
    let now = now_u64() as i64;
    let vmk = VaultMasterKey::generate().expect("vmk");
    let handoff_tid = "handoff_tkt_0001";
    let crypto_vmk_env = encrypt_vmk_handoff_envelope(
        &desktop_kp.public_key_b64url(),
        &VaultKeyHandoffEnvelope {
            pairing_id: pairing_id.clone(),
            ticket_id: handoff_tid.to_string(),
            user_id: installed.user.id.to_string(),
            vmk: vmk.duplicate(),
            expires_at: now + 60,
        },
        now,
    )
    .expect("encrypt vmk handoff");
    let proto_vmk_env = PhoneEnvelope {
        version: crypto_vmk_env.version,
        public_key: crypto_vmk_env.public_key,
        iv: crypto_vmk_env.iv,
        ciphertext: crypto_vmk_env.ciphertext,
    };

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/approve-session",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &ApproveSessionRequest {
            pairing_id: pairing_id.clone(),
            ttl_seconds: 3600,
            vmk_handoff_envelope: Some(proto_vmk_env),
            handoff_ticket_id: Some(handoff_tid.to_string()),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve session failed: {j}");
    let approved_sess: ApproveSessionResponse = unwrap_envelope(j);
    assert!(approved_sess.vmk_handoff_queued);

    // 4. 桌面首次心跳一次性弹出 desktop_session_token 与 vmk_handoff_envelope
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        &format!("/api/v1/pairings/{pairing_id}/heartbeat"),
        &[(AUTHORIZATION.as_str(), &client_bearer)],
        &PairingHeartbeatRequest { ticket_cursor: 0 },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "heartbeat 1 failed: {j}");
    assert_eq!(j["data"]["handoff_ticket_id"], handoff_tid);
    let hb1: PairingHeartbeatResponse = unwrap_envelope(j);
    let desktop_tok = hb1
        .desktop_session_token
        .expect("desktop session token delivered once")
        .expose()
        .to_string();
    let rec_vmk_env = hb1
        .vmk_handoff_envelope
        .expect("vmk envelope delivered once");
    let opened_vmk = decrypt_vmk_handoff_envelope(
        &desktop_kp,
        &owncore_crypto::PhoneEnvelope {
            version: rec_vmk_env.version,
            public_key: rec_vmk_env.public_key,
            iv: rec_vmk_env.iv,
            ciphertext: rec_vmk_env.ciphertext,
        },
        &VmkHandoffContext {
            pairing_id: &pairing_id,
            ticket_id: handoff_tid,
            user_id: &installed.user.id.to_string(),
        },
        now,
    )
    .expect("decrypt vmk handoff");
    assert!(opened_vmk.vmk.ct_eq(&vmk));

    // 第二次心跳绝不能再次下发交接令牌或信封
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        &format!("/api/v1/pairings/{pairing_id}/heartbeat"),
        &[(AUTHORIZATION.as_str(), &client_bearer)],
        &PairingHeartbeatRequest {
            ticket_cursor: hb1.state.next_ticket_cursor,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hb2: PairingHeartbeatResponse = unwrap_envelope(j);
    assert!(hb2.desktop_session_token.is_none());
    assert!(hb2.vmk_handoff_envelope.is_none());

    // 5. 手机批量批准两台高敏主机（一台用于 16 并发抢占 claim，一台留作 auth_epoch 吊销测试）
    let ticket_race = "tkt_race_concurrent_01";
    let ticket_unclaimed = "tkt_unclaimed_revoke_02";

    let env1 = encrypt_rdp_credential_envelope(
        &desktop_kp.public_key_b64url(),
        &RdpCredentialEnvelope {
            pairing_id: pairing_id.clone(),
            ticket_id: ticket_race.to_string(),
            credential_id: "phone-ref-db01".to_string(),
            host: "10.10.0.15".to_string(),
            port: 3389,
            username: "Administrator".to_string(),
            domain: Some("CORP".to_string()),
            password: SecretString::new("UltraSecret#2026!".to_string()),
            expires_at: now + 60,
        },
        now,
    )
    .expect("encrypt rdp env1");

    let env2 = encrypt_rdp_credential_envelope(
        &desktop_kp.public_key_b64url(),
        &RdpCredentialEnvelope {
            pairing_id: pairing_id.clone(),
            ticket_id: ticket_unclaimed.to_string(),
            credential_id: "phone-ref-db02".to_string(),
            host: "10.10.0.16".to_string(),
            port: 3389,
            username: "Administrator".to_string(),
            domain: None,
            password: SecretString::new("SecondSecret#2026!".to_string()),
            expires_at: now + 60,
        },
        now,
    )
    .expect("encrypt rdp env2");

    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/approve-batch",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &ApproveBatchRequest {
            pairing_id: pairing_id.clone(),
            items: vec![
                ApproveBatchItem {
                    ticket_id: ticket_race.to_string(),
                    host_id: None,
                    phone_cred_ref: Some("phone-ref-db01".into()),
                    host_name: "核心数据库 01".into(),
                    host: "10.10.0.15".into(),
                    port: 3389,
                    username: "Administrator".into(),
                    domain: Some("CORP".into()),
                    envelope: PhoneEnvelope {
                        version: env1.version,
                        public_key: env1.public_key,
                        iv: env1.iv,
                        ciphertext: env1.ciphertext,
                    },
                },
                ApproveBatchItem {
                    ticket_id: ticket_unclaimed.to_string(),
                    host_id: None,
                    phone_cred_ref: Some("phone-ref-db02".into()),
                    host_name: "核心数据库 02".into(),
                    host: "10.10.0.16".into(),
                    port: 3389,
                    username: "Administrator".into(),
                    domain: None,
                    envelope: PhoneEnvelope {
                        version: env2.version,
                        public_key: env2.public_key,
                        iv: env2.iv,
                        ciphertext: env2.ciphertext,
                    },
                },
            ],
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "approve batch failed: {j}");

    // 6. 16 并发 HTTP 请求抢占同一票据 claim：仅允许 1 次 200 成功，其余 15 次 409！
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let r = env.router.clone();
        let pid = pairing_id.clone();
        let bearer = client_bearer.clone();
        tasks.push(tokio::spawn(async move {
            send_json(
                &r,
                Method::POST,
                &format!("/api/v1/pairings/{pid}/claim"),
                &[(AUTHORIZATION.as_str(), bearer.as_str())],
                &ClaimTicketRequest {
                    ticket_id: ticket_race.to_string(),
                },
            )
            .await
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for t in tasks {
        let (st, _, j) = t.await.expect("join claim");
        if st == StatusCode::OK {
            wins += 1;
            let claimed: ClaimTicketResponse = unwrap_envelope(j);
            let proto_env = claimed.envelope.expect("winner gets envelope");
            let opened = decrypt_rdp_credential_envelope(
                &desktop_kp,
                &owncore_crypto::PhoneEnvelope {
                    version: proto_env.version,
                    public_key: proto_env.public_key,
                    iv: proto_env.iv,
                    ciphertext: proto_env.ciphertext,
                },
                &RdpEnvelopeContext {
                    pairing_id: &pairing_id,
                    ticket_id: ticket_race,
                    credential_id: "phone-ref-db01",
                    host: "10.10.0.15",
                    port: 3389,
                    username: "Administrator",
                    domain: Some("CORP"),
                },
                now,
            )
            .expect("decrypt claimed rdp credential");
            assert_eq!(opened.password.expose_secret(), "UltraSecret#2026!");
        } else {
            assert_eq!(st, StatusCode::CONFLICT, "unexpected non-409: {j}");
            assert_eq!(j["error"]["code"], ErrorCode::TicketAlreadyClaimed.as_str());
            conflicts += 1;
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 15);

    // 验证数据库中已领取票据的 envelope_json 已被彻底擦除
    let (all_tickets, _) = env
        .storage
        .list_tickets_for_pairing(&pairing_id, 0, 20, now)
        .await
        .unwrap();
    let t_race = all_tickets
        .iter()
        .find(|t| t.id == ticket_race)
        .expect("race ticket");
    assert!(t_race.envelope_json.is_none());

    // 7. 桌面端汇报连接状态
    let (st, _, _) = send_json(
        &env.router,
        Method::POST,
        &format!("/api/v1/pairings/{pairing_id}/report"),
        &[(AUTHORIZATION.as_str(), &client_bearer)],
        &ReportTicketRequest {
            ticket_id: ticket_race.to_string(),
            session_state: TicketSessionState::Connected,
            error_code: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 8. 管理员触发强制吊销会话（递增 auth_epoch），验证全部既有会话、配对与未消费票据瞬间失效
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        &format!("/admin/api/users/{}/revoke-sessions", installed.user.id),
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        &serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "revoke sessions failed: {j}");
    assert_eq!(j["data"]["auth_epoch"], 2);

    // 未领取票据 claim 失败，且其数据库信封已被立即清空
    let (st, _, _) = send_json(
        &env.router,
        Method::POST,
        &format!("/api/v1/pairings/{pairing_id}/claim"),
        &[(AUTHORIZATION.as_str(), &client_bearer)],
        &ClaimTicketRequest {
            ticket_id: ticket_unclaimed.to_string(),
        },
    )
    .await;
    assert!(st == StatusCode::UNAUTHORIZED || st == StatusCode::CONFLICT);
    let (after_tickets, _) = env
        .storage
        .list_tickets_for_pairing(&pairing_id, 0, 20, now)
        .await
        .unwrap();
    let t_unclaimed = after_tickets
        .iter()
        .find(|t| t.id == ticket_unclaimed)
        .expect("unclaimed ticket");
    assert!(t_unclaimed.envelope_json.is_none());

    // 配对心跳报告状态为 revoked
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        &format!("/api/v1/pairings/{pairing_id}/heartbeat"),
        &[(AUTHORIZATION.as_str(), &client_bearer)],
        &PairingHeartbeatRequest { ticket_cursor: 0 },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hb_revoked: PairingHeartbeatResponse = unwrap_envelope(j);
    assert_eq!(hb_revoked.state.status, PairingStatus::Revoked);

    // 旧桌面会话访问 Vault 返回 401 session_revoked
    let resp = send_req(
        &env.router,
        Method::GET,
        "/api/v1/vault/changes?since=0",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {desktop_tok}"))],
        Body::empty(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn vault_optimistic_lock_409_multi_user_isolation_admin_and_webauthn_stateless() {
    let env = setup_test_env().await;
    let (admin_installed, admin_cookie, admin_csrf) = install_admin(&env.router).await;

    // 1. 禁止停用最后一个活跃管理员
    let (st, _, j) = send_json(
        &env.router,
        Method::PATCH,
        &format!("/admin/api/users/{}", admin_installed.user.id),
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &UpdateUserRequest {
            display_name: None,
            role: None,
            enabled: Some(false),
        },
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(j["error"]["code"], ErrorCode::LastAdminForbidden.as_str());

    // 2. 管理员邀请普通用户 bob
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/admin/api/users/invite",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &InviteRequest {
            user_id: None,
            username: Some("bob".into()),
            display_name: Some("普通成员 Bob".into()),
            role: UserRole::User,
            purpose: InvitePurpose::Invite,
            ttl_seconds: Some(900),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "invite bob failed: {j}");
    let invite: InviteResponse = unwrap_envelope(j);
    let invite_token = invite
        .enroll_url
        .expose()
        .split_once('#')
        .expect("enroll fragment")
        .1
        .to_string();

    // 3. 验证无状态 WebAuthn register/start 持久化挑战至数据库且单次消费防重放
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/webauthn/register/start",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &WebAuthnRegisterStartRequest {
            mode: WebAuthnRegisterMode::Invite,
            install_code: None,
            invite_token: Some(SensitiveString::from(invite_token)),
            recovery_token: None,
            username: None,
            display_name: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "webauthn register start failed: {j}");
    let wa_start: WebAuthnStartResponse = unwrap_envelope(j);
    assert!(!wa_start.challenge_id.is_empty());

    // 提交伪造 WebAuthn 凭据 -> 403 验证失败且挑战已消耗
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/webauthn/register/finish",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &WebAuthnRegisterFinishRequest {
            challenge_id: wa_start.challenge_id.clone(),
            credential: serde_json::json!({"invalid": true}),
            label: Some("测试设备".into()),
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        j["error"]["code"],
        ErrorCode::WebAuthnVerificationFailed.as_str()
    );

    // 再次使用同一 challenge_id -> 403 挑战已失效
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/auth/webauthn/register/finish",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &WebAuthnRegisterFinishRequest {
            challenge_id: wa_start.challenge_id,
            credential: serde_json::json!({"invalid": true}),
            label: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        j["error"]["code"],
        ErrorCode::WebAuthnChallengeInvalid.as_str()
    );

    // 4. 为 admin 与 bob 分别签发桌面会话，验证 Vault 乐观锁 409 冲突与严格按 user_id 隔离
    let now = now_u64() as i64;
    let admin_tok = "desktop_token_admin_0123456789abcdef";
    let bob_tok = "desktop_token_bob___0123456789abcdef";
    env.storage
        .create_desktop_session(&owncore_storage::DesktopSessionRecord {
            token_hash: owncore_crypto::sha256_hex(admin_tok.as_bytes()),
            user_id: admin_installed.user.id.to_string(),
            auth_epoch: 1,
            device_id: "pc-admin".into(),
            device_name: None,
            pairing_id: None,
            expires_at: now + 3600,
            created_at: now,
            last_seen_at: now,
        })
        .await
        .unwrap();
    env.storage
        .create_desktop_session(&owncore_storage::DesktopSessionRecord {
            token_hash: owncore_crypto::sha256_hex(bob_tok.as_bytes()),
            user_id: invite.user_id.to_string(),
            auth_epoch: 1,
            device_id: "pc-bob".into(),
            device_name: None,
            pairing_id: None,
            expires_at: now + 3600,
            created_at: now,
            last_seen_at: now,
        })
        .await
        .unwrap();

    let shared_item_id = Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_0001);
    let admin_vmk = VaultMasterKey::generate().unwrap();
    let ct_v1 = encrypt_vault_item(
        &admin_vmk,
        &admin_installed.user.id.to_string(),
        &shared_item_id.to_string(),
        1,
        br#"{"name":"Admin Host"}"#,
    )
    .unwrap();

    // Admin 推送版本 0 -> 1 成功
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/vault/push",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {admin_tok}"))],
        &VaultPushRequest {
            items: vec![VaultPushItem {
                id: shared_item_id,
                item_type: VaultItemType::Host,
                expected_version: 0,
                ciphertext_b64: ct_v1.ciphertext_b64.clone(),
                nonce_b64: ct_v1.nonce_b64.clone(),
                deleted: false,
            }],
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK, "admin push v1 failed: {j}");
    let pushed: VaultPushResponse = unwrap_envelope(j);
    assert_eq!(pushed.accepted.len(), 1);
    assert_eq!(pushed.accepted[0].version, 1);

    // Admin 使用过期 expected_version=0 再次推送 -> 409 Conflict + VaultConflictItem
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/vault/push",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {admin_tok}"))],
        &VaultPushRequest {
            items: vec![VaultPushItem {
                id: shared_item_id,
                item_type: VaultItemType::Host,
                expected_version: 0,
                ciphertext_b64: encode_base64url(&[0x55u8; 32]),
                nonce_b64: encode_base64url(&[0x11u8; 12]),
                deleted: false,
            }],
        },
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "expected 409 conflict: {j}");
    assert_eq!(j["ok"], false);
    assert_eq!(j["error"]["code"], ErrorCode::VaultConflict.as_str());
    let conflict_data: VaultPushResponse =
        serde_json::from_value(j["data"].clone()).expect("VaultPushResponse in 409 data");
    assert_eq!(conflict_data.conflicts.len(), 1);
    assert_eq!(conflict_data.conflicts[0].server_item.version, 1);
    assert_eq!(
        conflict_data.conflicts[0].server_item.ciphertext_b64,
        ct_v1.ciphertext_b64
    );

    // Admin 写入手机 Vault 引用
    let (st, _, _) = send_json(
        &env.router,
        Method::PUT,
        "/api/v1/vault/phone-refs/ref-prod-01",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {admin_tok}"))],
        &PhoneVaultRef {
            id: "ref-prod-01".into(),
            display_name: "生产堡垒机".into(),
            host: "10.20.30.40".into(),
            port: 3389,
            username: "ops".into(),
            domain: None,
            updated_at: now,
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Bob 拉取 Vault 变更与 phone-refs 必须完全看不到 Admin 的数据（严格 user_id 隔离）
    let bob_changes_resp = send_req(
        &env.router,
        Method::GET,
        "/api/v1/vault/changes?since=0&limit=200",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {bob_tok}"))],
        Body::empty(),
    )
    .await;
    assert_eq!(bob_changes_resp.status(), StatusCode::OK);
    let bob_changes_json: Value = serde_json::from_slice(
        &to_bytes(bob_changes_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let bob_changes: VaultChangesResponse = unwrap_envelope(bob_changes_json);
    assert!(bob_changes.items.is_empty());

    let bob_refs_resp = send_req(
        &env.router,
        Method::GET,
        "/api/v1/vault/phone-refs",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {bob_tok}"))],
        Body::empty(),
    )
    .await;
    assert_eq!(bob_refs_resp.status(), StatusCode::OK);
    let bob_refs_json: Value = serde_json::from_slice(
        &to_bytes(bob_refs_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(bob_refs_json["data"]["refs"].as_array().unwrap().len(), 0);

    // Bob 使用完全相同的 UUID 推送自己的密文互不干扰
    let (st, _, _) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/vault/push",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {bob_tok}"))],
        &VaultPushRequest {
            items: vec![VaultPushItem {
                id: shared_item_id,
                item_type: VaultItemType::Host,
                expected_version: 0,
                ciphertext_b64: encode_base64url(&[0x77u8; 32]),
                nonce_b64: encode_base64url(&[0x22u8; 12]),
                deleted: false,
            }],
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Admin 检索用户列表与审计日志
    let users_resp = send_req(
        &env.router,
        Method::GET,
        "/admin/api/users",
        &[(COOKIE.as_str(), &admin_cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(users_resp.status(), StatusCode::OK);
    let users_json: Value =
        serde_json::from_slice(&to_bytes(users_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(users_json["data"]["users"].as_array().unwrap().len(), 2);

    let audit_resp = send_req(
        &env.router,
        Method::GET,
        "/admin/api/audit?limit=10",
        &[(COOKIE.as_str(), &admin_cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json: Value =
        serde_json::from_slice(&to_bytes(audit_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let audit: AuditQueryResponse = unwrap_envelope(audit_json);
    assert!(!audit.entries.is_empty());

    // Admin 删除手机 Vault 引用
    let del_ref = send_req(
        &env.router,
        Method::DELETE,
        "/api/v1/vault/phone-refs/ref-prod-01",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {admin_tok}"))],
        Body::empty(),
    )
    .await;
    assert_eq!(del_ref.status(), StatusCode::OK);
}

#[tokio::test]
async fn passkey_last_credential_guard_admin_recent_auth_and_pair_lifecycle() {
    let env = setup_test_env().await;
    let (admin, admin_cookie, admin_csrf) = install_admin(&env.router).await;
    let now = now_u64() as i64;

    // 1. 静态资源路径穿越拦截
    let traversal = send_req(
        &env.router,
        Method::GET,
        "/styles/..%2findex.html",
        &[],
        Body::empty(),
    )
    .await;
    assert_eq!(traversal.status(), StatusCode::NOT_FOUND);

    // 2. 通过存储层为 admin 写入 1 把 Passkey，验证禁止删除最后一把认证凭据
    env.storage
        .complete_passkey_registration(&owncore_storage::CompletePasskeyRegInput {
            mode: owncore_storage::PasskeyRegModeInput::Add {
                user_id: admin.user.id.to_string(),
                expected_epoch: 1,
            },
            passkey_id: "pk-only-01".into(),
            passkey_json: "{}".into(),
            label: "主力手机".into(),
            counter: 0,
            backed_up: true,
            replacement_recovery_hashes: Vec::new(),
            now,
        })
        .await
        .expect("insert first passkey");

    let list_pk = send_req(
        &env.router,
        Method::GET,
        "/auth/passkeys",
        &[(COOKIE.as_str(), &admin_cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(list_pk.status(), StatusCode::OK);
    let pk_json: Value =
        serde_json::from_slice(&to_bytes(list_pk.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(pk_json["data"]["passkeys"].as_array().unwrap().len(), 1);

    let del_last = send_req(
        &env.router,
        Method::DELETE,
        "/auth/passkeys/pk-only-01",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(del_last.status(), StatusCode::CONFLICT);
    let del_last_json: Value =
        serde_json::from_slice(&to_bytes(del_last.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        del_last_json["error"]["code"],
        ErrorCode::LastPasskeyForbidden.as_str()
    );

    // 3. 验证 /pair/active、/pair/state 与 /pair/close 及恢复码重新生成
    let regen = send_req(
        &env.router,
        Method::POST,
        "/auth/recovery/regenerate",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(regen.status(), StatusCode::OK);
    let regen_json: Value =
        serde_json::from_slice(&to_bytes(regen.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(
        regen_json["data"]["recovery_codes"]
            .as_array()
            .unwrap()
            .len(),
        10
    );

    let kp = P256KeyPair::generate().unwrap();
    let (_, _, pj) = send_json(
        &env.router,
        Method::POST,
        "/api/v1/pairings",
        &[],
        &CreatePairingRequest {
            client_public_key: kp.public_key_b64url(),
            device_name: Some("Lab-PC".into()),
            protocol_version: 1,
            requested_mode: PairingSessionMode::FastSession,
        },
    )
    .await;
    let p_created: CreatePairingResponse = unwrap_envelope(pj);
    let admin_session_raw = admin_cookie
        .strip_prefix("__Host-OwnCore=")
        .expect("admin session token");
    let admin_session_hash = owncore_crypto::sha256_hex(admin_session_raw.as_bytes());
    let qr_hash = owncore_crypto::sha256_hex(p_created.qr_token.expose().as_bytes());
    let expected_proof =
        owncore_crypto::sha256_hex(format!("{}:{qr_hash}", p_created.pairing_id).as_bytes());

    // 过期证明（now - 1）必须被拒绝
    env.storage
        .set_web_session_approval_proof(&admin_session_hash, &expected_proof, now - 1, now)
        .await
        .expect("set expired approval proof");
    let (st, _, j) = send_json(
        &env.router,
        Method::POST,
        "/pair/bind",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &PhoneBindRequest {
            pairing_id: p_created.pairing_id.clone(),
            qr_token: p_created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(
        j["error"]["code"],
        ErrorCode::ApprovalProofRequired.as_str()
    );

    // 签发有效 120s 证明后绑定成功
    env.storage
        .set_web_session_approval_proof(&admin_session_hash, &expected_proof, now + 120, now)
        .await
        .expect("set valid approval proof");
    let (st, _, _) = send_json(
        &env.router,
        Method::POST,
        "/pair/bind",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &PhoneBindRequest {
            pairing_id: p_created.pairing_id.clone(),
            qr_token: p_created.qr_token.clone(),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let active_resp = send_req(
        &env.router,
        Method::GET,
        "/pair/active",
        &[(COOKIE.as_str(), &admin_cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(active_resp.status(), StatusCode::OK);
    let active_json: Value =
        serde_json::from_slice(&to_bytes(active_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(active_json["data"]["pairings"].as_array().unwrap().len(), 1);

    let (st, _, state_j) = send_json(
        &env.router,
        Method::POST,
        "/pair/state",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &serde_json::json!({ "pairing_id": p_created.pairing_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let _: PhoneBindResponse = unwrap_envelope(state_j);

    let (st, _, _) = send_json(
        &env.router,
        Method::POST,
        "/pair/close",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        &serde_json::json!({ "pairing_id": p_created.pairing_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 4. 添加第 2 把 Passkey 后，删除第 1 把成功并递增 auth_epoch 吊销旧会话
    env.storage
        .complete_passkey_registration(&owncore_storage::CompletePasskeyRegInput {
            mode: owncore_storage::PasskeyRegModeInput::Add {
                user_id: admin.user.id.to_string(),
                expected_epoch: 1,
            },
            passkey_id: "pk-backup-02".into(),
            passkey_json: "{}".into(),
            label: "备用钥匙".into(),
            counter: 0,
            backed_up: true,
            replacement_recovery_hashes: Vec::new(),
            now,
        })
        .await
        .expect("insert second passkey");

    let del_first = send_req(
        &env.router,
        Method::DELETE,
        "/auth/passkeys/pk-only-01",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &admin_cookie),
            ("x-csrf-token", &admin_csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(del_first.status(), StatusCode::OK);
    let del_first_json: Value =
        serde_json::from_slice(&to_bytes(del_first.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert_eq!(del_first_json["data"]["auth_epoch"], 2);

    // 5. 验证超过 5 分钟未强认证的管理员会话调用 /admin/api/users 被拒（403 approval_proof_required）
    let stale_cookie_val = "stale_admin_session_token_0123456789";
    env.storage
        .create_web_session(
            &owncore_storage::WebSessionRecord {
                id_hash: owncore_crypto::sha256_hex(stale_cookie_val.as_bytes()),
                user_id: admin.user.id.to_string(),
                purpose: "phone".into(),
                auth_epoch: 2,
                csrf_token: "csrf-stale".into(),
                approval_proof_hash: None,
                approval_proof_exp: None,
                created_at: now - 400,
                last_seen_at: now - 10,
                auth_at: now - 400,
            },
            None,
        )
        .await
        .unwrap();

    let stale_admin_resp = send_req(
        &env.router,
        Method::GET,
        "/admin/api/users",
        &[(
            COOKIE.as_str(),
            &format!("__Host-OwnCore={stale_cookie_val}"),
        )],
        Body::empty(),
    )
    .await;
    assert_eq!(stale_admin_resp.status(), StatusCode::FORBIDDEN);
    let stale_json: Value = serde_json::from_slice(
        &to_bytes(stale_admin_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        stale_json["error"]["code"],
        ErrorCode::ApprovalProofRequired.as_str()
    );

    // 6. 普通用户访问 /admin/api/users 返回 403 forbidden
    let bob_uid = Uuid::new_v4().to_string();
    env.storage
        .create_invited_user(
            &owncore_storage::NewUserRecord {
                id: bob_uid.clone(),
                username: "charlie".into(),
                display_name: "Charlie".into(),
                role: UserRole::User,
                handle: "handle-charlie".into(),
                vault_kdf_params_json: None,
                wrapped_vmk_passphrase: None,
                created_at: now,
            },
            "inv-charlie-hash",
            now + 900,
            now,
        )
        .await
        .unwrap();
    let user_cookie_val = "normal_user_session_token_0123456789";
    env.storage
        .create_web_session(
            &owncore_storage::WebSessionRecord {
                id_hash: owncore_crypto::sha256_hex(user_cookie_val.as_bytes()),
                user_id: bob_uid,
                purpose: "phone".into(),
                auth_epoch: 1,
                csrf_token: "csrf-user".into(),
                approval_proof_hash: None,
                approval_proof_exp: None,
                created_at: now,
                last_seen_at: now,
                auth_at: now,
            },
            None,
        )
        .await
        .unwrap();
    let non_admin_resp = send_req(
        &env.router,
        Method::GET,
        "/admin/api/users",
        &[(
            COOKIE.as_str(),
            &format!("__Host-OwnCore={user_cookie_val}"),
        )],
        Body::empty(),
    )
    .await;
    assert_eq!(non_admin_resp.status(), StatusCode::FORBIDDEN);
    let non_admin_json: Value = serde_json::from_slice(
        &to_bytes(non_admin_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        non_admin_json["error"]["code"],
        ErrorCode::Forbidden.as_str()
    );
}

#[tokio::test]
async fn security_regressions_totp_overwrite_pending_recovery_and_ip_anti_spoofing() {
    // 1. TOTP setup 强认证门槛、禁止覆盖已启用 TOTP 及存储层冲突保护
    let env = setup_test_env().await;
    let (admin, cookie, csrf) = install_admin(&env.router).await;
    let base_now = now_u64();
    let now = base_now as i64;

    // 1a. 超过 5 分钟未强认证的旧会话调用 POST /auth/totp/setup 必须返回 403 approval_proof_required
    let stale_tok = "stale_session_for_totp_setup_0123456789";
    env.storage
        .create_web_session(
            &owncore_storage::WebSessionRecord {
                id_hash: owncore_crypto::sha256_hex(stale_tok.as_bytes()),
                user_id: admin.user.id.to_string(),
                purpose: "phone".into(),
                auth_epoch: 1,
                csrf_token: "csrf-stale-totp".into(),
                approval_proof_hash: None,
                approval_proof_exp: None,
                created_at: now - 400,
                last_seen_at: now - 5,
                auth_at: now - 400,
            },
            None,
        )
        .await
        .expect("insert stale session");

    let stale_setup_resp = send_req(
        &env.router,
        Method::POST,
        "/auth/totp/setup",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &format!("__Host-OwnCore={stale_tok}")),
            ("x-csrf-token", "csrf-stale-totp"),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(stale_setup_resp.status(), StatusCode::FORBIDDEN);
    let stale_setup_json: Value = serde_json::from_slice(
        &to_bytes(stale_setup_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        stale_setup_json["error"]["code"],
        ErrorCode::ApprovalProofRequired.as_str()
    );

    // 1b. 正常启用 TOTP 后，重复调用 POST /auth/totp/setup 必须被 409 拦截且不破坏原密文与启用状态
    let _secret = setup_and_enable_totp(&env.router, &cookie, &csrf, base_now - 30).await;
    let before = env
        .storage
        .get_totp(&admin.user.id.to_string())
        .await
        .unwrap()
        .expect("enabled totp");
    assert!(before.enabled);
    assert!(before.last_used_step.is_some());

    let overwrite_resp = send_req(
        &env.router,
        Method::POST,
        "/auth/totp/setup",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie),
            ("x-csrf-token", &csrf),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(overwrite_resp.status(), StatusCode::CONFLICT);
    let overwrite_json: Value = serde_json::from_slice(
        &to_bytes(overwrite_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        overwrite_json["error"]["code"],
        ErrorCode::Conflict.as_str()
    );

    let after = env
        .storage
        .get_totp(&admin.user.id.to_string())
        .await
        .unwrap()
        .expect("still enabled totp");
    assert!(after.enabled);
    assert_eq!(after.secret_cipher, before.secret_cipher);
    assert_eq!(after.last_used_step, before.last_used_step);

    // 1c. 存储层 upsert_pending_totp 同样必须拒绝覆盖 enabled = 1 的记录
    let storage_err = env
        .storage
        .upsert_pending_totp(&admin.user.id.to_string(), "evil-overwrite", now)
        .await
        .expect_err("storage must reject overwriting enabled TOTP");
    assert!(matches!(storage_err, StorageError::Conflict(_)));

    // 2. 未验证的 pending TOTP（enabled = false）严禁通过 POST /auth/recovery/finish，且不得消耗恢复码
    let env_pending = setup_test_env().await;
    let (admin_p, cookie_p, csrf_p) = install_admin(&env_pending.router).await;
    let recovery_code_p = admin_p.recovery_codes[0].expose().to_string();

    let setup_resp = send_req(
        &env_pending.router,
        Method::POST,
        "/auth/totp/setup",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            (COOKIE.as_str(), &cookie_p),
            ("x-csrf-token", &csrf_p),
        ],
        Body::empty(),
    )
    .await;
    assert_eq!(setup_resp.status(), StatusCode::OK);
    let setup_json: Value =
        serde_json::from_slice(&to_bytes(setup_resp.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    let pending_totp: TotpSetupResponse = unwrap_envelope(setup_json);
    let pending_secret = pending_totp.secret_base32.expose().to_string();

    let (st, _, j) = send_json(
        &env_pending.router,
        Method::POST,
        "/auth/recovery/begin",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryBeginRequest {
            username: "admin".into(),
            recovery_code: SensitiveString::from(recovery_code_p.clone()),
        },
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let begin_p: RecoveryBeginResponse = unwrap_envelope(j);

    let pending_code = generate_totp_for_time(&pending_secret, now_u64());
    let (st, _, j) = send_json(
        &env_pending.router,
        Method::POST,
        "/auth/recovery/finish",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryFinishRequest {
            recovery_token: begin_p.recovery_token.clone(),
            challenge_id: None,
            webauthn_credential: None,
            passkey_label: None,
            totp_code: Some(SensitiveString::from(pending_code)),
        },
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "pending TOTP must be rejected in recovery finish: {j}"
    );
    assert_eq!(j["error"]["code"], ErrorCode::TotpNotEnabled.as_str());

    let totp_rec_p = env_pending
        .storage
        .get_totp(&admin_p.user.id.to_string())
        .await
        .unwrap()
        .expect("pending totp row");
    assert!(!totp_rec_p.enabled);
    assert!(totp_rec_p.last_used_step.is_none());

    // 确认存储层 complete_recovery_with_totp 同样拦截未启用 TOTP 且不消耗恢复码
    let token_hash_p = owncore_crypto::sha256_hex(begin_p.recovery_token.expose().as_bytes());
    let direct_rec_err = env_pending
        .storage
        .complete_recovery_with_totp(
            &token_hash_p,
            (now_u64() / 30) as i64,
            &["dummy-hash".to_string()],
            now_u64() as i64,
        )
        .await
        .expect_err("storage must reject pending totp recovery");
    assert!(matches!(direct_rec_err, StorageError::InvalidState(_)));

    // 同一恢复码依然有效（未被提前消费）
    let (st, _, _) = send_json(
        &env_pending.router,
        Method::POST,
        "/auth/recovery/begin",
        &[(ORIGIN.as_str(), TEST_ORIGIN)],
        &RecoveryBeginRequest {
            username: "admin".into(),
            recovery_code: SensitiveString::from(recovery_code_p),
        },
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery code must remain unconsumed after pending TOTP rejection"
    );

    // 3. 反代头 X-Forwarded-For 最右侧真实 IP 防伪造与直连 ConnectInfo<SocketAddr> 隔离
    let env_proxy = setup_test_env_with_trust_proxy(true).await;
    for i in 0..10u8 {
        let spoofed_xff = format!("10.0.0.{i}, 203.0.113.9");
        let (st, _, j) = send_json(
            &env_proxy.router,
            Method::POST,
            "/auth/install",
            &[
                (ORIGIN.as_str(), TEST_ORIGIN),
                ("x-forwarded-for", &spoofed_xff),
            ],
            &InstallRequest {
                install_code: SensitiveString::from("WRONG-CODE"),
                username: "admin".into(),
                display_name: "Admin".into(),
                vault_kdf_params: None,
                wrapped_vmk_passphrase: None,
            },
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "attempt {i} expected 403: {j}");
        assert_eq!(j["error"]["code"], ErrorCode::InvalidInstallCode.as_str());
    }

    // 第 11 次即使更换最左侧伪造 IP，因最右侧真实对端 IP 仍为 203.0.113.9 必须触发 429 限流
    let (st, _, j) = send_json(
        &env_proxy.router,
        Method::POST,
        "/auth/install",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            ("x-forwarded-for", "192.0.2.99, 203.0.113.9"),
        ],
        &InstallRequest {
            install_code: SensitiveString::from("WRONG-CODE"),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j["error"]["code"], ErrorCode::RateLimited.as_str());

    // 另一真实右侧 IP 不受 203.0.113.9 限流影响
    let (st, _, j) = send_json(
        &env_proxy.router,
        Method::POST,
        "/auth/install",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            ("x-forwarded-for", "10.0.0.1, 198.51.100.42"),
        ],
        &InstallRequest {
            install_code: SensitiveString::from("WRONG-CODE"),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::InvalidInstallCode.as_str());

    // x-vercel-forwarded-for 优先于 x-forwarded-for，且同样取最右侧段
    let (st, _, j) = send_json(
        &env_proxy.router,
        Method::POST,
        "/auth/install",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            ("x-forwarded-for", "203.0.113.9"),
            ("x-vercel-forwarded-for", "1.2.3.4, 198.51.100.77"),
        ],
        &InstallRequest {
            install_code: SensitiveString::from("WRONG-CODE"),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(j["error"]["code"], ErrorCode::InvalidInstallCode.as_str());

    // 4. trust_proxy = false 时必须完全忽略 X-Forwarded-For，改用 ConnectInfo<SocketAddr> 真实对端 IP
    let env_direct = setup_test_env_with_trust_proxy(false).await;
    let peer_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 50000);
    let peer_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 50001);
    for i in 0..10u8 {
        let spoofed = format!("10.2.0.{i}");
        let (st, _, _) = send_json_with_ip(
            &env_direct.router,
            Method::POST,
            "/auth/install",
            &[
                (ORIGIN.as_str(), TEST_ORIGIN),
                ("x-forwarded-for", &spoofed),
            ],
            &InstallRequest {
                install_code: SensitiveString::from("WRONG-CODE"),
                username: "admin".into(),
                display_name: "Admin".into(),
                vault_kdf_params: None,
                wrapped_vmk_passphrase: None,
            },
            Some(peer_a),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);
    }
    let (st, _, j) = send_json_with_ip(
        &env_direct.router,
        Method::POST,
        "/auth/install",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            ("x-forwarded-for", "8.8.8.8"),
        ],
        &InstallRequest {
            install_code: SensitiveString::from("WRONG-CODE"),
            username: "admin".into(),
            display_name: "Admin".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
            50099,
        )),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(j["error"]["code"], ErrorCode::RateLimited.as_str());

    // 不同真实对端 IP（peer_b）不受 peer_a 限流影响，且审计日志准确记录 peer_b IP
    let (st, _, j) = send_json_with_ip(
        &env_direct.router,
        Method::POST,
        "/auth/install",
        &[
            (ORIGIN.as_str(), TEST_ORIGIN),
            ("x-forwarded-for", "1.1.1.1"),
        ],
        &InstallRequest {
            install_code: SensitiveString::from(TEST_INSTALL_CODE),
            username: "admin".into(),
            display_name: "系统管理员".into(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        },
        Some(peer_b),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "peer_b install failed: {j}");
    let (logs, _) = env_direct
        .storage
        .query_audit_logs(&AuditLogFilter {
            action: Some("system.installed".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("query audit");
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].remote_ip.as_deref(), Some("198.51.100.20"));
}
