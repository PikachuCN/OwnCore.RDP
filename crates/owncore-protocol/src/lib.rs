//! OwnCore.RDP 全栈共享协议契约、领域模型、校验与隐私脱敏工具库。
//!
//! 本 Crate 为纯契约层：零密码学实现、零磁盘/网络 I/O、零数据库与 UI 依赖，
//! 供服务端（`owncore-server-core`、`owncore-storage`、`owncore-server-cli`、`server-vercel`）
//! 与桌面端（`owncore-proxy`、`owncore-rdp`、`owncore-vault`、`owncore-desktop`）共同依赖。

pub mod api;
pub mod error;
pub mod proxy;
pub mod rdp;
pub mod sensitive;
pub mod validation;
pub mod vault;

/// 协议版本号常量。
pub const PROTOCOL_VERSION: u32 = 1;

/// 默认 RDP 服务端口号。
pub const DEFAULT_RDP_PORT: u16 = 3389;

pub use api::*;
pub use error::*;
pub use proxy::*;
pub use rdp::*;
pub use sensitive::*;
pub use validation::*;
pub use vault::*;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::{Serialize, de::DeserializeOwned};
    use uuid::Uuid;

    use super::*;

    fn assert_json_roundtrip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let encoded = serde_json::to_string(value).expect("serialize dto to json");
        let decoded: T = serde_json::from_str(&encoded).expect("deserialize dto from json");
        assert_eq!(&decoded, value);
    }

    #[test]
    fn protocol_constants_and_defaults_are_stable() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(DEFAULT_RDP_PORT, 3389);
        assert_eq!(SecurityTier::default(), SecurityTier::FastSession);
        assert_eq!(ProxyBinding::default(), ProxyBinding::Inherit);
        assert_eq!(VaultRuntimeMode::default(), VaultRuntimeMode::CloudSession);
        assert_eq!(
            BroadcastCoordinateMode::default(),
            BroadcastCoordinateMode::Ratio
        );
        assert_eq!(WorkspaceLayoutMode::default(), WorkspaceLayoutMode::Tabs);
        assert_eq!(WindowArrangeMode::default(), WindowArrangeMode::Grid);
        assert_eq!(RdpScaleMode::default(), RdpScaleMode::FitAspect);
        assert_eq!(
            ArrangeOptions::default(),
            ArrangeOptions::new(WindowArrangeMode::Grid)
        );
    }

    #[test]
    fn all_error_codes_match_as_str_and_http_status_bounds() {
        let all = [
            ErrorCode::NotInstalled,
            ErrorCode::AlreadyInstalled,
            ErrorCode::InvalidInstallCode,
            ErrorCode::Unauthorized,
            ErrorCode::SessionExpired,
            ErrorCode::SessionRevoked,
            ErrorCode::OriginRejected,
            ErrorCode::CsrfMismatch,
            ErrorCode::InvalidCredentials,
            ErrorCode::WebAuthnChallengeInvalid,
            ErrorCode::WebAuthnVerificationFailed,
            ErrorCode::PasskeyNotFound,
            ErrorCode::LastPasskeyForbidden,
            ErrorCode::TotpNotEnabled,
            ErrorCode::TotpInvalidCode,
            ErrorCode::TotpReplayDetected,
            ErrorCode::RecoveryCodeInvalid,
            ErrorCode::RecoverySessionExpired,
            ErrorCode::InviteInvalid,
            ErrorCode::ApprovalProofRequired,
            ErrorCode::PairingNotFound,
            ErrorCode::PairingExpired,
            ErrorCode::PairingEnded,
            ErrorCode::PairingInvalidState,
            ErrorCode::PairingAuthFailed,
            ErrorCode::TicketNotFound,
            ErrorCode::TicketExpired,
            ErrorCode::TicketAlreadyClaimed,
            ErrorCode::TicketReplayDetected,
            ErrorCode::TicketInvalidState,
            ErrorCode::EnvelopeInvalid,
            ErrorCode::BatchLimitExceeded,
            ErrorCode::VaultConflict,
            ErrorCode::VaultItemNotFound,
            ErrorCode::VaultLocked,
            ErrorCode::VaultDiskWriteForbidden,
            ErrorCode::VaultCorrupted,
            ErrorCode::RateLimited,
            ErrorCode::PayloadTooLarge,
            ErrorCode::Forbidden,
            ErrorCode::UserNotFound,
            ErrorCode::UserDisabled,
            ErrorCode::UserAlreadyExists,
            ErrorCode::LastAdminForbidden,
            ErrorCode::ValidationError,
            ErrorCode::InvalidCursor,
            ErrorCode::NotFound,
            ErrorCode::MethodNotAllowed,
            ErrorCode::Conflict,
            ErrorCode::ProxyConfigInvalid,
            ErrorCode::ProxyConnectFailed,
            ErrorCode::ProxyAuthFailed,
            ErrorCode::ProxyTimeout,
            ErrorCode::RdpConfigInvalid,
            ErrorCode::RdpConnectFailed,
            ErrorCode::RdpAuthFailed,
            ErrorCode::RdpCertMismatch,
            ErrorCode::RdpDisconnected,
            ErrorCode::RdpProtocolError,
            ErrorCode::StorageError,
            ErrorCode::InternalError,
        ];

        for code in all {
            assert_json_roundtrip(&code);
            let encoded = serde_json::to_string(&code).expect("serialize error code");
            assert_eq!(encoded, format!("\"{}\"", code.as_str()));
            assert_eq!(code.to_string(), code.as_str());
            assert!((400..=599).contains(&code.http_status()));
        }
    }

    #[test]
    fn full_api_dto_suite_serde_roundtrip() {
        let uid = Uuid::from_u128(1001);
        let user = UserSummary {
            id: uid,
            username: "ops_admin".to_string(),
            display_name: "运维管理员".to_string(),
            role: UserRole::Admin,
            enabled: true,
            auth_epoch: 2,
            handle: "user_handle_b64".to_string(),
            totp_enabled: true,
            passkey_count: 1,
            created_at: 1_735_000_000,
        };
        let env = PhoneEnvelope {
            version: 1,
            public_key: "A".repeat(87),
            iv: "B".repeat(16),
            ciphertext: "C".repeat(80),
        };

        // 安装与账号
        assert_json_roundtrip(&InstallRequest {
            install_code: SensitiveString::from("code-123"),
            username: "ops_admin".to_string(),
            display_name: "运维管理员".to_string(),
            vault_kdf_params: Some(serde_json::json!({"algorithm": "pbkdf2-sha256"})),
            wrapped_vmk_passphrase: Some("wrapped".to_string()),
        });
        assert_json_roundtrip(&InstallResponse {
            user: user.clone(),
            csrf_token: SensitiveString::from("csrf"),
            recovery_codes: vec![SensitiveString::from("r1")],
        });
        assert_json_roundtrip(&UpdateUserRequest {
            display_name: Some("新名称".to_string()),
            role: Some(UserRole::User),
            enabled: Some(false),
        });
        assert_json_roundtrip(&InviteRequest {
            user_id: Some(uid),
            username: None,
            display_name: None,
            role: UserRole::User,
            purpose: InvitePurpose::Reset,
            ttl_seconds: Some(600),
        });
        assert_json_roundtrip(&InviteResponse {
            user_id: uid,
            purpose: InvitePurpose::Reset,
            enroll_url: SensitiveString::from("https://example.com/enroll#tok"),
            expires_at: 1_735_000_900,
        });
        assert_json_roundtrip(&AuditQuery {
            action: Some("pair.claimed".to_string()),
            actor_user_id: Some(uid),
            before_id: Some(500),
            since_ts: Some(1_734_000_000),
            until_ts: Some(1_735_000_000),
            limit: Some(50),
        });
        assert_json_roundtrip(&AuditQueryResponse {
            entries: vec![AuditLogEntry {
                id: 499,
                action: "pair.claimed".to_string(),
                actor_user_id: Some(uid),
                actor_username: Some("ops_admin".to_string()),
                target_id: Some("ticket_9".to_string()),
                remote_ip: Some("198.51.100.7".to_string()),
                detail: Some("ok".to_string()),
                created_at: 1_735_000_001,
            }],
            next_before_id: Some(499),
        });

        // 2FA 认证
        assert_json_roundtrip(&WebAuthnRegisterStartRequest {
            mode: WebAuthnRegisterMode::Add,
            install_code: None,
            invite_token: None,
            recovery_token: None,
            username: Some("ops_admin".to_string()),
            display_name: None,
        });
        assert_json_roundtrip(&WebAuthnStartResponse {
            challenge_id: "ch_01".to_string(),
            options: serde_json::json!({"rp": {"id": "example.com"}}),
            expires_at: 1_735_000_120,
        });
        assert_json_roundtrip(&WebAuthnRegisterFinishRequest {
            challenge_id: "ch_01".to_string(),
            credential: serde_json::json!({"id": "cred_1"}),
            label: Some("主力手机".to_string()),
        });
        assert_json_roundtrip(&WebAuthnRegisterFinishResponse {
            user: user.clone(),
            passkey: PasskeySummary {
                id: "cred_1".to_string(),
                label: "主力手机".to_string(),
                backed_up: true,
                created_at: 1_735_000_000,
                last_used_at: Some(1_735_000_050),
            },
            csrf_token: SensitiveString::from("csrf"),
            recovery_codes: vec![SensitiveString::from("rc1")],
        });
        assert_json_roundtrip(&WebAuthnLoginStartRequest {
            username: Some("ops_admin".to_string()),
            pairing_id: Some("pair_1".to_string()),
            qr_token: Some(SensitiveString::from("qr_1")),
        });
        assert_json_roundtrip(&WebAuthnLoginFinishRequest {
            challenge_id: "ch_02".to_string(),
            credential: serde_json::json!({"rawId": "cred_1"}),
        });
        assert_json_roundtrip(&WebAuthnLoginFinishResponse {
            user: user.clone(),
            csrf_token: SensitiveString::from("csrf2"),
            approval_proof_expires_at: Some(1_735_000_120),
        });
        assert_json_roundtrip(&TotpSetupResponse {
            secret_base32: SensitiveString::from("JBSWY3DPEHPK3PXP"),
            otpauth_uri: SensitiveString::from(
                "otpauth://totp/OwnCore:ops_admin?secret=JBSWY3DPEHPK3PXP",
            ),
            issuer: "OwnCore.RDP".to_string(),
            account_name: "ops_admin".to_string(),
            period_secs: 30,
            digits: 6,
        });
        assert_json_roundtrip(&TotpVerifyRequest {
            code: SensitiveString::from("123456"),
            username: Some("ops_admin".to_string()),
            pairing_id: Some("pair_1".to_string()),
            qr_token: Some(SensitiveString::from("qr_1")),
        });
        assert_json_roundtrip(&TotpVerifyResponse {
            enabled: true,
            verified: true,
            csrf_token: Some(SensitiveString::from("csrf3")),
            approval_proof_expires_at: Some(1_735_000_120),
        });
        assert_json_roundtrip(&TotpUnlockRequest {
            username: "ops_admin".to_string(),
            code: SensitiveString::from("654321"),
            device_id: "dev_win_01".to_string(),
            device_name: Some("办公台式机".to_string()),
            requested_ttl_secs: Some(3600),
        });
        assert_json_roundtrip(&TotpUnlockResponse {
            session_token: SensitiveString::from("tok_sess"),
            user: user.clone(),
            expires_at: 1_735_003_600,
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        });
        assert_json_roundtrip(&RecoveryBeginRequest {
            username: "ops_admin".to_string(),
            recovery_code: SensitiveString::from("rec_1"),
        });
        assert_json_roundtrip(&RecoveryBeginResponse {
            recovery_token: SensitiveString::from("rtok_1"),
            username: "ops_admin".to_string(),
            expires_at: 1_735_000_300,
        });
        assert_json_roundtrip(&RecoveryFinishRequest {
            recovery_token: SensitiveString::from("rtok_1"),
            challenge_id: Some("ch_03".to_string()),
            webauthn_credential: Some(serde_json::json!({"id": "new_cred"})),
            passkey_label: Some("备用手机".to_string()),
            totp_code: None,
        });
        assert_json_roundtrip(&RecoveryFinishResponse {
            user: user.clone(),
            csrf_token: SensitiveString::from("csrf4"),
            auth_epoch: 3,
            recovery_codes: vec![SensitiveString::from("new_rc1")],
        });

        // 配对与审批
        assert_json_roundtrip(&CreatePairingRequest {
            client_public_key: "B".repeat(87),
            device_name: Some("ThinkPad X1".to_string()),
            protocol_version: PROTOCOL_VERSION,
            requested_mode: PairingSessionMode::FastSession,
        });
        assert_json_roundtrip(&CreatePairingResponse {
            pairing_id: "pair_01".to_string(),
            client_secret: SensitiveString::from("csec_01"),
            qr_token: SensitiveString::from("qrtok_01"),
            qr_url: SensitiveString::from("https://example.com/pair#pair_01.qrtok_01"),
            verification_code: "908172".to_string(),
            expires_at: 1_735_000_120,
        });
        assert_json_roundtrip(&PairingHeartbeatRequest { ticket_cursor: 15 });
        assert_json_roundtrip(&ClaimTicketRequest {
            ticket_id: "tkt_01".to_string(),
        });
        assert_json_roundtrip(&ClaimTicketResponse {
            ticket_id: "tkt_01".to_string(),
            host_id: Some(Uuid::from_u128(5)),
            phone_cred_ref: Some("ref_5".to_string()),
            host_name: "核心数据库".to_string(),
            host: "10.0.5.8".to_string(),
            port: 3389,
            username: "Administrator".to_string(),
            domain: None,
            envelope: Some(env.clone()),
            expires_at: 1_735_000_060,
        });
        assert_json_roundtrip(&ReportTicketRequest {
            ticket_id: "tkt_01".to_string(),
            session_state: TicketSessionState::Connected,
            error_code: None,
        });
        assert_json_roundtrip(&PhoneInspectRequest {
            pairing_id: "pair_01".to_string(),
            qr_token: SensitiveString::from("qrtok_01"),
        });
        assert_json_roundtrip(&PhoneInspectResponse {
            pairing_id: "pair_01".to_string(),
            verification_code: "908172".to_string(),
            device_name: Some("ThinkPad X1".to_string()),
            client_public_key: "B".repeat(87),
            requested_mode: PairingSessionMode::FastSession,
            expires_at: 1_735_000_120,
        });
        assert_json_roundtrip(&PhoneBindRequest {
            pairing_id: "pair_01".to_string(),
            qr_token: SensitiveString::from("qrtok_01"),
        });
        assert_json_roundtrip(&PhoneBindResponse {
            state: PairingState {
                pairing_id: "pair_01".to_string(),
                status: PairingStatus::Paired,
                verification_code: "908172".to_string(),
                session_mode: PairingSessionMode::FastSession,
                expires_at: 1_735_001_800,
                session_approved_until: None,
                has_vmk_handoff: false,
                next_ticket_cursor: 0,
                tickets: Vec::new(),
            },
            client_public_key: "B".repeat(87),
            vault_owner_handle: "user_handle_b64".to_string(),
            phone_vault_refs: vec![PhoneVaultRef {
                id: "ref_5".to_string(),
                display_name: "核心数据库".to_string(),
                host: "10.0.5.8".to_string(),
                port: 3389,
                username: "Administrator".to_string(),
                domain: Some("CORP".to_string()),
                updated_at: 1_735_000_000,
            }],
        });
        assert_json_roundtrip(&ApproveSessionRequest {
            pairing_id: "pair_01".to_string(),
            ttl_seconds: 3600,
            vmk_handoff_envelope: Some(env),
            handoff_ticket_id: Some("handoff_tkt_01".to_string()),
        });
        assert_json_roundtrip(&ApproveSessionResponse {
            pairing_id: "pair_01".to_string(),
            session_approved_until: 1_735_003_600,
            vmk_handoff_queued: true,
        });
        assert_json_roundtrip(&ApproveBatchResponse {
            batch_id: "batch_01".to_string(),
            tickets: vec![ApprovedTicketRef {
                ticket_id: "tkt_01".to_string(),
                host_id: Some(Uuid::from_u128(5)),
                phone_cred_ref: Some("ref_5".to_string()),
                expires_at: 1_735_000_060,
            }],
        });

        // 云端零知识同步
        assert_json_roundtrip(&VaultChangesQuery {
            since: 100,
            limit: Some(200),
        });
        assert_json_roundtrip(&VaultChangesResponse {
            items: vec![VaultItemCiphertext {
                id: Uuid::from_u128(9),
                item_type: VaultItemType::Settings,
                version: 1,
                ciphertext_b64: "ct".to_string(),
                nonce_b64: "nc".to_string(),
                deleted: false,
                updated_at: 1_735_000_000,
                sync_seq: Some(101),
            }],
            next_since: 101,
            has_more: false,
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        });
        assert_json_roundtrip(&VaultPushRequest {
            items: vec![VaultPushItem {
                id: Uuid::from_u128(9),
                item_type: VaultItemType::Host,
                expected_version: 0,
                ciphertext_b64: "ct2".to_string(),
                nonce_b64: "nc2".to_string(),
                deleted: false,
            }],
        });

        // HostEntry 与向后兼容字段别名
        let legacy_json = serde_json::json!({
            "id": Uuid::from_u128(50),
            "name": "兼容测试机",
            "host": "WIN-SRV01",
            "port": 3389,
            "username": "ops",
            "mark_index": 2,
            "proxy_override": { "mode": "inherit_group" },
            "custom_fields": BTreeMap::<String, String>::new()
        });
        let parsed_host: HostEntry =
            serde_json::from_value(legacy_json).expect("deserialize host with legacy aliases");
        assert_eq!(parsed_host.mark, Some(HostMark::Sky));
        assert_eq!(parsed_host.proxy_override, ProxyBinding::Inherit);
    }
}
