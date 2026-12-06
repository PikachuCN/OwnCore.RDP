//! 统一错误码、结构化错误对象与 API 响应包装协议。

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::PROTOCOL_VERSION;

/// 全栈统一业务与协议错误码（严格使用 `snake_case` 序列化）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    // ---- 安装与认证会话 ----
    /// 服务尚未完成初始化安装。
    NotInstalled,
    /// 服务已完成初始化安装，拒绝重复安装。
    AlreadyInstalled,
    /// 初始化安装码校验失败。
    InvalidInstallCode,
    /// 缺少或无效的认证凭据。
    Unauthorized,
    /// 登录或配对会话已过期。
    SessionExpired,
    /// 会话已因 `auth_epoch` 变更或吊销失效。
    SessionRevoked,
    /// 非法来源请求（跨域或客户端 API 携带 Origin/Cookie）。
    OriginRejected,
    /// CSRF 令牌缺失或不匹配。
    CsrfMismatch,
    /// 用户名、口令或凭据校验失败。
    InvalidCredentials,

    // ---- 2FA（WebAuthn Passkey / TOTP / 恢复码 / 邀请）----
    /// WebAuthn 挑战不存在、已过期或已使用。
    WebAuthnChallengeInvalid,
    /// WebAuthn 签名、来源、计数器或备份标志校验失败。
    WebAuthnVerificationFailed,
    /// 指定通行密钥不存在。
    PasskeyNotFound,
    /// 禁止撤销账号的最后一个通行密钥。
    LastPasskeyForbidden,
    /// 当前账号未启用 TOTP。
    TotpNotEnabled,
    /// TOTP 动态验证码错误。
    TotpInvalidCode,
    /// 检测到 TOTP 同一 30 秒时间步重放。
    TotpReplayDetected,
    /// 账号或恢复码无效。
    RecoveryCodeInvalid,
    /// 恢复流程临时令牌已过期或无效。
    RecoverySessionExpired,
    /// 邀请链接或重置令牌无效或已过期。
    InviteInvalid,
    /// 需要针对当前操作重新验证手机身份。
    ApprovalProofRequired,

    // ---- 配对与票据 ----
    /// 配对会话不存在。
    PairingNotFound,
    /// 配对会话已过期。
    PairingExpired,
    /// 配对会话已关闭或已撤销。
    PairingEnded,
    /// 配对状态不允许当前操作。
    PairingInvalidState,
    /// 配对密钥、手机授权或二维码令牌无效。
    PairingAuthFailed,
    /// 审批票据不存在。
    TicketNotFound,
    /// 审批票据已过期。
    TicketExpired,
    /// 审批票据已被领取或消费。
    TicketAlreadyClaimed,
    /// 检测到审批票据标识重放。
    TicketReplayDetected,
    /// 票据当前状态不允许该操作。
    TicketInvalidState,
    /// 端到端加密信封格式、签名或有效期校验失败。
    EnvelopeInvalid,
    /// 批量审批项数超出单次允许上限。
    BatchLimitExceeded,

    // ---- 云端与本地保险库同步 ----
    /// 云端 Vault 条目乐观锁版本冲突，需拉取最新版本合并。
    VaultConflict,
    /// 保险库条目不存在。
    VaultItemNotFound,
    /// 保险库尚未解锁。
    VaultLocked,
    /// 公共机零落地访客模式严禁任何磁盘写入。
    VaultDiskWriteForbidden,
    /// 保险库密文或备份文件已损坏。
    VaultCorrupted,

    // ---- 限流与请求边界 ----
    /// 请求频率超出限流阈值。
    RateLimited,
    /// 请求体超过 512 KiB 安全上限。
    PayloadTooLarge,

    // ---- 权限与多用户管理 ----
    /// 当前账号无权执行该操作。
    Forbidden,
    /// 目标用户不存在。
    UserNotFound,
    /// 目标用户已被管理员停用。
    UserDisabled,
    /// 用户名已被占用。
    UserAlreadyExists,
    /// 禁止停用或降级最后一个活跃管理员。
    LastAdminForbidden,

    // ---- 校验与通用资源 ----
    /// 请求参数或字段格式校验失败。
    ValidationError,
    /// 分页游标无效。
    InvalidCursor,
    /// 目标资源或路由不存在。
    NotFound,
    /// 不支持的 HTTP 方法。
    MethodNotAllowed,
    /// 资源状态冲突。
    Conflict,

    // ---- 统一代理池 ----
    /// 代理配置不完整或格式错误。
    ProxyConfigInvalid,
    /// 无法建立代理连接或隧道握手失败。
    ProxyConnectFailed,
    /// 代理服务器或 SSH 跳板机认证失败。
    ProxyAuthFailed,
    /// 代理连接或目标探活超时。
    ProxyTimeout,

    // ---- 纯 Rust IronRDP 会话 ----
    /// RDP 会话配置参数无效。
    RdpConfigInvalid,
    /// RDP 传输或会话握手建立失败。
    RdpConnectFailed,
    /// RDP 远端凭据认证失败。
    RdpAuthFailed,
    /// RDP 服务器 TLS 证书指纹与钉扎记录不一致（可能存在中间人风险）。
    RdpCertMismatch,
    /// RDP 会话已断开。
    RdpDisconnected,
    /// RDP 协议交互异常。
    RdpProtocolError,

    // ---- 基础设施内部错误 ----
    /// 持久化存储层读写异常。
    StorageError,
    /// 未分类的内部错误。
    InternalError,
}

impl ErrorCode {
    /// 返回与该错误码对应的标准 HTTP 状态码。
    pub const fn http_status(self) -> u16 {
        match self {
            Self::ValidationError
            | Self::InvalidCursor
            | Self::TotpNotEnabled
            | Self::EnvelopeInvalid
            | Self::BatchLimitExceeded
            | Self::ProxyConfigInvalid
            | Self::RdpConfigInvalid => 400,

            Self::Unauthorized
            | Self::SessionExpired
            | Self::SessionRevoked
            | Self::InvalidCredentials
            | Self::TotpInvalidCode
            | Self::RdpAuthFailed => 401,

            Self::InvalidInstallCode
            | Self::OriginRejected
            | Self::CsrfMismatch
            | Self::WebAuthnChallengeInvalid
            | Self::WebAuthnVerificationFailed
            | Self::RecoveryCodeInvalid
            | Self::RecoverySessionExpired
            | Self::InviteInvalid
            | Self::ApprovalProofRequired
            | Self::PairingAuthFailed
            | Self::VaultDiskWriteForbidden
            | Self::Forbidden
            | Self::UserDisabled => 403,

            Self::PasskeyNotFound
            | Self::PairingNotFound
            | Self::TicketNotFound
            | Self::VaultItemNotFound
            | Self::UserNotFound
            | Self::NotFound => 404,

            Self::MethodNotAllowed => 405,

            Self::ProxyAuthFailed => 407,

            Self::NotInstalled
            | Self::AlreadyInstalled
            | Self::LastPasskeyForbidden
            | Self::TotpReplayDetected
            | Self::PairingExpired
            | Self::PairingEnded
            | Self::PairingInvalidState
            | Self::TicketExpired
            | Self::TicketAlreadyClaimed
            | Self::TicketReplayDetected
            | Self::TicketInvalidState
            | Self::VaultConflict
            | Self::UserAlreadyExists
            | Self::LastAdminForbidden
            | Self::Conflict
            | Self::RdpCertMismatch => 409,

            Self::PayloadTooLarge => 413,
            Self::VaultCorrupted => 422,
            Self::VaultLocked => 423,
            Self::RateLimited => 429,

            Self::StorageError | Self::InternalError => 500,

            Self::ProxyConnectFailed | Self::RdpConnectFailed | Self::RdpProtocolError => 502,

            Self::RdpDisconnected => 503,
            Self::ProxyTimeout => 504,
        }
    }

    /// 返回稳定的 `snake_case` 错误码标识字符串。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::AlreadyInstalled => "already_installed",
            Self::InvalidInstallCode => "invalid_install_code",
            Self::Unauthorized => "unauthorized",
            Self::SessionExpired => "session_expired",
            Self::SessionRevoked => "session_revoked",
            Self::OriginRejected => "origin_rejected",
            Self::CsrfMismatch => "csrf_mismatch",
            Self::InvalidCredentials => "invalid_credentials",
            Self::WebAuthnChallengeInvalid => "web_authn_challenge_invalid",
            Self::WebAuthnVerificationFailed => "web_authn_verification_failed",
            Self::PasskeyNotFound => "passkey_not_found",
            Self::LastPasskeyForbidden => "last_passkey_forbidden",
            Self::TotpNotEnabled => "totp_not_enabled",
            Self::TotpInvalidCode => "totp_invalid_code",
            Self::TotpReplayDetected => "totp_replay_detected",
            Self::RecoveryCodeInvalid => "recovery_code_invalid",
            Self::RecoverySessionExpired => "recovery_session_expired",
            Self::InviteInvalid => "invite_invalid",
            Self::ApprovalProofRequired => "approval_proof_required",
            Self::PairingNotFound => "pairing_not_found",
            Self::PairingExpired => "pairing_expired",
            Self::PairingEnded => "pairing_ended",
            Self::PairingInvalidState => "pairing_invalid_state",
            Self::PairingAuthFailed => "pairing_auth_failed",
            Self::TicketNotFound => "ticket_not_found",
            Self::TicketExpired => "ticket_expired",
            Self::TicketAlreadyClaimed => "ticket_already_claimed",
            Self::TicketReplayDetected => "ticket_replay_detected",
            Self::TicketInvalidState => "ticket_invalid_state",
            Self::EnvelopeInvalid => "envelope_invalid",
            Self::BatchLimitExceeded => "batch_limit_exceeded",
            Self::VaultConflict => "vault_conflict",
            Self::VaultItemNotFound => "vault_item_not_found",
            Self::VaultLocked => "vault_locked",
            Self::VaultDiskWriteForbidden => "vault_disk_write_forbidden",
            Self::VaultCorrupted => "vault_corrupted",
            Self::RateLimited => "rate_limited",
            Self::PayloadTooLarge => "payload_too_large",
            Self::Forbidden => "forbidden",
            Self::UserNotFound => "user_not_found",
            Self::UserDisabled => "user_disabled",
            Self::UserAlreadyExists => "user_already_exists",
            Self::LastAdminForbidden => "last_admin_forbidden",
            Self::ValidationError => "validation_error",
            Self::InvalidCursor => "invalid_cursor",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::Conflict => "conflict",
            Self::ProxyConfigInvalid => "proxy_config_invalid",
            Self::ProxyConnectFailed => "proxy_connect_failed",
            Self::ProxyAuthFailed => "proxy_auth_failed",
            Self::ProxyTimeout => "proxy_timeout",
            Self::RdpConfigInvalid => "rdp_config_invalid",
            Self::RdpConnectFailed => "rdp_connect_failed",
            Self::RdpAuthFailed => "rdp_auth_failed",
            Self::RdpCertMismatch => "rdp_cert_mismatch",
            Self::RdpDisconnected => "rdp_disconnected",
            Self::RdpProtocolError => "rdp_protocol_error",
            Self::StorageError => "storage_error",
            Self::InternalError => "internal_error",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 统一结构化接口错误对象（严禁拼入明文口令、令牌或私钥）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("[{code}] {message}")]
pub struct ApiError {
    /// 机器可读错误码。
    pub code: ErrorCode,
    /// 面向用户或调用方的中文错误说明（不含敏感信息）。
    pub message: String,
    /// 可选：出错的具体字段名（主要用于表单校验）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// 可选：触发限流或重连退避时的建议重试秒数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_secs: Option<u64>,
    /// 可选：附加非敏感结构化上下文（装箱避免全工作区启用 `preserve_order` 时触发大错误体）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Box<serde_json::Value>>,
}

impl ApiError {
    /// 构建标准业务错误对象。
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            field: None,
            retry_after_secs: None,
            details: None,
        }
    }

    /// 构建字段校验错误对象。
    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ValidationError,
            message: message.into(),
            field: Some(field.into()),
            retry_after_secs: None,
            details: None,
        }
    }

    /// 构建限流错误对象。
    pub fn rate_limited(message: impl Into<String>, retry_after_secs: u64) -> Self {
        Self {
            code: ErrorCode::RateLimited,
            message: message.into(),
            field: None,
            retry_after_secs: Some(retry_after_secs),
            details: None,
        }
    }

    /// 附加关联字段名。
    pub fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    /// 附加建议重试等待秒数。
    pub fn with_retry_after(mut self, retry_after_secs: u64) -> Self {
        self.retry_after_secs = Some(retry_after_secs);
        self
    }

    /// 附加结构化非敏感详情。
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    /// 返回推荐的 HTTP 状态码。
    pub const fn http_status(&self) -> u16 {
        self.code.http_status()
    }
}

/// 统一 API JSON 响应信封，兼容成功载荷与结构化错误返回。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiEnvelope<T> {
    /// 协议版本号（默认 [`PROTOCOL_VERSION`]）。
    pub version: u32,
    /// 请求追踪 ID（对应服务端审计与日志追踪）。
    pub request_id: String,
    /// 请求是否成功。
    pub ok: bool,
    /// 成功时的业务载荷。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    /// 失败时的结构化错误。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl<T> ApiEnvelope<T> {
    /// 构造成功响应信封。
    pub fn ok(request_id: impl Into<String>, data: T) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    /// 构造失败响应信封。
    pub fn fail(request_id: impl Into<String>, error: ApiError) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            request_id: request_id.into(),
            ok: false,
            data: None,
            error: Some(error),
        }
    }

    /// 将响应信封解包为标准 `Result<T, ApiError>`。
    pub fn into_result(self) -> Result<T, ApiError> {
        if self.ok {
            self.data.ok_or_else(|| {
                ApiError::new(ErrorCode::InternalError, "服务端成功响应缺少业务数据")
            })
        } else {
            Err(self.error.unwrap_or_else(|| {
                ApiError::new(ErrorCode::InternalError, "服务端失败响应缺少错误详情")
            }))
        }
    }
}

impl ApiEnvelope<()> {
    /// 构造无业务载荷类型的通用错误响应信封。
    pub fn err(request_id: impl Into<String>, error: ApiError) -> Self {
        Self::fail(request_id, error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_serde_and_as_str_match() {
        let codes = [
            ErrorCode::NotInstalled,
            ErrorCode::WebAuthnChallengeInvalid,
            ErrorCode::TotpReplayDetected,
            ErrorCode::TicketAlreadyClaimed,
            ErrorCode::VaultConflict,
            ErrorCode::RateLimited,
            ErrorCode::LastAdminForbidden,
            ErrorCode::ProxyTimeout,
            ErrorCode::RdpCertMismatch,
            ErrorCode::InternalError,
        ];
        for code in codes {
            let encoded = serde_json::to_string(&code).expect("serialize error code");
            assert_eq!(encoded, format!("\"{}\"", code.as_str()));
            let decoded: ErrorCode =
                serde_json::from_str(&encoded).expect("deserialize error code");
            assert_eq!(decoded, code);
            assert!(code.http_status() >= 400);
        }
    }

    #[test]
    fn api_envelope_roundtrip_success_and_error() {
        let ok_env = ApiEnvelope::ok("req-100", vec!["alpha".to_string(), "beta".to_string()]);
        let ok_json = serde_json::to_string(&ok_env).expect("serialize ok envelope");
        let ok_back: ApiEnvelope<Vec<String>> =
            serde_json::from_str(&ok_json).expect("deserialize ok envelope");
        assert_eq!(ok_back, ok_env);
        assert_eq!(
            ok_back.into_result().expect("unwrap ok"),
            vec!["alpha".to_string(), "beta".to_string()]
        );

        let err = ApiError::rate_limited("请求过于频繁", 30)
            .with_field("code")
            .with_details(serde_json::json!({"limit": 20}));
        assert_eq!(err.http_status(), 429);
        assert!(std::mem::size_of::<ApiError>() <= 96);
        let err_env = ApiEnvelope::err("req-101", err.clone());
        let err_json = serde_json::to_string(&err_env).expect("serialize err envelope");
        let err_back: ApiEnvelope<()> =
            serde_json::from_str(&err_json).expect("deserialize err envelope");
        assert_eq!(err_back, err_env);
        assert_eq!(err_back.into_result().unwrap_err(), err);
    }
}
