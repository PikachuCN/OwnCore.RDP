//! 服务端与客户端全套 HTTP JSON API 请求/响应 DTO 定义。
//!
//! 所有承载临时令牌、验证码、安装码、恢复码、TOTP 密钥或 CSRF 令牌的结构体均手写 `Debug`
//! 实现并输出 `[REDACTED]`，防止在日志或错误链路中意外打印敏感明文。

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::PROTOCOL_VERSION;
use crate::error::ErrorCode;
use crate::sensitive::SensitiveString;
use crate::vault::VaultItemType;

fn default_protocol_version() -> u32 {
    PROTOCOL_VERSION
}

fn default_totp_period_secs() -> u32 {
    30
}

fn default_totp_digits() -> u8 {
    6
}

fn redact_opt<T>(opt: &Option<T>) -> Option<&'static str> {
    opt.as_ref().map(|_| "[REDACTED]")
}

// ============================================================================
// 1. 安装、用户、邀请与审计
// ============================================================================

/// 服务端用户角色。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    /// 管理员（可邀请/停用用户、查看审计日志）。
    Admin,
    /// 普通隔离空间用户。
    #[default]
    User,
}

/// 首次初始化安装请求（`POST /auth/install`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallRequest {
    /// 服务端环境变量预设的一次性安装码。
    pub install_code: SensitiveString,
    /// 首个管理员用户名（3..=40 位）。
    pub username: String,
    /// 管理员显示名称。
    pub display_name: String,
    /// 可选：云端 E2EE 保险库主密钥 KDF 参数 JSON。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kdf_params: Option<serde_json::Value>,
    /// 可选：使用主口令封装后的 VMK 密文（Base64url）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_vmk_passphrase: Option<String>,
}

impl fmt::Debug for InstallRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallRequest")
            .field("install_code", &"[REDACTED]")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("vault_kdf_params", &self.vault_kdf_params)
            .field(
                "wrapped_vmk_passphrase",
                &redact_opt(&self.wrapped_vmk_passphrase),
            )
            .finish()
    }
}

/// 用户摘要信息（绝不含口令哈希或密钥明文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSummary {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub enabled: bool,
    /// 认证吊销纪元号：每次吊销凭据/停用/重置时递增，立即作废旧会话。
    pub auth_epoch: i64,
    /// WebAuthn 匿名用户句柄（Base64url）。
    pub handle: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default)]
    pub passkey_count: u32,
    pub created_at: i64,
}

/// 首次安装完成响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallResponse {
    pub user: UserSummary,
    pub csrf_token: SensitiveString,
    /// 首次生成的一次性高熵恢复码列表（仅展示一次）。
    #[serde(default)]
    pub recovery_codes: Vec<SensitiveString>,
}

impl fmt::Debug for InstallResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallResponse")
            .field("user", &self.user)
            .field("csrf_token", &"[REDACTED]")
            .field(
                "recovery_codes",
                &format!("[REDACTED; count={}]", self.recovery_codes.len()),
            )
            .finish()
    }
}

/// 管理员更新用户属性请求（角色、启停、显示名）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<UserRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// 邀请令牌用途：新用户注册或既有用户凭据重置。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitePurpose {
    #[default]
    Invite,
    Reset,
}

/// 管理员生成邀请链接或重置绑定链接请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRequest {
    /// 重置既有用户时传入用户 ID；新建邀请时留空。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
    /// 新建邀请用户时必填用户名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 新建邀请用户时的显示名称。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// 分配角色（默认普通用户）。
    #[serde(default)]
    pub role: UserRole,
    /// 邀请用途（新建邀请 / 重置绑定）。
    #[serde(default)]
    pub purpose: InvitePurpose,
    /// 可选有效期（秒，服务端按安全上限钳制，默认 900 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// 管理员生成邀请链接响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteResponse {
    pub user_id: Uuid,
    pub purpose: InvitePurpose,
    /// 一次性注册或重置链接（含 `#token` 片段，Drop 时自动清零且 `Debug` 强制脱敏）。
    pub enroll_url: SensitiveString,
    pub expires_at: i64,
}

impl fmt::Debug for InviteResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteResponse")
            .field("user_id", &self.user_id)
            .field("purpose", &self.purpose)
            .field("enroll_url", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 安全审计日志条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub created_at: i64,
}

/// 审计日志分页检索查询参数（`GET /admin/audit`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<Uuid>,
    /// 倒序游标：仅返回 `id < before_id` 的日志。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// 审计日志分页响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQueryResponse {
    pub entries: Vec<AuditLogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_before_id: Option<i64>,
}

// ============================================================================
// 2. 2FA 认证（WebAuthn Passkey / TOTP / 恢复码）
// ============================================================================

/// WebAuthn Passkey 注册场景模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebAuthnRegisterMode {
    Install,
    #[default]
    Invite,
    Recovery,
    Add,
}

/// Passkey 注册开始请求（`POST /auth/webauthn/register/start`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnRegisterStartRequest {
    pub mode: WebAuthnRegisterMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_code: Option<SensitiveString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_token: Option<SensitiveString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_token: Option<SensitiveString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl fmt::Debug for WebAuthnRegisterStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnRegisterStartRequest")
            .field("mode", &self.mode)
            .field("install_code", &redact_opt(&self.install_code))
            .field("invite_token", &redact_opt(&self.invite_token))
            .field("recovery_token", &redact_opt(&self.recovery_token))
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .finish()
    }
}

/// WebAuthn 注册或登录开始响应（携带数据库持久化无状态挑战 ID 与浏览器 WebAuthn 选项）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnStartResponse {
    /// 服务端持久化在 `webauthn_challenges` 表的挑战 ID。
    pub challenge_id: String,
    /// 传给浏览器 `navigator.credentials.create` / `get` 的选项 JSON。
    pub options: serde_json::Value,
    pub expires_at: i64,
}

/// Passkey 注册完成请求（`POST /auth/webauthn/register/finish`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnRegisterFinishRequest {
    pub challenge_id: String,
    /// 浏览器返回的 `PublicKeyCredential` JSON。
    pub credential: serde_json::Value,
    /// 用户给该通行密钥设置的设备标签（如 `"iPhone Face ID"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// 已绑定通行密钥摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySummary {
    pub id: String,
    pub label: String,
    pub backed_up: bool,
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
}

/// Passkey 注册完成响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnRegisterFinishResponse {
    pub user: UserSummary,
    pub passkey: PasskeySummary,
    pub csrf_token: SensitiveString,
    /// 首次绑定或恢复重绑后签发的新恢复码列表。
    #[serde(default)]
    pub recovery_codes: Vec<SensitiveString>,
}

impl fmt::Debug for WebAuthnRegisterFinishResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnRegisterFinishResponse")
            .field("user", &self.user)
            .field("passkey", &self.passkey)
            .field("csrf_token", &"[REDACTED]")
            .field(
                "recovery_codes",
                &format!("[REDACTED; count={}]", self.recovery_codes.len()),
            )
            .finish()
    }
}

/// Passkey 登录开始请求（`POST /auth/webauthn/login/start`）。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnLoginStartRequest {
    /// 可选用户名（留空则走可发现凭据 Discoverable Passkey 登录）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 若本次认证用于绑定二维码配对，附带目标 `pairing_id` 以生成审批证明。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_id: Option<String>,
    /// 与 `pairing_id` 配套的二维码令牌（仅校验哈希，Drop 时自动清零）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_token: Option<SensitiveString>,
}

impl fmt::Debug for WebAuthnLoginStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnLoginStartRequest")
            .field("username", &self.username)
            .field("pairing_id", &self.pairing_id)
            .field("qr_token", &redact_opt(&self.qr_token))
            .finish()
    }
}

/// Passkey 登录完成请求（`POST /auth/webauthn/login/finish`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnLoginFinishRequest {
    pub challenge_id: String,
    /// 浏览器返回的 `PublicKeyCredential` 断言 JSON。
    pub credential: serde_json::Value,
}

/// Passkey 登录完成响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnLoginFinishResponse {
    pub user: UserSummary,
    pub csrf_token: SensitiveString,
    /// 若本次登录绑定了当前配对二维码，返回审批证明过期时间戳。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_proof_expires_at: Option<i64>,
}

impl fmt::Debug for WebAuthnLoginFinishResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnLoginFinishResponse")
            .field("user", &self.user)
            .field("csrf_token", &"[REDACTED]")
            .field("approval_proof_expires_at", &self.approval_proof_expires_at)
            .finish()
    }
}

/// RFC 6238 TOTP 初始化配置响应（`POST /auth/totp/setup`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpSetupResponse {
    /// Base32 编码的 TOTP 共享密钥（仅在绑定界面展示一次，Drop 时自动清零）。
    pub secret_base32: SensitiveString,
    /// 标准 `otpauth://totp/...` 二维码 URI（Drop 时自动清零）。
    pub otpauth_uri: SensitiveString,
    pub issuer: String,
    pub account_name: String,
    #[serde(default = "default_totp_period_secs")]
    pub period_secs: u32,
    #[serde(default = "default_totp_digits")]
    pub digits: u8,
}

impl fmt::Debug for TotpSetupResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpSetupResponse")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account_name", &self.account_name)
            .field("period_secs", &self.period_secs)
            .field("digits", &self.digits)
            .finish()
    }
}

/// TOTP 绑定确认或 Web 登录验证请求（`POST /auth/totp/verify` / `POST /auth/totp/login`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpVerifyRequest {
    /// 6 位动态验证码。
    pub code: SensitiveString,
    /// 独立登录场景下可显式提供用户名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// 可选：顺带为当前二维码配对签发审批证明。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qr_token: Option<SensitiveString>,
}

impl fmt::Debug for TotpVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVerifyRequest")
            .field("code", &"[REDACTED]")
            .field("username", &self.username)
            .field("pairing_id", &self.pairing_id)
            .field("qr_token", &redact_opt(&self.qr_token))
            .finish()
    }
}

/// TOTP 绑定或验证响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpVerifyResponse {
    pub enabled: bool,
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf_token: Option<SensitiveString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_proof_expires_at: Option<i64>,
}

impl fmt::Debug for TotpVerifyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVerifyResponse")
            .field("enabled", &self.enabled)
            .field("verified", &self.verified)
            .field("csrf_token", &redact_opt(&self.csrf_token))
            .field("approval_proof_expires_at", &self.approval_proof_expires_at)
            .finish()
    }
}

/// 桌面端快速 TOTP 解锁短期会话请求（`POST /api/v1/sessions/totp-unlock`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpUnlockRequest {
    pub username: String,
    /// 6 位 RFC 6238 动态码（服务端校验并记录 `last_used_step` 防重放）。
    pub code: SensitiveString,
    /// 桌面设备标识。
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    /// 期望会话有效期（秒，服务端按安全策略钳制）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_ttl_secs: Option<u64>,
}

impl fmt::Debug for TotpUnlockRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpUnlockRequest")
            .field("username", &self.username)
            .field("code", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("requested_ttl_secs", &self.requested_ttl_secs)
            .finish()
    }
}

/// 桌面端 TOTP 快速解锁响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpUnlockResponse {
    /// 短期 Bearer 会话令牌（仅存内存，Drop 时自动清零，严禁写入访客模式磁盘）。
    pub session_token: SensitiveString,
    pub user: UserSummary,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kdf_params: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_vmk_passphrase: Option<String>,
}

impl fmt::Debug for TotpUnlockResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpUnlockResponse")
            .field("session_token", &"[REDACTED]")
            .field("user", &self.user)
            .field("expires_at", &self.expires_at)
            .field("vault_kdf_params", &self.vault_kdf_params)
            .field(
                "wrapped_vmk_passphrase",
                &redact_opt(&self.wrapped_vmk_passphrase),
            )
            .finish()
    }
}

/// 恢复码启动恢复请求（`POST /auth/recovery/begin`）。
///
/// 安全约束：此步骤仅校验恢复码有效性并签发短期 `recovery_token`，**绝不提前销毁恢复码**。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBeginRequest {
    pub username: String,
    pub recovery_code: SensitiveString,
}

impl fmt::Debug for RecoveryBeginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryBeginRequest")
            .field("username", &self.username)
            .field("recovery_code", &"[REDACTED]")
            .finish()
    }
}

/// 恢复码启动恢复响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBeginResponse {
    pub recovery_token: SensitiveString,
    pub username: String,
    pub expires_at: i64,
}

impl fmt::Debug for RecoveryBeginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryBeginResponse")
            .field("recovery_token", &"[REDACTED]")
            .field("username", &self.username)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 恢复流程完成请求（`POST /auth/recovery/finish`）。
///
/// 仅当新 Passkey 或新 TOTP 验证成功后，服务端才在同一事务中原子消费恢复码并递增 `auth_epoch`。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryFinishRequest {
    pub recovery_token: SensitiveString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_credential: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<SensitiveString>,
}

impl fmt::Debug for RecoveryFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryFinishRequest")
            .field("recovery_token", &"[REDACTED]")
            .field("challenge_id", &self.challenge_id)
            .field(
                "webauthn_credential",
                &self.webauthn_credential.as_ref().map(|_| "[PRESENT]"),
            )
            .field("passkey_label", &self.passkey_label)
            .field("totp_code", &redact_opt(&self.totp_code))
            .finish()
    }
}

/// 恢复流程完成响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryFinishResponse {
    pub user: UserSummary,
    pub csrf_token: SensitiveString,
    pub auth_epoch: i64,
    #[serde(default)]
    pub recovery_codes: Vec<SensitiveString>,
}

impl fmt::Debug for RecoveryFinishResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryFinishResponse")
            .field("user", &self.user)
            .field("csrf_token", &"[REDACTED]")
            .field("auth_epoch", &self.auth_epoch)
            .field(
                "recovery_codes",
                &format!("[REDACTED; count={}]", self.recovery_codes.len()),
            )
            .finish()
    }
}

// ============================================================================
// 3. 配对、手机审批与端到端信封票据
// ============================================================================

/// 手机到桌面端的 P-256 ECDH + HKDF-SHA256 + AES-256-GCM 一次性端到端信封。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneEnvelope {
    /// 信封协议版本（当前为 `1`，与 `owncore-crypto::PhoneEnvelope` 字节级对齐）。
    pub version: u8,
    /// 手机端临时生成的 P-256 未压缩公钥（65 字节 `0x04||X||Y` 的 Base64url）。
    pub public_key: String,
    /// 12 字节 AES-256-GCM 随机 Nonce（Base64url）。
    pub iv: String,
    /// AES-256-GCM 密文与 16 字节认证标签（Base64url）。
    pub ciphertext: String,
}

/// 配对会话生命周期状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingStatus {
    #[default]
    Pending,
    Paired,
    Expired,
    Closed,
    Revoked,
}

/// 配对会话工作模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairingSessionMode {
    /// 仅逐次审批连接（适用于公共机高敏模式）。
    ApprovalOnly,
    /// 允许批准桌面端快速会话并同步 E2EE 云库（默认）。
    #[default]
    FastSession,
}

/// 审批票据状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketStatus {
    #[default]
    Approved,
    Claimed,
    Expired,
    Cancelled,
}

/// 审批票据对应的桌面 RDP 会话执行状态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketSessionState {
    #[default]
    Pending,
    Connecting,
    Connected,
    Ended,
    Failed,
}

/// 桌面端发起配对会话请求（`POST /api/v1/pairings`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePairingRequest {
    /// 桌面端临时生成的 P-256 公钥（65B SEC1 未压缩格式，Base64url 无填充）。
    pub client_public_key: String,
    /// 可选桌面设备名称（展示在手机确认页面）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u32,
    #[serde(default)]
    pub requested_mode: PairingSessionMode,
}

/// 桌面端创建配对会话响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePairingResponse {
    pub pairing_id: String,
    /// 桌面端专属 Bearer 密钥（仅返回一次，用于心跳/领取/回报/关闭，Drop 时自动清零）。
    pub client_secret: SensitiveString,
    /// 二维码内嵌一次性绑定令牌（Drop 时自动清零）。
    pub qr_token: SensitiveString,
    /// 完整扫码链接（`https://<origin>/pair#<pairing_id>.<qr_token>.<pk_pc>`，Drop 时自动清零）。
    pub qr_url: SensitiveString,
    /// 6 位数字人眼核对验证码。
    pub verification_code: String,
    pub expires_at: i64,
}

impl fmt::Debug for CreatePairingResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreatePairingResponse")
            .field("pairing_id", &self.pairing_id)
            .field("client_secret", &"[REDACTED]")
            .field("qr_token", &"[REDACTED]")
            .field("qr_url", &"[REDACTED]")
            .field("verification_code", &self.verification_code)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 桌面端配对心跳与游标拉取请求（`POST /api/v1/pairings/{id}/heartbeat`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingHeartbeatRequest {
    /// 无限多会话票据分页游标（对应服务端 `pair_tickets.rowid`）。
    #[serde(default)]
    pub ticket_cursor: i64,
}

/// 配对会话下单个审批票据摘要。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairTicketSummary {
    pub ticket_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_cred_ref: Option<String>,
    pub host_name: String,
    pub username: String,
    pub status: TicketStatus,
    pub session_state: TicketSessionState,
    pub expires_at: i64,
    #[serde(default)]
    pub has_envelope: bool,
}

/// 配对会话实时状态快照（桌面端与手机端共用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingState {
    pub pairing_id: String,
    pub status: PairingStatus,
    pub verification_code: String,
    pub session_mode: PairingSessionMode,
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_approved_until: Option<i64>,
    #[serde(default)]
    pub has_vmk_handoff: bool,
    #[serde(default)]
    pub next_ticket_cursor: i64,
    #[serde(default)]
    pub tickets: Vec<PairTicketSummary>,
}

/// 桌面端心跳响应。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingHeartbeatResponse {
    pub state: PairingState,
    /// 手机批准桌面快速会话后签发的短期会话令牌（用于同步云端 E2EE Vault，Drop 时自动清零）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_session_token: Option<SensitiveString>,
    /// 手机端可选下发的一次性 E2EE VMK 交接信封（消费后服务端立即擦除）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmk_handoff_envelope: Option<PhoneEnvelope>,
    /// 配对成功后附带的基本用户摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<UserSummary>,
}

impl fmt::Debug for PairingHeartbeatResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingHeartbeatResponse")
            .field("state", &self.state)
            .field(
                "desktop_session_token",
                &redact_opt(&self.desktop_session_token),
            )
            .field("vmk_handoff_envelope", &self.vmk_handoff_envelope)
            .field("user", &self.user)
            .finish()
    }
}

/// 桌面端原子领取审批票据请求（`POST /api/v1/pairings/{id}/claim`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimTicketRequest {
    pub ticket_id: String,
}

/// 桌面端原子领取审批票据响应（领取瞬间服务端立即擦除持久化信封）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimTicketResponse {
    pub ticket_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_cred_ref: Option<String>,
    pub host_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 手机端用 `pk_pc` 封装的一次性端到端凭据信封。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<PhoneEnvelope>,
    pub expires_at: i64,
}

/// 桌面端向服务端回传已领取票据的 RDP 会话状态（`POST /api/v1/pairings/{id}/report`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportTicketRequest {
    pub ticket_id: String,
    pub session_state: TicketSessionState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

/// 手机扫码检查配对信息请求（`POST /pair/inspect`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneInspectRequest {
    pub pairing_id: String,
    pub qr_token: SensitiveString,
}

impl fmt::Debug for PhoneInspectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneInspectRequest")
            .field("pairing_id", &self.pairing_id)
            .field("qr_token", &"[REDACTED]")
            .finish()
    }
}

/// 手机扫码检查配对信息响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneInspectResponse {
    pub pairing_id: String,
    pub verification_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub client_public_key: String,
    pub requested_mode: PairingSessionMode,
    pub expires_at: i64,
}

/// 手机 2FA 验证后绑定配对会话请求（`POST /pair/bind`）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneBindRequest {
    pub pairing_id: String,
    pub qr_token: SensitiveString,
}

impl fmt::Debug for PhoneBindRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneBindRequest")
            .field("pairing_id", &self.pairing_id)
            .field("qr_token", &"[REDACTED]")
            .finish()
    }
}

/// 手机绑定配对会话成功响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneBindResponse {
    pub state: PairingState,
    pub client_public_key: String,
    pub vault_owner_handle: String,
    #[serde(default)]
    pub phone_vault_refs: Vec<PhoneVaultRef>,
}

/// 手机批准桌面端快速会话与可选 E2EE VMK 交接请求（`POST /pair/approve-session`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveSessionRequest {
    pub pairing_id: String,
    /// 批准桌面会话持续时长（秒）。
    pub ttl_seconds: u64,
    /// 可选：手机解锁本地或云端 VMK 后封装的一次性交接信封。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmk_handoff_envelope: Option<PhoneEnvelope>,
    /// 与 `vmk_handoff_envelope` 的 HKDF/AAD 绑定的交接票据 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_ticket_id: Option<String>,
}

/// 手机批准桌面快速会话响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveSessionResponse {
    pub pairing_id: String,
    pub session_approved_until: i64,
    pub vmk_handoff_queued: bool,
}

/// 手机批量审批中的单台主机票据与信封条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveBatchItem {
    /// 手机端生成并写入信封 AAD 的 24 字符随机票据 ID。
    pub ticket_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_cred_ref: Option<String>,
    pub host_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 针对 `client_public_key` 加密的端到端一次性凭据信封。
    pub envelope: PhoneEnvelope,
}

/// 手机批量审批高敏主机请求（`POST /pair/approve-batch`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveBatchRequest {
    pub pairing_id: String,
    pub items: Vec<ApproveBatchItem>,
}

/// 批量审批返回的已签发票据引用。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedTicketRef {
    pub ticket_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone_cred_ref: Option<String>,
    pub expires_at: i64,
}

/// 手机批量审批响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproveBatchResponse {
    pub batch_id: String,
    pub tickets: Vec<ApprovedTicketRef>,
}

// ============================================================================
// 4. 云端零知识 Vault 增量同步与手机 Vault 元数据索引
// ============================================================================

/// 云端零知识密文增量拉取查询（`GET /api/v1/vault/changes`）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultChangesQuery {
    /// 上次同步完成的服务端单调游标（首次拉取传 `0`）。
    #[serde(default)]
    pub since: i64,
    /// 单页拉取条数上限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// 服务端持久化存储的盲态密文条目（服务端无法解密，仅校验 `version` 乐观锁）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemCiphertext {
    pub id: Uuid,
    pub item_type: VaultItemType,
    /// 乐观锁版本号（从 `1` 开始单调递增）。
    pub version: i64,
    /// AES-256-GCM 密文与标签（Base64url），AAD 绑定 `owncore-vault-v1:{user_id}:{id}:{version}`。
    pub ciphertext_b64: String,
    /// 12 字节随机 Nonce（Base64url）。
    pub nonce_b64: String,
    /// 软删除墓碑标记（支持多端离线增量同步删除）。
    #[serde(default)]
    pub deleted: bool,
    pub updated_at: i64,
    /// 服务端分配的全局增量游标序号。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_seq: Option<i64>,
}

/// 云端零知识密文增量拉取响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultChangesResponse {
    pub items: Vec<VaultItemCiphertext>,
    pub next_since: i64,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_kdf_params: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_vmk_passphrase: Option<String>,
}

/// 客户端推送单条密文变更载荷。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPushItem {
    pub id: Uuid,
    pub item_type: VaultItemType,
    /// 客户端期望的服务端当前版本号（新建条目为 `0`，更新为上次已知版本）。
    pub expected_version: i64,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    #[serde(default)]
    pub deleted: bool,
}

/// 客户端批量推送密文变更请求（`POST /api/v1/vault/push`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPushRequest {
    pub items: Vec<VaultPushItem>,
}

/// 乐观锁版本冲突项（服务端返回当前最新密文供客户端解密后三方合并）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConflictItem {
    pub id: Uuid,
    pub expected_version: i64,
    pub server_item: VaultItemCiphertext,
}

/// 客户端批量推送密文变更响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultPushResponse {
    #[serde(default)]
    pub accepted: Vec<VaultItemCiphertext>,
    #[serde(default)]
    pub conflicts: Vec<VaultConflictItem>,
    pub latest_seq: i64,
}

/// 手机端本地 Vault 对应的云端非敏感索引元数据（对应 `phone_vault_refs` 表，密码永不入云）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneVaultRef {
    pub id: String,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub updated_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_user() -> UserSummary {
        UserSummary {
            id: Uuid::from_u128(1),
            username: "admin".to_string(),
            display_name: "系统管理员".to_string(),
            role: UserRole::Admin,
            enabled: true,
            auth_epoch: 1,
            handle: "handle_base64url".to_string(),
            totp_enabled: true,
            passkey_count: 2,
            created_at: 1_735_000_000,
        }
    }

    fn sample_envelope() -> PhoneEnvelope {
        PhoneEnvelope {
            version: 1,
            public_key: "B".repeat(87),
            iv: "A".repeat(16),
            ciphertext: "C".repeat(64),
        }
    }

    #[test]
    fn sensitive_api_dtos_redact_secrets_in_debug() {
        let install = InstallRequest {
            install_code: SensitiveString::from("INSTALL-SECRET-999"),
            username: "admin".to_string(),
            display_name: "管理员".to_string(),
            vault_kdf_params: None,
            wrapped_vmk_passphrase: Some("WRAPPED_VMK_BLOB".to_string()),
        };
        let dbg = format!("{install:?}");
        assert!(!dbg.contains("INSTALL-SECRET-999"));
        assert!(!dbg.contains("WRAPPED_VMK_BLOB"));

        let pairing = CreatePairingResponse {
            pairing_id: "pair_123456789012345678".to_string(),
            client_secret: SensitiveString::from("CLIENT_SECRET_XYZ"),
            qr_token: SensitiveString::from("QR_TOKEN_XYZ"),
            qr_url: SensitiveString::from("https://example.com/pair#pair_123.QR_TOKEN_XYZ"),
            verification_code: "482910".to_string(),
            expires_at: 1_735_000_120,
        };
        let p_dbg = format!("{pairing:?}");
        assert!(!p_dbg.contains("CLIENT_SECRET_XYZ"));
        assert!(!p_dbg.contains("QR_TOKEN_XYZ"));
        assert!(p_dbg.contains("482910"));

        let totp = TotpSetupResponse {
            secret_base32: SensitiveString::from("JBSWY3DPEHPK3PXP"),
            otpauth_uri: SensitiveString::from(
                "otpauth://totp/OwnCore:admin?secret=JBSWY3DPEHPK3PXP",
            ),
            issuer: "OwnCore.RDP".to_string(),
            account_name: "admin".to_string(),
            period_secs: 30,
            digits: 6,
        };
        let t_dbg = format!("{totp:?}");
        assert!(!t_dbg.contains("JBSWY3DPEHPK3PXP"));

        let rec = RecoveryBeginRequest {
            username: "admin".to_string(),
            recovery_code: SensitiveString::from("REC-CODE-SECRET"),
        };
        assert!(!format!("{rec:?}").contains("REC-CODE-SECRET"));
    }

    #[test]
    fn account_and_2fa_dtos_roundtrip() {
        let user = sample_user();
        let install_resp = InstallResponse {
            user: user.clone(),
            csrf_token: SensitiveString::from("csrf_tok"),
            recovery_codes: vec![
                SensitiveString::from("code1"),
                SensitiveString::from("code2"),
            ],
        };
        let json = serde_json::to_string(&install_resp).expect("ser InstallResponse");
        let back: InstallResponse = serde_json::from_str(&json).expect("de InstallResponse");
        assert_eq!(back, install_resp);

        let invite_req = InviteRequest {
            user_id: None,
            username: Some("alice".to_string()),
            display_name: Some("Alice".to_string()),
            role: UserRole::User,
            purpose: InvitePurpose::Invite,
            ttl_seconds: Some(900),
        };
        let inv_json = serde_json::to_string(&invite_req).expect("ser InviteRequest");
        assert_eq!(
            serde_json::from_str::<InviteRequest>(&inv_json).expect("de InviteRequest"),
            invite_req
        );

        let audit = AuditLogEntry {
            id: 42,
            action: "pair.claimed".to_string(),
            actor_user_id: Some(user.id),
            actor_username: Some(user.username.clone()),
            target_id: Some("ticket_1".to_string()),
            remote_ip: Some("203.0.113.10".to_string()),
            detail: None,
            created_at: 1_735_000_050,
        };
        let audit_json = serde_json::to_string(&audit).expect("ser AuditLogEntry");
        assert_eq!(
            serde_json::from_str::<AuditLogEntry>(&audit_json).expect("de AuditLogEntry"),
            audit
        );

        let webauthn_start = WebAuthnStartResponse {
            challenge_id: "chg_01".to_string(),
            options: serde_json::json!({"publicKey": {"challenge": "abc"}}),
            expires_at: 1_735_000_120,
        };
        let ws_json = serde_json::to_string(&webauthn_start).expect("ser WebAuthnStartResponse");
        assert_eq!(
            serde_json::from_str::<WebAuthnStartResponse>(&ws_json)
                .expect("de WebAuthnStartResponse"),
            webauthn_start
        );

        let unlock_resp = TotpUnlockResponse {
            session_token: SensitiveString::from("sess_tok"),
            user,
            expires_at: 1_735_003_600,
            vault_kdf_params: Some(serde_json::json!({"algorithm": "argon2id"})),
            wrapped_vmk_passphrase: Some("wrapped_vmk".to_string()),
        };
        let ul_json = serde_json::to_string(&unlock_resp).expect("ser TotpUnlockResponse");
        assert_eq!(
            serde_json::from_str::<TotpUnlockResponse>(&ul_json).expect("de TotpUnlockResponse"),
            unlock_resp
        );
    }

    #[test]
    fn pairing_and_vault_sync_dtos_roundtrip() {
        let env = sample_envelope();
        let batch_req = ApproveBatchRequest {
            pairing_id: "pair_01".to_string(),
            items: vec![ApproveBatchItem {
                ticket_id: "tkt_01".to_string(),
                host_id: Some(Uuid::from_u128(10)),
                phone_cred_ref: Some("phone-ref-1".to_string()),
                host_name: "核心库 01".to_string(),
                host: "10.0.2.15".to_string(),
                port: 3389,
                username: "Administrator".to_string(),
                domain: Some("CORP".to_string()),
                envelope: env.clone(),
            }],
        };
        let b_json = serde_json::to_string(&batch_req).expect("ser ApproveBatchRequest");
        assert_eq!(
            serde_json::from_str::<ApproveBatchRequest>(&b_json).expect("de ApproveBatchRequest"),
            batch_req
        );

        let hb_resp = PairingHeartbeatResponse {
            state: PairingState {
                pairing_id: "pair_01".to_string(),
                status: PairingStatus::Paired,
                verification_code: "123456".to_string(),
                session_mode: PairingSessionMode::FastSession,
                expires_at: 1_735_001_800,
                session_approved_until: Some(1_735_003_600),
                has_vmk_handoff: true,
                next_ticket_cursor: 12,
                tickets: vec![PairTicketSummary {
                    ticket_id: "tkt_01".to_string(),
                    batch_id: Some("batch_01".to_string()),
                    host_id: Some(Uuid::from_u128(10)),
                    phone_cred_ref: Some("phone-ref-1".to_string()),
                    host_name: "核心库 01".to_string(),
                    username: "Administrator".to_string(),
                    status: TicketStatus::Approved,
                    session_state: TicketSessionState::Pending,
                    expires_at: 1_735_000_060,
                    has_envelope: true,
                }],
            },
            desktop_session_token: Some(SensitiveString::from("desktop_tok")),
            vmk_handoff_envelope: Some(env),
            user: Some(sample_user()),
        };
        let hb_json = serde_json::to_string(&hb_resp).expect("ser PairingHeartbeatResponse");
        assert_eq!(
            serde_json::from_str::<PairingHeartbeatResponse>(&hb_json)
                .expect("de PairingHeartbeatResponse"),
            hb_resp
        );

        let item = VaultItemCiphertext {
            id: Uuid::from_u128(77),
            item_type: VaultItemType::Host,
            version: 3,
            ciphertext_b64: "cipher_data".to_string(),
            nonce_b64: "nonce_data_12345".to_string(),
            deleted: false,
            updated_at: 1_735_000_999,
            sync_seq: Some(105),
        };
        let push_resp = VaultPushResponse {
            accepted: vec![item.clone()],
            conflicts: vec![VaultConflictItem {
                id: Uuid::from_u128(78),
                expected_version: 1,
                server_item: item,
            }],
            latest_seq: 105,
        };
        let pr_json = serde_json::to_string(&push_resp).expect("ser VaultPushResponse");
        assert_eq!(
            serde_json::from_str::<VaultPushResponse>(&pr_json).expect("de VaultPushResponse"),
            push_resp
        );
    }
}
