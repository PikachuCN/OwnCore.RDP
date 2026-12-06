//! 服务端持久化抽象契约（`StorageBackend` 异步 Trait）与领域存储记录定义。
//!
//! 本模块不绑定具体数据库驱动，供 `LibSqlStorage` 实现并供上层 `owncore-server-core`
//! 与 `owncore-server-cli` 统一调用。

use std::fmt;
use std::path::Path;

use async_trait::async_trait;
use owncore_protocol::{
    ErrorCode, InvitePurpose, PairingSessionMode, PairingStatus, TicketSessionState, TicketStatus,
    UserRole, VaultItemType,
};
use thiserror::Error;

/// 存储层统一错误类型（绝不携带口令、密钥或密文原文）。
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("数据库配置无效: {0}")]
    InvalidConfig(String),
    #[error("系统已完成初始化安装")]
    AlreadyInstalled,
    #[error("资源不存在: {0}")]
    NotFound(String),
    #[error("资源已存在或发生唯一性冲突: {0}")]
    Conflict(String),
    #[error("目标业务状态不允许当前操作: {0}")]
    InvalidState(String),
    #[error("认证纪元已变更或凭据已撤销")]
    EpochRevoked,
    #[error("禁止停用或降级最后一个活跃管理员")]
    LastAdminForbidden,
    #[error("禁止移除账号最后一把有效认证凭据")]
    LastCredentialForbidden,
    #[error("检测到 TOTP 同一时间步重放")]
    TotpReplay,
    #[error("审批票据标识已存在（重放）")]
    TicketReplay,
    #[error("审批票据已过期")]
    TicketExpired,
    #[error("审批票据已被领取")]
    TicketAlreadyClaimed,
    #[error("恢复码无效或已被消费")]
    RecoveryCodeInvalid,
    #[error("当前后端不支持此操作: {0}")]
    Unsupported(String),
    #[error("数据库执行异常: {0}")]
    Backend(String),
}

impl StorageError {
    /// 映射为统一协议错误码（用于服务端响应脱敏转换）。
    pub const fn to_error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidConfig(_) => ErrorCode::ValidationError,
            Self::AlreadyInstalled => ErrorCode::AlreadyInstalled,
            Self::NotFound(_) => ErrorCode::NotFound,
            Self::Conflict(_) => ErrorCode::Conflict,
            Self::InvalidState(_) => ErrorCode::Conflict,
            Self::EpochRevoked => ErrorCode::SessionRevoked,
            Self::LastAdminForbidden => ErrorCode::LastAdminForbidden,
            Self::LastCredentialForbidden => ErrorCode::LastPasskeyForbidden,
            Self::TotpReplay => ErrorCode::TotpReplayDetected,
            Self::TicketReplay => ErrorCode::TicketReplayDetected,
            Self::TicketExpired => ErrorCode::TicketExpired,
            Self::TicketAlreadyClaimed => ErrorCode::TicketAlreadyClaimed,
            Self::RecoveryCodeInvalid => ErrorCode::RecoveryCodeInvalid,
            Self::Unsupported(_) => ErrorCode::ValidationError,
            Self::Backend(_) => ErrorCode::StorageError,
        }
    }
}

/// 存储层统一结果别名。
pub type StorageResult<T> = Result<T, StorageError>;

/// 过期数据与审计清理统计结果。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CleanupStats {
    pub expired_challenges: u64,
    pub expired_recovery_sessions: u64,
    pub expired_enrollment_tokens: u64,
    pub expired_web_sessions: u64,
    pub expired_desktop_sessions: u64,
    pub expired_pairings: u64,
    pub expired_tickets: u64,
    pub expired_rate_limits: u64,
    pub pruned_audit_logs: u64,
}

/// 持久化用户记录。
#[derive(Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub enabled: bool,
    pub auth_epoch: i64,
    pub handle: String,
    pub vault_kdf_params_json: Option<String>,
    pub wrapped_vmk_passphrase: Option<String>,
    pub totp_enabled: bool,
    pub passkey_count: u32,
    pub created_at: i64,
}

impl fmt::Debug for UserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field("enabled", &self.enabled)
            .field("auth_epoch", &self.auth_epoch)
            .field("totp_enabled", &self.totp_enabled)
            .field("passkey_count", &self.passkey_count)
            .field(
                "wrapped_vmk_passphrase",
                &self.wrapped_vmk_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// 创建用户时的输入记录。
#[derive(Clone)]
pub struct NewUserRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub role: UserRole,
    pub handle: String,
    pub vault_kdf_params_json: Option<String>,
    pub wrapped_vmk_passphrase: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for NewUserRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewUserRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("role", &self.role)
            .field(
                "wrapped_vmk_passphrase",
                &self.wrapped_vmk_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// 通行密钥持久化记录。
#[derive(Clone)]
pub struct PasskeyRecord {
    pub id: String,
    pub user_id: String,
    pub passkey_json: String,
    pub label: String,
    pub counter: i64,
    pub backed_up: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("label", &self.label)
            .field("counter", &self.counter)
            .field("backed_up", &self.backed_up)
            .field("passkey_json", &"[REDACTED]")
            .finish()
    }
}

/// TOTP 密钥持久化记录（静态密文存储，含防重放时间步游标）。
#[derive(Clone)]
pub struct TotpRecord {
    pub user_id: String,
    pub secret_cipher: String,
    pub enabled: bool,
    pub created_at: i64,
    pub last_used_step: Option<i64>,
}

impl fmt::Debug for TotpRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpRecord")
            .field("user_id", &self.user_id)
            .field("enabled", &self.enabled)
            .field("last_used_step", &self.last_used_step)
            .field("secret_cipher", &"[REDACTED]")
            .finish()
    }
}

/// 邀请或重置绑定令牌记录。
#[derive(Clone, Debug)]
pub struct EnrollmentTokenRecord {
    pub hash: String,
    pub user_id: String,
    pub purpose: InvitePurpose,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
    pub created_at: i64,
}

/// 恢复会话记录（不提前消耗恢复码，仅在最终重绑验证通过后原子消耗）。
#[derive(Clone, Debug)]
pub struct RecoverySessionRecord {
    pub token_hash: String,
    pub user_id: String,
    pub username: String,
    pub recovery_code_hash: String,
    pub auth_epoch: i64,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
    pub created_at: i64,
}

/// 无状态 WebAuthn 挑战记录（持久化于数据库，适配 Vercel Serverless）。
#[derive(Clone)]
pub struct WebAuthnChallengeRecord {
    pub id: String,
    pub user_id: Option<String>,
    pub kind: String,
    pub state_json: String,
    pub context_json: String,
    pub context_hash: String,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for WebAuthnChallengeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnChallengeRecord")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("kind", &self.kind)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Passkey 注册完成的事务模式。
#[derive(Clone, Debug)]
pub enum PasskeyRegModeInput {
    Install {
        new_user: NewUserRecord,
    },
    Invite {
        user_id: String,
        expected_epoch: i64,
        enrollment_token_hash: String,
        reset_existing: bool,
    },
    Recovery {
        user_id: String,
        expected_epoch: i64,
        recovery_session_token_hash: String,
        recovery_code_hash: String,
    },
    Add {
        user_id: String,
        expected_epoch: i64,
    },
}

/// 原子完成 Passkey 注册的事务输入。
#[derive(Clone)]
pub struct CompletePasskeyRegInput {
    pub mode: PasskeyRegModeInput,
    pub passkey_id: String,
    pub passkey_json: String,
    pub label: String,
    pub counter: i64,
    pub backed_up: bool,
    pub replacement_recovery_hashes: Vec<String>,
    pub now: i64,
}

/// 原子完成 Passkey 注册的事务输出。
#[derive(Clone, Debug)]
pub struct CompletePasskeyRegOutput {
    pub user: UserRecord,
    pub passkey: PasskeyRecord,
    pub issued_recovery_codes: bool,
}

/// Web 浏览器会话记录。
#[derive(Clone)]
pub struct WebSessionRecord {
    pub id_hash: String,
    pub user_id: String,
    pub purpose: String,
    pub auth_epoch: i64,
    pub csrf_token: String,
    pub approval_proof_hash: Option<String>,
    pub approval_proof_exp: Option<i64>,
    pub created_at: i64,
    pub last_seen_at: i64,
    pub auth_at: i64,
}

impl fmt::Debug for WebSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSessionRecord")
            .field("user_id", &self.user_id)
            .field("purpose", &self.purpose)
            .field("auth_epoch", &self.auth_epoch)
            .field("csrf_token", &"[REDACTED]")
            .finish()
    }
}

/// 带所属用户摘要的 Web 会话查询结果。
#[derive(Clone, Debug)]
pub struct WebSessionWithUser {
    pub session: WebSessionRecord,
    pub user: UserRecord,
}

/// 桌面端短期 Bearer 会话记录。
#[derive(Clone)]
pub struct DesktopSessionRecord {
    pub token_hash: String,
    pub user_id: String,
    pub auth_epoch: i64,
    pub device_id: String,
    pub device_name: Option<String>,
    pub pairing_id: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub last_seen_at: i64,
}

impl fmt::Debug for DesktopSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopSessionRecord")
            .field("user_id", &self.user_id)
            .field("auth_epoch", &self.auth_epoch)
            .field("device_id", &self.device_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 带所属用户信息的桌面端会话查询结果。
#[derive(Clone, Debug)]
pub struct DesktopSessionWithUser {
    pub session: DesktopSessionRecord,
    pub user: UserRecord,
}

/// 配对会话持久化记录。
#[derive(Clone)]
pub struct PairingRecord {
    pub id: String,
    pub client_hash: String,
    pub qr_hash: String,
    pub phone_hash: Option<String>,
    pub user_id: Option<String>,
    pub auth_epoch: i64,
    pub verification_code: String,
    pub client_public_key: String,
    pub device_name: Option<String>,
    pub session_mode: PairingSessionMode,
    pub status: PairingStatus,
    pub ttl_seconds: i64,
    pub scan_expires_at: i64,
    pub expires_at: i64,
    pub last_seen_at: i64,
    pub session_approved_until: Option<i64>,
    pub pending_desktop_token_cipher: Option<String>,
    pub vmk_handoff_envelope_json: Option<String>,
    pub vmk_handoff_ticket_id: Option<String>,
    pub created_at: i64,
}

impl fmt::Debug for PairingRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingRecord")
            .field("id", &self.id)
            .field("status", &self.status)
            .field("user_id", &self.user_id)
            .field("verification_code", &self.verification_code)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 审批票据持久化记录。
#[derive(Clone)]
pub struct PairTicketRecord {
    pub rowid: i64,
    pub id: String,
    pub pairing_id: String,
    pub batch_id: Option<String>,
    pub host_id: Option<String>,
    pub phone_cred_ref: Option<String>,
    pub host_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub status: TicketStatus,
    pub session_state: TicketSessionState,
    pub error_code: Option<String>,
    pub envelope_json: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for PairTicketRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairTicketRecord")
            .field("id", &self.id)
            .field("pairing_id", &self.pairing_id)
            .field("status", &self.status)
            .field("session_state", &self.session_state)
            .field("has_envelope", &self.envelope_json.is_some())
            .finish()
    }
}

/// 批量签发票据的输入记录。
#[derive(Clone)]
pub struct NewPairTicketRecord {
    pub id: String,
    pub pairing_id: String,
    pub batch_id: Option<String>,
    pub host_id: Option<String>,
    pub phone_cred_ref: Option<String>,
    pub host_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub envelope_json: String,
    pub expires_at: i64,
    pub created_at: i64,
}

/// 桌面端心跳原子更新与一次性载荷弹出结果。
#[derive(Clone, Debug)]
pub struct PairingHeartbeatOutput {
    pub pairing: PairingRecord,
    pub effective_status: PairingStatus,
    pub popped_desktop_token_cipher: Option<String>,
    pub popped_vmk_handoff_envelope_json: Option<String>,
    pub popped_vmk_handoff_ticket_id: Option<String>,
    pub user: Option<UserRecord>,
    pub tickets: Vec<PairTicketRecord>,
    pub next_ticket_cursor: i64,
}

/// 原子领取票据结果（数据库中 `envelope_json` 在返回前已被瞬间擦除）。
#[derive(Clone, Debug)]
pub struct ClaimedTicketOutput {
    pub ticket: PairTicketRecord,
    pub envelope_json: Option<String>,
}

/// 云端零知识密文条目持久化记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultItemRecord {
    pub id: String,
    pub user_id: String,
    pub item_type: VaultItemType,
    pub version: i64,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    pub deleted: bool,
    pub updated_at: i64,
    pub sync_seq: i64,
}

/// 客户端推送密文变更输入。
#[derive(Clone, Debug)]
pub struct VaultPushInputItem {
    pub id: String,
    pub item_type: VaultItemType,
    pub expected_version: i64,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    pub deleted: bool,
}

/// 单条乐观锁冲突记录。
#[derive(Clone, Debug)]
pub struct VaultConflictRecord {
    pub id: String,
    pub expected_version: i64,
    pub server_item: VaultItemRecord,
}

/// 批量推送结果（含已接收项、冲突项与最新同步序号）。
#[derive(Clone, Debug)]
pub struct VaultPushOutcome {
    pub accepted: Vec<VaultItemRecord>,
    pub conflicts: Vec<VaultConflictRecord>,
    pub latest_seq: i64,
}

/// 手机端本地 Vault 非敏感元数据索引记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhoneVaultRefRecord {
    pub id: String,
    pub user_id: String,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub domain: Option<String>,
    pub updated_at: i64,
}

/// 限流判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub current_count: u32,
    pub retry_after_secs: u64,
}

/// 写入审计日志的输入记录。
#[derive(Clone, Debug)]
pub struct NewAuditLogRecord {
    pub action: String,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    pub target_id: Option<String>,
    pub remote_ip: Option<String>,
    pub detail: Option<String>,
    pub created_at: i64,
}

/// 持久化审计日志条目。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditLogRecord {
    pub id: i64,
    pub action: String,
    pub actor_user_id: Option<String>,
    pub actor_username: Option<String>,
    pub target_id: Option<String>,
    pub remote_ip: Option<String>,
    pub detail: Option<String>,
    pub created_at: i64,
}

/// 审计日志分页检索条件。
#[derive(Clone, Debug, Default)]
pub struct AuditLogFilter {
    pub action: Option<String>,
    pub actor_user_id: Option<String>,
    pub before_id: Option<i64>,
    pub since_ts: Option<i64>,
    pub until_ts: Option<i64>,
    pub limit: u32,
}

/// 跨持久化后端（Turso libSQL / 本地 SQLite）的统一异步 Trait。
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// 执行健康探针，确认底层数据库可用。
    async fn health_check(&self) -> StorageResult<()>;

    /// 运行全部未应用的编号 SQL 迁移并返回本次新应用的迁移数量。
    async fn run_migrations(&self) -> StorageResult<u32>;

    /// 清理所有过期挑战、会话、配对、票据、限流窗口以及超期审计日志。
    async fn cleanup_expired(
        &self,
        now: i64,
        audit_retention_secs: i64,
    ) -> StorageResult<CleanupStats>;

    /// 将本地 SQLite 数据库安全快照备份至目标路径（远程 Turso 模式返回 `Unsupported`）。
    async fn backup_to_file(&self, dest_path: &Path) -> StorageResult<()>;

    // ---- 安装与用户管理 ----

    async fn is_installed(&self) -> StorageResult<bool>;

    async fn install_initial_admin(
        &self,
        user: &NewUserRecord,
        recovery_code_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn get_user_by_id(&self, user_id: &str) -> StorageResult<Option<UserRecord>>;

    async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>>;

    async fn list_users(&self) -> StorageResult<Vec<UserRecord>>;

    async fn create_invited_user(
        &self,
        user: &NewUserRecord,
        token_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn create_enrollment_token(
        &self,
        user_id: &str,
        token_hash: &str,
        purpose: InvitePurpose,
        expires_at: i64,
        reset_credentials: bool,
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn get_valid_enrollment_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> StorageResult<Option<EnrollmentTokenRecord>>;

    async fn update_user_admin(
        &self,
        user_id: &str,
        display_name: Option<&str>,
        role: Option<UserRole>,
        enabled: Option<bool>,
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn revoke_user_sessions(&self, user_id: &str, now: i64) -> StorageResult<i64>;

    async fn reset_admin_recovery_codes(
        &self,
        username: &str,
        new_recovery_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord>;

    // ---- 通行密钥与无状态 WebAuthn 挑战 ----

    async fn list_passkeys_for_user(&self, user_id: &str) -> StorageResult<Vec<PasskeyRecord>>;

    async fn list_all_enabled_passkeys(&self, limit: u32) -> StorageResult<Vec<PasskeyRecord>>;

    async fn get_passkey_by_id(&self, passkey_id: &str) -> StorageResult<Option<PasskeyRecord>>;

    async fn insert_webauthn_challenge(
        &self,
        record: &WebAuthnChallengeRecord,
    ) -> StorageResult<()>;

    async fn consume_webauthn_challenge(
        &self,
        challenge_id: &str,
        kind: &str,
        now: i64,
    ) -> StorageResult<Option<WebAuthnChallengeRecord>>;

    async fn complete_passkey_registration(
        &self,
        input: &CompletePasskeyRegInput,
    ) -> StorageResult<CompletePasskeyRegOutput>;

    async fn update_passkey_after_auth(
        &self,
        passkey_id: &str,
        passkey_json: &str,
        counter: i64,
        backed_up: bool,
        expected_epoch: i64,
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn revoke_passkey(&self, user_id: &str, passkey_id: &str, now: i64)
    -> StorageResult<i64>;

    // ---- TOTP 防重放 ----

    async fn upsert_pending_totp(
        &self,
        user_id: &str,
        secret_cipher: &str,
        now: i64,
    ) -> StorageResult<()>;

    async fn get_totp(&self, user_id: &str) -> StorageResult<Option<TotpRecord>>;

    async fn enable_and_consume_totp_step(&self, user_id: &str, step: i64) -> StorageResult<()>;

    async fn consume_totp_step(&self, user_id: &str, step: i64) -> StorageResult<()>;

    async fn disable_totp(&self, user_id: &str, now: i64) -> StorageResult<i64>;

    // ---- 恢复码延迟原子消费 ----

    async fn begin_recovery_session(
        &self,
        username: &str,
        recovery_code_hash: &str,
        session_token_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> StorageResult<RecoverySessionRecord>;

    async fn get_valid_recovery_session(
        &self,
        session_token_hash: &str,
        now: i64,
    ) -> StorageResult<Option<RecoverySessionRecord>>;

    async fn complete_recovery_with_totp(
        &self,
        session_token_hash: &str,
        totp_step: i64,
        new_recovery_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord>;

    async fn regenerate_recovery_codes(
        &self,
        user_id: &str,
        new_hashes: &[String],
        now: i64,
    ) -> StorageResult<()>;

    // ---- 无状态 Web 与桌面端会话 ----

    async fn create_web_session(
        &self,
        session: &WebSessionRecord,
        previous_session_hash: Option<&str>,
    ) -> StorageResult<()>;

    async fn get_web_session(&self, id_hash: &str) -> StorageResult<Option<WebSessionWithUser>>;

    async fn touch_web_session(&self, id_hash: &str, now: i64) -> StorageResult<()>;

    async fn refresh_web_session_auth_at(&self, id_hash: &str, now: i64) -> StorageResult<()>;

    async fn set_web_session_approval_proof(
        &self,
        id_hash: &str,
        proof_hash: &str,
        proof_exp: i64,
        auth_at: i64,
    ) -> StorageResult<()>;

    async fn delete_web_session(&self, id_hash: &str, now: i64) -> StorageResult<Option<String>>;

    async fn create_desktop_session(&self, session: &DesktopSessionRecord) -> StorageResult<()>;

    async fn get_desktop_session(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<DesktopSessionWithUser>>;

    async fn touch_desktop_session(&self, token_hash: &str, now: i64) -> StorageResult<()>;

    // ---- 配对与一次性端到端信封票据 ----

    async fn create_pairing(&self, pairing: &PairingRecord) -> StorageResult<()>;

    async fn get_pairing(&self, pairing_id: &str) -> StorageResult<Option<PairingRecord>>;

    async fn bind_pairing(
        &self,
        pairing_id: &str,
        user_id: &str,
        auth_epoch: i64,
        phone_session_hash: &str,
        new_expires_at: i64,
        now: i64,
    ) -> StorageResult<PairingRecord>;

    async fn heartbeat_pairing(
        &self,
        pairing_id: &str,
        ticket_cursor: i64,
        page_limit: u32,
        now: i64,
    ) -> StorageResult<PairingHeartbeatOutput>;

    #[allow(clippy::too_many_arguments)]
    async fn approve_pairing_session(
        &self,
        pairing_id: &str,
        user_id: &str,
        auth_epoch: i64,
        approved_until: i64,
        desktop_session: &DesktopSessionRecord,
        pending_token_cipher: &str,
        vmk_envelope_json: Option<&str>,
        handoff_ticket_id: Option<&str>,
        now: i64,
    ) -> StorageResult<()>;

    async fn approve_pairing_batch(
        &self,
        pairing_id: &str,
        tickets: &[NewPairTicketRecord],
        now: i64,
    ) -> StorageResult<()>;

    async fn claim_ticket(
        &self,
        pairing_id: &str,
        ticket_id: &str,
        now: i64,
    ) -> StorageResult<ClaimedTicketOutput>;

    async fn report_ticket_state(
        &self,
        pairing_id: &str,
        ticket_id: &str,
        session_state: TicketSessionState,
        error_code: Option<&str>,
    ) -> StorageResult<()>;

    async fn close_pairing(&self, pairing_id: &str, now: i64) -> StorageResult<()>;

    async fn list_active_pairings_for_user(
        &self,
        user_id: &str,
        now: i64,
    ) -> StorageResult<Vec<PairingRecord>>;

    async fn list_tickets_for_pairing(
        &self,
        pairing_id: &str,
        cursor: i64,
        limit: u32,
        now: i64,
    ) -> StorageResult<(Vec<PairTicketRecord>, i64)>;

    // ---- 云端零知识密文同步与手机 Vault 索引 ----

    async fn get_vault_changes(
        &self,
        user_id: &str,
        since: i64,
        limit: u32,
    ) -> StorageResult<(Vec<VaultItemRecord>, i64, bool)>;

    async fn push_vault_items(
        &self,
        user_id: &str,
        items: &[VaultPushInputItem],
        now: i64,
    ) -> StorageResult<VaultPushOutcome>;

    async fn list_phone_vault_refs(&self, user_id: &str)
    -> StorageResult<Vec<PhoneVaultRefRecord>>;

    async fn upsert_phone_vault_ref(
        &self,
        record: &PhoneVaultRefRecord,
    ) -> StorageResult<PhoneVaultRefRecord>;

    async fn delete_phone_vault_ref(&self, user_id: &str, ref_id: &str) -> StorageResult<bool>;

    // ---- 限流与审计 ----

    async fn check_rate_limit(
        &self,
        scope: &str,
        client_key: &str,
        max_requests: u32,
        window_secs: i64,
        now: i64,
    ) -> StorageResult<RateLimitDecision>;

    async fn insert_audit_log(&self, entry: &NewAuditLogRecord) -> StorageResult<i64>;

    async fn query_audit_logs(
        &self,
        filter: &AuditLogFilter,
    ) -> StorageResult<(Vec<AuditLogRecord>, Option<i64>)>;
}
