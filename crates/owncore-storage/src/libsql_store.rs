//! 基于 `libsql`（Turso 远程 Hrana HTTPS 与本地 SQLite WAL / 内存模式）的 `StorageBackend` 实现。

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use libsql::{Builder, Connection, Database, Row, Transaction, TransactionBehavior, Value, params};
use owncore_protocol::{
    InvitePurpose, PairingSessionMode, PairingStatus, TicketSessionState, TicketStatus, UserRole,
    VaultItemType,
};
use tokio::sync::Mutex;

use crate::trait_def::{
    AuditLogFilter, AuditLogRecord, ClaimedTicketOutput, CleanupStats, CompletePasskeyRegInput,
    CompletePasskeyRegOutput, DesktopSessionRecord, DesktopSessionWithUser, EnrollmentTokenRecord,
    NewAuditLogRecord, NewPairTicketRecord, NewUserRecord, PairTicketRecord,
    PairingHeartbeatOutput, PairingRecord, PasskeyRecord, PasskeyRegModeInput, PhoneVaultRefRecord,
    RateLimitDecision, RecoverySessionRecord, StorageBackend, StorageError, StorageResult,
    TotpRecord, UserRecord, VaultConflictRecord, VaultItemRecord, VaultPushInputItem,
    VaultPushOutcome, WebAuthnChallengeRecord, WebSessionRecord, WebSessionWithUser,
};

const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "001_identity.sql",
        include_str!("../migrations/001_identity.sql"),
    ),
    (
        2,
        "002_pairings.sql",
        include_str!("../migrations/002_pairings.sql"),
    ),
    (
        3,
        "003_vault.sql",
        include_str!("../migrations/003_vault.sql"),
    ),
    (
        4,
        "004_audit_ratelimit.sql",
        include_str!("../migrations/004_audit_ratelimit.sql"),
    ),
];

/// 配对桌面端心跳离线宽限秒数（与 OneRDP 对齐：超过 90 秒无心跳视为过期）。
const PAIRING_HEARTBEAT_TIMEOUT_SECS: i64 = 90;

/// Web 会话空闲超时秒数（15 分钟）。
const WEB_SESSION_IDLE_TIMEOUT_SECS: i64 = 900;

/// Web 会话绝对生命周期上限秒数（8 小时）。
const WEB_SESSION_MAX_AGE_SECS: i64 = 28_800;

enum StorageMode {
    Memory {
        /// `:memory:` 必须复用同一连接，否则每次 `connect()` 会创建空内存库。
        conn: Arc<Mutex<Connection>>,
    },
    LocalFile {
        db: Arc<Database>,
        write_lock: Arc<Mutex<()>>,
        path: PathBuf,
    },
    RemoteTurso {
        db: Arc<Database>,
    },
}

/// 基于 `libsql` 的生产持久化后端，同时支持 Turso 远程模式、本地 SQLite WAL 与内存测试模式。
#[derive(Clone)]
pub struct LibSqlStorage {
    mode: Arc<StorageMode>,
    sanitized_endpoint: String,
}

impl fmt::Debug for LibSqlStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibSqlStorage")
            .field("endpoint", &self.sanitized_endpoint)
            .finish()
    }
}

impl LibSqlStorage {
    /// 打开纯内存 SQLite 数据库（主要用于单元与集成测试）。
    pub async fn connect_memory() -> StorageResult<Self> {
        let db = Builder::new_local(":memory:")
            .build()
            .await
            .map_err(map_db_err)?;
        let conn = db.connect().map_err(map_db_err)?;
        configure_local_connection(&conn, false).await?;
        Ok(Self {
            mode: Arc::new(StorageMode::Memory {
                conn: Arc::new(Mutex::new(conn)),
            }),
            sanitized_endpoint: ":memory:".to_string(),
        })
    }

    /// 打开本地 SQLite 文件数据库（自动创建父目录并开启 WAL 与外键约束）。
    pub async fn connect_local(path: impl AsRef<Path>) -> StorageResult<Self> {
        let raw_path = path.as_ref();
        let path_str = raw_path.to_string_lossy();
        let stripped = path_str
            .strip_prefix("file://")
            .or_else(|| path_str.strip_prefix("file:"))
            .unwrap_or(&path_str)
            .trim();
        if stripped.is_empty() {
            return Err(StorageError::InvalidConfig("本地数据库路径不能为空".into()));
        }
        if stripped == ":memory:" {
            return Self::connect_memory().await;
        }

        let resolved = PathBuf::from(stripped);
        if let Some(parent) = resolved.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StorageError::Backend(format!("创建数据库父目录失败: {e}")))?;
        }

        let db = Builder::new_local(&resolved)
            .build()
            .await
            .map_err(map_db_err)?;
        let conn = db.connect().map_err(map_db_err)?;
        configure_local_connection(&conn, true).await?;

        Ok(Self {
            mode: Arc::new(StorageMode::LocalFile {
                db: Arc::new(db),
                write_lock: Arc::new(Mutex::new(())),
                path: resolved.clone(),
            }),
            sanitized_endpoint: format!("file:{}", resolved.display()),
        })
    }

    /// 连接远程 Turso (`libsql://` 或 `https://`) 数据库（适用于 Vercel Serverless 无状态部署）。
    pub async fn connect_remote(
        url: impl Into<String>,
        auth_token: impl Into<String>,
    ) -> StorageResult<Self> {
        let url = url.into().trim().to_string();
        let auth_token = auth_token.into().trim().to_string();
        if url.is_empty() {
            return Err(StorageError::InvalidConfig("远程数据库地址不能为空".into()));
        }
        if !(url.starts_with("libsql://")
            || url.starts_with("https://")
            || url.starts_with("http://"))
        {
            return Err(StorageError::InvalidConfig(
                "远程数据库地址必须使用 libsql://、https:// 或 http:// 协议".into(),
            ));
        }
        if auth_token.is_empty() {
            return Err(StorageError::InvalidConfig(
                "远程 Turso 数据库必须配置 TURSO_AUTH_TOKEN".into(),
            ));
        }

        let sanitized = sanitize_endpoint(&url);
        let db = Builder::new_remote(url, auth_token)
            .build()
            .await
            .map_err(map_db_err)?;
        Ok(Self {
            mode: Arc::new(StorageMode::RemoteTurso { db: Arc::new(db) }),
            sanitized_endpoint: sanitized,
        })
    }

    /// 按连接字符串自动分派远程 Turso、内存模式或本地 SQLite 文件模式。
    pub async fn connect(
        database_url: impl AsRef<str>,
        auth_token: Option<&str>,
    ) -> StorageResult<Self> {
        let url = database_url.as_ref().trim();
        if url.is_empty() {
            return Err(StorageError::InvalidConfig("数据库连接地址不能为空".into()));
        }
        if url == ":memory:" || url == "file::memory:" {
            return Self::connect_memory().await;
        }
        if url.starts_with("libsql://") || url.starts_with("https://") || url.starts_with("http://")
        {
            let token = auth_token.unwrap_or_default();
            return Self::connect_remote(url, token).await;
        }
        Self::connect_local(url).await
    }

    /// 从环境变量连接数据库：优先 `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN`，
    /// 否则回退到 `OWNCORE_DATABASE_URL` 或默认 `file:./data/owncore.db`。
    pub async fn connect_from_env() -> StorageResult<Self> {
        let turso_url = std::env::var("TURSO_DATABASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(url) = turso_url {
            let token = std::env::var("TURSO_AUTH_TOKEN").unwrap_or_default();
            return Self::connect_remote(url, token).await;
        }
        let local_url = std::env::var("OWNCORE_DATABASE_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file:./data/owncore.db".to_string());
        Self::connect(local_url, None).await
    }

    /// 返回脱敏后的连接地址标识（绝不包含认证令牌）。
    pub fn endpoint(&self) -> &str {
        &self.sanitized_endpoint
    }

    /// 获取本地 SQLite 文件路径（若当前为文件模式）。
    pub fn local_path(&self) -> Option<&Path> {
        match self.mode.as_ref() {
            StorageMode::LocalFile { path, .. } => Some(path.as_path()),
            _ => None,
        }
    }

    async fn open_read_conn(&self) -> StorageResult<ReadConn<'_>> {
        match self.mode.as_ref() {
            StorageMode::Memory { conn } => Ok(ReadConn::Locked(conn.lock().await)),
            StorageMode::LocalFile { db, .. } => {
                let conn = db.connect().map_err(map_db_err)?;
                let _ = conn.busy_timeout(Duration::from_secs(5));
                let _ = conn.execute("PRAGMA foreign_keys = ON", ()).await;
                Ok(ReadConn::Owned(conn))
            }
            StorageMode::RemoteTurso { db } => {
                let conn = db.connect().map_err(map_db_err)?;
                Ok(ReadConn::Owned(conn))
            }
        }
    }

    async fn begin_write_tx(&self) -> StorageResult<WriteTx<'_>> {
        match self.mode.as_ref() {
            StorageMode::Memory { conn } => {
                let guard = conn.lock().await;
                let tx = guard
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .await
                    .map_err(map_db_err)?;
                Ok(WriteTx {
                    tx,
                    _mem_guard: Some(guard),
                    _file_guard: None,
                })
            }
            StorageMode::LocalFile { db, write_lock, .. } => {
                let guard = write_lock.lock().await;
                let conn = db.connect().map_err(map_db_err)?;
                let _ = conn.busy_timeout(Duration::from_secs(5));
                let _ = conn.execute("PRAGMA foreign_keys = ON", ()).await;
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .await
                    .map_err(map_db_err)?;
                Ok(WriteTx {
                    tx,
                    _mem_guard: None,
                    _file_guard: Some(guard),
                })
            }
            StorageMode::RemoteTurso { db } => {
                let conn = db.connect().map_err(map_db_err)?;
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .await
                    .map_err(map_db_err)?;
                Ok(WriteTx {
                    tx,
                    _mem_guard: None,
                    _file_guard: None,
                })
            }
        }
    }
}

enum ReadConn<'a> {
    Locked(tokio::sync::MutexGuard<'a, Connection>),
    Owned(Connection),
}

impl std::ops::Deref for ReadConn<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Locked(g) => g,
            Self::Owned(c) => c,
        }
    }
}

struct WriteTx<'a> {
    tx: Transaction,
    _mem_guard: Option<tokio::sync::MutexGuard<'a, Connection>>,
    _file_guard: Option<tokio::sync::MutexGuard<'a, ()>>,
}

impl WriteTx<'_> {
    async fn commit(self) -> StorageResult<()> {
        self.tx.commit().await.map_err(map_db_err)
    }

    async fn rollback(self) -> StorageResult<()> {
        self.tx.rollback().await.map_err(map_db_err)
    }
}

impl std::ops::Deref for WriteTx<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

async fn configure_local_connection(conn: &Connection, enable_wal: bool) -> StorageResult<()> {
    let _ = conn.busy_timeout(Duration::from_secs(5));
    conn.execute("PRAGMA foreign_keys = ON", ())
        .await
        .map_err(map_db_err)?;
    if enable_wal {
        let mut rows = conn
            .query("PRAGMA journal_mode = WAL", ())
            .await
            .map_err(map_db_err)?;
        let _ = rows.next().await;
        conn.execute("PRAGMA synchronous = NORMAL", ())
            .await
            .map_err(map_db_err)?;
    }
    Ok(())
}

fn sanitize_endpoint(url: &str) -> String {
    if let Some((base, _)) = url.split_once('?') {
        base.to_string()
    } else {
        url.to_string()
    }
}

fn map_db_err(err: libsql::Error) -> StorageError {
    StorageError::Backend(err.to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut cleaned = String::with_capacity(sql.len());
    for line in sql.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("--") || trimmed.is_empty() {
            continue;
        }
        cleaned.push_str(line);
        cleaned.push('\n');
    }
    cleaned
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn role_to_str(role: UserRole) -> &'static str {
    match role {
        UserRole::Admin => "admin",
        UserRole::User => "user",
    }
}

fn str_to_role(s: &str) -> StorageResult<UserRole> {
    match s {
        "admin" => Ok(UserRole::Admin),
        "user" => Ok(UserRole::User),
        other => Err(StorageError::Backend(format!("未知用户角色: {other}"))),
    }
}

fn invite_purpose_to_str(p: InvitePurpose) -> &'static str {
    match p {
        InvitePurpose::Invite => "invite",
        InvitePurpose::Reset => "reset",
    }
}

fn str_to_invite_purpose(s: &str) -> StorageResult<InvitePurpose> {
    match s {
        "invite" => Ok(InvitePurpose::Invite),
        "reset" => Ok(InvitePurpose::Reset),
        other => Err(StorageError::Backend(format!("未知邀请用途: {other}"))),
    }
}

fn session_mode_to_str(m: PairingSessionMode) -> &'static str {
    match m {
        PairingSessionMode::ApprovalOnly => "approval_only",
        PairingSessionMode::FastSession => "fast_session",
    }
}

fn str_to_session_mode(s: &str) -> StorageResult<PairingSessionMode> {
    match s {
        "approval_only" => Ok(PairingSessionMode::ApprovalOnly),
        "fast_session" => Ok(PairingSessionMode::FastSession),
        other => Err(StorageError::Backend(format!("未知配对模式: {other}"))),
    }
}

fn pairing_status_to_str(s: PairingStatus) -> &'static str {
    match s {
        PairingStatus::Pending => "pending",
        PairingStatus::Paired => "paired",
        PairingStatus::Expired => "expired",
        PairingStatus::Closed => "closed",
        PairingStatus::Revoked => "revoked",
    }
}

fn str_to_pairing_status(s: &str) -> StorageResult<PairingStatus> {
    match s {
        "pending" => Ok(PairingStatus::Pending),
        "paired" => Ok(PairingStatus::Paired),
        "expired" => Ok(PairingStatus::Expired),
        "closed" => Ok(PairingStatus::Closed),
        "revoked" => Ok(PairingStatus::Revoked),
        other => Err(StorageError::Backend(format!("未知配对状态: {other}"))),
    }
}

fn str_to_ticket_status(s: &str) -> StorageResult<TicketStatus> {
    match s {
        "approved" => Ok(TicketStatus::Approved),
        "claimed" => Ok(TicketStatus::Claimed),
        "expired" => Ok(TicketStatus::Expired),
        "cancelled" => Ok(TicketStatus::Cancelled),
        other => Err(StorageError::Backend(format!("未知票据状态: {other}"))),
    }
}

fn ticket_session_state_to_str(s: TicketSessionState) -> &'static str {
    match s {
        TicketSessionState::Pending => "pending",
        TicketSessionState::Connecting => "connecting",
        TicketSessionState::Connected => "connected",
        TicketSessionState::Ended => "ended",
        TicketSessionState::Failed => "failed",
    }
}

fn str_to_ticket_session_state(s: &str) -> StorageResult<TicketSessionState> {
    match s {
        "pending" => Ok(TicketSessionState::Pending),
        "connecting" => Ok(TicketSessionState::Connecting),
        "connected" => Ok(TicketSessionState::Connected),
        "ended" => Ok(TicketSessionState::Ended),
        "failed" => Ok(TicketSessionState::Failed),
        other => Err(StorageError::Backend(format!("未知票据会话状态: {other}"))),
    }
}

fn vault_item_type_to_str(t: VaultItemType) -> &'static str {
    match t {
        VaultItemType::Host => "host",
        VaultItemType::Group => "group",
        VaultItemType::Column => "column",
        VaultItemType::Proxy => "proxy",
        VaultItemType::Settings => "settings",
        VaultItemType::Secret => "secret",
    }
}

fn str_to_vault_item_type(s: &str) -> StorageResult<VaultItemType> {
    match s {
        "host" => Ok(VaultItemType::Host),
        "group" => Ok(VaultItemType::Group),
        "column" => Ok(VaultItemType::Column),
        "proxy" => Ok(VaultItemType::Proxy),
        "settings" => Ok(VaultItemType::Settings),
        "secret" => Ok(VaultItemType::Secret),
        other => Err(StorageError::Backend(format!(
            "未知保险库条目类型: {other}"
        ))),
    }
}

const USER_SELECT_SQL: &str = r#"
SELECT
    u.id,
    u.username,
    u.display_name,
    u.role,
    u.enabled,
    u.auth_epoch,
    u.handle,
    u.vault_kdf_params,
    u.wrapped_vmk_passphrase,
    COALESCE((SELECT t.enabled FROM totp_secrets t WHERE t.user_id = u.id), 0) AS totp_enabled,
    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id) AS passkey_count,
    u.created_at
FROM users u
"#;

fn row_to_user(row: &Row, offset: i32) -> StorageResult<UserRecord> {
    Ok(UserRecord {
        id: row.get::<String>(offset).map_err(map_db_err)?,
        username: row.get::<String>(offset + 1).map_err(map_db_err)?,
        display_name: row.get::<String>(offset + 2).map_err(map_db_err)?,
        role: str_to_role(&row.get::<String>(offset + 3).map_err(map_db_err)?)?,
        enabled: row.get::<i64>(offset + 4).map_err(map_db_err)? != 0,
        auth_epoch: row.get::<i64>(offset + 5).map_err(map_db_err)?,
        handle: row.get::<String>(offset + 6).map_err(map_db_err)?,
        vault_kdf_params_json: row.get::<Option<String>>(offset + 7).map_err(map_db_err)?,
        wrapped_vmk_passphrase: row.get::<Option<String>>(offset + 8).map_err(map_db_err)?,
        totp_enabled: row.get::<i64>(offset + 9).map_err(map_db_err)? != 0,
        passkey_count: row.get::<i64>(offset + 10).map_err(map_db_err)? as u32,
        created_at: row.get::<i64>(offset + 11).map_err(map_db_err)?,
    })
}

fn row_to_passkey(row: &Row) -> StorageResult<PasskeyRecord> {
    Ok(PasskeyRecord {
        id: row.get::<String>(0).map_err(map_db_err)?,
        user_id: row.get::<String>(1).map_err(map_db_err)?,
        passkey_json: row.get::<String>(2).map_err(map_db_err)?,
        label: row.get::<String>(3).map_err(map_db_err)?,
        counter: row.get::<i64>(4).map_err(map_db_err)?,
        backed_up: row.get::<i64>(5).map_err(map_db_err)? != 0,
        created_at: row.get::<i64>(6).map_err(map_db_err)?,
        last_used_at: row.get::<Option<i64>>(7).map_err(map_db_err)?,
    })
}

const PAIRING_SELECT_COLS: &str = "id, client_hash, qr_hash, phone_hash, user_id, auth_epoch, verification_code, client_public_key, device_name, session_mode, status, ttl_seconds, scan_expires_at, expires_at, last_seen_at, session_approved_until, pending_desktop_token_cipher, vmk_handoff_envelope_json, vmk_handoff_ticket_id, created_at";

fn row_to_pairing(row: &Row) -> StorageResult<PairingRecord> {
    Ok(PairingRecord {
        id: row.get::<String>(0).map_err(map_db_err)?,
        client_hash: row.get::<String>(1).map_err(map_db_err)?,
        qr_hash: row.get::<String>(2).map_err(map_db_err)?,
        phone_hash: row.get::<Option<String>>(3).map_err(map_db_err)?,
        user_id: row.get::<Option<String>>(4).map_err(map_db_err)?,
        auth_epoch: row.get::<i64>(5).map_err(map_db_err)?,
        verification_code: row.get::<String>(6).map_err(map_db_err)?,
        client_public_key: row.get::<String>(7).map_err(map_db_err)?,
        device_name: row.get::<Option<String>>(8).map_err(map_db_err)?,
        session_mode: str_to_session_mode(&row.get::<String>(9).map_err(map_db_err)?)?,
        status: str_to_pairing_status(&row.get::<String>(10).map_err(map_db_err)?)?,
        ttl_seconds: row.get::<i64>(11).map_err(map_db_err)?,
        scan_expires_at: row.get::<i64>(12).map_err(map_db_err)?,
        expires_at: row.get::<i64>(13).map_err(map_db_err)?,
        last_seen_at: row.get::<i64>(14).map_err(map_db_err)?,
        session_approved_until: row.get::<Option<i64>>(15).map_err(map_db_err)?,
        pending_desktop_token_cipher: row.get::<Option<String>>(16).map_err(map_db_err)?,
        vmk_handoff_envelope_json: row.get::<Option<String>>(17).map_err(map_db_err)?,
        vmk_handoff_ticket_id: row.get::<Option<String>>(18).map_err(map_db_err)?,
        created_at: row.get::<i64>(19).map_err(map_db_err)?,
    })
}

const TICKET_SELECT_COLS: &str = "rowid, id, pairing_id, batch_id, host_id, phone_cred_ref, host_name, host, port, username, domain, status, session_state, error_code, envelope_json, expires_at, created_at";

fn row_to_ticket(row: &Row) -> StorageResult<PairTicketRecord> {
    let port_i64 = row.get::<i64>(8).map_err(map_db_err)?;
    let port = u16::try_from(port_i64)
        .map_err(|_| StorageError::Backend(format!("票据端口越界: {port_i64}")))?;
    Ok(PairTicketRecord {
        rowid: row.get::<i64>(0).map_err(map_db_err)?,
        id: row.get::<String>(1).map_err(map_db_err)?,
        pairing_id: row.get::<String>(2).map_err(map_db_err)?,
        batch_id: row.get::<Option<String>>(3).map_err(map_db_err)?,
        host_id: row.get::<Option<String>>(4).map_err(map_db_err)?,
        phone_cred_ref: row.get::<Option<String>>(5).map_err(map_db_err)?,
        host_name: row.get::<String>(6).map_err(map_db_err)?,
        host: row.get::<String>(7).map_err(map_db_err)?,
        port,
        username: row.get::<String>(9).map_err(map_db_err)?,
        domain: row.get::<Option<String>>(10).map_err(map_db_err)?,
        status: str_to_ticket_status(&row.get::<String>(11).map_err(map_db_err)?)?,
        session_state: str_to_ticket_session_state(&row.get::<String>(12).map_err(map_db_err)?)?,
        error_code: row.get::<Option<String>>(13).map_err(map_db_err)?,
        envelope_json: row.get::<Option<String>>(14).map_err(map_db_err)?,
        expires_at: row.get::<i64>(15).map_err(map_db_err)?,
        created_at: row.get::<i64>(16).map_err(map_db_err)?,
    })
}

async fn fetch_user_by_id_conn(
    conn: &Connection,
    user_id: &str,
) -> StorageResult<Option<UserRecord>> {
    let sql = format!("{USER_SELECT_SQL} WHERE u.id = ?1");
    let mut rows = conn.query(&sql, [user_id]).await.map_err(map_db_err)?;
    match rows.next().await.map_err(map_db_err)? {
        Some(row) => Ok(Some(row_to_user(&row, 0)?)),
        None => Ok(None),
    }
}

async fn fetch_user_by_username_conn(
    conn: &Connection,
    username: &str,
) -> StorageResult<Option<UserRecord>> {
    let sql = format!("{USER_SELECT_SQL} WHERE u.username = ?1");
    let mut rows = conn.query(&sql, [username]).await.map_err(map_db_err)?;
    match rows.next().await.map_err(map_db_err)? {
        Some(row) => Ok(Some(row_to_user(&row, 0)?)),
        None => Ok(None),
    }
}

async fn revoke_user_runtime_state_tx(conn: &Connection, user_id: &str) -> StorageResult<()> {
    // 保留旧 auth_epoch 的会话行至定期清理，使已吊销客户端能收到精确的 SessionRevoked (401) 错误码；
    // 立即吊销所有活跃配对并擦除待领取密文信封与暂存交接令牌。
    conn.execute(
        "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
         WHERE pairing_id IN (SELECT id FROM pairings WHERE user_id = ?1) AND status = 'approved'",
        [user_id],
    )
    .await
    .map_err(map_db_err)?;
    conn.execute(
        "UPDATE pairings SET status = 'revoked', pending_desktop_token_cipher = NULL, \
         vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL \
         WHERE user_id = ?1 AND status IN ('pending', 'paired')",
        [user_id],
    )
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn close_pairing_tx(conn: &Connection, pairing_id: &str) -> StorageResult<()> {
    conn.execute(
        "UPDATE pairings SET status = 'closed', pending_desktop_token_cipher = NULL, \
         vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL WHERE id = ?1",
        [pairing_id],
    )
    .await
    .map_err(map_db_err)?;
    conn.execute(
        "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
         WHERE pairing_id = ?1 AND status = 'approved'",
        [pairing_id],
    )
    .await
    .map_err(map_db_err)?;
    Ok(())
}

async fn fetch_tickets_paginated_conn(
    conn: &Connection,
    pairing_id: &str,
    cursor: i64,
    limit: u32,
    now: i64,
) -> StorageResult<(Vec<PairTicketRecord>, i64)> {
    let clamped_limit = i64::from(limit.clamp(1, 200));
    let sql = format!(
        "SELECT {TICKET_SELECT_COLS} FROM pair_tickets \
         WHERE pairing_id = ?1 AND rowid > ?2 \
         ORDER BY rowid ASC LIMIT ?3"
    );
    let mut rows = conn
        .query(&sql, params![pairing_id, cursor, clamped_limit])
        .await
        .map_err(map_db_err)?;
    let mut tickets = Vec::new();
    let mut last_rowid = cursor;
    while let Some(row) = rows.next().await.map_err(map_db_err)? {
        let mut t = row_to_ticket(&row)?;
        last_rowid = t.rowid;
        if t.status == TicketStatus::Approved && t.expires_at <= now {
            t.status = TicketStatus::Expired;
            t.session_state = TicketSessionState::Ended;
            t.envelope_json = None;
        }
        tickets.push(t);
    }
    Ok((tickets, last_rowid))
}

#[async_trait]
impl StorageBackend for LibSqlStorage {
    async fn health_check(&self) -> StorageResult<()> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn.query("SELECT 1", ()).await.map_err(map_db_err)?;
        let row = rows
            .next()
            .await
            .map_err(map_db_err)?
            .ok_or_else(|| StorageError::Backend("健康探针未返回结果".into()))?;
        let val: i64 = row.get(0).map_err(map_db_err)?;
        if val != 1 {
            return Err(StorageError::Backend("健康探针返回值异常".into()));
        }
        Ok(())
    }

    async fn run_migrations(&self) -> StorageResult<u32> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (\
                version INTEGER PRIMARY KEY,\
                name TEXT NOT NULL,\
                applied_at INTEGER NOT NULL\
            )",
            (),
        )
        .await
        .map_err(map_db_err)?;

        let mut applied_versions = Vec::new();
        {
            let mut rows = tx
                .query(
                    "SELECT version FROM schema_migrations ORDER BY version ASC",
                    (),
                )
                .await
                .map_err(map_db_err)?;
            while let Some(row) = rows.next().await.map_err(map_db_err)? {
                applied_versions.push(row.get::<i64>(0).map_err(map_db_err)?);
            }
        }

        let mut applied_count = 0u32;
        let now = now_unix();
        for &(version, name, sql) in MIGRATIONS {
            if applied_versions.contains(&version) {
                continue;
            }
            for stmt in split_sql_statements(sql) {
                tx.execute(&stmt, ()).await.map_err(map_db_err)?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                params![version, name, now],
            )
            .await
            .map_err(map_db_err)?;
            applied_count += 1;
        }
        tx.commit().await?;
        Ok(applied_count)
    }

    async fn cleanup_expired(
        &self,
        now: i64,
        audit_retention_secs: i64,
    ) -> StorageResult<CleanupStats> {
        let tx = self.begin_write_tx().await?;
        let expired_challenges = tx
            .execute(
                "DELETE FROM webauthn_challenges WHERE expires_at <= ?1",
                [now],
            )
            .await
            .map_err(map_db_err)?;
        let expired_recovery_sessions = tx
            .execute(
                "DELETE FROM recovery_sessions WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
                [now],
            )
            .await
            .map_err(map_db_err)?;
        let expired_enrollment_tokens = tx
            .execute(
                "DELETE FROM enrollment_tokens WHERE expires_at <= ?1 OR consumed_at IS NOT NULL",
                [now],
            )
            .await
            .map_err(map_db_err)?;
        let expired_web_sessions = tx
            .execute(
                "DELETE FROM web_sessions \
                 WHERE last_seen_at <= ?1 OR created_at <= ?2 \
                    OR auth_epoch < (SELECT u.auth_epoch FROM users u WHERE u.id = web_sessions.user_id)",
                params![now - WEB_SESSION_IDLE_TIMEOUT_SECS, now - WEB_SESSION_MAX_AGE_SECS],
            )
            .await
            .map_err(map_db_err)?;
        let expired_desktop_sessions = tx
            .execute(
                "DELETE FROM desktop_sessions \
                 WHERE expires_at <= ?1 \
                    OR auth_epoch < (SELECT u.auth_epoch FROM users u WHERE u.id = desktop_sessions.user_id)",
                [now],
            )
            .await
            .map_err(map_db_err)?;

        // 先擦除过期票据中的密文信封并更新状态，再清理超旧配对
        let expired_tickets = tx
            .execute(
                "UPDATE pair_tickets SET status = 'expired', session_state = 'ended', envelope_json = NULL \
                 WHERE status = 'approved' AND expires_at <= ?1",
                [now],
            )
            .await
            .map_err(map_db_err)?;

        let expired_pairings = tx
            .execute(
                "UPDATE pairings SET status = 'expired', pending_desktop_token_cipher = NULL, \
                 vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL \
                 WHERE status IN ('pending', 'paired') AND (expires_at <= ?1 OR last_seen_at <= ?2)",
                params![now, now - PAIRING_HEARTBEAT_TIMEOUT_SECS],
            )
            .await
            .map_err(map_db_err)?;

        // 清理已终结超过 24 小时的历史配对（级联清理旧票据）
        let _ = tx
            .execute(
                "DELETE FROM pairings WHERE status IN ('expired', 'closed', 'revoked') AND last_seen_at <= ?1",
                [now - 86_400],
            )
            .await
            .map_err(map_db_err)?;

        let expired_rate_limits = tx
            .execute("DELETE FROM rate_limits WHERE expires_at <= ?1", [now])
            .await
            .map_err(map_db_err)?;

        let cutoff = now.saturating_sub(audit_retention_secs.max(0));
        let pruned_audit_logs = tx
            .execute("DELETE FROM audit_logs WHERE created_at < ?1", [cutoff])
            .await
            .map_err(map_db_err)?;

        tx.commit().await?;
        Ok(CleanupStats {
            expired_challenges,
            expired_recovery_sessions,
            expired_enrollment_tokens,
            expired_web_sessions,
            expired_desktop_sessions,
            expired_pairings,
            expired_tickets,
            expired_rate_limits,
            pruned_audit_logs,
        })
    }

    async fn backup_to_file(&self, dest_path: &Path) -> StorageResult<()> {
        if matches!(self.mode.as_ref(), StorageMode::RemoteTurso { .. }) {
            return Err(StorageError::Unsupported(
                "远程 Turso 数据库不支持本地 SQLite VACUUM 备份，请使用 Turso CLI 或控制台快照"
                    .into(),
            ));
        }

        if let Some(parent) = dest_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| StorageError::Backend(format!("创建备份目录失败: {e}")))?;
        }

        let tmp_path = dest_path.with_extension("sqlite.tmp");
        if tmp_path.exists() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        let escaped = tmp_path.to_string_lossy().replace('\'', "''");
        let sql = format!("VACUUM INTO '{escaped}'");

        let conn = self.open_read_conn().await?;
        conn.execute(&sql, ()).await.map_err(map_db_err)?;
        drop(conn);

        if dest_path.exists() {
            let _ = std::fs::remove_file(dest_path);
        }
        std::fs::rename(&tmp_path, dest_path)
            .map_err(|e| StorageError::Backend(format!("原子替换备份文件失败: {e}")))?;
        Ok(())
    }

    async fn is_installed(&self) -> StorageResult<bool> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query("SELECT value FROM settings WHERE key = 'installed'", ())
            .await
            .map_err(map_db_err)?;
        Ok(rows.next().await.map_err(map_db_err)?.is_some())
    }

    async fn install_initial_admin(
        &self,
        user: &NewUserRecord,
        recovery_code_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        {
            let mut rows = tx
                .query("SELECT value FROM settings WHERE key = 'installed'", ())
                .await
                .map_err(map_db_err)?;
            if rows.next().await.map_err(map_db_err)?.is_some() {
                drop(rows);
                tx.rollback().await?;
                return Err(StorageError::AlreadyInstalled);
            }
        }

        tx.execute(
            "INSERT INTO users (id, username, display_name, role, enabled, auth_epoch, handle, vault_kdf_params, wrapped_vmk_passphrase, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, 1, ?5, ?6, ?7, ?8)",
            params![
                user.id.as_str(),
                user.username.as_str(),
                user.display_name.as_str(),
                role_to_str(user.role),
                user.handle.as_str(),
                user.vault_kdf_params_json.as_deref(),
                user.wrapped_vmk_passphrase.as_deref(),
                user.created_at
            ],
        )
        .await
        .map_err(map_db_err)?;

        for hash in recovery_code_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (hash, user_id, consumed_at, created_at) VALUES (?1, ?2, NULL, ?3)",
                params![hash.as_str(), user.id.as_str(), now],
            )
            .await
            .map_err(map_db_err)?;
        }

        tx.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES ('installed', ?1, ?2)",
            params![now.to_string(), now],
        )
        .await
        .map_err(map_db_err)?;

        let created = fetch_user_by_id_conn(&tx, &user.id)
            .await?
            .ok_or_else(|| StorageError::Backend("初始化管理员写入后未读取到记录".into()))?;
        tx.commit().await?;
        Ok(created)
    }

    async fn get_user_by_id(&self, user_id: &str) -> StorageResult<Option<UserRecord>> {
        let conn = self.open_read_conn().await?;
        fetch_user_by_id_conn(&conn, user_id).await
    }

    async fn get_user_by_username(&self, username: &str) -> StorageResult<Option<UserRecord>> {
        let conn = self.open_read_conn().await?;
        fetch_user_by_username_conn(&conn, username).await
    }

    async fn list_users(&self) -> StorageResult<Vec<UserRecord>> {
        let conn = self.open_read_conn().await?;
        let sql = format!("{USER_SELECT_SQL} ORDER BY u.created_at ASC, u.username ASC");
        let mut rows = conn.query(&sql, ()).await.map_err(map_db_err)?;
        let mut users = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            users.push(row_to_user(&row, 0)?);
        }
        Ok(users)
    }

    async fn create_invited_user(
        &self,
        user: &NewUserRecord,
        token_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        if fetch_user_by_username_conn(&tx, &user.username)
            .await?
            .is_some()
        {
            tx.rollback().await?;
            return Err(StorageError::Conflict("用户名已存在".into()));
        }

        tx.execute(
            "INSERT INTO users (id, username, display_name, role, enabled, auth_epoch, handle, vault_kdf_params, wrapped_vmk_passphrase, created_at) \
             VALUES (?1, ?2, ?3, ?4, 1, 1, ?5, ?6, ?7, ?8)",
            params![
                user.id.as_str(),
                user.username.as_str(),
                user.display_name.as_str(),
                role_to_str(user.role),
                user.handle.as_str(),
                user.vault_kdf_params_json.as_deref(),
                user.wrapped_vmk_passphrase.as_deref(),
                user.created_at
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.execute(
            "INSERT INTO enrollment_tokens (hash, user_id, purpose, expires_at, consumed_at, created_at) \
             VALUES (?1, ?2, 'invite', ?3, NULL, ?4)",
            params![token_hash, user.id.as_str(), expires_at, now],
        )
        .await
        .map_err(map_db_err)?;

        let created = fetch_user_by_id_conn(&tx, &user.id)
            .await?
            .ok_or_else(|| StorageError::Backend("创建受邀用户后未读取到记录".into()))?;
        tx.commit().await?;
        Ok(created)
    }

    async fn create_enrollment_token(
        &self,
        user_id: &str,
        token_hash: &str,
        purpose: InvitePurpose,
        expires_at: i64,
        reset_credentials: bool,
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        let Some(user) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("目标用户不存在".into()));
        };
        if !user.enabled {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("目标用户已停用".into()));
        }
        if purpose == InvitePurpose::Invite && user.passkey_count > 0 {
            tx.rollback().await?;
            return Err(StorageError::Conflict(
                "用户已绑定通行密钥，请使用重置绑定模式".into(),
            ));
        }

        tx.execute(
            "DELETE FROM enrollment_tokens WHERE user_id = ?1",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;

        if reset_credentials {
            tx.execute(
                "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
                [user_id],
            )
            .await
            .map_err(map_db_err)?;
            tx.execute("DELETE FROM passkeys WHERE user_id = ?1", [user_id])
                .await
                .map_err(map_db_err)?;
            tx.execute("DELETE FROM totp_secrets WHERE user_id = ?1", [user_id])
                .await
                .map_err(map_db_err)?;
            tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [user_id])
                .await
                .map_err(map_db_err)?;
            revoke_user_runtime_state_tx(&tx, user_id).await?;
        }

        tx.execute(
            "INSERT INTO enrollment_tokens (hash, user_id, purpose, expires_at, consumed_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![
                token_hash,
                user_id,
                invite_purpose_to_str(purpose),
                expires_at,
                now
            ],
        )
        .await
        .map_err(map_db_err)?;

        let updated = fetch_user_by_id_conn(&tx, user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("目标用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn get_valid_enrollment_token(
        &self,
        token_hash: &str,
        now: i64,
    ) -> StorageResult<Option<EnrollmentTokenRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT hash, user_id, purpose, expires_at, consumed_at, created_at \
                 FROM enrollment_tokens \
                 WHERE hash = ?1 AND consumed_at IS NULL AND expires_at > ?2",
                params![token_hash, now],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => Ok(Some(EnrollmentTokenRecord {
                hash: row.get::<String>(0).map_err(map_db_err)?,
                user_id: row.get::<String>(1).map_err(map_db_err)?,
                purpose: str_to_invite_purpose(&row.get::<String>(2).map_err(map_db_err)?)?,
                expires_at: row.get::<i64>(3).map_err(map_db_err)?,
                consumed_at: row.get::<Option<i64>>(4).map_err(map_db_err)?,
                created_at: row.get::<i64>(5).map_err(map_db_err)?,
            })),
            None => Ok(None),
        }
    }

    async fn update_user_admin(
        &self,
        user_id: &str,
        display_name: Option<&str>,
        role: Option<UserRole>,
        enabled: Option<bool>,
        _now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        let Some(old) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };

        let new_display_name = display_name.unwrap_or(&old.display_name);
        let new_role = role.unwrap_or(old.role);
        let new_enabled = enabled.unwrap_or(old.enabled);

        if old.role == UserRole::Admin && (new_role != UserRole::Admin || !new_enabled) {
            let mut rows = tx
                .query(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND enabled = 1 AND id <> ?1",
                    [user_id],
                )
                .await
                .map_err(map_db_err)?;
            let remaining = rows
                .next()
                .await
                .map_err(map_db_err)?
                .map(|r| r.get::<i64>(0).unwrap_or(0))
                .unwrap_or(0);
            if remaining == 0 {
                drop(rows);
                tx.rollback().await?;
                return Err(StorageError::LastAdminForbidden);
            }
        }

        let privilege_changed = new_role != old.role || new_enabled != old.enabled;
        let epoch_delta = if privilege_changed { 1i64 } else { 0i64 };

        tx.execute(
            "UPDATE users SET display_name = ?1, role = ?2, enabled = ?3, auth_epoch = auth_epoch + ?4 WHERE id = ?5",
            params![
                new_display_name,
                role_to_str(new_role),
                i64::from(new_enabled),
                epoch_delta,
                user_id
            ],
        )
        .await
        .map_err(map_db_err)?;

        if privilege_changed {
            revoke_user_runtime_state_tx(&tx, user_id).await?;
        }

        let updated = fetch_user_by_id_conn(&tx, user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn revoke_user_sessions(&self, user_id: &str, _now: i64) -> StorageResult<i64> {
        let tx = self.begin_write_tx().await?;
        let Some(_) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };

        tx.execute(
            "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;
        revoke_user_runtime_state_tx(&tx, user_id).await?;

        let updated = fetch_user_by_id_conn(&tx, user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated.auth_epoch)
    }

    async fn reset_admin_recovery_codes(
        &self,
        username: &str,
        new_recovery_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        let Some(user) = fetch_user_by_username_conn(&tx, username).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("指定管理员账号不存在".into()));
        };
        if user.role != UserRole::Admin {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("指定账号不是管理员角色".into()));
        }

        tx.execute(
            "UPDATE users SET enabled = 1, auth_epoch = auth_epoch + 1 WHERE id = ?1",
            [user.id.as_str()],
        )
        .await
        .map_err(map_db_err)?;
        revoke_user_runtime_state_tx(&tx, &user.id).await?;

        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
            [user.id.as_str()],
        )
        .await
        .map_err(map_db_err)?;
        for hash in new_recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (hash, user_id, consumed_at, created_at) VALUES (?1, ?2, NULL, ?3)",
                params![hash.as_str(), user.id.as_str(), now],
            )
            .await
            .map_err(map_db_err)?;
        }

        let updated = fetch_user_by_id_conn(&tx, &user.id)
            .await?
            .ok_or_else(|| StorageError::NotFound("管理员账号不存在".into()))?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn list_passkeys_for_user(&self, user_id: &str) -> StorageResult<Vec<PasskeyRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT id, user_id, passkey_json, label, counter, backed_up, created_at, last_used_at \
                 FROM passkeys WHERE user_id = ?1 ORDER BY created_at ASC",
                [user_id],
            )
            .await
            .map_err(map_db_err)?;
        let mut list = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            list.push(row_to_passkey(&row)?);
        }
        Ok(list)
    }

    async fn list_all_enabled_passkeys(&self, limit: u32) -> StorageResult<Vec<PasskeyRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT p.id, p.user_id, p.passkey_json, p.label, p.counter, p.backed_up, p.created_at, p.last_used_at \
                 FROM passkeys p JOIN users u ON u.id = p.user_id \
                 WHERE u.enabled = 1 ORDER BY p.created_at ASC LIMIT ?1",
                [i64::from(limit.clamp(1, 256))],
            )
            .await
            .map_err(map_db_err)?;
        let mut list = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            list.push(row_to_passkey(&row)?);
        }
        Ok(list)
    }

    async fn get_passkey_by_id(&self, passkey_id: &str) -> StorageResult<Option<PasskeyRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT id, user_id, passkey_json, label, counter, backed_up, created_at, last_used_at \
                 FROM passkeys WHERE id = ?1",
                [passkey_id],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => Ok(Some(row_to_passkey(&row)?)),
            None => Ok(None),
        }
    }

    async fn insert_webauthn_challenge(
        &self,
        record: &WebAuthnChallengeRecord,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO webauthn_challenges (id, user_id, kind, state_json, context_json, context_hash, expires_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                record.id.as_str(),
                record.user_id.as_deref(),
                record.kind.as_str(),
                record.state_json.as_str(),
                record.context_json.as_str(),
                record.context_hash.as_str(),
                record.expires_at,
                record.created_at
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn consume_webauthn_challenge(
        &self,
        challenge_id: &str,
        kind: &str,
        now: i64,
    ) -> StorageResult<Option<WebAuthnChallengeRecord>> {
        let tx = self.begin_write_tx().await?;
        let found = {
            let mut rows = tx
                .query(
                    "SELECT id, user_id, kind, state_json, context_json, context_hash, expires_at, created_at \
                     FROM webauthn_challenges WHERE id = ?1 AND kind = ?2",
                    params![challenge_id, kind],
                )
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(row) => Some(WebAuthnChallengeRecord {
                    id: row.get::<String>(0).map_err(map_db_err)?,
                    user_id: row.get::<Option<String>>(1).map_err(map_db_err)?,
                    kind: row.get::<String>(2).map_err(map_db_err)?,
                    state_json: row.get::<String>(3).map_err(map_db_err)?,
                    context_json: row.get::<String>(4).map_err(map_db_err)?,
                    context_hash: row.get::<String>(5).map_err(map_db_err)?,
                    expires_at: row.get::<i64>(6).map_err(map_db_err)?,
                    created_at: row.get::<i64>(7).map_err(map_db_err)?,
                }),
                None => None,
            }
        };

        let Some(record) = found else {
            tx.rollback().await?;
            return Ok(None);
        };

        let affected = tx
            .execute(
                "DELETE FROM webauthn_challenges WHERE id = ?1 AND kind = ?2",
                params![challenge_id, kind],
            )
            .await
            .map_err(map_db_err)?;
        tx.commit().await?;

        if affected == 0 || record.expires_at <= now {
            return Ok(None);
        }
        Ok(Some(record))
    }

    async fn complete_passkey_registration(
        &self,
        input: &CompletePasskeyRegInput,
    ) -> StorageResult<CompletePasskeyRegOutput> {
        let tx = self.begin_write_tx().await?;

        // 防止将同一 CredentialID 重复绑定至任意账号
        {
            let mut dup = tx
                .query(
                    "SELECT id FROM passkeys WHERE id = ?1",
                    [input.passkey_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
            if dup.next().await.map_err(map_db_err)?.is_some() {
                drop(dup);
                tx.rollback().await?;
                return Err(StorageError::Conflict("该通行密钥已注册".into()));
            }
        }

        let mut should_issue_recovery = false;
        let user_id = match &input.mode {
            PasskeyRegModeInput::Install { new_user } => {
                {
                    let mut rows = tx
                        .query("SELECT value FROM settings WHERE key = 'installed'", ())
                        .await
                        .map_err(map_db_err)?;
                    if rows.next().await.map_err(map_db_err)?.is_some() {
                        drop(rows);
                        tx.rollback().await?;
                        return Err(StorageError::AlreadyInstalled);
                    }
                }
                tx.execute(
                    "INSERT INTO users (id, username, display_name, role, enabled, auth_epoch, handle, vault_kdf_params, wrapped_vmk_passphrase, created_at) \
                     VALUES (?1, ?2, ?3, ?4, 1, 1, ?5, ?6, ?7, ?8)",
                    params![
                        new_user.id.as_str(),
                        new_user.username.as_str(),
                        new_user.display_name.as_str(),
                        role_to_str(new_user.role),
                        new_user.handle.as_str(),
                        new_user.vault_kdf_params_json.as_deref(),
                        new_user.wrapped_vmk_passphrase.as_deref(),
                        new_user.created_at
                    ],
                )
                .await
                .map_err(map_db_err)?;
                tx.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES ('installed', ?1, ?2)",
                    params![input.now.to_string(), input.now],
                )
                .await
                .map_err(map_db_err)?;
                should_issue_recovery = true;
                new_user.id.clone()
            }
            PasskeyRegModeInput::Invite {
                user_id,
                expected_epoch,
                enrollment_token_hash,
                reset_existing,
            } => {
                let Some(u) = fetch_user_by_id_conn(&tx, user_id).await? else {
                    tx.rollback().await?;
                    return Err(StorageError::NotFound("目标用户不存在".into()));
                };
                if !u.enabled || u.auth_epoch != *expected_epoch {
                    tx.rollback().await?;
                    return Err(StorageError::EpochRevoked);
                }
                let consumed = tx
                    .execute(
                        "UPDATE enrollment_tokens SET consumed_at = ?1 \
                         WHERE hash = ?2 AND user_id = ?3 AND consumed_at IS NULL AND expires_at > ?1",
                        params![input.now, enrollment_token_hash.as_str(), user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                if consumed != 1 {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidState("邀请或重置令牌已失效".into()));
                }
                if *reset_existing {
                    tx.execute(
                        "DELETE FROM passkeys WHERE user_id = ?1",
                        [user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                    tx.execute(
                        "DELETE FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
                        [user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                    tx.execute(
                        "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
                        [user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                    revoke_user_runtime_state_tx(&tx, user_id).await?;
                    should_issue_recovery = true;
                } else {
                    let mut rc_rows = tx
                        .query(
                            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
                            [user_id.as_str()],
                        )
                        .await
                        .map_err(map_db_err)?;
                    let cnt = rc_rows
                        .next()
                        .await
                        .map_err(map_db_err)?
                        .map(|r| r.get::<i64>(0).unwrap_or(0))
                        .unwrap_or(0);
                    should_issue_recovery = cnt == 0;
                }
                user_id.clone()
            }
            PasskeyRegModeInput::Recovery {
                user_id,
                expected_epoch,
                recovery_session_token_hash,
                recovery_code_hash,
            } => {
                let Some(u) = fetch_user_by_id_conn(&tx, user_id).await? else {
                    tx.rollback().await?;
                    return Err(StorageError::NotFound("目标用户不存在".into()));
                };
                if !u.enabled || u.auth_epoch != *expected_epoch {
                    tx.rollback().await?;
                    return Err(StorageError::EpochRevoked);
                }

                // 延迟原子消费恢复码：仅在新 Passkey 校验通过后执行！
                let code_consumed = tx
                    .execute(
                        "UPDATE recovery_codes SET consumed_at = ?1 \
                         WHERE hash = ?2 AND user_id = ?3 AND consumed_at IS NULL",
                        params![input.now, recovery_code_hash.as_str(), user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                if code_consumed != 1 {
                    tx.rollback().await?;
                    return Err(StorageError::RecoveryCodeInvalid);
                }

                let sess_consumed = tx
                    .execute(
                        "UPDATE recovery_sessions SET consumed_at = ?1 \
                         WHERE token_hash = ?2 AND user_id = ?3 AND consumed_at IS NULL AND expires_at > ?1",
                        params![input.now, recovery_session_token_hash.as_str(), user_id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                if sess_consumed != 1 {
                    tx.rollback().await?;
                    return Err(StorageError::InvalidState("恢复会话已失效".into()));
                }

                tx.execute(
                    "DELETE FROM passkeys WHERE user_id = ?1",
                    [user_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
                tx.execute(
                    "DELETE FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
                    [user_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
                tx.execute(
                    "DELETE FROM enrollment_tokens WHERE user_id = ?1",
                    [user_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
                tx.execute(
                    "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
                    [user_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
                revoke_user_runtime_state_tx(&tx, user_id).await?;
                should_issue_recovery = true;
                user_id.clone()
            }
            PasskeyRegModeInput::Add {
                user_id,
                expected_epoch,
            } => {
                let Some(u) = fetch_user_by_id_conn(&tx, user_id).await? else {
                    tx.rollback().await?;
                    return Err(StorageError::NotFound("目标用户不存在".into()));
                };
                if !u.enabled || u.auth_epoch != *expected_epoch {
                    tx.rollback().await?;
                    return Err(StorageError::EpochRevoked);
                }
                user_id.clone()
            }
        };

        tx.execute(
            "INSERT INTO passkeys (id, user_id, passkey_json, label, counter, backed_up, created_at, last_used_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                input.passkey_id.as_str(),
                user_id.as_str(),
                input.passkey_json.as_str(),
                input.label.as_str(),
                input.counter,
                i64::from(input.backed_up),
                input.now
            ],
        )
        .await
        .map_err(map_db_err)?;

        let mut issued_recovery_codes = false;
        if should_issue_recovery && !input.replacement_recovery_hashes.is_empty() {
            for hash in &input.replacement_recovery_hashes {
                tx.execute(
                    "INSERT INTO recovery_codes (hash, user_id, consumed_at, created_at) VALUES (?1, ?2, NULL, ?3)",
                    params![hash.as_str(), user_id.as_str(), input.now],
                )
                .await
                .map_err(map_db_err)?;
            }
            issued_recovery_codes = true;
        }

        let user = fetch_user_by_id_conn(&tx, &user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        let passkey = PasskeyRecord {
            id: input.passkey_id.clone(),
            user_id,
            passkey_json: input.passkey_json.clone(),
            label: input.label.clone(),
            counter: input.counter,
            backed_up: input.backed_up,
            created_at: input.now,
            last_used_at: None,
        };

        tx.commit().await?;
        Ok(CompletePasskeyRegOutput {
            user,
            passkey,
            issued_recovery_codes,
        })
    }

    async fn update_passkey_after_auth(
        &self,
        passkey_id: &str,
        passkey_json: &str,
        counter: i64,
        backed_up: bool,
        expected_epoch: i64,
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        let pk_user_id: Option<String> = {
            let mut rows = tx
                .query("SELECT user_id FROM passkeys WHERE id = ?1", [passkey_id])
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(r.get::<String>(0).map_err(map_db_err)?),
                None => None,
            }
        };
        let Some(user_id) = pk_user_id else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("通行密钥不存在".into()));
        };
        let Some(user) = fetch_user_by_id_conn(&tx, &user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };
        if !user.enabled || user.auth_epoch != expected_epoch {
            tx.rollback().await?;
            return Err(StorageError::EpochRevoked);
        }

        tx.execute(
            "UPDATE passkeys SET passkey_json = ?1, counter = ?2, backed_up = ?3, last_used_at = ?4 WHERE id = ?5",
            params![passkey_json, counter, i64::from(backed_up), now, passkey_id],
        )
        .await
        .map_err(map_db_err)?;

        tx.commit().await?;
        Ok(user)
    }

    async fn revoke_passkey(
        &self,
        user_id: &str,
        passkey_id: &str,
        _now: i64,
    ) -> StorageResult<i64> {
        let tx = self.begin_write_tx().await?;
        let Some(user) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };

        let exists = {
            let mut rows = tx
                .query(
                    "SELECT id FROM passkeys WHERE id = ?1 AND user_id = ?2",
                    params![passkey_id, user_id],
                )
                .await
                .map_err(map_db_err)?;
            rows.next().await.map_err(map_db_err)?.is_some()
        };
        if !exists {
            tx.rollback().await?;
            return Err(StorageError::NotFound("通行密钥不存在".into()));
        }

        // 严禁移除账号最后一把认证凭据（需至少保留另一把 Passkey 或已启用的 TOTP）
        let remaining_factors = user.passkey_count.saturating_sub(1) + u32::from(user.totp_enabled);
        if remaining_factors == 0 {
            tx.rollback().await?;
            return Err(StorageError::LastCredentialForbidden);
        }

        tx.execute(
            "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
            params![passkey_id, user_id],
        )
        .await
        .map_err(map_db_err)?;
        tx.execute(
            "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;
        revoke_user_runtime_state_tx(&tx, user_id).await?;

        let updated = fetch_user_by_id_conn(&tx, user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated.auth_epoch)
    }

    async fn upsert_pending_totp(
        &self,
        user_id: &str,
        secret_cipher: &str,
        now: i64,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        {
            let mut rows = tx
                .query(
                    "SELECT enabled FROM totp_secrets WHERE user_id = ?1",
                    [user_id],
                )
                .await
                .map_err(map_db_err)?;
            if let Some(row) = rows.next().await.map_err(map_db_err)?
                && row.get::<i64>(0).map_err(map_db_err)? != 0
            {
                drop(rows);
                tx.rollback().await?;
                return Err(StorageError::Conflict(
                    "当前账号已启用 TOTP，请先关闭现有 TOTP 后再重新绑定".into(),
                ));
            }
        }
        let affected = tx
            .execute(
                "INSERT INTO totp_secrets (user_id, secret_cipher, enabled, created_at, last_used_step) \
                 VALUES (?1, ?2, 0, ?3, NULL) \
                 ON CONFLICT(user_id) DO UPDATE \
                 SET secret_cipher = excluded.secret_cipher, enabled = 0, created_at = excluded.created_at, last_used_step = NULL \
                 WHERE totp_secrets.enabled = 0",
                params![user_id, secret_cipher, now],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            tx.rollback().await?;
            return Err(StorageError::Conflict(
                "当前账号已启用 TOTP，禁止覆盖".into(),
            ));
        }
        tx.commit().await
    }

    async fn get_totp(&self, user_id: &str) -> StorageResult<Option<TotpRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT user_id, secret_cipher, enabled, created_at, last_used_step \
                 FROM totp_secrets WHERE user_id = ?1",
                [user_id],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => Ok(Some(TotpRecord {
                user_id: row.get::<String>(0).map_err(map_db_err)?,
                secret_cipher: row.get::<String>(1).map_err(map_db_err)?,
                enabled: row.get::<i64>(2).map_err(map_db_err)? != 0,
                created_at: row.get::<i64>(3).map_err(map_db_err)?,
                last_used_step: row.get::<Option<i64>>(4).map_err(map_db_err)?,
            })),
            None => Ok(None),
        }
    }

    async fn enable_and_consume_totp_step(&self, user_id: &str, step: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        let affected = tx
            .execute(
                "UPDATE totp_secrets SET enabled = 1, last_used_step = ?1 \
                 WHERE user_id = ?2 AND (last_used_step IS NULL OR last_used_step < ?1)",
                params![step, user_id],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            // 区分记录不存在与同一时间步重放
            let mut rows = tx
                .query(
                    "SELECT last_used_step FROM totp_secrets WHERE user_id = ?1",
                    [user_id],
                )
                .await
                .map_err(map_db_err)?;
            let exists = rows.next().await.map_err(map_db_err)?.is_some();
            drop(rows);
            tx.rollback().await?;
            return if exists {
                Err(StorageError::TotpReplay)
            } else {
                Err(StorageError::NotFound("尚未初始化 TOTP 配置".into()))
            };
        }
        tx.commit().await
    }

    async fn consume_totp_step(&self, user_id: &str, step: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        let affected = tx
            .execute(
                "UPDATE totp_secrets SET last_used_step = ?1 \
                 WHERE user_id = ?2 AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?1)",
                params![step, user_id],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            let mut rows = tx
                .query(
                    "SELECT enabled FROM totp_secrets WHERE user_id = ?1",
                    [user_id],
                )
                .await
                .map_err(map_db_err)?;
            let enabled_row = rows
                .next()
                .await
                .map_err(map_db_err)?
                .map(|r| r.get::<i64>(0).unwrap_or(0) != 0);
            drop(rows);
            tx.rollback().await?;
            return match enabled_row {
                Some(true) => Err(StorageError::TotpReplay),
                _ => Err(StorageError::InvalidState("账号尚未启用 TOTP".into())),
            };
        }
        tx.commit().await
    }

    async fn disable_totp(&self, user_id: &str, _now: i64) -> StorageResult<i64> {
        let tx = self.begin_write_tx().await?;
        let Some(user) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };
        if !user.totp_enabled {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("TOTP 当前未启用".into()));
        }
        // 关闭 TOTP 前必须确保账号至少保留 1 把 Passkey，避免锁死账号
        if user.passkey_count == 0 {
            tx.rollback().await?;
            return Err(StorageError::LastCredentialForbidden);
        }

        tx.execute("DELETE FROM totp_secrets WHERE user_id = ?1", [user_id])
            .await
            .map_err(map_db_err)?;
        tx.execute(
            "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;
        revoke_user_runtime_state_tx(&tx, user_id).await?;

        let updated = fetch_user_by_id_conn(&tx, user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated.auth_epoch)
    }

    async fn begin_recovery_session(
        &self,
        username: &str,
        recovery_code_hash: &str,
        session_token_hash: &str,
        expires_at: i64,
        now: i64,
    ) -> StorageResult<RecoverySessionRecord> {
        let tx = self.begin_write_tx().await?;
        let Some(user) = fetch_user_by_username_conn(&tx, username).await? else {
            tx.rollback().await?;
            return Err(StorageError::RecoveryCodeInvalid);
        };
        if !user.enabled {
            tx.rollback().await?;
            return Err(StorageError::RecoveryCodeInvalid);
        }

        let code_valid = {
            let mut rows = tx
                .query(
                    "SELECT hash FROM recovery_codes WHERE hash = ?1 AND user_id = ?2 AND consumed_at IS NULL",
                    params![recovery_code_hash, user.id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
            rows.next().await.map_err(map_db_err)?.is_some()
        };
        if !code_valid {
            tx.rollback().await?;
            return Err(StorageError::RecoveryCodeInvalid);
        }

        // 严格延迟消耗：此处绝不更新 recovery_codes.consumed_at，仅登记短期恢复会话
        tx.execute(
            "INSERT INTO recovery_sessions (token_hash, user_id, recovery_code_hash, auth_epoch, expires_at, consumed_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6)",
            params![
                session_token_hash,
                user.id.as_str(),
                recovery_code_hash,
                user.auth_epoch,
                expires_at,
                now
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.commit().await?;
        Ok(RecoverySessionRecord {
            token_hash: session_token_hash.to_string(),
            user_id: user.id,
            username: user.username,
            recovery_code_hash: recovery_code_hash.to_string(),
            auth_epoch: user.auth_epoch,
            expires_at,
            consumed_at: None,
            created_at: now,
        })
    }

    async fn get_valid_recovery_session(
        &self,
        session_token_hash: &str,
        now: i64,
    ) -> StorageResult<Option<RecoverySessionRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT rs.token_hash, rs.user_id, u.username, rs.recovery_code_hash, rs.auth_epoch, rs.expires_at, rs.consumed_at, rs.created_at \
                 FROM recovery_sessions rs JOIN users u ON u.id = rs.user_id \
                 WHERE rs.token_hash = ?1 AND rs.consumed_at IS NULL AND rs.expires_at > ?2 AND u.enabled = 1",
                params![session_token_hash, now],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => Ok(Some(RecoverySessionRecord {
                token_hash: row.get::<String>(0).map_err(map_db_err)?,
                user_id: row.get::<String>(1).map_err(map_db_err)?,
                username: row.get::<String>(2).map_err(map_db_err)?,
                recovery_code_hash: row.get::<String>(3).map_err(map_db_err)?,
                auth_epoch: row.get::<i64>(4).map_err(map_db_err)?,
                expires_at: row.get::<i64>(5).map_err(map_db_err)?,
                consumed_at: row.get::<Option<i64>>(6).map_err(map_db_err)?,
                created_at: row.get::<i64>(7).map_err(map_db_err)?,
            })),
            None => Ok(None),
        }
    }

    async fn complete_recovery_with_totp(
        &self,
        session_token_hash: &str,
        totp_step: i64,
        new_recovery_hashes: &[String],
        now: i64,
    ) -> StorageResult<UserRecord> {
        let tx = self.begin_write_tx().await?;
        let sess = {
            let mut rows = tx
                .query(
                    "SELECT user_id, recovery_code_hash, auth_epoch, expires_at \
                     FROM recovery_sessions WHERE token_hash = ?1 AND consumed_at IS NULL",
                    [session_token_hash],
                )
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(row) => Some((
                    row.get::<String>(0).map_err(map_db_err)?,
                    row.get::<String>(1).map_err(map_db_err)?,
                    row.get::<i64>(2).map_err(map_db_err)?,
                    row.get::<i64>(3).map_err(map_db_err)?,
                )),
                None => None,
            }
        };
        let Some((user_id, rc_hash, expected_epoch, expires_at)) = sess else {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("恢复会话不存在或已使用".into()));
        };
        if expires_at <= now {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("恢复会话已过期".into()));
        }

        let Some(user) = fetch_user_by_id_conn(&tx, &user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("用户不存在".into()));
        };
        if !user.enabled || user.auth_epoch != expected_epoch {
            tx.rollback().await?;
            return Err(StorageError::EpochRevoked);
        }

        // 仅允许已正式启用的 TOTP 完成恢复，同时消费时间步拦截重放；失败整笔回滚，恢复码原封不动
        let totp_ok = tx
            .execute(
                "UPDATE totp_secrets SET last_used_step = ?1 \
                 WHERE user_id = ?2 AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?1)",
                params![totp_step, user_id.as_str()],
            )
            .await
            .map_err(map_db_err)?;
        if totp_ok != 1 {
            let mut rows = tx
                .query(
                    "SELECT enabled FROM totp_secrets WHERE user_id = ?1",
                    [user_id.as_str()],
                )
                .await
                .map_err(map_db_err)?;
            let enabled_row = rows
                .next()
                .await
                .map_err(map_db_err)?
                .map(|r| r.get::<i64>(0).unwrap_or(0) != 0);
            drop(rows);
            tx.rollback().await?;
            return match enabled_row {
                Some(true) => Err(StorageError::TotpReplay),
                _ => Err(StorageError::InvalidState("账号尚未启用 TOTP".into())),
            };
        }

        // 原子标记恢复码已消费（仅此一步真正销毁恢复码）
        let rc_ok = tx
            .execute(
                "UPDATE recovery_codes SET consumed_at = ?1 \
                 WHERE hash = ?2 AND user_id = ?3 AND consumed_at IS NULL",
                params![now, rc_hash.as_str(), user_id.as_str()],
            )
            .await
            .map_err(map_db_err)?;
        if rc_ok != 1 {
            tx.rollback().await?;
            return Err(StorageError::RecoveryCodeInvalid);
        }

        tx.execute(
            "UPDATE recovery_sessions SET consumed_at = ?1 WHERE token_hash = ?2",
            params![now, session_token_hash],
        )
        .await
        .map_err(map_db_err)?;

        // 递增 auth_epoch 吊销旧会话与旧配对，并刷新未使用的恢复码集合
        tx.execute(
            "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?1",
            [user_id.as_str()],
        )
        .await
        .map_err(map_db_err)?;
        revoke_user_runtime_state_tx(&tx, &user_id).await?;

        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
            [user_id.as_str()],
        )
        .await
        .map_err(map_db_err)?;
        for hash in new_recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (hash, user_id, consumed_at, created_at) VALUES (?1, ?2, NULL, ?3)",
                params![hash.as_str(), user_id.as_str(), now],
            )
            .await
            .map_err(map_db_err)?;
        }

        let updated = fetch_user_by_id_conn(&tx, &user_id)
            .await?
            .ok_or_else(|| StorageError::NotFound("用户不存在".into()))?;
        tx.commit().await?;
        Ok(updated)
    }

    async fn regenerate_recovery_codes(
        &self,
        user_id: &str,
        new_hashes: &[String],
        now: i64,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1 AND consumed_at IS NULL",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;
        for hash in new_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (hash, user_id, consumed_at, created_at) VALUES (?1, ?2, NULL, ?3)",
                params![hash.as_str(), user_id, now],
            )
            .await
            .map_err(map_db_err)?;
        }
        tx.commit().await
    }

    async fn create_web_session(
        &self,
        session: &WebSessionRecord,
        previous_session_hash: Option<&str>,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        if let Some(prev_hash) = previous_session_hash {
            tx.execute("DELETE FROM web_sessions WHERE id_hash = ?1", [prev_hash])
                .await
                .map_err(map_db_err)?;
            // 同一用户重新登录时迁移手机配对归属；切换账号时关闭旧账号的活跃配对
            tx.execute(
                "UPDATE pairings SET phone_hash = ?1 WHERE phone_hash = ?2 AND user_id = ?3 AND status = 'paired'",
                params![session.id_hash.as_str(), prev_hash, session.user_id.as_str()],
            )
            .await
            .map_err(map_db_err)?;
            tx.execute(
                "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
                 WHERE pairing_id IN (SELECT id FROM pairings WHERE phone_hash = ?1 AND user_id <> ?2) AND status = 'approved'",
                params![prev_hash, session.user_id.as_str()],
            )
            .await
            .map_err(map_db_err)?;
            tx.execute(
                "UPDATE pairings SET status = 'closed', pending_desktop_token_cipher = NULL, \
                 vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL \
                 WHERE phone_hash = ?1 AND user_id <> ?2 AND status = 'paired'",
                params![prev_hash, session.user_id.as_str()],
            )
            .await
            .map_err(map_db_err)?;
        }

        tx.execute(
            "INSERT INTO web_sessions (id_hash, user_id, purpose, auth_epoch, csrf_token, approval_proof_hash, approval_proof_exp, created_at, last_seen_at, auth_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                session.id_hash.as_str(),
                session.user_id.as_str(),
                session.purpose.as_str(),
                session.auth_epoch,
                session.csrf_token.as_str(),
                session.approval_proof_hash.as_deref(),
                session.approval_proof_exp,
                session.created_at,
                session.last_seen_at,
                session.auth_at
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.commit().await
    }

    async fn get_web_session(&self, id_hash: &str) -> StorageResult<Option<WebSessionWithUser>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT \
                    s.id_hash, s.user_id, s.purpose, s.auth_epoch, s.csrf_token, \
                    s.approval_proof_hash, s.approval_proof_exp, s.created_at, s.last_seen_at, s.auth_at, \
                    u.id, u.username, u.display_name, u.role, u.enabled, u.auth_epoch, u.handle, \
                    u.vault_kdf_params, u.wrapped_vmk_passphrase, \
                    COALESCE((SELECT t.enabled FROM totp_secrets t WHERE t.user_id = u.id), 0), \
                    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id), \
                    u.created_at \
                 FROM web_sessions s JOIN users u ON u.id = s.user_id \
                 WHERE s.id_hash = ?1",
                [id_hash],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => {
                let session = WebSessionRecord {
                    id_hash: row.get::<String>(0).map_err(map_db_err)?,
                    user_id: row.get::<String>(1).map_err(map_db_err)?,
                    purpose: row.get::<String>(2).map_err(map_db_err)?,
                    auth_epoch: row.get::<i64>(3).map_err(map_db_err)?,
                    csrf_token: row.get::<String>(4).map_err(map_db_err)?,
                    approval_proof_hash: row.get::<Option<String>>(5).map_err(map_db_err)?,
                    approval_proof_exp: row.get::<Option<i64>>(6).map_err(map_db_err)?,
                    created_at: row.get::<i64>(7).map_err(map_db_err)?,
                    last_seen_at: row.get::<i64>(8).map_err(map_db_err)?,
                    auth_at: row.get::<i64>(9).map_err(map_db_err)?,
                };
                let user = row_to_user(&row, 10)?;
                Ok(Some(WebSessionWithUser { session, user }))
            }
            None => Ok(None),
        }
    }

    async fn touch_web_session(&self, id_hash: &str, now: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "UPDATE web_sessions SET last_seen_at = ?1 WHERE id_hash = ?2",
            params![now, id_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn refresh_web_session_auth_at(&self, id_hash: &str, now: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "UPDATE web_sessions SET auth_at = ?1, last_seen_at = ?1 WHERE id_hash = ?2",
            params![now, id_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn set_web_session_approval_proof(
        &self,
        id_hash: &str,
        proof_hash: &str,
        proof_exp: i64,
        auth_at: i64,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "UPDATE web_sessions SET approval_proof_hash = ?1, approval_proof_exp = ?2, auth_at = ?3, last_seen_at = ?3 WHERE id_hash = ?4",
            params![proof_hash, proof_exp, auth_at, id_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn delete_web_session(&self, id_hash: &str, _now: i64) -> StorageResult<Option<String>> {
        let tx = self.begin_write_tx().await?;
        let user_id: Option<String> = {
            let mut rows = tx
                .query(
                    "SELECT user_id FROM web_sessions WHERE id_hash = ?1",
                    [id_hash],
                )
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(r.get::<String>(0).map_err(map_db_err)?),
                None => None,
            }
        };
        tx.execute("DELETE FROM web_sessions WHERE id_hash = ?1", [id_hash])
            .await
            .map_err(map_db_err)?;
        tx.execute(
            "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
             WHERE pairing_id IN (SELECT id FROM pairings WHERE phone_hash = ?1) AND status = 'approved'",
            [id_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.execute(
            "UPDATE pairings SET status = 'closed', pending_desktop_token_cipher = NULL, \
             vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL \
             WHERE phone_hash = ?1 AND status = 'paired'",
            [id_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await?;
        Ok(user_id)
    }

    async fn create_desktop_session(&self, session: &DesktopSessionRecord) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO desktop_sessions (token_hash, user_id, auth_epoch, device_id, device_name, pairing_id, expires_at, created_at, last_seen_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                session.token_hash.as_str(),
                session.user_id.as_str(),
                session.auth_epoch,
                session.device_id.as_str(),
                session.device_name.as_deref(),
                session.pairing_id.as_deref(),
                session.expires_at,
                session.created_at,
                session.last_seen_at
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn get_desktop_session(
        &self,
        token_hash: &str,
    ) -> StorageResult<Option<DesktopSessionWithUser>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT \
                    d.token_hash, d.user_id, d.auth_epoch, d.device_id, d.device_name, \
                    d.pairing_id, d.expires_at, d.created_at, d.last_seen_at, \
                    u.id, u.username, u.display_name, u.role, u.enabled, u.auth_epoch, u.handle, \
                    u.vault_kdf_params, u.wrapped_vmk_passphrase, \
                    COALESCE((SELECT t.enabled FROM totp_secrets t WHERE t.user_id = u.id), 0), \
                    (SELECT COUNT(*) FROM passkeys p WHERE p.user_id = u.id), \
                    u.created_at \
                 FROM desktop_sessions d JOIN users u ON u.id = d.user_id \
                 WHERE d.token_hash = ?1",
                [token_hash],
            )
            .await
            .map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => {
                let session = DesktopSessionRecord {
                    token_hash: row.get::<String>(0).map_err(map_db_err)?,
                    user_id: row.get::<String>(1).map_err(map_db_err)?,
                    auth_epoch: row.get::<i64>(2).map_err(map_db_err)?,
                    device_id: row.get::<String>(3).map_err(map_db_err)?,
                    device_name: row.get::<Option<String>>(4).map_err(map_db_err)?,
                    pairing_id: row.get::<Option<String>>(5).map_err(map_db_err)?,
                    expires_at: row.get::<i64>(6).map_err(map_db_err)?,
                    created_at: row.get::<i64>(7).map_err(map_db_err)?,
                    last_seen_at: row.get::<i64>(8).map_err(map_db_err)?,
                };
                let user = row_to_user(&row, 9)?;
                Ok(Some(DesktopSessionWithUser { session, user }))
            }
            None => Ok(None),
        }
    }

    async fn touch_desktop_session(&self, token_hash: &str, now: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "UPDATE desktop_sessions SET last_seen_at = ?1 WHERE token_hash = ?2",
            params![now, token_hash],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn create_pairing(&self, pairing: &PairingRecord) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO pairings (id, client_hash, qr_hash, phone_hash, user_id, auth_epoch, verification_code, client_public_key, device_name, session_mode, status, ttl_seconds, scan_expires_at, expires_at, last_seen_at, session_approved_until, pending_desktop_token_cipher, vmk_handoff_envelope_json, vmk_handoff_ticket_id, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
            params![
                pairing.id.as_str(),
                pairing.client_hash.as_str(),
                pairing.qr_hash.as_str(),
                pairing.phone_hash.as_deref(),
                pairing.user_id.as_deref(),
                pairing.auth_epoch,
                pairing.verification_code.as_str(),
                pairing.client_public_key.as_str(),
                pairing.device_name.as_deref(),
                session_mode_to_str(pairing.session_mode),
                pairing_status_to_str(pairing.status),
                pairing.ttl_seconds,
                pairing.scan_expires_at,
                pairing.expires_at,
                pairing.last_seen_at,
                pairing.session_approved_until,
                pairing.pending_desktop_token_cipher.as_deref(),
                pairing.vmk_handoff_envelope_json.as_deref(),
                pairing.vmk_handoff_ticket_id.as_deref(),
                pairing.created_at
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await
    }

    async fn get_pairing(&self, pairing_id: &str) -> StorageResult<Option<PairingRecord>> {
        let conn = self.open_read_conn().await?;
        let sql = format!("SELECT {PAIRING_SELECT_COLS} FROM pairings WHERE id = ?1");
        let mut rows = conn.query(&sql, [pairing_id]).await.map_err(map_db_err)?;
        match rows.next().await.map_err(map_db_err)? {
            Some(row) => Ok(Some(row_to_pairing(&row)?)),
            None => Ok(None),
        }
    }

    async fn bind_pairing(
        &self,
        pairing_id: &str,
        user_id: &str,
        auth_epoch: i64,
        phone_session_hash: &str,
        new_expires_at: i64,
        now: i64,
    ) -> StorageResult<PairingRecord> {
        let tx = self.begin_write_tx().await?;
        let sql = format!("SELECT {PAIRING_SELECT_COLS} FROM pairings WHERE id = ?1");
        let existing = {
            let mut rows = tx.query(&sql, [pairing_id]).await.map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(row_to_pairing(&r)?),
                None => None,
            }
        };
        let Some(p) = existing else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("配对会话不存在".into()));
        };
        if p.status != PairingStatus::Pending {
            tx.rollback().await?;
            return Err(StorageError::InvalidState(
                "二维码已处理或配对已结束".into(),
            ));
        }
        if p.expires_at <= now
            || p.scan_expires_at <= now
            || p.last_seen_at <= now - PAIRING_HEARTBEAT_TIMEOUT_SECS
        {
            tx.execute(
                "UPDATE pairings SET status = 'expired' WHERE id = ?1",
                [pairing_id],
            )
            .await
            .map_err(map_db_err)?;
            tx.commit().await?;
            return Err(StorageError::InvalidState("配对二维码已过期".into()));
        }

        let Some(user) = fetch_user_by_id_conn(&tx, user_id).await? else {
            tx.rollback().await?;
            return Err(StorageError::EpochRevoked);
        };
        if !user.enabled || user.auth_epoch != auth_epoch {
            tx.rollback().await?;
            return Err(StorageError::EpochRevoked);
        }

        let affected = tx
            .execute(
                "UPDATE pairings SET status = 'paired', user_id = ?1, auth_epoch = ?2, phone_hash = ?3, expires_at = ?4 \
                 WHERE id = ?5 AND status = 'pending'",
                params![user_id, auth_epoch, phone_session_hash, new_expires_at, pairing_id],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("配对已被其他会话绑定".into()));
        }

        // 绑定成功后立即消耗该会话上的审批证明，防止复用
        tx.execute(
            "UPDATE web_sessions SET approval_proof_hash = NULL, approval_proof_exp = NULL WHERE id_hash = ?1",
            [phone_session_hash],
        )
        .await
        .map_err(map_db_err)?;

        let updated = {
            let mut rows = tx.query(&sql, [pairing_id]).await.map_err(map_db_err)?;
            row_to_pairing(
                &rows
                    .next()
                    .await
                    .map_err(map_db_err)?
                    .ok_or_else(|| StorageError::NotFound("配对会话不存在".into()))?,
            )?
        };
        tx.commit().await?;
        Ok(updated)
    }

    async fn heartbeat_pairing(
        &self,
        pairing_id: &str,
        ticket_cursor: i64,
        page_limit: u32,
        now: i64,
    ) -> StorageResult<PairingHeartbeatOutput> {
        let tx = self.begin_write_tx().await?;
        let sql = format!("SELECT {PAIRING_SELECT_COLS} FROM pairings WHERE id = ?1");
        let existing = {
            let mut rows = tx.query(&sql, [pairing_id]).await.map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(row_to_pairing(&r)?),
                None => None,
            }
        };
        let Some(mut pairing) = existing else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("配对会话不存在".into()));
        };

        let mut effective_status = pairing.status;
        if matches!(
            effective_status,
            PairingStatus::Pending | PairingStatus::Paired
        ) && (pairing.expires_at <= now
            || pairing.last_seen_at <= now - PAIRING_HEARTBEAT_TIMEOUT_SECS)
        {
            effective_status = PairingStatus::Expired;
            tx.execute(
                "UPDATE pairings SET status = 'expired', pending_desktop_token_cipher = NULL, \
                 vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL WHERE id = ?1",
                [pairing_id],
            )
            .await
            .map_err(map_db_err)?;
            pairing.status = PairingStatus::Expired;
            pairing.pending_desktop_token_cipher = None;
            pairing.vmk_handoff_envelope_json = None;
            pairing.vmk_handoff_ticket_id = None;
        }

        let mut user_opt = None;
        if effective_status == PairingStatus::Paired {
            if let Some(ref uid) = pairing.user_id {
                let u = fetch_user_by_id_conn(&tx, uid).await?;
                match u {
                    Some(u) if u.enabled && u.auth_epoch == pairing.auth_epoch => {
                        user_opt = Some(u);
                    }
                    _ => {
                        effective_status = PairingStatus::Revoked;
                        tx.execute(
                            "UPDATE pairings SET status = 'revoked', pending_desktop_token_cipher = NULL, \
                             vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL WHERE id = ?1",
                            [pairing_id],
                        )
                        .await
                        .map_err(map_db_err)?;
                        tx.execute(
                            "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
                             WHERE pairing_id = ?1 AND status = 'approved'",
                            [pairing_id],
                        )
                        .await
                        .map_err(map_db_err)?;
                        pairing.status = PairingStatus::Revoked;
                        pairing.pending_desktop_token_cipher = None;
                        pairing.vmk_handoff_envelope_json = None;
                        pairing.vmk_handoff_ticket_id = None;
                    }
                }
            } else {
                effective_status = PairingStatus::Revoked;
            }
        }

        let mut popped_desktop_token_cipher = None;
        let mut popped_vmk_handoff_envelope_json = None;
        let mut popped_vmk_handoff_ticket_id = None;

        if matches!(
            effective_status,
            PairingStatus::Pending | PairingStatus::Paired
        ) {
            if effective_status == PairingStatus::Paired
                && (pairing.pending_desktop_token_cipher.is_some()
                    || pairing.vmk_handoff_envelope_json.is_some())
            {
                popped_desktop_token_cipher = pairing.pending_desktop_token_cipher.take();
                popped_vmk_handoff_envelope_json = pairing.vmk_handoff_envelope_json.take();
                popped_vmk_handoff_ticket_id = pairing.vmk_handoff_ticket_id.take();

                // 若附带一次性 VMK 交接信封，记录已领取元票据方便桌面端从标准 state.tickets 读取 ticket_id
                if popped_vmk_handoff_envelope_json.is_some()
                    && let Some(ref tid) = popped_vmk_handoff_ticket_id
                {
                    let uname = user_opt
                        .as_ref()
                        .map(|u| u.username.as_str())
                        .unwrap_or("owner");
                    let _ = tx
                        .execute(
                            "INSERT OR IGNORE INTO pair_tickets \
                             (id, pairing_id, batch_id, host_id, phone_cred_ref, host_name, host, port, username, domain, status, session_state, error_code, envelope_json, expires_at, created_at) \
                             VALUES (?1, ?2, NULL, NULL, '__vmk_handoff__', '__vmk_handoff__', 'vmk-handoff', 1, ?3, NULL, 'claimed', 'ended', NULL, NULL, ?4, ?5)",
                            params![tid.as_str(), pairing_id, uname, now + 90, now],
                        )
                        .await;
                }

                tx.execute(
                    "UPDATE pairings SET last_seen_at = ?1, pending_desktop_token_cipher = NULL, \
                     vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL WHERE id = ?2",
                    params![now, pairing_id],
                )
                .await
                .map_err(map_db_err)?;
            } else {
                tx.execute(
                    "UPDATE pairings SET last_seen_at = ?1 WHERE id = ?2",
                    params![now, pairing_id],
                )
                .await
                .map_err(map_db_err)?;
            }
            pairing.last_seen_at = now;
        }

        let (tickets, next_ticket_cursor) =
            fetch_tickets_paginated_conn(&tx, pairing_id, ticket_cursor, page_limit, now).await?;
        tx.commit().await?;

        Ok(PairingHeartbeatOutput {
            pairing,
            effective_status,
            popped_desktop_token_cipher,
            popped_vmk_handoff_envelope_json,
            popped_vmk_handoff_ticket_id,
            user: user_opt,
            tickets,
            next_ticket_cursor,
        })
    }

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
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        let affected = tx
            .execute(
                "UPDATE pairings \
                 SET session_approved_until = ?1, pending_desktop_token_cipher = ?2, \
                     vmk_handoff_envelope_json = ?3, vmk_handoff_ticket_id = ?4, \
                     expires_at = MAX(expires_at, ?1) \
                 WHERE id = ?5 AND user_id = ?6 AND auth_epoch = ?7 AND status = 'paired' AND expires_at > ?8",
                params![
                    approved_until,
                    pending_token_cipher,
                    vmk_envelope_json,
                    handoff_ticket_id,
                    pairing_id,
                    user_id,
                    auth_epoch,
                    now
                ],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            tx.rollback().await?;
            return Err(StorageError::InvalidState(
                "配对会话已结束、过期或认证已撤销".into(),
            ));
        }

        tx.execute(
            "INSERT INTO desktop_sessions (token_hash, user_id, auth_epoch, device_id, device_name, pairing_id, expires_at, created_at, last_seen_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                desktop_session.token_hash.as_str(),
                desktop_session.user_id.as_str(),
                desktop_session.auth_epoch,
                desktop_session.device_id.as_str(),
                desktop_session.device_name.as_deref(),
                desktop_session.pairing_id.as_deref(),
                desktop_session.expires_at,
                desktop_session.created_at,
                desktop_session.last_seen_at
            ],
        )
        .await
        .map_err(map_db_err)?;

        tx.commit().await
    }

    async fn approve_pairing_batch(
        &self,
        pairing_id: &str,
        tickets: &[NewPairTicketRecord],
        now: i64,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        let pairing_ok = {
            let mut rows = tx
                .query(
                    "SELECT id FROM pairings WHERE id = ?1 AND status = 'paired' AND expires_at > ?2",
                    params![pairing_id, now],
                )
                .await
                .map_err(map_db_err)?;
            rows.next().await.map_err(map_db_err)?.is_some()
        };
        if !pairing_ok {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("配对会话已结束或已过期".into()));
        }

        for t in tickets {
            let mut dup = tx
                .query("SELECT id FROM pair_tickets WHERE id = ?1", [t.id.as_str()])
                .await
                .map_err(map_db_err)?;
            if dup.next().await.map_err(map_db_err)?.is_some() {
                drop(dup);
                tx.rollback().await?;
                return Err(StorageError::TicketReplay);
            }
            drop(dup);

            tx.execute(
                "INSERT INTO pair_tickets \
                 (id, pairing_id, batch_id, host_id, phone_cred_ref, host_name, host, port, username, domain, status, session_state, error_code, envelope_json, expires_at, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'approved', 'pending', NULL, ?11, ?12, ?13)",
                params![
                    t.id.as_str(),
                    pairing_id,
                    t.batch_id.as_deref(),
                    t.host_id.as_deref(),
                    t.phone_cred_ref.as_deref(),
                    t.host_name.as_str(),
                    t.host.as_str(),
                    i64::from(t.port),
                    t.username.as_str(),
                    t.domain.as_deref(),
                    t.envelope_json.as_str(),
                    t.expires_at,
                    t.created_at
                ],
            )
            .await
            .map_err(map_db_err)?;
        }

        tx.commit().await
    }

    async fn claim_ticket(
        &self,
        pairing_id: &str,
        ticket_id: &str,
        now: i64,
    ) -> StorageResult<ClaimedTicketOutput> {
        let tx = self.begin_write_tx().await?;

        // 先校验所属配对与用户 auth_epoch 是否有效
        let pairing_sql = format!("SELECT {PAIRING_SELECT_COLS} FROM pairings WHERE id = ?1");
        let pairing = {
            let mut rows = tx
                .query(&pairing_sql, [pairing_id])
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(row_to_pairing(&r)?),
                None => None,
            }
        };
        let Some(p) = pairing else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("配对会话不存在".into()));
        };
        if p.status != PairingStatus::Paired
            || p.expires_at <= now
            || p.last_seen_at <= now - PAIRING_HEARTBEAT_TIMEOUT_SECS
        {
            tx.rollback().await?;
            return Err(StorageError::InvalidState("配对已结束或已过期".into()));
        }
        if let Some(ref uid) = p.user_id {
            let u = fetch_user_by_id_conn(&tx, uid).await?;
            if !u.is_some_and(|u| u.enabled && u.auth_epoch == p.auth_epoch) {
                tx.execute(
                    "UPDATE pairings SET status = 'revoked', pending_desktop_token_cipher = NULL, \
                     vmk_handoff_envelope_json = NULL, vmk_handoff_ticket_id = NULL WHERE id = ?1",
                    [pairing_id],
                )
                .await
                .map_err(map_db_err)?;
                tx.execute(
                    "UPDATE pair_tickets SET status = 'cancelled', session_state = 'ended', envelope_json = NULL \
                     WHERE pairing_id = ?1 AND status = 'approved'",
                    [pairing_id],
                )
                .await
                .map_err(map_db_err)?;
                tx.commit().await?;
                return Err(StorageError::EpochRevoked);
            }
        } else {
            tx.rollback().await?;
            return Err(StorageError::EpochRevoked);
        }

        let ticket_sql = format!(
            "SELECT {TICKET_SELECT_COLS} FROM pair_tickets WHERE id = ?1 AND pairing_id = ?2"
        );
        let found = {
            let mut rows = tx
                .query(&ticket_sql, params![ticket_id, pairing_id])
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some(row_to_ticket(&r)?),
                None => None,
            }
        };
        let Some(mut ticket) = found else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("审批票据不存在".into()));
        };

        if ticket.status == TicketStatus::Claimed {
            tx.rollback().await?;
            return Err(StorageError::TicketAlreadyClaimed);
        }
        if ticket.status != TicketStatus::Approved {
            tx.rollback().await?;
            return Err(StorageError::InvalidState(
                "审批票据已取消或不可领取".into(),
            ));
        }
        if ticket.expires_at <= now {
            tx.execute(
                "UPDATE pair_tickets SET status = 'expired', session_state = 'ended', envelope_json = NULL \
                 WHERE id = ?1 AND pairing_id = ?2",
                params![ticket_id, pairing_id],
            )
            .await
            .map_err(map_db_err)?;
            tx.commit().await?;
            return Err(StorageError::TicketExpired);
        }

        // 条件原子抢占：仅允许单次成功并在消费瞬间擦除数据库 envelope_json！
        let affected = tx
            .execute(
                "UPDATE pair_tickets SET status = 'claimed', session_state = 'connecting', envelope_json = NULL \
                 WHERE id = ?1 AND pairing_id = ?2 AND status = 'approved' AND expires_at > ?3",
                params![ticket_id, pairing_id, now],
            )
            .await
            .map_err(map_db_err)?;
        if affected != 1 {
            tx.rollback().await?;
            return Err(StorageError::TicketAlreadyClaimed);
        }

        tx.commit().await?;
        let envelope_json = ticket.envelope_json.take();
        ticket.status = TicketStatus::Claimed;
        ticket.session_state = TicketSessionState::Connecting;
        Ok(ClaimedTicketOutput {
            ticket,
            envelope_json,
        })
    }

    async fn report_ticket_state(
        &self,
        pairing_id: &str,
        ticket_id: &str,
        session_state: TicketSessionState,
        error_code: Option<&str>,
    ) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        let existing = {
            let mut rows = tx
                .query(
                    "SELECT status, session_state FROM pair_tickets WHERE id = ?1 AND pairing_id = ?2",
                    params![ticket_id, pairing_id],
                )
                .await
                .map_err(map_db_err)?;
            match rows.next().await.map_err(map_db_err)? {
                Some(r) => Some((
                    str_to_ticket_status(&r.get::<String>(0).map_err(map_db_err)?)?,
                    str_to_ticket_session_state(&r.get::<String>(1).map_err(map_db_err)?)?,
                )),
                None => None,
            }
        };
        let Some((status, current_state)) = existing else {
            tx.rollback().await?;
            return Err(StorageError::NotFound("审批票据不存在".into()));
        };
        if matches!(
            current_state,
            TicketSessionState::Ended | TicketSessionState::Failed
        ) {
            tx.commit().await?;
            return Ok(());
        }
        if session_state == TicketSessionState::Connected && status != TicketStatus::Claimed {
            tx.rollback().await?;
            return Err(StorageError::InvalidState(
                "票据尚未领取，无法标记为已连接".into(),
            ));
        }

        let wipe_envelope = matches!(
            session_state,
            TicketSessionState::Ended | TicketSessionState::Failed
        );
        if wipe_envelope {
            tx.execute(
                "UPDATE pair_tickets \
                 SET session_state = ?1, error_code = ?2, \
                     status = CASE WHEN status = 'approved' THEN 'cancelled' ELSE status END, \
                     envelope_json = NULL \
                 WHERE id = ?3 AND pairing_id = ?4",
                params![
                    ticket_session_state_to_str(session_state),
                    error_code,
                    ticket_id,
                    pairing_id
                ],
            )
            .await
            .map_err(map_db_err)?;
        } else {
            tx.execute(
                "UPDATE pair_tickets SET session_state = ?1, error_code = ?2 \
                 WHERE id = ?3 AND pairing_id = ?4",
                params![
                    ticket_session_state_to_str(session_state),
                    error_code,
                    ticket_id,
                    pairing_id
                ],
            )
            .await
            .map_err(map_db_err)?;
        }
        tx.commit().await
    }

    async fn close_pairing(&self, pairing_id: &str, _now: i64) -> StorageResult<()> {
        let tx = self.begin_write_tx().await?;
        close_pairing_tx(&tx, pairing_id).await?;
        tx.commit().await
    }

    async fn list_active_pairings_for_user(
        &self,
        user_id: &str,
        now: i64,
    ) -> StorageResult<Vec<PairingRecord>> {
        let conn = self.open_read_conn().await?;
        let sql = format!(
            "SELECT {PAIRING_SELECT_COLS} FROM pairings \
             WHERE user_id = ?1 AND status = 'paired' AND expires_at > ?2 AND last_seen_at > ?3 \
             ORDER BY created_at DESC LIMIT 64"
        );
        let mut rows = conn
            .query(
                &sql,
                params![user_id, now, now - PAIRING_HEARTBEAT_TIMEOUT_SECS],
            )
            .await
            .map_err(map_db_err)?;
        let mut list = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            list.push(row_to_pairing(&row)?);
        }
        Ok(list)
    }

    async fn list_tickets_for_pairing(
        &self,
        pairing_id: &str,
        cursor: i64,
        limit: u32,
        now: i64,
    ) -> StorageResult<(Vec<PairTicketRecord>, i64)> {
        let conn = self.open_read_conn().await?;
        fetch_tickets_paginated_conn(&conn, pairing_id, cursor, limit, now).await
    }

    async fn get_vault_changes(
        &self,
        user_id: &str,
        since: i64,
        limit: u32,
    ) -> StorageResult<(Vec<VaultItemRecord>, i64, bool)> {
        let conn = self.open_read_conn().await?;
        let clamped = limit.clamp(1, 500) as usize;
        let query_limit = (clamped + 1) as i64;
        let mut rows = conn
            .query(
                "SELECT id, user_id, item_type, version, ciphertext_b64, nonce_b64, deleted, updated_at, sync_seq \
                 FROM vault_items \
                 WHERE user_id = ?1 AND sync_seq > ?2 \
                 ORDER BY sync_seq ASC LIMIT ?3",
                params![user_id, since, query_limit],
            )
            .await
            .map_err(map_db_err)?;

        let mut items = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            items.push(VaultItemRecord {
                id: row.get::<String>(0).map_err(map_db_err)?,
                user_id: row.get::<String>(1).map_err(map_db_err)?,
                item_type: str_to_vault_item_type(&row.get::<String>(2).map_err(map_db_err)?)?,
                version: row.get::<i64>(3).map_err(map_db_err)?,
                ciphertext_b64: row.get::<String>(4).map_err(map_db_err)?,
                nonce_b64: row.get::<String>(5).map_err(map_db_err)?,
                deleted: row.get::<i64>(6).map_err(map_db_err)? != 0,
                updated_at: row.get::<i64>(7).map_err(map_db_err)?,
                sync_seq: row.get::<i64>(8).map_err(map_db_err)?,
            });
        }

        let has_more = items.len() > clamped;
        if has_more {
            items.truncate(clamped);
        }
        let next_since = items.last().map(|it| it.sync_seq).unwrap_or(since);
        Ok((items, next_since, has_more))
    }

    async fn push_vault_items(
        &self,
        user_id: &str,
        items: &[VaultPushInputItem],
        now: i64,
    ) -> StorageResult<VaultPushOutcome> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT OR IGNORE INTO vault_sync_counters (user_id, last_seq) VALUES (?1, 0)",
            [user_id],
        )
        .await
        .map_err(map_db_err)?;

        let mut latest_seq: i64 = {
            let mut rows = tx
                .query(
                    "SELECT last_seq FROM vault_sync_counters WHERE user_id = ?1",
                    [user_id],
                )
                .await
                .map_err(map_db_err)?;
            rows.next()
                .await
                .map_err(map_db_err)?
                .map(|r| r.get::<i64>(0).unwrap_or(0))
                .unwrap_or(0)
        };

        let mut accepted = Vec::new();
        let mut conflicts = Vec::new();

        for item in items {
            let existing = {
                let mut rows = tx
                    .query(
                        "SELECT id, user_id, item_type, version, ciphertext_b64, nonce_b64, deleted, updated_at, sync_seq \
                         FROM vault_items WHERE user_id = ?1 AND id = ?2",
                        params![user_id, item.id.as_str()],
                    )
                    .await
                    .map_err(map_db_err)?;
                match rows.next().await.map_err(map_db_err)? {
                    Some(row) => Some(VaultItemRecord {
                        id: row.get::<String>(0).map_err(map_db_err)?,
                        user_id: row.get::<String>(1).map_err(map_db_err)?,
                        item_type: str_to_vault_item_type(
                            &row.get::<String>(2).map_err(map_db_err)?,
                        )?,
                        version: row.get::<i64>(3).map_err(map_db_err)?,
                        ciphertext_b64: row.get::<String>(4).map_err(map_db_err)?,
                        nonce_b64: row.get::<String>(5).map_err(map_db_err)?,
                        deleted: row.get::<i64>(6).map_err(map_db_err)? != 0,
                        updated_at: row.get::<i64>(7).map_err(map_db_err)?,
                        sync_seq: row.get::<i64>(8).map_err(map_db_err)?,
                    }),
                    None => None,
                }
            };

            match existing {
                None => {
                    if item.expected_version == 0 {
                        latest_seq += 1;
                        let new_version = 1;
                        tx.execute(
                            "INSERT INTO vault_items (id, user_id, item_type, version, ciphertext_b64, nonce_b64, deleted, updated_at, sync_seq) \
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                            params![
                                item.id.as_str(),
                                user_id,
                                vault_item_type_to_str(item.item_type),
                                new_version,
                                item.ciphertext_b64.as_str(),
                                item.nonce_b64.as_str(),
                                i64::from(item.deleted),
                                now,
                                latest_seq
                            ],
                        )
                        .await
                        .map_err(map_db_err)?;
                        accepted.push(VaultItemRecord {
                            id: item.id.clone(),
                            user_id: user_id.to_string(),
                            item_type: item.item_type,
                            version: new_version,
                            ciphertext_b64: item.ciphertext_b64.clone(),
                            nonce_b64: item.nonce_b64.clone(),
                            deleted: item.deleted,
                            updated_at: now,
                            sync_seq: latest_seq,
                        });
                    } else {
                        // 客户端声称更新已有条目但服务端不存在，返回版本号 0 冲突墓碑视图
                        conflicts.push(VaultConflictRecord {
                            id: item.id.clone(),
                            expected_version: item.expected_version,
                            server_item: VaultItemRecord {
                                id: item.id.clone(),
                                user_id: user_id.to_string(),
                                item_type: item.item_type,
                                version: 0,
                                ciphertext_b64: String::new(),
                                nonce_b64: String::new(),
                                deleted: true,
                                updated_at: now,
                                sync_seq: latest_seq,
                            },
                        });
                    }
                }
                Some(server_item) => {
                    if server_item.version == item.expected_version {
                        latest_seq += 1;
                        let new_version = server_item.version + 1;
                        tx.execute(
                            "UPDATE vault_items \
                             SET item_type = ?1, version = ?2, ciphertext_b64 = ?3, nonce_b64 = ?4, deleted = ?5, updated_at = ?6, sync_seq = ?7 \
                             WHERE user_id = ?8 AND id = ?9 AND version = ?10",
                            params![
                                vault_item_type_to_str(item.item_type),
                                new_version,
                                item.ciphertext_b64.as_str(),
                                item.nonce_b64.as_str(),
                                i64::from(item.deleted),
                                now,
                                latest_seq,
                                user_id,
                                item.id.as_str(),
                                item.expected_version
                            ],
                        )
                        .await
                        .map_err(map_db_err)?;
                        accepted.push(VaultItemRecord {
                            id: item.id.clone(),
                            user_id: user_id.to_string(),
                            item_type: item.item_type,
                            version: new_version,
                            ciphertext_b64: item.ciphertext_b64.clone(),
                            nonce_b64: item.nonce_b64.clone(),
                            deleted: item.deleted,
                            updated_at: now,
                            sync_seq: latest_seq,
                        });
                    } else {
                        conflicts.push(VaultConflictRecord {
                            id: item.id.clone(),
                            expected_version: item.expected_version,
                            server_item,
                        });
                    }
                }
            }
        }

        tx.execute(
            "UPDATE vault_sync_counters SET last_seq = ?1 WHERE user_id = ?2",
            params![latest_seq, user_id],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await?;

        Ok(VaultPushOutcome {
            accepted,
            conflicts,
            latest_seq,
        })
    }

    async fn list_phone_vault_refs(
        &self,
        user_id: &str,
    ) -> StorageResult<Vec<PhoneVaultRefRecord>> {
        let conn = self.open_read_conn().await?;
        let mut rows = conn
            .query(
                "SELECT id, user_id, display_name, host, port, username, domain, updated_at \
                 FROM phone_vault_refs WHERE user_id = ?1 ORDER BY display_name ASC, id ASC",
                [user_id],
            )
            .await
            .map_err(map_db_err)?;
        let mut refs = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            let port_i64 = row.get::<i64>(4).map_err(map_db_err)?;
            let port = u16::try_from(port_i64).map_err(|_| {
                StorageError::Backend(format!("手机 Vault 索引端口越界: {port_i64}"))
            })?;
            refs.push(PhoneVaultRefRecord {
                id: row.get::<String>(0).map_err(map_db_err)?,
                user_id: row.get::<String>(1).map_err(map_db_err)?,
                display_name: row.get::<String>(2).map_err(map_db_err)?,
                host: row.get::<String>(3).map_err(map_db_err)?,
                port,
                username: row.get::<String>(5).map_err(map_db_err)?,
                domain: row.get::<Option<String>>(6).map_err(map_db_err)?,
                updated_at: row.get::<i64>(7).map_err(map_db_err)?,
            });
        }
        Ok(refs)
    }

    async fn upsert_phone_vault_ref(
        &self,
        record: &PhoneVaultRefRecord,
    ) -> StorageResult<PhoneVaultRefRecord> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO phone_vault_refs (id, user_id, display_name, host, port, username, domain, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
             ON CONFLICT(user_id, id) DO UPDATE SET \
                display_name = excluded.display_name, \
                host = excluded.host, \
                port = excluded.port, \
                username = excluded.username, \
                domain = excluded.domain, \
                updated_at = excluded.updated_at",
            params![
                record.id.as_str(),
                record.user_id.as_str(),
                record.display_name.as_str(),
                record.host.as_str(),
                i64::from(record.port),
                record.username.as_str(),
                record.domain.as_deref(),
                record.updated_at
            ],
        )
        .await
        .map_err(map_db_err)?;
        tx.commit().await?;
        Ok(record.clone())
    }

    async fn delete_phone_vault_ref(&self, user_id: &str, ref_id: &str) -> StorageResult<bool> {
        let tx = self.begin_write_tx().await?;
        let affected = tx
            .execute(
                "DELETE FROM phone_vault_refs WHERE user_id = ?1 AND id = ?2",
                params![user_id, ref_id],
            )
            .await
            .map_err(map_db_err)?;
        tx.commit().await?;
        Ok(affected > 0)
    }

    async fn check_rate_limit(
        &self,
        scope: &str,
        client_key: &str,
        max_requests: u32,
        window_secs: i64,
        now: i64,
    ) -> StorageResult<RateLimitDecision> {
        let window = window_secs.max(1);
        let window_start = (now / window) * window;
        let expires_at = window_start + window;
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO rate_limits (scope, client_key, window_start, count, expires_at) \
             VALUES (?1, ?2, ?3, 1, ?4) \
             ON CONFLICT(scope, client_key, window_start) DO UPDATE SET count = count + 1",
            params![scope, client_key, window_start, expires_at],
        )
        .await
        .map_err(map_db_err)?;

        let count: u32 = {
            let mut rows = tx
                .query(
                    "SELECT count FROM rate_limits WHERE scope = ?1 AND client_key = ?2 AND window_start = ?3",
                    params![scope, client_key, window_start],
                )
                .await
                .map_err(map_db_err)?;
            rows.next()
                .await
                .map_err(map_db_err)?
                .map(|r| r.get::<i64>(0).unwrap_or(0) as u32)
                .unwrap_or(1)
        };
        tx.commit().await?;

        Ok(RateLimitDecision {
            allowed: count <= max_requests,
            current_count: count,
            retry_after_secs: (expires_at - now).max(1) as u64,
        })
    }

    async fn insert_audit_log(&self, entry: &NewAuditLogRecord) -> StorageResult<i64> {
        let tx = self.begin_write_tx().await?;
        tx.execute(
            "INSERT INTO audit_logs (action, actor_user_id, actor_username, target_id, remote_ip, detail, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.action.as_str(),
                entry.actor_user_id.as_deref(),
                entry.actor_username.as_deref(),
                entry.target_id.as_deref(),
                entry.remote_ip.as_deref(),
                entry.detail.as_deref(),
                entry.created_at
            ],
        )
        .await
        .map_err(map_db_err)?;
        let id = tx.last_insert_rowid();
        tx.commit().await?;
        Ok(id)
    }

    async fn query_audit_logs(
        &self,
        filter: &AuditLogFilter,
    ) -> StorageResult<(Vec<AuditLogRecord>, Option<i64>)> {
        let conn = self.open_read_conn().await?;
        let mut sql = String::from(
            "SELECT id, action, actor_user_id, actor_username, target_id, remote_ip, detail, created_at \
             FROM audit_logs WHERE 1=1",
        );
        let mut values: Vec<Value> = Vec::new();
        let mut idx = 1usize;

        if let Some(ref action) = filter.action {
            sql.push_str(&format!(" AND action = ?{idx}"));
            values.push(Value::Text(action.clone()));
            idx += 1;
        }
        if let Some(ref actor_id) = filter.actor_user_id {
            sql.push_str(&format!(" AND actor_user_id = ?{idx}"));
            values.push(Value::Text(actor_id.clone()));
            idx += 1;
        }
        if let Some(before_id) = filter.before_id {
            sql.push_str(&format!(" AND id < ?{idx}"));
            values.push(Value::Integer(before_id));
            idx += 1;
        }
        if let Some(since_ts) = filter.since_ts {
            sql.push_str(&format!(" AND created_at >= ?{idx}"));
            values.push(Value::Integer(since_ts));
            idx += 1;
        }
        if let Some(until_ts) = filter.until_ts {
            sql.push_str(&format!(" AND created_at <= ?{idx}"));
            values.push(Value::Integer(until_ts));
            idx += 1;
        }

        let limit = filter.limit.clamp(1, 200) as usize;
        sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{idx}"));
        values.push(Value::Integer((limit + 1) as i64));

        let mut rows = conn
            .query(&sql, libsql::params_from_iter(values))
            .await
            .map_err(map_db_err)?;

        let mut entries = Vec::new();
        while let Some(row) = rows.next().await.map_err(map_db_err)? {
            entries.push(AuditLogRecord {
                id: row.get::<i64>(0).map_err(map_db_err)?,
                action: row.get::<String>(1).map_err(map_db_err)?,
                actor_user_id: row.get::<Option<String>>(2).map_err(map_db_err)?,
                actor_username: row.get::<Option<String>>(3).map_err(map_db_err)?,
                target_id: row.get::<Option<String>>(4).map_err(map_db_err)?,
                remote_ip: row.get::<Option<String>>(5).map_err(map_db_err)?,
                detail: row.get::<Option<String>>(6).map_err(map_db_err)?,
                created_at: row.get::<i64>(7).map_err(map_db_err)?,
            });
        }

        let has_more = entries.len() > limit;
        if has_more {
            entries.truncate(limit);
        }
        let next_before_id = if has_more {
            entries.last().map(|e| e.id)
        } else {
            None
        };
        Ok((entries, next_before_id))
    }
}
