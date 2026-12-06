//! OwnCore.RDP 桌面端双模式保险库（云端 E2EE 同步 / 本地离线加密库 / 公共机零落地访客模式）。
//!
//! 模块划分：
//! - [`error`]：统一错误类型与公共机零落地写盘门禁；
//! - [`manager`]：三运行态内存资产管理器、继承解析、锁定原地清零；
//! - [`local_store`]：个人机本地离线加密库（`.ocdb`）Argon2id + AES-256-GCM 原子持久化；
//! - [`batch_edit`]：复刻 RDM 招牌多选局部批量编辑（`BatchFieldState` 与 `（多个值）`）；
//! - [`api_client`]：控制面无状态 HTTP 客户端（支持调用方注入 `reqwest::Client`、P-256 扫码配对、端到端信封解封、TOTP 解锁）；
//! - [`sync`]：云端零知识 E2EE 双向增量同步与 `409 Conflict` 三方冲突解决；
//! - [`import`]：剪贴板正则查找替换解析（复刻 `formImport.cs`）、RFC-4180 CSV 与微软 `.rdp` 文件导入；
//! - [`export`]：`.ocbackup` 加密备份包导出/还原与默认脱敏 CSV 导出；
//! - [`backup`]：按载荷 SHA-256 自动去重的定时/变更加密快照管理器与保留裁剪。

pub mod api_client;
pub mod backup;
pub mod batch_edit;
pub mod error;
pub mod export;
pub mod import;
pub mod local_store;
pub mod manager;
pub mod sync;

pub use api_client::{
    ActivePairingSession, ClaimedRdpTicket, ControlPlaneClient, ControlPlaneTransport,
    DEFAULT_VMK_HANDOFF_TICKET_ID, HeartbeatOutcome, HttpRequestData, HttpResponseData,
    ReqwestTransport, TransportFuture, VMK_HANDOFF_CRED_REF, VaultPushOutcome,
    build_default_http_client, build_pairing_qr_url, build_system_proxy_http_client,
    to_crypto_envelope, to_protocol_envelope,
};
pub use backup::{
    BackupManager, BackupSnapshotMetadata, DEFAULT_BACKUP_RETENTION, DEFAULT_BACKUPS_REL_DIR,
    SnapshotWriteOutcome,
};
pub use batch_edit::{
    BatchEditSummary, BatchFieldState, BatchHostEditor, BatchRdpOverrideState,
    MULTI_VALUE_PLACEHOLDER,
};
pub use error::{VaultError, VaultResult, ensure_disk_write_allowed};
pub use export::{
    BACKUP_AEAD_ALGORITHM, BackupInspectInfo, CSV_REDACTED_PASSWORD_PLACEHOLDER, CsvExportOptions,
    MAX_BACKUP_FILE_BYTES, OcBackupExportOptions, OcBackupPackage, compute_snapshot_content_sha256,
    export_csv_bytes, export_csv_to_file, export_ocbackup_bytes, export_ocbackup_to_file,
    from_protocol_kdf, inspect_ocbackup_bytes, inspect_ocbackup_file, restore_ocbackup_bytes,
    restore_ocbackup_from_file, to_protocol_kdf,
};
pub use import::{
    ClipboardParseOptions, ClipboardPreview, DEFAULT_MAX_CELL_CHARS, DEFAULT_MAX_IMPORT_COLUMNS,
    DuplicatePolicy, DuplicateSummary, FindReplaceOptions, ImportFieldTarget, ImportOutcome,
    ImportedHostDraft, ParsedCellSegment, apply_find_replace, import_from_clipboard_preview,
    import_from_csv, import_from_csv_with_mapping, import_from_rdp_bytes, import_from_rdp_file,
    import_from_rdp_files, map_csv_header_to_target, parse_clipboard_preview,
    unescape_control_tokens,
};
pub use local_store::{
    DEFAULT_LOCAL_VAULT_REL_PATH, LOCAL_VAULT_FORMAT_VERSION, LOCAL_VAULT_MAGIC, LocalVaultFile,
    LocalVaultPayload, LocalVaultStore, MAX_LOCAL_VAULT_FILE_BYTES, OpenedLocalVault,
    PendingSyncOp,
};
pub use manager::{
    CommitImportReport, VAULT_SETTINGS_ITEM_ID, VAULT_SNAPSHOT_SCHEMA_VERSION, VaultManager,
};
pub use owncore_protocol::VaultRuntimeMode;
pub use sync::{
    ConflictResolution, DEFAULT_SYNC_PAGE_LIMIT, DecryptedVaultItem, FullSyncReport,
    PullSyncReport, PushSyncReport, SyncConflict, VaultSyncEngine, decrypt_vault_ciphertext,
    encrypt_push_item,
};
