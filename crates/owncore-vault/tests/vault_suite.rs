//! `owncore-vault` 全面单元与集成测试套件。
//!
//! 覆盖项：
//! 1. 三种运行态（CloudSession / LocalOffline / GuestZeroDisk）切换与 GuestZeroDisk 绝对零写盘证明；
//! 2. LocalOffline `.ocdb` 加密原子写盘、重开解密、口令错误拒收、AAD/密文篡改拒收与改密；
//! 3. BatchHostEditor `（多个值）` 局部覆盖、多选主机地址只读保护与快捷批量操作；
//! 4. 剪贴板正则查找替换（含 `\x09`/`\x0D`/`\x0A`）、RFC-4180 CSV、微软 `.rdp`（UTF-8/UTF-16LE）导入与去重；
//! 5. `.ocbackup` 加密备份还原、防篡改校验、默认脱敏 CSV 导出与 SHA-256 去重快照及保留裁剪；
//! 6. 基于 `tokio::net::TcpListener` 的本地 Mock 控制面服务：配对/二维码组装/游标心跳/信封解封（RDP + VMK）、
//!    TOTP 解锁、phone-refs CRUD、云端 E2EE 推送/分页拉取以及 HTTP `409 Conflict` 三种合并策略全验证。

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use owncore_crypto::{
    Argon2idParams, CryptoError, KdfParams as CryptoKdfParams, RdpCredentialEnvelope, SecretString,
    VaultKeyHandoffEnvelope, VaultMasterKey, decode_base64url, encode_base64url,
    encrypt_rdp_credential_envelope, encrypt_vmk_handoff_envelope,
};
use owncore_protocol::{
    ApiEnvelope, ApiError, AudioRedirectionMode, BuiltInColumnKind, ClaimTicketRequest,
    ClaimTicketResponse, ColorDepth, ColumnDef, CreatePairingRequest, CreatePairingResponse,
    CredentialSource, ErrorCode, GroupEntry, HostEntry, HostMark, PairTicketSummary,
    PairingHeartbeatRequest, PairingHeartbeatResponse, PairingSessionMode, PairingState,
    PairingStatus, PhoneVaultRef, ProxyBinding, RdpDisplayMode, RdpOptionsOverride,
    ReportTicketRequest, ResolvedProxyTarget, SecurityTier, SensitiveString, TicketSessionState,
    TicketStatus, TotpUnlockRequest, TotpUnlockResponse, UserRole, UserSummary,
    VaultChangesResponse, VaultConflictItem, VaultItemCiphertext, VaultPushRequest,
    VaultPushResponse, VaultRuntimeMode, VaultSettings, VaultSnapshot,
};
use owncore_vault::{
    BACKUP_AEAD_ALGORITHM, BackupManager, BatchFieldState, BatchRdpOverrideState,
    CSV_REDACTED_PASSWORD_PLACEHOLDER, ClipboardParseOptions, ConflictResolution,
    ControlPlaneClient, ControlPlaneTransport, CsvExportOptions, DEFAULT_VMK_HANDOFF_TICKET_ID,
    DuplicatePolicy, FindReplaceOptions, HttpRequestData, HttpResponseData, ImportFieldTarget,
    LocalVaultFile, LocalVaultStore, MULTI_VALUE_PLACEHOLDER, OcBackupExportOptions,
    OcBackupPackage, SnapshotWriteOutcome, TransportFuture, VMK_HANDOFF_CRED_REF, VaultError,
    VaultManager, VaultSyncEngine, apply_find_replace, build_default_http_client,
    build_system_proxy_http_client, ensure_disk_write_allowed, export_csv_bytes,
    export_csv_to_file, export_ocbackup_bytes, export_ocbackup_to_file,
    import_from_clipboard_preview, import_from_csv, import_from_rdp_bytes, import_from_rdp_file,
    import_from_rdp_files, inspect_ocbackup_bytes, parse_clipboard_preview, restore_ocbackup_bytes,
    to_protocol_envelope, unescape_control_tokens,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("owncore_vault_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_host(name: &str, host: &str, port: u16, username: &str) -> HostEntry {
    HostEntry {
        id: Uuid::new_v4(),
        name: name.to_string(),
        host: host.to_string(),
        port,
        domain: None,
        username: username.to_string(),
        credential_source: CredentialSource::AskOnConnect,
        security_tier: SecurityTier::FastSession,
        group_id: None,
        mark: None,
        tags: Vec::new(),
        notes: String::new(),
        custom_fields: BTreeMap::new(),
        proxy_override: ProxyBinding::Inherit,
        rdp_override: RdpOptionsOverride::default(),
        pinned_cert_sha256: None,
        sort_order: 0,
        favorite: false,
        last_connected_at: None,
        created_at: 1_765_000_000,
        updated_at: 1_765_000_000,
    }
}

fn count_entries_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let mut total = 0usize;
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        total += 1;
        if entry.path().is_dir() {
            total += count_entries_recursive(&entry.path());
        }
    }
    total
}

// ============================================================================
// 1. 三运行态全覆盖 + GuestZeroDisk 绝对零写盘保证
// ============================================================================

#[test]
fn three_runtime_modes_and_guest_zero_disk_writes_zero_files() {
    assert!(ensure_disk_write_allowed(VaultRuntimeMode::CloudSession).is_ok());
    assert!(ensure_disk_write_allowed(VaultRuntimeMode::LocalOffline).is_ok());
    assert!(matches!(
        ensure_disk_write_allowed(VaultRuntimeMode::GuestZeroDisk),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));

    // 1) GuestZeroDisk：任何写盘操作均严格禁止，且目标目录内 0 文件/0 子目录！
    let guest_root = TempTestDir::new("guest_zero_disk");
    let ocdb_path = guest_root.path().join("data").join("vault.ocdb");
    let backups_dir = guest_root.path().join("data").join("backups");
    let export_backup_path = guest_root.path().join("manual.ocbackup");
    let export_csv_path = guest_root.path().join("hosts.csv");

    let mut guest = VaultManager::guest_zero_disk();
    assert_eq!(guest.mode(), VaultRuntimeMode::GuestZeroDisk);
    assert!(!guest.is_unlocked());
    assert!(matches!(guest.hosts(), Err(VaultError::VaultLocked)));

    guest.unlock_guest_ephemeral().expect("unlock guest");
    assert!(guest.is_unlocked());

    let h = sample_host("临时节点", "10.99.0.1", 3389, "guest_ops");
    let hid = guest
        .upsert_host_with_password(h, Some(SensitiveString::from("GuestOnlyPass#1")))
        .expect("upsert host in guest memory");
    assert_eq!(
        guest
            .host_password(hid)
            .expect("read pwd")
            .map(SensitiveString::expose),
        Some("GuestOnlyPass#1")
    );

    // 显式落盘报错，便捷落盘空操作返回 Ok(false)
    assert!(matches!(
        guest.persist_local(),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
    assert!(!guest.maybe_persist_local().expect("maybe_persist noop"));

    let pass = SecretString::new("Guest-Should-Never-Write-Pass".to_string());
    let bm = BackupManager::new(&backups_dir)
        .with_kdf(CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST));
    assert!(matches!(
        guest.create_auto_backup(&bm, &pass, Some("禁止落盘".to_string())),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));

    let snap = guest.to_snapshot(true).expect("snapshot in memory");
    assert!(matches!(
        bm.create_snapshot(VaultRuntimeMode::GuestZeroDisk, &snap, &pass, true, None),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
    assert!(matches!(
        export_ocbackup_to_file(
            VaultRuntimeMode::GuestZeroDisk,
            &export_backup_path,
            &snap,
            &pass,
            &OcBackupExportOptions {
                kdf: CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST),
                include_secrets: true,
                note: None,
            }
        ),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
    assert!(matches!(
        export_csv_to_file(
            VaultRuntimeMode::GuestZeroDisk,
            &export_csv_path,
            &snap,
            &CsvExportOptions::default(),
        ),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
    let store = LocalVaultStore::new(&ocdb_path).with_argon2_params(Argon2idParams::FAST_TEST);
    assert!(matches!(
        store.create_new(
            VaultRuntimeMode::GuestZeroDisk,
            &pass,
            guest.vmk().expect("vmk"),
            &owncore_vault::LocalVaultPayload {
                snapshot: snap,
                item_versions: BTreeMap::new(),
                dirty_items: BTreeMap::new(),
                user_id: None,
            },
            0
        ),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));

    // 硬断言：整个测试目录内绝对 0 文件、0 子目录写入！
    assert_eq!(count_entries_recursive(guest_root.path()), 0);

    // lock() 立即清零并回到锁定状态
    guest.lock();
    assert!(!guest.is_unlocked());
    assert!(matches!(guest.hosts(), Err(VaultError::VaultLocked)));

    // 2) CloudSession 纯内存会话 + 代理/安全等级继承解析 + 无缝切入 LocalOffline 与 GuestZeroDisk
    let cloud_dir = TempTestDir::new("cloud_to_local");
    let mut mgr = VaultManager::cloud_session();
    let vmk = VaultMasterKey::generate().expect("vmk");
    mgr.unlock_cloud_session(Uuid::new_v4(), SensitiveString::from("sess_tok_01"), vmk);
    assert_eq!(mgr.mode(), VaultRuntimeMode::CloudSession);
    assert!(!mgr.maybe_persist_local().expect("cloud no local persist"));
    assert!(matches!(
        mgr.persist_local(),
        Err(VaultError::LocalStoreUnavailableInMode(
            VaultRuntimeMode::CloudSession
        ))
    ));

    let proxy_global_id = Uuid::new_v4();
    let proxy_parent_id = Uuid::new_v4();
    let parent_group_id = Uuid::new_v4();
    let child_group_id = Uuid::new_v4();
    mgr.upsert_group(GroupEntry {
        id: parent_group_id,
        name: "核心生产".to_string(),
        parent_id: None,
        is_expanded: true,
        proxy_override: ProxyBinding::Profile(proxy_parent_id),
        default_security_tier: Some(SecurityTier::RequirePhoneApproval),
        sort_order: 0,
        updated_at: 0,
    })
    .expect("parent group");
    mgr.upsert_group(GroupEntry {
        id: child_group_id,
        name: "数据库子组".to_string(),
        parent_id: Some(parent_group_id),
        is_expanded: true,
        proxy_override: ProxyBinding::Inherit,
        default_security_tier: None,
        sort_order: 1,
        updated_at: 0,
    })
    .expect("child group");

    let mut settings = mgr.settings().expect("settings").clone();
    settings.global_default_proxy_id = Some(proxy_global_id);
    mgr.update_settings(settings).expect("update settings");

    let mut db_host = sample_host("主库", "10.10.0.5", 3389, "sa");
    db_host.group_id = Some(child_group_id);
    db_host.rdp_override.width = Some(1920);
    db_host.rdp_override.height = Some(1080);
    let db_id = mgr.upsert_host(db_host).expect("insert host");

    assert_eq!(
        mgr.resolve_host_proxy(db_id).expect("proxy"),
        ResolvedProxyTarget::Profile(proxy_parent_id)
    );
    assert_eq!(
        mgr.resolve_host_security_tier(db_id).expect("tier"),
        SecurityTier::RequirePhoneApproval
    );
    let resolved_rdp = mgr.resolve_host_rdp_options(db_id).expect("rdp opts");
    assert_eq!(resolved_rdp.width, 1920);
    assert_eq!(resolved_rdp.height, 1080);
    assert!(resolved_rdp.enable_nla);

    // 无缝启用 LocalOffline 持久化
    let local_path = cloud_dir.path().join("vault.ocdb");
    let local_store =
        LocalVaultStore::new(&local_path).with_argon2_params(Argon2idParams::FAST_TEST);
    let local_pass = SecretString::new("LocalStationMaster#2026".to_string());
    mgr.enable_local_offline_persistence(local_store, &local_pass)
        .expect("upgrade to local offline");
    assert_eq!(mgr.mode(), VaultRuntimeMode::LocalOffline);
    assert!(local_path.is_file());

    // 切入 GuestZeroDisk 立刻断开落盘权限
    mgr.switch_mode(VaultRuntimeMode::GuestZeroDisk);
    assert!(matches!(
        mgr.persist_local(),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
}

// ============================================================================
// 2. LocalOffline `.ocdb` 加密写盘 / 重开解密 / 篡改拒收 / 口令错误拒收
// ============================================================================

#[test]
fn local_offline_ocdb_encrypt_reopen_tamper_and_wrong_passphrase() {
    let dir = TempTestDir::new("local_ocdb");
    let ocdb_path = dir.path().join("data").join("vault.ocdb");
    let store = LocalVaultStore::new(&ocdb_path).with_argon2_params(Argon2idParams::FAST_TEST);
    let pass = SecretString::new("Workstation-Argon2id-Pass!99".to_string());
    let wrong_pass = SecretString::new("Workstation-Argon2id-Pass!00".to_string());

    let mut mgr = VaultManager::local_offline(store.clone());
    let created = mgr
        .init_local_offline(store.clone(), &pass, None)
        .expect("init local ocdb");
    assert_eq!(created.revision, 1);

    let host = sample_host("财务核心机", "10.88.1.9", 3399, "finance_admin");
    let host_id = mgr
        .upsert_host_with_password(host, Some(SensitiveString::from("SuperSecret#Rdp!888")))
        .expect("upsert host");
    let persisted = mgr.persist_local().expect("persist revision 2");
    assert_eq!(persisted.revision, 2);

    // 验证磁盘无任何明文泄漏且无残留 .tmp 文件
    let raw_text = fs::read_to_string(&ocdb_path).expect("read raw ocdb");
    assert!(!raw_text.contains("SuperSecret#Rdp!888"));
    assert!(!raw_text.contains("10.88.1.9"));
    assert!(!raw_text.contains("财务核心机"));
    let leftover_tmps: Vec<_> = fs::read_dir(ocdb_path.parent().unwrap())
        .expect("list data dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftover_tmps.is_empty());

    // 重开并解密验证完整数据
    let mut reopened = VaultManager::new(VaultRuntimeMode::LocalOffline);
    reopened
        .unlock_local_offline(store.clone(), &pass)
        .expect("reopen with right pass");
    assert_eq!(
        reopened
            .get_host(host_id)
            .expect("get host")
            .expect("exists")
            .host,
        "10.88.1.9"
    );
    assert_eq!(
        reopened
            .host_password(host_id)
            .expect("pwd")
            .map(SensitiveString::expose),
        Some("SuperSecret#Rdp!888")
    );

    // 错误口令必须拒收
    let mut bad_mgr = VaultManager::new(VaultRuntimeMode::LocalOffline);
    assert!(matches!(
        bad_mgr.unlock_local_offline(store.clone(), &wrong_pass),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // 篡改密文必须拒收
    let mut parsed: LocalVaultFile = serde_json::from_str(&raw_text).expect("parse ocdb");
    let mut ct_bytes = decode_base64url(&parsed.encrypted_payload.ciphertext_b64).expect("b64");
    ct_bytes[0] ^= 0xFF;
    parsed.encrypted_payload.ciphertext_b64 = encode_base64url(&ct_bytes);
    let tampered_ct_path = dir.path().join("tampered_ct.ocdb");
    fs::write(&tampered_ct_path, serde_json::to_vec(&parsed).expect("ser")).expect("write");
    assert!(matches!(
        LocalVaultStore::new(&tampered_ct_path).open_with_passphrase(&pass),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // 篡改 revision（破坏 local_vault_aad 绑定）必须拒收
    let mut tampered_rev: LocalVaultFile = serde_json::from_str(&raw_text).expect("parse ocdb");
    tampered_rev.revision += 1;
    let tampered_rev_path = dir.path().join("tampered_rev.ocdb");
    fs::write(
        &tampered_rev_path,
        serde_json::to_vec(&tampered_rev).expect("ser"),
    )
    .expect("write");
    assert!(matches!(
        LocalVaultStore::new(&tampered_rev_path).open_with_passphrase(&pass),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // 篡改 vault_id（破坏 vmk_wrap_aad 绑定）必须拒收
    let mut tampered_vid: LocalVaultFile = serde_json::from_str(&raw_text).expect("parse ocdb");
    tampered_vid.vault_id = Uuid::new_v4().to_string();
    let tampered_vid_path = dir.path().join("tampered_vid.ocdb");
    fs::write(
        &tampered_vid_path,
        serde_json::to_vec(&tampered_vid).expect("ser"),
    )
    .expect("write");
    assert!(matches!(
        LocalVaultStore::new(&tampered_vid_path).open_with_passphrase(&pass),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // 修改主口令：旧口令立即失效，新口令成功解密
    let new_pass = SecretString::new("Rotated-Master-Passphrase#2027".to_string());
    store
        .change_passphrase(VaultRuntimeMode::LocalOffline, &pass, &new_pass)
        .expect("change passphrase");
    assert!(store.open_with_passphrase(&pass).is_err());
    let after_rotate = store
        .open_with_passphrase(&new_pass)
        .expect("open with new pass");
    assert_eq!(after_rotate.payload.snapshot.hosts.len(), 1);
}

// ============================================================================
// 3. BatchHostEditor `（多个值）` 局部覆盖与多选主机名只读保护测试
// ============================================================================

#[test]
fn batch_edit_preserves_untouched_multiple_fields_and_protects_host_address() {
    let mut mgr = VaultManager::guest_zero_disk();
    mgr.unlock_guest_ephemeral().expect("unlock");

    let group_prod = Uuid::new_v4();
    mgr.upsert_group(GroupEntry {
        id: group_prod,
        name: "华东生产".to_string(),
        parent_id: None,
        is_expanded: true,
        proxy_override: ProxyBinding::Inherit,
        default_security_tier: None,
        sort_order: 0,
        updated_at: 0,
    })
    .expect("group");

    let mut h1 = sample_host("应用 01", "10.0.1.11", 3389, "ops_a");
    h1.notes = "保留备注 A".to_string();
    h1.custom_fields
        .insert("region".to_string(), "cn-east".to_string());
    h1.custom_fields
        .insert("owner".to_string(), "alice".to_string());
    h1.rdp_override.width = Some(1920);
    h1.rdp_override.height = Some(1080);
    h1.rdp_override.redirect_clipboard = Some(true);

    let mut h2 = sample_host("应用 02", "10.0.1.12", 3390, "ops_b");
    h2.notes = "保留备注 B".to_string();
    h2.custom_fields
        .insert("region".to_string(), "cn-east".to_string());
    h2.custom_fields
        .insert("owner".to_string(), "bob".to_string());
    h2.rdp_override.width = Some(2560);
    h2.rdp_override.height = Some(1440);
    h2.rdp_override.redirect_clipboard = Some(true);

    let id1 = mgr
        .upsert_host_with_password(h1, Some(SensitiveString::from("PassA!")))
        .expect("h1");
    let id2 = mgr
        .upsert_host_with_password(h2, Some(SensitiveString::from("PassB!")))
        .expect("h2");

    let mut editor = mgr.create_batch_editor(&[id1, id2]).expect("batch editor");
    assert!(editor.is_multi_select());
    assert!(editor.is_host_address_readonly());

    // 验证公共字段与差异字段精确识别
    assert_eq!(editor.name, BatchFieldState::Multiple);
    assert_eq!(editor.name.display_text(), MULTI_VALUE_PLACEHOLDER);
    assert_eq!(editor.host, BatchFieldState::Multiple);
    assert_eq!(editor.port, BatchFieldState::Multiple);
    assert_eq!(editor.username, BatchFieldState::Multiple);
    assert_eq!(editor.password, BatchFieldState::Multiple);
    assert_eq!(
        editor.custom_fields.get("region"),
        Some(&BatchFieldState::Uniform("cn-east".to_string()))
    );
    assert_eq!(
        editor.custom_fields.get("owner"),
        Some(&BatchFieldState::Multiple)
    );
    assert_eq!(editor.rdp_override.width, BatchFieldState::Multiple);
    assert_eq!(
        editor.rdp_override.redirect_clipboard,
        BatchFieldState::Uniform(Some(true))
    );

    // 多选模式下禁止修改主机地址（普通接口与绕过二次校验均拒绝）
    assert!(editor.set_host("10.0.1.99").is_err());
    let mut bypassed = editor.clone();
    bypassed.host.set("10.0.1.99".to_string());
    assert!(mgr.apply_batch_edit(&bypassed).is_err());

    // 仅显式修改：username、自定义列 region、rdp_override.redirect_clipboard、安全等级与标记
    editor.set_username("UnifiedAdmin");
    editor.set_custom_field("region", "cn-shanghai");
    editor.rdp_override.redirect_clipboard.set(Some(false));
    editor.set_security_tier(SecurityTier::RequirePhoneApproval);
    editor.set_mark(Some(HostMark::Rose));

    let summary = mgr.apply_batch_edit(&editor).expect("apply batch");
    assert_eq!(summary.updated_host_ids.len(), 2);
    assert_eq!(summary.modified_field_count, 5);
    assert!(!summary.password_updated);

    let after1 = mgr.get_host(id1).unwrap().unwrap();
    let after2 = mgr.get_host(id2).unwrap().unwrap();

    // 显式修改字段全部生效
    assert_eq!(after1.username, "UnifiedAdmin");
    assert_eq!(after2.username, "UnifiedAdmin");
    assert_eq!(
        after1.custom_fields.get("region").map(String::as_str),
        Some("cn-shanghai")
    );
    assert_eq!(
        after2.custom_fields.get("region").map(String::as_str),
        Some("cn-shanghai")
    );
    assert_eq!(after1.rdp_override.redirect_clipboard, Some(false));
    assert_eq!(after2.rdp_override.redirect_clipboard, Some(false));
    assert_eq!(after1.security_tier, SecurityTier::RequirePhoneApproval);
    assert_eq!(after2.mark, Some(HostMark::Rose));

    // 未动字段 100% 保留各自原值（名称/地址/端口/备注/密码/owner/各自独立分辨率）
    assert_eq!(after1.name, "应用 01");
    assert_eq!(after2.name, "应用 02");
    assert_eq!(after1.host, "10.0.1.11");
    assert_eq!(after2.host, "10.0.1.12");
    assert_eq!(after1.port, 3389);
    assert_eq!(after2.port, 3390);
    assert_eq!(after1.notes, "保留备注 A");
    assert_eq!(after2.notes, "保留备注 B");
    assert_eq!(
        after1.custom_fields.get("owner").map(String::as_str),
        Some("alice")
    );
    assert_eq!(
        after2.custom_fields.get("owner").map(String::as_str),
        Some("bob")
    );
    assert_eq!(after1.rdp_override.width, Some(1920));
    assert_eq!(after2.rdp_override.width, Some(2560));
    assert_eq!(
        mgr.host_password(id1).unwrap().map(SensitiveString::expose),
        Some("PassA!")
    );
    assert_eq!(
        mgr.host_password(id2).unwrap().map(SensitiveString::expose),
        Some("PassB!")
    );

    // 快捷批量动作：移动分组 + 设代理 + 局部 RDP 覆盖
    let proxy_id = Uuid::new_v4();
    mgr.batch_move_group(&[id1, id2], Some(group_prod))
        .expect("move group");
    mgr.batch_set_proxy(&[id1, id2], ProxyBinding::Profile(proxy_id))
        .expect("set proxy");
    let mut rdp_patch = BatchRdpOverrideState::default();
    rdp_patch.color_depth.set(Some(ColorDepth::Bpp24));
    rdp_patch.display_mode.set(Some(RdpDisplayMode::FitAspect));
    rdp_patch.desktop_scale_factor.set(Some(0));
    mgr.batch_apply_rdp_override(&[id1, id2], rdp_patch)
        .expect("rdp patch");

    assert_eq!(
        mgr.get_host(id1).unwrap().unwrap().group_id,
        Some(group_prod)
    );
    assert_eq!(
        mgr.get_host(id2).unwrap().unwrap().proxy_override,
        ProxyBinding::Profile(proxy_id)
    );
    assert_eq!(
        mgr.get_host(id1).unwrap().unwrap().rdp_override.color_depth,
        Some(ColorDepth::Bpp24)
    );
    assert_eq!(
        mgr.get_host(id1)
            .unwrap()
            .unwrap()
            .rdp_override
            .display_mode,
        Some(RdpDisplayMode::FitAspect)
    );
    assert_eq!(
        mgr.get_host(id1)
            .unwrap()
            .unwrap()
            .rdp_override
            .desktop_scale_factor,
        Some(0)
    );
    assert_eq!(
        mgr.get_host(id1).unwrap().unwrap().rdp_override.width,
        Some(1920)
    );

    // 单选模式允许编辑 host 地址
    let mut single = mgr.create_batch_editor(&[id1]).expect("single");
    assert!(!single.is_host_address_readonly());
    single.set_host("10.0.1.111").expect("set single host");
    mgr.apply_batch_edit(&single).expect("apply single");
    assert_eq!(mgr.get_host(id1).unwrap().unwrap().host, "10.0.1.111");
}

// ============================================================================
// 4. 剪贴板正则（含 `\x09`）、CSV、`.rdp` 文件导入与去重测试
// ============================================================================

#[test]
fn clipboard_regex_csv_and_rdp_importers_with_dedup() {
    // A. 剪贴板 `\x09` / `\x0D` / `\x0A` 展开与正则查找替换
    assert_eq!(unescape_control_tokens("a\\x09b\\x0D\\x0Ac"), "a\tb\r\nc");

    let oversized_cell = "X".repeat(1_005);
    let raw_clipboard = format!(
        "备注标题行：无有效主机\r\n\
        节点A | 10.20.0.1:3390 | Administrator | P@ss1\r\n\
        节点B | [2001:db8::9]:3389 | CORP\\ops | P@ss2\r\n\
        节点重复批内 | 10.20.0.1:3390 | Administrator | P@ss1\r\n\
        节点已存在 | 10.20.0.99 | Administrator | P@ss3\r\n\
        无地址垃圾行 | 999.1.2.3 | 纯中文说明\r\n\
        超长单元格行 | 10.20.0.5 | {oversized_cell} | P@ss4\r\n"
    );

    // 用正则把 ` | ` 替换为 `\x09`（制表符），复刻 formImport.cs 典型清洗工作流
    let (cleaned, replace_count) = apply_find_replace(
        &raw_clipboard,
        &FindReplaceOptions {
            find: r"\s*\|\s*".to_string(),
            replace: r"\x09".to_string(),
            case_sensitive: false,
            use_regex: true,
        },
    )
    .expect("find replace");
    assert_eq!(replace_count, 17);
    assert!(cleaned.contains("节点A\t10.20.0.1:3390\tAdministrator\tP@ss1"));

    let preview = parse_clipboard_preview(&cleaned, &ClipboardParseOptions::default())
        .expect("clipboard preview");
    assert_eq!(preview.rows.len(), 4);
    // 三行异常行（标题行 + 无有效主机地址行 + 超过 1000 字符单元格行）均被自动过滤
    assert_eq!(preview.filtered_rows, 3);
    assert_eq!(preview.suggested_mapping[1], ImportFieldTarget::Host);

    let existing = vec![sample_host("老主机", "10.20.0.99", 3389, "admin")];
    let mapping = vec![
        ImportFieldTarget::Name,
        ImportFieldTarget::Host,
        ImportFieldTarget::Username,
        ImportFieldTarget::Password,
    ];

    // 自动去重策略：跳过 1 条批内重复 + 1 条现存重复 -> 保留 2 条唯一主机
    let dedup_outcome = import_from_clipboard_preview(
        &preview,
        &mapping,
        &existing,
        DuplicatePolicy::AutoDeduplicate,
        3389,
    )
    .expect("dedup import");
    assert_eq!(dedup_outcome.all_parsed_count, 4);
    assert_eq!(dedup_outcome.drafts.len(), 2);
    assert_eq!(dedup_outcome.duplicates.in_batch_duplicates, 1);
    assert_eq!(dedup_outcome.duplicates.existing_duplicates, 1);
    assert_eq!(dedup_outcome.drafts[0].host.host, "10.20.0.1");
    assert_eq!(dedup_outcome.drafts[0].host.port, 3390);
    assert_eq!(dedup_outcome.drafts[1].host.host, "2001:db8::9");
    assert_eq!(dedup_outcome.drafts[1].host.domain.as_deref(), Some("CORP"));
    assert_eq!(dedup_outcome.drafts[1].host.username, "ops");

    // 全部导入策略保留全部 4 条
    let all_outcome = import_from_clipboard_preview(
        &preview,
        &mapping,
        &existing,
        DuplicatePolicy::ImportAll,
        3389,
    )
    .expect("import all");
    assert_eq!(all_outcome.drafts.len(), 4);

    // 重复映射列与缺少 Host 列均报错
    assert!(matches!(
        import_from_clipboard_preview(
            &preview,
            &[ImportFieldTarget::Host, ImportFieldTarget::Host],
            &[],
            DuplicatePolicy::AutoDeduplicate,
            3389
        ),
        Err(VaultError::DuplicateColumnMapping(_))
    ));
    assert!(matches!(
        import_from_clipboard_preview(
            &preview,
            &[ImportFieldTarget::Name, ImportFieldTarget::Username],
            &[],
            DuplicatePolicy::AutoDeduplicate,
            3389
        ),
        Err(VaultError::MissingRequiredColumn(_))
    ));

    // B. RFC-4180 CSV 导入（UTF-8 BOM + 中文/英文表头 + 自定义列 + 引号转义）
    let csv_payload = "\u{FEFF}名称,计算机,端口,用户名,密码,分组,备注,机房位置\r\n\
        \"华南 Web, 主节点\",10.30.0.1,3389,Administrator,CsvSecret#1,华南生产,\"含逗号,备注\",深圳A区\r\n\
        脱敏密码跳过机,10.30.0.2,3391,ops,[已脱敏],华南生产,测试跳过脱敏,广州B区\r\n";
    let csv_outcome = import_from_csv(
        csv_payload.as_bytes(),
        &[],
        DuplicatePolicy::AutoDeduplicate,
        3389,
    )
    .expect("csv import");
    assert_eq!(csv_outcome.drafts.len(), 2);
    assert_eq!(csv_outcome.drafts[0].host.name, "华南 Web, 主节点");
    assert_eq!(
        csv_outcome.drafts[0].group_name.as_deref(),
        Some("华南生产")
    );
    assert_eq!(
        csv_outcome.drafts[0]
            .host
            .custom_fields
            .get("机房位置")
            .map(String::as_str),
        Some("深圳A区")
    );
    assert_eq!(
        csv_outcome.drafts[0]
            .password
            .as_ref()
            .map(SensitiveString::expose),
        Some("CsvSecret#1")
    );
    // 脱敏占位符 `[已脱敏]` 不应被当成真实密码入库
    assert!(csv_outcome.drafts[1].password.is_none());

    // 提交导入进 VaultManager：自动建分组、建自定义列、建 E2EE Secret
    let mut mgr = VaultManager::guest_zero_disk();
    mgr.unlock_guest_ephemeral().expect("unlock");
    let commit = mgr.commit_import(csv_outcome).expect("commit csv");
    assert_eq!(commit.imported_host_ids.len(), 2);
    assert_eq!(commit.created_group_ids.len(), 1);
    assert_eq!(commit.created_secret_ids.len(), 1);
    assert_eq!(commit.created_custom_columns, vec!["机房位置".to_string()]);

    // C. 微软 `.rdp` 文件导入（UTF-8 与 Windows UTF-16LE BOM）
    let rdp_text = "full address:s:rdp-prod.example.com:3398\r\n\
        username:s:CORP\\rdp_operator\r\n\
        desktopwidth:i:1920\r\n\
        desktopheight:i:1080\r\n\
        screen mode id:i:2\r\n\
        session bpp:i:24\r\n\
        redirectclipboard:i:0\r\n\
        audiomode:i:0\r\n\
        desktopscalefactor:i:150\r\n\
        dynamic resolution:i:1\r\n";
    let rdp_draft = import_from_rdp_file(rdp_text, Some("生产入口")).expect("rdp parse");
    assert_eq!(rdp_draft.host.name, "生产入口");
    assert_eq!(rdp_draft.host.host, "rdp-prod.example.com");
    assert_eq!(rdp_draft.host.port, 3398);
    assert_eq!(rdp_draft.host.domain.as_deref(), Some("CORP"));
    assert_eq!(rdp_draft.host.username, "rdp_operator");
    assert_eq!(rdp_draft.host.rdp_override.width, Some(1920));
    assert_eq!(rdp_draft.host.rdp_override.height, Some(1080));
    assert_eq!(rdp_draft.host.rdp_override.fullscreen, Some(true));
    assert_eq!(
        rdp_draft.host.rdp_override.color_depth,
        Some(ColorDepth::Bpp24)
    );
    assert_eq!(rdp_draft.host.rdp_override.redirect_clipboard, Some(false));
    assert_eq!(
        rdp_draft.host.rdp_override.audio_mode,
        Some(AudioRedirectionMode::PlayOnThisComputer)
    );
    assert_eq!(rdp_draft.host.rdp_override.desktop_scale_factor, Some(150));
    assert_eq!(
        rdp_draft.host.rdp_override.display_mode,
        Some(RdpDisplayMode::DynamicResolution)
    );

    // 验证 desktopscalefactor:i:0 保留自动 DPI 与 dynamic resolution:i:0 + smart sizing:i:1 推导为 FitAspect
    let rdp_auto_dpi_fit = "full address:s:10.0.2.8\r\n\
        desktopscalefactor:i:0\r\n\
        dynamic resolution:i:0\r\n\
        smart sizing:i:1\r\n";
    let fit_draft = import_from_rdp_file(rdp_auto_dpi_fit, Some("等比适配机")).expect("fit rdp");
    assert_eq!(fit_draft.host.rdp_override.desktop_scale_factor, Some(0));
    assert_eq!(
        fit_draft.host.rdp_override.display_mode,
        Some(RdpDisplayMode::FitAspect)
    );

    // UTF-16LE BOM `.rdp` + 十六进制 `server port:i:0x0d3e` (3390)
    let utf16_src = "full address:s:WIN-SRV01\r\nserver port:i:0x0d3e\r\nusername:s:Admin\r\n";
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in utf16_src.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let utf16_draft = import_from_rdp_bytes(&utf16_bytes, Some("内网跳板")).expect("utf16 rdp");
    assert_eq!(utf16_draft.host.host, "WIN-SRV01");
    assert_eq!(utf16_draft.host.port, 3390);

    let batch_rdp = import_from_rdp_files(
        &[
            ("a.rdp".to_string(), rdp_text.as_bytes().to_vec()),
            ("b.rdp".to_string(), utf16_bytes),
        ],
        &[],
        DuplicatePolicy::AutoDeduplicate,
    )
    .expect("batch rdp");
    assert_eq!(batch_rdp.drafts.len(), 2);
}

// ============================================================================
// 5. `.ocbackup` 导出还原、CSV 默认脱敏与 SHA-256 去重快照及保留裁剪
// ============================================================================

#[test]
fn ocbackup_csv_redaction_and_dedup_snapshot_retention() {
    let mut mgr = VaultManager::guest_zero_disk();
    mgr.unlock_guest_ephemeral().expect("unlock");

    mgr.upsert_column(ColumnDef {
        id: Uuid::new_v4(),
        key: "env".to_string(),
        name: "环境".to_string(),
        width_px: 100,
        visible: true,
        pinned: false,
        built_in_kind: None,
        sort_order: 20,
    })
    .expect("custom col");

    let mut h1 = sample_host("核心网关", "10.50.0.1", 3389, "root_rdp");
    h1.custom_fields
        .insert("env".to_string(), "production".to_string());
    mgr.upsert_host_with_password(h1, Some(SensitiveString::from("TopSecret#CsvPass!77")))
        .expect("host 1");

    let snap = mgr.to_snapshot(true).expect("snapshot");

    // A. CSV 默认脱敏：严禁泄漏明文密码；显式 `include_plaintext_passwords: true` 才输出
    let masked_csv =
        export_csv_bytes(&snap, &CsvExportOptions::default()).expect("export masked csv");
    let masked_str = std::str::from_utf8(masked_csv.as_slice()).expect("utf8");
    assert!(!masked_str.contains("TopSecret#CsvPass!77"));
    assert!(masked_str.contains(CSV_REDACTED_PASSWORD_PLACEHOLDER));

    let plain_csv = export_csv_bytes(
        &snap,
        &CsvExportOptions {
            include_plaintext_passwords: true,
            ..Default::default()
        },
    )
    .expect("export plain csv");
    let plain_str = std::str::from_utf8(plain_csv.as_slice()).expect("utf8");
    assert!(plain_str.contains("TopSecret#CsvPass!77"));

    // B. `.ocbackup` 加密导出、巡检与还原 + 错误口令/篡改拒收
    let pass = SecretString::new("Backup-Passphrase-Strong#1".to_string());
    let wrong = SecretString::new("Backup-Passphrase-Wrong#2".to_string());
    let opts = OcBackupExportOptions {
        kdf: CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST),
        include_secrets: true,
        note: Some("发版前备份".to_string()),
    };

    let (pkg_bytes, pkg) = export_ocbackup_bytes(&snap, &pass, &opts).expect("export ocbackup");
    assert_eq!(pkg.header.aead_algorithm, BACKUP_AEAD_ALGORITHM);
    assert_eq!(pkg.header.host_count, 1);
    assert_eq!(pkg.custom_column_count, 1);
    assert!(!String::from_utf8_lossy(&pkg_bytes).contains("TopSecret#CsvPass!77"));

    let inspected = inspect_ocbackup_bytes(&pkg_bytes).expect("inspect without decrypt");
    assert_eq!(inspected.header.host_count, 1);
    assert_eq!(inspected.custom_column_count, 1);

    let (restored, hdr) = restore_ocbackup_bytes(&pkg_bytes, &pass).expect("restore ocbackup");
    assert_eq!(hdr.content_sha256, pkg.header.content_sha256);
    assert_eq!(restored.hosts.len(), 1);
    assert_eq!(restored.secrets.len(), 1);
    assert_eq!(restored.secrets[0].value.expose(), "TopSecret#CsvPass!77");

    // 错误口令拒收
    assert!(matches!(
        restore_ocbackup_bytes(&pkg_bytes, &wrong),
        Err(VaultError::Crypto(CryptoError::AeadFailure))
    ));

    // 篡改非加密清单头 `host_count` 必须被一致性校验拒收
    let mut tampered_hdr: OcBackupPackage =
        serde_json::from_slice(&pkg_bytes).expect("parse package");
    tampered_hdr.header.host_count = 99;
    let tampered_bytes = serde_json::to_vec(&tampered_hdr).expect("ser");
    assert!(matches!(
        restore_ocbackup_bytes(&tampered_bytes, &pass),
        Err(VaultError::CorruptedData(_))
    ));

    // C. BackupManager：SHA-256 去重 + 保留份数自动裁剪 + 列表元数据 + 一键还原
    let dir = TempTestDir::new("backup_dedup");
    let bm = BackupManager::new(dir.path().join("backups"))
        .with_retention_limit(3)
        .with_kdf(CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST));

    let mut s1 = snap.clone();
    s1.exported_at = 1_765_000_100;
    let r1 = bm
        .create_snapshot(VaultRuntimeMode::LocalOffline, &s1, &pass, true, None)
        .expect("snap 1");
    let first_meta = match r1 {
        SnapshotWriteOutcome::Created(m) => m,
        SnapshotWriteOutcome::SkippedUnchanged { .. } => panic!("expected first snapshot created"),
    };
    assert_eq!(first_meta.host_count, 1);
    assert_eq!(first_meta.custom_column_count, 1);
    assert!(first_meta.file_name.starts_with("vault_"));
    assert!(first_meta.file_name.ends_with(".ocbackup"));

    // 仅时间戳变化但内容完全一致 -> SHA-256 去重跳过写盘！
    let mut s1_same = s1.clone();
    s1_same.exported_at = 1_765_000_200;
    let r_dup = bm
        .create_snapshot(VaultRuntimeMode::LocalOffline, &s1_same, &pass, true, None)
        .expect("dedup skip");
    assert!(matches!(
        r_dup,
        SnapshotWriteOutcome::SkippedUnchanged { .. }
    ));
    assert_eq!(bm.list_snapshots().expect("list").len(), 1);

    // 写入额外 4 份不同内容（总计 5 份），保留上限 3 份 -> 仅保留最新 3 份！
    for i in 2..=5u32 {
        let mut modified = s1.clone();
        modified.exported_at = 1_765_000_100 + (i as i64) * 60;
        modified.hosts.push(sample_host(
            &format!("扩容节点 {i}"),
            &format!("10.50.0.{i}"),
            3389,
            "ops",
        ));
        let outcome = bm
            .create_snapshot(VaultRuntimeMode::LocalOffline, &modified, &pass, true, None)
            .expect("create modified snapshot");
        assert!(matches!(outcome, SnapshotWriteOutcome::Created(_)));
    }

    let list = bm.list_snapshots().expect("list after prune");
    assert_eq!(list.len(), 3);
    // 按时间倒序排列，最新一份应含 2 台主机且时间戳为 1_765_000_100 + 300
    assert_eq!(list[0].created_at, 1_765_000_400);
    assert_eq!(list[2].created_at, 1_765_000_280);

    // 一键恢复
    let restored_from_bm = bm
        .restore_snapshot(&list[0].file_path, &pass)
        .expect("one-click restore");
    assert_eq!(restored_from_bm.hosts.len(), 2);
}

// ============================================================================
// 6. 本地 Mock HTTP 控制面服务：配对/信封解密/TOTP 解锁/PhoneRefs/Vault 409 冲突全闭环
// ============================================================================

struct MockServerState {
    user: UserSummary,
    vmk: VaultMasterKey,
    desktop_session_token: String,
    pairing_id: String,
    client_secret: String,
    qr_token: String,
    client_public_key: String,
    rdp_ticket_id: String,
    vmk_handoff_ticket_id: String,
    now_unix: i64,
    heartbeat_calls: u32,
    reported_states: Vec<TicketSessionState>,
    pairing_closed: bool,
    vault_items: HashMap<Uuid, VaultItemCiphertext>,
    sync_seq: i64,
    phone_refs: HashMap<String, PhoneVaultRef>,
    saw_origin_or_cookie: bool,
}

async fn start_mock_control_plane(
    state: Arc<Mutex<MockServerState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let base_url = format!("http://{}", addr);

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_length = 0usize;

                loop {
                    let n = match stream.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_length = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_length
                    {
                        break;
                    }
                }

                let end = header_end.unwrap();
                let hdr_str = String::from_utf8_lossy(&buf[..end - 4]).to_string();
                let body = &buf[end..end + content_length];
                let mut lines = hdr_str.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("/");

                let mut has_forbidden_hdr = false;
                for line in lines {
                    if let Some((k, _)) = line.split_once(':') {
                        let key = k.trim();
                        if key.eq_ignore_ascii_case("origin") || key.eq_ignore_ascii_case("cookie")
                        {
                            has_forbidden_hdr = true;
                        }
                    }
                }

                let (status_code, status_text, resp_json) =
                    handle_mock_request(state, method, target, body, has_forbidden_hdr).await;

                let payload = serde_json::to_vec(&resp_json).expect("ser mock resp");
                let response = format!(
                    "HTTP/1.1 {status_code} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
            });
        }
    });

    (base_url, handle)
}

async fn handle_mock_request(
    state: Arc<Mutex<MockServerState>>,
    method: &str,
    target: &str,
    body: &[u8],
    has_forbidden_hdr: bool,
) -> (u16, &'static str, serde_json::Value) {
    let mut st = state.lock().await;
    if has_forbidden_hdr {
        st.saw_origin_or_cookie = true;
        return (
            403,
            "Forbidden",
            serde_json::to_value(ApiEnvelope::err(
                "mock-req",
                ApiError::new(ErrorCode::OriginRejected, "拒绝携带 Origin 或 Cookie"),
            ))
            .unwrap(),
        );
    }

    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    match (method, path) {
        ("POST", "/api/v1/pairings") => {
            let req: CreatePairingRequest = serde_json::from_slice(body).expect("create pairing");
            st.client_public_key = req.client_public_key;
            let resp = CreatePairingResponse {
                pairing_id: st.pairing_id.clone(),
                client_secret: SensitiveString::from(st.client_secret.as_str()),
                qr_token: SensitiveString::from(st.qr_token.as_str()),
                // 刻意模拟服务端只返回不带 pk_pc 的基础链接，验证客户端自动补齐 `#pairing_id.qr_token.pk_pc`
                qr_url: SensitiveString::from(format!(
                    "https://mock.owncore.test/pair#{}.{}",
                    st.pairing_id, st.qr_token
                )),
                verification_code: "654321".to_string(),
                expires_at: st.now_unix + 120,
            };
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok("req-pair", resp)).unwrap(),
            )
        }
        ("POST", p) if p == format!("/api/v1/pairings/{}/heartbeat", st.pairing_id) => {
            let req: PairingHeartbeatRequest = serde_json::from_slice(body).expect("hb req");
            st.heartbeat_calls += 1;

            let vmk_payload = VaultKeyHandoffEnvelope {
                pairing_id: st.pairing_id.clone(),
                ticket_id: st.vmk_handoff_ticket_id.clone(),
                user_id: st.user.id.to_string(),
                vmk: st.vmk.duplicate(),
                expires_at: st.now_unix + 60,
            };
            let vmk_env =
                encrypt_vmk_handoff_envelope(&st.client_public_key, &vmk_payload, st.now_unix)
                    .expect("encrypt vmk handoff");

            let next_cursor = req.ticket_cursor + 5;
            let hb = PairingHeartbeatResponse {
                state: PairingState {
                    pairing_id: st.pairing_id.clone(),
                    status: PairingStatus::Paired,
                    verification_code: "654321".to_string(),
                    session_mode: PairingSessionMode::FastSession,
                    expires_at: st.now_unix + 1800,
                    session_approved_until: Some(st.now_unix + 3600),
                    has_vmk_handoff: true,
                    next_ticket_cursor: next_cursor,
                    tickets: vec![
                        PairTicketSummary {
                            ticket_id: st.vmk_handoff_ticket_id.clone(),
                            batch_id: None,
                            host_id: None,
                            phone_cred_ref: Some(VMK_HANDOFF_CRED_REF.to_string()),
                            host_name: "VMK".to_string(),
                            username: st.user.username.clone(),
                            status: TicketStatus::Claimed,
                            session_state: TicketSessionState::Ended,
                            expires_at: st.now_unix + 60,
                            has_envelope: false,
                        },
                        PairTicketSummary {
                            ticket_id: st.rdp_ticket_id.clone(),
                            batch_id: Some("batch_01".to_string()),
                            host_id: None,
                            phone_cred_ref: Some("phone_cred_db01".to_string()),
                            host_name: "高敏核心库".to_string(),
                            username: "Administrator".to_string(),
                            status: TicketStatus::Approved,
                            session_state: TicketSessionState::Pending,
                            expires_at: st.now_unix + 60,
                            has_envelope: true,
                        },
                    ],
                },
                desktop_session_token: Some(SensitiveString::from(
                    st.desktop_session_token.as_str(),
                )),
                vmk_handoff_envelope: Some(to_protocol_envelope(&vmk_env)),
                user: Some(st.user.clone()),
            };
            let mut data_val = serde_json::to_value(hb).unwrap();
            data_val.as_object_mut().unwrap().insert(
                "handoff_ticket_id".to_string(),
                serde_json::json!(st.vmk_handoff_ticket_id),
            );
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok("req-hb", data_val)).unwrap(),
            )
        }
        ("POST", p) if p == format!("/api/v1/pairings/{}/claim", st.pairing_id) => {
            let req: ClaimTicketRequest = serde_json::from_slice(body).expect("claim req");
            if req.ticket_id == st.rdp_ticket_id {
                let rdp_env = encrypt_rdp_credential_envelope(
                    &st.client_public_key,
                    &RdpCredentialEnvelope {
                        pairing_id: st.pairing_id.clone(),
                        ticket_id: st.rdp_ticket_id.clone(),
                        credential_id: "phone_cred_db01".to_string(),
                        host: "10.66.0.8".to_string(),
                        port: 3389,
                        username: "Administrator".to_string(),
                        domain: Some("PROD".to_string()),
                        password: SecretString::new("PhoneVault#OneTimePass!".to_string()),
                        expires_at: st.now_unix + 60,
                    },
                    st.now_unix,
                )
                .expect("encrypt rdp env");

                let resp = ClaimTicketResponse {
                    ticket_id: st.rdp_ticket_id.clone(),
                    host_id: None,
                    phone_cred_ref: Some("phone_cred_db01".to_string()),
                    host_name: "高敏核心库".to_string(),
                    host: "10.66.0.8".to_string(),
                    port: 3389,
                    username: "Administrator".to_string(),
                    domain: Some("PROD".to_string()),
                    envelope: Some(to_protocol_envelope(&rdp_env)),
                    expires_at: st.now_unix + 60,
                };
                return (
                    200,
                    "OK",
                    serde_json::to_value(ApiEnvelope::ok("req-claim", resp)).unwrap(),
                );
            }
            if req.ticket_id == DEFAULT_VMK_HANDOFF_TICKET_ID {
                let vmk_env = encrypt_vmk_handoff_envelope(
                    &st.client_public_key,
                    &VaultKeyHandoffEnvelope {
                        pairing_id: st.pairing_id.clone(),
                        ticket_id: DEFAULT_VMK_HANDOFF_TICKET_ID.to_string(),
                        user_id: st.user.id.to_string(),
                        vmk: st.vmk.duplicate(),
                        expires_at: st.now_unix + 45,
                    },
                    st.now_unix,
                )
                .expect("encrypt vmk claim");
                let resp = ClaimTicketResponse {
                    ticket_id: DEFAULT_VMK_HANDOFF_TICKET_ID.to_string(),
                    host_id: None,
                    phone_cred_ref: Some(VMK_HANDOFF_CRED_REF.to_string()),
                    host_name: "VMK".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 3389,
                    username: st.user.username.clone(),
                    domain: None,
                    envelope: Some(to_protocol_envelope(&vmk_env)),
                    expires_at: st.now_unix + 45,
                };
                return (
                    200,
                    "OK",
                    serde_json::to_value(ApiEnvelope::ok("req-claim-vmk", resp)).unwrap(),
                );
            }
            (
                404,
                "Not Found",
                serde_json::to_value(ApiEnvelope::err(
                    "req-claim-404",
                    ApiError::new(ErrorCode::TicketNotFound, "票据不存在"),
                ))
                .unwrap(),
            )
        }
        ("POST", p) if p == format!("/api/v1/pairings/{}/report", st.pairing_id) => {
            let req: ReportTicketRequest = serde_json::from_slice(body).expect("report req");
            st.reported_states.push(req.session_state);
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok(
                    "req-report",
                    serde_json::json!({"recorded": true}),
                ))
                .unwrap(),
            )
        }
        ("POST", p) if p == format!("/api/v1/pairings/{}/close", st.pairing_id) => {
            st.pairing_closed = true;
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok(
                    "req-close",
                    serde_json::json!({"closed": true}),
                ))
                .unwrap(),
            )
        }
        ("POST", "/api/v1/sessions/totp-unlock") => {
            let req: TotpUnlockRequest = serde_json::from_slice(body).expect("totp req");
            if req.code.expose() == "123456" {
                let resp = TotpUnlockResponse {
                    session_token: SensitiveString::from(st.desktop_session_token.as_str()),
                    user: st.user.clone(),
                    expires_at: st.now_unix + 3600,
                    vault_kdf_params: None,
                    wrapped_vmk_passphrase: None,
                };
                (
                    200,
                    "OK",
                    serde_json::to_value(ApiEnvelope::ok("req-totp", resp)).unwrap(),
                )
            } else {
                (
                    401,
                    "Unauthorized",
                    serde_json::to_value(ApiEnvelope::err(
                        "req-totp-err",
                        ApiError::new(ErrorCode::TotpInvalidCode, "TOTP 验证码错误"),
                    ))
                    .unwrap(),
                )
            }
        }
        ("GET", "/api/v1/vault/changes") => {
            let mut since = 0i64;
            let mut limit = 100usize;
            for kv in query.split('&') {
                if let Some((k, v)) = kv.split_once('=') {
                    if k == "since" {
                        since = v.parse().unwrap_or(0);
                    } else if k == "limit" {
                        limit = v.parse().unwrap_or(100);
                    }
                }
            }
            let mut filtered: Vec<VaultItemCiphertext> = st
                .vault_items
                .values()
                .filter(|item| item.sync_seq.unwrap_or(0) > since)
                .cloned()
                .collect();
            filtered.sort_by_key(|i| i.sync_seq.unwrap_or(0));
            let has_more = filtered.len() > limit;
            filtered.truncate(limit);
            let next_since = filtered.last().and_then(|i| i.sync_seq).unwrap_or(since);
            let resp = VaultChangesResponse {
                items: filtered,
                next_since,
                has_more,
                vault_kdf_params: None,
                wrapped_vmk_passphrase: None,
            };
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok("req-changes", resp)).unwrap(),
            )
        }
        ("POST", "/api/v1/vault/push") => {
            let req: VaultPushRequest = serde_json::from_slice(body).expect("push req");
            let mut accepted = Vec::new();
            let mut conflicts = Vec::new();
            for item in req.items {
                let current = st.vault_items.get(&item.id).cloned();
                let current_ver = current.as_ref().map(|c| c.version).unwrap_or(0);
                if item.expected_version != current_ver {
                    if let Some(server_item) = current {
                        conflicts.push(VaultConflictItem {
                            id: item.id,
                            expected_version: item.expected_version,
                            server_item,
                        });
                    }
                    continue;
                }
                st.sync_seq += 1;
                let stored = VaultItemCiphertext {
                    id: item.id,
                    item_type: item.item_type,
                    version: current_ver + 1,
                    ciphertext_b64: item.ciphertext_b64,
                    nonce_b64: item.nonce_b64,
                    deleted: item.deleted,
                    updated_at: st.now_unix,
                    sync_seq: Some(st.sync_seq),
                };
                st.vault_items.insert(stored.id, stored.clone());
                accepted.push(stored);
            }
            let resp = VaultPushResponse {
                accepted,
                conflicts,
                latest_seq: st.sync_seq,
            };
            if !resp.conflicts.is_empty() {
                // 严格复刻 server-author #36 的 409 Conflict ApiEnvelope 格式
                let err = ApiError::new(ErrorCode::VaultConflict, "存在乐观锁版本冲突")
                    .with_details(serde_json::to_value(&resp).unwrap());
                let envelope = ApiEnvelope {
                    version: 1,
                    request_id: "req-push-409".to_string(),
                    ok: false,
                    data: Some(resp),
                    error: Some(err),
                };
                (409, "Conflict", serde_json::to_value(envelope).unwrap())
            } else {
                (
                    200,
                    "OK",
                    serde_json::to_value(ApiEnvelope::ok("req-push", resp)).unwrap(),
                )
            }
        }
        ("GET", "/api/v1/vault/phone-refs") => {
            let mut refs: Vec<PhoneVaultRef> = st.phone_refs.values().cloned().collect();
            refs.sort_by(|a, b| a.id.cmp(&b.id));
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok(
                    "req-refs",
                    serde_json::json!({ "refs": refs }),
                ))
                .unwrap(),
            )
        }
        ("PUT", p) if p.starts_with("/api/v1/vault/phone-refs/") => {
            let item: PhoneVaultRef = serde_json::from_slice(body).expect("put ref");
            st.phone_refs.insert(item.id.clone(), item.clone());
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok("req-put-ref", item)).unwrap(),
            )
        }
        ("DELETE", p) if p.starts_with("/api/v1/vault/phone-refs/") => {
            let id = p
                .trim_start_matches("/api/v1/vault/phone-refs/")
                .to_string();
            st.phone_refs.remove(&id);
            (
                200,
                "OK",
                serde_json::to_value(ApiEnvelope::ok(
                    "req-del-ref",
                    serde_json::json!({"deleted": true, "id": id}),
                ))
                .unwrap(),
            )
        }
        _ => (
            404,
            "Not Found",
            serde_json::to_value(ApiEnvelope::err(
                "req-404",
                ApiError::new(ErrorCode::NotFound, "未知路由"),
            ))
            .unwrap(),
        ),
    }
}

struct MockHttpTransport {
    state: Arc<Mutex<MockServerState>>,
}

impl ControlPlaneTransport for MockHttpTransport {
    fn execute<'a>(&'a self, request: HttpRequestData) -> TransportFuture<'a> {
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            let parsed = Url::parse(&request.url).expect("valid url");
            let mut target = parsed.path().to_string();
            if let Some(q) = parsed.query() {
                target.push('?');
                target.push_str(q);
            }
            let has_forbidden_hdr = request
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("origin") || k.eq_ignore_ascii_case("cookie"));
            let body_bytes = request.body.as_deref().unwrap_or(&[]);
            let (status, _reason, json) = handle_mock_request(
                state,
                &request.method,
                &target,
                body_bytes,
                has_forbidden_hdr,
            )
            .await;
            Ok(HttpResponseData {
                status,
                body: serde_json::to_vec(&json).expect("ser mock response"),
            })
        })
    }
}

#[test]
fn default_reqwest_clients_construct_and_validate_base_urls() {
    let direct = build_default_http_client().expect("build default direct client");
    let sys_proxy = build_system_proxy_http_client().expect("build system proxy client");
    assert!(ControlPlaneClient::new("https://api.owncore.example", direct).is_ok());
    assert!(ControlPlaneClient::new("http://127.0.0.1:8787/", sys_proxy).is_ok());
    assert!(ControlPlaneClient::with_default_client("ftp://bad.example").is_err());
    assert!(ControlPlaneClient::with_default_client("not-a-url").is_err());
}

#[tokio::test]
async fn control_plane_pairing_envelopes_totp_phone_refs_and_409_conflict_resolution() {
    let user_id = Uuid::new_v4();
    let vmk = VaultMasterKey::generate().expect("vmk");
    let now_unix = 1_765_000_000i64;

    let state = Arc::new(Mutex::new(MockServerState {
        user: UserSummary {
            id: user_id,
            username: "ops_admin".to_string(),
            display_name: "主控运维".to_string(),
            role: UserRole::Admin,
            enabled: true,
            auth_epoch: 1,
            handle: "handle_01".to_string(),
            totp_enabled: true,
            passkey_count: 1,
            created_at: now_unix - 1000,
        },
        vmk: vmk.duplicate(),
        desktop_session_token: "desk_sess_token_abc".to_string(),
        pairing_id: "pair_mock_01".to_string(),
        client_secret: "csec_mock_01".to_string(),
        qr_token: "qrtok_mock_01".to_string(),
        client_public_key: String::new(),
        rdp_ticket_id: "tkt_rdp_01".to_string(),
        vmk_handoff_ticket_id: "tkt_vmk_handoff_99".to_string(),
        now_unix,
        heartbeat_calls: 0,
        reported_states: Vec::new(),
        pairing_closed: false,
        vault_items: HashMap::new(),
        sync_seq: 0,
        phone_refs: HashMap::new(),
        saw_origin_or_cookie: false,
    }));

    let transport = Arc::new(MockHttpTransport {
        state: Arc::clone(&state),
    });
    let client = ControlPlaneClient::with_transport("https://mock.owncore.test", transport)
        .expect("build mock transport client");

    // 1. 配对创建 + 校验 `#pairing_id.qr_token.pk_pc`
    let mut session = client
        .create_pairing(
            Some("主力工作站".to_string()),
            PairingSessionMode::FastSession,
        )
        .await
        .expect("create pairing");
    let expected_fragment = format!(
        "#{}.{}.{}",
        session.pairing_id,
        session.qr_token.expose(),
        session.client_public_key_b64()
    );
    assert!(session.qr_url.expose().ends_with(&expected_fragment));

    // 2. 心跳分页 + 自动解密 VMK 交接信封
    let hb = client
        .heartbeat_pairing_and_decrypt_vmk(&mut session, Some(now_unix))
        .await
        .expect("heartbeat & decrypt vmk");
    assert_eq!(session.ticket_cursor, 5);
    assert_eq!(hb.handoff_ticket_id.as_deref(), Some("tkt_vmk_handoff_99"));
    let handed_vmk = hb.vmk_handoff.expect("vmk handoff decrypted");
    assert!(handed_vmk.vmk.ct_eq(&vmk));

    // 3. 领取并自动解密高敏 RDP 凭据信封 + 校验过期窗拦截
    let claimed = client
        .claim_rdp_ticket(&session, "tkt_rdp_01", Some(now_unix))
        .await
        .expect("claim rdp ticket");
    assert_eq!(claimed.credential.host, "10.66.0.8");
    assert_eq!(claimed.credential.domain.as_deref(), Some("PROD"));
    assert_eq!(
        claimed.credential.password.expose_secret(),
        "PhoneVault#OneTimePass!"
    );

    // 时间窗外（已过期）必须拒绝解密
    let expired_res = client
        .claim_rdp_ticket(&session, "tkt_rdp_01", Some(now_unix + 60))
        .await;
    assert!(matches!(
        expired_res,
        Err(VaultError::Crypto(CryptoError::EnvelopeExpired))
    ));

    // 经 /claim 路径领取默认 VMK 交接信封
    let claimed_vmk = client
        .claim_vmk_handoff(
            &session,
            DEFAULT_VMK_HANDOFF_TICKET_ID,
            &user_id.to_string(),
            Some(now_unix),
        )
        .await
        .expect("claim vmk handoff");
    assert!(claimed_vmk.vmk.ct_eq(&vmk));

    // 回报状态并关闭配对
    client
        .report_ticket(
            &session,
            &ReportTicketRequest {
                ticket_id: "tkt_rdp_01".to_string(),
                session_state: TicketSessionState::Connected,
                error_code: None,
            },
        )
        .await
        .expect("report ticket");
    client.close_pairing(&session).await.expect("close pairing");

    // 4. 桌面端 TOTP 快速解锁（正常 + 错误码拒绝）
    let unlock_resp = client
        .totp_unlock(&TotpUnlockRequest {
            username: "ops_admin".to_string(),
            code: SensitiveString::from("123456"),
            device_id: "dev_win_1".to_string(),
            device_name: Some("开发机".to_string()),
            requested_ttl_secs: Some(3600),
        })
        .await
        .expect("totp unlock");
    assert_eq!(unlock_resp.session_token.expose(), "desk_sess_token_abc");

    let bad_totp = client
        .totp_unlock(&TotpUnlockRequest {
            username: "ops_admin".to_string(),
            code: SensitiveString::from("000000"),
            device_id: "dev_win_1".to_string(),
            device_name: None,
            requested_ttl_secs: None,
        })
        .await;
    assert!(matches!(
        bad_totp,
        Err(VaultError::Api(err)) if err.code == ErrorCode::TotpInvalidCode
    ));

    // 5. 手机 Vault 非敏感索引 CRUD
    let phone_ref = PhoneVaultRef {
        id: "pref_01".to_string(),
        display_name: "核心堡垒机".to_string(),
        host: "10.77.0.1".to_string(),
        port: 3389,
        username: "Administrator".to_string(),
        domain: Some("CORP".to_string()),
        updated_at: now_unix,
    };
    let saved_ref = client
        .upsert_phone_ref(&unlock_resp.session_token, &phone_ref)
        .await
        .expect("put phone ref");
    assert_eq!(saved_ref, phone_ref);
    let listed = client
        .list_phone_refs(&unlock_resp.session_token)
        .await
        .expect("list phone refs");
    assert_eq!(listed, vec![phone_ref]);
    client
        .delete_phone_ref(&unlock_resp.session_token, "pref_01")
        .await
        .expect("delete phone ref");
    assert!(
        client
            .list_phone_refs(&unlock_resp.session_token)
            .await
            .expect("list empty")
            .is_empty()
    );

    // 6. 云端零知识 E2EE 双向同步 + 409 Conflict 三种合并策略验证
    let mut client_a = VaultManager::cloud_session();
    client_a.unlock_cloud_session(user_id, unlock_resp.session_token.clone(), vmk.duplicate());

    let host_v1 = sample_host("共享主机", "10.80.0.1", 3389, "ops_v1");
    let shared_id = client_a.upsert_host(host_v1).expect("a insert");
    let push_a = VaultSyncEngine::push_dirty_items(&client, &mut client_a)
        .await
        .expect("a push v1");
    assert_eq!(push_a.accepted_count, 1);
    assert!(push_a.conflicts.is_empty());

    // 确认服务端只存密文，无任何主机明文
    {
        let st = state.lock().await;
        let stored = st.vault_items.get(&shared_id).expect("stored cipher");
        assert!(!stored.ciphertext_b64.contains("10.80.0.1"));
        assert!(!stored.ciphertext_b64.contains("共享主机"));
    }

    // 第二台客户端 B 分页拉取 v1（limit = 1 验证分页逻辑）
    let mut client_b = VaultManager::cloud_session();
    client_b.unlock_cloud_session(user_id, unlock_resp.session_token.clone(), vmk.duplicate());
    let pull_b = VaultSyncEngine::pull_changes(&client, &mut client_b, Some(1))
        .await
        .expect("b pull");
    assert_eq!(pull_b.applied_count, 1);
    assert_eq!(
        client_b.get_host(shared_id).unwrap().unwrap().username,
        "ops_v1"
    );

    // 客户端 A 将该主机修改推送为 v2
    let mut h_a2 = client_a.get_host(shared_id).unwrap().unwrap().clone();
    h_a2.username = "ops_from_A_v2".to_string();
    client_a.upsert_host(h_a2).expect("a edit");
    VaultSyncEngine::push_dirty_items(&client, &mut client_a)
        .await
        .expect("a push v2");

    // 客户端 B 在不知情的情况下基于 v1 修改并推送 -> 触发 HTTP 409 Conflict!
    let mut h_b = client_b.get_host(shared_id).unwrap().unwrap().clone();
    h_b.username = "ops_from_B_conflict".to_string();
    client_b.upsert_host(h_b).expect("b edit");
    let conflict_push = VaultSyncEngine::push_dirty_items(&client, &mut client_b)
        .await
        .expect("b push gets 409 conflict");
    assert!(conflict_push.had_http_conflict);
    assert_eq!(conflict_push.conflicts.len(), 1);
    let conflict = &conflict_push.conflicts[0];
    assert_eq!(conflict.expected_version, 1);
    assert_eq!(conflict.remote_version, 2);

    // 策略 1: KeepBothDuplicate（原 ID 采纳 A 的 v2，本地 B 的改动克隆为新 UUID 并推送！）
    let dup_id = VaultSyncEngine::resolve_conflict(
        &mut client_b,
        conflict,
        ConflictResolution::KeepBothDuplicate,
    )
    .expect("resolve keep both")
    .expect("created duplicate uuid");
    assert_ne!(dup_id, shared_id);
    assert_eq!(
        client_b.get_host(shared_id).unwrap().unwrap().username,
        "ops_from_A_v2"
    );
    assert_eq!(
        client_b.get_host(dup_id).unwrap().unwrap().username,
        "ops_from_B_conflict"
    );
    assert!(
        client_b
            .get_host(dup_id)
            .unwrap()
            .unwrap()
            .name
            .contains("本地副本")
    );
    let push_dup = VaultSyncEngine::push_dirty_items(&client, &mut client_b)
        .await
        .expect("push duplicate copy");
    assert_eq!(push_dup.accepted_count, 1);
    assert!(push_dup.conflicts.is_empty());

    // 策略 2: KeepLocal（客户端 A 基于过时版本修改冲突后保留本地并重推覆盖成功）
    let mut h_b3 = client_b.get_host(shared_id).unwrap().unwrap().clone();
    h_b3.username = "ops_from_B_v3".to_string();
    client_b.upsert_host(h_b3).expect("b edit v3");
    VaultSyncEngine::push_dirty_items(&client, &mut client_b)
        .await
        .expect("b push v3");

    let mut h_a_local = client_a.get_host(shared_id).unwrap().unwrap().clone();
    h_a_local.username = "ops_A_wins_v4".to_string();
    client_a.upsert_host(h_a_local).expect("a edit stale");
    let c2 = VaultSyncEngine::push_dirty_items(&client, &mut client_a)
        .await
        .expect("a gets 409");
    assert!(c2.had_http_conflict);
    VaultSyncEngine::resolve_conflict(
        &mut client_a,
        &c2.conflicts[0],
        ConflictResolution::KeepLocal,
    )
    .expect("resolve keep local");
    let push_win = VaultSyncEngine::push_dirty_items(&client, &mut client_a)
        .await
        .expect("a re-push wins");
    assert_eq!(push_win.accepted_count, 1);
    assert!(push_win.conflicts.is_empty());

    // 策略 3: KeepRemote（客户端 B 基于过时 v3 修改，遇冲突直接采纳远端 v4）
    let mut h_b_stale = client_b.get_host(shared_id).unwrap().unwrap().clone();
    h_b_stale.username = "ops_B_discarded".to_string();
    client_b.upsert_host(h_b_stale).expect("b edit stale");
    let c3 = VaultSyncEngine::push_dirty_items(&client, &mut client_b)
        .await
        .expect("b gets 409");
    assert!(c3.had_http_conflict);
    VaultSyncEngine::resolve_conflict(
        &mut client_b,
        &c3.conflicts[0],
        ConflictResolution::KeepRemote,
    )
    .expect("resolve keep remote");
    assert_eq!(
        client_b.get_host(shared_id).unwrap().unwrap().username,
        "ops_A_wins_v4"
    );
    assert!(client_b.dirty_items().is_empty());

    // 最终安全核验：全链路绝未发送 Origin 或 Cookie，回报与关闭状态一致
    {
        let st = state.lock().await;
        assert!(!st.saw_origin_or_cookie);
        assert!(st.pairing_closed);
        assert_eq!(st.reported_states, vec![TicketSessionState::Connected]);
    }
}

#[tokio::test]
#[ignore = "需要环回 TCP connect 权限（在允许本地套接字的环境中通过 --ignored 运行）"]
async fn control_plane_real_tcp_loopback_roundtrip() {
    let user_id = Uuid::new_v4();
    let vmk = VaultMasterKey::generate().expect("vmk");
    let now_unix = 1_765_000_000i64;
    let state = Arc::new(Mutex::new(MockServerState {
        user: UserSummary {
            id: user_id,
            username: "ops_admin".to_string(),
            display_name: "主控运维".to_string(),
            role: UserRole::Admin,
            enabled: true,
            auth_epoch: 1,
            handle: "handle_01".to_string(),
            totp_enabled: true,
            passkey_count: 1,
            created_at: now_unix - 1000,
        },
        vmk: vmk.duplicate(),
        desktop_session_token: "desk_sess_token_abc".to_string(),
        pairing_id: "pair_tcp_01".to_string(),
        client_secret: "csec_tcp_01".to_string(),
        qr_token: "qrtok_tcp_01".to_string(),
        client_public_key: String::new(),
        rdp_ticket_id: "tkt_rdp_01".to_string(),
        vmk_handoff_ticket_id: "tkt_vmk_handoff_99".to_string(),
        now_unix,
        heartbeat_calls: 0,
        reported_states: Vec::new(),
        pairing_closed: false,
        vault_items: HashMap::new(),
        sync_seq: 0,
        phone_refs: HashMap::new(),
        saw_origin_or_cookie: false,
    }));

    let (base_url, server_handle) = start_mock_control_plane(Arc::clone(&state)).await;
    let client = ControlPlaneClient::with_default_client(&base_url).expect("build tcp client");
    let session = client
        .create_pairing(
            Some("LoopbackPC".to_string()),
            PairingSessionMode::FastSession,
        )
        .await
        .expect("tcp create pairing");
    assert_eq!(session.pairing_id, "pair_tcp_01");
    client.close_pairing(&session).await.expect("tcp close");
    server_handle.abort();
}

#[test]
fn debug_outputs_never_leak_secrets_or_tokens() {
    let mut mgr = VaultManager::cloud_session();
    let vmk = VaultMasterKey::generate().expect("vmk");
    mgr.unlock_cloud_session(
        Uuid::new_v4(),
        SensitiveString::from("SUPER_SECRET_BEARER_TOKEN_999"),
        vmk,
    );
    let h = sample_host("机密主机", "10.0.0.9", 3389, "ops");
    let hid = mgr
        .upsert_host_with_password(
            h.clone(),
            Some(SensitiveString::from("ULTRA_SECRET_RDP_PASS")),
        )
        .expect("upsert");

    let mgr_dbg = format!("{mgr:?}");
    assert!(!mgr_dbg.contains("SUPER_SECRET_BEARER_TOKEN_999"));
    assert!(!mgr_dbg.contains("ULTRA_SECRET_RDP_PASS"));

    let editor = mgr.create_batch_editor(&[hid]).expect("editor");
    let editor_dbg = format!("{editor:?}");
    assert!(editor_dbg.contains("[REDACTED]"));
    assert!(!editor_dbg.contains("ULTRA_SECRET_RDP_PASS"));

    let draft = owncore_vault::ImportedHostDraft {
        host: h,
        password: Some(SensitiveString::from("IMPORTED_SECRET_PASS_777")),
        group_name: None,
        source_row: 1,
    };
    let draft_dbg = format!("{draft:?}");
    assert!(draft_dbg.contains("[REDACTED]"));
    assert!(!draft_dbg.contains("IMPORTED_SECRET_PASS_777"));

    let req = HttpRequestData {
        method: "POST".to_string(),
        url: "https://example.test/api/v1/vault/push".to_string(),
        headers: vec![(
            "Authorization".to_string(),
            "Bearer TOP_SECRET_HDR_TOKEN".to_string(),
        )],
        body: Some(b"{\"code\":\"987654\"}".to_vec()),
    };
    let req_dbg = format!("{req:?}");
    assert!(req_dbg.contains("[REDACTED]"));
    assert!(!req_dbg.contains("TOP_SECRET_HDR_TOKEN"));
    assert!(!req_dbg.contains("987654"));
}

#[test]
fn batch_edit_password_update_clear_and_atomic_rollback() {
    let mut mgr = VaultManager::guest_zero_disk();
    mgr.unlock_guest_ephemeral().expect("unlock");

    let id1 = mgr
        .upsert_host_with_password(
            sample_host("H1", "10.1.0.1", 3389, "u1"),
            Some(SensitiveString::from("InitPass1")),
        )
        .expect("h1");
    let id2 = mgr
        .upsert_host_with_password(
            sample_host("H2", "10.1.0.2", 3389, "u2"),
            Some(SensitiveString::from("InitPass2")),
        )
        .expect("h2");

    // 批量更新密码
    let mut ed = mgr.create_batch_editor(&[id1, id2]).expect("ed");
    ed.set_password(Some(SensitiveString::from("UnifiedRotated#2026")));
    let sum = mgr.apply_batch_edit(&ed).expect("apply pwd");
    assert!(sum.password_updated);
    assert_eq!(
        mgr.host_password(id1).unwrap().map(SensitiveString::expose),
        Some("UnifiedRotated#2026")
    );
    assert_eq!(
        mgr.host_password(id2).unwrap().map(SensitiveString::expose),
        Some("UnifiedRotated#2026")
    );

    // 批量清空密码 -> 转为 AskOnConnect 且清零删除独立 Secret
    let mut ed_clear = mgr.create_batch_editor(&[id1, id2]).expect("ed clear");
    ed_clear.set_password(None);
    mgr.apply_batch_edit(&ed_clear).expect("clear pwd");
    assert!(mgr.host_password(id1).unwrap().is_none());
    assert!(mgr.host_password(id2).unwrap().is_none());
    assert_eq!(
        mgr.get_host(id1).unwrap().unwrap().credential_source,
        CredentialSource::AskOnConnect
    );
    assert!(mgr.secrets().unwrap().is_empty());

    // 原子回滚验证：非法端口 0 导致提交失败时，同行修改的 username 也不应落库
    let mut bad_ed = mgr.create_batch_editor(&[id1]).expect("single");
    assert!(bad_ed.set_port(0).is_err());
    bad_ed.set_username("ShouldRollback");
    bad_ed.port.set(0);
    assert!(mgr.apply_batch_edit(&bad_ed).is_err());
    assert_eq!(mgr.get_host(id1).unwrap().unwrap().username, "u1");
}

#[test]
fn clipboard_literal_find_replace_custom_separators_and_resolution() {
    let src = "SRV-A;10.9.0.1;admin;1920*1080\nSRV-B;10.9.0.2;ADMIN;auto";
    // 不区分大小写字面量替换
    let (replaced_ci, cnt_ci) = apply_find_replace(
        src,
        &FindReplaceOptions {
            find: "admin".to_string(),
            replace: "ops".to_string(),
            case_sensitive: false,
            use_regex: false,
        },
    )
    .expect("ci replace");
    assert_eq!(cnt_ci, 2);
    assert!(!replaced_ci.contains("ADMIN"));

    // 区分大小写字面量替换
    let (_replaced_cs, cnt_cs) = apply_find_replace(
        src,
        &FindReplaceOptions {
            find: "admin".to_string(),
            replace: "ops".to_string(),
            case_sensitive: true,
            use_regex: false,
        },
    )
    .expect("cs replace");
    assert_eq!(cnt_cs, 1);

    // 非法正则必须返回 InvalidRegex
    assert!(matches!(
        apply_find_replace(
            src,
            &FindReplaceOptions {
                find: "[unclosed".to_string(),
                replace: String::new(),
                case_sensitive: false,
                use_regex: true,
            }
        ),
        Err(VaultError::InvalidRegex(_))
    ));

    let preview = parse_clipboard_preview(
        &replaced_ci,
        &ClipboardParseOptions {
            cell_separator: ";".to_string(),
            ..Default::default()
        },
    )
    .expect("custom sep preview");
    assert_eq!(preview.rows.len(), 2);

    let outcome = import_from_clipboard_preview(
        &preview,
        &[
            ImportFieldTarget::Name,
            ImportFieldTarget::Host,
            ImportFieldTarget::Username,
            ImportFieldTarget::Resolution,
        ],
        &[],
        DuplicatePolicy::AutoDeduplicate,
        3389,
    )
    .expect("import with resolution");
    assert_eq!(outcome.drafts[0].host.rdp_override.width, Some(1920));
    assert_eq!(outcome.drafts[0].host.rdp_override.height, Some(1080));
    assert_eq!(outcome.drafts[1].host.rdp_override.width, Some(0));
    assert_eq!(outcome.drafts[1].host.rdp_override.height, Some(0));
}

#[tokio::test]
async fn sync_with_strategy_and_soft_delete_tombstone_propagation() {
    let user_id = Uuid::new_v4();
    let vmk = VaultMasterKey::generate().expect("vmk");
    let now_unix = 1_765_000_000i64;
    let token = SensitiveString::from("sync_token_01");

    let state = Arc::new(Mutex::new(MockServerState {
        user: UserSummary {
            id: user_id,
            username: "sync_user".to_string(),
            display_name: "同步用户".to_string(),
            role: UserRole::User,
            enabled: true,
            auth_epoch: 1,
            handle: "h".to_string(),
            totp_enabled: false,
            passkey_count: 1,
            created_at: now_unix,
        },
        vmk: vmk.duplicate(),
        desktop_session_token: token.expose().to_string(),
        pairing_id: "p".to_string(),
        client_secret: "s".to_string(),
        qr_token: "q".to_string(),
        client_public_key: String::new(),
        rdp_ticket_id: "r".to_string(),
        vmk_handoff_ticket_id: "v".to_string(),
        now_unix,
        heartbeat_calls: 0,
        reported_states: Vec::new(),
        pairing_closed: false,
        vault_items: HashMap::new(),
        sync_seq: 0,
        phone_refs: HashMap::new(),
        saw_origin_or_cookie: false,
    }));

    let client = ControlPlaneClient::with_transport(
        "https://mock.owncore.test",
        Arc::new(MockHttpTransport { state }),
    )
    .expect("client");

    let mut dev_a = VaultManager::cloud_session();
    dev_a.unlock_cloud_session(user_id, token.clone(), vmk.duplicate());
    let mut dev_b = VaultManager::cloud_session();
    dev_b.unlock_cloud_session(user_id, token, vmk);

    let hid = dev_a
        .upsert_host(sample_host("待删除节点", "10.90.0.1", 3389, "ops"))
        .expect("insert");
    let rep_a = VaultSyncEngine::sync_with_strategy(
        &client,
        &mut dev_a,
        ConflictResolution::KeepLocal,
        None,
    )
    .await
    .expect("a sync");
    assert_eq!(rep_a.total_pushed_accepted, 1);

    let rep_b = VaultSyncEngine::sync_with_strategy(
        &client,
        &mut dev_b,
        ConflictResolution::KeepRemote,
        None,
    )
    .await
    .expect("b sync");
    assert_eq!(rep_b.pull.applied_count, 1);
    assert!(dev_b.get_host(hid).unwrap().is_some());

    // 设备 A 删除该主机 -> 推送软删除墓碑 -> 设备 B 增量拉取自动删除本地副本
    dev_a.remove_host(hid).expect("remove host");
    VaultSyncEngine::sync_with_strategy(&client, &mut dev_a, ConflictResolution::KeepLocal, None)
        .await
        .expect("push delete");

    let rep_b_del = VaultSyncEngine::sync_with_strategy(
        &client,
        &mut dev_b,
        ConflictResolution::KeepRemote,
        None,
    )
    .await
    .expect("pull delete");
    assert_eq!(rep_b_del.pull.deleted_count, 1);
    assert!(dev_b.get_host(hid).unwrap().is_none());
}

#[test]
fn backup_delete_snapshot_rejects_outside_path_and_guest_mode() {
    let dir = TempTestDir::new("backup_delete_guard");
    let backup_dir = dir.path().join("backups");
    let outside_file = dir.path().join("outside.ocbackup");
    fs::write(&outside_file, b"important").expect("write outside");

    let bm = BackupManager::new(&backup_dir)
        .with_kdf(CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST));
    let pass = SecretString::new("DeleteTestPass#1".to_string());

    let mut mgr = VaultManager::guest_zero_disk();
    mgr.unlock_guest_ephemeral().expect("unlock");
    mgr.upsert_host(sample_host("节点", "10.1.2.3", 3389, "ops"))
        .expect("host");
    let snap = mgr.to_snapshot(true).expect("snap");

    let created = match bm
        .create_snapshot(VaultRuntimeMode::LocalOffline, &snap, &pass, true, None)
        .expect("create")
    {
        SnapshotWriteOutcome::Created(m) => m,
        SnapshotWriteOutcome::SkippedUnchanged { .. } => panic!("expected created"),
    };

    // GuestZeroDisk 禁止删除
    assert!(matches!(
        bm.delete_snapshot(VaultRuntimeMode::GuestZeroDisk, &created.file_path),
        Err(VaultError::DiskWriteForbiddenInGuestMode)
    ));
    // 禁止删除备份目录之外的文件
    assert!(
        bm.delete_snapshot(VaultRuntimeMode::LocalOffline, &outside_file)
            .is_err()
    );
    assert!(outside_file.is_file());

    // 正常删除目录内快照
    bm.delete_snapshot(VaultRuntimeMode::LocalOffline, &created.file_path)
        .expect("delete valid");
    assert!(bm.list_snapshots().expect("empty").is_empty());
}

#[test]
fn build_pairing_qr_url_rejects_cross_origin_and_dangerous_schemes() {
    let base = Url::parse("https://rdp.owncore.example").expect("base url");
    let pid = "pair_sec_01";
    let tok = "qr_tok_secret";
    let pk = "pk_pc_b64url";
    let expected_fallback = format!("https://rdp.owncore.example/pair#{pid}.{tok}.{pk}");

    // 1. 合法同源路径（允许自定义子路径并保留同源）
    let same_origin = owncore_vault::build_pairing_qr_url(
        &base,
        "https://rdp.owncore.example/custom/pair#old",
        pid,
        tok,
        pk,
    );
    assert_eq!(
        same_origin.expose(),
        format!("https://rdp.owncore.example/custom/pair#{pid}.{tok}.{pk}")
    );

    // 2. 跨源第三方域名 -> 必须安全回退至 base_url/pair
    let cross_origin = owncore_vault::build_pairing_qr_url(
        &base,
        "https://evil.attacker.invalid/pair#steal",
        pid,
        tok,
        pk,
    );
    assert_eq!(cross_origin.expose(), expected_fallback);

    // 3. 协议降级（https -> http）与端口漂移 -> 必须安全回退
    let downgrade =
        owncore_vault::build_pairing_qr_url(&base, "http://rdp.owncore.example/pair", pid, tok, pk);
    assert_eq!(downgrade.expose(), expected_fallback);

    let wrong_port = owncore_vault::build_pairing_qr_url(
        &base,
        "https://rdp.owncore.example:8443/pair",
        pid,
        tok,
        pk,
    );
    assert_eq!(wrong_port.expose(), expected_fallback);

    // 4. 危险伪协议（javascript: / data: / file:）与带内联 userinfo 伪装 URL -> 全部安全回退
    for dangerous in [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///C:/Windows/win.ini",
        "https://attacker@rdp.owncore.example/pair",
        "not a url",
    ] {
        let safe = owncore_vault::build_pairing_qr_url(&base, dangerous, pid, tok, pk);
        assert_eq!(
            safe.expose(),
            expected_fallback,
            "危险或畸形 server_qr_url 必须回退到 base_url/pair: {dangerous}"
        );
    }
}

#[test]
fn large_payload_serialization_over_1kib_roundtrips_cleanly() {
    // 验证超过 1 KiB 的大密文载荷（含长 SSH 私钥样式凭据与数十台主机）经两遍零重分配序列化后
    // 在 .ocdb 落盘/重开、.ocbackup 导出/还原与明文 CSV 导出全链路无误。
    let dir = TempTestDir::new("large_zero_realloc");
    let ocdb_path = dir.path().join("large.ocdb");
    let store = LocalVaultStore::new(&ocdb_path).with_argon2_params(Argon2idParams::FAST_TEST);
    let pass = SecretString::new("LargeVaultPass#2026".to_string());

    let mut mgr = VaultManager::local_offline(store.clone());
    mgr.init_local_offline(store.clone(), &pass, None)
        .expect("init large local");

    let big_pem = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----",
        "K".repeat(3_500)
    );
    for idx in 0..25u16 {
        let mut h = sample_host(
            &format!("大库节点-{idx:02}"),
            &format!("10.200.1.{}", idx + 1),
            3389 + idx,
            "ops_large",
        );
        h.notes = "长备注填充用于跨越 1 KiB 边界校验零重分配序列化".repeat(4);
        mgr.upsert_host_with_password(
            h,
            Some(SensitiveString::from(format!(
                "Pwd-{idx:02}-{}",
                &big_pem[..200]
            ))),
        )
        .expect("upsert large host");
    }

    mgr.persist_local().expect("persist large ocdb");
    let mut reopened = VaultManager::new(VaultRuntimeMode::LocalOffline);
    reopened
        .unlock_local_offline(store, &pass)
        .expect("reopen large ocdb");
    assert_eq!(reopened.hosts().unwrap().len(), 25);

    let snap = reopened.to_snapshot(true).expect("large snap");
    let (bk_bytes, _pkg) = export_ocbackup_bytes(
        &snap,
        &pass,
        &OcBackupExportOptions {
            kdf: CryptoKdfParams::Argon2id(Argon2idParams::FAST_TEST),
            include_secrets: true,
            note: Some("大载荷零重分配校验".to_string()),
        },
    )
    .expect("export large backup");
    assert!(bk_bytes.len() > 8_192);
    let (restored, _hdr) = restore_ocbackup_bytes(&bk_bytes, &pass).expect("restore large backup");
    assert_eq!(restored.hosts.len(), 25);
    assert_eq!(restored.secrets.len(), 25);

    let plain_csv = export_csv_bytes(
        &snap,
        &CsvExportOptions {
            include_plaintext_passwords: true,
            ..Default::default()
        },
    )
    .expect("export large plain csv");
    assert!(plain_csv.len() > 8_192);
}

#[test]
fn legacy_vault_snapshot_and_ocdb_auto_insert_latency_column_preserving_custom_columns() {
    let dir = TempTestDir::new("legacy_column_migration");
    let ocdb_path = dir.path().join("legacy.ocdb");
    let store = LocalVaultStore::new(&ocdb_path).with_argon2_params(Argon2idParams::FAST_TEST);
    let pass = SecretString::new("LegacyColumnsPass#2026".to_string());
    let vmk = VaultMasterKey::generate().expect("vmk");

    // 构造不含 Latency 列的旧版列清单 + 自定义列
    let custom_col_id = Uuid::new_v4();
    let mut legacy_cols: Vec<ColumnDef> = ColumnDef::default_columns()
        .into_iter()
        .filter(|c| c.built_in_kind != Some(BuiltInColumnKind::Latency))
        .enumerate()
        .map(|(idx, mut c)| {
            c.sort_order = idx as i64;
            c
        })
        .collect();
    legacy_cols.push(ColumnDef {
        id: custom_col_id,
        key: "rack".to_string(),
        name: "机柜".to_string(),
        width_px: 120,
        visible: true,
        pinned: false,
        built_in_kind: None,
        sort_order: 20,
    });
    assert!(
        !legacy_cols
            .iter()
            .any(|c| c.built_in_kind == Some(BuiltInColumnKind::Latency))
    );

    let legacy_snapshot = VaultSnapshot {
        schema_version: 1,
        exported_at: 1_765_000_000,
        hosts: vec![sample_host("老库主机", "10.10.1.8", 3389, "ops")],
        groups: Vec::new(),
        columns: legacy_cols,
        proxies: Vec::new(),
        settings: VaultSettings::default(),
        secrets: Vec::new(),
    };

    // 1. 通过 LocalVaultStore 写入旧快照，再经 unlock_local_offline 解锁自动补齐 Latency 列
    store
        .create_new(
            VaultRuntimeMode::LocalOffline,
            &pass,
            &vmk,
            &owncore_vault::LocalVaultPayload {
                snapshot: legacy_snapshot.clone(),
                item_versions: BTreeMap::new(),
                dirty_items: BTreeMap::new(),
                user_id: None,
            },
            0,
        )
        .expect("write legacy ocdb");

    let mut mgr = VaultManager::new(VaultRuntimeMode::LocalOffline);
    mgr.unlock_local_offline(store, &pass)
        .expect("unlock legacy ocdb");

    let cols = mgr.columns().expect("columns");
    assert_eq!(cols[0].built_in_kind, Some(BuiltInColumnKind::Name));
    assert_eq!(cols[1].built_in_kind, Some(BuiltInColumnKind::HostAddress));
    assert_eq!(cols[2].built_in_kind, Some(BuiltInColumnKind::Latency));
    assert_eq!(cols[2].key, "latency");
    assert_eq!(cols[2].name, "延迟");
    assert_eq!(cols[2].width_px, 86);
    assert!(cols[2].visible);
    assert_eq!(cols.last().map(|c| c.id), Some(custom_col_id));
    for (idx, col) in cols.iter().enumerate() {
        assert_eq!(col.sort_order, idx as i64);
    }

    // 2. 快照无 HostAddress 时应插在索引 1 并保留其他列
    let no_host_addr_snap = VaultSnapshot {
        schema_version: 1,
        exported_at: 1_765_000_001,
        hosts: Vec::new(),
        groups: Vec::new(),
        columns: vec![
            ColumnDef {
                id: Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_0001),
                key: "name".to_string(),
                name: "名称".to_string(),
                width_px: 180,
                visible: true,
                pinned: true,
                built_in_kind: Some(BuiltInColumnKind::Name),
                sort_order: 0,
            },
            ColumnDef {
                id: custom_col_id,
                key: "rack".to_string(),
                name: "机柜".to_string(),
                width_px: 120,
                visible: true,
                pinned: false,
                built_in_kind: None,
                sort_order: 5,
            },
        ],
        proxies: Vec::new(),
        settings: VaultSettings::default(),
        secrets: Vec::new(),
    };
    mgr.restore_snapshot(no_host_addr_snap, false)
        .expect("restore without host address");
    let cols2 = mgr.columns().expect("columns 2");
    assert_eq!(cols2.len(), 3);
    assert_eq!(cols2[0].built_in_kind, Some(BuiltInColumnKind::Name));
    assert_eq!(cols2[1].built_in_kind, Some(BuiltInColumnKind::Latency));
    assert_eq!(cols2[2].id, custom_col_id);
    assert_eq!(cols2[0].sort_order, 0);
    assert_eq!(cols2[1].sort_order, 1);
    assert_eq!(cols2[2].sort_order, 2);

    // 3. 已有用户自定义的 Latency 列（例如隐藏并改宽）时严禁覆盖
    let mut customized_latency = ColumnDef::default_latency_column();
    customized_latency.visible = false;
    customized_latency.width_px = 110;
    customized_latency.sort_order = 9;
    let customized_snap = VaultSnapshot {
        schema_version: 1,
        exported_at: 1_765_000_002,
        hosts: Vec::new(),
        groups: Vec::new(),
        columns: vec![
            ColumnDef {
                id: Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_0001),
                key: "name".to_string(),
                name: "名称".to_string(),
                width_px: 180,
                visible: true,
                pinned: true,
                built_in_kind: Some(BuiltInColumnKind::Name),
                sort_order: 0,
            },
            customized_latency.clone(),
        ],
        proxies: Vec::new(),
        settings: VaultSettings::default(),
        secrets: Vec::new(),
    };
    mgr.restore_snapshot(customized_snap, false)
        .expect("restore with customized latency");
    let cols3 = mgr.columns().expect("columns 3");
    assert_eq!(cols3.len(), 2);
    assert_eq!(cols3[1], customized_latency);
}

#[tokio::test]
async fn cloud_sync_pull_column_ensures_latency_column_present() {
    let user_id = Uuid::new_v4();
    let vmk = VaultMasterKey::generate().expect("vmk");
    let now_unix = 1_765_000_000i64;
    let token = SensitiveString::from("sync_col_token");

    let state = Arc::new(Mutex::new(MockServerState {
        user: UserSummary {
            id: user_id,
            username: "col_user".to_string(),
            display_name: "列同步测试".to_string(),
            role: UserRole::User,
            enabled: true,
            auth_epoch: 1,
            handle: "h_col".to_string(),
            totp_enabled: false,
            passkey_count: 1,
            created_at: now_unix,
        },
        vmk: vmk.duplicate(),
        desktop_session_token: token.expose().to_string(),
        pairing_id: "p".to_string(),
        client_secret: "s".to_string(),
        qr_token: "q".to_string(),
        client_public_key: String::new(),
        rdp_ticket_id: "r".to_string(),
        vmk_handoff_ticket_id: "v".to_string(),
        now_unix,
        heartbeat_calls: 0,
        reported_states: Vec::new(),
        pairing_closed: false,
        vault_items: HashMap::new(),
        sync_seq: 0,
        phone_refs: HashMap::new(),
        saw_origin_or_cookie: false,
    }));

    let client = ControlPlaneClient::with_transport(
        "https://mock.owncore.test",
        Arc::new(MockHttpTransport { state }),
    )
    .expect("client");

    // 远端推送一条自定义列
    let mut pusher = VaultManager::cloud_session();
    pusher.unlock_cloud_session(user_id, token.clone(), vmk.duplicate());
    let custom_col_id = Uuid::new_v4();
    pusher
        .upsert_column(ColumnDef {
            id: custom_col_id,
            key: "idc".to_string(),
            name: "机房".to_string(),
            width_px: 100,
            visible: true,
            pinned: false,
            built_in_kind: None,
            sort_order: 15,
        })
        .expect("upsert custom col");
    VaultSyncEngine::push_dirty_items(&client, &mut pusher)
        .await
        .expect("push custom col");

    // 接收端先处于不含 Latency 列的状态，拉取云端列同步后自动补齐 Latency 列
    let mut puller = VaultManager::cloud_session();
    puller.unlock_cloud_session(user_id, token, vmk);
    let legacy_only: Vec<ColumnDef> = ColumnDef::default_columns()
        .into_iter()
        .filter(|c| c.built_in_kind != Some(BuiltInColumnKind::Latency))
        .collect();
    puller.set_columns(legacy_only).expect("set legacy cols");
    assert!(
        !puller
            .columns()
            .unwrap()
            .iter()
            .any(|c| c.built_in_kind == Some(BuiltInColumnKind::Latency))
    );

    VaultSyncEngine::pull_changes(&client, &mut puller, None)
        .await
        .expect("pull remote column");

    let pulled_cols = puller.columns().expect("pulled cols");
    assert!(
        pulled_cols
            .iter()
            .any(|c| c.built_in_kind == Some(BuiltInColumnKind::Latency))
    );
    assert!(pulled_cols.iter().any(|c| c.id == custom_col_id));
    let host_idx = pulled_cols
        .iter()
        .position(|c| c.built_in_kind == Some(BuiltInColumnKind::HostAddress))
        .expect("host addr col");
    assert_eq!(
        pulled_cols[host_idx + 1].built_in_kind,
        Some(BuiltInColumnKind::Latency)
    );
}
