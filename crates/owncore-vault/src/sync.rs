//! 云端零知识 E2EE 双向增量同步引擎与三方冲突解决（`KeepLocal` / `KeepRemote` / `KeepBothDuplicate`）。
//!
//! 密码学绑定：
//! - 每条记录使用 `AES-256-GCM`（12 字节随机 Nonce）加密，AAD 严格绑定
//!   `owncore-vault-v1:{user_id}:{record_id}:{version}`；
//! - 推送新建或更新条目时，`target_version = expected_version + 1`；
//! - 发生 `409 Conflict` 乐观锁冲突时，自动使用内存态 `VaultMasterKey` 解密服务端最新密文，
//!   交由调用方或自动策略按 [`ConflictResolution`] 合并，确保零数据静默丢失。

use std::fmt;

use owncore_crypto::{
    EncryptedPayload, VAULT_CIPHERTEXT_VERSION, VaultMasterKey, decrypt_vault_item,
    encrypt_vault_item,
};
use owncore_protocol::{
    ColumnDef, GroupEntry, HostEntry, ProxyProfile, SecretRecord, SensitiveString,
    VaultItemCiphertext, VaultItemType, VaultPushItem, VaultPushRequest, VaultSettings,
};
use serde::Serialize;
use uuid::Uuid;

use crate::api_client::ControlPlaneClient;
use crate::error::{VaultError, VaultResult};
use crate::local_store::{PendingSyncOp, current_unix_secs, serialize_json_zeroizing};
use crate::manager::{VAULT_SETTINGS_ITEM_ID, VaultManager};

/// 单次同步拉取默认每页条数。
pub const DEFAULT_SYNC_PAGE_LIMIT: u32 = 200;

/// 单次全量拉取允许的最大分页循环次数（防止异常服务端返回恒定 `has_more = true` 引发死循环）。
const MAX_SYNC_PAGES: usize = 500;

/// 自动合并重推的最大重试轮数。
const MAX_AUTO_RESOLVE_ROUNDS: usize = 3;

/// 云端零知识同步乐观锁冲突解决策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConflictResolution {
    /// 保留本地修改：采用服务端最新版本号重新加密并推送覆盖远端。
    KeepLocal,
    /// 采纳远端版本：丢弃本地冲突修改，应用服务端最新解密内容。
    KeepRemote,
    /// 双方保留副本：将远端版本写入原 ID，同时将本地修改克隆为新 UUID 条目并等待推送。
    KeepBothDuplicate,
}

/// 解密后的云端保险库条目统一表示（独立密文凭据在 `Debug` 中强制脱敏）。
#[derive(Clone, PartialEq, Eq)]
pub enum DecryptedVaultItem {
    Host(HostEntry),
    Group(GroupEntry),
    Column(ColumnDef),
    Proxy(ProxyProfile),
    Settings(VaultSettings),
    Secret(SecretRecord),
    Tombstone { id: Uuid, item_type: VaultItemType },
}

impl DecryptedVaultItem {
    /// 返回条目逻辑类别。
    pub const fn item_type(&self) -> VaultItemType {
        match self {
            Self::Host(_) => VaultItemType::Host,
            Self::Group(_) => VaultItemType::Group,
            Self::Column(_) => VaultItemType::Column,
            Self::Proxy(_) => VaultItemType::Proxy,
            Self::Settings(_) => VaultItemType::Settings,
            Self::Secret(_) => VaultItemType::Secret,
            Self::Tombstone { item_type, .. } => *item_type,
        }
    }

    /// 返回条目 ID。
    pub const fn id(&self) -> Uuid {
        match self {
            Self::Host(h) => h.id,
            Self::Group(g) => g.id,
            Self::Column(c) => c.id,
            Self::Proxy(p) => p.id,
            Self::Settings(_) => VAULT_SETTINGS_ITEM_ID,
            Self::Secret(s) => s.id,
            Self::Tombstone { id, .. } => *id,
        }
    }
}

impl fmt::Debug for DecryptedVaultItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(h) => f.debug_tuple("Host").field(h).finish(),
            Self::Group(g) => f.debug_tuple("Group").field(g).finish(),
            Self::Column(c) => f.debug_tuple("Column").field(c).finish(),
            Self::Proxy(p) => f.debug_tuple("Proxy").field(p).finish(),
            Self::Settings(s) => f.debug_tuple("Settings").field(s).finish(),
            Self::Secret(s) => f.debug_tuple("Secret").field(s).finish(),
            Self::Tombstone { id, item_type } => f
                .debug_struct("Tombstone")
                .field("id", id)
                .field("item_type", item_type)
                .finish(),
        }
    }
}

/// 单条解密后的同步冲突详情（同时呈现本地版本与远端最新版本供用户或策略裁决）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncConflict {
    pub id: Uuid,
    pub item_type: VaultItemType,
    pub expected_version: i64,
    pub remote_version: i64,
    pub remote_deleted: bool,
    pub local_item: Option<DecryptedVaultItem>,
    pub remote_item: DecryptedVaultItem,
}

/// 增量拉取执行报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PullSyncReport {
    pub applied_count: usize,
    pub deleted_count: usize,
    pub conflicts: Vec<SyncConflict>,
    pub latest_cursor: i64,
    pub pages_fetched: usize,
}

/// 脏数据推送执行报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PushSyncReport {
    pub accepted_count: usize,
    pub conflicts: Vec<SyncConflict>,
    pub latest_seq: i64,
    pub had_http_conflict: bool,
}

/// 端到端自动同步执行报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullSyncReport {
    pub pull: PullSyncReport,
    pub total_pushed_accepted: usize,
    pub resolved_conflicts: usize,
    pub duplicated_item_ids: Vec<Uuid>,
    pub remaining_conflicts: Vec<SyncConflict>,
}

#[derive(Serialize)]
struct TombstoneWire {
    deleted: bool,
}

/// 将单条明文资产加密为可推送的 [`VaultPushItem`]（严格绑定 `owncore-vault-v1:{user_id}:{id}:{expected_version + 1}`）。
pub fn encrypt_push_item(
    vmk: &VaultMasterKey,
    user_id: Uuid,
    id: Uuid,
    item_type: VaultItemType,
    expected_version: i64,
    plaintext_item: Option<&DecryptedVaultItem>,
) -> VaultResult<VaultPushItem> {
    if expected_version < 0 {
        return Err(VaultError::InvalidFormat(
            "expected_version 不能为负数".to_string(),
        ));
    }
    let next_version = u64::try_from(expected_version.saturating_add(1))
        .map_err(|_| VaultError::InvalidFormat("版本号溢出".to_string()))?;
    let (deleted, plaintext_bytes) = match plaintext_item {
        None | Some(DecryptedVaultItem::Tombstone { .. }) => (
            true,
            serialize_json_zeroizing(&TombstoneWire { deleted: true })?,
        ),
        Some(DecryptedVaultItem::Host(v)) => (false, serialize_json_zeroizing(v)?),
        Some(DecryptedVaultItem::Group(v)) => (false, serialize_json_zeroizing(v)?),
        Some(DecryptedVaultItem::Column(v)) => (false, serialize_json_zeroizing(v)?),
        Some(DecryptedVaultItem::Proxy(v)) => (false, serialize_json_zeroizing(v)?),
        Some(DecryptedVaultItem::Settings(v)) => (false, serialize_json_zeroizing(v)?),
        Some(DecryptedVaultItem::Secret(v)) => (false, serialize_json_zeroizing(v)?),
    };

    let user_id_str = user_id.to_string();
    let record_id_str = id.to_string();
    let encrypted = encrypt_vault_item(
        vmk,
        &user_id_str,
        &record_id_str,
        next_version,
        plaintext_bytes.as_slice(),
    )?;
    drop(plaintext_bytes);

    Ok(VaultPushItem {
        id,
        item_type,
        expected_version,
        ciphertext_b64: encrypted.ciphertext_b64,
        nonce_b64: encrypted.nonce_b64,
        deleted,
    })
}

/// 解密并校验来自服务端的 [`VaultItemCiphertext`]（严格验证 AAD 与版本绑定）。
pub fn decrypt_vault_ciphertext(
    vmk: &VaultMasterKey,
    user_id: Uuid,
    item: &VaultItemCiphertext,
) -> VaultResult<DecryptedVaultItem> {
    if item.version <= 0 {
        return Err(VaultError::InvalidFormat(
            "服务端密文条目 version 必须大于 0".to_string(),
        ));
    }
    let version_u64 = u64::try_from(item.version)
        .map_err(|_| VaultError::InvalidFormat("无效的密文版本号".to_string()))?;
    let payload = EncryptedPayload {
        version: VAULT_CIPHERTEXT_VERSION,
        nonce_b64: item.nonce_b64.clone(),
        ciphertext_b64: item.ciphertext_b64.clone(),
    };

    let user_id_str = user_id.to_string();
    let record_id_str = item.id.to_string();
    let plaintext = decrypt_vault_item(vmk, &user_id_str, &record_id_str, version_u64, &payload)?;

    if item.deleted {
        drop(plaintext);
        return Ok(DecryptedVaultItem::Tombstone {
            id: item.id,
            item_type: item.item_type,
        });
    }

    let decoded = match item.item_type {
        VaultItemType::Host => {
            let v: HostEntry = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("主机密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Host(v)
        }
        VaultItemType::Group => {
            let v: GroupEntry = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("分组密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Group(v)
        }
        VaultItemType::Column => {
            let v: ColumnDef = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("列定义密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Column(v)
        }
        VaultItemType::Proxy => {
            let v: ProxyProfile = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("代理密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Proxy(v)
        }
        VaultItemType::Settings => {
            let v: VaultSettings = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("设置密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Settings(v)
        }
        VaultItemType::Secret => {
            let v: SecretRecord = serde_json::from_slice(plaintext.expose_secret())
                .map_err(|_| VaultError::CorruptedData("凭据密文反序列化失败".to_string()))?;
            DecryptedVaultItem::Secret(v)
        }
    };
    drop(plaintext);

    // 校验内部记录 ID 与外层信封 ID 一致，防止密文串包。
    if !matches!(decoded, DecryptedVaultItem::Settings(_)) && decoded.id() != item.id {
        return Err(VaultError::CorruptedData(
            "密文内部资产 ID 与服务端元数据 ID 不匹配".to_string(),
        ));
    }

    Ok(decoded)
}

/// 云端零知识同步协调器。
pub struct VaultSyncEngine;

impl VaultSyncEngine {
    /// 分页增量拉取云端盲密文并解密合并到 [`VaultManager`]（检测本地未推脏条目冲突）。
    pub async fn pull_changes(
        client: &ControlPlaneClient,
        manager: &mut VaultManager,
        page_limit: Option<u32>,
    ) -> VaultResult<PullSyncReport> {
        let (user_id, token, vmk) = extract_sync_context(manager)?;
        let limit = page_limit.unwrap_or(DEFAULT_SYNC_PAGE_LIMIT);

        let mut report = PullSyncReport {
            latest_cursor: manager.sync_cursor(),
            ..Default::default()
        };

        for _ in 0..MAX_SYNC_PAGES {
            let since = manager.sync_cursor();
            let page = client
                .fetch_vault_changes(&token, since, Some(limit))
                .await?;
            report.pages_fetched += 1;

            for cipher_item in &page.items {
                let decrypted = decrypt_vault_ciphertext(&vmk, user_id, cipher_item)?;
                let local_ver = manager.item_version(cipher_item.id);
                let is_dirty_locally = manager.dirty_items().contains_key(&cipher_item.id);

                if is_dirty_locally && cipher_item.version > local_ver {
                    let local_item =
                        read_local_item_for_sync(manager, cipher_item.id, cipher_item.item_type);
                    report.conflicts.push(SyncConflict {
                        id: cipher_item.id,
                        item_type: cipher_item.item_type,
                        expected_version: local_ver,
                        remote_version: cipher_item.version,
                        remote_deleted: cipher_item.deleted,
                        local_item,
                        remote_item: decrypted,
                    });
                    continue;
                }

                apply_decrypted_remote_item(manager, decrypted, cipher_item.version);
                if cipher_item.deleted {
                    report.deleted_count += 1;
                } else {
                    report.applied_count += 1;
                }
            }

            if page.next_since > manager.sync_cursor() {
                manager.set_sync_cursor(page.next_since);
            }
            report.latest_cursor = manager.sync_cursor();

            if !page.has_more || page.next_since <= since {
                break;
            }
        }

        Ok(report)
    }

    /// 加密并推送当前 [`VaultManager`] 中的全部待同步脏条目，若遇 `409` 乐观锁冲突则解密返回冲突列表。
    pub async fn push_dirty_items(
        client: &ControlPlaneClient,
        manager: &mut VaultManager,
    ) -> VaultResult<PushSyncReport> {
        let (user_id, token, vmk) = extract_sync_context(manager)?;
        let dirty_snapshot: Vec<(Uuid, PendingSyncOp)> = manager
            .dirty_items()
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect();

        if dirty_snapshot.is_empty() {
            return Ok(PushSyncReport {
                accepted_count: 0,
                conflicts: Vec::new(),
                latest_seq: manager.sync_cursor(),
                had_http_conflict: false,
            });
        }

        let mut push_items = Vec::with_capacity(dirty_snapshot.len());
        for (id, op) in &dirty_snapshot {
            let expected_version = manager.item_version(*id);
            let local_payload = if op.deleted {
                None
            } else {
                read_local_item_for_sync(manager, *id, op.item_type)
            };
            let item = encrypt_push_item(
                &vmk,
                user_id,
                *id,
                op.item_type,
                expected_version,
                local_payload.as_ref(),
            )?;
            push_items.push(item);
        }

        let req = VaultPushRequest { items: push_items };
        let outcome = client.push_vault_changes(&token, &req).await?;

        for accepted in &outcome.response.accepted {
            manager.set_item_version(accepted.id, accepted.version);
            manager.clear_dirty(accepted.id);
        }
        if outcome.response.latest_seq > manager.sync_cursor() {
            manager.set_sync_cursor(outcome.response.latest_seq);
        }

        let mut conflicts = Vec::with_capacity(outcome.response.conflicts.len());
        for c in &outcome.response.conflicts {
            let remote_item = decrypt_vault_ciphertext(&vmk, user_id, &c.server_item)?;
            let local_item = read_local_item_for_sync(manager, c.id, c.server_item.item_type);
            conflicts.push(SyncConflict {
                id: c.id,
                item_type: c.server_item.item_type,
                expected_version: c.expected_version,
                remote_version: c.server_item.version,
                remote_deleted: c.server_item.deleted,
                local_item,
                remote_item,
            });
        }

        Ok(PushSyncReport {
            accepted_count: outcome.response.accepted.len(),
            conflicts,
            latest_seq: outcome.response.latest_seq,
            had_http_conflict: outcome.had_http_conflict,
        })
    }

    /// 按指定策略 [`ConflictResolution`] 裁决单条同步冲突；若策略为 `KeepBothDuplicate`，返回新克隆副本的 UUID。
    pub fn resolve_conflict(
        manager: &mut VaultManager,
        conflict: &SyncConflict,
        resolution: ConflictResolution,
    ) -> VaultResult<Option<Uuid>> {
        manager.ensure_unlocked()?;

        match resolution {
            ConflictResolution::KeepLocal => {
                // 推进期望基线版本为远端最新版本号，保持脏标记，下一次 push 即可安全覆写远端。
                manager.set_item_version(conflict.id, conflict.remote_version);
                let is_local_deleted = matches!(
                    conflict.local_item,
                    None | Some(DecryptedVaultItem::Tombstone { .. })
                );
                manager.mark_dirty(conflict.id, conflict.item_type, is_local_deleted);
                Ok(None)
            }
            ConflictResolution::KeepRemote => {
                apply_decrypted_remote_item(
                    manager,
                    conflict.remote_item.clone(),
                    conflict.remote_version,
                );
                manager.clear_dirty(conflict.id);
                Ok(None)
            }
            ConflictResolution::KeepBothDuplicate => {
                // 1. 原 ID 采纳远端最新版本
                apply_decrypted_remote_item(
                    manager,
                    conflict.remote_item.clone(),
                    conflict.remote_version,
                );
                manager.clear_dirty(conflict.id);

                // 2. 若本地存在有效实体（非墓碑且非单例 Settings），克隆为全新 UUID 标记新增待推送
                let Some(local) = conflict.local_item.as_ref() else {
                    return Ok(None);
                };
                let now = current_unix_secs();
                match local {
                    DecryptedVaultItem::Host(h) => {
                        let mut dup = h.clone();
                        dup.id = Uuid::new_v4();
                        dup.name = format!("{} (本地副本)", dup.name);
                        dup.created_at = now;
                        dup.updated_at = now;
                        let new_id = manager.upsert_host(dup)?;
                        Ok(Some(new_id))
                    }
                    DecryptedVaultItem::Group(g) => {
                        let mut dup = g.clone();
                        dup.id = Uuid::new_v4();
                        dup.name = format!("{} (本地副本)", dup.name);
                        dup.updated_at = now;
                        let new_id = manager.upsert_group(dup)?;
                        Ok(Some(new_id))
                    }
                    DecryptedVaultItem::Column(c) => {
                        let mut dup = c.clone();
                        dup.id = Uuid::new_v4();
                        dup.key = format!("{}_local_copy", dup.key);
                        dup.name = format!("{} (本地副本)", dup.name);
                        dup.built_in_kind = None;
                        let new_id = manager.upsert_column(dup)?;
                        Ok(Some(new_id))
                    }
                    DecryptedVaultItem::Proxy(p) => {
                        let mut dup = p.clone();
                        dup.id = Uuid::new_v4();
                        dup.name = format!("{} (本地副本)", dup.name);
                        dup.updated_at = now;
                        let new_id = manager.upsert_proxy(dup)?;
                        Ok(Some(new_id))
                    }
                    DecryptedVaultItem::Secret(s) => {
                        let mut dup = s.clone();
                        dup.id = Uuid::new_v4();
                        dup.updated_at = now;
                        let new_id = manager.upsert_secret(dup)?;
                        Ok(Some(new_id))
                    }
                    DecryptedVaultItem::Settings(s) => {
                        // 全局设置是单例，无法克隆双份，退化为保留本地覆盖
                        manager.update_settings(s.clone())?;
                        Ok(None)
                    }
                    DecryptedVaultItem::Tombstone { .. } => Ok(None),
                }
            }
        }
    }

    /// 执行完整双向同步（增量拉取 -> 按策略合并冲突 -> 批量推送 -> 若仍有 409 冲突自动重试合并）。
    pub async fn sync_with_strategy(
        client: &ControlPlaneClient,
        manager: &mut VaultManager,
        strategy: ConflictResolution,
        page_limit: Option<u32>,
    ) -> VaultResult<FullSyncReport> {
        let mut full = FullSyncReport {
            pull: Self::pull_changes(client, manager, page_limit).await?,
            ..Default::default()
        };

        for conflict in &full.pull.conflicts {
            if let Some(dup_id) = Self::resolve_conflict(manager, conflict, strategy)? {
                full.duplicated_item_ids.push(dup_id);
            }
            full.resolved_conflicts += 1;
        }

        for _ in 0..MAX_AUTO_RESOLVE_ROUNDS {
            let push = Self::push_dirty_items(client, manager).await?;
            full.total_pushed_accepted += push.accepted_count;
            if push.conflicts.is_empty() {
                full.remaining_conflicts.clear();
                return Ok(full);
            }

            for conflict in &push.conflicts {
                if let Some(dup_id) = Self::resolve_conflict(manager, conflict, strategy)? {
                    full.duplicated_item_ids.push(dup_id);
                }
                full.resolved_conflicts += 1;
            }
            full.remaining_conflicts = push.conflicts;
        }

        // 最后一轮如果仍无待推项，清空 remaining_conflicts
        if manager.dirty_items().is_empty() {
            full.remaining_conflicts.clear();
        }
        Ok(full)
    }
}

fn extract_sync_context(
    manager: &VaultManager,
) -> VaultResult<(Uuid, SensitiveString, VaultMasterKey)> {
    let vmk = manager.vmk()?.duplicate();
    let user_id = manager
        .user_id()
        .ok_or_else(|| VaultError::InvalidState("云端同步前必须先绑定 user_id".to_string()))?;
    let token = manager
        .session_token()
        .cloned()
        .ok_or_else(|| VaultError::InvalidState("云端同步前必须具备有效会话令牌".to_string()))?;
    Ok((user_id, token, vmk))
}

fn read_local_item_for_sync(
    manager: &VaultManager,
    id: Uuid,
    item_type: VaultItemType,
) -> Option<DecryptedVaultItem> {
    match item_type {
        VaultItemType::Host => manager
            .get_host(id)
            .ok()
            .flatten()
            .cloned()
            .map(DecryptedVaultItem::Host),
        VaultItemType::Group => manager
            .get_group(id)
            .ok()
            .flatten()
            .cloned()
            .map(DecryptedVaultItem::Group),
        VaultItemType::Column => manager
            .columns()
            .ok()
            .and_then(|cols| cols.iter().find(|c| c.id == id).cloned())
            .map(DecryptedVaultItem::Column),
        VaultItemType::Proxy => manager
            .get_proxy(id)
            .ok()
            .flatten()
            .cloned()
            .map(DecryptedVaultItem::Proxy),
        VaultItemType::Settings => manager
            .settings()
            .ok()
            .cloned()
            .map(DecryptedVaultItem::Settings),
        VaultItemType::Secret => manager
            .get_secret(id)
            .ok()
            .flatten()
            .cloned()
            .map(DecryptedVaultItem::Secret),
    }
}

fn apply_decrypted_remote_item(manager: &mut VaultManager, item: DecryptedVaultItem, version: i64) {
    let id = item.id();
    match item {
        DecryptedVaultItem::Host(h) => manager.apply_remote_host(h),
        DecryptedVaultItem::Group(g) => manager.apply_remote_group(g),
        DecryptedVaultItem::Column(c) => manager.apply_remote_column(c),
        DecryptedVaultItem::Proxy(p) => manager.apply_remote_proxy(p),
        DecryptedVaultItem::Settings(s) => manager.apply_remote_settings(s),
        DecryptedVaultItem::Secret(s) => manager.apply_remote_secret(s),
        DecryptedVaultItem::Tombstone { id, item_type } => {
            manager.apply_remote_delete(id, item_type);
        }
    }
    manager.set_item_version(id, version);
}
