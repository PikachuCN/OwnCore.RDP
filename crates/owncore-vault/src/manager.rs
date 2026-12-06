//! 桌面端三运行态保险库核心管理器（`CloudSession` / `LocalOffline` / `GuestZeroDisk`）。
//!
//! 职责与安全不变量：
//! - 统一维护内存态资产集合：`hosts`、`groups`、`columns`、`proxies`、`settings`、`secrets`；
//! - 所有密钥与凭据使用 `VaultMasterKey` / `SecretString` / `SensitiveString` 托管，
//!   调用 [`VaultManager::lock`] 或释放实例（`Drop`）时立即原地清零全部敏感内存与资产缓存；
//! - `CloudSession`（默认）：2FA 会话解锁后纯内存运行，不落盘本地 `.ocdb` 或明文；
//! - `LocalOffline`（个人工作站可选）：通过 [`LocalVaultStore`] 原子加密持久化至 `.ocdb`，支持断网增删改查；
//! - `GuestZeroDisk`（公共电脑访客模式）：严格禁止任何磁盘写入（本地库、自动备份、导出文件均被显式拒绝），
//!   并保证 `maybe_persist_local` 零 I/O 空操作。

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use owncore_crypto::{KdfParams, SecretString, VaultMasterKey, WrappedVmk, unwrap_vmk, wrap_vmk};
use owncore_protocol::{
    BuiltInColumnKind, ColumnDef, CredentialSource, GroupEntry, HostEntry, HostMark, ProxyAuth,
    ProxyBinding, ProxyProfile, RdpOptions, ResolvedProxyTarget, SecretRecord, SecurityTier,
    SensitiveString, SshAuth, VaultItemType, VaultRuntimeMode, VaultSettings, VaultSnapshot,
    resolve_proxy_chain,
};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::backup::{BackupManager, SnapshotWriteOutcome};
use crate::batch_edit::{BatchEditSummary, BatchHostEditor, BatchRdpOverrideState};
use crate::error::{VaultError, VaultResult, ensure_disk_write_allowed};
use crate::import::ImportOutcome;
use crate::local_store::{
    LocalVaultFile, LocalVaultPayload, LocalVaultStore, PendingSyncOp, current_unix_secs,
};

/// 保险库全局设置条目的固定确定性 UUID（对应 `VaultItemType::Settings` 单例）。
pub const VAULT_SETTINGS_ITEM_ID: Uuid = Uuid::from_u128(0x4f43_0002_0000_0000_0000_0000_0000_0001);

/// 保险库快照结构版本号。
pub const VAULT_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// 批量导入提交结果摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitImportReport {
    pub imported_host_ids: Vec<Uuid>,
    pub created_group_ids: Vec<Uuid>,
    pub created_secret_ids: Vec<Uuid>,
    pub created_custom_columns: Vec<String>,
}

/// 桌面端双模式/三运行态保险库核心管理器。
pub struct VaultManager {
    mode: VaultRuntimeMode,
    unlocked: bool,
    vmk: Option<VaultMasterKey>,
    session_token: Option<SensitiveString>,
    user_id: Option<Uuid>,
    hosts: BTreeMap<Uuid, HostEntry>,
    groups: BTreeMap<Uuid, GroupEntry>,
    columns: Vec<ColumnDef>,
    proxies: BTreeMap<Uuid, ProxyProfile>,
    settings: VaultSettings,
    secrets: BTreeMap<Uuid, SecretRecord>,
    sync_cursor: i64,
    item_versions: BTreeMap<Uuid, i64>,
    dirty_items: BTreeMap<Uuid, PendingSyncOp>,
    local_store: Option<LocalVaultStore>,
    local_vault_id: Option<String>,
    local_revision: u64,
    local_wrapped_vmk: Option<WrappedVmk>,
}

impl fmt::Debug for VaultManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultManager")
            .field("mode", &self.mode)
            .field("unlocked", &self.unlocked)
            .field("has_vmk", &self.vmk.is_some())
            .field("has_session_token", &self.session_token.is_some())
            .field("user_id", &self.user_id)
            .field("host_count", &self.hosts.len())
            .field("group_count", &self.groups.len())
            .field("column_count", &self.columns.len())
            .field("proxy_count", &self.proxies.len())
            .field("secret_count", &self.secrets.len())
            .field("sync_cursor", &self.sync_cursor)
            .field("dirty_count", &self.dirty_items.len())
            .finish()
    }
}

impl Drop for VaultManager {
    fn drop(&mut self) {
        self.lock();
    }
}

impl VaultManager {
    /// 按指定运行模式构造锁定态保险库管理器。
    pub fn new(mode: VaultRuntimeMode) -> Self {
        Self {
            mode,
            unlocked: false,
            vmk: None,
            session_token: None,
            user_id: None,
            hosts: BTreeMap::new(),
            groups: BTreeMap::new(),
            columns: ColumnDef::default_columns(),
            proxies: BTreeMap::new(),
            settings: VaultSettings::default(),
            secrets: BTreeMap::new(),
            sync_cursor: 0,
            item_versions: BTreeMap::new(),
            dirty_items: BTreeMap::new(),
            local_store: None,
            local_vault_id: None,
            local_revision: 0,
            local_wrapped_vmk: None,
        }
    }

    /// 构造默认云端 2FA 内存会话模式保险库管理器。
    pub fn cloud_session() -> Self {
        Self::new(VaultRuntimeMode::CloudSession)
    }

    /// 构造个人机本地离线加密库模式管理器并绑定 `.ocdb` 存储位置。
    pub fn local_offline(store: LocalVaultStore) -> Self {
        let mut mgr = Self::new(VaultRuntimeMode::LocalOffline);
        mgr.local_store = Some(store);
        mgr
    }

    /// 构造公共电脑零落地访客模式管理器（强制禁止一切磁盘写入）。
    pub fn guest_zero_disk() -> Self {
        let mut mgr = Self::new(VaultRuntimeMode::GuestZeroDisk);
        mgr.settings.auto_backup_enabled = false;
        mgr
    }

    /// 返回当前运行态模式。
    pub const fn mode(&self) -> VaultRuntimeMode {
        self.mode
    }

    /// 返回保险库是否处于已解锁可用状态。
    pub const fn is_unlocked(&self) -> bool {
        self.unlocked && self.vmk.is_some()
    }

    /// 返回当前绑定的云端用户 ID（离线独立库未绑定云端账号时为 `None`）。
    pub const fn user_id(&self) -> Option<Uuid> {
        self.user_id
    }

    /// 绑定或更新云端用户 ID。
    pub fn set_user_id(&mut self, user_id: Uuid) {
        self.user_id = Some(user_id);
    }

    /// 返回当前云端会话 Bearer 令牌引用（仅内存态）。
    pub fn session_token(&self) -> Option<&SensitiveString> {
        self.session_token.as_ref()
    }

    /// 更新当前云端会话 Bearer 令牌（例如扫码续期或 TOTP 快速解锁后）。
    pub fn set_session_token(&mut self, token: SensitiveString) {
        if let Some(mut prev) = self.session_token.take() {
            prev.zeroize();
        }
        self.session_token = Some(token);
    }

    /// 返回内存中当前主密钥引用（锁定态报错）。
    pub fn vmk(&self) -> VaultResult<&VaultMasterKey> {
        if !self.unlocked {
            return Err(VaultError::VaultLocked);
        }
        self.vmk.as_ref().ok_or(VaultError::VaultLocked)
    }

    /// 返回当前云端增量同步游标。
    pub const fn sync_cursor(&self) -> i64 {
        self.sync_cursor
    }

    /// 返回各条目已知的云端乐观锁版本号映射。
    pub fn item_versions(&self) -> &BTreeMap<Uuid, i64> {
        &self.item_versions
    }

    /// 返回尚未推送至云端的本地脏条目集合。
    pub fn dirty_items(&self) -> &BTreeMap<Uuid, PendingSyncOp> {
        &self.dirty_items
    }

    /// 返回当前绑定的本地离线库存储引用（若有）。
    pub fn local_store(&self) -> Option<&LocalVaultStore> {
        self.local_store.as_ref()
    }

    // ------------------------------------------------------------------------
    // 解锁、锁定清零与三运行态无缝切换
    // ------------------------------------------------------------------------

    /// 立即锁定保险库并彻底清零内存中全部主密钥、会话令牌、RDP/代理凭据与资产缓存。
    pub fn lock(&mut self) {
        for (_, mut secret) in std::mem::take(&mut self.secrets) {
            secret.value.zeroize();
            if let Some(mut pass) = secret.passphrase.take() {
                pass.zeroize();
            }
        }

        for (_, mut proxy) in std::mem::take(&mut self.proxies) {
            zeroize_proxy_secrets(&mut proxy);
        }

        if let Some(mut tok) = self.session_token.take() {
            tok.zeroize();
        }
        // `VaultMasterKey` 底层由 `Zeroizing<[u8; 32]>` 托管，drop 即原地擦除。
        let _ = self.vmk.take();

        self.hosts.clear();
        self.groups.clear();
        self.columns = ColumnDef::default_columns();
        self.settings = VaultSettings::default();
        if matches!(self.mode, VaultRuntimeMode::GuestZeroDisk) {
            self.settings.auto_backup_enabled = false;
        }
        self.user_id = None;
        self.sync_cursor = 0;
        self.item_versions.clear();
        self.dirty_items.clear();
        self.local_vault_id = None;
        self.local_revision = 0;
        self.local_wrapped_vmk = None;
        self.unlocked = false;
    }

    /// 在三种运行态间无缝切换，自动维持安全边界（切入 `GuestZeroDisk` 立即断开本地落盘句柄）。
    pub fn switch_mode(&mut self, new_mode: VaultRuntimeMode) {
        self.mode = new_mode;
        match new_mode {
            VaultRuntimeMode::GuestZeroDisk => {
                self.local_store = None;
                self.local_vault_id = None;
                self.local_revision = 0;
                self.local_wrapped_vmk = None;
                self.settings.auto_backup_enabled = false;
            }
            VaultRuntimeMode::CloudSession => {
                // 云端内存模式不写入本地 .ocdb
                self.local_store = None;
            }
            VaultRuntimeMode::LocalOffline => {}
        }
    }

    /// 以云端 2FA 会话模式解锁（纯内存运行，不触碰本地磁盘）。
    pub fn unlock_cloud_session(
        &mut self,
        user_id: Uuid,
        session_token: SensitiveString,
        vmk: VaultMasterKey,
    ) {
        self.lock();
        self.mode = VaultRuntimeMode::CloudSession;
        self.user_id = Some(user_id);
        self.session_token = Some(session_token);
        self.vmk = Some(vmk);
        self.columns = ColumnDef::default_columns();
        self.unlocked = true;
    }

    /// 使用云端返回的封装 VMK 与用户主口令解锁云端 2FA 内存会话。
    pub fn unlock_cloud_with_wrapped_vmk(
        &mut self,
        user_id: Uuid,
        session_token: SensitiveString,
        wrapped_vmk: &WrappedVmk,
        passphrase: &SecretString,
    ) -> VaultResult<()> {
        let ctx = user_id.to_string();
        let vmk = unwrap_vmk(wrapped_vmk, passphrase, &ctx)?;
        self.unlock_cloud_session(user_id, session_token, vmk);
        Ok(())
    }

    /// 以公共电脑零落地访客模式解锁（强制断开所有落盘路径，纯内存运行）。
    pub fn unlock_guest_session(&mut self, vmk: VaultMasterKey) {
        self.lock();
        self.mode = VaultRuntimeMode::GuestZeroDisk;
        self.local_store = None;
        self.vmk = Some(vmk);
        self.columns = ColumnDef::default_columns();
        self.settings.auto_backup_enabled = false;
        self.unlocked = true;
    }

    /// 以公共电脑零落地访客模式快速启动（自动生成一次性内存随机 VMK）。
    pub fn unlock_guest_ephemeral(&mut self) -> VaultResult<()> {
        let vmk = VaultMasterKey::generate()?;
        self.unlock_guest_session(vmk);
        Ok(())
    }

    /// 创建并解锁全新的本地离线加密库（`.ocdb`），立即原子落盘。
    pub fn init_local_offline(
        &mut self,
        store: LocalVaultStore,
        passphrase: &SecretString,
        vmk: Option<VaultMasterKey>,
    ) -> VaultResult<LocalVaultFile> {
        let key = match vmk {
            Some(k) => k,
            None => VaultMasterKey::generate()?,
        };
        self.lock();
        self.mode = VaultRuntimeMode::LocalOffline;
        self.vmk = Some(key.duplicate());
        self.columns = ColumnDef::default_columns();
        self.unlocked = true;

        let payload = self.build_local_payload()?;
        let file = store.create_new(self.mode, passphrase, &key, &payload, self.sync_cursor)?;
        self.local_vault_id = Some(file.vault_id.clone());
        self.local_revision = file.revision;
        self.local_wrapped_vmk = Some(file.wrapped_vmk.clone());
        self.local_store = Some(store);
        Ok(file)
    }

    /// 使用主口令解密打开已有本地离线 `.ocdb` 文件并加载全部资产与待同步队列到内存。
    pub fn unlock_local_offline(
        &mut self,
        store: LocalVaultStore,
        passphrase: &SecretString,
    ) -> VaultResult<()> {
        let opened = store.open_with_passphrase(passphrase)?;
        self.lock();
        self.mode = VaultRuntimeMode::LocalOffline;
        self.vmk = Some(opened.vmk);
        self.local_vault_id = Some(opened.vault_id);
        self.local_revision = opened.revision;
        self.local_wrapped_vmk = Some(opened.wrapped_vmk);
        self.local_store = Some(store);
        self.sync_cursor = opened.sync_cursor;
        self.user_id = opened.payload.user_id;
        self.item_versions = opened.payload.item_versions;
        self.dirty_items = opened.payload.dirty_items;
        self.apply_snapshot_internal(opened.payload.snapshot);
        self.unlocked = true;
        Ok(())
    }

    /// 将当前已解锁的云端/内存保险库无缝升级启用为本地离线加密库并立刻原子落盘。
    pub fn enable_local_offline_persistence(
        &mut self,
        store: LocalVaultStore,
        passphrase: &SecretString,
    ) -> VaultResult<LocalVaultFile> {
        self.ensure_unlocked()?;
        let vmk = self.vmk()?.duplicate();
        let vault_id = self
            .local_vault_id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let wrapped = wrap_vmk(
            &vmk,
            passphrase,
            KdfParams::Argon2id(store.argon2_params()),
            &vault_id,
        )?;
        let next_rev = self.local_revision.saturating_add(1);
        let payload = self.build_local_payload()?;

        self.mode = VaultRuntimeMode::LocalOffline;
        let file = store.save_encrypted(
            self.mode,
            &vmk,
            wrapped.clone(),
            &vault_id,
            next_rev,
            self.sync_cursor,
            &payload,
        )?;
        self.local_vault_id = Some(vault_id);
        self.local_revision = next_rev;
        self.local_wrapped_vmk = Some(wrapped);
        self.local_store = Some(store);
        Ok(file)
    }

    /// 显式将当前内存资产加密持久化到本地 `.ocdb`（公共机访客模式与云端会话模式均显式拒绝写盘）。
    pub fn persist_local(&mut self) -> VaultResult<LocalVaultFile> {
        ensure_disk_write_allowed(self.mode)?;
        if !matches!(self.mode, VaultRuntimeMode::LocalOffline) {
            return Err(VaultError::LocalStoreUnavailableInMode(self.mode));
        }
        self.ensure_unlocked()?;

        let store = self
            .local_store
            .clone()
            .ok_or_else(|| VaultError::InvalidState("尚未绑定本地离线库存储路径".to_string()))?;
        let vault_id = self
            .local_vault_id
            .clone()
            .ok_or_else(|| VaultError::InvalidState("本地离线库尚未初始化 vault_id".to_string()))?;
        let wrapped_vmk = self.local_wrapped_vmk.clone().ok_or_else(|| {
            VaultError::InvalidState("本地离线库缺少封装后的 VMK 头信息".to_string())
        })?;

        let vmk = self.vmk()?.duplicate();
        let next_rev = self.local_revision.saturating_add(1);
        let payload = self.build_local_payload()?;

        let file = store.save_encrypted(
            self.mode,
            &vmk,
            wrapped_vmk,
            &vault_id,
            next_rev,
            self.sync_cursor,
            &payload,
        )?;
        self.local_revision = next_rev;
        Ok(file)
    }

    /// 变更后便捷落盘钩子：仅在 `LocalOffline` 下原子落盘；`CloudSession` 与 `GuestZeroDisk` 零 I/O 空操作返回 `Ok(false)`。
    pub fn maybe_persist_local(&mut self) -> VaultResult<bool> {
        match self.mode {
            VaultRuntimeMode::GuestZeroDisk | VaultRuntimeMode::CloudSession => Ok(false),
            VaultRuntimeMode::LocalOffline => {
                self.persist_local()?;
                Ok(true)
            }
        }
    }

    /// 触发一次受运行模式保护的自动去重加密快照（`GuestZeroDisk` 强制报错拒写）。
    pub fn create_auto_backup(
        &self,
        backup_manager: &BackupManager,
        passphrase: &SecretString,
        note: Option<String>,
    ) -> VaultResult<SnapshotWriteOutcome> {
        ensure_disk_write_allowed(self.mode)?;
        self.ensure_unlocked()?;
        let snapshot = self.to_snapshot(true)?;
        backup_manager.create_snapshot(self.mode, &snapshot, passphrase, true, note)
    }

    // ------------------------------------------------------------------------
    // 资产 CRUD（主机 / 分组 / 自定义列 / 代理 / 设置 / 独立密文凭据）
    // ------------------------------------------------------------------------

    /// 读取全部主机映射（只读）。
    pub fn hosts(&self) -> VaultResult<&BTreeMap<Uuid, HostEntry>> {
        self.ensure_unlocked()?;
        Ok(&self.hosts)
    }

    /// 按 `(sort_order, name, id)` 稳定排序返回全部主机列表。
    pub fn hosts_sorted(&self) -> VaultResult<Vec<&HostEntry>> {
        self.ensure_unlocked()?;
        let mut list: Vec<&HostEntry> = self.hosts.values().collect();
        list.sort_by(|a, b| {
            a.sort_order
                .cmp(&b.sort_order)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(list)
    }

    /// 按 ID 查找主机条目。
    pub fn get_host(&self, id: Uuid) -> VaultResult<Option<&HostEntry>> {
        self.ensure_unlocked()?;
        Ok(self.hosts.get(&id))
    }

    /// 新增或更新主机条目并标记为待同步。
    pub fn upsert_host(&mut self, mut host: HostEntry) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        let now = current_unix_secs();
        if host.created_at == 0 {
            host.created_at = now;
        }
        host.updated_at = now;
        let id = host.id;
        self.hosts.insert(id, host);
        self.mark_dirty(id, VaultItemType::Host, false);
        Ok(id)
    }

    /// 新增或更新主机并同步维护其关联的 `CloudE2ee` 密码凭据记录。
    pub fn upsert_host_with_password(
        &mut self,
        mut host: HostEntry,
        password: Option<SensitiveString>,
    ) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        let now = current_unix_secs();
        match password.filter(|p| !p.is_empty()) {
            Some(pass) => {
                let secret_id = match host.credential_source {
                    CredentialSource::CloudE2ee { secret_id } => secret_id,
                    _ => Uuid::new_v4(),
                };
                let record = SecretRecord {
                    id: secret_id,
                    kind: "rdp_password".to_string(),
                    value: pass,
                    passphrase: None,
                    updated_at: now,
                };
                self.upsert_secret(record)?;
                host.credential_source = CredentialSource::CloudE2ee { secret_id };
            }
            None => {
                if let CredentialSource::CloudE2ee { secret_id } = host.credential_source {
                    let _ = self.remove_secret(secret_id)?;
                    host.credential_source = CredentialSource::AskOnConnect;
                }
            }
        }
        self.upsert_host(host)
    }

    /// 查询某台主机在云端/本地 E2EE 保险库中关联的 RDP 明文密码引用。
    pub fn host_password(&self, host_id: Uuid) -> VaultResult<Option<&SensitiveString>> {
        self.ensure_unlocked()?;
        let Some(host) = self.hosts.get(&host_id) else {
            return Ok(None);
        };
        match host.credential_source {
            CredentialSource::CloudE2ee { secret_id } => {
                Ok(self.secrets.get(&secret_id).map(|s| &s.value))
            }
            CredentialSource::PhoneVault { .. } | CredentialSource::AskOnConnect => Ok(None),
        }
    }

    /// 删除主机并记录同步软删除墓碑（若关联独立 E2EE 凭据且无其他主机复用则一并清零删除）。
    pub fn remove_host(&mut self, id: Uuid) -> VaultResult<Option<HostEntry>> {
        self.ensure_unlocked()?;
        let removed = self.hosts.remove(&id);
        if let Some(ref host) = removed {
            self.mark_dirty(id, VaultItemType::Host, true);
            if let CredentialSource::CloudE2ee { secret_id } = host.credential_source {
                let still_referenced = self.hosts.values().any(|h| {
                    matches!(
                        h.credential_source,
                        CredentialSource::CloudE2ee { secret_id: sid } if sid == secret_id
                    )
                });
                if !still_referenced {
                    let _ = self.remove_secret(secret_id)?;
                }
            }
        }
        Ok(removed)
    }

    /// 读取全部分组映射。
    pub fn groups(&self) -> VaultResult<&BTreeMap<Uuid, GroupEntry>> {
        self.ensure_unlocked()?;
        Ok(&self.groups)
    }

    /// 按 ID 查找分组。
    pub fn get_group(&self, id: Uuid) -> VaultResult<Option<&GroupEntry>> {
        self.ensure_unlocked()?;
        Ok(self.groups.get(&id))
    }

    /// 新增或更新分组并标记待同步。
    pub fn upsert_group(&mut self, mut group: GroupEntry) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        group.updated_at = current_unix_secs();
        let id = group.id;
        self.groups.insert(id, group);
        self.mark_dirty(id, VaultItemType::Group, false);
        Ok(id)
    }

    /// 删除分组（组内主机自动归入未分组，子分组提升为顶级分组）。
    pub fn remove_group(&mut self, id: Uuid) -> VaultResult<Option<GroupEntry>> {
        self.ensure_unlocked()?;
        let removed = self.groups.remove(&id);
        if removed.is_some() {
            self.mark_dirty(id, VaultItemType::Group, true);
            let now = current_unix_secs();
            let affected_hosts: Vec<Uuid> = self
                .hosts
                .values()
                .filter(|h| h.group_id == Some(id))
                .map(|h| h.id)
                .collect();
            for hid in affected_hosts {
                if let Some(h) = self.hosts.get_mut(&hid) {
                    h.group_id = None;
                    h.updated_at = now;
                }
                self.mark_dirty(hid, VaultItemType::Host, false);
            }

            let affected_children: Vec<Uuid> = self
                .groups
                .values()
                .filter(|g| g.parent_id == Some(id))
                .map(|g| g.id)
                .collect();
            for gid in affected_children {
                if let Some(g) = self.groups.get_mut(&gid) {
                    g.parent_id = None;
                    g.updated_at = now;
                }
                self.mark_dirty(gid, VaultItemType::Group, false);
            }
        }
        Ok(removed)
    }

    /// 读取当前全部列定义。
    pub fn columns(&self) -> VaultResult<&[ColumnDef]> {
        self.ensure_unlocked()?;
        Ok(&self.columns)
    }

    /// 新增或更新单个表格列定义。
    pub fn upsert_column(&mut self, column: ColumnDef) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        let id = column.id;
        if let Some(slot) = self.columns.iter_mut().find(|c| c.id == id) {
            *slot = column;
        } else {
            self.columns.push(column);
        }
        self.columns.sort_by_key(|c| (c.sort_order, c.id));
        self.mark_dirty(id, VaultItemType::Column, false);
        Ok(id)
    }

    /// 整体替换列布局定义并同步脏标记。
    pub fn set_columns(&mut self, columns: Vec<ColumnDef>) -> VaultResult<()> {
        self.ensure_unlocked()?;
        let old_ids: HashSet<Uuid> = self.columns.iter().map(|c| c.id).collect();
        let new_ids: HashSet<Uuid> = columns.iter().map(|c| c.id).collect();
        for removed_id in old_ids.difference(&new_ids) {
            self.mark_dirty(*removed_id, VaultItemType::Column, true);
        }
        for col in &columns {
            self.mark_dirty(col.id, VaultItemType::Column, false);
        }
        self.columns = columns;
        self.columns.sort_by_key(|c| (c.sort_order, c.id));
        Ok(())
    }

    /// 删除指定自定义列定义（禁止删除内置必需列可由上层控制，此处按 ID 移除）。
    pub fn remove_column(&mut self, id: Uuid) -> VaultResult<Option<ColumnDef>> {
        self.ensure_unlocked()?;
        if let Some(pos) = self.columns.iter().position(|c| c.id == id) {
            let removed = self.columns.remove(pos);
            self.mark_dirty(id, VaultItemType::Column, true);
            return Ok(Some(removed));
        }
        Ok(None)
    }

    /// 读取全部代理配置池。
    pub fn proxies(&self) -> VaultResult<&BTreeMap<Uuid, ProxyProfile>> {
        self.ensure_unlocked()?;
        Ok(&self.proxies)
    }

    /// 按 ID 查找代理配置。
    pub fn get_proxy(&self, id: Uuid) -> VaultResult<Option<&ProxyProfile>> {
        self.ensure_unlocked()?;
        Ok(self.proxies.get(&id))
    }

    /// 新增或更新代理配置并标记待同步。
    pub fn upsert_proxy(&mut self, mut proxy: ProxyProfile) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        proxy.updated_at = current_unix_secs();
        let id = proxy.id;
        self.proxies.insert(id, proxy);
        self.mark_dirty(id, VaultItemType::Proxy, false);
        Ok(id)
    }

    /// 删除代理配置（原地清零其可能存在的内联凭据）。
    pub fn remove_proxy(&mut self, id: Uuid) -> VaultResult<Option<ProxyProfile>> {
        self.ensure_unlocked()?;
        let removed = self.proxies.remove(&id);
        if removed.is_some() {
            self.mark_dirty(id, VaultItemType::Proxy, true);
        }
        Ok(removed)
    }

    /// 读取全局保险库设置。
    pub fn settings(&self) -> VaultResult<&VaultSettings> {
        self.ensure_unlocked()?;
        Ok(&self.settings)
    }

    /// 更新全局保险库设置并标记待同步（`GuestZeroDisk` 模式下强制维持 `auto_backup_enabled = false`）。
    pub fn update_settings(&mut self, mut settings: VaultSettings) -> VaultResult<()> {
        self.ensure_unlocked()?;
        if matches!(self.mode, VaultRuntimeMode::GuestZeroDisk) {
            settings.auto_backup_enabled = false;
        }
        settings.updated_at = current_unix_secs();
        self.settings = settings;
        self.mark_dirty(VAULT_SETTINGS_ITEM_ID, VaultItemType::Settings, false);
        Ok(())
    }

    /// 读取独立加密凭据集合。
    pub fn secrets(&self) -> VaultResult<&BTreeMap<Uuid, SecretRecord>> {
        self.ensure_unlocked()?;
        Ok(&self.secrets)
    }

    /// 按 ID 查找独立加密凭据。
    pub fn get_secret(&self, id: Uuid) -> VaultResult<Option<&SecretRecord>> {
        self.ensure_unlocked()?;
        Ok(self.secrets.get(&id))
    }

    /// 新增或更新独立凭据条目。
    pub fn upsert_secret(&mut self, mut record: SecretRecord) -> VaultResult<Uuid> {
        self.ensure_unlocked()?;
        record.updated_at = current_unix_secs();
        let id = record.id;
        if let Some(mut old) = self.secrets.insert(id, record) {
            old.value.zeroize();
            if let Some(mut p) = old.passphrase.take() {
                p.zeroize();
            }
        }
        self.mark_dirty(id, VaultItemType::Secret, false);
        Ok(id)
    }

    /// 删除并原地清零独立凭据条目。
    pub fn remove_secret(&mut self, id: Uuid) -> VaultResult<bool> {
        self.ensure_unlocked()?;
        if let Some(mut old) = self.secrets.remove(&id) {
            old.value.zeroize();
            if let Some(mut p) = old.passphrase.take() {
                p.zeroize();
            }
            self.mark_dirty(id, VaultItemType::Secret, true);
            return Ok(true);
        }
        Ok(false)
    }

    // ------------------------------------------------------------------------
    // 继承解析（代理三级继承 / 安全等级继承 / RDP 局部覆盖合并）
    // ------------------------------------------------------------------------

    /// 按 `Host -> Group(子到父) -> Global -> Direct` 顺序解析主机最终生效代理目标。
    pub fn resolve_host_proxy(&self, host_id: Uuid) -> VaultResult<ResolvedProxyTarget> {
        self.ensure_unlocked()?;
        let host = self
            .hosts
            .get(&host_id)
            .ok_or_else(|| VaultError::NotFound(format!("主机 {host_id}")))?;
        let chain = self.collect_group_proxy_chain(host.group_id);
        Ok(resolve_proxy_chain(
            host.proxy_override,
            &chain,
            self.settings.global_default_proxy_id,
        ))
    }

    /// 解析主机最终生效安全等级（主机或任意所属祖先分组标记为 `RequirePhoneApproval` 即升级强审批）。
    pub fn resolve_host_security_tier(&self, host_id: Uuid) -> VaultResult<SecurityTier> {
        self.ensure_unlocked()?;
        let host = self
            .hosts
            .get(&host_id)
            .ok_or_else(|| VaultError::NotFound(format!("主机 {host_id}")))?;
        if host.security_tier == SecurityTier::RequirePhoneApproval {
            return Ok(SecurityTier::RequirePhoneApproval);
        }
        let mut cursor = host.group_id;
        let mut visited = HashSet::new();
        while let Some(gid) = cursor {
            if !visited.insert(gid) {
                break;
            }
            let Some(group) = self.groups.get(&gid) else {
                break;
            };
            if group.default_security_tier == Some(SecurityTier::RequirePhoneApproval) {
                return Ok(SecurityTier::RequirePhoneApproval);
            }
            cursor = group.parent_id;
        }
        Ok(SecurityTier::FastSession)
    }

    /// 合并全局默认 RDP 选项与主机级局部覆盖，产出最终生效的 [`RdpOptions`]。
    pub fn resolve_host_rdp_options(&self, host_id: Uuid) -> VaultResult<RdpOptions> {
        self.ensure_unlocked()?;
        let host = self
            .hosts
            .get(&host_id)
            .ok_or_else(|| VaultError::NotFound(format!("主机 {host_id}")))?;
        Ok(self
            .settings
            .default_rdp_options
            .apply_override(&host.rdp_override))
    }

    // ------------------------------------------------------------------------
    // 多选批量编辑与快捷批量动作
    // ------------------------------------------------------------------------

    /// 为指定选中主机集合加载 [`BatchHostEditor`]（自动计算公共值与 `（多个值）` 差异字段）。
    pub fn create_batch_editor(&self, host_ids: &[Uuid]) -> VaultResult<BatchHostEditor> {
        self.ensure_unlocked()?;
        let mut hosts = Vec::with_capacity(host_ids.len());
        let mut passwords = Vec::with_capacity(host_ids.len());
        for &id in host_ids {
            let host = self
                .hosts
                .get(&id)
                .ok_or_else(|| VaultError::NotFound(format!("主机 {id}")))?;
            let pwd = match host.credential_source {
                CredentialSource::CloudE2ee { secret_id } => {
                    self.secrets.get(&secret_id).map(|s| s.value.clone())
                }
                _ => None,
            };
            hosts.push(host);
            passwords.push(pwd);
        }

        let custom_keys: Vec<String> = self
            .columns
            .iter()
            .filter(|c| c.built_in_kind.is_none())
            .map(|c| c.key.clone())
            .collect();

        BatchHostEditor::from_hosts(&hosts, &passwords, &custom_keys)
    }

    /// 提交 [`BatchHostEditor`] 修改：仅覆盖用户显式改动的字段，并同步更新密码密文与脏标记。
    pub fn apply_batch_edit(&mut self, editor: &BatchHostEditor) -> VaultResult<BatchEditSummary> {
        self.ensure_unlocked()?;
        let ids: Vec<Uuid> = editor.target_ids().to_vec();
        for &id in &ids {
            if !self.hosts.contains_key(&id) {
                return Err(VaultError::NotFound(format!("主机 {id}")));
            }
        }

        // 先对拷贝执行验证与应用，保证校验失败时具备原子回滚语义（不产生半更新状态）。
        let mut working: Vec<HostEntry> = ids
            .iter()
            .map(|id| self.hosts.get(id).expect("checked").clone())
            .collect();
        let mut refs: Vec<&mut HostEntry> = working.iter_mut().collect();
        let summary = editor.apply_to_hosts(&mut refs)?;

        if summary.modified_field_count == 0 {
            return Ok(summary);
        }

        for host in working {
            let hid = host.id;
            self.hosts.insert(hid, host);
            self.mark_dirty(hid, VaultItemType::Host, false);
        }

        if let Some(new_pwd_opt) = editor.password.pending_update() {
            let now = current_unix_secs();
            for &hid in &ids {
                let current_source = self
                    .hosts
                    .get(&hid)
                    .map(|h| h.credential_source.clone())
                    .unwrap_or_default();
                match new_pwd_opt {
                    Some(new_pass) if !new_pass.is_empty() => {
                        let secret_id = match current_source {
                            CredentialSource::CloudE2ee { secret_id } => secret_id,
                            _ => Uuid::new_v4(),
                        };
                        self.upsert_secret(SecretRecord {
                            id: secret_id,
                            kind: "rdp_password".to_string(),
                            value: new_pass.clone(),
                            passphrase: None,
                            updated_at: now,
                        })?;
                        if let Some(h) = self.hosts.get_mut(&hid) {
                            h.credential_source = CredentialSource::CloudE2ee { secret_id };
                            h.updated_at = now;
                        }
                        self.mark_dirty(hid, VaultItemType::Host, false);
                    }
                    _ => {
                        if let CredentialSource::CloudE2ee { secret_id } = current_source {
                            let _ = self.remove_secret(secret_id)?;
                        }
                        if let Some(h) = self.hosts.get_mut(&hid) {
                            h.credential_source = CredentialSource::AskOnConnect;
                            h.updated_at = now;
                        }
                        self.mark_dirty(hid, VaultItemType::Host, false);
                    }
                }
            }
        }

        Ok(summary)
    }

    /// 快捷批量移动主机至指定分组（`None` 表示移出分组）。
    pub fn batch_move_group(
        &mut self,
        host_ids: &[Uuid],
        group_id: Option<Uuid>,
    ) -> VaultResult<BatchEditSummary> {
        if let Some(gid) = group_id
            && !self.groups.contains_key(&gid)
        {
            return Err(VaultError::NotFound(format!("分组 {gid}")));
        }
        let mut editor = self.create_batch_editor(host_ids)?;
        editor.set_group_id(group_id);
        self.apply_batch_edit(&editor)
    }

    /// 快捷批量设置主机彩色视觉标记。
    pub fn batch_set_mark(
        &mut self,
        host_ids: &[Uuid],
        mark: Option<HostMark>,
    ) -> VaultResult<BatchEditSummary> {
        let mut editor = self.create_batch_editor(host_ids)?;
        editor.set_mark(mark);
        self.apply_batch_edit(&editor)
    }

    /// 快捷批量设置主机代理绑定策略。
    pub fn batch_set_proxy(
        &mut self,
        host_ids: &[Uuid],
        proxy: ProxyBinding,
    ) -> VaultResult<BatchEditSummary> {
        let mut editor = self.create_batch_editor(host_ids)?;
        editor.set_proxy_override(proxy);
        self.apply_batch_edit(&editor)
    }

    /// 快捷批量设置主机安全等级（日常快连 / 高敏强审批）。
    pub fn batch_set_security_tier(
        &mut self,
        host_ids: &[Uuid],
        tier: SecurityTier,
    ) -> VaultResult<BatchEditSummary> {
        let mut editor = self.create_batch_editor(host_ids)?;
        editor.set_security_tier(tier);
        self.apply_batch_edit(&editor)
    }

    /// 快捷批量局部覆盖主机的 RDP 参数（仅应用 `Updated` 字段，保留其余覆盖项原值）。
    pub fn batch_apply_rdp_override(
        &mut self,
        host_ids: &[Uuid],
        rdp_override: BatchRdpOverrideState,
    ) -> VaultResult<BatchEditSummary> {
        let mut editor = self.create_batch_editor(host_ids)?;
        editor.rdp_override = rdp_override;
        self.apply_batch_edit(&editor)
    }

    // ------------------------------------------------------------------------
    // 导入提交与快照导出/还原
    // ------------------------------------------------------------------------

    /// 将批量导入产出的 [`ImportOutcome`] 写入当前保险库（自动创建缺失分组、E2EE 密码与自定义列）。
    pub fn commit_import(&mut self, outcome: ImportOutcome) -> VaultResult<CommitImportReport> {
        self.ensure_unlocked()?;
        let now = current_unix_secs();

        let mut report = CommitImportReport {
            imported_host_ids: Vec::with_capacity(outcome.drafts.len()),
            created_group_ids: Vec::new(),
            created_secret_ids: Vec::new(),
            created_custom_columns: Vec::new(),
        };

        let mut next_sort_order = self
            .hosts
            .values()
            .map(|h| h.sort_order)
            .max()
            .unwrap_or(0)
            .saturating_add(1);

        let mut group_name_to_id: BTreeMap<String, Uuid> = self
            .groups
            .values()
            .map(|g| (g.name.clone(), g.id))
            .collect();
        let mut existing_col_keys: HashSet<String> =
            self.columns.iter().map(|c| c.key.clone()).collect();

        for draft in outcome.drafts {
            let mut host = draft.host;
            host.sort_order = next_sort_order;
            next_sort_order = next_sort_order.saturating_add(1);

            if let Some(group_name) = draft.group_name.filter(|s| !s.trim().is_empty()) {
                let gid = if let Some(&existing_gid) = group_name_to_id.get(&group_name) {
                    existing_gid
                } else {
                    let new_gid = Uuid::new_v4();
                    let group = GroupEntry {
                        id: new_gid,
                        name: group_name.clone(),
                        parent_id: None,
                        is_expanded: true,
                        proxy_override: ProxyBinding::Inherit,
                        default_security_tier: None,
                        sort_order: self.groups.len() as i64,
                        updated_at: now,
                    };
                    self.upsert_group(group)?;
                    group_name_to_id.insert(group_name, new_gid);
                    report.created_group_ids.push(new_gid);
                    new_gid
                };
                host.group_id = Some(gid);
            }

            for key in host.custom_fields.keys() {
                if existing_col_keys.insert(key.clone()) {
                    let col = ColumnDef {
                        id: Uuid::new_v4(),
                        key: key.clone(),
                        name: key.clone(),
                        width_px: 140,
                        visible: true,
                        pinned: false,
                        built_in_kind: None,
                        sort_order: self.columns.len() as i64,
                    };
                    self.upsert_column(col)?;
                    report.created_custom_columns.push(key.clone());
                }
            }

            if let Some(pwd) = draft.password.filter(|p| !p.is_empty()) {
                let sid = Uuid::new_v4();
                self.upsert_secret(SecretRecord {
                    id: sid,
                    kind: "rdp_password".to_string(),
                    value: pwd,
                    passphrase: None,
                    updated_at: now,
                })?;
                host.credential_source = CredentialSource::CloudE2ee { secret_id: sid };
                report.created_secret_ids.push(sid);
            }

            let hid = self.upsert_host(host)?;
            report.imported_host_ids.push(hid);
        }

        Ok(report)
    }

    /// 导出当前内存资产为逻辑完整快照 [`VaultSnapshot`]。
    pub fn to_snapshot(&self, include_secrets: bool) -> VaultResult<VaultSnapshot> {
        self.ensure_unlocked()?;
        let mut hosts: Vec<HostEntry> = self.hosts.values().cloned().collect();
        hosts.sort_by_key(|h| (h.sort_order, h.id));

        let mut groups: Vec<GroupEntry> = self.groups.values().cloned().collect();
        groups.sort_by_key(|g| (g.sort_order, g.id));

        let mut proxies: Vec<ProxyProfile> = self.proxies.values().cloned().collect();
        proxies.sort_by_key(|p| p.id);

        let secrets = if include_secrets {
            let mut list: Vec<SecretRecord> = self.secrets.values().cloned().collect();
            list.sort_by_key(|s| s.id);
            list
        } else {
            Vec::new()
        };

        Ok(VaultSnapshot {
            schema_version: VAULT_SNAPSHOT_SCHEMA_VERSION,
            exported_at: current_unix_secs(),
            hosts,
            groups,
            columns: self.columns.clone(),
            proxies,
            settings: self.settings.clone(),
            secrets,
        })
    }

    /// 从解密后的 [`VaultSnapshot`] 一键还原当前内存资产（清零旧敏感凭据后再载入新快照）。
    pub fn restore_snapshot(
        &mut self,
        snapshot: VaultSnapshot,
        mark_all_dirty: bool,
    ) -> VaultResult<()> {
        self.ensure_unlocked()?;
        let old_hosts: Vec<Uuid> = self.hosts.keys().copied().collect();
        let old_groups: Vec<Uuid> = self.groups.keys().copied().collect();
        let old_cols: Vec<Uuid> = self.columns.iter().map(|c| c.id).collect();
        let old_proxies: Vec<Uuid> = self.proxies.keys().copied().collect();
        let old_secrets: Vec<Uuid> = self.secrets.keys().copied().collect();

        for (_, mut secret) in std::mem::take(&mut self.secrets) {
            secret.value.zeroize();
            if let Some(mut pass) = secret.passphrase.take() {
                pass.zeroize();
            }
        }
        for (_, mut proxy) in std::mem::take(&mut self.proxies) {
            zeroize_proxy_secrets(&mut proxy);
        }

        self.apply_snapshot_internal(snapshot);

        if mark_all_dirty {
            for id in old_hosts {
                if !self.hosts.contains_key(&id) {
                    self.mark_dirty(id, VaultItemType::Host, true);
                }
            }
            for id in old_groups {
                if !self.groups.contains_key(&id) {
                    self.mark_dirty(id, VaultItemType::Group, true);
                }
            }
            let current_col_ids: HashSet<Uuid> = self.columns.iter().map(|c| c.id).collect();
            for id in old_cols {
                if !current_col_ids.contains(&id) {
                    self.mark_dirty(id, VaultItemType::Column, true);
                }
            }
            for id in old_proxies {
                if !self.proxies.contains_key(&id) {
                    self.mark_dirty(id, VaultItemType::Proxy, true);
                }
            }
            for id in old_secrets {
                if !self.secrets.contains_key(&id) {
                    self.mark_dirty(id, VaultItemType::Secret, true);
                }
            }

            let host_ids: Vec<Uuid> = self.hosts.keys().copied().collect();
            for id in host_ids {
                self.mark_dirty(id, VaultItemType::Host, false);
            }
            let group_ids: Vec<Uuid> = self.groups.keys().copied().collect();
            for id in group_ids {
                self.mark_dirty(id, VaultItemType::Group, false);
            }
            let col_ids: Vec<Uuid> = self.columns.iter().map(|c| c.id).collect();
            for id in col_ids {
                self.mark_dirty(id, VaultItemType::Column, false);
            }
            let proxy_ids: Vec<Uuid> = self.proxies.keys().copied().collect();
            for id in proxy_ids {
                self.mark_dirty(id, VaultItemType::Proxy, false);
            }
            let secret_ids: Vec<Uuid> = self.secrets.keys().copied().collect();
            for id in secret_ids {
                self.mark_dirty(id, VaultItemType::Secret, false);
            }
            self.mark_dirty(VAULT_SETTINGS_ITEM_ID, VaultItemType::Settings, false);
        }

        Ok(())
    }

    // ------------------------------------------------------------------------
    // 仅供 crate 内部同步引擎 (`sync.rs`) 使用的状态更新方法
    // ------------------------------------------------------------------------

    pub(crate) fn ensure_unlocked(&self) -> VaultResult<()> {
        if !self.is_unlocked() {
            return Err(VaultError::VaultLocked);
        }
        Ok(())
    }

    pub(crate) fn mark_dirty(&mut self, id: Uuid, item_type: VaultItemType, deleted: bool) {
        self.dirty_items
            .insert(id, PendingSyncOp { item_type, deleted });
    }

    pub(crate) fn clear_dirty(&mut self, id: Uuid) {
        self.dirty_items.remove(&id);
    }

    pub(crate) fn set_item_version(&mut self, id: Uuid, version: i64) {
        self.item_versions.insert(id, version);
    }

    pub(crate) fn item_version(&self, id: Uuid) -> i64 {
        self.item_versions.get(&id).copied().unwrap_or(0)
    }

    pub(crate) fn set_sync_cursor(&mut self, cursor: i64) {
        if cursor > self.sync_cursor {
            self.sync_cursor = cursor;
        }
    }

    pub(crate) fn apply_remote_host(&mut self, host: HostEntry) {
        self.hosts.insert(host.id, host);
    }

    pub(crate) fn apply_remote_group(&mut self, group: GroupEntry) {
        self.groups.insert(group.id, group);
    }

    pub(crate) fn apply_remote_column(&mut self, column: ColumnDef) {
        if let Some(slot) = self.columns.iter_mut().find(|c| c.id == column.id) {
            *slot = column;
        } else {
            self.columns.push(column);
        }
        self.columns.sort_by_key(|c| (c.sort_order, c.id));
        self.ensure_builtin_columns_present();
    }

    pub(crate) fn apply_remote_proxy(&mut self, proxy: ProxyProfile) {
        if let Some(mut old) = self.proxies.insert(proxy.id, proxy) {
            zeroize_proxy_secrets(&mut old);
        }
    }

    pub(crate) fn apply_remote_settings(&mut self, mut settings: VaultSettings) {
        if matches!(self.mode, VaultRuntimeMode::GuestZeroDisk) {
            settings.auto_backup_enabled = false;
        }
        self.settings = settings;
    }

    pub(crate) fn apply_remote_secret(&mut self, secret: SecretRecord) {
        if let Some(mut old) = self.secrets.insert(secret.id, secret) {
            old.value.zeroize();
            if let Some(mut p) = old.passphrase.take() {
                p.zeroize();
            }
        }
    }

    pub(crate) fn apply_remote_delete(&mut self, id: Uuid, item_type: VaultItemType) {
        match item_type {
            VaultItemType::Host => {
                self.hosts.remove(&id);
            }
            VaultItemType::Group => {
                self.groups.remove(&id);
            }
            VaultItemType::Column => {
                self.columns.retain(|c| c.id != id);
            }
            VaultItemType::Proxy => {
                if let Some(mut old) = self.proxies.remove(&id) {
                    zeroize_proxy_secrets(&mut old);
                }
            }
            VaultItemType::Settings => {
                self.settings = VaultSettings::default();
                if matches!(self.mode, VaultRuntimeMode::GuestZeroDisk) {
                    self.settings.auto_backup_enabled = false;
                }
            }
            VaultItemType::Secret => {
                if let Some(mut old) = self.secrets.remove(&id) {
                    old.value.zeroize();
                    if let Some(mut p) = old.passphrase.take() {
                        p.zeroize();
                    }
                }
            }
        }
    }

    fn build_local_payload(&self) -> VaultResult<LocalVaultPayload> {
        Ok(LocalVaultPayload {
            snapshot: self.to_snapshot(true)?,
            item_versions: self.item_versions.clone(),
            dirty_items: self.dirty_items.clone(),
            user_id: self.user_id,
        })
    }

    fn apply_snapshot_internal(&mut self, snapshot: VaultSnapshot) {
        self.hosts = snapshot.hosts.into_iter().map(|h| (h.id, h)).collect();
        self.groups = snapshot.groups.into_iter().map(|g| (g.id, g)).collect();
        self.columns = if snapshot.columns.is_empty() {
            ColumnDef::default_columns()
        } else {
            snapshot.columns
        };
        self.columns.sort_by_key(|c| (c.sort_order, c.id));
        self.ensure_builtin_columns_present();
        self.proxies = snapshot.proxies.into_iter().map(|p| (p.id, p)).collect();
        self.settings = snapshot.settings;
        if matches!(self.mode, VaultRuntimeMode::GuestZeroDisk) {
            self.settings.auto_backup_enabled = false;
        }
        self.secrets = snapshot.secrets.into_iter().map(|s| (s.id, s)).collect();
    }

    /// 确保旧版 `.ocdb` / 云端快照升级后均包含新增内置「延迟」列，保留既有列顺序与自定义列。
    fn ensure_builtin_columns_present(&mut self) {
        if self
            .columns
            .iter()
            .any(|c| c.built_in_kind == Some(BuiltInColumnKind::Latency))
        {
            return;
        }

        self.columns.sort_by_key(|c| (c.sort_order, c.id));
        let insert_idx = self
            .columns
            .iter()
            .position(|c| c.built_in_kind == Some(BuiltInColumnKind::HostAddress))
            .map(|pos| pos + 1)
            .unwrap_or_else(|| self.columns.len().min(1));

        self.columns
            .insert(insert_idx, ColumnDef::default_latency_column());

        for (idx, col) in self.columns.iter_mut().enumerate() {
            col.sort_order = idx as i64;
        }
    }

    fn collect_group_proxy_chain(&self, start_group_id: Option<Uuid>) -> Vec<ProxyBinding> {
        let mut chain = Vec::new();
        let mut cursor = start_group_id;
        let mut visited = HashSet::new();
        while let Some(gid) = cursor {
            if !visited.insert(gid) {
                break;
            }
            let Some(group) = self.groups.get(&gid) else {
                break;
            };
            chain.push(group.proxy_override);
            cursor = group.parent_id;
        }
        chain
    }
}

fn zeroize_proxy_secrets(proxy: &mut ProxyProfile) {
    if let ProxyAuth::UsernamePassword {
        password: Some(pass),
        ..
    } = &mut proxy.auth
    {
        pass.zeroize();
    }
    match &mut proxy.ssh_auth {
        Some(SshAuth::Password {
            password: Some(pass),
            ..
        }) => {
            pass.zeroize();
        }
        Some(SshAuth::PrivateKey {
            private_key_pem,
            passphrase,
            ..
        }) => {
            if let Some(pem) = private_key_pem {
                pem.zeroize();
            }
            if let Some(pass) = passphrase {
                pass.zeroize();
            }
        }
        _ => {}
    }
}
