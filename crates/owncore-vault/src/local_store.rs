//! 个人工作站本地离线加密库（`.ocdb`）原子持久化存储。
//!
//! 安全特性：
//! - 主密钥（VMK）使用 `owncore-crypto` 的 `Argon2id`（或兼容 PBKDF2）派生密钥封装；
//! - 完整保险库载荷使用 `AES-256-GCM` 加密，并严格绑定 `local_vault_aad(vault_id, "snapshot", revision)`；
//! - 写盘严格采用同目录随机 `.tmp` 临时文件 + `sync_all` + 原子 `rename` 替换；
//! - 在 [`VaultRuntimeMode::GuestZeroDisk`] 模式下所有写盘入口均在触碰文件系统前立即拒绝。

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use owncore_crypto::{
    Argon2idParams, EncryptedPayload, KdfParams, SecretString, VaultMasterKey, WrappedVmk,
    decrypt_local_vault_item, encrypt_local_vault_item, random_bytes, unwrap_vmk, wrap_vmk,
};
use owncore_protocol::{VaultItemType, VaultRuntimeMode, VaultSnapshot};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult, ensure_disk_write_allowed};

/// 本地离线加密库文件魔数标识。
pub const LOCAL_VAULT_MAGIC: &str = "OWNCORE-LOCAL-VAULT-V1";

/// 本地离线加密库格式版本号。
pub const LOCAL_VAULT_FORMAT_VERSION: u32 = 1;

/// 本地离线加密库默认相对路径。
pub const DEFAULT_LOCAL_VAULT_REL_PATH: &str = "data/vault.ocdb";

/// 本地离线加密库允许读取的最大文件体积（32 MiB，防止畸形大文件耗尽内存）。
pub const MAX_LOCAL_VAULT_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// 本地离线库固定 AAD 记录段名。
const LOCAL_VAULT_RECORD_ID: &str = "snapshot";

/// 离线编辑后等待下次联网推送至云端的变更记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSyncOp {
    pub item_type: VaultItemType,
    #[serde(default)]
    pub deleted: bool,
}

/// 加密存储在 `.ocdb` 密文载荷内的完整本地保险库数据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVaultPayload {
    pub snapshot: VaultSnapshot,
    /// 各条目已知的云端乐观锁版本号。
    #[serde(default)]
    pub item_versions: BTreeMap<Uuid, i64>,
    /// 离线期间产生的待同步变更集合。
    #[serde(default)]
    pub dirty_items: BTreeMap<Uuid, PendingSyncOp>,
    /// 可选绑定的云端账号 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<Uuid>,
}

/// `.ocdb` 磁盘文件外层封装结构（不含任何明文主机、账号或密码）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVaultFile {
    pub magic: String,
    pub format_version: u32,
    /// 本地库唯一 ID（UUID 字符串，严格绑定进 `vmk_wrap_aad` 与 `local_vault_aad`）。
    pub vault_id: String,
    /// 单调递增修订号（严格绑定进 `local_vault_aad` 防止密文替换回滚）。
    pub revision: u64,
    /// 最后持久化时间戳（Unix 秒）。
    pub updated_at: i64,
    /// 上次云端增量同步游标。
    #[serde(default)]
    pub sync_cursor: i64,
    /// 经 Argon2id（或 PBKDF2）封装的 VMK。
    pub wrapped_vmk: WrappedVmk,
    /// 使用 VMK + `local_vault_aad` 加密的 [`LocalVaultPayload`] 密文。
    pub encrypted_payload: EncryptedPayload,
}

/// 解密打开 `.ocdb` 后的内存态结果（内部 `vmk` 在 Drop 时自动清零）。
pub struct OpenedLocalVault {
    pub vmk: VaultMasterKey,
    pub wrapped_vmk: WrappedVmk,
    pub vault_id: String,
    pub revision: u64,
    pub updated_at: i64,
    pub sync_cursor: i64,
    pub payload: LocalVaultPayload,
}

impl std::fmt::Debug for OpenedLocalVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedLocalVault")
            .field("vmk", &self.vmk)
            .field("vault_id", &self.vault_id)
            .field("revision", &self.revision)
            .field("updated_at", &self.updated_at)
            .field("sync_cursor", &self.sync_cursor)
            .field("host_count", &self.payload.snapshot.hosts.len())
            .finish()
    }
}

/// 个人工作站本地离线加密库（`.ocdb`）读写管理器。
#[derive(Clone, Debug)]
pub struct LocalVaultStore {
    path: PathBuf,
    argon2_params: Argon2idParams,
}

impl LocalVaultStore {
    /// 绑定指定 `.ocdb` 文件路径构造本地存储实例（默认采用生产强度 `Argon2idParams::PRODUCTION`）。
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            argon2_params: Argon2idParams::PRODUCTION,
        }
    }

    /// 返回默认相对路径 `./data/vault.ocdb` 对应的存储实例。
    pub fn default_location() -> Self {
        Self::new(PathBuf::from(DEFAULT_LOCAL_VAULT_REL_PATH))
    }

    /// 覆盖 Argon2id 参数（主要用于单元测试或低内存工作站调优）。
    pub fn with_argon2_params(mut self, params: Argon2idParams) -> Self {
        self.argon2_params = params;
        self
    }

    /// 返回当前绑定的 `.ocdb` 文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 返回当前配置的 Argon2id 参数。
    pub fn argon2_params(&self) -> Argon2idParams {
        self.argon2_params
    }

    /// 检查本地加密库文件是否已存在。
    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// 使用给定口令与主密钥加密并原子写入 `.ocdb` 文件（自动使用配置的 Argon2id 参数封装 VMK）。
    pub fn create_new(
        &self,
        mode: VaultRuntimeMode,
        passphrase: &SecretString,
        vmk: &VaultMasterKey,
        payload: &LocalVaultPayload,
        sync_cursor: i64,
    ) -> VaultResult<LocalVaultFile> {
        ensure_disk_write_allowed(mode)?;
        if !matches!(mode, VaultRuntimeMode::LocalOffline) {
            return Err(VaultError::LocalStoreUnavailableInMode(mode));
        }
        let vault_id = Uuid::new_v4().to_string();
        let wrapped_vmk = wrap_vmk(
            vmk,
            passphrase,
            KdfParams::Argon2id(self.argon2_params),
            &vault_id,
        )?;
        self.save_encrypted(mode, vmk, wrapped_vmk, &vault_id, 1, sync_cursor, payload)
    }

    /// 使用已封装的 VMK 加密载荷并原子替换目标 `.ocdb` 文件。
    #[allow(clippy::too_many_arguments)]
    pub fn save_encrypted(
        &self,
        mode: VaultRuntimeMode,
        vmk: &VaultMasterKey,
        wrapped_vmk: WrappedVmk,
        vault_id: &str,
        revision: u64,
        sync_cursor: i64,
        payload: &LocalVaultPayload,
    ) -> VaultResult<LocalVaultFile> {
        ensure_disk_write_allowed(mode)?;
        if !matches!(mode, VaultRuntimeMode::LocalOffline) {
            return Err(VaultError::LocalStoreUnavailableInMode(mode));
        }

        let plaintext = serialize_json_zeroizing(payload)?;
        let encrypted_payload = encrypt_local_vault_item(
            vmk,
            vault_id,
            LOCAL_VAULT_RECORD_ID,
            revision,
            plaintext.as_slice(),
        )?;
        drop(plaintext);

        let file = LocalVaultFile {
            magic: LOCAL_VAULT_MAGIC.to_string(),
            format_version: LOCAL_VAULT_FORMAT_VERSION,
            vault_id: vault_id.to_string(),
            revision,
            updated_at: current_unix_secs(),
            sync_cursor,
            wrapped_vmk,
            encrypted_payload,
        };

        let encoded = serde_json::to_vec_pretty(&file)
            .map_err(|e| VaultError::Serialization(e.to_string()))?;
        atomic_write_bytes(mode, &self.path, &encoded)?;
        Ok(file)
    }

    /// 读取并解析未解密的 `.ocdb` 文件头与密文结构。
    pub fn load_raw(&self) -> VaultResult<LocalVaultFile> {
        let meta = fs::metadata(&self.path)?;
        if meta.len() > MAX_LOCAL_VAULT_FILE_BYTES {
            return Err(VaultError::InvalidFormat(
                "本地离线库文件体积超过安全上限".to_string(),
            ));
        }
        let raw = fs::read(&self.path)?;
        let parsed: LocalVaultFile = serde_json::from_slice(&raw)
            .map_err(|e| VaultError::InvalidFormat(format!("无法解析 .ocdb 文件: {e}")))?;

        if parsed.magic != LOCAL_VAULT_MAGIC {
            return Err(VaultError::InvalidFormat(
                "本地离线库魔数不匹配".to_string(),
            ));
        }
        if parsed.format_version != LOCAL_VAULT_FORMAT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "不支持的本地离线库格式版本: {}",
                parsed.format_version
            )));
        }
        Ok(parsed)
    }

    /// 使用用户主口令解封 VMK 并验证解密本地 `.ocdb` 文件。
    pub fn open_with_passphrase(&self, passphrase: &SecretString) -> VaultResult<OpenedLocalVault> {
        let file = self.load_raw()?;
        let vmk = unwrap_vmk(&file.wrapped_vmk, passphrase, &file.vault_id)?;
        decrypt_opened_local_vault(file, vmk)
    }

    /// 使用内存中已解锁的 [`VaultMasterKey`] 直接验证解密本地 `.ocdb` 文件。
    pub fn open_with_vmk(&self, vmk: &VaultMasterKey) -> VaultResult<OpenedLocalVault> {
        let file = self.load_raw()?;
        decrypt_opened_local_vault(file, vmk.duplicate())
    }

    /// 修改本地离线加密库的主口令（保持同一把 VMK 并重新封装原子落盘）。
    pub fn change_passphrase(
        &self,
        mode: VaultRuntimeMode,
        old_passphrase: &SecretString,
        new_passphrase: &SecretString,
    ) -> VaultResult<LocalVaultFile> {
        ensure_disk_write_allowed(mode)?;
        if !matches!(mode, VaultRuntimeMode::LocalOffline) {
            return Err(VaultError::LocalStoreUnavailableInMode(mode));
        }
        let opened = self.open_with_passphrase(old_passphrase)?;
        let new_wrapped = wrap_vmk(
            &opened.vmk,
            new_passphrase,
            KdfParams::Argon2id(self.argon2_params),
            &opened.vault_id,
        )?;
        self.save_encrypted(
            mode,
            &opened.vmk,
            new_wrapped,
            &opened.vault_id,
            opened.revision.saturating_add(1),
            opened.sync_cursor,
            &opened.payload,
        )
    }
}

fn decrypt_opened_local_vault(
    file: LocalVaultFile,
    vmk: VaultMasterKey,
) -> VaultResult<OpenedLocalVault> {
    let decrypted = decrypt_local_vault_item(
        &vmk,
        &file.vault_id,
        LOCAL_VAULT_RECORD_ID,
        file.revision,
        &file.encrypted_payload,
    )?;
    let payload: LocalVaultPayload = serde_json::from_slice(decrypted.expose_secret())
        .map_err(|_| VaultError::CorruptedData("本地离线库解密后的载荷结构已损坏".to_string()))?;
    drop(decrypted);

    Ok(OpenedLocalVault {
        vmk,
        wrapped_vmk: file.wrapped_vmk,
        vault_id: file.vault_id,
        revision: file.revision,
        updated_at: file.updated_at,
        sync_cursor: file.sync_cursor,
        payload,
    })
}

/// 零分配字节计数写入器：用于在第一遍序列化时精确计算明文载荷字节数，避免后续 `Vec` 扩容遗留未清零旧堆块。
pub(crate) struct CountingWriter {
    len: usize,
}

impl CountingWriter {
    pub(crate) const fn new() -> Self {
        Self { len: 0 }
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }
}

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.len = self.len.checked_add(buf.len()).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "序列化字节数溢出")
        })?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 零重分配受限写入器：仅向已按精确容量预分配的 [`Zeroizing<Vec<u8>>`] 写入，断言绝不触发堆扩容。
pub(crate) struct NoReallocWriter<'a> {
    buf: &'a mut Vec<u8>,
}

impl<'a> NoReallocWriter<'a> {
    pub(crate) fn new(buf: &'a mut Vec<u8>) -> Self {
        Self { buf }
    }
}

impl Write for NoReallocWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let next_len =
            self.buf.len().checked_add(data.len()).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::WriteZero, "缓冲区长度溢出")
            })?;
        if next_len > self.buf.capacity() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "写入字节数超出预分配零重分配缓冲区容量",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 将任意可序列化结构以两遍零重分配方式编码为析构自动清零的 JSON 字节缓冲。
///
/// 第一遍使用 [`CountingWriter`] 零分配计算精确长度 `n`，第二遍一次性预分配 `Zeroizing<Vec<u8>>`
/// 并通过 [`NoReallocWriter`] 写入，确保任意体积载荷（含超 1 KiB 的大保险库或 SSH 私钥）均不发生堆扩容残留。
pub(crate) fn serialize_json_zeroizing<T: Serialize + ?Sized>(
    value: &T,
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter::new();
    serde_json::to_writer(&mut counter, value)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;

    let mut buf = Zeroizing::new(Vec::with_capacity(counter.len()));
    let mut writer = NoReallocWriter::new(&mut buf);
    serde_json::to_writer(&mut writer, value)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;
    debug_assert_eq!(buf.len(), counter.len());
    Ok(buf)
}

/// 获取当前系统 Unix 秒级时间戳。
pub(crate) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// 以同目录 `.tmp` 临时文件 + `sync_all` + 原子 `rename` 安全写入目标文件。
///
/// 在 [`VaultRuntimeMode::GuestZeroDisk`] 下立刻拦截并报错，不创建目录也不接触磁盘。
pub(crate) fn atomic_write_bytes(
    mode: VaultRuntimeMode,
    target_path: &Path,
    bytes: &[u8],
) -> VaultResult<()> {
    ensure_disk_write_allowed(mode)?;

    if let Some(parent) = target_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let suffix_bytes: [u8; 4] = random_bytes()?;
    let suffix_hex = hex::encode(suffix_bytes);
    let base_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("vault");
    let tmp_name = format!(".{base_name}.{suffix_hex}.tmp");
    let tmp_path = target_path.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    Ok(())
}
