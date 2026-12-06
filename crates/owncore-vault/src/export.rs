//! `.ocbackup` 加密备份包导出/还原与脱敏 CSV 导出。
//!
//! 安全不变量：
//! - `.ocbackup` 使用口令派生 256 位密钥 + `owncore-crypto::encrypt_backup_payload`（绑定 `backup_aad`）加密；
//! - 还原时严格校验魔数、版本、AEAD 认证标签以及解密后载荷与清单头 `content_sha256`/计数一致性；
//! - CSV 导出默认绝对不输出明文密码（`include_plaintext_passwords: false`），必须显式二次确认传入 `true` 才输出；
//! - 所有落盘接口均强制经过 `ensure_disk_write_allowed(mode)` 校验，公共机零落地模式下拒绝写盘。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::Path;

use owncore_crypto::{
    Argon2idParams, EncryptedPayload, KdfParams as CryptoKdfParams, Pbkdf2Params, SecretString,
    VAULT_CIPHERTEXT_VERSION, VAULT_SALT_LEN, decode_base64url, decrypt_backup_payload, derive_kek,
    encode_base64url, encrypt_backup_payload, fill_random,
};
use owncore_protocol::{
    BACKUP_FORMAT_VERSION, BACKUP_HEADER_MAGIC, BackupHeader, CredentialSource,
    KdfParams as ProtocolKdfParams, VaultRuntimeMode, VaultSnapshot,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult, ensure_disk_write_allowed};
use crate::local_store::{
    CountingWriter, NoReallocWriter, atomic_write_bytes, current_unix_secs,
    serialize_json_zeroizing,
};

/// 备份文件加密算法标识。
pub const BACKUP_AEAD_ALGORITHM: &str = "aes-256-gcm";

/// `.ocbackup` 文件允许读取的最大体积（32 MiB）。
pub const MAX_BACKUP_FILE_BYTES: u64 = 32 * 1024 * 1024;

/// CSV 导出默认脱敏密码占位文本。
pub const CSV_REDACTED_PASSWORD_PLACEHOLDER: &str = "[已脱敏]";

/// `.ocbackup` 加密备份包完整磁盘结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcBackupPackage {
    /// 非敏感元数据清单头（支持不解密列表预览与 SHA-256 去重）。
    pub header: BackupHeader,
    /// 备份包唯一标识（严格绑定 `backup_aad(backup_id, format_version)`）。
    pub backup_id: String,
    /// 表格总列数（便于不解密列表预览）。
    #[serde(default)]
    pub column_count: u32,
    /// 自定义列数量（便于不解密列表预览）。
    #[serde(default)]
    pub custom_column_count: u32,
    /// AES-256-GCM 密文与标签（无填充 Base64url）。
    pub ciphertext_b64: String,
}

/// `.ocbackup` 不解密快速巡检元数据摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInspectInfo {
    pub header: BackupHeader,
    pub backup_id: String,
    pub column_count: u32,
    pub custom_column_count: u32,
}

/// `.ocbackup` 导出参数配置。
#[derive(Clone, Debug)]
pub struct OcBackupExportOptions {
    /// KDF 算法与成本参数（生产默认 `Argon2idParams::PRODUCTION`）。
    pub kdf: CryptoKdfParams,
    /// 是否将云端/本地独立密文凭据（`secrets`）打包进加密备份。
    pub include_secrets: bool,
    /// 可选用户备份备注。
    pub note: Option<String>,
}

impl Default for OcBackupExportOptions {
    fn default() -> Self {
        Self {
            kdf: CryptoKdfParams::argon2id_production(),
            include_secrets: true,
            note: None,
        }
    }
}

/// CSV 导出选项（默认强制脱敏，隐藏明文密码）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvExportOptions {
    /// 必须显式置为 `true` 才允许在 CSV 中导出明文密码，默认 `false`。
    pub include_plaintext_passwords: bool,
    /// 是否附带自定义列字段（默认 `true`）。
    pub include_custom_fields: bool,
    /// 未启用明文密码导出时，对已存密码主机的脱敏占位文本。
    pub redacted_placeholder: String,
}

impl Default for CsvExportOptions {
    fn default() -> Self {
        Self {
            include_plaintext_passwords: false,
            include_custom_fields: true,
            redacted_placeholder: CSV_REDACTED_PASSWORD_PLACEHOLDER.to_string(),
        }
    }
}

struct Sha256StreamWriter {
    hasher: Sha256,
}

impl Sha256StreamWriter {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl Write for Sha256StreamWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 计算保险库快照的规范化逻辑内容 SHA-256（忽略瞬态 `exported_at` 时间戳，用于自动快照精准去重）。
///
/// 采用流式直写 `sha2::Sha256`，不在堆上构造完整明文 JSON 缓冲，杜绝明文凭据堆残留。
pub fn compute_snapshot_content_sha256(snapshot: &VaultSnapshot) -> VaultResult<String> {
    let mut hosts = snapshot.hosts.clone();
    hosts.sort_by_key(|h| h.id);

    let mut groups = snapshot.groups.clone();
    groups.sort_by_key(|g| g.id);

    let mut columns = snapshot.columns.clone();
    columns.sort_by_key(|c| (c.sort_order, c.id));

    let mut proxies = snapshot.proxies.clone();
    proxies.sort_by_key(|p| p.id);

    let mut secrets = snapshot.secrets.clone();
    secrets.sort_by_key(|s| s.id);

    let canonical = VaultSnapshot {
        schema_version: snapshot.schema_version,
        exported_at: 0,
        hosts,
        groups,
        columns,
        proxies,
        settings: snapshot.settings.clone(),
        secrets,
    };

    let mut stream = Sha256StreamWriter::new();
    serde_json::to_writer(&mut stream, &canonical)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;
    Ok(stream.finalize_hex())
}

/// 将 `owncore-crypto::KdfParams` 转换为协议层 `owncore-protocol::KdfParams`。
pub fn to_protocol_kdf(kdf: CryptoKdfParams) -> ProtocolKdfParams {
    match kdf {
        CryptoKdfParams::Argon2id(p) => ProtocolKdfParams::Argon2id {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
            p_cost: p.p_cost,
        },
        CryptoKdfParams::Pbkdf2Sha256(p) => ProtocolKdfParams::Pbkdf2Sha256 {
            iterations: p.iterations,
        },
    }
}

/// 将协议层 `owncore-protocol::KdfParams` 转换并校验为 `owncore-crypto::KdfParams`。
pub fn from_protocol_kdf(kdf: ProtocolKdfParams) -> VaultResult<CryptoKdfParams> {
    let converted = match kdf {
        ProtocolKdfParams::Argon2id {
            m_cost_kib,
            t_cost,
            p_cost,
        } => CryptoKdfParams::Argon2id(Argon2idParams::new(m_cost_kib, t_cost, p_cost)?),
        ProtocolKdfParams::Pbkdf2Sha256 { iterations } => {
            CryptoKdfParams::Pbkdf2Sha256(Pbkdf2Params::new(iterations)?)
        }
    };
    Ok(converted)
}

/// 将保险库快照加密封装为 `.ocbackup` 字节流与清单头。
pub fn export_ocbackup_bytes(
    snapshot: &VaultSnapshot,
    passphrase: &SecretString,
    opts: &OcBackupExportOptions,
) -> VaultResult<(Vec<u8>, OcBackupPackage)> {
    let mut effective = snapshot.clone();
    if !opts.include_secrets {
        effective.secrets.clear();
    }

    let content_sha256 = compute_snapshot_content_sha256(&effective)?;
    let mut salt = [0u8; VAULT_SALT_LEN];
    fill_random(&mut salt)?;
    let derived_key = derive_kek(passphrase, &salt, &opts.kdf)?;

    let backup_id = Uuid::new_v4().to_string();
    let plaintext = serialize_json_zeroizing(&effective)?;
    let encrypted = encrypt_backup_payload(
        &derived_key,
        &backup_id,
        BACKUP_FORMAT_VERSION,
        plaintext.as_slice(),
    )?;
    drop(plaintext);

    let column_count = u32::try_from(effective.columns.len()).unwrap_or(u32::MAX);
    let custom_column_count = u32::try_from(
        effective
            .columns
            .iter()
            .filter(|c| c.built_in_kind.is_none())
            .count(),
    )
    .unwrap_or(u32::MAX);

    let header = BackupHeader {
        magic: BACKUP_HEADER_MAGIC.to_string(),
        format_version: BACKUP_FORMAT_VERSION,
        created_at: if effective.exported_at > 0 {
            effective.exported_at
        } else {
            current_unix_secs()
        },
        kdf: to_protocol_kdf(opts.kdf),
        salt_b64: encode_base64url(&salt),
        aead_algorithm: BACKUP_AEAD_ALGORITHM.to_string(),
        nonce_b64: encrypted.nonce_b64,
        host_count: u32::try_from(effective.hosts.len()).unwrap_or(u32::MAX),
        group_count: u32::try_from(effective.groups.len()).unwrap_or(u32::MAX),
        proxy_count: u32::try_from(effective.proxies.len()).unwrap_or(u32::MAX),
        include_secrets: opts.include_secrets,
        content_sha256,
        note: opts.note.clone(),
    };

    let package = OcBackupPackage {
        header,
        backup_id,
        column_count,
        custom_column_count,
        ciphertext_b64: encrypted.ciphertext_b64,
    };

    let bytes = serde_json::to_vec_pretty(&package)
        .map_err(|e| VaultError::Serialization(e.to_string()))?;
    Ok((bytes, package))
}

/// 将保险库快照加密并原子写入指定 `.ocbackup` 文件（受零落地访客模式门禁保护）。
pub fn export_ocbackup_to_file(
    mode: VaultRuntimeMode,
    path: &Path,
    snapshot: &VaultSnapshot,
    passphrase: &SecretString,
    opts: &OcBackupExportOptions,
) -> VaultResult<OcBackupPackage> {
    ensure_disk_write_allowed(mode)?;
    let (bytes, package) = export_ocbackup_bytes(snapshot, passphrase, opts)?;
    atomic_write_bytes(mode, path, &bytes)?;
    Ok(package)
}

/// 在不解密密文的前提下读取并校验 `.ocbackup` 字节流清单头元数据。
pub fn inspect_ocbackup_bytes(bytes: &[u8]) -> VaultResult<BackupInspectInfo> {
    let pkg: OcBackupPackage = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::InvalidFormat(format!("无法解析 .ocbackup 备份包: {e}")))?;
    validate_backup_package_header(&pkg)?;
    Ok(BackupInspectInfo {
        header: pkg.header,
        backup_id: pkg.backup_id,
        column_count: pkg.column_count,
        custom_column_count: pkg.custom_column_count,
    })
}

/// 在不解密密文的前提下巡检磁盘 `.ocbackup` 文件清单头元数据。
pub fn inspect_ocbackup_file(path: &Path) -> VaultResult<BackupInspectInfo> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_BACKUP_FILE_BYTES {
        return Err(VaultError::InvalidFormat(
            "备份文件体积超过安全上限".to_string(),
        ));
    }
    let raw = fs::read(path)?;
    inspect_ocbackup_bytes(&raw)
}

/// 使用主口令解密并完整性验证 `.ocbackup` 字节流，还原完整 [`VaultSnapshot`]。
pub fn restore_ocbackup_bytes(
    bytes: &[u8],
    passphrase: &SecretString,
) -> VaultResult<(VaultSnapshot, BackupHeader)> {
    let pkg: OcBackupPackage = serde_json::from_slice(bytes)
        .map_err(|e| VaultError::InvalidFormat(format!("无法解析 .ocbackup 备份包: {e}")))?;
    validate_backup_package_header(&pkg)?;

    let crypto_kdf = from_protocol_kdf(pkg.header.kdf)?;
    let salt = decode_base64url(&pkg.header.salt_b64)?;
    let derived_key = derive_kek(passphrase, &salt, &crypto_kdf)?;

    let payload = EncryptedPayload {
        version: VAULT_CIPHERTEXT_VERSION,
        nonce_b64: pkg.header.nonce_b64.clone(),
        ciphertext_b64: pkg.ciphertext_b64.clone(),
    };

    let plaintext = decrypt_backup_payload(
        &derived_key,
        &pkg.backup_id,
        pkg.header.format_version,
        &payload,
    )?;

    let snapshot: VaultSnapshot = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| VaultError::CorruptedData("备份密文解密后的快照结构无效".to_string()))?;
    drop(plaintext);

    // 校验清单头摘要与计数一致性，拦截对非加密头的篡改。
    let actual_sha = compute_snapshot_content_sha256(&snapshot)?;
    if actual_sha != pkg.header.content_sha256 {
        return Err(VaultError::CorruptedData(
            "备份清单头内容摘要与解密结果不一致".to_string(),
        ));
    }
    if snapshot.hosts.len() != pkg.header.host_count as usize
        || snapshot.groups.len() != pkg.header.group_count as usize
        || snapshot.proxies.len() != pkg.header.proxy_count as usize
    {
        return Err(VaultError::CorruptedData(
            "备份清单头资产数量与解密结果不一致".to_string(),
        ));
    }

    Ok((snapshot, pkg.header))
}

/// 从磁盘读取并解密还原 `.ocbackup` 备份包。
pub fn restore_ocbackup_from_file(
    path: &Path,
    passphrase: &SecretString,
) -> VaultResult<(VaultSnapshot, BackupHeader)> {
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_BACKUP_FILE_BYTES {
        return Err(VaultError::InvalidFormat(
            "备份文件体积超过安全上限".to_string(),
        ));
    }
    let raw = fs::read(path)?;
    restore_ocbackup_bytes(&raw, passphrase)
}

fn validate_backup_package_header(pkg: &OcBackupPackage) -> VaultResult<()> {
    if pkg.header.magic != BACKUP_HEADER_MAGIC {
        return Err(VaultError::InvalidFormat(
            "备份文件魔数不匹配，非有效 .ocbackup 文件".to_string(),
        ));
    }
    if pkg.header.format_version != BACKUP_FORMAT_VERSION {
        return Err(VaultError::InvalidFormat(format!(
            "不支持的备份格式版本: {}",
            pkg.header.format_version
        )));
    }
    if pkg.header.aead_algorithm != BACKUP_AEAD_ALGORITHM {
        return Err(VaultError::InvalidFormat(format!(
            "不支持的备份加密算法: {}",
            pkg.header.aead_algorithm
        )));
    }
    if pkg.backup_id.is_empty() {
        return Err(VaultError::InvalidFormat(
            "备份文件缺少有效的 backup_id".to_string(),
        ));
    }
    Ok(())
}

/// 将保险库主机列表导出为 RFC-4180 CSV 字节缓冲（返回 `Zeroizing<Vec<u8>>` 以保护可选明文密码）。
///
/// 安全约束：默认 `opts.include_plaintext_passwords == false`，此时所有密码列严格脱敏，
/// 绝不输出任何明文密码；只有显式传入 `include_plaintext_passwords: true` 才会输出对应 E2EE 密码。
pub fn export_csv_bytes(
    snapshot: &VaultSnapshot,
    opts: &CsvExportOptions,
) -> VaultResult<Zeroizing<Vec<u8>>> {
    let group_names: BTreeMap<Uuid, &str> = snapshot
        .groups
        .iter()
        .map(|g| (g.id, g.name.as_str()))
        .collect();
    let secret_map: BTreeMap<Uuid, &str> = snapshot
        .secrets
        .iter()
        .map(|s| (s.id, s.value.expose()))
        .collect();

    let mut custom_keys: Vec<String> = Vec::new();
    if opts.include_custom_fields {
        let mut seen = BTreeSet::new();
        for col in &snapshot.columns {
            if col.built_in_kind.is_none() && seen.insert(col.key.clone()) {
                custom_keys.push(col.key.clone());
            }
        }
        for host in &snapshot.hosts {
            for key in host.custom_fields.keys() {
                if seen.insert(key.clone()) {
                    custom_keys.push(key.clone());
                }
            }
        }
    }

    let mut hosts = snapshot.hosts.clone();
    hosts.sort_by(|a, b| {
        a.sort_order
            .cmp(&b.sort_order)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });

    let header = [
        "name", "host", "port", "domain", "username", "password", "group", "tags", "notes",
    ];

    let write_all_rows = |sink: &mut dyn Write| -> VaultResult<()> {
        let mut writer = csv::Writer::from_writer(sink);
        writer
            .write_record(
                header
                    .iter()
                    .copied()
                    .chain(custom_keys.iter().map(String::as_str)),
            )
            .map_err(|e| VaultError::Csv(e.to_string()))?;

        let mut port_buf = String::with_capacity(8);
        let mut tags_buf = String::new();

        for host in &hosts {
            let password_cell = match &host.credential_source {
                CredentialSource::CloudE2ee { secret_id } => {
                    if opts.include_plaintext_passwords {
                        secret_map.get(secret_id).copied().unwrap_or("")
                    } else if secret_map.contains_key(secret_id) {
                        opts.redacted_placeholder.as_str()
                    } else {
                        ""
                    }
                }
                CredentialSource::PhoneVault { .. } => {
                    if opts.include_plaintext_passwords {
                        ""
                    } else {
                        "[手机Vault]"
                    }
                }
                CredentialSource::AskOnConnect => "",
            };

            let group_cell = host
                .group_id
                .and_then(|gid| group_names.get(&gid).copied())
                .unwrap_or("");

            port_buf.clear();
            let _ = write!(&mut port_buf, "{}", host.port);

            tags_buf.clear();
            for (idx, tag) in host.tags.iter().enumerate() {
                if idx > 0 {
                    tags_buf.push(';');
                }
                tags_buf.push_str(tag);
            }

            let mut record_fields: Vec<&str> = Vec::with_capacity(header.len() + custom_keys.len());
            record_fields.push(host.name.as_str());
            record_fields.push(host.host.as_str());
            record_fields.push(port_buf.as_str());
            record_fields.push(host.domain.as_deref().unwrap_or(""));
            record_fields.push(host.username.as_str());
            record_fields.push(password_cell);
            record_fields.push(group_cell);
            record_fields.push(tags_buf.as_str());
            record_fields.push(host.notes.as_str());
            for key in &custom_keys {
                record_fields.push(
                    host.custom_fields
                        .get(key)
                        .map(String::as_str)
                        .unwrap_or(""),
                );
            }

            writer
                .write_record(&record_fields)
                .map_err(|e| VaultError::Csv(e.to_string()))?;
        }

        writer.flush().map_err(|e| VaultError::Csv(e.to_string()))?;
        Ok(())
    };

    // 两遍写入保证 Zeroizing<Vec<u8>> 零重分配（即使显式导出明文密码也不残留旧堆块）
    let mut counter = CountingWriter::new();
    write_all_rows(&mut counter)?;

    let mut out = Zeroizing::new(Vec::with_capacity(counter.len()));
    {
        let mut sink = NoReallocWriter::new(&mut out);
        write_all_rows(&mut sink)?;
    }
    debug_assert_eq!(out.len(), counter.len());
    Ok(out)
}

/// 将保险库主机列表导出为 CSV 文件（受公共机零落地模式写盘禁令保护）。
pub fn export_csv_to_file(
    mode: VaultRuntimeMode,
    path: &Path,
    snapshot: &VaultSnapshot,
    opts: &CsvExportOptions,
) -> VaultResult<()> {
    ensure_disk_write_allowed(mode)?;
    let csv_bytes = export_csv_bytes(snapshot, opts)?;
    atomic_write_bytes(mode, path, csv_bytes.as_slice())
}
