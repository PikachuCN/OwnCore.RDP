//! 自动去重快照备份管理器（SHA-256 变更去重、保留份数自动裁剪、列表元数据与一键还原）。
//!
//! 安全不变量：
//! - 快照写入前强制调用 `ensure_disk_write_allowed(mode)`，[`VaultRuntimeMode::GuestZeroDisk`]
//!   下严禁创建目录或写入任何文件；
//! - 每次变更仅在规范化载荷 SHA-256 与最新快照不同时落盘，避免磁盘冗余膨胀；
//! - 超过保留上限（默认 30 份）时按时间顺序自动清理最旧快照；
//! - 删除快照严格校验目标位于备份目录内部且为 `.ocbackup` 常规文件，防止路径穿越误删。

use std::fs;
use std::path::{Path, PathBuf};

use owncore_crypto::{KdfParams as CryptoKdfParams, SecretString};
use owncore_protocol::{VaultRuntimeMode, VaultSnapshot};

use crate::error::{VaultError, VaultResult, ensure_disk_write_allowed};
use crate::export::{
    OcBackupExportOptions, compute_snapshot_content_sha256, export_ocbackup_to_file,
    inspect_ocbackup_file, restore_ocbackup_from_file,
};
use crate::local_store::current_unix_secs;

/// 自动快照默认保留份数上限。
pub const DEFAULT_BACKUP_RETENTION: usize = 30;

/// 自动快照默认存放相对目录。
pub const DEFAULT_BACKUPS_REL_DIR: &str = "data/backups";

/// 单份自动快照的未解密列表元数据（对应管理界面预览：时间 / 主机数 / 分组数 / 列数）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSnapshotMetadata {
    pub file_path: PathBuf,
    pub file_name: String,
    pub created_at: i64,
    pub host_count: u32,
    pub group_count: u32,
    pub proxy_count: u32,
    pub column_count: u32,
    pub custom_column_count: u32,
    pub include_secrets: bool,
    pub content_sha256: String,
    pub file_size_bytes: u64,
    pub note: Option<String>,
}

/// 触发自动快照后的执行结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotWriteOutcome {
    /// 检测到内容变更并成功落盘的新快照。
    Created(BackupSnapshotMetadata),
    /// 与最新快照内容 SHA-256 一致，跳过重复写盘。
    SkippedUnchanged {
        latest_path: PathBuf,
        content_sha256: String,
    },
}

/// 自动去重加密快照管理器。
#[derive(Clone, Debug)]
pub struct BackupManager {
    dir: PathBuf,
    retention_limit: usize,
    kdf: CryptoKdfParams,
}

impl BackupManager {
    /// 绑定快照目录构造管理器（默认保留 30 份，生产强度 Argon2id）。
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            retention_limit: DEFAULT_BACKUP_RETENTION,
            kdf: CryptoKdfParams::argon2id_production(),
        }
    }

    /// 返回默认目录 `./data/backups` 对应的快照管理器。
    pub fn default_location() -> Self {
        Self::new(PathBuf::from(DEFAULT_BACKUPS_REL_DIR))
    }

    /// 设置快照最大保留份数（最小钳制为 1）。
    pub fn with_retention_limit(mut self, limit: usize) -> Self {
        self.retention_limit = limit.max(1);
        self
    }

    /// 设置快照加密 KDF 参数（主要用于单元测试提速或移动端兼容）。
    pub fn with_kdf(mut self, kdf: CryptoKdfParams) -> Self {
        self.kdf = kdf;
        self
    }

    /// 返回快照存放目录。
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 返回当前保留份数上限。
    pub fn retention_limit(&self) -> usize {
        self.retention_limit
    }

    /// 执行一次按载荷 SHA-256 去重的加密快照写入，并在写入后自动裁剪超限旧快照。
    ///
    /// 在 [`VaultRuntimeMode::GuestZeroDisk`] 下立刻报错，不创建目录也不写入任何字节。
    pub fn create_snapshot(
        &self,
        mode: VaultRuntimeMode,
        snapshot: &VaultSnapshot,
        passphrase: &SecretString,
        include_secrets: bool,
        note: Option<String>,
    ) -> VaultResult<SnapshotWriteOutcome> {
        ensure_disk_write_allowed(mode)?;

        let mut normalized = snapshot.clone();
        if !include_secrets {
            normalized.secrets.clear();
        }
        let content_sha256 = compute_snapshot_content_sha256(&normalized)?;

        let existing = self.list_snapshots()?;
        if let Some(latest) = existing.first()
            && latest.content_sha256 == content_sha256
        {
            return Ok(SnapshotWriteOutcome::SkippedUnchanged {
                latest_path: latest.file_path.clone(),
                content_sha256,
            });
        }

        let created_at = if normalized.exported_at > 0 {
            normalized.exported_at
        } else {
            current_unix_secs()
        };
        normalized.exported_at = created_at;

        fs::create_dir_all(&self.dir)?;
        let file_path = self.allocate_unique_snapshot_path(created_at);

        let opts = OcBackupExportOptions {
            kdf: self.kdf,
            include_secrets,
            note,
        };
        let package = export_ocbackup_to_file(mode, &file_path, &normalized, passphrase, &opts)?;
        let file_size_bytes = fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        let _ = self.prune_old_snapshots(mode)?;

        Ok(SnapshotWriteOutcome::Created(BackupSnapshotMetadata {
            file_path,
            file_name,
            created_at: package.header.created_at,
            host_count: package.header.host_count,
            group_count: package.header.group_count,
            proxy_count: package.header.proxy_count,
            column_count: package.column_count,
            custom_column_count: package.custom_column_count,
            include_secrets: package.header.include_secrets,
            content_sha256: package.header.content_sha256,
            file_size_bytes,
            note: package.header.note,
        }))
    }

    /// 扫描快照目录并列出所有合法 `.ocbackup` 快照元数据（按时间倒序，最新在前）。
    pub fn list_snapshots(&self) -> VaultResult<Vec<BackupSnapshotMetadata>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }

        let mut items = Vec::new();
        for entry_res in fs::read_dir(&self.dir)? {
            let entry = entry_res?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_ocbackup = path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("ocbackup"));
            if !is_ocbackup {
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            let file_size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);

            match inspect_ocbackup_file(&path) {
                Ok(info) => items.push(BackupSnapshotMetadata {
                    file_path: path,
                    file_name,
                    created_at: info.header.created_at,
                    host_count: info.header.host_count,
                    group_count: info.header.group_count,
                    proxy_count: info.header.proxy_count,
                    column_count: info.column_count,
                    custom_column_count: info.custom_column_count,
                    include_secrets: info.header.include_secrets,
                    content_sha256: info.header.content_sha256,
                    file_size_bytes,
                    note: info.header.note,
                }),
                Err(err) => {
                    tracing::warn!(
                        file = %file_name,
                        reason = %err,
                        "跳过损坏或格式不兼容的备份快照文件"
                    );
                }
            }
        }

        items.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.file_name.cmp(&a.file_name))
        });

        Ok(items)
    }

    /// 一键解密并还原指定路径的 `.ocbackup` 快照。
    pub fn restore_snapshot(
        &self,
        snapshot_path: &Path,
        passphrase: &SecretString,
    ) -> VaultResult<VaultSnapshot> {
        let (snapshot, _header) = restore_ocbackup_from_file(snapshot_path, passphrase)?;
        Ok(snapshot)
    }

    /// 按保留上限清理多余的旧快照，返回实际删除的文件数。
    pub fn prune_old_snapshots(&self, mode: VaultRuntimeMode) -> VaultResult<usize> {
        ensure_disk_write_allowed(mode)?;
        let snapshots = self.list_snapshots()?;
        if snapshots.len() <= self.retention_limit {
            return Ok(0);
        }

        let mut removed = 0usize;
        for old in &snapshots[self.retention_limit..] {
            if fs::remove_file(&old.file_path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 删除快照目录中的单份快照文件（校验路径归属防止误删目录外文件）。
    pub fn delete_snapshot(&self, mode: VaultRuntimeMode, snapshot_path: &Path) -> VaultResult<()> {
        ensure_disk_write_allowed(mode)?;
        if !self.dir.exists() {
            return Err(VaultError::NotFound("备份目录不存在".to_string()));
        }

        let canonical_dir = fs::canonicalize(&self.dir)?;
        let canonical_target = fs::canonicalize(snapshot_path)?;
        if !canonical_target.starts_with(&canonical_dir) || !canonical_target.is_file() {
            return Err(VaultError::InvalidFormat(
                "目标文件不属于当前备份快照目录".to_string(),
            ));
        }
        let is_ocbackup = canonical_target
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("ocbackup"));
        if !is_ocbackup {
            return Err(VaultError::InvalidFormat(
                "仅允许删除 .ocbackup 快照文件".to_string(),
            ));
        }

        fs::remove_file(canonical_target)?;
        Ok(())
    }

    fn allocate_unique_snapshot_path(&self, unix_secs: i64) -> PathBuf {
        let stamp = format_utc_timestamp_compact(unix_secs);
        let base_candidate = self.dir.join(format!("vault_{stamp}.ocbackup"));
        if !base_candidate.exists() {
            return base_candidate;
        }
        for idx in 1u32..=9999 {
            let candidate = self.dir.join(format!("vault_{stamp}_{idx:02}.ocbackup"));
            if !candidate.exists() {
                return candidate;
            }
        }
        self.dir
            .join(format!("vault_{stamp}_{}.ocbackup", uuid::Uuid::new_v4()))
    }
}

/// 使用 Howard Hinnant 历法算法将 Unix 秒级时间戳格式化为紧凑 UTC 字符串 `YYYYMMDD_HHMMSS`。
pub(crate) fn format_utc_timestamp_compact(unix_secs: i64) -> String {
    let clamped = unix_secs.max(0);
    let days = clamped.div_euclid(86_400);
    let secs_of_day = clamped.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}_{hour:02}{minute:02}{second:02}")
}

/// 将自 1970-01-01 起的 UTC 天数转换为公历 `(year, month, day)`。
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if m <= 2 {
        y += 1;
    }
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::format_utc_timestamp_compact;

    #[test]
    fn utc_timestamp_formatting_handles_epoch_and_leap_day() {
        assert_eq!(format_utc_timestamp_compact(0), "19700101_000000");
        assert_eq!(
            format_utc_timestamp_compact(1_709_164_800),
            "20240229_000000"
        );
        assert_eq!(
            format_utc_timestamp_compact(1_735_689_600),
            "20250101_000000"
        );
        assert_eq!(
            format_utc_timestamp_compact(1_765_001_234),
            "20251206_060714"
        );
    }
}
