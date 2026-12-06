//! OwnCore.RDP 桌面端双模式保险库（云端 E2EE 同步 / 本地离线加密库 / 公共机零落地访客模式）。

use thiserror::Error;

/// 桌面端保险库运行模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultRuntimeMode {
    /// 默认云端 2FA 会话模式：密文仅在内存解密，退出即清零。
    #[default]
    CloudSession,
    /// 个人工作站本地离线加密库模式（`.ocdb`），支持联网增量双向同步。
    LocalOfflineEncrypted,
    /// 公共电脑零落地访客模式：严格禁止任何磁盘持久化写入。
    GuestZeroDisk,
}

/// 保险库错误类型。
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("密码学处理失败: {0}")]
    Crypto(#[from] owncore_crypto::CryptoError),
    #[error("零落地模式下禁止执行磁盘写入操作")]
    DiskWriteForbiddenInGuestMode,
    #[error("文件读写失败: {0}")]
    Io(#[from] std::io::Error),
}

/// 校验当前运行态是否允许向本地磁盘写入文件。
pub fn ensure_disk_write_allowed(mode: VaultRuntimeMode) -> Result<(), VaultError> {
    if matches!(mode, VaultRuntimeMode::GuestZeroDisk) {
        return Err(VaultError::DiskWriteForbiddenInGuestMode);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_mode_forbids_disk_writes() {
        assert!(ensure_disk_write_allowed(VaultRuntimeMode::GuestZeroDisk).is_err());
        assert!(ensure_disk_write_allowed(VaultRuntimeMode::LocalOfflineEncrypted).is_ok());
    }
}
