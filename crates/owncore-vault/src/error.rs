//! 保险库统一错误类型与公共机零落地模式写盘门禁。

use owncore_protocol::{ApiError, ValidationError, VaultPushResponse, VaultRuntimeMode};
use thiserror::Error;

/// 保险库模块统一错误类型（严禁将口令、主密钥、会话令牌或 RDP 密码拼入错误文案）。
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("密码学处理失败: {0}")]
    Crypto(#[from] owncore_crypto::CryptoError),

    #[error("数据格式校验失败: {0}")]
    Validation(#[from] ValidationError),

    #[error("控制面接口返回错误: {0}")]
    Api(#[from] ApiError),

    #[error("控制面网络请求失败: {0}")]
    Http(String),

    #[error("文件读写失败: {0}")]
    Io(#[from] std::io::Error),

    #[error("数据序列化或反序列化失败: {0}")]
    Serialization(String),

    #[error("CSV 解析或写出失败: {0}")]
    Csv(String),

    #[error("正则表达式语法无效: {0}")]
    InvalidRegex(String),

    #[error("公共机零落地模式下禁止执行任何磁盘写入操作")]
    DiskWriteForbiddenInGuestMode,

    #[error("当前运行模式不允许本地离线库持久化: {0:?}")]
    LocalStoreUnavailableInMode(VaultRuntimeMode),

    #[error("保险库当前处于锁定状态，请先解锁后再操作")]
    VaultLocked,

    #[error("未找到目标资产记录: {0}")]
    NotFound(String),

    #[error("无效的文件或协议格式: {0}")]
    InvalidFormat(String),

    #[error("密文完整性校验失败或文件已被篡改: {0}")]
    CorruptedData(String),

    #[error("无效的服务端控制面地址: {0}")]
    InvalidUrl(String),

    #[error("当前操作状态无效: {0}")]
    InvalidState(String),

    #[error("导入数据为空或不存在有效主机记录")]
    EmptyImportData,

    #[error("导入列映射缺少必填列: {0}")]
    MissingRequiredColumn(String),

    #[error("导入列映射存在重复字段: {0}")]
    DuplicateColumnMapping(String),

    #[error("云端保险库同步出现版本冲突（冲突条数: {}）", .0.conflicts.len())]
    SyncConflict(Box<VaultPushResponse>),
}

/// 保险库模块统一结果类型。
pub type VaultResult<T> = std::result::Result<T, VaultError>;

/// 强制校验当前运行态是否允许执行任何本地磁盘写入操作。
///
/// 在 [`VaultRuntimeMode::GuestZeroDisk`]（公共电脑零落地访客模式）下恒定返回
/// [`VaultError::DiskWriteForbiddenInGuestMode`]，确保零磁盘残留。
pub fn ensure_disk_write_allowed(mode: VaultRuntimeMode) -> VaultResult<()> {
    if matches!(mode, VaultRuntimeMode::GuestZeroDisk) {
        return Err(VaultError::DiskWriteForbiddenInGuestMode);
    }
    Ok(())
}
