//! 受保护的敏感内存容器。
//!
//! 所有敏感口令、会话令牌、主密钥与明文缓冲区均由 [`Zeroizing`] 托管，
//! 释放时自动覆写内存；自定义 [`std::fmt::Debug`] 一律输出 `[REDACTED]`，
//! 且禁止派生隐式 `Clone`、`Display` 或 `Serialize`，避免意外泄漏至日志或响应体。

use std::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{CryptoError, Result, tokens::fill_random};

/// 保险库主密钥（VMK）固定字节长度：256 位（32 字节）。
pub const VMK_LEN: usize = 32;

/// 敏感字符串容器：禁止明文 `Debug` 输出与隐式 `Clone`，释放时自动清零内存。
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// 从拥有所有权的 `String` 构造受保护的敏感字符串。
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// 从 UTF-8 字节缓冲区构造敏感字符串；若 UTF-8 校验失败，将在返回错误前清零原缓冲区。
    pub fn from_utf8_bytes(bytes: Vec<u8>) -> Result<Self> {
        let mut protected = Zeroizing::new(bytes);
        let raw = std::mem::take(&mut *protected);
        match String::from_utf8(raw) {
            Ok(text) => Ok(Self(Zeroizing::new(text))),
            Err(err) => {
                // `Zeroizing` 析构时会自动清零底层堆缓冲（含已用与剩余容量）。
                let _invalid = Zeroizing::new(err.into_bytes());
                Err(CryptoError::InvalidFormat)
            }
        }
    }

    /// 显式借用底层只读字符串切片，严禁将返回值写入日志、错误文案或调试输出。
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// 返回底层 UTF-8 字节长度。
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 判断是否为空字符串。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// 显式复制一份受保护副本（避免隐式 `Clone` 扩散敏感内存）。
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::new(self.0.as_str().to_owned())
    }

    /// 使用常量时间比较两个敏感字符串是否一致。
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(
            self.expose_secret()
                .as_bytes()
                .ct_eq(other.expose_secret().as_bytes()),
        )
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// 敏感字节容器：禁止明文 `Debug` 输出与隐式 `Clone`，释放时自动清零内存。
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// 从拥有所有权的字节缓冲区构造受保护的敏感字节序列。
    #[must_use]
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    /// 从只读切片复制并构造受保护字节序列。
    #[must_use]
    pub fn from_slice(slice: &[u8]) -> Self {
        Self(Zeroizing::new(slice.to_vec()))
    }

    /// 生成指定长度的密码学安全随机敏感字节序列。
    pub fn random(len: usize) -> Result<Self> {
        let mut buf = Zeroizing::new(vec![0u8; len]);
        fill_random(&mut buf)?;
        Ok(Self(buf))
    }

    /// 显式借用底层只读字节切片，严禁将返回值写入日志或错误信息。
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// 返回字节长度。
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 判断是否为空缓冲区。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// 显式复制一份受保护副本。
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self::from_slice(self.expose_secret())
    }

    /// 使用常量时间比较两段敏感字节是否一致。
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.expose_secret().ct_eq(other.expose_secret()))
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self::new(value)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// 保险库主密钥（256 位 / 32 字节），由 [`Zeroizing`] 托管并在释放时清零。
pub struct VaultMasterKey(Zeroizing<[u8; VMK_LEN]>);

impl VaultMasterKey {
    /// 使用操作系统密码学安全随机源生成新的 32 字节保险库主密钥。
    pub fn generate() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; VMK_LEN]);
        fill_random(key.as_mut_slice())?;
        Ok(Self(key))
    }

    /// 从 32 字节数组构造保险库主密钥。
    #[must_use]
    pub fn from_bytes(bytes: [u8; VMK_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// 从已受 [`Zeroizing`] 托管的 32 字节数组接管构造主密钥。
    #[must_use]
    pub fn from_zeroizing(bytes: Zeroizing<[u8; VMK_LEN]>) -> Self {
        Self(bytes)
    }

    /// 从字节切片校验长度（必须严格为 32 字节）后构造保险库主密钥。
    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != VMK_LEN {
            return Err(CryptoError::InvalidFormat);
        }
        let mut key = Zeroizing::new([0u8; VMK_LEN]);
        key.copy_from_slice(slice);
        Ok(Self(key))
    }

    /// 显式借用底层 32 字节主密钥，严禁记录到日志或错误消息中。
    #[must_use]
    pub fn expose_secret(&self) -> &[u8; VMK_LEN] {
        &self.0
    }

    /// [`Self::expose_secret`] 的语义别名，返回 32 字节只读引用。
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8; VMK_LEN] {
        &self.0
    }

    /// 显式复制一份主密钥副本。
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }

    /// 使用常量时间比较两把保险库主密钥是否相等。
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl PartialEq for VaultMasterKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for VaultMasterKey {}

impl fmt::Debug for VaultMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultMasterKey([REDACTED])")
    }
}
