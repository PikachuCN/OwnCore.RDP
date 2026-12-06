//! OwnCore.RDP 统一密码学与内存清零原语底座。
//!
//! 所有敏感口令、密钥与凭据均通过 `Zeroizing` 托管并在 Drop 时强制清零。

use thiserror::Error;
use zeroize::Zeroizing;

/// 敏感字符串容器：禁止明文 `Debug` 输出与隐式 `Clone`，释放时自动清零内存。
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// 从拥有所有权的 `String` 构造受保护的敏感字符串。
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// 显式借用底层只读切片，严禁将返回值写入日志或错误信息。
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// 敏感字节容器：禁止明文 `Debug` 输出与隐式 `Clone`，释放时自动清零内存。
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// 从拥有所有权的字节缓冲区构造受保护的敏感字节序列。
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    /// 显式借用底层只读字节切片，严禁将返回值写入日志或错误信息。
    pub fn expose_secret(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

/// 密码学模块统一错误类型（不携带任何明文或密钥片段）。
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("随机数生成失败")]
    RandomFailure,
    #[error("密钥派生失败")]
    KdfFailure,
    #[error("认证加密或解密校验失败")]
    AeadFailure,
    #[error("无效的密钥或密文格式")]
    InvalidFormat,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_is_redacted() {
        let secret = SecretString::new("top-secret-password".to_string());
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(secret.expose_secret(), "top-secret-password");
    }
}
