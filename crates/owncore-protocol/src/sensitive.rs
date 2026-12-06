//! 协议层敏感字符串封装（Drop 时自动清零，禁止明文 `Debug`）。
//!
//! 本模块仅依赖 `zeroize` 执行内存清零，不包含任何密码学算法实现。

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 协议层敏感字符串容器（底层由 `zeroize::Zeroizing<String>` 托管，Drop 时自动清零）。
///
/// - 线缆格式与普通 JSON 字符串完全透明等价；
/// - `Debug` 始终输出 `[REDACTED]`，杜绝在日志、错误或追踪上下文中泄露明文；
/// - 不实现 `Display` / `Deref` / `AsRef<str>`，调用方必须通过 [`Self::expose`] 显式访问明文。
#[derive(PartialEq, Eq)]
pub struct SensitiveString(Zeroizing<String>);

impl SensitiveString {
    /// 封装敏感字符串并在 Drop 时自动清零底层堆缓冲区。
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// 显式借用底层敏感字符串切片（调用方须避免将返回值写入日志或非清零副本）。
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    /// 返回底层字符串 UTF-8 字节长度。
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 返回底层字符串是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Clone for SensitiveString {
    fn clone(&self) -> Self {
        Self(Zeroizing::new(self.0.as_str().to_owned()))
    }
}

impl fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl From<String> for SensitiveString {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for SensitiveString {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_owned()))
    }
}

impl Zeroize for SensitiveString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveString {}

impl Serialize for SensitiveString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

impl<'de> Deserialize<'de> for SensitiveString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(Zeroizing::new(raw)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_string_redacts_debug_and_roundtrips_transparently() {
        let secret = SensitiveString::new("top-secret-token-42");
        assert_eq!(secret.expose(), "top-secret-token-42");
        assert_eq!(secret.len(), 19);
        assert!(!secret.is_empty());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");

        let cloned = secret.clone();
        assert_eq!(cloned, secret);
        assert_eq!(format!("{cloned:?}"), "[REDACTED]");

        let json = serde_json::to_string(&secret).expect("serialize SensitiveString");
        assert_eq!(json, "\"top-secret-token-42\"");
        let decoded: SensitiveString =
            serde_json::from_str(&json).expect("deserialize SensitiveString");
        assert_eq!(decoded, secret);

        let mut mutable = secret;
        mutable.zeroize();
        assert!(mutable.is_empty());
    }
}
