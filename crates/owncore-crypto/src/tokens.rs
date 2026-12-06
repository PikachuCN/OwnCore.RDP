//! 安全随机数、base64url 令牌、6 位数字验证码、SHA-256 摘要与常量时间比对原语。

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{CryptoError, Result, SecretBytes, SecretString};

/// 6 位数字验证码的模数（000000..=999999）。
const NUMERIC_CODE_6_MODULO: u32 = 1_000_000;

/// 拒绝采样上界：小于等于 `u32::MAX` 的最大 `1_000_000` 整数倍，彻底消除取模偏差。
const NUMERIC_CODE_6_REJECTION_LIMIT: u32 =
    (u32::MAX / NUMERIC_CODE_6_MODULO) * NUMERIC_CODE_6_MODULO;

/// 使用操作系统 CSPRNG（`getrandom`）填充目标字节切片。
pub fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::fill(dest).map_err(|_| CryptoError::RandomFailure)
}

/// 生成固定长度 `N` 的密码学安全随机字节数组。
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// 生成指定长度的密码学安全随机字节向量。
pub fn random_vec(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// 使用无填充 base64url（RFC 4648 Section 5）编码字节切片。
#[must_use]
pub fn encode_base64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// 解码无填充 base64url 字符串；若包含填充符 `=`、空白或非法字符则返回错误。
pub fn decode_base64url(input: &str) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .map_err(|_| CryptoError::InvalidFormat)
}

/// 解码无填充 base64url 字符串并立即封装为 [`SecretBytes`]，防止敏感数据滞留普通堆内存。
pub fn decode_base64url_secret(input: &str) -> Result<SecretBytes> {
    let decoded = decode_base64url(input)?;
    Ok(SecretBytes::new(decoded))
}

/// 解码无填充 base64url 字符串并严格校验输出长度等于 `N`。
pub fn decode_base64url_fixed<const N: usize>(input: &str) -> Result<[u8; N]> {
    let decoded = Zeroizing::new(decode_base64url(input)?);
    if decoded.len() != N {
        return Err(CryptoError::InvalidFormat);
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// 解码无填充 base64url 固定长度密钥材料并直接封装进 [`Zeroizing`] 数组。
pub fn decode_base64url_fixed_zeroizing<const N: usize>(input: &str) -> Result<Zeroizing<[u8; N]>> {
    let decoded = Zeroizing::new(decode_base64url(input)?);
    if decoded.len() != N {
        return Err(CryptoError::InvalidFormat);
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// 生成指定熵字节数的无填充 base64url 标识符或公开令牌（`num_bytes` 必须位于 `1..=1024`）。
pub fn generate_token_b64url(num_bytes: usize) -> Result<String> {
    if num_bytes == 0 || num_bytes > 1024 {
        return Err(CryptoError::InvalidParameters);
    }
    let mut raw = Zeroizing::new(vec![0u8; num_bytes]);
    fill_random(&mut raw)?;
    Ok(encode_base64url(&raw))
}

/// 生成指定熵字节数的受保护无填充 base64url 密钥令牌（返回 [`SecretString`]）。
pub fn generate_secret_token_b64url(num_bytes: usize) -> Result<SecretString> {
    let token = generate_token_b64url(num_bytes)?;
    Ok(SecretString::new(token))
}

/// 生成 16 字节（128 位熵）无填充 base64url 公开 ID（适用于配对 ID、票据 ID 等）。
pub fn generate_id_b64url() -> Result<String> {
    generate_token_b64url(16)
}

/// 生成无偏差的 6 位十进制数字验证码（`000000`–`999999`）。
pub fn generate_numeric_code_6() -> Result<String> {
    loop {
        let candidate = getrandom::u32().map_err(|_| CryptoError::RandomFailure)?;
        if candidate < NUMERIC_CODE_6_REJECTION_LIMIT {
            return Ok(format!("{:06}", candidate % NUMERIC_CODE_6_MODULO));
        }
    }
}

/// 计算输入数据的 SHA-256 原始 32 字节摘要。
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

/// 计算输入数据的 SHA-256 小写十六进制摘要（64 字符）。
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// 使用 `subtle` 执行常量时间字节切片比对。
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// 使用 `subtle` 执行常量时间字符串比对。
#[must_use]
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}
