//! 手机到电脑端到端加密信封（P-256 ECDH + HKDF-SHA256 + AES-256-GCM）。
//!
//! 本模块实现与浏览器原生 `WebCrypto` 字节级互通的端到端信封协议，支持两类载荷：
//! - [`RdpCredentialEnvelope`]：高敏主机 / 手机本地 Vault 逐次强审批的一次性 RDP 凭据信封；
//! - [`VaultKeyHandoffEnvelope`]：手机扫码审批后向桌面端一次性安全传递内存态 [`VaultMasterKey`] 的信封。
//!
//! 关键安全不变量：
//! - 严格要求 P-256 65 字节非压缩 SEC1 公钥（`0x04 || X || Y`），拒绝压缩点、无穷远点与非法曲线点；
//! - HKDF-SHA256 严格固定 `salt = pairing_id`、`info = "owncore-phone-v1:" + ticket_id`、`L = 32`；
//! - AAD 分别严格绑定 `owncore-phone-v1:{pairing_id}:{ticket_id}:{host}:{port}` 与
//!   `owncore-phone-vmk-v1:{pairing_id}:{ticket_id}`，防止跨主机、跨票据与跨类型信封重放；
//! - 严格校验 `now < expires_at <= now + 90`，拒绝过期与超窗信封；
//! - 临时共享密钥、派生 AES 密钥、明文 JSON 与解码口令均通过 `Zeroizing` 在作用域结束时清零。

use std::fmt;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use p256::{FieldBytes, PublicKey, SecretKey, ecdh::diffie_hellman};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CryptoError, Result, SecretBytes, SecretString, VaultMasterKey,
    secret::VMK_LEN,
    tokens::{
        decode_base64url, decode_base64url_fixed, decode_base64url_fixed_zeroizing,
        encode_base64url, fill_random, random_bytes,
    },
    vault_crypto::{VAULT_NONCE_LEN, VAULT_TAG_LEN, validate_aad_segment},
};

/// 端到端信封格式版本号。
pub const ENVELOPE_VERSION: u8 = 1;

/// P-256 非压缩 SEC1 公钥固定字节长度（`0x04 || X(32B) || Y(32B)`）。
pub const P256_UNCOMPRESSED_PUBLIC_KEY_LEN: usize = 65;

/// P-256 非压缩 SEC1 首字节标记。
const P256_UNCOMPRESSED_TAG: u8 = 0x04;

/// 端到端信封最大允许有效期窗口（秒）：严格要求 `now < expires_at <= now + 90`。
pub const ENVELOPE_MAX_TTL_SECS: i64 = 90;

/// 端到端信封默认推荐有效期（秒）。
pub const ENVELOPE_DEFAULT_TTL_SECS: i64 = 60;

/// 单个端到端信封密文解码后的最大字节上限（24 KiB）。
pub const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 24 * 1024;

/// 单个端到端信封明文 JSON 的最大字节上限（扣除 16 字节 GCM 标签）。
const MAX_ENVELOPE_PLAINTEXT_BYTES: usize = MAX_ENVELOPE_CIPHERTEXT_BYTES - VAULT_TAG_LEN;

/// RDP 密码最大允许 UTF-8 字节长度（与移动端 WebCrypto 校验一致）。
pub const MAX_RDP_PASSWORD_BYTES: usize = 2_048;

/// 生成 P-256 私钥时的最大拒绝采样次数。
const MAX_KEYGEN_ATTEMPTS: usize = 32;

/// 临时 P-256 ECDH 密钥对，底层私钥在 Drop 时自动清零且禁止明文 `Debug`。
pub struct P256KeyPair {
    secret_key: SecretKey,
}

impl P256KeyPair {
    /// 使用操作系统 CSPRNG 生成新的 NIST P-256 密钥对。
    pub fn generate() -> Result<Self> {
        for _ in 0..MAX_KEYGEN_ATTEMPTS {
            let mut raw = Zeroizing::new([0u8; 32]);
            fill_random(raw.as_mut_slice())?;
            let mut field_bytes = FieldBytes::from(*raw);
            let result = SecretKey::from_bytes(&field_bytes);
            field_bytes.as_mut_slice().zeroize();
            if let Ok(secret_key) = result {
                return Ok(Self { secret_key });
            }
        }
        Err(CryptoError::RandomFailure)
    }

    /// 从 32 字节原始私钥标量构造 P-256 密钥对（用于确定性测试或安全密钥恢复）。
    pub fn from_secret_bytes(raw: &[u8; 32]) -> Result<Self> {
        let mut field_bytes = FieldBytes::from(*raw);
        let result = SecretKey::from_bytes(&field_bytes);
        field_bytes.as_mut_slice().zeroize();
        let secret_key = result.map_err(|_| CryptoError::InvalidFormat)?;
        Ok(Self { secret_key })
    }

    /// 导出 65 字节非压缩 SEC1 公钥（`0x04 || X || Y`）。
    #[must_use]
    pub fn public_key_sec1_uncompressed(&self) -> [u8; P256_UNCOMPRESSED_PUBLIC_KEY_LEN] {
        let encoded = self.secret_key.public_key().to_sec1_bytes();
        let mut out = [0u8; P256_UNCOMPRESSED_PUBLIC_KEY_LEN];
        debug_assert_eq!(encoded.len(), P256_UNCOMPRESSED_PUBLIC_KEY_LEN);
        debug_assert_eq!(encoded[0], P256_UNCOMPRESSED_TAG);
        out.copy_from_slice(&encoded);
        out
    }

    /// 导出无填充 base64url 编码的 65 字节非压缩 SEC1 公钥（87 字符）。
    #[must_use]
    pub fn public_key_b64url(&self) -> String {
        encode_base64url(&self.public_key_sec1_uncompressed())
    }

    /// 与对端 65 字节非压缩 SEC1 公钥执行 P-256 ECDH，返回受保护的 32 字节共享密钥。
    pub fn diffie_hellman(&self, peer_public_key_b64: &str) -> Result<SecretBytes> {
        let peer_public = parse_p256_uncompressed_public_key_b64(peer_public_key_b64)?;
        let shared = diffie_hellman(self.secret_key.to_nonzero_scalar(), peer_public.as_affine());
        Ok(SecretBytes::from_slice(
            shared.raw_secret_bytes().as_slice(),
        ))
    }
}

impl fmt::Debug for P256KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256KeyPair")
            .field("public_key_b64", &self.public_key_b64url())
            .field("secret_key", &"[REDACTED]")
            .finish()
    }
}

/// 严格校验并解析无填充 base64url 编码的 65 字节非压缩 P-256 SEC1 公钥（`0x04 || X || Y`）。
///
/// 拒绝 33 字节压缩公钥、非 `0x04` 前缀、无穷远点以及不在 P-256 曲线上的非法点。
pub fn parse_p256_uncompressed_public_key_b64(public_key_b64: &str) -> Result<PublicKey> {
    let raw = decode_base64url(public_key_b64).map_err(|_| CryptoError::InvalidPublicKey)?;
    if raw.len() != P256_UNCOMPRESSED_PUBLIC_KEY_LEN || raw[0] != P256_UNCOMPRESSED_TAG {
        return Err(CryptoError::InvalidPublicKey);
    }
    PublicKey::from_sec1_bytes(&raw).map_err(|_| CryptoError::InvalidPublicKey)
}

/// 校验无填充 base64url 字符串是否为合法的 65 字节非压缩 P-256 公钥。
pub fn validate_p256_public_key_b64(public_key_b64: &str) -> Result<()> {
    parse_p256_uncompressed_public_key_b64(public_key_b64)?;
    Ok(())
}

/// 手机与电脑间传输的端到端密文信封线缆格式（与浏览器 WebCrypto 完全一致）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneEnvelope {
    /// 信封协议版本（当前固定为 `1`）。
    pub version: u8,
    /// 发送方临时 P-256 65 字节非压缩 SEC1 公钥（无填充 base64url）。
    pub public_key: String,
    /// AES-256-GCM 12 字节随机 Nonce（无填充 base64url）。
    pub iv: String,
    /// AES-256-GCM 密文与 16 字节标签（无填充 base64url）。
    pub ciphertext: String,
}

/// 高敏主机 / 手机 Vault 逐次强审批的一次性 RDP 凭据明文载荷。
pub struct RdpCredentialEnvelope {
    /// 所属配对会话 ID。
    pub pairing_id: String,
    /// 所属一次性审批票据 ID。
    pub ticket_id: String,
    /// 凭据或主机引用 ID。
    pub credential_id: String,
    /// 目标 RDP 主机地址（支持 IPv4、IPv6、单段主机名与域名）。
    pub host: String,
    /// 目标 RDP 端口（`1..=65535`）。
    pub port: u16,
    /// RDP 登录用户名。
    pub username: String,
    /// 可选 Windows 域名称。
    pub domain: Option<String>,
    /// 受 [`SecretString`] 保护的 RDP 密码（绝不打印至日志）。
    pub password: SecretString,
    /// Unix 秒级过期时间戳，须严格满足 `now < expires_at <= now + 90`。
    pub expires_at: i64,
}

impl fmt::Debug for RdpCredentialEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RdpCredentialEnvelope")
            .field("pairing_id", &self.pairing_id)
            .field("ticket_id", &self.ticket_id)
            .field("credential_id", &self.credential_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 解密 [`RdpCredentialEnvelope`] 时用于上下文强绑定核验的期望元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdpEnvelopeContext<'a> {
    pub pairing_id: &'a str,
    pub ticket_id: &'a str,
    pub credential_id: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub domain: Option<&'a str>,
}

/// 手机扫码批准后向桌面端一次性安全传递内存态 [`VaultMasterKey`] 的明文载荷。
pub struct VaultKeyHandoffEnvelope {
    /// 所属配对会话 ID。
    pub pairing_id: String,
    /// 所属一次性审批票据 ID。
    pub ticket_id: String,
    /// 归属用户 ID（严格隔离多用户空间）。
    pub user_id: String,
    /// 受 [`VaultMasterKey`] 托管的 32 字节保险库主密钥。
    pub vmk: VaultMasterKey,
    /// Unix 秒级过期时间戳，须严格满足 `now < expires_at <= now + 90`。
    pub expires_at: i64,
}

impl fmt::Debug for VaultKeyHandoffEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyHandoffEnvelope")
            .field("pairing_id", &self.pairing_id)
            .field("ticket_id", &self.ticket_id)
            .field("user_id", &self.user_id)
            .field("vmk", &self.vmk)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// 解密 [`VaultKeyHandoffEnvelope`] 时用于上下文强绑定核验的期望元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmkHandoffContext<'a> {
    pub pairing_id: &'a str,
    pub ticket_id: &'a str,
    pub user_id: &'a str,
}

#[derive(Serialize, Deserialize)]
struct RdpCredentialWire {
    pairing_id: String,
    ticket_id: String,
    credential_id: String,
    host: String,
    port: u16,
    username: String,
    #[serde(default)]
    domain: Option<String>,
    password: String,
    expires_at: i64,
}

impl Drop for RdpCredentialWire {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct VmkHandoffWire {
    pairing_id: String,
    ticket_id: String,
    user_id: String,
    vmk_b64: String,
    expires_at: i64,
}

impl Drop for VmkHandoffWire {
    fn drop(&mut self) {
        self.vmk_b64.zeroize();
    }
}

/// 获取当前系统 Unix 秒级时间戳。
pub fn current_unix_timestamp() -> Result<i64> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CryptoError::InvalidParameters)?
        .as_secs();
    i64::try_from(secs).map_err(|_| CryptoError::InvalidParameters)
}

/// 校验主机名字符串合法性（非空、长度 `<= 255`、不含控制字符与空白；允许 IPv6 的 `:`）。
fn validate_host(host: &str) -> Result<()> {
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CryptoError::InvalidParameters);
    }
    Ok(())
}

/// 校验 RDP 密码合法性（1..=2048 UTF-8 字节且不含空字符 `\0`）。
fn validate_rdp_password(password: &SecretString) -> Result<()> {
    let raw = password.expose_secret();
    if raw.is_empty() || raw.len() > MAX_RDP_PASSWORD_BYTES || raw.contains('\0') {
        return Err(CryptoError::InvalidParameters);
    }
    Ok(())
}

/// 严格校验信封过期时间窗口：`now < expires_at <= now + 90`。
pub fn validate_expiry_window(expires_at: i64, now_unix: i64) -> Result<()> {
    let Some(max_expires_at) = now_unix.checked_add(ENVELOPE_MAX_TTL_SECS) else {
        return Err(CryptoError::EnvelopeExpired);
    };
    if expires_at <= now_unix || expires_at > max_expires_at {
        return Err(CryptoError::EnvelopeExpired);
    }
    Ok(())
}

/// 构造 RDP 凭据信封 AAD：`owncore-phone-v1:{pairing_id}:{ticket_id}:{host}:{port}`。
pub fn rdp_envelope_aad(
    pairing_id: &str,
    ticket_id: &str,
    host: &str,
    port: u16,
) -> Result<String> {
    validate_aad_segment(pairing_id)?;
    validate_aad_segment(ticket_id)?;
    validate_host(host)?;
    if port == 0 {
        return Err(CryptoError::InvalidParameters);
    }
    Ok(format!(
        "owncore-phone-v1:{pairing_id}:{ticket_id}:{host}:{port}"
    ))
}

/// 构造 VMK 传递信封 AAD：`owncore-phone-vmk-v1:{pairing_id}:{ticket_id}`。
pub fn vmk_handoff_aad(pairing_id: &str, ticket_id: &str) -> Result<String> {
    validate_aad_segment(pairing_id)?;
    validate_aad_segment(ticket_id)?;
    Ok(format!("owncore-phone-vmk-v1:{pairing_id}:{ticket_id}"))
}

/// 通过 HKDF-SHA256 从 ECDH 共享密钥派生 32 字节 AES-256-GCM 信封密钥。
///
/// 固定参数：`salt = pairing_id`，`info = "owncore-phone-v1:" + ticket_id`，`L = 32`。
fn derive_envelope_aes_key(
    shared_secret: &SecretBytes,
    pairing_id: &str,
    ticket_id: &str,
) -> Result<VaultMasterKey> {
    validate_aad_segment(pairing_id)?;
    validate_aad_segment(ticket_id)?;
    let info = format!("owncore-phone-v1:{ticket_id}");
    let hkdf = Hkdf::<Sha256>::new(Some(pairing_id.as_bytes()), shared_secret.expose_secret());
    let mut key = Zeroizing::new([0u8; VMK_LEN]);
    hkdf.expand(info.as_bytes(), key.as_mut_slice())
        .map_err(|_| CryptoError::KdfFailure)?;
    Ok(VaultMasterKey::from_zeroizing(key))
}

/// 使用临时 P-256 密钥对与接收方公钥加密端到端信封载荷。
fn seal_envelope_bytes(
    recipient_public_key_b64: &str,
    pairing_id: &str,
    ticket_id: &str,
    aad: &[u8],
    plaintext_json: &[u8],
) -> Result<PhoneEnvelope> {
    if plaintext_json.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES.saturating_sub(VAULT_TAG_LEN) {
        return Err(CryptoError::PayloadTooLarge);
    }
    let ephemeral = P256KeyPair::generate()?;
    let shared = ephemeral.diffie_hellman(recipient_public_key_b64)?;
    let aes_key = derive_envelope_aes_key(&shared, pairing_id, ticket_id)?;

    let cipher = Aes256Gcm::new_from_slice(aes_key.expose_secret())
        .map_err(|_| CryptoError::InvalidFormat)?;
    let iv_bytes: [u8; VAULT_NONCE_LEN] = random_bytes()?;
    let nonce = Nonce::from(iv_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext_json,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok(PhoneEnvelope {
        version: ENVELOPE_VERSION,
        public_key: ephemeral.public_key_b64url(),
        iv: encode_base64url(&iv_bytes),
        ciphertext: encode_base64url(&ciphertext),
    })
}

/// 使用接收方 P-256 私钥解封并验证端到端信封密文，返回自动清零的明文 JSON 字节。
fn open_envelope_bytes(
    recipient_keypair: &P256KeyPair,
    envelope: &PhoneEnvelope,
    pairing_id: &str,
    ticket_id: &str,
    aad: &[u8],
) -> Result<SecretBytes> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(CryptoError::InvalidFormat);
    }
    let iv_bytes: [u8; VAULT_NONCE_LEN] = decode_base64url_fixed(&envelope.iv)?;
    let ciphertext = decode_base64url(&envelope.ciphertext)?;
    if ciphertext.len() < VAULT_TAG_LEN {
        return Err(CryptoError::InvalidFormat);
    }
    if ciphertext.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
        return Err(CryptoError::PayloadTooLarge);
    }

    let shared = recipient_keypair.diffie_hellman(&envelope.public_key)?;
    let aes_key = derive_envelope_aes_key(&shared, pairing_id, ticket_id)?;

    let cipher = Aes256Gcm::new_from_slice(aes_key.expose_secret())
        .map_err(|_| CryptoError::InvalidFormat)?;
    let nonce = Nonce::from(iv_bytes);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext.as_slice(),
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok(SecretBytes::new(plaintext))
}

/// 有界定长写入适配器：向预分配 [`Zeroizing<Vec<u8>>`] 写入且绝不触发 `Vec` 重新分配，
/// 避免序列化敏感明文 JSON 期间在旧堆块中残留未清零副本。
struct BoundedZeroizingWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl io::Write for BoundedZeroizingWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.overflowed = true;
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "envelope plaintext exceeds pre-allocated zeroizing buffer",
            ));
        }
        debug_assert!(self.buf.capacity() >= self.limit);
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 将敏感线缆结构序列化到一次性预分配的 [`Zeroizing<Vec<u8>>`] 中，保证零重分配且析构全量清零。
fn serialize_into_zeroizing_json<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut plaintext_json = Zeroizing::new(Vec::with_capacity(MAX_ENVELOPE_PLAINTEXT_BYTES));
    let mut writer = BoundedZeroizingWriter {
        buf: &mut plaintext_json,
        limit: MAX_ENVELOPE_PLAINTEXT_BYTES,
        overflowed: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(plaintext_json),
        Err(_) if writer.overflowed => Err(CryptoError::PayloadTooLarge),
        Err(_) => Err(CryptoError::SerializationFailure),
    }
}

/// 加密 [`RdpCredentialEnvelope`] 为端到端 [`PhoneEnvelope`]。
pub fn encrypt_rdp_credential_envelope(
    recipient_public_key_b64: &str,
    payload: &RdpCredentialEnvelope,
    now_unix: i64,
) -> Result<PhoneEnvelope> {
    let aad = rdp_envelope_aad(
        &payload.pairing_id,
        &payload.ticket_id,
        &payload.host,
        payload.port,
    )?;
    if payload.credential_id.is_empty() || payload.username.is_empty() {
        return Err(CryptoError::InvalidParameters);
    }
    validate_rdp_password(&payload.password)?;
    validate_expiry_window(payload.expires_at, now_unix)?;

    let wire = RdpCredentialWire {
        pairing_id: payload.pairing_id.clone(),
        ticket_id: payload.ticket_id.clone(),
        credential_id: payload.credential_id.clone(),
        host: payload.host.clone(),
        port: payload.port,
        username: payload.username.clone(),
        domain: payload.domain.clone(),
        password: payload.password.expose_secret().to_owned(),
        expires_at: payload.expires_at,
    };
    let plaintext_json = serialize_into_zeroizing_json(&wire)?;
    drop(wire);

    seal_envelope_bytes(
        recipient_public_key_b64,
        &payload.pairing_id,
        &payload.ticket_id,
        aad.as_bytes(),
        &plaintext_json,
    )
}

/// 使用当前系统时间加密 [`RdpCredentialEnvelope`]。
pub fn encrypt_rdp_credential_envelope_now(
    recipient_public_key_b64: &str,
    payload: &RdpCredentialEnvelope,
) -> Result<PhoneEnvelope> {
    encrypt_rdp_credential_envelope(recipient_public_key_b64, payload, current_unix_timestamp()?)
}

/// 解密并强校验 [`RdpCredentialEnvelope`]，校验 AAD、全部上下文字段与 `now < expires_at <= now + 90`。
///
/// 安全说明：解密得到的原始 JSON 缓冲、中间 wire 结构与返回的 [`SecretString`] 均在退出作用域时清零；
/// 但当 JSON 字符串含转义字符时，`serde_json::from_slice` 内部可能短暂使用临时 scratch 缓冲，
/// 属于标准反序列化库层面的尽力而为清零边界。
pub fn decrypt_rdp_credential_envelope(
    recipient_keypair: &P256KeyPair,
    envelope: &PhoneEnvelope,
    expected: &RdpEnvelopeContext<'_>,
    now_unix: i64,
) -> Result<RdpCredentialEnvelope> {
    let aad = rdp_envelope_aad(
        expected.pairing_id,
        expected.ticket_id,
        expected.host,
        expected.port,
    )?;
    let plaintext = open_envelope_bytes(
        recipient_keypair,
        envelope,
        expected.pairing_id,
        expected.ticket_id,
        aad.as_bytes(),
    )?;

    let mut wire: RdpCredentialWire = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| CryptoError::SerializationFailure)?;
    drop(plaintext);

    let password = SecretString::new(std::mem::take(&mut wire.password));
    validate_rdp_password(&password)?;

    let domain_matches = wire.domain.as_deref().unwrap_or("") == expected.domain.unwrap_or("");
    if wire.pairing_id != expected.pairing_id
        || wire.ticket_id != expected.ticket_id
        || wire.credential_id != expected.credential_id
        || wire.host != expected.host
        || wire.port != expected.port
        || wire.username != expected.username
        || !domain_matches
    {
        return Err(CryptoError::EnvelopeContextMismatch);
    }

    validate_expiry_window(wire.expires_at, now_unix)?;

    Ok(RdpCredentialEnvelope {
        pairing_id: std::mem::take(&mut wire.pairing_id),
        ticket_id: std::mem::take(&mut wire.ticket_id),
        credential_id: std::mem::take(&mut wire.credential_id),
        host: std::mem::take(&mut wire.host),
        port: wire.port,
        username: std::mem::take(&mut wire.username),
        domain: wire.domain.take(),
        password,
        expires_at: wire.expires_at,
    })
}

/// 使用当前系统时间解密并校验 [`RdpCredentialEnvelope`]。
pub fn decrypt_rdp_credential_envelope_now(
    recipient_keypair: &P256KeyPair,
    envelope: &PhoneEnvelope,
    expected: &RdpEnvelopeContext<'_>,
) -> Result<RdpCredentialEnvelope> {
    decrypt_rdp_credential_envelope(
        recipient_keypair,
        envelope,
        expected,
        current_unix_timestamp()?,
    )
}

/// 加密 [`VaultKeyHandoffEnvelope`] 为端到端 [`PhoneEnvelope`]。
pub fn encrypt_vmk_handoff_envelope(
    recipient_public_key_b64: &str,
    payload: &VaultKeyHandoffEnvelope,
    now_unix: i64,
) -> Result<PhoneEnvelope> {
    let aad = vmk_handoff_aad(&payload.pairing_id, &payload.ticket_id)?;
    validate_aad_segment(&payload.user_id)?;
    validate_expiry_window(payload.expires_at, now_unix)?;

    let wire = VmkHandoffWire {
        pairing_id: payload.pairing_id.clone(),
        ticket_id: payload.ticket_id.clone(),
        user_id: payload.user_id.clone(),
        vmk_b64: encode_base64url(payload.vmk.expose_secret()),
        expires_at: payload.expires_at,
    };
    let plaintext_json = serialize_into_zeroizing_json(&wire)?;
    drop(wire);

    seal_envelope_bytes(
        recipient_public_key_b64,
        &payload.pairing_id,
        &payload.ticket_id,
        aad.as_bytes(),
        &plaintext_json,
    )
}

/// 使用当前系统时间加密 [`VaultKeyHandoffEnvelope`]。
pub fn encrypt_vmk_handoff_envelope_now(
    recipient_public_key_b64: &str,
    payload: &VaultKeyHandoffEnvelope,
) -> Result<PhoneEnvelope> {
    encrypt_vmk_handoff_envelope(recipient_public_key_b64, payload, current_unix_timestamp()?)
}

/// 解密并强校验 [`VaultKeyHandoffEnvelope`]，校验 AAD、`user_id` 隔离与 `now < expires_at <= now + 90`。
///
/// 安全说明：解密得到的原始 JSON 缓冲、中间 wire 结构与返回的 [`VaultMasterKey`] 均在退出作用域时清零；
/// 但当 JSON 字符串含转义字符时，`serde_json::from_slice` 内部可能短暂使用临时 scratch 缓冲，
/// 属于标准反序列化库层面的尽力而为清零边界。
pub fn decrypt_vmk_handoff_envelope(
    recipient_keypair: &P256KeyPair,
    envelope: &PhoneEnvelope,
    expected: &VmkHandoffContext<'_>,
    now_unix: i64,
) -> Result<VaultKeyHandoffEnvelope> {
    let aad = vmk_handoff_aad(expected.pairing_id, expected.ticket_id)?;
    validate_aad_segment(expected.user_id)?;
    let plaintext = open_envelope_bytes(
        recipient_keypair,
        envelope,
        expected.pairing_id,
        expected.ticket_id,
        aad.as_bytes(),
    )?;

    let mut wire: VmkHandoffWire = serde_json::from_slice(plaintext.expose_secret())
        .map_err(|_| CryptoError::SerializationFailure)?;
    drop(plaintext);

    if wire.pairing_id != expected.pairing_id
        || wire.ticket_id != expected.ticket_id
        || wire.user_id != expected.user_id
    {
        return Err(CryptoError::EnvelopeContextMismatch);
    }

    validate_expiry_window(wire.expires_at, now_unix)?;

    let raw_vmk = decode_base64url_fixed_zeroizing::<VMK_LEN>(&wire.vmk_b64)?;
    let vmk = VaultMasterKey::from_zeroizing(raw_vmk);

    Ok(VaultKeyHandoffEnvelope {
        pairing_id: std::mem::take(&mut wire.pairing_id),
        ticket_id: std::mem::take(&mut wire.ticket_id),
        user_id: std::mem::take(&mut wire.user_id),
        vmk,
        expires_at: wire.expires_at,
    })
}

/// 使用当前系统时间解密并校验 [`VaultKeyHandoffEnvelope`]。
pub fn decrypt_vmk_handoff_envelope_now(
    recipient_keypair: &P256KeyPair,
    envelope: &PhoneEnvelope,
    expected: &VmkHandoffContext<'_>,
) -> Result<VaultKeyHandoffEnvelope> {
    decrypt_vmk_handoff_envelope(
        recipient_keypair,
        envelope,
        expected,
        current_unix_timestamp()?,
    )
}
