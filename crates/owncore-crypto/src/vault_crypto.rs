//! 保险库主密钥（VMK）双封装与 AES-256-GCM 零知识条目加解密。
//!
//! - 桌面端主口令默认使用 `Argon2id`（`m=65536 KiB, t=3, p=4`）派生封装密钥（KEK）；
//! - 移动端浏览器使用 `PBKDF2-HMAC-SHA256`（`600,000` 次迭代）派生 KEK，与 WebCrypto 100% 字节级互通；
//! - 两者均可独立封装和解封同一把随机 256 位 [`VaultMasterKey`]；
//! - 所有密文条目统一采用 `AES-256-GCM`（12 字节随机 Nonce + 16 字节认证标签），并严格绑定规范化 AAD。

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params as Argon2RawParams, Version};
use pbkdf2::pbkdf2_hmac;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    CryptoError, Result, SecretBytes, SecretString, VaultMasterKey,
    secret::VMK_LEN,
    tokens::{
        decode_base64url, decode_base64url_fixed, encode_base64url, fill_random, random_bytes,
    },
};

/// 保险库条目与 VMK 封装使用的 AES-256-GCM Nonce 字节长度（96 位）。
pub const VAULT_NONCE_LEN: usize = 12;

/// AES-256-GCM 认证标签字节长度（128 位）。
pub const VAULT_TAG_LEN: usize = 16;

/// 默认 KDF 随机盐长度（128 位）。
pub const VAULT_SALT_LEN: usize = 16;

/// 允许解封的最大 KDF 盐长度。
pub const VAULT_MAX_SALT_LEN: usize = 64;

/// VMK 封装格式版本号。
pub const VAULT_WRAP_VERSION: u8 = 1;

/// 零知识密文载荷格式版本号。
pub const VAULT_CIPHERTEXT_VERSION: u8 = 1;

/// 桌面端 Argon2id 生产推荐内存开销（64 MiB = 65536 KiB）。
pub const ARGON2ID_PRODUCTION_M_COST_KIB: u32 = 65_536;

/// 桌面端 Argon2id 生产推荐迭代次数。
pub const ARGON2ID_PRODUCTION_T_COST: u32 = 3;

/// 桌面端 Argon2id 生产推荐并行度。
pub const ARGON2ID_PRODUCTION_P_COST: u32 = 4;

/// 移动端 WebCrypto 兼容的 PBKDF2-HMAC-SHA256 生产推荐迭代次数（OWASP 推荐基线）。
pub const PBKDF2_DEFAULT_ITERATIONS: u32 = 600_000;

/// PBKDF2 允许配置的最小迭代次数（防止误配置极弱参数）。
pub const PBKDF2_MIN_ITERATIONS: u32 = 1_000;

/// PBKDF2 允许配置的最大迭代次数（防止恶意参数引发拒绝服务）。
pub const PBKDF2_MAX_ITERATIONS: u32 = 10_000_000;

/// 主口令最大允许 UTF-8 字节长度。
pub const MAX_PASSPHRASE_BYTES: usize = 4_096;

/// 单条零知识密文载荷最大字节上限（16 MiB，兼容整库加密备份）。
pub const MAX_VAULT_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;

/// Argon2id 密钥派生参数配置。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2idParams {
    /// 内存开销（KiB）。
    pub m_cost_kib: u32,
    /// 时间开销（迭代轮数）。
    pub t_cost: u32,
    /// 并行度（通道数）。
    pub p_cost: u32,
}

impl Argon2idParams {
    /// 生产环境推荐强参数（`m=65536 KiB, t=3, p=4`）。
    pub const PRODUCTION: Self = Self {
        m_cost_kib: ARGON2ID_PRODUCTION_M_COST_KIB,
        t_cost: ARGON2ID_PRODUCTION_T_COST,
        p_cost: ARGON2ID_PRODUCTION_P_COST,
    };

    /// 单元测试加速参数（切勿用于生产环境持久化）。
    pub const FAST_TEST: Self = Self {
        m_cost_kib: 1_024,
        t_cost: 1,
        p_cost: 1,
    };

    /// 校验并构造自定义 Argon2id 参数。
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self> {
        let params = Self {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        params.validate()?;
        Ok(params)
    }

    /// 校验 Argon2id 参数处于安全且合法范围内。
    pub fn validate(&self) -> Result<()> {
        if self.m_cost_kib < 8 || self.m_cost_kib > 1_048_576 {
            return Err(CryptoError::InvalidParameters);
        }
        if self.t_cost == 0 || self.t_cost > 64 {
            return Err(CryptoError::InvalidParameters);
        }
        if self.p_cost == 0 || self.p_cost > 64 {
            return Err(CryptoError::InvalidParameters);
        }
        Argon2RawParams::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(VMK_LEN))
            .map_err(|_| CryptoError::InvalidParameters)?;
        Ok(())
    }
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self::PRODUCTION
    }
}

/// PBKDF2-HMAC-SHA256 密钥派生参数配置（与浏览器 WebCrypto 互通）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pbkdf2Params {
    /// HMAC-SHA256 迭代次数（生产默认 `600,000`）。
    pub iterations: u32,
}

impl Pbkdf2Params {
    /// 生产环境推荐参数（`600,000` 迭代）。
    pub const PRODUCTION: Self = Self {
        iterations: PBKDF2_DEFAULT_ITERATIONS,
    };

    /// 校验并构造 PBKDF2 参数。
    pub fn new(iterations: u32) -> Result<Self> {
        let params = Self { iterations };
        params.validate()?;
        Ok(params)
    }

    /// 校验 PBKDF2 迭代次数在合法安全边界内。
    pub fn validate(&self) -> Result<()> {
        if self.iterations < PBKDF2_MIN_ITERATIONS || self.iterations > PBKDF2_MAX_ITERATIONS {
            return Err(CryptoError::InvalidParameters);
        }
        Ok(())
    }
}

impl Default for Pbkdf2Params {
    fn default() -> Self {
        Self::PRODUCTION
    }
}

/// 统一的 KDF 算法与参数枚举（用于数据库 `vault_kdf_params` 与离线库头持久化）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "algorithm", rename_all = "kebab-case")]
pub enum KdfParams {
    /// 桌面端 Argon2id 参数。
    Argon2id(Argon2idParams),
    /// WebCrypto 兼容 PBKDF2-HMAC-SHA256 参数。
    Pbkdf2Sha256(Pbkdf2Params),
}

impl KdfParams {
    /// 构造默认生产 Argon2id 配置。
    #[must_use]
    pub const fn argon2id_production() -> Self {
        Self::Argon2id(Argon2idParams::PRODUCTION)
    }

    /// 构造默认生产 PBKDF2-HMAC-SHA256 配置（600,000 次迭代）。
    #[must_use]
    pub const fn pbkdf2_production() -> Self {
        Self::Pbkdf2Sha256(Pbkdf2Params::PRODUCTION)
    }

    /// 校验底层 KDF 参数合法性。
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Argon2id(p) => p.validate(),
            Self::Pbkdf2Sha256(p) => p.validate(),
        }
    }
}

/// 被口令派生密钥（KEK）通过 AES-256-GCM 封装后的 [`VaultMasterKey`] 密文结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedVmk {
    /// 封装格式版本（当前固定为 `1`）。
    pub version: u8,
    /// 派生 KEK 所使用的 KDF 算法与参数。
    pub kdf: KdfParams,
    /// 随机盐（无填充 base64url，默认 16 字节）。
    pub salt_b64: String,
    /// AES-256-GCM 12 字节随机 Nonce（无填充 base64url）。
    pub nonce_b64: String,
    /// 封装后的 32 字节 VMK 密文 + 16 字节 GCM 标签（共 48 字节，无填充 base64url）。
    pub ciphertext_b64: String,
}

/// 同一把 [`VaultMasterKey`] 的双端封装集合：桌面端 Argon2id 与移动端 WebCrypto PBKDF2。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualWrappedVmk {
    /// 桌面端 Argon2id 封装槽位。
    pub argon2id: WrappedVmk,
    /// 移动端 WebCrypto PBKDF2-HMAC-SHA256 封装槽位。
    pub pbkdf2_sha256: WrappedVmk,
}

/// 通用 AES-256-GCM 密文载荷结构（无填充 base64url 编码）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPayload {
    /// 密文格式版本号（当前固定为 `1`）。
    pub version: u8,
    /// 12 字节随机 Nonce（无填充 base64url）。
    pub nonce_b64: String,
    /// 密文与尾部 16 字节 GCM 标签拼接（无填充 base64url）。
    pub ciphertext_b64: String,
}

/// 校验单个 AAD 域段非空且不含分隔符 `:`、空字符 `\0` 或换行，防止 AAD 规范化歧义。
pub(crate) fn validate_aad_segment(segment: &str) -> Result<()> {
    if segment.is_empty()
        || segment.len() > 256
        || segment.contains(':')
        || segment.contains('\0')
        || segment.contains('\r')
        || segment.contains('\n')
    {
        return Err(CryptoError::InvalidParameters);
    }
    Ok(())
}

/// 构造 VMK 封装专用 AAD，将算法参数与业务上下文（如 `user_id` 或 `"local"`）绑定到 GCM 标签。
pub fn vmk_wrap_aad(kdf: &KdfParams, context: &str) -> Result<String> {
    kdf.validate()?;
    validate_aad_segment(context)?;
    let aad = match kdf {
        KdfParams::Argon2id(p) => format!(
            "owncore-vmk-wrap-v1:argon2id:{}:{}:{}:{}",
            p.m_cost_kib, p.t_cost, p.p_cost, context
        ),
        KdfParams::Pbkdf2Sha256(p) => {
            format!(
                "owncore-vmk-wrap-v1:pbkdf2-sha256:{}:{}",
                p.iterations, context
            )
        }
    };
    Ok(aad)
}

/// 构造云端零知识 Vault 条目 AAD：`owncore-vault-v1:{user_id}:{record_id}:{version}`。
pub fn vault_item_aad(user_id: &str, record_id: &str, version: u64) -> Result<String> {
    validate_aad_segment(user_id)?;
    validate_aad_segment(record_id)?;
    Ok(format!("owncore-vault-v1:{user_id}:{record_id}:{version}"))
}

/// 构造个人机本地离线加密库（`.ocdb`）条目 AAD：`owncore-local-vault-v1:{vault_id}:{record_id}:{version}`。
pub fn local_vault_aad(vault_id: &str, record_id: &str, version: u64) -> Result<String> {
    validate_aad_segment(vault_id)?;
    validate_aad_segment(record_id)?;
    Ok(format!(
        "owncore-local-vault-v1:{vault_id}:{record_id}:{version}"
    ))
}

/// 构造加密备份包（`.ocbackup` / `.ocvault`）AAD：`owncore-backup-v1:{backup_id}:{format_version}`。
pub fn backup_aad(backup_id: &str, format_version: u32) -> Result<String> {
    validate_aad_segment(backup_id)?;
    Ok(format!("owncore-backup-v1:{backup_id}:{format_version}"))
}

/// 构造手机浏览器 IndexedDB 本地保险库条目 AAD：`owncore-phone-vault-v1:{user_id}:{record_id}`。
pub fn phone_vault_aad(user_id: &str, record_id: &str) -> Result<String> {
    validate_aad_segment(user_id)?;
    validate_aad_segment(record_id)?;
    Ok(format!("owncore-phone-vault-v1:{user_id}:{record_id}"))
}

/// 使用主口令与指定 KDF 参数派生 32 字节封装密钥（KEK）。
pub fn derive_kek(
    passphrase: &SecretString,
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<VaultMasterKey> {
    let pass_bytes = passphrase.expose_secret().as_bytes();
    if pass_bytes.is_empty() || pass_bytes.len() > MAX_PASSPHRASE_BYTES {
        return Err(CryptoError::InvalidParameters);
    }
    if salt.len() < VAULT_SALT_LEN || salt.len() > VAULT_MAX_SALT_LEN {
        return Err(CryptoError::InvalidParameters);
    }
    kdf.validate()?;

    let mut kek = Zeroizing::new([0u8; VMK_LEN]);
    match kdf {
        KdfParams::Argon2id(p) => {
            let raw_params = Argon2RawParams::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(VMK_LEN))
                .map_err(|_| CryptoError::InvalidParameters)?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, raw_params);
            argon2
                .hash_password_into(pass_bytes, salt, kek.as_mut_slice())
                .map_err(|_| CryptoError::KdfFailure)?;
        }
        KdfParams::Pbkdf2Sha256(p) => {
            pbkdf2_hmac::<Sha256>(pass_bytes, salt, p.iterations, kek.as_mut_slice());
        }
    }

    Ok(VaultMasterKey::from_zeroizing(kek))
}

/// 使用指定 KDF 算法将 [`VaultMasterKey`] 封装为可安全持久化的 [`WrappedVmk`]。
pub fn wrap_vmk(
    vmk: &VaultMasterKey,
    passphrase: &SecretString,
    kdf: KdfParams,
    context: &str,
) -> Result<WrappedVmk> {
    let aad = vmk_wrap_aad(&kdf, context)?;
    let mut salt = [0u8; VAULT_SALT_LEN];
    fill_random(&mut salt)?;
    let kek = derive_kek(passphrase, &salt, &kdf)?;

    let encrypted = encrypt_aead(&kek, vmk.expose_secret(), aad.as_bytes())?;
    Ok(WrappedVmk {
        version: VAULT_WRAP_VERSION,
        kdf,
        salt_b64: encode_base64url(&salt),
        nonce_b64: encrypted.nonce_b64,
        ciphertext_b64: encrypted.ciphertext_b64,
    })
}

/// 使用主口令与绑定上下文解封 [`WrappedVmk`]，恢复内存态 [`VaultMasterKey`]。
pub fn unwrap_vmk(
    wrapped: &WrappedVmk,
    passphrase: &SecretString,
    context: &str,
) -> Result<VaultMasterKey> {
    if wrapped.version != VAULT_WRAP_VERSION {
        return Err(CryptoError::InvalidFormat);
    }
    let aad = vmk_wrap_aad(&wrapped.kdf, context)?;
    let salt = decode_base64url(&wrapped.salt_b64)?;
    if salt.len() < VAULT_SALT_LEN || salt.len() > VAULT_MAX_SALT_LEN {
        return Err(CryptoError::InvalidFormat);
    }
    let kek = derive_kek(passphrase, &salt, &wrapped.kdf)?;

    let payload = EncryptedPayload {
        version: VAULT_CIPHERTEXT_VERSION,
        nonce_b64: wrapped.nonce_b64.clone(),
        ciphertext_b64: wrapped.ciphertext_b64.clone(),
    };
    let raw_vmk = decrypt_aead(&kek, &payload, aad.as_bytes())?;
    VaultMasterKey::from_slice(raw_vmk.expose_secret())
}

/// 同时为同一把 [`VaultMasterKey`] 生成桌面端 Argon2id 与移动端 PBKDF2-HMAC-SHA256 双封装槽位。
pub fn wrap_vmk_dual(
    vmk: &VaultMasterKey,
    passphrase: &SecretString,
    argon2_params: Argon2idParams,
    pbkdf2_params: Pbkdf2Params,
    context: &str,
) -> Result<DualWrappedVmk> {
    let argon2id = wrap_vmk(vmk, passphrase, KdfParams::Argon2id(argon2_params), context)?;
    let pbkdf2_sha256 = wrap_vmk(
        vmk,
        passphrase,
        KdfParams::Pbkdf2Sha256(pbkdf2_params),
        context,
    )?;
    Ok(DualWrappedVmk {
        argon2id,
        pbkdf2_sha256,
    })
}

/// 使用 256 位密钥与随机 12 字节 Nonce 执行 AES-256-GCM 认证加密。
pub fn encrypt_aead(
    key: &VaultMasterKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedPayload> {
    if plaintext.len() > MAX_VAULT_CIPHERTEXT_BYTES.saturating_sub(VAULT_TAG_LEN) {
        return Err(CryptoError::PayloadTooLarge);
    }
    let cipher =
        Aes256Gcm::new_from_slice(key.expose_secret()).map_err(|_| CryptoError::InvalidFormat)?;
    let nonce_bytes: [u8; VAULT_NONCE_LEN] = random_bytes()?;
    let nonce = Nonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailure)?;

    Ok(EncryptedPayload {
        version: VAULT_CIPHERTEXT_VERSION,
        nonce_b64: encode_base64url(&nonce_bytes),
        ciphertext_b64: encode_base64url(&ciphertext),
    })
}

/// 使用 256 位密钥与严格绑定的 AAD 执行 AES-256-GCM 认证解密，输出自动清零的 [`SecretBytes`]。
pub fn decrypt_aead(
    key: &VaultMasterKey,
    payload: &EncryptedPayload,
    aad: &[u8],
) -> Result<SecretBytes> {
    if payload.version != VAULT_CIPHERTEXT_VERSION {
        return Err(CryptoError::InvalidFormat);
    }
    let nonce_bytes: [u8; VAULT_NONCE_LEN] = decode_base64url_fixed(&payload.nonce_b64)?;
    let ciphertext = decode_base64url(&payload.ciphertext_b64)?;
    if ciphertext.len() < VAULT_TAG_LEN {
        return Err(CryptoError::InvalidFormat);
    }
    if ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
        return Err(CryptoError::PayloadTooLarge);
    }

    let cipher =
        Aes256Gcm::new_from_slice(key.expose_secret()).map_err(|_| CryptoError::InvalidFormat)?;
    let nonce = Nonce::from(nonce_bytes);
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

/// 加密云端零知识 Vault 条目，自动绑定 AAD `owncore-vault-v1:{user_id}:{record_id}:{version}`。
pub fn encrypt_vault_item(
    vmk: &VaultMasterKey,
    user_id: &str,
    record_id: &str,
    version: u64,
    plaintext: &[u8],
) -> Result<EncryptedPayload> {
    let aad = vault_item_aad(user_id, record_id, version)?;
    encrypt_aead(vmk, plaintext, aad.as_bytes())
}

/// 解密云端零知识 Vault 条目，严格校验 AAD `owncore-vault-v1:{user_id}:{record_id}:{version}`。
pub fn decrypt_vault_item(
    vmk: &VaultMasterKey,
    user_id: &str,
    record_id: &str,
    version: u64,
    payload: &EncryptedPayload,
) -> Result<SecretBytes> {
    let aad = vault_item_aad(user_id, record_id, version)?;
    decrypt_aead(vmk, payload, aad.as_bytes())
}

/// 加密个人机本地离线加密库（`.ocdb`）条目，绑定专用本地库 AAD。
pub fn encrypt_local_vault_item(
    vmk: &VaultMasterKey,
    vault_id: &str,
    record_id: &str,
    version: u64,
    plaintext: &[u8],
) -> Result<EncryptedPayload> {
    let aad = local_vault_aad(vault_id, record_id, version)?;
    encrypt_aead(vmk, plaintext, aad.as_bytes())
}

/// 解密个人机本地离线加密库（`.ocdb`）条目，严格校验本地库 AAD。
pub fn decrypt_local_vault_item(
    vmk: &VaultMasterKey,
    vault_id: &str,
    record_id: &str,
    version: u64,
    payload: &EncryptedPayload,
) -> Result<SecretBytes> {
    let aad = local_vault_aad(vault_id, record_id, version)?;
    decrypt_aead(vmk, payload, aad.as_bytes())
}

/// 加密导出备份包（`.ocbackup` / `.ocvault`）载荷，绑定专用备份 AAD。
pub fn encrypt_backup_payload(
    vmk: &VaultMasterKey,
    backup_id: &str,
    format_version: u32,
    plaintext: &[u8],
) -> Result<EncryptedPayload> {
    let aad = backup_aad(backup_id, format_version)?;
    encrypt_aead(vmk, plaintext, aad.as_bytes())
}

/// 解密导出备份包（`.ocbackup` / `.ocvault`）载荷，严格校验备份 AAD。
pub fn decrypt_backup_payload(
    vmk: &VaultMasterKey,
    backup_id: &str,
    format_version: u32,
    payload: &EncryptedPayload,
) -> Result<SecretBytes> {
    let aad = backup_aad(backup_id, format_version)?;
    decrypt_aead(vmk, payload, aad.as_bytes())
}
