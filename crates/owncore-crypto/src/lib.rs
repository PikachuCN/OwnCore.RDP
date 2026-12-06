//! OwnCore.RDP 统一密码学与内存清零原语底座。
//!
//! 职责边界（叶子包，零网络、零磁盘 I/O、零 UI、零数据库依赖）：
//! - [`secret`]：强制 `Zeroizing` 内存清零容器（[`SecretString`]、[`SecretBytes`]、[`VaultMasterKey`]）；
//! - [`tokens`]：CSPRNG 随机字节、base64url 令牌、无偏 6 位验证码、SHA-256 Hex 与 `subtle` 常量时间比对；
//! - [`vault_crypto`]：`VaultMasterKey` 的 Argon2id / PBKDF2-HMAC-SHA256 双封装与 AES-256-GCM 零知识条目加解密；
//! - [`envelope`]：手机到电脑 `P-256 ECDH + HKDF-SHA256 + AES-256-GCM` 端到端信封（支持 RDP 凭据与 VMK 传递）。

pub mod envelope;
pub mod secret;
pub mod tokens;
pub mod vault_crypto;

use thiserror::Error;

pub use envelope::{
    ENVELOPE_DEFAULT_TTL_SECS, ENVELOPE_MAX_TTL_SECS, ENVELOPE_VERSION,
    MAX_ENVELOPE_CIPHERTEXT_BYTES, MAX_RDP_PASSWORD_BYTES, P256_UNCOMPRESSED_PUBLIC_KEY_LEN,
    P256KeyPair, PhoneEnvelope, RdpCredentialEnvelope, RdpEnvelopeContext, VaultKeyHandoffEnvelope,
    VmkHandoffContext, current_unix_timestamp, decrypt_rdp_credential_envelope,
    decrypt_rdp_credential_envelope_now, decrypt_vmk_handoff_envelope,
    decrypt_vmk_handoff_envelope_now, encrypt_rdp_credential_envelope,
    encrypt_rdp_credential_envelope_now, encrypt_vmk_handoff_envelope,
    encrypt_vmk_handoff_envelope_now, parse_p256_uncompressed_public_key_b64, rdp_envelope_aad,
    validate_expiry_window, validate_p256_public_key_b64, vmk_handoff_aad,
};
pub use secret::{SecretBytes, SecretString, VMK_LEN, VaultMasterKey};
pub use tokens::{
    constant_time_eq, constant_time_eq_str, decode_base64url, decode_base64url_fixed,
    decode_base64url_fixed_zeroizing, decode_base64url_secret, encode_base64url, fill_random,
    generate_id_b64url, generate_numeric_code_6, generate_secret_token_b64url,
    generate_token_b64url, random_bytes, random_vec, sha256_bytes, sha256_hex,
};
pub use vault_crypto::{
    ARGON2ID_PRODUCTION_M_COST_KIB, ARGON2ID_PRODUCTION_P_COST, ARGON2ID_PRODUCTION_T_COST,
    Argon2idParams, DualWrappedVmk, EncryptedPayload, KdfParams, MAX_PASSPHRASE_BYTES,
    MAX_VAULT_CIPHERTEXT_BYTES, PBKDF2_DEFAULT_ITERATIONS, PBKDF2_MAX_ITERATIONS,
    PBKDF2_MIN_ITERATIONS, Pbkdf2Params, VAULT_CIPHERTEXT_VERSION, VAULT_MAX_SALT_LEN,
    VAULT_NONCE_LEN, VAULT_SALT_LEN, VAULT_TAG_LEN, VAULT_WRAP_VERSION, WrappedVmk, backup_aad,
    decrypt_aead, decrypt_backup_payload, decrypt_local_vault_item, decrypt_vault_item, derive_kek,
    encrypt_aead, encrypt_backup_payload, encrypt_local_vault_item, encrypt_vault_item,
    local_vault_aad, phone_vault_aad, unwrap_vmk, vault_item_aad, vmk_wrap_aad, wrap_vmk,
    wrap_vmk_dual,
};

/// 密码学模块统一错误类型（绝不携带任何明文、口令或密钥片段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("随机数生成失败")]
    RandomFailure,
    #[error("密钥派生失败")]
    KdfFailure,
    #[error("认证加密或解密校验失败")]
    AeadFailure,
    #[error("无效的密钥或密文格式")]
    InvalidFormat,
    #[error("无效的 P-256 非压缩公钥")]
    InvalidPublicKey,
    #[error("无效的密码学参数")]
    InvalidParameters,
    #[error("端到端信封已过期或有效期超出安全窗口")]
    EnvelopeExpired,
    #[error("端到端信封上下文绑定校验失败")]
    EnvelopeContextMismatch,
    #[error("密文或载荷体积超出安全上限")]
    PayloadTooLarge,
    #[error("信封载荷序列化或反序列化失败")]
    SerializationFailure,
}

/// 密码学模块统一结果别名。
pub type Result<T> = std::result::Result<T, CryptoError>;

#[cfg(test)]
mod tests {
    use super::*;

    fn flip_b64url_byte(b64: &str, index: usize) -> String {
        let mut raw = decode_base64url(b64).expect("valid b64url");
        raw[index] ^= 0x01;
        encode_base64url(&raw)
    }

    #[test]
    fn secret_containers_redact_debug_and_compare_in_constant_time() {
        let s1 = SecretString::new("top-secret-rdp-pass!".to_owned());
        let s2 = s1.duplicate();
        let s3 = SecretString::new("other-password".to_owned());
        assert_eq!(format!("{s1:?}"), "SecretString([REDACTED])");
        assert!(!format!("{s1:?}").contains("top-secret"));
        assert_eq!(s1.expose_secret(), "top-secret-rdp-pass!");
        assert!(s1.ct_eq(&s2));
        assert!(!s1.ct_eq(&s3));

        let b1 = SecretBytes::from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let b2 = b1.duplicate();
        assert_eq!(format!("{b1:?}"), "SecretBytes([REDACTED])");
        assert!(!format!("{b1:?}").contains("222"));
        assert!(b1.ct_eq(&b2));

        let vmk = VaultMasterKey::generate().expect("generate vmk");
        let vmk_copy = vmk.duplicate();
        assert_eq!(format!("{vmk:?}"), "VaultMasterKey([REDACTED])");
        assert!(vmk.ct_eq(&vmk_copy));
        assert_eq!(vmk.expose_bytes().len(), 32);

        // 非法 UTF-8 字节应返回格式错误
        assert_eq!(
            SecretString::from_utf8_bytes(vec![0xFF, 0xFE]),
            Err(CryptoError::InvalidFormat)
        );
        // 错误长度切片无法构造 VMK
        assert_eq!(
            VaultMasterKey::from_slice(&[0u8; 31]),
            Err(CryptoError::InvalidFormat)
        );
    }

    #[test]
    fn tokens_random_b64url_numeric_code_sha256_and_ct_eq() {
        let r1: [u8; 32] = random_bytes().expect("random_bytes");
        let r2: [u8; 32] = random_bytes().expect("random_bytes");
        assert_ne!(r1, r2);

        let token = generate_token_b64url(32).expect("token");
        assert_eq!(token.len(), 43);
        assert!(!token.contains('='));
        assert!(!token.contains('+'));
        assert!(!token.contains('/'));
        assert_eq!(decode_base64url(&token).expect("decode").len(), 32);

        // 带填充符必须被严格拒绝
        assert_eq!(decode_base64url("AQ=="), Err(CryptoError::InvalidFormat));
        assert_eq!(
            generate_token_b64url(0),
            Err(CryptoError::InvalidParameters)
        );

        let secret_tok = generate_secret_token_b64url(24).expect("secret token");
        assert_eq!(secret_tok.len(), 32);
        assert_eq!(format!("{secret_tok:?}"), "SecretString([REDACTED])");

        for _ in 0..100 {
            let code = generate_numeric_code_6().expect("code");
            assert_eq!(code.len(), 6);
            assert!(code.bytes().all(|b| b.is_ascii_digit()));
        }

        // NIST 标准 SHA-256("abc") 测试向量
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert!(constant_time_eq(b"owncore", b"owncore"));
        assert!(!constant_time_eq(b"owncore", b"owncorf"));
        assert!(!constant_time_eq(b"owncore", b"owncor"));
        assert!(constant_time_eq_str("abc", "abc"));
        assert!(!constant_time_eq_str("abc", "abd"));
    }

    #[test]
    fn dual_vmk_wrap_and_unwrap_argon2id_and_pbkdf2() {
        let vmk = VaultMasterKey::generate().expect("vmk");
        let pass = SecretString::new("OwnCore-Master-Passphrase-2026!".to_owned());
        let wrong_pass = SecretString::new("OwnCore-Master-Passphrase-2025!".to_owned());
        let ctx = "user-0194f000-0000-7000-8000-000000000001";

        let dual = wrap_vmk_dual(
            &vmk,
            &pass,
            Argon2idParams::FAST_TEST,
            Pbkdf2Params::new(10_000).expect("pbkdf2"),
            ctx,
        )
        .expect("wrap dual");

        let recovered_argon2 = unwrap_vmk(&dual.argon2id, &pass, ctx).expect("unwrap argon2");
        let recovered_pbkdf2 = unwrap_vmk(&dual.pbkdf2_sha256, &pass, ctx).expect("unwrap pbkdf2");
        assert!(vmk.ct_eq(&recovered_argon2));
        assert!(vmk.ct_eq(&recovered_pbkdf2));

        // 错误口令、错误上下文、篡改参数、篡改密文或 Nonce 全部必须失败
        assert_eq!(
            unwrap_vmk(&dual.argon2id, &wrong_pass, ctx),
            Err(CryptoError::AeadFailure)
        );
        assert_eq!(
            unwrap_vmk(&dual.pbkdf2_sha256, &pass, "other-user"),
            Err(CryptoError::AeadFailure)
        );

        let mut tampered_iter = dual.pbkdf2_sha256.clone();
        tampered_iter.kdf = KdfParams::Pbkdf2Sha256(Pbkdf2Params::new(10_001).expect("iter"));
        assert_eq!(
            unwrap_vmk(&tampered_iter, &pass, ctx),
            Err(CryptoError::AeadFailure)
        );

        let mut tampered_ct = dual.argon2id.clone();
        tampered_ct.ciphertext_b64 = flip_b64url_byte(&tampered_ct.ciphertext_b64, 0);
        assert_eq!(
            unwrap_vmk(&tampered_ct, &pass, ctx),
            Err(CryptoError::AeadFailure)
        );

        let mut tampered_nonce = dual.argon2id.clone();
        tampered_nonce.nonce_b64 = flip_b64url_byte(&tampered_nonce.nonce_b64, 0);
        assert_eq!(
            unwrap_vmk(&tampered_nonce, &pass, ctx),
            Err(CryptoError::AeadFailure)
        );
    }

    #[test]
    fn pbkdf2_600k_production_wrap_roundtrip() {
        let vmk = VaultMasterKey::generate().expect("vmk");
        let pass = SecretString::new("WebCrypto-600k-Test-Passphrase!".to_owned());
        let wrapped =
            wrap_vmk(&vmk, &pass, KdfParams::pbkdf2_production(), "user-prod").expect("wrap 600k");
        assert_eq!(
            wrapped.kdf,
            KdfParams::Pbkdf2Sha256(Pbkdf2Params {
                iterations: 600_000
            })
        );
        let recovered = unwrap_vmk(&wrapped, &pass, "user-prod").expect("unwrap 600k");
        assert!(vmk.ct_eq(&recovered));
    }

    #[test]
    fn vault_local_and_backup_aead_bind_aad_strictly() {
        let vmk = VaultMasterKey::generate().expect("vmk");
        let plaintext = br#"{"host":"10.0.0.12","port":3389,"user":"Administrator"}"#;

        let encrypted =
            encrypt_vault_item(&vmk, "u-100", "rec-200", 7, plaintext).expect("encrypt item");
        let decrypted =
            decrypt_vault_item(&vmk, "u-100", "rec-200", 7, &encrypted).expect("decrypt item");
        assert_eq!(decrypted.expose_secret(), plaintext);

        // AAD 任一字段变化均须拒收
        assert_eq!(
            decrypt_vault_item(&vmk, "u-101", "rec-200", 7, &encrypted),
            Err(CryptoError::AeadFailure)
        );
        assert_eq!(
            decrypt_vault_item(&vmk, "u-100", "rec-201", 7, &encrypted),
            Err(CryptoError::AeadFailure)
        );
        assert_eq!(
            decrypt_vault_item(&vmk, "u-100", "rec-200", 8, &encrypted),
            Err(CryptoError::AeadFailure)
        );

        // 密文与 Nonce 篡改拒收
        let mut bad_ct = encrypted.clone();
        bad_ct.ciphertext_b64 = flip_b64url_byte(&bad_ct.ciphertext_b64, 5);
        assert_eq!(
            decrypt_vault_item(&vmk, "u-100", "rec-200", 7, &bad_ct),
            Err(CryptoError::AeadFailure)
        );

        let mut bad_nonce = encrypted.clone();
        bad_nonce.nonce_b64 = flip_b64url_byte(&bad_nonce.nonce_b64, 3);
        assert_eq!(
            decrypt_vault_item(&vmk, "u-100", "rec-200", 7, &bad_nonce),
            Err(CryptoError::AeadFailure)
        );

        // 本地离线库与备份包 AAD 互不串用
        let local_ct = encrypt_local_vault_item(&vmk, "vault-pc", "rec-200", 1, plaintext)
            .expect("encrypt local");
        assert_eq!(
            decrypt_local_vault_item(&vmk, "vault-pc", "rec-200", 1, &local_ct)
                .expect("decrypt local")
                .expose_secret(),
            plaintext
        );
        assert_eq!(
            decrypt_vault_item(&vmk, "vault-pc", "rec-200", 1, &local_ct),
            Err(CryptoError::AeadFailure)
        );

        let backup_ct =
            encrypt_backup_payload(&vmk, "bk-20261206", 1, plaintext).expect("encrypt backup");
        assert_eq!(
            decrypt_backup_payload(&vmk, "bk-20261206", 1, &backup_ct)
                .expect("decrypt backup")
                .expose_secret(),
            plaintext
        );
        assert_eq!(
            decrypt_backup_payload(&vmk, "bk-20261206", 2, &backup_ct),
            Err(CryptoError::AeadFailure)
        );

        // AAD 含冒号必须拒绝以防规范化碰撞
        assert_eq!(
            vault_item_aad("a:b", "c", 1),
            Err(CryptoError::InvalidParameters)
        );
    }

    #[test]
    fn rdp_credential_envelope_roundtrip_and_attack_rejections() {
        let desktop_kp = P256KeyPair::generate().expect("desktop keypair");
        let other_kp = P256KeyPair::generate().expect("other keypair");
        assert!(!format!("{desktop_kp:?}").contains("scalar"));
        assert!(format!("{desktop_kp:?}").contains("[REDACTED]"));

        let now = 1_765_000_000i64;
        let payload = RdpCredentialEnvelope {
            pairing_id: "pair_abc123".to_owned(),
            ticket_id: "tkt_xyz789".to_owned(),
            credential_id: "host-001".to_owned(),
            host: "2001:db8::42".to_owned(), // 同时验证 IPv6 含冒号主机
            port: 3389,
            username: "Administrator".to_owned(),
            domain: Some("CORP".to_owned()),
            password: SecretString::new("S3cur3#RdpPass!".to_owned()),
            expires_at: now + 60,
        };
        assert!(format!("{payload:?}").contains("[REDACTED]"));
        assert!(!format!("{payload:?}").contains("S3cur3#RdpPass!"));

        let env = encrypt_rdp_credential_envelope(&desktop_kp.public_key_b64url(), &payload, now)
            .expect("encrypt rdp envelope");

        let ctx = RdpEnvelopeContext {
            pairing_id: "pair_abc123",
            ticket_id: "tkt_xyz789",
            credential_id: "host-001",
            host: "2001:db8::42",
            port: 3389,
            username: "Administrator",
            domain: Some("CORP"),
        };

        let opened = decrypt_rdp_credential_envelope(&desktop_kp, &env, &ctx, now)
            .expect("decrypt rdp envelope");
        assert_eq!(opened.password.expose_secret(), "S3cur3#RdpPass!");
        assert_eq!(opened.host, "2001:db8::42");
        assert_eq!(opened.port, 3389);

        // 错误私钥必须失败
        assert_eq!(
            decrypt_rdp_credential_envelope(&other_kp, &env, &ctx, now).unwrap_err(),
            CryptoError::AeadFailure
        );

        // 篡改主机或端口（AAD 绑定）必须失败
        let mut wrong_host_ctx = ctx.clone();
        wrong_host_ctx.host = "2001:db8::99";
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &wrong_host_ctx, now).unwrap_err(),
            CryptoError::AeadFailure
        );

        let mut wrong_port_ctx = ctx.clone();
        wrong_port_ctx.port = 3390;
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &wrong_port_ctx, now).unwrap_err(),
            CryptoError::AeadFailure
        );

        // 篡改用户名（载荷绑定）必须返回上下文不匹配
        let mut wrong_user_ctx = ctx.clone();
        wrong_user_ctx.username = "Guest";
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &wrong_user_ctx, now).unwrap_err(),
            CryptoError::EnvelopeContextMismatch
        );

        // 篡改密文必须失败
        let mut bad_ct = env.clone();
        bad_ct.ciphertext = flip_b64url_byte(&bad_ct.ciphertext, 4);
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &bad_ct, &ctx, now).unwrap_err(),
            CryptoError::AeadFailure
        );

        // 边界窗口校验：expires_at == now 过期拒绝；expires_at == now + 90 允许；expires_at == now + 91 超窗拒绝
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &ctx, now + 60).unwrap_err(),
            CryptoError::EnvelopeExpired
        );
        assert!(decrypt_rdp_credential_envelope(&desktop_kp, &env, &ctx, now - 30).is_ok());
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &ctx, now - 31).unwrap_err(),
            CryptoError::EnvelopeExpired
        );

        // 构造时超窗也必须拒绝
        let mut over_window = RdpCredentialEnvelope {
            pairing_id: payload.pairing_id.clone(),
            ticket_id: payload.ticket_id.clone(),
            credential_id: payload.credential_id.clone(),
            host: payload.host.clone(),
            port: payload.port,
            username: payload.username.clone(),
            domain: payload.domain.clone(),
            password: payload.password.duplicate(),
            expires_at: now + 91,
        };
        assert_eq!(
            encrypt_rdp_credential_envelope(&desktop_kp.public_key_b64url(), &over_window, now),
            Err(CryptoError::EnvelopeExpired)
        );
        over_window.expires_at = now;
        assert_eq!(
            encrypt_rdp_credential_envelope(&desktop_kp.public_key_b64url(), &over_window, now),
            Err(CryptoError::EnvelopeExpired)
        );
    }

    #[test]
    fn vmk_handoff_envelope_roundtrip_and_cross_type_isolation() {
        let desktop_kp = P256KeyPair::generate().expect("desktop kp");
        let vmk = VaultMasterKey::generate().expect("vmk");
        let now = 1_765_000_000i64;

        let handoff = VaultKeyHandoffEnvelope {
            pairing_id: "pair_vmk_01".to_owned(),
            ticket_id: "tkt_vmk_01".to_owned(),
            user_id: "usr_01".to_owned(),
            vmk: vmk.duplicate(),
            expires_at: now + 90,
        };
        assert!(format!("{handoff:?}").contains("[REDACTED]"));

        let env = encrypt_vmk_handoff_envelope(&desktop_kp.public_key_b64url(), &handoff, now)
            .expect("encrypt vmk handoff");

        let ctx = VmkHandoffContext {
            pairing_id: "pair_vmk_01",
            ticket_id: "tkt_vmk_01",
            user_id: "usr_01",
        };
        let opened = decrypt_vmk_handoff_envelope(&desktop_kp, &env, &ctx, now)
            .expect("decrypt vmk handoff");
        assert!(opened.vmk.ct_eq(&vmk));

        // 跨用户上下文必须拒收
        let wrong_user = VmkHandoffContext {
            pairing_id: "pair_vmk_01",
            ticket_id: "tkt_vmk_01",
            user_id: "usr_02",
        };
        assert_eq!(
            decrypt_vmk_handoff_envelope(&desktop_kp, &env, &wrong_user, now).unwrap_err(),
            CryptoError::EnvelopeContextMismatch
        );

        // 跨类型重放（将 VMK 信封伪装成 RDP 凭据信封）必须因 AAD 前缀不同而失败
        let rdp_ctx = RdpEnvelopeContext {
            pairing_id: "pair_vmk_01",
            ticket_id: "tkt_vmk_01",
            credential_id: "usr_01",
            host: "127.0.0.1",
            port: 3389,
            username: "admin",
            domain: None,
        };
        assert_eq!(
            decrypt_rdp_credential_envelope(&desktop_kp, &env, &rdp_ctx, now).unwrap_err(),
            CryptoError::AeadFailure
        );
    }

    #[test]
    fn invalid_p256_public_keys_are_strictly_rejected() {
        // 33 字节压缩公钥前缀（即使合法压缩点也必须拒绝，协议锁定 65 字节非压缩 SEC1）
        let kp = P256KeyPair::generate().expect("kp");
        let uncompressed = kp.public_key_sec1_uncompressed();
        let mut compressed = [0u8; 33];
        compressed[0] = if uncompressed[64] & 1 == 1 {
            0x03
        } else {
            0x02
        };
        compressed[1..33].copy_from_slice(&uncompressed[1..33]);
        assert_eq!(
            validate_p256_public_key_b64(&encode_base64url(&compressed)),
            Err(CryptoError::InvalidPublicKey)
        );

        // 全零 65 字节与首字节为 0x04 但不在曲线上的伪造点
        assert_eq!(
            validate_p256_public_key_b64(&encode_base64url(&[0u8; 65])),
            Err(CryptoError::InvalidPublicKey)
        );
        let mut off_curve = [0u8; 65];
        off_curve[0] = 0x04;
        off_curve[64] = 0x01; // (0, 1) 不满足 y^2 = x^3 - 3x + b (mod p)
        assert_eq!(
            validate_p256_public_key_b64(&encode_base64url(&off_curve)),
            Err(CryptoError::InvalidPublicKey)
        );

        // 非法 base64url 与空字符串
        assert_eq!(
            validate_p256_public_key_b64(""),
            Err(CryptoError::InvalidPublicKey)
        );
        assert_eq!(
            validate_p256_public_key_b64("not+valid/base64="),
            Err(CryptoError::InvalidPublicKey)
        );

        // 合法公钥应通过校验
        assert!(validate_p256_public_key_b64(&kp.public_key_b64url()).is_ok());

        // 全零私钥标量必须拒绝
        assert_eq!(
            P256KeyPair::from_secret_bytes(&[0u8; 32]).unwrap_err(),
            CryptoError::InvalidFormat
        );
    }

    #[test]
    fn boundary_and_malformed_inputs_return_explicit_errors() {
        let vmk = VaultMasterKey::generate().expect("vmk");

        // KDF 与口令边界校验
        assert!(Argon2idParams::PRODUCTION.validate().is_ok());
        assert_eq!(
            Argon2idParams::new(0, 1, 1),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            Argon2idParams::new(1024, 0, 1),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            Argon2idParams::new(1024, 1, 0),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(Pbkdf2Params::new(999), Err(CryptoError::InvalidParameters));
        assert_eq!(
            Pbkdf2Params::new(10_000_001),
            Err(CryptoError::InvalidParameters)
        );

        let empty_pass = SecretString::new(String::new());
        assert_eq!(
            wrap_vmk(
                &vmk,
                &empty_pass,
                KdfParams::Argon2id(Argon2idParams::FAST_TEST),
                "ctx"
            ),
            Err(CryptoError::InvalidParameters)
        );

        // 空明文 AEAD 往返与非法格式拒收
        let aad = phone_vault_aad("usr-1", "rec-1").expect("phone aad");
        assert_eq!(aad, "owncore-phone-vault-v1:usr-1:rec-1");
        let empty_ct = encrypt_aead(&vmk, b"", aad.as_bytes()).expect("encrypt empty");
        let empty_pt = decrypt_aead(&vmk, &empty_ct, aad.as_bytes()).expect("decrypt empty");
        assert!(empty_pt.is_empty());

        let mut bad_ver = empty_ct.clone();
        bad_ver.version = 2;
        assert_eq!(
            decrypt_aead(&vmk, &bad_ver, aad.as_bytes()),
            Err(CryptoError::InvalidFormat)
        );

        let short_ct = EncryptedPayload {
            version: 1,
            nonce_b64: empty_ct.nonce_b64.clone(),
            ciphertext_b64: encode_base64url(&[0u8; 15]),
        };
        assert_eq!(
            decrypt_aead(&vmk, &short_ct, aad.as_bytes()),
            Err(CryptoError::InvalidFormat)
        );

        // 信封参数与边界校验：空密码、含空字节密码、超长密码、端口 0、空域归一化、超大密文
        let kp = P256KeyPair::generate().expect("kp");
        let now = 1_765_000_000i64;
        let base_rdp =
            |password: String, port: u16, domain: Option<String>| RdpCredentialEnvelope {
                pairing_id: "p1".to_owned(),
                ticket_id: "t1".to_owned(),
                credential_id: "c1".to_owned(),
                host: "10.0.0.1".to_owned(),
                port,
                username: "admin".to_owned(),
                domain,
                password: SecretString::new(password),
                expires_at: now + 30,
            };

        assert_eq!(
            encrypt_rdp_credential_envelope(
                &kp.public_key_b64url(),
                &base_rdp(String::new(), 3389, None),
                now
            ),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            encrypt_rdp_credential_envelope(
                &kp.public_key_b64url(),
                &base_rdp("abc\0def".to_owned(), 3389, None),
                now
            ),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            encrypt_rdp_credential_envelope(
                &kp.public_key_b64url(),
                &base_rdp("x".repeat(2049), 3389, None),
                now
            ),
            Err(CryptoError::InvalidParameters)
        );
        assert_eq!(
            encrypt_rdp_credential_envelope(
                &kp.public_key_b64url(),
                &base_rdp("valid".to_owned(), 0, None),
                now
            ),
            Err(CryptoError::InvalidParameters)
        );

        // domain 为 None 与 Some("") 互通，非空域严格校验
        let env_none_domain = encrypt_rdp_credential_envelope(
            &kp.public_key_b64url(),
            &base_rdp("valid-pass".to_owned(), 3389, None),
            now,
        )
        .expect("encrypt none domain");
        let ctx_empty_domain = RdpEnvelopeContext {
            pairing_id: "p1",
            ticket_id: "t1",
            credential_id: "c1",
            host: "10.0.0.1",
            port: 3389,
            username: "admin",
            domain: Some(""),
        };
        assert!(
            decrypt_rdp_credential_envelope(&kp, &env_none_domain, &ctx_empty_domain, now).is_ok()
        );

        // 超出 24 KiB 上限的信封密文必须拒收
        let oversized = PhoneEnvelope {
            version: 1,
            public_key: kp.public_key_b64url(),
            iv: encode_base64url(&[0u8; 12]),
            ciphertext: encode_base64url(&vec![0u8; MAX_ENVELOPE_CIPHERTEXT_BYTES + 1]),
        };
        assert_eq!(
            decrypt_rdp_credential_envelope(&kp, &oversized, &ctx_empty_domain, now).unwrap_err(),
            CryptoError::PayloadTooLarge
        );

        // 加密阶段超出预分配清零缓冲上限的超大载荷必须直接返回 PayloadTooLarge（不发生重分配）
        let mut oversized_rdp = base_rdp("valid-pass".to_owned(), 3389, None);
        oversized_rdp.username = "u".repeat(MAX_ENVELOPE_CIPHERTEXT_BYTES);
        assert_eq!(
            encrypt_rdp_credential_envelope(&kp.public_key_b64url(), &oversized_rdp, now),
            Err(CryptoError::PayloadTooLarge)
        );
    }
}
