//! Rust 与 Node.js WebCrypto 双向互操作测试辅助驱动。
//!
//! 仅供 `scripts/test-webcrypto-interop.mjs` 调用，从标准输入读取单个 JSON 请求并向标准输出返回 JSON 响应。

use std::io::{self, Read};

use owncore_crypto::{
    EncryptedPayload, KdfParams, P256KeyPair, Pbkdf2Params, PhoneEnvelope, RdpCredentialEnvelope,
    RdpEnvelopeContext, SecretString, VaultKeyHandoffEnvelope, VaultMasterKey, VmkHandoffContext,
    WrappedVmk, decode_base64url, decode_base64url_fixed, decrypt_rdp_credential_envelope,
    decrypt_vault_item, decrypt_vmk_handoff_envelope, encode_base64url,
    encrypt_rdp_credential_envelope, encrypt_vault_item, encrypt_vmk_handoff_envelope, fill_random,
    unwrap_vmk, wrap_vmk,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum InteropRequest {
    WrapVmkPbkdf2 {
        vmk_b64: String,
        passphrase: String,
        iterations: u32,
        context: String,
    },
    UnwrapVmk {
        wrapped: WrappedVmk,
        passphrase: String,
        context: String,
    },
    EncryptVaultItem {
        vmk_b64: String,
        user_id: String,
        record_id: String,
        version: u64,
        plaintext_b64: String,
    },
    DecryptVaultItem {
        vmk_b64: String,
        user_id: String,
        record_id: String,
        version: u64,
        payload: EncryptedPayload,
    },
    GenerateP256,
    EncryptRdpEnvelope {
        recipient_public_key_b64: String,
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
        now_unix: i64,
    },
    DecryptRdpEnvelope {
        recipient_secret_b64: String,
        envelope: PhoneEnvelope,
        pairing_id: String,
        ticket_id: String,
        credential_id: String,
        host: String,
        port: u16,
        username: String,
        #[serde(default)]
        domain: Option<String>,
        now_unix: i64,
    },
    EncryptVmkEnvelope {
        recipient_public_key_b64: String,
        pairing_id: String,
        ticket_id: String,
        user_id: String,
        vmk_b64: String,
        expires_at: i64,
        now_unix: i64,
    },
    DecryptVmkEnvelope {
        recipient_secret_b64: String,
        envelope: PhoneEnvelope,
        pairing_id: String,
        ticket_id: String,
        user_id: String,
        now_unix: i64,
    },
}

#[derive(Serialize)]
struct InteropResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn handle(req: InteropRequest) -> owncore_crypto::Result<Value> {
    match req {
        InteropRequest::WrapVmkPbkdf2 {
            vmk_b64,
            passphrase,
            iterations,
            context,
        } => {
            let vmk = VaultMasterKey::from_zeroizing(Zeroizing::new(decode_base64url_fixed::<32>(
                &vmk_b64,
            )?));
            let pass = SecretString::new(passphrase);
            let kdf = KdfParams::Pbkdf2Sha256(Pbkdf2Params::new(iterations)?);
            let wrapped = wrap_vmk(&vmk, &pass, kdf, &context)?;
            Ok(json!(wrapped))
        }
        InteropRequest::UnwrapVmk {
            wrapped,
            passphrase,
            context,
        } => {
            let pass = SecretString::new(passphrase);
            let vmk = unwrap_vmk(&wrapped, &pass, &context)?;
            Ok(json!({ "vmk_b64": encode_base64url(vmk.expose_secret()) }))
        }
        InteropRequest::EncryptVaultItem {
            vmk_b64,
            user_id,
            record_id,
            version,
            plaintext_b64,
        } => {
            let vmk = VaultMasterKey::from_zeroizing(Zeroizing::new(decode_base64url_fixed::<32>(
                &vmk_b64,
            )?));
            let plaintext = Zeroizing::new(decode_base64url(&plaintext_b64)?);
            let payload = encrypt_vault_item(&vmk, &user_id, &record_id, version, &plaintext)?;
            Ok(json!(payload))
        }
        InteropRequest::DecryptVaultItem {
            vmk_b64,
            user_id,
            record_id,
            version,
            payload,
        } => {
            let vmk = VaultMasterKey::from_zeroizing(Zeroizing::new(decode_base64url_fixed::<32>(
                &vmk_b64,
            )?));
            let plaintext = decrypt_vault_item(&vmk, &user_id, &record_id, version, &payload)?;
            Ok(json!({ "plaintext_b64": encode_base64url(plaintext.expose_secret()) }))
        }
        InteropRequest::GenerateP256 => {
            for _ in 0..32 {
                let mut raw = Zeroizing::new([0u8; 32]);
                fill_random(raw.as_mut_slice())?;
                if let Ok(kp) = P256KeyPair::from_secret_bytes(&raw) {
                    return Ok(json!({
                        "secret_b64": encode_base64url(raw.as_slice()),
                        "public_key_b64": kp.public_key_b64url(),
                    }));
                }
            }
            Err(owncore_crypto::CryptoError::RandomFailure)
        }
        InteropRequest::EncryptRdpEnvelope {
            recipient_public_key_b64,
            pairing_id,
            ticket_id,
            credential_id,
            host,
            port,
            username,
            domain,
            password,
            expires_at,
            now_unix,
        } => {
            let payload = RdpCredentialEnvelope {
                pairing_id,
                ticket_id,
                credential_id,
                host,
                port,
                username,
                domain,
                password: SecretString::new(password),
                expires_at,
            };
            let env =
                encrypt_rdp_credential_envelope(&recipient_public_key_b64, &payload, now_unix)?;
            Ok(json!(env))
        }
        InteropRequest::DecryptRdpEnvelope {
            recipient_secret_b64,
            envelope,
            pairing_id,
            ticket_id,
            credential_id,
            host,
            port,
            username,
            domain,
            now_unix,
        } => {
            let raw_secret = Zeroizing::new(decode_base64url_fixed::<32>(&recipient_secret_b64)?);
            let kp = P256KeyPair::from_secret_bytes(&raw_secret)?;
            let ctx = RdpEnvelopeContext {
                pairing_id: &pairing_id,
                ticket_id: &ticket_id,
                credential_id: &credential_id,
                host: &host,
                port,
                username: &username,
                domain: domain.as_deref(),
            };
            let opened = decrypt_rdp_credential_envelope(&kp, &envelope, &ctx, now_unix)?;
            Ok(json!({
                "pairing_id": opened.pairing_id,
                "ticket_id": opened.ticket_id,
                "credential_id": opened.credential_id,
                "host": opened.host,
                "port": opened.port,
                "username": opened.username,
                "domain": opened.domain,
                "password": opened.password.expose_secret(),
                "expires_at": opened.expires_at,
            }))
        }
        InteropRequest::EncryptVmkEnvelope {
            recipient_public_key_b64,
            pairing_id,
            ticket_id,
            user_id,
            vmk_b64,
            expires_at,
            now_unix,
        } => {
            let vmk = VaultMasterKey::from_zeroizing(Zeroizing::new(decode_base64url_fixed::<32>(
                &vmk_b64,
            )?));
            let payload = VaultKeyHandoffEnvelope {
                pairing_id,
                ticket_id,
                user_id,
                vmk,
                expires_at,
            };
            let env = encrypt_vmk_handoff_envelope(&recipient_public_key_b64, &payload, now_unix)?;
            Ok(json!(env))
        }
        InteropRequest::DecryptVmkEnvelope {
            recipient_secret_b64,
            envelope,
            pairing_id,
            ticket_id,
            user_id,
            now_unix,
        } => {
            let raw_secret = Zeroizing::new(decode_base64url_fixed::<32>(&recipient_secret_b64)?);
            let kp = P256KeyPair::from_secret_bytes(&raw_secret)?;
            let ctx = VmkHandoffContext {
                pairing_id: &pairing_id,
                ticket_id: &ticket_id,
                user_id: &user_id,
            };
            let opened = decrypt_vmk_handoff_envelope(&kp, &envelope, &ctx, now_unix)?;
            Ok(json!({
                "pairing_id": opened.pairing_id,
                "ticket_id": opened.ticket_id,
                "user_id": opened.user_id,
                "vmk_b64": encode_base64url(opened.vmk.expose_secret()),
                "expires_at": opened.expires_at,
            }))
        }
    }
}

fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        let resp = InteropResponse {
            ok: false,
            data: None,
            error: Some(format!("stdin error: {err}")),
        };
        println!("{}", serde_json::to_string(&resp).expect("serialize"));
        std::process::exit(1);
    }

    let req: InteropRequest = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(err) => {
            let resp = InteropResponse {
                ok: false,
                data: None,
                error: Some(format!("invalid request: {err}")),
            };
            println!("{}", serde_json::to_string(&resp).expect("serialize"));
            std::process::exit(1);
        }
    };

    let resp = match handle(req) {
        Ok(data) => InteropResponse {
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(err) => InteropResponse {
            ok: false,
            data: None,
            error: Some(format!("{err:?}")),
        },
    };
    println!("{}", serde_json::to_string(&resp).expect("serialize"));
}
