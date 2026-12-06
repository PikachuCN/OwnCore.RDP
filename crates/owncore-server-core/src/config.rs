//! 服务端运行配置、环境变量解析、静态加密封装与共享应用上下文（`AppState`）。

use std::fmt;
use std::sync::Arc;

use owncore_crypto::{
    EncryptedPayload, SecretBytes, SecretString, VaultMasterKey, decrypt_aead, encrypt_aead,
    generate_token_b64url, sha256_bytes,
};
use owncore_storage::{LibSqlStorage, StorageBackend};
use thiserror::Error;
use url::Url;
use webauthn_rs::prelude::{Webauthn, WebauthnBuilder};

/// 服务端启动、配置或底层存储错误类型（绝不输出敏感密钥原文）。
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("服务端配置无效: {0}")]
    Config(String),
    #[error("WebAuthn 引擎初始化失败: {0}")]
    WebAuthn(String),
    #[error("存储初始化失败: {0}")]
    Storage(#[from] owncore_storage::StorageError),
}

/// 无状态服务端运行配置。
pub struct ServerConfig {
    /// 站点规范外部来源（精确到协议与域名，末尾不带斜杠）。
    pub origin: String,
    /// WebAuthn Relying Party ID（与站点主机名一致）。
    pub rp_id: String,
    /// WebAuthn 与 TOTP 展示名称。
    pub rp_name: String,
    /// 服务端会话签名与静态敏感数据加密主密钥（至少 32 字节，Drop 时自动清零）。
    session_secret: SecretBytes,
    /// 一次性初始化管理员安装码（Drop 时自动清零）。
    install_code: SecretString,
    /// 是否由服务端在未配置环境变量时临时生成的安装码。
    pub install_code_generated: bool,
    /// Cookie 是否启用 `Secure` 属性与 `__Host-OwnCore` 前缀（HTTPS 生产强制开启）。
    pub cookie_secure: bool,
    /// 是否信任反向代理传递的 `X-Forwarded-For` / `X-Forwarded-Proto` 请求头。
    pub trust_proxy: bool,
    /// 审计日志保留天数（默认 90 天）。
    pub audit_retention_days: u32,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("origin", &self.origin)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("session_secret", &"[REDACTED]")
            .field("install_code", &"[REDACTED]")
            .field("install_code_generated", &self.install_code_generated)
            .field("cookie_secure", &self.cookie_secure)
            .field("trust_proxy", &self.trust_proxy)
            .field("audit_retention_days", &self.audit_retention_days)
            .finish()
    }
}

impl ServerConfig {
    /// 从环境变量加载服务端运行配置。
    pub fn from_env() -> Result<Self, ServerError> {
        let raw_origin = std::env::var("OWNCORE_ORIGIN")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());

        let parsed_origin = Url::parse(&raw_origin)
            .map_err(|_| ServerError::Config("OWNCORE_ORIGIN 不是有效的 URL".into()))?;
        let is_https = parsed_origin.scheme().eq_ignore_ascii_case("https");
        if !(is_https || parsed_origin.scheme().eq_ignore_ascii_case("http")) {
            return Err(ServerError::Config(
                "OWNCORE_ORIGIN 必须使用 http 或 https 协议".into(),
            ));
        }
        let origin = normalize_origin(&parsed_origin)?;

        let default_rp_id = parsed_origin.domain().unwrap_or("localhost").to_string();
        let rp_id = std::env::var("OWNCORE_RP_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_rp_id);

        let rp_name = std::env::var("OWNCORE_RP_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "OwnCore.RDP".to_string());

        let session_secret = match std::env::var("OWNCORE_SESSION_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                if raw.len() < 32 {
                    return Err(ServerError::Config(
                        "OWNCORE_SESSION_SECRET 长度至少需要 32 字节".into(),
                    ));
                }
                SecretBytes::new(raw.into_bytes())
            }
            None => {
                if is_https || std::env::var("VERCEL").is_ok() {
                    return Err(ServerError::Config(
                        "生产 HTTPS / Vercel 环境必须配置 OWNCORE_SESSION_SECRET（至少 32 字节）"
                            .into(),
                    ));
                }
                let generated = generate_token_b64url(32)
                    .map_err(|_| ServerError::Config("生成临时开发会话密钥失败".into()))?;
                tracing::warn!("未配置 OWNCORE_SESSION_SECRET，本地开发模式已生成临时内存密钥");
                SecretBytes::new(generated.into_bytes())
            }
        };

        let env_install_code = std::env::var("OWNCORE_INSTALL_CODE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("OWNCORE_INSTALL_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        let (install_code, install_code_generated) = match env_install_code {
            Some(code) => (SecretString::new(code), false),
            None => {
                let generated = generate_token_b64url(24)
                    .map_err(|_| ServerError::Config("生成一次性安装码失败".into()))?;
                (SecretString::new(generated), true)
            }
        };

        let cookie_secure = if is_https {
            true
        } else {
            parse_bool_env("OWNCORE_COOKIE_SECURE", false)
        };

        let trust_proxy = parse_bool_env("OWNCORE_TRUST_PROXY", std::env::var("VERCEL").is_ok());
        let audit_retention_days = std::env::var("OWNCORE_AUDIT_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&d| d >= 1)
            .unwrap_or(90);

        Ok(Self {
            origin,
            rp_id,
            rp_name,
            session_secret,
            install_code,
            install_code_generated,
            cookie_secure,
            trust_proxy,
            audit_retention_days,
        })
    }

    /// 构造用于测试或嵌入式启动的显式配置。
    pub fn new(
        origin: impl Into<String>,
        rp_id: impl Into<String>,
        rp_name: impl Into<String>,
        session_secret: impl Into<Vec<u8>>,
        install_code: impl Into<String>,
        cookie_secure: bool,
    ) -> Result<Self, ServerError> {
        let origin_raw = origin.into();
        let parsed = Url::parse(origin_raw.trim())
            .map_err(|_| ServerError::Config("origin 不是有效的 URL".into()))?;
        let origin = normalize_origin(&parsed)?;
        let is_https = parsed.scheme().eq_ignore_ascii_case("https");
        let secret_bytes = session_secret.into();
        if secret_bytes.len() < 32 {
            return Err(ServerError::Config(
                "session_secret 至少需要 32 字节".into(),
            ));
        }
        Ok(Self {
            origin,
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            session_secret: SecretBytes::new(secret_bytes),
            install_code: SecretString::new(install_code.into()),
            install_code_generated: false,
            cookie_secure: is_https || cookie_secure,
            trust_proxy: false,
            audit_retention_days: 90,
        })
    }

    /// 配置是否信任受控反向代理头（`X-Vercel-Forwarded-For` / `X-Real-IP` / `X-Forwarded-For`）。
    pub fn with_trust_proxy(mut self, trust_proxy: bool) -> Self {
        self.trust_proxy = trust_proxy;
        self
    }

    /// 是否为 HTTPS 站点。
    pub fn is_https(&self) -> bool {
        self.origin.starts_with("https://")
    }

    /// 获取 Cookie 名称：生产强制 `__Host-OwnCore`，本地纯 HTTP 开发降级为 `OwnCore-Session`。
    pub fn session_cookie_name(&self) -> &'static str {
        if self.cookie_secure {
            "__Host-OwnCore"
        } else {
            "OwnCore-Session"
        }
    }

    /// 借用一次性安装码（仅用于常量时间校验或首次初始化 CLI 展示）。
    pub fn install_code(&self) -> &SecretString {
        &self.install_code
    }

    /// 从 `session_secret` 派生服务端静态加密密钥（AES-256-GCM 封装 TOTP 密钥与临时交接令牌）。
    pub(crate) fn sealing_key(&self) -> Result<VaultMasterKey, ServerError> {
        let mut raw = Vec::with_capacity(self.session_secret.len() + 24);
        raw.extend_from_slice(b"owncore-server-seal-v1:");
        raw.extend_from_slice(self.session_secret.expose_secret());
        let material = SecretBytes::new(raw);
        let digest = sha256_bytes(material.expose_secret());
        VaultMasterKey::from_slice(&digest)
            .map_err(|_| ServerError::Config("派生服务端静态加密密钥失败".into()))
    }

    /// 构造与当前来源匹配的 `Webauthn` 校验引擎。
    pub fn build_webauthn(&self) -> Result<Webauthn, ServerError> {
        let parsed = Url::parse(&self.origin)
            .map_err(|_| ServerError::Config("origin URL 解析失败".into()))?;
        let (effective_rp_id, effective_origin) = if parsed.domain().is_some() {
            (self.rp_id.as_str(), parsed)
        } else {
            // 本地开发使用 http://127.0.0.1:<port> 时，WebAuthn 规范要求有效域名，回退到 localhost
            let mut fallback = parsed.clone();
            fallback.set_host(Some("localhost")).map_err(|_| {
                ServerError::WebAuthn("无法构造本地 localhost WebAuthn 来源".into())
            })?;
            ("localhost", fallback)
        };

        let builder = WebauthnBuilder::new(effective_rp_id, &effective_origin)
            .map_err(|e| ServerError::WebAuthn(format!("WebAuthn RP 参数配置错误: {e}")))?
            .rp_name(&self.rp_name)
            .timeout(std::time::Duration::from_secs(120));
        builder
            .build()
            .map_err(|e| ServerError::WebAuthn(format!("构建 WebAuthn 实例失败: {e}")))
    }
}

fn normalize_origin(url: &Url) -> Result<String, ServerError> {
    let host = url
        .host_str()
        .ok_or_else(|| ServerError::Config("origin 缺少主机名".into()))?;
    let scheme = url.scheme().to_ascii_lowercase();
    let origin = match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    Ok(origin)
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        Err(_) => default,
    }
}

/// 跨路由共享的无状态应用上下文。
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn StorageBackend>,
    pub config: Arc<ServerConfig>,
    pub webauthn: Arc<Webauthn>,
    sealing_key: Arc<VaultMasterKey>,
}

impl AppState {
    /// 从环境变量连接数据库、执行幂等迁移并初始化完整应用上下文。
    pub async fn from_env() -> Result<Self, ServerError> {
        let config = ServerConfig::from_env()?;
        let storage = LibSqlStorage::connect_from_env().await?;
        storage.run_migrations().await?;
        Self::new(Arc::new(storage), config)
    }

    /// 使用指定存储后端与配置构造应用上下文（适用于集成测试与 CLI 定制启动）。
    pub fn new(
        storage: Arc<dyn StorageBackend>,
        config: ServerConfig,
    ) -> Result<Self, ServerError> {
        let webauthn = config.build_webauthn()?;
        let sealing_key = config.sealing_key()?;
        Ok(Self {
            storage,
            config: Arc::new(config),
            webauthn: Arc::new(webauthn),
            sealing_key: Arc::new(sealing_key),
        })
    }

    /// 静态加密敏感字节（AES-256-GCM + AAD 绑定），返回可安全落库的 JSON 密文。
    pub(crate) fn seal_bytes(&self, aad: &str, plaintext: &[u8]) -> Result<String, ServerError> {
        let payload = encrypt_aead(&self.sealing_key, plaintext, aad.as_bytes())
            .map_err(|_| ServerError::Config("静态敏感数据加密失败".into()))?;
        serde_json::to_string(&payload)
            .map_err(|_| ServerError::Config("静态密文序列化失败".into()))
    }

    /// 静态解密敏感字节（返回自动清零的 `SecretBytes`）。
    pub(crate) fn unseal_bytes(
        &self,
        aad: &str,
        encoded: &str,
    ) -> Result<SecretBytes, ServerError> {
        let payload: EncryptedPayload = serde_json::from_str(encoded)
            .map_err(|_| ServerError::Config("静态密文反序列化失败".into()))?;
        decrypt_aead(&self.sealing_key, &payload, aad.as_bytes())
            .map_err(|_| ServerError::Config("静态密文校验或解密失败".into()))
    }

    /// 返回审计日志保留秒数。
    pub fn audit_retention_secs(&self) -> i64 {
        i64::from(self.config.audit_retention_days) * 86_400
    }
}
