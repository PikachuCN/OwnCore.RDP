//! 统一代理池、三级继承绑定与控制面代理配置协议模型。

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::sensitive::SensitiveString;

/// 代理默认拨号超时时间（毫秒）。
pub const DEFAULT_PROXY_CONNECT_TIMEOUT_MS: u32 = 10_000;

fn default_true() -> bool {
    true
}

fn default_proxy_timeout_ms() -> u32 {
    DEFAULT_PROXY_CONNECT_TIMEOUT_MS
}

/// 代理协议类型。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    /// 直接建立 TCP 连接。
    #[default]
    Direct,
    /// RFC 1928 / 1929 SOCKS5 代理（默认远端 DNS 解析）。
    Socks5,
    /// HTTP / HTTPS CONNECT 隧道代理。
    HttpConnect,
    /// 自动读取操作系统代理设置（Windows 注册表 / WinHTTP / 环境变量）。
    System,
    /// 基于 `russh` 的 SSH 跳板机 `direct-tcpip` 端口转发隧道。
    SshJump,
}

impl ProxyKind {
    /// 返回该协议类型的常见默认端口（无固定端口时返回 0）。
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Direct | Self::System => 0,
            Self::Socks5 => 1080,
            Self::HttpConnect => 8080,
            Self::SshJump => 22,
        }
    }
}

/// SOCKS5 / HTTP CONNECT 代理认证配置（敏感密码在 `Debug` 中强制脱敏）。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProxyAuth {
    /// 无需认证。
    #[default]
    None,
    /// 用户名与密码认证。
    UsernamePassword {
        /// 代理用户名。
        username: String,
        /// 优先关联加密库中 `VaultItemType::Secret` 的凭据 ID。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<Uuid>,
        /// 运行态或内联密文载荷中的密码（Drop 时自动清零，禁止明文日志输出）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<SensitiveString>,
    },
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ProxyAuth::None"),
            Self::UsernamePassword {
                username,
                secret_id,
                password,
            } => f
                .debug_struct("ProxyAuth::UsernamePassword")
                .field("username", username)
                .field("secret_id", secret_id)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

/// SSH 跳板机认证配置（敏感口令、私钥与私钥口令在 `Debug` 中强制脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SshAuth {
    /// SSH 用户名与密码认证。
    Password {
        /// SSH 登录用户名。
        username: String,
        /// 关联加密库中 `VaultItemType::Secret` 的凭据 ID。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<Uuid>,
        /// 运行态或内联密文载荷中的登录密码（Drop 时自动清零）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<SensitiveString>,
    },
    /// SSH 私钥认证（支持 Ed25519 / RSA 及加密私钥口令）。
    PrivateKey {
        /// SSH 登录用户名。
        username: String,
        /// 关联加密库中 `VaultItemType::Secret` 的凭据 ID。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_id: Option<Uuid>,
        /// OpenSSH / PEM 私钥文本（仅在加密库载荷或内存态传递，Drop 时自动清零）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        private_key_pem: Option<SensitiveString>,
        /// 私钥解密口令（可选，Drop 时自动清零）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<SensitiveString>,
    },
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password {
                username,
                secret_id,
                password,
            } => f
                .debug_struct("SshAuth::Password")
                .field("username", username)
                .field("secret_id", secret_id)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::PrivateKey {
                username,
                secret_id,
                private_key_pem,
                passphrase,
            } => f
                .debug_struct("SshAuth::PrivateKey")
                .field("username", username)
                .field("secret_id", secret_id)
                .field(
                    "private_key_pem",
                    &private_key_pem.as_ref().map(|_| "[REDACTED]"),
                )
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

/// 代理三级继承绑定策略（`Host -> Group -> Global -> Direct`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", content = "profile_id", rename_all = "snake_case")]
pub enum ProxyBinding {
    /// 继承上级代理策略（主机继承所属分组，分组继承父分组或全局默认）。
    #[default]
    #[serde(alias = "inherit_group")]
    Inherit,
    /// 强制直连，跳过分组与全局代理。
    Direct,
    /// 显式绑定代理池中的某条代理配置。
    Profile(Uuid),
}

/// 三级继承链解析后的最终拨号目标。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", content = "profile_id", rename_all = "snake_case")]
pub enum ResolvedProxyTarget {
    /// 直连目标服务器。
    Direct,
    /// 使用指定代理配置 ID。
    Profile(Uuid),
}

/// 按 `Host -> Group(子到父) -> Global -> Direct` 顺序解析最终代理目标。
pub fn resolve_proxy_chain(
    host_binding: ProxyBinding,
    group_bindings_child_to_root: &[ProxyBinding],
    global_default_proxy: Option<Uuid>,
) -> ResolvedProxyTarget {
    match host_binding {
        ProxyBinding::Direct => return ResolvedProxyTarget::Direct,
        ProxyBinding::Profile(id) => return ResolvedProxyTarget::Profile(id),
        ProxyBinding::Inherit => {}
    }

    for &binding in group_bindings_child_to_root {
        match binding {
            ProxyBinding::Direct => return ResolvedProxyTarget::Direct,
            ProxyBinding::Profile(id) => return ResolvedProxyTarget::Profile(id),
            ProxyBinding::Inherit => continue,
        }
    }

    match global_default_proxy {
        Some(id) => ResolvedProxyTarget::Profile(id),
        None => ResolvedProxyTarget::Direct,
    }
}

/// 统一代理池配置条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProfile {
    /// 代理配置唯一标识。
    pub id: Uuid,
    /// 显示名称。
    pub name: String,
    /// 代理协议类型。
    pub kind: ProxyKind,
    /// 代理服务器或跳板机主机地址（`Direct`/`System` 类型可为空）。
    #[serde(default)]
    pub host: String,
    /// 代理服务器或跳板机端口。
    #[serde(default)]
    pub port: u16,
    /// 连接代理服务器本身是否启用 TLS（如 HTTPS CONNECT 代理）。
    #[serde(default)]
    pub use_tls: bool,
    /// SOCKS5 是否由远端代理解析目标域名（默认 `true`）。
    #[serde(default = "default_true")]
    pub remote_dns: bool,
    /// SOCKS5 / HTTP CONNECT 认证配置。
    #[serde(default)]
    pub auth: ProxyAuth,
    /// SSH 跳板机认证配置（仅 `ProxyKind::SshJump` 使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_auth: Option<SshAuth>,
    /// SSH 跳板机主机的 TOFU SHA-256 指纹钉扎（小写十六进制）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_host_key_sha256: Option<String>,
    /// 拨号与握手超时时间（毫秒）。
    #[serde(default = "default_proxy_timeout_ms")]
    pub connect_timeout_ms: u32,
    /// 备注说明。
    #[serde(default)]
    pub notes: String,
    /// 最后更新时间（Unix 秒）。
    #[serde(default)]
    pub updated_at: i64,
}

/// 控制面 API（服务端 HTTPS 通信）独立代理模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", content = "profile_id", rename_all = "snake_case")]
pub enum ControlPlaneProxyMode {
    /// 强制直连控制面服务端。
    Direct,
    /// 跟随系统代理设置（默认）。
    #[default]
    System,
    /// 使用代理池中指定的代理配置。
    Profile(Uuid),
}

/// 控制面 API 独立代理开关与规则配置。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneProxyConfig {
    /// 是否启用控制面代理路由（关闭时始终直连）。
    #[serde(default)]
    pub enabled: bool,
    /// 控制面代理路由策略。
    #[serde(default)]
    pub mode: ControlPlaneProxyMode,
    /// 跳过代理的主机或域名后缀列表（如 `localhost`、`127.0.0.1`、`*.local`）。
    #[serde(default)]
    pub bypass_hosts: Vec<String>,
}

/// 代理连通性或经代理探测目标 RDP 端口的检测结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyProbeResult {
    /// 被探测的代理配置 ID（直连或系统代理可为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_id: Option<Uuid>,
    /// 探测时使用的代理协议类型。
    pub proxy_kind: ProxyKind,
    /// 代理握手及目标连通性是否成功。
    pub reachable: bool,
    /// 往返延迟（毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
    /// 若经代理探测目标端口，记录目标主机。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    /// 若经代理探测目标端口，记录目标端口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_port: Option<u16>,
    /// 失败时的脱敏错误原因。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 探测完成时间戳（Unix 秒）。
    pub checked_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_auth_and_ssh_auth_redact_secrets_in_debug() {
        let auth = ProxyAuth::UsernamePassword {
            username: "proxy_user".to_string(),
            secret_id: None,
            password: Some(SensitiveString::from("super-secret-proxy-pass")),
        };
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("proxy_user"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("super-secret-proxy-pass"));

        let ssh = SshAuth::PrivateKey {
            username: "ops".to_string(),
            secret_id: Some(Uuid::nil()),
            private_key_pem: Some(SensitiveString::from(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nabc",
            )),
            passphrase: Some(SensitiveString::from("key-passphrase-123")),
        };
        let ssh_dbg = format!("{ssh:?}");
        assert!(ssh_dbg.contains("ops"));
        assert!(ssh_dbg.contains("[REDACTED]"));
        assert!(!ssh_dbg.contains("OPENSSH PRIVATE KEY"));
        assert!(!ssh_dbg.contains("key-passphrase-123"));
    }

    #[test]
    fn resolve_proxy_chain_follows_host_group_global_direct_priority() {
        let p_host = Uuid::from_u128(1);
        let p_child = Uuid::from_u128(2);
        let p_parent = Uuid::from_u128(3);
        let p_global = Uuid::from_u128(4);

        assert_eq!(
            resolve_proxy_chain(
                ProxyBinding::Profile(p_host),
                &[ProxyBinding::Profile(p_child)],
                Some(p_global)
            ),
            ResolvedProxyTarget::Profile(p_host)
        );
        assert_eq!(
            resolve_proxy_chain(
                ProxyBinding::Direct,
                &[ProxyBinding::Profile(p_child)],
                Some(p_global)
            ),
            ResolvedProxyTarget::Direct
        );
        assert_eq!(
            resolve_proxy_chain(
                ProxyBinding::Inherit,
                &[ProxyBinding::Inherit, ProxyBinding::Profile(p_parent)],
                Some(p_global)
            ),
            ResolvedProxyTarget::Profile(p_parent)
        );
        assert_eq!(
            resolve_proxy_chain(
                ProxyBinding::Inherit,
                &[ProxyBinding::Direct, ProxyBinding::Profile(p_parent)],
                Some(p_global)
            ),
            ResolvedProxyTarget::Direct
        );
        assert_eq!(
            resolve_proxy_chain(
                ProxyBinding::Inherit,
                &[ProxyBinding::Inherit],
                Some(p_global)
            ),
            ResolvedProxyTarget::Profile(p_global)
        );
        assert_eq!(
            resolve_proxy_chain(ProxyBinding::Inherit, &[], None),
            ResolvedProxyTarget::Direct
        );
    }

    #[test]
    fn proxy_models_serde_roundtrip() {
        let profile = ProxyProfile {
            id: Uuid::from_u128(42),
            name: "东京跳板机".to_string(),
            kind: ProxyKind::SshJump,
            host: "bastion.example.com".to_string(),
            port: 2222,
            use_tls: false,
            remote_dns: true,
            auth: ProxyAuth::None,
            ssh_auth: Some(SshAuth::Password {
                username: "jump".to_string(),
                secret_id: Some(Uuid::from_u128(99)),
                password: None,
            }),
            ssh_host_key_sha256: Some("a".repeat(64)),
            connect_timeout_ms: 8_000,
            notes: "生产跳板机".to_string(),
            updated_at: 1_735_000_000,
        };

        let json = serde_json::to_string(&profile).expect("serialize ProxyProfile");
        let back: ProxyProfile = serde_json::from_str(&json).expect("deserialize ProxyProfile");
        assert_eq!(back, profile);

        let ctrl = ControlPlaneProxyConfig {
            enabled: true,
            mode: ControlPlaneProxyMode::Profile(profile.id),
            bypass_hosts: vec!["localhost".to_string(), "127.0.0.1".to_string()],
        };
        let ctrl_json = serde_json::to_string(&ctrl).expect("serialize ControlPlaneProxyConfig");
        let ctrl_back: ControlPlaneProxyConfig =
            serde_json::from_str(&ctrl_json).expect("deserialize ControlPlaneProxyConfig");
        assert_eq!(ctrl_back, ctrl);

        let probe = ProxyProbeResult {
            proxy_id: Some(profile.id),
            proxy_kind: ProxyKind::SshJump,
            reachable: true,
            latency_ms: Some(38),
            target_host: Some("10.0.1.5".to_string()),
            target_port: Some(3389),
            error: None,
            checked_at: 1_735_000_010,
        };
        let probe_json = serde_json::to_string(&probe).expect("serialize ProxyProbeResult");
        let probe_back: ProxyProbeResult =
            serde_json::from_str(&probe_json).expect("deserialize ProxyProbeResult");
        assert_eq!(probe_back, probe);
    }
}
