//! OwnCore.RDP 共享协议 DTO、保险库资产模型、代理配置与统一错误码定义。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// 协议版本号常量。
pub const PROTOCOL_VERSION: u32 = 1;

/// 凭据来源模型：云端零知识 E2EE、手机本地 Vault 或连接时询问。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialSource {
    CloudE2ee { secret_id: Uuid },
    PhoneVault { phone_cred_ref: String },
    AskOnConnect,
}

/// 主机安全等级：日常快速会话或高敏强制手机逐次审批。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityTier {
    #[default]
    FastSession,
    RequirePhoneApproval,
}

/// 代理三级继承策略：继承分组、强制直连或绑定指定代理配置。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyBinding {
    #[default]
    InheritGroup,
    Direct,
    Profile(Uuid),
}

/// 主机级 RDP 可选覆盖参数占位模型。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptionsOverride {
    pub width: Option<u16>,
    pub height: Option<u16>,
    pub clipboard_enabled: Option<bool>,
    pub auto_reconnect: Option<bool>,
}

/// 主机资产条目基础协议模型。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub domain: Option<String>,
    pub username: String,
    pub credential_source: CredentialSource,
    pub security_tier: SecurityTier,
    pub group_id: Option<Uuid>,
    pub mark_index: Option<u8>,
    pub tags: Vec<String>,
    pub notes: String,
    pub custom_fields: BTreeMap<String, String>,
    pub proxy_override: ProxyBinding,
    pub rdp_override: RdpOptionsOverride,
    pub pinned_cert_sha256: Option<String>,
    pub sort_order: i64,
    pub updated_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_defaults_are_deterministic() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(SecurityTier::default(), SecurityTier::FastSession);
        assert_eq!(ProxyBinding::default(), ProxyBinding::InheritGroup);
    }
}
