//! OwnCore.RDP 纯 Rust IronRDP 引擎抽象层与协议层群控广播底座。

use async_trait::async_trait;
use thiserror::Error;

/// RDP 引擎错误类型（严禁包含用户口令或敏感令牌）。
#[derive(Debug, Error)]
pub enum RdpError {
    #[error("会话连接配置无效: {0}")]
    InvalidConfig(String),
    #[error("代理拨号失败: {0}")]
    Proxy(#[from] owncore_proxy::ProxyError),
    #[error("RDP 协议交互异常: {0}")]
    Protocol(String),
}

/// 群控鼠标坐标映射策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BroadcastCoordinateMode {
    /// 按主控与受控分辨率比例归一化映射（默认，支持异构分辨率）。
    #[default]
    Ratio,
    /// 像素 1:1 绝对坐标对齐映射。
    Pixel1to1,
}

/// RDP 会话后端统一契约（首期由纯 Rust `IronRdpBackend` 实现）。
#[async_trait]
pub trait RdpBackend: Send + Sync {
    /// 后端标识名称。
    fn backend_name(&self) -> &'static str;
}

/// 纯 Rust IronRDP 引擎占位实现。
#[derive(Clone, Copy, Debug, Default)]
pub struct IronRdpBackend;

#[async_trait]
impl RdpBackend for IronRdpBackend {
    fn backend_name(&self) -> &'static str {
        "ironrdp"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ironrdp_backend_reports_name() {
        let backend = IronRdpBackend;
        assert_eq!(backend.backend_name(), "ironrdp");
        assert_eq!(
            BroadcastCoordinateMode::default(),
            BroadcastCoordinateMode::Ratio
        );
    }
}
