//! RDP 会话后端统一抽象契约（首期由纯 Rust `IronRdpBackend` 实现，预留未来 Windows 原生 `mstscax` 兜底扩展点）。

use async_trait::async_trait;
use owncore_crypto::SecretString;
use owncore_protocol::{RdpInputEvent, RdpSessionConfig, RdpSessionState, TlsCertFingerprint};
use tokio::sync::broadcast;

use crate::RdpError;
use crate::cert_store::CertTrustPolicy;
use crate::framebuffer::{DirtyRect, FrameBuffer};

/// 建立单个 RDP 会话的连接请求（敏感密码由 [`SecretString`] 单独托管，严禁写入日志）。
pub struct RdpConnectRequest {
    /// 非敏感会话配置（主机、端口、用户名、代理、RDP 选项、已钉扎证书指纹等）。
    pub config: RdpSessionConfig,
    /// RDP 登录密码（使用后在内存自动清零）。
    pub password: SecretString,
    /// 首次连接服务器证书信任策略。
    pub cert_policy: CertTrustPolicy,
}

impl std::fmt::Debug for RdpConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpConnectRequest")
            .field("config", &self.config)
            .field("password", &"[REDACTED]")
            .field("cert_policy", &self.cert_policy)
            .finish()
    }
}

/// RDP 会话后端向上层（GPUI 工作台 / 会话管理器）广播的异步事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpEvent {
    /// 会话生命周期状态发生变化。
    StateChanged(RdpSessionState),
    /// 帧缓冲发生局部或全屏像素更新。
    FrameUpdated {
        version: u64,
        dirty_rect: DirtyRect,
        width: u16,
        height: u16,
    },
    /// 远端桌面分辨率发生变更。
    Resized { width: u16, height: u16 },
    /// 服务器 TLS 证书已完成 TOFU 校验（`first_use = true` 提示调用方可写入加密库钉扎）。
    CertificateVerified {
        fingerprint: TlsCertFingerprint,
        first_use: bool,
    },
    /// 接收到远端通过 `CLIPRDR` 复制的文本剪贴板内容。
    ClipboardTextReceived(String),
    /// 会话已断开并附带脱敏原因。
    Disconnected { reason: String },
}

/// RDP 会话后端统一异步 Trait。
///
/// 所有上层组件（标签页、自适应监控墙、协议层群控广播器）均仅面向本 Trait 编程，
/// 首期由纯 Rust [`crate::IronRdpBackend`] 全量实现，未来可零破坏接入原生 `mstscax` 兜底后端。
#[async_trait]
pub trait RdpBackend: Send + Sync {
    /// 返回后端引擎唯一标识（如 `"ironrdp"`）。
    fn backend_name(&self) -> &'static str;

    /// 建立连接并完成 TLS / TOFU 证书校验与 RDP 会话激活，返回已校验的对端证书指纹。
    async fn connect(&self, request: RdpConnectRequest) -> Result<TlsCertFingerprint, RdpError>;

    /// 优雅断开当前 RDP 会话并清理内存态凭据。
    async fn disconnect(&self) -> Result<(), RdpError>;

    /// 发送单条协议层输入事件（键鼠、Unicode 文本、组合键等）。
    async fn send_input(&self, event: RdpInputEvent) -> Result<(), RdpError>;

    /// 批量发送多条协议层输入事件（默认顺序转发，后端可重写为单帧合包优化）。
    async fn send_inputs(&self, events: &[RdpInputEvent]) -> Result<(), RdpError> {
        for event in events {
            self.send_input(event.clone()).await?;
        }
        Ok(())
    }

    /// 通过 `DISPLAYCONTROL` 动态调整远端桌面分辨率与可选 DPI 缩放因子（100..=300）。
    async fn resize(
        &self,
        width: u16,
        height: u16,
        scale_factor: Option<u16>,
    ) -> Result<(), RdpError>;

    /// 向远端同步本地剪贴板纯文本（需会话启用 `redirect_clipboard`）。
    async fn set_clipboard(&self, text: String) -> Result<(), RdpError>;

    /// 查询当前会话生命周期状态快照。
    fn state(&self) -> RdpSessionState;

    /// 获取当前会话的线程安全双缓冲帧容器句柄。
    fn framebuffer(&self) -> FrameBuffer;

    /// 返回当前会话已校验的对端服务器 TLS 证书指纹（未连接前为 `None`）。
    fn cert_fingerprint(&self) -> Option<TlsCertFingerprint>;

    /// 订阅会话状态、帧更新与剪贴板事件广播流。
    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent>;
}
