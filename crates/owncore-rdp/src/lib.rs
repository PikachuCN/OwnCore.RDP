//! OwnCore.RDP 纯 Rust IronRDP 引擎抽象层、TOFU 证书钉扎、双缓冲帧容器与协议层群控核心。
//!
//! 职责边界（严禁引入 `axum`、`libsql`、`gpui`）：
//! - [`backend`]：[`RdpBackend`] 异步 Trait、连接请求与事件流模型；
//! - [`cert_store`]：自定义 `rustls` TOFU 服务器证书校验器（SHA-256 钉扎 + `ring` 验签 + MITM 拦截）；
//! - [`framebuffer`]：线程安全双缓冲 [`FrameBuffer`]（RGBA/BGRA、局部脏矩形与无锁版本号）；
//! - [`input`]：`RdpInputEvent` -> IronRDP `FastPathInputEvent` PDU 精确映射（含 UTF-16 中文与代理对）与 `Ctrl+Alt+Pause` 检测；
//! - [`clipboard`]：`CLIPRDR` 双向纯文本剪贴板后端；
//! - [`broadcast`]：协议层「群控」广播控制器（异构分辨率归一化映射、1:1 对齐、单机静默与 `Ctrl+Alt+Pause` 全局紧急熔断）；
//! - [`ironrdp_impl`]：纯 Rust [`IronRdpBackend`] 与 [`SessionManager`] 多会话生命周期管理器。

pub mod backend;
pub mod broadcast;
pub mod cert_store;
pub mod clipboard;
pub mod framebuffer;
pub mod input;
pub mod ironrdp_impl;

use owncore_protocol::{ErrorCode, TlsCertFingerprint};
use thiserror::Error;
use uuid::Uuid;

pub use backend::{RdpBackend, RdpConnectRequest, RdpEvent};
pub use broadcast::{
    BroadcastController, BroadcastDispatchReport, BroadcastStatusEvent, BroadcastTarget,
    map_event_for_target,
};
pub use cert_store::{
    CertConfirmCallback, CertTrustPolicy, CertVerificationDecision, TofuServerCertVerifier,
    TofuTlsOutcome, build_tofu_rustls_config, extract_cert_fingerprint,
    extract_server_public_key_from_der, upgrade_tls_with_tofu,
};
pub use clipboard::{
    TextClipboardState, TextCliprdrBackend, decode_windows_unicode_text,
    encode_windows_unicode_text,
};
pub use framebuffer::{BYTES_PER_PIXEL, DirtyRect, FrameBuffer, FramePixelFormat, FrameSnapshot};
pub use input::{
    EmergencyStopDetector, batch_to_fast_path_events, encode_key_combo,
    encode_release_all_modifiers, encode_unicode_text, map_ratio_to_pixels, pixels_to_ratio,
    scancode, to_fast_path_events,
};
pub use ironrdp_impl::{IronRdpBackend, ReconnectPolicy, SessionManager};
pub use owncore_protocol::{
    BroadcastCoordinateMode, BroadcastState, MouseButton, RdpInputEvent, RdpKeyCombo,
    RdpSessionConfig, RdpSessionState,
};

/// RDP 引擎统一错误类型（严禁包含用户口令、私钥或敏感会话令牌）。
#[derive(Debug, Error)]
pub enum RdpError {
    #[error("RDP 会话配置无效: {0}")]
    InvalidConfig(String),
    #[error("代理拨号失败: {0}")]
    Proxy(#[from] owncore_proxy::ProxyError),
    #[error("首次连接目标服务器，请核对证书指纹: {}", fingerprint.formatted_colon_hex())]
    CertificateFirstUse {
        fingerprint: Box<TlsCertFingerprint>,
    },
    #[error("服务器证书指纹与已钉扎记录不匹配（期望 {expected}，实际 {}），已阻断连接以防中间人攻击", actual.sha256_hex)]
    CertificateMismatch {
        expected: String,
        actual: Box<TlsCertFingerprint>,
    },
    #[error("已拒绝信任目标服务器证书: {}", .0.formatted_colon_hex())]
    CertificateRejected(Box<TlsCertFingerprint>),
    #[error("RDP TLS 安全层异常: {0}")]
    Tls(String),
    #[error("RDP 身份认证失败: {0}")]
    AuthFailed(String),
    #[error("RDP 协议交互异常: {0}")]
    Protocol(String),
    #[error("RDP 会话已断开: {0}")]
    Disconnected(String),
    #[error("RDP 会话尚未建立连接")]
    NotConnected,
    #[error("未找到指定 RDP 会话: {0}")]
    SessionNotFound(Uuid),
    #[error("底层网络 I/O 异常: {0}")]
    Io(#[from] std::io::Error),
}

impl RdpError {
    /// 映射至全栈统一 [`ErrorCode`]。
    #[must_use]
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidConfig(_) | Self::SessionNotFound(_) => ErrorCode::RdpConfigInvalid,
            Self::Proxy(err) => err.error_code(),
            Self::CertificateFirstUse { .. }
            | Self::CertificateMismatch { .. }
            | Self::CertificateRejected(_) => ErrorCode::RdpCertMismatch,
            Self::AuthFailed(_) => ErrorCode::RdpAuthFailed,
            Self::Tls(_) => ErrorCode::RdpConnectFailed,
            Self::Protocol(_) | Self::Io(_) => ErrorCode::RdpProtocolError,
            Self::Disconnected(_) | Self::NotConnected => ErrorCode::RdpDisconnected,
        }
    }
}
