//! OwnCore.RDP Windows 原生 `mstscax.dll` ActiveX 引擎、一次性本地回环代理隧道、
//! 原生多屏宿主窗口管理器与协议/窗口层群控广播核心。
//!
//! 职责边界（严禁引入 `axum`、`libsql`、`gpui` 及任何 `ironrdp-*` 依赖）：
//! - [`backend`]：[`RdpBackend`] 异步 Trait、[`RdpConnectRequest`] 与 [`RdpEvent`] 事件模型；
//! - [`mstscax_com`]：纯 Rust `extern "system"` COM ActiveX 宿主（`MsRdpClient10 -> 9 -> 8` 回退、
//!   零残留凭据策略回读校验、即时清零 BSTR 密码、`IMsRdpExtendedSettings` 与独立 [`probe_mstscax_com`] 探针）；
//! - [`tunnel`]：直连零开销路由与一次性 `127.0.0.1:0` 本地回环代理隧道（30s 超时、单次接入即关监听、退出即回收）；
//! - [`host_window`]：单一专用 STA OLE UI 线程、独立顶层原生 RDP 窗口、悬浮可拖拽 `ConnectionBar`、
//!   多显示器枚举与二分法自适应平铺、[`MstscaxBackend`] 及 [`NativeSessionManager`]；
//! - [`broadcast`]：协议/窗口层群控广播控制器（异构分辨率 `Ratio` / `Pixel1to1` 映射、单机静默、
//!   `Ctrl+Alt+Pause` 全局紧急熔断）与 `mstscax.dll` 内部 `IHWindowClass` 定位转发；
//! - [`input`]：PS/2 Set 1 扫描码、坐标归一化、Win32 键鼠消息打包与紧急熔断检测器。

pub mod backend;
pub mod broadcast;
pub mod host_window;
pub mod input;
pub mod mstscax_com;
pub mod tunnel;

use owncore_protocol::ErrorCode;
use thiserror::Error;
use uuid::Uuid;

pub use backend::{RdpBackend, RdpConnectRequest, RdpEvent};
pub use broadcast::{
    BroadcastController, BroadcastDispatchReport, BroadcastStatusEvent, BroadcastTarget,
    NativeHwndBroadcastTarget, dispatch_input_to_hwnd, find_mstscax_input_hwnd,
    get_hwnd_client_dimensions, map_event_for_target,
};
#[cfg(windows)]
pub use broadcast::{dispatch_unicode_via_clipboard, set_system_clipboard_unicode};
pub use host_window::{
    BatchDisplayUpdate, COMPACT_CHROME_HEADER_LOGICAL_HEIGHT,
    CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH, CONNECTION_BAR_COMPACT_THRESHOLD_LOGICAL_WIDTH,
    CONNECTION_BAR_LOGICAL_HEIGHT, CONNECTION_BAR_MAX_LOGICAL_WIDTH,
    CONNECTION_BAR_MIN_LOGICAL_WIDTH, DisplayLayoutInput, DisplayLayoutPlan, DisplayMonitorInfo,
    DynamicResizeAction, MstscaxBackend, NativeSessionManager, NativeSessionSnapshot, ScreenRect,
    apply_work_area_reservation, compute_arrange_rects, compute_aspect_fit_rect,
    compute_connection_bar_dimensions, compute_focus_and_strip_rects, compute_focus_zoom_rect,
    compute_initial_window_geometry, compute_square_grid_rects, derive_display_mode,
    enumerate_monitors, format_resolution_short_tag, is_connection_bar_compact,
    next_dpi_cycle_step, next_mode_cycle_step, plan_display_layout,
};
pub use input::{
    ALL_MODIFIER_SCANCODES, EmergencyStopDetector, is_vk_emergency_stop, key_combo_scancodes,
    map_ratio_to_pixels, pack_key_lparam, pack_point_lparam, pixels_to_ratio, scancode,
    scancode_to_vk, unpack_key_lparam, unpack_point_lparam,
};
pub use mstscax_com::{
    ALLOWED_DESKTOP_SCALE_FACTORS, ALLOWED_ZOOM_LEVELS, E_UNEXPECTED, FIXED_DEVICE_SCALE_FACTOR,
    MstscaxClientVersion, MstscaxConfigureOptions, MstscaxEvent, MstscaxProbeReport,
    ZoomSettingsAccess, apply_zoom_mode, current_zoom_mode, disconnect_reason_message,
    dpi_to_desktop_scale_factor, is_valid_zoom_level, map_audio_mode, map_keyboard_hook_mode,
    map_network_profile, normalize_desktop_scale_factor, normalize_rdp_dimensions,
    probe_mstscax_com, validate_session_config,
};
#[cfg(windows)]
pub use mstscax_com::{MsRdpClientHost, WinMsg, WinPoint, WinRect};
pub use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, ArrangeOptions, BroadcastCoordinateMode, BroadcastState, MouseButton,
    RdpDisplayMode, RdpInputEvent, RdpKeyCombo, RdpScaleMode, RdpSessionConfig, RdpSessionState,
    WindowArrangeMode,
};
pub use tunnel::{
    DEFAULT_TUNNEL_ACCEPT_TIMEOUT, LoopbackTunnel, ResolvedEndpoint, TunnelAcceptor,
    resolve_endpoint, resolve_endpoint_with_timeout,
};

/// RDP 引擎统一错误类型（严禁包含用户口令、私钥或敏感会话令牌）。
#[derive(Debug, Error)]
pub enum RdpError {
    #[error("RDP 会话配置无效: {0}")]
    InvalidConfig(String),
    #[error("代理拨号失败: {0}")]
    Proxy(#[from] owncore_proxy::ProxyError),
    #[error("Windows mstscax COM 组件异常: {0}")]
    Com(String),
    #[error("原生 RDP 宿主窗口异常: {0}")]
    Window(String),
    #[error("RDP 零残留安全策略校验失败: {0}")]
    SecurityPolicyViolation(String),
    #[error("RDP 身份认证失败: {0}")]
    AuthFailed(String),
    #[error("RDP 协议交互异常: {0}")]
    Protocol(String),
    #[error("远程桌面显示通道尚未就绪，稍后重试（HRESULT 0x{hresult:08X}）")]
    DisplayUpdatePending { hresult: u32 },
    #[error("RDP 会话已断开: {0}")]
    Disconnected(String),
    #[error("RDP 会话尚未建立连接")]
    NotConnected,
    #[error("未找到指定 RDP 会话: {0}")]
    SessionNotFound(Uuid),
    #[error("当前操作系统不支持 Windows 原生 mstscax.dll 引擎")]
    UnsupportedPlatform,
    #[error("底层网络 I/O 异常: {0}")]
    Io(#[from] std::io::Error),
}

impl RdpError {
    /// 映射至全栈统一 [`ErrorCode`]。
    #[must_use]
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidConfig(_) | Self::SessionNotFound(_) | Self::UnsupportedPlatform => {
                ErrorCode::RdpConfigInvalid
            }
            Self::Proxy(err) => err.error_code(),
            Self::SecurityPolicyViolation(_) => ErrorCode::RdpConnectFailed,
            Self::AuthFailed(_) => ErrorCode::RdpAuthFailed,
            Self::Com(_)
            | Self::Window(_)
            | Self::Protocol(_)
            | Self::DisplayUpdatePending { .. }
            | Self::Io(_) => ErrorCode::RdpProtocolError,
            Self::Disconnected(_) | Self::NotConnected => ErrorCode::RdpDisconnected,
        }
    }
}
