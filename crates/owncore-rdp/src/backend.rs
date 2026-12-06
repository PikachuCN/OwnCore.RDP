//! RDP 会话后端统一抽象契约（Windows 原生 `mstscax.dll` ActiveX 引擎 + 可扩展 Trait）。

use async_trait::async_trait;
use owncore_crypto::SecretString;
use owncore_protocol::{
    RdpDisplayMode, RdpInputEvent, RdpScaleMode, RdpSessionConfig, RdpSessionState,
};
use tokio::sync::broadcast;

use crate::RdpError;

/// 建立单个 RDP 会话的连接请求（敏感密码由 [`SecretString`] 单独托管，严禁写入日志或落盘）。
pub struct RdpConnectRequest {
    /// 非敏感会话配置（主机、端口、用户名、代理、RDP 选项等）。
    pub config: RdpSessionConfig,
    /// RDP 登录密码（传入控件后立即清零 BSTR 并在登录完成/关闭时再次擦除）。
    pub password: SecretString,
    /// 原生宿主窗口是否启用暗黑标题栏与暗黑悬浮工具栏（默认跟随主窗口主题）。
    pub dark_titlebar: bool,
}

impl RdpConnectRequest {
    /// 构造默认亮/暗适配的连接请求（默认开启暗黑标题栏以契合 ClashTest 视觉规范）。
    #[must_use]
    pub fn new(config: RdpSessionConfig, password: SecretString) -> Self {
        Self {
            config,
            password,
            dark_titlebar: true,
        }
    }

    /// 显式指定原生宿主窗口标题栏及悬浮工具栏明暗主题。
    #[must_use]
    pub const fn with_dark_titlebar(mut self, dark_titlebar: bool) -> Self {
        self.dark_titlebar = dark_titlebar;
        self
    }
}

impl std::fmt::Debug for RdpConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpConnectRequest")
            .field("config", &self.config)
            .field("password", &"[REDACTED]")
            .field("dark_titlebar", &self.dark_titlebar)
            .finish()
    }
}

/// RDP 会话后端向上层（GPUI 控制台 / 会话管理器）广播的异步事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RdpEvent {
    /// 会话生命周期状态发生变化。
    StateChanged(RdpSessionState),
    /// 远端桌面分辨率发生变更。
    Resized { width: u16, height: u16 },
    /// 宿主窗口全屏状态发生变化。
    FullscreenChanged(bool),
    /// 智能缩放或画布缩放倍率发生变化（`zoom_percent == 0` 表示 SmartSizing 适应窗口）。
    ZoomChanged {
        smart_sizing: bool,
        zoom_percent: u16,
    },
    /// 显示模式、远端分辨率锁定、本地缩放填充、微窗形态、焦点放大或远程 DPI 设置发生变化。
    DisplaySettingsChanged {
        display_mode: RdpDisplayMode,
        smart_sizing: bool,
        zoom_percent: u16,
        requested_dpi_scale: u16,
        effective_dpi_scale: u16,
        dynamic_supported: bool,
        resolution_locked: bool,
        scale_mode: RdpScaleMode,
        compact_chrome: bool,
        focus_zoomed: bool,
    },
    /// 用户在断线提示界面点击“重新连接”，请求上层携新凭据重新建立连接。
    ReconnectRequested,
    /// 会话已断开并附带脱敏原因。
    Disconnected { reason: String },
}

/// RDP 会话后端统一异步 Trait。
///
/// 上层组件与群控广播器仅面向本 Trait 编程；Windows 端由原生 `mstscax.dll` ActiveX
/// 后端 [`crate::MstscaxBackend`] 全量实现，单测可直接注入轻量 Mock 实现。
#[async_trait]
pub trait RdpBackend: Send + Sync {
    /// 返回后端引擎唯一标识（如 `"mstscax"`）。
    fn backend_name(&self) -> &'static str;

    /// 建立连接（直连或自动开启一次性回环代理隧道）并启动原生会话。
    async fn connect(&self, request: RdpConnectRequest) -> Result<(), RdpError>;

    /// 优雅断开当前 RDP 会话，清理内存态凭据、关闭隧道并销毁宿主窗口。
    async fn disconnect(&self) -> Result<(), RdpError>;

    /// 发送单条协议/窗口层输入事件（键鼠、Unicode 文本、组合键等）。
    async fn send_input(&self, event: RdpInputEvent) -> Result<(), RdpError>;

    /// 批量发送多条输入事件（默认顺序转发）。
    async fn send_inputs(&self, events: &[RdpInputEvent]) -> Result<(), RdpError> {
        for event in events {
            self.send_input(event.clone()).await?;
        }
        Ok(())
    }

    /// 动态调整远端桌面分辨率与可选 DPI 缩放因子（100..=300）。
    async fn resize(
        &self,
        width: u16,
        height: u16,
        scale_factor: Option<u16>,
    ) -> Result<(), RdpError>;

    /// 聚焦并置前当前原生 RDP 宿主窗口。
    fn focus(&self) -> Result<(), RdpError> {
        Ok(())
    }

    /// 设置或退出无边框全屏模式。
    fn set_fullscreen(&self, _fullscreen: bool) -> Result<(), RdpError> {
        Ok(())
    }

    /// 开关智能缩放（SmartSizing）。
    fn set_smart_sizing(&self, _enabled: bool) -> Result<(), RdpError> {
        Ok(())
    }

    /// 设置画布显示倍率（`0` 表示 SmartSizing 适应窗口；支持 `50 / 75 / 100 / 125 / 150 / 200`）。
    fn set_zoom(&self, _zoom_percent: u16) -> Result<(), RdpError> {
        Ok(())
    }

    /// 切换三态互斥显示模式（`DynamicResolution` / `FitAspect` / `FixedZoom`）。
    fn set_display_mode(&self, _mode: RdpDisplayMode) -> Result<(), RdpError> {
        Ok(())
    }

    /// 设置远程桌面 DPI 缩放百分比（`0` = 自动跟随当前显示器 DPI，或 `100..=300` 合法档位）。
    fn set_desktop_scale(&self, _scale_factor: u16) -> Result<(), RdpError> {
        Ok(())
    }

    /// 一键将远端桌面分辨率同步适配为当前原生窗口客户区尺寸。
    fn fit_to_window(&self) -> Result<(), RdpError> {
        Ok(())
    }

    /// 切换是否锁定远端桌面分辨率（`true` = 锁定不因拖拽或平铺降级；`false` = 动态跟随窗口）。
    fn set_resolution_locked(&self, _locked: bool) -> Result<(), RdpError> {
        Ok(())
    }

    /// 切换本地窗口画面缩放填充模式（`FitAspect` / `StretchFill` / `FixedZoom`）。
    fn set_scale_mode(&self, _mode: RdpScaleMode) -> Result<(), RdpError> {
        Ok(())
    }

    /// 切换紧凑微窗形态（`true` = 22px 自绘超薄顶栏去系统标题栏；`false` = 标准暗黑标题栏）。
    fn set_compact_chrome(&self, _compact: bool) -> Result<(), RdpError> {
        Ok(())
    }

    /// 切换一键临时放大聚焦 / 还原原方格状态（`Ctrl+Alt+Z`）。
    fn toggle_focus_zoom(&self) -> Result<(), RdpError> {
        Ok(())
    }

    /// 一次性应用指定远端桌面分辨率预设（应用后保持远端分辨率锁定策略）。
    fn apply_remote_resolution_preset(&self, _width: u16, _height: u16) -> Result<(), RdpError> {
        Ok(())
    }

    /// 查询当前会话生命周期状态快照。
    fn state(&self) -> RdpSessionState;

    /// 返回当前会话远端桌面或客户端输入区尺寸 `(width, height)`。
    fn desktop_dimensions(&self) -> (u16, u16);

    /// 返回原生 Win32 宿主顶层窗口句柄（若尚无窗口或非原生实现则返回 `None`）。
    fn native_hwnd(&self) -> Option<isize> {
        None
    }

    /// 订阅会话状态、分辨率、全屏与断线事件广播流。
    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent>;
}
