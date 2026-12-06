//! 纯 Rust Windows 原生 `mstscax.dll` COM ActiveX 宿主与零残留安全配置引擎。
//!
//! 设计特点：
//! - **零外部 COM Crate**：全部 `ole32` / `oleaut32` / `user32` / `kernel32` 调用均经纯 Rust `extern "system"` FFI 链接；
//! - **稳定 `#[repr(C)]` 手写 COM VTable**：实现 `IOleClientSite`、`IOleInPlaceSite` / `IOleWindow`、
//!   `IOleInPlaceFrame`、Ambient `IDispatch`（`-709/-710/-711/-712`）与 `IMsTscAxEvents` 连接点回调；
//! - **多版本回退**：依次尝试 `MsRdpClient10NotSafeForScripting` -> `MsRdpClient9` -> `MsRdpClient8`；
//! - **零残留安全红线**：
//!   - `EnableCredSspSupport` 默认开启、`AuthenticationLevel = 2`（原生证书验证与弹窗确认）；
//!   - `PublicMode = false` 允许证书记忆，同时通过 `IMsRdpClientNonScriptable5` 强制关闭并**回读校验**
//!     `PromptForCredentials`、`AllowCredentialSaving`、`PromptForCredsOnClient`、`AllowPromptingForCredentials` 全为 `0`；
//!   - 强制关闭 `BitmapPeristence` / `BitmapPersistence` / `CachePersistenceActive`（零位图缓存落盘）；
//!   - 密码经 `IMsTscNonScriptable::put_ClearTextPassword` 传入 UTF-16 `BSTR`，调用后**立即原地清零字节再释放**，
//!     并在 `OnLoginComplete` 与关闭时再次写入空串并调用 `ResetPassword`；
//! - **独立探针**：[`probe_mstscax_com`] 可在无网络连接状态下于隐藏窗口完整验证系统 `mstscax.dll` 加载与全部安全回读策略。

use owncore_protocol::{
    AudioRedirectionMode, KeyboardHookMode, NetworkSpeedProfile, RdpOptions, RdpSessionConfig,
};

use crate::RdpError;

/// 支持的画布显示倍率列表（`0` 表示启用 `SmartSizing` 适应窗口，其余为固定倍率百分比）。
pub const ALLOWED_ZOOM_LEVELS: [u16; 7] = [0, 50, 75, 100, 125, 150, 200];

/// Windows `mstscax.dll` `IMsRdpExtendedSettings::DesktopScaleFactor` 官方支持的缩放档位。
pub const ALLOWED_DESKTOP_SCALE_FACTORS: [u16; 7] = [100, 125, 150, 175, 200, 250, 300];

/// `DeviceScaleFactor` 固定协议基线值（100%），确保远程 DPI 缩放完全由 `DesktopScaleFactor` 控制。
pub const FIXED_DEVICE_SCALE_FACTOR: u32 = 100;

/// COM `E_UNEXPECTED` (`0x8000FFFF`)：常见于刚完成登录、`DISPLAYCONTROL` 通道尚未就绪时调用 `UpdateSessionDisplaySettings`。
pub const E_UNEXPECTED: i32 = 0x8000_FFFFu32 as i32;

/// `MsRdpClientHost::configure` 的显示分辨率、DPI 缩放与初始 `SmartSizing` 覆盖参数。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MstscaxConfigureOptions {
    /// 覆盖建连初始远程桌面分辨率（自动/全屏模式下由窗口或显示器物理尺寸推导，写入前强制钳制 `800..=8192` x `600..=8192` 并偶数对齐）。
    pub override_dimensions: Option<(u16, u16)>,
    /// 覆盖建连初始远程 DPI 缩放百分比（自动 DPI 模式下由 `GetDpiForWindow` 换算）。
    pub override_desktop_scale: Option<u16>,
    /// 建连前写入 ActiveX 的初始 `SmartSizing` 开关。
    pub initial_smart_sizing: bool,
}

/// 将远程桌面宽高钳制至 `800..=8192` x `600..=8192` 并向下偶数对齐（满足 `DISPLAYCONTROL` 协议要求）。
#[must_use]
pub const fn normalize_rdp_dimensions(width: u16, height: u16) -> (u16, u16) {
    let clamped_w = if width < 800 {
        800
    } else if width > 8192 {
        8192
    } else {
        width
    };
    let clamped_h = if height < 600 {
        600
    } else if height > 8192 {
        8192
    } else {
        height
    };
    let w = clamped_w & !1;
    let h = clamped_h & !1;
    (if w < 800 { 800 } else { w }, if h < 600 { 600 } else { h })
}

/// 检查缩放倍率值是否合法（`0` = SmartSizing，或 `50/75/100/125/150/200`）。
#[must_use]
pub fn is_valid_zoom_level(zoom: u16) -> bool {
    ALLOWED_ZOOM_LEVELS.contains(&zoom)
}

/// 将任意 DPI 缩放百分比钳制并吸附至 Windows RDP 官方支持的合法档位（`100..=300`）。
#[must_use]
pub fn normalize_desktop_scale_factor(raw: u16) -> u32 {
    if raw == 0 {
        return 100;
    }
    let clamped = RdpOptions::clamp_dpi_scale(raw);
    let mut best = ALLOWED_DESKTOP_SCALE_FACTORS[0];
    let mut best_diff = clamped.abs_diff(best);
    for &level in &ALLOWED_DESKTOP_SCALE_FACTORS[1..] {
        let diff = clamped.abs_diff(level);
        if diff < best_diff {
            best = level;
            best_diff = diff;
        }
    }
    u32::from(best)
}

/// 将 Win32 窗口 DPI（`96->100, 120->125, 144->150, 168->175, 192->200, 240->250, 288->300, 0->100`）
/// 按四舍五入百分比吸附至 [`ALLOWED_DESKTOP_SCALE_FACTORS`]。
#[must_use]
pub fn dpi_to_desktop_scale_factor(dpi: u32) -> u16 {
    if dpi == 0 {
        return 100;
    }
    let pct = ((u64::from(dpi) * 100 + 48) / 96).min(u64::from(u16::MAX)) as u16;
    normalize_desktop_scale_factor(pct) as u16
}

/// 将协议层 [`NetworkSpeedProfile`] 映射为 `(NetworkConnectionType, PerformanceFlags, BandwidthDetection)`。
#[must_use]
pub const fn map_network_profile(profile: NetworkSpeedProfile) -> (u32, u32, bool) {
    match profile {
        NetworkSpeedProfile::AutoDetect => (7, 0x000, true),
        NetworkSpeedProfile::Modem56k => (1, 0x06F, false),
        NetworkSpeedProfile::BroadbandLow => (2, 0x02F, false),
        NetworkSpeedProfile::Satellite => (3, 0x00F, false),
        NetworkSpeedProfile::BroadbandHigh => (4, 0x007, false),
        NetworkSpeedProfile::Wan => (5, 0x007, false),
        NetworkSpeedProfile::Lan => (6, 0x180, false),
    }
}

/// 将协议层 [`AudioRedirectionMode`] 映射为 `SecuredSettings2.AudioRedirectionMode` 枚举值。
#[must_use]
pub const fn map_audio_mode(mode: AudioRedirectionMode) -> i32 {
    match mode {
        AudioRedirectionMode::PlayOnThisComputer => 0,
        AudioRedirectionMode::PlayOnRemoteComputer => 1,
        AudioRedirectionMode::DoNotPlay => 2,
    }
}

/// 将协议层 [`KeyboardHookMode`] 映射为 `SecuredSettings2.KeyboardHookMode` 枚举值。
#[must_use]
pub const fn map_keyboard_hook_mode(mode: KeyboardHookMode) -> i32 {
    match mode {
        KeyboardHookMode::OnLocalComputer => 0,
        KeyboardHookMode::OnRemoteComputer => 1,
        KeyboardHookMode::OnlyWhenFullScreen => 2,
    }
}

/// 缩放与 `SmartSizing` 互斥状态切换抽象（便于在纯 Rust 单元测试中验证回滚行为）。
pub trait ZoomSettingsAccess {
    fn smart_sizing(&self) -> Result<bool, RdpError>;
    fn set_smart_sizing(&mut self, enabled: bool) -> Result<(), RdpError>;
    fn zoom_level(&self) -> Result<u16, RdpError>;
    fn set_zoom_level(&mut self, zoom: u16) -> Result<(), RdpError>;
}

/// 读取当前等效缩放倍率（`SmartSizing` 开启时返回 `0`，否则返回 `ZoomLevel`）。
pub fn current_zoom_mode<T: ZoomSettingsAccess + ?Sized>(access: &T) -> Result<u16, RdpError> {
    if access.smart_sizing()? {
        Ok(0)
    } else {
        access.zoom_level()
    }
}

/// 安全切换 `SmartSizing` 与 `ZoomLevel`（严格规避互斥写入冲突，并在中途失败时自动回滚至原状态）。
pub fn apply_zoom_mode<T: ZoomSettingsAccess + ?Sized>(
    access: &mut T,
    zoom: u16,
) -> Result<(), RdpError> {
    if !is_valid_zoom_level(zoom) {
        return Err(RdpError::InvalidConfig(format!(
            "不支持的画布显示倍率: {zoom}%（仅支持 0/50/75/100/125/150/200）"
        )));
    }
    let before = current_zoom_mode(access)?;
    if let Err(err) = write_zoom_mode(access, zoom) {
        if let Err(restore_err) = write_zoom_mode(access, before) {
            return Err(RdpError::Com(format!(
                "切换显示倍率失败（{err}），且恢复原模式失败（{restore_err}）"
            )));
        }
        return Err(err);
    }
    Ok(())
}

fn write_zoom_mode<T: ZoomSettingsAccess + ?Sized>(
    access: &mut T,
    zoom: u16,
) -> Result<(), RdpError> {
    let smart = access.smart_sizing()?;
    if smart && zoom == 0 {
        return Ok(());
    }
    if smart {
        access.set_smart_sizing(false)?;
    }
    let current = access.zoom_level()?;
    let target = if zoom == 0 { 100 } else { zoom };
    if current != target {
        access.set_zoom_level(target)?;
    }
    if zoom == 0 {
        access.set_smart_sizing(true)?;
    }
    Ok(())
}

/// `mstscax.dll` 控件版本标识。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MstscaxClientVersion {
    /// `MsRdpClient10NotSafeForScripting` (`{A0C63C30-F08D-4AB4-907C-34905D770C7D}`)
    Client10,
    /// `MsRdpClient9NotSafeForScripting` (`{8B918B82-7985-4C24-89DF-C33AD2BBFBCD}`)
    Client9,
    /// `MsRdpClient8NotSafeForScripting` (`{A3BC03A0-041D-42E3-AD22-882B7865C9C5}`)
    Client8,
}

impl MstscaxClientVersion {
    /// 返回版本可读标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client10 => "MsRdpClient10NotSafeForScripting",
            Self::Client9 => "MsRdpClient9NotSafeForScripting",
            Self::Client8 => "MsRdpClient8NotSafeForScripting",
        }
    }

    /// 是否支持 `UpdateSessionDisplaySettings` 动态分辨率调整接口。
    #[must_use]
    pub const fn supports_dynamic_display(self) -> bool {
        matches!(self, Self::Client10 | Self::Client9)
    }
}

/// `mstscax.dll` COM 连接点事件（来自 `IMsTscAxEvents`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MstscaxEvent {
    Connecting,
    Connected,
    LoginComplete,
    Disconnected {
        reason_code: i32,
    },
    EnterFullScreenMode,
    LeaveFullScreenMode,
    RequestGoFullScreen,
    RequestLeaveFullScreen,
    FatalError {
        error_code: i32,
    },
    Warning {
        warning_code: i32,
    },
    RemoteDesktopSizeChange {
        width: u16,
        height: u16,
    },
    RequestContainerMinimize,
    AutoReconnecting {
        disconnect_reason: i32,
        attempt_count: i32,
    },
    LogonError {
        error_code: i32,
    },
    AutoReconnected,
}

/// [`probe_mstscax_com`] 探针验证报告。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MstscaxProbeReport {
    /// 实际加载成功的 ActiveX 版本。
    pub client_version: MstscaxClientVersion,
    /// `EnableCredSspSupport` 回读确认已启用。
    pub nla_enabled: bool,
    /// `AuthenticationLevel` 回读值（应为 `2`）。
    pub authentication_level: u32,
    /// `PublicMode` 回读值（应为 `false` 以支持原生证书记忆）。
    pub public_mode: bool,
    /// 位图持久缓存与活动缓存是否全部确认为 `0`。
    pub disk_bitmap_cache_disabled: bool,
    /// `IMsRdpClientNonScriptable5` 全部 4 项凭据保存/弹窗提示开关是否回读全为 `0`。
    pub credential_restrictions_verified: bool,
    /// `IMsRdpExtendedSettings` `DesktopScaleFactor` 与 `DeviceScaleFactor` 写入与回读是否通过。
    pub extended_settings_verified: bool,
}

/// 将 Windows `mstscax.dll` `OnDisconnected` 断开原因码映射为简洁中文说明。
#[must_use]
pub fn disconnect_reason_message(code: i32) -> String {
    match code {
        0 => "远程桌面连接未建立".to_owned(),
        1 => "已由本地主动断开连接".to_owned(),
        2 => "远程主机已结束本次会话".to_owned(),
        3 => "远程管理员已注销或断开此会话".to_owned(),
        260 => "无法解析目标主机域名，请检查主机地址或网络设置".to_owned(),
        262 => "本机内存不足，无法维持远程连接".to_owned(),
        264 => "连接目标主机超时，请检查网络、防火墙或代理配置".to_owned(),
        516 => "无法连接到目标主机 RDP 端口（连接被拒绝或不可达）".to_owned(),
        520 => "目标主机名称解析失败".to_owned(),
        772 => "底层网络发送失败，连接已中断".to_owned(),
        1028 => "底层网络接收失败，连接已中断".to_owned(),
        1286 => "无效的远程桌面加密方式".to_owned(),
        1796 => "超时未收到远程主机响应".to_owned(),
        2055 => "远程身份验证失败，请检查用户名、域名或密码".to_owned(),
        2308 => "底层套接字连接意外关闭".to_owned(),
        2566 => "安全层内部错误".to_owned(),
        2822 => "远程桌面加密会话出现异常".to_owned(),
        2825 => "远程计算机要求启用网络级别身份验证（NLA / CredSSP）".to_owned(),
        3078 => "TLS 解密或服务器证书校验失败（用户取消或证书不受信任）".to_owned(),
        3334 => "目标主机由于策略限制拒绝当前连接".to_owned(),
        3847 => "用户账户密码已过期，请在远程主机修改密码".to_owned(),
        _ => format!("远程桌面连接已断开（错误码 {code}）"),
    }
}

/// 校验非敏感会话参数合法性（跨平台可单测）。
pub fn validate_session_config(
    config: &RdpSessionConfig,
    connect_host: &str,
    connect_port: u16,
) -> Result<(u16, u16, u8), RdpError> {
    if connect_host.trim().is_empty() {
        return Err(RdpError::InvalidConfig("RDP 目标地址不能为空".to_owned()));
    }
    if connect_port == 0 {
        return Err(RdpError::InvalidConfig("RDP 目标端口不能为 0".to_owned()));
    }
    let depth = config.options.color_depth.bits();
    if !matches!(depth, 8 | 15 | 16 | 24 | 32) {
        return Err(RdpError::InvalidConfig(format!(
            "不支持的 RDP 色彩深度: {depth}"
        )));
    }
    let (width, height) = if config.options.width == 0 || config.options.height == 0 {
        (1280, 720)
    } else {
        normalize_rdp_dimensions(config.options.width, config.options.height)
    };
    Ok((width, height, depth))
}

#[cfg(windows)]
mod imp {
    use std::cell::{Cell, RefCell};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicU32, Ordering, compiler_fence};

    use owncore_crypto::SecretString;
    use owncore_protocol::{NetworkSpeedProfile, RdpOptions, RdpSessionConfig};
    use uuid::Uuid;
    use zeroize::{Zeroize as _, Zeroizing};

    use super::{
        ALLOWED_DESKTOP_SCALE_FACTORS, E_UNEXPECTED, FIXED_DEVICE_SCALE_FACTOR,
        MstscaxClientVersion, MstscaxConfigureOptions, MstscaxEvent, MstscaxProbeReport,
        ZoomSettingsAccess, apply_zoom_mode, current_zoom_mode, is_valid_zoom_level,
        map_audio_mode, map_keyboard_hook_mode, map_network_profile,
        normalize_desktop_scale_factor, normalize_rdp_dimensions, validate_session_config,
    };
    use crate::RdpError;

    // ------------------------------------------------------------------------
    // Win32 / COM 基础常量与类型
    // ------------------------------------------------------------------------

    pub type Hresult = i32;

    pub const S_OK: Hresult = 0;
    pub const S_FALSE: Hresult = 1;
    const E_NOTIMPL: Hresult = 0x8000_4001u32 as i32;
    const E_NOINTERFACE: Hresult = 0x8000_4002u32 as i32;
    const E_POINTER: Hresult = 0x8000_4003u32 as i32;
    const E_INVALIDARG: Hresult = 0x8007_0057u32 as i32;
    const DISP_E_MEMBERNOTFOUND: Hresult = 0x8002_0003u32 as i32;
    const DISP_E_UNKNOWNNAME: Hresult = 0x8002_0006u32 as i32;
    const DISP_E_EXCEPTION: Hresult = 0x8002_0009u32 as i32;

    const CLSCTX_INPROC_SERVER: u32 = 1;
    const OLECLOSE_NOSAVE: u32 = 1;
    const OLEIVERB_INPLACEACTIVATE: i32 = -5;

    const DISPATCH_METHOD: u16 = 1;
    const DISPATCH_PROPERTYGET: u16 = 2;
    const DISPATCH_PROPERTYPUT: u16 = 4;
    const DISPID_PROPERTYPUT: i32 = -3;
    const LOCALE_USER_DEFAULT: u32 = 0x0400;

    const VT_EMPTY: u16 = 0;
    const VT_I2: u16 = 2;
    const VT_I4: u16 = 3;
    const VT_BSTR: u16 = 8;
    const VT_DISPATCH: u16 = 9;
    const VT_BOOL: u16 = 11;
    const VT_UI2: u16 = 18;
    const VT_UI4: u16 = 19;
    const VT_I8: u16 = 20;
    const VT_UI8: u16 = 21;
    const VT_INT: u16 = 22;
    const VT_UINT: u16 = 23;

    const VARIANT_TRUE: i16 = -1;
    const VARIANT_FALSE: i16 = 0;

    /// `AuthenticationLevel = 2`：验证服务器证书，不受信任时由 Windows 原生弹窗确认。
    const RDP_AUTHENTICATION_PROMPT: u32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    impl Guid {
        pub const fn from_values(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
            Self {
                data1: d1,
                data2: d2,
                data3: d3,
                data4: d4,
            }
        }
    }

    const GUID_NULL: Guid = Guid::from_values(0, 0, 0, [0; 8]);

    // CLSIDs（优先 Client10 -> 回退 Client9 -> Client8）
    const CLSID_MS_RDP_CLIENT_10: Guid = Guid::from_values(
        0xA0C6_3C30,
        0xF08D,
        0x4AB4,
        [0x90, 0x7C, 0x34, 0x90, 0x5D, 0x77, 0x0C, 0x7D],
    );
    const CLSID_MS_RDP_CLIENT_9: Guid = Guid::from_values(
        0x8B91_8B82,
        0x7985,
        0x4C24,
        [0x89, 0xDF, 0xC3, 0x3A, 0xD2, 0xBB, 0xFB, 0xCD],
    );
    const CLSID_MS_RDP_CLIENT_8: Guid = Guid::from_values(
        0xA3BC_03A0,
        0x041D,
        0x42E3,
        [0xAD, 0x22, 0x88, 0x2B, 0x78, 0x65, 0xC9, 0xC5],
    );

    // 标准 COM / OLE IIDs
    const IID_IUNKNOWN: Guid = Guid::from_values(
        0x0000_0000,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IDISPATCH: Guid = Guid::from_values(
        0x0002_0400,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_OBJECT: Guid = Guid::from_values(
        0x0000_0112,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_IN_PLACE_OBJECT: Guid = Guid::from_values(
        0x0000_0113,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_WINDOW: Guid = Guid::from_values(
        0x0000_0114,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_IN_PLACE_FRAME: Guid = Guid::from_values(
        0x0000_0116,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_IN_PLACE_ACTIVE_OBJECT: Guid = Guid::from_values(
        0x0000_0117,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_CLIENT_SITE: Guid = Guid::from_values(
        0x0000_0118,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IOLE_IN_PLACE_SITE: Guid = Guid::from_values(
        0x0000_0119,
        0x0000,
        0x0000,
        [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    );
    const IID_IPERSIST_STREAM_INIT: Guid = Guid::from_values(
        0x7FD5_2380,
        0x4E07,
        0x101B,
        [0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13],
    );
    const IID_ICONNECTION_POINT_CONTAINER: Guid = Guid::from_values(
        0xB196_B284,
        0xBAB4,
        0x101A,
        [0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07],
    );

    // mstscax.dll 专用接口 IIDs（全部与系统 mstscax.dll TypeLib 实测核对）
    const IID_IMS_TSC_AX_EVENTS: Guid = Guid::from_values(
        0x336D_5562,
        0xEFA8,
        0x482E,
        [0x8C, 0xB3, 0xC5, 0xC0, 0xFC, 0x7A, 0x7D, 0xB6],
    );
    const IID_IMS_TSC_NON_SCRIPTABLE: Guid = Guid::from_values(
        0xC1E6_743A,
        0x41C1,
        0x4A74,
        [0x83, 0x2A, 0x0D, 0xD0, 0x6C, 0x1C, 0x7A, 0x0E],
    );
    const IID_IMS_RDP_CLIENT_NON_SCRIPTABLE: Guid = Guid::from_values(
        0x2F07_9C4C,
        0x87B2,
        0x4AFD,
        [0x97, 0xAB, 0x20, 0xCD, 0xB4, 0x30, 0x38, 0xAE],
    );
    const IID_IMS_RDP_CLIENT_NON_SCRIPTABLE5: Guid = Guid::from_values(
        0x4F69_96D5,
        0xD7B1,
        0x412C,
        [0xB0, 0xFF, 0x06, 0x37, 0x18, 0x56, 0x69, 0x07],
    );
    /// `IMsRdpExtendedSettings`（与 Windows `mstscax.dll` TypeLib 严格一致）。
    const IID_IMS_RDP_EXTENDED_SETTINGS: Guid = Guid::from_values(
        0x302D_8188,
        0x0052,
        0x4807,
        [0x80, 0x6A, 0x36, 0x2B, 0x62, 0x8F, 0x9A, 0xC5],
    );

    /// `IMsRdpClientNonScriptable5` 4 项凭据保护槽位（按系统 TypeLib 核对）。
    const CREDENTIAL_RESTRICTIONS: [(&str, usize, usize); 4] = [
        ("PromptForCredentials", 19, 20),
        ("AllowCredentialSaving", 45, 46),
        ("PromptForCredsOnClient", 47, 48),
        ("AllowPromptingForCredentials", 63, 64),
    ];

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct WinRect {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct WinPoint {
        pub x: i32,
        pub y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct WinSize {
        pub cx: i32,
        pub cy: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub struct WinMsg {
        pub hwnd: isize,
        pub message: u32,
        pub w_param: usize,
        pub l_param: isize,
        pub time: u32,
        pub pt: WinPoint,
    }

    #[repr(C)]
    struct OleInPlaceFrameInfo {
        cb: u32,
        f_mdi_app: i32,
        hwnd_frame: isize,
        haccel: isize,
        c_accel_entries: u32,
    }

    /// Windows `VARIANT`（64 位 24 字节，32 位 16 字节）。
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Variant {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        data: [usize; 2],
    }

    impl Variant {
        const fn empty() -> Self {
            Self {
                vt: VT_EMPTY,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                data: [0, 0],
            }
        }

        fn from_i32(val: i32) -> Self {
            let mut v = Self::empty();
            v.vt = VT_I4;
            // SAFETY: `data` 起始对齐且容量 >= 4 字节。
            unsafe {
                *(v.data.as_mut_ptr().cast::<i32>()) = val;
            }
            v
        }

        fn from_u32(val: u32) -> Self {
            let mut v = Self::empty();
            v.vt = VT_UI4;
            // SAFETY: `data` 起始对齐且容量 >= 4 字节。
            unsafe {
                *(v.data.as_mut_ptr().cast::<u32>()) = val;
            }
            v
        }

        fn from_bool(val: bool) -> Self {
            let mut v = Self::empty();
            v.vt = VT_BOOL;
            // SAFETY: `data` 起始对齐且容量 >= 2 字节。
            unsafe {
                *(v.data.as_mut_ptr().cast::<i16>()) =
                    if val { VARIANT_TRUE } else { VARIANT_FALSE };
            }
            v
        }

        fn from_bstr_raw(bstr: *mut u16) -> Self {
            let mut v = Self::empty();
            v.vt = VT_BSTR;
            v.data[0] = bstr as usize;
            v
        }

        fn as_i64(&self) -> Result<i64, RdpError> {
            let base = self.data.as_ptr();
            // SAFETY: 根据 `vt` 标签读取对应 union 字段，字段大小均不超过 `data` 容量。
            unsafe {
                match self.vt {
                    VT_I2 => Ok(i64::from(*base.cast::<i16>())),
                    VT_I4 | VT_INT => Ok(i64::from(*base.cast::<i32>())),
                    VT_UI2 => Ok(i64::from(*base.cast::<u16>())),
                    VT_UI4 | VT_UINT => Ok(i64::from(*base.cast::<u32>())),
                    VT_I8 => Ok(*base.cast::<i64>()),
                    VT_UI8 => Ok(*base.cast::<u64>() as i64),
                    VT_BOOL => Ok(if *base.cast::<i16>() != 0 { 1 } else { 0 }),
                    other => Err(RdpError::Com(format!(
                        "期望数值型 VARIANT，实际 vt={other}"
                    ))),
                }
            }
        }

        fn as_bstr_string(&self) -> Option<String> {
            if self.vt != VT_BSTR {
                return None;
            }
            let ptr = self.data[0] as *const u16;
            if ptr.is_null() {
                return Some(String::new());
            }
            // SAFETY: `ptr` 为有效的 Windows BSTR。
            let len_u16 = unsafe { SysStringLen(ptr) } as usize;
            if len_u16 == 0 {
                return Some(String::new());
            }
            // SAFETY: `ptr` 指向至少 `len_u16` 个 UTF-16 码元。
            let slice = unsafe { std::slice::from_raw_parts(ptr, len_u16) };
            Some(String::from_utf16_lossy(slice))
        }
    }

    struct OwnedVariant(Variant);

    impl OwnedVariant {
        fn empty() -> Self {
            let mut v = Variant::empty();
            // SAFETY: 初始化标准 Windows VARIANT。
            unsafe { VariantInit(&mut v) };
            Self(v)
        }

        fn from_i32(val: i32) -> Self {
            Self(Variant::from_i32(val))
        }

        fn from_u32(val: u32) -> Self {
            Self(Variant::from_u32(val))
        }

        fn from_bool(val: bool) -> Self {
            Self(Variant::from_bool(val))
        }

        fn from_str(s: &str) -> Result<Self, RdpError> {
            let utf16: Vec<u16> = s.encode_utf16().collect();
            let ptr = if utf16.is_empty() {
                // SAFETY: 分配空 BSTR。
                unsafe { SysAllocStringLen(null(), 0) }
            } else {
                // SAFETY: `utf16` 有效且长度匹配。
                unsafe { SysAllocStringLen(utf16.as_ptr(), utf16.len() as u32) }
            };
            if ptr.is_null() {
                return Err(RdpError::Com("SysAllocStringLen 分配 BSTR 失败".to_owned()));
            }
            Ok(Self(Variant::from_bstr_raw(ptr)))
        }

        fn as_i64(&self) -> Result<i64, RdpError> {
            self.0.as_i64()
        }

        fn as_bool(&self) -> Result<bool, RdpError> {
            Ok(self.0.as_i64()? != 0)
        }

        fn as_dispatch(&self) -> Result<ComPtr, RdpError> {
            if self.0.vt != VT_DISPATCH {
                return Err(RdpError::Com(format!(
                    "期望 VT_DISPATCH 属性，实际 vt={}",
                    self.0.vt
                )));
            }
            let raw = self.0.data[0] as *mut c_void;
            if raw.is_null() {
                return Err(RdpError::Com("COM IDispatch 属性为空指针".to_owned()));
            }
            // SAFETY: 克隆独立的 COM 引用计数，避免 `OwnedVariant::drop` 提前释放。
            unsafe {
                com_add_ref(raw);
            }
            Ok(ComPtr(raw))
        }
    }

    impl Drop for OwnedVariant {
        fn drop(&mut self) {
            // SAFETY: `self.0` 始终为合法初始化的 `Variant`。
            unsafe {
                let _ = VariantClear(&mut self.0);
            }
        }
    }

    #[repr(C)]
    struct DispParams {
        rgvarg: *mut Variant,
        rgdispid_named_args: *mut i32,
        c_args: u32,
        c_named_args: u32,
    }

    #[repr(C)]
    struct ExcepInfo {
        w_code: u16,
        w_reserved: u16,
        bstr_source: *mut u16,
        bstr_description: *mut u16,
        bstr_help_file: *mut u16,
        dw_help_context: u32,
        pv_reserved: *mut c_void,
        pfn_deferred_fill_in: *mut c_void,
        scode: Hresult,
    }

    impl ExcepInfo {
        const fn zeroed() -> Self {
            Self {
                w_code: 0,
                w_reserved: 0,
                bstr_source: null_mut(),
                bstr_description: null_mut(),
                bstr_help_file: null_mut(),
                dw_help_context: 0,
                pv_reserved: null_mut(),
                pfn_deferred_fill_in: null_mut(),
                scode: 0,
            }
        }

        fn free_bstrs(&mut self) {
            // SAFETY: 若 COM Invoke 写入了 BSTR 字段，由调用方负责释放。
            unsafe {
                if !self.bstr_source.is_null() {
                    SysFreeString(self.bstr_source);
                    self.bstr_source = null_mut();
                }
                if !self.bstr_description.is_null() {
                    SysFreeString(self.bstr_description);
                    self.bstr_description = null_mut();
                }
                if !self.bstr_help_file.is_null() {
                    SysFreeString(self.bstr_help_file);
                    self.bstr_help_file = null_mut();
                }
            }
        }
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        pub fn OleInitialize(pv_reserved: *mut c_void) -> Hresult;
        pub fn OleUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> Hresult;
        fn OleSetContainedObject(p_unknown: *mut c_void, f_contained: i32) -> Hresult;
    }

    #[link(name = "oleaut32")]
    unsafe extern "system" {
        fn SysAllocStringLen(str_in: *const u16, ui: u32) -> *mut u16;
        fn SysFreeString(bstr: *mut u16);
        fn SysStringByteLen(bstr: *const u16) -> u32;
        fn SysStringLen(bstr: *const u16) -> u32;
        fn VariantInit(pvarg: *mut Variant);
        fn VariantClear(pvarg: *mut Variant) -> Hresult;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetFocus(hwnd: isize) -> isize;
        fn GetClientRect(hwnd: isize, lp_rect: *mut WinRect) -> i32;
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            hwnd_parent: isize,
            h_menu: isize,
            h_instance: isize,
            lp_param: *mut c_void,
        ) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    // ------------------------------------------------------------------------
    // 轻量 RAII COM 指针封装与底层 VTable 调用助手
    // ------------------------------------------------------------------------

    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn as_raw(&self) -> *mut c_void {
            self.0
        }

        fn query_interface(&self, iid: &Guid) -> Result<Self, RdpError> {
            let mut out: *mut c_void = null_mut();
            // SAFETY: `self.0` 为有效 COM 接口指针，slot 0 为 `IUnknown::QueryInterface`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> Hresult = std::mem::transmute(vtable_slot(self.0, 0));
                fn_ptr(self.0, iid, &mut out)
            };
            if hr < 0 || out.is_null() {
                return Err(RdpError::Com(format!(
                    "COM QueryInterface 失败（HRESULT 0x{:08X}）",
                    hr as u32
                )));
            }
            Ok(Self(out))
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` 持有独立 COM 引用计数。
                unsafe {
                    com_release(self.0);
                }
                self.0 = null_mut();
            }
        }
    }

    unsafe fn vtable_slot(obj: *mut c_void, slot: usize) -> *const c_void {
        // SAFETY: 调用方保证 `obj` 非空且指向符合 COM ABI 的对象（首字段为 vtable 指针）。
        unsafe {
            let vtbl = *(obj.cast::<*const *const c_void>());
            *vtbl.add(slot)
        }
    }

    unsafe fn com_add_ref(obj: *mut c_void) -> u32 {
        // SAFETY: slot 1 为 `IUnknown::AddRef`。
        unsafe {
            let fn_ptr: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_slot(obj, 1));
            fn_ptr(obj)
        }
    }

    unsafe fn com_release(obj: *mut c_void) -> u32 {
        // SAFETY: slot 2 为 `IUnknown::Release`。
        unsafe {
            let fn_ptr: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(vtable_slot(obj, 2));
            fn_ptr(obj)
        }
    }

    fn check_hr(hr: Hresult, context: &str) -> Result<(), RdpError> {
        if hr < 0 {
            Err(RdpError::Com(format!(
                "{context} 失败（HRESULT 0x{:08X}）",
                hr as u32
            )))
        } else {
            Ok(())
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    // ------------------------------------------------------------------------
    // IDispatch 属性与方法调用封装
    // ------------------------------------------------------------------------

    fn dispatch_get_id(disp: &ComPtr, name: &str) -> Result<i32, RdpError> {
        let wide = to_wide_null(name);
        let name_ptr = wide.as_ptr();
        let mut dispid: i32 = 0;
        // SAFETY: `IDispatch` slot 5 为 `GetIDsOfNames`。
        let hr = unsafe {
            let fn_ptr: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *const *const u16,
                u32,
                u32,
                *mut i32,
            ) -> Hresult = std::mem::transmute(vtable_slot(disp.as_raw(), 5));
            fn_ptr(
                disp.as_raw(),
                &GUID_NULL,
                &name_ptr,
                1,
                LOCALE_USER_DEFAULT,
                &mut dispid,
            )
        };
        check_hr(hr, &format!("解析 IDispatch 成员 '{name}'"))?;
        Ok(dispid)
    }

    fn dispatch_put_property(
        disp: &ComPtr,
        name: &str,
        value: OwnedVariant,
    ) -> Result<(), RdpError> {
        let dispid = dispatch_get_id(disp, name)?;
        let mut arg = value.0;
        let mut named = DISPID_PROPERTYPUT;
        let mut params = DispParams {
            rgvarg: &mut arg,
            rgdispid_named_args: &mut named,
            c_args: 1,
            c_named_args: 1,
        };
        // SAFETY: `IDispatch` slot 6 为 `Invoke`；`value` 在调用结束前存活并由 Drop 释放。
        let hr = unsafe {
            let fn_ptr: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *const Guid,
                u32,
                u16,
                *mut DispParams,
                *mut Variant,
                *mut ExcepInfo,
                *mut u32,
            ) -> Hresult = std::mem::transmute(vtable_slot(disp.as_raw(), 6));
            fn_ptr(
                disp.as_raw(),
                dispid,
                &GUID_NULL,
                LOCALE_USER_DEFAULT,
                DISPATCH_PROPERTYPUT,
                &mut params,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        drop(value);
        check_hr(hr, &format!("写入 RDP 属性 '{name}'"))
    }

    fn dispatch_get_property(disp: &ComPtr, name: &str) -> Result<OwnedVariant, RdpError> {
        let dispid = dispatch_get_id(disp, name)?;
        let mut params = DispParams {
            rgvarg: null_mut(),
            rgdispid_named_args: null_mut(),
            c_args: 0,
            c_named_args: 0,
        };
        let mut result = OwnedVariant::empty();
        // SAFETY: `IDispatch` slot 6 为 `Invoke`。
        let hr = unsafe {
            let fn_ptr: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *const Guid,
                u32,
                u16,
                *mut DispParams,
                *mut Variant,
                *mut ExcepInfo,
                *mut u32,
            ) -> Hresult = std::mem::transmute(vtable_slot(disp.as_raw(), 6));
            fn_ptr(
                disp.as_raw(),
                dispid,
                &GUID_NULL,
                LOCALE_USER_DEFAULT,
                DISPATCH_PROPERTYGET,
                &mut params,
                &mut result.0,
                null_mut(),
                null_mut(),
            )
        };
        check_hr(hr, &format!("读取 RDP 属性 '{name}'"))?;
        Ok(result)
    }

    fn dispatch_call_method_hr(
        disp: &ComPtr,
        name: &str,
        args_logical_order: &[OwnedVariant],
    ) -> Result<OwnedVariant, Hresult> {
        let wide = to_wide_null(name);
        let name_ptr = wide.as_ptr();
        let mut dispid: i32 = 0;
        // SAFETY: `IDispatch` slot 5 为 `GetIDsOfNames`。
        let hr_id = unsafe {
            let fn_ptr: unsafe extern "system" fn(
                *mut c_void,
                *const Guid,
                *const *const u16,
                u32,
                u32,
                *mut i32,
            ) -> Hresult = std::mem::transmute(vtable_slot(disp.as_raw(), 5));
            fn_ptr(
                disp.as_raw(),
                &GUID_NULL,
                &name_ptr,
                1,
                LOCALE_USER_DEFAULT,
                &mut dispid,
            )
        };
        if hr_id < 0 {
            return Err(hr_id);
        }

        // COM Automation 约定：`DISPPARAMS.rgvarg` 须按实参逆序排列。
        let mut reversed: Vec<Variant> = args_logical_order.iter().rev().map(|v| v.0).collect();
        let mut params = DispParams {
            rgvarg: if reversed.is_empty() {
                null_mut()
            } else {
                reversed.as_mut_ptr()
            },
            rgdispid_named_args: null_mut(),
            c_args: reversed.len() as u32,
            c_named_args: 0,
        };
        let mut result = OwnedVariant::empty();
        let mut excep = ExcepInfo::zeroed();
        // SAFETY: `IDispatch::Invoke` 只借用 `reversed` 中实参副本，所有权仍归 `args_logical_order`。
        let hr = unsafe {
            let fn_ptr: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *const Guid,
                u32,
                u16,
                *mut DispParams,
                *mut Variant,
                *mut ExcepInfo,
                *mut u32,
            ) -> Hresult = std::mem::transmute(vtable_slot(disp.as_raw(), 6));
            fn_ptr(
                disp.as_raw(),
                dispid,
                &GUID_NULL,
                LOCALE_USER_DEFAULT,
                DISPATCH_METHOD,
                &mut params,
                &mut result.0,
                &mut excep,
                null_mut(),
            )
        };
        let effective_hr = if hr == DISP_E_EXCEPTION && excep.scode < 0 {
            excep.scode
        } else {
            hr
        };
        excep.free_bstrs();
        if effective_hr < 0 {
            Err(effective_hr)
        } else {
            Ok(result)
        }
    }

    fn dispatch_call_method(
        disp: &ComPtr,
        name: &str,
        args_logical_order: &[OwnedVariant],
    ) -> Result<OwnedVariant, RdpError> {
        match dispatch_call_method_hr(disp, name, args_logical_order) {
            Ok(val) => Ok(val),
            Err(hr) => {
                check_hr(hr, &format!("调用 RDP 方法 '{name}'"))?;
                unreachable!()
            }
        }
    }

    // ------------------------------------------------------------------------
    // 手写 #[repr(C)] ActiveX 宿主站点 COM VTable 实现
    // ------------------------------------------------------------------------

    #[repr(C)]
    struct ComSubObject {
        vtable: *const *const c_void,
        owner: *mut ComSiteInner,
    }

    type EventCallback = Box<dyn FnMut(MstscaxEvent)>;

    struct ComSiteInner {
        site: ComSubObject,
        in_place_site: ComSubObject,
        in_place_frame: ComSubObject,
        ambient_dispatch: ComSubObject,
        events_dispatch: ComSubObject,
        ref_count: AtomicU32,
        hwnd: isize,
        bounds: Cell<WinRect>,
        on_event: RefCell<Option<EventCallback>>,
    }

    #[repr(C)]
    struct OleClientSiteVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        save_object: unsafe extern "system" fn(*mut c_void) -> Hresult,
        get_moniker: unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> Hresult,
        get_container: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> Hresult,
        show_object: unsafe extern "system" fn(*mut c_void) -> Hresult,
        on_show_window: unsafe extern "system" fn(*mut c_void, i32) -> Hresult,
        request_new_object_layout: unsafe extern "system" fn(*mut c_void) -> Hresult,
    }

    #[repr(C)]
    struct OleInPlaceSiteVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_window: unsafe extern "system" fn(*mut c_void, *mut isize) -> Hresult,
        context_sensitive_help: unsafe extern "system" fn(*mut c_void, i32) -> Hresult,
        can_in_place_activate: unsafe extern "system" fn(*mut c_void) -> Hresult,
        on_in_place_activate: unsafe extern "system" fn(*mut c_void) -> Hresult,
        on_ui_activate: unsafe extern "system" fn(*mut c_void) -> Hresult,
        get_window_context: unsafe extern "system" fn(
            *mut c_void,
            *mut *mut c_void,
            *mut *mut c_void,
            *mut WinRect,
            *mut WinRect,
            *mut OleInPlaceFrameInfo,
        ) -> Hresult,
        scroll: unsafe extern "system" fn(*mut c_void, WinSize) -> Hresult,
        on_ui_deactivate: unsafe extern "system" fn(*mut c_void, i32) -> Hresult,
        on_in_place_deactivate: unsafe extern "system" fn(*mut c_void) -> Hresult,
        discard_undo_state: unsafe extern "system" fn(*mut c_void) -> Hresult,
        deactivate_and_undo: unsafe extern "system" fn(*mut c_void) -> Hresult,
        on_pos_rect_change: unsafe extern "system" fn(*mut c_void, *const WinRect) -> Hresult,
    }

    #[repr(C)]
    struct OleInPlaceFrameVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_window: unsafe extern "system" fn(*mut c_void, *mut isize) -> Hresult,
        context_sensitive_help: unsafe extern "system" fn(*mut c_void, i32) -> Hresult,
        get_border: unsafe extern "system" fn(*mut c_void, *mut WinRect) -> Hresult,
        request_border_space: unsafe extern "system" fn(*mut c_void, *const WinRect) -> Hresult,
        set_border_space: unsafe extern "system" fn(*mut c_void, *const WinRect) -> Hresult,
        set_active_object:
            unsafe extern "system" fn(*mut c_void, *mut c_void, *const u16) -> Hresult,
        insert_menus: unsafe extern "system" fn(*mut c_void, isize, *mut c_void) -> Hresult,
        set_menu: unsafe extern "system" fn(*mut c_void, isize, isize, isize) -> Hresult,
        remove_menus: unsafe extern "system" fn(*mut c_void, isize) -> Hresult,
        set_status_text: unsafe extern "system" fn(*mut c_void, *const u16) -> Hresult,
        enable_modeless: unsafe extern "system" fn(*mut c_void, i32) -> Hresult,
        translate_accelerator:
            unsafe extern "system" fn(*mut c_void, *const WinMsg, u16) -> Hresult,
    }

    #[repr(C)]
    struct DispatchSinkVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> Hresult,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_type_info_count: unsafe extern "system" fn(*mut c_void, *mut u32) -> Hresult,
        get_type_info:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> Hresult,
        get_ids_of_names: unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            *const *const u16,
            u32,
            u32,
            *mut i32,
        ) -> Hresult,
        invoke: unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const Guid,
            u32,
            u16,
            *const DispParams,
            *mut Variant,
            *mut ExcepInfo,
            *mut u32,
        ) -> Hresult,
    }

    static SITE_VTBL: OleClientSiteVtbl = OleClientSiteVtbl {
        query_interface: com_site_query_interface,
        add_ref: com_site_add_ref,
        release: com_site_release,
        save_object: com_not_impl_1,
        get_moniker: com_not_impl_get_moniker,
        get_container: com_site_get_container,
        show_object: com_ok_1,
        on_show_window: com_ok_i32,
        request_new_object_layout: com_not_impl_1,
    };

    static IN_PLACE_SITE_VTBL: OleInPlaceSiteVtbl = OleInPlaceSiteVtbl {
        query_interface: com_site_query_interface,
        add_ref: com_site_add_ref,
        release: com_site_release,
        get_window: com_site_get_window,
        context_sensitive_help: com_not_impl_i32,
        can_in_place_activate: com_ok_1,
        on_in_place_activate: com_ok_1,
        on_ui_activate: com_ok_1,
        get_window_context: com_site_get_window_context,
        scroll: com_not_impl_scroll,
        on_ui_deactivate: com_ok_i32,
        on_in_place_deactivate: com_ok_1,
        discard_undo_state: com_ok_1,
        deactivate_and_undo: com_not_impl_1,
        on_pos_rect_change: com_ok_rect,
    };

    static IN_PLACE_FRAME_VTBL: OleInPlaceFrameVtbl = OleInPlaceFrameVtbl {
        query_interface: com_site_query_interface,
        add_ref: com_site_add_ref,
        release: com_site_release,
        get_window: com_site_get_window,
        context_sensitive_help: com_not_impl_i32,
        get_border: com_not_impl_rect_mut,
        request_border_space: com_not_impl_rect,
        set_border_space: com_ok_rect,
        set_active_object: com_ok_set_active_object,
        insert_menus: com_not_impl_insert_menus,
        set_menu: com_ok_set_menu,
        remove_menus: com_ok_isize,
        set_status_text: com_ok_wstr,
        enable_modeless: com_ok_i32,
        translate_accelerator: com_frame_translate_accelerator,
    };

    static AMBIENT_VTBL: DispatchSinkVtbl = DispatchSinkVtbl {
        query_interface: com_site_query_interface,
        add_ref: com_site_add_ref,
        release: com_site_release,
        get_type_info_count: com_disp_get_type_info_count,
        get_type_info: com_disp_get_type_info,
        get_ids_of_names: com_disp_get_ids_of_names,
        invoke: com_ambient_invoke,
    };

    static EVENTS_VTBL: DispatchSinkVtbl = DispatchSinkVtbl {
        query_interface: com_site_query_interface,
        add_ref: com_site_add_ref,
        release: com_site_release,
        get_type_info_count: com_disp_get_type_info_count,
        get_type_info: com_disp_get_type_info,
        get_ids_of_names: com_disp_get_ids_of_names,
        invoke: com_events_invoke,
    };

    unsafe fn owner_from_sub(this: *mut c_void) -> *mut ComSiteInner {
        // SAFETY: `this` 指向 `ComSiteInner` 内嵌的 `ComSubObject` 字段。
        unsafe { (*this.cast::<ComSubObject>()).owner }
    }

    unsafe extern "system" fn com_site_query_interface(
        this: *mut c_void,
        riid: *const Guid,
        ppv: *mut *mut c_void,
    ) -> Hresult {
        if ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: `ppv` 非空。
        unsafe { *ppv = null_mut() };
        if this.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }
        // SAFETY: `this` 与 `riid` 均由 COM 运行时传入且有效。
        let owner = unsafe { &mut *owner_from_sub(this) };
        let iid = unsafe { *riid };

        let target: *mut ComSubObject = match iid {
            IID_IUNKNOWN | IID_IOLE_CLIENT_SITE => &mut owner.site,
            IID_IOLE_IN_PLACE_SITE | IID_IOLE_WINDOW => &mut owner.in_place_site,
            IID_IOLE_IN_PLACE_FRAME => &mut owner.in_place_frame,
            IID_IDISPATCH => {
                let events_ptr = (&mut owner.events_dispatch as *mut ComSubObject).cast::<c_void>();
                if this == events_ptr {
                    &mut owner.events_dispatch
                } else {
                    &mut owner.ambient_dispatch
                }
            }
            IID_IMS_TSC_AX_EVENTS => &mut owner.events_dispatch,
            _ => return E_NOINTERFACE,
        };

        owner.ref_count.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ppv` 已验证非空。
        unsafe { *ppv = target.cast::<c_void>() };
        S_OK
    }

    unsafe extern "system" fn com_site_add_ref(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` 指向有效的 `ComSubObject`。
        let owner = unsafe { &*owner_from_sub(this) };
        owner.ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }

    unsafe extern "system" fn com_site_release(this: *mut c_void) -> u32 {
        if this.is_null() {
            return 0;
        }
        // SAFETY: `this` 指向有效的 `ComSubObject`。
        let owner_ptr = unsafe { owner_from_sub(this) };
        let prev = unsafe { (*owner_ptr).ref_count.fetch_sub(1, Ordering::AcqRel) };
        if prev == 1 {
            // SAFETY: 最后一个强引用已归零，释放 `Box::into_raw` 分配的 `ComSiteInner`。
            unsafe {
                drop(Box::from_raw(owner_ptr));
            }
            0
        } else {
            prev.saturating_sub(1)
        }
    }

    unsafe extern "system" fn com_ok_1(_this: *mut c_void) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_i32(_this: *mut c_void, _v: i32) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_isize(_this: *mut c_void, _v: isize) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_wstr(_this: *mut c_void, _v: *const u16) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_rect(_this: *mut c_void, _r: *const WinRect) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_set_active_object(
        _this: *mut c_void,
        _obj: *mut c_void,
        _name: *const u16,
    ) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_ok_set_menu(
        _this: *mut c_void,
        _menu: isize,
        _holemenu: isize,
        _hwnd: isize,
    ) -> Hresult {
        S_OK
    }
    unsafe extern "system" fn com_not_impl_1(_this: *mut c_void) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_not_impl_i32(_this: *mut c_void, _v: i32) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_not_impl_rect(_this: *mut c_void, _r: *const WinRect) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_not_impl_rect_mut(
        _this: *mut c_void,
        _r: *mut WinRect,
    ) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_not_impl_scroll(_this: *mut c_void, _s: WinSize) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_not_impl_get_moniker(
        _this: *mut c_void,
        _assign: u32,
        _which: u32,
        ppmk: *mut *mut c_void,
    ) -> Hresult {
        if !ppmk.is_null() {
            // SAFETY: 输出指针非空。
            unsafe { *ppmk = null_mut() };
        }
        E_NOTIMPL
    }
    unsafe extern "system" fn com_site_get_container(
        _this: *mut c_void,
        pp_container: *mut *mut c_void,
    ) -> Hresult {
        if !pp_container.is_null() {
            // SAFETY: 输出指针非空。
            unsafe { *pp_container = null_mut() };
        }
        E_NOINTERFACE
    }
    unsafe extern "system" fn com_not_impl_insert_menus(
        _this: *mut c_void,
        _menu: isize,
        _widths: *mut c_void,
    ) -> Hresult {
        E_NOTIMPL
    }
    unsafe extern "system" fn com_frame_translate_accelerator(
        _this: *mut c_void,
        _msg: *const WinMsg,
        _id: u16,
    ) -> Hresult {
        S_FALSE
    }

    unsafe extern "system" fn com_site_get_window(this: *mut c_void, phwnd: *mut isize) -> Hresult {
        if phwnd.is_null() {
            return E_POINTER;
        }
        // SAFETY: `this` 有效且 `phwnd` 非空。
        let owner = unsafe { &*owner_from_sub(this) };
        unsafe { *phwnd = owner.hwnd };
        S_OK
    }

    unsafe extern "system" fn com_site_get_window_context(
        this: *mut c_void,
        pp_frame: *mut *mut c_void,
        pp_doc: *mut *mut c_void,
        pos_rect: *mut WinRect,
        clip_rect: *mut WinRect,
        frame_info: *mut OleInPlaceFrameInfo,
    ) -> Hresult {
        // SAFETY: `this` 有效。
        let owner = unsafe { &mut *owner_from_sub(this) };
        if !pp_frame.is_null() {
            owner.ref_count.fetch_add(1, Ordering::Relaxed);
            // SAFETY: `pp_frame` 非空。
            unsafe {
                *pp_frame = (&mut owner.in_place_frame as *mut ComSubObject).cast::<c_void>();
            }
        }
        if !pp_doc.is_null() {
            // SAFETY: `pp_doc` 非空。
            unsafe { *pp_doc = null_mut() };
        }
        let bounds = owner.bounds.get();
        if !pos_rect.is_null() {
            // SAFETY: `pos_rect` 非空。
            unsafe { *pos_rect = bounds };
        }
        if !clip_rect.is_null() {
            // SAFETY: `clip_rect` 非空。
            unsafe { *clip_rect = bounds };
        }
        if !frame_info.is_null() {
            // SAFETY: `frame_info` 指向调用方提供的 `OLEINPLACEFRAMEINFO`。
            unsafe {
                let info = &mut *frame_info;
                if info.cb == 0 {
                    info.cb = size_of::<OleInPlaceFrameInfo>() as u32;
                }
                info.f_mdi_app = 0;
                info.hwnd_frame = owner.hwnd;
                info.haccel = 0;
                info.c_accel_entries = 0;
            }
        }
        S_OK
    }

    unsafe extern "system" fn com_disp_get_type_info_count(
        _this: *mut c_void,
        pctinfo: *mut u32,
    ) -> Hresult {
        if pctinfo.is_null() {
            return E_POINTER;
        }
        // SAFETY: `pctinfo` 非空。
        unsafe { *pctinfo = 0 };
        S_OK
    }

    unsafe extern "system" fn com_disp_get_type_info(
        _this: *mut c_void,
        _itinfo: u32,
        _lcid: u32,
        pptinfo: *mut *mut c_void,
    ) -> Hresult {
        if !pptinfo.is_null() {
            // SAFETY: `pptinfo` 非空。
            unsafe { *pptinfo = null_mut() };
        }
        E_NOTIMPL
    }

    unsafe extern "system" fn com_disp_get_ids_of_names(
        _this: *mut c_void,
        _riid: *const Guid,
        _names: *const *const u16,
        _c_names: u32,
        _lcid: u32,
        _rg_disp_id: *mut i32,
    ) -> Hresult {
        DISP_E_UNKNOWNNAME
    }

    /// Ambient 属性查询：`-709` (`UserMode = true`)、`-710/-711/-712` (`false`)。
    unsafe extern "system" fn com_ambient_invoke(
        _this: *mut c_void,
        dispid: i32,
        _riid: *const Guid,
        _lcid: u32,
        _flags: u16,
        _params: *const DispParams,
        result: *mut Variant,
        _excep_info: *mut ExcepInfo,
        _arg_err: *mut u32,
    ) -> Hresult {
        if result.is_null() {
            return DISP_E_MEMBERNOTFOUND;
        }
        let val = match dispid {
            -709 => true,
            -712..=-710 => false,
            _ => return DISP_E_MEMBERNOTFOUND,
        };
        // SAFETY: `result` 非空。
        unsafe { *result = Variant::from_bool(val) };
        S_OK
    }

    /// `IMsTscAxEvents` 事件回调接收器（严格捕获 panic 避免跨 FFI 展开）。
    unsafe extern "system" fn com_events_invoke(
        this: *mut c_void,
        dispid: i32,
        _riid: *const Guid,
        _lcid: u32,
        _flags: u16,
        params: *const DispParams,
        _result: *mut Variant,
        _excep_info: *mut ExcepInfo,
        _arg_err: *mut u32,
    ) -> Hresult {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if this.is_null() {
                return;
            }
            let event = decode_mstscax_event(dispid, params);
            let Some(ev) = event else {
                return;
            };
            // SAFETY: `this` 为有效 `events_dispatch` 指针且全流程运行在同一 STA 线程。
            let owner = unsafe { &*owner_from_sub(this) };
            if let Ok(mut cb_slot) = owner.on_event.try_borrow_mut()
                && let Some(cb) = cb_slot.as_mut()
            {
                cb(ev);
            }
        }));
        S_OK
    }

    fn read_disp_arg_i32(params: *const DispParams, rev_index: usize) -> Option<i32> {
        if params.is_null() {
            return None;
        }
        // SAFETY: `params` 由 COM `IDispatch::Invoke` 传入。
        let p = unsafe { &*params };
        if p.rgvarg.is_null() || rev_index >= p.c_args as usize {
            return None;
        }
        // SAFETY: `rev_index < c_args`。
        let v = unsafe { *p.rgvarg.add(rev_index) };
        v.as_i64().ok().map(|n| n as i32)
    }

    fn decode_mstscax_event(dispid: i32, params: *const DispParams) -> Option<MstscaxEvent> {
        match dispid {
            1 => Some(MstscaxEvent::Connecting),
            2 => Some(MstscaxEvent::Connected),
            3 => Some(MstscaxEvent::LoginComplete),
            4 => Some(MstscaxEvent::Disconnected {
                reason_code: read_disp_arg_i32(params, 0).unwrap_or(0),
            }),
            5 => Some(MstscaxEvent::EnterFullScreenMode),
            6 => Some(MstscaxEvent::LeaveFullScreenMode),
            8 => Some(MstscaxEvent::RequestGoFullScreen),
            9 => Some(MstscaxEvent::RequestLeaveFullScreen),
            10 => Some(MstscaxEvent::FatalError {
                error_code: read_disp_arg_i32(params, 0).unwrap_or(0),
            }),
            11 => Some(MstscaxEvent::Warning {
                warning_code: read_disp_arg_i32(params, 0).unwrap_or(0),
            }),
            12 => {
                // `OnRemoteDesktopSizeChange(long width, long height)` 实参在 rgvarg 中逆序存放
                let height = read_disp_arg_i32(params, 0).unwrap_or(0).clamp(0, 8192) as u16;
                let width = read_disp_arg_i32(params, 1).unwrap_or(0).clamp(0, 8192) as u16;
                Some(MstscaxEvent::RemoteDesktopSizeChange { width, height })
            }
            14 => Some(MstscaxEvent::RequestContainerMinimize),
            17 => {
                // `OnAutoReconnecting(discReason, attemptCount, pContinueStatus)`
                let c_args = if params.is_null() {
                    0
                } else {
                    // SAFETY: `params` 非空。
                    unsafe { (*params).c_args as usize }
                };
                let disc = if c_args >= 1 {
                    read_disp_arg_i32(params, c_args - 1).unwrap_or(0)
                } else {
                    0
                };
                let attempt = if c_args >= 2 {
                    read_disp_arg_i32(params, c_args - 2).unwrap_or(1)
                } else {
                    1
                };
                Some(MstscaxEvent::AutoReconnecting {
                    disconnect_reason: disc,
                    attempt_count: attempt,
                })
            }
            22 => Some(MstscaxEvent::LogonError {
                error_code: read_disp_arg_i32(params, 0).unwrap_or(0),
            }),
            33 => Some(MstscaxEvent::AutoReconnected),
            _ => None,
        }
    }

    // ------------------------------------------------------------------------
    // 原生 mstscax.dll ActiveX COM 宿主对象（须在 STA OLE 线程构造与操作）
    // ------------------------------------------------------------------------

    /// 单会话 Windows 原生 `mstscax.dll` ActiveX COM 宿主实例（非线程安全，由专用 STA 线程独占）。
    pub struct MsRdpClientHost {
        version: MstscaxClientVersion,
        hwnd: isize,
        site_inner: *mut ComSiteInner,
        ole_object: Option<ComPtr>,
        dispatch: Option<ComPtr>,
        in_place_object: Option<ComPtr>,
        in_place_active: Option<ComPtr>,
        connection_point: Option<ComPtr>,
        advise_cookie: u32,
        connected: bool,
        zoom_percent: u16,
        zoom_applied: bool,
        desktop_scale: u32,
        last_display_size: (u32, u32),
    }

    impl MsRdpClientHost {
        /// 在指定宿主窗口 `hwnd` 与初始客户区 `bounds` 内创建并就地激活 `mstscax.dll` ActiveX 控件。
        pub fn new(hwnd: isize, bounds: WinRect) -> Result<Self, RdpError> {
            if hwnd == 0 {
                return Err(RdpError::InvalidConfig(
                    "创建 mstscax ActiveX 宿主时窗口句柄不能为 0".to_owned(),
                ));
            }

            let inner = Box::into_raw(Box::new(ComSiteInner {
                site: ComSubObject {
                    vtable: (&raw const SITE_VTBL).cast::<*const c_void>(),
                    owner: null_mut(),
                },
                in_place_site: ComSubObject {
                    vtable: (&raw const IN_PLACE_SITE_VTBL).cast::<*const c_void>(),
                    owner: null_mut(),
                },
                in_place_frame: ComSubObject {
                    vtable: (&raw const IN_PLACE_FRAME_VTBL).cast::<*const c_void>(),
                    owner: null_mut(),
                },
                ambient_dispatch: ComSubObject {
                    vtable: (&raw const AMBIENT_VTBL).cast::<*const c_void>(),
                    owner: null_mut(),
                },
                events_dispatch: ComSubObject {
                    vtable: (&raw const EVENTS_VTBL).cast::<*const c_void>(),
                    owner: null_mut(),
                },
                ref_count: AtomicU32::new(1),
                hwnd,
                bounds: Cell::new(bounds),
                on_event: RefCell::new(None),
            }));

            // SAFETY: `inner` 刚分配于堆且独占，初始化各子接口的宿主回指指针。
            unsafe {
                (*inner).site.owner = inner;
                (*inner).in_place_site.owner = inner;
                (*inner).in_place_frame.owner = inner;
                (*inner).ambient_dispatch.owner = inner;
                (*inner).events_dispatch.owner = inner;
            }

            let mut host = Self {
                version: MstscaxClientVersion::Client10,
                hwnd,
                site_inner: inner,
                ole_object: None,
                dispatch: None,
                in_place_object: None,
                in_place_active: None,
                connection_point: None,
                advise_cookie: 0,
                connected: false,
                zoom_percent: 0,
                zoom_applied: false,
                desktop_scale: 100,
                last_display_size: (0, 0),
            };

            if let Err(err) = host.initialize_com(bounds) {
                host.close();
                return Err(err);
            }
            Ok(host)
        }

        fn initialize_com(&mut self, bounds: WinRect) -> Result<(), RdpError> {
            let candidates = [
                (MstscaxClientVersion::Client10, CLSID_MS_RDP_CLIENT_10),
                (MstscaxClientVersion::Client9, CLSID_MS_RDP_CLIENT_9),
                (MstscaxClientVersion::Client8, CLSID_MS_RDP_CLIENT_8),
            ];

            let mut created: Option<(MstscaxClientVersion, ComPtr)> = None;
            let mut last_hr: Hresult = 0;
            for (ver, clsid) in candidates {
                let mut raw: *mut c_void = null_mut();
                // SAFETY: `CoCreateInstance` 在已调用 `OleInitialize` 的 STA 线程执行。
                let hr = unsafe {
                    CoCreateInstance(
                        &clsid,
                        null_mut(),
                        CLSCTX_INPROC_SERVER,
                        &IID_IOLE_OBJECT,
                        &mut raw,
                    )
                };
                if hr >= 0 && !raw.is_null() {
                    created = Some((ver, ComPtr(raw)));
                    break;
                }
                last_hr = hr;
            }

            let Some((version, ole_obj)) = created else {
                return Err(RdpError::Com(format!(
                    "无法加载 Windows 原生 mstscax.dll RDP 控件（最后 HRESULT 0x{:08X}）",
                    last_hr as u32
                )));
            };
            self.version = version;
            // 立即托管至 self，确保任意后续初始化步骤失败时 close() 均能对称执行 Close/SetClientSite(NULL)/Unadvise
            self.ole_object = Some(ole_obj);
            let ole_raw = self
                .ole_object
                .as_ref()
                .expect("ole_object just stored")
                .as_raw();

            let site_ptr =
                // SAFETY: `self.site_inner` 存活且有效。
                unsafe { (&mut (*self.site_inner).site as *mut ComSubObject).cast::<c_void>() };

            // 1. IOleObject::SetClientSite (slot 3)
            // SAFETY: `ole_raw` 为有效 `IOleObject`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(*mut c_void, *mut c_void) -> Hresult =
                    std::mem::transmute(vtable_slot(ole_raw, 3));
                fn_ptr(ole_raw, site_ptr)
            };
            check_hr(hr, "IOleObject::SetClientSite")?;

            // 2. OleSetContainedObject
            // SAFETY: `ole_raw` 为有效 COM 对象。
            unsafe {
                let _ = OleSetContainedObject(ole_raw, 1);
            }

            // 3. 可选 IPersistStreamInit::InitNew (slot 8)
            if let Ok(persist) = self
                .ole_object
                .as_ref()
                .expect("ole_object present")
                .query_interface(&IID_IPERSIST_STREAM_INIT)
            {
                // SAFETY: `IPersistStreamInit` slot 8 为 `InitNew`。
                let init_hr = unsafe {
                    let fn_ptr: unsafe extern "system" fn(*mut c_void) -> Hresult =
                        std::mem::transmute(vtable_slot(persist.as_raw(), 8));
                    fn_ptr(persist.as_raw())
                };
                check_hr(init_hr, "IPersistStreamInit::InitNew")?;
            }

            // 4. 查询 IDispatch / IOleInPlaceActiveObject / IOleInPlaceObject 并立即托管
            let ole_ref = self.ole_object.as_ref().expect("ole_object present");
            self.dispatch = Some(ole_ref.query_interface(&IID_IDISPATCH)?);
            self.in_place_active = Some(ole_ref.query_interface(&IID_IOLE_IN_PLACE_ACTIVE_OBJECT)?);
            self.in_place_object = Some(ole_ref.query_interface(&IID_IOLE_IN_PLACE_OBJECT)?);

            // 5. 挂载 IMsTscAxEvents 连接点回调并立即托管连接点与 cookie
            let cpc = ole_ref.query_interface(&IID_ICONNECTION_POINT_CONTAINER)?;
            let mut raw_cp: *mut c_void = null_mut();
            // SAFETY: `IConnectionPointContainer` slot 4 为 `FindConnectionPoint`。
            let hr_find = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *mut *mut c_void,
                ) -> Hresult = std::mem::transmute(vtable_slot(cpc.as_raw(), 4));
                fn_ptr(cpc.as_raw(), &IID_IMS_TSC_AX_EVENTS, &mut raw_cp)
            };
            check_hr(hr_find, "FindConnectionPoint(IMsTscAxEvents)")?;
            if raw_cp.is_null() {
                return Err(RdpError::Com("未找到 IMsTscAxEvents 连接点".to_owned()));
            }
            self.connection_point = Some(ComPtr(raw_cp));

            let events_ptr = unsafe {
                (&mut (*self.site_inner).events_dispatch as *mut ComSubObject).cast::<c_void>()
            };
            let mut cookie: u32 = 0;
            // SAFETY: `IConnectionPoint` slot 5 为 `Advise`。
            let hr_advise = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    *mut c_void,
                    *mut u32,
                ) -> Hresult = std::mem::transmute(vtable_slot(raw_cp, 5));
                fn_ptr(raw_cp, events_ptr, &mut cookie)
            };
            check_hr(hr_advise, "IConnectionPoint::Advise")?;
            self.advise_cookie = cookie;

            // 6. IOleObject::DoVerb(OLEIVERB_INPLACEACTIVATE) (slot 11)
            // SAFETY: `ole_raw` 有效，`site_ptr` 与 `bounds` 合法。
            let hr_verb = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    i32,
                    *const WinMsg,
                    *mut c_void,
                    i32,
                    isize,
                    *const WinRect,
                ) -> Hresult = std::mem::transmute(vtable_slot(ole_raw, 11));
                fn_ptr(
                    ole_raw,
                    OLEIVERB_INPLACEACTIVATE,
                    null(),
                    site_ptr,
                    0,
                    self.hwnd,
                    &bounds,
                )
            };
            check_hr(hr_verb, "IOleObject::DoVerb(OLEIVERB_INPLACEACTIVATE)")?;
            Ok(())
        }

        /// 返回加载成功的 `mstscax.dll` 控件版本。
        #[must_use]
        pub const fn version(&self) -> MstscaxClientVersion {
            self.version
        }

        /// 设置事件回调接收闭包（在 STA 线程上触发）。
        pub fn set_event_handler<F>(&mut self, handler: F)
        where
            F: FnMut(MstscaxEvent) + 'static,
        {
            if !self.site_inner.is_null() {
                // SAFETY: STA 线程独占访问 `site_inner`。
                unsafe {
                    *(*self.site_inner).on_event.borrow_mut() = Some(Box::new(handler));
                }
            }
        }

        /// 标记登录是否已完成（由外层 `OnLoginComplete` / `OnDisconnected` 同步）。
        pub const fn set_connected(&mut self, connected: bool) {
            self.connected = connected;
        }

        #[must_use]
        pub const fn is_connected(&self) -> bool {
            self.connected
        }

        #[must_use]
        pub const fn zoom_percent(&self) -> u16 {
            self.zoom_percent
        }

        /// 当前缓存的缩放倍率是否尚未真正写入 COM 控件（例如握手期提前切换了固定倍率，待 `LoginComplete` 补刷）。
        #[must_use]
        pub const fn needs_zoom_sync(&self) -> bool {
            !self.zoom_applied
        }

        /// 标记缩放状态需在下次布局同步时向 COM 复核补刷（如自动重连后）。
        pub const fn invalidate_zoom_sync(&mut self) {
            self.zoom_applied = false;
        }

        /// 当前 `SmartSizing` 是否处于启用状态。
        #[must_use]
        pub const fn is_smart_sizing(&self) -> bool {
            self.zoom_percent == 0
        }

        /// 返回当前生效的远程桌面 DPI 缩放百分比（`100..=300`）。
        #[must_use]
        pub const fn desktop_scale(&self) -> u16 {
            self.desktop_scale as u16
        }

        /// 在收到 `OnRemoteDesktopSizeChange` 事件后同步记录远端实际分辨率，防止后续动态更新误判跳过。
        pub fn sync_remote_desktop_size(&mut self, w: u32, h: u32) {
            if w > 0 && h > 0 {
                self.last_display_size = (w, h);
            }
        }

        /// 调整就地激活 ActiveX 控件的客户区矩形。
        pub fn resize_bounds(&mut self, bounds: WinRect) {
            if !self.site_inner.is_null() {
                // SAFETY: STA 线程独占访问 `site_inner`。
                unsafe {
                    (*self.site_inner).bounds.set(bounds);
                }
            }
            if let Some(ref ipo) = self.in_place_object {
                // SAFETY: `IOleInPlaceObject` slot 7 为 `SetObjectRects`。
                unsafe {
                    let fn_ptr: unsafe extern "system" fn(
                        *mut c_void,
                        *const WinRect,
                        *const WinRect,
                    ) -> Hresult = std::mem::transmute(vtable_slot(ipo.as_raw(), 7));
                    let _ = fn_ptr(ipo.as_raw(), &bounds, &bounds);
                }
            }
        }

        /// 将 Win32 消息交由 ActiveX `IOleInPlaceActiveObject::TranslateAccelerator` 处理。
        pub fn translate_accelerator(&self, msg: &WinMsg) -> bool {
            let Some(ref active) = self.in_place_active else {
                return false;
            };
            // SAFETY: `IOleInPlaceActiveObject` slot 5 为 `TranslateAccelerator`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(*mut c_void, *const WinMsg) -> Hresult =
                    std::mem::transmute(vtable_slot(active.as_raw(), 5));
                fn_ptr(active.as_raw(), msg)
            };
            hr == S_OK
        }

        /// 将键盘焦点切入 ActiveX 内部子窗口。
        pub fn focus_inner_window(&self) {
            let Some(ref ipo) = self.in_place_object else {
                return;
            };
            let mut inner_hwnd: isize = 0;
            // SAFETY: `IOleWindow` slot 3 为 `GetWindow`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(*mut c_void, *mut isize) -> Hresult =
                    std::mem::transmute(vtable_slot(ipo.as_raw(), 3));
                fn_ptr(ipo.as_raw(), &mut inner_hwnd)
            };
            if hr == S_OK && inner_hwnd != 0 && inner_hwnd != self.hwnd {
                // SAFETY: `inner_hwnd` 为 `mstscax` 有效子窗口。
                unsafe {
                    let _ = SetFocus(inner_hwnd);
                }
            }
        }

        /// 通过 `IMsRdpClientNonScriptable::SendKeys` (slot 14) 直接向远端发送扫描码序列。
        pub fn send_scancodes_via_com(&self, keys: &[(u8, bool, bool)]) -> Result<(), RdpError> {
            if keys.is_empty() {
                return Ok(());
            }
            let ole = self.ole_object.as_ref().ok_or(RdpError::NotConnected)?;
            let ns = ole.query_interface(&IID_IMS_RDP_CLIENT_NON_SCRIPTABLE)?;
            let mut key_up: Vec<i16> = Vec::with_capacity(keys.len());
            let mut key_data: Vec<i32> = Vec::with_capacity(keys.len());
            for &(code, extended, pressed) in keys {
                key_up.push(if pressed { VARIANT_FALSE } else { VARIANT_TRUE });
                let mut data = i32::from(code);
                if extended {
                    data |= 0xE000;
                }
                key_data.push(data);
            }
            // SAFETY: `IMsRdpClientNonScriptable` slot 14 为 `SendKeys(long, VARIANT_BOOL*, long*)`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    i32,
                    *mut i16,
                    *mut i32,
                ) -> Hresult = std::mem::transmute(vtable_slot(ns.as_raw(), 14));
                fn_ptr(
                    ns.as_raw(),
                    keys.len() as i32,
                    key_up.as_mut_ptr(),
                    key_data.as_mut_ptr(),
                )
            };
            check_hr(hr, "IMsRdpClientNonScriptable::SendKeys")
        }

        fn dispatch_ref(&self) -> Result<&ComPtr, RdpError> {
            self.dispatch.as_ref().ok_or(RdpError::NotConnected)
        }

        fn advanced_settings(&self) -> Result<ComPtr, RdpError> {
            let disp = self.dispatch_ref()?;
            let v = dispatch_get_property(disp, "AdvancedSettings9")
                .or_else(|_| dispatch_get_property(disp, "AdvancedSettings8"))?;
            v.as_dispatch()
        }

        fn secured_settings2(&self) -> Result<ComPtr, RdpError> {
            let disp = self.dispatch_ref()?;
            let v = dispatch_get_property(disp, "SecuredSettings2")?;
            v.as_dispatch()
        }

        /// 通过 `IMsRdpExtendedSettings` 读写 `u32` 扩展属性（`DesktopScaleFactor` / `DeviceScaleFactor` / `ZoomLevel`）。
        fn extended_uint_property(
            &self,
            property: &str,
            value: u32,
            read: bool,
        ) -> Result<u32, RdpError> {
            let ole = self.ole_object.as_ref().ok_or(RdpError::NotConnected)?;
            let ext = ole.query_interface(&IID_IMS_RDP_EXTENDED_SETTINGS)?;
            let name_utf16: Vec<u16> = property.encode_utf16().collect();
            // SAFETY: 分配标准 BSTR 并在退出前释放。
            let name_bstr =
                unsafe { SysAllocStringLen(name_utf16.as_ptr(), name_utf16.len() as u32) };
            if name_bstr.is_null() {
                return Err(RdpError::Com(format!(
                    "为扩展属性 '{property}' 分配 BSTR 失败"
                )));
            }

            let mut var = if read {
                OwnedVariant::empty()
            } else {
                OwnedVariant::from_u32(value)
            };
            let slot = if read { 4 } else { 3 };
            // SAFETY: `IMsRdpExtendedSettings` slot 3=`put_Property`、slot 4=`get_Property`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(
                    *mut c_void,
                    *mut u16,
                    *mut Variant,
                ) -> Hresult = std::mem::transmute(vtable_slot(ext.as_raw(), slot));
                fn_ptr(ext.as_raw(), name_bstr, &mut var.0)
            };
            // SAFETY: 释放临时属性名 BSTR。
            unsafe {
                SysFreeString(name_bstr);
            }
            check_hr(hr, &format!("IMsRdpExtendedSettings({property})"))?;
            if read {
                Ok(var.as_i64()? as u32)
            } else {
                Ok(value)
            }
        }

        /// 通过 `IMsRdpClientNonScriptable5` 强制关闭全部 4 项凭据保存/弹窗提示并严格回读为 `0`。
        fn enforce_zero_credential_storage(&self) -> Result<(), RdpError> {
            let ole = self.ole_object.as_ref().ok_or(RdpError::NotConnected)?;
            let ns5 = ole
                .query_interface(&IID_IMS_RDP_CLIENT_NON_SCRIPTABLE5)
                .map_err(|e| {
                    RdpError::SecurityPolicyViolation(format!(
                        "无法获取 IMsRdpClientNonScriptable5 接口，已中止建连: {e}"
                    ))
                })?;

            for &(name, put_slot, get_slot) in &CREDENTIAL_RESTRICTIONS {
                // SAFETY: `put_slot` 按 `mstscax.dll` TypeLib 核对，接受 `VARIANT_BOOL (i16)`。
                let hr_put = unsafe {
                    let fn_ptr: unsafe extern "system" fn(*mut c_void, i16) -> Hresult =
                        std::mem::transmute(vtable_slot(ns5.as_raw(), put_slot));
                    fn_ptr(ns5.as_raw(), VARIANT_FALSE)
                };
                if hr_put < 0 {
                    return Err(RdpError::SecurityPolicyViolation(format!(
                        "禁止 {name} 失败（HRESULT 0x{:08X}），已中止建连",
                        hr_put as u32
                    )));
                }

                let mut readback: i16 = -1;
                // SAFETY: `get_slot` 按 `mstscax.dll` TypeLib 核对，输出 `*mut VARIANT_BOOL`。
                let hr_get = unsafe {
                    let fn_ptr: unsafe extern "system" fn(*mut c_void, *mut i16) -> Hresult =
                        std::mem::transmute(vtable_slot(ns5.as_raw(), get_slot));
                    fn_ptr(ns5.as_raw(), &mut readback)
                };
                if hr_get < 0 {
                    return Err(RdpError::SecurityPolicyViolation(format!(
                        "回读 {name} 失败（HRESULT 0x{:08X}），已中止建连",
                        hr_get as u32
                    )));
                }
                if readback != 0 {
                    return Err(RdpError::SecurityPolicyViolation(format!(
                        "{name} 回读非 0（实际 {readback}），为防止系统凭据落盘已中止建连"
                    )));
                }
            }
            Ok(())
        }

        /// 经 `IMsTscNonScriptable` (slot 3) 传入明文密码 UTF-16 `BSTR`，调用后立即原地清零字节再释放。
        pub fn set_password(&self, password: Option<&SecretString>) -> Result<(), RdpError> {
            let ole = self.ole_object.as_ref().ok_or(RdpError::NotConnected)?;
            let ns = ole.query_interface(&IID_IMS_TSC_NON_SCRIPTABLE)?;

            let mut utf16 = Zeroizing::new(
                password
                    .map(|p| p.expose_secret().encode_utf16().collect::<Vec<u16>>())
                    .unwrap_or_default(),
            );

            // SAFETY: 分配仅存活于本次 COM 调用窗口内的 BSTR。
            let bstr = unsafe {
                if utf16.is_empty() {
                    SysAllocStringLen(null(), 0)
                } else {
                    SysAllocStringLen(utf16.as_ptr(), utf16.len() as u32)
                }
            };
            if bstr.is_null() {
                return Err(RdpError::Com("分配临时凭据 BSTR 失败".to_owned()));
            }

            // SAFETY: `IMsTscNonScriptable` slot 3 为 `put_ClearTextPassword(BSTR)`。
            let hr = unsafe {
                let fn_ptr: unsafe extern "system" fn(*mut c_void, *mut u16) -> Hresult =
                    std::mem::transmute(vtable_slot(ns.as_raw(), 3));
                fn_ptr(ns.as_raw(), bstr)
            };

            // 无论 COM 调用成败，立即原地 volatile 擦除全部 UTF-16 字节与末尾 NUL 再释放
            // SAFETY: `bstr` 非空且由 `SysAllocStringLen` 分配，`SysStringByteLen` 返回有效字节长。
            unsafe {
                let byte_len = SysStringByteLen(bstr) as usize;
                let total_bytes = byte_len.saturating_add(2);
                let byte_ptr = bstr.cast::<u8>();
                for i in 0..total_bytes {
                    std::ptr::write_volatile(byte_ptr.add(i), 0);
                }
                compiler_fence(Ordering::SeqCst);
                SysFreeString(bstr);
            }
            utf16.zeroize();

            check_hr(hr, "IMsTscNonScriptable::put_ClearTextPassword")
        }

        /// 清除控件内残留密码：写入空串并调用 `IMsTscNonScriptable::ResetPassword` (slot 12)。
        pub fn clear_password(&self) {
            let _ = self.set_password(None);
            if let Some(ref ole) = self.ole_object
                && let Ok(ns) = ole.query_interface(&IID_IMS_TSC_NON_SCRIPTABLE)
            {
                // SAFETY: `IMsTscNonScriptable` slot 12 为 `ResetPassword()`。
                unsafe {
                    let fn_ptr: unsafe extern "system" fn(*mut c_void) -> Hresult =
                        std::mem::transmute(vtable_slot(ns.as_raw(), 12));
                    let _ = fn_ptr(ns.as_raw());
                }
            }
        }

        /// 配置远程桌面缩放（`DesktopScaleFactor` 100..=300 与 `DeviceScaleFactor = 100`）并回读校验。
        fn configure_desktop_scale(&mut self, requested_scale: u16) -> Result<(), RdpError> {
            let scale = normalize_desktop_scale_factor(requested_scale);
            self.extended_uint_property("DesktopScaleFactor", scale, false)?;
            self.extended_uint_property("DeviceScaleFactor", FIXED_DEVICE_SCALE_FACTOR, false)?;

            let actual_desktop = self.extended_uint_property("DesktopScaleFactor", 0, true)?;
            if actual_desktop != scale {
                return Err(RdpError::Com(format!(
                    "DesktopScaleFactor 回读不符（期望 {scale}，实际 {actual_desktop}）"
                )));
            }
            let actual_device = self.extended_uint_property("DeviceScaleFactor", 0, true)?;
            if actual_device != FIXED_DEVICE_SCALE_FACTOR {
                return Err(RdpError::Com(format!(
                    "DeviceScaleFactor 回读不符（期望 {FIXED_DEVICE_SCALE_FACTOR}，实际 {actual_device}）"
                )));
            }
            self.desktop_scale = scale;
            Ok(())
        }

        /// 配置网络预设与性能位掩码并回读校验 `NetworkConnectionType` 与 `PerformanceFlags`。
        fn configure_network_performance(
            &self,
            profile: NetworkSpeedProfile,
        ) -> Result<(), RdpError> {
            let (conn_type, perf_flags, auto_bw) = map_network_profile(profile);
            let adv = self.advanced_settings()?;
            dispatch_put_property(
                &adv,
                "NetworkConnectionType",
                OwnedVariant::from_u32(conn_type),
            )?;
            dispatch_put_property(&adv, "BandwidthDetection", OwnedVariant::from_bool(auto_bw))?;
            dispatch_put_property(&adv, "PerformanceFlags", OwnedVariant::from_u32(perf_flags))?;

            let got_type = dispatch_get_property(&adv, "NetworkConnectionType")?.as_i64()? as u32;
            if got_type != conn_type {
                return Err(RdpError::Com(format!(
                    "NetworkConnectionType 回读不符（期望 {conn_type}，实际 {got_type}）"
                )));
            }
            let got_flags = dispatch_get_property(&adv, "PerformanceFlags")?.as_i64()? as u32;
            if got_flags != perf_flags {
                return Err(RdpError::Com(format!(
                    "PerformanceFlags 回读不符（期望 0x{perf_flags:X}，实际 0x{got_flags:X}）"
                )));
            }
            Ok(())
        }

        /// 全量应用会话参数与零残留安全基线（尚未调用 `Connect`）。
        pub fn configure(
            &mut self,
            config: &RdpSessionConfig,
            connect_host: &str,
            connect_port: u16,
            password: &SecretString,
            configure_opts: MstscaxConfigureOptions,
        ) -> Result<(u16, u16), RdpError> {
            let (base_w, base_h, depth) =
                validate_session_config(config, connect_host, connect_port)?;
            let (raw_w, raw_h) = configure_opts
                .override_dimensions
                .unwrap_or((base_w, base_h));
            let (width, height) = normalize_rdp_dimensions(raw_w, raw_h);
            let opts = &config.options;

            let disp = self.dispatch_ref()?;
            dispatch_put_property(disp, "Server", OwnedVariant::from_str(connect_host.trim())?)?;
            dispatch_put_property(disp, "UserName", OwnedVariant::from_str(&config.username)?)?;
            dispatch_put_property(
                disp,
                "Domain",
                OwnedVariant::from_str(config.domain.as_deref().unwrap_or(""))?,
            )?;
            dispatch_put_property(
                disp,
                "DesktopWidth",
                OwnedVariant::from_i32(i32::from(width)),
            )?;
            dispatch_put_property(
                disp,
                "DesktopHeight",
                OwnedVariant::from_i32(i32::from(height)),
            )?;
            dispatch_put_property(disp, "ColorDepth", OwnedVariant::from_i32(i32::from(depth)))?;
            let _ = dispatch_put_property(
                disp,
                "ConnectingText",
                OwnedVariant::from_str("正在建立安全远程桌面连接...")?,
            );
            let _ = dispatch_put_property(
                disp,
                "DisconnectedText",
                OwnedVariant::from_str("远程桌面连接已断开")?,
            );

            let adv = self.advanced_settings()?;
            dispatch_put_property(
                &adv,
                "RDPPort",
                OwnedVariant::from_i32(i32::from(connect_port)),
            )?;
            dispatch_put_property(
                &adv,
                "EnableCredSspSupport",
                OwnedVariant::from_bool(opts.enable_nla),
            )?;
            dispatch_put_property(
                &adv,
                "AuthenticationLevel",
                OwnedVariant::from_u32(RDP_AUTHENTICATION_PROMPT),
            )?;

            // 强制零位图磁盘缓存残留（兼容 BitmapPeristence 与 BitmapPersistence 两项属性）
            dispatch_put_property(&adv, "BitmapPeristence", OwnedVariant::from_i32(0))?;
            let _ = dispatch_put_property(&adv, "BitmapPersistence", OwnedVariant::from_i32(0));
            dispatch_put_property(&adv, "CachePersistenceActive", OwnedVariant::from_i32(0))?;

            // 允许后台窗口接收键鼠消息（保障协议/窗口层群控广播）与协议压缩
            let _ = dispatch_put_property(&adv, "allowBackgroundInput", OwnedVariant::from_i32(1));
            let _ = dispatch_put_property(&adv, "Compress", OwnedVariant::from_i32(1));

            // 禁用非必要外设重定向，按 RdpOptions 精确配置剪贴板、驱动器、智能缩放与自动重连
            dispatch_put_property(&adv, "RedirectPrinters", OwnedVariant::from_bool(false))?;
            dispatch_put_property(&adv, "RedirectPorts", OwnedVariant::from_bool(false))?;
            dispatch_put_property(&adv, "RedirectSmartCards", OwnedVariant::from_bool(false))?;
            dispatch_put_property(&adv, "RedirectDevices", OwnedVariant::from_bool(false))?;
            dispatch_put_property(&adv, "RedirectPOSDevices", OwnedVariant::from_bool(false))?;
            dispatch_put_property(
                &adv,
                "AudioCaptureRedirectionMode",
                OwnedVariant::from_bool(false),
            )?;
            dispatch_put_property(
                &adv,
                "RedirectClipboard",
                OwnedVariant::from_bool(opts.redirect_clipboard),
            )?;
            dispatch_put_property(
                &adv,
                "RedirectDrives",
                OwnedVariant::from_bool(!opts.redirect_drives.is_empty()),
            )?;

            // 允许原生证书记忆，随后由 NonScriptable5 严格禁用并回读校验一切凭据保存/弹窗
            dispatch_put_property(&adv, "PublicMode", OwnedVariant::from_bool(false))?;
            dispatch_put_property(
                &adv,
                "SmartSizing",
                OwnedVariant::from_bool(configure_opts.initial_smart_sizing),
            )?;
            dispatch_put_property(
                &adv,
                "EnableAutoReconnect",
                OwnedVariant::from_bool(opts.auto_reconnect),
            )?;
            if opts.auto_reconnect && opts.max_reconnect_attempts > 0 {
                let _ = dispatch_put_property(
                    &adv,
                    "MaxReconnectAttempts",
                    OwnedVariant::from_i32(i32::from(opts.max_reconnect_attempts.min(200))),
                );
            }
            dispatch_put_property(&adv, "DisplayConnectionBar", OwnedVariant::from_bool(false))?;
            let _ = dispatch_put_property(
                &adv,
                "ConnectionBarShowMinimizeButton",
                OwnedVariant::from_bool(true),
            );

            self.configure_network_performance(opts.network_speed)?;
            self.enforce_zero_credential_storage()?;

            // 音频与系统组合键钩子通过 SecuredSettings2 配置
            let secured = self.secured_settings2()?;
            dispatch_put_property(
                &secured,
                "AudioRedirectionMode",
                OwnedVariant::from_i32(map_audio_mode(opts.audio_mode)),
            )?;
            dispatch_put_property(
                &secured,
                "KeyboardHookMode",
                OwnedVariant::from_i32(map_keyboard_hook_mode(opts.keyboard_hook_mode)),
            )?;

            let effective_scale = configure_opts
                .override_desktop_scale
                .unwrap_or(opts.desktop_scale_factor);
            self.configure_desktop_scale(effective_scale)?;
            self.zoom_percent = if configure_opts.initial_smart_sizing {
                0
            } else {
                100
            };
            self.zoom_applied = true;
            self.set_password(Some(password))?;
            self.last_display_size = (u32::from(width), u32::from(height));

            Ok((width, height))
        }

        /// 发起异步 RDP 连接。
        pub fn connect(&self) -> Result<(), RdpError> {
            let disp = self.dispatch_ref()?;
            let _ = dispatch_call_method(disp, "Connect", &[])?;
            Ok(())
        }

        /// 主动断开 RDP 连接并清零内存凭据。
        pub fn disconnect(&mut self) {
            self.clear_password();
            if let Some(ref disp) = self.dispatch {
                let _ = dispatch_call_method(disp, "Disconnect", &[]);
            }
            self.connected = false;
            self.zoom_applied = false;
        }

        /// 查询 `IMsRdpClient::GetErrorDescription(discReason, extendedReason)` 获取系统本地化断线说明。
        #[must_use]
        pub fn error_description(&self, disc_reason: i32) -> Option<String> {
            let disp = self.dispatch.as_ref()?;
            let ext = dispatch_get_property(disp, "ExtendedDisconnectReason")
                .ok()
                .and_then(|v| v.as_i64().ok())
                .unwrap_or(0) as u32;
            let args = [
                OwnedVariant::from_u32(disc_reason as u32),
                OwnedVariant::from_u32(ext),
            ];
            let res = dispatch_call_method(disp, "GetErrorDescription", &args).ok()?;
            res.0.as_bstr_string().filter(|s| !s.trim().is_empty())
        }

        /// 动态开关 `SmartSizing`。
        pub fn set_smart_sizing(&mut self, enabled: bool) -> Result<(), RdpError> {
            if self.connected {
                let target_zoom = if enabled { 0 } else { 100 };
                return self.set_zoom(target_zoom);
            }
            let adv = self.advanced_settings()?;
            dispatch_put_property(&adv, "SmartSizing", OwnedVariant::from_bool(enabled))?;
            self.zoom_percent = if enabled { 0 } else { 100 };
            self.zoom_applied = true;
            Ok(())
        }

        /// 设置画布显示倍率（`0` = SmartSizing 适应窗口；支持 `50/75/100/125/150/200`）。
        pub fn set_zoom(&mut self, zoom_percent: u16) -> Result<(), RdpError> {
            if !is_valid_zoom_level(zoom_percent) {
                return Err(RdpError::InvalidConfig(format!(
                    "不支持的画布显示倍率: {zoom_percent}%"
                )));
            }
            // 未登录完成前绝不写入 ZoomLevel，防止旧版 mstscax 在空会话上崩溃；
            // 若目标为固定倍率（非 0），则标记 `zoom_applied = false`，待 `LoginComplete` 后补刷入 COM。
            if !self.connected {
                self.zoom_percent = zoom_percent;
                let adv = self.advanced_settings()?;
                let _ = dispatch_put_property(
                    &adv,
                    "SmartSizing",
                    OwnedVariant::from_bool(zoom_percent == 0),
                );
                self.zoom_applied = zoom_percent == 0;
                return Ok(());
            }

            // 固定倍率模式下先确保原生 ActiveX FullScreen 关闭
            if zoom_percent != 0 {
                let disp = self.dispatch_ref()?;
                if let Ok(full) = dispatch_get_property(disp, "FullScreen")
                    && full.as_bool().unwrap_or(false)
                {
                    let _ =
                        dispatch_put_property(disp, "FullScreen", OwnedVariant::from_bool(false));
                }
            }

            let adv = self.advanced_settings()?;
            let mut access = ActiveZoomAccess {
                host: self,
                advanced: &adv,
            };
            if let Err(err) = apply_zoom_mode(&mut access, zoom_percent) {
                if let Ok(actual) = current_zoom_mode(&access)
                    && is_valid_zoom_level(actual)
                {
                    self.zoom_percent = actual;
                    self.zoom_applied = true;
                } else {
                    self.zoom_applied = false;
                }
                return Err(err);
            }
            self.zoom_percent = zoom_percent;
            self.zoom_applied = true;
            Ok(())
        }

        /// 通过 `UpdateSessionDisplaySettings` 动态调整已连接会话的远端分辨率与 DPI 缩放。
        pub fn update_session_display_settings(
            &mut self,
            width: u32,
            height: u32,
            scale_factor: Option<u16>,
        ) -> Result<(u16, u16), RdpError> {
            if !self.connected {
                return Err(RdpError::NotConnected);
            }
            if !self.version.supports_dynamic_display() {
                return Err(RdpError::Protocol(
                    "当前系统 mstscax 版本低于 MsRdpClient9，不支持动态分辨率调整".to_owned(),
                ));
            }
            // RDP DISPLAYCONTROL 要求宽高为偶数且在 800x600..=8192x8192 范围内
            let adj_w = (width.clamp(800, 8192) & !1).max(800);
            let adj_h = (height.clamp(600, 8192) & !1).max(600);
            let desktop_scale = scale_factor
                .map(normalize_desktop_scale_factor)
                .unwrap_or(self.desktop_scale);

            if (adj_w, adj_h) == self.last_display_size && desktop_scale == self.desktop_scale {
                return Ok((adj_w as u16, adj_h as u16));
            }

            let disp = self.dispatch_ref()?;
            let args = [
                OwnedVariant::from_u32(adj_w),
                OwnedVariant::from_u32(adj_h),
                OwnedVariant::from_u32(0),
                OwnedVariant::from_u32(0),
                OwnedVariant::from_u32(0),
                OwnedVariant::from_u32(desktop_scale),
                OwnedVariant::from_u32(FIXED_DEVICE_SCALE_FACTOR),
            ];
            if let Err(hr) = dispatch_call_method_hr(disp, "UpdateSessionDisplaySettings", &args) {
                if hr == E_UNEXPECTED {
                    return Err(RdpError::DisplayUpdatePending { hresult: hr as u32 });
                }
                return Err(RdpError::Com(format!(
                    "调用 RDP 方法 'UpdateSessionDisplaySettings' 失败（HRESULT 0x{:08X}）",
                    hr as u32
                )));
            }
            self.last_display_size = (adj_w, adj_h);
            self.desktop_scale = desktop_scale;
            Ok((adj_w as u16, adj_h as u16))
        }

        /// 按安全顺序彻底关闭并释放全部 COM 资源。
        pub fn close(&mut self) {
            if !self.site_inner.is_null() {
                // SAFETY: STA 线程独占，先摘除回调防止关闭期间重入。
                unsafe {
                    *(*self.site_inner).on_event.borrow_mut() = None;
                }
            }
            if let Some(cp) = self.connection_point.take() {
                if self.advise_cookie != 0 {
                    // SAFETY: `IConnectionPoint` slot 6 为 `Unadvise`。
                    unsafe {
                        let fn_ptr: unsafe extern "system" fn(*mut c_void, u32) -> Hresult =
                            std::mem::transmute(vtable_slot(cp.as_raw(), 6));
                        let _ = fn_ptr(cp.as_raw(), self.advise_cookie);
                    }
                    self.advise_cookie = 0;
                }
                drop(cp);
            }
            if self.dispatch.is_some() {
                self.clear_password();
                if let Some(ref disp) = self.dispatch {
                    let _ = dispatch_call_method(disp, "Disconnect", &[]);
                }
                self.dispatch = None;
            }
            self.in_place_active = None;
            self.in_place_object = None;
            if let Some(ole) = self.ole_object.take() {
                // SAFETY: `IOleObject` slot 6 = `Close(OLECLOSE_NOSAVE)`，slot 3 = `SetClientSite(NULL)`。
                unsafe {
                    let fn_close: unsafe extern "system" fn(*mut c_void, u32) -> Hresult =
                        std::mem::transmute(vtable_slot(ole.as_raw(), 6));
                    let _ = fn_close(ole.as_raw(), OLECLOSE_NOSAVE);
                    let fn_set_site: unsafe extern "system" fn(
                        *mut c_void,
                        *mut c_void,
                    ) -> Hresult = std::mem::transmute(vtable_slot(ole.as_raw(), 3));
                    let _ = fn_set_site(ole.as_raw(), null_mut());
                }
                drop(ole);
            }
            if !self.site_inner.is_null() {
                let site_ptr =
                    unsafe { (&mut (*self.site_inner).site as *mut ComSubObject).cast::<c_void>() };
                self.site_inner = null_mut();
                // SAFETY: 释放本宿主所持有的主引用；若控件已完全释放则立即回收堆内存。
                unsafe {
                    let _ = com_site_release(site_ptr);
                }
            }
            self.connected = false;
            self.zoom_applied = false;
        }

        /// 在不建立任何网络连接的前提下，完整校验系统 COM 控件的全部安全与显示属性回读。
        fn run_self_probe(&mut self) -> Result<MstscaxProbeReport, RdpError> {
            let synthetic_cfg = RdpSessionConfig {
                session_id: Uuid::nil(),
                host_id: None,
                display_name: "OwnCore COM 探针".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: 3389,
                domain: None,
                username: "owncore-probe".to_owned(),
                options: RdpOptions {
                    width: 1280,
                    height: 720,
                    enable_nla: true,
                    auto_reconnect: false,
                    smart_sizing: true,
                    desktop_scale_factor: 100,
                    network_speed: NetworkSpeedProfile::AutoDetect,
                    ..RdpOptions::default()
                },
                proxy: None,
                pinned_cert_sha256: None,
                approval_ticket_id: None,
            };
            let synthetic_pass = SecretString::new("synthetic-probe-never-sent".to_owned());

            self.configure(
                &synthetic_cfg,
                &synthetic_cfg.host,
                synthetic_cfg.port,
                &synthetic_pass,
                MstscaxConfigureOptions {
                    override_dimensions: None,
                    override_desktop_scale: None,
                    initial_smart_sizing: true,
                },
            )?;

            let adv = self.advanced_settings()?;
            let auth_level = dispatch_get_property(&adv, "AuthenticationLevel")?.as_i64()? as u32;
            if auth_level != RDP_AUTHENTICATION_PROMPT {
                return Err(RdpError::SecurityPolicyViolation(format!(
                    "AuthenticationLevel 未生效（期望 2，实际 {auth_level}）"
                )));
            }
            let nla = dispatch_get_property(&adv, "EnableCredSspSupport")?.as_bool()?;
            if !nla {
                return Err(RdpError::SecurityPolicyViolation(
                    "EnableCredSspSupport 回读为 false".to_owned(),
                ));
            }
            let public_mode = dispatch_get_property(&adv, "PublicMode")?.as_bool()?;
            if public_mode {
                return Err(RdpError::SecurityPolicyViolation(
                    "PublicMode 回读异常（应为 false）".to_owned(),
                ));
            }
            let bmp = dispatch_get_property(&adv, "BitmapPeristence")?.as_i64()?;
            let cache = dispatch_get_property(&adv, "CachePersistenceActive")?.as_i64()?;
            if bmp != 0 || cache != 0 {
                return Err(RdpError::SecurityPolicyViolation(format!(
                    "位图磁盘缓存未彻底禁用（BitmapPeristence={bmp}, CachePersistenceActive={cache}）"
                )));
            }
            let smart = dispatch_get_property(&adv, "SmartSizing")?.as_bool()?;
            if !smart {
                return Err(RdpError::Com("SmartSizing 回读未启用".to_owned()));
            }

            // 再次验证 IMsRdpClientNonScriptable5 全部 4 项开关回读为 0
            self.enforce_zero_credential_storage()?;

            // 校验全部合法 DesktopScaleFactor 档位写入与回读
            for &scale in &ALLOWED_DESKTOP_SCALE_FACTORS {
                self.configure_desktop_scale(scale)?;
            }
            self.configure_desktop_scale(100)?;

            // 校验网络预设回读
            for profile in [
                NetworkSpeedProfile::AutoDetect,
                NetworkSpeedProfile::Modem56k,
                NetworkSpeedProfile::Wan,
                NetworkSpeedProfile::Lan,
            ] {
                self.configure_network_performance(profile)?;
            }

            // 校验握手期提前切换固定倍率会标记待补刷，随后还原为 SmartSizing
            self.set_zoom(125)?;
            if self.zoom_percent() != 125 || !self.needs_zoom_sync() {
                return Err(RdpError::Com(
                    "握手期提前切换固定倍率后未正确标记 needs_zoom_sync".to_owned(),
                ));
            }
            self.set_smart_sizing(true)?;
            if self.zoom_percent() != 0 || self.needs_zoom_sync() {
                return Err(RdpError::Com(
                    "还原 SmartSizing 后未清除 needs_zoom_sync 状态".to_owned(),
                ));
            }

            // 清理临时探针密码
            self.clear_password();

            Ok(MstscaxProbeReport {
                client_version: self.version,
                nla_enabled: nla,
                authentication_level: auth_level,
                public_mode,
                disk_bitmap_cache_disabled: bmp == 0 && cache == 0,
                credential_restrictions_verified: true,
                extended_settings_verified: true,
            })
        }
    }

    impl Drop for MsRdpClientHost {
        fn drop(&mut self) {
            self.close();
        }
    }

    struct ActiveZoomAccess<'a> {
        host: &'a MsRdpClientHost,
        advanced: &'a ComPtr,
    }

    impl ZoomSettingsAccess for ActiveZoomAccess<'_> {
        fn smart_sizing(&self) -> Result<bool, RdpError> {
            dispatch_get_property(self.advanced, "SmartSizing")?.as_bool()
        }

        fn set_smart_sizing(&mut self, enabled: bool) -> Result<(), RdpError> {
            dispatch_put_property(
                self.advanced,
                "SmartSizing",
                OwnedVariant::from_bool(enabled),
            )
        }

        fn zoom_level(&self) -> Result<u16, RdpError> {
            let raw = self.host.extended_uint_property("ZoomLevel", 0, true)?;
            Ok(raw as u16)
        }

        fn set_zoom_level(&mut self, zoom: u16) -> Result<(), RdpError> {
            let _ = self
                .host
                .extended_uint_property("ZoomLevel", u32::from(zoom), false)?;
            Ok(())
        }
    }

    unsafe extern "system" fn probe_wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        // SAFETY: 标准 Win32 默认窗口过程。
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }

    /// 独立探针函数：在专用 STA 线程内创建隐藏测试窗，验证系统 `mstscax.dll` 加载、NLA、
    /// `AuthenticationLevel=2`、位图缓存关闭、`IMsRdpExtendedSettings` 与 4 项 `NonScriptable5` 回读为 0，
    /// 全程不建立任何网络连接。
    pub fn probe_mstscax_com() -> Result<MstscaxProbeReport, RdpError> {
        std::thread::Builder::new()
            .name("owncore-mstscax-probe".to_owned())
            .spawn(probe_on_sta_thread)
            .map_err(|e| RdpError::Window(format!("启动 mstscax 探针 STA 线程失败: {e}")))?
            .join()
            .map_err(|_| RdpError::Com("mstscax 探针线程异常退出".to_owned()))?
    }

    fn probe_on_sta_thread() -> Result<MstscaxProbeReport, RdpError> {
        // SAFETY: 当前为全新独立线程，执行 STA OLE 初始化并在退出前对称释放。
        let hr = unsafe { OleInitialize(null_mut()) };
        if hr < 0 {
            return Err(RdpError::Com(format!(
                "探针线程 OleInitialize 失败（HRESULT 0x{:08X}）",
                hr as u32
            )));
        }
        struct OleGuard;
        impl Drop for OleGuard {
            fn drop(&mut self) {
                // SAFETY: 与上方 `OleInitialize` 成对调用。
                unsafe { OleUninitialize() };
            }
        }
        let _ole_guard = OleGuard;

        // SAFETY: 获取当前进程模块句柄。
        let hinst = unsafe { GetModuleHandleW(null()) };
        let class_name = to_wide_null("OwnCore.MstscaxProbe");
        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: 0,
            lpfn_wnd_proc: probe_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: 0,
        };
        // SAFETY: 重复注册同一类名在同进程中安全无害。
        unsafe {
            let _ = RegisterClassExW(&wc);
        }

        let title = to_wide_null("OwnCore mstscax COM Probe");
        // 创建隐藏窗口（不带 WS_VISIBLE）用于承载 ActiveX 控件
        const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
        const WS_CLIPCHILDREN: u32 = 0x0200_0000;
        // SAFETY: 标准 Win32 隐藏测试窗口创建。
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                0,
                0,
                640,
                480,
                0,
                0,
                hinst,
                null_mut(),
            )
        };
        if hwnd == 0 {
            return Err(RdpError::Window("创建 mstscax 探针隐藏窗口失败".to_owned()));
        }

        struct WindowGuard(isize);
        impl Drop for WindowGuard {
            fn drop(&mut self) {
                if self.0 != 0 {
                    // SAFETY: 销毁当前线程创建的隐藏测试窗口。
                    unsafe {
                        let _ = DestroyWindow(self.0);
                    }
                }
            }
        }
        let _win_guard = WindowGuard(hwnd);

        let mut rect = WinRect::default();
        // SAFETY: 读取隐藏窗口客户区矩形。
        unsafe {
            let _ = GetClientRect(hwnd, &mut rect);
        }
        let mut host = MsRdpClientHost::new(hwnd, rect)?;
        let report = host.run_self_probe();
        host.close();
        report
    }
}

#[cfg(windows)]
pub use imp::{
    MsRdpClientHost, OleInitialize, OleUninitialize, WinMsg, WinPoint, WinRect, probe_mstscax_com,
};

#[cfg(not(windows))]
/// 非 Windows 平台占位探针（返回不支持平台错误）。
pub fn probe_mstscax_com() -> Result<MstscaxProbeReport, RdpError> {
    Err(RdpError::UnsupportedPlatform)
}
