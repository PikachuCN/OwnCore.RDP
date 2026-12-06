//! 保险库领域模型：主机资产、分组、自定义列、RDP 选项覆盖、运行模式与加密备份头。

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DEFAULT_RDP_PORT;
use crate::proxy::{ControlPlaneProxyConfig, ProxyBinding, ProxyProfile};
use crate::sensitive::SensitiveString;

/// 加密备份文件魔数标识。
pub const BACKUP_HEADER_MAGIC: &str = "OWNCORE-BACKUP-V1";

/// 加密备份清单版本号。
pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// 自动跟随本机显示器 DPI 缩放标识（`0`）。
pub const AUTO_DPI_SCALE_FACTOR: u16 = 0;

/// 远程桌面 DPI 缩放百分比最小值（100%）。
pub const MIN_DPI_SCALE_FACTOR: u16 = 100;

/// 远程桌面 DPI 缩放百分比最大值（300%）。
pub const MAX_DPI_SCALE_FACTOR: u16 = 300;

fn default_true() -> bool {
    true
}

fn default_rdp_port() -> u16 {
    DEFAULT_RDP_PORT
}

fn default_rdp_width() -> u16 {
    0
}

fn default_rdp_height() -> u16 {
    0
}

fn default_dpi_scale() -> u16 {
    AUTO_DPI_SCALE_FACTOR
}

fn default_max_reconnect_attempts() -> u8 {
    5
}

fn default_idle_lock_seconds() -> u32 {
    900
}

fn default_auto_backup_retention() -> u16 {
    30
}

/// 主机 5 档彩色视觉标记（`0..=4`，继承 RDM 彩色标记并对齐 ClashTest 克制语义色）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
#[repr(u8)]
pub enum HostMark {
    /// 0：琥珀色标记（关注/待处理）。
    Amber = 0,
    /// 1：翡翠绿标记（稳定/常用）。
    Emerald = 1,
    /// 2：天蓝色标记（核心/强调）。
    Sky = 2,
    /// 3：玫瑰红标记（高敏/生产关键）。
    Rose = 3,
    /// 4：紫罗兰标记（跳板/测试环境）。
    Violet = 4,
}

impl HostMark {
    /// 全部 5 档标记枚举列表。
    pub const ALL: [Self; 5] = [
        Self::Amber,
        Self::Emerald,
        Self::Sky,
        Self::Rose,
        Self::Violet,
    ];

    /// 返回 `0..=4` 数值索引。
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// 按 `0..=4` 数值索引构造标记。
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::Amber),
            1 => Some(Self::Emerald),
            2 => Some(Self::Sky),
            3 => Some(Self::Rose),
            4 => Some(Self::Violet),
            _ => None,
        }
    }

    /// 返回中文展示名称（无 Emoji）。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Amber => "琥珀",
            Self::Emerald => "翡翠",
            Self::Sky => "天蓝",
            Self::Rose => "玫瑰",
            Self::Violet => "紫罗兰",
        }
    }
}

impl From<HostMark> for u8 {
    fn from(mark: HostMark) -> Self {
        mark.index()
    }
}

impl TryFrom<u8> for HostMark {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_index(value)
            .ok_or_else(|| format!("主机彩色标记索引超出有效范围 0..=4: {value}"))
    }
}

/// 主机凭据来源模型：云端零知识 E2EE、手机本地 Vault 或连接时临时询问。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CredentialSource {
    /// 存储在云端或本地零知识 E2EE 保险库中的加密凭据条目。
    CloudE2ee { secret_id: Uuid },
    /// 存储在手机端 IndexedDB 本地保险库中的凭据引用（明文密码永不入云）。
    PhoneVault { phone_cred_ref: String },
    /// 每次建立连接时由用户临时输入，不持久化。
    #[default]
    AskOnConnect,
}

/// 主机或分组安全等级。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    /// 日常快速会话：2FA 解锁后可直接一键或批量连接。
    #[default]
    FastSession,
    /// 高敏强审批：每次建立会话必须由手机端显式逐次批准。
    RequirePhoneApproval,
}

/// RDP 色彩深度（8 / 15 / 16 / 24 / 32 位）。
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "u8", into = "u8")]
#[repr(u8)]
pub enum ColorDepth {
    Bpp8 = 8,
    Bpp15 = 15,
    Bpp16 = 16,
    Bpp24 = 24,
    #[default]
    Bpp32 = 32,
}

impl ColorDepth {
    /// 返回色深位数值。
    pub const fn bits(self) -> u8 {
        self as u8
    }

    /// 校验并构造合法色深值。
    pub const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            8 => Some(Self::Bpp8),
            15 => Some(Self::Bpp15),
            16 => Some(Self::Bpp16),
            24 => Some(Self::Bpp24),
            32 => Some(Self::Bpp32),
            _ => None,
        }
    }
}

impl From<ColorDepth> for u8 {
    fn from(depth: ColorDepth) -> Self {
        depth.bits()
    }
}

impl TryFrom<u8> for ColorDepth {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Self::from_bits(value)
            .ok_or_else(|| format!("不支持的 RDP 色深位数值（仅支持 8/15/16/24/32）: {value}"))
    }
}

/// 远程音频重定向策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioRedirectionMode {
    /// 在本机播放远端音频。
    PlayOnThisComputer,
    /// 在远端主机保留播放。
    PlayOnRemoteComputer,
    /// 不播放音频（默认，减少带宽占用）。
    #[default]
    DoNotPlay,
}

/// RDP 网络质量档位（对应 RDP 连接类型体验优化）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkSpeedProfile {
    /// 自动探测网络质量（默认）。
    #[default]
    AutoDetect,
    Modem56k,
    BroadbandLow,
    Satellite,
    BroadbandHigh,
    Wan,
    Lan,
}

/// Windows 组合键（如 `Alt+Tab`、`Win`）作用目标模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardHookMode {
    /// 始终作用于本地计算机。
    OnLocalComputer,
    /// 始终作用于远程计算机。
    OnRemoteComputer,
    /// 仅在全屏模式下作用于远程计算机（默认）。
    #[default]
    OnlyWhenFullScreen,
}

/// 拆出窗口初始屏幕坐标（逻辑像素）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WindowPosition {
    pub x: i32,
    pub y: i32,
}

/// RDP 显示与缩放三态互斥模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpDisplayMode {
    /// 动态分辨率：远端分辨率随窗口物理像素实时同步，1:1 锐利；小窗 `< 800x600` 或远端不支持时自动等比居中适应。
    #[default]
    DynamicResolution,
    /// 等比适应窗口：锁定远端分辨率绝不改写，`SmartSizing = true` + 严格宽高比 Letterbox/Pillarbox 居中。
    FitAspect,
    /// 固定画布倍率：`50/75/100/125/150/200%`，锁定远端分辨率，关闭 `SmartSizing`，写入 `ZoomLevel`，`100%` 即 1:1 原始像素。
    FixedZoom,
}

impl RdpDisplayMode {
    /// 返回中文展示名称（零 Emoji）。
    pub const fn label(self) -> &'static str {
        match self {
            Self::DynamicResolution => "动态分辨率",
            Self::FitAspect => "等比适应窗口",
            Self::FixedZoom => "固定画布倍率",
        }
    }
}

/// RDP 本地窗口画面缩放填充模式（与远端分辨率锁定策略正交解耦）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpScaleMode {
    /// 等比居中适应窗口（默认，启用 `SmartSizing` 保持宽高比）。
    #[default]
    FitAspect,
    /// 铺满窗口去黑边（启用 `SmartSizing` 占满内容区，适配小方格微窗）。
    StretchFill,
    /// 固定画布倍率（50–200%，关闭 `SmartSizing` 并写入 `ZoomLevel`）。
    FixedZoom,
}

impl RdpScaleMode {
    /// 返回中文展示名称（零 Emoji）。
    pub const fn label(self) -> &'static str {
        match self {
            Self::FitAspect => "等比居中",
            Self::StretchFill => "铺满填充",
            Self::FixedZoom => "固定倍率",
        }
    }
}

/// 全局或最终解析后的完整 RDP 连接选项。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptions {
    /// 桌面宽度（`0` 表示自动适配窗口或显示器物理尺寸）。
    #[serde(default = "default_rdp_width")]
    pub width: u16,
    /// 桌面高度（`0` 表示自动适配窗口或显示器物理尺寸）。
    #[serde(default = "default_rdp_height")]
    pub height: u16,
    /// 是否以全屏模式启动。
    #[serde(default)]
    pub fullscreen: bool,
    /// 色彩深度（8 / 15 / 16 / 24 / 32）。
    #[serde(default)]
    pub color_depth: ColorDepth,
    /// 远程音频播放模式。
    #[serde(default)]
    pub audio_mode: AudioRedirectionMode,
    /// 是否重定向本机麦克风录音输入。
    #[serde(default)]
    pub redirect_microphone: bool,
    /// 是否启用双向文本剪贴板共享。
    #[serde(default = "default_true")]
    pub redirect_clipboard: bool,
    /// 映射至远端的本地驱动器或共享路径列表（如 `["C", "D"]`）。
    #[serde(default)]
    pub redirect_drives: Vec<String>,
    /// 网络速度与画质档位。
    #[serde(default)]
    pub network_speed: NetworkSpeedProfile,
    /// 是否强制启用网络级别身份验证（NLA / CredSSP）。
    #[serde(default = "default_true")]
    pub enable_nla: bool,
    /// 断线后是否自动指数退避重连。
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    /// 自动重连最大尝试次数。
    #[serde(default = "default_max_reconnect_attempts")]
    pub max_reconnect_attempts: u8,
    /// 是否启用智能缩放（向后兼容旧版配置；优先由 [`display_mode`](Self::display_mode) 统一控制）。
    #[serde(default = "default_true")]
    pub smart_sizing: bool,
    /// 独立窗口是否默认置顶。
    #[serde(default)]
    pub window_topmost: bool,
    /// 是否启用持久位图缓存。
    #[serde(default = "default_true")]
    pub persistent_bitmap_caching: bool,
    /// 系统组合键转发模式。
    #[serde(default)]
    pub keyboard_hook_mode: KeyboardHookMode,
    /// 远程桌面 DPI 缩放百分比（`0` 表示自动跟随本机显示器 DPI，非零有效范围 `100..=300`）。
    #[serde(default = "default_dpi_scale")]
    pub desktop_scale_factor: u16,
    /// 是否启用 `DISPLAYCONTROL` 动态分辨率调整（向后兼容旧版配置；优先由 [`resolution_locked`](Self::resolution_locked) 与 [`display_mode`](Self::display_mode) 统一控制）。
    #[serde(default)]
    pub dynamic_resolution: bool,
    /// 三态互斥显示模式（向后兼容字段；`None` 时按历史 JSON 的 `dynamic_resolution` / `smart_sizing` 自动推导）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_mode: Option<RdpDisplayMode>,
    /// 是否锁定远端桌面分辨率（默认 `Some(true)`；`None` 时兼容旧版 JSON 按 `display_mode` / `dynamic_resolution` 自动推导）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_locked: Option<bool>,
    /// 本地窗口画面缩放填充模式（默认 `Some(RdpScaleMode::FitAspect)`；`None` 时按 `display_mode` / `smart_sizing` 自动推导）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_mode: Option<RdpScaleMode>,
    /// 平铺至紧凑方格微窗时是否自动启用 22px 超薄顶栏（默认 `true`）。
    #[serde(default = "default_true")]
    pub compact_chrome_on_tile: bool,
    /// 拆出窗口初始坐标（`None` 表示自动居中或按排列策略摆放）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_window_pos: Option<WindowPosition>,
}

impl Default for RdpOptions {
    fn default() -> Self {
        Self {
            width: default_rdp_width(),
            height: default_rdp_height(),
            fullscreen: false,
            color_depth: ColorDepth::Bpp32,
            audio_mode: AudioRedirectionMode::DoNotPlay,
            redirect_microphone: false,
            redirect_clipboard: true,
            redirect_drives: Vec::new(),
            network_speed: NetworkSpeedProfile::AutoDetect,
            enable_nla: true,
            auto_reconnect: true,
            max_reconnect_attempts: default_max_reconnect_attempts(),
            smart_sizing: true,
            window_topmost: false,
            persistent_bitmap_caching: true,
            keyboard_hook_mode: KeyboardHookMode::OnlyWhenFullScreen,
            desktop_scale_factor: default_dpi_scale(),
            dynamic_resolution: false,
            display_mode: Some(RdpDisplayMode::FitAspect),
            resolution_locked: Some(true),
            scale_mode: Some(RdpScaleMode::FitAspect),
            compact_chrome_on_tile: true,
            initial_window_pos: None,
        }
    }
}

impl RdpOptions {
    /// 将 DPI 缩放系数钳制至合法区间：`0` 保留为自动跟随本机显示器 DPI，非零值钳制至 `100..=300`。
    pub const fn clamp_dpi_scale(scale: u16) -> u16 {
        if scale == AUTO_DPI_SCALE_FACTOR {
            AUTO_DPI_SCALE_FACTOR
        } else if scale < MIN_DPI_SCALE_FACTOR {
            MIN_DPI_SCALE_FACTOR
        } else if scale > MAX_DPI_SCALE_FACTOR {
            MAX_DPI_SCALE_FACTOR
        } else {
            scale
        }
    }

    /// 解析当前是否锁定远端桌面分辨率（优先读取 `resolution_locked`，缺失时兼容旧版 `display_mode` 与 `dynamic_resolution`）。
    pub const fn effective_resolution_locked(&self) -> bool {
        if let Some(locked) = self.resolution_locked {
            locked
        } else if let Some(mode) = self.display_mode {
            !matches!(mode, RdpDisplayMode::DynamicResolution)
        } else {
            !self.dynamic_resolution
        }
    }

    /// 解析当前生效的本地窗口画面缩放填充模式（优先读取 `scale_mode`，缺失时从 `display_mode` / `smart_sizing` 推导）。
    pub const fn effective_scale_mode(&self) -> RdpScaleMode {
        if let Some(mode) = self.scale_mode {
            mode
        } else if let Some(display_mode) = self.display_mode {
            match display_mode {
                RdpDisplayMode::FixedZoom => RdpScaleMode::FixedZoom,
                RdpDisplayMode::DynamicResolution | RdpDisplayMode::FitAspect => {
                    RdpScaleMode::FitAspect
                }
            }
        } else if self.smart_sizing {
            RdpScaleMode::FitAspect
        } else {
            RdpScaleMode::FixedZoom
        }
    }

    /// 解析当前生效的三态互斥显示模式（兼容旧版调用方；自动映射自正交 `resolution_locked` 与 `scale_mode`）。
    pub const fn effective_display_mode(&self) -> RdpDisplayMode {
        if !self.effective_resolution_locked() {
            RdpDisplayMode::DynamicResolution
        } else if matches!(self.effective_scale_mode(), RdpScaleMode::FixedZoom) {
            RdpDisplayMode::FixedZoom
        } else {
            RdpDisplayMode::FitAspect
        }
    }

    /// 切换远端分辨率锁定状态，保留既有本地缩放模式，并同步更新向后兼容字段。
    pub fn set_resolution_locked(&mut self, locked: bool) {
        let scale = self.effective_scale_mode();
        self.resolution_locked = Some(locked);
        self.scale_mode = Some(scale);
        self.dynamic_resolution = !locked;
        self.smart_sizing = !matches!(scale, RdpScaleMode::FixedZoom);
        self.display_mode = Some(self.effective_display_mode());
    }

    /// 切换本地窗口画面缩放填充模式，保留既有远端分辨率锁定策略，并同步更新向后兼容字段。
    pub fn set_scale_mode(&mut self, mode: RdpScaleMode) {
        let locked = self.effective_resolution_locked();
        self.resolution_locked = Some(locked);
        self.scale_mode = Some(mode);
        self.dynamic_resolution = !locked;
        self.smart_sizing = !matches!(mode, RdpScaleMode::FixedZoom);
        self.display_mode = Some(self.effective_display_mode());
    }

    /// 切换三态互斥显示模式，并同步更新 `resolution_locked`、`scale_mode`、`dynamic_resolution` 与 `smart_sizing` 标志。
    pub fn set_display_mode(&mut self, mode: RdpDisplayMode) {
        let locked = !matches!(mode, RdpDisplayMode::DynamicResolution);
        let scale = match mode {
            RdpDisplayMode::FixedZoom => RdpScaleMode::FixedZoom,
            RdpDisplayMode::DynamicResolution | RdpDisplayMode::FitAspect => {
                RdpScaleMode::FitAspect
            }
        };
        self.display_mode = Some(mode);
        self.resolution_locked = Some(locked);
        self.scale_mode = Some(scale);
        self.dynamic_resolution = !locked;
        self.smart_sizing = !matches!(scale, RdpScaleMode::FixedZoom);
    }

    /// 将主机级局部覆盖应用到全局基线配置，产出最终生效的 [`RdpOptions`]。
    pub fn apply_override(&self, ov: &RdpOptionsOverride) -> Self {
        let base_locked = self.effective_resolution_locked();
        let base_scale = self.effective_scale_mode();

        let resolved_locked = if let Some(locked) = ov.resolution_locked {
            locked
        } else if let Some(mode) = ov.display_mode {
            !matches!(mode, RdpDisplayMode::DynamicResolution)
        } else if let Some(dyn_res) = ov.dynamic_resolution {
            !dyn_res
        } else if ov.scale_mode.is_none() && ov.smart_sizing == Some(false) {
            true
        } else {
            base_locked
        };

        let resolved_scale = if let Some(scale) = ov.scale_mode {
            scale
        } else if let Some(mode) = ov.display_mode {
            match mode {
                RdpDisplayMode::FixedZoom => RdpScaleMode::FixedZoom,
                RdpDisplayMode::DynamicResolution | RdpDisplayMode::FitAspect => {
                    RdpScaleMode::FitAspect
                }
            }
        } else if let Some(smart) = ov.smart_sizing {
            if smart {
                if matches!(base_scale, RdpScaleMode::StretchFill) {
                    RdpScaleMode::StretchFill
                } else {
                    RdpScaleMode::FitAspect
                }
            } else {
                RdpScaleMode::FixedZoom
            }
        } else if ov.dynamic_resolution == Some(true)
            && matches!(base_scale, RdpScaleMode::FixedZoom)
        {
            RdpScaleMode::FitAspect
        } else {
            base_scale
        };

        let mut merged = Self {
            width: ov.width.unwrap_or(self.width),
            height: ov.height.unwrap_or(self.height),
            fullscreen: ov.fullscreen.unwrap_or(self.fullscreen),
            color_depth: ov.color_depth.unwrap_or(self.color_depth),
            audio_mode: ov.audio_mode.unwrap_or(self.audio_mode),
            redirect_microphone: ov.redirect_microphone.unwrap_or(self.redirect_microphone),
            redirect_clipboard: ov.redirect_clipboard.unwrap_or(self.redirect_clipboard),
            redirect_drives: ov
                .redirect_drives
                .clone()
                .unwrap_or_else(|| self.redirect_drives.clone()),
            network_speed: ov.network_speed.unwrap_or(self.network_speed),
            enable_nla: ov.enable_nla.unwrap_or(self.enable_nla),
            auto_reconnect: ov.auto_reconnect.unwrap_or(self.auto_reconnect),
            max_reconnect_attempts: ov
                .max_reconnect_attempts
                .unwrap_or(self.max_reconnect_attempts),
            smart_sizing: !matches!(resolved_scale, RdpScaleMode::FixedZoom),
            window_topmost: ov.window_topmost.unwrap_or(self.window_topmost),
            persistent_bitmap_caching: ov
                .persistent_bitmap_caching
                .unwrap_or(self.persistent_bitmap_caching),
            keyboard_hook_mode: ov.keyboard_hook_mode.unwrap_or(self.keyboard_hook_mode),
            desktop_scale_factor: Self::clamp_dpi_scale(
                ov.desktop_scale_factor.unwrap_or(self.desktop_scale_factor),
            ),
            dynamic_resolution: !resolved_locked,
            display_mode: None,
            resolution_locked: Some(resolved_locked),
            scale_mode: Some(resolved_scale),
            compact_chrome_on_tile: ov
                .compact_chrome_on_tile
                .unwrap_or(self.compact_chrome_on_tile),
            initial_window_pos: ov.initial_window_pos.or(self.initial_window_pos),
        };
        merged.display_mode = Some(merged.effective_display_mode());
        merged
    }
}

/// 主机级 RDP 局部覆盖配置（未设置的字段全部继承全局默认 [`RdpOptions`]）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpOptionsOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fullscreen: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_depth: Option<ColorDepth>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_mode: Option<AudioRedirectionMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_microphone: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_clipboard: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_drives: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_speed: Option<NetworkSpeedProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_nla: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_reconnect: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_reconnect_attempts: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smart_sizing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_topmost: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistent_bitmap_caching: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard_hook_mode: Option<KeyboardHookMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desktop_scale_factor: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic_resolution: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_mode: Option<RdpDisplayMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution_locked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_mode: Option<RdpScaleMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compact_chrome_on_tile: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_window_pos: Option<WindowPosition>,
}

impl RdpOptionsOverride {
    /// 判断是否未指定任何局部覆盖项。
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// 主机资产条目（密文存储于 E2EE 保险库；不包含明文 RDP 密码）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEntry {
    /// 主机唯一标识。
    pub id: Uuid,
    /// 显示名称。
    pub name: String,
    /// 目标主机地址（IPv4、IPv6、单段主机名或域名，不含方括号与端口）。
    pub host: String,
    /// 目标 RDP 端口（默认 3389）。
    #[serde(default = "default_rdp_port")]
    pub port: u16,
    /// Windows 域名称（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 登录用户名。
    pub username: String,
    /// 凭据来源模型。
    #[serde(default)]
    pub credential_source: CredentialSource,
    /// 安全等级（快连或高敏强审批）。
    #[serde(default)]
    pub security_tier: SecurityTier,
    /// 所属分组 ID（`None` 表示未分组）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<Uuid>,
    /// 可选彩色视觉标记（`0..=4`）。
    #[serde(default, alias = "mark_index", skip_serializing_if = "Option::is_none")]
    pub mark: Option<HostMark>,
    /// 检索与筛选标签。
    #[serde(default)]
    pub tags: Vec<String>,
    /// 备注信息。
    #[serde(default)]
    pub notes: String,
    /// RDM 风格自定义列字段映射（支持 `标签|https://...` 可点击单元格）。
    #[serde(default)]
    pub custom_fields: BTreeMap<String, String>,
    /// 主机级代理绑定覆盖。
    #[serde(default)]
    pub proxy_override: ProxyBinding,
    /// 主机级 RDP 连接选项覆盖。
    #[serde(default)]
    pub rdp_override: RdpOptionsOverride,
    /// TOFU 钉扎的服务器 TLS 证书 SHA-256 指纹（小写 64 位十六进制）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_cert_sha256: Option<String>,
    /// 同分组内的手工排序权值。
    #[serde(default)]
    pub sort_order: i64,
    /// 是否置顶收藏至总览快速直连区。
    #[serde(default)]
    pub favorite: bool,
    /// 最近成功连接时间戳（Unix 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connected_at: Option<i64>,
    /// 创建时间戳（Unix 秒）。
    #[serde(default)]
    pub created_at: i64,
    /// 更新时间戳（Unix 秒）。
    #[serde(default)]
    pub updated_at: i64,
}

/// 主机树状分组定义（支持多级父分组、默认代理与安全级别继承）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEntry {
    /// 分组唯一标识。
    pub id: Uuid,
    /// 分组名称。
    pub name: String,
    /// 父分组 ID（`None` 表示顶级分组）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<Uuid>,
    /// 分组树中默认是否展开。
    #[serde(default = "default_true")]
    pub is_expanded: bool,
    /// 分组级默认代理绑定。
    #[serde(default)]
    pub proxy_override: ProxyBinding,
    /// 分组级默认安全级别（`None` 表示继承父分组或系统默认）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_security_tier: Option<SecurityTier>,
    /// 排序权值。
    #[serde(default)]
    pub sort_order: i64,
    /// 更新时间戳（Unix 秒）。
    #[serde(default)]
    pub updated_at: i64,
}

/// 主机表内置列类型（`None` 代表用户自定义列，数据存放在 `HostEntry.custom_fields`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuiltInColumnKind {
    Name,
    HostAddress,
    Latency,
    Username,
    CredentialSource,
    SecurityTier,
    Proxy,
    Group,
    Tags,
    Notes,
    LastConnected,
    SessionStatus,
}

/// 主机表格列定义（支持 RDM 风格自定义列宽、显隐与固定列）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// 列唯一标识。
    pub id: Uuid,
    /// 稳定列键名（自定义列时对应 `HostEntry.custom_fields` 中的键）。
    pub key: String,
    /// 列头显示标题。
    pub name: String,
    /// 列宽（逻辑像素）。
    pub width_px: u16,
    /// 是否显示该列。
    #[serde(default = "default_true")]
    pub visible: bool,
    /// 是否固定在表格左侧。
    #[serde(default)]
    pub pinned: bool,
    /// 内置列类别（自定义列为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub built_in_kind: Option<BuiltInColumnKind>,
    /// 列展示顺序。
    #[serde(default)]
    pub sort_order: i64,
}

impl ColumnDef {
    /// 返回内置「延迟」列的默认定义（确定性 UUID，供初始化与旧库自动补全迁移复用）。
    pub fn default_latency_column() -> Self {
        Self {
            id: Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_000a),
            key: "latency".to_string(),
            name: "延迟".to_string(),
            width_px: 86,
            visible: true,
            pinned: false,
            built_in_kind: Some(BuiltInColumnKind::Latency),
            sort_order: 2,
        }
    }

    /// 返回桌面端默认的内置列布局（确定性 UUID，便于首次初始化与重置）。
    pub fn default_columns() -> Vec<Self> {
        let specs = [
            (
                1u128,
                "name",
                "名称",
                180u16,
                true,
                true,
                BuiltInColumnKind::Name,
            ),
            (
                2,
                "host_address",
                "计算机",
                180,
                true,
                false,
                BuiltInColumnKind::HostAddress,
            ),
            (
                0x0a,
                "latency",
                "延迟",
                86,
                true,
                false,
                BuiltInColumnKind::Latency,
            ),
            (
                3,
                "username",
                "用户名",
                130,
                true,
                false,
                BuiltInColumnKind::Username,
            ),
            (
                4,
                "security_tier",
                "安全等级",
                110,
                true,
                false,
                BuiltInColumnKind::SecurityTier,
            ),
            (
                5,
                "proxy",
                "代理",
                120,
                true,
                false,
                BuiltInColumnKind::Proxy,
            ),
            (
                6,
                "notes",
                "备注",
                200,
                true,
                false,
                BuiltInColumnKind::Notes,
            ),
            (
                7,
                "credential_source",
                "凭据来源",
                120,
                false,
                false,
                BuiltInColumnKind::CredentialSource,
            ),
            (
                8,
                "tags",
                "标签",
                150,
                false,
                false,
                BuiltInColumnKind::Tags,
            ),
            (
                9,
                "last_connected",
                "最近连接",
                140,
                false,
                false,
                BuiltInColumnKind::LastConnected,
            ),
        ];

        specs
            .into_iter()
            .enumerate()
            .map(
                |(idx, (id_num, key, name, width_px, visible, pinned, kind))| Self {
                    id: Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_0000 | id_num),
                    key: key.to_string(),
                    name: name.to_string(),
                    width_px,
                    visible,
                    pinned,
                    built_in_kind: Some(kind),
                    sort_order: idx as i64,
                },
            )
            .collect()
    }
}

/// 云端与本地保险库中加密条目的逻辑分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultItemType {
    Host,
    Group,
    Column,
    Proxy,
    Settings,
    Secret,
}

/// 桌面端双模式保险库运行态。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultRuntimeMode {
    /// 默认云端 2FA 内存会话模式：解密态仅存内存，退出或锁定即清零。
    #[default]
    CloudSession,
    /// 个人工作站本地离线加密库模式（`.ocdb`），断网可用并支持联网双向增量同步。
    #[serde(alias = "local_offline_encrypted")]
    LocalOffline,
    /// 公共机零落地访客模式：严格禁用一切磁盘写入。
    GuestZeroDisk,
}

/// 保险库主密钥派生算法标识（桌面 Argon2id 与浏览器 WebCrypto PBKDF2 互通）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KdfAlgorithm {
    Argon2id,
    Pbkdf2Sha256,
}

/// 密钥派生参数头（非敏感，JSON 格式与 `owncore-crypto::KdfParams` 100% 互通）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "algorithm", rename_all = "kebab-case")]
pub enum KdfParams {
    /// 桌面端 Argon2id 参数（生产默认 `m=65536 KiB, t=3, p=4`）。
    Argon2id {
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    },
    /// 移动端浏览器 WebCrypto 兼容 PBKDF2-HMAC-SHA256 参数（生产默认 `600_000` 迭代）。
    Pbkdf2Sha256 { iterations: u32 },
}

impl KdfParams {
    /// 返回对应的算法枚举。
    pub const fn algorithm(self) -> KdfAlgorithm {
        match self {
            Self::Argon2id { .. } => KdfAlgorithm::Argon2id,
            Self::Pbkdf2Sha256 { .. } => KdfAlgorithm::Pbkdf2Sha256,
        }
    }
}

/// 保险库内存储的全局偏好与默认策略（对应 `VaultItemType::Settings`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// 全局默认 RDP 连接选项。
    #[serde(default)]
    pub default_rdp_options: RdpOptions,
    /// 全局默认代理配置 ID（`None` 表示默认直连）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_default_proxy_id: Option<Uuid>,
    /// 控制面 API 独立代理配置。
    #[serde(default)]
    pub control_plane_proxy: ControlPlaneProxyConfig,
    /// 是否默认启用隐私脱敏显示模式。
    #[serde(default)]
    pub privacy_mode_default: bool,
    /// 桌面空闲自动锁定秒数（`0` 表示禁用自动锁定）。
    #[serde(default = "default_idle_lock_seconds")]
    pub idle_lock_seconds: u32,
    /// 本地离线模式下是否启用自动去重快照备份。
    #[serde(default = "default_true")]
    pub auto_backup_enabled: bool,
    /// 自动快照最大保留份数。
    #[serde(default = "default_auto_backup_retention")]
    pub auto_backup_retention: u16,
    /// 关闭主窗口时是否最小化至系统托盘。
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    /// 解锁保险库后是否自动执行一次限流并发延迟测速（默认开启）。
    #[serde(default = "default_true")]
    pub auto_probe_latency_on_unlock: bool,
    /// 更新时间戳（Unix 秒）。
    #[serde(default)]
    pub updated_at: i64,
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            default_rdp_options: RdpOptions::default(),
            global_default_proxy_id: None,
            control_plane_proxy: ControlPlaneProxyConfig::default(),
            privacy_mode_default: false,
            idle_lock_seconds: default_idle_lock_seconds(),
            auto_backup_enabled: true,
            auto_backup_retention: default_auto_backup_retention(),
            minimize_to_tray: true,
            auto_probe_latency_on_unlock: true,
            updated_at: 0,
        }
    }
}

/// 独立密文凭据条目（对应 `VaultItemType::Secret`，Drop 时自动清零且 `Debug` 强制脱敏）。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: Uuid,
    /// 凭据用途标签（如 `"rdp_password"`、`"proxy_password"`、`"ssh_private_key"`）。
    pub kind: String,
    /// 凭据主密文值（仅在内存中解密或序列化进加密信封/密文块时存在，Drop 时自动清零）。
    pub value: SensitiveString,
    /// 可选附加口令（例如加密 SSH 私钥的 passphrase，Drop 时自动清零）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<SensitiveString>,
    pub updated_at: i64,
}

impl fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// 保险库逻辑完整快照（用于加密备份包 `.ocbackup` 与本地离线库序列化）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSnapshot {
    /// 快照结构版本。
    pub schema_version: u32,
    /// 快照生成时间戳（Unix 秒）。
    pub exported_at: i64,
    #[serde(default)]
    pub hosts: Vec<HostEntry>,
    #[serde(default)]
    pub groups: Vec<GroupEntry>,
    #[serde(default)]
    pub columns: Vec<ColumnDef>,
    #[serde(default)]
    pub proxies: Vec<ProxyProfile>,
    #[serde(default)]
    pub settings: VaultSettings,
    /// 可选包含的独立凭据条目（仅允许写入加密载荷，严禁明文落盘）。
    #[serde(default)]
    pub secrets: Vec<SecretRecord>,
}

/// 加密备份包（`.ocbackup`）与自动快照清单头。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupHeader {
    /// 固定魔数标识（[`BACKUP_HEADER_MAGIC`]）。
    pub magic: String,
    /// 备份封装格式版本（[`BACKUP_FORMAT_VERSION`]）。
    pub format_version: u32,
    /// 备份创建时间戳（Unix 秒）。
    pub created_at: i64,
    /// 口令派生密钥算法与成本参数。
    pub kdf: KdfParams,
    /// Base64url 编码的随机 KDF 盐值（至少 16 字节）。
    pub salt_b64: String,
    /// 对称认证加密算法标识（固定 `"aes-256-gcm"`）。
    pub aead_algorithm: String,
    /// Base64url 编码的 12 字节随机 Nonce。
    pub nonce_b64: String,
    /// 主机资产总数（便于快照列表在不解密情况下预览）。
    pub host_count: u32,
    /// 分组总数。
    pub group_count: u32,
    /// 代理配置总数。
    pub proxy_count: u32,
    /// 备份是否包含加密凭据密文。
    pub include_secrets: bool,
    /// 明文规范化内容的 SHA-256 摘要（小写十六进制，用于自动快照去重）。
    pub content_sha256: String,
    /// 可选用户备份备注。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_mark_enforces_range_0_to_4() {
        for idx in 0..=4u8 {
            let mark = HostMark::try_from(idx).expect("valid mark");
            assert_eq!(mark.index(), idx);
            let encoded = serde_json::to_string(&mark).expect("serialize mark");
            assert_eq!(encoded, idx.to_string());
            let decoded: HostMark = serde_json::from_str(&encoded).expect("deserialize mark");
            assert_eq!(decoded, mark);
        }
        assert!(HostMark::try_from(5).is_err());
        assert!(serde_json::from_str::<HostMark>("5").is_err());
    }

    #[test]
    fn color_depth_enforces_valid_rdp_depths() {
        for bits in [8u8, 15, 16, 24, 32] {
            let depth = ColorDepth::try_from(bits).expect("valid depth");
            let json = serde_json::to_string(&depth).expect("serialize depth");
            assert_eq!(json, bits.to_string());
            let back: ColorDepth = serde_json::from_str(&json).expect("deserialize depth");
            assert_eq!(back, depth);
        }
        assert!(ColorDepth::try_from(12).is_err());
        assert!(serde_json::from_str::<ColorDepth>("64").is_err());
    }

    #[test]
    fn rdp_options_override_applies_and_clamps_dpi() {
        let base = RdpOptions::default();
        let ov = RdpOptionsOverride {
            width: Some(1920),
            height: Some(1080),
            fullscreen: Some(true),
            color_depth: Some(ColorDepth::Bpp24),
            audio_mode: Some(AudioRedirectionMode::PlayOnThisComputer),
            redirect_drives: Some(vec!["C".to_string()]),
            desktop_scale_factor: Some(450),
            initial_window_pos: Some(WindowPosition { x: 100, y: 80 }),
            ..Default::default()
        };
        assert!(!ov.is_empty());
        assert!(RdpOptionsOverride::default().is_empty());

        let merged = base.apply_override(&ov);
        assert_eq!(merged.width, 1920);
        assert_eq!(merged.height, 1080);
        assert!(merged.fullscreen);
        assert_eq!(merged.color_depth, ColorDepth::Bpp24);
        assert_eq!(merged.audio_mode, AudioRedirectionMode::PlayOnThisComputer);
        assert_eq!(merged.redirect_drives, vec!["C".to_string()]);
        assert_eq!(merged.desktop_scale_factor, 300);
        assert_eq!(
            merged.initial_window_pos,
            Some(WindowPosition { x: 100, y: 80 })
        );
        assert!(merged.enable_nla);
    }

    #[test]
    fn rdp_options_defaults_display_mode_and_legacy_json_compatibility() {
        let def = RdpOptions::default();
        assert_eq!(def.width, 0);
        assert_eq!(def.height, 0);
        assert_eq!(def.desktop_scale_factor, AUTO_DPI_SCALE_FACTOR);
        assert_eq!(def.resolution_locked, Some(true));
        assert!(def.effective_resolution_locked());
        assert_eq!(def.scale_mode, Some(RdpScaleMode::FitAspect));
        assert_eq!(def.effective_scale_mode(), RdpScaleMode::FitAspect);
        assert_eq!(def.display_mode, Some(RdpDisplayMode::FitAspect));
        assert_eq!(def.effective_display_mode(), RdpDisplayMode::FitAspect);
        assert!(!def.dynamic_resolution);
        assert!(def.smart_sizing);
        assert!(def.compact_chrome_on_tile);
        assert_eq!(RdpOptions::clamp_dpi_scale(0), 0);
        assert_eq!(RdpOptions::clamp_dpi_scale(50), 100);
        assert_eq!(RdpOptions::clamp_dpi_scale(150), 150);
        assert_eq!(RdpOptions::clamp_dpi_scale(400), 300);

        // RdpScaleMode 序列化与纯中文标签
        for (mode, expected_json, expected_label) in [
            (RdpScaleMode::FitAspect, "\"fit_aspect\"", "等比居中"),
            (RdpScaleMode::StretchFill, "\"stretch_fill\"", "铺满填充"),
            (RdpScaleMode::FixedZoom, "\"fixed_zoom\"", "固定倍率"),
        ] {
            let encoded = serde_json::to_string(&mode).expect("serialize RdpScaleMode");
            assert_eq!(encoded, expected_json);
            let decoded: RdpScaleMode =
                serde_json::from_str(&encoded).expect("deserialize RdpScaleMode");
            assert_eq!(decoded, mode);
            assert_eq!(mode.label(), expected_label);
        }
        assert_eq!(RdpScaleMode::default(), RdpScaleMode::FitAspect);

        // 旧版 JSON 缺失 resolution_locked / scale_mode / display_mode 时的向后兼容推导
        let legacy_dyn: RdpOptions = serde_json::from_str(
            r#"{"width":1920,"height":1080,"dynamic_resolution":true,"smart_sizing":true}"#,
        )
        .expect("legacy dynamic");
        assert_eq!(legacy_dyn.display_mode, None);
        assert_eq!(legacy_dyn.resolution_locked, None);
        assert_eq!(legacy_dyn.scale_mode, None);
        assert!(!legacy_dyn.effective_resolution_locked());
        assert_eq!(legacy_dyn.effective_scale_mode(), RdpScaleMode::FitAspect);
        assert_eq!(
            legacy_dyn.effective_display_mode(),
            RdpDisplayMode::DynamicResolution
        );
        assert!(legacy_dyn.compact_chrome_on_tile);

        let legacy_fit: RdpOptions = serde_json::from_str(
            r#"{"width":1920,"height":1080,"dynamic_resolution":false,"smart_sizing":true}"#,
        )
        .expect("legacy fit");
        assert_eq!(legacy_fit.display_mode, None);
        assert!(legacy_fit.effective_resolution_locked());
        assert_eq!(legacy_fit.effective_scale_mode(), RdpScaleMode::FitAspect);
        assert_eq!(
            legacy_fit.effective_display_mode(),
            RdpDisplayMode::FitAspect
        );

        let legacy_fixed: RdpOptions = serde_json::from_str(
            r#"{"width":1920,"height":1080,"dynamic_resolution":false,"smart_sizing":false}"#,
        )
        .expect("legacy fixed");
        assert_eq!(legacy_fixed.display_mode, None);
        assert!(legacy_fixed.effective_resolution_locked());
        assert_eq!(legacy_fixed.effective_scale_mode(), RdpScaleMode::FixedZoom);
        assert_eq!(
            legacy_fixed.effective_display_mode(),
            RdpDisplayMode::FixedZoom
        );

        // 旧版 JSON 显式带有 display_mode 但缺少 resolution_locked / scale_mode
        let legacy_mode_dyn: RdpOptions =
            serde_json::from_str(r#"{"display_mode":"dynamic_resolution"}"#)
                .expect("legacy display_mode dynamic");
        assert_eq!(legacy_mode_dyn.resolution_locked, None);
        assert!(!legacy_mode_dyn.effective_resolution_locked());
        assert_eq!(
            legacy_mode_dyn.effective_scale_mode(),
            RdpScaleMode::FitAspect
        );
        assert_eq!(
            legacy_mode_dyn.effective_display_mode(),
            RdpDisplayMode::DynamicResolution
        );

        let legacy_mode_fixed: RdpOptions =
            serde_json::from_str(r#"{"display_mode":"fixed_zoom"}"#)
                .expect("legacy display_mode fixed");
        assert!(legacy_mode_fixed.effective_resolution_locked());
        assert_eq!(
            legacy_mode_fixed.effective_scale_mode(),
            RdpScaleMode::FixedZoom
        );
        assert_eq!(
            legacy_mode_fixed.effective_display_mode(),
            RdpDisplayMode::FixedZoom
        );

        // 空 JSON 与新默认行为一致
        let empty_opts: RdpOptions = serde_json::from_str("{}").expect("empty rdp options");
        assert!(empty_opts.effective_resolution_locked());
        assert_eq!(empty_opts.effective_scale_mode(), RdpScaleMode::FitAspect);
        assert_eq!(
            empty_opts.effective_display_mode(),
            RdpDisplayMode::FitAspect
        );
        assert!(empty_opts.compact_chrome_on_tile);

        // 正交 setter 与 set_display_mode 同步一致性
        let mut opts = RdpOptions::default();
        opts.set_scale_mode(RdpScaleMode::StretchFill);
        assert_eq!(opts.resolution_locked, Some(true));
        assert_eq!(opts.scale_mode, Some(RdpScaleMode::StretchFill));
        assert!(!opts.dynamic_resolution);
        assert!(opts.smart_sizing);
        assert_eq!(opts.display_mode, Some(RdpDisplayMode::FitAspect));

        opts.set_resolution_locked(false);
        assert_eq!(opts.resolution_locked, Some(false));
        assert_eq!(opts.scale_mode, Some(RdpScaleMode::StretchFill));
        assert!(opts.dynamic_resolution);
        assert!(opts.smart_sizing);
        assert_eq!(opts.display_mode, Some(RdpDisplayMode::DynamicResolution));

        opts.set_display_mode(RdpDisplayMode::FitAspect);
        assert_eq!(opts.display_mode, Some(RdpDisplayMode::FitAspect));
        assert_eq!(opts.resolution_locked, Some(true));
        assert_eq!(opts.scale_mode, Some(RdpScaleMode::FitAspect));
        assert!(!opts.dynamic_resolution);
        assert!(opts.smart_sizing);

        opts.set_display_mode(RdpDisplayMode::FixedZoom);
        assert_eq!(opts.display_mode, Some(RdpDisplayMode::FixedZoom));
        assert_eq!(opts.resolution_locked, Some(true));
        assert_eq!(opts.scale_mode, Some(RdpScaleMode::FixedZoom));
        assert!(!opts.dynamic_resolution);
        assert!(!opts.smart_sizing);

        // apply_override 合并新正交字段与旧版 display_mode / 布尔局部覆盖
        let merged_ortho = def.apply_override(&RdpOptionsOverride {
            resolution_locked: Some(false),
            scale_mode: Some(RdpScaleMode::StretchFill),
            compact_chrome_on_tile: Some(false),
            ..Default::default()
        });
        assert!(!merged_ortho.effective_resolution_locked());
        assert_eq!(
            merged_ortho.effective_scale_mode(),
            RdpScaleMode::StretchFill
        );
        assert!(merged_ortho.dynamic_resolution);
        assert!(merged_ortho.smart_sizing);
        assert!(!merged_ortho.compact_chrome_on_tile);

        let merged_explicit = def.apply_override(&RdpOptionsOverride {
            display_mode: Some(RdpDisplayMode::DynamicResolution),
            desktop_scale_factor: Some(0),
            ..Default::default()
        });
        assert_eq!(
            merged_explicit.effective_display_mode(),
            RdpDisplayMode::DynamicResolution
        );
        assert!(!merged_explicit.effective_resolution_locked());
        assert!(merged_explicit.dynamic_resolution);
        assert!(merged_explicit.smart_sizing);
        assert_eq!(merged_explicit.desktop_scale_factor, 0);

        let mut base_dyn = RdpOptions::default();
        base_dyn.set_display_mode(RdpDisplayMode::DynamicResolution);
        let merged_disable_dyn = base_dyn.apply_override(&RdpOptionsOverride {
            dynamic_resolution: Some(false),
            ..Default::default()
        });
        assert!(merged_disable_dyn.effective_resolution_locked());
        assert_eq!(
            merged_disable_dyn.effective_display_mode(),
            RdpDisplayMode::FitAspect
        );

        let merged_disable_smart = base_dyn.apply_override(&RdpOptionsOverride {
            smart_sizing: Some(false),
            ..Default::default()
        });
        assert!(merged_disable_smart.effective_resolution_locked());
        assert_eq!(
            merged_disable_smart.effective_scale_mode(),
            RdpScaleMode::FixedZoom
        );
        assert_eq!(
            merged_disable_smart.effective_display_mode(),
            RdpDisplayMode::FixedZoom
        );
        assert!(!merged_disable_smart.dynamic_resolution);
        assert!(!merged_disable_smart.smart_sizing);

        let mut base_fixed = RdpOptions::default();
        base_fixed.set_display_mode(RdpDisplayMode::FixedZoom);
        let merged_enable_smart = base_fixed.apply_override(&RdpOptionsOverride {
            smart_sizing: Some(true),
            ..Default::default()
        });
        assert_eq!(
            merged_enable_smart.effective_scale_mode(),
            RdpScaleMode::FitAspect
        );
        assert_eq!(
            merged_enable_smart.effective_display_mode(),
            RdpDisplayMode::FitAspect
        );
    }

    #[test]
    fn default_columns_include_latency_after_host_address_and_vault_settings_defaults() {
        let cols = ColumnDef::default_columns();
        assert_eq!(cols.len(), 10);
        assert_eq!(cols[0].built_in_kind, Some(BuiltInColumnKind::Name));
        assert_eq!(cols[1].built_in_kind, Some(BuiltInColumnKind::HostAddress));

        let latency = &cols[2];
        assert_eq!(*latency, ColumnDef::default_latency_column());
        assert_eq!(
            latency.id,
            Uuid::from_u128(0x4f43_0001_0000_0000_0000_0000_0000_000a)
        );
        assert_eq!(latency.key, "latency");
        assert_eq!(latency.name, "延迟");
        assert_eq!(latency.width_px, 86);
        assert!(latency.visible);
        assert!(!latency.pinned);
        assert_eq!(latency.built_in_kind, Some(BuiltInColumnKind::Latency));

        for (idx, col) in cols.iter().enumerate() {
            assert_eq!(col.sort_order, idx as i64);
        }

        let latency_json =
            serde_json::to_string(&BuiltInColumnKind::Latency).expect("serialize Latency");
        assert_eq!(latency_json, "\"latency\"");
        let latency_back: BuiltInColumnKind =
            serde_json::from_str(&latency_json).expect("deserialize Latency");
        assert_eq!(latency_back, BuiltInColumnKind::Latency);

        // VaultSettings 默认开启解锁自动测速，并向后兼容旧 JSON
        let default_settings = VaultSettings::default();
        assert!(default_settings.auto_probe_latency_on_unlock);
        let legacy_settings: VaultSettings =
            serde_json::from_str("{}").expect("deserialize legacy VaultSettings");
        assert!(legacy_settings.auto_probe_latency_on_unlock);
        let disabled_settings: VaultSettings =
            serde_json::from_str(r#"{"auto_probe_latency_on_unlock":false}"#)
                .expect("deserialize disabled auto probe");
        assert!(!disabled_settings.auto_probe_latency_on_unlock);
    }

    #[test]
    fn vault_snapshot_and_backup_header_roundtrip() {
        let secret = SecretRecord {
            id: Uuid::from_u128(10),
            kind: "rdp_password".to_string(),
            value: SensitiveString::from("never-log-this-password"),
            passphrase: Some(SensitiveString::from("never-log-passphrase")),
            updated_at: 1_735_000_000,
        };
        let secret_dbg = format!("{secret:?}");
        assert!(secret_dbg.contains("[REDACTED]"));
        assert!(!secret_dbg.contains("never-log-this-password"));
        assert!(!secret_dbg.contains("never-log-passphrase"));

        let mut custom = BTreeMap::new();
        custom.insert(
            "panel".to_string(),
            "控制台|https://panel.example.com".to_string(),
        );

        let host = HostEntry {
            id: Uuid::from_u128(1),
            name: "核心生产 01".to_string(),
            host: "10.0.0.10".to_string(),
            port: 3389,
            domain: Some("CORP".to_string()),
            username: "Administrator".to_string(),
            credential_source: CredentialSource::CloudE2ee {
                secret_id: secret.id,
            },
            security_tier: SecurityTier::RequirePhoneApproval,
            group_id: Some(Uuid::from_u128(2)),
            mark: Some(HostMark::Rose),
            tags: vec!["prod".to_string(), "finance".to_string()],
            notes: "高敏核心机".to_string(),
            custom_fields: custom,
            proxy_override: ProxyBinding::Inherit,
            rdp_override: RdpOptionsOverride::default(),
            pinned_cert_sha256: Some("b".repeat(64)),
            sort_order: 1,
            favorite: true,
            last_connected_at: Some(1_735_000_100),
            created_at: 1_735_000_000,
            updated_at: 1_735_000_100,
        };

        let group = GroupEntry {
            id: Uuid::from_u128(2),
            name: "生产集群".to_string(),
            parent_id: None,
            is_expanded: true,
            proxy_override: ProxyBinding::Direct,
            default_security_tier: Some(SecurityTier::RequirePhoneApproval),
            sort_order: 0,
            updated_at: 1_735_000_000,
        };

        let snap = VaultSnapshot {
            schema_version: 1,
            exported_at: 1_735_000_200,
            hosts: vec![host],
            groups: vec![group],
            columns: ColumnDef::default_columns(),
            proxies: Vec::new(),
            settings: VaultSettings::default(),
            secrets: vec![secret],
        };
        let snap_json = serde_json::to_string(&snap).expect("serialize snapshot");
        let snap_back: VaultSnapshot =
            serde_json::from_str(&snap_json).expect("deserialize snapshot");
        assert_eq!(snap_back, snap);

        let header = BackupHeader {
            magic: BACKUP_HEADER_MAGIC.to_string(),
            format_version: BACKUP_FORMAT_VERSION,
            created_at: 1_735_000_200,
            kdf: KdfParams::Argon2id {
                m_cost_kib: 65_536,
                t_cost: 3,
                p_cost: 4,
            },
            salt_b64: "AAAAAAAAAAAAAAAAAAAAAA".to_string(),
            aead_algorithm: "aes-256-gcm".to_string(),
            nonce_b64: "AAAAAAAAAAAAAAAA".to_string(),
            host_count: 1,
            group_count: 1,
            proxy_count: 0,
            include_secrets: true,
            content_sha256: "c".repeat(64),
            note: Some("每日自动快照".to_string()),
        };
        assert_eq!(header.kdf.algorithm(), KdfAlgorithm::Argon2id);
        let hdr_json = serde_json::to_string(&header).expect("serialize header");
        assert!(hdr_json.contains("\"algorithm\":\"argon2id\""));
        let hdr_back: BackupHeader = serde_json::from_str(&hdr_json).expect("deserialize header");
        assert_eq!(hdr_back, header);

        let pbkdf2_kdf = KdfParams::Pbkdf2Sha256 {
            iterations: 600_000,
        };
        assert_eq!(pbkdf2_kdf.algorithm(), KdfAlgorithm::Pbkdf2Sha256);
        let pbkdf2_json = serde_json::to_string(&pbkdf2_kdf).expect("serialize pbkdf2");
        assert_eq!(
            pbkdf2_json,
            r#"{"algorithm":"pbkdf2-sha256","iterations":600000}"#
        );
    }
}
