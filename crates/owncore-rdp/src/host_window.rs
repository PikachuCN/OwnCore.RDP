//! Windows 原生 RDP 顶层宿主窗口管理器（单一专用 STA OLE UI 线程 + 无边框全屏悬浮 `ConnectionBar` + 多屏自适应排列）。
//!
//! 架构亮点：
//! - **单一专用 STA OLE 线程**：进程内懒启动唯一 STA 线程（`OleInitialize` + `PerMonitorV2` DPI 感知），
//!   统一托管全部活跃原生 `mstscax.dll` 顶层窗口与悬浮 `ConnectionBar`，零跨线程 COM 违例；
//! - **现代桌面体验**：挂载可执行文件内嵌品牌图标（`MAKEINTRESOURCEW(1)`）、同步 Win11 暗黑标题栏、
//!   支持无边框全屏、顶部可水平拖拽悬浮 `ConnectionBar`（`Ctrl+Alt+Home` 唤出、全屏 900ms 自动隐藏与固定）、
//!   `SmartSizing` 与 `50%–200%` 缩放、300ms 防抖动态分辨率 `UpdateSessionDisplaySettings`、断线中文提示与重连入口；
//! - **原生群控闭环**：STA 消息泵拦截 `Ctrl+Alt+Pause` 全局紧急熔断，并在群控激活时零延迟同步转发主控 `IHWindowClass` 键鼠消息至全部受控原生窗口；
//! - **多显示器与窗口排列**：支持列举全部显示器与 `Grid`（二分法宽高比自适应平铺）/ `Horizontal` / `Vertical` / `Cascade` / `MinimizeAll` / `RestoreAll` / `DisconnectAll`。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU16, Ordering};

use async_trait::async_trait;
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, ArrangeOptions, RdpDisplayMode, RdpInputEvent, RdpOptions, RdpScaleMode,
    RdpSessionConfig, RdpSessionState, WindowArrangeMode, WindowPosition,
};
use owncore_proxy::ProxyDialer;
use parking_lot::{Mutex, RwLock};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::RdpError;
use crate::backend::{RdpBackend, RdpConnectRequest, RdpEvent};
use crate::broadcast::{BroadcastController, BroadcastTarget};
use crate::mstscax_com::{
    is_valid_zoom_level, normalize_desktop_scale_factor, normalize_rdp_dimensions,
};

/// 屏幕或工作区矩形（物理像素，左上含、右下不含）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScreenRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl ScreenRect {
    /// 构造屏幕矩形。
    #[must_use]
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    /// 返回宽度（负值钳制为 `0`）。
    #[must_use]
    pub const fn width(self) -> i32 {
        let w = self.right - self.left;
        if w < 0 { 0 } else { w }
    }

    /// 返回高度（负值钳制为 `0`）。
    #[must_use]
    pub const fn height(self) -> i32 {
        let h = self.bottom - self.top;
        if h < 0 { 0 } else { h }
    }

    /// 矩形面积是否为 0。
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.width() == 0 || self.height() == 0
    }

    /// 判定另一个矩形是否完全落在本矩形边界内。
    #[must_use]
    pub const fn contains_rect(self, other: Self) -> bool {
        other.left >= self.left
            && other.top >= self.top
            && other.right <= self.right
            && other.bottom <= self.bottom
    }

    /// 判定两个矩形是否存在正面积重叠。
    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }
}

/// 单个物理显示器元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayMonitorInfo {
    /// 从 `0` 开始的枚举索引。
    pub index: usize,
    /// 显示器设备名或可读名称（如 `显示器 1 (1920x1080)`）。
    pub name: String,
    /// 完整显示器边界（全屏模式使用）。
    pub bounds: ScreenRect,
    /// 扣除任务栏后的可用工作区（窗口排列模式使用）。
    pub work_area: ScreenRect,
    /// 是否为主显示器。
    pub is_primary: bool,
}

/// 活跃原生 RDP 会话只读快照（供桌面端 UI 展示会话列表、状态与控制按钮）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSessionSnapshot {
    pub session_id: Uuid,
    pub host_id: Option<Uuid>,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub state: RdpSessionState,
    pub hwnd: Option<isize>,
    pub fullscreen: bool,
    pub display_mode: RdpDisplayMode,
    pub smart_sizing: bool,
    pub zoom_percent: u16,
    pub requested_dpi_scale: u16,
    pub effective_dpi_scale: u16,
    pub dynamic_supported: bool,
    pub topmost: bool,
    pub desktop_dimensions: (u16, u16),
    pub resolution_locked: bool,
    pub scale_mode: RdpScaleMode,
    pub compact_chrome: bool,
    pub focus_zoomed: bool,
    pub tile_index: Option<usize>,
}

/// 批量更新多台活跃会话显示参数的单次下发载荷（由 [`NativeSessionManager::apply_batch_display_update`] 消费）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchDisplayUpdate {
    pub resolution_locked: Option<bool>,
    pub scale_mode: Option<RdpScaleMode>,
    pub zoom_percent: Option<u16>,
    pub desktop_scale: Option<u16>,
    pub compact_chrome: Option<bool>,
    pub remote_resolution: Option<(u16, u16)>,
    pub fit_to_window: bool,
}

/// 紧凑微窗自绘超薄顶栏逻辑高度（px，按窗口 DPI 缩放）。
pub const COMPACT_CHROME_HEADER_LOGICAL_HEIGHT: i32 = 22;

/// 悬浮 `ConnectionBar` 最大逻辑宽度（px）。
pub const CONNECTION_BAR_MAX_LOGICAL_WIDTH: i32 = 640;
/// 悬浮 `ConnectionBar` 常规模式最小逻辑宽度（px）：
/// 覆盖 8 枚快捷按钮（38 + 28 + 44 + 58 + 38 + 38 + 44 + 38 = 326）+ 7 处间距（21）+ 左右边距（8）= 355 逻辑像素并留有 DPI 舍入余量。
pub const CONNECTION_BAR_MIN_LOGICAL_WIDTH: i32 = 364;
/// 悬浮 `ConnectionBar` 自动切换为 4 键紧凑模式的客户区逻辑宽度阈值（px）。
pub const CONNECTION_BAR_COMPACT_THRESHOLD_LOGICAL_WIDTH: i32 = 380;
/// 悬浮 `ConnectionBar` 4 键紧凑模式最小逻辑宽度（px）：
/// 覆盖 4 枚紧凑按钮（48 + 42 + 42 + 42 = 174）+ 3 处间距（12）+ 左右边距（8）= 194 逻辑像素并留有安全余量。
pub const CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH: i32 = 196;
/// 悬浮 `ConnectionBar` 逻辑高度（px）。
pub const CONNECTION_BAR_LOGICAL_HEIGHT: i32 = 34;

/// 判定给定宿主客户区物理宽度与窗口 DPI 下是否应使用 4 键紧凑 `ConnectionBar`（逻辑宽 `< 380px`）。
#[must_use]
pub fn is_connection_bar_compact(client_w: i32, dpi: i32) -> bool {
    let eff_dpi = if dpi <= 0 { 96 } else { dpi };
    let logical_w = (i64::from(client_w.max(0)) * 96) / i64::from(eff_dpi);
    logical_w < i64::from(CONNECTION_BAR_COMPACT_THRESHOLD_LOGICAL_WIDTH)
}

/// 计算悬浮 `ConnectionBar` 在给定宿主客户区物理宽度与窗口 DPI 下的物理 `(width, height)`。
///
/// - 客户区逻辑宽度 `< 380px`：自动切入 4 键紧凑条（最小逻辑宽 `196px`，确保 `300x300` 小方窗零越界裁剪）；
/// - 客户区逻辑宽度 `>= 380px`：完整 8 键条（最小逻辑宽 `364px`，最大 `640px`）。
#[must_use]
pub fn compute_connection_bar_dimensions(client_w: i32, dpi: i32) -> (i32, i32) {
    let eff_dpi = if dpi <= 0 { 96 } else { dpi };
    let px = |logical: i32| -> i32 { (logical * eff_dpi + 48) / 96 };
    let bar_h = px(CONNECTION_BAR_LOGICAL_HEIGHT);
    let bar_w = if is_connection_bar_compact(client_w, eff_dpi) {
        let min_w = px(CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH);
        (client_w - px(16)).max(min_w)
    } else {
        px(CONNECTION_BAR_MAX_LOGICAL_WIDTH)
            .min((client_w - px(16)).max(px(CONNECTION_BAR_MIN_LOGICAL_WIDTH)))
    };
    (bar_w, bar_h)
}

/// 将远端分辨率格式化为紧凑微窗顶栏短标签（如 `1080P`、`720P`、`2K`、`1080方` 或 `1366x768`）。
#[must_use]
pub fn format_resolution_short_tag(width: u16, height: u16) -> String {
    match (width, height) {
        (1920, 1080) => "1080P".to_owned(),
        (2560, 1440) => "2K".to_owned(),
        (3840, 2160) => "4K".to_owned(),
        (1600, 900) => "900P".to_owned(),
        (1280, 720) => "720P".to_owned(),
        (w, h) if w > 0 && w == h => format!("{w}方"),
        (w, h) => format!("{w}x{h}"),
    }
}

/// 由正交的 `(resolution_locked, scale_mode)` 推导兼容旧接口的三态 [`RdpDisplayMode`]。
#[must_use]
pub const fn derive_display_mode(
    resolution_locked: bool,
    scale_mode: RdpScaleMode,
) -> RdpDisplayMode {
    if !resolution_locked {
        RdpDisplayMode::DynamicResolution
    } else if matches!(scale_mode, RdpScaleMode::FixedZoom) {
        RdpDisplayMode::FixedZoom
    } else {
        RdpDisplayMode::FitAspect
    }
}

/// 动态分辨率定时器动作指令（供纯函数布局计划与 Win32 协调器共享）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DynamicResizeAction {
    /// 保持现有定时器状态。
    Keep,
    /// 取消任何挂起的动态分辨率同步定时器。
    Kill,
    /// 启动防抖动态分辨率同步定时器（毫秒）。
    Start(u32),
}

/// `plan_display_layout` 纯状态机输入参数。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayLayoutInput {
    pub content_rect: ScreenRect,
    pub desktop_dims: (u16, u16),
    pub resolution_locked: bool,
    pub scale_mode: RdpScaleMode,
    pub zoom_percent: u16,
    pub dynamic_supported: bool,
    pub connected: bool,
    pub in_size_move: bool,
    pub schedule_dynamic: bool,
    pub fast_delay: bool,
    pub effective_dpi_scale: u16,
    pub desired_dpi_scale: u16,
    pub has_pending_explicit_update: bool,
    pub compact_chrome: bool,
}

/// `plan_display_layout` 产出的确定性布局与缩放执行计划。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayLayoutPlan {
    pub display_mode: RdpDisplayMode,
    pub target_bounds: ScreenRect,
    pub smart_sizing: bool,
    pub zoom_percent: u16,
    pub timer_action: DynamicResizeAction,
    pub invalidate_background: bool,
}

/// 纯函数显示布局与缩放协调器：彻底解耦「远端分辨率锁」与「本地窗口缩放填充」。
///
/// 核心不变量：
/// - `resolution_locked == true` 时：绝不返回 `DynamicResizeAction::Start`（拖拽、平铺均不降远端分辨率）；
/// - `resolution_locked == false` 且内容区 `>= 800x600` 且远端支持动态分辨率：关闭 `SmartSizing`（1:1 清晰）并按需防抖同步；
/// - `resolution_locked == false` 但内容区 `< 800x600` 或不支持动态分辨率：自动以当前 `scale_mode`（`FitAspect`/`StretchFill`）保底显示而不降分辨率。
#[must_use]
pub fn plan_display_layout(input: DisplayLayoutInput) -> DisplayLayoutPlan {
    let display_mode = derive_display_mode(input.resolution_locked, input.scale_mode);
    let cw = input.content_rect.width();
    let ch = input.content_rect.height();

    if !input.resolution_locked && input.dynamic_supported && cw >= 800 && ch >= 600 {
        let (target_w, target_h) = normalize_rdp_dimensions(
            cw.clamp(800, 8192) as u16,
            ch.clamp(600, 8192) as u16,
        );
        let need_update = (target_w, target_h) != input.desktop_dims
            || input.effective_dpi_scale != input.desired_dpi_scale
            || input.has_pending_explicit_update;
        let timer_action =
            if input.schedule_dynamic && input.connected && !input.in_size_move && need_update {
                DynamicResizeAction::Start(if input.fast_delay { 50 } else { 250 })
            } else if input.in_size_move {
                DynamicResizeAction::Kill
            } else {
                DynamicResizeAction::Keep
            };
        return DisplayLayoutPlan {
            display_mode,
            target_bounds: input.content_rect,
            smart_sizing: false,
            zoom_percent: 100,
            timer_action,
            invalidate_background: input.compact_chrome,
        };
    }

    let timer_action = if input.has_pending_explicit_update {
        DynamicResizeAction::Keep
    } else {
        DynamicResizeAction::Kill
    };

    let effective_scale =
        if !input.resolution_locked && input.scale_mode == RdpScaleMode::FixedZoom {
            RdpScaleMode::FitAspect
        } else {
            input.scale_mode
        };

    match effective_scale {
        RdpScaleMode::FitAspect => {
            let fit = compute_aspect_fit_rect(input.content_rect, input.desktop_dims);
            DisplayLayoutPlan {
                display_mode,
                target_bounds: fit,
                smart_sizing: true,
                zoom_percent: 0,
                timer_action,
                invalidate_background: true,
            }
        }
        RdpScaleMode::StretchFill => DisplayLayoutPlan {
            display_mode,
            target_bounds: input.content_rect,
            smart_sizing: true,
            zoom_percent: 0,
            timer_action,
            invalidate_background: input.compact_chrome,
        },
        RdpScaleMode::FixedZoom => {
            let zoom = if is_valid_zoom_level(input.zoom_percent) && input.zoom_percent != 0 {
                input.zoom_percent
            } else {
                100
            };
            DisplayLayoutPlan {
                display_mode,
                target_bounds: input.content_rect,
                smart_sizing: false,
                zoom_percent: zoom,
                timer_action,
                invalidate_background: input.compact_chrome,
            }
        }
    }
}

/// 扣除顶部/底部边缘预留区（如置顶迷你总控条）后的可用工作区矩形。
#[must_use]
pub fn apply_work_area_reservation(
    work_area: ScreenRect,
    reserve_top_px: i32,
    reserve_bottom_px: i32,
) -> ScreenRect {
    let top_res = reserve_top_px.max(0);
    let bot_res = reserve_bottom_px.max(0);
    let max_total = (work_area.height() - MIN_TILE_HEIGHT).max(0);
    let clamped_top = top_res.min(max_total);
    let clamped_bot = bot_res.min((max_total - clamped_top).max(0));
    ScreenRect::new(
        work_area.left,
        work_area.top + clamped_top,
        work_area.right,
        work_area.bottom - clamped_bot,
    )
}

/// 计算焦点放大态目标矩形：在扣除边缘预留区的工作区中居中占约 84% 宽高。
#[must_use]
pub fn compute_focus_zoom_rect(
    work_area: ScreenRect,
    reserve_top_px: i32,
    reserve_bottom_px: i32,
) -> ScreenRect {
    let eff = apply_work_area_reservation(work_area, reserve_top_px, reserve_bottom_px);
    let w = eff.width().max(1);
    let h = eff.height().max(1);
    let min_w = 800.min(w).max(1);
    let min_h = 600.min(h).max(1);
    let target_w = ((i64::from(w) * 84) / 100).clamp(i64::from(min_w), i64::from(w)) as i32;
    let target_h = ((i64::from(h) * 84) / 100).clamp(i64::from(min_h), i64::from(h)) as i32;
    let left = eff.left + (w - target_w) / 2;
    let top = eff.top + (h - target_h) / 2;
    ScreenRect::new(left, top, left + target_w, top + target_h)
}

/// 悬浮工具栏「模式」按钮循环序列（动态 -> 等比 -> 100% -> 125% -> 150% -> 75% -> 50% -> 200%）。
pub const MODE_CYCLE_STEPS: [(RdpDisplayMode, u16); 8] = [
    (RdpDisplayMode::DynamicResolution, 100),
    (RdpDisplayMode::FitAspect, 0),
    (RdpDisplayMode::FixedZoom, 100),
    (RdpDisplayMode::FixedZoom, 125),
    (RdpDisplayMode::FixedZoom, 150),
    (RdpDisplayMode::FixedZoom, 75),
    (RdpDisplayMode::FixedZoom, 50),
    (RdpDisplayMode::FixedZoom, 200),
];

/// 悬浮工具栏与系统菜单「DPI」循环序列（自动 -> 100% -> 125% -> 150% -> 175% -> 200%）。
pub const DPI_CYCLE_STEPS: [u16; 6] = [AUTO_DPI_SCALE_FACTOR, 100, 125, 150, 175, 200];

/// 计算悬浮工具栏「模式」按钮下一次点击后的目标 `(RdpDisplayMode, zoom_percent)`。
#[must_use]
pub fn next_mode_cycle_step(mode: RdpDisplayMode, zoom_percent: u16) -> (RdpDisplayMode, u16) {
    let idx = match mode {
        RdpDisplayMode::DynamicResolution => 0,
        RdpDisplayMode::FitAspect => 1,
        RdpDisplayMode::FixedZoom => MODE_CYCLE_STEPS
            .iter()
            .position(|&(m, z)| m == RdpDisplayMode::FixedZoom && z == zoom_percent)
            .unwrap_or(2),
    };
    MODE_CYCLE_STEPS[(idx + 1) % MODE_CYCLE_STEPS.len()]
}

/// 计算「DPI」按钮下一次点击后的目标 `requested_dpi_scale`（`0` 为自动跟随本机）。
#[must_use]
pub fn next_dpi_cycle_step(requested_dpi_scale: u16) -> u16 {
    if let Some(idx) = DPI_CYCLE_STEPS
        .iter()
        .position(|&s| s == requested_dpi_scale)
    {
        DPI_CYCLE_STEPS[(idx + 1) % DPI_CYCLE_STEPS.len()]
    } else {
        DPI_CYCLE_STEPS[0]
    }
}

/// 使用 `i64` 交叉乘法计算精确等比居中显示矩形（Letterbox / Pillarbox）。
///
/// 当等比缩放后与 `client` 宽高误差均 `<= 1px` 时直接返回满 `client`，避免奇数像素引起 1px 黑边。
#[must_use]
pub fn compute_aspect_fit_rect(client: ScreenRect, desktop: (u16, u16)) -> ScreenRect {
    let cw = i64::from(client.width());
    let ch = i64::from(client.height());
    let dw = i64::from(desktop.0);
    let dh = i64::from(desktop.1);
    if cw <= 0 || ch <= 0 || dw <= 0 || dh <= 0 {
        return client;
    }

    let (fit_w, fit_h) = if cw * dh > ch * dw {
        // 窗口比桌面更宽：高度铺满，左右 Pillarbox
        let w = ((ch * dw + dh / 2) / dh).clamp(1, cw);
        (w, ch)
    } else {
        // 窗口比桌面更高或同比例：宽度铺满，上下 Letterbox
        let h = ((cw * dh + dw / 2) / dw).clamp(1, ch);
        (cw, h)
    };

    if (cw - fit_w) <= 1 && (ch - fit_h) <= 1 {
        return client;
    }

    let left = client.left + ((cw - fit_w) / 2) as i32;
    let top = client.top + ((ch - fit_h) / 2) as i32;
    ScreenRect::new(left, top, left + fit_w as i32, top + fit_h as i32)
}

/// 计算原生 RDP 窗口初始外框（或全屏时的还原窗口矩形）与初始远端桌面分辨率 `(width, height)`。
///
/// - `req_w == 0 || req_h == 0`（自动）：
///   - 全屏时初始桌面为 `monitor_bounds` 偶数对齐物理分辨率，`restore_rect` 为 `work` 约 84% 居中；
///   - 窗口模式时外框为 `work` 约 84% 居中（确保客户区优先满足 `>= 800x600`），初始桌面为估算客户区偶数对齐尺寸；
/// - 固定分辨率（`req_w > 0 && req_h > 0`）：
///   - 若 `desktop + non_client <= work` 则按 1:1 精确开窗；
///   - 若超出 `work` 则通过 [`compute_aspect_fit_rect`] 按严格宽高比等比缩小窗口，绝不单独裁切宽或高。
#[must_use]
pub fn compute_initial_window_geometry(
    work: ScreenRect,
    monitor_bounds: ScreenRect,
    non_client: (i32, i32),
    req_w: u16,
    req_h: u16,
    fullscreen: bool,
    explicit_pos: Option<WindowPosition>,
) -> (ScreenRect, (u16, u16)) {
    let work = if work.is_empty() {
        ScreenRect::new(0, 0, 1920, 1080)
    } else {
        work
    };
    let mon = if monitor_bounds.is_empty() {
        work
    } else {
        monitor_bounds
    };
    let nc_w = non_client.0.max(0);
    let nc_h = non_client.1.max(0);
    let work_w = work.width().max(1);
    let work_h = work.height().max(1);

    if req_w == 0 || req_h == 0 {
        let min_win_w = (800 + nc_w).min(work_w).max(1);
        let min_win_h = (600 + nc_h).min(work_h).max(1);
        let win_w =
            ((i64::from(work_w) * 84) / 100).clamp(i64::from(min_win_w), i64::from(work_w)) as i32;
        let win_h =
            ((i64::from(work_h) * 84) / 100).clamp(i64::from(min_win_h), i64::from(work_h)) as i32;

        let (left, top) = if !fullscreen && let Some(pos) = explicit_pos {
            (pos.x, pos.y)
        } else {
            (
                work.left + (work_w - win_w) / 2,
                work.top + (work_h - win_h) / 2,
            )
        };
        let rect = ScreenRect::new(left, top, left + win_w, top + win_h);
        let desktop = if fullscreen {
            let mw = mon.width().clamp(800, 8192) as u16;
            let mh = mon.height().clamp(600, 8192) as u16;
            normalize_rdp_dimensions(mw, mh)
        } else {
            let cw = (win_w - nc_w).clamp(800, 8192) as u16;
            let ch = (win_h - nc_h).clamp(600, 8192) as u16;
            normalize_rdp_dimensions(cw, ch)
        };
        return (rect, desktop);
    }

    let (desk_w, desk_h) = normalize_rdp_dimensions(req_w, req_h);
    let max_client_w = (work_w - nc_w).max(1);
    let max_client_h = (work_h - nc_h).max(1);

    let (win_w, win_h) = if i32::from(desk_w) <= max_client_w && i32::from(desk_h) <= max_client_h {
        (i32::from(desk_w) + nc_w, i32::from(desk_h) + nc_h)
    } else {
        let fit_client = compute_aspect_fit_rect(
            ScreenRect::new(0, 0, max_client_w, max_client_h),
            (desk_w, desk_h),
        );
        (
            (fit_client.width() + nc_w).clamp(1, work_w),
            (fit_client.height() + nc_h).clamp(1, work_h),
        )
    };

    let (left, top) = if !fullscreen && let Some(pos) = explicit_pos {
        (pos.x, pos.y)
    } else {
        (
            work.left + (work_w - win_w) / 2,
            work.top + (work_h - win_h) / 2,
        )
    };
    (
        ScreenRect::new(left, top, left + win_w, top + win_h),
        (desk_w, desk_h),
    )
}

/// 排列窗口时单个窗口的最小可用宽高（防止窗口过多时标题栏塌陷）。
const MIN_TILE_WIDTH: i32 = 160;
const MIN_TILE_HEIGHT: i32 = 100;

/// 纯几何窗口多屏排列算法（`Grid` 二分法宽高比自适应平铺 / `Horizontal` / `Vertical` / `Cascade`）。
///
/// 保证输出矩形数量与 `desktop_sizes.len()` 严格一致，且所有非层叠平铺互不重叠并完全落在 `work_area` 内。
#[must_use]
pub fn compute_arrange_rects(
    work_area: ScreenRect,
    mode: WindowArrangeMode,
    desktop_sizes: &[(u16, u16)],
    non_client_size: (i32, i32),
) -> Vec<ScreenRect> {
    let count = desktop_sizes.len();
    if count == 0 || work_area.is_empty() {
        return Vec::new();
    }

    let fits_min = |rects: &[ScreenRect]| -> bool {
        rects
            .iter()
            .all(|r| r.width() >= MIN_TILE_WIDTH && r.height() >= MIN_TILE_HEIGHT)
    };

    match mode {
        WindowArrangeMode::Grid => {
            if let Some(tiled) =
                compute_binary_search_aspect_grid(work_area, desktop_sizes, non_client_size)
                && fits_min(&tiled)
            {
                return tiled;
            }
            let uniform = compute_uniform_grid(work_area, count);
            if fits_min(&uniform) {
                uniform
            } else {
                compute_cascade(work_area, count)
            }
        }
        WindowArrangeMode::Horizontal => {
            let rects = compute_strip(work_area, count, true);
            if fits_min(&rects) {
                rects
            } else {
                compute_arrange_rects(
                    work_area,
                    WindowArrangeMode::Grid,
                    desktop_sizes,
                    non_client_size,
                )
            }
        }
        WindowArrangeMode::Vertical => {
            let rects = compute_strip(work_area, count, false);
            if fits_min(&rects) {
                rects
            } else {
                compute_arrange_rects(
                    work_area,
                    WindowArrangeMode::Grid,
                    desktop_sizes,
                    non_client_size,
                )
            }
        }
        WindowArrangeMode::Cascade => compute_cascade(work_area, count),
        WindowArrangeMode::SquareGrid => compute_square_grid_rects(work_area, count, 4),
        WindowArrangeMode::FocusAndStrip => compute_focus_and_strip_rects(work_area, count, 4),
    }
}

/// 在给定工作区与间隙下求解方格微窗的最优 `(cols, rows, side)`。
fn search_best_square_grid(work_area: ScreenRect, count: usize, gap: i32) -> Option<(usize, usize, i32)> {
    let w = i64::from(work_area.width());
    let h = i64::from(work_area.height());
    let gap64 = i64::from(gap.max(0));
    if count == 0 || w <= 0 || h <= 0 {
        return None;
    }

    let mut best: Option<(usize, usize, i32)> = None;
    for cols in 1..=count {
        let rows = count.div_ceil(cols);
        let gap_w = (cols as i64 - 1) * gap64;
        let gap_h = (rows as i64 - 1) * gap64;
        if gap_w >= w || gap_h >= h {
            continue;
        }
        let cell_w = ((w - gap_w) / (cols as i64)) as i32;
        let cell_h = ((h - gap_h) / (rows as i64)) as i32;
        let side = cell_w.min(cell_h);
        if side <= 0 {
            continue;
        }
        let replace = match best {
            None => true,
            Some((best_cols, best_rows, best_side)) => {
                if side != best_side {
                    side > best_side
                } else {
                    let waste = cols * rows - count;
                    let best_waste = best_cols * best_rows - count;
                    if waste != best_waste {
                        waste < best_waste
                    } else {
                        rows < best_rows
                    }
                }
            }
        };
        if replace {
            best = Some((cols, rows, side));
        }
    }
    best
}

/// 方格微窗排列算法：遍历候选列数 `1..=count`，最大化正方形边长并整体居中排布。
///
/// 保证所有输出矩形互不重叠且严格落在 `work_area` 内（如 10 窗在 `1920x988` 下自动得 `5x2` 共 10 个约 `380x380` 方格）；
/// 当窗口过多以致正方形边长低于 `MIN_TILE_WIDTH`/`MIN_TILE_HEIGHT` 下限时优雅回退至均匀网格或层叠。
#[must_use]
pub fn compute_square_grid_rects(
    work_area: ScreenRect,
    count: usize,
    gap_px: i32,
) -> Vec<ScreenRect> {
    if count == 0 || work_area.is_empty() {
        return Vec::new();
    }

    let gap = gap_px.max(0);
    let min_square_side = MIN_TILE_WIDTH.max(MIN_TILE_HEIGHT);
    let chosen = match search_best_square_grid(work_area, count, gap) {
        Some((cols, rows, side)) if side >= min_square_side => Some((cols, rows, side, gap)),
        _ if gap > 0 => match search_best_square_grid(work_area, count, 0) {
            Some((cols, rows, side)) if side >= min_square_side => Some((cols, rows, side, 0)),
            _ => None,
        },
        _ => None,
    };

    if let Some((cols, rows, side, eff_gap)) = chosen {
        let total_w = cols as i32 * side + (cols as i32 - 1) * eff_gap;
        let total_h = rows as i32 * side + (rows as i32 - 1) * eff_gap;
        let origin_x = work_area.left + (work_area.width() - total_w) / 2;
        let origin_y = work_area.top + (work_area.height() - total_h) / 2;

        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let col = (idx % cols) as i32;
            let row = (idx / cols) as i32;
            let left = origin_x + col * (side + eff_gap);
            let top = origin_y + row * (side + eff_gap);
            out.push(ScreenRect::new(left, top, left + side, top + side));
        }
        return out;
    }

    let uniform = compute_uniform_grid(work_area, count);
    if uniform
        .iter()
        .all(|r| r.width() >= MIN_TILE_WIDTH && r.height() >= MIN_TILE_HEIGHT)
    {
        uniform
    } else {
        compute_cascade(work_area, count)
    }
}

/// 1 主大窗 + 右侧小方窗带排列算法。
///
/// - `count == 1`：主窗铺满 `work_area`；
/// - `count >= 2`：索引 `0` 为左侧主大窗（宽占约 66%，满高），索引 `1..count` 在右侧剩余区域按最优行列排成等大方格微窗，
///   所有窗口互不重叠且严格落在 `work_area` 内。
#[must_use]
pub fn compute_focus_and_strip_rects(
    work_area: ScreenRect,
    count: usize,
    gap_px: i32,
) -> Vec<ScreenRect> {
    if count == 0 || work_area.is_empty() {
        return Vec::new();
    }
    if count == 1 {
        return vec![work_area];
    }

    let gap = gap_px.max(0);
    let w = work_area.width();
    let usable_w = w - gap;
    if usable_w < MIN_TILE_WIDTH * 2 {
        return compute_square_grid_rects(work_area, count, gap);
    }

    let max_main_w = usable_w - MIN_TILE_WIDTH;
    let main_w = (((i64::from(usable_w) * 66) / 100) as i32).clamp(MIN_TILE_WIDTH, max_main_w);
    let main_rect = ScreenRect::new(
        work_area.left,
        work_area.top,
        work_area.left + main_w,
        work_area.bottom,
    );
    let strip_area = ScreenRect::new(
        main_rect.right + gap,
        work_area.top,
        work_area.right,
        work_area.bottom,
    );

    let mut out = Vec::with_capacity(count);
    out.push(main_rect);
    out.extend(compute_square_grid_rects(strip_area, count - 1, gap));
    out
}

/// 二分法宽高比自适应平铺算法（参考 `RemoteDesktopSessionForm::TileConnectionWindowsToFit` 并增强 4K/多屏适配）。
fn compute_binary_search_aspect_grid(
    work_area: ScreenRect,
    desktop_sizes: &[(u16, u16)],
    non_client_size: (i32, i32),
) -> Option<Vec<ScreenRect>> {
    let count = desktop_sizes.len();
    if count == 0 {
        return None;
    }

    let mut sum_w = 0.0_f64;
    let mut sum_h = 0.0_f64;
    for &(w, h) in desktop_sizes {
        let ew = if w >= 320 { f64::from(w) } else { 1280.0 };
        let eh = if h >= 240 { f64::from(h) } else { 720.0 };
        sum_w += ew;
        sum_h += eh;
    }
    let avg_w = (sum_w / count as f64).max(320.0);
    let avg_h = (sum_h / count as f64).max(240.0);

    let nc_w = non_client_size.0.max(0);
    let nc_h = non_client_size.1.max(0);
    let avail_w = work_area.width();
    let avail_h = work_area.height();
    if avail_w <= nc_w + 60 || avail_h <= nc_h + 60 {
        return None;
    }

    let max_fit_scale = (((avail_w - nc_w) as f64) / avg_w)
        .min(((avail_h - nc_h) as f64) / avg_h)
        .clamp(0.05, 2.0);
    let min_scale = ((f64::from(MIN_TILE_WIDTH - nc_w).max(60.0)) / avg_w)
        .max((f64::from(MIN_TILE_HEIGHT - nc_h).max(60.0)) / avg_h)
        .min(max_fit_scale);
    let precision = (1.0 / avg_h).min(1.0 / avg_w).max(1e-4);

    let mut lo = min_scale;
    let mut hi = max_fit_scale;
    let mut best: Option<(i32, i32, i32, i32)> = None;

    // 先测试上限（例如单窗口或双宽屏直接完整契合）
    let eval = |scale: f64| -> Option<(i32, i32, i32, i32)> {
        let tw = ((avg_w * scale).round() as i32 + nc_w).clamp(1, avail_w);
        let th = ((avg_h * scale).round() as i32 + nc_h).clamp(1, avail_h);
        let cols = avail_w / tw;
        let rows = avail_h / th;
        if cols > 0 && rows > 0 && (cols as usize).saturating_mul(rows as usize) >= count {
            Some((cols, rows, tw, th))
        } else {
            None
        }
    };

    if let Some(top) = eval(hi) {
        best = Some(top);
    } else {
        for _ in 0..40 {
            if hi - lo < precision {
                break;
            }
            let mid = (lo + hi) * 0.5;
            if let Some(candidate) = eval(mid) {
                best = Some(candidate);
                lo = mid;
            } else {
                hi = mid;
            }
        }
        if best.is_none() {
            best = eval(lo);
        }
    }

    let (cols, _rows, tile_w, tile_h) = best?;
    let used_cols = (cols as usize).min(count) as i32;
    let used_rows = (count as i32 + used_cols - 1) / used_cols;
    let total_w = used_cols * tile_w;
    let total_h = used_rows * tile_h;
    let origin_x = work_area.left + (avail_w - total_w) / 2;
    let origin_y = work_area.top + (avail_h - total_h) / 2;

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let col = (idx as i32) % used_cols;
        let row = (idx as i32) / used_cols;
        let left = origin_x + col * tile_w;
        let top = origin_y + row * tile_h;
        out.push(ScreenRect::new(left, top, left + tile_w, top + tile_h));
    }
    Some(out)
}

fn compute_uniform_grid(work_area: ScreenRect, count: usize) -> Vec<ScreenRect> {
    let cols = (count as f64).sqrt().ceil().max(1.0) as i32;
    let rows = (count as i32 + cols - 1) / cols;
    let w = work_area.width();
    let h = work_area.height();
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let x = (idx as i32) % cols;
        let y = (idx as i32) / cols;
        let left = work_area.left + w * x / cols;
        let top = work_area.top + h * y / rows;
        let right = work_area.left + w * (x + 1) / cols;
        let bottom = work_area.top + h * (y + 1) / rows;
        out.push(ScreenRect::new(left, top, right, bottom));
    }
    out
}

fn compute_strip(work_area: ScreenRect, count: usize, horizontal: bool) -> Vec<ScreenRect> {
    let n = count as i32;
    let w = work_area.width();
    let h = work_area.height();
    let mut out = Vec::with_capacity(count);
    for i in 0..n {
        if horizontal {
            let left = work_area.left + w * i / n;
            let right = work_area.left + w * (i + 1) / n;
            out.push(ScreenRect::new(
                left,
                work_area.top,
                right,
                work_area.bottom,
            ));
        } else {
            let top = work_area.top + h * i / n;
            let bottom = work_area.top + h * (i + 1) / n;
            out.push(ScreenRect::new(
                work_area.left,
                top,
                work_area.right,
                bottom,
            ));
        }
    }
    out
}

fn compute_cascade(work_area: ScreenRect, count: usize) -> Vec<ScreenRect> {
    let w = work_area.width();
    let h = work_area.height();
    let mut step = 32i32;
    if count > 1 {
        let max_step = (w.min(h) / 2 / ((count - 1) as i32)).max(16);
        step = step.min(max_step);
    }
    let win_w = (w - step * ((count as i32).min(8) - 1)).clamp(MIN_TILE_WIDTH.min(w), w);
    let win_h = (h - step * ((count as i32).min(8) - 1)).clamp(MIN_TILE_HEIGHT.min(h), h);
    let max_offset_x = (w - win_w).max(0);
    let max_offset_y = (h - win_h).max(0);

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let idx = i as i32;
        let mut ox = idx * step;
        let mut oy = idx * step;
        if max_offset_x > 0 && ox > max_offset_x {
            ox %= max_offset_x + 1;
        } else {
            ox = ox.min(max_offset_x);
        }
        if max_offset_y > 0 && oy > max_offset_y {
            oy %= max_offset_y + 1;
        } else {
            oy = oy.min(max_offset_y);
        }
        let left = work_area.left + ox;
        let top = work_area.top + oy;
        out.push(ScreenRect::new(left, top, left + win_w, top + win_h));
    }
    out
}

// ============================================================================
// 共享会话状态（跨线程安全读写）
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DisplaySettingsState {
    pub display_mode: RdpDisplayMode,
    pub smart_sizing: bool,
    pub zoom_percent: u16,
    pub requested_dpi_scale: u16,
    pub effective_dpi_scale: u16,
    pub dynamic_supported: bool,
    pub resolution_locked: bool,
    pub scale_mode: RdpScaleMode,
    pub compact_chrome: bool,
    pub focus_zoomed: bool,
}

#[derive(Debug)]
pub(crate) struct MstscaxSessionShared {
    pub session_id: Uuid,
    pub host_id: Option<Uuid>,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub state: RwLock<RdpSessionState>,
    pub desktop_dims: RwLock<(u16, u16)>,
    pub display_mode: RwLock<RdpDisplayMode>,
    pub scale_mode: RwLock<RdpScaleMode>,
    pub tile_index: RwLock<Option<usize>>,
    pub hwnd: AtomicIsize,
    pub ih_hwnd: AtomicIsize,
    pub fullscreen: AtomicBool,
    pub smart_sizing: AtomicBool,
    pub zoom_percent: AtomicU16,
    pub requested_dpi_scale: AtomicU16,
    pub effective_dpi_scale: AtomicU16,
    pub dynamic_supported: AtomicBool,
    pub resolution_locked: AtomicBool,
    pub compact_chrome: AtomicBool,
    pub focus_zoomed: AtomicBool,
    pub topmost: AtomicBool,
    pub event_tx: broadcast::Sender<RdpEvent>,
}

impl MstscaxSessionShared {
    fn new(config: &RdpSessionConfig) -> Arc<Self> {
        let (event_tx, _) = broadcast::channel(64);
        let init_w = if config.options.width == 0 {
            1280
        } else {
            config.options.width
        };
        let init_h = if config.options.height == 0 {
            720
        } else {
            config.options.height
        };
        let resolution_locked = config.options.effective_resolution_locked();
        let scale_mode = config.options.effective_scale_mode();
        let mode = derive_display_mode(resolution_locked, scale_mode);
        let smart = resolution_locked && !matches!(scale_mode, RdpScaleMode::FixedZoom);
        let requested_dpi = RdpOptions::clamp_dpi_scale(config.options.desktop_scale_factor);
        let effective_dpi = if requested_dpi == AUTO_DPI_SCALE_FACTOR {
            100
        } else {
            normalize_desktop_scale_factor(requested_dpi) as u16
        };
        Arc::new(Self {
            session_id: config.session_id,
            host_id: config.host_id,
            display_name: config.display_name.clone(),
            host: config.host.clone(),
            port: config.port,
            state: RwLock::new(RdpSessionState::Disconnected),
            desktop_dims: RwLock::new((init_w, init_h)),
            display_mode: RwLock::new(mode),
            scale_mode: RwLock::new(scale_mode),
            tile_index: RwLock::new(None),
            hwnd: AtomicIsize::new(0),
            ih_hwnd: AtomicIsize::new(0),
            fullscreen: AtomicBool::new(config.options.fullscreen),
            smart_sizing: AtomicBool::new(smart),
            zoom_percent: AtomicU16::new(if smart { 0 } else { 100 }),
            requested_dpi_scale: AtomicU16::new(requested_dpi),
            effective_dpi_scale: AtomicU16::new(effective_dpi),
            dynamic_supported: AtomicBool::new(true),
            resolution_locked: AtomicBool::new(resolution_locked),
            compact_chrome: AtomicBool::new(false),
            focus_zoomed: AtomicBool::new(false),
            topmost: AtomicBool::new(config.options.window_topmost),
            event_tx,
        })
    }

    pub(crate) fn set_state(&self, next: RdpSessionState) {
        *self.state.write() = next.clone();
        let _ = self.event_tx.send(RdpEvent::StateChanged(next));
    }

    pub(crate) fn sync_display_settings(&self, next: DisplaySettingsState, force_emit: bool) {
        let prev_mode = *self.display_mode.read();
        let prev_smart = self.smart_sizing.load(Ordering::Acquire);
        let prev_zoom = self.zoom_percent.load(Ordering::Acquire);
        let prev_req_dpi = self.requested_dpi_scale.load(Ordering::Acquire);
        let prev_eff_dpi = self.effective_dpi_scale.load(Ordering::Acquire);
        let prev_dyn = self.dynamic_supported.load(Ordering::Acquire);
        let prev_locked = self.resolution_locked.load(Ordering::Acquire);
        let prev_scale = *self.scale_mode.read();
        let prev_compact = self.compact_chrome.load(Ordering::Acquire);
        let prev_focus_zoomed = self.focus_zoomed.load(Ordering::Acquire);

        let changed = prev_mode != next.display_mode
            || prev_smart != next.smart_sizing
            || prev_zoom != next.zoom_percent
            || prev_req_dpi != next.requested_dpi_scale
            || prev_eff_dpi != next.effective_dpi_scale
            || prev_dyn != next.dynamic_supported
            || prev_locked != next.resolution_locked
            || prev_scale != next.scale_mode
            || prev_compact != next.compact_chrome
            || prev_focus_zoomed != next.focus_zoomed;

        if !changed && !force_emit {
            return;
        }

        *self.display_mode.write() = next.display_mode;
        *self.scale_mode.write() = next.scale_mode;
        self.smart_sizing
            .store(next.smart_sizing, Ordering::Release);
        self.zoom_percent
            .store(next.zoom_percent, Ordering::Release);
        self.requested_dpi_scale
            .store(next.requested_dpi_scale, Ordering::Release);
        self.effective_dpi_scale
            .store(next.effective_dpi_scale, Ordering::Release);
        self.dynamic_supported
            .store(next.dynamic_supported, Ordering::Release);
        self.resolution_locked
            .store(next.resolution_locked, Ordering::Release);
        self.compact_chrome
            .store(next.compact_chrome, Ordering::Release);
        self.focus_zoomed
            .store(next.focus_zoomed, Ordering::Release);

        if prev_smart != next.smart_sizing || prev_zoom != next.zoom_percent || force_emit {
            let _ = self.event_tx.send(RdpEvent::ZoomChanged {
                smart_sizing: next.smart_sizing,
                zoom_percent: next.zoom_percent,
            });
        }
        let _ = self.event_tx.send(RdpEvent::DisplaySettingsChanged {
            display_mode: next.display_mode,
            smart_sizing: next.smart_sizing,
            zoom_percent: next.zoom_percent,
            requested_dpi_scale: next.requested_dpi_scale,
            effective_dpi_scale: next.effective_dpi_scale,
            dynamic_supported: next.dynamic_supported,
            resolution_locked: next.resolution_locked,
            scale_mode: next.scale_mode,
            compact_chrome: next.compact_chrome,
            focus_zoomed: next.focus_zoomed,
        });
    }

    fn snapshot(&self) -> NativeSessionSnapshot {
        let raw_hwnd = self.hwnd.load(Ordering::Acquire);
        NativeSessionSnapshot {
            session_id: self.session_id,
            host_id: self.host_id,
            display_name: self.display_name.clone(),
            host: self.host.clone(),
            port: self.port,
            state: self.state.read().clone(),
            hwnd: (raw_hwnd != 0).then_some(raw_hwnd),
            fullscreen: self.fullscreen.load(Ordering::Acquire),
            display_mode: *self.display_mode.read(),
            smart_sizing: self.smart_sizing.load(Ordering::Acquire),
            zoom_percent: self.zoom_percent.load(Ordering::Acquire),
            requested_dpi_scale: self.requested_dpi_scale.load(Ordering::Acquire),
            effective_dpi_scale: self.effective_dpi_scale.load(Ordering::Acquire),
            dynamic_supported: self.dynamic_supported.load(Ordering::Acquire),
            topmost: self.topmost.load(Ordering::Acquire),
            desktop_dimensions: *self.desktop_dims.read(),
            resolution_locked: self.resolution_locked.load(Ordering::Acquire),
            scale_mode: *self.scale_mode.read(),
            compact_chrome: self.compact_chrome.load(Ordering::Acquire),
            focus_zoomed: self.focus_zoomed.load(Ordering::Acquire),
            tile_index: *self.tile_index.read(),
        }
    }
}

// ============================================================================
// Windows 专用 STA OLE UI 线程与原生宿主窗口 / ConnectionBar 实现
// ============================================================================

#[cfg(windows)]
mod win32_host {
    use std::cell::RefCell;
    use std::collections::{HashMap, VecDeque};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use owncore_crypto::SecretString;
    use owncore_protocol::{
        AUTO_DPI_SCALE_FACTOR, MouseButton, RdpDisplayMode, RdpInputEvent, RdpOptions,
        RdpScaleMode, RdpSessionConfig, RdpSessionState,
    };
    use parking_lot::Mutex;
    use tokio::sync::oneshot;
    use tracing::warn;
    use uuid::Uuid;

    use super::{
        BatchDisplayUpdate, COMPACT_CHROME_HEADER_LOGICAL_HEIGHT, DisplayLayoutInput,
        DisplayMonitorInfo, DisplaySettingsState, DynamicResizeAction, MstscaxSessionShared,
        ScreenRect, compute_aspect_fit_rect, compute_focus_zoom_rect,
        compute_initial_window_geometry, derive_display_mode, format_resolution_short_tag,
        is_connection_bar_compact, next_dpi_cycle_step, plan_display_layout,
    };
    use crate::RdpError;
    use crate::broadcast::{
        BroadcastController, dispatch_input_to_hwnd, find_mstscax_input_hwnd,
        get_hwnd_client_dimensions,
    };
    use crate::input::{is_vk_emergency_stop, unpack_key_lparam, unpack_point_lparam};
    use crate::mstscax_com::{
        MsRdpClientHost, MstscaxConfigureOptions, MstscaxEvent, OleInitialize, OleUninitialize,
        WinMsg, WinPoint, WinRect, disconnect_reason_message, dpi_to_desktop_scale_factor,
        normalize_desktop_scale_factor, normalize_rdp_dimensions,
    };
    use crate::tunnel::LoopbackTunnel;

    const WM_DESTROY: u32 = 0x0002;
    const WM_SIZE: u32 = 0x0005;
    const WM_ACTIVATE: u32 = 0x0006;
    const WM_SETFOCUS: u32 = 0x0007;
    const WM_PAINT: u32 = 0x000F;
    const WM_CLOSE: u32 = 0x0010;
    const WM_ERASEBKGND: u32 = 0x0014;
    const WM_GETMINMAXINFO: u32 = 0x0024;
    const WM_SETICON: u32 = 0x0080;
    const WM_NCLBUTTONDOWN: u32 = 0x00A1;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;
    const WM_SYSCOMMAND: u32 = 0x0112;
    const WM_TIMER: u32 = 0x0113;
    const WM_INITMENUPOPUP: u32 = 0x0117;
    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONDOWN: u32 = 0x0204;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_RBUTTONDBLCLK: u32 = 0x0206;
    const WM_MBUTTONDOWN: u32 = 0x0207;
    const WM_MBUTTONUP: u32 = 0x0208;
    const WM_MBUTTONDBLCLK: u32 = 0x0209;
    const WM_MOUSEWHEEL: u32 = 0x020A;
    const WM_XBUTTONDOWN: u32 = 0x020B;
    const WM_XBUTTONUP: u32 = 0x020C;
    const WM_XBUTTONDBLCLK: u32 = 0x020D;
    const WM_MOUSEHWHEEL: u32 = 0x020E;
    const WM_CAPTURECHANGED: u32 = 0x0215;
    const WM_ENTERSIZEMOVE: u32 = 0x0231;
    const WM_EXITSIZEMOVE: u32 = 0x0232;
    const WM_DPICHANGED: u32 = 0x02E0;
    const WM_APP_CMD: u32 = 0x8001;
    const WM_APP_RDP_EVENT: u32 = 0x8002;

    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_THICKFRAME: u32 = 0x0004_0000;
    const WS_CHILD: u32 = 0x4000_0000;
    const WS_VISIBLE: u32 = 0x1000_0000;
    const WS_CLIPCHILDREN: u32 = 0x0200_0000;
    const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
    const CS_DBLCLKS: u32 = 0x0008;
    const HTCAPTION: usize = 2;
    const GA_ROOT: u32 = 2;

    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SW_MINIMIZE: i32 = 6;
    const SW_RESTORE: i32 = 9;
    const SIZE_MINIMIZED: usize = 1;
    const WA_INACTIVE: usize = 0;

    const HWND_TOP: isize = 0;
    const HWND_TOPMOST: isize = -1;
    const HWND_NOTOPMOST: isize = -2;
    const GWL_STYLE: i32 = -16;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    const MONITORINFOF_PRIMARY: u32 = 1;

    const APP_ICON_RESOURCE_ID: usize = 1;
    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTSIZE: u32 = 0x0040;
    const LR_SHARED: u32 = 0x8000;
    const SM_CXICON: i32 = 11;
    const SM_CYICON: i32 = 12;
    const SM_CXSMICON: i32 = 49;
    const SM_CYSMICON: i32 = 50;
    const SM_CXSIZEFRAME: i32 = 32;
    const SM_CYSIZEFRAME: i32 = 33;
    const SM_CYCAPTION: i32 = 4;
    const SM_CXPADDEDBORDER: i32 = 92;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    const IDC_ARROW: usize = 32512;

    const VK_CONTROL: i32 = 0x11;
    const VK_MENU: i32 = 0x12;
    const VK_HOME: usize = 0x24;
    const VK_Z: usize = 0x5A;

    const MF_BYCOMMAND: u32 = 0x0000;
    const MF_STRING: u32 = 0x0000;
    const MF_UNCHECKED: u32 = 0x0000;
    const MF_CHECKED: u32 = 0x0008;
    const MF_SEPARATOR: u32 = 0x0800;

    // 所有自定义系统菜单 ID 均为 0x10 的整数倍，匹配 WM_SYSCOMMAND 的 `wParam & 0xFFF0` 掩码约定
    const SYSMENU_FULLSCREEN: usize = 0x1010;
    const SYSMENU_MODE_DYNAMIC: usize = 0x1020;
    const SYSMENU_MODE_FIT_ASPECT: usize = 0x1030;
    const SYSMENU_MODE_PIXEL_100: usize = 0x1040;
    const SYSMENU_FIT_TO_WINDOW: usize = 0x1050;
    const SYSMENU_CYCLE_DPI: usize = 0x1060;
    const SYSMENU_TOGGLE_BAR: usize = 0x1070;
    const SYSMENU_TOPMOST: usize = 0x1080;
    const SYSMENU_TOGGLE_LOCK: usize = 0x1090;
    const SYSMENU_SCALE_STRETCH: usize = 0x10A0;
    const SYSMENU_FOCUS_ZOOM: usize = 0x10B0;
    const SYSMENU_COMPACT_CHROME: usize = 0x10C0;

    const TIMER_TRACK_BAR: usize = 1;
    const TIMER_DYNAMIC_RESIZE: usize = 2;

    const DYNAMIC_RETRY_DELAYS_MS: [u32; 3] = [500, 1000, 1800];

    const BAR_BTN_NONE: i32 = 0;
    const BAR_BTN_PIN: i32 = 1;
    const BAR_BTN_MODE: i32 = 2;
    const BAR_BTN_DPI: i32 = 3;
    const BAR_BTN_FULLSCREEN: i32 = 4;
    const BAR_BTN_MINIMIZE: i32 = 5;
    const BAR_BTN_DISCONNECT: i32 = 6;
    const BAR_BTN_LOCK: i32 = 7;
    const BAR_BTN_ZOOM: i32 = 8;

    const COMPACT_BTN_NONE: i32 = 0;
    const COMPACT_BTN_ZOOM: i32 = 1;
    const COMPACT_BTN_LOCK: i32 = 2;
    const COMPACT_BTN_CLOSE: i32 = 3;

    const DT_CENTER: u32 = 0x0001;
    const DT_VCENTER: u32 = 0x0004;
    const DT_WORDBREAK: u32 = 0x0010;
    const DT_SINGLELINE: u32 = 0x0020;
    const DT_NOPREFIX: u32 = 0x0800;
    const DT_END_ELLIPSIS: u32 = 0x8000;
    const SRCCOPY: u32 = 0x00CC_0020;
    const TRANSPARENT: i32 = 1;

    const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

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

    #[repr(C)]
    struct PaintStruct {
        hdc: isize,
        f_erase: i32,
        rc_paint: WinRect,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct MinMaxInfo {
        pt_reserved: WinPoint,
        pt_max_size: WinPoint,
        pt_max_position: WinPoint,
        pt_min_track_size: WinPoint,
        pt_max_track_size: WinPoint,
    }

    #[repr(C)]
    struct MonitorInfoExW {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
        sz_device: [u16; 32],
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    }

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateFontW(
            c_height: i32,
            c_width: i32,
            c_escapement: i32,
            c_orientation: i32,
            c_weight: i32,
            b_italic: u32,
            b_underline: u32,
            b_strike_out: u32,
            i_char_set: u32,
            i_out_precision: u32,
            i_clip_precision: u32,
            i_quality: u32,
            i_pitch_and_family: u32,
            psz_face_name: *const u16,
        ) -> isize;
        fn CreateSolidBrush(color: u32) -> isize;
        fn CreatePen(i_style: i32, c_width: i32, color: u32) -> isize;
        fn CreateCompatibleDC(hdc: isize) -> isize;
        fn CreateCompatibleBitmap(hdc: isize, cx: i32, cy: i32) -> isize;
        fn SelectObject(hdc: isize, h: isize) -> isize;
        fn DeleteObject(ho: isize) -> i32;
        fn DeleteDC(hdc: isize) -> i32;
        fn BitBlt(
            hdc: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            hdc_src: isize,
            x1: i32,
            y1: i32,
            rop: u32,
        ) -> i32;
        fn RoundRect(
            hdc: isize,
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
            width: i32,
            height: i32,
        ) -> i32;
        fn Ellipse(hdc: isize, left: i32, top: i32, right: i32, bottom: i32) -> i32;
        fn MoveToEx(hdc: isize, x: i32, y: i32, lppt: *mut WinPoint) -> i32;
        fn LineTo(hdc: isize, x: i32, y: i32) -> i32;
        fn SetBkMode(hdc: isize, mode: i32) -> i32;
        fn SetTextColor(hdc: isize, color: u32) -> u32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
        fn GetDpiForWindow(hwnd: isize) -> u32;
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
        fn GetMessageW(
            lp_msg: *mut WinMsg,
            hwnd: isize,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const WinMsg) -> i32;
        fn DispatchMessageW(lp_msg: *const WinMsg) -> isize;
        fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn PostQuitMessage(n_exit_code: i32);
        fn SendMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn GetForegroundWindow() -> isize;
        fn GetAncestor(hwnd: isize, ga_flags: u32) -> isize;
        fn IsIconic(hwnd: isize) -> i32;
        fn IsWindow(hwnd: isize) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            u_flags: u32,
        ) -> i32;
        #[cfg(target_pointer_width = "64")]
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
        #[cfg(target_pointer_width = "32")]
        fn SetWindowLongW(hwnd: isize, n_index: i32, dw_new_long: i32) -> i32;
        fn SetWindowTextW(hwnd: isize, lp_string: *const u16) -> i32;
        fn GetClientRect(hwnd: isize, lp_rect: *mut WinRect) -> i32;
        fn GetWindowRect(hwnd: isize, lp_rect: *mut WinRect) -> i32;
        fn InvalidateRect(hwnd: isize, lp_rect: *const WinRect, b_erase: i32) -> i32;
        fn BeginPaint(hwnd: isize, lp_paint: *mut PaintStruct) -> isize;
        fn EndPaint(hwnd: isize, lp_paint: *const PaintStruct) -> i32;
        fn FillRect(hdc: isize, lprc: *const WinRect, hbr: isize) -> i32;
        fn DrawTextW(
            hdc: isize,
            lpch_text: *const u16,
            cch_text: i32,
            lprc: *mut WinRect,
            format: u32,
        ) -> i32;
        fn SetTimer(hwnd: isize, n_id_event: usize, u_elapse: u32, lp_timer_func: isize) -> usize;
        fn KillTimer(hwnd: isize, u_id_event: usize) -> i32;
        fn GetCursorPos(lp_point: *mut WinPoint) -> i32;
        fn ScreenToClient(hwnd: isize, lp_point: *mut WinPoint) -> i32;
        fn GetKeyState(n_virt_key: i32) -> i16;
        fn SetCapture(hwnd: isize) -> isize;
        fn ReleaseCapture() -> i32;
        fn LoadCursorW(h_instance: isize, lp_cursor_name: *const u16) -> isize;
        fn LoadImageW(
            h_inst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            fu_load: u32,
        ) -> isize;
        fn GetSystemMetrics(n_index: i32) -> i32;
        fn GetSystemMenu(hwnd: isize, b_revert: i32) -> isize;
        fn InsertMenuW(
            h_menu: isize,
            u_position: u32,
            u_flags: u32,
            u_id_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn CheckMenuItem(h_menu: isize, u_id_check_item: u32, u_check: u32) -> u32;
        fn ModifyMenuW(
            h_menu: isize,
            u_position: u32,
            u_flags: u32,
            u_id_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(h_monitor: isize, lpmi: *mut MonitorInfoExW) -> i32;
        fn EnumDisplayMonitors(
            hdc: isize,
            lprc_clip: *const WinRect,
            lpfn_enum: unsafe extern "system" fn(isize, isize, *mut WinRect, isize) -> i32,
            dw_data: isize,
        ) -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_window_style(hwnd: isize, style: u32) {
        #[cfg(target_pointer_width = "64")]
        // SAFETY: 标准 Win32 窗口样式写入。
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, style as usize as isize);
        }
        #[cfg(target_pointer_width = "32")]
        // SAFETY: 同上（32 位目标）。
        unsafe {
            let _ = SetWindowLongW(hwnd, GWL_STYLE, style as i32);
        }
    }

    fn load_app_icons(hinst: isize) -> (isize, isize) {
        let res_id = APP_ICON_RESOURCE_ID as *const u16;
        // SAFETY: 读取系统图标尺寸并加载可执行文件资源 ID=1（`LR_SHARED` 无需销毁）。
        unsafe {
            let big_w = GetSystemMetrics(SM_CXICON).max(32);
            let big_h = GetSystemMetrics(SM_CYICON).max(32);
            let sm_w = GetSystemMetrics(SM_CXSMICON).max(16);
            let sm_h = GetSystemMetrics(SM_CYSMICON).max(16);
            let mut big = LoadImageW(hinst, res_id, IMAGE_ICON, big_w, big_h, LR_SHARED);
            if big == 0 {
                big = LoadImageW(hinst, res_id, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
            }
            let mut small = LoadImageW(hinst, res_id, IMAGE_ICON, sm_w, sm_h, LR_SHARED);
            if small == 0 {
                small = big;
            }
            (big, small)
        }
    }

    fn apply_dark_titlebar(hwnd: isize, dark: bool) {
        if hwnd == 0 {
            return;
        }
        let val: i32 = i32::from(dark);
        // SAFETY: `DWMWA_USE_IMMERSIVE_DARK_MODE` 接受 4 字节 BOOL，在不支持的系统上静默返回错误码。
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const val).cast::<c_void>(),
                size_of::<i32>() as u32,
            );
        }
    }

    /// 枚举当前系统全部物理显示器及其工作区。
    #[must_use]
    pub fn enumerate_monitors() -> Vec<DisplayMonitorInfo> {
        unsafe extern "system" fn enum_proc(
            hmon: isize,
            _hdc: isize,
            _rect: *mut WinRect,
            l_param: isize,
        ) -> i32 {
            // SAFETY: `l_param` 指向栈上 `Vec<DisplayMonitorInfo>`。
            let list = unsafe { &mut *(l_param as *mut Vec<DisplayMonitorInfo>) };
            let mut info = MonitorInfoExW {
                cb_size: size_of::<MonitorInfoExW>() as u32,
                rc_monitor: WinRect::default(),
                rc_work: WinRect::default(),
                dw_flags: 0,
                sz_device: [0u16; 32],
            };
            // SAFETY: `info.cb_size` 准确等于结构体字节大小。
            if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
                let bounds = ScreenRect::new(
                    info.rc_monitor.left,
                    info.rc_monitor.top,
                    info.rc_monitor.right,
                    info.rc_monitor.bottom,
                );
                let work_area = ScreenRect::new(
                    info.rc_work.left,
                    info.rc_work.top,
                    info.rc_work.right,
                    info.rc_work.bottom,
                );
                let is_primary = (info.dw_flags & MONITORINFOF_PRIMARY) != 0;
                let idx = list.len();
                let tag = if is_primary {
                    "主显示器"
                } else {
                    "扩展显示器"
                };
                let name = format!(
                    "显示器 {} · {} ({}x{})",
                    idx + 1,
                    tag,
                    bounds.width(),
                    bounds.height()
                );
                list.push(DisplayMonitorInfo {
                    index: idx,
                    name,
                    bounds,
                    work_area,
                    is_primary,
                });
            }
            1
        }

        let mut monitors: Vec<DisplayMonitorInfo> = Vec::new();
        // SAFETY: `monitors` 在 `EnumDisplayMonitors` 同步返回前始终有效。
        unsafe {
            let _ = EnumDisplayMonitors(0, null(), enum_proc, (&raw mut monitors) as isize);
        }
        monitors
    }

    /// 估算标准 Win32 顶层窗口非客户区宽高（用于二分法宽高比平铺）。
    #[must_use]
    pub fn standard_non_client_size() -> (i32, i32) {
        // SAFETY: 只读查询系统窗口装饰尺寸。
        unsafe {
            let fx = GetSystemMetrics(SM_CXSIZEFRAME) + GetSystemMetrics(SM_CXPADDEDBORDER);
            let fy = GetSystemMetrics(SM_CYSIZEFRAME) + GetSystemMetrics(SM_CXPADDEDBORDER);
            let cap = GetSystemMetrics(SM_CYCAPTION);
            ((fx * 2).max(16), (fy * 2 + cap).max(38))
        }
    }

    fn monitor_bounds_for_window(hwnd: isize) -> (WinRect, WinRect) {
        // SAFETY: 标准显示器查询。
        let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
        let mut info = MonitorInfoExW {
            cb_size: size_of::<MonitorInfoExW>() as u32,
            rc_monitor: WinRect::default(),
            rc_work: WinRect::default(),
            dw_flags: 0,
            sz_device: [0u16; 32],
        };
        if hmon != 0 && unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            return (info.rc_monitor, info.rc_work);
        }
        let fallback = WinRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1080,
        };
        (fallback, fallback)
    }

    // ------------------------------------------------------------------------
    // STA 线程命令协议
    // ------------------------------------------------------------------------

    pub struct ArrangeWindowItem {
        pub session_id: Uuid,
        pub rect: ScreenRect,
        pub tile_index: Option<usize>,
        pub compact_chrome: Option<bool>,
    }

    pub enum UiCommand {
        OpenAndConnect {
            config: Box<RdpSessionConfig>,
            connect_host: String,
            connect_port: u16,
            password: SecretString,
            dark_titlebar: bool,
            tunnel: Option<LoopbackTunnel>,
            shared: Arc<MstscaxSessionShared>,
            reply: oneshot::Sender<Result<isize, RdpError>>,
        },
        CloseSession {
            session_id: Uuid,
            reply: Option<oneshot::Sender<()>>,
        },
        FocusSession {
            session_id: Uuid,
        },
        SetFullscreen {
            session_id: Uuid,
            fullscreen: bool,
        },
        SetSmartSizing {
            session_id: Uuid,
            enabled: bool,
        },
        SetZoom {
            session_id: Uuid,
            zoom_percent: u16,
        },
        SetDisplayMode {
            session_id: Uuid,
            mode: RdpDisplayMode,
        },
        SetResolutionLocked {
            session_id: Uuid,
            locked: bool,
        },
        SetScaleMode {
            session_id: Uuid,
            mode: RdpScaleMode,
        },
        SetCompactChrome {
            session_id: Uuid,
            compact: bool,
        },
        ToggleFocusZoom {
            session_id: Uuid,
        },
        ApplyRemoteResolutionPreset {
            session_id: Uuid,
            width: u16,
            height: u16,
        },
        ApplyBatchDisplay {
            session_ids: Vec<Uuid>,
            update: BatchDisplayUpdate,
        },
        SetDesktopScale {
            session_id: Uuid,
            scale_factor: u16,
        },
        FitToWindow {
            session_id: Uuid,
        },
        SetTopmost {
            session_id: Uuid,
            topmost: bool,
        },
        ShowConnectionBar {
            session_id: Uuid,
            visible: bool,
        },
        ResizeDisplay {
            session_id: Uuid,
            width: u16,
            height: u16,
            scale_factor: Option<u16>,
        },
        SetDarkTitlebarAll {
            dark: bool,
        },
        ArrangeWindowsWithOptions {
            items: Vec<ArrangeWindowItem>,
            lock_resolution: bool,
        },
        SetWorkAreaReservation {
            top_px: i32,
            bottom_px: i32,
        },
        ShowWindowsCmd {
            session_ids: Vec<Uuid>,
            minimize: bool,
        },
        Shutdown,
    }

    // ------------------------------------------------------------------------
    // 单会话原生窗口状态（仅在 STA 线程内访问）
    // ------------------------------------------------------------------------

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct PreZoomRestore {
        window_rect: WinRect,
        compact_chrome: bool,
        scale_mode: RdpScaleMode,
    }

    struct SessionWindowState {
        session_id: Uuid,
        hwnd: isize,
        bar_hwnd: isize,
        host: Option<MsRdpClientHost>,
        tunnel: Option<LoopbackTunnel>,
        shared: Arc<MstscaxSessionShared>,
        display_name: String,
        target_host: String,
        target_port: u16,
        dark_titlebar: bool,
        fullscreen: bool,
        restore_rect: WinRect,
        topmost: bool,
        display_mode: RdpDisplayMode,
        resolution_locked: bool,
        scale_mode: RdpScaleMode,
        compact_chrome: bool,
        focus_zoomed: bool,
        tile_index: Option<usize>,
        pre_zoom_restore: Option<PreZoomRestore>,
        pending_preset_resolution: Option<(u16, u16)>,
        zoom_percent: u16,
        requested_dpi_scale: u16,
        effective_dpi_scale: u16,
        dynamic_supported: bool,
        dynamic_retry_count: u8,
        in_size_move: bool,
        pending_fit_to_window: bool,
        pending_dpi_sync: bool,
        sysmenu_installed: bool,
        max_reconnect_attempts: u8,
        bar_visible: bool,
        bar_pinned: bool,
        bar_compact: bool,
        bar_x: i32,
        bar_dragging: bool,
        bar_drag_offset_x: i32,
        bar_leave_since: Option<Instant>,
        bar_hover_btn: i32,
        compact_hover_btn: i32,
        compact_pressed_btn: i32,
        disconnected_overlay: bool,
        status_text: String,
        reconnect_btn_rect: WinRect,
        close_btn_rect: WinRect,
        font_regular: isize,
        font_bold: isize,
        font_title: isize,
        font_compact: isize,
        intentional_close: bool,
    }

    impl SessionWindowState {
        fn dpi(&self) -> i32 {
            // SAFETY: `self.hwnd` 为有效窗口。
            let d = unsafe { GetDpiForWindow(self.hwnd) } as i32;
            if d == 0 { 96 } else { d }
        }

        fn desired_dpi_scale(&self) -> u16 {
            if self.requested_dpi_scale == AUTO_DPI_SCALE_FACTOR {
                dpi_to_desktop_scale_factor(self.dpi() as u32)
            } else {
                normalize_desktop_scale_factor(self.requested_dpi_scale) as u16
            }
        }

        fn compact_header_height(&self) -> i32 {
            if self.compact_chrome && !self.fullscreen {
                self.px(COMPACT_CHROME_HEADER_LOGICAL_HEIGHT)
            } else {
                0
            }
        }

        fn content_rect_from_client(&self, client: WinRect) -> WinRect {
            let top_inset = self.compact_header_height();
            WinRect {
                left: client.left,
                top: (client.top + top_inset).min(client.bottom),
                right: client.right,
                bottom: client.bottom,
            }
        }

        fn compact_button_rects(&self, header_w: i32, header_h: i32) -> [(i32, WinRect); 3] {
            let pad_x = self.px(3);
            let pad_y = self.px(2);
            let gap = self.px(2);
            let top = pad_y;
            let bot = (header_h - pad_y).max(top + 8);
            let w_close = self.px(24);
            let w_lock = self.px(24);
            let w_zoom = self.px(28);

            let r_close = WinRect {
                left: (header_w - pad_x - w_close).max(0),
                top,
                right: (header_w - pad_x).max(0),
                bottom: bot,
            };
            let r_lock = WinRect {
                left: (r_close.left - gap - w_lock).max(0),
                top,
                right: (r_close.left - gap).max(0),
                bottom: bot,
            };
            let r_zoom = WinRect {
                left: (r_lock.left - gap - w_zoom).max(0),
                top,
                right: (r_lock.left - gap).max(0),
                bottom: bot,
            };
            [
                (COMPACT_BTN_ZOOM, r_zoom),
                (COMPACT_BTN_LOCK, r_lock),
                (COMPACT_BTN_CLOSE, r_close),
            ]
        }

        fn hit_test_compact_header(&self, x: i32, y: i32) -> i32 {
            let slim_h = self.compact_header_height();
            if slim_h <= 0 || y < 0 || y >= slim_h {
                return COMPACT_BTN_NONE;
            }
            let mut client = WinRect::default();
            // SAFETY: 读取宿主客户区宽度以计算紧凑顶栏按钮命中区。
            unsafe {
                let _ = GetClientRect(self.hwnd, &mut client);
            }
            let w = (client.right - client.left).max(0);
            for (btn_id, rect) in self.compact_button_rects(w, slim_h) {
                if x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom {
                    return btn_id;
                }
            }
            COMPACT_BTN_NONE
        }

        fn current_display_settings_state(
            &self,
            smart_sizing: bool,
            zoom_percent: u16,
        ) -> DisplaySettingsState {
            DisplaySettingsState {
                display_mode: derive_display_mode(self.resolution_locked, self.scale_mode),
                smart_sizing,
                zoom_percent,
                requested_dpi_scale: self.requested_dpi_scale,
                effective_dpi_scale: self.effective_dpi_scale,
                dynamic_supported: self.dynamic_supported,
                resolution_locked: self.resolution_locked,
                scale_mode: self.scale_mode,
                compact_chrome: self.compact_chrome,
                focus_zoomed: self.focus_zoomed,
            }
        }

        fn mode_button_label(&self) -> &'static str {
            if !self.resolution_locked {
                return "动态";
            }
            match self.scale_mode {
                RdpScaleMode::FitAspect => "等比",
                RdpScaleMode::StretchFill => "铺满",
                RdpScaleMode::FixedZoom => match self.zoom_percent {
                    50 => "50%",
                    75 => "75%",
                    100 => "100%",
                    125 => "125%",
                    150 => "150%",
                    200 => "200%",
                    _ => "100%",
                },
            }
        }

        fn compact_bar_mode_label(&self) -> &'static str {
            if !self.resolution_locked {
                return "动态";
            }
            match self.scale_mode {
                RdpScaleMode::FitAspect => "等比锁",
                RdpScaleMode::StretchFill => "铺满锁",
                RdpScaleMode::FixedZoom => self.mode_button_label(),
            }
        }

        fn dpi_button_label(&self) -> &'static str {
            match self.requested_dpi_scale {
                AUTO_DPI_SCALE_FACTOR => "DPI自动",
                100 => "DPI 100%",
                125 => "DPI 125%",
                150 => "DPI 150%",
                175 => "DPI 175%",
                200 => "DPI 200%",
                250 => "DPI 250%",
                300 => "DPI 300%",
                _ => "DPI自动",
            }
        }

        fn px(&self, logical: i32) -> i32 {
            (logical * self.dpi() + 48) / 96
        }

        fn rebuild_fonts(&mut self) {
            let old = [
                self.font_regular,
                self.font_bold,
                self.font_title,
                self.font_compact,
            ];
            let face = to_wide_null("Microsoft YaHei UI");
            let dpi = self.dpi();
            let make = |pt: i32, weight: i32| -> isize {
                let height = -((pt * dpi + 48) / 96);
                // SAFETY: 创建标准 GDI 字体，后续在 rebuild/Drop 销毁。
                unsafe {
                    CreateFontW(
                        height,
                        0,
                        0,
                        0,
                        weight,
                        0,
                        0,
                        0,
                        1,
                        0,
                        0,
                        5,
                        0,
                        face.as_ptr(),
                    )
                }
            };
            self.font_regular = make(13, 400);
            self.font_bold = make(13, 600);
            self.font_title = make(20, 600);
            self.font_compact = make(11, 500);
            for h in old {
                if h != 0 {
                    // SAFETY: 释放旧 GDI 字体句柄。
                    unsafe {
                        let _ = DeleteObject(h);
                    }
                }
            }
        }

        fn destroy_fonts(&mut self) {
            for h in [
                &mut self.font_regular,
                &mut self.font_bold,
                &mut self.font_title,
                &mut self.font_compact,
            ] {
                if *h != 0 {
                    // SAFETY: 释放 GDI 字体句柄。
                    unsafe {
                        let _ = DeleteObject(*h);
                    }
                    *h = 0;
                }
            }
        }

        fn window_title(&self, role_suffix: &str) -> String {
            format!(
                "OwnCore.RDP - {} ({}:{}){role_suffix}",
                self.display_name, self.target_host, self.target_port
            )
        }

        fn apply_window_title(&self, role_suffix: &str) {
            if self.hwnd != 0 {
                let wide = to_wide_null(&self.window_title(role_suffix));
                // SAFETY: `wide` 为 NUL 结尾 UTF-16 字符串。
                unsafe {
                    let _ = SetWindowTextW(self.hwnd, wide.as_ptr());
                }
            }
        }

        fn bar_dimensions(&self, client_w: i32) -> (i32, i32) {
            super::compute_connection_bar_dimensions(client_w, self.dpi())
        }

        fn bar_button_rects(&self, bar_w: i32, bar_h: i32) -> Vec<(i32, WinRect, &'static str)> {
            let pad = self.px(4);
            let h_top = pad;
            let h_bot = (bar_h - pad).max(h_top + 12);
            let zoom_label = if self.focus_zoomed { "还原" } else { "放大" };
            let full_label = if self.fullscreen { "还原" } else { "全屏" };

            if self.bar_compact {
                let gap = self.px(4);
                let w_disc = self.px(42);
                let w_full = self.px(42);
                let w_zoom = self.px(42);
                let w_mode = self.px(48);

                let r_disc = WinRect {
                    left: bar_w - pad - w_disc,
                    top: h_top,
                    right: bar_w - pad,
                    bottom: h_bot,
                };
                let r_full = WinRect {
                    left: r_disc.left - gap - w_full,
                    top: h_top,
                    right: r_disc.left - gap,
                    bottom: h_bot,
                };
                let r_zoom = WinRect {
                    left: r_full.left - gap - w_zoom,
                    top: h_top,
                    right: r_full.left - gap,
                    bottom: h_bot,
                };
                let r_mode = WinRect {
                    left: r_zoom.left - gap - w_mode,
                    top: h_top,
                    right: r_zoom.left - gap,
                    bottom: h_bot,
                };

                return vec![
                    (BAR_BTN_MODE, r_mode, self.compact_bar_mode_label()),
                    (BAR_BTN_ZOOM, r_zoom, zoom_label),
                    (BAR_BTN_FULLSCREEN, r_full, full_label),
                    (BAR_BTN_DISCONNECT, r_disc, "断开"),
                ];
            }

            let gap = self.px(3);
            let w_disc = self.px(38);
            let w_min = self.px(44);
            let w_full = self.px(38);
            let w_zoom = self.px(38);
            let w_dpi = self.px(58);
            let w_mode = self.px(44);
            let w_lock = self.px(28);
            let w_pin = self.px(38);

            let r_disc = WinRect {
                left: bar_w - pad - w_disc,
                top: h_top,
                right: bar_w - pad,
                bottom: h_bot,
            };
            let r_min = WinRect {
                left: r_disc.left - gap - w_min,
                top: h_top,
                right: r_disc.left - gap,
                bottom: h_bot,
            };
            let r_full = WinRect {
                left: r_min.left - gap - w_full,
                top: h_top,
                right: r_min.left - gap,
                bottom: h_bot,
            };
            let r_zoom = WinRect {
                left: r_full.left - gap - w_zoom,
                top: h_top,
                right: r_full.left - gap,
                bottom: h_bot,
            };
            let r_dpi = WinRect {
                left: r_zoom.left - gap - w_dpi,
                top: h_top,
                right: r_zoom.left - gap,
                bottom: h_bot,
            };
            let r_mode = WinRect {
                left: r_dpi.left - gap - w_mode,
                top: h_top,
                right: r_dpi.left - gap,
                bottom: h_bot,
            };
            let r_lock = WinRect {
                left: r_mode.left - gap - w_lock,
                top: h_top,
                right: r_mode.left - gap,
                bottom: h_bot,
            };
            let r_pin = WinRect {
                left: r_lock.left - gap - w_pin,
                top: h_top,
                right: r_lock.left - gap,
                bottom: h_bot,
            };

            let pin_label = if self.bar_pinned { "已钉" } else { "固定" };
            let lock_label = if self.resolution_locked { "锁" } else { "动" };

            vec![
                (BAR_BTN_PIN, r_pin, pin_label),
                (BAR_BTN_LOCK, r_lock, lock_label),
                (BAR_BTN_MODE, r_mode, self.mode_button_label()),
                (BAR_BTN_DPI, r_dpi, self.dpi_button_label()),
                (BAR_BTN_ZOOM, r_zoom, zoom_label),
                (BAR_BTN_FULLSCREEN, r_full, full_label),
                (BAR_BTN_MINIMIZE, r_min, "最小化"),
                (BAR_BTN_DISCONNECT, r_disc, "断开"),
            ]
        }

        fn hit_test_bar(&self, x: i32, y: i32) -> i32 {
            let mut r = WinRect::default();
            // SAFETY: 读取悬浮条客户区尺寸。
            unsafe {
                let _ = GetClientRect(self.bar_hwnd, &mut r);
            }
            for (id, rect, _) in self.bar_button_rects(r.right - r.left, r.bottom - r.top) {
                if x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom {
                    return id;
                }
            }
            BAR_BTN_NONE
        }

        fn layout_bar(&mut self) {
            if self.bar_hwnd == 0 {
                return;
            }
            let mut client = WinRect::default();
            // SAFETY: 读取宿主窗口客户区。
            unsafe {
                let _ = GetClientRect(self.hwnd, &mut client);
            }
            let cw = (client.right - client.left).max(1);
            self.bar_compact = is_connection_bar_compact(cw, self.dpi());
            let (bw, bh) = self.bar_dimensions(cw);
            if self.bar_x < 0 || self.bar_x + bw > cw {
                self.bar_x = ((cw - bw) / 2).max(0);
            }
            let x = self.bar_x.clamp(0, (cw - bw).max(0));
            let y = self.compact_header_height();
            self.bar_x = x;
            // SAFETY: 调整子窗口位置与 Z-order。
            unsafe {
                let _ = SetWindowPos(self.bar_hwnd, HWND_TOP, x, y, bw, bh, SWP_NOACTIVATE);
                let _ = InvalidateRect(self.bar_hwnd, null(), 0);
            }
        }

        fn set_bar_visible(&mut self, visible: bool) {
            if self.bar_hwnd == 0 {
                return;
            }
            self.bar_visible = visible;
            self.bar_leave_since = None;
            if visible {
                self.layout_bar();
                // SAFETY: 显示并置顶悬浮工具栏。
                unsafe {
                    let _ = ShowWindow(self.bar_hwnd, SW_SHOW);
                    let _ = SetWindowPos(
                        self.bar_hwnd,
                        HWND_TOP,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                    );
                }
            } else {
                // SAFETY: 隐藏悬浮工具栏并将焦点交还给 RDP 控件。
                unsafe {
                    let _ = ShowWindow(self.bar_hwnd, SW_HIDE);
                }
                if let Some(ref host) = self.host {
                    host.focus_inner_window();
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // STA 线程全局状态（thread_local 独占，无锁安全）
    // ------------------------------------------------------------------------

    struct StaState {
        ctrl_hwnd: isize,
        broadcast: Arc<BroadcastController>,
        cmd_queue: Arc<Mutex<VecDeque<UiCommand>>>,
        rdp_events: RefCell<VecDeque<(Uuid, MstscaxEvent)>>,
        sessions: HashMap<Uuid, Rc<RefCell<SessionWindowState>>>,
        hwnd_to_session: HashMap<isize, Uuid>,
        bar_to_session: HashMap<isize, Uuid>,
        work_area_reservation: (i32, i32),
    }

    thread_local! {
        static STA_STATE: RefCell<Option<StaState>> = const { RefCell::new(None) };
    }

    fn with_sta<R>(f: impl FnOnce(&mut StaState) -> R) -> Option<R> {
        STA_STATE.with(|cell| {
            let Ok(mut opt) = cell.try_borrow_mut() else {
                return None;
            };
            opt.as_mut().map(f)
        })
    }

    fn lookup_session_by_hwnd(hwnd: isize) -> Option<Rc<RefCell<SessionWindowState>>> {
        with_sta(|sta| {
            let id = *sta.hwnd_to_session.get(&hwnd)?;
            sta.sessions.get(&id).cloned()
        })
        .flatten()
    }

    fn lookup_session_by_bar(bar_hwnd: isize) -> Option<Rc<RefCell<SessionWindowState>>> {
        with_sta(|sta| {
            let id = *sta.bar_to_session.get(&bar_hwnd)?;
            sta.sessions.get(&id).cloned()
        })
        .flatten()
    }

    fn lookup_session_by_id(id: Uuid) -> Option<Rc<RefCell<SessionWindowState>>> {
        with_sta(|sta| sta.sessions.get(&id).cloned()).flatten()
    }

    fn enqueue_rdp_event(session_id: Uuid, ev: MstscaxEvent) {
        let ctrl = with_sta(|sta| {
            sta.rdp_events.borrow_mut().push_back((session_id, ev));
            sta.ctrl_hwnd
        });
        if let Some(ctrl_hwnd) = ctrl
            && ctrl_hwnd != 0
        {
            // SAFETY: 异步投递至同线程控制器窗口，彻底避免 COM 同步回调重入。
            unsafe {
                let _ = PostMessageW(ctrl_hwnd, WM_APP_RDP_EVENT, 0, 0);
            }
        }
    }

    // ------------------------------------------------------------------------
    // 命令执行逻辑（在 STA 线程运行）
    // ------------------------------------------------------------------------

    fn drain_commands() {
        let queue = with_sta(|sta| Arc::clone(&sta.cmd_queue));
        let Some(queue) = queue else {
            return;
        };
        loop {
            let next = queue.lock().pop_front();
            let Some(cmd) = next else {
                break;
            };
            handle_ui_command(cmd);
        }
    }

    fn drain_rdp_events() {
        loop {
            let next = with_sta(|sta| sta.rdp_events.borrow_mut().pop_front()).flatten();
            let Some((session_id, ev)) = next else {
                break;
            };
            handle_rdp_event(session_id, ev);
        }
    }

    fn handle_ui_command(cmd: UiCommand) {
        match cmd {
            UiCommand::OpenAndConnect {
                config,
                connect_host,
                connect_port,
                password,
                dark_titlebar,
                tunnel,
                shared,
                reply,
            } => {
                let res = open_and_connect_window(
                    *config,
                    &connect_host,
                    connect_port,
                    &password,
                    dark_titlebar,
                    tunnel,
                    shared,
                );
                let _ = reply.send(res);
            }
            UiCommand::CloseSession { session_id, reply } => {
                close_session_window(session_id);
                if let Some(tx) = reply {
                    let _ = tx.send(());
                }
            }
            UiCommand::FocusSession { session_id } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    let hwnd = rc.borrow().hwnd;
                    if hwnd != 0 {
                        // SAFETY: 恢复并置前原生 RDP 窗口。
                        unsafe {
                            if IsIconic(hwnd) != 0 {
                                let _ = ShowWindow(hwnd, SW_RESTORE);
                            } else {
                                let _ = ShowWindow(hwnd, SW_SHOW);
                            }
                            let _ = SetForegroundWindow(hwnd);
                        }
                        if let Ok(st) = rc.try_borrow()
                            && let Some(ref host) = st.host
                        {
                            host.focus_inner_window();
                        }
                    }
                }
            }
            UiCommand::SetFullscreen {
                session_id,
                fullscreen,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    toggle_fullscreen_rc(&rc, fullscreen);
                }
            }
            UiCommand::SetSmartSizing {
                session_id,
                enabled,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_smart_sizing_rc(&rc, enabled);
                }
            }
            UiCommand::SetZoom {
                session_id,
                zoom_percent,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_zoom_rc(&rc, zoom_percent);
                }
            }
            UiCommand::SetDisplayMode { session_id, mode } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_display_mode_rc(&rc, mode);
                }
            }
            UiCommand::SetResolutionLocked { session_id, locked } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_resolution_locked_rc(&rc, locked);
                }
            }
            UiCommand::SetScaleMode { session_id, mode } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_scale_mode_rc(&rc, mode);
                }
            }
            UiCommand::SetCompactChrome {
                session_id,
                compact,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_compact_chrome_rc(&rc, compact);
                }
            }
            UiCommand::ToggleFocusZoom { session_id } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    toggle_focus_zoom_rc(&rc);
                }
            }
            UiCommand::ApplyRemoteResolutionPreset {
                session_id,
                width,
                height,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    apply_remote_resolution_preset_rc(&rc, width, height);
                }
            }
            UiCommand::ApplyBatchDisplay {
                session_ids,
                update,
            } => {
                handle_apply_batch_display(&session_ids, update);
            }
            UiCommand::SetDesktopScale {
                session_id,
                scale_factor,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_desktop_scale_rc(&rc, scale_factor);
                }
            }
            UiCommand::FitToWindow { session_id } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    fit_to_window_rc(&rc);
                }
            }
            UiCommand::SetTopmost {
                session_id,
                topmost,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    set_topmost_rc(&rc, topmost);
                }
            }
            UiCommand::ShowConnectionBar {
                session_id,
                visible,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    if let Ok(mut st) = rc.try_borrow_mut() {
                        st.set_bar_visible(visible);
                    }
                    sync_system_menu_state(&rc);
                }
            }
            UiCommand::ResizeDisplay {
                session_id,
                width,
                height,
                scale_factor,
            } => {
                if let Some(rc) = lookup_session_by_id(session_id) {
                    let updated = if let Ok(mut st) = rc.try_borrow_mut() {
                        let resolved_scale = scale_factor.map(|s| {
                            if s == AUTO_DPI_SCALE_FACTOR {
                                dpi_to_desktop_scale_factor(st.dpi() as u32)
                            } else {
                                normalize_desktop_scale_factor(s) as u16
                            }
                        });
                        if let Some(ref mut host) = st.host
                            && let Ok((nw, nh)) = host.update_session_display_settings(
                                u32::from(width),
                                u32::from(height),
                                resolved_scale,
                            )
                        {
                            let new_dpi = host.desktop_scale();
                            st.effective_dpi_scale = new_dpi;
                            if let Some(raw_scale) = scale_factor {
                                st.requested_dpi_scale = RdpOptions::clamp_dpi_scale(raw_scale);
                            }
                            *st.shared.desktop_dims.write() = (nw, nh);
                            let _ = st.shared.event_tx.send(crate::RdpEvent::Resized {
                                width: nw,
                                height: nh,
                            });
                            let bar = st.bar_hwnd;
                            Some(bar)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(bar_hwnd) = updated {
                        recompute_layout_and_scaling(&rc, false, false);
                        if bar_hwnd != 0 {
                            unsafe {
                                let _ = InvalidateRect(bar_hwnd, null(), 0);
                            }
                        }
                    }
                }
            }
            UiCommand::SetDarkTitlebarAll { dark } => {
                let all: Vec<Rc<RefCell<SessionWindowState>>> =
                    with_sta(|sta| sta.sessions.values().cloned().collect()).unwrap_or_default();
                for rc in all {
                    if let Ok(mut st) = rc.try_borrow_mut() {
                        st.dark_titlebar = dark;
                        let hwnd = st.hwnd;
                        let bar = st.bar_hwnd;
                        drop(st);
                        apply_dark_titlebar(hwnd, dark);
                        if bar != 0 {
                            // SAFETY: 重绘悬浮工具栏同步明暗外观。
                            unsafe {
                                let _ = InvalidateRect(bar, null(), 0);
                            }
                        }
                        if hwnd != 0 {
                            unsafe {
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                        }
                    }
                }
            }
            UiCommand::ArrangeWindowsWithOptions {
                items,
                lock_resolution,
            } => {
                handle_arrange_windows_with_options(items, lock_resolution);
            }
            UiCommand::SetWorkAreaReservation { top_px, bottom_px } => {
                with_sta(|sta| {
                    sta.work_area_reservation = (top_px.max(0), bottom_px.max(0));
                });
            }
            UiCommand::ShowWindowsCmd {
                session_ids,
                minimize,
            } => {
                let cmd = if minimize { SW_MINIMIZE } else { SW_RESTORE };
                for session_id in session_ids {
                    if let Some(rc) = lookup_session_by_id(session_id) {
                        let hwnd = rc.borrow().hwnd;
                        if hwnd != 0 {
                            // SAFETY: 批量最小化或还原原生 RDP 窗口。
                            unsafe {
                                let _ = ShowWindow(hwnd, cmd);
                            }
                        }
                    }
                }
            }
            UiCommand::Shutdown => {
                let ids: Vec<Uuid> =
                    with_sta(|sta| sta.sessions.keys().copied().collect()).unwrap_or_default();
                for id in ids {
                    close_session_window(id);
                }
                // SAFETY: 退出专用 STA 消息循环。
                unsafe {
                    PostQuitMessage(0);
                }
            }
        }
    }

    fn open_and_connect_window(
        config: RdpSessionConfig,
        connect_host: &str,
        connect_port: u16,
        password: &SecretString,
        dark_titlebar: bool,
        mut tunnel: Option<LoopbackTunnel>,
        shared: Arc<MstscaxSessionShared>,
    ) -> Result<isize, RdpError> {
        let session_id = config.session_id;
        // 若同 ID 已有旧窗先清理
        close_session_window(session_id);

        // SAFETY: 获取模块句柄用于窗口创建与资源加载。
        let hinst = unsafe { GetModuleHandleW(null()) };
        let (big_icon, small_icon) = load_app_icons(hinst);
        let class_name = to_wide_null("OwnCore.RdpHost");
        let bar_class = to_wide_null("OwnCore.RdpConnBar");

        let title = format!(
            "OwnCore.RDP - {} ({}:{})",
            config.display_name, config.host, config.port
        );
        let title_w = to_wide_null(&title);

        // 确定初始窗口尺寸、全屏还原矩形与初始远端桌面分辨率（零硬编码 1280x720，严格保持宽高比）
        let monitors = enumerate_monitors();
        let primary = monitors
            .iter()
            .find(|m| m.is_primary)
            .or_else(|| monitors.first());
        let mon_bounds = primary.map_or(ScreenRect::new(0, 0, 1920, 1080), |m| m.bounds);
        let work = primary.map_or(ScreenRect::new(0, 0, 1920, 1040), |m| m.work_area);
        let nc = standard_non_client_size();
        let start_fullscreen = config.options.fullscreen;
        let auto_resolution = config.options.width == 0 || config.options.height == 0;

        let (initial_win_rect, initial_desktop_dims) = compute_initial_window_geometry(
            work,
            mon_bounds,
            nc,
            config.options.width,
            config.options.height,
            start_fullscreen,
            config.options.initial_window_pos,
        );

        let (create_style, create_rect) = if start_fullscreen {
            (WS_POPUP | WS_CLIPCHILDREN, mon_bounds)
        } else {
            (WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, initial_win_rect)
        };

        // SAFETY: 创建顶层原生 RDP 宿主窗口。
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                title_w.as_ptr(),
                create_style,
                create_rect.left,
                create_rect.top,
                create_rect.width().max(320),
                create_rect.height().max(240),
                0,
                0,
                hinst,
                null_mut(),
            )
        };
        if hwnd == 0 {
            if let Some(t) = tunnel.take() {
                t.close();
            }
            return Err(RdpError::Window("创建原生 RDP 顶层宿主窗口失败".to_owned()));
        }

        // 挂载任务栏与标题栏图标 + Win11 暗黑标题栏 + 系统菜单项
        if big_icon != 0 {
            unsafe {
                let _ = SendMessageW(hwnd, WM_SETICON, ICON_BIG, big_icon);
            }
        }
        if small_icon != 0 {
            unsafe {
                let _ = SendMessageW(hwnd, WM_SETICON, ICON_SMALL, small_icon);
            }
        }
        apply_dark_titlebar(hwnd, dark_titlebar);
        let sysmenu_installed = install_system_menu_items(hwnd);

        // 创建悬浮可水平拖拽 ConnectionBar 子窗口（初始隐藏）
        let bar_title = to_wide_null("OwnCore ConnectionBar");
        // SAFETY: 创建悬浮工具栏子窗口。
        let bar_hwnd = unsafe {
            CreateWindowExW(
                0,
                bar_class.as_ptr(),
                bar_title.as_ptr(),
                WS_CHILD | WS_CLIPSIBLINGS,
                0,
                0,
                600,
                34,
                hwnd,
                0,
                hinst,
                null_mut(),
            )
        };

        let mut client_rect = WinRect::default();
        // SAFETY: 读取初始实际物理客户区尺寸与窗口 DPI。
        let win_dpi = unsafe {
            let _ = GetClientRect(hwnd, &mut client_rect);
            GetDpiForWindow(hwnd)
        };
        let cw = (client_rect.right - client_rect.left).max(1);
        let ch = (client_rect.bottom - client_rect.top).max(1);

        let initial_resolution_locked = config.options.effective_resolution_locked();
        let mut initial_scale_mode = config.options.effective_scale_mode();
        if start_fullscreen && initial_scale_mode == RdpScaleMode::FixedZoom {
            initial_scale_mode = RdpScaleMode::FitAspect;
        }
        let initial_display_mode =
            derive_display_mode(initial_resolution_locked, initial_scale_mode);

        // 计算传给 mstscax 的真实初始分辨率：
        // - 全屏启动且自动分辨率：首帧直接采用显示器物理分辨率（偶数对齐）；
        // - 窗口模式且自动分辨率：直接读取开窗后真实 GetClientRect 物理尺寸（偶数对齐）；
        // - 固定分辨率：使用规范化后的目标分辨率。
        let override_dims = if auto_resolution {
            if start_fullscreen {
                initial_desktop_dims
            } else {
                normalize_rdp_dimensions(
                    cw.clamp(1, i32::from(u16::MAX)) as u16,
                    ch.clamp(1, i32::from(u16::MAX)) as u16,
                )
            }
        } else {
            initial_desktop_dims
        };

        let requested_dpi_scale = RdpOptions::clamp_dpi_scale(config.options.desktop_scale_factor);
        let initial_effective_dpi = if requested_dpi_scale == AUTO_DPI_SCALE_FACTOR {
            dpi_to_desktop_scale_factor(win_dpi)
        } else {
            normalize_desktop_scale_factor(requested_dpi_scale) as u16
        };

        // 构造并配置纯 Rust mstscax ActiveX 宿主
        let mut host = match MsRdpClientHost::new(hwnd, client_rect) {
            Ok(h) => h,
            Err(err) => {
                if let Some(t) = tunnel.take() {
                    t.close();
                }
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return Err(err);
            }
        };

        let dynamic_supported = host.version().supports_dynamic_display();
        let initial_smart_sizing = if !initial_resolution_locked {
            !dynamic_supported || cw < 800 || ch < 600
        } else {
            !matches!(initial_scale_mode, RdpScaleMode::FixedZoom)
        };

        let (eff_w, eff_h) = match host.configure(
            &config,
            connect_host,
            connect_port,
            password,
            MstscaxConfigureOptions {
                override_dimensions: Some(override_dims),
                override_desktop_scale: Some(initial_effective_dpi),
                initial_smart_sizing,
            },
        ) {
            Ok(dims) => dims,
            Err(err) => {
                host.close();
                if let Some(t) = tunnel.take() {
                    t.close();
                }
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                return Err(err);
            }
        };

        let applied_dpi = host.desktop_scale();

        // 若初始即处于 SmartSizing 模式（FitAspect 或 StretchFill 或小窗回退），开窗首帧即设置 SetObjectRects
        if initial_smart_sizing {
            let bounds = if initial_scale_mode == RdpScaleMode::StretchFill {
                client_rect
            } else {
                let fit = compute_aspect_fit_rect(
                    ScreenRect::new(
                        client_rect.left,
                        client_rect.top,
                        client_rect.right,
                        client_rect.bottom,
                    ),
                    (eff_w, eff_h),
                );
                WinRect {
                    left: fit.left,
                    top: fit.top,
                    right: fit.right,
                    bottom: fit.bottom,
                }
            };
            host.resize_bounds(bounds);
        }

        host.set_event_handler(move |ev| {
            enqueue_rdp_event(session_id, ev);
        });

        // 发起连接（若 Connect 立即失败则立即清理句柄与隧道）
        if let Err(err) = host.connect() {
            host.close();
            if let Some(t) = tunnel.take() {
                t.close();
            }
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            return Err(err);
        }

        shared.hwnd.store(hwnd, Ordering::Release);
        shared.fullscreen.store(start_fullscreen, Ordering::Release);
        *shared.desktop_dims.write() = (eff_w, eff_h);
        shared.sync_display_settings(
            DisplaySettingsState {
                display_mode: initial_display_mode,
                smart_sizing: initial_smart_sizing,
                zoom_percent: if initial_smart_sizing { 0 } else { 100 },
                requested_dpi_scale,
                effective_dpi_scale: applied_dpi,
                dynamic_supported,
                resolution_locked: initial_resolution_locked,
                scale_mode: initial_scale_mode,
                compact_chrome: false,
                focus_zoomed: false,
            },
            true,
        );
        shared.set_state(RdpSessionState::Connecting);

        let mut win_state = SessionWindowState {
            session_id,
            hwnd,
            bar_hwnd,
            host: Some(host),
            tunnel,
            shared: Arc::clone(&shared),
            display_name: config.display_name.clone(),
            target_host: config.host.clone(),
            target_port: config.port,
            dark_titlebar,
            fullscreen: start_fullscreen,
            restore_rect: WinRect {
                left: initial_win_rect.left,
                top: initial_win_rect.top,
                right: initial_win_rect.right,
                bottom: initial_win_rect.bottom,
            },
            topmost: config.options.window_topmost,
            display_mode: initial_display_mode,
            resolution_locked: initial_resolution_locked,
            scale_mode: initial_scale_mode,
            compact_chrome: false,
            focus_zoomed: false,
            tile_index: None,
            pre_zoom_restore: None,
            pending_preset_resolution: None,
            zoom_percent: 100,
            requested_dpi_scale,
            effective_dpi_scale: applied_dpi,
            dynamic_supported,
            dynamic_retry_count: 0,
            in_size_move: false,
            pending_fit_to_window: false,
            pending_dpi_sync: false,
            sysmenu_installed,
            max_reconnect_attempts: config.options.max_reconnect_attempts,
            bar_visible: false,
            bar_pinned: false,
            bar_compact: is_connection_bar_compact(cw, win_dpi as i32),
            bar_x: -1,
            bar_dragging: false,
            bar_drag_offset_x: 0,
            bar_leave_since: None,
            bar_hover_btn: BAR_BTN_NONE,
            compact_hover_btn: COMPACT_BTN_NONE,
            compact_pressed_btn: COMPACT_BTN_NONE,
            disconnected_overlay: false,
            status_text: "正在建立安全远程桌面连接...".to_owned(),
            reconnect_btn_rect: WinRect::default(),
            close_btn_rect: WinRect::default(),
            font_regular: 0,
            font_bold: 0,
            font_title: 0,
            font_compact: 0,
            intentional_close: false,
        };
        win_state.rebuild_fonts();
        win_state.apply_window_title("");

        let rc = Rc::new(RefCell::new(win_state));
        with_sta(|sta| {
            sta.sessions.insert(session_id, Rc::clone(&rc));
            sta.hwnd_to_session.insert(hwnd, session_id);
            if bar_hwnd != 0 {
                sta.bar_to_session.insert(bar_hwnd, session_id);
            }
        });

        // 展示窗口并启动工具栏自动跟踪定时器（100ms）
        // SAFETY: 窗口创建完毕，显示并激活。
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
            let _ = SetTimer(hwnd, TIMER_TRACK_BAR, 100, 0);
        }

        if start_fullscreen {
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    mon_bounds.left,
                    mon_bounds.top,
                    mon_bounds.width(),
                    mon_bounds.height(),
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                );
            }
            if let Ok(mut st) = rc.try_borrow_mut() {
                st.bar_x = -1;
                st.set_bar_visible(true);
            }
        } else if config.options.window_topmost {
            set_topmost_rc(&rc, true);
        }
        sync_system_menu_state(&rc);

        // 尝试缓存一次 IHWindowClass 句柄（连接完成后会再次刷新）
        if let Some(ih) = find_mstscax_input_hwnd(hwnd) {
            shared.ih_hwnd.store(ih, Ordering::Release);
        }

        Ok(hwnd)
    }

    fn install_system_menu_items(hwnd: isize) -> bool {
        // SAFETY: 为顶层窗口系统菜单插入显示模式、DPI 与常用快捷控制项（零 Emoji）。
        unsafe {
            let menu = GetSystemMenu(hwnd, 0);
            if menu == 0 {
                return false;
            }
            let sep = to_wide_null("");
            let lbl_full = to_wide_null("切换全屏 (&F)");
            let lbl_top = to_wide_null("窗口置顶 (&T)");
            let lbl_compact = to_wide_null("紧凑微窗顶栏 (&C)");
            let lbl_focus_zoom = to_wide_null("临时放大聚焦 / 还原 (Ctrl+Alt+Z)");
            let lbl_bar = to_wide_null("悬浮工具栏 (Ctrl+Alt+Home)");
            let lbl_dpi = to_wide_null("切换远程 DPI 缩放");
            let lbl_fit_now = to_wide_null("立即适配当前窗口分辨率 (&R)");
            let lbl_lock = to_wide_null("锁定远端分辨率 (&L)");
            let lbl_mode_pixel = to_wide_null("缩放填充：100% 原始像素");
            let lbl_mode_stretch = to_wide_null("缩放填充：铺满去黑边 (&S)");
            let lbl_mode_fit = to_wide_null("缩放填充：等比居中适应");
            let lbl_mode_dyn = to_wide_null("远端分辨率：动态跟随窗口");

            let _ = InsertMenuW(menu, 0, MF_SEPARATOR, 0, sep.as_ptr());
            let _ = InsertMenuW(menu, 0, MF_STRING, SYSMENU_FULLSCREEN, lbl_full.as_ptr());
            let _ = InsertMenuW(menu, 0, MF_STRING, SYSMENU_TOPMOST, lbl_top.as_ptr());
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_COMPACT_CHROME,
                lbl_compact.as_ptr(),
            );
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_FOCUS_ZOOM,
                lbl_focus_zoom.as_ptr(),
            );
            let _ = InsertMenuW(menu, 0, MF_STRING, SYSMENU_TOGGLE_BAR, lbl_bar.as_ptr());
            let _ = InsertMenuW(menu, 0, MF_SEPARATOR, 0, sep.as_ptr());
            let _ = InsertMenuW(menu, 0, MF_STRING, SYSMENU_CYCLE_DPI, lbl_dpi.as_ptr());
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_FIT_TO_WINDOW,
                lbl_fit_now.as_ptr(),
            );
            let _ = InsertMenuW(menu, 0, MF_STRING, SYSMENU_TOGGLE_LOCK, lbl_lock.as_ptr());
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_MODE_PIXEL_100,
                lbl_mode_pixel.as_ptr(),
            );
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_SCALE_STRETCH,
                lbl_mode_stretch.as_ptr(),
            );
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_MODE_FIT_ASPECT,
                lbl_mode_fit.as_ptr(),
            );
            let _ = InsertMenuW(
                menu,
                0,
                MF_STRING,
                SYSMENU_MODE_DYNAMIC,
                lbl_mode_dyn.as_ptr(),
            );
            true
        }
    }

    fn sync_system_menu_state(rc: &Rc<RefCell<SessionWindowState>>) {
        let Ok(mut st) = rc.try_borrow_mut() else {
            return;
        };
        if st.hwnd == 0 {
            return;
        }
        if !st.sysmenu_installed && !st.fullscreen && !st.compact_chrome {
            st.sysmenu_installed = install_system_menu_items(st.hwnd);
        }
        if !st.sysmenu_installed || st.compact_chrome {
            return;
        }
        let hwnd = st.hwnd;
        let locked = st.resolution_locked;
        let scale_mode = st.scale_mode;
        let compact_chrome = st.compact_chrome;
        let focus_zoomed = st.focus_zoomed;
        let zoom = st.zoom_percent;
        let req_dpi = st.requested_dpi_scale;
        let eff_dpi = st.effective_dpi_scale;
        let bar_visible = st.bar_visible;
        let topmost = st.topmost;
        let fullscreen = st.fullscreen;
        drop(st);

        // SAFETY: 同步系统菜单勾选状态（MF_CHECKED）与当前 DPI 展示文案。
        unsafe {
            let menu = GetSystemMenu(hwnd, 0);
            if menu == 0 {
                return;
            }
            let flag = |checked: bool| -> u32 {
                MF_BYCOMMAND | if checked { MF_CHECKED } else { MF_UNCHECKED }
            };
            let _ = CheckMenuItem(menu, SYSMENU_MODE_DYNAMIC as u32, flag(!locked));
            let _ = CheckMenuItem(menu, SYSMENU_TOGGLE_LOCK as u32, flag(locked));
            let _ = CheckMenuItem(
                menu,
                SYSMENU_MODE_FIT_ASPECT as u32,
                flag(scale_mode == RdpScaleMode::FitAspect),
            );
            let _ = CheckMenuItem(
                menu,
                SYSMENU_SCALE_STRETCH as u32,
                flag(scale_mode == RdpScaleMode::StretchFill),
            );
            let _ = CheckMenuItem(
                menu,
                SYSMENU_MODE_PIXEL_100 as u32,
                flag(scale_mode == RdpScaleMode::FixedZoom && zoom == 100),
            );
            let _ = CheckMenuItem(menu, SYSMENU_FOCUS_ZOOM as u32, flag(focus_zoomed));
            let _ = CheckMenuItem(menu, SYSMENU_COMPACT_CHROME as u32, flag(compact_chrome));
            let _ = CheckMenuItem(menu, SYSMENU_TOGGLE_BAR as u32, flag(bar_visible));
            let _ = CheckMenuItem(menu, SYSMENU_TOPMOST as u32, flag(topmost));
            let _ = CheckMenuItem(menu, SYSMENU_FULLSCREEN as u32, flag(fullscreen));

            let dpi_text = if req_dpi == AUTO_DPI_SCALE_FACTOR {
                format!("切换远程 DPI 缩放（自动 {eff_dpi}%）")
            } else {
                format!("切换远程 DPI 缩放（{req_dpi}%）")
            };
            let wide_dpi = to_wide_null(&dpi_text);
            let _ = ModifyMenuW(
                menu,
                SYSMENU_CYCLE_DPI as u32,
                MF_BYCOMMAND | MF_STRING,
                SYSMENU_CYCLE_DPI,
                wide_dpi.as_ptr(),
            );
        }
    }

    fn close_session_window(session_id: Uuid) {
        let removed = with_sta(|sta| {
            let rc = sta.sessions.remove(&session_id)?;
            let (hwnd, bar) = {
                let st = rc.borrow();
                (st.hwnd, st.bar_hwnd)
            };
            sta.hwnd_to_session.remove(&hwnd);
            if bar != 0 {
                sta.bar_to_session.remove(&bar);
            }
            Some((rc, hwnd, Arc::clone(&sta.broadcast)))
        })
        .flatten();

        let Some((rc, hwnd, broadcast)) = removed else {
            return;
        };

        // 同步注销群控注册态（若当前关闭的是主控窗口则自动停止群控，防止状态悬挂）
        broadcast.unregister_session(session_id);

        {
            let mut st = rc.borrow_mut();
            st.intentional_close = true;
            if let Some(mut host) = st.host.take() {
                host.close();
            }
            if let Some(tunnel) = st.tunnel.take() {
                tunnel.close();
            }
            st.shared.hwnd.store(0, Ordering::Release);
            st.shared.ih_hwnd.store(0, Ordering::Release);
            st.destroy_fonts();
            if st.shared.state.read().is_active() {
                st.shared.set_state(RdpSessionState::Disconnected);
                let _ = st.shared.event_tx.send(crate::RdpEvent::Disconnected {
                    reason: "用户已关闭原生远程桌面窗口".to_owned(),
                });
            }
        }

        if hwnd != 0 && unsafe { IsWindow(hwnd) } != 0 {
            // SAFETY: 销毁宿主顶层窗口。
            unsafe {
                let _ = KillTimer(hwnd, TIMER_TRACK_BAR);
                let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
                let _ = DestroyWindow(hwnd);
            }
        }
    }

    fn toggle_fullscreen_rc(rc: &Rc<RefCell<SessionWindowState>>, enable: bool) {
        release_interaction_capture(rc);
        let (hwnd, currently_full, restore_rect, topmost, compact_chrome, scale_mode) = {
            let st = rc.borrow();
            (
                st.hwnd,
                st.fullscreen,
                st.restore_rect,
                st.topmost,
                st.compact_chrome,
                st.scale_mode,
            )
        };
        if hwnd == 0 || currently_full == enable {
            return;
        }

        // 进入全屏时：保留远端分辨率锁定策略，仅将 FixedZoom 临时切为 FitAspect 避免全屏滚动条
        if enable
            && scale_mode == RdpScaleMode::FixedZoom
            && let Ok(mut st) = rc.try_borrow_mut()
        {
            st.scale_mode = RdpScaleMode::FitAspect;
            st.display_mode = derive_display_mode(st.resolution_locked, st.scale_mode);
        }

        if enable {
            let mut cur_rect = WinRect::default();
            // SAFETY: 保存退出全屏时的还原坐标。
            unsafe {
                let _ = GetWindowRect(hwnd, &mut cur_rect);
            }
            let (mon, _) = monitor_bounds_for_window(hwnd);
            {
                let mut st = rc.borrow_mut();
                st.restore_rect = cur_rect;
                st.fullscreen = true;
                st.shared.fullscreen.store(true, Ordering::Release);
                let _ = st
                    .shared
                    .event_tx
                    .send(crate::RdpEvent::FullscreenChanged(true));
            }
            set_window_style(hwnd, WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN);
            // SAFETY: 切换无边框全屏并置顶。
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    HWND_TOPMOST,
                    mon.left,
                    mon.top,
                    mon.right - mon.left,
                    mon.bottom - mon.top,
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                );
            }
            if let Ok(mut st) = rc.try_borrow_mut() {
                st.bar_x = -1;
                st.set_bar_visible(true);
            }
        } else {
            {
                let mut st = rc.borrow_mut();
                st.fullscreen = false;
                st.shared.fullscreen.store(false, Ordering::Release);
                let _ = st
                    .shared
                    .event_tx
                    .send(crate::RdpEvent::FullscreenChanged(false));
            }
            let restore_style = if compact_chrome {
                WS_POPUP | WS_THICKFRAME | WS_VISIBLE | WS_CLIPCHILDREN
            } else {
                WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN
            };
            let min_w = if compact_chrome { 160 } else { 480 };
            let min_h = if compact_chrome { 100 } else { 320 };
            set_window_style(hwnd, restore_style);
            let z = if topmost {
                HWND_TOPMOST
            } else {
                HWND_NOTOPMOST
            };
            // SAFETY: 恢复窗口边框与还原位置。
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    z,
                    restore_rect.left,
                    restore_rect.top,
                    (restore_rect.right - restore_rect.left).max(min_w),
                    (restore_rect.bottom - restore_rect.top).max(min_h),
                    SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                );
            }
            if !compact_chrome {
                unsafe {
                    let _ = GetSystemMenu(hwnd, 1);
                }
                if let Ok(mut st) = rc.try_borrow_mut() {
                    st.sysmenu_installed = install_system_menu_items(hwnd);
                }
            }
            if let Ok(mut st) = rc.try_borrow_mut() {
                if !st.bar_pinned {
                    st.set_bar_visible(false);
                } else {
                    st.layout_bar();
                }
            }
        }

        let is_dynamic = !rc.borrow().resolution_locked;
        recompute_layout_and_scaling(rc, is_dynamic, true);
    }

    fn set_resolution_locked_rc(rc: &Rc<RefCell<SessionWindowState>>, locked: bool) {
        let (hwnd, kill_timer) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            st.resolution_locked = locked;
            st.display_mode = derive_display_mode(locked, st.scale_mode);
            st.dynamic_retry_count = 0;
            if locked {
                st.pending_fit_to_window = false;
            } else {
                st.dynamic_supported = st
                    .host
                    .as_ref()
                    .is_none_or(|h| h.version().supports_dynamic_display());
            }
            let kill = locked && !st.pending_dpi_sync && st.pending_preset_resolution.is_none();
            (st.hwnd, kill)
        };
        if kill_timer && hwnd != 0 {
            // SAFETY: 锁定分辨率后立即取消挂起的动态分辨率调整定时器。
            unsafe {
                let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
            }
        }
        recompute_layout_and_scaling(rc, !locked, true);
        if hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
        }
    }

    fn set_scale_mode_rc(rc: &Rc<RefCell<SessionWindowState>>, mode: RdpScaleMode) {
        if mode == RdpScaleMode::FixedZoom && rc.borrow().fullscreen {
            toggle_fullscreen_rc(rc, false);
        }
        let hwnd = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            st.scale_mode = mode;
            st.display_mode = derive_display_mode(st.resolution_locked, mode);
            if mode == RdpScaleMode::FixedZoom
                && (!super::is_valid_zoom_level(st.zoom_percent) || st.zoom_percent == 0)
            {
                st.zoom_percent = 100;
            }
            st.hwnd
        };
        recompute_layout_and_scaling(rc, false, false);
        if hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
        }
    }

    fn set_compact_chrome_rc(rc: &Rc<RefCell<SessionWindowState>>, compact: bool) {
        release_interaction_capture(rc);
        let (hwnd, fullscreen, changed) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            if st.compact_chrome == compact {
                (st.hwnd, st.fullscreen, false)
            } else {
                st.compact_chrome = compact;
                st.compact_hover_btn = COMPACT_BTN_NONE;
                st.compact_pressed_btn = COMPACT_BTN_NONE;
                (st.hwnd, st.fullscreen, true)
            }
        };
        if !changed {
            return;
        }

        if hwnd != 0 && !fullscreen {
            let style = if compact {
                WS_POPUP | WS_THICKFRAME | WS_VISIBLE | WS_CLIPCHILDREN
            } else {
                WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN
            };
            set_window_style(hwnd, style);
            // SAFETY: 仅刷新窗口框架样式，严格保持现有外框坐标与尺寸不变。
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                );
            }
            if !compact {
                unsafe {
                    let _ = GetSystemMenu(hwnd, 1);
                }
                if let Ok(mut st) = rc.try_borrow_mut() {
                    st.sysmenu_installed = install_system_menu_items(hwnd);
                }
            }
        }

        recompute_layout_and_scaling(rc, false, false);
        if hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
        }
    }

    /// 退出焦点放大态时从 `pre_zoom_restore` 还原原缩放模式与兼容 `display_mode`（供焦点还原与多窗重排复用）。
    fn restore_scale_mode_from_pre_zoom(
        focus_zoomed: &mut bool,
        pre_zoom_restore: &mut Option<PreZoomRestore>,
        resolution_locked: bool,
        scale_mode: &mut RdpScaleMode,
        display_mode: &mut RdpDisplayMode,
    ) -> Option<PreZoomRestore> {
        *focus_zoomed = false;
        let prev = pre_zoom_restore.take();
        if let Some(p) = prev {
            *scale_mode = p.scale_mode;
            *display_mode = derive_display_mode(resolution_locked, *scale_mode);
        }
        prev
    }

    /// 在窗口几何/形态突变前清理挂起的按钮按压与工具栏拖拽捕获状态（先释放 RefCell 借用再调 `ReleaseCapture` 防重入）。
    fn release_interaction_capture(rc: &Rc<RefCell<SessionWindowState>>) {
        let need_release = if let Ok(mut st) = rc.try_borrow_mut() {
            let had = st.bar_dragging || st.compact_pressed_btn != COMPACT_BTN_NONE;
            st.bar_dragging = false;
            st.bar_hover_btn = BAR_BTN_NONE;
            st.bar_leave_since = None;
            st.compact_pressed_btn = COMPACT_BTN_NONE;
            st.compact_hover_btn = COMPACT_BTN_NONE;
            had
        } else {
            false
        };
        if need_release {
            // SAFETY: 当前线程已释放借用，对称释放鼠标捕获。
            unsafe {
                let _ = ReleaseCapture();
            }
        }
    }

    fn restore_focus_zoom_rc(rc: &Rc<RefCell<SessionWindowState>>, activate: bool) {
        release_interaction_capture(rc);
        let (hwnd, topmost, bar_hwnd, restore) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            if !st.focus_zoomed {
                return;
            }
            let st = &mut *st;
            let locked = st.resolution_locked;
            let prev = restore_scale_mode_from_pre_zoom(
                &mut st.focus_zoomed,
                &mut st.pre_zoom_restore,
                locked,
                &mut st.scale_mode,
                &mut st.display_mode,
            );
            (st.hwnd, st.topmost, st.bar_hwnd, prev)
        };

        if let Some(prev) = restore {
            let need_style_restore = rc.borrow().compact_chrome != prev.compact_chrome;
            if need_style_restore && let Ok(mut st) = rc.try_borrow_mut() {
                st.compact_chrome = prev.compact_chrome;
                st.compact_hover_btn = COMPACT_BTN_NONE;
                st.compact_pressed_btn = COMPACT_BTN_NONE;
            }
            if hwnd != 0 {
                if need_style_restore && !rc.borrow().fullscreen {
                    let style = if prev.compact_chrome {
                        WS_POPUP | WS_THICKFRAME | WS_VISIBLE | WS_CLIPCHILDREN
                    } else {
                        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN
                    };
                    set_window_style(hwnd, style);
                    if !prev.compact_chrome {
                        unsafe {
                            let _ = GetSystemMenu(hwnd, 1);
                        }
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            st.sysmenu_installed = install_system_menu_items(hwnd);
                        }
                    }
                }
                let z = if topmost {
                    HWND_TOPMOST
                } else {
                    HWND_NOTOPMOST
                };
                let mut flags = SWP_FRAMECHANGED | SWP_SHOWWINDOW;
                if !activate {
                    flags |= SWP_NOACTIVATE;
                }
                // SAFETY: 精确恢复放大前的窗口矩形位置与尺寸。
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        z,
                        prev.window_rect.left,
                        prev.window_rect.top,
                        (prev.window_rect.right - prev.window_rect.left).max(160),
                        (prev.window_rect.bottom - prev.window_rect.top).max(100),
                        flags,
                    );
                }
            }
        }

        recompute_layout_and_scaling(rc, false, false);
        if hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
        }
        if bar_hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(bar_hwnd, null(), 0);
            }
        }
    }

    fn toggle_focus_zoom_rc(rc: &Rc<RefCell<SessionWindowState>>) {
        release_interaction_capture(rc);
        if rc.borrow().fullscreen {
            toggle_fullscreen_rc(rc, false);
        }
        if rc.borrow().focus_zoomed {
            restore_focus_zoom_rc(rc, true);
            return;
        }

        let (my_id, hwnd, topmost, bar_hwnd) = {
            let st = rc.borrow();
            (st.session_id, st.hwnd, st.topmost, st.bar_hwnd)
        };
        if hwnd == 0 {
            return;
        }

        // 进入放大态前，先自动还原同一 STA 内其他已处于焦点放大状态的窗口
        let other_zoomed: Vec<Rc<RefCell<SessionWindowState>>> = with_sta(|sta| {
            sta.sessions
                .iter()
                .filter_map(|(&id, other)| {
                    if id != my_id && other.try_borrow().is_ok_and(|s| s.focus_zoomed) {
                        Some(Rc::clone(other))
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
        for other in other_zoomed {
            restore_focus_zoom_rc(&other, false);
        }

        let mut cur_rect = WinRect::default();
        // SAFETY: 保存放大前窗口外框坐标。
        unsafe {
            if IsIconic(hwnd) != 0 {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            }
            let _ = GetWindowRect(hwnd, &mut cur_rect);
        }

        let (_, work_win) = monitor_bounds_for_window(hwnd);
        let work_sr = ScreenRect::new(
            work_win.left,
            work_win.top,
            work_win.right,
            work_win.bottom,
        );
        let (reserve_top, reserve_bottom) =
            with_sta(|sta| sta.work_area_reservation).unwrap_or((0, 0));
        let zoom_rect = compute_focus_zoom_rect(work_sr, reserve_top, reserve_bottom);

        if let Ok(mut st) = rc.try_borrow_mut() {
            st.pre_zoom_restore = Some(PreZoomRestore {
                window_rect: cur_rect,
                compact_chrome: st.compact_chrome,
                scale_mode: st.scale_mode,
            });
            st.focus_zoomed = true;
            st.scale_mode = RdpScaleMode::FitAspect;
            st.display_mode = derive_display_mode(st.resolution_locked, st.scale_mode);
        }

        let z = if topmost { HWND_TOPMOST } else { HWND_TOP };
        // SAFETY: 居中放大至工作区约 84% 并置前聚焦。
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                z,
                zoom_rect.left,
                zoom_rect.top,
                zoom_rect.width(),
                zoom_rect.height(),
                SWP_SHOWWINDOW,
            );
            let _ = SetForegroundWindow(hwnd);
        }
        if let Ok(st) = rc.try_borrow()
            && let Some(ref host) = st.host
        {
            host.focus_inner_window();
        }

        recompute_layout_and_scaling(rc, false, false);
        unsafe {
            let _ = InvalidateRect(hwnd, null(), 0);
        }
        if bar_hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(bar_hwnd, null(), 0);
            }
        }
    }

    fn apply_remote_resolution_preset_rc(
        rc: &Rc<RefCell<SessionWindowState>>,
        width: u16,
        height: u16,
    ) {
        let (nw, nh) = normalize_rdp_dimensions(width, height);
        let (hwnd, connected, supports) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            // 显式选择固定分辨率预设后锁定远端分辨率，防止后续拖拽或平铺意外降级
            st.resolution_locked = true;
            st.display_mode = derive_display_mode(true, st.scale_mode);
            st.pending_preset_resolution = Some((nw, nh));
            st.pending_fit_to_window = false;
            st.dynamic_retry_count = 0;
            let conn = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            let sup = st
                .host
                .as_ref()
                .is_some_and(|h| h.version().supports_dynamic_display());
            if conn && sup {
                st.dynamic_supported = true;
            }
            (st.hwnd, conn, sup)
        };
        if connected && supports && hwnd != 0 {
            execute_dynamic_display_update(rc);
        } else {
            recompute_layout_and_scaling(rc, false, false);
            if hwnd != 0 {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
        }
    }

    fn handle_apply_batch_display(session_ids: &[Uuid], update: BatchDisplayUpdate) {
        for &session_id in session_ids {
            let Some(rc) = lookup_session_by_id(session_id) else {
                continue;
            };
            if let Some(compact) = update.compact_chrome {
                set_compact_chrome_rc(&rc, compact);
            }
            if let Some(mode) = update.scale_mode {
                set_scale_mode_rc(&rc, mode);
            }
            if let Some(zoom) = update.zoom_percent {
                if zoom == 0 {
                    if update.scale_mode != Some(RdpScaleMode::StretchFill) {
                        set_scale_mode_rc(&rc, RdpScaleMode::FitAspect);
                    }
                } else {
                    set_zoom_rc(&rc, zoom);
                }
            }
            if let Some(locked) = update.resolution_locked {
                set_resolution_locked_rc(&rc, locked);
            }
            if let Some(dpi) = update.desktop_scale {
                if update.remote_resolution.is_some() || update.fit_to_window {
                    // 先记录目标 DPI，由紧随其后的分辨率预设/适配窗请求一并下发
                    if let Ok(mut st) = rc.try_borrow_mut() {
                        st.requested_dpi_scale = RdpOptions::clamp_dpi_scale(dpi);
                    }
                } else {
                    set_desktop_scale_rc(&rc, dpi);
                }
            }
            if let Some((w, h)) = update.remote_resolution {
                apply_remote_resolution_preset_rc(&rc, w, h);
            } else if update.fit_to_window {
                fit_to_window_rc(&rc);
            }
        }
    }

    fn handle_arrange_windows_with_options(items: Vec<ArrangeWindowItem>, lock_resolution: bool) {
        // 第 1 步（前置保护）：在移动或缩放任何窗口前先批量锁定全部目标会话分辨率，
        // 彻底杜绝 SetWindowPos 触发 WM_SIZE 时调度动态降分辨率定时器。
        if lock_resolution {
            for item in &items {
                if let Some(rc) = lookup_session_by_id(item.session_id) {
                    let hwnd = {
                        let mut st = rc.borrow_mut();
                        st.resolution_locked = true;
                        st.display_mode = derive_display_mode(true, st.scale_mode);
                        st.pending_fit_to_window = false;
                        st.hwnd
                    };
                    if hwnd != 0 {
                        unsafe {
                            let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
                        }
                    }
                }
            }
        }

        // 第 2 步：逐窗退出全屏/焦点放大态（恢复放大前 scale_mode）、同步紧凑顶栏与序号并执行几何排列。
        for item in items {
            let Some(rc) = lookup_session_by_id(item.session_id) else {
                continue;
            };
            release_interaction_capture(&rc);
            if rc.borrow().fullscreen {
                toggle_fullscreen_rc(&rc, false);
            }
            let (hwnd, bar_hwnd, style_changed, target_compact) = {
                let mut st_guard = rc.borrow_mut();
                let st = &mut *st_guard;
                let locked = st.resolution_locked;
                let prev = restore_scale_mode_from_pre_zoom(
                    &mut st.focus_zoomed,
                    &mut st.pre_zoom_restore,
                    locked,
                    &mut st.scale_mode,
                    &mut st.display_mode,
                );
                st.tile_index = item.tile_index;
                *st.shared.tile_index.write() = item.tile_index;
                let desired_compact = item.compact_chrome.or_else(|| prev.map(|p| p.compact_chrome));
                let mut changed = false;
                if let Some(compact) = desired_compact
                    && st.compact_chrome != compact
                {
                    st.compact_chrome = compact;
                    st.compact_hover_btn = COMPACT_BTN_NONE;
                    st.compact_pressed_btn = COMPACT_BTN_NONE;
                    changed = true;
                }
                (st.hwnd, st.bar_hwnd, changed, st.compact_chrome)
            };

            if hwnd != 0 {
                if style_changed {
                    let style = if target_compact {
                        WS_POPUP | WS_THICKFRAME | WS_VISIBLE | WS_CLIPCHILDREN
                    } else {
                        WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN
                    };
                    set_window_style(hwnd, style);
                    if !target_compact {
                        unsafe {
                            let _ = GetSystemMenu(hwnd, 1);
                        }
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            st.sysmenu_installed = install_system_menu_items(hwnd);
                        }
                    }
                }
                // SAFETY: 恢复并定位窗口至目标排列矩形。
                unsafe {
                    if IsIconic(hwnd) != 0 {
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                    }
                    let _ = SetWindowPos(
                        hwnd,
                        0,
                        item.rect.left,
                        item.rect.top,
                        item.rect.width().max(160),
                        item.rect.height().max(100),
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_SHOWWINDOW,
                    );
                }
            }

            recompute_layout_and_scaling(&rc, false, false);
            if hwnd != 0 {
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
            }
            if bar_hwnd != 0 {
                unsafe {
                    let _ = InvalidateRect(bar_hwnd, null(), 0);
                }
            }
        }
    }

    fn set_display_mode_rc(rc: &Rc<RefCell<SessionWindowState>>, mode: RdpDisplayMode) {
        if mode == RdpDisplayMode::FixedZoom && rc.borrow().fullscreen {
            toggle_fullscreen_rc(rc, false);
        }
        let (locked, scale) = match mode {
            RdpDisplayMode::DynamicResolution => (false, RdpScaleMode::FitAspect),
            RdpDisplayMode::FitAspect => (true, RdpScaleMode::FitAspect),
            RdpDisplayMode::FixedZoom => (true, RdpScaleMode::FixedZoom),
        };
        let hwnd = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            st.resolution_locked = locked;
            st.scale_mode = scale;
            st.display_mode = mode;
            st.dynamic_retry_count = 0;
            st.pending_fit_to_window = false;
            match mode {
                RdpDisplayMode::DynamicResolution => {
                    st.dynamic_supported = st
                        .host
                        .as_ref()
                        .is_none_or(|h| h.version().supports_dynamic_display());
                }
                RdpDisplayMode::FitAspect => {}
                RdpDisplayMode::FixedZoom => {
                    if !super::is_valid_zoom_level(st.zoom_percent) || st.zoom_percent == 0 {
                        st.zoom_percent = 100;
                    }
                }
            }
            st.hwnd
        };
        if locked && hwnd != 0 {
            // SAFETY: 切入锁定分辨率模式立即取消挂起的动态调整定时器。
            unsafe {
                let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
            }
        }
        recompute_layout_and_scaling(rc, !locked, true);
    }

    fn set_smart_sizing_rc(rc: &Rc<RefCell<SessionWindowState>>, enabled: bool) {
        if enabled {
            set_display_mode_rc(rc, RdpDisplayMode::FitAspect);
        } else {
            set_zoom_rc(rc, 100);
        }
    }

    fn set_zoom_rc(rc: &Rc<RefCell<SessionWindowState>>, zoom_percent: u16) {
        if !super::is_valid_zoom_level(zoom_percent) {
            return;
        }
        if zoom_percent == 0 {
            set_display_mode_rc(rc, RdpDisplayMode::FitAspect);
            return;
        }
        // 选择固定倍率时先退出全屏
        if rc.borrow().fullscreen {
            toggle_fullscreen_rc(rc, false);
        }
        let hwnd = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            st.resolution_locked = true;
            st.scale_mode = RdpScaleMode::FixedZoom;
            st.display_mode = RdpDisplayMode::FixedZoom;
            st.zoom_percent = zoom_percent;
            st.dynamic_retry_count = 0;
            st.pending_fit_to_window = false;
            st.hwnd
        };
        if hwnd != 0 {
            unsafe {
                let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
            }
        }
        recompute_layout_and_scaling(rc, false, false);
    }

    fn set_desktop_scale_rc(rc: &Rc<RefCell<SessionWindowState>>, raw_scale: u16) {
        let clamped = RdpOptions::clamp_dpi_scale(raw_scale);
        let (hwnd, bar_hwnd, need_timer, locked) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            st.requested_dpi_scale = clamped;
            let desired = st.desired_dpi_scale();
            let connected = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            let supports = st
                .host
                .as_ref()
                .is_some_and(|h| h.version().supports_dynamic_display());
            if supports {
                st.dynamic_supported = true;
            }
            let need = connected && st.dynamic_supported && desired != st.effective_dpi_scale;
            if need {
                st.dynamic_retry_count = 0;
                if st.resolution_locked {
                    st.pending_dpi_sync = true;
                }
            } else if !connected {
                st.effective_dpi_scale = desired;
            }
            let eff_smart = st.shared.smart_sizing.load(Ordering::Acquire);
            let eff_zoom = st.shared.zoom_percent.load(Ordering::Acquire);
            let snap = st.current_display_settings_state(eff_smart, eff_zoom);
            st.shared.sync_display_settings(snap, true);
            (st.hwnd, st.bar_hwnd, need, st.resolution_locked)
        };

        if need_timer && hwnd != 0 {
            if !locked {
                recompute_layout_and_scaling(rc, true, true);
            } else {
                // 锁定分辨率模式下仅更新远程 DPI，严格保持远端桌面分辨率不变
                unsafe {
                    let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, 50, 0);
                }
            }
        }
        if bar_hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(bar_hwnd, null(), 0);
            }
        }
        sync_system_menu_state(rc);
    }

    fn fit_to_window_rc(rc: &Rc<RefCell<SessionWindowState>>) {
        let (hwnd, connected, supports) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            let conn = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            let sup = st
                .host
                .as_ref()
                .is_some_and(|h| h.version().supports_dynamic_display());
            st.pending_preset_resolution = None;
            if conn && sup {
                st.dynamic_supported = true;
                st.dynamic_retry_count = 0;
                st.pending_fit_to_window = true;
            }
            (st.hwnd, conn, sup)
        };
        if !connected || !supports || hwnd == 0 {
            recompute_layout_and_scaling(rc, false, false);
            return;
        }
        execute_dynamic_display_update(rc);
    }

    fn handle_dpi_changed_rc(rc: &Rc<RefCell<SessionWindowState>>, msg_dpi: u32) {
        let (hwnd, bar_hwnd, locked, auto_dpi, in_drag, need_dpi_only) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            let actual_dpi = if msg_dpi != 0 {
                msg_dpi
            } else {
                st.dpi() as u32
            };
            let auto = st.requested_dpi_scale == AUTO_DPI_SCALE_FACTOR;
            let desired = if auto {
                dpi_to_desktop_scale_factor(actual_dpi)
            } else {
                normalize_desktop_scale_factor(st.requested_dpi_scale) as u16
            };
            let connected = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            let dpi_only = auto
                && st.resolution_locked
                && connected
                && st.dynamic_supported
                && desired != st.effective_dpi_scale;
            if dpi_only {
                st.pending_dpi_sync = true;
                st.dynamic_retry_count = 0;
            }
            (
                st.hwnd,
                st.bar_hwnd,
                st.resolution_locked,
                auto,
                st.in_size_move,
                dpi_only,
            )
        };

        recompute_layout_and_scaling(rc, !locked, auto_dpi || !locked);

        if need_dpi_only && !in_drag && hwnd != 0 {
            unsafe {
                let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, 50, 0);
            }
        }
        if bar_hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(bar_hwnd, null(), 0);
            }
        }
    }

    fn set_topmost_rc(rc: &Rc<RefCell<SessionWindowState>>, topmost: bool) {
        let hwnd = {
            let mut st = rc.borrow_mut();
            st.topmost = topmost;
            st.shared.topmost.store(topmost, Ordering::Release);
            st.hwnd
        };
        if hwnd != 0 {
            let z = if topmost {
                HWND_TOPMOST
            } else {
                HWND_NOTOPMOST
            };
            // SAFETY: 更新窗口置顶 Z-order。
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    z,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                );
            }
        }
        sync_system_menu_state(rc);
    }

    /// 正交解耦显示与缩放核心协调器（由纯函数 [`plan_display_layout`] 驱动）：
    /// - `resolution_locked == true`（默认）：绝不因拖拽缩小或平铺调度 `TIMER_DYNAMIC_RESIZE`；
    /// - `resolution_locked == false`（动态跟随）：内容区 `>= 800x600` 时防抖同步远端分辨率（1:1 清晰），
    ///   `< 800x600` 或远端不支持时自动按当前 `scale_mode`（`FitAspect` / `StretchFill`）保底显示；
    /// - 紧凑微窗模式（`compact_chrome == true && !fullscreen`）：内容区自动扣去顶部 22px 自绘超薄顶栏高度。
    fn recompute_layout_and_scaling(
        rc: &Rc<RefCell<SessionWindowState>>,
        schedule_dynamic: bool,
        fast_delay: bool,
    ) {
        // FixedZoom 模式下保证不处于无边框全屏状态
        {
            let Ok(st) = rc.try_borrow() else {
                return;
            };
            if st.resolution_locked && st.scale_mode == RdpScaleMode::FixedZoom && st.fullscreen {
                drop(st);
                toggle_fullscreen_rc(rc, false);
                return;
            }
        }

        let hwnd = rc.borrow().hwnd;
        if hwnd == 0 {
            return;
        }
        let mut client = WinRect::default();
        // SAFETY: 读取宿主窗口实际物理客户区矩形。
        unsafe {
            let _ = GetClientRect(hwnd, &mut client);
        }
        let cw = (client.right - client.left).max(0);
        let ch = (client.bottom - client.top).max(0);
        if cw == 0 || ch == 0 {
            return;
        }

        let (timer_action, need_invalidate_bg, bar_hwnd) = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            let session_id = st.session_id;
            let connected = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            let desktop_dims = *st.shared.desktop_dims.read();
            let desired_dpi = st.desired_dpi_scale();
            let content_win = st.content_rect_from_client(client);
            let content_sr = ScreenRect::new(
                content_win.left,
                content_win.top,
                content_win.right,
                content_win.bottom,
            );
            let has_pending_explicit_update = st.pending_dpi_sync
                || st.pending_fit_to_window
                || st.pending_preset_resolution.is_some();

            let plan = plan_display_layout(DisplayLayoutInput {
                content_rect: content_sr,
                desktop_dims,
                resolution_locked: st.resolution_locked,
                scale_mode: st.scale_mode,
                zoom_percent: st.zoom_percent,
                dynamic_supported: st.dynamic_supported,
                connected,
                in_size_move: st.in_size_move,
                schedule_dynamic,
                fast_delay,
                effective_dpi_scale: st.effective_dpi_scale,
                desired_dpi_scale: desired_dpi,
                has_pending_explicit_update,
                compact_chrome: st.compact_chrome && !st.fullscreen,
            });

            st.display_mode = plan.display_mode;
            if plan.display_mode == RdpDisplayMode::FixedZoom {
                st.zoom_percent = plan.zoom_percent;
            }

            if let Some(ref mut host) = st.host {
                if plan.smart_sizing {
                    if (!host.is_smart_sizing() || (connected && host.needs_zoom_sync()))
                        && let Err(err) = host.set_smart_sizing(true)
                    {
                        warn!(
                            session_id = %session_id,
                            error = %err,
                            "缩放模式开启 SmartSizing 失败"
                        );
                    }
                } else if plan.display_mode == RdpDisplayMode::FixedZoom {
                    let zoom = plan.zoom_percent;
                    if (host.is_smart_sizing()
                        || host.zoom_percent() != zoom
                        || (connected && host.needs_zoom_sync()))
                        && let Err(err) = host.set_zoom(zoom)
                    {
                        warn!(
                            session_id = %session_id,
                            zoom_percent = zoom,
                            error = %err,
                            "固定倍率模式设置 ZoomLevel 失败"
                        );
                    }
                } else {
                    let need_disable_smart = host.is_smart_sizing()
                        || (connected && (host.zoom_percent() != 100 || host.needs_zoom_sync()));
                    if need_disable_smart && let Err(err) = host.set_smart_sizing(false) {
                        warn!(
                            session_id = %session_id,
                            error = %err,
                            "动态分辨率模式关闭 SmartSizing 失败"
                        );
                    }
                }

                host.resize_bounds(WinRect {
                    left: plan.target_bounds.left,
                    top: plan.target_bounds.top,
                    right: plan.target_bounds.right,
                    bottom: plan.target_bounds.bottom,
                });
            }

            let snap = st.current_display_settings_state(plan.smart_sizing, plan.zoom_percent);
            st.shared.sync_display_settings(snap, false);
            if st.bar_visible {
                st.layout_bar();
            }
            (plan.timer_action, plan.invalidate_background, st.bar_hwnd)
        };

        match timer_action {
            DynamicResizeAction::Start(delay_ms) => unsafe {
                let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, delay_ms, 0);
            },
            DynamicResizeAction::Kill => unsafe {
                let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
            },
            DynamicResizeAction::Keep => {}
        }

        if need_invalidate_bg {
            unsafe {
                let _ = InvalidateRect(hwnd, null(), 0);
            }
        }
        if bar_hwnd != 0 {
            unsafe {
                let _ = InvalidateRect(bar_hwnd, null(), 0);
            }
        }
        sync_system_menu_state(rc);
    }

    /// 执行动态分辨率 / 固定分辨率预设 / 适配当前窗一次 / 远程 DPI 同步
    /// （遇 `E_UNEXPECTED` 退避重试 3 次：500ms -> 1000ms -> 1800ms；
    /// 重试耗尽或远端不支持时置 `dynamic_supported = false` 并自动锁定远端分辨率以当前缩放模式保底）。
    fn execute_dynamic_display_update(rc: &Rc<RefCell<SessionWindowState>>) {
        let hwnd = rc.borrow().hwnd;
        if hwnd == 0 {
            return;
        }
        unsafe {
            let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
        }

        let mut client = WinRect::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut client);
        }

        enum Outcome {
            Applied { bar_hwnd: isize },
            RetryAfter(u32),
            FallbackUnsupported { bar_hwnd: isize },
        }

        let outcome = {
            let Ok(mut st) = rc.try_borrow_mut() else {
                return;
            };
            if st.in_size_move {
                return;
            }
            let connected = st.host.as_ref().is_some_and(MsRdpClientHost::is_connected);
            if !connected {
                st.pending_fit_to_window = false;
                st.pending_dpi_sync = false;
                return;
            }

            let content = st.content_rect_from_client(client);
            let cw = (content.right - content.left).max(0) as u32;
            let ch = (content.bottom - content.top).max(0) as u32;

            let is_dynamic_mode = !st.resolution_locked && st.dynamic_supported;
            if !is_dynamic_mode
                && !st.pending_fit_to_window
                && !st.pending_dpi_sync
                && st.pending_preset_resolution.is_none()
            {
                return;
            }

            let (cur_dw, cur_dh) = *st.shared.desktop_dims.read();
            let target_dpi = st.desired_dpi_scale();

            let (target_w, target_h) = if let Some((pw, ph)) = st.pending_preset_resolution {
                (u32::from(pw), u32::from(ph))
            } else if st.pending_fit_to_window {
                if cw == 0 || ch == 0 {
                    st.pending_fit_to_window = false;
                    return;
                }
                let (nw, nh) = normalize_rdp_dimensions(
                    cw.clamp(800, 8192) as u16,
                    ch.clamp(600, 8192) as u16,
                );
                (u32::from(nw), u32::from(nh))
            } else if is_dynamic_mode {
                if cw < 800 || ch < 600 {
                    return;
                }
                (cw, ch)
            } else {
                // 锁定分辨率模式下仅同步远程 DPI，严格保持远端分辨率不变
                (u32::from(cur_dw), u32::from(cur_dh))
            };

            let res = match st.host.as_mut() {
                Some(host) => {
                    host.update_session_display_settings(target_w, target_h, Some(target_dpi))
                }
                None => return,
            };

            match res {
                Ok((nw, nh)) => {
                    st.dynamic_retry_count = 0;
                    st.pending_fit_to_window = false;
                    st.pending_dpi_sync = false;
                    st.pending_preset_resolution = None;
                    if let Some(ref host) = st.host {
                        st.effective_dpi_scale = host.desktop_scale();
                    }
                    let size_changed = (nw, nh) != (cur_dw, cur_dh);
                    *st.shared.desktop_dims.write() = (nw, nh);
                    if size_changed {
                        let _ = st.shared.event_tx.send(crate::RdpEvent::Resized {
                            width: nw,
                            height: nh,
                        });
                    }
                    let eff_smart = st.shared.smart_sizing.load(Ordering::Acquire);
                    let eff_zoom = st.shared.zoom_percent.load(Ordering::Acquire);
                    let snap = st.current_display_settings_state(eff_smart, eff_zoom);
                    st.shared.sync_display_settings(snap, false);
                    Outcome::Applied {
                        bar_hwnd: st.bar_hwnd,
                    }
                }
                Err(RdpError::DisplayUpdatePending { .. }) => {
                    let idx = usize::from(st.dynamic_retry_count);
                    if idx < DYNAMIC_RETRY_DELAYS_MS.len() {
                        let delay = DYNAMIC_RETRY_DELAYS_MS[idx];
                        st.dynamic_retry_count += 1;
                        Outcome::RetryAfter(delay)
                    } else {
                        warn!(
                            session_id = %st.session_id,
                            "UpdateSessionDisplaySettings 连续返回 E_UNEXPECTED 达重试上限，回退至锁定分辨率缩放模式"
                        );
                        st.dynamic_retry_count = 0;
                        st.pending_fit_to_window = false;
                        st.pending_dpi_sync = false;
                        st.pending_preset_resolution = None;
                        st.dynamic_supported = false;
                        st.resolution_locked = true;
                        st.display_mode = derive_display_mode(true, st.scale_mode);
                        Outcome::FallbackUnsupported {
                            bar_hwnd: st.bar_hwnd,
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        session_id = %st.session_id,
                        error = %err,
                        "UpdateSessionDisplaySettings 不支持或调用失败，回退至锁定分辨率缩放模式"
                    );
                    st.dynamic_retry_count = 0;
                    st.pending_fit_to_window = false;
                    st.pending_dpi_sync = false;
                    st.pending_preset_resolution = None;
                    st.dynamic_supported = false;
                    st.resolution_locked = true;
                    st.display_mode = derive_display_mode(true, st.scale_mode);
                    Outcome::FallbackUnsupported {
                        bar_hwnd: st.bar_hwnd,
                    }
                }
            }
        };

        match outcome {
            Outcome::RetryAfter(delay_ms) => unsafe {
                let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, delay_ms, 0);
            },
            Outcome::Applied { bar_hwnd } | Outcome::FallbackUnsupported { bar_hwnd } => {
                recompute_layout_and_scaling(rc, false, false);
                unsafe {
                    let _ = InvalidateRect(hwnd, null(), 0);
                }
                if bar_hwnd != 0 {
                    unsafe {
                        let _ = InvalidateRect(bar_hwnd, null(), 0);
                    }
                }
            }
        }
    }

    fn handle_rdp_event(session_id: Uuid, ev: MstscaxEvent) {
        let Some(rc) = lookup_session_by_id(session_id) else {
            return;
        };

        match ev {
            MstscaxEvent::Connecting => {
                if let Ok(mut st) = rc.try_borrow_mut() {
                    st.status_text = "正在连接远程桌面...".to_owned();
                    st.shared.set_state(RdpSessionState::Connecting);
                }
            }
            MstscaxEvent::Connected => {
                if let Ok(mut st) = rc.try_borrow_mut() {
                    st.status_text = "已建立加密通道，正在登录...".to_owned();
                    let hwnd = st.hwnd;
                    if let Some(ih) = find_mstscax_input_hwnd(hwnd) {
                        st.shared.ih_hwnd.store(ih, Ordering::Release);
                    }
                }
            }
            MstscaxEvent::LoginComplete => {
                let (hwnd, has_pending_explicit) = {
                    let mut st = rc.borrow_mut();
                    st.disconnected_overlay = false;
                    st.status_text = "已连接".to_owned();
                    st.dynamic_retry_count = 0;
                    if let Some(ref mut host) = st.host {
                        host.set_connected(true);
                        // 登录完成瞬间再次清空控件内残留密码
                        host.clear_password();
                        st.effective_dpi_scale = host.desktop_scale();
                    }
                    let (w, h) = *st.shared.desktop_dims.read();
                    st.shared.set_state(RdpSessionState::Connected {
                        width: w,
                        height: h,
                    });
                    if let Some(ih) = find_mstscax_input_hwnd(st.hwnd) {
                        st.shared.ih_hwnd.store(ih, Ordering::Release);
                    }
                    (
                        st.hwnd,
                        st.pending_fit_to_window
                            || st.pending_dpi_sync
                            || st.pending_preset_resolution.is_some(),
                    )
                };
                recompute_layout_and_scaling(&rc, true, false);
                if has_pending_explicit && hwnd != 0 {
                    unsafe {
                        let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, 150, 0);
                    }
                }
                if hwnd != 0 {
                    unsafe {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
            }
            MstscaxEvent::RemoteDesktopSizeChange { width, height } => {
                if width > 0 && height > 0 {
                    let bar_hwnd = if let Ok(mut st) = rc.try_borrow_mut() {
                        if let Some(ref mut host) = st.host {
                            host.sync_remote_desktop_size(u32::from(width), u32::from(height));
                        }
                        *st.shared.desktop_dims.write() = (width, height);
                        st.shared
                            .set_state(RdpSessionState::Connected { width, height });
                        let _ = st
                            .shared
                            .event_tx
                            .send(crate::RdpEvent::Resized { width, height });
                        st.bar_hwnd
                    } else {
                        0
                    };
                    recompute_layout_and_scaling(&rc, false, false);
                    if bar_hwnd != 0 {
                        unsafe {
                            let _ = InvalidateRect(bar_hwnd, null(), 0);
                        }
                    }
                }
            }
            MstscaxEvent::RequestGoFullScreen | MstscaxEvent::EnterFullScreenMode => {
                toggle_fullscreen_rc(&rc, true);
            }
            MstscaxEvent::RequestLeaveFullScreen | MstscaxEvent::LeaveFullScreenMode => {
                toggle_fullscreen_rc(&rc, false);
            }
            MstscaxEvent::RequestContainerMinimize => {
                let hwnd = rc.borrow().hwnd;
                if hwnd != 0 {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                    }
                }
            }
            MstscaxEvent::AutoReconnecting { attempt_count, .. } => {
                if let Ok(mut st) = rc.try_borrow_mut() {
                    let max_a = st.max_reconnect_attempts.max(1);
                    let cur = attempt_count.clamp(1, i32::from(u8::MAX)) as u8;
                    st.status_text = format!("连接中断，正在自动重连（第 {cur}/{max_a} 次）...");
                    st.shared.set_state(RdpSessionState::Reconnecting {
                        attempt: cur,
                        max_attempts: max_a,
                    });
                }
            }
            MstscaxEvent::AutoReconnected => {
                let (hwnd, has_pending_explicit) = if let Ok(mut st) = rc.try_borrow_mut() {
                    st.disconnected_overlay = false;
                    st.dynamic_retry_count = 0;
                    st.status_text = "已自动重新连接".to_owned();
                    if let Some(ref mut host) = st.host {
                        host.set_connected(true);
                        host.invalidate_zoom_sync();
                    }
                    let (w, h) = *st.shared.desktop_dims.read();
                    st.shared.set_state(RdpSessionState::Connected {
                        width: w,
                        height: h,
                    });
                    (
                        st.hwnd,
                        st.pending_fit_to_window
                            || st.pending_dpi_sync
                            || st.pending_preset_resolution.is_some(),
                    )
                } else {
                    (0, false)
                };
                recompute_layout_and_scaling(&rc, true, false);
                if has_pending_explicit && hwnd != 0 {
                    unsafe {
                        let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, 150, 0);
                    }
                }
                if hwnd != 0 {
                    unsafe {
                        let _ = InvalidateRect(hwnd, null(), 0);
                    }
                }
            }
            MstscaxEvent::Disconnected { reason_code } => {
                stop_broadcast_if_master(session_id, "群控主控会话已断开，已自动停止群控");
                let was_full = rc.borrow().fullscreen;
                if was_full {
                    toggle_fullscreen_rc(&rc, false);
                }
                let hwnd = {
                    let mut st = rc.borrow_mut();
                    let reason = st
                        .host
                        .as_ref()
                        .and_then(|h| h.error_description(reason_code))
                        .unwrap_or_else(|| disconnect_reason_message(reason_code));
                    if let Some(mut host) = st.host.take() {
                        host.close();
                    }
                    if let Some(tunnel) = st.tunnel.take() {
                        tunnel.close();
                    }
                    st.shared.ih_hwnd.store(0, Ordering::Release);
                    st.set_bar_visible(false);
                    st.disconnected_overlay = true;
                    st.status_text = reason.clone();
                    st.shared.set_state(RdpSessionState::Disconnected);
                    let _ = st
                        .shared
                        .event_tx
                        .send(crate::RdpEvent::Disconnected { reason });
                    st.hwnd
                };
                if hwnd != 0 {
                    // SAFETY: 触发重绘显示断线重连提示卡片。
                    unsafe {
                        let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
                        let _ = InvalidateRect(hwnd, null(), 1);
                    }
                }
            }
            MstscaxEvent::FatalError { error_code } => {
                stop_broadcast_if_master(session_id, "群控主控会话发生致命错误，已自动停止群控");
                let was_full = rc.borrow().fullscreen;
                if was_full {
                    toggle_fullscreen_rc(&rc, false);
                }
                let hwnd = {
                    let mut st = rc.borrow_mut();
                    let reason = format!("远程桌面发生致命错误（错误码 {error_code}）");
                    if let Some(mut host) = st.host.take() {
                        host.close();
                    }
                    if let Some(tunnel) = st.tunnel.take() {
                        tunnel.close();
                    }
                    st.shared.ih_hwnd.store(0, Ordering::Release);
                    st.set_bar_visible(false);
                    st.disconnected_overlay = true;
                    st.status_text = reason.clone();
                    st.shared.set_state(RdpSessionState::Failed {
                        code: owncore_protocol::ErrorCode::RdpProtocolError,
                        message: reason.clone(),
                    });
                    let _ = st
                        .shared
                        .event_tx
                        .send(crate::RdpEvent::Disconnected { reason });
                    st.hwnd
                };
                if hwnd != 0 {
                    unsafe {
                        let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
                        let _ = InvalidateRect(hwnd, null(), 1);
                    }
                }
            }
            MstscaxEvent::LogonError { error_code } => {
                if let Ok(mut st) = rc.try_borrow_mut() {
                    st.status_text = format!("远程登录提示（状态码 {error_code}）");
                }
            }
            MstscaxEvent::Warning { .. } => {}
        }
    }

    // ------------------------------------------------------------------------
    // GDI 极简现代风格绘制助手（零 Emoji）
    // ------------------------------------------------------------------------

    fn gdi_fill_rect(hdc: isize, r: WinRect, bgr: u32) {
        // SAFETY: 创建临时画刷并在 FillRect 后立即释放。
        unsafe {
            let brush = CreateSolidBrush(bgr);
            if brush != 0 {
                let _ = FillRect(hdc, &r, brush);
                let _ = DeleteObject(brush);
            }
        }
    }

    fn gdi_round_rect(hdc: isize, r: WinRect, fill_bgr: u32, border_bgr: u32, radius: i32) {
        // SAFETY: 标准 GDI 圆角矩形绘制，恢复旧对象并销毁临时句柄。
        unsafe {
            let brush = CreateSolidBrush(fill_bgr);
            let pen = CreatePen(0, 1, border_bgr);
            let old_b = SelectObject(hdc, brush);
            let old_p = SelectObject(hdc, pen);
            let _ = RoundRect(hdc, r.left, r.top, r.right, r.bottom, radius, radius);
            let _ = SelectObject(hdc, old_b);
            let _ = SelectObject(hdc, old_p);
            let _ = DeleteObject(brush);
            let _ = DeleteObject(pen);
        }
    }

    fn gdi_draw_text(hdc: isize, text: &str, mut r: WinRect, font: isize, bgr: u32, flags: u32) {
        let wide = to_wide_null(text);
        // SAFETY: 标准 GDI 文本绘制并还原字体。
        unsafe {
            let old_f = if font != 0 {
                SelectObject(hdc, font)
            } else {
                0
            };
            let _ = SetBkMode(hdc, TRANSPARENT);
            let _ = SetTextColor(hdc, bgr);
            let _ = DrawTextW(hdc, wide.as_ptr(), -1, &mut r, flags | DT_NOPREFIX);
            if old_f != 0 {
                let _ = SelectObject(hdc, old_f);
            }
        }
    }

    fn gdi_fill_circle(hdc: isize, cx: i32, cy: i32, radius: i32, bgr: u32) {
        // SAFETY: 绘制小几何状态圆点并立即释放临时画刷/画笔。
        unsafe {
            let brush = CreateSolidBrush(bgr);
            let pen = CreatePen(0, 1, bgr);
            let old_b = SelectObject(hdc, brush);
            let old_p = SelectObject(hdc, pen);
            let _ = Ellipse(hdc, cx - radius, cy - radius, cx + radius, cy + radius);
            let _ = SelectObject(hdc, old_b);
            let _ = SelectObject(hdc, old_p);
            let _ = DeleteObject(brush);
            let _ = DeleteObject(pen);
        }
    }

    fn gdi_draw_close_x(hdc: isize, r: WinRect, bgr: u32, half_size: i32) {
        let cx = (r.left + r.right) / 2;
        let cy = (r.top + r.bottom) / 2;
        let d = half_size.max(3);
        // SAFETY: 绘制几何 X 关闭线条图标（零 Emoji）并释放临时画笔。
        unsafe {
            let pen = CreatePen(0, 1, bgr);
            let old_p = SelectObject(hdc, pen);
            let mut prev = WinPoint::default();
            let _ = MoveToEx(hdc, cx - d, cy - d, &mut prev);
            let _ = LineTo(hdc, cx + d + 1, cy + d + 1);
            let _ = MoveToEx(hdc, cx + d, cy - d, &mut prev);
            let _ = LineTo(hdc, cx - d - 1, cy + d + 1);
            let _ = SelectObject(hdc, old_p);
            let _ = DeleteObject(pen);
        }
    }

    fn paint_compact_header(hdc: isize, st: &SessionWindowState, w: i32, slim_h: i32) {
        if w <= 0 || slim_h <= 0 {
            return;
        }
        // 双缓冲内存位图绘制 22px 超薄顶栏，杜绝缩放/悬停闪烁与 GDI 句柄泄漏
        let mem_dc = unsafe { CreateCompatibleDC(hdc) };
        let bmp = if mem_dc != 0 {
            unsafe { CreateCompatibleBitmap(hdc, w, slim_h) }
        } else {
            0
        };
        let (target_dc, old_bmp) = if mem_dc != 0 && bmp != 0 {
            let prev = unsafe { SelectObject(mem_dc, bmp) };
            (mem_dc, prev)
        } else {
            if bmp != 0 {
                unsafe {
                    let _ = DeleteObject(bmp);
                }
            }
            if mem_dc != 0 {
                unsafe {
                    let _ = DeleteDC(mem_dc);
                }
            }
            (hdc, 0)
        };

        let (bg, border, text_primary, text_muted, btn_bg, btn_hover, accent, danger_hover) =
            if st.dark_titlebar {
                (
                    0x0018_1414, // #141418
                    0x002E_2727, // #27272E
                    0x00F5_F4F4, // #F4F4F5
                    0x00AA_A1A1, // #A1A1AA
                    0x0024_1F1F, // #1F1F24
                    0x0033_2B2B, // #2B2B33
                    0x00F6_823B, // #3B82F6
                    0x0048_1DE1, // #E11D48
                )
            } else {
                (
                    0x00F6_F4F4, // #F4F4F6
                    0x00E4_E0E0, // #E0E0E4
                    0x001B_1818, // #18181B
                    0x007A_7171, // #71717A
                    0x00FF_FFFF, // #FFFFFF
                    0x00EC_E8E8, // #E8E8EC
                    0x00EB_6325, // #2563EB
                    0x0048_1DE1, // #E11D48
                )
            };

        let header_rect = WinRect {
            left: 0,
            top: 0,
            right: w,
            bottom: slim_h,
        };
        gdi_fill_rect(target_dc, header_rect, bg);

        // 底部 1px 细分割线（焦点放大态使用语义强调色提示）
        let bottom_line = WinRect {
            left: 0,
            top: (slim_h - 1).max(0),
            right: w,
            bottom: slim_h,
        };
        gdi_fill_rect(
            target_dc,
            bottom_line,
            if st.focus_zoomed { accent } else { border },
        );

        // 左侧几何状态圆点
        let state_bgr = match &*st.shared.state.read() {
            RdpSessionState::Connected { .. } => 0x0081_B910, // Emerald #10B981
            RdpSessionState::Connecting
            | RdpSessionState::Reconnecting { .. }
            | RdpSessionState::AwaitingApproval { .. } => 0x000B_9EF5, // Amber #F59E0B
            RdpSessionState::Disconnected | RdpSessionState::Failed { .. } => 0x0048_1DE1, // Rose #E11D48
        };
        let dot_r = st.px(3).max(2);
        let dot_cx = st.px(8);
        let dot_cy = slim_h / 2;
        gdi_fill_circle(target_dc, dot_cx, dot_cy, dot_r, state_bgr);

        let btns = st.compact_button_rects(w, slim_h);
        let text_left = dot_cx + dot_r + st.px(5);
        let right_bound = btns[0].1.left - st.px(4);

        if right_bound > text_left + st.px(8) {
            let prefix = match st.tile_index {
                Some(idx) => format!("[#{idx}] "),
                None => String::new(),
            };
            let title_text = format!("{prefix}{}", st.display_name);
            let (dw, dh) = *st.shared.desktop_dims.read();
            let lock_mark = if st.resolution_locked { "锁" } else { "动" };
            let meta_text = format!("{}·{}", format_resolution_short_tag(dw, dh), lock_mark);

            let meta_w = st.px(64);
            let avail = right_bound - text_left;
            if avail > meta_w + st.px(44) {
                let title_rect = WinRect {
                    left: text_left,
                    top: 0,
                    right: right_bound - meta_w - st.px(4),
                    bottom: slim_h - 1,
                };
                gdi_draw_text(
                    target_dc,
                    &title_text,
                    title_rect,
                    st.font_compact,
                    text_primary,
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
                );
                let meta_rect = WinRect {
                    left: right_bound - meta_w,
                    top: 0,
                    right: right_bound,
                    bottom: slim_h - 1,
                };
                gdi_draw_text(
                    target_dc,
                    &meta_text,
                    meta_rect,
                    st.font_compact,
                    text_muted,
                    DT_SINGLELINE | DT_CENTER | DT_VCENTER | DT_END_ELLIPSIS,
                );
            } else {
                let title_rect = WinRect {
                    left: text_left,
                    top: 0,
                    right: right_bound,
                    bottom: slim_h - 1,
                };
                gdi_draw_text(
                    target_dc,
                    &title_text,
                    title_rect,
                    st.font_compact,
                    text_primary,
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
                );
            }
        }

        // 右侧 3 枚紧凑按钮：放大/还原、锁/动、关闭（纯中文短字与 GDI 几何线条，零 Emoji）
        for (btn_id, br) in btns {
            let hovered = st.compact_hover_btn == btn_id;
            let (fill_c, brd_c, txt_c) = if btn_id == COMPACT_BTN_CLOSE && hovered {
                (danger_hover, danger_hover, 0x00FF_FFFF)
            } else if btn_id == COMPACT_BTN_ZOOM && st.focus_zoomed {
                (
                    if hovered { accent } else { btn_hover },
                    accent,
                    if hovered { 0x00FF_FFFF } else { accent },
                )
            } else if hovered {
                (btn_hover, border, text_primary)
            } else {
                (btn_bg, border, text_muted)
            };
            gdi_round_rect(target_dc, br, fill_c, brd_c, st.px(4));
            match btn_id {
                COMPACT_BTN_ZOOM => {
                    let lbl = if st.focus_zoomed { "还原" } else { "放大" };
                    gdi_draw_text(
                        target_dc,
                        lbl,
                        br,
                        st.font_compact,
                        txt_c,
                        DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                    );
                }
                COMPACT_BTN_LOCK => {
                    let lbl = if st.resolution_locked { "锁" } else { "动" };
                    gdi_draw_text(
                        target_dc,
                        lbl,
                        br,
                        st.font_compact,
                        txt_c,
                        DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                    );
                }
                COMPACT_BTN_CLOSE => {
                    gdi_draw_close_x(target_dc, br, txt_c, st.px(3));
                }
                _ => {}
            }
        }

        if target_dc == mem_dc && mem_dc != 0 && bmp != 0 {
            unsafe {
                let _ = BitBlt(hdc, 0, 0, w, slim_h, mem_dc, 0, 0, SRCCOPY);
                if old_bmp != 0 {
                    let _ = SelectObject(mem_dc, old_bmp);
                }
                let _ = DeleteObject(bmp);
                let _ = DeleteDC(mem_dc);
            }
        }
    }

    fn paint_host_window(rc: &Rc<RefCell<SessionWindowState>>, hwnd: isize) {
        let mut ps = PaintStruct {
            hdc: 0,
            f_erase: 0,
            rc_paint: WinRect::default(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0u8; 32],
        };
        // SAFETY: 配对调用 BeginPaint / EndPaint。
        let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
        if hdc == 0 {
            return;
        }
        let mut client = WinRect::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut client);
        }
        let w = client.right - client.left;
        let h = client.bottom - client.top;

        if w > 0
            && h > 0
            && let Ok(mut st) = rc.try_borrow_mut()
        {
            let (bg, card_bg, border, text_primary, text_muted, accent, btn_bg) =
                if st.dark_titlebar {
                    (
                        0x000B_0909, // #09090B (BGR)
                        0x0018_1414, // #141418
                        0x002E_2727, // #27272E
                        0x00F5_F4F4, // #F4F4F5
                        0x00AA_A1A1, // #A1A1AA
                        0x00F6_823B, // #3B82F6 (Accent)
                        0x0026_2020, // #202026
                    )
                } else {
                    (
                        0x00FD_FBFB, // #FBFBFD
                        0x00FF_FFFF, // #FFFFFF
                        0x00E7_E4E4, // #E4E4E7
                        0x001B_1818, // #18181B
                        0x007A_7171, // #71717A
                        0x00EB_6325, // #2563EB
                        0x00F6_F4F4, // #F4F4F6
                    )
                };

            let slim_h = st.compact_header_height();
            if slim_h > 0 {
                paint_compact_header(hdc, &st, w, slim_h);
            }

            let content_rect = st.content_rect_from_client(client);
            let content_w = (content_rect.right - content_rect.left).max(0);
            let content_h = (content_rect.bottom - content_rect.top).max(0);

            // 活跃 RDP 画面底衬统一使用纯深色（#09090B），确保等比 Letterbox/Pillarbox 留白视觉纯粹
            let canvas_bg = if !st.disconnected_overlay && st.host.is_some() {
                0x000B_0909
            } else {
                bg
            };
            gdi_fill_rect(hdc, content_rect, canvas_bg);

            if (st.disconnected_overlay || st.host.is_none()) && content_w > 0 && content_h > 0 {
                let card_w = st.px(440).min((content_w - st.px(24)).max(st.px(140)));
                let card_h = st.px(210).min((content_h - st.px(20)).max(st.px(110)));
                let card_cx = content_rect.left + content_w / 2;
                let card_cy = content_rect.top + content_h / 2;
                let card = WinRect {
                    left: card_cx - card_w / 2,
                    top: card_cy - card_h / 2,
                    right: card_cx + card_w / 2,
                    bottom: card_cy + card_h / 2,
                };
                gdi_round_rect(hdc, card, card_bg, border, st.px(12));

                let pad_x = st.px(16).min(card_w / 10).max(st.px(8));
                let title_r = WinRect {
                    left: card.left + pad_x,
                    top: card.top + st.px(16),
                    right: card.right - pad_x,
                    bottom: card.top + st.px(46),
                };
                gdi_draw_text(
                    hdc,
                    &st.display_name,
                    title_r,
                    if card_w < st.px(260) {
                        st.font_bold
                    } else {
                        st.font_title
                    },
                    text_primary,
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
                );

                let btn_h = st.px(30).min(card_h / 4).max(st.px(22));
                let msg_r = WinRect {
                    left: card.left + pad_x,
                    top: title_r.bottom + st.px(4),
                    right: card.right - pad_x,
                    bottom: (card.bottom - btn_h - st.px(20)).max(title_r.bottom + st.px(16)),
                };
                gdi_draw_text(
                    hdc,
                    &st.status_text,
                    msg_r,
                    st.font_regular,
                    text_muted,
                    DT_WORDBREAK,
                );

                let btn_gap = st.px(10);
                let max_btn_w = ((card_w - pad_x * 2 - btn_gap) / 2).max(st.px(52));
                let btn_w = st.px(116).min(max_btn_w);
                let btn_y = card.bottom - st.px(14) - btn_h;
                let recon_r = WinRect {
                    left: card.left + pad_x,
                    top: btn_y,
                    right: card.left + pad_x + btn_w,
                    bottom: btn_y + btn_h,
                };
                let close_r = WinRect {
                    left: recon_r.right + btn_gap,
                    top: btn_y,
                    right: recon_r.right + btn_gap + btn_w,
                    bottom: btn_y + btn_h,
                };
                st.reconnect_btn_rect = recon_r;
                st.close_btn_rect = close_r;

                gdi_round_rect(hdc, recon_r, accent, accent, st.px(8));
                gdi_draw_text(
                    hdc,
                    "重新连接",
                    recon_r,
                    st.font_bold,
                    0x00FF_FFFF,
                    DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                );

                gdi_round_rect(hdc, close_r, btn_bg, border, st.px(8));
                gdi_draw_text(
                    hdc,
                    "关闭窗口",
                    close_r,
                    st.font_regular,
                    text_primary,
                    DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                );
            }
        }

        // SAFETY: 结束绘制。
        unsafe {
            let _ = EndPaint(hwnd, &ps);
        }
    }

    fn paint_connection_bar(rc: &Rc<RefCell<SessionWindowState>>, bar_hwnd: isize) {
        let mut ps = PaintStruct {
            hdc: 0,
            f_erase: 0,
            rc_paint: WinRect::default(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0u8; 32],
        };
        let hdc = unsafe { BeginPaint(bar_hwnd, &mut ps) };
        if hdc == 0 {
            return;
        }
        let mut r = WinRect::default();
        unsafe {
            let _ = GetClientRect(bar_hwnd, &mut r);
        }
        let w = r.right - r.left;
        let h = r.bottom - r.top;

        if w > 0
            && h > 0
            && let Ok(st) = rc.try_borrow()
        {
            // 双缓冲内存位图绘制，杜绝拖动闪烁；保存旧位图并在销毁前严格还原防 GDI 泄漏
            let mem_dc = unsafe { CreateCompatibleDC(hdc) };
            let bmp = if mem_dc != 0 {
                unsafe { CreateCompatibleBitmap(hdc, w, h) }
            } else {
                0
            };
            let (target_dc, old_bmp) = if mem_dc != 0 && bmp != 0 {
                let prev = unsafe { SelectObject(mem_dc, bmp) };
                (mem_dc, prev)
            } else {
                if bmp != 0 {
                    unsafe {
                        let _ = DeleteObject(bmp);
                    }
                }
                if mem_dc != 0 {
                    unsafe {
                        let _ = DeleteDC(mem_dc);
                    }
                }
                (hdc, 0)
            };

            let (bg, border, text_primary, text_muted, btn_bg, btn_hover, danger_hover) =
                if st.dark_titlebar {
                    (
                        0x001C_1818, // #18181C
                        0x0036_2E2E, // #2E2E36
                        0x00F5_F4F4, // #F4F4F5
                        0x00AA_A1A1, // #A1A1AA
                        0x0024_1F1F, // #1F1F24
                        0x0033_2B2B, // #2B2B33
                        0x0048_1DE1, // #E11D48
                    )
                } else {
                    (
                        0x00FF_FFFF, // #FFFFFF
                        0x00E4_E0E0, // #E0E0E4
                        0x001B_1818, // #18181B
                        0x007A_7171, // #71717A
                        0x00F6_F4F4, // #F4F4F6
                        0x00EC_E8E8, // #E8E8EC
                        0x0048_1DE1, // #E11D48
                    )
                };

            gdi_fill_rect(target_dc, r, bg);
            gdi_round_rect(target_dc, r, bg, border, st.px(8));

            let btns = st.bar_button_rects(w, h);
            let title_right = btns
                .first()
                .map_or(w - st.px(8), |first| first.1.left - st.px(6));
            if title_right > st.px(24) {
                let (dw, dh) = *st.shared.desktop_dims.read();
                let left_text = if st.bar_compact {
                    st.display_name.clone()
                } else {
                    format!("{}  {}x{}", st.display_name, dw, dh)
                };
                let title_rect = WinRect {
                    left: st.px(10),
                    top: 0,
                    right: title_right,
                    bottom: h,
                };
                gdi_draw_text(
                    target_dc,
                    &left_text,
                    title_rect,
                    if st.bar_compact {
                        st.font_compact
                    } else {
                        st.font_bold
                    },
                    text_primary,
                    DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS,
                );
            }

            let accent = if st.dark_titlebar {
                0x00F6_823B
            } else {
                0x00EB_6325
            };
            let btn_font = if st.font_compact != 0 {
                st.font_compact
            } else {
                st.font_regular
            };

            for (btn_id, br, label) in btns {
                let hovered = st.bar_hover_btn == btn_id;
                let highlighted = (btn_id == BAR_BTN_ZOOM && st.focus_zoomed)
                    || (btn_id == BAR_BTN_LOCK && !st.resolution_locked);
                let (fill_c, brd_c, txt_c) = if btn_id == BAR_BTN_DISCONNECT && hovered {
                    (danger_hover, danger_hover, 0x00FF_FFFF)
                } else if highlighted {
                    (
                        if hovered { accent } else { btn_hover },
                        accent,
                        if hovered { 0x00FF_FFFF } else { accent },
                    )
                } else if hovered {
                    (btn_hover, border, text_primary)
                } else {
                    (btn_bg, border, text_muted)
                };
                gdi_round_rect(target_dc, br, fill_c, brd_c, st.px(6));
                gdi_draw_text(
                    target_dc,
                    label,
                    br,
                    btn_font,
                    txt_c,
                    DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                );
            }

            if target_dc == mem_dc && mem_dc != 0 && bmp != 0 {
                unsafe {
                    let _ = BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
                    if old_bmp != 0 {
                        let _ = SelectObject(mem_dc, old_bmp);
                    }
                    let _ = DeleteObject(bmp);
                    let _ = DeleteDC(mem_dc);
                }
            }
        }

        unsafe {
            let _ = EndPaint(bar_hwnd, &ps);
        }
    }

    // ------------------------------------------------------------------------
    // Win32 窗口过程（Ctrl / Host / ConnectionBar）
    // ------------------------------------------------------------------------

    unsafe extern "system" fn ctrl_wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match msg {
            WM_APP_CMD => drain_commands(),
            WM_APP_RDP_EVENT => drain_rdp_events(),
            _ => {}
        }));
        // SAFETY: 默认消息处理。
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }

    unsafe extern "system" fn host_wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        let handled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<isize> {
                let rc = lookup_session_by_hwnd(hwnd)?;
                match msg {
                    WM_SETFOCUS => {
                        if let Ok(st) = rc.try_borrow()
                            && let Some(ref host) = st.host
                        {
                            host.focus_inner_window();
                        }
                        Some(0)
                    }
                    WM_ACTIVATE => {
                        let is_active = (w_param & 0xFFFF) != WA_INACTIVE;
                        let is_full = rc.borrow().fullscreen;
                        if is_full {
                            let z = if is_active {
                                HWND_TOPMOST
                            } else {
                                HWND_NOTOPMOST
                            };
                            unsafe {
                                let _ = SetWindowPos(
                                    hwnd,
                                    z,
                                    0,
                                    0,
                                    0,
                                    0,
                                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                                );
                            }
                        }
                        None
                    }
                    WM_ENTERSIZEMOVE => {
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            st.in_size_move = true;
                        }
                        unsafe {
                            let _ = KillTimer(hwnd, TIMER_DYNAMIC_RESIZE);
                        }
                        Some(0)
                    }
                    WM_EXITSIZEMOVE => {
                        let need_pending_timer = if let Ok(mut st) = rc.try_borrow_mut() {
                            st.in_size_move = false;
                            st.pending_dpi_sync
                                || st.pending_fit_to_window
                                || st.pending_preset_resolution.is_some()
                        } else {
                            false
                        };
                        recompute_layout_and_scaling(&rc, true, true);
                        if need_pending_timer {
                            unsafe {
                                let _ = SetTimer(hwnd, TIMER_DYNAMIC_RESIZE, 50, 0);
                            }
                        }
                        Some(0)
                    }
                    WM_SIZE => {
                        if w_param != SIZE_MINIMIZED {
                            recompute_layout_and_scaling(&rc, true, false);
                            unsafe {
                                let _ = InvalidateRect(hwnd, null(), 0);
                            }
                        }
                        Some(0)
                    }
                    WM_GETMINMAXINFO => {
                        if l_param != 0
                            && let Ok(st) = rc.try_borrow()
                            && !st.fullscreen
                        {
                            // SAFETY: `l_param` 指向系统 `MINMAXINFO`。
                            let info = unsafe { &mut *(l_param as *mut MinMaxInfo) };
                            if st.compact_chrome {
                                info.pt_min_track_size.x = 160;
                                info.pt_min_track_size.y = 100;
                            } else {
                                info.pt_min_track_size.x = st.px(160);
                                info.pt_min_track_size.y = st.px(100);
                            }
                        }
                        Some(0)
                    }
                    WM_DPICHANGED => {
                        let msg_dpi = (w_param & 0xFFFF) as u32;
                        let is_fullscreen = rc.borrow().fullscreen;
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            st.rebuild_fonts();
                        }
                        if !is_fullscreen && l_param != 0 {
                            // SAFETY: `l_param` 指向建议新窗口矩形。
                            let suggested = unsafe { *(l_param as *const WinRect) };
                            unsafe {
                                let _ = SetWindowPos(
                                    hwnd,
                                    0,
                                    suggested.left,
                                    suggested.top,
                                    suggested.right - suggested.left,
                                    suggested.bottom - suggested.top,
                                    SWP_NOZORDER | SWP_NOACTIVATE,
                                );
                            }
                        }
                        handle_dpi_changed_rc(&rc, msg_dpi);
                        Some(0)
                    }
                    WM_TIMER => {
                        if w_param == TIMER_DYNAMIC_RESIZE {
                            execute_dynamic_display_update(&rc);
                        } else if w_param == TIMER_TRACK_BAR {
                            track_connection_bar(&rc);
                        }
                        Some(0)
                    }
                    WM_INITMENUPOPUP => {
                        sync_system_menu_state(&rc);
                        None
                    }
                    WM_SYSCOMMAND => {
                        let cmd = w_param & 0xFFF0;
                        match cmd {
                            SYSMENU_FULLSCREEN => {
                                let next = !rc.borrow().fullscreen;
                                toggle_fullscreen_rc(&rc, next);
                                Some(0)
                            }
                            SYSMENU_MODE_DYNAMIC => {
                                set_resolution_locked_rc(&rc, false);
                                Some(0)
                            }
                            SYSMENU_TOGGLE_LOCK => {
                                let next = !rc.borrow().resolution_locked;
                                set_resolution_locked_rc(&rc, next);
                                Some(0)
                            }
                            SYSMENU_MODE_FIT_ASPECT => {
                                set_scale_mode_rc(&rc, RdpScaleMode::FitAspect);
                                Some(0)
                            }
                            SYSMENU_SCALE_STRETCH => {
                                set_scale_mode_rc(&rc, RdpScaleMode::StretchFill);
                                Some(0)
                            }
                            SYSMENU_MODE_PIXEL_100 => {
                                set_zoom_rc(&rc, 100);
                                Some(0)
                            }
                            SYSMENU_FIT_TO_WINDOW => {
                                fit_to_window_rc(&rc);
                                Some(0)
                            }
                            SYSMENU_CYCLE_DPI => {
                                let cur = rc.borrow().requested_dpi_scale;
                                let next = next_dpi_cycle_step(cur);
                                set_desktop_scale_rc(&rc, next);
                                Some(0)
                            }
                            SYSMENU_FOCUS_ZOOM => {
                                toggle_focus_zoom_rc(&rc);
                                Some(0)
                            }
                            SYSMENU_COMPACT_CHROME => {
                                let next = !rc.borrow().compact_chrome;
                                set_compact_chrome_rc(&rc, next);
                                Some(0)
                            }
                            SYSMENU_TOPMOST => {
                                let next = !rc.borrow().topmost;
                                set_topmost_rc(&rc, next);
                                Some(0)
                            }
                            SYSMENU_TOGGLE_BAR => {
                                if let Ok(mut st) = rc.try_borrow_mut() {
                                    let next = !st.bar_visible;
                                    st.set_bar_visible(next);
                                }
                                sync_system_menu_state(&rc);
                                Some(0)
                            }
                            _ => None,
                        }
                    }
                    WM_MOUSEMOVE => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let (slim_h, hit) = {
                            let st = rc.borrow();
                            let sh = st.compact_header_height();
                            let h = if sh > 0 && y >= 0 && y < sh {
                                st.hit_test_compact_header(x, y)
                            } else {
                                COMPACT_BTN_NONE
                            };
                            (sh, h)
                        };
                        if slim_h > 0
                            && let Ok(mut st) = rc.try_borrow_mut()
                            && st.compact_hover_btn != hit
                        {
                            st.compact_hover_btn = hit;
                            let mut client = WinRect::default();
                            unsafe {
                                let _ = GetClientRect(hwnd, &mut client);
                            }
                            let hdr = WinRect {
                                left: 0,
                                top: 0,
                                right: client.right,
                                bottom: slim_h,
                            };
                            unsafe {
                                let _ = InvalidateRect(hwnd, &hdr, 0);
                            }
                        }
                        None
                    }
                    WM_LBUTTONDOWN => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let (slim_h, hit) = {
                            let st = rc.borrow();
                            let sh = st.compact_header_height();
                            let h = if sh > 0 && y >= 0 && y < sh {
                                st.hit_test_compact_header(x, y)
                            } else {
                                COMPACT_BTN_NONE
                            };
                            (sh, h)
                        };
                        if slim_h > 0 && y >= 0 && y < slim_h {
                            if hit == COMPACT_BTN_NONE {
                                // 单击左侧标题区平滑拖动窗口
                                unsafe {
                                    let _ = ReleaseCapture();
                                    let _ = SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
                                }
                            } else {
                                if let Ok(mut st) = rc.try_borrow_mut() {
                                    st.compact_pressed_btn = hit;
                                    st.compact_hover_btn = hit;
                                }
                                // SAFETY: 按下紧凑顶栏按钮时捕获鼠标，确保拖出顶栏松手或失焦时闭环清理。
                                unsafe {
                                    let _ = SetCapture(hwnd);
                                }
                            }
                            return Some(0);
                        }
                        None
                    }
                    WM_CAPTURECHANGED => {
                        let slim_h = if let Ok(mut st) = rc.try_borrow_mut() {
                            st.compact_pressed_btn = COMPACT_BTN_NONE;
                            st.compact_hover_btn = COMPACT_BTN_NONE;
                            st.compact_header_height()
                        } else {
                            0
                        };
                        if slim_h > 0 {
                            let mut client = WinRect::default();
                            unsafe {
                                let _ = GetClientRect(hwnd, &mut client);
                            }
                            let hdr = WinRect {
                                left: 0,
                                top: 0,
                                right: client.right,
                                bottom: slim_h,
                            };
                            unsafe {
                                let _ = InvalidateRect(hwnd, &hdr, 0);
                            }
                        }
                        Some(0)
                    }
                    WM_LBUTTONDBLCLK => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let (slim_h, hit) = {
                            let st = rc.borrow();
                            let sh = st.compact_header_height();
                            let h = if sh > 0 && y >= 0 && y < sh {
                                st.hit_test_compact_header(x, y)
                            } else {
                                COMPACT_BTN_NONE
                            };
                            (sh, h)
                        };
                        if slim_h > 0 && y >= 0 && y < slim_h {
                            match hit {
                                COMPACT_BTN_NONE | COMPACT_BTN_ZOOM => {
                                    toggle_focus_zoom_rc(&rc);
                                }
                                COMPACT_BTN_LOCK => {
                                    let next = !rc.borrow().resolution_locked;
                                    set_resolution_locked_rc(&rc, next);
                                }
                                COMPACT_BTN_CLOSE => {
                                    let id = rc.borrow().session_id;
                                    close_session_window(id);
                                }
                                _ => {}
                            }
                            return Some(0);
                        }
                        None
                    }
                    WM_LBUTTONUP => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let (had_pressed, compact_btn_action, slim_h) = {
                            let mut st = rc.borrow_mut();
                            let pressed = st.compact_pressed_btn;
                            st.compact_pressed_btn = COMPACT_BTN_NONE;
                            let sh = st.compact_header_height();
                            let matched = if pressed != COMPACT_BTN_NONE
                                && st.hit_test_compact_header(x, y) == pressed
                            {
                                pressed
                            } else {
                                if pressed != COMPACT_BTN_NONE {
                                    st.compact_hover_btn = COMPACT_BTN_NONE;
                                }
                                COMPACT_BTN_NONE
                            };
                            (pressed != COMPACT_BTN_NONE, matched, sh)
                        };
                        if had_pressed {
                            // SAFETY: 与按下紧凑顶栏按钮时的 SetCapture 对称释放鼠标捕获。
                            unsafe {
                                let _ = ReleaseCapture();
                            }
                            match compact_btn_action {
                                COMPACT_BTN_ZOOM => {
                                    toggle_focus_zoom_rc(&rc);
                                }
                                COMPACT_BTN_LOCK => {
                                    let next = !rc.borrow().resolution_locked;
                                    set_resolution_locked_rc(&rc, next);
                                }
                                COMPACT_BTN_CLOSE => {
                                    let id = rc.borrow().session_id;
                                    close_session_window(id);
                                }
                                _ => {
                                    if slim_h > 0 {
                                        let mut client = WinRect::default();
                                        unsafe {
                                            let _ = GetClientRect(hwnd, &mut client);
                                        }
                                        let hdr = WinRect {
                                            left: 0,
                                            top: 0,
                                            right: client.right,
                                            bottom: slim_h,
                                        };
                                        unsafe {
                                            let _ = InvalidateRect(hwnd, &hdr, 0);
                                        }
                                    }
                                }
                            }
                            return Some(0);
                        }
                        let action = {
                            let st = rc.borrow();
                            if st.disconnected_overlay || st.host.is_none() {
                                let r1 = st.reconnect_btn_rect;
                                let r2 = st.close_btn_rect;
                                if x >= r1.left && x < r1.right && y >= r1.top && y < r1.bottom {
                                    1
                                } else if x >= r2.left
                                    && x < r2.right
                                    && y >= r2.top
                                    && y < r2.bottom
                                {
                                    2
                                } else {
                                    0
                                }
                            } else {
                                0
                            }
                        };
                        if action == 1 {
                            let st = rc.borrow();
                            let _ = st.shared.event_tx.send(crate::RdpEvent::ReconnectRequested);
                        } else if action == 2 {
                            let id = rc.borrow().session_id;
                            close_session_window(id);
                        }
                        Some(0)
                    }
                    WM_ERASEBKGND => Some(1),
                    WM_PAINT => {
                        paint_host_window(&rc, hwnd);
                        Some(0)
                    }
                    WM_CLOSE => {
                        let id = rc.borrow().session_id;
                        close_session_window(id);
                        Some(0)
                    }
                    WM_DESTROY => {
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            if let Some(mut host) = st.host.take() {
                                host.close();
                            }
                            if let Some(tunnel) = st.tunnel.take() {
                                tunnel.close();
                            }
                            st.shared.hwnd.store(0, Ordering::Release);
                            st.shared.ih_hwnd.store(0, Ordering::Release);
                            st.destroy_fonts();
                        }
                        Some(0)
                    }
                    _ => None,
                }
            }))
            .ok()
            .flatten();

        if let Some(res) = handled {
            res
        } else {
            // SAFETY: 未拦截消息交给系统默认窗口过程。
            unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
        }
    }

    unsafe extern "system" fn bar_wnd_proc(
        bar_hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        let handled =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<isize> {
                let rc = lookup_session_by_bar(bar_hwnd)?;
                match msg {
                    WM_ERASEBKGND => Some(1),
                    WM_PAINT => {
                        paint_connection_bar(&rc, bar_hwnd);
                        Some(0)
                    }
                    WM_LBUTTONDOWN => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let btn = rc.borrow().hit_test_bar(x, y);
                        if btn == BAR_BTN_NONE {
                            let mut pt = WinPoint::default();
                            unsafe {
                                let _ = GetCursorPos(&mut pt);
                            }
                            if let Ok(mut st) = rc.try_borrow_mut() {
                                st.bar_dragging = true;
                                st.bar_drag_offset_x = st.bar_x - pt.x;
                            }
                            // SAFETY: 拖拽悬浮条时捕获鼠标，配合 WM_CAPTURECHANGED 保证打断后可靠复位。
                            unsafe {
                                let _ = SetCapture(bar_hwnd);
                            }
                        }
                        Some(0)
                    }
                    WM_CAPTURECHANGED => {
                        if let Ok(mut st) = rc.try_borrow_mut() {
                            st.bar_dragging = false;
                            st.bar_hover_btn = BAR_BTN_NONE;
                            st.bar_leave_since = None;
                        }
                        unsafe {
                            let _ = InvalidateRect(bar_hwnd, null(), 0);
                        }
                        Some(0)
                    }
                    WM_MOUSEMOVE => {
                        let (x, y) = unpack_point_lparam(l_param);
                        let dragging = rc.borrow().bar_dragging;
                        if dragging {
                            let mut pt = WinPoint::default();
                            unsafe {
                                let _ = GetCursorPos(&mut pt);
                            }
                            if let Ok(mut st) = rc.try_borrow_mut() {
                                st.bar_x = st.bar_drag_offset_x + pt.x;
                                st.layout_bar();
                            }
                        } else {
                            let btn = rc.borrow().hit_test_bar(x, y);
                            if let Ok(mut st) = rc.try_borrow_mut()
                                && st.bar_hover_btn != btn
                            {
                                st.bar_hover_btn = btn;
                                unsafe {
                                    let _ = InvalidateRect(bar_hwnd, null(), 0);
                                }
                            }
                        }
                        Some(0)
                    }
                    WM_LBUTTONUP => {
                        let was_dragging = {
                            let mut st = rc.borrow_mut();
                            let d = st.bar_dragging;
                            st.bar_dragging = false;
                            d
                        };
                        if was_dragging {
                            unsafe {
                                let _ = ReleaseCapture();
                            }
                            return Some(0);
                        }
                        let (x, y) = unpack_point_lparam(l_param);
                        let btn = rc.borrow().hit_test_bar(x, y);
                        match btn {
                            BAR_BTN_PIN => {
                                if let Ok(mut st) = rc.try_borrow_mut() {
                                    st.bar_pinned = !st.bar_pinned;
                                    st.bar_leave_since = None;
                                    unsafe {
                                        let _ = InvalidateRect(bar_hwnd, null(), 0);
                                    }
                                }
                            }
                            BAR_BTN_LOCK => {
                                let next = !rc.borrow().resolution_locked;
                                set_resolution_locked_rc(&rc, next);
                            }
                            BAR_BTN_ZOOM => {
                                toggle_focus_zoom_rc(&rc);
                            }
                            BAR_BTN_MODE => {
                                let (compact, locked, scale, cur_zoom) = {
                                    let st = rc.borrow();
                                    (
                                        st.bar_compact,
                                        st.resolution_locked,
                                        st.scale_mode,
                                        st.zoom_percent,
                                    )
                                };
                                if compact {
                                    // 窄窗 4 键紧凑模式：等比锁 -> 铺满锁 -> 动态跟随 -> 100% 原始像素 -> 等比锁
                                    if !locked {
                                        set_zoom_rc(&rc, 100);
                                    } else {
                                        match scale {
                                            RdpScaleMode::FitAspect => {
                                                set_scale_mode_rc(&rc, RdpScaleMode::StretchFill);
                                            }
                                            RdpScaleMode::StretchFill => {
                                                set_resolution_locked_rc(&rc, false);
                                            }
                                            RdpScaleMode::FixedZoom => {
                                                set_scale_mode_rc(&rc, RdpScaleMode::FitAspect);
                                            }
                                        }
                                    }
                                } else if !locked {
                                    set_display_mode_rc(&rc, RdpDisplayMode::FitAspect);
                                } else {
                                    match scale {
                                        RdpScaleMode::FitAspect => {
                                            set_scale_mode_rc(&rc, RdpScaleMode::StretchFill);
                                        }
                                        RdpScaleMode::StretchFill => {
                                            set_zoom_rc(&rc, 100);
                                        }
                                        RdpScaleMode::FixedZoom => {
                                            let next_zoom = match cur_zoom {
                                                100 => 125,
                                                125 => 150,
                                                150 => 75,
                                                75 => 50,
                                                50 => 200,
                                                _ => 0,
                                            };
                                            if next_zoom == 0 {
                                                set_scale_mode_rc(&rc, RdpScaleMode::FitAspect);
                                            } else {
                                                set_zoom_rc(&rc, next_zoom);
                                            }
                                        }
                                    }
                                }
                            }
                            BAR_BTN_DPI => {
                                let cur = rc.borrow().requested_dpi_scale;
                                let next = next_dpi_cycle_step(cur);
                                set_desktop_scale_rc(&rc, next);
                            }
                            BAR_BTN_FULLSCREEN => {
                                let next = !rc.borrow().fullscreen;
                                toggle_fullscreen_rc(&rc, next);
                            }
                            BAR_BTN_MINIMIZE => {
                                let hwnd = rc.borrow().hwnd;
                                if hwnd != 0 {
                                    unsafe {
                                        let _ = ShowWindow(hwnd, SW_MINIMIZE);
                                    }
                                }
                            }
                            BAR_BTN_DISCONNECT => {
                                let id = rc.borrow().session_id;
                                close_session_window(id);
                            }
                            _ => {}
                        }
                        Some(0)
                    }
                    WM_LBUTTONDBLCLK => {
                        let (x, y) = unpack_point_lparam(l_param);
                        if rc.borrow().hit_test_bar(x, y) == BAR_BTN_NONE {
                            let next = !rc.borrow().fullscreen;
                            toggle_fullscreen_rc(&rc, next);
                        }
                        Some(0)
                    }
                    _ => None,
                }
            }))
            .ok()
            .flatten();

        if let Some(res) = handled {
            res
        } else {
            unsafe { DefWindowProcW(bar_hwnd, msg, w_param, l_param) }
        }
    }

    fn track_connection_bar(rc: &Rc<RefCell<SessionWindowState>>) {
        let Ok(mut st) = rc.try_borrow_mut() else {
            return;
        };
        if !st.fullscreen || st.host.is_none() || st.bar_dragging {
            return;
        }
        let hwnd = st.hwnd;
        if hwnd == 0 || unsafe { IsIconic(hwnd) } != 0 {
            return;
        }
        if unsafe { GetForegroundWindow() } != hwnd {
            if st.bar_visible && !st.bar_pinned {
                st.set_bar_visible(false);
            }
            return;
        }
        let mut pt = WinPoint::default();
        unsafe {
            let _ = GetCursorPos(&mut pt);
            let _ = ScreenToClient(hwnd, &mut pt);
        }
        let mut client = WinRect::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut client);
        }
        if pt.x >= 0 && pt.x < client.right && pt.y >= 0 && pt.y <= st.px(5) {
            st.set_bar_visible(true);
            return;
        }
        if !st.bar_visible || st.bar_pinned {
            return;
        }
        let mut bar_r = WinRect::default();
        unsafe {
            let _ = GetWindowRect(st.bar_hwnd, &mut bar_r);
        }
        let mut bar_tl = WinPoint {
            x: bar_r.left,
            y: bar_r.top,
        };
        unsafe {
            let _ = ScreenToClient(hwnd, &mut bar_tl);
        }
        let bw = bar_r.right - bar_r.left;
        let bh = bar_r.bottom - bar_r.top;
        let over = pt.x >= bar_tl.x
            && pt.x < bar_tl.x + bw
            && pt.y >= 0
            && pt.y < (bar_tl.y + bh + st.px(8));
        if over {
            st.bar_leave_since = None;
            return;
        }
        let now = Instant::now();
        match st.bar_leave_since {
            None => st.bar_leave_since = Some(now),
            Some(since) if now.duration_since(since) >= Duration::from_millis(900) => {
                st.set_bar_visible(false);
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------------
    // STA 消息泵：Ctrl+Alt+Home 工具栏、Ctrl+Alt+Pause 急停、原生群控主->从转发
    // ------------------------------------------------------------------------

    fn stop_broadcast_if_master(session_id: Uuid, reason: &str) {
        let Some(broadcast) = with_sta(|sta| Arc::clone(&sta.broadcast)) else {
            return;
        };
        let bstate = broadcast.state();
        if !bstate.active || bstate.master_session_id != Some(session_id) {
            return;
        }
        let affected = broadcast.trigger_emergency_stop_sync(reason);
        for id in affected {
            if let Some(rc) = lookup_session_by_id(id) {
                let (host_hwnd, dims) = {
                    let st = rc.borrow();
                    st.apply_window_title("");
                    (st.hwnd, *st.shared.desktop_dims.read())
                };
                if id != session_id
                    && host_hwnd != 0
                    && let Some(ih) = find_mstscax_input_hwnd(host_hwnd)
                {
                    let _ = dispatch_input_to_hwnd(ih, &RdpInputEvent::ReleaseAllModifiers, dims);
                }
            }
        }
    }

    fn key_down(vk: i32) -> bool {
        // SAFETY: 读取当前线程同步键盘状态。
        (unsafe { GetKeyState(vk) } as u16 & 0x8000) != 0
    }

    fn translate_win32_msg_to_rdp_input(msg: &WinMsg) -> Option<RdpInputEvent> {
        match msg.message {
            WM_MOUSEMOVE => {
                let (x, y) = unpack_point_lparam(msg.l_param);
                Some(RdpInputEvent::MouseMove {
                    x: x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_LBUTTONDOWN | WM_LBUTTONDBLCLK | WM_LBUTTONUP => {
                let (x, y) = unpack_point_lparam(msg.l_param);
                Some(RdpInputEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: matches!(msg.message, WM_LBUTTONDOWN | WM_LBUTTONDBLCLK),
                    x: x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_RBUTTONDOWN | WM_RBUTTONDBLCLK | WM_RBUTTONUP => {
                let (x, y) = unpack_point_lparam(msg.l_param);
                Some(RdpInputEvent::MouseButton {
                    button: MouseButton::Right,
                    pressed: matches!(msg.message, WM_RBUTTONDOWN | WM_RBUTTONDBLCLK),
                    x: x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_MBUTTONDOWN | WM_MBUTTONDBLCLK | WM_MBUTTONUP => {
                let (x, y) = unpack_point_lparam(msg.l_param);
                Some(RdpInputEvent::MouseButton {
                    button: MouseButton::Middle,
                    pressed: matches!(msg.message, WM_MBUTTONDOWN | WM_MBUTTONDBLCLK),
                    x: x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_XBUTTONDOWN | WM_XBUTTONDBLCLK | WM_XBUTTONUP => {
                let (x, y) = unpack_point_lparam(msg.l_param);
                let xbtn = (msg.w_param >> 16) & 0xFFFF;
                let button = if xbtn == 2 {
                    MouseButton::X2
                } else {
                    MouseButton::X1
                };
                Some(RdpInputEvent::MouseButton {
                    button,
                    pressed: matches!(msg.message, WM_XBUTTONDOWN | WM_XBUTTONDBLCLK),
                    x: x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
                let (sx, sy) = unpack_point_lparam(msg.l_param);
                let mut pt = WinPoint { x: sx, y: sy };
                // SAFETY: 将滚轮屏幕坐标转换为客户区坐标，便于异构分辨率比例映射。
                unsafe {
                    let _ = ScreenToClient(msg.hwnd, &mut pt);
                }
                let delta = ((msg.w_param >> 16) & 0xFFFF) as u16 as i16;
                Some(RdpInputEvent::MouseWheel {
                    horizontal: msg.message == WM_MOUSEHWHEEL,
                    delta,
                    x: pt.x.clamp(0, i32::from(u16::MAX)) as u16,
                    y: pt.y.clamp(0, i32::from(u16::MAX)) as u16,
                })
            }
            WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
                let (code, extended) = unpack_key_lparam(msg.l_param);
                let pressed = matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN);
                Some(RdpInputEvent::KeyScancode {
                    scancode: code,
                    extended,
                    pressed,
                })
            }
            _ => None,
        }
    }

    fn maybe_forward_master_input(msg: &WinMsg) -> bool {
        let broadcast = match with_sta(|sta| Arc::clone(&sta.broadcast)) {
            Some(b) => b,
            None => return false,
        };
        let bstate = broadcast.state();
        if !bstate.active {
            return false;
        }

        // 1. 最高优先级拦截 Ctrl+Alt+Pause 全局紧急熔断
        if matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN)
            && is_vk_emergency_stop(msg.w_param as u32, key_down(VK_CONTROL), key_down(VK_MENU))
        {
            let affected =
                broadcast.trigger_emergency_stop_sync("原生窗口检测到 Ctrl+Alt+Pause 全局紧急熔断");
            for id in affected {
                if let Some(rc) = lookup_session_by_id(id) {
                    let host_hwnd = rc.borrow().hwnd;
                    let dims = *rc.borrow().shared.desktop_dims.read();
                    rc.borrow().apply_window_title("");
                    if let Some(ih) = find_mstscax_input_hwnd(host_hwnd) {
                        let _ =
                            dispatch_input_to_hwnd(ih, &RdpInputEvent::ReleaseAllModifiers, dims);
                    }
                }
            }
            return true;
        }

        // 2. 判定消息是否投向主控会话的 IHWindowClass
        let Some(master_id) = bstate.master_session_id else {
            return false;
        };
        let Some(master_rc) = lookup_session_by_id(master_id) else {
            return false;
        };
        let mut master_ih = master_rc.borrow().shared.ih_hwnd.load(Ordering::Acquire);
        if master_ih == 0 || unsafe { IsWindow(master_ih) } == 0 {
            let host_hwnd = master_rc.borrow().hwnd;
            if let Some(found) = find_mstscax_input_hwnd(host_hwnd) {
                master_rc
                    .borrow()
                    .shared
                    .ih_hwnd
                    .store(found, Ordering::Release);
                master_ih = found;
            }
        }
        if master_ih == 0 || msg.hwnd != master_ih {
            return false;
        }

        // 3. 将主控原生键鼠消息映射并转发至所有未静默受控原生窗口（主控自身照常放行）
        let Some(event) = translate_win32_msg_to_rdp_input(msg) else {
            return false;
        };
        let master_dims = get_hwnd_client_dimensions(master_ih);
        let planned = broadcast.plan_slave_events_sync(master_dims, &event);
        for (slave_id, mapped_ev) in planned {
            if let Some(slave_rc) = lookup_session_by_id(slave_id) {
                let mut slave_ih = slave_rc.borrow().shared.ih_hwnd.load(Ordering::Acquire);
                let host_hwnd = slave_rc.borrow().hwnd;
                if (slave_ih == 0 || unsafe { IsWindow(slave_ih) } == 0)
                    && let Some(found) = find_mstscax_input_hwnd(host_hwnd)
                {
                    slave_rc
                        .borrow()
                        .shared
                        .ih_hwnd
                        .store(found, Ordering::Release);
                    slave_ih = found;
                }
                if slave_ih != 0 {
                    let fallback = *slave_rc.borrow().shared.desktop_dims.read();
                    let _ = dispatch_input_to_hwnd(slave_ih, &mapped_ev, fallback);
                }
            }
        }
        false
    }

    fn find_owner_session_for_msg_hwnd(hwnd: isize) -> Option<Rc<RefCell<SessionWindowState>>> {
        if let Some(rc) = lookup_session_by_hwnd(hwnd) {
            return Some(rc);
        }
        if let Some(rc) = lookup_session_by_bar(hwnd) {
            return Some(rc);
        }
        // 通过顶层祖先窗口定位 ActiveX 内部子窗口所属宿主会话，再兜底匹配前台窗口
        if hwnd != 0 {
            let root = unsafe { GetAncestor(hwnd, GA_ROOT) };
            if root != 0
                && let Some(rc) = lookup_session_by_hwnd(root)
            {
                return Some(rc);
            }
        }
        let fg = unsafe { GetForegroundWindow() };
        lookup_session_by_hwnd(fg)
    }

    // ------------------------------------------------------------------------
    // STA 运行时句柄（线程安全发送命令）
    // ------------------------------------------------------------------------

    pub struct UiThreadHandle {
        ctrl_hwnd: Arc<AtomicIsize>,
        cmd_queue: Arc<Mutex<VecDeque<UiCommand>>>,
        join: Mutex<Option<JoinHandle<()>>>,
    }

    impl UiThreadHandle {
        pub fn start(
            broadcast: Arc<BroadcastController>,
            initial_reservation: (i32, i32),
        ) -> Result<Self, RdpError> {
            let cmd_queue = Arc::new(Mutex::new(VecDeque::new()));
            let ctrl_hwnd = Arc::new(AtomicIsize::new(0));
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<isize, String>>();

            let q_bg = Arc::clone(&cmd_queue);
            let ctrl_bg = Arc::clone(&ctrl_hwnd);

            let join = std::thread::Builder::new()
                .name("owncore-rdp-sta-ui".to_owned())
                .spawn(move || {
                    run_sta_thread(
                        broadcast,
                        q_bg,
                        ctrl_bg,
                        initial_reservation,
                        ready_tx,
                    );
                })
                .map_err(|e| RdpError::Window(format!("启动原生 RDP STA 线程失败: {e}")))?;

            let hwnd = ready_rx
                .recv()
                .map_err(|_| {
                    RdpError::Window("原生 RDP STA 线程在初始化完成前意外退出".to_owned())
                })?
                .map_err(RdpError::Window)?;

            ctrl_hwnd.store(hwnd, Ordering::Release);

            Ok(Self {
                ctrl_hwnd,
                cmd_queue,
                join: Mutex::new(Some(join)),
            })
        }

        pub fn post(&self, cmd: UiCommand) -> Result<(), RdpError> {
            let ctrl = self.ctrl_hwnd.load(Ordering::Acquire);
            if ctrl == 0 {
                return Err(RdpError::Window(
                    "原生 RDP STA 线程尚未就绪或已关闭".to_owned(),
                ));
            }
            self.cmd_queue.lock().push_back(cmd);
            // SAFETY: 异步唤醒 STA 线程命令循环。
            let ok = unsafe { PostMessageW(ctrl, WM_APP_CMD, 0, 0) };
            if ok == 0 {
                return Err(RdpError::Window(
                    "向原生 RDP STA 线程投递指令失败".to_owned(),
                ));
            }
            Ok(())
        }

        pub fn shutdown(&self) {
            let _ = self.post(UiCommand::Shutdown);
            if let Some(handle) = self.join.lock().take() {
                let _ = handle.join();
            }
            self.ctrl_hwnd.store(0, Ordering::Release);
        }
    }

    impl Drop for UiThreadHandle {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn run_sta_thread(
        broadcast: Arc<BroadcastController>,
        cmd_queue: Arc<Mutex<VecDeque<UiCommand>>>,
        ctrl_hwnd_atomic: Arc<AtomicIsize>,
        initial_reservation: (i32, i32),
        ready_tx: std::sync::mpsc::Sender<Result<isize, String>>,
    ) {
        // SAFETY: 专用 UI 线程初始化 STA OLE 公寓与 PerMonitorV2 DPI 感知。
        let hr = unsafe { OleInitialize(null_mut()) };
        if hr < 0 {
            let _ = ready_tx.send(Err(format!(
                "OleInitialize 失败（HRESULT 0x{:08X}）",
                hr as u32
            )));
            return;
        }
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }

        struct OleDropGuard;
        impl Drop for OleDropGuard {
            fn drop(&mut self) {
                unsafe { OleUninitialize() };
            }
        }
        let _ole_guard = OleDropGuard;

        let hinst = unsafe { GetModuleHandleW(null()) };
        let (big_icon, small_icon) = load_app_icons(hinst);
        let arrow = unsafe { LoadCursorW(0, IDC_ARROW as *const u16) };

        for (name, style, proc_fn) in [
            (
                "OwnCore.RdpCtrl",
                0u32,
                ctrl_wnd_proc as unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
            ),
            (
                "OwnCore.RdpHost",
                CS_DBLCLKS,
                host_wnd_proc as unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
            ),
            (
                "OwnCore.RdpConnBar",
                CS_DBLCLKS,
                bar_wnd_proc as unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
            ),
        ] {
            let wide = to_wide_null(name);
            let wc = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style,
                lpfn_wnd_proc: proc_fn,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinst,
                h_icon: big_icon,
                h_cursor: arrow,
                hbr_background: 0,
                lpsz_menu_name: null(),
                lpsz_class_name: wide.as_ptr(),
                h_icon_sm: small_icon,
            };
            unsafe {
                let _ = RegisterClassExW(&wc);
            }
        }

        let ctrl_cls = to_wide_null("OwnCore.RdpCtrl");
        let ctrl_title = to_wide_null("OwnCore RDP Controller");
        let ctrl_hwnd = unsafe {
            CreateWindowExW(
                0,
                ctrl_cls.as_ptr(),
                ctrl_title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                hinst,
                null_mut(),
            )
        };
        if ctrl_hwnd == 0 {
            let _ = ready_tx.send(Err("创建 STA 控制器消息窗口失败".to_owned()));
            return;
        }

        ctrl_hwnd_atomic.store(ctrl_hwnd, Ordering::Release);
        STA_STATE.with(|cell| {
            *cell.borrow_mut() = Some(StaState {
                ctrl_hwnd,
                broadcast,
                cmd_queue,
                rdp_events: RefCell::new(VecDeque::new()),
                sessions: HashMap::new(),
                hwnd_to_session: HashMap::new(),
                bar_to_session: HashMap::new(),
                work_area_reservation: (initial_reservation.0.max(0), initial_reservation.1.max(0)),
            });
        });

        let _ = ready_tx.send(Ok(ctrl_hwnd));

        // 专用 STA 消息泵
        let mut msg = WinMsg::default();
        loop {
            // SAFETY: 标准 Win32 消息拉取循环。
            let ret = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
            if ret <= 0 {
                break;
            }

            // 1. Ctrl+Alt+Home 唤出或隐藏当前活跃会话的悬浮 ConnectionBar
            if matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN)
                && msg.w_param == VK_HOME
                && key_down(VK_CONTROL)
                && key_down(VK_MENU)
                && let Some(rc) = find_owner_session_for_msg_hwnd(msg.hwnd)
            {
                let toggled = if let Ok(mut st) = rc.try_borrow_mut() {
                    let next = !st.bar_visible;
                    st.set_bar_visible(next);
                    true
                } else {
                    false
                };
                if toggled {
                    sync_system_menu_state(&rc);
                    continue;
                }
            }

            // 1b. Ctrl+Alt+Z 一键临时放大聚焦 / 还原原方格（与 Ctrl+Alt+Home 同级）
            if matches!(msg.message, WM_KEYDOWN | WM_SYSKEYDOWN)
                && msg.w_param == VK_Z
                && key_down(VK_CONTROL)
                && key_down(VK_MENU)
                && let Some(rc) = find_owner_session_for_msg_hwnd(msg.hwnd)
            {
                toggle_focus_zoom_rc(&rc);
                continue;
            }

            // 2. Ctrl+Alt+Pause 熔断 + 群控主控窗口原生输入实时广播
            if maybe_forward_master_input(&msg) {
                continue;
            }

            // 3. 非工具栏消息交由 ActiveX TranslateAccelerator 处理快捷键
            let is_bar_msg = lookup_session_by_bar(msg.hwnd).is_some();
            if !is_bar_msg
                && let Some(rc) = find_owner_session_for_msg_hwnd(msg.hwnd)
                && let Ok(st) = rc.try_borrow()
                && let Some(ref host) = st.host
                && host.translate_accelerator(&msg)
            {
                continue;
            }

            unsafe {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        }

        // 退出清理
        let remaining_ids: Vec<Uuid> =
            with_sta(|sta| sta.sessions.keys().copied().collect()).unwrap_or_default();
        for id in remaining_ids {
            close_session_window(id);
        }
        unsafe {
            let _ = DestroyWindow(ctrl_hwnd);
        }
        ctrl_hwnd_atomic.store(0, Ordering::Release);
        STA_STATE.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::input::pack_point_lparam;

        #[test]
        fn restore_scale_mode_from_pre_zoom_preserves_stretch_fill_and_fixed_zoom_on_arrange() {
            // 场景 1：原为 StretchFill + 紧凑微窗，进入焦点放大临时切 FitAspect 后直接多窗重排
            let mut focus_zoomed = true;
            let mut pre_zoom = Some(PreZoomRestore {
                window_rect: WinRect {
                    left: 10,
                    top: 60,
                    right: 390,
                    bottom: 440,
                },
                compact_chrome: true,
                scale_mode: RdpScaleMode::StretchFill,
            });
            let mut scale_mode = RdpScaleMode::FitAspect;
            let mut display_mode = RdpDisplayMode::FitAspect;

            let prev = restore_scale_mode_from_pre_zoom(
                &mut focus_zoomed,
                &mut pre_zoom,
                true,
                &mut scale_mode,
                &mut display_mode,
            );
            assert!(!focus_zoomed);
            assert!(pre_zoom.is_none());
            assert!(prev.is_some());
            assert_eq!(scale_mode, RdpScaleMode::StretchFill);
            assert_eq!(display_mode, RdpDisplayMode::FitAspect);

            // 场景 2：原为 FixedZoom（如 150%），放大态直接重排后须完整恢复 FixedZoom 与 display_mode
            let mut focus_zoomed_2 = true;
            let mut pre_zoom_2 = Some(PreZoomRestore {
                window_rect: WinRect {
                    left: 400,
                    top: 60,
                    right: 780,
                    bottom: 440,
                },
                compact_chrome: false,
                scale_mode: RdpScaleMode::FixedZoom,
            });
            let mut scale_mode_2 = RdpScaleMode::FitAspect;
            let mut display_mode_2 = RdpDisplayMode::FitAspect;

            let prev_2 = restore_scale_mode_from_pre_zoom(
                &mut focus_zoomed_2,
                &mut pre_zoom_2,
                true,
                &mut scale_mode_2,
                &mut display_mode_2,
            );
            assert!(!focus_zoomed_2);
            assert!(pre_zoom_2.is_none());
            assert_eq!(prev_2.map(|p| p.compact_chrome), Some(false));
            assert_eq!(scale_mode_2, RdpScaleMode::FixedZoom);
            assert_eq!(display_mode_2, RdpDisplayMode::FixedZoom);
        }

        #[test]
        fn translate_win32_double_clicks_to_mouse_button_down_events() {
            let lp = pack_point_lparam(320, 240);
            let cases = [
                (WM_LBUTTONDBLCLK, 0usize, MouseButton::Left),
                (WM_RBUTTONDBLCLK, 0usize, MouseButton::Right),
                (WM_MBUTTONDBLCLK, 0usize, MouseButton::Middle),
                (WM_XBUTTONDBLCLK, 1usize << 16, MouseButton::X1),
                (WM_XBUTTONDBLCLK, 2usize << 16, MouseButton::X2),
            ];
            for (msg_id, wp, expected_btn) in cases {
                let msg = WinMsg {
                    hwnd: 0,
                    message: msg_id,
                    w_param: wp,
                    l_param: lp,
                    time: 0,
                    pt: WinPoint::default(),
                };
                assert_eq!(
                    translate_win32_msg_to_rdp_input(&msg),
                    Some(RdpInputEvent::MouseButton {
                        button: expected_btn,
                        pressed: true,
                        x: 320,
                        y: 240,
                    })
                );
            }
        }
    }
}

#[cfg(windows)]
pub use win32_host::enumerate_monitors;

#[cfg(not(windows))]
/// 非 Windows 平台占位显示器列举。
#[must_use]
pub fn enumerate_monitors() -> Vec<DisplayMonitorInfo> {
    Vec::new()
}

// ============================================================================
// MstscaxBackend（实现 RdpBackend Trait）与 NativeSessionManager
// ============================================================================

/// 单会话 Windows 原生 `mstscax.dll` 后端（实现 [`RdpBackend`] Trait，线程安全）。
pub struct MstscaxBackend {
    dialer: ProxyDialer,
    #[cfg(windows)]
    ui: Arc<win32_host::UiThreadHandle>,
    shared: RwLock<Arc<MstscaxSessionShared>>,
}

impl std::fmt::Debug for MstscaxBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MstscaxBackend")
            .field("backend_name", &"mstscax")
            .field("state", &self.state())
            .field("hwnd", &self.native_hwnd())
            .finish()
    }
}

impl MstscaxBackend {
    #[cfg(windows)]
    fn with_ui(
        dialer: ProxyDialer,
        ui: Arc<win32_host::UiThreadHandle>,
        config: &RdpSessionConfig,
    ) -> Self {
        Self {
            dialer,
            ui,
            shared: RwLock::new(MstscaxSessionShared::new(config)),
        }
    }

    #[cfg(not(windows))]
    fn with_config(dialer: ProxyDialer, config: &RdpSessionConfig) -> Self {
        Self {
            dialer,
            shared: RwLock::new(MstscaxSessionShared::new(config)),
        }
    }

    fn current_shared(&self) -> Arc<MstscaxSessionShared> {
        Arc::clone(&self.shared.read())
    }

    /// 获取只读原生窗口会话快照。
    #[must_use]
    pub fn snapshot(&self) -> NativeSessionSnapshot {
        self.current_shared().snapshot()
    }
}

#[async_trait]
impl RdpBackend for MstscaxBackend {
    fn backend_name(&self) -> &'static str {
        "mstscax"
    }

    async fn connect(&self, request: RdpConnectRequest) -> Result<(), RdpError> {
        #[cfg(not(windows))]
        {
            let _ = (&self.dialer, request);
            Err(RdpError::UnsupportedPlatform)
        }

        #[cfg(windows)]
        {
            let endpoint = crate::tunnel::resolve_endpoint(
                &self.dialer,
                request.config.proxy.as_ref(),
                &request.config.host,
                request.config.port,
            )
            .await?;

            let connect_host = endpoint.connect_host().to_owned();
            let connect_port = endpoint.connect_port();
            let tunnel = endpoint.into_tunnel();

            let shared = self.current_shared();
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            self.ui.post(win32_host::UiCommand::OpenAndConnect {
                config: Box::new(request.config),
                connect_host,
                connect_port,
                password: request.password,
                dark_titlebar: request.dark_titlebar,
                tunnel,
                shared: Arc::clone(&shared),
                reply: reply_tx,
            })?;

            let _hwnd = reply_rx.await.map_err(|_| {
                RdpError::Window("等待原生 RDP 宿主窗口创建结果时通道中断".to_owned())
            })??;
            Ok(())
        }
    }

    async fn disconnect(&self) -> Result<(), RdpError> {
        #[cfg(not(windows))]
        {
            Ok(())
        }

        #[cfg(windows)]
        {
            let shared = self.current_shared();
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            let _ = self.ui.post(win32_host::UiCommand::CloseSession {
                session_id: shared.session_id,
                reply: Some(reply_tx),
            });
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), reply_rx).await;
            if shared.state.read().is_active() {
                shared.set_state(RdpSessionState::Disconnected);
            }
            Ok(())
        }
    }

    async fn send_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        let shared = self.current_shared();
        let host_hwnd = shared.hwnd.load(Ordering::Acquire);
        if host_hwnd == 0 {
            return Err(RdpError::NotConnected);
        }
        let ih_hwnd =
            crate::broadcast::find_mstscax_input_hwnd(host_hwnd).ok_or(RdpError::NotConnected)?;
        shared.ih_hwnd.store(ih_hwnd, Ordering::Release);
        crate::broadcast::dispatch_input_to_hwnd(
            ih_hwnd,
            &event,
            RdpBackend::desktop_dimensions(self),
        )
    }

    async fn resize(
        &self,
        width: u16,
        height: u16,
        scale_factor: Option<u16>,
    ) -> Result<(), RdpError> {
        #[cfg(not(windows))]
        {
            let _ = (width, height, scale_factor);
            Err(RdpError::UnsupportedPlatform)
        }

        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::ResizeDisplay {
                session_id: shared.session_id,
                width,
                height,
                scale_factor,
            })
        }
    }

    fn focus(&self) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::FocusSession {
                session_id: shared.session_id,
            })
        }
        #[cfg(not(windows))]
        {
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_fullscreen(&self, fullscreen: bool) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetFullscreen {
                session_id: shared.session_id,
                fullscreen,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = fullscreen;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_smart_sizing(&self, enabled: bool) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetSmartSizing {
                session_id: shared.session_id,
                enabled,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = enabled;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_zoom(&self, zoom_percent: u16) -> Result<(), RdpError> {
        if !is_valid_zoom_level(zoom_percent) {
            return Err(RdpError::InvalidConfig(format!(
                "不支持的画布显示倍率: {zoom_percent}%"
            )));
        }
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetZoom {
                session_id: shared.session_id,
                zoom_percent,
            })
        }
        #[cfg(not(windows))]
        {
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_display_mode(&self, mode: RdpDisplayMode) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetDisplayMode {
                session_id: shared.session_id,
                mode,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = mode;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_desktop_scale(&self, scale_factor: u16) -> Result<(), RdpError> {
        let clamped = RdpOptions::clamp_dpi_scale(scale_factor);
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetDesktopScale {
                session_id: shared.session_id,
                scale_factor: clamped,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = clamped;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn fit_to_window(&self) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::FitToWindow {
                session_id: shared.session_id,
            })
        }
        #[cfg(not(windows))]
        {
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_resolution_locked(&self, locked: bool) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetResolutionLocked {
                session_id: shared.session_id,
                locked,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = locked;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_scale_mode(&self, mode: RdpScaleMode) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetScaleMode {
                session_id: shared.session_id,
                mode,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = mode;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn set_compact_chrome(&self, compact: bool) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::SetCompactChrome {
                session_id: shared.session_id,
                compact,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = compact;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn toggle_focus_zoom(&self) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui.post(win32_host::UiCommand::ToggleFocusZoom {
                session_id: shared.session_id,
            })
        }
        #[cfg(not(windows))]
        {
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn apply_remote_resolution_preset(&self, width: u16, height: u16) -> Result<(), RdpError> {
        #[cfg(windows)]
        {
            let shared = self.current_shared();
            if shared.hwnd.load(Ordering::Acquire) == 0 {
                return Err(RdpError::NotConnected);
            }
            self.ui
                .post(win32_host::UiCommand::ApplyRemoteResolutionPreset {
                    session_id: shared.session_id,
                    width,
                    height,
                })
        }
        #[cfg(not(windows))]
        {
            let _ = (width, height);
            Err(RdpError::UnsupportedPlatform)
        }
    }

    fn state(&self) -> RdpSessionState {
        self.current_shared().state.read().clone()
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        let shared = self.current_shared();
        let host_hwnd = shared.hwnd.load(Ordering::Acquire);
        if host_hwnd != 0
            && let Some(ih) = crate::broadcast::find_mstscax_input_hwnd(host_hwnd)
            && let Some(dims) = crate::broadcast::get_hwnd_client_dimensions(ih)
        {
            return dims;
        }
        *shared.desktop_dims.read()
    }

    fn native_hwnd(&self) -> Option<isize> {
        let h = self.current_shared().hwnd.load(Ordering::Acquire);
        (h != 0).then_some(h)
    }

    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent> {
        self.current_shared().event_tx.subscribe()
    }
}

struct BackendBroadcastAdapter(Arc<dyn RdpBackend>);

#[async_trait]
impl BroadcastTarget for BackendBroadcastAdapter {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        self.0.send_input(event).await
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        self.0.desktop_dimensions()
    }
}

struct ManagedSessionEntry {
    backend: Arc<dyn RdpBackend>,
    native: Option<Arc<MstscaxBackend>>,
}

/// 线程安全的原生 RDP 多会话生命周期管理器（统一驱动 [`RdpBackend`]、STA 宿主窗口与 [`BroadcastController`]）。
pub struct NativeSessionManager {
    dialer: ProxyDialer,
    broadcast: Arc<BroadcastController>,
    sessions: RwLock<HashMap<Uuid, ManagedSessionEntry>>,
    order: RwLock<Vec<Uuid>>,
    work_area_reservation: RwLock<(i32, i32)>,
    #[cfg(windows)]
    ui: Mutex<Option<Arc<win32_host::UiThreadHandle>>>,
}

impl Default for NativeSessionManager {
    fn default() -> Self {
        Self::new(ProxyDialer::new())
    }
}

impl std::fmt::Debug for NativeSessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeSessionManager")
            .field("session_count", &self.session_count())
            .finish()
    }
}

impl NativeSessionManager {
    /// 创建原生 RDP 多会话管理器（绑定统一异步代理拨号器）。
    #[must_use]
    pub fn new(dialer: ProxyDialer) -> Self {
        Self {
            dialer,
            broadcast: Arc::new(BroadcastController::new()),
            sessions: RwLock::new(HashMap::new()),
            order: RwLock::new(Vec::new()),
            work_area_reservation: RwLock::new((0, 0)),
            #[cfg(windows)]
            ui: Mutex::new(None),
        }
    }

    /// 返回当前绑定的代理拨号器引用。
    #[must_use]
    pub fn dialer(&self) -> &ProxyDialer {
        &self.dialer
    }

    /// 获取内置群控广播控制器句柄。
    #[must_use]
    pub fn broadcast(&self) -> Arc<BroadcastController> {
        Arc::clone(&self.broadcast)
    }

    #[cfg(windows)]
    fn ensure_ui(&self) -> Result<Arc<win32_host::UiThreadHandle>, RdpError> {
        let mut guard = self.ui.lock();
        if let Some(ref handle) = *guard {
            return Ok(Arc::clone(handle));
        }
        let initial_reservation = *self.work_area_reservation.read();
        let handle = Arc::new(win32_host::UiThreadHandle::start(
            Arc::clone(&self.broadcast),
            initial_reservation,
        )?);
        *guard = Some(Arc::clone(&handle));
        Ok(handle)
    }

    /// 手动注册自定义或 Mock 的 [`RdpBackend`] 实例并接入群控控制器。
    pub fn register_session(&self, session_id: Uuid, backend: Arc<dyn RdpBackend>) {
        let adapter: Arc<dyn BroadcastTarget> =
            Arc::new(BackendBroadcastAdapter(Arc::clone(&backend)));
        self.sessions.write().insert(
            session_id,
            ManagedSessionEntry {
                backend,
                native: None,
            },
        );
        let mut ord = self.order.write();
        if !ord.contains(&session_id) {
            ord.push(session_id);
        }
        self.broadcast.register_session(session_id, adapter, None);
    }

    /// 建立一个 Windows 原生 `mstscax.dll` 会话（直连或自动创建一次性回环代理隧道）并注册到管理器与群控控制器。
    pub async fn connect_session(&self, request: RdpConnectRequest) -> Result<Uuid, RdpError> {
        let session_id = request.config.session_id;
        #[cfg(windows)]
        let native = {
            let ui = self.ensure_ui()?;
            Arc::new(MstscaxBackend::with_ui(
                self.dialer.clone(),
                ui,
                &request.config,
            ))
        };
        #[cfg(not(windows))]
        let native = Arc::new(MstscaxBackend::with_config(
            self.dialer.clone(),
            &request.config,
        ));

        native.connect(request).await?;

        let backend: Arc<dyn RdpBackend> = Arc::clone(&native) as Arc<dyn RdpBackend>;
        let adapter: Arc<dyn BroadcastTarget> =
            Arc::new(BackendBroadcastAdapter(Arc::clone(&backend)));
        self.sessions.write().insert(
            session_id,
            ManagedSessionEntry {
                backend,
                native: Some(native),
            },
        );
        let mut ord = self.order.write();
        if !ord.contains(&session_id) {
            ord.push(session_id);
        }
        self.broadcast.register_session(session_id, adapter, None);
        Ok(session_id)
    }

    /// 按会话 ID 获取后端句柄。
    #[must_use]
    pub fn get_session(&self, session_id: Uuid) -> Option<Arc<dyn RdpBackend>> {
        self.sessions
            .read()
            .get(&session_id)
            .map(|e| Arc::clone(&e.backend))
    }

    /// 列出全部已注册会话 ID（按打开先后顺序）。
    #[must_use]
    pub fn session_ids(&self) -> Vec<Uuid> {
        self.order.read().clone()
    }

    /// 返回当前已注册会话数量。
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.read().len()
    }

    /// 导出全部活跃原生会话的只读快照列表（按打开顺序）。
    #[must_use]
    pub fn session_snapshots(&self) -> Vec<NativeSessionSnapshot> {
        let order = self.order.read().clone();
        let guard = self.sessions.read();
        let mut out = Vec::with_capacity(order.len());
        for id in order {
            if let Some(entry) = guard.get(&id)
                && let Some(ref native) = entry.native
            {
                out.push(native.snapshot());
            }
        }
        out
    }

    /// 断开并移除单个会话，同时从群控控制器注销。
    pub async fn disconnect_session(&self, session_id: Uuid) -> Result<(), RdpError> {
        self.broadcast.unregister_session(session_id);
        self.order.write().retain(|id| *id != session_id);
        let removed = self.sessions.write().remove(&session_id);
        if let Some(entry) = removed {
            entry.backend.disconnect().await?;
            Ok(())
        } else {
            Err(RdpError::SessionNotFound(session_id))
        }
    }

    /// 断开并清理全部活跃会话，同时中止群控广播。
    pub async fn disconnect_all(&self) {
        self.broadcast.stop();
        self.order.write().clear();
        let all: Vec<(Uuid, ManagedSessionEntry)> = self.sessions.write().drain().collect();
        for (id, entry) in all {
            self.broadcast.unregister_session(id);
            let _ = entry.backend.disconnect().await;
        }
    }

    /// 聚焦并置前指定会话的原生 RDP 顶层窗口。
    pub fn focus_session(&self, session_id: Uuid) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.focus()
    }

    /// 设置指定会话的全屏状态。
    pub fn set_fullscreen(&self, session_id: Uuid, fullscreen: bool) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_fullscreen(fullscreen)
    }

    /// 切换指定会话的全屏状态并返回切换后的目标状态。
    pub fn toggle_fullscreen(&self, session_id: Uuid) -> Result<bool, RdpError> {
        let next = {
            let guard = self.sessions.read();
            let entry = guard
                .get(&session_id)
                .ok_or(RdpError::SessionNotFound(session_id))?;
            if let Some(ref native) = entry.native {
                !native.snapshot().fullscreen
            } else {
                true
            }
        };
        self.set_fullscreen(session_id, next)?;
        Ok(next)
    }

    /// 开关指定会话的智能缩放（SmartSizing）。
    pub fn set_smart_sizing(&self, session_id: Uuid, enabled: bool) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_smart_sizing(enabled)
    }

    /// 切换指定会话的智能缩放并返回新状态。
    pub fn toggle_smart_sizing(&self, session_id: Uuid) -> Result<bool, RdpError> {
        let next = {
            let guard = self.sessions.read();
            let entry = guard
                .get(&session_id)
                .ok_or(RdpError::SessionNotFound(session_id))?;
            if let Some(ref native) = entry.native {
                !native.snapshot().smart_sizing
            } else {
                true
            }
        };
        self.set_smart_sizing(session_id, next)?;
        Ok(next)
    }

    /// 设置指定会话的画布缩放比例（`0` = SmartSizing 适应窗口；`50 / 75 / 100 / 125 / 150 / 200`）。
    pub fn set_zoom(&self, session_id: Uuid, zoom_percent: u16) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_zoom(zoom_percent)
    }

    /// 切换指定会话的三态互斥显示模式（`DynamicResolution` / `FitAspect` / `FixedZoom`）。
    pub fn set_display_mode(&self, session_id: Uuid, mode: RdpDisplayMode) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_display_mode(mode)
    }

    /// 设置指定会话的远程桌面 DPI 缩放百分比（`0` = 自动跟随当前显示器 DPI，或 `100..=300` 合法档位）。
    pub fn set_desktop_scale(&self, session_id: Uuid, scale_factor: u16) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_desktop_scale(scale_factor)
    }

    /// 一键将指定会话的远端桌面分辨率立即同步适配为当前原生窗口物理客户区尺寸。
    pub fn fit_to_window(&self, session_id: Uuid) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.fit_to_window()
    }

    /// 切换指定会话是否锁定远端桌面分辨率（`true` = 锁定；`false` = 动态跟随窗口）。
    pub fn set_resolution_locked(&self, session_id: Uuid, locked: bool) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_resolution_locked(locked)
    }

    /// 切换指定会话的本地窗口画面缩放填充模式（`FitAspect` / `StretchFill` / `FixedZoom`）。
    pub fn set_scale_mode(&self, session_id: Uuid, mode: RdpScaleMode) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_scale_mode(mode)
    }

    /// 切换指定会话的紧凑微窗形态（22px 自绘超薄顶栏）。
    pub fn set_compact_chrome(&self, session_id: Uuid, compact: bool) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.set_compact_chrome(compact)
    }

    /// 切换指定会话的一键临时放大聚焦 / 还原原方格状态。
    pub fn toggle_focus_zoom(&self, session_id: Uuid) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.toggle_focus_zoom()
    }

    /// 一次性对指定会话应用远端桌面分辨率预设（应用后保持远端分辨率锁定策略）。
    pub fn apply_remote_resolution_preset(
        &self,
        session_id: Uuid,
        width: u16,
        height: u16,
    ) -> Result<(), RdpError> {
        let backend = self
            .get_session(session_id)
            .ok_or(RdpError::SessionNotFound(session_id))?;
        backend.apply_remote_resolution_preset(width, height)
    }

    /// 批量更新多台活跃会话的显示与缩放参数（原生窗口合并为单次 STA 指令原子下发）。
    ///
    /// - `session_ids`: 目标会话子集（`None` 表示全部活跃会话）；
    /// - 返回实际应用更新的会话数量。
    pub fn apply_batch_display_update(
        &self,
        session_ids: Option<&[Uuid]>,
        update: BatchDisplayUpdate,
    ) -> Result<usize, RdpError> {
        if let Some(zoom) = update.zoom_percent
            && !is_valid_zoom_level(zoom)
        {
            return Err(RdpError::InvalidConfig(format!(
                "不支持的画布显示倍率: {zoom}%"
            )));
        }

        let mut native_ids: Vec<Uuid> = Vec::new();
        let mut custom_backends: Vec<Arc<dyn RdpBackend>> = Vec::new();
        {
            let order = self.order.read();
            let guard = self.sessions.read();
            let raw_ids: Vec<Uuid> = match session_ids {
                Some(slice) => slice.to_vec(),
                None => order.clone(),
            };
            let mut seen = Vec::with_capacity(raw_ids.len());
            for id in raw_ids {
                if seen.contains(&id) {
                    continue;
                }
                if let Some(entry) = guard.get(&id) {
                    seen.push(id);
                    #[cfg(windows)]
                    if entry.native.is_some() && entry.backend.native_hwnd().is_some() {
                        native_ids.push(id);
                        continue;
                    }
                    custom_backends.push(Arc::clone(&entry.backend));
                }
            }
        }

        let total = native_ids.len() + custom_backends.len();
        if total == 0 {
            return Ok(0);
        }

        #[cfg(windows)]
        if !native_ids.is_empty() {
            let ui = self.ensure_ui()?;
            ui.post(win32_host::UiCommand::ApplyBatchDisplay {
                session_ids: native_ids,
                update,
            })?;
        }

        for backend in custom_backends {
            if let Some(compact) = update.compact_chrome {
                backend.set_compact_chrome(compact)?;
            }
            if let Some(mode) = update.scale_mode {
                backend.set_scale_mode(mode)?;
            }
            if let Some(zoom) = update.zoom_percent {
                backend.set_zoom(zoom)?;
            }
            if let Some(locked) = update.resolution_locked {
                backend.set_resolution_locked(locked)?;
            }
            if let Some(dpi) = update.desktop_scale {
                backend.set_desktop_scale(dpi)?;
            }
            if let Some((w, h)) = update.remote_resolution {
                backend.apply_remote_resolution_preset(w, h)?;
            } else if update.fit_to_window {
                backend.fit_to_window()?;
            }
        }

        Ok(total)
    }

    /// 设置屏幕顶部/底部边缘预留高度（供置顶迷你总控条避让，同时作用于多窗排列与焦点放大）。
    pub fn set_work_area_reservation(&self, top_px: i32, bottom_px: i32) {
        let clamped = (top_px.max(0), bottom_px.max(0));
        *self.work_area_reservation.write() = clamped;
        #[cfg(windows)]
        if let Some(ref ui) = *self.ui.lock() {
            let _ = ui.post(win32_host::UiCommand::SetWorkAreaReservation {
                top_px: clamped.0,
                bottom_px: clamped.1,
            });
        }
    }

    /// 设置指定原生会话窗口是否置顶。
    pub fn set_topmost(&self, session_id: Uuid, topmost: bool) -> Result<(), RdpError> {
        if !self.sessions.read().contains_key(&session_id) {
            return Err(RdpError::SessionNotFound(session_id));
        }
        #[cfg(windows)]
        {
            let ui = self.ensure_ui()?;
            ui.post(win32_host::UiCommand::SetTopmost {
                session_id,
                topmost,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = topmost;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    /// 显式显示或隐藏指定会话的悬浮 `ConnectionBar`。
    pub fn show_connection_bar(&self, session_id: Uuid, visible: bool) -> Result<(), RdpError> {
        if !self.sessions.read().contains_key(&session_id) {
            return Err(RdpError::SessionNotFound(session_id));
        }
        #[cfg(windows)]
        {
            let ui = self.ensure_ui()?;
            ui.post(win32_host::UiCommand::ShowConnectionBar {
                session_id,
                visible,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = visible;
            Err(RdpError::UnsupportedPlatform)
        }
    }

    /// 将所有已打开原生 RDP 宿主窗口的标题栏与悬浮工具栏同步切换为暗色或浅色模式。
    pub fn set_dark_titlebar_all(&self, dark: bool) {
        #[cfg(windows)]
        {
            if let Some(ref ui) = *self.ui.lock() {
                let _ = ui.post(win32_host::UiCommand::SetDarkTitlebarAll { dark });
            }
        }
        #[cfg(not(windows))]
        {
            let _ = dark;
        }
    }

    /// 列举当前系统全部物理显示器及其可用工作区。
    #[must_use]
    pub fn list_monitors(&self) -> Vec<DisplayMonitorInfo> {
        enumerate_monitors()
    }

    /// 使用完整 [`ArrangeOptions`] 执行多屏窗口排列（支持边缘预留、间隙、前置锁分辨率、方格微窗与 1 主大窗 + 小方窗带）。
    ///
    /// - `options`: 排列模式、显示器索引、边缘预留、间隙、自动锁分辨率、紧凑顶栏及主窗指定；
    /// - `session_ids`: 参与排列的会话子集（`None` 时排列全部活跃原生窗口）；
    /// - 返回实际排列的窗口数量。
    pub fn arrange_windows_with_options(
        &self,
        options: &ArrangeOptions,
        session_ids: Option<&[Uuid]>,
    ) -> Result<usize, RdpError> {
        let mut targets: Vec<(Uuid, (u16, u16))> = {
            let order = self.order.read();
            let guard = self.sessions.read();
            let ids: Vec<Uuid> = match session_ids {
                Some(slice) => slice.to_vec(),
                None => order.clone(),
            };
            ids.into_iter()
                .filter_map(|id| {
                    let entry = guard.get(&id)?;
                    if entry.backend.native_hwnd().is_some() {
                        let dims = entry
                            .native
                            .as_ref()
                            .map(|n| n.snapshot().desktop_dimensions)
                            .unwrap_or_else(|| entry.backend.desktop_dimensions());
                        Some((id, dims))
                    } else {
                        None
                    }
                })
                .collect()
        };

        if targets.is_empty() {
            return Ok(0);
        }

        // `FocusAndStrip` 优先将指定焦点会话（或当前群控主控会话）排入左侧主大窗槽位（索引 0）
        if options.mode == WindowArrangeMode::FocusAndStrip {
            let preferred_focus = options
                .focus_session_id
                .or_else(|| self.broadcast.state().master_session_id);
            if let Some(focus_id) = preferred_focus
                && let Some(pos) = targets.iter().position(|(id, _)| *id == focus_id)
                && pos > 0
            {
                let item = targets.remove(pos);
                targets.insert(0, item);
            }
        }

        let monitors = self.list_monitors();
        let raw_work_area = options
            .monitor_index
            .and_then(|idx| monitors.get(idx))
            .or_else(|| monitors.iter().find(|m| m.is_primary))
            .or_else(|| monitors.first())
            .map_or(ScreenRect::new(0, 0, 1920, 1080), |m| m.work_area);

        let (mgr_top, mgr_bottom) = *self.work_area_reservation.read();
        let reserve_top = options.reserve_top_px.max(0).max(mgr_top);
        let reserve_bottom = options.reserve_bottom_px.max(0).max(mgr_bottom);
        let work_area = apply_work_area_reservation(raw_work_area, reserve_top, reserve_bottom);

        #[cfg(windows)]
        let nc = win32_host::standard_non_client_size();
        #[cfg(not(windows))]
        let nc = (16, 39);

        let desktop_sizes: Vec<(u16, u16)> = targets.iter().map(|(_, d)| *d).collect();
        let rects = match options.mode {
            WindowArrangeMode::SquareGrid => {
                compute_square_grid_rects(work_area, targets.len(), options.tile_gap_px)
            }
            WindowArrangeMode::FocusAndStrip => {
                compute_focus_and_strip_rects(work_area, targets.len(), options.tile_gap_px)
            }
            _ => compute_arrange_rects(work_area, options.mode, &desktop_sizes, nc),
        };
        let arranged_count = rects.len();

        #[cfg(windows)]
        {
            let items: Vec<win32_host::ArrangeWindowItem> = targets
                .into_iter()
                .zip(rects)
                .enumerate()
                .map(|(idx, ((session_id, _), rect))| {
                    let compact_chrome = match options.mode {
                        WindowArrangeMode::SquareGrid => {
                            Some(options.enable_compact_chrome.unwrap_or(true))
                        }
                        WindowArrangeMode::FocusAndStrip => {
                            if idx == 0 {
                                Some(false)
                            } else {
                                Some(options.enable_compact_chrome.unwrap_or(true))
                            }
                        }
                        _ => options.enable_compact_chrome,
                    };
                    win32_host::ArrangeWindowItem {
                        session_id,
                        rect,
                        tile_index: Some(idx + 1),
                        compact_chrome,
                    }
                })
                .collect();
            let ui = self.ensure_ui()?;
            ui.post(win32_host::UiCommand::ArrangeWindowsWithOptions {
                items,
                lock_resolution: options.lock_resolution,
            })?;
        }

        Ok(arranged_count)
    }

    /// 一键多屏排列活跃原生 RDP 窗口（保留向后兼容签名，内部转发至 [`Self::arrange_windows_with_options`]）。
    ///
    /// - `monitor_index`: 目标显示器索引（`None` 时自动选取主显示器）；
    /// - `session_ids`: 指定参与排列的会话子集（`None` 时排列全部活跃原生窗口）；
    /// - 返回实际排列的窗口数量。
    pub fn arrange_windows(
        &self,
        mode: WindowArrangeMode,
        monitor_index: Option<usize>,
        session_ids: Option<&[Uuid]>,
    ) -> Result<usize, RdpError> {
        let (reserve_top_px, reserve_bottom_px) = *self.work_area_reservation.read();
        let options = ArrangeOptions {
            mode,
            monitor_index,
            reserve_top_px,
            reserve_bottom_px,
            ..ArrangeOptions::new(mode)
        };
        self.arrange_windows_with_options(&options, session_ids)
    }

    /// 一键最小化全部（或指定子集）原生 RDP 窗口，返回操作窗口数。
    pub fn minimize_all(&self, session_ids: Option<&[Uuid]>) -> usize {
        self.batch_show_windows(session_ids, true)
    }

    /// 一键还原全部（或指定子集）原生 RDP 窗口，返回操作窗口数。
    pub fn restore_all(&self, session_ids: Option<&[Uuid]>) -> usize {
        self.batch_show_windows(session_ids, false)
    }

    fn batch_show_windows(&self, session_ids: Option<&[Uuid]>, minimize: bool) -> usize {
        let targets: Vec<Uuid> = {
            let order = self.order.read();
            let guard = self.sessions.read();
            let ids: Vec<Uuid> = match session_ids {
                Some(slice) => slice.to_vec(),
                None => order.clone(),
            };
            ids.into_iter()
                .filter(|id| {
                    guard
                        .get(id)
                        .is_some_and(|e| e.backend.native_hwnd().is_some())
                })
                .collect()
        };
        let count = targets.len();
        #[cfg(windows)]
        if count > 0
            && let Some(ref ui) = *self.ui.lock()
        {
            let _ = ui.post(win32_host::UiCommand::ShowWindowsCmd {
                session_ids: targets,
                minimize,
            });
        }
        #[cfg(not(windows))]
        let _ = minimize;
        count
    }
}

#[cfg(windows)]
impl Drop for NativeSessionManager {
    fn drop(&mut self) {
        if let Some(ui) = self.ui.lock().take() {
            ui.shutdown();
        }
    }
}
