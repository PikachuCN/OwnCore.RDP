//! 桌面平台抽象层：单实例互斥、Win11 DWM 材质切换、闲置时长检测、系统托盘与安全外链打开。

#[cfg(target_os = "windows")]
pub mod windows;

use std::sync::mpsc;

use muda::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use owncore_protocol::parse_url_cell;
use owncore_skin::WindowMaterial;
use tray_icon::{
    Icon, MouseButton as TrayMouseButton, MouseButtonState, TrayIcon, TrayIconBuilder,
    TrayIconEvent,
};

/// Windows 托盘 Tooltip 安全最大 UTF-16 码元长度（`NOTIFYICONDATAW.szTip` 为 128 码元含结尾 NUL）。
pub const MAX_TRAY_TOOLTIP_UTF16: usize = 127;

/// 主窗口标题（用于单实例唤醒与 Win32 HWND 定位）。
pub const MAIN_WINDOW_TITLE: &str = "OwnCore.RDP";

/// 置顶迷你总控条窗口标题（用于 Win32 HWND 定位与系统置顶）。
pub const MINI_DOCK_WINDOW_TITLE: &str = "OwnCore.RDP 迷你总控条";

/// 单实例互斥锁内核对象名称。
pub const SINGLE_INSTANCE_MUTEX_NAME: &str = "Local\\OwnCore.RDP.SingleInstance.v1";

/// 托盘菜单命令标识常量。
pub const TRAY_CMD_OPEN: &str = "tray.open";
pub const TRAY_CMD_LOCK: &str = "tray.lock";
pub const TRAY_CMD_PRIVACY: &str = "tray.toggle_privacy";
pub const TRAY_CMD_QUIT: &str = "tray.quit";

/// 关闭主窗口时的用户偏好策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseBehavior {
    /// 每次关闭弹窗询问（默认推荐，可勾选记住）。
    #[default]
    Ask,
    /// 隐藏主窗口并驻留系统托盘。
    MinimizeToTray,
    /// 断开全部 RDP 会话、清零内存并退出进程。
    ExitApp,
}

impl CloseBehavior {
    #[must_use]
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Ask => "关闭时询问",
            Self::MinimizeToTray => "最小化到托盘",
            Self::ExitApp => "直接退出",
        }
    }
}

/// DWM 材质应用结果与当前操作系统支持信息。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DwmSupportInfo {
    /// 系统构建号（Windows 11 22H2 为 `22621`）。
    pub os_build: u32,
    /// 是否原生支持 Win11 22H2+ `DWMWA_SYSTEMBACKDROP_TYPE`（Acrylic / Mica）。
    pub supports_backdrop_material: bool,
    /// 是否支持暗黑标题栏边框 `DWMWA_USE_IMMERSIVE_DARK_MODE`。
    pub supports_dark_border: bool,
}

impl DwmSupportInfo {
    /// 根据系统能力解析最终生效的窗体材质（Win10 及更低版本优雅降级为 `Solid`）。
    #[must_use]
    pub const fn effective_material(&self, requested: WindowMaterial) -> WindowMaterial {
        if self.supports_backdrop_material {
            requested
        } else {
            WindowMaterial::Solid
        }
    }
}

/// 跨平台单实例互斥守护句柄（进程退出时自动释放）。
pub struct SingleInstanceGuard {
    #[cfg(target_os = "windows")]
    handle: isize,
}

impl SingleInstanceGuard {
    /// 尝试获取应用单实例锁；若已有实例运行则唤醒既有窗口并返回 `None`。
    pub fn acquire_or_wake_existing() -> Option<Self> {
        #[cfg(target_os = "windows")]
        {
            windows::acquire_single_instance_mutex(SINGLE_INSTANCE_MUTEX_NAME)
                .map(|handle| Self { handle })
        }
        #[cfg(not(target_os = "windows"))]
        {
            Some(Self {})
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            windows::close_handle(self.handle);
            self.handle = 0;
        }
    }
}

/// 查询当前系统的 Win11 DWM 材质支持情况。
#[must_use]
pub fn query_dwm_support() -> DwmSupportInfo {
    #[cfg(target_os = "windows")]
    {
        windows::query_dwm_support()
    }
    #[cfg(not(target_os = "windows"))]
    {
        DwmSupportInfo {
            os_build: 0,
            supports_backdrop_material: false,
            supports_dark_border: false,
        }
    }
}

/// 实时将请求材质与暗黑边框同步到当前进程的主窗口（低版本 Windows 安全降级），并挂载内嵌品牌图标。
pub fn apply_main_window_material(material: WindowMaterial, is_dark: bool) -> WindowMaterial {
    let support = query_dwm_support();
    let effective = support.effective_material(material);
    #[cfg(target_os = "windows")]
    {
        if let Some(hwnd) = windows::find_current_process_window(MAIN_WINDOW_TITLE) {
            windows::apply_dwm_material(hwnd, effective, is_dark, &support);
            let _ = windows::apply_window_icon(hwnd);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = is_dark;
    }
    effective
}

/// 隐藏主窗口到系统托盘。
pub fn hide_main_window_to_tray() {
    #[cfg(target_os = "windows")]
    {
        if let Some(hwnd) = windows::find_current_process_window(MAIN_WINDOW_TITLE) {
            windows::hide_window(hwnd);
        }
    }
}

/// 从系统托盘恢复并置前显示主窗口。
pub fn restore_main_window_from_tray() {
    #[cfg(target_os = "windows")]
    {
        if let Some(hwnd) = windows::find_current_process_window(MAIN_WINDOW_TITLE) {
            windows::restore_and_focus_window(hwnd);
        }
    }
}

/// 设置指定原生窗口句柄的系统置顶状态。
#[allow(dead_code)]
pub fn set_window_topmost(hwnd: isize, topmost: bool) {
    #[cfg(target_os = "windows")]
    {
        windows::set_window_topmost(hwnd, topmost);
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (hwnd, topmost);
    }
}

/// 按当前进程窗口标题查找并设置系统置顶状态（用于置顶迷你总控条）。
pub fn set_window_topmost_by_title(title: &str, topmost: bool) -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::set_window_topmost_by_title(title, topmost)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, topmost);
        false
    }
}

/// 同步迷你总控条窗口的置顶状态与暗黑边框样式。
pub fn apply_mini_dock_window_style(is_dark: bool, topmost: bool) -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Some(hwnd) = windows::find_current_process_window(MINI_DOCK_WINDOW_TITLE) {
            let support = query_dwm_support();
            windows::apply_dwm_material(hwnd, WindowMaterial::Solid, is_dark, &support);
            windows::set_window_topmost(hwnd, topmost);
            true
        } else {
            false
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (is_dark, topmost);
        false
    }
}

/// 切换主窗口的最大化 / 还原状态（保留供非标题栏快捷路径调用；标题栏按钮已交由 GPUI 原生 `WindowControlArea::Max`）。
#[allow(dead_code)]
pub fn toggle_main_window_maximize() {
    #[cfg(target_os = "windows")]
    {
        if let Some(hwnd) = windows::find_current_process_window(MAIN_WINDOW_TITLE) {
            windows::toggle_maximize_window(hwnd);
        }
    }
}

/// 查询系统最后一次键鼠输入至今的空闲时长（秒）。
#[must_use]
pub fn system_idle_seconds() -> u64 {
    #[cfg(target_os = "windows")]
    {
        windows::idle_duration_secs()
    }
    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

/// 严格按 UTF-16 码元上限截断托盘 Tooltip，绝不拆分 UTF-16 代理对，确保 Windows `NOTIFYICONDATAW` 安全。
#[must_use]
pub fn truncate_utf16_tooltip(text: &str, max_units: usize) -> String {
    if max_units == 0 {
        return String::new();
    }
    let total_units: usize = text.chars().map(char::len_utf16).sum();
    if total_units <= max_units {
        return text.to_string();
    }

    let ellipsis = "...";
    let ellipsis_units = 3usize;
    let budget = max_units.saturating_sub(ellipsis_units);
    let mut out = String::with_capacity(text.len().min(max_units * 3));
    let mut used = 0usize;

    for ch in text.chars() {
        let len = ch.len_utf16();
        if used + len > budget {
            break;
        }
        out.push(ch);
        used += len;
    }

    if max_units >= ellipsis_units {
        out.push_str(ellipsis);
    }
    out
}

/// 校验并提取允许外部浏览器打开的安全 HTTP(S) 链接（严禁 `javascript:`、`file:`、`cmd:` 等协议）。
#[must_use]
pub fn validate_safe_external_url(raw: &str) -> Option<String> {
    parse_url_cell(raw).map(|cell| cell.url)
}

/// 系统托盘回传给主界面事件循环的控制命令。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayCommand {
    OpenMainWindow,
    LockVault,
    TogglePrivacyMode,
    QuitApp,
}

/// 桌面系统托盘封装（零 Emoji 中文菜单 + 127 UTF-16 码元安全 Tooltip）。
pub struct SystemTrayManager {
    tray: TrayIcon,
    cmd_rx: mpsc::Receiver<TrayCommand>,
}

impl SystemTrayManager {
    /// 初始化系统托盘图标与零 Emoji 中文右键菜单。
    pub fn initialize() -> Result<Self, String> {
        let (cmd_tx, cmd_rx) = mpsc::channel();

        let item_open = MenuItem::with_id(MenuId::new(TRAY_CMD_OPEN), "打开主窗口", true, None);
        let item_lock = MenuItem::with_id(MenuId::new(TRAY_CMD_LOCK), "一键锁定保险库", true, None);
        let item_privacy =
            MenuItem::with_id(MenuId::new(TRAY_CMD_PRIVACY), "切换隐私脱敏", true, None);
        let item_quit =
            MenuItem::with_id(MenuId::new(TRAY_CMD_QUIT), "退出并关闭全部会话", true, None);

        let menu = Menu::new();
        menu.append(&item_open).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_lock).map_err(|e| e.to_string())?;
        menu.append(&item_privacy).map_err(|e| e.to_string())?;
        menu.append(&PredefinedMenuItem::separator())
            .map_err(|e| e.to_string())?;
        menu.append(&item_quit).map_err(|e| e.to_string())?;

        let icon = build_tray_icon_rgba()?;
        let tooltip = truncate_utf16_tooltip(
            "OwnCore.RDP - 远程桌面与零知识资产工作台",
            MAX_TRAY_TOOLTIP_UTF16,
        );

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(tooltip)
            .with_icon(icon)
            .build()
            .map_err(|e| e.to_string())?;

        let menu_tx = cmd_tx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event: MenuEvent| {
            let cmd = match event.id().as_ref() {
                TRAY_CMD_OPEN => Some(TrayCommand::OpenMainWindow),
                TRAY_CMD_LOCK => Some(TrayCommand::LockVault),
                TRAY_CMD_PRIVACY => Some(TrayCommand::TogglePrivacyMode),
                TRAY_CMD_QUIT => Some(TrayCommand::QuitApp),
                _ => None,
            };
            if let Some(c) = cmd {
                let _ = menu_tx.send(c);
            }
        })));

        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: TrayMouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: TrayMouseButton::Left,
                ..
            } = event
            {
                let _ = cmd_tx.send(TrayCommand::OpenMainWindow);
            }
        }));

        Ok(Self { tray, cmd_rx })
    }

    /// 非阻塞拉取全部待处理托盘命令。
    pub fn drain_commands(&self) -> Vec<TrayCommand> {
        let mut out = Vec::new();
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            out.push(cmd);
        }
        out
    }

    /// 安全更新托盘 Tooltip（自动按 127 UTF-16 码元截断）。
    pub fn update_tooltip(&self, raw_tooltip: &str) {
        let safe = truncate_utf16_tooltip(raw_tooltip, MAX_TRAY_TOOLTIP_UTF16);
        let _ = self.tray.set_tooltip(Some(safe));
    }
}

/// 编译期内嵌的 64x64 透明圆角品牌 PNG 图标（与 EXE 资源与任务栏图标 100% 一致，体积 < 10 KB）。
const EMBEDDED_TRAY_ICON_PNG: &[u8] = include_bytes!("../../../../assets/icon-64.png");

/// 解码内嵌 64x64 透明 RGBA 品牌图标供系统托盘使用；解码异常时自动回退至程序化矢量兜底图标。
fn build_tray_icon_rgba() -> Result<Icon, String> {
    match decode_tray_icon_png(EMBEDDED_TRAY_ICON_PNG) {
        Ok(icon) => Ok(icon),
        Err(err) => {
            tracing::warn!(error = %err, "解码内嵌托盘 PNG 图标失败，已回退至程序化兜底图标");
            build_fallback_tray_icon_rgba()
        }
    }
}

fn decode_tray_icon_png(png_bytes: &[u8]) -> Result<Icon, String> {
    let rgba = decode_png_rgba(png_bytes)?;
    let (width, height) = rgba.dimensions();
    Icon::from_rgba(rgba.into_raw(), width, height).map_err(|e| e.to_string())
}

fn decode_png_rgba(png_bytes: &[u8]) -> Result<image::RgbaImage, String> {
    use image::ImageDecoder;

    let mut limits = image::Limits::default();
    limits.max_image_width = Some(512);
    limits.max_image_height = Some(512);
    limits.max_alloc = Some(4 * 1024 * 1024);

    let mut decoder = image::codecs::png::PngDecoder::with_limits(
        std::io::Cursor::new(png_bytes),
        limits.clone(),
    )
    .map_err(|e| format!("PNG 解码失败: {e}"))?;
    decoder
        .set_limits(limits)
        .map_err(|e| format!("PNG 安全上限校验失败: {e}"))?;
    let img =
        image::DynamicImage::from_decoder(decoder).map_err(|e| format!("PNG 解码失败: {e}"))?;
    Ok(img.to_rgba8())
}

/// 程序化生成 32x32 几何品牌托盘兜底图标（零外部依赖、零 Emoji）。
fn build_fallback_tray_icon_rgba() -> Result<Icon, String> {
    const SIZE: u32 = 32;
    let mut rgba = vec![0u8; (SIZE * SIZE * 4) as usize];

    for y in 0..SIZE {
        for x in 0..SIZE {
            let idx = ((y * SIZE + x) * 4) as usize;
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;

            // 圆角矩形外框 (2..30, r=7)
            let inset = 2.0_f32;
            let radius = 7.0_f32;
            let inner_min = inset + radius;
            let inner_max = SIZE as f32 - inset - radius;
            let cx = fx.clamp(inner_min, inner_max);
            let cy = fy.clamp(inner_min, inner_max);
            let dist = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt();

            if dist <= radius {
                // 渐变蓝色背景 (#2563EB -> #1D4ED8)
                let t = (fx + fy) / (SIZE as f32 * 2.0);
                let mut r = (37.0 + (29.0 - 37.0) * t) as u8;
                let mut g = (99.0 + (78.0 - 99.0) * t) as u8;
                let mut b = (235.0 + (216.0 - 235.0) * t) as u8;

                // 内部远程显示器与安全菱形几何轮廓（纯白）
                let on_monitor_border = ((7..=24).contains(&x) && (8..=9).contains(&y))
                    || ((7..=24).contains(&x) && (19..=20).contains(&y))
                    || ((7..=8).contains(&x) && (8..=20).contains(&y))
                    || ((23..=24).contains(&x) && (8..=20).contains(&y));
                let on_stand = ((14..=17).contains(&x) && (21..=23).contains(&y))
                    || ((11..=20).contains(&x) && (24..=25).contains(&y));
                let on_core_dot = (14..=17).contains(&x) && (13..=15).contains(&y);

                if on_monitor_border || on_stand || on_core_dot {
                    r = 248;
                    g = 250;
                    b = 252;
                }

                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            }
        }
    }

    Icon::from_rgba(rgba, SIZE, SIZE).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tooltip_truncation_enforces_127_utf16_code_units_without_splitting_surrogates() {
        let short = "OwnCore.RDP 在线 2 台会话";
        assert_eq!(truncate_utf16_tooltip(short, MAX_TRAY_TOOLTIP_UTF16), short);

        // 超过 127 码元的中文与 ASCII 混合字符串
        let long_zh = "远程桌面工作台".repeat(30);
        let truncated = truncate_utf16_tooltip(&long_zh, MAX_TRAY_TOOLTIP_UTF16);
        let utf16_len: usize = truncated.encode_utf16().count();
        assert!(utf16_len <= MAX_TRAY_TOOLTIP_UTF16);
        assert!(truncated.ends_with("..."));

        // 包含非 BMP 辅助平面字符（每字符占 2 个 UTF-16 码元）时绝不越界或截断半个代理对
        let astral = "\u{20000}".repeat(70); // 140 UTF-16 code units
        let truncated_astral = truncate_utf16_tooltip(&astral, MAX_TRAY_TOOLTIP_UTF16);
        let astral_units: usize = truncated_astral.encode_utf16().count();
        assert!(astral_units <= MAX_TRAY_TOOLTIP_UTF16);
        assert!(truncated_astral.ends_with("..."));
        // 确认能无损往返 UTF-16 -> UTF-8
        let utf16_vec: Vec<u16> = truncated_astral.encode_utf16().collect();
        assert!(String::from_utf16(&utf16_vec).is_ok());

        // 边界值 0 与极小上限
        assert_eq!(truncate_utf16_tooltip("abcdef", 0), "");
        assert!(truncate_utf16_tooltip("abcdef", 3).encode_utf16().count() <= 3);
    }

    #[test]
    fn dwm_support_degrades_gracefully_on_older_windows() {
        let win10 = DwmSupportInfo {
            os_build: 19045,
            supports_backdrop_material: false,
            supports_dark_border: true,
        };
        assert_eq!(
            win10.effective_material(WindowMaterial::Glass),
            WindowMaterial::Solid
        );
        assert_eq!(
            win10.effective_material(WindowMaterial::Mica),
            WindowMaterial::Solid
        );

        let win11 = DwmSupportInfo {
            os_build: 22621,
            supports_backdrop_material: true,
            supports_dark_border: true,
        };
        assert_eq!(
            win11.effective_material(WindowMaterial::Glass),
            WindowMaterial::Glass
        );
        assert_eq!(
            win11.effective_material(WindowMaterial::Mica),
            WindowMaterial::Mica
        );
    }

    #[test]
    fn safe_external_url_allows_only_http_and_https() {
        assert_eq!(
            validate_safe_external_url("控制台|https://panel.example.com/vm/1"),
            Some("https://panel.example.com/vm/1".to_string())
        );
        assert_eq!(
            validate_safe_external_url("http://10.0.0.8:8080"),
            Some("http://10.0.0.8:8080".to_string())
        );
        assert!(validate_safe_external_url("javascript:alert(1)").is_none());
        assert!(validate_safe_external_url("file:///C:/Windows/System32/calc.exe").is_none());
        assert!(validate_safe_external_url("标签|ms-msdt:/id").is_none());
        assert!(validate_safe_external_url("data:text/html,<h1>x</h1>").is_none());
    }

    #[test]
    fn embedded_tray_icon_png_is_compact_and_decodes_with_clean_alpha() {
        assert!(
            EMBEDDED_TRAY_ICON_PNG.len() < 10 * 1024,
            "icon-64.png must stay under 10 KB, got {} bytes",
            EMBEDDED_TRAY_ICON_PNG.len()
        );
        let decoded =
            decode_png_rgba(EMBEDDED_TRAY_ICON_PNG).expect("embedded icon-64.png must decode");
        assert_eq!(decoded.dimensions(), (64, 64));
        // 四角应为完全透明（无白底残留），中心主体不透明
        assert_eq!(decoded.get_pixel(0, 0)[3], 0);
        assert_eq!(decoded.get_pixel(63, 0)[3], 0);
        assert_eq!(decoded.get_pixel(0, 63)[3], 0);
        assert_eq!(decoded.get_pixel(63, 63)[3], 0);
        assert_eq!(decoded.get_pixel(32, 32)[3], 255);

        assert!(build_tray_icon_rgba().is_ok());
        assert!(build_fallback_tray_icon_rgba().is_ok());
    }
}
