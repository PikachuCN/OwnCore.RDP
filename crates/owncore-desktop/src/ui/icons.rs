//! 精简内嵌 Lucide 1.6px 线性矢量 SVG 图标集与 GPUI `AssetSource`（零外部文件、零 Emoji）。
//!
//! 同时提供动态内存二维码 SVG 槽位（`qr/<key>.svg`），供安全配对视图直接以矢量无损方式渲染真实二维码。

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use gpui::{AssetSource, Hsla, Pixels, Result, SharedString, Svg, prelude::*, svg};
use parking_lot::RwLock;
use qrcode::QrCode;
use qrcode::render::svg as qr_svg;

/// 精简 Lucide 图标枚举（仅收录本客户端实际用到的图标，严禁整包膨胀）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IconName {
    Activity,
    AlertTriangle,
    ArrowDown,
    ArrowLeft,
    ArrowUp,
    Brand,
    Broadcast,
    Check,
    ChevronDown,
    ChevronRight,
    Clipboard,
    Columns,
    Copy,
    Cpu,
    Download,
    Edit,
    ExternalLink,
    Eye,
    EyeOff,
    Folder,
    FolderPlus,
    Globe,
    Grid,
    HardDrive,
    Home,
    Image,
    Key,
    Layers,
    LayoutGrid,
    Lock,
    Maximize2,
    Menu,
    Minimize2,
    Minus,
    Monitor,
    Moon,
    MoreHorizontal,
    Network,
    Palette,
    Pause,
    Play,
    Plus,
    QrCode,
    RefreshCw,
    RotateCcw,
    ScrollText,
    Search,
    Send,
    Server,
    Settings,
    Shield,
    ShieldAlert,
    ShieldCheck,
    Sliders,
    Sparkles,
    Square,
    Star,
    Sun,
    Terminal,
    Trash2,
    Unlock,
    Upload,
    Wifi,
    X,
}

impl IconName {
    /// 全部已收录图标数组（供单测做零 Emoji 与 SVG 合法性全覆盖校验）。
    pub const ALL: &'static [Self] = &[
        Self::Activity,
        Self::AlertTriangle,
        Self::ArrowDown,
        Self::ArrowLeft,
        Self::ArrowUp,
        Self::Brand,
        Self::Broadcast,
        Self::Check,
        Self::ChevronDown,
        Self::ChevronRight,
        Self::Clipboard,
        Self::Columns,
        Self::Copy,
        Self::Cpu,
        Self::Download,
        Self::Edit,
        Self::ExternalLink,
        Self::Eye,
        Self::EyeOff,
        Self::Folder,
        Self::FolderPlus,
        Self::Globe,
        Self::Grid,
        Self::HardDrive,
        Self::Home,
        Self::Image,
        Self::Key,
        Self::Layers,
        Self::LayoutGrid,
        Self::Lock,
        Self::Maximize2,
        Self::Menu,
        Self::Minimize2,
        Self::Minus,
        Self::Monitor,
        Self::Moon,
        Self::MoreHorizontal,
        Self::Network,
        Self::Palette,
        Self::Pause,
        Self::Play,
        Self::Plus,
        Self::QrCode,
        Self::RefreshCw,
        Self::RotateCcw,
        Self::ScrollText,
        Self::Search,
        Self::Send,
        Self::Server,
        Self::Settings,
        Self::Shield,
        Self::ShieldAlert,
        Self::ShieldCheck,
        Self::Sliders,
        Self::Sparkles,
        Self::Square,
        Self::Star,
        Self::Sun,
        Self::Terminal,
        Self::Trash2,
        Self::Unlock,
        Self::Upload,
        Self::Wifi,
        Self::X,
    ];

    /// 返回供 `gpui::svg().path(...)` 使用的资产路径。
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Activity => "icons/activity.svg",
            Self::AlertTriangle => "icons/alert-triangle.svg",
            Self::ArrowDown => "icons/arrow-down.svg",
            Self::ArrowLeft => "icons/arrow-left.svg",
            Self::ArrowUp => "icons/arrow-up.svg",
            Self::Brand => "icons/brand.svg",
            Self::Broadcast => "icons/broadcast.svg",
            Self::Check => "icons/check.svg",
            Self::ChevronDown => "icons/chevron-down.svg",
            Self::ChevronRight => "icons/chevron-right.svg",
            Self::Clipboard => "icons/clipboard.svg",
            Self::Columns => "icons/columns.svg",
            Self::Copy => "icons/copy.svg",
            Self::Cpu => "icons/cpu.svg",
            Self::Download => "icons/download.svg",
            Self::Edit => "icons/edit.svg",
            Self::ExternalLink => "icons/external-link.svg",
            Self::Eye => "icons/eye.svg",
            Self::EyeOff => "icons/eye-off.svg",
            Self::Folder => "icons/folder.svg",
            Self::FolderPlus => "icons/folder-plus.svg",
            Self::Globe => "icons/globe.svg",
            Self::Grid => "icons/grid.svg",
            Self::HardDrive => "icons/hard-drive.svg",
            Self::Home => "icons/home.svg",
            Self::Image => "icons/image.svg",
            Self::Key => "icons/key.svg",
            Self::Layers => "icons/layers.svg",
            Self::LayoutGrid => "icons/layout-grid.svg",
            Self::Lock => "icons/lock.svg",
            Self::Maximize2 => "icons/maximize-2.svg",
            Self::Menu => "icons/menu.svg",
            Self::Minimize2 => "icons/minimize-2.svg",
            Self::Minus => "icons/minus.svg",
            Self::Monitor => "icons/monitor.svg",
            Self::Moon => "icons/moon.svg",
            Self::MoreHorizontal => "icons/more-horizontal.svg",
            Self::Network => "icons/network.svg",
            Self::Palette => "icons/palette.svg",
            Self::Pause => "icons/pause.svg",
            Self::Play => "icons/play.svg",
            Self::Plus => "icons/plus.svg",
            Self::QrCode => "icons/qr-code.svg",
            Self::RefreshCw => "icons/refresh-cw.svg",
            Self::RotateCcw => "icons/rotate-ccw.svg",
            Self::ScrollText => "icons/scroll-text.svg",
            Self::Search => "icons/search.svg",
            Self::Send => "icons/send.svg",
            Self::Server => "icons/server.svg",
            Self::Settings => "icons/settings.svg",
            Self::Shield => "icons/shield.svg",
            Self::ShieldAlert => "icons/shield-alert.svg",
            Self::ShieldCheck => "icons/shield-check.svg",
            Self::Sliders => "icons/sliders.svg",
            Self::Sparkles => "icons/sparkles.svg",
            Self::Square => "icons/square.svg",
            Self::Star => "icons/star.svg",
            Self::Sun => "icons/sun.svg",
            Self::Terminal => "icons/terminal.svg",
            Self::Trash2 => "icons/trash-2.svg",
            Self::Unlock => "icons/unlock.svg",
            Self::Upload => "icons/upload.svg",
            Self::Wifi => "icons/wifi.svg",
            Self::X => "icons/x.svg",
        }
    }

    /// 返回精简 Lucide 24x24 `stroke-width="1.65"` SVG 内部路径片段。
    #[must_use]
    const fn svg_body(self) -> &'static str {
        match self {
            Self::Activity => {
                r#"<path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/>"#
            }
            Self::AlertTriangle => {
                r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>"#
            }
            Self::ArrowDown => r#"<path d="M12 5v14"/><path d="m19 12-7 7-7-7"/>"#,
            Self::ArrowLeft => r#"<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>"#,
            Self::ArrowUp => r#"<path d="m5 12 7-7 7 7"/><path d="M12 19V5"/>"#,
            Self::Brand => {
                r##"<path d="M9.2 15.5H4.5a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v3.7"/><path d="M14.8 8.5h4.7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-10a2 2 0 0 1-2-2v-3.7"/><polygon points="12 8.4 15.6 12 12 15.6 8.4 12" fill="#000000" stroke="none"/>"##
            }
            Self::Broadcast => {
                r#"<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>"#
            }
            Self::Check => r#"<path d="M20 6 9 17l-5-5"/>"#,
            Self::ChevronDown => r#"<path d="m6 9 6 6 6-6"/>"#,
            Self::ChevronRight => r#"<path d="m9 18 6-6-6-6"/>"#,
            Self::Clipboard => {
                r#"<rect width="8" height="4" x="8" y="2" rx="1" ry="1"/><path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2"/>"#
            }
            Self::Columns => {
                r#"<rect width="18" height="18" x="3" y="3" rx="2"/><path d="M9 3v18"/><path d="M15 3v18"/>"#
            }
            Self::Copy => {
                r#"<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>"#
            }
            Self::Cpu => {
                r#"<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>"#
            }
            Self::Download => {
                r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>"#
            }
            Self::Edit => {
                r#"<path d="M12 20h9"/><path d="M16.376 3.622a1 1 0 0 1 3.002 3.002L7.368 18.635a2 2 0 0 1-.855.506l-2.872.838a.5.5 0 0 1-.62-.62l.838-2.872a2 2 0 0 1 .506-.854z"/>"#
            }
            Self::ExternalLink => {
                r#"<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>"#
            }
            Self::Eye => {
                r#"<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>"#
            }
            Self::EyeOff => {
                r#"<path d="M10.733 5.076a10.744 10.744 0 0 1 11.205 6.575 1 1 0 0 1 0 .696 10.747 10.747 0 0 1-1.444 2.49"/><path d="M14.084 14.158a3 3 0 0 1-4.242-4.242"/><path d="M17.479 17.499a10.75 10.75 0 0 1-15.417-5.151 1 1 0 0 1 0-.696 10.75 10.75 0 0 1 4.446-5.143"/><path d="m2 2 20 20"/>"#
            }
            Self::Folder => {
                r#"<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>"#
            }
            Self::FolderPlus => {
                r#"<path d="M12 10v6"/><path d="M9 13h6"/><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>"#
            }
            Self::Globe => {
                r#"<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>"#
            }
            Self::Grid => {
                r#"<rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/>"#
            }
            Self::HardDrive => {
                r#"<line x1="22" x2="2" y1="12" y2="12"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/><line x1="6" x2="6.01" y1="16" y2="16"/><line x1="10" x2="10.01" y1="16" y2="16"/>"#
            }
            Self::Home => {
                r#"<path d="M15 21v-8a1 1 0 0 0-1-1h-4a1 1 0 0 0-1 1v8"/><path d="M3 10a2 2 0 0 1 .709-1.528l7-5.999a2 2 0 0 1 2.582 0l7 5.999A2 2 0 0 1 21 10v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>"#
            }
            Self::Image => {
                r#"<rect width="18" height="18" x="3" y="3" rx="2" ry="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/>"#
            }
            Self::Key => {
                r#"<path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/>"#
            }
            Self::Layers => {
                r#"<path d="m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z"/><path d="m22 17.65-9.17 4.16a2 2 0 0 1-1.66 0L2 17.65"/><path d="m22 12.65-9.17 4.16a2 2 0 0 1-1.66 0L2 12.65"/>"#
            }
            Self::LayoutGrid => {
                r#"<rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/>"#
            }
            Self::Lock => {
                r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>"#
            }
            Self::Maximize2 => {
                r#"<polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" x2="14" y1="3" y2="10"/><line x1="3" x2="10" y1="21" y2="14"/>"#
            }
            Self::Menu => {
                r#"<line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="18" y2="18"/>"#
            }
            Self::Minimize2 => {
                r#"<polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" x2="21" y1="10" y2="3"/><line x1="3" x2="10" y1="21" y2="14"/>"#
            }
            Self::Minus => r#"<path d="M5 12h14"/>"#,
            Self::Monitor => {
                r#"<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>"#
            }
            Self::Moon => r#"<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>"#,
            Self::MoreHorizontal => {
                r#"<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>"#
            }
            Self::Network => {
                r#"<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>"#
            }
            Self::Palette => {
                r#"<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/>"#
            }
            Self::Pause => {
                r#"<rect x="14" y="4" width="4" height="16" rx="1"/><rect x="6" y="4" width="4" height="16" rx="1"/>"#
            }
            Self::Play => r#"<polygon points="6 3 20 12 6 21 6 3"/>"#,
            Self::Plus => r#"<path d="M5 12h14"/><path d="M12 5v14"/>"#,
            Self::QrCode => {
                r#"<rect width="5" height="5" x="3" y="3" rx="1"/><rect width="5" height="5" x="16" y="3" rx="1"/><rect width="5" height="5" x="3" y="16" rx="1"/><path d="M21 16h-3a2 2 0 0 0-2 2v3"/><path d="M21 21v.01"/><path d="M12 7v3a2 2 0 0 1-2 2H7"/><path d="M3 12h.01"/><path d="M12 3h.01"/><path d="M12 16v.01"/><path d="M16 12h1"/><path d="M21 12v.01"/><path d="M12 21v-1"/>"#
            }
            Self::RefreshCw => {
                r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#
            }
            Self::RotateCcw => {
                r#"<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/>"#
            }
            Self::ScrollText => {
                r#"<path d="M15 12h-5"/><path d="M15 8h-5"/><path d="M19 17V5a2 2 0 0 0-2-2H4"/><path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"/>"#
            }
            Self::Search => r#"<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>"#,
            Self::Send => {
                r#"<path d="M14.536 21.686a.5.5 0 0 0 .937-.024l6.5-19a.496.496 0 0 0-.635-.635l-19 6.5a.5.5 0 0 0-.024.937l7.93 3.18a2 2 0 0 1 1.112 1.11z"/><path d="m21.854 2.147-10.94 10.939"/>"#
            }
            Self::Server => {
                r#"<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>"#
            }
            Self::Settings => {
                r#"<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>"#
            }
            Self::Shield => {
                r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>"#
            }
            Self::ShieldAlert => {
                r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>"#
            }
            Self::ShieldCheck => {
                r#"<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>"#
            }
            Self::Sliders => {
                r#"<line x1="21" x2="14" y1="4" y2="4"/><line x1="10" x2="3" y1="4" y2="4"/><line x1="21" x2="12" y1="12" y2="12"/><line x1="8" x2="3" y1="12" y2="12"/><line x1="21" x2="16" y1="20" y2="20"/><line x1="12" x2="3" y1="20" y2="20"/><line x1="14" x2="14" y1="2" y2="6"/><line x1="8" x2="8" y1="10" y2="14"/><line x1="16" x2="16" y1="18" y2="22"/>"#
            }
            Self::Sparkles => {
                r#"<path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"/><path d="M20 3v4"/><path d="M22 5h-4"/>"#
            }
            Self::Square => r#"<rect width="16" height="16" x="4" y="4" rx="2"/>"#,
            Self::Star => {
                r#"<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>"#
            }
            Self::Sun => {
                r#"<circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/>"#
            }
            Self::Terminal => {
                r#"<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>"#
            }
            Self::Trash2 => {
                r#"<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/><line x1="10" x2="10" y1="11" y2="17"/><line x1="14" x2="14" y1="11" y2="17"/>"#
            }
            Self::Unlock => {
                r#"<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>"#
            }
            Self::Upload => {
                r#"<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>"#
            }
            Self::Wifi => {
                r#"<path d="M12 20h.01"/><path d="M2 8.82a15 15 0 0 1 20 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/>"#
            }
            Self::X => r#"<path d="M18 6 6 18"/><path d="m6 6 12 12"/>"#,
        }
    }

    /// 组装完整 `<svg>` 文档字节（`stroke="#000"` 便于 GPUI 按 `text_color` 实时着色）。
    #[must_use]
    pub fn svg_document(self) -> String {
        format!(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#000000" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">{}</svg>"##,
            self.svg_body()
        )
    }
}

/// 便捷渲染指定尺寸与颜色的 Lucide SVG 图标元素。
pub fn icon(name: IconName, size_px: Pixels, color: Hsla) -> Svg {
    svg()
        .path(name.path())
        .size(size_px)
        .text_color(color)
        .flex_shrink_0()
}

/// 动态内存 SVG 槽位注册表（用于配对二维码等运行时矢量图形零落盘渲染）。
#[derive(Clone, Default)]
pub struct DynamicSvgRegistry {
    slots: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl DynamicSvgRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册或覆盖一个内存 SVG 资产路径（例如 `"qr/pairing-1.svg"`）。
    pub fn register_svg(&self, asset_path: impl Into<String>, svg_xml: impl Into<Vec<u8>>) {
        let mut guard = self.slots.write();
        // 限制动态槽位上限，防止反复刷新二维码引起内存泄漏
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(asset_path.into(), svg_xml.into());
    }

    /// 清除所有动态内存 SVG（如锁屏或退出访客模式时）。
    pub fn clear(&self) {
        self.slots.write().clear();
    }

    /// 使用 `qrcode` 生成标准透明底黑色模块 SVG 并注册至动态槽位，返回可供 `svg().path(...)` 使用的路径。
    pub fn register_qr_code(
        &self,
        slot_key: &str,
        payload: &str,
    ) -> std::result::Result<SharedString, String> {
        let svg_doc = render_qr_svg(payload)?;
        let path = format!("qr/{slot_key}.svg");
        self.register_svg(path.clone(), svg_doc.into_bytes());
        Ok(SharedString::from(path))
    }

    fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.slots.read().get(path).cloned()
    }
}

/// 使用 `qrcode` 将任意配对 URL 渲染为透明底、高对比度矢量 SVG 字符串。
pub fn render_qr_svg(payload: &str) -> std::result::Result<String, String> {
    if payload.trim().is_empty() {
        return Err("二维码内容不能为空".to_string());
    }
    let code = QrCode::new(payload.as_bytes()).map_err(|e| format!("生成二维码失败: {e}"))?;
    let xml = code
        .render::<qr_svg::Color<'_>>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(qr_svg::Color("#000000"))
        .light_color(qr_svg::Color("none"))
        .build();
    Ok(xml)
}

/// GPUI 资产源：零外部文件提供全套精简 Lucide 矢量图标与动态二维码 SVG。
pub struct OwnCoreAssetSource {
    static_icons: HashMap<&'static str, Vec<u8>>,
    dynamic_svgs: DynamicSvgRegistry,
}

impl OwnCoreAssetSource {
    #[must_use]
    pub fn new(dynamic_svgs: DynamicSvgRegistry) -> Self {
        let mut static_icons = HashMap::with_capacity(IconName::ALL.len());
        for &ic in IconName::ALL {
            static_icons.insert(ic.path(), ic.svg_document().into_bytes());
        }
        Self {
            static_icons,
            dynamic_svgs,
        }
    }
}

impl AssetSource for OwnCoreAssetSource {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if let Some(bytes) = self.static_icons.get(path) {
            return Ok(Some(Cow::Owned(bytes.clone())));
        }
        if let Some(bytes) = self.dynamic_svgs.get(path) {
            return Ok(Some(Cow::Owned(bytes)));
        }
        Ok(None)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let out = self
            .static_icons
            .keys()
            .filter(|k| k.starts_with(path))
            .map(|k| SharedString::from(*k))
            .collect();
        Ok(out)
    }
}

/// 检测字符串是否包含任何 Emoji 或常见符号表意字符（供视觉零 Emoji 验收测试使用）。
#[cfg(test)]
#[must_use]
pub fn contains_emoji(text: &str) -> bool {
    text.chars().any(|c| {
        let cp = c as u32;
        (0x1F300..=0x1FAFF).contains(&cp)
            || (0x2600..=0x27BF).contains(&cp)
            || matches!(cp, 0xFE0F | 0x200D)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_embedded_icons_are_valid_svgs_with_zero_emoji() {
        let dyn_reg = DynamicSvgRegistry::new();
        let assets = OwnCoreAssetSource::new(dyn_reg.clone());

        for &name in IconName::ALL {
            let path = name.path();
            assert!(!contains_emoji(path));
            let bytes = assets
                .load(path)
                .expect("asset load should not error")
                .expect("icon must exist in asset source");
            let xml = std::str::from_utf8(&bytes).expect("valid utf8 svg");
            assert!(xml.starts_with("<svg "));
            assert!(xml.ends_with("</svg>"));
            assert!(!contains_emoji(xml));
        }

        // 动态二维码生成与加载验证
        let qr_path = dyn_reg
            .register_qr_code("test-slot", "https://owncore.example/pair#p1.tok.pk")
            .expect("generate qr svg");
        let qr_bytes = assets
            .load(qr_path.as_ref())
            .expect("load qr")
            .expect("qr bytes present");
        let qr_xml = std::str::from_utf8(&qr_bytes).expect("utf8 qr");
        assert!(qr_xml.contains("<svg "));
        assert!(qr_xml.contains("<path"));
        assert!(!contains_emoji(qr_xml));
    }
}
