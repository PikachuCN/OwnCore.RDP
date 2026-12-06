//! OwnCore.RDP Windows 桌面客户端主程序入口（纯 Rust GPUI + IronRDP + 液态玻璃皮肤引擎）。
//!
//! 启动管线：
//! 1. 安装全客户端单一纯 Rust `rustls + ring` 密码学提供器；
//! 2. 获取 Windows 单实例互斥锁（若已有实例运行则唤醒既有窗口后立即退出）；
//! 3. 初始化零写盘结构化内存环形日志收集层（供底部日志抽屉检索，绝不记录凭据）；
//! 4. 挂载零外部文件 Lucide SVG 图标与动态二维码 `OwnCoreAssetSource`；
//! 5. 注册全局快捷键并以 38px 无边框液态玻璃窗口启动 `OwnCoreApp`。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod layout;
mod logging;
mod platform;
mod state;
mod ui;
mod views;

use gpui::{
    App, Application, Bounds, SharedString, TitlebarOptions, WindowBackgroundAppearance,
    WindowBounds, WindowOptions, prelude::*, px, size,
};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::app::{OwnCoreApp, main_window_title, register_global_keybindings};
use crate::logging::{LogLevel, RingLogLayer, StructuredLogStore};
use crate::platform::{SingleInstanceGuard, query_dwm_support};
use crate::ui::icons::{DynamicSvgRegistry, OwnCoreAssetSource};

fn main() {
    // 1. 锁定纯 Rust `ring` TLS 提供器，遵守单栈瘦身红线
    owncore_proxy::ensure_rustls_ring_provider();

    // 2. 单实例互斥锁检测（二次启动自动唤醒既有窗口并退出）
    let _single_instance = match SingleInstanceGuard::acquire_or_wake_existing() {
        Some(guard) => guard,
        None => return,
    };

    // 3. 初始化结构化内存环形日志层（不写盘，严格保护公共机访客零落地）
    let log_store = StructuredLogStore::default();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(RingLogLayer::new(log_store.clone()))
        .try_init();

    log_store.push(
        LogLevel::Info,
        "owncore::desktop",
        format!(
            "OwnCore.RDP v{} 启动（Win32 Build {}，DWM 液态玻璃支持: {}）",
            env!("CARGO_PKG_VERSION"),
            query_dwm_support().os_build,
            query_dwm_support().supports_backdrop_material
        ),
    );

    // 4. 装配零外部文件精简 SVG 图标与动态二维码资产源
    let dynamic_svgs = DynamicSvgRegistry::new();
    let assets = OwnCoreAssetSource::new(dynamic_svgs.clone());

    // 5. 启动 GPUI 应用并打开无边框液态玻璃主窗口
    Application::new()
        .with_assets(assets)
        .run(move |cx: &mut App| {
            register_global_keybindings(cx);

            let bounds = Bounds::centered(None, size(px(1340.0), px(840.0)), cx);
            let dwm = query_dwm_support();
            let window_background = if dwm.supports_backdrop_material {
                WindowBackgroundAppearance::Transparent
            } else {
                WindowBackgroundAppearance::Opaque
            };

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(SharedString::from(main_window_title())),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                window_background,
                focus: true,
                show: true,
                ..Default::default()
            };

            let log_for_win = log_store.clone();
            let svgs_for_win = dynamic_svgs.clone();
            let _ = cx.open_window(options, move |window, cx| {
                cx.new(|cx| OwnCoreApp::new(log_for_win, svgs_for_win, window, cx))
            });
        });
}
