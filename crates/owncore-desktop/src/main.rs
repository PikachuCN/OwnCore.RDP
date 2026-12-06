//! OwnCore.RDP Windows 桌面端主程序入口（GPUI + 纯 Rust IronRDP + 液态玻璃皮肤引擎）。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use gpui::{
    App, Application, Bounds, Context, Window, WindowBounds, WindowOptions, div, prelude::*, px,
    rgb, size,
};
use tracing_subscriber::EnvFilter;

struct BootstrapView;

impl Render for BootstrapView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .size_full()
            .bg(rgb(0x09090b))
            .text_color(rgb(0xf4f4f5))
            .child("OwnCore.RDP")
    }
}

fn install_tls_provider() {
    // 刻意锁定纯 Rust `ring` 提供器以保持客户端单栈小体积并避免 aws-lc-rs 构建膨胀
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn main() {
    install_tls_provider();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    Application::new().run(|cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1280.0), px(800.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            ..Default::default()
        };
        let _ = cx.open_window(options, |_window, cx| cx.new(|_| BootstrapView));
    });
}
