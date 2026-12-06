//! 38px 无边框自绘标题栏（拖拽区、品牌图标、版本胶囊、2FA/运行态胶囊、失焦镜面高光调暗与原生三键）。

use gpui::{App, Div, FontWeight, MouseButton, Window, WindowControlArea, div, prelude::*, px};
use owncore_protocol::VaultRuntimeMode;
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::platform::toggle_main_window_maximize;
use crate::state::{DesktopState, format_countdown};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::badge;

/// 渲染 38px 无边框自绘标题栏。
pub fn render_titlebar(
    theme: &ResolvedTheme,
    state: &DesktopState,
    window: &Window,
    on_open_security: impl Fn(&mut Window, &mut App) + 'static,
    on_request_close: impl Fn(&mut Window, &mut App) + 'static,
) -> Div {
    let active_sessions = state
        .sessions
        .iter()
        .filter(|s| s.state.is_active())
        .count();

    let (mode_label, mode_tone) = match state.vault.mode() {
        VaultRuntimeMode::CloudSession => ("云端会话", SemanticTone::Accent),
        VaultRuntimeMode::LocalOffline => ("本地加密库", SemanticTone::Emerald),
        VaultRuntimeMode::GuestZeroDisk => ("访客零落地", SemanticTone::Amber),
    };

    let (auth_label, auth_tone) = if !state.vault.is_unlocked() {
        ("已锁定".to_string(), SemanticTone::Rose)
    } else if let Some(rem) = state.session_remaining_secs() {
        (
            format!("2FA {}", format_countdown(rem)),
            SemanticTone::Emerald,
        )
    } else {
        ("已解锁".to_string(), SemanticTone::Emerald)
    };

    let is_max = window.is_maximized();
    let close_hover_bg = theme.rose.solid_fill;
    let close_hover_fg = theme.rose.text_on_solid;
    let ctrl_hover_bg = theme.inset_bg_hover;

    div()
        .relative()
        .w_full()
        .h(px(theme.titlebar_height_px))
        .flex_shrink_0()
        .bg(theme.titlebar_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .justify_between()
        // 顶部 1px 镜面高光（窗口失焦时随 `ResolvedTheme::specular_titlebar` 自动调暗）
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .right_0()
                .h(px(1.0))
                .bg(theme.specular_titlebar),
        )
        // 左侧品牌 + 拖拽区域
        .child(
            div()
                .id("titlebar-drag-region")
                .flex_1()
                .h_full()
                .px(px(12.0))
                .flex()
                .items_center()
                .gap(px(8.0))
                .window_control_area(WindowControlArea::Drag)
                .child(
                    div()
                        .w(px(22.0))
                        .h(px(22.0))
                        .rounded(px(6.5))
                        .bg(theme.accent.solid_fill)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(
                            IconName::ShieldCheck,
                            px(13.0),
                            theme.accent.text_on_solid,
                        )),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child("OwnCore.RDP"),
                )
                .child(badge(
                    theme,
                    format!("v{}", env!("CARGO_PKG_VERSION")),
                    SemanticTone::Neutral,
                    false,
                ))
                .child(badge(theme, mode_label, mode_tone, true))
                .when(active_sessions > 0, |el| {
                    el.child(badge(
                        theme,
                        format!("活跃会话 {active_sessions}"),
                        SemanticTone::Violet,
                        true,
                    ))
                })
                .when(state.broadcast_state.active, |el| {
                    el.child(badge(
                        theme,
                        "群控广播中 (Ctrl+Alt+Pause 熔断)",
                        SemanticTone::Rose,
                        true,
                    ))
                })
                .when(state.privacy_mode, |el| {
                    el.child(badge(theme, "隐私脱敏", SemanticTone::Amber, false))
                }),
        )
        // 右侧 2FA 胶囊与原生窗口三键
        .child(
            div()
                .h_full()
                .flex()
                .items_center()
                .child(
                    div()
                        .id("titlebar-2fa-pill")
                        .mr(px(8.0))
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_open_security(window, cx);
                        })
                        .child(badge(theme, auth_label, auth_tone, true)),
                )
                // 最小化
                .child(
                    div()
                        .id("titlebar-btn-min")
                        .w(px(42.0))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .hover(move |s| s.bg(ctrl_hover_bg))
                        .on_mouse_down(MouseButton::Left, |_, window, _| {
                            window.minimize_window();
                        })
                        .child(icon(IconName::Minus, px(13.5), theme.text_secondary)),
                )
                // 最大化 / 还原
                .child(
                    div()
                        .id("titlebar-btn-max")
                        .w(px(42.0))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .hover(move |s| s.bg(ctrl_hover_bg))
                        .on_mouse_down(MouseButton::Left, |_, _, _| {
                            toggle_main_window_maximize();
                        })
                        .child(icon(
                            if is_max {
                                IconName::Minimize2
                            } else {
                                IconName::Maximize2
                            },
                            px(12.5),
                            theme.text_secondary,
                        )),
                )
                // 关闭
                .child(
                    div()
                        .id("titlebar-btn-close")
                        .w(px(44.0))
                        .h_full()
                        .flex()
                        .items_center()
                        .justify_center()
                        .cursor_pointer()
                        .hover(move |s| s.bg(close_hover_bg).text_color(close_hover_fg))
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_request_close(window, cx);
                        })
                        .child(icon(IconName::X, px(14.0), theme.text_secondary)),
                ),
        )
}
