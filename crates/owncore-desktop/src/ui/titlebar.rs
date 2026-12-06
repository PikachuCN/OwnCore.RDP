//! 40px 极简液态玻璃无边框标题栏：
//! 左侧：几何品牌标 + `OwnCore.RDP` + 单枚精简状态胶囊；
//! 右侧：一键明暗切换图标按钮 + `菜单` 二级菜单按钮 + 原生最小化/最大化/关闭三键。

use gpui::{App, Div, FontWeight, MouseButton, Window, WindowControlArea, div, prelude::*, px};
use owncore_protocol::VaultRuntimeMode;
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::platform::toggle_main_window_maximize;
use crate::state::{DesktopState, ToolbarMenu, format_countdown};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{ButtonSize, ButtonVariant, badge, button};

/// 渲染 40px 唯一常驻液态玻璃无边框标题栏。
#[allow(clippy::too_many_arguments)]
pub fn render_titlebar(
    theme: &ResolvedTheme,
    state: &DesktopState,
    window: &Window,
    on_toggle_theme: impl Fn(&mut Window, &mut App) + 'static,
    on_toggle_top_menu: impl Fn(&mut Window, &mut App) + 'static,
    on_open_sessions: impl Fn(&mut Window, &mut App) + 'static,
    on_request_close: impl Fn(&mut Window, &mut App) + 'static,
) -> Div {
    let (status_label, status_tone) = if !state.vault.is_unlocked() {
        ("等待扫码配对".to_string(), SemanticTone::Amber)
    } else {
        match state.vault.mode() {
            VaultRuntimeMode::CloudSession => {
                if let Some(rem) = state.session_remaining_secs() {
                    (
                        format!("已配对 · {}", format_countdown(rem)),
                        SemanticTone::Emerald,
                    )
                } else {
                    ("已配对".to_string(), SemanticTone::Emerald)
                }
            }
            VaultRuntimeMode::LocalOffline => ("本地离线库".to_string(), SemanticTone::Accent),
            VaultRuntimeMode::GuestZeroDisk => ("访客零落地".to_string(), SemanticTone::Violet),
        }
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
        // 顶部 1px 镜面高光（失焦自动调暗）
        .child(
            div()
                .absolute()
                .top_0()
                .left_0()
                .right_0()
                .h(px(1.0))
                .bg(theme.specular_titlebar),
        )
        // 左侧品牌 + 单枚状态胶囊 + 窗口拖拽区
        .child(
            div()
                .id("titlebar-drag-region")
                .flex_1()
                .h_full()
                .px(px(14.0))
                .flex()
                .items_center()
                .gap(px(9.0))
                .window_control_area(WindowControlArea::Drag)
                .child(
                    div()
                        .w(px(22.0))
                        .h(px(22.0))
                        .rounded(px(7.0))
                        .bg(theme.accent.solid_fill)
                        .flex()
                        .items_center()
                        .justify_center()
                        .flex_shrink_0()
                        .child(icon(
                            IconName::ShieldCheck,
                            px(13.0),
                            theme.accent.text_on_solid,
                        )),
                )
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child("OwnCore.RDP"),
                )
                .child(badge(theme, status_label, status_tone, true))
                .when(state.broadcast_state.active, |el| {
                    el.child(
                        div()
                            .id("titlebar-bcast-pill")
                            .cursor_pointer()
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                on_open_sessions(w, cx);
                            })
                            .child(badge(
                                theme,
                                "群控广播中 (Ctrl+Alt+Pause)",
                                SemanticTone::Rose,
                                true,
                            )),
                    )
                }),
        )
        // 右侧明暗切换 + 菜单入口 + 原生三键
        .child(
            div()
                .h_full()
                .flex()
                .items_center()
                .gap(px(4.0))
                .child(
                    button(
                        "titlebar-theme-toggle",
                        theme,
                        "",
                        Some(if theme.is_dark {
                            IconName::Sun
                        } else {
                            IconName::Moon
                        }),
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cx.stop_propagation();
                        on_toggle_theme(w, cx);
                    }),
                )
                .child(
                    div().mr(px(6.0)).child(
                        button(
                            "titlebar-menu-btn",
                            theme,
                            "菜单",
                            Some(IconName::Menu),
                            if state.open_menu == ToolbarMenu::TopMenu {
                                ButtonVariant::Secondary
                            } else {
                                ButtonVariant::Ghost
                            },
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cx.stop_propagation();
                                on_toggle_top_menu(w, cx);
                            },
                        ),
                    ),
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
