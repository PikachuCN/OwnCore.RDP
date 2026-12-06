//! 224px 液态玻璃左侧导航栏（顶部 `Ctrl+K` 命令入口、6 大业务导航 + 3px 强调蓝条与等宽计数、底部快捷控制条）。

use gpui::{Div, FontWeight, MouseButton, SharedString, div, prelude::*, px};
use owncore_skin::ResolvedTheme;

use crate::state::{DesktopState, NavTab};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::TabularNumsExt;

use crate::ui::{UiAction, UiCallback};

/// 侧边栏回调函数集合。
pub struct SidebarActions {
    pub on_select_tab: UiCallback<NavTab>,
    pub on_open_command_palette: UiAction,
    pub on_toggle_privacy: UiAction,
    pub on_toggle_theme: UiAction,
    pub on_lock_vault: UiAction,
    pub on_toggle_studio: UiAction,
    pub on_toggle_logs: UiAction,
}

fn nav_icon(tab: NavTab) -> IconName {
    match tab {
        NavTab::Dashboard => IconName::Home,
        NavTab::Hosts => IconName::Server,
        NavTab::Sessions => IconName::Monitor,
        NavTab::Proxies => IconName::Network,
        NavTab::Security => IconName::ShieldCheck,
        NavTab::Settings => IconName::Settings,
    }
}

/// 渲染 224px 液态玻璃左侧导航栏。
pub fn render_sidebar(theme: &ResolvedTheme, state: &DesktopState, actions: SidebarActions) -> Div {
    let host_count = state.vault.hosts().map_or(0, |m| m.len());
    let session_count = state
        .sessions
        .iter()
        .filter(|s| s.state.is_active())
        .count();
    let proxy_count = state.vault.proxies().map_or(0, |m| m.len());
    let log_count = state.log_store.len();

    let on_select = std::rc::Rc::new(actions.on_select_tab);
    let on_open_cp = actions.on_open_command_palette;
    let on_privacy = actions.on_toggle_privacy;
    let on_theme = actions.on_toggle_theme;
    let on_lock = actions.on_lock_vault;
    let on_studio = actions.on_toggle_studio;
    let on_logs = actions.on_toggle_logs;

    let mut nav_list = div().flex_1().flex().flex_col().gap(px(3.0)).px(px(10.0));

    for (idx, &tab) in NavTab::ALL.iter().enumerate() {
        let active = state.active_tab == tab;
        let count_opt = match tab {
            NavTab::Hosts if host_count > 0 => Some(host_count),
            NavTab::Sessions if session_count > 0 => Some(session_count),
            NavTab::Proxies if proxy_count > 0 => Some(proxy_count),
            _ => None,
        };

        let fg = if active {
            theme.text_primary
        } else {
            theme.text_secondary
        };
        let ic_color = if active {
            theme.accent.fg
        } else {
            theme.text_muted
        };
        let hover_bg = theme.inset_bg_hover;
        let select_cb = std::rc::Rc::clone(&on_select);

        nav_list = nav_list.child(
            div()
                .id(("sidebar-nav", idx))
                .relative()
                .w_full()
                .h(px(34.0))
                .px(px(10.0))
                .rounded(px(9.0))
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .when(active, |el| {
                    el.bg(theme.row_selected)
                        .border_1()
                        .border_color(theme.accent.border)
                })
                .when(!active, |el| el.hover(move |s| s.bg(hover_bg)))
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    select_cb(tab, window, cx);
                })
                // 左侧 3px 强调蓝条
                .when(active, |el| {
                    el.child(
                        div()
                            .absolute()
                            .left(px(0.0))
                            .top(px(7.0))
                            .bottom(px(7.0))
                            .w(px(3.0))
                            .rounded_r(px(3.0))
                            .bg(theme.accent.solid_fill),
                    )
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(9.0))
                        .child(icon(nav_icon(tab), px(15.0), ic_color))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(if active {
                                    FontWeight::SEMIBOLD
                                } else {
                                    FontWeight::MEDIUM
                                })
                                .text_color(fg)
                                .child(tab.label_zh()),
                        ),
                )
                .when_some(count_opt, |el, cnt| {
                    el.child(
                        div()
                            .px(px(6.0))
                            .py(px(1.5))
                            .rounded(px(999.0))
                            .bg(if active {
                                theme.accent.bg
                            } else {
                                theme.inset_bg
                            })
                            .font_family(theme.fonts.mono_family.clone())
                            .tabular_nums()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(if active {
                                theme.accent.fg
                            } else {
                                theme.text_muted
                            })
                            .child(cnt.to_string()),
                    )
                }),
        );
    }

    let hover_bg = theme.inset_bg_hover;
    let quick_btn = |id: &'static str, ic: IconName, active: bool, label: &'static str| {
        let fg = if active {
            theme.accent.fg
        } else {
            theme.text_secondary
        };
        div()
            .id(id)
            .flex_1()
            .h(px(30.0))
            .px(px(6.0))
            .rounded(px(8.0))
            .border_1()
            .border_color(if active {
                theme.accent.border
            } else {
                theme.border_subtle
            })
            .bg(if active {
                theme.accent.bg
            } else {
                theme.inset_bg
            })
            .flex()
            .items_center()
            .justify_center()
            .gap(px(4.0))
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .child(icon(ic, px(13.0), fg))
            .child(
                div()
                    .text_size(px(11.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(fg)
                    .child(label),
            )
    };

    div()
        .w(px(224.0))
        .h_full()
        .flex_shrink_0()
        .bg(theme.sidebar_bg)
        .border_r_1()
        .border_color(theme.border_hairline)
        .flex()
        .flex_col()
        .py(px(10.0))
        .gap(px(10.0))
        // 顶部 Ctrl+K 快捷命令面板入口
        .child(
            div().px(px(10.0)).child(
                div()
                    .id("sidebar-cmd-palette-trigger")
                    .w_full()
                    .h(px(32.0))
                    .px(px(10.0))
                    .rounded(px(9.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .items_center()
                    .justify_between()
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        on_open_cp(window, cx);
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(7.0))
                            .child(icon(IconName::Search, px(13.0), theme.text_muted))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_muted)
                                    .child("搜索主机或命令"),
                            ),
                    )
                    .child(
                        div()
                            .px(px(5.0))
                            .py(px(1.0))
                            .rounded(px(5.0))
                            .bg(theme.card_subtle_bg)
                            .border_1()
                            .border_color(theme.border_subtle)
                            .font_family(theme.fonts.mono_family.clone())
                            .tabular_nums()
                            .text_size(px(10.0))
                            .text_color(theme.text_muted)
                            .child("Ctrl K"),
                    ),
            ),
        )
        // 6 大业务导航
        .child(nav_list)
        // 底部状态与快捷操作区
        .child(
            div()
                .w_full()
                .px(px(10.0))
                .pt(px(8.0))
                .border_t_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .justify_between()
                        .px(px(4.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(div().w(px(6.0)).h(px(6.0)).rounded(px(99.0)).bg(
                                    if state.vault.is_unlocked() {
                                        theme.emerald.fg
                                    } else {
                                        theme.rose.fg
                                    },
                                ))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child(if state.vault.is_unlocked() {
                                            "保险库已解锁"
                                        } else {
                                            "保险库已锁定"
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .font_family(theme.fonts.mono_family.clone())
                                .tabular_nums()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(SharedString::from(format!("日志 {log_count}"))),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(
                            quick_btn(
                                "sidebar-btn-privacy",
                                if state.privacy_mode {
                                    IconName::EyeOff
                                } else {
                                    IconName::Eye
                                },
                                state.privacy_mode,
                                "隐私",
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_privacy(window, cx);
                                },
                            ),
                        )
                        .child(
                            quick_btn(
                                "sidebar-btn-theme",
                                if state.is_dark() {
                                    IconName::Sun
                                } else {
                                    IconName::Moon
                                },
                                false,
                                if state.is_dark() { "浅色" } else { "深色" },
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_theme(window, cx);
                                },
                            ),
                        )
                        .child(
                            quick_btn(
                                "sidebar-btn-lock",
                                IconName::Lock,
                                !state.vault.is_unlocked(),
                                "锁定",
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_lock(window, cx);
                                },
                            ),
                        ),
                )
                .child(
                    div()
                        .w_full()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(
                            quick_btn(
                                "sidebar-btn-studio",
                                IconName::Palette,
                                state.appearance_studio_open,
                                "外观工坊",
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_studio(window, cx);
                                },
                            ),
                        )
                        .child(
                            quick_btn(
                                "sidebar-btn-logs",
                                IconName::ScrollText,
                                state.log_drawer_open,
                                "运行日志",
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_logs(window, cx);
                                },
                            ),
                        ),
                ),
        )
}
