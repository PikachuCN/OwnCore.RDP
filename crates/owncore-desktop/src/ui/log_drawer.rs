//! 底部可折叠结构化运行日志抽屉（实时脱敏、级别过滤、关键词搜索与一键清空）。

use gpui::{App, Div, Entity, FontWeight, MouseButton, SharedString, Window, div, prelude::*, px};
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::logging::LogLevel;
use crate::state::DesktopState;
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{ButtonSize, ButtonVariant, TabularNumsExt, badge, button};
use crate::ui::text_input::TextInput;

/// 渲染底部可折叠结构化日志抽屉。
pub fn render_log_drawer(
    theme: &ResolvedTheme,
    state: &DesktopState,
    search_input: &Entity<TextInput>,
    query: &str,
    on_set_level: impl Fn(Option<LogLevel>, &mut Window, &mut App) + Clone + 'static,
    on_clear: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + 'static,
) -> Div {
    let entries = state
        .log_store
        .snapshot_filtered(state.log_filter_level, query);

    let level_chips: [(Option<LogLevel>, &'static str); 4] = [
        (None, "全部"),
        (Some(LogLevel::Info), "INFO+"),
        (Some(LogLevel::Warn), "WARN+"),
        (Some(LogLevel::Error), "ERROR"),
    ];

    let mut chip_row = div().flex().items_center().gap(px(4.0));
    for (idx, (lvl, lbl)) in level_chips.into_iter().enumerate() {
        let active = state.log_filter_level == lvl;
        let cb = on_set_level.clone();
        chip_row = chip_row.child(
            button(
                ("log-lvl-chip", idx),
                theme,
                lbl,
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Ghost
                },
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                cb(lvl, window, cx);
            }),
        );
    }

    let mut rows = div()
        .id("log-drawer-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .px(px(12.0))
        .py(px(6.0))
        .flex()
        .flex_col()
        .gap(px(3.0));

    if entries.is_empty() {
        rows = rows.child(
            div()
                .py(px(20.0))
                .text_center()
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("当前筛选条件下暂无运行日志"),
        );
    } else {
        for entry in entries.iter().rev().take(120) {
            let tone = match entry.level {
                LogLevel::Error => SemanticTone::Rose,
                LogLevel::Warn => SemanticTone::Amber,
                LogLevel::Info => SemanticTone::Accent,
                LogLevel::Debug | LogLevel::Trace => SemanticTone::Neutral,
            };
            rows = rows.child(
                div()
                    .w_full()
                    .px(px(8.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(theme.inset_bg)
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .tabular_nums()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .flex_shrink_0()
                            .child(SharedString::from(entry.timestamp.clone())),
                    )
                    .child(badge(theme, entry.level.label(), tone, false))
                    .child(
                        div()
                            .w(px(140.0))
                            .flex_shrink_0()
                            .overflow_hidden()
                            .font_family(theme.fonts.mono_family.clone())
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child(SharedString::from(entry.target.clone())),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(11.5))
                            .text_color(theme.text_primary)
                            .child(SharedString::from(entry.message.clone())),
                    ),
            );
        }
    }

    div()
        .w_full()
        .h(px(210.0))
        .flex_shrink_0()
        .bg(theme.modal_surface)
        .border_t_1()
        .border_color(theme.border_strong)
        .flex()
        .flex_col()
        .child(
            div()
                .w_full()
                .px(px(12.0))
                .py(px(7.0))
                .border_b_1()
                .border_color(theme.border_hairline)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(icon(IconName::ScrollText, px(14.0), theme.accent.fg))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child("结构化运行日志（内存脱敏）"),
                        )
                        .child(chip_row),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(div().w(px(190.0)).child(search_input.clone()))
                        .child(
                            button(
                                "log-drawer-clear",
                                theme,
                                "清空",
                                Some(IconName::Trash2),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_clear(window, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                "log-drawer-close",
                                theme,
                                "",
                                Some(IconName::X),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_close(window, cx);
                                },
                            ),
                        ),
                ),
        )
        .child(rows)
}
