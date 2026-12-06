//! 右下角浮窗通知栈（高不透明度 >= 0.97 + 柔和投影，彻底杜绝底层透字，零 Emoji）。

use gpui::{App, Div, FontWeight, MouseButton, SharedString, Window, div, prelude::*, px};
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::state::ToastItem;
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{glass_floating_shadow, tone_colors};

/// 渲染右下角高清晰浮窗通知栈。
pub fn render_toast_stack(
    theme: &ResolvedTheme,
    toasts: &[ToastItem],
    on_dismiss: impl Fn(u64, &mut Window, &mut App) + Clone + 'static,
) -> Div {
    let mut stack = div()
        .absolute()
        .bottom(px(36.0))
        .right(px(16.0))
        .w(px(336.0))
        .flex()
        .flex_col()
        .gap(px(8.0));

    for item in toasts {
        let set = tone_colors(theme, item.tone);
        let ic = match item.tone {
            SemanticTone::Emerald => IconName::ShieldCheck,
            SemanticTone::Amber => IconName::AlertTriangle,
            SemanticTone::Rose => IconName::ShieldAlert,
            SemanticTone::Accent | SemanticTone::Violet | SemanticTone::Neutral => {
                IconName::Activity
            }
        };
        let id = item.id;
        let cb = on_dismiss.clone();

        stack = stack.child(
            div()
                .id(("toast-item", id as usize))
                .w_full()
                .flex_shrink_0()
                .p(px(12.0))
                .rounded(px(12.0))
                .bg(theme.modal_surface)
                .border_1()
                .border_color(set.border)
                .shadow(glass_floating_shadow(theme.is_dark))
                .flex()
                .items_start()
                .justify_between()
                .gap(px(9.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .items_start()
                        .gap(px(8.0))
                        .child(
                            div()
                                .mt(px(1.0))
                                .flex_shrink_0()
                                .child(icon(ic, px(15.0), set.fg)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child(SharedString::from(item.title.clone())),
                                )
                                .when_some(item.detail.clone(), |el, d| {
                                    el.child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(SharedString::from(d)),
                                    )
                                }),
                        ),
                )
                .child(
                    div()
                        .id(("toast-close", id as usize))
                        .p(px(2.0))
                        .rounded(px(5.0))
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            cb(id, window, cx);
                        })
                        .child(icon(IconName::X, px(12.5), theme.text_muted)),
                ),
        );
    }

    stack
}
