//! ClashTest 视觉美学 12 个统一精简基础原语（纯 GPUI 原生实现，零重型组件库、零 Emoji）。
//!
//! 完整清单：
//! 1. [`surface_card`]（`SurfaceCard`）
//! 2. [`page_header`]（`PageHeader`）
//! 3. [`section_header`]（`SectionHeader`）
//! 4. [`button`]（`Button`，5 变体 × 3 档尺寸）
//! 5. [`toggle_switch`]（`ToggleSwitch`）
//! 6. [`segmented_control`]（`SegmentedControl`）
//! 7. [`kpi_tile`]（`KpiTile`，强制 `tnum` 等宽数字）
//! 8. [`badge`]（`Badge`，6 档语义色）
//! 9. [`checkbox`]（`CheckBox`，三态 + Shift 范围选）
//! 10. [`setting_row`]（`SettingRow`）
//! 11. [`range_slider`]（`RangeSlider`，60fps 实时交互滑块）
//! 12. [`empty_state`]（`EmptyState`）

use std::sync::Arc;

use gpui::{
    AnyElement, App, BoxShadow, Div, ElementId, FontFallbacks, FontFeatures, FontWeight, Hsla,
    MouseButton, MouseDownEvent, Pixels, SharedString, Stateful, Styled, Window, div, point,
    prelude::*, px,
};
use owncore_protocol::HostMark;
use owncore_skin::{ResolvedTheme, SemanticColorSet, SemanticTone, rgba_u8};

use super::icons::{IconName, icon};

/// 为任意 GPUI `Styled` 元素开启 OpenType `tnum` 等宽数字特性（防止端口/延迟/计数刷新抖动）。
pub trait TabularNumsExt: Styled + Sized {
    fn tabular_nums(mut self) -> Self {
        self.text_style()
            .get_or_insert_with(Default::default)
            .font_features = Some(FontFeatures(Arc::new(vec![("tnum".to_string(), 1)])));
        self
    }
}

impl<T: Styled + Sized> TabularNumsExt for T {}

/// 为任意 GPUI `Styled` 元素挂载显式回退字体栈（确保 DirectWrite 按序命中原生中文字体而非宋体）。
pub trait FontFallbacksExt: Styled + Sized {
    fn font_fallbacks(mut self, fallbacks: FontFallbacks) -> Self {
        self.text_style()
            .get_or_insert_with(Default::default)
            .font_fallbacks = Some(fallbacks);
        self
    }
}

impl<T: Styled + Sized> FontFallbacksExt for T {}

/// 5 档主机彩色视觉标记颜色映射（对齐 ClashTest 语义微彩）。
#[must_use]
pub fn host_mark_color(theme: &ResolvedTheme, mark: HostMark) -> Hsla {
    match mark {
        HostMark::Amber => theme.amber.fg,
        HostMark::Emerald => theme.emerald.fg,
        HostMark::Sky => theme.accent.fg,
        HostMark::Rose => theme.rose.fg,
        HostMark::Violet => theme.violet.fg,
    }
}

/// 按语义色枚获取对应前景色、底色与边框集合。
#[must_use]
pub fn tone_colors(theme: &ResolvedTheme, tone: SemanticTone) -> SemanticColorSet {
    match tone {
        SemanticTone::Neutral => theme.neutral,
        SemanticTone::Accent => theme.accent,
        SemanticTone::Emerald => theme.emerald,
        SemanticTone::Amber => theme.amber,
        SemanticTone::Rose => theme.rose,
        SemanticTone::Violet => theme.violet,
    }
}

// ============================================================================
// 1. SurfaceCard
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SurfacePadding {
    None,
    Sm,
    #[default]
    Md,
    Lg,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SurfaceTone {
    #[default]
    Default,
    Subtle,
    Accent,
    Success,
    Warning,
    Danger,
}

/// 液态玻璃常规卡片柔和投影（层次通透、轻盈悬浮感）。
#[must_use]
pub fn glass_card_shadow(is_dark: bool) -> Vec<BoxShadow> {
    if is_dark {
        vec![
            BoxShadow {
                color: rgba_u8(0, 0, 0, 0.34),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(24.0),
                spread_radius: px(-4.0),
            },
            BoxShadow {
                color: rgba_u8(0, 0, 0, 0.22),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
            },
        ]
    } else {
        vec![
            BoxShadow {
                color: rgba_u8(15, 23, 42, 0.07),
                offset: point(px(0.0), px(10.0)),
                blur_radius: px(28.0),
                spread_radius: px(-6.0),
            },
            BoxShadow {
                color: rgba_u8(15, 23, 42, 0.04),
                offset: point(px(0.0), px(2.0)),
                blur_radius: px(6.0),
                spread_radius: px(0.0),
            },
        ]
    }
}

/// 液态玻璃主浮卡 / 二级下拉菜单 / 弹窗 / Toast 的高层次柔和投影。
#[must_use]
pub fn glass_floating_shadow(is_dark: bool) -> Vec<BoxShadow> {
    if is_dark {
        vec![
            BoxShadow {
                color: rgba_u8(0, 0, 0, 0.52),
                offset: point(px(0.0), px(18.0)),
                blur_radius: px(42.0),
                spread_radius: px(-8.0),
            },
            BoxShadow {
                color: rgba_u8(0, 0, 0, 0.28),
                offset: point(px(0.0), px(4.0)),
                blur_radius: px(12.0),
                spread_radius: px(0.0),
            },
        ]
    } else {
        vec![
            BoxShadow {
                color: rgba_u8(15, 23, 42, 0.13),
                offset: point(px(0.0), px(18.0)),
                blur_radius: px(44.0),
                spread_radius: px(-8.0),
            },
            BoxShadow {
                color: rgba_u8(15, 23, 42, 0.06),
                offset: point(px(0.0), px(4.0)),
                blur_radius: px(12.0),
                spread_radius: px(0.0),
            },
        ]
    }
}

/// 原语 1：液态玻璃卡片容器（1px Hairline 描边 + 顶部 1px 镜面高光 + 柔和投影 + `flex_shrink_0` 杜绝纵向挤压裁切）。
pub fn surface_card(theme: &ResolvedTheme, padding: SurfacePadding, tone: SurfaceTone) -> Div {
    let (bg, border) = match tone {
        SurfaceTone::Default => (theme.card_bg, theme.border_hairline),
        SurfaceTone::Subtle => (theme.card_subtle_bg, theme.border_subtle),
        SurfaceTone::Accent => (theme.accent.bg, theme.accent.border),
        SurfaceTone::Success => (theme.emerald.bg, theme.emerald.border),
        SurfaceTone::Warning => (theme.amber.bg, theme.amber.border),
        SurfaceTone::Danger => (theme.rose.bg, theme.rose.border),
    };

    let pad = match padding {
        SurfacePadding::None => px(0.0),
        SurfacePadding::Sm => px(12.0),
        SurfacePadding::Md => px(16.0),
        SurfacePadding::Lg => px(20.0),
    };

    div()
        .relative()
        .flex()
        .flex_col()
        .flex_shrink_0()
        .rounded(px(theme.card_radius_px))
        .bg(bg)
        .border_1()
        .border_color(border)
        .shadow(glass_card_shadow(theme.is_dark))
        .child(
            // 顶部 1px 镜面高光条（窗口失焦时随 ResolvedTheme 自动调暗）
            div()
                .absolute()
                .top_0()
                .left(px(14.0))
                .right(px(14.0))
                .h(px(1.0))
                .bg(theme.specular_top),
        )
        .p(pad)
}

// ============================================================================
// 2. PageHeader
// ============================================================================

/// 原语 2：页面顶栏（可选步骤号徽章 + 标题 + 副标题 + 元信息 + 右侧操作组）。
#[allow(dead_code)]
pub fn page_header(
    theme: &ResolvedTheme,
    title: impl Into<SharedString>,
    description: Option<SharedString>,
    step: Option<SharedString>,
    meta: Vec<AnyElement>,
    actions: Vec<AnyElement>,
) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_start()
        .justify_between()
        .gap(px(12.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.0))
                        .when_some(step, |el, step_text| {
                            el.child(
                                div()
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(6.0))
                                    .bg(theme.inset_bg)
                                    .border_1()
                                    .border_color(theme.border_hairline)
                                    .font_family(theme.fonts.mono_family.clone())
                                    .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                    .tabular_nums()
                                    .text_size(px(10.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_muted)
                                    .child(step_text),
                            )
                        })
                        .child(
                            div()
                                .text_size(px(20.0))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child(title.into()),
                        )
                        .children(meta),
                )
                .when_some(description, |el, desc| {
                    el.child(
                        div()
                            .text_size(px(12.5))
                            .text_color(theme.text_muted)
                            .child(desc),
                    )
                }),
        )
        .when(!actions.is_empty(), |el| {
            el.child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .children(actions),
            )
        })
}

// ============================================================================
// 3. SectionHeader
// ============================================================================

/// 原语 3：卡片区块小标题栏（图标框 + 标题 + 副说明 + 右侧扩展区）。
#[allow(dead_code)]
pub fn section_header(
    theme: &ResolvedTheme,
    icon_name: Option<IconName>,
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    right: Option<AnyElement>,
) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(8.0))
                .when_some(icon_name, |el, ic| {
                    el.child(
                        div()
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(8.0))
                            .bg(theme.inset_bg)
                            .border_1()
                            .border_color(theme.border_hairline)
                            .flex()
                            .items_center()
                            .justify_center()
                            .flex_shrink_0()
                            .child(icon(ic, px(14.0), theme.text_secondary)),
                    )
                })
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(13.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child(title.into()),
                        )
                        .when_some(subtitle, |el, sub| {
                            el.child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child(sub),
                            )
                        }),
                ),
        )
        .when_some(right, |el, r| el.child(div().flex_shrink_0().child(r)))
}

// ============================================================================
// 4. Button（5 变体 × 3 档尺寸）
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Accent,
    #[default]
    Secondary,
    Ghost,
    Danger,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ButtonSize {
    Xs,
    #[default]
    Sm,
    Md,
}

/// 原语 4：统一按钮（支持 Primary / Accent / Secondary / Ghost / Danger 5 种变体与 Xs / Sm / Md 3 档尺寸）。
pub fn button(
    id: impl Into<ElementId>,
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    icon_name: Option<IconName>,
    variant: ButtonVariant,
    size: ButtonSize,
    disabled: bool,
) -> Stateful<Div> {
    let (bg, hover_bg, border, fg) = match variant {
        ButtonVariant::Primary => (
            theme.text_primary,
            theme.text_secondary,
            theme.text_primary,
            theme.canvas_solid,
        ),
        ButtonVariant::Accent => (
            theme.accent.solid_fill,
            theme.accent_hover,
            theme.accent.solid_fill,
            theme.accent.text_on_solid,
        ),
        ButtonVariant::Secondary => (
            theme.inset_bg,
            theme.inset_bg_hover,
            theme.border_hairline,
            theme.text_primary,
        ),
        ButtonVariant::Ghost => (
            gpui::transparent_black(),
            theme.inset_bg_hover,
            gpui::transparent_black(),
            theme.text_secondary,
        ),
        ButtonVariant::Danger => (
            theme.rose.bg,
            theme.rose.border,
            theme.rose.border,
            theme.rose.fg,
        ),
    };

    let (height, pad_x, text_px, icon_px, radius) = match size {
        ButtonSize::Xs => (px(26.0), px(9.0), px(11.5), px(12.5), px(7.0)),
        ButtonSize::Sm => (px(31.0), px(12.0), px(12.5), px(13.5), px(8.0)),
        ButtonSize::Md => (px(36.0), px(14.0), px(13.0), px(14.5), px(10.0)),
    };

    let label_str: SharedString = label.into();
    let has_label = !label_str.is_empty();

    div()
        .id(id)
        .h(height)
        .px(pad_x)
        .rounded(radius)
        .bg(bg)
        .border_1()
        .border_color(border)
        .text_size(text_px)
        .font_weight(
            if matches!(variant, ButtonVariant::Primary | ButtonVariant::Accent)
                && !matches!(size, ButtonSize::Xs)
            {
                FontWeight::SEMIBOLD
            } else {
                FontWeight::MEDIUM
            },
        )
        .text_color(fg)
        .flex()
        .items_center()
        .justify_center()
        .gap(px(6.0))
        .flex_shrink_0()
        .when(disabled, |el| el.opacity(0.45))
        .when(!disabled, |el| {
            el.cursor_pointer().hover(move |s| s.bg(hover_bg))
        })
        .when_some(icon_name, |el, ic| el.child(icon(ic, icon_px, fg)))
        .when(has_label, |el| el.child(label_str))
}

// ============================================================================
// 5. ToggleSwitch
// ============================================================================

/// 原语 5：胶囊拨动开关。
pub fn toggle_switch(
    id: impl Into<ElementId>,
    theme: &ResolvedTheme,
    checked: bool,
    disabled: bool,
) -> Stateful<Div> {
    let track_bg = if checked {
        theme.accent.solid_fill
    } else {
        theme.inset_bg_hover
    };
    let track_border = if checked {
        theme.accent.solid_fill
    } else {
        theme.border_strong
    };

    div()
        .id(id)
        .w(px(36.0))
        .h(px(20.0))
        .p(px(2.0))
        .rounded(px(999.0))
        .bg(track_bg)
        .border_1()
        .border_color(track_border)
        .flex()
        .items_center()
        .when(checked, |el| el.justify_end())
        .when(!checked, |el| el.justify_start())
        .flex_shrink_0()
        .when(disabled, |el| el.opacity(0.45))
        .when(!disabled, |el| el.cursor_pointer())
        .child(
            div()
                .w(px(14.0))
                .h(px(14.0))
                .rounded(px(999.0))
                .bg(gpui::white()),
        )
}

// ============================================================================
// 6. SegmentedControl
// ============================================================================

/// 分段控件单项定义。
pub struct SegmentOption<T: Copy + PartialEq + 'static> {
    pub value: T,
    pub label: SharedString,
    pub icon: Option<IconName>,
}

/// 原语 6：分段选择器。
pub fn segmented_control<T: Copy + PartialEq + 'static>(
    id_prefix: &'static str,
    theme: &ResolvedTheme,
    selected: T,
    options: Vec<SegmentOption<T>>,
    on_select: impl Fn(T, &mut Window, &mut App) + Clone + 'static,
) -> Div {
    let mut rail = div()
        .flex_shrink_0()
        .p(px(3.0))
        .rounded(px(10.0))
        .bg(theme.inset_bg)
        .border_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .gap(px(2.0));

    for (idx, opt) in options.into_iter().enumerate() {
        let active = opt.value == selected;
        let val = opt.value;
        let cb = on_select.clone();
        let fg = if active {
            theme.text_primary
        } else {
            theme.text_muted
        };

        let item = div()
            .id((SharedString::from(id_prefix), idx))
            .h(px(26.0))
            .px(px(10.0))
            .rounded(px(7.0))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(5.0))
            .text_size(px(12.0))
            .font_weight(if active {
                FontWeight::MEDIUM
            } else {
                FontWeight::NORMAL
            })
            .text_color(fg)
            .when(active, |el| {
                el.bg(theme.card_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
            })
            .when(!active, |el| {
                let hover_bg = theme.inset_bg_hover;
                el.cursor_pointer().hover(move |s| s.bg(hover_bg))
            })
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                cb(val, window, cx);
            })
            .when_some(opt.icon, |el, ic| el.child(icon(ic, px(13.0), fg)))
            .child(opt.label);

        rail = rail.child(item);
    }

    rail
}

// ============================================================================
// 7. KpiTile（强制 `tnum` 等宽数字）
// ============================================================================

/// 原语 7：指标卡片（等宽数字、语义状态点、副说明）。
#[allow(dead_code)]
pub fn kpi_tile(
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    value: impl Into<SharedString>,
    sublabel: Option<SharedString>,
    icon_name: IconName,
    tone: SemanticTone,
) -> Div {
    let set = tone_colors(theme, tone);

    surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .flex_1()
        .min_w(px(180.0))
        .gap(px(10.0))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(div().w(px(6.0)).h(px(6.0)).rounded(px(99.0)).bg(set.fg))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_muted)
                                .child(label.into()),
                        ),
                )
                .child(
                    div()
                        .w(px(28.0))
                        .h(px(28.0))
                        .rounded(px(8.0))
                        .bg(set.bg)
                        .border_1()
                        .border_color(set.border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(icon(icon_name, px(14.0), set.fg)),
                ),
        )
        .child(
            div()
                .font_family(theme.fonts.mono_family.clone())
                .font_fallbacks(theme.fonts.mono_font_fallbacks())
                .tabular_nums()
                .text_size(px(24.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_primary)
                .child(value.into()),
        )
        .when_some(sublabel, |el, sub| {
            el.child(
                div()
                    .tabular_nums()
                    .text_size(px(11.5))
                    .text_color(theme.text_muted)
                    .child(sub),
            )
        })
}

// ============================================================================
// 8. Badge（6 档语义色）
// ============================================================================

/// 原语 8：语义徽章（6 档语义色 + 可选状态圆点 + `tnum` 等宽数字）。
pub fn badge(
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    tone: SemanticTone,
    with_dot: bool,
) -> Div {
    let set = tone_colors(theme, tone);

    div()
        .h(px(21.0))
        .px(px(7.5))
        .rounded(px(999.0))
        .bg(set.bg)
        .border_1()
        .border_color(set.border)
        .flex()
        .items_center()
        .gap(px(5.0))
        .flex_shrink_0()
        .tabular_nums()
        .text_size(px(11.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(set.fg)
        .when(with_dot, |el| {
            el.child(div().w(px(5.5)).h(px(5.5)).rounded(px(99.0)).bg(set.fg))
        })
        .child(label.into())
}

// ============================================================================
// 9. CheckBox（三态 + Shift 范围选择支持）
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckState {
    Unchecked,
    Checked,
    Indeterminate,
}

/// 原语 9：三态复选框（回调传递 `shift_held` 以支持列表 Shift 区间多选）。
pub fn checkbox(
    id: impl Into<ElementId>,
    theme: &ResolvedTheme,
    state: CheckState,
    label: Option<SharedString>,
    on_toggle: impl Fn(bool, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let filled = matches!(state, CheckState::Checked | CheckState::Indeterminate);
    let box_bg = if filled {
        theme.accent.solid_fill
    } else {
        theme.inset_bg
    };
    let box_border = if filled {
        theme.accent.solid_fill
    } else {
        theme.border_strong
    };

    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(7.0))
        .cursor_pointer()
        .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, window, cx| {
            on_toggle(ev.modifiers.shift, window, cx);
        })
        .child(
            div()
                .w(px(16.0))
                .h(px(16.0))
                .rounded(px(4.5))
                .bg(box_bg)
                .border_1()
                .border_color(box_border)
                .flex()
                .items_center()
                .justify_center()
                .flex_shrink_0()
                .when(state == CheckState::Checked, |el| {
                    el.child(icon(IconName::Check, px(11.0), theme.accent.text_on_solid))
                })
                .when(state == CheckState::Indeterminate, |el| {
                    el.child(icon(IconName::Minus, px(11.0), theme.accent.text_on_solid))
                }),
        )
        .when_some(label, |el, text| {
            el.child(
                div()
                    .text_size(px(12.5))
                    .text_color(theme.text_primary)
                    .child(text),
            )
        })
}

// ============================================================================
// 10. SettingRow
// ============================================================================

/// 原语 10：设置项标准双栏行（左侧标题与说明 + 右侧控件，底部 1px 细分隔线）。
pub fn setting_row(
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    description: Option<SharedString>,
    control: AnyElement,
    show_divider: bool,
) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .py(px(10.0))
        .when(show_divider, |el| {
            el.border_b_1().border_color(theme.border_subtle)
        })
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .child(label.into()),
                )
                .when_some(description, |el, desc| {
                    el.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child(desc),
                    )
                }),
        )
        .child(div().flex_shrink_0().child(control))
}

// ============================================================================
// 11. RangeSlider（60fps 实时交互滑块，支持点击轨道与步进微调）
// ============================================================================

/// 原语 11：实时光学参数滑块（轨道直观点击/分档步进 + 等宽数值标签）。
#[allow(clippy::too_many_arguments)]
pub fn range_slider(
    id_prefix: &'static str,
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    value: u8,
    min: u8,
    max: u8,
    unit: &'static str,
    on_change: impl Fn(u8, &mut Window, &mut App) + Clone + 'static,
) -> Div {
    let span = f32::from(max.saturating_sub(min).max(1));
    let ratio = (f32::from(value.saturating_sub(min)) / span).clamp(0.0, 1.0);
    let step_small = ((max - min) / 12).max(1);

    let dec_val = value.saturating_sub(step_small).max(min);
    let inc_val = value.saturating_add(step_small).min(max);
    let cb_dec = on_change.clone();
    let cb_inc = on_change.clone();

    // 20 个可点击采样段，提供丝滑低延迟单手定位同时零额外状态依赖
    const SEGMENTS: usize = 20;
    let mut track = div()
        .flex_1()
        .h(px(22.0))
        .flex()
        .items_center()
        .relative()
        .child(
            div()
                .w_full()
                .h(px(6.0))
                .rounded(px(999.0))
                .bg(theme.inset_bg_hover)
                .border_1()
                .border_color(theme.border_hairline)
                .overflow_hidden()
                .child(
                    div()
                        .h_full()
                        .w(gpui::relative(ratio))
                        .bg(theme.accent.solid_fill),
                ),
        );

    let mut hit_row = div().absolute().inset_0().flex().items_center();

    for seg in 0..SEGMENTS {
        let frac = if SEGMENTS <= 1 {
            0.0
        } else {
            (seg as f32) / ((SEGMENTS - 1) as f32)
        };
        let target_val = (f32::from(min) + frac * span)
            .round()
            .clamp(f32::from(min), f32::from(max)) as u8;
        let cb = on_change.clone();
        hit_row = hit_row.child(
            div()
                .id((SharedString::from(id_prefix), seg))
                .flex_1()
                .h_full()
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    cb(target_val, window, cx);
                }),
        );
    }
    track = track.child(hit_row);

    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(5.0))
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_secondary)
                        .child(label.into()),
                )
                .child(
                    div()
                        .font_family(theme.fonts.mono_family.clone())
                        .font_fallbacks(theme.fonts.mono_font_fallbacks())
                        .tabular_nums()
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .child(format!("{value}{unit}")),
                ),
        )
        .child(
            div()
                .w_full()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    button(
                        (SharedString::from(id_prefix), 1001usize),
                        theme,
                        "",
                        Some(IconName::Minus),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        value <= min,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        cb_dec(dec_val, window, cx);
                    }),
                )
                .child(track)
                .child(
                    button(
                        (SharedString::from(id_prefix), 1002usize),
                        theme,
                        "",
                        Some(IconName::Plus),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        value >= max,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        cb_inc(inc_val, window, cx);
                    }),
                ),
        )
}

// ============================================================================
// 12. EmptyState
// ============================================================================

/// 原语 12：空状态引导面板。
pub fn empty_state(
    theme: &ResolvedTheme,
    icon_name: IconName,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .py(px(32.0))
        .px(px(20.0))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(10.0))
        .child(
            div()
                .w(px(44.0))
                .h(px(44.0))
                .rounded(px(12.0))
                .bg(theme.inset_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .flex()
                .items_center()
                .justify_center()
                .child(icon(icon_name, px(20.0), theme.text_muted)),
        )
        .child(
            div()
                .text_size(px(14.0))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme.text_primary)
                .child(title.into()),
        )
        .child(
            div()
                .max_w(px(420.0))
                .text_center()
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child(description.into()),
        )
        .when_some(action, |el, btn| el.child(div().pt(px(4.0)).child(btn)))
}

// ============================================================================
// 统一弹窗骨架与表单标签辅助
// ============================================================================

/// 表单字段标题行。
pub fn field_label(
    theme: &ResolvedTheme,
    label: impl Into<SharedString>,
    hint: Option<SharedString>,
) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .text_size(px(12.0))
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme.text_secondary)
                .child(label.into()),
        )
        .when_some(hint, |el, h| {
            el.child(
                div()
                    .text_size(px(11.0))
                    .text_color(theme.text_muted)
                    .child(h),
            )
        })
}

/// 高不透明度液态玻璃二级下拉菜单容器（强制 `modal_surface` >= 0.97 + 柔和投影 + 视口内安全滚动，彻底零透字零溢出）。
pub fn dropdown_panel(
    id: &'static str,
    theme: &ResolvedTheme,
    width: Pixels,
    items: Div,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(width)
        .max_h_full()
        .rounded(px(12.0))
        .bg(theme.modal_surface)
        .border_1()
        .border_color(theme.border_strong)
        .shadow(glass_floating_shadow(theme.is_dark))
        .flex()
        .flex_col()
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
        .child(
            div()
                .id((SharedString::from(id), 1usize))
                .w_full()
                .flex_shrink()
                .min_h_0()
                .max_h(px(390.0))
                .overflow_y_scroll()
                .child(items.w_full().py(px(6.0)).flex().flex_col()),
        )
}

/// 二级下拉菜单单项行（带图标、中文标题、可选右侧徽章或高亮态与危险色）。
#[allow(clippy::too_many_arguments)]
pub fn dropdown_item(
    id: impl Into<ElementId>,
    theme: &ResolvedTheme,
    icon_name: IconName,
    label: impl Into<SharedString>,
    trailing: Option<SharedString>,
    danger: bool,
    active: bool,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let fg = if danger {
        theme.rose.fg
    } else if active {
        theme.accent.fg
    } else {
        theme.text_primary
    };
    let ic_color = if danger {
        theme.rose.fg
    } else if active {
        theme.accent.fg
    } else {
        theme.text_secondary
    };
    let hover_bg = if danger {
        theme.rose.bg
    } else {
        theme.inset_bg_hover
    };

    div()
        .id(id)
        .w_full()
        .flex_shrink_0()
        .px(px(12.0))
        .py(px(7.5))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .cursor_pointer()
        .when(active, |el| el.bg(theme.row_selected))
        .hover(move |s| s.bg(hover_bg))
        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
            cx.stop_propagation();
            on_click(w, cx);
        })
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(9.0))
                .child(icon(icon_name, px(14.0), ic_color))
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(if active {
                            FontWeight::MEDIUM
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(fg)
                        .child(label.into()),
                ),
        )
        .when_some(trailing, |el, right| {
            el.child(
                div()
                    .flex_shrink_0()
                    .tabular_nums()
                    .text_size(px(11.0))
                    .text_color(if active {
                        theme.accent.fg
                    } else {
                        theme.text_muted
                    })
                    .child(right),
            )
        })
}

/// 二级下拉菜单 1px 细分隔线。
pub fn dropdown_divider(theme: &ResolvedTheme) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .my(px(4.0))
        .h(px(1.0))
        .bg(theme.border_subtle)
}

/// 统一模态弹窗骨架（半透明护眼遮罩 + 居中高不透明度液态玻璃弹窗 + 柔和投影 + 零挤压滚动体）。
#[allow(clippy::too_many_arguments)]
pub fn modal_shell(
    id: &'static str,
    theme: &ResolvedTheme,
    width: Pixels,
    title: impl Into<SharedString>,
    subtitle: Option<SharedString>,
    body: AnyElement,
    footer_actions: Vec<AnyElement>,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let close_backdrop = on_close.clone();
    let close_btn = on_close;

    div()
        .id(id)
        .absolute()
        .inset_0()
        .bg(theme.modal_backdrop)
        .flex()
        .items_center()
        .justify_center()
        .p(px(16.0))
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            close_backdrop(window, cx);
        })
        .child(
            div()
                .size_full()
                .max_w(px(860.0))
                .max_h(px(560.0))
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .id((SharedString::from(id), 1usize))
                        .w(width)
                        .max_w_full()
                        .max_h_full()
                        .min_h_0()
                        .rounded(px(theme.card_radius_px))
                        .bg(theme.modal_surface)
                        .border_1()
                        .border_color(theme.border_strong)
                        .shadow(glass_floating_shadow(theme.is_dark))
                        .flex()
                        .flex_col()
                        .on_mouse_down(MouseButton::Left, |_, _, cx| {
                            cx.stop_propagation();
                        })
                        .child(
                            div()
                                .w_full()
                                .flex_shrink_0()
                                .px(px(18.0))
                                .py(px(13.0))
                                .border_b_1()
                                .border_color(theme.border_hairline)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(10.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.0))
                                        .child(
                                            div()
                                                .text_size(px(14.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(theme.text_primary)
                                                .child(title.into()),
                                        )
                                        .when_some(subtitle, |el, sub| {
                                            el.child(
                                                div()
                                                    .text_size(px(11.5))
                                                    .text_color(theme.text_muted)
                                                    .child(sub),
                                            )
                                        }),
                                )
                                .child(
                                    button(
                                        (SharedString::from(id), 2usize),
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
                                            close_btn(window, cx);
                                        },
                                    ),
                                ),
                        )
                        .child(
                            div()
                                .id((SharedString::from(id), 3usize))
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scroll()
                                .child(
                                    div()
                                        .w_full()
                                        .p(px(18.0))
                                        .flex()
                                        .flex_col()
                                        .gap(px(12.0))
                                        .child(body),
                                ),
                        )
                        .when(!footer_actions.is_empty(), |el| {
                            el.child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .px(px(18.0))
                                    .py(px(11.0))
                                    .border_t_1()
                                    .border_color(theme.border_hairline)
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .gap(px(8.0))
                                    .children(footer_actions),
                            )
                        }),
                ),
        )
}
