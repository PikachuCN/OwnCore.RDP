//! 右侧 416px 非阻塞浮窗外观与皮肤工坊（无暗色遮罩层，左侧实时透视预览 60fps 光学滑块）。
//!
//! 严格复刻 ClashTest `AppearanceStudioDrawer`：
//! - 固定定位 `top: 46px, right: 12px, bottom: 12px`，宽度 `416px`，不阻挡左侧页面透视预览；
//! - Tab 1「壁纸与液态玻璃」：共享 / 深浅分离壁纸槽、3 档预设（通透琉璃/均衡护眼/柔雾沉浸）、
//!   3 条实时滑块（模糊半径 0..24px、护眼遮罩 0..85%、玻璃通透度 0..100%）、Cover/Contain 填充模式、
//!   Win11 DWM 材质切换（液态玻璃 / 云母 / 纯色，Win10 自动显示优雅降级提示）；
//! - Tab 2「皮肤插件库」：内置 4 套 + 外置插件卡片网格、导入 `.zip`（含 ClashTest 兼容提示）、
//!   导出 `.zip`、热重载、生成示例模板、打开目录与删除二次确认。

use gpui::{Div, Entity, FontWeight, MouseButton, SharedString, Stateful, div, prelude::*, px};
use owncore_protocol::VaultRuntimeMode;
use owncore_skin::{
    GlassPreset, MAX_GLASS_TRANSPARENCY, MAX_SCRIM_OPACITY, MAX_WALLPAPER_BLUR_PX, ResolvedTheme,
    SemanticTone, WallpaperFit, WindowMaterial,
};

use crate::state::{AppearanceStudioTab, DesktopState};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SegmentOption, badge, button, field_label, range_slider,
    segmented_control, toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback};

/// 外观工坊交互回调集合。
pub struct AppearanceStudioCallbacks {
    pub on_close: UiAction,
    pub on_switch_tab: UiCallback<AppearanceStudioTab>,
    pub on_toggle_theme: UiAction,
    pub on_set_material: UiCallback<WindowMaterial>,
    pub on_set_reduced_transparency: UiCallback<bool>,
    pub on_set_separate_wallpaper: UiCallback<bool>,
    pub on_pick_wallpaper: UiCallback<&'static str>,
    pub on_clear_wallpaper: UiCallback<&'static str>,
    pub on_apply_preset: UiCallback<GlassPreset>,
    pub on_change_blur: UiCallback<u8>,
    pub on_change_scrim: UiCallback<u8>,
    pub on_change_transparency: UiCallback<u8>,
    pub on_change_fit: UiCallback<WallpaperFit>,
    pub on_select_skin: UiCallback<String>,
    pub on_reload_skins: UiAction,
    pub on_import_skin_zip: UiAction,
    pub on_toggle_export_form: UiAction,
    pub on_submit_export_zip: UiAction,
    pub on_create_sample_template: UiAction,
    pub on_open_skins_dir: UiAction,
    pub on_request_delete_skin: UiCallback<Option<String>>,
    pub on_confirm_delete_skin: UiCallback<String>,
}

/// 渲染右侧 `416px` 非阻塞浮窗外观工坊。
pub fn render_appearance_studio(
    theme: &ResolvedTheme,
    state: &DesktopState,
    export_name_input: &Entity<TextInput>,
    export_author_input: &Entity<TextInput>,
    cb: AppearanceStudioCallbacks,
) -> Stateful<Div> {
    let is_guest = matches!(state.vault.mode(), VaultRuntimeMode::GuestZeroDisk);
    let glass = state.appearance.glass;
    let separate = state.appearance.custom_wallpaper.separate_by_theme;

    let on_close = cb.on_close;
    let on_toggle_theme = cb.on_toggle_theme;
    let on_switch_tab = std::rc::Rc::new(cb.on_switch_tab);
    let on_set_material = std::rc::Rc::new(cb.on_set_material);
    let on_set_reduced = cb.on_set_reduced_transparency;
    let on_set_separate = cb.on_set_separate_wallpaper;
    let on_pick_wp = std::rc::Rc::new(cb.on_pick_wallpaper);
    let on_clear_wp = std::rc::Rc::new(cb.on_clear_wallpaper);
    let on_apply_preset = std::rc::Rc::new(cb.on_apply_preset);
    let on_blur = std::rc::Rc::new(cb.on_change_blur);
    let on_scrim = std::rc::Rc::new(cb.on_change_scrim);
    let on_trans = std::rc::Rc::new(cb.on_change_transparency);
    let on_fit = std::rc::Rc::new(cb.on_change_fit);
    let on_select_skin = std::rc::Rc::new(cb.on_select_skin);
    let on_reload = cb.on_reload_skins;
    let on_import = cb.on_import_skin_zip;
    let on_toggle_export = cb.on_toggle_export_form;
    let on_submit_export = cb.on_submit_export_zip;
    let on_sample = cb.on_create_sample_template;
    let on_open_dir = cb.on_open_skins_dir;
    let on_req_del = std::rc::Rc::new(cb.on_request_delete_skin);
    let on_conf_del = std::rc::Rc::new(cb.on_confirm_delete_skin);

    let body = match state.appearance_studio_tab {
        AppearanceStudioTab::Wallpaper => {
            let mut panel = div().flex().flex_col().gap(px(14.0));

            // 1. Win11 DWM 材质切换
            let mat_cb = std::rc::Rc::clone(&on_set_material);
            panel = panel.child(
                div()
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(theme.card_subtle_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child("窗口 DWM 材质"),
                            )
                            .child(badge(
                                theme,
                                if state.dwm_support.supports_backdrop_material {
                                    format!("Win11 Build {}", state.dwm_support.os_build)
                                } else {
                                    "兼容纯色降级".to_string()
                                },
                                if state.dwm_support.supports_backdrop_material {
                                    SemanticTone::Emerald
                                } else {
                                    SemanticTone::Amber
                                },
                                false,
                            )),
                    )
                    .child(segmented_control(
                        "studio-mat",
                        theme,
                        state.appearance.window_material,
                        vec![
                            SegmentOption {
                                value: WindowMaterial::Glass,
                                label: "液态玻璃".into(),
                                icon: Some(IconName::Sparkles),
                            },
                            SegmentOption {
                                value: WindowMaterial::Mica,
                                label: "云母".into(),
                                icon: Some(IconName::Layers),
                            },
                            SegmentOption {
                                value: WindowMaterial::Solid,
                                label: "纯色".into(),
                                icon: Some(IconName::Square),
                            },
                        ],
                        move |mat, window, cx| mat_cb(mat, window, cx),
                    ))
                    .child(
                        div()
                            .pt(px(4.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child("辅助功能：降低透明度（强制纯色高对比）"),
                            )
                            .child({
                                let reduced_trans = state.appearance.reduced_transparency;
                                toggle_switch("studio-reduced-trans", theme, reduced_trans, false)
                                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                        on_set_reduced(!reduced_trans, window, cx);
                                    })
                            }),
                    ),
            );

            // 2. 自定义壁纸槽位（共享 / 深浅分离）
            let wp = &state.appearance.custom_wallpaper;
            let pick_shared = std::rc::Rc::clone(&on_pick_wp);
            let pick_dark = std::rc::Rc::clone(&on_pick_wp);
            let pick_light = std::rc::Rc::clone(&on_pick_wp);
            let clear_all = std::rc::Rc::clone(&on_clear_wp);

            let mut wp_box = div()
                .p(px(12.0))
                .rounded(px(12.0))
                .bg(theme.card_subtle_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .flex()
                .flex_col()
                .gap(px(9.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.text_primary)
                                .child("托管自定义壁纸"),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child("深浅分离"),
                                )
                                .child(
                                    toggle_switch("studio-wp-sep", theme, separate, is_guest)
                                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                                            if !is_guest {
                                                on_set_separate(!separate, window, cx);
                                            }
                                        }),
                                ),
                        ),
                );

            if is_guest {
                wp_box = wp_box.child(div().text_size(px(11.5)).text_color(theme.amber.fg).child(
                    "公共机访客零落地模式下禁止导入外部壁纸到磁盘，仅可使用 4 套内置光学皮肤。",
                ));
            } else if !separate {
                wp_box = wp_box.child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_size(px(11.5))
                                .text_color(theme.text_secondary)
                                .child(wp.shared.clone().unwrap_or_else(|| {
                                    "未选择共享壁纸（使用当前皮肤背景）".to_string()
                                })),
                        )
                        .child(
                            button(
                                "studio-pick-shared",
                                theme,
                                "选择图片",
                                Some(IconName::Image),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    pick_shared("shared", window, cx);
                                },
                            ),
                        ),
                );
            } else {
                wp_box = wp_box
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!(
                                        "深色槽：{}",
                                        wp.dark.as_deref().unwrap_or("未设置")
                                    )),
                            )
                            .child(
                                button(
                                    "studio-pick-dark",
                                    theme,
                                    "深色壁纸",
                                    Some(IconName::Moon),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, window, cx| {
                                        pick_dark("dark", window, cx);
                                    },
                                ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_secondary)
                                    .child(format!(
                                        "浅色槽：{}",
                                        wp.light.as_deref().unwrap_or("未设置")
                                    )),
                            )
                            .child(
                                button(
                                    "studio-pick-light",
                                    theme,
                                    "浅色壁纸",
                                    Some(IconName::Sun),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, window, cx| {
                                        pick_light("light", window, cx);
                                    },
                                ),
                            ),
                    );
            }

            if wp.has_any() && !is_guest {
                wp_box = wp_box.child(
                    div().flex().justify_end().child(
                        button(
                            "studio-clear-wp",
                            theme,
                            "清除自定义壁纸",
                            Some(IconName::RotateCcw),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                clear_all("all", window, cx);
                            },
                        ),
                    ),
                );
            }

            panel = panel.child(wp_box);

            // 3. 三档光学预设 + 3 条 60fps 实时滑块 + 铺满模式
            let preset_cb = std::rc::Rc::clone(&on_apply_preset);
            let blur_cb = std::rc::Rc::clone(&on_blur);
            let scrim_cb = std::rc::Rc::clone(&on_scrim);
            let trans_cb = std::rc::Rc::clone(&on_trans);
            let fit_cb = std::rc::Rc::clone(&on_fit);

            panel = panel.child(
                div()
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(theme.card_subtle_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(theme.text_primary)
                                    .child("液态玻璃光学调节"),
                            )
                            .child(badge(
                                theme,
                                glass.preset.label_zh(),
                                SemanticTone::Accent,
                                false,
                            )),
                    )
                    .child(segmented_control(
                        "studio-preset",
                        theme,
                        glass.preset,
                        vec![
                            SegmentOption {
                                value: GlassPreset::Clear,
                                label: "通透琉璃".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: GlassPreset::Balanced,
                                label: "均衡护眼".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: GlassPreset::Frosted,
                                label: "柔雾沉浸".into(),
                                icon: None,
                            },
                        ],
                        move |p, window, cx| preset_cb(p, window, cx),
                    ))
                    .child(range_slider(
                        "studio-slider-blur",
                        theme,
                        "壁纸模糊半径",
                        glass.wallpaper_blur_px,
                        0,
                        MAX_WALLPAPER_BLUR_PX,
                        " px",
                        move |v, window, cx| blur_cb(v, window, cx),
                    ))
                    .child(range_slider(
                        "studio-slider-scrim",
                        theme,
                        "护眼暗角遮罩",
                        glass.scrim_opacity,
                        0,
                        MAX_SCRIM_OPACITY,
                        "%",
                        move |v, window, cx| scrim_cb(v, window, cx),
                    ))
                    .child(range_slider(
                        "studio-slider-trans",
                        theme,
                        "玻璃容器通透度",
                        glass.glass_transparency,
                        0,
                        MAX_GLASS_TRANSPARENCY,
                        "%",
                        move |v, window, cx| trans_cb(v, window, cx),
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child("壁纸铺满模式"),
                            )
                            .child(segmented_control(
                                "studio-fit",
                                theme,
                                glass.fit,
                                vec![
                                    SegmentOption {
                                        value: WallpaperFit::Cover,
                                        label: "裁剪铺满".into(),
                                        icon: None,
                                    },
                                    SegmentOption {
                                        value: WallpaperFit::Contain,
                                        label: "完整居中".into(),
                                        icon: None,
                                    },
                                ],
                                move |f, window, cx| fit_cb(f, window, cx),
                            )),
                    ),
            );

            panel
        }
        AppearanceStudioTab::Skins => {
            let mut panel = div().flex().flex_col().gap(px(12.0));

            // 皮肤插件库操作栏
            panel = panel.child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        button(
                            "studio-import-zip",
                            theme,
                            "导入 .zip",
                            Some(IconName::Upload),
                            ButtonVariant::Accent,
                            ButtonSize::Xs,
                            is_guest,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                if !is_guest {
                                    on_import(window, cx);
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "studio-export-zip",
                            theme,
                            "导出当前",
                            Some(IconName::Download),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            is_guest,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                if !is_guest {
                                    on_toggle_export(window, cx);
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "studio-reload-skins",
                            theme,
                            "热重载",
                            Some(IconName::RefreshCw),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                on_reload(window, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "studio-sample-skin",
                            theme,
                            "示例模板",
                            Some(IconName::Sparkles),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            is_guest,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                if !is_guest {
                                    on_sample(window, cx);
                                }
                            },
                        ),
                    )
                    .child(
                        button(
                            "studio-open-dir",
                            theme,
                            "皮肤目录",
                            Some(IconName::Folder),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            is_guest,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                if !is_guest {
                                    on_open_dir(window, cx);
                                }
                            },
                        ),
                    ),
            );

            // 可折叠导出表单
            if state.export_skin_expanded && !is_guest {
                panel = panel.child(
                    div()
                        .p(px(10.0))
                        .rounded(px(10.0))
                        .bg(theme.inset_bg)
                        .border_1()
                        .border_color(theme.accent.border)
                        .flex()
                        .flex_col()
                        .gap(px(8.0))
                        .child(field_label(
                            theme,
                            "导出皮肤名称",
                            Some("打包为标准 .zip".into()),
                        ))
                        .child(export_name_input.clone())
                        .child(field_label(theme, "作者（可选）", None))
                        .child(export_author_input.clone())
                        .child(
                            div().flex().justify_end().child(
                                button(
                                    "studio-export-confirm",
                                    theme,
                                    "选择位置并导出 .zip",
                                    Some(IconName::Download),
                                    ButtonVariant::Accent,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, window, cx| {
                                        on_submit_export(window, cx);
                                    },
                                ),
                            ),
                        ),
                );
            }

            // 皮肤卡片列表（内置 4 套 + 外部导入插件）
            for (idx, skin) in state.skins.iter().enumerate() {
                let active = state.appearance.active_skin_id == skin.id;
                let confirming_delete =
                    state.confirm_delete_skin_id.as_deref() == Some(skin.id.as_str());
                let sid_select = skin.id.clone();
                let sid_req_del = skin.id.clone();
                let sid_conf_del = skin.id.clone();

                let sel_cb = std::rc::Rc::clone(&on_select_skin);
                let req_del_cb = std::rc::Rc::clone(&on_req_del);
                let cancel_del_cb = std::rc::Rc::clone(&on_req_del);
                let conf_del_cb = std::rc::Rc::clone(&on_conf_del);

                let accent_swatch = skin
                    .dark_accent_color
                    .as_deref()
                    .and_then(owncore_skin::parse_hex_color)
                    .map(gpui::Hsla::from)
                    .unwrap_or(theme.accent.solid_fill);

                let mut card = div()
                    .id(("studio-skin-card", idx))
                    .p(px(11.0))
                    .rounded(px(12.0))
                    .bg(if active {
                        theme.row_selected
                    } else {
                        theme.card_subtle_bg
                    })
                    .border_1()
                    .border_color(if active {
                        theme.accent.fg
                    } else {
                        theme.border_hairline
                    })
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .w(px(12.0))
                                            .h(px(12.0))
                                            .rounded(px(99.0))
                                            .bg(accent_swatch)
                                            .flex_shrink_0(),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child(SharedString::from(skin.name.clone())),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .child(badge(
                                        theme,
                                        if skin.builtin { "内置" } else { "插件" },
                                        if skin.builtin {
                                            SemanticTone::Neutral
                                        } else {
                                            SemanticTone::Violet
                                        },
                                        false,
                                    ))
                                    .when(skin.imported_from_clashtest, |el| {
                                        el.child(badge(
                                            theme,
                                            "ClashTest 兼容",
                                            SemanticTone::Amber,
                                            false,
                                        ))
                                    }),
                            ),
                    );

                if let Some(desc) = &skin.description {
                    card = card.child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child(SharedString::from(desc.clone())),
                    );
                }

                if !skin.compat_notes.is_empty() {
                    card = card.child(
                        div()
                            .p(px(6.0))
                            .rounded(px(7.0))
                            .bg(theme.amber.bg)
                            .border_1()
                            .border_color(theme.amber.border)
                            .text_size(px(10.5))
                            .text_color(theme.amber.fg)
                            .child(SharedString::from(skin.compat_notes.join("；"))),
                    );
                }

                let mut action_row = div()
                    .pt(px(2.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(SharedString::from(format!(
                                "{} · v{}",
                                skin.id, skin.version
                            ))),
                    );

                let mut btns = div().flex().items_center().gap(px(5.0));
                if !skin.builtin && !is_guest {
                    if confirming_delete {
                        btns = btns
                            .child(
                                button(
                                    ("studio-del-yes", idx),
                                    theme,
                                    "确认卸载",
                                    None,
                                    ButtonVariant::Danger,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, window, cx| {
                                        conf_del_cb(sid_conf_del.clone(), window, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("studio-del-no", idx),
                                    theme,
                                    "取消",
                                    None,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, window, cx| {
                                        cancel_del_cb(None, window, cx);
                                    },
                                ),
                            );
                    } else {
                        btns = btns.child(
                            button(
                                ("studio-del-req", idx),
                                theme,
                                "",
                                Some(IconName::Trash2),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    req_del_cb(Some(sid_req_del.clone()), window, cx);
                                },
                            ),
                        );
                    }
                }

                btns = btns.child(
                    button(
                        ("studio-apply-skin", idx),
                        theme,
                        if active {
                            "当前生效"
                        } else {
                            "立即应用"
                        },
                        if active { Some(IconName::Check) } else { None },
                        if active {
                            ButtonVariant::Secondary
                        } else {
                            ButtonVariant::Accent
                        },
                        ButtonSize::Xs,
                        active,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        if !active {
                            sel_cb(sid_select.clone(), window, cx);
                        }
                    }),
                );

                action_row = action_row.child(btns);
                card = card.child(action_row);
                panel = panel.child(card);
            }

            panel
        }
    };

    let tab_cb = std::rc::Rc::clone(&on_switch_tab);

    // 非阻塞右浮窗：严禁使用全屏暗色遮罩，保留左侧工作台实时透视预览
    div()
        .id("appearance-studio-drawer")
        .absolute()
        .top(px(46.0))
        .right(px(12.0))
        .bottom(px(12.0))
        .w(px(416.0))
        .rounded(px(theme.card_radius_px))
        .bg(theme.modal_surface)
        .border_1()
        .border_color(theme.border_strong)
        .overflow_hidden()
        .flex()
        .flex_col()
        // 顶部 1px 镜面高光
        .child(
            div()
                .absolute()
                .top_0()
                .left(px(14.0))
                .right(px(14.0))
                .h(px(1.0))
                .bg(theme.specular_top),
        )
        // Header
        .child(
            div()
                .w_full()
                .px(px(14.0))
                .py(px(12.0))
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
                        .child(
                            div()
                                .w(px(28.0))
                                .h(px(28.0))
                                .rounded(px(8.0))
                                .bg(theme.accent.bg)
                                .border_1()
                                .border_color(theme.accent.border)
                                .flex()
                                .items_center()
                                .justify_center()
                                .child(icon(IconName::Palette, px(14.0), theme.accent.fg)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child("外观与皮肤工坊"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child("左侧实时透视预览 · 更改即时生效"),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            button(
                                "studio-toggle-theme",
                                theme,
                                if state.is_dark() { "浅色" } else { "深色" },
                                Some(if state.is_dark() {
                                    IconName::Sun
                                } else {
                                    IconName::Moon
                                }),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, window, cx| {
                                    on_toggle_theme(window, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                "studio-close",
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
        // Tabs
        .child(
            div()
                .w_full()
                .px(px(14.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(theme.border_subtle)
                .child(segmented_control(
                    "studio-tabs",
                    theme,
                    state.appearance_studio_tab,
                    vec![
                        SegmentOption {
                            value: AppearanceStudioTab::Wallpaper,
                            label: "壁纸与液态玻璃".into(),
                            icon: Some(IconName::Sliders),
                        },
                        SegmentOption {
                            value: AppearanceStudioTab::Skins,
                            label: format!("皮肤插件库 ({})", state.skins.len()).into(),
                            icon: Some(IconName::Sparkles),
                        },
                    ],
                    move |t, window, cx| tab_cb(t, window, cx),
                )),
        )
        // Scrollable Body
        .child(
            div()
                .id("studio-body-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p(px(14.0))
                .child(body),
        )
}
