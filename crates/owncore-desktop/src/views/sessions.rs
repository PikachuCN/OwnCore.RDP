//! Windows 原生 `mstscax.dll` 多会话管理与窗口层「群控」控制台。
//!
//! 重构特性：
//! - 第 1 行顶部控制条（40px）：返回列表 | 显示器选择 | 布局快捷组（方格微窗 / 1大+N小 / 自适应 / 水平 / 垂直 / 层叠）|
//!   迷你总控条 | 全部最小化 / 全部还原 | 群控开关 | 全部断开；
//! - 第 2 行批量显示调控条（38px，有会话时显示）：作用范围（已选 N 台 / 全部 N 台）+ 全选 | 批量分辨率锁 |
//!   远端分辨率快捷预设（1920x1080 / 1600x900 / 1280x720 / 1080x1080 / 适配窗）| 批量缩放填充（等比 / 铺满 / 1:1）|
//!   批量微窗形态（紧凑顶栏 / 标准窗），全部经 `BatchDisplayUpdate` 一次下发；
//! - 紧凑单行会话清单（每行约 44px，10 台同屏一览）：勾选框 | 状态圆点+序号+名称+脱敏地址 | 远端分辨率与锁徽章 |
//!   缩放与形态徽章 | 群控角色快捷切换 | 行末动作（放大/还原、聚焦、微调展开单行参数条、断开）；
//! - 折叠/展开原生窗口层群控条与连接时临时密码弹窗（`AskOnConnect`）。

use std::rc::Rc;

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
};
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, BroadcastCoordinateMode, RdpKeyCombo, RdpScaleMode, RdpSessionState,
    WindowArrangeMode, mask_host, mask_if_private,
};
use owncore_rdp::{BatchDisplayUpdate, DisplayMonitorInfo};
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::state::{DesktopState, NativeSessionItem, PasswordPromptState, ToolbarMenu};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, CheckState, FontFallbacksExt, SegmentOption, SurfacePadding,
    SurfaceTone, TabularNumsExt, badge, button, checkbox, empty_state, glass_card_shadow,
    modal_shell, segmented_control, surface_card, toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback, UiCallback2};

/// 支持的原生画布固定缩放档位（与 `owncore_rdp::ALLOWED_ZOOM_LEVELS` 对齐）。
pub const ZOOM_PRESETS: &[u16] = &[50, 75, 100, 125, 150, 200];

/// 支持的远程 Windows DPI 缩放档位（`0` 表示自动跟随当前显示器 DPI）。
pub const DPI_PRESETS: &[u16] = &[AUTO_DPI_SCALE_FACTOR, 100, 125, 150, 175, 200];

/// 批量显示调控条远端分辨率快捷预设（零 Emoji）。
pub const BATCH_RESOLUTION_PRESETS: &[(u16, u16, &str)] = &[
    (1920, 1080, "1920x1080"),
    (1600, 900, "1600x900"),
    (1280, 720, "1280x720"),
    (1080, 1080, "1080x1080"),
];

/// 单行微调抽屉远端分辨率预设（含方形微窗与传统 4:3 预设，零 Emoji）。
pub const ROW_RESOLUTION_PRESETS: &[(u16, u16, &str)] = &[
    (1920, 1080, "1920x1080"),
    (1600, 900, "1600x900"),
    (1280, 720, "1280x720"),
    (1080, 1080, "1080x1080"),
    (1024, 1024, "1024x1024"),
    (1024, 768, "1024x768"),
];

/// 格式化会话状态徽章中文文案与语义色调（零 Emoji）。
#[must_use]
pub fn session_state_badge(state: &RdpSessionState) -> (String, SemanticTone) {
    match state {
        RdpSessionState::AwaitingApproval { .. } => {
            ("等待手机审批".to_string(), SemanticTone::Violet)
        }
        RdpSessionState::Connecting => ("连接中".to_string(), SemanticTone::Amber),
        RdpSessionState::Connected { .. } => ("已连接".to_string(), SemanticTone::Emerald),
        RdpSessionState::Reconnecting {
            attempt,
            max_attempts,
        } => (
            format!("重连 {attempt}/{max_attempts}"),
            SemanticTone::Amber,
        ),
        RdpSessionState::Disconnected => ("已断开".to_string(), SemanticTone::Neutral),
        RdpSessionState::Failed { .. } => ("连接失败".to_string(), SemanticTone::Rose),
    }
}

/// 格式化当前会话远端分辨率与锁策略徽章文案与语义色调（零 Emoji）。
#[must_use]
pub fn format_resolution_lock_badge(
    dims: (u16, u16),
    resolution_locked: bool,
    dynamic_supported: bool,
) -> (String, SemanticTone) {
    let (w, h) = dims;
    if resolution_locked {
        (format!("{w}x{h} · 锁"), SemanticTone::Accent)
    } else if dynamic_supported {
        (format!("{w}x{h} · 动态"), SemanticTone::Emerald)
    } else {
        (format!("{w}x{h} · 回退"), SemanticTone::Amber)
    }
}

/// 格式化当前会话本地窗口缩放填充模式徽章文案与语义色调（零 Emoji）。
#[must_use]
pub fn format_scale_mode_badge(
    scale_mode: RdpScaleMode,
    zoom_percent: u16,
) -> (String, SemanticTone) {
    match scale_mode {
        RdpScaleMode::FitAspect => ("等比".to_string(), SemanticTone::Neutral),
        RdpScaleMode::StretchFill => ("铺满".to_string(), SemanticTone::Accent),
        RdpScaleMode::FixedZoom => {
            let pct = if zoom_percent == 0 { 100 } else { zoom_percent };
            (format!("{pct}%"), SemanticTone::Violet)
        }
    }
}

/// 格式化旧三态显示模式徽章文案与语义色调（保留兼容单测，零 Emoji）。
#[cfg(test)]
#[must_use]
pub fn format_display_mode_badge(
    display_mode: owncore_protocol::RdpDisplayMode,
    zoom_percent: u16,
    dynamic_supported: bool,
) -> (String, SemanticTone) {
    match display_mode {
        owncore_protocol::RdpDisplayMode::DynamicResolution => {
            if dynamic_supported {
                ("动态分辨率".to_string(), SemanticTone::Accent)
            } else {
                ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
            }
        }
        owncore_protocol::RdpDisplayMode::FitAspect => {
            if dynamic_supported {
                ("等比适应窗口".to_string(), SemanticTone::Accent)
            } else {
                ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
            }
        }
        owncore_protocol::RdpDisplayMode::FixedZoom => {
            let pct = if zoom_percent == 0 { 100 } else { zoom_percent };
            (format!("画布 {pct}%"), SemanticTone::Accent)
        }
    }
}

/// 格式化当前会话远程 DPI 状态徽章文案（零 Emoji）。
#[must_use]
pub fn format_dpi_badge(requested_dpi_scale: u16, effective_dpi_scale: u16) -> String {
    let eff = if effective_dpi_scale == 0 {
        100
    } else {
        effective_dpi_scale
    };
    if requested_dpi_scale == AUTO_DPI_SCALE_FACTOR {
        format!("DPI 自动 ({eff}%)")
    } else {
        format!("DPI {eff}%")
    }
}

/// 格式化远程 DPI 档位按钮文案（零 Emoji）。
#[must_use]
pub fn format_dpi_preset_label(scale: u16) -> String {
    if scale == AUTO_DPI_SCALE_FACTOR {
        "跟随本机".to_string()
    } else {
        format!("{scale}%")
    }
}

/// 格式化顶栏显示器选择器按钮标签。
#[must_use]
pub fn format_monitor_button_label(
    monitors: &[DisplayMonitorInfo],
    selected_index: Option<usize>,
) -> String {
    if monitors.is_empty() {
        return "主显示器".to_string();
    }
    if let Some(idx) = selected_index
        && let Some(mon) = monitors.get(idx)
    {
        let tag = if mon.is_primary {
            format!("主屏 {}", idx + 1)
        } else {
            format!("屏幕 {}", idx + 1)
        };
        return format!("{tag} ({}x{})", mon.bounds.width(), mon.bounds.height());
    }
    if let Some(primary) = monitors.iter().find(|m| m.is_primary).or(monitors.first()) {
        format!(
            "主屏 ({}x{})",
            primary.bounds.width(),
            primary.bounds.height()
        )
    } else {
        "主显示器".to_string()
    }
}

/// 原生会话控制台交互回调集合。
pub struct SessionsViewCallbacks {
    pub on_back_to_hosts: UiAction,
    pub on_toggle_monitor_menu: UiAction,
    pub on_arrange_windows: UiCallback<WindowArrangeMode>,
    pub on_open_mini_dock: UiAction,
    pub on_minimize_all: UiAction,
    pub on_restore_all: UiAction,
    pub on_disconnect_all: UiAction,
    pub on_toggle_select_all_sessions: UiAction,
    pub on_toggle_select_session: UiCallback<Uuid>,
    pub on_toggle_expand_session: UiCallback<Uuid>,
    pub on_apply_batch_display: UiCallback<BatchDisplayUpdate>,
    pub on_toggle_focus_zoom: UiCallback<Uuid>,
    pub on_focus_session: UiCallback<Uuid>,
    pub on_toggle_fullscreen: UiCallback<Uuid>,
    pub on_set_resolution_locked: UiCallback2<Uuid, bool>,
    pub on_set_scale_mode: UiCallback2<Uuid, RdpScaleMode>,
    pub on_set_compact_chrome: UiCallback2<Uuid, bool>,
    pub on_apply_remote_preset: UiCallback2<Uuid, (u16, u16)>,
    pub on_set_zoom: UiCallback2<Uuid, u16>,
    pub on_set_desktop_scale: UiCallback2<Uuid, u16>,
    pub on_fit_to_window: UiCallback<Uuid>,
    pub on_toggle_topmost: UiCallback<Uuid>,
    pub on_disconnect_session: UiCallback<Uuid>,
    pub on_toggle_broadcast_bar: UiAction,
    pub on_start_or_stop_broadcast: UiCallback<bool>,
    pub on_set_broadcast_master: UiCallback<Uuid>,
    pub on_toggle_broadcast_target: UiCallback<Uuid>,
    pub on_toggle_target_paused: UiCallback<Uuid>,
    pub on_set_coord_mode: UiCallback<BroadcastCoordinateMode>,
    pub on_toggle_bcast_mouse: UiCallback<bool>,
    pub on_toggle_bcast_keyboard: UiCallback<bool>,
    pub on_broadcast_unicode: UiAction,
    pub on_send_key_combo: UiCallback<RdpKeyCombo>,
    pub on_emergency_stop: UiAction,
}

/// 精简垂直分隔线辅助（减少闭包重复）。
fn v_divider(theme: &ResolvedTheme) -> Div {
    div()
        .w(px(1.0))
        .h(px(16.0))
        .mx(px(2.0))
        .flex_shrink_0()
        .bg(theme.border_hairline)
}

/// 渲染 Windows 原生多会话管理与群控台主视图。
pub fn render_sessions_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    broadcast_text_input: &Entity<TextInput>,
    cb: SessionsViewCallbacks,
) -> Stateful<Div> {
    let on_back_hosts = Rc::new(cb.on_back_to_hosts);
    let on_mon_menu = cb.on_toggle_monitor_menu;
    let on_arrange = Rc::new(cb.on_arrange_windows);
    let on_open_dock = cb.on_open_mini_dock;
    let on_min_all = cb.on_minimize_all;
    let on_res_all = cb.on_restore_all;
    let on_disc_all = cb.on_disconnect_all;
    let on_sel_all_sess = cb.on_toggle_select_all_sessions;
    let on_sel_sess = Rc::new(cb.on_toggle_select_session);
    let on_expand_sess = Rc::new(cb.on_toggle_expand_session);
    let on_batch_display = Rc::new(cb.on_apply_batch_display);
    let on_focus_zoom = Rc::new(cb.on_toggle_focus_zoom);
    let on_focus = Rc::new(cb.on_focus_session);
    let on_full = Rc::new(cb.on_toggle_fullscreen);
    let on_lock = Rc::new(cb.on_set_resolution_locked);
    let on_scale = Rc::new(cb.on_set_scale_mode);
    let on_compact = Rc::new(cb.on_set_compact_chrome);
    let on_preset = Rc::new(cb.on_apply_remote_preset);
    let on_zoom = Rc::new(cb.on_set_zoom);
    let on_dpi = Rc::new(cb.on_set_desktop_scale);
    let on_fit = Rc::new(cb.on_fit_to_window);
    let on_topmost = Rc::new(cb.on_toggle_topmost);
    let on_disconnect = Rc::new(cb.on_disconnect_session);
    let on_toggle_bbar = cb.on_toggle_broadcast_bar;
    let on_toggle_bcast_active = cb.on_start_or_stop_broadcast;
    let on_set_master = Rc::new(cb.on_set_broadcast_master);
    let on_toggle_target = Rc::new(cb.on_toggle_broadcast_target);
    let on_toggle_paused = Rc::new(cb.on_toggle_target_paused);
    let on_set_coord = Rc::new(cb.on_set_coord_mode);
    let on_bcast_mouse = cb.on_toggle_bcast_mouse;
    let on_bcast_kb = cb.on_toggle_bcast_keyboard;
    let on_bcast_text = cb.on_broadcast_unicode;
    let on_combo = Rc::new(cb.on_send_key_combo);
    let on_estop = cb.on_emergency_stop;

    let bcast = &state.broadcast_state;
    let sessions = &state.sessions;
    let sessions_empty = sessions.is_empty();
    let active_count = sessions.iter().filter(|s| s.state.is_active()).count();

    // ------------------------------------------------------------------------
    // 1. 第 1 行顶部控制条（40px）：返回 | 显示器 | 6 种布局 | 迷你总控条 | 窗控 | 群控 | 全断开
    // ------------------------------------------------------------------------
    let back_bar_cb = Rc::clone(&on_back_hosts);
    let monitor_label = format_monitor_button_label(&state.monitors, state.selected_monitor_index);

    let arrange_specs: &[(WindowArrangeMode, &str, Option<IconName>)] = &[
        (
            WindowArrangeMode::SquareGrid,
            "方格微窗",
            Some(IconName::Grid),
        ),
        (
            WindowArrangeMode::FocusAndStrip,
            "1大+N小",
            Some(IconName::Columns),
        ),
        (
            WindowArrangeMode::Grid,
            "自适应",
            Some(IconName::LayoutGrid),
        ),
        (WindowArrangeMode::Horizontal, "水平", None),
        (WindowArrangeMode::Vertical, "垂直", None),
        (WindowArrangeMode::Cascade, "层叠", Some(IconName::Layers)),
    ];

    let mut arrange_group = div().flex_shrink_0().flex().items_center().gap(px(3.0));
    for (idx, &(mode, label, ic)) in arrange_specs.iter().enumerate() {
        let cb_arr = Rc::clone(&on_arrange);
        let variant = if matches!(
            mode,
            WindowArrangeMode::SquareGrid | WindowArrangeMode::FocusAndStrip
        ) {
            ButtonVariant::Secondary
        } else {
            ButtonVariant::Ghost
        };
        arrange_group = arrange_group.child(
            button(
                ("sess-arr", idx),
                theme,
                label,
                ic,
                variant,
                ButtonSize::Xs,
                sessions_empty,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if !sessions_empty {
                    cb_arr(mode, w, cx);
                }
            }),
        );
    }

    let top_control_bar = div()
        .w_full()
        .min_h(px(40.0))
        .flex_shrink_0()
        .px(px(10.0))
        .py(px(4.0))
        .bg(theme.titlebar_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap(px(6.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(
                    button(
                        "sess-back-to-hosts",
                        theme,
                        "返回列表",
                        Some(IconName::ArrowLeft),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| back_bar_cb(w, cx)),
                )
                .child(
                    button(
                        "sess-monitor-select",
                        theme,
                        monitor_label,
                        Some(IconName::Monitor),
                        if state.open_menu == ToolbarMenu::MonitorSelect {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Xs,
                        false,
                    )
                    .tabular_nums()
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cx.stop_propagation();
                        on_mon_menu(w, cx);
                    }),
                )
                .child(badge(
                    theme,
                    format!("{active_count}/{}", sessions.len()),
                    if active_count > 0 {
                        SemanticTone::Emerald
                    } else {
                        SemanticTone::Neutral
                    },
                    true,
                )),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(4.0))
                .child(arrange_group)
                .child(v_divider(theme))
                .child(
                    button(
                        "sess-open-mini-dock",
                        theme,
                        "迷你总控条",
                        Some(IconName::Sliders),
                        if state.mini_dock_open {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_open_dock(w, cx)),
                )
                .child(
                    button(
                        "sess-minimize-all",
                        theme,
                        "全部最小化",
                        Some(IconName::Minus),
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            on_min_all(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "sess-restore-all",
                        theme,
                        "全部还原",
                        Some(IconName::Maximize2),
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            on_res_all(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "sess-toggle-bcast-bar",
                        theme,
                        if bcast.active { "群控中" } else { "群控" },
                        Some(IconName::Broadcast),
                        if bcast.active {
                            ButtonVariant::Danger
                        } else if state.broadcast_bar_expanded {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_toggle_bbar(w, cx)),
                )
                .when(!sessions_empty, |el| {
                    el.child(
                        button(
                            "sess-disconnect-all",
                            theme,
                            "全部断开",
                            Some(IconName::X),
                            ButtonVariant::Danger,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_disc_all(w, cx)),
                    )
                }),
        );

    // ------------------------------------------------------------------------
    // 2. 第 2 行批量显示调控条（38px，有会话时显示）
    // ------------------------------------------------------------------------
    let batch_display_bar = if !sessions_empty {
        let selected_count = sessions
            .iter()
            .filter(|s| state.selected_session_ids.contains(&s.session_id))
            .count();
        let target_sessions: Vec<&NativeSessionItem> = if selected_count > 0 {
            sessions
                .iter()
                .filter(|s| state.selected_session_ids.contains(&s.session_id))
                .collect()
        } else {
            sessions.iter().collect()
        };

        let all_locked =
            !target_sessions.is_empty() && target_sessions.iter().all(|s| s.resolution_locked);
        let all_unlocked =
            !target_sessions.is_empty() && target_sessions.iter().all(|s| !s.resolution_locked);
        let all_fit = !target_sessions.is_empty()
            && target_sessions
                .iter()
                .all(|s| s.scale_mode == RdpScaleMode::FitAspect);
        let all_fill = !target_sessions.is_empty()
            && target_sessions
                .iter()
                .all(|s| s.scale_mode == RdpScaleMode::StretchFill);
        let all_fixed = !target_sessions.is_empty()
            && target_sessions
                .iter()
                .all(|s| s.scale_mode == RdpScaleMode::FixedZoom);
        let all_compact =
            !target_sessions.is_empty() && target_sessions.iter().all(|s| s.compact_chrome);
        let all_standard =
            !target_sessions.is_empty() && target_sessions.iter().all(|s| !s.compact_chrome);

        let check_state = if selected_count == 0 {
            CheckState::Unchecked
        } else if selected_count == sessions.len() {
            CheckState::Checked
        } else {
            CheckState::Indeterminate
        };
        let scope_label = if selected_count > 0 {
            format!("已选 {selected_count} 台")
        } else {
            format!("全部 {} 台", sessions.len())
        };

        let cb_lock_on = Rc::clone(&on_batch_display);
        let cb_lock_off = Rc::clone(&on_batch_display);
        let cb_fit_win = Rc::clone(&on_batch_display);
        let cb_scale_fit = Rc::clone(&on_batch_display);
        let cb_scale_fill = Rc::clone(&on_batch_display);
        let cb_scale_1to1 = Rc::clone(&on_batch_display);
        let cb_chrome_compact = Rc::clone(&on_batch_display);
        let cb_chrome_std = Rc::clone(&on_batch_display);

        let mut res_preset_btns = div().flex_shrink_0().flex().items_center().gap(px(3.0));
        for (idx, &(w_px, h_px, label)) in BATCH_RESOLUTION_PRESETS.iter().enumerate() {
            let cb_res = Rc::clone(&on_batch_display);
            let active = !target_sessions.is_empty()
                && target_sessions
                    .iter()
                    .all(|s| s.desktop_dimensions == (w_px, h_px));
            res_preset_btns = res_preset_btns.child(
                button(
                    ("sess-batch-res", idx),
                    theme,
                    label,
                    None,
                    if active {
                        ButtonVariant::Accent
                    } else {
                        ButtonVariant::Ghost
                    },
                    ButtonSize::Xs,
                    false,
                )
                .tabular_nums()
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    cb_res(
                        BatchDisplayUpdate {
                            resolution_locked: Some(true),
                            remote_resolution: Some((w_px, h_px)),
                            ..Default::default()
                        },
                        w,
                        cx,
                    );
                }),
            );
        }
        res_preset_btns = res_preset_btns.child(
            button(
                "sess-batch-fit-win",
                theme,
                "适配窗",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                cb_fit_win(
                    BatchDisplayUpdate {
                        fit_to_window: true,
                        ..Default::default()
                    },
                    w,
                    cx,
                );
            }),
        );

        Some(
            div()
                .w_full()
                .min_h(px(38.0))
                .flex_shrink_0()
                .px(px(12.0))
                .py(px(4.0))
                .bg(theme.card_subtle_bg)
                .border_b_1()
                .border_color(theme.border_hairline)
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(checkbox(
                            "sess-batch-select-all",
                            theme,
                            check_state,
                            None,
                            move |_, w, cx| on_sel_all_sess(w, cx),
                        ))
                        .child(badge(
                            theme,
                            scope_label,
                            if selected_count > 0 {
                                SemanticTone::Accent
                            } else {
                                SemanticTone::Neutral
                            },
                            false,
                        ))
                        .child(v_divider(theme))
                        .child(
                            button(
                                "sess-batch-lock-on",
                                theme,
                                "锁定分辨率",
                                Some(IconName::Lock),
                                if all_locked {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Secondary
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_lock_on(
                                        BatchDisplayUpdate {
                                            resolution_locked: Some(true),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(
                            button(
                                "sess-batch-lock-off",
                                theme,
                                "跟随窗口",
                                Some(IconName::Unlock),
                                if all_unlocked {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Ghost
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_lock_off(
                                        BatchDisplayUpdate {
                                            resolution_locked: Some(false),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(v_divider(theme))
                        .child(res_preset_btns),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(3.0))
                        .child(
                            button(
                                "sess-batch-scale-fit",
                                theme,
                                "等比",
                                None,
                                if all_fit {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Secondary
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_scale_fit(
                                        BatchDisplayUpdate {
                                            scale_mode: Some(RdpScaleMode::FitAspect),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(
                            button(
                                "sess-batch-scale-fill",
                                theme,
                                "铺满",
                                None,
                                if all_fill {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Secondary
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_scale_fill(
                                        BatchDisplayUpdate {
                                            scale_mode: Some(RdpScaleMode::StretchFill),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(
                            button(
                                "sess-batch-scale-1to1",
                                theme,
                                "1:1",
                                None,
                                if all_fixed {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Ghost
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .tabular_nums()
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_scale_1to1(
                                        BatchDisplayUpdate {
                                            scale_mode: Some(RdpScaleMode::FixedZoom),
                                            zoom_percent: Some(100),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(v_divider(theme))
                        .child(
                            button(
                                "sess-batch-chrome-compact",
                                theme,
                                "紧凑顶栏",
                                None,
                                if all_compact {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Secondary
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_chrome_compact(
                                        BatchDisplayUpdate {
                                            compact_chrome: Some(true),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        )
                        .child(
                            button(
                                "sess-batch-chrome-std",
                                theme,
                                "标准窗",
                                None,
                                if all_standard {
                                    ButtonVariant::Accent
                                } else {
                                    ButtonVariant::Ghost
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_chrome_std(
                                        BatchDisplayUpdate {
                                            compact_chrome: Some(false),
                                            ..Default::default()
                                        },
                                        w,
                                        cx,
                                    );
                                },
                            ),
                        ),
                ),
        )
    } else {
        None
    };

    // ------------------------------------------------------------------------
    // 3. 原生窗口层群控广播控制条（折叠/展开，激活时常驻）
    // ------------------------------------------------------------------------
    let broadcast_panel = if state.broadcast_bar_expanded || bcast.active {
        let bcast_active = bcast.active;
        let b_mouse = bcast.broadcast_mouse;
        let b_kb = bcast.broadcast_keyboard;
        let coord_cb = Rc::clone(&on_set_coord);
        let combo_cad = Rc::clone(&on_combo);
        let combo_winr = Rc::clone(&on_combo);
        let combo_esc = Rc::clone(&on_combo);
        let active_slave_count = bcast
            .target_session_ids
            .len()
            .saturating_sub(bcast.paused_session_ids.len());

        Some(
            div().px(px(12.0)).pt(px(8.0)).flex_shrink_0().child(
                surface_card(
                    theme,
                    SurfacePadding::Sm,
                    if bcast_active {
                        SurfaceTone::Danger
                    } else {
                        SurfaceTone::Warning
                    },
                )
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(8.0))
                                .child(icon(
                                    IconName::Broadcast,
                                    px(14.0),
                                    if bcast_active {
                                        theme.rose.fg
                                    } else {
                                        theme.amber.fg
                                    },
                                ))
                                .child(
                                    div()
                                        .text_size(px(12.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("窗口层群控广播"),
                                )
                                .child(badge(
                                    theme,
                                    if bcast_active {
                                        format!("广播激活 · {active_slave_count} 台受控")
                                    } else {
                                        "待机（可在下方列表切主控/受控）".to_string()
                                    },
                                    if bcast_active {
                                        SemanticTone::Rose
                                    } else {
                                        SemanticTone::Amber
                                    },
                                    true,
                                ))
                                .child(segmented_control(
                                    "bcast-coord-mode",
                                    theme,
                                    bcast.coordinate_mode,
                                    vec![
                                        SegmentOption {
                                            value: BroadcastCoordinateMode::Ratio,
                                            label: "比例".into(),
                                            icon: None,
                                        },
                                        SegmentOption {
                                            value: BroadcastCoordinateMode::Pixel1to1,
                                            label: "1:1 像素".into(),
                                            icon: None,
                                        },
                                    ],
                                    move |m, w, cx| coord_cb(m, w, cx),
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_secondary)
                                                .child("鼠标"),
                                        )
                                        .child(
                                            toggle_switch("bcast-sw-mouse", theme, b_mouse, false)
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    move |_, w, cx| {
                                                        on_bcast_mouse(!b_mouse, w, cx);
                                                    },
                                                ),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .text_size(px(11.5))
                                                .text_color(theme.text_secondary)
                                                .child("键盘"),
                                        )
                                        .child(
                                            toggle_switch("bcast-sw-kb", theme, b_kb, false)
                                                .on_mouse_down(
                                                    MouseButton::Left,
                                                    move |_, w, cx| {
                                                        on_bcast_kb(!b_kb, w, cx);
                                                    },
                                                ),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .child({
                                    let has_sessions = !sessions_empty;
                                    button(
                                        "bcast-start-stop",
                                        theme,
                                        if bcast_active {
                                            "暂停群控"
                                        } else {
                                            "启动群控"
                                        },
                                        Some(if bcast_active {
                                            IconName::Pause
                                        } else {
                                            IconName::Play
                                        }),
                                        if bcast_active {
                                            ButtonVariant::Secondary
                                        } else {
                                            ButtonVariant::Accent
                                        },
                                        ButtonSize::Xs,
                                        !has_sessions,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            if has_sessions {
                                                on_toggle_bcast_active(!bcast_active, w, cx);
                                            }
                                        },
                                    )
                                })
                                .child(
                                    button(
                                        "bcast-emergency-stop",
                                        theme,
                                        "紧急熔断 (Ctrl+Alt+Pause)",
                                        Some(IconName::ShieldAlert),
                                        ButtonVariant::Danger,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                        on_estop(w, cx)
                                    }),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(220.0))
                                .child(broadcast_text_input.clone()),
                        )
                        .child(
                            button(
                                "bcast-send-unicode",
                                theme,
                                "Unicode 群发",
                                Some(IconName::Send),
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                sessions_empty,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !sessions_empty {
                                        on_bcast_text(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "bcast-combo-cad",
                                theme,
                                "Ctrl+Alt+Del",
                                None,
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                sessions_empty,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !sessions_empty {
                                        combo_cad(RdpKeyCombo::CtrlAltDel, w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "bcast-combo-winr",
                                theme,
                                "Win+R",
                                None,
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                sessions_empty,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !sessions_empty {
                                        combo_winr(RdpKeyCombo::WinR, w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "bcast-combo-taskmgr",
                                theme,
                                "Ctrl+Shift+Esc",
                                None,
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                sessions_empty,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !sessions_empty {
                                        combo_esc(RdpKeyCombo::CtrlShiftEsc, w, cx);
                                    }
                                },
                            ),
                        ),
                ),
            ),
        )
    } else {
        None
    };

    // ------------------------------------------------------------------------
    // 4. 主区：紧凑单行会话清单（每行 ~44px，10 台同屏一览无余）
    // ------------------------------------------------------------------------
    let main_body = if sessions_empty {
        let back_empty_cb = Rc::clone(&on_back_hosts);
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.0))
            .child(empty_state(
                theme,
                IconName::Monitor,
                "尚无活跃的原生 RDP 会话",
                "返回服务器列表双击主机或批量连接后，系统将以 Windows 原生 mstscax.dll 独立顶层窗口打开，支持方格微窗、焦点放大（Ctrl+Alt+Z）与迷你总控条。",
                Some(
                    button(
                        "sess-empty-back",
                        theme,
                        "返回服务器列表",
                        Some(IconName::ArrowLeft),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| back_empty_cb(w, cx))
                    .into_any_element(),
                ),
            ))
            .into_any_element()
    } else {
        let mut rows_col = div().w_full().flex().flex_col();
        for (idx, sess) in sessions.iter().enumerate() {
            let is_selected = state.selected_session_ids.contains(&sess.session_id);
            let is_expanded = state.expanded_session_id == Some(sess.session_id);
            rows_col = rows_col.child(render_compact_session_row(
                idx,
                theme,
                sess,
                is_selected,
                is_expanded,
                state.privacy_mode,
                bcast,
                &on_sel_sess,
                &on_expand_sess,
                &on_focus_zoom,
                &on_focus,
                &on_full,
                &on_lock,
                &on_scale,
                &on_compact,
                &on_preset,
                &on_zoom,
                &on_dpi,
                &on_fit,
                &on_topmost,
                &on_set_master,
                &on_toggle_target,
                &on_toggle_paused,
                &on_disconnect,
            ));
        }

        let list_header = div()
            .w_full()
            .h(px(30.0))
            .flex_shrink_0()
            .px(px(12.0))
            .bg(theme.card_subtle_bg)
            .border_b_1()
            .border_color(theme.border_hairline)
            .flex()
            .items_center()
            .gap(px(8.0))
            .text_size(px(11.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(theme.text_muted)
            .child(div().w(px(22.0)).flex_shrink_0())
            .child(div().flex_1().min_w(px(160.0)).child("会话 / 主机"))
            .child(div().w(px(136.0)).flex_shrink_0().child("远端分辨率"))
            .child(div().w(px(126.0)).flex_shrink_0().child("缩放与形态"))
            .child(div().w(px(142.0)).flex_shrink_0().child("群控角色"))
            .child(
                div()
                    .w(px(188.0))
                    .flex_shrink_0()
                    .text_right()
                    .child("窗口控制"),
            );

        div()
            .relative()
            .flex_1()
            .min_h_0()
            .mx(px(12.0))
            .my(px(8.0))
            .rounded(px(theme.card_radius_px))
            .bg(theme.card_bg)
            .border_1()
            .border_color(theme.border_hairline)
            .shadow(glass_card_shadow(theme.is_dark))
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(
                div()
                    .absolute()
                    .top_0()
                    .left(px(14.0))
                    .right(px(14.0))
                    .h(px(1.0))
                    .bg(theme.specular_top),
            )
            .child(list_header)
            .child(
                div()
                    .id("sess-rows-scroll")
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scroll()
                    .child(rows_col),
            )
            .into_any_element()
    };

    div()
        .id("view-native-sessions")
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .child(top_control_bar)
        .when_some(batch_display_bar, |el, bar| el.child(bar))
        .when_some(broadcast_panel, |el, panel| el.child(panel))
        .child(main_body)
}

#[allow(clippy::too_many_arguments)]
fn render_compact_session_row(
    idx: usize,
    theme: &ResolvedTheme,
    sess: &NativeSessionItem,
    is_selected: bool,
    is_expanded: bool,
    privacy_mode: bool,
    bcast: &owncore_protocol::BroadcastState,
    on_toggle_select: &Rc<UiCallback<Uuid>>,
    on_toggle_expand: &Rc<UiCallback<Uuid>>,
    on_focus_zoom: &Rc<UiCallback<Uuid>>,
    on_focus: &Rc<UiCallback<Uuid>>,
    on_full: &Rc<UiCallback<Uuid>>,
    on_lock: &Rc<UiCallback2<Uuid, bool>>,
    on_scale: &Rc<UiCallback2<Uuid, RdpScaleMode>>,
    on_compact: &Rc<UiCallback2<Uuid, bool>>,
    on_preset: &Rc<UiCallback2<Uuid, (u16, u16)>>,
    on_zoom: &Rc<UiCallback2<Uuid, u16>>,
    on_dpi: &Rc<UiCallback2<Uuid, u16>>,
    on_fit: &Rc<UiCallback<Uuid>>,
    on_topmost: &Rc<UiCallback<Uuid>>,
    on_set_master: &Rc<UiCallback<Uuid>>,
    on_toggle_target: &Rc<UiCallback<Uuid>>,
    on_toggle_paused: &Rc<UiCallback<Uuid>>,
    on_disconnect: &Rc<UiCallback<Uuid>>,
) -> Div {
    let sid = sess.session_id;
    let (_state_text, state_tone) = session_state_badge(&sess.state);
    let is_master = bcast.master_session_id == Some(sid);
    let is_target = bcast.target_session_ids.contains(&sid);
    let is_paused = bcast.paused_session_ids.contains(&sid);
    let has_hwnd = sess.hwnd.is_some();
    let order_no = sess.tile_index.unwrap_or(idx + 1);

    let dot_color = match state_tone {
        SemanticTone::Emerald => theme.emerald.fg,
        SemanticTone::Amber => theme.amber.fg,
        SemanticTone::Rose => theme.rose.fg,
        SemanticTone::Accent => theme.accent.fg,
        SemanticTone::Violet => theme.violet.fg,
        SemanticTone::Neutral => theme.text_muted,
    };

    let raw_endpoint = format!("{}:{}", sess.host, sess.port);
    let endpoint_display = mask_if_private(&raw_endpoint, privacy_mode, mask_host);
    let (res_label, res_tone) = format_resolution_lock_badge(
        sess.desktop_dimensions,
        sess.resolution_locked,
        sess.dynamic_supported,
    );
    let (scale_label, scale_tone) = format_scale_mode_badge(sess.scale_mode, sess.zoom_percent);

    let cb_sel = Rc::clone(on_toggle_select);
    let cb_exp = Rc::clone(on_toggle_expand);
    let cb_zoom_tog = Rc::clone(on_focus_zoom);
    let cb_focus = Rc::clone(on_focus);
    let cb_lock_click = Rc::clone(on_lock);
    let cb_master = Rc::clone(on_set_master);
    let cb_target = Rc::clone(on_toggle_target);
    let cb_pause = Rc::clone(on_toggle_paused);
    let cb_disc = Rc::clone(on_disconnect);

    let locked_now = sess.resolution_locked;
    let hover_bg = theme.card_bg_hover;
    let row_bg = if is_selected {
        Some(theme.row_selected)
    } else if bcast.active && is_master {
        Some(theme.amber.bg)
    } else if bcast.active && is_target && !is_paused {
        Some(theme.rose.bg)
    } else {
        None
    };

    let main_row = div()
        .id(("sess-row", idx))
        .w_full()
        .h(px(44.0))
        .px(px(12.0))
        .flex_shrink_0()
        .border_b_1()
        .border_color(theme.border_subtle)
        .when_some(row_bg, |el, bg| el.bg(bg))
        .hover(move |s| s.bg(hover_bg))
        .flex()
        .items_center()
        .gap(px(8.0))
        // 1. 勾选框
        .child(div().w(px(22.0)).flex_shrink_0().child(checkbox(
            ("sess-row-chk", idx),
            theme,
            if is_selected {
                CheckState::Checked
            } else {
                CheckState::Unchecked
            },
            None,
            move |_, w, cx| cb_sel(sid, w, cx),
        )))
        // 2. 状态圆点 + 序号 + 名称 + 脱敏地址
        .child(
            div()
                .flex_1()
                .min_w(px(160.0))
                .overflow_hidden()
                .flex()
                .items_center()
                .gap(px(7.0))
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .rounded(px(99.0))
                        .bg(dot_color)
                        .flex_shrink_0(),
                )
                .child(
                    div()
                        .font_family(theme.fonts.mono_family.clone())
                        .font_fallbacks(theme.fonts.mono_font_fallbacks())
                        .tabular_nums()
                        .text_size(px(11.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_muted)
                        .flex_shrink_0()
                        .child(format!("#{order_no}")),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(SharedString::from(sess.display_name.clone())),
                        )
                        .child(
                            div()
                                .font_family(theme.fonts.mono_family.clone())
                                .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                .tabular_nums()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child(SharedString::from(endpoint_display)),
                        ),
                ),
        )
        // 3. 远端分辨率 + 锁状态徽章（点击可快捷切锁）
        .child(
            div()
                .id(("sess-row-res-badge", idx))
                .w(px(136.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .when(has_hwnd, |el| el.cursor_pointer())
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if has_hwnd {
                        cb_lock_click(sid, !locked_now, w, cx);
                    }
                })
                .child(badge(theme, res_label, res_tone, false)),
        )
        // 4. 缩放与微窗/放大形态徽章
        .child(
            div()
                .w(px(126.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(4.0))
                .overflow_hidden()
                .child(badge(theme, scale_label, scale_tone, false))
                .when(sess.focus_zoomed, |el| {
                    el.child(badge(theme, "已放大", SemanticTone::Emerald, false))
                })
                .when(!sess.focus_zoomed && sess.compact_chrome, |el| {
                    el.child(badge(theme, "微窗", SemanticTone::Neutral, false))
                })
                .when(sess.fullscreen, |el| {
                    el.child(badge(theme, "全屏", SemanticTone::Violet, false))
                }),
        )
        // 5. 群控角色胶囊快捷切换
        .child(
            div()
                .w(px(142.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(3.0))
                .child(
                    button(
                        ("sess-r-master", idx),
                        theme,
                        if is_master { "主控" } else { "设主" },
                        None,
                        if is_master {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Ghost
                        },
                        ButtonSize::Xs,
                        is_master,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !is_master {
                            cb_master(sid, w, cx);
                        }
                    }),
                )
                .when(!is_master, |el| {
                    el.child(
                        button(
                            ("sess-r-slave", idx),
                            theme,
                            if is_target { "受控" } else { "加入" },
                            None,
                            if is_target {
                                ButtonVariant::Accent
                            } else {
                                ButtonVariant::Secondary
                            },
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_target(sid, w, cx)),
                    )
                })
                .when(is_target, |el| {
                    el.child(
                        button(
                            ("sess-r-mute", idx),
                            theme,
                            if is_paused { "恢复" } else { "静音" },
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_pause(sid, w, cx)),
                    )
                }),
        )
        // 6. 行末动作：放大/还原 | 聚焦 | 微调 | 断开
        .child(
            div()
                .w(px(188.0))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_end()
                .gap(px(3.0))
                .child(
                    button(
                        ("sess-r-zoom", idx),
                        theme,
                        if sess.focus_zoomed {
                            "还原"
                        } else {
                            "放大"
                        },
                        None,
                        if sess.focus_zoomed {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Xs,
                        !has_hwnd,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if has_hwnd {
                            cb_zoom_tog(sid, w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        ("sess-r-focus", idx),
                        theme,
                        "聚焦",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        !has_hwnd,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if has_hwnd {
                            cb_focus(sid, w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        ("sess-r-tune", idx),
                        theme,
                        "微调",
                        Some(if is_expanded {
                            IconName::ChevronDown
                        } else {
                            IconName::ChevronRight
                        }),
                        if is_expanded {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Ghost
                        },
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_exp(sid, w, cx)),
                )
                .child(
                    button(
                        ("sess-r-disc", idx),
                        theme,
                        "",
                        Some(IconName::X),
                        ButtonVariant::Danger,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_disc(sid, w, cx)),
                ),
        );

    let expanded_strip = if is_expanded {
        Some(render_expanded_session_drawer(
            idx, theme, sess, has_hwnd, on_lock, on_scale, on_compact, on_preset, on_zoom, on_dpi,
            on_fit, on_full, on_topmost,
        ))
    } else {
        None
    };

    div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .child(main_row)
        .when_some(expanded_strip, |el, strip| el.child(strip))
}

/// 渲染被点击「微调」后展开的单行精简参数抽屉（固定倍率 50–200%、远程 DPI、单独分辨率预设、全屏、置顶）。
#[allow(clippy::too_many_arguments)]
fn render_expanded_session_drawer(
    idx: usize,
    theme: &ResolvedTheme,
    sess: &NativeSessionItem,
    has_hwnd: bool,
    on_lock: &Rc<UiCallback2<Uuid, bool>>,
    on_scale: &Rc<UiCallback2<Uuid, RdpScaleMode>>,
    on_compact: &Rc<UiCallback2<Uuid, bool>>,
    on_preset: &Rc<UiCallback2<Uuid, (u16, u16)>>,
    on_zoom: &Rc<UiCallback2<Uuid, u16>>,
    on_dpi: &Rc<UiCallback2<Uuid, u16>>,
    on_fit: &Rc<UiCallback<Uuid>>,
    on_full: &Rc<UiCallback<Uuid>>,
    on_topmost: &Rc<UiCallback<Uuid>>,
) -> Div {
    let sid = sess.session_id;
    let cb_lock = Rc::clone(on_lock);
    let cb_fit_s = Rc::clone(on_scale);
    let cb_fill_s = Rc::clone(on_scale);
    let cb_comp = Rc::clone(on_compact);
    let cb_fit = Rc::clone(on_fit);
    let cb_full = Rc::clone(on_full);
    let cb_top = Rc::clone(on_topmost);
    let locked_now = sess.resolution_locked;
    let compact_now = sess.compact_chrome;

    let fail_detail = match &sess.state {
        RdpSessionState::Failed { message, .. } => Some(message.clone()),
        _ => None,
    };

    let mut res_row = div()
        .w_full()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .child(
            div()
                .w(px(58.0))
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(theme.text_muted)
                .child("远端预设"),
        );
    for (pidx, &(w_px, h_px, label)) in ROW_RESOLUTION_PRESETS.iter().enumerate() {
        let active = sess.desktop_dimensions == (w_px, h_px);
        let cb_p = Rc::clone(on_preset);
        res_row = res_row.child(
            button(
                ("sess-exp-res", idx * 100 + pidx),
                theme,
                label,
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .tabular_nums()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_p(sid, (w_px, h_px), w, cx);
                }
            }),
        );
    }
    res_row = res_row
        .child(
            button(
                ("sess-exp-fit", idx),
                theme,
                "适配当前窗",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_fit(sid, w, cx);
                }
            }),
        )
        .child(v_divider(theme))
        .child(
            button(
                ("sess-exp-lock", idx),
                theme,
                if locked_now {
                    "已锁分辨率"
                } else {
                    "跟随窗口中"
                },
                Some(if locked_now {
                    IconName::Lock
                } else {
                    IconName::Unlock
                }),
                if locked_now {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_lock(sid, !locked_now, w, cx);
                }
            }),
        )
        .child(
            button(
                ("sess-exp-compact", idx),
                theme,
                if compact_now {
                    "标准顶栏"
                } else {
                    "紧凑顶栏"
                },
                None,
                if compact_now {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_comp(sid, !compact_now, w, cx);
                }
            }),
        )
        .child(
            button(
                ("sess-exp-full", idx),
                theme,
                if sess.fullscreen {
                    "退出全屏"
                } else {
                    "全屏"
                },
                Some(if sess.fullscreen {
                    IconName::Minimize2
                } else {
                    IconName::Maximize2
                }),
                if sess.fullscreen {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_full(sid, w, cx);
                }
            }),
        )
        .child(
            button(
                ("sess-exp-topmost", idx),
                theme,
                if sess.topmost {
                    "取消置顶"
                } else {
                    "窗口置顶"
                },
                None,
                if sess.topmost {
                    ButtonVariant::Primary
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_top(sid, w, cx);
                }
            }),
        );

    let mut zoom_dpi_row = div()
        .w_full()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .child(
            div()
                .w(px(58.0))
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(theme.text_muted)
                .child("缩放倍率"),
        )
        .child(
            button(
                ("sess-exp-sc-fit", idx),
                theme,
                "等比",
                None,
                if sess.scale_mode == RdpScaleMode::FitAspect {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_fit_s(sid, RdpScaleMode::FitAspect, w, cx);
                }
            }),
        )
        .child(
            button(
                ("sess-exp-sc-fill", idx),
                theme,
                "铺满",
                None,
                if sess.scale_mode == RdpScaleMode::StretchFill {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_fill_s(sid, RdpScaleMode::StretchFill, w, cx);
                }
            }),
        );

    for &pct in ZOOM_PRESETS {
        let active_z = sess.scale_mode == RdpScaleMode::FixedZoom && sess.zoom_percent == pct;
        let cb_z = Rc::clone(on_zoom);
        zoom_dpi_row = zoom_dpi_row.child(
            button(
                ("sess-exp-z", idx * 1000 + usize::from(pct)),
                theme,
                format!("{pct}%"),
                None,
                if active_z {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Ghost
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .tabular_nums()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_z(sid, pct, w, cx);
                }
            }),
        );
    }

    zoom_dpi_row = zoom_dpi_row.child(v_divider(theme)).child(
        div()
            .tabular_nums()
            .text_size(px(11.0))
            .text_color(theme.text_muted)
            .child(format_dpi_badge(
                sess.requested_dpi_scale,
                sess.effective_dpi_scale,
            )),
    );

    for &scale in DPI_PRESETS {
        let active_d = sess.requested_dpi_scale == scale;
        let cb_d = Rc::clone(on_dpi);
        zoom_dpi_row = zoom_dpi_row.child(
            button(
                ("sess-exp-dpi", idx * 1000 + usize::from(scale)),
                theme,
                format_dpi_preset_label(scale),
                None,
                if active_d {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Ghost
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .tabular_nums()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_d(sid, scale, w, cx);
                }
            }),
        );
    }

    div()
        .w_full()
        .flex_shrink_0()
        .px(px(16.0))
        .py(px(8.0))
        .bg(theme.card_subtle_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .flex_col()
        .gap(px(6.0))
        .when_some(fail_detail, |el, msg| {
            el.child(
                div()
                    .w_full()
                    .px(px(9.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(theme.rose.bg)
                    .border_1()
                    .border_color(theme.rose.border)
                    .text_size(px(11.5))
                    .text_color(theme.rose.fg)
                    .child(SharedString::from(msg)),
            )
        })
        .child(res_row)
        .child(zoom_dpi_row)
}

/// 渲染连接时临时输入密码弹窗（`AskOnConnect`）。
pub fn render_password_prompt_modal(
    theme: &ResolvedTheme,
    prompt: &PasswordPromptState,
    password_input: &Entity<TextInput>,
    on_submit: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let body = div()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .text_size(px(12.5))
                .text_color(theme.text_secondary)
                .child(SharedString::from(format!(
                    "请输入 {} ({}:{}) 的用户 {} 登录密码（本次仅驻留 Zeroizing 内存，绝不落盘；按回车立即连接）：",
                    prompt.display_name, prompt.host, prompt.port, prompt.username
                ))),
        )
        .child(password_input.clone())
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-ask-password",
        theme,
        px(460.0),
        "输入临时 RDP 登录密码",
        Some("AskOnConnect 凭据不会持久化至本地或云端".into()),
        body,
        vec![
            button(
                "askpw-cancel",
                theme,
                "取消",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
            button(
                "askpw-connect",
                theme,
                "建立连接",
                Some(IconName::Play),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_submit(w, cx))
            .into_any_element(),
        ],
        on_close,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use owncore_protocol::{ErrorCode, RdpDisplayMode};
    use owncore_rdp::{ScreenRect, is_valid_zoom_level};

    #[test]
    fn zoom_and_dpi_presets_and_badges_format_cleanly() {
        for &pct in ZOOM_PRESETS {
            assert!(
                is_valid_zoom_level(pct),
                "zoom preset {pct}% must be accepted by owncore-rdp"
            );
        }
        assert_eq!(DPI_PRESETS, &[0, 100, 125, 150, 175, 200]);

        // 正交分辨率锁徽章与缩放填充徽章
        assert_eq!(
            format_resolution_lock_badge((1920, 1080), true, true),
            ("1920x1080 · 锁".to_string(), SemanticTone::Accent)
        );
        assert_eq!(
            format_resolution_lock_badge((1920, 1080), false, true),
            ("1920x1080 · 动态".to_string(), SemanticTone::Emerald)
        );
        assert_eq!(
            format_resolution_lock_badge((1280, 720), false, false),
            ("1280x720 · 回退".to_string(), SemanticTone::Amber)
        );
        assert_eq!(
            format_scale_mode_badge(RdpScaleMode::FitAspect, 0),
            ("等比".to_string(), SemanticTone::Neutral)
        );
        assert_eq!(
            format_scale_mode_badge(RdpScaleMode::StretchFill, 0),
            ("铺满".to_string(), SemanticTone::Accent)
        );
        assert_eq!(
            format_scale_mode_badge(RdpScaleMode::FixedZoom, 125),
            ("125%".to_string(), SemanticTone::Violet)
        );
        assert_eq!(
            format_scale_mode_badge(RdpScaleMode::FixedZoom, 0),
            ("100%".to_string(), SemanticTone::Violet)
        );

        // 旧三态显示模式徽章兼容
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::DynamicResolution, 100, true),
            ("动态分辨率".to_string(), SemanticTone::Accent)
        );
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::DynamicResolution, 0, false),
            ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
        );
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::FitAspect, 0, true),
            ("等比适应窗口".to_string(), SemanticTone::Accent)
        );
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::FitAspect, 0, false),
            ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
        );
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::FixedZoom, 125, true),
            ("画布 125%".to_string(), SemanticTone::Accent)
        );
        assert_eq!(
            format_display_mode_badge(RdpDisplayMode::FixedZoom, 0, true),
            ("画布 100%".to_string(), SemanticTone::Accent)
        );

        // 远程 DPI 徽章与按钮文案
        assert_eq!(
            format_dpi_badge(AUTO_DPI_SCALE_FACTOR, 150),
            "DPI 自动 (150%)"
        );
        assert_eq!(
            format_dpi_badge(AUTO_DPI_SCALE_FACTOR, 0),
            "DPI 自动 (100%)"
        );
        assert_eq!(format_dpi_badge(125, 125), "DPI 125%");
        assert_eq!(format_dpi_preset_label(AUTO_DPI_SCALE_FACTOR), "跟随本机");
        assert_eq!(format_dpi_preset_label(175), "175%");
    }

    #[test]
    fn session_state_badge_and_monitor_label_format_cleanly() {
        assert_eq!(
            session_state_badge(&RdpSessionState::Connecting),
            ("连接中".to_string(), SemanticTone::Amber)
        );
        assert_eq!(
            session_state_badge(&RdpSessionState::Connected {
                width: 1920,
                height: 1080
            }),
            ("已连接".to_string(), SemanticTone::Emerald)
        );
        assert_eq!(
            session_state_badge(&RdpSessionState::Reconnecting {
                attempt: 2,
                max_attempts: 5
            }),
            ("重连 2/5".to_string(), SemanticTone::Amber)
        );
        assert_eq!(
            session_state_badge(&RdpSessionState::Failed {
                code: ErrorCode::RdpConnectFailed,
                message: "timeout".to_string()
            }),
            ("连接失败".to_string(), SemanticTone::Rose)
        );

        let mons = vec![
            DisplayMonitorInfo {
                index: 0,
                name: "显示器 1".to_string(),
                bounds: ScreenRect::new(0, 0, 1920, 1080),
                work_area: ScreenRect::new(0, 0, 1920, 1040),
                is_primary: true,
            },
            DisplayMonitorInfo {
                index: 1,
                name: "显示器 2".to_string(),
                bounds: ScreenRect::new(1920, 0, 4480, 1440),
                work_area: ScreenRect::new(1920, 0, 4480, 1400),
                is_primary: false,
            },
        ];
        assert_eq!(format_monitor_button_label(&mons, None), "主屏 (1920x1080)");
        assert_eq!(
            format_monitor_button_label(&mons, Some(0)),
            "主屏 1 (1920x1080)"
        );
        assert_eq!(
            format_monitor_button_label(&mons, Some(1)),
            "屏幕 2 (2560x1440)"
        );
        assert_eq!(format_monitor_button_label(&[], None), "主显示器");
    }
}
