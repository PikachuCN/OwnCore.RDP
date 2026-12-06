//! Windows 原生 `mstscax.dll` 多会话管理与窗口层「群控」控制台。
//!
//! 完整支持：
//! - 顶部单行 `40px` 液态玻璃控制条：返回列表 | 物理显示器选择 | 网格平铺 / 水平 / 垂直 / 层叠 /
//!   全部最小化 / 全部还原 / 全部断开 | 群控开关；
//! - 折叠/展开原生窗口层群控条（驱动 `NativeSessionManager::broadcast()` + `NativeHwndBroadcastTarget`）：
//!   主控/受控角色管理、单机静默、`Ratio` 异构比例 / `1:1 像素`、鼠标/键盘独立开关、
//!   Unicode 文本广播输入框（按回车直接群发）、快捷组合键与 `Ctrl+Alt+Pause` 全局紧急熔断；
//! - 液态玻璃原生会话卡片网格（实时同步 `NativeSessionSnapshot`）：状态、隐私脱敏地址、分辨率、
//!   三态显示模式（动态分辨率 / 等比适应 / 固定画布倍率 50–200%）、远程 DPI、全屏/置顶状态，
//!   每卡提供显示与远程 DPI 实时控制、适配窗口、置前聚焦、全屏、置顶、群控角色与断开；
//! - 连接时临时密码询问弹窗（`AskOnConnect`，按回车立即连接，绝不落盘）。

use std::rc::Rc;

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
};
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, BroadcastCoordinateMode, RdpDisplayMode, RdpKeyCombo, RdpSessionState,
    WindowArrangeMode, mask_host, mask_if_private,
};
use owncore_rdp::DisplayMonitorInfo;
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::state::{DesktopState, NativeSessionItem, PasswordPromptState, ToolbarMenu};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, SegmentOption, SurfacePadding, SurfaceTone,
    TabularNumsExt, badge, button, empty_state, modal_shell, segmented_control, surface_card,
    toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback, UiCallback2};

/// 支持的原生画布固定缩放档位（与 `owncore_rdp::ALLOWED_ZOOM_LEVELS` 对齐）。
pub const ZOOM_PRESETS: &[u16] = &[50, 75, 100, 125, 150, 200];

/// 支持的远程 Windows DPI 缩放档位（`0` 表示自动跟随当前显示器 DPI）。
pub const DPI_PRESETS: &[u16] = &[AUTO_DPI_SCALE_FACTOR, 100, 125, 150, 175, 200];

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

/// 格式化当前会话三态显示模式徽章文案与语义色调（零 Emoji）。
#[must_use]
pub fn format_display_mode_badge(
    display_mode: RdpDisplayMode,
    zoom_percent: u16,
    dynamic_supported: bool,
) -> (String, SemanticTone) {
    match display_mode {
        RdpDisplayMode::DynamicResolution => {
            if dynamic_supported {
                ("动态分辨率".to_string(), SemanticTone::Accent)
            } else {
                ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
            }
        }
        RdpDisplayMode::FitAspect => {
            if dynamic_supported {
                ("等比适应窗口".to_string(), SemanticTone::Accent)
            } else {
                ("等比适应(远端回退)".to_string(), SemanticTone::Amber)
            }
        }
        RdpDisplayMode::FixedZoom => {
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
    pub on_minimize_all: UiAction,
    pub on_restore_all: UiAction,
    pub on_disconnect_all: UiAction,
    pub on_focus_session: UiCallback<Uuid>,
    pub on_toggle_fullscreen: UiCallback<Uuid>,
    pub on_set_display_mode: UiCallback2<Uuid, RdpDisplayMode>,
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
    let on_min_all = cb.on_minimize_all;
    let on_res_all = cb.on_restore_all;
    let on_disc_all = cb.on_disconnect_all;
    let on_focus = Rc::new(cb.on_focus_session);
    let on_full = Rc::new(cb.on_toggle_fullscreen);
    let on_display_mode = Rc::new(cb.on_set_display_mode);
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
    // 1. 顶栏单行 40px 控制条：返回列表 | 显示器选择 | 一键排列与批量窗控 | 群控
    // ------------------------------------------------------------------------
    let back_bar_cb = Rc::clone(&on_back_hosts);
    let arr_grid = Rc::clone(&on_arrange);
    let arr_horiz = Rc::clone(&on_arrange);
    let arr_vert = Rc::clone(&on_arrange);
    let arr_casc = Rc::clone(&on_arrange);

    let monitor_label = format_monitor_button_label(&state.monitors, state.selected_monitor_index);

    let top_control_bar = div()
        .w_full()
        .h(px(40.0))
        .flex_shrink_0()
        .px(px(10.0))
        .bg(theme.titlebar_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(6.0))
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
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cx.stop_propagation();
                        on_mon_menu(w, cx);
                    }),
                )
                .child(badge(
                    theme,
                    format!("{active_count}/{} 在线", sessions.len()),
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
                .items_center()
                .gap(px(4.0))
                .child(
                    button(
                        "sess-arrange-grid",
                        theme,
                        "网格平铺",
                        Some(IconName::LayoutGrid),
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            arr_grid(WindowArrangeMode::Grid, w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "sess-arrange-horiz",
                        theme,
                        "水平",
                        None,
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            arr_horiz(WindowArrangeMode::Horizontal, w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "sess-arrange-vert",
                        theme,
                        "垂直",
                        None,
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            arr_vert(WindowArrangeMode::Vertical, w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "sess-arrange-cascade",
                        theme,
                        "层叠",
                        Some(IconName::Layers),
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        sessions_empty,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !sessions_empty {
                            arr_casc(WindowArrangeMode::Cascade, w, cx);
                        }
                    }),
                )
                .child(
                    div()
                        .w(px(1.0))
                        .h(px(16.0))
                        .mx(px(2.0))
                        .bg(theme.border_hairline),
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
    // 2. 原生窗口层群控广播控制条（折叠/展开，激活时常驻）
    // ------------------------------------------------------------------------
    let broadcast_panel = if state.broadcast_bar_expanded || bcast.active {
        let bcast_active = bcast.active;
        let b_mouse = bcast.broadcast_mouse;
        let b_kb = bcast.broadcast_keyboard;
        let coord_cb = Rc::clone(&on_set_coord);

        let mut member_chips = div().flex().flex_wrap().items_center().gap(px(5.0));
        if sessions.is_empty() {
            member_chips = member_chips.child(
                div()
                    .text_size(px(11.5))
                    .text_color(theme.text_muted)
                    .child(
                        "暂无活跃原生会话；建立 2 台及以上 RDP 连接后即可指定主控并勾选受控会话。",
                    ),
            );
        } else {
            for (idx, sess) in sessions.iter().enumerate() {
                let sid = sess.session_id;
                let is_master = bcast.master_session_id == Some(sid);
                let is_target = bcast.target_session_ids.contains(&sid);
                let is_paused = bcast.paused_session_ids.contains(&sid);

                let cb_m = Rc::clone(&on_set_master);
                let cb_t = Rc::clone(&on_toggle_target);
                let cb_p = Rc::clone(&on_toggle_paused);

                member_chips = member_chips.child(
                    div()
                        .id(("bcast-member", idx))
                        .px(px(8.0))
                        .py(px(4.0))
                        .rounded(px(8.0))
                        .bg(if is_master {
                            theme.amber.bg
                        } else if is_target && !is_paused {
                            theme.rose.bg
                        } else {
                            theme.inset_bg
                        })
                        .border_1()
                        .border_color(if is_master {
                            theme.amber.border
                        } else if is_target {
                            theme.rose.border
                        } else {
                            theme.border_hairline
                        })
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .text_size(px(11.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(SharedString::from(sess.display_name.clone())),
                        )
                        .child(
                            button(
                                ("bcast-set-m", idx),
                                theme,
                                if is_master { "主控" } else { "设主控" },
                                None,
                                if is_master {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Ghost
                                },
                                ButtonSize::Xs,
                                is_master,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_master {
                                        cb_m(sid, w, cx);
                                    }
                                },
                            ),
                        )
                        .when(!is_master, |el| {
                            el.child(
                                button(
                                    ("bcast-tog-t", idx),
                                    theme,
                                    if is_target {
                                        "受控中"
                                    } else {
                                        "加入受控"
                                    },
                                    None,
                                    if is_target {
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
                                        cb_t(sid, w, cx);
                                    },
                                ),
                            )
                        })
                        .when(is_target, |el| {
                            el.child(
                                button(
                                    ("bcast-pause-t", idx),
                                    theme,
                                    if is_paused { "恢复" } else { "静音" },
                                    Some(if is_paused {
                                        IconName::Play
                                    } else {
                                        IconName::Pause
                                    }),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_p(sid, w, cx);
                                    },
                                ),
                            )
                        }),
                );
            }
        }

        let combo_cad = Rc::clone(&on_combo);
        let combo_winr = Rc::clone(&on_combo);
        let combo_esc = Rc::clone(&on_combo);
        let active_slave_count = bcast
            .target_session_ids
            .len()
            .saturating_sub(bcast.paused_session_ids.len());

        Some(
            div().px(px(12.0)).pt(px(10.0)).flex_shrink_0().child(
                surface_card(
                    theme,
                    SurfacePadding::Sm,
                    if bcast_active {
                        SurfaceTone::Danger
                    } else {
                        SurfaceTone::Warning
                    },
                )
                .gap(px(9.0))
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
                                    px(15.0),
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
                                        .child("原生窗口层群控广播控制器"),
                                )
                                .child(badge(
                                    theme,
                                    if bcast_active {
                                        format!("广播激活 · {active_slave_count} 台受控")
                                    } else {
                                        "待机".to_string()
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
                                            label: "比例 (Ratio)".into(),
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
                                .gap(px(6.0))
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
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            on_estop(w, cx);
                                        },
                                    ),
                                ),
                        ),
                )
                .child(member_chips)
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(240.0))
                                .child(broadcast_text_input.clone()),
                        )
                        .child(
                            button(
                                "bcast-send-unicode",
                                theme,
                                "Unicode 群发（回车）",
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
    // 3. 主区：优雅的液态玻璃原生会话卡片网格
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
                "返回服务器列表双击主机或批量连接后，系统将以 Windows 原生 mstscax.dll 独立顶层窗口打开，并在此处统一进行多屏平铺、缩放与窗口层群控。",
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
        let mut cards_grid = div()
            .w_full()
            .p(px(14.0))
            .flex()
            .flex_wrap()
            .items_start()
            .gap(px(12.0));

        for (idx, sess) in sessions.iter().enumerate() {
            cards_grid = cards_grid.child(render_native_session_card(
                idx,
                theme,
                sess,
                state.privacy_mode,
                bcast,
                &on_focus,
                &on_full,
                &on_display_mode,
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

        div()
            .id("sess-cards-scroll")
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_y_scroll()
            .child(cards_grid)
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
        .when_some(broadcast_panel, |el, panel| el.child(panel))
        .child(main_body)
}

#[allow(clippy::too_many_arguments)]
fn render_native_session_card(
    idx: usize,
    theme: &ResolvedTheme,
    sess: &NativeSessionItem,
    privacy_mode: bool,
    bcast: &owncore_protocol::BroadcastState,
    on_focus: &Rc<UiCallback<Uuid>>,
    on_full: &Rc<UiCallback<Uuid>>,
    on_display_mode: &Rc<UiCallback2<Uuid, RdpDisplayMode>>,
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
    let (state_text, state_tone) = session_state_badge(&sess.state);
    let is_master = bcast.master_session_id == Some(sid);
    let is_target = bcast.target_session_ids.contains(&sid);
    let is_paused = bcast.paused_session_ids.contains(&sid);
    let has_hwnd = sess.hwnd.is_some();

    let card_tone = if bcast.active && is_master {
        SurfaceTone::Warning
    } else if bcast.active && is_target && !is_paused {
        SurfaceTone::Danger
    } else {
        SurfaceTone::Default
    };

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
    let (dw, dh) = sess.desktop_dimensions;
    let (mode_label, mode_tone) =
        format_display_mode_badge(sess.display_mode, sess.zoom_percent, sess.dynamic_supported);
    let dpi_label = format_dpi_badge(sess.requested_dpi_scale, sess.effective_dpi_scale);

    let cb_focus = Rc::clone(on_focus);
    let cb_full = Rc::clone(on_full);
    let cb_mode_dyn = Rc::clone(on_display_mode);
    let cb_mode_fit = Rc::clone(on_display_mode);
    let cb_fit = Rc::clone(on_fit);
    let cb_top = Rc::clone(on_topmost);
    let cb_master = Rc::clone(on_set_master);
    let cb_target = Rc::clone(on_toggle_target);
    let cb_pause = Rc::clone(on_toggle_paused);
    let cb_disc = Rc::clone(on_disconnect);

    // 第 1 行（显示）：动态分辨率 | 等比适应 | 50–200% | 适配窗口
    let mut display_row = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .child(
            div()
                .w(px(50.0))
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(theme.text_muted)
                .child("显示"),
        )
        .child(
            button(
                ("sess-mode-dyn", idx),
                theme,
                "动态分辨率",
                None,
                if sess.display_mode == RdpDisplayMode::DynamicResolution {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_mode_dyn(sid, RdpDisplayMode::DynamicResolution, w, cx);
                }
            }),
        )
        .child(
            button(
                ("sess-mode-fit", idx),
                theme,
                "等比适应",
                None,
                if sess.display_mode == RdpDisplayMode::FitAspect {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !has_hwnd,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if has_hwnd {
                    cb_mode_fit(sid, RdpDisplayMode::FitAspect, w, cx);
                }
            }),
        );

    for &pct in ZOOM_PRESETS {
        let active_zoom =
            sess.display_mode == RdpDisplayMode::FixedZoom && sess.zoom_percent == pct;
        let cb_z = Rc::clone(on_zoom);
        display_row = display_row.child(
            button(
                ("sess-zoom", idx * 1000 + usize::from(pct)),
                theme,
                format!("{pct}%"),
                None,
                if active_zoom {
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

    display_row = display_row.child(
        button(
            ("sess-fit-window", idx),
            theme,
            "适配窗口",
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
    );

    // 第 2 行（远程 DPI）：跟随本机 (0) | 100% 125% 150% 175% 200%
    let mut dpi_row = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(4.0))
        .child(
            div()
                .w(px(50.0))
                .flex_shrink_0()
                .text_size(px(11.0))
                .text_color(theme.text_muted)
                .child("远程 DPI"),
        );

    for &scale in DPI_PRESETS {
        let active_dpi = sess.requested_dpi_scale == scale;
        let cb_d = Rc::clone(on_dpi);
        dpi_row = dpi_row.child(
            button(
                ("sess-dpi", idx * 1000 + usize::from(scale)),
                theme,
                format_dpi_preset_label(scale),
                None,
                if active_dpi {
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

    let fail_detail = match &sess.state {
        RdpSessionState::Failed { message, .. } => Some(message.clone()),
        _ => None,
    };

    surface_card(theme, SurfacePadding::Md, card_tone)
        .w(px(456.0))
        .max_w_full()
        .gap(px(10.0))
        // 卡片顶行：状态点 + 名称 + 状态徽章 + 群控角色徽章
        .child(
            div()
                .w_full()
                .flex()
                .items_start()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(7.0))
                                .child(
                                    div()
                                        .w(px(7.5))
                                        .h(px(7.5))
                                        .rounded(px(99.0))
                                        .bg(dot_color)
                                        .flex_shrink_0(),
                                )
                                .child(
                                    div()
                                        .text_size(px(14.0))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(theme.text_primary)
                                        .child(SharedString::from(sess.display_name.clone())),
                                ),
                        )
                        .child(
                            div()
                                .font_family(theme.fonts.mono_family.clone())
                                .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                .tabular_nums()
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .child(format!("{endpoint_display} · {dw}x{dh}")),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_end()
                        .gap(px(4.0))
                        .child(badge(theme, state_text, state_tone, true))
                        .when(is_master, |el| {
                            el.child(badge(theme, "群控主控", SemanticTone::Amber, false))
                        })
                        .when(is_target && !is_paused, |el| {
                            el.child(badge(theme, "群控受控", SemanticTone::Rose, false))
                        })
                        .when(is_target && is_paused, |el| {
                            el.child(badge(theme, "受控静音", SemanticTone::Neutral, false))
                        }),
                ),
        )
        // 当前原生窗口特性状态胶囊行
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(5.0))
                .child(badge(theme, mode_label, mode_tone, false))
                .child(badge(theme, dpi_label, SemanticTone::Neutral, false))
                .when(sess.fullscreen, |el| {
                    el.child(badge(theme, "无边框全屏", SemanticTone::Violet, false))
                })
                .when(sess.topmost, |el| {
                    el.child(badge(theme, "窗口置顶", SemanticTone::Emerald, false))
                })
                .when(sess.approval_ticket_id.is_some(), |el| {
                    el.child(badge(theme, "手机强审批", SemanticTone::Amber, false))
                }),
        )
        // 若发生错误显示脱敏原因
        .when_some(fail_detail, |el, msg| {
            el.child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .px(px(9.0))
                    .py(px(6.0))
                    .rounded(px(7.0))
                    .bg(theme.rose.bg)
                    .border_1()
                    .border_color(theme.rose.border)
                    .text_size(px(11.5))
                    .text_color(theme.rose.fg)
                    .child(SharedString::from(msg)),
            )
        })
        // 清晰两行显示与远程 DPI 控制区
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(display_row)
                .child(dpi_row),
        )
        // 卡片主操作按钮栏
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .pt(px(6.0))
                .border_t_1()
                .border_color(theme.border_subtle)
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(6.0))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(4.0))
                        .child(
                            button(
                                ("sess-card-focus", idx),
                                theme,
                                "置前聚焦",
                                Some(IconName::ExternalLink),
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                !has_hwnd,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if has_hwnd {
                                        cb_focus(sid, w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                ("sess-card-full", idx),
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
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if has_hwnd {
                                        cb_full(sid, w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                ("sess-card-topmost", idx),
                                theme,
                                if sess.topmost {
                                    "取消置顶"
                                } else {
                                    "置顶"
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
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if has_hwnd {
                                        cb_top(sid, w, cx);
                                    }
                                },
                            ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(4.0))
                        .when(!is_master, |el| {
                            el.child(
                                button(
                                    ("sess-card-master", idx),
                                    theme,
                                    "设主控",
                                    Some(IconName::Broadcast),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_master(sid, w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("sess-card-slave", idx),
                                    theme,
                                    if is_target {
                                        "移出受控"
                                    } else {
                                        "加入受控"
                                    },
                                    None,
                                    if is_target {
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
                                        cb_target(sid, w, cx);
                                    },
                                ),
                            )
                        })
                        .when(is_target, |el| {
                            el.child(
                                button(
                                    ("sess-card-mute", idx),
                                    theme,
                                    if is_paused { "恢复" } else { "静音" },
                                    None,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_pause(sid, w, cx);
                                    },
                                ),
                            )
                        })
                        .child(
                            button(
                                ("sess-card-disc", idx),
                                theme,
                                "断开",
                                Some(IconName::X),
                                ButtonVariant::Danger,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_disc(sid, w, cx)),
                        ),
                ),
        )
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
    use owncore_protocol::ErrorCode;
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

        // 三态显示模式徽章（含远端不支持动态分辨率回退态）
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
    }
}
