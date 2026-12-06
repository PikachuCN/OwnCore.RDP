//! 远程工作台视图：纯 Rust `IronRDP` 原生 GPUI GPU 帧渲染 + 协议层「群控」广播工作台。
//!
//! 完整支持：
//! - 3 视图无缝切换：多标签页（全屏顶部可拖拽悬浮 `ConnectionBar`）、自适应实时网格监控墙
//!   （`2x2` / `3x3` / `Auto` 实时 GPU 渲染，单击聚焦、双击放大）、多显示器独立窗口拆出（网格/水平/垂直/层叠排列）；
//! - 协议层完整键鼠/滚轮/扫描码/剪贴板/智能缩放/动态分辨率转发；
//! - 协议层群控工具条（驱动 `BroadcastController`）：主控/受控选择、脉冲边框、单机静默、
//!   `Ratio` 异构比例 / `Pixel1to1` 切换、Unicode 文本广播与组合键直发、`Ctrl+Alt+Pause` 紧急熔断；
//! - TOFU 服务器证书首次确认 / 指纹漂移 MITM 告警弹窗 + 临时密码询问弹窗。

use std::rc::Rc;
use std::sync::Arc;

use gpui::{
    App, Bounds, Div, Entity, FontWeight, KeyDownEvent, KeyUpEvent, MouseButton, MouseDownEvent,
    MouseMoveEvent, MouseUpEvent, ObjectFit, Pixels, ScrollDelta, ScrollWheelEvent, SharedString,
    Stateful, Window, canvas, div, img, prelude::*, px,
};
use owncore_protocol::{
    BroadcastCoordinateMode, MouseButton as RdpMouseButton, RdpInputEvent, RdpKeyCombo,
    RdpSessionState, WindowArrangeMode, WorkspaceLayoutMode, mask_host, mask_if_private,
};
use owncore_rdp::scancode;
use owncore_skin::{ResolvedTheme, SemanticTone};
use parking_lot::Mutex;
use uuid::Uuid;

use crate::layout::{GridWallPreset, compute_grid_wall_dims};
use crate::state::{DesktopState, PasswordPromptState, SessionTabMeta, TofuCertPromptState};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, SegmentOption, SurfacePadding, SurfaceTone,
    TabularNumsExt, badge, button, empty_state, field_label, glass_floating_shadow, modal_shell,
    segmented_control, surface_card, toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{
    SharedUiCallback, SharedUiCallback2, UiAction, UiCallback, UiCallback2, UiCallback3,
};

/// 远程工作台回调集合。
pub struct SessionsViewCallbacks {
    pub on_set_layout: UiCallback<WorkspaceLayoutMode>,
    pub on_set_grid_preset: UiCallback<GridWallPreset>,
    pub on_select_session: UiCallback<Uuid>,
    pub on_focus_and_zoom_tab: UiCallback<Uuid>,
    pub on_disconnect_session: UiCallback<Uuid>,
    pub on_disconnect_all: UiAction,
    pub on_popout_session: UiCallback<Uuid>,
    pub on_arrange_popouts: UiCallback2<WindowArrangeMode, bool>,
    pub on_toggle_smart_sizing: UiCallback<Uuid>,
    pub on_sync_clipboard_to_remote: UiCallback<Uuid>,
    pub on_request_resize: UiCallback3<Uuid, u16, u16>,
    pub on_send_rdp_input: UiCallback2<Uuid, RdpInputEvent>,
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
    pub on_nudge_fullscreen_bar: UiCallback2<Uuid, f32>,
    pub on_back_to_hosts: UiAction,
}

/// 渲染远程工作台主视图。
pub fn render_sessions_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    window: &Window,
    broadcast_text_input: &Entity<TextInput>,
    cb: SessionsViewCallbacks,
) -> Stateful<Div> {
    let on_set_layout = Rc::new(cb.on_set_layout);
    let on_set_grid = Rc::new(cb.on_set_grid_preset);
    let on_select = Rc::new(cb.on_select_session);
    let on_zoom_tab = Rc::new(cb.on_focus_and_zoom_tab);
    let on_disconnect = Rc::new(cb.on_disconnect_session);
    let on_disconnect_all = cb.on_disconnect_all;
    let on_popout = Rc::new(cb.on_popout_session);
    let on_arrange = Rc::new(cb.on_arrange_popouts);
    let on_smart = Rc::new(cb.on_toggle_smart_sizing);
    let on_clip = Rc::new(cb.on_sync_clipboard_to_remote);
    let on_resize = Rc::new(cb.on_request_resize);
    let on_input = Rc::new(cb.on_send_rdp_input);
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
    let on_estop = Rc::new(cb.on_emergency_stop);
    let on_nudge_bar = Rc::new(cb.on_nudge_fullscreen_bar);
    let on_back_hosts = Rc::new(cb.on_back_to_hosts);

    let is_fullscreen = window.is_fullscreen();
    let bcast = &state.broadcast_state;
    let sessions = &state.sessions;

    let active_id = state
        .active_session_id
        .or_else(|| sessions.first().map(|s| s.session_id));
    let active_session = active_id.and_then(|id| sessions.iter().find(|s| s.session_id == id));

    // 顶部唯一 40px 液态玻璃极简控制条：返回列表 | 标签页/网格切换 | 拆出/平铺/层叠 | 群控 | 全屏
    let back_bar_cb = Rc::clone(&on_back_hosts);
    let layout_toggle_cb = Rc::clone(&on_set_layout);
    let arrange_tile_cb = Rc::clone(&on_arrange);
    let arrange_cascade_cb = Rc::clone(&on_arrange);
    let grid_cb_bar = Rc::clone(&on_set_grid);
    let next_layout = if state.workspace_layout == WorkspaceLayoutMode::GridWall {
        WorkspaceLayoutMode::Tabs
    } else {
        WorkspaceLayoutMode::GridWall
    };

    let mut center_tabs = div()
        .flex_1()
        .min_w_0()
        .flex()
        .items_center()
        .gap(px(4.0))
        .overflow_hidden();

    if state.workspace_layout == WorkspaceLayoutMode::GridWall {
        center_tabs = center_tabs.child(segmented_control(
            "sess-grid-preset-bar",
            theme,
            state.grid_wall_preset,
            vec![
                SegmentOption {
                    value: GridWallPreset::Auto,
                    label: "自动".into(),
                    icon: None,
                },
                SegmentOption {
                    value: GridWallPreset::Grid2x2,
                    label: "2x2".into(),
                    icon: None,
                },
                SegmentOption {
                    value: GridWallPreset::Grid3x3,
                    label: "3x3".into(),
                    icon: None,
                },
            ],
            move |p, w, cx| grid_cb_bar(p, w, cx),
        ));
    } else {
        for (idx, sess) in sessions.iter().enumerate() {
            let sid = sess.session_id;
            let is_active = active_id == Some(sid);
            let is_master = bcast.active && bcast.master_session_id == Some(sid);
            let is_slave = bcast.active && bcast.target_session_ids.contains(&sid);
            let sel_cb = Rc::clone(&on_select);
            let disc_cb = Rc::clone(&on_disconnect);

            let dot_color = match sess.state {
                RdpSessionState::Connected { .. } => theme.emerald.fg,
                RdpSessionState::Connecting | RdpSessionState::Reconnecting { .. } => {
                    theme.amber.fg
                }
                RdpSessionState::Failed { .. } => theme.rose.fg,
                _ => theme.text_muted,
            };

            center_tabs = center_tabs.child(
                div()
                    .id(("sess-top-tab", idx))
                    .h(px(28.0))
                    .px(px(9.0))
                    .rounded(px(7.0))
                    .flex_shrink_0()
                    .bg(if is_active {
                        theme.row_selected
                    } else {
                        theme.inset_bg
                    })
                    .border_1()
                    .border_color(if is_master {
                        theme.amber.fg
                    } else if is_slave {
                        theme.rose.fg
                    } else if is_active {
                        theme.accent.border
                    } else {
                        theme.border_hairline
                    })
                    .flex()
                    .items_center()
                    .gap(px(5.0))
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| sel_cb(sid, w, cx))
                    .child(div().w(px(6.0)).h(px(6.0)).rounded(px(99.0)).bg(dot_color))
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(if is_active {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(theme.text_primary)
                            .child(SharedString::from(sess.display_name.clone())),
                    )
                    .child(
                        div()
                            .id(("sess-top-tab-x", idx))
                            .p(px(2.0))
                            .rounded(px(4.0))
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                cx.stop_propagation();
                                disc_cb(sid, w, cx);
                            })
                            .child(icon(IconName::X, px(10.5), theme.text_muted)),
                    ),
            );
        }
    }

    let mut right_actions = div()
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap(px(4.0))
        .child(
            button(
                "sess-bar-grid-toggle",
                theme,
                if state.workspace_layout == WorkspaceLayoutMode::GridWall {
                    "标签页"
                } else {
                    "网格墙"
                },
                Some(if state.workspace_layout == WorkspaceLayoutMode::GridWall {
                    IconName::Layers
                } else {
                    IconName::LayoutGrid
                }),
                if state.workspace_layout == WorkspaceLayoutMode::GridWall {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Ghost
                },
                ButtonSize::Xs,
                sessions.is_empty(),
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                layout_toggle_cb(next_layout, w, cx);
            }),
        );

    if let Some(sess) = active_session {
        let sid = sess.session_id;
        let pop_cb = Rc::clone(&on_popout);
        let smart_cb = Rc::clone(&on_smart);
        let clip_cb = Rc::clone(&on_clip);
        let resize_cb = Rc::clone(&on_resize);

        right_actions = right_actions
            .child(
                button(
                    "sess-bar-popout",
                    theme,
                    "拆出",
                    Some(IconName::ExternalLink),
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| pop_cb(sid, w, cx)),
            )
            .child(
                button(
                    "sess-bar-clip",
                    theme,
                    "",
                    Some(IconName::Clipboard),
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| clip_cb(sid, w, cx)),
            )
            .child(
                button(
                    "sess-bar-smart",
                    theme,
                    if sess.smart_sizing { "缩放" } else { "1:1" },
                    None,
                    if sess.smart_sizing {
                        ButtonVariant::Secondary
                    } else {
                        ButtonVariant::Ghost
                    },
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| smart_cb(sid, w, cx)),
            )
            .child(
                button(
                    "sess-bar-resize",
                    theme,
                    "适配",
                    None,
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    let b = w.bounds().size;
                    let rw = (f32::from(b.width).max(640.0) as u16).min(3840);
                    let rh = ((f32::from(b.height) - 96.0).max(480.0) as u16).min(2160);
                    resize_cb(sid, rw, rh, w, cx);
                }),
            );
    }

    let sessions_empty = sessions.is_empty();
    right_actions = right_actions
        .child(
            button(
                "sess-bar-tile",
                theme,
                "平铺",
                None,
                ButtonVariant::Ghost,
                ButtonSize::Xs,
                sessions_empty,
            )
            .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, w, cx| {
                if !sessions_empty {
                    arrange_tile_cb(WindowArrangeMode::Grid, ev.modifiers.shift, w, cx);
                }
            }),
        )
        .child(
            button(
                "sess-bar-cascade",
                theme,
                "层叠",
                None,
                ButtonVariant::Ghost,
                ButtonSize::Xs,
                sessions_empty,
            )
            .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, w, cx| {
                if !sessions_empty {
                    arrange_cascade_cb(WindowArrangeMode::Cascade, ev.modifiers.shift, w, cx);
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
        .child(
            button(
                "sess-bar-fullscreen",
                theme,
                "全屏",
                Some(IconName::Maximize2),
                ButtonVariant::Ghost,
                ButtonSize::Xs,
                sessions_empty,
            )
            .on_mouse_down(MouseButton::Left, |_, w, _| {
                w.toggle_fullscreen();
            }),
        )
        .when(!sessions_empty, |el| {
            el.child(
                button(
                    "sess-disconnect-all",
                    theme,
                    "",
                    Some(IconName::X),
                    ButtonVariant::Danger,
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    on_disconnect_all(w, cx);
                }),
            )
        });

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
        .child(center_tabs)
        .child(right_actions);

    // 协议层群控广播工具条（可展开，或激活时常驻醒目琥珀/玫瑰状态条）
    let mut broadcast_panel = div();
    if state.broadcast_bar_expanded || bcast.active {
        let bcast_active = bcast.active;
        let b_mouse = bcast.broadcast_mouse;
        let b_kb = bcast.broadcast_keyboard;
        let coord_cb = Rc::clone(&on_set_coord);
        let estop_cb = Rc::clone(&on_estop);

        let mut member_chips = div().flex().flex_wrap().items_center().gap(px(5.0));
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
                                if is_paused { "恢复" } else { "静默" },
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

        let combo_cad = Rc::clone(&on_combo);
        let combo_winr = Rc::clone(&on_combo);
        let combo_esc = Rc::clone(&on_combo);
        let combo_alt = Rc::clone(&on_combo);

        broadcast_panel = surface_card(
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
                                .child("协议层多机群控广播控制器"),
                        )
                        .child(badge(
                            theme,
                            if bcast_active {
                                format!(
                                    "广播激活 · {} 台受控",
                                    bcast
                                        .target_session_ids
                                        .len()
                                        .saturating_sub(bcast.paused_session_ids.len())
                                )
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
                                    label: "异构比例 Ratio".into(),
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
                                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                            on_bcast_mouse(!b_mouse, w, cx);
                                        }),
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
                                    toggle_switch("bcast-sw-kb", theme, b_kb, false).on_mouse_down(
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
                            let has_sessions = !sessions.is_empty();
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
                                    estop_cb(w, cx);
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
                        "Unicode 群发文本",
                        Some(IconName::Send),
                        ButtonVariant::Accent,
                        ButtonSize::Xs,
                        sessions.is_empty(),
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_bcast_text(w, cx);
                    }),
                )
                .child(
                    button(
                        "bcast-combo-cad",
                        theme,
                        "Ctrl+Alt+Del",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        sessions.is_empty(),
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        combo_cad(RdpKeyCombo::CtrlAltDel, w, cx);
                    }),
                )
                .child(
                    button(
                        "bcast-combo-winr",
                        theme,
                        "Win+R",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        sessions.is_empty(),
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        combo_winr(RdpKeyCombo::WinR, w, cx);
                    }),
                )
                .child(
                    button(
                        "bcast-combo-taskmgr",
                        theme,
                        "Ctrl+Shift+Esc",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        sessions.is_empty(),
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        combo_esc(RdpKeyCombo::CtrlShiftEsc, w, cx);
                    }),
                )
                .child(
                    button(
                        "bcast-combo-alttab",
                        theme,
                        "Alt+Tab",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        sessions.is_empty(),
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        combo_alt(RdpKeyCombo::AltTab, w, cx);
                    }),
                ),
        );
    }

    // 主内容区域（100% 纯净 IronRDP GPU 画面，零多余装饰）
    let back_empty_cb = Rc::clone(&on_back_hosts);
    let workspace_area = if sessions.is_empty() {
        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.0))
            .child(
                surface_card(theme, SurfacePadding::Lg, SurfaceTone::Default)
                    .w(px(440.0))
                    .child(empty_state(
                        theme,
                        IconName::Monitor,
                        "尚无活跃 RDP 会话",
                        "请返回服务器列表双击任意主机或批量勾选多台主机连接，纯 Rust IronRDP 引擎将直接全画幅内嵌渲染于此。",
                        Some(
                            button(
                                "sess-empty-goto-hosts",
                                theme,
                                "返回服务器列表",
                                Some(IconName::ArrowLeft),
                                ButtonVariant::Accent,
                                ButtonSize::Sm,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                back_empty_cb(w, cx);
                            })
                            .into_any_element(),
                        ),
                    )),
            )
    } else {
        match state.workspace_layout {
            WorkspaceLayoutMode::Tabs => {
                if let Some(sess) = active_session {
                    div()
                        .flex_1()
                        .min_h_0()
                        .w_full()
                        .flex()
                        .child(render_rdp_interactive_surface(
                            theme,
                            sess,
                            state.privacy_mode,
                            state.broadcast_state.active
                                && state.broadcast_state.master_session_id == Some(sess.session_id),
                            state.broadcast_state.active
                                && state
                                    .broadcast_state
                                    .target_session_ids
                                    .contains(&sess.session_id),
                            is_fullscreen,
                            on_input,
                            on_combo,
                            on_disconnect,
                            on_nudge_bar,
                        ))
                } else {
                    div().flex_1().min_h_0().w_full()
                }
            }
            WorkspaceLayoutMode::GridWall => render_grid_wall_workspace(
                theme,
                state,
                on_select,
                on_zoom_tab,
                on_popout,
                on_disconnect,
            ),
            WorkspaceLayoutMode::PopoutWindows => {
                render_popout_workspace(theme, state, on_popout, on_arrange, on_disconnect)
            }
        }
    };

    div()
        .id("view-sessions")
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .when(!is_fullscreen, |el| el.child(top_control_bar))
        .when(state.broadcast_bar_expanded || bcast.active, |el| {
            el.child(
                div()
                    .flex_shrink_0()
                    .px(px(10.0))
                    .py(px(6.0))
                    .child(broadcast_panel),
            )
        })
        .child(workspace_area)
}

/// 渲染单个交互式纯 Rust IronRDP GPU 画布（含全屏可拖拽悬浮 `ConnectionBar` 与协议层键鼠映射）。
#[allow(clippy::too_many_arguments)]
pub fn render_rdp_interactive_surface(
    theme: &ResolvedTheme,
    sess: &SessionTabMeta,
    privacy_mode: bool,
    is_broadcast_master: bool,
    is_broadcast_slave: bool,
    is_fullscreen: bool,
    on_input: SharedUiCallback2<Uuid, RdpInputEvent>,
    on_combo: SharedUiCallback<RdpKeyCombo>,
    on_disconnect: SharedUiCallback<Uuid>,
    on_nudge_bar: SharedUiCallback2<Uuid, f32>,
) -> Stateful<Div> {
    let sid = sess.session_id;
    let (frame_w, frame_h) = match sess.state {
        RdpSessionState::Connected { width, height } if width > 0 && height > 0 => (width, height),
        _ => (1280u16, 720u16),
    };

    let surface_bounds: Arc<Mutex<Option<Bounds<Pixels>>>> = Arc::new(Mutex::new(None));
    let bounds_paint = Arc::clone(&surface_bounds);
    let bounds_move = Arc::clone(&surface_bounds);
    let bounds_down = Arc::clone(&surface_bounds);
    let bounds_up = Arc::clone(&surface_bounds);
    let bounds_wheel = Arc::clone(&surface_bounds);

    let in_move = Rc::clone(&on_input);
    let in_down = Rc::clone(&on_input);
    let in_up = Rc::clone(&on_input);
    let in_wheel = Rc::clone(&on_input);
    let in_key_down = Rc::clone(&on_input);
    let in_key_up = Rc::clone(&on_input);

    let border_col = if is_broadcast_master {
        theme.amber.fg
    } else if is_broadcast_slave {
        theme.rose.fg
    } else {
        theme.border_subtle
    };

    let addr_raw = format!("{}:{}", sess.host, sess.port);
    let addr_disp = mask_if_private(&addr_raw, privacy_mode, mask_host);

    let mut container = div()
        .id(("rdp-surface", sid.as_u128() as usize))
        .relative()
        .flex_1()
        .min_h_0()
        .w_full()
        .bg(gpui::rgb(0x09090b))
        .border_2()
        .border_color(border_col)
        .overflow_hidden()
        .flex()
        .items_center()
        .justify_center()
        .on_mouse_move(move |ev: &MouseMoveEvent, w, cx| {
            if let Some((x, y)) = map_point_to_frame(ev.position, &bounds_move, frame_w, frame_h) {
                in_move(sid, RdpInputEvent::MouseMove { x, y }, w, cx);
            }
        })
        .on_any_mouse_down(move |ev: &MouseDownEvent, w, cx| {
            if let Some((x, y)) = map_point_to_frame(ev.position, &bounds_down, frame_w, frame_h)
                && let Some(btn) = map_gpui_mouse_button(ev.button)
            {
                in_down(
                    sid,
                    RdpInputEvent::MouseButton {
                        button: btn,
                        pressed: true,
                        x,
                        y,
                    },
                    w,
                    cx,
                );
            }
        })
        .on_mouse_up(MouseButton::Left, {
            let in_u = Rc::clone(&in_up);
            let b_u = Arc::clone(&bounds_up);
            move |ev: &MouseUpEvent, w, cx| {
                if let Some((x, y)) = map_point_to_frame(ev.position, &b_u, frame_w, frame_h) {
                    in_u(
                        sid,
                        RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Left,
                            pressed: false,
                            x,
                            y,
                        },
                        w,
                        cx,
                    );
                }
            }
        })
        .on_mouse_up(MouseButton::Right, {
            let in_u = Rc::clone(&in_up);
            let b_u = Arc::clone(&bounds_up);
            move |ev: &MouseUpEvent, w, cx| {
                if let Some((x, y)) = map_point_to_frame(ev.position, &b_u, frame_w, frame_h) {
                    in_u(
                        sid,
                        RdpInputEvent::MouseButton {
                            button: RdpMouseButton::Right,
                            pressed: false,
                            x,
                            y,
                        },
                        w,
                        cx,
                    );
                }
            }
        })
        .on_scroll_wheel(move |ev: &ScrollWheelEvent, w, cx| {
            if let Some((x, y)) = map_point_to_frame(ev.position, &bounds_wheel, frame_w, frame_h) {
                let (dx, dy) = match ev.delta {
                    ScrollDelta::Lines(pt) => ((pt.x * 120.0) as i16, (pt.y * 120.0) as i16),
                    ScrollDelta::Pixels(pt) => (f32::from(pt.x) as i16, f32::from(pt.y) as i16),
                };
                if dy != 0 {
                    in_wheel(
                        sid,
                        RdpInputEvent::MouseWheel {
                            horizontal: false,
                            delta: dy,
                            x,
                            y,
                        },
                        w,
                        cx,
                    );
                } else if dx != 0 {
                    in_wheel(
                        sid,
                        RdpInputEvent::MouseWheel {
                            horizontal: true,
                            delta: dx,
                            x,
                            y,
                        },
                        w,
                        cx,
                    );
                }
            }
        })
        .on_key_down(move |ev: &KeyDownEvent, w, cx| {
            if let Some(rdp_ev) = map_keydown_to_rdp_input(ev) {
                in_key_down(sid, rdp_ev, w, cx);
            }
        })
        .on_key_up(move |ev: &KeyUpEvent, w, cx| {
            if let Some(rdp_ev) = map_keyup_to_rdp_input(ev) {
                in_key_up(sid, rdp_ev, w, cx);
            }
        });

    if let Some(frame_img) = &sess.cached_image {
        let fit = if sess.smart_sizing {
            ObjectFit::Contain
        } else {
            ObjectFit::None
        };
        container = container.child(img(Arc::clone(frame_img)).size_full().object_fit(fit));
    } else {
        let (status_title, status_sub, status_tone) = match &sess.state {
            RdpSessionState::Connecting => (
                format!("正在连接 {}", sess.display_name),
                format!("目标 {addr_disp} · 正在执行代理拨号、TLS TOFU 校验与 CredSSP/NLA 握手"),
                SemanticTone::Accent,
            ),
            RdpSessionState::AwaitingApproval { ticket_id } => (
                "等待手机端高敏审批".to_string(),
                format!(
                    "票据 {} 等待手机浏览器 Passkey/TOTP 确认并下发端到端信封",
                    ticket_id.as_deref().unwrap_or("--")
                ),
                SemanticTone::Amber,
            ),
            RdpSessionState::Reconnecting {
                attempt,
                max_attempts,
            } => (
                format!("指数退避自动重连中 ({attempt}/{max_attempts})"),
                format!("目标 {addr_disp} · 证书指纹已强制钉扎防 MITM"),
                SemanticTone::Amber,
            ),
            RdpSessionState::Failed { code, message } => (
                format!("会话连接失败 ({code})"),
                message.clone(),
                SemanticTone::Rose,
            ),
            RdpSessionState::Connected { width, height } => (
                format!("已连接 ({width}x{height})"),
                "等待远端首帧图形更新...".to_string(),
                SemanticTone::Emerald,
            ),
            RdpSessionState::Disconnected => (
                "会话已断开".to_string(),
                format!("目标 {addr_disp}"),
                SemanticTone::Neutral,
            ),
        };

        container = container.child(
            div()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(8.0))
                .p(px(24.0))
                .child(badge(theme, status_title, status_tone, true))
                .child(
                    div()
                        .max_w(px(460.0))
                        .text_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child(SharedString::from(status_sub)),
                ),
        );
    }

    // 捕获当前渲染画布矩形供精确坐标映射
    container = container.child(
        canvas(
            move |_bounds, _w, _cx| (),
            move |bounds, (), _w, _cx| {
                *bounds_paint.lock() = Some(bounds);
            },
        )
        .absolute()
        .inset_0(),
    );

    // 全屏模式顶部可拖拽平移悬浮 ConnectionBar
    if is_fullscreen {
        let cb_nudge_l = Rc::clone(&on_nudge_bar);
        let cb_nudge_r = Rc::clone(&on_nudge_bar);
        let cb_cad = Rc::clone(&on_combo);
        let cb_disc = Rc::clone(&on_disconnect);

        container = container.child(
            div()
                .absolute()
                .top(px(8.0))
                .left(px((320.0 + sess.fullscreen_bar_offset_x).max(16.0)))
                .px(px(12.0))
                .py(px(6.0))
                .rounded(px(999.0))
                .bg(theme.modal_surface)
                .border_1()
                .border_color(theme.border_strong)
                .shadow(glass_floating_shadow(theme.is_dark))
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(
                    button(
                        "fs-bar-left",
                        theme,
                        "左移",
                        None,
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cb_nudge_l(sid, -80.0, w, cx);
                    }),
                )
                .child(badge(
                    theme,
                    format!("{} · {addr_disp}", sess.display_name),
                    SemanticTone::Accent,
                    true,
                ))
                .child(
                    button(
                        "fs-bar-cad",
                        theme,
                        "Ctrl+Alt+Del",
                        None,
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cb_cad(RdpKeyCombo::CtrlAltDel, w, cx);
                    }),
                )
                .child(
                    button(
                        "fs-bar-exit",
                        theme,
                        "退出全屏",
                        Some(IconName::Minimize2),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, |_, w, _| {
                        w.toggle_fullscreen();
                    }),
                )
                .child(
                    button(
                        "fs-bar-disc",
                        theme,
                        "断开",
                        Some(IconName::X),
                        ButtonVariant::Danger,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cb_disc(sid, w, cx);
                    }),
                )
                .child(
                    button(
                        "fs-bar-right",
                        theme,
                        "右移",
                        None,
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cb_nudge_r(sid, 80.0, w, cx);
                    }),
                ),
        );
    }

    container
}

#[allow(clippy::too_many_arguments)]
fn render_grid_wall_workspace(
    theme: &ResolvedTheme,
    state: &DesktopState,
    on_select: SharedUiCallback<Uuid>,
    on_zoom_tab: SharedUiCallback<Uuid>,
    on_popout: SharedUiCallback<Uuid>,
    on_disconnect: SharedUiCallback<Uuid>,
) -> Div {
    let (cols, _rows) = compute_grid_wall_dims(state.sessions.len(), state.grid_wall_preset);

    let hint_bar = div()
        .w_full()
        .flex_shrink_0()
        .px(px(10.0))
        .pt(px(6.0))
        .flex()
        .items_center()
        .justify_between()
        .child(
            div()
                .text_size(px(11.5))
                .text_color(theme.text_muted)
                .child(SharedString::from(format!(
                    "{} · 单击聚焦会话 · 双击放大至标签页 · 实时 GPU 多画面监控",
                    state.grid_wall_preset.label_zh()
                ))),
        );

    let mut grid_rows = div().w_full().flex().flex_col().gap(px(10.0));

    for (r_idx, chunk) in state.sessions.chunks(cols.max(1)).enumerate() {
        let mut row_el = div().w_full().flex_shrink_0().flex().gap(px(10.0));
        for (c_idx, sess) in chunk.iter().enumerate() {
            let sid = sess.session_id;
            let focused = state.active_session_id == Some(sid);
            let is_master = state.broadcast_state.active
                && state.broadcast_state.master_session_id == Some(sid);
            let is_slave = state.broadcast_state.active
                && state.broadcast_state.target_session_ids.contains(&sid);

            let sel_cb = Rc::clone(&on_select);
            let zoom_cb = Rc::clone(&on_zoom_tab);
            let pop_cb = Rc::clone(&on_popout);
            let disc_cb = Rc::clone(&on_disconnect);

            let border = if is_master {
                theme.amber.fg
            } else if is_slave {
                theme.rose.fg
            } else if focused {
                theme.accent.fg
            } else {
                theme.border_hairline
            };

            let addr_raw = format!("{}:{}", sess.host, sess.port);
            let addr_disp = mask_if_private(&addr_raw, state.privacy_mode, mask_host);

            row_el =
                row_el.child(
                    div()
                        .id(("grid-tile", r_idx * 16 + c_idx))
                        .flex_1()
                        .h(px(260.0))
                        .rounded(px(theme.card_radius_px))
                        .bg(theme.card_bg)
                        .border_2()
                        .border_color(border)
                        .overflow_hidden()
                        .flex()
                        .flex_col()
                        .cursor_pointer()
                        .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, w, cx| {
                            if ev.click_count >= 2 {
                                zoom_cb(sid, w, cx);
                            } else {
                                sel_cb(sid, w, cx);
                            }
                        })
                        .child(
                            div()
                                .w_full()
                                .px(px(10.0))
                                .py(px(6.0))
                                .bg(theme.inset_bg)
                                .border_b_1()
                                .border_color(theme.border_subtle)
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .child(
                                            div()
                                                .text_size(px(12.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme.text_primary)
                                                .child(SharedString::from(
                                                    sess.display_name.clone(),
                                                )),
                                        )
                                        .child(
                                            div()
                                                .font_family(theme.fonts.mono_family.clone())
                                                .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                                .tabular_nums()
                                                .text_size(px(10.5))
                                                .text_color(theme.text_muted)
                                                .child(SharedString::from(addr_disp)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .child(
                                            button(
                                                ("grid-pop", r_idx * 16 + c_idx),
                                                theme,
                                                "",
                                                Some(IconName::ExternalLink),
                                                ButtonVariant::Ghost,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                pop_cb(sid, w, cx);
                                            }),
                                        )
                                        .child(
                                            button(
                                                ("grid-close", r_idx * 16 + c_idx),
                                                theme,
                                                "",
                                                Some(IconName::X),
                                                ButtonVariant::Ghost,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                disc_cb(sid, w, cx);
                                            }),
                                        ),
                                ),
                        )
                        .child(
                            div()
                                .flex_1()
                                .w_full()
                                .bg(gpui::rgb(0x09090b))
                                .flex()
                                .items_center()
                                .justify_center()
                                .overflow_hidden()
                                .when_some(sess.cached_image.clone(), |el, frame| {
                                    el.child(img(frame).size_full().object_fit(ObjectFit::Contain))
                                })
                                .when(sess.cached_image.is_none(), |el| {
                                    el.child(badge(
                                        theme,
                                        format!("{:?}", sess.state),
                                        SemanticTone::Neutral,
                                        true,
                                    ))
                                }),
                        ),
                );
        }
        grid_rows = grid_rows.child(row_el);
    }

    div()
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .gap(px(8.0))
        .child(hint_bar)
        .child(
            div()
                .id("grid-wall-scroll")
                .flex_1()
                .min_h_0()
                .px(px(10.0))
                .pb(px(10.0))
                .overflow_y_scroll()
                .child(grid_rows),
        )
}

fn render_popout_workspace(
    theme: &ResolvedTheme,
    state: &DesktopState,
    on_popout: SharedUiCallback<Uuid>,
    on_arrange: SharedUiCallback2<WindowArrangeMode, bool>,
    on_disconnect: SharedUiCallback<Uuid>,
) -> Div {
    let modes = [
        (WindowArrangeMode::Grid, "网格排列"),
        (WindowArrangeMode::Horizontal, "水平并排"),
        (WindowArrangeMode::Vertical, "垂直堆叠"),
        (WindowArrangeMode::Cascade, "层叠排列"),
    ];

    let mut arrange_bar = div().flex().flex_wrap().items_center().gap(px(6.0));
    for (idx, (mode, label)) in modes.into_iter().enumerate() {
        let cb = Rc::clone(&on_arrange);
        arrange_bar = arrange_bar.child(
            button(
                ("popout-arr", idx),
                theme,
                label,
                Some(IconName::LayoutGrid),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, w, cx| {
                cb(mode, ev.modifiers.shift, w, cx);
            }),
        );
    }

    let mut cards = div().flex().flex_wrap().gap(px(10.0));
    for (idx, sess) in state.sessions.iter().enumerate() {
        let sid = sess.session_id;
        let pop_cb = Rc::clone(&on_popout);
        let disc_cb = Rc::clone(&on_disconnect);

        cards = cards.child(
            surface_card(theme, SurfacePadding::Sm, SurfaceTone::Default)
                .w(px(280.0))
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .child(
                            div()
                                .text_size(px(13.0))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(SharedString::from(sess.display_name.clone())),
                        )
                        .child(badge(
                            theme,
                            if sess.popped_out {
                                "已拆出"
                            } else {
                                "主窗内"
                            },
                            if sess.popped_out {
                                SemanticTone::Emerald
                            } else {
                                SemanticTone::Neutral
                            },
                            true,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            button(
                                ("pop-open", idx),
                                theme,
                                "拆出独立 GPUI 窗口",
                                Some(IconName::ExternalLink),
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| pop_cb(sid, w, cx)),
                        )
                        .child(
                            button(
                                ("pop-disc", idx),
                                theme,
                                "断开",
                                Some(IconName::X),
                                ButtonVariant::Danger,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| disc_cb(sid, w, cx)),
                        ),
                ),
        );
    }

    surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .flex_1()
        .min_h_0()
        .w_full()
        .gap(px(14.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_primary)
                        .child("多显示器独立窗口排列（按住 Shift 点击可跨全部显示器平铺）"),
                )
                .child(arrange_bar),
        )
        .child(cards)
}

/// 渲染 TOFU 服务器证书首次确认 / 指纹漂移 MITM 告警弹窗。
pub fn render_tofu_cert_modal(
    theme: &ResolvedTheme,
    prompt: &TofuCertPromptState,
    on_trust_and_pin: impl Fn(&mut Window, &mut App) + 'static,
    on_reject: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let title = if prompt.is_mismatch {
        "安全告警：RDP 服务器证书指纹发生变化"
    } else {
        "首次连接：核对并钉扎 RDP 服务器证书"
    };
    let subtitle = if prompt.is_mismatch {
        "检测到服务器 TLS 证书与加密库已钉扎指纹不一致，可能遭遇中间人攻击或服务器重装证书"
    } else {
        "Trust On First Use（TOFU）：确认指纹后将钉扎写入主机记录，后续变更自动阻断告警"
    };

    let mut body = div().flex().flex_col().gap(px(10.0)).child(
        div()
            .p(px(10.0))
            .rounded(px(10.0))
            .bg(if prompt.is_mismatch {
                theme.rose.bg
            } else {
                theme.amber.bg
            })
            .border_1()
            .border_color(if prompt.is_mismatch {
                theme.rose.border
            } else {
                theme.amber.border
            })
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .text_size(px(12.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if prompt.is_mismatch {
                        theme.rose.fg
                    } else {
                        theme.amber.fg
                    })
                    .child(SharedString::from(format!(
                        "目标服务器：{} ({}:{})",
                        prompt.display_name, prompt.host, prompt.port
                    ))),
            )
            .when_some(prompt.actual.subject.clone(), |el, s| {
                el.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(SharedString::from(format!("证书主体：{s}"))),
                )
            })
            .when_some(prompt.actual.issuer.clone(), |el, s| {
                el.child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_secondary)
                        .child(SharedString::from(format!("颁发机构：{s}"))),
                )
            }),
    );

    if let Some(expected) = &prompt.expected_sha256 {
        body = body.child(
            div()
                .flex()
                .flex_col()
                .gap(px(3.0))
                .child(field_label(theme, "已钉扎的期望 SHA-256 指纹", None))
                .child(
                    div()
                        .p(px(8.0))
                        .rounded(px(8.0))
                        .bg(theme.inset_bg)
                        .font_family(theme.fonts.mono_family.clone())
                        .font_fallbacks(theme.fonts.mono_font_fallbacks())
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child(SharedString::from(expected.clone())),
                ),
        );
    }

    body = body.child(
        div()
            .flex()
            .flex_col()
            .gap(px(3.0))
            .child(field_label(theme, "本次观测到的服务器 SHA-256 指纹", None))
            .child(
                div()
                    .p(px(8.0))
                    .rounded(px(8.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_strong)
                    .font_family(theme.fonts.mono_family.clone())
                    .font_fallbacks(theme.fonts.mono_font_fallbacks())
                    .text_size(px(11.0))
                    .text_color(theme.text_primary)
                    .child(SharedString::from(prompt.actual.formatted_colon_hex())),
            ),
    );

    let reject_btn = on_reject.clone();
    modal_shell(
        "modal-tofu-cert",
        theme,
        px(580.0),
        title,
        Some(subtitle.into()),
        body.into_any_element(),
        vec![
            button(
                "tofu-reject",
                theme,
                "拒绝连接",
                Some(IconName::X),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| reject_btn(w, cx))
            .into_any_element(),
            button(
                "tofu-trust-pin",
                theme,
                if prompt.is_mismatch {
                    "确认更新指纹并重连"
                } else {
                    "信任并钉扎指纹"
                },
                Some(IconName::ShieldCheck),
                if prompt.is_mismatch {
                    ButtonVariant::Danger
                } else {
                    ButtonVariant::Accent
                },
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_trust_and_pin(w, cx))
            .into_any_element(),
        ],
        on_reject,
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
                    "请输入 {} ({}:{}) 的用户 {} 登录密码（本次仅驻留 Zeroizing 内存，绝不落盘）：",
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

fn map_point_to_frame(
    pos: gpui::Point<Pixels>,
    bounds_slot: &Arc<Mutex<Option<Bounds<Pixels>>>>,
    frame_w: u16,
    frame_h: u16,
) -> Option<(u16, u16)> {
    let bounds = (*bounds_slot.lock())?;
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    if w <= 1.0 || h <= 1.0 {
        return None;
    }
    let rx = ((f32::from(pos.x) - f32::from(bounds.origin.x)) / w).clamp(0.0, 1.0);
    let ry = ((f32::from(pos.y) - f32::from(bounds.origin.y)) / h).clamp(0.0, 1.0);
    let x = (rx * f32::from(frame_w.saturating_sub(1))).round() as u16;
    let y = (ry * f32::from(frame_h.saturating_sub(1))).round() as u16;
    Some((x, y))
}

const fn map_gpui_mouse_button(btn: MouseButton) -> Option<RdpMouseButton> {
    match btn {
        MouseButton::Left => Some(RdpMouseButton::Left),
        MouseButton::Right => Some(RdpMouseButton::Right),
        MouseButton::Middle => Some(RdpMouseButton::Middle),
        MouseButton::Navigate(gpui::NavigationDirection::Back) => Some(RdpMouseButton::X1),
        MouseButton::Navigate(gpui::NavigationDirection::Forward) => Some(RdpMouseButton::X2),
    }
}

/// 将常见功能键、导航键名称映射为 PS/2 Set 1 扫描码与扩展位（供按下/抬起成对发送，杜绝卡键）。
#[must_use]
pub fn map_key_name_to_scancode(key: &str) -> Option<(u8, bool)> {
    let pair = match key {
        "escape" => (scancode::ESC, false),
        "tab" => (scancode::TAB, false),
        "enter" => (0x1C, false),
        "backspace" => (0x0E, false),
        "delete" => (scancode::DELETE, true),
        "insert" => (0x52, true),
        "pause" => (scancode::PAUSE, false),
        "up" => (0x48, true),
        "down" => (0x50, true),
        "left" => (0x4B, true),
        "right" => (0x4D, true),
        "home" => (0x47, true),
        "end" => (0x4F, true),
        "pageup" => (0x49, true),
        "pagedown" => (0x51, true),
        "f1" => (0x3B, false),
        "f2" => (0x3C, false),
        "f3" => (0x3D, false),
        "f4" => (scancode::F4, false),
        "f5" => (0x3F, false),
        "f6" => (0x40, false),
        "f7" => (0x41, false),
        "f8" => (0x42, false),
        "f9" => (0x43, false),
        "f10" => (0x44, false),
        "f11" => (0x57, false),
        "f12" => (0x58, false),
        _ => return None,
    };
    Some(pair)
}

/// 将 GPUI `KeyDownEvent` 精确映射为协议层 `RdpInputEvent`（PS/2 Set 1 扫描码按下或 Unicode 文本）。
#[must_use]
pub fn map_keydown_to_rdp_input(ev: &KeyDownEvent) -> Option<RdpInputEvent> {
    if let Some((code, extended)) = map_key_name_to_scancode(ev.keystroke.key.as_str()) {
        return Some(RdpInputEvent::KeyScancode {
            scancode: code,
            extended,
            pressed: true,
        });
    }
    if let Some(ch) = ev.keystroke.key_char.as_deref()
        && !ch.is_empty()
        && !ev.keystroke.modifiers.control
        && !ev.keystroke.modifiers.alt
    {
        return Some(RdpInputEvent::UnicodeText {
            text: ch.to_string(),
        });
    }
    None
}

/// 将 GPUI `KeyUpEvent` 精确映射为成对的 `KeyScancode { pressed: false }`，防止远端按键卡死。
#[must_use]
pub fn map_keyup_to_rdp_input(ev: &KeyUpEvent) -> Option<RdpInputEvent> {
    let (code, extended) = map_key_name_to_scancode(ev.keystroke.key.as_str())?;
    Some(RdpInputEvent::KeyScancode {
        scancode: code,
        extended,
        pressed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keydown_and_keyup_produce_paired_scancode_press_and_release() {
        let down = KeyDownEvent {
            keystroke: gpui::Keystroke::parse("enter").expect("parse enter"),
            is_held: false,
        };
        let up = KeyUpEvent {
            keystroke: gpui::Keystroke::parse("enter").expect("parse enter"),
        };

        assert_eq!(
            map_keydown_to_rdp_input(&down),
            Some(RdpInputEvent::KeyScancode {
                scancode: 0x1C,
                extended: false,
                pressed: true,
            })
        );
        assert_eq!(
            map_keyup_to_rdp_input(&up),
            Some(RdpInputEvent::KeyScancode {
                scancode: 0x1C,
                extended: false,
                pressed: false,
            })
        );

        let arrow_down = KeyDownEvent {
            keystroke: gpui::Keystroke::parse("up").expect("parse up"),
            is_held: false,
        };
        let arrow_up = KeyUpEvent {
            keystroke: gpui::Keystroke::parse("up").expect("parse up"),
        };
        assert_eq!(
            map_keydown_to_rdp_input(&arrow_down),
            Some(RdpInputEvent::KeyScancode {
                scancode: 0x48,
                extended: true,
                pressed: true,
            })
        );
        assert_eq!(
            map_keyup_to_rdp_input(&arrow_up),
            Some(RdpInputEvent::KeyScancode {
                scancode: 0x48,
                extended: true,
                pressed: false,
            })
        );
    }
}
