//! 状态 B — 配对 / 解锁成功主页（RemoteDesktopManager 极简清爽风格）：
//! - 顶部单行 `44px` 液态玻璃工具栏（连接/添加/编辑/删除 + 检索框 + 分组下拉 + 会话按钮 + 更多二级菜单）；
//! - 可选多选批量条（仅勾选 >= 2 台时平滑显示，单行 `38px`，完整驱动 `BatchHostEditor`）；
//! - 占满剩余视口的单一高通透液态玻璃 `uniform_list` 服务器列表（3 态排序、双击即连、中键复制、可点击 URL、隐私脱敏）；
//! - 底部 `26px` 极简 RDM 状态栏 + 主机编辑/局部批量编辑弹窗 + 批量导入弹窗。

use std::rc::Rc;

use gpui::{
    App, ClipboardItem, Div, Entity, FontWeight, MouseButton, MouseDownEvent, SharedString,
    Stateful, UniformListScrollHandle, Window, div, prelude::*, px, uniform_list,
};
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, BuiltInColumnKind, ColumnDef, CredentialSource, GroupEntry, HostEntry,
    HostMark, ProxyBinding, ProxyProbeResult, RdpScaleMode, SecurityTier, VaultRuntimeMode,
    mask_host, mask_if_private, mask_username, parse_url_cell,
};
use owncore_skin::{ResolvedTheme, SemanticTone};
use owncore_vault::{DuplicatePolicy, ImportFieldTarget, MULTI_VALUE_PLACEHOLDER};
use uuid::Uuid;

use crate::platform::validate_safe_external_url;
use crate::state::{
    DesktopState, GroupFilter, HostModalMode, ImportSourceTab, SortDirection, ToolbarMenu,
    format_unix_ts,
};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, CheckState, FontFallbacksExt, SegmentOption, TabularNumsExt, badge,
    button, checkbox, empty_state, field_label, glass_card_shadow, host_mark_color, modal_shell,
    segmented_control, toggle_switch, tone_colors,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback, UiCallback2};

/// 状态 B 主页（RDM 精简服务器列表）交互回调集合。
pub struct HostsViewCallbacks {
    pub on_connect_selected: UiAction,
    pub on_open_new_host: UiAction,
    pub on_edit_selected: UiAction,
    pub on_delete_selected: UiAction,
    pub on_probe_hosts: UiAction,
    pub on_probe_single_host: UiCallback<Uuid>,
    pub on_toggle_group_menu: UiAction,
    pub on_open_sessions: UiAction,
    pub on_toggle_sessions_menu: UiAction,
    pub on_toggle_more_menu: UiAction,
    pub on_cycle_sort: UiCallback<String>,
    pub on_toggle_select_all: UiAction,
    pub on_toggle_select_host: UiCallback2<Uuid, bool>,
    pub on_select_only_host: UiCallback<Uuid>,
    pub on_clear_selection: UiAction,
    pub on_connect_host: UiCallback<Uuid>,
    pub on_open_edit_host: UiCallback<Uuid>,
    pub on_open_batch_edit: UiAction,
    pub on_toggle_batch_move_menu: UiAction,
    pub on_batch_set_mark: UiCallback<Option<HostMark>>,
    pub on_move_host_order: UiCallback2<Uuid, i32>,
    pub on_open_import_modal: UiAction,
    pub on_sync_now: UiAction,
    pub on_open_palette: UiAction,
    pub on_copy_cell_toast: UiCallback<String>,
    pub on_open_safe_url: UiCallback<String>,
}

/// 格式化主机列表延迟单元格文案、语义色调与是否展示 6px 状态圆点（零 Emoji）。
#[must_use]
pub fn format_latency_cell(
    is_probing: bool,
    probe: Option<&ProxyProbeResult>,
) -> (String, SemanticTone, bool) {
    if is_probing {
        return ("测速...".to_string(), SemanticTone::Neutral, false);
    }
    match probe {
        Some(p) if p.reachable => match p.latency_ms {
            Some(ms) => {
                let tone = if ms <= 80 {
                    SemanticTone::Emerald
                } else if ms <= 200 {
                    SemanticTone::Amber
                } else {
                    SemanticTone::Rose
                };
                (format!("{ms} ms"), tone, true)
            }
            None => ("可达".to_string(), SemanticTone::Emerald, true),
        },
        Some(p) => {
            let label = if p.error.as_deref().is_some_and(|e| e.contains("超时")) {
                "超时"
            } else {
                "不可达"
            };
            (label.to_string(), SemanticTone::Rose, true)
        }
        None => ("--".to_string(), SemanticTone::Neutral, false),
    }
}

/// 根据紧凑 980px 窗口优化单列基础宽度，让常用默认列（含独立延迟列）一屏完整呈现不拥挤。
fn compact_col_width(col: &ColumnDef) -> f32 {
    match col.built_in_kind {
        Some(BuiltInColumnKind::Name) => 136.0,
        Some(BuiltInColumnKind::HostAddress) => 148.0,
        Some(BuiltInColumnKind::Latency) => 86.0,
        Some(BuiltInColumnKind::Username) => 96.0,
        Some(BuiltInColumnKind::SecurityTier) => 88.0,
        Some(BuiltInColumnKind::Proxy) => 86.0,
        Some(BuiltInColumnKind::Notes) => 124.0,
        _ => f32::from(col.width_px.clamp(84, 180)),
    }
}

/// 渲染状态 B（已配对/已解锁）RemoteDesktopManager 极简液态玻璃主机工作台。
pub fn render_hosts_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    search_input: &Entity<TextInput>,
    list_scroll: &UniformListScrollHandle,
    cb: HostsViewCallbacks,
) -> Stateful<Div> {
    let on_conn_sel = cb.on_connect_selected;
    let on_new_host = Rc::new(cb.on_open_new_host);
    let on_edit_sel = cb.on_edit_selected;
    let on_del_sel = cb.on_delete_selected;
    let on_probe_hosts = cb.on_probe_hosts;
    let on_probe_single = Rc::new(cb.on_probe_single_host);
    let on_grp_menu = cb.on_toggle_group_menu;
    let on_open_sess = cb.on_open_sessions;
    let on_sess_menu = cb.on_toggle_sessions_menu;
    let on_more_menu = cb.on_toggle_more_menu;
    let on_cycle_sort = Rc::new(cb.on_cycle_sort);
    let on_toggle_all = cb.on_toggle_select_all;
    let on_toggle_host = Rc::new(cb.on_toggle_select_host);
    let on_select_only = Rc::new(cb.on_select_only_host);
    let on_clear_sel = cb.on_clear_selection;
    let on_connect = Rc::new(cb.on_connect_host);
    let on_edit_host = Rc::new(cb.on_open_edit_host);
    let on_batch_edit = cb.on_open_batch_edit;
    let on_batch_move_menu = cb.on_toggle_batch_move_menu;
    let on_batch_mark = Rc::new(cb.on_batch_set_mark);
    let on_move_host = Rc::new(cb.on_move_host_order);
    let on_open_import = Rc::new(cb.on_open_import_modal);
    let on_sync_now = cb.on_sync_now;
    let on_open_palette = cb.on_open_palette;
    let on_copy_toast = Rc::new(cb.on_copy_cell_toast);
    let on_open_url = Rc::new(cb.on_open_safe_url);

    let all_hosts = state.vault.hosts_sorted().unwrap_or_default();
    let total_hosts = all_hosts.len();
    let mut groups: Vec<GroupEntry> = state
        .vault
        .groups()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    groups.sort_by_key(|g| (g.sort_order, g.name.clone()));

    let visible_hosts = state.filtered_sorted_hosts();
    let visible_count = visible_hosts.len();
    let visible_cols: Vec<ColumnDef> = state
        .vault
        .columns()
        .unwrap_or(&[])
        .iter()
        .filter(|c| c.visible)
        .cloned()
        .collect();

    let selected_count = state.selected_host_ids.len();
    let active_sessions = state
        .sessions
        .iter()
        .filter(|s| s.state.is_active())
        .count();
    let total_sessions = state.sessions.len();

    let group_filter_label: SharedString = match state.group_filter {
        GroupFilter::All => "全部分组".into(),
        GroupFilter::Ungrouped => "未分组".into(),
        GroupFilter::Group(gid) => groups
            .iter()
            .find(|g| g.id == gid)
            .map(|g| SharedString::from(g.name.clone()))
            .unwrap_or_else(|| "全部分组".into()),
    };

    // ------------------------------------------------------------------------
    // 1. 顶部单行 RDM 精简液态玻璃工具栏（44px）
    // ------------------------------------------------------------------------
    let add_toolbar_cb = Rc::clone(&on_new_host);
    let can_act_selected = selected_count > 0;
    let connect_btn_cb = Rc::new(on_conn_sel);
    let connect_batch_cb = Rc::clone(&connect_btn_cb);

    let toolbar = div()
        .relative()
        .flex_shrink_0()
        .mx(px(12.0))
        .mt(px(10.0))
        .h(px(44.0))
        .px(px(10.0))
        .rounded(px(12.0))
        .bg(theme.titlebar_bg)
        .border_1()
        .border_color(theme.border_hairline)
        .shadow(glass_card_shadow(theme.is_dark))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        // 顶部 1px 镜面高光
        .child(
            div()
                .absolute()
                .top_0()
                .left(px(12.0))
                .right(px(12.0))
                .h(px(1.0))
                .bg(theme.specular_top),
        )
        // 左侧高频主操作：连接 / 添加 / 编辑 / 删除
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(
                    button(
                        "rdm-tb-connect",
                        theme,
                        "连接",
                        Some(IconName::Play),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        !can_act_selected,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if can_act_selected {
                            connect_btn_cb(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "rdm-tb-add",
                        theme,
                        "添加",
                        Some(IconName::Plus),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        add_toolbar_cb(w, cx);
                    }),
                )
                .child(
                    button(
                        "rdm-tb-edit",
                        theme,
                        "编辑",
                        Some(IconName::Edit),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        !can_act_selected,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if can_act_selected {
                            on_edit_sel(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "rdm-tb-delete",
                        theme,
                        "删除",
                        Some(IconName::Trash2),
                        ButtonVariant::Ghost,
                        ButtonSize::Sm,
                        !can_act_selected,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if can_act_selected {
                            on_del_sel(w, cx);
                        }
                    }),
                ),
        )
        // 中部：实时检索框 + 紧凑分组下拉筛选
        .child(
            div()
                .flex_1()
                .min_w(px(180.0))
                .max_w(px(360.0))
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(120.0))
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(icon(IconName::Search, px(13.5), theme.text_muted))
                        .child(div().flex_1().min_w_0().child(search_input.clone())),
                )
                .child(
                    button(
                        "rdm-tb-group-filter",
                        theme,
                        group_filter_label,
                        Some(IconName::ChevronDown),
                        if state.open_menu == ToolbarMenu::GroupFilter
                            || state.group_filter != GroupFilter::All
                        {
                            ButtonVariant::Secondary
                        } else {
                            ButtonVariant::Ghost
                        },
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cx.stop_propagation();
                        on_grp_menu(w, cx);
                    }),
                ),
        )
        // 右侧：测速 + 会话 (N) + 更多 ▾
        .child({
            let probing_cnt = state
                .host_probing_ids
                .len()
                .max(state.batch_probe_remaining);
            let can_probe = visible_count > 0 || selected_count > 0;
            let probe_label: SharedString = if probing_cnt > 0 {
                format!("测速({probing_cnt})").into()
            } else {
                "测速".into()
            };
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap(px(5.0))
                .child(
                    button(
                        "rdm-tb-probe",
                        theme,
                        probe_label,
                        Some(if probing_cnt > 0 {
                            IconName::RefreshCw
                        } else {
                            IconName::Activity
                        }),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        !can_probe,
                    )
                    .tabular_nums()
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if can_probe {
                            on_probe_hosts(w, cx);
                        }
                    }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(2.0))
                        .child(
                            div()
                                .id("rdm-tb-sessions")
                                .h(px(31.0))
                                .px(px(10.0))
                                .rounded(px(8.0))
                                .bg(if active_sessions > 0 {
                                    theme.emerald.bg
                                } else {
                                    theme.inset_bg
                                })
                                .border_1()
                                .border_color(if active_sessions > 0 {
                                    theme.emerald.border
                                } else {
                                    theme.border_hairline
                                })
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .cursor_pointer()
                                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                    on_open_sess(w, cx);
                                })
                                .when(active_sessions > 0, |el| {
                                    el.child(
                                        div()
                                            .w(px(6.0))
                                            .h(px(6.0))
                                            .rounded(px(99.0))
                                            .bg(theme.emerald.fg),
                                    )
                                })
                                .child(icon(
                                    IconName::Monitor,
                                    px(13.5),
                                    if active_sessions > 0 {
                                        theme.emerald.fg
                                    } else {
                                        theme.text_secondary
                                    },
                                ))
                                .child(
                                    div()
                                        .tabular_nums()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(if active_sessions > 0 {
                                            theme.emerald.fg
                                        } else {
                                            theme.text_primary
                                        })
                                        .child(format!("会话 ({total_sessions})")),
                                ),
                        )
                        .when(total_sessions > 0, |el| {
                            el.child(
                                button(
                                    "rdm-tb-sessions-drop",
                                    theme,
                                    "",
                                    Some(IconName::ChevronDown),
                                    if state.open_menu == ToolbarMenu::SessionsMenu {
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
                                        on_sess_menu(w, cx);
                                    },
                                ),
                            )
                        }),
                )
                .child(
                    button(
                        "rdm-tb-more",
                        theme,
                        "更多",
                        Some(IconName::ChevronDown),
                        if state.open_menu == ToolbarMenu::MoreMenu {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cx.stop_propagation();
                        on_more_menu(w, cx);
                    }),
                )
        });

    // ------------------------------------------------------------------------
    // 2. 多选批量条（仅勾选 >= 2 台时平滑显示，单行 38px）
    // ------------------------------------------------------------------------
    let batch_bar = if selected_count >= 2 {
        let mut mark_dots = div().flex().items_center().gap(px(5.0));
        for &mk in &HostMark::ALL {
            let cb_mk = Rc::clone(&on_batch_mark);
            mark_dots = mark_dots.child(
                div()
                    .id(("batch-mark", usize::from(mk.index())))
                    .w(px(13.0))
                    .h(px(13.0))
                    .rounded(px(99.0))
                    .bg(host_mark_color(theme, mk))
                    .border_1()
                    .border_color(theme.border_strong)
                    .cursor_pointer()
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        cb_mk(Some(mk), w, cx);
                    }),
            );
        }
        let cb_mk_clear = Rc::clone(&on_batch_mark);
        mark_dots = mark_dots.child(
            button(
                "batch-mark-clear",
                theme,
                "清标",
                None,
                ButtonVariant::Ghost,
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                cb_mk_clear(None, w, cx);
            }),
        );

        Some(
            div()
                .flex_shrink_0()
                .mx(px(12.0))
                .mt(px(8.0))
                .h(px(38.0))
                .px(px(12.0))
                .rounded(px(10.0))
                .bg(theme.card_bg)
                .border_1()
                .border_color(theme.accent.border)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(6.0))
                        .child(badge(
                            theme,
                            format!("已选 {selected_count} 台"),
                            SemanticTone::Accent,
                            true,
                        ))
                        .child(
                            button(
                                "batch-connect",
                                theme,
                                "批量连接",
                                Some(IconName::Play),
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    connect_batch_cb(w, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                "batch-edit",
                                theme,
                                "批量编辑 (多个值)",
                                Some(IconName::Edit),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    on_batch_edit(w, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                "batch-move-grp-btn",
                                theme,
                                "移动分组",
                                Some(IconName::ChevronDown),
                                if state.open_menu == ToolbarMenu::BatchMoveGroup {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                },
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cx.stop_propagation();
                                    on_batch_move_menu(w, cx);
                                },
                            ),
                        )
                        .child(
                            div()
                                .ml(px(4.0))
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .text_color(theme.text_muted)
                                        .child("设标记"),
                                )
                                .child(mark_dots),
                        ),
                )
                .child(
                    button(
                        "batch-clear-sel",
                        theme,
                        "取消全选",
                        None,
                        ButtonVariant::Ghost,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_clear_sel(w, cx);
                    }),
                ),
        )
    } else {
        None
    };

    // ------------------------------------------------------------------------
    // 3. 主画布：单一高通透液态玻璃服务器列表
    // ------------------------------------------------------------------------
    let selected_visible_count = visible_hosts
        .iter()
        .filter(|h| state.selected_host_ids.contains(&h.id))
        .count();
    let header_check_state = if visible_count == 0 || selected_visible_count == 0 {
        CheckState::Unchecked
    } else if selected_visible_count == visible_count {
        CheckState::Checked
    } else {
        CheckState::Indeterminate
    };

    let last_col_idx = visible_cols.len().saturating_sub(1);
    let mut table_header = div()
        .w_full()
        .h(px(34.0))
        .flex_shrink_0()
        .px(px(12.0))
        .bg(theme.card_subtle_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(div().w(px(24.0)).flex_shrink_0().child(checkbox(
            "hosts-select-all",
            theme,
            header_check_state,
            None,
            move |_, window, cx| on_toggle_all(window, cx),
        )));

    for (cidx, col) in visible_cols.iter().enumerate() {
        let sort_dir = state
            .host_sort
            .as_ref()
            .and_then(|(k, d)| (k == &col.key).then_some(*d));
        let col_key = col.key.clone();
        let sort_cb = Rc::clone(&on_cycle_sort);
        let is_flex = cidx == last_col_idx;
        let col_w = px(compact_col_width(col));

        let mut hdr = div()
            .id(("host-col-hdr", cidx))
            .flex()
            .items_center()
            .gap(px(4.0))
            .cursor_pointer()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                sort_cb(col_key.clone(), w, cx);
            })
            .child(
                div()
                    .text_size(px(11.5))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(if sort_dir.is_some() {
                        theme.accent.fg
                    } else {
                        theme.text_muted
                    })
                    .child(SharedString::from(col.name.clone())),
            )
            .when_some(sort_dir, |el, dir| {
                el.child(icon(
                    match dir {
                        SortDirection::Asc => IconName::ArrowUp,
                        SortDirection::Desc => IconName::ArrowDown,
                    },
                    px(11.0),
                    theme.accent.fg,
                ))
            });

        hdr = if is_flex {
            hdr.flex_1().min_w(px(110.0))
        } else {
            hdr.w(col_w).flex_shrink_0()
        };

        table_header = table_header.child(hdr);
    }

    table_header = table_header.child(
        div()
            .w(px(124.0))
            .flex_shrink_0()
            .text_right()
            .text_size(px(11.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(theme.text_muted)
            .child("操作"),
    );

    let theme_rows = theme.clone();
    let rows_data = Rc::new(visible_hosts);
    let cols_data = Rc::new(visible_cols);
    let selected_set = Rc::new(state.selected_host_ids.clone());
    let privacy = state.privacy_mode;
    let query_lower = state.host_search_query.trim().to_ascii_lowercase();
    let groups_lookup: Rc<std::collections::HashMap<Uuid, String>> =
        Rc::new(groups.iter().map(|g| (g.id, g.name.clone())).collect());
    let proxies_lookup: Rc<std::collections::HashMap<Uuid, String>> = Rc::new(
        state
            .vault
            .proxies()
            .map(|m| m.iter().map(|(id, p)| (*id, p.name.clone())).collect())
            .unwrap_or_default(),
    );
    let target_probes = Rc::new(state.target_probes.clone());
    let host_probing_ids = Rc::new(state.host_probing_ids.clone());
    let can_cloud_sync = state.vault.user_id().is_some() && state.vault.session_token().is_some();

    let table_body = if visible_count == 0 {
        let add_empty_cb = Rc::clone(&on_new_host);
        let imp_empty_cb = Rc::clone(&on_open_import);

        let empty_actions = div()
            .flex()
            .flex_wrap()
            .items_center()
            .justify_center()
            .gap(px(8.0))
            .child(
                button(
                    "hosts-empty-add",
                    theme,
                    "添加第一台服务器",
                    Some(IconName::Plus),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| add_empty_cb(w, cx)),
            )
            .child(
                button(
                    "hosts-empty-import",
                    theme,
                    "批量导入",
                    Some(IconName::Upload),
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| imp_empty_cb(w, cx)),
            )
            .when(can_cloud_sync, |el| {
                el.child(
                    button(
                        "hosts-empty-sync",
                        theme,
                        "从云端同步",
                        Some(IconName::RefreshCw),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        state.sync_busy,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_sync_now(w, cx)),
                )
            });

        div()
            .flex_1()
            .min_h_0()
            .w_full()
            .flex()
            .items_center()
            .justify_center()
            .child(empty_state(
                theme,
                IconName::Server,
                if total_hosts == 0 {
                    "还没有可连接的远程服务器"
                } else {
                    "当前分组或搜索条件下无匹配主机"
                },
                if total_hosts == 0 {
                    "添加服务器或从剪贴板、CSV、.rdp 批量导入；双击任意行或在搜索框按回车即可发起 Windows 原生 RDP 连接。"
                } else {
                    "尝试清空关键词或切换回「全部分组」查看所有主机。"
                },
                Some(empty_actions.into_any_element()),
            ))
            .into_any_element()
    } else {
        let rows_ref = Rc::clone(&rows_data);
        let cols_ref = Rc::clone(&cols_data);
        let sel_ref = Rc::clone(&selected_set);
        let grp_map = Rc::clone(&groups_lookup);
        let prx_map = Rc::clone(&proxies_lookup);
        let probe_map = Rc::clone(&target_probes);
        let probing_set = Rc::clone(&host_probing_ids);

        uniform_list(
            "hosts-virtual-table",
            visible_count,
            move |range, _window, _cx| {
                let last_idx = cols_ref.len().saturating_sub(1);
                range
                    .map(|row_idx| {
                        let host = &rows_ref[row_idx];
                        let hid = host.id;
                        let is_selected = sel_ref.contains(&hid);
                        let highlighted = !query_lower.is_empty()
                            && (host.name.to_ascii_lowercase().contains(&query_lower)
                                || host.host.to_ascii_lowercase().contains(&query_lower));

                        let toggle_cb = Rc::clone(&on_toggle_host);
                        let sel_only_cb = Rc::clone(&on_select_only);
                        let toggle_row_cb = Rc::clone(&on_toggle_host);
                        let connect_row_cb = Rc::clone(&on_connect);
                        let connect_btn_cb = Rc::clone(&on_connect);
                        let edit_btn_cb = Rc::clone(&on_edit_host);
                        let up_cb = Rc::clone(&on_move_host);
                        let down_cb = Rc::clone(&on_move_host);
                        let hover_bg = theme_rows.card_bg_hover;

                        let mut row = div()
                            .id(("host-row", row_idx))
                            .w_full()
                            .h(px(36.0))
                            .px(px(12.0))
                            .border_b_1()
                            .border_color(theme_rows.border_subtle)
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .when(is_selected, |el| el.bg(theme_rows.row_selected))
                            .when(!is_selected && highlighted, |el| {
                                el.bg(theme_rows.accent.bg)
                            })
                            .hover(move |s| s.bg(hover_bg))
                            .on_mouse_down(MouseButton::Left, move |ev: &MouseDownEvent, w, cx| {
                                if ev.click_count >= 2 {
                                    connect_row_cb(hid, w, cx);
                                } else if ev.modifiers.shift || ev.modifiers.control {
                                    toggle_row_cb(hid, ev.modifiers.shift, w, cx);
                                } else {
                                    sel_only_cb(hid, w, cx);
                                }
                            })
                            .child(
                                div()
                                    .w(px(24.0))
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                        cx.stop_propagation();
                                    })
                                    .child(checkbox(
                                        ("host-chk", row_idx),
                                        &theme_rows,
                                        if is_selected {
                                            CheckState::Checked
                                        } else {
                                            CheckState::Unchecked
                                        },
                                        None,
                                        move |shift, w, cx| toggle_cb(hid, shift, w, cx),
                                    )),
                            );

                        for (cidx, col) in cols_ref.iter().enumerate() {
                            let is_flex = cidx == last_idx;
                            let cell_w = px(compact_col_width(col));
                            let raw_val = render_host_cell_text(
                                host,
                                col,
                                privacy,
                                &grp_map,
                                &prx_map,
                                probe_map.get(&hid),
                            );

                            let url_cell = if col.built_in_kind.is_none()
                                || matches!(col.built_in_kind, Some(BuiltInColumnKind::Notes))
                            {
                                parse_url_cell(&raw_val)
                            } else {
                                None
                            };

                            let copy_text = raw_val.clone();
                            let copy_cb = Rc::clone(&on_copy_toast);

                            let cell_inner =
                                if matches!(col.built_in_kind, Some(BuiltInColumnKind::Name)) {
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(6.0))
                                        .overflow_hidden()
                                        .when_some(host.mark, |el, mk| {
                                            el.child(
                                                div()
                                                    .w(px(7.0))
                                                    .h(px(7.0))
                                                    .rounded(px(99.0))
                                                    .bg(host_mark_color(&theme_rows, mk))
                                                    .flex_shrink_0(),
                                            )
                                        })
                                        .child(
                                            div()
                                                .text_size(px(12.5))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(theme_rows.text_primary)
                                                .child(SharedString::from(raw_val)),
                                        )
                                        .into_any_element()
                                } else if matches!(
                                    col.built_in_kind,
                                    Some(BuiltInColumnKind::Latency)
                                ) {
                                    let is_probing = probing_set.contains(&hid);
                                    let (lat_label, lat_tone, with_dot) =
                                        format_latency_cell(is_probing, probe_map.get(&hid));
                                    let lat_colors = tone_colors(&theme_rows, lat_tone);
                                    let lat_fg = if is_probing || !with_dot {
                                        theme_rows.text_muted
                                    } else {
                                        lat_colors.fg
                                    };
                                    let probe_one_cb = Rc::clone(&on_probe_single);
                                    let lat_hover_bg = theme_rows.inset_bg_hover;
                                    div()
                                        .id(("host-latency-cell", row_idx))
                                        .px(px(5.0))
                                        .py(px(2.0))
                                        .rounded(px(6.0))
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .cursor_pointer()
                                        .hover(move |s| s.bg(lat_hover_bg))
                                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                            cx.stop_propagation();
                                            probe_one_cb(hid, w, cx);
                                        })
                                        .when(with_dot, |el| {
                                            el.child(
                                                div()
                                                    .w(px(6.0))
                                                    .h(px(6.0))
                                                    .rounded(px(99.0))
                                                    .bg(lat_colors.fg)
                                                    .flex_shrink_0(),
                                            )
                                        })
                                        .child(
                                            div()
                                                .font_family(theme_rows.fonts.mono_family.clone())
                                                .font_fallbacks(
                                                    theme_rows.fonts.mono_font_fallbacks(),
                                                )
                                                .tabular_nums()
                                                .text_size(px(11.5))
                                                .font_weight(if with_dot {
                                                    FontWeight::MEDIUM
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .text_color(lat_fg)
                                                .child(SharedString::from(lat_label)),
                                        )
                                        .into_any_element()
                                } else if matches!(
                                    col.built_in_kind,
                                    Some(BuiltInColumnKind::SecurityTier)
                                ) {
                                    div()
                                        .child(badge(
                                            &theme_rows,
                                            raw_val,
                                            match host.security_tier {
                                                SecurityTier::FastSession => SemanticTone::Emerald,
                                                SecurityTier::RequirePhoneApproval => {
                                                    SemanticTone::Amber
                                                }
                                            },
                                            true,
                                        ))
                                        .into_any_element()
                                } else if let Some(link) = url_cell {
                                    let url_open = link.url.clone();
                                    let open_cb = Rc::clone(&on_open_url);
                                    div()
                                        .id(("host-url-cell", row_idx * 100 + cidx))
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
                                        .cursor_pointer()
                                        .text_size(px(12.0))
                                        .text_color(theme_rows.accent.fg)
                                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                            cx.stop_propagation();
                                            if let Some(safe) =
                                                validate_safe_external_url(&url_open)
                                            {
                                                open_cb(safe, w, cx);
                                            }
                                        })
                                        .child(icon(
                                            IconName::ExternalLink,
                                            px(11.0),
                                            theme_rows.accent.fg,
                                        ))
                                        .child(SharedString::from(link.label))
                                        .into_any_element()
                                } else {
                                    let is_mono = matches!(
                                        col.built_in_kind,
                                        Some(
                                            BuiltInColumnKind::HostAddress
                                                | BuiltInColumnKind::LastConnected
                                                | BuiltInColumnKind::SessionStatus
                                        )
                                    );
                                    div()
                                        .overflow_hidden()
                                        .when(is_mono, |el| {
                                            el.font_family(theme_rows.fonts.mono_family.clone())
                                                .font_fallbacks(
                                                    theme_rows.fonts.mono_font_fallbacks(),
                                                )
                                                .tabular_nums()
                                        })
                                        .text_size(px(12.0))
                                        .text_color(theme_rows.text_secondary)
                                        .child(SharedString::from(raw_val))
                                        .into_any_element()
                                };

                            let mut cell = div()
                                .id(("host-cell", row_idx * 100 + cidx))
                                .overflow_hidden()
                                .on_mouse_down(MouseButton::Middle, move |_, w, cx| {
                                    if !copy_text.is_empty() && copy_text != "--" {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            copy_text.clone(),
                                        ));
                                        copy_cb(copy_text.clone(), w, cx);
                                    }
                                })
                                .child(cell_inner);

                            cell = if is_flex {
                                cell.flex_1().min_w(px(110.0))
                            } else {
                                cell.w(cell_w).flex_shrink_0()
                            };

                            row = row.child(cell);
                        }

                        // 右侧精简行操作区：连接 / 上移 / 下移 / 编辑
                        row = row.child(
                            div()
                                .w(px(124.0))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(2.0))
                                .child(
                                    button(
                                        ("host-act-conn", row_idx),
                                        &theme_rows,
                                        "连接",
                                        Some(IconName::Play),
                                        ButtonVariant::Accent,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            cx.stop_propagation();
                                            connect_btn_cb(hid, w, cx);
                                        },
                                    ),
                                )
                                .child(
                                    button(
                                        ("host-act-up", row_idx),
                                        &theme_rows,
                                        "",
                                        Some(IconName::ArrowUp),
                                        ButtonVariant::Ghost,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            cx.stop_propagation();
                                            up_cb(hid, -1, w, cx);
                                        },
                                    ),
                                )
                                .child(
                                    button(
                                        ("host-act-dn", row_idx),
                                        &theme_rows,
                                        "",
                                        Some(IconName::ArrowDown),
                                        ButtonVariant::Ghost,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            cx.stop_propagation();
                                            down_cb(hid, 1, w, cx);
                                        },
                                    ),
                                )
                                .child(
                                    button(
                                        ("host-act-edit", row_idx),
                                        &theme_rows,
                                        "",
                                        Some(IconName::Edit),
                                        ButtonVariant::Ghost,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            cx.stop_propagation();
                                            edit_btn_cb(hid, w, cx);
                                        },
                                    ),
                                ),
                        );

                        row
                    })
                    .collect()
            },
        )
        .flex_1()
        .w_full()
        .track_scroll(list_scroll.clone())
        .into_any_element()
    };

    let table_card = div()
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
        .child(table_header)
        .child(table_body);

    // ------------------------------------------------------------------------
    // 4. 底部 26px 极简 RDM 状态栏
    // ------------------------------------------------------------------------
    let proxy_summary = state
        .vault
        .settings()
        .ok()
        .and_then(|s| s.global_default_proxy_id)
        .and_then(|pid| proxies_lookup.get(&pid).cloned())
        .unwrap_or_else(|| "直连".to_string());

    let mode_sync_text = match state.vault.mode() {
        VaultRuntimeMode::CloudSession => {
            if state.sync_busy {
                "云端会话 · 同步中...".to_string()
            } else if !state.sync_conflicts.is_empty() {
                format!("云端会话 · {} 项冲突待裁决", state.sync_conflicts.len())
            } else if state.vault.sync_cursor() > 0 {
                format!("云端会话 · 已同步 #{}", state.vault.sync_cursor())
            } else {
                "云端会话 · 内存安全模式".to_string()
            }
        }
        VaultRuntimeMode::LocalOffline => "本地离线加密库 (.ocdb)".to_string(),
        VaultRuntimeMode::GuestZeroDisk => "访客零落地模式（禁止写盘）".to_string(),
    };

    let status_bar = div()
        .w_full()
        .h(px(26.0))
        .flex_shrink_0()
        .px(px(14.0))
        .bg(theme.titlebar_bg)
        .border_t_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .justify_between()
        .text_size(px(11.0))
        .text_color(theme.text_muted)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(10.0))
                .tabular_nums()
                .child(format!(
                    "共 {total_hosts} 台主机 · 已连接 {active_sessions} 台"
                ))
                .child(format!("默认代理：{proxy_summary}"))
                .when(state.privacy_mode, |el| {
                    el.child(
                        div()
                            .text_color(theme.amber.fg)
                            .font_weight(FontWeight::MEDIUM)
                            .child("隐私脱敏已开启"),
                    )
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(SharedString::from(mode_sync_text))
                .child(
                    div()
                        .id("statusbar-ctrl-k")
                        .cursor_pointer()
                        .font_family(theme.fonts.mono_family.clone())
                        .font_fallbacks(theme.fonts.mono_font_fallbacks())
                        .text_color(theme.text_secondary)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_open_palette(w, cx))
                        .child("Ctrl+K 快捷命令"),
                ),
        );

    div()
        .id("view-hosts")
        .flex_1()
        .min_h_0()
        .w_full()
        .flex()
        .flex_col()
        .child(toolbar)
        .when_some(batch_bar, |el, bar| el.child(bar))
        .child(table_card)
        .child(status_bar)
}

fn render_host_cell_text(
    host: &HostEntry,
    col: &ColumnDef,
    privacy: bool,
    groups: &std::collections::HashMap<Uuid, String>,
    proxies: &std::collections::HashMap<Uuid, String>,
    probe: Option<&owncore_protocol::ProxyProbeResult>,
) -> String {
    match col.built_in_kind {
        Some(BuiltInColumnKind::Name) => host.name.clone(),
        Some(BuiltInColumnKind::HostAddress) => {
            let raw = if host.port == 3389 {
                host.host.clone()
            } else {
                format!("{}:{}", host.host, host.port)
            };
            mask_if_private(&raw, privacy, mask_host)
        }
        Some(BuiltInColumnKind::Latency) => format_latency_cell(false, probe).0,
        Some(BuiltInColumnKind::Username) => {
            let full = match &host.domain {
                Some(d) if !d.is_empty() => format!("{d}\\{}", host.username),
                _ => host.username.clone(),
            };
            mask_if_private(&full, privacy, mask_username)
        }
        Some(BuiltInColumnKind::CredentialSource) => match &host.credential_source {
            CredentialSource::CloudE2ee { .. } => "云端/本地 E2EE".to_string(),
            CredentialSource::PhoneVault { .. } => "手机 Vault".to_string(),
            CredentialSource::AskOnConnect => "连接时询问".to_string(),
        },
        Some(BuiltInColumnKind::SecurityTier) => match host.security_tier {
            SecurityTier::FastSession => "日常快连".to_string(),
            SecurityTier::RequirePhoneApproval => "高敏强审批".to_string(),
        },
        Some(BuiltInColumnKind::Proxy) => match host.proxy_override {
            ProxyBinding::Inherit => "继承上级".to_string(),
            ProxyBinding::Direct => "直连".to_string(),
            ProxyBinding::Profile(pid) => proxies
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| "已删代理".to_string()),
        },
        Some(BuiltInColumnKind::Group) => host
            .group_id
            .and_then(|gid| groups.get(&gid).cloned())
            .unwrap_or_else(|| "未分组".to_string()),
        Some(BuiltInColumnKind::Tags) => {
            if host.tags.is_empty() {
                "--".to_string()
            } else {
                host.tags.join(", ")
            }
        }
        Some(BuiltInColumnKind::Notes) => {
            if host.notes.is_empty() {
                "--".to_string()
            } else {
                host.notes.clone()
            }
        }
        Some(BuiltInColumnKind::LastConnected) => host
            .last_connected_at
            .map(format_unix_ts)
            .unwrap_or_else(|| "--".to_string()),
        Some(BuiltInColumnKind::SessionStatus) => "--".to_string(),
        None => host
            .custom_fields
            .get(&col.key)
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "--".to_string()),
    }
}

/// 主机弹窗输入框句柄集合。
pub struct HostModalInputs<'a> {
    pub name: &'a Entity<TextInput>,
    pub host: &'a Entity<TextInput>,
    pub port: &'a Entity<TextInput>,
    pub domain: &'a Entity<TextInput>,
    pub username: &'a Entity<TextInput>,
    pub password: &'a Entity<TextInput>,
    pub notes: &'a Entity<TextInput>,
}

/// 单主机编辑弹窗中的 RDP 显示与缩放局部覆盖回调集合（远端分辨率策略与窗口缩放填充已正交解耦）。
pub struct HostRdpOverrideCallbacks {
    pub on_set_resolution: UiCallback<Option<(u16, u16)>>,
    pub on_set_resolution_locked: UiCallback<Option<bool>>,
    pub on_set_scale_mode: UiCallback<Option<RdpScaleMode>>,
    pub on_set_dpi: UiCallback<Option<u16>>,
    pub on_set_fullscreen: UiCallback<Option<bool>>,
}

/// 渲染主机新增 / 单机编辑 / 多选局部批量编辑弹窗（多选直接驱动 `BatchHostEditor` 与 `（多个值）`）。
#[allow(clippy::too_many_arguments)]
pub fn render_host_editor_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    mode: &HostModalMode,
    inputs: HostModalInputs<'_>,
    on_set_tier: impl Fn(SecurityTier, &mut Window, &mut App) + Clone + 'static,
    on_set_mark: impl Fn(Option<HostMark>, &mut Window, &mut App) + Clone + 'static,
    on_set_group: impl Fn(Option<Uuid>, &mut Window, &mut App) + Clone + 'static,
    on_set_proxy: impl Fn(ProxyBinding, &mut Window, &mut App) + Clone + 'static,
    on_set_favorite: impl Fn(bool, &mut Window, &mut App) + 'static,
    rdp_override_cb: HostRdpOverrideCallbacks,
    on_save: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let (title, subtitle, is_batch) = match mode {
        HostModalMode::Create => (
            "添加 RDP 服务器".to_string(),
            "凭据按当前保险库模式经 AES-256-GCM 加密保护，绝不明文落盘".to_string(),
            false,
        ),
        HostModalMode::EditSingle(_) => (
            "编辑服务器配置".to_string(),
            "密码留空将保持现有 E2EE 凭据不变，或输入新密码覆盖".to_string(),
            false,
        ),
        HostModalMode::BatchEdit { editor } => (
            format!("批量编辑（已选 {} 台主机）", editor.target_ids().len()),
            format!(
                "显示「{MULTI_VALUE_PLACEHOLDER}」的字段未修改时将原样保留各自原值；主机地址在多选模式下只读防误覆写"
            ),
            true,
        ),
    };

    let groups: Vec<GroupEntry> = state
        .vault
        .groups()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    let proxies: Vec<_> = state
        .vault
        .proxies()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();

    let mut mark_row = div().flex().flex_wrap().items_center().gap(px(6.0));
    let clear_mk = on_set_mark.clone();
    mark_row = mark_row.child(
        button(
            "hm-mark-none",
            theme,
            "无标记",
            None,
            if state.host_modal_mark.is_none() {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Secondary
            },
            ButtonSize::Xs,
            false,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| clear_mk(None, w, cx)),
    );
    for &mk in &HostMark::ALL {
        let active = state.host_modal_mark == Some(mk);
        let cb_m = on_set_mark.clone();
        mark_row = mark_row.child(
            div()
                .id(("hm-mark", usize::from(mk.index())))
                .px(px(8.0))
                .py(px(4.0))
                .rounded(px(8.0))
                .bg(if active {
                    theme.row_selected
                } else {
                    theme.inset_bg
                })
                .border_1()
                .border_color(if active {
                    theme.accent.fg
                } else {
                    theme.border_hairline
                })
                .flex()
                .items_center()
                .gap(px(5.0))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_m(Some(mk), w, cx))
                .child(
                    div()
                        .w(px(8.0))
                        .h(px(8.0))
                        .rounded(px(99.0))
                        .bg(host_mark_color(theme, mk)),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .text_color(theme.text_primary)
                        .child(mk.label()),
                ),
        );
    }

    let mut group_chips = div().flex().flex_wrap().items_center().gap(px(5.0));
    let cb_g_none = on_set_group.clone();
    group_chips = group_chips.child(
        button(
            "hm-grp-none",
            theme,
            "未分组",
            None,
            if state.host_modal_group_id.is_none() {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Secondary
            },
            ButtonSize::Xs,
            false,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_g_none(None, w, cx)),
    );
    for (idx, g) in groups.iter().enumerate() {
        let gid = g.id;
        let active = state.host_modal_group_id == Some(gid);
        let cb_g = on_set_group.clone();
        group_chips = group_chips.child(
            button(
                ("hm-grp", idx),
                theme,
                g.name.clone(),
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_g(Some(gid), w, cx)),
        );
    }

    let mut proxy_chips = div().flex().flex_wrap().items_center().gap(px(5.0));
    let cb_p_inh = on_set_proxy.clone();
    let cb_p_dir = on_set_proxy.clone();
    proxy_chips = proxy_chips
        .child(
            button(
                "hm-prx-inh",
                theme,
                "继承分组/全局",
                None,
                if state.host_modal_proxy == ProxyBinding::Inherit {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                cb_p_inh(ProxyBinding::Inherit, w, cx);
            }),
        )
        .child(
            button(
                "hm-prx-dir",
                theme,
                "强制直连",
                None,
                if state.host_modal_proxy == ProxyBinding::Direct {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                cb_p_dir(ProxyBinding::Direct, w, cx);
            }),
        );
    for (idx, p) in proxies.iter().enumerate() {
        let pid = p.id;
        let active = state.host_modal_proxy == ProxyBinding::Profile(pid);
        let cb_p = on_set_proxy.clone();
        proxy_chips = proxy_chips.child(
            button(
                ("hm-prx", idx),
                theme,
                p.name.clone(),
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                cb_p(ProxyBinding::Profile(pid), w, cx);
            }),
        );
    }

    let fav = state.host_modal_favorite;

    let rdp_override_section = if !is_batch {
        let on_res = Rc::new(rdp_override_cb.on_set_resolution);
        let on_lock = Rc::new(rdp_override_cb.on_set_resolution_locked);
        let on_scale = Rc::new(rdp_override_cb.on_set_scale_mode);
        let on_dpi = Rc::new(rdp_override_cb.on_set_dpi);
        let on_full = Rc::new(rdp_override_cb.on_set_fullscreen);

        let res_presets: &[(Option<(u16, u16)>, &str)] = &[
            (None, "继承全局"),
            (Some((0, 0)), "自适应"),
            (Some((1024, 768)), "1024x768"),
            (Some((1280, 720)), "1280x720"),
            (Some((1920, 1080)), "1920x1080"),
            (Some((2560, 1440)), "2560x1440"),
            (Some((1024, 1024)), "1024x1024 (1:1)"),
            (Some((1080, 1080)), "1080x1080 (1:1)"),
        ];
        let mut res_row = render_override_chip_row(
            theme,
            "hm-rdp-res",
            "分辨率",
            state.host_modal_rdp_resolution,
            res_presets,
            true,
            on_res,
        );
        if let Some((cw, ch)) = state.host_modal_rdp_resolution
            && !res_presets.iter().any(|&(v, _)| v == Some((cw, ch)))
        {
            res_row = res_row.child(badge(
                theme,
                format!("当前 {cw}x{ch}"),
                SemanticTone::Neutral,
                false,
            ));
        }

        let lock_presets: &[(Option<bool>, &str)] = &[
            (None, "继承全局"),
            (Some(true), "锁定分辨率"),
            (Some(false), "跟随窗口"),
        ];
        let lock_row = render_override_chip_row(
            theme,
            "hm-rdp-lock",
            "分辨率策略",
            state.host_modal_rdp_resolution_locked,
            lock_presets,
            false,
            on_lock,
        );

        let scale_presets: &[(Option<RdpScaleMode>, &str)] = &[
            (None, "继承全局"),
            (Some(RdpScaleMode::FitAspect), "等比"),
            (Some(RdpScaleMode::StretchFill), "铺满"),
            (Some(RdpScaleMode::FixedZoom), "1:1"),
        ];
        let scale_row = render_override_chip_row(
            theme,
            "hm-rdp-scale",
            "缩放填充",
            state.host_modal_rdp_scale_mode,
            scale_presets,
            false,
            on_scale,
        );

        let dpi_presets: &[(Option<u16>, &str)] = &[
            (None, "继承全局"),
            (Some(AUTO_DPI_SCALE_FACTOR), "跟随本机"),
            (Some(100), "100%"),
            (Some(125), "125%"),
            (Some(150), "150%"),
            (Some(200), "200%"),
        ];
        let mut dpi_row = render_override_chip_row(
            theme,
            "hm-rdp-dpi",
            "远程 DPI",
            state.host_modal_rdp_dpi,
            dpi_presets,
            true,
            on_dpi,
        );
        if let Some(cdpi) = state.host_modal_rdp_dpi
            && !dpi_presets.iter().any(|&(v, _)| v == Some(cdpi))
        {
            dpi_row = dpi_row.child(badge(
                theme,
                format!("当前 {cdpi}%"),
                SemanticTone::Neutral,
                false,
            ));
        }

        let full_presets: &[(Option<bool>, &str)] = &[
            (None, "继承全局"),
            (Some(false), "窗口"),
            (Some(true), "全屏"),
        ];
        let full_row = render_override_chip_row(
            theme,
            "hm-rdp-full",
            "启动模式",
            state.host_modal_rdp_fullscreen,
            full_presets,
            false,
            on_full,
        );

        Some(
            div()
                .w_full()
                .flex_shrink_0()
                .p(px(11.0))
                .rounded(px(10.0))
                .bg(theme.card_subtle_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .flex()
                .flex_col()
                .gap(px(7.0))
                .child(field_label(
                    theme,
                    "RDP 显示与缩放覆盖（可选，默认继承全局）",
                    None,
                ))
                .child(res_row)
                .child(lock_row)
                .child(scale_row)
                .child(dpi_row)
                .child(full_row),
        )
    } else {
        None
    };

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "显示名称", None))
                        .child(inputs.name.clone()),
                )
                .child(
                    div()
                        .w(px(104.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "RDP 端口", None))
                        .child(inputs.port.clone()),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "主机地址（IPv4 / IPv6 / 主机名 / 域名）",
                    if is_batch {
                        Some("多选模式只读保护".into())
                    } else {
                        None
                    },
                ))
                .child(inputs.host.clone()),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "登录用户名", None))
                        .child(inputs.username.clone()),
                )
                .child(
                    div()
                        .w(px(156.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "Windows 域（可选）", None))
                        .child(inputs.domain.clone()),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "E2EE 登录密码（内存清零保护）",
                    Some("留空则保持原值或连接时询问".into()),
                ))
                .child(inputs.password.clone()),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "安全等级", None))
                        .child(segmented_control(
                            "hm-tier",
                            theme,
                            state.host_modal_security_tier,
                            vec![
                                SegmentOption {
                                    value: SecurityTier::FastSession,
                                    label: "日常快连".into(),
                                    icon: Some(IconName::Play),
                                },
                                SegmentOption {
                                    value: SecurityTier::RequirePhoneApproval,
                                    label: "高敏强审批".into(),
                                    icon: Some(IconName::ShieldAlert),
                                },
                            ],
                            move |t, w, cx| on_set_tier(t, w, cx),
                        )),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .text_size(px(12.0))
                                .text_color(theme.text_secondary)
                                .child("收藏标记"),
                        )
                        .child(
                            toggle_switch("hm-fav", theme, fav, false)
                                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                    on_set_favorite(!fav, w, cx)
                                }),
                        ),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "所属分组", None))
                .child(group_chips),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "代理策略", None))
                .child(proxy_chips),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "彩色视觉标记", None))
                .child(mark_row),
        )
        .when_some(rdp_override_section, |el, sec| el.child(sec))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "备注（支持 标签|https://... 可点击外链）",
                    None,
                ))
                .child(inputs.notes.clone()),
        )
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-host-editor",
        theme,
        px(580.0),
        title,
        Some(subtitle.into()),
        body,
        vec![
            button(
                "hm-cancel",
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
                "hm-save",
                theme,
                if is_batch {
                    "应用批量修改"
                } else {
                    "保存服务器"
                },
                Some(IconName::Check),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_save(w, cx))
            .into_any_element(),
        ],
        on_close,
    )
}

/// 批量导入弹窗输入框集合。
pub struct ImportModalInputs<'a> {
    pub raw_text: &'a Entity<TextInput>,
    pub find: &'a Entity<TextInput>,
    pub replace: &'a Entity<TextInput>,
    pub row_sep: &'a Entity<TextInput>,
    pub col_sep: &'a Entity<TextInput>,
}

/// 渲染批量导入弹窗（剪贴板正则双栏查找替换 + 预览分列 / CSV / `.rdp`）。
#[allow(clippy::too_many_arguments)]
pub fn render_import_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    inputs: ImportModalInputs<'_>,
    on_switch_tab: impl Fn(ImportSourceTab, &mut Window, &mut App) + Clone + 'static,
    on_toggle_regex: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_toggle_dedup: impl Fn(DuplicatePolicy, &mut Window, &mut App) + Clone + 'static,
    on_run_replace: impl Fn(&mut Window, &mut App) + 'static,
    on_paste_and_preview: impl Fn(&mut Window, &mut App) + 'static,
    on_cycle_col_map: impl Fn(usize, &mut Window, &mut App) + Clone + 'static,
    on_commit_clipboard: impl Fn(&mut Window, &mut App) + 'static,
    on_pick_csv: impl Fn(&mut Window, &mut App) + 'static,
    on_pick_rdp: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let Some(modal) = &state.import_modal else {
        return div().id("modal-import-empty");
    };

    let tab = modal.tab;
    let use_regex = modal.find_replace.use_regex;
    let dedup = modal.duplicate_policy;

    let mut content = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(segmented_control(
                    "imp-tabs",
                    theme,
                    tab,
                    vec![
                        SegmentOption {
                            value: ImportSourceTab::ClipboardRegex,
                            label: "剪贴板正则分列".into(),
                            icon: Some(IconName::Clipboard),
                        },
                        SegmentOption {
                            value: ImportSourceTab::CsvFile,
                            label: "CSV 文件".into(),
                            icon: Some(IconName::Columns),
                        },
                        SegmentOption {
                            value: ImportSourceTab::RdpFiles,
                            label: "微软 .rdp 文件".into(),
                            icon: Some(IconName::Monitor),
                        },
                    ],
                    move |t, w, cx| on_switch_tab(t, w, cx),
                ))
                .child(segmented_control(
                    "imp-dedup",
                    theme,
                    dedup,
                    vec![
                        SegmentOption {
                            value: DuplicatePolicy::AutoDeduplicate,
                            label: "自动去重".into(),
                            icon: None,
                        },
                        SegmentOption {
                            value: DuplicatePolicy::ImportAll,
                            label: "导入全部".into(),
                            icon: None,
                        },
                    ],
                    move |p, w, cx| on_toggle_dedup(p, w, cx),
                )),
        );

    match tab {
        ImportSourceTab::ClipboardRegex => {
            content = content
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(div().flex_1().child(inputs.find.clone()))
                        .child(div().flex_1().child(inputs.replace.clone()))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(5.0))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child("正则"),
                                )
                                .child(
                                    toggle_switch("imp-regex", theme, use_regex, false)
                                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                            on_toggle_regex(!use_regex, w, cx);
                                        }),
                                ),
                        )
                        .child(
                            button(
                                "imp-run-replace",
                                theme,
                                "全部替换",
                                None,
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                on_run_replace(w, cx)
                            }),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(field_label(theme, "行分隔符（默认换行）", None))
                                .child(inputs.row_sep.clone()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(field_label(theme, "列分隔符（默认 Tab / \\x09）", None))
                                .child(inputs.col_sep.clone()),
                        )
                        .child(
                            div().pt(px(16.0)).child(
                                button(
                                    "imp-paste-preview",
                                    theme,
                                    "读剪贴板并预览",
                                    Some(IconName::Clipboard),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Sm,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        on_paste_and_preview(w, cx);
                                    },
                                ),
                            ),
                        ),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(
                            theme,
                            "待解析文本（支持 \\x09 制表符、\\x0D、\\x0A 转义）",
                            None,
                        ))
                        .child(inputs.raw_text.clone()),
                );

            if let Some(preview) = &modal.preview {
                let mut col_map_bar = div()
                    .flex_shrink_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0));
                for (col_idx, target) in modal.column_mapping.iter().enumerate() {
                    let cb_col = on_cycle_col_map.clone();
                    col_map_bar = col_map_bar.child(
                        button(
                            ("imp-col-map", col_idx),
                            theme,
                            format!("列 {}: {}", col_idx + 1, format_import_target(target)),
                            None,
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_col(col_idx, w, cx);
                            },
                        ),
                    );
                }

                let mut prev_rows = div().flex_shrink_0().flex().flex_col().gap(px(3.0));
                for row in preview.rows.iter().take(6) {
                    let line = row
                        .iter()
                        .map(|c| c.text.as_str())
                        .collect::<Vec<_>>()
                        .join("  |  ");
                    prev_rows = prev_rows.child(
                        div()
                            .flex_shrink_0()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.inset_bg)
                            .font_family(theme.fonts.mono_family.clone())
                            .font_fallbacks(theme.fonts.mono_font_fallbacks())
                            .tabular_nums()
                            .text_size(px(11.0))
                            .text_color(theme.text_secondary)
                            .child(SharedString::from(line)),
                    );
                }

                content = content
                    .child(field_label(
                        theme,
                        format!(
                            "分列预览（共 {} 行有效，已过滤 {} 行；点击列按钮切换映射）",
                            preview.rows.len(),
                            preview.filtered_rows
                        ),
                        None,
                    ))
                    .child(col_map_bar)
                    .child(prev_rows);
            }
        }
        ImportSourceTab::CsvFile => {
            content = content.child(empty_state(
                theme,
                IconName::Columns,
                "选择 RFC-4180 CSV 文件导入",
                "自动识别标准表头（名称 / 主机 / 端口 / 用户名 / 密码 / 分组 / 备注 / 自定义列）并按去重策略入库。",
                Some(
                    button(
                        "imp-pick-csv",
                        theme,
                        "选择 CSV 文件",
                        Some(IconName::Upload),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_pick_csv(w, cx))
                    .into_any_element(),
                ),
            ));
        }
        ImportSourceTab::RdpFiles => {
            content = content.child(empty_state(
                theme,
                IconName::Monitor,
                "批量选择微软标准 .rdp 文件导入",
                "自动解析 full address、username、domain、desktopwidth/height、screen mode id 等参数（支持 UTF-8 与 UTF-16LE）。",
                Some(
                    button(
                        "imp-pick-rdp",
                        theme,
                        "选择 .rdp 文件（支持多选）",
                        Some(IconName::Upload),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_pick_rdp(w, cx))
                    .into_any_element(),
                ),
            ));
        }
    }

    if let Some(st) = &modal.last_status {
        content = content.child(
            div()
                .flex_shrink_0()
                .p(px(9.0))
                .rounded(px(8.0))
                .bg(theme.emerald.bg)
                .border_1()
                .border_color(theme.emerald.border)
                .text_size(px(12.0))
                .text_color(theme.emerald.fg)
                .child(SharedString::from(st.clone())),
        );
    }

    let close_btn = on_close.clone();
    let mut footer = vec![
        button(
            "imp-close",
            theme,
            "关闭",
            None,
            ButtonVariant::Secondary,
            ButtonSize::Sm,
            false,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
        .into_any_element(),
    ];
    if tab == ImportSourceTab::ClipboardRegex {
        let can_commit = modal.preview.as_ref().is_some_and(|p| !p.rows.is_empty());
        footer.push(
            button(
                "imp-commit",
                theme,
                "确认导入至服务器列表",
                Some(IconName::Check),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                !can_commit,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if can_commit {
                    on_commit_clipboard(w, cx);
                }
            })
            .into_any_element(),
        );
    }

    modal_shell(
        "modal-batch-import",
        theme,
        px(680.0),
        "批量导入服务器资产",
        Some("支持剪贴板正则双栏预处理、RFC-4180 CSV 与微软标准 .rdp 批量导入".into()),
        content.into_any_element(),
        footer,
        on_close,
    )
}

fn render_override_chip_row<T: Copy + PartialEq + 'static>(
    theme: &ResolvedTheme,
    id_prefix: &'static str,
    title: &'static str,
    current: T,
    presets: &[(T, &'static str)],
    tabular: bool,
    on_select: Rc<UiCallback<T>>,
) -> Div {
    let mut row = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(5.0))
        .child(
            div()
                .w(px(64.0))
                .flex_shrink_0()
                .text_size(px(11.5))
                .text_color(theme.text_muted)
                .child(title),
        );
    for (idx, &(val, label)) in presets.iter().enumerate() {
        let active = current == val;
        let cb = Rc::clone(&on_select);
        let btn = button(
            (SharedString::from(id_prefix), idx),
            theme,
            label,
            None,
            if active {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Secondary
            },
            ButtonSize::Xs,
            false,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb(val, w, cx));
        row = row.child(if tabular { btn.tabular_nums() } else { btn });
    }
    row
}

fn format_import_target(t: &ImportFieldTarget) -> &'static str {
    match t {
        ImportFieldTarget::Ignore => "忽略",
        ImportFieldTarget::Name => "名称",
        ImportFieldTarget::Host => "主机",
        ImportFieldTarget::Port => "端口",
        ImportFieldTarget::Username => "用户名",
        ImportFieldTarget::Password => "密码",
        ImportFieldTarget::Domain => "域",
        ImportFieldTarget::Group => "分组",
        ImportFieldTarget::Notes => "备注",
        ImportFieldTarget::Tags => "标签",
        ImportFieldTarget::Resolution => "分辨率",
        ImportFieldTarget::CustomField(_) => "自定义",
    }
}
