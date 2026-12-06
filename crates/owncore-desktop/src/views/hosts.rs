//! 服务器资产管理视图（复刻并升级 RemoteDesktopManager）：
//! - 左侧分组管理栏（全部 / 未分组 / 自定义分组增删改排）；
//! - 右侧 `uniform_list` 虚拟滚动高密度主机表（自定义列、3 态表头排序、同组上移/下移、5 色圆点标记、
//!   可点击 `标签|https://...` URL 单元格、中键复制单元格、隐私脱敏、`Ctrl+F` 高亮检索、Shift 范围多选）；
//! - 多选滑入式批量操作条：批量连接、**多选局部批量编辑（`（多个值）`，直接驱动 `BatchHostEditor`）**、
//!   批量移分组 / 设标记 / 设代理 / 设安全等级 / 批量删除；
//! - 主机新增/单机编辑/批量编辑弹窗 + 剪贴板正则双栏/CSV/`.rdp` 批量导入弹窗。

use std::rc::Rc;

use gpui::{
    App, ClipboardItem, Div, Entity, FontWeight, MouseButton, MouseDownEvent, SharedString,
    Stateful, UniformListScrollHandle, Window, div, prelude::*, px, uniform_list,
};
use owncore_protocol::{
    BuiltInColumnKind, ColumnDef, CredentialSource, GroupEntry, HostEntry, HostMark, ProxyBinding,
    SecurityTier, mask_host, mask_if_private, mask_username, parse_url_cell,
};
use owncore_skin::{ResolvedTheme, SemanticTone};
use owncore_vault::{DuplicatePolicy, ImportFieldTarget, MULTI_VALUE_PLACEHOLDER};
use uuid::Uuid;

use crate::platform::validate_safe_external_url;
use crate::state::{
    DesktopState, GroupFilter, HostModalMode, ImportSourceTab, SortDirection, format_unix_ts,
};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, CheckState, SegmentOption, SurfacePadding, SurfaceTone,
    TabularNumsExt, badge, button, checkbox, empty_state, field_label, host_mark_color,
    modal_shell, page_header, segmented_control, surface_card, toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback, UiCallback2};

/// 服务器资产视图交互回调集合。
pub struct HostsViewCallbacks {
    pub on_select_group: UiCallback<GroupFilter>,
    pub on_toggle_group_sidebar: UiAction,
    pub on_open_group_modal: UiCallback<Option<Uuid>>,
    pub on_delete_group: UiCallback<Uuid>,
    pub on_move_group: UiCallback2<Uuid, i32>,
    pub on_cycle_sort: UiCallback<String>,
    pub on_toggle_select_all: UiAction,
    pub on_toggle_select_host: UiCallback2<Uuid, bool>,
    pub on_clear_selection: UiAction,
    pub on_connect_host: UiCallback<Uuid>,
    pub on_batch_connect: UiAction,
    pub on_open_new_host: UiAction,
    pub on_open_edit_host: UiCallback<Uuid>,
    pub on_open_batch_edit: UiAction,
    pub on_move_host_order: UiCallback2<Uuid, i32>,
    pub on_probe_host_port: UiCallback<Uuid>,
    pub on_batch_set_mark: UiCallback<Option<HostMark>>,
    pub on_batch_set_tier: UiCallback<SecurityTier>,
    pub on_batch_move_group: UiCallback<Option<Uuid>>,
    pub on_batch_set_proxy: UiCallback<ProxyBinding>,
    pub on_batch_delete: UiAction,
    pub on_open_import_modal: UiAction,
    pub on_copy_cell_toast: UiCallback<String>,
    pub on_open_safe_url: UiCallback<String>,
    pub on_open_security: UiAction,
}

/// 渲染服务器资产管理主视图。
pub fn render_hosts_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    search_input: &Entity<TextInput>,
    list_scroll: &UniformListScrollHandle,
    cb: HostsViewCallbacks,
) -> Stateful<Div> {
    let unlocked = state.vault.is_unlocked();
    let on_open_sec = cb.on_open_security;

    if !unlocked {
        return div()
            .id("view-hosts-locked")
            .size_full()
            .p(px(20.0))
            .flex()
            .flex_col()
            .gap(px(16.0))
            .child(page_header(
                theme,
                "服务器资产",
                Some("请先解锁保险库以加载主机、分组、自定义列与 E2EE 凭据".into()),
                Some("02".into()),
                vec![],
                vec![],
            ))
            .child(
                surface_card(theme, SurfacePadding::Lg, SurfaceTone::Default).child(empty_state(
                    theme,
                    IconName::Lock,
                    "资产库已锁定",
                    "请前往「安全与配对」完成 2FA 解锁、打开本地离线库，或进入访客零落地模式。",
                    Some(
                        button(
                            "hosts-locked-goto-sec",
                            theme,
                            "前往解锁",
                            Some(IconName::Unlock),
                            ButtonVariant::Accent,
                            ButtonSize::Sm,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                            on_open_sec(window, cx);
                        })
                        .into_any_element(),
                    ),
                )),
            );
    }

    let on_select_group = Rc::new(cb.on_select_group);
    let on_toggle_sidebar = cb.on_toggle_group_sidebar;
    let on_open_group_modal = Rc::new(cb.on_open_group_modal);
    let on_del_group = Rc::new(cb.on_delete_group);
    let on_move_group = Rc::new(cb.on_move_group);
    let on_cycle_sort = Rc::new(cb.on_cycle_sort);
    let on_toggle_all = cb.on_toggle_select_all;
    let on_toggle_host = Rc::new(cb.on_toggle_select_host);
    let on_clear_sel = cb.on_clear_selection;
    let on_connect = Rc::new(cb.on_connect_host);
    let on_batch_connect = cb.on_batch_connect;
    let on_new_host = cb.on_open_new_host;
    let on_edit_host = Rc::new(cb.on_open_edit_host);
    let on_batch_edit = cb.on_open_batch_edit;
    let on_move_host = Rc::new(cb.on_move_host_order);
    let on_probe_host = Rc::new(cb.on_probe_host_port);
    let on_batch_mark = Rc::new(cb.on_batch_set_mark);
    let on_batch_tier = Rc::new(cb.on_batch_set_tier);
    let on_batch_move_grp = Rc::new(cb.on_batch_move_group);
    let on_batch_proxy = Rc::new(cb.on_batch_set_proxy);
    let on_batch_del = cb.on_batch_delete;
    let on_open_import = cb.on_open_import_modal;
    let on_copy_toast = Rc::new(cb.on_copy_cell_toast);
    let on_open_url = Rc::new(cb.on_open_safe_url);

    let all_hosts = state.vault.hosts_sorted().unwrap_or_default();
    let total_hosts = all_hosts.len();
    let ungrouped_count = all_hosts.iter().filter(|h| h.group_id.is_none()).count();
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

    // 顶部 Header
    let header = page_header(
        theme,
        "服务器资产",
        Some("支持分组继承、自定义列、中键复制单元格、可点击 URL、多选局部批量编辑（多个值）与正则/CSV/.rdp 导入".into()),
        Some("02".into()),
        vec![badge(
            theme,
            format!("{visible_count} / {total_hosts} 台主机"),
            SemanticTone::Neutral,
            false,
        )
        .into_any_element()],
        vec![
            button(
                "hosts-btn-import",
                theme,
                "批量导入",
                Some(IconName::Upload),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                on_open_import(window, cx);
            })
            .into_any_element(),
            button(
                "hosts-btn-add",
                theme,
                "新增主机",
                Some(IconName::Plus),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                on_new_host(window, cx);
            })
            .into_any_element(),
        ],
    );

    // 左侧分组管理栏
    let mut group_sidebar = div();
    if !state.groups_sidebar_collapsed {
        let hover_bg = theme.inset_bg_hover;
        let sel_all = Rc::clone(&on_select_group);
        let sel_ungroup = Rc::clone(&on_select_group);
        let add_grp_cb = Rc::clone(&on_open_group_modal);

        let mut grp_list = div()
            .id("hosts-groups-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(px(3.0))
            .child(group_item_row(
                "grp-all",
                theme,
                "全部主机",
                total_hosts,
                state.group_filter == GroupFilter::All,
                move |w, cx| sel_all(GroupFilter::All, w, cx),
            ))
            .child(group_item_row(
                "grp-ungrouped",
                theme,
                "未分组",
                ungrouped_count,
                state.group_filter == GroupFilter::Ungrouped,
                move |w, cx| sel_ungroup(GroupFilter::Ungrouped, w, cx),
            ));

        for (idx, grp) in groups.iter().enumerate() {
            let gid = grp.id;
            let cnt = all_hosts.iter().filter(|h| h.group_id == Some(gid)).count();
            let active = state.group_filter == GroupFilter::Group(gid);
            let sel_cb = Rc::clone(&on_select_group);
            let edit_cb = Rc::clone(&on_open_group_modal);
            let del_cb = Rc::clone(&on_del_group);
            let up_cb = Rc::clone(&on_move_group);
            let down_cb = Rc::clone(&on_move_group);

            grp_list = grp_list.child(
                div()
                    .id(("grp-row", idx))
                    .w_full()
                    .px(px(8.0))
                    .py(px(6.0))
                    .rounded(px(8.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(4.0))
                    .cursor_pointer()
                    .when(active, |el| {
                        el.bg(theme.row_selected)
                            .border_1()
                            .border_color(theme.accent.border)
                    })
                    .when(!active, |el| el.hover(move |s| s.bg(hover_bg)))
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        sel_cb(GroupFilter::Group(gid), window, cx);
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(icon(
                                IconName::Folder,
                                px(13.0),
                                if active {
                                    theme.accent.fg
                                } else {
                                    theme.text_muted
                                },
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .overflow_hidden()
                                    .text_size(px(12.0))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(theme.text_primary)
                                    .child(SharedString::from(grp.name.clone())),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(cnt.to_string()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(2.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                            .child(
                                div()
                                    .id(("grp-up", idx))
                                    .p(px(2.0))
                                    .rounded(px(4.0))
                                    .hover(move |s| s.bg(hover_bg))
                                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                        up_cb(gid, -1, w, cx);
                                    })
                                    .child(icon(IconName::ArrowUp, px(10.5), theme.text_muted)),
                            )
                            .child(
                                div()
                                    .id(("grp-dn", idx))
                                    .p(px(2.0))
                                    .rounded(px(4.0))
                                    .hover(move |s| s.bg(hover_bg))
                                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                        down_cb(gid, 1, w, cx);
                                    })
                                    .child(icon(IconName::ArrowDown, px(10.5), theme.text_muted)),
                            )
                            .child(
                                div()
                                    .id(("grp-edit", idx))
                                    .p(px(2.0))
                                    .rounded(px(4.0))
                                    .hover(move |s| s.bg(hover_bg))
                                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                        edit_cb(Some(gid), w, cx);
                                    })
                                    .child(icon(IconName::Edit, px(10.5), theme.text_muted)),
                            )
                            .child(
                                div()
                                    .id(("grp-del", idx))
                                    .p(px(2.0))
                                    .rounded(px(4.0))
                                    .hover(move |s| s.bg(hover_bg))
                                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                        del_cb(gid, w, cx);
                                    })
                                    .child(icon(IconName::Trash2, px(10.5), theme.rose.fg)),
                            ),
                    ),
            );
        }

        group_sidebar = surface_card(theme, SurfacePadding::Sm, SurfaceTone::Default)
            .w(px(216.0))
            .h_full()
            .flex_shrink_0()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(theme.text_secondary)
                            .child("资产分组"),
                    )
                    .child(
                        button(
                            "hosts-add-group",
                            theme,
                            "新建",
                            Some(IconName::FolderPlus),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                add_grp_cb(None, w, cx);
                            },
                        ),
                    ),
            )
            .child(grp_list);
    }

    // 滑入式多选批量操作条
    let selected_count = state.selected_host_ids.len();
    let mut batch_bar = div();
    if selected_count > 0 {
        let mut mark_dots = div().flex().items_center().gap(px(4.0));
        for &mk in &HostMark::ALL {
            let cb_mk = Rc::clone(&on_batch_mark);
            mark_dots = mark_dots.child(
                div()
                    .id(("batch-mark", usize::from(mk.index())))
                    .w(px(14.0))
                    .h(px(14.0))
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

        let cb_tier_fast = Rc::clone(&on_batch_tier);
        let cb_tier_strict = Rc::clone(&on_batch_tier);
        let cb_proxy_dir = Rc::clone(&on_batch_proxy);
        let cb_proxy_inh = Rc::clone(&on_batch_proxy);
        let cb_move_ung = Rc::clone(&on_batch_move_grp);
        let first_group = groups.first().map(|g| (g.id, g.name.clone()));
        let cb_move_first = Rc::clone(&on_batch_move_grp);

        batch_bar = div()
            .w_full()
            .px(px(12.0))
            .py(px(8.0))
            .rounded(px(11.0))
            .bg(theme.accent.bg)
            .border_1()
            .border_color(theme.accent.border)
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
                                on_batch_connect(w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "batch-edit",
                            theme,
                            "局部批量编辑",
                            Some(IconName::Edit),
                            ButtonVariant::Primary,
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
                    .child(mark_dots)
                    .child(
                        button(
                            "batch-tier-strict",
                            theme,
                            "设高敏强审批",
                            Some(IconName::ShieldAlert),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_tier_strict(SecurityTier::RequirePhoneApproval, w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "batch-tier-fast",
                            theme,
                            "设快连",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_tier_fast(SecurityTier::FastSession, w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "batch-proxy-inherit",
                            theme,
                            "代理继承",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_proxy_inh(ProxyBinding::Inherit, w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "batch-proxy-direct",
                            theme,
                            "代理直连",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_proxy_dir(ProxyBinding::Direct, w, cx);
                            },
                        ),
                    )
                    .when_some(first_group, |el, (gid, gname)| {
                        el.child(
                            button(
                                "batch-move-grp1",
                                theme,
                                format!("移至:{gname}"),
                                Some(IconName::Folder),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_move_first(Some(gid), w, cx);
                                },
                            ),
                        )
                    })
                    .child(
                        button(
                            "batch-move-ungrouped",
                            theme,
                            "移出分组",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                cb_move_ung(None, w, cx);
                            },
                        ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        button(
                            "batch-delete",
                            theme,
                            "批量删除",
                            Some(IconName::Trash2),
                            ButtonVariant::Danger,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                on_batch_del(w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "batch-clear-sel",
                            theme,
                            "取消选择",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                on_clear_sel(w, cx);
                            },
                        ),
                    ),
            );
    }

    // 表格表头（三态全选框 + 3 态列排序）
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

    let mut table_header = div()
        .w_full()
        .h(px(34.0))
        .px(px(10.0))
        .bg(theme.inset_bg)
        .border_b_1()
        .border_color(theme.border_hairline)
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(div().w(px(28.0)).flex_shrink_0().child(checkbox(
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

        table_header = table_header.child(
            div()
                .id(("host-col-hdr", cidx))
                .w(px(f32::from(col.width_px.max(84))))
                .flex_shrink_0()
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
                        .font_weight(FontWeight::SEMIBOLD)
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
                }),
        );
    }

    table_header = table_header.child(
        div()
            .flex_1()
            .min_w(px(138.0))
            .text_right()
            .text_size(px(11.5))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(theme.text_muted)
            .child("操作"),
    );

    // 虚拟滚动主机行（uniform_list）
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

    let table_body =
        if visible_count == 0 {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .child(empty_state(
                    theme,
                    IconName::Server,
                    "当前分组或筛选条件下暂无主机",
                    "可点击右上角「新增主机」或「批量导入」快速创建服务器资产。",
                    None,
                ))
                .into_any_element()
        } else {
            let rows_ref = Rc::clone(&rows_data);
            let cols_ref = Rc::clone(&cols_data);
            let sel_ref = Rc::clone(&selected_set);
            let grp_map = Rc::clone(&groups_lookup);
            let prx_map = Rc::clone(&proxies_lookup);
            let probe_map = Rc::clone(&target_probes);

            uniform_list(
                "hosts-virtual-table",
                visible_count,
                move |range, _window, _cx| {
                    range
                        .map(|row_idx| {
                            let host = &rows_ref[row_idx];
                            let hid = host.id;
                            let is_selected = sel_ref.contains(&hid);
                            let highlighted = !query_lower.is_empty()
                                && (host.name.to_ascii_lowercase().contains(&query_lower)
                                    || host.host.to_ascii_lowercase().contains(&query_lower));

                            let toggle_cb = Rc::clone(&on_toggle_host);
                            let connect_row_cb = Rc::clone(&on_connect);
                            let connect_btn_cb = Rc::clone(&on_connect);
                            let edit_btn_cb = Rc::clone(&on_edit_host);
                            let up_cb = Rc::clone(&on_move_host);
                            let down_cb = Rc::clone(&on_move_host);
                            let probe_cb = Rc::clone(&on_probe_host);
                            let hover_bg = theme_rows.card_bg_hover;

                            let mut row = div()
                                .id(("host-row", row_idx))
                                .w_full()
                                .h(px(38.0))
                                .px(px(10.0))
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
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |ev: &MouseDownEvent, w, cx| {
                                        if ev.click_count >= 2 {
                                            connect_row_cb(hid, w, cx);
                                        }
                                    },
                                )
                                .child(
                                    div()
                                        .w(px(28.0))
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(4.0))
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
                                let cell_w = px(f32::from(col.width_px.max(84)));
                                let raw_val = render_host_cell_text(
                                    host,
                                    col,
                                    privacy,
                                    &grp_map,
                                    &prx_map,
                                    probe_map.get(&hid),
                                );

                                // 可点击 URL 单元格检测（仅针对备注或自定义列）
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
                                        Some(BuiltInColumnKind::SecurityTier)
                                    ) {
                                        div()
                                            .child(badge(
                                                &theme_rows,
                                                raw_val,
                                                match host.security_tier {
                                                    SecurityTier::FastSession => {
                                                        SemanticTone::Emerald
                                                    }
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
                                                    .tabular_nums()
                                            })
                                            .text_size(px(12.0))
                                            .text_color(theme_rows.text_secondary)
                                            .child(SharedString::from(raw_val))
                                            .into_any_element()
                                    };

                                row = row.child(
                                    div()
                                        .id(("host-cell", row_idx * 100 + cidx))
                                        .w(cell_w)
                                        .flex_shrink_0()
                                        .overflow_hidden()
                                        // 中键单击快速复制单元格内容（复刻 RDM 标志性高效操作）
                                        .on_mouse_down(MouseButton::Middle, move |_, w, cx| {
                                            if !copy_text.is_empty() && copy_text != "--" {
                                                cx.write_to_clipboard(ClipboardItem::new_string(
                                                    copy_text.clone(),
                                                ));
                                                copy_cb(copy_text.clone(), w, cx);
                                            }
                                        })
                                        .child(cell_inner),
                                );
                            }

                            // 右侧行操作区（直连 / 探活 / 上移 / 下移 / 编辑）
                            row =
                                row.child(
                                    div()
                                        .flex_1()
                                        .min_w(px(138.0))
                                        .flex()
                                        .items_center()
                                        .justify_end()
                                        .gap(px(3.0))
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
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                connect_btn_cb(hid, w, cx);
                                            }),
                                        )
                                        .child(
                                            button(
                                                ("host-act-probe", row_idx),
                                                &theme_rows,
                                                "",
                                                Some(IconName::Wifi),
                                                ButtonVariant::Ghost,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                probe_cb(hid, w, cx);
                                            }),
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
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                up_cb(hid, -1, w, cx);
                                            }),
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
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                down_cb(hid, 1, w, cx);
                                            }),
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
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cx.stop_propagation();
                                                edit_btn_cb(hid, w, cx);
                                            }),
                                        ),
                                );

                            row
                        })
                        .collect()
                },
            )
            .flex_1()
            .track_scroll(list_scroll.clone())
            .into_any_element()
        };

    // 右侧搜索工具条 + 主机表卡片
    let table_card = surface_card(theme, SurfacePadding::None, SurfaceTone::Default)
        .flex_1()
        .min_w_0()
        .h_full()
        .child(
            div()
                .w_full()
                .px(px(12.0))
                .py(px(10.0))
                .border_b_1()
                .border_color(theme.border_hairline)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            button(
                                "hosts-toggle-grp-pane",
                                theme,
                                if state.groups_sidebar_collapsed {
                                    "展开分组"
                                } else {
                                    "收起分组"
                                },
                                Some(IconName::Columns),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    on_toggle_sidebar(w, cx);
                                },
                            ),
                        )
                        .child(
                            div()
                                .w(px(280.0))
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(icon(IconName::Search, px(13.5), theme.text_muted))
                                .child(div().flex_1().child(search_input.clone())),
                        ),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(theme.text_muted)
                        .child("双击直连 · 中键复制单元格 · Shift 范围多选"),
                ),
        )
        .child(table_header)
        .child(table_body);

    div()
        .id("view-hosts")
        .size_full()
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(header)
        .when(selected_count > 0, |el| el.child(batch_bar))
        .child(
            div()
                .flex_1()
                .min_h_0()
                .w_full()
                .flex()
                .gap(px(12.0))
                .when(!state.groups_sidebar_collapsed, |el| {
                    el.child(group_sidebar)
                })
                .child(table_card),
        )
}

fn group_item_row(
    id: &'static str,
    theme: &ResolvedTheme,
    label: &'static str,
    count: usize,
    active: bool,
    on_click: impl Fn(&mut Window, &mut App) + 'static,
) -> gpui::Stateful<Div> {
    let hover_bg = theme.inset_bg_hover;
    div()
        .id(id)
        .w_full()
        .px(px(8.0))
        .py(px(6.5))
        .rounded(px(8.0))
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
        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_click(w, cx))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(icon(
                    IconName::Layers,
                    px(13.0),
                    if active {
                        theme.accent.fg
                    } else {
                        theme.text_muted
                    },
                ))
                .child(
                    div()
                        .text_size(px(12.0))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(theme.text_primary)
                        .child(label),
                ),
        )
        .child(
            div()
                .font_family(theme.fonts.mono_family.clone())
                .tabular_nums()
                .text_size(px(10.5))
                .text_color(theme.text_muted)
                .child(count.to_string()),
        )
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
            let base = mask_if_private(&raw, privacy, mask_host);
            if let Some(p) = probe {
                if p.reachable {
                    if let Some(ms) = p.latency_ms {
                        return format!("{base} ({ms}ms)");
                    }
                } else {
                    return format!("{base} (不可达)");
                }
            }
            base
        }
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
    on_save: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let (title, subtitle, is_batch) = match mode {
        HostModalMode::Create => (
            "新增 RDP 服务器".to_string(),
            "凭据将按当前保险库模式经 AES-256-GCM 加密保护，绝不明文落盘".to_string(),
            false,
        ),
        HostModalMode::EditSingle(_) => (
            "编辑服务器配置".to_string(),
            "密码留空将保持现有 E2EE 凭据不变，或输入新密码覆盖".to_string(),
            false,
        ),
        HostModalMode::BatchEdit { editor } => (
            format!("局部批量编辑（已选 {} 台主机）", editor.target_ids().len()),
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

    let mut mark_row = div().flex().items_center().gap(px(8.0));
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

    // 分组选择按钮条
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

    // 代理绑定选择条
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
    let body = div()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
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
                        .w(px(110.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "RDP 端口", None))
                        .child(inputs.port.clone()),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "主机地址（IPv4 / IPv6 / 单段主机名 / 域名）",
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
                        .w(px(160.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "Windows 域（可选）", None))
                        .child(inputs.domain.clone()),
                ),
        )
        .child(
            div()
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
                                .child("置顶至总览收藏"),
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
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "所属分组", None))
                .child(group_chips),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "代理策略", None))
                .child(proxy_chips),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "彩色视觉标记", None))
                .child(mark_row),
        )
        .child(
            div()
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
        px(620.0),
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
                    "应用局部修改"
                } else {
                    "保存主机"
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

    let mut content = div().flex().flex_col().gap(px(12.0)).child(
        div()
            .flex()
            .items_center()
            .justify_between()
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
                let mut col_map_bar = div().flex().flex_wrap().items_center().gap(px(6.0));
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

                let mut prev_rows = div().flex().flex_col().gap(px(3.0));
                for row in preview.rows.iter().take(6) {
                    let line = row
                        .iter()
                        .map(|c| c.text.as_str())
                        .collect::<Vec<_>>()
                        .join("  |  ");
                    prev_rows = prev_rows.child(
                        div()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(theme.inset_bg)
                            .font_family(theme.fonts.mono_family.clone())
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
                "支持同时多选多个 .rdp 文件，自动解析地址、端口、用户名、分辨率、色深与音频/剪贴板策略。",
                Some(
                    button(
                        "imp-pick-rdp",
                        theme,
                        "选择 .rdp 文件（可多选）",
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

    if let Some(status) = &modal.last_status {
        content = content.child(
            div()
                .p(px(8.0))
                .rounded(px(8.0))
                .bg(theme.emerald.bg)
                .border_1()
                .border_color(theme.emerald.border)
                .text_size(px(11.5))
                .text_color(theme.emerald.fg)
                .child(SharedString::from(status.clone())),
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
        footer.push(
            button(
                "imp-commit-clip",
                theme,
                "确认导入预览主机",
                Some(IconName::Check),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                modal.preview.is_none(),
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                on_commit_clipboard(w, cx)
            })
            .into_any_element(),
        );
    }

    modal_shell(
        "modal-batch-import",
        theme,
        px(720.0),
        "批量导入服务器资产",
        Some("支持剪贴板正则预处理、RFC-4180 CSV 与微软标准 .rdp 配置文件".into()),
        content.into_any_element(),
        footer,
        on_close,
    )
}

fn format_import_target(t: &ImportFieldTarget) -> String {
    match t {
        ImportFieldTarget::Ignore => "忽略".to_string(),
        ImportFieldTarget::Name => "名称".to_string(),
        ImportFieldTarget::Host => "主机地址".to_string(),
        ImportFieldTarget::Port => "端口".to_string(),
        ImportFieldTarget::Domain => "域".to_string(),
        ImportFieldTarget::Username => "用户名".to_string(),
        ImportFieldTarget::Password => "密码".to_string(),
        ImportFieldTarget::Group => "分组".to_string(),
        ImportFieldTarget::Notes => "备注".to_string(),
        ImportFieldTarget::Tags => "标签".to_string(),
        ImportFieldTarget::Resolution => "分辨率".to_string(),
        ImportFieldTarget::CustomField(k) => format!("自定义:{k}"),
    }
}
