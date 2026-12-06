//! 仪表盘视图：4 格等宽数字 KPI、收藏/最近主机一键直连、快速扫码配对与代理健康概览。

use gpui::{Div, FontWeight, MouseButton, SharedString, Stateful, div, prelude::*, px};
use owncore_protocol::{SecurityTier, VaultRuntimeMode, mask_host, mask_if_private, mask_username};
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::state::{DesktopState, NavTab, format_countdown};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SurfacePadding, SurfaceTone, TabularNumsExt, badge, button,
    empty_state, host_mark_color, kpi_tile, page_header, section_header, surface_card,
};
use crate::ui::{UiAction, UiCallback};

/// 仪表盘交互回调。
pub struct DashboardCallbacks {
    pub on_navigate: UiCallback<NavTab>,
    pub on_connect_host: UiCallback<Uuid>,
    pub on_open_new_host: UiAction,
    pub on_start_pairing: UiAction,
    pub on_probe_all_proxies: UiAction,
    pub on_enter_guest_mode: UiAction,
}

/// 渲染仪表盘总览视图。
pub fn render_dashboard(
    theme: &ResolvedTheme,
    state: &DesktopState,
    cb: DashboardCallbacks,
) -> Stateful<Div> {
    let on_nav = std::rc::Rc::new(cb.on_navigate);
    let on_connect = std::rc::Rc::new(cb.on_connect_host);
    let on_new_host = cb.on_open_new_host;
    let on_start_pair = cb.on_start_pairing;
    let on_probe_all = cb.on_probe_all_proxies;
    let on_guest = cb.on_enter_guest_mode;

    let unlocked = state.vault.is_unlocked();
    let hosts = state.vault.hosts_sorted().unwrap_or_default();
    let group_count = state.vault.groups().map_or(0, |g| g.len());
    let proxy_list: Vec<_> = state
        .vault
        .proxies()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();

    let active_sessions = state
        .sessions
        .iter()
        .filter(|s| s.state.is_active())
        .count();
    let reachable_proxies = state.proxy_probes.values().filter(|r| r.reachable).count();
    let ctrl_proxy_on = state
        .vault
        .settings()
        .map(|s| s.control_plane_proxy.enabled)
        .unwrap_or(false);

    let (auth_val, auth_sub, auth_tone) = if !unlocked {
        (
            "已锁定".to_string(),
            "点击右侧按钮解锁保险库".to_string(),
            SemanticTone::Rose,
        )
    } else if let Some(rem) = state.session_remaining_secs() {
        (
            format_countdown(rem),
            "2FA 授权会话剩余时长".to_string(),
            SemanticTone::Emerald,
        )
    } else {
        let mode_str = match state.vault.mode() {
            VaultRuntimeMode::CloudSession => "云端内存会话就绪",
            VaultRuntimeMode::LocalOffline => "本地离线 .ocdb 已解锁",
            VaultRuntimeMode::GuestZeroDisk => "访客零落地模式（禁止写盘）",
        };
        (
            "已解锁".to_string(),
            mode_str.to_string(),
            if matches!(state.vault.mode(), VaultRuntimeMode::GuestZeroDisk) {
                SemanticTone::Amber
            } else {
                SemanticTone::Emerald
            },
        )
    };

    let nav_sec = std::rc::Rc::clone(&on_nav);
    let nav_sess = std::rc::Rc::clone(&on_nav);
    let nav_hosts = std::rc::Rc::clone(&on_nav);
    let nav_proxies = std::rc::Rc::clone(&on_nav);

    let header = page_header(
        theme,
        "工作台总览",
        Some("统一管理零知识加密资产、多协议代理池与原生纯 Rust IronRDP 多机工作台".into()),
        Some("01".into()),
        vec![
            badge(
                theme,
                format!("皮肤: {}", state.appearance.active_skin_id),
                SemanticTone::Accent,
                false,
            )
            .into_any_element(),
        ],
        vec![
            button(
                "dash-btn-pair",
                theme,
                "扫码配对",
                Some(IconName::QrCode),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                nav_sec(NavTab::Security, window, cx);
                on_start_pair(window, cx);
            })
            .into_any_element(),
            button(
                "dash-btn-new-host",
                theme,
                "新增主机",
                Some(IconName::Plus),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                !unlocked,
            )
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                if unlocked {
                    on_new_host(window, cx);
                }
            })
            .into_any_element(),
        ],
    );

    // 4 格 KPI 指标条
    let kpi_row = div()
        .w_full()
        .flex()
        .flex_wrap()
        .gap(px(12.0))
        .child(kpi_tile(
            theme,
            "主机资产总数",
            hosts.len().to_string(),
            Some(format!("{group_count} 个分组 · 按 Ctrl+K 秒速直连").into()),
            IconName::Server,
            SemanticTone::Accent,
        ))
        .child(kpi_tile(
            theme,
            "在线 RDP 会话",
            active_sessions.to_string(),
            Some(
                if state.broadcast_state.active {
                    format!(
                        "群控广播激活 ({} 受控)",
                        state.broadcast_state.target_session_ids.len()
                    )
                } else {
                    "支持标签 / 实时监控墙 / 多窗拆出".to_string()
                }
                .into(),
            ),
            IconName::Monitor,
            if state.broadcast_state.active {
                SemanticTone::Rose
            } else {
                SemanticTone::Violet
            },
        ))
        .child(kpi_tile(
            theme,
            "统一代理池",
            proxy_list.len().to_string(),
            Some(
                format!(
                    "已探活可达 {reachable_proxies} · 控制面代理{}",
                    if ctrl_proxy_on { "已开启" } else { "直连" }
                )
                .into(),
            ),
            IconName::Network,
            SemanticTone::Emerald,
        ))
        .child(kpi_tile(
            theme,
            "2FA 安全会话",
            auth_val,
            Some(auth_sub.into()),
            IconName::ShieldCheck,
            auth_tone,
        ));

    // 快捷直连主机卡片（收藏 / 有标记 / 最近连接）
    let mut quick_hosts: Vec<_> = hosts.into_iter().cloned().collect();
    quick_hosts.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| b.last_connected_at.cmp(&a.last_connected_at))
            .then_with(|| b.mark.is_some().cmp(&a.mark.is_some()))
            .then_with(|| a.sort_order.cmp(&b.sort_order))
    });
    quick_hosts.truncate(8);

    let mut quick_grid = div().w_full().flex().flex_wrap().gap(px(10.0));
    if !unlocked {
        quick_grid = quick_grid.child(empty_state(
            theme,
            IconName::Lock,
            "保险库当前处于锁定状态",
            "可通过安全与配对页扫码解锁云端零知识库、输入主口令打开本地 .ocdb，或一键进入公共机零落地访客模式。",
            Some(
                button(
                    "dash-enter-guest",
                    theme,
                    "进入零落地访客模式快速体验",
                    Some(IconName::Unlock),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    on_guest(window, cx);
                })
                .into_any_element(),
            ),
        ));
    } else if quick_hosts.is_empty() {
        quick_grid = quick_grid.child(empty_state(
            theme,
            IconName::Server,
            "尚未添加任何服务器资产",
            "前往服务器资产页手工新建主机，或使用剪贴板正则 / CSV / .rdp 一键批量导入。",
            Some(
                button(
                    "dash-goto-hosts",
                    theme,
                    "前往服务器资产",
                    Some(IconName::Server),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    nav_hosts(NavTab::Hosts, window, cx);
                })
                .into_any_element(),
            ),
        ));
    } else {
        for (idx, host) in quick_hosts.iter().enumerate() {
            let hid = host.id;
            let connect_cb = std::rc::Rc::clone(&on_connect);
            let raw_addr = format!("{}:{}", host.host, host.port);
            let addr = mask_if_private(&raw_addr, state.privacy_mode, mask_host);
            let user = mask_if_private(&host.username, state.privacy_mode, mask_username);
            let hover_bg = theme.card_bg_hover;

            quick_grid = quick_grid.child(
                div()
                    .id(("dash-quick-host", idx))
                    .w(px(244.0))
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .cursor_pointer()
                    .hover(move |s| s.bg(hover_bg))
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        connect_cb(hid, window, cx);
                    })
                    .child(
                        div()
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
                                    .when_some(host.mark, |el, mk| {
                                        el.child(
                                            div()
                                                .w(px(7.0))
                                                .h(px(7.0))
                                                .rounded(px(99.0))
                                                .bg(host_mark_color(theme, mk))
                                                .flex_shrink_0(),
                                        )
                                    })
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child(SharedString::from(host.name.clone())),
                                    ),
                            )
                            .child(badge(
                                theme,
                                match host.security_tier {
                                    SecurityTier::FastSession => "快连",
                                    SecurityTier::RequirePhoneApproval => "强审批",
                                },
                                match host.security_tier {
                                    SecurityTier::FastSession => SemanticTone::Emerald,
                                    SecurityTier::RequirePhoneApproval => SemanticTone::Amber,
                                },
                                false,
                            )),
                    )
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .tabular_nums()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child(SharedString::from(addr)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child(SharedString::from(user)),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(4.0))
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.accent.fg)
                                    .child(icon(IconName::Play, px(11.0), theme.accent.fg))
                                    .child("直连"),
                            ),
                    ),
            );
        }
    }

    let quick_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(12.0))
        .child(section_header(
            theme,
            Some(IconName::Star),
            "快捷直连与标记主机",
            Some("点击任意主机卡片立即经三级代理继承链发起纯 Rust IronRDP 会话".into()),
            Some(
                button(
                    "dash-open-sessions",
                    theme,
                    "进入远程工作台",
                    Some(IconName::Monitor),
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                    nav_sess(NavTab::Sessions, window, cx);
                })
                .into_any_element(),
            ),
        ))
        .child(quick_grid);

    // 底部双卡：代理健康概览 + 安全与运行态速览
    let mut proxy_rows = div().flex().flex_col().gap(px(6.0));
    if proxy_list.is_empty() {
        proxy_rows = proxy_rows.child(
            div()
                .py(px(12.0))
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("当前未配置自定义代理，全部主机默认使用 Direct TCP 直连。"),
        );
    } else {
        for p in proxy_list.iter().take(4) {
            let probe = state.proxy_probes.get(&p.id);
            let (status_text, status_tone) = match probe {
                Some(r) if r.reachable => (
                    r.latency_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "可达".to_string()),
                    SemanticTone::Emerald,
                ),
                Some(_) => ("不可达".to_string(), SemanticTone::Rose),
                None => ("未探测".to_string(), SemanticTone::Neutral),
            };
            let ep = if p.host.is_empty() {
                "系统/直连".to_string()
            } else {
                let raw = format!("{}:{}", p.host, p.port);
                mask_if_private(&raw, state.privacy_mode, mask_host)
            };
            proxy_rows = proxy_rows.child(
                div()
                    .w_full()
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(8.0))
                    .bg(theme.inset_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child(SharedString::from(p.name.clone())),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child(SharedString::from(ep)),
                            ),
                    )
                    .child(badge(theme, status_text, status_tone, true)),
            );
        }
    }

    let proxy_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .flex_1()
        .min_w(px(320.0))
        .gap(px(10.0))
        .child(section_header(
            theme,
            Some(IconName::Activity),
            "代理池健康概览",
            Some("SOCKS5 / HTTP(S) CONNECT / 系统代理 / SSH 跳板机统一探测".into()),
            Some(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        button(
                            "dash-probe-all",
                            theme,
                            "一键测速",
                            Some(IconName::RefreshCw),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            proxy_list.is_empty(),
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                on_probe_all(window, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "dash-manage-proxies",
                            theme,
                            "管理",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, window, cx| {
                                nav_proxies(NavTab::Proxies, window, cx);
                            },
                        ),
                    )
                    .into_any_element(),
            ),
        ))
        .child(proxy_rows);

    let security_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .flex_1()
        .min_w(px(320.0))
        .gap(px(10.0))
        .child(section_header(
            theme,
            Some(IconName::Shield),
            "安全边界与快捷键速览",
            Some("零知识 E2EE 加密与内存清零保护始终生效".into()),
            None,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(6.0))
                .child(shortcut_row(
                    theme,
                    "Ctrl + K",
                    "打开全局命令面板（搜主机/代理/一键换肤）",
                ))
                .child(shortcut_row(
                    theme,
                    "Ctrl + F",
                    "聚焦服务器资产实时高亮检索",
                ))
                .child(shortcut_row(
                    theme,
                    "Ctrl + Shift + L",
                    "立即锁定保险库并清零内存凭据",
                ))
                .child(shortcut_row(
                    theme,
                    "Ctrl + Alt + Pause",
                    "协议层群控广播全局紧急熔断",
                )),
        );

    div()
        .id("view-dashboard")
        .size_full()
        .overflow_y_scroll()
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(header)
        .child(kpi_row)
        .child(quick_card)
        .child(
            div()
                .w_full()
                .flex()
                .flex_wrap()
                .gap(px(12.0))
                .child(proxy_card)
                .child(security_card),
        )
}

fn shortcut_row(theme: &ResolvedTheme, keys: &'static str, desc: &'static str) -> Div {
    div()
        .w_full()
        .px(px(10.0))
        .py(px(6.0))
        .rounded(px(8.0))
        .bg(theme.inset_bg)
        .flex()
        .items_center()
        .justify_between()
        .gap(px(10.0))
        .child(
            div()
                .text_size(px(12.0))
                .text_color(theme.text_secondary)
                .child(desc),
        )
        .child(
            div()
                .px(px(7.0))
                .py(px(2.0))
                .rounded(px(6.0))
                .bg(theme.card_subtle_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .font_family(theme.fonts.mono_family.clone())
                .tabular_nums()
                .text_size(px(11.0))
                .text_color(theme.text_primary)
                .child(keys),
        )
}
