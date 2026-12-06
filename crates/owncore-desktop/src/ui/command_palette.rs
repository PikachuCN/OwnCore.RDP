//! `Ctrl+K` 全局命令面板（检索主机、分组、代理、快捷动作、二级弹窗与一键换肤，严格遵循隐私脱敏与零透字高不透明度）。

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
};
use owncore_protocol::{mask_host, mask_if_private};
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::state::{DesktopState, SecondaryModal};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{FontFallbacksExt, TabularNumsExt, badge, glass_floating_shadow};
use crate::ui::text_input::TextInput;

/// 命令面板可执行命令项。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaletteCommand {
    OpenWorkspace,
    ReturnToHosts,
    OpenModal(SecondaryModal),
    ConnectHost(Uuid),
    FilterGroup(Uuid),
    ProbeProxy(Uuid),
    SwitchSkin(String),
    TogglePrivacy,
    ToggleTheme,
    LockVault,
    EmergencyStopBroadcast,
}

/// 命令面板渲染条目。
#[derive(Clone, Debug)]
pub struct PaletteEntry {
    pub group: &'static str,
    pub title: String,
    pub subtitle: String,
    pub icon: IconName,
    pub badge_text: Option<String>,
    pub badge_tone: SemanticTone,
    pub command: PaletteCommand,
}

/// 根据当前查询词与全局状态构造匹配命令列表（遵循隐私脱敏）。
#[must_use]
pub fn build_palette_entries(state: &DesktopState, raw_query: &str) -> Vec<PaletteEntry> {
    let q = raw_query.trim().to_ascii_lowercase();
    let tokens: Vec<&str> = q.split_whitespace().collect();
    let matches = |haystack: &str| -> bool {
        if tokens.is_empty() {
            return true;
        }
        let lower = haystack.to_ascii_lowercase();
        tokens.iter().all(|t| lower.contains(t))
    };

    let mut out = Vec::new();
    let unlocked = state.vault.is_unlocked();

    // 1. 快捷操作与二级弹窗
    let mut quick_actions: Vec<(&'static str, &'static str, IconName, PaletteCommand)> = vec![
        (
            "外观与液态玻璃皮肤",
            "明暗模式、Win11 材质、4 套内置光学皮肤与 ClashTest .zip 导入",
            IconName::Palette,
            PaletteCommand::OpenModal(SecondaryModal::Appearance),
        ),
        (
            "服务端与控制面代理",
            "配置 Vercel / 自托管服务端地址与控制面独立代理",
            IconName::Globe,
            PaletteCommand::OpenModal(SecondaryModal::ServerAndProxy),
        ),
        (
            "切换深色 / 浅色外观",
            "实时切换液态玻璃明暗主题",
            IconName::Moon,
            PaletteCommand::ToggleTheme,
        ),
        (
            "查看运行日志",
            "查看脱敏结构化客户端运行日志",
            IconName::ScrollText,
            PaletteCommand::OpenModal(SecondaryModal::Logs),
        ),
    ];

    if unlocked {
        quick_actions.extend([
            (
                "进入原生会话控制台",
                "多屏窗口一键排列、缩放/全屏/置顶控制与窗口层群控广播",
                IconName::Monitor,
                PaletteCommand::OpenWorkspace,
            ),
            (
                "返回服务器列表",
                "回到精简主机列表主界面",
                IconName::Server,
                PaletteCommand::ReturnToHosts,
            ),
            (
                "代理服务器与控制面代理",
                "SOCKS5 / HTTP CONNECT / SSH 跳板机与一键测速",
                IconName::Network,
                PaletteCommand::OpenModal(SecondaryModal::Proxies),
            ),
            (
                "分组管理",
                "新建、排序或编辑主机分组及安全/代理继承策略",
                IconName::Folder,
                PaletteCommand::OpenModal(SecondaryModal::Groups),
            ),
            (
                "自定义列管理",
                "自定义表格显示列与新增自定义字段",
                IconName::Columns,
                PaletteCommand::OpenModal(SecondaryModal::CustomColumns),
            ),
            (
                "加密备份与快照还原",
                "导出/还原 .ocbackup 与自动去重快照管理",
                IconName::HardDrive,
                PaletteCommand::OpenModal(SecondaryModal::Backups),
            ),
            (
                "系统设置",
                "全局默认 RDP 参数、闲置锁屏与托盘关闭策略",
                IconName::Settings,
                PaletteCommand::OpenModal(SecondaryModal::SystemSettings),
            ),
            (
                "切换隐私脱敏模式",
                "隐藏所有 IP 地址、域名、端口与用户名",
                IconName::EyeOff,
                PaletteCommand::TogglePrivacy,
            ),
            (
                "二维码配对 / 切换运行模式",
                "扫码配对审批或切换云端 2FA / 本地库 / 访客零落地",
                IconName::QrCode,
                PaletteCommand::OpenModal(SecondaryModal::PairingAndMode),
            ),
            (
                "立即锁定保险库",
                "Ctrl+Shift+L 清零内存凭据并返回二维码主页",
                IconName::Lock,
                PaletteCommand::LockVault,
            ),
            (
                "紧急中止群控广播",
                "Ctrl+Alt+Pause 停止群控并释放修饰键",
                IconName::Broadcast,
                PaletteCommand::EmergencyStopBroadcast,
            ),
        ]);
    } else {
        quick_actions.extend([
            (
                "TOTP 动态码解锁",
                "输入账号名与 6 位 TOTP 动态码快速解锁",
                IconName::Key,
                PaletteCommand::OpenModal(SecondaryModal::TotpUnlock),
            ),
            (
                "打开 / 新建本地离线库 (.ocdb)",
                "使用主口令离线使用 Argon2id + AES-256-GCM 加密库",
                IconName::HardDrive,
                PaletteCommand::OpenModal(SecondaryModal::LocalVault),
            ),
        ]);
    }

    for (title, subtitle, ic, cmd) in quick_actions {
        if matches(&format!("{title} {subtitle}")) {
            out.push(PaletteEntry {
                group: "快捷动作",
                title: title.to_string(),
                subtitle: subtitle.to_string(),
                icon: ic,
                badge_text: None,
                badge_tone: SemanticTone::Neutral,
                command: cmd,
            });
        }
    }

    // 2. 一键换肤：切换皮肤：<名称>
    for skin in &state.skins {
        let title = format!("切换皮肤：{}", skin.name);
        let subtitle = format!(
            "ID: {} · {} · {}",
            skin.id,
            if skin.builtin {
                "内置光学皮肤"
            } else {
                "外部插件"
            },
            skin.description.as_deref().unwrap_or("声明式液态玻璃皮肤")
        );
        if matches(&format!("{title} {subtitle} skin 换肤 皮肤")) {
            let is_active = state.appearance.active_skin_id == skin.id;
            out.push(PaletteEntry {
                group: "一键换肤",
                title,
                subtitle,
                icon: IconName::Sparkles,
                badge_text: is_active.then(|| "当前".to_string()),
                badge_tone: SemanticTone::Accent,
                command: PaletteCommand::SwitchSkin(skin.id.clone()),
            });
        }
    }

    // 3. 主机资产（严格遵循隐私脱敏模式）
    if let Ok(hosts) = state.vault.hosts_sorted() {
        for host in hosts.into_iter().take(40) {
            let addr_raw = format!("{}:{}", host.host, host.port);
            let addr_display = mask_if_private(&addr_raw, state.privacy_mode, mask_host);
            let search_blob = format!(
                "{} {} {} {} {}",
                host.name,
                addr_display,
                host.notes,
                host.tags.join(" "),
                if state.privacy_mode { "" } else { &host.host }
            );
            if matches(&search_blob) {
                out.push(PaletteEntry {
                    group: "服务器主机",
                    title: host.name.clone(),
                    subtitle: format!("直连 {addr_display}"),
                    icon: IconName::Monitor,
                    badge_text: Some(match host.security_tier {
                        owncore_protocol::SecurityTier::FastSession => "快连".to_string(),
                        owncore_protocol::SecurityTier::RequirePhoneApproval => {
                            "强审批".to_string()
                        }
                    }),
                    badge_tone: match host.security_tier {
                        owncore_protocol::SecurityTier::FastSession => SemanticTone::Emerald,
                        owncore_protocol::SecurityTier::RequirePhoneApproval => SemanticTone::Amber,
                    },
                    command: PaletteCommand::ConnectHost(host.id),
                });
            }
        }
    }

    // 4. 分组筛选
    if let Ok(groups) = state.vault.groups() {
        for group in groups.values() {
            if matches(&format!("{} 分组 group", group.name)) {
                out.push(PaletteEntry {
                    group: "主机分组",
                    title: format!("筛选分组：{}", group.name),
                    subtitle: "回到服务器列表并仅显示该分组下主机".to_string(),
                    icon: IconName::Folder,
                    badge_text: None,
                    badge_tone: SemanticTone::Neutral,
                    command: PaletteCommand::FilterGroup(group.id),
                });
            }
        }
    }

    // 5. 代理配置测速
    if let Ok(proxies) = state.vault.proxies() {
        for proxy in proxies.values() {
            let endpoint = if proxy.host.is_empty() {
                "系统/直连".to_string()
            } else {
                let raw = format!("{}:{}", proxy.host, proxy.port);
                mask_if_private(&raw, state.privacy_mode, mask_host)
            };
            if matches(&format!("{} {} 代理 proxy", proxy.name, endpoint)) {
                out.push(PaletteEntry {
                    group: "代理池节点",
                    title: format!("测速代理：{}", proxy.name),
                    subtitle: format!("{:?} · {endpoint}", proxy.kind),
                    icon: IconName::Network,
                    badge_text: state
                        .proxy_probes
                        .get(&proxy.id)
                        .and_then(|r| r.latency_ms.map(|ms| format!("{ms} ms"))),
                    badge_tone: SemanticTone::Emerald,
                    command: PaletteCommand::ProbeProxy(proxy.id),
                });
            }
        }
    }

    out.truncate(36);
    out
}

/// 渲染 `Ctrl+K` 全局命令面板浮层。
pub fn render_command_palette(
    theme: &ResolvedTheme,
    state: &DesktopState,
    input: &Entity<TextInput>,
    entries: &[PaletteEntry],
    on_execute: impl Fn(PaletteCommand, &mut Window, &mut App) + Clone + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let close_bg = on_close.clone();
    let selected_idx = state
        .command_palette_selected
        .min(entries.len().saturating_sub(1));

    let mut list_inner = div().w_full().p(px(8.0)).flex().flex_col().gap(px(2.0));

    if entries.is_empty() {
        list_inner = list_inner.child(
            div()
                .flex_shrink_0()
                .py(px(28.0))
                .text_center()
                .text_size(px(12.5))
                .text_color(theme.text_muted)
                .child("未找到匹配的主机、分组、代理、皮肤或命令"),
        );
    } else {
        let mut last_group = "";
        for (idx, item) in entries.iter().enumerate() {
            if item.group != last_group {
                last_group = item.group;
                list_inner = list_inner.child(
                    div()
                        .flex_shrink_0()
                        .px(px(8.0))
                        .pt(px(6.0))
                        .pb(px(3.0))
                        .text_size(px(10.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(theme.text_muted)
                        .child(item.group),
                );
            }

            let is_sel = idx == selected_idx;
            let cmd = item.command.clone();
            let cb = on_execute.clone();
            let hover_bg = theme.inset_bg_hover;

            list_inner = list_inner.child(
                div()
                    .id(("cmd-item", idx))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.0))
                    .py(px(7.0))
                    .rounded(px(9.0))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .cursor_pointer()
                    .when(is_sel, |el| {
                        el.bg(theme.row_selected)
                            .border_1()
                            .border_color(theme.accent.border)
                    })
                    .when(!is_sel, |el| el.hover(move |s| s.bg(hover_bg)))
                    .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                        cb(cmd.clone(), window, cx);
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(9.0))
                            .child(icon(
                                item.icon,
                                px(14.5),
                                if is_sel {
                                    theme.accent.fg
                                } else {
                                    theme.text_muted
                                },
                            ))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.text_primary)
                                            .child(SharedString::from(item.title.clone())),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(SharedString::from(item.subtitle.clone())),
                                    ),
                            ),
                    )
                    .when_some(item.badge_text.clone(), |el, b| {
                        el.child(badge(theme, b, item.badge_tone, false))
                    }),
            );
        }
    }

    div()
        .id("cmd-palette-backdrop")
        .absolute()
        .inset_0()
        .bg(theme.modal_backdrop)
        .flex()
        .items_start()
        .justify_center()
        .pt(px(64.0))
        .on_mouse_down(MouseButton::Left, move |_, window, cx| {
            close_bg(window, cx);
        })
        .child(
            div()
                .id("cmd-palette-card")
                .w(px(540.0))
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
                        .px(px(12.0))
                        .py(px(10.0))
                        .border_b_1()
                        .border_color(theme.border_hairline)
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(icon(IconName::Search, px(15.0), theme.accent.fg))
                        .child(div().flex_1().child(input.clone()))
                        .child(
                            div()
                                .px(px(6.0))
                                .py(px(2.0))
                                .rounded(px(5.0))
                                .bg(theme.inset_bg)
                                .font_family(theme.fonts.mono_family.clone())
                                .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                .tabular_nums()
                                .text_size(px(10.5))
                                .text_color(theme.text_muted)
                                .child("ESC"),
                        ),
                )
                .child(
                    div()
                        .id("cmd-palette-list")
                        .max_h(px(340.0))
                        .overflow_y_scroll()
                        .child(list_inner),
                )
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
                        .px(px(12.0))
                        .py(px(7.0))
                        .border_t_1()
                        .border_color(theme.border_subtle)
                        .flex()
                        .items_center()
                        .justify_between()
                        .text_size(px(10.5))
                        .text_color(theme.text_muted)
                        .child("输入关键词检索主机、分组、代理或输入「切换皮肤」快速换肤")
                        .child(
                            div()
                                .tabular_nums()
                                .child(format!("共 {} 项", entries.len())),
                        ),
                ),
        )
}
