//! 代理中心视图：SOCKS5 / HTTP(S) CONNECT / 系统代理 / SSH 跳板机配置池 CRUD、
//! 一键并发测速与目标 RDP 端口探活（等宽 RTT ms）、全局默认代理与控制面 API 独立代理开关。

use std::rc::Rc;

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
};
use owncore_protocol::{
    ControlPlaneProxyMode, ProxyAuth, ProxyKind, ProxyProfile, SshAuth, mask_host, mask_if_private,
};
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::state::{DesktopState, ProxyEditorState};
use crate::ui::icons::IconName;
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SegmentOption, SurfacePadding, SurfaceTone, TabularNumsExt, badge,
    button, empty_state, field_label, modal_shell, page_header, section_header, segmented_control,
    setting_row, surface_card, toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback};

/// 代理中心交互回调集合。
pub struct ProxiesViewCallbacks {
    pub on_open_editor: UiCallback<Option<Uuid>>,
    pub on_delete_proxy: UiCallback<Uuid>,
    pub on_probe_proxy: UiCallback<Uuid>,
    pub on_probe_all: UiAction,
    pub on_probe_target_rdp: UiCallback<Option<Uuid>>,
    pub on_set_global_default: UiCallback<Option<Uuid>>,
    pub on_toggle_control_plane_proxy: UiCallback<bool>,
    pub on_set_control_plane_mode: UiCallback<ControlPlaneProxyMode>,
    pub on_open_security: UiAction,
}

/// 渲染代理中心视图。
pub fn render_proxies_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    probe_target_input: &Entity<TextInput>,
    cb: ProxiesViewCallbacks,
) -> Stateful<Div> {
    let unlocked = state.vault.is_unlocked();
    let on_open_sec = cb.on_open_security;

    if !unlocked {
        return div()
            .id("view-proxies-locked")
            .size_full()
            .p(px(20.0))
            .flex()
            .flex_col()
            .gap(px(16.0))
            .child(page_header(
                theme,
                "代理中心",
                Some(
                    "统一管理 SOCKS5 / HTTP(S) CONNECT / 系统代理 / SSH 跳板机与控制面独立代理"
                        .into(),
                ),
                Some("04".into()),
                vec![],
                vec![],
            ))
            .child(
                surface_card(theme, SurfacePadding::Lg, SurfaceTone::Default).child(empty_state(
                    theme,
                    IconName::Lock,
                    "请先解锁保险库",
                    "解锁后即可配置代理池、管理 SSH 跳板机密文并开启控制面 API 独立代理。",
                    Some(
                        button(
                            "proxies-unlock-btn",
                            theme,
                            "前往解锁",
                            Some(IconName::Unlock),
                            ButtonVariant::Accent,
                            ButtonSize::Sm,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_open_sec(w, cx))
                        .into_any_element(),
                    ),
                )),
            );
    }

    let on_open_editor = Rc::new(cb.on_open_editor);
    let on_del = Rc::new(cb.on_delete_proxy);
    let on_probe = Rc::new(cb.on_probe_proxy);
    let on_probe_all = cb.on_probe_all;
    let on_probe_target = Rc::new(cb.on_probe_target_rdp);
    let on_set_global = Rc::new(cb.on_set_global_default);
    let on_toggle_ctrl = cb.on_toggle_control_plane_proxy;
    let on_set_ctrl_mode = Rc::new(cb.on_set_control_plane_mode);

    let mut profiles: Vec<ProxyProfile> = state
        .vault
        .proxies()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    profiles.sort_by_key(|p| p.name.to_lowercase());

    let settings = state.vault.settings().cloned().unwrap_or_default();
    let global_default_id = settings.global_default_proxy_id;
    let ctrl_cfg = settings.control_plane_proxy;

    let open_new_cb = Rc::clone(&on_open_editor);
    let header = page_header(
        theme,
        "统一代理中心",
        Some("支持 Direct / SOCKS5(远端 DNS) / HTTP(S) CONNECT / 系统代理 / russh SSH 跳板机隧道，遵循 Host -> Group -> Global -> Direct 三级继承".into()),
        Some("04".into()),
        vec![badge(
            theme,
            format!("{} 条代理配置", profiles.len()),
            SemanticTone::Neutral,
            false,
        )
        .into_any_element()],
        vec![
            button(
                "proxies-probe-all",
                theme,
                "一键并发测速",
                Some(IconName::Activity),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                profiles.is_empty(),
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_probe_all(w, cx))
            .into_any_element(),
            button(
                "proxies-add-btn",
                theme,
                "新建代理",
                Some(IconName::Plus),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| open_new_cb(None, w, cx))
            .into_any_element(),
        ],
    );

    // 卡片 1：控制面 API 独立代理开关 & 全局默认代理
    let ctrl_enabled = ctrl_cfg.enabled;
    let ctrl_mode_direct = Rc::clone(&on_set_ctrl_mode);
    let ctrl_mode_sys = Rc::clone(&on_set_ctrl_mode);
    let mut ctrl_profile_chips = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(5.0))
        .child(
            button(
                "ctrl-mode-direct",
                theme,
                "直连",
                None,
                if matches!(ctrl_cfg.mode, ControlPlaneProxyMode::Direct) {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !ctrl_enabled,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if ctrl_enabled {
                    ctrl_mode_direct(ControlPlaneProxyMode::Direct, w, cx);
                }
            }),
        )
        .child(
            button(
                "ctrl-mode-sys",
                theme,
                "跟随系统代理",
                None,
                if matches!(ctrl_cfg.mode, ControlPlaneProxyMode::System) {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !ctrl_enabled,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if ctrl_enabled {
                    ctrl_mode_sys(ControlPlaneProxyMode::System, w, cx);
                }
            }),
        );

    for (idx, p) in profiles
        .iter()
        .filter(|p| matches!(p.kind, ProxyKind::Socks5 | ProxyKind::HttpConnect))
        .enumerate()
    {
        let pid = p.id;
        let active = ctrl_cfg.mode == ControlPlaneProxyMode::Profile(pid);
        let cb_m = Rc::clone(&on_set_ctrl_mode);
        ctrl_profile_chips = ctrl_profile_chips.child(
            button(
                ("ctrl-mode-prof", idx),
                theme,
                p.name.clone(),
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !ctrl_enabled,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if ctrl_enabled {
                    cb_m(ControlPlaneProxyMode::Profile(pid), w, cx);
                }
            }),
        );
    }

    let clear_global = Rc::clone(&on_set_global);
    let global_name = global_default_id
        .and_then(|gid| profiles.iter().find(|p| p.id == gid))
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "Direct（默认直连）".to_string());

    let probe_direct_target = Rc::clone(&on_probe_target);

    let policy_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(4.0))
        .child(section_header(
            theme,
            Some(IconName::Globe),
            "全局默认与控制面 API 独立代理",
            Some(
                "控制面（Vercel / 自托管 HTTPS 配对与 Vault 同步）可与 RDP 数据面采用不同代理通道"
                    .into(),
            ),
            None,
        ))
        .child(setting_row(
            theme,
            "控制面 API 独立代理开关",
            Some("开启后，配对、心跳与云端零知识同步请求将经由下方所选代理路由".into()),
            toggle_switch("ctrl-proxy-toggle", theme, ctrl_enabled, false)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    on_toggle_ctrl(!ctrl_enabled, w, cx);
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "控制面代理路由目标",
            Some("支持系统代理或任意 SOCKS5 / HTTP(S) 代理节点".into()),
            ctrl_profile_chips.into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "RDP 全局默认代理",
            Some("当主机与所属分组均设为「继承上级」时自动使用此通道".into()),
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(badge(theme, global_name, SemanticTone::Accent, true))
                .when(global_default_id.is_some(), |el| {
                    el.child(
                        button(
                            "global-proxy-clear",
                            theme,
                            "恢复直连",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                clear_global(None, w, cx);
                            },
                        ),
                    )
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "经代理探测目标 RDP 端口存活",
            Some("输入如 10.0.0.8:3389，点击下方任意代理行的「探目标」或直接测试直连 RTT".into()),
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(div().w(px(210.0)).child(probe_target_input.clone()))
                .child(
                    button(
                        "probe-target-direct",
                        theme,
                        "直连探活",
                        Some(IconName::Wifi),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        probe_direct_target(None, w, cx);
                    }),
                )
                .into_any_element(),
            false,
        ));

    // 卡片 2：代理池列表
    let mut list_box = div().flex().flex_col().gap(px(8.0));
    if profiles.is_empty() {
        let open_new2 = Rc::clone(&on_open_editor);
        list_box = list_box.child(empty_state(
            theme,
            IconName::Network,
            "代理池为空",
            "添加 SOCKS5、HTTP(S) CONNECT、系统代理或 SSH 跳板机配置，支持单跳板机多路复用直连内网 RDP。",
            Some(
                button(
                    "proxies-empty-add",
                    theme,
                    "新建首个代理配置",
                    Some(IconName::Plus),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| open_new2(None, w, cx))
                .into_any_element(),
            ),
        ));
    } else {
        for (idx, p) in profiles.iter().enumerate() {
            let pid = p.id;
            let is_global = global_default_id == Some(pid);
            let probing = state.probing_ids.contains(&pid);
            let probe_res = state.proxy_probes.get(&pid);

            let (rtt_label, rtt_tone) = if probing {
                ("探测中...".to_string(), SemanticTone::Accent)
            } else if let Some(r) = probe_res {
                if r.reachable {
                    (
                        r.latency_ms
                            .map(|ms| format!("{ms} ms"))
                            .unwrap_or_else(|| "可达".to_string()),
                        SemanticTone::Emerald,
                    )
                } else {
                    (
                        r.error.clone().unwrap_or_else(|| "连接失败".to_string()),
                        SemanticTone::Rose,
                    )
                }
            } else {
                ("未测速".to_string(), SemanticTone::Neutral)
            };

            let endpoint = if p.host.is_empty() {
                "自动检测".to_string()
            } else {
                let raw = format!("{}:{}", p.host, p.port);
                mask_if_private(&raw, state.privacy_mode, mask_host)
            };

            let auth_desc = match p.kind {
                ProxyKind::SshJump => match &p.ssh_auth {
                    Some(SshAuth::PrivateKey { username, .. }) => format!("SSH 私钥 ({username})"),
                    Some(SshAuth::Password { username, .. }) => format!("SSH 口令 ({username})"),
                    None => "未配置认证".to_string(),
                },
                _ => match &p.auth {
                    ProxyAuth::None => "无认证".to_string(),
                    ProxyAuth::UsernamePassword { username, .. } => {
                        format!("账号认证 ({username})")
                    }
                },
            };

            let cb_probe = Rc::clone(&on_probe);
            let cb_target = Rc::clone(&on_probe_target);
            let cb_global = Rc::clone(&on_set_global);
            let cb_edit = Rc::clone(&on_open_editor);
            let cb_del = Rc::clone(&on_del);

            list_box = list_box.child(
                div()
                    .id(("proxy-row", idx))
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(11.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(if is_global {
                        theme.accent.border
                    } else {
                        theme.border_hairline
                    })
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(260.0))
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(7.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(theme.text_primary)
                                            .child(SharedString::from(p.name.clone())),
                                    )
                                    .child(badge(
                                        theme,
                                        proxy_kind_label(p.kind),
                                        SemanticTone::Violet,
                                        false,
                                    ))
                                    .when(is_global, |el| {
                                        el.child(badge(
                                            theme,
                                            "全局默认",
                                            SemanticTone::Accent,
                                            true,
                                        ))
                                    })
                                    .when(p.use_tls, |el| {
                                        el.child(badge(theme, "TLS", SemanticTone::Emerald, false))
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.0))
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(11.5))
                                    .text_color(theme.text_muted)
                                    .child(SharedString::from(endpoint))
                                    .child(SharedString::from(auth_desc))
                                    .child(format!("超时 {}ms", p.connect_timeout_ms)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(badge(theme, rtt_label, rtt_tone, true))
                            .child(
                                button(
                                    ("prx-probe", idx),
                                    theme,
                                    "测速",
                                    Some(IconName::Activity),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    probing,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_probe(pid, w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("prx-probe-rdp", idx),
                                    theme,
                                    "探目标",
                                    Some(IconName::Wifi),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_target(Some(pid), w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("prx-set-global", idx),
                                    theme,
                                    if is_global { "已默认" } else { "设默认" },
                                    None,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    is_global,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        if !is_global {
                                            cb_global(Some(pid), w, cx);
                                        }
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("prx-edit", idx),
                                    theme,
                                    "",
                                    Some(IconName::Edit),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_edit(Some(pid), w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("prx-del", idx),
                                    theme,
                                    "",
                                    Some(IconName::Trash2),
                                    ButtonVariant::Danger,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_del(pid, w, cx);
                                    },
                                ),
                            ),
                    ),
            );
        }
    }

    let pool_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(12.0))
        .child(section_header(
            theme,
            Some(IconName::Network),
            "代理配置池",
            Some(
                "所有代理密码与 SSH 私钥均加密托管于独立 Vault Secret 条目，内存退出自动清零"
                    .into(),
            ),
            None,
        ))
        .child(list_box);

    div()
        .id("view-proxies")
        .size_full()
        .overflow_y_scroll()
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(header)
        .child(policy_card)
        .child(pool_card)
}

/// 代理编辑弹窗输入框集合。
pub struct ProxyModalInputs<'a> {
    pub name: &'a Entity<TextInput>,
    pub host: &'a Entity<TextInput>,
    pub port: &'a Entity<TextInput>,
    pub username: &'a Entity<TextInput>,
    pub secret: &'a Entity<TextInput>,
    pub ssh_fingerprint: &'a Entity<TextInput>,
    pub timeout_ms: &'a Entity<TextInput>,
}

/// 渲染代理配置新增 / 编辑弹窗。
#[allow(clippy::too_many_arguments)]
pub fn render_proxy_editor_modal(
    theme: &ResolvedTheme,
    modal: &ProxyEditorState,
    inputs: ProxyModalInputs<'_>,
    on_set_kind: impl Fn(ProxyKind, &mut Window, &mut App) + Clone + 'static,
    on_toggle_tls: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_toggle_remote_dns: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_toggle_ssh_key: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_save: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let is_ssh = modal.kind == ProxyKind::SshJump;
    let needs_endpoint = !matches!(modal.kind, ProxyKind::Direct | ProxyKind::System);
    let use_tls = modal.use_tls;
    let remote_dns = modal.remote_dns;
    let ssh_key = modal.ssh_use_private_key;

    let body = div()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "代理协议类型", None))
                .child(segmented_control(
                    "pm-kind",
                    theme,
                    modal.kind,
                    vec![
                        SegmentOption {
                            value: ProxyKind::Socks5,
                            label: "SOCKS5".into(),
                            icon: None,
                        },
                        SegmentOption {
                            value: ProxyKind::HttpConnect,
                            label: "HTTP(S) CONNECT".into(),
                            icon: None,
                        },
                        SegmentOption {
                            value: ProxyKind::SshJump,
                            label: "SSH 跳板机".into(),
                            icon: Some(IconName::Terminal),
                        },
                        SegmentOption {
                            value: ProxyKind::System,
                            label: "系统代理".into(),
                            icon: None,
                        },
                    ],
                    move |k, w, cx| on_set_kind(k, w, cx),
                )),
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
                        .child(field_label(theme, "配置名称", None))
                        .child(inputs.name.clone()),
                )
                .child(
                    div()
                        .w(px(130.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "超时（ms）", None))
                        .child(inputs.timeout_ms.clone()),
                ),
        )
        .when(needs_endpoint, |el| {
            el.child(
                div()
                    .flex()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(field_label(theme, "服务器地址", None))
                            .child(inputs.host.clone()),
                    )
                    .child(
                        div()
                            .w(px(110.0))
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(field_label(theme, "端口", None))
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
                        if is_ssh {
                            "SSH 登录用户名"
                        } else {
                            "代理用户名（可选）"
                        },
                        None,
                    ))
                    .child(inputs.username.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(
                        theme,
                        if is_ssh && ssh_key {
                            "SSH 私钥 PEM（Ed25519 / RSA）"
                        } else {
                            "认证密码（可选，存入加密 Secret）"
                        },
                        None,
                    ))
                    .child(inputs.secret.clone()),
            )
        })
        .when(modal.kind == ProxyKind::Socks5, |el| {
            el.child(setting_row(
                theme,
                "启用远端 DNS 解析（SOCKS5h）",
                Some("直接将内网域名发给代理服务端解析，防止本机 DNS 泄漏".into()),
                toggle_switch("pm-rdns", theme, remote_dns, false)
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_toggle_remote_dns(!remote_dns, w, cx);
                    })
                    .into_any_element(),
                false,
            ))
        })
        .when(modal.kind == ProxyKind::HttpConnect, |el| {
            el.child(setting_row(
                theme,
                "启用 HTTPS TLS 加密隧道",
                Some("通过纯 Rust rustls + ring 与代理节点建立 TLS 隧道".into()),
                toggle_switch("pm-tls", theme, use_tls, false)
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_toggle_tls(!use_tls, w, cx);
                    })
                    .into_any_element(),
                false,
            ))
        })
        .when(is_ssh, |el| {
            el.child(setting_row(
                theme,
                "使用私钥认证（关闭则使用口令）",
                Some("支持 OpenSSH Ed25519 / RSA 私钥登录跳板机".into()),
                toggle_switch("pm-ssh-key", theme, ssh_key, false)
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_toggle_ssh_key(!ssh_key, w, cx);
                    })
                    .into_any_element(),
                true,
            ))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(
                        theme,
                        "跳板机主机公钥 SHA-256 指纹钉扎（必填，失败关闭防 MITM）",
                        Some("64 位十六进制".into()),
                    ))
                    .child(inputs.ssh_fingerprint.clone()),
            )
        })
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-proxy-editor",
        theme,
        px(580.0),
        if modal.editing_id.is_some() {
            "编辑代理配置"
        } else {
            "新建代理配置"
        },
        Some("代理隧道直喂 IronRDP，彻底消除 127.0.0.1 回环转发域名告警".into()),
        body,
        vec![
            button(
                "pm-cancel",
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
                "pm-save",
                theme,
                "保存代理",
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

#[must_use]
pub const fn proxy_kind_label(kind: ProxyKind) -> &'static str {
    match kind {
        ProxyKind::Direct => "直连",
        ProxyKind::Socks5 => "SOCKS5",
        ProxyKind::HttpConnect => "HTTP CONNECT",
        ProxyKind::System => "系统代理",
        ProxyKind::SshJump => "SSH 跳板机",
    }
}
