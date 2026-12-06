//! 二级菜单收纳的全部居中高清晰液态玻璃弹窗（`modal_surface` >= 0.97 零透字 + 全元素 `flex_shrink_0` 零挤压）。
//!
//! 收纳功能清单：
//! - TOTP 动态码解锁、本地离线 `.ocdb` 解锁/初始化、服务端与控制面代理配置、二维码配对与运行模式切换；
//! - 分组管理、自定义列管理、代理服务器与控制面代理池（含代理新建/编辑弹窗）；
//! - 外观与液态玻璃皮肤（明暗模式、Win11 材质、4 套内置光学皮肤预览、3 档预设、3 条光学滑块、壁纸、ClashTest `.zip` 导入导出）；
//! - 加密备份与快照还原、系统设置（全局 RDP 参数 / 锁屏 / 托盘）、运行日志与 `409 Conflict` 冲突裁决。

use std::path::PathBuf;
use std::rc::Rc;

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
    svg,
};
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, ColorDepth, ControlPlaneProxyMode, GroupEntry, PairingSessionMode,
    PairingStatus, ProxyAuth, ProxyKind, ProxyProfile, RdpOptions, RdpScaleMode, SshAuth,
    VaultRuntimeMode, mask_host, mask_if_private,
};
use owncore_skin::{
    GlassPreset, MAX_GLASS_TRANSPARENCY, MAX_SCRIM_OPACITY, MAX_WALLPAPER_BLUR_PX, ResolvedTheme,
    SemanticTone, ThemeMode, WallpaperFit, WindowMaterial, hex_rgb,
};
use owncore_vault::{ConflictResolution, SyncConflict};
use uuid::Uuid;

use crate::logging::LogLevel;
use crate::platform::CloseBehavior;
use crate::state::{
    AppearanceStudioTab, DesktopState, ProxyEditorState, current_unix_secs, format_countdown,
    format_unix_ts,
};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, SegmentOption, TabularNumsExt, badge, button,
    empty_state, field_label, modal_shell, range_slider, segmented_control, setting_row,
    toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback, UiCallback2};
use crate::views::pairing_home::format_pairing_code_grouped;

/// 默认 RDP 分辨率预设选项（`(0, 0)` 为自适应窗口，其余为常见固定及方形微窗分辨率）。
pub const DEFAULT_RDP_RESOLUTION_PRESETS: &[(u16, u16, &str)] = &[
    (0, 0, "自适应(推荐)"),
    (1024, 768, "1024x768"),
    (1280, 720, "1280x720"),
    (1600, 900, "1600x900"),
    (1920, 1080, "1920x1080"),
    (2560, 1440, "2560x1440"),
    (1024, 1024, "1024x1024 (方)"),
    (1080, 1080, "1080x1080 (方)"),
];

/// 默认远程 Windows DPI 预设选项（`0` 为自动跟随本机显示器 DPI）。
pub const DEFAULT_RDP_DPI_PRESETS: &[(u16, &str)] = &[
    (AUTO_DPI_SCALE_FACTOR, "跟随本机"),
    (100, "100%"),
    (125, "125%"),
    (150, "150%"),
    (175, "175%"),
    (200, "200%"),
];

/// 返回三态互斥显示模式对应的中文行为说明（零 Emoji，保留兼容单测）。
#[cfg(test)]
#[must_use]
pub const fn rdp_display_mode_description(mode: owncore_protocol::RdpDisplayMode) -> &'static str {
    match mode {
        owncore_protocol::RdpDisplayMode::DynamicResolution => {
            "随窗口实时同步远端分辨率，1:1 清晰无黑边"
        }
        owncore_protocol::RdpDisplayMode::FitAspect => {
            "锁定远端分辨率并保持严格宽高比缩放，绝不拉伸变形"
        }
        owncore_protocol::RdpDisplayMode::FixedZoom => "按 100% 原始像素显示，超出窗口提供滚动条",
    }
}

/// 返回默认远端分辨率策略对应的中文行为说明（零 Emoji）。
#[must_use]
pub const fn rdp_resolution_lock_description(locked: bool) -> &'static str {
    if locked {
        "锁定远端分辨率，拖小窗口或方格平铺绝不降级，自动平滑缩放"
    } else {
        "窗口尺寸 >= 800x600 时动态同步远端分辨率，小窗自动回退缩放"
    }
}

/// 返回默认本地窗口缩放填充模式对应的中文行为说明（零 Emoji）。
#[must_use]
pub const fn rdp_scale_mode_description(mode: RdpScaleMode) -> &'static str {
    match mode {
        RdpScaleMode::FitAspect => "保持严格宽高比居中缩放，绝不拉伸变形",
        RdpScaleMode::StretchFill => "铺满窗口内容区去除黑边，适合小方格微窗高密度监控",
        RdpScaleMode::FixedZoom => "按 100% 原始像素显示，超出窗口提供滚动条",
    }
}

/// 应用全局默认 RDP 分辨率（与本地缩放模式解耦；选择固定分辨率时默认锁定远端分辨率防被覆盖）。
pub fn apply_default_rdp_resolution(opts: &mut RdpOptions, width: u16, height: u16) {
    if width == 0 || height == 0 {
        opts.width = 0;
        opts.height = 0;
    } else {
        opts.width = width;
        opts.height = height;
        opts.set_resolution_locked(true);
    }
}

/// 代理协议类型中文展示名称。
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

/// 弹窗内部柔和分组块（零挤压、清晰边界）。
fn modal_section(theme: &ResolvedTheme) -> Div {
    div()
        .w_full()
        .flex_shrink_0()
        .p(px(13.0))
        .rounded(px(12.0))
        .bg(theme.card_subtle_bg)
        .border_1()
        .border_color(theme.border_hairline)
        .flex()
        .flex_col()
        .gap(px(10.0))
}

// ============================================================================
// 1. TOTP 动态码解锁弹窗
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub fn render_totp_unlock_modal(
    theme: &ResolvedTheme,
    server_url: &Entity<TextInput>,
    username: &Entity<TextInput>,
    code: &Entity<TextInput>,
    on_submit: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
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
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "控制面服务端地址", None))
                .child(server_url.clone()),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "账号用户名", None))
                .child(username.clone()),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "6 位 RFC 6238 TOTP 动态码",
                    Some("验证后立即清空内存".into()),
                ))
                .child(code.clone()),
        )
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-totp-unlock",
        theme,
        px(440.0),
        "TOTP 动态码快速解锁",
        Some("使用已绑定账号的 6 位动态码换取短期桌面会话令牌".into()),
        body,
        vec![
            button(
                "totp-cancel",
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
                "totp-submit",
                theme,
                "验证并解锁",
                Some(IconName::ShieldCheck),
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

// ============================================================================
// 2. 本地离线加密库 (.ocdb) 解锁/初始化弹窗
// ============================================================================

pub fn render_local_vault_modal(
    theme: &ResolvedTheme,
    local_exists: bool,
    passphrase_input: &Entity<TextInput>,
    on_unlock_local: impl Fn(&mut Window, &mut App) + 'static,
    on_enter_guest: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex_shrink_0()
                .p(px(11.0))
                .rounded(px(10.0))
                .bg(theme.inset_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .text_size(px(12.0))
                .text_color(theme.text_secondary)
                .child(if local_exists {
                    "检测到本地离线加密库 ./data/vault.ocdb，输入主口令即可离线解锁使用（Argon2id + AES-256-GCM）。"
                } else {
                    "当前尚无本地加密库。设置至少 6 位主口令即可新建 ./data/vault.ocdb，无需服务端即可管理与连接 RDP 服务器。"
                }),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    if local_exists {
                        "输入本地库主口令"
                    } else {
                        "设置新本地库主口令"
                    },
                    Some("至少 6 位，内存自动 Zeroize".into()),
                ))
                .child(passphrase_input.clone()),
        )
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-local-vault",
        theme,
        px(460.0),
        if local_exists {
            "解锁本地离线加密库"
        } else {
            "新建本地离线加密库 (.ocdb)"
        },
        Some("适用于个人工作站离线管理；若在公共电脑可使用零落地访客模式".into()),
        body,
        vec![
            button(
                "local-enter-guest",
                theme,
                "零落地访客模式",
                Some(IconName::Shield),
                ButtonVariant::Ghost,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_enter_guest(w, cx))
            .into_any_element(),
            button(
                "local-cancel",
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
                "local-submit",
                theme,
                if local_exists {
                    "解锁离线库"
                } else {
                    "创建并解锁"
                },
                Some(IconName::Unlock),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_unlock_local(w, cx))
            .into_any_element(),
        ],
        on_close,
    )
}

// ============================================================================
// 3. 服务端地址与控制面代理弹窗（未配对与已解锁均可使用）
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub fn render_server_proxy_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    server_url_input: &Entity<TextInput>,
    on_toggle_ctrl_proxy: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_set_ctrl_mode: impl Fn(ControlPlaneProxyMode, &mut Window, &mut App) + Clone + 'static,
    on_save_and_refresh_qr: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let unlocked = state.vault.is_unlocked();
    let ctrl_cfg = state
        .vault
        .settings()
        .map(|s| s.control_plane_proxy.clone())
        .unwrap_or_default();
    let ctrl_enabled = ctrl_cfg.enabled;

    let mut body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    "控制面服务端地址（Vercel / 自托管 HTTPS）",
                    Some("保存后自动生成扫码配对二维码".into()),
                ))
                .child(server_url_input.clone()),
        );

    if unlocked {
        let mut profiles: Vec<ProxyProfile> = state
            .vault
            .proxies()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        profiles.sort_by_key(|p| p.name.to_lowercase());

        let m_direct = on_set_ctrl_mode.clone();
        let m_sys = on_set_ctrl_mode.clone();
        let mut chips = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(6.0))
            .child(
                button(
                    "sp-ctrl-direct",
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
                        m_direct(ControlPlaneProxyMode::Direct, w, cx);
                    }
                }),
            )
            .child(
                button(
                    "sp-ctrl-sys",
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
                        m_sys(ControlPlaneProxyMode::System, w, cx);
                    }
                }),
            );

        for (idx, p) in profiles
            .iter()
            .filter(|p| matches!(p.kind, ProxyKind::Socks5 | ProxyKind::HttpConnect))
            .enumerate()
        {
            let pid = p.id;
            let cb_m = on_set_ctrl_mode.clone();
            chips = chips.child(
                button(
                    ("sp-ctrl-p", idx),
                    theme,
                    p.name.clone(),
                    None,
                    if ctrl_cfg.mode == ControlPlaneProxyMode::Profile(pid) {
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

        body = body.child(
            modal_section(theme)
                .child(setting_row(
                    theme,
                    "控制面 API 独立代理",
                    Some("将配对、心跳与云端零知识同步路由至所选代理".into()),
                    toggle_switch("sp-ctrl-toggle", theme, ctrl_enabled, false)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            on_toggle_ctrl_proxy(!ctrl_enabled, w, cx);
                        })
                        .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "控制面代理通道",
                    None,
                    chips.into_any_element(),
                    false,
                )),
        );
    } else {
        body = body.child(
            div()
                .flex_shrink_0()
                .text_size(px(11.5))
                .text_color(theme.text_muted)
                .child("提示：解锁保险库后，可在「更多 -> 代理服务器与控制面代理」配置 SOCKS5 / HTTP / SSH 跳板机池与控制面独立代理。"),
        );
    }

    let close_btn = on_close.clone();
    modal_shell(
        "modal-server-proxy",
        theme,
        px(520.0),
        "服务端与控制面代理",
        Some("配置 OwnCore.RDP 控制面地址；保存后立即生成配对二维码".into()),
        body.into_any_element(),
        vec![
            button(
                "sp-cancel",
                theme,
                "关闭",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
            button(
                "sp-save",
                theme,
                "保存并生成二维码",
                Some(IconName::QrCode),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                on_save_and_refresh_qr(w, cx)
            })
            .into_any_element(),
        ],
        on_close,
    )
}

// ============================================================================
// 4. 二维码配对与运行模式切换弹窗（已解锁状态下配对手机或切换模式）
// ============================================================================

pub struct PairingModeModalCallbacks {
    pub on_switch_mode: UiCallback<VaultRuntimeMode>,
    pub on_set_pairing_mode: UiCallback<PairingSessionMode>,
    pub on_start_pairing: UiAction,
    pub on_close_pairing: UiAction,
    pub on_open_local_modal: UiAction,
    pub on_close: UiAction,
}

pub fn render_pairing_mode_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    server_url_input: &Entity<TextInput>,
    cb: PairingModeModalCallbacks,
) -> Stateful<Div> {
    let on_switch = Rc::new(cb.on_switch_mode);
    let on_pmode = Rc::new(cb.on_set_pairing_mode);
    let on_start = cb.on_start_pairing;
    let on_stop_pair = cb.on_close_pairing;
    let on_open_local = cb.on_open_local_modal;
    let on_close = Rc::new(cb.on_close);

    let mode = state.vault.mode();
    let mut qr_block = div().flex_shrink_0().flex().items_center().gap(px(14.0));
    if let (Some(pairing), Some(qr_path)) = (&state.active_pairing_display, &state.pairing_qr_path)
    {
        let rem = (pairing.expires_at - current_unix_secs()).max(0);
        let st_label = match state.pairing_state.as_ref() {
            Some(ps) if ps.status == PairingStatus::Paired => ("手机已配对", SemanticTone::Emerald),
            Some(ps) if ps.status == PairingStatus::Expired => ("二维码已过期", SemanticTone::Rose),
            _ => ("等待手机扫码", SemanticTone::Amber),
        };
        qr_block = qr_block
            .child(
                div()
                    .w(px(156.0))
                    .h(px(156.0))
                    .p(px(10.0))
                    .rounded(px(12.0))
                    .bg(gpui::white())
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        svg()
                            .path(qr_path.clone())
                            .size(px(136.0))
                            .text_color(gpui::rgb(0x111114)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(badge(
                        theme,
                        format!("{} · {}", st_label.0, format_countdown(rem)),
                        st_label.1,
                        true,
                    ))
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .font_fallbacks(theme.fonts.mono_font_fallbacks())
                            .tabular_nums()
                            .text_size(px(24.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(theme.text_primary)
                            .child(SharedString::from(format_pairing_code_grouped(
                                &pairing.verification_code,
                            ))),
                    )
                    .child(
                        button(
                            "pm-stop-pair",
                            theme,
                            "终止本次配对",
                            Some(IconName::X),
                            ButtonVariant::Danger,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_stop_pair(w, cx)),
                    ),
            );
    } else {
        qr_block = qr_block.child(
            div()
                .flex_1()
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("生成 P-256 临时配对二维码，用于手机端下发高敏主机的「强审批」或「手机 Vault」一次性端到端信封。"),
        );
    }

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            modal_section(theme)
                .child(field_label(theme, "运行模式切换", None))
                .child(segmented_control(
                    "pm-runtime-mode",
                    theme,
                    mode,
                    vec![
                        SegmentOption {
                            value: VaultRuntimeMode::CloudSession,
                            label: "云端 2FA 会话".into(),
                            icon: Some(IconName::Globe),
                        },
                        SegmentOption {
                            value: VaultRuntimeMode::LocalOffline,
                            label: "本地离线 .ocdb".into(),
                            icon: Some(IconName::HardDrive),
                        },
                        SegmentOption {
                            value: VaultRuntimeMode::GuestZeroDisk,
                            label: "访客零落地".into(),
                            icon: Some(IconName::ShieldAlert),
                        },
                    ],
                    move |m, w, cx| on_switch(m, w, cx),
                ))
                .when(mode == VaultRuntimeMode::LocalOffline, |el| {
                    el.child(
                        button(
                            "pm-open-local-unlock",
                            theme,
                            "输入主口令解锁 / 切换本地 .ocdb",
                            Some(IconName::Unlock),
                            ButtonVariant::Secondary,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_open_local(w, cx)),
                    )
                }),
        )
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    "手机扫码配对（支持高敏强审批 / 手机 Vault）",
                    None,
                ))
                .child(server_url_input.clone())
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(8.0))
                        .child(segmented_control(
                            "pm-pair-req-mode",
                            theme,
                            state.pairing_mode_request,
                            vec![
                                SegmentOption {
                                    value: PairingSessionMode::FastSession,
                                    label: "解锁快速会话".into(),
                                    icon: None,
                                },
                                SegmentOption {
                                    value: PairingSessionMode::ApprovalOnly,
                                    label: "高敏逐次审批".into(),
                                    icon: None,
                                },
                            ],
                            move |m, w, cx| on_pmode(m, w, cx),
                        ))
                        .child(
                            button(
                                "pm-gen-qr",
                                theme,
                                "生成配对二维码",
                                Some(IconName::QrCode),
                                ButtonVariant::Accent,
                                ButtonSize::Sm,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_start(w, cx)),
                        ),
                )
                .child(qr_block),
        )
        .into_any_element();

    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-pairing-mode",
        theme,
        px(580.0),
        "二维码配对与运行模式",
        Some("自由切换云端 2FA 内存会话、本地离线 .ocdb 或公共机零落地访客模式".into()),
        body,
        vec![
            button(
                "pm-close-btn",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 5. 分组管理弹窗
// ============================================================================

pub struct GroupsModalCallbacks {
    pub on_open_group_editor: UiCallback<Option<Uuid>>,
    pub on_move_group: UiCallback2<Uuid, i32>,
    pub on_delete_group: UiCallback<Uuid>,
    pub on_close: UiAction,
}

pub fn render_groups_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    cb: GroupsModalCallbacks,
) -> Stateful<Div> {
    let on_edit = Rc::new(cb.on_open_group_editor);
    let on_move = Rc::new(cb.on_move_group);
    let on_del = Rc::new(cb.on_delete_group);
    let on_close = Rc::new(cb.on_close);

    let all_hosts = state.vault.hosts_sorted().unwrap_or_default();
    let mut groups: Vec<GroupEntry> = state
        .vault
        .groups()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    groups.sort_by_key(|g| (g.sort_order, g.name.clone()));

    let mut list = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(8.0));
    if groups.is_empty() {
        let new_cb = Rc::clone(&on_edit);
        list = list.child(empty_state(
            theme,
            IconName::Folder,
            "暂无自定义分组",
            "可按机房、业务线或环境创建分组，并为分组统一配置默认安全等级和代理继承策略。",
            Some(
                button(
                    "grps-empty-add",
                    theme,
                    "新建首个分组",
                    Some(IconName::FolderPlus),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| new_cb(None, w, cx))
                .into_any_element(),
            ),
        ));
    } else {
        for (idx, g) in groups.iter().enumerate() {
            let gid = g.id;
            let count = all_hosts.iter().filter(|h| h.group_id == Some(gid)).count();
            let cb_e = Rc::clone(&on_edit);
            let cb_u = Rc::clone(&on_move);
            let cb_d = Rc::clone(&on_move);
            let cb_x = Rc::clone(&on_del);

            let tier_text = match g.default_security_tier {
                Some(owncore_protocol::SecurityTier::RequirePhoneApproval) => "默认高敏强审批",
                Some(owncore_protocol::SecurityTier::FastSession) => "默认日常快连",
                None => "遵循主机自身等级",
            };

            list = list.child(
                div()
                    .id(("grp-mgr-row", idx))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(12.0))
                    .py(px(9.0))
                    .rounded(px(10.0))
                    .bg(theme.card_subtle_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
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
                            .child(icon(IconName::Folder, px(15.0), theme.accent.fg))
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
                                            .child(SharedString::from(g.name.clone())),
                                    )
                                    .child(
                                        div()
                                            .tabular_nums()
                                            .text_size(px(11.0))
                                            .text_color(theme.text_muted)
                                            .child(format!("{count} 台主机 · {tier_text}")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .child(
                                button(
                                    ("grpm-up", idx),
                                    theme,
                                    "",
                                    Some(IconName::ArrowUp),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_u(gid, -1, w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("grpm-dn", idx),
                                    theme,
                                    "",
                                    Some(IconName::ArrowDown),
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_d(gid, 1, w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("grpm-edit", idx),
                                    theme,
                                    "编辑",
                                    None,
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_e(Some(gid), w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("grpm-del", idx),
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
                                        cb_x(gid, w, cx);
                                    },
                                ),
                            ),
                    ),
            );
        }
    }

    let add_cb = Rc::clone(&on_edit);
    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-groups-manager",
        theme,
        px(560.0),
        "分组管理",
        Some("支持分组排序、代理覆盖与默认高敏强审批策略继承".into()),
        list.into_any_element(),
        vec![
            button(
                "grps-add",
                theme,
                "新建分组",
                Some(IconName::FolderPlus),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| add_cb(None, w, cx))
            .into_any_element(),
            button(
                "grps-close",
                theme,
                "关闭",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 6. 自定义列管理弹窗
// ============================================================================

pub struct ColumnsModalCallbacks {
    pub on_toggle_visible: UiCallback<Uuid>,
    pub on_add_custom_col: UiAction,
    pub on_delete_col: UiCallback<Uuid>,
    pub on_reset_cols: UiAction,
    pub on_close: UiAction,
}

pub fn render_columns_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    new_col_input: &Entity<TextInput>,
    cb: ColumnsModalCallbacks,
) -> Stateful<Div> {
    let on_toggle = Rc::new(cb.on_toggle_visible);
    let on_add = cb.on_add_custom_col;
    let on_del = Rc::new(cb.on_delete_col);
    let on_reset = cb.on_reset_cols;
    let on_close = Rc::new(cb.on_close);

    let cols = state.vault.columns().unwrap_or(&[]);
    let mut chips = div()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.0));
    for (idx, col) in cols.iter().enumerate() {
        let cid = col.id;
        let is_custom = col.built_in_kind.is_none();
        let cb_v = Rc::clone(&on_toggle);
        let cb_d = Rc::clone(&on_del);
        chips = chips.child(
            div()
                .flex()
                .items_center()
                .gap(px(2.0))
                .child(
                    button(
                        ("col-modal-tog", idx),
                        theme,
                        col.name.clone(),
                        Some(if col.visible {
                            IconName::Eye
                        } else {
                            IconName::EyeOff
                        }),
                        if col.visible {
                            ButtonVariant::Accent
                        } else {
                            ButtonVariant::Secondary
                        },
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_v(cid, w, cx)),
                )
                .when(is_custom, |el| {
                    el.child(
                        button(
                            ("col-modal-del", idx),
                            theme,
                            "",
                            Some(IconName::X),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb_d(cid, w, cx)),
                    )
                }),
        );
    }

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    "点击切换服务器列表显示列",
                    Some("支持任意自定义字段列（如机房、资产编号、控制台链接）".into()),
                ))
                .child(chips),
        )
        .child(
            modal_section(theme)
                .child(field_label(theme, "新增自定义列", None))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(div().flex_1().child(new_col_input.clone()))
                        .child(
                            button(
                                "col-modal-add",
                                theme,
                                "添加列",
                                Some(IconName::Plus),
                                ButtonVariant::Accent,
                                ButtonSize::Sm,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_add(w, cx)),
                        ),
                ),
        )
        .into_any_element();

    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-custom-columns",
        theme,
        px(560.0),
        "自定义列管理",
        Some("控制服务器列表显示的内置与自定义字段".into()),
        body,
        vec![
            button(
                "col-modal-reset",
                theme,
                "恢复默认列",
                Some(IconName::RotateCcw),
                ButtonVariant::Ghost,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_reset(w, cx))
            .into_any_element(),
            button(
                "col-modal-close",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 7. 代理服务器与控制面代理弹窗 + 代理新建/编辑子弹窗
// ============================================================================

pub struct ProxiesModalCallbacks {
    pub on_open_editor: UiCallback<Option<Uuid>>,
    pub on_delete_proxy: UiCallback<Uuid>,
    pub on_probe_proxy: UiCallback<Uuid>,
    pub on_probe_all: UiAction,
    pub on_probe_target_rdp: UiCallback<Option<Uuid>>,
    pub on_set_global_default: UiCallback<Option<Uuid>>,
    pub on_toggle_control_plane_proxy: UiCallback<bool>,
    pub on_set_control_plane_mode: UiCallback<ControlPlaneProxyMode>,
    pub on_close: UiAction,
}

pub fn render_proxies_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    probe_target_input: &Entity<TextInput>,
    cb: ProxiesModalCallbacks,
) -> Stateful<Div> {
    let on_open_editor = Rc::new(cb.on_open_editor);
    let on_del = Rc::new(cb.on_delete_proxy);
    let on_probe = Rc::new(cb.on_probe_proxy);
    let on_probe_all = cb.on_probe_all;
    let on_probe_target = Rc::new(cb.on_probe_target_rdp);
    let on_set_global = Rc::new(cb.on_set_global_default);
    let on_toggle_ctrl = cb.on_toggle_control_plane_proxy;
    let on_set_ctrl_mode = Rc::new(cb.on_set_control_plane_mode);
    let on_close = Rc::new(cb.on_close);

    let mut profiles: Vec<ProxyProfile> = state
        .vault
        .proxies()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default();
    profiles.sort_by_key(|p| p.name.to_lowercase());

    let settings = state.vault.settings().cloned().unwrap_or_default();
    let global_default_id = settings.global_default_proxy_id;
    let ctrl_cfg = settings.control_plane_proxy;
    let ctrl_enabled = ctrl_cfg.enabled;

    let m_dir = Rc::clone(&on_set_ctrl_mode);
    let m_sys = Rc::clone(&on_set_ctrl_mode);
    let mut ctrl_chips = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(5.0))
        .child(
            button(
                "pxm-ctrl-direct",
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
                    m_dir(ControlPlaneProxyMode::Direct, w, cx);
                }
            }),
        )
        .child(
            button(
                "pxm-ctrl-sys",
                theme,
                "系统代理",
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
                    m_sys(ControlPlaneProxyMode::System, w, cx);
                }
            }),
        );

    for (idx, p) in profiles
        .iter()
        .filter(|p| matches!(p.kind, ProxyKind::Socks5 | ProxyKind::HttpConnect))
        .enumerate()
    {
        let pid = p.id;
        let cb_m = Rc::clone(&on_set_ctrl_mode);
        ctrl_chips = ctrl_chips.child(
            button(
                ("pxm-ctrl-p", idx),
                theme,
                p.name.clone(),
                None,
                if ctrl_cfg.mode == ControlPlaneProxyMode::Profile(pid) {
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
        .unwrap_or_else(|| "直连 (Direct)".to_string());
    let probe_direct = Rc::clone(&on_probe_target);

    let policy_sec = modal_section(theme)
        .child(setting_row(
            theme,
            "控制面 API 独立代理",
            Some("开启后配对、心跳与云端同步经下方所选代理路由".into()),
            toggle_switch("pxm-ctrl-tog", theme, ctrl_enabled, false)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    on_toggle_ctrl(!ctrl_enabled, w, cx);
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "控制面代理路由",
            None,
            ctrl_chips.into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "RDP 全局默认代理",
            Some("遵循 Host -> Group -> Global -> Direct 三级继承".into()),
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(badge(theme, global_name, SemanticTone::Accent, true))
                .when(global_default_id.is_some(), |el| {
                    el.child(
                        button(
                            "pxm-global-clear",
                            theme,
                            "恢复直连",
                            None,
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            clear_global(None, w, cx)
                        }),
                    )
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "目标 RDP 端口探活",
            None,
            div()
                .flex()
                .items_center()
                .gap(px(6.0))
                .child(div().w(px(180.0)).child(probe_target_input.clone()))
                .child(
                    button(
                        "pxm-probe-direct",
                        theme,
                        "直连探活",
                        Some(IconName::Wifi),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| probe_direct(None, w, cx)),
                )
                .into_any_element(),
            false,
        ));

    let mut list = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(8.0));
    if profiles.is_empty() {
        let new_cb = Rc::clone(&on_open_editor);
        list = list.child(empty_state(
            theme,
            IconName::Network,
            "代理池为空",
            "可添加 SOCKS5、HTTP(S) CONNECT、系统代理或 SSH 跳板机隧道。",
            Some(
                button(
                    "pxm-empty-add",
                    theme,
                    "新建首个代理",
                    Some(IconName::Plus),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| new_cb(None, w, cx))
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
                ("测速中...".to_string(), SemanticTone::Accent)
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
                        r.error.clone().unwrap_or_else(|| "不可达".to_string()),
                        SemanticTone::Rose,
                    )
                }
            } else {
                ("未测速".to_string(), SemanticTone::Neutral)
            };

            let endpoint = if p.host.is_empty() {
                "系统自动".to_string()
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
                    ProxyAuth::UsernamePassword { username, .. } => format!("账号 ({username})"),
                },
            };

            let cb_probe = Rc::clone(&on_probe);
            let cb_target = Rc::clone(&on_probe_target);
            let cb_global = Rc::clone(&on_set_global);
            let cb_edit = Rc::clone(&on_open_editor);
            let cb_del = Rc::clone(&on_del);

            list = list.child(
                div()
                    .id(("pxm-row", idx))
                    .w_full()
                    .flex_shrink_0()
                    .p(px(11.0))
                    .rounded(px(10.0))
                    .bg(theme.card_subtle_bg)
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
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(200.0))
                            .flex()
                            .flex_col()
                            .gap(px(3.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(13.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(theme.text_primary)
                                            .child(SharedString::from(p.name.clone())),
                                    )
                                    .child(badge(
                                        theme,
                                        proxy_kind_label(p.kind),
                                        SemanticTone::Neutral,
                                        false,
                                    ))
                                    .when(is_global, |el| {
                                        el.child(badge(
                                            theme,
                                            "全局默认",
                                            SemanticTone::Accent,
                                            true,
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                    .tabular_nums()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child(format!("{endpoint} · {auth_desc}")),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(badge(theme, rtt_label, rtt_tone, true))
                            .child(
                                button(
                                    ("pxm-p", idx),
                                    theme,
                                    "测速",
                                    None,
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
                                    ("pxm-t", idx),
                                    theme,
                                    "探目标",
                                    None,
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
                                    ("pxm-def", idx),
                                    theme,
                                    if is_global {
                                        "取消默认"
                                    } else {
                                        "设默认"
                                    },
                                    None,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_global(if is_global { None } else { Some(pid) }, w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("pxm-edit", idx),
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
                                    ("pxm-del", idx),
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

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(policy_sec)
        .child(list)
        .into_any_element();

    let add_cb = Rc::clone(&on_open_editor);
    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    let empty_profiles = profiles.is_empty();
    modal_shell(
        "modal-proxies-manager",
        theme,
        px(700.0),
        "代理服务器与控制面代理",
        Some("支持 SOCKS5 / HTTP(S) CONNECT / 系统代理 / SSH 跳板机与并发测速".into()),
        body,
        vec![
            button(
                "pxm-probe-all",
                theme,
                "一键并发测速",
                Some(IconName::Activity),
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                empty_profiles,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if !empty_profiles {
                    on_probe_all(w, cx);
                }
            })
            .into_any_element(),
            button(
                "pxm-new",
                theme,
                "新建代理",
                Some(IconName::Plus),
                ButtonVariant::Accent,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| add_cb(None, w, cx))
            .into_any_element(),
            button(
                "pxm-close",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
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

/// 渲染代理配置新建 / 编辑弹窗。
#[allow(clippy::too_many_arguments)]
pub fn render_proxy_editor_modal(
    theme: &ResolvedTheme,
    editor: &ProxyEditorState,
    inputs: ProxyModalInputs<'_>,
    on_set_kind: impl Fn(ProxyKind, &mut Window, &mut App) + Clone + 'static,
    on_toggle_tls: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_toggle_remote_dns: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_toggle_ssh_key: impl Fn(bool, &mut Window, &mut App) + 'static,
    on_save: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let is_ssh = editor.kind == ProxyKind::SshJump;
    let needs_endpoint = !matches!(editor.kind, ProxyKind::Direct | ProxyKind::System);
    let use_tls = editor.use_tls;
    let remote_dns = editor.remote_dns;
    let ssh_key = editor.ssh_use_private_key;

    let mut body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(theme, "代理协议类型", None))
                .child(segmented_control(
                    "pm-kind",
                    theme,
                    editor.kind,
                    vec![
                        SegmentOption {
                            value: ProxyKind::Socks5,
                            label: "SOCKS5".into(),
                            icon: None,
                        },
                        SegmentOption {
                            value: ProxyKind::HttpConnect,
                            label: "HTTP(S)".into(),
                            icon: None,
                        },
                        SegmentOption {
                            value: ProxyKind::SshJump,
                            label: "SSH 跳板机".into(),
                            icon: None,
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
                .flex_shrink_0()
                .flex()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_1()
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "代理名称", None))
                        .child(inputs.name.clone()),
                )
                .child(
                    div()
                        .w(px(120.0))
                        .flex()
                        .flex_col()
                        .gap(px(4.0))
                        .child(field_label(theme, "超时 (ms)", None))
                        .child(inputs.timeout_ms.clone()),
                ),
        );

    if needs_endpoint {
        body = body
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
                            .child(field_label(theme, "代理服务器主机", None))
                            .child(inputs.host.clone()),
                    )
                    .child(
                        div()
                            .w(px(104.0))
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(field_label(theme, "端口", None))
                            .child(inputs.port.clone()),
                    ),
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
                            .child(field_label(theme, "认证用户名（可选）", None))
                            .child(inputs.username.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(field_label(
                                theme,
                                if is_ssh && ssh_key {
                                    "SSH 私钥 PEM（留空保留既有）"
                                } else {
                                    "认证密码（留空保留既有）"
                                },
                                None,
                            ))
                            .child(inputs.secret.clone()),
                    ),
            );
    }

    if editor.kind == ProxyKind::Socks5 {
        body = body.child(setting_row(
            theme,
            "SOCKS5 远端 DNS 解析（防 DNS 泄露）",
            None,
            toggle_switch("pm-rdns", theme, remote_dns, false)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    on_toggle_remote_dns(!remote_dns, w, cx);
                })
                .into_any_element(),
            false,
        ));
    } else if editor.kind == ProxyKind::HttpConnect {
        body = body.child(setting_row(
            theme,
            "启用 HTTPS 加密代理隧道（rustls + ring）",
            None,
            toggle_switch("pm-tls", theme, use_tls, false)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    on_toggle_tls(!use_tls, w, cx);
                })
                .into_any_element(),
            false,
        ));
    } else if is_ssh {
        body = body
            .child(setting_row(
                theme,
                "使用 OpenSSH 私钥认证（关闭则使用口令）",
                None,
                toggle_switch("pm-ssh-key", theme, ssh_key, false)
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        on_toggle_ssh_key(!ssh_key, w, cx);
                    })
                    .into_any_element(),
                true,
            ))
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(
                        theme,
                        "SSH 跳板机公钥 SHA-256 指纹（必填，防中间人）",
                        None,
                    ))
                    .child(inputs.ssh_fingerprint.clone()),
            );
    }

    let close_btn = on_close.clone();
    modal_shell(
        "modal-proxy-editor",
        theme,
        px(540.0),
        if editor.editing_id.is_some() {
            "编辑代理配置"
        } else {
            "新建代理配置"
        },
        Some("认证凭据自动受 E2EE 保护，编辑时留空密钥将保留既有引用".into()),
        body.into_any_element(),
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

// ============================================================================
// 8. 外观与液态玻璃皮肤弹窗（居中简洁弹窗，替代 416px 浮窗）
// ============================================================================

pub struct AppearanceModalCallbacks {
    pub on_switch_tab: UiCallback<AppearanceStudioTab>,
    pub on_set_theme_mode: UiCallback<ThemeMode>,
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
    pub on_close: UiAction,
}

pub fn render_appearance_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    export_name_input: &Entity<TextInput>,
    export_author_input: &Entity<TextInput>,
    cb: AppearanceModalCallbacks,
) -> Stateful<Div> {
    let is_guest = matches!(state.vault.mode(), VaultRuntimeMode::GuestZeroDisk);
    let glass = state.appearance.glass;
    let separate = state.appearance.custom_wallpaper.separate_by_theme;

    let on_tab = Rc::new(cb.on_switch_tab);
    let on_theme_mode = Rc::new(cb.on_set_theme_mode);
    let on_material = Rc::new(cb.on_set_material);
    let on_reduced = cb.on_set_reduced_transparency;
    let on_separate = cb.on_set_separate_wallpaper;
    let on_pick_wp = Rc::new(cb.on_pick_wallpaper);
    let on_clear_wp = Rc::new(cb.on_clear_wallpaper);
    let on_preset = Rc::new(cb.on_apply_preset);
    let on_blur = Rc::new(cb.on_change_blur);
    let on_scrim = Rc::new(cb.on_change_scrim);
    let on_trans = Rc::new(cb.on_change_transparency);
    let on_fit = Rc::new(cb.on_change_fit);
    let on_select_skin = Rc::new(cb.on_select_skin);
    let on_reload = cb.on_reload_skins;
    let on_import = cb.on_import_skin_zip;
    let on_toggle_export = cb.on_toggle_export_form;
    let on_submit_export = cb.on_submit_export_zip;
    let on_sample = cb.on_create_sample_template;
    let on_open_dir = cb.on_open_skins_dir;
    let on_req_del = Rc::new(cb.on_request_delete_skin);
    let on_conf_del = Rc::new(cb.on_confirm_delete_skin);
    let on_close = Rc::new(cb.on_close);

    let tab_bar = segmented_control(
        "app-modal-tabs",
        theme,
        state.appearance_studio_tab,
        vec![
            SegmentOption {
                value: AppearanceStudioTab::Skins,
                label: format!("液态玻璃皮肤 ({})", state.skins.len()).into(),
                icon: Some(IconName::Sparkles),
            },
            SegmentOption {
                value: AppearanceStudioTab::Wallpaper,
                label: "光学参数与壁纸".into(),
                icon: Some(IconName::Sliders),
            },
        ],
        move |t, w, cx| on_tab(t, w, cx),
    );

    let mode_and_material = modal_section(theme)
        .child(setting_row(
            theme,
            "明暗模式",
            None,
            segmented_control(
                "app-theme-mode",
                theme,
                state.appearance.theme_mode,
                vec![
                    SegmentOption {
                        value: ThemeMode::System,
                        label: "跟随系统".into(),
                        icon: None,
                    },
                    SegmentOption {
                        value: ThemeMode::Light,
                        label: "浅色".into(),
                        icon: Some(IconName::Sun),
                    },
                    SegmentOption {
                        value: ThemeMode::Dark,
                        label: "深色".into(),
                        icon: Some(IconName::Moon),
                    },
                ],
                move |m, w, cx| on_theme_mode(m, w, cx),
            )
            .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "窗体 DWM 材质",
            Some(
                if state.dwm_support.supports_backdrop_material {
                    format!(
                        "Win11 Build {} · 仅「原生默认」无壁纸皮肤透出桌面 DWM",
                        state.dwm_support.os_build
                    )
                } else {
                    "当前系统不支持 Win11 DWM，自动使用内置光学液态玻璃".to_string()
                }
                .into(),
            ),
            segmented_control(
                "app-win-mat",
                theme,
                state.appearance.window_material,
                vec![
                    SegmentOption {
                        value: WindowMaterial::Glass,
                        label: "液态玻璃".into(),
                        icon: None,
                    },
                    SegmentOption {
                        value: WindowMaterial::Mica,
                        label: "云母".into(),
                        icon: None,
                    },
                    SegmentOption {
                        value: WindowMaterial::Solid,
                        label: "纯色".into(),
                        icon: None,
                    },
                ],
                move |m, w, cx| on_material(m, w, cx),
            )
            .into_any_element(),
            false,
        ));

    let tab_body = match state.appearance_studio_tab {
        AppearanceStudioTab::Skins => {
            let mut panel = div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            button(
                                "app-skin-import",
                                theme,
                                "导入 .zip（兼容 ClashTest）",
                                Some(IconName::Upload),
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_import(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "app-skin-export",
                                theme,
                                "导出当前 .zip",
                                Some(IconName::Download),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_toggle_export(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "app-skin-reload",
                                theme,
                                "热重载",
                                Some(IconName::RefreshCw),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_reload(w, cx)),
                        )
                        .child(
                            button(
                                "app-skin-sample",
                                theme,
                                "示例模板",
                                Some(IconName::Sparkles),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_sample(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "app-skin-dir",
                                theme,
                                "皮肤目录",
                                Some(IconName::Folder),
                                ButtonVariant::Ghost,
                                ButtonSize::Xs,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_open_dir(w, cx);
                                    }
                                },
                            ),
                        ),
                );

            if state.export_skin_expanded && !is_guest {
                panel = panel.child(
                    modal_section(theme)
                        .child(field_label(theme, "导出当前外观为 .zip 皮肤包", None))
                        .child(
                            div()
                                .flex()
                                .gap(px(8.0))
                                .child(div().flex_1().child(export_name_input.clone()))
                                .child(div().w(px(160.0)).child(export_author_input.clone()))
                                .child(
                                    button(
                                        "app-export-go",
                                        theme,
                                        "生成 .zip",
                                        Some(IconName::Check),
                                        ButtonVariant::Accent,
                                        ButtonSize::Sm,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            on_submit_export(w, cx);
                                        },
                                    ),
                                ),
                        ),
                );
            }

            for (idx, skin) in state.skins.iter().enumerate() {
                let sid = skin.id.clone();
                let active = state.appearance.active_skin_id == sid;
                let confirming_del = state.confirm_delete_skin_id.as_deref() == Some(sid.as_str());
                let swatch = match sid.as_str() {
                    "aurora-glass" => hex_rgb(0x3B82F6),
                    "amber-mist" => hex_rgb(0xF59E0B),
                    "emerald-depth" => hex_rgb(0x10B981),
                    "default" => theme.text_muted,
                    _ => theme.violet.fg,
                };
                let sel_cb = Rc::clone(&on_select_skin);
                let sid_sel = sid.clone();
                let req_del_cb = Rc::clone(&on_req_del);
                let sid_del = sid.clone();
                let conf_del_cb = Rc::clone(&on_conf_del);
                let sid_conf = sid.clone();
                let cancel_del_cb = Rc::clone(&on_req_del);

                panel =
                    panel.child(
                        div()
                            .id(("app-skin-card", idx))
                            .w_full()
                            .flex_shrink_0()
                            .p(px(11.0))
                            .rounded(px(11.0))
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
                            .items_center()
                            .justify_between()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.0))
                                    .child(
                                        div()
                                            .w(px(28.0))
                                            .h(px(28.0))
                                            .rounded(px(9.0))
                                            .bg(swatch)
                                            .border_1()
                                            .border_color(theme.border_strong)
                                            .flex_shrink_0(),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap(px(2.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .text_size(px(13.0))
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(theme.text_primary)
                                                            .child(SharedString::from(
                                                                skin.name.clone(),
                                                            )),
                                                    )
                                                    .child(badge(
                                                        theme,
                                                        if skin.builtin {
                                                            "内置"
                                                        } else if skin.imported_from_clashtest {
                                                            "ClashTest 兼容"
                                                        } else {
                                                            "外部插件"
                                                        },
                                                        SemanticTone::Neutral,
                                                        false,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(theme.text_muted)
                                                    .child(SharedString::from(
                                                        skin.description.clone().unwrap_or_else(
                                                            || {
                                                                format!(
                                                                    "{} · v{}",
                                                                    skin.id, skin.version
                                                                )
                                                            },
                                                        ),
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .when(!skin.builtin && !confirming_del && !is_guest, |el| {
                                        el.child(
                                            button(
                                                ("app-skin-del", idx),
                                                theme,
                                                "",
                                                Some(IconName::Trash2),
                                                ButtonVariant::Ghost,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                req_del_cb(Some(sid_del.clone()), w, cx);
                                            }),
                                        )
                                    })
                                    .when(confirming_del, |el| {
                                        el.child(
                                            button(
                                                ("app-skin-del-ok", idx),
                                                theme,
                                                "确认卸载",
                                                None,
                                                ButtonVariant::Danger,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                conf_del_cb(sid_conf.clone(), w, cx);
                                            }),
                                        )
                                        .child(
                                            button(
                                                ("app-skin-del-no", idx),
                                                theme,
                                                "取消",
                                                None,
                                                ButtonVariant::Ghost,
                                                ButtonSize::Xs,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                cancel_del_cb(None, w, cx);
                                            }),
                                        )
                                    })
                                    .child(
                                        button(
                                            ("app-skin-use", idx),
                                            theme,
                                            if active { "当前生效" } else { "应用" },
                                            if active { Some(IconName::Check) } else { None },
                                            if active {
                                                ButtonVariant::Secondary
                                            } else {
                                                ButtonVariant::Accent
                                            },
                                            ButtonSize::Xs,
                                            active,
                                        )
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            move |_, w, cx| {
                                                if !active {
                                                    sel_cb(sid_sel.clone(), w, cx);
                                                }
                                            },
                                        ),
                                    ),
                            ),
                    );
            }

            panel
        }
        AppearanceStudioTab::Wallpaper => {
            let wp = &state.appearance.custom_wallpaper;
            let pick_shared = Rc::clone(&on_pick_wp);
            let pick_dark = Rc::clone(&on_pick_wp);
            let pick_light = Rc::clone(&on_pick_wp);
            let clear_all = Rc::clone(&on_clear_wp);
            let reduced_val = state.appearance.reduced_transparency;

            let mut wp_sec = modal_section(theme).child(setting_row(
                theme,
                "深浅主题分离壁纸",
                Some("访客零落地模式下禁止导入本地壁纸文件".into()),
                toggle_switch("app-wp-sep", theme, separate, is_guest)
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if !is_guest {
                            on_separate(!separate, w, cx);
                        }
                    })
                    .into_any_element(),
                true,
            ));

            if is_guest {
                wp_sec = wp_sec.child(
                    div()
                        .flex_shrink_0()
                        .text_size(px(11.5))
                        .text_color(theme.amber.fg)
                        .child("公共机访客模式禁止写盘，仅支持内置 4 套光学皮肤与实时滑块调节。"),
                );
            } else if !separate {
                wp_sec =
                    wp_sec.child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .text_size(px(12.0))
                                    .text_color(theme.text_secondary)
                                    .child(wp.shared.clone().unwrap_or_else(|| {
                                        "未选择自定义壁纸（使用当前皮肤）".into()
                                    })),
                            )
                            .child(
                                button(
                                    "app-pick-shared",
                                    theme,
                                    "选择壁纸",
                                    Some(IconName::Image),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        pick_shared("shared", w, cx);
                                    },
                                ),
                            )
                            .when(wp.has_any(), |el| {
                                let clr = Rc::clone(&clear_all);
                                el.child(
                                    button(
                                        "app-clr-shared",
                                        theme,
                                        "清除",
                                        None,
                                        ButtonVariant::Ghost,
                                        ButtonSize::Xs,
                                        false,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            clr("all", w, cx);
                                        },
                                    ),
                                )
                            }),
                    );
            } else {
                wp_sec = wp_sec.child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            button(
                                "app-pick-dark",
                                theme,
                                format!("深色壁纸: {}", wp.dark.as_deref().unwrap_or("未选")),
                                Some(IconName::Moon),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    pick_dark("dark", w, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                "app-pick-light",
                                theme,
                                format!("浅色壁纸: {}", wp.light.as_deref().unwrap_or("未选")),
                                Some(IconName::Sun),
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    pick_light("light", w, cx);
                                },
                            ),
                        )
                        .when(wp.has_any(), |el| {
                            let clr = Rc::clone(&clear_all);
                            el.child(
                                button(
                                    "app-clr-sep",
                                    theme,
                                    "清空",
                                    None,
                                    ButtonVariant::Ghost,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        clr("all", w, cx);
                                    },
                                ),
                            )
                        }),
                );
            }

            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(
                    modal_section(theme)
                        .child(setting_row(
                            theme,
                            "光学玻璃预设",
                            None,
                            segmented_control(
                                "app-glass-preset",
                                theme,
                                glass.preset,
                                vec![
                                    SegmentOption {
                                        value: GlassPreset::Clear,
                                        label: GlassPreset::Clear.label_zh().into(),
                                        icon: None,
                                    },
                                    SegmentOption {
                                        value: GlassPreset::Balanced,
                                        label: GlassPreset::Balanced.label_zh().into(),
                                        icon: None,
                                    },
                                    SegmentOption {
                                        value: GlassPreset::Frosted,
                                        label: GlassPreset::Frosted.label_zh().into(),
                                        icon: None,
                                    },
                                ],
                                move |p, w, cx| on_preset(p, w, cx),
                            )
                            .into_any_element(),
                            true,
                        ))
                        .child(range_slider(
                            "app-sl-blur",
                            theme,
                            "壁纸模糊半径",
                            glass.wallpaper_blur_px,
                            0,
                            MAX_WALLPAPER_BLUR_PX,
                            "px",
                            move |v, w, cx| on_blur(v, w, cx),
                        ))
                        .child(range_slider(
                            "app-sl-scrim",
                            theme,
                            "背景护眼遮罩",
                            glass.scrim_opacity,
                            0,
                            MAX_SCRIM_OPACITY,
                            "%",
                            move |v, w, cx| on_scrim(v, w, cx),
                        ))
                        .child(range_slider(
                            "app-sl-trans",
                            theme,
                            "液态玻璃通透度",
                            glass.glass_transparency,
                            0,
                            MAX_GLASS_TRANSPARENCY,
                            "%",
                            move |v, w, cx| on_trans(v, w, cx),
                        ))
                        .child(setting_row(
                            theme,
                            "壁纸铺满模式 / 降低透明度",
                            None,
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(segmented_control(
                                    "app-wp-fit",
                                    theme,
                                    glass.fit,
                                    vec![
                                        SegmentOption {
                                            value: WallpaperFit::Cover,
                                            label: "铺满".into(),
                                            icon: None,
                                        },
                                        SegmentOption {
                                            value: WallpaperFit::Contain,
                                            label: "完整".into(),
                                            icon: None,
                                        },
                                    ],
                                    move |f, w, cx| on_fit(f, w, cx),
                                ))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .text_size(px(11.0))
                                                .text_color(theme.text_muted)
                                                .child("纯色高对比"),
                                        )
                                        .child(
                                            toggle_switch(
                                                "app-reduced-trans",
                                                theme,
                                                reduced_val,
                                                false,
                                            )
                                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                                on_reduced(!reduced_val, w, cx);
                                            }),
                                        ),
                                )
                                .into_any_element(),
                            false,
                        )),
                )
                .child(wp_sec)
        }
    };

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(mode_and_material)
        .child(tab_bar)
        .child(tab_body)
        .into_any_element();

    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-appearance",
        theme,
        px(640.0),
        "外观与液态玻璃皮肤",
        Some("实时预览更改，支持 4 套内置光学皮肤与直接导入 ClashTest .zip 皮肤包".into()),
        body,
        vec![
            button(
                "app-modal-close",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 9. 加密备份与快照还原弹窗
// ============================================================================

pub struct BackupsModalCallbacks {
    pub on_create_snapshot: UiAction,
    pub on_export_ocbackup: UiAction,
    pub on_restore_ocbackup_file: UiAction,
    pub on_export_redacted_csv: UiAction,
    pub on_restore_snapshot: UiCallback<PathBuf>,
    pub on_delete_snapshot: UiCallback<PathBuf>,
    pub on_close: UiAction,
}

pub fn render_backups_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    backup_passphrase_input: &Entity<TextInput>,
    cb: BackupsModalCallbacks,
) -> Stateful<Div> {
    let is_guest = matches!(state.vault.mode(), VaultRuntimeMode::GuestZeroDisk);
    let on_snap = cb.on_create_snapshot;
    let on_exp = cb.on_export_ocbackup;
    let on_imp = cb.on_restore_ocbackup_file;
    let on_csv = cb.on_export_redacted_csv;
    let on_rest = Rc::new(cb.on_restore_snapshot);
    let on_del = Rc::new(cb.on_delete_snapshot);
    let on_close = Rc::new(cb.on_close);

    let mut snap_list = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(6.0));
    if state.backup_snapshots.is_empty() {
        snap_list = snap_list.child(
            div()
                .flex_shrink_0()
                .py(px(14.0))
                .text_center()
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("暂无自动去重加密快照（输入备份口令并点击「立即创建快照」）"),
        );
    } else {
        for (idx, snap) in state.backup_snapshots.iter().take(15).enumerate() {
            let p_rest = snap.file_path.clone();
            let p_del = snap.file_path.clone();
            let cb_r = Rc::clone(&on_rest);
            let cb_d = Rc::clone(&on_del);

            snap_list = snap_list.child(
                div()
                    .id(("bak-snap-row", idx))
                    .w_full()
                    .flex_shrink_0()
                    .px(px(10.0))
                    .py(px(8.0))
                    .rounded(px(9.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                    .text_size(px(12.0))
                                    .text_color(theme.text_primary)
                                    .child(SharedString::from(snap.file_name.clone())),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .font_fallbacks(theme.fonts.mono_font_fallbacks())
                                    .tabular_nums()
                                    .text_size(px(10.5))
                                    .text_color(theme.text_muted)
                                    .child(format!(
                                        "{} · {} 台主机 · {} B",
                                        format_unix_ts(snap.created_at),
                                        snap.host_count,
                                        snap.file_size_bytes
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .child(
                                button(
                                    ("bak-snap-rest", idx),
                                    theme,
                                    "还原",
                                    Some(IconName::RotateCcw),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    false,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        cb_r(p_rest.clone(), w, cx);
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("bak-snap-del", idx),
                                    theme,
                                    "",
                                    Some(IconName::Trash2),
                                    ButtonVariant::Danger,
                                    ButtonSize::Xs,
                                    is_guest,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        if !is_guest {
                                            cb_d(p_del.clone(), w, cx);
                                        }
                                    },
                                ),
                            ),
                    ),
            );
        }
    }

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .when(is_guest, |el| {
            el.child(
                div()
                    .flex_shrink_0()
                    .p(px(10.0))
                    .rounded(px(9.0))
                    .bg(theme.amber.bg)
                    .border_1()
                    .border_color(theme.amber.border)
                    .text_size(px(12.0))
                    .text_color(theme.amber.fg)
                    .child("访客零落地模式已禁用一切快照、导出与磁盘删除操作。"),
            )
        })
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    "备份加解密口令（至少 6 位，执行后立即清零）",
                    None,
                ))
                .child(backup_passphrase_input.clone())
                .child(
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            button(
                                "bak-create-snap",
                                theme,
                                "立即创建快照",
                                Some(IconName::HardDrive),
                                ButtonVariant::Accent,
                                ButtonSize::Sm,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_snap(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "bak-export-file",
                                theme,
                                "导出 .ocbackup",
                                Some(IconName::Download),
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_exp(w, cx);
                                    }
                                },
                            ),
                        )
                        .child(
                            button(
                                "bak-restore-file",
                                theme,
                                "还原 .ocbackup",
                                Some(IconName::Upload),
                                ButtonVariant::Secondary,
                                ButtonSize::Sm,
                                false,
                            )
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_imp(w, cx)),
                        )
                        .child(
                            button(
                                "bak-export-csv",
                                theme,
                                "导出脱敏 CSV",
                                Some(IconName::Columns),
                                ButtonVariant::Ghost,
                                ButtonSize::Sm,
                                is_guest,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    if !is_guest {
                                        on_csv(w, cx);
                                    }
                                },
                            ),
                        ),
                ),
        )
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    format!("本地去重快照 ({})", state.backup_snapshots.len()),
                    Some("SHA-256 变更去重，默认保留 30 份".into()),
                ))
                .child(snap_list),
        )
        .into_any_element();

    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-backups",
        theme,
        px(620.0),
        "加密备份与快照还原",
        Some("使用 Argon2id + AES-256-GCM 离线加密备份或恢复完整资产库".into()),
        body,
        vec![
            button(
                "bak-close",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 10. 系统设置弹窗（RDP 默认参数 / 锁屏 / 托盘关闭）
// ============================================================================

pub struct SystemSettingsModalCallbacks {
    pub on_set_close_behavior: UiCallback<CloseBehavior>,
    pub on_set_idle_lock_secs: UiCallback<u32>,
    pub on_set_privacy_default: UiCallback<bool>,
    pub on_set_auto_probe_on_unlock: UiCallback<bool>,
    pub on_update_rdp_defaults: UiCallback<RdpOptions>,
    pub on_close: UiAction,
}

pub fn render_system_settings_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    cb: SystemSettingsModalCallbacks,
) -> Stateful<Div> {
    let unlocked = state.vault.is_unlocked();
    let settings = state.vault.settings().cloned().unwrap_or_default();
    let rdp = settings.default_rdp_options.clone();
    let priv_def = settings.privacy_mode_default;
    let auto_probe = settings.auto_probe_latency_on_unlock;
    let effective_locked = rdp.effective_resolution_locked();
    let effective_scale = rdp.effective_scale_mode();
    let current_res = if rdp.width == 0 || rdp.height == 0 {
        (0u16, 0u16)
    } else {
        (rdp.width, rdp.height)
    };
    let current_dpi = RdpOptions::clamp_dpi_scale(rdp.desktop_scale_factor);
    let has_custom_res = current_res != (0, 0)
        && !DEFAULT_RDP_RESOLUTION_PRESETS
            .iter()
            .any(|&(w, h, _)| (w, h) == current_res);
    let has_custom_dpi = !DEFAULT_RDP_DPI_PRESETS
        .iter()
        .any(|&(dpi, _)| dpi == current_dpi);

    let on_close_beh = Rc::new(cb.on_set_close_behavior);
    let on_idle = Rc::new(cb.on_set_idle_lock_secs);
    let on_priv = cb.on_set_privacy_default;
    let on_auto_probe = cb.on_set_auto_probe_on_unlock;
    let on_rdp = Rc::new(cb.on_update_rdp_defaults);
    let on_close = Rc::new(cb.on_close);

    let mut res_chips = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.0));
    for (idx, &(w_px, h_px, label)) in DEFAULT_RDP_RESOLUTION_PRESETS.iter().enumerate() {
        let active = current_res == (w_px, h_px);
        let r_base = rdp.clone();
        let cb_res = Rc::clone(&on_rdp);
        res_chips = res_chips.child(
            button(
                ("ss-rdp-res", idx),
                theme,
                label,
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !unlocked,
            )
            .tabular_nums()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if unlocked {
                    let mut next = r_base.clone();
                    apply_default_rdp_resolution(&mut next, w_px, h_px);
                    cb_res(next, w, cx);
                }
            }),
        );
    }
    if has_custom_res {
        res_chips = res_chips.child(badge(
            theme,
            format!("当前 {}x{}", current_res.0, current_res.1),
            SemanticTone::Neutral,
            false,
        ));
    }

    let mut dpi_chips = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.0));
    for (idx, &(dpi_val, label)) in DEFAULT_RDP_DPI_PRESETS.iter().enumerate() {
        let active = current_dpi == dpi_val;
        let r_base = rdp.clone();
        let cb_dpi = Rc::clone(&on_rdp);
        dpi_chips = dpi_chips.child(
            button(
                ("ss-rdp-dpi", idx),
                theme,
                label,
                None,
                if active {
                    ButtonVariant::Accent
                } else {
                    ButtonVariant::Secondary
                },
                ButtonSize::Xs,
                !unlocked,
            )
            .tabular_nums()
            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                if unlocked {
                    let mut next = r_base.clone();
                    next.desktop_scale_factor = dpi_val;
                    cb_dpi(next, w, cx);
                }
            }),
        );
    }
    if has_custom_dpi {
        dpi_chips = dpi_chips.child(badge(
            theme,
            format!("当前 {current_dpi}%"),
            SemanticTone::Neutral,
            false,
        ));
    }

    let r_lock = rdp.clone();
    let r_scale = rdp.clone();
    let r_bpp = rdp.clone();
    let r_full = rdp.clone();
    let r_nla = rdp.clone();
    let r_clip = rdp.clone();
    let r_reconn = rdp.clone();

    let cb_lock = Rc::clone(&on_rdp);
    let cb_scale = Rc::clone(&on_rdp);
    let cb_bpp = Rc::clone(&on_rdp);
    let cb_full = Rc::clone(&on_rdp);
    let cb_nla = Rc::clone(&on_rdp);
    let cb_clip = Rc::clone(&on_rdp);
    let cb_reconn = Rc::clone(&on_rdp);

    let res_hint: SharedString = if current_res == (0, 0) {
        if effective_locked {
            "首次建连按当前窗口/显示器物理尺寸协商一次清晰基线，随后锁定绝不降级".into()
        } else {
            "首次按窗口自动协商，后续随窗口缩放动态调整远端分辨率".into()
        }
    } else {
        format!(
            "默认以 {}x{} 建立远端桌面，并保持当前本地缩放填充策略",
            current_res.0, current_res.1
        )
        .into()
    };
    let dpi_hint: SharedString = if current_dpi == AUTO_DPI_SCALE_FACTOR {
        "自动读取当前显示器缩放比并在拖屏时实时同步".into()
    } else {
        format!("固定通知远端 Windows 使用 {current_dpi}% 缩放").into()
    };

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            modal_section(theme)
                .child(setting_row(
                    theme,
                    "窗口关闭行为",
                    None,
                    segmented_control(
                        "ss-close-beh",
                        theme,
                        state.close_behavior,
                        vec![
                            SegmentOption {
                                value: CloseBehavior::Ask,
                                label: CloseBehavior::Ask.label_zh().into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: CloseBehavior::MinimizeToTray,
                                label: CloseBehavior::MinimizeToTray.label_zh().into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: CloseBehavior::ExitApp,
                                label: CloseBehavior::ExitApp.label_zh().into(),
                                icon: None,
                            },
                        ],
                        move |b, w, cx| on_close_beh(b, w, cx),
                    )
                    .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "键鼠空闲自动锁定",
                    Some("超时自动清零内存凭据并退回二维码页".into()),
                    segmented_control(
                        "ss-idle-lock",
                        theme,
                        settings.idle_lock_seconds,
                        vec![
                            SegmentOption {
                                value: 0u32,
                                label: "关闭".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: 300u32,
                                label: "5分钟".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: 900u32,
                                label: "15分钟".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: 1800u32,
                                label: "30分钟".into(),
                                icon: None,
                            },
                        ],
                        move |secs, w, cx| {
                            if unlocked {
                                on_idle(secs, w, cx);
                            }
                        },
                    )
                    .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "启动默认开启隐私脱敏",
                    None,
                    toggle_switch("ss-priv-def", theme, priv_def, !unlocked)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if unlocked {
                                on_priv(!priv_def, w, cx);
                            }
                        })
                        .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "解锁后自动测试服务器延迟",
                    Some("解锁本地库或云端首次同步后静默并发探测主机延迟（12 并发限流）".into()),
                    toggle_switch("ss-auto-probe", theme, auto_probe, !unlocked)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if unlocked {
                                on_auto_probe(!auto_probe, w, cx);
                            }
                        })
                        .into_any_element(),
                    false,
                )),
        )
        .child(
            modal_section(theme)
                .child(field_label(
                    theme,
                    "默认 RDP 显示与缩放",
                    Some("新会话与未单独覆盖的主机均默认继承".into()),
                ))
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
                        .py(px(8.0))
                        .border_b_1()
                        .border_color(theme.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(px(7.0))
                        .child(
                            div()
                                .w_full()
                                .flex_shrink_0()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("默认分辨率"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(res_hint),
                                ),
                        )
                        .child(res_chips),
                )
                .child(setting_row(
                    theme,
                    "默认远端分辨率策略",
                    Some(rdp_resolution_lock_description(effective_locked).into()),
                    segmented_control(
                        "ss-rdp-lock",
                        theme,
                        effective_locked,
                        vec![
                            SegmentOption {
                                value: true,
                                label: "锁定分辨率".into(),
                                icon: Some(IconName::Lock),
                            },
                            SegmentOption {
                                value: false,
                                label: "动态跟随窗口".into(),
                                icon: Some(IconName::Unlock),
                            },
                        ],
                        move |locked, w, cx| {
                            if unlocked {
                                let mut next = r_lock.clone();
                                next.set_resolution_locked(locked);
                                cb_lock(next, w, cx);
                            }
                        },
                    )
                    .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "默认窗口缩放填充",
                    Some(rdp_scale_mode_description(effective_scale).into()),
                    segmented_control(
                        "ss-rdp-scale",
                        theme,
                        effective_scale,
                        vec![
                            SegmentOption {
                                value: RdpScaleMode::FitAspect,
                                label: "等比居中".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: RdpScaleMode::StretchFill,
                                label: "铺满填充".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: RdpScaleMode::FixedZoom,
                                label: "1:1 原尺寸".into(),
                                icon: None,
                            },
                        ],
                        move |scale, w, cx| {
                            if unlocked {
                                let mut next = r_scale.clone();
                                next.set_scale_mode(scale);
                                cb_scale(next, w, cx);
                            }
                        },
                    )
                    .into_any_element(),
                    true,
                ))
                .child(
                    div()
                        .w_full()
                        .flex_shrink_0()
                        .py(px(8.0))
                        .border_b_1()
                        .border_color(theme.border_subtle)
                        .flex()
                        .flex_col()
                        .gap(px(7.0))
                        .child(
                            div()
                                .w_full()
                                .flex_shrink_0()
                                .flex()
                                .flex_col()
                                .gap(px(2.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(theme.text_primary)
                                        .child("远程 Windows DPI"),
                                )
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_muted)
                                        .child(dpi_hint),
                                ),
                        )
                        .child(dpi_chips),
                )
                .child(setting_row(
                    theme,
                    "色彩深度与启动方式",
                    Some("默认像素色深及连接后的初始窗口形态".into()),
                    div()
                        .flex_shrink_0()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(10.0))
                        .child(segmented_control(
                            "ss-rdp-bpp",
                            theme,
                            rdp.color_depth,
                            vec![
                                SegmentOption {
                                    value: ColorDepth::Bpp16,
                                    label: "16位".into(),
                                    icon: None,
                                },
                                SegmentOption {
                                    value: ColorDepth::Bpp24,
                                    label: "24位".into(),
                                    icon: None,
                                },
                                SegmentOption {
                                    value: ColorDepth::Bpp32,
                                    label: "32位".into(),
                                    icon: None,
                                },
                            ],
                            move |bpp, w, cx| {
                                if unlocked {
                                    let mut next = r_bpp.clone();
                                    next.color_depth = bpp;
                                    cb_bpp(next, w, cx);
                                }
                            },
                        ))
                        .child(
                            div()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .text_color(theme.text_secondary)
                                        .child("启动自动全屏"),
                                )
                                .child(
                                    toggle_switch(
                                        "ss-rdp-fullscreen",
                                        theme,
                                        rdp.fullscreen,
                                        !unlocked,
                                    )
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        move |_, w, cx| {
                                            if unlocked {
                                                let mut next = r_full.clone();
                                                next.fullscreen = !next.fullscreen;
                                                cb_full(next, w, cx);
                                            }
                                        },
                                    ),
                                ),
                        )
                        .into_any_element(),
                    false,
                )),
        )
        .child(
            modal_section(theme)
                .child(field_label(theme, "安全与会话策略", None))
                .child(setting_row(
                    theme,
                    "强制 CredSSP / NLA 预认证",
                    Some("在建立远程桌面会话前完成网络级别身份验证".into()),
                    toggle_switch("ss-rdp-nla", theme, rdp.enable_nla, !unlocked)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if unlocked {
                                let mut next = r_nla.clone();
                                next.enable_nla = !next.enable_nla;
                                cb_nla(next, w, cx);
                            }
                        })
                        .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "双向文本剪贴板同步 (CLIPRDR)",
                    Some("在本机与远程桌面间同步纯文本剪贴板内容".into()),
                    toggle_switch("ss-rdp-clip", theme, rdp.redirect_clipboard, !unlocked)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if unlocked {
                                let mut next = r_clip.clone();
                                next.redirect_clipboard = !next.redirect_clipboard;
                                cb_clip(next, w, cx);
                            }
                        })
                        .into_any_element(),
                    true,
                ))
                .child(setting_row(
                    theme,
                    "断线自动重连",
                    Some("网络短暂抖动中断时按指数退避自动重连会话".into()),
                    toggle_switch("ss-rdp-reconn", theme, rdp.auto_reconnect, !unlocked)
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if unlocked {
                                let mut next = r_reconn.clone();
                                next.auto_reconnect = !next.auto_reconnect;
                                cb_reconn(next, w, cx);
                            }
                        })
                        .into_any_element(),
                    false,
                )),
        )
        .into_any_element();

    let close_btn = Rc::clone(&on_close);
    let close_shell = Rc::clone(&on_close);
    modal_shell(
        "modal-system-settings",
        theme,
        px(640.0),
        "系统设置",
        Some("全局默认原生 RDP 参数、安全锁屏与系统托盘策略".into()),
        body,
        vec![
            button(
                "ss-close",
                theme,
                "完成",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        move |w, cx| close_shell(w, cx),
    )
}

// ============================================================================
// 11. 运行日志弹窗（替代底部抽屉）
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub fn render_logs_modal(
    theme: &ResolvedTheme,
    state: &DesktopState,
    search_input: &Entity<TextInput>,
    query: &str,
    on_filter_level: impl Fn(Option<LogLevel>, &mut Window, &mut App) + Clone + 'static,
    on_clear: impl Fn(&mut Window, &mut App) + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let entries = state
        .log_store
        .snapshot_filtered(state.log_filter_level, query);

    let level_chip = |id: &'static str, lbl: &'static str, lvl: Option<LogLevel>| {
        let active = state.log_filter_level == lvl;
        let cb = on_filter_level.clone();
        button(
            id,
            theme,
            lbl,
            None,
            if active {
                ButtonVariant::Accent
            } else {
                ButtonVariant::Secondary
            },
            ButtonSize::Xs,
            false,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| cb(lvl, w, cx))
    };

    let mut rows = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(4.0));
    if entries.is_empty() {
        rows = rows.child(
            div()
                .flex_shrink_0()
                .py(px(28.0))
                .text_center()
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("暂无匹配的脱敏运行日志"),
        );
    } else {
        for item in entries.iter().rev().take(180) {
            let tone = match item.level {
                LogLevel::Error => SemanticTone::Rose,
                LogLevel::Warn => SemanticTone::Amber,
                LogLevel::Info => SemanticTone::Emerald,
                LogLevel::Debug | LogLevel::Trace => SemanticTone::Neutral,
            };
            rows = rows.child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .px(px(9.0))
                    .py(px(5.0))
                    .rounded(px(7.0))
                    .bg(theme.inset_bg)
                    .flex()
                    .items_start()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family(theme.fonts.mono_family.clone())
                            .font_fallbacks(theme.fonts.mono_font_fallbacks())
                            .tabular_nums()
                            .text_size(px(10.5))
                            .text_color(theme.text_muted)
                            .child(SharedString::from(item.timestamp.clone())),
                    )
                    .child(badge(theme, item.level.label(), tone, false))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(theme.fonts.mono_family.clone())
                            .font_fallbacks(theme.fonts.mono_font_fallbacks())
                            .text_size(px(11.0))
                            .text_color(theme.text_primary)
                            .child(SharedString::from(item.message.clone())),
                    ),
            );
        }
    }

    let body = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(10.0))
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(div().w(px(220.0)).child(search_input.clone()))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(4.0))
                        .child(level_chip("log-m-all", "全部", None))
                        .child(level_chip("log-m-info", "INFO", Some(LogLevel::Info)))
                        .child(level_chip("log-m-warn", "WARN", Some(LogLevel::Warn)))
                        .child(level_chip("log-m-err", "ERROR", Some(LogLevel::Error))),
                ),
        )
        .child(rows)
        .into_any_element();

    let close_btn = on_close.clone();
    modal_shell(
        "modal-runtime-logs",
        theme,
        px(680.0),
        format!("运行日志 ({})", entries.len()),
        Some("仅内存环形缓冲且自动脱敏凭据与令牌，绝不写入磁盘".into()),
        body,
        vec![
            button(
                "log-m-clear",
                theme,
                "清空日志",
                Some(IconName::Trash2),
                ButtonVariant::Ghost,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| on_clear(w, cx))
            .into_any_element(),
            button(
                "log-m-close",
                theme,
                "关闭",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        on_close,
    )
}

// ============================================================================
// 12. 云端同步 409 冲突裁决弹窗
// ============================================================================

pub fn render_sync_conflict_modal(
    theme: &ResolvedTheme,
    conflicts: &[SyncConflict],
    on_resolve: impl Fn(Uuid, ConflictResolution, &mut Window, &mut App) + Clone + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let mut rows = div()
        .w_full()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(10.0));
    for (idx, c) in conflicts.iter().enumerate() {
        let cid = c.id;
        let cb_local = on_resolve.clone();
        let cb_remote = on_resolve.clone();
        let cb_both = on_resolve.clone();

        rows = rows.child(
            div()
                .flex_shrink_0()
                .p(px(11.0))
                .rounded(px(10.0))
                .bg(theme.inset_bg)
                .border_1()
                .border_color(theme.amber.border)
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
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child(SharedString::from(format!("{:?} · {}", c.item_type, c.id))),
                        )
                        .child(badge(
                            theme,
                            format!(
                                "本地基线 v{} vs 云端 v{}",
                                c.expected_version, c.remote_version
                            ),
                            SemanticTone::Amber,
                            false,
                        )),
                )
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.0))
                        .child(
                            button(
                                ("conf-local", idx),
                                theme,
                                "保留本地覆盖云端",
                                None,
                                ButtonVariant::Accent,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_local(cid, ConflictResolution::KeepLocal, w, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                ("conf-remote", idx),
                                theme,
                                "采纳云端版本",
                                None,
                                ButtonVariant::Secondary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_remote(cid, ConflictResolution::KeepRemote, w, cx);
                                },
                            ),
                        )
                        .child(
                            button(
                                ("conf-both", idx),
                                theme,
                                "保留双方副本",
                                None,
                                ButtonVariant::Primary,
                                ButtonSize::Xs,
                                false,
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                move |_, w, cx| {
                                    cb_both(cid, ConflictResolution::KeepBothDuplicate, w, cx);
                                },
                            ),
                        ),
                ),
        );
    }

    let close_btn = on_close.clone();
    modal_shell(
        "modal-sync-conflicts",
        theme,
        px(600.0),
        "云端零知识同步冲突解决（HTTP 409）",
        Some("服务端密文已使用内存 VMK 解密，请逐条选择合并策略".into()),
        rows.into_any_element(),
        vec![
            button(
                "conf-close",
                theme,
                "稍后处理",
                None,
                ButtonVariant::Secondary,
                ButtonSize::Sm,
                false,
            )
            .on_mouse_down(MouseButton::Left, move |_, w, cx| close_btn(w, cx))
            .into_any_element(),
        ],
        on_close,
    )
}
