//! 状态 A — 未配对 / 已锁定主页：
//! 整屏透出柔光液态玻璃渐变/壁纸背景，正中央仅悬浮一张 `440px` 精致通透液态玻璃二维码配对卡片，
//! 其余空间完全留白给光影呼吸。

use gpui::{Div, FontWeight, MouseButton, SharedString, Stateful, div, prelude::*, px, svg};
use owncore_protocol::PairingStatus;
use owncore_skin::{ResolvedTheme, SemanticTone};

use crate::state::{DesktopState, current_unix_secs, format_countdown, is_server_url_configured};
use crate::ui::UiAction;
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, TabularNumsExt, badge, button,
    glass_floating_shadow,
};

/// 状态 A 主页回调集合。
pub struct PairingHomeCallbacks {
    pub on_refresh_qr: UiAction,
    pub on_open_totp: UiAction,
    pub on_open_local_vault: UiAction,
    pub on_open_server_proxy: UiAction,
}

/// 将 6 位配对核对码格式化为易读等宽分组（如 `"482916"` -> `"482 916"`）。
#[must_use]
pub fn format_pairing_code_grouped(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        format!("{} {}", &trimmed[..3], &trimmed[3..])
    } else {
        trimmed.to_string()
    }
}

/// 渲染状态 A 未配对 / 已锁定极简液态玻璃主页。
pub fn render_pairing_home(
    theme: &ResolvedTheme,
    state: &DesktopState,
    cb: PairingHomeCallbacks,
) -> Stateful<Div> {
    let on_refresh = std::rc::Rc::new(cb.on_refresh_qr);
    let on_totp = cb.on_open_totp;
    let on_local = cb.on_open_local_vault;
    let on_server = std::rc::Rc::new(cb.on_open_server_proxy);

    let server_ready = is_server_url_configured(&state.control_plane_url);

    // 中心二维码与 6 位核对码区域
    let qr_section = if let (Some(pairing), Some(qr_path)) =
        (&state.active_pairing_display, &state.pairing_qr_path)
    {
        let now = current_unix_secs();
        let rem = (pairing.expires_at - now).max(0);
        let (status_text, status_tone) = match state.pairing_state.as_ref() {
            Some(ps)
                if ps.status == PairingStatus::Paired && ps.session_approved_until.is_some() =>
            {
                ("手机已批准，正在载入资产", SemanticTone::Emerald)
            }
            Some(ps) if ps.status == PairingStatus::Paired => {
                ("已扫码，请在手机确认解锁", SemanticTone::Accent)
            }
            Some(ps) if ps.status == PairingStatus::Expired => ("二维码已过期", SemanticTone::Rose),
            Some(ps) if ps.status == PairingStatus::Revoked => ("配对已被吊销", SemanticTone::Rose),
            _ => ("等待手机扫码", SemanticTone::Amber),
        };
        let refresh_cb = std::rc::Rc::clone(&on_refresh);
        let grouped_code = format_pairing_code_grouped(&pairing.verification_code);

        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(9.0))
            // 纯白圆角底托 + 200x200 高对比矢量 SVG 二维码
            .child(
                div()
                    .w(px(200.0))
                    .h(px(200.0))
                    .p(px(12.0))
                    .rounded(px(16.0))
                    .bg(gpui::white())
                    .border_1()
                    .border_color(theme.border_hairline)
                    .shadow(glass_floating_shadow(false))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        svg()
                            .path(qr_path.clone())
                            .size(px(176.0))
                            .text_color(gpui::rgb(0x111114)),
                    ),
            )
            // 大号等宽 6 位配对核对码
            .child(
                div()
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(2.0))
                    .child(
                        div()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("手机端安全核对码"),
                    )
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .font_fallbacks(theme.fonts.mono_font_fallbacks())
                            .tabular_nums()
                            .text_size(px(24.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(theme.text_primary)
                            .child(SharedString::from(grouped_code)),
                    ),
            )
            // 倒计时胶囊 + 刷新按钮
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_center()
                    .gap(px(8.0))
                    .child(badge(
                        theme,
                        format!("{status_text} · {}", format_countdown(rem)),
                        status_tone,
                        true,
                    ))
                    .child(
                        button(
                            "home-qr-refresh",
                            theme,
                            "刷新",
                            Some(IconName::RefreshCw),
                            ButtonVariant::Ghost,
                            ButtonSize::Xs,
                            state.pairing_connecting,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                refresh_cb(w, cx);
                            },
                        ),
                    ),
            )
    } else if !server_ready {
        let srv_cb = std::rc::Rc::clone(&on_server);
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(14.0))
            .child(
                div()
                    .w(px(200.0))
                    .h(px(200.0))
                    .px(px(18.0))
                    .rounded(px(16.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.0))
                    .child(icon(IconName::QrCode, px(40.0), theme.text_muted))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.text_primary)
                            .child("尚未配置服务端地址"),
                    )
                    .child(
                        div()
                            .text_center()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("配置 Vercel 或自托管地址后自动生成配对二维码"),
                    ),
            )
            .child(
                button(
                    "home-config-server-cta",
                    theme,
                    "配置服务端地址",
                    Some(IconName::Globe),
                    ButtonVariant::Accent,
                    ButtonSize::Md,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    srv_cb(w, cx);
                }),
            )
    } else if state.pairing_connecting {
        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(12.0))
            .child(
                div()
                    .w(px(200.0))
                    .h(px(200.0))
                    .px(px(18.0))
                    .rounded(px(16.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(theme.border_hairline)
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(10.0))
                    .child(icon(IconName::RefreshCw, px(34.0), theme.accent.fg))
                    .child(
                        div()
                            .text_size(px(12.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(theme.text_primary)
                            .child("正在生成安全配对二维码..."),
                    )
                    .child(
                        div()
                            .text_center()
                            .text_size(px(11.0))
                            .text_color(theme.text_muted)
                            .child("正在与控制面协商 P-256 临时密钥"),
                    ),
            )
    } else {
        let refresh_cb = std::rc::Rc::clone(&on_refresh);
        let srv_cb = std::rc::Rc::clone(&on_server);
        let err_hint = state
            .pairing_last_error
            .clone()
            .unwrap_or_else(|| "点击生成配对二维码并开始后台轮询".to_string());

        div()
            .w_full()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .items_center()
            .gap(px(12.0))
            .child(
                div()
                    .w(px(200.0))
                    .h(px(200.0))
                    .px(px(16.0))
                    .rounded(px(16.0))
                    .bg(theme.inset_bg)
                    .border_1()
                    .border_color(if state.pairing_last_error.is_some() {
                        theme.amber.border
                    } else {
                        theme.border_hairline
                    })
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.0))
                    .child(icon(
                        if state.pairing_last_error.is_some() {
                            IconName::AlertTriangle
                        } else {
                            IconName::QrCode
                        },
                        px(34.0),
                        if state.pairing_last_error.is_some() {
                            theme.amber.fg
                        } else {
                            theme.text_muted
                        },
                    ))
                    .child(
                        div()
                            .text_center()
                            .text_size(px(11.5))
                            .text_color(theme.text_secondary)
                            .child(SharedString::from(err_hint)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(
                        button(
                            "home-qr-retry",
                            theme,
                            "生成配对二维码",
                            Some(IconName::RefreshCw),
                            ButtonVariant::Accent,
                            ButtonSize::Sm,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                refresh_cb(w, cx);
                            },
                        ),
                    )
                    .child(
                        button(
                            "home-qr-edit-srv",
                            theme,
                            "修改服务端",
                            None,
                            ButtonVariant::Secondary,
                            ButtonSize::Sm,
                            false,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            move |_, w, cx| {
                                srv_cb(w, cx);
                            },
                        ),
                    ),
            )
    };

    let srv_pill_cb = std::rc::Rc::clone(&on_server);

    // 居中悬浮 440px 液态玻璃主卡（紧凑留白，在 780x520 最小窗口下亦完整不裁切）
    let hero_card = div()
        .relative()
        .w(px(440.0))
        .max_w_full()
        .flex_shrink_0()
        .px(px(26.0))
        .py(px(18.0))
        .rounded(px(20.0))
        .bg(theme.card_bg)
        .border_1()
        .border_color(theme.border_hairline)
        .shadow(glass_floating_shadow(theme.is_dark))
        .flex()
        .flex_col()
        .items_center()
        .gap(px(12.0))
        // 顶部 1px 纯白镜面高光
        .child(
            div()
                .absolute()
                .top_0()
                .left(px(24.0))
                .right(px(24.0))
                .h(px(1.0))
                .bg(theme.specular_top),
        )
        // 标题与一行副文案
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .items_center()
                .gap(px(5.0))
                .child(
                    div()
                        .text_size(px(17.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(theme.text_primary)
                        .child("手机扫码安全配对"),
                )
                .child(
                    div()
                        .text_center()
                        .text_size(px(12.0))
                        .text_color(theme.text_muted)
                        .child("使用手机浏览器扫码，通过 Passkey 或 TOTP 授权使用 RDP"),
                ),
        )
        // 中心二维码区
        .child(qr_section)
        // 极简分隔线
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .h(px(1.0))
                .bg(theme.border_subtle),
        )
        // 底部 3 个低调快捷入口胶囊
        .child(
            div()
                .w_full()
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .gap(px(8.0))
                .child(
                    button(
                        "home-pill-totp",
                        theme,
                        "TOTP 解锁",
                        Some(IconName::Key),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_totp(w, cx)),
                )
                .child(
                    button(
                        "home-pill-local",
                        theme,
                        "本地离线库",
                        Some(IconName::HardDrive),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_local(w, cx)),
                )
                .child(
                    button(
                        "home-pill-server",
                        theme,
                        "服务端与代理",
                        Some(IconName::Globe),
                        ButtonVariant::Secondary,
                        ButtonSize::Xs,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| srv_pill_cb(w, cx)),
                ),
        );

    div()
        .id("view-pairing-home")
        .flex_1()
        .min_h_0()
        .w_full()
        .overflow_y_scroll()
        .child(
            div()
                .w_full()
                .min_h_full()
                .flex()
                .items_center()
                .justify_center()
                .p(px(16.0))
                .child(hero_card),
        )
}
