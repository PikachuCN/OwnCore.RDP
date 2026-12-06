//! 安全与配对视图：
//! - 真实 `qrcode` SVG 二维码配对（附 6 位核对码、倒计时、后台心跳轮询与信封自动解封）；
//! - 桌面端 TOTP 快速解锁（`POST /api/v1/sessions/totp-unlock`）；
//! - 云端零知识 E2EE 双向增量同步与 `409 Conflict` 三选一冲突裁决弹窗；
//! - 三运行态无缝切换（云端 2FA / 本地离线 `.ocdb` / 公共机零落地访客模式）与一键锁屏。

use std::rc::Rc;

use gpui::{
    App, Div, Entity, FontWeight, MouseButton, SharedString, Stateful, Window, div, prelude::*, px,
    svg,
};
use owncore_protocol::{PairingSessionMode, PairingStatus, VaultRuntimeMode};
use owncore_skin::{ResolvedTheme, SemanticTone};
use owncore_vault::{ConflictResolution, SyncConflict};
use uuid::Uuid;

use crate::state::{DesktopState, current_unix_secs, format_countdown};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SegmentOption, SurfacePadding, SurfaceTone, TabularNumsExt, badge,
    button, field_label, modal_shell, page_header, section_header, segmented_control, surface_card,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback};

/// 安全与配对视图回调集合。
pub struct SecurityViewCallbacks {
    pub on_switch_mode: UiCallback<VaultRuntimeMode>,
    pub on_unlock_local_vault: UiAction,
    pub on_unlock_guest: UiAction,
    pub on_lock_now: UiAction,
    pub on_set_pairing_mode: UiCallback<PairingSessionMode>,
    pub on_start_pairing: UiAction,
    pub on_close_pairing: UiAction,
    pub on_totp_unlock: UiAction,
    pub on_sync_now: UiAction,
}

/// 安全视图关联的文本输入框引用集合。
pub struct SecurityViewInputs<'a> {
    pub server_url: &'a Entity<TextInput>,
    pub local_passphrase: &'a Entity<TextInput>,
    pub totp_username: &'a Entity<TextInput>,
    pub totp_code: &'a Entity<TextInput>,
}

/// 渲染安全与配对视图。
pub fn render_security_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    inputs: SecurityViewInputs<'_>,
    cb: SecurityViewCallbacks,
) -> Stateful<Div> {
    let on_switch_mode = Rc::new(cb.on_switch_mode);
    let on_unlock_local = cb.on_unlock_local_vault;
    let on_unlock_guest = cb.on_unlock_guest;
    let on_lock = cb.on_lock_now;
    let on_set_pmode = Rc::new(cb.on_set_pairing_mode);
    let on_start_pair = cb.on_start_pairing;
    let on_close_pair = cb.on_close_pairing;
    let on_totp = cb.on_totp_unlock;
    let on_sync = cb.on_sync_now;

    let unlocked = state.vault.is_unlocked();
    let mode = state.vault.mode();

    let header = page_header(
        theme,
        "安全与两步验证配对",
        Some("云端零知识 E2EE 密文库 + 手机端 P-256 ECDH 信封授权 + 本地 Argon2id .ocdb + 公共机零落地访客模式".into()),
        Some("05".into()),
        vec![badge(
            theme,
            if unlocked { "保险库已解锁" } else { "保险库已锁定" },
            if unlocked {
                SemanticTone::Emerald
            } else {
                SemanticTone::Rose
            },
            true,
        )
        .into_any_element()],
        vec![button(
            "sec-lock-btn",
            theme,
            "立即锁定清零",
            Some(IconName::Lock),
            ButtonVariant::Danger,
            ButtonSize::Sm,
            !unlocked,
        )
        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
            if unlocked {
                on_lock(w, cx);
            }
        })
        .into_any_element()],
    );

    // 卡片 1：三运行态无缝切换 + 本地加密库 / 访客模式解锁
    let mode_cb = Rc::clone(&on_switch_mode);
    let mode_desc = match mode {
        VaultRuntimeMode::CloudSession => {
            "默认云端 2FA 内存会话模式：扫码或 TOTP 解锁后在受保护内存解密密文资产，锁定或退出立即 Zeroize。"
        }
        VaultRuntimeMode::LocalOffline => {
            "个人工作站本地离线加密库：Argon2id + AES-256-GCM 原子持久化至 ./data/vault.ocdb，断网可用且联网支持增量同步。"
        }
        VaultRuntimeMode::GuestZeroDisk => {
            "公共机零落地访客模式：严格禁用一切磁盘写入（本地库、外观设置 JSON、备份快照与壁纸导入均被硬拦截）。"
        }
    };

    let mode_card = surface_card(
        theme,
        SurfacePadding::Md,
        if matches!(mode, VaultRuntimeMode::GuestZeroDisk) {
            SurfaceTone::Warning
        } else {
            SurfaceTone::Default
        },
    )
    .gap(px(12.0))
    .child(section_header(
        theme,
        Some(IconName::HardDrive),
        "保险库运行态与快速解锁",
        Some(mode_desc.into()),
        None,
    ))
    .child(segmented_control(
        "sec-runtime-mode",
        theme,
        mode,
        vec![
            SegmentOption {
                value: VaultRuntimeMode::CloudSession,
                label: "云端 2FA 内存会话".into(),
                icon: Some(IconName::Globe),
            },
            SegmentOption {
                value: VaultRuntimeMode::LocalOffline,
                label: "本地离线 .ocdb".into(),
                icon: Some(IconName::HardDrive),
            },
            SegmentOption {
                value: VaultRuntimeMode::GuestZeroDisk,
                label: "公共机零落地访客".into(),
                icon: Some(IconName::ShieldAlert),
            },
        ],
        move |m, w, cx| mode_cb(m, w, cx),
    ))
    .child(
        div()
            .w_full()
            .flex()
            .flex_wrap()
            .items_end()
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .min_w(px(260.0))
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(
                        theme,
                        if state.local_vault_exists {
                            "本地离线加密库主口令（解锁 ./data/vault.ocdb）"
                        } else {
                            "设置本地离线加密库主口令（新建 ./data/vault.ocdb）"
                        },
                        Some("至少 6 位，内存自动 Zeroize".into()),
                    ))
                    .child(inputs.local_passphrase.clone()),
            )
            .child(
                button(
                    "sec-unlock-local",
                    theme,
                    if state.local_vault_exists {
                        "解锁本地 .ocdb"
                    } else {
                        "初始化并解锁 .ocdb"
                    },
                    Some(IconName::Unlock),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| on_unlock_local(w, cx)),
            )
            .child(
                button(
                    "sec-unlock-guest",
                    theme,
                    "一键零落地访客进入",
                    Some(IconName::Shield),
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| on_unlock_guest(w, cx)),
            ),
    );

    // 卡片 2：真实 SVG 二维码扫码配对 + 6 位核对码 + 心跳轮询
    let pmode_cb = Rc::clone(&on_set_pmode);
    let mut qr_panel = div().flex().flex_wrap().items_center().gap(px(16.0));

    if let (Some(pairing), Some(qr_path)) = (&state.active_pairing_display, &state.pairing_qr_path)
    {
        let now = current_unix_secs();
        let rem = (pairing.expires_at - now).max(0);
        let status_label = match state.pairing_state.as_ref() {
            Some(ps)
                if ps.status == PairingStatus::Paired && ps.session_approved_until.is_some() =>
            {
                ("已批准工作区会话", SemanticTone::Emerald)
            }
            Some(ps) if ps.status == PairingStatus::Paired => {
                ("已配对，等待手机批准", SemanticTone::Accent)
            }
            Some(ps) if ps.status == PairingStatus::Closed => ("配对已关闭", SemanticTone::Neutral),
            Some(ps) if ps.status == PairingStatus::Expired => ("二维码已过期", SemanticTone::Rose),
            Some(ps) if ps.status == PairingStatus::Revoked => ("配对已被吊销", SemanticTone::Rose),
            _ => ("等待手机浏览器扫码", SemanticTone::Amber),
        };

        qr_panel = qr_panel
            .child(
                // 白色圆角底衬 + 透明底黑色矢量 SVG 二维码（任意 DPI 无损清晰）
                div()
                    .w(px(196.0))
                    .h(px(196.0))
                    .p(px(12.0))
                    .rounded(px(14.0))
                    .bg(gpui::white())
                    .border_1()
                    .border_color(theme.border_strong)
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(
                        svg()
                            .path(qr_path.clone())
                            .size(px(172.0))
                            .text_color(gpui::rgb(0x111114)),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w(px(220.0))
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(badge(theme, status_label.0, status_label.1, true))
                    .child(
                        div()
                            .text_size(px(11.0))
                            .font_family(theme.fonts.mono_family.clone())
                            .text_color(theme.text_muted)
                            .child(format!(
                                "配对编号：{}",
                                pairing.pairing_id.chars().take(12).collect::<String>()
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child("6 位安全核对码（请在手机确认一致）"),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(28.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(theme.text_primary)
                                    .child(SharedString::from(pairing.verification_code.clone())),
                            ),
                    )
                    .child(
                        div()
                            .font_family(theme.fonts.mono_family.clone())
                            .tabular_nums()
                            .text_size(px(12.0))
                            .text_color(theme.text_secondary)
                            .child(format!(
                                "二维码有效期倒计时：{} · P-256 临时密钥对已就绪",
                                format_countdown(rem)
                            )),
                    )
                    .child(
                        button(
                            "sec-close-pair",
                            theme,
                            "终止本次配对",
                            Some(IconName::X),
                            ButtonVariant::Danger,
                            ButtonSize::Xs,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_close_pair(w, cx)),
                    ),
            );
    } else {
        qr_panel = qr_panel.child(
            div()
                .w_full()
                .p(px(16.0))
                .rounded(px(10.0))
                .bg(theme.inset_bg)
                .border_1()
                .border_color(theme.border_hairline)
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(icon(IconName::QrCode, px(28.0), theme.text_muted))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(theme.text_primary)
                                .child("点击下方按钮生成临时 P-256 密钥对并获取配对二维码"),
                        )
                        .child(
                            div()
                                .text_size(px(11.5))
                                .text_color(theme.text_muted)
                                .child("手机 Safari / Chrome 扫码后通过 WebAuthn Passkey 或 TOTP 批准并端到端传递密文信封"),
                        ),
                ),
        );
    }

    let pairing_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .flex_1()
        .min_w(px(400.0))
        .gap(px(12.0))
        .child(section_header(
            theme,
            Some(IconName::QrCode),
            "手机扫码两步验证配对",
            Some("零知识 P-256 ECDH + HKDF-SHA256 + AES-256-GCM 端到端信封".into()),
            None,
        ))
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(field_label(
                    theme,
                    "控制面服务端地址（Vercel / 自托管）",
                    None,
                ))
                .child(inputs.server_url.clone()),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.0))
                .child(segmented_control(
                    "sec-pair-mode",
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
                    move |m, w, cx| pmode_cb(m, w, cx),
                ))
                .child(
                    button(
                        "sec-start-pair",
                        theme,
                        "生成配对二维码",
                        Some(IconName::QrCode),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        false,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| on_start_pair(w, cx)),
                ),
        )
        .child(qr_panel);

    // 卡片 3：桌面 TOTP 快速解锁 + 云端零知识 E2EE 双向增量同步
    let dirty_count = state.vault.dirty_items().len();
    let sync_cursor = state.vault.sync_cursor();
    let can_sync =
        unlocked && state.vault.user_id().is_some() && state.vault.session_token().is_some();

    let right_col = div()
        .flex_1()
        .min_w(px(340.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .child(
            surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
                .gap(px(10.0))
                .child(section_header(
                    theme,
                    Some(IconName::Key),
                    "桌面端 TOTP 动态码快速解锁",
                    Some("已绑定账号可直接输入 RFC 6238 6 位动态码换取短期桌面会话令牌".into()),
                    None,
                ))
                .child(
                    div()
                        .flex()
                        .gap(px(8.0))
                        .child(
                            div()
                                .flex_1()
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(field_label(theme, "账号用户名", None))
                                .child(inputs.totp_username.clone()),
                        )
                        .child(
                            div()
                                .w(px(150.0))
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .child(field_label(theme, "6 位 TOTP 码", None))
                                .child(inputs.totp_code.clone()),
                        ),
                )
                .child(
                    div().flex().justify_end().child(
                        button(
                            "sec-totp-unlock",
                            theme,
                            "TOTP 验证解锁",
                            Some(IconName::ShieldCheck),
                            ButtonVariant::Primary,
                            ButtonSize::Sm,
                            false,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| on_totp(w, cx)),
                    ),
                ),
        )
        .child(
            surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
                .gap(px(10.0))
                .child(section_header(
                    theme,
                    Some(IconName::RefreshCw),
                    "云端零知识 E2EE 增量同步",
                    Some("AES-256-GCM + AAD 绑定版本乐观锁，409 冲突三选一安全合并".into()),
                    Some({
                        let sync_busy = state.sync_busy;
                        button(
                            "sec-sync-now",
                            theme,
                            if sync_busy {
                                "同步中..."
                            } else {
                                "立即双向同步"
                            },
                            Some(IconName::RefreshCw),
                            ButtonVariant::Accent,
                            ButtonSize::Xs,
                            !can_sync || sync_busy,
                        )
                        .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                            if can_sync && !sync_busy {
                                on_sync(w, cx);
                            }
                        })
                        .into_any_element()
                    }),
                ))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.0))
                        .child(badge(
                            theme,
                            format!("同步游标 #{sync_cursor}"),
                            SemanticTone::Neutral,
                            false,
                        ))
                        .child(badge(
                            theme,
                            format!("待推送本地变更 {dirty_count}"),
                            if dirty_count > 0 {
                                SemanticTone::Amber
                            } else {
                                SemanticTone::Emerald
                            },
                            true,
                        ))
                        .when(!state.sync_conflicts.is_empty(), |el| {
                            el.child(badge(
                                theme,
                                format!("待解决冲突 {}", state.sync_conflicts.len()),
                                SemanticTone::Rose,
                                true,
                            ))
                        }),
                )
                .when_some(state.last_sync_note.clone(), |el, note| {
                    el.child(
                        div()
                            .text_size(px(11.5))
                            .text_color(theme.text_muted)
                            .child(SharedString::from(note)),
                    )
                }),
        );

    div()
        .id("view-security")
        .size_full()
        .overflow_y_scroll()
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(header)
        .child(mode_card)
        .child(
            div()
                .w_full()
                .flex()
                .flex_wrap()
                .gap(px(12.0))
                .child(pairing_card)
                .child(right_col),
        )
}

/// 渲染云端同步 `409 Conflict` 三选一冲突裁决弹窗。
pub fn render_sync_conflict_modal(
    theme: &ResolvedTheme,
    conflicts: &[SyncConflict],
    on_resolve: impl Fn(Uuid, ConflictResolution, &mut Window, &mut App) + Clone + 'static,
    on_close: impl Fn(&mut Window, &mut App) + Clone + 'static,
) -> Stateful<Div> {
    let mut rows = div().flex().flex_col().gap(px(10.0));
    for (idx, c) in conflicts.iter().enumerate() {
        let cid = c.id;
        let cb_local = on_resolve.clone();
        let cb_remote = on_resolve.clone();
        let cb_both = on_resolve.clone();

        rows = rows.child(
            div()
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
                                .font_weight(FontWeight::SEMIBOLD)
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
        px(620.0),
        "云端零知识同步冲突解决（HTTP 409）",
        Some("服务端密文已使用内存 VMK 解密，请逐条选择合并策略，确保零数据丢失".into()),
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
