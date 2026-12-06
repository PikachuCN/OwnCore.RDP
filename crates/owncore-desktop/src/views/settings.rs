//! 系统设置视图：
//! - 外观预览卡（一键唤起右侧 416px 外观与皮肤工坊）；
//! - 全局默认 RDP 参数（分辨率 / 色深 / DPI / NLA / 剪贴板 / 自动重连 / 智能缩放 / 动态分辨率）；
//! - 自定义列管理（内置与自定义列显隐、新建自定义列、删除自定义列、重置默认列）；
//! - 闲置自动锁屏与窗口关闭行为（询问 / 最小化到托盘 / 直接退出）；
//! - 加密备份（`.ocbackup` 导出还原、脱敏 CSV 导出）与去重快照列表管理（访客模式硬阻断写盘）。

use std::rc::Rc;

use gpui::{Div, Entity, FontWeight, MouseButton, SharedString, Stateful, div, prelude::*, px};
use owncore_protocol::{ColorDepth, RdpOptions, VaultRuntimeMode};
use owncore_skin::{ResolvedTheme, SemanticTone};
use uuid::Uuid;

use crate::platform::CloseBehavior;
use crate::state::{DesktopState, format_unix_ts};
use crate::ui::icons::{IconName, icon};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SegmentOption, SurfacePadding, SurfaceTone, TabularNumsExt, badge,
    button, field_label, page_header, section_header, segmented_control, setting_row, surface_card,
    toggle_switch,
};
use crate::ui::text_input::TextInput;
use crate::ui::{UiAction, UiCallback};

/// 系统设置交互回调集合。
pub struct SettingsViewCallbacks {
    pub on_open_studio: UiAction,
    pub on_set_close_behavior: UiCallback<CloseBehavior>,
    pub on_update_rdp_defaults: UiCallback<RdpOptions>,
    pub on_set_idle_lock_secs: UiCallback<u32>,
    pub on_set_privacy_default: UiCallback<bool>,
    pub on_toggle_column_visible: UiCallback<Uuid>,
    pub on_add_custom_column: UiAction,
    pub on_delete_column: UiCallback<Uuid>,
    pub on_reset_columns: UiAction,
    pub on_create_snapshot: UiAction,
    pub on_export_ocbackup: UiAction,
    pub on_restore_ocbackup_file: UiAction,
    pub on_export_redacted_csv: UiAction,
    pub on_restore_snapshot: UiCallback<std::path::PathBuf>,
    pub on_delete_snapshot: UiCallback<std::path::PathBuf>,
}

/// 渲染系统设置视图。
pub fn render_settings_view(
    theme: &ResolvedTheme,
    state: &DesktopState,
    new_col_name_input: &Entity<TextInput>,
    backup_passphrase_input: &Entity<TextInput>,
    cb: SettingsViewCallbacks,
) -> Stateful<Div> {
    let unlocked = state.vault.is_unlocked();
    let is_guest = matches!(state.vault.mode(), VaultRuntimeMode::GuestZeroDisk);
    let settings = state.vault.settings().cloned().unwrap_or_default();
    let rdp = settings.default_rdp_options.clone();

    let on_open_studio = cb.on_open_studio;
    let on_close_beh = Rc::new(cb.on_set_close_behavior);
    let on_rdp = Rc::new(cb.on_update_rdp_defaults);
    let on_idle = Rc::new(cb.on_set_idle_lock_secs);
    let on_priv_def = cb.on_set_privacy_default;
    let on_col_vis = Rc::new(cb.on_toggle_column_visible);
    let on_add_col = cb.on_add_custom_column;
    let on_del_col = Rc::new(cb.on_delete_column);
    let on_reset_cols = cb.on_reset_columns;
    let on_snap = cb.on_create_snapshot;
    let on_exp_bak = cb.on_export_ocbackup;
    let on_imp_bak = cb.on_restore_ocbackup_file;
    let on_exp_csv = cb.on_export_redacted_csv;
    let on_rest_snap = Rc::new(cb.on_restore_snapshot);
    let on_del_snap = Rc::new(cb.on_delete_snapshot);

    let header = page_header(
        theme,
        "系统设置与备份管理",
        Some("配置外观皮肤、全局默认 RDP 选项、自定义表格列、闲置锁屏与加密快照备份".into()),
        Some("06".into()),
        vec![],
        vec![],
    );

    // 卡片 1：外观预览卡（一键唤起右侧 416px 外观与皮肤工坊）
    let appearance_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Accent)
        .gap(px(10.0))
        .child(section_header(
            theme,
            Some(IconName::Palette),
            "液态玻璃外观与皮肤插件工坊",
            Some(
                format!(
                    "当前皮肤：{} · 窗体材质：{} · 模糊 {}px / 遮罩 {}% / 通透度 {}%",
                    state.appearance.active_skin_id,
                    state.appearance.window_material.label_zh(),
                    state.appearance.glass.wallpaper_blur_px,
                    state.appearance.glass.scrim_opacity,
                    state.appearance.glass.glass_transparency,
                )
                .into(),
            ),
            Some(
                button(
                    "settings-open-studio",
                    theme,
                    "打开外观与皮肤工坊",
                    Some(IconName::Sparkles),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| on_open_studio(w, cx))
                .into_any_element(),
            ),
        ));

    // 卡片 2：关闭行为与闲置自动锁屏
    let close_cb = Rc::clone(&on_close_beh);
    let idle_cb = Rc::clone(&on_idle);
    let priv_def = settings.privacy_mode_default;

    let behavior_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(4.0))
        .child(section_header(
            theme,
            Some(IconName::Shield),
            "窗口关闭与安全锁屏策略",
            Some("通过 Win32 GetLastInputInfo 精确监测键鼠空闲时长，超时自动调用 VaultManager::lock() 清零内存".into()),
            None,
        ))
        .child(setting_row(
            theme,
            "主窗口关闭行为",
            Some("可选择每次询问、隐藏到系统托盘后台保活，或直接断开全部会话退出".into()),
            segmented_control(
                "set-close-beh",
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
                move |b, w, cx| close_cb(b, w, cx),
            )
            .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "系统空闲自动锁定保险库",
            Some("键鼠无操作超过阈值后立即清零内存中所有密钥与凭据".into()),
            segmented_control(
                "set-idle-lock",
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
                        label: "5 分钟".into(),
                        icon: None,
                    },
                    SegmentOption {
                        value: 900u32,
                        label: "15 分钟".into(),
                        icon: None,
                    },
                    SegmentOption {
                        value: 1800u32,
                        label: "30 分钟".into(),
                        icon: None,
                    },
                ],
                move |secs, w, cx| {
                    if unlocked {
                        idle_cb(secs, w, cx);
                    }
                },
            )
            .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "启动默认开启隐私脱敏模式",
            Some("适合投屏演示或公共场合，自动遮蔽 IP、域名、端口与用户名".into()),
            toggle_switch("set-priv-def", theme, priv_def, !unlocked)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if unlocked {
                        on_priv_def(!priv_def, w, cx);
                    }
                })
                .into_any_element(),
            false,
        ));

    // 卡片 3：全局默认 RDP 连接参数
    let rdp_res = Rc::clone(&on_rdp);
    let rdp_bpp = Rc::clone(&on_rdp);
    let rdp_dpi = Rc::clone(&on_rdp);
    let rdp_clip = Rc::clone(&on_rdp);
    let rdp_nla = Rc::clone(&on_rdp);
    let rdp_reconn = Rc::clone(&on_rdp);
    let rdp_smart = Rc::clone(&on_rdp);
    let rdp_dyn = Rc::clone(&on_rdp);

    let r1 = rdp.clone();
    let r2 = rdp.clone();
    let r3 = rdp.clone();
    let r4 = rdp.clone();
    let r5 = rdp.clone();
    let r6 = rdp.clone();
    let r7 = rdp.clone();
    let r8 = rdp.clone();

    let res_preset: u16 = rdp.width;
    let rdp_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(4.0))
        .child(section_header(
            theme,
            Some(IconName::Monitor),
            "全局默认 RDP 参数（主机未覆盖时自动继承）",
            Some("纯 Rust IronRDP 引擎参数：支持 CredSSP/NLA、双向文本剪贴板与 DISPLAYCONTROL 动态分辨率".into()),
            None,
        ))
        .child(setting_row(
            theme,
            "默认桌面分辨率",
            Some("0x0（自动）表示自动适配工作台窗口尺寸".into()),
            segmented_control(
                "set-rdp-res",
                theme,
                res_preset,
                vec![
                    SegmentOption { value: 0u16, label: "自动".into(), icon: None },
                    SegmentOption { value: 1280u16, label: "1280x720".into(), icon: None },
                    SegmentOption { value: 1920u16, label: "1920x1080".into(), icon: None },
                    SegmentOption { value: 2560u16, label: "2560x1440".into(), icon: None },
                ],
                move |w_px, w, cx| {
                    if unlocked {
                        let mut next = r1.clone();
                        next.width = w_px;
                        next.height = match w_px {
                            0 => 0,
                            1280 => 720,
                            1920 => 1080,
                            2560 => 1440,
                            _ => 720,
                        };
                        rdp_res(next, w, cx);
                    }
                },
            )
            .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "默认色彩深度与远程 DPI 缩放",
            Some("32 位真彩提供最佳清晰度；DPI 缩放范围 100%~200%".into()),
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(segmented_control(
                    "set-rdp-bpp",
                    theme,
                    rdp.color_depth,
                    vec![
                        SegmentOption { value: ColorDepth::Bpp16, label: "16位".into(), icon: None },
                        SegmentOption { value: ColorDepth::Bpp24, label: "24位".into(), icon: None },
                        SegmentOption { value: ColorDepth::Bpp32, label: "32位".into(), icon: None },
                    ],
                    move |bpp, w, cx| {
                        if unlocked {
                            let mut next = r2.clone();
                            next.color_depth = bpp;
                            rdp_bpp(next, w, cx);
                        }
                    },
                ))
                .child(segmented_control(
                    "set-rdp-dpi",
                    theme,
                    rdp.desktop_scale_factor,
                    vec![
                        SegmentOption { value: 100u16, label: "100%".into(), icon: None },
                        SegmentOption { value: 125u16, label: "125%".into(), icon: None },
                        SegmentOption { value: 150u16, label: "150%".into(), icon: None },
                    ],
                    move |dpi, w, cx| {
                        if unlocked {
                            let mut next = r3.clone();
                            next.desktop_scale_factor = dpi;
                            rdp_dpi(next, w, cx);
                        }
                    },
                ))
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "强制网络级别身份验证（CredSSP / NLA）",
            Some("关闭纯 TLS 降级回退，防止中间人绕过预认证".into()),
            toggle_switch("set-rdp-nla", theme, rdp.enable_nla, !unlocked)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if unlocked {
                        let mut next = r4.clone();
                        next.enable_nla = !next.enable_nla;
                        rdp_nla(next, w, cx);
                    }
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "启用双向文本剪贴板同步（CLIPRDR）",
            Some("自动在本机与远端桌面间同步纯文本剪贴板".into()),
            toggle_switch("set-rdp-clip", theme, rdp.redirect_clipboard, !unlocked)
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if unlocked {
                        let mut next = r5.clone();
                        next.redirect_clipboard = !next.redirect_clipboard;
                        rdp_clip(next, w, cx);
                    }
                })
                .into_any_element(),
            true,
        ))
        .child(setting_row(
            theme,
            "断线指数退避自动重连 / 智能缩放 / 动态分辨率",
            Some("网络抖动时自动按钉扎证书安全重连；窗口缩放时自适应画面".into()),
            div()
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(div().text_size(px(11.5)).text_color(theme.text_muted).child("自动重连"))
                        .child(
                            toggle_switch("set-rdp-reconn", theme, rdp.auto_reconnect, !unlocked)
                                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                    if unlocked {
                                        let mut next = r6.clone();
                                        next.auto_reconnect = !next.auto_reconnect;
                                        rdp_reconn(next, w, cx);
                                    }
                                }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(div().text_size(px(11.5)).text_color(theme.text_muted).child("智能缩放"))
                        .child(
                            toggle_switch("set-rdp-smart", theme, rdp.smart_sizing, !unlocked)
                                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                    if unlocked {
                                        let mut next = r7.clone();
                                        next.smart_sizing = !next.smart_sizing;
                                        rdp_smart(next, w, cx);
                                    }
                                }),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(5.0))
                        .child(div().text_size(px(11.5)).text_color(theme.text_muted).child("动态分辨率"))
                        .child(
                            toggle_switch("set-rdp-dyn", theme, rdp.dynamic_resolution, !unlocked)
                                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                    if unlocked {
                                        let mut next = r8.clone();
                                        next.dynamic_resolution = !next.dynamic_resolution;
                                        rdp_dyn(next, w, cx);
                                    }
                                }),
                        ),
                )
                .into_any_element(),
            false,
        ));

    // 卡片 4：自定义列管理
    let columns = state.vault.columns().unwrap_or(&[]).to_vec();
    let mut col_chips = div().flex().flex_wrap().gap(px(6.0));
    for (idx, col) in columns.iter().enumerate() {
        let cid = col.id;
        let vis = col.visible;
        let is_custom = col.built_in_kind.is_none();
        let cb_v = Rc::clone(&on_col_vis);
        let cb_d = Rc::clone(&on_del_col);

        col_chips = col_chips.child(
            div()
                .id(("set-col-chip", idx))
                .px(px(9.0))
                .py(px(5.0))
                .rounded(px(8.0))
                .bg(if vis {
                    theme.row_selected
                } else {
                    theme.inset_bg
                })
                .border_1()
                .border_color(if vis {
                    theme.accent.border
                } else {
                    theme.border_hairline
                })
                .flex()
                .items_center()
                .gap(px(6.0))
                .cursor_pointer()
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if unlocked {
                        cb_v(cid, w, cx);
                    }
                })
                .child(icon(
                    if vis { IconName::Eye } else { IconName::EyeOff },
                    px(12.0),
                    if vis {
                        theme.accent.fg
                    } else {
                        theme.text_muted
                    },
                ))
                .child(
                    div()
                        .text_size(px(12.0))
                        .text_color(theme.text_primary)
                        .child(SharedString::from(col.name.clone())),
                )
                .when(is_custom, |el| {
                    el.child(
                        div()
                            .id(("set-col-del", idx))
                            .p(px(2.0))
                            .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                                cx.stop_propagation();
                                cb_d(cid, w, cx);
                            })
                            .child(icon(IconName::Trash2, px(11.0), theme.rose.fg)),
                    )
                }),
        );
    }

    let columns_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(10.0))
        .child(section_header(
            theme,
            Some(IconName::Columns),
            "服务器表格列与自定义列管理",
            Some("点击切换显示/隐藏；支持新增自定义列（如资产编号、机房、云控制台 URL）".into()),
            Some(
                button(
                    "set-reset-cols",
                    theme,
                    "恢复默认列",
                    Some(IconName::RotateCcw),
                    ButtonVariant::Ghost,
                    ButtonSize::Xs,
                    !unlocked,
                )
                .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                    if unlocked {
                        on_reset_cols(w, cx);
                    }
                })
                .into_any_element(),
            ),
        ))
        .child(col_chips)
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(div().w(px(240.0)).child(new_col_name_input.clone()))
                .child(
                    button(
                        "set-add-col",
                        theme,
                        "添加自定义列",
                        Some(IconName::Plus),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        !unlocked,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if unlocked {
                            on_add_col(w, cx);
                        }
                    }),
                ),
        );

    // 卡片 5：加密备份与自动去重快照管理器
    let mut snap_rows = div().flex().flex_col().gap(px(6.0));
    if state.backup_snapshots.is_empty() {
        snap_rows = snap_rows.child(
            div()
                .py(px(10.0))
                .text_size(px(12.0))
                .text_color(theme.text_muted)
                .child("当前 ./data/backups 目录中尚无加密快照。输入口令后点击「立即生成去重快照」创建首份备份。"),
        );
    } else {
        for (idx, snap) in state.backup_snapshots.iter().take(12).enumerate() {
            let p_rest = snap.file_path.clone();
            let p_del = snap.file_path.clone();
            let cb_r = Rc::clone(&on_rest_snap);
            let cb_d = Rc::clone(&on_del_snap);

            snap_rows = snap_rows.child(
                div()
                    .id(("snap-row", idx))
                    .w_full()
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
                            .flex()
                            .flex_col()
                            .gap(px(2.0))
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(theme.text_primary)
                                    .child(SharedString::from(format!(
                                        "{} · {}",
                                        format_unix_ts(snap.created_at),
                                        snap.file_name
                                    ))),
                            )
                            .child(
                                div()
                                    .font_family(theme.fonts.mono_family.clone())
                                    .tabular_nums()
                                    .text_size(px(11.0))
                                    .text_color(theme.text_muted)
                                    .child(SharedString::from(format!(
                                        "{} 主机 / {} 分组 / {} 代理 · {} B · SHA-256 {}",
                                        snap.host_count,
                                        snap.group_count,
                                        snap.proxy_count,
                                        snap.file_size_bytes,
                                        &snap.content_sha256[..snap.content_sha256.len().min(12)]
                                    ))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(5.0))
                            .child(
                                button(
                                    ("snap-rest", idx),
                                    theme,
                                    "一键还原",
                                    Some(IconName::RotateCcw),
                                    ButtonVariant::Secondary,
                                    ButtonSize::Xs,
                                    !unlocked,
                                )
                                .on_mouse_down(
                                    MouseButton::Left,
                                    move |_, w, cx| {
                                        if unlocked {
                                            cb_r(p_rest.clone(), w, cx);
                                        }
                                    },
                                ),
                            )
                            .child(
                                button(
                                    ("snap-del", idx),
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

    let backup_card = surface_card(theme, SurfacePadding::Md, SurfaceTone::Default)
        .gap(px(12.0))
        .child(section_header(
            theme,
            Some(IconName::HardDrive),
            "加密备份包（.ocbackup）与自动去重快照",
            Some(
                "SHA-256 变更去重写入 ./data/backups（默认保留 30 份），公共机访客模式严禁写盘"
                    .into(),
            ),
            is_guest.then(|| {
                badge(theme, "访客零落地模式已禁用写盘", SemanticTone::Amber, true)
                    .into_any_element()
            }),
        ))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_end()
                .gap(px(8.0))
                .child(
                    div()
                        .w(px(260.0))
                        .flex()
                        .flex_col()
                        .gap(px(3.0))
                        .child(field_label(theme, "备份加解密口令", None))
                        .child(backup_passphrase_input.clone()),
                )
                .child(
                    button(
                        "bak-create-snap",
                        theme,
                        "生成去重快照",
                        Some(IconName::Sparkles),
                        ButtonVariant::Accent,
                        ButtonSize::Sm,
                        !unlocked || is_guest,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if unlocked && !is_guest {
                            on_snap(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "bak-export-oc",
                        theme,
                        "导出 .ocbackup",
                        Some(IconName::Download),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        !unlocked || is_guest,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if unlocked && !is_guest {
                            on_exp_bak(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "bak-restore-oc",
                        theme,
                        "导入还原 .ocbackup",
                        Some(IconName::Upload),
                        ButtonVariant::Secondary,
                        ButtonSize::Sm,
                        !unlocked,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if unlocked {
                            on_imp_bak(w, cx);
                        }
                    }),
                )
                .child(
                    button(
                        "bak-export-csv",
                        theme,
                        "导出脱敏 CSV",
                        Some(IconName::Columns),
                        ButtonVariant::Ghost,
                        ButtonSize::Sm,
                        !unlocked || is_guest,
                    )
                    .on_mouse_down(MouseButton::Left, move |_, w, cx| {
                        if unlocked && !is_guest {
                            on_exp_csv(w, cx);
                        }
                    }),
                ),
        )
        .child(snap_rows);

    div()
        .id("view-settings")
        .size_full()
        .overflow_y_scroll()
        .p(px(20.0))
        .flex()
        .flex_col()
        .gap(px(16.0))
        .child(header)
        .child(appearance_card)
        .child(behavior_card)
        .child(rdp_card)
        .child(columns_card)
        .child(backup_card)
}
