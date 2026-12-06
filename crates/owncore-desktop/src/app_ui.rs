//! `OwnCoreApp` 精简双态 UI 渲染与二级菜单/弹窗事件接线模块：
//! - 状态 A：正中悬浮 `440px` 液态玻璃二维码配对主卡；
//! - 状态 B：RemoteDesktopManager 极简服务器列表 + 高不透明度 `0.97` 下拉二级菜单；
//! - 原生多会话控制台：40px 顶栏 + 多屏排列 + 折叠群控条 + 液态玻璃原生会话卡片网格；
//! - 严格保留全部安全不变量（强审批/PhoneVault 拦截、GuestZeroDisk 防写盘与 TOCTOU、敏感输入框零化）。

use super::*;

impl OwnCoreApp {
    /// 渲染所有展开态的下拉二级菜单（全窗点击空白即关闭，面板强制 >= 0.97 零透字）。
    fn render_open_dropdown(
        &self,
        theme: &ResolvedTheme,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        if self.state.open_menu == ToolbarMenu::None {
            return None;
        }
        let me = cx.entity().clone();
        let unlocked = self.state.vault.is_unlocked();

        let (top_px, left_opt, right_opt, panel) = match self.state.open_menu {
            ToolbarMenu::None => return None,
            ToolbarMenu::TopMenu => {
                let mut p = div();
                if !unlocked {
                    p = p
                        .child(self.menu_modal_item(
                            "top-m-srv",
                            theme,
                            IconName::Globe,
                            "服务端与控制面代理",
                            None,
                            SecondaryModal::ServerAndProxy,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-totp",
                            theme,
                            IconName::Key,
                            "TOTP 动态码解锁",
                            None,
                            SecondaryModal::TotpUnlock,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-local",
                            theme,
                            IconName::HardDrive,
                            "本地离线加密库 (.ocdb)",
                            None,
                            SecondaryModal::LocalVault,
                            &me,
                        ))
                        .child(dropdown_item(
                            "top-m-guest",
                            theme,
                            IconName::Shield,
                            "公共机零落地访客模式",
                            None,
                            false,
                            false,
                            {
                                let e = me.clone();
                                move |_w, cx| {
                                    e.update(cx, |this, cx| {
                                        this.state.open_menu = ToolbarMenu::None;
                                        this.state
                                            .switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
                                        this.maybe_auto_probe_visible_hosts_on_unlock();
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(dropdown_divider(theme))
                        .child(self.menu_modal_item(
                            "top-m-appear",
                            theme,
                            IconName::Palette,
                            "外观与液态玻璃皮肤",
                            None,
                            SecondaryModal::Appearance,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-logs",
                            theme,
                            IconName::ScrollText,
                            "运行日志",
                            Some(self.state.log_store.len().to_string().into()),
                            SecondaryModal::Logs,
                            &me,
                        ));
                } else {
                    p = p
                        .child(self.menu_modal_item(
                            "top-m-appear-u",
                            theme,
                            IconName::Palette,
                            "外观与液态玻璃皮肤",
                            None,
                            SecondaryModal::Appearance,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-proxies-u",
                            theme,
                            IconName::Network,
                            "代理服务器与控制面代理",
                            None,
                            SecondaryModal::Proxies,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-settings-u",
                            theme,
                            IconName::Settings,
                            "系统设置",
                            None,
                            SecondaryModal::SystemSettings,
                            &me,
                        ))
                        .child(self.menu_modal_item(
                            "top-m-logs-u",
                            theme,
                            IconName::ScrollText,
                            "运行日志",
                            Some(self.state.log_store.len().to_string().into()),
                            SecondaryModal::Logs,
                            &me,
                        ))
                        .child(dropdown_item(
                            "top-m-privacy-u",
                            theme,
                            if self.state.privacy_mode {
                                IconName::EyeOff
                            } else {
                                IconName::Eye
                            },
                            "隐私脱敏模式",
                            Some(
                                if self.state.privacy_mode {
                                    "已开"
                                } else {
                                    "已关"
                                }
                                .into(),
                            ),
                            false,
                            self.state.privacy_mode,
                            {
                                let e = me.clone();
                                move |_w, cx| {
                                    e.update(cx, |this, cx| {
                                        this.state.open_menu = ToolbarMenu::None;
                                        this.state.privacy_mode = !this.state.privacy_mode;
                                        cx.notify();
                                    });
                                }
                            },
                        ))
                        .child(self.menu_modal_item(
                            "top-m-pair-u",
                            theme,
                            IconName::QrCode,
                            "二维码配对 / 切换运行模式",
                            None,
                            SecondaryModal::PairingAndMode,
                            &me,
                        ))
                        .child(dropdown_divider(theme))
                        .child(dropdown_item(
                            "top-m-lock-u",
                            theme,
                            IconName::Lock,
                            "立即锁定保险库",
                            Some("Ctrl+Shift+L".into()),
                            true,
                            false,
                            {
                                let e = me.clone();
                                move |_w, cx| {
                                    e.update(cx, |this, cx| {
                                        this.lock_vault_now("已从顶栏菜单手动锁定保险库", cx);
                                        cx.notify();
                                    });
                                }
                            },
                        ));
                }
                (
                    px(44.0),
                    None,
                    Some(px(14.0)),
                    dropdown_panel("menu-top-panel", theme, px(228.0), p),
                )
            }
            ToolbarMenu::GroupFilter => {
                let all_hosts = self.state.vault.hosts_sorted().unwrap_or_default();
                let ungrouped_cnt = all_hosts.iter().filter(|h| h.group_id.is_none()).count();
                let mut groups: Vec<GroupEntry> = self
                    .state
                    .vault
                    .groups()
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                groups.sort_by_key(|g| (g.sort_order, g.name.clone()));

                let mut p = div()
                    .child(dropdown_item(
                        "gf-all",
                        theme,
                        IconName::Layers,
                        "全部分组",
                        Some(all_hosts.len().to_string().into()),
                        false,
                        self.state.group_filter == GroupFilter::All,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.group_filter = GroupFilter::All;
                                    this.state.open_menu = ToolbarMenu::None;
                                    cx.notify();
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "gf-ungrouped",
                        theme,
                        IconName::Folder,
                        "未分组",
                        Some(ungrouped_cnt.to_string().into()),
                        false,
                        self.state.group_filter == GroupFilter::Ungrouped,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.group_filter = GroupFilter::Ungrouped;
                                    this.state.open_menu = ToolbarMenu::None;
                                    cx.notify();
                                });
                            }
                        },
                    ));

                for (idx, g) in groups.iter().enumerate() {
                    let gid = g.id;
                    let cnt = all_hosts.iter().filter(|h| h.group_id == Some(gid)).count();
                    let e = me.clone();
                    p = p.child(dropdown_item(
                        ("gf-custom", idx),
                        theme,
                        IconName::Folder,
                        g.name.clone(),
                        Some(cnt.to_string().into()),
                        false,
                        self.state.group_filter == GroupFilter::Group(gid),
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.group_filter = GroupFilter::Group(gid);
                                this.state.open_menu = ToolbarMenu::None;
                                cx.notify();
                            });
                        },
                    ));
                }

                p = p.child(dropdown_divider(theme)).child(self.menu_modal_item(
                    "gf-manage",
                    theme,
                    IconName::FolderPlus,
                    "管理分组...",
                    None,
                    SecondaryModal::Groups,
                    &me,
                ));

                (
                    px(96.0),
                    Some(px(460.0)),
                    None,
                    dropdown_panel("menu-group-filter", theme, px(210.0), p),
                )
            }
            ToolbarMenu::SessionsMenu => {
                let p = div()
                    .child(dropdown_item(
                        "sm-enter",
                        theme,
                        IconName::Monitor,
                        "进入原生会话控制台",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.state.refresh_monitors();
                                    this.state.in_session_workspace = true;
                                    cx.notify();
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-mini-dock",
                        theme,
                        IconName::Sliders,
                        "切换至置顶迷你总控条",
                        None,
                        false,
                        self.state.mini_dock_open,
                        {
                            let e = me.clone();
                            move |w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.open_mini_dock(w, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_divider(theme))
                    .child(dropdown_item(
                        "sm-square-grid",
                        theme,
                        IconName::Grid,
                        "方格微窗排列（10 窗推荐）",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(WindowArrangeMode::SquareGrid, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-focus-strip",
                        theme,
                        IconName::Columns,
                        "1 主大窗 + 小方窗",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(
                                        WindowArrangeMode::FocusAndStrip,
                                        cx,
                                    );
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-tile",
                        theme,
                        IconName::LayoutGrid,
                        "网格平铺原生窗口",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(WindowArrangeMode::Grid, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-horiz",
                        theme,
                        IconName::Columns,
                        "水平并排原生窗口",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(WindowArrangeMode::Horizontal, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-vert",
                        theme,
                        IconName::Grid,
                        "垂直堆叠原生窗口",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(WindowArrangeMode::Vertical, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-cascade",
                        theme,
                        IconName::Layers,
                        "层叠原生窗口",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.arrange_native_windows(WindowArrangeMode::Cascade, cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-min-all",
                        theme,
                        IconName::Minus,
                        "全部最小化",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.minimize_all_native_windows(cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_item(
                        "sm-restore-all",
                        theme,
                        IconName::Maximize2,
                        "全部还原",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.restore_all_native_windows(cx);
                                });
                            }
                        },
                    ))
                    .child(dropdown_divider(theme))
                    .child(dropdown_item(
                        "sm-disc-all",
                        theme,
                        IconName::X,
                        "断开全部会话",
                        None,
                        true,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.disconnect_all_sessions(cx);
                                });
                            }
                        },
                    ));

                (
                    px(96.0),
                    None,
                    Some(px(92.0)),
                    dropdown_panel("menu-sessions-panel", theme, px(210.0), p),
                )
            }
            ToolbarMenu::MonitorSelect => {
                let mut p = div().child(dropdown_item(
                    "mon-auto",
                    theme,
                    IconName::Monitor,
                    "当前主显示器（自动）",
                    None,
                    false,
                    self.state.selected_monitor_index.is_none(),
                    {
                        let e = me.clone();
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.selected_monitor_index = None;
                                this.state.open_menu = ToolbarMenu::None;
                                cx.notify();
                            });
                        }
                    },
                ));

                for mon in &self.state.monitors {
                    let idx = mon.index;
                    let e = me.clone();
                    let title = if mon.is_primary {
                        format!("显示器 {}（主屏）", idx + 1)
                    } else {
                        format!("显示器 {}", idx + 1)
                    };
                    let dim = format!("{}x{}", mon.bounds.width(), mon.bounds.height());
                    p = p.child(dropdown_item(
                        ("mon-item", idx),
                        theme,
                        IconName::Monitor,
                        title,
                        Some(dim.into()),
                        false,
                        self.state.selected_monitor_index == Some(idx),
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.selected_monitor_index = Some(idx);
                                this.state.open_menu = ToolbarMenu::None;
                                cx.notify();
                            });
                        },
                    ));
                }

                p = p.child(dropdown_divider(theme)).child(dropdown_item(
                    "mon-refresh",
                    theme,
                    IconName::RefreshCw,
                    "刷新显示器列表",
                    None,
                    false,
                    false,
                    {
                        let e = me.clone();
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.refresh_monitors();
                                this.state.open_menu = ToolbarMenu::None;
                                cx.notify();
                            });
                        }
                    },
                ));

                (
                    px(84.0),
                    Some(px(108.0)),
                    None,
                    dropdown_panel("menu-monitor-panel", theme, px(244.0), p),
                )
            }
            ToolbarMenu::MoreMenu => {
                let sync_badge: Option<SharedString> = if !self.state.sync_conflicts.is_empty() {
                    Some(format!("{} 冲突", self.state.sync_conflicts.len()).into())
                } else if self.state.sync_busy {
                    Some("同步中".into())
                } else {
                    None
                };

                let p = div()
                    .child(self.menu_modal_item(
                        "more-groups",
                        theme,
                        IconName::Folder,
                        "分组管理",
                        None,
                        SecondaryModal::Groups,
                        &me,
                    ))
                    .child(self.menu_modal_item(
                        "more-columns",
                        theme,
                        IconName::Columns,
                        "自定义列管理",
                        None,
                        SecondaryModal::CustomColumns,
                        &me,
                    ))
                    .child(dropdown_item(
                        "more-import",
                        theme,
                        IconName::Upload,
                        "批量导入（正则 / CSV / .rdp）",
                        None,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |w, cx| {
                                e.update(cx, |this, cx| this.open_import_modal(w, cx));
                            }
                        },
                    ))
                    .child(self.menu_modal_item(
                        "more-proxies",
                        theme,
                        IconName::Network,
                        "代理服务器与控制面代理",
                        None,
                        SecondaryModal::Proxies,
                        &me,
                    ))
                    .child(dropdown_divider(theme))
                    .child(self.menu_modal_item(
                        "more-appearance",
                        theme,
                        IconName::Palette,
                        "外观与液态玻璃皮肤",
                        None,
                        SecondaryModal::Appearance,
                        &me,
                    ))
                    .child(self.menu_modal_item(
                        "more-backups",
                        theme,
                        IconName::HardDrive,
                        "加密备份与快照还原",
                        None,
                        SecondaryModal::Backups,
                        &me,
                    ))
                    .child(self.menu_modal_item(
                        "more-settings",
                        theme,
                        IconName::Settings,
                        "系统设置（RDP / 锁屏 / 托盘）",
                        None,
                        SecondaryModal::SystemSettings,
                        &me,
                    ))
                    .child(dropdown_item(
                        "more-privacy",
                        theme,
                        if self.state.privacy_mode {
                            IconName::EyeOff
                        } else {
                            IconName::Eye
                        },
                        "隐私脱敏模式",
                        Some(
                            if self.state.privacy_mode {
                                "已开启"
                            } else {
                                "已关闭"
                            }
                            .into(),
                        ),
                        false,
                        self.state.privacy_mode,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.state.privacy_mode = !this.state.privacy_mode;
                                    cx.notify();
                                });
                            }
                        },
                    ))
                    .child(dropdown_divider(theme))
                    .child(dropdown_item(
                        "more-sync",
                        theme,
                        IconName::RefreshCw,
                        "云端同步",
                        sync_badge,
                        false,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.state.open_menu = ToolbarMenu::None;
                                    this.trigger_cloud_sync();
                                    cx.notify();
                                });
                            }
                        },
                    ))
                    .child(self.menu_modal_item(
                        "more-logs",
                        theme,
                        IconName::ScrollText,
                        "运行日志",
                        Some(self.state.log_store.len().to_string().into()),
                        SecondaryModal::Logs,
                        &me,
                    ))
                    .child(self.menu_modal_item(
                        "more-pairing-mode",
                        theme,
                        IconName::QrCode,
                        "二维码配对 / 切换运行模式",
                        None,
                        SecondaryModal::PairingAndMode,
                        &me,
                    ))
                    .child(dropdown_divider(theme))
                    .child(dropdown_item(
                        "more-lock",
                        theme,
                        IconName::Lock,
                        "立即锁定保险库",
                        Some("Ctrl+Shift+L".into()),
                        true,
                        false,
                        {
                            let e = me.clone();
                            move |_w, cx| {
                                e.update(cx, |this, cx| {
                                    this.lock_vault_now("已手动锁定保险库", cx);
                                    cx.notify();
                                });
                            }
                        },
                    ));

                (
                    px(96.0),
                    None,
                    Some(px(14.0)),
                    dropdown_panel("menu-more-panel", theme, px(252.0), p),
                )
            }
            ToolbarMenu::BatchMoveGroup => {
                let mut groups: Vec<GroupEntry> = self
                    .state
                    .vault
                    .groups()
                    .map(|m| m.values().cloned().collect())
                    .unwrap_or_default();
                groups.sort_by_key(|g| (g.sort_order, g.name.clone()));

                let mut p = div().child(dropdown_item(
                    "bm-ungrouped",
                    theme,
                    IconName::Folder,
                    "移至未分组",
                    None,
                    false,
                    false,
                    {
                        let e = me.clone();
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.open_menu = ToolbarMenu::None;
                                this.batch_move_selected_to_group(None, cx);
                            });
                        }
                    },
                ));

                for (idx, g) in groups.iter().enumerate() {
                    let gid = g.id;
                    let e = me.clone();
                    p = p.child(dropdown_item(
                        ("bm-grp", idx),
                        theme,
                        IconName::Folder,
                        format!("移至：{}", g.name),
                        None,
                        false,
                        false,
                        move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.open_menu = ToolbarMenu::None;
                                this.batch_move_selected_to_group(Some(gid), cx);
                            });
                        },
                    ));
                }

                (
                    px(142.0),
                    Some(px(280.0)),
                    None,
                    dropdown_panel("menu-batch-move", theme, px(200.0), p),
                )
            }
        };

        let e_dismiss = me.clone();
        let mut positioned = div()
            .absolute()
            .top(top_px)
            .bottom(px(12.0))
            .flex()
            .flex_col();
        if let Some(l) = left_opt {
            positioned = positioned.left(l);
        }
        if let Some(r) = right_opt {
            positioned = positioned.right(r);
        }

        Some(
            div()
                .id("dropdown-click-catcher")
                .absolute()
                .inset_0()
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    e_dismiss.update(cx, |this, cx| {
                        this.state.open_menu = ToolbarMenu::None;
                        cx.notify();
                    });
                })
                .child(positioned.child(panel)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn menu_modal_item(
        &self,
        id: &'static str,
        theme: &ResolvedTheme,
        ic: IconName,
        label: &'static str,
        trailing: Option<SharedString>,
        modal: SecondaryModal,
        me: &Entity<Self>,
    ) -> Stateful<Div> {
        let e = me.clone();
        dropdown_item(
            id,
            theme,
            ic,
            label,
            trailing,
            false,
            false,
            move |w, cx| {
                e.update(cx, |this, cx| {
                    this.open_secondary_modal(modal, w, cx);
                    cx.notify();
                });
            },
        )
    }

    fn disconnect_all_sessions(&mut self, cx: &mut Context<Self>) {
        let ended_tickets: Vec<String> = self
            .state
            .sessions
            .iter_mut()
            .filter_map(|s| s.approval_ticket_id.take())
            .collect();
        for tid in ended_tickets {
            self.report_ticket_status(tid, TicketSessionState::Ended, None);
        }
        let mgr = Arc::clone(&self.state.session_manager);
        self.state.tokio_rt.spawn(async move {
            mgr.disconnect_all().await;
        });
        self.state.sessions.clear();
        self.state.active_session_id = None;
        self.state.selected_session_ids.clear();
        self.state.expanded_session_id = None;
        self.state.broadcast_state = self.state.session_manager.broadcast().state();
        self.state.in_session_workspace = false;
        self.state
            .push_toast(SemanticTone::Amber, "已断开全部原生 RDP 会话", None);
        cx.notify();
    }

    fn batch_move_selected_to_group(&mut self, gid_opt: Option<Uuid>, cx: &mut Context<Self>) {
        let ids: Vec<Uuid> = self.state.selected_host_ids.iter().copied().collect();
        for hid in &ids {
            if let Ok(Some(mut h)) = self.state.vault.get_host(*hid).map(|o| o.cloned()) {
                h.group_id = gid_opt;
                let _ = self.state.vault.upsert_host(h);
            }
        }
        self.state.persist_vault_if_local();
        self.state.push_toast(
            SemanticTone::Emerald,
            format!("已移动 {} 台主机至目标分组", ids.len()),
            None,
        );
        cx.notify();
    }

    fn delete_selected_hosts(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<Uuid> = self.state.selected_host_ids.drain().collect();
        if ids.is_empty() {
            return;
        }
        for hid in &ids {
            let _ = self.state.vault.remove_host(*hid);
        }
        self.state.persist_vault_if_local();
        self.state.push_toast(
            SemanticTone::Amber,
            format!("已删除 {} 台服务器", ids.len()),
            None,
        );
        cx.notify();
    }

    /// 渲染当前打开的二级菜单居中功能弹窗（高不透明度 >= 0.97，零挤压）。
    fn render_secondary_modal(
        &self,
        theme: &ResolvedTheme,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        let modal = self.state.active_modal?;
        let me = cx.entity().clone();

        let rendered = match modal {
            SecondaryModal::TotpUnlock => {
                let e_sub = me.clone();
                let e_cls = me.clone();
                render_totp_unlock_modal(
                    theme,
                    &self.sec_server_url,
                    &self.sec_totp_user,
                    &self.sec_totp_code,
                    move |_w, cx| {
                        e_sub.update(cx, |this, cx| this.trigger_totp_unlock(cx));
                    },
                    move |_w, cx| {
                        e_cls.update(cx, |this, cx| {
                            this.close_active_secondary_modal(cx);
                            cx.notify();
                        });
                    },
                )
            }
            SecondaryModal::LocalVault => {
                let e_unlock = me.clone();
                let e_guest = me.clone();
                let e_cls = me.clone();
                render_local_vault_modal(
                    theme,
                    self.state.local_vault_exists,
                    &self.sec_local_pass,
                    move |_w, cx| {
                        e_unlock.update(cx, |this, cx| this.submit_local_vault_unlock(cx));
                    },
                    move |_w, cx| {
                        e_guest.update(cx, |this, cx| {
                            this.close_active_secondary_modal(cx);
                            this.state
                                .switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
                            this.state.in_session_workspace = false;
                            this.maybe_auto_probe_visible_hosts_on_unlock();
                            cx.notify();
                        });
                    },
                    move |_w, cx| {
                        e_cls.update(cx, |this, cx| {
                            this.close_active_secondary_modal(cx);
                            cx.notify();
                        });
                    },
                )
            }
            SecondaryModal::ServerAndProxy => {
                let e_tog = me.clone();
                let e_mode = me.clone();
                let e_save = me.clone();
                let e_cls = me.clone();
                render_server_proxy_modal(
                    theme,
                    &self.state,
                    &self.sec_server_url,
                    move |enabled, _w, cx| {
                        e_tog.update(cx, |this, cx| {
                            if let Ok(mut st) = this.state.vault.settings().cloned() {
                                st.control_plane_proxy.enabled = enabled;
                                let _ = this.state.vault.update_settings(st);
                                this.state.persist_vault_if_local();
                            }
                            cx.notify();
                        });
                    },
                    move |mode: ControlPlaneProxyMode, _w, cx| {
                        e_mode.update(cx, |this, cx| {
                            if let Ok(mut st) = this.state.vault.settings().cloned() {
                                st.control_plane_proxy.mode = mode;
                                let _ = this.state.vault.update_settings(st);
                                this.state.persist_vault_if_local();
                            }
                            cx.notify();
                        });
                    },
                    move |_w, cx| {
                        e_save.update(cx, |this, cx| this.submit_server_and_proxy(cx));
                    },
                    move |_w, cx| {
                        e_cls.update(cx, |this, cx| {
                            this.close_active_secondary_modal(cx);
                            cx.notify();
                        });
                    },
                )
            }
            SecondaryModal::PairingAndMode => render_pairing_mode_modal(
                theme,
                &self.state,
                &self.sec_server_url,
                PairingModeModalCallbacks {
                    on_switch_mode: {
                        let e = me.clone();
                        Box::new(move |m, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.switch_runtime_mode(m);
                                cx.notify();
                            });
                        })
                    },
                    on_set_pairing_mode: {
                        let e = me.clone();
                        Box::new(move |pm: PairingSessionMode, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.pairing_mode_request = pm;
                                cx.notify();
                            });
                        })
                    },
                    on_start_pairing: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.start_qr_pairing(cx));
                        })
                    },
                    on_close_pairing: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                if let Some(sess_arc) = this.state.active_pairing.take()
                                    && let Ok(client) = this.state.build_control_plane_client()
                                {
                                    this.state.tokio_rt.spawn(async move {
                                        let guard = sess_arc.lock().await;
                                        let _ = client.close_pairing(&guard).await;
                                    });
                                }
                                this.state.active_pairing_display = None;
                                this.state.claimed_ticket_ids.lock().clear();
                                this.state.pairing_qr_path = None;
                                this.state.pairing_state = None;
                                this.state.dynamic_svgs.clear();
                                cx.notify();
                            });
                        })
                    },
                    on_open_local_modal: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.open_secondary_modal(SecondaryModal::LocalVault, w, cx);
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::Groups => render_groups_modal(
                theme,
                &self.state,
                GroupsModalCallbacks {
                    on_open_group_editor: {
                        let e = me.clone();
                        Box::new(move |gid_opt, w, cx| {
                            e.update(cx, |this, cx| this.open_group_modal(gid_opt, w, cx));
                        })
                    },
                    on_move_group: {
                        let e = me.clone();
                        Box::new(move |gid, delta, _w, cx| {
                            e.update(cx, |this, cx| {
                                let mut list: Vec<GroupEntry> = this
                                    .state
                                    .vault
                                    .groups()
                                    .map(|m| m.values().cloned().collect())
                                    .unwrap_or_default();
                                list.sort_by_key(|g| (g.sort_order, g.name.clone()));
                                if let Some(pos) = list.iter().position(|g| g.id == gid) {
                                    let target = if delta < 0 {
                                        pos.saturating_sub(1)
                                    } else {
                                        (pos + 1).min(list.len().saturating_sub(1))
                                    };
                                    if target != pos {
                                        list.swap(pos, target);
                                        for (i, mut g) in list.into_iter().enumerate() {
                                            g.sort_order = (i as i64) + 1;
                                            let _ = this.state.vault.upsert_group(g);
                                        }
                                        this.state.persist_vault_if_local();
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_delete_group: {
                        let e = me.clone();
                        Box::new(move |gid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let _ = this.state.vault.remove_group(gid);
                                if this.state.group_filter == GroupFilter::Group(gid) {
                                    this.state.group_filter = GroupFilter::All;
                                }
                                this.state.persist_vault_if_local();
                                this.state.push_toast(
                                    SemanticTone::Amber,
                                    "分组已删除（组内主机已移至未分组）",
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::CustomColumns => render_columns_modal(
                theme,
                &self.state,
                &self.set_new_col_name,
                ColumnsModalCallbacks {
                    on_toggle_visible: {
                        let e = me.clone();
                        Box::new(move |cid, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(cols) = this.state.vault.columns() {
                                    let mut next = cols.to_vec();
                                    if let Some(c) = next.iter_mut().find(|c| c.id == cid) {
                                        c.visible = !c.visible;
                                    }
                                    let _ = this.state.vault.set_columns(next);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_add_custom_col: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.add_custom_column(cx));
                        })
                    },
                    on_delete_col: {
                        let e = me.clone();
                        Box::new(move |cid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let _ = this.state.vault.remove_column(cid);
                                this.state.persist_vault_if_local();
                                cx.notify();
                            });
                        })
                    },
                    on_reset_cols: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let _ = this.state.vault.set_columns(ColumnDef::default_columns());
                                this.state.persist_vault_if_local();
                                this.state.push_toast(
                                    SemanticTone::Accent,
                                    "已重置为默认表格列",
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::Proxies => render_proxies_modal(
                theme,
                &self.state,
                &self.probe_target_input,
                ProxiesModalCallbacks {
                    on_open_editor: {
                        let e = me.clone();
                        Box::new(move |pid_opt, w, cx| {
                            e.update(cx, |this, cx| this.open_proxy_modal(pid_opt, w, cx));
                        })
                    },
                    on_delete_proxy: {
                        let e = me.clone();
                        Box::new(move |pid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let _ = this.state.vault.remove_proxy(pid);
                                this.state.proxy_probes.remove(&pid);
                                this.state.persist_vault_if_local();
                                this.state
                                    .push_toast(SemanticTone::Amber, "代理配置已删除", None);
                                cx.notify();
                            });
                        })
                    },
                    on_probe_proxy: {
                        let e = me.clone();
                        Box::new(move |pid, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.spawn_probe_proxy(pid);
                                cx.notify();
                            });
                        })
                    },
                    on_probe_all: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.spawn_probe_all_proxies();
                                cx.notify();
                            });
                        })
                    },
                    on_probe_target_rdp: {
                        let e = me.clone();
                        Box::new(move |pid_opt, _w, cx| {
                            e.update(cx, |this, cx| this.probe_target_rdp(pid_opt, cx));
                        })
                    },
                    on_set_global_default: {
                        let e = me.clone();
                        Box::new(move |pid_opt, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.global_default_proxy_id = pid_opt;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已更新 RDP 全局默认代理",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_toggle_control_plane_proxy: {
                        let e = me.clone();
                        Box::new(move |enabled, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.control_plane_proxy.enabled = enabled;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_set_control_plane_mode: {
                        let e = me.clone();
                        Box::new(move |mode: ControlPlaneProxyMode, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.control_plane_proxy.mode = mode;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::Appearance => render_appearance_modal(
                theme,
                &self.state,
                &self.export_skin_name_input,
                &self.export_skin_author_input,
                AppearanceModalCallbacks {
                    on_switch_tab: {
                        let e = me.clone();
                        Box::new(move |tab: AppearanceStudioTab, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance_studio_tab = tab;
                                cx.notify();
                            });
                        })
                    },
                    on_set_theme_mode: {
                        let e = me.clone();
                        Box::new(move |mode: ThemeMode, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.theme_mode = mode;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_set_material: {
                        let e = me.clone();
                        Box::new(move |mat: WindowMaterial, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.window_material = mat;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_set_reduced_transparency: {
                        let e = me.clone();
                        Box::new(move |val, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.reduced_transparency = val;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_set_separate_wallpaper: {
                        let e = me.clone();
                        Box::new(move |sep, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.custom_wallpaper.separate_by_theme = sep;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_pick_wallpaper: {
                        let e = me.clone();
                        Box::new(move |slot, w, cx| {
                            e.update(cx, |this, cx| this.pick_wallpaper_slot(slot, w, cx));
                        })
                    },
                    on_clear_wallpaper: {
                        let e = me.clone();
                        Box::new(move |_slot, w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) = this
                                    .state
                                    .ensure_disk_write_allowed("删除或修改磁盘壁纸文件")
                                {
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                this.state.appearance.custom_wallpaper = Default::default();
                                this.state.appearance.use_custom_wallpaper = false;
                                let _ = this
                                    .state
                                    .skin_manager
                                    .prune_unused_wallpapers_for_settings(&this.state.appearance);
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_apply_preset: {
                        let e = me.clone();
                        Box::new(move |preset: GlassPreset, w, cx| {
                            e.update(cx, |this, cx| {
                                let fit = this.state.appearance.glass.fit;
                                this.state.appearance.glass = GlassTuning {
                                    fit,
                                    ..preset.tuning()
                                };
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_change_blur: {
                        let e = me.clone();
                        Box::new(move |val, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.glass.wallpaper_blur_px = val;
                                this.state.appearance.glass.preset = GlassPreset::Custom;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_change_scrim: {
                        let e = me.clone();
                        Box::new(move |val, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.glass.scrim_opacity = val;
                                this.state.appearance.glass.preset = GlassPreset::Custom;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_change_transparency: {
                        let e = me.clone();
                        Box::new(move |val, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.glass.glass_transparency = val;
                                this.state.appearance.glass.preset = GlassPreset::Custom;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_change_fit: {
                        let e = me.clone();
                        Box::new(move |fit: WallpaperFit, w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance.glass.fit = fit;
                                this.refresh_theme_and_backdrop(w, cx);
                            });
                        })
                    },
                    on_select_skin: {
                        let e = me.clone();
                        Box::new(move |sid, w, cx| {
                            e.update(cx, |this, cx| this.apply_skin_by_id(sid, w, cx));
                        })
                    },
                    on_reload_skins: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(list) = this.state.skin_manager.reload_skins() {
                                    this.state.skins = list;
                                    this.state.backdrop_cache.clear();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已热重载皮肤插件目录",
                                        None,
                                    );
                                    this.refresh_theme_and_backdrop(w, cx);
                                }
                            });
                        })
                    },
                    on_import_skin_zip: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| this.import_skin_zip_dialog(w, cx));
                        })
                    },
                    on_toggle_export_form: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.export_skin_expanded = !this.state.export_skin_expanded;
                                if this.state.export_skin_expanded {
                                    focus_input(&this.export_skin_name_input, w, cx);
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_submit_export_zip: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| this.export_current_skin_zip(w, cx));
                        })
                    },
                    on_create_sample_template: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("生成示例皮肤模板")
                                {
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                match this.state.skin_manager.create_sample_template() {
                                    Ok(pkg) => {
                                        this.state.skins = this.state.skin_manager.list_summaries();
                                        this.state.push_toast(
                                            SemanticTone::Emerald,
                                            "已生成可编辑示例皮肤模板",
                                            Some(pkg.manifest.id.clone()),
                                        );
                                        this.apply_skin_by_id(pkg.manifest.id, w, cx);
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "生成示例皮肤失败",
                                            Some(err.to_string()),
                                        );
                                        cx.notify();
                                    }
                                }
                            });
                        })
                    },
                    on_open_skins_dir: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) = this
                                    .state
                                    .ensure_disk_write_allowed("创建或打开本地皮肤目录")
                                {
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                let dir = this.state.skin_manager.skins_dir().to_path_buf();
                                let _ = std::fs::create_dir_all(&dir);
                                cx.reveal_path(&dir);
                            });
                        })
                    },
                    on_request_delete_skin: {
                        let e = me.clone();
                        Box::new(move |sid_opt, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.confirm_delete_skin_id = sid_opt;
                                cx.notify();
                            });
                        })
                    },
                    on_confirm_delete_skin: {
                        let e = me.clone();
                        Box::new(move |sid, w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("卸载本地皮肤插件")
                                {
                                    this.state.confirm_delete_skin_id = None;
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                match this.state.skin_manager.delete_skin(&sid) {
                                    Ok(()) => {
                                        this.state.confirm_delete_skin_id = None;
                                        this.state.skins = this.state.skin_manager.list_summaries();
                                        if this.state.appearance.active_skin_id == sid {
                                            this.state.reset_skin_to_default();
                                        }
                                        this.state.push_toast(
                                            SemanticTone::Amber,
                                            format!("已卸载外部皮肤：{sid}"),
                                            None,
                                        );
                                        this.refresh_theme_and_backdrop(w, cx);
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "卸载皮肤失败",
                                            Some(err.to_string()),
                                        );
                                        cx.notify();
                                    }
                                }
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::Backups => render_backups_modal(
                theme,
                &self.state,
                &self.set_backup_pass,
                BackupsModalCallbacks {
                    on_create_snapshot: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("创建本地加密快照")
                                {
                                    this.set_backup_pass.update(cx, |i, cx| i.clear(cx));
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                let secret =
                                    this.set_backup_pass.update(cx, |i, cx| i.take_secret(cx));
                                if secret.expose_secret().len() < 6 {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "请先输入至少 6 位备份加密口令",
                                        None,
                                    );
                                    cx.notify();
                                    return;
                                }
                                match this.state.vault.create_auto_backup(
                                    &this.state.backup_manager,
                                    &secret,
                                    Some("手动快照".to_string()),
                                ) {
                                    Ok(SnapshotWriteOutcome::Created(meta)) => {
                                        this.state.backup_snapshots = this
                                            .state
                                            .backup_manager
                                            .list_snapshots()
                                            .unwrap_or_default();
                                        this.state.push_toast(
                                            SemanticTone::Emerald,
                                            "去重加密快照创建成功",
                                            Some(meta.file_name),
                                        );
                                    }
                                    Ok(SnapshotWriteOutcome::SkippedUnchanged { .. }) => {
                                        this.state.push_toast(
                                            SemanticTone::Accent,
                                            "资产内容未变化，已跳过重复快照",
                                            None,
                                        );
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "快照写入失败",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_export_ocbackup: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.trigger_export_ocbackup_dialog(w, cx);
                            });
                        })
                    },
                    on_restore_ocbackup_file: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            let rx = cx.prompt_for_paths(PathPromptOptions {
                                files: true,
                                directories: false,
                                multiple: false,
                                prompt: Some("选择 .ocbackup 加密备份文件".into()),
                            });
                            let ent = e.clone();
                            w.spawn(cx, async move |cx| {
                                if let Ok(Ok(Some(paths))) = rx.await
                                    && let Some(path) = paths.into_iter().next()
                                {
                                    let _ = cx.update(|_w, cx| {
                                        ent.update(cx, |this, cx| {
                                            let secret = this
                                                .set_backup_pass
                                                .update(cx, |i, cx| i.take_secret(cx));
                                            match restore_ocbackup_from_file(&path, &secret) {
                                                Ok((snap, _hdr)) => {
                                                    if this
                                                        .state
                                                        .vault
                                                        .restore_snapshot(snap, true)
                                                        .is_ok()
                                                    {
                                                        this.state
                                                            .secret_resolver
                                                            .sync_from_vault(&this.state.vault);
                                                        this.state.persist_vault_if_local();
                                                        this.state.push_toast(
                                                            SemanticTone::Emerald,
                                                            "已从 .ocbackup 成功还原资产快照",
                                                            None,
                                                        );
                                                    }
                                                }
                                                Err(err) => this.state.push_toast(
                                                    SemanticTone::Rose,
                                                    "解密还原失败",
                                                    Some(err.to_string()),
                                                ),
                                            }
                                            cx.notify();
                                        });
                                    });
                                }
                            })
                            .detach();
                        })
                    },
                    on_export_redacted_csv: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            let mut blocked = false;
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("导出 CSV 文件")
                                {
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    blocked = true;
                                }
                            });
                            if blocked {
                                return;
                            }
                            let dir =
                                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                            let rx =
                                cx.prompt_for_new_path(&dir, Some("owncore-hosts-redacted.csv"));
                            let ent = e.clone();
                            w.spawn(cx, async move |cx| {
                                if let Ok(Ok(Some(dest))) = rx.await {
                                    let _ = cx.update(|_w, cx| {
                                        ent.update(cx, |this, cx| {
                                            if let Err(msg) = this
                                                .state
                                                .ensure_disk_write_allowed("导出 CSV 文件")
                                            {
                                                this.state.push_toast(
                                                    SemanticTone::Amber,
                                                    msg,
                                                    None,
                                                );
                                                cx.notify();
                                                return;
                                            }
                                            if let Ok(snap) = this.state.vault.to_snapshot(false) {
                                                match export_csv_to_file(
                                                    this.state.vault.mode(),
                                                    &dest,
                                                    &snap,
                                                    &CsvExportOptions::default(),
                                                ) {
                                                    Ok(_) => this.state.push_toast(
                                                        SemanticTone::Emerald,
                                                        "已导出脱敏 CSV（不含任何明文密码）",
                                                        Some(dest.display().to_string()),
                                                    ),
                                                    Err(err) => this.state.push_toast(
                                                        SemanticTone::Rose,
                                                        "导出 CSV 失败",
                                                        Some(err.to_string()),
                                                    ),
                                                }
                                            }
                                            cx.notify();
                                        });
                                    });
                                }
                            })
                            .detach();
                        })
                    },
                    on_restore_snapshot: {
                        let e = me.clone();
                        Box::new(move |path, _w, cx| {
                            e.update(cx, |this, cx| {
                                let secret =
                                    this.set_backup_pass.update(cx, |i, cx| i.take_secret(cx));
                                match this.state.backup_manager.restore_snapshot(&path, &secret) {
                                    Ok(snap) => {
                                        if this.state.vault.restore_snapshot(snap, true).is_ok() {
                                            this.state
                                                .secret_resolver
                                                .sync_from_vault(&this.state.vault);
                                            this.state.persist_vault_if_local();
                                            this.state.push_toast(
                                                SemanticTone::Emerald,
                                                "快照还原成功",
                                                None,
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "快照解密失败（请核对备份口令）",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_delete_snapshot: {
                        let e = me.clone();
                        Box::new(move |path, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("删除本地备份快照")
                                {
                                    this.state.push_toast(SemanticTone::Amber, msg, None);
                                    cx.notify();
                                    return;
                                }
                                match this
                                    .state
                                    .backup_manager
                                    .delete_snapshot(this.state.vault.mode(), &path)
                                {
                                    Ok(()) => {
                                        this.state.backup_snapshots = this
                                            .state
                                            .backup_manager
                                            .list_snapshots()
                                            .unwrap_or_default();
                                        this.state.push_toast(
                                            SemanticTone::Amber,
                                            "快照已删除",
                                            None,
                                        );
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "删除快照失败",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::SystemSettings => render_system_settings_modal(
                theme,
                &self.state,
                SystemSettingsModalCallbacks {
                    on_set_close_behavior: {
                        let e = me.clone();
                        Box::new(move |beh, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.close_behavior = beh;
                                this.state.save_desktop_prefs();
                                cx.notify();
                            });
                        })
                    },
                    on_set_idle_lock_secs: {
                        let e = me.clone();
                        Box::new(move |secs, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.idle_lock_seconds = secs;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_set_privacy_default: {
                        let e = me.clone();
                        Box::new(move |val, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.privacy_mode_default = val;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_set_auto_probe_on_unlock: {
                        let e = me.clone();
                        Box::new(move |val, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.auto_probe_latency_on_unlock = val;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_update_rdp_defaults: {
                        let e = me.clone();
                        Box::new(move |opts: RdpOptions, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Ok(mut st) = this.state.vault.settings().cloned() {
                                    st.default_rdp_options = opts;
                                    let _ = this.state.vault.update_settings(st);
                                    this.state.persist_vault_if_local();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.close_active_secondary_modal(cx);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            SecondaryModal::Logs => {
                let log_q = self.log_search_input.read(cx).value().to_string();
                let e_lvl = me.clone();
                let e_clr = me.clone();
                let e_cls = me.clone();
                render_logs_modal(
                    theme,
                    &self.state,
                    &self.log_search_input,
                    &log_q,
                    move |lvl: Option<LogLevel>, _w, cx| {
                        e_lvl.update(cx, |this, cx| {
                            this.state.log_filter_level = lvl;
                            cx.notify();
                        });
                    },
                    move |_w, cx| {
                        e_clr.update(cx, |this, cx| {
                            this.state.log_store.clear();
                            cx.notify();
                        });
                    },
                    move |_w, cx| {
                        e_cls.update(cx, |this, cx| {
                            this.close_active_secondary_modal(cx);
                            cx.notify();
                        });
                    },
                )
            }
        };

        Some(rendered)
    }

    fn render_hosts_pane(&self, theme: &ResolvedTheme, cx: &mut Context<Self>) -> Stateful<Div> {
        let me = cx.entity().clone();
        render_hosts_view(
            theme,
            &self.state,
            &self.host_search_input,
            &self.host_list_scroll,
            HostsViewCallbacks {
                on_connect_selected: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            let ids: Vec<Uuid> =
                                this.state.selected_host_ids.iter().copied().collect();
                            for hid in ids {
                                this.initiate_host_connection(hid, None, w, cx);
                            }
                        });
                    })
                },
                on_open_new_host: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| this.open_create_host_modal(w, cx));
                    })
                },
                on_edit_selected: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            let cnt = this.state.selected_host_ids.len();
                            if cnt == 1 {
                                if let Some(&hid) = this.state.selected_host_ids.iter().next() {
                                    this.open_edit_single_host_modal(hid, w, cx);
                                }
                            } else if cnt >= 2 {
                                this.open_batch_edit_modal(w, cx);
                            }
                        });
                    })
                },
                on_delete_selected: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| this.delete_selected_hosts(cx));
                    })
                },
                on_probe_hosts: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            let ids: Vec<Uuid> = if !this.state.selected_host_ids.is_empty() {
                                this.state.selected_host_ids.iter().copied().collect()
                            } else {
                                this.state
                                    .filtered_sorted_hosts()
                                    .into_iter()
                                    .map(|h| h.id)
                                    .collect()
                            };
                            this.spawn_probe_hosts_batch(ids, false);
                            cx.notify();
                        });
                    })
                },
                on_probe_single_host: {
                    let e = me.clone();
                    Box::new(move |hid, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.spawn_probe_hosts_batch(vec![hid], true);
                            cx.notify();
                        });
                    })
                },
                on_toggle_group_menu: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu =
                                if this.state.open_menu == ToolbarMenu::GroupFilter {
                                    ToolbarMenu::None
                                } else {
                                    ToolbarMenu::GroupFilter
                                };
                            cx.notify();
                        });
                    })
                },
                on_open_sessions: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu = ToolbarMenu::None;
                            this.state.refresh_monitors();
                            this.state.in_session_workspace = true;
                            cx.notify();
                        });
                    })
                },
                on_toggle_sessions_menu: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu =
                                if this.state.open_menu == ToolbarMenu::SessionsMenu {
                                    ToolbarMenu::None
                                } else {
                                    ToolbarMenu::SessionsMenu
                                };
                            cx.notify();
                        });
                    })
                },
                on_toggle_more_menu: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu = if this.state.open_menu == ToolbarMenu::MoreMenu
                            {
                                ToolbarMenu::None
                            } else {
                                ToolbarMenu::MoreMenu
                            };
                            cx.notify();
                        });
                    })
                },
                on_cycle_sort: {
                    let e = me.clone();
                    Box::new(move |col_key, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.cycle_host_sort(&col_key);
                            cx.notify();
                        });
                    })
                },
                on_toggle_select_all: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            let visible = this.state.filtered_sorted_hosts();
                            let all_sel = !visible.is_empty()
                                && visible
                                    .iter()
                                    .all(|h| this.state.selected_host_ids.contains(&h.id));
                            if all_sel {
                                for h in visible {
                                    this.state.selected_host_ids.remove(&h.id);
                                }
                            } else {
                                for h in visible {
                                    this.state.selected_host_ids.insert(h.id);
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_toggle_select_host: {
                    let e = me.clone();
                    Box::new(move |hid, shift, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.toggle_select_host(hid, shift);
                            cx.notify();
                        });
                    })
                },
                on_select_only_host: {
                    let e = me.clone();
                    Box::new(move |hid, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.selected_host_ids.clear();
                            this.state.selected_host_ids.insert(hid);
                            this.state.last_selected_host_id = Some(hid);
                            cx.notify();
                        });
                    })
                },
                on_clear_selection: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.selected_host_ids.clear();
                            this.state.last_selected_host_id = None;
                            cx.notify();
                        });
                    })
                },
                on_connect_host: {
                    let e = me.clone();
                    Box::new(move |hid, w, cx| {
                        e.update(cx, |this, cx| {
                            this.initiate_host_connection(hid, None, w, cx);
                        });
                    })
                },
                on_open_edit_host: {
                    let e = me.clone();
                    Box::new(move |hid, w, cx| {
                        e.update(cx, |this, cx| this.open_edit_single_host_modal(hid, w, cx));
                    })
                },
                on_open_batch_edit: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| this.open_batch_edit_modal(w, cx));
                    })
                },
                on_toggle_batch_move_menu: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu =
                                if this.state.open_menu == ToolbarMenu::BatchMoveGroup {
                                    ToolbarMenu::None
                                } else {
                                    ToolbarMenu::BatchMoveGroup
                                };
                            cx.notify();
                        });
                    })
                },
                on_batch_set_mark: {
                    let e = me.clone();
                    Box::new(move |mk_opt, _w, cx| {
                        e.update(cx, |this, cx| {
                            let ids: Vec<Uuid> =
                                this.state.selected_host_ids.iter().copied().collect();
                            for hid in &ids {
                                if let Ok(Some(mut h)) =
                                    this.state.vault.get_host(*hid).map(|o| o.cloned())
                                {
                                    h.mark = mk_opt;
                                    let _ = this.state.vault.upsert_host(h);
                                }
                            }
                            this.state.persist_vault_if_local();
                            cx.notify();
                        });
                    })
                },
                on_move_host_order: {
                    let e = me.clone();
                    Box::new(move |hid, delta, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.move_host_order(hid, delta);
                            cx.notify();
                        });
                    })
                },
                on_open_import_modal: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| this.open_import_modal(w, cx));
                    })
                },
                on_sync_now: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.trigger_cloud_sync();
                            cx.notify();
                        });
                    })
                },
                on_open_palette: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            this.on_action_open_palette(&OpenCommandPalette, w, cx);
                        });
                    })
                },
                on_copy_cell_toast: {
                    let e = me.clone();
                    Box::new(move |val, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.push_toast(
                                SemanticTone::Accent,
                                "已复制单元格到剪贴板",
                                Some(val),
                            );
                            cx.notify();
                        });
                    })
                },
                on_open_safe_url: {
                    let e = me.clone();
                    Box::new(move |url, _w, cx| {
                        if let Some(safe) = validate_safe_external_url(&url) {
                            cx.open_url(&safe);
                            e.update(cx, |this, cx| {
                                this.state.push_toast(
                                    SemanticTone::Accent,
                                    "已在浏览器打开链接",
                                    Some(safe),
                                );
                                cx.notify();
                            });
                        }
                    })
                },
            },
        )
    }

    fn render_sessions_pane(&self, theme: &ResolvedTheme, cx: &mut Context<Self>) -> Stateful<Div> {
        let me = cx.entity().clone();
        render_sessions_view(
            theme,
            &self.state,
            &self.broadcast_text_input,
            SessionsViewCallbacks {
                on_back_to_hosts: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.open_menu = ToolbarMenu::None;
                            this.state.in_session_workspace = false;
                            cx.notify();
                        });
                    })
                },
                on_toggle_monitor_menu: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            if this.state.open_menu == ToolbarMenu::MonitorSelect {
                                this.state.open_menu = ToolbarMenu::None;
                            } else {
                                this.state.refresh_monitors();
                                this.state.open_menu = ToolbarMenu::MonitorSelect;
                            }
                            cx.notify();
                        });
                    })
                },
                on_arrange_windows: {
                    let e = me.clone();
                    Box::new(move |mode, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.arrange_native_windows(mode, cx);
                        });
                    })
                },
                on_open_mini_dock: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            this.open_mini_dock(w, cx);
                        });
                    })
                },
                on_minimize_all: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| this.minimize_all_native_windows(cx));
                    })
                },
                on_restore_all: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| this.restore_all_native_windows(cx));
                    })
                },
                on_disconnect_all: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| this.disconnect_all_sessions(cx));
                    })
                },
                on_toggle_select_all_sessions: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            let all_sel = !this.state.sessions.is_empty()
                                && this.state.sessions.iter().all(|s| {
                                    this.state.selected_session_ids.contains(&s.session_id)
                                });
                            if all_sel {
                                this.state.selected_session_ids.clear();
                            } else {
                                for s in &this.state.sessions {
                                    this.state.selected_session_ids.insert(s.session_id);
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_toggle_select_session: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            if !this.state.selected_session_ids.remove(&sid) {
                                this.state.selected_session_ids.insert(sid);
                            }
                            cx.notify();
                        });
                    })
                },
                on_toggle_expand_session: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            if this.state.expanded_session_id == Some(sid) {
                                this.state.expanded_session_id = None;
                            } else {
                                this.state.expanded_session_id = Some(sid);
                            }
                            cx.notify();
                        });
                    })
                },
                on_apply_batch_display: {
                    let e = me.clone();
                    Box::new(move |update, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.apply_batch_display_to_sessions(update, false, cx);
                        });
                    })
                },
                on_toggle_focus_zoom: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.toggle_focus_zoom(sid) {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换焦点放大失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_focus_session: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.active_session_id = Some(sid);
                            if let Err(err) = this.state.session_manager.focus_session(sid) {
                                this.state.push_toast(
                                    SemanticTone::Amber,
                                    "置前原生窗口失败",
                                    Some(err.to_string()),
                                );
                            }
                            cx.notify();
                        });
                    })
                },
                on_toggle_fullscreen: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.toggle_fullscreen(sid) {
                                Ok(next) => {
                                    if let Some(s) =
                                        this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                    {
                                        s.fullscreen = next;
                                    }
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换全屏失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_set_resolution_locked: {
                    let e = me.clone();
                    Box::new(move |sid, locked, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this
                                .state
                                .session_manager
                                .set_resolution_locked(sid, locked)
                            {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换分辨率锁定失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_set_scale_mode: {
                    let e = me.clone();
                    Box::new(move |sid, mode, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.set_scale_mode(sid, mode) {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换缩放填充模式失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_set_compact_chrome: {
                    let e = me.clone();
                    Box::new(move |sid, compact, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.set_compact_chrome(sid, compact) {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换紧凑微窗顶栏失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_apply_remote_preset: {
                    let e = me.clone();
                    Box::new(move |sid, (w_px, h_px), _w, cx| {
                        e.update(cx, |this, cx| {
                            match this
                                .state
                                .session_manager
                                .apply_remote_resolution_preset(sid, w_px, h_px)
                            {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换远端分辨率预设失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_set_zoom: {
                    let e = me.clone();
                    Box::new(move |sid, pct, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.set_zoom(sid, pct) {
                                Ok(()) => {
                                    if let Some(s) =
                                        this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                    {
                                        if pct == 0 {
                                            s.scale_mode = RdpScaleMode::FitAspect;
                                            s.display_mode = RdpDisplayMode::FitAspect;
                                            s.smart_sizing = true;
                                            s.zoom_percent = 0;
                                        } else {
                                            s.scale_mode = RdpScaleMode::FixedZoom;
                                            s.display_mode = RdpDisplayMode::FixedZoom;
                                            s.smart_sizing = false;
                                            s.zoom_percent = pct;
                                        }
                                    }
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "调整缩放倍率失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_set_desktop_scale: {
                    let e = me.clone();
                    Box::new(move |sid, scale, _w, cx| {
                        e.update(cx, |this, cx| {
                            let clamped = RdpOptions::clamp_dpi_scale(scale);
                            match this.state.session_manager.set_desktop_scale(sid, clamped) {
                                Ok(()) => {
                                    if let Some(s) =
                                        this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                    {
                                        s.requested_dpi_scale = clamped;
                                        if clamped != AUTO_DPI_SCALE_FACTOR {
                                            s.effective_dpi_scale =
                                                normalize_desktop_scale_factor(clamped) as u16;
                                        }
                                    }
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "调整远程 DPI 缩放失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_fit_to_window: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            match this.state.session_manager.fit_to_window(sid) {
                                Ok(()) => {
                                    let _ = this.state.sync_native_session_snapshots();
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "适配当前窗口分辨率失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_toggle_topmost: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            let next = !this
                                .state
                                .sessions
                                .iter()
                                .find(|s| s.session_id == sid)
                                .is_some_and(|s| s.topmost);
                            match this.state.session_manager.set_topmost(sid, next) {
                                Ok(()) => {
                                    if let Some(s) =
                                        this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                    {
                                        s.topmost = next;
                                    }
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Amber,
                                        "切换置顶状态失败",
                                        Some(err.to_string()),
                                    );
                                }
                            }
                            cx.notify();
                        });
                    })
                },
                on_disconnect_session: {
                    let e = me.clone();
                    Box::new(move |sid, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.finalize_closed_native_session(sid);
                            this.state.broadcast_state =
                                this.state.session_manager.broadcast().state();
                            cx.notify();
                        });
                    })
                },
                on_toggle_broadcast_bar: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.broadcast_bar_expanded = !this.state.broadcast_bar_expanded;
                            if this.state.broadcast_bar_expanded {
                                focus_input(&this.broadcast_text_input, w, cx);
                            }
                            cx.notify();
                        });
                    })
                },
                on_start_or_stop_broadcast: {
                    let e = me.clone();
                    Box::new(move |start, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.set_broadcast_active(start, cx);
                        });
                    })
                },
                on_set_broadcast_master: {
                    let e = me.clone();
                    Box::new(move |mid, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            let was_active = this.state.broadcast_state.active;
                            let existing_targets: Vec<Uuid> = this
                                .state
                                .broadcast_state
                                .target_session_ids
                                .iter()
                                .copied()
                                .filter(|id| *id != mid)
                                .collect();
                            let targets = if existing_targets.is_empty() {
                                this.state
                                    .sessions
                                    .iter()
                                    .map(|s| s.session_id)
                                    .filter(|id| *id != mid)
                                    .collect()
                            } else {
                                existing_targets
                            };
                            if bcast.start(mid, targets).is_ok() && !was_active {
                                bcast.stop();
                            }
                            this.state.broadcast_bar_expanded = true;
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_toggle_broadcast_target: {
                    let e = me.clone();
                    Box::new(move |tid, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            if this.state.broadcast_state.target_session_ids.contains(&tid) {
                                bcast.remove_target(tid);
                            } else {
                                let _ = bcast.add_target(tid);
                            }
                            this.state.broadcast_bar_expanded = true;
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_toggle_target_paused: {
                    let e = me.clone();
                    Box::new(move |tid, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            let paused =
                                this.state.broadcast_state.paused_session_ids.contains(&tid);
                            bcast.set_target_paused(tid, !paused);
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_set_coord_mode: {
                    let e = me.clone();
                    Box::new(move |mode: BroadcastCoordinateMode, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            bcast.set_coordinate_mode(mode);
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_toggle_bcast_mouse: {
                    let e = me.clone();
                    Box::new(move |enabled, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            bcast.set_broadcast_mouse(enabled);
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_toggle_bcast_keyboard: {
                    let e = me.clone();
                    Box::new(move |enabled, _w, cx| {
                        e.update(cx, |this, cx| {
                            let bcast = this.state.session_manager.broadcast();
                            bcast.set_broadcast_keyboard(enabled);
                            this.state.broadcast_state = bcast.state();
                            cx.notify();
                        });
                    })
                },
                on_broadcast_unicode: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| this.send_broadcast_unicode_text(cx));
                    })
                },
                on_send_key_combo: {
                    let e = me.clone();
                    Box::new(move |combo, _w, cx| {
                        e.update(cx, |this, _cx| {
                            let mgr = Arc::clone(&this.state.session_manager);
                            let fallback_sid = this
                                .state
                                .broadcast_state
                                .master_session_id
                                .or(this.state.active_session_id)
                                .or_else(|| this.state.sessions.first().map(|s| s.session_id));
                            this.state.tokio_rt.spawn(async move {
                                let bcast = mgr.broadcast();
                                if bcast.state().active {
                                    let _ = bcast.broadcast_key_combo(combo, true).await;
                                } else if let Some(sid) = fallback_sid
                                    && let Some(be) = mgr.get_session(sid)
                                {
                                    let _ = be.send_input(RdpInputEvent::KeyCombo { combo }).await;
                                }
                            });
                        });
                    })
                },
                on_emergency_stop: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.trigger_emergency_stop_broadcast();
                            cx.notify();
                        });
                    })
                },
            },
        )
    }

    fn render_import_overlay(
        &self,
        theme: &ResolvedTheme,
        cx: &mut Context<Self>,
    ) -> Option<Stateful<Div>> {
        self.state.import_modal.as_ref()?;
        let me = cx.entity().clone();
        let e_tab = me.clone();
        let e_rx = me.clone();
        let e_dd = me.clone();
        let e_rep = me.clone();
        let e_prev = me.clone();
        let e_col = me.clone();
        let e_com = me.clone();
        let e_csv = me.clone();
        let e_rdp = me.clone();
        let e_cls = me.clone();

        Some(render_import_modal(
            theme,
            &self.state,
            ImportModalInputs {
                raw_text: &self.imp_raw_text,
                find: &self.imp_find,
                replace: &self.imp_replace,
                row_sep: &self.imp_row_sep,
                col_sep: &self.imp_col_sep,
            },
            move |tab: ImportSourceTab, _w, cx| {
                e_tab.update(cx, |this, cx| {
                    if let Some(m) = &mut this.state.import_modal {
                        m.tab = tab;
                    }
                    cx.notify();
                });
            },
            move |use_re, _w, cx| {
                e_rx.update(cx, |this, cx| {
                    if let Some(m) = &mut this.state.import_modal {
                        m.find_replace.use_regex = use_re;
                        m.parse_opts.use_regex = use_re;
                    }
                    cx.notify();
                });
            },
            move |pol: DuplicatePolicy, _w, cx| {
                e_dd.update(cx, |this, cx| {
                    if let Some(m) = &mut this.state.import_modal {
                        m.duplicate_policy = pol;
                    }
                    cx.notify();
                });
            },
            move |_w, cx| {
                e_rep.update(cx, |this, cx| this.run_import_find_replace(cx));
            },
            move |_w, cx| {
                e_prev.update(cx, |this, cx| this.run_import_paste_and_preview(cx));
            },
            move |col_idx, _w, cx| {
                e_col.update(cx, |this, cx| {
                    if let Some(m) = &mut this.state.import_modal
                        && let Some(slot) = m.column_mapping.get_mut(col_idx)
                    {
                        *slot = cycle_import_field_target(slot);
                    }
                    cx.notify();
                });
            },
            move |_w, cx| {
                e_com.update(cx, |this, cx| {
                    let existing: Vec<HostEntry> = this
                        .state
                        .vault
                        .hosts()
                        .map(|m| m.values().cloned().collect())
                        .unwrap_or_default();
                    if let Some(m) = &mut this.state.import_modal
                        && let Some(prev) = &m.preview
                    {
                        match import_from_clipboard_preview(
                            prev,
                            &m.column_mapping,
                            &existing,
                            m.duplicate_policy,
                            DEFAULT_RDP_PORT,
                        ) {
                            Ok(outcome) => {
                                let dup_cnt = outcome.duplicates.total();
                                match this.state.vault.commit_import(outcome) {
                                    Ok(rep) => {
                                        this.state.persist_vault_if_local();
                                        this.state.import_modal = None;
                                        this.state.push_toast(
                                            SemanticTone::Emerald,
                                            format!(
                                                "成功导入 {} 台主机（跳过重复 {dup_cnt} 台）",
                                                rep.imported_host_ids.len()
                                            ),
                                            None,
                                        );
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "入库失败",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                m.last_status = Some(format!("导入解析失败: {err}"));
                            }
                        }
                    }
                    cx.notify();
                });
            },
            move |w, cx| {
                let rx = cx.prompt_for_paths(PathPromptOptions {
                    files: true,
                    directories: false,
                    multiple: false,
                    prompt: Some("选择 RFC-4180 CSV 服务器列表文件".into()),
                });
                let ent = e_csv.clone();
                w.spawn(cx, async move |cx| {
                    if let Ok(Ok(Some(paths))) = rx.await
                        && let Some(path) = paths.into_iter().next()
                    {
                        let _ = cx.update(|_w, cx| {
                            ent.update(cx, |this, cx| {
                                let Ok(bytes) = std::fs::read(&path) else {
                                    return;
                                };
                                let existing: Vec<HostEntry> = this
                                    .state
                                    .vault
                                    .hosts()
                                    .map(|m| m.values().cloned().collect())
                                    .unwrap_or_default();
                                let pol = this
                                    .state
                                    .import_modal
                                    .as_ref()
                                    .map(|m| m.duplicate_policy)
                                    .unwrap_or(DuplicatePolicy::AutoDeduplicate);
                                match import_from_csv(&bytes, &existing, pol, DEFAULT_RDP_PORT) {
                                    Ok(outcome) => {
                                        if let Ok(rep) = this.state.vault.commit_import(outcome) {
                                            this.state.persist_vault_if_local();
                                            this.state.import_modal = None;
                                            this.state.push_toast(
                                                SemanticTone::Emerald,
                                                format!(
                                                    "CSV 导入成功：新增 {} 台主机",
                                                    rep.imported_host_ids.len()
                                                ),
                                                None,
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "CSV 导入失败",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        });
                    }
                })
                .detach();
            },
            move |w, cx| {
                let rx = cx.prompt_for_paths(PathPromptOptions {
                    files: true,
                    directories: false,
                    multiple: true,
                    prompt: Some("选择一个或多个微软 .rdp 文件".into()),
                });
                let ent = e_rdp.clone();
                w.spawn(cx, async move |cx| {
                    if let Ok(Ok(Some(paths))) = rx.await {
                        let _ = cx.update(|_w, cx| {
                            ent.update(cx, |this, cx| {
                                let existing: Vec<HostEntry> = this
                                    .state
                                    .vault
                                    .hosts()
                                    .map(|m| m.values().cloned().collect())
                                    .unwrap_or_default();
                                let pol = this
                                    .state
                                    .import_modal
                                    .as_ref()
                                    .map(|m| m.duplicate_policy)
                                    .unwrap_or(DuplicatePolicy::AutoDeduplicate);
                                let mut rdp_payloads: Vec<(String, Vec<u8>)> = Vec::new();
                                for path in &paths {
                                    if let Ok(bytes) = std::fs::read(path) {
                                        let fname = path
                                            .file_name()
                                            .map(|s| s.to_string_lossy().into_owned())
                                            .unwrap_or_else(|| "imported.rdp".to_string());
                                        rdp_payloads.push((fname, bytes));
                                    }
                                }
                                match import_from_rdp_files(&rdp_payloads, &existing, pol) {
                                    Ok(outcome) => {
                                        if let Ok(rep) = this.state.vault.commit_import(outcome) {
                                            this.state.persist_vault_if_local();
                                            this.state.import_modal = None;
                                            this.state.push_toast(
                                                SemanticTone::Emerald,
                                                format!(
                                                    ".rdp 批量导入完成：新增 {} 台主机",
                                                    rep.imported_host_ids.len()
                                                ),
                                                None,
                                            );
                                        }
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            ".rdp 导入失败",
                                            Some(err.to_string()),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        });
                    }
                })
                .detach();
            },
            move |_w, cx| {
                e_cls.update(cx, |this, cx| {
                    this.state.import_modal = None;
                    cx.notify();
                });
            },
        ))
    }
}

impl Render for OwnCoreApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<ResolvedTheme>().clone();
        let is_fullscreen = window.is_fullscreen();
        let me = cx.entity().clone();

        // 1. 唯一常驻 40px 无边框液态玻璃标题栏
        let titlebar = render_titlebar(
            &theme,
            &self.state,
            window,
            {
                let e = me.clone();
                move |w, cx| {
                    e.update(cx, |this, cx| this.toggle_theme_mode(w, cx));
                }
            },
            {
                let e = me.clone();
                move |_w, cx| {
                    e.update(cx, |this, cx| {
                        this.state.open_menu = if this.state.open_menu == ToolbarMenu::TopMenu {
                            ToolbarMenu::None
                        } else {
                            ToolbarMenu::TopMenu
                        };
                        cx.notify();
                    });
                }
            },
            {
                let e = me.clone();
                move |_w, cx| {
                    e.update(cx, |this, cx| {
                        if this.state.vault.is_unlocked() {
                            this.state.in_session_workspace = true;
                            cx.notify();
                        }
                    });
                }
            },
            {
                let e = me.clone();
                move |_w, cx| {
                    e.update(cx, |this, cx| match this.state.close_behavior {
                        CloseBehavior::MinimizeToTray => hide_main_window_to_tray(),
                        CloseBehavior::Ask => {
                            this.state.close_confirm_open = true;
                            cx.notify();
                        }
                        CloseBehavior::ExitApp => {
                            this.cleanup_before_exit(cx);
                            cx.quit();
                        }
                    });
                }
            },
        );

        // 2. 极简核心双态 + 纯净远程工作台
        let main_view = if !self.state.vault.is_unlocked() {
            // 状态 A：未配对/已锁定主页（正中悬浮 440px 液态玻璃二维码配对卡片）
            render_pairing_home(
                &theme,
                &self.state,
                PairingHomeCallbacks {
                    on_refresh_qr: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.start_qr_pairing(cx));
                        })
                    },
                    on_open_totp: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.open_secondary_modal(SecondaryModal::TotpUnlock, w, cx);
                                cx.notify();
                            });
                        })
                    },
                    on_open_local_vault: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.open_secondary_modal(SecondaryModal::LocalVault, w, cx);
                                cx.notify();
                            });
                        })
                    },
                    on_open_server_proxy: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| {
                                this.open_secondary_modal(SecondaryModal::ServerAndProxy, w, cx);
                                cx.notify();
                            });
                        })
                    },
                },
            )
        } else if self.state.in_session_workspace {
            // Windows 原生多会话管理与群控台
            self.render_sessions_pane(&theme, cx)
        } else {
            // 状态 B：配对/解锁成功 RemoteDesktopManager 风格精简服务器列表
            self.render_hosts_pane(&theme, cx)
        };

        // 3. 下拉二级菜单与居中模态层
        let dropdown_overlay = self.render_open_dropdown(&theme, cx);
        let secondary_modal_overlay = self.render_secondary_modal(&theme, cx);

        let host_modal_overlay = self.state.host_modal.as_ref().map(|mode| {
            let e_tier = me.clone();
            let e_mark = me.clone();
            let e_grp = me.clone();
            let e_prx = me.clone();
            let e_fav = me.clone();
            let e_res = me.clone();
            let e_lock = me.clone();
            let e_scale = me.clone();
            let e_dpi = me.clone();
            let e_full = me.clone();
            let e_save = me.clone();
            let e_cls = me.clone();
            render_host_editor_modal(
                &theme,
                &self.state,
                mode,
                HostModalInputs {
                    name: &self.hm_name,
                    host: &self.hm_host,
                    port: &self.hm_port,
                    domain: &self.hm_domain,
                    username: &self.hm_user,
                    password: &self.hm_pass,
                    notes: &self.hm_notes,
                },
                move |t, _w, cx| {
                    e_tier.update(cx, |this, cx| {
                        this.state.host_modal_security_tier = t;
                        if let Some(HostModalMode::BatchEdit { editor }) =
                            &mut this.state.host_modal
                        {
                            editor.set_security_tier(t);
                        }
                        cx.notify();
                    });
                },
                move |mk, _w, cx| {
                    e_mark.update(cx, |this, cx| {
                        this.state.host_modal_mark = mk;
                        if let Some(HostModalMode::BatchEdit { editor }) =
                            &mut this.state.host_modal
                        {
                            editor.set_mark(mk);
                        }
                        cx.notify();
                    });
                },
                move |gid, _w, cx| {
                    e_grp.update(cx, |this, cx| {
                        this.state.host_modal_group_id = gid;
                        if let Some(HostModalMode::BatchEdit { editor }) =
                            &mut this.state.host_modal
                        {
                            editor.set_group_id(gid);
                        }
                        cx.notify();
                    });
                },
                move |prx, _w, cx| {
                    e_prx.update(cx, |this, cx| {
                        this.state.host_modal_proxy = prx;
                        if let Some(HostModalMode::BatchEdit { editor }) =
                            &mut this.state.host_modal
                        {
                            editor.set_proxy_override(prx);
                        }
                        cx.notify();
                    });
                },
                move |fav, _w, cx| {
                    e_fav.update(cx, |this, cx| {
                        this.state.host_modal_favorite = fav;
                        if let Some(HostModalMode::BatchEdit { editor }) =
                            &mut this.state.host_modal
                        {
                            editor.set_favorite(fav);
                        }
                        cx.notify();
                    });
                },
                HostRdpOverrideCallbacks {
                    on_set_resolution: Box::new(move |res, _w, cx| {
                        e_res.update(cx, |this, cx| {
                            this.state.set_host_modal_rdp_resolution(res);
                            cx.notify();
                        });
                    }),
                    on_set_resolution_locked: Box::new(move |locked, _w, cx| {
                        e_lock.update(cx, |this, cx| {
                            this.state.host_modal_rdp_resolution_locked = locked;
                            cx.notify();
                        });
                    }),
                    on_set_scale_mode: Box::new(move |scale, _w, cx| {
                        e_scale.update(cx, |this, cx| {
                            this.state.host_modal_rdp_scale_mode = scale;
                            cx.notify();
                        });
                    }),
                    on_set_dpi: Box::new(move |dpi, _w, cx| {
                        e_dpi.update(cx, |this, cx| {
                            this.state.host_modal_rdp_dpi = dpi;
                            cx.notify();
                        });
                    }),
                    on_set_fullscreen: Box::new(move |full, _w, cx| {
                        e_full.update(cx, |this, cx| {
                            this.state.host_modal_rdp_fullscreen = full;
                            cx.notify();
                        });
                    }),
                },
                move |_w, cx| {
                    e_save.update(cx, |this, cx| this.save_host_modal(cx));
                },
                move |_w, cx| {
                    e_cls.update(cx, |this, cx| {
                        this.state.host_modal = None;
                        this.hm_pass.update(cx, |i, cx| i.clear(cx));
                        cx.notify();
                    });
                },
            )
        });

        let import_modal_overlay = self.render_import_overlay(&theme, cx);

        let proxy_modal_overlay = self.state.proxy_modal.as_ref().map(|pm| {
            let e_k = me.clone();
            let e_tls = me.clone();
            let e_dns = me.clone();
            let e_sk = me.clone();
            let e_sv = me.clone();
            let e_cl = me.clone();
            render_proxy_editor_modal(
                &theme,
                pm,
                ProxyModalInputs {
                    name: &self.pm_name,
                    host: &self.pm_host,
                    port: &self.pm_port,
                    username: &self.pm_user,
                    secret: &self.pm_secret,
                    ssh_fingerprint: &self.pm_ssh_fp,
                    timeout_ms: &self.pm_timeout,
                },
                move |k, _w, cx| {
                    e_k.update(cx, |this, cx| {
                        if let Some(m) = &mut this.state.proxy_modal {
                            m.kind = k;
                            let dp = k.default_port();
                            if dp > 0 {
                                this.pm_port
                                    .update(cx, |i, cx| i.set_value(dp.to_string(), cx));
                            }
                        }
                        cx.notify();
                    });
                },
                move |v, _w, cx| {
                    e_tls.update(cx, |this, cx| {
                        if let Some(m) = &mut this.state.proxy_modal {
                            m.use_tls = v;
                        }
                        cx.notify();
                    });
                },
                move |v, _w, cx| {
                    e_dns.update(cx, |this, cx| {
                        if let Some(m) = &mut this.state.proxy_modal {
                            m.remote_dns = v;
                        }
                        cx.notify();
                    });
                },
                move |v, _w, cx| {
                    e_sk.update(cx, |this, cx| {
                        if let Some(m) = &mut this.state.proxy_modal {
                            m.ssh_use_private_key = v;
                        }
                        cx.notify();
                    });
                },
                move |_w, cx| {
                    e_sv.update(cx, |this, cx| this.save_proxy_modal(cx));
                },
                move |_w, cx| {
                    e_cl.update(cx, |this, cx| {
                        this.state.proxy_modal = None;
                        this.pm_secret.update(cx, |i, cx| i.clear(cx));
                        cx.notify();
                    });
                },
            )
        });

        let password_overlay = self.state.password_prompt.as_ref().map(|p| {
            let e_ok = me.clone();
            let e_no = me.clone();
            render_password_prompt_modal(
                &theme,
                p,
                &self.ask_password_input,
                move |w, cx| {
                    e_ok.update(cx, |this, cx| this.submit_password_prompt(w, cx));
                },
                move |_w, cx| {
                    e_no.update(cx, |this, cx| {
                        this.ask_password_input.update(cx, |i, cx| i.clear(cx));
                        this.state.password_prompt = None;
                        cx.notify();
                    });
                },
            )
        });

        let conflict_overlay = (!self.state.sync_conflicts.is_empty()).then(|| {
            let e_res = me.clone();
            let e_cls = me.clone();
            render_sync_conflict_modal(
                &theme,
                &self.state.sync_conflicts,
                move |cid, strategy, _w, cx| {
                    e_res.update(cx, |this, cx| {
                        if let Some(pos) =
                            this.state.sync_conflicts.iter().position(|c| c.id == cid)
                        {
                            let c = this.state.sync_conflicts.remove(pos);
                            let _ = VaultSyncEngine::resolve_conflict(
                                &mut this.state.vault,
                                &c,
                                strategy,
                            );
                            this.state.persist_vault_if_local();
                            this.state.push_toast(
                                SemanticTone::Emerald,
                                "冲突条目已合并处理",
                                None,
                            );
                        }
                        cx.notify();
                    });
                },
                move |_w, cx| {
                    e_cls.update(cx, |this, cx| {
                        this.state.sync_conflicts.clear();
                        cx.notify();
                    });
                },
            )
        });

        let group_overlay = self
            .state
            .group_modal
            .is_some()
            .then(|| self.render_group_modal(&theme, cx));

        let close_overlay = self
            .state
            .close_confirm_open
            .then(|| self.render_close_confirm_modal(&theme, cx));

        let command_palette_overlay = if self.state.command_palette_open {
            let query = self.cmd_palette_input.read(cx).value().to_string();
            let entries = build_palette_entries(&self.state, &query);
            let e_exec = me.clone();
            let e_cls = me.clone();
            Some(render_command_palette(
                &theme,
                &self.state,
                &self.cmd_palette_input,
                &entries,
                move |cmd, w, cx| {
                    e_exec.update(cx, |this, cx| {
                        this.execute_palette_command(cmd, w, cx);
                    });
                },
                move |_w, cx| {
                    e_cls.update(cx, |this, cx| {
                        this.state.command_palette_open = false;
                        cx.notify();
                    });
                },
            ))
        } else {
            None
        };

        let toasts_overlay = (!self.state.toasts.is_empty()).then(|| {
            let e_toast = me.clone();
            render_toast_stack(&theme, &self.state.toasts, move |id, _w, cx| {
                e_toast.update(cx, |this, cx| {
                    this.state.toasts.retain(|t| t.id != id);
                    cx.notify();
                });
            })
        });

        // 根容器：Layer 0+1 液态玻璃底图 -> Layer 2 透明玻璃外壳（绝不覆盖底图！）-> 浮层与弹窗
        // 注意：`.track_focus(&self.focus_handle)` 绝不可挂在包裹 `titlebar` 的最外层根容器上，
        // 否则 GPUI 0.2.2 会在鼠标按下时调用 `window.prevent_default()` 吞掉 `WM_NCLBUTTONDOWN(HTCAPTION)`，
        // 导致无边框标题栏无法拖动与双击最大化；将其下沉至标题栏下方内容容器后，
        // 全局 `.on_action` 与 `.on_key_down` 仍会沿祖先链正常冒泡命中。
        div()
            .relative()
            .size_full()
            .font_family(theme.fonts.ui_family.clone())
            .font_fallbacks(theme.fonts.ui_font_fallbacks())
            .text_color(theme.text_primary)
            .on_action(cx.listener(Self::on_action_open_palette))
            .on_action(cx.listener(Self::on_action_focus_search))
            .on_action(cx.listener(Self::on_action_lock_vault))
            .on_action(cx.listener(Self::on_action_emergency_stop))
            .on_action(cx.listener(Self::on_action_dismiss))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _w, cx| {
                if ev.keystroke.modifiers.control
                    && ev.keystroke.modifiers.alt
                    && matches!(ev.keystroke.key.as_str(), "pause" | "break")
                {
                    this.trigger_emergency_stop_broadcast();
                    cx.notify();
                }
            }))
            // Layer 0 + Layer 1: 极光光学渐变/壁纸 + 轻柔护眼遮罩或 DWM 柔亮底釉
            .child(render_backdrop_layers(
                &theme,
                self.state.backdrop_image.clone(),
                self.state.appearance.glass.fit,
            ))
            // Layer 2: 全透明外壳（仅顶栏、工具栏、主卡自身带磨砂玻璃底色，让四周光影自然透出）
            .child(
                div()
                    .relative()
                    .size_full()
                    .flex()
                    .flex_col()
                    .when(!is_fullscreen, |el| el.child(titlebar))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .flex()
                            .flex_col()
                            .track_focus(&self.focus_handle)
                            .child(main_view),
                    ),
            )
            // 下拉二级菜单（高不透明度 >= 0.97 + 投影）
            .when_some(dropdown_overlay, |el, d| el.child(d))
            // 二级菜单居中弹窗
            .when_some(secondary_modal_overlay, |el, m| el.child(m))
            // 各类交互与安全模态层
            .when_some(host_modal_overlay, |el, m| el.child(m))
            .when_some(import_modal_overlay, |el, m| el.child(m))
            .when_some(group_overlay, |el, m| el.child(m))
            .when_some(proxy_modal_overlay, |el, m| el.child(m))
            .when_some(conflict_overlay, |el, m| el.child(m))
            .when_some(password_overlay, |el, m| el.child(m))
            .when_some(close_overlay, |el, m| el.child(m))
            .when_some(command_palette_overlay, |el, cp| el.child(cp))
            // 右下角高清晰 Toast 通知栈
            .when_some(toasts_overlay, |el, t| el.child(t))
    }
}
