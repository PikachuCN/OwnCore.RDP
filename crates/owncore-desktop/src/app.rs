//! OwnCore.RDP 桌面端主根视图（`OwnCoreApp`）、拆出独立会话窗（`PopoutSessionView`）、
//! 全局快捷键动作绑定、Tokio 异步事件泵与全链路交互控制器。

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{
    App, Bounds, ClipboardItem, Context, Div, Entity, FocusHandle, Focusable, KeyBinding,
    KeyDownEvent, MouseButton, PathPromptOptions, Render, SharedString, Stateful, Subscription,
    TitlebarOptions, UniformListScrollHandle, Window, WindowAppearance, WindowBackgroundAppearance,
    WindowBounds, WindowOptions, actions, div, prelude::*, px, size,
};
use owncore_crypto::{KdfParams as CryptoKdfParams, SecretString};
use owncore_protocol::{
    BroadcastCoordinateMode, ColumnDef, ControlPlaneProxyMode, CredentialSource, DEFAULT_RDP_PORT,
    ErrorCode, GroupEntry, HostEntry, PairingSessionMode, PairingStatus, ProxyAuth, ProxyBinding,
    ProxyKind, ProxyProfile, RdpInputEvent, RdpKeyCombo, RdpOptions, RdpSessionConfig,
    RdpSessionState, ReportTicketRequest, ResolvedProxyTarget, SecretRecord, SecurityTier,
    SensitiveString, SshAuth, TicketSessionState, TicketStatus, TotpUnlockRequest, VaultItemType,
    VaultPushRequest, VaultRuntimeMode, WindowArrangeMode, WorkspaceLayoutMode, parse_host_port,
    validate_host,
};
use owncore_proxy::{probe_proxy, probe_target_via_proxy};
use owncore_rdp::{CertTrustPolicy, RdpConnectRequest, RdpEvent, SessionManager};
use owncore_skin::{
    GlassPreset, GlassTuning, ResolvedTheme, SemanticTone, SkinExportRequest, ThemeMode,
    WallpaperFit, WindowMaterial,
};
use owncore_vault::{
    BatchFieldState, ClaimedRdpTicket, ControlPlaneClient, CsvExportOptions,
    DEFAULT_SYNC_PAGE_LIMIT, DecryptedVaultItem, DuplicatePolicy, HttpResponseData,
    ImportFieldTarget, MULTI_VALUE_PLACEHOLDER, OcBackupExportOptions, SnapshotWriteOutcome,
    VMK_HANDOFF_CRED_REF, VaultSyncEngine, apply_find_replace, encrypt_push_item,
    export_csv_to_file, export_ocbackup_to_file, import_from_clipboard_preview, import_from_csv,
    import_from_rdp_files, parse_clipboard_preview, restore_ocbackup_from_file,
};
use uuid::Uuid;

use crate::layout::{GridWallPreset, ScreenRect, compute_window_arrangement};
use crate::logging::{LogLevel, StructuredLogStore};
use crate::platform::{
    CloseBehavior, MAIN_WINDOW_TITLE, SystemTrayManager, TrayCommand, apply_main_window_material,
    hide_main_window_to_tray, position_window_by_title, restore_main_window_from_tray,
    system_idle_seconds, validate_safe_external_url,
};
use crate::state::{
    AppAsyncEvent, AppearanceStudioTab, CloudSyncResult, DesktopState, GroupEditorState,
    GroupFilter, HostModalMode, ImportModalState, ImportSourceTab, MemoryReplayTransport, NavTab,
    PairingDisplayMeta, PasswordPromptState, ProxyEditorState, RdpConnectFailure, SessionTabMeta,
    TofuCertPromptState, current_unix_secs, host_requires_phone_approval,
    resolve_existing_proxy_secret_and_notes,
};
use crate::ui::appearance_studio::{AppearanceStudioCallbacks, render_appearance_studio};
use crate::ui::backdrop::render_backdrop_layers;
use crate::ui::command_palette::{PaletteCommand, build_palette_entries, render_command_palette};
use crate::ui::icons::{DynamicSvgRegistry, IconName};
use crate::ui::log_drawer::render_log_drawer;
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, SegmentOption, button, field_label, modal_shell, segmented_control,
};
use crate::ui::sidebar::{SidebarActions, render_sidebar};
use crate::ui::text_input::{TextInput, TextInputEvent};
use crate::ui::titlebar::render_titlebar;
use crate::ui::toast::render_toast_stack;
use crate::ui::{SharedUiCallback, SharedUiCallback2};
use crate::views::dashboard::{DashboardCallbacks, render_dashboard};
use crate::views::hosts::{
    HostModalInputs, HostsViewCallbacks, ImportModalInputs, render_host_editor_modal,
    render_hosts_view, render_import_modal,
};
use crate::views::proxies::{
    ProxiesViewCallbacks, ProxyModalInputs, render_proxies_view, render_proxy_editor_modal,
};
use crate::views::security::{
    SecurityViewCallbacks, SecurityViewInputs, render_security_view, render_sync_conflict_modal,
};
use crate::views::sessions::{
    SessionsViewCallbacks, render_password_prompt_modal, render_rdp_interactive_surface,
    render_sessions_view, render_tofu_cert_modal,
};
use crate::views::settings::{SettingsViewCallbacks, render_settings_view};

// 注册全部全局桌面快捷键动作
actions!(
    owncore,
    [
        OpenCommandPalette,
        FocusSearch,
        LockVaultNow,
        EmergencyStopBroadcast,
        DismissOverlay,
    ]
);

/// 注册全局快捷键映射（`Ctrl+K`、`Ctrl+F`、`Ctrl+Shift+L`、`Ctrl+Alt+Pause`、`Escape`）。
pub fn register_global_keybindings(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-k", OpenCommandPalette, None),
        KeyBinding::new("ctrl-f", FocusSearch, None),
        KeyBinding::new("ctrl-shift-l", LockVaultNow, None),
        KeyBinding::new("ctrl-alt-pause", EmergencyStopBroadcast, None),
        KeyBinding::new("escape", DismissOverlay, None),
    ]);
}

/// 独立拆出的多显示器 RDP 会话子窗口视图。
pub struct PopoutSessionView {
    session_id: Uuid,
    session_manager: Arc<SessionManager>,
    tokio_rt: Arc<tokio::runtime::Runtime>,
    meta: SessionTabMeta,
    privacy_mode: bool,
    focus_handle: FocusHandle,
}

impl PopoutSessionView {
    pub fn new(
        meta: SessionTabMeta,
        session_manager: Arc<SessionManager>,
        tokio_rt: Arc<tokio::runtime::Runtime>,
        privacy_mode: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let session_id = meta.session_id;
        let focus_handle = cx.focus_handle();

        // 后台刷新此拆出窗口的帧缓冲（~30fps）
        let popout_entity_id = cx.entity().entity_id();
        window
            .spawn(cx, async move |cx| {
                loop {
                    gpui::Timer::after(Duration::from_millis(33)).await;
                    let keep_alive = cx
                        .update(|_window, cx| {
                            cx.notify(popout_entity_id);
                        })
                        .is_ok();
                    if !keep_alive {
                        break;
                    }
                }
            })
            .detach();

        Self {
            session_id,
            session_manager,
            tokio_rt,
            meta,
            privacy_mode,
            focus_handle,
        }
    }
}

impl Focusable for PopoutSessionView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for PopoutSessionView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<ResolvedTheme>().clone();
        if let Some(backend) = self.session_manager.get_session(self.session_id) {
            self.meta.state = backend.state();
            let fb = backend.framebuffer();
            self.meta.refresh_frame_image(&fb);
        }

        let bcast_state = self.session_manager.broadcast().state();
        let is_master =
            bcast_state.active && bcast_state.master_session_id == Some(self.session_id);
        let is_slave =
            bcast_state.active && bcast_state.target_session_ids.contains(&self.session_id);

        let mgr_input = Arc::clone(&self.session_manager);
        let rt_input = Arc::clone(&self.tokio_rt);
        let on_input: SharedUiCallback2<Uuid, RdpInputEvent> =
            std::rc::Rc::new(Box::new(move |sid, ev, _w, _cx| {
                let mgr = Arc::clone(&mgr_input);
                rt_input.spawn(async move {
                    let bcast = mgr.broadcast();
                    let st = bcast.state();
                    if st.active && st.master_session_id == Some(sid) {
                        let _ = bcast.dispatch_from_master(ev, true).await;
                    } else if let Some(be) = mgr.get_session(sid) {
                        let _ = be.send_input(ev).await;
                    }
                });
            }));

        let mgr_combo = Arc::clone(&self.session_manager);
        let rt_combo = Arc::clone(&self.tokio_rt);
        let sid_combo = self.session_id;
        let on_combo: SharedUiCallback<RdpKeyCombo> =
            std::rc::Rc::new(Box::new(move |combo, _w, _cx| {
                let mgr = Arc::clone(&mgr_combo);
                rt_combo.spawn(async move {
                    if let Some(be) = mgr.get_session(sid_combo) {
                        let _ = be.send_input(RdpInputEvent::KeyCombo { combo }).await;
                    }
                });
            }));

        let mgr_disc = Arc::clone(&self.session_manager);
        let rt_disc = Arc::clone(&self.tokio_rt);
        let on_disconnect: SharedUiCallback<Uuid> =
            std::rc::Rc::new(Box::new(move |sid, w, _cx| {
                let mgr = Arc::clone(&mgr_disc);
                rt_disc.spawn(async move {
                    let _ = mgr.disconnect_session(sid).await;
                });
                w.remove_window();
            }));

        let on_nudge: SharedUiCallback2<Uuid, f32> = std::rc::Rc::new(Box::new(|_, _, _, _| {}));

        div()
            .size_full()
            .bg(theme.canvas_solid)
            .flex()
            .flex_col()
            .track_focus(&self.focus_handle)
            .child(render_rdp_interactive_surface(
                &theme,
                &self.meta,
                self.privacy_mode,
                is_master,
                is_slave,
                window.is_fullscreen(),
                on_input,
                on_combo,
                on_disconnect,
                on_nudge,
            ))
    }
}

/// OwnCore.RDP 桌面端主窗口根视图。
pub struct OwnCoreApp {
    state: DesktopState,
    focus_handle: FocusHandle,
    tray: Option<SystemTrayManager>,
    host_list_scroll: UniformListScrollHandle,
    popout_titles: HashMap<Uuid, String>,
    last_pairing_poll: Instant,
    last_tooltip_text: String,
    _subscriptions: Vec<Subscription>,

    // 持久化表单与检索输入框实体
    cmd_palette_input: Entity<TextInput>,
    log_search_input: Entity<TextInput>,
    host_search_input: Entity<TextInput>,
    export_skin_name_input: Entity<TextInput>,
    export_skin_author_input: Entity<TextInput>,

    // 主机编辑弹窗输入框
    hm_name: Entity<TextInput>,
    hm_host: Entity<TextInput>,
    hm_port: Entity<TextInput>,
    hm_domain: Entity<TextInput>,
    hm_user: Entity<TextInput>,
    hm_pass: Entity<TextInput>,
    hm_notes: Entity<TextInput>,

    // 分组弹窗输入框
    grp_name_input: Entity<TextInput>,

    // 批量导入弹窗输入框
    imp_raw_text: Entity<TextInput>,
    imp_find: Entity<TextInput>,
    imp_replace: Entity<TextInput>,
    imp_row_sep: Entity<TextInput>,
    imp_col_sep: Entity<TextInput>,

    // 代理中心输入框
    probe_target_input: Entity<TextInput>,
    pm_name: Entity<TextInput>,
    pm_host: Entity<TextInput>,
    pm_port: Entity<TextInput>,
    pm_user: Entity<TextInput>,
    pm_secret: Entity<TextInput>,
    pm_ssh_fp: Entity<TextInput>,
    pm_timeout: Entity<TextInput>,

    // 工作台与群控输入框
    broadcast_text_input: Entity<TextInput>,
    ask_password_input: Entity<TextInput>,

    // 安全与设置页输入框
    sec_server_url: Entity<TextInput>,
    sec_local_pass: Entity<TextInput>,
    sec_totp_user: Entity<TextInput>,
    sec_totp_code: Entity<TextInput>,
    set_new_col_name: Entity<TextInput>,
    set_backup_pass: Entity<TextInput>,
}

impl Focusable for OwnCoreApp {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl OwnCoreApp {
    /// 构造主窗口根视图并启动后台事件泵、托盘、DWM 同步与窗口监听。
    pub fn new(
        log_store: StructuredLogStore,
        dynamic_svgs: DynamicSvgRegistry,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let system_is_dark = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        let state = DesktopState::initialize(log_store, dynamic_svgs, system_is_dark);

        let resolved = state.resolve_theme();
        cx.set_global(resolved);
        apply_window_material_to_gpui(
            window,
            state.appearance.window_material,
            state.is_dark(),
            state.appearance.reduced_transparency,
        );

        let tray = match SystemTrayManager::initialize() {
            Ok(t) => Some(t),
            Err(err) => {
                tracing::warn!(error = %err, "初始化系统托盘失败，将继续以无托盘模式运行");
                None
            }
        };

        // 创建所有复用文本输入实体
        let cmd_palette_input =
            cx.new(|cx| TextInput::new("搜索主机、分组、代理、命令或「切换皮肤」...", cx));
        let log_search_input = cx.new(|cx| TextInput::new("检索日志关键词...", cx));
        let host_search_input =
            cx.new(|cx| TextInput::new("Ctrl+F 检索名称 / IP / 用户名 / 备注 / 标签...", cx));
        let export_skin_name_input = cx.new(|cx| TextInput::new("如：深海琉璃主题", cx));
        let export_skin_author_input = cx.new(|cx| TextInput::new("作者昵称（可选）", cx));

        let hm_name = cx.new(|cx| TextInput::new("如：生产数据库-01", cx));
        let hm_host =
            cx.new(|cx| TextInput::new("如：10.0.5.8 或 rdp.example.com", cx).monospace(true));
        let hm_port = cx.new(|cx| {
            TextInput::new("3389", cx)
                .with_value("3389")
                .monospace(true)
        });
        let hm_domain = cx.new(|cx| TextInput::new("如：CORP（留空为本机）", cx));
        let hm_user = cx.new(|cx| TextInput::new("如：Administrator", cx));
        let hm_pass = cx.new(|cx| TextInput::new("留空则连接时询问或保留原密码", cx).masked(true));
        let hm_notes =
            cx.new(|cx| TextInput::new("支持备注或 控制台|https://panel.example.com", cx));

        let grp_name_input = cx.new(|cx| TextInput::new("输入分组名称...", cx));

        let imp_raw_text = cx.new(|cx| {
            TextInput::new("粘贴或编辑多行服务器列表（默认 Tab 分列）...", cx)
                .multiline(true)
                .monospace(true)
        });
        let imp_find =
            cx.new(|cx| TextInput::new("查找文本或正则（支持 \\x09）", cx).monospace(true));
        let imp_replace = cx.new(|cx| TextInput::new("替换为...", cx).monospace(true));
        let imp_row_sep = cx.new(|cx| TextInput::new("留空默认按行拆分", cx).monospace(true));
        let imp_col_sep = cx.new(|cx| TextInput::new("留空默认 \\x09 制表符", cx).monospace(true));

        let probe_target_input =
            cx.new(|cx| TextInput::new("目标 RDP 地址（如 10.0.0.8:3389）", cx).monospace(true));
        let pm_name = cx.new(|cx| TextInput::new("如：东京 SOCKS5 代理 / 生产跳板机", cx));
        let pm_host =
            cx.new(|cx| TextInput::new("如：127.0.0.1 或 bastion.example.com", cx).monospace(true));
        let pm_port = cx.new(|cx| {
            TextInput::new("1080", cx)
                .with_value("1080")
                .monospace(true)
        });
        let pm_user = cx.new(|cx| TextInput::new("用户名（可选）", cx));
        let pm_secret = cx.new(|cx| TextInput::new("密码或 SSH 私钥 PEM", cx).masked(true));
        let pm_ssh_fp = cx
            .new(|cx| TextInput::new("SSH 主机公钥 SHA-256（64 位十六进制）", cx).monospace(true));
        let pm_timeout = cx.new(|cx| {
            TextInput::new("10000", cx)
                .with_value("10000")
                .monospace(true)
        });

        let broadcast_text_input = cx.new(|cx| {
            TextInput::new(
                "输入任意中英文文本，经 RDP Unicode PDU 同步群发至全部受控机...",
                cx,
            )
        });
        let ask_password_input =
            cx.new(|cx| TextInput::new("请输入临时 RDP 登录密码", cx).masked(true));

        let server_url_init = state.control_plane_url.clone();
        let sec_server_url = cx.new(|cx| {
            TextInput::new("https://your-owncore.vercel.app", cx)
                .with_value(server_url_init)
                .monospace(true)
        });
        let sec_local_pass =
            cx.new(|cx| TextInput::new("输入至少 6 位本地库主口令...", cx).masked(true));
        let sec_totp_user = cx.new(|cx| TextInput::new("账号名（如 ops_admin）", cx));
        let sec_totp_code = cx.new(|cx| TextInput::new("6 位动态码", cx).monospace(true));
        let set_new_col_name = cx.new(|cx| TextInput::new("输入新自定义列名称（如：机房）", cx));
        let set_backup_pass =
            cx.new(|cx| TextInput::new("输入备份加密/解密口令（至少 6 位）", cx).masked(true));

        // 订阅输入框实时变化驱动视图更新
        let mut subscriptions = Vec::new();
        subscriptions.push(
            cx.subscribe(&host_search_input, |this, _, ev: &TextInputEvent, cx| {
                if let TextInputEvent::Changed(val) = ev {
                    this.state.host_search_query = val.clone();
                    cx.notify();
                }
            }),
        );
        subscriptions.push(cx.subscribe_in(
            &cmd_palette_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| match ev {
                TextInputEvent::Changed(_) => {
                    this.state.command_palette_selected = 0;
                    cx.notify();
                }
                TextInputEvent::Submitted(q) => {
                    let entries = build_palette_entries(&this.state, q);
                    if let Some(first) = entries
                        .get(this.state.command_palette_selected)
                        .or_else(|| entries.first())
                    {
                        this.execute_palette_command(first.command.clone(), window, cx);
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &log_search_input,
            |_this, _, _ev: &TextInputEvent, cx| {
                cx.notify();
            },
        ));
        subscriptions.push(
            cx.subscribe(&sec_server_url, |this, _, ev: &TextInputEvent, _cx| {
                if let TextInputEvent::Changed(val) = ev {
                    this.state.control_plane_url = val.clone();
                    this.state.save_desktop_prefs();
                }
            }),
        );

        // 监听系统明暗主题自动切换
        let entity_appearance = cx.entity().clone();
        subscriptions.push(window.observe_window_appearance(move |window, cx| {
            let is_dark = matches!(
                window.appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            entity_appearance.update(cx, |this, cx| {
                this.state.system_is_dark = is_dark;
                this.refresh_theme_and_backdrop(window, cx);
            });
        }));

        // 监听窗口焦点变化（窗口失焦时自动调暗顶部 1px 镜面高光）
        subscriptions.push(cx.observe_window_activation(window, |this, window, cx| {
            let active = window.is_window_active();
            if this.state.window_focused != active {
                this.state.window_focused = active;
                let resolved = this.state.resolve_theme();
                cx.set_global(resolved);
                cx.notify();
            }
        }));

        // 监听系统窗口关闭请求（支持最小化到托盘 / 询问弹窗 / 直接退出）
        let entity_close = cx.entity().clone();
        window.on_window_should_close(cx, move |_window, cx| {
            let mut allow_close = true;
            entity_close.update(cx, |this, cx| match this.state.close_behavior {
                CloseBehavior::MinimizeToTray => {
                    hide_main_window_to_tray();
                    allow_close = false;
                }
                CloseBehavior::Ask => {
                    this.state.close_confirm_open = true;
                    cx.notify();
                    allow_close = false;
                }
                CloseBehavior::ExitApp => {
                    this.cleanup_before_exit(cx);
                    allow_close = true;
                }
            });
            allow_close
        });

        // 订阅群控控制器后台广播状态流并桥接至 async_tx
        {
            let mut bcast_rx = state.session_manager.broadcast().subscribe_events();
            let tx_bcast = state.async_tx.clone();
            state.tokio_rt.spawn(async move {
                while let Ok(ev) = bcast_rx.recv().await {
                    match ev {
                        owncore_rdp::BroadcastStatusEvent::StateChanged(st) => {
                            let _ = tx_bcast.send(AppAsyncEvent::BroadcastStateChanged(st));
                        }
                        owncore_rdp::BroadcastStatusEvent::EmergencyStopped { reason } => {
                            let _ = tx_bcast.send(AppAsyncEvent::BroadcastEmergencyStopped(reason));
                        }
                        owncore_rdp::BroadcastStatusEvent::TargetDispatchFailed {
                            session_id,
                            error,
                        } => {
                            let _ = tx_bcast.send(AppAsyncEvent::Toast {
                                tone: SemanticTone::Amber,
                                title: format!("群控投递失败 ({})", &session_id.to_string()[..8]),
                                detail: Some(error),
                            });
                        }
                    }
                }
            });
        }

        // 启动 GPUI 主线程高频事件泵（~50ms 周期：处理 Tokio 回调、刷新 RDP 帧缓冲、托盘事件、空闲自动锁屏）
        let entity_pump = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                loop {
                    gpui::Timer::after(Duration::from_millis(50)).await;
                    let ok = cx
                        .update(|window, cx| {
                            entity_pump.update(cx, |this, cx| {
                                this.tick_background_pump(window, cx);
                            });
                        })
                        .is_ok();
                    if !ok {
                        break;
                    }
                }
            })
            .detach();

        let focus_handle = cx.focus_handle();
        window.focus(&focus_handle);

        Self {
            state,
            focus_handle,
            tray,
            host_list_scroll: UniformListScrollHandle::new(),
            popout_titles: HashMap::new(),
            last_pairing_poll: Instant::now(),
            last_tooltip_text: String::new(),
            _subscriptions: subscriptions,
            cmd_palette_input,
            log_search_input,
            host_search_input,
            export_skin_name_input,
            export_skin_author_input,
            hm_name,
            hm_host,
            hm_port,
            hm_domain,
            hm_user,
            hm_pass,
            hm_notes,
            grp_name_input,
            imp_raw_text,
            imp_find,
            imp_replace,
            imp_row_sep,
            imp_col_sep,
            probe_target_input,
            pm_name,
            pm_host,
            pm_port,
            pm_user,
            pm_secret,
            pm_ssh_fp,
            pm_timeout,
            broadcast_text_input,
            ask_password_input,
            sec_server_url,
            sec_local_pass,
            sec_totp_user,
            sec_totp_code,
            set_new_col_name,
            set_backup_pass,
        }
    }

    /// 统一清零所有敏感密码/私钥/动态码/备份口令输入框的内存缓冲。
    fn clear_all_sensitive_inputs(&mut self, cx: &mut Context<Self>) {
        self.hm_pass.update(cx, |i, cx| i.clear(cx));
        self.pm_secret.update(cx, |i, cx| i.clear(cx));
        self.ask_password_input.update(cx, |i, cx| i.clear(cx));
        self.sec_local_pass.update(cx, |i, cx| i.clear(cx));
        self.sec_totp_code.update(cx, |i, cx| i.clear(cx));
        self.set_backup_pass.update(cx, |i, cx| i.clear(cx));
    }

    /// 统一锁屏入口：原地清零 Vault/密钥解析器/配对状态，并同步清空全部敏感 `TextInput`。
    fn lock_vault_now(&mut self, reason: &str, cx: &mut Context<Self>) {
        self.state.lock_vault_and_clear_secrets(reason);
        self.clear_all_sensitive_inputs(cx);
    }

    /// 退出前优雅断开全部 RDP 会话并立即清零内存中所有敏感凭据、密钥与敏感输入框。
    fn cleanup_before_exit(&mut self, cx: &mut Context<Self>) {
        let mgr = Arc::clone(&self.state.session_manager);
        let rt = Arc::clone(&self.state.tokio_rt);
        rt.block_on(async move {
            mgr.disconnect_all().await;
        });
        self.lock_vault_now("应用退出清理", cx);
    }

    /// 统一刷新 `ResolvedTheme`、3 层液态玻璃底图缓存与 Win11 DWM 窗体材质。
    fn refresh_theme_and_backdrop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.recompute_backdrop_image();
        let resolved = self.state.resolve_theme();
        cx.set_global(resolved);
        apply_window_material_to_gpui(
            window,
            self.state.appearance.window_material,
            self.state.is_dark(),
            self.state.appearance.reduced_transparency,
        );
        self.state.save_desktop_prefs();
        cx.notify();
    }

    /// 主事件泵：拉取 Tokio 异步结果、刷新活跃 RDP 帧图像、处理托盘命令与系统空闲自动锁屏。
    fn tick_background_pump(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut dirty = false;

        // 1. 拉取全部 Tokio 异步任务回报事件
        while let Ok(ev) = self.state.async_rx.try_recv() {
            dirty = true;
            self.handle_async_event(ev, window, cx);
        }

        // 2. 刷新活跃 RDP 会话的 GPU 帧缓冲纹理
        for sess in &mut self.state.sessions {
            if let Some(backend) = self.state.session_manager.get_session(sess.session_id) {
                let st = backend.state();
                if st != sess.state {
                    sess.state = st;
                    dirty = true;
                }
                let fb = backend.framebuffer();
                if sess.refresh_frame_image(&fb) {
                    dirty = true;
                }
            }
        }

        // 3. 驱动活跃扫码配对的心跳轮询（每 2 秒）
        if self.state.active_pairing.is_some()
            && self.last_pairing_poll.elapsed() >= Duration::from_secs(2)
        {
            self.last_pairing_poll = Instant::now();
            self.poll_pairing_heartbeat_once();
        }

        // 4. 处理系统托盘命令
        let tray_cmds = self
            .tray
            .as_ref()
            .map(SystemTrayManager::drain_commands)
            .unwrap_or_default();
        for cmd in tray_cmds {
            dirty = true;
            match cmd {
                TrayCommand::OpenMainWindow => {
                    restore_main_window_from_tray();
                    window.activate_window();
                }
                TrayCommand::LockVault => {
                    self.lock_vault_now("已通过系统托盘一键锁定", cx);
                }
                TrayCommand::TogglePrivacyMode => {
                    self.state.privacy_mode = !self.state.privacy_mode;
                }
                TrayCommand::QuitApp => {
                    self.cleanup_before_exit(cx);
                    cx.quit();
                    return;
                }
            }
        }
        if let Some(tray) = &self.tray {
            let active_count = self
                .state
                .sessions
                .iter()
                .filter(|s| s.state.is_active())
                .count();
            let tip = format!(
                "OwnCore.RDP - {} | 活跃会话 {} 台{}",
                if self.state.vault.is_unlocked() {
                    "已解锁"
                } else {
                    "已锁定"
                },
                active_count,
                if self.state.privacy_mode {
                    " | 隐私脱敏"
                } else {
                    ""
                }
            );
            if tip != self.last_tooltip_text {
                tray.update_tooltip(&tip);
                self.last_tooltip_text = tip;
            }
        }

        // 5. 系统键鼠空闲自动锁屏检测（`GetLastInputInfo`）
        if self.state.vault.is_unlocked()
            && let Ok(settings) = self.state.vault.settings()
            && settings.idle_lock_seconds > 0
        {
            let idle = system_idle_seconds();
            if idle >= u64::from(settings.idle_lock_seconds) {
                self.lock_vault_now("检测到系统空闲超时，已自动锁屏并清零内存凭据", cx);
                dirty = true;
            }
        }

        // 6. 过期 Toast 通知清理
        if self.state.prune_expired_toasts() {
            dirty = true;
        }

        if dirty {
            cx.notify();
        }
    }

    fn handle_async_event(
        &mut self,
        event: AppAsyncEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            AppAsyncEvent::SkinsReloaded(list) => {
                self.state.skins = list;
                self.state.backdrop_cache.clear();
                self.refresh_theme_and_backdrop(window, cx);
            }
            AppAsyncEvent::ProxyProbeFinished(res) => {
                if let Some(pid) = res.proxy_id {
                    self.state.probing_ids.remove(&pid);
                    self.state.proxy_probes.insert(pid, res.clone());
                }
                let tone = if res.reachable {
                    SemanticTone::Emerald
                } else {
                    SemanticTone::Rose
                };
                let msg = if res.reachable {
                    format!("代理探测可达 ({} ms)", res.latency_ms.unwrap_or(0))
                } else {
                    format!(
                        "代理探测失败: {}",
                        res.error.as_deref().unwrap_or("未知网络错误")
                    )
                };
                self.state.push_toast(tone, msg, None);
            }
            AppAsyncEvent::TargetProbeFinished { host_id, result } => {
                if host_id != Uuid::nil() {
                    self.state.target_probes.insert(host_id, result.clone());
                }
                let tone = if result.reachable {
                    SemanticTone::Emerald
                } else {
                    SemanticTone::Rose
                };
                let target = format!(
                    "{}:{}",
                    result.target_host.as_deref().unwrap_or("--"),
                    result.target_port.unwrap_or(3389)
                );
                let title = if result.reachable {
                    format!("目标 RDP 可达 · {} ms", result.latency_ms.unwrap_or(0))
                } else {
                    "目标 RDP 端口不可达".to_string()
                };
                self.state.push_toast(tone, title, Some(target));
            }
            AppAsyncEvent::PairingCreated(res) => match res {
                Ok(session) => {
                    self.state.pairing_qr_gen = self.state.pairing_qr_gen.saturating_add(1);
                    let slot = format!("pairing-{}", self.state.pairing_qr_gen);
                    match self
                        .state
                        .dynamic_svgs
                        .register_qr_code(&slot, session.qr_url.expose())
                    {
                        Ok(path) => {
                            self.state.pairing_qr_path = Some(path);
                            self.state.pairing_state = None;
                            self.state.active_pairing_display = Some(PairingDisplayMeta {
                                pairing_id: session.pairing_id.clone(),
                                verification_code: session.verification_code.clone(),
                                expires_at: session.expires_at,
                            });
                            self.state.active_pairing =
                                Some(Arc::new(tokio::sync::Mutex::new(session)));
                            self.state.claimed_ticket_ids.lock().clear();
                            self.state.push_toast(
                                SemanticTone::Accent,
                                "配对二维码已生成",
                                Some("请使用手机浏览器扫码并核对 6 位验证码".to_string()),
                            );
                        }
                        Err(err) => {
                            self.state.push_toast(
                                SemanticTone::Rose,
                                "生成二维码矢量图失败",
                                Some(err),
                            );
                        }
                    }
                }
                Err(err) => {
                    self.state
                        .push_toast(SemanticTone::Rose, "发起扫码配对失败", Some(err));
                }
            },
            AppAsyncEvent::PairingHeartbeat {
                state: pstate,
                approved_until,
                vmk_unlock,
                error,
            } => {
                if let Some(err) = error {
                    tracing::debug!(error = %err, "配对心跳轮询返回异常");
                    return;
                }
                if let Some(until) = approved_until {
                    self.state.session_approved_until = Some(until);
                }
                if matches!(
                    pstate.status,
                    PairingStatus::Closed | PairingStatus::Expired | PairingStatus::Revoked
                ) {
                    self.state.active_pairing = None;
                    self.state.active_pairing_display = None;
                    self.state.claimed_ticket_ids.lock().clear();
                    self.state.pairing_qr_path = None;
                }
                self.state.pairing_state = Some(pstate);

                if let Some((uid, token, vmk)) = vmk_unlock {
                    self.state.vault.unlock_cloud_session(uid, token, vmk);
                    self.state
                        .secret_resolver
                        .sync_from_vault(&self.state.vault);
                    self.state.push_toast(
                        SemanticTone::Emerald,
                        "已通过手机扫码免密解锁云端 E2EE 保险库",
                        Some("正在自动同步云端盲密文资产...".to_string()),
                    );
                    self.trigger_cloud_sync();
                }
            }
            AppAsyncEvent::PairingTicketClaimed(claimed) => {
                self.spawn_connect_claimed_ticket(claimed);
            }
            AppAsyncEvent::TotpUnlockFinished(res) => match res {
                Ok(resp) => {
                    self.state.session_approved_until = Some(resp.expires_at);
                    self.state.vault.set_user_id(resp.user.id);
                    self.state.vault.set_session_token(resp.session_token);
                    self.state.push_toast(
                        SemanticTone::Emerald,
                        "TOTP 认证通过",
                        Some(format!("用户 {} 短期桌面会话已签发", resp.user.username)),
                    );
                    if self.state.vault.is_unlocked() {
                        self.trigger_cloud_sync();
                    }
                }
                Err(err) => {
                    self.state
                        .push_toast(SemanticTone::Rose, "TOTP 解锁失败", Some(err));
                }
            },
            AppAsyncEvent::CloudPullFetched(res) => {
                self.handle_cloud_pull_fetched(res);
            }
            AppAsyncEvent::CloudPushFetched {
                pull_applied,
                pull_deleted,
                pull_conflicts,
                push_outcome,
            } => {
                self.handle_cloud_push_fetched(
                    pull_applied,
                    pull_deleted,
                    pull_conflicts,
                    push_outcome,
                );
            }
            AppAsyncEvent::CloudSyncFinished(res) => {
                self.state.sync_busy = false;
                match res {
                    Ok(summary) => {
                        self.state.persist_vault_if_local();
                        let note = format!(
                            "拉取更新 {} / 删除 {}，推送接受 {}，冲突 {}",
                            summary.pulled_applied,
                            summary.pulled_deleted,
                            summary.pushed_accepted,
                            summary.conflicts.len()
                        );
                        self.state.last_sync_note = Some(note.clone());
                        if !summary.conflicts.is_empty() {
                            self.state.sync_conflicts = summary.conflicts;
                            self.state.push_toast(
                                SemanticTone::Amber,
                                "云端同步检测到版本冲突（HTTP 409）",
                                Some("请在弹窗中逐条选择保留本地、采纳云端或双份保留".to_string()),
                            );
                        } else {
                            self.state.push_toast(
                                SemanticTone::Emerald,
                                "云端零知识同步完成",
                                Some(note),
                            );
                        }
                    }
                    Err(err) => {
                        self.state
                            .push_toast(SemanticTone::Rose, "云端同步失败", Some(err));
                    }
                }
            }
            AppAsyncEvent::RdpConnectFinished {
                session_id,
                host_id,
                username,
                domain,
                approval_ticket_id,
                password_for_retry,
                result,
            } => match result {
                Ok(cert) => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.cert_fingerprint = Some(cert.clone());
                        if let Some(be) = self.state.session_manager.get_session(session_id) {
                            sess.state = be.state();
                        }
                    }
                    if let Some(tid) = approval_ticket_id {
                        self.report_ticket_status(tid, TicketSessionState::Connected, None);
                    }
                    // 更新主机最近连接时间
                    if let Some(hid) = host_id
                        && let Ok(Some(mut host)) =
                            self.state.vault.get_host(hid).map(|o| o.cloned())
                    {
                        host.last_connected_at = Some(current_unix_secs());
                        let _ = self.state.vault.upsert_host(host);
                        self.state.persist_vault_if_local();
                    }
                    self.state.push_toast(
                        SemanticTone::Emerald,
                        "IronRDP 会话连接成功",
                        Some(format!(
                            "服务器证书 SHA-256 已校验: {}...",
                            &cert.sha256_hex[..16]
                        )),
                    );
                }
                Err(RdpConnectFailure::CertificateFirstUse { fingerprint }) => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter()
                        .find(|s| s.session_id == session_id)
                        .cloned()
                    {
                        self.state.pending_tofu_prompt = Some(TofuCertPromptState {
                            session_id,
                            host_id,
                            display_name: sess.display_name,
                            host: sess.host,
                            port: sess.port,
                            username,
                            domain,
                            approval_ticket_id,
                            password: password_for_retry,
                            is_mismatch: false,
                            expected_sha256: None,
                            actual: fingerprint,
                        });
                    }
                }
                Err(RdpConnectFailure::CertificateMismatch { expected, actual }) => {
                    if let Some(tid) = approval_ticket_id.clone() {
                        self.report_ticket_status(
                            tid,
                            TicketSessionState::Failed,
                            Some(ErrorCode::RdpCertMismatch),
                        );
                    }
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter()
                        .find(|s| s.session_id == session_id)
                        .cloned()
                    {
                        self.state.pending_tofu_prompt = Some(TofuCertPromptState {
                            session_id,
                            host_id,
                            display_name: sess.display_name,
                            host: sess.host,
                            port: sess.port,
                            username,
                            domain,
                            approval_ticket_id,
                            password: password_for_retry,
                            is_mismatch: true,
                            expected_sha256: Some(expected),
                            actual,
                        });
                    }
                }
                Err(RdpConnectFailure::Other(msg)) => {
                    if let Some(tid) = approval_ticket_id {
                        self.report_ticket_status(
                            tid,
                            TicketSessionState::Failed,
                            Some(ErrorCode::RdpConnectFailed),
                        );
                    }
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.state = RdpSessionState::Failed {
                            code: ErrorCode::RdpConnectFailed,
                            message: msg.clone(),
                        };
                    }
                    self.state
                        .push_toast(SemanticTone::Rose, "RDP 连接失败", Some(msg));
                }
            },
            AppAsyncEvent::RdpEventReceived { session_id, event } => match event {
                RdpEvent::StateChanged(next) => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.state = next;
                    }
                }
                RdpEvent::ClipboardTextReceived(text) => {
                    cx.write_to_clipboard(ClipboardItem::new_string(text));
                    self.state
                        .push_toast(SemanticTone::Accent, "已同步远端 RDP 剪贴板文本", None);
                }
                RdpEvent::Disconnected { reason } => {
                    let ended_ticket = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                        .and_then(|sess| {
                            sess.state = RdpSessionState::Disconnected;
                            sess.approval_ticket_id.take()
                        });
                    if let Some(tid) = ended_ticket {
                        self.report_ticket_status(tid, TicketSessionState::Ended, None);
                    }
                    tracing::info!(session_id = %session_id, reason = %reason, "RDP 会话断开");
                }
                _ => {}
            },
            AppAsyncEvent::BroadcastStateChanged(st) => {
                self.state.broadcast_state = st;
            }
            AppAsyncEvent::BroadcastEmergencyStopped(reason) => {
                self.state.broadcast_state = self.state.session_manager.broadcast().state();
                self.state
                    .push_toast(SemanticTone::Rose, "群控广播已触发紧急熔断", Some(reason));
            }
            AppAsyncEvent::Toast {
                tone,
                title,
                detail,
            } => {
                self.state.push_toast(tone, title, detail);
            }
        }
    }

    // ------------------------------------------------------------------------
    // 全局快捷键与命令面板执行
    // ------------------------------------------------------------------------

    fn on_action_open_palette(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state.command_palette_open = !self.state.command_palette_open;
        if self.state.command_palette_open {
            self.state.command_palette_selected = 0;
            self.cmd_palette_input.update(cx, |inp, cx| inp.clear(cx));
            let focus = self.cmd_palette_input.read(cx).focus_handle(cx);
            window.focus(&focus);
        }
        cx.notify();
    }

    fn on_action_focus_search(
        &mut self,
        _: &FocusSearch,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state.active_tab = NavTab::Hosts;
        let focus = self.host_search_input.read(cx).focus_handle(cx);
        window.focus(&focus);
        cx.notify();
    }

    fn on_action_lock_vault(
        &mut self,
        _: &LockVaultNow,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.lock_vault_now("已通过快捷键 Ctrl+Shift+L 立即锁定", cx);
        cx.notify();
    }

    fn on_action_emergency_stop(
        &mut self,
        _: &EmergencyStopBroadcast,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.trigger_emergency_stop_broadcast();
        cx.notify();
    }

    fn on_action_dismiss(
        &mut self,
        _: &DismissOverlay,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.state.command_palette_open {
            self.state.command_palette_open = false;
        } else if self.state.close_confirm_open {
            self.state.close_confirm_open = false;
        } else if self.state.pending_tofu_prompt.is_some() {
            self.state.pending_tofu_prompt = None;
        } else if self.state.password_prompt.is_some() {
            self.state.password_prompt = None;
            self.ask_password_input.update(cx, |i, cx| i.clear(cx));
        } else if self.state.host_modal.is_some() {
            self.state.host_modal = None;
            self.hm_pass.update(cx, |i, cx| i.clear(cx));
        } else if self.state.import_modal.is_some() {
            self.state.import_modal = None;
        } else if self.state.group_modal.is_some() {
            self.state.group_modal = None;
        } else if self.state.proxy_modal.is_some() {
            self.state.proxy_modal = None;
            self.pm_secret.update(cx, |i, cx| i.clear(cx));
        } else if self.state.appearance_studio_open {
            self.state.appearance_studio_open = false;
        } else if self.state.log_drawer_open {
            self.state.log_drawer_open = false;
        }
        cx.notify();
    }

    fn execute_palette_command(
        &mut self,
        cmd: PaletteCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.state.command_palette_open = false;
        match cmd {
            PaletteCommand::Navigate(tab) => {
                self.state.active_tab = tab;
            }
            PaletteCommand::ConnectHost(hid) => {
                self.initiate_host_connection(hid, None, window, cx);
            }
            PaletteCommand::FilterGroup(gid) => {
                self.state.active_tab = NavTab::Hosts;
                self.state.group_filter = GroupFilter::Group(gid);
            }
            PaletteCommand::ProbeProxy(pid) => {
                self.state.active_tab = NavTab::Proxies;
                self.spawn_probe_proxy(pid);
            }
            PaletteCommand::SwitchSkin(skin_id) => {
                self.apply_skin_by_id(skin_id, window, cx);
                return;
            }
            PaletteCommand::TogglePrivacy => {
                self.state.privacy_mode = !self.state.privacy_mode;
            }
            PaletteCommand::ToggleTheme => {
                self.toggle_theme_mode(window, cx);
                return;
            }
            PaletteCommand::OpenAppearanceStudio => {
                self.state.appearance_studio_open = true;
            }
            PaletteCommand::ToggleLogDrawer => {
                self.state.log_drawer_open = !self.state.log_drawer_open;
            }
            PaletteCommand::LockVault => {
                self.lock_vault_now("已通过命令面板锁定", cx);
            }
            PaletteCommand::EmergencyStopBroadcast => {
                self.trigger_emergency_stop_broadcast();
            }
        }
        cx.notify();
    }

    // ------------------------------------------------------------------------
    // 外观工坊、皮肤插件导入导出与 DWM 切换
    // ------------------------------------------------------------------------

    fn toggle_theme_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.appearance.theme_mode = if self.state.is_dark() {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        };
        self.refresh_theme_and_backdrop(window, cx);
    }

    fn apply_skin_by_id(&mut self, skin_id: String, window: &mut Window, cx: &mut Context<Self>) {
        self.state.appearance.active_skin_id = skin_id.clone();
        self.state.appearance.use_custom_wallpaper = false;
        if let Some(pkg) = self.state.skin_manager.get_skin(&skin_id) {
            if let Some(g) = pkg.manifest.tokens_for_theme(self.state.is_dark()).glass {
                self.state.appearance.glass = g;
            }
            self.state.push_toast(
                SemanticTone::Accent,
                format!("已切换皮肤：{}", pkg.manifest.name),
                if pkg.imported_from_clashtest {
                    Some("ClashTest 兼容模式生效（已安全忽略 Web 专用 CSS）".to_string())
                } else {
                    None
                },
            );
        }
        self.refresh_theme_and_backdrop(window, cx);
    }

    fn pick_wallpaper_slot(
        &mut self,
        slot: &'static str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Err(msg) = self.state.ensure_disk_write_allowed("导入壁纸") {
            self.state.push_toast(SemanticTone::Amber, msg, None);
            cx.notify();
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 PNG / JPEG / WebP 壁纸图片".into()),
        });
        let entity = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                if let Ok(Ok(Some(paths))) = rx.await
                    && let Some(path) = paths.into_iter().next()
                {
                    let _ = cx.update(|window, cx| {
                        entity.update(cx, |this, cx| {
                            // 异步文件选择器返回后二次校验访客零落地模式，杜绝 TOCTOU 写盘
                            if let Err(msg) = this.state.ensure_disk_write_allowed("导入壁纸") {
                                this.state.push_toast(SemanticTone::Amber, msg, None);
                                cx.notify();
                                return;
                            }
                            match this.state.skin_manager.import_wallpaper_file(&path) {
                                Ok(managed_name) => {
                                    match slot {
                                        "dark" => {
                                            this.state.appearance.custom_wallpaper.dark =
                                                Some(managed_name.clone());
                                        }
                                        "light" => {
                                            this.state.appearance.custom_wallpaper.light =
                                                Some(managed_name.clone());
                                        }
                                        _ => {
                                            this.state.appearance.custom_wallpaper.shared =
                                                Some(managed_name.clone());
                                        }
                                    }
                                    this.state.appearance.use_custom_wallpaper = true;
                                    let _ = this
                                        .state
                                        .skin_manager
                                        .prune_unused_wallpapers_for_settings(
                                            &this.state.appearance,
                                        );
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "自定义壁纸已导入并应用",
                                        Some(managed_name),
                                    );
                                    this.refresh_theme_and_backdrop(window, cx);
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Rose,
                                        "壁纸导入失败",
                                        Some(err.to_string()),
                                    );
                                    cx.notify();
                                }
                            }
                        });
                    });
                }
            })
            .detach();
    }

    fn import_skin_zip_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(msg) = self.state.ensure_disk_write_allowed("导入外部皮肤包") {
            self.state.push_toast(SemanticTone::Amber, msg, None);
            cx.notify();
            return;
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("选择 OwnCore 或 ClashTest .zip 皮肤包".into()),
        });
        let entity = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                if let Ok(Ok(Some(paths))) = rx.await
                    && let Some(path) = paths.into_iter().next()
                {
                    let _ = cx.update(|window, cx| {
                        entity.update(cx, |this, cx| {
                            if let Err(msg) = this.state.ensure_disk_write_allowed("导入外部皮肤包")
                            {
                                this.state.push_toast(SemanticTone::Amber, msg, None);
                                cx.notify();
                                return;
                            }
                            match this.state.skin_manager.import_zip(&path) {
                                Ok(pkg) => {
                                    this.state.skins = this.state.skin_manager.list_summaries();
                                    let detail = if pkg.imported_from_clashtest {
                                        Some(format!(
                                            "以 ClashTest 兼容模式导入：{}",
                                            pkg.compat_notes.join("；")
                                        ))
                                    } else {
                                        Some(format!("皮肤 ID: {}", pkg.manifest.id))
                                    };
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        format!("已导入皮肤：{}", pkg.manifest.name),
                                        detail,
                                    );
                                    this.apply_skin_by_id(pkg.manifest.id, window, cx);
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Rose,
                                        "皮肤包导入被安全防线拦截或格式无效",
                                        Some(err.to_string()),
                                    );
                                    cx.notify();
                                }
                            }
                        });
                    });
                }
            })
            .detach();
    }

    fn export_current_skin_zip(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(msg) = self.state.ensure_disk_write_allowed("导出皮肤压缩包") {
            self.state.push_toast(SemanticTone::Amber, msg, None);
            cx.notify();
            return;
        }
        let name = self
            .export_skin_name_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if name.is_empty() {
            self.state
                .push_toast(SemanticTone::Amber, "请先填写导出皮肤名称", None);
            cx.notify();
            return;
        }
        let author = self
            .export_skin_author_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let req = SkinExportRequest {
            id: None,
            name: name.clone(),
            version: Some("1.0.0".to_string()),
            author: (!author.is_empty()).then_some(author),
            description: Some("由 OwnCore.RDP 外观工坊导出的声明式液态玻璃皮肤包".to_string()),
        };
        let suggested = format!("{}.zip", owncore_skin::slugify_skin_id(None, &name));
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&dir, Some(&suggested));
        let entity = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                if let Ok(Ok(Some(dest))) = rx.await {
                    let _ = cx.update(|_window, cx| {
                        entity.update(cx, |this, cx| {
                            if let Err(msg) = this.state.ensure_disk_write_allowed("导出皮肤压缩包")
                            {
                                this.state.push_toast(SemanticTone::Amber, msg, None);
                                cx.notify();
                                return;
                            }
                            match this.state.skin_manager.export_zip(
                                &dest,
                                &req,
                                &this.state.appearance,
                            ) {
                                Ok(out) => {
                                    this.state.export_skin_expanded = false;
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "皮肤包导出成功",
                                        Some(out.display().to_string()),
                                    );
                                }
                                Err(err) => {
                                    this.state.push_toast(
                                        SemanticTone::Rose,
                                        "皮肤包导出失败",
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
    }

    // ------------------------------------------------------------------------
    // 主机资产管理、多选 BatchHostEditor 与批量导入
    // ------------------------------------------------------------------------

    fn open_create_host_modal(&mut self, cx: &mut Context<Self>) {
        self.state.host_modal = Some(HostModalMode::Create);
        self.state.host_modal_security_tier = SecurityTier::FastSession;
        self.state.host_modal_group_id = match self.state.group_filter {
            GroupFilter::Group(gid) => Some(gid),
            _ => None,
        };
        self.state.host_modal_mark = None;
        self.state.host_modal_proxy = ProxyBinding::Inherit;
        self.state.host_modal_favorite = false;

        self.hm_name.update(cx, |i, cx| {
            i.set_placeholder("如：生产数据库-01", cx);
            i.set_value("", cx);
        });
        self.hm_host.update(cx, |i, cx| {
            i.set_readonly(false, cx);
            i.set_placeholder("如：10.0.5.8 或 rdp.example.com", cx);
            i.set_value("", cx);
        });
        self.hm_port.update(cx, |i, cx| {
            i.set_placeholder("3389", cx);
            i.set_value("3389", cx);
        });
        self.hm_domain.update(cx, |i, cx| {
            i.set_placeholder("可选 Windows 域", cx);
            i.set_value("", cx);
        });
        self.hm_user.update(cx, |i, cx| {
            i.set_placeholder("Administrator", cx);
            i.set_value("Administrator", cx);
        });
        self.hm_pass.update(cx, |i, cx| {
            i.set_placeholder("留空表示连接时询问", cx);
            i.clear(cx);
        });
        self.hm_notes.update(cx, |i, cx| {
            i.set_placeholder("支持备注或 控制台|https://...", cx);
            i.set_value("", cx);
        });
        cx.notify();
    }

    fn open_edit_single_host_modal(&mut self, host_id: Uuid, cx: &mut Context<Self>) {
        let Ok(Some(host)) = self.state.vault.get_host(host_id).map(|o| o.cloned()) else {
            return;
        };
        self.state.host_modal = Some(HostModalMode::EditSingle(host_id));
        self.state.host_modal_security_tier = host.security_tier;
        self.state.host_modal_group_id = host.group_id;
        self.state.host_modal_mark = host.mark;
        self.state.host_modal_proxy = host.proxy_override;
        self.state.host_modal_favorite = host.favorite;

        self.hm_name.update(cx, |i, cx| i.set_value(host.name, cx));
        self.hm_host.update(cx, |i, cx| {
            i.set_readonly(false, cx);
            i.set_value(host.host, cx);
        });
        self.hm_port
            .update(cx, |i, cx| i.set_value(host.port.to_string(), cx));
        self.hm_domain
            .update(cx, |i, cx| i.set_value(host.domain.unwrap_or_default(), cx));
        self.hm_user
            .update(cx, |i, cx| i.set_value(host.username, cx));
        self.hm_pass.update(cx, |i, cx| {
            i.set_placeholder("留空保持原 E2EE 密码不变", cx);
            i.clear(cx);
        });
        self.hm_notes
            .update(cx, |i, cx| i.set_value(host.notes, cx));
        cx.notify();
    }

    fn open_batch_edit_modal(&mut self, cx: &mut Context<Self>) {
        let ids: Vec<Uuid> = self.state.selected_host_ids.iter().copied().collect();
        if ids.len() == 1 {
            self.open_edit_single_host_modal(ids[0], cx);
            return;
        }
        let Ok(editor) = self.state.vault.create_batch_editor(&ids) else {
            return;
        };

        self.state.host_modal_security_tier = editor
            .security_tier
            .display_value()
            .copied()
            .unwrap_or(SecurityTier::FastSession);
        self.state.host_modal_group_id = editor.group_id.display_value().copied().flatten();
        self.state.host_modal_mark = editor.mark.display_value().copied().flatten();
        self.state.host_modal_proxy = editor
            .proxy_override
            .display_value()
            .copied()
            .unwrap_or(ProxyBinding::Inherit);
        self.state.host_modal_favorite = editor.favorite.display_value().copied().unwrap_or(false);

        let set_field =
            |inp: &Entity<TextInput>, state: &BatchFieldState<String>, cx: &mut Context<Self>| {
                inp.update(cx, |i, cx| match state {
                    BatchFieldState::Uniform(v) | BatchFieldState::Updated(v) => {
                        i.set_placeholder("", cx);
                        i.set_value(v.clone(), cx);
                    }
                    BatchFieldState::Multiple => {
                        i.set_placeholder(MULTI_VALUE_PLACEHOLDER, cx);
                        i.set_value("", cx);
                    }
                });
            };

        set_field(&self.hm_name, &editor.name, cx);
        self.hm_host.update(cx, |i, cx| {
            i.set_readonly(editor.is_host_address_readonly(), cx);
            i.set_placeholder(MULTI_VALUE_PLACEHOLDER, cx);
            i.set_value(
                editor
                    .host
                    .display_value()
                    .cloned()
                    .unwrap_or_else(|| MULTI_VALUE_PLACEHOLDER.to_string()),
                cx,
            );
        });
        self.hm_port.update(cx, |i, cx| match editor.port {
            BatchFieldState::Uniform(p) | BatchFieldState::Updated(p) => {
                i.set_placeholder("3389", cx);
                i.set_value(p.to_string(), cx);
            }
            BatchFieldState::Multiple => {
                i.set_placeholder(MULTI_VALUE_PLACEHOLDER, cx);
                i.set_value("", cx);
            }
        });
        self.hm_domain.update(cx, |i, cx| match &editor.domain {
            BatchFieldState::Uniform(d) | BatchFieldState::Updated(d) => {
                i.set_placeholder("可选域", cx);
                i.set_value(d.clone().unwrap_or_default(), cx);
            }
            BatchFieldState::Multiple => {
                i.set_placeholder(MULTI_VALUE_PLACEHOLDER, cx);
                i.set_value("", cx);
            }
        });
        set_field(&self.hm_user, &editor.username, cx);
        self.hm_pass.update(cx, |i, cx| {
            i.set_placeholder(MULTI_VALUE_PLACEHOLDER, cx);
            i.clear(cx);
        });
        set_field(&self.hm_notes, &editor.notes, cx);

        self.state.host_modal = Some(HostModalMode::BatchEdit {
            editor: Box::new(editor),
        });
        cx.notify();
    }

    fn save_host_modal(&mut self, cx: &mut Context<Self>) {
        let Some(mode) = self.state.host_modal.clone() else {
            return;
        };
        let name_val = self.hm_name.read(cx).value().trim().to_string();
        let host_val = self.hm_host.read(cx).value().trim().to_string();
        let port_str = self.hm_port.read(cx).value().trim().to_string();
        let domain_val = self.hm_domain.read(cx).value().trim().to_string();
        let user_val = self.hm_user.read(cx).value().trim().to_string();
        let pass_val = self.hm_pass.read(cx).value_zeroizing();
        let notes_val = self.hm_notes.read(cx).value().to_string();

        match mode {
            HostModalMode::Create => {
                let parsed = match parse_host_port(&host_val, DEFAULT_RDP_PORT) {
                    Ok(p) => p,
                    Err(e) => {
                        self.state.push_toast(
                            SemanticTone::Rose,
                            "主机地址格式无效",
                            Some(e.to_string()),
                        );
                        cx.notify();
                        return;
                    }
                };
                let port: u16 = if port_str.is_empty() {
                    parsed.port
                } else {
                    match port_str.parse::<u16>() {
                        Ok(p) if p > 0 => p,
                        _ => {
                            self.state
                                .push_toast(SemanticTone::Rose, "端口必须为 1..=65535", None);
                            cx.notify();
                            return;
                        }
                    }
                };
                let display_name = if name_val.is_empty() {
                    parsed.host.clone()
                } else {
                    name_val
                };
                let now = current_unix_secs();
                let next_sort = self
                    .state
                    .vault
                    .hosts()
                    .map(|m| m.values().map(|h| h.sort_order).max().unwrap_or(0) + 1)
                    .unwrap_or(1);

                let host = HostEntry {
                    id: Uuid::new_v4(),
                    name: display_name,
                    host: parsed.host,
                    port,
                    domain: (!domain_val.is_empty()).then_some(domain_val),
                    username: if user_val.is_empty() {
                        "Administrator".to_string()
                    } else {
                        user_val
                    },
                    credential_source: CredentialSource::AskOnConnect,
                    security_tier: self.state.host_modal_security_tier,
                    group_id: self.state.host_modal_group_id,
                    mark: self.state.host_modal_mark,
                    tags: Vec::new(),
                    notes: notes_val,
                    custom_fields: std::collections::BTreeMap::new(),
                    proxy_override: self.state.host_modal_proxy,
                    rdp_override: Default::default(),
                    pinned_cert_sha256: None,
                    sort_order: next_sort,
                    favorite: self.state.host_modal_favorite,
                    last_connected_at: None,
                    created_at: now,
                    updated_at: now,
                };
                let pwd = (!pass_val.is_empty()).then(|| SensitiveString::new((*pass_val).clone()));
                match self.state.vault.upsert_host_with_password(host, pwd) {
                    Ok(_) => {
                        self.state.persist_vault_if_local();
                        self.state.host_modal = None;
                        self.hm_pass.update(cx, |i, cx| i.clear(cx));
                        self.state
                            .push_toast(SemanticTone::Emerald, "已新增服务器资产", None);
                    }
                    Err(err) => {
                        self.state.push_toast(
                            SemanticTone::Rose,
                            "保存失败",
                            Some(err.to_string()),
                        );
                    }
                }
            }
            HostModalMode::EditSingle(hid) => {
                let Ok(Some(mut host)) = self.state.vault.get_host(hid).map(|o| o.cloned()) else {
                    return;
                };
                if let Err(e) = validate_host(&host_val) {
                    self.state.push_toast(
                        SemanticTone::Rose,
                        "主机地址格式无效",
                        Some(e.to_string()),
                    );
                    cx.notify();
                    return;
                }
                let Ok(port) = port_str.parse::<u16>() else {
                    self.state
                        .push_toast(SemanticTone::Rose, "端口格式无效", None);
                    cx.notify();
                    return;
                };
                if port == 0 {
                    self.state
                        .push_toast(SemanticTone::Rose, "端口不能为 0", None);
                    cx.notify();
                    return;
                }
                host.name = if name_val.is_empty() {
                    host_val.clone()
                } else {
                    name_val
                };
                host.host = host_val;
                host.port = port;
                host.domain = (!domain_val.is_empty()).then_some(domain_val);
                host.username = user_val;
                host.notes = notes_val;
                host.security_tier = self.state.host_modal_security_tier;
                host.group_id = self.state.host_modal_group_id;
                host.mark = self.state.host_modal_mark;
                host.proxy_override = self.state.host_modal_proxy;
                host.favorite = self.state.host_modal_favorite;

                let res = if !pass_val.is_empty() {
                    self.state.vault.upsert_host_with_password(
                        host,
                        Some(SensitiveString::new((*pass_val).clone())),
                    )
                } else {
                    self.state.vault.upsert_host(host)
                };
                match res {
                    Ok(_) => {
                        self.state.persist_vault_if_local();
                        self.state.host_modal = None;
                        self.hm_pass.update(cx, |i, cx| i.clear(cx));
                        self.state
                            .push_toast(SemanticTone::Emerald, "主机配置已更新", None);
                    }
                    Err(err) => {
                        self.state.push_toast(
                            SemanticTone::Rose,
                            "更新失败",
                            Some(err.to_string()),
                        );
                    }
                }
            }
            HostModalMode::BatchEdit { mut editor } => {
                // 仅在用户输入非空且与原始一致值不同时标记 `Updated`，严格保护未修改的 `（多个值）` 字段
                if !name_val.is_empty()
                    && editor.name.display_value().map(String::as_str) != Some(name_val.as_str())
                {
                    editor.set_name(name_val);
                }
                if !port_str.is_empty()
                    && let Ok(p) = port_str.parse::<u16>()
                    && editor.port.display_value().copied() != Some(p)
                {
                    let _ = editor.set_port(p);
                }
                if !domain_val.is_empty()
                    && editor.domain.display_value().and_then(|d| d.as_deref())
                        != Some(domain_val.as_str())
                {
                    editor.set_domain(Some(domain_val));
                }
                if !user_val.is_empty()
                    && editor.username.display_value().map(String::as_str)
                        != Some(user_val.as_str())
                {
                    editor.set_username(user_val);
                }
                if !pass_val.is_empty() {
                    editor.set_password(Some(SensitiveString::new((*pass_val).clone())));
                }
                if !notes_val.is_empty()
                    && editor.notes.display_value().map(String::as_str) != Some(notes_val.as_str())
                {
                    editor.set_notes(notes_val);
                }

                match self.state.vault.apply_batch_edit(&editor) {
                    Ok(summary) => {
                        self.state.persist_vault_if_local();
                        self.state.host_modal = None;
                        self.hm_pass.update(cx, |i, cx| i.clear(cx));
                        self.state.push_toast(
                            SemanticTone::Emerald,
                            format!(
                                "局部批量编辑完成：已更新 {} 台主机（{} 项变更）",
                                summary.updated_host_ids.len(),
                                summary.modified_field_count
                            ),
                            None,
                        );
                    }
                    Err(err) => {
                        self.state.push_toast(
                            SemanticTone::Rose,
                            "批量编辑失败",
                            Some(err.to_string()),
                        );
                    }
                }
            }
        }
        cx.notify();
    }

    fn toggle_select_host(&mut self, host_id: Uuid, shift_held: bool) {
        if shift_held && let Some(anchor) = self.state.last_selected_host_id {
            let visible = self.state.filtered_sorted_hosts();
            let pos_a = visible.iter().position(|h| h.id == anchor);
            let pos_b = visible.iter().position(|h| h.id == host_id);
            if let (Some(a), Some(b)) = (pos_a, pos_b) {
                let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
                for h in &visible[lo..=hi] {
                    self.state.selected_host_ids.insert(h.id);
                }
                self.state.last_selected_host_id = Some(host_id);
                return;
            }
        }

        if !self.state.selected_host_ids.remove(&host_id) {
            self.state.selected_host_ids.insert(host_id);
        }
        self.state.last_selected_host_id = Some(host_id);
    }

    fn move_host_order(&mut self, host_id: Uuid, delta: i32) {
        let mut visible = self.state.filtered_sorted_hosts();
        let Some(pos) = visible.iter().position(|h| h.id == host_id) else {
            return;
        };
        let target_idx = if delta < 0 {
            pos.saturating_sub(1)
        } else {
            (pos + 1).min(visible.len().saturating_sub(1))
        };
        if target_idx == pos {
            return;
        }
        visible.swap(pos, target_idx);
        for (idx, mut h) in visible.into_iter().enumerate() {
            h.sort_order = (idx as i64) + 1;
            let _ = self.state.vault.upsert_host(h);
        }
        self.state.host_sort = None;
        self.state.persist_vault_if_local();
    }

    // ------------------------------------------------------------------------
    // 代理配置与并发测速
    // ------------------------------------------------------------------------

    fn spawn_probe_proxy(&mut self, proxy_id: Uuid) {
        let Ok(Some(profile)) = self.state.vault.get_proxy(proxy_id).map(|o| o.cloned()) else {
            return;
        };
        self.state.probing_ids.insert(proxy_id);
        let dialer = self.state.proxy_dialer.clone();
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let res = probe_proxy(&dialer, &profile).await;
            let _ = tx.send(AppAsyncEvent::ProxyProbeFinished(res));
        });
    }

    fn spawn_probe_all_proxies(&mut self) {
        let ids: Vec<Uuid> = self
            .state
            .vault
            .proxies()
            .map(|m| m.keys().copied().collect())
            .unwrap_or_default();
        for id in ids {
            self.spawn_probe_proxy(id);
        }
    }

    fn spawn_probe_host_port(&mut self, host_id: Uuid) {
        let Ok(Some(host)) = self.state.vault.get_host(host_id).map(|o| o.cloned()) else {
            return;
        };
        let profile = match self.state.vault.resolve_host_proxy(host_id) {
            Ok(ResolvedProxyTarget::Profile(pid)) => {
                self.state.vault.get_proxy(pid).ok().flatten().cloned()
            }
            _ => None,
        };
        let dialer = self.state.proxy_dialer.clone();
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let result =
                probe_target_via_proxy(&dialer, profile.as_ref(), &host.host, host.port).await;
            let _ = tx.send(AppAsyncEvent::TargetProbeFinished { host_id, result });
        });
    }

    fn open_proxy_modal(&mut self, edit_id: Option<Uuid>, cx: &mut Context<Self>) {
        if let Some(pid) = edit_id
            && let Ok(Some(p)) = self.state.vault.get_proxy(pid).map(|o| o.cloned())
        {
            let ssh_key = matches!(p.ssh_auth, Some(SshAuth::PrivateKey { .. }));
            self.state.proxy_modal = Some(ProxyEditorState {
                editing_id: Some(pid),
                kind: p.kind,
                use_tls: p.use_tls,
                remote_dns: p.remote_dns,
                ssh_use_private_key: ssh_key,
            });
            self.pm_name.update(cx, |i, cx| i.set_value(p.name, cx));
            self.pm_host.update(cx, |i, cx| i.set_value(p.host, cx));
            self.pm_port
                .update(cx, |i, cx| i.set_value(p.port.to_string(), cx));
            let uname = match (&p.ssh_auth, &p.auth) {
                (
                    Some(SshAuth::Password { username, .. } | SshAuth::PrivateKey { username, .. }),
                    _,
                ) => username.clone(),
                (_, ProxyAuth::UsernamePassword { username, .. }) => username.clone(),
                _ => String::new(),
            };
            self.pm_user.update(cx, |i, cx| i.set_value(uname, cx));
            self.pm_secret.update(cx, |i, cx| i.clear(cx));
            self.pm_ssh_fp.update(cx, |i, cx| {
                i.set_value(p.ssh_host_key_sha256.unwrap_or_default(), cx)
            });
            self.pm_timeout.update(cx, |i, cx| {
                i.set_value(p.connect_timeout_ms.to_string(), cx)
            });
        } else {
            self.state.proxy_modal = Some(ProxyEditorState {
                editing_id: None,
                kind: ProxyKind::Socks5,
                use_tls: false,
                remote_dns: true,
                ssh_use_private_key: false,
            });
            self.pm_name.update(cx, |i, cx| i.set_value("", cx));
            self.pm_host
                .update(cx, |i, cx| i.set_value("127.0.0.1", cx));
            self.pm_port.update(cx, |i, cx| i.set_value("1080", cx));
            self.pm_user.update(cx, |i, cx| i.set_value("", cx));
            self.pm_secret.update(cx, |i, cx| i.clear(cx));
            self.pm_ssh_fp.update(cx, |i, cx| i.set_value("", cx));
            self.pm_timeout.update(cx, |i, cx| i.set_value("10000", cx));
        }
        cx.notify();
    }

    fn save_proxy_modal(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = self.state.proxy_modal.clone() else {
            return;
        };
        let name = self.pm_name.read(cx).value().trim().to_string();
        let host = self.pm_host.read(cx).value().trim().to_string();
        let port: u16 = self
            .pm_port
            .read(cx)
            .value()
            .trim()
            .parse()
            .unwrap_or_else(|_| modal.kind.default_port());
        let username = self.pm_user.read(cx).value().trim().to_string();
        let secret_text = self.pm_secret.read(cx).value_zeroizing();
        let ssh_fp = self.pm_ssh_fp.read(cx).value().trim().to_string();
        let timeout_ms: u32 = self
            .pm_timeout
            .read(cx)
            .value()
            .trim()
            .parse()
            .unwrap_or(10_000);

        if name.is_empty() {
            self.state
                .push_toast(SemanticTone::Rose, "代理配置名称不能为空", None);
            cx.notify();
            return;
        }
        if !matches!(modal.kind, ProxyKind::Direct | ProxyKind::System) && host.is_empty() {
            self.state
                .push_toast(SemanticTone::Rose, "代理服务器地址不能为空", None);
            cx.notify();
            return;
        }

        let now = current_unix_secs();
        let existing_proxy = modal
            .editing_id
            .and_then(|pid| self.state.vault.get_proxy(pid).ok().flatten().cloned());
        let (preserved_secret_id, preserved_notes) = resolve_existing_proxy_secret_and_notes(
            existing_proxy.as_ref(),
            modal.kind,
            modal.ssh_use_private_key,
        );

        let secret_id = if !secret_text.is_empty() {
            let sid = preserved_secret_id.unwrap_or_else(Uuid::new_v4);
            let kind_tag = if modal.kind == ProxyKind::SshJump && modal.ssh_use_private_key {
                "ssh_private_key"
            } else {
                "proxy_password"
            };
            let _ = self.state.vault.upsert_secret(SecretRecord {
                id: sid,
                kind: kind_tag.to_string(),
                value: SensitiveString::new((*secret_text).clone()),
                passphrase: None,
                updated_at: now,
            });
            Some(sid)
        } else {
            // 编辑已有代理且密码/私钥输入框留空时，严格继承原有 secret_id，防止静默清空凭据引用
            preserved_secret_id
        };

        let (auth, ssh_auth) = if modal.kind == ProxyKind::SshJump {
            let s_auth = if modal.ssh_use_private_key {
                SshAuth::PrivateKey {
                    username: if username.is_empty() {
                        "root".to_string()
                    } else {
                        username
                    },
                    secret_id,
                    private_key_pem: None,
                    passphrase: None,
                }
            } else {
                SshAuth::Password {
                    username: if username.is_empty() {
                        "root".to_string()
                    } else {
                        username
                    },
                    secret_id,
                    password: None,
                }
            };
            (ProxyAuth::None, Some(s_auth))
        } else if !username.is_empty() {
            (
                ProxyAuth::UsernamePassword {
                    username,
                    secret_id,
                    password: None,
                },
                None,
            )
        } else {
            (ProxyAuth::None, None)
        };

        let profile = ProxyProfile {
            id: modal.editing_id.unwrap_or_else(Uuid::new_v4),
            name,
            kind: modal.kind,
            host,
            port,
            use_tls: modal.use_tls,
            remote_dns: modal.remote_dns,
            auth,
            ssh_auth,
            ssh_host_key_sha256: (!ssh_fp.is_empty()).then_some(ssh_fp),
            connect_timeout_ms: timeout_ms,
            notes: preserved_notes,
            updated_at: now,
        };

        match self.state.vault.upsert_proxy(profile) {
            Ok(_) => {
                self.state
                    .secret_resolver
                    .sync_from_vault(&self.state.vault);
                self.state.persist_vault_if_local();
                self.state.proxy_modal = None;
                self.pm_secret.update(cx, |i, cx| i.clear(cx));
                self.state
                    .push_toast(SemanticTone::Emerald, "代理配置已保存", None);
            }
            Err(err) => {
                self.state
                    .push_toast(SemanticTone::Rose, "保存代理失败", Some(err.to_string()));
            }
        }
        cx.notify();
    }

    // ------------------------------------------------------------------------
    // IronRDP 会话建立、TOFU 证书钉扎、多窗拆出与群控广播
    // ------------------------------------------------------------------------

    fn initiate_host_connection(
        &mut self,
        host_id: Uuid,
        override_password: Option<SecretString>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Ok(Some(host)) = self.state.vault.get_host(host_id).map(|o| o.cloned()) else {
            return;
        };

        // 检查高敏强审批与手机 Vault 策略：无论当前是否已扫码配对，未携带一次性手机审批信封前严禁本地免审批直连
        let tier = self
            .state
            .vault
            .resolve_host_security_tier(host_id)
            .unwrap_or(host.security_tier);
        if host_requires_phone_approval(tier, &host.credential_source) {
            let detail = if self.state.active_pairing.is_some() {
                "请在已配对的手机端选择该主机并点击批准，客户端将自动领取 P-256 端到端信封建立连接"
                    .to_string()
            } else {
                self.state.active_tab = NavTab::Security;
                "请先完成手机扫码配对并由手机端下发一次性 P-256 审批信封".to_string()
            };
            let title = if matches!(host.credential_source, CredentialSource::PhoneVault { .. }) {
                format!("「{}」使用手机端 Vault 凭据，需手机端批准下发", host.name)
            } else {
                format!("「{}」为高敏强审批主机，禁止本地直连", host.name)
            };
            self.state
                .push_toast(SemanticTone::Amber, title, Some(detail));
            cx.notify();
            return;
        }

        // 检查凭据来源：若无存储密码则弹出临时输入密码窗
        if override_password.is_none() {
            let stored = self.state.vault.host_password(host_id).ok().flatten();
            if stored.is_none() {
                self.state.password_prompt = Some(PasswordPromptState {
                    host_id,
                    display_name: host.name,
                    host: host.host,
                    port: host.port,
                    username: host.username,
                });
                self.ask_password_input.update(cx, |i, cx| i.clear(cx));
                let focus = self.ask_password_input.read(cx).focus_handle(cx);
                window.focus(&focus);
                cx.notify();
                return;
            }
        }

        self.state.active_tab = NavTab::Sessions;
        self.spawn_connect_host_internal(host_id, override_password, None, false);
        cx.notify();
    }

    fn spawn_connect_host_internal(
        &mut self,
        host_id: Uuid,
        override_password: Option<SecretString>,
        approval_ticket_id: Option<String>,
        accept_first_use: bool,
    ) {
        let Ok(Some(host)) = self.state.vault.get_host(host_id).map(|o| o.cloned()) else {
            return;
        };

        let password = if let Some(pw) = override_password {
            pw
        } else if let Ok(Some(stored)) = self.state.vault.host_password(host_id) {
            SecretString::new(stored.expose().to_owned())
        } else {
            SecretString::new(String::new())
        };

        let proxy = match self.state.vault.resolve_host_proxy(host_id) {
            Ok(ResolvedProxyTarget::Profile(pid)) => {
                self.state.vault.get_proxy(pid).ok().flatten().cloned()
            }
            _ => None,
        };
        let options = self
            .state
            .vault
            .resolve_host_rdp_options(host_id)
            .unwrap_or_default();

        let session_id = Uuid::new_v4();
        let cfg = RdpSessionConfig {
            session_id,
            host_id: Some(host_id),
            display_name: host.name,
            host: host.host,
            port: host.port,
            domain: host.domain,
            username: host.username,
            options,
            proxy,
            pinned_cert_sha256: host.pinned_cert_sha256,
            approval_ticket_id,
        };

        self.spawn_connect_with_config(cfg, password, accept_first_use);
    }

    /// 消费手机端已审批并解封的一次性 P-256 端到端信封票据，绑定 `approval_ticket_id` 建立 RDP 会话。
    fn spawn_connect_claimed_ticket(&mut self, claimed: ClaimedRdpTicket) {
        let ticket_id = claimed.ticket.ticket_id.clone();
        let host_id = claimed.ticket.host_id;
        let matched_host =
            host_id.and_then(|hid| self.state.vault.get_host(hid).ok().flatten().cloned());

        let (proxy, options, pinned_cert) = if let Some(hid) = host_id
            && let Some(host) = &matched_host
        {
            let proxy = match self.state.vault.resolve_host_proxy(hid) {
                Ok(ResolvedProxyTarget::Profile(pid)) => {
                    self.state.vault.get_proxy(pid).ok().flatten().cloned()
                }
                _ => None,
            };
            let options = self
                .state
                .vault
                .resolve_host_rdp_options(hid)
                .unwrap_or_default();
            (proxy, options, host.pinned_cert_sha256.clone())
        } else {
            let settings = self.state.vault.settings().cloned().unwrap_or_default();
            let proxy = settings
                .global_default_proxy_id
                .and_then(|pid| self.state.vault.get_proxy(pid).ok().flatten().cloned());
            (proxy, settings.default_rdp_options, None)
        };

        let display_name = if !claimed.ticket.host_name.trim().is_empty() {
            claimed.ticket.host_name.clone()
        } else if let Some(host) = &matched_host {
            host.name.clone()
        } else {
            claimed.ticket.host.clone()
        };

        let session_id = Uuid::new_v4();
        let cfg = RdpSessionConfig {
            session_id,
            host_id,
            display_name: display_name.clone(),
            host: claimed.ticket.host,
            port: claimed.ticket.port,
            domain: claimed.credential.domain.or(claimed.ticket.domain),
            username: claimed.credential.username,
            options,
            proxy,
            pinned_cert_sha256: pinned_cert,
            approval_ticket_id: Some(ticket_id),
        };

        self.state.active_tab = NavTab::Sessions;
        self.state.push_toast(
            SemanticTone::Accent,
            format!("已领取手机审批信封：正在连接 {display_name}"),
            Some("一次性端到端解密凭据仅内存使用，绝不入库写盘".to_string()),
        );
        self.spawn_connect_with_config(cfg, claimed.credential.password, false);
    }

    fn spawn_connect_with_config(
        &mut self,
        cfg: RdpSessionConfig,
        password: SecretString,
        accept_first_use: bool,
    ) {
        let session_id = cfg.session_id;
        let host_id = cfg.host_id;
        let username = cfg.username.clone();
        let domain = cfg.domain.clone();
        let approval_ticket_id = cfg.approval_ticket_id.clone();

        let meta = SessionTabMeta {
            session_id,
            display_name: cfg.display_name.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            state: RdpSessionState::Connecting,
            popped_out: false,
            smart_sizing: cfg.options.smart_sizing,
            fullscreen_bar_offset_x: 0.0,
            last_frame_version: 0,
            cached_image: None,
            cert_fingerprint: None,
            approval_ticket_id: approval_ticket_id.clone(),
        };

        self.state.sessions.push(meta);
        self.state.active_session_id = Some(session_id);

        let policy = if accept_first_use {
            CertTrustPolicy::AcceptFirstUse
        } else {
            CertTrustPolicy::StrictFirstUsePrompt
        };

        let password_retry = password.duplicate();
        let request = RdpConnectRequest {
            config: cfg,
            password,
            cert_policy: policy,
        };

        let mgr = Arc::clone(&self.state.session_manager);
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            match mgr.connect_ironrdp_session(request).await {
                Ok((sid, cert)) => {
                    if let Some(backend) = mgr.get_session(sid) {
                        let mut ev_rx = backend.subscribe_events();
                        let tx_ev = tx.clone();
                        tokio::spawn(async move {
                            while let Ok(ev) = ev_rx.recv().await {
                                let _ = tx_ev.send(AppAsyncEvent::RdpEventReceived {
                                    session_id: sid,
                                    event: ev,
                                });
                            }
                        });
                    }
                    let _ = tx.send(AppAsyncEvent::RdpConnectFinished {
                        session_id: sid,
                        host_id,
                        username,
                        domain,
                        approval_ticket_id,
                        password_for_retry: SecretString::new(String::new()),
                        result: Ok(cert),
                    });
                }
                Err(err) => {
                    let _ = tx.send(AppAsyncEvent::RdpConnectFinished {
                        session_id,
                        host_id,
                        username,
                        domain,
                        approval_ticket_id,
                        password_for_retry: password_retry,
                        result: Err(RdpConnectFailure::from(err)),
                    });
                }
            }
        });
    }

    /// 异步向服务端回报已领取手机审批票据的执行状态（`Connecting` / `Connected` / `Failed` / `Ended`）。
    fn report_ticket_status(
        &self,
        ticket_id: String,
        session_state: TicketSessionState,
        error_code: Option<ErrorCode>,
    ) {
        let Some(pairing_arc) = self.state.active_pairing.as_ref().map(Arc::clone) else {
            return;
        };
        let Ok(client) = self.state.build_control_plane_client() else {
            return;
        };
        self.state.tokio_rt.spawn(async move {
            let guard = pairing_arc.lock().await;
            let req = ReportTicketRequest {
                ticket_id,
                session_state,
                error_code,
            };
            if let Err(err) = client.report_ticket(&guard, &req).await {
                tracing::debug!(error = %err, "回报手机审批票据状态失败");
            }
        });
    }

    fn trust_and_pin_tofu_cert(&mut self, cx: &mut Context<Self>) {
        let Some(prompt) = self.state.pending_tofu_prompt.take() else {
            return;
        };
        // 移除旧失败占位会话
        self.state
            .sessions
            .retain(|s| s.session_id != prompt.session_id);

        if let Some(hid) = prompt.host_id
            && let Ok(Some(mut host)) = self.state.vault.get_host(hid).map(|o| o.cloned())
        {
            host.pinned_cert_sha256 = Some(prompt.actual.sha256_hex.clone());
            let _ = self.state.vault.upsert_host(host);
            self.state.persist_vault_if_local();
            self.spawn_connect_host_internal(
                hid,
                Some(prompt.password),
                prompt.approval_ticket_id,
                false,
            );
            self.state.push_toast(
                SemanticTone::Emerald,
                "已钉扎服务器 TLS 证书指纹并重连",
                None,
            );
        } else {
            // 手机 Vault 临时审批票据（未关联本地主机 ID）：本次连接接受并显式钉扎当前指纹重连
            let settings = self.state.vault.settings().cloned().unwrap_or_default();
            let proxy = settings
                .global_default_proxy_id
                .and_then(|pid| self.state.vault.get_proxy(pid).ok().flatten().cloned());
            let cfg = RdpSessionConfig {
                session_id: Uuid::new_v4(),
                host_id: None,
                display_name: prompt.display_name,
                host: prompt.host,
                port: prompt.port,
                domain: prompt.domain,
                username: prompt.username,
                options: settings.default_rdp_options,
                proxy,
                pinned_cert_sha256: Some(prompt.actual.sha256_hex),
                approval_ticket_id: prompt.approval_ticket_id,
            };
            self.spawn_connect_with_config(cfg, prompt.password, false);
            self.state.push_toast(
                SemanticTone::Emerald,
                "已确认本次会话服务器证书指纹并重连",
                None,
            );
        }
        cx.notify();
    }

    fn popout_session_window(&mut self, session_id: Uuid, cx: &mut Context<Self>) {
        let Some(meta) = self
            .state
            .sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
        else {
            return;
        };
        meta.popped_out = true;
        let meta_clone = meta.clone();
        let title = format!(
            "OwnCore.RDP - {} [{}]",
            meta_clone.display_name,
            &session_id.to_string()[..6]
        );
        self.popout_titles.insert(session_id, title.clone());

        let mgr = Arc::clone(&self.state.session_manager);
        let rt = Arc::clone(&self.state.tokio_rt);
        let privacy = self.state.privacy_mode;
        let bounds = Bounds::centered(None, size(px(1120.0), px(680.0)), cx);

        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(TitlebarOptions {
                title: Some(SharedString::from(title)),
                appears_transparent: false,
                traffic_light_position: None,
            }),
            focus: true,
            show: true,
            ..Default::default()
        };

        let _ = cx.open_window(options, move |window, cx| {
            cx.new(|cx| PopoutSessionView::new(meta_clone, mgr, rt, privacy, window, cx))
        });

        self.state.push_toast(
            SemanticTone::Accent,
            "已拆出独立 GPUI 会话窗口",
            Some("可在「多窗拆出」模式下一键网格/水平/垂直/层叠排列".to_string()),
        );
        cx.notify();
    }

    fn arrange_popout_windows(
        &mut self,
        mode: WindowArrangeMode,
        span_all_monitors: bool,
        cx: &mut Context<Self>,
    ) {
        let titles: Vec<String> = self
            .state
            .sessions
            .iter()
            .filter_map(|s| self.popout_titles.get(&s.session_id).cloned())
            .collect();
        if titles.is_empty() {
            self.state.push_toast(
                SemanticTone::Amber,
                "尚无已拆出的独立会话窗口",
                Some("请先点击任意会话的「拆出独立 GPUI 窗口」".to_string()),
            );
            cx.notify();
            return;
        }

        let displays = cx.displays();
        let monitors: Vec<ScreenRect> = displays
            .iter()
            .map(|d| {
                let b = d.bounds();
                ScreenRect::new(
                    f32::from(b.origin.x) as i32,
                    f32::from(b.origin.y) as i32,
                    f32::from(b.size.width) as i32,
                    f32::from(b.size.height) as i32,
                )
            })
            .collect();

        let rects = compute_window_arrangement(mode, titles.len(), &monitors, span_all_monitors);
        for (title, rect) in titles.iter().zip(rects.iter()) {
            position_window_by_title(title, rect.x, rect.y, rect.width, rect.height, false);
        }
        self.state.push_toast(
            SemanticTone::Emerald,
            format!("已排列 {} 个独立会话窗口", titles.len()),
            Some(if span_all_monitors {
                "跨全部显示器模式".to_string()
            } else {
                "当前主显示器模式".to_string()
            }),
        );
        cx.notify();
    }

    fn trigger_emergency_stop_broadcast(&mut self) {
        let bcast = self.state.session_manager.broadcast();
        self.state.tokio_rt.spawn(async move {
            let _ = bcast
                .emergency_stop("用户触发 Ctrl+Alt+Pause 紧急熔断")
                .await;
        });
    }

    // ------------------------------------------------------------------------
    // 安全配对、心跳、TOTP 解锁与云端零知识同步
    // ------------------------------------------------------------------------

    fn start_qr_pairing(&mut self, cx: &mut Context<Self>) {
        self.state.control_plane_url = self.sec_server_url.read(cx).value().trim().to_string();
        let client = match self.state.build_control_plane_client() {
            Ok(c) => c,
            Err(err) => {
                self.state
                    .push_toast(SemanticTone::Rose, "控制面客户端构造失败", Some(err));
                cx.notify();
                return;
            }
        };
        let req_mode = self.state.pairing_mode_request;
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let res = client
                .create_pairing(Some("OwnCore.RDP Windows".to_string()), req_mode)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppAsyncEvent::PairingCreated(res));
        });
    }

    fn poll_pairing_heartbeat_once(&mut self) {
        let Some(pairing_arc) = self.state.active_pairing.as_ref().map(Arc::clone) else {
            return;
        };
        let Ok(client) = self.state.build_control_plane_client() else {
            return;
        };
        let fallback_state =
            self.state
                .pairing_state
                .clone()
                .unwrap_or_else(|| owncore_protocol::PairingState {
                    pairing_id: String::new(),
                    status: PairingStatus::Pending,
                    verification_code: String::new(),
                    session_mode: self.state.pairing_mode_request,
                    expires_at: 0,
                    session_approved_until: None,
                    has_vmk_handoff: false,
                    next_ticket_cursor: 0,
                    tickets: Vec::new(),
                });
        let tx = self.state.async_tx.clone();
        let claimed_set = Arc::clone(&self.state.claimed_ticket_ids);

        // 在 Tokio 后台池异步执行心跳与审批票据原子领取，不阻塞 GPUI 渲染主线程；try_lock 自动避免重入并发
        self.state.tokio_rt.spawn(async move {
            let Ok(mut guard) = pairing_arc.try_lock() else {
                return;
            };
            let res = tokio::time::timeout(
                Duration::from_millis(2500),
                client.heartbeat_pairing_and_decrypt_vmk(&mut guard, None),
            )
            .await;

            match res {
                Ok(Ok(outcome)) => {
                    let approved_tickets: Vec<String> = outcome
                        .response
                        .state
                        .tickets
                        .iter()
                        .filter(|t| {
                            t.status == TicketStatus::Approved
                                && t.has_envelope
                                && t.phone_cred_ref.as_deref() != Some(VMK_HANDOFF_CRED_REF)
                        })
                        .map(|t| t.ticket_id.clone())
                        .collect();

                    let vmk_unlock = outcome.vmk_handoff.and_then(|handoff| {
                        let user = outcome.response.user.as_ref()?;
                        let tok = outcome.response.desktop_session_token.clone()?;
                        Some((user.id, tok, handoff.vmk))
                    });
                    let _ = tx.send(AppAsyncEvent::PairingHeartbeat {
                        approved_until: outcome.response.state.session_approved_until,
                        state: outcome.response.state,
                        vmk_unlock,
                        error: None,
                    });

                    // 自动原子抢占并解封全部已批准的 RDP 审批票据，立即回报 Connecting 状态并驱动建连
                    for ticket_id in approved_tickets {
                        if !claimed_set.lock().insert(ticket_id.clone()) {
                            continue;
                        }
                        match tokio::time::timeout(
                            Duration::from_secs(5),
                            client.claim_rdp_ticket(&guard, &ticket_id, None),
                        )
                        .await
                        {
                            Ok(Ok(claimed)) => {
                                let report_req = ReportTicketRequest {
                                    ticket_id: claimed.ticket.ticket_id.clone(),
                                    session_state: TicketSessionState::Connecting,
                                    error_code: None,
                                };
                                let _ = client.report_ticket(&guard, &report_req).await;
                                let _ = tx.send(AppAsyncEvent::PairingTicketClaimed(claimed));
                            }
                            Ok(Err(err)) => {
                                tracing::warn!(
                                    ticket_id = %ticket_id,
                                    error = %err,
                                    "原子领取或解封手机审批票据失败"
                                );
                                let report_req = ReportTicketRequest {
                                    ticket_id,
                                    session_state: TicketSessionState::Failed,
                                    error_code: Some(ErrorCode::EnvelopeInvalid),
                                };
                                let _ = client.report_ticket(&guard, &report_req).await;
                                let _ = tx.send(AppAsyncEvent::Toast {
                                    tone: SemanticTone::Rose,
                                    title: "手机审批信封解封失败".to_string(),
                                    detail: Some(err.to_string()),
                                });
                            }
                            Err(_) => {
                                // 超时未完成时释放本地占坑标记以便下次心跳重试
                                claimed_set.lock().remove(&ticket_id);
                            }
                        }
                    }
                }
                Ok(Err(err)) => {
                    let _ = tx.send(AppAsyncEvent::PairingHeartbeat {
                        state: fallback_state,
                        approved_until: None,
                        vmk_unlock: None,
                        error: Some(err.to_string()),
                    });
                }
                Err(_) => {}
            }
            drop(guard);
        });
    }

    fn trigger_totp_unlock(&mut self, cx: &mut Context<Self>) {
        let username = self.sec_totp_user.read(cx).value().trim().to_string();
        let code = self.sec_totp_code.read(cx).value().trim().to_string();
        if username.is_empty() || code.len() != 6 {
            self.state
                .push_toast(SemanticTone::Amber, "请输入用户名和 6 位 TOTP 动态码", None);
            cx.notify();
            return;
        }
        let client = match self.state.build_control_plane_client() {
            Ok(c) => c,
            Err(err) => {
                self.state
                    .push_toast(SemanticTone::Rose, "控制面客户端构造失败", Some(err));
                cx.notify();
                return;
            }
        };
        let req = TotpUnlockRequest {
            username,
            code: SensitiveString::new(code),
            device_id: "owncore-win-desktop".to_string(),
            device_name: Some("OwnCore.RDP Windows".to_string()),
            requested_ttl_secs: Some(3600),
        };
        self.sec_totp_code.update(cx, |i, cx| i.clear(cx));
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let res = client.totp_unlock(&req).await.map_err(|e| e.to_string());
            let _ = tx.send(AppAsyncEvent::TotpUnlockFinished(res));
        });
    }

    /// 异步非阻塞触发云端零知识 E2EE 双向同步：
    /// 全部网络拉取与推送均在 Tokio 后台池带超时执行，绝不阻塞 GPUI 渲染主线程。
    fn trigger_cloud_sync(&mut self) {
        if self.state.sync_busy || !self.state.vault.is_unlocked() {
            return;
        }
        let Some(token) = self.state.vault.session_token().cloned() else {
            self.state.push_toast(
                SemanticTone::Amber,
                "云端同步前请先通过手机扫码或 TOTP 获取有效会话令牌",
                None,
            );
            return;
        };
        if self.state.vault.user_id().is_none() {
            self.state
                .push_toast(SemanticTone::Amber, "云端同步前请先完成账号认证绑定", None);
            return;
        }
        let client = match self.state.build_control_plane_client() {
            Ok(c) => c,
            Err(err) => {
                self.state
                    .push_toast(SemanticTone::Rose, "无法构造同步客户端", Some(err));
                return;
            }
        };

        self.state.sync_busy = true;
        let initial_cursor = self.state.vault.sync_cursor();
        let tx = self.state.async_tx.clone();

        self.state.tokio_rt.spawn(async move {
            let mut cursor = initial_cursor;
            let mut pages = Vec::new();
            for _ in 0..64 {
                let res = tokio::time::timeout(
                    Duration::from_secs(15),
                    client.fetch_vault_changes(&token, cursor, Some(DEFAULT_SYNC_PAGE_LIMIT)),
                )
                .await;
                match res {
                    Ok(Ok(page)) => {
                        let has_more = page.has_more;
                        let next_since = page.next_since;
                        pages.push(page);
                        if !has_more || next_since <= cursor {
                            break;
                        }
                        cursor = next_since;
                    }
                    Ok(Err(err)) => {
                        let _ = tx.send(AppAsyncEvent::CloudPullFetched(Err(err.to_string())));
                        return;
                    }
                    Err(_) => {
                        let _ = tx.send(AppAsyncEvent::CloudPullFetched(Err(
                            "云端增量拉取请求超时（15 秒）".to_string(),
                        )));
                        return;
                    }
                }
            }
            let _ = tx.send(AppAsyncEvent::CloudPullFetched(Ok(pages)));
        });
    }

    fn handle_cloud_pull_fetched(
        &mut self,
        res: Result<Vec<owncore_protocol::VaultChangesResponse>, String>,
    ) {
        if !self.state.vault.is_unlocked() {
            self.state.sync_busy = false;
            return;
        }
        let pages = match res {
            Ok(p) => p,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err)));
                return;
            }
        };

        // 通过内存零网络回放传输层驱动 `VaultSyncEngine::pull_changes` 精确更新游标/版本号/解密合并（纯内存 <1ms）
        let mut replay_responses = Vec::with_capacity(pages.len());
        for page in &pages {
            match serde_json::to_vec(page) {
                Ok(body) => replay_responses.push(HttpResponseData { status: 200, body }),
                Err(err) => {
                    let _ = self
                        .state
                        .async_tx
                        .send(AppAsyncEvent::CloudSyncFinished(Err(format!(
                            "同步响应序列化失败: {err}"
                        ))));
                    return;
                }
            }
        }
        let replay_client = match ControlPlaneClient::with_transport(
            "https://replay.local",
            Arc::new(MemoryReplayTransport::new(replay_responses)),
        ) {
            Ok(c) => c,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err.to_string())));
                return;
            }
        };

        let rt = Arc::clone(&self.state.tokio_rt);
        let pull_report = match rt.block_on(VaultSyncEngine::pull_changes(
            &replay_client,
            &mut self.state.vault,
            Some(DEFAULT_SYNC_PAGE_LIMIT),
        )) {
            Ok(r) => r,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err.to_string())));
                return;
            }
        };
        self.state
            .secret_resolver
            .sync_from_vault(&self.state.vault);

        // 若本地无待推脏条目，直接完成同步
        if self.state.vault.dirty_items().is_empty() {
            let _ = self
                .state
                .async_tx
                .send(AppAsyncEvent::CloudSyncFinished(Ok(CloudSyncResult {
                    pulled_applied: pull_report.applied_count,
                    pulled_deleted: pull_report.deleted_count,
                    pushed_accepted: 0,
                    conflicts: pull_report.conflicts,
                })));
            return;
        }

        // 在本地内存加密脏条目为盲态 `VaultPushRequest`，交由 Tokio 后台异步推送（0ms 主线程阻塞）
        let push_req = match self.build_encrypted_push_request() {
            Ok(req) => req,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err)));
                return;
            }
        };
        let Some(token) = self.state.vault.session_token().cloned() else {
            self.state.sync_busy = false;
            return;
        };
        let client = match self.state.build_control_plane_client() {
            Ok(c) => c,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err)));
                return;
            }
        };

        let tx = self.state.async_tx.clone();
        let pull_applied = pull_report.applied_count;
        let pull_deleted = pull_report.deleted_count;
        let pull_conflicts = pull_report.conflicts;
        self.state.tokio_rt.spawn(async move {
            let outcome = match tokio::time::timeout(
                Duration::from_secs(15),
                client.push_vault_changes(&token, &push_req),
            )
            .await
            {
                Ok(Ok(out)) => Ok(out),
                Ok(Err(err)) => Err(err.to_string()),
                Err(_) => Err("云端加密变更推送请求超时（15 秒）".to_string()),
            };
            let _ = tx.send(AppAsyncEvent::CloudPushFetched {
                pull_applied,
                pull_deleted,
                pull_conflicts,
                push_outcome: outcome,
            });
        });
    }

    fn handle_cloud_push_fetched(
        &mut self,
        pull_applied: usize,
        pull_deleted: usize,
        mut pull_conflicts: Vec<owncore_vault::SyncConflict>,
        push_outcome: Result<owncore_vault::VaultPushOutcome, String>,
    ) {
        if !self.state.vault.is_unlocked() {
            self.state.sync_busy = false;
            return;
        }
        let outcome = match push_outcome {
            Ok(o) => o,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err)));
                return;
            }
        };

        let status = if outcome.had_http_conflict { 409 } else { 200 };
        let body = match serde_json::to_vec(&outcome.response) {
            Ok(b) => b,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(format!(
                        "推送响应序列化失败: {err}"
                    ))));
                return;
            }
        };
        let replay_client = match ControlPlaneClient::with_transport(
            "https://replay.local",
            Arc::new(MemoryReplayTransport::new(vec![HttpResponseData {
                status,
                body,
            }])),
        ) {
            Ok(c) => c,
            Err(err) => {
                let _ = self
                    .state
                    .async_tx
                    .send(AppAsyncEvent::CloudSyncFinished(Err(err.to_string())));
                return;
            }
        };

        let rt = Arc::clone(&self.state.tokio_rt);
        let final_res = match rt.block_on(VaultSyncEngine::push_dirty_items(
            &replay_client,
            &mut self.state.vault,
        )) {
            Ok(push_report) => {
                pull_conflicts.extend(push_report.conflicts);
                Ok(CloudSyncResult {
                    pulled_applied: pull_applied,
                    pulled_deleted: pull_deleted,
                    pushed_accepted: push_report.accepted_count,
                    conflicts: pull_conflicts,
                })
            }
            Err(err) => Err(err.to_string()),
        };
        let _ = self
            .state
            .async_tx
            .send(AppAsyncEvent::CloudSyncFinished(final_res));
    }

    fn build_encrypted_push_request(&self) -> Result<VaultPushRequest, String> {
        let vmk = self
            .state
            .vault
            .vmk()
            .map_err(|e| e.to_string())?
            .duplicate();
        let user_id = self
            .state
            .vault
            .user_id()
            .ok_or_else(|| "云端同步缺少绑定 user_id".to_string())?;
        let versions = self.state.vault.item_versions();
        let mut items = Vec::with_capacity(self.state.vault.dirty_items().len());

        for (&id, op) in self.state.vault.dirty_items() {
            let expected_version = versions.get(&id).copied().unwrap_or(0);
            let local_payload = if op.deleted {
                None
            } else {
                match op.item_type {
                    VaultItemType::Host => self
                        .state
                        .vault
                        .get_host(id)
                        .ok()
                        .flatten()
                        .cloned()
                        .map(DecryptedVaultItem::Host),
                    VaultItemType::Group => self
                        .state
                        .vault
                        .get_group(id)
                        .ok()
                        .flatten()
                        .cloned()
                        .map(DecryptedVaultItem::Group),
                    VaultItemType::Column => self
                        .state
                        .vault
                        .columns()
                        .ok()
                        .and_then(|cols| cols.iter().find(|c| c.id == id).cloned())
                        .map(DecryptedVaultItem::Column),
                    VaultItemType::Proxy => self
                        .state
                        .vault
                        .get_proxy(id)
                        .ok()
                        .flatten()
                        .cloned()
                        .map(DecryptedVaultItem::Proxy),
                    VaultItemType::Settings => self
                        .state
                        .vault
                        .settings()
                        .ok()
                        .cloned()
                        .map(DecryptedVaultItem::Settings),
                    VaultItemType::Secret => self
                        .state
                        .vault
                        .get_secret(id)
                        .ok()
                        .flatten()
                        .cloned()
                        .map(DecryptedVaultItem::Secret),
                }
            };
            let enc = encrypt_push_item(
                &vmk,
                user_id,
                id,
                op.item_type,
                expected_version,
                local_payload.as_ref(),
            )
            .map_err(|e| e.to_string())?;
            items.push(enc);
        }

        Ok(VaultPushRequest { items })
    }

    // ------------------------------------------------------------------------
    // 分组弹窗与关闭确认弹窗渲染
    // ------------------------------------------------------------------------

    fn render_group_modal(&self, theme: &ResolvedTheme, cx: &mut Context<Self>) -> Stateful<Div> {
        let Some(modal) = &self.state.group_modal else {
            return div().id("modal-group-empty");
        };
        let tier = modal.default_security_tier;
        let on_set_tier = cx.listener(|this, _ev: &gpui::MouseDownEvent, _, _| {
            let _ = this;
        });
        let _ = on_set_tier;

        let entity_tier = cx.entity().clone();
        let entity_save = cx.entity().clone();
        let entity_close = cx.entity().clone();
        let entity_close2 = cx.entity().clone();

        let body = div()
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(theme, "分组名称", None))
                    .child(self.grp_name_input.clone()),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(field_label(
                        theme,
                        "分组默认安全等级（子主机自动继承）",
                        None,
                    ))
                    .child(segmented_control(
                        "grp-tier",
                        theme,
                        tier,
                        vec![
                            SegmentOption {
                                value: None,
                                label: "继承系统默认".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: Some(SecurityTier::FastSession),
                                label: "日常快连".into(),
                                icon: None,
                            },
                            SegmentOption {
                                value: Some(SecurityTier::RequirePhoneApproval),
                                label: "高敏强审批".into(),
                                icon: None,
                            },
                        ],
                        move |next_t, _w, cx| {
                            entity_tier.update(cx, |this, cx| {
                                if let Some(m) = &mut this.state.group_modal {
                                    m.default_security_tier = next_t;
                                }
                                cx.notify();
                            });
                        },
                    )),
            )
            .into_any_element();

        modal_shell(
            "modal-group-editor",
            theme,
            px(460.0),
            if modal.editing_id.is_some() {
                "编辑资产分组"
            } else {
                "新建资产分组"
            },
            Some("分组可统一继承安全等级与代理策略".into()),
            body,
            vec![
                button(
                    "grp-modal-cancel",
                    theme,
                    "取消",
                    None,
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    entity_close.update(cx, |this, cx| {
                        this.state.group_modal = None;
                        cx.notify();
                    });
                })
                .into_any_element(),
                button(
                    "grp-modal-save",
                    theme,
                    "保存分组",
                    Some(IconName::Check),
                    ButtonVariant::Accent,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    entity_save.update(cx, |this, cx| {
                        let name = this.grp_name_input.read(cx).value().trim().to_string();
                        if name.is_empty() {
                            this.state
                                .push_toast(SemanticTone::Rose, "分组名称不能为空", None);
                            cx.notify();
                            return;
                        }
                        if let Some(m) = this.state.group_modal.take() {
                            let now = current_unix_secs();
                            let entry = GroupEntry {
                                id: m.editing_id.unwrap_or_else(Uuid::new_v4),
                                name,
                                parent_id: None,
                                is_expanded: true,
                                proxy_override: m.proxy_override,
                                default_security_tier: m.default_security_tier,
                                sort_order: this
                                    .state
                                    .vault
                                    .groups()
                                    .map(|g| g.len() as i64)
                                    .unwrap_or(0),
                                updated_at: now,
                            };
                            let _ = this.state.vault.upsert_group(entry);
                            this.state.persist_vault_if_local();
                            this.state
                                .push_toast(SemanticTone::Emerald, "分组已保存", None);
                        }
                        cx.notify();
                    });
                })
                .into_any_element(),
            ],
            move |_w, cx| {
                entity_close2.update(cx, |this, cx| {
                    this.state.group_modal = None;
                    cx.notify();
                });
            },
        )
    }

    fn render_close_confirm_modal(
        &self,
        theme: &ResolvedTheme,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let e_tray = cx.entity().clone();
        let e_exit = cx.entity().clone();
        let e_cancel = cx.entity().clone();
        let e_close = cx.entity().clone();

        let body = div()
            .text_size(px(12.5))
            .text_color(theme.text_secondary)
            .child("请选择关闭主窗口时的操作：最小化到系统托盘将保持现有 RDP 会话与快速唤醒；直接退出将断开所有连接并清零内存中的密钥与凭据。")
            .into_any_element();

        modal_shell(
            "modal-close-confirm",
            theme,
            px(460.0),
            "关闭 OwnCore.RDP",
            Some("可在「系统设置」中更改默认关闭行为".into()),
            body,
            vec![
                button(
                    "close-modal-cancel",
                    theme,
                    "取消",
                    None,
                    ButtonVariant::Ghost,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    e_cancel.update(cx, |this, cx| {
                        this.state.close_confirm_open = false;
                        cx.notify();
                    });
                })
                .into_any_element(),
                button(
                    "close-modal-tray",
                    theme,
                    "最小化到托盘",
                    Some(IconName::Minimize2),
                    ButtonVariant::Secondary,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    e_tray.update(cx, |this, cx| {
                        this.state.close_confirm_open = false;
                        hide_main_window_to_tray();
                        cx.notify();
                    });
                })
                .into_any_element(),
                button(
                    "close-modal-quit",
                    theme,
                    "退出并清零内存",
                    Some(IconName::X),
                    ButtonVariant::Danger,
                    ButtonSize::Sm,
                    false,
                )
                .on_mouse_down(MouseButton::Left, move |_, _w, cx| {
                    e_exit.update(cx, |this, cx| {
                        this.cleanup_before_exit(cx);
                        cx.quit();
                    });
                })
                .into_any_element(),
            ],
            move |_w, cx| {
                e_close.update(cx, |this, cx| {
                    this.state.close_confirm_open = false;
                    cx.notify();
                });
            },
        )
    }
}

impl Render for OwnCoreApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.global::<ResolvedTheme>().clone();
        let is_fullscreen = window.is_fullscreen();
        let me = cx.entity().clone();

        // 1. 标题栏
        let me_tb_sec = me.clone();
        let me_tb_close = me.clone();
        let titlebar = render_titlebar(
            &theme,
            &self.state,
            window,
            move |_w, cx| {
                me_tb_sec.update(cx, |this, cx| {
                    this.state.active_tab = NavTab::Security;
                    cx.notify();
                });
            },
            move |_w, cx| {
                me_tb_close.update(cx, |this, cx| match this.state.close_behavior {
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
            },
        );

        // 2. 左侧导航栏
        let sidebar = render_sidebar(
            &theme,
            &self.state,
            SidebarActions {
                on_select_tab: {
                    let e = me.clone();
                    Box::new(move |tab, _w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.active_tab = tab;
                            cx.notify();
                        });
                    })
                },
                on_open_command_palette: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| {
                            this.on_action_open_palette(&OpenCommandPalette, w, cx);
                        });
                    })
                },
                on_toggle_privacy: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.privacy_mode = !this.state.privacy_mode;
                            cx.notify();
                        });
                    })
                },
                on_toggle_theme: {
                    let e = me.clone();
                    Box::new(move |w, cx| {
                        e.update(cx, |this, cx| this.toggle_theme_mode(w, cx));
                    })
                },
                on_lock_vault: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.lock_vault_now("已手动锁定保险库", cx);
                            cx.notify();
                        });
                    })
                },
                on_toggle_studio: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.appearance_studio_open = !this.state.appearance_studio_open;
                            cx.notify();
                        });
                    })
                },
                on_toggle_logs: {
                    let e = me.clone();
                    Box::new(move |_w, cx| {
                        e.update(cx, |this, cx| {
                            this.state.log_drawer_open = !this.state.log_drawer_open;
                            cx.notify();
                        });
                    })
                },
            },
        );

        // 3. 主业务内容区（6 大视图）
        let active_view = match self.state.active_tab {
            NavTab::Dashboard => render_dashboard(
                &theme,
                &self.state,
                DashboardCallbacks {
                    on_navigate: {
                        let e = me.clone();
                        Box::new(move |tab, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_tab = tab;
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
                    on_open_new_host: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_tab = NavTab::Hosts;
                                this.open_create_host_modal(cx);
                            });
                        })
                    },
                    on_start_pairing: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.start_qr_pairing(cx));
                        })
                    },
                    on_probe_all_proxies: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.spawn_probe_all_proxies();
                                cx.notify();
                            });
                        })
                    },
                    on_enter_guest_mode: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state
                                    .switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            NavTab::Hosts => render_hosts_view(
                &theme,
                &self.state,
                &self.host_search_input,
                &self.host_list_scroll,
                HostsViewCallbacks {
                    on_select_group: {
                        let e = me.clone();
                        Box::new(move |flt, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.group_filter = flt;
                                cx.notify();
                            });
                        })
                    },
                    on_toggle_group_sidebar: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.groups_sidebar_collapsed =
                                    !this.state.groups_sidebar_collapsed;
                                cx.notify();
                            });
                        })
                    },
                    on_open_group_modal: {
                        let e = me.clone();
                        Box::new(move |gid_opt, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Some(gid) = gid_opt
                                    && let Ok(Some(g)) =
                                        this.state.vault.get_group(gid).map(|o| o.cloned())
                                {
                                    this.grp_name_input
                                        .update(cx, |i, cx| i.set_value(g.name, cx));
                                    this.state.group_modal = Some(GroupEditorState {
                                        editing_id: Some(gid),
                                        default_security_tier: g.default_security_tier,
                                        proxy_override: g.proxy_override,
                                    });
                                } else {
                                    this.grp_name_input.update(cx, |i, cx| i.set_value("", cx));
                                    this.state.group_modal = Some(GroupEditorState {
                                        editing_id: None,
                                        default_security_tier: None,
                                        proxy_override: ProxyBinding::Inherit,
                                    });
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
                                            g.sort_order = i as i64;
                                            let _ = this.state.vault.upsert_group(g);
                                        }
                                        this.state.persist_vault_if_local();
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_cycle_sort: {
                        let e = me.clone();
                        Box::new(move |key, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.cycle_host_sort(&key);
                                cx.notify();
                            });
                        })
                    },
                    on_toggle_select_all: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let vis = this.state.filtered_sorted_hosts();
                                let all_selected = !vis.is_empty()
                                    && vis
                                        .iter()
                                        .all(|h| this.state.selected_host_ids.contains(&h.id));
                                if all_selected {
                                    for h in vis {
                                        this.state.selected_host_ids.remove(&h.id);
                                    }
                                } else {
                                    for h in vis {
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
                    on_clear_selection: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.selected_host_ids.clear();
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
                    on_batch_connect: {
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
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.open_create_host_modal(cx));
                        })
                    },
                    on_open_edit_host: {
                        let e = me.clone();
                        Box::new(move |hid, _w, cx| {
                            e.update(cx, |this, cx| this.open_edit_single_host_modal(hid, cx));
                        })
                    },
                    on_open_batch_edit: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.open_batch_edit_modal(cx));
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
                    on_probe_host_port: {
                        let e = me.clone();
                        Box::new(move |hid, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.spawn_probe_host_port(hid);
                                cx.notify();
                            });
                        })
                    },
                    on_batch_set_mark: {
                        let e = me.clone();
                        Box::new(move |mk, _w, cx| {
                            e.update(cx, |this, cx| {
                                let ids: Vec<Uuid> =
                                    this.state.selected_host_ids.iter().copied().collect();
                                if this.state.vault.batch_set_mark(&ids, mk).is_ok() {
                                    this.state.persist_vault_if_local();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已批量更新彩色标记",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_batch_set_tier: {
                        let e = me.clone();
                        Box::new(move |tier, _w, cx| {
                            e.update(cx, |this, cx| {
                                let ids: Vec<Uuid> =
                                    this.state.selected_host_ids.iter().copied().collect();
                                if this.state.vault.batch_set_security_tier(&ids, tier).is_ok() {
                                    this.state.persist_vault_if_local();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已批量更新安全等级",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_batch_move_group: {
                        let e = me.clone();
                        Box::new(move |gid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let ids: Vec<Uuid> =
                                    this.state.selected_host_ids.iter().copied().collect();
                                if this.state.vault.batch_move_group(&ids, gid).is_ok() {
                                    this.state.persist_vault_if_local();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已批量移动分组",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_batch_set_proxy: {
                        let e = me.clone();
                        Box::new(move |binding, _w, cx| {
                            e.update(cx, |this, cx| {
                                let ids: Vec<Uuid> =
                                    this.state.selected_host_ids.iter().copied().collect();
                                if this.state.vault.batch_set_proxy(&ids, binding).is_ok() {
                                    this.state.persist_vault_if_local();
                                    this.state.push_toast(
                                        SemanticTone::Emerald,
                                        "已批量更新代理策略",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_batch_delete: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let ids: Vec<Uuid> = this.state.selected_host_ids.drain().collect();
                                for hid in &ids {
                                    let _ = this.state.vault.remove_host(*hid);
                                }
                                this.state.persist_vault_if_local();
                                this.state.push_toast(
                                    SemanticTone::Amber,
                                    format!("已批量删除 {} 台主机", ids.len()),
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_open_import_modal: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.import_modal = Some(ImportModalState::default());
                                cx.notify();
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
                    on_open_security: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_tab = NavTab::Security;
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            NavTab::Sessions => render_sessions_view(
                &theme,
                &self.state,
                window,
                &self.broadcast_text_input,
                SessionsViewCallbacks {
                    on_set_layout: {
                        let e = me.clone();
                        Box::new(move |mode, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.workspace_layout = mode;
                                cx.notify();
                            });
                        })
                    },
                    on_set_grid_preset: {
                        let e = me.clone();
                        Box::new(move |preset: GridWallPreset, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.grid_wall_preset = preset;
                                cx.notify();
                            });
                        })
                    },
                    on_select_session: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_session_id = Some(sid);
                                cx.notify();
                            });
                        })
                    },
                    on_focus_and_zoom_tab: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_session_id = Some(sid);
                                this.state.workspace_layout = WorkspaceLayoutMode::Tabs;
                                cx.notify();
                            });
                        })
                    },
                    on_disconnect_session: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let mgr = Arc::clone(&this.state.session_manager);
                                this.state.tokio_rt.spawn(async move {
                                    let _ = mgr.disconnect_session(sid).await;
                                });
                                this.state.sessions.retain(|s| s.session_id != sid);
                                this.popout_titles.remove(&sid);
                                if this.state.active_session_id == Some(sid) {
                                    this.state.active_session_id =
                                        this.state.sessions.first().map(|s| s.session_id);
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_disconnect_all: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let mgr = Arc::clone(&this.state.session_manager);
                                this.state.tokio_rt.spawn(async move {
                                    mgr.disconnect_all().await;
                                });
                                this.state.sessions.clear();
                                this.popout_titles.clear();
                                this.state.active_session_id = None;
                                this.state.push_toast(
                                    SemanticTone::Amber,
                                    "已断开全部 RDP 会话",
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_popout_session: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            e.update(cx, |this, cx| this.popout_session_window(sid, cx));
                        })
                    },
                    on_arrange_popouts: {
                        let e = me.clone();
                        Box::new(move |mode, shift, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.arrange_popout_windows(mode, shift, cx);
                            });
                        })
                    },
                    on_toggle_smart_sizing: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Some(s) =
                                    this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                {
                                    s.smart_sizing = !s.smart_sizing;
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_sync_clipboard_to_remote: {
                        let e = me.clone();
                        Box::new(move |sid, _w, cx| {
                            let text_opt = cx.read_from_clipboard().and_then(|c| c.text());
                            e.update(cx, |this, cx| {
                                if let Some(text) = text_opt {
                                    let mgr = Arc::clone(&this.state.session_manager);
                                    this.state.tokio_rt.spawn(async move {
                                        if let Some(be) = mgr.get_session(sid) {
                                            let _ = be.set_clipboard(text).await;
                                        }
                                    });
                                    this.state.push_toast(
                                        SemanticTone::Accent,
                                        "已推送本机剪贴板文本至远端会话",
                                        None,
                                    );
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_request_resize: {
                        let e = me.clone();
                        Box::new(move |sid, w_px, h_px, _w, cx| {
                            e.update(cx, |this, cx| {
                                let mgr = Arc::clone(&this.state.session_manager);
                                this.state.tokio_rt.spawn(async move {
                                    if let Some(be) = mgr.get_session(sid) {
                                        let _ = be.resize(w_px, h_px, None).await;
                                    }
                                });
                                this.state.push_toast(
                                    SemanticTone::Accent,
                                    format!("已发送动态分辨率调整请求 ({w_px}x{h_px})"),
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_send_rdp_input: {
                        let e = me.clone();
                        Box::new(move |sid, ev, _w, cx| {
                            e.update(cx, |this, _cx| {
                                let mgr = Arc::clone(&this.state.session_manager);
                                this.state.tokio_rt.spawn(async move {
                                    let bcast = mgr.broadcast();
                                    let st = bcast.state();
                                    if st.active && st.master_session_id == Some(sid) {
                                        let _ = bcast.dispatch_from_master(ev, true).await;
                                    } else if let Some(be) = mgr.get_session(sid) {
                                        let _ = be.send_input(ev).await;
                                    }
                                });
                            });
                        })
                    },
                    on_toggle_broadcast_bar: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.broadcast_bar_expanded =
                                    !this.state.broadcast_bar_expanded;
                                cx.notify();
                            });
                        })
                    },
                    on_start_or_stop_broadcast: {
                        let e = me.clone();
                        Box::new(move |start, _w, cx| {
                            e.update(cx, |this, cx| {
                                let bcast = this.state.session_manager.broadcast();
                                if start {
                                    let master = this
                                        .state
                                        .broadcast_state
                                        .master_session_id
                                        .or(this.state.active_session_id)
                                        .or_else(|| {
                                            this.state.sessions.first().map(|s| s.session_id)
                                        });
                                    if let Some(mid) = master {
                                        let targets: Vec<Uuid> = if this
                                            .state
                                            .broadcast_state
                                            .target_session_ids
                                            .is_empty()
                                        {
                                            this.state
                                                .sessions
                                                .iter()
                                                .map(|s| s.session_id)
                                                .filter(|id| *id != mid)
                                                .collect()
                                        } else {
                                            this.state.broadcast_state.target_session_ids.clone()
                                        };
                                        match bcast.start(mid, targets) {
                                            Ok(()) => {
                                                this.state.broadcast_state = bcast.state();
                                                this.state.push_toast(
                                                    SemanticTone::Amber,
                                                    "协议层群控广播已启动",
                                                    Some(
                                                        "随时按 Ctrl+Alt+Pause 触发紧急熔断"
                                                            .to_string(),
                                                    ),
                                                );
                                            }
                                            Err(err) => {
                                                this.state.push_toast(
                                                    SemanticTone::Rose,
                                                    "启动群控失败",
                                                    Some(err.to_string()),
                                                );
                                            }
                                        }
                                    }
                                } else {
                                    bcast.stop();
                                    this.state.broadcast_state = bcast.state();
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_set_broadcast_master: {
                        let e = me.clone();
                        Box::new(move |mid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let bcast = this.state.session_manager.broadcast();
                                let targets: Vec<Uuid> = this
                                    .state
                                    .sessions
                                    .iter()
                                    .map(|s| s.session_id)
                                    .filter(|id| *id != mid)
                                    .collect();
                                let _ = bcast.start(mid, targets);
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
                                let currently_paused =
                                    this.state.broadcast_state.paused_session_ids.contains(&tid);
                                bcast.set_target_paused(tid, !currently_paused);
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
                            e.update(cx, |this, cx| {
                                let text = this.broadcast_text_input.read(cx).value().to_string();
                                if text.is_empty() {
                                    return;
                                }
                                let bcast = this.state.session_manager.broadcast();
                                let tx = this.state.async_tx.clone();
                                this.state.tokio_rt.spawn(async move {
                                    let report = bcast.broadcast_unicode_text(text, true).await;
                                    let _ = tx.send(AppAsyncEvent::Toast {
                                        tone: SemanticTone::Emerald,
                                        title: format!(
                                            "Unicode 文本已群发至 {} 台会话",
                                            report.delivered_count
                                        ),
                                        detail: None,
                                    });
                                });
                                this.broadcast_text_input.update(cx, |i, cx| i.clear(cx));
                                cx.notify();
                            });
                        })
                    },
                    on_send_key_combo: {
                        let e = me.clone();
                        Box::new(move |combo, _w, cx| {
                            e.update(cx, |this, _cx| {
                                let mgr = Arc::clone(&this.state.session_manager);
                                let active = this.state.active_session_id;
                                this.state.tokio_rt.spawn(async move {
                                    let bcast = mgr.broadcast();
                                    if bcast.state().active {
                                        let _ = bcast.broadcast_key_combo(combo, true).await;
                                    } else if let Some(sid) = active
                                        && let Some(be) = mgr.get_session(sid)
                                    {
                                        let _ =
                                            be.send_input(RdpInputEvent::KeyCombo { combo }).await;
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
                    on_nudge_fullscreen_bar: {
                        let e = me.clone();
                        Box::new(move |sid, delta, _w, cx| {
                            e.update(cx, |this, cx| {
                                if let Some(s) =
                                    this.state.sessions.iter_mut().find(|s| s.session_id == sid)
                                {
                                    s.fullscreen_bar_offset_x =
                                        (s.fullscreen_bar_offset_x + delta).clamp(-260.0, 480.0);
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_navigate_hosts: {
                        let e = me.clone();
                        Box::new(move |tab, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_tab = tab;
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            NavTab::Proxies => render_proxies_view(
                &theme,
                &self.state,
                &self.probe_target_input,
                ProxiesViewCallbacks {
                    on_open_editor: {
                        let e = me.clone();
                        Box::new(move |pid_opt, _w, cx| {
                            e.update(cx, |this, cx| this.open_proxy_modal(pid_opt, cx));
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
                            e.update(cx, |this, cx| {
                                let raw =
                                    this.probe_target_input.read(cx).value().trim().to_string();
                                let parsed = match parse_host_port(&raw, DEFAULT_RDP_PORT) {
                                    Ok(p) => p,
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "目标 RDP 地址格式无效",
                                            Some(err.to_string()),
                                        );
                                        cx.notify();
                                        return;
                                    }
                                };
                                let profile = pid_opt.and_then(|pid| {
                                    this.state.vault.get_proxy(pid).ok().flatten().cloned()
                                });
                                let dialer = this.state.proxy_dialer.clone();
                                let tx = this.state.async_tx.clone();
                                this.state.tokio_rt.spawn(async move {
                                    let result = probe_target_via_proxy(
                                        &dialer,
                                        profile.as_ref(),
                                        &parsed.host,
                                        parsed.port,
                                    )
                                    .await;
                                    let _ = tx.send(AppAsyncEvent::TargetProbeFinished {
                                        host_id: Uuid::nil(),
                                        result,
                                    });
                                });
                                cx.notify();
                            });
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
                    on_open_security: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.active_tab = NavTab::Security;
                                cx.notify();
                            });
                        })
                    },
                },
            ),
            NavTab::Security => render_security_view(
                &theme,
                &self.state,
                SecurityViewInputs {
                    server_url: &self.sec_server_url,
                    local_passphrase: &self.sec_local_pass,
                    totp_username: &self.sec_totp_user,
                    totp_code: &self.sec_totp_code,
                },
                SecurityViewCallbacks {
                    on_switch_mode: {
                        let e = me.clone();
                        Box::new(move |m, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.switch_runtime_mode(m);
                                cx.notify();
                            });
                        })
                    },
                    on_unlock_local_vault: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let pw = this.sec_local_pass.update(cx, |i, cx| i.take_secret(cx));
                                match this.state.unlock_or_init_local_vault(pw.expose_secret()) {
                                    Ok(existed) => {
                                        this.state.push_toast(
                                            SemanticTone::Emerald,
                                            if existed {
                                                "本地离线加密库已解锁"
                                            } else {
                                                "已创建并解锁全新本地离线 .ocdb"
                                            },
                                            None,
                                        );
                                    }
                                    Err(err) => {
                                        this.state.push_toast(
                                            SemanticTone::Rose,
                                            "本地加密库解锁失败",
                                            Some(err),
                                        );
                                    }
                                }
                                cx.notify();
                            });
                        })
                    },
                    on_unlock_guest: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state
                                    .switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
                                cx.notify();
                            });
                        })
                    },
                    on_lock_now: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.lock_vault_now("已手动锁定安全会话", cx);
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
                    on_totp_unlock: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| this.trigger_totp_unlock(cx));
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
                },
            ),
            NavTab::Settings => render_settings_view(
                &theme,
                &self.state,
                &self.set_new_col_name,
                &self.set_backup_pass,
                SettingsViewCallbacks {
                    on_open_studio: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance_studio_open = true;
                                cx.notify();
                            });
                        })
                    },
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
                    on_toggle_column_visible: {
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
                    on_add_custom_column: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                let name =
                                    this.set_new_col_name.read(cx).value().trim().to_string();
                                if name.is_empty() {
                                    return;
                                }
                                let next_order = this
                                    .state
                                    .vault
                                    .columns()
                                    .map(|c| c.len() as i64)
                                    .unwrap_or(10);
                                let col = ColumnDef {
                                    id: Uuid::new_v4(),
                                    key: name.clone(),
                                    name,
                                    width_px: 140,
                                    visible: true,
                                    pinned: false,
                                    built_in_kind: None,
                                    sort_order: next_order,
                                };
                                let _ = this.state.vault.upsert_column(col);
                                this.state.persist_vault_if_local();
                                this.set_new_col_name.update(cx, |i, cx| i.clear(cx));
                                this.state.push_toast(
                                    SemanticTone::Emerald,
                                    "已添加自定义列",
                                    None,
                                );
                                cx.notify();
                            });
                        })
                    },
                    on_delete_column: {
                        let e = me.clone();
                        Box::new(move |cid, _w, cx| {
                            e.update(cx, |this, cx| {
                                let _ = this.state.vault.remove_column(cid);
                                this.state.persist_vault_if_local();
                                cx.notify();
                            });
                        })
                    },
                    on_reset_columns: {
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
                            let mut blocked = false;
                            e.update(cx, |this, cx| {
                                if let Err(msg) =
                                    this.state.ensure_disk_write_allowed("导出加密备份包")
                                {
                                    this.set_backup_pass.update(cx, |i, cx| i.clear(cx));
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
                            let rx = cx.prompt_for_new_path(&dir, Some("owncore-vault.ocbackup"));
                            let ent = e.clone();
                            w.spawn(cx, async move |cx| {
                                if let Ok(Ok(Some(dest))) = rx.await {
                                    let _ = cx.update(|_w, cx| {
                                        ent.update(cx, |this, cx| {
                                            if let Err(msg) = this
                                                .state
                                                .ensure_disk_write_allowed("导出加密备份包")
                                            {
                                                this.set_backup_pass
                                                    .update(cx, |i, cx| i.clear(cx));
                                                this.state.push_toast(
                                                    SemanticTone::Amber,
                                                    msg,
                                                    None,
                                                );
                                                cx.notify();
                                                return;
                                            }
                                            let secret = this
                                                .set_backup_pass
                                                .update(cx, |i, cx| i.take_secret(cx));
                                            if secret.expose_secret().len() < 6 {
                                                this.state.push_toast(
                                                    SemanticTone::Amber,
                                                    "请先输入至少 6 位备份口令",
                                                    None,
                                                );
                                                cx.notify();
                                                return;
                                            }
                                            if let Ok(snap) = this.state.vault.to_snapshot(true) {
                                                let opts = OcBackupExportOptions {
                                                    kdf: CryptoKdfParams::argon2id_production(),
                                                    include_secrets: true,
                                                    note: Some(
                                                        "OwnCore.RDP 加密备份包".to_string(),
                                                    ),
                                                };
                                                match export_ocbackup_to_file(
                                                    this.state.vault.mode(),
                                                    &dest,
                                                    &snap,
                                                    &secret,
                                                    &opts,
                                                ) {
                                                    Ok(_) => this.state.push_toast(
                                                        SemanticTone::Emerald,
                                                        "已导出 .ocbackup 加密备份包",
                                                        Some(dest.display().to_string()),
                                                    ),
                                                    Err(err) => this.state.push_toast(
                                                        SemanticTone::Rose,
                                                        "导出备份失败",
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
                },
            ),
        };

        // 4. 底部可折叠日志抽屉
        let log_drawer = if self.state.log_drawer_open {
            let log_q = self.log_search_input.read(cx).value().to_string();
            let e_lvl = me.clone();
            let e_clr = me.clone();
            let e_cls = me.clone();
            Some(render_log_drawer(
                &theme,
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
                        this.state.log_drawer_open = false;
                        cx.notify();
                    });
                },
            ))
        } else {
            None
        };

        // 5. 右侧 416px 非阻塞外观工坊
        let studio_overlay = if self.state.appearance_studio_open {
            Some(render_appearance_studio(
                &theme,
                &self.state,
                &self.export_skin_name_input,
                &self.export_skin_author_input,
                AppearanceStudioCallbacks {
                    on_close: {
                        let e = me.clone();
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance_studio_open = false;
                                cx.notify();
                            });
                        })
                    },
                    on_switch_tab: {
                        let e = me.clone();
                        Box::new(move |tab: AppearanceStudioTab, _w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.appearance_studio_tab = tab;
                                cx.notify();
                            });
                        })
                    },
                    on_toggle_theme: {
                        let e = me.clone();
                        Box::new(move |w, cx| {
                            e.update(cx, |this, cx| this.toggle_theme_mode(w, cx));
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
                        Box::new(move |_w, cx| {
                            e.update(cx, |this, cx| {
                                this.state.export_skin_expanded = !this.state.export_skin_expanded;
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
                },
            ))
        } else {
            None
        };

        // 6. 各类模态弹窗与命令面板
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

        let host_modal_overlay = self.state.host_modal.as_ref().map(|mode| {
            let e_tier = me.clone();
            let e_mark = me.clone();
            let e_grp = me.clone();
            let e_prx = me.clone();
            let e_fav = me.clone();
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

        let import_modal_overlay = if self.state.import_modal.is_some() {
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
                &theme,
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
                    e_rep.update(cx, |this, cx| {
                        let raw = this.imp_raw_text.read(cx).value().to_string();
                        let find = this.imp_find.read(cx).value().to_string();
                        let replace = this.imp_replace.read(cx).value().to_string();
                        if let Some(m) = &mut this.state.import_modal {
                            m.find_replace.find = find;
                            m.find_replace.replace = replace;
                            match apply_find_replace(&raw, &m.find_replace) {
                                Ok((next, count)) => {
                                    this.imp_raw_text.update(cx, |i, cx| i.set_value(next, cx));
                                    m.last_status = Some(format!("已执行查找替换 {count} 处"));
                                }
                                Err(err) => {
                                    m.last_status = Some(format!("替换正则错误: {err}"));
                                }
                            }
                        }
                        cx.notify();
                    });
                },
                move |_w, cx| {
                    let clip_text = cx.read_from_clipboard().and_then(|c| c.text());
                    e_prev.update(cx, |this, cx| {
                        let current_text = this.imp_raw_text.read(cx).value().to_string();
                        let source = if current_text.trim().is_empty() {
                            if let Some(ct) = clip_text {
                                this.imp_raw_text
                                    .update(cx, |i, cx| i.set_value(ct.clone(), cx));
                                ct
                            } else {
                                current_text
                            }
                        } else {
                            current_text
                        };
                        let row_sep = this.imp_row_sep.read(cx).value().to_string();
                        let col_sep = this.imp_col_sep.read(cx).value().to_string();
                        if let Some(m) = &mut this.state.import_modal {
                            m.parse_opts.row_separator = row_sep;
                            m.parse_opts.cell_separator = col_sep;
                            match parse_clipboard_preview(&source, &m.parse_opts) {
                                Ok(preview) => {
                                    m.column_mapping = preview.suggested_mapping.clone();
                                    m.last_status = Some(format!(
                                        "解析预览完成：{} 行有效记录，{} 列",
                                        preview.rows.len(),
                                        preview.max_columns
                                    ));
                                    m.preview = Some(preview);
                                }
                                Err(err) => {
                                    m.last_status = Some(format!("分列解析失败: {err}"));
                                }
                            }
                        }
                        cx.notify();
                    });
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
                                    match import_from_csv(&bytes, &existing, pol, DEFAULT_RDP_PORT)
                                    {
                                        Ok(outcome) => {
                                            if let Ok(rep) = this.state.vault.commit_import(outcome)
                                            {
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
                                            if let Ok(rep) = this.state.vault.commit_import(outcome)
                                            {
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
        } else {
            None
        };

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

        let tofu_overlay = self.state.pending_tofu_prompt.as_ref().map(|p| {
            let e_ok = me.clone();
            let e_no = me.clone();
            render_tofu_cert_modal(
                &theme,
                p,
                move |_w, cx| {
                    e_ok.update(cx, |this, cx| this.trust_and_pin_tofu_cert(cx));
                },
                move |_w, cx| {
                    e_no.update(cx, |this, cx| {
                        this.state.pending_tofu_prompt = None;
                        this.state.push_toast(
                            SemanticTone::Amber,
                            "已拒绝不信任的服务器证书",
                            None,
                        );
                        cx.notify();
                    });
                },
            )
        });

        let password_overlay = self.state.password_prompt.as_ref().map(|p| {
            let hid = p.host_id;
            let e_ok = me.clone();
            let e_no = me.clone();
            render_password_prompt_modal(
                &theme,
                p,
                &self.ask_password_input,
                move |w, cx| {
                    e_ok.update(cx, |this, cx| {
                        let pw = this
                            .ask_password_input
                            .update(cx, |i, cx| i.take_secret(cx));
                        this.state.password_prompt = None;
                        this.initiate_host_connection(hid, Some(pw), w, cx);
                    });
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

        let conflict_overlay = if !self.state.sync_conflicts.is_empty() {
            let e_res = me.clone();
            let e_cls = me.clone();
            Some(render_sync_conflict_modal(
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
            ))
        } else {
            None
        };

        let group_overlay = self
            .state
            .group_modal
            .is_some()
            .then(|| self.render_group_modal(&theme, cx));

        let close_overlay = self
            .state
            .close_confirm_open
            .then(|| self.render_close_confirm_modal(&theme, cx));

        // 7. 右下角通知栈（外观工坊打开时自动左移避让）
        let e_toast = me.clone();
        let toasts_overlay = (!self.state.toasts.is_empty()).then(|| {
            render_toast_stack(
                &theme,
                &self.state.toasts,
                self.state.appearance_studio_open,
                move |id, _w, cx| {
                    e_toast.update(cx, |this, cx| {
                        this.state.toasts.retain(|t| t.id != id);
                        cx.notify();
                    });
                },
            )
        });

        // 根容器：3 层液态玻璃合成管线 + 完整键盘动作监听
        div()
            .relative()
            .size_full()
            .font_family(theme.fonts.ui_family.clone())
            .text_color(theme.text_primary)
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(Self::on_action_open_palette))
            .on_action(cx.listener(Self::on_action_focus_search))
            .on_action(cx.listener(Self::on_action_lock_vault))
            .on_action(cx.listener(Self::on_action_emergency_stop))
            .on_action(cx.listener(Self::on_action_dismiss))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _w, cx| {
                // 兜底捕获 Ctrl+Alt+Pause（兼容某些键盘将 Pause 报告为 Break）
                if ev.keystroke.modifiers.control
                    && ev.keystroke.modifiers.alt
                    && matches!(ev.keystroke.key.as_str(), "pause" | "break")
                {
                    this.trigger_emergency_stop_broadcast();
                    cx.notify();
                }
            }))
            // Layer 0 + Layer 1: 预模糊壁纸/光学渐变网格 + 自适应护眼暗角遮罩
            .child(render_backdrop_layers(
                &theme,
                self.state.backdrop_image.clone(),
                self.state.appearance.glass.fit,
            ))
            // Layer 2: 半透明液态玻璃外壳（38px 标题栏 + 224px 侧边栏 + 业务视图 + 底部日志抽屉）
            .child(
                div()
                    .relative()
                    .size_full()
                    .bg(theme.shell_bg)
                    .flex()
                    .flex_col()
                    .when(!is_fullscreen, |el| el.child(titlebar))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .flex()
                            .when(!is_fullscreen, |el| el.child(sidebar))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .flex()
                                    .flex_col()
                                    .child(div().flex_1().min_h_0().w_full().child(active_view))
                                    .when_some(log_drawer, |el, drawer| el.child(drawer)),
                            ),
                    ),
            )
            // 非阻塞右侧外观与皮肤工坊抽屉
            .when_some(studio_overlay, |el, s| el.child(s))
            // 右下角浮窗通知栈
            .when_some(toasts_overlay, |el, t| el.child(t))
            // 各类交互模态层
            .when_some(host_modal_overlay, |el, m| el.child(m))
            .when_some(import_modal_overlay, |el, m| el.child(m))
            .when_some(group_overlay, |el, m| el.child(m))
            .when_some(proxy_modal_overlay, |el, m| el.child(m))
            .when_some(tofu_overlay, |el, m| el.child(m))
            .when_some(password_overlay, |el, m| el.child(m))
            .when_some(conflict_overlay, |el, m| el.child(m))
            .when_some(close_overlay, |el, m| el.child(m))
            .when_some(command_palette_overlay, |el, cp| el.child(cp))
    }
}

/// 将请求材质与暗黑状态同步到 GPUI `WindowBackgroundAppearance` 和 Win32 `DwmSetWindowAttribute`。
pub fn apply_window_material_to_gpui(
    window: &Window,
    requested: WindowMaterial,
    is_dark: bool,
    reduced_transparency: bool,
) {
    let target = if reduced_transparency {
        WindowMaterial::Solid
    } else {
        requested
    };
    let effective = apply_main_window_material(target, is_dark);
    let bg_app = match effective {
        WindowMaterial::Solid => WindowBackgroundAppearance::Opaque,
        WindowMaterial::Glass | WindowMaterial::Mica => WindowBackgroundAppearance::Transparent,
    };
    window.set_background_appearance(bg_app);
}

fn cycle_import_field_target(current: &ImportFieldTarget) -> ImportFieldTarget {
    match current {
        ImportFieldTarget::Ignore => ImportFieldTarget::Name,
        ImportFieldTarget::Name => ImportFieldTarget::Host,
        ImportFieldTarget::Host => ImportFieldTarget::Port,
        ImportFieldTarget::Port => ImportFieldTarget::Username,
        ImportFieldTarget::Username => ImportFieldTarget::Password,
        ImportFieldTarget::Password => ImportFieldTarget::Domain,
        ImportFieldTarget::Domain => ImportFieldTarget::Group,
        ImportFieldTarget::Group => ImportFieldTarget::Notes,
        ImportFieldTarget::Notes => ImportFieldTarget::Tags,
        ImportFieldTarget::Tags => ImportFieldTarget::Resolution,
        ImportFieldTarget::Resolution | ImportFieldTarget::CustomField(_) => {
            ImportFieldTarget::Ignore
        }
    }
}

/// 返回主窗口标题常量（供 `main.rs` 使用）。
#[must_use]
pub const fn main_window_title() -> &'static str {
    MAIN_WINDOW_TITLE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{PersistedDesktopPrefs, SortDirection};
    use crate::ui::icons::contains_emoji;
    use crate::views::proxies::proxy_kind_label;

    #[test]
    fn desktop_labels_and_commands_contain_zero_emoji() {
        for &tab in NavTab::ALL {
            assert!(!contains_emoji(tab.label_zh()));
        }
        for beh in [
            CloseBehavior::Ask,
            CloseBehavior::MinimizeToTray,
            CloseBehavior::ExitApp,
        ] {
            assert!(!contains_emoji(beh.label_zh()));
        }
        for preset in [
            GridWallPreset::Auto,
            GridWallPreset::Grid2x2,
            GridWallPreset::Grid3x3,
        ] {
            assert!(!contains_emoji(preset.label_zh()));
        }
        for kind in [
            ProxyKind::Direct,
            ProxyKind::Socks5,
            ProxyKind::HttpConnect,
            ProxyKind::System,
            ProxyKind::SshJump,
        ] {
            assert!(!contains_emoji(proxy_kind_label(kind)));
        }
    }

    #[test]
    fn guest_zero_disk_forbids_desktop_prefs_persistence() {
        let prefs = PersistedDesktopPrefs::default();
        let saved = prefs
            .save_if_allowed(VaultRuntimeMode::GuestZeroDisk)
            .expect("guest save should return Ok(false) without touching disk");
        assert!(!saved);
    }

    #[test]
    fn state_sort_cycling_lock_and_palette_privacy_masking_work() {
        let log_store = StructuredLogStore::new(64);
        let dyn_svgs = DynamicSvgRegistry::new();
        let mut state = DesktopState::initialize(log_store, dyn_svgs, true);

        // 3 态列排序循环：None -> Asc -> Desc -> None
        assert_eq!(state.host_sort, None);
        state.cycle_host_sort("name");
        assert_eq!(
            state.host_sort,
            Some(("name".to_string(), SortDirection::Asc))
        );
        state.cycle_host_sort("name");
        assert_eq!(
            state.host_sort,
            Some(("name".to_string(), SortDirection::Desc))
        );
        state.cycle_host_sort("name");
        assert_eq!(state.host_sort, None);

        // 访客模式解锁并验证命令面板隐私脱敏与一键换肤
        state.switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
        assert!(state.vault.is_unlocked());
        let host = HostEntry {
            id: Uuid::new_v4(),
            name: "核心生产库".to_string(),
            host: "107.148.23.45".to_string(),
            port: 3389,
            domain: None,
            username: "Administrator".to_string(),
            credential_source: CredentialSource::AskOnConnect,
            security_tier: SecurityTier::FastSession,
            group_id: None,
            mark: Some(owncore_protocol::HostMark::Rose),
            tags: vec!["prod".to_string()],
            notes: "控制台|https://panel.example.com".to_string(),
            custom_fields: std::collections::BTreeMap::new(),
            proxy_override: ProxyBinding::Inherit,
            rdp_override: Default::default(),
            pinned_cert_sha256: None,
            sort_order: 1,
            favorite: true,
            last_connected_at: None,
            created_at: 0,
            updated_at: 0,
        };
        let hid = state.vault.upsert_host(host).expect("insert host");
        state.selected_host_ids.insert(hid);

        // 隐私模式下命令面板绝不泄露明文 IP
        state.privacy_mode = true;
        let entries = build_palette_entries(&state, "核心生产库");
        assert!(!entries.is_empty());
        assert!(entries[0].subtitle.contains("107.148.*.*"));
        assert!(!entries[0].subtitle.contains("23.45"));

        // 命令面板应包含内置皮肤的一键换肤条目
        let skin_entries = build_palette_entries(&state, "切换皮肤");
        assert!(skin_entries.len() >= 4);
        assert!(
            skin_entries.iter().any(
                |e| matches!(&e.command, PaletteCommand::SwitchSkin(id) if id == "aurora-glass")
            )
        );

        // 锁屏立即清零状态与选中集合
        state.lock_vault_and_clear_secrets("单测锁屏");
        assert!(!state.vault.is_unlocked());
        assert!(state.selected_host_ids.is_empty());
    }

    #[test]
    fn phone_approval_and_phone_vault_always_block_local_direct_connect() {
        let cloud_src = CredentialSource::CloudE2ee {
            secret_id: Uuid::new_v4(),
        };
        let phone_src = CredentialSource::PhoneVault {
            phone_cred_ref: "pv_prod_01".to_string(),
        };
        assert!(host_requires_phone_approval(
            SecurityTier::RequirePhoneApproval,
            &cloud_src
        ));
        assert!(host_requires_phone_approval(
            SecurityTier::RequirePhoneApproval,
            &CredentialSource::AskOnConnect
        ));
        assert!(host_requires_phone_approval(
            SecurityTier::FastSession,
            &phone_src
        ));
        assert!(host_requires_phone_approval(
            SecurityTier::RequirePhoneApproval,
            &phone_src
        ));
        assert!(!host_requires_phone_approval(
            SecurityTier::FastSession,
            &cloud_src
        ));
        assert!(!host_requires_phone_approval(
            SecurityTier::FastSession,
            &CredentialSource::AskOnConnect
        ));
    }

    #[test]
    fn guest_zero_disk_hard_blocks_all_disk_write_gates() {
        let log_store = StructuredLogStore::new(32);
        let dyn_svgs = DynamicSvgRegistry::new();
        let mut state = DesktopState::initialize(log_store, dyn_svgs, true);

        // 云端/本地模式下允许通过门禁
        state.switch_runtime_mode(VaultRuntimeMode::CloudSession);
        assert!(state.ensure_disk_write_allowed("导入壁纸").is_ok());

        // 切换至公共机访客零落地模式后，全部触盘入口均硬阻断
        state.switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
        for action in [
            "导入壁纸",
            "导入外部皮肤包",
            "导出皮肤压缩包",
            "删除或修改磁盘壁纸文件",
            "生成示例皮肤模板",
            "创建或打开本地皮肤目录",
            "卸载本地皮肤插件",
            "创建本地加密快照",
            "导出加密备份包",
            "导出 CSV 文件",
            "删除本地备份快照",
        ] {
            let err = state
                .ensure_disk_write_allowed(action)
                .expect_err("GuestZeroDisk must forbid all disk writes");
            assert!(err.contains("访客零落地模式禁止"));
            assert!(err.contains(action));
        }
    }

    #[test]
    fn editing_proxy_with_empty_secret_preserves_secret_id_and_notes() {
        let existing_sid = Uuid::new_v4();
        let socks_proxy = ProxyProfile {
            id: Uuid::new_v4(),
            name: "香港出口".to_string(),
            kind: ProxyKind::Socks5,
            host: "127.0.0.1".to_string(),
            port: 1080,
            use_tls: false,
            remote_dns: true,
            auth: ProxyAuth::UsernamePassword {
                username: "ops".to_string(),
                secret_id: Some(existing_sid),
                password: None,
            },
            ssh_auth: None,
            ssh_host_key_sha256: None,
            connect_timeout_ms: 8000,
            notes: "骨干专线备注".to_string(),
            updated_at: 100,
        };
        let (sid, notes) =
            resolve_existing_proxy_secret_and_notes(Some(&socks_proxy), ProxyKind::Socks5, false);
        assert_eq!(sid, Some(existing_sid));
        assert_eq!(notes, "骨干专线备注");

        let ssh_key_sid = Uuid::new_v4();
        let ssh_proxy = ProxyProfile {
            id: Uuid::new_v4(),
            name: "堡垒跳板".to_string(),
            kind: ProxyKind::SshJump,
            host: "bastion.example.com".to_string(),
            port: 22,
            use_tls: false,
            remote_dns: true,
            auth: ProxyAuth::None,
            ssh_auth: Some(SshAuth::PrivateKey {
                username: "root".to_string(),
                secret_id: Some(ssh_key_sid),
                private_key_pem: None,
                passphrase: None,
            }),
            ssh_host_key_sha256: Some("a".repeat(64)),
            connect_timeout_ms: 10_000,
            notes: "生产跳板机".to_string(),
            updated_at: 200,
        };
        let (sid2, notes2) =
            resolve_existing_proxy_secret_and_notes(Some(&ssh_proxy), ProxyKind::SshJump, true);
        assert_eq!(sid2, Some(ssh_key_sid));
        assert_eq!(notes2, "生产跳板机");

        // 切换 SSH 认证方式（私钥 -> 密码）时不再错误复用私钥 secret_id，仍保留 notes
        let (sid3, notes3) =
            resolve_existing_proxy_secret_and_notes(Some(&ssh_proxy), ProxyKind::SshJump, false);
        assert_eq!(sid3, None);
        assert_eq!(notes3, "生产跳板机");
    }

    #[test]
    fn memory_replay_transport_drives_vault_sync_pull_without_network_io() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        let empty_page = owncore_protocol::VaultChangesResponse {
            items: Vec::new(),
            next_since: 42,
            has_more: false,
            vault_kdf_params: None,
            wrapped_vmk_passphrase: None,
        };
        let body = serde_json::to_vec(&empty_page).expect("json");
        let client = ControlPlaneClient::with_transport(
            "https://replay.local",
            Arc::new(MemoryReplayTransport::new(vec![HttpResponseData {
                status: 200,
                body,
            }])),
        )
        .expect("client");

        let mut mgr = owncore_vault::VaultManager::cloud_session();
        let uid = Uuid::new_v4();
        let vmk = owncore_crypto::VaultMasterKey::generate().expect("vmk");
        mgr.unlock_cloud_session(uid, SensitiveString::new("tok_replay"), vmk);

        let report = rt
            .block_on(VaultSyncEngine::pull_changes(
                &client,
                &mut mgr,
                Some(DEFAULT_SYNC_PAGE_LIMIT),
            ))
            .expect("replay pull should succeed without network");
        assert_eq!(report.latest_cursor, 42);
        assert_eq!(mgr.sync_cursor(), 42);
    }
}
