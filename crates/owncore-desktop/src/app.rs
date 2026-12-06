//! OwnCore.RDP 桌面端主根视图（`OwnCoreApp`）、Windows 原生 `mstscax.dll` 多会话控制、
//! 全表单键盘焦点/回车提交路由器、全局快捷键动作绑定与 Tokio 异步事件泵。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::{
    App, Bounds, Context, Div, Entity, FocusHandle, Focusable, KeyBinding, KeyDownEvent,
    MouseButton, PathPromptOptions, Render, SharedString, Stateful, Subscription, TitlebarOptions,
    UniformListScrollHandle, Window, WindowAppearance, WindowBackgroundAppearance, WindowBounds,
    WindowHandle, WindowKind, WindowOptions, actions, div, point, prelude::*, px, size,
};
use owncore_crypto::{KdfParams as CryptoKdfParams, SecretString};
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, ArrangeOptions, BroadcastCoordinateMode, ColumnDef,
    ControlPlaneProxyMode, CredentialSource, DEFAULT_RDP_PORT, ErrorCode, GroupEntry, HostEntry,
    PairingSessionMode, PairingStatus, ProxyAuth, ProxyBinding, ProxyKind, ProxyProfile,
    RdpDisplayMode, RdpInputEvent, RdpOptions, RdpOptionsOverride, RdpScaleMode, RdpSessionConfig,
    RdpSessionState, ReportTicketRequest, ResolvedProxyTarget, SecretRecord, SecurityTier,
    SensitiveString, SshAuth, TicketSessionState, TicketStatus, TotpUnlockRequest, VaultItemType,
    VaultPushRequest, VaultRuntimeMode, WindowArrangeMode, parse_host_port, validate_host,
};
use owncore_proxy::{probe_proxy, probe_target_via_proxy, probe_target_via_proxy_with_timeout};
use owncore_rdp::{
    BatchDisplayUpdate, NativeHwndBroadcastTarget, RdpConnectRequest, RdpEvent,
    normalize_desktop_scale_factor,
};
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

use crate::logging::{LogLevel, StructuredLogStore};
use crate::platform::{
    CloseBehavior, MAIN_WINDOW_TITLE, MINI_DOCK_WINDOW_TITLE, SystemTrayManager, TrayCommand,
    apply_main_window_material, apply_mini_dock_window_style, hide_main_window_to_tray,
    restore_main_window_from_tray, set_window_topmost_by_title, system_idle_seconds,
    validate_safe_external_url,
};
use crate::state::{
    AppAsyncEvent, AppearanceStudioTab, CloudSyncResult, DesktopState, GroupEditorState,
    GroupFilter, HostModalMode, ImportModalState, ImportSourceTab, MemoryReplayTransport,
    NativeSessionItem, PairingDisplayMeta, PasswordPromptState, ProxyEditorState, SecondaryModal,
    ToolbarMenu, apply_host_rdp_override_fields, current_unix_secs, host_requires_phone_approval,
    is_server_url_configured, load_host_rdp_override_fields,
    resolve_existing_proxy_secret_and_notes,
};
use crate::ui::backdrop::render_backdrop_layers;
use crate::ui::command_palette::{PaletteCommand, build_palette_entries, render_command_palette};
use crate::ui::icons::{DynamicSvgRegistry, IconName};
use crate::ui::primitives::{
    ButtonSize, ButtonVariant, FontFallbacksExt, SegmentOption, button, dropdown_divider,
    dropdown_item, dropdown_panel, field_label, modal_shell, segmented_control,
};
use crate::ui::text_input::{TextInput, TextInputEvent};
use crate::ui::titlebar::render_titlebar;
use crate::ui::toast::render_toast_stack;
use crate::views::hosts::{
    HostModalInputs, HostRdpOverrideCallbacks, HostsViewCallbacks, ImportModalInputs,
    render_host_editor_modal, render_hosts_view, render_import_modal,
};
use crate::views::mini_dock::{
    MINI_DOCK_HEIGHT_PX, MINI_DOCK_WIDTH_PX, MiniDockSnapshot, MiniDockView,
    compute_mini_dock_physical_reserve_px,
};
use crate::views::modals::{
    AppearanceModalCallbacks, BackupsModalCallbacks, ColumnsModalCallbacks, GroupsModalCallbacks,
    PairingModeModalCallbacks, ProxiesModalCallbacks, ProxyModalInputs,
    SystemSettingsModalCallbacks, render_appearance_modal, render_backups_modal,
    render_columns_modal, render_groups_modal, render_local_vault_modal, render_logs_modal,
    render_pairing_mode_modal, render_proxies_modal, render_proxy_editor_modal,
    render_server_proxy_modal, render_sync_conflict_modal, render_system_settings_modal,
    render_totp_unlock_modal,
};
use crate::views::pairing_home::{PairingHomeCallbacks, render_pairing_home};
use crate::views::sessions::{
    SessionsViewCallbacks, render_password_prompt_modal, render_sessions_view,
};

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

/// 表单回车路由决策：推进焦点至下一字段或直接提交表单。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FormEnterDecision<F> {
    Focus(F),
    Submit,
}

/// 共享控制面地址输入框在不同激活弹窗下的回车动作目标。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ServerUrlEnterTarget {
    Ignore,
    SaveAndRefreshQr,
    FocusTotpUsername,
    RefreshPairingQr,
}

/// 按当前激活二级弹窗判定 `sec_server_url` 回车应触发的行为（杜绝跨弹窗误触发）。
#[must_use]
pub(crate) const fn resolve_server_url_enter(
    active_modal: Option<SecondaryModal>,
) -> ServerUrlEnterTarget {
    match active_modal {
        Some(SecondaryModal::ServerAndProxy) => ServerUrlEnterTarget::SaveAndRefreshQr,
        Some(SecondaryModal::TotpUnlock) => ServerUrlEnterTarget::FocusTotpUsername,
        Some(SecondaryModal::PairingAndMode) => ServerUrlEnterTarget::RefreshPairingQr,
        _ => ServerUrlEnterTarget::Ignore,
    }
}

/// TOTP 解锁弹窗三框焦点顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TotpFormField {
    ServerUrl,
    Username,
    Code,
}

impl TotpFormField {
    const ORDER: &'static [Self] = &[Self::ServerUrl, Self::Username, Self::Code];

    #[must_use]
    pub(crate) fn step(self, reverse: bool) -> Self {
        step_slice_cycle(Self::ORDER, self, reverse)
    }

    #[must_use]
    pub(crate) const fn enter_decision(self) -> FormEnterDecision<Self> {
        match self {
            Self::ServerUrl => FormEnterDecision::Focus(Self::Username),
            Self::Username => FormEnterDecision::Focus(Self::Code),
            Self::Code => FormEnterDecision::Submit,
        }
    }
}

/// 主机编辑弹窗单行表单字段（支持 Tab/Shift+Tab 循环，批量模式自动跳过只读主机地址）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostFormField {
    Name,
    Host,
    Port,
    Username,
    Domain,
    Password,
    Notes,
}

impl HostFormField {
    const ALL_ORDER: &'static [Self] = &[
        Self::Name,
        Self::Host,
        Self::Port,
        Self::Username,
        Self::Domain,
        Self::Password,
        Self::Notes,
    ];

    const BATCH_ORDER: &'static [Self] = &[
        Self::Name,
        Self::Port,
        Self::Username,
        Self::Domain,
        Self::Password,
        Self::Notes,
    ];

    #[must_use]
    pub(crate) fn step(self, host_readonly: bool, reverse: bool) -> Self {
        let order = if host_readonly {
            Self::BATCH_ORDER
        } else {
            Self::ALL_ORDER
        };
        step_slice_cycle(order, self, reverse)
    }
}

/// 判定主机弹窗任意单行字段按回车后的动作：缺失必填字段自动跳焦，齐全则直接保存。
#[must_use]
pub(crate) fn resolve_host_modal_enter(
    current: HostFormField,
    is_batch: bool,
    is_create: bool,
    host_val: &str,
    port_val: &str,
) -> FormEnterDecision<HostFormField> {
    if is_batch {
        return FormEnterDecision::Submit;
    }
    let host_trim = host_val.trim();
    if host_trim.is_empty() {
        return if current == HostFormField::Host {
            FormEnterDecision::Submit
        } else {
            FormEnterDecision::Focus(HostFormField::Host)
        };
    }
    let port_trim = port_val.trim();
    let port_missing = port_trim.is_empty() && !is_create;
    let port_invalid =
        !port_trim.is_empty() && port_trim.parse::<u16>().ok().filter(|&p| p > 0).is_none();
    if port_missing || port_invalid {
        return if current == HostFormField::Port {
            FormEnterDecision::Submit
        } else {
            FormEnterDecision::Focus(HostFormField::Port)
        };
    }
    FormEnterDecision::Submit
}

/// 代理配置弹窗表单字段（按协议类型动态裁剪可见字段循环顺序）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProxyFormField {
    Name,
    Host,
    Port,
    Username,
    Secret,
    SshFingerprint,
    Timeout,
}

impl ProxyFormField {
    const NO_ENDPOINT_ORDER: &'static [Self] = &[Self::Name, Self::Timeout];
    const STANDARD_ORDER: &'static [Self] = &[
        Self::Name,
        Self::Host,
        Self::Port,
        Self::Username,
        Self::Secret,
        Self::Timeout,
    ];
    const SSH_ORDER: &'static [Self] = &[
        Self::Name,
        Self::Host,
        Self::Port,
        Self::Username,
        Self::Secret,
        Self::SshFingerprint,
        Self::Timeout,
    ];

    #[must_use]
    pub(crate) const fn visible_order(kind: ProxyKind) -> &'static [Self] {
        match kind {
            ProxyKind::Direct | ProxyKind::System => Self::NO_ENDPOINT_ORDER,
            ProxyKind::Socks5 | ProxyKind::HttpConnect => Self::STANDARD_ORDER,
            ProxyKind::SshJump => Self::SSH_ORDER,
        }
    }

    #[must_use]
    pub(crate) fn step(self, kind: ProxyKind, reverse: bool) -> Self {
        step_slice_cycle(Self::visible_order(kind), self, reverse)
    }
}

/// 判定代理配置弹窗任意单行字段按回车后的动作：缺失必填字段自动跳焦，齐全则直接保存。
#[must_use]
pub(crate) fn resolve_proxy_modal_enter(
    current: ProxyFormField,
    kind: ProxyKind,
    name_val: &str,
    host_val: &str,
    port_val: &str,
) -> FormEnterDecision<ProxyFormField> {
    if name_val.trim().is_empty() {
        return if current == ProxyFormField::Name {
            FormEnterDecision::Submit
        } else {
            FormEnterDecision::Focus(ProxyFormField::Name)
        };
    }
    let needs_endpoint = !matches!(kind, ProxyKind::Direct | ProxyKind::System);
    if needs_endpoint && host_val.trim().is_empty() {
        return if current == ProxyFormField::Host {
            FormEnterDecision::Submit
        } else {
            FormEnterDecision::Focus(ProxyFormField::Host)
        };
    }
    let port_trim = port_val.trim();
    if needs_endpoint
        && !port_trim.is_empty()
        && port_trim.parse::<u16>().ok().filter(|&p| p > 0).is_none()
    {
        return if current == ProxyFormField::Port {
            FormEnterDecision::Submit
        } else {
            FormEnterDecision::Focus(ProxyFormField::Port)
        };
    }
    FormEnterDecision::Submit
}

/// 批量导入弹窗表单字段循环顺序。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImportFormField {
    Find,
    Replace,
    RowSep,
    ColSep,
    RawText,
}

impl ImportFormField {
    const ORDER: &'static [Self] = &[
        Self::Find,
        Self::Replace,
        Self::RowSep,
        Self::ColSep,
        Self::RawText,
    ];

    #[must_use]
    pub(crate) fn step(self, reverse: bool) -> Self {
        step_slice_cycle(Self::ORDER, self, reverse)
    }
}

/// 在给定有序切片中循环前移或后移一格。
#[must_use]
pub(crate) fn step_slice_cycle<T: Copy + PartialEq>(order: &[T], current: T, reverse: bool) -> T {
    if order.is_empty() {
        return current;
    }
    let idx = order.iter().position(|x| *x == current).unwrap_or(0);
    let len = order.len();
    let next = if reverse {
        (idx + len - 1) % len
    } else {
        (idx + 1) % len
    };
    order[next]
}

/// 统一聚焦指定 `TextInput` 实体的辅助函数。
fn focus_input(input: &Entity<TextInput>, window: &mut Window, cx: &App) {
    let handle = input.read(cx).focus_handle(cx);
    window.focus(&handle);
}

/// OwnCore.RDP 桌面端主窗口根视图。
pub struct OwnCoreApp {
    state: DesktopState,
    focus_handle: FocusHandle,
    tray: Option<SystemTrayManager>,
    mini_dock_window: Option<WindowHandle<MiniDockView>>,
    cloud_auto_probed_once: bool,
    host_list_scroll: UniformListScrollHandle,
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
        let has_backdrop = resolved.has_backdrop;
        cx.set_global(resolved);
        apply_window_material_to_gpui(
            window,
            state.appearance.window_material,
            state.is_dark(),
            state.appearance.reduced_transparency,
            has_backdrop,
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
        let host_search_input = cx.new(|cx| TextInput::new("搜索服务器、IP、备注...", cx));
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
                "输入任意中英文文本，按回车群发至全部受控原生 RDP 窗口...",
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

        // 订阅全部表单与搜索框事件（按当前激活模态精准分派 Enter 提交与 Tab/Shift+Tab 焦点切换，杜绝跨弹窗误触发）
        let mut subscriptions = Vec::new();
        subscriptions.push(cx.subscribe_in(
            &host_search_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| match ev {
                TextInputEvent::Changed(val) => {
                    this.state.host_search_query = val.clone();
                    cx.notify();
                }
                TextInputEvent::Submitted(_) => {
                    if !this.state.vault.is_unlocked()
                        || this.state.in_session_workspace
                        || this.has_any_blocking_overlay()
                    {
                        return;
                    }
                    let visible = this.state.filtered_sorted_hosts();
                    if let Some(first) = visible.first() {
                        let hid = first.id;
                        this.state.selected_host_ids.clear();
                        this.state.selected_host_ids.insert(hid);
                        this.state.last_selected_host_id = Some(hid);
                        this.initiate_host_connection(hid, None, window, cx);
                    } else {
                        this.state.push_toast(
                            SemanticTone::Amber,
                            "当前搜索条件下无匹配主机",
                            None,
                        );
                        cx.notify();
                    }
                }
                TextInputEvent::TabNext | TextInputEvent::TabPrev => {}
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &cmd_palette_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if !this.state.command_palette_open {
                    return;
                }
                match ev {
                    TextInputEvent::Changed(_) => {
                        this.state.command_palette_selected = 0;
                        cx.notify();
                    }
                    TextInputEvent::TabNext => {
                        let q = this.cmd_palette_input.read(cx).value().to_string();
                        let len = build_palette_entries(&this.state, &q).len();
                        if len > 0 {
                            this.state.command_palette_selected =
                                (this.state.command_palette_selected + 1) % len;
                            cx.notify();
                        }
                    }
                    TextInputEvent::TabPrev => {
                        let q = this.cmd_palette_input.read(cx).value().to_string();
                        let len = build_palette_entries(&this.state, &q).len();
                        if len > 0 {
                            this.state.command_palette_selected =
                                (this.state.command_palette_selected + len - 1) % len;
                            cx.notify();
                        }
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
                }
            },
        ));
        subscriptions.push(cx.subscribe(
            &log_search_input,
            |_this, _, _ev: &TextInputEvent, cx| {
                cx.notify();
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sec_server_url,
            window,
            |this, _, ev: &TextInputEvent, window, cx| match ev {
                TextInputEvent::Changed(val) => {
                    this.state.control_plane_url = val.clone();
                    this.state.save_desktop_prefs();
                }
                TextInputEvent::Submitted(_) => {
                    match resolve_server_url_enter(this.state.active_modal) {
                        ServerUrlEnterTarget::SaveAndRefreshQr => {
                            this.submit_server_and_proxy(cx);
                        }
                        ServerUrlEnterTarget::FocusTotpUsername => {
                            focus_input(&this.sec_totp_user, window, cx);
                        }
                        ServerUrlEnterTarget::RefreshPairingQr => {
                            this.submit_pairing_server_url(cx);
                        }
                        ServerUrlEnterTarget::Ignore => {}
                    }
                }
                TextInputEvent::TabNext => {
                    if this.state.active_modal == Some(SecondaryModal::TotpUnlock) {
                        this.focus_totp_field(TotpFormField::ServerUrl.step(false), window, cx);
                    }
                }
                TextInputEvent::TabPrev => {
                    if this.state.active_modal == Some(SecondaryModal::TotpUnlock) {
                        this.focus_totp_field(TotpFormField::ServerUrl.step(true), window, cx);
                    }
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sec_totp_user,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.active_modal != Some(SecondaryModal::TotpUnlock) {
                    return;
                }
                match ev {
                    TextInputEvent::Submitted(_) => {
                        match TotpFormField::Username.enter_decision() {
                            FormEnterDecision::Focus(next) => {
                                this.focus_totp_field(next, window, cx)
                            }
                            FormEnterDecision::Submit => this.trigger_totp_unlock(cx),
                        }
                    }
                    TextInputEvent::TabNext => {
                        this.focus_totp_field(TotpFormField::Username.step(false), window, cx);
                    }
                    TextInputEvent::TabPrev => {
                        this.focus_totp_field(TotpFormField::Username.step(true), window, cx);
                    }
                    TextInputEvent::Changed(_) => {}
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sec_totp_code,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.active_modal != Some(SecondaryModal::TotpUnlock) {
                    return;
                }
                match ev {
                    TextInputEvent::Submitted(_) => match TotpFormField::Code.enter_decision() {
                        FormEnterDecision::Focus(next) => this.focus_totp_field(next, window, cx),
                        FormEnterDecision::Submit => this.trigger_totp_unlock(cx),
                    },
                    TextInputEvent::TabNext => {
                        this.focus_totp_field(TotpFormField::Code.step(false), window, cx);
                    }
                    TextInputEvent::TabPrev => {
                        this.focus_totp_field(TotpFormField::Code.step(true), window, cx);
                    }
                    TextInputEvent::Changed(_) => {}
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &sec_local_pass,
            window,
            |this, _, ev: &TextInputEvent, _window, cx| {
                if this.state.active_modal != Some(SecondaryModal::LocalVault) {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.submit_local_vault_unlock(cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &ask_password_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.password_prompt.is_none() {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.submit_password_prompt(window, cx);
                }
            },
        ));
        for (field, input_ref) in [
            (HostFormField::Name, &hm_name),
            (HostFormField::Host, &hm_host),
            (HostFormField::Port, &hm_port),
            (HostFormField::Username, &hm_user),
            (HostFormField::Domain, &hm_domain),
            (HostFormField::Password, &hm_pass),
            (HostFormField::Notes, &hm_notes),
        ] {
            subscriptions.push(cx.subscribe_in(
                input_ref,
                window,
                move |this, _, ev: &TextInputEvent, window, cx| {
                    let Some(mode) = this.state.host_modal.as_ref() else {
                        return;
                    };
                    let is_batch = matches!(mode, HostModalMode::BatchEdit { .. });
                    let is_create = matches!(mode, HostModalMode::Create);
                    let host_readonly = this.hm_host.read(cx).is_readonly();
                    match ev {
                        TextInputEvent::TabNext => {
                            let next = field.step(host_readonly, false);
                            this.focus_host_field(next, window, cx);
                        }
                        TextInputEvent::TabPrev => {
                            let prev = field.step(host_readonly, true);
                            this.focus_host_field(prev, window, cx);
                        }
                        TextInputEvent::Submitted(_) => {
                            let host_val = this.hm_host.read(cx).value().to_string();
                            let port_val = this.hm_port.read(cx).value().to_string();
                            match resolve_host_modal_enter(
                                field, is_batch, is_create, &host_val, &port_val,
                            ) {
                                FormEnterDecision::Focus(target) => {
                                    this.focus_host_field(target, window, cx);
                                }
                                FormEnterDecision::Submit => {
                                    this.save_host_modal(cx);
                                }
                            }
                        }
                        TextInputEvent::Changed(_) => {}
                    }
                },
            ));
        }
        for (field, input_ref) in [
            (ProxyFormField::Name, &pm_name),
            (ProxyFormField::Host, &pm_host),
            (ProxyFormField::Port, &pm_port),
            (ProxyFormField::Username, &pm_user),
            (ProxyFormField::Secret, &pm_secret),
            (ProxyFormField::SshFingerprint, &pm_ssh_fp),
            (ProxyFormField::Timeout, &pm_timeout),
        ] {
            subscriptions.push(cx.subscribe_in(
                input_ref,
                window,
                move |this, _, ev: &TextInputEvent, window, cx| {
                    let Some(modal) = this.state.proxy_modal.as_ref() else {
                        return;
                    };
                    let kind = modal.kind;
                    match ev {
                        TextInputEvent::TabNext => {
                            let next = field.step(kind, false);
                            this.focus_proxy_field(next, window, cx);
                        }
                        TextInputEvent::TabPrev => {
                            let prev = field.step(kind, true);
                            this.focus_proxy_field(prev, window, cx);
                        }
                        TextInputEvent::Submitted(_) => {
                            let name_val = this.pm_name.read(cx).value().to_string();
                            let host_val = this.pm_host.read(cx).value().to_string();
                            let port_val = this.pm_port.read(cx).value().to_string();
                            match resolve_proxy_modal_enter(
                                field, kind, &name_val, &host_val, &port_val,
                            ) {
                                FormEnterDecision::Focus(target) => {
                                    this.focus_proxy_field(target, window, cx);
                                }
                                FormEnterDecision::Submit => {
                                    this.save_proxy_modal(cx);
                                }
                            }
                        }
                        TextInputEvent::Changed(_) => {}
                    }
                },
            ));
        }
        subscriptions.push(cx.subscribe_in(
            &grp_name_input,
            window,
            |this, _, ev: &TextInputEvent, _window, cx| {
                if this.state.group_modal.is_none() {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.save_group_modal(cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &set_backup_pass,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.active_modal != Some(SecondaryModal::Backups) {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.trigger_export_ocbackup_dialog(window, cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &set_new_col_name,
            window,
            |this, _, ev: &TextInputEvent, _window, cx| {
                if this.state.active_modal != Some(SecondaryModal::CustomColumns) {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.add_custom_column(cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &probe_target_input,
            window,
            |this, _, ev: &TextInputEvent, _window, cx| {
                if this.state.active_modal != Some(SecondaryModal::Proxies)
                    || this.state.proxy_modal.is_some()
                {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.probe_target_rdp(None, cx);
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &export_skin_name_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.active_modal != Some(SecondaryModal::Appearance)
                    || !this.state.export_skin_expanded
                {
                    return;
                }
                match ev {
                    TextInputEvent::TabNext | TextInputEvent::TabPrev => {
                        focus_input(&this.export_skin_author_input, window, cx);
                    }
                    TextInputEvent::Submitted(_) => {
                        this.export_current_skin_zip(window, cx);
                    }
                    TextInputEvent::Changed(_) => {}
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &export_skin_author_input,
            window,
            |this, _, ev: &TextInputEvent, window, cx| {
                if this.state.active_modal != Some(SecondaryModal::Appearance)
                    || !this.state.export_skin_expanded
                {
                    return;
                }
                match ev {
                    TextInputEvent::TabNext | TextInputEvent::TabPrev => {
                        focus_input(&this.export_skin_name_input, window, cx);
                    }
                    TextInputEvent::Submitted(_) => {
                        this.export_current_skin_zip(window, cx);
                    }
                    TextInputEvent::Changed(_) => {}
                }
            },
        ));
        for (field, input_ref) in [
            (ImportFormField::Find, &imp_find),
            (ImportFormField::Replace, &imp_replace),
            (ImportFormField::RowSep, &imp_row_sep),
            (ImportFormField::ColSep, &imp_col_sep),
            (ImportFormField::RawText, &imp_raw_text),
        ] {
            subscriptions.push(cx.subscribe_in(
                input_ref,
                window,
                move |this, _, ev: &TextInputEvent, window, cx| {
                    if this.state.import_modal.is_none() {
                        return;
                    }
                    match ev {
                        TextInputEvent::TabNext => {
                            this.focus_import_field(field.step(false), window, cx);
                        }
                        TextInputEvent::TabPrev => {
                            this.focus_import_field(field.step(true), window, cx);
                        }
                        TextInputEvent::Submitted(_) => match field {
                            ImportFormField::Find | ImportFormField::Replace => {
                                this.run_import_find_replace(cx);
                            }
                            ImportFormField::RowSep
                            | ImportFormField::ColSep
                            | ImportFormField::RawText => {
                                this.run_import_paste_and_preview(cx);
                            }
                        },
                        TextInputEvent::Changed(_) => {}
                    }
                },
            ));
        }
        subscriptions.push(cx.subscribe_in(
            &broadcast_text_input,
            window,
            |this, _, ev: &TextInputEvent, _window, cx| {
                if !this.state.vault.is_unlocked()
                    || !this.state.in_session_workspace
                    || this.has_any_blocking_overlay()
                {
                    return;
                }
                if matches!(ev, TextInputEvent::Submitted(_)) {
                    this.send_broadcast_unicode_text(cx);
                }
            },
        ));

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

        // 监听窗口尺寸与最大化/还原状态变化，确保布局与标题栏 Maximize2/Minimize2 图标实时同步重绘
        subscriptions.push(cx.observe_window_bounds(window, |_this, _window, cx| {
            cx.notify();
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

        let mut app = Self {
            state,
            focus_handle,
            tray,
            mini_dock_window: None,
            cloud_auto_probed_once: false,
            host_list_scroll: UniformListScrollHandle::new(),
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
        };

        // 若已配置真实控制面服务端地址且处于未解锁状态，首屏自动生成二维码并启动后台轮询
        if !app.state.vault.is_unlocked() && is_server_url_configured(&app.state.control_plane_url)
        {
            app.start_qr_pairing(cx);
        }

        app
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

    /// 统一锁屏入口：原地清零 Vault/密钥解析器/配对状态，关闭置顶迷你总控条并清空全部敏感 `TextInput`。
    fn lock_vault_now(&mut self, reason: &str, cx: &mut Context<Self>) {
        if self.state.mini_dock_open || self.mini_dock_window.is_some() {
            self.close_mini_dock_and_restore_main(true, cx);
        }
        self.cloud_auto_probed_once = false;
        self.state.lock_vault_and_clear_secrets(reason);
        self.clear_all_sensitive_inputs(cx);
    }

    /// 退出前优雅断开全部原生 RDP 会话与回环代理隧道，关闭迷你总控条并立即清零内存中所有敏感凭据。
    fn cleanup_before_exit(&mut self, cx: &mut Context<Self>) {
        self.close_mini_dock_and_restore_main(false, cx);
        let mgr = Arc::clone(&self.state.session_manager);
        let rt = Arc::clone(&self.state.tokio_rt);
        rt.block_on(async move {
            mgr.disconnect_all().await;
        });
        self.state.sessions.clear();
        self.state.active_session_id = None;
        self.state.selected_session_ids.clear();
        self.state.expanded_session_id = None;
        self.lock_vault_now("应用退出清理", cx);
    }

    /// 判断当前是否存在打开的阻断型模态层或命令面板（防止后台输入框误触发回车）。
    fn has_any_blocking_overlay(&self) -> bool {
        self.state.command_palette_open
            || self.state.close_confirm_open
            || self.state.password_prompt.is_some()
            || self.state.host_modal.is_some()
            || self.state.import_modal.is_some()
            || self.state.group_modal.is_some()
            || self.state.proxy_modal.is_some()
            || self.state.active_modal.is_some()
            || !self.state.sync_conflicts.is_empty()
    }

    fn focus_totp_field(&self, field: TotpFormField, window: &mut Window, cx: &App) {
        let target = match field {
            TotpFormField::ServerUrl => &self.sec_server_url,
            TotpFormField::Username => &self.sec_totp_user,
            TotpFormField::Code => &self.sec_totp_code,
        };
        focus_input(target, window, cx);
    }

    fn focus_host_field(&self, field: HostFormField, window: &mut Window, cx: &App) {
        let target = match field {
            HostFormField::Name => &self.hm_name,
            HostFormField::Host => &self.hm_host,
            HostFormField::Port => &self.hm_port,
            HostFormField::Username => &self.hm_user,
            HostFormField::Domain => &self.hm_domain,
            HostFormField::Password => &self.hm_pass,
            HostFormField::Notes => &self.hm_notes,
        };
        focus_input(target, window, cx);
    }

    fn focus_proxy_field(&self, field: ProxyFormField, window: &mut Window, cx: &App) {
        let target = match field {
            ProxyFormField::Name => &self.pm_name,
            ProxyFormField::Host => &self.pm_host,
            ProxyFormField::Port => &self.pm_port,
            ProxyFormField::Username => &self.pm_user,
            ProxyFormField::Secret => &self.pm_secret,
            ProxyFormField::SshFingerprint => &self.pm_ssh_fp,
            ProxyFormField::Timeout => &self.pm_timeout,
        };
        focus_input(target, window, cx);
    }

    fn focus_import_field(&self, field: ImportFormField, window: &mut Window, cx: &App) {
        let target = match field {
            ImportFormField::Find => &self.imp_find,
            ImportFormField::Replace => &self.imp_replace,
            ImportFormField::RowSep => &self.imp_row_sep,
            ImportFormField::ColSep => &self.imp_col_sep,
            ImportFormField::RawText => &self.imp_raw_text,
        };
        focus_input(target, window, cx);
    }

    /// 统一刷新 `ResolvedTheme`、3 层液态玻璃底图缓存、Win11 DWM 窗体材质与所有活跃原生 RDP 窗口暗黑标题栏。
    fn refresh_theme_and_backdrop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.recompute_backdrop_image();
        let resolved = self.state.resolve_theme();
        let has_backdrop = resolved.has_backdrop;
        let is_dark = self.state.is_dark();
        cx.set_global(resolved);
        apply_window_material_to_gpui(
            window,
            self.state.appearance.window_material,
            is_dark,
            self.state.appearance.reduced_transparency,
            has_backdrop,
        );
        self.state.session_manager.set_dark_titlebar_all(is_dark);
        if self.state.mini_dock_open {
            let _ = apply_mini_dock_window_style(is_dark, true);
        }
        self.state.save_desktop_prefs();
        cx.notify();
    }

    /// 主事件泵：拉取 Tokio 异步结果、同步原生 `mstscax.dll` 会话快照、处理托盘命令与系统空闲自动锁屏。
    fn tick_background_pump(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut dirty = false;

        // 1. 拉取全部 Tokio 异步任务回报事件
        while let Ok(ev) = self.state.async_rx.try_recv() {
            dirty = true;
            self.handle_async_event(ev, window, cx);
        }

        // 2. 同步 Windows 原生 mstscax.dll 会话快照并回收用户手动关闭的原生窗口
        let (snap_dirty, closed_ids) = self.state.sync_native_session_snapshots();
        if snap_dirty {
            dirty = true;
        }
        for sid in closed_ids {
            self.finalize_closed_native_session(sid);
            dirty = true;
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
                    if self.state.mini_dock_open || self.mini_dock_window.is_some() {
                        self.close_mini_dock_and_restore_main(true, cx);
                    } else {
                        restore_main_window_from_tray();
                    }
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
            AppAsyncEvent::TargetProbeFinished {
                host_id,
                result,
                silent,
            } => {
                if let Some((ok, total)) = self
                    .state
                    .finish_host_probe_result(host_id, result.clone())
                {
                    self.state.push_toast(
                        if ok > 0 {
                            SemanticTone::Emerald
                        } else {
                            SemanticTone::Amber
                        },
                        format!("延迟测速完成：{ok}/{total} 台主机可达"),
                        None,
                    );
                }
                if !silent {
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
            }
            AppAsyncEvent::PairingCreated(res) => {
                self.state.pairing_connecting = false;
                match res {
                    Ok(session) => {
                        self.state.pairing_last_error = None;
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
                                self.state.pairing_last_error = Some(err.clone());
                                self.state.push_toast(
                                    SemanticTone::Rose,
                                    "生成二维码矢量图失败",
                                    Some(err),
                                );
                            }
                        }
                    }
                    Err(err) => {
                        self.state.pairing_last_error = Some(err.clone());
                        self.state
                            .push_toast(SemanticTone::Rose, "发起扫码配对失败", Some(err));
                    }
                }
            }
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
                    self.state.active_modal = None;
                    self.state.open_menu = ToolbarMenu::None;
                    self.state.in_session_workspace = false;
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
                    if self.state.active_modal == Some(SecondaryModal::TotpUnlock) {
                        self.state.active_modal = None;
                    }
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
                        if !self.cloud_auto_probed_once {
                            self.cloud_auto_probed_once = true;
                            self.maybe_auto_probe_visible_hosts_on_unlock();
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
                approval_ticket_id,
                result,
            } => match result {
                Ok(hwnd_opt) => {
                    let _ = self.state.sync_native_session_snapshots();
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        if let Some(hwnd) = hwnd_opt {
                            sess.hwnd = Some(hwnd);
                            sess.had_native_hwnd = true;
                            if !sess.broadcast_hwnd_bound {
                                self.state.session_manager.broadcast().register_session(
                                    session_id,
                                    Arc::new(NativeHwndBroadcastTarget::new(
                                        hwnd,
                                        sess.desktop_dimensions,
                                    )),
                                    None,
                                );
                                sess.broadcast_hwnd_bound = true;
                            }
                        }
                        if let Some(be) = self.state.session_manager.get_session(session_id) {
                            sess.state = be.state();
                        }
                    }
                    let already_connected = self
                        .state
                        .sessions
                        .iter()
                        .find(|s| s.session_id == session_id)
                        .is_some_and(|s| matches!(s.state, RdpSessionState::Connected { .. }));
                    if already_connected {
                        self.on_session_connected(session_id, host_id);
                    } else {
                        self.state.push_toast(
                            SemanticTone::Accent,
                            "原生 RDP 会话窗口已启动",
                            Some("已置前原生窗口，可在「会话」控制台平铺排列与群控".to_string()),
                        );
                    }
                }
                Err(msg) => {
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
                        sess.approval_ticket_id = None;
                        sess.state = RdpSessionState::Failed {
                            code: ErrorCode::RdpConnectFailed,
                            message: msg.clone(),
                        };
                    }
                    self.state
                        .push_toast(SemanticTone::Rose, "原生 RDP 连接失败", Some(msg));
                }
            },
            AppAsyncEvent::RdpEventReceived { session_id, event } => match event {
                RdpEvent::StateChanged(next) => {
                    let mut connected_host_id = None;
                    let mut failed_ticket = None;
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.state = next.clone();
                        match &next {
                            RdpSessionState::Connected { .. } => {
                                connected_host_id = Some(sess.host_id);
                            }
                            RdpSessionState::Failed { code, .. } => {
                                if let Some(tid) = sess.approval_ticket_id.take() {
                                    failed_ticket = Some((tid, *code));
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(hid_opt) = connected_host_id {
                        self.on_session_connected(session_id, hid_opt);
                    }
                    if let Some((tid, code)) = failed_ticket {
                        self.report_ticket_status(tid, TicketSessionState::Failed, Some(code));
                    }
                    if matches!(
                        next,
                        RdpSessionState::Disconnected | RdpSessionState::Failed { .. }
                    ) {
                        self.state.broadcast_state = self.state.session_manager.broadcast().state();
                    }
                }
                RdpEvent::Resized { width, height } => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.desktop_dimensions = (width, height);
                    }
                    self.state
                        .session_manager
                        .broadcast()
                        .update_session_dimensions(session_id, width, height);
                }
                RdpEvent::FullscreenChanged(full) => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.fullscreen = full;
                    }
                }
                RdpEvent::ZoomChanged {
                    smart_sizing,
                    zoom_percent,
                } => {
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        sess.smart_sizing = smart_sizing;
                        sess.zoom_percent = zoom_percent;
                    }
                }
                RdpEvent::DisplaySettingsChanged {
                    display_mode,
                    resolution_locked,
                    scale_mode,
                    smart_sizing,
                    zoom_percent,
                    requested_dpi_scale,
                    effective_dpi_scale,
                    dynamic_supported,
                    compact_chrome,
                    focus_zoomed,
                } => {
                    let mut show_fallback_toast = false;
                    if let Some(sess) = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                    {
                        show_fallback_toast = sess.apply_display_settings_change(
                            display_mode,
                            resolution_locked,
                            scale_mode,
                            smart_sizing,
                            zoom_percent,
                            requested_dpi_scale,
                            effective_dpi_scale,
                            dynamic_supported,
                            compact_chrome,
                            focus_zoomed,
                        );
                    }
                    if show_fallback_toast {
                        self.state.push_toast(
                            SemanticTone::Amber,
                            "远端暂不支持动态分辨率，已自动切换等比适应窗口",
                            None,
                        );
                    }
                }
                RdpEvent::ReconnectRequested => {
                    let host_id = self
                        .state
                        .sessions
                        .iter()
                        .find(|s| s.session_id == session_id)
                        .and_then(|s| s.host_id);
                    self.finalize_closed_native_session(session_id);
                    if let Some(hid) = host_id {
                        self.initiate_host_connection(hid, None, window, cx);
                    } else {
                        self.state.push_toast(
                            SemanticTone::Amber,
                            "临时手机审批会话需重新在手机端批准",
                            None,
                        );
                    }
                }
                RdpEvent::Disconnected { reason } => {
                    let ended_ticket = self
                        .state
                        .sessions
                        .iter_mut()
                        .find(|s| s.session_id == session_id)
                        .and_then(|sess| {
                            if !matches!(sess.state, RdpSessionState::Failed { .. }) {
                                sess.state = RdpSessionState::Disconnected;
                            }
                            sess.approval_ticket_id.take()
                        });
                    if let Some(tid) = ended_ticket {
                        self.report_ticket_status(tid, TicketSessionState::Ended, None);
                    }
                    self.state.broadcast_state = self.state.session_manager.broadcast().state();
                    tracing::info!(session_id = %session_id, reason = %reason, "原生 RDP 会话断开");
                }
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
        if !self.state.vault.is_unlocked() {
            return;
        }
        self.state.in_session_workspace = false;
        self.state.open_menu = ToolbarMenu::None;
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

    fn open_secondary_modal(
        &mut self,
        modal: SecondaryModal,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_active_secondary_modal(cx);
        self.state.open_menu = ToolbarMenu::None;
        self.state.active_modal = Some(modal);
        match modal {
            SecondaryModal::ServerAndProxy | SecondaryModal::PairingAndMode => {
                focus_input(&self.sec_server_url, window, cx);
            }
            SecondaryModal::TotpUnlock => {
                if is_server_url_configured(&self.state.control_plane_url) {
                    focus_input(&self.sec_totp_user, window, cx);
                } else {
                    focus_input(&self.sec_server_url, window, cx);
                }
            }
            SecondaryModal::LocalVault => {
                focus_input(&self.sec_local_pass, window, cx);
            }
            SecondaryModal::CustomColumns => {
                focus_input(&self.set_new_col_name, window, cx);
            }
            SecondaryModal::Proxies => {
                focus_input(&self.probe_target_input, window, cx);
            }
            SecondaryModal::Backups => {
                focus_input(&self.set_backup_pass, window, cx);
            }
            SecondaryModal::Logs => {
                focus_input(&self.log_search_input, window, cx);
            }
            SecondaryModal::Groups
            | SecondaryModal::Appearance
            | SecondaryModal::SystemSettings => {}
        }
    }

    fn close_active_secondary_modal(&mut self, cx: &mut Context<Self>) {
        match self.state.active_modal.take() {
            Some(SecondaryModal::LocalVault) => {
                self.sec_local_pass.update(cx, |i, cx| i.clear(cx));
            }
            Some(SecondaryModal::TotpUnlock) => {
                self.sec_totp_code.update(cx, |i, cx| i.clear(cx));
            }
            Some(SecondaryModal::Backups) => {
                self.set_backup_pass.update(cx, |i, cx| i.clear(cx));
            }
            _ => {}
        }
    }

    fn on_action_dismiss(
        &mut self,
        _: &DismissOverlay,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.state.command_palette_open {
            self.state.command_palette_open = false;
        } else if self.state.open_menu != ToolbarMenu::None {
            self.state.open_menu = ToolbarMenu::None;
        } else if self.state.close_confirm_open {
            self.state.close_confirm_open = false;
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
        } else if self.state.active_modal.is_some() {
            self.close_active_secondary_modal(cx);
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
        self.state.open_menu = ToolbarMenu::None;
        match cmd {
            PaletteCommand::OpenWorkspace => {
                if self.state.vault.is_unlocked() {
                    self.state.refresh_monitors();
                    self.state.in_session_workspace = true;
                }
            }
            PaletteCommand::ReturnToHosts => {
                self.state.in_session_workspace = false;
            }
            PaletteCommand::OpenModal(modal) => {
                self.open_secondary_modal(modal, window, cx);
            }
            PaletteCommand::ConnectHost(hid) => {
                self.initiate_host_connection(hid, None, window, cx);
            }
            PaletteCommand::FilterGroup(gid) => {
                self.state.in_session_workspace = false;
                self.state.group_filter = GroupFilter::Group(gid);
            }
            PaletteCommand::ProbeProxy(pid) => {
                self.open_secondary_modal(SecondaryModal::Proxies, window, cx);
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

    fn open_create_host_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.host_modal = Some(HostModalMode::Create);
        self.state.host_modal_security_tier = SecurityTier::FastSession;
        self.state.host_modal_group_id = match self.state.group_filter {
            GroupFilter::Group(gid) => Some(gid),
            _ => None,
        };
        self.state.host_modal_mark = None;
        self.state.host_modal_proxy = ProxyBinding::Inherit;
        self.state.host_modal_favorite = false;
        self.state.host_modal_rdp_resolution = None;
        self.state.host_modal_rdp_resolution_locked = None;
        self.state.host_modal_rdp_scale_mode = None;
        self.state.host_modal_rdp_dpi = None;
        self.state.host_modal_rdp_fullscreen = None;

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
        focus_input(&self.hm_name, window, cx);
        cx.notify();
    }

    fn open_edit_single_host_modal(
        &mut self,
        host_id: Uuid,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Ok(Some(host)) = self.state.vault.get_host(host_id).map(|o| o.cloned()) else {
            return;
        };
        self.state.host_modal = Some(HostModalMode::EditSingle(host_id));
        self.state.host_modal_security_tier = host.security_tier;
        self.state.host_modal_group_id = host.group_id;
        self.state.host_modal_mark = host.mark;
        self.state.host_modal_proxy = host.proxy_override;
        self.state.host_modal_favorite = host.favorite;
        let rdp_ov = load_host_rdp_override_fields(&host.rdp_override);
        self.state.host_modal_rdp_resolution = rdp_ov.resolution;
        self.state.host_modal_rdp_resolution_locked = rdp_ov.resolution_locked;
        self.state.host_modal_rdp_scale_mode = rdp_ov.scale_mode;
        self.state.host_modal_rdp_dpi = rdp_ov.dpi;
        self.state.host_modal_rdp_fullscreen = rdp_ov.fullscreen;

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
        focus_input(&self.hm_name, window, cx);
        cx.notify();
    }

    fn open_batch_edit_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let ids: Vec<Uuid> = self.state.selected_host_ids.iter().copied().collect();
        if ids.len() == 1 {
            self.open_edit_single_host_modal(ids[0], window, cx);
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
        self.state.host_modal_rdp_resolution = None;
        self.state.host_modal_rdp_resolution_locked = None;
        self.state.host_modal_rdp_scale_mode = None;
        self.state.host_modal_rdp_dpi = None;
        self.state.host_modal_rdp_fullscreen = None;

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
        focus_input(&self.hm_name, window, cx);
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

                let mut rdp_override = RdpOptionsOverride::default();
                apply_host_rdp_override_fields(
                    &mut rdp_override,
                    self.state.host_modal_rdp_resolution,
                    self.state.host_modal_rdp_resolution_locked,
                    self.state.host_modal_rdp_scale_mode,
                    self.state.host_modal_rdp_dpi,
                    self.state.host_modal_rdp_fullscreen,
                );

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
                    rdp_override,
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
                apply_host_rdp_override_fields(
                    &mut host.rdp_override,
                    self.state.host_modal_rdp_resolution,
                    self.state.host_modal_rdp_resolution_locked,
                    self.state.host_modal_rdp_scale_mode,
                    self.state.host_modal_rdp_dpi,
                    self.state.host_modal_rdp_fullscreen,
                );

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

    /// 主机列表限流并发延迟测速（12 并发信号量、单台 3.5 秒超时，遵循 Host -> Group -> Global -> Direct 代理继承）。
    ///
    /// 所有单台结果均静默更新表格绝不逐条弹 Toast；仅当 `silent == false`（用户手动点击工具栏「测速」）
    /// 且整批测速结束时弹出一则汇总通知。
    fn spawn_probe_hosts_batch(&mut self, host_ids: Vec<Uuid>, silent: bool) {
        let mut valid_ids = Vec::new();
        let mut host_lookup = std::collections::HashMap::new();
        for hid in host_ids {
            if host_lookup.contains_key(&hid) {
                continue;
            }
            let Ok(Some(host)) = self.state.vault.get_host(hid).map(|o| o.cloned()) else {
                continue;
            };
            let profile = match self.state.vault.resolve_host_proxy(hid) {
                Ok(ResolvedProxyTarget::Profile(pid)) => {
                    self.state.vault.get_proxy(pid).ok().flatten().cloned()
                }
                _ => None,
            };
            valid_ids.push(hid);
            host_lookup.insert(hid, (host.host, host.port, profile));
        }
        if valid_ids.is_empty() {
            return;
        }

        let to_spawn = self.state.begin_host_probe_batch(&valid_ids, silent);
        if to_spawn.is_empty() {
            return;
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(12));
        let dialer = self.state.proxy_dialer.clone();
        let tx = self.state.async_tx.clone();
        let timeout = Duration::from_millis(3500);

        for host_id in to_spawn {
            let Some((host_addr, host_port, profile)) = host_lookup.remove(&host_id) else {
                continue;
            };
            let sem_task = Arc::clone(&sem);
            let dialer_task = dialer.clone();
            let tx_task = tx.clone();
            self.state.tokio_rt.spawn(async move {
                let Ok(_permit) = sem_task.acquire_owned().await else {
                    return;
                };
                let result = probe_target_via_proxy_with_timeout(
                    &dialer_task,
                    profile.as_ref(),
                    &host_addr,
                    host_port,
                    timeout,
                )
                .await;
                let _ = tx_task.send(AppAsyncEvent::TargetProbeFinished {
                    host_id,
                    result,
                    silent: true,
                });
            });
        }
    }

    /// 若 `VaultSettings::auto_probe_latency_on_unlock` 开启且存在可见主机，则静默触发一次并发延迟测速。
    fn maybe_auto_probe_visible_hosts_on_unlock(&mut self) {
        if !self.state.vault.is_unlocked() {
            return;
        }
        let enabled = self
            .state
            .vault
            .settings()
            .map(|s| s.auto_probe_latency_on_unlock)
            .unwrap_or(true);
        if !enabled {
            return;
        }
        let ids: Vec<Uuid> = self
            .state
            .filtered_sorted_hosts()
            .into_iter()
            .map(|h| h.id)
            .collect();
        if !ids.is_empty() {
            self.spawn_probe_hosts_batch(ids, true);
        }
    }

    fn open_proxy_modal(
        &mut self,
        edit_id: Option<Uuid>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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
        focus_input(&self.pm_name, window, cx);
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
    // Windows 原生 `mstscax.dll` 会话建立、多屏排列与原生窗口层群控广播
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
                self.open_secondary_modal(SecondaryModal::PairingAndMode, window, cx);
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

        // 检查凭据来源：若无存储密码则弹出临时输入密码窗并自动聚焦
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
                focus_input(&self.ask_password_input, window, cx);
                cx.notify();
                return;
            }
        }

        self.spawn_connect_host_internal(host_id, override_password, None);
        cx.notify();
    }

    fn spawn_connect_host_internal(
        &mut self,
        host_id: Uuid,
        override_password: Option<SecretString>,
        approval_ticket_id: Option<String>,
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

        self.spawn_connect_with_config(cfg, password);
    }

    /// 消费手机端已审批并解封的一次性 P-256 端到端信封票据，绑定 `approval_ticket_id` 建立原生 RDP 会话。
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

        self.state.push_toast(
            SemanticTone::Accent,
            format!("已领取手机审批信封：正在连接 {display_name}"),
            Some("一次性端到端解密凭据仅内存使用，绝不入库写盘".to_string()),
        );
        self.spawn_connect_with_config(cfg, claimed.credential.password);
    }

    fn spawn_connect_with_config(&mut self, cfg: RdpSessionConfig, password: SecretString) {
        let session_id = cfg.session_id;
        let host_id = cfg.host_id;
        let approval_ticket_id = cfg.approval_ticket_id.clone();
        let init_w = if cfg.options.width == 0 {
            1280
        } else {
            cfg.options.width
        };
        let init_h = if cfg.options.height == 0 {
            720
        } else {
            cfg.options.height
        };

        let init_locked = cfg.options.effective_resolution_locked();
        let init_scale = cfg.options.effective_scale_mode();
        let init_mode = cfg.options.effective_display_mode();
        let init_smart = !matches!(init_scale, RdpScaleMode::FixedZoom);
        let requested_dpi = RdpOptions::clamp_dpi_scale(cfg.options.desktop_scale_factor);
        let effective_dpi = if requested_dpi == AUTO_DPI_SCALE_FACTOR {
            100
        } else {
            normalize_desktop_scale_factor(requested_dpi) as u16
        };

        let meta = NativeSessionItem {
            session_id,
            host_id,
            display_name: cfg.display_name.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            state: RdpSessionState::Connecting,
            hwnd: None,
            fullscreen: cfg.options.fullscreen,
            display_mode: init_mode,
            resolution_locked: init_locked,
            scale_mode: init_scale,
            smart_sizing: init_smart,
            zoom_percent: if init_smart { 0 } else { 100 },
            requested_dpi_scale: requested_dpi,
            effective_dpi_scale: effective_dpi,
            dynamic_supported: true,
            dynamic_fallback_notified: false,
            topmost: cfg.options.window_topmost,
            compact_chrome: false,
            focus_zoomed: false,
            tile_index: None,
            desktop_dimensions: (init_w, init_h),
            approval_ticket_id: approval_ticket_id.clone(),
            ticket_connected_reported: false,
            had_native_hwnd: false,
            broadcast_hwnd_bound: false,
        };

        self.state.sessions.push(meta);
        self.state.active_session_id = Some(session_id);

        let request =
            RdpConnectRequest::new(cfg, password).with_dark_titlebar(self.state.is_dark());
        let mgr = Arc::clone(&self.state.session_manager);
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            match mgr.connect_session(request).await {
                Ok(sid) => {
                    let mut native_hwnd = None;
                    if let Some(backend) = mgr.get_session(sid) {
                        native_hwnd = backend.native_hwnd();
                        let _ = backend.focus();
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
                        approval_ticket_id,
                        result: Ok(native_hwnd),
                    });
                }
                Err(err) => {
                    let _ = tx.send(AppAsyncEvent::RdpConnectFinished {
                        session_id,
                        host_id,
                        approval_ticket_id,
                        result: Err(err.to_string()),
                    });
                }
            }
        });
    }

    /// 会话进入 `Connected` 状态时的统一钩子：更新主机最近连接时间并单次回报手机审批票据 `Connected`。
    fn on_session_connected(&mut self, session_id: Uuid, host_id: Option<Uuid>) {
        let mut ticket_to_report = None;
        let mut display_name = None;
        if let Some(sess) = self
            .state
            .sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
            && !sess.ticket_connected_reported
        {
            sess.ticket_connected_reported = true;
            ticket_to_report = sess.approval_ticket_id.clone();
            display_name = Some(sess.display_name.clone());
        }

        if let Some(tid) = ticket_to_report {
            self.report_ticket_status(tid, TicketSessionState::Connected, None);
        }
        if let Some(hid) = host_id
            && let Ok(Some(mut host)) = self.state.vault.get_host(hid).map(|o| o.cloned())
        {
            host.last_connected_at = Some(current_unix_secs());
            let _ = self.state.vault.upsert_host(host);
            self.state.persist_vault_if_local();
        }
        if let Some(name) = display_name {
            self.state.push_toast(
                SemanticTone::Emerald,
                format!("原生 RDP 已连接：{name}"),
                None,
            );
        }
    }

    /// 回收已被用户关闭或主动断开的原生会话，回报 `Ended` 并从管理器注销。
    fn finalize_closed_native_session(&mut self, session_id: Uuid) {
        let ended_ticket = self
            .state
            .sessions
            .iter_mut()
            .find(|s| s.session_id == session_id)
            .and_then(|s| s.approval_ticket_id.take());
        if let Some(tid) = ended_ticket {
            self.report_ticket_status(tid, TicketSessionState::Ended, None);
        }
        self.state.sessions.retain(|s| s.session_id != session_id);
        self.state.selected_session_ids.remove(&session_id);
        if self.state.expanded_session_id == Some(session_id) {
            self.state.expanded_session_id = None;
        }
        if self.state.active_session_id == Some(session_id) {
            self.state.active_session_id = self.state.sessions.first().map(|s| s.session_id);
        }
        let mgr = Arc::clone(&self.state.session_manager);
        self.state.tokio_rt.spawn(async move {
            let _ = mgr.disconnect_session(session_id).await;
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

    /// 导出置顶迷你总控条渲染所需的轻量状态快照。
    #[must_use]
    pub(crate) fn mini_dock_snapshot(&self) -> MiniDockSnapshot {
        let total_sessions = self.state.sessions.len();
        let active_sessions = self
            .state
            .sessions
            .iter()
            .filter(|s| s.state.is_active())
            .count();
        let all_stretch_fill = total_sessions > 0
            && self
                .state
                .sessions
                .iter()
                .all(|s| s.scale_mode == RdpScaleMode::StretchFill);
        let all_compact_chrome =
            total_sessions > 0 && self.state.sessions.iter().all(|s| s.compact_chrome);
        MiniDockSnapshot {
            active_sessions,
            total_sessions,
            all_stretch_fill,
            all_compact_chrome,
            broadcast_active: self.state.broadcast_state.active,
        }
    }

    /// 打开置顶迷你总控条（`840x44` 顶部居中置顶悬浮窗），预留工作区边缘高度并隐藏主窗口。
    pub(crate) fn open_mini_dock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.state.mini_dock_open && self.mini_dock_window.is_some() {
            let _ = set_window_topmost_by_title(MINI_DOCK_WINDOW_TITLE, true);
            return;
        }
        let dock_w = px(MINI_DOCK_WIDTH_PX);
        let dock_h = px(MINI_DOCK_HEIGHT_PX);
        let dock_bounds = if let Some(display) = window.display(cx).or_else(|| cx.primary_display())
        {
            let b = display.bounds();
            let origin_x = b.origin.x + ((b.size.width - dock_w) / 2.0).max(px(0.0));
            let origin_y = if self.state.mini_dock_top {
                b.origin.y + px(4.0)
            } else {
                b.origin.y + (b.size.height - dock_h - px(52.0)).max(px(0.0))
            };
            Bounds::new(point(origin_x, origin_y), size(dock_w, dock_h))
        } else {
            Bounds::centered(None, size(dock_w, dock_h), cx)
        };

        let options = WindowOptions {
            kind: WindowKind::PopUp,
            window_bounds: Some(WindowBounds::Windowed(dock_bounds)),
            window_min_size: None,
            is_resizable: false,
            is_movable: true,
            titlebar: Some(TitlebarOptions {
                title: Some(SharedString::from(MINI_DOCK_WINDOW_TITLE)),
                appears_transparent: true,
                traffic_light_position: None,
            }),
            window_background: WindowBackgroundAppearance::Opaque,
            focus: true,
            show: true,
            ..Default::default()
        };

        let app_entity = cx.entity().clone();
        let dock_scale_bits = Arc::new(std::sync::atomic::AtomicU32::new(
            window.scale_factor().to_bits(),
        ));
        let dock_scale_capture = Arc::clone(&dock_scale_bits);
        match cx.open_window(options, move |win, cx| {
            dock_scale_capture.store(
                win.scale_factor().to_bits(),
                std::sync::atomic::Ordering::Relaxed,
            );
            cx.new(|cx| MiniDockView::new(app_entity, win, cx))
        }) {
            Ok(handle) => {
                self.mini_dock_window = Some(handle);
                self.state.mini_dock_open = true;
                let dock_scale =
                    f32::from_bits(dock_scale_bits.load(std::sync::atomic::Ordering::Relaxed));
                self.state.mini_dock_reserve_physical_px =
                    compute_mini_dock_physical_reserve_px(dock_scale);
                let (top_res, bot_res) = self.state.effective_mini_dock_reservation();
                self.state
                    .session_manager
                    .set_work_area_reservation(top_res, bot_res);
                let is_dark = self.state.is_dark();
                let _ = apply_mini_dock_window_style(is_dark, true);
                let _ = set_window_topmost_by_title(MINI_DOCK_WINDOW_TITLE, true);
                hide_main_window_to_tray();
            }
            Err(err) => {
                self.state.push_toast(
                    SemanticTone::Rose,
                    "打开置顶迷你总控条失败",
                    Some(err.to_string()),
                );
            }
        }
        cx.notify();
    }

    /// 响应迷你总控条跨 DPI 显示器移动，实时刷新按物理像素换算的工作区预留高度。
    pub(crate) fn sync_mini_dock_scale_factor(&mut self, scale_factor: f32, cx: &mut Context<Self>) {
        if !self.state.mini_dock_open {
            return;
        }
        let next = compute_mini_dock_physical_reserve_px(scale_factor);
        if next != self.state.mini_dock_reserve_physical_px {
            self.state.mini_dock_reserve_physical_px = next;
            let (top_res, bot_res) = self.state.effective_mini_dock_reservation();
            self.state
                .session_manager
                .set_work_area_reservation(top_res, bot_res);
            cx.notify();
        }
    }

    /// 由 `MiniDockView` 自身事件回调在直接调用 `window.remove_window()` 前清理状态并按需恢复主窗口，
    /// 规避在窗口自身回调内重入 `WindowHandle::update` 失败导致顶层悬浮窗残留的问题。
    pub(crate) fn finish_closing_mini_dock_from_self(
        &mut self,
        restore_main: bool,
        cx: &mut Context<Self>,
    ) {
        self.state.mini_dock_open = false;
        self.mini_dock_window = None;
        self.state.mini_dock_reserve_physical_px = 0;
        self.state.session_manager.set_work_area_reservation(0, 0);
        if restore_main {
            restore_main_window_from_tray();
        }
        cx.notify();
    }

    /// 关闭置顶迷你总控条、归零工作区预留高度，并按需恢复主窗口。
    pub(crate) fn close_mini_dock_and_restore_main(
        &mut self,
        restore_main: bool,
        cx: &mut Context<Self>,
    ) {
        self.state.mini_dock_open = false;
        self.state.mini_dock_reserve_physical_px = 0;
        self.state.session_manager.set_work_area_reservation(0, 0);
        if let Some(handle) = self.mini_dock_window.take()
            && handle
                .update(cx, |_view, win, _cx| {
                    win.remove_window();
                })
                .is_err()
        {
            cx.defer(move |cx| {
                let _ = handle.update(cx, |_view, win, _cx| {
                    win.remove_window();
                });
            });
        }
        if restore_main {
            restore_main_window_from_tray();
        }
        cx.notify();
    }

    /// 处理用户直接关闭迷你总控条窗口事件：清理状态并恢复主窗口。
    pub(crate) fn on_mini_dock_closed_externally(&mut self, cx: &mut Context<Self>) {
        let was_open = self.state.mini_dock_open;
        self.state.mini_dock_open = false;
        self.mini_dock_window = None;
        self.state.mini_dock_reserve_physical_px = 0;
        self.state.session_manager.set_work_area_reservation(0, 0);
        if was_open {
            restore_main_window_from_tray();
        }
        cx.notify();
    }

    pub(crate) fn arrange_native_windows(
        &mut self,
        mode: WindowArrangeMode,
        cx: &mut Context<Self>,
    ) {
        self.state.refresh_monitors();
        let (reserve_top_px, reserve_bottom_px) = self.state.effective_mini_dock_reservation();
        let focus_session_id = self
            .state
            .broadcast_state
            .master_session_id
            .or_else(|| {
                self.state
                    .sessions
                    .iter()
                    .find(|s| self.state.selected_session_ids.contains(&s.session_id))
                    .map(|s| s.session_id)
            })
            .or(self.state.active_session_id)
            .or_else(|| self.state.sessions.first().map(|s| s.session_id));

        let opts = ArrangeOptions {
            mode,
            monitor_index: self.state.selected_monitor_index,
            reserve_top_px,
            reserve_bottom_px,
            tile_gap_px: 4,
            lock_resolution: true,
            enable_compact_chrome: match mode {
                WindowArrangeMode::SquareGrid => Some(true),
                _ => None,
            },
            focus_session_id,
        };
        match self
            .state
            .session_manager
            .arrange_windows_with_options(&opts, None)
        {
            Ok(0) => {
                self.state.push_toast(
                    SemanticTone::Amber,
                    "尚无可排列的原生 RDP 窗口",
                    Some("请先建立至少 1 个原生 RDP 连接".to_string()),
                );
            }
            Ok(count) => {
                let _ = self.state.sync_native_session_snapshots();
                let mode_name = match mode {
                    WindowArrangeMode::SquareGrid => "方格微窗",
                    WindowArrangeMode::FocusAndStrip => "1大+N小",
                    WindowArrangeMode::Grid => "自适应网格",
                    WindowArrangeMode::Horizontal => "水平并排",
                    WindowArrangeMode::Vertical => "垂直堆叠",
                    WindowArrangeMode::Cascade => "层叠排列",
                };
                self.state.push_toast(
                    SemanticTone::Emerald,
                    format!("已按「{mode_name}」排列 {count} 个原生窗口"),
                    None,
                );
            }
            Err(err) => {
                self.state.push_toast(
                    SemanticTone::Rose,
                    "原生窗口排列失败",
                    Some(err.to_string()),
                );
            }
        }
        cx.notify();
    }

    /// 经 `NativeSessionManager::apply_batch_display_update` 一次下发批量显示参数变更。
    pub(crate) fn apply_batch_display_to_sessions(
        &mut self,
        update: BatchDisplayUpdate,
        force_all: bool,
        cx: &mut Context<Self>,
    ) {
        let selected_ids: Vec<Uuid> = if force_all || self.state.selected_session_ids.is_empty() {
            Vec::new()
        } else {
            self.state
                .sessions
                .iter()
                .filter(|s| self.state.selected_session_ids.contains(&s.session_id))
                .map(|s| s.session_id)
                .collect()
        };
        let ids_slice = (!selected_ids.is_empty()).then_some(selected_ids.as_slice());
        match self
            .state
            .session_manager
            .apply_batch_display_update(ids_slice, update)
        {
            Ok(_) => {
                let _ = self.state.sync_native_session_snapshots();
            }
            Err(err) => {
                self.state.push_toast(
                    SemanticTone::Amber,
                    "批量更新会话显示参数失败",
                    Some(err.to_string()),
                );
            }
        }
        cx.notify();
    }

    pub(crate) fn minimize_all_native_windows(&mut self, cx: &mut Context<Self>) {
        let count = self.state.session_manager.minimize_all(None);
        self.state.push_toast(
            SemanticTone::Accent,
            format!("已最小化 {count} 个原生 RDP 窗口"),
            None,
        );
        cx.notify();
    }

    pub(crate) fn restore_all_native_windows(&mut self, cx: &mut Context<Self>) {
        let count = self.state.session_manager.restore_all(None);
        self.state.push_toast(
            SemanticTone::Accent,
            format!("已还原 {count} 个原生 RDP 窗口"),
            None,
        );
        cx.notify();
    }

    /// 统一启停原生窗口层群控广播（供会话控制台与迷你总控条共用）。
    pub(crate) fn set_broadcast_active(&mut self, start: bool, cx: &mut Context<Self>) {
        let bcast = self.state.session_manager.broadcast();
        if start {
            let master = self
                .state
                .broadcast_state
                .master_session_id
                .or_else(|| {
                    self.state.active_session_id.filter(|id| {
                        !self
                            .state
                            .broadcast_state
                            .target_session_ids
                            .contains(id)
                    })
                })
                .or_else(|| {
                    self.state.sessions.iter().map(|s| s.session_id).find(|id| {
                        !self
                            .state
                            .broadcast_state
                            .target_session_ids
                            .contains(id)
                    })
                })
                .or_else(|| self.state.sessions.first().map(|s| s.session_id));
            if let Some(mid) = master {
                let targets: Vec<Uuid> =
                    if self.state.broadcast_state.target_session_ids.is_empty() {
                        self.state
                            .sessions
                            .iter()
                            .map(|s| s.session_id)
                            .filter(|id| *id != mid)
                            .collect()
                    } else {
                        self.state
                            .broadcast_state
                            .target_session_ids
                            .iter()
                            .copied()
                            .filter(|id| *id != mid)
                            .collect()
                    };
                match bcast.start(mid, targets) {
                    Ok(()) => {
                        self.state.broadcast_state = bcast.state();
                        self.state.push_toast(
                            SemanticTone::Amber,
                            "原生窗口层群控广播已启动",
                            Some("随时按 Ctrl+Alt+Pause 触发紧急熔断".into()),
                        );
                    }
                    Err(err) => {
                        self.state.push_toast(
                            SemanticTone::Rose,
                            "启动群控失败",
                            Some(err.to_string()),
                        );
                    }
                }
            }
        } else {
            bcast.stop();
            self.state.broadcast_state = bcast.state();
        }
        cx.notify();
    }

    pub(crate) fn toggle_broadcast_from_dock(&mut self, cx: &mut Context<Self>) {
        let next = !self.state.broadcast_state.active;
        self.set_broadcast_active(next, cx);
    }

    fn send_broadcast_unicode_text(&mut self, cx: &mut Context<Self>) {
        let text = self.broadcast_text_input.read(cx).value().to_string();
        if text.is_empty() {
            return;
        }
        if self.state.sessions.is_empty() {
            self.state
                .push_toast(SemanticTone::Amber, "暂无活跃原生 RDP 会话", None);
            cx.notify();
            return;
        }
        let mgr = Arc::clone(&self.state.session_manager);
        let fallback_sid = self
            .state
            .broadcast_state
            .master_session_id
            .or(self.state.active_session_id)
            .or_else(|| self.state.sessions.first().map(|s| s.session_id));
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let bcast = mgr.broadcast();
            if bcast.state().active {
                let report = bcast.broadcast_unicode_text(text, true).await;
                let detail = if report.failed.is_empty() {
                    None
                } else {
                    Some(format!("{} 台会话投递失败", report.failed.len()))
                };
                let _ = tx.send(AppAsyncEvent::Toast {
                    tone: if report.delivered_count > 0 {
                        SemanticTone::Emerald
                    } else {
                        SemanticTone::Amber
                    },
                    title: format!("Unicode 文本已群发至 {} 台会话", report.delivered_count),
                    detail,
                });
            } else if let Some(sid) = fallback_sid
                && let Some(be) = mgr.get_session(sid)
            {
                match be.send_input(RdpInputEvent::UnicodeText { text }).await {
                    Ok(()) => {
                        let _ = tx.send(AppAsyncEvent::Toast {
                            tone: SemanticTone::Emerald,
                            title: "Unicode 文本已发送至当前会话".to_string(),
                            detail: Some("启动群控后可同时广播至多台受控窗口".to_string()),
                        });
                    }
                    Err(err) => {
                        let _ = tx.send(AppAsyncEvent::Toast {
                            tone: SemanticTone::Rose,
                            title: "发送 Unicode 文本失败".to_string(),
                            detail: Some(err.to_string()),
                        });
                    }
                }
            }
        });
        self.broadcast_text_input.update(cx, |i, cx| i.clear(cx));
        cx.notify();
    }

    pub(crate) fn trigger_emergency_stop_broadcast(&mut self) {
        let bcast = self.state.session_manager.broadcast();
        self.state.tokio_rt.spawn(async move {
            let _ = bcast
                .emergency_stop("用户触发 Ctrl+Alt+Pause 紧急熔断")
                .await;
        });
    }

    // ------------------------------------------------------------------------
    // 全表单统一提交助手（回车快捷键与点击提交按钮共用同一实现，零分叉）
    // ------------------------------------------------------------------------

    fn submit_server_and_proxy(&mut self, cx: &mut Context<Self>) {
        let url = self.sec_server_url.read(cx).value().trim().to_string();
        if !url.starts_with("https://") && !url.starts_with("http://") {
            self.state.push_toast(
                SemanticTone::Rose,
                "服务端地址须以 https:// 或 http:// 开头",
                None,
            );
            cx.notify();
            return;
        }
        self.state.control_plane_url = url;
        self.state.save_desktop_prefs();
        self.state.active_modal = None;
        self.start_qr_pairing(cx);
    }

    fn submit_pairing_server_url(&mut self, cx: &mut Context<Self>) {
        let url = self.sec_server_url.read(cx).value().trim().to_string();
        if !url.starts_with("https://") && !url.starts_with("http://") {
            self.state.push_toast(
                SemanticTone::Rose,
                "服务端地址须以 https:// 或 http:// 开头",
                None,
            );
            cx.notify();
            return;
        }
        self.state.control_plane_url = url;
        self.state.save_desktop_prefs();
        self.start_qr_pairing(cx);
    }

    fn submit_local_vault_unlock(&mut self, cx: &mut Context<Self>) {
        let pw = self.sec_local_pass.update(cx, |i, cx| i.take_secret(cx));
        match self.state.unlock_or_init_local_vault(pw.expose_secret()) {
            Ok(existed) => {
                self.state.active_modal = None;
                self.state.open_menu = ToolbarMenu::None;
                self.state.in_session_workspace = false;
                self.state.push_toast(
                    SemanticTone::Emerald,
                    if existed {
                        "本地离线加密库已解锁"
                    } else {
                        "已创建并解锁全新本地离线 .ocdb"
                    },
                    None,
                );
                self.maybe_auto_probe_visible_hosts_on_unlock();
            }
            Err(err) => {
                self.state
                    .push_toast(SemanticTone::Rose, "本地加密库解锁失败", Some(err));
            }
        }
        cx.notify();
    }

    fn submit_password_prompt(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(prompt) = self.state.password_prompt.take() else {
            return;
        };
        let pw = self
            .ask_password_input
            .update(cx, |i, cx| i.take_secret(cx));
        self.initiate_host_connection(prompt.host_id, Some(pw), window, cx);
    }

    fn open_group_modal(
        &mut self,
        gid_opt: Option<Uuid>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(gid) = gid_opt
            && let Ok(Some(g)) = self.state.vault.get_group(gid).map(|o| o.cloned())
        {
            self.grp_name_input
                .update(cx, |i, cx| i.set_value(g.name, cx));
            self.state.group_modal = Some(GroupEditorState {
                editing_id: Some(gid),
                default_security_tier: g.default_security_tier,
                proxy_override: g.proxy_override,
            });
        } else {
            self.grp_name_input.update(cx, |i, cx| i.set_value("", cx));
            self.state.group_modal = Some(GroupEditorState {
                editing_id: None,
                default_security_tier: None,
                proxy_override: ProxyBinding::Inherit,
            });
        }
        focus_input(&self.grp_name_input, window, cx);
        cx.notify();
    }

    fn save_group_modal(&mut self, cx: &mut Context<Self>) {
        let name = self.grp_name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.state
                .push_toast(SemanticTone::Rose, "分组名称不能为空", None);
            cx.notify();
            return;
        }
        if let Some(m) = self.state.group_modal.take() {
            let now = current_unix_secs();
            let entry = GroupEntry {
                id: m.editing_id.unwrap_or_else(Uuid::new_v4),
                name,
                parent_id: None,
                is_expanded: true,
                proxy_override: m.proxy_override,
                default_security_tier: m.default_security_tier,
                sort_order: self
                    .state
                    .vault
                    .groups()
                    .map(|g| g.len() as i64)
                    .unwrap_or(0),
                updated_at: now,
            };
            let _ = self.state.vault.upsert_group(entry);
            self.state.persist_vault_if_local();
            self.state
                .push_toast(SemanticTone::Emerald, "分组已保存", None);
        }
        cx.notify();
    }

    fn open_import_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.state.open_menu = ToolbarMenu::None;
        self.state.import_modal = Some(ImportModalState::default());
        focus_input(&self.imp_raw_text, window, cx);
        cx.notify();
    }

    fn run_import_find_replace(&mut self, cx: &mut Context<Self>) {
        let raw = self.imp_raw_text.read(cx).value().to_string();
        let find = self.imp_find.read(cx).value().to_string();
        let replace = self.imp_replace.read(cx).value().to_string();
        if let Some(m) = &mut self.state.import_modal {
            m.find_replace.find = find;
            m.find_replace.replace = replace;
            match apply_find_replace(&raw, &m.find_replace) {
                Ok((next, count)) => {
                    self.imp_raw_text.update(cx, |i, cx| i.set_value(next, cx));
                    m.last_status = Some(format!("已执行查找替换 {count} 处"));
                }
                Err(err) => {
                    m.last_status = Some(format!("替换正则错误: {err}"));
                }
            }
        }
        cx.notify();
    }

    fn run_import_paste_and_preview(&mut self, cx: &mut Context<Self>) {
        let clip_text = cx.read_from_clipboard().and_then(|c| c.text());
        let current_text = self.imp_raw_text.read(cx).value().to_string();
        let source = if current_text.trim().is_empty() {
            if let Some(ct) = clip_text {
                self.imp_raw_text
                    .update(cx, |i, cx| i.set_value(ct.clone(), cx));
                ct
            } else {
                current_text
            }
        } else {
            current_text
        };
        let row_sep = self.imp_row_sep.read(cx).value().to_string();
        let col_sep = self.imp_col_sep.read(cx).value().to_string();
        if let Some(m) = &mut self.state.import_modal {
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
    }

    fn add_custom_column(&mut self, cx: &mut Context<Self>) {
        let name = self.set_new_col_name.read(cx).value().trim().to_string();
        if name.is_empty() {
            return;
        }
        let next_order = self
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
        let _ = self.state.vault.upsert_column(col);
        self.state.persist_vault_if_local();
        self.set_new_col_name.update(cx, |i, cx| i.clear(cx));
        self.state
            .push_toast(SemanticTone::Emerald, "已添加自定义列", None);
        cx.notify();
    }

    fn probe_target_rdp(&mut self, pid_opt: Option<Uuid>, cx: &mut Context<Self>) {
        let raw = self.probe_target_input.read(cx).value().trim().to_string();
        let parsed = match parse_host_port(&raw, DEFAULT_RDP_PORT) {
            Ok(p) => p,
            Err(err) => {
                self.state.push_toast(
                    SemanticTone::Rose,
                    "目标 RDP 地址格式无效",
                    Some(err.to_string()),
                );
                cx.notify();
                return;
            }
        };
        let profile =
            pid_opt.and_then(|pid| self.state.vault.get_proxy(pid).ok().flatten().cloned());
        let dialer = self.state.proxy_dialer.clone();
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let result =
                probe_target_via_proxy(&dialer, profile.as_ref(), &parsed.host, parsed.port).await;
            let _ = tx.send(AppAsyncEvent::TargetProbeFinished {
                host_id: Uuid::nil(),
                result,
                silent: false,
            });
        });
        cx.notify();
    }

    fn trigger_export_ocbackup_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Err(msg) = self.state.ensure_disk_write_allowed("导出加密备份包") {
            self.set_backup_pass.update(cx, |i, cx| i.clear(cx));
            self.state.push_toast(SemanticTone::Amber, msg, None);
            cx.notify();
            return;
        }
        if self.set_backup_pass.read(cx).value().len() < 6 {
            self.state
                .push_toast(SemanticTone::Amber, "请先输入至少 6 位备份口令", None);
            focus_input(&self.set_backup_pass, window, cx);
            cx.notify();
            return;
        }
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let rx = cx.prompt_for_new_path(&dir, Some("owncore-vault.ocbackup"));
        let ent = cx.entity().clone();
        window
            .spawn(cx, async move |cx| {
                if let Ok(Ok(Some(dest))) = rx.await {
                    let _ = cx.update(|_w, cx| {
                        ent.update(cx, |this, cx| {
                            // 异步文件对话框返回后二次校验 GuestZeroDisk 防 TOCTOU 写盘
                            if let Err(msg) = this.state.ensure_disk_write_allowed("导出加密备份包")
                            {
                                this.set_backup_pass.update(cx, |i, cx| i.clear(cx));
                                this.state.push_toast(SemanticTone::Amber, msg, None);
                                cx.notify();
                                return;
                            }
                            let secret = this.set_backup_pass.update(cx, |i, cx| i.take_secret(cx));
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
                                    note: Some("OwnCore.RDP 加密备份包".to_string()),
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
    }

    // ------------------------------------------------------------------------
    // 安全配对、心跳、TOTP 解锁与云端零知识同步
    // ------------------------------------------------------------------------

    fn start_qr_pairing(&mut self, cx: &mut Context<Self>) {
        self.state.control_plane_url = self.sec_server_url.read(cx).value().trim().to_string();
        self.state.save_desktop_prefs();
        let client = match self.state.build_control_plane_client() {
            Ok(c) => c,
            Err(err) => {
                self.state.pairing_connecting = false;
                self.state.pairing_last_error = Some(err.clone());
                self.state
                    .push_toast(SemanticTone::Rose, "控制面客户端构造失败", Some(err));
                cx.notify();
                return;
            }
        };
        self.state.pairing_connecting = true;
        self.state.pairing_last_error = None;
        let req_mode = self.state.pairing_mode_request;
        let tx = self.state.async_tx.clone();
        self.state.tokio_rt.spawn(async move {
            let res = client
                .create_pairing(Some("OwnCore.RDP Windows".to_string()), req_mode)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(AppAsyncEvent::PairingCreated(res));
        });
        cx.notify();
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
                    entity_save.update(cx, |this, cx| this.save_group_modal(cx));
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

#[path = "app_ui.rs"]
mod ui_render;

/// 将请求材质与暗黑状态同步到 GPUI `WindowBackgroundAppearance` 和 Win32 `DwmSetWindowAttribute`。
///
/// 关键防发灰与防冲突策略：
/// - GPUI 0.2.2 的 `WindowBackgroundAppearance::Transparent` 会调用无模糊 `ACCENT_ENABLE_TRANSPARENTGRADIENT` 与 DWM 冲突，
///   故先统一置 `Opaque`（`ACCENT_DISABLED`）；
/// - 存在壁纸或内置光学渐变网格（`has_backdrop == true`）时保持 `Opaque` + `DWMSBT_NONE`，完全规避 Win32 预乘发灰；
/// - 仅在无壁纸透出模式（`default` 皮肤）且 Win11 22H2+ 下叠加 `DwmExtendFrameIntoClientArea(-1)` + `DWMSBT_*`。
pub fn apply_window_material_to_gpui(
    window: &Window,
    requested: WindowMaterial,
    is_dark: bool,
    reduced_transparency: bool,
    has_backdrop: bool,
) {
    window.set_background_appearance(WindowBackgroundAppearance::Opaque);
    let target = if reduced_transparency || has_backdrop {
        WindowMaterial::Solid
    } else {
        requested
    };
    let _effective = apply_main_window_material(target, is_dark);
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
    use crate::state::{
        PersistedDesktopPrefs, SecondaryModal, SortDirection, apply_host_rdp_override_fields,
        is_server_url_configured, load_host_rdp_override_fields,
    };
    use crate::ui::icons::contains_emoji;
    use crate::views::hosts::format_latency_cell;
    use crate::views::modals::{
        DEFAULT_RDP_DPI_PRESETS, DEFAULT_RDP_RESOLUTION_PRESETS, apply_default_rdp_resolution,
        proxy_kind_label, rdp_display_mode_description, rdp_resolution_lock_description,
        rdp_scale_mode_description,
    };
    use crate::views::pairing_home::format_pairing_code_grouped;
    use crate::views::sessions::{
        BATCH_RESOLUTION_PRESETS, ROW_RESOLUTION_PRESETS, format_resolution_lock_badge,
        format_scale_mode_badge,
    };

    #[test]
    fn desktop_labels_and_commands_contain_zero_emoji() {
        for &modal in SecondaryModal::ALL {
            assert!(!contains_emoji(modal.title_zh()));
        }
        for beh in [
            CloseBehavior::Ask,
            CloseBehavior::MinimizeToTray,
            CloseBehavior::ExitApp,
        ] {
            assert!(!contains_emoji(beh.label_zh()));
        }
        for &pct in crate::views::sessions::ZOOM_PRESETS {
            let (lbl, _) = crate::views::sessions::format_display_mode_badge(
                RdpDisplayMode::FixedZoom,
                pct,
                true,
            );
            assert!(!contains_emoji(&lbl));
        }
        for mode in [
            RdpDisplayMode::DynamicResolution,
            RdpDisplayMode::FitAspect,
            RdpDisplayMode::FixedZoom,
        ] {
            assert!(!contains_emoji(mode.label()));
            assert!(!contains_emoji(rdp_display_mode_description(mode)));
            for supported in [true, false] {
                let (lbl, _) =
                    crate::views::sessions::format_display_mode_badge(mode, 100, supported);
                assert!(!contains_emoji(&lbl));
            }
        }
        for &scale in crate::views::sessions::DPI_PRESETS {
            assert!(!contains_emoji(
                &crate::views::sessions::format_dpi_preset_label(scale)
            ));
            assert!(!contains_emoji(&crate::views::sessions::format_dpi_badge(
                scale, 150
            )));
        }
        for &(_, _, lbl) in DEFAULT_RDP_RESOLUTION_PRESETS {
            assert!(!contains_emoji(lbl));
        }
        for &(_, lbl) in DEFAULT_RDP_DPI_PRESETS {
            assert!(!contains_emoji(lbl));
        }
        for st in [
            RdpSessionState::Connecting,
            RdpSessionState::Connected {
                width: 1920,
                height: 1080,
            },
            RdpSessionState::Reconnecting {
                attempt: 1,
                max_attempts: 3,
            },
            RdpSessionState::Disconnected,
            RdpSessionState::Failed {
                code: ErrorCode::RdpConnectFailed,
                message: "timeout".to_string(),
            },
        ] {
            let (label, _) = crate::views::sessions::session_state_badge(&st);
            assert!(!contains_emoji(&label));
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
        assert!(!contains_emoji(MINI_DOCK_WINDOW_TITLE));
        for locked in [true, false] {
            assert!(!contains_emoji(rdp_resolution_lock_description(locked)));
            for supported in [true, false] {
                let (lbl, _) = format_resolution_lock_badge((1920, 1080), locked, supported);
                assert!(!contains_emoji(&lbl));
            }
        }
        for scale in [
            RdpScaleMode::FitAspect,
            RdpScaleMode::StretchFill,
            RdpScaleMode::FixedZoom,
        ] {
            assert!(!contains_emoji(scale.label()));
            assert!(!contains_emoji(rdp_scale_mode_description(scale)));
            let (lbl, _) = format_scale_mode_badge(scale, 125);
            assert!(!contains_emoji(&lbl));
        }
        for &(_, _, lbl) in BATCH_RESOLUTION_PRESETS {
            assert!(!contains_emoji(lbl));
        }
        for &(_, _, lbl) in ROW_RESOLUTION_PRESETS {
            assert!(!contains_emoji(lbl));
        }
        let sample_probes = [
            None,
            Some(owncore_protocol::ProxyProbeResult {
                proxy_id: None,
                proxy_kind: ProxyKind::Direct,
                reachable: true,
                latency_ms: Some(24),
                target_host: Some("10.0.0.1".to_string()),
                target_port: Some(3389),
                error: None,
                checked_at: 1,
            }),
            Some(owncore_protocol::ProxyProbeResult {
                proxy_id: None,
                proxy_kind: ProxyKind::Direct,
                reachable: true,
                latency_ms: Some(140),
                target_host: Some("10.0.0.1".to_string()),
                target_port: Some(3389),
                error: None,
                checked_at: 1,
            }),
            Some(owncore_protocol::ProxyProbeResult {
                proxy_id: None,
                proxy_kind: ProxyKind::Direct,
                reachable: false,
                latency_ms: None,
                target_host: Some("10.0.0.1".to_string()),
                target_port: Some(3389),
                error: Some("连接探测超时 (3500ms)".to_string()),
                checked_at: 1,
            }),
        ];
        for probing in [true, false] {
            for p in &sample_probes {
                let (lbl, _, _) = format_latency_cell(probing, p.as_ref());
                assert!(!contains_emoji(&lbl));
            }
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

    #[test]
    fn dual_state_home_pairing_code_and_liquid_glass_defaults_work() {
        assert_eq!(format_pairing_code_grouped("482916"), "482 916");
        assert_eq!(format_pairing_code_grouped(" 123456 "), "123 456");
        assert!(!is_server_url_configured(""));
        assert!(!is_server_url_configured("https://owncore.example.com"));
        assert!(!is_server_url_configured("ftp://invalid.example"));
        assert!(is_server_url_configured("https://rdp.mycorp.dev"));
        assert!(is_server_url_configured("http://127.0.0.1:8080"));

        let log_store = StructuredLogStore::new(32);
        let dyn_svgs = DynamicSvgRegistry::new();
        let mut state = DesktopState::initialize(log_store, dyn_svgs, false);

        // 首帧默认进入极光琉璃液态玻璃皮肤（绝非空白平板），浮层不透明度强制 >= 0.95 防透字
        let theme = state.resolve_theme();
        assert!(theme.modal_surface.a >= 0.95);
        assert_eq!(theme.titlebar_height_px, 40.0);

        // 模拟进入已解锁 + 远程工作台 + 二级弹窗 + 下拉菜单后，一键锁定应彻底清零并退回状态 A 二维码主页
        state.switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);
        state.in_session_workspace = true;
        state.active_modal = Some(SecondaryModal::Appearance);
        state.open_menu = ToolbarMenu::MoreMenu;
        state.lock_vault_and_clear_secrets("测试退回状态 A");
        assert!(!state.vault.is_unlocked());
        assert!(!state.in_session_workspace);
        assert_eq!(state.active_modal, None);
        assert_eq!(state.open_menu, ToolbarMenu::None);
    }

    #[test]
    fn win10_keeps_liquid_glass_for_backdrop_skins_and_degrades_default_to_solid() {
        let log_store = StructuredLogStore::new(32);
        let dyn_svgs = DynamicSvgRegistry::new();
        let mut state = DesktopState::initialize(log_store, dyn_svgs, false);

        // 模拟 Windows 10（Build 19045，不支持 Win11 DWM SystemBackdrop）
        state.dwm_support = crate::platform::DwmSupportInfo {
            os_build: 19045,
            supports_backdrop_material: false,
            supports_dark_border: true,
        };
        state.appearance.window_material = WindowMaterial::Glass;

        // 1. 内置光学液态玻璃皮肤（aurora-glass，has_backdrop == true）在 Win10 下保持真液态玻璃
        state.appearance.active_skin_id = "aurora-glass".to_string();
        state.appearance.theme_mode = ThemeMode::Light;
        state.appearance.glass.glass_transparency = 20;
        let light_dense = state.resolve_theme();
        assert!(light_dense.has_backdrop);
        assert_eq!(light_dense.effective_material, WindowMaterial::Glass);
        assert!(light_dense.card_bg.a < 0.95);
        assert!(light_dense.titlebar_bg.a < 0.90);
        assert!(light_dense.specular_top.a > 0.70);
        assert!(light_dense.modal_surface.a >= 0.95);

        // 通透度滑块在 Win10 下仍应生效
        state.appearance.glass.glass_transparency = 90;
        let light_clear = state.resolve_theme();
        assert!(light_clear.card_bg.a < light_dense.card_bg.a);

        // 深色极光皮肤在 Win10 下同样保持通透暗琉璃
        state.appearance.theme_mode = ThemeMode::Dark;
        let dark_glass = state.resolve_theme();
        assert!(dark_glass.has_backdrop);
        assert_eq!(dark_glass.effective_material, WindowMaterial::Glass);
        assert!(dark_glass.card_bg.a < 0.90);
        assert!(dark_glass.modal_surface.a >= 0.95);

        // 2. 无底图的 default 皮肤（has_backdrop == false）在 Win10 下优雅降级为 Solid
        state.appearance.active_skin_id = "default".to_string();
        let win10_default = state.resolve_theme();
        assert!(!win10_default.has_backdrop);
        assert_eq!(win10_default.effective_material, WindowMaterial::Solid);
    }

    #[test]
    fn totp_form_tab_cycle_and_enter_progression() {
        assert_eq!(
            TotpFormField::ServerUrl.step(false),
            TotpFormField::Username
        );
        assert_eq!(TotpFormField::Username.step(false), TotpFormField::Code);
        assert_eq!(TotpFormField::Code.step(false), TotpFormField::ServerUrl);

        assert_eq!(TotpFormField::ServerUrl.step(true), TotpFormField::Code);
        assert_eq!(TotpFormField::Code.step(true), TotpFormField::Username);
        assert_eq!(TotpFormField::Username.step(true), TotpFormField::ServerUrl);

        assert_eq!(
            TotpFormField::ServerUrl.enter_decision(),
            FormEnterDecision::Focus(TotpFormField::Username)
        );
        assert_eq!(
            TotpFormField::Username.enter_decision(),
            FormEnterDecision::Focus(TotpFormField::Code)
        );
        assert_eq!(
            TotpFormField::Code.enter_decision(),
            FormEnterDecision::Submit
        );
    }

    #[test]
    fn server_url_enter_routing_respects_active_modal_isolation() {
        assert_eq!(
            resolve_server_url_enter(Some(SecondaryModal::ServerAndProxy)),
            ServerUrlEnterTarget::SaveAndRefreshQr
        );
        assert_eq!(
            resolve_server_url_enter(Some(SecondaryModal::TotpUnlock)),
            ServerUrlEnterTarget::FocusTotpUsername
        );
        assert_eq!(
            resolve_server_url_enter(Some(SecondaryModal::PairingAndMode)),
            ServerUrlEnterTarget::RefreshPairingQr
        );
        assert_eq!(resolve_server_url_enter(None), ServerUrlEnterTarget::Ignore);
        assert_eq!(
            resolve_server_url_enter(Some(SecondaryModal::Appearance)),
            ServerUrlEnterTarget::Ignore
        );
        assert_eq!(
            resolve_server_url_enter(Some(SecondaryModal::Backups)),
            ServerUrlEnterTarget::Ignore
        );
    }

    #[test]
    fn host_modal_tab_cycle_and_enter_missing_required_jump() {
        // 普通新建/编辑模式遍历全部 7 个字段
        assert_eq!(HostFormField::Name.step(false, false), HostFormField::Host);
        assert_eq!(HostFormField::Host.step(false, false), HostFormField::Port);
        assert_eq!(HostFormField::Notes.step(false, false), HostFormField::Name);
        assert_eq!(HostFormField::Name.step(false, true), HostFormField::Notes);

        // 批量编辑模式跳过只读 Host 字段
        assert_eq!(HostFormField::Name.step(true, false), HostFormField::Port);
        assert_eq!(HostFormField::Port.step(true, true), HostFormField::Name);

        // 缺失必填主机地址时，按回车跳焦到 Host
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Name, false, true, "", "3389"),
            FormEnterDecision::Focus(HostFormField::Host)
        );
        // 若当前已在 Host 且仍为空，提交以触发校验提示
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Host, false, true, "  ", "3389"),
            FormEnterDecision::Submit
        );
        // 端口非法时跳焦到 Port
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Notes, false, true, "10.0.0.8", "abc"),
            FormEnterDecision::Focus(HostFormField::Port)
        );
        // 编辑模式下清空端口同样跳焦到 Port
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Username, false, false, "10.0.0.8", ""),
            FormEnterDecision::Focus(HostFormField::Port)
        );
        // 必填项齐全直接保存
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Name, false, true, "10.0.0.8", "3389"),
            FormEnterDecision::Submit
        );
        // 批量编辑模式在任意字段按回车直接提交
        assert_eq!(
            resolve_host_modal_enter(HostFormField::Username, true, false, "", ""),
            FormEnterDecision::Submit
        );
    }

    #[test]
    fn proxy_modal_dynamic_tab_order_and_enter_validation() {
        // Direct / System 仅包含 Name <-> Timeout
        assert_eq!(
            ProxyFormField::Name.step(ProxyKind::Direct, false),
            ProxyFormField::Timeout
        );
        assert_eq!(
            ProxyFormField::Timeout.step(ProxyKind::System, false),
            ProxyFormField::Name
        );
        // Socks5 / HttpConnect 跳过 SshFingerprint
        assert_eq!(
            ProxyFormField::Secret.step(ProxyKind::Socks5, false),
            ProxyFormField::Timeout
        );
        // SshJump 包含 SshFingerprint
        assert_eq!(
            ProxyFormField::Secret.step(ProxyKind::SshJump, false),
            ProxyFormField::SshFingerprint
        );
        assert_eq!(
            ProxyFormField::SshFingerprint.step(ProxyKind::SshJump, false),
            ProxyFormField::Timeout
        );

        // 回车路由校验：缺名称跳名称，缺主机跳主机，端口非法跳端口，齐全直接保存
        assert_eq!(
            resolve_proxy_modal_enter(
                ProxyFormField::Host,
                ProxyKind::Socks5,
                "",
                "1.2.3.4",
                "1080"
            ),
            FormEnterDecision::Focus(ProxyFormField::Name)
        );
        assert_eq!(
            resolve_proxy_modal_enter(
                ProxyFormField::Name,
                ProxyKind::Socks5,
                "香港节点",
                "",
                "1080"
            ),
            FormEnterDecision::Focus(ProxyFormField::Host)
        );
        assert_eq!(
            resolve_proxy_modal_enter(
                ProxyFormField::Name,
                ProxyKind::Socks5,
                "香港节点",
                "1.2.3.4",
                "0"
            ),
            FormEnterDecision::Focus(ProxyFormField::Port)
        );
        assert_eq!(
            resolve_proxy_modal_enter(
                ProxyFormField::Timeout,
                ProxyKind::Socks5,
                "香港节点",
                "1.2.3.4",
                "1080"
            ),
            FormEnterDecision::Submit
        );
        // Direct 无需主机端口即可保存
        assert_eq!(
            resolve_proxy_modal_enter(ProxyFormField::Name, ProxyKind::Direct, "直连出口", "", ""),
            FormEnterDecision::Submit
        );
    }

    #[test]
    fn import_form_tab_cycle_wraps_cleanly() {
        assert_eq!(ImportFormField::Find.step(false), ImportFormField::Replace);
        assert_eq!(ImportFormField::RawText.step(false), ImportFormField::Find);
        assert_eq!(ImportFormField::Find.step(true), ImportFormField::RawText);
    }

    #[test]
    fn native_session_item_sync_tracks_hwnd_display_mode_dpi_and_user_close() {
        let sid = Uuid::new_v4();
        let initial_snap = owncore_rdp::NativeSessionSnapshot {
            session_id: sid,
            host_id: None,
            display_name: "核心堡垒机".to_string(),
            host: "10.0.1.20".to_string(),
            port: 3389,
            state: RdpSessionState::Connecting,
            hwnd: None,
            fullscreen: false,
            display_mode: RdpDisplayMode::FitAspect,
            resolution_locked: true,
            scale_mode: RdpScaleMode::FitAspect,
            smart_sizing: true,
            zoom_percent: 0,
            requested_dpi_scale: AUTO_DPI_SCALE_FACTOR,
            effective_dpi_scale: 125,
            dynamic_supported: true,
            topmost: false,
            compact_chrome: false,
            focus_zoomed: false,
            tile_index: None,
            desktop_dimensions: (1920, 1080),
        };
        let mut item = NativeSessionItem::from_snapshot(&initial_snap);
        assert!(!item.had_native_hwnd);
        assert_eq!(item.display_mode, RdpDisplayMode::FitAspect);
        assert!(item.resolution_locked);
        assert_eq!(item.scale_mode, RdpScaleMode::FitAspect);
        assert!(!item.compact_chrome);
        assert!(!item.focus_zoomed);
        assert_eq!(item.tile_index, None);
        assert_eq!(item.requested_dpi_scale, AUTO_DPI_SCALE_FACTOR);
        assert_eq!(item.effective_dpi_scale, 125);
        assert!(item.dynamic_supported);
        assert!(!item.sync_from_snapshot(&initial_snap));

        // 绑定原生窗口句柄并切换 FixedZoom 125% + 紧凑微窗 + 焦点放大 + 序号
        let connected_snap = owncore_rdp::NativeSessionSnapshot {
            state: RdpSessionState::Connected {
                width: 2560,
                height: 1440,
            },
            hwnd: Some(0x0012_3456),
            fullscreen: true,
            display_mode: RdpDisplayMode::FixedZoom,
            resolution_locked: true,
            scale_mode: RdpScaleMode::FixedZoom,
            smart_sizing: false,
            zoom_percent: 125,
            requested_dpi_scale: 150,
            effective_dpi_scale: 150,
            dynamic_supported: true,
            topmost: true,
            compact_chrome: true,
            focus_zoomed: true,
            tile_index: Some(3),
            desktop_dimensions: (2560, 1440),
            ..initial_snap.clone()
        };
        assert!(item.sync_from_snapshot(&connected_snap));
        assert!(item.had_native_hwnd);
        assert_eq!(item.hwnd, Some(0x0012_3456));
        assert!(item.fullscreen);
        assert_eq!(item.display_mode, RdpDisplayMode::FixedZoom);
        assert!(item.resolution_locked);
        assert_eq!(item.scale_mode, RdpScaleMode::FixedZoom);
        assert!(item.compact_chrome);
        assert!(item.focus_zoomed);
        assert_eq!(item.tile_index, Some(3));
        assert!(!item.smart_sizing);
        assert_eq!(item.zoom_percent, 125);
        assert_eq!(item.requested_dpi_scale, 150);
        assert_eq!(item.effective_dpi_scale, 150);
        assert!(item.dynamic_supported);
        assert!(item.topmost);
        assert_eq!(item.desktop_dimensions, (2560, 1440));

        // 动态分辨率首次遭遇远端不支持回退时触发一次 Toast，后续重复事件不重复提示
        assert!(!item.apply_display_settings_change(
            RdpDisplayMode::DynamicResolution,
            false,
            RdpScaleMode::FitAspect,
            false,
            100,
            0,
            125,
            true,
            false,
            false,
        ));
        assert!(item.apply_display_settings_change(
            RdpDisplayMode::DynamicResolution,
            false,
            RdpScaleMode::FitAspect,
            true,
            0,
            0,
            125,
            false,
            false,
            false,
        ));
        assert!(!item.dynamic_supported);
        assert!(!item.apply_display_settings_change(
            RdpDisplayMode::DynamicResolution,
            false,
            RdpScaleMode::FitAspect,
            true,
            0,
            0,
            125,
            false,
            false,
            false,
        ));

        // 远端断线但原生窗口仍在显示重连卡片：hwnd 保持 Some
        let remote_disc_snap = owncore_rdp::NativeSessionSnapshot {
            state: RdpSessionState::Disconnected,
            ..connected_snap.clone()
        };
        assert!(item.sync_from_snapshot(&remote_disc_snap));
        assert!(item.hwnd.is_some());

        // 用户关闭原生窗口：hwnd 归 None 且 state 为 Disconnected，触发闭环清理判定
        let closed_snap = owncore_rdp::NativeSessionSnapshot {
            state: RdpSessionState::Disconnected,
            hwnd: None,
            ..remote_disc_snap
        };
        assert!(item.sync_from_snapshot(&closed_snap));
        assert!(item.had_native_hwnd);
        assert!(item.hwnd.is_none());
        assert!(matches!(item.state, RdpSessionState::Disconnected));
    }

    #[test]
    fn host_rdp_override_roundtrip_preserves_unrelated_fields_and_decouples_scale() {
        let mut ov = RdpOptionsOverride {
            width: Some(1920),
            height: Some(1080),
            fullscreen: Some(true),
            color_depth: Some(owncore_protocol::ColorDepth::Bpp24),
            enable_nla: Some(false),
            window_topmost: Some(true),
            desktop_scale_factor: Some(150),
            resolution_locked: Some(true),
            scale_mode: Some(RdpScaleMode::StretchFill),
            ..Default::default()
        };

        // 读取到单主机弹窗状态
        let loaded = load_host_rdp_override_fields(&ov);
        assert_eq!(loaded.resolution, Some((1920, 1080)));
        assert_eq!(loaded.resolution_locked, Some(true));
        assert_eq!(loaded.scale_mode, Some(RdpScaleMode::StretchFill));
        assert_eq!(loaded.dpi, Some(150));
        assert_eq!(loaded.fullscreen, Some(true));

        // 写回修改后应保留 color_depth / enable_nla / window_topmost 等未展示覆盖字段
        apply_host_rdp_override_fields(
            &mut ov,
            Some((1080, 1080)),
            Some(false),
            Some(RdpScaleMode::FitAspect),
            Some(AUTO_DPI_SCALE_FACTOR),
            Some(false),
        );
        assert_eq!(ov.width, Some(1080));
        assert_eq!(ov.height, Some(1080));
        assert_eq!(ov.resolution_locked, Some(false));
        assert_eq!(ov.scale_mode, Some(RdpScaleMode::FitAspect));
        assert_eq!(ov.display_mode, Some(RdpDisplayMode::DynamicResolution));
        assert_eq!(ov.dynamic_resolution, Some(true));
        assert_eq!(ov.smart_sizing, Some(true));
        assert_eq!(ov.desktop_scale_factor, Some(AUTO_DPI_SCALE_FACTOR));
        assert_eq!(ov.fullscreen, Some(false));
        assert_eq!(ov.color_depth, Some(owncore_protocol::ColorDepth::Bpp24));
        assert_eq!(ov.enable_nla, Some(false));
        assert_eq!(ov.window_topmost, Some(true));

        // 仅局部覆盖缩放填充（继承全局分辨率锁）时不应污染 display_mode 导致覆盖全局锁策略
        apply_host_rdp_override_fields(
            &mut ov,
            None,
            None,
            Some(RdpScaleMode::StretchFill),
            None,
            None,
        );
        assert_eq!(ov.resolution_locked, None);
        assert_eq!(ov.scale_mode, Some(RdpScaleMode::StretchFill));
        assert_eq!(ov.display_mode, None);
        let mut base_unlocked = RdpOptions::default();
        base_unlocked.set_resolution_locked(false);
        let merged = base_unlocked.apply_override(&ov);
        assert!(!merged.effective_resolution_locked());
        assert_eq!(merged.effective_scale_mode(), RdpScaleMode::StretchFill);

        // 恢复继承全局时应清除显示覆盖与旧布尔标志，且依然保留未展示字段
        apply_host_rdp_override_fields(&mut ov, None, None, None, None, None);
        assert_eq!(ov.width, None);
        assert_eq!(ov.height, None);
        assert_eq!(ov.resolution_locked, None);
        assert_eq!(ov.scale_mode, None);
        assert_eq!(ov.display_mode, None);
        assert_eq!(ov.dynamic_resolution, None);
        assert_eq!(ov.smart_sizing, None);
        assert_eq!(ov.desktop_scale_factor, None);
        assert_eq!(ov.fullscreen, None);
        assert_eq!(ov.color_depth, Some(owncore_protocol::ColorDepth::Bpp24));
        assert_eq!(ov.enable_nla, Some(false));
        assert_eq!(ov.window_topmost, Some(true));

        // 验证单主机弹窗分辨率设置与解耦逻辑
        let mut state =
            DesktopState::initialize(StructuredLogStore::new(16), DynamicSvgRegistry::new(), true);
        state.host_modal_rdp_resolution_locked = Some(false);
        state.set_host_modal_rdp_resolution(Some((1080, 1080)));
        assert_eq!(state.host_modal_rdp_resolution, Some((1080, 1080)));
        assert_eq!(state.host_modal_rdp_resolution_locked, Some(true));

        state.set_host_modal_rdp_resolution(Some((0, 0)));
        assert_eq!(state.host_modal_rdp_resolution, Some((0, 0)));
        assert_eq!(state.host_modal_rdp_resolution_locked, Some(true));

        // 验证系统设置默认分辨率不破坏缩放模式且固定分辨率保持锁定
        let mut opts = RdpOptions::default();
        opts.set_scale_mode(RdpScaleMode::StretchFill);
        apply_default_rdp_resolution(&mut opts, 1080, 1080);
        assert_eq!((opts.width, opts.height), (1080, 1080));
        assert!(opts.effective_resolution_locked());
        assert_eq!(opts.effective_scale_mode(), RdpScaleMode::StretchFill);

        apply_default_rdp_resolution(&mut opts, 0, 0);
        assert_eq!((opts.width, opts.height), (0, 0));
        assert!(opts.effective_resolution_locked());
        assert_eq!(opts.effective_scale_mode(), RdpScaleMode::StretchFill);
    }

    #[test]
    fn latency_column_three_state_sort_keeps_unreachable_and_untested_ordered() {
        let mut state =
            DesktopState::initialize(StructuredLogStore::new(16), DynamicSvgRegistry::new(), true);
        state.switch_runtime_mode(VaultRuntimeMode::GuestZeroDisk);

        let make_host = |name: &str, sort_order: i64| HostEntry {
            id: Uuid::new_v4(),
            name: name.to_string(),
            host: format!("10.0.0.{sort_order}"),
            port: 3389,
            domain: None,
            username: "Administrator".to_string(),
            credential_source: CredentialSource::AskOnConnect,
            security_tier: SecurityTier::FastSession,
            group_id: None,
            mark: None,
            tags: Vec::new(),
            notes: String::new(),
            custom_fields: std::collections::BTreeMap::new(),
            proxy_override: ProxyBinding::Inherit,
            rdp_override: Default::default(),
            pinned_cert_sha256: None,
            sort_order,
            favorite: false,
            last_connected_at: None,
            created_at: 0,
            updated_at: 0,
        };

        let h_untested = state
            .vault
            .upsert_host(make_host("untested", 1))
            .expect("h1");
        let h_slow = state.vault.upsert_host(make_host("slow", 2)).expect("h2");
        let h_unreach = state
            .vault
            .upsert_host(make_host("unreachable", 3))
            .expect("h3");
        let h_fast = state.vault.upsert_host(make_host("fast", 4)).expect("h4");
        let h_mid = state.vault.upsert_host(make_host("mid", 5)).expect("h5");

        let probe_ok = |ms: u32| owncore_protocol::ProxyProbeResult {
            proxy_id: None,
            proxy_kind: ProxyKind::Direct,
            reachable: true,
            latency_ms: Some(ms),
            target_host: None,
            target_port: Some(3389),
            error: None,
            checked_at: 10,
        };
        let probe_fail = owncore_protocol::ProxyProbeResult {
            proxy_id: None,
            proxy_kind: ProxyKind::Direct,
            reachable: false,
            latency_ms: None,
            target_host: None,
            target_port: Some(3389),
            error: Some("连接探测超时 (3500ms)".to_string()),
            checked_at: 10,
        };

        state.target_probes.insert(h_fast, probe_ok(18));
        state.target_probes.insert(h_mid, probe_ok(120));
        state.target_probes.insert(h_slow, probe_ok(280));
        state.target_probes.insert(h_unreach, probe_fail);
        state.host_probing_ids.insert(h_untested);

        // 升序：快 -> 中 -> 慢 -> 不可达 -> 未测
        state.cycle_host_sort("latency");
        let asc_ids: Vec<Uuid> = state
            .filtered_sorted_hosts()
            .into_iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(asc_ids, vec![h_fast, h_mid, h_slow, h_unreach, h_untested]);

        // 降序：慢 -> 中 -> 快 -> 不可达 -> 未测（未测始终垫底）
        state.cycle_host_sort("latency");
        let desc_ids: Vec<Uuid> = state
            .filtered_sorted_hosts()
            .into_iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(desc_ids, vec![h_slow, h_mid, h_fast, h_unreach, h_untested]);

        // 第三次点击恢复手工排序
        state.cycle_host_sort("latency");
        assert_eq!(state.host_sort, None);
        let manual_ids: Vec<Uuid> = state
            .filtered_sorted_hosts()
            .into_iter()
            .map(|h| h.id)
            .collect();
        assert_eq!(
            manual_ids,
            vec![h_untested, h_slow, h_unreach, h_fast, h_mid]
        );

        // 锁定保险库必须彻底清空延迟缓存与测速中集合
        state.lock_vault_and_clear_secrets("测试清零延迟缓存");
        assert!(state.target_probes.is_empty());
        assert!(state.host_probing_ids.is_empty());
        assert_eq!(state.batch_probe_remaining, 0);
        assert!(state.manual_probe_pending_ids.is_empty());
        assert_eq!(state.manual_probe_total, 0);
        assert_eq!(state.manual_probe_reachable, 0);
    }

    #[test]
    fn mini_dock_physical_reservation_scales_with_dpi_and_clears_on_close_or_lock() {
        assert_eq!(compute_mini_dock_physical_reserve_px(1.0), 52);
        assert_eq!(compute_mini_dock_physical_reserve_px(1.25), 65);
        assert_eq!(compute_mini_dock_physical_reserve_px(1.5), 78);
        assert_eq!(compute_mini_dock_physical_reserve_px(1.75), 91);
        assert_eq!(compute_mini_dock_physical_reserve_px(2.0), 104);
        assert_eq!(compute_mini_dock_physical_reserve_px(0.5), 52);
        assert_eq!(compute_mini_dock_physical_reserve_px(f32::NAN), 52);
        assert_eq!(compute_mini_dock_physical_reserve_px(f32::INFINITY), 52);

        let mut state =
            DesktopState::initialize(StructuredLogStore::new(16), DynamicSvgRegistry::new(), true);
        assert_eq!(state.effective_mini_dock_reservation(), (0, 0));

        // 150% DPI 顶部置顶迷你总控条：预留 78 物理像素
        state.mini_dock_open = true;
        state.mini_dock_top = true;
        state.mini_dock_reserve_physical_px = compute_mini_dock_physical_reserve_px(1.5);
        assert_eq!(state.effective_mini_dock_reservation(), (78, 0));

        // 切至底部停靠：仅底部预留物理像素
        state.mini_dock_top = false;
        assert_eq!(state.effective_mini_dock_reservation(), (0, 78));

        // 锁定保险库必须关闭迷你总控条并清零物理像素预留
        state.lock_vault_and_clear_secrets("测试锁屏归零工作区预留");
        assert!(!state.mini_dock_open);
        assert_eq!(state.mini_dock_reserve_physical_px, 0);
        assert_eq!(state.effective_mini_dock_reservation(), (0, 0));
    }

    #[test]
    fn manual_batch_probe_counter_isolates_overlapping_silent_probes() {
        let mut state =
            DesktopState::initialize(StructuredLogStore::new(16), DynamicSvgRegistry::new(), true);
        let h_a = Uuid::new_v4();
        let h_b = Uuid::new_v4();
        let h_c = Uuid::new_v4();
        let h_d = Uuid::new_v4();

        let mk_res = |reachable: bool, ms: Option<u32>| owncore_protocol::ProxyProbeResult {
            proxy_id: None,
            proxy_kind: ProxyKind::Direct,
            reachable,
            latency_ms: ms,
            target_host: None,
            target_port: Some(3389),
            error: (!reachable).then_some("timeout".to_string()),
            checked_at: 1,
        };

        // 场景 1：静默自动测速在途 [A, B, C] 时，用户手动测速单独 [D]
        let spawn_silent = state.begin_host_probe_batch(&[h_a, h_b, h_c], true);
        assert_eq!(spawn_silent, vec![h_a, h_b, h_c]);
        assert_eq!(state.batch_probe_remaining, 3);
        assert!(state.manual_probe_pending_ids.is_empty());

        let spawn_manual = state.begin_host_probe_batch(&[h_d], false);
        assert_eq!(spawn_manual, vec![h_d]);
        assert_eq!(state.batch_probe_remaining, 4);
        assert_eq!(state.manual_probe_total, 1);

        // 在途静默任务 A/B/C 全部可达返回，绝不应污染手动批次计数或提前触发汇总
        assert_eq!(state.finish_host_probe_result(h_a, mk_res(true, Some(12))), None);
        assert_eq!(state.finish_host_probe_result(h_b, mk_res(true, Some(20))), None);
        assert_eq!(state.finish_host_probe_result(h_c, mk_res(true, Some(30))), None);
        assert_eq!(state.manual_probe_reachable, 0);
        assert_eq!(state.manual_probe_total, 1);

        // 手动目标 D 返回后精准汇报 1/1，且计数器彻底复位
        assert_eq!(
            state.finish_host_probe_result(h_d, mk_res(true, Some(45))),
            Some((1, 1))
        );
        assert_eq!(state.batch_probe_remaining, 0);
        assert_eq!(state.manual_probe_total, 0);
        assert_eq!(state.manual_probe_reachable, 0);
        assert!(state.manual_probe_pending_ids.is_empty());

        // 场景 2：静默自动测速在途 [A, B] 时，用户手动测速覆盖重叠集合 [A, D]
        assert_eq!(state.begin_host_probe_batch(&[h_a, h_b], true), vec![h_a, h_b]);
        // A 已在途不重复派生，仅新派生 D，但手动待汇总集合包含 A 与 D（total = 2）
        assert_eq!(state.begin_host_probe_batch(&[h_a, h_d], false), vec![h_d]);
        assert_eq!(state.batch_probe_remaining, 3);
        assert_eq!(state.manual_probe_total, 2);

        // B 仅属静默批次，完成时不计入手动 reachable
        assert_eq!(state.finish_host_probe_result(h_b, mk_res(true, Some(15))), None);
        assert_eq!(state.manual_probe_reachable, 0);
        // A（可达）+ D（不可达）完成后精准汇报 1/2（始终满足 reachable <= total）
        assert_eq!(state.finish_host_probe_result(h_a, mk_res(true, Some(18))), None);
        assert_eq!(
            state.finish_host_probe_result(h_d, mk_res(false, None)),
            Some((1, 2))
        );
        assert_eq!(state.batch_probe_remaining, 0);
        assert!(state.manual_probe_pending_ids.is_empty());
    }
}
