//! 桌面端全局状态模型、Tokio 异步桥接、凭据解析适配器与非敏感外观偏好持久化。
//!
//! 安全不变量：
//! - 所有密码、VMK、会话令牌均由 `VaultManager` (`Zeroizing`) 托管；
//! - `VaultRuntimeMode::GuestZeroDisk` 下严格禁止写入任何磁盘文件（包括外观设置 JSON、日志与快照）。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use gpui::{RenderImage, SharedString};
use owncore_crypto::{SecretString, VaultMasterKey};
use owncore_protocol::{
    BroadcastState, CredentialSource, HostEntry, HostMark, PairingSessionMode, PairingState,
    ProxyAuth, ProxyBinding, ProxyKind, ProxyProbeResult, ProxyProfile, RdpDisplayMode, RdpOptions,
    RdpOptionsOverride, RdpSessionState, SecurityTier, SensitiveString, SshAuth,
    TotpUnlockResponse, VaultChangesResponse, VaultRuntimeMode,
};
use owncore_proxy::{ProxyDialer, ProxySecretResolver, ResolvedSecret};
use owncore_rdp::{
    DisplayMonitorInfo, NativeHwndBroadcastTarget, NativeSessionManager, NativeSessionSnapshot,
    RdpEvent,
};
use owncore_skin::{
    AppearanceSettings, BackdropCache, EffectiveBackdrop, ResolvedTheme, SkinDirWatcher,
    SkinManager, SkinSummary,
};
use owncore_vault::{
    ActivePairingSession, BackupManager, BackupSnapshotMetadata, BatchHostEditor, ClaimedRdpTicket,
    ClipboardParseOptions, ClipboardPreview, ControlPlaneTransport, DEFAULT_LOCAL_VAULT_REL_PATH,
    DuplicatePolicy, FindReplaceOptions, HttpRequestData, HttpResponseData, ImportFieldTarget,
    LocalVaultStore, SyncConflict, TransportFuture, VaultError, VaultManager, VaultPushOutcome,
};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::logging::{LogLevel, StructuredLogStore};
use crate::platform::{CloseBehavior, DwmSupportInfo, query_dwm_support};
use crate::ui::icons::DynamicSvgRegistry;

/// 非敏感桌面偏好文件相对路径（仅在非访客模式下按需保存外观与服务端地址，严禁包含任何凭据）。
pub const DESKTOP_PREFS_REL_PATH: &str = "./data/desktop-prefs.json";

/// 默认控制面服务端地址占位。
pub const DEFAULT_CONTROL_PLANE_URL: &str = "https://owncore.example.com";

/// 二级菜单收纳的居中功能弹窗枚举（同一时间最多打开一个主二级弹窗，保持界面极简清爽）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecondaryModal {
    TotpUnlock,
    LocalVault,
    ServerAndProxy,
    PairingAndMode,
    Groups,
    CustomColumns,
    Proxies,
    Appearance,
    Backups,
    SystemSettings,
    Logs,
}

#[cfg(test)]
impl SecondaryModal {
    pub const ALL: &'static [Self] = &[
        Self::TotpUnlock,
        Self::LocalVault,
        Self::ServerAndProxy,
        Self::PairingAndMode,
        Self::Groups,
        Self::CustomColumns,
        Self::Proxies,
        Self::Appearance,
        Self::Backups,
        Self::SystemSettings,
        Self::Logs,
    ];

    #[must_use]
    pub const fn title_zh(self) -> &'static str {
        match self {
            Self::TotpUnlock => "TOTP 动态码解锁",
            Self::LocalVault => "本地离线加密库",
            Self::ServerAndProxy => "服务端与控制面代理",
            Self::PairingAndMode => "二维码配对与运行模式",
            Self::Groups => "分组管理",
            Self::CustomColumns => "自定义列管理",
            Self::Proxies => "代理服务器与控制面代理",
            Self::Appearance => "外观与液态玻璃皮肤",
            Self::Backups => "加密备份与快照还原",
            Self::SystemSettings => "系统设置",
            Self::Logs => "运行日志",
        }
    }
}

/// 顶栏与 RDM 工具栏下拉二级菜单状态（互斥展开，点击空白或 Esc 立即关闭）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ToolbarMenu {
    #[default]
    None,
    TopMenu,
    GroupFilter,
    SessionsMenu,
    MonitorSelect,
    MoreMenu,
    BatchMoveGroup,
}

/// 外观弹窗标签页。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AppearanceStudioTab {
    #[default]
    Skins,
    Wallpaper,
}

/// 校验控制面服务端地址是否已被用户有效配置（非空且非示例占位域名）。
#[must_use]
pub fn is_server_url_configured(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(DEFAULT_CONTROL_PLANE_URL) {
        return false;
    }
    trimmed.starts_with("https://") || trimmed.starts_with("http://")
}

/// 资产分组过滤条件。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GroupFilter {
    #[default]
    All,
    Ungrouped,
    Group(Uuid),
}

/// 主机表 3 态列排序方向。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

/// 右下角 Toast 通知条目。
#[derive(Clone, Debug)]
pub struct ToastItem {
    pub id: u64,
    pub tone: owncore_skin::SemanticTone,
    pub title: String,
    pub detail: Option<String>,
    pub created_at: Instant,
}

/// 单个 Windows 原生 `mstscax.dll` RDP 会话在桌面控制台中的实时状态元数据。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeSessionItem {
    pub session_id: Uuid,
    pub host_id: Option<Uuid>,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub state: RdpSessionState,
    pub hwnd: Option<isize>,
    pub fullscreen: bool,
    pub display_mode: RdpDisplayMode,
    pub smart_sizing: bool,
    pub zoom_percent: u16,
    pub requested_dpi_scale: u16,
    pub effective_dpi_scale: u16,
    pub dynamic_supported: bool,
    /// 是否已推送过“远端不支持动态分辨率回退”提示（确保单会话最多提醒一次）。
    pub dynamic_fallback_notified: bool,
    pub topmost: bool,
    pub desktop_dimensions: (u16, u16),
    /// 若此会话由手机端一次性审批信封创建，记录其票据 ID 以便回报连接/失败/结束状态。
    pub approval_ticket_id: Option<String>,
    /// 是否已向控制面回报过 `TicketSessionState::Connected`（避免分辨率变更重复回报）。
    pub ticket_connected_reported: bool,
    /// 是否曾绑定过有效原生 Win32 宿主窗口句柄（用于识别用户直接关闭原生窗口）。
    pub had_native_hwnd: bool,
    /// 是否已将原生 HWND 绑定至 `NativeHwndBroadcastTarget`。
    pub broadcast_hwnd_bound: bool,
}

impl NativeSessionItem {
    /// 从 `NativeSessionManager::session_snapshots()` 导出的快照构造控制台条目。
    #[must_use]
    pub fn from_snapshot(snap: &NativeSessionSnapshot) -> Self {
        Self {
            session_id: snap.session_id,
            host_id: snap.host_id,
            display_name: snap.display_name.clone(),
            host: snap.host.clone(),
            port: snap.port,
            state: snap.state.clone(),
            hwnd: snap.hwnd,
            fullscreen: snap.fullscreen,
            display_mode: snap.display_mode,
            smart_sizing: snap.smart_sizing,
            zoom_percent: snap.zoom_percent,
            requested_dpi_scale: snap.requested_dpi_scale,
            effective_dpi_scale: snap.effective_dpi_scale,
            dynamic_supported: snap.dynamic_supported,
            dynamic_fallback_notified: !snap.dynamic_supported,
            topmost: snap.topmost,
            desktop_dimensions: snap.desktop_dimensions,
            approval_ticket_id: None,
            ticket_connected_reported: false,
            had_native_hwnd: snap.hwnd.is_some(),
            broadcast_hwnd_bound: false,
        }
    }

    /// 合并最新原生会话快照，返回 UI 展示字段是否发生变化。
    pub fn sync_from_snapshot(&mut self, snap: &NativeSessionSnapshot) -> bool {
        let mut changed = false;
        if self.state != snap.state {
            self.state = snap.state.clone();
            changed = true;
        }
        if self.hwnd != snap.hwnd {
            self.hwnd = snap.hwnd;
            if snap.hwnd.is_some() {
                self.had_native_hwnd = true;
            }
            changed = true;
        }
        if self.fullscreen != snap.fullscreen {
            self.fullscreen = snap.fullscreen;
            changed = true;
        }
        if self.display_mode != snap.display_mode {
            self.display_mode = snap.display_mode;
            changed = true;
        }
        if self.smart_sizing != snap.smart_sizing {
            self.smart_sizing = snap.smart_sizing;
            changed = true;
        }
        if self.zoom_percent != snap.zoom_percent {
            self.zoom_percent = snap.zoom_percent;
            changed = true;
        }
        if self.requested_dpi_scale != snap.requested_dpi_scale {
            self.requested_dpi_scale = snap.requested_dpi_scale;
            changed = true;
        }
        if self.effective_dpi_scale != snap.effective_dpi_scale {
            self.effective_dpi_scale = snap.effective_dpi_scale;
            changed = true;
        }
        if self.dynamic_supported != snap.dynamic_supported {
            self.dynamic_supported = snap.dynamic_supported;
            changed = true;
        }
        if self.topmost != snap.topmost {
            self.topmost = snap.topmost;
            changed = true;
        }
        if self.desktop_dimensions != snap.desktop_dimensions {
            self.desktop_dimensions = snap.desktop_dimensions;
            changed = true;
        }
        changed
    }

    /// 应用 `RdpEvent::DisplaySettingsChanged` 更新；当首次因远端不支持动态分辨率回退时返回 `true`。
    pub fn apply_display_settings_change(
        &mut self,
        display_mode: RdpDisplayMode,
        smart_sizing: bool,
        zoom_percent: u16,
        requested_dpi_scale: u16,
        effective_dpi_scale: u16,
        dynamic_supported: bool,
    ) -> bool {
        let prev_mode = self.display_mode;
        let was_supported = self.dynamic_supported;
        self.display_mode = display_mode;
        self.smart_sizing = smart_sizing;
        self.zoom_percent = zoom_percent;
        self.requested_dpi_scale = requested_dpi_scale;
        self.effective_dpi_scale = effective_dpi_scale;
        self.dynamic_supported = dynamic_supported;

        let entered_fallback = was_supported
            && !dynamic_supported
            && !self.dynamic_fallback_notified
            && (display_mode == RdpDisplayMode::DynamicResolution
                || prev_mode == RdpDisplayMode::DynamicResolution);
        if entered_fallback {
            self.dynamic_fallback_notified = true;
        }
        entered_fallback
    }
}

/// 连接时临时询问密码弹窗状态（对应 `CredentialSource::AskOnConnect`）。
#[derive(Clone, Debug)]
pub struct PasswordPromptState {
    pub host_id: Uuid,
    pub display_name: String,
    pub host: String,
    pub port: u16,
    pub username: String,
}

/// 主机新增 / 单机编辑 / 多选局部批量编辑弹窗状态。
#[derive(Clone, Debug)]
pub enum HostModalMode {
    Create,
    EditSingle(Uuid),
    BatchEdit { editor: Box<BatchHostEditor> },
}

/// 批量导入弹窗状态（剪贴板正则双栏 / CSV / `.rdp`）。
#[derive(Clone, Debug)]
pub struct ImportModalState {
    pub tab: ImportSourceTab,
    pub find_replace: FindReplaceOptions,
    pub parse_opts: ClipboardParseOptions,
    pub duplicate_policy: DuplicatePolicy,
    pub column_mapping: Vec<ImportFieldTarget>,
    pub preview: Option<ClipboardPreview>,
    pub last_status: Option<String>,
}

impl Default for ImportModalState {
    fn default() -> Self {
        Self {
            tab: ImportSourceTab::ClipboardRegex,
            find_replace: FindReplaceOptions::default(),
            parse_opts: ClipboardParseOptions::default(),
            duplicate_policy: DuplicatePolicy::AutoDeduplicate,
            column_mapping: Vec::new(),
            preview: None,
            last_status: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ImportSourceTab {
    #[default]
    ClipboardRegex,
    CsvFile,
    RdpFiles,
}

/// 代理新增/编辑弹窗状态。
#[derive(Clone, Debug)]
pub struct ProxyEditorState {
    pub editing_id: Option<Uuid>,
    pub kind: owncore_protocol::ProxyKind,
    pub use_tls: bool,
    pub remote_dns: bool,
    pub ssh_use_private_key: bool,
}

/// 分组新增/编辑弹窗状态。
#[derive(Clone, Debug)]
pub struct GroupEditorState {
    pub editing_id: Option<Uuid>,
    pub default_security_tier: Option<SecurityTier>,
    pub proxy_override: ProxyBinding,
}

/// 云端同步执行结果摘要。
#[derive(Clone, Debug)]
pub struct CloudSyncResult {
    pub pulled_applied: usize,
    pub pulled_deleted: usize,
    pub pushed_accepted: usize,
    pub conflicts: Vec<SyncConflict>,
}

/// 后台 Tokio 任务发回 GPUI 主线程的异步事件消息。
pub enum AppAsyncEvent {
    SkinsReloaded(Vec<SkinSummary>),
    ProxyProbeFinished(ProxyProbeResult),
    TargetProbeFinished {
        host_id: Uuid,
        result: ProxyProbeResult,
    },
    PairingCreated(Result<ActivePairingSession, String>),
    PairingHeartbeat {
        state: PairingState,
        approved_until: Option<i64>,
        vmk_unlock: Option<(Uuid, SensitiveString, VaultMasterKey)>,
        error: Option<String>,
    },
    PairingTicketClaimed(ClaimedRdpTicket),
    TotpUnlockFinished(Result<TotpUnlockResponse, String>),
    CloudPullFetched(Result<Vec<VaultChangesResponse>, String>),
    CloudPushFetched {
        pull_applied: usize,
        pull_deleted: usize,
        pull_conflicts: Vec<SyncConflict>,
        push_outcome: Result<VaultPushOutcome, String>,
    },
    CloudSyncFinished(Result<CloudSyncResult, String>),
    RdpConnectFinished {
        session_id: Uuid,
        host_id: Option<Uuid>,
        approval_ticket_id: Option<String>,
        result: Result<Option<isize>, String>,
    },
    RdpEventReceived {
        session_id: Uuid,
        event: RdpEvent,
    },
    BroadcastStateChanged(BroadcastState),
    BroadcastEmergencyStopped(String),
    Toast {
        tone: owncore_skin::SemanticTone,
        title: String,
        detail: Option<String>,
    },
}

/// 内存零网络回放传输层：在后台 Tokio 完成真实 HTTP 拉取/推送后，
/// 在主线程通过此回放层将已获取响应无缝注入 `VaultSyncEngine`，实现 0ms 主线程网络阻塞。
pub struct MemoryReplayTransport {
    responses: Mutex<VecDeque<HttpResponseData>>,
}

impl MemoryReplayTransport {
    #[must_use]
    pub fn new(responses: Vec<HttpResponseData>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(responses)),
        }
    }
}

impl ControlPlaneTransport for MemoryReplayTransport {
    fn execute<'a>(&'a self, _request: HttpRequestData) -> TransportFuture<'a> {
        let next = self.responses.lock().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| VaultError::Http("内存回放传输队列已耗尽".to_string()))
        })
    }
}

/// 单主机编辑弹窗展示的 RDP 显示与缩放局部覆盖字段快照（`None` 表示继承全局）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostRdpOverrideFields {
    pub resolution: Option<(u16, u16)>,
    pub display_mode: Option<RdpDisplayMode>,
    pub dpi: Option<u16>,
    pub fullscreen: Option<bool>,
}

/// 从 `HostEntry::rdp_override` 提取单主机编辑弹窗展示用的 4 项显示覆盖状态（`None` 表示继承全局）。
#[must_use]
pub fn load_host_rdp_override_fields(ov: &RdpOptionsOverride) -> HostRdpOverrideFields {
    let resolution = match (ov.width, ov.height) {
        (None, None) => None,
        (Some(0), _) | (_, Some(0)) => Some((0, 0)),
        (Some(w), Some(h)) => Some((w, h)),
        (Some(_), None) | (None, Some(_)) => None,
    };
    let display_mode = ov
        .display_mode
        .or(match (ov.dynamic_resolution, ov.smart_sizing) {
            (Some(true), _) => Some(RdpDisplayMode::DynamicResolution),
            (Some(false), Some(false)) | (None, Some(false)) => Some(RdpDisplayMode::FixedZoom),
            (Some(false), Some(true)) | (Some(false), None) => Some(RdpDisplayMode::FitAspect),
            _ => None,
        });
    let dpi = ov.desktop_scale_factor.map(RdpOptions::clamp_dpi_scale);
    HostRdpOverrideFields {
        resolution,
        display_mode,
        dpi,
        fullscreen: ov.fullscreen,
    }
}

/// 将单主机编辑弹窗中的 4 项 RDP 显示覆盖状态写回 `RdpOptionsOverride`，严格保留其他未展示覆盖字段不变。
pub fn apply_host_rdp_override_fields(
    ov: &mut RdpOptionsOverride,
    resolution: Option<(u16, u16)>,
    display_mode: Option<RdpDisplayMode>,
    dpi: Option<u16>,
    fullscreen: Option<bool>,
) {
    match resolution {
        None => {
            ov.width = None;
            ov.height = None;
        }
        Some((0, _)) | Some((_, 0)) => {
            ov.width = Some(0);
            ov.height = Some(0);
        }
        Some((w, h)) => {
            ov.width = Some(w);
            ov.height = Some(h);
        }
    }
    ov.display_mode = display_mode;
    match display_mode {
        None => {
            ov.dynamic_resolution = None;
            ov.smart_sizing = None;
        }
        Some(mode) => {
            ov.dynamic_resolution = Some(mode == RdpDisplayMode::DynamicResolution);
            ov.smart_sizing = Some(mode != RdpDisplayMode::FixedZoom);
        }
    }
    ov.desktop_scale_factor = dpi.map(RdpOptions::clamp_dpi_scale);
    ov.fullscreen = fullscreen;
}

/// 判断主机是否必须经过手机端一次性 P-256 强审批（任一命中均硬阻断本地免审批直连）。
#[must_use]
pub const fn host_requires_phone_approval(
    resolved_tier: SecurityTier,
    credential_source: &CredentialSource,
) -> bool {
    matches!(resolved_tier, SecurityTier::RequirePhoneApproval)
        || matches!(credential_source, CredentialSource::PhoneVault { .. })
}

/// 编辑已有代理配置且留空新密钥时，继承保留原代理的 `secret_id` 与 `notes`（防止静默丢失凭据引用）。
#[must_use]
pub fn resolve_existing_proxy_secret_and_notes(
    existing: Option<&ProxyProfile>,
    kind: ProxyKind,
    ssh_use_private_key: bool,
) -> (Option<Uuid>, String) {
    let Some(prev) = existing else {
        return (None, String::new());
    };
    let secret_id = if kind == ProxyKind::SshJump {
        match &prev.ssh_auth {
            Some(SshAuth::PrivateKey { secret_id, .. }) if ssh_use_private_key => *secret_id,
            Some(SshAuth::Password { secret_id, .. }) if !ssh_use_private_key => *secret_id,
            _ => None,
        }
    } else {
        match &prev.auth {
            ProxyAuth::UsernamePassword { secret_id, .. } => *secret_id,
            ProxyAuth::None => None,
        }
    };
    (secret_id, prev.notes.clone())
}

type SecretPairMap = HashMap<Uuid, (SensitiveString, Option<SensitiveString>)>;

/// 线程安全凭据快照解析器：将 `VaultManager` 内存中的代理/SSH 密文安全桥接给 `ProxyDialer`。
#[derive(Clone, Default)]
pub struct SharedVaultSecretResolver {
    secrets: Arc<RwLock<SecretPairMap>>,
}

impl SharedVaultSecretResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从当前已解锁保险库同步代理与 SSH 凭据镜像；锁定时调用 `clear()` 原地清零。
    pub fn sync_from_vault(&self, vault: &VaultManager) {
        self.clear();
        if let Ok(secrets) = vault.secrets() {
            let mut guard = self.secrets.write();
            for (id, rec) in secrets {
                guard.insert(*id, (rec.value.clone(), rec.passphrase.clone()));
            }
        }
    }

    /// 锁定保险库时立即原地擦除所有缓存凭据。
    pub fn clear(&self) {
        let mut guard = self.secrets.write();
        for (_, (mut val, mut pass)) in guard.drain() {
            val.zeroize();
            if let Some(mut p) = pass.take() {
                p.zeroize();
            }
        }
    }
}

impl ProxySecretResolver for SharedVaultSecretResolver {
    fn resolve_secret(&self, secret_id: Uuid) -> Option<ResolvedSecret> {
        let guard = self.secrets.read();
        let (val, pass) = guard.get(&secret_id)?;
        Some(ResolvedSecret {
            value: SecretString::new(val.expose().to_owned()),
            passphrase: pass
                .as_ref()
                .map(|p| SecretString::new(p.expose().to_owned())),
        })
    }
}

/// 持久化到磁盘的非敏感桌面偏好（严禁写入任何密码、令牌、主机资产或访客数据）。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedDesktopPrefs {
    #[serde(default)]
    pub appearance: AppearanceSettings,
    #[serde(default = "default_control_plane_url")]
    pub control_plane_url: String,
    #[serde(default)]
    pub close_behavior: CloseBehavior,
    #[serde(default)]
    pub last_mode: VaultRuntimeMode,
}

fn default_control_plane_url() -> String {
    DEFAULT_CONTROL_PLANE_URL.to_string()
}

impl Default for PersistedDesktopPrefs {
    fn default() -> Self {
        Self {
            appearance: AppearanceSettings::default(),
            control_plane_url: DEFAULT_CONTROL_PLANE_URL.to_string(),
            close_behavior: CloseBehavior::Ask,
            last_mode: VaultRuntimeMode::CloudSession,
        }
    }
}

impl PersistedDesktopPrefs {
    /// 安全读取非敏感外观偏好（文件不存在或损坏时静默回退默认值）。
    #[must_use]
    pub fn load_or_default() -> Self {
        let Ok(raw) = fs::read_to_string(DESKTOP_PREFS_REL_PATH) else {
            return Self::default();
        };
        let mut prefs: Self = serde_json::from_str(&raw).unwrap_or_default();
        prefs.appearance.normalize();
        if prefs.control_plane_url.trim().is_empty() {
            prefs.control_plane_url = DEFAULT_CONTROL_PLANE_URL.to_string();
        }
        prefs
    }

    /// 持久化非敏感桌面偏好；在 `GuestZeroDisk` 模式下强制零写盘空操作返回 `Ok(false)`。
    pub fn save_if_allowed(&self, mode: VaultRuntimeMode) -> Result<bool, String> {
        if matches!(mode, VaultRuntimeMode::GuestZeroDisk) {
            return Ok(false);
        }
        let path = PathBuf::from(DESKTOP_PREFS_REL_PATH);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建偏好目录失败: {e}"))?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, json).map_err(|e| format!("写入临时偏好文件失败: {e}"))?;
        if let Err(err) = fs::rename(&tmp, &path) {
            let _ = fs::remove_file(&path);
            fs::rename(&tmp, &path).map_err(|e| format!("替换偏好文件失败: {err} / {e}"))?;
        }
        Ok(true)
    }
}

/// 当前扫码配对会话的 UI 只读展示元数据（避免异步心跳轮询时闪烁或阻塞主线程）。
#[derive(Clone, Debug)]
pub struct PairingDisplayMeta {
    #[allow(dead_code)]
    pub pairing_id: String,
    pub verification_code: String,
    pub expires_at: i64,
}

/// 桌面客户端全局共享运行态模型。
pub struct DesktopState {
    // 运行时与异步桥
    pub tokio_rt: Arc<tokio::runtime::Runtime>,
    pub async_tx: mpsc::UnboundedSender<AppAsyncEvent>,
    pub async_rx: mpsc::UnboundedReceiver<AppAsyncEvent>,
    pub log_store: StructuredLogStore,
    pub dynamic_svgs: DynamicSvgRegistry,

    // 皮肤与视觉
    pub skin_manager: Arc<SkinManager>,
    pub backdrop_cache: Arc<BackdropCache>,
    pub skin_watcher: Option<SkinDirWatcher>,
    pub skins: Vec<SkinSummary>,
    pub appearance: AppearanceSettings,
    pub dwm_support: DwmSupportInfo,
    pub system_is_dark: bool,
    pub window_focused: bool,
    pub effective_backdrop: EffectiveBackdrop,
    pub backdrop_image: Option<Arc<RenderImage>>,

    // 极简双态外壳与二级菜单/弹窗状态
    pub in_session_workspace: bool,
    pub active_modal: Option<SecondaryModal>,
    pub open_menu: ToolbarMenu,
    pub privacy_mode: bool,
    pub close_behavior: CloseBehavior,
    pub close_confirm_open: bool,
    pub command_palette_open: bool,
    pub command_palette_selected: usize,
    pub appearance_studio_tab: AppearanceStudioTab,
    pub confirm_delete_skin_id: Option<String>,
    pub export_skin_expanded: bool,
    pub log_filter_level: Option<LogLevel>,
    pub toasts: Vec<ToastItem>,
    pub next_toast_id: u64,

    // 保险库与云端 2FA
    pub vault: VaultManager,
    pub secret_resolver: SharedVaultSecretResolver,
    pub backup_manager: BackupManager,
    pub backup_snapshots: Vec<BackupSnapshotMetadata>,
    pub control_plane_url: String,
    pub pairing_mode_request: PairingSessionMode,
    pub pairing_connecting: bool,
    pub pairing_last_error: Option<String>,
    pub active_pairing: Option<Arc<tokio::sync::Mutex<ActivePairingSession>>>,
    pub active_pairing_display: Option<PairingDisplayMeta>,
    pub claimed_ticket_ids: Arc<Mutex<HashSet<String>>>,
    pub pairing_state: Option<PairingState>,
    pub pairing_qr_path: Option<SharedString>,
    pub pairing_qr_gen: u64,
    pub session_approved_until: Option<i64>,
    pub sync_busy: bool,
    pub sync_conflicts: Vec<SyncConflict>,
    pub last_sync_note: Option<String>,

    // 资产列表视图状态（RDM 极简单一列表）
    pub group_filter: GroupFilter,
    pub selected_host_ids: HashSet<Uuid>,
    pub last_selected_host_id: Option<Uuid>,
    pub host_sort: Option<(String, SortDirection)>,
    pub host_search_query: String,
    pub host_modal: Option<HostModalMode>,
    pub host_modal_security_tier: SecurityTier,
    pub host_modal_group_id: Option<Uuid>,
    pub host_modal_mark: Option<HostMark>,
    pub host_modal_proxy: ProxyBinding,
    pub host_modal_favorite: bool,
    pub host_modal_rdp_resolution: Option<(u16, u16)>,
    pub host_modal_rdp_mode: Option<RdpDisplayMode>,
    pub host_modal_rdp_dpi: Option<u16>,
    pub host_modal_rdp_fullscreen: Option<bool>,
    pub import_modal: Option<ImportModalState>,
    pub group_modal: Option<GroupEditorState>,

    // 代理中心状态
    pub proxy_dialer: ProxyDialer,
    pub proxy_probes: HashMap<Uuid, ProxyProbeResult>,
    pub target_probes: HashMap<Uuid, ProxyProbeResult>,
    pub probing_ids: HashSet<Uuid>,
    pub proxy_modal: Option<ProxyEditorState>,

    // 原生 `mstscax.dll` 多会话工作台与群控状态
    pub session_manager: Arc<NativeSessionManager>,
    pub sessions: Vec<NativeSessionItem>,
    pub active_session_id: Option<Uuid>,
    pub monitors: Vec<DisplayMonitorInfo>,
    pub selected_monitor_index: Option<usize>,
    pub broadcast_state: BroadcastState,
    pub broadcast_bar_expanded: bool,
    pub password_prompt: Option<PasswordPromptState>,

    // 设置页自定义列输入状态
    pub local_vault_exists: bool,
}

impl DesktopState {
    /// 初始化桌面全局状态、Tokio 多线程运行时、皮肤目录与代理/RDP 管理器。
    pub fn initialize(
        log_store: StructuredLogStore,
        dynamic_svgs: DynamicSvgRegistry,
        system_is_dark: bool,
    ) -> Self {
        let tokio_rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("owncore-async")
                .build()
                .expect("初始化 Tokio 后台运行时失败"),
        );

        let (async_tx, async_rx) = mpsc::unbounded_channel();
        let prefs = PersistedDesktopPrefs::load_or_default();
        let dwm_support = query_dwm_support();

        let skin_manager = Arc::new(SkinManager::with_default_dirs());
        let skins = skin_manager.list_summaries();
        let backdrop_cache = Arc::new(BackdropCache::default());

        let secret_resolver = SharedVaultSecretResolver::new();
        let proxy_dialer =
            ProxyDialer::new().with_secret_resolver(Arc::new(secret_resolver.clone()));
        let session_manager = Arc::new(NativeSessionManager::new(proxy_dialer.clone()));
        let monitors = session_manager.list_monitors();

        let backup_manager = BackupManager::default_location();
        let backup_snapshots = backup_manager.list_snapshots().unwrap_or_default();
        let local_vault_exists = PathBuf::from(DEFAULT_LOCAL_VAULT_REL_PATH).is_file();

        let initial_mode =
            if matches!(prefs.last_mode, VaultRuntimeMode::LocalOffline) && local_vault_exists {
                VaultRuntimeMode::LocalOffline
            } else {
                VaultRuntimeMode::CloudSession
            };
        let vault = VaultManager::new(initial_mode);

        // 在非访客模式下启动皮肤目录热重载监听
        let skin_watcher = if !matches!(initial_mode, VaultRuntimeMode::GuestZeroDisk) {
            let tx_watch = async_tx.clone();
            skin_manager
                .watch_and_reload(move |res| {
                    if let Ok(list) = res {
                        let _ = tx_watch.send(AppAsyncEvent::SkinsReloaded(list));
                    }
                })
                .ok()
        } else {
            None
        };

        let mut state = Self {
            tokio_rt,
            async_tx,
            async_rx,
            log_store,
            dynamic_svgs,
            skin_manager,
            backdrop_cache,
            skin_watcher,
            skins,
            appearance: prefs.appearance,
            dwm_support,
            system_is_dark,
            window_focused: true,
            effective_backdrop: EffectiveBackdrop::None,
            backdrop_image: None,
            in_session_workspace: false,
            active_modal: None,
            open_menu: ToolbarMenu::None,
            privacy_mode: false,
            close_behavior: prefs.close_behavior,
            close_confirm_open: false,
            command_palette_open: false,
            command_palette_selected: 0,
            appearance_studio_tab: AppearanceStudioTab::Skins,
            confirm_delete_skin_id: None,
            export_skin_expanded: false,
            log_filter_level: None,
            toasts: Vec::new(),
            next_toast_id: 1,
            vault,
            secret_resolver,
            backup_manager,
            backup_snapshots,
            control_plane_url: prefs.control_plane_url,
            pairing_mode_request: PairingSessionMode::FastSession,
            pairing_connecting: false,
            pairing_last_error: None,
            active_pairing: None,
            active_pairing_display: None,
            claimed_ticket_ids: Arc::new(Mutex::new(HashSet::new())),
            pairing_state: None,
            pairing_qr_path: None,
            pairing_qr_gen: 0,
            session_approved_until: None,
            sync_busy: false,
            sync_conflicts: Vec::new(),
            last_sync_note: None,
            group_filter: GroupFilter::All,
            selected_host_ids: HashSet::new(),
            last_selected_host_id: None,
            host_sort: None,
            host_search_query: String::new(),
            host_modal: None,
            host_modal_security_tier: SecurityTier::FastSession,
            host_modal_group_id: None,
            host_modal_mark: None,
            host_modal_proxy: ProxyBinding::Inherit,
            host_modal_favorite: false,
            host_modal_rdp_resolution: None,
            host_modal_rdp_mode: None,
            host_modal_rdp_dpi: None,
            host_modal_rdp_fullscreen: None,
            import_modal: None,
            group_modal: None,
            proxy_dialer,
            proxy_probes: HashMap::new(),
            target_probes: HashMap::new(),
            probing_ids: HashSet::new(),
            proxy_modal: None,
            session_manager,
            sessions: Vec::new(),
            active_session_id: None,
            monitors,
            selected_monitor_index: None,
            broadcast_state: BroadcastState::default(),
            broadcast_bar_expanded: false,
            password_prompt: None,
            local_vault_exists,
        };

        state.recompute_backdrop_image();
        state
    }

    /// 结合系统深浅模式、Win11 DWM 支持与当前激活皮肤生成完整 `ResolvedTheme`。
    ///
    /// 关键策略：仅当当前皮肤无进程内光学渐变/壁纸（`!has_backdrop`，即 `default` 透出桌面模式）时，
    /// 才按 Win10 DWM 能力降级为 `Solid`；内置光学液态玻璃皮肤（`aurora-glass` 等）与自定义壁纸皮肤
    /// 均在进程内 GPU 渲染柔光背景，故在 Win10 / Win11 全平台上完整保留磨砂玻璃、1px 镜面高光与通透度滑块。
    #[must_use]
    pub fn resolve_theme(&self) -> ResolvedTheme {
        let mut effective_settings = self.appearance.clone();
        let is_dark = self.is_dark();
        let has_backdrop = self
            .skin_manager
            .resolve_effective_backdrop(&effective_settings, is_dark)
            .is_active();
        if !has_backdrop {
            effective_settings.window_material = self
                .dwm_support
                .effective_material(effective_settings.window_material);
        }
        self.skin_manager.resolve_theme(
            &effective_settings,
            self.system_is_dark,
            self.window_focused,
        )
    }

    /// 当前实际是否为深色模式。
    #[must_use]
    pub fn is_dark(&self) -> bool {
        self.appearance
            .theme_mode
            .resolve_is_dark(self.system_is_dark)
    }

    /// 刷新 3 层液态玻璃底图缓存（支持自定义壁纸、皮肤壁纸或零位图光学渐变网格）。
    pub fn recompute_backdrop_image(&mut self) {
        let is_dark = self.is_dark();
        let effective = self
            .skin_manager
            .resolve_effective_backdrop(&self.appearance, is_dark);
        let blur = self.appearance.glass.wallpaper_blur_px;
        let fit = self.appearance.glass.fit;

        let image = match &effective {
            EffectiveBackdrop::None => None,
            EffectiveBackdrop::GradientMesh { skin_id, spec, .. } => Some(
                self.backdrop_cache
                    .get_or_render_mesh(skin_id, spec, blur, is_dark),
            ),
            EffectiveBackdrop::Wallpaper { path, .. } => self
                .backdrop_cache
                .get_or_load_wallpaper(path, blur, is_dark, fit)
                .ok(),
        };

        self.effective_backdrop = effective;
        self.backdrop_image = image;
    }

    /// 推送一条右下角浮窗通知。
    pub fn push_toast(
        &mut self,
        tone: owncore_skin::SemanticTone,
        title: impl Into<String>,
        detail: Option<String>,
    ) {
        let id = self.next_toast_id;
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        self.toasts.push(ToastItem {
            id,
            tone,
            title: title.into(),
            detail,
            created_at: Instant::now(),
        });
        if self.toasts.len() > 5 {
            let excess = self.toasts.len() - 5;
            self.toasts.drain(0..excess);
        }
    }

    /// 清理超过 5 秒的过期通知，返回是否发生变化。
    pub fn prune_expired_toasts(&mut self) -> bool {
        let before = self.toasts.len();
        self.toasts.retain(|t| t.created_at.elapsed().as_secs() < 5);
        self.toasts.len() != before
    }

    /// 统一访客零落地模式写盘/改盘安全门禁：公共机 `GuestZeroDisk` 模式下硬阻断全部皮肤、壁纸、备份与目录写盘操作。
    pub fn ensure_disk_write_allowed(&self, action: &str) -> Result<(), String> {
        if matches!(self.vault.mode(), VaultRuntimeMode::GuestZeroDisk) {
            return Err(format!("访客零落地模式禁止{action}"));
        }
        Ok(())
    }

    /// 保存非敏感桌面外观与控制面偏好（访客零落地模式严格跳过写盘）。
    pub fn save_desktop_prefs(&self) {
        let prefs = PersistedDesktopPrefs {
            appearance: self.appearance.clone(),
            control_plane_url: self.control_plane_url.clone(),
            close_behavior: self.close_behavior,
            last_mode: self.vault.mode(),
        };
        if let Err(err) = prefs.save_if_allowed(self.vault.mode()) {
            tracing::warn!(error = %err, "保存非敏感桌面偏好失败");
        }
    }

    /// 立即锁定保险库并清零全部敏感内存、凭据缓存、配对二维码与选中状态，自动退回状态 A 二维码主页。
    pub fn lock_vault_and_clear_secrets(&mut self, reason: &str) {
        self.vault.lock();
        self.secret_resolver.clear();
        self.in_session_workspace = false;
        self.active_modal = None;
        self.open_menu = ToolbarMenu::None;
        self.pairing_connecting = false;
        self.pairing_last_error = None;
        self.active_pairing = None;
        self.active_pairing_display = None;
        self.claimed_ticket_ids.lock().clear();
        self.pairing_state = None;
        self.pairing_qr_path = None;
        self.session_approved_until = None;
        self.dynamic_svgs.clear();
        self.selected_host_ids.clear();
        self.last_selected_host_id = None;
        self.host_modal = None;
        self.host_modal_rdp_resolution = None;
        self.host_modal_rdp_mode = None;
        self.host_modal_rdp_dpi = None;
        self.host_modal_rdp_fullscreen = None;
        self.import_modal = None;
        self.group_modal = None;
        self.proxy_modal = None;
        self.password_prompt = None;
        self.sync_conflicts.clear();

        tracing::info!(reason = %reason, "保险库已锁定并清零内存敏感数据");
        self.push_toast(
            owncore_skin::SemanticTone::Amber,
            "保险库已锁定",
            Some(reason.to_string()),
        );
    }

    /// 切换三种运行态（`CloudSession` / `LocalOffline` / `GuestZeroDisk`），严格贯彻访客零写盘隔离。
    pub fn switch_runtime_mode(&mut self, target: VaultRuntimeMode) {
        self.vault.switch_mode(target);
        match target {
            VaultRuntimeMode::GuestZeroDisk => {
                // 访客模式下关闭目录监听器并拒绝一切磁盘 I/O
                self.skin_watcher = None;
                if !self.vault.is_unlocked() {
                    let _ = self.vault.unlock_guest_ephemeral();
                }
                self.push_toast(
                    owncore_skin::SemanticTone::Amber,
                    "已进入公共机零落地访客模式",
                    Some("所有磁盘写入、本地缓存与自动快照已强制禁用".to_string()),
                );
            }
            VaultRuntimeMode::CloudSession => {
                self.save_desktop_prefs();
                self.push_toast(
                    owncore_skin::SemanticTone::Accent,
                    "已切换至云端 2FA 内存会话模式",
                    Some("资产仅存受保护内存，退出或锁屏立即清零".to_string()),
                );
            }
            VaultRuntimeMode::LocalOffline => {
                self.save_desktop_prefs();
                self.local_vault_exists = PathBuf::from(DEFAULT_LOCAL_VAULT_REL_PATH).is_file();
                self.push_toast(
                    owncore_skin::SemanticTone::Emerald,
                    "已切换至个人机本地离线加密库模式",
                    Some("使用 Argon2id + AES-256-GCM 原子落盘至 ./data/vault.ocdb".to_string()),
                );
            }
        }
    }

    /// 创建或打开本地离线 `.ocdb` 加密库。
    pub fn unlock_or_init_local_vault(&mut self, passphrase: &str) -> Result<bool, String> {
        let trimmed = passphrase.trim();
        if trimmed.len() < 6 {
            return Err("主口令长度至少需要 6 个字符".to_string());
        }
        let secret = SecretString::new(passphrase.to_owned());
        let store = LocalVaultStore::default_location();
        let existed = store.exists();

        if existed {
            self.vault
                .unlock_local_offline(store, &secret)
                .map_err(|e| e.to_string())?;
        } else {
            self.vault
                .init_local_offline(store, &secret, None)
                .map_err(|e| e.to_string())?;
        }

        self.local_vault_exists = true;
        self.secret_resolver.sync_from_vault(&self.vault);
        if let Ok(settings) = self.vault.settings() {
            self.privacy_mode = settings.privacy_mode_default;
        }
        self.backup_snapshots = self.backup_manager.list_snapshots().unwrap_or_default();
        self.save_desktop_prefs();
        Ok(existed)
    }

    /// 资产修改后的统一落盘钩子（仅 `LocalOffline` 写 `.ocdb`；`CloudSession` 与 `GuestZeroDisk` 零 I/O）。
    pub fn persist_vault_if_local(&mut self) {
        self.secret_resolver.sync_from_vault(&self.vault);
        if let Err(err) = self.vault.maybe_persist_local() {
            tracing::warn!(error = %err, "本地离线库持久化失败");
            self.push_toast(
                owncore_skin::SemanticTone::Rose,
                "本地加密库保存失败",
                Some(err.to_string()),
            );
        }
    }

    /// 返回当前可见主机列表（按分组筛选、搜索词过滤与 3 态列排序后）。
    #[must_use]
    pub fn filtered_sorted_hosts(&self) -> Vec<HostEntry> {
        let Ok(all) = self.vault.hosts_sorted() else {
            return Vec::new();
        };
        let q = self.host_search_query.trim().to_ascii_lowercase();
        let groups_map = self.vault.groups().ok();

        let mut rows: Vec<HostEntry> = all
            .into_iter()
            .filter(|h| match self.group_filter {
                GroupFilter::All => true,
                GroupFilter::Ungrouped => h.group_id.is_none(),
                GroupFilter::Group(gid) => h.group_id == Some(gid),
            })
            .filter(|h| {
                if q.is_empty() {
                    return true;
                }
                let group_name = h
                    .group_id
                    .and_then(|gid| groups_map.and_then(|m| m.get(&gid)))
                    .map(|g| g.name.as_str())
                    .unwrap_or("");
                h.name.to_ascii_lowercase().contains(&q)
                    || h.host.to_ascii_lowercase().contains(&q)
                    || h.username.to_ascii_lowercase().contains(&q)
                    || h.notes.to_ascii_lowercase().contains(&q)
                    || group_name.to_ascii_lowercase().contains(&q)
                    || h.tags.iter().any(|t| t.to_ascii_lowercase().contains(&q))
                    || h.custom_fields
                        .values()
                        .any(|v| v.to_ascii_lowercase().contains(&q))
            })
            .cloned()
            .collect();

        if let Some((ref col_key, dir)) = self.host_sort {
            rows.sort_by(|a, b| {
                let ord = match col_key.as_str() {
                    "name" => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    "host_address" => a
                        .host
                        .to_lowercase()
                        .cmp(&b.host.to_lowercase())
                        .then_with(|| a.port.cmp(&b.port)),
                    "username" => a.username.to_lowercase().cmp(&b.username.to_lowercase()),
                    "security_tier" => {
                        let rank = |t: SecurityTier| match t {
                            SecurityTier::FastSession => 0u8,
                            SecurityTier::RequirePhoneApproval => 1u8,
                        };
                        rank(a.security_tier).cmp(&rank(b.security_tier))
                    }
                    "notes" => a.notes.to_lowercase().cmp(&b.notes.to_lowercase()),
                    "last_connected" => a.last_connected_at.cmp(&b.last_connected_at),
                    custom => {
                        let va = a
                            .custom_fields
                            .get(custom)
                            .map(String::as_str)
                            .unwrap_or("");
                        let vb = b
                            .custom_fields
                            .get(custom)
                            .map(String::as_str)
                            .unwrap_or("");
                        va.to_lowercase().cmp(&vb.to_lowercase())
                    }
                };
                match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                }
            });
        }

        rows
    }

    /// 切换 3 态表头排序（无排序 -> 升序 -> 降序 -> 恢复手工排序）。
    pub fn cycle_host_sort(&mut self, column_key: &str) {
        self.host_sort = match &self.host_sort {
            Some((k, SortDirection::Asc)) if k == column_key => {
                Some((column_key.to_string(), SortDirection::Desc))
            }
            Some((k, SortDirection::Desc)) if k == column_key => None,
            _ => Some((column_key.to_string(), SortDirection::Asc)),
        };
    }

    /// 计算当前 2FA 授权会话剩余秒数。
    #[must_use]
    pub fn session_remaining_secs(&self) -> Option<i64> {
        let until = self.session_approved_until?;
        let now = current_unix_secs();
        let rem = until - now;
        if rem > 0 { Some(rem) } else { Some(0) }
    }

    /// 构造带当前控制面代理配置的 `ControlPlaneClient`。
    pub fn build_control_plane_client(&self) -> Result<owncore_vault::ControlPlaneClient, String> {
        let (cfg, profile) = if let Ok(settings) = self.vault.settings() {
            let prof = match settings.control_plane_proxy.mode {
                owncore_protocol::ControlPlaneProxyMode::Profile(pid) => {
                    self.vault.get_proxy(pid).ok().flatten().cloned()
                }
                _ => None,
            };
            (settings.control_plane_proxy.clone(), prof)
        } else {
            (owncore_protocol::ControlPlaneProxyConfig::default(), None)
        };

        let http = owncore_proxy::build_control_plane_client_with_resolver(
            &cfg,
            profile.as_ref(),
            Some(&self.secret_resolver),
        )
        .map_err(|e| e.to_string())?;

        owncore_vault::ControlPlaneClient::new(&self.control_plane_url, http)
            .map_err(|e| e.to_string())
    }

    /// 刷新当前系统物理显示器列表（供原生会话窗口多屏排列选择器使用）。
    pub fn refresh_monitors(&mut self) {
        self.monitors = self.session_manager.list_monitors();
        if let Some(idx) = self.selected_monitor_index
            && idx >= self.monitors.len()
        {
            self.selected_monitor_index = None;
        }
    }

    /// 将 `NativeSessionManager::session_snapshots()` 同步至桌面端会话列表，绑定 `NativeHwndBroadcastTarget`，
    /// 并返回 `(ui_dirty, closed_native_window_session_ids)`。
    pub fn sync_native_session_snapshots(&mut self) -> (bool, Vec<Uuid>) {
        let snapshots = self.session_manager.session_snapshots();
        let mut dirty = false;
        let mut closed_ids = Vec::new();
        let mut fallback_toast_needed = false;
        let bcast = self.session_manager.broadcast();

        for snap in &snapshots {
            if let Some(item) = self
                .sessions
                .iter_mut()
                .find(|s| s.session_id == snap.session_id)
            {
                let prev_mode = item.display_mode;
                let was_supported = item.dynamic_supported;
                if item.sync_from_snapshot(snap) {
                    dirty = true;
                }
                if was_supported
                    && !item.dynamic_supported
                    && !item.dynamic_fallback_notified
                    && (item.display_mode == RdpDisplayMode::DynamicResolution
                        || prev_mode == RdpDisplayMode::DynamicResolution)
                {
                    item.dynamic_fallback_notified = true;
                    fallback_toast_needed = true;
                }
                if let Some(hwnd) = item.hwnd
                    && !item.broadcast_hwnd_bound
                {
                    bcast.register_session(
                        item.session_id,
                        Arc::new(NativeHwndBroadcastTarget::new(
                            hwnd,
                            item.desktop_dimensions,
                        )),
                        None,
                    );
                    item.broadcast_hwnd_bound = true;
                }
                if item.had_native_hwnd
                    && item.hwnd.is_none()
                    && matches!(item.state, RdpSessionState::Disconnected)
                {
                    closed_ids.push(item.session_id);
                }
            } else {
                let mut item = NativeSessionItem::from_snapshot(snap);
                if let Some(hwnd) = item.hwnd {
                    bcast.register_session(
                        item.session_id,
                        Arc::new(NativeHwndBroadcastTarget::new(
                            hwnd,
                            item.desktop_dimensions,
                        )),
                        None,
                    );
                    item.broadcast_hwnd_bound = true;
                }
                self.sessions.push(item);
                dirty = true;
            }
        }

        if fallback_toast_needed {
            self.push_toast(
                owncore_skin::SemanticTone::Amber,
                "远端暂不支持动态分辨率，已自动切换等比适应窗口",
                None,
            );
            dirty = true;
        }

        (dirty, closed_ids)
    }

    /// 设置单主机编辑弹窗中的分辨率覆盖，并按防打架策略联动更新缩放模式覆盖。
    pub fn set_host_modal_rdp_resolution(&mut self, resolution: Option<(u16, u16)>) {
        match resolution {
            None => {
                self.host_modal_rdp_resolution = None;
            }
            Some((0, _)) | Some((_, 0)) => {
                self.host_modal_rdp_resolution = Some((0, 0));
                self.host_modal_rdp_mode = Some(RdpDisplayMode::DynamicResolution);
            }
            Some((w, h)) => {
                self.host_modal_rdp_resolution = Some((w, h));
                if matches!(
                    self.host_modal_rdp_mode,
                    None | Some(RdpDisplayMode::DynamicResolution)
                ) {
                    self.host_modal_rdp_mode = Some(RdpDisplayMode::FitAspect);
                }
            }
        }
    }

    /// 重置当前激活皮肤至默认液态玻璃皮肤（`aurora-glass`）。
    #[allow(dead_code)]
    pub fn reset_skin_to_default(&mut self) {
        self.appearance.active_skin_id = AppearanceSettings::default().active_skin_id;
        self.recompute_backdrop_image();
        self.save_desktop_prefs();
    }
}

/// 获取当前 Unix 秒级时间戳。
#[must_use]
pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// 格式化倒计时或时长为等宽 `MM:SS` 或 `HH:MM:SS`。
#[must_use]
pub fn format_countdown(secs: i64) -> String {
    let clamped = secs.max(0);
    let h = clamped / 3600;
    let m = (clamped % 3600) / 60;
    let s = clamped % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// 格式化 Unix 秒时间戳为 `YYYY-MM-DD HH:MM`。
#[must_use]
pub fn format_unix_ts(ts: i64) -> String {
    if ts <= 0 {
        return "--".to_string();
    }
    let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(ts) else {
        return "--".to_string();
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}
