//! 多选局部批量编辑引擎（复刻并增强 RemoteDesktopManager `formAdd.cs` `（多个值）` 机制）。
//!
//! 核心语义：
//! - 同时选中多台主机加载到 [`BatchHostEditor`] 时，各字段自动比对求交集：
//!   所有选中主机一致则呈现 [`BatchFieldState::Uniform`]，存在差异则呈现 [`BatchFieldState::Multiple`]
//!   （界面展示占位符 [`MULTI_VALUE_PLACEHOLDER`] 即 `"（多个值）"`）；
//! - 仅当用户显式调用 `set_*` 将某字段切换为 [`BatchFieldState::Updated`] 时，提交才覆盖该字段；
//!   所有保持 `Uniform` 或 `Multiple` 的字段原样保留各自机器的原始值；
//! - 多选模式下自动启用主机地址（`host`）只读保护，防止误将多台不同服务器覆盖为同一 IP 或域名。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use owncore_protocol::{
    AudioRedirectionMode, ColorDepth, HostEntry, HostMark, KeyboardHookMode, NetworkSpeedProfile,
    ProxyBinding, RdpDisplayMode, RdpOptions, RdpOptionsOverride, SecurityTier, SensitiveString,
    WindowPosition, validate_host,
};
use uuid::Uuid;

use crate::error::{VaultError, VaultResult};
use crate::local_store::current_unix_secs;

/// 多值差异字段的统一中文占位文本（零 Emoji）。
pub const MULTI_VALUE_PLACEHOLDER: &str = "（多个值）";

/// 单个字段在批量编辑中的三态模型。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchFieldState<T> {
    /// 全部选中主机该字段拥有相同值（未发生编辑）。
    Uniform(T),
    /// 选中主机间该字段存在多个不同值（未发生编辑，提交时保留各自原值）。
    Multiple,
    /// 用户显式修改后的新值（提交时覆盖全部选中主机）。
    Updated(T),
}

impl<T> BatchFieldState<T> {
    /// 从非空迭代器计算初始公共值或差异状态。
    pub fn from_values<I>(values: I) -> Option<Self>
    where
        I: IntoIterator<Item = T>,
        T: PartialEq,
    {
        let mut iter = values.into_iter();
        let first = iter.next()?;
        for item in iter {
            if item != first {
                return Some(Self::Multiple);
            }
        }
        Some(Self::Uniform(first))
    }

    /// 当前字段是否处于多值差异状态。
    pub const fn is_multiple(&self) -> bool {
        matches!(self, Self::Multiple)
    }

    /// 当前字段是否已被用户显式修改。
    pub const fn is_updated(&self) -> bool {
        matches!(self, Self::Updated(_))
    }

    /// 将字段显式更新为新值，标记为 [`BatchFieldState::Updated`]。
    pub fn set(&mut self, value: T) {
        *self = Self::Updated(value);
    }

    /// 仅当字段被显式修改时返回待提交的新值引用。
    pub const fn pending_update(&self) -> Option<&T> {
        match self {
            Self::Updated(v) => Some(v),
            Self::Uniform(_) | Self::Multiple => None,
        }
    }

    /// 返回界面应展示的确定值；若为多值差异则返回 `None`（由界面展示 `（多个值）`）。
    pub const fn display_value(&self) -> Option<&T> {
        match self {
            Self::Uniform(v) | Self::Updated(v) => Some(v),
            Self::Multiple => None,
        }
    }
}

impl BatchFieldState<String> {
    /// 返回用于文本框显示的文本，多值差异时返回 `"（多个值）"`。
    pub fn display_text(&self) -> &str {
        match self {
            Self::Uniform(s) | Self::Updated(s) => s.as_str(),
            Self::Multiple => MULTI_VALUE_PLACEHOLDER,
        }
    }
}

/// 针对 `RdpOptionsOverride` 逐字段粒度的批量编辑状态（修改单个 RDP 参数不覆盖其他覆盖项）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchRdpOverrideState {
    pub width: BatchFieldState<Option<u16>>,
    pub height: BatchFieldState<Option<u16>>,
    pub fullscreen: BatchFieldState<Option<bool>>,
    pub color_depth: BatchFieldState<Option<ColorDepth>>,
    pub audio_mode: BatchFieldState<Option<AudioRedirectionMode>>,
    pub redirect_microphone: BatchFieldState<Option<bool>>,
    pub redirect_clipboard: BatchFieldState<Option<bool>>,
    pub redirect_drives: BatchFieldState<Option<Vec<String>>>,
    pub network_speed: BatchFieldState<Option<NetworkSpeedProfile>>,
    pub enable_nla: BatchFieldState<Option<bool>>,
    pub auto_reconnect: BatchFieldState<Option<bool>>,
    pub max_reconnect_attempts: BatchFieldState<Option<u8>>,
    pub smart_sizing: BatchFieldState<Option<bool>>,
    pub window_topmost: BatchFieldState<Option<bool>>,
    pub persistent_bitmap_caching: BatchFieldState<Option<bool>>,
    pub keyboard_hook_mode: BatchFieldState<Option<KeyboardHookMode>>,
    pub desktop_scale_factor: BatchFieldState<Option<u16>>,
    pub dynamic_resolution: BatchFieldState<Option<bool>>,
    pub display_mode: BatchFieldState<Option<RdpDisplayMode>>,
    pub initial_window_pos: BatchFieldState<Option<WindowPosition>>,
}

impl Default for BatchRdpOverrideState {
    fn default() -> Self {
        Self {
            width: BatchFieldState::Uniform(None),
            height: BatchFieldState::Uniform(None),
            fullscreen: BatchFieldState::Uniform(None),
            color_depth: BatchFieldState::Uniform(None),
            audio_mode: BatchFieldState::Uniform(None),
            redirect_microphone: BatchFieldState::Uniform(None),
            redirect_clipboard: BatchFieldState::Uniform(None),
            redirect_drives: BatchFieldState::Uniform(None),
            network_speed: BatchFieldState::Uniform(None),
            enable_nla: BatchFieldState::Uniform(None),
            auto_reconnect: BatchFieldState::Uniform(None),
            max_reconnect_attempts: BatchFieldState::Uniform(None),
            smart_sizing: BatchFieldState::Uniform(None),
            window_topmost: BatchFieldState::Uniform(None),
            persistent_bitmap_caching: BatchFieldState::Uniform(None),
            keyboard_hook_mode: BatchFieldState::Uniform(None),
            desktop_scale_factor: BatchFieldState::Uniform(None),
            dynamic_resolution: BatchFieldState::Uniform(None),
            display_mode: BatchFieldState::Uniform(None),
            initial_window_pos: BatchFieldState::Uniform(None),
        }
    }
}

impl BatchRdpOverrideState {
    /// 从多台主机的 `RdpOptionsOverride` 聚合逐字段公共值与多值差异状态。
    pub fn from_overrides<'a, I>(overrides: I) -> VaultResult<Self>
    where
        I: IntoIterator<Item = &'a RdpOptionsOverride>,
    {
        let items: Vec<&RdpOptionsOverride> = overrides.into_iter().collect();
        if items.is_empty() {
            return Err(VaultError::InvalidState(
                "批量编辑至少需要选中 1 台主机".to_string(),
            ));
        }

        Ok(Self {
            width: BatchFieldState::from_values(items.iter().map(|o| o.width)).unwrap(),
            height: BatchFieldState::from_values(items.iter().map(|o| o.height)).unwrap(),
            fullscreen: BatchFieldState::from_values(items.iter().map(|o| o.fullscreen)).unwrap(),
            color_depth: BatchFieldState::from_values(items.iter().map(|o| o.color_depth)).unwrap(),
            audio_mode: BatchFieldState::from_values(items.iter().map(|o| o.audio_mode)).unwrap(),
            redirect_microphone: BatchFieldState::from_values(
                items.iter().map(|o| o.redirect_microphone),
            )
            .unwrap(),
            redirect_clipboard: BatchFieldState::from_values(
                items.iter().map(|o| o.redirect_clipboard),
            )
            .unwrap(),
            redirect_drives: BatchFieldState::from_values(
                items.iter().map(|o| o.redirect_drives.clone()),
            )
            .unwrap(),
            network_speed: BatchFieldState::from_values(items.iter().map(|o| o.network_speed))
                .unwrap(),
            enable_nla: BatchFieldState::from_values(items.iter().map(|o| o.enable_nla)).unwrap(),
            auto_reconnect: BatchFieldState::from_values(items.iter().map(|o| o.auto_reconnect))
                .unwrap(),
            max_reconnect_attempts: BatchFieldState::from_values(
                items.iter().map(|o| o.max_reconnect_attempts),
            )
            .unwrap(),
            smart_sizing: BatchFieldState::from_values(items.iter().map(|o| o.smart_sizing))
                .unwrap(),
            window_topmost: BatchFieldState::from_values(items.iter().map(|o| o.window_topmost))
                .unwrap(),
            persistent_bitmap_caching: BatchFieldState::from_values(
                items.iter().map(|o| o.persistent_bitmap_caching),
            )
            .unwrap(),
            keyboard_hook_mode: BatchFieldState::from_values(
                items.iter().map(|o| o.keyboard_hook_mode),
            )
            .unwrap(),
            desktop_scale_factor: BatchFieldState::from_values(
                items.iter().map(|o| o.desktop_scale_factor),
            )
            .unwrap(),
            dynamic_resolution: BatchFieldState::from_values(
                items.iter().map(|o| o.dynamic_resolution),
            )
            .unwrap(),
            display_mode: BatchFieldState::from_values(items.iter().map(|o| o.display_mode))
                .unwrap(),
            initial_window_pos: BatchFieldState::from_values(
                items.iter().map(|o| o.initial_window_pos),
            )
            .unwrap(),
        })
    }

    /// 统计被显式修改过的 RDP 覆盖字段数。
    pub fn updated_field_count(&self) -> usize {
        [
            self.width.is_updated(),
            self.height.is_updated(),
            self.fullscreen.is_updated(),
            self.color_depth.is_updated(),
            self.audio_mode.is_updated(),
            self.redirect_microphone.is_updated(),
            self.redirect_clipboard.is_updated(),
            self.redirect_drives.is_updated(),
            self.network_speed.is_updated(),
            self.enable_nla.is_updated(),
            self.auto_reconnect.is_updated(),
            self.max_reconnect_attempts.is_updated(),
            self.smart_sizing.is_updated(),
            self.window_topmost.is_updated(),
            self.persistent_bitmap_caching.is_updated(),
            self.keyboard_hook_mode.is_updated(),
            self.desktop_scale_factor.is_updated(),
            self.dynamic_resolution.is_updated(),
            self.display_mode.is_updated(),
            self.initial_window_pos.is_updated(),
        ]
        .into_iter()
        .filter(|&b| b)
        .count()
    }

    /// 将所有被显式修改的 RDP 覆盖字段局部应用到单台目标主机配置。
    pub fn apply_to(&self, target: &mut RdpOptionsOverride) -> usize {
        let mut changed = 0usize;
        if let Some(&v) = self.width.pending_update() {
            target.width = v;
            changed += 1;
        }
        if let Some(&v) = self.height.pending_update() {
            target.height = v;
            changed += 1;
        }
        if let Some(&v) = self.fullscreen.pending_update() {
            target.fullscreen = v;
            changed += 1;
        }
        if let Some(&v) = self.color_depth.pending_update() {
            target.color_depth = v;
            changed += 1;
        }
        if let Some(&v) = self.audio_mode.pending_update() {
            target.audio_mode = v;
            changed += 1;
        }
        if let Some(&v) = self.redirect_microphone.pending_update() {
            target.redirect_microphone = v;
            changed += 1;
        }
        if let Some(&v) = self.redirect_clipboard.pending_update() {
            target.redirect_clipboard = v;
            changed += 1;
        }
        if let Some(v) = self.redirect_drives.pending_update() {
            target.redirect_drives = v.clone();
            changed += 1;
        }
        if let Some(&v) = self.network_speed.pending_update() {
            target.network_speed = v;
            changed += 1;
        }
        if let Some(&v) = self.enable_nla.pending_update() {
            target.enable_nla = v;
            changed += 1;
        }
        if let Some(&v) = self.auto_reconnect.pending_update() {
            target.auto_reconnect = v;
            changed += 1;
        }
        if let Some(&v) = self.max_reconnect_attempts.pending_update() {
            target.max_reconnect_attempts = v;
            changed += 1;
        }
        if let Some(&v) = self.smart_sizing.pending_update() {
            target.smart_sizing = v;
            if !self.display_mode.is_updated() {
                target.display_mode = None;
            }
            changed += 1;
        }
        if let Some(&v) = self.window_topmost.pending_update() {
            target.window_topmost = v;
            changed += 1;
        }
        if let Some(&v) = self.persistent_bitmap_caching.pending_update() {
            target.persistent_bitmap_caching = v;
            changed += 1;
        }
        if let Some(&v) = self.keyboard_hook_mode.pending_update() {
            target.keyboard_hook_mode = v;
            changed += 1;
        }
        if let Some(&v) = self.desktop_scale_factor.pending_update() {
            target.desktop_scale_factor = v.map(RdpOptions::clamp_dpi_scale);
            changed += 1;
        }
        if let Some(&v) = self.dynamic_resolution.pending_update() {
            target.dynamic_resolution = v;
            if !self.display_mode.is_updated() {
                target.display_mode = None;
            }
            changed += 1;
        }
        if let Some(&v) = self.display_mode.pending_update() {
            target.display_mode = v;
            if let Some(mode) = v {
                if !self.dynamic_resolution.is_updated() {
                    target.dynamic_resolution = Some(mode == RdpDisplayMode::DynamicResolution);
                }
                if !self.smart_sizing.is_updated() {
                    target.smart_sizing = Some(mode != RdpDisplayMode::FixedZoom);
                }
            } else {
                if !self.dynamic_resolution.is_updated() {
                    target.dynamic_resolution = None;
                }
                if !self.smart_sizing.is_updated() {
                    target.smart_sizing = None;
                }
            }
            changed += 1;
        }
        if let Some(&v) = self.initial_window_pos.pending_update() {
            target.initial_window_pos = v;
            changed += 1;
        }
        changed
    }
}

/// 批量编辑提交结果摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchEditSummary {
    /// 实际被更新的主机 ID 列表。
    pub updated_host_ids: Vec<Uuid>,
    /// 本次提交显式修改的字段数。
    pub modified_field_count: usize,
    /// 是否同时更新了主机的 E2EE 密码密文。
    pub password_updated: bool,
}

/// 多选主机局部批量编辑器（安全脱敏 `Debug`，密码字段绝不输出明文）。
#[derive(Clone)]
pub struct BatchHostEditor {
    target_ids: Vec<Uuid>,
    host_address_readonly: bool,
    pub name: BatchFieldState<String>,
    pub host: BatchFieldState<String>,
    pub port: BatchFieldState<u16>,
    pub domain: BatchFieldState<Option<String>>,
    pub username: BatchFieldState<String>,
    pub password: BatchFieldState<Option<SensitiveString>>,
    pub security_tier: BatchFieldState<SecurityTier>,
    pub group_id: BatchFieldState<Option<Uuid>>,
    pub mark: BatchFieldState<Option<HostMark>>,
    pub tags: BatchFieldState<Vec<String>>,
    pub notes: BatchFieldState<String>,
    pub favorite: BatchFieldState<bool>,
    pub proxy_override: BatchFieldState<ProxyBinding>,
    pub custom_fields: BTreeMap<String, BatchFieldState<String>>,
    pub rdp_override: BatchRdpOverrideState,
}

impl fmt::Debug for BatchHostEditor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchHostEditor")
            .field("target_count", &self.target_ids.len())
            .field("host_address_readonly", &self.host_address_readonly)
            .field("name", &self.name)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("domain", &self.domain)
            .field("username", &self.username)
            .field(
                "password",
                &match &self.password {
                    BatchFieldState::Uniform(_) => "Uniform([REDACTED])",
                    BatchFieldState::Multiple => "Multiple",
                    BatchFieldState::Updated(_) => "Updated([REDACTED])",
                },
            )
            .field("security_tier", &self.security_tier)
            .field("group_id", &self.group_id)
            .field("mark", &self.mark)
            .field("proxy_override", &self.proxy_override)
            .field("custom_fields_count", &self.custom_fields.len())
            .finish()
    }
}

impl BatchHostEditor {
    /// 从选中的 1 台或多台主机（及其可选 E2EE 密码与全局自定义列键名）加载批量编辑会话。
    pub fn from_hosts(
        hosts: &[&HostEntry],
        passwords: &[Option<SensitiveString>],
        known_custom_keys: &[String],
    ) -> VaultResult<Self> {
        if hosts.is_empty() {
            return Err(VaultError::InvalidState(
                "批量编辑至少需要选中 1 台主机".to_string(),
            ));
        }
        if !passwords.is_empty() && passwords.len() != hosts.len() {
            return Err(VaultError::InvalidState(
                "批量编辑密码列表长度与选中主机数量不一致".to_string(),
            ));
        }

        let target_ids: Vec<Uuid> = hosts.iter().map(|h| h.id).collect();
        let is_multi_select = hosts.len() > 1;

        let mut all_custom_keys = BTreeSet::new();
        for key in known_custom_keys {
            if !key.trim().is_empty() {
                all_custom_keys.insert(key.clone());
            }
        }
        for h in hosts {
            for key in h.custom_fields.keys() {
                all_custom_keys.insert(key.clone());
            }
        }

        let mut custom_fields = BTreeMap::new();
        for key in all_custom_keys {
            let state = BatchFieldState::from_values(
                hosts
                    .iter()
                    .map(|h| h.custom_fields.get(&key).cloned().unwrap_or_default()),
            )
            .unwrap();
            custom_fields.insert(key, state);
        }

        let password_state = if passwords.is_empty() {
            BatchFieldState::Uniform(None)
        } else {
            BatchFieldState::from_values(passwords.iter().cloned()).unwrap()
        };

        Ok(Self {
            target_ids,
            host_address_readonly: is_multi_select,
            name: BatchFieldState::from_values(hosts.iter().map(|h| h.name.clone())).unwrap(),
            host: BatchFieldState::from_values(hosts.iter().map(|h| h.host.clone())).unwrap(),
            port: BatchFieldState::from_values(hosts.iter().map(|h| h.port)).unwrap(),
            domain: BatchFieldState::from_values(hosts.iter().map(|h| h.domain.clone())).unwrap(),
            username: BatchFieldState::from_values(hosts.iter().map(|h| h.username.clone()))
                .unwrap(),
            password: password_state,
            security_tier: BatchFieldState::from_values(hosts.iter().map(|h| h.security_tier))
                .unwrap(),
            group_id: BatchFieldState::from_values(hosts.iter().map(|h| h.group_id)).unwrap(),
            mark: BatchFieldState::from_values(hosts.iter().map(|h| h.mark)).unwrap(),
            tags: BatchFieldState::from_values(hosts.iter().map(|h| h.tags.clone())).unwrap(),
            notes: BatchFieldState::from_values(hosts.iter().map(|h| h.notes.clone())).unwrap(),
            favorite: BatchFieldState::from_values(hosts.iter().map(|h| h.favorite)).unwrap(),
            proxy_override: BatchFieldState::from_values(hosts.iter().map(|h| h.proxy_override))
                .unwrap(),
            custom_fields,
            rdp_override: BatchRdpOverrideState::from_overrides(
                hosts.iter().map(|h| &h.rdp_override),
            )?,
        })
    }

    /// 返回参与本次批量编辑的目标主机 ID 列表。
    pub fn target_ids(&self) -> &[Uuid] {
        &self.target_ids
    }

    /// 当前是否为多选批量编辑模式（选中主机数大于 1）。
    pub fn is_multi_select(&self) -> bool {
        self.target_ids.len() > 1
    }

    /// 主机地址字段是否处于只读保护状态（多选时恒为 `true`）。
    pub fn is_host_address_readonly(&self) -> bool {
        self.host_address_readonly
    }

    /// 显式修改显示名称。
    pub fn set_name(&mut self, name: impl Into<String>) {
        self.name.set(sanitize_single_line(name.into()));
    }

    /// 显式修改主机地址（仅单选模式允许；多选模式返回只读保护错误）。
    pub fn set_host(&mut self, host: impl Into<String>) -> VaultResult<()> {
        if self.host_address_readonly {
            return Err(VaultError::InvalidState(
                "多选批量编辑模式下主机地址处于只读保护状态，禁止批量覆写".to_string(),
            ));
        }
        let cleaned = host.into().trim().to_string();
        validate_host(&cleaned)?;
        self.host.set(cleaned);
        Ok(())
    }

    /// 显式修改 RDP 端口号（拒绝 0 端口）。
    pub fn set_port(&mut self, port: u16) -> VaultResult<()> {
        if port == 0 {
            return Err(VaultError::Validation(
                owncore_protocol::ValidationError::InvalidPort,
            ));
        }
        self.port.set(port);
        Ok(())
    }

    /// 显式修改 Windows 域（空字符串自动归一化为 `None`）。
    pub fn set_domain(&mut self, domain: Option<String>) {
        let normalized = domain
            .map(sanitize_single_line)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.domain.set(normalized);
    }

    /// 显式修改登录用户名。
    pub fn set_username(&mut self, username: impl Into<String>) {
        self.username.set(sanitize_single_line(username.into()));
    }

    /// 显式修改 E2EE 登录密码（传入 `None` 或空串表示清空为连接时询问）。
    pub fn set_password(&mut self, password: Option<SensitiveString>) {
        let normalized = password.filter(|s| !s.is_empty());
        self.password.set(normalized);
    }

    /// 显式修改安全等级（日常快连 / 高敏强审批）。
    pub fn set_security_tier(&mut self, tier: SecurityTier) {
        self.security_tier.set(tier);
    }

    /// 显式修改所属分组（`None` 表示移动至未分组）。
    pub fn set_group_id(&mut self, group_id: Option<Uuid>) {
        self.group_id.set(group_id);
    }

    /// 显式修改彩色视觉标记（`None` 表示清除标记）。
    pub fn set_mark(&mut self, mark: Option<HostMark>) {
        self.mark.set(mark);
    }

    /// 显式修改标签集合。
    pub fn set_tags(&mut self, tags: Vec<String>) {
        let cleaned = tags
            .into_iter()
            .map(|t| sanitize_single_line(t).trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        self.tags.set(cleaned);
    }

    /// 显式修改备注内容。
    pub fn set_notes(&mut self, notes: impl Into<String>) {
        self.notes.set(notes.into());
    }

    /// 显式修改收藏置顶状态。
    pub fn set_favorite(&mut self, favorite: bool) {
        self.favorite.set(favorite);
    }

    /// 显式修改主机级代理绑定策略。
    pub fn set_proxy_override(&mut self, proxy: ProxyBinding) {
        self.proxy_override.set(proxy);
    }

    /// 显式修改单个自定义列字段值（传入空串表示清空该自定义列值）。
    pub fn set_custom_field(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let key = key.into();
        let value = sanitize_single_line(value.into());
        self.custom_fields
            .insert(key, BatchFieldState::Updated(value));
    }

    /// 返回本次编辑已被显式修改的字段总数。
    pub fn modified_field_count(&self) -> usize {
        let mut count = 0usize;
        for flag in [
            self.name.is_updated(),
            self.host.is_updated(),
            self.port.is_updated(),
            self.domain.is_updated(),
            self.username.is_updated(),
            self.password.is_updated(),
            self.security_tier.is_updated(),
            self.group_id.is_updated(),
            self.mark.is_updated(),
            self.tags.is_updated(),
            self.notes.is_updated(),
            self.favorite.is_updated(),
            self.proxy_override.is_updated(),
        ] {
            if flag {
                count += 1;
            }
        }
        count += self
            .custom_fields
            .values()
            .filter(|v| v.is_updated())
            .count();
        count += self.rdp_override.updated_field_count();
        count
    }

    /// 将所有被显式修改的字段安全应用到目标主机切片（未修改字段原封不动保留各自原值）。
    pub fn apply_to_hosts(&self, hosts: &mut [&mut HostEntry]) -> VaultResult<BatchEditSummary> {
        // 二次防御：即使调用方直接篡改公开字段 `self.host`，多选模式也绝不允许覆写主机地址。
        if self.host_address_readonly && self.host.is_updated() {
            return Err(VaultError::InvalidState(
                "多选批量编辑模式下主机地址处于只读保护状态，禁止批量覆写".to_string(),
            ));
        }

        if let Some(new_host) = self.host.pending_update() {
            validate_host(new_host)?;
        }
        if let Some(&new_port) = self.port.pending_update()
            && new_port == 0
        {
            return Err(VaultError::Validation(
                owncore_protocol::ValidationError::InvalidPort,
            ));
        }

        let modified_field_count = self.modified_field_count();
        let now = current_unix_secs();
        let mut updated_host_ids = Vec::with_capacity(hosts.len());

        if modified_field_count == 0 {
            return Ok(BatchEditSummary {
                updated_host_ids,
                modified_field_count: 0,
                password_updated: false,
            });
        }

        for host in hosts.iter_mut() {
            if let Some(v) = self.name.pending_update() {
                host.name = v.clone();
            }
            if let Some(v) = self.host.pending_update() {
                host.host = v.clone();
            }
            if let Some(&v) = self.port.pending_update() {
                host.port = v;
            }
            if let Some(v) = self.domain.pending_update() {
                host.domain = v.clone();
            }
            if let Some(v) = self.username.pending_update() {
                host.username = v.clone();
            }
            if let Some(&v) = self.security_tier.pending_update() {
                host.security_tier = v;
            }
            if let Some(&v) = self.group_id.pending_update() {
                host.group_id = v;
            }
            if let Some(&v) = self.mark.pending_update() {
                host.mark = v;
            }
            if let Some(v) = self.tags.pending_update() {
                host.tags = v.clone();
            }
            if let Some(v) = self.notes.pending_update() {
                host.notes = v.clone();
            }
            if let Some(&v) = self.favorite.pending_update() {
                host.favorite = v;
            }
            if let Some(&v) = self.proxy_override.pending_update() {
                host.proxy_override = v;
            }

            for (key, state) in &self.custom_fields {
                if let Some(val) = state.pending_update() {
                    if val.is_empty() {
                        host.custom_fields.remove(key);
                    } else {
                        host.custom_fields.insert(key.clone(), val.clone());
                    }
                }
            }

            self.rdp_override.apply_to(&mut host.rdp_override);
            host.updated_at = now;
            updated_host_ids.push(host.id);
        }

        Ok(BatchEditSummary {
            updated_host_ids,
            modified_field_count,
            password_updated: self.password.is_updated(),
        })
    }
}

fn sanitize_single_line(input: String) -> String {
    input.replace(['\r', '\n'], "")
}
