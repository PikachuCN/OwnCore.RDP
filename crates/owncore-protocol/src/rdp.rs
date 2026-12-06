//! 纯 Rust IronRDP 会话状态、输入事件、证书指纹与协议层群控/工作台布局模型。

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ErrorCode;
use crate::proxy::ProxyProfile;
use crate::vault::RdpOptions;

/// 协议层群控全局紧急熔断快捷键。
pub const DEFAULT_EMERGENCY_STOP_HOTKEY: &str = "Ctrl+Alt+Pause";

fn default_true() -> bool {
    true
}

fn default_tile_gap_px() -> i32 {
    4
}

fn default_emergency_hotkey() -> String {
    DEFAULT_EMERGENCY_STOP_HOTKEY.to_string()
}

/// 单个 RDP 会话生命周期状态。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RdpSessionState {
    /// 未连接或已正常断开。
    #[default]
    Disconnected,
    /// 等待手机端审批高敏主机连接票据。
    AwaitingApproval {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket_id: Option<String>,
    },
    /// 正在通过代理/直连与目标建立 TLS / CredSSP / RDP 会话。
    Connecting,
    /// 断线后正在执行指数退避自动重连。
    Reconnecting { attempt: u8, max_attempts: u8 },
    /// 已建立连接并持续接收图形帧更新。
    Connected { width: u16, height: u16 },
    /// 连接失败或因错误中止。
    Failed { code: ErrorCode, message: String },
}

impl RdpSessionState {
    /// 返回会话是否处于活跃或连接中状态。
    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::AwaitingApproval { .. }
                | Self::Connecting
                | Self::Reconnecting { .. }
                | Self::Connected { .. }
        )
    }

    /// 返回会话是否已连通。
    pub const fn is_connected(&self) -> bool {
        matches!(self, Self::Connected { .. })
    }
}

/// RDP 服务器 TLS 证书指纹元数据（用于 TOFU 首次确认与变更告警）。
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlsCertFingerprint {
    /// 标准化小写 64 位十六进制 SHA-256 指纹（无冒号）。
    pub sha256_hex: String,
    /// 证书主体 CN / SAN 摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// 证书颁发者摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// 生效起始时间（Unix 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<i64>,
    /// 失效截止时间（Unix 秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
}

impl TlsCertFingerprint {
    /// 标准化任意带冒号、空格或大写字母的 SHA-256 指纹为 64 位小写十六进制字符串。
    pub fn normalize_sha256(raw: &str) -> Option<String> {
        let stripped: String = raw
            .chars()
            .filter(|c| !matches!(c, ':' | ' ' | '-' | '\t'))
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(stripped)
        } else {
            None
        }
    }

    /// 格式化为每两字节冒号分隔的可读展示形式（大写十六进制）。
    pub fn formatted_colon_hex(&self) -> String {
        let upper = self.sha256_hex.to_ascii_uppercase();
        let bytes = upper.as_bytes();
        let mut out = String::with_capacity(bytes.len() + bytes.len() / 2);
        for (idx, chunk) in bytes.chunks(2).enumerate() {
            if idx > 0 {
                out.push(':');
            }
            if let Ok(part) = std::str::from_utf8(chunk) {
                out.push_str(part);
            }
        }
        out
    }

    /// 常量逻辑比对当前证书与钉扎指纹是否一致（自动兼容冒号与大小写差异）。
    pub fn matches_pinned(&self, pinned: &str) -> bool {
        match (
            Self::normalize_sha256(&self.sha256_hex),
            Self::normalize_sha256(pinned),
        ) {
            (Some(a), Some(b)) => a == b,
            _ => false,
        }
    }
}

/// 建立单个 RDP 会话所需的非敏感配置（RDP 密码由独立 `SecretString` 传入引擎）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSessionConfig {
    /// 客户端会话运行实例 ID。
    pub session_id: Uuid,
    /// 关联的保险库主机条目 ID（临时连接或纯手机 Vault 可为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<Uuid>,
    /// 标签页 / 监控墙标题。
    pub display_name: String,
    /// 目标主机地址（不含端口和方括号）。
    pub host: String,
    /// 目标端口。
    pub port: u16,
    /// 可选 Windows 域名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// 登录用户名。
    pub username: String,
    /// 合并全局与主机覆盖后的最终 RDP 连接参数。
    #[serde(default)]
    pub options: RdpOptions,
    /// 最终解析后的代理配置（`None` 表示直连）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyProfile>,
    /// 已钉扎的服务器 TLS 证书 SHA-256 指纹（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_cert_sha256: Option<String>,
    /// 若通过手机审批票据建立连接，关联票据 ID 以便回传会话状态。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_ticket_id: Option<String>,
}

/// 鼠标按键枚举。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

/// 常用远程系统组合键。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RdpKeyCombo {
    CtrlAltDel,
    WinR,
    WinL,
    WinD,
    WinE,
    WinX,
    AltTab,
    AltF4,
    CtrlShiftEsc,
    PrintScreen,
}

/// 协议层 RDP 输入事件（供单会话与群控广播器复用）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RdpInputEvent {
    /// 鼠标绝对像素移动。
    MouseMove { x: u16, y: u16 },
    /// 鼠标归一化比例坐标移动（范围 `0.0..=1.0`，用于异构分辨率群控）。
    MouseMoveRatio { rx: f64, ry: f64 },
    /// 鼠标按键按下/释放。
    MouseButton {
        button: MouseButton,
        pressed: bool,
        x: u16,
        y: u16,
    },
    /// 鼠标滚轮事件（`delta > 0` 向上/向右，`delta < 0` 向下/向左）。
    MouseWheel {
        horizontal: bool,
        delta: i16,
        x: u16,
        y: u16,
    },
    /// 物理扫描码键盘事件（PS/2 Set 1 扫描码 + 扩展键标志）。
    KeyScancode {
        scancode: u8,
        extended: bool,
        pressed: bool,
    },
    /// 协议层直接发送 Unicode 文本（彻底规避远端输入法状态差异）。
    UnicodeText { text: String },
    /// 协议层发送系统组合键（如 `Ctrl+Alt+Del`、`Win+R`）。
    KeyCombo { combo: RdpKeyCombo },
    /// 释放所有修饰键（窗口失焦或触发群控紧急熔断时调用）。
    ReleaseAllModifiers,
}

/// 协议层群控鼠标坐标映射策略。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BroadcastCoordinateMode {
    /// 按主控与受控桌面分辨率比例归一化映射（默认，支持异构分辨率）。
    #[default]
    Ratio,
    /// 像素 1:1 绝对坐标映射。
    Pixel1to1,
}

/// 协议层群控运行状态快照。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastState {
    /// 群控广播是否处于激活状态。
    #[serde(default)]
    pub active: bool,
    /// 当前主控会话 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub master_session_id: Option<Uuid>,
    /// 受控从属会话 ID 列表。
    #[serde(default)]
    pub target_session_ids: Vec<Uuid>,
    /// 临时静默暂停接收广播的受控会话 ID 列表。
    #[serde(default)]
    pub paused_session_ids: Vec<Uuid>,
    /// 鼠标坐标映射模式。
    #[serde(default)]
    pub coordinate_mode: BroadcastCoordinateMode,
    /// 是否广播鼠标事件。
    #[serde(default = "default_true")]
    pub broadcast_mouse: bool,
    /// 是否广播键盘扫描码与文本事件。
    #[serde(default = "default_true")]
    pub broadcast_keyboard: bool,
    /// 全局紧急熔断快捷键描述（固定 `Ctrl+Alt+Pause`）。
    #[serde(default = "default_emergency_hotkey")]
    pub emergency_stop_hotkey: String,
}

impl Default for BroadcastState {
    fn default() -> Self {
        Self {
            active: false,
            master_session_id: None,
            target_session_ids: Vec::new(),
            paused_session_ids: Vec::new(),
            coordinate_mode: BroadcastCoordinateMode::Ratio,
            broadcast_mouse: true,
            broadcast_keyboard: true,
            emergency_stop_hotkey: default_emergency_hotkey(),
        }
    }
}

/// 多会话工作台主布局模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceLayoutMode {
    /// 标签页模式（默认）。
    #[default]
    Tabs,
    /// 自适应实时网格监控墙。
    GridWall,
    /// 多显示器独立窗口拆出模式。
    PopoutWindows,
}

/// 拆出窗口自动排列算法模式。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowArrangeMode {
    #[default]
    Grid,
    Horizontal,
    Vertical,
    Cascade,
    /// 方格微窗网格：最大化单格正方形边长并均匀排布。
    SquareGrid,
    /// 1 主大窗 + 小方窗带布局。
    FocusAndStrip,
}

/// 拆出窗口批量排列扩展参数（支持边缘预留、间隙、自动锁分辨率与紧凑微窗切换）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArrangeOptions {
    pub mode: WindowArrangeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitor_index: Option<usize>,
    #[serde(default)]
    pub reserve_top_px: i32,
    #[serde(default)]
    pub reserve_bottom_px: i32,
    #[serde(default = "default_tile_gap_px")]
    pub tile_gap_px: i32,
    #[serde(default = "default_true")]
    pub lock_resolution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable_compact_chrome: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_session_id: Option<Uuid>,
}

impl Default for ArrangeOptions {
    fn default() -> Self {
        Self::new(WindowArrangeMode::default())
    }
}

impl ArrangeOptions {
    /// 以指定排列模式及默认安全选项构造 [`ArrangeOptions`]。
    pub const fn new(mode: WindowArrangeMode) -> Self {
        Self {
            mode,
            monitor_index: None,
            reserve_top_px: 0,
            reserve_bottom_px: 0,
            tile_gap_px: 4,
            lock_resolution: true,
            enable_compact_chrome: None,
            focus_session_id: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_cert_fingerprint_normalization_and_matching() {
        let raw = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let normalized = TlsCertFingerprint::normalize_sha256(raw).expect("valid sha256");
        assert_eq!(normalized.len(), 64);

        let cert = TlsCertFingerprint {
            sha256_hex: normalized.clone(),
            subject: Some("CN=WIN-SRV01".to_string()),
            issuer: Some("CN=WIN-SRV01".to_string()),
            not_before: Some(1_700_000_000),
            not_after: Some(1_800_000_000),
        };
        assert!(cert.matches_pinned(raw));
        assert!(cert.matches_pinned(&normalized));
        assert!(!cert.matches_pinned(&"0".repeat(64)));
        assert_eq!(cert.formatted_colon_hex(), raw);
        assert!(TlsCertFingerprint::normalize_sha256("too-short").is_none());
    }

    #[test]
    fn rdp_input_events_and_session_models_roundtrip() {
        let events = vec![
            RdpInputEvent::MouseMove { x: 640, y: 360 },
            RdpInputEvent::MouseMoveRatio { rx: 0.5, ry: 0.25 },
            RdpInputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
                x: 640,
                y: 360,
            },
            RdpInputEvent::MouseWheel {
                horizontal: false,
                delta: -120,
                x: 640,
                y: 360,
            },
            RdpInputEvent::KeyScancode {
                scancode: 0x1e,
                extended: false,
                pressed: true,
            },
            RdpInputEvent::UnicodeText {
                text: "测试中文输入 OwnCore".to_string(),
            },
            RdpInputEvent::KeyCombo {
                combo: RdpKeyCombo::CtrlAltDel,
            },
            RdpInputEvent::ReleaseAllModifiers,
        ];

        for ev in events {
            let json = serde_json::to_string(&ev).expect("serialize RdpInputEvent");
            let back: RdpInputEvent =
                serde_json::from_str(&json).expect("deserialize RdpInputEvent");
            assert_eq!(back, ev);
        }

        let state = RdpSessionState::Connected {
            width: 1920,
            height: 1080,
        };
        assert!(state.is_active());
        assert!(state.is_connected());

        let cfg = RdpSessionConfig {
            session_id: Uuid::from_u128(100),
            host_id: Some(Uuid::from_u128(200)),
            display_name: "核心节点".to_string(),
            host: "10.0.0.8".to_string(),
            port: 3389,
            domain: Some("PROD".to_string()),
            username: "ops".to_string(),
            options: RdpOptions::default(),
            proxy: None,
            pinned_cert_sha256: Some("a".repeat(64)),
            approval_ticket_id: Some("ticket_abc123".to_string()),
        };
        let cfg_json = serde_json::to_string(&cfg).expect("serialize RdpSessionConfig");
        let cfg_back: RdpSessionConfig =
            serde_json::from_str(&cfg_json).expect("deserialize RdpSessionConfig");
        assert_eq!(cfg_back, cfg);

        let bcast = BroadcastState {
            active: true,
            master_session_id: Some(Uuid::from_u128(100)),
            target_session_ids: vec![Uuid::from_u128(101), Uuid::from_u128(102)],
            paused_session_ids: vec![Uuid::from_u128(102)],
            coordinate_mode: BroadcastCoordinateMode::Ratio,
            broadcast_mouse: true,
            broadcast_keyboard: true,
            emergency_stop_hotkey: DEFAULT_EMERGENCY_STOP_HOTKEY.to_string(),
        };
        let bcast_json = serde_json::to_string(&bcast).expect("serialize BroadcastState");
        let bcast_back: BroadcastState =
            serde_json::from_str(&bcast_json).expect("deserialize BroadcastState");
        assert_eq!(bcast_back, bcast);

        assert_eq!(WorkspaceLayoutMode::default(), WorkspaceLayoutMode::Tabs);
        assert_eq!(WindowArrangeMode::default(), WindowArrangeMode::Grid);

        for (mode, expected) in [
            (WindowArrangeMode::Grid, "\"grid\""),
            (WindowArrangeMode::Horizontal, "\"horizontal\""),
            (WindowArrangeMode::Vertical, "\"vertical\""),
            (WindowArrangeMode::Cascade, "\"cascade\""),
            (WindowArrangeMode::SquareGrid, "\"square_grid\""),
            (WindowArrangeMode::FocusAndStrip, "\"focus_and_strip\""),
        ] {
            let encoded = serde_json::to_string(&mode).expect("serialize WindowArrangeMode");
            assert_eq!(encoded, expected);
            let decoded: WindowArrangeMode =
                serde_json::from_str(&encoded).expect("deserialize WindowArrangeMode");
            assert_eq!(decoded, mode);
        }

        let def_arrange = ArrangeOptions::default();
        assert_eq!(def_arrange.mode, WindowArrangeMode::Grid);
        assert_eq!(def_arrange.monitor_index, None);
        assert_eq!(def_arrange.reserve_top_px, 0);
        assert_eq!(def_arrange.reserve_bottom_px, 0);
        assert_eq!(def_arrange.tile_gap_px, 4);
        assert!(def_arrange.lock_resolution);
        assert_eq!(def_arrange.enable_compact_chrome, None);
        assert_eq!(def_arrange.focus_session_id, None);

        let partial_arrange: ArrangeOptions =
            serde_json::from_str(r#"{"mode":"square_grid"}"#).expect("deserialize partial arrange");
        assert_eq!(
            partial_arrange,
            ArrangeOptions::new(WindowArrangeMode::SquareGrid)
        );

        let full_arrange = ArrangeOptions {
            mode: WindowArrangeMode::FocusAndStrip,
            monitor_index: Some(1),
            reserve_top_px: 52,
            reserve_bottom_px: 0,
            tile_gap_px: 6,
            lock_resolution: true,
            enable_compact_chrome: Some(true),
            focus_session_id: Some(Uuid::from_u128(300)),
        };
        let arrange_json = serde_json::to_string(&full_arrange).expect("serialize ArrangeOptions");
        let arrange_back: ArrangeOptions =
            serde_json::from_str(&arrange_json).expect("deserialize ArrangeOptions");
        assert_eq!(arrange_back, full_arrange);
    }
}
