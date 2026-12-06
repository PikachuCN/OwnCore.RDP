//! 原生 Win32 协议/窗口层「群控」广播控制器与 `mstscax.dll` 内部输入句柄定位转发器。
//!
//! 核心能力：
//! - **精确查找 `mstscax.dll` 输入句柄**：[`find_mstscax_input_hwnd`] 定位 ActiveX 内部
//!   `UIMainClass -> UIContainerClass -> IHWindowClass` 窗口句柄（同时兼容中间容器层），并严格校验句柄有效性；
//! - **异构分辨率突破（`BroadcastCoordinateMode::Ratio`）**：将主控鼠标事件 `(x, y)` 转换为归一化比例
//!   `(x / (master_w - 1), y / (master_h - 1))`，再映射至各受控机的独立 `(slave_w, slave_h)`；
//! - **精确对齐（`BroadcastCoordinateMode::Pixel1to1`）**：同分辨率像素 1:1 透传并按受控边界安全钳制；
//! - **全事件原生转发**：[`dispatch_input_to_hwnd`] 向受控 `IHWindowClass` 发送鼠标移动/点击/滚轮、
//!   物理扫描码/虚键、Unicode 文本（`WM_CHAR` 与可选剪贴板辅助粘贴）及组合键；
//! - **动态成员控制与全局紧急熔断（`Ctrl+Alt+Pause`）**：触发瞬间立即停止群控、重置修饰键状态、
//!   向全部活跃会话发送 [`RdpInputEvent::ReleaseAllModifiers`] 防止卡键并广播 [`BroadcastStatusEvent::EmergencyStopped`]。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use owncore_protocol::{
    BroadcastCoordinateMode, BroadcastState, DEFAULT_EMERGENCY_STOP_HOTKEY, RdpInputEvent,
    RdpKeyCombo,
};
use parking_lot::RwLock;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::RdpError;
use crate::backend::RdpBackend;
use crate::input::{EmergencyStopDetector, map_ratio_to_pixels, pixels_to_ratio};

/// 群控广播目标抽象 Trait（生产由 [`RdpBackend`] 自动实现，单测可直接注入轻量 Mock）。
#[async_trait]
pub trait BroadcastTarget: Send + Sync {
    /// 将单条协议/窗口层输入事件投递给目标会话。
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError>;

    /// 返回目标会话当前输入区或桌面分辨率 `(width, height)`。
    fn desktop_dimensions(&self) -> (u16, u16);
}

#[async_trait]
impl<T: RdpBackend + ?Sized> BroadcastTarget for T {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        RdpBackend::send_input(self, event).await
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        RdpBackend::desktop_dimensions(self)
    }
}

/// 面向原生 Win32 宿主窗口句柄的轻量群控广播目标封装（自动实时定位 `IHWindowClass`）。
#[derive(Clone, Copy, Debug)]
pub struct NativeHwndBroadcastTarget {
    host_hwnd: isize,
    fallback_dimensions: (u16, u16),
}

impl NativeHwndBroadcastTarget {
    /// 基于原生 RDP 宿主顶层窗口句柄构造群控目标。
    #[must_use]
    pub const fn new(host_hwnd: isize, fallback_dimensions: (u16, u16)) -> Self {
        Self {
            host_hwnd,
            fallback_dimensions,
        }
    }

    /// 返回绑定的顶层宿主窗口句柄。
    #[must_use]
    pub const fn host_hwnd(&self) -> isize {
        self.host_hwnd
    }
}

#[async_trait]
impl BroadcastTarget for NativeHwndBroadcastTarget {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        let ih_hwnd = find_mstscax_input_hwnd(self.host_hwnd).ok_or(RdpError::NotConnected)?;
        dispatch_input_to_hwnd(ih_hwnd, &event, self.fallback_dimensions)
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        find_mstscax_input_hwnd(self.host_hwnd)
            .and_then(get_hwnd_client_dimensions)
            .unwrap_or(self.fallback_dimensions)
    }
}

/// 群控广播状态与熔断通知事件。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BroadcastStatusEvent {
    /// 群控配置或成员状态已更新。
    StateChanged(BroadcastState),
    /// 触发全局紧急熔断（`Ctrl+Alt+Pause` 或手动急停），已立即中止广播并释放全部修饰键。
    EmergencyStopped { reason: String },
    /// 某受控会话投递失败（不阻断其余受控会话继续接收广播）。
    TargetDispatchFailed { session_id: Uuid, error: String },
}

/// 单次广播分发的并发投递统计报告。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BroadcastDispatchReport {
    /// 成功投递的会话数量。
    pub delivered_count: usize,
    /// 因单机临时静默而跳过的受控会话数量。
    pub skipped_paused_count: usize,
    /// 投递失败的 `(session_id, error_message)` 列表。
    pub failed: Vec<(Uuid, String)>,
    /// 本次事件是否触发了 `Ctrl+Alt+Pause` 紧急熔断。
    pub emergency_stopped: bool,
}

struct RegisteredSession {
    target: Arc<dyn BroadcastTarget>,
    override_dimensions: Option<(u16, u16)>,
}

impl RegisteredSession {
    fn dimensions(&self) -> (u16, u16) {
        self.override_dimensions
            .unwrap_or_else(|| self.target.desktop_dimensions())
    }
}

struct ControllerState {
    active: bool,
    master_session_id: Option<Uuid>,
    target_order: Vec<Uuid>,
    paused_targets: HashSet<Uuid>,
    coordinate_mode: BroadcastCoordinateMode,
    broadcast_mouse: bool,
    broadcast_keyboard: bool,
    sessions: HashMap<Uuid, RegisteredSession>,
    detector: EmergencyStopDetector,
}

impl ControllerState {
    fn snapshot(&self) -> BroadcastState {
        let mut paused_ids: Vec<Uuid> = self
            .target_order
            .iter()
            .copied()
            .filter(|id| self.paused_targets.contains(id))
            .collect();
        paused_ids.sort();

        BroadcastState {
            active: self.active,
            master_session_id: self.master_session_id,
            target_session_ids: self.target_order.clone(),
            paused_session_ids: paused_ids,
            coordinate_mode: self.coordinate_mode,
            broadcast_mouse: self.broadcast_mouse,
            broadcast_keyboard: self.broadcast_keyboard,
            emergency_stop_hotkey: DEFAULT_EMERGENCY_STOP_HOTKEY.to_owned(),
        }
    }
}

/// 协议/窗口层群控广播控制器（线程安全，支持多任务并发访问）。
pub struct BroadcastController {
    inner: RwLock<ControllerState>,
    event_tx: broadcast::Sender<BroadcastStatusEvent>,
}

impl Default for BroadcastController {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for BroadcastController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BroadcastController")
            .field("state", &self.state())
            .finish()
    }
}

impl BroadcastController {
    /// 创建默认关闭的群控广播控制器（默认 `Ratio` 异构分辨率归一化映射）。
    #[must_use]
    pub fn new() -> Self {
        let (event_tx, _) = broadcast::channel(64);
        Self {
            inner: RwLock::new(ControllerState {
                active: false,
                master_session_id: None,
                target_order: Vec::new(),
                paused_targets: HashSet::new(),
                coordinate_mode: BroadcastCoordinateMode::Ratio,
                broadcast_mouse: true,
                broadcast_keyboard: true,
                sessions: HashMap::new(),
                detector: EmergencyStopDetector::default(),
            }),
            event_tx,
        }
    }

    /// 订阅群控状态变更与紧急熔断事件流。
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<BroadcastStatusEvent> {
        self.event_tx.subscribe()
    }

    /// 返回当前协议层 [`BroadcastState`] 快照。
    #[must_use]
    pub fn state(&self) -> BroadcastState {
        self.inner.read().snapshot()
    }

    /// 注册一个可参与群控的会话（可作为主控或受控节点）。
    pub fn register_session(
        &self,
        session_id: Uuid,
        target: Arc<dyn BroadcastTarget>,
        explicit_dimensions: Option<(u16, u16)>,
    ) {
        let mut guard = self.inner.write();
        guard.sessions.insert(
            session_id,
            RegisteredSession {
                target,
                override_dimensions: explicit_dimensions,
            },
        );
    }

    /// 更新指定会话的最新输入区或桌面分辨率（在动态调整分辨率或缩放后调用）。
    pub fn update_session_dimensions(&self, session_id: Uuid, width: u16, height: u16) {
        if let Some(entry) = self.inner.write().sessions.get_mut(&session_id) {
            entry.override_dimensions = Some((width, height));
        }
    }

    /// 注销已断开的会话，若为主控会话则自动停止群控。
    pub fn unregister_session(&self, session_id: Uuid) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.sessions.remove(&session_id);
            guard.target_order.retain(|id| *id != session_id);
            guard.paused_targets.remove(&session_id);
            if guard.master_session_id == Some(session_id) {
                guard.master_session_id = None;
                guard.active = false;
                guard.detector.reset();
            }
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 启动群控广播：指定主控会话 ID 与受控会话 ID 集合（自动去重并排除主控自身）。
    pub fn start(
        &self,
        master_session_id: Uuid,
        target_session_ids: Vec<Uuid>,
    ) -> Result<(), RdpError> {
        let snapshot = {
            let mut guard = self.inner.write();
            if !guard.sessions.contains_key(&master_session_id) {
                return Err(RdpError::SessionNotFound(master_session_id));
            }
            let mut deduped = Vec::new();
            for id in target_session_ids {
                if id != master_session_id
                    && guard.sessions.contains_key(&id)
                    && !deduped.contains(&id)
                {
                    deduped.push(id);
                }
            }
            guard.master_session_id = Some(master_session_id);
            guard.paused_targets.retain(|id| deduped.contains(id));
            guard.target_order = deduped;
            guard.active = true;
            guard.detector.reset();
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
        Ok(())
    }

    /// 正常停止群控广播。
    pub fn stop(&self) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.active = false;
            guard.detector.reset();
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 动态新增一台受控会话到当前群控集合（不可与主控相同）。
    pub fn add_target(&self, session_id: Uuid) -> Result<(), RdpError> {
        let snapshot = {
            let mut guard = self.inner.write();
            if !guard.sessions.contains_key(&session_id) {
                return Err(RdpError::SessionNotFound(session_id));
            }
            if guard.master_session_id == Some(session_id) {
                return Err(RdpError::InvalidConfig(
                    "不能将当前主控会话同时加入受控广播集合".to_owned(),
                ));
            }
            if !guard.target_order.contains(&session_id) {
                guard.target_order.push(session_id);
            }
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
        Ok(())
    }

    /// 动态移除一台受控会话。
    pub fn remove_target(&self, session_id: Uuid) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.target_order.retain(|id| *id != session_id);
            guard.paused_targets.remove(&session_id);
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 设置单台受控会话临时静默/恢复（静默期间跳过该机广播而不移出列表）。
    pub fn set_target_paused(&self, session_id: Uuid, paused: bool) -> bool {
        let (found, snapshot) = {
            let mut guard = self.inner.write();
            if !guard.target_order.contains(&session_id) {
                return false;
            }
            if paused {
                guard.paused_targets.insert(session_id);
            } else {
                guard.paused_targets.remove(&session_id);
            }
            (true, guard.snapshot())
        };
        if found {
            let _ = self
                .event_tx
                .send(BroadcastStatusEvent::StateChanged(snapshot));
        }
        found
    }

    /// 切换鼠标坐标映射策略（`Ratio` 异构分辨率比例映射 / `Pixel1to1` 绝对像素映射）。
    pub fn set_coordinate_mode(&self, mode: BroadcastCoordinateMode) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.coordinate_mode = mode;
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 独立开关鼠标事件广播。
    pub fn set_broadcast_mouse(&self, enabled: bool) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.broadcast_mouse = enabled;
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 独立开关键盘与文本事件广播。
    pub fn set_broadcast_keyboard(&self, enabled: bool) {
        let snapshot = {
            let mut guard = self.inner.write();
            guard.broadcast_keyboard = enabled;
            guard.snapshot()
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
    }

    /// 同步计算需要立即熔断释放修饰键的会话列表，并置状态为关闭（供 STA 消息泵无阻塞调用）。
    pub(crate) fn trigger_emergency_stop_sync(&self, reason: impl Into<String>) -> Vec<Uuid> {
        let reason_str = reason.into();
        let (affected_ids, snapshot) = {
            let mut guard = self.inner.write();
            guard.active = false;
            guard.detector.reset();
            let mut ids = Vec::new();
            if let Some(master_id) = guard.master_session_id {
                ids.push(master_id);
            }
            for &id in &guard.target_order {
                if !guard.paused_targets.contains(&id) {
                    ids.push(id);
                }
            }
            (ids, guard.snapshot())
        };
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::EmergencyStopped { reason: reason_str });
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));
        affected_ids
    }

    /// 同步为主控原生事件计算所有未静默受控目标的映射事件（供 STA 消息泵零延迟直接转发）。
    pub(crate) fn plan_slave_events_sync(
        &self,
        master_dims_override: Option<(u16, u16)>,
        event: &RdpInputEvent,
    ) -> Vec<(Uuid, RdpInputEvent)> {
        let guard = self.inner.read();
        if !guard.active {
            return Vec::new();
        }
        let Some(master_id) = guard.master_session_id else {
            return Vec::new();
        };
        let is_mouse = is_mouse_event(event);
        let is_keyboard = is_keyboard_event(event);
        if (is_mouse && !guard.broadcast_mouse) || (is_keyboard && !guard.broadcast_keyboard) {
            return Vec::new();
        }

        let master_dims = master_dims_override.unwrap_or_else(|| {
            guard
                .sessions
                .get(&master_id)
                .map_or((0, 0), RegisteredSession::dimensions)
        });

        let mut planned = Vec::with_capacity(guard.target_order.len());
        for &slave_id in &guard.target_order {
            if guard.paused_targets.contains(&slave_id) {
                continue;
            }
            if let Some(slave_entry) = guard.sessions.get(&slave_id) {
                let slave_dims = slave_entry.dimensions();
                let mapped =
                    map_event_for_target(event, guard.coordinate_mode, master_dims, slave_dims);
                planned.push((slave_id, mapped));
            }
        }
        planned
    }

    /// 触发全局紧急熔断：立即停止群控，并发向主控与全部活跃受控会话下发 `ReleaseAllModifiers` 防止卡键。
    pub async fn emergency_stop(&self, reason: impl Into<String>) -> BroadcastDispatchReport {
        let reason_str = reason.into();
        let (release_targets, snapshot) = {
            let mut guard = self.inner.write();
            guard.active = false;
            guard.detector.reset();
            let mut targets = Vec::new();
            if let Some(master_id) = guard.master_session_id
                && let Some(entry) = guard.sessions.get(&master_id)
            {
                targets.push((master_id, Arc::clone(&entry.target)));
            }
            for &id in &guard.target_order {
                if !guard.paused_targets.contains(&id)
                    && let Some(entry) = guard.sessions.get(&id)
                {
                    targets.push((id, Arc::clone(&entry.target)));
                }
            }
            (targets, guard.snapshot())
        };

        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::EmergencyStopped { reason: reason_str });
        let _ = self
            .event_tx
            .send(BroadcastStatusEvent::StateChanged(snapshot));

        let mut report = self
            .fanout_dispatch(
                release_targets
                    .into_iter()
                    .map(|(id, target)| (id, target, RdpInputEvent::ReleaseAllModifiers))
                    .collect(),
            )
            .await;
        report.emergency_stopped = true;
        report
    }

    /// 供窗口层全局热键钩子直接调用的 `Ctrl+Alt+Pause` 熔断入口。
    pub async fn handle_global_hotkey_pause(&self, ctrl_held: bool, alt_held: bool) -> bool {
        if ctrl_held && alt_held && self.inner.read().active {
            let _ = self
                .emergency_stop("触发 Ctrl+Alt+Pause 全局紧急熔断")
                .await;
            return true;
        }
        false
    }

    /// 处理源自**主控会话**的一条协议/窗口层输入事件：
    /// 1. 首先通过 `Ctrl+Alt+Pause` 熔断检测器——命中则立即熔断且绝不下发 Pause；
    /// 2. 按 `Ratio` / `Pixel1to1` 坐标策略与鼠键开关为每台未静默受控机生成映射事件；
    /// 3. 并发投递至主控（若 `include_master == true`）及所有未静默受控会话。
    pub async fn dispatch_from_master(
        &self,
        event: RdpInputEvent,
        include_master: bool,
    ) -> BroadcastDispatchReport {
        // 1. 先检查紧急熔断组合键
        let triggered_emergency = {
            let mut guard = self.inner.write();
            guard.active && guard.detector.observe(&event)
        };
        if triggered_emergency {
            return self
                .emergency_stop("检测到主控输入 Ctrl+Alt+Pause，已紧急中止群控广播")
                .await;
        }

        // 2. 收集本轮并发投递任务（在短读锁内完成全部坐标映射与目标快照）
        let (jobs, skipped_paused_count) = {
            let guard = self.inner.read();
            let mut jobs: Vec<(Uuid, Arc<dyn BroadcastTarget>, RdpInputEvent)> = Vec::new();
            let mut skipped_paused = 0usize;

            let Some(master_id) = guard.master_session_id else {
                return BroadcastDispatchReport::default();
            };
            let master_dims = guard
                .sessions
                .get(&master_id)
                .map_or((0, 0), RegisteredSession::dimensions);

            if include_master && let Some(master_entry) = guard.sessions.get(&master_id) {
                jobs.push((master_id, Arc::clone(&master_entry.target), event.clone()));
            }

            if guard.active {
                let is_mouse = is_mouse_event(&event);
                let is_keyboard = is_keyboard_event(&event);
                let should_forward = (!is_mouse || guard.broadcast_mouse)
                    && (!is_keyboard || guard.broadcast_keyboard);

                if should_forward {
                    for &slave_id in &guard.target_order {
                        if guard.paused_targets.contains(&slave_id) {
                            skipped_paused += 1;
                            continue;
                        }
                        if let Some(slave_entry) = guard.sessions.get(&slave_id) {
                            let slave_dims = slave_entry.dimensions();
                            let mapped = map_event_for_target(
                                &event,
                                guard.coordinate_mode,
                                master_dims,
                                slave_dims,
                            );
                            jobs.push((slave_id, Arc::clone(&slave_entry.target), mapped));
                        }
                    }
                }
            }

            (jobs, skipped_paused)
        };

        let mut report = self.fanout_dispatch(jobs).await;
        report.skipped_paused_count = skipped_paused_count;
        report
    }

    /// 并发向主控（可选）及全部活跃未静默受控会话群发 Unicode 文本（绕过各目标机输入法差异）。
    pub async fn broadcast_unicode_text(
        &self,
        text: String,
        include_master: bool,
    ) -> BroadcastDispatchReport {
        self.dispatch_from_master(RdpInputEvent::UnicodeText { text }, include_master)
            .await
    }

    /// 并发向主控（可选）及全部活跃未静默受控会话群发系统组合键（如 `Ctrl+Alt+Del` / `Win+R`）。
    pub async fn broadcast_key_combo(
        &self,
        combo: RdpKeyCombo,
        include_master: bool,
    ) -> BroadcastDispatchReport {
        self.dispatch_from_master(RdpInputEvent::KeyCombo { combo }, include_master)
            .await
    }

    async fn fanout_dispatch(
        &self,
        jobs: Vec<(Uuid, Arc<dyn BroadcastTarget>, RdpInputEvent)>,
    ) -> BroadcastDispatchReport {
        let mut join_set = JoinSet::new();
        for (session_id, target, event) in jobs {
            join_set.spawn(async move {
                let res = target.send_broadcast_input(event).await;
                (session_id, res)
            });
        }

        let mut report = BroadcastDispatchReport::default();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((_, Ok(()))) => {
                    report.delivered_count += 1;
                }
                Ok((session_id, Err(err))) => {
                    let msg = err.to_string();
                    let _ = self
                        .event_tx
                        .send(BroadcastStatusEvent::TargetDispatchFailed {
                            session_id,
                            error: msg.clone(),
                        });
                    report.failed.push((session_id, msg));
                }
                Err(join_err) => {
                    report
                        .failed
                        .push((Uuid::nil(), format!("群控分发任务异常中止: {join_err}")));
                }
            }
        }
        report
    }
}

/// 按群控坐标映射模式（`Ratio` 归一化比例 / `Pixel1to1` 像素对齐）为单台受控机转换鼠标事件。
#[must_use]
pub fn map_event_for_target(
    event: &RdpInputEvent,
    mode: BroadcastCoordinateMode,
    master_dims: (u16, u16),
    target_dims: (u16, u16),
) -> RdpInputEvent {
    let (mw, mh) = master_dims;
    let (tw, th) = target_dims;

    let map_xy = |x: u16, y: u16| -> (u16, u16) {
        if tw == 0 || th == 0 {
            return (x, y);
        }
        match mode {
            BroadcastCoordinateMode::Ratio => {
                if mw <= 1 || mh <= 1 {
                    return (x.min(tw - 1), y.min(th - 1));
                }
                let (rx, ry) = pixels_to_ratio(x, y, mw, mh);
                map_ratio_to_pixels(rx, ry, tw, th)
            }
            BroadcastCoordinateMode::Pixel1to1 => (x.min(tw - 1), y.min(th - 1)),
        }
    };

    match event {
        RdpInputEvent::MouseMove { x, y } => {
            let (nx, ny) = map_xy(*x, *y);
            RdpInputEvent::MouseMove { x: nx, y: ny }
        }
        RdpInputEvent::MouseMoveRatio { rx, ry } => {
            if tw == 0 || th == 0 {
                RdpInputEvent::MouseMoveRatio { rx: *rx, ry: *ry }
            } else {
                let (nx, ny) = map_ratio_to_pixels(*rx, *ry, tw, th);
                RdpInputEvent::MouseMove { x: nx, y: ny }
            }
        }
        RdpInputEvent::MouseButton {
            button,
            pressed,
            x,
            y,
        } => {
            let (nx, ny) = map_xy(*x, *y);
            RdpInputEvent::MouseButton {
                button: *button,
                pressed: *pressed,
                x: nx,
                y: ny,
            }
        }
        RdpInputEvent::MouseWheel {
            horizontal,
            delta,
            x,
            y,
        } => {
            let (nx, ny) = map_xy(*x, *y);
            RdpInputEvent::MouseWheel {
                horizontal: *horizontal,
                delta: *delta,
                x: nx,
                y: ny,
            }
        }
        other => other.clone(),
    }
}

const fn is_mouse_event(event: &RdpInputEvent) -> bool {
    matches!(
        event,
        RdpInputEvent::MouseMove { .. }
            | RdpInputEvent::MouseMoveRatio { .. }
            | RdpInputEvent::MouseButton { .. }
            | RdpInputEvent::MouseWheel { .. }
    )
}

const fn is_keyboard_event(event: &RdpInputEvent) -> bool {
    matches!(
        event,
        RdpInputEvent::KeyScancode { .. }
            | RdpInputEvent::UnicodeText { .. }
            | RdpInputEvent::KeyCombo { .. }
    )
}

// ============================================================================
// Windows 原生 `mstscax.dll` 输入句柄定位与窗口层消息转发
// ============================================================================

#[cfg(windows)]
mod win32_input {
    use std::ffi::c_void;
    use std::ptr::{copy_nonoverlapping, null};

    use owncore_protocol::{MouseButton, RdpInputEvent};

    use crate::RdpError;
    use crate::input::{
        ALL_MODIFIER_SCANCODES, key_combo_scancodes, map_ratio_to_pixels, pack_key_lparam,
        pack_point_lparam, scancode, scancode_to_vk,
    };

    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_CHAR: u32 = 0x0102;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;

    const WM_MOUSEMOVE: u32 = 0x0200;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONDOWN: u32 = 0x0204;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_MBUTTONDOWN: u32 = 0x0207;
    const WM_MBUTTONUP: u32 = 0x0208;
    const WM_MOUSEWHEEL: u32 = 0x020A;
    const WM_XBUTTONDOWN: u32 = 0x020B;
    const WM_XBUTTONUP: u32 = 0x020C;
    const WM_MOUSEHWHEEL: u32 = 0x020E;

    const MK_LBUTTON: usize = 0x0001;
    const MK_RBUTTON: usize = 0x0002;
    const MK_MBUTTON: usize = 0x0010;
    const MK_XBUTTON1: usize = 0x0020;
    const MK_XBUTTON2: usize = 0x0040;
    const XBUTTON1: usize = 0x0001;
    const XBUTTON2: usize = 0x0002;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;

    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: isize) -> i32;
        fn FindWindowExW(
            hwnd_parent: isize,
            hwnd_child_after: isize,
            lpsz_class: *const u16,
            lpsz_window: *const u16,
        ) -> isize;
        fn EnumChildWindows(
            hwnd_parent: isize,
            lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn GetClassNameW(hwnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn GetClientRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
        fn ClientToScreen(hwnd: isize, lp_point: *mut Point) -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: isize) -> isize;
        fn CloseClipboard() -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> isize;
        fn GlobalLock(h_mem: isize) -> *mut c_void;
        fn GlobalUnlock(h_mem: isize) -> i32;
        fn GlobalFree(h_mem: isize) -> isize;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn find_direct_chain(parent: isize) -> Option<isize> {
        let ui_main_cls = to_wide_null("UIMainClass");
        let ui_container_cls = to_wide_null("UIContainerClass");
        let ih_cls = to_wide_null("IHWindowClass");

        // SAFETY: 类名均为合法 NUL 结尾 UTF-16 字符串。
        let ui_main = unsafe { FindWindowExW(parent, 0, ui_main_cls.as_ptr(), null()) };
        if ui_main == 0 {
            return None;
        }
        let ui_container = unsafe { FindWindowExW(ui_main, 0, ui_container_cls.as_ptr(), null()) };
        if ui_container == 0 {
            return None;
        }
        let ih = unsafe { FindWindowExW(ui_container, 0, ih_cls.as_ptr(), null()) };
        if ih != 0 && unsafe { IsWindow(ih) } != 0 {
            Some(ih)
        } else {
            None
        }
    }

    /// 查找 `mstscax.dll` ActiveX 内部输入接收窗口句柄：`UIMainClass -> UIContainerClass -> IHWindowClass`。
    ///
    /// 先走直系 3 级 `FindWindowExW`，若宿主与 `UIMainClass` 间存在中间容器（如 `TscShellContainerClass`）
    /// 则自动枚举子窗口回退定位，全程严格校验 `IsWindow`。
    #[must_use]
    pub fn find_mstscax_input_hwnd(host_hwnd: isize) -> Option<isize> {
        if host_hwnd == 0 {
            return None;
        }
        // SAFETY: `IsWindow` 安全校验任意句柄有效性。
        if unsafe { IsWindow(host_hwnd) } == 0 {
            return None;
        }

        if let Some(ih) = find_direct_chain(host_hwnd) {
            return Some(ih);
        }

        struct SearchState {
            found_ih: isize,
        }

        unsafe extern "system" fn enum_child_proc(hwnd: isize, l_param: isize) -> i32 {
            // SAFETY: `l_param` 指向栈上 `SearchState`。
            let state = unsafe { &mut *(l_param as *mut SearchState) };
            let mut buf = [0u16; 64];
            // SAFETY: 缓冲区长度与 `n_max_count` 一致。
            let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if len <= 0 {
                return 1;
            }
            let name = String::from_utf16_lossy(&buf[..len as usize]);
            if name == "UIMainClass" {
                let ui_container_cls = to_wide_null("UIContainerClass");
                let ih_cls = to_wide_null("IHWindowClass");
                // SAFETY: 有效子窗口句柄。
                let ui_container =
                    unsafe { FindWindowExW(hwnd, 0, ui_container_cls.as_ptr(), null()) };
                if ui_container != 0 {
                    let ih = unsafe { FindWindowExW(ui_container, 0, ih_cls.as_ptr(), null()) };
                    if ih != 0 && unsafe { IsWindow(ih) } != 0 {
                        state.found_ih = ih;
                        return 0;
                    }
                }
            } else if name == "IHWindowClass" && unsafe { IsWindow(hwnd) } != 0 {
                state.found_ih = hwnd;
                return 0;
            }
            1
        }

        let mut state = SearchState { found_ih: 0 };
        // SAFETY: `EnumChildWindows` 同步完成前 `state` 始终有效。
        unsafe {
            let _ = EnumChildWindows(
                host_hwnd,
                enum_child_proc,
                (&mut state as *mut SearchState) as isize,
            );
        }
        if state.found_ih != 0 && unsafe { IsWindow(state.found_ih) } != 0 {
            Some(state.found_ih)
        } else {
            None
        }
    }

    /// 安全查询指定 HWND 的客户区尺寸 `(width, height)`；句柄无效或宽高为 0 时返回 `None`。
    #[must_use]
    pub fn get_hwnd_client_dimensions(hwnd: isize) -> Option<(u16, u16)> {
        if hwnd == 0 || unsafe { IsWindow(hwnd) } == 0 {
            return None;
        }
        let mut r = Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        // SAFETY: `r` 为有效栈结构体。
        if unsafe { GetClientRect(hwnd, &mut r) } == 0 {
            return None;
        }
        let w = (r.right - r.left).max(0);
        let h = (r.bottom - r.top).max(0);
        if w == 0 || h == 0 {
            return None;
        }
        Some((
            w.min(i32::from(u16::MAX)) as u16,
            h.min(i32::from(u16::MAX)) as u16,
        ))
    }

    fn post_msg(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> Result<(), RdpError> {
        // SAFETY: `PostMessageW` 异步入队，无跨线程同步死锁风险。
        let ok = unsafe { PostMessageW(hwnd, msg, w_param, l_param) };
        if ok == 0 {
            return Err(RdpError::Window(format!(
                "向原生 RDP 窗口投递输入消息 0x{msg:04X} 失败"
            )));
        }
        Ok(())
    }

    fn post_scancode_key(
        hwnd: isize,
        code: u8,
        extended: bool,
        pressed: bool,
    ) -> Result<(), RdpError> {
        let vk = scancode_to_vk(code, extended);
        if vk == 0 {
            return Ok(());
        }
        let is_alt = vk == 0xA4 || vk == 0xA5 || vk == 0x12;
        let msg = match (is_alt, pressed) {
            (true, true) => WM_SYSKEYDOWN,
            (true, false) => WM_SYSKEYUP,
            (false, true) => WM_KEYDOWN,
            (false, false) => WM_KEYUP,
        };
        let l_param = pack_key_lparam(code, extended, pressed);
        post_msg(hwnd, msg, vk as usize, l_param)
    }

    /// 向 `mstscax.dll` 内部 `IHWindowClass` 句柄投递单条协议/窗口层输入事件。
    pub fn dispatch_input_to_hwnd(
        ih_hwnd: isize,
        event: &RdpInputEvent,
        fallback_dims: (u16, u16),
    ) -> Result<(), RdpError> {
        if ih_hwnd == 0 || unsafe { IsWindow(ih_hwnd) } == 0 {
            return Err(RdpError::NotConnected);
        }

        let (cw, ch) = get_hwnd_client_dimensions(ih_hwnd).unwrap_or(fallback_dims);

        match event {
            RdpInputEvent::MouseMove { x, y } => {
                post_msg(
                    ih_hwnd,
                    WM_MOUSEMOVE,
                    0,
                    pack_point_lparam(i32::from(*x), i32::from(*y)),
                )?;
            }
            RdpInputEvent::MouseMoveRatio { rx, ry } => {
                let (x, y) = map_ratio_to_pixels(*rx, *ry, cw, ch);
                post_msg(
                    ih_hwnd,
                    WM_MOUSEMOVE,
                    0,
                    pack_point_lparam(i32::from(x), i32::from(y)),
                )?;
            }
            RdpInputEvent::MouseButton {
                button,
                pressed,
                x,
                y,
            } => {
                let lp = pack_point_lparam(i32::from(*x), i32::from(*y));
                if *pressed {
                    let _ = post_msg(ih_hwnd, WM_MOUSEMOVE, 0, lp);
                }
                let (msg, wp) = match (button, *pressed) {
                    (MouseButton::Left, true) => (WM_LBUTTONDOWN, MK_LBUTTON),
                    (MouseButton::Left, false) => (WM_LBUTTONUP, 0),
                    (MouseButton::Right, true) => (WM_RBUTTONDOWN, MK_RBUTTON),
                    (MouseButton::Right, false) => (WM_RBUTTONUP, 0),
                    (MouseButton::Middle, true) => (WM_MBUTTONDOWN, MK_MBUTTON),
                    (MouseButton::Middle, false) => (WM_MBUTTONUP, 0),
                    (MouseButton::X1, true) => (WM_XBUTTONDOWN, (XBUTTON1 << 16) | MK_XBUTTON1),
                    (MouseButton::X1, false) => (WM_XBUTTONUP, XBUTTON1 << 16),
                    (MouseButton::X2, true) => (WM_XBUTTONDOWN, (XBUTTON2 << 16) | MK_XBUTTON2),
                    (MouseButton::X2, false) => (WM_XBUTTONUP, XBUTTON2 << 16),
                };
                post_msg(ih_hwnd, msg, wp, lp)?;
            }
            RdpInputEvent::MouseWheel {
                horizontal,
                delta,
                x,
                y,
            } => {
                if *delta == 0 {
                    return Ok(());
                }
                let mut pt = Point {
                    x: i32::from(*x),
                    y: i32::from(*y),
                };
                // Win32 WM_MOUSEWHEEL / WM_MOUSEHWHEEL 要求 lParam 为屏幕坐标
                // SAFETY: `ih_hwnd` 已通过 `IsWindow` 校验。
                unsafe {
                    let _ = ClientToScreen(ih_hwnd, &mut pt);
                }
                let msg = if *horizontal {
                    WM_MOUSEHWHEEL
                } else {
                    WM_MOUSEWHEEL
                };
                let wp = ((*delta as u16) as usize) << 16;
                post_msg(ih_hwnd, msg, wp, pack_point_lparam(pt.x, pt.y))?;
            }
            RdpInputEvent::KeyScancode {
                scancode: code,
                extended,
                pressed,
            } => {
                post_scancode_key(ih_hwnd, *code, *extended, *pressed)?;
            }
            RdpInputEvent::UnicodeText { text } => {
                let mut utf16_buf = [0u16; 2];
                for ch in text.chars() {
                    if ch == '\r' {
                        continue;
                    }
                    if ch == '\n' {
                        post_scancode_key(ih_hwnd, scancode::RETURN, false, true)?;
                        post_scancode_key(ih_hwnd, scancode::RETURN, false, false)?;
                        continue;
                    }
                    for unit in ch.encode_utf16(&mut utf16_buf).iter().copied() {
                        post_msg(ih_hwnd, WM_CHAR, usize::from(unit), 1)?;
                    }
                }
            }
            RdpInputEvent::KeyCombo { combo } => {
                let keys = key_combo_scancodes(*combo);
                for &(code, ext) in keys {
                    post_scancode_key(ih_hwnd, code, ext, true)?;
                }
                for &(code, ext) in keys.iter().rev() {
                    post_scancode_key(ih_hwnd, code, ext, false)?;
                }
            }
            RdpInputEvent::ReleaseAllModifiers => {
                for &(code, ext) in &ALL_MODIFIER_SCANCODES {
                    let _ = post_scancode_key(ih_hwnd, code, ext, false);
                }
            }
        }
        Ok(())
    }

    /// 将 UTF-8 文本写入 Windows 系统剪贴板（`CF_UNICODETEXT`），供大段文本粘贴或剪贴板同步使用。
    pub fn set_system_clipboard_unicode(text: &str) -> Result<(), RdpError> {
        let mut utf16: Vec<u16> = Vec::with_capacity(text.len() + 1);
        let mut prev_cr = false;
        for ch in text.chars() {
            if ch == '\n' && !prev_cr {
                utf16.push(u16::from(b'\r'));
            }
            let mut buf = [0u16; 2];
            utf16.extend_from_slice(ch.encode_utf16(&mut buf));
            prev_cr = ch == '\r';
        }
        utf16.push(0);

        let byte_len = utf16.len() * std::mem::size_of::<u16>();
        // SAFETY: 标准 Win32 剪贴板写入流程。
        unsafe {
            if OpenClipboard(0) == 0 {
                return Err(RdpError::Window("无法打开系统剪贴板".to_owned()));
            }
            let _ = EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem == 0 {
                let _ = CloseClipboard();
                return Err(RdpError::Window("为剪贴板分配全局内存失败".to_owned()));
            }
            let dst = GlobalLock(hmem);
            if dst.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err(RdpError::Window("锁定剪贴板全局内存失败".to_owned()));
            }
            copy_nonoverlapping(utf16.as_ptr().cast::<u8>(), dst.cast::<u8>(), byte_len);
            let _ = GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, hmem) == 0 {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return Err(RdpError::Window(
                    "写入 CF_UNICODETEXT 剪贴板数据失败".to_owned(),
                ));
            }
            let _ = CloseClipboard();
        }
        Ok(())
    }

    /// 剪贴板辅助方式向受控原生 RDP 窗口粘贴大段 Unicode 文本（写入剪贴板后发送 `Ctrl+V`）。
    pub fn dispatch_unicode_via_clipboard(ih_hwnd: isize, text: &str) -> Result<(), RdpError> {
        if ih_hwnd == 0 || unsafe { IsWindow(ih_hwnd) } == 0 {
            return Err(RdpError::NotConnected);
        }
        set_system_clipboard_unicode(text)?;
        const SC_V: u8 = 0x2F;
        post_scancode_key(ih_hwnd, scancode::L_CTRL, false, true)?;
        post_scancode_key(ih_hwnd, SC_V, false, true)?;
        post_scancode_key(ih_hwnd, SC_V, false, false)?;
        post_scancode_key(ih_hwnd, scancode::L_CTRL, false, false)?;
        Ok(())
    }
}

#[cfg(windows)]
pub use win32_input::{
    dispatch_input_to_hwnd, dispatch_unicode_via_clipboard, find_mstscax_input_hwnd,
    get_hwnd_client_dimensions, set_system_clipboard_unicode,
};

#[cfg(not(windows))]
/// 非 Windows 平台占位句柄定位（返回 `None`）。
#[must_use]
pub const fn find_mstscax_input_hwnd(_host_hwnd: isize) -> Option<isize> {
    None
}

#[cfg(not(windows))]
/// 非 Windows 平台占位客户区尺寸查询（返回 `None`）。
#[must_use]
pub const fn get_hwnd_client_dimensions(_hwnd: isize) -> Option<(u16, u16)> {
    None
}

#[cfg(not(windows))]
/// 非 Windows 平台占位输入转发（返回不支持平台错误）。
pub fn dispatch_input_to_hwnd(
    _ih_hwnd: isize,
    _event: &RdpInputEvent,
    _fallback_dims: (u16, u16),
) -> Result<(), RdpError> {
    Err(RdpError::UnsupportedPlatform)
}
