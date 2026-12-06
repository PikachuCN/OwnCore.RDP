//! 协议层「群控」广播控制器（Master -> Slaves 异构分辨率归一化坐标映射、并发广播与 `Ctrl+Alt+Pause` 紧急熔断）。
//!
//! 核心能力：
//! - **异构分辨率突破（`BroadcastCoordinateMode::Ratio`）**：将主控鼠标事件 `(x, y)` 转换为归一化比例
//!   `(x / (master_w - 1), y / (master_h - 1))`，再映射至各受控机的独立 `(slave_w, slave_h)`；
//! - **精确对齐（`BroadcastCoordinateMode::Pixel1to1`）**：同分辨率像素 1:1 透传并按受控边界安全钳制；
//! - **动态成员控制**：支持随时增删受控会话、单机临时静默/恢复及独立开关鼠标/键盘广播；
//! - **批量文本与组合键直发**：并发向全部活跃受控机发送 `UnicodeText` 与系统组合键（`Ctrl+Alt+Del` / `Win+R` 等）；
//! - **全局紧急熔断（`Ctrl+Alt+Pause`）**：触发瞬间立即停止群控、重置修饰键状态、向全部会话发送
//!   [`RdpInputEvent::ReleaseAllModifiers`] 防止卡键并广播 [`BroadcastStatusEvent::EmergencyStopped`]。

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
    /// 将单条协议层输入事件投递给目标会话。
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError>;

    /// 返回目标会话当前桌面分辨率 `(width, height)`。
    fn desktop_dimensions(&self) -> (u16, u16);
}

#[async_trait]
impl<T: RdpBackend + ?Sized> BroadcastTarget for T {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        self.send_input(event).await
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        self.framebuffer().dimensions()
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

/// 协议层群控广播控制器（线程安全，支持多任务并发访问）。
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

    /// 更新指定会话的最新桌面分辨率（在动态调整分辨率后调用）。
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

    /// 处理源自**主控会话**的一条协议层输入事件：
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
