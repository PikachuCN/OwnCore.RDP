//! `owncore-rdp` 原生 `mstscax.dll` 引擎全功能单元与集成测试：
//! - 真机 Windows COM ActiveX 探针（[`probe_mstscax_com`]：加载、`EnableCredSspSupport`、
//!   `AuthenticationLevel=2`、位图缓存归零、4 项 `IMsRdpClientNonScriptable5` 回读为 0 与 `IMsRdpExtendedSettings`）；
//! - 一次性本地回环代理隧道（直连绕过、内存双工流双向转发、单次接入后关闭监听防抢连、accept 超时、即时中止释放端口）；
//! - 协议/窗口层群控广播（`Ratio` 异构分辨率映射、`Pixel1to1` 钳制、单机静默、并发容错隔离、
//!   `Ctrl+Alt+Pause` 与 `Ctrl+Alt+Break` 紧急熔断、`find_mstscax_input_hwnd` / `dispatch_input_to_hwnd` 无效句柄安全）；
//! - `ZoomSettingsAccess` 状态机与失败回滚、网络/音频/DPI 映射、多屏二分法自适应平铺与 [`NativeSessionManager`] 生命周期。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use owncore_crypto::SecretString;
use owncore_protocol::{
    AUTO_DPI_SCALE_FACTOR, ArrangeOptions, AudioRedirectionMode, BroadcastCoordinateMode,
    ErrorCode, KeyboardHookMode, MouseButton, NetworkSpeedProfile, ProxyAuth, ProxyKind,
    ProxyProfile, RdpDisplayMode, RdpInputEvent, RdpKeyCombo, RdpOptions, RdpScaleMode,
    RdpSessionConfig, RdpSessionState, WindowArrangeMode, WindowPosition,
};
use owncore_proxy::{BoxedAsyncStream, ProxyDialer, ProxyError, TransportDialer};
use owncore_rdp::{
    BatchDisplayUpdate, BroadcastController, BroadcastStatusEvent, BroadcastTarget,
    COMPACT_CHROME_HEADER_LOGICAL_HEIGHT, CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH,
    CONNECTION_BAR_COMPACT_THRESHOLD_LOGICAL_WIDTH, CONNECTION_BAR_LOGICAL_HEIGHT,
    CONNECTION_BAR_MAX_LOGICAL_WIDTH, CONNECTION_BAR_MIN_LOGICAL_WIDTH, DisplayLayoutInput,
    DynamicResizeAction, E_UNEXPECTED, LoopbackTunnel, NativeSessionManager, NativeSessionSnapshot,
    RdpBackend, RdpConnectRequest, RdpError, RdpEvent, ResolvedEndpoint, ScreenRect,
    TunnelAcceptor, ZoomSettingsAccess, apply_work_area_reservation, apply_zoom_mode,
    compute_arrange_rects, compute_aspect_fit_rect, compute_connection_bar_dimensions,
    compute_focus_and_strip_rects, compute_focus_zoom_rect, compute_initial_window_geometry,
    compute_square_grid_rects, current_zoom_mode, derive_display_mode, disconnect_reason_message,
    dispatch_input_to_hwnd, dpi_to_desktop_scale_factor, enumerate_monitors,
    find_mstscax_input_hwnd, format_resolution_short_tag, get_hwnd_client_dimensions,
    is_connection_bar_compact, is_valid_zoom_level, is_vk_emergency_stop, key_combo_scancodes,
    map_audio_mode, map_keyboard_hook_mode, map_network_profile, next_dpi_cycle_step,
    next_mode_cycle_step, normalize_desktop_scale_factor, normalize_rdp_dimensions,
    pack_key_lparam, pack_point_lparam, plan_display_layout, probe_mstscax_com, resolve_endpoint,
    resolve_endpoint_with_timeout, scancode, scancode_to_vk, unpack_key_lparam,
    unpack_point_lparam, validate_session_config,
};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use uuid::Uuid;

// ============================================================================
// 1. Windows 真实系统 mstscax.dll COM ActiveX 零残留探针测试
// ============================================================================

#[cfg(windows)]
#[test]
fn mstscax_com_probe_verifies_nla_auth_level_and_zero_credential_storage() {
    let report = probe_mstscax_com().expect("真实系统 mstscax.dll COM 探针必须通过");
    assert!(report.nla_enabled, "EnableCredSspSupport 必须启用");
    assert_eq!(
        report.authentication_level, 2,
        "AuthenticationLevel 必须锁定为 2（原生证书验证弹窗）"
    );
    assert!(
        !report.public_mode,
        "PublicMode 须为 false 以允许 Windows 原生证书记忆"
    );
    assert!(
        report.disk_bitmap_cache_disabled,
        "位图持久缓存与活动缓存必须全为 0"
    );
    assert!(
        report.credential_restrictions_verified,
        "IMsRdpClientNonScriptable5 4 项凭据限制必须全部回读为 0"
    );
    assert!(
        report.extended_settings_verified,
        "IMsRdpExtendedSettings DesktopScaleFactor / DeviceScaleFactor 必须回读一致"
    );
}

// ============================================================================
// 2. 一次性本地回环代理隧道测试（直连绕过、内存双工流、单次接入关闭、超时与中止）
// ============================================================================

#[tokio::test]
async fn tunnel_direct_mode_bypasses_loopback_listener() {
    let dialer = ProxyDialer::new();
    let ep_none = resolve_endpoint(&dialer, None, "10.20.30.40", 3389)
        .await
        .expect("direct none");
    assert!(!ep_none.is_tunneled());
    assert_eq!(ep_none.connect_host(), "10.20.30.40");
    assert_eq!(ep_none.connect_port(), 3389);
    assert!(matches!(ep_none, ResolvedEndpoint::Direct { .. }));

    let direct_profile = ProxyProfile {
        id: Uuid::new_v4(),
        name: "直连".to_owned(),
        kind: ProxyKind::Direct,
        host: String::new(),
        port: 0,
        auth: ProxyAuth::None,
        ssh_auth: None,
        ssh_host_key_sha256: None,
        remote_dns: true,
        use_tls: false,
        connect_timeout_ms: 5000,
        notes: String::new(),
        updated_at: 0,
    };
    let ep_direct = resolve_endpoint(&dialer, Some(&direct_profile), "rdp.corp.local", 3390)
        .await
        .expect("direct profile");
    assert!(!ep_direct.is_tunneled());
    assert_eq!(ep_direct.connect_host(), "rdp.corp.local");
    assert_eq!(ep_direct.connect_port(), 3390);
}

struct MemoryDuplexAcceptor {
    incoming: tokio::sync::oneshot::Receiver<BoxedAsyncStream>,
    dropped: Arc<AtomicBool>,
}

impl Drop for MemoryDuplexAcceptor {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[async_trait]
impl TunnelAcceptor for MemoryDuplexAcceptor {
    async fn accept_one(self: Box<Self>) -> std::io::Result<BoxedAsyncStream> {
        let mut this = self;
        let rx = std::mem::replace(&mut this.incoming, tokio::sync::oneshot::channel().1);
        rx.await.map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "memory duplex acceptor closed",
            )
        })
    }
}

#[tokio::test]
async fn loopback_tunnel_memory_duplex_forwards_bidirectionally_is_one_shot_and_aborts_on_close() {
    let (upstream_client, mut upstream_server) = tokio::io::duplex(4096);
    let (mut local_client, local_accepted) = tokio::io::duplex(4096);
    let (accept_tx, accept_rx) = tokio::sync::oneshot::channel::<BoxedAsyncStream>();
    let acceptor_dropped = Arc::new(AtomicBool::new(false));

    let acceptor = Box::new(MemoryDuplexAcceptor {
        incoming: accept_rx,
        dropped: Arc::clone(&acceptor_dropped),
    });
    let fake_addr: std::net::SocketAddr = "127.0.0.1:41234".parse().expect("addr");
    let tunnel = LoopbackTunnel::start_with_acceptor(
        fake_addr,
        acceptor,
        Box::pin(upstream_client),
        Duration::from_secs(5),
    );
    assert_eq!(tunnel.host(), "127.0.0.1");
    assert_eq!(tunnel.port(), 41234);
    assert!(!tunnel.is_closed());

    // 模拟上游 RDP 服务端响应并保持连接直到本地关闭
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let n = upstream_server.read(&mut buf).await.expect("read upstream");
        assert_eq!(&buf[..n], b"OWNCORE-RDP-HELLO");
        upstream_server
            .write_all(b"SERVER-ACK-OK")
            .await
            .expect("write upstream");
        upstream_server.flush().await.expect("flush upstream");
        let mut rest = [0u8; 16];
        let _ = upstream_server.read(&mut rest).await;
    });

    // 投递首个本地接入流
    assert!(accept_tx.send(Box::pin(local_accepted)).is_ok());

    local_client
        .write_all(b"OWNCORE-RDP-HELLO")
        .await
        .expect("write local");
    let mut reply = [0u8; 32];
    let n = local_client.read(&mut reply).await.expect("read local");
    assert_eq!(&reply[..n], b"SERVER-ACK-OK");

    // 接入首个连接后接入器（监听器）必须已被立即销毁（严格一次性）
    assert!(
        acceptor_dropped.load(Ordering::SeqCst),
        "一次性隧道接入首个连接后必须立即销毁监听器"
    );

    // 主动关闭隧道，转发任务必须立即中止并向本地/上游发出 EOF
    tunnel.close();
    assert!(tunnel.is_closed());
    let eof_res = tokio::time::timeout(Duration::from_secs(2), async {
        let mut tail = [0u8; 8];
        local_client.read(&mut tail).await
    })
    .await
    .expect("tunnel close should promptly terminate local stream");
    assert!(matches!(eof_res, Ok(0) | Err(_)));
    let _ = tokio::time::timeout(Duration::from_secs(2), echo_task).await;
}

#[tokio::test]
async fn loopback_tunnel_closes_listener_after_accept_timeout() {
    let (upstream_client, _upstream_server) = tokio::io::duplex(1024);
    let tunnel =
        LoopbackTunnel::start_with_stream(Box::pin(upstream_client), Duration::from_millis(120))
            .await
            .expect("start timed tunnel");
    let addr = tunnel.local_addr();

    tokio::time::sleep(Duration::from_millis(260)).await;
    assert!(
        tunnel.is_closed(),
        "超过 accept 超时后隧道必须自动关闭并释放端口"
    );
    assert!(
        TcpStream::connect(addr).await.is_err(),
        "超时关闭后端口不得再接受连接"
    );
}

struct MockHttpProxyTransport;

#[async_trait]
impl TransportDialer for MockHttpProxyTransport {
    async fn connect_transport(
        &self,
        _host: &str,
        _port: u16,
        _timeout: Duration,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let (client, mut proxy_server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut req_buf = [0u8; 256];
            if let Ok(n) = proxy_server.read(&mut req_buf).await
                && n > 0
            {
                let _ = proxy_server
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let mut payload = [0u8; 32];
                if let Ok(m) = proxy_server.read(&mut payload).await
                    && m > 0
                {
                    let _ = proxy_server.write_all(&payload[..m]).await;
                }
            }
        });
        Ok(Box::pin(client))
    }
}

#[tokio::test]
async fn resolve_endpoint_dials_proxy_and_bridges_via_loopback_tunnel() {
    let dialer = ProxyDialer::new().with_transport(Arc::new(MockHttpProxyTransport));
    let proxy = ProxyProfile {
        id: Uuid::new_v4(),
        name: "HTTP 测试代理".to_owned(),
        kind: ProxyKind::HttpConnect,
        host: "proxy.internal".to_owned(),
        port: 8080,
        auth: ProxyAuth::None,
        ssh_auth: None,
        ssh_host_key_sha256: None,
        remote_dns: true,
        use_tls: false,
        connect_timeout_ms: 3000,
        notes: String::new(),
        updated_at: 0,
    };

    let ep = resolve_endpoint_with_timeout(
        &dialer,
        Some(&proxy),
        "10.0.0.55",
        3389,
        Duration::from_secs(5),
    )
    .await
    .expect("resolve proxied endpoint");

    assert!(ep.is_tunneled());
    assert_eq!(ep.connect_host(), "127.0.0.1");
    let port = ep.connect_port();
    assert!(port > 0);

    // 在允许本地回环 TCP 建连的环境执行端到端真回环校验 + 二次接入拒绝验证；
    // 若运行在禁止出站 connect 的受限沙箱（WSAEACCES），验证隧道句柄正常关闭释放即可。
    match TcpStream::connect(("127.0.0.1", port)).await {
        Ok(mut local) => {
            local.write_all(b"PING-VIA-HTTP").await.expect("write");
            let mut echoed = [0u8; 32];
            let n = local.read(&mut echoed).await.expect("read");
            assert_eq!(&echoed[..n], b"PING-VIA-HTTP");
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                TcpStream::connect(("127.0.0.1", port)).await.is_err(),
                "一次性回环隧道在首个连接后必须拒绝二次接入"
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            // 受限沙箱拦截了 TCP connect；双向转发与单次关闭已由内存双工测试完整覆盖
        }
        Err(err) => panic!("unexpected loopback connect failure: {err}"),
    }

    let tunnel = ep.into_tunnel().expect("tunneled endpoint owns tunnel");
    tunnel.close();
    assert!(tunnel.is_closed());
}

// ============================================================================
// 3. BroadcastController 群控坐标映射、单机静默、熔断与句柄安全测试
// ============================================================================

struct MockBroadcastSession {
    dims: (u16, u16),
    received: Mutex<Vec<RdpInputEvent>>,
    fail_on_send: AtomicBool,
}

impl MockBroadcastSession {
    fn new(width: u16, height: u16) -> Arc<Self> {
        Arc::new(Self {
            dims: (width, height),
            received: Mutex::new(Vec::new()),
            fail_on_send: AtomicBool::new(false),
        })
    }

    fn events(&self) -> Vec<RdpInputEvent> {
        self.received.lock().clone()
    }

    fn clear(&self) {
        self.received.lock().clear();
    }
}

#[async_trait]
impl BroadcastTarget for MockBroadcastSession {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        if self.fail_on_send.load(Ordering::SeqCst) {
            return Err(RdpError::NotConnected);
        }
        self.received.lock().push(event);
        Ok(())
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        self.dims
    }
}

#[tokio::test]
async fn broadcast_ratio_pixel1to1_mute_and_emergency_stop_ctrl_alt_pause() {
    let controller = BroadcastController::new();
    let mut events_rx = controller.subscribe_events();

    let id_master = Uuid::from_u128(1);
    let id_slave_hd = Uuid::from_u128(2);
    let id_slave_2k = Uuid::from_u128(3);
    let id_slave_4k = Uuid::from_u128(4);

    let master = MockBroadcastSession::new(1920, 1080);
    let slave_hd = MockBroadcastSession::new(1280, 720);
    let slave_2k = MockBroadcastSession::new(2560, 1440);
    let slave_4k = MockBroadcastSession::new(3840, 2160);

    controller.register_session(id_master, master.clone(), None);
    controller.register_session(id_slave_hd, slave_hd.clone(), None);
    controller.register_session(id_slave_2k, slave_2k.clone(), None);
    controller.register_session(id_slave_4k, slave_4k.clone(), None);

    controller
        .start(id_master, vec![id_slave_hd, id_slave_2k, id_slave_4k])
        .expect("start broadcast");

    // 1. Ratio 模式（异构分辨率）：主控 1920x1080 右下角 (1919, 1079)
    let rep = controller
        .dispatch_from_master(
            RdpInputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
                x: 1919,
                y: 1079,
            },
            true,
        )
        .await;
    assert_eq!(rep.delivered_count, 4);
    assert_eq!(rep.skipped_paused_count, 0);
    assert!(!rep.emergency_stopped);

    assert_eq!(
        slave_hd.events()[0],
        RdpInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
            x: 1279,
            y: 719,
        }
    );
    assert_eq!(
        slave_2k.events()[0],
        RdpInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
            x: 2559,
            y: 1439,
        }
    );
    assert_eq!(
        slave_4k.events()[0],
        RdpInputEvent::MouseButton {
            button: MouseButton::Left,
            pressed: true,
            x: 3839,
            y: 2159,
        }
    );

    // 2. Pixel1to1 模式 + 对 slave_2k 开启单机静默
    master.clear();
    slave_hd.clear();
    slave_2k.clear();
    slave_4k.clear();

    controller.set_coordinate_mode(BroadcastCoordinateMode::Pixel1to1);
    assert!(controller.set_target_paused(id_slave_2k, true));

    let rep2 = controller
        .dispatch_from_master(RdpInputEvent::MouseMove { x: 1500, y: 900 }, true)
        .await;
    assert_eq!(rep2.delivered_count, 3);
    assert_eq!(rep2.skipped_paused_count, 1);
    assert_eq!(
        slave_hd.events(),
        vec![RdpInputEvent::MouseMove { x: 1279, y: 719 }]
    );
    assert!(slave_2k.events().is_empty());
    assert_eq!(
        slave_4k.events(),
        vec![RdpInputEvent::MouseMove { x: 1500, y: 900 }]
    );

    // 3. 批量群发 Unicode 中文文本
    slave_hd.clear();
    slave_4k.clear();
    let txt_rep = controller
        .broadcast_unicode_text("系统部署完成".to_owned(), false)
        .await;
    assert_eq!(txt_rep.delivered_count, 2);
    assert_eq!(
        slave_hd.events(),
        vec![RdpInputEvent::UnicodeText {
            text: "系统部署完成".to_owned()
        }]
    );

    // 4. Ctrl+Alt+Pause 全局紧急熔断
    master.clear();
    slave_hd.clear();
    slave_4k.clear();

    let _ = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::L_CTRL,
                extended: false,
                pressed: true,
            },
            true,
        )
        .await;
    let _ = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::L_ALT,
                extended: false,
                pressed: true,
            },
            true,
        )
        .await;

    let stop_rep = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::PAUSE,
                extended: false,
                pressed: true,
            },
            true,
        )
        .await;
    assert!(stop_rep.emergency_stopped);
    assert!(!controller.state().active);

    for target in [&master, &slave_hd, &slave_4k] {
        let evs = target.events();
        assert!(
            !evs.iter().any(|e| matches!(
                e,
                RdpInputEvent::KeyScancode {
                    scancode: scancode::PAUSE,
                    ..
                }
            )),
            "Pause 熔断按键严禁穿透转发"
        );
        assert_eq!(evs.last(), Some(&RdpInputEvent::ReleaseAllModifiers));
    }

    let mut saw_emergency = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, BroadcastStatusEvent::EmergencyStopped { .. }) {
            saw_emergency = true;
            break;
        }
    }
    assert!(saw_emergency);
}

#[tokio::test]
async fn broadcast_isolates_failing_targets_and_handles_ctrl_alt_break() {
    let controller = BroadcastController::new();
    let master_id = Uuid::new_v4();
    let master = MockBroadcastSession::new(1920, 1080);
    controller.register_session(master_id, master, None);

    let mut target_ids = Vec::new();
    let mut targets = Vec::new();
    for idx in 0..5 {
        let id = Uuid::new_v4();
        let sess = MockBroadcastSession::new(1280, 720);
        if idx == 1 {
            sess.fail_on_send.store(true, Ordering::SeqCst);
        }
        controller.register_session(id, sess.clone(), None);
        target_ids.push(id);
        targets.push(sess);
    }

    controller.start(master_id, target_ids).expect("start");
    let report = controller
        .broadcast_key_combo(RdpKeyCombo::WinR, false)
        .await;
    assert_eq!(report.delivered_count, 4);
    assert_eq!(report.failed.len(), 1);

    // 验证扩展 Ctrl+Break (0x46 extended=true) 同样触发熔断
    let _ = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::R_CTRL,
                extended: true,
                pressed: true,
            },
            false,
        )
        .await;
    let _ = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::R_ALT,
                extended: true,
                pressed: true,
            },
            false,
        )
        .await;
    let stop = controller
        .dispatch_from_master(
            RdpInputEvent::KeyScancode {
                scancode: scancode::CTRL_BREAK,
                extended: true,
                pressed: true,
            },
            false,
        )
        .await;
    assert!(stop.emergency_stopped);
    assert!(!controller.state().active);
}

#[test]
fn native_hwnd_lookup_and_dispatch_reject_null_or_invalid_handles_safely() {
    assert_eq!(find_mstscax_input_hwnd(0), None);
    assert_eq!(find_mstscax_input_hwnd(0x7FFF_DEAD), None);
    assert_eq!(get_hwnd_client_dimensions(0), None);
    assert_eq!(get_hwnd_client_dimensions(0x7FFF_DEAD), None);

    let err_zero =
        dispatch_input_to_hwnd(0, &RdpInputEvent::MouseMove { x: 100, y: 200 }, (1280, 720))
            .expect_err("null hwnd must fail");
    assert!(matches!(err_zero, RdpError::NotConnected));

    let err_invalid = dispatch_input_to_hwnd(
        0x7FFF_DEAD,
        &RdpInputEvent::UnicodeText {
            text: "测试".to_owned(),
        },
        (1280, 720),
    )
    .expect_err("invalid hwnd must fail safely");
    assert!(matches!(err_invalid, RdpError::NotConnected));
}

#[test]
fn input_lparam_packing_scancodes_and_emergency_vk_detection() {
    let lp_down = pack_key_lparam(scancode::DELETE, true, true);
    assert_eq!(unpack_key_lparam(lp_down), (scancode::DELETE, true));
    assert_eq!((lp_down as u32) >> 30, 0);

    let lp_up = pack_key_lparam(scancode::L_CTRL, false, false);
    assert_eq!(unpack_key_lparam(lp_up), (scancode::L_CTRL, false));
    assert_eq!((lp_up as u32) >> 30, 0b11);

    let pt_lp = pack_point_lparam(1234, 567);
    assert_eq!(unpack_point_lparam(pt_lp), (1234, 567));
    let neg_lp = pack_point_lparam(-20, -45);
    assert_eq!(unpack_point_lparam(neg_lp), (-20, -45));

    assert_eq!(scancode_to_vk(scancode::L_WIN, true), 0x5B);
    assert_eq!(scancode_to_vk(scancode::DELETE, true), 0x2E);
    assert_eq!(scancode_to_vk(scancode::PAUSE, false), 0x13);
    assert_eq!(key_combo_scancodes(RdpKeyCombo::CtrlAltDel).len(), 3);

    assert!(is_vk_emergency_stop(0x13, true, true));
    assert!(is_vk_emergency_stop(0x03, true, true));
    assert!(!is_vk_emergency_stop(0x13, true, false));
    assert!(!is_vk_emergency_stop(0x41, true, true));
}

// ============================================================================
// 4. mstscax 参数映射、Zoom 状态机与失败回滚测试
// ============================================================================

struct MockZoomAccess {
    smart: bool,
    zoom: u16,
    fail_on_set_zoom: Option<u16>,
    writes: Vec<String>,
}

impl ZoomSettingsAccess for MockZoomAccess {
    fn smart_sizing(&self) -> Result<bool, RdpError> {
        Ok(self.smart)
    }

    fn set_smart_sizing(&mut self, enabled: bool) -> Result<(), RdpError> {
        self.smart = enabled;
        self.writes.push(format!("smart={enabled}"));
        Ok(())
    }

    fn zoom_level(&self) -> Result<u16, RdpError> {
        Ok(self.zoom)
    }

    fn set_zoom_level(&mut self, zoom: u16) -> Result<(), RdpError> {
        self.writes.push(format!("zoom={zoom}"));
        if self.fail_on_set_zoom == Some(zoom) {
            return Err(RdpError::Com("simulated zoom error".to_owned()));
        }
        self.zoom = zoom;
        Ok(())
    }
}

#[test]
fn zoom_state_machine_transitions_and_rolls_back_on_error() {
    let mut mock = MockZoomAccess {
        smart: true,
        zoom: 100,
        fail_on_set_zoom: None,
        writes: Vec::new(),
    };

    // SmartSizing 已开启时写入 0 应零写入
    apply_zoom_mode(&mut mock, 0).expect("noop smart");
    assert!(mock.writes.is_empty());
    assert_eq!(current_zoom_mode(&mock).expect("cur"), 0);

    // 切到 150%：先关 SmartSizing 再写 ZoomLevel=150
    apply_zoom_mode(&mut mock, 150).expect("set 150");
    assert!(!mock.smart);
    assert_eq!(mock.zoom, 150);
    assert_eq!(current_zoom_mode(&mock).expect("cur"), 150);

    // 切到 200% 时模拟 COM 错误 -> 应自动回滚至 150%
    mock.fail_on_set_zoom = Some(200);
    assert!(apply_zoom_mode(&mut mock, 200).is_err());
    assert!(!mock.smart);
    assert_eq!(mock.zoom, 150);

    // 回到 0（SmartSizing）：先恢复 ZoomLevel=100 再开启 SmartSizing
    mock.fail_on_set_zoom = None;
    apply_zoom_mode(&mut mock, 0).expect("back to smart");
    assert!(mock.smart);
    assert_eq!(mock.zoom, 100);

    // 非法倍率应被拒绝
    assert!(!is_valid_zoom_level(133));
    assert!(apply_zoom_mode(&mut mock, 133).is_err());
}

#[test]
fn config_mapping_helpers_and_validation() {
    assert_eq!(normalize_desktop_scale_factor(0), 100);
    assert_eq!(normalize_desktop_scale_factor(100), 100);
    assert_eq!(normalize_desktop_scale_factor(130), 125);
    assert_eq!(normalize_desktop_scale_factor(450), 300);

    assert_eq!(
        map_network_profile(NetworkSpeedProfile::AutoDetect),
        (7, 0x000, true)
    );
    assert_eq!(
        map_network_profile(NetworkSpeedProfile::Lan),
        (6, 0x180, false)
    );
    assert_eq!(map_audio_mode(AudioRedirectionMode::PlayOnThisComputer), 0);
    assert_eq!(map_audio_mode(AudioRedirectionMode::DoNotPlay), 2);
    assert_eq!(
        map_keyboard_hook_mode(KeyboardHookMode::OnlyWhenFullScreen),
        2
    );
    assert!(disconnect_reason_message(2055).contains("身份验证"));

    let cfg = RdpSessionConfig {
        session_id: Uuid::new_v4(),
        host_id: None,
        display_name: "节点".to_owned(),
        host: "10.0.0.1".to_owned(),
        port: 3389,
        domain: None,
        username: "admin".to_owned(),
        options: RdpOptions {
            width: 0,
            height: 0,
            ..RdpOptions::default()
        },
        proxy: None,
        pinned_cert_sha256: None,
        approval_ticket_id: None,
    };
    assert_eq!(
        validate_session_config(&cfg, "10.0.0.1", 3389).expect("valid"),
        (1280, 720, 32)
    );
    assert!(validate_session_config(&cfg, "", 3389).is_err());
    assert!(validate_session_config(&cfg, "10.0.0.1", 0).is_err());

    // DPI 到 mstscax DesktopScaleFactor 的精确映射与吸附
    assert_eq!(dpi_to_desktop_scale_factor(0), 100);
    assert_eq!(dpi_to_desktop_scale_factor(96), 100);
    assert_eq!(dpi_to_desktop_scale_factor(120), 125);
    assert_eq!(dpi_to_desktop_scale_factor(144), 150);
    assert_eq!(dpi_to_desktop_scale_factor(168), 175);
    assert_eq!(dpi_to_desktop_scale_factor(192), 200);
    assert_eq!(dpi_to_desktop_scale_factor(240), 250);
    assert_eq!(dpi_to_desktop_scale_factor(288), 300);
    assert_eq!(dpi_to_desktop_scale_factor(384), 300);
    assert_eq!(dpi_to_desktop_scale_factor(72), 100);

    // 分辨率范围钳制与偶数对齐
    assert_eq!(normalize_rdp_dimensions(640, 480), (800, 600));
    assert_eq!(normalize_rdp_dimensions(1921, 1081), (1920, 1080));
    assert_eq!(normalize_rdp_dimensions(9000, 9000), (8192, 8192));

    // E_UNEXPECTED 与 DisplayUpdatePending 错误码校验
    assert_eq!(E_UNEXPECTED as u32, 0x8000_FFFF);
    let pending_err = RdpError::DisplayUpdatePending {
        hresult: E_UNEXPECTED as u32,
    };
    assert_eq!(pending_err.error_code(), ErrorCode::RdpProtocolError);
}

#[test]
fn aspect_fit_rect_preserves_aspect_ratio_and_centers_without_distortion() {
    // 1. 完全匹配 -> 满客户区
    let full_1080 = ScreenRect::new(0, 0, 1920, 1080);
    assert_eq!(compute_aspect_fit_rect(full_1080, (1920, 1080)), full_1080);

    // 2. 误差 <= 1px（奇数像素）-> 直接铺满，避免 1px 黑边
    let odd_1080 = ScreenRect::new(0, 0, 1921, 1081);
    assert_eq!(compute_aspect_fit_rect(odd_1080, (1920, 1080)), odd_1080);

    // 3. 16:10 窗口承载 16:9 远端 -> 上下 Letterbox 居中（各 60px）
    let client_16_10 = ScreenRect::new(0, 0, 1920, 1200);
    assert_eq!(
        compute_aspect_fit_rect(client_16_10, (1920, 1080)),
        ScreenRect::new(0, 60, 1920, 1140)
    );

    // 4. 扣除任务栏后的 1904x1001 承载 1920x1080 -> 左右 Pillarbox 居中（1780x1001）
    let client_taskbar = ScreenRect::new(0, 0, 1904, 1001);
    let fit_taskbar = compute_aspect_fit_rect(client_taskbar, (1920, 1080));
    assert_eq!(fit_taskbar.height(), 1001);
    assert_eq!(fit_taskbar.width(), 1780);
    assert_eq!(fit_taskbar.left, 62);
    assert_eq!(fit_taskbar.right, 1842);
    assert!(client_taskbar.contains_rect(fit_taskbar));

    // 5. 带非零原点的客户区矩形（800x600 承载 16:9 -> 800x450 居中）
    let offset_client = ScreenRect::new(100, 50, 900, 650);
    assert_eq!(
        compute_aspect_fit_rect(offset_client, (1920, 1080)),
        ScreenRect::new(100, 125, 900, 575)
    );

    // 6. 多窗平铺小窗（480x360 承载 16:9 -> 480x270 居中）
    let small_tile = ScreenRect::new(0, 0, 480, 360);
    assert_eq!(
        compute_aspect_fit_rect(small_tile, (1920, 1080)),
        ScreenRect::new(0, 45, 480, 315)
    );

    // 7. 带鱼屏（3440x1440 承载 16:9 -> 2560x1440 左右居中）
    let ultrawide = ScreenRect::new(0, 0, 3440, 1440);
    assert_eq!(
        compute_aspect_fit_rect(ultrawide, (1920, 1080)),
        ScreenRect::new(440, 0, 3000, 1440)
    );

    // 8. 异常 0 尺寸安全返回原矩形
    assert_eq!(compute_aspect_fit_rect(full_1080, (0, 0)), full_1080);
}

#[test]
fn initial_window_geometry_handles_auto_fullscreen_and_aspect_shrinking() {
    let work_1080 = ScreenRect::new(0, 0, 1920, 1040);
    let mon_1080 = ScreenRect::new(0, 0, 1920, 1080);
    let nc = (16, 39);

    // 1. 自动分辨率 + 窗口模式 -> 约 84% 居中，桌面为估算客户区偶数尺寸（绝不硬编码 1280x720）
    let (win_auto, desk_auto) =
        compute_initial_window_geometry(work_1080, mon_1080, nc, 0, 0, false, None);
    assert!(work_1080.contains_rect(win_auto));
    assert_eq!(win_auto.width(), 1612);
    assert_eq!(win_auto.height(), 873);
    assert_eq!(desk_auto, (1596, 834));
    assert_eq!(desk_auto.0 % 2, 0);
    assert_eq!(desk_auto.1 % 2, 0);

    // 2. 自动分辨率 + 全屏启动 -> 初始桌面为显示器物理分辨率（偶数对齐），restore_rect 为 84% 居中
    let work_2k = ScreenRect::new(0, 0, 2560, 1400);
    let mon_2k = ScreenRect::new(0, 0, 2560, 1440);
    let (restore_fs, desk_fs) =
        compute_initial_window_geometry(work_2k, mon_2k, nc, 0, 0, true, None);
    assert!(work_2k.contains_rect(restore_fs));
    assert_eq!(restore_fs.width(), 2150);
    assert_eq!(restore_fs.height(), 1176);
    assert_eq!(desk_fs, (2560, 1440));

    // 3. 固定分辨率且可 1:1 容纳于工作区（1280x720）-> 精确 1:1 客户区开窗
    let (win_exact, desk_exact) =
        compute_initial_window_geometry(work_1080, mon_1080, nc, 1280, 720, false, None);
    assert_eq!(win_exact.width(), 1280 + nc.0);
    assert_eq!(win_exact.height(), 720 + nc.1);
    assert_eq!(desk_exact, (1280, 720));

    // 4. 固定分辨率超出工作区（1920x1080 于 1920x1040）-> 严格等比缩小外框（1780x1001 客户区），绝不单独裁宽高！
    let (win_fit, desk_fit) =
        compute_initial_window_geometry(work_1080, mon_1080, nc, 1920, 1080, false, None);
    assert!(work_1080.contains_rect(win_fit));
    assert_eq!(win_fit.width() - nc.0, 1780);
    assert_eq!(win_fit.height() - nc.1, 1001);
    assert_eq!(desk_fit, (1920, 1080));

    // 5. 显式初始位置在窗口模式下生效
    let (win_pos, _) = compute_initial_window_geometry(
        work_1080,
        mon_1080,
        nc,
        1280,
        720,
        false,
        Some(WindowPosition { x: 120, y: 80 }),
    );
    assert_eq!(win_pos.left, 120);
    assert_eq!(win_pos.top, 80);
}

#[test]
fn connection_bar_mode_and_dpi_cycles_match_specification() {
    // 模式按钮 8 档完整循环：动态 -> 等比 -> 100% -> 125% -> 150% -> 75% -> 50% -> 200% -> 动态
    let expected_modes = [
        (RdpDisplayMode::DynamicResolution, 100),
        (RdpDisplayMode::FitAspect, 0),
        (RdpDisplayMode::FixedZoom, 100),
        (RdpDisplayMode::FixedZoom, 125),
        (RdpDisplayMode::FixedZoom, 150),
        (RdpDisplayMode::FixedZoom, 75),
        (RdpDisplayMode::FixedZoom, 50),
        (RdpDisplayMode::FixedZoom, 200),
    ];
    let mut cur = expected_modes[0];
    for i in 1..=expected_modes.len() {
        cur = next_mode_cycle_step(cur.0, cur.1);
        assert_eq!(cur, expected_modes[i % expected_modes.len()]);
    }

    // DPI 按钮 6 档完整循环：自动(0) -> 100 -> 125 -> 150 -> 175 -> 200 -> 自动(0)
    let expected_dpis = [AUTO_DPI_SCALE_FACTOR, 100, 125, 150, 175, 200];
    let mut dpi = expected_dpis[0];
    for i in 1..=expected_dpis.len() {
        dpi = next_dpi_cycle_step(dpi);
        assert_eq!(dpi, expected_dpis[i % expected_dpis.len()]);
    }
    // 非快捷档（如 250 / 300）下次点击回到自动(0)
    assert_eq!(next_dpi_cycle_step(250), AUTO_DPI_SCALE_FACTOR);
    assert_eq!(next_dpi_cycle_step(300), AUTO_DPI_SCALE_FACTOR);
}

#[test]
fn connection_bar_dimensions_adapts_narrow_compact_and_wide_across_dpi() {
    assert_eq!(CONNECTION_BAR_COMPACT_THRESHOLD_LOGICAL_WIDTH, 380);
    assert_eq!(CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH, 196);
    assert_eq!(CONNECTION_BAR_MIN_LOGICAL_WIDTH, 364);
    assert_eq!(CONNECTION_BAR_MAX_LOGICAL_WIDTH, 640);
    assert_eq!(CONNECTION_BAR_LOGICAL_HEIGHT, 34);
    assert_eq!(COMPACT_CHROME_HEADER_LOGICAL_HEIGHT, 22);

    // 96 DPI：窄窗 (< 380) 切 4 键紧凑条（最小 196px，300x300 小方窗零越界），宽窗 (>= 380) 切 8 键条
    assert!(is_connection_bar_compact(200, 96));
    assert!(is_connection_bar_compact(300, 96));
    assert!(is_connection_bar_compact(379, 96));
    assert!(!is_connection_bar_compact(380, 96));
    assert!(!is_connection_bar_compact(1920, 96));

    assert_eq!(compute_connection_bar_dimensions(200, 96), (196, 34));
    assert_eq!(compute_connection_bar_dimensions(300, 96), (284, 34));
    assert_eq!(compute_connection_bar_dimensions(379, 96), (363, 34));
    assert_eq!(compute_connection_bar_dimensions(380, 96), (364, 34));
    assert_eq!(compute_connection_bar_dimensions(480, 96), (464, 34));
    assert_eq!(compute_connection_bar_dimensions(1920, 96), (640, 34));
    // DPI 为 0 时安全回退至 96 DPI
    assert_eq!(compute_connection_bar_dimensions(300, 0), (284, 34));

    // 全常见 DPI 档位下，窄窗 4 键紧凑条与宽窗 8 键条均保证最左按钮不越界且 300px 逻辑小方窗零裁剪
    for dpi in [96, 120, 144, 168, 192, 240, 288] {
        let px = |logical: i32| (logical * dpi + 48) / 96;

        // 1. 窄窗 4 键紧凑模式（300px 逻辑小方窗）
        let small_300 = px(300);
        assert!(is_connection_bar_compact(small_300, dpi));
        let (narrow_w, narrow_h) = compute_connection_bar_dimensions(small_300, dpi);
        assert!(
            narrow_w <= small_300,
            "DPI {dpi} 下 300px 逻辑小方窗悬浮条宽度 {narrow_w} 不得超出窗口 {small_300}"
        );
        assert_eq!(narrow_h, px(CONNECTION_BAR_LOGICAL_HEIGHT));

        let (min_compact_w, _) = compute_connection_bar_dimensions(px(180), dpi);
        assert_eq!(min_compact_w, px(CONNECTION_BAR_COMPACT_MIN_LOGICAL_WIDTH));
        let pad = px(4);
        let compact_gap = px(4);
        let compact_btns = px(48) + px(42) + px(42) + px(42);
        let compact_req = compact_btns + compact_gap * 3 + pad * 2;
        assert!(
            min_compact_w >= compact_req,
            "DPI {dpi} 下紧凑条最小宽 {min_compact_w} 小于 4 按钮所需 {compact_req}"
        );

        // 2. 宽窗 8 键完整模式（380px 逻辑阈值）
        let wide_380 = px(380);
        assert!(!is_connection_bar_compact(wide_380, dpi));
        let (wide_w, wide_h) = compute_connection_bar_dimensions(wide_380, dpi);
        assert_eq!(wide_w, px(CONNECTION_BAR_MIN_LOGICAL_WIDTH));
        assert_eq!(wide_h, px(CONNECTION_BAR_LOGICAL_HEIGHT));
        assert!(
            wide_w <= wide_380,
            "DPI {dpi} 下 380px 逻辑窗宽悬浮条 {wide_w} 不得越界"
        );
        let wide_gap = px(3);
        let wide_btns = px(38) + px(28) + px(44) + px(58) + px(38) + px(38) + px(44) + px(38);
        let wide_req = wide_btns + wide_gap * 7 + pad * 2;
        assert!(
            wide_w >= wide_req,
            "DPI {dpi} 下 8 键条最小宽 {wide_w} 小于按钮总宽 {wide_req}"
        );
    }
}

#[test]
fn square_grid_rects_maximizes_squares_without_overlap_across_counts_and_reserved_work_area() {
    let work_1080 = ScreenRect::new(0, 0, 1920, 1040);
    let work_reserved = apply_work_area_reservation(work_1080, 52, 0);
    assert_eq!(work_reserved, ScreenRect::new(0, 52, 1920, 1040));
    assert_eq!(work_reserved.width(), 1920);
    assert_eq!(work_reserved.height(), 988);

    // 空输入与 0 窗口安全返回空
    assert!(compute_square_grid_rects(work_reserved, 0, 4).is_empty());
    assert!(compute_square_grid_rects(ScreenRect::default(), 4, 4).is_empty());

    // 1080P 预留 52px 置顶迷你总控条（1920x988）下 10 窗：自动求得 5x2 共 10 个 380x380 规范正方形
    let ten = compute_square_grid_rects(work_reserved, 10, 4);
    assert_eq!(ten.len(), 10);
    for (i, r) in ten.iter().enumerate() {
        assert_eq!(r.width(), 380, "10 窗方格 {i} 宽度应为 380");
        assert_eq!(r.height(), 380, "10 窗方格 {i} 高度应为 380");
        assert!(
            work_reserved.contains_rect(*r),
            "10 窗方格 {i} 越出预留后工作区: {r:?}"
        );
        assert!(
            r.top >= 52,
            "10 窗方格 {i} 严禁侵入顶部 52px 迷你总控条预留区"
        );
        for (j, other) in ten.iter().enumerate().skip(i + 1) {
            assert!(!r.overlaps(*other), "10 窗方格 {i} 与 {j} 不得重叠");
        }
    }

    // 覆盖 1 / 4 / 6 / 9 / 10 / 12 窗在常规与预留工作区下的几何不变量
    for work in [work_1080, work_reserved] {
        for count in [1usize, 4, 6, 9, 10, 12] {
            let rects = compute_square_grid_rects(work, count, 4);
            assert_eq!(rects.len(), count);
            let side = rects[0].width();
            assert!(side >= 160, "SquareGrid({count}) 边长 {side} 不得小于 160");
            for (i, r) in rects.iter().enumerate() {
                assert_eq!(r.width(), side);
                assert_eq!(r.height(), side, "SquareGrid({count}) 必须为严格正方形");
                assert!(work.contains_rect(*r));
                for (j, other) in rects.iter().enumerate().skip(i + 1) {
                    assert!(
                        !r.overlaps(*other),
                        "SquareGrid({count}) 方格 {i} 与 {j} 不得重叠: {r:?} vs {other:?}"
                    );
                }
            }
            // 验证 compute_arrange_rects(SquareGrid) 与直调结果一致
            let sizes = vec![(1920u16, 1080u16); count];
            assert_eq!(
                compute_arrange_rects(work, WindowArrangeMode::SquareGrid, &sizes, (16, 39)),
                rects
            );
        }
    }

    // 极端窗口数（60 窗于 1280x720）优雅退化，不 panic 且严格落界
    let small = ScreenRect::new(0, 0, 1280, 720);
    let extreme = compute_square_grid_rects(small, 60, 4);
    assert_eq!(extreme.len(), 60);
    for r in &extreme {
        assert!(!r.is_empty());
        assert!(small.contains_rect(*r));
    }
}

#[test]
fn focus_and_strip_rects_places_main_left_and_square_tiles_right() {
    let work_reserved = apply_work_area_reservation(ScreenRect::new(0, 0, 1920, 1040), 52, 0);

    // 1 窗铺满工作区
    let one = compute_focus_and_strip_rects(work_reserved, 1, 4);
    assert_eq!(one, vec![work_reserved]);

    // 10 窗（1 主大窗 + 右侧 9 小方窗）：主窗约 66% 宽满高，右侧 3x3 等大方格（214x214）
    let ten = compute_focus_and_strip_rects(work_reserved, 10, 4);
    assert_eq!(ten.len(), 10);
    let main_rect = ten[0];
    assert_eq!(main_rect.left, 0);
    assert_eq!(main_rect.top, 52);
    assert_eq!(main_rect.bottom, 1040);
    assert_eq!(main_rect.width(), 1264);
    assert_eq!(main_rect.height(), 988);

    let tile_side = ten[1].width();
    assert_eq!(tile_side, 214);
    for (i, r) in ten.iter().enumerate().skip(1) {
        assert_eq!(r.width(), tile_side);
        assert_eq!(r.height(), tile_side);
        assert!(r.left >= main_rect.right + 4);
        assert!(work_reserved.contains_rect(*r));
        assert!(!r.overlaps(main_rect));
        for (j, other) in ten.iter().enumerate().skip(i + 1) {
            assert!(
                !r.overlaps(*other),
                "FocusAndStrip 小窗 {i} 与 {j} 不得重叠"
            );
        }
    }

    // 覆盖 2 / 4 / 6 / 10 窗及 compute_arrange_rects 入口一致
    for count in [2usize, 4, 6, 10] {
        let rects = compute_focus_and_strip_rects(work_reserved, count, 4);
        assert_eq!(rects.len(), count);
        for (i, r) in rects.iter().enumerate() {
            assert!(work_reserved.contains_rect(*r));
            for (j, other) in rects.iter().enumerate().skip(i + 1) {
                assert!(
                    !r.overlaps(*other),
                    "FocusAndStrip({count}) 窗口 {i} 与 {j} 不得重叠: {r:?} vs {other:?}"
                );
            }
        }
        let sizes = vec![(1920u16, 1080u16); count];
        assert_eq!(
            compute_arrange_rects(
                work_reserved,
                WindowArrangeMode::FocusAndStrip,
                &sizes,
                (16, 39)
            ),
            rects
        );
    }
}

#[test]
fn decoupled_display_layout_state_machine_and_focus_zoom_geometry() {
    // 1. derive_display_mode 正交映射一致性
    assert_eq!(
        derive_display_mode(true, RdpScaleMode::FitAspect),
        RdpDisplayMode::FitAspect
    );
    assert_eq!(
        derive_display_mode(true, RdpScaleMode::StretchFill),
        RdpDisplayMode::FitAspect
    );
    assert_eq!(
        derive_display_mode(true, RdpScaleMode::FixedZoom),
        RdpDisplayMode::FixedZoom
    );
    assert_eq!(
        derive_display_mode(false, RdpScaleMode::FitAspect),
        RdpDisplayMode::DynamicResolution
    );
    assert_eq!(
        derive_display_mode(false, RdpScaleMode::StretchFill),
        RdpDisplayMode::DynamicResolution
    );

    // 2. resolution_locked == true：即使拖拽至 380x358 微窗或 1280x720 常规窗，绝不调度动态降分辨率定时器！
    let micro_content = ScreenRect::new(0, 22, 380, 380); // 380x358
    let fit_plan = plan_display_layout(DisplayLayoutInput {
        content_rect: micro_content,
        desktop_dims: (1920, 1080),
        resolution_locked: true,
        scale_mode: RdpScaleMode::FitAspect,
        zoom_percent: 100,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 100,
        has_pending_explicit_update: false,
        compact_chrome: true,
    });
    assert_eq!(fit_plan.display_mode, RdpDisplayMode::FitAspect);
    assert!(fit_plan.smart_sizing);
    assert_eq!(fit_plan.zoom_percent, 0);
    assert_eq!(fit_plan.timer_action, DynamicResizeAction::Kill);
    assert_eq!(
        fit_plan.target_bounds,
        compute_aspect_fit_rect(micro_content, (1920, 1080))
    );

    // 3. StretchFill：SmartSizing = true 且 SetObjectRects 铺满整个 content_rect（零黑边）
    let stretch_plan = plan_display_layout(DisplayLayoutInput {
        content_rect: micro_content,
        desktop_dims: (1920, 1080),
        resolution_locked: true,
        scale_mode: RdpScaleMode::StretchFill,
        zoom_percent: 100,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 100,
        has_pending_explicit_update: false,
        compact_chrome: true,
    });
    assert!(stretch_plan.smart_sizing);
    assert_eq!(stretch_plan.target_bounds, micro_content);
    assert_eq!(stretch_plan.timer_action, DynamicResizeAction::Kill);

    // 4. FixedZoom：SmartSizing = false，写入 ZoomLevel，铺满 content_rect，绝不降分辨率
    let zoom_plan = plan_display_layout(DisplayLayoutInput {
        content_rect: ScreenRect::new(0, 0, 1280, 720),
        desktop_dims: (1920, 1080),
        resolution_locked: true,
        scale_mode: RdpScaleMode::FixedZoom,
        zoom_percent: 150,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 100,
        has_pending_explicit_update: false,
        compact_chrome: false,
    });
    assert_eq!(zoom_plan.display_mode, RdpDisplayMode::FixedZoom);
    assert!(!zoom_plan.smart_sizing);
    assert_eq!(zoom_plan.zoom_percent, 150);
    assert_eq!(zoom_plan.target_bounds, ScreenRect::new(0, 0, 1280, 720));
    assert_eq!(zoom_plan.timer_action, DynamicResizeAction::Kill);

    // 5. resolution_locked == true 但有显式一次性请求（fit_to_window / 预设 / DPI）-> 保留挂起定时器 Keep
    let pending_plan = plan_display_layout(DisplayLayoutInput {
        content_rect: micro_content,
        desktop_dims: (1920, 1080),
        resolution_locked: true,
        scale_mode: RdpScaleMode::FitAspect,
        zoom_percent: 100,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 125,
        has_pending_explicit_update: true,
        compact_chrome: true,
    });
    assert_eq!(pending_plan.timer_action, DynamicResizeAction::Keep);

    // 6. resolution_locked == false（动态跟随）：内容区 >= 800x600 时启动防抖同步（1:1 清晰）；
    //    内容区 < 800x600 时自动切入当前 scale_mode 保底而不降分辨率
    let dyn_big = plan_display_layout(DisplayLayoutInput {
        content_rect: ScreenRect::new(0, 0, 1440, 900),
        desktop_dims: (1920, 1080),
        resolution_locked: false,
        scale_mode: RdpScaleMode::FitAspect,
        zoom_percent: 100,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 100,
        has_pending_explicit_update: false,
        compact_chrome: false,
    });
    assert_eq!(dyn_big.display_mode, RdpDisplayMode::DynamicResolution);
    assert!(!dyn_big.smart_sizing);
    assert_eq!(dyn_big.zoom_percent, 100);
    assert_eq!(dyn_big.timer_action, DynamicResizeAction::Start(250));

    let dyn_small_stretch = plan_display_layout(DisplayLayoutInput {
        content_rect: micro_content,
        desktop_dims: (1920, 1080),
        resolution_locked: false,
        scale_mode: RdpScaleMode::StretchFill,
        zoom_percent: 100,
        dynamic_supported: true,
        connected: true,
        in_size_move: false,
        schedule_dynamic: true,
        fast_delay: false,
        effective_dpi_scale: 100,
        desired_dpi_scale: 100,
        has_pending_explicit_update: false,
        compact_chrome: true,
    });
    assert!(dyn_small_stretch.smart_sizing);
    assert_eq!(dyn_small_stretch.target_bounds, micro_content);
    assert_eq!(dyn_small_stretch.timer_action, DynamicResizeAction::Kill);

    // 7. 焦点放大几何：扣除顶部 52px 预留后居中约 84%
    let work_1080 = ScreenRect::new(0, 0, 1920, 1040);
    let zoomed = compute_focus_zoom_rect(work_1080, 52, 0);
    let eff = apply_work_area_reservation(work_1080, 52, 0);
    assert!(eff.contains_rect(zoomed));
    assert!(zoomed.top >= 52);
    assert_eq!(zoomed.width(), 1612);
    assert_eq!(zoomed.height(), 829);

    // 8. 紧凑微窗顶栏短分辨率标签
    assert_eq!(format_resolution_short_tag(1920, 1080), "1080P");
    assert_eq!(format_resolution_short_tag(1600, 900), "900P");
    assert_eq!(format_resolution_short_tag(1280, 720), "720P");
    assert_eq!(format_resolution_short_tag(2560, 1440), "2K");
    assert_eq!(format_resolution_short_tag(3840, 2160), "4K");
    assert_eq!(format_resolution_short_tag(1080, 1080), "1080方");
    assert_eq!(format_resolution_short_tag(1024, 1024), "1024方");
    assert_eq!(format_resolution_short_tag(1366, 768), "1366x768");
}

// ============================================================================
// 5. 多屏窗口排列算法与 NativeSessionManager 生命周期测试
// ============================================================================

#[test]
fn window_arrangement_grid_binary_search_horizontal_vertical_and_cascade() {
    let work_1080 = ScreenRect::new(0, 0, 1920, 1040);
    let nc = (16, 39);

    for count in [1usize, 2, 4, 6, 9] {
        let sizes = vec![(1920u16, 1080u16); count];
        let rects = compute_arrange_rects(work_1080, WindowArrangeMode::Grid, &sizes, nc);
        assert_eq!(rects.len(), count);
        for (i, r) in rects.iter().enumerate() {
            assert!(
                work_1080.contains_rect(*r),
                "Grid({count}) 窗口 {i} 越出工作区: {r:?}"
            );
            assert!(r.width() >= 160 && r.height() >= 100);
            for (j, other) in rects.iter().enumerate().skip(i + 1) {
                assert!(
                    !r.overlaps(*other),
                    "Grid({count}) 窗口 {i} 与 {j} 不得重叠: {r:?} vs {other:?}"
                );
            }
        }
    }

    // Horizontal & Vertical 无重叠且严密铺满工作区
    let sizes3 = vec![(1280, 720); 3];
    let horiz = compute_arrange_rects(work_1080, WindowArrangeMode::Horizontal, &sizes3, nc);
    assert_eq!(horiz.len(), 3);
    assert!(!horiz[0].overlaps(horiz[1]));
    assert!(!horiz[1].overlaps(horiz[2]));

    let vert = compute_arrange_rects(work_1080, WindowArrangeMode::Vertical, &sizes3, nc);
    assert_eq!(vert.len(), 3);
    assert!(!vert[0].overlaps(vert[1]));
    assert!(!vert[1].overlaps(vert[2]));

    // Cascade 步进保留可见标题栏且均落在工作区
    let cascade = compute_arrange_rects(work_1080, WindowArrangeMode::Cascade, &sizes3, nc);
    assert_eq!(cascade.len(), 3);
    assert!(cascade[1].left > cascade[0].left && cascade[1].top > cascade[0].top);
    for r in &cascade {
        assert!(work_1080.contains_rect(*r));
    }

    // 极端窗口数（60 台于 1280x720）应优雅回退而不 panic
    let work_small = ScreenRect::new(0, 0, 1280, 720);
    let many = vec![(1280, 720); 60];
    let degraded = compute_arrange_rects(work_small, WindowArrangeMode::Grid, &many, nc);
    assert_eq!(degraded.len(), 60);
    for r in &degraded {
        assert!(!r.is_empty());
        assert!(work_small.contains_rect(*r));
    }
}

#[cfg(windows)]
#[test]
fn enumerate_monitors_returns_valid_geometry_without_error() {
    let monitors = enumerate_monitors();
    for m in &monitors {
        assert!(!m.bounds.is_empty());
        assert!(!m.work_area.is_empty());
    }
}

struct StubBackend {
    dims: (u16, u16),
    disconnected_count: Arc<AtomicUsize>,
    tx: broadcast::Sender<RdpEvent>,
}

#[async_trait]
impl RdpBackend for StubBackend {
    fn backend_name(&self) -> &'static str {
        "stub"
    }

    async fn connect(&self, _request: RdpConnectRequest) -> Result<(), RdpError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), RdpError> {
        self.disconnected_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn send_input(&self, _event: RdpInputEvent) -> Result<(), RdpError> {
        Ok(())
    }

    async fn resize(&self, _w: u16, _h: u16, _s: Option<u16>) -> Result<(), RdpError> {
        Ok(())
    }

    fn state(&self) -> RdpSessionState {
        RdpSessionState::Connected {
            width: self.dims.0,
            height: self.dims.1,
        }
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        self.dims
    }

    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent> {
        self.tx.subscribe()
    }
}

#[tokio::test]
async fn native_session_manager_lifecycle_broadcast_and_error_codes() {
    let mgr = NativeSessionManager::default();
    let count = Arc::new(AtomicUsize::new(0));
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();

    for id in [id1, id2] {
        let (tx, _) = broadcast::channel(8);
        mgr.register_session(
            id,
            Arc::new(StubBackend {
                dims: (1280, 720),
                disconnected_count: Arc::clone(&count),
                tx,
            }),
        );
    }

    assert_eq!(mgr.session_count(), 2);
    assert_eq!(mgr.session_ids(), vec![id1, id2]);
    mgr.set_display_mode(id1, RdpDisplayMode::FitAspect)
        .expect("set display mode on stub");
    mgr.set_desktop_scale(id1, 150)
        .expect("set desktop scale on stub");
    mgr.fit_to_window(id1).expect("fit to window on stub");
    mgr.set_resolution_locked(id1, true)
        .expect("set resolution locked on stub");
    mgr.set_scale_mode(id1, RdpScaleMode::StretchFill)
        .expect("set scale mode on stub");
    mgr.set_compact_chrome(id1, true)
        .expect("set compact chrome on stub");
    mgr.toggle_focus_zoom(id1)
        .expect("toggle focus zoom on stub");
    mgr.apply_remote_resolution_preset(id1, 1080, 1080)
        .expect("apply remote resolution preset on stub");
    mgr.set_work_area_reservation(52, 0);

    let batch_count = mgr
        .apply_batch_display_update(
            None,
            BatchDisplayUpdate {
                resolution_locked: Some(true),
                scale_mode: Some(RdpScaleMode::StretchFill),
                zoom_percent: None,
                desktop_scale: Some(125),
                compact_chrome: Some(true),
                remote_resolution: Some((1920, 1080)),
                fit_to_window: false,
            },
        )
        .expect("batch update on stubs");
    assert_eq!(batch_count, 2);

    // 非法批量倍率必须返回 InvalidConfig
    let bad_batch = mgr
        .apply_batch_display_update(
            None,
            BatchDisplayUpdate {
                zoom_percent: Some(133),
                ..BatchDisplayUpdate::default()
            },
        )
        .expect_err("invalid batch zoom must fail");
    assert_eq!(bad_batch.error_code(), ErrorCode::RdpConfigInvalid);

    assert_eq!(
        mgr.arrange_windows(WindowArrangeMode::Grid, None, None)
            .expect("arrange with non-native stubs"),
        0
    );
    assert_eq!(
        mgr.arrange_windows_with_options(
            &ArrangeOptions {
                mode: WindowArrangeMode::SquareGrid,
                reserve_top_px: 52,
                ..ArrangeOptions::new(WindowArrangeMode::SquareGrid)
            },
            None,
        )
        .expect("arrange_windows_with_options with non-native stubs"),
        0
    );

    // 验证 DisplaySettingsChanged 事件与 NativeSessionSnapshot 扩展字段契约
    let ev = RdpEvent::DisplaySettingsChanged {
        display_mode: RdpDisplayMode::FitAspect,
        smart_sizing: true,
        zoom_percent: 0,
        requested_dpi_scale: AUTO_DPI_SCALE_FACTOR,
        effective_dpi_scale: 100,
        dynamic_supported: true,
        resolution_locked: true,
        scale_mode: RdpScaleMode::StretchFill,
        compact_chrome: true,
        focus_zoomed: false,
    };
    if let RdpEvent::DisplaySettingsChanged {
        resolution_locked,
        scale_mode,
        compact_chrome,
        focus_zoomed,
        ..
    } = ev
    {
        assert!(resolution_locked);
        assert_eq!(scale_mode, RdpScaleMode::StretchFill);
        assert!(compact_chrome);
        assert!(!focus_zoomed);
    }
    let snap = NativeSessionSnapshot {
        session_id: id1,
        host_id: None,
        display_name: "节点 1".to_owned(),
        host: "10.0.0.1".to_owned(),
        port: 3389,
        state: RdpSessionState::Connected {
            width: 1920,
            height: 1080,
        },
        hwnd: None,
        fullscreen: false,
        display_mode: RdpDisplayMode::FitAspect,
        smart_sizing: true,
        zoom_percent: 0,
        requested_dpi_scale: AUTO_DPI_SCALE_FACTOR,
        effective_dpi_scale: 100,
        dynamic_supported: true,
        topmost: false,
        desktop_dimensions: (1920, 1080),
        resolution_locked: true,
        scale_mode: RdpScaleMode::StretchFill,
        compact_chrome: true,
        focus_zoomed: true,
        tile_index: Some(1),
    };
    assert!(snap.resolution_locked);
    assert_eq!(snap.scale_mode, RdpScaleMode::StretchFill);
    assert!(snap.compact_chrome);
    assert!(snap.focus_zoomed);
    assert_eq!(snap.tile_index, Some(1));

    mgr.broadcast()
        .start(id1, vec![id2])
        .expect("start broadcast");
    assert!(mgr.broadcast().state().active);

    mgr.disconnect_session(id1).await.expect("disconnect id1");
    assert_eq!(mgr.session_count(), 1);
    assert!(!mgr.broadcast().state().active, "断开主控应自动停止群控");

    let missing_err = mgr
        .focus_session(Uuid::new_v4())
        .expect_err("missing session");
    assert_eq!(missing_err.error_code(), ErrorCode::RdpConfigInvalid);

    // 验证密码在 Debug 中严格脱敏
    let req = RdpConnectRequest::new(
        RdpSessionConfig {
            session_id: Uuid::new_v4(),
            host_id: None,
            display_name: "节点".to_owned(),
            host: "10.0.0.2".to_owned(),
            port: 3389,
            domain: None,
            username: "ops".to_owned(),
            options: RdpOptions::default(),
            proxy: None,
            pinned_cert_sha256: None,
            approval_ticket_id: None,
        },
        SecretString::new("SuperSecret#Pass99".to_owned()),
    );
    let dbg_str = format!("{req:?}");
    assert!(!dbg_str.contains("SuperSecret"));
    assert!(dbg_str.contains("[REDACTED]"));

    mgr.disconnect_all().await;
    assert_eq!(mgr.session_count(), 0);
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

#[derive(Default)]
struct RecordedDisplayOps {
    locked: Vec<bool>,
    scale_modes: Vec<RdpScaleMode>,
    zooms: Vec<u16>,
    dpis: Vec<u16>,
    compact_chromes: Vec<bool>,
    presets: Vec<(u16, u16)>,
    fit_count: usize,
    focus_zoom_toggles: usize,
}

struct RecordingBackend {
    ops: Arc<Mutex<RecordedDisplayOps>>,
    tx: broadcast::Sender<RdpEvent>,
}

#[async_trait]
impl RdpBackend for RecordingBackend {
    fn backend_name(&self) -> &'static str {
        "recording"
    }

    async fn connect(&self, _request: RdpConnectRequest) -> Result<(), RdpError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), RdpError> {
        Ok(())
    }

    async fn send_input(&self, _event: RdpInputEvent) -> Result<(), RdpError> {
        Ok(())
    }

    async fn resize(&self, _w: u16, _h: u16, _s: Option<u16>) -> Result<(), RdpError> {
        Ok(())
    }

    fn set_zoom(&self, zoom_percent: u16) -> Result<(), RdpError> {
        self.ops.lock().zooms.push(zoom_percent);
        Ok(())
    }

    fn set_desktop_scale(&self, scale_factor: u16) -> Result<(), RdpError> {
        self.ops.lock().dpis.push(scale_factor);
        Ok(())
    }

    fn fit_to_window(&self) -> Result<(), RdpError> {
        self.ops.lock().fit_count += 1;
        Ok(())
    }

    fn set_resolution_locked(&self, locked: bool) -> Result<(), RdpError> {
        self.ops.lock().locked.push(locked);
        Ok(())
    }

    fn set_scale_mode(&self, mode: RdpScaleMode) -> Result<(), RdpError> {
        self.ops.lock().scale_modes.push(mode);
        Ok(())
    }

    fn set_compact_chrome(&self, compact: bool) -> Result<(), RdpError> {
        self.ops.lock().compact_chromes.push(compact);
        Ok(())
    }

    fn toggle_focus_zoom(&self) -> Result<(), RdpError> {
        self.ops.lock().focus_zoom_toggles += 1;
        Ok(())
    }

    fn apply_remote_resolution_preset(&self, width: u16, height: u16) -> Result<(), RdpError> {
        self.ops.lock().presets.push((width, height));
        Ok(())
    }

    fn state(&self) -> RdpSessionState {
        RdpSessionState::Connected {
            width: 1920,
            height: 1080,
        }
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        (1920, 1080)
    }

    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent> {
        self.tx.subscribe()
    }
}

#[test]
fn batch_display_update_targets_subset_deduplicates_and_forwards_all_fields() {
    let mgr = NativeSessionManager::default();
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();
    let ops1 = Arc::new(Mutex::new(RecordedDisplayOps::default()));
    let ops2 = Arc::new(Mutex::new(RecordedDisplayOps::default()));

    let (tx1, _) = broadcast::channel(8);
    let (tx2, _) = broadcast::channel(8);
    mgr.register_session(
        id1,
        Arc::new(RecordingBackend {
            ops: Arc::clone(&ops1),
            tx: tx1,
        }),
    );
    mgr.register_session(
        id2,
        Arc::new(RecordingBackend {
            ops: Arc::clone(&ops2),
            tx: tx2,
        }),
    );

    // 仅更新子集 [id1, id1]（含重复 ID 应自动去重，且不得触及 id2）
    let n = mgr
        .apply_batch_display_update(
            Some(&[id1, id1]),
            BatchDisplayUpdate {
                resolution_locked: Some(true),
                scale_mode: Some(RdpScaleMode::StretchFill),
                zoom_percent: None,
                desktop_scale: Some(150),
                compact_chrome: Some(true),
                remote_resolution: Some((1080, 1080)),
                fit_to_window: true, // 有 remote_resolution 时不重复触发 fit_to_window
            },
        )
        .expect("subset batch update");
    assert_eq!(n, 1);
    {
        let r1 = ops1.lock();
        assert_eq!(r1.locked, vec![true]);
        assert_eq!(r1.scale_modes, vec![RdpScaleMode::StretchFill]);
        assert_eq!(r1.dpis, vec![150]);
        assert_eq!(r1.compact_chromes, vec![true]);
        assert_eq!(r1.presets, vec![(1080, 1080)]);
        assert_eq!(r1.fit_count, 0);
    }
    assert!(ops2.lock().locked.is_empty());

    // 全量更新 fit_to_window 应触达两台会话
    let all = mgr
        .apply_batch_display_update(
            None,
            BatchDisplayUpdate {
                fit_to_window: true,
                ..BatchDisplayUpdate::default()
            },
        )
        .expect("all fit_to_window");
    assert_eq!(all, 2);
    assert_eq!(ops1.lock().fit_count, 1);
    assert_eq!(ops2.lock().fit_count, 1);

    mgr.toggle_focus_zoom(id2).expect("toggle focus zoom");
    assert_eq!(ops2.lock().focus_zoom_toggles, 1);
}
