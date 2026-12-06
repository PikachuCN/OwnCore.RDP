//! `owncore-rdp` 全功能单元测试与模拟验证：
//! - `FrameBuffer` RGBA/BGRA 局部脏矩形更新、分辨率重置与 IronRDP `DecodedImage` 同步；
//! - TOFU 证书首次确认 / 回调审批 / 钉扎匹配 / 中间人篡改拦截；
//! - IronRDP `FastPathInputEvent` 转换（鼠标、9 位补码滚轮拆分、扫描码、中文与非 BMP UTF-16 代理对、组合键）及线缆编码往返；
//! - `BroadcastController` 异构分辨率比例映射、1:1 映射、单机静默、并发多机广播与 `Ctrl+Alt+Pause` 全局紧急熔断；
//! - 双向纯文本剪贴板、`IronRdpBackend` 配置映射、指数退避重连与 `SessionManager` 多会话管理。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ironrdp_cliprdr::backend::{ClipboardMessage, CliprdrBackend};
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, FormatDataRequest, FormatDataResponse,
};
use ironrdp_core::{decode, encode_vec};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::PointerFlags;
use ironrdp_pdu::input::mouse_x::PointerXFlags;
use ironrdp_session::image::DecodedImage;
use owncore_crypto::{SecretString, sha256_hex};
use owncore_protocol::{
    BroadcastCoordinateMode, ErrorCode, MouseButton, NetworkSpeedProfile, RdpInputEvent,
    RdpKeyCombo, RdpOptions, RdpSessionConfig, RdpSessionState, TlsCertFingerprint,
};
use owncore_rdp::{
    BroadcastController, BroadcastStatusEvent, BroadcastTarget, CertTrustPolicy,
    CertVerificationDecision, DirtyRect, FrameBuffer, FramePixelFormat, IronRdpBackend, RdpBackend,
    RdpConnectRequest, RdpError, RdpEvent, ReconnectPolicy, SessionManager, TextClipboardState,
    TextCliprdrBackend, TofuServerCertVerifier, build_tofu_rustls_config,
    decode_windows_unicode_text, encode_windows_unicode_text, scancode, to_fast_path_events,
};
use parking_lot::Mutex;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

// ============================================================================
// 1. FrameBuffer 双缓冲与脏矩形测试
// ============================================================================

#[test]
fn framebuffer_partial_rect_update_format_conversion_and_resize() {
    let fb = FrameBuffer::new(8, 6, FramePixelFormat::Bgra8888);
    assert_eq!(fb.version(), 0);
    assert_eq!(fb.dimensions(), (8, 6));

    // 向 (2, 1) 写入 2x2 的 RGBA 红色与蓝色像素块，验证自动转成 BGRA8888
    let rgba_patch: Vec<u8> = vec![
        255, 10, 20, 255, // (2,1): R=255, G=10, B=20
        30, 40, 200, 255, // (3,1): R=30, G=40, B=200
        11, 22, 33, 255, // (2,2)
        44, 55, 66, 255, // (3,2)
    ];
    let ver1 = fb
        .apply_rect_update_with_format(
            2,
            1,
            2,
            2,
            &rgba_patch,
            2 * 4,
            Some(FramePixelFormat::Rgba8888),
        )
        .expect("apply rect update");
    assert_eq!(ver1, 1);
    assert_eq!(fb.version(), 1);

    fb.read_snapshot(|snap| {
        assert_eq!(snap.version, 1);
        assert_eq!(
            snap.last_dirty,
            Some(DirtyRect {
                left: 2,
                top: 1,
                width: 2,
                height: 2,
            })
        );
        // BGRA8888 内存顺序应为 [B, G, R, A]
        assert_eq!(snap.pixel_at(2, 1), Some([20, 10, 255, 255]));
        assert_eq!(snap.pixel_at(3, 1), Some([200, 40, 30, 255]));
        assert_eq!(snap.pixel_at(0, 0), Some([0, 0, 0, 0]));

        // 导回 RGBA8888 应还原原始通道顺序
        let exported_rgba = snap.pixels_as_format(FramePixelFormat::Rgba8888);
        let offset = (8 + 2) * 4;
        assert_eq!(&exported_rgba[offset..offset + 4], &[255, 10, 20, 255]);
    });

    // 越界脏矩形必须报错
    assert!(
        fb.apply_rect_update(7, 5, 2, 2, &rgba_patch, 8).is_err(),
        "越界矩形必须被拦截"
    );

    // 同步 IronRDP DecodedImage（含分辨率动态变化）
    let decoded = DecodedImage::new(PixelFormat::RgbA32, 16, 12);
    let ver2 = fb
        .apply_decoded_image_region(
            &decoded,
            &InclusiveRectangle {
                left: 0,
                top: 0,
                right: 15,
                bottom: 11,
            },
        )
        .expect("sync decoded image with new resolution");
    assert_eq!(ver2, 2);
    assert_eq!(fb.dimensions(), (16, 12));

    // resize 重置并递增版本号
    let ver3 = fb.resize(1920, 1080);
    assert_eq!(ver3, 3);
    assert_eq!(fb.dimensions(), (1920, 1080));
}

// ============================================================================
// 2. TOFU 服务器证书校验与防篡改拦截测试
// ============================================================================

#[test]
fn tofu_verifier_handles_first_use_pinned_match_and_mitm_mismatch() {
    let cert_a = b"mock-server-leaf-cert-der-bytes-alpha-001";
    let mut cert_b = cert_a.to_vec();
    cert_b[0] ^= 0x01; // 仅翻转 1 bit 模拟中间人证书替换

    let fp_a = sha256_hex(cert_a);
    let fp_a_colon = TlsCertFingerprint {
        sha256_hex: fp_a.clone(),
        subject: None,
        issuer: None,
        not_before: None,
        not_after: None,
    }
    .formatted_colon_hex();

    // 1. 首次连接严格提示模式 -> 返回 CertificateFirstUse 携带完整 SHA-256 指纹
    let strict_verifier =
        TofuServerCertVerifier::new(None, CertTrustPolicy::StrictFirstUsePrompt).expect("strict");
    let err = strict_verifier
        .evaluate_leaf_cert(cert_a)
        .expect_err("first use must prompt");
    match err {
        RdpError::CertificateFirstUse { fingerprint } => {
            assert_eq!(fingerprint.sha256_hex, fp_a);
        }
        other => panic!("expected CertificateFirstUse, got {other:?}"),
    }

    // 2. 首次连接回调确认（同意 / 拒绝）
    let seen_cb = Arc::new(AtomicBool::new(false));
    let seen_clone = Arc::clone(&seen_cb);
    let expected_fp_a = fp_a.clone();
    let cb_accept = TofuServerCertVerifier::new(
        None,
        CertTrustPolicy::ConfirmCallback(Arc::new(move |fp| {
            seen_clone.store(true, Ordering::SeqCst);
            fp.sha256_hex == expected_fp_a
        })),
    )
    .expect("cb accept");
    let decision = cb_accept
        .evaluate_leaf_cert(cert_a)
        .expect("callback accept");
    assert!(seen_cb.load(Ordering::SeqCst));
    assert!(matches!(decision, CertVerificationDecision::FirstUse(fp) if fp.sha256_hex == fp_a));

    let cb_reject =
        TofuServerCertVerifier::new(None, CertTrustPolicy::ConfirmCallback(Arc::new(|_| false)))
            .expect("cb reject");
    let reject_err = cb_reject
        .evaluate_leaf_cert(cert_a)
        .expect_err("callback reject");
    assert!(matches!(reject_err, RdpError::CertificateRejected(_)));

    // 3. 已钉扎指纹匹配（兼容大写冒号展示格式）
    let pinned_verifier =
        TofuServerCertVerifier::new(Some(&fp_a_colon), CertTrustPolicy::AcceptFirstUse)
            .expect("pinned verifier");
    let matched = pinned_verifier
        .evaluate_leaf_cert(cert_a)
        .expect("pinned match");
    assert!(matches!(
        matched,
        CertVerificationDecision::MatchedPinned(fp) if fp.sha256_hex == fp_a
    ));

    // 4. 中间人篡改证书必须立即阻断并返回 CertificateMismatch
    let mismatch_err = pinned_verifier
        .evaluate_leaf_cert(&cert_b)
        .expect_err("tampered cert must fail");
    assert_eq!(mismatch_err.error_code(), ErrorCode::RdpCertMismatch);
    match mismatch_err {
        RdpError::CertificateMismatch { expected, actual } => {
            assert_eq!(expected, fp_a);
            assert_eq!(actual.sha256_hex, sha256_hex(&cert_b));
            assert_ne!(expected, actual.sha256_hex);
        }
        other => panic!("expected CertificateMismatch, got {other:?}"),
    }

    // 5. 非法钉扎指纹格式应直接报错；合法配置可成功构造 rustls ClientConfig
    assert!(TofuServerCertVerifier::new(Some("not-hex"), CertTrustPolicy::AcceptFirstUse).is_err());
    let (cfg, _) = build_tofu_rustls_config(Some(&fp_a), CertTrustPolicy::StrictFirstUsePrompt)
        .expect("build rustls client config");
    assert!(cfg.alpn_protocols.is_empty());
}

// ============================================================================
// 3. IronRDP FastPathInputEvent 转换（含中文 UTF-16 与非 BMP 代理对、滚轮拆包、组合键）
// ============================================================================

#[test]
fn input_conversion_handles_chinese_unicode_surrogate_pairs_wheels_and_combos() {
    // 1. Unicode 文本：ASCII + 中文 + 非 BMP 扩展汉字 U+20000（需 UTF-16 代理对 0xD840, 0xDC00，零 Emoji）
    let text = "A中\u{20000}";
    let unicode_events = to_fast_path_events(
        &RdpInputEvent::UnicodeText {
            text: text.to_owned(),
        },
        1920,
        1080,
    );
    // 'A'(1) + '中'(1) + U+20000(2 代理码元) = 4 个 UTF-16 码元 => 8 条按下/释放事件
    assert_eq!(unicode_events.len(), 8);
    assert_eq!(
        unicode_events[0],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), 'A' as u16)
    );
    assert_eq!(
        unicode_events[1],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 'A' as u16)
    );
    assert_eq!(
        unicode_events[2],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), '中' as u16)
    );
    assert_eq!(
        unicode_events[4],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xD840)
    );
    assert_eq!(
        unicode_events[5],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xD840)
    );
    assert_eq!(
        unicode_events[6],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xDC00)
    );
    assert_eq!(
        unicode_events[7],
        FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xDC00)
    );

    // 验证编码进真实 IronRDP FastPathInput PDU 并反序列化完全一致
    let wire = encode_vec(&FastPathInput::new(unicode_events.clone()).expect("fastpath"))
        .expect("encode fastpath");
    let decoded: FastPathInput = decode(&wire).expect("decode fastpath");
    assert_eq!(decoded.input_events(), unicode_events.as_slice());

    // 2. 大幅度负向鼠标滚轮（-360）须拆分为 -256 与 -104，严格符合 9 位补码范围并往返无误
    let wheel_events = to_fast_path_events(
        &RdpInputEvent::MouseWheel {
            horizontal: false,
            delta: -360,
            x: 500,
            y: 400,
        },
        1920,
        1080,
    );
    assert_eq!(wheel_events.len(), 2);
    let wheel_wire = encode_vec(&FastPathInput::new(wheel_events).expect("wheel fastpath"))
        .expect("encode wheel");
    let wheel_decoded: FastPathInput = decode(&wheel_wire).expect("decode wheel");
    match wheel_decoded.input_events() {
        [
            FastPathInputEvent::MouseEvent(m1),
            FastPathInputEvent::MouseEvent(m2),
        ] => {
            assert_eq!(m1.number_of_wheel_rotation_units, -256);
            assert_eq!(m2.number_of_wheel_rotation_units, -104);
            assert!(m1.flags.contains(PointerFlags::VERTICAL_WHEEL));
        }
        other => panic!("unexpected wheel events: {other:?}"),
    }

    // 3. 扩展鼠标 X1 按键与 Ctrl+Alt+Del 系统组合键序列
    let x1_events = to_fast_path_events(
        &RdpInputEvent::MouseButton {
            button: MouseButton::X1,
            pressed: true,
            x: 100,
            y: 200,
        },
        1920,
        1080,
    );
    assert!(matches!(
        x1_events.as_slice(),
        [FastPathInputEvent::MouseEventEx(mx)]
            if mx.flags == (PointerXFlags::BUTTON1 | PointerXFlags::DOWN)
    ));

    let cad = to_fast_path_events(
        &RdpInputEvent::KeyCombo {
            combo: RdpKeyCombo::CtrlAltDel,
        },
        1920,
        1080,
    );
    assert_eq!(cad.len(), 6);
    assert_eq!(
        cad[0],
        FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), scancode::L_CTRL)
    );
    assert_eq!(
        cad[2],
        FastPathInputEvent::KeyboardEvent(KeyboardFlags::EXTENDED, scancode::DELETE)
    );
    assert_eq!(
        cad[3],
        FastPathInputEvent::KeyboardEvent(
            KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
            scancode::DELETE
        )
    );
    assert_eq!(
        cad[5],
        FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, scancode::L_CTRL)
    );
}

// ============================================================================
// 4. BroadcastController 协议层群控与 Ctrl+Alt+Pause 紧急熔断测试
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

    // 1. Ratio 模式（异构分辨率）：主控 1920x1080 底部右下角 (1919, 1079) 与中心点击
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

    // 2. 切换 Pixel1to1 模式 + 对 slave_2k 开启临时静默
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
    // slave_hd (1280x720) 在 1:1 模式下按边界安全钳制到 (1279, 719)
    assert_eq!(
        slave_hd.events(),
        vec![RdpInputEvent::MouseMove { x: 1279, y: 719 }]
    );
    // slave_2k 处于临时静默，绝不应收到任何事件
    assert!(slave_2k.events().is_empty());
    // slave_4k 完整保留 1:1 绝对坐标 (1500, 900)
    assert_eq!(
        slave_4k.events(),
        vec![RdpInputEvent::MouseMove { x: 1500, y: 900 }]
    );

    // 3. 批量并发广播 Unicode 中文文本与 Win+R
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

    // 4. Ctrl+Alt+Pause 全局紧急熔断！
    master.clear();
    slave_hd.clear();
    slave_2k.clear();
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
    assert!(!controller.state().active, "紧急熔断后必须立即关闭群控");

    // 确认 Pause 键未被转发给受控机，且主控与活跃受控机都收到了 ReleaseAllModifiers 防止卡键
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
            "Pause 熔断按键严禁穿透转发至受控机"
        );
        assert_eq!(
            evs.last(),
            Some(&RdpInputEvent::ReleaseAllModifiers),
            "熔断瞬间必须向活跃会话补发 ReleaseAllModifiers 防止修饰键卡死"
        );
    }

    // 确认状态事件通道收到了 EmergencyStopped 通知
    let mut saw_emergency_event = false;
    while let Ok(ev) = events_rx.try_recv() {
        if matches!(ev, BroadcastStatusEvent::EmergencyStopped { .. }) {
            saw_emergency_event = true;
            break;
        }
    }
    assert!(saw_emergency_event);
}

#[tokio::test]
async fn broadcast_concurrent_fanout_isolates_failing_targets() {
    let controller = BroadcastController::new();
    let master_id = Uuid::new_v4();
    let master = MockBroadcastSession::new(1920, 1080);
    controller.register_session(master_id, master, None);

    let mut target_ids = Vec::new();
    let mut targets = Vec::new();
    for idx in 0..6 {
        let id = Uuid::new_v4();
        let sess = MockBroadcastSession::new(1280, 720);
        if idx == 2 {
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
    assert_eq!(report.delivered_count, 5);
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, controller.state().target_session_ids[2]);

    for (idx, sess) in targets.iter().enumerate() {
        if idx == 2 {
            assert!(sess.events().is_empty());
        } else {
            assert_eq!(
                sess.events(),
                vec![RdpInputEvent::KeyCombo {
                    combo: RdpKeyCombo::WinR
                }]
            );
        }
    }
}

// ============================================================================
// 5. 剪贴板、IronRDP 配置、指数退避与 SessionManager 测试
// ============================================================================

#[test]
fn clipboard_utf16le_roundtrip_and_backend_callbacks() {
    let sample = "第一行 OwnCore\n第二行测试\u{20000}";
    let encoded = encode_windows_unicode_text(sample);
    assert!(encoded.ends_with(&[0, 0]));
    let decoded = decode_windows_unicode_text(&encoded).expect("decode utf16le");
    assert_eq!(decoded, sample);

    let state = TextClipboardState::new();
    state.set_local_text("来自本机的文本".to_owned());
    let (clip_tx, mut clip_rx) = mpsc::unbounded_channel();
    let (remote_tx, mut remote_rx) = mpsc::unbounded_channel();
    let mut backend = TextCliprdrBackend::new(state, clip_tx, remote_tx);

    // 远端请求 CF_UNICODETEXT -> 应产出包含 UTF-16LE 的 SendFormatData
    backend.on_format_data_request(FormatDataRequest {
        format: ClipboardFormatId::CF_UNICODETEXT,
    });
    match clip_rx.try_recv().expect("format data msg") {
        ClipboardMessage::SendFormatData(resp) => {
            assert!(!resp.is_error());
            assert_eq!(
                decode_windows_unicode_text(resp.data()).as_deref(),
                Some("来自本机的文本")
            );
        }
        other => panic!("unexpected clipboard message: {other:?}"),
    }

    // 远端公告复制 -> 请求粘贴 -> 返回数据后推送至 remote_rx
    backend.on_remote_copy(&[ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]);
    assert!(matches!(
        clip_rx.try_recv().expect("paste req"),
        ClipboardMessage::SendInitiatePaste(ClipboardFormatId::CF_UNICODETEXT)
    ));
    let remote_bytes = encode_windows_unicode_text("远端服务器复制文本");
    backend.on_format_data_response(FormatDataResponse::new_data(remote_bytes));
    assert_eq!(
        remote_rx.try_recv().expect("remote text"),
        "远端服务器复制文本"
    );
}

#[test]
fn ironrdp_config_mapping_and_reconnect_backoff_policy() {
    let cfg = RdpSessionConfig {
        session_id: Uuid::new_v4(),
        host_id: None,
        display_name: "核心节点".to_owned(),
        host: "10.0.0.8".to_owned(),
        port: 3389,
        domain: Some("CORP".to_owned()),
        username: "Administrator".to_owned(),
        options: RdpOptions {
            width: 0,
            height: 0,
            enable_nla: true,
            desktop_scale_factor: 450, // 越界应自动钳制到 300
            network_speed: NetworkSpeedProfile::Lan,
            max_reconnect_attempts: 4,
            ..RdpOptions::default()
        },
        proxy: None,
        pinned_cert_sha256: None,
        approval_ticket_id: None,
    };
    let secret = SecretString::new("RdpPass#2026".to_owned());
    let iron = IronRdpBackend::build_ironrdp_config(&cfg, &secret).expect("build ironrdp config");
    assert_eq!(iron.desktop_size.width, 1280);
    assert_eq!(iron.desktop_size.height, 720);
    assert_eq!(iron.desktop_scale_factor, 300);
    assert!(iron.enable_credssp);
    assert!(!iron.enable_tls, "启用 NLA 时严禁回退至纯 TLS");

    let policy = ReconnectPolicy::from_rdp_options(&cfg.options);
    assert!(policy.enabled);
    assert_eq!(policy.max_attempts, 4);
    assert_eq!(policy.backoff_delay(1), Duration::from_secs(1));
    assert_eq!(policy.backoff_delay(2), Duration::from_secs(2));
    assert_eq!(policy.backoff_delay(3), Duration::from_secs(4));
    assert_eq!(policy.backoff_delay(4), Duration::from_secs(8));
    assert_eq!(policy.backoff_delay(10), Duration::from_secs(30));
}

struct StubBackend {
    fb: FrameBuffer,
    disconnected_count: Arc<AtomicUsize>,
    tx: broadcast::Sender<RdpEvent>,
}

#[async_trait]
impl RdpBackend for StubBackend {
    fn backend_name(&self) -> &'static str {
        "stub"
    }

    async fn connect(&self, _request: RdpConnectRequest) -> Result<TlsCertFingerprint, RdpError> {
        Err(RdpError::NotConnected)
    }

    async fn disconnect(&self) -> Result<(), RdpError> {
        self.disconnected_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn send_input(&self, _event: RdpInputEvent) -> Result<(), RdpError> {
        Ok(())
    }

    async fn resize(&self, w: u16, h: u16, _s: Option<u16>) -> Result<(), RdpError> {
        self.fb.resize(w, h);
        Ok(())
    }

    async fn set_clipboard(&self, _text: String) -> Result<(), RdpError> {
        Ok(())
    }

    fn state(&self) -> RdpSessionState {
        RdpSessionState::Connected {
            width: 1280,
            height: 720,
        }
    }

    fn framebuffer(&self) -> FrameBuffer {
        self.fb.clone()
    }

    fn cert_fingerprint(&self) -> Option<TlsCertFingerprint> {
        None
    }

    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent> {
        self.tx.subscribe()
    }
}

#[tokio::test]
async fn session_manager_registers_and_disconnects_sessions_cleanly() {
    let mgr = SessionManager::default();
    let count = Arc::new(AtomicUsize::new(0));
    let id1 = Uuid::new_v4();
    let id2 = Uuid::new_v4();

    for id in [id1, id2] {
        let (tx, _) = broadcast::channel(8);
        mgr.register_session(
            id,
            Arc::new(StubBackend {
                fb: FrameBuffer::new(1280, 720, FramePixelFormat::Bgra8888),
                disconnected_count: Arc::clone(&count),
                tx,
            }),
        );
    }

    assert_eq!(mgr.session_count(), 2);
    mgr.broadcast()
        .start(id1, vec![id2])
        .expect("start broadcast via manager");
    assert!(mgr.broadcast().state().active);

    mgr.disconnect_session(id1).await.expect("disconnect id1");
    assert_eq!(mgr.session_count(), 1);
    assert!(
        !mgr.broadcast().state().active,
        "断开主控会话后应自动停止群控"
    );

    mgr.disconnect_all().await;
    assert_eq!(mgr.session_count(), 0);
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

struct ClosingRdpTransport {
    dial_count: Arc<AtomicUsize>,
}

#[async_trait]
impl owncore_proxy::TransportDialer for ClosingRdpTransport {
    async fn connect_transport(
        &self,
        _host: &str,
        _port: u16,
        _timeout: Duration,
    ) -> Result<owncore_proxy::BoxedAsyncStream, owncore_proxy::ProxyError> {
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let (client_half, server_half) = tokio::io::duplex(4096);
        // 模拟服务端收到 X.224 建连请求后立即关闭连接，验证状态机与线程清理及凭据不泄漏
        drop(server_half);
        Ok(Box::pin(client_half))
    }
}

#[tokio::test]
async fn ironrdp_backend_connect_via_mock_transport_transitions_state_and_redacts_secret() {
    let dial_count = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(ClosingRdpTransport {
        dial_count: Arc::clone(&dial_count),
    });
    let dialer = owncore_proxy::ProxyDialer::new().with_transport(transport);
    let backend = Arc::new(IronRdpBackend::new(dialer, FramePixelFormat::Bgra8888));

    let mut events = backend.subscribe_events();
    let secret_marker = "RdpUltraSecret#98765";
    let cfg = RdpSessionConfig {
        session_id: Uuid::new_v4(),
        host_id: None,
        display_name: "Mock RDP".to_owned(),
        host: "mock-rdp.corp.internal".to_owned(),
        port: 3389,
        username: "admin".to_owned(),
        domain: None,
        proxy: None,
        options: RdpOptions {
            auto_reconnect: false,
            ..RdpOptions::default()
        },
        pinned_cert_sha256: None,
        approval_ticket_id: None,
    };
    let req = RdpConnectRequest {
        config: cfg,
        password: SecretString::new(secret_marker.to_owned()),
        cert_policy: CertTrustPolicy::StrictFirstUsePrompt,
    };

    // 验证 IronRdpBackend::connect 可直接放入 tokio::spawn（无 HRTB Send 问题）
    let backend_spawn = Arc::clone(&backend);
    let err = tokio::spawn(async move { backend_spawn.connect(req).await })
        .await
        .expect("spawn join")
        .expect_err("closing peer must fail handshake");

    assert_eq!(dial_count.load(Ordering::SeqCst), 1);
    assert!(
        !err.to_string().contains(secret_marker),
        "错误信息不得泄漏 RDP 密码"
    );
    assert!(matches!(backend.state(), RdpSessionState::Failed { .. }));

    // 事件流应包含 Connecting 与 Failed 状态变迁
    let mut saw_connecting = false;
    let mut saw_failed = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            RdpEvent::StateChanged(RdpSessionState::Connecting) => saw_connecting = true,
            RdpEvent::StateChanged(RdpSessionState::Failed { .. }) => saw_failed = true,
            _ => {}
        }
    }
    assert!(saw_connecting && saw_failed);
    backend.disconnect().await.expect("idempotent disconnect");
}
