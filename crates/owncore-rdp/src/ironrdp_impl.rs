//! 纯 Rust `IronRdpBackend` 实现与多会话生命周期管理器 [`SessionManager`]。
//!
//! 集成组件：
//! - 传输层：经由 [`owncore_proxy::ProxyDialer`] 建立直连 / SOCKS5 / HTTP(S) CONNECT / 系统代理 / SSH 跳板机流；
//! - 安全层：自定义 [`crate::cert_store::upgrade_tls_with_tofu`] 执行 TOFU SHA-256 指纹钉扎与 `ring` 验签，
//!   随后交由 `ironrdp-connector` 完成 CredSSP / NLA 认证，密码凭据由 `SecretString` (`Zeroizing`) 托管并在退出/禁用重连时立即清零；
//! - 扩展通道：集成 `DISPLAYCONTROL` 动态分辨率调整（[`DisplayControlClient`]）与 `CLIPRDR` 双向文本剪贴板（[`CliprdrClient`]）；
//! - 渲染层：将 IronRDP [`DecodedImage`] 增量脏矩形同步至线程安全双缓冲 [`FrameBuffer`]；
//! - 韧性层：可配置指数退避自动重连（对证书不匹配与认证失败强制停止重连）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_cliprdr::backend::ClipboardMessage;
use ironrdp_connector::connection_activation::{
    ConnectionActivationFactory, ConnectionActivationState,
};
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, Config, ConnectionOutcome, ConnectionResult, ConnectorError,
    ConnectorErrorExt as _, ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize,
    ServerName,
};
use ironrdp_core::WriteBuf;
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_pdu::gcc;
use ironrdp_pdu::rdp::capability_sets::{self, BitmapCodecs};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_pdu::rdp::session_info::ServerAutoReconnect;
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::{
    FramedWrite as _, MovableTokioFramed, NetworkClient, connect_begin, connect_finalize,
    mark_as_upgraded, single_sequence_step,
};
use owncore_crypto::SecretString;
use owncore_protocol::{
    AudioRedirectionMode, ErrorCode, NetworkSpeedProfile, RdpInputEvent, RdpOptions,
    RdpSessionConfig, RdpSessionState, TlsCertFingerprint,
};
use owncore_proxy::{BoxedAsyncStream, ProxyDialer};
use parking_lot::RwLock;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::LocalSet;
use tokio_rustls::client::TlsStream;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::RdpError;
use crate::backend::{RdpBackend, RdpConnectRequest, RdpEvent};
use crate::broadcast::{BroadcastController, BroadcastTarget};
use crate::cert_store::{CertTrustPolicy, CertVerificationDecision, upgrade_tls_with_tofu};
use crate::clipboard::{TextClipboardState, TextCliprdrBackend};
use crate::framebuffer::{DirtyRect, FrameBuffer, FramePixelFormat};
use crate::input::{batch_to_fast_path_events, to_fast_path_events};

/// 自动重连指数退避策略。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconnectPolicy {
    /// 是否启用断线自动重连。
    pub enabled: bool,
    /// 最大重试次数（0 表示不重连）。
    pub max_attempts: u8,
    /// 首次重试基础退避延迟。
    pub initial_delay: Duration,
    /// 指数退避上限延迟。
    pub max_delay: Duration,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            max_attempts: 5,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl ReconnectPolicy {
    /// 从协议层 [`RdpOptions`] 派生重连策略。
    #[must_use]
    pub fn from_rdp_options(options: &RdpOptions) -> Self {
        Self {
            enabled: options.auto_reconnect && options.max_reconnect_attempts > 0,
            max_attempts: options.max_reconnect_attempts,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
        }
    }

    /// 计算第 `attempt`（从 1 开始）次重连的指数退避时长（`initial_delay * 2^(attempt-1)`，上限 `max_delay`）。
    #[must_use]
    pub fn backoff_delay(&self, attempt: u8) -> Duration {
        let shift = u32::from(attempt.saturating_sub(1)).min(10);
        let factor = 1u32 << shift;
        self.initial_delay
            .saturating_mul(factor)
            .min(self.max_delay)
    }
}

enum SessionCommand {
    SendInputs(Vec<RdpInputEvent>),
    Resize {
        width: u16,
        height: u16,
        scale_factor: Option<u16>,
    },
    SetClipboard(String),
    Disconnect,
}

struct ActiveHandle {
    cmd_tx: mpsc::UnboundedSender<SessionCommand>,
    done_rx: oneshot::Receiver<()>,
}

struct BackendShared {
    state: RwLock<RdpSessionState>,
    cert_fingerprint: RwLock<Option<TlsCertFingerprint>>,
    framebuffer: FrameBuffer,
    clipboard_state: TextClipboardState,
    event_tx: broadcast::Sender<RdpEvent>,
    active: RwLock<Option<ActiveHandle>>,
}

impl BackendShared {
    fn set_state(&self, next: RdpSessionState) {
        *self.state.write() = next.clone();
        let _ = self.event_tx.send(RdpEvent::StateChanged(next));
    }
}

/// 纯 Rust IronRDP 会话后端实现。
#[derive(Clone)]
pub struct IronRdpBackend {
    dialer: ProxyDialer,
    pixel_format: FramePixelFormat,
    shared: Arc<BackendShared>,
}

impl Default for IronRdpBackend {
    fn default() -> Self {
        Self::new(ProxyDialer::new(), FramePixelFormat::Bgra8888)
    }
}

impl std::fmt::Debug for IronRdpBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IronRdpBackend")
            .field("backend_name", &"ironrdp")
            .field("pixel_format", &self.pixel_format)
            .field("state", &self.state())
            .finish()
    }
}

impl IronRdpBackend {
    /// 构造绑定指定统一代理拨号器与输出像素格式的 IronRDP 后端。
    #[must_use]
    pub fn new(dialer: ProxyDialer, pixel_format: FramePixelFormat) -> Self {
        let (event_tx, _) = broadcast::channel(128);
        Self {
            dialer,
            pixel_format,
            shared: Arc::new(BackendShared {
                state: RwLock::new(RdpSessionState::Disconnected),
                cert_fingerprint: RwLock::new(None),
                framebuffer: FrameBuffer::new(1280, 720, pixel_format),
                clipboard_state: TextClipboardState::new(),
                event_tx,
                active: RwLock::new(None),
            }),
        }
    }

    /// 返回当前后端绑定的代理拨号器引用。
    #[must_use]
    pub fn dialer(&self) -> &ProxyDialer {
        &self.dialer
    }

    /// 将协议层 [`RdpSessionConfig`] 映射为 `ironrdp_connector::Config`（供内部连接及单元测试验证）。
    pub fn build_ironrdp_config(
        config: &RdpSessionConfig,
        password: &SecretString,
    ) -> Result<Config, RdpError> {
        if config.host.trim().is_empty() {
            return Err(RdpError::InvalidConfig("RDP 目标主机不能为空".to_owned()));
        }
        if config.port == 0 {
            return Err(RdpError::InvalidConfig("RDP 目标端口不能为 0".to_owned()));
        }

        let opts = &config.options;
        let width = if opts.width == 0 { 1280 } else { opts.width };
        let height = if opts.height == 0 { 720 } else { opts.height };
        let scale = u32::from(RdpOptions::clamp_dpi_scale(opts.desktop_scale_factor));

        let mut perf = PerformanceFlags::default();
        if matches!(
            opts.network_speed,
            NetworkSpeedProfile::Modem56k | NetworkSpeedProfile::BroadbandLow
        ) {
            perf.insert(PerformanceFlags::DISABLE_WALLPAPER);
            perf.insert(PerformanceFlags::DISABLE_FULLWINDOWDRAG);
            perf.insert(PerformanceFlags::DISABLE_MENUANIMATIONS);
        }

        Ok(Config {
            desktop_size: DesktopSize { width, height },
            monitor_layout: None,
            desktop_scale_factor: scale,
            desktop_physical_size: None,
            desktop_orientation: None,
            device_scale_factor: Some(100),
            monitor_extended_layout: None,
            relative_mouse_input: false,
            // 启用 NLA 时关闭纯 TLS 回退，防止中间人静默降级跳过 CredSSP
            enable_tls: !opts.enable_nla,
            enable_credssp: opts.enable_nla,
            enable_standard_rdp_security: false,
            credentials: Credentials::UsernamePassword {
                username: config.username.clone(),
                password: password.expose_secret().to_owned(),
            },
            domain: config.domain.clone(),
            client_build: 0,
            client_name: "OwnCoreRDP".to_owned(),
            keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
            keyboard_subtype: 0,
            keyboard_functional_keys_count: 12,
            keyboard_layout: 0x0409,
            connection_type: map_network_speed(opts.network_speed),
            ime_file_name: String::new(),
            bitmap: Some(BitmapConfig {
                lossy_compression: true,
                color_depth: u32::from(opts.color_depth.bits()),
                codecs: BitmapCodecs(Vec::new()),
            }),
            dig_product_id: String::new(),
            client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
            alternate_shell: String::new(),
            work_dir: String::new(),
            remote_application_mode: false,
            rail_support_level: capability_sets::RailSupportLevel::empty(),
            platform: capability_sets::MajorPlatformType::WINDOWS,
            hardware_id: None,
            request_data: None,
            autologon: true,
            enable_audio_playback: matches!(
                opts.audio_mode,
                AudioRedirectionMode::PlayOnThisComputer
            ),
            enable_audio_capture: opts.redirect_microphone,
            performance_flags: perf,
            license_cache: None,
            timezone_info: TimezoneInfo::default(),
            compression_type: None,
            enable_server_pointer: true,
            pointer_software_rendering: true,
            multitransport_flags: None,
            support_dyn_vc_gfx_protocol: false,
        })
    }
}

#[async_trait]
impl RdpBackend for IronRdpBackend {
    fn backend_name(&self) -> &'static str {
        "ironrdp"
    }

    async fn connect(&self, request: RdpConnectRequest) -> Result<TlsCertFingerprint, RdpError> {
        // 先关闭既有会话（若存在）
        let _ = self.disconnect().await;

        self.shared.set_state(RdpSessionState::Connecting);
        let reconnect_policy = ReconnectPolicy::from_rdp_options(&request.config.options);
        let rt_handle = tokio::runtime::Handle::current();

        let (init_tx, init_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        let shared = Arc::clone(&self.shared);
        let dialer = self.dialer.clone();
        let pixel_format = self.pixel_format;
        let thread_name = format!(
            "owncore-rdp-{}",
            &request.config.session_id.to_string()[..8]
        );

        std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                let local = LocalSet::new();
                rt_handle.block_on(local.run_until(async move {
                    let initial_conn = match establish_ironrdp_connection(
                        &dialer,
                        &request.config,
                        &request.password,
                        request.cert_policy.clone(),
                        shared.clipboard_state.clone(),
                        None,
                    )
                    .await
                    {
                        Ok(conn) => conn,
                        Err(err) => {
                            shared.set_state(RdpSessionState::Failed {
                                code: err.error_code(),
                                message: err.to_string(),
                            });
                            let _ = init_tx.send(Err(err));
                            let _ = done_tx.send(());
                            return;
                        }
                    };

                    let cert_fp = initial_conn.cert_fingerprint.clone();
                    *shared.cert_fingerprint.write() = Some(cert_fp.clone());
                    let _ = shared.event_tx.send(RdpEvent::CertificateVerified {
                        fingerprint: cert_fp.clone(),
                        first_use: initial_conn.first_use,
                    });

                    let width = initial_conn.connection_result.desktop_size.width;
                    let height = initial_conn.connection_result.desktop_size.height;
                    shared.framebuffer.resize(width, height);
                    shared.set_state(RdpSessionState::Connected { width, height });

                    // 仅在启用自动重连时于后台任务内存持有 SecretString（断连/任务结束自动 Zeroize）；
                    // 未启用自动重连时立即销毁密码，缩短敏感凭据在内存中的存活窗口。
                    let reconnect_password = if reconnect_policy.enabled {
                        Some(request.password)
                    } else {
                        drop(request.password);
                        None
                    };

                    // 后续自动重连一律强制钉扎首次通过校验的证书指纹，严禁重连期间被 MITM 替换证书
                    let mut pinned_config = request.config;
                    if pinned_config.pinned_cert_sha256.is_none() {
                        pinned_config.pinned_cert_sha256 = Some(cert_fp.sha256_hex.clone());
                    }

                    if init_tx.send(Ok(cert_fp)).is_err() {
                        let _ = done_tx.send(());
                        return;
                    }

                    run_session_lifecycle(
                        shared,
                        dialer,
                        pixel_format,
                        pinned_config,
                        reconnect_password,
                        reconnect_policy,
                        initial_conn,
                        cmd_rx,
                    )
                    .await;
                    let _ = done_tx.send(());
                }));
            })
            .map_err(|e| RdpError::Protocol(format!("启动 RDP 会话驱动线程失败: {e}")))?;

        let cert_fp = init_rx
            .await
            .map_err(|_| RdpError::Protocol("RDP 会话驱动线程在握手完成前意外退出".to_owned()))??;

        *self.shared.active.write() = Some(ActiveHandle { cmd_tx, done_rx });

        Ok(cert_fp)
    }

    async fn disconnect(&self) -> Result<(), RdpError> {
        let handle = self.shared.active.write().take();
        if let Some(active) = handle {
            let _ = active.cmd_tx.send(SessionCommand::Disconnect);
            let _ = tokio::time::timeout(Duration::from_secs(3), active.done_rx).await;
        }
        if self.state().is_active() {
            self.shared.set_state(RdpSessionState::Disconnected);
        }
        Ok(())
    }

    async fn send_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        self.send_inputs(&[event]).await
    }

    async fn send_inputs(&self, events: &[RdpInputEvent]) -> Result<(), RdpError> {
        if events.is_empty() {
            return Ok(());
        }
        let tx = self
            .shared
            .active
            .read()
            .as_ref()
            .map(|h| h.cmd_tx.clone())
            .ok_or(RdpError::NotConnected)?;
        tx.send(SessionCommand::SendInputs(events.to_vec()))
            .map_err(|_| RdpError::NotConnected)
    }

    async fn resize(
        &self,
        width: u16,
        height: u16,
        scale_factor: Option<u16>,
    ) -> Result<(), RdpError> {
        let tx = self
            .shared
            .active
            .read()
            .as_ref()
            .map(|h| h.cmd_tx.clone())
            .ok_or(RdpError::NotConnected)?;
        tx.send(SessionCommand::Resize {
            width,
            height,
            scale_factor,
        })
        .map_err(|_| RdpError::NotConnected)
    }

    async fn set_clipboard(&self, text: String) -> Result<(), RdpError> {
        self.shared.clipboard_state.set_local_text(text.clone());
        let tx = self
            .shared
            .active
            .read()
            .as_ref()
            .map(|h| h.cmd_tx.clone())
            .ok_or(RdpError::NotConnected)?;
        tx.send(SessionCommand::SetClipboard(text))
            .map_err(|_| RdpError::NotConnected)
    }

    fn state(&self) -> RdpSessionState {
        self.shared.state.read().clone()
    }

    fn framebuffer(&self) -> FrameBuffer {
        self.shared.framebuffer.clone()
    }

    fn cert_fingerprint(&self) -> Option<TlsCertFingerprint> {
        self.shared.cert_fingerprint.read().clone()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<RdpEvent> {
        self.shared.event_tx.subscribe()
    }
}

struct EstablishedIronRdp {
    framed: MovableTokioFramed<TlsStream<BoxedAsyncStream>>,
    connection_result: ConnectionResult,
    cert_fingerprint: TlsCertFingerprint,
    first_use: bool,
    clipboard_rx: mpsc::UnboundedReceiver<ClipboardMessage>,
    remote_text_rx: mpsc::UnboundedReceiver<String>,
}

/// 不依赖外部 KDC 代理的轻量 CredSSP 网络客户端占位实现（NTLM/CredSSP 本地完成无需网络外访）。
struct NoopCredsspNetworkClient;

impl NetworkClient for NoopCredsspNetworkClient {
    async fn send(&mut self, _network_request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::reason(
            "CredSSP",
            "当前离线 CredSSP 客户端未配置 Kerberos KDC 代理，请使用 NTLM 凭据认证",
        ))
    }
}

async fn establish_ironrdp_connection(
    dialer: &ProxyDialer,
    config: &RdpSessionConfig,
    password: &SecretString,
    cert_policy: CertTrustPolicy,
    clipboard_state: TextClipboardState,
    auto_reconnect_cookie: Option<ServerAutoReconnect>,
) -> Result<EstablishedIronRdp, RdpError> {
    let ironrdp_cfg = IronRdpBackend::build_ironrdp_config(config, password)?;

    let raw_stream = dialer
        .connect_via_optional_profile(config.proxy.as_ref(), &config.host, config.port)
        .await?;

    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let mut connector = ClientConnector::new(ironrdp_cfg, client_addr);

    if let Some(cookie) = auto_reconnect_cookie {
        connector = connector.with_auto_reconnect_cookie(cookie);
    }

    // 按需挂载 DISPLAYCONTROL 动态虚拟通道
    if config.options.dynamic_resolution {
        let display_control = DisplayControlClient::new(|caps| {
            debug!(
                max_monitors = caps.max_num_monitors(),
                max_area = caps.max_monitor_area(),
                "已收到 RDP 服务端 DisplayControl 能力声明"
            );
            Ok(Vec::new())
        });
        let drdynvc = DrdynvcClient::new().with_dynamic_channel(display_control);
        connector = connector.with_static_channel(drdynvc);
    }

    // 按需挂载 CLIPRDR 双向纯文本剪贴板静态虚拟通道
    let (clipboard_tx, clipboard_rx) = mpsc::unbounded_channel();
    let (remote_text_tx, remote_text_rx) = mpsc::unbounded_channel();
    if config.options.redirect_clipboard {
        let clip_backend = TextCliprdrBackend::new(clipboard_state, clipboard_tx, remote_text_tx);
        let cliprdr = CliprdrClient::new(Box::new(clip_backend));
        connector = connector.with_static_channel(cliprdr);
    }

    // 1. X.224 连接初始化协商
    let mut framed = MovableTokioFramed::new(raw_stream);
    let should_upgrade = connect_begin(&mut framed, &mut connector)
        .await
        .map_err(map_connector_error)?;

    // 2. 升级为受 TOFU SHA-256 指纹钉扎保护的 TLS 流
    let (inner_stream, leftover) = framed.into_inner();
    let (tls_stream, tls_outcome) = upgrade_tls_with_tofu(
        inner_stream,
        &config.host,
        config.pinned_cert_sha256.as_deref(),
        cert_policy,
    )
    .await?;

    let mut tls_framed = MovableTokioFramed::new_with_leftover(tls_stream, leftover);
    let upgraded = mark_as_upgraded(should_upgrade, &mut connector);

    // 3. 完成 CredSSP / NLA 与 RDP 能力协商激活
    let server_name = ServerName::new(config.host.clone());
    let mut net_client = NoopCredsspNetworkClient;
    let outcome = connect_finalize(
        upgraded,
        connector,
        &mut tls_framed,
        &mut net_client,
        server_name,
        tls_outcome.server_public_key,
        None,
    )
    .await
    .map_err(map_connector_error)?;

    let connection_result = match outcome {
        ConnectionOutcome::Connected(res) => res,
        ConnectionOutcome::Redirected(redir) => {
            return Err(RdpError::Protocol(format!(
                "服务器请求会话重定向（session_id={}），当前客户端需重连新目标",
                redir.session_id
            )));
        }
    };

    let first_use = matches!(tls_outcome.decision, CertVerificationDecision::FirstUse(_));

    Ok(EstablishedIronRdp {
        framed: tls_framed,
        connection_result,
        cert_fingerprint: tls_outcome.fingerprint,
        first_use,
        clipboard_rx,
        remote_text_rx,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_session_lifecycle(
    shared: Arc<BackendShared>,
    dialer: ProxyDialer,
    pixel_format: FramePixelFormat,
    config: RdpSessionConfig,
    reconnect_password: Option<SecretString>,
    reconnect_policy: ReconnectPolicy,
    initial_conn: EstablishedIronRdp,
    mut cmd_rx: mpsc::UnboundedReceiver<SessionCommand>,
) {
    let mut current_conn = initial_conn;
    let mut last_arc_cookie: Option<ServerAutoReconnect> = None;

    loop {
        let loop_outcome = drive_active_session(
            &shared,
            pixel_format,
            &mut current_conn,
            &mut cmd_rx,
            &mut last_arc_cookie,
        )
        .await;

        match loop_outcome {
            SessionLoopExit::UserDisconnected => {
                shared.set_state(RdpSessionState::Disconnected);
                let _ = shared.event_tx.send(RdpEvent::Disconnected {
                    reason: "用户主动断开连接".to_owned(),
                });
                break;
            }
            SessionLoopExit::UnexpectedDisconnect(reason) => {
                let Some(ref secret_pass) = reconnect_password else {
                    shared.set_state(RdpSessionState::Disconnected);
                    let _ = shared.event_tx.send(RdpEvent::Disconnected { reason });
                    break;
                };
                if !reconnect_policy.enabled || reconnect_policy.max_attempts == 0 {
                    shared.set_state(RdpSessionState::Disconnected);
                    let _ = shared.event_tx.send(RdpEvent::Disconnected { reason });
                    break;
                }

                // 执行指数退避自动重连（监听用户取消命令，遇到认证失败或证书篡改立即终止）
                let mut reconnected = None;
                let mut abort_reason: Option<(ErrorCode, String)> = None;

                for attempt in 1..=reconnect_policy.max_attempts {
                    shared.set_state(RdpSessionState::Reconnecting {
                        attempt,
                        max_attempts: reconnect_policy.max_attempts,
                    });

                    let delay = reconnect_policy.backoff_delay(attempt);
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        cmd = cmd_rx.recv() => {
                            if matches!(cmd, None | Some(SessionCommand::Disconnect)) {
                                shared.set_state(RdpSessionState::Disconnected);
                                let _ = shared.event_tx.send(RdpEvent::Disconnected {
                                    reason: "重连期间用户主动断开".to_owned(),
                                });
                                return;
                            }
                        }
                    }

                    match establish_ironrdp_connection(
                        &dialer,
                        &config,
                        secret_pass,
                        CertTrustPolicy::StrictFirstUsePrompt,
                        shared.clipboard_state.clone(),
                        last_arc_cookie.clone(),
                    )
                    .await
                    {
                        Ok(new_conn) => {
                            let w = new_conn.connection_result.desktop_size.width;
                            let h = new_conn.connection_result.desktop_size.height;
                            shared.framebuffer.resize(w, h);
                            shared.set_state(RdpSessionState::Connected {
                                width: w,
                                height: h,
                            });
                            reconnected = Some(new_conn);
                            break;
                        }
                        Err(err) => {
                            let fatal = matches!(
                                err,
                                RdpError::CertificateMismatch { .. }
                                    | RdpError::CertificateFirstUse { .. }
                                    | RdpError::CertificateRejected(_)
                                    | RdpError::AuthFailed(_)
                                    | RdpError::InvalidConfig(_)
                            );
                            if fatal {
                                abort_reason = Some((err.error_code(), err.to_string()));
                                break;
                            }
                            warn!(
                                attempt,
                                max = reconnect_policy.max_attempts,
                                error = %err,
                                "RDP 自动重连尝试失败"
                            );
                            if attempt == reconnect_policy.max_attempts {
                                abort_reason = Some((err.error_code(), err.to_string()));
                            }
                        }
                    }
                }

                if let Some(new_conn) = reconnected {
                    current_conn = new_conn;
                    continue;
                }

                let (code, message) = abort_reason.unwrap_or((ErrorCode::RdpDisconnected, reason));
                shared.set_state(RdpSessionState::Failed {
                    code,
                    message: message.clone(),
                });
                let _ = shared
                    .event_tx
                    .send(RdpEvent::Disconnected { reason: message });
                break;
            }
        }
    }
}

enum SessionLoopExit {
    UserDisconnected,
    UnexpectedDisconnect(String),
}

async fn drive_active_session(
    shared: &Arc<BackendShared>,
    pixel_format: FramePixelFormat,
    conn: &mut EstablishedIronRdp,
    cmd_rx: &mut mpsc::UnboundedReceiver<SessionCommand>,
    last_arc_cookie: &mut Option<ServerAutoReconnect>,
) -> SessionLoopExit {
    let mut width = conn.connection_result.desktop_size.width;
    let mut height = conn.connection_result.desktop_size.height;

    let mut image = DecodedImage::new(pixel_format.to_ironrdp_pixel_format(), width, height);
    let static_channels = std::mem::take(&mut conn.connection_result.static_channels);
    let activation_factory = conn.connection_result.activation_factory.clone();

    let mut active_stage = ActiveStageBuilder {
        static_channels,
        user_channel_id: conn.connection_result.user_channel_id,
        io_channel_id: conn.connection_result.io_channel_id,
        message_channel_id: conn.connection_result.message_channel_id,
        share_id: conn.connection_result.share_id,
        compression_type: conn.connection_result.compression_type,
        enable_server_pointer: conn.connection_result.enable_server_pointer,
        pointer_software_rendering: conn.connection_result.pointer_software_rendering,
    }
    .build();

    let mut cliprdr_timer = tokio::time::interval(Duration::from_secs(5));
    cliprdr_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            pdu_res = conn.framed.read_pdu() => {
                let (action, payload) = match pdu_res {
                    Ok(pair) => pair,
                    Err(io_err) => {
                        return SessionLoopExit::UnexpectedDisconnect(format!("底层连接中断: {io_err}"));
                    }
                };
                let received_at = conn.framed.last_read_at();
                let outputs = match active_stage.process(&mut image, action, &payload, received_at) {
                    Ok(out) => out,
                    Err(err) => {
                        return SessionLoopExit::UnexpectedDisconnect(format!("RDP 帧解码异常: {err}"));
                    }
                };

                for output in outputs {
                    match output {
                        ActiveStageOutput::ResponseFrame(frame) => {
                            if !frame.is_empty() && let Err(e) = conn.framed.write_all(&frame).await {
                                return SessionLoopExit::UnexpectedDisconnect(format!("发送 RDP 响应帧失败: {e}"));
                            }
                        }
                        ActiveStageOutput::GraphicsUpdate(rect) => {
                            if let Ok(ver) = shared.framebuffer.apply_decoded_image_region(&image, &rect) {
                                let _ = shared.event_tx.send(RdpEvent::FrameUpdated {
                                    version: ver,
                                    dirty_rect: DirtyRect::from_inclusive(&rect),
                                    width: image.width(),
                                    height: image.height(),
                                });
                            }
                        }
                        ActiveStageOutput::AutoReconnectCookie(cookie) => {
                            *last_arc_cookie = Some(cookie);
                        }
                        ActiveStageOutput::DeactivateAll => {
                            match perform_reactivation(
                                &mut conn.framed,
                                &activation_factory,
                                &mut active_stage,
                                &mut image,
                                pixel_format,
                                shared,
                            ).await {
                                Ok((new_w, new_h)) => {
                                    width = new_w;
                                    height = new_h;
                                }
                                Err(err) => {
                                    return SessionLoopExit::UnexpectedDisconnect(err.to_string());
                                }
                            }
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            return SessionLoopExit::UnexpectedDisconnect(reason.description());
                        }
                        _ => {}
                    }
                }
            }

            cmd = cmd_rx.recv() => {
                match cmd {
                    None | Some(SessionCommand::Disconnect) => {
                        if let Ok(outputs) = active_stage.graceful_shutdown() {
                            for out in outputs {
                                if let ActiveStageOutput::ResponseFrame(frame) = out
                                    && !frame.is_empty()
                                {
                                    let _ = conn.framed.write_all(&frame).await;
                                }
                            }
                        }
                        return SessionLoopExit::UserDisconnected;
                    }
                    Some(SessionCommand::SendInputs(events)) => {
                        let fastpath_events = if events.len() == 1 {
                            to_fast_path_events(&events[0], width, height)
                        } else {
                            batch_to_fast_path_events(&events, width, height)
                        };
                        if let Ok(outputs) = active_stage.process_fastpath_input(&mut image, &fastpath_events) {
                            for out in outputs {
                                match out {
                                    ActiveStageOutput::ResponseFrame(frame) => {
                                        if !frame.is_empty() && let Err(e) = conn.framed.write_all(&frame).await {
                                            return SessionLoopExit::UnexpectedDisconnect(format!("发送输入 PDU 失败: {e}"));
                                        }
                                    }
                                    ActiveStageOutput::GraphicsUpdate(rect) => {
                                        if let Ok(ver) = shared.framebuffer.apply_decoded_image_region(&image, &rect) {
                                            let _ = shared.event_tx.send(RdpEvent::FrameUpdated {
                                                version: ver,
                                                dirty_rect: DirtyRect::from_inclusive(&rect),
                                                width: image.width(),
                                                height: image.height(),
                                            });
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    Some(SessionCommand::Resize { width: req_w, height: req_h, scale_factor }) => {
                        let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(u32::from(req_w), u32::from(req_h));
                        let scale = scale_factor.map(|s| u32::from(RdpOptions::clamp_dpi_scale(s)));
                        if let Some(Ok(frame)) = active_stage.encode_resize(adj_w, adj_h, scale, None)
                            && !frame.is_empty()
                            && let Err(e) = conn.framed.write_all(&frame).await
                        {
                            return SessionLoopExit::UnexpectedDisconnect(format!("发送动态分辨率 PDU 失败: {e}"));
                        }
                    }
                    Some(SessionCommand::SetClipboard(text)) => {
                        shared.clipboard_state.set_local_text(text);
                        let formats = TextCliprdrBackend::unicode_text_format_list();
                        if let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>()
                            && let Ok(msgs) = cliprdr.initiate_copy(&formats)
                            && let Ok(frame) = active_stage.process_svc_processor_messages(msgs)
                            && !frame.is_empty()
                            && let Err(e) = conn.framed.write_all(&frame).await
                        {
                            return SessionLoopExit::UnexpectedDisconnect(format!("发送剪贴板公告失败: {e}"));
                        }
                    }
                }
            }

            clip_msg = conn.clipboard_rx.recv() => {
                if let Some(msg) = clip_msg
                    && let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>()
                {
                    let svc_res = match msg {
                        ClipboardMessage::SendInitiateCopy(formats) => cliprdr.initiate_copy(&formats),
                        ClipboardMessage::SendFormatData(resp) => cliprdr.submit_format_data(resp),
                        ClipboardMessage::SendInitiatePaste(format_id) => cliprdr.initiate_paste(format_id),
                        ClipboardMessage::SendFileContentsResponse(resp) => cliprdr.submit_file_contents(resp),
                        _ => continue,
                    };
                    if let Ok(msgs) = svc_res
                        && let Ok(frame) = active_stage.process_svc_processor_messages(msgs)
                        && !frame.is_empty()
                        && let Err(e) = conn.framed.write_all(&frame).await
                    {
                        return SessionLoopExit::UnexpectedDisconnect(format!("发送剪贴板通道消息失败: {e}"));
                    }
                }
            }

            remote_text = conn.remote_text_rx.recv() => {
                if let Some(text) = remote_text {
                    let _ = shared.event_tx.send(RdpEvent::ClipboardTextReceived(text));
                }
            }

            _ = cliprdr_timer.tick() => {
                if let Some(cliprdr) = active_stage.get_svc_processor_mut::<CliprdrClient>()
                    && let Ok(msgs) = cliprdr.drive_timeouts()
                    && let Ok(frame) = active_stage.process_svc_processor_messages(msgs)
                    && !frame.is_empty()
                    && let Err(e) = conn.framed.write_all(&frame).await
                {
                    return SessionLoopExit::UnexpectedDisconnect(format!("发送剪贴板清理消息失败: {e}"));
                }
            }
        }
    }
}

async fn perform_reactivation(
    framed: &mut MovableTokioFramed<TlsStream<BoxedAsyncStream>>,
    activation_factory: &ConnectionActivationFactory,
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    pixel_format: FramePixelFormat,
    shared: &Arc<BackendShared>,
) -> Result<(u16, u16), RdpError> {
    let mut seq = activation_factory.create();
    let mut buf = WriteBuf::new();

    loop {
        single_sequence_step(framed, &mut seq, &mut buf)
            .await
            .map_err(map_connector_error)?;

        match seq.connection_activation_state() {
            ConnectionActivationState::Finalized {
                desktop_size,
                share_id,
                static_channel_chunk_size,
                enable_server_pointer,
                pointer_software_rendering,
                ..
            } => {
                let ok = active_stage.reactivate(
                    activation_factory.io_channel_id(),
                    activation_factory.user_channel_id(),
                    share_id,
                    enable_server_pointer,
                    pointer_software_rendering,
                    static_channel_chunk_size,
                );
                if !ok {
                    return Err(RdpError::Protocol(
                        "Deactivation-Reactivation 协商出的静态通道分片大小无效".to_owned(),
                    ));
                }
                *image = DecodedImage::new(
                    pixel_format.to_ironrdp_pixel_format(),
                    desktop_size.width,
                    desktop_size.height,
                );
                shared
                    .framebuffer
                    .resize(desktop_size.width, desktop_size.height);
                shared.set_state(RdpSessionState::Connected {
                    width: desktop_size.width,
                    height: desktop_size.height,
                });
                let _ = shared.event_tx.send(RdpEvent::Resized {
                    width: desktop_size.width,
                    height: desktop_size.height,
                });
                return Ok((desktop_size.width, desktop_size.height));
            }
            ConnectionActivationState::Redirected { redirection } => {
                return Err(RdpError::Protocol(format!(
                    "重新激活期间收到服务端会话重定向（session_id={}）",
                    redirection.session_id
                )));
            }
            _ => {}
        }
    }
}

fn map_network_speed(speed: NetworkSpeedProfile) -> gcc::ConnectionType {
    match speed {
        NetworkSpeedProfile::AutoDetect => gcc::ConnectionType::Autodetect,
        NetworkSpeedProfile::Modem56k => gcc::ConnectionType::Modem,
        NetworkSpeedProfile::BroadbandLow => gcc::ConnectionType::BroadbandLow,
        NetworkSpeedProfile::Satellite => gcc::ConnectionType::Satellite,
        NetworkSpeedProfile::BroadbandHigh => gcc::ConnectionType::BroadbandHigh,
        NetworkSpeedProfile::Wan => gcc::ConnectionType::Wan,
        NetworkSpeedProfile::Lan => gcc::ConnectionType::Lan,
    }
}

fn map_connector_error(err: ConnectorError) -> RdpError {
    match err.kind() {
        ConnectorErrorKind::Credssp(_) | ConnectorErrorKind::AccessDenied => {
            RdpError::AuthFailed(format!("RDP CredSSP/NLA 身份认证失败: {err}"))
        }
        ConnectorErrorKind::Negotiation(neg) => {
            RdpError::Protocol(format!("RDP 安全协议协商失败: {neg}"))
        }
        _ => RdpError::Protocol(format!("RDP 连接握手异常: {err}")),
    }
}

/// 将任意 `Arc<dyn RdpBackend>` 适配为群控广播目标，便于 `SessionManager` 统一托管。
struct BackendBroadcastAdapter(Arc<dyn RdpBackend>);

#[async_trait]
impl BroadcastTarget for BackendBroadcastAdapter {
    async fn send_broadcast_input(&self, event: RdpInputEvent) -> Result<(), RdpError> {
        self.0.send_input(event).await
    }

    fn desktop_dimensions(&self) -> (u16, u16) {
        self.0.framebuffer().dimensions()
    }
}

/// 多会话生命周期管理器（统一管理全部活跃 [`RdpBackend`] 实例并与 [`BroadcastController`] 联动）。
pub struct SessionManager {
    dialer: ProxyDialer,
    pixel_format: FramePixelFormat,
    sessions: RwLock<HashMap<Uuid, Arc<dyn RdpBackend>>>,
    broadcast: Arc<BroadcastController>,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new(ProxyDialer::new(), FramePixelFormat::Bgra8888)
    }
}

impl std::fmt::Debug for SessionManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionManager")
            .field("session_count", &self.sessions.read().len())
            .field("pixel_format", &self.pixel_format)
            .finish()
    }
}

impl SessionManager {
    /// 创建多会话管理器。
    #[must_use]
    pub fn new(dialer: ProxyDialer, pixel_format: FramePixelFormat) -> Self {
        Self {
            dialer,
            pixel_format,
            sessions: RwLock::new(HashMap::new()),
            broadcast: Arc::new(BroadcastController::new()),
        }
    }

    /// 获取内置的协议层群控广播控制器句柄。
    #[must_use]
    pub fn broadcast(&self) -> Arc<BroadcastController> {
        Arc::clone(&self.broadcast)
    }

    /// 手动注册自定义或 Mock 的 [`RdpBackend`] 实例并接入群控控制器。
    pub fn register_session(&self, session_id: Uuid, backend: Arc<dyn RdpBackend>) {
        let adapter: Arc<dyn BroadcastTarget> =
            Arc::new(BackendBroadcastAdapter(Arc::clone(&backend)));
        self.sessions.write().insert(session_id, backend);
        self.broadcast.register_session(session_id, adapter, None);
    }

    /// 使用纯 Rust [`IronRdpBackend`] 建立新会话并注册至管理器与群控控制器。
    pub async fn connect_ironrdp_session(
        &self,
        request: RdpConnectRequest,
    ) -> Result<(Uuid, TlsCertFingerprint), RdpError> {
        let session_id = request.config.session_id;
        let backend = Arc::new(IronRdpBackend::new(self.dialer.clone(), self.pixel_format));
        let cert = backend.connect(request).await?;
        self.register_session(session_id, backend);
        Ok((session_id, cert))
    }

    /// 按会话 ID 获取后端句柄。
    #[must_use]
    pub fn get_session(&self, session_id: Uuid) -> Option<Arc<dyn RdpBackend>> {
        self.sessions.read().get(&session_id).cloned()
    }

    /// 列出全部已注册会话 ID。
    #[must_use]
    pub fn session_ids(&self) -> Vec<Uuid> {
        self.sessions.read().keys().copied().collect()
    }

    /// 返回当前已注册会话数量。
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.read().len()
    }

    /// 断开并移除单个会话，同时从群控控制器注销。
    pub async fn disconnect_session(&self, session_id: Uuid) -> Result<(), RdpError> {
        self.broadcast.unregister_session(session_id);
        let removed = self.sessions.write().remove(&session_id);
        if let Some(backend) = removed {
            backend.disconnect().await?;
            Ok(())
        } else {
            Err(RdpError::SessionNotFound(session_id))
        }
    }

    /// 断开并清理全部活跃会话，同时中止群控广播。
    pub async fn disconnect_all(&self) {
        self.broadcast.stop();
        let all: Vec<(Uuid, Arc<dyn RdpBackend>)> = {
            let mut guard = self.sessions.write();
            guard.drain().collect()
        };
        for (id, backend) in all {
            self.broadcast.unregister_session(id);
            let _ = backend.disconnect().await;
        }
    }
}
