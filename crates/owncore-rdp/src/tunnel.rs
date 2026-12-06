//! 一次性本地回环代理隧道：将 `owncore-proxy` 上游流桥接为 `mstscax.dll` 可直连的 `127.0.0.1:<ephemeral_port>`。
//!
//! 路由与安全设计：
//! - **直连零开销**：当目标解析为 `Direct`（未绑定代理、`ProxyKind::Direct`，或 `ProxyKind::System` 命中系统直连/绕过列表）时，
//!   直接返回真实 `host:port` 交给 `mstscax.dll`，避免无谓回环开销及 TLS 证书主机名警告；
//! - **一次性单次接入**：代理模式（`Socks5` / `HttpConnect` / `System` / `SshJump`）先经 [`ProxyDialer`] 建立上游字节流，
//!   再绑定 `127.0.0.1:0` 临时监听器，设置默认 30 秒 `accept` 超时；接入首个本地连接后**立即关闭并丢弃监听 socket**，
//!   杜绝任何其他本地进程抢连同一端口；
//! - **即时回收**：调用 [`LoopbackTunnel::close`] 或 `Drop` 时立即中止双向转发任务并释放本地端口与上游连接。

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use owncore_protocol::{ProxyKind, ProxyProfile};
use owncore_proxy::{
    BoxedAsyncStream, DetectedSystemProxy, ProxyDialer, detect_system_proxy_for_target,
};
use parking_lot::Mutex;
use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::RdpError;

/// 本地回环监听器等待 `mstscax.dll` 首个接入的默认超时（30 秒）。
pub const DEFAULT_TUNNEL_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// 一次性本地连接接入器抽象（按值消费 `self`，在类型系统层保证仅接受单次连接并立即释放监听资源）。
#[async_trait]
pub trait TunnelAcceptor: Send + 'static {
    /// 等待并接受唯一一个本地连接流，返回时自身已被消费丢弃。
    async fn accept_one(self: Box<Self>) -> std::io::Result<BoxedAsyncStream>;
}

struct TcpLoopbackAcceptor {
    listener: TcpListener,
}

#[async_trait]
impl TunnelAcceptor for TcpLoopbackAcceptor {
    async fn accept_one(self: Box<Self>) -> std::io::Result<BoxedAsyncStream> {
        let Self { listener } = *self;
        let (stream, peer) = listener.accept().await?;
        // 接入首个连接后立即显式关闭监听 socket，禁止后续任何本地进程连接同一端口
        drop(listener);
        if !peer.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("拦截非回环来源连接到本地 RDP 隧道: {peer}"),
            ));
        }
        let _ = stream.set_nodelay(true);
        Ok(Box::pin(stream))
    }
}

/// 端点解析结果：直连目标地址或已就绪的一次性本地回环代理隧道。
#[derive(Debug)]
pub enum ResolvedEndpoint {
    /// 直连模式：直接将真实主机名与端口交给 `mstscax.dll`。
    Direct { host: String, port: u16 },
    /// 代理隧道模式：通过一次性 `127.0.0.1:<ephemeral_port>` 转发至上游代理流。
    Tunneled {
        target_host: String,
        target_port: u16,
        tunnel: LoopbackTunnel,
    },
}

impl ResolvedEndpoint {
    /// 返回应配置给 `mstscax.dll` `Server` 属性的目标地址。
    #[must_use]
    pub fn connect_host(&self) -> &str {
        match self {
            Self::Direct { host, .. } => host.as_str(),
            Self::Tunneled { tunnel, .. } => tunnel.host(),
        }
    }

    /// 返回应配置给 `mstscax.dll` `RDPPort` 属性的目标端口。
    #[must_use]
    pub fn connect_port(&self) -> u16 {
        match self {
            Self::Direct { port, .. } => *port,
            Self::Tunneled { tunnel, .. } => tunnel.port(),
        }
    }

    /// 是否经过本地回环代理隧道。
    #[must_use]
    pub const fn is_tunneled(&self) -> bool {
        matches!(self, Self::Tunneled { .. })
    }

    /// 提取底层隧道所有权（直连模式返回 `None`），由会话宿主托管其生命周期。
    #[must_use]
    pub fn into_tunnel(self) -> Option<LoopbackTunnel> {
        match self {
            Self::Direct { .. } => None,
            Self::Tunneled { tunnel, .. } => Some(tunnel),
        }
    }
}

/// 一次性 `127.0.0.1:0` 本地回环代理隧道（Drop 时自动中止转发并释放端口）。
pub struct LoopbackTunnel {
    local_addr: SocketAddr,
    closed: Arc<AtomicBool>,
    shutdown: Arc<Notify>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for LoopbackTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackTunnel")
            .field("local_addr", &self.local_addr)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl LoopbackTunnel {
    /// 先通过 [`ProxyDialer`] 建立上游代理流，再启动一次性 `127.0.0.1:0` 回环监听与双向转发。
    pub async fn open(
        dialer: &ProxyDialer,
        profile: &ProxyProfile,
        target_host: &str,
        target_port: u16,
        accept_timeout: Duration,
    ) -> Result<Self, RdpError> {
        let upstream = dialer
            .connect_via_profile(profile, target_host, target_port)
            .await?;
        Self::start_with_stream(upstream, accept_timeout).await
    }

    /// 使用既有上游异步字节流启动一次性 `127.0.0.1:0` 本地回环隧道。
    pub async fn start_with_stream(
        upstream: BoxedAsyncStream,
        accept_timeout: Duration,
    ) -> Result<Self, RdpError> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let local_addr = listener.local_addr()?;
        let acceptor = Box::new(TcpLoopbackAcceptor { listener });
        Ok(Self::start_with_acceptor(
            local_addr,
            acceptor,
            upstream,
            accept_timeout,
        ))
    }

    /// 使用自定义 [`TunnelAcceptor`] 启动一次性双向转发任务（生产由 `TcpLoopbackAcceptor` 驱动，单测可注入内存双工流）。
    #[must_use]
    pub fn start_with_acceptor(
        local_addr: SocketAddr,
        acceptor: Box<dyn TunnelAcceptor>,
        mut upstream: BoxedAsyncStream,
        accept_timeout: Duration,
    ) -> Self {
        let timeout = if accept_timeout.is_zero() {
            DEFAULT_TUNNEL_ACCEPT_TIMEOUT
        } else {
            accept_timeout
        };

        let closed = Arc::new(AtomicBool::new(false));
        let shutdown = Arc::new(Notify::new());

        let closed_bg = Arc::clone(&closed);
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = tokio::spawn(async move {
            let accept_res = tokio::select! {
                () = shutdown_bg.notified() => {
                    let _ = upstream.shutdown().await;
                    closed_bg.store(true, Ordering::Release);
                    return;
                }
                res = tokio::time::timeout(timeout, acceptor.accept_one()) => res,
            };

            let mut local_stream = match accept_res {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => {
                    warn!(local_addr = %local_addr, error = %err, "本地回环隧道接受连接失败");
                    let _ = upstream.shutdown().await;
                    closed_bg.store(true, Ordering::Release);
                    return;
                }
                Err(_) => {
                    debug!(local_addr = %local_addr, "本地回环隧道等待首个连接超时，已释放端口");
                    let _ = upstream.shutdown().await;
                    closed_bg.store(true, Ordering::Release);
                    return;
                }
            };

            tokio::select! {
                () = shutdown_bg.notified() => {}
                res = copy_bidirectional(&mut local_stream, &mut upstream) => {
                    if let Err(err) = res {
                        debug!(local_addr = %local_addr, error = %err, "本地回环隧道双向转发结束");
                    }
                }
            }

            let _ = local_stream.shutdown().await;
            let _ = upstream.shutdown().await;
            closed_bg.store(true, Ordering::Release);
        });

        Self {
            local_addr,
            closed,
            shutdown,
            task: Mutex::new(Some(handle)),
        }
    }

    /// 返回本地回环监听地址 `127.0.0.1:<ephemeral_port>`。
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// 返回本地回环主机名字符串 `"127.0.0.1"`。
    #[must_use]
    pub const fn host(&self) -> &'static str {
        "127.0.0.1"
    }

    /// 返回系统分配的临时本地回环端口。
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.local_addr.port()
    }

    /// 返回隧道是否已结束或已主动关闭。
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// 立即关闭隧道、中止后台转发任务并释放监听/连接资源。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.notify_waiters();
        if let Some(handle) = self.task.lock().take() {
            handle.abort();
        }
    }
}

impl Drop for LoopbackTunnel {
    fn drop(&mut self) {
        self.close();
    }
}

/// 根据最终代理配置决定直连目标还是开启一次性本地回环代理隧道（默认 30 秒 accept 超时）。
pub async fn resolve_endpoint(
    dialer: &ProxyDialer,
    profile: Option<&ProxyProfile>,
    target_host: &str,
    target_port: u16,
) -> Result<ResolvedEndpoint, RdpError> {
    resolve_endpoint_with_timeout(
        dialer,
        profile,
        target_host,
        target_port,
        DEFAULT_TUNNEL_ACCEPT_TIMEOUT,
    )
    .await
}

/// 带自定义回环 `accept` 超时的端点解析函数。
pub async fn resolve_endpoint_with_timeout(
    dialer: &ProxyDialer,
    profile: Option<&ProxyProfile>,
    target_host: &str,
    target_port: u16,
    accept_timeout: Duration,
) -> Result<ResolvedEndpoint, RdpError> {
    let trimmed_host = target_host.trim();
    if trimmed_host.is_empty() {
        return Err(RdpError::InvalidConfig("RDP 目标主机不能为空".to_owned()));
    }
    if target_port == 0 {
        return Err(RdpError::InvalidConfig("RDP 目标端口不能为 0".to_owned()));
    }

    let Some(proxy) = profile else {
        return Ok(ResolvedEndpoint::Direct {
            host: trimmed_host.to_owned(),
            port: target_port,
        });
    };

    match proxy.kind {
        ProxyKind::Direct => Ok(ResolvedEndpoint::Direct {
            host: trimmed_host.to_owned(),
            port: target_port,
        }),
        ProxyKind::System => {
            if matches!(
                detect_system_proxy_for_target(trimmed_host, target_port),
                DetectedSystemProxy::Direct
            ) {
                return Ok(ResolvedEndpoint::Direct {
                    host: trimmed_host.to_owned(),
                    port: target_port,
                });
            }
            let tunnel =
                LoopbackTunnel::open(dialer, proxy, trimmed_host, target_port, accept_timeout)
                    .await?;
            Ok(ResolvedEndpoint::Tunneled {
                target_host: trimmed_host.to_owned(),
                target_port,
                tunnel,
            })
        }
        ProxyKind::Socks5 | ProxyKind::HttpConnect | ProxyKind::SshJump => {
            let tunnel =
                LoopbackTunnel::open(dialer, proxy, trimmed_host, target_port, accept_timeout)
                    .await?;
            Ok(ResolvedEndpoint::Tunneled {
                target_host: trimmed_host.to_owned(),
                target_port,
                tunnel,
            })
        }
    }
}
