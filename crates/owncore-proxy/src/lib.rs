//! OwnCore.RDP 统一异步代理池与网络穿透引擎。
//!
//! 职责边界：
//! - 统一输出 [`BoxedAsyncStream`]（`AsyncRead + AsyncWrite + Unpin + Send`），直接供给 `owncore-rdp` 消费；
//! - 支持 Direct TCP、SOCKS5（RFC 1928/1929，默认远端 DNS）、HTTP/HTTPS CONNECT、系统代理与 `russh` SSH 跳板机隧道；
//! - 遵循 `Host -> Group -> Global -> Direct` 三级继承并内置控制面 `reqwest::Client` 独立代理开关与探活能力。

pub mod control_plane;
pub mod dialer;
pub mod http_connect;
pub mod probe;
pub mod socks5;
pub mod ssh_tunnel;
pub mod system_proxy;

pub use control_plane::{
    build_control_plane_client, build_control_plane_client_with_resolver,
    ensure_rustls_ring_provider,
};
pub use dialer::{
    AsyncStream, BoxedAsyncStream, BoxedStream, DirectDialer, ProxyConnector, ProxyDialer,
    ProxyError, ProxySecretResolver, ResolvedSecret, TcpTransportDialer, TransportDialer,
};
pub use http_connect::{
    connect_http_proxy, connect_http_proxy_with_tls_config, connect_http_proxy_with_transport,
    probe_http_proxy_endpoint, probe_http_proxy_endpoint_with_transport,
};
pub use probe::{probe_proxy, probe_target_via_proxy, probe_target_via_proxy_with_timeout};
pub use socks5::{
    connect_socks5, connect_socks5_with_transport, probe_socks5_handshake,
    probe_socks5_handshake_with_transport,
};
pub use ssh_tunnel::{
    ResolvedSshAuth, SshDirectTcpStream, SshHostKeyCallback, SshHostKeyInfo, SshHostKeyPolicy,
    SshSessionPool,
};
pub use system_proxy::{
    DetectedSystemProxy, WindowsInternetSettings, detect_system_proxy,
    detect_system_proxy_for_target, is_bypassed, parse_proxy_url, parse_windows_proxy_server,
    read_windows_internet_settings, split_bypass_rules,
};
