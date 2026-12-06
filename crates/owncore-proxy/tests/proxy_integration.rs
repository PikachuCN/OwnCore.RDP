//! `owncore-proxy` 集成测试：
//! - 覆盖直连、SOCKS5（无认证 + RFC 1929 密码认证 + `ATYP=0x03` 远端 DNS）、HTTP CONNECT（Basic 认证 + IPv6 + 零预读丢字节）、
//!   真实 `russh::server` SSH 跳板机隧道（密码/Ed25519 私钥 + 会话复用池 + 主机指纹钉扎/TOFU/篡改拦截）、
//!   三级继承链与 `ProxySecretResolver`、代理与目标探活、控制面客户端与系统代理解析；
//! - 全协议套件通过 `TransportDialer` + `tokio::io::duplex` 无条件在受限沙箱内完整运行；
//! - 另附真实 `tokio::net::TcpListener` 本地回环套接字集成测试（若 Windows AppContainer 沙箱返回 `WSAEACCES (10013)` 则明确提示跳过套接字段，非沙箱环境全量执行）。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use owncore_crypto::{SecretString, random_bytes};
use owncore_protocol::{
    ControlPlaneProxyConfig, ControlPlaneProxyMode, ErrorCode, ProxyAuth, ProxyBinding, ProxyKind,
    ProxyProfile, SensitiveString, SshAuth,
};
use owncore_proxy::{
    BoxedAsyncStream, DetectedSystemProxy, DirectDialer, ProxyDialer, ProxyError,
    ProxySecretResolver, ResolvedSecret, SshHostKeyPolicy, TransportDialer,
    build_control_plane_client, ensure_rustls_ring_provider, is_bypassed, parse_proxy_url,
    parse_windows_proxy_server, probe_proxy, probe_target_via_proxy,
    probe_target_via_proxy_with_timeout, split_bypass_rules,
};
use russh::keys::ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, private::Ed25519Keypair};
use russh::server::{self, Auth, ChannelOpenHandle, Handler, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelOpenFailure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

fn make_profile(kind: ProxyKind, host: &str, port: u16, auth: ProxyAuth) -> ProxyProfile {
    ProxyProfile {
        id: Uuid::new_v4(),
        name: format!("test-{kind:?}"),
        kind,
        host: host.to_owned(),
        port,
        use_tls: false,
        remote_dns: true,
        auth,
        ssh_auth: None,
        ssh_host_key_sha256: None,
        connect_timeout_ms: 3_000,
        notes: String::new(),
        updated_at: 0,
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// 内存全双工传输路由：将指定 `(host, port)` 路由到对应的异步协议处理闭包，用于无套接字全协议验证。
type RouteHandler = Arc<dyn Fn(BoxedAsyncStream) + Send + Sync>;

#[derive(Clone, Default)]
struct DuplexRouterTransport {
    routes: Arc<Mutex<HashMap<(String, u16), RouteHandler>>>,
}

impl DuplexRouterTransport {
    fn new() -> Self {
        Self::default()
    }

    fn register<F>(&self, host: &str, port: u16, handler: F)
    where
        F: Fn(BoxedAsyncStream) + Send + Sync + 'static,
    {
        self.routes
            .lock()
            .expect("lock routes")
            .insert((host.to_ascii_lowercase(), port), Arc::new(handler));
    }

    fn register_echo(&self, host: &str, port: u16, banner: &'static [u8]) {
        self.register(host, port, move |stream| {
            tokio::spawn(serve_echo_stream(stream, banner));
        });
    }
}

#[async_trait]
impl TransportDialer for DuplexRouterTransport {
    async fn connect_transport(
        &self,
        host: &str,
        port: u16,
        _timeout: Duration,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let handler = self
            .routes
            .lock()
            .expect("lock routes")
            .get(&(host.to_ascii_lowercase(), port))
            .cloned();
        let Some(handler) = handler else {
            return Err(ProxyError::Io(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("mock route {host}:{port} not registered"),
            )));
        };

        let (client_half, server_half) = tokio::io::duplex(64 * 1024);
        handler(Box::pin(server_half));
        Ok(Box::pin(client_half))
    }
}

/// 通用回显服务处理协程（建连后立即发出 `banner`，随后原样回显全部字节）。
async fn serve_echo_stream<S>(mut stream: S, banner: &'static [u8])
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !banner.is_empty() && stream.write_all(banner).await.is_err() {
        return;
    }
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedSocksTarget {
    atyp: u8,
    host: String,
    port: u16,
    authed_user: Option<String>,
}

/// 通用 Mock SOCKS5 服务端处理逻辑（支持无认证 / RFC 1929 密码认证 / ATYP=0x03 远端域名记录）。
async fn serve_mock_socks5_stream<S, F, Fut>(
    mut client: S,
    required_auth: Option<(&'static str, &'static str)>,
    recorded: Arc<Mutex<Vec<RecordedSocksTarget>>>,
    open_upstream: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = io::Result<BoxedAsyncStream>>,
{
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
        return;
    }
    let nmethods = usize::from(hdr[1]);
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }

    let mut authed_user = None;
    if let Some((exp_u, exp_p)) = required_auth {
        if !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
        if client.write_all(&[0x05, 0x02]).await.is_err() {
            return;
        }
        let mut auth_hdr = [0u8; 2];
        if client.read_exact(&mut auth_hdr).await.is_err() || auth_hdr[0] != 0x01 {
            return;
        }
        let mut user = vec![0u8; usize::from(auth_hdr[1])];
        if client.read_exact(&mut user).await.is_err() {
            return;
        }
        let mut plen = [0u8; 1];
        if client.read_exact(&mut plen).await.is_err() {
            return;
        }
        let mut pass = vec![0u8; usize::from(plen[0])];
        if client.read_exact(&mut pass).await.is_err() {
            return;
        }
        let u_str = String::from_utf8_lossy(&user).into_owned();
        let p_str = String::from_utf8_lossy(&pass).into_owned();
        if u_str == exp_u && p_str == exp_p {
            authed_user = Some(u_str);
            if client.write_all(&[0x01, 0x00]).await.is_err() {
                return;
            }
        } else {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return;
        }
    } else {
        if !methods.contains(&0x00) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
        if client.write_all(&[0x05, 0x00]).await.is_err() {
            return;
        }
    }

    let mut req_hdr = [0u8; 4];
    if client.read_exact(&mut req_hdr).await.is_err() {
        return;
    }
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }
    let atyp = req_hdr[3];
    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            std::net::Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut dom = vec![0u8; usize::from(len[0])];
            if client.read_exact(&mut dom).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&dom).into_owned()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            std::net::Ipv6Addr::from(ip).to_string()
        }
        _ => return,
    };
    let mut port_buf = [0u8; 2];
    if client.read_exact(&mut port_buf).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_buf);

    recorded.lock().expect("lock").push(RecordedSocksTarget {
        atyp,
        host: host.clone(),
        port,
        authed_user,
    });

    if host == "refuse.invalid" {
        let _ = client
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let Ok(mut upstream) = open_upstream().await else {
        let _ = client
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    };

    // 返回域名类型 BND.ADDR 验证完整消费逻辑
    let mut reply = vec![0x05, 0x00, 0x00, 0x03, 9];
    reply.extend_from_slice(b"localhost");
    reply.extend_from_slice(&3389u16.to_be_bytes());
    if client.write_all(&reply).await.is_err() {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// 通用 Mock HTTP CONNECT 服务端处理逻辑（支持 Basic 认证与权威段记录）。
async fn serve_mock_http_connect_stream<S, F, Fut>(
    mut client: S,
    required_auth: Option<(&'static str, &'static str)>,
    recorded_targets: Arc<Mutex<Vec<String>>>,
    open_upstream: F,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = io::Result<BoxedAsyncStream>>,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match client.read(&mut byte).await {
            Ok(0) | Err(_) => return,
            Ok(_) => buf.push(byte[0]),
        }
        if buf.len() > 8192 {
            return;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("").to_owned();
    if method != "CONNECT" {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await;
        return;
    }

    if let Some((exp_u, exp_p)) = required_auth {
        let expected = format!(
            "Basic {}",
            BASE64_STD.encode(format!("{exp_u}:{exp_p}").as_bytes())
        );
        let auth_ok = lines.any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == expected
            })
        });
        if !auth_ok {
            let _ = client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"OwnCore\"\r\n\r\n",
                )
                .await;
            return;
        }
    }

    recorded_targets.lock().expect("lock").push(target);

    let Ok(mut upstream) = open_upstream().await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: Mock\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

fn duplex_echo_upstream(banner: &'static [u8]) -> BoxedAsyncStream {
    let (client_half, server_half) = tokio::io::duplex(32 * 1024);
    tokio::spawn(serve_echo_stream(server_half, banner));
    Box::pin(client_half)
}

/// 真实 `russh::server::Handler` 跳板机测试实现：支持密码与 Ed25519 公钥登录及 `direct-tcpip` 隧道转发。
struct MockSshJumpHandler {
    expected_user: String,
    expected_password: String,
    allowed_pubkey: PublicKey,
    target_banner: &'static [u8],
    recorded_forwards: Arc<Mutex<Vec<(String, u32)>>>,
}

impl Handler for MockSshJumpHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.expected_user && password == self.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.expected_user && key.public_key == &self.allowed_pubkey {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if host_to_connect == "blocked.invalid" {
            let _ = reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        self.recorded_forwards
            .lock()
            .expect("lock")
            .push((host_to_connect.to_owned(), port_to_connect));
        let _ = reply.accept().await;

        let banner = self.target_banner;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            serve_echo_stream(&mut stream, banner).await;
        });
        Ok(())
    }
}

#[tokio::test]
async fn duplex_direct_connect_and_relay() {
    let transport = Arc::new(DuplexRouterTransport::new());
    transport.register_echo("rdp-direct.internal", 3389, b"RDPOK\n");

    let dialer = ProxyDialer::new().with_transport(transport);
    let mut stream = dialer
        .connect_direct("rdp-direct.internal", 3389, Some(Duration::from_secs(2)))
        .await
        .expect("direct connect");

    let mut banner = [0u8; 6];
    stream.read_exact(&mut banner).await.expect("read banner");
    assert_eq!(&banner, b"RDPOK\n");

    stream.write_all(b"hello-rdp").await.expect("write");
    let mut echoed = [0u8; 9];
    stream.read_exact(&mut echoed).await.expect("read echo");
    assert_eq!(&echoed, b"hello-rdp");
}

#[tokio::test]
async fn duplex_socks5_no_auth_remote_dns_atyp_0x03_and_relay() {
    let transport = Arc::new(DuplexRouterTransport::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);

    transport.register("proxy-socks.local", 1080, move |stream| {
        let rec = Arc::clone(&recorded_srv);
        tokio::spawn(serve_mock_socks5_stream(stream, None, rec, || async {
            Ok(duplex_echo_upstream(b"RDP-BANNER"))
        }));
    });

    let profile = make_profile(
        ProxyKind::Socks5,
        "proxy-socks.local",
        1080,
        ProxyAuth::None,
    );
    let dialer = ProxyDialer::new().with_transport(transport);

    let mut stream = dialer
        .connect_via_profile(&profile, "win-prod-01.internal.corp", 3389)
        .await
        .expect("socks5 connect with remote dns");

    let mut banner = [0u8; 10];
    stream.read_exact(&mut banner).await.expect("read banner");
    assert_eq!(&banner, b"RDP-BANNER");

    stream.write_all(b"ping-socks5").await.expect("write");
    let mut reply = [0u8; 11];
    stream.read_exact(&mut reply).await.expect("read reply");
    assert_eq!(&reply, b"ping-socks5");

    let log = recorded.lock().expect("lock");
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].atyp, 0x03, "必须使用 ATYP=0x03 远端域名解析");
    assert_eq!(log[0].host, "win-prod-01.internal.corp");
    assert_eq!(log[0].port, 3389);
    assert_eq!(log[0].authed_user, None);
}

#[tokio::test]
async fn duplex_socks5_username_password_auth_and_error_redaction() {
    let transport = Arc::new(DuplexRouterTransport::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);

    transport.register("proxy-auth.local", 1080, move |stream| {
        let rec = Arc::clone(&recorded_srv);
        tokio::spawn(serve_mock_socks5_stream(
            stream,
            Some(("ops_proxy", "Sup3rS3cret!")),
            rec,
            || async { Ok(duplex_echo_upstream(b"AUTHOK")) },
        ));
    });

    let dialer = ProxyDialer::new().with_transport(transport);

    // 正确凭据连接成功
    let good_profile = make_profile(
        ProxyKind::Socks5,
        "proxy-auth.local",
        1080,
        ProxyAuth::UsernamePassword {
            username: "ops_proxy".to_owned(),
            secret_id: None,
            password: Some(SensitiveString::from("Sup3rS3cret!")),
        },
    );
    let mut stream = dialer
        .connect_via_profile(&good_profile, "db-rdp.corp.local", 3389)
        .await
        .expect("socks5 authed connect");
    let mut banner = [0u8; 6];
    stream.read_exact(&mut banner).await.expect("read banner");
    assert_eq!(&banner, b"AUTHOK");

    {
        let log = recorded.lock().expect("lock");
        assert_eq!(log[0].authed_user.as_deref(), Some("ops_proxy"));
        assert_eq!(log[0].atyp, 0x03);
    }

    // 错误密码应返回 AuthFailed 且错误信息不得泄漏明文密码
    let bad_profile = make_profile(
        ProxyKind::Socks5,
        "proxy-auth.local",
        1080,
        ProxyAuth::UsernamePassword {
            username: "ops_proxy".to_owned(),
            secret_id: None,
            password: Some(SensitiveString::from("WrongPass999!")),
        },
    );
    let err = dialer
        .connect_via_profile(&bad_profile, "db-rdp.corp.local", 3389)
        .await
        .err()
        .expect("wrong password must fail");
    assert_eq!(err.error_code(), ErrorCode::ProxyAuthFailed);
    assert!(!err.to_string().contains("WrongPass999!"));

    // 目标拒绝连接应返回 Handshake 错误
    let refuse_err = dialer
        .connect_via_profile(&good_profile, "refuse.invalid", 3389)
        .await
        .err()
        .expect("refuse target must fail");
    assert!(matches!(refuse_err, ProxyError::Handshake(_)));
}

#[tokio::test]
async fn duplex_http_connect_with_basic_auth_ipv6_and_zero_overread_banner() {
    let transport = Arc::new(DuplexRouterTransport::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);

    transport.register("http-proxy.local", 8080, move |stream| {
        let rec = Arc::clone(&recorded_srv);
        tokio::spawn(serve_mock_http_connect_stream(
            stream,
            Some(("alice", "s3cr3t-http")),
            rec,
            || async { Ok(duplex_echo_upstream(b"IMMEDIATE-FIRST-BYTE")) },
        ));
    });

    let dialer = ProxyDialer::new().with_transport(transport);

    // 缺少认证 -> 407 ProxyAuthFailed
    let no_auth = make_profile(
        ProxyKind::HttpConnect,
        "http-proxy.local",
        8080,
        ProxyAuth::None,
    );
    let err = dialer
        .connect_via_profile(&no_auth, "2001:db8::42", 3389)
        .await
        .err()
        .expect("missing basic auth must return 407");
    assert_eq!(err.error_code(), ErrorCode::ProxyAuthFailed);

    // 正确 Basic 认证 + IPv6 方括号格式化 + 立即收首包无丢字节
    let authed = make_profile(
        ProxyKind::HttpConnect,
        "http-proxy.local",
        8080,
        ProxyAuth::UsernamePassword {
            username: "alice".to_owned(),
            secret_id: None,
            password: Some(SensitiveString::from("s3cr3t-http")),
        },
    );
    let mut stream = dialer
        .connect_via_profile(&authed, "2001:db8::42", 3389)
        .await
        .expect("http connect authed");

    let mut banner = [0u8; 20];
    stream
        .read_exact(&mut banner)
        .await
        .expect("must not lose banner bytes after HTTP header terminator");
    assert_eq!(&banner, b"IMMEDIATE-FIRST-BYTE");

    stream.write_all(b"rdp-frame").await.expect("write");
    let mut echoed = [0u8; 9];
    stream.read_exact(&mut echoed).await.expect("read");
    assert_eq!(&echoed, b"rdp-frame");

    let targets = recorded.lock().expect("lock");
    assert_eq!(targets.as_slice(), &["[2001:db8::42]:3389"]);
}

#[tokio::test]
async fn duplex_ssh_jump_password_ed25519_key_pooling_and_host_key_verification() {
    // 1. 生成测试用跳板机 Ed25519 主机密钥与客户端 Ed25519 认证密钥
    let host_seed = random_bytes::<32>().expect("random host seed");
    let host_key = PrivateKey::from(Ed25519Keypair::from_seed(&host_seed));
    let host_sha256 = encode_lower_hex(
        host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .as_bytes(),
    );

    let client_seed = random_bytes::<32>().expect("random client seed");
    let client_key = PrivateKey::from(Ed25519Keypair::from_seed(&client_seed));
    let client_key_pem = client_key
        .to_openssh(LineEnding::LF)
        .expect("serialize openssh ed25519 key")
        .to_string();
    let client_pubkey = client_key.public_key().clone();

    let server_cfg = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(20),
        keys: vec![host_key],
        ..Default::default()
    });

    let handshake_count = Arc::new(AtomicUsize::new(0));
    let recorded_forwards = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(DuplexRouterTransport::new());

    {
        let cfg = Arc::clone(&server_cfg);
        let pubkey = client_pubkey.clone();
        let handshakes = Arc::clone(&handshake_count);
        let forwards = Arc::clone(&recorded_forwards);
        transport.register("bastion.corp.local", 2222, move |stream| {
            handshakes.fetch_add(1, Ordering::SeqCst);
            let cfg = Arc::clone(&cfg);
            let handler = MockSshJumpHandler {
                expected_user: "jumpops".to_owned(),
                expected_password: "JumpPassword!2026".to_owned(),
                allowed_pubkey: pubkey.clone(),
                target_banner: b"SSH-TUNNEL-OK",
                recorded_forwards: Arc::clone(&forwards),
            };
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(cfg, stream, handler).await {
                    let _ = session.await;
                }
            });
        });
    }

    // 2. 严格 PinnedOnly 模式下：未钉扎主机指纹必须拒绝
    let dialer_strict = ProxyDialer::new().with_transport(Arc::clone(&transport) as _);
    let mut ssh_pass_profile = make_profile(
        ProxyKind::SshJump,
        "bastion.corp.local",
        2222,
        ProxyAuth::None,
    );
    ssh_pass_profile.ssh_auth = Some(SshAuth::Password {
        username: "jumpops".to_owned(),
        secret_id: None,
        password: Some(SensitiveString::from("JumpPassword!2026")),
    });

    let untrusted_err = dialer_strict
        .connect_via_profile(&ssh_pass_profile, "rdp-1.internal", 3389)
        .await
        .err()
        .expect("unpinned host key must be rejected under PinnedOnly");
    assert!(matches!(untrusted_err, ProxyError::HostKeyUntrusted { .. }));

    // 3. 钉扎错误指纹 -> 触发 HostKeyMismatch 阻断 MITM
    let mut bad_pin_profile = ssh_pass_profile.clone();
    bad_pin_profile.ssh_host_key_sha256 = Some("00".repeat(32));
    let mismatch_err = dialer_strict
        .connect_via_profile(&bad_pin_profile, "rdp-1.internal", 3389)
        .await
        .err()
        .expect("wrong pinned host key must trigger mismatch");
    assert!(matches!(mismatch_err, ProxyError::HostKeyMismatch { .. }));

    // 4. 钉扎正确 SHA-256 指纹 + 密码登录 + 连续两次建连复用同一 SSH 会话池
    handshake_count.store(0, Ordering::SeqCst);
    let mut pinned_pass_profile = ssh_pass_profile.clone();
    pinned_pass_profile.ssh_host_key_sha256 = Some(host_sha256.clone());

    let mut s1 = dialer_strict
        .connect_via_profile(&pinned_pass_profile, "rdp-1.internal", 3389)
        .await
        .expect("ssh jump password connect 1");
    let mut banner = [0u8; 13];
    s1.read_exact(&mut banner).await.expect("read banner 1");
    assert_eq!(&banner, b"SSH-TUNNEL-OK");
    s1.write_all(b"hello-ssh-1").await.expect("write 1");
    let mut echo1 = [0u8; 11];
    s1.read_exact(&mut echo1).await.expect("read echo 1");
    assert_eq!(&echo1, b"hello-ssh-1");

    let mut s2 = dialer_strict
        .connect_via_profile(&pinned_pass_profile, "rdp-2.internal", 3390)
        .await
        .expect("ssh jump password connect 2 (pooled)");
    let mut banner2 = [0u8; 13];
    s2.read_exact(&mut banner2).await.expect("read banner 2");
    assert_eq!(&banner2, b"SSH-TUNNEL-OK");

    assert_eq!(
        dialer_strict.ssh_pool().active_session_count().await,
        1,
        "同一跳板机配置应复用 1 条 SSH 会话"
    );
    assert_eq!(
        handshake_count.load(Ordering::SeqCst),
        1,
        "第二次 direct-tcpip 应复用会话，不应重复建立 SSH 握手"
    );

    let observed = dialer_strict
        .ssh_pool()
        .observed_host_key("bastion.corp.local", 2222)
        .expect("observed host key");
    assert_eq!(observed.sha256_hex, host_sha256);

    // 5. TOFU 回调策略 + Ed25519 私钥认证
    let callback_called = Arc::new(AtomicBool::new(false));
    let cb_flag = Arc::clone(&callback_called);
    let expected_fp = host_sha256.clone();
    let dialer_tofu = ProxyDialer::new()
        .with_transport(Arc::clone(&transport) as _)
        .with_ssh_host_key_policy(SshHostKeyPolicy::TrustOnFirstUse(Arc::new(move |info| {
            cb_flag.store(true, Ordering::SeqCst);
            info.sha256_hex == expected_fp
        })));

    let mut ssh_key_profile = make_profile(
        ProxyKind::SshJump,
        "bastion.corp.local",
        2222,
        ProxyAuth::None,
    );
    ssh_key_profile.ssh_auth = Some(SshAuth::PrivateKey {
        username: "jumpops".to_owned(),
        secret_id: None,
        private_key_pem: Some(SensitiveString::from(client_key_pem)),
        passphrase: None,
    });

    let mut s3 = dialer_tofu
        .connect_via_profile(&ssh_key_profile, "rdp-key.internal", 3389)
        .await
        .expect("ssh jump ed25519 key connect");
    assert!(callback_called.load(Ordering::SeqCst));
    let mut banner3 = [0u8; 13];
    s3.read_exact(&mut banner3).await.expect("read banner 3");
    assert_eq!(&banner3, b"SSH-TUNNEL-OK");

    // 6. SSH 跳板机代理探活与穿透目标探活
    let ssh_probe = probe_proxy(&dialer_strict, &pinned_pass_profile).await;
    assert!(ssh_probe.reachable, "ssh probe err: {:?}", ssh_probe.error);
    assert_eq!(ssh_probe.proxy_kind, ProxyKind::SshJump);

    let ssh_target_probe = probe_target_via_proxy(
        &dialer_strict,
        Some(&pinned_pass_profile),
        "rdp-probe.internal",
        3389,
    )
    .await;
    assert!(
        ssh_target_probe.reachable,
        "ssh target probe err: {:?}",
        ssh_target_probe.error
    );

    {
        let forwards = recorded_forwards.lock().expect("lock");
        assert!(forwards.contains(&("rdp-1.internal".to_owned(), 3389)));
        assert!(forwards.contains(&("rdp-2.internal".to_owned(), 3390)));
        assert!(forwards.contains(&("rdp-key.internal".to_owned(), 3389)));
        assert!(forwards.contains(&("rdp-probe.internal".to_owned(), 3389)));
    }

    dialer_strict.ssh_pool().close_all().await;
    dialer_tofu.ssh_pool().close_all().await;
}

#[tokio::test]
async fn duplex_three_level_proxy_chain_inheritance_and_secret_resolver() {
    let transport = Arc::new(DuplexRouterTransport::new());
    transport.register_echo("direct-host.local", 3389, b"DIRECT");

    let group_socks_log = Arc::new(Mutex::new(Vec::new()));
    let group_log_srv = Arc::clone(&group_socks_log);
    transport.register("group-socks.local", 1080, move |stream| {
        let rec = Arc::clone(&group_log_srv);
        tokio::spawn(serve_mock_socks5_stream(
            stream,
            Some(("vault_u", "vault_p")),
            rec,
            || async { Ok(duplex_echo_upstream(b"GROUP!")) },
        ));
    });

    let global_http_log = Arc::new(Mutex::new(Vec::new()));
    let global_log_srv = Arc::clone(&global_http_log);
    transport.register("global-http.local", 8080, move |stream| {
        let rec = Arc::clone(&global_log_srv);
        tokio::spawn(serve_mock_http_connect_stream(
            stream,
            None,
            rec,
            || async { Ok(duplex_echo_upstream(b"GLOBAL")) },
        ));
    });

    let secret_id = Uuid::new_v4();
    struct MapResolver(Uuid);
    impl ProxySecretResolver for MapResolver {
        fn resolve_secret(&self, id: Uuid) -> Option<ResolvedSecret> {
            if id == self.0 {
                Some(ResolvedSecret {
                    value: SecretString::new("vault_p".to_owned()),
                    passphrase: None,
                })
            } else {
                None
            }
        }
    }

    let group_profile = make_profile(
        ProxyKind::Socks5,
        "group-socks.local",
        1080,
        ProxyAuth::UsernamePassword {
            username: "vault_u".to_owned(),
            secret_id: Some(secret_id),
            password: None,
        },
    );
    let global_profile = make_profile(
        ProxyKind::HttpConnect,
        "global-http.local",
        8080,
        ProxyAuth::None,
    );

    let mut profiles = HashMap::new();
    profiles.insert(group_profile.id, group_profile.clone());
    profiles.insert(global_profile.id, global_profile.clone());

    let dialer = ProxyDialer::new()
        .with_transport(transport)
        .with_secret_resolver(Arc::new(MapResolver(secret_id)));

    // 1. Host=Inherit, Group=[Profile(group)] -> 走分组 SOCKS5 且通过 secret_id 解析密码
    let mut s1 = dialer
        .connect_with_chain(
            ProxyBinding::Inherit,
            &[ProxyBinding::Profile(group_profile.id)],
            Some(global_profile.id),
            &profiles,
            "srv-group.local",
            3389,
        )
        .await
        .expect("group chain connect");
    let mut b1 = [0u8; 6];
    s1.read_exact(&mut b1).await.expect("read group");
    assert_eq!(&b1, b"GROUP!");

    // 2. Host=Inherit, Group=[Inherit] -> 继承全局 HTTP CONNECT 代理
    let mut s2 = dialer
        .connect_with_chain(
            ProxyBinding::Inherit,
            &[ProxyBinding::Inherit],
            Some(global_profile.id),
            &profiles,
            "srv-global.local",
            3389,
        )
        .await
        .expect("global chain connect");
    let mut b2 = [0u8; 6];
    s2.read_exact(&mut b2).await.expect("read global");
    assert_eq!(&b2, b"GLOBAL");

    // 3. Host=Direct 覆盖所有上级代理直接连向目标
    let mut s3 = dialer
        .connect_with_chain(
            ProxyBinding::Direct,
            &[ProxyBinding::Profile(group_profile.id)],
            Some(global_profile.id),
            &profiles,
            "direct-host.local",
            3389,
        )
        .await
        .expect("direct override connect");
    let mut b3 = [0u8; 6];
    s3.read_exact(&mut b3).await.expect("read direct");
    assert_eq!(&b3, b"DIRECT");
}

#[tokio::test]
async fn duplex_proxy_and_target_probing_reports_reachability_and_rtt() {
    let transport = Arc::new(DuplexRouterTransport::new());
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);
    transport.register("probe-socks.local", 1080, move |stream| {
        let rec = Arc::clone(&recorded_srv);
        tokio::spawn(serve_mock_socks5_stream(
            stream,
            Some(("probe_u", "probe_p")),
            rec,
            || async { Ok(duplex_echo_upstream(b"")) },
        ));
    });

    let profile = make_profile(
        ProxyKind::Socks5,
        "probe-socks.local",
        1080,
        ProxyAuth::UsernamePassword {
            username: "probe_u".to_owned(),
            secret_id: None,
            password: Some(SensitiveString::from("probe_p")),
        },
    );
    let dialer = ProxyDialer::new().with_transport(transport);

    let proxy_res = probe_proxy(&dialer, &profile).await;
    assert!(
        proxy_res.reachable,
        "proxy probe error: {:?}",
        proxy_res.error
    );
    assert!(proxy_res.latency_ms.is_some());
    assert_eq!(proxy_res.proxy_id, Some(profile.id));
    assert_eq!(proxy_res.proxy_kind, ProxyKind::Socks5);

    let target_res =
        probe_target_via_proxy(&dialer, Some(&profile), "rdp-probe.corp.internal", 3389).await;
    assert!(
        target_res.reachable,
        "target probe error: {:?}",
        target_res.error
    );
    assert!(target_res.latency_ms.is_some());
    assert_eq!(
        target_res.target_host.as_deref(),
        Some("rdp-probe.corp.internal")
    );
    assert_eq!(target_res.target_port, Some(3389));

    // 探测不可达代理返回 reachable = false 且携带错误原因
    let dead_profile = make_profile(ProxyKind::Socks5, "missing-proxy.local", 1, ProxyAuth::None);
    let dead_res = probe_proxy(&dialer, &dead_profile).await;
    assert!(!dead_res.reachable);
    assert!(dead_res.error.is_some());
}

#[tokio::test]
async fn probe_target_via_proxy_with_timeout_handles_success_failure_and_fast_timeout() {
    // 1. 正常直连与经 SOCKS5 代理探测在超时内成功返回 RTT
    let transport = Arc::new(DuplexRouterTransport::new());
    transport.register_echo("fast-direct.local", 3389, b"OK");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_srv = Arc::clone(&recorded);
    transport.register("fast-socks.local", 1080, move |stream| {
        let rec = Arc::clone(&recorded_srv);
        tokio::spawn(serve_mock_socks5_stream(stream, None, rec, || async {
            Ok(duplex_echo_upstream(b""))
        }));
    });
    let dialer = ProxyDialer::new().with_transport(transport);

    let direct_ok = probe_target_via_proxy_with_timeout(
        &dialer,
        None,
        "fast-direct.local",
        3389,
        Duration::from_secs(2),
    )
    .await;
    assert!(direct_ok.reachable, "direct err: {:?}", direct_ok.error);
    assert!(direct_ok.latency_ms.is_some());
    assert_eq!(direct_ok.proxy_id, None);
    assert_eq!(direct_ok.proxy_kind, ProxyKind::Direct);
    assert_eq!(direct_ok.target_host.as_deref(), Some("fast-direct.local"));
    assert_eq!(direct_ok.target_port, Some(3389));
    assert!(direct_ok.error.is_none());

    let socks_profile = make_profile(ProxyKind::Socks5, "fast-socks.local", 1080, ProxyAuth::None);
    let proxy_ok = probe_target_via_proxy_with_timeout(
        &dialer,
        Some(&socks_profile),
        "rdp-behind-socks.local",
        3389,
        Duration::from_secs(2),
    )
    .await;
    assert!(proxy_ok.reachable, "proxy err: {:?}", proxy_ok.error);
    assert!(proxy_ok.latency_ms.is_some());
    assert_eq!(proxy_ok.proxy_id, Some(socks_profile.id));
    assert_eq!(proxy_ok.proxy_kind, ProxyKind::Socks5);
    assert!(proxy_ok.error.is_none());

    // 2. 立即不可达的目标返回底层错误而非超时
    let immediate_err = probe_target_via_proxy_with_timeout(
        &dialer,
        None,
        "unreachable.local",
        3389,
        Duration::from_secs(2),
    )
    .await;
    assert!(!immediate_err.reachable);
    assert!(immediate_err.latency_ms.is_none());
    let err_msg = immediate_err.error.as_deref().unwrap_or("");
    assert!(!err_msg.is_empty());
    assert!(!err_msg.contains("连接探测超时"));

    // 3. 挂起慢目标必须在指定超时内快速返回超时结果，且可在 tokio::spawn 中 Send 执行
    struct SlowHangingTransport;
    #[async_trait]
    impl TransportDialer for SlowHangingTransport {
        async fn connect_transport(
            &self,
            _host: &str,
            _port: u16,
            _timeout: Duration,
        ) -> Result<BoxedAsyncStream, ProxyError> {
            tokio::time::sleep(Duration::from_secs(10)).await;
            Err(ProxyError::Timeout("inner timeout".to_owned()))
        }
    }

    let slow_dialer = ProxyDialer::new()
        .with_default_timeout(Duration::from_secs(10))
        .with_transport(Arc::new(SlowHangingTransport));

    let started = std::time::Instant::now();
    let timeout_res = tokio::spawn(async move {
        probe_target_via_proxy_with_timeout(
            &slow_dialer,
            None,
            "blackhole.internal",
            3389,
            Duration::from_millis(80),
        )
        .await
    })
    .await
    .expect("join spawned timeout probe");
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "超时探测应当快速返回，实际耗时 {elapsed:?}"
    );
    assert!(!timeout_res.reachable);
    assert!(timeout_res.latency_ms.is_none());
    assert_eq!(
        timeout_res.target_host.as_deref(),
        Some("blackhole.internal")
    );
    assert_eq!(timeout_res.target_port, Some(3389));
    let timeout_err = timeout_res.error.as_deref().unwrap_or("");
    assert!(
        timeout_err.contains("连接探测超时") && timeout_err.contains("80ms"),
        "unexpected timeout error: {timeout_err}"
    );
}

#[tokio::test]
async fn proxy_dialer_futures_are_send_in_tokio_spawn() {
    let transport = Arc::new(DuplexRouterTransport::new());
    transport.register_echo("spawn-target.local", 3389, b"OK");
    let dialer = ProxyDialer::new().with_transport(transport);
    let profile = make_profile(ProxyKind::Direct, "", 0, ProxyAuth::None);

    let handle = tokio::spawn(async move {
        let mut s = dialer
            .connect_via_optional_profile(Some(&profile), "spawn-target.local", 3389)
            .await
            .expect("spawned dial");
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).await.expect("read");
        buf
    });

    assert_eq!(&handle.await.expect("join"), b"OK");
}

#[test]
fn control_plane_client_validates_proxy_modes_and_rejects_ssh_jump() {
    ensure_rustls_ring_provider();
    ensure_rustls_ring_provider(); // 幂等

    let direct_cfg = ControlPlaneProxyConfig {
        enabled: false,
        mode: ControlPlaneProxyMode::Direct,
        bypass_hosts: Vec::new(),
    };
    assert!(build_control_plane_client(&direct_cfg, None).is_ok());

    let sys_cfg = ControlPlaneProxyConfig {
        enabled: true,
        mode: ControlPlaneProxyMode::System,
        bypass_hosts: Vec::new(),
    };
    assert!(build_control_plane_client(&sys_cfg, None).is_ok());

    let socks_prof = make_profile(ProxyKind::Socks5, "127.0.0.1", 1080, ProxyAuth::None);
    let socks_cfg = ControlPlaneProxyConfig {
        enabled: true,
        mode: ControlPlaneProxyMode::Profile(socks_prof.id),
        bypass_hosts: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
    };
    assert!(build_control_plane_client(&socks_cfg, Some(&socks_prof)).is_ok());

    let http_prof = make_profile(ProxyKind::HttpConnect, "127.0.0.1", 8080, ProxyAuth::None);
    let http_cfg = ControlPlaneProxyConfig {
        enabled: true,
        mode: ControlPlaneProxyMode::Profile(http_prof.id),
        bypass_hosts: Vec::new(),
    };
    assert!(build_control_plane_client(&http_cfg, Some(&http_prof)).is_ok());

    let ssh_prof = make_profile(
        ProxyKind::SshJump,
        "bastion.example.com",
        22,
        ProxyAuth::None,
    );
    let ssh_cfg = ControlPlaneProxyConfig {
        enabled: true,
        mode: ControlPlaneProxyMode::Profile(ssh_prof.id),
        bypass_hosts: Vec::new(),
    };
    assert!(matches!(
        build_control_plane_client(&ssh_cfg, Some(&ssh_prof)),
        Err(ProxyError::Unsupported(_))
    ));
}

#[test]
fn system_proxy_parsers_and_bypass_matching_cover_windows_and_env_formats() {
    assert_eq!(
        parse_proxy_url("socks5h://u1:p%3A1@127.0.0.1:7891").expect("parse socks5h"),
        DetectedSystemProxy::Socks5 {
            host: "127.0.0.1".to_owned(),
            port: 7891,
            remote_dns: true,
            auth: ProxyAuth::UsernamePassword {
                username: "u1".to_owned(),
                secret_id: None,
                password: Some(SensitiveString::from("p:1")),
            },
        }
    );

    let win_multi =
        parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891")
            .expect("parse windows multi")
            .expect("some proxy");
    assert_eq!(
        win_multi,
        DetectedSystemProxy::Socks5 {
            host: "127.0.0.1".to_owned(),
            port: 7891,
            remote_dns: true,
            auth: ProxyAuth::None,
        }
    );

    let win_single = parse_windows_proxy_server("127.0.0.1:8080")
        .expect("parse single")
        .expect("some");
    assert_eq!(
        win_single,
        DetectedSystemProxy::HttpConnect {
            host: "127.0.0.1".to_owned(),
            port: 8080,
            use_tls: false,
            auth: ProxyAuth::None,
        }
    );

    let rules =
        split_bypass_rules("localhost;127.0.0.1;10.0.0.0/8;*.corp.local;<local>;[::1]:3389");
    assert!(is_bypassed("localhost", 3389, &rules));
    assert!(is_bypassed("10.24.8.12", 3389, &rules));
    assert!(is_bypassed("rdp.corp.local", 3389, &rules));
    assert!(is_bypassed("WIN-SRV01", 3389, &rules));
    assert!(is_bypassed("::1", 3389, &rules));
    assert!(!is_bypassed("198.51.100.10", 3389, &rules));
    assert!(!is_bypassed("rdp.external.example.com", 3389, &rules));
}

async fn spawn_tcp_echo_server(banner: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve_echo_stream(sock, banner));
        }
    });
    addr
}

/// 真实本地 `TcpListener` 回环套接字端到端验证（直连 + Mock SOCKS5 + Mock HTTP CONNECT + 控制面 302 禁止自动重定向）。
///
/// 在 Windows AppContainer 受限沙箱下，若操作系统阻断本机出站 TCP（`WSAEACCES / PermissionDenied`），
/// 本测试仅跳过 OS 套接字段（全部协议状态机已在上方 `duplex_*` 套件中无条件完整覆盖）。
#[tokio::test]
async fn loopback_tcp_direct_socks5_http_and_control_plane_no_redirect() {
    let echo_addr = spawn_tcp_echo_server(b"TCP-OK").await;

    // 探测当前进程是否允许本机 127.0.0.1 TCP 出站建连
    match TcpStream::connect(echo_addr).await {
        Ok(probe_sock) => drop(probe_sock),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!(
                "[owncore-proxy] 当前沙箱环境限制本机 TCP 回环出站连接（{err}），跳过真实套接字回环测试；全部协议已由 duplex 集成测试完整验证。"
            );
            return;
        }
        Err(err) => panic!("unexpected loopback probe error: {err}"),
    }

    // 1. DirectDialer 真实 TCP 直连
    let direct = DirectDialer::new(Duration::from_secs(2));
    let mut s_direct = direct
        .connect_stream("127.0.0.1", echo_addr.port())
        .await
        .expect("direct tcp connect");
    let mut b = [0u8; 6];
    s_direct.read_exact(&mut b).await.expect("read");
    assert_eq!(&b, b"TCP-OK");

    // 2. 真实 TcpListener Mock SOCKS5
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks");
    let socks_addr = socks_listener.local_addr().expect("socks addr");
    let socks_rec = Arc::new(Mutex::new(Vec::new()));
    let socks_rec_srv = Arc::clone(&socks_rec);
    tokio::spawn(async move {
        while let Ok((sock, _)) = socks_listener.accept().await {
            let rec = Arc::clone(&socks_rec_srv);
            tokio::spawn(serve_mock_socks5_stream(
                sock,
                Some(("tcp_u", "tcp_p")),
                rec,
                move || async move {
                    let up = TcpStream::connect(echo_addr).await?;
                    Ok(Box::pin(up) as BoxedAsyncStream)
                },
            ));
        }
    });

    let dialer = ProxyDialer::new();
    let socks_prof = make_profile(
        ProxyKind::Socks5,
        "127.0.0.1",
        socks_addr.port(),
        ProxyAuth::UsernamePassword {
            username: "tcp_u".to_owned(),
            secret_id: None,
            password: Some(SensitiveString::from("tcp_p")),
        },
    );
    let mut s_socks = dialer
        .connect_via_profile(&socks_prof, "tcp-rdp.corp.local", 3389)
        .await
        .expect("tcp socks5 connect");
    s_socks.read_exact(&mut b).await.expect("read socks5");
    assert_eq!(&b, b"TCP-OK");
    assert_eq!(socks_rec.lock().expect("lock")[0].atyp, 0x03);

    // 3. 真实 TcpListener Mock HTTP CONNECT
    let http_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = http_listener.local_addr().expect("http addr");
    let http_rec = Arc::new(Mutex::new(Vec::new()));
    let http_rec_srv = Arc::clone(&http_rec);
    tokio::spawn(async move {
        while let Ok((sock, _)) = http_listener.accept().await {
            let rec = Arc::clone(&http_rec_srv);
            tokio::spawn(serve_mock_http_connect_stream(
                sock,
                None,
                rec,
                move || async move {
                    let up = TcpStream::connect(echo_addr).await?;
                    Ok(Box::pin(up) as BoxedAsyncStream)
                },
            ));
        }
    });
    let http_prof = make_profile(
        ProxyKind::HttpConnect,
        "127.0.0.1",
        http_addr.port(),
        ProxyAuth::None,
    );
    let mut s_http = dialer
        .connect_via_profile(&http_prof, "tcp-http.corp.local", 3389)
        .await
        .expect("tcp http connect");
    s_http.read_exact(&mut b).await.expect("read http");
    assert_eq!(&b, b"TCP-OK");

    // 4. 控制面 reqwest 客户端禁用自动重定向（302 不得跟随）
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind 302");
    let redir_addr = redir_listener.local_addr().expect("302 addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = redir_listener.accept().await {
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://evil.example.com/steal\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        }
    });

    let cfg = ControlPlaneProxyConfig {
        enabled: false,
        mode: ControlPlaneProxyMode::Direct,
        bypass_hosts: Vec::new(),
    };
    let client = build_control_plane_client(&cfg, None).expect("build direct client");
    let resp = client
        .get(format!("http://127.0.0.1:{}/healthz", redir_addr.port()))
        .send()
        .await
        .expect("send 302 request");
    assert_eq!(
        resp.status().as_u16(),
        302,
        "控制面客户端禁止跟随 30x 重定向"
    );
}
