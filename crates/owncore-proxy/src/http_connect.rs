//! 纯异步 HTTP / HTTPS CONNECT 代理隧道实现。
//!
//! - 支持 `Proxy-Authorization: Basic` 认证（凭据构造于 `Zeroizing` 缓冲区且永不写入日志）；
//! - 支持可选 HTTPS 代理 TLS 封装（复用单一 `tokio-rustls` + `ring` 提供器与平台证书校验器）；
//! - 响应头按字节流读取直至 `\r\n\r\n`，杜绝预读吞噬目标协议首包。

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use owncore_crypto::SecretString;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::control_plane::ensure_rustls_ring_provider;
use crate::dialer::{
    BoxedAsyncStream, ProxyError, TcpTransportDialer, TransportDialer, format_host_port,
    validate_target,
};

/// 代理 CONNECT 响应头安全读取上限（16 KiB）。
const MAX_CONNECT_RESPONSE_BYTES: usize = 16 * 1024;

/// 通过 HTTP / HTTPS CONNECT 代理建立到目标 `(target_host, target_port)` 的双向异步字节流。
pub async fn connect_http_proxy(
    proxy_host: &str,
    proxy_port: u16,
    use_tls: bool,
    auth: Option<(&str, &SecretString)>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    connect_http_proxy_with_transport(
        &TcpTransportDialer,
        proxy_host,
        proxy_port,
        use_tls,
        auth,
        target_host,
        target_port,
        timeout,
    )
    .await
}

/// 经由指定底层 [`TransportDialer`] 建立 HTTP / HTTPS CONNECT 代理隧道。
#[allow(clippy::too_many_arguments)]
pub async fn connect_http_proxy_with_transport(
    transport: &dyn TransportDialer,
    proxy_host: &str,
    proxy_port: u16,
    use_tls: bool,
    auth: Option<(&str, &SecretString)>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    let tls_config = if use_tls {
        Some(build_default_proxy_tls_config()?)
    } else {
        None
    };

    connect_http_proxy_with_transport_and_tls(
        transport,
        proxy_host,
        proxy_port,
        tls_config,
        auth,
        target_host,
        target_port,
        timeout,
    )
    .await
}

/// 允许调用方或测试注入自定义 `rustls::ClientConfig` 的 HTTP / HTTPS CONNECT 拨号入口。
pub async fn connect_http_proxy_with_tls_config(
    proxy_host: &str,
    proxy_port: u16,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    auth: Option<(&str, &SecretString)>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    connect_http_proxy_with_transport_and_tls(
        &TcpTransportDialer,
        proxy_host,
        proxy_port,
        tls_config,
        auth,
        target_host,
        target_port,
        timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_http_proxy_with_transport_and_tls(
    transport: &dyn TransportDialer,
    proxy_host: &str,
    proxy_port: u16,
    tls_config: Option<Arc<rustls::ClientConfig>>,
    auth: Option<(&str, &SecretString)>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    let proxy_host = validate_target(proxy_host, proxy_port)?;
    let target_host = validate_target(target_host, target_port)?;

    tokio::time::timeout(timeout, async {
        let base_stream = transport
            .connect_transport(proxy_host, proxy_port, timeout)
            .await?;

        if let Some(config) = tls_config {
            let server_name = ServerName::try_from(proxy_host.to_owned()).map_err(|_| {
                ProxyError::InvalidConfig(format!("HTTPS 代理主机名无效: {proxy_host}"))
            })?;
            let connector = TlsConnector::from(config);
            let mut tls_stream = connector
                .connect(server_name, base_stream)
                .await
                .map_err(|e| ProxyError::Tls(format!("连接 HTTPS 代理 TLS 握手失败: {e}")))?;
            http_connect_handshake(&mut tls_stream, target_host, target_port, auth).await?;
            Ok(Box::pin(tls_stream) as BoxedAsyncStream)
        } else {
            let mut stream = base_stream;
            http_connect_handshake(&mut stream, target_host, target_port, auth).await?;
            Ok(stream)
        }
    })
    .await
    .map_err(|_| {
        ProxyError::Timeout(format!(
            "HTTP CONNECT 代理握手超时（代理 {proxy_host}:{proxy_port}，{}ms）",
            timeout.as_millis()
        ))
    })?
}

/// 探测 HTTP / HTTPS 代理端口连通性（若启用 TLS，同时验证 TLS 握手）。
pub async fn probe_http_proxy_endpoint(
    proxy_host: &str,
    proxy_port: u16,
    use_tls: bool,
    timeout: Duration,
) -> Result<(), ProxyError> {
    probe_http_proxy_endpoint_with_transport(
        &TcpTransportDialer,
        proxy_host,
        proxy_port,
        use_tls,
        timeout,
    )
    .await
}

/// 经由指定底层 [`TransportDialer`] 执行 HTTP / HTTPS 代理端口连通性探活。
pub async fn probe_http_proxy_endpoint_with_transport(
    transport: &dyn TransportDialer,
    proxy_host: &str,
    proxy_port: u16,
    use_tls: bool,
    timeout: Duration,
) -> Result<(), ProxyError> {
    let proxy_host = validate_target(proxy_host, proxy_port)?;

    tokio::time::timeout(timeout, async {
        let base_stream = transport
            .connect_transport(proxy_host, proxy_port, timeout)
            .await?;
        if use_tls {
            let config = build_default_proxy_tls_config()?;
            let server_name = ServerName::try_from(proxy_host.to_owned()).map_err(|_| {
                ProxyError::InvalidConfig(format!("HTTPS 代理主机名无效: {proxy_host}"))
            })?;
            let mut tls_stream = TlsConnector::from(config)
                .connect(server_name, base_stream)
                .await
                .map_err(|e| ProxyError::Tls(format!("HTTPS 代理探活 TLS 握手失败: {e}")))?;
            let _ = tls_stream.shutdown().await;
        } else {
            let mut stream = base_stream;
            let _ = stream.shutdown().await;
        }
        Ok(())
    })
    .await
    .map_err(|_| {
        ProxyError::Timeout(format!(
            "HTTP 代理探活超时（代理 {proxy_host}:{proxy_port}，{}ms）",
            timeout.as_millis()
        ))
    })?
}

/// 构建基于 `ring` 提供器与操作系统信任库的 `rustls::ClientConfig`（强制 TLS 1.2+）。
pub(crate) fn build_default_proxy_tls_config() -> Result<Arc<rustls::ClientConfig>, ProxyError> {
    ensure_rustls_ring_provider();
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_platform_verifier()
    .map_err(|e| ProxyError::Tls(format!("初始化平台 TLS 证书校验器失败: {e}")))?
    .with_no_client_auth();
    Ok(Arc::new(config))
}

/// 在任意异步流上执行 HTTP/1.1 `CONNECT` 握手，并严格校验 2xx 状态码。
pub(crate) async fn http_connect_handshake<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &SecretString)>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = format_host_port(target_host, target_port);
    if authority.contains('\r') || authority.contains('\n') {
        return Err(ProxyError::InvalidConfig(
            "目标主机地址包含非法换行符".to_owned(),
        ));
    }

    let encoded_auth = if let Some((username, password)) = auth {
        if username.contains(':')
            || username.contains('\r')
            || username.contains('\n')
            || username.contains('\0')
            || password.expose_secret().contains('\r')
            || password.expose_secret().contains('\n')
            || password.expose_secret().contains('\0')
        {
            return Err(ProxyError::InvalidConfig(
                "HTTP Basic 代理认证凭据包含非法字符（冒号或控制字符）".to_owned(),
            ));
        }
        let mut raw_creds = Zeroizing::new(String::with_capacity(
            username.len() + 1 + password.expose_secret().len(),
        ));
        raw_creds.push_str(username);
        raw_creds.push(':');
        raw_creds.push_str(password.expose_secret());
        Some(Zeroizing::new(BASE64_STD.encode(raw_creds.as_bytes())))
    } else {
        None
    };

    // 精确预分配总容量，避免携带 Basic 认证头的 Zeroizing 缓冲区发生重分配遗留旧堆块
    let auth_header_len = encoded_auth
        .as_ref()
        .map_or(0, |enc| "Proxy-Authorization: Basic ".len() + enc.len() + 2);
    let total_len = "CONNECT ".len()
        + authority.len()
        + " HTTP/1.1\r\nHost: ".len()
        + authority.len()
        + "\r\nProxy-Connection: Keep-Alive\r\n".len()
        + auth_header_len
        + 2;

    let mut req = Zeroizing::new(Vec::with_capacity(total_len));
    req.extend_from_slice(b"CONNECT ");
    req.extend_from_slice(authority.as_bytes());
    req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req.extend_from_slice(authority.as_bytes());
    req.extend_from_slice(b"\r\nProxy-Connection: Keep-Alive\r\n");

    if let Some(encoded) = encoded_auth {
        req.extend_from_slice(b"Proxy-Authorization: Basic ");
        req.extend_from_slice(encoded.as_bytes());
        req.extend_from_slice(b"\r\n");
    }

    req.extend_from_slice(b"\r\n");
    debug_assert_eq!(req.len(), total_len);
    stream.write_all(&req).await?;
    stream.flush().await?;
    drop(req);

    // 逐字节读取响应头直至 `\r\n\r\n`，保证不超读目标服务器随后发出的首包字节
    let mut response_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if response_buf.len() >= MAX_CONNECT_RESPONSE_BYTES {
            return Err(ProxyError::Handshake(
                "HTTP CONNECT 代理响应头超出 16 KiB 安全上限".to_owned(),
            ));
        }
        let read = stream.read(&mut byte).await?;
        if read == 0 {
            return Err(ProxyError::Handshake(
                "HTTP CONNECT 代理在返回完整响应头前关闭了连接".to_owned(),
            ));
        }
        response_buf.push(byte[0]);
        if response_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    parse_connect_status(&response_buf)
}

fn parse_connect_status(raw_headers: &[u8]) -> Result<(), ProxyError> {
    let text = std::str::from_utf8(raw_headers)
        .map_err(|_| ProxyError::Handshake("HTTP CONNECT 代理响应头不是合法 UTF-8".to_owned()))?;
    let status_line = text
        .lines()
        .next()
        .ok_or_else(|| ProxyError::Handshake("HTTP CONNECT 代理返回空响应".to_owned()))?
        .trim_end_matches('\r');

    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("").trim();

    if !version.starts_with("HTTP/1.") {
        return Err(ProxyError::Handshake(format!(
            "HTTP CONNECT 响应协议头无效: {version}"
        )));
    }
    let status: u16 = code_str
        .parse()
        .map_err(|_| ProxyError::Handshake(format!("HTTP CONNECT 状态码无效: {code_str}")))?;

    if (200..=299).contains(&status) {
        return Ok(());
    }
    if status == 407 {
        return Err(ProxyError::AuthFailed(
            "HTTP 代理要求认证或提供的代理凭据无效 (407 Proxy Authentication Required)".to_owned(),
        ));
    }

    Err(ProxyError::Handshake(format!(
        "HTTP CONNECT 隧道建立失败: HTTP {status} {reason}"
    )))
}
