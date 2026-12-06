//! 纯异步 RFC 1928 / RFC 1929 SOCKS5 代理拨号实现。
//!
//! 安全与隐私特性：
//! - 默认采用 `ATYP = 0x03`（域名模式）执行**远端 DNS 解析**，避免内网主机名在本地泄露；
//! - RFC 1929 用户名/密码子协商缓冲区由 `Zeroizing` 托管，发送后立即清零内存。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use owncore_crypto::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::dialer::{
    BoxedAsyncStream, ProxyError, TcpTransportDialer, TransportDialer, validate_target,
};

const SOCKS_VERSION_5: u8 = 0x05;
const AUTH_METHOD_NO_AUTH: u8 = 0x00;
const AUTH_METHOD_USER_PASS: u8 = 0x02;
const AUTH_METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const USER_PASS_SUBNEG_VERSION: u8 = 0x01;
const CMD_CONNECT: u8 = 0x01;
const RSV_ZERO: u8 = 0x00;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// 通过 SOCKS5 代理建立到目标 `(target_host, target_port)` 的双向异步字节流。
///
/// 当 `remote_dns == true`（默认）且 `target_host` 不是字面 IPv4/IPv6 地址时，
/// 严格使用 `ATYP = 0x03` 直接将域名发送至代理服务器完成远端 DNS 解析。
pub async fn connect_socks5(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<(&str, &SecretString)>,
    remote_dns: bool,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    connect_socks5_with_transport(
        &TcpTransportDialer,
        proxy_host,
        proxy_port,
        auth,
        remote_dns,
        target_host,
        target_port,
        timeout,
    )
    .await
}

/// 经由指定底层 [`TransportDialer`] 执行 SOCKS5 建连与握手。
#[allow(clippy::too_many_arguments)]
pub async fn connect_socks5_with_transport(
    transport: &dyn TransportDialer,
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<(&str, &SecretString)>,
    remote_dns: bool,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<BoxedAsyncStream, ProxyError> {
    let target_host = validate_target(target_host, target_port)?;
    let proxy_host = validate_target(proxy_host, proxy_port)?;

    tokio::time::timeout(timeout, async {
        let mut stream = transport
            .connect_transport(proxy_host, proxy_port, timeout)
            .await?;
        socks5_negotiate_auth(&mut stream, auth).await?;
        socks5_connect_target(&mut stream, target_host, target_port, remote_dns).await?;
        Ok(stream)
    })
    .await
    .map_err(|_| {
        ProxyError::Timeout(format!(
            "SOCKS5 代理握手超时（代理 {proxy_host}:{proxy_port}，{}ms）",
            timeout.as_millis()
        ))
    })?
}

/// 仅执行 SOCKS5 TCP 连接与认证方法协商（用于代理本身探活，不建立目标连接）。
pub async fn probe_socks5_handshake(
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<(&str, &SecretString)>,
    timeout: Duration,
) -> Result<(), ProxyError> {
    probe_socks5_handshake_with_transport(
        &TcpTransportDialer,
        proxy_host,
        proxy_port,
        auth,
        timeout,
    )
    .await
}

/// 经由指定底层 [`TransportDialer`] 执行 SOCKS5 代理握手探活。
pub async fn probe_socks5_handshake_with_transport(
    transport: &dyn TransportDialer,
    proxy_host: &str,
    proxy_port: u16,
    auth: Option<(&str, &SecretString)>,
    timeout: Duration,
) -> Result<(), ProxyError> {
    let proxy_host = validate_target(proxy_host, proxy_port)?;

    tokio::time::timeout(timeout, async {
        let mut stream = transport
            .connect_transport(proxy_host, proxy_port, timeout)
            .await?;
        socks5_negotiate_auth(&mut stream, auth).await?;
        let _ = stream.shutdown().await;
        Ok(())
    })
    .await
    .map_err(|_| {
        ProxyError::Timeout(format!(
            "SOCKS5 代理探活超时（代理 {proxy_host}:{proxy_port}，{}ms）",
            timeout.as_millis()
        ))
    })?
}

/// 在任意异步字节流上执行 RFC 1928 方法协商与可选 RFC 1929 用户名密码认证。
pub(crate) async fn socks5_negotiate_auth<S>(
    stream: &mut S,
    auth: Option<(&str, &SecretString)>,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let greeting: &[u8] = if auth.is_some() {
        &[
            SOCKS_VERSION_5,
            2,
            AUTH_METHOD_NO_AUTH,
            AUTH_METHOD_USER_PASS,
        ]
    } else {
        &[SOCKS_VERSION_5, 1, AUTH_METHOD_NO_AUTH]
    };

    stream.write_all(greeting).await?;
    stream.flush().await?;

    let mut method_resp = [0u8; 2];
    stream.read_exact(&mut method_resp).await?;

    if method_resp[0] != SOCKS_VERSION_5 {
        return Err(ProxyError::Handshake(format!(
            "SOCKS5 协议版本不匹配: 0x{:02X}",
            method_resp[0]
        )));
    }

    match method_resp[1] {
        AUTH_METHOD_NO_AUTH => Ok(()),
        AUTH_METHOD_USER_PASS => {
            let Some((username, password)) = auth else {
                return Err(ProxyError::AuthFailed(
                    "SOCKS5 代理要求用户名密码认证，但未提供凭据".to_owned(),
                ));
            };
            socks5_username_password_auth(stream, username, password).await
        }
        AUTH_METHOD_NO_ACCEPTABLE => Err(ProxyError::AuthFailed(
            "SOCKS5 代理拒绝客户端提供的所有认证方式".to_owned(),
        )),
        other => Err(ProxyError::Handshake(format!(
            "SOCKS5 代理返回未知认证方法: 0x{other:02X}"
        ))),
    }
}

async fn socks5_username_password_auth<S>(
    stream: &mut S,
    username: &str,
    password: &SecretString,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_bytes = username.as_bytes();
    let pass_bytes = password.expose_secret().as_bytes();

    if user_bytes.is_empty() || user_bytes.len() > 255 {
        return Err(ProxyError::InvalidConfig(
            "SOCKS5 认证用户名长度必须为 1..=255 字节".to_owned(),
        ));
    }
    if pass_bytes.len() > 255 {
        return Err(ProxyError::InvalidConfig(
            "SOCKS5 认证密码长度不能超过 255 字节".to_owned(),
        ));
    }

    let mut packet = Zeroizing::new(Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len()));
    packet.push(USER_PASS_SUBNEG_VERSION);
    packet.push(user_bytes.len() as u8);
    packet.extend_from_slice(user_bytes);
    packet.push(pass_bytes.len() as u8);
    packet.extend_from_slice(pass_bytes);

    stream.write_all(&packet).await?;
    stream.flush().await?;
    drop(packet);

    let mut auth_resp = [0u8; 2];
    stream.read_exact(&mut auth_resp).await?;

    if auth_resp[0] != USER_PASS_SUBNEG_VERSION {
        return Err(ProxyError::Handshake(format!(
            "SOCKS5 认证子协商版本异常: 0x{:02X}",
            auth_resp[0]
        )));
    }
    if auth_resp[1] != 0x00 {
        return Err(ProxyError::AuthFailed(format!(
            "SOCKS5 用户名或密码被代理拒绝（状态码 0x{:02X}）",
            auth_resp[1]
        )));
    }

    Ok(())
}

/// 发送 RFC 1928 CONNECT 请求并读取完整响应。
pub(crate) async fn socks5_connect_target<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    remote_dns: bool,
) -> Result<(), ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = Vec::with_capacity(4 + 1 + target_host.len().max(16) + 2);
    req.push(SOCKS_VERSION_5);
    req.push(CMD_CONNECT);
    req.push(RSV_ZERO);

    if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(ATYP_IPV4);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(ATYP_IPV6);
        req.extend_from_slice(&v6.octets());
    } else if remote_dns {
        let domain_bytes = target_host.as_bytes();
        if domain_bytes.is_empty() || domain_bytes.len() > 255 {
            return Err(ProxyError::InvalidConfig(
                "SOCKS5 远端域名长度必须为 1..=255 字节".to_owned(),
            ));
        }
        req.push(ATYP_DOMAIN);
        req.push(domain_bytes.len() as u8);
        req.extend_from_slice(domain_bytes);
    } else {
        let mut addrs = tokio::net::lookup_host((target_host, target_port)).await?;
        let resolved = addrs.next().ok_or_else(|| {
            ProxyError::Handshake(format!("本地 DNS 无法解析目标主机: {target_host}"))
        })?;
        match resolved.ip() {
            IpAddr::V4(v4) => {
                req.push(ATYP_IPV4);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(ATYP_IPV6);
                req.extend_from_slice(&v6.octets());
            }
        }
    }

    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;

    if header[0] != SOCKS_VERSION_5 {
        return Err(ProxyError::Handshake(format!(
            "SOCKS5 响应版本异常: 0x{:02X}",
            header[0]
        )));
    }
    if header[1] != 0x00 {
        return Err(ProxyError::Handshake(format!(
            "SOCKS5 CONNECT 被拒绝: {} (0x{:02X})",
            socks5_reply_description(header[1]),
            header[1]
        )));
    }

    // 按 ATYP 完整消费 BND.ADDR 与 BND.PORT，避免残留字节污染上层 RDP 流
    match header[3] {
        ATYP_IPV4 => {
            let mut discard = [0u8; 4 + 2];
            stream.read_exact(&mut discard).await?;
        }
        ATYP_IPV6 => {
            let mut discard = [0u8; 16 + 2];
            stream.read_exact(&mut discard).await?;
        }
        ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let domain_len = usize::from(len_buf[0]);
            let mut discard = vec![0u8; domain_len + 2];
            stream.read_exact(&mut discard).await?;
        }
        other => {
            return Err(ProxyError::Handshake(format!(
                "SOCKS5 响应包含未知地址类型 ATYP: 0x{other:02X}"
            )));
        }
    }

    Ok(())
}

const fn socks5_reply_description(code: u8) -> &'static str {
    match code {
        0x01 => "代理服务器内部常规故障",
        0x02 => "代理规则集禁止该连接",
        0x03 => "目标网络不可达",
        0x04 => "目标主机不可达",
        0x05 => "目标端口拒绝连接",
        0x06 => "TTL 超时",
        0x07 => "代理不支持 CONNECT 命令",
        0x08 => "代理不支持该目标地址类型",
        _ => "未知错误码",
    }
}
