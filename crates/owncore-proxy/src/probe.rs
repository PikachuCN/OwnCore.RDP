//! 代理握手连通性探活与经代理探测目标 RDP 端口存活状态。

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use owncore_protocol::{ProxyKind, ProxyProbeResult, ProxyProfile};
use tokio::io::AsyncWriteExt;

use crate::dialer::{
    BoxedAsyncStream, ProxyDialer, ProxyError, profile_timeout, validate_proxy_endpoint,
};
use crate::http_connect::probe_http_proxy_endpoint_with_transport;
use crate::socks5::probe_socks5_handshake_with_transport;
use crate::system_proxy::{DetectedSystemProxy, detect_system_proxy};

/// 探测单个代理配置本身的握手连通性与往返延迟（RTT，单位毫秒）。
pub async fn probe_proxy(dialer: &ProxyDialer, profile: &ProxyProfile) -> ProxyProbeResult {
    let start = Instant::now();
    let timeout = profile_timeout(profile, dialer.default_timeout());

    let res: Result<(), ProxyError> = match profile.kind {
        ProxyKind::Direct => Ok(()),
        ProxyKind::System => match detect_system_proxy() {
            DetectedSystemProxy::Direct => Ok(()),
            DetectedSystemProxy::Socks5 {
                host, port, auth, ..
            } => {
                let creds = dialer.resolve_proxy_auth(&auth);
                match creds {
                    Ok(c) => {
                        let creds_ref = c.as_ref().map(|(u, p)| (u.as_str(), p));
                        probe_socks5_handshake_with_transport(
                            dialer.transport(),
                            &host,
                            port,
                            creds_ref,
                            timeout,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            }
            DetectedSystemProxy::HttpConnect {
                host,
                port,
                use_tls,
                ..
            } => {
                probe_http_proxy_endpoint_with_transport(
                    dialer.transport(),
                    &host,
                    port,
                    use_tls,
                    timeout,
                )
                .await
            }
        },
        ProxyKind::Socks5 => match validate_proxy_endpoint(profile) {
            Ok((host, port)) => match dialer.resolve_proxy_auth(&profile.auth) {
                Ok(creds) => {
                    let creds_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p));
                    probe_socks5_handshake_with_transport(
                        dialer.transport(),
                        host,
                        port,
                        creds_ref,
                        timeout,
                    )
                    .await
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        },
        ProxyKind::HttpConnect => match validate_proxy_endpoint(profile) {
            Ok((host, port)) => {
                probe_http_proxy_endpoint_with_transport(
                    dialer.transport(),
                    host,
                    port,
                    profile.use_tls,
                    timeout,
                )
                .await
            }
            Err(e) => Err(e),
        },
        ProxyKind::SshJump => match validate_proxy_endpoint(profile) {
            Ok((host, port)) => match profile.ssh_auth.as_ref() {
                Some(ssh_auth) => match dialer.resolve_ssh_auth(ssh_auth) {
                    Ok(resolved) => dialer
                        .ssh_pool()
                        .probe_jump_host(
                            host,
                            port,
                            &resolved,
                            profile.ssh_host_key_sha256.as_deref(),
                            timeout,
                        )
                        .await
                        .map(|_| ()),
                    Err(e) => Err(e),
                },
                None => Err(ProxyError::InvalidConfig(
                    "SSH 跳板机缺少认证配置 ssh_auth".to_owned(),
                )),
            },
            Err(e) => Err(e),
        },
    };

    let elapsed_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    let checked_at = current_unix_seconds();

    match res {
        Ok(()) => ProxyProbeResult {
            proxy_id: Some(profile.id),
            proxy_kind: profile.kind,
            reachable: true,
            latency_ms: Some(elapsed_ms),
            target_host: None,
            target_port: None,
            error: None,
            checked_at,
        },
        Err(err) => ProxyProbeResult {
            proxy_id: Some(profile.id),
            proxy_kind: profile.kind,
            reachable: false,
            latency_ms: None,
            target_host: None,
            target_port: None,
            error: Some(err.to_string()),
            checked_at,
        },
    }
}

/// 经由指定代理（或直连）探测目标 RDP 服务器端口存活状态与端到端建连 RTT。
pub async fn probe_target_via_proxy(
    dialer: &ProxyDialer,
    profile: Option<&ProxyProfile>,
    target_host: &str,
    target_port: u16,
) -> ProxyProbeResult {
    let start = Instant::now();
    let res = dialer
        .connect_via_optional_profile(profile, target_host, target_port)
        .await;
    finish_target_probe(profile, target_host, target_port, start, res).await
}

/// 经由指定代理（或直连）并在给定总超时上限内探测目标 RDP 服务器端口存活状态与端到端建连 RTT。
///
/// 超过 `timeout` 后立即中止建连探测并返回不可达超时结果，适用于主机列表限流并发批量测速。
pub async fn probe_target_via_proxy_with_timeout(
    dialer: &ProxyDialer,
    profile: Option<&ProxyProfile>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> ProxyProbeResult {
    let start = Instant::now();
    match tokio::time::timeout(
        timeout,
        dialer.connect_via_optional_profile(profile, target_host, target_port),
    )
    .await
    {
        Ok(res) => finish_target_probe(profile, target_host, target_port, start, res).await,
        Err(_) => ProxyProbeResult {
            proxy_id: profile.map(|p| p.id),
            proxy_kind: profile.map_or(ProxyKind::Direct, |p| p.kind),
            reachable: false,
            latency_ms: None,
            target_host: Some(target_host.to_owned()),
            target_port: Some(target_port),
            error: Some(format!("连接探测超时 ({}ms)", timeout.as_millis())),
            checked_at: current_unix_seconds(),
        },
    }
}

async fn finish_target_probe(
    profile: Option<&ProxyProfile>,
    target_host: &str,
    target_port: u16,
    start: Instant,
    res: Result<BoxedAsyncStream, ProxyError>,
) -> ProxyProbeResult {
    let proxy_id = profile.map(|p| p.id);
    let proxy_kind = profile.map_or(ProxyKind::Direct, |p| p.kind);
    let elapsed_ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
    let checked_at = current_unix_seconds();

    match res {
        Ok(mut stream) => {
            let _ = stream.shutdown().await;
            ProxyProbeResult {
                proxy_id,
                proxy_kind,
                reachable: true,
                latency_ms: Some(elapsed_ms),
                target_host: Some(target_host.to_owned()),
                target_port: Some(target_port),
                error: None,
                checked_at,
            }
        }
        Err(err) => ProxyProbeResult {
            proxy_id,
            proxy_kind,
            reachable: false,
            latency_ms: None,
            target_host: Some(target_host.to_owned()),
            target_port: Some(target_port),
            error: Some(err.to_string()),
            checked_at,
        },
    }
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
