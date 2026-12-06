//! 控制面 API HTTP 客户端构造器与单一 `rustls + ring` 密码学提供器初始化。
//!
//! 满足桌面端访问 Vercel / 自托管服务端的独立代理开关需求：
//! - 进程级 `std::sync::Once` 安装 `rustls::crypto::ring::default_provider()`；
//! - 强制使用纯 Rust `rustls` + TLS 1.2+；
//! - 强制关闭 HTTP 自动重定向（`redirect::Policy::none()`），防止 Bearer / CSRF 凭据随跳转泄露；
//! - 支持直连、跟随系统代理或绑定代理池中的 SOCKS5 / HTTP(S) 代理及绕过主机列表。

use std::sync::Once;
use std::time::Duration;

use owncore_crypto::SecretString;
use owncore_protocol::{
    ControlPlaneProxyConfig, ControlPlaneProxyMode, ProxyAuth, ProxyKind, ProxyProfile,
};
use reqwest::{Client, NoProxy, Proxy, redirect, tls};

use crate::dialer::{ProxyError, ProxySecretResolver, format_host_port, validate_proxy_endpoint};
use crate::system_proxy::{DetectedSystemProxy, detect_system_proxy};

static RUSTLS_RING_PROVIDER_INIT: Once = Once::new();

/// 确保进程全局已安装 `rustls::crypto::ring::default_provider()`（幂等，多次调用安全）。
pub fn ensure_rustls_ring_provider() {
    RUSTLS_RING_PROVIDER_INIT.call_once(|| {
        // 架构规范锁定全客户端单一 `rustls + ring` 加密栈（严禁引入 aws-lc-rs）
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
    });
}

/// 根据控制面代理配置与可选代理池条目构造安全的 `reqwest::Client`。
///
/// 安全保证：
/// - 强制 TLS 1.2 及以上版本；
/// - 禁用自动重定向以杜绝授权令牌随 30x 跳转外泄；
/// - 支持直连、系统代理与指定代理配置（SOCKS5 远端 DNS `socks5h://` 与 HTTP/HTTPS）。
pub fn build_control_plane_client(
    config: &ControlPlaneProxyConfig,
    profile: Option<&ProxyProfile>,
) -> Result<Client, ProxyError> {
    build_control_plane_client_with_resolver(config, profile, None)
}

/// 支持注入 [`ProxySecretResolver`] 解析 `secret_id` 的控制面客户端构造入口。
pub fn build_control_plane_client_with_resolver(
    config: &ControlPlaneProxyConfig,
    profile: Option<&ProxyProfile>,
    secret_resolver: Option<&dyn ProxySecretResolver>,
) -> Result<Client, ProxyError> {
    ensure_rustls_ring_provider();

    let mut builder = Client::builder()
        .tls_backend_rustls()
        .tls_version_min(tls::Version::TLS_1_2)
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(30));

    if !config.enabled {
        builder = builder.no_proxy();
        return builder
            .build()
            .map_err(|e| ProxyError::ControlPlaneClient(e.to_string()));
    }

    let no_proxy = build_no_proxy(&config.bypass_hosts);

    match config.mode {
        ControlPlaneProxyMode::Direct => {
            builder = builder.no_proxy();
        }
        ControlPlaneProxyMode::System => {
            builder = apply_system_proxy(builder, no_proxy)?;
        }
        ControlPlaneProxyMode::Profile(expected_id) => {
            let prof = profile.ok_or(ProxyError::ProfileNotFound(expected_id))?;
            if prof.id != expected_id {
                return Err(ProxyError::InvalidConfig(format!(
                    "控制面绑定的代理 ID ({expected_id}) 与传入代理配置 ({}) 不一致",
                    prof.id
                )));
            }
            if prof.connect_timeout_ms > 0 {
                builder = builder
                    .connect_timeout(Duration::from_millis(u64::from(prof.connect_timeout_ms)));
            }
            builder = apply_profile_proxy(builder, prof, no_proxy, secret_resolver)?;
        }
    }

    builder
        .build()
        .map_err(|e| ProxyError::ControlPlaneClient(e.to_string()))
}

fn apply_system_proxy(
    builder: reqwest::ClientBuilder,
    no_proxy: Option<NoProxy>,
) -> Result<reqwest::ClientBuilder, ProxyError> {
    match detect_system_proxy() {
        DetectedSystemProxy::Direct => Ok(builder.no_proxy()),
        DetectedSystemProxy::Socks5 {
            host,
            port,
            remote_dns,
            auth,
        } => {
            let scheme = if remote_dns { "socks5h" } else { "socks5" };
            let url = format!("{scheme}://{}", format_host_port(&host, port));
            let proxy = build_reqwest_proxy(&url, &auth, no_proxy, None)?;
            Ok(builder.proxy(proxy))
        }
        DetectedSystemProxy::HttpConnect {
            host,
            port,
            use_tls,
            auth,
        } => {
            let scheme = if use_tls { "https" } else { "http" };
            let url = format!("{scheme}://{}", format_host_port(&host, port));
            let proxy = build_reqwest_proxy(&url, &auth, no_proxy, None)?;
            Ok(builder.proxy(proxy))
        }
    }
}

fn apply_profile_proxy(
    builder: reqwest::ClientBuilder,
    profile: &ProxyProfile,
    no_proxy: Option<NoProxy>,
    secret_resolver: Option<&dyn ProxySecretResolver>,
) -> Result<reqwest::ClientBuilder, ProxyError> {
    match profile.kind {
        ProxyKind::Direct => Ok(builder.no_proxy()),
        ProxyKind::System => apply_system_proxy(builder, no_proxy),
        ProxyKind::Socks5 => {
            let (host, port) = validate_proxy_endpoint(profile)?;
            let scheme = if profile.remote_dns {
                "socks5h"
            } else {
                "socks5"
            };
            let url = format!("{scheme}://{}", format_host_port(host, port));
            let proxy = build_reqwest_proxy(&url, &profile.auth, no_proxy, secret_resolver)?;
            Ok(builder.proxy(proxy))
        }
        ProxyKind::HttpConnect => {
            let (host, port) = validate_proxy_endpoint(profile)?;
            let scheme = if profile.use_tls { "https" } else { "http" };
            let url = format!("{scheme}://{}", format_host_port(host, port));
            let proxy = build_reqwest_proxy(&url, &profile.auth, no_proxy, secret_resolver)?;
            Ok(builder.proxy(proxy))
        }
        ProxyKind::SshJump => Err(ProxyError::Unsupported(
            "控制面 HTTP 客户端暂不支持直接绑定 SSH 跳板机代理，请选用 SOCKS5 或 HTTP 代理"
                .to_owned(),
        )),
    }
}

fn build_reqwest_proxy(
    proxy_url: &str,
    auth: &ProxyAuth,
    no_proxy: Option<NoProxy>,
    secret_resolver: Option<&dyn ProxySecretResolver>,
) -> Result<Proxy, ProxyError> {
    let mut proxy = Proxy::all(proxy_url)
        .map_err(|e| ProxyError::InvalidConfig(format!("无效的控制面代理地址: {e}")))?;

    if let Some((username, password)) = resolve_auth_for_control_plane(auth, secret_resolver)? {
        proxy = proxy.basic_auth(&username, password.expose_secret());
    }

    if let Some(np) = no_proxy {
        proxy = proxy.no_proxy(Some(np));
    }

    Ok(proxy)
}

fn resolve_auth_for_control_plane(
    auth: &ProxyAuth,
    secret_resolver: Option<&dyn ProxySecretResolver>,
) -> Result<Option<(String, SecretString)>, ProxyError> {
    match auth {
        ProxyAuth::None => Ok(None),
        ProxyAuth::UsernamePassword {
            username,
            secret_id,
            password,
        } => {
            if username.is_empty() {
                return Err(ProxyError::InvalidConfig(
                    "控制面代理认证用户名不能为空".to_owned(),
                ));
            }
            let secret_pass = if let Some(inline) = password {
                SecretString::new(inline.expose().to_owned())
            } else if let Some(id) = secret_id {
                let resolver = secret_resolver.ok_or_else(|| {
                    ProxyError::InvalidConfig(format!(
                        "控制面代理引用了凭据 {id}，但未提供凭据解析器"
                    ))
                })?;
                resolver
                    .resolve_secret(*id)
                    .ok_or_else(|| {
                        ProxyError::InvalidConfig(format!("加密库中未找到控制面代理凭据 {id}"))
                    })?
                    .value
            } else {
                return Err(ProxyError::InvalidConfig(
                    "控制面代理用户名密码认证缺少密码".to_owned(),
                ));
            };
            Ok(Some((username.clone(), secret_pass)))
        }
    }
}

fn build_no_proxy(bypass_hosts: &[String]) -> Option<NoProxy> {
    let cleaned: Vec<&str> = bypass_hosts
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    NoProxy::from_string(&cleaned.join(","))
}
