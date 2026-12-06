//! 统一异步代理拨号器、错误模型与三级继承链拨号入口。

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use owncore_crypto::SecretString;
use owncore_protocol::{
    DEFAULT_PROXY_CONNECT_TIMEOUT_MS, ErrorCode, ProxyAuth, ProxyBinding, ProxyKind, ProxyProfile,
    ResolvedProxyTarget, SshAuth, resolve_proxy_chain,
};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::http_connect::connect_http_proxy_with_transport;
use crate::socks5::connect_socks5_with_transport;
use crate::ssh_tunnel::{ResolvedSshAuth, SshHostKeyPolicy, SshSessionPool};
use crate::system_proxy::{DetectedSystemProxy, detect_system_proxy_for_target};

/// 代理层统一输出的异步双向字节流 Trait（直接交由 IronRDP 消费，避免本地回环转发）。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// 装箱后的统一异步双向字节流类型。
pub type BoxedAsyncStream = Pin<Box<dyn AsyncStream>>;

/// 兼容既有别名的装箱异步流类型。
pub type BoxedStream = BoxedAsyncStream;

/// 代理引擎统一错误类型（严禁携带口令、私钥或认证头明文）。
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("代理配置无效: {0}")]
    InvalidConfig(String),
    #[error("底层网络 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("代理连接或握手超时: {0}")]
    Timeout(String),
    #[error("代理协议握手失败: {0}")]
    Handshake(String),
    #[error("代理认证失败: {0}")]
    AuthFailed(String),
    #[error("代理 TLS 握手失败: {0}")]
    Tls(String),
    #[error("SSH 跳板机隧道异常: {0}")]
    Ssh(String),
    #[error("SSH 跳板机主机指纹不匹配（期望 {expected}，实际 {actual}）")]
    HostKeyMismatch { expected: String, actual: String },
    #[error("SSH 跳板机主机指纹未受信任（实际指纹 {actual}）")]
    HostKeyUntrusted { actual: String },
    #[error("不支持的代理协议或配置组合: {0}")]
    Unsupported(String),
    #[error("未找到指定的代理配置: {0}")]
    ProfileNotFound(Uuid),
    #[error("控制面 HTTP 客户端构建失败: {0}")]
    ControlPlaneClient(String),
}

impl ProxyError {
    /// 映射至全栈统一 [`ErrorCode`]。
    #[must_use]
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidConfig(_) | Self::Unsupported(_) | Self::ProfileNotFound(_) => {
                ErrorCode::ProxyConfigInvalid
            }
            Self::Timeout(_) => ErrorCode::ProxyTimeout,
            Self::AuthFailed(_) | Self::HostKeyMismatch { .. } | Self::HostKeyUntrusted { .. } => {
                ErrorCode::ProxyAuthFailed
            }
            Self::Io(_)
            | Self::Handshake(_)
            | Self::Tls(_)
            | Self::Ssh(_)
            | Self::ControlPlaneClient(_) => ErrorCode::ProxyConnectFailed,
        }
    }
}

/// 从外部加密库按 `secret_id` 解析出的代理或 SSH 跳板机敏感凭据（Drop 时自动清零）。
pub struct ResolvedSecret {
    /// 主凭据文本（代理密码、SSH 密码或 SSH 私钥 PEM）。
    pub value: SecretString,
    /// 可选附加口令（用于加密 SSH 私钥）。
    pub passphrase: Option<SecretString>,
}

impl std::fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("value", &"[REDACTED]")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// 外部加密库凭据解析回调接口（供 `owncore-vault` / `owncore-desktop` 注入）。
pub trait ProxySecretResolver: Send + Sync {
    /// 根据 `secret_id` 查询对应敏感凭据。
    fn resolve_secret(&self, secret_id: Uuid) -> Option<ResolvedSecret>;
}

/// 代理连接器抽象 Trait，便于上层模块按需注入或 Mock。
#[async_trait]
pub trait ProxyConnector: Send + Sync {
    /// 经由指定代理配置（`None` 表示直连）连接到目标主机与端口。
    async fn connect(
        &self,
        profile: Option<&ProxyProfile>,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError>;
}

/// 直连 TCP 拨号器（支持 IPv4 / IPv6 与可配置连接超时）。
#[derive(Clone, Copy, Debug)]
pub struct DirectDialer {
    timeout: Duration,
}

impl Default for DirectDialer {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(u64::from(DEFAULT_PROXY_CONNECT_TIMEOUT_MS)),
        }
    }
}

impl DirectDialer {
    /// 以指定超时构造直连拨号器。
    #[must_use]
    pub const fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// 返回当前配置的超时时间。
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 直接建立 TCP 连接（自动支持 IPv4 / IPv6 并开启 `TCP_NODELAY`）。
    pub async fn connect_tcp(&self, host: &str, port: u16) -> Result<TcpStream, ProxyError> {
        connect_tcp_with_timeout(host, port, self.timeout).await
    }

    /// 直接建立装箱后的异步流。
    pub async fn connect_stream(
        &self,
        host: &str,
        port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let stream = self.connect_tcp(host, port).await?;
        Ok(Box::pin(stream))
    }
}

/// 底层字节流传输拨号抽象（默认实现为真实 TCP 拨号 [`TcpTransportDialer`]，也支持内存流测试或代理嵌套）。
#[async_trait]
pub trait TransportDialer: Send + Sync {
    /// 建立到 `(host, port)` 的底层双向异步字节流。
    async fn connect_transport(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<BoxedAsyncStream, ProxyError>;
}

/// 默认真实 TCP 底层传输拨号器（支持 IPv4 / IPv6、超时控制与 `TCP_NODELAY`）。
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpTransportDialer;

#[async_trait]
impl TransportDialer for TcpTransportDialer {
    async fn connect_transport(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let stream = connect_tcp_with_timeout(host, port, timeout).await?;
        Ok(Box::pin(stream))
    }
}

/// 统一异步代理拨号器（集成 Direct / SOCKS5 / HTTP(S) CONNECT / System / SSH 跳板机连接池）。
#[derive(Clone)]
pub struct ProxyDialer {
    default_timeout: Duration,
    transport: Arc<dyn TransportDialer>,
    ssh_pool: Arc<SshSessionPool>,
    secret_resolver: Option<Arc<dyn ProxySecretResolver>>,
}

impl Default for ProxyDialer {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ProxyDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyDialer")
            .field("default_timeout", &self.default_timeout)
            .field("has_secret_resolver", &self.secret_resolver.is_some())
            .finish()
    }
}

impl ProxyDialer {
    /// 使用默认超时（10 秒）、真实 TCP 传输与严格钉扎 SSH 主机密钥策略创建拨号器。
    #[must_use]
    pub fn new() -> Self {
        let transport: Arc<dyn TransportDialer> = Arc::new(TcpTransportDialer);
        Self {
            default_timeout: Duration::from_millis(u64::from(DEFAULT_PROXY_CONNECT_TIMEOUT_MS)),
            ssh_pool: Arc::new(SshSessionPool::with_transport(
                SshHostKeyPolicy::PinnedOnly,
                Arc::clone(&transport),
            )),
            transport,
            secret_resolver: None,
        }
    }

    /// 自定义底层传输拨号器（支持内存双工流全协议测试或多跳代理嵌套）。
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn TransportDialer>) -> Self {
        let policy = self.ssh_pool.policy().clone();
        self.ssh_pool = Arc::new(SshSessionPool::with_transport(
            policy,
            Arc::clone(&transport),
        ));
        self.transport = transport;
        self
    }

    /// 自定义默认拨号超时。
    #[must_use]
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = sanitize_timeout(timeout);
        self
    }

    /// 自定义 SSH 跳板机主机指纹校验策略（TOFU 回调或严格钉扎）。
    #[must_use]
    pub fn with_ssh_host_key_policy(mut self, policy: SshHostKeyPolicy) -> Self {
        self.ssh_pool = Arc::new(SshSessionPool::with_transport(
            policy,
            Arc::clone(&self.transport),
        ));
        self
    }

    /// 绑定外部加密库凭据解析器（解析 `secret_id`）。
    #[must_use]
    pub fn with_secret_resolver(mut self, resolver: Arc<dyn ProxySecretResolver>) -> Self {
        self.secret_resolver = Some(resolver);
        self
    }

    /// 返回底层传输拨号器引用。
    #[must_use]
    pub(crate) fn transport(&self) -> &dyn TransportDialer {
        self.transport.as_ref()
    }

    /// 返回底层 SSH 跳板机复用会话池引用。
    #[must_use]
    pub fn ssh_pool(&self) -> &SshSessionPool {
        &self.ssh_pool
    }

    /// 返回默认超时时间。
    #[must_use]
    pub const fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    /// 直连目标 TCP 服务（支持 IPv4 / IPv6 与超时控制）。
    pub async fn connect_direct(
        &self,
        target_host: &str,
        target_port: u16,
        timeout: Option<Duration>,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let host = validate_target(target_host, target_port)?.to_owned();
        let effective_timeout = sanitize_timeout(timeout.unwrap_or(self.default_timeout));
        let transport = Arc::clone(&self.transport);
        let fut: Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>> =
            Box::pin(async move {
                transport
                    .connect_transport(&host, target_port, effective_timeout)
                    .await
            });
        fut.await
    }

    /// 根据系统代理配置（环境变量与 Windows 注册表）连接目标；若未配置或命中绕过列表则优雅降级为直连。
    pub async fn connect_via_system(
        &self,
        target_host: &str,
        target_port: u16,
        timeout: Option<Duration>,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let host = validate_target(target_host, target_port)?.to_owned();
        let effective_timeout = sanitize_timeout(timeout.unwrap_or(self.default_timeout));
        let transport = Arc::clone(&self.transport);
        let fut: Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>> =
            match detect_system_proxy_for_target(&host, target_port) {
                DetectedSystemProxy::Direct => Box::pin(async move {
                    transport
                        .connect_transport(&host, target_port, effective_timeout)
                        .await
                }),
                DetectedSystemProxy::Socks5 {
                    host: proxy_host,
                    port: proxy_port,
                    remote_dns,
                    auth,
                } => {
                    let creds = self.resolve_proxy_auth(&auth)?;
                    Box::pin(async move {
                        let creds_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p));
                        connect_socks5_with_transport(
                            transport.as_ref(),
                            &proxy_host,
                            proxy_port,
                            creds_ref,
                            remote_dns,
                            &host,
                            target_port,
                            effective_timeout,
                        )
                        .await
                    })
                }
                DetectedSystemProxy::HttpConnect {
                    host: proxy_host,
                    port: proxy_port,
                    use_tls,
                    auth,
                } => {
                    let creds = self.resolve_proxy_auth(&auth)?;
                    Box::pin(async move {
                        let creds_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p));
                        connect_http_proxy_with_transport(
                            transport.as_ref(),
                            &proxy_host,
                            proxy_port,
                            use_tls,
                            creds_ref,
                            &host,
                            target_port,
                            effective_timeout,
                        )
                        .await
                    })
                }
            };
        fut.await
    }

    /// 经由指定的 [`ProxyProfile`] 建立到目标主机与端口的异步双向字节流。
    pub async fn connect_via_profile(
        &self,
        profile: &ProxyProfile,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let target_host = validate_target(target_host, target_port)?.to_owned();
        let timeout = profile_timeout(profile, self.default_timeout);
        let transport = Arc::clone(&self.transport);

        match profile.kind {
            ProxyKind::Direct => {
                let fut: Pin<
                    Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>,
                > = Box::pin(async move {
                    transport
                        .connect_transport(&target_host, target_port, timeout)
                        .await
                });
                fut.await
            }
            ProxyKind::System => {
                self.connect_via_system(&target_host, target_port, Some(timeout))
                    .await
            }
            ProxyKind::Socks5 => {
                let (proxy_host, proxy_port) = validate_proxy_endpoint(profile)?;
                let proxy_host = proxy_host.to_owned();
                let creds = self.resolve_proxy_auth(&profile.auth)?;
                let remote_dns = profile.remote_dns;
                let fut: Pin<
                    Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>,
                > = Box::pin(async move {
                    let creds_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p));
                    connect_socks5_with_transport(
                        transport.as_ref(),
                        &proxy_host,
                        proxy_port,
                        creds_ref,
                        remote_dns,
                        &target_host,
                        target_port,
                        timeout,
                    )
                    .await
                });
                fut.await
            }
            ProxyKind::HttpConnect => {
                let (proxy_host, proxy_port) = validate_proxy_endpoint(profile)?;
                let proxy_host = proxy_host.to_owned();
                let creds = self.resolve_proxy_auth(&profile.auth)?;
                let use_tls = profile.use_tls;
                let fut: Pin<
                    Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>,
                > = Box::pin(async move {
                    let creds_ref = creds.as_ref().map(|(u, p)| (u.as_str(), p));
                    connect_http_proxy_with_transport(
                        transport.as_ref(),
                        &proxy_host,
                        proxy_port,
                        use_tls,
                        creds_ref,
                        &target_host,
                        target_port,
                        timeout,
                    )
                    .await
                });
                fut.await
            }
            ProxyKind::SshJump => {
                let (jump_host, jump_port) = validate_proxy_endpoint(profile)?;
                let jump_host = jump_host.to_owned();
                let ssh_auth = profile.ssh_auth.as_ref().ok_or_else(|| {
                    ProxyError::InvalidConfig("SSH 跳板机缺少认证配置 ssh_auth".to_owned())
                })?;
                let resolved_auth = self.resolve_ssh_auth(ssh_auth)?;
                let pinned = profile.ssh_host_key_sha256.clone();
                let ssh_pool = Arc::clone(&self.ssh_pool);
                let fut: Pin<
                    Box<dyn Future<Output = Result<BoxedAsyncStream, ProxyError>> + Send>,
                > = Box::pin(async move {
                    ssh_pool
                        .open_direct_tcpip(
                            &jump_host,
                            jump_port,
                            &resolved_auth,
                            pinned.as_deref(),
                            &target_host,
                            target_port,
                            timeout,
                        )
                        .await
                });
                fut.await
            }
        }
    }

    /// 经由可选代理配置连接（`None` 时走直连）。
    pub async fn connect_via_optional_profile(
        &self,
        profile: Option<&ProxyProfile>,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        match profile {
            Some(p) => self.connect_via_profile(p, target_host, target_port).await,
            None => self.connect_direct(target_host, target_port, None).await,
        }
    }

    /// 遵循 `Host -> Group(子到父) -> Global -> Direct` 三级继承策略解析并拨号。
    pub async fn connect_with_chain(
        &self,
        host_binding: ProxyBinding,
        group_bindings_child_to_root: &[ProxyBinding],
        global_default_proxy: Option<Uuid>,
        profiles: &HashMap<Uuid, ProxyProfile>,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        match resolve_proxy_chain(
            host_binding,
            group_bindings_child_to_root,
            global_default_proxy,
        ) {
            ResolvedProxyTarget::Direct => {
                self.connect_direct(target_host, target_port, None).await
            }
            ResolvedProxyTarget::Profile(id) => {
                let profile = profiles.get(&id).ok_or(ProxyError::ProfileNotFound(id))?;
                self.connect_via_profile(profile, target_host, target_port)
                    .await
            }
        }
    }

    /// 解析 SOCKS5 / HTTP 认证配置中的用户名与密码（优先内联，缺失时通过 `secret_resolver` 拉取）。
    pub(crate) fn resolve_proxy_auth(
        &self,
        auth: &ProxyAuth,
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
                        "代理认证用户名不能为空".to_owned(),
                    ));
                }
                if username.contains('\r') || username.contains('\n') || username.contains('\0') {
                    return Err(ProxyError::InvalidConfig(
                        "代理认证用户名包含非法控制字符".to_owned(),
                    ));
                }
                let secret_pass = if let Some(inline) = password {
                    SecretString::new(inline.expose().to_owned())
                } else if let Some(id) = secret_id {
                    let resolver = self.secret_resolver.as_ref().ok_or_else(|| {
                        ProxyError::InvalidConfig(format!(
                            "代理认证引用了凭据 {id}，但未注入凭据解析器"
                        ))
                    })?;
                    resolver
                        .resolve_secret(*id)
                        .ok_or_else(|| {
                            ProxyError::InvalidConfig(format!("加密库中未找到代理凭据 {id}"))
                        })?
                        .value
                } else {
                    return Err(ProxyError::InvalidConfig(
                        "代理用户名密码认证缺少密码或 secret_id".to_owned(),
                    ));
                };
                if secret_pass.expose_secret().contains('\r')
                    || secret_pass.expose_secret().contains('\n')
                    || secret_pass.expose_secret().contains('\0')
                {
                    return Err(ProxyError::InvalidConfig(
                        "代理认证密码包含非法控制字符".to_owned(),
                    ));
                }
                Ok(Some((username.clone(), secret_pass)))
            }
        }
    }

    /// 解析 SSH 跳板机认证凭据。
    pub(crate) fn resolve_ssh_auth(&self, auth: &SshAuth) -> Result<ResolvedSshAuth, ProxyError> {
        match auth {
            SshAuth::Password {
                username,
                secret_id,
                password,
            } => {
                if username.trim().is_empty() {
                    return Err(ProxyError::InvalidConfig(
                        "SSH 登录用户名不能为空".to_owned(),
                    ));
                }
                let pass = if let Some(inline) = password {
                    SecretString::new(inline.expose().to_owned())
                } else if let Some(id) = secret_id {
                    let resolver = self.secret_resolver.as_ref().ok_or_else(|| {
                        ProxyError::InvalidConfig(format!(
                            "SSH 密码认证引用了凭据 {id}，但未注入凭据解析器"
                        ))
                    })?;
                    resolver
                        .resolve_secret(*id)
                        .ok_or_else(|| {
                            ProxyError::InvalidConfig(format!("加密库中未找到 SSH 凭据 {id}"))
                        })?
                        .value
                } else {
                    return Err(ProxyError::InvalidConfig(
                        "SSH 密码认证缺少密码或 secret_id".to_owned(),
                    ));
                };
                Ok(ResolvedSshAuth::Password {
                    username: username.clone(),
                    password: pass,
                })
            }
            SshAuth::PrivateKey {
                username,
                secret_id,
                private_key_pem,
                passphrase,
            } => {
                if username.trim().is_empty() {
                    return Err(ProxyError::InvalidConfig(
                        "SSH 登录用户名不能为空".to_owned(),
                    ));
                }
                let (pem, resolved_pass) = if let Some(inline_pem) = private_key_pem {
                    (
                        SecretString::new(inline_pem.expose().to_owned()),
                        passphrase
                            .as_ref()
                            .map(|p| SecretString::new(p.expose().to_owned())),
                    )
                } else if let Some(id) = secret_id {
                    let resolver = self.secret_resolver.as_ref().ok_or_else(|| {
                        ProxyError::InvalidConfig(format!(
                            "SSH 私钥认证引用了凭据 {id}，但未注入凭据解析器"
                        ))
                    })?;
                    let resolved = resolver.resolve_secret(*id).ok_or_else(|| {
                        ProxyError::InvalidConfig(format!("加密库中未找到 SSH 私钥凭据 {id}"))
                    })?;
                    let pass = passphrase
                        .as_ref()
                        .map(|p| SecretString::new(p.expose().to_owned()))
                        .or(resolved.passphrase);
                    (resolved.value, pass)
                } else {
                    return Err(ProxyError::InvalidConfig(
                        "SSH 私钥认证缺少 private_key_pem 或 secret_id".to_owned(),
                    ));
                };
                Ok(ResolvedSshAuth::PrivateKey {
                    username: username.clone(),
                    private_key_pem: pem,
                    passphrase: resolved_pass,
                })
            }
        }
    }
}

#[async_trait]
impl ProxyConnector for ProxyDialer {
    async fn connect(
        &self,
        profile: Option<&ProxyProfile>,
        target_host: &str,
        target_port: u16,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        self.connect_via_optional_profile(profile, target_host, target_port)
            .await
    }
}

/// 校验并提取目标主机名与端口（自动剥离 IPv6 外层方括号，拦截控制字符与 0 端口）。
pub(crate) fn validate_target(host: &str, port: u16) -> Result<&str, ProxyError> {
    if port == 0 {
        return Err(ProxyError::InvalidConfig("目标端口不能为 0".to_owned()));
    }
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidConfig("目标主机地址不能为空".to_owned()));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(ProxyError::InvalidConfig(
            "目标主机地址包含非法空白或控制字符".to_owned(),
        ));
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if inner.is_empty() {
        return Err(ProxyError::InvalidConfig("目标主机地址不能为空".to_owned()));
    }
    if inner.contains('[') || inner.contains(']') {
        return Err(ProxyError::InvalidConfig(
            "目标主机地址包含非法方括号".to_owned(),
        ));
    }
    if inner.contains(':') && inner.parse::<Ipv6Addr>().is_err() {
        return Err(ProxyError::InvalidConfig(
            "目标主机包含冒号但不是合法 IPv6 地址".to_owned(),
        ));
    }
    Ok(inner)
}

/// 校验代理服务器本身的主机与端口配置。
pub(crate) fn validate_proxy_endpoint(profile: &ProxyProfile) -> Result<(&str, u16), ProxyError> {
    let port = if profile.port == 0 {
        profile.kind.default_port()
    } else {
        profile.port
    };
    let host = validate_target(&profile.host, port).map_err(|_| {
        ProxyError::InvalidConfig(format!(
            "代理配置 '{}' 的服务器地址或端口无效",
            profile.name
        ))
    })?;
    Ok((host, port))
}

/// 格式化 `host:port` 权威段（IPv6 自动加方括号）。
#[must_use]
pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.parse::<Ipv6Addr>().is_ok() {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 计算单条代理配置生效的连接超时。
#[must_use]
pub(crate) fn profile_timeout(profile: &ProxyProfile, fallback: Duration) -> Duration {
    if profile.connect_timeout_ms == 0 {
        sanitize_timeout(fallback)
    } else {
        sanitize_timeout(Duration::from_millis(u64::from(profile.connect_timeout_ms)))
    }
}

/// 将异常过短或零值超时兜底到合理范围。
#[must_use]
pub(crate) fn sanitize_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        Duration::from_millis(u64::from(DEFAULT_PROXY_CONNECT_TIMEOUT_MS))
    } else {
        timeout
    }
}

/// 建立带超时的 TCP 连接（支持 IPv4 / IPv6 与域名解析，启用 `TCP_NODELAY`）。
pub(crate) async fn connect_tcp_with_timeout(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    let host = validate_target(host, port)?;
    let timeout = sanitize_timeout(timeout);

    let connect_fut = async {
        if let Ok(ip) = host.parse::<IpAddr>() {
            TcpStream::connect((ip, port)).await
        } else {
            TcpStream::connect((host, port)).await
        }
    };

    let stream = tokio::time::timeout(timeout, connect_fut)
        .await
        .map_err(|_| {
            ProxyError::Timeout(format!(
                "连接 {host}:{port} 超时（{}ms）",
                timeout.as_millis()
            ))
        })??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}
