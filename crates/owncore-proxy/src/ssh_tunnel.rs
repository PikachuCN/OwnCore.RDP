//! 基于 `russh 0.65`（`ring` 后端）的 SSH 跳板机隧道、主机指纹校验钩子与会话复用池。
//!
//! - 支持密码认证与私钥认证（Ed25519 / RSA / ECDSA + 可选 Passphrase）；
//! - 按跳板机配置哈希复用单个 SSH 连接并发打开多路 `direct-tcpip` 隧道；
//! - 主机公钥 SHA-256 指纹常量时间钉扎校验与 TOFU 回调钩子，防止跳板机中间人攻击；
//! - 将 `russh::ChannelStream` 包装为 [`SshDirectTcpStream`]（实现 `AsyncRead + AsyncWrite + Unpin + Send`），
//!   并持有 `Arc<Handle>` 确保底层 SSH 会话在通道存活期间不被提前释放。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use owncore_crypto::{SecretString, constant_time_eq_str, sha256_hex};
use owncore_protocol::TlsCertFingerprint;
use parking_lot::RwLock;
use russh::client::{self, AuthResult, Handle, Handler};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelStream, Disconnect};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::dialer::{
    BoxedAsyncStream, ProxyError, TcpTransportDialer, TransportDialer, validate_target,
};

/// 已解析到内存态的 SSH 跳板机认证凭据（`Debug` 脱敏，底层由 `SecretString` 自动清零）。
pub enum ResolvedSshAuth {
    Password {
        username: String,
        password: SecretString,
    },
    PrivateKey {
        username: String,
        private_key_pem: SecretString,
        passphrase: Option<SecretString>,
    },
}

impl std::fmt::Debug for ResolvedSshAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { username, .. } => f
                .debug_struct("ResolvedSshAuth::Password")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::PrivateKey {
                username,
                passphrase,
                ..
            } => f
                .debug_struct("ResolvedSshAuth::PrivateKey")
                .field("username", username)
                .field("private_key_pem", &"[REDACTED]")
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
        }
    }
}

impl ResolvedSshAuth {
    /// 计算不包含明文的稳定认证指纹，用于 SSH 会话池键隔离（凭据变更时自动建新会话）。
    fn pool_auth_digest(&self) -> String {
        match self {
            Self::Password { username, password } => {
                let mut buf = Zeroizing::new(Vec::with_capacity(
                    16 + username.len() + password.expose_secret().len(),
                ));
                buf.extend_from_slice(b"pwd:");
                buf.extend_from_slice(username.as_bytes());
                buf.push(0);
                buf.extend_from_slice(password.expose_secret().as_bytes());
                sha256_hex(&buf)
            }
            Self::PrivateKey {
                username,
                private_key_pem,
                passphrase,
            } => {
                let pass_len = passphrase.as_ref().map_or(0, |p| p.expose_secret().len());
                let mut buf = Zeroizing::new(Vec::with_capacity(
                    16 + username.len() + private_key_pem.expose_secret().len() + pass_len,
                ));
                buf.extend_from_slice(b"key:");
                buf.extend_from_slice(username.as_bytes());
                buf.push(0);
                buf.extend_from_slice(private_key_pem.expose_secret().as_bytes());
                buf.push(0);
                if let Some(p) = passphrase {
                    buf.extend_from_slice(p.expose_secret().as_bytes());
                }
                sha256_hex(&buf)
            }
        }
    }
}

/// 握手期间观测到的 SSH 跳板机服务端主机公钥摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHostKeyInfo {
    /// 跳板机主机地址。
    pub host: String,
    /// 跳板机端口。
    pub port: u16,
    /// 公钥算法标识（如 `ssh-ed25519`、`ssh-rsa`）。
    pub algorithm: String,
    /// 小写 64 位十六进制 SHA-256 指纹（对齐 `ProxyProfile.ssh_host_key_sha256`）。
    pub sha256_hex: String,
    /// 标准 OpenSSH 展示格式（如 `SHA256:...`）。
    pub openssh_fingerprint: String,
}

/// SSH 跳板机主机公钥校验回调类型（返回 `true` 表示信任并允许继续握手）。
pub type SshHostKeyCallback = Arc<dyn Fn(&SshHostKeyInfo) -> bool + Send + Sync>;

/// SSH 跳板机主机公钥校验策略。
#[derive(Clone)]
pub enum SshHostKeyPolicy {
    /// 严格模式：必须与 `ProxyProfile.ssh_host_key_sha256` 钉扎值匹配，未钉扎直接拒绝。
    PinnedOnly,
    /// TOFU 回调模式：已钉扎时严格校验匹配（不匹配直接阻断）；首次连接无钉扎时调用回调由调用方确认。
    TrustOnFirstUse(SshHostKeyCallback),
    /// 仅在已显式钉扎时比对，首次无钉扎时自动接受并记录指纹（适合测试或由调用方随后持久化钉扎）。
    AcceptFirstUseAndRecord,
}

impl std::fmt::Debug for SshHostKeyPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PinnedOnly => f.write_str("SshHostKeyPolicy::PinnedOnly"),
            Self::TrustOnFirstUse(_) => {
                f.write_str("SshHostKeyPolicy::TrustOnFirstUse(<callback>)")
            }
            Self::AcceptFirstUseAndRecord => {
                f.write_str("SshHostKeyPolicy::AcceptFirstUseAndRecord")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostKeyCheckOutcome {
    Accepted(SshHostKeyInfo),
    Mismatch { expected: String, actual: String },
    Untrusted { actual: String },
}

/// `russh::client::Handler` 实现，负责执行跳板机主机公钥 SHA-256 指纹校验并回传观测结果。
pub struct JumpClientHandler {
    host: String,
    port: u16,
    pinned_sha256: Option<String>,
    policy: SshHostKeyPolicy,
    outcome: Arc<RwLock<Option<HostKeyCheckOutcome>>>,
}

impl Handler for JumpClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pub_key = server_public_key.public_key();
        let fp = pub_key.fingerprint(HashAlg::Sha256);
        let sha256_lower = encode_lower_hex(fp.as_bytes());
        let info = SshHostKeyInfo {
            host: self.host.clone(),
            port: self.port,
            algorithm: pub_key.algorithm().as_str().to_owned(),
            sha256_hex: sha256_lower.clone(),
            openssh_fingerprint: fp.to_string(),
        };

        if let Some(ref expected) = self.pinned_sha256 {
            if constant_time_eq_str(expected, &sha256_lower) {
                *self.outcome.write() = Some(HostKeyCheckOutcome::Accepted(info));
                return Ok(true);
            }
            *self.outcome.write() = Some(HostKeyCheckOutcome::Mismatch {
                expected: expected.clone(),
                actual: sha256_lower,
            });
            return Ok(false);
        }

        let trusted = match &self.policy {
            SshHostKeyPolicy::PinnedOnly => false,
            SshHostKeyPolicy::TrustOnFirstUse(cb) => cb(&info),
            SshHostKeyPolicy::AcceptFirstUseAndRecord => true,
        };

        if trusted {
            *self.outcome.write() = Some(HostKeyCheckOutcome::Accepted(info));
            Ok(true)
        } else {
            *self.outcome.write() = Some(HostKeyCheckOutcome::Untrusted {
                actual: sha256_lower,
            });
            Ok(false)
        }
    }
}

/// 基于 `russh::ChannelStream` 的 `direct-tcpip` 双向异步字节流包装。
///
/// 内部持有 `Arc<Handle<JumpClientHandler>>`，确保底层 SSH 会话在该隧道流释放前保持活跃。
pub struct SshDirectTcpStream {
    stream: ChannelStream<client::Msg>,
    _session_keepalive: Arc<Handle<JumpClientHandler>>,
}

impl AsyncRead for SshDirectTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for SshDirectTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    host: String,
    port: u16,
    auth_digest: String,
    pinned_sha256: Option<String>,
}

struct PooledSession {
    handle: Arc<Handle<JumpClientHandler>>,
}

/// 按跳板机配置复用的 SSH 会话池。
pub struct SshSessionPool {
    policy: SshHostKeyPolicy,
    transport: Arc<dyn TransportDialer>,
    sessions: AsyncMutex<HashMap<PoolKey, PooledSession>>,
    observed_host_keys: RwLock<HashMap<(String, u16), SshHostKeyInfo>>,
}

impl SshSessionPool {
    /// 以指定主机公钥校验策略构造默认使用真实 TCP 传输的 SSH 跳板机连接池。
    #[must_use]
    pub fn new(policy: SshHostKeyPolicy) -> Self {
        Self::with_transport(policy, Arc::new(TcpTransportDialer))
    }

    /// 以自定义底层传输拨号器构造 SSH 跳板机连接池。
    #[must_use]
    pub fn with_transport(policy: SshHostKeyPolicy, transport: Arc<dyn TransportDialer>) -> Self {
        Self {
            policy,
            transport,
            sessions: AsyncMutex::new(HashMap::new()),
            observed_host_keys: RwLock::new(HashMap::new()),
        }
    }

    /// 返回当前主机公钥校验策略引用。
    #[must_use]
    pub fn policy(&self) -> &SshHostKeyPolicy {
        &self.policy
    }

    /// 返回当前池中缓存的活跃跳板机会话数。
    pub async fn active_session_count(&self) -> usize {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, s| !s.handle.is_closed());
        guard.len()
    }

    /// 查询最近一次成功握手记录的跳板机主机公钥指纹信息。
    #[must_use]
    pub fn observed_host_key(&self, host: &str, port: u16) -> Option<SshHostKeyInfo> {
        self.observed_host_keys
            .read()
            .get(&(host.to_ascii_lowercase(), port))
            .cloned()
    }

    /// 主动断开并清空所有池化 SSH 跳板机会话。
    pub async fn close_all(&self) {
        let drained: Vec<PooledSession> = {
            let mut guard = self.sessions.lock().await;
            guard.drain().map(|(_, v)| v).collect()
        };
        for session in drained {
            let _ = session
                .handle
                .disconnect(
                    Disconnect::ByApplication,
                    "OwnCore closed session pool",
                    "en",
                )
                .await;
        }
    }

    /// 建立或复用跳板机会话，并打开到 `(target_host, target_port)` 的 `direct-tcpip` 隧道流。
    #[allow(clippy::too_many_arguments)]
    pub async fn open_direct_tcpip(
        &self,
        jump_host: &str,
        jump_port: u16,
        auth: &ResolvedSshAuth,
        pinned_host_key_sha256: Option<&str>,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<BoxedAsyncStream, ProxyError> {
        let jump_host = validate_target(jump_host, jump_port)?;
        let target_host = validate_target(target_host, target_port)?;
        let normalized_pin = normalize_optional_pin(pinned_host_key_sha256)?;

        let pool_key = PoolKey {
            host: jump_host.to_ascii_lowercase(),
            port: jump_port,
            auth_digest: auth.pool_auth_digest(),
            pinned_sha256: normalized_pin.clone(),
        };

        // 优先尝试复用池中已认证连接；若复用通道打开失败（连接半开失效），自动剔除并重连一次
        if let Some(existing) = self.get_live_session(&pool_key).await {
            match tokio::time::timeout(
                timeout,
                existing.channel_open_direct_tcpip(
                    target_host,
                    u32::from(target_port),
                    "127.0.0.1",
                    0,
                ),
            )
            .await
            {
                Ok(Ok(channel)) => {
                    let stream = SshDirectTcpStream {
                        stream: channel.into_stream(),
                        _session_keepalive: existing,
                    };
                    return Ok(Box::pin(stream));
                }
                Ok(Err(_)) | Err(_) => {
                    self.evict_session(&pool_key).await;
                }
            }
        }

        let (handle, host_key) = self
            .establish_session(
                jump_host,
                jump_port,
                auth,
                normalized_pin.as_deref(),
                timeout,
            )
            .await?;

        self.observed_host_keys.write().insert(
            (jump_host.to_ascii_lowercase(), jump_port),
            host_key.clone(),
        );

        {
            let mut guard = self.sessions.lock().await;
            guard.insert(
                pool_key.clone(),
                PooledSession {
                    handle: Arc::clone(&handle),
                },
            );
        }

        let channel = tokio::time::timeout(
            timeout,
            handle.channel_open_direct_tcpip(target_host, u32::from(target_port), "127.0.0.1", 0),
        )
        .await
        .map_err(|_| {
            ProxyError::Timeout(format!(
                "SSH 跳板机打开到 {target_host}:{target_port} 的转发通道超时（{}ms）",
                timeout.as_millis()
            ))
        })?
        .map_err(|e| ProxyError::Ssh(format!("SSH direct-tcpip 通道打开失败: {e}")))?;

        let stream = SshDirectTcpStream {
            stream: channel.into_stream(),
            _session_keepalive: handle,
        };
        Ok(Box::pin(stream))
    }

    /// 验证跳板机 SSH 握手、主机指纹与登录认证是否可达（用于代理探活）。
    pub async fn probe_jump_host(
        &self,
        jump_host: &str,
        jump_port: u16,
        auth: &ResolvedSshAuth,
        pinned_host_key_sha256: Option<&str>,
        timeout: Duration,
    ) -> Result<SshHostKeyInfo, ProxyError> {
        let jump_host = validate_target(jump_host, jump_port)?;
        let normalized_pin = normalize_optional_pin(pinned_host_key_sha256)?;
        let (handle, info) = self
            .establish_session(
                jump_host,
                jump_port,
                auth,
                normalized_pin.as_deref(),
                timeout,
            )
            .await?;
        let _ = handle
            .disconnect(Disconnect::ByApplication, "OwnCore probe complete", "en")
            .await;
        self.observed_host_keys
            .write()
            .insert((jump_host.to_ascii_lowercase(), jump_port), info.clone());
        Ok(info)
    }

    async fn get_live_session(&self, key: &PoolKey) -> Option<Arc<Handle<JumpClientHandler>>> {
        let mut guard = self.sessions.lock().await;
        if let Some(entry) = guard.get(key) {
            if !entry.handle.is_closed() {
                return Some(Arc::clone(&entry.handle));
            }
            guard.remove(key);
        }
        None
    }

    async fn evict_session(&self, key: &PoolKey) {
        let removed = {
            let mut guard = self.sessions.lock().await;
            guard.remove(key)
        };
        if let Some(session) = removed {
            let _ = session
                .handle
                .disconnect(Disconnect::ByApplication, "Evicting stale SSH tunnel", "en")
                .await;
        }
    }

    async fn establish_session(
        &self,
        jump_host: &str,
        jump_port: u16,
        auth: &ResolvedSshAuth,
        normalized_pin: Option<&str>,
        timeout: Duration,
    ) -> Result<(Arc<Handle<JumpClientHandler>>, SshHostKeyInfo), ProxyError> {
        let base_stream = self
            .transport
            .connect_transport(jump_host, jump_port, timeout)
            .await?;

        let ssh_config = client::Config {
            inactivity_timeout: Some(Duration::from_secs(300)),
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            nodelay: true,
            ..Default::default()
        };

        let outcome = Arc::new(RwLock::new(None));
        let handler = JumpClientHandler {
            host: jump_host.to_owned(),
            port: jump_port,
            pinned_sha256: normalized_pin.map(str::to_owned),
            policy: self.policy.clone(),
            outcome: Arc::clone(&outcome),
        };

        let connect_res = tokio::time::timeout(
            timeout,
            client::connect_stream(Arc::new(ssh_config), base_stream, handler),
        )
        .await
        .map_err(|_| {
            ProxyError::Timeout(format!(
                "SSH 跳板机 {jump_host}:{jump_port} 密钥交换超时（{}ms）",
                timeout.as_millis()
            ))
        })?;

        let mut handle = match connect_res {
            Ok(h) => h,
            Err(err) => {
                if let Some(check) = outcome.read().clone() {
                    match check {
                        HostKeyCheckOutcome::Mismatch { expected, actual } => {
                            return Err(ProxyError::HostKeyMismatch { expected, actual });
                        }
                        HostKeyCheckOutcome::Untrusted { actual } => {
                            return Err(ProxyError::HostKeyUntrusted { actual });
                        }
                        HostKeyCheckOutcome::Accepted(_) => {}
                    }
                }
                return Err(ProxyError::Ssh(format!("SSH 跳板机握手失败: {err}")));
            }
        };

        let host_key_info = match outcome.read().clone() {
            Some(HostKeyCheckOutcome::Accepted(info)) => info,
            Some(HostKeyCheckOutcome::Mismatch { expected, actual }) => {
                return Err(ProxyError::HostKeyMismatch { expected, actual });
            }
            Some(HostKeyCheckOutcome::Untrusted { actual }) => {
                return Err(ProxyError::HostKeyUntrusted { actual });
            }
            None => {
                return Err(ProxyError::Ssh(
                    "SSH 握手完成但未观测到服务端主机公钥".to_owned(),
                ));
            }
        };

        let auth_result = tokio::time::timeout(timeout, authenticate_handle(&mut handle, auth))
            .await
            .map_err(|_| {
                ProxyError::Timeout(format!(
                    "SSH 跳板机 {jump_host}:{jump_port} 身份认证超时（{}ms）",
                    timeout.as_millis()
                ))
            })??;

        if !auth_result.success() {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "Authentication failed", "en")
                .await;
            return Err(ProxyError::AuthFailed(
                "SSH 跳板机拒绝了提供的登录凭据".to_owned(),
            ));
        }

        Ok((Arc::new(handle), host_key_info))
    }
}

async fn authenticate_handle(
    handle: &mut Handle<JumpClientHandler>,
    auth: &ResolvedSshAuth,
) -> Result<AuthResult, ProxyError> {
    match auth {
        ResolvedSshAuth::Password { username, password } => handle
            .authenticate_password(username.as_str(), password.expose_secret())
            .await
            .map_err(|e| ProxyError::Ssh(format!("SSH 密码认证通信失败: {e}"))),
        ResolvedSshAuth::PrivateKey {
            username,
            private_key_pem,
            passphrase,
        } => {
            let pass_opt = passphrase.as_ref().map(|p| p.expose_secret());
            let private_key = decode_secret_key(private_key_pem.expose_secret(), pass_opt)
                .map_err(|e| ProxyError::AuthFailed(format!("解析 SSH 私钥或口令失败: {e}")))?;

            let hash_alg = if private_key.algorithm().is_rsa() {
                match handle.best_supported_rsa_hash().await {
                    Ok(Some(best)) => best,
                    Ok(None) | Err(_) => Some(HashAlg::Sha256),
                }
            } else {
                None
            };

            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(private_key), hash_alg);
            handle
                .authenticate_publickey(username.as_str(), key_with_alg)
                .await
                .map_err(|e| ProxyError::Ssh(format!("SSH 私钥认证通信失败: {e}")))
        }
    }
}

fn normalize_optional_pin(raw: Option<&str>) -> Result<Option<String>, ProxyError> {
    let Some(pin) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let normalized = TlsCertFingerprint::normalize_sha256(pin).ok_or_else(|| {
        ProxyError::InvalidConfig(
            "SSH 主机公钥 SHA-256 指纹格式无效（需为 64 位十六进制字符串）".to_owned(),
        )
    })?;
    Ok(Some(normalized))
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
