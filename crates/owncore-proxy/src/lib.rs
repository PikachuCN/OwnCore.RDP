//! OwnCore.RDP 统一异步代理拨号与网络穿透引擎（Direct / SOCKS5 / HTTP CONNECT / System / SSH 跳板机）。

use std::pin::Pin;

use async_trait::async_trait;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};

/// 代理层统一输出的异步双向字节流（可直接交由 IronRDP 消费，避免回环转发）。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// 装箱后的通用异步连接流。
pub type BoxedStream = Pin<Box<dyn AsyncStream>>;

/// 代理连接错误类型。
#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("代理配置无效: {0}")]
    InvalidConfig(String),
    #[error("底层网络 I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("代理握手失败: {0}")]
    Handshake(String),
}

/// 代理拨号器抽象契约。
#[async_trait]
pub trait ProxyDialer: Send + Sync {
    /// 按目标主机名与端口建立异步字节流。
    async fn connect(&self, host: &str, port: u16) -> Result<BoxedStream, ProxyError>;
}

/// 直连 TCP 拨号器基础占位实现。
#[derive(Clone, Copy, Debug, Default)]
pub struct DirectDialer;

#[async_trait]
impl ProxyDialer for DirectDialer {
    async fn connect(&self, host: &str, port: u16) -> Result<BoxedStream, ProxyError> {
        let stream = tokio::net::TcpStream::connect((host, port)).await?;
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_dialer_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<DirectDialer>();
    }
}
