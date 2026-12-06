//! OwnCore.RDP Serverless 与自托管持久化抽象层（Turso libSQL + 本地 SQLite）。

use async_trait::async_trait;
use thiserror::Error;

/// 存储层统一错误类型。
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("数据库配置无效: {0}")]
    InvalidConfig(String),
    #[error("数据库连接或查询失败: {0}")]
    Backend(String),
}

/// 跨持久化后端的统一异步契约（支持 Turso libSQL 与本地 SQLite）。
#[async_trait]
pub trait StorageBackend: Send + Sync {
    /// 执行健康探针，确认底层数据库可用。
    async fn health_check(&self) -> Result<(), StorageError>;
}

/// 基于 `libsql` 的持久化实现占位（支持远程 Turso HTTPS/Hrana 与本地 SQLite WAL）。
#[derive(Clone, Debug)]
pub struct LibSqlStorage {
    endpoint: String,
}

impl LibSqlStorage {
    /// 依据连接目标构建存储句柄（阶段 1 实现实际连接与迁移逻辑）。
    pub fn new(endpoint: impl Into<String>) -> Result<Self, StorageError> {
        let endpoint = endpoint.into();
        if endpoint.trim().is_empty() {
            return Err(StorageError::InvalidConfig("连接地址不能为空".to_string()));
        }
        Ok(Self { endpoint })
    }

    /// 返回当前配置的连接标识（脱敏，不包含认证令牌）。
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

#[async_trait]
impl StorageBackend for LibSqlStorage {
    async fn health_check(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_endpoint() {
        assert!(LibSqlStorage::new("   ").is_err());
        assert!(LibSqlStorage::new(":memory:").is_ok());
    }
}
