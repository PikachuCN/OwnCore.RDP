//! OwnCore.RDP 无状态 Axum 0.8 服务端核心路由与安全中间件底座。
//!
//! 同一路由同时服务于 `server-vercel`（Vercel Serverless）与 `owncore-server-cli`（自托管）。

use std::sync::Arc;

use axum::{Json, Router, routing::get};
use owncore_protocol::PROTOCOL_VERSION;
use owncore_storage::{LibSqlStorage, StorageBackend};
use rust_embed::Embed;
use serde::Serialize;
use thiserror::Error;

/// 内嵌移动端与管理端静态 Web 资源目录。
#[derive(Embed)]
#[folder = "../../web"]
pub struct WebAssets;

/// 服务端启动与运行错误类型。
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("服务端配置无效: {0}")]
    Config(String),
    #[error("存储初始化失败: {0}")]
    Storage(#[from] owncore_storage::StorageError),
}

/// 跨路由共享的无状态应用上下文。
#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<dyn StorageBackend>,
    pub origin: String,
}

impl AppState {
    /// 从环境变量加载最小运行配置并构造应用上下文。
    pub async fn from_env() -> Result<Self, ServerError> {
        let endpoint = std::env::var("TURSO_DATABASE_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("OWNCORE_DATABASE_URL").ok())
            .unwrap_or_else(|| "file:./data/owncore.db".to_string());
        let origin = std::env::var("OWNCORE_ORIGIN")
            .unwrap_or_else(|_| "http://127.0.0.1:8787".to_string());

        let storage = Arc::new(LibSqlStorage::new(endpoint)?);
        Ok(Self { storage, origin })
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    protocol_version: u32,
}

/// 构建统一的 Axum 0.8 应用路由。
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .with_state(state)
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        protocol_version: PROTOCOL_VERSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_web_index_exists() {
        assert!(WebAssets::get("index.html").is_some());
    }
}
