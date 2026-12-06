//! OwnCore.RDP Vercel Rust Serverless 入口（Fluid Compute + Axum 0.8）。
//!
//! 推荐在 Vercel 项目中将 Root Directory 设为 `server-vercel`，
//! 由 Vercel Rust Runtime 自动识别 `server-vercel/Cargo.toml` 与 `api/index.rs`，
//! 并通过 `owncore-server-core` 统一承载全部 API 路由与内嵌 `web/` 静态 SPA 资源。

use tower::ServiceBuilder;
use tracing_subscriber::EnvFilter;
use vercel_runtime::{Error, axum::VercelLayer};

#[tokio::main]
async fn main() -> Result<(), Error> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .try_init();

    let state = owncore_server_core::AppState::from_env().await?;
    let app = owncore_server_core::build_router(state);
    let service = ServiceBuilder::new().layer(VercelLayer::new()).service(app);
    vercel_runtime::run(service).await
}

#[cfg(test)]
mod tests {
    use owncore_server_core::WebAssets;

    #[test]
    fn vercel_function_embeds_web_spa_index() {
        assert!(WebAssets::get("index.html").is_some());
    }
}
