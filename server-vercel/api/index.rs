//! OwnCore.RDP Vercel Rust Serverless 入口（Fluid Compute + Axum 0.8）。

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
