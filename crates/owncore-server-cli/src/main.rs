//! OwnCore.RDP 单二进制自托管服务端与 CLI 运维入口。

use std::net::SocketAddr;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "owncore-server",
    about = "OwnCore.RDP 自托管服务端与运维命令行"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 启动 HTTP 服务
    Serve {
        /// 监听地址，默认读取 OWNCORE_LISTEN_ADDR 或 127.0.0.1:8787
        #[arg(long)]
        listen: Option<String>,
    },
    /// 执行数据库迁移占位命令
    Migrate,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve { listen: None }) {
        Commands::Serve { listen } => {
            let addr_str = listen
                .or_else(|| std::env::var("OWNCORE_LISTEN_ADDR").ok())
                .unwrap_or_else(|| "127.0.0.1:8787".to_string());
            let addr: SocketAddr = addr_str.parse()?;
            let state = owncore_server_core::AppState::from_env().await?;
            let app = owncore_server_core::build_router(state);
            let listener = tokio::net::TcpListener::bind(addr).await?;
            tracing::info!(%addr, "OwnCore.RDP 自托管服务已启动");
            axum::serve(listener, app).await?;
        }
        Commands::Migrate => {
            let state = owncore_server_core::AppState::from_env().await?;
            state.storage.health_check().await?;
            tracing::info!("数据库存储探针校验通过");
        }
    }

    Ok(())
}
