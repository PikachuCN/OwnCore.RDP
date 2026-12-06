//! OwnCore.RDP 单二进制自托管服务端与 CLI 运维命令行入口。
//!
//! 支持子命令：`serve`、`migrate`、`backup`、`recover-admin`、`cleanup`。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use owncore_server_core::{AppState, build_router, generate_recovery_codes};
use owncore_storage::{LibSqlStorage, StorageBackend};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "owncore-server",
    version,
    about = "OwnCore.RDP 单二进制自托管服务端与运维命令行"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
enum Commands {
    /// 启动 HTTP 控制面服务（自动执行迁移并后台定期清理过期数据）
    Serve {
        /// 监听地址，默认读取 OWNCORE_LISTEN_ADDR 或 127.0.0.1:8787
        #[arg(long)]
        listen: Option<String>,
        /// 后台过期数据与审计清理间隔秒数（默认 300 秒，传 0 禁用定时任务）
        #[arg(long, default_value_t = 300)]
        cleanup_interval_secs: u64,
    },
    /// 执行编号 SQL 迁移并校验数据库健康探针
    Migrate,
    /// 将本地 SQLite 数据库执行在线一致快照备份（VACUUM INTO）
    Backup {
        /// 备份输出文件路径（例如 ./backups/owncore-20261206.db）
        #[arg(long, short = 'o')]
        output: PathBuf,
    },
    /// 管理员紧急恢复：重新启用指定管理员、吊销全部旧会话并签发 10 组新恢复码
    RecoverAdmin {
        /// 需要恢复的管理员用户名
        #[arg(long, short = 'u')]
        username: String,
    },
    /// 立即清理过期挑战、会话、配对、票据、限流记录与超期审计日志
    Cleanup {
        /// 审计日志保留天数（默认读取 OWNCORE_AUDIT_RETENTION_DAYS 或 90 天）
        #[arg(long)]
        retention_days: Option<u32>,
    },
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let cmd = cli.command.unwrap_or(Commands::Serve {
        listen: None,
        cleanup_interval_secs: 300,
    });

    match cmd {
        Commands::Serve {
            listen,
            cleanup_interval_secs,
        } => run_serve(listen, cleanup_interval_secs).await?,
        Commands::Migrate => run_migrate().await?,
        Commands::Backup { output } => run_backup(output).await?,
        Commands::RecoverAdmin { username } => run_recover_admin(&username).await?,
        Commands::Cleanup { retention_days } => run_cleanup(retention_days).await?,
    }

    Ok(())
}

async fn run_serve(
    listen: Option<String>,
    cleanup_interval_secs: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr_str = listen
        .or_else(|| std::env::var("OWNCORE_LISTEN_ADDR").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8787".to_string());
    let addr: SocketAddr = addr_str.parse()?;

    let state = AppState::from_env().await?;
    let installed = state.storage.is_installed().await?;
    if !installed && state.config.install_code_generated {
        println!(
            "检测到系统尚未初始化，本次启动生成的一次性安装码（仅显示一次，请妥善保管并尽快完成 /install）："
        );
        println!("  {}", state.config.install_code().expose_secret());
    }

    if cleanup_interval_secs > 0 {
        let storage = state.storage.clone();
        let retention_secs = state.audit_retention_secs();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(cleanup_interval_secs));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match storage.cleanup_expired(now_unix(), retention_secs).await {
                    Ok(stats) => {
                        tracing::debug!(?stats, "定时过期数据清理完成");
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "定时过期数据清理失败");
                    }
                }
            }
        });
    }

    let origin = state.config.origin.clone();
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, %origin, installed, "OwnCore.RDP 自托管服务已启动");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    tracing::info!("OwnCore.RDP 自托管服务已优雅退出");
    Ok(())
}

async fn run_migrate() -> Result<(), Box<dyn std::error::Error>> {
    let storage = LibSqlStorage::connect_from_env().await?;
    let applied = storage.run_migrations().await?;
    storage.health_check().await?;
    println!(
        "数据库迁移与探针校验完成：endpoint={}，本次新应用迁移数={}",
        storage.endpoint(),
        applied
    );
    Ok(())
}

async fn run_backup(output: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let storage = LibSqlStorage::connect_from_env().await?;
    storage.run_migrations().await?;
    storage.backup_to_file(&output).await?;
    let size = std::fs::metadata(&output).map(|m| m.len()).unwrap_or(0);
    println!(
        "数据库一致快照备份已完成：output={}，size={} bytes",
        output.display(),
        size
    );
    Ok(())
}

async fn run_recover_admin(username: &str) -> Result<(), Box<dyn std::error::Error>> {
    let trimmed = username.trim();
    if trimmed.is_empty() {
        return Err("管理员用户名不能为空".into());
    }
    let storage = LibSqlStorage::connect_from_env().await?;
    storage.run_migrations().await?;

    let (plain_codes, hashes) =
        generate_recovery_codes().map_err(|code| format!("生成管理员恢复码失败: {code}"))?;
    let user = storage
        .reset_admin_recovery_codes(trimmed, &hashes, now_unix())
        .await?;

    println!(
        "已重置管理员 {}（auth_epoch={}）的全部既有会话并签发以下 10 组一次性恢复码（仅展示一次）：",
        user.username, user.auth_epoch
    );
    for (idx, code) in plain_codes.iter().enumerate() {
        println!("  {:02}. {}", idx + 1, code.expose());
    }
    println!("请立即使用上述恢复码访问 /recover 完成新 Passkey 或 TOTP 重绑。");
    Ok(())
}

async fn run_cleanup(retention_days: Option<u32>) -> Result<(), Box<dyn std::error::Error>> {
    let storage = LibSqlStorage::connect_from_env().await?;
    storage.run_migrations().await?;
    let days = retention_days
        .or_else(|| {
            std::env::var("OWNCORE_AUDIT_RETENTION_DAYS")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
        })
        .unwrap_or(90);
    let stats = storage
        .cleanup_expired(now_unix(), i64::from(days) * 86_400)
        .await?;
    println!(
        "清理完成（审计保留 {} 天）：challenges={} recovery_sessions={} enrollment_tokens={} web_sessions={} desktop_sessions={} pairings={} tickets={} rate_limits={} audit_logs={}",
        days,
        stats.expired_challenges,
        stats.expired_recovery_sessions,
        stats.expired_enrollment_tokens,
        stats.expired_web_sessions,
        stats.expired_desktop_sessions,
        stats.expired_pairings,
        stats.expired_tickets,
        stats.expired_rate_limits,
        stats.pruned_audit_logs
    );
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_cli_subcommands() {
        let c1 = Cli::try_parse_from(["owncore-server", "serve", "--listen", "0.0.0.0:9000"])
            .expect("parse serve");
        assert_eq!(
            c1.command,
            Some(Commands::Serve {
                listen: Some("0.0.0.0:9000".to_string()),
                cleanup_interval_secs: 300,
            })
        );

        let c2 = Cli::try_parse_from(["owncore-server", "migrate"]).expect("parse migrate");
        assert_eq!(c2.command, Some(Commands::Migrate));

        let c3 =
            Cli::try_parse_from(["owncore-server", "backup", "--output", "./bk.db"]).expect("bk");
        assert_eq!(
            c3.command,
            Some(Commands::Backup {
                output: PathBuf::from("./bk.db"),
            })
        );

        let c4 = Cli::try_parse_from(["owncore-server", "recover-admin", "--username", "admin"])
            .expect("recover-admin");
        assert_eq!(
            c4.command,
            Some(Commands::RecoverAdmin {
                username: "admin".to_string(),
            })
        );

        let c5 = Cli::try_parse_from(["owncore-server", "cleanup", "--retention-days", "30"])
            .expect("cleanup");
        assert_eq!(
            c5.command,
            Some(Commands::Cleanup {
                retention_days: Some(30),
            })
        );
    }
}
