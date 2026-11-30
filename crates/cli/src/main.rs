//! `ngirx` command line entry point.

use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};
use ngirx_config::{Config, LogFormat};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ngirx",
    version,
    about = "A small, resource-friendly reverse proxy and static file server"
)]
struct Cli {
    /// Path to the TOML config file.
    #[arg(short, long, global = true, env = "NGIRX_CONFIG", default_value = "ngirx.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the server (default).
    Run,
    /// Validate the config file and exit.
    Check,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let config = Config::from_file(&cli.config)
        .with_context(|| format!("loading {}", cli.config.display()))?;

    match cli.command.unwrap_or(Command::Run) {
        Command::Check => {
            ngirx_core::router::Router::new(&config)?;
            println!("{}: OK ({} routes)", cli.config.display(), config.routes.len());
            Ok(())
        }
        Command::Run => run(config),
    }
}

fn run(config: Config) -> anyhow::Result<()> {
    init_tracing(&config)?;

    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all().thread_name("ngirx-worker");
    if config.server.workers > 0 {
        rt.worker_threads(config.server.workers);
    }
    let rt = rt.build().context("building tokio runtime")?;

    rt.block_on(async move {
        let server = ngirx_core::Server::bind(&config).await?;
        tracing::info!(
            listen = %server.local_addr()?,
            routes = config.routes.len(),
            version = env!("CARGO_PKG_VERSION"),
            "ngirx started"
        );
        server.serve(shutdown_signal()).await;
        Ok(())
    })
}

fn init_tracing(config: &Config) -> anyhow::Result<()> {
    let filter = match std::env::var("RUST_LOG") {
        Ok(v) if !v.is_empty() => EnvFilter::try_new(v),
        _ => EnvFilter::try_new(&config.log.level),
    }
    .context("invalid log level")?;
    let ansi = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_ansi(ansi);
    match config.log.format {
        LogFormat::Json => builder.json().flatten_event(true).with_current_span(false).init(),
        LogFormat::Text => builder.init(),
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
