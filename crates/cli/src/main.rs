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
    /// Read a password from stdin and print a bcrypt hash for
    /// `[route.basic_auth]` (`user:<hash>`).
    HashPassword {
        /// bcrypt cost (4-31). Each step doubles the time per check.
        #[arg(long, default_value_t = 10)]
        cost: u32,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(Command::HashPassword { cost }) = cli.command {
        return hash_password(cost);
    }
    let config = Config::from_file(&cli.config)
        .with_context(|| format!("loading {}", cli.config.display()))?;

    match cli.command.unwrap_or(Command::Run) {
        Command::Check => {
            ngirx_core::router::Router::new(&config)?;
            if let Some(tls) = &config.tls {
                ngirx_tls::server_config(tls).context("loading TLS certificates")?;
            }
            let certs = config.tls.as_ref().map_or(0, |t| t.certs.len());
            println!(
                "{}: OK ({} routes, {} TLS certificates)",
                cli.config.display(),
                config.routes.len(),
                certs
            );
            Ok(())
        }
        Command::Run => run(config, cli.config),
        Command::HashPassword { .. } => unreachable!("handled before loading the config"),
    }
}

fn hash_password(cost: u32) -> anyhow::Result<()> {
    use std::io::BufRead as _;
    if !(4..=31).contains(&cost) {
        anyhow::bail!("--cost must be between 4 and 31");
    }
    eprintln!("Password (read from stdin, one line):");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).context("reading the password")?;
    let password = line.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        anyhow::bail!("empty password");
    }
    println!("{}", bcrypt::hash(password, cost).context("hashing")?);
    Ok(())
}

fn run(config: Config, path: PathBuf) -> anyhow::Result<()> {
    init_tracing(&config)?;

    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all().thread_name("ngirx-worker");
    if config.server.workers > 0 {
        rt.worker_threads(config.server.workers);
    }
    let rt = rt.build().context("building tokio runtime")?;

    rt.block_on(async move {
        let server = ngirx_core::Server::bind(&config).await?;
        let tls_listen = server.tls_local_addr().transpose()?;
        let metrics_listen = server.metrics_local_addr().transpose()?;
        tracing::info!(
            listen = %server.local_addr()?,
            tls_listen = ?tls_listen,
            metrics_listen = ?metrics_listen,
            http2 = config.tls.as_ref().is_some_and(|t| t.http2),
            routes = config.routes.len(),
            version = env!("CARGO_PKG_VERSION"),
            "ngirx started"
        );
        spawn_reload_on_sighup(server.reloader(), path);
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

/// Re-reads the config file on SIGHUP and applies it. A bad config is
/// logged and the running one is kept.
#[cfg(unix)]
fn spawn_reload_on_sighup(reloader: ngirx_core::server::Reloader, path: PathBuf) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut hup = match signal(SignalKind::hangup()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot listen for SIGHUP; config reload disabled");
            return;
        }
    };
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            tracing::info!(path = %path.display(), "SIGHUP received, reloading config");
            let result = match Config::from_file(&path) {
                Ok(cfg) => reloader.reload(&cfg).map(|()| cfg).map_err(|e| e.to_string()),
                Err(e) => {
                    reloader.reload_failed();
                    Err(e.to_string())
                }
            };
            match result {
                Ok(cfg) => tracing::info!(
                    routes = cfg.routes.len(),
                    tls_certs = cfg.tls.as_ref().map_or(0, |t| t.certs.len()),
                    "config reloaded"
                ),
                Err(e) => tracing::error!(error = %e, "reload failed, keeping the running config"),
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_reload_on_sighup(_reloader: ngirx_core::server::Reloader, _path: PathBuf) {}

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
