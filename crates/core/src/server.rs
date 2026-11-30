//! Listener, connection handling and the per-request pipeline.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use ngirx_config::{Config, ConfigError, RouteAction};
use tokio::net::TcpListener;

use crate::body::{self, Body};
use crate::proxy::Proxy;
use crate::router::{normalize_host, Router};
use crate::SERVER_HEADER;

/// Shared, read-only state for every connection.
struct State {
    router: Router,
    proxy: Proxy,
    access_log: bool,
}

/// A bound NgirX server. Create it with [`Server::bind`], then call
/// [`Server::serve`].
pub struct Server {
    listener: TcpListener,
    state: Arc<State>,
    header_read_timeout: Duration,
    shutdown_timeout: Duration,
}

#[derive(Debug)]
pub enum BindError {
    Config(ConfigError),
    Io(SocketAddr, std::io::Error),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "invalid config: {e}"),
            Self::Io(addr, e) => write!(f, "failed to bind {addr}: {e}"),
        }
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::Io(_, e) => Some(e),
        }
    }
}

impl Server {
    /// Builds the routing table and binds the listener.
    pub async fn bind(config: &Config) -> Result<Self, BindError> {
        let router = Router::new(config).map_err(BindError::Config)?;
        let addr = config.server.listen;
        let listener = TcpListener::bind(addr).await.map_err(|e| BindError::Io(addr, e))?;
        Ok(Self {
            listener,
            state: Arc::new(State {
                router,
                proxy: Proxy::new(),
                access_log: config.log.access_log,
            }),
            header_read_timeout: config.server.header_read_timeout(),
            shutdown_timeout: config.server.shutdown_timeout(),
        })
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections until `shutdown` resolves, then waits up to
    /// `server.shutdown_timeout_secs` for in-flight requests.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let graceful = GracefulShutdown::new();
        let mut builder = http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(self.header_read_timeout)
            .keep_alive(true);

        tokio::pin!(shutdown);
        loop {
            let (stream, remote) = tokio::select! {
                res = self.listener.accept() => match res {
                    Ok(conn) => conn,
                    Err(e) => {
                        // Usually EMFILE; back off instead of spinning.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                () = &mut shutdown => break,
            };
            let _ = stream.set_nodelay(true);
            let state = self.state.clone();
            let svc = service_fn(move |req| handle(state.clone(), req, remote));
            let conn = builder.serve_connection(TokioIo::new(stream), svc);
            let conn = graceful.watch(conn);
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    tracing::debug!(%remote, error = %e, "connection closed with error");
                }
            });
        }

        tracing::info!("shutting down, waiting for open connections");
        drop(self.listener);
        tokio::select! {
            () = graceful.shutdown() => tracing::info!("all connections closed"),
            () = tokio::time::sleep(self.shutdown_timeout) => {
                tracing::warn!(timeout = ?self.shutdown_timeout, "shutdown timed out, dropping connections");
            }
        }
    }
}

async fn handle(
    state: Arc<State>,
    req: Request<Incoming>,
    remote: SocketAddr,
) -> Result<Response<Body>, Infallible> {
    let start = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let raw_host = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_owned)
        })
        .unwrap_or_default();
    let host = normalize_host(&raw_host);
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();

    let mut route_label = String::from("-");
    let mut upstream_label = String::from("-");

    let mut res = match state.router.find(&host, &path) {
        None => body::status_response(StatusCode::NOT_FOUND),
        Some(route) => {
            route_label = route.label();
            let rewritten = route.rewrite_path(&path).into_owned();
            match &route.action {
                RouteAction::Proxy { upstream, preserve_host, timeout } => {
                    upstream_label = upstream.to_string();
                    match state
                        .proxy
                        .forward(req, upstream, &rewritten, *preserve_host, *timeout, remote)
                        .await
                    {
                        Ok(res) => res,
                        Err(e) => {
                            tracing::warn!(%remote, route = %route_label, upstream = %upstream_label, error = %e, "proxy error");
                            body::status_response(e.status())
                        }
                    }
                }
                RouteAction::Static { root, index } => {
                    let query = req.uri().query().map(str::to_owned);
                    crate::static_files::serve(
                        req.method(),
                        req.headers(),
                        root,
                        index,
                        &rewritten,
                        query.as_deref(),
                    )
                    .await
                }
            }
        }
    };

    res.headers_mut().entry(header::SERVER).or_insert(HeaderValue::from_static(SERVER_HEADER));

    if state.access_log {
        let status = res.status().as_u16();
        let bytes = res
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        // `latency_us` is the time until the response head is ready; body
        // streaming happens afterwards.
        tracing::info!(
            target: "ngirx::access",
            remote = %remote,
            method = %method,
            host = %host,
            path = %path,
            status,
            bytes,
            latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
            route = %route_label,
            upstream = %upstream_label,
            user_agent = %user_agent,
        );
    }
    Ok(res)
}
