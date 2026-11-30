//! Listener, connection handling and the per-request pipeline.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::header::{self, HeaderValue};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use ngirx_config::{Config, ConfigError, RouteAction};
use ngirx_tls::TlsError;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use crate::body::{self, Body};
use crate::proxy::{Peer, Proxy};
use crate::router::{normalize_host, Router};
use crate::SERVER_HEADER;

/// Shared, read-only state for every connection.
struct State {
    router: Router,
    proxy: Proxy,
    access_log: bool,
}

/// How the client reached us; used for `X-Forwarded-Proto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// The optional HTTPS listener.
struct TlsListener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    http2_max_concurrent_streams: u32,
}

/// A bound NgirX server. Create it with [`Server::bind`], then call
/// [`Server::serve`].
pub struct Server {
    listener: TcpListener,
    tls: Option<TlsListener>,
    state: Arc<State>,
    header_read_timeout: Duration,
    shutdown_timeout: Duration,
}

#[derive(Debug)]
pub enum BindError {
    Config(ConfigError),
    Tls(TlsError),
    Io(SocketAddr, std::io::Error),
}

impl std::fmt::Display for BindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "invalid config: {e}"),
            Self::Tls(e) => write!(f, "invalid TLS setup: {e}"),
            Self::Io(addr, e) => write!(f, "failed to bind {addr}: {e}"),
        }
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::Tls(e) => Some(e),
            Self::Io(_, e) => Some(e),
        }
    }
}

/// Upper bound on the HTTP/2 header block a client may send. Keeps a single
/// connection from pinning lots of memory with huge headers.
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;

impl Server {
    /// Builds the routing table, loads TLS certificates (if configured) and
    /// binds the listeners.
    pub async fn bind(config: &Config) -> Result<Self, BindError> {
        let router = Router::new(config).map_err(BindError::Config)?;
        let tls_setup = match &config.tls {
            Some(tls) => Some((tls, ngirx_tls::server_config(tls).map_err(BindError::Tls)?)),
            None => None,
        };

        let addr = config.server.listen;
        let listener = TcpListener::bind(addr).await.map_err(|e| BindError::Io(addr, e))?;
        let tls = match tls_setup {
            Some((tls, server_config)) => {
                let listener = TcpListener::bind(tls.listen)
                    .await
                    .map_err(|e| BindError::Io(tls.listen, e))?;
                Some(TlsListener {
                    listener,
                    acceptor: TlsAcceptor::from(server_config),
                    handshake_timeout: tls.handshake_timeout(),
                    http2_max_concurrent_streams: tls.http2_max_concurrent_streams,
                })
            }
            None => None,
        };
        Ok(Self {
            listener,
            tls,
            state: Arc::new(State {
                router,
                proxy: Proxy::new(),
                access_log: config.log.access_log,
            }),
            header_read_timeout: config.server.header_read_timeout(),
            shutdown_timeout: config.server.shutdown_timeout(),
        })
    }

    /// Address of the plain HTTP listener.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Address of the HTTPS listener, if TLS is configured.
    pub fn tls_local_addr(&self) -> Option<std::io::Result<SocketAddr>> {
        self.tls.as_ref().map(|t| t.listener.local_addr())
    }

    /// Accepts connections until `shutdown` resolves, then waits up to
    /// `server.shutdown_timeout_secs` for in-flight requests.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let graceful = GracefulShutdown::new();
        let mut h1 = http1::Builder::new();
        h1.timer(TokioTimer::new()).header_read_timeout(self.header_read_timeout).keep_alive(true);
        let h1 = Arc::new(h1);

        let mut h2 = http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .keep_alive_interval(Some(Duration::from_secs(60)))
            .keep_alive_timeout(Duration::from_secs(20));
        if let Some(tls) = &self.tls {
            h2.max_concurrent_streams(tls.http2_max_concurrent_streams);
        }
        let h2 = Arc::new(h2);

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                res = self.listener.accept() => {
                    let Some((stream, remote)) = accepted(res).await else { continue };
                    let state = self.state.clone();
                    let svc = service_fn(move |req| handle(state.clone(), req, remote, Scheme::Http));
                    let conn = graceful.watch(h1.serve_connection(TokioIo::new(stream), svc));
                    tokio::spawn(async move {
                        if let Err(e) = conn.await {
                            tracing::debug!(%remote, error = %e, "connection closed with error");
                        }
                    });
                }
                res = accept_opt(self.tls.as_ref().map(|t| &t.listener)) => {
                    let Some((stream, remote)) = accepted(res).await else { continue };
                    let Some(tls) = &self.tls else { continue };
                    tokio::spawn(serve_tls(
                        stream,
                        remote,
                        tls.acceptor.clone(),
                        tls.handshake_timeout,
                        self.state.clone(),
                        h1.clone(),
                        h2.clone(),
                        graceful.watcher(),
                    ));
                }
                () = &mut shutdown => break,
            }
        }

        tracing::info!("shutting down, waiting for open connections");
        drop(self.listener);
        drop(self.tls);
        tokio::select! {
            () = graceful.shutdown() => tracing::info!("all connections closed"),
            () = tokio::time::sleep(self.shutdown_timeout) => {
                tracing::warn!(timeout = ?self.shutdown_timeout, "shutdown timed out, dropping connections");
            }
        }
    }
}

/// Accepts on `listener`, or never resolves when there is none.
async fn accept_opt(listener: Option<&TcpListener>) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

/// Unwraps an accept result, backing off briefly on errors.
async fn accepted(
    res: std::io::Result<(TcpStream, SocketAddr)>,
) -> Option<(TcpStream, SocketAddr)> {
    match res {
        Ok((stream, remote)) => {
            let _ = stream.set_nodelay(true);
            Some((stream, remote))
        }
        Err(e) => {
            // Usually EMFILE; back off instead of spinning.
            tracing::warn!(error = %e, "accept failed");
            tokio::time::sleep(Duration::from_millis(50)).await;
            None
        }
    }
}

/// Runs the TLS handshake, then serves HTTP/2 or HTTP/1.1 depending on the
/// protocol negotiated via ALPN.
#[allow(clippy::too_many_arguments)]
async fn serve_tls(
    stream: TcpStream,
    remote: SocketAddr,
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    state: Arc<State>,
    h1: Arc<http1::Builder>,
    h2: Arc<http2::Builder<TokioExecutor>>,
    watcher: Watcher,
) {
    let stream = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!(%remote, error = %e, "TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::debug!(%remote, "TLS handshake timed out");
            return;
        }
    };
    let is_h2 = stream.get_ref().1.alpn_protocol() == Some(ngirx_tls::ALPN_H2);
    let svc = service_fn(move |req| handle(state.clone(), req, remote, Scheme::Https));
    let io = TokioIo::new(stream);
    let result = if is_h2 {
        watcher.watch(h2.serve_connection(io, svc)).await
    } else {
        watcher.watch(h1.serve_connection(io, svc)).await
    };
    if let Err(e) = result {
        tracing::debug!(%remote, error = %e, "connection closed with error");
    }
}

async fn handle(
    state: Arc<State>,
    req: Request<Incoming>,
    remote: SocketAddr,
    scheme: Scheme,
) -> Result<Response<Body>, Infallible> {
    let start = Instant::now();
    let method = req.method().clone();
    let version = req.version();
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
                        .forward(
                            req,
                            upstream,
                            &rewritten,
                            *preserve_host,
                            *timeout,
                            Peer { addr: remote, scheme },
                        )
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
            proto = ?version,
            scheme = scheme.as_str(),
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
