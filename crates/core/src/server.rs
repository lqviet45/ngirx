//! Listener, connection handling and the per-request pipeline.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::{ArcSwap, ArcSwapOption};
use http::header::{self, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Body as _;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use ngirx_config::rewrite::{RequestVars, Rewritten};
use ngirx_config::{CompressionConfig, Config, ConfigError, RouteAction, TlsConfig};
use ngirx_tls::acme::{self, Challenges};
use ngirx_tls::TlsError;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::auth::AuthResult;
use crate::body::{self, Body};
use crate::cache;
use crate::compress;
use crate::metrics::{Listener, Metrics};
use crate::proxy::{Forward, Peer, Proxy, ProxyError};
use crate::router::{normalize_host, normalize_path, Router};
use crate::stream::StreamListener;
use crate::upstream;
use crate::SERVER_HEADER;

/// The part of the config that can change on reload. Each request loads the
/// current value once, so a reload never mixes old and new routes inside one
/// request, and keep-alive connections pick up new routes immediately.
struct State {
    router: Router,
    /// `tls.redirect_http`: send plain HTTP requests to HTTPS.
    redirect_http: bool,
    /// `tls.redirect_port`, if set.
    redirect_port: Option<u16>,
    access_log: bool,
    compression: CompressionConfig,
    /// Stops this state's health check tasks when it is replaced or dropped.
    health_checks: CancellationToken,
}

impl State {
    /// Must run inside the Tokio runtime: it starts the health check tasks.
    fn new(config: &Config, metrics: &Metrics) -> Result<Self, ConfigError> {
        let mut router = Router::new(config)?;
        router.attach_metrics(metrics);
        let health_checks = CancellationToken::new();
        for (pool, hc, tls) in router.pools() {
            if let Some(hc) = hc {
                upstream::spawn_health_checks(
                    pool.clone(),
                    hc.clone(),
                    tls.cloned(),
                    health_checks.clone(),
                );
            }
        }
        Ok(Self {
            router,
            redirect_http: config.tls.as_ref().is_some_and(|t| t.redirect_http),
            redirect_port: config.tls.as_ref().and_then(|t| t.redirect_port),
            access_log: config.log.access_log,
            compression: config.compression.clone(),
            health_checks,
        })
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.health_checks.cancel();
    }
}

/// TLS settings that can change on reload (certificates, ALPN, timeout).
struct TlsState {
    acceptor: TlsAcceptor,
    handshake_timeout: Duration,
    /// The config this state was built from, to rebuild it when ACME
    /// writes new certificate files.
    config: TlsConfig,
}

impl TlsState {
    fn new(tls: &TlsConfig) -> Result<Self, TlsError> {
        Ok(Self {
            acceptor: TlsAcceptor::from(ngirx_tls::server_config(tls)?),
            handshake_timeout: tls.handshake_timeout(),
            config: tls.clone(),
        })
    }
}

/// Settings fixed for the life of the process; changing them needs a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fixed {
    listen: SocketAddr,
    tls_listen: Option<SocketAddr>,
    metrics_listen: Option<SocketAddr>,
    metrics_path: String,
    header_read_timeout: Duration,
    shutdown_timeout: Duration,
    http2_max_concurrent_streams: u32,
    streams: Vec<ngirx_config::StreamConfig>,
    /// `server.h2c`: HTTP/2 with prior knowledge on the plain listener.
    h2c: bool,
}

impl Fixed {
    fn new(config: &Config) -> Self {
        Self {
            listen: config.server.listen,
            tls_listen: config.tls.as_ref().map(|t| t.listen),
            metrics_listen: config.metrics.as_ref().map(|m| m.listen),
            metrics_path: config.metrics.as_ref().map_or_else(String::new, |m| m.path.clone()),
            header_read_timeout: config.server.header_read_timeout(),
            shutdown_timeout: config.server.shutdown_timeout(),
            http2_max_concurrent_streams: config
                .tls
                .as_ref()
                .map_or(100, |t| t.http2_max_concurrent_streams),
            streams: config.streams.clone(),
            h2c: config.server.h2c,
        }
    }
}

struct Shared {
    state: ArcSwap<State>,
    tls: ArcSwapOption<TlsState>,
    proxy: Proxy,
    fixed: Fixed,
    /// Port the HTTPS listener is bound to, for `tls.redirect_http` and
    /// `$server_port`.
    https_port: Option<u16>,
    /// Port the plain listener is bound to, for `$server_port`.
    http_port: u16,
    metrics: Arc<Metrics>,
    /// Every connection task; its length is the open connection count.
    tasks: TaskTracker,
    /// Pending ACME HTTP-01 challenge answers.
    acme_challenges: Arc<Challenges>,
    /// Stops the running ACME manager (restarted on every reload).
    acme_stop: Mutex<Option<CancellationToken>>,
}

/// (Re)starts the ACME manager for `tls`, stopping the previous one.
fn start_acme(shared: &Arc<Shared>, tls: Option<&TlsConfig>) {
    let mut slot = shared.acme_stop.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(old) = slot.take() {
        old.cancel();
    }
    let Some(tls) = tls.filter(|t| t.acme.is_some() && t.certs.iter().any(|c| c.acme)) else {
        return;
    };
    if shared.fixed.listen.port() != 80 {
        tracing::warn!(
            listen = %shared.fixed.listen,
            "ACME HTTP-01 needs port 80: make sure it reaches server.listen"
        );
    }
    let stop = CancellationToken::new();
    *slot = Some(stop.clone());
    let weak = Arc::downgrade(shared);
    let on_update = move || {
        let Some(shared) = weak.upgrade() else { return };
        let Some(current) = shared.tls.load_full() else { return };
        match TlsState::new(&current.config) {
            Ok(state) => {
                shared.tls.store(Some(Arc::new(state)));
                tracing::info!("TLS certificates reloaded after ACME update");
            }
            Err(e) => tracing::error!(error = %e, "could not load the new ACME certificate"),
        }
    };
    tokio::spawn(acme::run(tls.clone(), shared.acme_challenges.clone(), on_update, stop));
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

/// A bound NgirX server. Create it with [`Server::bind`], then call
/// [`Server::serve`]. Use [`Server::reloader`] to apply a new config while
/// it runs.
pub struct Server {
    listener: TcpListener,
    tls_listener: Option<TcpListener>,
    metrics_listener: Option<TcpListener>,
    streams: Vec<StreamListener>,
    shared: Arc<Shared>,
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

/// Why a reload was refused. The running config stays in place.
#[derive(Debug)]
pub enum ReloadError {
    Config(ConfigError),
    Tls(TlsError),
    /// A setting that is only read at startup changed.
    NeedsRestart(String),
}

impl std::fmt::Display for ReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(e) => write!(f, "invalid config: {e}"),
            Self::Tls(e) => write!(f, "invalid TLS setup: {e}"),
            Self::NeedsRestart(what) => write!(f, "{what} cannot change on reload; restart ngirx"),
        }
    }
}

impl std::error::Error for ReloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(e) => Some(e),
            Self::Tls(e) => Some(e),
            Self::NeedsRestart(_) => None,
        }
    }
}

/// Applies new configs to a running [`Server`]. Cheap to clone.
#[derive(Clone)]
pub struct Reloader {
    shared: Arc<Shared>,
}

impl Reloader {
    /// Validates `config`, loads its certificates and swaps it in atomically.
    ///
    /// Routes, compression, the access log switch, TLS certificates, ALPN
    /// (`tls.http2`) and the handshake timeout are reloaded. Listen
    /// addresses, timeouts read at startup, worker threads, logging and
    /// `http2_max_concurrent_streams` need a restart; changing the addresses
    /// or whether TLS is enabled is refused, the others are kept as they were.
    ///
    /// New requests (also on existing keep-alive connections) see the new
    /// routes; requests already in flight finish with the old ones.
    pub fn reload(&self, config: &Config) -> Result<(), ReloadError> {
        let result = self.try_reload(config);
        self.shared.metrics.reload_finished(result.is_ok());
        result
    }

    /// Counts a reload that failed before [`reload`](Self::reload) could
    /// run, e.g. because the config file did not parse.
    pub fn reload_failed(&self) {
        self.shared.metrics.reload_finished(false);
    }

    fn try_reload(&self, config: &Config) -> Result<(), ReloadError> {
        let fixed = &self.shared.fixed;
        if config.server.listen != fixed.listen {
            return Err(ReloadError::NeedsRestart("server.listen".into()));
        }
        let tls_listen = config.tls.as_ref().map(|t| t.listen);
        if tls_listen != fixed.tls_listen {
            return Err(ReloadError::NeedsRestart("tls.listen (or enabling/disabling TLS)".into()));
        }
        if config.streams != fixed.streams {
            return Err(ReloadError::NeedsRestart("[[stream]]".into()));
        }
        let metrics_listen = config.metrics.as_ref().map(|m| m.listen);
        if metrics_listen != fixed.metrics_listen {
            return Err(ReloadError::NeedsRestart(
                "metrics.listen (or enabling/disabling metrics)".into(),
            ));
        }
        let state = State::new(config, &self.shared.metrics).map_err(ReloadError::Config)?;
        let tls = match &config.tls {
            Some(tls) => Some(Arc::new(TlsState::new(tls).map_err(ReloadError::Tls)?)),
            None => None,
        };
        let new_fixed = Fixed::new(config);
        if new_fixed != *fixed {
            tracing::warn!("some changed settings (timeouts, http2_max_concurrent_streams) only apply after a restart");
        }
        self.shared.state.store(Arc::new(state));
        self.shared.tls.store(tls);
        start_acme(&self.shared, config.tls.as_ref());
        Ok(())
    }
}

/// Upper bound on the HTTP/2 header block a client may send. Keeps a single
/// connection from pinning lots of memory with huge headers.
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;

impl Server {
    /// Builds the routing table, loads TLS certificates (if configured) and
    /// binds the listeners.
    pub async fn bind(config: &Config) -> Result<Self, BindError> {
        let metrics = Arc::new(Metrics::new());
        let state = State::new(config, &metrics).map_err(BindError::Config)?;
        let tls = match &config.tls {
            Some(tls) => Some(Arc::new(TlsState::new(tls).map_err(BindError::Tls)?)),
            None => None,
        };
        let fixed = Fixed::new(config);

        let listener = bind_listener(fixed.listen).map_err(|e| BindError::Io(fixed.listen, e))?;
        let tls_listener = match fixed.tls_listen {
            Some(addr) => Some(bind_listener(addr).map_err(|e| BindError::Io(addr, e))?),
            None => None,
        };
        let metrics_listener = match fixed.metrics_listen {
            Some(addr) => Some(bind_listener(addr).map_err(|e| BindError::Io(addr, e))?),
            None => None,
        };
        let mut streams = Vec::with_capacity(fixed.streams.len());
        for s in &fixed.streams {
            streams.push(StreamListener::bind(s).await.map_err(|e| BindError::Io(s.listen, e))?);
        }
        let shared = Arc::new(Shared {
            state: ArcSwap::from_pointee(state),
            tls: ArcSwapOption::new(tls),
            proxy: Proxy::new(),
            https_port: tls_listener.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port()),
            http_port: listener.local_addr().map_or(fixed.listen.port(), |a| a.port()),
            fixed,
            metrics,
            tasks: TaskTracker::new(),
            acme_challenges: Arc::default(),
            acme_stop: Mutex::new(None),
        });
        start_acme(&shared, config.tls.as_ref());
        Ok(Self { listener, tls_listener, metrics_listener, streams, shared })
    }

    /// Address of the plain HTTP listener.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Address of the metrics listener, if `[metrics]` is configured.
    pub fn metrics_local_addr(&self) -> Option<std::io::Result<SocketAddr>> {
        self.metrics_listener.as_ref().map(TcpListener::local_addr)
    }

    /// Addresses of the `[[stream]]` listeners, in config order.
    pub fn stream_local_addrs(&self) -> Vec<std::io::Result<SocketAddr>> {
        self.streams.iter().map(StreamListener::local_addr).collect()
    }

    /// Address of the HTTPS listener, if TLS is configured.
    pub fn tls_local_addr(&self) -> Option<std::io::Result<SocketAddr>> {
        self.tls_listener.as_ref().map(TcpListener::local_addr)
    }

    /// The HTTP-01 challenge answers served under
    /// `/.well-known/acme-challenge/` on the plain listener.
    pub fn acme_challenges(&self) -> Arc<Challenges> {
        self.shared.acme_challenges.clone()
    }

    /// A handle for applying new configs while the server runs.
    pub fn reloader(&self) -> Reloader {
        Reloader { shared: self.shared.clone() }
    }

    /// Accepts connections until `shutdown` resolves, then waits up to
    /// `server.shutdown_timeout_secs` for in-flight requests.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) {
        let fixed = &self.shared.fixed;
        // Every connection task is tracked; on shutdown the token asks each
        // one to finish its in-flight requests and close.
        let tasks = self.shared.tasks.clone();
        let stop = CancellationToken::new();
        let mut h1 = http1::Builder::new();
        h1.timer(TokioTimer::new()).header_read_timeout(fixed.header_read_timeout).keep_alive(true);
        let h1 = Arc::new(h1);

        let mut h2 = http2::Builder::new(TokioExecutor::new());
        h2.timer(TokioTimer::new())
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .max_concurrent_streams(fixed.http2_max_concurrent_streams)
            .keep_alive_interval(Some(Duration::from_secs(60)))
            .keep_alive_timeout(Duration::from_secs(20));
        let h2 = Arc::new(h2);

        for stream in self.streams {
            tasks.spawn(stream.serve(tasks.clone(), stop.clone()));
        }

        // With `server.h2c`, the plain listener detects the HTTP/2 preface
        // and serves either protocol.
        let auto = fixed.h2c.then(|| {
            let mut b = auto::Builder::new(TokioExecutor::new());
            b.http1()
                .timer(TokioTimer::new())
                .header_read_timeout(fixed.header_read_timeout)
                .keep_alive(true);
            b.http2()
                .timer(TokioTimer::new())
                .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
                .max_concurrent_streams(fixed.http2_max_concurrent_streams)
                .keep_alive_interval(Some(Duration::from_secs(60)))
                .keep_alive_timeout(Duration::from_secs(20));
            Arc::new(b)
        });

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                res = self.listener.accept() => {
                    let Some((stream, remote)) = accepted(res).await else { continue };
                    self.shared.metrics.connection_accepted(Listener::Http);
                    let shared = self.shared.clone();
                    let svc = service_fn(move |req| handle(shared.clone(), req, remote, Scheme::Http));
                    let stop = stop.clone();
                    if let Some(auto) = &auto {
                        let auto = auto.clone();
                        tasks.spawn(async move {
                            let conn = auto.serve_connection_with_upgrades(TokioIo::new(stream), svc);
                            if let Err(e) = drive(conn, stop, |c| c.graceful_shutdown()).await {
                                tracing::debug!(%remote, error = %e, "connection closed with error");
                            }
                        });
                        continue;
                    }
                    let conn = h1.serve_connection(TokioIo::new(stream), svc).with_upgrades();
                    tasks.spawn(async move {
                        if let Err(e) = drive(conn, stop, |c| c.graceful_shutdown()).await {
                            tracing::debug!(%remote, error = %e, "connection closed with error");
                        }
                    });
                }
                res = accept_opt(self.tls_listener.as_ref()) => {
                    let Some((stream, remote)) = accepted(res).await else { continue };
                    let Some(tls) = self.shared.tls.load_full() else { continue };
                    self.shared.metrics.connection_accepted(Listener::Https);
                    tasks.spawn(serve_tls(
                        stream,
                        remote,
                        tls,
                        self.shared.clone(),
                        h1.clone(),
                        h2.clone(),
                        stop.clone(),
                    ));
                }
                res = accept_opt(self.metrics_listener.as_ref()) => {
                    let Some((stream, _)) = accepted(res).await else { continue };
                    let shared = self.shared.clone();
                    let svc = service_fn(move |req| serve_metrics(shared.clone(), req));
                    let conn = h1.serve_connection(TokioIo::new(stream), svc);
                    let stop = stop.clone();
                    tasks.spawn(async move {
                        let _ = drive(conn, stop, |c| c.graceful_shutdown()).await;
                    });
                }
                () = &mut shutdown => break,
            }
        }

        tracing::info!("shutting down, waiting for open connections");
        let shutdown_timeout = fixed.shutdown_timeout;
        drop(self.listener);
        drop(self.tls_listener);
        drop(self.metrics_listener);
        stop.cancel();
        tasks.close();
        tokio::select! {
            () = tasks.wait() => tracing::info!("all connections closed"),
            () = tokio::time::sleep(shutdown_timeout) => {
                tracing::warn!(timeout = ?shutdown_timeout, "shutdown timed out, dropping connections");
            }
        }
    }
}

/// Pending-connection queue length passed to `listen(2)`. The kernel caps it
/// at `net.core.somaxconn`. Tokio's default (1024) overflows under bursts of
/// thousands of new connections.
const LISTEN_BACKLOG: u32 = 4096;

fn bind_listener(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    #[cfg(unix)]
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(LISTEN_BACKLOG)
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

/// Drives a connection; when `stop` fires, asks it to shut down gracefully
/// (finish in-flight requests, refuse new ones) and waits for it to end.
async fn drive<C: Future>(
    conn: C,
    stop: CancellationToken,
    graceful_shutdown: impl FnOnce(Pin<&mut C>),
) -> C::Output {
    tokio::pin!(conn);
    tokio::select! {
        out = conn.as_mut() => return out,
        () = stop.cancelled() => {}
    }
    graceful_shutdown(conn.as_mut());
    conn.await
}

/// Runs the TLS handshake, then serves HTTP/2 or HTTP/1.1 depending on the
/// protocol negotiated via ALPN.
async fn serve_tls(
    stream: TcpStream,
    remote: SocketAddr,
    tls: Arc<TlsState>,
    shared: Arc<Shared>,
    h1: Arc<http1::Builder>,
    h2: Arc<http2::Builder<TokioExecutor>>,
    stop: CancellationToken,
) {
    let accept = tls.acceptor.accept(stream);
    let handshake = tokio::select! {
        res = tokio::time::timeout(tls.handshake_timeout, accept) => res,
        () = stop.cancelled() => return,
    };
    let stream = match handshake {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            tracing::debug!(%remote, error = %e, "TLS handshake failed");
            shared.metrics.tls_handshake_failed();
            return;
        }
        Err(_) => {
            tracing::debug!(%remote, "TLS handshake timed out");
            shared.metrics.tls_handshake_failed();
            return;
        }
    };
    drop(tls);
    let is_h2 = stream.get_ref().1.alpn_protocol() == Some(ngirx_tls::ALPN_H2);
    let svc = service_fn(move |req| handle(shared.clone(), req, remote, Scheme::Https));
    let io = TokioIo::new(stream);
    let result = if is_h2 {
        drive(h2.serve_connection(io, svc), stop, |c| c.graceful_shutdown()).await
    } else {
        drive(h1.serve_connection(io, svc).with_upgrades(), stop, |c| c.graceful_shutdown()).await
    };
    if let Err(e) = result {
        tracing::debug!(%remote, error = %e, "connection closed with error");
    }
}

/// Serves the metrics endpoint.
async fn serve_metrics(
    shared: Arc<Shared>,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    if req.uri().path() != shared.fixed.metrics_path {
        return Ok(body::status_response(StatusCode::NOT_FOUND));
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Ok(body::status_response(StatusCode::METHOD_NOT_ALLOWED));
    }
    let state = shared.state.load_full();
    // The metrics connection itself is one of the tracked tasks.
    let text = shared.metrics.render(&state.router, shared.tasks.len().saturating_sub(1));
    let mut res = Response::new(body::full(text));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(res)
}

/// Errors that count against an upstream's health (not HTTP error statuses).
fn is_upstream_failure<T>(result: &Result<T, ProxyError>) -> bool {
    matches!(
        result,
        Err(ProxyError::Timeout
            | ProxyError::Upstream(_)
            | ProxyError::Connect(_)
            | ProxyError::Http(_))
    )
}

/// Removes `;params` from every path segment, for routing only.
fn strip_path_params(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains(';') {
        return path.into();
    }
    let segments: Vec<&str> = path.split('/').map(|s| s.split(';').next().unwrap_or("")).collect();
    segments.join("/").into()
}

/// `Content-Length` of a request, when present and valid.
fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers.get(header::CONTENT_LENGTH)?.to_str().ok()?.trim().parse().ok()
}

/// Expands header rules for one request. Values that are not valid header
/// values after expansion (e.g. from odd request data) are skipped.
fn expand_headers(
    rules: &[ngirx_config::HeaderRule],
    vars: &RequestVars<'_>,
) -> Vec<(header::HeaderName, Option<HeaderValue>)> {
    rules
        .iter()
        .filter_map(|rule| match rule.expand(vars) {
            None => Some((rule.name.clone(), None)),
            Some(text) => match HeaderValue::from_str(&text) {
                Ok(v) => Some((rule.name.clone(), Some(v))),
                Err(_) => {
                    tracing::debug!(header = %rule.name, "header value is not valid, skipped");
                    None
                }
            },
        })
        .collect()
}

/// A redirect response with an empty body.
fn redirect_response(location: &str, code: u16) -> Response<Body> {
    let Ok(value) = HeaderValue::from_str(location) else {
        tracing::warn!(location, "redirect target is not a valid header value");
        return body::status_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let status = StatusCode::from_u16(code).unwrap_or(StatusCode::FOUND);
    let mut res = body::status_response(status);
    res.headers_mut().insert(header::LOCATION, value);
    res
}

/// `https://host[:port]/path?query` for `tls.redirect_http`.
fn https_url(host: &str, port: Option<u16>, path_and_query: &str) -> String {
    match port {
        Some(443) | None => format!("https://{host}{path_and_query}"),
        Some(p) => format!("https://{host}:{p}{path_and_query}"),
    }
}

/// Replaces the path and query of `uri`, keeping scheme and authority.
fn with_path(uri: &http::Uri, path: &str, query: Option<&str>) -> Option<http::Uri> {
    let pq = match query {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    };
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(pq.parse().ok()?);
    http::Uri::from_parts(parts).ok()
}

async fn handle(
    shared: Arc<Shared>,
    mut req: Request<Incoming>,
    remote: SocketAddr,
    scheme: Scheme,
) -> Result<Response<Body>, Infallible> {
    let start = Instant::now();
    // Route on (and forward) the normalized path, so `/x/../admin` or
    // `/%61dmin` cannot dodge the rules of the `/admin` route.
    if req.uri().path() != "*" || req.method() != Method::OPTIONS {
        let normalized = normalize_path(req.uri().path());
        let uri = normalized.as_deref().and_then(|p| with_path(req.uri(), p, req.uri().query()));
        match uri {
            Some(uri) => *req.uri_mut() = uri,
            None => {
                tracing::debug!(%remote, path = req.uri().path(), "refused path");
                shared.metrics.unmatched().observe(400, start.elapsed());
                return Ok(body::status_response(StatusCode::BAD_REQUEST));
            }
        }
    }
    if scheme == Scheme::Http && req.uri().path().starts_with(acme::CHALLENGE_PREFIX) {
        if let Some(key_auth) = shared.acme_challenges.answer(req.uri().path()) {
            tracing::info!(%remote, path = req.uri().path(), "answering ACME challenge");
            let mut res = Response::new(body::full(key_auth));
            res.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
            return Ok(res);
        }
    }
    let state = shared.state.load_full();
    let method = req.method().clone();
    let version = req.version();
    let encoding = compress::negotiate(req.headers(), &state.compression);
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
    let mut auth_user = String::from("-");

    // Challenges that NgirX does not answer itself (certbot's webroot) are
    // routed normally, so a route can serve them from a directory.
    if scheme == Scheme::Http
        && state.redirect_http
        && !host.is_empty()
        && !path.starts_with(acme::CHALLENGE_PREFIX)
    {
        let pq = req.uri().path_and_query().map_or("/", |pq| pq.as_str());
        let mut res = redirect_response(
            &https_url(&host, state.redirect_port.or(shared.https_port), pq),
            301,
        );
        res.headers_mut().insert(header::SERVER, HeaderValue::from_static(SERVER_HEADER));
        shared.metrics.unmatched().observe(res.status().as_u16(), start.elapsed());
        if state.access_log {
            tracing::info!(target: "ngirx::access", remote = %remote, method = %method, proto = ?version,
                scheme = scheme.as_str(), host = %host, path = %path, status = 301u16,
                route = "redirect_http", user_agent = %user_agent);
        }
        return Ok(res);
    }

    let server_port = match scheme {
        Scheme::Http => shared.http_port,
        Scheme::Https => shared.https_port.unwrap_or(443),
    };
    let query = req.uri().query().map(str::to_owned);
    let vars = RequestVars {
        scheme: scheme.as_str(),
        host: &host,
        path: &path,
        query: query.as_deref(),
        remote_addr: remote.ip(),
        server_port,
    };
    // Java servers (Tomcat, Keycloak) ignore `;params` in path segments, so
    // `/admin;x` must be routed like `/admin`. The upstream still gets them.
    let found = state.router.find(&host, &strip_path_params(&path));
    // Rate limiting runs before any work for the route (exactly once).
    let refused = found.and_then(|r| r.limiter.as_ref()).and_then(|l| l.check(remote.ip()).err());
    let res = match found {
        None => body::status_response(StatusCode::NOT_FOUND),
        Some(route) if refused.is_some() => {
            route_label = route.label();
            if let Some(m) = &route.metrics {
                m.rate_limited();
            }
            let wait = refused.unwrap_or_default();
            let mut res = body::status_response(StatusCode::TOO_MANY_REQUESTS);
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
            res
        }
        Some(route) => 'route: {
            route_label = route.label();
            if let (Some(limit), Some(len)) = (route.max_body, content_length(req.headers())) {
                if len > limit {
                    break 'route body::status_response(StatusCode::PAYLOAD_TOO_LARGE);
                }
            }
            let mut rewritten = None;
            if let Some(out) = route.rewrites.iter().find_map(|rule| rule.apply(&vars)) {
                match out {
                    Rewritten::Redirect { location, code } => {
                        break 'route redirect_response(&location, code);
                    }
                    Rewritten::Internal { path: new_path, query } => {
                        match with_path(req.uri(), &new_path, query.as_deref()) {
                            Some(uri) => *req.uri_mut() = uri,
                            None => {
                                tracing::warn!(path = %new_path, "rewrite produced an invalid URI");
                                break 'route body::status_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                );
                            }
                        }
                        // A rewritten path is used as is; `strip_prefix` does
                        // not apply to it.
                        rewritten = Some(new_path);
                    }
                }
            }
            let rewritten = rewritten.unwrap_or_else(|| route.rewrite_path(&path).into_owned());
            // Like nginx, rewrites and redirects run before access checks.
            let is_redirect = matches!(route.action, RouteAction::Redirect { .. });
            if let RouteAction::Status(code) = route.action {
                break 'route body::status_response(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::NOT_FOUND),
                );
            }
            if let (Some(access), false) = (&route.access, is_redirect) {
                if !access.allows(remote.ip()) {
                    if let Some(m) = &route.metrics {
                        m.access_denied();
                    }
                    break 'route body::status_response(StatusCode::FORBIDDEN);
                }
            }
            if let (Some(auth), false) =
                (&route.auth, matches!(route.action, RouteAction::Redirect { .. }))
            {
                match auth.check(req.headers()).await {
                    AuthResult::Ok(user) => {
                        if !auth.pass_credentials() {
                            req.headers_mut().remove(header::AUTHORIZATION);
                        }
                        auth_user = user;
                    }
                    AuthResult::Denied => {
                        if let Some(m) = &route.metrics {
                            m.auth_failed();
                        }
                        let mut res = body::status_response(StatusCode::UNAUTHORIZED);
                        res.headers_mut().insert(header::WWW_AUTHENTICATE, auth.challenge());
                        break 'route res;
                    }
                    AuthResult::Busy => {
                        tracing::warn!(%remote, route = %route_label, "too many password checks at once, answering 503");
                        let mut res = body::status_response(StatusCode::SERVICE_UNAVAILABLE);
                        res.headers_mut()
                            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                        break 'route res;
                    }
                }
            }
            match &route.action {
                RouteAction::Redirect { to, code } => redirect_response(
                    &ngirx_config::rewrite::safe_location(to.expand(&vars, &[])),
                    *code,
                ),
                RouteAction::Proxy(proxy) => {
                    let pool = route.pool.as_ref().expect("proxy routes always have a pool");
                    let peer = Peer { addr: remote, scheme };
                    let cache_key = route.cache.as_ref().and_then(|cache| {
                        let target = match req.uri().query() {
                            Some(q) => format!("{rewritten}?{q}"),
                            None => rewritten.clone(),
                        };
                        cache.key(&req, scheme.as_str(), &host, &target)
                    });
                    if let (Some(cache), Some(key)) = (&route.cache, &cache_key) {
                        if let Some(hit) = cache.get(key, &method) {
                            if let Some(m) = &route.metrics {
                                m.cache(cache::Status::Hit);
                            }
                            break 'route hit;
                        }
                    }
                    if let (Some(m), true) = (&route.metrics, route.cache.is_some()) {
                        m.cache(if cache_key.is_some() {
                            cache::Status::Miss
                        } else {
                            cache::Status::Bypass
                        });
                    }
                    // Bodyless safe requests can be replayed on another
                    // upstream when the first one cannot be reached.
                    let replay = (pool.targets().len() > 1
                        && matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
                        && req.body().is_end_stream()
                        && !req.headers().contains_key(header::UPGRADE))
                    .then(|| (req.uri().clone(), req.version(), req.headers().clone()));
                    let too_large = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    let req = req.map(|b| {
                        let b = b.map_err(|e| Box::new(e) as body::BoxError).boxed();
                        match route.max_body {
                            Some(limit) => body::limited(b, limit, too_large.clone()),
                            None => b,
                        }
                    });
                    let extra = expand_headers(&route.request_headers, &vars);
                    let mut fwd = Forward {
                        upstream: &proxy.upstreams[0],
                        path: &rewritten,
                        preserve_host: proxy.preserve_host,
                        timeout: proxy.timeout,
                        peer,
                        http2: proxy.http2,
                        tls: route.tls.as_ref(),
                        headers: &extra,
                    };

                    let pick = pool.pick(remote.ip());
                    upstream_label = pick.target().uri.to_string();
                    fwd.upstream = &pick.target().uri;
                    let mut result = shared.proxy.forward(req, &fwd).await;
                    let body_too_large = too_large.load(std::sync::atomic::Ordering::Relaxed);
                    // A client that sent too much is not the upstream's fault.
                    pool.report(pick.target(), body_too_large || !is_upstream_failure(&result));

                    if let (Err(e), Some((uri, version, headers))) = (&result, replay) {
                        if e.is_connect() {
                            let retry = pool.pick_other(remote.ip(), pick.target());
                            tracing::debug!(upstream = %upstream_label, retry = %retry.target().uri, error = %e, "retrying on another upstream");
                            let mut again = Request::new(body::empty());
                            *again.method_mut() = method.clone();
                            *again.uri_mut() = uri;
                            *again.version_mut() = version;
                            *again.headers_mut() = headers;
                            upstream_label = retry.target().uri.to_string();
                            fwd.upstream = &retry.target().uri;
                            result = shared.proxy.forward(again, &fwd).await;
                            pool.report(retry.target(), !is_upstream_failure(&result));
                        }
                    }
                    drop(pick);
                    match result {
                        Ok(res) => match (&route.cache, cache_key) {
                            (Some(cache), Some(key)) => cache.store(key, &method, res),
                            (Some(_), None) => {
                                let mut res = res;
                                res.headers_mut().insert(
                                    cache::CACHE_STATUS,
                                    HeaderValue::from_static("BYPASS"),
                                );
                                res
                            }
                            _ => res,
                        },
                        Err(_) if body_too_large => {
                            body::status_response(StatusCode::PAYLOAD_TOO_LARGE)
                        }
                        Err(e) => {
                            tracing::warn!(%remote, route = %route_label, upstream = %upstream_label, error = %e, "proxy error");
                            body::status_response(e.status())
                        }
                    }
                }
                RouteAction::Static { root, index, fallback } => {
                    let query = req.uri().query().map(str::to_owned);
                    let (method, headers, query) = (req.method(), req.headers(), query.as_deref());
                    let res =
                        crate::static_files::serve(method, headers, root, index, &rewritten, query)
                            .await;
                    match fallback {
                        Some(f) if res.status() == StatusCode::NOT_FOUND => {
                            crate::static_files::serve(method, headers, root, index, f, query).await
                        }
                        _ => res,
                    }
                }
                // Answered before access checks.
                RouteAction::Status(code) => body::status_response(
                    StatusCode::from_u16(*code).unwrap_or(StatusCode::NOT_FOUND),
                ),
            }
        }
    };
    let mut res = res;
    if let Some(route) = found {
        for (name, value) in expand_headers(&route.response_headers, &vars) {
            match value {
                Some(v) => {
                    res.headers_mut().insert(name, v);
                }
                None => {
                    res.headers_mut().remove(name);
                }
            }
        }
    }

    let mut res = compress::apply(res, &method, encoding, &state.compression);
    res.headers_mut().entry(header::SERVER).or_insert(HeaderValue::from_static(SERVER_HEADER));

    let elapsed = start.elapsed();
    match found.and_then(|r| r.metrics.as_deref()) {
        Some(m) => m.observe(res.status().as_u16(), elapsed),
        None => shared.metrics.unmatched().observe(res.status().as_u16(), elapsed),
    }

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
            user = %auth_user,
            user_agent = %user_agent,
        );
    }
    Ok(res)
}
