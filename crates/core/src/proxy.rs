//! Reverse proxy. Clients may speak HTTP/1.1 or HTTP/2; upstreams are
//! reached over pooled HTTP/1.1 (plain or TLS), or cleartext HTTP/2 (h2c)
//! for routes with `upstream_http2` (gRPC). Trailers are passed through
//! either way.
//!
//! HTTP/1.1 `Upgrade` requests (WebSocket and friends) get their own
//! upstream connection; after a `101 Switching Protocols` the two sockets
//! are spliced together until either side closes.

use std::net::SocketAddr;
use std::time::Duration;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::body::{self, Body};
use crate::server::Scheme;
use crate::upstream_tls::TlsUpstream;

/// How to forward one request.
pub struct Forward<'a> {
    /// Upstream base URL.
    pub upstream: &'a Uri,
    /// Request path, already rewritten by the router.
    pub path: &'a str,
    pub preserve_host: bool,
    pub timeout: Duration,
    pub peer: Peer,
    /// HTTP/2 (h2c) to the upstream.
    pub http2: bool,
    /// Client for `https://` upstreams.
    pub tls: Option<&'a TlsUpstream>,
    /// `request_headers`, already expanded; `None` removes the header.
    /// Applied after the `X-Forwarded-*` headers.
    pub headers: &'a [(HeaderName, Option<HeaderValue>)],
}

/// The client side of a proxied request.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub addr: SocketAddr,
    pub scheme: Scheme,
}

/// Headers that apply to a single connection and must not be forwarded
/// (RFC 9110 section 7.6.1).
const HOP_BY_HOP: [HeaderName; 8] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
    HeaderName::from_static("http2-settings"),
];

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Why an upstream request failed.
#[derive(Debug)]
pub enum ProxyError {
    Timeout,
    Upstream(hyper_util::client::legacy::Error),
    BadUri(http::Error),
    /// Connecting to the upstream for an upgrade failed.
    Connect(std::io::Error),
    /// HTTP error on a dedicated (upgrade) upstream connection.
    Http(hyper::Error),
}

impl ProxyError {
    /// True when the request never reached the upstream (connection refused,
    /// reset during connect, DNS failure), so retrying elsewhere is safe.
    pub fn is_connect(&self) -> bool {
        match self {
            Self::Upstream(e) => e.is_connect(),
            Self::Connect(_) => true,
            _ => false,
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Upstream(_) | Self::Connect(_) | Self::Http(_) => StatusCode::BAD_GATEWAY,
            Self::BadUri(_) => StatusCode::BAD_REQUEST,
        }
    }
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("upstream timed out"),
            Self::Upstream(e) => write!(f, "upstream error: {e}"),
            Self::BadUri(e) => write!(f, "could not build upstream URI: {e}"),
            Self::Connect(e) => write!(f, "upstream connect failed: {e}"),
            Self::Http(e) => write!(f, "upstream error: {e}"),
        }
    }
}

/// Pooled upstream clients shared by every proxy route.
#[derive(Clone)]
pub struct Proxy {
    client: Client<HttpConnector, Body>,
    /// HTTP/2 with prior knowledge, for `upstream_http2` routes.
    h2_client: Client<HttpConnector, Body>,
}

impl Default for Proxy {
    fn default() -> Self {
        Self::new()
    }
}

impl Proxy {
    pub fn new() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_nodelay(true);
        connector.set_connect_timeout(Some(Duration::from_secs(10)));
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(64)
            .build(connector.clone());
        // One HTTP/2 connection per upstream carries many requests.
        let h2_client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .http2_only(true)
            .http2_keep_alive_interval(Some(Duration::from_secs(30)))
            .http2_keep_alive_timeout(Duration::from_secs(20))
            .timer(hyper_util::rt::TokioTimer::new())
            .build(connector);
        Self { client, h2_client }
    }

    /// Forwards `req` as described by `fwd`.
    pub async fn forward(
        &self,
        mut req: Request<Body>,
        fwd: &Forward<'_>,
    ) -> Result<Response<Body>, ProxyError> {
        let Forward { upstream, path, preserve_host, timeout, peer, http2, tls, headers: extra } =
            *fwd;
        let uri = upstream_uri(upstream, path, req.uri().query()).map_err(ProxyError::BadUri)?;
        // HTTP/2 clients send `:authority` (kept in the URI) instead of `Host`.
        let original_host =
            req.headers().get(header::HOST).cloned().or_else(|| {
                req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok())
            });

        let upgrade = (req.version() == http::Version::HTTP_11 && !http2)
            .then(|| upgrade_protocol(req.headers()))
            .flatten();
        // gRPC needs `te: trailers` end to end; it is the one TE value
        // HTTP/2 allows.
        let te_trailers = http2
            && req.headers().get_all(header::TE).iter().any(|v| {
                v.to_str()
                    .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("trailers")))
            });

        let headers = req.headers_mut();
        strip_hop_by_hop(headers);
        if te_trailers {
            headers.insert(header::TE, HeaderValue::from_static("trailers"));
        }
        append_forwarded_for(headers, peer.addr);
        headers.insert(&X_FORWARDED_PROTO, HeaderValue::from_static(peer.scheme.as_str()));
        if let Some(host) = &original_host {
            if !headers.contains_key(&X_FORWARDED_HOST) {
                headers.insert(&X_FORWARDED_HOST, host.clone());
            }
        }
        if !preserve_host {
            if let Some(authority) = uri.authority() {
                if let Ok(v) = HeaderValue::from_str(authority.as_str()) {
                    headers.insert(header::HOST, v);
                }
            }
        } else if let Some(host) = original_host {
            headers.insert(header::HOST, host);
        }
        for (name, value) in extra {
            match value {
                Some(v) => {
                    headers.insert(name.clone(), v.clone());
                }
                None => {
                    headers.remove(name);
                }
            }
        }
        *req.version_mut() = if http2 { http::Version::HTTP_2 } else { http::Version::HTTP_11 };

        if let Some(protocol) = upgrade {
            let headers = req.headers_mut();
            headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
            headers.insert(header::UPGRADE, protocol);
            let fut = forward_upgrade(req, uri, tls);
            return tokio::time::timeout(timeout, fut).await.unwrap_or(Err(ProxyError::Timeout));
        }

        *req.uri_mut() = uri;
        let sent = async {
            match tls {
                Some(tls) => tls.client.request(req).await,
                None if http2 => self.h2_client.request(req).await,
                None => self.client.request(req).await,
            }
        };
        let res = match tokio::time::timeout(timeout, sent).await {
            Err(_) => return Err(ProxyError::Timeout),
            Ok(Err(e)) => return Err(ProxyError::Upstream(e)),
            Ok(Ok(res)) => res,
        };

        let (mut parts, incoming) = res.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        let body = incoming.map_err(|e| Box::new(e) as body::BoxError).boxed();
        Ok(Response::from_parts(parts, body))
    }
}

/// The `Upgrade` value when the request asks for a protocol upgrade
/// (`Connection: upgrade` plus an `Upgrade` header).
///
/// An upgrade to `h2c` is never passed on: once an upstream switched, the
/// client could send HTTP/2 requests for any path straight to it, past
/// routing, `basic_auth`, `access` and rate limits ("h2c smuggling"). Such
/// a request is forwarded as a plain request without its upgrade headers.
fn upgrade_protocol(headers: &HeaderMap) -> Option<HeaderValue> {
    let has_token = |name: header::HeaderName, token: &str| {
        headers.get_all(name).iter().any(|v| {
            v.to_str().map_or(true, |v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    if !has_token(header::CONNECTION, "upgrade") || has_token(header::UPGRADE, "h2c") {
        return None;
    }
    headers.get(header::UPGRADE).cloned()
}

/// Sends an upgrade request on a fresh upstream connection. On `101` the
/// client and upstream connections are joined in a background task.
async fn forward_upgrade(
    mut req: Request<Body>,
    uri: Uri,
    tls: Option<&TlsUpstream>,
) -> Result<Response<Body>, ProxyError> {
    let authority = uri.authority().cloned().ok_or_else(|| {
        ProxyError::Connect(std::io::Error::other("upstream URI has no authority"))
    })?;
    let host = authority.host().trim_start_matches('[').trim_end_matches(']').to_owned();
    let https = uri.scheme_str() == Some("https");
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    // A direct connection sends the request line as given: use origin-form.
    let origin_form = uri.path_and_query().map_or("/", |pq| pq.as_str());
    *req.uri_mut() = origin_form
        .parse()
        .map_err(|e: http::uri::InvalidUri| ProxyError::BadUri(http::Error::from(e)))?;

    let client_upgrade = hyper::upgrade::on(&mut req);
    let stream = TcpStream::connect((host.as_str(), port)).await.map_err(ProxyError::Connect)?;
    let _ = stream.set_nodelay(true);
    let mut sender = match (https, tls) {
        (true, Some(tls)) => {
            let name = ServerName::try_from(host.clone())
                .map_err(|e| ProxyError::Connect(std::io::Error::other(e)))?;
            let stream = TlsConnector::from(tls.config.clone())
                .connect(name, stream)
                .await
                .map_err(ProxyError::Connect)?;
            upgrade_sender(stream).await?
        }
        (true, None) => {
            return Err(ProxyError::Connect(std::io::Error::other(
                "https upstream without TLS settings",
            )))
        }
        (false, _) => upgrade_sender(stream).await?,
    };

    let mut res = sender.send_request(req).await.map_err(ProxyError::Http)?;
    if res.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (mut parts, incoming) = res.into_parts();
        strip_hop_by_hop(&mut parts.headers);
        let body = incoming.map_err(|e| Box::new(e) as body::BoxError).boxed();
        return Ok(Response::from_parts(parts, body));
    }

    let upstream_upgrade = hyper::upgrade::on(&mut res);
    let (mut parts, _) = res.into_parts();
    let protocol = parts.headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(&mut parts.headers);
    parts.headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    if let Some(protocol) = protocol {
        parts.headers.insert(header::UPGRADE, protocol);
    }

    tokio::spawn(async move {
        match tokio::try_join!(client_upgrade, upstream_upgrade) {
            Ok((client, upstream)) => {
                let mut client = TokioIo::new(client);
                let mut upstream = TokioIo::new(upstream);
                match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    Ok((up, down)) => {
                        tracing::debug!(
                            bytes_up = up,
                            bytes_down = down,
                            "upgraded connection closed"
                        );
                    }
                    Err(e) => tracing::debug!(error = %e, "upgraded connection error"),
                }
            }
            Err(e) => tracing::debug!(error = %e, "protocol upgrade failed"),
        }
    });
    Ok(Response::from_parts(parts, body::empty()))
}

/// HTTP/1.1 handshake on a dedicated upstream connection that may be
/// upgraded.
async fn upgrade_sender<S>(
    stream: S,
) -> Result<hyper::client::conn::http1::SendRequest<Body>, ProxyError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(ProxyError::Http)?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            tracing::debug!(error = %e, "upstream upgrade connection error");
        }
    });
    Ok(sender)
}

/// Joins the upstream base (`http://host:port/base`) with the request path
/// and query.
pub fn upstream_uri(upstream: &Uri, path: &str, query: Option<&str>) -> Result<Uri, http::Error> {
    let base = upstream.path().trim_end_matches('/');
    let mut pq = String::with_capacity(base.len() + path.len() + query.map_or(0, |q| q.len() + 1));
    pq.push_str(base);
    if !path.starts_with('/') {
        pq.push('/');
    }
    pq.push_str(path);
    if let Some(q) = query {
        pq.push('?');
        pq.push_str(q);
    }
    let mut builder = Uri::builder().path_and_query(pq);
    if let Some(scheme) = upstream.scheme() {
        builder = builder.scheme(scheme.clone());
    }
    if let Some(authority) = upstream.authority() {
        builder = builder.authority(authority.clone());
    }
    builder.build()
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    // Headers named in `Connection` are hop-by-hop too.
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(HOP_BY_HOP.iter()) {
        headers.remove(name);
    }
}

fn append_forwarded_for(headers: &mut HeaderMap, client: SocketAddr) {
    let ip = client.ip().to_string();
    let value = match headers.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(prev) if !prev.trim().is_empty() => format!("{prev}, {ip}"),
        _ => ip,
    };
    if let Ok(v) = HeaderValue::from_str(&value) {
        headers.insert(&X_FORWARDED_FOR, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_upstream_uri() {
        let up: Uri = "http://10.0.0.1:8000".parse().unwrap();
        assert_eq!(upstream_uri(&up, "/a/b", Some("x=1")).unwrap(), "http://10.0.0.1:8000/a/b?x=1");
        let up: Uri = "http://u:1/v1/".parse().unwrap();
        assert_eq!(upstream_uri(&up, "/users", None).unwrap(), "http://u:1/v1/users");
        assert_eq!(upstream_uri(&up, "/", None).unwrap(), "http://u:1/v1/");
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, x-secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("x-keep", HeaderValue::from_static("1"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("x-keep"));
    }

    #[test]
    fn never_upgrades_to_h2c() {
        let h = |conn: &str, up: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONNECTION, HeaderValue::from_str(conn).unwrap());
            h.insert(header::UPGRADE, HeaderValue::from_str(up).unwrap());
            upgrade_protocol(&h)
        };
        assert_eq!(h("Upgrade", "websocket").unwrap(), "websocket");
        assert_eq!(h("keep-alive", "websocket"), None);
        assert_eq!(h("Upgrade, HTTP2-Settings", "h2c"), None);
        assert_eq!(h("upgrade", "foo, H2C"), None);
        let mut hs = HeaderMap::new();
        hs.insert("http2-settings", HeaderValue::from_static("AAMAAABkAAQAoAAAAAIAAAAA"));
        strip_hop_by_hop(&mut hs);
        assert!(hs.is_empty());
    }

    #[test]
    fn appends_forwarded_for() {
        let mut h = HeaderMap::new();
        let addr: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        append_forwarded_for(&mut h, addr);
        assert_eq!(h[&X_FORWARDED_FOR], "192.0.2.7");
        append_forwarded_for(&mut h, "198.51.100.1:1".parse().unwrap());
        assert_eq!(h[&X_FORWARDED_FOR], "192.0.2.7, 198.51.100.1");
    }
}
