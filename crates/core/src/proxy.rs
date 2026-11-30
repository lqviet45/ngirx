//! Reverse proxy. Clients may speak HTTP/1.1 or HTTP/2; upstreams are
//! always reached over pooled HTTP/1.1.

use std::net::SocketAddr;
use std::time::Duration;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::body::{self, Body};
use crate::server::Scheme;

/// The client side of a proxied request.
#[derive(Debug, Clone, Copy)]
pub struct Peer {
    pub addr: SocketAddr,
    pub scheme: Scheme,
}

/// Headers that apply to a single connection and must not be forwarded
/// (RFC 9110 section 7.6.1).
const HOP_BY_HOP: [HeaderName; 7] = [
    header::CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-connection"),
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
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
}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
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
        }
    }
}

/// A pooled HTTP/1.1 client shared by every proxy route.
#[derive(Clone)]
pub struct Proxy {
    client: Client<HttpConnector, Incoming>,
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
            .build(connector);
        Self { client }
    }

    /// Forwards `req` to `upstream`, using `path` (already rewritten by the
    /// router) as the request path.
    pub async fn forward(
        &self,
        mut req: Request<Incoming>,
        upstream: &Uri,
        path: &str,
        preserve_host: bool,
        timeout: Duration,
        peer: Peer,
    ) -> Result<Response<Body>, ProxyError> {
        let uri = upstream_uri(upstream, path, req.uri().query()).map_err(ProxyError::BadUri)?;
        // HTTP/2 clients send `:authority` (kept in the URI) instead of `Host`.
        let original_host =
            req.headers().get(header::HOST).cloned().or_else(|| {
                req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok())
            });

        let headers = req.headers_mut();
        strip_hop_by_hop(headers);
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
        *req.uri_mut() = uri;
        *req.version_mut() = http::Version::HTTP_11;

        let res = match tokio::time::timeout(timeout, self.client.request(req)).await {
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
    fn appends_forwarded_for() {
        let mut h = HeaderMap::new();
        let addr: SocketAddr = "192.0.2.7:5000".parse().unwrap();
        append_forwarded_for(&mut h, addr);
        assert_eq!(h[&X_FORWARDED_FOR], "192.0.2.7");
        append_forwarded_for(&mut h, "198.51.100.1:1".parse().unwrap());
        assert_eq!(h[&X_FORWARDED_FOR], "192.0.2.7, 198.51.100.1");
    }
}
