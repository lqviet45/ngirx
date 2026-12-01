//! In-memory response cache for proxy routes (`[route.cache]`).
//!
//! A small, bounded cache in the spirit of nginx's `proxy_cache`, kept in
//! RAM so there is nothing to clean up on disk:
//!
//! - Only `GET` / `HEAD` requests without `Authorization` (and, unless
//!   `cache_with_cookies` is set, without `Cookie`) are looked up (`HEAD`
//!   is answered from a cached `GET`). The key includes the scheme, host,
//!   path and query.
//! - Only responses with status 200, 301, 308, 404 or 410, no `Set-Cookie`,
//!   no `Cache-Control: private / no-store / no-cache`, and no `Vary` other
//!   than `Accept-Encoding` are stored.
//! - Freshness comes from `Cache-Control: s-maxage` / `max-age`, else the
//!   route's `ttl_secs`.
//! - The body is streamed to the client while it is copied; bodies larger
//!   than `max_entry_kb` are passed through and not stored.
//! - When the total size would exceed `max_size_mb`, the oldest entries are
//!   dropped first. The cache starts empty on every reload.

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use hyper::body::{Body as _, Frame, SizeHint};
use ngirx_config::CacheConfig;

use crate::body::{self, Body, BoxError};

/// Longer host + path + query are not cached, which keeps keys (and the
/// `Vary` set) small.
const MAX_KEY_LEN: usize = 2048;

/// Upper bound on remembered `Vary: Accept-Encoding` URLs; the set is
/// cleared when it is reached (entries then miss once and are relearned).
const MAX_VARIES: usize = 4096;

/// Response header telling whether the cache answered.
pub const CACHE_STATUS: HeaderName = HeaderName::from_static("x-cache-status");

/// Cache key: host, path and query as sent upstream, and the client's
/// `Accept-Encoding` when the upstream varies on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EntryKey {
    scheme: &'static str,
    host: String,
    target: String,
    encoding: Option<HeaderValue>,
}

/// A cacheable request: where to look, and the client's `Accept-Encoding`
/// in case the response turns out to vary on it.
#[derive(Debug, Clone)]
pub struct Key {
    key: EntryKey,
    accept_encoding: Option<HeaderValue>,
}

#[derive(Debug)]
struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    stored: Instant,
    expires: Instant,
    size: usize,
    /// Matches the queue entry that may evict it.
    generation: u64,
}

#[derive(Debug, Default)]
struct Inner {
    /// URLs (scheme, host, target) whose upstream said `Vary:
    /// Accept-Encoding`. Bounded by [`MAX_VARIES`].
    varies: HashSet<(&'static str, String, String)>,
    entries: HashMap<EntryKey, Entry>,
    /// Insertion order, for eviction.
    order: VecDeque<(EntryKey, u64)>,
    size: usize,
    generation: u64,
}

/// Outcome of a lookup, for metrics and the `X-Cache-Status` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Hit,
    Miss,
    Bypass,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "HIT",
            Self::Miss => "MISS",
            Self::Bypass => "BYPASS",
        }
    }
}

#[derive(Debug)]
pub struct Cache {
    ttl: Duration,
    max_size: usize,
    max_entry: usize,
    with_cookies: bool,
    inner: Mutex<Inner>,
}

impl Cache {
    pub fn new(cfg: &CacheConfig) -> Self {
        Self {
            ttl: Duration::from_secs(cfg.ttl_secs),
            max_size: usize::try_from(cfg.max_size_mb.saturating_mul(1024 * 1024))
                .unwrap_or(usize::MAX),
            max_entry: usize::try_from(cfg.max_entry_kb.saturating_mul(1024)).unwrap_or(usize::MAX),
            with_cookies: cfg.cache_with_cookies,
            inner: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The key for a request, or `None` when the request must bypass the
    /// cache. `target` is the path and query sent upstream.
    pub fn key<B>(
        &self,
        req: &Request<B>,
        scheme: &'static str,
        host: &str,
        target: &str,
    ) -> Option<Key> {
        if !matches!(*req.method(), Method::GET | Method::HEAD) {
            return None;
        }
        let h = req.headers();
        if h.contains_key(header::AUTHORIZATION)
            || h.contains_key(header::UPGRADE)
            || h.contains_key(header::RANGE)
        {
            return None;
        }
        if host.len() + target.len() > MAX_KEY_LEN {
            return None;
        }
        if !self.with_cookies && h.contains_key(header::COOKIE) {
            return None;
        }
        if cache_control(h).any(|d| d == "no-cache" || d == "no-store") {
            return None;
        }
        let id = (scheme, host.to_owned(), target.to_owned());
        let varies = self.lock().varies.contains(&id);
        let accept_encoding = h.get(header::ACCEPT_ENCODING).cloned();
        Some(Key {
            key: EntryKey {
                scheme,
                host: id.1,
                target: id.2,
                encoding: if varies { accept_encoding.clone() } else { None },
            },
            accept_encoding,
        })
    }

    /// A fresh cached response for `key`, if any.
    pub fn get(&self, key: &Key, method: &Method) -> Option<Response<Body>> {
        let mut inner = self.lock();
        let now = Instant::now();
        let entry = inner.entries.get(&key.key)?;
        if entry.expires <= now {
            let size = entry.size;
            inner.entries.remove(&key.key);
            inner.size -= size;
            return None;
        }
        let mut res = Response::new(if *method == Method::HEAD {
            body::empty()
        } else {
            body::full(entry.body.clone())
        });
        *res.status_mut() = entry.status;
        *res.headers_mut() = entry.headers.clone();
        res.headers_mut()
            .insert(header::AGE, HeaderValue::from(now.duration_since(entry.stored).as_secs()));
        res.headers_mut().insert(CACHE_STATUS, HeaderValue::from_static("HIT"));
        Some(res)
    }

    /// Wraps an upstream response so that it is stored when its body has
    /// been read completely, if it may be cached.
    pub fn store(
        self: &Arc<Self>,
        key: Key,
        method: &Method,
        res: Response<Body>,
    ) -> Response<Body> {
        let (mut parts, body) = res.into_parts();
        parts.headers.insert(CACHE_STATUS, HeaderValue::from_static("MISS"));
        let Some(ttl) = self.ttl_for(parts.status, &parts.headers) else {
            return Response::from_parts(parts, body);
        };
        if *method == Method::HEAD {
            // No body to store; the next GET fills the entry.
            return Response::from_parts(parts, body);
        }
        let varies = vary_on_encoding(&parts.headers);
        let too_big = body.size_hint().lower() > self.max_entry as u64;
        if varies.is_none() || too_big {
            return Response::from_parts(parts, body);
        }
        let Key { mut key, accept_encoding } = key;
        if varies == Some(true) {
            let mut inner = self.lock();
            if inner.varies.len() >= MAX_VARIES {
                inner.varies.clear();
            }
            inner.varies.insert((key.scheme, key.host.clone(), key.target.clone()));
            drop(inner);
            key.encoding = accept_encoding;
        } else {
            key.encoding = None;
        }
        let mut headers = parts.headers.clone();
        headers.remove(CACHE_STATUS);
        let pending = Pending { cache: self.clone(), key, status: parts.status, headers, ttl };
        let tee = Tee {
            inner: body,
            buf: Some(BytesMut::new()),
            limit: self.max_entry,
            pending: Some(pending),
        };
        Response::from_parts(parts, Body::new(tee))
    }

    /// How long a response may be cached, or `None` if it may not.
    fn ttl_for(&self, status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
        if !matches!(status.as_u16(), 200 | 301 | 308 | 404 | 410)
            || headers.contains_key(header::SET_COOKIE)
        {
            return None;
        }
        let mut max_age = None;
        let mut s_maxage = None;
        for d in cache_control(headers) {
            match d.split_once('=') {
                _ if d == "no-store" || d == "no-cache" || d == "private" => return None,
                Some(("max-age", v)) => max_age = v.trim_matches('"').parse::<u64>().ok(),
                Some(("s-maxage", v)) => s_maxage = v.trim_matches('"').parse::<u64>().ok(),
                _ => {}
            }
        }
        let ttl = s_maxage.or(max_age).map_or(self.ttl, Duration::from_secs);
        (!ttl.is_zero()).then_some(ttl)
    }

    fn insert(
        &self,
        key: EntryKey,
        status: StatusCode,
        headers: HeaderMap,
        body: Bytes,
        ttl: Duration,
    ) {
        let size = body.len()
            + headers.iter().map(|(k, v)| k.as_str().len() + v.len() + 32).sum::<usize>()
            + key.host.len()
            + key.target.len()
            + 128;
        if size > self.max_size {
            return;
        }
        let now = Instant::now();
        let mut inner = self.lock();
        inner.generation += 1;
        let generation = inner.generation;
        if let Some(old) = inner.entries.remove(&key) {
            inner.size -= old.size;
        }
        // Drop the oldest entries until the new one fits.
        while inner.size + size > self.max_size {
            let Some((old_key, old_gen)) = inner.order.pop_front() else { break };
            if inner.entries.get(&old_key).is_some_and(|e| e.generation == old_gen) {
                let e = inner.entries.remove(&old_key).expect("present");
                inner.size -= e.size;
            }
        }
        inner.size += size;
        inner.order.push_back((key.clone(), generation));
        let entry =
            Entry { status, headers, body, stored: now, expires: now + ttl, size, generation };
        inner.entries.insert(key, entry);
        // Keep the queue from growing without bound when keys are replaced.
        if inner.order.len() > inner.entries.len() * 2 + 64 {
            let Inner { order, entries, .. } = &mut *inner;
            order.retain(|(k, g)| entries.get(k).is_some_and(|e| e.generation == *g));
        }
    }

    /// Number of entries and their total size in bytes.
    pub fn usage(&self) -> (usize, usize) {
        let inner = self.lock();
        (inner.entries.len(), inner.size)
    }
}

fn cache_control(headers: &HeaderMap) -> impl Iterator<Item = String> + '_ {
    headers
        .get_all(header::CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|d| d.trim().to_ascii_lowercase())
}

/// `Some(false)`: no `Vary`; `Some(true)`: only `Accept-Encoding`; `None`:
/// varies on something else, so not cacheable.
fn vary_on_encoding(headers: &HeaderMap) -> Option<bool> {
    let mut on_encoding = false;
    for v in headers.get_all(header::VARY) {
        for name in v.to_str().ok()?.split(',') {
            match name.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "accept-encoding" => on_encoding = true,
                _ => return None,
            }
        }
    }
    Some(on_encoding)
}

struct Pending {
    cache: Arc<Cache>,
    key: EntryKey,
    status: StatusCode,
    headers: HeaderMap,
    ttl: Duration,
}

/// Passes a body through while copying it, then stores the copy.
struct Tee {
    inner: Body,
    buf: Option<BytesMut>,
    limit: usize,
    pending: Option<Pending>,
}

impl Tee {
    /// Stores the copy, once, if the whole body fit.
    fn finish(&mut self) {
        if let (Some(buf), Some(p)) = (self.buf.take(), self.pending.take()) {
            p.cache.insert(p.key, p.status, p.headers, buf.freeze(), p.ttl);
        }
    }
}

impl hyper::body::Body for Tee {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let frame = std::task::ready!(Pin::new(&mut this.inner).poll_frame(cx));
        match &frame {
            Some(Ok(f)) => match f.data_ref() {
                Some(data) => {
                    if let Some(buf) = &mut this.buf {
                        if buf.len() + data.len() > this.limit {
                            this.buf = None;
                        } else {
                            buf.extend_from_slice(data);
                        }
                    }
                }
                // Trailers: not stored.
                None => this.buf = None,
            },
            Some(Err(_)) => this.buf = None,
            None => this.finish(),
        }
        // Readers stop as soon as the body says it has ended, without
        // polling for the final `None`.
        if this.inner.is_end_stream() {
            this.finish();
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    fn cache(max_size_mb: u64, max_entry_kb: u64) -> Arc<Cache> {
        Arc::new(Cache::new(&CacheConfig {
            ttl_secs: 60,
            max_size_mb,
            max_entry_kb,
            cache_with_cookies: false,
        }))
    }

    fn get(path: &str) -> Request<()> {
        Request::get(path).body(()).unwrap()
    }

    async fn pass(cache: &Arc<Cache>, key: Key, res: Response<Body>) -> Bytes {
        let res = cache.store(key, &Method::GET, res);
        res.into_body().collect().await.unwrap().to_bytes()
    }

    fn ok(body: &str, headers: &[(&str, &str)]) -> Response<Body> {
        let mut res = Response::new(body::full(body.to_owned()));
        for (k, v) in headers {
            res.headers_mut()
                .append(HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        res
    }

    #[tokio::test]
    async fn stores_and_serves() {
        let c = cache(1, 64);
        let key = c.key(&get("/a"), "http", "h", "/a").unwrap();
        assert!(c.get(&key, &Method::GET).is_none());
        assert_eq!(pass(&c, key.clone(), ok("hello", &[])).await, "hello");
        let hit = c.get(&key, &Method::GET).unwrap();
        assert_eq!(hit.headers()[CACHE_STATUS], "HIT");
        assert_eq!(hit.headers()[header::AGE], "0");
        assert_eq!(hit.into_body().collect().await.unwrap().to_bytes(), "hello");
        // HEAD is answered from the GET entry, without a body.
        let head = c.get(&key, &Method::HEAD).unwrap();
        assert!(head.into_body().collect().await.unwrap().to_bytes().is_empty());
    }

    #[tokio::test]
    async fn respects_response_headers() {
        let c = cache(1, 64);
        for headers in [
            &[("set-cookie", "a=b")][..],
            &[("cache-control", "private")],
            &[("cache-control", "public, max-age=0")],
            &[("cache-control", "no-store")],
            &[("vary", "Cookie")],
        ] {
            let key = c.key(&get("/x"), "http", "h", "/x").unwrap();
            pass(&c, key.clone(), ok("x", headers)).await;
            assert!(c.get(&key, &Method::GET).is_none(), "{headers:?}");
        }
        let mut res = ok("x", &[]);
        *res.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        let key = c.key(&get("/e"), "http", "h", "/e").unwrap();
        pass(&c, key.clone(), res).await;
        assert!(c.get(&key, &Method::GET).is_none());
    }

    #[tokio::test]
    async fn scheme_is_part_of_the_key() {
        let c = cache(1, 64);
        let key = c.key(&get("/s"), "http", "h", "/s").unwrap();
        pass(&c, key, ok("http only", &[])).await;
        let https = c.key(&get("/s"), "https", "h", "/s").unwrap();
        assert!(c.get(&https, &Method::GET).is_none());
    }

    #[tokio::test]
    async fn cookies_can_be_allowed() {
        let c = Arc::new(Cache::new(&CacheConfig {
            ttl_secs: 60,
            max_size_mb: 1,
            max_entry_kb: 64,
            cache_with_cookies: true,
        }));
        let req = Request::get("/a").header("cookie", "s=1").body(()).unwrap();
        assert!(c.key(&req, "http", "h", "/a").is_some());
    }

    #[tokio::test]
    async fn varies_on_accept_encoding() {
        let c = cache(1, 64);
        let gz = Request::get("/v").header("accept-encoding", "gzip").body(()).unwrap();
        let key = c.key(&gz, "http", "h", "/v").unwrap();
        pass(&c, key, ok("gz", &[("vary", "Accept-Encoding")])).await;
        let key = c.key(&gz, "http", "h", "/v").unwrap();
        assert!(c.get(&key, &Method::GET).is_some());
        let plain = c.key(&get("/v"), "http", "h", "/v").unwrap();
        assert!(c.get(&plain, &Method::GET).is_none());
    }

    #[tokio::test]
    async fn bypasses_and_limits() {
        let c = cache(1, 1);
        let auth = Request::get("/a").header("authorization", "Basic x").body(()).unwrap();
        assert!(c.key(&auth, "http", "h", "/a").is_none());
        let post = Request::post("/a").body(()).unwrap();
        assert!(c.key(&post, "http", "h", "/a").is_none());
        let long = format!("/{}", "a".repeat(MAX_KEY_LEN));
        assert!(c.key(&get(&long), "http", "h", &long).is_none());
        let cookie = Request::get("/a").header("cookie", "s=1").body(()).unwrap();
        assert!(c.key(&cookie, "http", "h", "/a").is_none());
        let nocache = Request::get("/a").header("cache-control", "no-cache").body(()).unwrap();
        assert!(c.key(&nocache, "http", "h", "/a").is_none());

        // Bigger than max_entry_kb: passed through, not stored.
        let key = c.key(&get("/big"), "http", "h", "/big").unwrap();
        let big = "x".repeat(2000);
        assert_eq!(pass(&c, key.clone(), ok(&big, &[])).await.len(), 2000);
        assert!(c.get(&key, &Method::GET).is_none());
    }

    #[tokio::test]
    async fn evicts_oldest_when_full() {
        let c = cache(1, 1024);
        let chunk = "x".repeat(300 * 1024);
        for i in 0..5 {
            let path = format!("/{i}");
            let key = c.key(&get(&path), "http", "h", &path).unwrap();
            pass(&c, key, ok(&chunk, &[])).await;
        }
        let (entries, size) = c.usage();
        assert_eq!(entries, 3);
        assert!(size <= 1024 * 1024);
        assert!(c.get(&c.key(&get("/0"), "http", "h", "/0").unwrap(), &Method::GET).is_none());
        assert!(c.get(&c.key(&get("/4"), "http", "h", "/4").unwrap(), &Method::GET).is_some());
    }

    #[tokio::test]
    async fn expires() {
        let c = Arc::new(Cache::new(&CacheConfig {
            ttl_secs: 60,
            max_size_mb: 1,
            max_entry_kb: 64,
            cache_with_cookies: false,
        }));
        let key = c.key(&get("/t"), "http", "h", "/t").unwrap();
        pass(&c, key.clone(), ok("t", &[("cache-control", "max-age=1")])).await;
        assert!(c.get(&key, &Method::GET).is_some());
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert!(c.get(&key, &Method::GET).is_none());
        assert_eq!(c.usage(), (0, 0));
    }
}
