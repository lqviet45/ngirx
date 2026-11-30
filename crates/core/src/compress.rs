//! On-the-fly gzip / brotli response compression.
//!
//! Bodies are compressed as a stream (8 KiB chunks), so memory per response
//! is bounded by the encoder state, not by the response size. brotli runs
//! with a 256 KiB window to keep that state small.

use std::io;

use async_compression::tokio::bufread::{BrotliEncoder, GzipEncoder};
use async_compression::Level;
use futures_util::{future, TryStreamExt};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, BodyStream, StreamBody};
use hyper::body::Frame;
use ngirx_config::CompressionConfig;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::body::{Body, BoxError};

/// A content coding NgirX can produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Gzip,
    Brotli,
}

impl Encoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
        }
    }
}

/// brotli window, as log2 bytes. 18 = 256 KiB; the brotli default (22 = 4 MiB)
/// costs far more memory per response for little gain on web assets.
const BROTLI_WINDOW: i32 = 18;
const CHUNK: usize = 8 * 1024;

/// Picks the best encoding the client accepts (`Accept-Encoding`) among the
/// enabled ones. brotli is preferred over gzip at equal `q`.
pub fn negotiate(headers: &HeaderMap, cfg: &CompressionConfig) -> Option<Encoding> {
    if !cfg.enabled {
        return None;
    }
    let mut best: Option<(Encoding, f32)> = None;
    let mut wildcard_q: Option<f32> = None;
    let mut seen_br = false;
    let mut seen_gzip = false;
    for value in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let mut parts = item.split(';');
            let name = parts.next().unwrap_or("").trim();
            let q = parts
                .find_map(|p| {
                    let p = p.trim();
                    p.strip_prefix("q=").or_else(|| p.strip_prefix("Q="))
                })
                .and_then(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            let enc = if name.eq_ignore_ascii_case("br") {
                seen_br = true;
                cfg.brotli.then_some(Encoding::Brotli)
            } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                seen_gzip = true;
                cfg.gzip.then_some(Encoding::Gzip)
            } else {
                if name == "*" {
                    wildcard_q = Some(q);
                }
                None
            };
            if let Some(enc) = enc {
                consider(&mut best, enc, q);
            }
        }
    }
    // `*` covers codings not listed explicitly.
    if let Some(q) = wildcard_q {
        if cfg.brotli && !seen_br {
            consider(&mut best, Encoding::Brotli, q);
        }
        if cfg.gzip && !seen_gzip {
            consider(&mut best, Encoding::Gzip, q);
        }
    }
    best.map(|(enc, _)| enc)
}

fn consider(best: &mut Option<(Encoding, f32)>, enc: Encoding, q: f32) {
    if q <= 0.0 {
        return;
    }
    let better = match best {
        None => true,
        Some((cur, cur_q)) => q > *cur_q || (q == *cur_q && enc == Encoding::Brotli && *cur != enc),
    };
    if better {
        *best = Some((enc, q));
    }
}

/// Whether a response with this content type is worth compressing.
pub fn is_compressible(content_type: &str) -> bool {
    let ct = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    ct.starts_with("text/")
        || matches!(
            ct.as_str(),
            "application/javascript"
                | "application/x-javascript"
                | "application/json"
                | "application/ld+json"
                | "application/manifest+json"
                | "application/xml"
                | "application/rss+xml"
                | "application/atom+xml"
                | "application/xhtml+xml"
                | "application/wasm"
                | "application/x-font-ttf"
                | "font/ttf"
                | "font/otf"
                | "image/svg+xml"
                | "image/x-icon"
                | "image/vnd.microsoft.icon"
        )
        || ct.ends_with("+json")
        || ct.ends_with("+xml")
}

/// Compresses `res` with `encoding` when the response is eligible.
///
/// Every eligible response gets `Vary: Accept-Encoding`, also when the client
/// did not ask for compression, so shared caches keep the variants apart.
pub fn apply(
    mut res: Response<Body>,
    method: &Method,
    encoding: Option<Encoding>,
    cfg: &CompressionConfig,
) -> Response<Body> {
    if !cfg.enabled || !eligible(&res, method, cfg) {
        return res;
    }
    add_vary(res.headers_mut());
    let Some(encoding) = encoding else { return res };

    let headers = res.headers_mut();
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT_RANGES);
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding.as_str()));
    // The bytes differ from the identity representation, so a strong ETag
    // would be wrong; a weak one still works for revalidation.
    if let Some(etag) = headers.get(header::ETAG).and_then(|v| v.to_str().ok()) {
        if !etag.starts_with("W/") {
            if let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}")) {
                headers.insert(header::ETAG, weak);
            }
        }
    }

    let (parts, body) = res.into_parts();
    let data = BodyStream::new(body)
        .try_filter_map(|frame| future::ready(Ok(frame.into_data().ok())))
        .map_err(io::Error::other);
    let reader = StreamReader::new(data);
    let body = match encoding {
        Encoding::Gzip => {
            let level = Level::Precise(i32::try_from(cfg.gzip_level).unwrap_or(5));
            encode_stream(GzipEncoder::with_quality(reader, level))
        }
        Encoding::Brotli => {
            let params = async_compression::brotli::EncoderParams::default()
                .quality(Level::Precise(i32::try_from(cfg.brotli_quality).unwrap_or(4)))
                .window_size(BROTLI_WINDOW);
            encode_stream(BrotliEncoder::with_params(reader, params))
        }
    };
    Response::from_parts(parts, body)
}

fn encode_stream<R>(encoder: R) -> Body
where
    R: tokio::io::AsyncRead + Send + Sync + 'static,
{
    let stream = ReaderStream::with_capacity(encoder, CHUNK)
        .map_ok(Frame::data)
        .map_err(|e| Box::new(e) as BoxError);
    StreamBody::new(stream).boxed()
}

fn eligible(res: &Response<Body>, method: &Method, cfg: &CompressionConfig) -> bool {
    let status = res.status();
    if method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::PARTIAL_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return false;
    }
    let h = res.headers();
    if h.contains_key(header::CONTENT_ENCODING) || h.contains_key(header::CONTENT_RANGE) {
        return false;
    }
    if h.get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("no-transform"))
    {
        return false;
    }
    let Some(ct) = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if !is_compressible(ct) {
        return false;
    }
    match h.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) {
        Some(len) => len.parse::<u64>().is_ok_and(|len| len >= cfg.min_length),
        None => true,
    }
}

fn add_vary(headers: &mut HeaderMap) {
    let present = headers.get_all(header::VARY).iter().any(|v| {
        v.to_str().is_ok_and(|v| {
            v.split(',')
                .any(|t| t.trim() == "*" || t.trim().eq_ignore_ascii_case("accept-encoding"))
        })
    });
    if !present {
        headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body;

    fn cfg() -> CompressionConfig {
        CompressionConfig { enabled: true, min_length: 10, ..CompressionConfig::default() }
    }

    fn accept(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn negotiates_encoding() {
        let c = cfg();
        assert_eq!(negotiate(&accept("gzip, deflate, br"), &c), Some(Encoding::Brotli));
        assert_eq!(negotiate(&accept("gzip"), &c), Some(Encoding::Gzip));
        assert_eq!(negotiate(&accept("br;q=0.5, gzip;q=0.8"), &c), Some(Encoding::Gzip));
        assert_eq!(negotiate(&accept("br;q=0, gzip;q=0"), &c), None);
        assert_eq!(negotiate(&accept("identity"), &c), None);
        assert_eq!(negotiate(&accept("*"), &c), Some(Encoding::Brotli));
        assert_eq!(negotiate(&accept("br;q=0, *"), &c), Some(Encoding::Gzip));
        assert_eq!(negotiate(&HeaderMap::new(), &c), None);
        let no_br = CompressionConfig { brotli: false, ..c.clone() };
        assert_eq!(negotiate(&accept("br, gzip"), &no_br), Some(Encoding::Gzip));
        let off = CompressionConfig { enabled: false, ..c };
        assert_eq!(negotiate(&accept("gzip"), &off), None);
    }

    #[test]
    fn detects_compressible_types() {
        assert!(is_compressible("text/html; charset=utf-8"));
        assert!(is_compressible("application/json"));
        assert!(is_compressible("application/vnd.api+json"));
        assert!(is_compressible("image/svg+xml"));
        assert!(!is_compressible("image/png"));
        assert!(!is_compressible("application/octet-stream"));
    }

    fn response(ct: &str, body_text: &'static str) -> Response<Body> {
        let mut res = Response::new(body::full(body_text));
        res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
        res.headers_mut().insert(header::CONTENT_LENGTH, body_text.len().into());
        res.headers_mut().insert(header::ETAG, HeaderValue::from_static("\"abc\""));
        res
    }

    async fn collect(res: Response<Body>) -> Vec<u8> {
        res.into_body().collect().await.unwrap().to_bytes().to_vec()
    }

    #[tokio::test]
    async fn compresses_gzip_and_brotli_round_trip() {
        use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder};
        use tokio::io::AsyncReadExt;

        let text = "hello hello hello hello hello hello hello hello hello hello";
        for enc in [Encoding::Gzip, Encoding::Brotli] {
            let res = apply(response("text/plain", text), &Method::GET, Some(enc), &cfg());
            assert_eq!(res.headers()[header::CONTENT_ENCODING], enc.as_str());
            assert_eq!(res.headers()[header::VARY], "accept-encoding");
            assert_eq!(res.headers()[header::ETAG], "W/\"abc\"");
            assert!(!res.headers().contains_key(header::CONTENT_LENGTH));
            let compressed = collect(res).await;
            assert!(compressed.len() < text.len());
            let mut out = String::new();
            match enc {
                Encoding::Gzip => {
                    GzipDecoder::new(&compressed[..]).read_to_string(&mut out).await.unwrap()
                }
                Encoding::Brotli => {
                    BrotliDecoder::new(&compressed[..]).read_to_string(&mut out).await.unwrap()
                }
            };
            assert_eq!(out, text);
        }
    }

    #[tokio::test]
    async fn skips_ineligible_responses() {
        let c = cfg();
        let long = "0123456789abcdef";
        // Binary type.
        let res = apply(response("image/png", long), &Method::GET, Some(Encoding::Gzip), &c);
        assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!res.headers().contains_key(header::VARY));
        // Too small.
        let res = apply(response("text/plain", "tiny"), &Method::GET, Some(Encoding::Gzip), &c);
        assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
        // HEAD.
        let res = apply(response("text/plain", long), &Method::HEAD, Some(Encoding::Gzip), &c);
        assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
        // Already encoded upstream.
        let mut pre = response("text/plain", long);
        pre.headers_mut().insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let res = apply(pre, &Method::GET, Some(Encoding::Brotli), &c);
        assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
        // Client did not ask: untouched body, but Vary is set.
        let res = apply(response("text/plain", long), &Method::GET, None, &c);
        assert!(!res.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(res.headers()[header::VARY], "accept-encoding");
        assert_eq!(collect(res).await, long.as_bytes());
    }
}
