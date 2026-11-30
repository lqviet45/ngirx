//! Static file serving.
//!
//! Safety rules:
//! - the request path is percent-decoded, then any `..` segment, NUL byte
//!   or backslash is rejected;
//! - the resolved file is canonicalized and must stay inside the canonical
//!   root, so symlinks cannot escape it.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use futures_util::TryStreamExt;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use percent_encoding::percent_decode_str;
use tokio_util::io::ReaderStream;

use crate::body::{self, Body};

/// Serves `path` (already rewritten by the router) from `root`.
pub async fn serve(
    method: &Method,
    req_headers: &HeaderMap,
    root: &Path,
    index: &str,
    path: &str,
    query: Option<&str>,
) -> Response<Body> {
    if method != Method::GET && method != Method::HEAD {
        let mut res = body::status_response(StatusCode::METHOD_NOT_ALLOWED);
        res.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return res;
    }

    let Some(relative) = sanitize(path) else {
        return body::status_response(StatusCode::BAD_REQUEST);
    };

    // All filesystem work happens in one blocking task: tokio's async fs
    // helpers each hop to the blocking pool, which dominated the cost of
    // serving small files.
    let root = root.to_owned();
    let index = index.to_owned();
    let want_body = method != Method::HEAD;
    let dir_request = path.ends_with('/');
    let lookup = tokio::task::spawn_blocking(move || {
        open_file(&root, &relative, &index, dir_request, want_body)
    })
    .await
    .unwrap_or_else(|_| Err(Lookup::Error(ErrorKind::Other)));
    let opened = match lookup {
        Ok(o) => o,
        Err(Lookup::Error(kind)) => return io_error_response(kind),
        Err(Lookup::NotFound) => return body::status_response(StatusCode::NOT_FOUND),
        Err(Lookup::Directory) => {
            // `/docs` -> `/docs/` so relative links in the index resolve.
            let mut location = format!("{path}/");
            if let Some(q) = query {
                location.push('?');
                location.push_str(q);
            }
            let mut res = body::status_response(StatusCode::MOVED_PERMANENTLY);
            if let Ok(v) = HeaderValue::from_str(&location) {
                res.headers_mut().insert(header::LOCATION, v);
            }
            return res;
        }
    };
    let Opened { canonical, meta, content } = opened;

    let modified = meta.modified().ok().map(truncate_to_secs);
    if let (Some(modified), Some(since)) = (modified, if_modified_since(req_headers)) {
        if modified <= since {
            let mut res = Response::new(body::empty());
            *res.status_mut() = StatusCode::NOT_MODIFIED;
            set_last_modified(res.headers_mut(), modified);
            return res;
        }
    }

    let len = meta.len();
    let body = match content {
        Content::None => body::empty(),
        Content::Small(bytes) => body::full(bytes),
        Content::Stream(file) => {
            let stream = ReaderStream::with_capacity(tokio::fs::File::from_std(file), 64 * 1024)
                .map_ok(Frame::data)
                .map_err(|e| Box::new(e) as body::BoxError);
            StreamBody::new(stream).boxed()
        }
    };

    let mut res = Response::new(body);
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    headers.insert(header::CONTENT_TYPE, content_type(&canonical));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("none"));
    if let Some(modified) = modified {
        set_last_modified(headers, modified);
    }
    res
}

/// Files up to this size are read in the lookup task and sent in one frame.
const SMALL_FILE: u64 = 64 * 1024;

enum Content {
    None,
    Small(bytes::Bytes),
    Stream(std::fs::File),
}

struct Opened {
    canonical: PathBuf,
    meta: std::fs::Metadata,
    content: Content,
}

enum Lookup {
    Error(ErrorKind),
    NotFound,
    /// A directory was requested without a trailing slash; redirect.
    Directory,
}

/// Resolves, checks and opens the file for `relative` under `root`.
fn open_file(
    root: &Path,
    relative: &Path,
    index: &str,
    dir_request: bool,
    want_body: bool,
) -> Result<Opened, Lookup> {
    use std::io::Read;

    let mut target = root.join(relative);
    let meta = std::fs::metadata(&target).map_err(|e| Lookup::Error(e.kind()))?;
    if meta.is_dir() {
        if !dir_request {
            return Err(Lookup::Directory);
        }
        target.push(index);
    }

    // Resolve symlinks and make sure we are still inside root.
    let canonical_root = std::fs::canonicalize(root).map_err(|e| Lookup::Error(e.kind()))?;
    let canonical = std::fs::canonicalize(&target).map_err(|e| Lookup::Error(e.kind()))?;
    if !canonical.starts_with(&canonical_root) {
        return Err(Lookup::NotFound);
    }

    let mut file = std::fs::File::open(&canonical).map_err(|e| Lookup::Error(e.kind()))?;
    let meta = file.metadata().map_err(|e| Lookup::Error(e.kind()))?;
    if !meta.is_file() {
        return Err(Lookup::NotFound);
    }
    let content = if !want_body {
        Content::None
    } else if meta.len() <= SMALL_FILE {
        let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.read_to_end(&mut buf).map_err(|e| Lookup::Error(e.kind()))?;
        Content::Small(buf.into())
    } else {
        Content::Stream(file)
    };
    Ok(Opened { canonical, meta, content })
}

/// Turns a URL path into a safe relative filesystem path, or `None` if it
/// tries to escape the root.
pub fn sanitize(path: &str) -> Option<PathBuf> {
    let decoded = percent_decode_str(path).decode_utf8().ok()?;
    let mut out = PathBuf::new();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return None,
            s if s.contains('\0') || s.contains('\\') => return None,
            s => out.push(s),
        }
    }
    Some(out)
}

fn content_type(path: &Path) -> HeaderValue {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let value = if mime.type_() == mime_guess::mime::TEXT
        || mime.essence_str() == "application/javascript"
    {
        format!("{}; charset=utf-8", mime.essence_str())
    } else {
        mime.essence_str().to_owned()
    };
    HeaderValue::from_str(&value).unwrap_or(HeaderValue::from_static("application/octet-stream"))
}

fn io_error_response(kind: ErrorKind) -> Response<Body> {
    match kind {
        ErrorKind::NotFound | ErrorKind::NotADirectory => {
            body::status_response(StatusCode::NOT_FOUND)
        }
        ErrorKind::PermissionDenied => body::status_response(StatusCode::FORBIDDEN),
        _ => body::status_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn if_modified_since(headers: &HeaderMap) -> Option<SystemTime> {
    let v = headers.get(header::IF_MODIFIED_SINCE)?.to_str().ok()?;
    httpdate::parse_http_date(v).ok()
}

fn set_last_modified(headers: &mut HeaderMap, t: SystemTime) {
    if let Ok(v) = HeaderValue::from_str(&httpdate::fmt_http_date(t)) {
        headers.insert(header::LAST_MODIFIED, v);
    }
}

/// HTTP dates have one second resolution.
fn truncate_to_secs(t: SystemTime) -> SystemTime {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(d.as_secs()),
        Err(_) => t,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn sanitize_blocks_traversal() {
        assert_eq!(sanitize("/a/b.txt"), Some(PathBuf::from("a/b.txt")));
        assert_eq!(sanitize("/a/./b//c"), Some(PathBuf::from("a/b/c")));
        assert_eq!(sanitize("/"), Some(PathBuf::new()));
        assert_eq!(sanitize("/hello%20world.txt"), Some(PathBuf::from("hello world.txt")));
        assert_eq!(sanitize("/../etc/passwd"), None);
        assert_eq!(sanitize("/a/%2e%2e/%2e%2e/etc/passwd"), None);
        assert_eq!(sanitize("/a%2f..%2f..%2fetc"), None);
        assert_eq!(sanitize("/a%00b"), None);
        assert_eq!(sanitize("/a\\..\\b"), None);
    }

    async fn get(root: &Path, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let res = serve(&Method::GET, &HeaderMap::new(), root, "index.html", path, None).await;
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, headers, bytes)
    }

    #[tokio::test]
    async fn serves_files_and_index() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::create_dir(dir.path().join("docs")).unwrap();
        std::fs::write(dir.path().join("docs/app.css"), "body{}").unwrap();

        let (status, headers, body) = get(dir.path(), "/").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_TYPE], "text/html; charset=utf-8");
        assert_eq!(body, b"<h1>hi</h1>");
        assert!(headers.contains_key(header::LAST_MODIFIED));

        let (status, headers, _) = get(dir.path(), "/docs/app.css").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[header::CONTENT_LENGTH], "6");

        let (status, headers, _) = get(dir.path(), "/docs").await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(headers[header::LOCATION], "/docs/");

        assert_eq!(get(dir.path(), "/docs/").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(dir.path(), "/missing").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get(dir.path(), "/../x").await.0, StatusCode::BAD_REQUEST);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_cannot_escape_root() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "nope").unwrap();
        let root = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), root.path().join("link"))
            .unwrap();
        assert_eq!(get(root.path(), "/link").await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn conditional_get_and_head() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let (_, headers, _) = get(dir.path(), "/a.txt").await;

        let mut req = HeaderMap::new();
        req.insert(header::IF_MODIFIED_SINCE, headers[header::LAST_MODIFIED].clone());
        let res = serve(&Method::GET, &req, dir.path(), "index.html", "/a.txt", None).await;
        assert_eq!(res.status(), StatusCode::NOT_MODIFIED);

        let res =
            serve(&Method::HEAD, &HeaderMap::new(), dir.path(), "index.html", "/a.txt", None).await;
        assert_eq!(res.headers()[header::CONTENT_LENGTH], "5");
        assert!(res.into_body().collect().await.unwrap().to_bytes().is_empty());

        let res =
            serve(&Method::POST, &HeaderMap::new(), dir.path(), "index.html", "/a.txt", None).await;
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
}
