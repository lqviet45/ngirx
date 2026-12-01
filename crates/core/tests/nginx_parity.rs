//! nginx parity features: `https://` upstreams (verified and not), header
//! rules, `max_body_kb`, `status` routes, static `fallback` and certbot
//! webroot challenges next to `tls.redirect_http`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

struct Running {
    addr: SocketAddr,
    _stop: oneshot::Sender<()>,
}

async fn start(config: &str) -> Running {
    let cfg = Config::from_toml(config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    Running { addr, _stop: tx }
}

fn esc(p: &Path) -> String {
    p.display().to_string().replace('\\', "\\\\")
}

/// Writes a self-signed certificate for `127.0.0.1` and `localhost`.
fn write_cert(dir: &Path) -> (String, String) {
    let ck =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap();
    let (cert, key) = (dir.join("up.pem"), dir.join("up.key"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    (esc(&cert), esc(&key))
}

/// Upstream that reports the headers it received. With `tls`, it only
/// speaks HTTPS. Upgrade requests are accepted and echoed.
async fn start_upstream(tls: Option<&Path>) -> SocketAddr {
    let acceptor = tls.map(|dir| {
        let certs = ngirx_tls::load_certs(&dir.join("up.pem")).unwrap();
        let key = ngirx_tls::load_private_key(&dir.join("up.key")).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        TlsAcceptor::from(Arc::new(cfg))
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let scheme = if tls.is_some() { "https" } else { "http" };
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |mut req: Request<Incoming>| async move {
                    if req.headers().contains_key("upgrade") {
                        let on_upgrade = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let mut io = TokioIo::new(on_upgrade.await.unwrap());
                            io.write_all(format!("{scheme} ws\n").as_bytes()).await.unwrap();
                            let mut buf = [0u8; 64];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let res = Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("connection", "upgrade")
                            .header("upgrade", "websocket")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        return Ok::<_, Infallible>(res);
                    }
                    let mut text = format!("{scheme} {}\n", req.uri());
                    for name in [
                        "host",
                        "x-forwarded-for",
                        "x-forwarded-host",
                        "x-forwarded-port",
                        "x-forwarded-proto",
                        "x-real-ip",
                        "x-secret",
                    ] {
                        if let Some(v) = req.headers().get(name) {
                            text.push_str(&format!("{name}={}\n", v.to_str().unwrap()));
                        }
                    }
                    let body = req.into_body().collect().await.map(|b| b.to_bytes().len());
                    text.push_str(&format!("body={}\n", body.unwrap_or(0)));
                    let mut res = Response::new(Full::new(Bytes::from(text)));
                    res.headers_mut().insert("x-powered-by", "upstream".parse().unwrap());
                    Ok(res)
                });
                let builder = hyper::server::conn::http1::Builder::new();
                match acceptor {
                    Some(acceptor) => {
                        let Ok(tls) = acceptor.accept(stream).await else { return };
                        let _ =
                            builder.serve_connection(TokioIo::new(tls), svc).with_upgrades().await;
                    }
                    None => {
                        let _ = builder
                            .serve_connection(TokioIo::new(stream), svc)
                            .with_upgrades()
                            .await;
                    }
                }
            });
        }
    });
    addr
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> Response<String> {
    let client = Client::builder(TokioExecutor::new())
        .build_http::<http_body_util::combinators::BoxBody<Bytes, Infallible>>();
    let mut req = Request::builder().method(method).uri(format!("http://{addr}{path}"));
    req = req.header("host", host);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let body = match body {
        Some(b) => Full::new(Bytes::from(b)).boxed(),
        None => Empty::new().boxed(),
    };
    let res = client.request(req.body(body).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    let text = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned();
    Response::from_parts(parts, text)
}

async fn get(addr: SocketAddr, path: &str, host: &str) -> Response<String> {
    send(addr, "GET", path, host, &[], None).await
}

#[tokio::test]
async fn https_upstream_without_verification() {
    let dir = tempfile::tempdir().unwrap();
    write_cert(dir.path());
    let up = start_upstream(Some(dir.path())).await;
    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        host = "wso2.test"
        proxy = "https://{up}"
        upstream_tls_verify = false
        preserve_host = true
        request_headers = {{ "X-Real-IP" = "$remote_addr" }}

        [[route]]
        host = "strict.test"
        proxy = "https://{up}"
        "#
    ))
    .await;

    let res = get(ngirx.addr, "/carbon/admin?x=1", "wso2.test").await;
    assert_eq!(res.status(), StatusCode::OK, "{}", res.body());
    let body = res.body();
    assert!(body.starts_with("https /carbon/admin?x=1\n"), "{body}");
    assert!(body.contains("host=wso2.test\n"), "{body}");
    assert!(body.contains("x-real-ip=127.0.0.1\n"), "{body}");

    // Verification is on by default: a self-signed upstream is refused.
    let res = get(ngirx.addr, "/", "strict.test").await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);

    // WebSocket over TLS to the upstream.
    let mut s = TcpStream::connect(ngirx.addr).await.unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: wso2.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 1024];
    let mut got = String::new();
    while !got.contains("https ws\n") {
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed early: {got}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(got.starts_with("HTTP/1.1 101"), "{got}");
    s.write_all(b"ping").await.unwrap();
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping");
}

#[tokio::test]
async fn https_upstream_with_custom_ca() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, _) = write_cert(dir.path());
    let up = start_upstream(Some(dir.path())).await;
    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        proxy = "https://{up}"
        upstream_tls_ca = "{cert}"

        [route.health_check]
        path = "/healthz"
        interval_secs = 1
        "#
    ))
    .await;
    let res = get(ngirx.addr, "/a", "x.test").await;
    assert_eq!(res.status(), StatusCode::OK, "{}", res.body());
    assert!(res.body().starts_with("https /a\n"));
}

#[tokio::test]
async fn header_rules() {
    let up = start_upstream(None).await;
    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        host = "auth.test"
        proxy = "http://{up}"
        preserve_host = true
        response_headers = {{ "Strict-Transport-Security" = "max-age=31536000", "X-Powered-By" = "" }}

        [route.request_headers]
        "X-Forwarded-For" = "$remote_addr"
        "X-Forwarded-Host" = "$host"
        "X-Forwarded-Port" = "$server_port"
        "X-Secret" = ""

        [[route]]
        host = "auth.test"
        path = "/admin"
        status = 404
        response_headers = {{ "Strict-Transport-Security" = "max-age=31536000" }}

        [[route]]
        host = "down.test"
        proxy = "http://127.0.0.1:1"
        response_headers = {{ "X-Content-Type-Options" = "nosniff" }}
        "#
    ))
    .await;
    let port = ngirx.addr.port();

    let spoof =
        [("x-forwarded-for", "6.6.6.6"), ("x-forwarded-host", "evil.test"), ("x-secret", "1")];
    let res = send(ngirx.addr, "GET", "/realms/app", "auth.test:1234", &spoof, None).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.body();
    // Overwritten, never appended to what the client sent.
    assert!(body.contains("x-forwarded-for=127.0.0.1\n"), "{body}");
    assert!(body.contains("x-forwarded-host=auth.test\n"), "{body}");
    assert!(body.contains(&format!("x-forwarded-port={port}\n")), "{body}");
    assert!(body.contains("x-forwarded-proto=http\n"), "{body}");
    assert!(body.contains("host=auth.test:1234\n"), "{body}");
    assert!(!body.contains("x-secret"), "{body}");
    assert_eq!(res.headers()["strict-transport-security"], "max-age=31536000");
    assert!(!res.headers().contains_key("x-powered-by"));

    // `status` routes, also with response headers.
    for path in ["/admin", "/admin/console"] {
        let res = get(ngirx.addr, path, "auth.test").await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(res.headers()["strict-transport-security"], "max-age=31536000");
    }
    assert_eq!(get(ngirx.addr, "/administrator", "auth.test").await.status(), StatusCode::OK);

    // Error responses get the headers too (nginx's `always`).
    let res = get(ngirx.addr, "/", "down.test").await;
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn body_size_limit() {
    let up = start_upstream(None).await;
    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        proxy = "http://{up}"
        max_body_kb = 1
        max_fails = 1
        "#
    ))
    .await;

    let ok = send(ngirx.addr, "POST", "/", "x", &[], Some(vec![b'a'; 1024])).await;
    assert_eq!(ok.status(), StatusCode::OK);
    assert!(ok.body().contains("body=1024\n"));
    let big = send(ngirx.addr, "POST", "/", "x", &[], Some(vec![b'a'; 1025])).await;
    assert_eq!(big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Without Content-Length (chunked), the body is cut off while streaming.
    let client = Client::builder(TokioExecutor::new()).build_http::<StreamBody<
        futures_util::stream::Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>,
    >>();
    let chunks: Vec<Result<Frame<Bytes>, Infallible>> =
        (0..4).map(|_| Ok(Frame::data(Bytes::from(vec![b'b'; 512])))).collect();
    let req = Request::post(format!("http://{}/", ngirx.addr))
        .body(StreamBody::new(futures_util::stream::iter(chunks)))
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // The upstream was not marked down for it.
    let ok = send(ngirx.addr, "POST", "/", "x", &[], Some(vec![b'a'; 10])).await;
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn spa_fallback_and_certbot_webroot() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(www.join("assets")).unwrap();
    std::fs::write(www.join("index.html"), "spa index").unwrap();
    std::fs::write(www.join("assets/app.js"), "js").unwrap();
    let webroot = dir.path().join("certbot");
    std::fs::create_dir_all(webroot.join(".well-known/acme-challenge")).unwrap();
    std::fs::write(webroot.join(".well-known/acme-challenge/tok123"), "tok123.key").unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["app.test".to_owned()]).unwrap();
    std::fs::write(dir.path().join("c.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.path().join("c.key"), cert.signing_key.serialize_pem()).unwrap();

    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [tls]
        listen = "127.0.0.1:0"
        redirect_http = true

        [[tls.cert]]
        domains = ["app.test"]
        cert = "{c}"
        key = "{k}"

        [[route]]
        host = "app.test"
        root = "{www}"
        fallback = "/index.html"

        [[route]]
        host = "app.test"
        path = "/.well-known/acme-challenge"
        root = "{webroot}"
        "#,
        c = esc(&dir.path().join("c.pem")),
        k = esc(&dir.path().join("c.key")),
        www = esc(&www),
        webroot = esc(&webroot),
    ))
    .await;

    // Plain HTTP: everything redirects, except ACME challenges.
    let res = get(ngirx.addr, "/dashboard?tab=1", "app.test").await;
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert!(res.headers()["location"].to_str().unwrap().starts_with("https://app.test:"));
    let res = get(ngirx.addr, "/.well-known/acme-challenge/tok123", "app.test").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "tok123.key");
    let res = get(ngirx.addr, "/.well-known/acme-challenge/missing", "app.test").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    // SPA fallback, checked with a plain listener copy of the route (the
    // static handler is the same on both listeners).
    let spa = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        root = "{www}"
        fallback = "/index.html"
        "#,
        www = esc(&www),
    ))
    .await;
    let res = get(spa.addr, "/assets/app.js", "x").await;
    assert_eq!(res.body(), "js");
    for path in ["/", "/dashboard", "/users/42/edit"] {
        let res = get(spa.addr, path, "x").await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert_eq!(res.body(), "spa index", "{path}");
    }
    assert_eq!(send(spa.addr, "POST", "/x", "x", &[], None).await.status(), 405);
}

/// Keycloak sends large cookies during sign-in (nginx needed
/// `proxy_buffer_size 128k`); they pass through without tuning.
#[tokio::test]
async fn large_upstream_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let mut res = Response::new(Full::new(Bytes::from_static(b"ok")));
                    for i in 0..4 {
                        let value = format!("KC_{i}={}; Path=/; Secure", "x".repeat(40 * 1024));
                        res.headers_mut().append("set-cookie", value.parse().unwrap());
                    }
                    Ok::<_, Infallible>(res)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    let ngirx =
        start(&format!("[server]\nlisten = \"127.0.0.1:0\"\n[[route]]\nproxy = \"http://{up}\"\n"))
            .await;
    let cookie = format!("KEYCLOAK_IDENTITY={}", "y".repeat(16 * 1024));
    let res = send(ngirx.addr, "GET", "/", "x", &[("cookie", cookie.as_str())], None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers().get_all("set-cookie").iter().count(), 4);
}

/// Sends `path` verbatim (no client-side normalization) and returns the
/// status code.
async fn raw_status(addr: SocketAddr, path: &str) -> u16 {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    text.split(' ').nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn path_tricks_do_not_bypass_route_rules() {
    let up = start_upstream(None).await;
    let ngirx = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        proxy = "http://{up}"

        [[route]]
        path = "/admin"
        proxy = "http://{up}"
        access = ["deny all"]

        [[route]]
        path = "/private"
        proxy = "http://{up}"
        [route.basic_auth]
        users = ["u:$2y$04$Y5qHUSsgmqi9mwBLyEcp8O1KwYSGsJcVdp2XLd8yPFWq/RHDnGaQ."]

        [[route]]
        path = "/hidden"
        status = 404
        "#
    ))
    .await;
    let a = ngirx.addr;
    assert_eq!(raw_status(a, "/public").await, 200);
    for p in [
        "/admin/x",
        "/x/../admin/x",
        "/%61dmin/x",
        "//admin/x",
        "/x/%2e%2e/admin",
        "/.well-known/acme-challenge/../../admin/x",
        "/admin;jsessionid=1/x",
        "/x;y/../admin",
        "/./admin",
    ] {
        assert_eq!(raw_status(a, p).await, 403, "{p}");
    }
    for p in ["/private", "/a/../private/x", "/%70rivate"] {
        assert_eq!(raw_status(a, p).await, 401, "{p}");
    }
    assert_eq!(raw_status(a, "/a/../hidden").await, 404);
    for p in [
        "/../admin",
        "/admin%2fx",
        "/a%5c..",
        "/a%00",
        "/public/..;/admin/x",
        "/;x/admin/x",
        "/admin/.;/x",
    ] {
        assert_eq!(raw_status(a, p).await, 400, "{p}");
    }
}
