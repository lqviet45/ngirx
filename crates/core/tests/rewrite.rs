//! End to end tests for rewrite rules, redirect routes and the HTTP to
//! HTTPS redirect.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn start(config: &str) -> (SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::from_toml(config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    (addr, tx)
}

/// Upstream answering with the request target it received.
async fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                        req.uri().to_string(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

async fn get(addr: SocketAddr, host: &str, path: &str) -> Response<Bytes> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}{path}"))
        .header("host", host)
        .body(Empty::new())
        .unwrap();
    let res = client.request(req).await.unwrap();
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

fn location(res: &Response<Bytes>) -> &str {
    res.headers()["location"].to_str().unwrap()
}

#[tokio::test]
async fn rewrites_and_redirects() {
    let up = start_upstream().await;
    let www = tempfile::tempdir().unwrap();
    std::fs::write(www.path().join("index.html"), "spa").unwrap();
    std::fs::create_dir(www.path().join("docs")).unwrap();
    std::fs::write(www.path().join("docs/v2.html"), "docs v2").unwrap();
    let root = www.path().display().to_string().replace('\\', "\\\\");
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        host = "old.test"
        redirect = "https://new.test$request_uri"

        [[route]]
        host = "tmp.test"
        redirect = "/elsewhere?from=$host"
        redirect_code = 307

        [[route]]
        path = "/api"
        proxy = "http://{up}"
        strip_prefix = true

        [[route.rewrite]]
        match = "^/api/v1/(.*)$"
        to = "/v2/$1?compat=1"

        [[route.rewrite]]
        match = "^/api/legacy(/.*)?$"
        to = "/api/v2$1"
        redirect = 308

        [[route]]
        root = "{root}"

        [[route.rewrite]]
        match = "^/docs/latest$"
        to = "/docs/v2.html"

        [[route.rewrite]]
        match = "^/blog/(?P<slug>[a-z-]+)$"
        to = "https://blog.test/posts/${{slug}}"
        "#
    );
    let (addr, _stop) = start(&config).await;

    // Redirect routes, with variables.
    let res = get(addr, "old.test", "/a/b?x=1").await;
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(location(&res), "https://new.test/a/b?x=1");
    let res = get(addr, "tmp.test", "/").await;
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(location(&res), "/elsewhere?from=tmp.test");

    // Internal rewrite on a proxy route: the rewritten path is sent as is
    // (no strip_prefix) and the queries are merged.
    let res = get(addr, "any.test", "/api/v1/users?page=2").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "/v2/users?compat=1&page=2");
    // Paths no rule matches still get strip_prefix.
    let res = get(addr, "any.test", "/api/v2/users").await;
    assert_eq!(res.body(), "/v2/users");

    // A redirect rule.
    let res = get(addr, "any.test", "/api/legacy/x?q=1").await;
    assert_eq!(res.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(location(&res), "/api/v2/x?q=1");

    // Internal rewrite on a static route, and an absolute URL redirect.
    let res = get(addr, "any.test", "/docs/latest").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "docs v2");
    let res = get(addr, "any.test", "/blog/hello-world").await;
    assert_eq!(res.status(), StatusCode::FOUND);
    assert_eq!(location(&res), "https://blog.test/posts/hello-world");
    let res = get(addr, "any.test", "/blog/Not_Matching").await;
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn redirects_http_to_https() {
    let dir = tempfile::tempdir().unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["secure.test".to_owned()]).unwrap();
    std::fs::write(dir.path().join("c.pem"), ck.cert.pem()).unwrap();
    std::fs::write(dir.path().join("c.key"), ck.signing_key.serialize_pem()).unwrap();
    let d = dir.path().display().to_string().replace('\\', "\\\\");
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [tls]
        listen = "127.0.0.1:0"
        redirect_http = true

        [[tls.cert]]
        domains = ["secure.test"]
        cert = "{d}/c.pem"
        key = "{d}/c.key"

        [[route]]
        root = "{d}"
        "#
    );
    let (addr, _stop) = start(&config).await;

    let res = get(addr, "Secure.test:8080", "/a?b=1").await;
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);
    // The HTTPS port is not 443 here, so it is part of the URL.
    let loc = location(&res);
    let port = loc.strip_prefix("https://secure.test:").unwrap().strip_suffix("/a?b=1").unwrap();
    assert!(port.parse::<u16>().unwrap() > 0, "{loc}");

    // redirect_port overrides the bound port (e.g. behind `-p 443:8443`).
    let config =
        config.replace("redirect_http = true", "redirect_http = true\nredirect_port = 443");
    let (addr, _stop2) = start(&config).await;
    let res = get(addr, "secure.test", "/a?b=1").await;
    assert_eq!(location(&res), "https://secure.test/a?b=1");
}
