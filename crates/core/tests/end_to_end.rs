//! Spins up a real upstream, a real NgirX server and talks HTTP to both.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

/// Upstream that echoes the request line and a few headers back as text.
async fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let h = |name: &str| {
                        req.headers()
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned()
                    };
                    let line = format!(
                        "{} {}\nhost={}\nxff={}\nxfh={}\nupgrade={}\n",
                        req.method(),
                        req.uri(),
                        h("host"),
                        h("x-forwarded-for"),
                        h("x-forwarded-host"),
                        h("upgrade"),
                    );
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let mut res = Response::new(Full::new(Bytes::from(format!(
                        "{line}body={}",
                        String::from_utf8_lossy(&body)
                    ))));
                    res.headers_mut().insert("x-upstream", "yes".parse().unwrap());
                    Ok::<_, Infallible>(res)
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await;
            });
        }
    });
    addr
}

async fn start_ngirx(config: &str) -> (SocketAddr, oneshot::Sender<()>) {
    let cfg = Config::from_toml(config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    (addr, tx)
}

async fn send(req: Request<Full<Bytes>>) -> (StatusCode, http::HeaderMap, String) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let res = client.request(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

fn get(addr: SocketAddr, host: &str, path: &str) -> Request<Full<Bytes>> {
    Request::get(format!("http://{addr}{path}")).header("host", host).body(Full::default()).unwrap()
}

#[tokio::test]
async fn proxies_and_serves_static_files() {
    let upstream = start_upstream().await;
    let www = tempfile::tempdir().unwrap();
    std::fs::write(www.path().join("index.html"), "hello from disk").unwrap();

    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [log]
        access_log = true

        [[route]]
        root = "{root}"

        [[route]]
        path = "/api"
        proxy = "http://{upstream}/v1"
        strip_prefix = true

        [[route]]
        host = "app.test"
        proxy = "http://{upstream}"
        preserve_host = true

        [[route]]
        host = "down.test"
        proxy = "http://127.0.0.1:1"
        "#,
        root = www.path().display().to_string().replace('\\', "\\\\"),
    );
    let (addr, stop) = start_ngirx(&config).await;

    // Static file on the catch-all route.
    let (status, headers, body) = send(get(addr, "site.test", "/")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "hello from disk");
    assert!(headers["server"].to_str().unwrap().starts_with("ngirx/"));

    // Proxy with prefix stripping, upstream base path and forwarded headers.
    let (status, headers, body) = send(get(addr, "site.test", "/api/users?id=7")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers["x-upstream"], "yes");
    assert!(body.starts_with("GET /v1/users?id=7\n"), "{body}");
    assert!(body.contains(&format!("host={upstream}\n")), "{body}");
    assert!(body.contains("xff=127.0.0.1\n"), "{body}");
    assert!(body.contains("xfh=site.test\n"), "{body}");

    // Host based route, original Host preserved, hop-by-hop header stripped,
    // request body forwarded.
    let req = Request::post(format!("http://{addr}/submit"))
        .header("host", "app.test")
        .header("upgrade", "websocket")
        .header("connection", "upgrade")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let (status, _, body) = send(req).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.starts_with("POST /submit\n"), "{body}");
    assert!(body.contains("host=app.test\n"), "{body}");
    assert!(body.contains("upgrade=\n"), "{body}");
    assert!(body.ends_with("body=payload"), "{body}");

    // Unreachable upstream -> 502.
    let (status, _, _) = send(get(addr, "down.test", "/")).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);

    let _ = stop.send(());
}

#[tokio::test]
async fn unmatched_host_returns_404() {
    let (addr, stop) = start_ngirx(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        host = "only.test"
        proxy = "http://127.0.0.1:1"
        "#,
    )
    .await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}/"))
        .header("host", "other.test")
        .body(Empty::new())
        .unwrap();
    let res = client.request(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let _ = stop.send(());
}
