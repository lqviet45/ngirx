//! Load balancing across several upstreams, passive failover and active
//! health checks, end to end.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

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

/// Upstream that answers `name` on every path, and on `/healthz` answers 200
/// or 503 depending on `healthy`.
async fn start_named(name: &'static str, healthy: Arc<AtomicBool>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let healthy = healthy.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let healthy = healthy.clone();
                    async move {
                        let mut res = Response::new(Full::new(Bytes::from_static(name.as_bytes())));
                        if req.uri().path() == "/healthz" && !healthy.load(Ordering::SeqCst) {
                            *res.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                        }
                        Ok::<_, Infallible>(res)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

/// An address nothing listens on (connection refused).
async fn dead_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    addr
}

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

async fn request(addr: SocketAddr, method: &str) -> (StatusCode, String) {
    // A fresh client per request, so each request is a separate connection.
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}/"))
        .body(Empty::new())
        .unwrap();
    let res = client.request(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn up() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(true))
}

#[tokio::test]
async fn round_robin_alternates() {
    let a = start_named("a", up()).await;
    let b = start_named("b", up()).await;
    let (addr, _stop) = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        upstreams = ["http://{a}", "http://{b}"]
        "#
    ))
    .await;
    let mut seen = Vec::new();
    for _ in 0..4 {
        let (status, body) = request(addr, "GET").await;
        assert_eq!(status, StatusCode::OK);
        seen.push(body);
    }
    assert_eq!(seen, ["a", "b", "a", "b"]);
}

#[tokio::test]
async fn dead_upstream_is_retried_then_skipped() {
    let a = start_named("a", up()).await;
    let dead = dead_addr().await;
    let (addr, _stop) = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        upstreams = ["http://{dead}", "http://{a}"]
        max_fails = 2
        fail_timeout_secs = 60
        "#
    ))
    .await;

    // GETs never see the dead upstream: they are replayed on the live one.
    for _ in 0..6 {
        let (status, body) = request(addr, "GET").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "a"));
    }
    // After two failures the dead upstream is out of rotation, so even
    // non-replayable requests go to the live one.
    for _ in 0..4 {
        let (status, body) = request(addr, "DELETE").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "a"));
    }
}

#[tokio::test]
async fn all_upstreams_down_returns_502() {
    let (d1, d2) = (dead_addr().await, dead_addr().await);
    let (addr, _stop) = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        upstreams = ["http://{d1}", "http://{d2}"]
        "#
    ))
    .await;
    let (status, _) = request(addr, "GET").await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn health_check_removes_and_restores_upstream() {
    let b_healthy = up();
    let a = start_named("a", up()).await;
    let b = start_named("b", b_healthy.clone()).await;
    let (addr, _stop) = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        upstreams = ["http://{a}", "http://{b}"]
        [route.health_check]
        path = "/healthz"
        interval_secs = 1
        timeout_secs = 1
        unhealthy_threshold = 1
        healthy_threshold = 1
        "#
    ))
    .await;

    let bodies = |n| async move {
        let mut v = Vec::new();
        for _ in 0..n {
            v.push(request(addr, "GET").await.1);
        }
        v
    };
    assert!(bodies(4).await.contains(&"b".to_owned()));

    b_healthy.store(false, Ordering::SeqCst);
    wait_until(|| async { !bodies(4).await.contains(&"b".to_owned()) }).await;

    b_healthy.store(true, Ordering::SeqCst);
    wait_until(|| async { bodies(4).await.contains(&"b".to_owned()) }).await;
}

async fn wait_until<F, Fut>(mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..50 {
        if cond().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition not reached within 5s");
}
