//! End to end test for `[route.cache]`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

/// Upstream counting requests; `/private` answers with `Cache-Control:
/// private`, everything else is cacheable.
async fn start_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    async move {
                        let mut res =
                            Response::new(Full::new(Bytes::from(format!("{} #{n}", req.uri()))));
                        if req.uri().path() == "/private" {
                            res.headers_mut().insert("cache-control", "private".parse().unwrap());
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

async fn get(addr: SocketAddr, path: &str, auth: bool) -> Response<Bytes> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let mut req = Request::get(format!("http://{addr}{path}"));
    if auth {
        req = req.header("authorization", "Bearer x");
    }
    let res = client.request(req.body(Empty::new()).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

#[tokio::test]
async fn caches_upstream_responses() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = start_upstream(hits.clone()).await;
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        proxy = "http://{up}"

        [route.cache]
        ttl_secs = 60
        "#
    );
    let cfg = Config::from_toml(&config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (_tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let res = get(addr, "/a?x=1", false).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache-status"], "MISS");
    assert_eq!(res.body(), "/a?x=1 #1");
    let res = get(addr, "/a?x=1", false).await;
    assert_eq!(res.headers()["x-cache-status"], "HIT");
    assert_eq!(res.body(), "/a?x=1 #1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Another query is another entry.
    assert_eq!(get(addr, "/a?x=2", false).await.body(), "/a?x=2 #2");

    // Requests with credentials bypass the cache.
    let res = get(addr, "/a?x=1", true).await;
    assert_eq!(res.headers()["x-cache-status"], "BYPASS");
    assert_eq!(res.body(), "/a?x=1 #3");

    // Private responses are not stored.
    get(addr, "/private", false).await;
    let res = get(addr, "/private", false).await;
    assert_eq!(res.headers()["x-cache-status"], "MISS");
    assert_eq!(hits.load(Ordering::SeqCst), 5);
}
