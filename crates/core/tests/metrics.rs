//! The Prometheus endpoint, end to end.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::sync::oneshot;

async fn get(addr: SocketAddr, host: &str, path: &str) -> (StatusCode, String) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}{path}"))
        .header("host", host)
        .body(Empty::new())
        .unwrap();
    let res = client.request(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn exposes_request_and_upstream_metrics() {
    let www = tempfile::tempdir().unwrap();
    std::fs::write(www.path().join("index.html"), "hi").unwrap();
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let cfg = Config::from_toml(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [metrics]
        listen = "127.0.0.1:0"

        [[route]]
        host = "site.test"
        root = "{root}"

        [[route]]
        host = "api.test"
        proxy = "http://{dead}"
        "#,
        root = www.path().display().to_string().replace('\\', "\\\\"),
    ))
    .unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let metrics = server.metrics_local_addr().unwrap().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    assert_eq!(get(addr, "site.test", "/").await.0, StatusCode::OK);
    assert_eq!(get(addr, "site.test", "/").await.0, StatusCode::OK);
    assert_eq!(get(addr, "api.test", "/").await.0, StatusCode::BAD_GATEWAY);
    assert_eq!(get(addr, "nothing.test", "/").await.0, StatusCode::NOT_FOUND);

    let (status, text) = get(metrics, "localhost", "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let has = |line: &str| assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
    has(r#"ngirx_http_requests_total{route="site.test/",code="2xx"} 2"#);
    has(r#"ngirx_http_requests_total{route="api.test/",code="5xx"} 1"#);
    has(r#"ngirx_http_requests_total{route="-",code="4xx"} 1"#);
    has(r#"ngirx_http_request_duration_seconds_count{route="site.test/"} 2"#);
    has(&format!(r#"ngirx_upstream_up{{route="api.test/",upstream="http://{dead}/"}} 1"#));
    has(&format!(
        r#"ngirx_upstream_requests_total{{route="api.test/",upstream="http://{dead}/"}} 1"#
    ));
    has(&format!(
        r#"ngirx_upstream_failures_total{{route="api.test/",upstream="http://{dead}/"}} 1"#
    ));
    has(r#"ngirx_connections_accepted_total{listener="http"} 4"#);
    assert!(text.contains("ngirx_build_info{version="));

    // Other paths on the metrics listener are 404.
    assert_eq!(get(metrics, "localhost", "/").await.0, StatusCode::NOT_FOUND);
    let _ = stop.send(());
}
