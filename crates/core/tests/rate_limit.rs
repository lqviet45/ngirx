//! Per-route rate limiting, end to end.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::sync::oneshot;

async fn get(addr: SocketAddr, path: &str) -> (StatusCode, Option<String>) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}{path}")).body(Empty::new()).unwrap();
    let res = client.request(req).await.unwrap();
    let retry_after = res.headers().get("retry-after").map(|v| v.to_str().unwrap().to_owned());
    (res.status(), retry_after)
}

#[tokio::test]
async fn limits_requests_per_client_and_route() {
    let www = tempfile::tempdir().unwrap();
    std::fs::write(www.path().join("index.html"), "hi").unwrap();
    let root = www.path().display().to_string().replace('\\', "\\\\");
    let cfg = Config::from_toml(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        path = "/login"
        root = "{root}"
        strip_prefix = true
        [route.rate_limit]
        requests_per_second = 0.5
        burst = 2

        [[route]]
        root = "{root}"
        "#
    ))
    .unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    assert_eq!(get(addr, "/login").await, (StatusCode::OK, None));
    assert_eq!(get(addr, "/login/").await, (StatusCode::OK, None));
    let (status, retry_after) = get(addr, "/login").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(retry_after.as_deref(), Some("2"));

    // Routes without a limit are not affected.
    for _ in 0..5 {
        assert_eq!(get(addr, "/").await.0, StatusCode::OK);
    }
    let _ = stop.send(());
}
