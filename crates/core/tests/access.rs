//! End to end test for per-route IP `access` rules.

use std::net::SocketAddr;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Empty;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::sync::oneshot;

async fn status(addr: SocketAddr, path: &str) -> StatusCode {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}{path}")).body(Empty::new()).unwrap();
    client.request(req).await.unwrap().status()
}

#[tokio::test]
async fn allows_and_denies_by_client_ip() {
    let dir = tempfile::tempdir().unwrap();
    for d in ["open", "local", "office", "blocked"] {
        std::fs::create_dir(dir.path().join(d)).unwrap();
        std::fs::write(dir.path().join(d).join("index.html"), d).unwrap();
    }
    let d = dir.path().display().to_string().replace('\\', "\\\\");
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        path = "/local"
        root = "{d}"
        access = ["allow 127.0.0.0/8", "allow ::1", "deny all"]

        [[route]]
        path = "/office"
        root = "{d}"
        access = ["allow 10.0.0.0/8", "deny all"]

        [[route.rewrite]]
        match = "^/office/old$"
        to = "/office/"
        redirect = 302

        [[route]]
        path = "/blocked"
        root = "{d}"
        access = ["deny 127.0.0.1"]

        [[route]]
        root = "{d}"
        "#
    );
    let cfg = Config::from_toml(&config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (_tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    assert_eq!(status(addr, "/local/").await, StatusCode::OK);
    assert_eq!(status(addr, "/office/").await, StatusCode::FORBIDDEN);
    // Redirects run before access rules, like nginx.
    assert_eq!(status(addr, "/office/old").await, StatusCode::FOUND);
    assert_eq!(status(addr, "/blocked/").await, StatusCode::FORBIDDEN);
    assert_eq!(status(addr, "/open/").await, StatusCode::OK);
}
