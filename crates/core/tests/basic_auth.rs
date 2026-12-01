//! End to end test for `[route.basic_auth]`.

use std::net::SocketAddr;

use base64::Engine as _;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::sync::oneshot;

async fn get(addr: SocketAddr, path: &str, auth: Option<&str>) -> Response<Bytes> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let mut req = Request::get(format!("http://{addr}{path}"));
    if let Some(user_pass) = auth {
        let token = base64::engine::general_purpose::STANDARD.encode(user_pass);
        req = req.header("authorization", format!("Basic {token}"));
    }
    let res = client.request(req.body(Empty::new()).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

/// Upstream answering with the `Authorization` header it got, or `none`.
async fn start_upstream() -> SocketAddr {
    use hyper::body::Incoming;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .map_or("none".to_owned(), |v| v.to_str().unwrap().to_owned());
                    Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Full::new(
                        Bytes::from(auth),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn protects_routes_with_basic_auth() {
    let up = start_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("admin")).unwrap();
    std::fs::write(dir.path().join("admin/index.html"), "secret page").unwrap();
    std::fs::write(dir.path().join("index.html"), "public page").unwrap();
    let alice = bcrypt::hash("wonderland", 4).unwrap();
    let bob = bcrypt::hash("builder", 4).unwrap();
    let htpasswd = dir.path().join("htpasswd");
    std::fs::write(&htpasswd, format!("# admins\nalice:{alice}\n")).unwrap();
    let d = dir.path().display().to_string().replace('\\', "\\\\");
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[route]]
        path = "/admin"
        root = "{d}"

        [route.basic_auth]
        realm = "Admin area"
        htpasswd = "{d}/htpasswd"
        users = ["bob:{bob}"]

        [[route.rewrite]]
        match = "^/admin/old$"
        to = "/admin/"
        redirect = 301

        [[route]]
        path = "/app"
        proxy = "http://{up}"

        [route.basic_auth]
        users = ["bob:{bob}"]

        [[route]]
        path = "/pass"
        proxy = "http://{up}"

        [route.basic_auth]
        users = ["bob:{bob}"]
        pass_credentials = true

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

    let res = get(addr, "/admin/", None).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(res.headers()["www-authenticate"], "Basic realm=\"Admin area\", charset=\"UTF-8\"");

    let res = get(addr, "/admin/", Some("alice:nope")).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    for user in ["alice:wonderland", "bob:builder"] {
        let res = get(addr, "/admin/", Some(user)).await;
        assert_eq!(res.status(), StatusCode::OK, "{user}");
        assert_eq!(res.body(), "secret page");
    }

    // Redirects run before the access check, like nginx.
    let res = get(addr, "/admin/old", None).await;
    assert_eq!(res.status(), StatusCode::MOVED_PERMANENTLY);

    // Credentials are not passed upstream unless asked for.
    let res = get(addr, "/app", Some("bob:builder")).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "none");
    let res = get(addr, "/pass", Some("bob:builder")).await;
    assert!(res.body().starts_with(b"Basic "));
    // Unknown users are refused like wrong passwords.
    let res = get(addr, "/app", Some("mallory:builder")).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Other routes are not affected.
    let res = get(addr, "/", None).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.body(), "public page");
}

#[test]
fn rejects_bad_htpasswd() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("htpasswd");
    let d = dir.path().display().to_string().replace('\\', "\\\\");
    let config =
        format!("[[route]]\nroot = \".\"\n[route.basic_auth]\nhtpasswd = \"{d}/htpasswd\"\n");
    let cfg = Config::from_toml(&config).unwrap();

    let err = |text: &str| {
        std::fs::write(&path, text).unwrap();
        ngirx_core::router::Router::new(&cfg).unwrap_err().to_string()
    };
    assert!(err("alice:$apr1$x$y\n").contains("not bcrypt"));
    assert!(err("alice\n").contains("user:hash"));
    assert!(err("# only a comment\n").contains("no users"));
    std::fs::remove_file(&path).unwrap();
    assert!(ngirx_core::router::Router::new(&cfg).unwrap_err().to_string().contains("htpasswd"));
}
