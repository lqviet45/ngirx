//! End to end tests for WebSocket / Upgrade proxying, response compression
//! and live config reload.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::server::{ReloadError, Reloader};
use ngirx_core::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

struct Running {
    addr: SocketAddr,
    tls_addr: Option<SocketAddr>,
    reloader: Reloader,
    _stop: oneshot::Sender<()>,
}

async fn start(config: &str) -> Running {
    let cfg = Config::from_toml(config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let tls_addr = server.tls_local_addr().map(Result::unwrap);
    let reloader = server.reloader();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    Running { addr, tls_addr, reloader, _stop: tx }
}

fn esc(p: &Path) -> String {
    p.display().to_string().replace('\\', "\\\\")
}

async fn get(addr: SocketAddr, path: &str, headers: &[(&str, &str)]) -> Response<Bytes> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let mut req = Request::get(format!("http://{addr}{path}"));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = client.request(req.body(Empty::new()).unwrap()).await.unwrap();
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

/// Upstream that accepts `Upgrade` requests and echoes raw bytes afterwards.
async fn start_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let proto = req.headers().get("upgrade").cloned();
                    let Some(proto) = proto else {
                        let settings = req.headers().contains_key("http2-settings");
                        let text = format!("plain {} settings={settings}", req.uri());
                        return Ok::<_, Infallible>(Response::new(
                            http_body_util::Full::new(Bytes::from(text)).boxed(),
                        ));
                    };
                    let path = req.uri().to_string();
                    let on_upgrade = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        let upgraded = on_upgrade.await.unwrap();
                        let mut io = TokioIo::new(upgraded);
                        // Greet with the request target, then echo.
                        io.write_all(format!("hello {path}\n").as_bytes()).await.unwrap();
                        let mut buf = [0u8; 1024];
                        loop {
                            let n = io.read(&mut buf).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            io.write_all(&buf[..n]).await.unwrap();
                        }
                    });
                    let mut res =
                        Response::new(http_body_util::Empty::new().map_err(|n| match n {}).boxed());
                    *res.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    res.headers_mut().insert("upgrade", proto);
                    res.headers_mut().insert("connection", "upgrade".parse().unwrap());
                    Ok(res)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

async fn read_head(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert_eq!(n, 1, "connection closed before end of headers: {head:?}");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

#[tokio::test]
async fn proxies_websocket_upgrade() {
    let upstream = start_echo_upstream().await;
    let s = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [[route]]
        path = "/ws"
        proxy = "http://{upstream}/base"
        "#
    ))
    .await;

    let mut stream = TcpStream::connect(s.addr).await.unwrap();
    stream
        .write_all(
            b"GET /ws/chat?room=1 HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("upgrade: websocket"), "{head}");
    assert!(lower.contains("connection: upgrade"), "{head}");

    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while !line.ends_with(b"\n") {
        stream.read_exact(&mut byte).await.unwrap();
        line.push(byte[0]);
    }
    assert_eq!(line, b"hello /base/ws/chat?room=1\n");

    for msg in [&b"ping"[..], b"second message"] {
        stream.write_all(msg).await.unwrap();
        let mut buf = vec![0u8; msg.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, msg);
    }

    // A normal request on the same route still works.
    let res = get(s.addr, "/ws/x", &[]).await;
    assert_eq!(res.body().as_ref(), b"plain /base/ws/x settings=false");

    // h2c upgrades are never forwarded (h2c smuggling): the upstream would
    // switch, but it only sees a plain request.
    let mut stream = TcpStream::connect(s.addr).await.unwrap();
    stream
        .write_all(
            b"GET /ws/pub HTTP/1.1\r\nHost: app.test\r\nConnection: Upgrade, HTTP2-Settings\r\n\
              Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAoAAAAAIAAAAA\r\n\r\n",
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let len: usize = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_owned))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(body, b"plain /base/ws/pub settings=false");
}

#[tokio::test]
async fn compresses_static_files() {
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder};

    let www = tempfile::tempdir().unwrap();
    let text = "compress me please ".repeat(200);
    std::fs::write(www.path().join("page.html"), &text).unwrap();
    std::fs::write(www.path().join("logo.png"), &text).unwrap();
    let s = start(&format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [compression]
        enabled = true
        [[route]]
        root = "{root}"
        "#,
        root = esc(www.path())
    ))
    .await;

    let res = get(s.addr, "/page.html", &[("accept-encoding", "gzip")]).await;
    assert_eq!(res.headers()["content-encoding"], "gzip");
    assert_eq!(res.headers()["vary"], "accept-encoding");
    assert!(res.body().len() < text.len() / 4);
    let mut out = String::new();
    GzipDecoder::new(&res.body()[..]).read_to_string(&mut out).await.unwrap();
    assert_eq!(out, text);

    let res = get(s.addr, "/page.html", &[("accept-encoding", "gzip, br")]).await;
    assert_eq!(res.headers()["content-encoding"], "br");
    let mut out = String::new();
    BrotliDecoder::new(&res.body()[..]).read_to_string(&mut out).await.unwrap();
    assert_eq!(out, text);

    // No Accept-Encoding: identity, with Content-Length.
    let res = get(s.addr, "/page.html", &[]).await;
    assert!(!res.headers().contains_key("content-encoding"));
    assert_eq!(res.headers()["content-length"], text.len().to_string());
    assert_eq!(res.body().len(), text.len());

    // Images are not compressed.
    let res = get(s.addr, "/logo.png", &[("accept-encoding", "gzip")]).await;
    assert!(!res.headers().contains_key("content-encoding"));
}

fn write_cert(dir: &Path, name: &str) -> rustls_pki_types::CertificateDer<'static> {
    let ck = rcgen::generate_simple_self_signed(vec!["reload.test".to_owned()]).unwrap();
    std::fs::write(dir.join(format!("{name}.pem")), ck.cert.pem()).unwrap();
    std::fs::write(dir.join(format!("{name}.key")), ck.signing_key.serialize_pem()).unwrap();
    ck.cert.der().clone()
}

async fn served_cert(addr: SocketAddr) -> rustls_pki_types::CertificateDer<'static> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    /// Accepts any certificate: the test only inspects which one was sent.
    #[derive(Debug)]
    struct AnyCert;
    impl ServerCertVerifier for AnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &[rustls_pki_types::CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("reload.test").unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].clone().into_owned()
}

#[tokio::test]
async fn reloads_routes_and_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one");
    let two = dir.path().join("two");
    std::fs::create_dir_all(&one).unwrap();
    std::fs::create_dir_all(&two).unwrap();
    std::fs::write(one.join("index.html"), "one").unwrap();
    std::fs::write(two.join("index.html"), "two").unwrap();
    let cert_a = write_cert(dir.path(), "a");
    let cert_b = write_cert(dir.path(), "b");

    let config = |root: &Path, cert: &str, extra: &str| {
        format!(
            r#"
            [server]
            listen = "127.0.0.1:0"
            [tls]
            listen = "127.0.0.1:0"
            [[tls.cert]]
            domains = ["reload.test"]
            cert = "{dir}/{cert}.pem"
            key = "{dir}/{cert}.key"
            [[route]]
            root = "{root}"
            {extra}
            "#,
            dir = esc(dir.path()),
            root = esc(root),
        )
    };
    let s = start(&config(&one, "a", "")).await;
    let tls_addr = s.tls_addr.unwrap();
    assert_eq!(get(s.addr, "/", &[]).await.body().as_ref(), b"one");
    assert_eq!(served_cert(tls_addr).await, cert_a);

    // Keep a connection open across the reload: its next request must see
    // the new routes.
    let stream = TcpStream::connect(s.addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let req = || Request::get("/").header("host", "x").body(Empty::<Bytes>::new()).unwrap();
    let body = sender.send_request(req()).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(body.to_bytes().as_ref(), b"one");

    s.reloader.reload(&Config::from_toml(&config(&two, "b", "")).unwrap()).unwrap();

    let body = sender.send_request(req()).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(body.to_bytes().as_ref(), b"two");
    assert_eq!(get(s.addr, "/", &[]).await.body().as_ref(), b"two");
    assert_eq!(served_cert(tls_addr).await, cert_b);

    // A broken certificate is refused and the running config stays.
    std::fs::write(dir.path().join("bad.pem"), "").unwrap();
    std::fs::write(dir.path().join("bad.key"), "").unwrap();
    let err = s.reloader.reload(&Config::from_toml(&config(&one, "bad", "")).unwrap()).unwrap_err();
    assert!(matches!(err, ReloadError::Tls(_)), "{err}");
    assert_eq!(get(s.addr, "/", &[]).await.body().as_ref(), b"two");
    assert_eq!(served_cert(tls_addr).await, cert_b);

    // Listen addresses cannot change without a restart.
    let moved = config(&one, "a", "").replacen("127.0.0.1:0", "127.0.0.1:1", 1);
    let err = s.reloader.reload(&Config::from_toml(&moved).unwrap()).unwrap_err();
    assert!(matches!(err, ReloadError::NeedsRestart(_)), "{err}");
    assert_eq!(get(s.addr, "/", &[]).await.body().as_ref(), b"two");
}
