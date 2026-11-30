//! HTTPS end to end: self-signed certificates generated at test time, SNI
//! certificate selection and ALPN negotiation of HTTP/2 vs HTTP/1.1.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::Server;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

struct Fixture {
    _dir: tempfile::TempDir,
    https: SocketAddr,
    http: SocketAddr,
    roots: Arc<RootCertStore>,
    /// Leaf certificates, by name: "a", "wild", "default".
    leaves: Vec<(&'static str, CertificateDer<'static>)>,
    _stop: oneshot::Sender<()>,
}

impl Fixture {
    fn leaf(&self, name: &str) -> &CertificateDer<'static> {
        &self.leaves.iter().find(|(n, _)| *n == name).unwrap().1
    }
}

fn write_cert(dir: &Path, name: &str, sans: &[&str]) -> CertificateDer<'static> {
    let ck = rcgen::generate_simple_self_signed(
        sans.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
    .unwrap();
    std::fs::write(dir.join(format!("{name}.pem")), ck.cert.pem()).unwrap();
    std::fs::write(dir.join(format!("{name}.key")), ck.signing_key.serialize_pem()).unwrap();
    ck.cert.der().clone()
}

/// Upstream that reports what it received.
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
                    let text = format!(
                        "{:?} {}\nhost={}\nproto={}\nxfh={}\n",
                        req.version(),
                        req.uri(),
                        h("host"),
                        h("x-forwarded-proto"),
                        h("x-forwarded-host"),
                    );
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(text))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

async fn start(http2: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let leaves = vec![
        ("a", write_cert(dir.path(), "a", &["a.test"])),
        ("wild", write_cert(dir.path(), "wild", &["*.wild.test"])),
        ("default", write_cert(dir.path(), "default", &["default.test"])),
    ];
    let mut roots = RootCertStore::empty();
    for (_, der) in &leaves {
        roots.add(der.clone()).unwrap();
    }
    let upstream = start_upstream().await;
    let p = |name: &str| dir.path().join(name).display().to_string().replace('\\', "\\\\");
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [tls]
        listen = "127.0.0.1:0"
        http2 = {http2}

        [[tls.cert]]
        domains = ["a.test"]
        cert = "{a_cert}"
        key = "{a_key}"

        [[tls.cert]]
        domains = ["*.wild.test"]
        cert = "{w_cert}"
        key = "{w_key}"

        [[tls.cert]]
        domains = ["default.test"]
        cert = "{d_cert}"
        key = "{d_key}"
        default = true

        [[route]]
        host = "a.test"
        proxy = "http://{upstream}"
        preserve_host = true

        [[route]]
        proxy = "http://{upstream}"
        "#,
        a_cert = p("a.pem"),
        a_key = p("a.key"),
        w_cert = p("wild.pem"),
        w_key = p("wild.key"),
        d_cert = p("default.pem"),
        d_key = p("default.key"),
    );
    let cfg = Config::from_toml(&config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let http = server.local_addr().unwrap();
    let https = server.tls_local_addr().unwrap().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    Fixture { _dir: dir, https, http, roots: Arc::new(roots), leaves, _stop: tx }
}

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

async fn connect(fx: &Fixture, sni: &str, alpn: &[&[u8]]) -> Tls {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(fx.roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(fx.https).await.unwrap();
    connector.connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp).await.unwrap()
}

fn peer_leaf(tls: &Tls) -> CertificateDer<'static> {
    tls.get_ref().1.peer_certificates().unwrap()[0].clone().into_owned()
}

/// Sends one GET over an established TLS stream using the negotiated protocol.
async fn get(tls: Tls, host: &str, path: &str) -> (StatusCode, Version, String) {
    let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
    let io = TokioIo::new(tls);
    let res = if h2 {
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), io).await.unwrap();
        tokio::spawn(conn);
        let req =
            Request::get(format!("https://{host}{path}")).body(Full::<Bytes>::default()).unwrap();
        sender.send_request(req).await.unwrap()
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(conn);
        let req = Request::get(path).header("host", host).body(Full::<Bytes>::default()).unwrap();
        sender.send_request(req).await.unwrap()
    };
    let status = res.status();
    let version = res.version();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, version, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn sni_selects_certificate() {
    let fx = start(true).await;

    let tls = connect(&fx, "a.test", &[b"http/1.1"]).await;
    assert_eq!(&peer_leaf(&tls), fx.leaf("a"));

    let tls = connect(&fx, "x.wild.test", &[b"http/1.1"]).await;
    assert_eq!(&peer_leaf(&tls), fx.leaf("wild"));

    let tls = connect(&fx, "default.test", &[b"http/1.1"]).await;
    assert_eq!(&peer_leaf(&tls), fx.leaf("default"));
}

#[tokio::test]
async fn unknown_sni_gets_default_certificate() {
    let fx = start(true).await;
    // No certificate lists "nope.test", so the server answers with the
    // default one. The client trusts it but rejects it for this name, which
    // shows a trusted certificate was served (not a handshake failure).
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(fx.roots.clone())
        .with_no_client_auth();
    let tcp = TcpStream::connect(fx.https).await.unwrap();
    let err = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("nope.test").unwrap(), tcp)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("NotValidForName") || msg.contains("not valid for name"), "{msg}");
}

#[tokio::test]
async fn negotiates_http2_and_http1() {
    let fx = start(true).await;

    let tls = connect(&fx, "a.test", &[b"h2", b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (status, version, body) = get(tls, "a.test", "/hello?x=1").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(version, Version::HTTP_2);
    // Upstream is always reached over HTTP/1.1; the h2 :authority becomes Host.
    assert!(body.starts_with("HTTP/1.1 /hello?x=1\n"), "{body}");
    assert!(body.contains("host=a.test\n"), "{body}");
    assert!(body.contains("proto=https\n"), "{body}");
    assert!(body.contains("xfh=a.test\n"), "{body}");

    let tls = connect(&fx, "x.wild.test", &[b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let (status, version, body) = get(tls, "x.wild.test", "/").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(version, Version::HTTP_11);
    assert!(body.contains("proto=https\n"), "{body}");
    assert!(body.contains("xfh=x.wild.test\n"), "{body}");

    // No ALPN at all: plain HTTP/1.1 over TLS.
    let tls = connect(&fx, "a.test", &[]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), None);
    let (status, version, _) = get(tls, "a.test", "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(version, Version::HTTP_11);

    // The plain listener still works and reports proto=http.
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let req = Request::get(format!("http://{}/", fx.http))
        .header("host", "plain.test")
        .body(Full::default())
        .unwrap();
    let res = client.request(req).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("proto=http\n"));
}

#[tokio::test]
async fn http2_can_be_disabled() {
    let fx = start(false).await;
    let tls = connect(&fx, "a.test", &[b"h2", b"http/1.1"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let (status, version, _) = get(tls, "a.test", "/").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(version, Version::HTTP_11);
}
