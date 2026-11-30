//! ACME integration without a CA: the HTTPS listener starts with a
//! placeholder certificate, challenge answers are served on plain HTTP, and
//! certificate files appearing in the cache are picked up on reload.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::Config;
use ngirx_core::Server;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;

#[derive(Debug)]
struct AnyCert;
impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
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

async fn served_cert(addr: SocketAddr) -> CertificateDer<'static> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("auto.test").unwrap(), tcp)
        .await
        .unwrap();
    tls.get_ref().1.peer_certificates().unwrap()[0].clone().into_owned()
}

async fn get(addr: SocketAddr, path: &str) -> (StatusCode, String) {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let req = Request::get(format!("http://{addr}{path}")).body(Empty::new()).unwrap();
    let res = client.request(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn config(cache: &Path, www: &Path) -> String {
    format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        [tls]
        listen = "127.0.0.1:0"
        [tls.acme]
        agree_tos = true
        # Nothing listens here: ordering fails and is retried later.
        directory = "https://127.0.0.1:1/directory"
        cache_dir = "{cache}"
        [[tls.cert]]
        domains = ["auto.test"]
        acme = true
        [[route]]
        root = "{www}"
        "#,
        cache = cache.display().to_string().replace('\\', "\\\\"),
        www = www.display().to_string().replace('\\', "\\\\"),
    )
}

#[tokio::test]
async fn placeholder_challenges_and_pickup() {
    let cache = tempfile::tempdir().unwrap();
    let www = tempfile::tempdir().unwrap();
    std::fs::write(www.path().join("index.html"), "site").unwrap();
    let cfg = Config::from_toml(&config(cache.path(), www.path())).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let http = server.local_addr().unwrap();
    let https = server.tls_local_addr().unwrap().unwrap();
    let challenges = server.acme_challenges();
    let reloader = server.reloader();
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    // HTTPS works right away with a self-signed stand-in.
    let placeholder = served_cert(https).await;

    // Challenge answers take precedence over routes on plain HTTP.
    challenges.insert("tok123".into(), "tok123.thumbprint".into());
    assert_eq!(
        get(http, "/.well-known/acme-challenge/tok123").await,
        (StatusCode::OK, "tok123.thumbprint".to_owned())
    );
    // Unknown tokens fall through to the normal routes (404 from disk here).
    assert_eq!(get(http, "/.well-known/acme-challenge/nope").await.0, StatusCode::NOT_FOUND);
    assert_eq!(get(http, "/").await, (StatusCode::OK, "site".to_owned()));

    // Certificate files appearing in the cache are used after a reload.
    let issued = rcgen::generate_simple_self_signed(vec!["auto.test".to_owned()]).unwrap();
    let dir = cache.path().join("127.0.0.1_1_directory").join("auto.test");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("privkey.pem"), issued.signing_key.serialize_pem()).unwrap();
    std::fs::write(dir.join("fullchain.pem"), issued.cert.pem()).unwrap();
    reloader.reload(&cfg).unwrap();
    let now = served_cert(https).await;
    assert_ne!(now, placeholder);
    assert_eq!(now, *issued.cert.der());
    let _ = stop.send(());
}
