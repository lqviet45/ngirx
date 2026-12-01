//! End to end test for gRPC-style proxying: cleartext HTTP/2 from the
//! client (`server.h2c`), HTTP/2 to the upstream (`upstream_http2`), and
//! trailers passed back.

use std::convert::Infallible;
use std::net::SocketAddr;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, Version};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ngirx_config::Config;
use ngirx_core::Server;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

type FrameStream = futures_util::stream::Iter<std::vec::IntoIter<Result<Frame<Bytes>, Infallible>>>;

/// h2c upstream echoing what it saw, with `grpc-status` in the trailers.
async fn start_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let te = req.headers().get("te").cloned();
                    let version = req.version();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let text = format!(
                        "{version:?} te={} body={}",
                        te.as_ref().map_or("-", |v| v.to_str().unwrap()),
                        String::from_utf8_lossy(&body)
                    );
                    let mut trailers = HeaderMap::new();
                    trailers.insert("grpc-status", HeaderValue::from_static("0"));
                    let frames =
                        vec![Ok(Frame::data(Bytes::from(text))), Ok(Frame::trailers(trailers))];
                    let body: StreamBody<FrameStream> =
                        StreamBody::new(futures_util::stream::iter(frames));
                    let mut res = Response::new(body);
                    res.headers_mut()
                        .insert("content-type", HeaderValue::from_static("application/grpc"));
                    Ok::<_, Infallible>(res)
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn proxies_grpc_over_h2c_with_trailers() {
    let up = start_upstream().await;
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"
        h2c = true

        [[route]]
        proxy = "http://{up}"
        upstream_http2 = true
        "#
    );
    let cfg = Config::from_toml(&config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addr = server.local_addr().unwrap();
    let (_tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    // HTTP/2 client with prior knowledge.
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);
    let req = Request::post(format!("http://{addr}/pkg.Service/Method"))
        .version(Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(b"payload")))
        .unwrap();
    let res = send.send_request(req).await.unwrap();
    assert_eq!(res.version(), Version::HTTP_2);
    assert_eq!(res.headers()["content-type"], "application/grpc");
    let collected = res.into_body().collect().await.unwrap();
    assert_eq!(collected.trailers().unwrap()["grpc-status"], "0");
    assert_eq!(collected.to_bytes(), "HTTP/2.0 te=trailers body=payload");

    // Plain HTTP/1.1 still works on the same listener.
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<http_body_util::Empty<Bytes>>();
    let res = client
        .request(
            Request::get(format!("http://{addr}/x")).body(http_body_util::Empty::new()).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.version(), Version::HTTP_11);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert!(body.starts_with(b"HTTP/2.0 te=-"), "{body:?}");
}
