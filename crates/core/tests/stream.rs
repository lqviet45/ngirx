//! End to end tests for `[[stream]]` TCP and UDP forwarding.

use std::net::SocketAddr;
use std::time::Duration;

use ngirx_config::Config;
use ngirx_core::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

/// TCP upstream that greets, then echoes.
async fn tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                s.write_all(b"hi ").await.unwrap();
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => s.write_all(&buf[..n]).await.unwrap(),
                    }
                }
            });
        }
    });
    addr
}

/// UDP upstream that answers every datagram with "echo:" + payload.
async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = s.recv_from(&mut buf).await.unwrap();
            let mut reply = b"echo:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            s.send_to(&reply, from).await.unwrap();
        }
    });
    addr
}

async fn start(config: &str) -> (Vec<SocketAddr>, oneshot::Sender<()>) {
    let cfg = Config::from_toml(config).unwrap();
    let server = Server::bind(&cfg).await.unwrap();
    let addrs = server.stream_local_addrs().into_iter().map(Result::unwrap).collect();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));
    (addrs, tx)
}

#[tokio::test]
async fn forwards_tcp_and_udp() {
    let tcp_up = tcp_echo().await;
    let udp_up = udp_echo().await;
    let config = format!(
        r#"
        [server]
        listen = "127.0.0.1:0"

        [[stream]]
        listen = "127.0.0.1:0"
        # The first upstream refuses connections; the next one is used.
        upstreams = ["127.0.0.1:1", "{tcp_up}"]

        [[stream]]
        listen = "127.0.0.1:0"
        protocol = "udp"
        upstreams = ["{udp_up}"]

        [[stream]]
        listen = "127.0.0.1:0"
        upstreams = ["{tcp_up}"]
        access = ["deny all"]

        [[stream]]
        listen = "127.0.0.1:0"
        upstreams = ["{tcp_up}"]
        max_connections = 1
        "#
    );
    let (addrs, _stop) = start(&config).await;

    for _ in 0..2 {
        let mut c = TcpStream::connect(addrs[0]).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 7];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi ping");
    }

    let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    c.connect(addrs[1]).await.unwrap();
    for msg in ["one", "two"] {
        c.send(msg.as_bytes()).await.unwrap();
        let mut buf = [0u8; 64];
        let n =
            tokio::time::timeout(Duration::from_secs(5), c.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], format!("echo:{msg}").as_bytes());
    }

    // Beyond max_connections, new connections are closed.
    let mut first = TcpStream::connect(addrs[3]).await.unwrap();
    let mut buf = [0u8; 3];
    first.read_exact(&mut buf).await.unwrap();
    let mut second = TcpStream::connect(addrs[3]).await.unwrap();
    let mut rest = Vec::new();
    let r =
        tokio::time::timeout(Duration::from_secs(5), second.read_to_end(&mut rest)).await.unwrap();
    assert!(r.is_err() || rest.is_empty());
    drop(first);

    // Denied clients are disconnected without data.
    let mut c = TcpStream::connect(addrs[2]).await.unwrap();
    let mut buf = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut buf)).await.unwrap();
    assert!(n.is_err() || buf.is_empty());
}

#[test]
fn rejects_bad_streams() {
    let err = |s: &str| {
        Config::from_toml(&format!("[[stream]]\nlisten = \"127.0.0.1:9\"\n{s}\n"))
            .unwrap_err()
            .to_string()
    };
    assert!(err("upstreams = []").contains("at least one"));
    assert!(err("upstreams = [\"http://a:1\"]").contains("host:port"));
    assert!(err("upstreams = [\"a\"]").contains("host:port"));
    assert!(err("upstreams = [\"a:1\"]\naccess = [\"allow x\"]").contains("not an IP"));
    assert!(err("upstreams = [\"a:1\"]\nmax_datagram_bytes = 100").contains("max_datagram_bytes"));
    assert!(err("upstreams = [\"a:1\"]\nmax_connections = 0").contains("max_connections"));
    // Streams alone are a valid config.
    assert!(
        Config::from_toml("[[stream]]\nlisten = \"127.0.0.1:9\"\nupstreams = [\"a:1\"]\n").is_ok()
    );
}
