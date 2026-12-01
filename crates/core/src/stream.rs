//! Plain TCP and UDP forwarding (`[[stream]]`), like nginx's `stream`
//! module: no HTTP parsing, bytes are copied as they come.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ngirx_config::{AccessRules, StreamConfig};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{lookup_host, TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Largest UDP datagram handled (the IPv4/IPv6 payload limit).
const MAX_DATAGRAM: usize = 65_535;

/// Settings shared by a stream's connections.
#[derive(Debug)]
struct Target {
    upstreams: Vec<String>,
    next: AtomicUsize,
    access: AccessRules,
    connect_timeout: Duration,
    idle_timeout: Duration,
    max_sessions: usize,
    /// TCP: open connection slots.
    connections: Arc<Semaphore>,
    max_datagram: usize,
    /// UDP: upstream addresses, resolved once at startup so a slow DNS
    /// lookup never stalls the receive loop.
    udp_addrs: Vec<SocketAddr>,
}

impl Target {
    fn new(cfg: &StreamConfig) -> Self {
        Self {
            upstreams: cfg.upstreams.clone(),
            next: AtomicUsize::new(0),
            // Validated when the config was loaded.
            access: AccessRules::parse(&cfg.access).unwrap_or_default(),
            connect_timeout: cfg.connect_timeout(),
            idle_timeout: cfg.idle_timeout(),
            max_sessions: cfg.max_sessions,
            connections: Arc::new(Semaphore::new(cfg.max_connections)),
            max_datagram: cfg.max_datagram_bytes,
            udp_addrs: Vec::new(),
        }
    }

    /// Upstreams in the order to try, starting with the next in turn.
    fn order(&self) -> impl Iterator<Item = &str> {
        let n = self.upstreams.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
        (0..n).map(move |i| self.upstreams[(start + i) % n].as_str())
    }
}

/// A bound `[[stream]]` listener.
pub struct StreamListener(Bound);

enum Bound {
    Tcp(TcpListener, Arc<Target>),
    Udp(Arc<UdpSocket>, Arc<Target>),
}

impl StreamListener {
    pub async fn bind(cfg: &StreamConfig) -> io::Result<Self> {
        let mut target = Target::new(cfg);
        if cfg.protocol == ngirx_config::StreamProtocol::Udp {
            for upstream in &cfg.upstreams {
                match lookup_host(upstream.as_str()).await?.next() {
                    Some(addr) => target.udp_addrs.push(addr),
                    None => {
                        return Err(io::Error::other(format!("{upstream} has no address")));
                    }
                }
            }
        }
        let target = Arc::new(target);
        Ok(Self(match cfg.protocol {
            ngirx_config::StreamProtocol::Tcp => {
                Bound::Tcp(TcpListener::bind(cfg.listen).await?, target)
            }
            ngirx_config::StreamProtocol::Udp => {
                Bound::Udp(Arc::new(UdpSocket::bind(cfg.listen).await?), target)
            }
        }))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.0 {
            Bound::Tcp(l, _) => l.local_addr(),
            Bound::Udp(s, _) => s.local_addr(),
        }
    }

    /// Serves until `stop` fires; connections are spawned on `tasks`.
    pub async fn serve(self, tasks: TaskTracker, stop: CancellationToken) {
        match self.0 {
            Bound::Tcp(listener, target) => serve_tcp(listener, target, tasks, stop).await,
            Bound::Udp(socket, target) => serve_udp(socket, target, tasks, stop).await,
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    target: Arc<Target>,
    tasks: TaskTracker,
    stop: CancellationToken,
) {
    let local = listener.local_addr().ok();
    loop {
        let (client, remote) = tokio::select! {
            res = listener.accept() => match res {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "stream accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = stop.cancelled() => return,
        };
        if !target.access.allows(remote.ip()) {
            tracing::info!(target: "ngirx::access", %remote, stream = ?local, "stream connection denied");
            continue;
        }
        let Ok(slot) = target.connections.clone().try_acquire_owned() else {
            tracing::warn!(%remote, stream = ?local, "stream connection limit reached, closing");
            continue;
        };
        let _ = client.set_nodelay(true);
        let target = target.clone();
        let stop = stop.clone();
        tasks.spawn(async move {
            let _slot = slot;
            let Some((upstream, addr)) = connect(&target).await else {
                tracing::warn!(%remote, "no stream upstream reachable");
                return;
            };
            let _ = upstream.set_nodelay(true);
            tokio::select! {
                res = copy_with_idle(client, upstream, target.idle_timeout) => {
                    let (up, down) = res;
                    tracing::info!(
                        target: "ngirx::access",
                        %remote, upstream = %addr, bytes_sent = up, bytes_received = down,
                        "stream connection closed"
                    );
                }
                () = stop.cancelled() => {}
            }
        });
    }
}

/// Connects to the first reachable upstream, in round robin order.
async fn connect(target: &Target) -> Option<(TcpStream, SocketAddr)> {
    for upstream in target.order() {
        let attempt = async {
            for addr in lookup_host(upstream).await? {
                if let Ok(s) = TcpStream::connect(addr).await {
                    return Ok((s, addr));
                }
            }
            Err(io::Error::other("no address connected"))
        };
        match tokio::time::timeout(target.connect_timeout, attempt).await {
            Ok(Ok(found)) => return Some(found),
            Ok(Err(e)) => tracing::debug!(upstream, error = %e, "stream upstream failed"),
            Err(_) => tracing::debug!(upstream, "stream upstream connect timed out"),
        }
    }
    None
}

/// Copies both ways until both sides are done or nothing moves for
/// `idle`. Returns the bytes sent to and received from the upstream.
async fn copy_with_idle<A, B>(a: A, b: B, idle: Duration) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Send + 'static,
    B: AsyncRead + AsyncWrite + Send + 'static,
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let last = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let up = pump(ar, bw, last.clone());
    let down = pump(br, aw, last.clone());
    tokio::pin!(up, down);
    let (mut sent, mut received) = (None, None);
    while sent.is_none() || received.is_none() {
        let deadline = *last.lock().unwrap_or_else(|p| p.into_inner()) + idle;
        tokio::select! {
            n = &mut up, if sent.is_none() => sent = Some(n),
            n = &mut down, if received.is_none() => received = Some(n),
            () = tokio::time::sleep_until(deadline) => {
                if *last.lock().unwrap_or_else(|p| p.into_inner()) + idle <= tokio::time::Instant::now() {
                    break;
                }
            }
        }
    }
    (sent.unwrap_or(0), received.unwrap_or(0))
}

/// Copies `r` to `w`, updating `last` on every chunk, then closes `w`'s
/// write side. Returns the bytes copied.
async fn pump<R, W>(mut r: R, mut w: W, last: Arc<Mutex<tokio::time::Instant>>) -> u64
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0;
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
        total += n as u64;
        *last.lock().unwrap_or_else(|p| p.into_inner()) = tokio::time::Instant::now();
    }
    let _ = w.shutdown().await;
    total
}

/// One UDP client: a socket connected to the upstream.
struct Session {
    upstream: Arc<UdpSocket>,
    last: Mutex<tokio::time::Instant>,
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    target: Arc<Target>,
    tasks: TaskTracker,
    stop: CancellationToken,
) {
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<Session>>>> = Arc::default();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, client) = tokio::select! {
            res = socket.recv_from(&mut buf) => match res {
                Ok(r) => r,
                Err(e) => {
                    // E.g. ICMP port unreachable reported on some systems.
                    tracing::debug!(error = %e, "udp receive failed");
                    continue;
                }
            },
            () = stop.cancelled() => return,
        };
        if !target.access.allows(client.ip()) {
            continue;
        }
        let existing = sessions.lock().unwrap_or_else(|p| p.into_inner()).get(&client).cloned();
        let session = match existing {
            Some(s) => s,
            None => {
                if sessions.lock().unwrap_or_else(|p| p.into_inner()).len() >= target.max_sessions {
                    tracing::warn!(%client, "udp session limit reached, dropping datagram");
                    continue;
                }
                let Some(upstream) = udp_connect(&target).await else {
                    tracing::warn!(%client, "no udp upstream reachable");
                    continue;
                };
                let session = Arc::new(Session {
                    upstream: Arc::new(upstream),
                    last: Mutex::new(tokio::time::Instant::now()),
                });
                sessions.lock().unwrap_or_else(|p| p.into_inner()).insert(client, session.clone());
                tasks.spawn(udp_replies(
                    socket.clone(),
                    client,
                    session.clone(),
                    sessions.clone(),
                    (target.idle_timeout, target.max_datagram),
                    stop.clone(),
                ));
                session
            }
        };
        *session.last.lock().unwrap_or_else(|p| p.into_inner()) = tokio::time::Instant::now();
        if let Err(e) = session.upstream.send(&buf[..n]).await {
            tracing::debug!(%client, error = %e, "udp send to upstream failed");
        }
    }
}

async fn udp_connect(target: &Target) -> Option<UdpSocket> {
    let n = target.udp_addrs.len();
    let start = target.next.fetch_add(1, Ordering::Relaxed) % n;
    for i in 0..n {
        let addr = target.udp_addrs[(start + i) % n];
        let bind: SocketAddr =
            if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let Ok(sock) = UdpSocket::bind(bind).await else { continue };
        if sock.connect(addr).await.is_ok() {
            return Some(sock);
        }
    }
    None
}

/// Sends the upstream's datagrams back to `client` until the session idles.
async fn udp_replies(
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    session: Arc<Session>,
    sessions: Arc<Mutex<HashMap<SocketAddr, Arc<Session>>>>,
    (idle, max_datagram): (Duration, usize),
    stop: CancellationToken,
) {
    let mut buf = vec![0u8; max_datagram];
    loop {
        let deadline = *session.last.lock().unwrap_or_else(|p| p.into_inner()) + idle;
        tokio::select! {
            res = session.upstream.recv(&mut buf) => match res {
                Ok(n) => {
                    *session.last.lock().unwrap_or_else(|p| p.into_inner()) = tokio::time::Instant::now();
                    let _ = socket.send_to(&buf[..n], client).await;
                }
                Err(e) => tracing::debug!(%client, error = %e, "udp receive from upstream failed"),
            },
            () = tokio::time::sleep_until(deadline) => {
                let last = *session.last.lock().unwrap_or_else(|p| p.into_inner());
                if last + idle <= tokio::time::Instant::now() {
                    break;
                }
            }
            () = stop.cancelled() => break,
        }
    }
    sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(&client);
}
