//! Upstream pools: load balancing, passive failure tracking and active
//! health checks.
//!
//! An upstream is *up* when the active health check (if configured) last
//! judged it healthy **and** it is not in a passive back-off window.
//! Passive back-off starts after `max_fails` consecutive connect errors or
//! timeouts and lasts `fail_timeout`, after which the upstream gets traffic
//! again. When every upstream is down, requests are still spread over all of
//! them: an answer from a struggling upstream beats a guaranteed 502.

use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Uri};
use http_body_util::Empty;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use ngirx_config::{Balance, HealthCheckConfig, ProxyAction};
use tokio_util::sync::CancellationToken;

use crate::upstream_tls::TlsUpstream;

/// One upstream server of a pool.
#[derive(Debug)]
pub struct Target {
    pub uri: Uri,
    /// Requests currently waiting on this upstream (for `least_conn`).
    active: AtomicUsize,
    /// Consecutive failed requests (passive checks).
    fails: AtomicU32,
    /// Passive back-off: down until this many ms after the pool's epoch.
    down_until_ms: AtomicU64,
    /// Set by the active health check.
    check_down: AtomicBool,
    requests: AtomicU64,
    failures: AtomicU64,
}

impl Target {
    fn new(uri: Uri) -> Self {
        Self {
            uri,
            active: AtomicUsize::new(0),
            fails: AtomicU32::new(0),
            down_until_ms: AtomicU64::new(0),
            check_down: AtomicBool::new(false),
            requests: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        }
    }

    fn is_up(&self, now_ms: u64) -> bool {
        !self.check_down.load(Ordering::Relaxed)
            && now_ms >= self.down_until_ms.load(Ordering::Relaxed)
    }

    /// Requests in flight on this upstream.
    pub fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    /// Requests sent to this upstream so far.
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    /// Connect errors and timeouts so far.
    pub fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// The upstreams of one proxy route.
#[derive(Debug)]
pub struct UpstreamPool {
    targets: Vec<Target>,
    balance: Balance,
    max_fails: u32,
    fail_timeout: Duration,
    next: AtomicUsize,
    epoch: Instant,
}

/// A picked upstream. Counts as in flight (for `least_conn`) until dropped.
pub struct Pick<'a> {
    target: &'a Target,
}

impl Pick<'_> {
    pub fn target(&self) -> &Target {
        self.target
    }
}

impl Drop for Pick<'_> {
    fn drop(&mut self) {
        self.target.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl UpstreamPool {
    pub fn new(action: &ProxyAction) -> Self {
        Self {
            targets: action.upstreams.iter().cloned().map(Target::new).collect(),
            balance: action.balance,
            max_fails: action.max_fails,
            fail_timeout: action.fail_timeout,
            next: AtomicUsize::new(0),
            epoch: Instant::now(),
        }
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Whether `target` currently receives traffic.
    pub fn is_up(&self, target: &Target) -> bool {
        target.is_up(self.now_ms())
    }

    /// Chooses an upstream for a request from `client`.
    pub fn pick(&self, client: IpAddr) -> Pick<'_> {
        let n = self.targets.len();
        let now = self.now_ms();
        let up = |i: usize| self.targets[i].is_up(now);
        let index = if n == 1 {
            0
        } else {
            match self.balance {
                Balance::RoundRobin => {
                    let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
                    (0..n).map(|k| (start + k) % n).find(|&i| up(i)).unwrap_or(start)
                }
                Balance::IpHash => {
                    let start = hash_ip(client) % n;
                    (0..n).map(|k| (start + k) % n).find(|&i| up(i)).unwrap_or(start)
                }
                Balance::LeastConn => {
                    // Start the scan at a rotating offset so ties spread out.
                    let start = self.next.fetch_add(1, Ordering::Relaxed) % n;
                    let candidates = (0..n).map(|k| (start + k) % n);
                    let any_up = (0..n).any(up);
                    candidates
                        .filter(|&i| !any_up || up(i))
                        .min_by_key(|&i| self.targets[i].active())
                        .unwrap_or(start)
                }
            }
        };
        let target = &self.targets[index];
        target.active.fetch_add(1, Ordering::Relaxed);
        target.requests.fetch_add(1, Ordering::Relaxed);
        Pick { target }
    }

    /// Like [`pick`](Self::pick), but never returns `avoid` when another
    /// upstream exists (used for retries).
    pub fn pick_other(&self, client: IpAddr, avoid: &Target) -> Pick<'_> {
        for _ in 0..self.targets.len() {
            let pick = self.pick(client);
            if !std::ptr::eq(pick.target(), avoid) {
                return pick;
            }
        }
        // ip_hash keeps landing on `avoid`: take the next one in order.
        let at = self.targets.iter().position(|t| std::ptr::eq(t, avoid)).unwrap_or(0);
        let target = &self.targets[(at + 1) % self.targets.len()];
        target.active.fetch_add(1, Ordering::Relaxed);
        target.requests.fetch_add(1, Ordering::Relaxed);
        Pick { target }
    }

    /// Records the outcome of a request (`ok = false` for connect errors and
    /// timeouts, not for HTTP error statuses).
    pub fn report(&self, target: &Target, ok: bool) {
        if ok {
            target.fails.store(0, Ordering::Relaxed);
            return;
        }
        target.failures.fetch_add(1, Ordering::Relaxed);
        if self.max_fails == 0 || self.targets.len() == 1 {
            return;
        }
        let fails = target.fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= self.max_fails {
            target.fails.store(0, Ordering::Relaxed);
            let until = self
                .now_ms()
                .saturating_add(u64::try_from(self.fail_timeout.as_millis()).unwrap_or(u64::MAX));
            target.down_until_ms.store(until, Ordering::Relaxed);
            tracing::warn!(
                upstream = %target.uri,
                fails,
                back_off = ?self.fail_timeout,
                "upstream marked down after failed requests"
            );
        }
    }
}

fn hash_ip(ip: IpAddr) -> usize {
    // DefaultHasher with fixed keys: stable for the life of the process.
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut h);
    // Truncation is fine: only used modulo the pool size.
    h.finish() as usize
}

/// Starts one health check task per upstream of `pool`. Tasks stop when
/// `stop` is cancelled (on config reload or shutdown).
pub fn spawn_health_checks(
    pool: Arc<UpstreamPool>,
    hc: HealthCheckConfig,
    tls: Option<TlsUpstream>,
    stop: CancellationToken,
) {
    let client = match tls {
        Some(tls) => CheckClient::Tls(
            Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(1)
                .build(tls.connector(hc.timeout())),
        ),
        None => {
            let mut connector = HttpConnector::new();
            connector.set_connect_timeout(Some(hc.timeout()));
            connector.set_nodelay(true);
            CheckClient::Plain(
                Client::builder(TokioExecutor::new()).pool_max_idle_per_host(1).build(connector),
            )
        }
    };
    for index in 0..pool.targets.len() {
        let pool = pool.clone();
        let hc = hc.clone();
        let stop = stop.clone();
        let client = client.clone();
        tokio::spawn(async move {
            let target = &pool.targets[index];
            let Ok(url) = crate::proxy::upstream_uri(&target.uri, &hc.path, None) else {
                return;
            };
            let mut ticker = tokio::time::interval(hc.interval());
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let (mut passes, mut failures) = (0u32, 0u32);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    () = stop.cancelled() => return,
                }
                let ok = check_once(&client, &url, hc.timeout()).await;
                let down = target.check_down.load(Ordering::Relaxed);
                if ok {
                    failures = 0;
                    passes = passes.saturating_add(1);
                    if down && passes >= hc.healthy_threshold {
                        target.check_down.store(false, Ordering::Relaxed);
                        tracing::info!(upstream = %target.uri, "health check passed, upstream is up");
                    }
                } else {
                    passes = 0;
                    failures = failures.saturating_add(1);
                    if !down && failures >= hc.unhealthy_threshold {
                        target.check_down.store(true, Ordering::Relaxed);
                        tracing::warn!(upstream = %target.uri, failures, "health check failed, upstream is down");
                    }
                }
            }
        });
    }
}

/// Health check client: plain HTTP, or HTTPS with the route's TLS settings.
#[derive(Clone)]
enum CheckClient {
    Plain(Client<HttpConnector, Empty<Bytes>>),
    Tls(Client<HttpsConnector<HttpConnector>, Empty<Bytes>>),
}

async fn check_once(client: &CheckClient, url: &Uri, timeout: Duration) -> bool {
    let Ok(req) = Request::get(url.clone())
        .header(http::header::USER_AGENT, crate::SERVER_HEADER)
        .body(Empty::new())
    else {
        return false;
    };
    let fut = async {
        match client {
            CheckClient::Plain(c) => c.request(req).await,
            CheckClient::Tls(c) => c.request(req).await,
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(res)) => {
            let s = res.status();
            s.is_success() || s.is_redirection()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(balance: Balance, n: usize) -> UpstreamPool {
        UpstreamPool::new(&ProxyAction {
            upstreams: (0..n).map(|i| format!("http://10.0.0.{i}:80").parse().unwrap()).collect(),
            balance,
            preserve_host: false,
            timeout: Duration::from_secs(1),
            max_fails: 2,
            fail_timeout: Duration::from_secs(60),
            health_check: None,
            http2: false,
            tls: None,
        })
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, last])
    }

    fn pick_index(p: &UpstreamPool, client: IpAddr) -> usize {
        let pick = p.pick(client);
        p.targets.iter().position(|t| std::ptr::eq(t, pick.target())).unwrap()
    }

    #[test]
    fn round_robin_skips_down_upstreams() {
        let p = pool(Balance::RoundRobin, 3);
        let seq: Vec<_> = (0..6).map(|_| pick_index(&p, ip(1))).collect();
        assert_eq!(seq, [0, 1, 2, 0, 1, 2]);

        // Two failures take upstream 1 out of rotation.
        p.report(&p.targets[1], false);
        assert!(p.is_up(&p.targets[1]));
        p.report(&p.targets[1], false);
        assert!(!p.is_up(&p.targets[1]));
        let seq: Vec<_> = (0..4).map(|_| pick_index(&p, ip(1))).collect();
        assert!(!seq.contains(&1), "{seq:?}");

        // A health check failure takes upstream 0 out as well.
        p.targets[0].check_down.store(true, Ordering::Relaxed);
        let seq: Vec<_> = (0..4).map(|_| pick_index(&p, ip(1))).collect();
        assert_eq!(seq, [2, 2, 2, 2]);

        // All down: still spread over all of them.
        p.targets[2].check_down.store(true, Ordering::Relaxed);
        let seq: Vec<_> = (0..3).map(|_| pick_index(&p, ip(1))).collect();
        let mut sorted = seq.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1, 2]);
    }

    #[test]
    fn success_resets_failure_count() {
        let p = pool(Balance::RoundRobin, 2);
        p.report(&p.targets[0], false);
        p.report(&p.targets[0], true);
        p.report(&p.targets[0], false);
        assert!(p.is_up(&p.targets[0]));
    }

    #[test]
    fn least_conn_prefers_idle_upstream() {
        let p = pool(Balance::LeastConn, 3);
        let a = p.pick(ip(1));
        let b = p.pick(ip(1));
        let third = pick_index(&p, ip(1));
        assert!(!std::ptr::eq(a.target(), b.target()));
        assert!(!std::ptr::eq(&p.targets[third], a.target()));
        assert!(!std::ptr::eq(&p.targets[third], b.target()));
        drop((a, b));
        assert!(p.targets.iter().all(|t| t.active() == 0));
    }

    #[test]
    fn ip_hash_is_sticky_and_fails_over() {
        let p = pool(Balance::IpHash, 4);
        let first = pick_index(&p, ip(7));
        for _ in 0..5 {
            assert_eq!(pick_index(&p, ip(7)), first);
        }
        p.targets[first].check_down.store(true, Ordering::Relaxed);
        let moved = pick_index(&p, ip(7));
        assert_ne!(moved, first);
        assert_eq!(pick_index(&p, ip(7)), moved);
    }
}
