//! Prometheus metrics, rendered in the text exposition format.
//!
//! Everything is plain atomics updated on the request path; rendering walks
//! them on scrape. Per-route series are keyed by the route label
//! (`host/path`) and survive config reloads.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::router::Router;

/// Upper bounds of the latency histogram, in seconds.
const BUCKETS: [f64; 12] = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0];

/// Counters for one route.
#[derive(Debug, Default)]
pub struct RouteMetrics {
    /// Responses by status class: 1xx..5xx.
    codes: [AtomicU64; 5],
    buckets: [AtomicU64; BUCKETS.len()],
    count: AtomicU64,
    sum_micros: AtomicU64,
    rate_limited: AtomicU64,
    auth_failed: AtomicU64,
    access_denied: AtomicU64,
    /// Cache lookups: hit, miss, bypass.
    cache: [AtomicU64; 3],
}

impl RouteMetrics {
    /// Records one response. `elapsed` is the time until the response head.
    pub fn observe(&self, status: u16, elapsed: Duration) {
        let class = usize::from(status / 100).clamp(1, 5) - 1;
        self.codes[class].fetch_add(1, Ordering::Relaxed);
        let secs = elapsed.as_secs_f64();
        if let Some(i) = BUCKETS.iter().position(|b| secs <= *b) {
            self.buckets[i].fetch_add(1, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn rate_limited(&self) {
        self.rate_limited.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cache(&self, status: crate::cache::Status) {
        let i = match status {
            crate::cache::Status::Hit => 0,
            crate::cache::Status::Miss => 1,
            crate::cache::Status::Bypass => 2,
        };
        self.cache[i].fetch_add(1, Ordering::Relaxed);
    }

    pub fn access_denied(&self) {
        self.access_denied.fetch_add(1, Ordering::Relaxed);
    }

    pub fn auth_failed(&self) {
        self.auth_failed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Which listener accepted a connection.
#[derive(Debug, Clone, Copy)]
pub enum Listener {
    Http = 0,
    Https = 1,
}

/// Process-wide metrics registry.
#[derive(Debug)]
pub struct Metrics {
    start: SystemTime,
    routes: Mutex<HashMap<String, Arc<RouteMetrics>>>,
    unmatched: Arc<RouteMetrics>,
    connections: [AtomicU64; 2],
    tls_handshake_failures: AtomicU64,
    reloads: AtomicU64,
    reload_failures: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            start: SystemTime::now(),
            routes: Mutex::new(HashMap::new()),
            unmatched: Arc::default(),
            connections: Default::default(),
            tls_handshake_failures: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            reload_failures: AtomicU64::new(0),
        }
    }

    /// The counters for a route label, created on first use.
    pub fn route(&self, label: &str) -> Arc<RouteMetrics> {
        let mut routes = self.routes.lock().unwrap_or_else(|p| p.into_inner());
        routes.entry(label.to_owned()).or_default().clone()
    }

    /// Counters for requests that matched no route (404).
    pub fn unmatched(&self) -> &RouteMetrics {
        &self.unmatched
    }

    pub fn connection_accepted(&self, listener: Listener) {
        self.connections[listener as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn tls_handshake_failed(&self) {
        self.tls_handshake_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn reload_finished(&self, ok: bool) {
        let counter = if ok { &self.reloads } else { &self.reload_failures };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders every metric. `router` is the current routing table (for
    /// upstream state); `open_connections` is the live connection count.
    pub fn render(&self, router: &Router, open_connections: usize) -> String {
        let mut out = String::with_capacity(4096);
        let w = &mut out;

        header(w, "ngirx_build_info", "gauge", "Build information.");
        let _ = writeln!(w, "ngirx_build_info{{version=\"{}\"}} 1", env!("CARGO_PKG_VERSION"));

        header(w, "ngirx_start_time_seconds", "gauge", "Unix time the process started.");
        let start = self.start.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let _ = writeln!(w, "ngirx_start_time_seconds {start:.3}");

        header(w, "ngirx_connections_accepted_total", "counter", "Accepted TCP connections.");
        for (i, name) in ["http", "https"].iter().enumerate() {
            let v = self.connections[i].load(Ordering::Relaxed);
            let _ = writeln!(w, "ngirx_connections_accepted_total{{listener=\"{name}\"}} {v}");
        }
        header(w, "ngirx_connections_open", "gauge", "Connections currently open.");
        let _ = writeln!(w, "ngirx_connections_open {open_connections}");
        header(
            w,
            "ngirx_tls_handshake_failures_total",
            "counter",
            "Failed or timed out TLS handshakes.",
        );
        let _ = writeln!(
            w,
            "ngirx_tls_handshake_failures_total {}",
            self.tls_handshake_failures.load(Ordering::Relaxed)
        );
        header(w, "ngirx_config_reloads_total", "counter", "Config reloads by result.");
        let _ = writeln!(
            w,
            "ngirx_config_reloads_total{{result=\"ok\"}} {}",
            self.reloads.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            w,
            "ngirx_config_reloads_total{{result=\"error\"}} {}",
            self.reload_failures.load(Ordering::Relaxed)
        );

        let mut routes: Vec<(String, Arc<RouteMetrics>)> = {
            let map = self.routes.lock().unwrap_or_else(|p| p.into_inner());
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        routes.sort_by(|a, b| a.0.cmp(&b.0));
        routes.push(("-".to_owned(), self.unmatched.clone()));

        header(w, "ngirx_http_requests_total", "counter", "Responses by route and status class.");
        for (label, m) in &routes {
            let label = escape(label);
            for (i, code) in ["1xx", "2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
                let v = m.codes[i].load(Ordering::Relaxed);
                if v > 0 {
                    let _ = writeln!(
                        w,
                        "ngirx_http_requests_total{{route=\"{label}\",code=\"{code}\"}} {v}"
                    );
                }
            }
        }
        header(
            w,
            "ngirx_http_request_duration_seconds",
            "histogram",
            "Time until the response head was ready.",
        );
        for (label, m) in &routes {
            let count = m.count.load(Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            let label = escape(label);
            let mut cumulative = 0;
            for (i, bound) in BUCKETS.iter().enumerate() {
                cumulative += m.buckets[i].load(Ordering::Relaxed);
                let _ = writeln!(
                    w,
                    "ngirx_http_request_duration_seconds_bucket{{route=\"{label}\",le=\"{bound}\"}} {cumulative}"
                );
            }
            let _ = writeln!(
                w,
                "ngirx_http_request_duration_seconds_bucket{{route=\"{label}\",le=\"+Inf\"}} {count}"
            );
            let sum = m.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
            let _ = writeln!(
                w,
                "ngirx_http_request_duration_seconds_sum{{route=\"{label}\"}} {sum:.6}"
            );
            let _ = writeln!(
                w,
                "ngirx_http_request_duration_seconds_count{{route=\"{label}\"}} {count}"
            );
        }
        header(w, "ngirx_rate_limited_total", "counter", "Requests refused with 429 by route.");
        for (label, m) in &routes {
            let v = m.rate_limited.load(Ordering::Relaxed);
            if v > 0 {
                let _ = writeln!(w, "ngirx_rate_limited_total{{route=\"{}\"}} {v}", escape(label));
            }
        }
        header(
            w,
            "ngirx_cache_requests_total",
            "counter",
            "Response cache lookups by route and result.",
        );
        for (label, m) in &routes {
            for (i, result) in ["hit", "miss", "bypass"].iter().enumerate() {
                let v = m.cache[i].load(Ordering::Relaxed);
                if v > 0 {
                    let _ = writeln!(
                        w,
                        "ngirx_cache_requests_total{{route=\"{}\",result=\"{result}\"}} {v}",
                        escape(label)
                    );
                }
            }
        }
        header(
            w,
            "ngirx_access_denied_total",
            "counter",
            "Requests answered 403 by access rules, by route.",
        );
        for (label, m) in &routes {
            let v = m.access_denied.load(Ordering::Relaxed);
            if v > 0 {
                let _ = writeln!(w, "ngirx_access_denied_total{{route=\"{}\"}} {v}", escape(label));
            }
        }
        header(
            w,
            "ngirx_auth_failed_total",
            "counter",
            "Requests answered 401 by basic auth, by route.",
        );
        for (label, m) in &routes {
            let v = m.auth_failed.load(Ordering::Relaxed);
            if v > 0 {
                let _ = writeln!(w, "ngirx_auth_failed_total{{route=\"{}\"}} {v}", escape(label));
            }
        }

        header(w, "ngirx_upstream_up", "gauge", "1 if the upstream receives traffic.");
        let mut active = String::new();
        let mut requests = String::new();
        let mut failures = String::new();
        for route in router.routes() {
            let Some(pool) = &route.pool else { continue };
            let label = escape(&route.label());
            for t in pool.targets() {
                let labels =
                    format!("route=\"{label}\",upstream=\"{}\"", escape(&t.uri.to_string()));
                let _ = writeln!(w, "ngirx_upstream_up{{{labels}}} {}", u8::from(pool.is_up(t)));
                let _ =
                    writeln!(active, "ngirx_upstream_active_requests{{{labels}}} {}", t.active());
                let _ = writeln!(
                    requests,
                    "ngirx_upstream_requests_total{{{labels}}} {}",
                    t.requests()
                );
                let _ = writeln!(
                    failures,
                    "ngirx_upstream_failures_total{{{labels}}} {}",
                    t.failures()
                );
            }
        }
        header(w, "ngirx_upstream_active_requests", "gauge", "Requests waiting on the upstream.");
        w.push_str(&active);
        header(w, "ngirx_upstream_requests_total", "counter", "Requests sent to the upstream.");
        w.push_str(&requests);
        header(
            w,
            "ngirx_upstream_failures_total",
            "counter",
            "Connect errors and timeouts talking to the upstream.",
        );
        w.push_str(&failures);

        process_metrics(w);
        out
    }
}

fn header(w: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(w, "# HELP {name} {help}");
    let _ = writeln!(w, "# TYPE {name} {kind}");
}

/// Escapes a label value (backslash, double quote, newline).
fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

#[cfg(target_os = "linux")]
fn process_metrics(w: &mut String) {
    // statm: size resident shared ... in pages.
    if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
        let page = 4096u64;
        let mut fields = statm.split_whitespace().map(|f| f.parse::<u64>().unwrap_or(0));
        let virt = fields.next().unwrap_or(0) * page;
        let rss = fields.next().unwrap_or(0) * page;
        header(w, "process_resident_memory_bytes", "gauge", "Resident memory size in bytes.");
        let _ = writeln!(w, "process_resident_memory_bytes {rss}");
        header(w, "process_virtual_memory_bytes", "gauge", "Virtual memory size in bytes.");
        let _ = writeln!(w, "process_virtual_memory_bytes {virt}");
    }
    if let Ok(dir) = std::fs::read_dir("/proc/self/fd") {
        header(w, "process_open_fds", "gauge", "Open file descriptors.");
        let _ = writeln!(w, "process_open_fds {}", dir.count());
    }
}

#[cfg(not(target_os = "linux"))]
fn process_metrics(_w: &mut String) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_route_counters_and_histogram() {
        let m = Metrics::new();
        let r = m.route("example.com/api");
        r.observe(200, Duration::from_millis(3));
        r.observe(204, Duration::from_millis(30));
        r.observe(503, Duration::from_secs(20));
        r.rate_limited();
        m.unmatched().observe(404, Duration::from_micros(10));
        m.connection_accepted(Listener::Https);
        m.reload_finished(false);

        let cfg = ngirx_config::Config::from_toml("[[route]]\nroot = \".\"\n").unwrap();
        let text = m.render(&Router::new(&cfg).unwrap(), 3);
        let has =
            |line: &str| assert!(text.lines().any(|l| l == line), "missing {line:?} in\n{text}");
        has(r#"ngirx_http_requests_total{route="example.com/api",code="2xx"} 2"#);
        has(r#"ngirx_http_requests_total{route="example.com/api",code="5xx"} 1"#);
        has(r#"ngirx_http_requests_total{route="-",code="4xx"} 1"#);
        has(r#"ngirx_http_request_duration_seconds_bucket{route="example.com/api",le="0.005"} 1"#);
        has(r#"ngirx_http_request_duration_seconds_bucket{route="example.com/api",le="0.05"} 2"#);
        has(r#"ngirx_http_request_duration_seconds_bucket{route="example.com/api",le="10"} 2"#);
        has(r#"ngirx_http_request_duration_seconds_bucket{route="example.com/api",le="+Inf"} 3"#);
        has(r#"ngirx_http_request_duration_seconds_count{route="example.com/api"} 3"#);
        has(r#"ngirx_rate_limited_total{route="example.com/api"} 1"#);
        has(r#"ngirx_connections_accepted_total{listener="https"} 1"#);
        has("ngirx_connections_open 3");
        has(r#"ngirx_config_reloads_total{result="error"} 1"#);
        // Every sample line belongs to a declared metric family.
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            let family = name
                .trim_end_matches("_bucket")
                .trim_end_matches("_sum")
                .trim_end_matches("_count");
            assert!(text.contains(&format!("# TYPE {family} ")), "undeclared {name}");
        }
    }

    #[test]
    fn escapes_label_values() {
        assert_eq!(escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
