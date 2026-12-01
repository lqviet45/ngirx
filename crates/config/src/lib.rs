//! Configuration model for NgirX.
//!
//! A config file is plain TOML. See `examples/ngirx.toml` in the repository
//! for an annotated example.
//!
//! ```toml
//! [server]
//! listen = "0.0.0.0:8080"
//!
//! [[route]]
//! host = "api.example.com"
//! path = "/"
//! proxy = "http://127.0.0.1:3000"
//!
//! [[route]]
//! path = "/"
//! root = "/var/www/html"
//!
//! # Optional HTTPS listener with SNI.
//! [tls]
//! listen = "0.0.0.0:8443"
//!
//! [[tls.cert]]
//! domains = ["example.com", "*.example.com"]
//! cert = "/etc/ngirx/example.com/fullchain.pem"
//! key = "/etc/ngirx/example.com/privkey.pem"
//! ```

pub mod access;
pub mod headers;
pub mod rewrite;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http::Uri;
use serde::Deserialize;

pub use access::AccessRules;
pub use headers::HeaderRule;
pub use rewrite::{RewriteConfig, RewriteRule, Template};

/// Errors produced while loading or validating a config file.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("route #{index}: {message}")]
    Route { index: usize, message: String },
    /// An error inside a file pulled in with `include`.
    #[error("in {path}: {source}")]
    Included {
        path: PathBuf,
        #[source]
        source: Box<ConfigError>,
    },
    #[error("{0}")]
    Invalid(String),
}

/// Top level configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Extra files with `[[route]]` tables, like nginx's `include`. Paths are
    /// relative to the file that lists them; `*` and `?` are allowed in the
    /// file name (`conf.d/*.toml`). Matches are read in name order.
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    /// Response compression (gzip / brotli). Off by default.
    #[serde(default)]
    pub compression: CompressionConfig,
    /// Prometheus metrics endpoint. Off by default.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// Optional TLS (HTTPS) listener. When absent only plain HTTP is served.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Routes are matched by host first, then by the longest path prefix.
    #[serde(default, rename = "route")]
    pub routes: Vec<RouteConfig>,
    /// Plain TCP / UDP forwarding, like nginx's `stream` block.
    #[serde(default, rename = "stream")]
    pub streams: Vec<StreamConfig>,
}

/// Transport of a `[[stream]]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamProtocol {
    #[default]
    Tcp,
    Udp,
}

/// `[[stream]]`: forward raw TCP connections or UDP datagrams.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamConfig {
    /// Address to listen on, e.g. `0.0.0.0:5432`.
    pub listen: SocketAddr,
    /// `tcp` (default) or `udp`.
    #[serde(default)]
    pub protocol: StreamProtocol,
    /// Upstream `host:port`, tried in turn (round robin; a TCP connection
    /// that fails moves on to the next one).
    pub upstreams: Vec<String>,
    /// TCP: seconds to wait for the upstream connection. Default 10.
    #[serde(default = "default_stream_connect_timeout")]
    pub connect_timeout_secs: u64,
    /// Seconds without traffic after which a TCP connection or UDP session
    /// is closed. Default 600 for TCP, 60 for UDP.
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
    /// IP rules, as for routes: `["allow 10.0.0.0/8", "deny all"]`.
    #[serde(default)]
    pub access: Vec<String>,
    /// UDP: upper bound on concurrent client sessions. Default 1024.
    #[serde(default = "default_udp_sessions")]
    pub max_sessions: usize,
    /// TCP: upper bound on open connections; new ones beyond it are closed
    /// right away. Default 1024.
    #[serde(default = "default_stream_connections")]
    pub max_connections: usize,
    /// UDP: largest reply datagram from the upstream, in bytes; longer ones
    /// are truncated. Default 4096 (enough for DNS with EDNS).
    #[serde(default = "default_max_datagram")]
    pub max_datagram_bytes: usize,
}

fn default_stream_connections() -> usize {
    1024
}

fn default_max_datagram() -> usize {
    4096
}

fn default_stream_connect_timeout() -> u64 {
    10
}

fn default_udp_sessions() -> usize {
    1024
}

impl StreamConfig {
    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }

    pub fn idle_timeout(&self) -> Duration {
        let default = match self.protocol {
            StreamProtocol::Tcp => 600,
            StreamProtocol::Udp => 60,
        };
        Duration::from_secs(self.idle_timeout_secs.unwrap_or(default))
    }

    fn validate(&self, index: usize) -> Result<(), ConfigError> {
        let err = |m: String| {
            Err(ConfigError::Invalid(format!("stream #{index} ({}): {m}", self.listen)))
        };
        if self.upstreams.is_empty() {
            return err("`upstreams` must list at least one host:port".into());
        }
        for u in &self.upstreams {
            let ok = u
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p > 0));
            if !ok || u.contains("://") {
                return err(format!("upstream {u:?} must be host:port"));
            }
        }
        if self.connect_timeout_secs == 0 || self.idle_timeout_secs == Some(0) {
            return err("timeouts must be greater than 0".into());
        }
        if self.max_sessions == 0 || self.max_connections == 0 {
            return err("max_sessions and max_connections must be greater than 0".into());
        }
        if !(512..=65_535).contains(&self.max_datagram_bytes) {
            return err("max_datagram_bytes must be between 512 and 65535".into());
        }
        if let Err(e) = AccessRules::parse(&self.access) {
            return err(e);
        }
        Ok(())
    }
}

/// Listener and runtime settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Socket address to bind, e.g. `0.0.0.0:8080`.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Number of Tokio worker threads. `0` (the default) means one per CPU core.
    #[serde(default)]
    pub workers: usize,
    /// How long to wait for in-flight requests on shutdown, in seconds.
    #[serde(default = "default_shutdown_timeout")]
    pub shutdown_timeout_secs: u64,
    /// Maximum time to read the request head from a client, in seconds.
    #[serde(default = "default_header_read_timeout")]
    pub header_read_timeout_secs: u64,
    /// Accept cleartext HTTP/2 (h2c, prior knowledge) on `listen` next to
    /// HTTP/1.1, e.g. for gRPC clients without TLS. Default `false`.
    #[serde(default)]
    pub h2c: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            workers: 0,
            shutdown_timeout_secs: default_shutdown_timeout(),
            header_read_timeout_secs: default_header_read_timeout(),
            h2c: false,
        }
    }
}

impl ServerConfig {
    pub fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.shutdown_timeout_secs)
    }

    pub fn header_read_timeout(&self) -> Duration {
        Duration::from_secs(self.header_read_timeout_secs)
    }
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

fn default_shutdown_timeout() -> u64 {
    30
}

fn default_header_read_timeout() -> u64 {
    30
}

/// HTTPS listener settings.
///
/// The TLS listener runs next to the plain HTTP one (`server.listen`) and
/// uses the same routes. The certificate is picked per connection from the
/// SNI name the client sends; clients that send no name, or a name that no
/// certificate covers, get the default certificate.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Socket address for HTTPS, e.g. `0.0.0.0:443`.
    pub listen: SocketAddr,
    /// Offer HTTP/2 via ALPN (`h2`, falling back to `http/1.1`). Default `true`.
    #[serde(default = "default_true")]
    pub http2: bool,
    /// Maximum concurrent HTTP/2 streams per connection. Lower values cap
    /// per-connection memory. Default 100.
    #[serde(default = "default_h2_streams")]
    pub http2_max_concurrent_streams: u32,
    /// Maximum time for the TLS handshake, in seconds. Default 10.
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout_secs: u64,
    /// Answer every request on the plain HTTP listener with a `301` to the
    /// same URL on HTTPS (ACME challenges are still answered). Default
    /// `false`.
    #[serde(default)]
    pub redirect_http: bool,
    /// Port put in `redirect_http` URLs. Default: the port of `listen`.
    /// Set it when clients reach HTTPS on another port than NgirX listens
    /// on, e.g. behind Docker's `-p 443:8443` (then `redirect_port = 443`).
    #[serde(default)]
    pub redirect_port: Option<u16>,
    /// Certificates, one table per certificate/key pair.
    #[serde(default, rename = "cert")]
    pub certs: Vec<CertConfig>,
    /// Automatic certificates (Let's Encrypt or another ACME CA).
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
}

/// `[tls.acme]`: automatic certificates with the HTTP-01 challenge.
///
/// The CA connects to port 80 of every domain, so the plain HTTP listener
/// (`server.listen`) must be reachable on port 80 from the internet.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// You must accept the CA's terms of service (for Let's Encrypt:
    /// <https://letsencrypt.org/repository/>).
    pub agree_tos: bool,
    /// Contact address for expiry and policy mails. Recommended.
    #[serde(default)]
    pub email: Option<String>,
    /// `letsencrypt` (default), `letsencrypt-staging`, or a directory URL.
    #[serde(default = "default_acme_directory")]
    pub directory: String,
    /// Where the account key and certificates are stored. Must persist
    /// across restarts (CAs rate-limit new certificates).
    #[serde(default = "default_acme_cache_dir")]
    pub cache_dir: PathBuf,
}

impl AcmeConfig {
    /// The ACME directory URL.
    pub fn directory_url(&self) -> &str {
        match self.directory.as_str() {
            "letsencrypt" => "https://acme-v02.api.letsencrypt.org/directory",
            "letsencrypt-staging" => "https://acme-staging-v02.api.letsencrypt.org/directory",
            url => url,
        }
    }

    /// Directory holding the account and certificates for this ACME
    /// directory: `cache_dir/<directory>/`, where `<directory>` is
    /// `letsencrypt`, `letsencrypt-staging`, or the URL's host and path.
    /// Keeping CAs apart means switching from staging to production starts
    /// with a fresh account and certificates instead of reusing staging ones.
    pub fn ca_dir(&self) -> PathBuf {
        let name = match self.directory.as_str() {
            "letsencrypt" | "letsencrypt-staging" => self.directory.clone(),
            url => {
                let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
                rest.trim_end_matches('/')
                    .chars()
                    .map(
                        |c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' },
                    )
                    .collect()
            }
        };
        self.cache_dir.join(name)
    }

    /// Directory holding the files for the certificate whose first domain
    /// is `first_domain`.
    pub fn cert_dir(&self, first_domain: &str) -> PathBuf {
        self.ca_dir().join(first_domain.trim().to_ascii_lowercase())
    }
}

fn default_acme_directory() -> String {
    "letsencrypt".to_owned()
}

fn default_acme_cache_dir() -> PathBuf {
    PathBuf::from("/var/lib/ngirx/acme")
}

impl TlsConfig {
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }

    /// Index of the certificate served when SNI does not match any domain:
    /// the one marked `default = true`, otherwise the first one.
    pub fn default_cert_index(&self) -> usize {
        self.certs.iter().position(|c| c.default).unwrap_or(0)
    }

    fn validate(&self, plain_listen: SocketAddr) -> Result<(), ConfigError> {
        let err = |m: String| Err(ConfigError::Invalid(format!("tls: {m}")));
        if self.listen == plain_listen && self.listen.port() != 0 {
            return err(format!("tls.listen {} is the same as server.listen", self.listen));
        }
        if self.certs.is_empty() {
            return err("at least one [[tls.cert]] table is required".into());
        }
        if self.handshake_timeout_secs == 0 {
            return err("handshake_timeout_secs must be greater than 0".into());
        }
        if self.http2_max_concurrent_streams == 0 {
            return err("http2_max_concurrent_streams must be greater than 0".into());
        }
        if self.certs.iter().filter(|c| c.default).count() > 1 {
            return err("only one [[tls.cert]] may set `default = true`".into());
        }
        let mut seen = std::collections::HashMap::new();
        if let Some(acme) = &self.acme {
            if !acme.agree_tos {
                return err(
                    "acme: set `agree_tos = true` to accept the CA's terms of service".into()
                );
            }
            let url = acme.directory_url();
            if !url.starts_with("https://") {
                return err(format!(
                    "acme.directory {:?} must be letsencrypt, letsencrypt-staging or an https:// URL",
                    acme.directory
                ));
            }
            if let Some(email) = &acme.email {
                if !email.contains('@') || email.contains(char::is_whitespace) {
                    return err(format!("acme.email {email:?} is not an email address"));
                }
            }
        }
        for (i, cert) in self.certs.iter().enumerate() {
            if cert.domains.is_empty() {
                return err(format!("cert #{i}: `domains` must list at least one name"));
            }
            if cert.acme {
                if self.acme.is_none() {
                    return err(format!("cert #{i}: `acme = true` needs a [tls.acme] section"));
                }
                if cert.cert.is_some() || cert.key.is_some() {
                    return err(format!(
                        "cert #{i}: `acme = true` certificates are managed in acme.cache_dir; \
                         remove `cert` and `key`"
                    ));
                }
                if cert.domains.iter().any(|d| d.trim().starts_with('*')) {
                    return err(format!(
                        "cert #{i}: wildcard domains need the DNS-01 challenge, which is not supported yet"
                    ));
                }
            } else if cert.cert.is_none() || cert.key.is_none() {
                return err(format!("cert #{i}: set `cert` and `key`, or `acme = true`"));
            }
            for domain in &cert.domains {
                let name = domain.trim().to_ascii_lowercase();
                if !is_valid_cert_domain(&name) {
                    return err(format!(
                        "cert #{i}: {domain:?} is not a valid domain (wildcards are only \
                         supported as a leading '*.')"
                    ));
                }
                if let Some(prev) = seen.insert(name, i) {
                    return err(format!(
                        "cert #{i}: domain {domain:?} is also listed in cert #{prev}"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// One certificate chain and private key, and the names it serves.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertConfig {
    /// SNI names this certificate answers for: exact names (`example.com`)
    /// or a leading wildcard (`*.example.com`, one label deep).
    pub domains: Vec<String>,
    /// PEM file with the certificate chain, leaf first (e.g. `fullchain.pem`).
    /// Required unless `acme = true`.
    #[serde(default)]
    pub cert: Option<PathBuf>,
    /// PEM file with the private key (PKCS#8, PKCS#1 or SEC1).
    /// Required unless `acme = true`.
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Obtain and renew this certificate automatically via ACME
    /// (`[tls.acme]`). The files are kept in `tls.acme.cache_dir`.
    #[serde(default)]
    pub acme: bool,
    /// Serve this certificate when the client's SNI matches no domain.
    #[serde(default)]
    pub default: bool,
}

fn is_valid_cert_domain(name: &str) -> bool {
    let rest = name.strip_prefix("*.").unwrap_or(name);
    !rest.is_empty()
        && rest.len() <= 253
        && rest.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn default_h2_streams() -> u32 {
    100
}

fn default_handshake_timeout() -> u64 {
    10
}

/// `[metrics]`: a separate listener serving Prometheus text format.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Address for the metrics listener. Keep it private (loopback or an
    /// internal interface); it has no authentication.
    #[serde(default = "default_metrics_listen")]
    pub listen: SocketAddr,
    /// Path of the metrics endpoint. Default `/metrics`.
    #[serde(default = "default_metrics_path")]
    pub path: String,
}

fn default_metrics_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9090))
}

fn default_metrics_path() -> String {
    "/metrics".to_owned()
}

/// On-the-fly response compression.
///
/// Applies to responses whose `Content-Type` is text-like (HTML, CSS, JS,
/// JSON, XML, SVG, plain text, wasm) and that are not already encoded.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompressionConfig {
    /// Turn compression on. Default `false`.
    #[serde(default)]
    pub enabled: bool,
    /// Offer gzip. Default `true`.
    #[serde(default = "default_true")]
    pub gzip: bool,
    /// Offer brotli (preferred over gzip when the client accepts both).
    /// Default `true`.
    #[serde(default = "default_true")]
    pub brotli: bool,
    /// Skip responses with a known `Content-Length` below this many bytes.
    /// Default 1024.
    #[serde(default = "default_min_length")]
    pub min_length: u64,
    /// gzip level 1-9. Default 5.
    #[serde(default = "default_gzip_level")]
    pub gzip_level: u32,
    /// brotli quality 0-11. Default 4 (fast; higher costs a lot of CPU).
    #[serde(default = "default_brotli_quality")]
    pub brotli_quality: u32,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            gzip: true,
            brotli: true,
            min_length: default_min_length(),
            gzip_level: default_gzip_level(),
            brotli_quality: default_brotli_quality(),
        }
    }
}

impl CompressionConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let err = |m: &str| Err(ConfigError::Invalid(format!("compression: {m}")));
        if !(1..=9).contains(&self.gzip_level) {
            return err("gzip_level must be between 1 and 9");
        }
        if self.brotli_quality > 11 {
            return err("brotli_quality must be between 0 and 11");
        }
        if self.enabled && !self.gzip && !self.brotli {
            return err("enabled, but both gzip and brotli are off");
        }
        Ok(())
    }
}

fn default_min_length() -> u64 {
    1024
}

fn default_gzip_level() -> u32 {
    5
}

fn default_brotli_quality() -> u32 {
    4
}

/// Logging settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// A `tracing` filter directive such as `info` or `ngirx=debug,info`.
    /// The `RUST_LOG` environment variable takes precedence when set.
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default)]
    pub format: LogFormat,
    /// Emit one structured event per request on the `ngirx::access` target.
    #[serde(default = "default_true")]
    pub access_log: bool,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self { level: default_log_level(), format: LogFormat::default(), access_log: true }
    }
}

fn default_log_level() -> String {
    "info".to_owned()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human readable, one line per event.
    #[default]
    Text,
    /// One JSON object per line, for log shippers.
    Json,
}

/// A single route as written in the config file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    /// Host to match: an exact name (`example.com`), a wildcard
    /// (`*.example.com`) or omitted / `*` to match any host.
    #[serde(default)]
    pub host: Option<String>,
    /// Path prefix to match. Matching is segment aware: `/api` matches
    /// `/api` and `/api/users` but not `/apix`.
    #[serde(default = "default_path")]
    pub path: String,
    /// Upstream base URL for reverse proxying, e.g. `http://127.0.0.1:3000`.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Several upstream base URLs to load balance across (instead of `proxy`).
    #[serde(default)]
    pub upstreams: Option<Vec<String>>,
    /// How to pick an upstream: `round_robin` (default), `least_conn` or
    /// `ip_hash`.
    #[serde(default)]
    pub balance: Option<Balance>,
    /// Consecutive failed attempts (connect errors / timeouts) after which an
    /// upstream is taken out of rotation for `fail_timeout_secs`. Default 3.
    #[serde(default)]
    pub max_fails: Option<u32>,
    /// Seconds a failed upstream stays out of rotation. Default 10.
    #[serde(default)]
    pub fail_timeout_secs: Option<u64>,
    /// Active health checks against every upstream of this route.
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Per-client request rate limit for this route.
    #[serde(default)]
    pub rate_limit: Option<RateLimitConfig>,
    /// IP rules like nginx's allow/deny: `["allow 10.0.0.0/8", "deny all"]`.
    /// The first rule matching the client decides; no match means allowed.
    #[serde(default)]
    pub access: Vec<String>,
    /// In-memory response cache (proxy routes only).
    #[serde(default)]
    pub cache: Option<CacheConfig>,
    /// HTTP Basic authentication for this route.
    #[serde(default)]
    pub basic_auth: Option<BasicAuthConfig>,
    /// Directory to serve static files from.
    #[serde(default)]
    pub root: Option<PathBuf>,
    /// File served for directory requests. Defaults to `index.html`.
    #[serde(default)]
    pub index: Option<String>,
    /// Remove the matched `path` prefix before forwarding / file lookup.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Forward the client's `Host` header instead of the upstream authority.
    #[serde(default)]
    pub preserve_host: bool,
    /// Upstream request timeout in seconds (proxy routes only).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Talk to the upstreams over cleartext HTTP/2 (h2c) instead of
    /// HTTP/1.1. Needed for gRPC backends. Default `false`.
    #[serde(default)]
    pub upstream_http2: bool,
    /// Answer every request with a redirect to this URL, which may use
    /// `$scheme`, `$host`, `$request_uri`, `$uri` and `$query`
    /// (e.g. `https://example.com$request_uri`). Instead of `proxy`/`root`.
    #[serde(default)]
    pub redirect: Option<String>,
    /// Status for `redirect`: 301 (default), 302, 303, 307 or 308.
    #[serde(default)]
    pub redirect_code: Option<u16>,
    /// Regex rewrite rules, tried in order; the first match applies.
    #[serde(default)]
    pub rewrite: Vec<RewriteConfig>,
    /// Answer every request with this status and an empty-ish body, like
    /// nginx's `return 404;`. Instead of `proxy`/`root`/`redirect`.
    #[serde(default)]
    pub status: Option<u16>,
    /// Static routes: file served when the requested one does not exist,
    /// like nginx's `try_files $uri /index.html` (single-page apps).
    #[serde(default)]
    pub fallback: Option<String>,
    /// Largest request body accepted, in KiB, like nginx's
    /// `client_max_body_size`. Larger bodies get `413`. Default: no limit.
    #[serde(default)]
    pub max_body_kb: Option<u64>,
    /// Headers set on the request to the upstream, like nginx's
    /// `proxy_set_header`. Applied after `X-Forwarded-*`, so they can
    /// overwrite those. An empty value removes the header.
    #[serde(default)]
    pub request_headers: BTreeMap<String, String>,
    /// Headers set on every response of this route, also errors, like
    /// nginx's `add_header ... always`. An empty value removes the header.
    #[serde(default)]
    pub response_headers: BTreeMap<String, String>,
    /// Verify the certificate of `https://` upstreams. Default `true`.
    /// `false` accepts any certificate (self-signed backends on loopback,
    /// like nginx's `proxy_ssl_verify off`); traffic is still encrypted but
    /// not authenticated.
    #[serde(default)]
    pub upstream_tls_verify: Option<bool>,
    /// PEM file with the CA certificates trusted for `https://` upstreams,
    /// instead of the system's trust store.
    #[serde(default)]
    pub upstream_tls_ca: Option<PathBuf>,
    /// The included file this route came from and its position there;
    /// `None` for routes in the main file. Used in error messages.
    #[serde(skip)]
    pub origin: Option<(PathBuf, usize)>,
}

fn default_path() -> String {
    "/".to_owned()
}

/// `[route.rate_limit]`: a token bucket per client address.
///
/// Each client may send `burst` requests at once, refilled at
/// `requests_per_second`. IPv6 clients are grouped by /64, since one host
/// usually controls a whole /64.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Sustained rate per client. Fractions are allowed (`0.5` = one request
    /// every two seconds).
    pub requests_per_second: f64,
    /// Requests a client may send in a burst. Default: twice the rate,
    /// at least 1.
    #[serde(default)]
    pub burst: Option<u32>,
    /// Upper bound on tracked clients for this route; the least recently
    /// seen are forgotten first. Default 100000 (a few MB at most).
    #[serde(default = "default_rl_max_clients")]
    pub max_clients: usize,
}

impl RateLimitConfig {
    pub fn burst(&self) -> u32 {
        self.burst.unwrap_or_else(|| {
            let twice = (self.requests_per_second * 2.0).ceil();
            if twice >= f64::from(u32::MAX) {
                u32::MAX
            } else {
                // Positive and finite: checked in validation.
                (twice as u32).max(1)
            }
        })
    }

    fn validate(&self) -> Result<(), String> {
        if !self.requests_per_second.is_finite() || self.requests_per_second <= 0.0 {
            return Err("rate_limit.requests_per_second must be greater than 0".into());
        }
        if self.burst == Some(0) {
            return Err("rate_limit.burst must be at least 1".into());
        }
        if self.max_clients == 0 {
            return Err("rate_limit.max_clients must be greater than 0".into());
        }
        Ok(())
    }
}

/// `[route.cache]`: in-memory cache of upstream responses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    /// Seconds a response is fresh when the upstream sends no
    /// `Cache-Control: max-age` / `s-maxage`. Default 60.
    #[serde(default = "default_cache_ttl")]
    pub ttl_secs: u64,
    /// Upper bound on memory for this route's cache, in MiB. Default 16.
    #[serde(default = "default_cache_size")]
    pub max_size_mb: u64,
    /// Larger responses are passed through without being stored, in KiB.
    /// Default 1024.
    #[serde(default = "default_cache_entry")]
    pub max_entry_kb: u64,
    /// Also cache requests that carry a `Cookie` header. Default `false`:
    /// apps often personalize pages from a session cookie without marking
    /// the response private, and caching those would leak them to others.
    #[serde(default)]
    pub cache_with_cookies: bool,
}

fn default_cache_ttl() -> u64 {
    60
}

fn default_cache_size() -> u64 {
    16
}

fn default_cache_entry() -> u64 {
    1024
}

impl CacheConfig {
    fn validate(&self) -> Result<(), String> {
        if self.ttl_secs == 0 || self.max_size_mb == 0 || self.max_entry_kb == 0 {
            return Err(
                "cache: ttl_secs, max_size_mb and max_entry_kb must be greater than 0".into()
            );
        }
        if self.max_entry_kb > self.max_size_mb.saturating_mul(1024) {
            return Err("cache: max_entry_kb must not exceed max_size_mb".into());
        }
        Ok(())
    }
}

/// `[route.basic_auth]`: HTTP Basic authentication with bcrypt hashes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BasicAuthConfig {
    /// Shown by browsers in the login prompt. Default `Restricted`.
    #[serde(default = "default_realm")]
    pub realm: String,
    /// An htpasswd file with `user:bcrypt-hash` lines (`htpasswd -B`, or
    /// `ngirx hash-password`). Re-read on reload.
    #[serde(default)]
    pub htpasswd: Option<PathBuf>,
    /// Inline `user:bcrypt-hash` entries, in addition to `htpasswd`.
    #[serde(default)]
    pub users: Vec<String>,
    /// Pass the `Authorization` header on to upstreams. Default `false`:
    /// the password is meant for NgirX, not the app.
    #[serde(default)]
    pub pass_credentials: bool,
}

fn default_realm() -> String {
    "Restricted".to_owned()
}

impl BasicAuthConfig {
    /// Reads `htpasswd` (if set) and `users` into `(user, hash)` pairs.
    /// Only bcrypt hashes (`$2a$`, `$2b$`, `$2y$`) are accepted.
    pub fn entries(&self) -> Result<Vec<(String, String)>, String> {
        let mut lines: Vec<(String, String)> = Vec::new();
        if let Some(path) = &self.htpasswd {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("basic_auth.htpasswd {}: {e}", path.display()))?;
            for (n, line) in text.lines().enumerate() {
                let line = line.trim();
                if !line.is_empty() && !line.starts_with('#') {
                    lines.push((format!("{}:{}", path.display(), n + 1), line.to_owned()));
                }
            }
        }
        for (i, line) in self.users.iter().enumerate() {
            lines.push((format!("basic_auth.users[{i}]"), line.trim().to_owned()));
        }
        let mut out: Vec<(String, String)> = Vec::with_capacity(lines.len());
        for (at, line) in lines {
            let Some((user, hash)) = line.split_once(':') else {
                return Err(format!("{at}: expected `user:hash`"));
            };
            if user.is_empty() {
                return Err(format!("{at}: empty user name"));
            }
            let bcrypt = ["$2a$", "$2b$", "$2y$"].iter().any(|p| hash.starts_with(p));
            if !bcrypt || hash.len() != 60 {
                return Err(format!(
                    "{at}: the hash for {user:?} is not bcrypt (create one with `htpasswd -nB {user}` \
                     or `ngirx hash-password`)"
                ));
            }
            if out.iter().any(|(u, _)| u == user) {
                return Err(format!("{at}: user {user:?} is listed twice"));
            }
            out.push((user.to_owned(), hash.to_owned()));
        }
        if out.is_empty() {
            return Err("basic_auth: no users (set `htpasswd` or `users`)".into());
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), String> {
        if self.realm.is_empty()
            || self.realm.chars().any(|c| c == '"' || c == '\\' || c.is_control())
        {
            return Err(format!(
                "basic_auth.realm {:?} must be non-empty, without quotes, backslashes or control characters",
                self.realm
            ));
        }
        if self.htpasswd.is_none() && self.users.is_empty() {
            return Err("basic_auth: set `htpasswd` or `users`".into());
        }
        Ok(())
    }
}

fn default_rl_max_clients() -> usize {
    100_000
}

/// Load balancing policy for a route with several upstreams.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Take turns, skipping upstreams that are down.
    #[default]
    RoundRobin,
    /// Pick the upstream with the fewest requests in flight.
    LeastConn,
    /// Same client IP goes to the same upstream while it is up.
    IpHash,
}

/// `[route.health_check]`: periodic `GET` against each upstream.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    /// Path to request, e.g. `/healthz`. Any 2xx or 3xx answer is healthy.
    pub path: String,
    /// Seconds between checks. Default 10.
    #[serde(default = "default_hc_interval")]
    pub interval_secs: u64,
    /// Seconds to wait for an answer. Default 2.
    #[serde(default = "default_hc_timeout")]
    pub timeout_secs: u64,
    /// Failed checks in a row before an upstream is marked down. Default 2.
    #[serde(default = "default_hc_unhealthy")]
    pub unhealthy_threshold: u32,
    /// Passed checks in a row before a down upstream is used again. Default 1.
    #[serde(default = "default_hc_healthy")]
    pub healthy_threshold: u32,
}

impl HealthCheckConfig {
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs)
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs)
    }
}

fn default_hc_interval() -> u64 {
    10
}

fn default_hc_timeout() -> u64 {
    2
}

fn default_hc_unhealthy() -> u32 {
    2
}

fn default_hc_healthy() -> u32 {
    1
}

/// A validated proxy route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyAction {
    /// At least one upstream base URL.
    pub upstreams: Vec<Uri>,
    pub balance: Balance,
    pub preserve_host: bool,
    pub timeout: Duration,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    pub health_check: Option<HealthCheckConfig>,
    /// Use HTTP/2 (h2c) to the upstreams.
    pub http2: bool,
    /// TLS settings, when at least one upstream is `https://`.
    pub tls: Option<UpstreamTls>,
}

/// How `https://` upstreams are verified.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamTls {
    /// Check the certificate chain and name. `false` only when the config
    /// says `upstream_tls_verify = false`.
    pub verify: bool,
    /// Trust these CAs instead of the system's.
    pub ca: Option<PathBuf>,
}

/// What a validated route does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Proxy(ProxyAction),
    Static {
        root: PathBuf,
        index: String,
        /// Path (from `root`) served when the file does not exist.
        fallback: Option<String>,
    },
    Redirect {
        to: Template,
        code: u16,
    },
    /// A fixed status, like nginx's `return 404;`.
    Status(u16),
}

/// Default for `max_fails`.
pub const DEFAULT_MAX_FAILS: u32 = 3;
/// Default for `fail_timeout_secs`.
pub const DEFAULT_FAIL_TIMEOUT: Duration = Duration::from_secs(10);

fn parse_upstream(url: &str) -> Result<Uri, String> {
    let upstream: Uri = url.parse().map_err(|e| format!("invalid proxy URL {url:?}: {e}"))?;
    match upstream.scheme_str() {
        Some("http" | "https") => {}
        _ => return Err(format!("proxy URL {url:?} must start with http:// or https://")),
    }
    if upstream.authority().is_none() {
        return Err(format!("proxy URL {url:?} has no host"));
    }
    if upstream.query().is_some() {
        return Err(format!("proxy URL {url:?} must not contain a query"));
    }
    Ok(upstream)
}

/// Default upstream timeout when a proxy route does not set one.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

impl RouteConfig {
    /// Points a route error at the included file the route came from, with
    /// the route's position in that file. Other errors are returned as is.
    pub fn locate(&self, error: ConfigError) -> ConfigError {
        match (&self.origin, error) {
            (Some((path, local)), ConfigError::Route { message, .. }) => ConfigError::Included {
                path: path.clone(),
                source: Box::new(ConfigError::Route { index: *local, message }),
            },
            (_, error) => error,
        }
    }

    /// Compiles the route's `[[route.rewrite]]` rules.
    pub fn rewrite_rules(&self) -> Result<Vec<RewriteRule>, String> {
        self.rewrite.iter().map(RewriteRule::compile).collect()
    }

    /// Validates the route and resolves it into an action.
    pub fn action(&self, index: usize) -> Result<RouteAction, ConfigError> {
        let err = |message: String| ConfigError::Route { index, message };

        if !self.path.starts_with('/') {
            return Err(err(format!("path {:?} must start with '/'", self.path)));
        }
        if let Some(host) = &self.host {
            let h = host.trim();
            if h.is_empty() {
                return Err(err("host must not be empty; omit it to match any host".into()));
            }
            if h.contains('/') || h.contains(' ') {
                return Err(err(format!("host {host:?} is not a valid host name")));
            }
            let wildcard_ok = h == "*"
                || h.strip_prefix("*.").is_some_and(|rest| !rest.is_empty() && !rest.contains('*'));
            if h.contains('*') && !wildcard_ok {
                return Err(err(format!(
                    "host {host:?}: wildcards are only supported as a leading '*.'"
                )));
            }
        }

        if let Some(rl) = &self.rate_limit {
            rl.validate().map_err(err)?;
        }
        self.rewrite_rules().map_err(err)?;
        if let Some(auth) = &self.basic_auth {
            auth.validate().map_err(err)?;
        }
        AccessRules::parse(&self.access).map_err(err)?;
        if let Some(cache) = &self.cache {
            cache.validate().map_err(err)?;
            if self.proxy.is_none() && self.upstreams.is_none() {
                return Err(err("`cache` only applies to proxy routes".into()));
            }
        }

        let request_headers = self.request_header_rules().map_err(err)?;
        self.response_header_rules().map_err(err)?;
        if self.max_body_kb == Some(0) {
            return Err(err("max_body_kb must be greater than 0".into()));
        }
        let is_proxy = self.proxy.is_some() || self.upstreams.is_some();
        if !request_headers.is_empty() && !is_proxy {
            return Err(err("`request_headers` only applies to proxy routes".into()));
        }
        if (self.upstream_tls_verify.is_some() || self.upstream_tls_ca.is_some()) && !is_proxy {
            return Err(err(
                "`upstream_tls_verify` and `upstream_tls_ca` only apply to proxy routes".into(),
            ));
        }
        if self.fallback.is_some() && self.root.is_none() {
            return Err(err("`fallback` only applies to static (`root`) routes".into()));
        }

        let proxy_or_static = is_proxy
            || self.root.is_some()
            || self.index.is_some()
            || self.preserve_host
            || self.timeout_secs.is_some()
            || self.balance.is_some()
            || self.max_fails.is_some()
            || self.fail_timeout_secs.is_some()
            || self.health_check.is_some()
            || self.upstream_http2;

        if let Some(code) = self.status {
            if proxy_or_static || self.redirect.is_some() || self.redirect_code.is_some() {
                return Err(err(
                    "a `status` route cannot also set proxy, static or redirect options".into(),
                ));
            }
            if !(200..=599).contains(&code) || (300..=399).contains(&code) {
                return Err(err(format!(
                    "status {code} must be between 200 and 599 (use `redirect` for 3xx)"
                )));
            }
            return Ok(RouteAction::Status(code));
        }

        if let Some(to) = &self.redirect {
            if proxy_or_static {
                return Err(err(
                    "a `redirect` route cannot also set proxy or static options".into()
                ));
            }
            let code = self.redirect_code.unwrap_or(301);
            rewrite::check_redirect_code(code).map_err(err)?;
            let to = Template::parse(to, None).map_err(err)?;
            return Ok(RouteAction::Redirect { to, code });
        }
        if self.redirect_code.is_some() {
            return Err(err("`redirect_code` needs `redirect`".into()));
        }

        let proxy_list: Option<Vec<&str>> = match (&self.proxy, &self.upstreams) {
            (Some(_), Some(_)) => {
                return Err(err("set either `proxy` or `upstreams`, not both".into()))
            }
            (Some(p), None) => Some(vec![p.as_str()]),
            (None, Some(list)) => {
                if list.is_empty() {
                    return Err(err("`upstreams` must list at least one URL".into()));
                }
                Some(list.iter().map(String::as_str).collect())
            }
            (None, None) => None,
        };
        let lb_options_set = self.balance.is_some()
            || self.max_fails.is_some()
            || self.fail_timeout_secs.is_some()
            || self.health_check.is_some();

        match (proxy_list, &self.root) {
            (Some(_), Some(_)) => Err(err("set either `proxy` or `root`, not both".into())),
            (None, None) => {
                Err(err("one of `proxy`, `upstreams`, `root`, `redirect` or `status` is required"
                    .into()))
            }
            (Some(urls), None) => {
                let mut upstreams = Vec::with_capacity(urls.len());
                for url in urls {
                    let uri = parse_upstream(url).map_err(err)?;
                    if upstreams.contains(&uri) {
                        return Err(err(format!("upstream {url:?} is listed twice")));
                    }
                    upstreams.push(uri);
                }
                if self.index.is_some() {
                    return Err(err("`index` only applies to static (`root`) routes".into()));
                }
                let any_https = upstreams.iter().any(|u| u.scheme_str() == Some("https"));
                let tls = if any_https {
                    if self.upstream_http2 {
                        return Err(err(
                            "`upstream_http2` works with http:// upstreams only (h2c); \
                             HTTP/2 over TLS to upstreams is not supported yet"
                                .into(),
                        ));
                    }
                    let verify = self.upstream_tls_verify.unwrap_or(true);
                    if !verify && self.upstream_tls_ca.is_some() {
                        return Err(err(
                            "`upstream_tls_ca` has no effect with `upstream_tls_verify = false`"
                                .into(),
                        ));
                    }
                    Some(UpstreamTls { verify, ca: self.upstream_tls_ca.clone() })
                } else {
                    if self.upstream_tls_verify.is_some() || self.upstream_tls_ca.is_some() {
                        return Err(err(
                            "`upstream_tls_verify` and `upstream_tls_ca` need an https:// upstream"
                                .into(),
                        ));
                    }
                    None
                };
                let timeout =
                    self.timeout_secs.map(Duration::from_secs).unwrap_or(DEFAULT_UPSTREAM_TIMEOUT);
                if timeout.is_zero() {
                    return Err(err("timeout_secs must be greater than 0".into()));
                }
                let max_fails = self.max_fails.unwrap_or(DEFAULT_MAX_FAILS);
                let fail_timeout =
                    self.fail_timeout_secs.map(Duration::from_secs).unwrap_or(DEFAULT_FAIL_TIMEOUT);
                if let Some(hc) = &self.health_check {
                    if !hc.path.starts_with('/') {
                        return Err(err(format!(
                            "health_check.path {:?} must start with '/'",
                            hc.path
                        )));
                    }
                    if hc.interval_secs == 0 || hc.timeout_secs == 0 {
                        return Err(err(
                            "health_check interval_secs and timeout_secs must be greater than 0"
                                .into(),
                        ));
                    }
                    if hc.unhealthy_threshold == 0 || hc.healthy_threshold == 0 {
                        return Err(err("health_check thresholds must be greater than 0".into()));
                    }
                }
                Ok(RouteAction::Proxy(ProxyAction {
                    upstreams,
                    balance: self.balance.unwrap_or_default(),
                    preserve_host: self.preserve_host,
                    timeout,
                    max_fails,
                    fail_timeout,
                    health_check: self.health_check.clone(),
                    http2: self.upstream_http2,
                    tls,
                }))
            }
            (None, Some(root)) => {
                if self.preserve_host
                    || self.timeout_secs.is_some()
                    || self.upstream_http2
                    || lb_options_set
                {
                    return Err(err("`preserve_host`, `timeout_secs`, `balance`, `max_fails`, \
                         `fail_timeout_secs`, `health_check` and `upstream_http2` only apply to proxy routes"
                        .into()));
                }
                let index = self.index.clone().unwrap_or_else(|| "index.html".into());
                if index.is_empty() || index.contains('/') || index.contains('\\') || index == ".."
                {
                    return Err(err(format!("index {index:?} must be a plain file name")));
                }
                if let Some(f) = &self.fallback {
                    let ok = f.starts_with('/')
                        && !f.ends_with('/')
                        && !f.contains(['\\', '\0', '?', '#', '%'])
                        && f.split('/').all(|seg| seg != ".." && seg != ".");
                    if !ok {
                        return Err(err(format!(
                            "fallback {f:?} must be a file path under `root` starting with '/', \
                             e.g. \"/index.html\""
                        )));
                    }
                }
                Ok(RouteAction::Static {
                    root: root.clone(),
                    index,
                    fallback: self.fallback.clone(),
                })
            }
        }
    }

    /// Compiles `request_headers`.
    pub fn request_header_rules(&self) -> Result<Vec<HeaderRule>, String> {
        headers::parse(&self.request_headers, headers::Side::Request)
    }

    /// Compiles `response_headers`.
    pub fn response_header_rules(&self) -> Result<Vec<HeaderRule>, String> {
        headers::parse(&self.response_headers, headers::Side::Response)
    }

    /// `max_body_kb` in bytes.
    pub fn max_body_bytes(&self) -> Option<u64> {
        self.max_body_kb.map(|kb| kb.saturating_mul(1024))
    }
}

impl Config {
    /// Reads and validates a config file, together with the files it
    /// includes.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = read(path)?;
        let mut config: Config = toml::from_str(&text)?;
        let base = path.parent().unwrap_or(Path::new("."));
        let root = canonical(path);
        let mut loaded = Loaded { root: Some(root.clone()), files: vec![root], depth: 0 };
        config.load_includes(base, &config.include.clone(), &mut loaded)?;
        config.validate()?;
        Ok(config)
    }

    /// Parses and validates config from a TOML string. `include` paths are
    /// relative to the current directory.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let mut config: Config = toml::from_str(text)?;
        // The string has no path, so only the included files are tracked.
        let mut loaded = Loaded { root: None, files: Vec::new(), depth: 0 };
        config.load_includes(Path::new("."), &config.include.clone(), &mut loaded)?;
        config.validate()?;
        Ok(config)
    }

    /// Appends the routes of every file matched by `patterns` (and the
    /// files those include), depth first, in the order listed. Every file
    /// may be loaded once; a second include of it (a cycle, overlapping
    /// patterns, two files including the same one) is an error.
    fn load_includes(
        &mut self,
        base: &Path,
        patterns: &[String],
        loaded: &mut Loaded,
    ) -> Result<(), ConfigError> {
        for pattern in patterns {
            let is_glob = pattern.contains(['*', '?']);
            for file in expand_include(base, pattern)? {
                let key = canonical(&file);
                // `include = ["*.toml"]` next to the main file matches the
                // main file itself; skip it instead of failing.
                if is_glob && loaded.root.as_ref() == Some(&key) {
                    continue;
                }
                if loaded.files.contains(&key) {
                    return Err(ConfigError::Invalid(format!(
                        "{} is included more than once (or includes itself)",
                        file.display()
                    )));
                }
                if loaded.depth >= MAX_INCLUDE_DEPTH {
                    return Err(ConfigError::Invalid(format!(
                        "includes nested deeper than {MAX_INCLUDE_DEPTH} levels at {}",
                        file.display()
                    )));
                }
                let wrap = |e: ConfigError| ConfigError::Included {
                    path: file.clone(),
                    source: Box::new(e),
                };
                let text = read(&file)?;
                let part: IncludedFile = toml::from_str(&text).map_err(|e| wrap(e.into()))?;
                let first = self.routes.len();
                self.routes.extend(part.routes);
                for (local, route) in self.routes[first..].iter_mut().enumerate() {
                    route.origin = Some((file.clone(), local));
                }
                loaded.files.push(key);
                loaded.depth += 1;
                let nested_base = file.parent().unwrap_or(Path::new("."));
                self.load_includes(nested_base, &part.include, loaded)?;
                loaded.depth -= 1;
            }
        }
        Ok(())
    }

    /// Checks every route and global setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.routes.is_empty() && self.streams.is_empty() {
            return Err(ConfigError::Invalid(
                "no routes configured; add at least one [[route]] or [[stream]] table".into(),
            ));
        }
        let mut stream_addrs = std::collections::HashSet::new();
        for (i, s) in self.streams.iter().enumerate() {
            s.validate(i)?;
            let taken = s.listen.port() != 0
                && ((s.protocol == StreamProtocol::Tcp
                    && (s.listen == self.server.listen
                        || self.tls.as_ref().is_some_and(|t| t.listen == s.listen)
                        || self.metrics.as_ref().is_some_and(|m| m.listen == s.listen)))
                    || !stream_addrs.insert((s.listen, s.protocol)));
            if taken {
                return Err(ConfigError::Invalid(format!(
                    "stream #{i}: {} is already used by another listener",
                    s.listen
                )));
            }
        }
        if self.server.header_read_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "server.header_read_timeout_secs must be greater than 0".into(),
            ));
        }
        for (i, route) in self.routes.iter().enumerate() {
            route.action(i).map_err(|e| route.locate(e))?;
        }
        if let Some(tls) = &self.tls {
            tls.validate(self.server.listen)?;
        }
        self.compression.validate()?;
        if let Some(m) = &self.metrics {
            if !m.path.starts_with('/') {
                return Err(ConfigError::Invalid(format!(
                    "metrics.path {:?} must start with '/'",
                    m.path
                )));
            }
            let taken = m.listen.port() != 0
                && (m.listen == self.server.listen
                    || self.tls.as_ref().is_some_and(|t| t.listen == m.listen));
            if taken {
                return Err(ConfigError::Invalid(format!(
                    "metrics.listen {} is already used by another listener",
                    m.listen
                )));
            }
        }
        Ok(())
    }
}

/// How deep `include` may nest.
const MAX_INCLUDE_DEPTH: usize = 8;

/// Files read so far (canonical paths) and the current include depth.
struct Loaded {
    /// The main config file, when loaded from a file.
    root: Option<PathBuf>,
    files: Vec<PathBuf>,
    depth: usize,
}

/// What a file pulled in with `include` may contain.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IncludedFile {
    #[serde(default)]
    include: Vec<String>,
    #[serde(default, rename = "route")]
    routes: Vec<RouteConfig>,
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path)
        .map_err(|source| ConfigError::Io { path: path.to_owned(), source })
}

/// A stable identity for cycle detection; falls back to the path as given.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned())
}

/// Resolves one `include` entry. Without wildcards the file must exist;
/// with `*` / `?` in the file name, zero matches is fine (like nginx).
fn expand_include(base: &Path, pattern: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return Err(ConfigError::Invalid("include: empty path".into()));
    }
    let full = base.join(pattern);
    let name = full.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
    let dir = full.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    if dir.to_string_lossy().contains(['*', '?']) {
        return Err(ConfigError::Invalid(format!(
            "include {pattern:?}: wildcards are only allowed in the file name"
        )));
    }
    if !name.contains(['*', '?']) {
        return Ok(vec![full]);
    }
    let entries =
        std::fs::read_dir(&dir).map_err(|source| ConfigError::Io { path: dir.clone(), source })?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| ConfigError::Io { path: dir.clone(), source })?;
        let file_name = entry.file_name();
        // Names that are not UTF-8 cannot match a (UTF-8) pattern; this is
        // documented next to the hidden-file rule.
        let Some(file_name) = file_name.to_str() else { continue };
        // Like a shell glob, `*` does not match hidden files.
        if file_name.starts_with('.') && !name.starts_with('.') {
            continue;
        }
        if glob_match(name.as_bytes(), file_name.as_bytes()) && entry.path().is_file() {
            files.push(entry.path());
        }
    }
    files.sort();
    Ok(files)
}

/// Matches `name` against a pattern with `*` (any run) and `?` (one byte).
fn glob_match(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(&c) if c == b'?' || c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((sp, sn)) => {
                    p = sp + 1;
                    n = sn + 1;
                    star = Some((sp, sn + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config_with_defaults() {
        let cfg = Config::from_toml(
            r#"
            [[route]]
            proxy = "http://127.0.0.1:3000"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.server.listen, default_listen());
        assert_eq!(cfg.log.format, LogFormat::Text);
        assert!(cfg.log.access_log);
        assert_eq!(cfg.routes[0].path, "/");
        match cfg.routes[0].action(0).unwrap() {
            RouteAction::Proxy(p) => {
                assert_eq!(p.upstreams, vec![Uri::from_static("http://127.0.0.1:3000")]);
                assert_eq!(p.timeout, DEFAULT_UPSTREAM_TIMEOUT);
                assert!(!p.preserve_host);
                assert_eq!(p.balance, Balance::RoundRobin);
                assert_eq!(p.max_fails, DEFAULT_MAX_FAILS);
                assert!(p.health_check.is_none());
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn parses_full_config() {
        let cfg = Config::from_toml(
            r#"
            [server]
            listen = "127.0.0.1:9000"
            workers = 2

            [log]
            level = "debug"
            format = "json"

            [[route]]
            host = "*.example.com"
            path = "/api"
            proxy = "http://10.0.0.1:8000/v1"
            strip_prefix = true
            timeout_secs = 5

            [[route]]
            path = "/"
            root = "/srv/www"
            index = "home.html"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.server.workers, 2);
        assert_eq!(cfg.log.format, LogFormat::Json);
        assert_eq!(cfg.routes.len(), 2);
        assert_eq!(
            cfg.routes[1].action(1).unwrap(),
            RouteAction::Static {
                root: "/srv/www".into(),
                index: "home.html".into(),
                fallback: None
            }
        );
    }

    fn route_error(toml: &str) -> String {
        Config::from_toml(toml).unwrap_err().to_string()
    }

    #[test]
    fn rejects_bad_routes() {
        assert!(route_error("").contains("no routes"));
        assert!(route_error("[[route]]\npath = \"/\"").contains("one of `proxy`"));
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nroot = \"/x\"").contains("not both"));
        assert!(route_error("[[route]]\npath = \"api\"\nproxy = \"http://a\"")
            .contains("start with '/'"));
        assert!(route_error("[[route]]\nproxy = \"ftp://a\"").contains("http://"));
        assert!(
            route_error("[[route]]\nhost = \"a*.b\"\nproxy = \"http://a\"").contains("wildcards")
        );
        assert!(
            route_error("[[route]]\nroot = \"/x\"\nindex = \"../etc\"").contains("plain file name")
        );
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nbogus = 1").contains("unknown field"));
    }

    #[test]
    fn https_upstreams() {
        let action = |toml: &str| {
            let cfg = Config::from_toml(toml).unwrap();
            let RouteAction::Proxy(p) = cfg.routes[0].action(0).unwrap() else { panic!() };
            p
        };
        let p = action("[[route]]\nproxy = \"https://127.0.0.1:9443\"");
        assert_eq!(p.tls, Some(UpstreamTls { verify: true, ca: None }));
        let p = action("[[route]]\nproxy = \"https://a\"\nupstream_tls_verify = false");
        assert_eq!(p.tls, Some(UpstreamTls { verify: false, ca: None }));
        let p = action("[[route]]\nproxy = \"https://a\"\nupstream_tls_ca = \"/etc/ca.pem\"");
        assert_eq!(p.tls.unwrap().ca, Some(PathBuf::from("/etc/ca.pem")));
        assert_eq!(action("[[route]]\nproxy = \"http://a\"").tls, None);

        assert!(route_error("[[route]]\nproxy = \"http://a\"\nupstream_tls_verify = false")
            .contains("need an https:// upstream"));
        assert!(route_error("[[route]]\nroot = \"/x\"\nupstream_tls_verify = false")
            .contains("only apply to proxy routes"));
        assert!(route_error(
            "[[route]]\nproxy = \"https://a\"\nupstream_tls_verify = false\nupstream_tls_ca = \"/c\""
        )
        .contains("no effect"));
        assert!(
            route_error("[[route]]\nproxy = \"https://a\"\nupstream_http2 = true").contains("h2c")
        );
    }

    #[test]
    fn status_fallback_body_and_header_options() {
        let cfg = Config::from_toml(
            r#"
            [[route]]
            path = "/admin"
            status = 404
            response_headers = { "X-Content-Type-Options" = "nosniff" }

            [[route]]
            root = "/var/www/app"
            fallback = "/index.html"

            [[route]]
            path = "/api"
            proxy = "http://127.0.0.1:1"
            max_body_kb = 6144
            request_headers = { "X-Forwarded-For" = "$remote_addr", "X-Real-IP" = "$remote_addr" }
            "#,
        )
        .unwrap();
        assert_eq!(cfg.routes[0].action(0).unwrap(), RouteAction::Status(404));
        let RouteAction::Static { fallback, .. } = cfg.routes[1].action(1).unwrap() else {
            panic!()
        };
        assert_eq!(fallback.as_deref(), Some("/index.html"));
        assert_eq!(cfg.routes[2].max_body_bytes(), Some(6144 * 1024));
        assert_eq!(cfg.routes[2].request_header_rules().unwrap().len(), 2);

        assert!(route_error("[[route]]\nstatus = 301").contains("use `redirect`"));
        assert!(route_error("[[route]]\nstatus = 99").contains("between 200 and 599"));
        assert!(route_error("[[route]]\nstatus = 404\nproxy = \"http://a\"")
            .contains("cannot also set"));
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nfallback = \"/i.html\"")
            .contains("only applies to static"));
        for bad in ["index.html", "/../x", "/a/", "/a\\\\b", "/a%2e"] {
            let toml = format!("[[route]]\nroot = \"/x\"\nfallback = \"{bad}\"");
            assert!(route_error(&toml).contains("must be a file path"), "{bad}");
        }
        assert!(route_error("[[route]]\nroot = \"/x\"\nmax_body_kb = 0").contains("greater than 0"));
        assert!(route_error("[[route]]\nroot = \"/x\"\nrequest_headers = { X-A = \"1\" }")
            .contains("only applies to proxy routes"));
        assert!(route_error(
            "[[route]]\nproxy = \"http://a\"\nrequest_headers = { Host = \"$host\" }"
        )
        .contains("preserve_host"));
        assert!(route_error(
            "[[route]]\nredirect = \"https://a\"\nresponse_headers = { X-A = \"$bogus\" }"
        )
        .contains("unknown variable"));
    }

    #[test]
    fn parses_load_balanced_route() {
        let cfg = Config::from_toml(
            r#"
            [[route]]
            upstreams = ["http://10.0.0.1:80", "http://10.0.0.2:80/base"]
            balance = "least_conn"
            max_fails = 5
            fail_timeout_secs = 30

            [route.health_check]
            path = "/healthz"
            interval_secs = 5
            "#,
        )
        .unwrap();
        let RouteAction::Proxy(p) = cfg.routes[0].action(0).unwrap() else { panic!() };
        assert_eq!(p.upstreams.len(), 2);
        assert_eq!(p.balance, Balance::LeastConn);
        assert_eq!(p.max_fails, 5);
        assert_eq!(p.fail_timeout, Duration::from_secs(30));
        let hc = p.health_check.unwrap();
        assert_eq!(hc.path, "/healthz");
        assert_eq!(hc.interval(), Duration::from_secs(5));
        assert_eq!(hc.timeout(), Duration::from_secs(2));
        assert_eq!((hc.unhealthy_threshold, hc.healthy_threshold), (2, 1));

        let lb =
            |extra: &str| format!("[[route]]\nupstreams = [\"http://a\", \"http://b\"]\n{extra}");
        assert!(route_error("[[route]]\nupstreams = []").contains("at least one URL"));
        assert!(route_error("[[route]]\nupstreams = [\"http://a\", \"http://a\"]")
            .contains("listed twice"));
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nupstreams = [\"http://b\"]")
            .contains("not both"));
        assert!(route_error(&lb("balance = \"random\"")).contains("unknown variant"));
        assert!(route_error(&lb("[route.health_check]\npath = \"x\"")).contains("must start with"));
        assert!(route_error(&lb("[route.health_check]\npath = \"/\"\ninterval_secs = 0"))
            .contains("greater than 0"));
        assert!(route_error("[[route]]\nroot = \"/x\"\nbalance = \"ip_hash\"")
            .contains("only apply to proxy routes"));
    }

    #[test]
    fn parses_rate_limit() {
        let cfg = Config::from_toml(
            "[[route]]\nroot = \".\"\n[route.rate_limit]\nrequests_per_second = 2.5\n",
        )
        .unwrap();
        let rl = cfg.routes[0].rate_limit.as_ref().unwrap();
        assert_eq!(rl.burst(), 5);
        assert_eq!(rl.max_clients, 100_000);
        let small = RateLimitConfig { requests_per_second: 0.1, burst: None, max_clients: 1 };
        assert_eq!(small.burst(), 1);
        let rl = |body: &str| format!("[[route]]\nroot = \".\"\n[route.rate_limit]\n{body}\n");
        assert!(route_error(&rl("requests_per_second = 0")).contains("greater than 0"));
        assert!(route_error(&rl("requests_per_second = 1\nburst = 0")).contains("at least 1"));
        assert!(route_error(&rl("burst = 3")).contains("requests_per_second"));
    }

    #[test]
    fn parses_metrics() {
        let base = "[[route]]\nroot = \".\"\n";
        assert!(Config::from_toml(base).unwrap().metrics.is_none());
        let m = Config::from_toml(&format!("{base}[metrics]\n")).unwrap().metrics.unwrap();
        assert_eq!(m.listen, default_metrics_listen());
        assert_eq!(m.path, "/metrics");
        assert!(route_error(&format!("{base}[metrics]\npath = \"m\"\n")).contains("start with"));
        assert!(route_error(&format!(
            "[server]\nlisten = \"127.0.0.1:9100\"\n{base}[metrics]\nlisten = \"127.0.0.1:9100\"\n"
        ))
        .contains("already used"));
    }

    #[test]
    fn parses_acme() {
        let tls = |acme: &str, cert: &str| {
            format!(
                "[[route]]\nroot = \".\"\n[tls]\nlisten = \"127.0.0.1:8443\"\n{acme}\n[[tls.cert]]\n{cert}\n"
            )
        };
        let acme =
            "[tls.acme]\nagree_tos = true\nemail = \"me@example.com\"\ncache_dir = \"/tmp/acme\"";
        let cfg =
            Config::from_toml(&tls(acme, "domains = [\"Example.com\"]\nacme = true")).unwrap();
        let t = cfg.tls.unwrap();
        let a = t.acme.unwrap();
        assert_eq!(a.directory_url(), "https://acme-v02.api.letsencrypt.org/directory");
        assert_eq!(a.cert_dir("Example.com"), PathBuf::from("/tmp/acme/letsencrypt/example.com"));
        let other =
            AcmeConfig { directory: "https://ca.internal:9000/acme/dir/".into(), ..a.clone() };
        assert_eq!(other.ca_dir(), PathBuf::from("/tmp/acme/ca.internal_9000_acme_dir"));
        assert!(t.certs[0].acme && t.certs[0].cert.is_none());

        assert!(route_error(&tls("", "domains = [\"a.test\"]\nacme = true"))
            .contains("needs a [tls.acme]"));
        assert!(route_error(&tls(
            "[tls.acme]\nagree_tos = false",
            "domains = [\"a.test\"]\nacme = true"
        ))
        .contains("agree_tos"));
        assert!(route_error(&tls(acme, "domains = [\"*.a.test\"]\nacme = true")).contains("DNS-01"));
        assert!(route_error(&tls(acme, "domains = [\"a.test\"]\nacme = true\ncert = \"c\""))
            .contains("remove `cert`"));
        assert!(route_error(&tls(acme, "domains = [\"a.test\"]")).contains("or `acme = true`"));
        assert!(route_error(&tls(
            "[tls.acme]\nagree_tos = true\ndirectory = \"http://insecure\"",
            "domains = [\"a.test\"]\nacme = true"
        ))
        .contains("https://"));
    }

    #[test]
    fn parses_tls_section() {
        let cfg = Config::from_toml(
            r#"
            [tls]
            listen = "0.0.0.0:8443"

            [[tls.cert]]
            domains = ["a.test", "*.a.test"]
            cert = "a.pem"
            key = "a.key"

            [[tls.cert]]
            domains = ["b.test"]
            cert = "b.pem"
            key = "b.key"
            default = true

            [[route]]
            root = "."
            "#,
        )
        .unwrap();
        let tls = cfg.tls.unwrap();
        assert!(tls.http2);
        assert_eq!(tls.http2_max_concurrent_streams, 100);
        assert_eq!(tls.handshake_timeout(), Duration::from_secs(10));
        assert_eq!(tls.certs.len(), 2);
        assert_eq!(tls.default_cert_index(), 1);
        assert!(Config::from_toml("[[route]]\nroot = \".\"").unwrap().tls.is_none());
    }

    #[test]
    fn rejects_bad_tls() {
        let base = "[[route]]\nroot = \".\"\n[tls]\nlisten = \"127.0.0.1:8443\"\n";
        let cert =
            |extra: &str| format!("{base}[[tls.cert]]\ncert = \"c\"\nkey = \"k\"\n{extra}\n");
        assert!(route_error(base).contains("at least one [[tls.cert]]"));
        assert!(route_error(&cert("domains = []")).contains("at least one name"));
        assert!(route_error(&cert("domains = [\"a*.test\"]")).contains("not a valid domain"));
        assert!(route_error(&cert("domains = [\"a b\"]")).contains("not a valid domain"));
        let dup = format!(
            "{}[[tls.cert]]\ndomains = [\"A.test\"]\ncert = \"c\"\nkey = \"k\"\n",
            cert("domains = [\"a.test\"]")
        );
        assert!(route_error(&dup).contains("also listed"));
        let two_defaults = format!(
            "{}[[tls.cert]]\ndomains = [\"b.test\"]\ncert = \"c\"\nkey = \"k\"\ndefault = true\n",
            cert("domains = [\"a.test\"]\ndefault = true")
        );
        assert!(route_error(&two_defaults).contains("only one"));
        let same_port =
            "[server]\nlisten = \"127.0.0.1:8443\"\n".to_owned() + &cert("domains = [\"a.test\"]");
        assert!(route_error(&same_port).contains("same as server.listen"));
    }

    #[test]
    fn parses_compression() {
        let base = "[[route]]\nroot = \".\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert!(!cfg.compression.enabled);
        let cfg = Config::from_toml(&format!(
            "{base}[compression]\nenabled = true\nbrotli = false\nmin_length = 10\n"
        ))
        .unwrap();
        assert!(cfg.compression.enabled && cfg.compression.gzip && !cfg.compression.brotli);
        assert_eq!(cfg.compression.min_length, 10);
        assert!(
            route_error(&format!("{base}[compression]\ngzip_level = 0\n")).contains("gzip_level")
        );
        assert!(route_error(&format!(
            "{base}[compression]\nenabled = true\ngzip = false\nbrotli = false\n"
        ))
        .contains("both gzip and brotli"));
    }

    #[test]
    fn reads_from_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ngirx.toml");
        std::fs::write(&path, "[[route]]\nroot = \".\"\n").unwrap();
        assert_eq!(Config::from_file(&path).unwrap().routes.len(), 1);
        assert!(matches!(
            Config::from_file(dir.path().join("missing.toml")),
            Err(ConfigError::Io { .. })
        ));
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match(b"*.toml", b"a.toml"));
        assert!(glob_match(b"*.toml", b".toml"));
        assert!(!glob_match(b"*.toml", b"a.toml.bak"));
        assert!(glob_match(b"site-?.toml", b"site-1.toml"));
        assert!(!glob_match(b"site-?.toml", b"site-12.toml"));
        assert!(glob_match(b"*", b"anything"));
        assert!(glob_match(b"a*b*c", b"aXXbYYc"));
        assert!(!glob_match(b"a*b*c", b"aXXbYY"));
    }

    #[test]
    fn includes_route_files() {
        let dir = tempfile::tempdir().unwrap();
        let confd = dir.path().join("conf.d");
        std::fs::create_dir(&confd).unwrap();
        std::fs::write(
            dir.path().join("ngirx.toml"),
            "include = [\"conf.d/*.toml\", \"extra.toml\"]\n[[route]]\nroot = \".\"\n",
        )
        .unwrap();
        std::fs::write(confd.join("b.toml"), "[[route]]\npath = \"/b\"\nroot = \".\"\n").unwrap();
        std::fs::write(
            confd.join("a.toml"),
            "include = [\"nested/x.toml\"]\n[[route]]\npath = \"/a\"\nroot = \".\"\n",
        )
        .unwrap();
        std::fs::write(confd.join("ignored.conf"), "not toml").unwrap();
        std::fs::write(confd.join(".hidden.toml"), "not toml").unwrap();
        std::fs::create_dir(confd.join("nested")).unwrap();
        std::fs::write(confd.join("nested/x.toml"), "[[route]]\npath = \"/x\"\nroot = \".\"\n")
            .unwrap();
        std::fs::write(dir.path().join("extra.toml"), "[[route]]\npath = \"/e\"\nroot = \".\"\n")
            .unwrap();

        let cfg = Config::from_file(dir.path().join("ngirx.toml")).unwrap();
        let paths: Vec<_> = cfg.routes.iter().map(|r| r.path.as_str()).collect();
        assert_eq!(paths, ["/", "/a", "/x", "/b", "/e"]);
        assert!(cfg.routes[0].origin.is_none());
        assert_eq!(cfg.routes[3].origin, Some((confd.join("b.toml"), 0)));
    }

    #[test]
    fn include_errors_name_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("ngirx.toml");
        let site = dir.path().join("site.toml");
        std::fs::write(&main, "include = [\"site.toml\"]\n[[route]]\nroot = \".\"\n").unwrap();

        // A broken route points at the included file and its local index.
        std::fs::write(
            &site,
            "[[route]]\npath = \"/ok\"\nroot = \".\"\n[[route]]\npath = \"x\"\nroot = \".\"\n",
        )
        .unwrap();
        let e = Config::from_file(&main).unwrap_err().to_string();
        assert!(
            e.contains("site.toml") && e.contains("route #1") && e.contains("must start"),
            "{e}"
        );

        // Only routes and includes are allowed in included files.
        std::fs::write(&site, "[server]\nworkers = 1\n").unwrap();
        let e = Config::from_file(&main).unwrap_err().to_string();
        assert!(e.contains("site.toml") && e.contains("server"), "{e}");

        // A file including itself is a cycle.
        std::fs::write(&site, "include = [\"site.toml\"]\n").unwrap();
        assert!(Config::from_file(&main).unwrap_err().to_string().contains("more than once"));

        // So is the same file reached twice through overlapping patterns.
        std::fs::write(&site, "[[route]]\npath = \"/s\"\nroot = \".\"\n").unwrap();
        // A glob matching the main file skips it.
        std::fs::write(&main, "include = [\"*.toml\"]\n[[route]]\nroot = \".\"\n").unwrap();
        assert_eq!(Config::from_file(&main).unwrap().routes.len(), 2);
        std::fs::write(&main, "include = [\"s*.toml\", \"site.toml\"]\n[[route]]\nroot = \".\"\n")
            .unwrap();
        let e = Config::from_file(&main).unwrap_err().to_string();
        assert!(e.contains("site.toml is included more than once"), "{e}");

        // A missing literal file is an error, an empty glob is not.
        std::fs::write(&main, "include = [\"missing.toml\"]\n[[route]]\nroot = \".\"\n").unwrap();
        assert!(matches!(Config::from_file(&main), Err(ConfigError::Io { .. })));
        std::fs::write(&main, "include = [\"none/../*.nothing\"]\n[[route]]\nroot = \".\"\n")
            .unwrap();
        assert!(matches!(Config::from_file(&main), Err(ConfigError::Io { .. })));
        std::fs::write(&main, "include = [\"*.nothing\"]\n[[route]]\nroot = \".\"\n").unwrap();
        assert_eq!(Config::from_file(&main).unwrap().routes.len(), 1);
        std::fs::write(&main, "include = [\"*/a.toml\"]\n[[route]]\nroot = \".\"\n").unwrap();
        assert!(Config::from_file(&main).unwrap_err().to_string().contains("file name"));
    }

    #[test]
    fn parses_redirects_and_rewrites() {
        let cfg = Config::from_toml(
            "[[route]]\nredirect = \"https://$host$request_uri\"\n\
             [[route]]\npath = \"/a\"\nroot = \".\"\n\
             [[route.rewrite]]\nmatch = \"^/a/(.*)$\"\nto = \"/b/$1\"\n",
        )
        .unwrap();
        assert!(matches!(
            cfg.routes[0].action(0).unwrap(),
            RouteAction::Redirect { code: 301, .. }
        ));
        assert_eq!(cfg.routes[1].rewrite_rules().unwrap().len(), 1);

        let bad = [
            ("redirect = \"/x\"\nroot = \".\"", "cannot also set"),
            ("redirect = \"/x\"\nredirect_code = 200", "must be 301"),
            ("redirect = \"$nope\"", "unknown variable"),
            ("root = \".\"\nredirect_code = 301", "needs `redirect`"),
            ("root = \".\"\n[[route.rewrite]]\nmatch = \"(\"\nto = \"/\"", "valid regex"),
            ("root = \".\"\naccess = [\"allow nowhere\"]", "not an IP address"),
        ];
        for (route, want) in bad {
            let e = route_error(&format!("[[route]]\n{route}\n"));
            assert!(e.contains(want), "{route}: {e}");
        }
    }
}
