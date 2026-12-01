//! Host + path routing.
//!
//! Selection works like nginx's `server_name` + `location` prefix matching:
//!
//! 1. Pick the most specific host pattern that matches the request host:
//!    an exact name beats a wildcard (`*.example.com`, longer suffix wins),
//!    which beats routes without a host.
//! 2. Within that host, pick the route with the longest matching path prefix.
//!
//! There is no fallback to a less specific host once one has matched, so a
//! host's routes are fully isolated from each other.

use std::sync::Arc;

use ngirx_config::{
    AccessRules, Config, ConfigError, HeaderRule, HealthCheckConfig, RewriteRule, RouteAction,
};

use crate::auth::BasicAuth;
use crate::cache::Cache;
use crate::metrics::{Metrics, RouteMetrics};
use crate::ratelimit::RateLimiter;
use crate::upstream::UpstreamPool;
use crate::upstream_tls::TlsUpstream;

#[derive(Debug, Clone, PartialEq, Eq)]
enum HostPattern {
    Any,
    /// `*.example.com`, stored as `.example.com`.
    Suffix(String),
    Exact(String),
}

impl HostPattern {
    fn parse(host: Option<&str>) -> Self {
        match host.map(|h| h.trim().to_ascii_lowercase()) {
            None => Self::Any,
            Some(h) if h == "*" => Self::Any,
            Some(h) => match h.strip_prefix('*') {
                Some(suffix) => Self::Suffix(suffix.to_owned()),
                None => Self::Exact(h),
            },
        }
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(h) => h == host,
            Self::Suffix(s) => host.len() > s.len() && host.ends_with(s.as_str()),
        }
    }

    /// Higher is more specific.
    fn rank(&self) -> (u8, usize) {
        match self {
            Self::Any => (0, 0),
            Self::Suffix(s) => (1, s.len()),
            Self::Exact(_) => (2, 0),
        }
    }
}

/// One compiled route.
#[derive(Debug, Clone)]
pub struct Route {
    /// Position of the route in the config file, used in logs.
    pub index: usize,
    host: HostPattern,
    /// Path prefix without a trailing slash (`""` for `/`).
    prefix: String,
    pub strip_prefix: bool,
    pub action: RouteAction,
    /// `[[route.rewrite]]` rules, tried in order.
    pub rewrites: Vec<RewriteRule>,
    /// Upstream pool, for proxy routes.
    pub pool: Option<Arc<UpstreamPool>>,
    /// `allow` / `deny` rules, when `access` is set.
    pub access: Option<AccessRules>,
    /// Response cache, when `[route.cache]` is set.
    pub cache: Option<Arc<Cache>>,
    /// HTTP Basic authentication, when `[route.basic_auth]` is set.
    pub auth: Option<Arc<BasicAuth>>,
    /// Per-client rate limiter, when `[route.rate_limit]` is set.
    pub limiter: Option<Arc<RateLimiter>>,
    /// Metrics for this route, once attached with [`Router::attach_metrics`].
    pub metrics: Option<Arc<RouteMetrics>>,
    /// Client for `https://` upstreams.
    pub tls: Option<TlsUpstream>,
    /// `request_headers`, applied to proxied requests.
    pub request_headers: Vec<HeaderRule>,
    /// `response_headers`, applied to every response of the route.
    pub response_headers: Vec<HeaderRule>,
    /// `max_body_kb` in bytes.
    pub max_body: Option<u64>,
}

impl Route {
    fn path_matches(&self, path: &str) -> bool {
        match path.strip_prefix(self.prefix.as_str()) {
            Some(rest) => rest.is_empty() || rest.starts_with('/'),
            None => false,
        }
    }

    /// The path a handler should see, after `strip_prefix` is applied.
    pub fn rewrite_path<'a>(&self, path: &'a str) -> std::borrow::Cow<'a, str> {
        if !self.strip_prefix {
            return path.into();
        }
        match path.strip_prefix(self.prefix.as_str()) {
            Some("") | None => "/".into(),
            Some(rest) => rest.into(),
        }
    }

    /// Human readable label for logs, e.g. `example.com/api`.
    pub fn label(&self) -> String {
        let host = match &self.host {
            HostPattern::Any => "*".to_owned(),
            HostPattern::Suffix(s) => format!("*{s}"),
            HostPattern::Exact(h) => h.clone(),
        };
        format!("{host}{}", if self.prefix.is_empty() { "/" } else { &self.prefix })
    }
}

/// Immutable routing table built from a [`Config`].
#[derive(Debug, Clone)]
pub struct Router {
    /// Grouped by host pattern, most specific group first; paths within a
    /// group sorted longest first.
    groups: Vec<(HostPattern, Vec<Route>)>,
}

impl Router {
    pub fn new(config: &Config) -> Result<Self, ConfigError> {
        let mut groups: Vec<(HostPattern, Vec<Route>)> = Vec::new();
        // One TLS client (trust store and connection pool) per distinct
        // upstream TLS setting, shared by the routes that use it.
        let mut tls_clients: std::collections::HashMap<ngirx_config::UpstreamTls, TlsUpstream> =
            std::collections::HashMap::new();
        for (index, rc) in config.routes.iter().enumerate() {
            let action = rc.action(index).map_err(|e| rc.locate(e))?;
            let host = HostPattern::parse(rc.host.as_deref());
            let prefix = rc.path.trim_end_matches('/').to_owned();
            let route_err = |message: String| rc.locate(ConfigError::Route { index, message });
            let (pool, tls) = match &action {
                RouteAction::Proxy(p) => {
                    let tls = match &p.tls {
                        Some(cfg) => {
                            if !cfg.verify {
                                tracing::warn!(
                                    host = ?rc.host, path = %rc.path,
                                    "upstream_tls_verify = false: upstream certificates are not checked"
                                );
                            }
                            if let Some(shared) = tls_clients.get(cfg) {
                                Some(shared.clone())
                            } else {
                                let client = TlsUpstream::new(cfg).map_err(route_err)?;
                                tls_clients.insert(cfg.clone(), client.clone());
                                Some(client)
                            }
                        }
                        None => None,
                    };
                    (Some(Arc::new(UpstreamPool::new(p))), tls)
                }
                RouteAction::Static { .. }
                | RouteAction::Redirect { .. }
                | RouteAction::Status(_) => (None, None),
            };
            let access = AccessRules::parse(&rc.access)
                .map_err(|message| rc.locate(ConfigError::Route { index, message }))?;
            let access = (!access.is_empty()).then_some(access);
            let auth = match &rc.basic_auth {
                Some(cfg) => Some(Arc::new(
                    BasicAuth::new(cfg)
                        .map_err(|message| rc.locate(ConfigError::Route { index, message }))?,
                )),
                None => None,
            };
            let rewrites = rc
                .rewrite_rules()
                .map_err(|message| rc.locate(ConfigError::Route { index, message }))?;
            let route = Route {
                index,
                host: host.clone(),
                prefix,
                strip_prefix: rc.strip_prefix,
                action,
                rewrites,
                access,
                cache: rc.cache.as_ref().map(|c| Arc::new(Cache::new(c))),
                auth,
                pool,
                limiter: rc.rate_limit.as_ref().map(|rl| Arc::new(RateLimiter::new(rl))),
                metrics: None,
                tls,
                request_headers: rc.request_header_rules().map_err(route_err)?,
                response_headers: rc.response_header_rules().map_err(route_err)?,
                max_body: rc.max_body_bytes(),
            };
            match groups.iter_mut().find(|(h, _)| *h == host) {
                Some((_, routes)) => {
                    if routes.iter().any(|r| r.prefix == route.prefix) {
                        return Err(rc.locate(ConfigError::Route {
                            index,
                            message: format!("duplicate route for {}", route.label()),
                        }));
                    }
                    routes.push(route)
                }
                None => groups.push((host, vec![route])),
            }
        }
        groups.sort_by_key(|g| std::cmp::Reverse(g.0.rank()));
        for (_, routes) in &mut groups {
            routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
        }
        Ok(Self { groups })
    }

    /// All routes, most specific first.
    pub fn routes(&self) -> impl Iterator<Item = &Route> {
        self.groups.iter().flat_map(|(_, routes)| routes.iter())
    }

    /// Connects every route to its counters in `metrics` (by label, so the
    /// series continue across reloads).
    pub fn attach_metrics(&mut self, metrics: &Metrics) {
        for (_, routes) in &mut self.groups {
            for route in routes {
                route.metrics = Some(metrics.route(&route.label()));
            }
        }
    }

    /// Every upstream pool together with its route's health check settings.
    /// The route's TLS client comes along, for health checks of `https://`
    /// upstreams.
    pub fn pools(
        &self,
    ) -> impl Iterator<Item = (&Arc<UpstreamPool>, Option<&HealthCheckConfig>, Option<&TlsUpstream>)>
    {
        self.groups.iter().flat_map(|(_, routes)| routes.iter()).filter_map(|r| {
            let RouteAction::Proxy(p) = &r.action else { return None };
            r.pool.as_ref().map(|pool| (pool, p.health_check.as_ref(), r.tls.as_ref()))
        })
    }

    /// Finds the route for a request. `host` must already be normalized
    /// with [`normalize_host`].
    pub fn find(&self, host: &str, path: &str) -> Option<&Route> {
        let (_, routes) = self.groups.iter().find(|(pattern, _)| pattern.matches(host))?;
        routes.iter().find(|r| r.path_matches(path))
    }
}

/// Normalizes a request path before routing, the way nginx does before
/// matching `location`s, so that `/x/../admin`, `//admin` or `/%61dmin`
/// cannot slip past the `/admin` route's rules to an upstream that
/// normalizes paths itself:
///
/// - `%XX` escapes of unreserved characters (`A-Z a-z 0-9 - . _ ~`) are
///   decoded; other escapes are kept, with upper-case hex digits;
/// - runs of `/` are merged; `.` segments are dropped and `..` removes the
///   previous segment;
/// - a trailing `/` (or a final `.` / `..`) is kept as a trailing `/`.
///
/// Returns `None` (answer `400`) for paths that climb above `/`, that do not
/// start with `/`, or that contain an encoded `/` or `\` (`%2F`, `%5C`), a
/// raw `\`, NUL or a malformed escape, or a segment that is empty, `.` or
/// `..` before a `;` (`/..;/admin`, `/;x/admin`): upstreams disagree on
/// what those mean.
pub fn normalize_path(raw: &str) -> Option<String> {
    let rest = raw.strip_prefix('/')?;
    let mut segments: Vec<String> = Vec::new();
    let mut parts = rest.split('/').peekable();
    let mut trailing = false;
    while let Some(part) = parts.next() {
        let last = parts.peek().is_none();
        let seg = decode_unreserved(part)?;
        // `;params` are ignored by Java servers: `..;` is `..` and `;x` is an
        // empty segment there. Refuse those instead of guessing.
        if let Some((name, _)) = seg.split_once(';') {
            if matches!(name, "" | "." | "..") {
                return None;
            }
        }
        match seg.as_str() {
            "" | "." => trailing = last,
            ".." => {
                segments.pop()?;
                trailing = last;
            }
            _ => {
                segments.push(seg);
                trailing = false;
            }
        }
    }
    let mut out = String::with_capacity(raw.len());
    for seg in &segments {
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() || trailing {
        out.push('/');
    }
    Some(out)
}

/// Decodes unreserved `%XX` escapes in one path segment and checks the rest.
fn decode_unreserved(seg: &str) -> Option<String> {
    let mut out = String::with_capacity(seg.len());
    let mut rest = seg;
    while let Some(pos) = rest.find(['%', '\\', '\0']) {
        out.push_str(&rest[..pos]);
        if !rest[pos..].starts_with('%') {
            return None;
        }
        let hex = rest.get(pos + 1..pos + 3)?;
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let value = u8::from_str_radix(hex, 16).ok()?;
        if matches!(value, 0 | b'/' | b'\\') {
            return None;
        }
        if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(value));
        } else {
            out.push('%');
            out.push_str(&hex.to_ascii_uppercase());
        }
        rest = &rest[pos + 3..];
    }
    out.push_str(rest);
    Some(out)
}

/// Lowercases a `Host` value and strips the port (IPv6 aware).
pub fn normalize_host(raw: &str) -> String {
    let raw = raw.trim();
    let host = if raw.starts_with('[') {
        // [::1]:8080 -> [::1]
        match raw.find(']') {
            Some(end) => &raw[..=end],
            None => raw,
        }
    } else {
        match raw.rsplit_once(':') {
            Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => raw,
        }
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router(toml: &str) -> Router {
        Router::new(&Config::from_toml(toml).unwrap()).unwrap()
    }

    fn hit(r: &Router, host: &str, path: &str) -> Option<usize> {
        r.find(&normalize_host(host), path).map(|r| r.index)
    }

    const TABLE: &str = r#"
        [[route]]
        root = "/srv/default"                     # 0

        [[route]]
        path = "/api"
        proxy = "http://127.0.0.1:1"              # 1

        [[route]]
        host = "example.com"
        root = "/srv/example"                     # 2

        [[route]]
        host = "example.com"
        path = "/api/"
        proxy = "http://127.0.0.1:2"              # 3

        [[route]]
        host = "*.example.com"
        proxy = "http://127.0.0.1:3"              # 4

        [[route]]
        host = "*.eu.example.com"
        proxy = "http://127.0.0.1:4"              # 5
    "#;

    #[test]
    fn picks_most_specific_host_then_longest_path() {
        let r = router(TABLE);
        assert_eq!(hit(&r, "other.org", "/"), Some(0));
        assert_eq!(hit(&r, "other.org", "/api"), Some(1));
        assert_eq!(hit(&r, "other.org", "/api/users"), Some(1));
        assert_eq!(hit(&r, "other.org", "/apix"), Some(0));
        assert_eq!(hit(&r, "Example.COM:8080", "/"), Some(2));
        assert_eq!(hit(&r, "example.com", "/api/v1"), Some(3));
        assert_eq!(hit(&r, "example.com", "/api"), Some(3));
        assert_eq!(hit(&r, "www.example.com", "/api"), Some(4));
        assert_eq!(hit(&r, "a.eu.example.com", "/"), Some(5));
    }

    #[test]
    fn no_fallback_across_hosts() {
        let r = router(
            r#"
            [[route]]
            root = "/srv"
            [[route]]
            host = "api.example.com"
            path = "/v1"
            proxy = "http://127.0.0.1:1"
            "#,
        );
        assert_eq!(hit(&r, "api.example.com", "/v1/x"), Some(1));
        assert_eq!(hit(&r, "api.example.com", "/"), None);
    }

    #[test]
    fn strip_prefix_rewrites_path() {
        let r = router(
            r#"
            [[route]]
            path = "/app/"
            root = "/srv"
            strip_prefix = true
            "#,
        );
        let route = r.find("x", "/app/a/b.css").unwrap();
        assert_eq!(route.rewrite_path("/app/a/b.css"), "/a/b.css");
        assert_eq!(route.rewrite_path("/app"), "/");
    }

    #[test]
    fn rejects_duplicates() {
        let cfg = Config::from_toml(
            "[[route]]\npath=\"/a\"\nroot=\"/x\"\n[[route]]\npath=\"/a/\"\nroot=\"/y\"",
        )
        .unwrap();
        assert!(Router::new(&cfg).unwrap_err().to_string().contains("duplicate"));
    }

    #[test]
    fn normalizes_paths() {
        let n = |p: &str| normalize_path(p);
        assert_eq!(n("/").as_deref(), Some("/"));
        assert_eq!(n("/a/b").as_deref(), Some("/a/b"));
        assert_eq!(n("/a/b/").as_deref(), Some("/a/b/"));
        assert_eq!(n("//admin/x").as_deref(), Some("/admin/x"));
        assert_eq!(n("/x/../admin/x").as_deref(), Some("/admin/x"));
        assert_eq!(n("/x/%2e%2E/admin").as_deref(), Some("/admin"));
        assert_eq!(n("/%61dmin/x").as_deref(), Some("/admin/x"));
        assert_eq!(n("/./a/./b/.").as_deref(), Some("/a/b/"));
        assert_eq!(n("/a/..").as_deref(), Some("/"));
        assert_eq!(n("/.well-known/acme-challenge/../../admin/x").as_deref(), Some("/admin/x"));
        assert_eq!(n("/a%20b/%e2%82%ac").as_deref(), Some("/a%20b/%E2%82%AC"));
        for bad in [
            "/..",
            "/a/../..",
            "/%2e%2e/x",
            "/a%2fb",
            "/a%2F..",
            "/a%5cb",
            "/a\\b",
            "/a%00",
            "/a%zz",
            "/a%2",
            "/a%+1",
            "admin",
            "",
        ] {
            assert_eq!(n(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn normalizes_hosts() {
        assert_eq!(normalize_host("Example.com:443"), "example.com");
        assert_eq!(normalize_host("example.com."), "example.com");
        assert_eq!(normalize_host("[::1]:8080"), "[::1]");
        assert_eq!(normalize_host("[::1]"), "[::1]");
        assert_eq!(normalize_host("localhost"), "localhost");
    }
}
