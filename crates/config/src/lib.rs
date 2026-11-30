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
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use http::Uri;
use serde::Deserialize;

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
    #[error("{0}")]
    Invalid(String),
}

/// Top level configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    /// Routes are matched by host first, then by the longest path prefix.
    #[serde(default, rename = "route")]
    pub routes: Vec<RouteConfig>,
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            workers: 0,
            shutdown_timeout_secs: default_shutdown_timeout(),
            header_read_timeout_secs: default_header_read_timeout(),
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
}

fn default_path() -> String {
    "/".to_owned()
}

/// What a validated route does with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAction {
    Proxy { upstream: Uri, preserve_host: bool, timeout: Duration },
    Static { root: PathBuf, index: String },
}

/// Default upstream timeout when a proxy route does not set one.
pub const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

impl RouteConfig {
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

        match (&self.proxy, &self.root) {
            (Some(_), Some(_)) => Err(err("set either `proxy` or `root`, not both".into())),
            (None, None) => Err(err("one of `proxy` or `root` is required".into())),
            (Some(proxy), None) => {
                let upstream: Uri =
                    proxy.parse().map_err(|e| err(format!("invalid proxy URL {proxy:?}: {e}")))?;
                match upstream.scheme_str() {
                    Some("http") => {}
                    Some("https") => {
                        return Err(err(
                            "https upstreams are not supported yet (planned for a later release)"
                                .into(),
                        ))
                    }
                    _ => return Err(err(format!("proxy URL {proxy:?} must start with http://"))),
                }
                if upstream.authority().is_none() {
                    return Err(err(format!("proxy URL {proxy:?} has no host")));
                }
                if upstream.query().is_some() {
                    return Err(err(format!("proxy URL {proxy:?} must not contain a query")));
                }
                if self.index.is_some() {
                    return Err(err("`index` only applies to static (`root`) routes".into()));
                }
                let timeout =
                    self.timeout_secs.map(Duration::from_secs).unwrap_or(DEFAULT_UPSTREAM_TIMEOUT);
                if timeout.is_zero() {
                    return Err(err("timeout_secs must be greater than 0".into()));
                }
                Ok(RouteAction::Proxy { upstream, preserve_host: self.preserve_host, timeout })
            }
            (None, Some(root)) => {
                if self.preserve_host || self.timeout_secs.is_some() {
                    return Err(err(
                        "`preserve_host` and `timeout_secs` only apply to proxy routes".into(),
                    ));
                }
                let index = self.index.clone().unwrap_or_else(|| "index.html".into());
                if index.is_empty() || index.contains('/') || index.contains('\\') || index == ".."
                {
                    return Err(err(format!("index {index:?} must be a plain file name")));
                }
                Ok(RouteAction::Static { root: root.clone(), index })
            }
        }
    }
}

impl Config {
    /// Reads and validates a config file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|source| ConfigError::Io { path: path.to_owned(), source })?;
        Self::from_toml(&text)
    }

    /// Parses and validates config from a TOML string.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Config = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Checks every route and global setting.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.routes.is_empty() {
            return Err(ConfigError::Invalid(
                "no routes configured; add at least one [[route]] table".into(),
            ));
        }
        if self.server.header_read_timeout_secs == 0 {
            return Err(ConfigError::Invalid(
                "server.header_read_timeout_secs must be greater than 0".into(),
            ));
        }
        for (i, route) in self.routes.iter().enumerate() {
            route.action(i)?;
        }
        Ok(())
    }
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
            RouteAction::Proxy { upstream, timeout, preserve_host } => {
                assert_eq!(upstream, "http://127.0.0.1:3000");
                assert_eq!(timeout, DEFAULT_UPSTREAM_TIMEOUT);
                assert!(!preserve_host);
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
            RouteAction::Static { root: "/srv/www".into(), index: "home.html".into() }
        );
    }

    fn route_error(toml: &str) -> String {
        Config::from_toml(toml).unwrap_err().to_string()
    }

    #[test]
    fn rejects_bad_routes() {
        assert!(route_error("").contains("no routes"));
        assert!(route_error("[[route]]\npath = \"/\"").contains("one of `proxy` or `root`"));
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nroot = \"/x\"").contains("not both"));
        assert!(route_error("[[route]]\npath = \"api\"\nproxy = \"http://a\"")
            .contains("start with '/'"));
        assert!(route_error("[[route]]\nproxy = \"ftp://a\"").contains("http://"));
        assert!(route_error("[[route]]\nproxy = \"https://a\"").contains("not supported yet"));
        assert!(
            route_error("[[route]]\nhost = \"a*.b\"\nproxy = \"http://a\"").contains("wildcards")
        );
        assert!(
            route_error("[[route]]\nroot = \"/x\"\nindex = \"../etc\"").contains("plain file name")
        );
        assert!(route_error("[[route]]\nproxy = \"http://a\"\nbogus = 1").contains("unknown field"));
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
}
