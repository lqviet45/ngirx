//! Rewrite rules and redirect targets.
//!
//! Both use a small template language:
//!
//! - `$1`, `${1}`, `${name}`: a capture group of the rule's regex;
//! - `$scheme`, `$host`, `$request_uri`, `$uri`, `$query`, `$remote_addr`,
//!   `$server_port`: request values;
//! - `$$`: a literal `$`.
//!
//! Templates are parsed once when the config is loaded, so unknown variables
//! and missing groups are config errors, not runtime surprises.

use std::fmt::Write as _;
use std::net::IpAddr;

use regex_lite::Regex;
use serde::Deserialize;

/// `[[route.rewrite]]` as written in the config file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteConfig {
    /// Regex matched against the request path (without the query).
    #[serde(rename = "match")]
    pub pattern: String,
    /// Replacement path or URL. May use capture groups and variables.
    pub to: String,
    /// Answer with this redirect status (301, 302, 303, 307 or 308) instead
    /// of rewriting internally. A `to` starting with `http://` or `https://`
    /// always redirects, with 302 unless set.
    #[serde(default)]
    pub redirect: Option<u16>,
}

/// Request values a template can refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Var {
    Scheme,
    Host,
    RequestUri,
    Uri,
    Query,
    RemoteAddr,
    ServerPort,
}

impl Var {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "scheme" => Self::Scheme,
            "host" => Self::Host,
            "request_uri" => Self::RequestUri,
            "uri" => Self::Uri,
            "query" | "args" => Self::Query,
            "remote_addr" => Self::RemoteAddr,
            "server_port" => Self::ServerPort,
            _ => return None,
        })
    }
}

/// The values of [`Var`] for one request.
#[derive(Debug, Clone, Copy)]
pub struct RequestVars<'a> {
    pub scheme: &'a str,
    pub host: &'a str,
    /// Path as received, still percent-encoded.
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// The client's address (the TCP peer).
    pub remote_addr: IpAddr,
    /// Port of the listener that accepted the request.
    pub server_port: u16,
}

impl RequestVars<'_> {
    fn push(&self, var: Var, out: &mut String) {
        match var {
            Var::Scheme => out.push_str(self.scheme),
            Var::Host => out.push_str(self.host),
            Var::Uri => out.push_str(self.path),
            Var::Query => out.push_str(self.query.unwrap_or("")),
            Var::RemoteAddr => {
                let _ = write!(out, "{}", self.remote_addr);
            }
            Var::ServerPort => {
                let _ = write!(out, "{}", self.server_port);
            }
            Var::RequestUri => {
                out.push_str(self.path);
                if let Some(q) = self.query {
                    out.push('?');
                    out.push_str(q);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Lit(String),
    Group(usize),
    Var(Var),
}

/// A parsed replacement string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    parts: Vec<Part>,
}

impl Template {
    /// Parses `text`. Group names and numbers are resolved against `regex`;
    /// without one, only variables are allowed.
    pub fn parse(text: &str, regex: Option<&Regex>) -> Result<Self, String> {
        let mut parts = Vec::new();
        let mut lit = String::new();
        let mut rest = text;
        while let Some(pos) = rest.find('$') {
            lit.push_str(&rest[..pos]);
            rest = &rest[pos + 1..];
            let (name, after) = if let Some(braced) = rest.strip_prefix('{') {
                let end = braced.find('}').ok_or_else(|| format!("unclosed '${{' in {text:?}"))?;
                (&braced[..end], &braced[end + 1..])
            } else if rest.starts_with('$') {
                lit.push('$');
                rest = &rest[1..];
                continue;
            } else if rest.starts_with(|c: char| c.is_ascii_digit()) {
                let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
                (&rest[..end], &rest[end..])
            } else {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                (&rest[..end], &rest[end..])
            };
            if name.is_empty() {
                return Err(format!("lone '$' in {text:?}; write '$$' for a literal '$'"));
            }
            let part = if let Ok(n) = name.parse::<usize>() {
                match regex {
                    Some(re) if n < re.captures_len() => Part::Group(n),
                    Some(_) => {
                        return Err(format!("${name} in {text:?}: the regex has no such group"))
                    }
                    None => {
                        return Err(format!(
                            "${name} in {text:?}: there is no regex to capture from"
                        ))
                    }
                }
            } else if let Some(var) = Var::parse(name) {
                Part::Var(var)
            } else if let Some(i) =
                regex.and_then(|re| re.capture_names().position(|n| n == Some(name)))
            {
                Part::Group(i)
            } else {
                return Err(format!(
                    "unknown variable ${name} in {text:?} (known: $scheme, $host, $request_uri, $uri, $query, $remote_addr, $server_port, and capture groups)"
                ));
            };
            if !lit.is_empty() {
                parts.push(Part::Lit(std::mem::take(&mut lit)));
            }
            parts.push(part);
            rest = after;
        }
        lit.push_str(rest);
        if !lit.is_empty() {
            parts.push(Part::Lit(lit));
        }
        Ok(Self { parts })
    }

    /// What the expansion is known to start with, from its first part.
    fn start(&self) -> Start {
        match self.parts.first() {
            Some(Part::Lit(s)) if s.starts_with("http://") || s.starts_with("https://") => {
                Start::Url
            }
            Some(Part::Lit(s)) if s.starts_with('/') => Start::Path,
            Some(Part::Var(Var::Scheme)) => Start::Url,
            Some(Part::Var(Var::Uri | Var::RequestUri)) => Start::Path,
            _ => Start::Unknown,
        }
    }

    /// Fills in the template. `groups` are the capture groups (missing
    /// optional groups expand to nothing).
    pub fn expand(&self, vars: &RequestVars<'_>, groups: &[Option<&str>]) -> String {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Lit(s) => out.push_str(s),
                Part::Group(i) => out.push_str(groups.get(*i).copied().flatten().unwrap_or("")),
                Part::Var(v) => vars.push(*v, &mut out),
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    Path,
    Url,
    Unknown,
}

/// Makes a redirect target safe to send: a relative location starting with
/// several `/` or `\` (e.g. `//evil.com` from a request for `//evil.com/`)
/// would be read by browsers as another host, so the run is collapsed to
/// one `/`.
pub fn safe_location(location: String) -> String {
    let rest = location.trim_start_matches(['/', '\\']);
    if location.len() - rest.len() > 1 || location.starts_with('\\') {
        format!("/{rest}")
    } else {
        location
    }
}

/// Redirect statuses accepted in the config.
pub fn check_redirect_code(code: u16) -> Result<(), String> {
    match code {
        301 | 302 | 303 | 307 | 308 => Ok(()),
        _ => Err(format!("redirect code {code} must be 301, 302, 303, 307 or 308")),
    }
}

/// What a matching rule asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rewritten {
    /// Continue with this path (and query) on the same route.
    Internal { path: String, query: Option<String> },
    /// Answer with a redirect to this location.
    Redirect { location: String, code: u16 },
}

/// A compiled `[[route.rewrite]]` rule.
#[derive(Debug, Clone)]
pub struct RewriteRule {
    regex: Regex,
    to: Template,
    /// `Some` for redirects.
    redirect: Option<u16>,
}

impl RewriteRule {
    pub fn compile(cfg: &RewriteConfig) -> Result<Self, String> {
        let regex = Regex::new(&cfg.pattern)
            .map_err(|e| format!("rewrite match {:?} is not a valid regex: {e}", cfg.pattern))?;
        let to = Template::parse(&cfg.to, Some(&regex))?;
        let start = to.start();
        let redirect = match cfg.redirect {
            Some(code) => {
                check_redirect_code(code)?;
                Some(code)
            }
            None if start == Start::Url => Some(302),
            None => None,
        };
        if redirect.is_none() && start != Start::Path {
            return Err(format!(
                "rewrite to {:?} must start with '/', $uri or $request_uri (or set `redirect` \
                 for a redirect)",
                cfg.to
            ));
        }
        Ok(Self { regex, to, redirect })
    }

    /// Applies the rule if its regex matches `vars.path`.
    ///
    /// When the replacement has its own `?query`, the request's query is
    /// appended to it after `&`; a replacement ending in a bare `?` drops the
    /// request's query (like nginx); otherwise the request's query is kept.
    pub fn apply(&self, vars: &RequestVars<'_>) -> Option<Rewritten> {
        let caps = self.regex.captures(vars.path)?;
        let groups: Vec<Option<&str>> =
            (0..caps.len()).map(|i| caps.get(i).map(|m| m.as_str())).collect();
        let out = self.to.expand(vars, &groups);
        let (path, query) = match out.split_once('?') {
            Some((p, q)) => {
                let q = match vars.query {
                    Some(orig) if !q.is_empty() && !orig.is_empty() => format!("{q}&{orig}"),
                    _ => q.to_owned(),
                };
                (p.to_owned(), (!q.is_empty()).then_some(q))
            }
            None => (out, vars.query.filter(|q| !q.is_empty()).map(str::to_owned)),
        };
        Some(match self.redirect {
            Some(code) => {
                let mut location = path;
                if let Some(q) = query {
                    location.push('?');
                    location.push_str(&q);
                }
                Rewritten::Redirect { location: safe_location(location), code }
            }
            None => {
                // Validation makes sure `to` starts with a path; this only
                // guards against odd expansions.
                let path = if path.starts_with('/') { path } else { format!("/{path}") };
                Rewritten::Internal { path, query }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const VARS: RequestVars<'static> = RequestVars {
        scheme: "http",
        host: "example.com",
        path: "/old/a/b",
        query: Some("x=1"),
        remote_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)),
        server_port: 8443,
    };

    fn rule(pattern: &str, to: &str, redirect: Option<u16>) -> RewriteRule {
        RewriteRule::compile(&RewriteConfig { pattern: pattern.into(), to: to.into(), redirect })
            .unwrap()
    }

    fn err(pattern: &str, to: &str, redirect: Option<u16>) -> String {
        RewriteRule::compile(&RewriteConfig { pattern: pattern.into(), to: to.into(), redirect })
            .unwrap_err()
    }

    #[test]
    fn internal_rewrite_with_groups() {
        let r = rule("^/old/(?P<rest>.*)$", "/new/${rest}", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Internal { path: "/new/a/b".into(), query: Some("x=1".into()) })
        );
        assert_eq!(r.apply(&RequestVars { path: "/other", ..VARS }), None);
        let r = rule("^/old/(.*)$", "/v2/$1?lang=en", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Internal { path: "/v2/a/b".into(), query: Some("lang=en&x=1".into()) })
        );
        // A trailing '?' drops the original query, like nginx.
        let r = rule("^/old/(.*)$", "/v2/$1?", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Internal { path: "/v2/a/b".into(), query: None })
        );
        let r = rule("^/old/(.*)$", "$uri/x", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Internal { path: "/old/a/b/x".into(), query: Some("x=1".into()) })
        );
    }

    #[test]
    fn redirects() {
        let r = rule("^/old/(.*)$", "https://$host/new/$1", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Redirect {
                location: "https://example.com/new/a/b?x=1".into(),
                code: 302
            })
        );
        // `$scheme` at the start is an absolute URL, so it redirects.
        let r = rule("^/old/.*$", "$scheme://$host/new", None);
        assert_eq!(
            r.apply(&VARS),
            Some(Rewritten::Redirect { location: "http://example.com/new?x=1".into(), code: 302 })
        );
        // A group at the start is fine for a redirect (relative Location).
        let r = rule("^/go/(.*)$", "$1", Some(302));
        assert!(matches!(
            r.apply(&RequestVars { path: "/go/a", ..VARS }),
            Some(Rewritten::Redirect { .. })
        ));
        let r = rule("^/old(/.*)?$", "/new$1", Some(301));
        assert_eq!(
            r.apply(&RequestVars { path: "/old", query: None, ..VARS }),
            Some(Rewritten::Redirect { location: "/new".into(), code: 301 })
        );
    }

    #[test]
    fn templates() {
        let t = Template::parse("$scheme://$host$request_uri $$ $uri|$query", None).unwrap();
        assert_eq!(t.expand(&VARS, &[]), "http://example.com/old/a/b?x=1 $ /old/a/b|x=1");
        let t = Template::parse("$remote_addr:$server_port", None).unwrap();
        assert_eq!(t.expand(&VARS, &[]), "192.0.2.7:8443");
        assert!(Template::parse("$nope", None).unwrap_err().contains("unknown variable"));
        assert!(Template::parse("$1", None).unwrap_err().contains("no regex"));
        assert!(Template::parse("${host", None).unwrap_err().contains("unclosed"));
        assert!(Template::parse("a$", None).unwrap_err().contains("lone"));
    }

    #[test]
    fn rejects_bad_rules() {
        assert!(err("(", "/x", None).contains("not a valid regex"));
        assert!(err("^/(a)$", "/$2", None).contains("no such group"));
        assert!(err("^/a$", "/b", Some(200)).contains("must be 301"));
        assert!(err("^/a$", "b", None).contains("must start with '/'"));
        // Expansions that might not be a path cannot be internal rewrites.
        assert!(err("^/go/(.*)$", "$1", None).contains("must start with '/'"));
        assert!(err("^/(.*)$", "$host/x", None).contains("must start with '/'"));
    }

    #[test]
    fn no_open_redirect() {
        let r = rule("^/(.*)/$", "/$1", Some(301));
        for path in ["//evil.com/", "///evil.com/", "/\\evil.com/", "/\\/evil.com/"] {
            let out = r.apply(&RequestVars { path, query: None, ..VARS });
            assert_eq!(
                out,
                Some(Rewritten::Redirect { location: "/evil.com".into(), code: 301 }),
                "{path}"
            );
        }
        assert_eq!(safe_location("/a//b".into()), "/a//b");
        assert_eq!(safe_location("https://x/".into()), "https://x/");
        assert_eq!(safe_location("\\x".into()), "/x");
    }
}
