//! `request_headers` / `response_headers`: set or remove headers on a route,
//! like nginx's `proxy_set_header` and `add_header ... always`.
//!
//! Values are [`Template`]s, so they may use `$remote_addr`, `$host`,
//! `$scheme`, `$server_port`, `$request_uri`, `$uri` and `$query`. An empty
//! value removes the header.

use std::collections::BTreeMap;

use http::HeaderName;

use crate::rewrite::{RequestVars, Template};

/// Which side of the proxy a rule set applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Sent to the upstream (`request_headers`).
    Request,
    /// Sent to the client (`response_headers`).
    Response,
}

/// Headers that describe the connection or the body framing. Setting them
/// from the config would break the protocol, so they are refused.
const FRAMING: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "http2-settings",
];

/// One header rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderRule {
    pub name: HeaderName,
    /// `None` removes the header.
    pub value: Option<Template>,
}

impl HeaderRule {
    /// The value for this request; `None` removes the header.
    pub fn expand(&self, vars: &RequestVars<'_>) -> Option<String> {
        self.value.as_ref().map(|t| t.expand(vars, &[]))
    }
}

/// Parses a `request_headers` / `response_headers` table.
pub fn parse(table: &BTreeMap<String, String>, side: Side) -> Result<Vec<HeaderRule>, String> {
    let key = match side {
        Side::Request => "request_headers",
        Side::Response => "response_headers",
    };
    let mut rules = Vec::with_capacity(table.len());
    for (name, value) in table {
        let header = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| format!("{key}: {name:?} is not a valid header name"))?;
        let lower = header.as_str();
        if FRAMING.contains(&lower) {
            return Err(format!("{key}: {name:?} cannot be set (it belongs to the connection)"));
        }
        match (side, lower) {
            (Side::Request, "host") => {
                return Err(format!(
                    "{key}: use `preserve_host = true` instead of setting {name:?}"
                ));
            }
            (Side::Response, "content-encoding") => {
                return Err(format!("{key}: {name:?} cannot be set (it describes the body)"));
            }
            _ => {}
        }
        if value.chars().any(|c| c.is_control()) {
            return Err(format!("{key}: the value of {name:?} contains control characters"));
        }
        let value = if value.is_empty() {
            None
        } else {
            Some(Template::parse(value, None).map_err(|e| format!("{key}: {name:?}: {e}"))?)
        };
        if rules.iter().any(|r: &HeaderRule| r.name == header) {
            return Err(format!("{key}: {name:?} is listed twice (names are case-insensitive)"));
        }
        rules.push(HeaderRule { name: header, value });
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    }

    #[test]
    fn parses_and_expands() {
        let rules = parse(
            &table(&[
                ("X-Real-IP", "$remote_addr"),
                ("X-Powered-By", ""),
                ("X-Port", "$server_port"),
            ]),
            Side::Request,
        )
        .unwrap();
        let vars = RequestVars {
            scheme: "https",
            host: "example.com",
            path: "/",
            query: None,
            remote_addr: "2001:db8::1".parse().unwrap(),
            server_port: 443,
        };
        let out: Vec<_> = rules.iter().map(|r| (r.name.as_str(), r.expand(&vars))).collect();
        assert!(out.contains(&("x-real-ip", Some("2001:db8::1".into()))));
        assert!(out.contains(&("x-powered-by", None)));
        assert!(out.contains(&("x-port", Some("443".into()))));
    }

    #[test]
    fn refuses_bad_rules() {
        let err = |k: &str, v: &str, side| parse(&table(&[(k, v)]), side).unwrap_err();
        assert!(err("bad name", "x", Side::Request).contains("not a valid header name"));
        assert!(err("Content-Length", "1", Side::Response).contains("cannot be set"));
        assert!(err("Transfer-Encoding", "chunked", Side::Request).contains("cannot be set"));
        assert!(err("Host", "$host", Side::Request).contains("preserve_host"));
        assert!(err("Content-Encoding", "gzip", Side::Response).contains("describes the body"));
        assert!(err("X-A", "$nope", Side::Response).contains("unknown variable"));
        assert!(err("X-A", "a\nb", Side::Response).contains("control"));
        let dup = parse(&table(&[("X-A", "1"), ("x-a", "2")]), Side::Response).unwrap_err();
        assert!(dup.contains("twice"));
        assert!(parse(
            &table(&[("Strict-Transport-Security", "max-age=31536000")]),
            Side::Response
        )
        .is_ok());
    }
}
