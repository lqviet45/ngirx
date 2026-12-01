//! HTTP Basic authentication (`[route.basic_auth]`).
//!
//! Passwords are checked against bcrypt hashes. bcrypt is slow on purpose
//! (tens of milliseconds), so checks run on the blocking thread pool, and
//! credentials that passed are remembered by their SHA-256 digest so a
//! logged-in browser does not pay the bcrypt cost on every request. The
//! cache is bounded and starts empty on every reload, so removing a user
//! takes effect on the next reload.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use base64::Engine as _;
use http::header::{self, HeaderMap, HeaderValue};
use ngirx_config::BasicAuthConfig;

/// Upper bound on remembered credentials per route.
const CACHE_LIMIT: usize = 1024;

type Digest = [u8; 32];

#[derive(Debug)]
pub struct BasicAuth {
    /// `WWW-Authenticate` value sent with `401`.
    challenge: HeaderValue,
    users: HashMap<String, String>,
    verified: Mutex<HashSet<Digest>>,
}

impl BasicAuth {
    /// Loads the users (reads the htpasswd file).
    pub fn new(cfg: &BasicAuthConfig) -> Result<Self, String> {
        let users = cfg.entries()?.into_iter().collect();
        let challenge =
            HeaderValue::from_str(&format!("Basic realm=\"{}\", charset=\"UTF-8\"", cfg.realm))
                .map_err(|_| {
                    format!("basic_auth.realm {:?} is not a valid header value", cfg.realm)
                })?;
        Ok(Self { challenge, users, verified: Mutex::default() })
    }

    pub fn challenge(&self) -> HeaderValue {
        self.challenge.clone()
    }

    /// Whether the request carries valid credentials. Returns the user name.
    pub async fn check(&self, headers: &HeaderMap) -> Option<String> {
        let value = headers.get(header::AUTHORIZATION)?.as_bytes();
        let encoded = strip_scheme(value)?;
        let digest = sha256(encoded);
        let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (user, password) = decoded.split_once(':')?;
        let hash = self.users.get(user)?;
        if self.lock().contains(&digest) {
            return Some(user.to_owned());
        }
        let (hash, password) = (hash.clone(), password.to_owned());
        let ok =
            tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
                .await
                .unwrap_or(false);
        if !ok {
            return None;
        }
        let mut cache = self.lock();
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(digest);
        Some(user.to_owned())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<Digest>> {
        self.verified.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// `Basic <token>` (scheme case-insensitive) to `<token>`.
fn strip_scheme(value: &[u8]) -> Option<&[u8]> {
    let (scheme, rest) = value.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let start = rest.iter().position(|b| *b != b' ')?;
    let token = &rest[start..];
    let end = token.iter().rposition(|b| *b != b' ').map_or(0, |i| i + 1);
    Some(&token[..end])
}

fn sha256(data: &[u8]) -> Digest {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> BasicAuth {
        let hash = bcrypt::hash("s3cret", 4).unwrap();
        BasicAuth::new(&BasicAuthConfig {
            realm: "Admin".into(),
            htpasswd: None,
            users: vec![format!("alice:{hash}")],
        })
        .unwrap()
    }

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    fn basic(user_pass: &str) -> String {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(user_pass))
    }

    #[tokio::test]
    async fn checks_credentials() {
        let a = auth();
        assert_eq!(a.challenge(), "Basic realm=\"Admin\", charset=\"UTF-8\"");
        assert_eq!(a.check(&headers(&basic("alice:s3cret"))).await.as_deref(), Some("alice"));
        // Cached now; still correct.
        assert_eq!(a.check(&headers(&basic("alice:s3cret"))).await.as_deref(), Some("alice"));
        assert_eq!(a.check(&headers(&basic("alice:wrong"))).await, None);
        assert_eq!(a.check(&headers(&basic("bob:s3cret"))).await, None);
        assert_eq!(a.check(&headers(&basic("alice"))).await, None);
        assert_eq!(a.check(&headers("Bearer abc")).await, None);
        assert_eq!(a.check(&headers("Basic !!!")).await, None);
        assert_eq!(a.check(&HeaderMap::new()).await, None);
        let lower = basic("alice:s3cret").replacen("Basic", "basic", 1);
        assert_eq!(a.check(&headers(&lower)).await.as_deref(), Some("alice"));
    }

    #[test]
    fn rejects_non_bcrypt_hashes() {
        let cfg = BasicAuthConfig {
            realm: "x".into(),
            htpasswd: None,
            users: vec!["alice:$apr1$abc$def".into()],
        };
        assert!(BasicAuth::new(&cfg).unwrap_err().contains("not bcrypt"));
    }
}
