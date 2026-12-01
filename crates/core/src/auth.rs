//! HTTP Basic authentication (`[route.basic_auth]`).
//!
//! Passwords are checked against bcrypt hashes. bcrypt is slow on purpose
//! (tens of milliseconds), so checks run on the blocking thread pool, and
//! credentials that passed are remembered by their SHA-256 digest so a
//! logged-in browser does not pay the bcrypt cost on every request. The
//! cache is bounded and starts empty on every reload, so removing a user
//! takes effect on the next reload.
//!
//! Wrong passwords cannot be cached, so the number of bcrypt checks running
//! at once is capped process-wide (one per CPU); when all slots are busy the
//! request is refused with `503` instead of queueing more CPU work. Unknown
//! user names are checked against a dummy hash of the same cost, so
//! response times do not reveal which names exist.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use http::header::{self, HeaderMap, HeaderValue};
use ngirx_config::BasicAuthConfig;
use tokio::sync::Semaphore;

/// Upper bound on remembered credentials per route.
const CACHE_LIMIT: usize = 1024;

type Digest = [u8; 32];

/// Salt and hash part of a valid bcrypt hash; prefixed with `$2b$<cost>$`
/// it is a dummy hash that costs as much to check as a real one.
const DUMMY_HASH_TAIL: &str = "N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

/// Concurrent bcrypt checks allowed in the whole process.
fn bcrypt_slots() -> &'static Semaphore {
    static SLOTS: OnceLock<Semaphore> = OnceLock::new();
    SLOTS
        .get_or_init(|| Semaphore::new(std::thread::available_parallelism().map_or(1, |n| n.get())))
}

/// Outcome of [`BasicAuth::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthResult {
    /// Valid credentials for this user.
    Ok(String),
    /// Missing or wrong credentials: answer `401`.
    Denied,
    /// Too many password checks are running: answer `503`.
    Busy,
}

#[derive(Debug)]
pub struct BasicAuth {
    /// `WWW-Authenticate` value sent with `401`.
    challenge: HeaderValue,
    users: HashMap<String, String>,
    /// Checked for unknown users, with the cost of the first real hash.
    dummy_hash: String,
    pass_credentials: bool,
    verified: Mutex<HashSet<Digest>>,
}

impl BasicAuth {
    /// Loads the users (reads the htpasswd file).
    pub fn new(cfg: &BasicAuthConfig) -> Result<Self, String> {
        let entries = cfg.entries()?;
        // `entries` only accepts `$2x$NN$...` hashes.
        let cost = entries.first().map_or("10", |(_, h)| &h[4..6]);
        let dummy_hash = format!("$2b${cost}${DUMMY_HASH_TAIL}");
        let users = entries.into_iter().collect();
        let challenge =
            HeaderValue::from_str(&format!("Basic realm=\"{}\", charset=\"UTF-8\"", cfg.realm))
                .map_err(|_| {
                    format!("basic_auth.realm {:?} is not a valid header value", cfg.realm)
                })?;
        Ok(Self {
            challenge,
            users,
            dummy_hash,
            pass_credentials: cfg.pass_credentials,
            verified: Mutex::default(),
        })
    }

    /// Whether `Authorization` is passed on to upstreams.
    pub fn pass_credentials(&self) -> bool {
        self.pass_credentials
    }

    pub fn challenge(&self) -> HeaderValue {
        self.challenge.clone()
    }

    /// Checks the request's `Authorization` header.
    pub async fn check(&self, headers: &HeaderMap) -> AuthResult {
        let Some((digest, user, password)) = parse(headers) else { return AuthResult::Denied };
        let known = self.users.get(&user);
        if known.is_some() && self.lock().contains(&digest) {
            return AuthResult::Ok(user);
        }
        let Ok(_slot) = bcrypt_slots().try_acquire() else {
            return AuthResult::Busy;
        };
        let hash = known.unwrap_or(&self.dummy_hash).clone();
        let ok =
            tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
                .await
                .unwrap_or(false);
        if !ok || known.is_none() {
            return AuthResult::Denied;
        }
        let mut cache = self.lock();
        if cache.len() >= CACHE_LIMIT {
            cache.clear();
        }
        cache.insert(digest);
        AuthResult::Ok(user)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashSet<Digest>> {
        self.verified.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Digest of the token, user and password from `Authorization: Basic ...`.
fn parse(headers: &HeaderMap) -> Option<(Digest, String, String)> {
    let encoded = strip_scheme(headers.get(header::AUTHORIZATION)?.as_bytes())?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((sha256(encoded), user.to_owned(), password.to_owned()))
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
            pass_credentials: false,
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
        assert_eq!(a.check(&headers(&basic("alice:s3cret"))).await, AuthResult::Ok("alice".into()));
        // Cached now; still correct.
        assert_eq!(a.check(&headers(&basic("alice:s3cret"))).await, AuthResult::Ok("alice".into()));
        assert_eq!(a.check(&headers(&basic("alice:wrong"))).await, AuthResult::Denied);
        assert_eq!(a.check(&headers(&basic("bob:s3cret"))).await, AuthResult::Denied);
        assert_eq!(a.check(&headers(&basic("alice"))).await, AuthResult::Denied);
        assert_eq!(a.check(&headers("Bearer abc")).await, AuthResult::Denied);
        assert_eq!(a.check(&headers("Basic !!!")).await, AuthResult::Denied);
        assert_eq!(a.check(&HeaderMap::new()).await, AuthResult::Denied);
        let lower = basic("alice:s3cret").replacen("Basic", "basic", 1);
        assert_eq!(a.check(&headers(&lower)).await, AuthResult::Ok("alice".into()));
    }

    #[tokio::test]
    async fn unknown_users_cost_a_bcrypt_check() {
        let a = auth();
        assert!(a.dummy_hash.starts_with("$2b$04$") && a.dummy_hash.len() == 60);
        // The dummy hash is well formed, so it is really checked (and
        // fails) instead of erroring out early.
        assert!(matches!(bcrypt::verify("x", &a.dummy_hash), Ok(false)));
        assert_eq!(a.check(&headers(&basic("mallory:x"))).await, AuthResult::Denied);
    }

    #[test]
    fn rejects_non_bcrypt_hashes() {
        let cfg = BasicAuthConfig {
            realm: "x".into(),
            htpasswd: None,
            users: vec!["alice:$apr1$abc$def".into()],
            pass_credentials: false,
        };
        assert!(BasicAuth::new(&cfg).unwrap_err().contains("not bcrypt"));
    }
}
