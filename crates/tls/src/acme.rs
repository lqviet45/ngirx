//! Automatic certificates via ACME (RFC 8555) with the HTTP-01 challenge.
//!
//! For each `acme = true` certificate, [`run`] keeps `fullchain.pem` and
//! `privkey.pem` in `cache_dir/<CA>/<first domain>/` valid: it orders a new
//! certificate when the files are missing or when less than a third of the
//! certificate's lifetime is left (the renewal point Let's Encrypt
//! recommends, which also works for short-lived certificates). Challenge
//! answers are published in [`Challenges`]; the HTTP server must serve them
//! at `/.well-known/acme-challenge/<token>` on port 80.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use ngirx_config::{AcmeConfig, TlsConfig};
use tokio_util::sync::CancellationToken;

/// File name of the certificate chain inside a certificate's cache directory.
pub const CERT_FILE: &str = "fullchain.pem";
/// File name of the private key inside a certificate's cache directory.
pub const KEY_FILE: &str = "privkey.pem";
const ACCOUNT_FILE: &str = "account.json";

/// URL path prefix of HTTP-01 challenge requests.
pub const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Pending HTTP-01 challenge answers, by token.
#[derive(Debug, Default)]
pub struct Challenges {
    tokens: Mutex<HashMap<String, String>>,
}

impl Challenges {
    /// The key authorization for `token`, if a challenge is pending.
    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.lock().unwrap_or_else(|p| p.into_inner()).get(token).cloned()
    }

    /// Answers a request path, if it is a challenge we know about.
    pub fn answer(&self, path: &str) -> Option<String> {
        self.get(path.strip_prefix(CHALLENGE_PREFIX)?)
    }

    /// Publishes the answer for `token`.
    pub fn insert(&self, token: String, key_auth: String) {
        self.tokens.lock().unwrap_or_else(|p| p.into_inner()).insert(token, key_auth);
    }

    /// Withdraws the answer for `token`.
    pub fn remove(&self, token: &str) {
        self.tokens.lock().unwrap_or_else(|p| p.into_inner()).remove(token);
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AcmeError {
    #[error("ACME: {0}")]
    Protocol(#[from] instant_acme::Error),
    #[error("ACME: {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("ACME: {0}")]
    Other(String),
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> AcmeError + '_ {
    move |source| AcmeError::Io { path: path.to_owned(), source }
}

/// Validity window (notBefore, notAfter) of the first certificate in a PEM
/// file, or `None` if it cannot be read.
pub fn validity(cert_pem: &Path) -> Option<(SystemTime, SystemTime)> {
    use rustls_pki_types::pem::PemObject;
    let der = rustls_pki_types::CertificateDer::pem_file_iter(cert_pem).ok()?.next()?.ok()?;
    der_validity(der.as_ref())
}

/// Whether the certificate at `cert_pem` should be (re)issued at `now`.
pub fn needs_renewal(cert_pem: &Path, now: SystemTime) -> bool {
    match validity(cert_pem) {
        None => true,
        Some((not_before, not_after)) => {
            let lifetime = not_after.duration_since(not_before).unwrap_or_default();
            match not_after.duration_since(now) {
                Ok(left) => left < lifetime / 3,
                Err(_) => true, // already expired
            }
        }
    }
}

/// Keeps every `acme = true` certificate of `tls` issued and fresh until
/// `stop` fires. `on_update` runs after new files were written, so the
/// caller can reload its TLS config.
pub async fn run(
    tls: TlsConfig,
    challenges: Arc<Challenges>,
    on_update: impl Fn() + Send + Sync + 'static,
    stop: CancellationToken,
) {
    let Some(acme) = tls.acme.clone() else { return };
    let certs: Vec<Vec<String>> =
        tls.certs.iter().filter(|c| c.acme).map(|c| c.domains.clone()).collect();
    if certs.is_empty() {
        return;
    }
    if tls.listen.port() != 443 {
        tracing::info!(listen = %tls.listen, "ACME: HTTPS is not on port 443; make sure it is forwarded");
    }

    let mut account: Option<Account> = None;
    let mut backoff = Duration::from_secs(60);
    loop {
        let mut failed = false;
        for domains in &certs {
            let dir = acme.cert_dir(&domains[0]);
            if !needs_renewal(&dir.join(CERT_FILE), SystemTime::now()) {
                continue;
            }
            tracing::info!(domains = ?domains, "ACME: ordering certificate");
            let result = async {
                if account.is_none() {
                    account = Some(load_or_create_account(&acme).await?);
                }
                let acct = account.as_ref().expect("account was just set");
                issue(acct, domains, &challenges, &dir).await
            }
            .await;
            match result {
                Ok(()) => {
                    tracing::info!(domains = ?domains, dir = %dir.display(), "ACME: certificate issued");
                    on_update();
                }
                Err(e) => {
                    failed = true;
                    tracing::error!(domains = ?domains, error = %e, retry_in = ?backoff, "ACME: issuing failed");
                }
            }
        }
        // Check twice a day; after a failure retry sooner, backing off up to
        // 6 hours so CA rate limits are not hit.
        let wait = if failed {
            let w = backoff;
            backoff = (backoff * 2).min(Duration::from_secs(6 * 3600));
            w
        } else {
            backoff = Duration::from_secs(60);
            Duration::from_secs(12 * 3600)
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stop.cancelled() => return,
        }
    }
}

async fn load_or_create_account(acme: &AcmeConfig) -> Result<Account, AcmeError> {
    let path = acme.ca_dir().join(ACCOUNT_FILE);
    if let Ok(text) = std::fs::read_to_string(&path) {
        let creds: AccountCredentials = serde_json::from_str(&text)
            .map_err(|e| AcmeError::Other(format!("{}: {e}", path.display())))?;
        return Ok(Account::builder()?.from_credentials(creds).await?);
    }
    let contact = acme.email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, creds) = Account::builder()?
        .create(
            &NewAccount {
                contact: &contacts,
                terms_of_service_agreed: acme.agree_tos,
                only_return_existing: false,
            },
            acme.directory_url().to_owned(),
            None,
        )
        .await?;
    let json = serde_json::to_string_pretty(&creds).map_err(|e| AcmeError::Other(e.to_string()))?;
    write_private(&path, json.as_bytes())?;
    tracing::info!(path = %path.display(), "ACME: account created");
    Ok(account)
}

async fn issue(
    account: &Account,
    domains: &[String],
    challenges: &Challenges,
    dir: &Path,
) -> Result<(), AcmeError> {
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;

    let mut tokens = Vec::new();
    let result = async {
        let mut authorizations = order.authorizations();
        while let Some(authz) = authorizations.next().await {
            let mut authz = authz?;
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                other => return Err(AcmeError::Other(format!("authorization is {other:?}"))),
            }
            let mut challenge = authz
                .challenge(ChallengeType::Http01)
                .ok_or_else(|| AcmeError::Other("CA offered no http-01 challenge".into()))?;
            challenges
                .insert(challenge.token.clone(), challenge.key_authorization().as_str().to_owned());
            tokens.push(challenge.token.clone());
            challenge.set_ready().await?;
        }
        let status = order.poll_ready(&RetryPolicy::default()).await?;
        if status != OrderStatus::Ready {
            return Err(AcmeError::Other(format!(
                "order ended as {status:?}; is port 80 of every domain reachable and pointing here?"
            )));
        }
        let key_pem = order.finalize().await?;
        let chain_pem = order.poll_certificate(&RetryPolicy::default()).await?;
        Ok((key_pem, chain_pem))
    }
    .await;
    for token in &tokens {
        challenges.remove(token);
    }
    let (key_pem, chain_pem) = result?;

    std::fs::create_dir_all(dir).map_err(io_err(dir))?;
    // Key first: a new cert next to an old key would not load.
    write_private(&dir.join(KEY_FILE), key_pem.as_bytes())?;
    write_atomic(&dir.join(CERT_FILE), chain_pem.as_bytes())?;
    Ok(())
}

/// Writes `data` to `path` via a temporary file and rename.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), AcmeError> {
    write_with_mode(path, data, 0o644)
}

/// Like [`write_atomic`], readable by the owner only.
fn write_private(path: &Path, data: &[u8]) -> Result<(), AcmeError> {
    write_with_mode(path, data, 0o600)
}

fn write_with_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), AcmeError> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(io_err(parent))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(&tmp).map_err(io_err(&tmp))?;
    file.write_all(data).and_then(|()| file.sync_all()).map_err(io_err(&tmp))?;
    std::fs::rename(&tmp, path).map_err(io_err(path))
}

// --- Minimal DER reader for the certificate validity window -------------

/// Reads one DER TLV: returns (tag, content, rest).
fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// notBefore / notAfter of a DER-encoded X.509 certificate.
fn der_validity(cert: &[u8]) -> Option<(SystemTime, SystemTime)> {
    const SEQUENCE: u8 = 0x30;
    let (tag, cert, _) = tlv(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let (tag, tbs, _) = tlv(cert)?;
    if tag != SEQUENCE {
        return None;
    }
    let mut rest = tbs;
    // Optional [0] EXPLICIT version.
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.2;
    }
    let (_serial, _, rest) = tlv(rest)?;
    let (_sig_alg, _, rest) = tlv(rest)?;
    let (_issuer, _, rest) = tlv(rest)?;
    let (tag, validity, _) = tlv(rest)?;
    if tag != SEQUENCE {
        return None;
    }
    let (t1, not_before, rest) = tlv(validity)?;
    let (t2, not_after, _) = tlv(rest)?;
    Some((der_time(t1, not_before)?, der_time(t2, not_after)?))
}

/// Parses UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`).
fn der_time(tag: u8, value: &[u8]) -> Option<SystemTime> {
    let s = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &s[2..])
        }
        0x18 if s.len() == 14 => (s[..4].parse().ok()?, &s[4..]),
        _ => return None,
    };
    let num = |i: usize| rest.get(i..i + 2)?.parse::<i64>().ok();
    let (month, day, hour, min, sec) = (num(0)?, num(2)?, num(4)?, num(6)?, num(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    let secs = u64::try_from(secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert_with_validity(
        dir: &Path,
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> PathBuf {
        let mut params = rcgen::CertificateParams::new(vec!["acme.test".to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let path = dir.join(format!("{}-{}.pem", not_before.0, not_after.0));
        std::fs::write(&path, cert.pem()).unwrap();
        path
    }

    fn ymd(y: i64, m: i64, d: i64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(u64::try_from(days_from_civil(y, m, d) * 86_400).unwrap())
    }

    #[test]
    fn reads_validity_window() {
        let dir = tempfile::tempdir().unwrap();
        // UTCTime range and GeneralizedTime range (years >= 2050).
        let utc = cert_with_validity(dir.path(), (2026, 1, 1), (2026, 4, 1));
        assert_eq!(validity(&utc), Some((ymd(2026, 1, 1), ymd(2026, 4, 1))));
        let gen = cert_with_validity(dir.path(), (2049, 12, 31), (2051, 2, 28));
        assert_eq!(validity(&gen), Some((ymd(2049, 12, 31), ymd(2051, 2, 28))));
        assert_eq!(validity(&dir.path().join("missing.pem")), None);
    }

    #[test]
    fn renews_in_the_last_third() {
        let dir = tempfile::tempdir().unwrap();
        // 90-day certificate: renew when fewer than 30 days are left.
        let cert = cert_with_validity(dir.path(), (2026, 1, 1), (2026, 4, 1));
        assert!(!needs_renewal(&cert, ymd(2026, 2, 15)));
        assert!(needs_renewal(&cert, ymd(2026, 3, 5)));
        assert!(needs_renewal(&cert, ymd(2026, 5, 1)));
        assert!(needs_renewal(&dir.path().join("missing.pem"), ymd(2026, 1, 1)));
    }

    #[test]
    fn days_from_civil_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
    }

    #[test]
    fn challenge_answers() {
        let c = Challenges::default();
        c.insert("tok".into(), "tok.thumb".into());
        assert_eq!(c.answer("/.well-known/acme-challenge/tok").as_deref(), Some("tok.thumb"));
        assert_eq!(c.answer("/.well-known/acme-challenge/other"), None);
        assert_eq!(c.answer("/tok"), None);
        c.remove("tok");
        assert_eq!(c.answer("/.well-known/acme-challenge/tok"), None);
    }

    #[test]
    fn writes_files_atomically_with_private_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/privkey.pem");
        write_private(&path, b"secret").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!path.with_extension("tmp").exists());
    }
}
