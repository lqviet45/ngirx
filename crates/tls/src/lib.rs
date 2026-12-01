//! TLS support for NgirX, built on [`rustls`] (with the `ring` provider).
//!
//! [`server_config`] turns the `[tls]` section of the config into a
//! [`rustls::ServerConfig`] that:
//!
//! - picks a certificate per connection from the client's SNI name
//!   ([`SniResolver`]): exact names first, then a one-label `*.` wildcard,
//!   then the default certificate;
//! - advertises `h2` and `http/1.1` via ALPN (or only `http/1.1` when
//!   `tls.http2 = false`).

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ngirx_config::{CertConfig, TlsConfig};
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

/// ALPN protocol id for HTTP/2.
pub const ALPN_H2: &[u8] = b"h2";
/// ALPN protocol id for HTTP/1.1.
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

pub mod acme;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("failed to read certificates from {path}: {source}")]
    Certs {
        path: PathBuf,
        #[source]
        source: rustls_pki_types::pem::Error,
    },
    #[error("no certificates found in {0}")]
    NoCerts(PathBuf),
    #[error("failed to read private key from {path}: {source}")]
    Key {
        path: PathBuf,
        #[source]
        source: rustls_pki_types::pem::Error,
    },
    #[error("{cert}: private key {key} does not match the certificate: {source}")]
    KeyMismatch {
        cert: PathBuf,
        key: PathBuf,
        #[source]
        source: rustls::Error,
    },
    #[error("{path}: unsupported private key: {source}")]
    UnsupportedKey {
        path: PathBuf,
        #[source]
        source: rustls::Error,
    },
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("tls: no certificates configured")]
    Empty,
    #[error("tls: could not create a placeholder certificate: {0}")]
    Placeholder(String),
}

/// Loads every certificate from a PEM file (leaf first, then intermediates).
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_file_iter(path)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|source| TlsError::Certs { path: path.to_owned(), source })?;
    if certs.is_empty() {
        return Err(TlsError::NoCerts(path.to_owned()));
    }
    Ok(certs)
}

/// Loads the first private key (PKCS#8, PKCS#1 or SEC1) from a PEM file.
pub fn load_private_key(path: &Path) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_file(path)
        .map_err(|source| TlsError::Key { path: path.to_owned(), source })
}

/// Loads a certificate chain and its key, and checks that they belong together.
pub fn load_certified_key(
    provider: &CryptoProvider,
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|source| TlsError::UnsupportedKey { path: key_path.to_owned(), source })?;
    let certified = CertifiedKey::new(certs, signing_key);
    match certified.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {}
        Err(source) => {
            return Err(TlsError::KeyMismatch {
                cert: cert_path.to_owned(),
                key: key_path.to_owned(),
                source,
            })
        }
    }
    Ok(Arc::new(certified))
}

/// Chooses a certificate from the SNI name in the ClientHello.
///
/// Lookup order: exact name, then `*.` + parent domain (one label deep, as
/// browsers do), then the default certificate. Lookups are a hash map hit;
/// nothing is allocated per handshake beyond a lowercase copy of the name
/// when the client sent upper case.
pub struct SniResolver {
    names: HashMap<String, Arc<CertifiedKey>>,
    default: Arc<CertifiedKey>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<_> = self.names.keys().collect();
        names.sort();
        f.debug_struct("SniResolver").field("names", &names).finish_non_exhaustive()
    }
}

impl SniResolver {
    /// Builds the resolver from `(domains, key)` pairs. `default` is an index
    /// into `entries`.
    pub fn new(
        entries: Vec<(Vec<String>, Arc<CertifiedKey>)>,
        default: usize,
    ) -> Result<Self, TlsError> {
        let default_key =
            entries.get(default).or(entries.first()).ok_or(TlsError::Empty)?.1.clone();
        let mut names = HashMap::new();
        for (domains, key) in entries {
            for domain in domains {
                names.insert(domain.trim().to_ascii_lowercase(), key.clone());
            }
        }
        Ok(Self { names, default: default_key })
    }

    /// Returns the certificate for `server_name` (the SNI value, if any).
    pub fn resolve_name(&self, server_name: Option<&str>) -> Arc<CertifiedKey> {
        let Some(name) = server_name else {
            return self.default.clone();
        };
        let lower;
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = name.to_ascii_lowercase();
            lower.as_str()
        } else {
            name
        };
        let name = name.trim_end_matches('.');
        if let Some(key) = self.names.get(name) {
            return key.clone();
        }
        if let Some((_, parent)) = name.split_once('.') {
            if !parent.is_empty() {
                let mut wildcard = String::with_capacity(parent.len() + 2);
                wildcard.push_str("*.");
                wildcard.push_str(parent);
                if let Some(key) = self.names.get(&wildcard) {
                    return key.clone();
                }
            }
        }
        self.default.clone()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.resolve_name(client_hello.server_name()))
    }
}

/// Certificate and key file paths for `cert`: the configured ones, or the
/// files in the ACME cache for `acme = true` certificates.
pub fn cert_paths(tls: &TlsConfig, cert: &CertConfig) -> Option<(PathBuf, PathBuf)> {
    if cert.acme {
        let dir = tls.acme.as_ref()?.cert_dir(cert.domains.first()?);
        Some((dir.join(acme::CERT_FILE), dir.join(acme::KEY_FILE)))
    } else {
        Some((cert.cert.clone()?, cert.key.clone()?))
    }
}

/// A throwaway self-signed certificate for `domains`.
fn placeholder(
    provider: &CryptoProvider,
    domains: &[String],
) -> Result<Arc<CertifiedKey>, TlsError> {
    let ck = rcgen::generate_simple_self_signed(domains.to_vec())
        .map_err(|e| TlsError::Placeholder(e.to_string()))?;
    let key = PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let signing_key = provider.key_provider.load_private_key(key)?;
    Ok(Arc::new(CertifiedKey::new(vec![ck.cert.der().clone()], signing_key)))
}

/// Builds the rustls server config for the `[tls]` section: loads every
/// certificate, wires up SNI and sets ALPN.
pub fn server_config(tls: &TlsConfig) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut entries = Vec::with_capacity(tls.certs.len());
    for cert in &tls.certs {
        let key = match cert_paths(tls, cert) {
            Some((cert_path, key_path)) if !cert.acme || cert_path.exists() => {
                load_certified_key(&provider, &cert_path, &key_path)?
            }
            // ACME certificate not issued yet: serve a self-signed stand-in
            // so the listener can start; it is swapped out once issued.
            _ => placeholder(&provider, &cert.domains)?,
        };
        entries.push((cert.domains.clone(), key));
    }
    let resolver = SniResolver::new(entries, tls.default_cert_index())?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = if tls.http2 {
        vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
    } else {
        vec![ALPN_HTTP11.to_vec()]
    };
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCert {
        cert: PathBuf,
        key: PathBuf,
    }

    fn write_cert(dir: &Path, name: &str, sans: &[&str]) -> TestCert {
        let sans: Vec<String> = sans.iter().map(|s| (*s).to_owned()).collect();
        let ck = rcgen::generate_simple_self_signed(sans).unwrap();
        let cert = dir.join(format!("{name}.pem"));
        let key = dir.join(format!("{name}.key"));
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        TestCert { cert, key }
    }

    fn tls_config(certs: Vec<CertConfig>, http2: bool) -> TlsConfig {
        TlsConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            http2,
            http2_max_concurrent_streams: 100,
            handshake_timeout_secs: 10,
            redirect_http: false,
            redirect_port: None,
            certs,
            acme: None,
        }
    }

    fn cert_config(c: &TestCert, domains: &[&str], default: bool) -> CertConfig {
        CertConfig {
            domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            cert: Some(c.cert.clone()),
            key: Some(c.key.clone()),
            acme: false,
            default,
        }
    }

    fn leaf(key: &CertifiedKey) -> Vec<u8> {
        key.cert[0].as_ref().to_vec()
    }

    #[test]
    fn resolves_by_sni() {
        let dir = tempfile::tempdir().unwrap();
        let provider = rustls::crypto::ring::default_provider();
        let load = |name: &str, sans: &[&str]| {
            let c = write_cert(dir.path(), name, sans);
            load_certified_key(&provider, &c.cert, &c.key).unwrap()
        };
        let a = load("a", &["a.test"]);
        let wild = load("wild", &["*.b.test"]);
        let def = load("def", &["default.test"]);
        let resolver = SniResolver::new(
            vec![
                (vec!["a.test".into()], a.clone()),
                (vec!["*.b.test".into(), "b.test".into()], wild.clone()),
                (vec!["default.test".into()], def.clone()),
            ],
            2,
        )
        .unwrap();

        assert_eq!(leaf(&resolver.resolve_name(Some("a.test"))), leaf(&a));
        assert_eq!(leaf(&resolver.resolve_name(Some("A.Test"))), leaf(&a));
        assert_eq!(leaf(&resolver.resolve_name(Some("x.b.test"))), leaf(&wild));
        assert_eq!(leaf(&resolver.resolve_name(Some("b.test"))), leaf(&wild));
        // Wildcards are one label deep.
        assert_eq!(leaf(&resolver.resolve_name(Some("x.y.b.test"))), leaf(&def));
        assert_eq!(leaf(&resolver.resolve_name(Some("other.test"))), leaf(&def));
        assert_eq!(leaf(&resolver.resolve_name(None)), leaf(&def));
    }

    #[test]
    fn builds_server_config_with_alpn() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_cert(dir.path(), "a", &["a.test"]);
        let b = write_cert(dir.path(), "b", &["b.test"]);
        let certs = vec![cert_config(&a, &["a.test"], false), cert_config(&b, &["b.test"], true)];

        let cfg = server_config(&tls_config(certs.clone(), true)).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let cfg = server_config(&tls_config(certs, false)).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn rejects_mismatched_key() {
        let dir = tempfile::tempdir().unwrap();
        let a = write_cert(dir.path(), "a", &["a.test"]);
        let b = write_cert(dir.path(), "b", &["b.test"]);
        let mixed = TestCert { cert: a.cert, key: b.key };
        let err = server_config(&tls_config(vec![cert_config(&mixed, &["a.test"], false)], true))
            .unwrap_err();
        assert!(matches!(err, TlsError::KeyMismatch { .. }), "{err:?}");
    }

    #[test]
    fn missing_files_are_reported() {
        let missing =
            TestCert { cert: "/nonexistent/cert.pem".into(), key: "/nonexistent/key.pem".into() };
        let err = server_config(&tls_config(vec![cert_config(&missing, &["a.test"], false)], true))
            .unwrap_err();
        assert!(matches!(err, TlsError::Certs { .. }), "{err:?}");
    }

    #[test]
    fn empty_cert_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("empty.pem");
        std::fs::write(&cert, "").unwrap();
        assert!(matches!(load_certs(&cert), Err(TlsError::NoCerts(_))));
    }
}
