//! Mutually pinned certificate helpers for additive agent transport.
//!
//! Default same-host Broker↔Agent IPC remains UDS/Named Pipe — this crate does
//! **not** replace peercred/DACL. ALPN is `krun-agent/1`.

#![forbid(unsafe_code)]

pub mod transport;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rcgen::generate_simple_self_signed;
use ring::digest::{SHA256, digest};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;

/// Application-Layer Protocol Negotiation id for krun agent direct.
pub const ALPN: &[u8] = b"krun-agent/1";

/// Default listen port for pinned-QUIC direct transport.
pub const DEFAULT_PORT: u16 = 47821;

#[derive(Debug, Error)]
pub enum PinnedQuicError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("identity: {0}")]
    Identity(String),
    #[error("untrusted_fingerprint")]
    UntrustedFingerprint,
    #[error("empty_trust_store")]
    EmptyTrustStore,
}

/// SHA-256 hex fingerprint of a certificate DER.
#[must_use]
pub fn fingerprint_der(der: &[u8]) -> String {
    digest(&SHA256, der)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// On-disk identity (cert + PKCS#8 key).
#[derive(Debug)]
pub struct Identity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

impl Identity {
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint_der(&self.cert_der)
    }

    pub fn cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.cert_der.clone())
    }

    pub fn private_key(&self) -> Result<PrivateKeyDer<'static>, PinnedQuicError> {
        Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.key_der.clone(),
        )))
    }

    /// Load or create identity under `dir` (`cert.der` / `key.der`).
    pub fn load_or_create(dir: &Path) -> Result<Self, PinnedQuicError> {
        fs::create_dir_all(dir)?;
        let cert_path = dir.join("cert.der");
        let key_path = dir.join("key.der");
        if cert_path.is_file() && key_path.is_file() {
            return Ok(Self {
                cert_der: fs::read(&cert_path)?,
                key_der: fs::read(&key_path)?,
            });
        }
        let made = generate_simple_self_signed(vec!["krun-agent".into()])
            .map_err(|e| PinnedQuicError::Identity(e.to_string()))?;
        let cert_der = made.cert.der().to_vec();
        let key_der = made.key_pair.serialize_der();
        write_private(&key_path, &key_der)?;
        fs::write(&cert_path, &cert_der)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&cert_path, fs::Permissions::from_mode(0o600));
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self { cert_der, key_der })
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), PinnedQuicError> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Allowlist of peer certificate fingerprints (lowercase hex).
#[derive(Debug, Default, Clone)]
pub struct TrustStore {
    fingerprints: BTreeSet<String>,
}

impl TrustStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, fp: impl Into<String>) {
        self.fingerprints.insert(fp.into().to_lowercase());
    }

    #[must_use]
    pub fn contains(&self, fp: &str) -> bool {
        self.fingerprints.contains(&fp.to_lowercase())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fingerprints.is_empty()
    }

    /// Verify peer cert DER against the allowlist.
    pub fn verify_cert_der(&self, der: &[u8]) -> Result<String, PinnedQuicError> {
        if self.is_empty() {
            return Err(PinnedQuicError::EmptyTrustStore);
        }
        let fp = fingerprint_der(der);
        if self.contains(&fp) {
            Ok(fp)
        } else {
            Err(PinnedQuicError::UntrustedFingerprint)
        }
    }

    pub fn load_lines(path: &Path) -> Result<Self, PinnedQuicError> {
        let mut store = Self::new();
        if !path.is_file() {
            return Ok(store);
        }
        for line in fs::read_to_string(path)?.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            store.insert(t);
        }
        Ok(store)
    }

    pub fn save_lines(&self, path: &Path) -> Result<(), PinnedQuicError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut body = String::new();
        for fp in &self.fingerprints {
            body.push_str(fp);
            body.push('\n');
        }
        fs::write(path, body)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

/// Layout helper for a direct-identity directory.
#[must_use]
pub fn identity_paths(dir: impl Into<PathBuf>) -> (PathBuf, PathBuf, PathBuf) {
    let dir = dir.into();
    (
        dir.join("cert.der"),
        dir.join("key.der"),
        dir.join("trusted"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("pinned-quic-{}-{n}-{seq}", std::process::id()))
    }

    #[test]
    fn alpn_is_krun_agent_v1() {
        assert_eq!(ALPN, b"krun-agent/1");
    }

    #[test]
    fn identity_roundtrip_and_fingerprint() {
        let dir = tmp();
        let id = Identity::load_or_create(&dir).expect("create");
        let fp = id.fingerprint();
        assert_eq!(fp.len(), 64);
        let id2 = Identity::load_or_create(&dir).expect("load");
        assert_eq!(id2.fingerprint(), fp);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_fingerprint_rejected() {
        let dir = tmp();
        let id = Identity::load_or_create(&dir).expect("id");
        let mut trust = TrustStore::new();
        trust.insert("0000000000000000000000000000000000000000000000000000000000000000");
        let err = trust
            .verify_cert_der(&id.cert_der)
            .expect_err("must reject");
        assert!(matches!(err, PinnedQuicError::UntrustedFingerprint));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_fingerprint_ok() {
        let dir = tmp();
        let id = Identity::load_or_create(&dir).expect("id");
        let mut trust = TrustStore::new();
        trust.insert(id.fingerprint());
        assert_eq!(
            trust.verify_cert_der(&id.cert_der).expect("ok"),
            id.fingerprint()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_trust_fails_closed() {
        let store = TrustStore::new();
        let err = store.verify_cert_der(&[1, 2, 3]).expect_err("empty");
        assert!(matches!(err, PinnedQuicError::EmptyTrustStore));
    }

    #[test]
    fn trust_file_mode_0600() {
        let dir = tmp();
        let path = dir.join("trusted");
        let mut store = TrustStore::new();
        store.insert("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789");
        store.save_lines(&path).expect("save");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "trusted must be 0600");
        }
        let loaded = TrustStore::load_lines(&path).unwrap();
        assert!(loaded.contains(
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
