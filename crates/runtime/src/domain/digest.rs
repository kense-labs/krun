//! Content digest value object (architecture L1 / L1a).

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// SHA-256 digest of a harness package's raw zip bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentDigest(String);

impl ContentDigest {
    /// Parse `sha256:<hex>` (64 hex digits; stored lowercase).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self> {
        let raw = raw.as_ref().trim();
        let Some(hex) = raw.strip_prefix("sha256:") else {
            return Err(Error::msg("digest must use sha256:<hex>"));
        };
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::msg("digest hex must be 64 hexadecimal digits"));
        }
        Ok(Self(format!("sha256:{}", hex.to_ascii_lowercase())))
    }

    /// Digest of raw zip file bytes (architecture L1a).
    #[must_use]
    pub fn sha256_bytes(bytes: &[u8]) -> Self {
        let hash = Sha256::digest(bytes);
        let hex = hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
        Self(format!("sha256:{hex}"))
    }

    /// Build from already-computed hex (64 chars), without `sha256:` prefix.
    pub fn from_hex(hex: impl AsRef<str>) -> Result<Self> {
        Self::parse(format!("sha256:{}", hex.as_ref()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_prefix() {
        assert!(ContentDigest::parse("md5:ab").is_err());
    }

    #[test]
    fn accepts_sha256() {
        let hex = "a".repeat(64);
        let d = ContentDigest::parse(format!("sha256:{hex}")).unwrap();
        assert_eq!(d.as_str(), format!("sha256:{hex}"));
    }

    #[test]
    fn hashes_raw_bytes_stably() {
        let a = ContentDigest::sha256_bytes(b"hello");
        let b = ContentDigest::sha256_bytes(b"hello");
        let c = ContentDigest::sha256_bytes(b"world");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.as_str().starts_with("sha256:"));
    }
}
