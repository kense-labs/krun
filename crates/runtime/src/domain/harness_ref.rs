//! Harness identity (architecture `HarnessRef`).

use serde::{Deserialize, Serialize};

use super::digest::ContentDigest;
use crate::error::{Error, Result};

/// Where a harness comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessSource {
    LocalZip,
    CloudAcp,
}

/// Stable reference to an activated or listed harness.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HarnessRef {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub source: HarnessSource,
    /// Local content digest or cloud endpoint pin (opaque string at this layer).
    pub pin: String,
}

impl HarnessRef {
    pub fn local_zip(id: impl Into<String>, digest: ContentDigest) -> Result<Self> {
        let id = id.into();
        if id.is_empty() {
            return Err(Error::msg("harness id required"));
        }
        Ok(Self {
            id,
            version: None,
            source: HarnessSource::LocalZip,
            pin: digest.as_str().to_owned(),
        })
    }

    pub fn cloud_acp(id: impl Into<String>, endpoint_pin: impl Into<String>) -> Result<Self> {
        let id = id.into();
        let pin = endpoint_pin.into();
        if id.is_empty() || pin.is_empty() {
            return Err(Error::msg("cloud harness id and endpoint_pin required"));
        }
        Ok(Self {
            id,
            version: None,
            source: HarnessSource::CloudAcp,
            pin,
        })
    }
}
