//! Explicit authority supplied by Core, never by an ACP tool argument.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCapabilities {
    /// Builtins available on the host, scoped to the activation workspace.
    #[serde(default)]
    pub tools_admitted: Vec<String>,
    #[serde(default)]
    pub network: Vec<tools::NetworkRule>,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}
