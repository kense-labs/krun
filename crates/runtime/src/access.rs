//! Access and policy modes aligned with host executor manifests.

use serde::{Deserialize, Serialize};

/// Coarse launch access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Confine the command to the workspace policy (default for agent tools).
    #[default]
    Workspace,
    /// No workspace sandbox; still subject to degradation + host policy.
    Unrestricted,
}

/// Filesystem policy — host filesystem mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilesystemMode {
    #[default]
    Inspect,
    WorkspaceWrite,
    RepositoryInit,
}

/// Network policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No network. Default fail-closed.
    #[default]
    None,
    /// Allowlisted egress only; backends must mediate or refuse.
    Mediated {
        /// Exact host grants (no wildcards). Port optional.
        allow: Vec<NetworkGrant>,
    },
    /// Full egress. Widens surface; never the silent default.
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkGrant {
    pub host: String,
    pub port: Option<u16>,
}

impl NetworkGrant {
    pub fn new(host: impl Into<String>, port: Option<u16>) -> Result<Self, String> {
        let host = host.into();
        if host.is_empty() || host.contains(['/', '\\', ' ', '*', '?']) {
            return Err(format!("invalid network grant host: {host:?}"));
        }
        Ok(Self { host, port })
    }
}

impl NetworkMode {
    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// What to do when the preferred sandbox cannot start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradationMode {
    /// Refuse execution if sandbox/backend probe fails (default).
    #[default]
    FailClosed,
    /// Explicit opt-in: process-group/Job + capture only (outer VM/container assumed).
    ProcessHost,
    /// Explicit opt-in: unsandboxed host (debug / trusted only).
    UnrestrictedHost,
}
