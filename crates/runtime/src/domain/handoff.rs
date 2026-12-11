//! Task handoff state machine (architecture §13 · H1–H10).

use serde::{Deserialize, Serialize};

use crate::domain::HarnessRef;

/// Opaque refs: krun passes through; Core interprets (H10).
pub type OpaqueRef = serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceBindMode {
    LocalMount,
    UploadSnapshot,
    RemoteExisting,
    ReadOnly,
}

impl WorkspaceBindMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local_mount" => Some(Self::LocalMount),
            "upload_snapshot" => Some(Self::UploadSnapshot),
            "remote_existing" => Some(Self::RemoteExisting),
            "read_only" => Some(Self::ReadOnly),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalMount => "local_mount",
            Self::UploadSnapshot => "upload_snapshot",
            Self::RemoteExisting => "remote_existing",
            Self::ReadOnly => "read_only",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceBind {
    pub mode: WorkspaceBindMode,
    /// Absolute workspace path when mode needs a host/guest bind root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl WorkspaceBind {
    /// Resilience §4 failure conditions (local checks; cloud modes FailClosed until R5).
    pub fn validate_for_handoff(&self) -> Result<(), String> {
        match self.mode {
            WorkspaceBindMode::LocalMount => {
                let Some(raw) = self
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err("local_mount requires workspace_bind.path".into());
                };
                let p = std::path::Path::new(raw);
                if !p.is_absolute() {
                    return Err("local_mount path must be absolute".into());
                }
                crate::path_harden::harden_workspace_root(p).map_err(|e| e.to_string())?;
                Ok(())
            }
            WorkspaceBindMode::UploadSnapshot => {
                Err("upload_snapshot workspace bind deferred with cloud (R5)".into())
            }
            WorkspaceBindMode::RemoteExisting => {
                Err("remote_existing workspace bind deferred with cloud (R5)".into())
            }
            WorkspaceBindMode::ReadOnly => {
                // Read-only peer: path optional; if present must exist as dir.
                if let Some(raw) = self
                    .path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let p = std::path::Path::new(raw);
                    if !p.is_absolute() {
                        return Err("read_only path must be absolute".into());
                    }
                    if !p.is_dir() {
                        return Err(format!("read_only path missing or not a directory: {raw}"));
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhaseKind {
    Idle,
    Active,
    Sealing,
    Opening,
    HandoffFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffPrepareCmd {
    pub task_id: String,
    pub request_id: String,
    pub from: HarnessRef,
    pub to: HarnessRef,
    pub reason: String,
    pub workspace_bind: WorkspaceBind,
    #[serde(default)]
    pub conversation: OpaqueRef,
    #[serde(default)]
    pub resume: OpaqueRef,
    /// Carried into open(to) so the new lease keeps host/tools authority.
    #[serde(default)]
    pub tools_admitted: Option<Vec<String>>,
    #[serde(default)]
    pub host_capabilities: Option<crate::domain::HostCapabilities>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffCommitCmd {
    pub task_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffAbortCmd {
    pub task_id: String,
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffReceipt {
    pub task_id: String,
    pub request_id: String,
    pub from: HarnessRef,
    pub to: HarnessRef,
    pub reason: String,
    pub workspace_bind: WorkspaceBind,
    pub from_generation: u64,
    pub to_generation: Option<u64>,
    pub phase: TaskPhaseKind,
    /// H9 branch when failed: `active` restored or `idle`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h9: Option<String>,
}
