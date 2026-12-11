//! Ports (driven/driving adapters live in infrastructure / CLI).

use crate::domain::{ContentDigest, Generation, HarnessRef};
use crate::error::Result;

/// Command to validate a local zip package.
#[derive(Debug, Clone)]
pub struct ValidatePackageCommand {
    pub path: std::path::PathBuf,
    pub expected_digest: Option<ContentDigest>,
}

/// Command to activate a harness for a task.
#[derive(Debug, Clone)]
pub struct ActivateCommand {
    pub harness: HarnessRef,
    pub task_id: Option<String>,
    pub request_id: String,
    /// Optional workspace bind (required on handoff open(to)).
    pub workspace_bind: Option<crate::domain::WorkspaceBind>,
    /// Builtin tool names admitted for this session's `krun.tools.v1` worker.
    /// None uses defaults; Some(empty) denies every tool.
    pub tools_admitted: Option<Vec<String>>,
    /// Frozen Core project/workspace version. Never derived from an ACP argument.
    pub workspace_binding: Option<String>,
    pub runtime_generation: Option<String>,
    pub host_capabilities: Option<crate::domain::HostCapabilities>,
    /// Absolute host endpoint for the `krun.host-tools.v1` bridge.
    /// When set, activate consumes a prior `host_tools/prepare` grant.
    pub host_tools_endpoint: Option<std::path::PathBuf>,
    /// Generation reserved by `host_tools/prepare` (required with host_tools_endpoint).
    pub host_tools_reserved_generation: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCallCommand {
    pub task_id: String,
    pub generation: u64,
    pub call_id: String,
    pub name: String,
    #[serde(default)]
    pub arguments: serde_json::Value,
}

/// Successful activation outcome.
#[derive(Debug, Clone)]
pub struct ActivateResult {
    pub harness: HarnessRef,
    pub generation: Generation,
    /// Local socket path (or pipe name) for the ACP data plane.
    pub stream_handle: String,
    /// Backend selected for this session (architecture B7 / M3).
    pub backend: String,
    /// Negotiated ACP protocol version (S8 / O5).
    pub acp_version: String,
    /// Lab: same-pin warm pool hit (never fold into cold metrics).
    pub warm_hit: bool,
}

/// Validates local packages (package bounded context).
pub trait PackageValidationPort {
    fn validate(&self, cmd: ValidatePackageCommand) -> Result<ContentDigest>;
}

/// Activates harnesses and opens AcpStream (stream + control contexts).
pub trait HarnessActivationPort {
    fn activate(&self, cmd: ActivateCommand) -> Result<ActivateResult>;
    fn deactivate(&self, task_id: &str, generation: Generation) -> Result<()>;
}

/// Structured doctor report producer.
pub trait DoctorPort {
    fn doctor_json(&self) -> Result<serde_json::Value>;
}
