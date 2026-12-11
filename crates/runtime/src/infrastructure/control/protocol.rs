//! `krun.control.v1` wire types (architecture §11).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::{ControlErrorCode, Generation, HarnessRef, WorkspaceBind};

pub const CONTROL_SCHEMA: &str = "krun.control.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequest {
    pub v: String,
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub v: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ControlErrorBody>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateParams {
    pub harness: HarnessRef,
    #[serde(default)]
    pub task_id: Option<String>,
    pub request_id: String,
    #[serde(default)]
    pub workspace_bind: Option<WorkspaceBind>,
    /// Builtin tool names for the session tools worker.
    #[serde(default)]
    pub tools_admitted: Option<Vec<String>>,
    #[serde(default)]
    pub workspace_binding: Option<String>,
    pub runtime_generation: Option<String>,
    #[serde(default)]
    pub host_capabilities: Option<crate::domain::HostCapabilities>,
    #[serde(default)]
    pub host_tools_endpoint: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivateOk {
    pub harness: HarnessRef,
    pub generation: u64,
    pub stream_handle: String,
    pub backend: String,
    /// Negotiated ACP protocol version (S8 / O5).
    pub acp_version: String,
    /// Lab: same-pin warm pool hit (`KRUN_VM_WARM_POOL=1`). Default false.
    #[serde(default)]
    pub warm_hit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeactivateParams {
    pub task_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidateParams {
    pub path: String,
    #[serde(default)]
    pub expect: Option<String>,
}

/// A08: reclaim/uninstall a pin when no active session references it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReclaimPinParams {
    pub pin: String,
}

/// A08: evict unreferenced CAS pins (optional space target).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GcPinsParams {
    /// If set, keep evicting unreferenced pins until `used + need_bytes <= max`.
    #[serde(default)]
    pub need_bytes: Option<u64>,
    /// Keep this many newest unreferenced pins (by package.zip mtime). Active
    /// pins are always kept. Env `KRUN_CAS_GC_KEEP_UNREF` used when unset.
    #[serde(default)]
    pub keep_unreferenced: Option<u64>,
}

impl ControlResponse {
    pub fn ok(id: impl Into<String>, result: Value) -> Self {
        Self {
            v: CONTROL_SCHEMA.into(),
            id: id.into(),
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: impl Into<String>, code: ControlErrorCode, message: impl Into<String>) -> Self {
        Self {
            v: CONTROL_SCHEMA.into(),
            id: id.into(),
            result: None,
            error: Some(ControlErrorBody {
                code: code.as_str().into(),
                message: message.into(),
            }),
        }
    }
}

pub fn parse_request_line(line: &str) -> Result<ControlRequest, String> {
    let req: ControlRequest =
        serde_json::from_str(line.trim()).map_err(|e| format!("control request JSON: {e}"))?;
    if req.v != CONTROL_SCHEMA {
        return Err(format!("unsupported control schema `{}`", req.v));
    }
    if req.id.is_empty() || req.method.is_empty() {
        return Err("id and method required".into());
    }
    Ok(req)
}

pub fn encode_response(resp: &ControlResponse) -> Result<String, serde_json::Error> {
    let mut s = serde_json::to_string(resp)?;
    s.push('\n');
    Ok(s)
}

impl From<Generation> for u64 {
    fn from(g: Generation) -> Self {
        g.get()
    }
}
