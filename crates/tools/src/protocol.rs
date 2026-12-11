//! `krun.tools.v1` line-delimited JSON-RPC-shaped frames.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TOOLS_SCHEMA_V1: &str = "krun.tools.v1";

/// Max single frame (bytes), aligned with ACP resilience order of magnitude.
pub const MAX_TOOLS_FRAME_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsRequest {
    pub v: String,
    pub id: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<crate::grant::SessionIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization: Option<String>,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsResponse {
    pub v: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ToolsErrorBody>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolsErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolsCallParams {
    pub name: String,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolsCancelParams {
    /// Request `id` of the in-flight `tools/call` to cancel.
    pub id: String,
}

pub fn encode_response(resp: &ToolsResponse) -> Result<Vec<u8>, serde_json::Error> {
    let mut buf = serde_json::to_vec(resp)?;
    buf.push(b'\n');
    Ok(buf)
}

pub fn decode_request_line(line: &[u8]) -> Result<ToolsRequest, String> {
    if line.len() > MAX_TOOLS_FRAME_BYTES {
        return Err("frame too large".into());
    }
    if line.first() == Some(&b'[') {
        return Err("batch frames forbidden".into());
    }
    serde_json::from_slice(line).map_err(|e| e.to_string())
}
