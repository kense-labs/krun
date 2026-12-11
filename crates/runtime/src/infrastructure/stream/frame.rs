//! ACP newline-delimited JSON-RPC framing (no batch arrays).

use serde_json::Value;

use crate::error::{Error, Result};

/// Architecture / resilience: single-frame cap (16 MiB).
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// One ACP data-plane frame (JSON-RPC 2.0 object).
#[derive(Debug, Clone, PartialEq)]
pub struct AcpFrame {
    pub value: Value,
}

/// Decode one logical line into an ACP frame. Rejects JSON batch arrays (S2).
pub fn decode_frame_line(line: &str) -> Result<AcpFrame> {
    if line.len() > MAX_FRAME_BYTES {
        return Err(Error::protocol_violation(format!(
            "ACP frame exceeds {MAX_FRAME_BYTES} bytes"
        )));
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(Error::protocol_violation("empty ACP frame"));
    }
    let value: Value = serde_json::from_str(trimmed)
        .map_err(|e| Error::protocol_violation(format!("ACP frame JSON: {e}")))?;
    match &value {
        Value::Object(_) => Ok(AcpFrame { value }),
        Value::Array(_) => Err(Error::protocol_violation("ACP batch arrays are forbidden")),
        _ => Err(Error::protocol_violation("ACP frame must be a JSON object")),
    }
}

/// Encode one frame as a single line terminated by `\n`.
pub fn encode_frame_line(frame: &AcpFrame) -> Result<String> {
    if !frame.value.is_object() {
        return Err(Error::protocol_violation("ACP frame must be a JSON object"));
    }
    let mut line = serde_json::to_string(&frame.value)?;
    line.push('\n');
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_batch() {
        let err = decode_frame_line(r#"[{"jsonrpc":"2.0"}]"#).unwrap_err();
        assert_eq!(
            err.control_code(),
            Some(crate::domain::ControlErrorCode::ProtocolViolation)
        );
    }

    #[test]
    fn rejects_oversized_frame() {
        let huge = "x".repeat(MAX_FRAME_BYTES + 1);
        let err = decode_frame_line(&huge).unwrap_err();
        assert_eq!(
            err.control_code(),
            Some(crate::domain::ControlErrorCode::ProtocolViolation)
        );
    }

    #[test]
    fn roundtrip_object() {
        let frame = AcpFrame {
            value: json!({"jsonrpc":"2.0","method":"session/prompt","id":1}),
        };
        let line = encode_frame_line(&frame).unwrap();
        assert!(line.ends_with('\n'));
        let back = decode_frame_line(line.trim_end()).unwrap();
        assert_eq!(back.value["method"], "session/prompt");
    }
}
