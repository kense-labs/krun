//! Control-plane error codes (architecture P5).

use std::fmt;

use serde::{Deserialize, Serialize};

/// Stable control-plane error codes for `krun.control.v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlErrorCode {
    InvalidPackage,
    PinMismatch,
    BackendUnavailable,
    AcpNegotiateFailed,
    ProtocolViolation,
    HandoffConflict,
    HandoffFailed,
    FailClosed,
    Unauthorized,
}

impl ControlErrorCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidPackage => "invalid_package",
            Self::PinMismatch => "pin_mismatch",
            Self::BackendUnavailable => "backend_unavailable",
            Self::AcpNegotiateFailed => "acp_negotiate_failed",
            Self::ProtocolViolation => "protocol_violation",
            Self::HandoffConflict => "handoff_conflict",
            Self::HandoffFailed => "handoff_failed",
            Self::FailClosed => "fail_closed",
            Self::Unauthorized => "unauthorized",
        }
    }
}

impl fmt::Display for ControlErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
