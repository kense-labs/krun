//! Command completion — Outcome + CleanupFacts for host command-result mapping.

use serde::{Deserialize, Serialize};

/// Terminal state of one harness command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Exited(i32),
    Signal(i32),
    TimedOut,
    Cancelled,
    /// Evidence incomplete — never auto-replay.
    Unknown(String),
}

impl Outcome {
    /// Unknown must not be blindly retried by the host.
    pub fn may_auto_retry(&self) -> bool {
        matches!(self, Self::Exited(_) | Self::Signal(_))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capture {
    pub text: String,
    pub truncated: bool,
    pub invalid_utf8: bool,
}

impl Capture {
    pub fn from_bytes(bytes: &[u8], max_bytes: usize) -> Self {
        let truncated = bytes.len() > max_bytes;
        let slice = if truncated {
            &bytes[..max_bytes]
        } else {
            bytes
        };
        match String::from_utf8(slice.to_vec()) {
            Ok(text) => Self {
                text,
                truncated,
                invalid_utf8: false,
            },
            Err(err) => Self {
                text: String::from_utf8_lossy(err.as_bytes()).into_owned(),
                truncated,
                invalid_utf8: true,
            },
        }
    }
}

/// What this backend claims it can clean up (honesty matrix).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupCapability {
    /// Direct child process reaped.
    pub leader_reaped: bool,
    /// Full process tree / Job / PGID guaranteed empty.
    pub tree_guaranteed: bool,
    /// Temporary authority (ACL / seatbelt profile) released.
    pub authority_released: bool,
    /// Notes for platforms where tree kill is best-effort.
    pub notes: Vec<String>,
}

/// Per-run observations — host cleanup facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupFacts {
    pub process_reaped: bool,
    pub authority_released: bool,
    #[serde(default)]
    pub capability: CleanupCapability,
}

impl CleanupFacts {
    pub fn complete(&self) -> bool {
        self.process_reaped && self.authority_released
    }

    pub fn claimed(capability: CleanupCapability) -> Self {
        Self {
            process_reaped: capability.leader_reaped,
            authority_released: capability.authority_released,
            capability,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Completion {
    pub outcome: Outcome,
    pub stdout: Capture,
    pub stderr: Capture,
    pub elapsed_ms: u64,
    pub cleanup: CleanupFacts,
    pub backend: String,
}
