//! Audit evidence kinds (architecture §16 · O1–O5).

use serde::{Deserialize, Serialize};

/// Stable event kind; maps to O1–O4 coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    /// O1 — activate success
    Activate,
    /// O1/O2 — activate rejected (FailClosed / pin / backend)
    ActivateRejected,
    /// O4 — deactivate / seal cleanup
    Deactivate,
    /// O2 / S5 — sealed generation; writes discarded / resume forbidden
    GenerationDiscarded,
    /// O2 — protocol / frame violation
    ProtocolViolation,
    /// O3 — handoff prepare/commit/abort
    Handoff,
    /// O4 — orphan reclaim
    OrphanReclaim,
    /// O4 — authority released
    AuthorityReleased,
    /// A08 — package validate / install progress (control-plane; not product installer UX)
    PackageValidate,
    /// A08 — package validate failed (structured code in detail)
    PackageValidateFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub kind: AuditKind,
    pub ts_unix_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}
