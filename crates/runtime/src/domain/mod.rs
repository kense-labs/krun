//! Domain layer: pure types and invariants (no I/O).
//!
//! Bounded contexts map to architecture modules: package, stream, control, handoff, audit.

mod acp_negotiate;
mod audit;
mod control;
mod digest;
mod generation;
mod handoff;
mod harness_ref;

pub use acp_negotiate::{
    ACP_CLIENT_VERSIONS, negotiate_acp_version, negotiate_with_client_defaults,
};
pub use audit::{AuditEvent, AuditKind};
pub use control::ControlErrorCode;
pub use digest::ContentDigest;
pub use generation::Generation;
pub use handoff::{
    HandoffAbortCmd, HandoffCommitCmd, HandoffPrepareCmd, HandoffReceipt, OpaqueRef, TaskPhaseKind,
    WorkspaceBind, WorkspaceBindMode,
};
pub use harness_ref::{HarnessRef, HarnessSource};

/// Bound ACP schema identifier recorded in doctor / receipts (O5).
pub const ACP_SCHEMA_ID: &str = "agent-client-protocol.jsonrpc.stdio.v1";
mod host_capabilities;
pub use host_capabilities::HostCapabilities;
