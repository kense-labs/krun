//! krun domain core: heterogeneous harness integration.
//!
//! Layering (DDD):
//! - [`domain`] — pure types and invariants
//! - [`application`] — use-cases and ports
//! - infrastructure adapters — existing `backend` / `process` / … modules today;
//!   new CAS/ACP/control code grows under [`infrastructure`]
//!
//! `Engine::run(Launch)` remains a **tool/debug** path, not the host integration API.

pub mod access;
pub mod application;
pub mod backend;
pub mod backend_base;
pub mod convert;
pub mod detect;
pub mod domain;
pub mod egress_admit;
pub mod engine;
pub mod error;
pub mod harness;
pub mod infrastructure;
pub mod launch;
pub mod lifecycle_events;
pub mod mount;
pub mod outcome;
pub mod path_harden;
pub mod process;
pub mod runtime;
pub mod sandbox;
pub mod core_impl;
pub mod vm_image;
pub mod vm_machine;
pub mod vm_resources;

pub use access::{Access, DegradationMode, FilesystemMode, NetworkGrant, NetworkMode};
pub use application::{
    ActivateCommand, ActivateResult, DoctorPort, HarnessActivationPort, PackageValidationPort,
    RuntimePaths, RuntimeSvc, ValidatePackageCommand,
};
pub use backend::{
    Backend, BackendId, Capability, DEFAULT_PREFER, ExecRequest, ExecResult, Mount, NetworkPolicy,
    Policy, Resources, Session, Spec, Strength,
};
pub use backend_base::{backend_base_digest, ensure_base_digest_matches};
pub use detect::HostFacts;
pub use domain::{
    ACP_CLIENT_VERSIONS, ACP_SCHEMA_ID, AuditEvent, AuditKind, ContentDigest, ControlErrorCode,
    Generation, HandoffAbortCmd, HandoffCommitCmd, HandoffPrepareCmd, HandoffReceipt, HarnessRef,
    HarnessSource, OpaqueRef, TaskPhaseKind, WorkspaceBind, WorkspaceBindMode,
    negotiate_acp_version, negotiate_with_client_defaults,
};
pub use engine::Engine;
pub use error::{Error, Result};
pub use harness::Harness;
pub use infrastructure::{
    AcpBridge, AcpFrame, ActivateOk, ActivateParams, BridgeAudit, CONTROL_SCHEMA, ControlPaths,
    ControlRequest, ControlResponse, DeactivateParams, LOCAL_ZIP_EXITED, LocalHarnessActivator,
    MAX_FRAME_BYTES, ValidateParams, call_control, control_socket_listening, decode_frame_line,
    default_control_path, default_harness_dir, encode_frame_line, encode_response,
    parse_request_line, serve_control,
};
pub use launch::{Launch, LaunchBuilder, RunOptions};
pub use outcome::{Capture, CleanupCapability, CleanupFacts, Completion, Outcome};
pub use process::{
    DefaultProcessSupervisor, ProcessSupervisor, SEAL_SIGTERM_GRACE, apply_session_process_group,
    exec_result_from_completion, reap_child_with_grace, supervise_with_provider,
};
pub use runtime::{BackendStatus, DoctorReport, Manager};
pub use sandbox::{
    FailClosedSandbox, MACOS_PATH_TO_SEATBELT_EXECUTABLE, NullPrepared, OsSandboxProvider,
    PreparedSandbox, SandboxProvider, SoftSandboxProvider, WrappedCommand, profile_for_session,
    profile_for_workdir, seatbelt_available, wrap_seatbelt, wrap_seatbelt_session,
};
pub use vm_image::{is_pinned_image_ref, require_pinned_vm_image};
pub use vm_machine::{
    MachineCreate, VolumeMount, create_argv, machine_create, machine_delete,
    machine_exec_interactive, machine_share_add, machine_share_list, machine_share_remove,
    machine_start, machine_stop, machine_stop_delete, resolve_image,
};
