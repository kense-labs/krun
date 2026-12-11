//! Infrastructure adapters: OS, process, backends, sockets, ACP framing.

pub mod activation;
pub mod audit;
pub mod control;
pub mod default_harness_dir;
pub mod directories;
pub mod doctor;
pub mod generation_ledger;
pub mod handoff;
pub mod host_tools_grant;
pub mod local_peer;
pub mod local_socket_name;
pub mod local_zip_exited;
pub mod recovery_owner;
pub mod stream;
pub mod vm_warm_pool;
mod tool_commands;

pub use recovery_owner::RecoveryOwner;

pub use activation::{LocalHarnessActivator, SessionInfo};
pub use audit::AuditLog;
pub use control::{
    ActivateOk, ActivateParams, CONTROL_SCHEMA, ControlPaths, ControlRequest, ControlResponse,
    DeactivateParams, ValidateParams, call_control, control_socket_listening, default_control_path,
    encode_response, parse_request_line, serve_control,
};
pub use default_harness_dir::default_harness_dir;
pub use handoff::{ActiveSnapshot, HandoffCoordinator};
pub use host_tools_grant::{HostToolsGrant, HostToolsGrants, HostToolsPrepare, HostToolsScope};
pub use local_socket_name::{LocalEndpoint, endpoint_for_handle, endpoint_for_logical_path};
pub use local_zip_exited::LOCAL_ZIP_EXITED;
pub use stream::{
    AcpBridge, AcpFrame, BridgeAudit, MAX_FRAME_BYTES, decode_frame_line, encode_frame_line,
};
pub mod capabilities;