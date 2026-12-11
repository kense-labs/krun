//! Workspace-sandboxed builtin tools served over `krun.tools.v1` (line JSON).
//!
//! Heterogeneous harnesses use one Rust registry/executor; credentials stay with host providers.

pub mod capability;

mod client;
mod command;
mod grant;
mod handlers;
mod path;
mod protocol;
mod resources;
mod serve;
mod transport;
mod workspace_io;

pub use client::{ClientError, ToolsClient};
pub use command::{CommandBuilder, CommandPolicy, CommandSpec, NativeCommandBuilder};
pub use grant::{SessionGrant, SessionIdentity};
pub use handlers::{
    ALL_BUILTIN_NAMES, DEFAULT_ADMITTED, ToolError, ToolRegistry, call_tool, call_tool_with_cancel,
    list_tools,
};
pub use path::{DirectoryIdentity, PROTECTED_ROOTS, PathSandbox, SandboxError};
pub use protocol::{
    MAX_TOOLS_FRAME_BYTES, TOOLS_SCHEMA_V1, ToolsCallParams, ToolsCancelParams, ToolsErrorBody,
    ToolsRequest, ToolsResponse, decode_request_line, encode_response,
};
pub use resources::OutputStore;
pub use serve::{
    ServiceWorker, ServiceWorkerConfig, ServiceWorkerOptions, spawn_worker,
    spawn_worker_in_sandbox, spawn_worker_with_options,
};
pub use transport::{
    ToolsEndpointKind, classify_endpoint, listener_options as secure_listener_options,
    local_endpoint, windows_named_pipe_status,
};
mod network;
pub use network::{NetworkPolicy, NetworkRule};
pub use serve::ToolsService;

pub use transport::{GUEST_HOST_TOOLS_ENDPOINT, GUEST_TOOLS_ENDPOINT};
pub use workspace_io::serve_workspace_io;
