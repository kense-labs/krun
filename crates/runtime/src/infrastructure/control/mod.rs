//! Control plane: `krun.control.v1` over local sockets (P8).

#[cfg(any(unix, windows))]
mod peer;
mod protocol;
mod server;

pub use protocol::{
    ActivateOk, ActivateParams, CONTROL_SCHEMA, ControlErrorBody, ControlRequest, ControlResponse,
    DeactivateParams, GcPinsParams, ReclaimPinParams, ValidateParams, encode_response,
    parse_request_line,
};
pub use server::{
    ControlPaths, call_control, control_socket_listening, default_control_path, serve_control,
};
