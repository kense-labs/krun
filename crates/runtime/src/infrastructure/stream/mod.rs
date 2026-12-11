//! AcpStream data plane (architecture S1–S12).

mod bridge;
mod frame;
mod idle;

pub use bridge::{AcpBridge, BridgeAudit, INITIALIZE_TIMEOUT, StreamFailHook};
pub use frame::{AcpFrame, MAX_FRAME_BYTES, decode_frame_line, encode_frame_line};
pub use idle::IDLE_READ_TIMEOUT;
