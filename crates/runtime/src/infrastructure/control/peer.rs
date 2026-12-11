//! Control-plane peer authorization (architecture P8).

use crate::error::Result;
use crate::infrastructure::local_peer;

#[cfg(unix)]
use std::os::fd::AsRawFd;

/// Reject peers that are not the same OS user as this process.
#[cfg(unix)]
pub(super) fn authorize_unix_peer(stream: &impl AsRawFd) -> Result<()> {
    local_peer::authorize_same_uid(stream.as_raw_fd())
}

/// Reject Windows named-pipe peers that are not the same user (post-accept SID check).
#[cfg(windows)]
pub(super) fn authorize_windows_peer(
    stream: &impl interprocess::local_socket::traits::Stream,
) -> Result<()> {
    local_peer::authorize_windows_peer(stream)
}
