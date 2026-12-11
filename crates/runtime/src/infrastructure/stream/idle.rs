//! Idle read timeout for AcpStream pumps (resilience: 60s → break stream + audit).

use std::time::Duration;

/// Default single-frame idle read.
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Apply `SO_RCVTIMEO` so a blocking `read` returns on idle (Unix).
#[cfg(unix)]
pub(super) fn set_recv_timeout(
    fd: std::os::unix::io::RawFd,
    timeout: Duration,
) -> std::io::Result<()> {
    let secs = timeout.as_secs() as libc::time_t;
    let usec = timeout.subsec_micros() as libc::suseconds_t;
    let tv = libc::timeval {
        tv_sec: secs,
        tv_usec: usec,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(super) fn set_recv_timeout(_fd: u64, _timeout: Duration) -> std::io::Result<()> {
    Ok(())
}
