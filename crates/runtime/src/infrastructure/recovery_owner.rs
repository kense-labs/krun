//! Cross-process exclusive ownership for orphan reclaim / crash recovery.
//!
//! Lock is keyed by the **canonical sessions root** (not control socket).
//! Doctor and other non-owners must not reclaim. Process death releases the lock.
//!
//! Platforms: Unix `flock`, Windows `LockFileEx`. Other OS → unsupported (serve
//! may listen without auto-reclaim; reclaim stays FailClosed).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

const LOCK_NAME: &str = ".recovery-owner.lock";

/// Held exclusive recovery ownership for one sessions root.
#[derive(Debug)]
pub struct RecoveryOwner {
    /// Keep the fd open so the advisory lock lasts for process lifetime.
    _lock: File,
    sessions_root: PathBuf,
    pid: u32,
}

impl RecoveryOwner {
    pub fn sessions_root(&self) -> &Path {
        &self.sessions_root
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }
}

/// Whether this build can take a real cross-process recovery lock.
#[must_use]
pub fn lock_platform_supported() -> bool {
    cfg!(any(unix, windows))
}

/// Canonicalize when possible so path aliases share one lock file.
pub fn canonicalize_sessions_root(sessions_root: &Path) -> PathBuf {
    sessions_root
        .canonicalize()
        .unwrap_or_else(|_| sessions_root.to_path_buf())
}

/// Try to become the sole recovery owner for `sessions_root`.
///
/// Non-blocking. Competing processes get `WouldBlock`-style FailClosed.
/// On unsupported platforms, refuse reclaim rather than pretend ownership.
pub fn try_acquire(sessions_root: &Path) -> Result<RecoveryOwner> {
    if !lock_platform_supported() {
        return Err(Error::fail_closed(
            "recovery ownership lock unsupported on this OS; refuse reclaim",
        ));
    }
    let sessions_root = canonicalize_sessions_root(sessions_root);
    fs::create_dir_all(&sessions_root)?;
    let lock_path = sessions_root.join(LOCK_NAME);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| Error::fail_closed(format!("open recovery owner lock: {e}")))?;

    try_lock_exclusive(&file)?;

    let pid = std::process::id();
    let body = format!(
        "pid={pid}\nsessions={}\n",
        sessions_root.display()
    );
    // Best-effort identity for operators; lock semantics do not depend on content.
    let _ = file.set_len(0);
    let _ = file.write_all(body.as_bytes());
    let _ = file.flush();

    Ok(RecoveryOwner {
        _lock: file,
        sessions_root,
        pid,
    })
}

#[cfg(unix)]
pub(super) fn try_lock_exclusive(file: &File) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock
        || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        || err.raw_os_error() == Some(libc::EAGAIN)
    {
        return Err(Error::fail_closed(
            "recovery ownership held by another process; refuse concurrent reclaim",
        ));
    }
    Err(Error::fail_closed(format!(
        "recovery ownership flock failed: {err}"
    )))
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> Result<()> {
    use std::mem::zeroed;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut core::ffi::c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn GetLastError() -> u32;
    }

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const ERROR_LOCK_VIOLATION: u32 = 33;
    const ERROR_IO_PENDING: u32 = 997;

    // Lock one byte at offset 0; handle close releases the lock.
    let mut ov: Overlapped = unsafe { zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as *mut core::ffi::c_void,
            LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK,
            0,
            1,
            0,
            &mut ov,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_LOCK_VIOLATION || err == ERROR_IO_PENDING {
        return Err(Error::fail_closed(
            "recovery ownership held by another process; refuse concurrent reclaim",
        ));
    }
    Err(Error::fail_closed(format!(
        "recovery ownership LockFileEx failed: winerror={err}"
    )))
}

#[cfg(not(any(unix, windows)))]
fn try_lock_exclusive(_file: &File) -> Result<()> {
    Err(Error::fail_closed(
        "recovery ownership lock unsupported on this OS; refuse reclaim",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sessions() -> PathBuf {
        std::env::temp_dir().join(format!(
            "krun-recovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn second_owner_fails_while_first_holds() {
        let root = temp_sessions();
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let first = try_acquire(&root).expect("first owner");
        let second = try_acquire(&root);
        assert!(second.is_err(), "second owner must FailClosed");
        drop(first);
        let third = try_acquire(&root).expect("re-acquire after drop");
        drop(third);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn alias_paths_share_lock_when_canonical() {
        let root = temp_sessions();
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let canon = root.canonicalize().unwrap();
        let first = try_acquire(&canon).unwrap();
        // Same directory via non-canonical join when root itself is already absolute.
        let alias = canon.join(".").canonicalize().unwrap();
        assert!(try_acquire(&alias).is_err());
        drop(first);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lock_platform_supported_on_unix_or_windows() {
        assert_eq!(lock_platform_supported(), cfg!(any(unix, windows)));
    }
}
