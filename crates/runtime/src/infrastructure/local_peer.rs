//! Same-UID / same-user peer check for local sockets (architecture P8).
//!
//! Used by control plane and AcpStream data-plane accepts.
//!
//! - Unix: `getpeereid` / `SO_PEERCRED` after accept.
//! - Windows: named-pipe DACL limited to the current user (primary), plus
//!   post-accept token SID check via peer PID (defense in depth).

use crate::domain::ControlErrorCode;
use crate::error::{Error, Result};

/// Reject peers that are not the same OS user as this process.
#[cfg(unix)]
pub fn authorize_same_uid(fd: std::os::unix::io::RawFd) -> Result<()> {
    let peer = peer_uid(fd)?;
    let self_uid = unsafe { libc::geteuid() };
    if peer != self_uid {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!("local peer uid {peer} != self uid {self_uid}"),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Result<u32> {
    let mut peer_uid: libc::uid_t = 0;
    let mut peer_gid: libc::gid_t = 0;
    let rc = unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) };
    if rc != 0 {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!("getpeereid: {}", std::io::Error::last_os_error()),
        ));
    }
    Ok(peer_uid)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!("SO_PEERCRED: {}", std::io::Error::last_os_error()),
        ));
    }
    Ok(cred.uid)
}

/// Build a named-pipe security descriptor that admits only the current user.
///
/// SDDL: protected DACL, `GENERIC_ALL` for the process token user SID.
#[cfg(windows)]
pub fn same_user_security_descriptor()
-> Result<interprocess::os::windows::security_descriptor::SecurityDescriptor> {
    let sid = current_user_sid_string()?;
    // D:P = protected DACL (no inherited ACEs). GA = GENERIC_ALL.
    let sddl = format!("D:P(A;;GA;;;{sid})");
    security_descriptor_from_sddl(&sddl)
}

/// Deserialize an SDDL string into an absolute [`SecurityDescriptor`].
#[cfg(windows)]
pub fn security_descriptor_from_sddl(
    sddl: &str,
) -> Result<interprocess::os::windows::security_descriptor::SecurityDescriptor> {
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use widestring::U16CString;

    let wide = U16CString::from_str(sddl)
        .map_err(|e| Error::fail_closed(format!("security descriptor SDDL encode: {e}")))?;
    SecurityDescriptor::deserialize(wide.as_ucstr())
        .map_err(|e| Error::fail_closed(format!("security descriptor deserialize: {e}")))
}

/// Reject peers whose process token user SID differs from this process.
#[cfg(windows)]
pub fn authorize_same_user_pid(peer_pid: u32) -> Result<()> {
    let self_sid = current_user_sid_string()?;
    let peer_sid = user_sid_of_pid(peer_pid)?;
    if peer_sid != self_sid {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!("local peer sid {peer_sid} != self sid {self_sid}"),
        ));
    }
    Ok(())
}

/// Authorize an accepted interprocess local-socket stream (Windows).
#[cfg(windows)]
pub fn authorize_windows_peer(
    stream: &impl interprocess::local_socket::traits::Stream,
) -> Result<()> {
    let creds = stream
        .peer_creds()
        .map_err(|e| Error::control(ControlErrorCode::Unauthorized, format!("peer_creds: {e}")))?;
    let pid = creds
        .pid()
        .ok_or_else(|| Error::control(ControlErrorCode::Unauthorized, "peer_creds missing pid"))?;
    authorize_same_user_pid(pid)
}

#[cfg(windows)]
fn current_user_sid_string() -> Result<String> {
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    unsafe { sid_string_from_process(GetCurrentProcess()) }
}

#[cfg(windows)]
fn user_sid_of_pid(pid: u32) -> Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    let process: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!("OpenProcess({pid}): {}", std::io::Error::last_os_error()),
        ));
    }
    let result = unsafe { sid_string_from_process(process) };
    unsafe {
        let _ = CloseHandle(process);
    }
    result
}

#[cfg(windows)]
unsafe fn sid_string_from_process(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> Result<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!(
                "OpenProcessToken: {}",
                std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
            ),
        ));
    }

    let mut needed: u32 = 0;
    unsafe {
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe {
            let _ = CloseHandle(token);
        }
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            "GetTokenInformation size failed",
        ));
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    if ok == 0 {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!(
                "GetTokenInformation: {}",
                std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
            ),
        ));
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_str: *mut u16 = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str) };
    if ok == 0 || sid_str.is_null() {
        return Err(Error::control(
            ControlErrorCode::Unauthorized,
            format!(
                "ConvertSidToStringSidW: {}",
                std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
            ),
        ));
    }
    let wide = unsafe { widestring::U16CStr::from_ptr_str(sid_str) };
    let s = wide
        .to_string()
        .map_err(|e| Error::control(ControlErrorCode::Unauthorized, format!("sid utf16: {e}")))?;
    unsafe {
        let _ = LocalFree(sid_str.cast());
    }
    Ok(s)
}

#[cfg(all(windows, test))]
mod windows_tests {
    use super::*;
    use interprocess::local_socket::{
        ListenerOptions, Stream,
        traits::{Listener, Stream as _},
    };
    use interprocess::os::windows::local_socket::ListenerOptionsExt;
    use std::io::{Read, Write};
    use std::thread;
    use std::time::Duration;

    #[test]
    fn current_user_sid_looks_like_sid() {
        let sid = current_user_sid_string().expect("sid");
        assert!(sid.starts_with("S-1-"), "unexpected sid format: {sid}");
    }

    #[test]
    fn authorize_same_user_pid_accepts_self() {
        authorize_same_user_pid(std::process::id()).expect("self pid");
    }

    #[test]
    fn same_user_dacl_allows_current_user() {
        let logical =
            std::env::temp_dir().join(format!("krun-dacl-ok-{}.sock", std::process::id()));
        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_logical_path(&logical).unwrap();
        let handle = ep.handle.clone();
        let sd = same_user_security_descriptor().expect("sd");
        let listener = ListenerOptions::new()
            .name(ep.name)
            .security_descriptor(sd)
            .create_sync()
            .expect("listen");
        let server = thread::spawn(move || {
            let mut s = listener.accept().expect("accept");
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).expect("read");
            assert_eq!(&buf, b"ping");
            authorize_windows_peer(&s).expect("peer auth");
            s.write_all(b"pong").expect("write");
        });
        thread::sleep(Duration::from_millis(50));
        let mut client = Stream::connect(
            crate::infrastructure::local_socket_name::endpoint_for_handle(&handle)
                .unwrap()
                .name,
        )
        .expect("same-user connect");
        client.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"pong");
        server.join().unwrap();
        let _ = std::fs::remove_file(&logical);
    }

    #[test]
    fn foreign_sid_dacl_denies_current_user() {
        // Allow only Local System — current interactive user must be denied at ConnectNamedPipe.
        let logical =
            std::env::temp_dir().join(format!("krun-dacl-deny-{}.sock", std::process::id()));
        let ep =
            crate::infrastructure::local_socket_name::endpoint_for_logical_path(&logical).unwrap();
        let handle = ep.handle.clone();
        let sd = security_descriptor_from_sddl("D:P(A;;GA;;;SY)").expect("sys-only sd");
        let listener = ListenerOptions::new()
            .name(ep.name)
            .security_descriptor(sd)
            .create_sync()
            .expect("listen");
        let _server = thread::spawn(move || {
            // Accept may never arrive; drop on test end.
            let _ = listener.accept();
        });
        thread::sleep(Duration::from_millis(50));
        let err = Stream::connect(
            crate::infrastructure::local_socket_name::endpoint_for_handle(&handle)
                .unwrap()
                .name,
        )
        .expect_err("current user must be denied by System-only DACL");
        // ERROR_ACCESS_DENIED (5) is the expected NPFS failure mode.
        let raw = err.raw_os_error();
        assert!(
            raw == Some(5)
                || matches!(err.kind(), std::io::ErrorKind::PermissionDenied)
                || err.kind() == std::io::ErrorKind::Other,
            "unexpected deny: kind={:?} raw={raw:?} err={err}",
            err.kind()
        );
        let _ = std::fs::remove_file(&logical);
    }
}
