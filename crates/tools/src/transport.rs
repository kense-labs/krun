//! Transport endpoints for `krun.tools.v1`.
//!
//! - Unix: filesystem socket path (`KRUN_TOOLS_SOCK=/path/to/tools.sock`).
//! - Windows: user-restricted named pipes (`\\.\pipe\krun-tools-<session>`).
//! - Linux microVM guests use Unix sockets within the guest environment.

/// Guest-local filesystem endpoint; never place this in a shared mount.
pub const GUEST_TOOLS_ENDPOINT: &str = "/run/krun/tools.sock";
pub const GUEST_HOST_TOOLS_ENDPOINT: &str = "/run/krun/host-tools.sock";

use std::path::Path;

/// Classify a tools endpoint string for logging / FailClosed messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolsEndpointKind {
    UnixSocket,
    WindowsNamedPipe,
    Unknown,
}

#[must_use]
pub fn classify_endpoint(addr: &str) -> ToolsEndpointKind {
    let t = addr.trim();
    if t.is_empty() {
        return ToolsEndpointKind::Unknown;
    }
    if t.starts_with(r"\\.\pipe\") || t.starts_with("//./pipe/") {
        return ToolsEndpointKind::WindowsNamedPipe;
    }
    if Path::new(t).is_absolute() || t.starts_with('/') || t.starts_with("./") {
        return ToolsEndpointKind::UnixSocket;
    }
    // Bare relative path → treat as unix sock file under cwd.
    if !t.contains('\\') {
        return ToolsEndpointKind::UnixSocket;
    }
    ToolsEndpointKind::Unknown
}

/// Human-readable gap for platforms without a listener implementation.
#[must_use]
pub fn windows_named_pipe_status() -> &'static str {
    "krun.tools.v1 Windows named-pipe listener with current-user DACL"
}

pub(crate) fn endpoint_name(
    path: &Path,
) -> std::io::Result<interprocess::local_socket::Name<'static>> {
    use interprocess::local_socket::{GenericFilePath, ToFsName};
    #[cfg(not(windows))]
    if classify_endpoint(&path.to_string_lossy()) == ToolsEndpointKind::WindowsNamedPipe {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows named-pipe endpoint on a non-Windows host",
        ));
    }
    path.to_path_buf().to_fs_name::<GenericFilePath>()
}

pub fn listener_options(
    path: &Path,
) -> std::io::Result<interprocess::local_socket::ListenerOptions<'static>> {
    let options = interprocess::local_socket::ListenerOptions::new().name(endpoint_name(path)?);
    #[cfg(target_os = "linux")]
    {
        use interprocess::os::unix::local_socket::ListenerOptionsExt;
        Ok(options.mode(0o600))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Ok(options)
    }
    #[cfg(windows)]
    {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        use widestring::U16CString;
        let sid = current_user_sid()?;
        let sddl = U16CString::from_str(format!("D:P(A;;GA;;;{sid})"))
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        Ok(options.security_descriptor(SecurityDescriptor::deserialize(&sddl)?))
    }
}

/// Native session endpoint. The caller owns the private directory on Unix.
pub fn local_endpoint(root: &Path, name: &str) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        root.hash(&mut hash);
        name.hash(&mut hash);
        std::path::PathBuf::from(format!(r"\\.\pipe\krun-{name}-{:016x}", hash.finish()))
    }
    #[cfg(not(windows))]
    root.join(format!("{name}.sock"))
}

#[cfg(windows)]
fn current_user_sid() -> std::io::Result<String> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    // SAFETY: Windows initializes the token and buffer; both allocations have RAII owners.
    unsafe {
        let mut handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(handle);
        let mut size = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut size,
        );
        if size == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut storage = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            size,
            &mut size,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let user = &*storage.as_ptr().cast::<TOKEN_USER>();
        let mut text = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let sid = widestring::U16CStr::from_ptr_str(text).to_string_lossy();
        LocalFree(text.cast());
        Ok(sid)
    }
}

pub(crate) async fn read_frame_async(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncBufReadExt;
    let mut frame = Vec::new();
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unterminated tools frame",
                ))
            };
        }
        let count = chunk
            .iter()
            .position(|&b| b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        if frame.len() + count > crate::MAX_TOOLS_FRAME_BYTES + 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "tools frame too large",
            ));
        }
        frame.extend_from_slice(&chunk[..count]);
        reader.consume(count);
        if frame.last() == Some(&b'\n') {
            frame.pop();
            if frame.last() == Some(&b'\r') {
                frame.pop();
            }
            return Ok(Some(frame));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_endpoint_contract_matches_the_worker() {
        let contract: serde_json::Value =
            serde_json::from_str(include_str!("../../../contracts/local-endpoints.json")).unwrap();
        assert_eq!(contract["guest_tools"], GUEST_TOOLS_ENDPOINT);
        assert_eq!(
            contract["max_tools_frame_bytes"],
            crate::MAX_TOOLS_FRAME_BYTES
        );
        assert_eq!(contract["tools_schema"], crate::TOOLS_SCHEMA_V1);
    }

    #[test]
    fn classifies_unix_and_pipe() {
        assert_eq!(
            classify_endpoint("/tmp/tools.sock"),
            ToolsEndpointKind::UnixSocket
        );
        assert_eq!(
            classify_endpoint(r"\\.\pipe\krun-tools-1"),
            ToolsEndpointKind::WindowsNamedPipe
        );
        assert_eq!(
            classify_endpoint("//./pipe/krun-tools-1"),
            ToolsEndpointKind::WindowsNamedPipe
        );
    }
}
