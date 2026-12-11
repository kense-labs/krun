//! Cross-platform local socket naming for control / AcpStream (P8).
//!
//! Unix: filesystem path (UDS).
//! Windows: NPFS named pipe `\\.\pipe\krun-<id>` derived stably from a logical path
//! so activate can keep a session-scoped identity without using non-pipe FS paths
//! (interprocess rejects `C:\...\acp.sock` with "not a named pipe path").

use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;

use interprocess::local_socket::Name;
#[cfg(windows)]
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Listen/connect endpoint: OS-native name plus the handle string clients should dial.
#[derive(Debug)]
pub struct LocalEndpoint {
    /// Value stored as `stream_handle` / `KRUN_CONTROL_SOCK` dial target.
    pub handle: String,
    pub name: Name<'static>,
}

/// Map a logical path (e.g. `…/acp.sock` or `…/control.sock`) to a local endpoint.
pub fn endpoint_for_logical_path(logical: &Path) -> Result<LocalEndpoint> {
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        let path = logical.to_path_buf();
        let name = path
            .clone()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| Error::fail_closed(format!("stream socket name: {e}")))?
            .into_owned();
        Ok(LocalEndpoint {
            handle: path.to_string_lossy().into_owned(),
            name,
        })
    }
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        let pipe = windows_pipe_path(logical);
        let name = pipe
            .clone()
            .to_fs_name::<GenericFilePath>()
            .map_err(|e| Error::fail_closed(format!("stream socket name: {e}")))?
            .into_owned();
        // Sidecar: help operators correlate session dirs with NPFS names.
        if let Some(parent) = logical.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(logical, format!("{pipe}\n"));
        Ok(LocalEndpoint { handle: pipe, name })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = logical;
        Err(Error::fail_closed("local sockets unsupported on this OS"))
    }
}

/// Dial helper: accept either a real UDS path, an NPFS path, or a logical path sidecar.
pub fn endpoint_for_handle(handle: impl AsRef<Path>) -> Result<LocalEndpoint> {
    let p = handle.as_ref();
    #[cfg(windows)]
    {
        let s = p.to_string_lossy();
        if s.starts_with(r"\\.\pipe\") || s.starts_with(r"\\?\pipe\") {
            use interprocess::local_socket::{GenericFilePath, ToFsName};
            let name = s
                .as_ref()
                .to_fs_name::<GenericFilePath>()
                .map_err(|e| Error::fail_closed(format!("stream socket name: {e}")))?
                .into_owned();
            return Ok(LocalEndpoint {
                handle: s.into_owned(),
                name,
            });
        }
        // Logical path: prefer sidecar contents, else derive.
        if let Ok(text) = std::fs::read_to_string(p) {
            let line = text.lines().next().unwrap_or("").trim();
            if line.starts_with(r"\\.\pipe\") {
                return endpoint_for_handle(PathBuf::from(line));
            }
        }
    }
    endpoint_for_logical_path(p)
}

#[cfg(windows)]
fn windows_pipe_path(logical: &Path) -> String {
    let raw = logical.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw.as_ref());
    let norm = trimmed.replace('\\', "/").to_ascii_lowercase();
    let digest = Sha256::digest(norm.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in digest.iter().take(16) {
        hex.push_str(&format!("{b:02x}"));
    }
    format!(r"\\.\pipe\krun-{hex}")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_pipe_is_stable_and_npfs() {
        let a = windows_pipe_path(Path::new(r"C:\tmp\sess\acp.sock"));
        let b = windows_pipe_path(Path::new(r"C:/tmp/sess/acp.sock"));
        assert_eq!(a, b);
        assert!(a.starts_with(r"\\.\pipe\krun-"));
        let ep = endpoint_for_logical_path(Path::new(r"C:\tmp\sess\acp.sock")).unwrap();
        assert_eq!(ep.handle, a);
    }

    #[cfg(windows)]
    #[test]
    fn windows_pipe_listen_connect_roundtrip() {
        use interprocess::local_socket::{
            ListenerOptions, Stream,
            traits::{Listener, Stream as _},
        };
        use std::io::{Read, Write};
        use std::thread;
        let logical =
            std::env::temp_dir().join(format!("krun-pipe-rt-{}.sock", std::process::id()));
        let ep = endpoint_for_logical_path(&logical).unwrap();
        let handle = ep.handle.clone();
        let listener = ListenerOptions::new()
            .name(ep.name)
            .create_sync()
            .expect("listen");
        let server = thread::spawn(move || {
            let mut s = listener.accept().expect("accept");
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).expect("read");
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").expect("write");
        });
        let mut client =
            Stream::connect(endpoint_for_handle(&handle).unwrap().name).expect("connect");
        client.write_all(b"ping").expect("client write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).expect("client read");
        assert_eq!(&buf, b"pong");
        server.join().unwrap();
        let _ = std::fs::remove_file(&logical);
    }
}
