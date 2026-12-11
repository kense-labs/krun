//! Windows AF_UNIX connection to the local libkrun vsock listener.
use std::io::{self, Read, Write};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawSocket, FromRawSocket, OwnedSocket};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr::null;
use std::sync::OnceLock;

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNIX, FIONBIO, INVALID_SOCKET, POLLIN, POLLOUT, SD_BOTH, SD_SEND, SO_RCVBUF, SO_RCVTIMEO,
    SO_SNDBUF, SO_SNDTIMEO, SOCK_STREAM, SOCKADDR_UN, SOCKET, SOCKET_ERROR, SOL_SOCKET,
    WSA_FLAG_NO_HANDLE_INHERIT, WSADATA, WSAEWOULDBLOCK, WSAGetLastError, WSAPOLLFD, WSAPoll,
    WSASocketW, WSAStartup, accept, bind, connect, ioctlsocket, listen, recv, send, setsockopt,
    shutdown,
};

static WINSOCK_STATUS: OnceLock<i32> = OnceLock::new();

fn short_windows_path(dir: &Path) -> Option<PathBuf> {
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let needed = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), needed) };
    if written == 0 || written >= needed {
        return None;
    }
    Some(PathBuf::from(OsString::from_wide(&buf[..written as usize])))
}

pub(crate) fn local_socket_path(path: &Path) -> Result<String> {
    ensure!(
        matches!(path.components().next(), Some(Component::Prefix(component))
        if matches!(component.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
            && path.has_root(),
        "native socket requires an absolute local-drive path"
    );
    let raw = path.to_str().context("native socket path is not UTF-8")?;
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    ensure!(!stripped.contains('\0'), "native socket path contains NUL");
    if stripped.len() < 108 {
        return Ok(stripped.to_owned());
    }
    // Fallback for long / multi-byte UTF-8 usernames: compress parent via NTFS 8.3 short name.
    if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name()) {
        if let Some(short_parent) = short_windows_path(parent) {
            let candidate = short_parent.join(file_name);
            if let Some(s) = candidate.to_str() {
                let s = s.strip_prefix(r"\\?\").unwrap_or(s);
                if s.len() < 108 && !s.contains('\0') {
                    return Ok(s.to_owned());
                }
            }
        }
    }
    anyhow::bail!(
        "Windows AF_UNIX path exceeds its UTF-8 byte limit ({} >= 108); use a shorter VM state directory",
        stripped.len()
    )
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn tune_socket_buffers(raw: SOCKET) {
    let sz: i32 = 2 * 1024 * 1024;
    for opt in [SO_SNDBUF, SO_RCVBUF] {
        let _ = unsafe { setsockopt(raw, SOL_SOCKET, opt, (&raw const sz).cast(), 4) };
    }
}

fn new_socket() -> Result<OwnedSocket> {
    let status = WINSOCK_STATUS.get_or_init(|| {
        let mut data = WSADATA::default();
        unsafe { WSAStartup(0x0202, &raw mut data) }
    });
    if *status != 0 {
        return Err(io::Error::from_raw_os_error(*status)).context("initialize Winsock");
    }
    let raw = unsafe {
        WSASocketW(
            i32::from(AF_UNIX),
            SOCK_STREAM,
            0,
            null(),
            0,
            WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(last_error()).context("open local vsock transport");
    }
    Ok(unsafe { OwnedSocket::from_raw_socket(raw as _) })
}

fn address(path: &Path) -> Result<SOCKADDR_UN> {
    let path = local_socket_path(path)?;
    let mut address = SOCKADDR_UN {
        sun_family: AF_UNIX,
        sun_path: [0; 108],
    };
    for (slot, byte) in address.sun_path.iter_mut().zip(path.bytes()) {
        *slot = byte as _;
    }
    Ok(address)
}

pub(crate) struct LocalListener {
    socket: Option<OwnedSocket>,
    path: PathBuf,
}

impl LocalListener {
    pub(crate) fn bind(path: &Path) -> Result<Self> {
        let address = address(path)?;
        let socket = new_socket()?;
        let raw = socket.as_raw_socket() as SOCKET;
        tune_socket_buffers(raw);
        if unsafe {
            bind(
                raw,
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as i32,
            )
        } == SOCKET_ERROR
        {
            return Err(last_error()).context("bind private workspace endpoint");
        }
        let listener = Self {
            socket: Some(socket),
            path: path.to_owned(),
        };
        if unsafe { listen(raw, 64) } == SOCKET_ERROR {
            return Err(last_error()).context("listen on private workspace endpoint");
        }
        Ok(listener)
    }

    pub(crate) fn accept(&self, timeout_ms: i32) -> Result<LocalStream> {
        let raw = self.socket.as_ref().expect("live listener").as_raw_socket() as SOCKET;
        let mut ready = WSAPOLLFD {
            fd: raw,
            events: POLLIN,
            revents: 0,
        };
        match unsafe { WSAPoll(&raw mut ready, 1, timeout_ms) } {
            SOCKET_ERROR => return Err(last_error()).context("wait for workspace guest"),
            0 => anyhow::bail!("workspace guest connection timed out"),
            _ => {}
        }
        let raw = unsafe { accept(raw, std::ptr::null_mut(), std::ptr::null_mut()) };
        if raw == INVALID_SOCKET {
            return Err(last_error()).context("accept workspace guest");
        }
        tune_socket_buffers(raw);
        Ok(LocalStream {
            socket: unsafe { OwnedSocket::from_raw_socket(raw as _) },
            nonblocking: false,
        })
    }
}

impl Drop for LocalListener {
    fn drop(&mut self) {
        drop(self.socket.take());
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(crate) struct LocalStream {
    socket: OwnedSocket,
    nonblocking: bool,
}

impl LocalStream {
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            nonblocking: self.nonblocking,
        })
    }

    pub(crate) fn connect(path: &Path, timeout_ms: Option<u32>) -> Result<Self> {
        let address = address(path)?;
        let socket = new_socket()?;
        let raw = socket.as_raw_socket() as SOCKET;
        tune_socket_buffers(raw);
        if unsafe {
            connect(
                raw,
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as i32,
            )
        } == SOCKET_ERROR
        {
            return Err(last_error()).context("connect local vsock transport");
        }
        let stream = Self {
            socket,
            nonblocking: false,
        };
        if let Some(timeout) = timeout_ms {
            stream.set_timeout(timeout)?;
        }
        Ok(stream)
    }

    pub(crate) fn set_timeout(&self, timeout: u32) -> Result<()> {
        let raw = self.socket.as_raw_socket() as SOCKET;
        for option in [SO_RCVTIMEO, SO_SNDTIMEO] {
            if unsafe { setsockopt(raw, SOL_SOCKET, option, (&raw const timeout).cast(), 4) }
                == SOCKET_ERROR
            {
                return Err(last_error()).context("set local vsock timeout");
            }
        }
        Ok(())
    }

    /// Blocking AF_UNIX reads on Windows can hold the provider's per-connection
    /// lock while a second thread is trying to write the request that produces a reply.
    pub(crate) fn enable_full_duplex(&mut self) -> Result<()> {
        let mut mode = 1;
        if unsafe { ioctlsocket(self.socket.as_raw_socket() as _, FIONBIO, &raw mut mode) }
            == SOCKET_ERROR
        {
            return Err(last_error()).context("enable full-duplex Windows AF_UNIX");
        }
        self.nonblocking = true;
        Ok(())
    }

    pub(crate) fn wait_readable(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut ready = WSAPOLLFD {
            fd: self.socket.as_raw_socket() as SOCKET,
            events: POLLIN,
            revents: 0,
        };
        let count = unsafe { WSAPoll(&raw mut ready, 1, timeout_ms) };
        if count == SOCKET_ERROR {
            return Err(last_error());
        }
        Ok(count > 0)
    }

    fn transfer(&self, events: i16, mut operation: impl FnMut(SOCKET) -> i32) -> io::Result<usize> {
        let fd = self.socket.as_raw_socket() as SOCKET;
        loop {
            if let Ok(size) = usize::try_from(operation(fd)) {
                return Ok(size);
            }
            let result = last_error();
            if !self.nonblocking || result.raw_os_error() != Some(WSAEWOULDBLOCK) {
                return Err(result);
            }
            let mut ready = WSAPOLLFD {
                fd,
                events,
                revents: 0,
            };
            if unsafe { WSAPoll(&raw mut ready, 1, -1) } == SOCKET_ERROR {
                return Err(last_error());
            }
        }
    }

    pub(crate) fn raw_socket(&self) -> SOCKET {
        self.socket.as_raw_socket() as SOCKET
    }

    pub(crate) fn try_read_nonblocking(&self, bytes: &mut [u8]) -> io::Result<Option<usize>> {
        if bytes.is_empty() {
            return Ok(Some(0));
        }
        let fd = self.socket.as_raw_socket() as SOCKET;
        let length = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        let rc = unsafe { recv(fd, bytes.as_mut_ptr(), length, 0) };
        if rc >= 0 {
            return Ok(Some(rc as usize));
        }
        let err = last_error();
        if err.raw_os_error() == Some(WSAEWOULDBLOCK) {
            return Ok(None);
        }
        Err(err)
    }

    pub(crate) fn shutdown(&self) {
        unsafe { shutdown(self.socket.as_raw_socket() as _, SD_BOTH) };
    }

    pub(crate) fn shutdown_write(&self) {
        unsafe { shutdown(self.socket.as_raw_socket() as _, SD_SEND) };
    }
}

impl Read for LocalStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        self.transfer(POLLIN, |fd| unsafe {
            recv(fd, bytes.as_mut_ptr(), length, 0)
        })
    }
}

impl Write for LocalStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        self.transfer(POLLOUT, |fd| unsafe { send(fd, bytes.as_ptr(), length, 0) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
