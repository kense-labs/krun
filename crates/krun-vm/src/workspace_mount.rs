//! Linux FUSE projection of a host-authorized workspace over the private vsock.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use fuser::{
    BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenFlags, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyWrite, Request, SessionACL, TimeOrNow, WriteFlags,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const MAX_IO_LEGACY: usize = 16 * 1024;
const MAX_IO_B64: usize = 256 * 1024;
const MAX_IO_BIN: usize = 1024 * 1024;
const MAX_FRAME: u64 = 512 * 1024;
const MAX_RO_TTL_MS: u64 = 5_000;
const BIN_OP_READ: u8 = 0x01;
const BIN_OP_WRITE: u8 = 0x02;
type FsResult<T> = std::result::Result<T, i32>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoMode {
    Binary,
    Base64,
    Legacy,
}

enum HostStream {
    Vsock(File),
    Unix(UnixStream),
}

impl HostStream {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Vsock(f) => Ok(Self::Vsock(f.try_clone()?)),
            Self::Unix(u) => Ok(Self::Unix(u.try_clone()?)),
        }
    }
}

impl Read for HostStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Vsock(f) => f.read(buf),
            Self::Unix(u) => u.read(buf),
        }
    }
}

impl Write for HostStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Vsock(f) => f.write(buf),
            Self::Unix(u) => u.write(buf),
        }
    }
    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Self::Vsock(f) => f.write_vectored(bufs),
            Self::Unix(u) => u.write_vectored(bufs),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Vsock(f) => f.flush(),
            Self::Unix(u) => u.flush(),
        }
    }
}

fn write_vectored_pair(out: &mut HostStream, mut a: &[u8], mut b: &[u8]) -> io::Result<()> {
    while !a.is_empty() || !b.is_empty() {
        let written = if !a.is_empty() && !b.is_empty() {
            out.write_vectored(&[IoSlice::new(a), IoSlice::new(b)])
        } else if !a.is_empty() {
            out.write(a)
        } else {
            out.write(b)
        };
        match written {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "short write")),
            Ok(n) => {
                if n >= a.len() {
                    let rest = n - a.len();
                    a = &[];
                    b = &b[rest..];
                } else {
                    a = &a[n..];
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn set_fd_timeouts_and_bufs(fd: libc::c_int, timeout: Duration) {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    let buf_sz: libc::c_int = 2 * 1024 * 1024;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of_val(&tv) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const tv).cast(),
            std::mem::size_of_val(&tv) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const buf_sz).cast(),
            std::mem::size_of_val(&buf_sz) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const buf_sz).cast(),
            std::mem::size_of_val(&buf_sz) as libc::socklen_t,
        );
    }
}

fn tune_vsock_window(fd: libc::c_int) {
    // Linux virtio-vsock defaults both buffer_size and buffer_max_size to 256 KiB;
    // raise both to 2 MiB so 1 MiB binary FUSE reads complete without mid-frame credit stalls.
    const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
    const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
    let window: u64 = 2 * 1024 * 1024;
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::AF_VSOCK,
            SO_VM_SOCKETS_BUFFER_MAX_SIZE,
            (&raw const window).cast(),
            std::mem::size_of_val(&window) as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::AF_VSOCK,
            SO_VM_SOCKETS_BUFFER_SIZE,
            (&raw const window).cast(),
            std::mem::size_of_val(&window) as libc::socklen_t,
        );
    }
}

fn connect_direct_vsock(port: u32) -> io::Result<File> {
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    set_fd_timeouts_and_bufs(file.as_raw_fd(), Duration::from_secs(15));
    tune_vsock_window(file.as_raw_fd());
    let addr = libc::sockaddr_vm {
        svm_family: libc::AF_VSOCK as _,
        svm_reserved1: 0,
        svm_port: port,
        svm_cid: libc::VMADDR_CID_HOST,
        svm_zero: [0; 4],
    };
    let rc = unsafe {
        libc::connect(
            file.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

fn connect_host_stream() -> Result<HostStream> {
    // Prefer direct AF_VSOCK to skip the extra guest Unix-socket proxy copy hop.
    if let Ok(vsock) = connect_direct_vsock(crate::protocol::HOST_TOOLS_PORT) {
        return Ok(HostStream::Vsock(vsock));
    }
    let unix = UnixStream::connect(crate::protocol::HOST_TOOLS_SOCKET)?;
    unix.set_read_timeout(Some(Duration::from_secs(15)))?;
    unix.set_write_timeout(Some(Duration::from_secs(15)))?;
    Ok(HostStream::Unix(unix))
}

fn bin_status_to_errno(status: u8) -> i32 {
    match status {
        1 => libc::ENOENT,
        2 => libc::EEXIST,
        3 => libc::EACCES,
        4 => libc::EINVAL,
        5 => libc::ENOTEMPTY,
        _ => libc::EIO,
    }
}

struct Host {
    input: BufReader<HostStream>,
    output: HostStream,
    next_id: u64,
    tx_buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl Host {
    fn request<T: DeserializeOwned>(&mut self, request: Value) -> FsResult<T> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(libc::EIO)?;
        let frame = json!({"id":id,"request":request});
        self.tx_buf.clear();
        serde_json::to_writer(&mut self.tx_buf, &frame).map_err(|_| libc::EIO)?;
        self.tx_buf.push(b'\n');
        self.output.write_all(&self.tx_buf).map_err(|_| libc::EIO)?;
        let mut line = Vec::new();
        (&mut self.input)
            .take(MAX_FRAME + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| libc::EIO)?;
        if line.len() as u64 > MAX_FRAME || line.last() != Some(&b'\n') {
            return Err(libc::EIO);
        }
        let reply: Value = serde_json::from_slice(&line).map_err(|_| libc::EIO)?;
        if reply["id"].as_u64() != Some(id) {
            return Err(libc::EIO);
        }
        if let Some(code) = reply["error"].as_str() {
            return Err(match code {
                "not_found" => libc::ENOENT,
                "already_exists" => libc::EEXIST,
                "denied" => libc::EACCES,
                "invalid" => libc::EINVAL,
                "not_empty" => libc::ENOTEMPTY,
                _ => libc::EIO,
            });
        }
        serde_json::from_value(reply.get("result").ok_or(libc::EIO)?.clone()).map_err(|_| libc::EIO)
    }

    fn read_bin_into(&mut self, fd: u64, offset: u64, size: usize) -> FsResult<&[u8]> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(libc::EIO)?;
        let mut req = [0u8; 29];
        req[0] = BIN_OP_READ;
        req[1..9].copy_from_slice(&id.to_be_bytes());
        req[9..17].copy_from_slice(&fd.to_be_bytes());
        req[17..25].copy_from_slice(&offset.to_be_bytes());
        req[25..29].copy_from_slice(&(size as u32).to_be_bytes());
        self.output.write_all(&req).map_err(|_| libc::EIO)?;
        let mut hdr = [0u8; 14];
        self.input.read_exact(&mut hdr).map_err(|_| libc::EIO)?;
        if hdr[0] != BIN_OP_READ || u64::from_be_bytes(hdr[1..9].try_into().unwrap()) != id {
            return Err(libc::EIO);
        }
        let status = hdr[9];
        let len = u32::from_be_bytes(hdr[10..14].try_into().unwrap()) as usize;
        if status != 0 {
            return Err(bin_status_to_errno(status));
        }
        if len > size {
            return Err(libc::EIO);
        }
        if self.rx_buf.len() < len {
            self.rx_buf.resize(len, 0);
        }
        if len > 0 {
            self.input
                .read_exact(&mut self.rx_buf[..len])
                .map_err(|_| libc::EIO)?;
        }
        Ok(&self.rx_buf[..len])
    }

    fn write_bin(&mut self, fd: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(libc::EIO)?;
        let mut req = [0u8; 29];
        req[0] = BIN_OP_WRITE;
        req[1..9].copy_from_slice(&id.to_be_bytes());
        req[9..17].copy_from_slice(&fd.to_be_bytes());
        req[17..25].copy_from_slice(&offset.to_be_bytes());
        req[25..29].copy_from_slice(&(data.len() as u32).to_be_bytes());
        write_vectored_pair(&mut self.output, &req, data).map_err(|_| libc::EIO)?;
        let mut hdr = [0u8; 14];
        self.input.read_exact(&mut hdr).map_err(|_| libc::EIO)?;
        if hdr[0] != BIN_OP_WRITE || u64::from_be_bytes(hdr[1..9].try_into().unwrap()) != id {
            return Err(libc::EIO);
        }
        let status = hdr[9];
        if status != 0 {
            return Err(bin_status_to_errno(status));
        }
        Ok(u32::from_be_bytes(hdr[10..14].try_into().unwrap()) as usize)
    }

    fn open(&mut self, path: &str, write: bool, create: bool) -> FsResult<u64> {
        #[derive(Deserialize)]
        struct Open {
            fd: u64,
        }
        self.request::<Open>(json!({"op":"open","path":path,"write":write,"create":create}))
            .map(|reply| reply.fd)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Directory,
    File,
}
impl Kind {
    fn fuse(&self) -> FileType {
        match self {
            Self::Directory => FileType::Directory,
            Self::File => FileType::RegularFile,
        }
    }
}

#[derive(Deserialize)]
struct Stat {
    kind: Kind,
    #[serde(default)]
    size: u64,
    modified_ms: u64,
}

struct WorkspaceMount {
    host: Host,
    nodes: BTreeMap<u64, String>,
    path_to_inode: HashMap<String, u64>,
    lookups: HashMap<u64, u64>,
    next_inode: u64,
    ttl: Duration,
    io_mode: IoMode,
}

impl WorkspaceMount {
    fn path(&self, inode: u64) -> FsResult<String> {
        self.nodes.get(&inode).cloned().ok_or(libc::ENOENT)
    }

    fn child(&self, parent: u64, name: &OsStr) -> FsResult<String> {
        let name = name.to_str().ok_or(libc::EINVAL)?;
        let path = self.path(parent)?;
        Ok(if path.is_empty() {
            name.to_owned()
        } else {
            format!("{path}/{name}")
        })
    }

    fn stat(&mut self, inode: u64) -> FsResult<FileAttr> {
        let stat: Stat = self
            .host
            .request(json!({"op":"stat","path":self.path(inode)?}))?;
        let directory = matches!(stat.kind, Kind::Directory);
        let modified = UNIX_EPOCH + Duration::from_millis(stat.modified_ms);
        Ok(FileAttr {
            ino: INodeNo(inode),
            size: stat.size,
            blocks: stat.size.div_ceil(512),
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: modified,
            kind: stat.kind.fuse(),
            perm: 0o777,
            nlink: if directory { 2 } else { 1 },
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn entry(&mut self, path: String) -> FsResult<FileAttr> {
        if let Some(&inode) = self.path_to_inode.get(&path) {
            let attr = self.stat(inode)?;
            *self.lookups.entry(inode).or_insert(0) += 1;
            return Ok(attr);
        }
        if self.nodes.len() >= 64 * 1024 {
            return Err(libc::ENOSPC);
        }
        let inode = self.next_inode;
        self.next_inode = inode.checked_add(1).ok_or(libc::ENOSPC)?;
        self.nodes.insert(inode, path.clone());
        self.path_to_inode.insert(path.clone(), inode);
        let result = self.stat(inode);
        if result.is_err() {
            self.nodes.remove(&inode);
            self.path_to_inode.remove(&path);
        } else {
            self.lookups.insert(inode, 1);
        }
        result
    }

    fn forget_inode(&mut self, inode: u64, nlookup: u64) {
        if inode <= 1 {
            return;
        }
        let drop_it = match self.lookups.get_mut(&inode) {
            Some(cnt) => {
                *cnt = cnt.saturating_sub(nlookup);
                *cnt == 0
            }
            None => true,
        };
        if drop_it {
            self.lookups.remove(&inode);
            if let Some(path) = self.nodes.remove(&inode)
                && self.path_to_inode.get(&path).copied() == Some(inode)
            {
                self.path_to_inode.remove(&path);
            }
        }
    }

    fn rewrite_renamed_paths(&mut self, from: &str, to: &str) {
        if let Some(old_dst) = self.path_to_inode.remove(to) {
            self.nodes.remove(&old_dst);
            self.lookups.remove(&old_dst);
        }
        let prefix = format!("{from}/");
        let updates: Vec<(u64, String, String)> = self
            .nodes
            .iter()
            .filter_map(|(&ino, p)| {
                if p == from {
                    Some((ino, p.clone(), to.to_owned()))
                } else if let Some(rest) = p.strip_prefix(&prefix) {
                    Some((ino, p.clone(), format!("{to}/{rest}")))
                } else {
                    None
                }
            })
            .collect();
        for (ino, old_path, new_path) in updates {
            if self.path_to_inode.get(&old_path).copied() == Some(ino) {
                self.path_to_inode.remove(&old_path);
            }
            self.path_to_inode.insert(new_path.clone(), ino);
            if let Some(slot) = self.nodes.get_mut(&ino) {
                *slot = new_path;
            }
        }
    }

    fn remove(&mut self, parent: u64, name: &OsStr, directory: bool) -> FsResult<()> {
        let path = self.child(parent, name)?;
        self.host
            .request::<()>(json!({"op":"unlink","path":path,"directory":directory}))?;
        if let Some(ino) = self.path_to_inode.remove(&path) {
            self.nodes.remove(&ino);
            self.lookups.remove(&ino);
        }
        self.nodes.retain(|_, value| *value != path);
        Ok(())
    }

    fn finish(reply: ReplyEmpty, result: FsResult<()>) {
        match result {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }
}

struct ProjectFs(Mutex<WorkspaceMount>);

impl Filesystem for ProjectFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let _ = config.add_capabilities(
            InitFlags::FUSE_MAX_PAGES | InitFlags::FUSE_BIG_WRITES | InitFlags::FUSE_ASYNC_READ,
        );
        let _ = config.set_max_write(MAX_IO_BIN as u32);
        let _ = config.set_max_readahead(MAX_IO_BIN as u32);
        Ok(())
    }

    fn forget(&self, _: &Request, inode: INodeNo, nlookup: u64) {
        let mut mount = self.0.lock().expect("workspace mount state");
        mount.forget_inode(inode.0, nlookup);
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let mut mount = self.0.lock().expect("workspace mount state");
        match mount
            .child(parent.0, name)
            .and_then(|path| mount.entry(path))
        {
            Ok(attr) => reply.entry(&mount.ttl, &attr, Generation(0)),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn getattr(&self, _: &Request, inode: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let mut mount = self.0.lock().expect("workspace mount state");
        match mount.stat(inode.0) {
            Ok(attr) => reply.attr(&mount.ttl, &attr),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn setattr(
        &self,
        _: &Request,
        inode: INodeNo,
        _: Option<u32>,
        _: Option<u32>,
        _: Option<u32>,
        size: Option<u64>,
        _: Option<TimeOrNow>,
        _: Option<TimeOrNow>,
        _: Option<SystemTime>,
        fh: Option<FileHandle>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<SystemTime>,
        _: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        let result = (|| {
            if let Some(size) = size {
                let (fd, temporary) = match fh {
                    Some(fd) => (fd.0, false),
                    None => {
                        let path = mount.path(inode.0)?;
                        (mount.host.open(&path, true, false)?, true)
                    }
                };
                let resized = mount
                    .host
                    .request::<()>(json!({"op":"resize","fd":fd,"size":size}));
                if temporary {
                    let _ = mount.host.request::<()>(json!({"op":"close","fd":fd}));
                }
                resized?;
            }
            mount.stat(inode.0)
        })();
        match result {
            Ok(attr) => reply.attr(&mount.ttl, &attr),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn open(&self, _: &Request, inode: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let mut mount = self.0.lock().expect("workspace mount state");
        let write = flags.0 & (libc::O_WRONLY | libc::O_RDWR) != 0;
        let result = mount
            .path(inode.0)
            .and_then(|path| mount.host.open(&path, write, false));
        match result {
            Ok(fd) => {
                let fopen_flags = if !write && !mount.ttl.is_zero() {
                    FopenFlags::FOPEN_KEEP_CACHE
                } else {
                    FopenFlags::empty()
                };
                reply.opened(FileHandle(fd), fopen_flags);
            }
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn create(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        _: u32,
        _: u32,
        _: i32,
        reply: ReplyCreate,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        let result = (|| {
            let path = mount.child(parent.0, name)?;
            let fd = mount.host.open(&path, true, true)?;
            match mount.entry(path) {
                Ok(attr) => Ok((attr, fd)),
                Err(error) => {
                    let _ = mount.host.request::<()>(json!({"op":"close","fd":fd}));
                    Err(error)
                }
            }
        })();
        match result {
            Ok((attr, fd)) => reply.created(
                &mount.ttl,
                &attr,
                Generation(0),
                FileHandle(fd),
                FopenFlags::empty(),
            ),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn read(
        &self,
        _: &Request,
        _: INodeNo,
        fd: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        // Fast path: single-chunk binary read directly from reusable rx_buf (zero alloc/memset).
        if mount.io_mode == IoMode::Binary && (size as usize) <= MAX_IO_BIN {
            match mount.host.read_bin_into(fd.0, offset, size as usize) {
                Ok(slice) => reply.data(slice),
                Err(error) => reply.error(Errno::from_i32(error)),
            }
            return;
        }
        #[derive(Deserialize)]
        struct Chunk {
            data: Vec<u8>,
        }
        #[derive(Deserialize)]
        struct ChunkB64 {
            data_b64: String,
        }
        let result = (|| {
            let mut offset = offset;
            let mut data = Vec::new();
            while data.len() < size as usize {
                let remaining = size as usize - data.len();
                let (count, bytes) = match mount.io_mode {
                    IoMode::Binary => {
                        let count = remaining.min(MAX_IO_BIN);
                        let bytes = mount.host.read_bin_into(fd.0, offset, count)?.to_vec();
                        (count, bytes)
                    }
                    IoMode::Base64 => {
                        let count = remaining.min(MAX_IO_B64);
                        match mount.host.request::<ChunkB64>(
                            json!({"op":"read_b64","fd":fd.0,"offset":offset,"size":count}),
                        ) {
                            Ok(chunk) => (
                                count,
                                crate::broker::decode_base64(&chunk.data_b64)
                                    .map_err(|_| libc::EIO)?,
                            ),
                            Err(libc::EINVAL) => {
                                mount.io_mode = IoMode::Legacy;
                                continue;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    IoMode::Legacy => {
                        let count = remaining.min(MAX_IO_LEGACY);
                        let chunk: Chunk = mount.host.request(
                            json!({"op":"read","fd":fd.0,"offset":offset,"size":count}),
                        )?;
                        (count, chunk.data)
                    }
                };
                if bytes.len() > count {
                    return Err(libc::EIO);
                }
                offset = offset
                    .checked_add(bytes.len() as u64)
                    .ok_or(libc::EOVERFLOW)?;
                data.extend_from_slice(&bytes);
                if bytes.len() < count {
                    break;
                }
            }
            Ok(data)
        })();
        match result {
            Ok(data) => reply.data(&data),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn write(
        &self,
        _: &Request,
        _: INodeNo,
        fd: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        #[derive(Deserialize)]
        struct Written {
            written: usize,
        }
        let mut written = 0;
        while written < data.len() {
            let Some(at) = offset.checked_add(written as u64) else {
                break;
            };
            let limit = match mount.io_mode {
                IoMode::Binary => MAX_IO_BIN,
                IoMode::Base64 => MAX_IO_B64,
                IoMode::Legacy => MAX_IO_LEGACY,
            };
            let end = (written + limit).min(data.len());
            let chunk = &data[written..end];
            let res: FsResult<usize> = match mount.io_mode {
                IoMode::Binary => mount.host.write_bin(fd.0, at, chunk),
                IoMode::Base64 => {
                    let b64 = crate::broker::encode_base64(chunk);
                    match mount.host.request::<Written>(
                        json!({"op":"write_b64","fd":fd.0,"offset":at,"data_b64":b64}),
                    ) {
                        Ok(w) => Ok(w.written),
                        Err(libc::EINVAL) => {
                            mount.io_mode = IoMode::Legacy;
                            continue;
                        }
                        Err(e) => Err(e),
                    }
                }
                IoMode::Legacy => mount
                    .host
                    .request::<Written>(json!({"op":"write","fd":fd.0,"offset":at,"data":chunk}))
                    .map(|w| w.written),
            };
            match res {
                Ok(n) if n <= chunk.len() => {
                    written += n;
                    if n < chunk.len() {
                        break;
                    }
                }
                Err(error) if written == 0 => {
                    reply.error(Errno::from_i32(error));
                    return;
                }
                _ => break,
            }
        }
        reply.written(written as u32);
    }

    fn release(
        &self,
        _: &Request,
        _: INodeNo,
        fd: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        WorkspaceMount::finish(reply, mount.host.request::<()>(json!({"op":"close","fd":fd.0})));
    }

    fn fsync(&self, _: &Request, _: INodeNo, fd: FileHandle, _: bool, reply: ReplyEmpty) {
        let mut mount = self.0.lock().expect("workspace mount state");
        WorkspaceMount::finish(reply, mount.host.request::<()>(json!({"op":"sync","fd":fd.0})));
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok();
    }

    fn mkdir(&self, _: &Request, parent: INodeNo, name: &OsStr, _: u32, _: u32, reply: ReplyEntry) {
        let mut mount = self.0.lock().expect("workspace mount state");
        let result = (|| {
            let path = mount.child(parent.0, name)?;
            mount
                .host
                .request::<()>(json!({"op":"mkdir","path":path}))?;
            mount.entry(path)
        })();
        match result {
            Ok(attr) => reply.entry(&mount.ttl, &attr, Generation(0)),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut mount = self.0.lock().expect("workspace mount state");
        WorkspaceMount::finish(reply, mount.remove(parent.0, name, false));
    }
    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut mount = self.0.lock().expect("workspace mount state");
        WorkspaceMount::finish(reply, mount.remove(parent.0, name, true));
    }

    fn rename(
        &self,
        _: &Request,
        parent: INodeNo,
        name: &OsStr,
        new_parent: INodeNo,
        new_name: &OsStr,
        flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        let result = (|| {
            if flags.bits() & !libc::RENAME_NOREPLACE != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            let from = mount.child(parent.0, name)?;
            let to = mount.child(new_parent.0, new_name)?;
            mount
                .host
                .request::<()>(json!({"op":"rename","from":from,"to":to}))?;
            mount.rewrite_renamed_paths(&from, &to);
            Ok(())
        })();
        WorkspaceMount::finish(reply, result);
    }

    fn readdir(
        &self,
        _: &Request,
        inode: INodeNo,
        _: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let mut mount = self.0.lock().expect("workspace mount state");
        #[derive(Deserialize)]
        struct Entry {
            name: String,
            stat: Stat,
        }
        #[derive(Deserialize)]
        struct Page {
            entries: Vec<Entry>,
        }
        let result = (|| {
            let offset = usize::try_from(offset).map_err(|_| libc::EINVAL)?;
            if offset == 0 && reply.add(inode, 1, FileType::Directory, ".") {
                return Ok(());
            }
            if offset < 2 && reply.add(INodeNo(1), 2, FileType::Directory, "..") {
                return Ok(());
            }
            let base = offset.saturating_sub(2);
            let path = mount.path(inode.0)?;
            let page: Page = mount
                .host
                .request(json!({"op":"list","path":path,"offset":base}))?;
            for (index, item) in page.entries.into_iter().enumerate() {
                if reply.add(
                    INodeNo(0),
                    (base + index + 3) as u64,
                    item.stat.kind.fuse(),
                    item.name,
                ) {
                    break;
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }
}

pub(super) fn run(args: &[String]) -> Result<()> {
    ensure!(!args.is_empty(), "workspace mount requires one guest target");
    let target = Path::new(&args[0]);
    let mut ro_ttl_ms = 0u64;
    let mut io_mode = IoMode::Binary;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--legacy-io" => {
                io_mode = IoMode::Legacy;
                i += 1;
            }
            "--b64-io" => {
                io_mode = IoMode::Base64;
                i += 1;
            }
            "--ro-ttl-ms" => {
                let raw = args.get(i + 1).context("--ro-ttl-ms requires a millisecond value")?;
                let parsed: u64 = raw.parse().context("invalid --ro-ttl-ms")?;
                ensure!(parsed <= MAX_RO_TTL_MS, "--ro-ttl-ms exceeds 5000ms safety cap");
                ro_ttl_ms = parsed;
                i += 2;
            }
            other => anyhow::bail!("unknown workspace-mount option: {other}"),
        }
    }
    ensure!(
        target.is_absolute() && target.is_dir(),
        "invalid workspace mount target"
    );
    let mut output = connect_host_stream()?;
    let mut input = BufReader::with_capacity(MAX_IO_BIN + 64, output.try_clone()?);
    let mut greeting = String::new();
    (&mut input).take(32).read_line(&mut greeting)?;
    ensure!(
        greeting == "krun.workspace-io.v1\n",
        "unexpected workspace protocol"
    );
    let mut lease = String::new();
    io::stdin().lock().take(65).read_line(&mut lease)?;
    ensure!(
        lease.len() == 65 && lease.ends_with('\n'),
        "invalid workspace lease"
    );
    output.write_all(lease.as_bytes())?;
    let mut workspace = WorkspaceMount {
        host: Host {
            input,
            output,
            next_id: 1,
            tx_buf: Vec::with_capacity(64 * 1024),
            rx_buf: Vec::new(),
        },
        nodes: BTreeMap::from([(1, String::new())]),
        path_to_inode: HashMap::from([(String::new(), 1)]),
        lookups: HashMap::from([(1, 1)]),
        next_inode: 2,
        ttl: Duration::from_millis(ro_ttl_ms),
        io_mode,
    };
    workspace
        .stat(1)
        .map_err(io::Error::from_raw_os_error)
        .context("verify workspace lease")?;
    // Raise Linux kernel BDI read_ahead_kb from default 128 KiB to 1024 KiB right after
    // mount so sequential reads coalesce into 1 MiB binary vsock RPCs instead of 8x 128 KiB.
    {
        use std::os::unix::fs::MetadataExt;
        let pre_dev = std::fs::metadata(target).map(|m| m.dev()).unwrap_or(0);
        let tune_target = target.to_path_buf();
        std::thread::spawn(move || {
            for _ in 0..400 {
                if let Ok(meta) = std::fs::metadata(&tune_target) {
                    let dev = meta.dev();
                    if dev != pre_dev {
                        let maj = libc::major(dev);
                        let min = libc::minor(dev);
                        let bdi = format!("/sys/class/bdi/{maj}:{min}/read_ahead_kb");
                        let _ = std::fs::write(&bdi, b"1024\n");
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
    }
    let mut config = Config::default();
    config.mount_options = vec![
        MountOption::FSName("krun-workspace".into()),
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
    ];
    if unsafe { libc::geteuid() } == 0 {
        config.acl = SessionACL::All;
    }
    fuser::mount2(ProjectFs(Mutex::new(workspace)), target, &config)
        .context("mount authorized workspace")
}
