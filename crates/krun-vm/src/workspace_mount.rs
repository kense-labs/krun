//! Linux FUSE projection of a host-authorized workspace over the private vsock.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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
#[repr(u8)]
enum IoMode {
    Binary = 0,
    Base64 = 1,
    Legacy = 2,
}

impl IoMode {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Binary,
            1 => Self::Base64,
            _ => Self::Legacy,
        }
    }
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

    fn clear_read_timeout(&self) {
        match self {
            Self::Vsock(f) => {
                let tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
                unsafe {
                    let _ = libc::setsockopt(
                        f.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_RCVTIMEO,
                        (&raw const tv).cast(),
                        std::mem::size_of_val(&tv) as libc::socklen_t,
                    );
                }
            }
            Self::Unix(u) => {
                let _ = u.set_read_timeout(None);
            }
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

enum HostReply {
    Json(Value),
    BinRead(FsResult<(Vec<u8>, usize)>),
    BinWrite(FsResult<usize>),
}

struct PendingReplies {
    slots: HashMap<u64, Option<HostReply>>,
    inflight_reads: usize,
    inflight_writes: usize,
    waiting_writes: usize,
    dead: bool,
}

#[derive(Clone, Copy)]
enum BulkDir {
    Read,
    Write,
}

struct InflightGuard<'a> {
    pending: &'a (Mutex<PendingReplies>, Condvar),
    dir: BulkDir,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let (lock, cv) = self.pending;
        if let Ok(mut g) = lock.lock() {
            match self.dir {
                BulkDir::Read => g.inflight_reads = g.inflight_reads.saturating_sub(1),
                BulkDir::Write => g.inflight_writes = g.inflight_writes.saturating_sub(1),
            }
            cv.notify_all();
        }
    }
}

struct PooledBuf {
    buf: Option<Vec<u8>>,
    len: usize,
    pool: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl PooledBuf {
    fn as_slice(&self) -> &[u8] {
        &self.buf.as_ref().expect("live pooled buf")[..self.len]
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take()
            && let Ok(mut pool) = self.pool.lock()
            && pool.len() < 4
        {
            pool.push(buf);
        }
    }
}

/// Full-duplex pipelined host workspace I/O client: multiple FUSE worker threads can have
/// concurrent 1 MiB binary reads/writes in flight over a single vsock connection.
struct Host {
    tx: Mutex<(HostStream, Vec<u8>)>,
    next_id: AtomicU64,
    pending: Arc<(Mutex<PendingReplies>, Condvar)>,
    buf_pool: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Host {
    fn new(mut input: BufReader<HostStream>, output: HostStream) -> Arc<Self> {
        let pending = Arc::new((
            Mutex::new(PendingReplies {
                slots: HashMap::new(),
                inflight_reads: 0,
                inflight_writes: 0,
                waiting_writes: 0,
                dead: false,
            }),
            Condvar::new(),
        ));
        let buf_pool: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::with_capacity(4)));
        let rx_pending = Arc::clone(&pending);
        let rx_pool = Arc::clone(&buf_pool);
        let _ = std::thread::Builder::new()
            .name("krun-fuse-rx".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut line = Vec::with_capacity(4096);
                let deliver = |id: u64, reply: HostReply| {
                    let (lock, cv) = &*rx_pending;
                    if let Ok(mut g) = lock.lock() {
                        if let Some(slot) = g.slots.get_mut(&id) {
                            *slot = Some(reply);
                            cv.notify_all();
                        }
                    }
                };
                loop {
                    let first = match input.fill_buf() {
                        Ok([]) => break,
                        Ok(buf) => buf[0],
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::Interrupted
                                    | io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    if first == BIN_OP_READ {
                        let mut hdr = [0u8; 14];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        let len = u32::from_be_bytes(hdr[10..14].try_into().unwrap()) as usize;
                        if status != 0 {
                            deliver(id, HostReply::BinRead(Err(bin_status_to_errno(status))));
                            continue;
                        }
                        if len > MAX_IO_BIN {
                            break;
                        }
                        let mut buf = rx_pool
                            .lock()
                            .ok()
                            .and_then(|mut p| p.pop())
                            .unwrap_or_else(|| Vec::with_capacity(MAX_IO_BIN));
                        if buf.len() < len {
                            buf.resize(len, 0);
                        }
                        if len > 0 && input.read_exact(&mut buf[..len]).is_err() {
                            break;
                        }
                        deliver(id, HostReply::BinRead(Ok((buf, len))));
                        continue;
                    }
                    if first == BIN_OP_WRITE {
                        let mut hdr = [0u8; 14];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        let written = u32::from_be_bytes(hdr[10..14].try_into().unwrap()) as usize;
                        if status != 0 {
                            deliver(id, HostReply::BinWrite(Err(bin_status_to_errno(status))));
                        } else {
                            deliver(id, HostReply::BinWrite(Ok(written)));
                        }
                        continue;
                    }
                    line.clear();
                    match (&mut input).take(MAX_FRAME + 1).read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                    if line.len() as u64 > MAX_FRAME || line.last() != Some(&b'\n') {
                        break;
                    }
                    let Ok(reply) = serde_json::from_slice::<Value>(&line) else {
                        break;
                    };
                    if let Some(id) = reply["id"].as_u64() {
                        deliver(id, HostReply::Json(reply));
                    }
                }
                let (lock, cv) = &*rx_pending;
                if let Ok(mut g) = lock.lock() {
                    g.dead = true;
                    cv.notify_all();
                }
            });
        Arc::new(Self {
            tx: Mutex::new((output, Vec::with_capacity(64 * 1024))),
            next_id: AtomicU64::new(1),
            pending,
            buf_pool,
        })
    }

    fn register_id(&self) -> FsResult<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (lock, _) = &*self.pending;
        let mut g = lock.lock().map_err(|_| libc::EIO)?;
        if g.dead {
            return Err(libc::EIO);
        }
        g.slots.insert(id, None);
        Ok(id)
    }

    fn cancel_id(&self, id: u64) {
        let (lock, _) = &*self.pending;
        if let Ok(mut g) = lock.lock() {
            g.slots.remove(&id);
        }
    }

    fn wait_reply(&self, id: u64) -> FsResult<HostReply> {
        let (lock, cv) = &*self.pending;
        let mut g = lock.lock().map_err(|_| libc::EIO)?;
        loop {
            if let Some(Some(_)) = g.slots.get(&id) {
                return Ok(g.slots.remove(&id).unwrap().unwrap());
            }
            if g.dead {
                g.slots.remove(&id);
                return Err(libc::EIO);
            }
            g = cv.wait(g).map_err(|_| libc::EIO)?;
        }
    }

    fn request<T: DeserializeOwned>(&self, request: Value) -> FsResult<T> {
        let id = self.register_id()?;
        let frame = json!({"id":id,"request":request});
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            let (out, tx_buf) = &mut *tx;
            tx_buf.clear();
            if serde_json::to_writer(&mut *tx_buf, &frame).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
            tx_buf.push(b'\n');
            if out.write_all(tx_buf).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::Json(reply) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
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

    fn acquire_bulk(&self, dir: BulkDir) -> FsResult<(u64, InflightGuard<'_>)> {
        // libkrun's VsockMuxer processes TX and RX on a single EventManager thread and uses a
        // blocking host AF_UNIX sendmsg; preventing simultaneous 1 MiB binary reads and writes
        // on the same vsock stream eliminates bidirectional buffer deadlock across all platforms
        // while keeping full 4-thread pipelining for reads and writes.
        let (lock, cv) = &*self.pending;
        let mut g = lock.lock().map_err(|_| libc::EIO)?;
        match dir {
            BulkDir::Read => {
                while !g.dead && (g.inflight_writes > 0 || g.waiting_writes > 0) {
                    g = cv.wait(g).map_err(|_| libc::EIO)?;
                }
                if g.dead {
                    return Err(libc::EIO);
                }
                g.inflight_reads += 1;
            }
            BulkDir::Write => {
                g.waiting_writes += 1;
                while !g.dead && g.inflight_reads > 0 {
                    match cv.wait(g) {
                        Ok(next) => g = next,
                        Err(_) => return Err(libc::EIO),
                    }
                }
                g.waiting_writes = g.waiting_writes.saturating_sub(1);
                if g.dead {
                    cv.notify_all();
                    return Err(libc::EIO);
                }
                g.inflight_writes += 1;
            }
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        g.slots.insert(id, None);
        Ok((
            id,
            InflightGuard {
                pending: &self.pending,
                dir,
            },
        ))
    }

    fn read_bin(&self, fd: u64, offset: u64, size: usize) -> FsResult<PooledBuf> {
        let (id, _guard) = self.acquire_bulk(BulkDir::Read)?;
        let mut req = [0u8; 29];
        req[0] = BIN_OP_READ;
        req[1..9].copy_from_slice(&id.to_be_bytes());
        req[9..17].copy_from_slice(&fd.to_be_bytes());
        req[17..25].copy_from_slice(&offset.to_be_bytes());
        req[25..29].copy_from_slice(&(size as u32).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if tx.0.write_all(&req).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinRead(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        let (buf, len) = res?;
        if len > size {
            return Err(libc::EIO);
        }
        Ok(PooledBuf {
            buf: Some(buf),
            len,
            pool: Arc::clone(&self.buf_pool),
        })
    }

    fn write_bin(&self, fd: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let (id, _guard) = self.acquire_bulk(BulkDir::Write)?;
        let mut req = [0u8; 29];
        req[0] = BIN_OP_WRITE;
        req[1..9].copy_from_slice(&id.to_be_bytes());
        req[9..17].copy_from_slice(&fd.to_be_bytes());
        req[17..25].copy_from_slice(&offset.to_be_bytes());
        req[25..29].copy_from_slice(&(data.len() as u32).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if write_vectored_pair(&mut tx.0, &req, data).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinWrite(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn open(&self, path: &str, write: bool, create: bool) -> FsResult<u64> {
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
    host: Arc<Host>,
    nodes: BTreeMap<u64, String>,
    path_to_inode: HashMap<String, u64>,
    lookups: HashMap<u64, u64>,
    next_inode: u64,
    ttl: Duration,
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
        let euid = unsafe { libc::geteuid() };
        let egid = unsafe { libc::getegid() };
        // Expose host workspace entries as owned by the unprivileged sandbox user (2000:2000)
        // when the FUSE helper runs as root so Linux VFS `default_permissions` allows
        // chmod/utimensat (git init/commit, npm, pip, tar, cp -p) on writable mounts.
        let (uid, gid) = if euid == 0 { (2000, 2000) } else { (euid, egid) };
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
            uid,
            gid,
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

struct ProjectFs {
    meta: Mutex<WorkspaceMount>,
    host: Arc<Host>,
    io_mode: AtomicU8,
}

impl Filesystem for ProjectFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let _ = config.add_capabilities(
            InitFlags::FUSE_MAX_PAGES | InitFlags::FUSE_BIG_WRITES | InitFlags::FUSE_ASYNC_READ,
        );
        let _ = config.set_max_write(MAX_IO_BIN as u32);
        let _ = config.set_max_readahead(MAX_IO_BIN as u32);
        let _ = config.set_max_background(16);
        let _ = config.set_congestion_threshold(12);
        Ok(())
    }

    fn forget(&self, _: &Request, inode: INodeNo, nlookup: u64) {
        let mut mount = self.meta.lock().expect("workspace mount state");
        mount.forget_inode(inode.0, nlookup);
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let mut mount = self.meta.lock().expect("workspace mount state");
        match mount
            .child(parent.0, name)
            .and_then(|path| mount.entry(path))
        {
            Ok(attr) => reply.entry(&mount.ttl, &attr, Generation(0)),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn getattr(&self, _: &Request, inode: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let mut mount = self.meta.lock().expect("workspace mount state");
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
        let mut mount = self.meta.lock().expect("workspace mount state");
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
        let mount = self.meta.lock().expect("workspace mount state");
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
        let mut mount = self.meta.lock().expect("workspace mount state");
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
        // Lock-free fast path: pipelined 1 MiB binary read across concurrent FUSE worker threads.
        let mode = IoMode::from_u8(self.io_mode.load(Ordering::Relaxed));
        if mode == IoMode::Binary && (size as usize) <= MAX_IO_BIN {
            match self.host.read_bin(fd.0, offset, size as usize) {
                Ok(pooled) => reply.data(pooled.as_slice()),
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
                let cur_mode = IoMode::from_u8(self.io_mode.load(Ordering::Relaxed));
                let (count, bytes) = match cur_mode {
                    IoMode::Binary => {
                        let count = remaining.min(MAX_IO_BIN);
                        let pooled = self.host.read_bin(fd.0, offset, count)?;
                        (count, pooled.as_slice().to_vec())
                    }
                    IoMode::Base64 => {
                        let count = remaining.min(MAX_IO_B64);
                        match self.host.request::<ChunkB64>(
                            json!({"op":"read_b64","fd":fd.0,"offset":offset,"size":count}),
                        ) {
                            Ok(chunk) => (
                                count,
                                crate::broker::decode_base64(&chunk.data_b64)
                                    .map_err(|_| libc::EIO)?,
                            ),
                            Err(libc::EINVAL) => {
                                self.io_mode.store(IoMode::Legacy as u8, Ordering::Relaxed);
                                continue;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    IoMode::Legacy => {
                        let count = remaining.min(MAX_IO_LEGACY);
                        let chunk: Chunk = self.host.request(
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
        #[derive(Deserialize)]
        struct Written {
            written: usize,
        }
        let mut written = 0;
        while written < data.len() {
            let Some(at) = offset.checked_add(written as u64) else {
                break;
            };
            let cur_mode = IoMode::from_u8(self.io_mode.load(Ordering::Relaxed));
            let limit = match cur_mode {
                IoMode::Binary => MAX_IO_BIN,
                IoMode::Base64 => MAX_IO_B64,
                IoMode::Legacy => MAX_IO_LEGACY,
            };
            let end = (written + limit).min(data.len());
            let chunk = &data[written..end];
            let res: FsResult<usize> = match cur_mode {
                IoMode::Binary => self.host.write_bin(fd.0, at, chunk),
                IoMode::Base64 => {
                    let b64 = crate::broker::encode_base64(chunk);
                    match self.host.request::<Written>(
                        json!({"op":"write_b64","fd":fd.0,"offset":at,"data_b64":b64}),
                    ) {
                        Ok(w) => Ok(w.written),
                        Err(libc::EINVAL) => {
                            self.io_mode.store(IoMode::Legacy as u8, Ordering::Relaxed);
                            continue;
                        }
                        Err(e) => Err(e),
                    }
                }
                IoMode::Legacy => self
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
        WorkspaceMount::finish(reply, self.host.request::<()>(json!({"op":"close","fd":fd.0})));
    }

    fn fsync(&self, _: &Request, _: INodeNo, fd: FileHandle, _: bool, reply: ReplyEmpty) {
        WorkspaceMount::finish(reply, self.host.request::<()>(json!({"op":"sync","fd":fd.0})));
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok();
    }

    fn mkdir(&self, _: &Request, parent: INodeNo, name: &OsStr, _: u32, _: u32, reply: ReplyEntry) {
        let mut mount = self.meta.lock().expect("workspace mount state");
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
        let mut mount = self.meta.lock().expect("workspace mount state");
        WorkspaceMount::finish(reply, mount.remove(parent.0, name, false));
    }
    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut mount = self.meta.lock().expect("workspace mount state");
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
        let mut mount = self.meta.lock().expect("workspace mount state");
        let result = (|| {
            if flags.bits() & !libc::RENAME_NOREPLACE != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            let noreplace = (flags.bits() & libc::RENAME_NOREPLACE) != 0;
            let from = mount.child(parent.0, name)?;
            let to = mount.child(new_parent.0, new_name)?;
            mount.host.request::<()>(json!({
                "op": "rename",
                "from": from,
                "to": to,
                "noreplace": noreplace,
            }))?;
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
        let mount = self.meta.lock().expect("workspace mount state");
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
    // Handshake complete: clear the 15s SO_RCVTIMEO so idle FUSE mounts never time out
    // the permanent `krun-fuse-rx` reader thread.
    output.clear_read_timeout();
    let host = Host::new(input, output);
    let mut workspace = WorkspaceMount {
        host: Arc::clone(&host),
        nodes: BTreeMap::from([(1, String::new())]),
        path_to_inode: HashMap::from([(String::new(), 1)]),
        lookups: HashMap::from([(1, 1)]),
        next_inode: 2,
        ttl: Duration::from_millis(ro_ttl_ms),
    };
    workspace
        .stat(1)
        .map_err(io::Error::from_raw_os_error)
        .context("verify workspace lease")?;
    // Raise Linux kernel BDI read_ahead_kb from default 128 KiB to 2048 KiB right after
    // mount so sequential reads pipeline 2x 1 MiB binary vsock RPCs continuously.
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
                        let _ = std::fs::write(&bdi, b"2048\n");
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
    }
    let mut config = Config::default();
    config.n_threads = Some(4);
    config.mount_options = vec![
        MountOption::FSName("krun-workspace".into()),
        MountOption::DefaultPermissions,
        MountOption::NoDev,
        MountOption::NoSuid,
    ];
    if unsafe { libc::geteuid() } == 0 {
        config.acl = SessionACL::All;
    }
    fuser::mount2(
        ProjectFs {
            meta: Mutex::new(workspace),
            host,
            io_mode: AtomicU8::new(io_mode as u8),
        },
        target,
        &config,
    )
    .context("mount authorized workspace")
}
