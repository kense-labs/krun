//! Linux FUSE projection of a host-authorized workspace over the private vsock.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, BufRead, BufReader, IoSlice, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use fuser::{
    BsdFileFlags, Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags,
    Generation, INodeNo, InitFlags, KernelConfig, LockOwner, MountOption, OpenFlags, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyDirectoryPlus, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyWrite, Request, SessionACL, TimeOrNow, WriteFlags,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const MAX_IO_LEGACY: usize = 16 * 1024;
const MAX_IO_B64: usize = 256 * 1024;
const MAX_IO_BIN: usize = 1024 * 1024;
const MAX_FRAME: u64 = 512 * 1024;
const MAX_RO_TTL_MS: u64 = 5_000;
const MAX_RW_TTL_MS: u64 = 1_000;
const BIN_OP_READ: u8 = 0x01;
const BIN_OP_WRITE: u8 = 0x02;
const BIN_OP_STAT: u8 = 0x03;
const BIN_OP_OPEN: u8 = 0x04;
const BIN_OP_CLOSE: u8 = 0x05;
const BIN_OP_LIST: u8 = 0x06;
const BIN_OP_OPEN_INLINE: u8 = 0x07;
const MAX_INLINE_OPEN_BYTES: usize = 64 * 1024;
const INLINE_FD_BIT: u64 = 1u64 << 63;
const MAX_INLINE_OPEN_FILES: usize = 1024;
const MAX_BIN_PATH_LEN: usize = 4096;
const MAX_BIN_LIST_PAYLOAD: usize = 512 * 1024;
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
    let total = a.len() + b.len();
    if total <= 512 {
        let mut stack = [0u8; 512];
        stack[..a.len()].copy_from_slice(a);
        stack[a.len()..total].copy_from_slice(b);
        return out.write_all(&stack[..total]);
    }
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
    let buf_sz: libc::c_int = 4 * 1024 * 1024;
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
    // raise both to 4 MiB so 4x concurrent 1 MiB binary FUSE ops pipeline without credit stalls.
    const SO_VM_SOCKETS_BUFFER_SIZE: libc::c_int = 0;
    const SO_VM_SOCKETS_BUFFER_MAX_SIZE: libc::c_int = 2;
    let window: u64 = 4 * 1024 * 1024;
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BinOpenInlineMeta {
    Inline { len: usize },
    Fd(u64),
}

enum BinOpenInlineReply {
    Inline(Vec<u8>),
    Fd(u64),
}

enum HostReply {
    Json(Value),
    BinRead(FsResult<(Vec<u8>, usize)>),
    BinWrite(FsResult<usize>),
    BinStat(FsResult<Stat>),
    BinOpen(FsResult<u64>),
    BinClose(FsResult<()>),
    BinList(FsResult<Vec<ListEntry>>),
    BinOpenInline(FsResult<BinOpenInlineReply>),
}

#[inline]
fn decode_bin_open_inline_header(hdr: &[u8; 19]) -> (u64, FsResult<BinOpenInlineMeta>) {
    let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
    if hdr[0] != BIN_OP_OPEN_INLINE {
        return (id, Err(libc::EIO));
    }
    let status = hdr[9];
    if status != 0 {
        return (id, Err(bin_status_to_errno(status)));
    }
    let is_inline = hdr[10];
    let val = u64::from_be_bytes(hdr[11..19].try_into().unwrap());
    match is_inline {
        1 if val <= MAX_INLINE_OPEN_BYTES as u64 => {
            (id, Ok(BinOpenInlineMeta::Inline { len: val as usize }))
        }
        0 if (val & INLINE_FD_BIT) == 0 => (id, Ok(BinOpenInlineMeta::Fd(val))),
        _ => (id, Err(libc::EIO)),
    }
}

#[inline]
fn slice_inline_file(data: &[u8], offset: u64, size: u32) -> &[u8] {
    let Ok(start) = usize::try_from(offset) else {
        return &[];
    };
    if start >= data.len() {
        return &[];
    }
    let end = start.saturating_add(size as usize).min(data.len());
    &data[start..end]
}

#[inline]
fn decode_bin_list_header(payload: &[u8]) -> FsResult<usize> {
    if payload.len() < 4 {
        return Err(libc::EIO);
    }
    let count = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let max_entries = (payload.len() - 4) / 19;
    if count > 4096 || count > max_entries {
        return Err(libc::EIO);
    }
    Ok(count)
}

#[inline]
fn decode_bin_list_next<'a>(
    payload: &'a [u8],
    off: &mut usize,
) -> FsResult<(Kind, u64, u64, &'a [u8])> {
    let cur = *off;
    if payload.len().saturating_sub(cur) < 19 {
        return Err(libc::EIO);
    }
    let kind = match payload[cur] {
        0 => Kind::File,
        1 => Kind::Directory,
        _ => return Err(libc::EIO),
    };
    let size = u64::from_be_bytes(payload[cur + 1..cur + 9].try_into().unwrap());
    let modified_ms = u64::from_be_bytes(payload[cur + 9..cur + 17].try_into().unwrap());
    let name_len = u16::from_be_bytes(payload[cur + 17..cur + 19].try_into().unwrap()) as usize;
    let name_start = cur + 19;
    if payload.len().saturating_sub(name_start) < name_len {
        return Err(libc::EIO);
    }
    *off = name_start + name_len;
    Ok((kind, size, modified_ms, &payload[name_start..*off]))
}

fn decode_bin_list_payload(payload: &[u8]) -> FsResult<Vec<ListEntry>> {
    let count = decode_bin_list_header(payload)?;
    let mut entries = Vec::with_capacity(count.min(512));
    let mut off = 4usize;
    for _ in 0..count {
        let (kind, size, modified_ms, name_bytes) = decode_bin_list_next(payload, &mut off)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| libc::EIO)?
            .to_owned();
        entries.push(ListEntry {
            name,
            stat: Stat {
                kind,
                size,
                modified_ms,
                bin_meta: false,
                bin_open_inline: false,
            },
        });
    }
    if off != payload.len() {
        return Err(libc::EIO);
    }
    Ok(entries)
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
                    if first == BIN_OP_STAT {
                        let mut hdr = [0u8; 27];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        if status != 0 {
                            deliver(id, HostReply::BinStat(Err(bin_status_to_errno(status))));
                        } else {
                            let kind = if hdr[10] == 1 {
                                Kind::Directory
                            } else {
                                Kind::File
                            };
                            let size = u64::from_be_bytes(hdr[11..19].try_into().unwrap());
                            let modified_ms = u64::from_be_bytes(hdr[19..27].try_into().unwrap());
                            deliver(
                                id,
                                HostReply::BinStat(Ok(Stat {
                                    kind,
                                    size,
                                    modified_ms,
                                    bin_meta: true,
                                    bin_open_inline: false,
                                })),
                            );
                        }
                        continue;
                    }
                    if first == BIN_OP_OPEN {
                        let mut hdr = [0u8; 18];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        if status != 0 {
                            deliver(id, HostReply::BinOpen(Err(bin_status_to_errno(status))));
                        } else {
                            let fd = u64::from_be_bytes(hdr[10..18].try_into().unwrap());
                            deliver(id, HostReply::BinOpen(Ok(fd)));
                        }
                        continue;
                    }
                    if first == BIN_OP_CLOSE {
                        let mut hdr = [0u8; 10];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        if status != 0 {
                            deliver(id, HostReply::BinClose(Err(bin_status_to_errno(status))));
                        } else {
                            deliver(id, HostReply::BinClose(Ok(())));
                        }
                        continue;
                    }
                    if first == BIN_OP_LIST {
                        let mut hdr = [0u8; 14];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
                        let status = hdr[9];
                        let plen = u32::from_be_bytes(hdr[10..14].try_into().unwrap()) as usize;
                        if status != 0 {
                            deliver(id, HostReply::BinList(Err(bin_status_to_errno(status))));
                            continue;
                        }
                        if plen > MAX_BIN_LIST_PAYLOAD {
                            break;
                        }
                        let mut payload = vec![0u8; plen];
                        if plen > 0 && input.read_exact(&mut payload).is_err() {
                            break;
                        }
                        deliver(id, HostReply::BinList(decode_bin_list_payload(&payload)));
                        continue;
                    }
                    if first == BIN_OP_OPEN_INLINE {
                        let mut hdr = [0u8; 19];
                        if input.read_exact(&mut hdr).is_err() {
                            break;
                        }
                        let (id, meta) = decode_bin_open_inline_header(&hdr);
                        match meta {
                            Ok(BinOpenInlineMeta::Inline { len }) => {
                                let mut payload = vec![0u8; len];
                                if len > 0 && input.read_exact(&mut payload).is_err() {
                                    break;
                                }
                                deliver(
                                    id,
                                    HostReply::BinOpenInline(Ok(BinOpenInlineReply::Inline(payload))),
                                );
                            }
                            Ok(BinOpenInlineMeta::Fd(fd)) => {
                                deliver(
                                    id,
                                    HostReply::BinOpenInline(Ok(BinOpenInlineReply::Fd(fd))),
                                );
                            }
                            Err(err) => {
                                if hdr[9] == 0 {
                                    break;
                                }
                                deliver(id, HostReply::BinOpenInline(Err(err)));
                            }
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

    fn stat_bin(&self, path: &str) -> FsResult<Stat> {
        let pb = path.as_bytes();
        if pb.len() > MAX_BIN_PATH_LEN {
            return Err(libc::ENAMETOOLONG);
        }
        let id = self.register_id()?;
        let mut hdr = [0u8; 11];
        hdr[0] = BIN_OP_STAT;
        hdr[1..9].copy_from_slice(&id.to_be_bytes());
        hdr[9..11].copy_from_slice(&(pb.len() as u16).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if write_vectored_pair(&mut tx.0, &hdr, pb).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinStat(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn stat_any(&self, path: &str, bin_meta: bool) -> FsResult<Stat> {
        if bin_meta {
            self.stat_bin(path)
        } else {
            self.request(json!({"op":"stat","path":path}))
        }
    }

    fn open_bin(&self, path: &str, write: bool, create: bool) -> FsResult<u64> {
        let pb = path.as_bytes();
        if pb.len() > MAX_BIN_PATH_LEN {
            return Err(libc::ENAMETOOLONG);
        }
        let id = self.register_id()?;
        let mut hdr = [0u8; 12];
        hdr[0] = BIN_OP_OPEN;
        hdr[1..9].copy_from_slice(&id.to_be_bytes());
        hdr[9] = u8::from(write) | (u8::from(create) << 1);
        hdr[10..12].copy_from_slice(&(pb.len() as u16).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if write_vectored_pair(&mut tx.0, &hdr, pb).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinOpen(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn open_inline_bin(&self, path: &str) -> FsResult<BinOpenInlineReply> {
        let pb = path.as_bytes();
        if pb.len() > MAX_BIN_PATH_LEN {
            return Err(libc::ENAMETOOLONG);
        }
        let id = self.register_id()?;
        let mut hdr = [0u8; 11];
        hdr[0] = BIN_OP_OPEN_INLINE;
        hdr[1..9].copy_from_slice(&id.to_be_bytes());
        hdr[9..11].copy_from_slice(&(pb.len() as u16).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if write_vectored_pair(&mut tx.0, &hdr, pb).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinOpenInline(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn open_any(&self, path: &str, write: bool, create: bool, bin_meta: bool) -> FsResult<u64> {
        if bin_meta {
            self.open_bin(path, write, create)
        } else {
            self.open(path, write, create)
        }
    }

    fn close_bin(&self, fd: u64) -> FsResult<()> {
        let id = self.register_id()?;
        let mut hdr = [0u8; 17];
        hdr[0] = BIN_OP_CLOSE;
        hdr[1..9].copy_from_slice(&id.to_be_bytes());
        hdr[9..17].copy_from_slice(&fd.to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if tx.0.write_all(&hdr).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinClose(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn close_any(&self, fd: u64, bin_meta: bool) -> FsResult<()> {
        if bin_meta {
            self.close_bin(fd)
        } else {
            self.request::<()>(json!({"op":"close","fd":fd}))
        }
    }

    fn list_bin(&self, path: &str, offset: usize) -> FsResult<Vec<ListEntry>> {
        let pb = path.as_bytes();
        if pb.len() > MAX_BIN_PATH_LEN {
            return Err(libc::ENAMETOOLONG);
        }
        let off32 = u32::try_from(offset).map_err(|_| libc::EINVAL)?;
        let id = self.register_id()?;
        let mut hdr = [0u8; 15];
        hdr[0] = BIN_OP_LIST;
        hdr[1..9].copy_from_slice(&id.to_be_bytes());
        hdr[9..13].copy_from_slice(&off32.to_be_bytes());
        hdr[13..15].copy_from_slice(&(pb.len() as u16).to_be_bytes());
        {
            let mut tx = self.tx.lock().map_err(|_| libc::EIO)?;
            if write_vectored_pair(&mut tx.0, &hdr, pb).is_err() {
                self.cancel_id(id);
                return Err(libc::EIO);
            }
        }
        let HostReply::BinList(res) = self.wait_reply(id)? else {
            return Err(libc::EIO);
        };
        res
    }

    fn list_any(&self, path: &str, offset: usize, bin_meta: bool) -> FsResult<Vec<ListEntry>> {
        if bin_meta {
            self.list_bin(path, offset)
        } else {
            #[derive(Deserialize)]
            struct Page {
                entries: Vec<ListEntry>,
            }
            self.request::<Page>(json!({"op":"list","path":path,"offset":offset}))
                .map(|p| p.entries)
        }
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

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Directory,
    File,
}
impl Kind {
    fn fuse(self) -> FileType {
        match self {
            Self::Directory => FileType::Directory,
            Self::File => FileType::RegularFile,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
struct Stat {
    kind: Kind,
    #[serde(default)]
    size: u64,
    modified_ms: u64,
    #[serde(default)]
    bin_meta: bool,
    #[serde(default)]
    bin_open_inline: bool,
}

#[derive(Deserialize)]
struct ListEntry {
    name: String,
    stat: Stat,
}

fn make_attr_with(inode: u64, stat: &Stat, uid: u32, gid: u32) -> FileAttr {
    let directory = matches!(stat.kind, Kind::Directory);
    let modified = UNIX_EPOCH + Duration::from_millis(stat.modified_ms);
    FileAttr {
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
        blksize: 262_144,
        flags: 0,
    }
}

const MAX_INODES: usize = 64 * 1024;

#[inline]
fn checked_alloc_inode(live_nodes: usize, next_inode: u64) -> FsResult<(u64, u64)> {
    if live_nodes >= MAX_INODES || next_inode < 2 {
        return Err(libc::ENOSPC);
    }
    let next = next_inode.checked_add(1).ok_or(libc::ENOSPC)?;
    Ok((next_inode, next))
}

#[inline]
fn step_nlookup_confirm(cur: u64) -> u64 {
    cur.saturating_add(1)
}

#[inline]
fn step_nlookup_forget(cur: Option<u64>, nlookup: u64) -> (u64, bool) {
    match cur {
        Some(cnt) => {
            let rem = cnt.saturating_sub(nlookup);
            (rem, rem == 0)
        }
        None => (0, true),
    }
}

/// Pure in-memory inode/path/lookup table. Never holds a `Host` handle so callers cannot
/// accidentally keep `ProjectFs::meta` locked across blocking vsock RPCs.
struct WorkspaceMount {
    nodes: BTreeMap<u64, String>,
    path_to_inode: HashMap<String, u64>,
    lookups: HashMap<u64, u64>,
    next_inode: u64,
    meta_epoch: u64,
}

impl WorkspaceMount {
    fn new() -> Self {
        Self {
            nodes: BTreeMap::from([(1, String::new())]),
            path_to_inode: HashMap::from([(String::new(), 1)]),
            lookups: HashMap::from([(1, 1)]),
            next_inode: 2,
            meta_epoch: 0,
        }
    }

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

    /// Reserve or look up an inode for `path` without incrementing `lookups` yet.
    /// Callers MUST follow with `confirm_reserved_inode` (if delivered to the kernel) or
    /// `rollback_reserved_inode` (if a newly allocated inode was not delivered).
    fn reserve_inode(&mut self, path: &str) -> FsResult<(u64, bool)> {
        if let Some(&inode) = self.path_to_inode.get(path) {
            return Ok((inode, false));
        }
        let (inode, next) = checked_alloc_inode(self.nodes.len(), self.next_inode)?;
        self.next_inode = next;
        self.nodes.insert(inode, path.to_owned());
        self.path_to_inode.insert(path.to_owned(), inode);
        Ok((inode, true))
    }

    fn confirm_reserved_inode(&mut self, inode: u64) {
        if inode > 1 {
            let cnt = self.lookups.entry(inode).or_insert(0);
            *cnt = step_nlookup_confirm(*cnt);
        }
    }

    fn rollback_reserved_inode(&mut self, inode: u64, path: &str) {
        if inode <= 1 {
            return;
        }
        if self.lookups.get(&inode).copied().unwrap_or(0) == 0 {
            self.nodes.remove(&inode);
            if self.path_to_inode.get(path).copied() == Some(inode) {
                self.path_to_inode.remove(path);
            }
        }
    }

    fn commit_entry(&mut self, path: &str, stat: &Stat, uid: u32, gid: u32) -> FsResult<FileAttr> {
        let (inode, _was_new) = self.reserve_inode(path)?;
        self.confirm_reserved_inode(inode);
        Ok(make_attr_with(inode, stat, uid, gid))
    }

    fn forget_inode(&mut self, inode: u64, nlookup: u64) {
        if inode <= 1 {
            return;
        }
        let (rem, drop_it) = step_nlookup_forget(self.lookups.get(&inode).copied(), nlookup);
        if drop_it {
            self.lookups.remove(&inode);
            if let Some(path) = self.nodes.remove(&inode)
                && self.path_to_inode.get(&path).copied() == Some(inode)
            {
                self.path_to_inode.remove(&path);
            }
        } else {
            self.lookups.insert(inode, rem);
        }
    }

    fn rewrite_renamed_paths(&mut self, from: &str, to: &str) {
        self.meta_epoch = self.meta_epoch.wrapping_add(1);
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

    fn remove_path(&mut self, path: &str) {
        self.meta_epoch = self.meta_epoch.wrapping_add(1);
        if let Some(ino) = self.path_to_inode.remove(path) {
            self.nodes.remove(&ino);
            self.lookups.remove(&ino);
        }
        self.nodes.retain(|_, value| *value != path);
    }

    fn snapshot_invalidation_targets(&self) -> Vec<(u64, u64, String)> {
        let mut out = Vec::with_capacity(self.nodes.len());
        for (&ino, path) in &self.nodes {
            if ino <= 1 || path.is_empty() {
                continue;
            }
            let (parent_path, leaf) = match path.rsplit_once('/') {
                Some((p, l)) => (p, l),
                None => ("", path.as_str()),
            };
            if let Some(&parent_ino) = self.path_to_inode.get(parent_path) {
                out.push((ino, parent_ino, leaf.to_owned()));
            }
        }
        out
    }

    fn finish(reply: ReplyEmpty, result: FsResult<()>) {
        match result {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }
}

struct ProjectFs {
    meta: Arc<Mutex<WorkspaceMount>>,
    host: Arc<Host>,
    io_mode: AtomicU8,
    bin_meta: AtomicBool,
    bin_open_inline: AtomicBool,
    inline_files: Mutex<HashMap<u64, Arc<[u8]>>>,
    next_inline_id: AtomicU64,
    cache_dirty: Arc<AtomicBool>,
    ttl: Duration,
    keep_page_cache: bool,
    uid: u32,
    gid: u32,
}

impl ProjectFs {
    fn use_bin_meta(&self) -> bool {
        self.bin_meta.load(Ordering::Relaxed)
            && IoMode::from_u8(self.io_mode.load(Ordering::Relaxed)) == IoMode::Binary
    }

    fn use_bin_open_inline(&self) -> bool {
        self.bin_open_inline.load(Ordering::Relaxed)
            && IoMode::from_u8(self.io_mode.load(Ordering::Relaxed)) == IoMode::Binary
    }

    fn alloc_inline_handle(&self, bytes: Vec<u8>) -> Option<u64> {
        let mut map = self.inline_files.lock().ok()?;
        if map.len() >= MAX_INLINE_OPEN_FILES {
            return None;
        }
        let data: Arc<[u8]> = bytes.into();
        for _ in 0..4 {
            let seq = self.next_inline_id.fetch_add(1, Ordering::Relaxed) & !INLINE_FD_BIT;
            if seq == 0 {
                continue;
            }
            let handle = INLINE_FD_BIT | seq;
            if !map.contains_key(&handle) {
                map.insert(handle, data);
                return Some(handle);
            }
        }
        None
    }

    #[inline]
    fn mark_cache_dirty(&self) {
        if !self.ttl.is_zero() {
            self.cache_dirty.store(true, Ordering::Release);
        }
    }
}

impl Filesystem for ProjectFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        let _ = config.add_capabilities(
            InitFlags::FUSE_MAX_PAGES
                | InitFlags::FUSE_BIG_WRITES
                | InitFlags::FUSE_ASYNC_READ
                | InitFlags::FUSE_DO_READDIRPLUS
                | InitFlags::FUSE_READDIRPLUS_AUTO
                | InitFlags::FUSE_PARALLEL_DIROPS
                | InitFlags::FUSE_NO_OPENDIR_SUPPORT,
        );
        let _ = config.set_max_write(MAX_IO_BIN as u32);
        let _ = config.set_max_readahead(MAX_IO_BIN as u32);
        let _ = config.set_max_background(64);
        let _ = config.set_congestion_threshold(48);
        Ok(())
    }

    fn forget(&self, _: &Request, inode: INodeNo, nlookup: u64) {
        let mut mount = self.meta.lock().expect("workspace mount state");
        mount.forget_inode(inode.0, nlookup);
    }

    fn lookup(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            for attempt in 0..2 {
                let (path, epoch) = {
                    let mount = self.meta.lock().expect("workspace mount state");
                    (mount.child(parent.0, name)?, mount.meta_epoch)
                };
                // Unlocked host RPC: allows all 4 FUSE worker threads to pipeline lookups.
                let stat = self.host.stat_any(&path, bin_meta)?;
                let mut mount = self.meta.lock().expect("workspace mount state");
                if mount.meta_epoch != epoch && attempt == 0 {
                    // Concurrent unlink/rename raced with our stat; re-verify before committing.
                    continue;
                }
                return mount.commit_entry(&path, &stat, self.uid, self.gid);
            }
            Err(libc::ENOENT)
        })();
        match result {
            Ok(attr) => {
                self.mark_cache_dirty();
                reply.entry(&self.ttl, &attr, Generation(0));
            }
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn getattr(&self, _: &Request, inode: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.path(inode.0)?
            };
            let stat = self.host.stat_any(&path, bin_meta)?;
            Ok(make_attr_with(inode.0, &stat, self.uid, self.gid))
        })();
        match result {
            Ok(attr) => {
                self.mark_cache_dirty();
                reply.attr(&self.ttl, &attr);
            }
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
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.path(inode.0)?
            };
            if let Some(size) = size {
                let (fd, temporary) = match fh {
                    Some(fd) if (fd.0 & INLINE_FD_BIT) == 0 => (fd.0, false),
                    _ => (self.host.open_any(&path, true, false, bin_meta)?, true),
                };
                let resized = self
                    .host
                    .request::<()>(json!({"op":"resize","fd":fd,"size":size}));
                if temporary {
                    let _ = self.host.close_any(fd, bin_meta);
                }
                resized?;
            }
            let stat = self.host.stat_any(&path, bin_meta)?;
            Ok(make_attr_with(inode.0, &stat, self.uid, self.gid))
        })();
        match result {
            Ok(attr) => {
                self.mark_cache_dirty();
                reply.attr(&self.ttl, &attr);
            }
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn open(&self, _: &Request, inode: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let bin_meta = self.use_bin_meta();
        let write = flags.0 & (libc::O_WRONLY | libc::O_RDWR) != 0;
        let inline_eligible = !write
            && (flags.0 & (libc::O_TRUNC | libc::O_CREAT | libc::O_EXCL)) == 0
            && self.use_bin_open_inline()
            && self
                .inline_files
                .lock()
                .map(|m| m.len() < MAX_INLINE_OPEN_FILES)
                .unwrap_or(false);
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.path(inode.0)?
            };
            if inline_eligible {
                match self.host.open_inline_bin(&path)? {
                    BinOpenInlineReply::Inline(bytes) => {
                        if let Some(handle) = self.alloc_inline_handle(bytes) {
                            return Ok(handle);
                        }
                        // Inline table filled concurrently; fall back to normal host fd.
                        return self.host.open_any(&path, false, false, bin_meta);
                    }
                    BinOpenInlineReply::Fd(fd) => return Ok(fd),
                }
            }
            self.host.open_any(&path, write, false, bin_meta)
        })();
        match result {
            Ok(fd) => {
                let fopen_flags = if !write && self.keep_page_cache {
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
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.child(parent.0, name)?
            };
            let fd = self.host.open_any(&path, true, true, bin_meta)?;
            let stat = match self.host.stat_any(&path, bin_meta) {
                Ok(s) => s,
                Err(error) => {
                    let _ = self.host.close_any(fd, bin_meta);
                    return Err(error);
                }
            };
            let attr = {
                let mut mount = self.meta.lock().expect("workspace mount state");
                match mount.commit_entry(&path, &stat, self.uid, self.gid) {
                    Ok(a) => a,
                    Err(error) => {
                        drop(mount);
                        let _ = self.host.close_any(fd, bin_meta);
                        return Err(error);
                    }
                }
            };
            Ok((attr, fd))
        })();
        match result {
            Ok((attr, fd)) => {
                self.mark_cache_dirty();
                reply.created(
                    &self.ttl,
                    &attr,
                    Generation(0),
                    FileHandle(fd),
                    FopenFlags::empty(),
                );
            }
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
        // Zero-RTT RAM path for small read-only files returned inline by BIN_OP_OPEN_INLINE.
        if (fd.0 & INLINE_FD_BIT) != 0 {
            let entry = self
                .inline_files
                .lock()
                .ok()
                .and_then(|m| m.get(&fd.0).cloned());
            match entry {
                Some(data) => reply.data(slice_inline_file(&data, offset, size)),
                None => reply.error(Errno::from_i32(libc::EBADF)),
            }
            return;
        }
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
        if (fd.0 & INLINE_FD_BIT) != 0 {
            reply.error(Errno::from_i32(libc::EBADF));
            return;
        }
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
        if (fd.0 & INLINE_FD_BIT) != 0 {
            if let Ok(mut map) = self.inline_files.lock() {
                map.remove(&fd.0);
            }
            reply.ok();
            return;
        }
        WorkspaceMount::finish(reply, self.host.close_any(fd.0, self.use_bin_meta()));
    }

    fn fsync(&self, _: &Request, _: INodeNo, fd: FileHandle, _: bool, reply: ReplyEmpty) {
        if (fd.0 & INLINE_FD_BIT) != 0 {
            reply.ok();
            return;
        }
        WorkspaceMount::finish(reply, self.host.request::<()>(json!({"op":"sync","fd":fd.0})));
    }

    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok();
    }

    fn mkdir(&self, _: &Request, parent: INodeNo, name: &OsStr, _: u32, _: u32, reply: ReplyEntry) {
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.child(parent.0, name)?
            };
            self.host
                .request::<()>(json!({"op":"mkdir","path":path}))?;
            let stat = self.host.stat_any(&path, bin_meta)?;
            let mut mount = self.meta.lock().expect("workspace mount state");
            mount.commit_entry(&path, &stat, self.uid, self.gid)
        })();
        match result {
            Ok(attr) => {
                self.mark_cache_dirty();
                reply.entry(&self.ttl, &attr, Generation(0));
            }
            Err(error) => reply.error(Errno::from_i32(error)),
        }
    }

    fn unlink(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.child(parent.0, name)?
            };
            self.host
                .request::<()>(json!({"op":"unlink","path":path,"directory":false}))?;
            let mut mount = self.meta.lock().expect("workspace mount state");
            mount.remove_path(&path);
            Ok(())
        })();
        WorkspaceMount::finish(reply, result);
    }
    fn rmdir(&self, _: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let result = (|| {
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.child(parent.0, name)?
            };
            self.host
                .request::<()>(json!({"op":"unlink","path":path,"directory":true}))?;
            let mut mount = self.meta.lock().expect("workspace mount state");
            mount.remove_path(&path);
            Ok(())
        })();
        WorkspaceMount::finish(reply, result);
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
        let result = (|| {
            if flags.bits() & !libc::RENAME_NOREPLACE != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            let noreplace = (flags.bits() & libc::RENAME_NOREPLACE) != 0;
            let (from, to) = {
                let mount = self.meta.lock().expect("workspace mount state");
                (mount.child(parent.0, name)?, mount.child(new_parent.0, new_name)?)
            };
            self.host.request::<()>(json!({
                "op": "rename",
                "from": from,
                "to": to,
                "noreplace": noreplace,
            }))?;
            let mut mount = self.meta.lock().expect("workspace mount state");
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
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let offset = usize::try_from(offset).map_err(|_| libc::EINVAL)?;
            if offset == 0 && reply.add(inode, 1, FileType::Directory, ".") {
                return Ok(());
            }
            if offset < 2 && reply.add(INodeNo(1), 2, FileType::Directory, "..") {
                return Ok(());
            }
            let base = offset.saturating_sub(2);
            let path = {
                let mount = self.meta.lock().expect("workspace mount state");
                mount.path(inode.0)?
            };
            let entries = self.host.list_any(&path, base, bin_meta)?;
            for (index, item) in entries.into_iter().enumerate() {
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

    fn readdirplus(
        &self,
        _: &Request,
        inode: INodeNo,
        _: FileHandle,
        offset: u64,
        mut reply: ReplyDirectoryPlus,
    ) {
        let bin_meta = self.use_bin_meta();
        let result = (|| {
            let offset = usize::try_from(offset).map_err(|_| libc::EINVAL)?;
            let dummy_dir_attr = make_attr_with(
                0,
                &Stat {
                    kind: Kind::Directory,
                    size: 0,
                    modified_ms: 0,
                    bin_meta: false,
                    bin_open_inline: false,
                },
                self.uid,
                self.gid,
            );
            // Linux FUSE never sends FORGET for `.` or `..` from readdirplus; pass INodeNo(0)
            // so the kernel skips dentry lookup refcounting for them.
            if offset == 0
                && reply.add(INodeNo(0), 1, ".", &Duration::ZERO, &dummy_dir_attr, Generation(0))
            {
                return Ok(());
            }
            if offset < 2
                && reply.add(INodeNo(0), 2, "..", &Duration::ZERO, &dummy_dir_attr, Generation(0))
            {
                return Ok(());
            }
            let base = offset.saturating_sub(2);
            let (dir_path, epoch) = {
                let mount = self.meta.lock().expect("workspace mount state");
                (mount.path(inode.0)?, mount.meta_epoch)
            };
            let entries = self.host.list_any(&dir_path, base, bin_meta)?;
            let mut mount = self.meta.lock().expect("workspace mount state");
            let epoch_clean = mount.meta_epoch == epoch;
            for (index, item) in entries.into_iter().enumerate() {
                let next_off = (base + index + 3) as u64;
                if !epoch_clean {
                    // Concurrent unlink/rename raced with list; emit entry with INodeNo(0) so
                    // kernel falls back to fresh lookup instead of caching a stale inode.
                    let attr = make_attr_with(0, &item.stat, self.uid, self.gid);
                    if reply.add(INodeNo(0), next_off, &item.name, &Duration::ZERO, &attr, Generation(0)) {
                        break;
                    }
                    continue;
                }
                let child_path = if dir_path.is_empty() {
                    item.name.clone()
                } else {
                    format!("{dir_path}/{}", item.name)
                };
                let (ino, was_new) = match mount.reserve_inode(&child_path) {
                    Ok(v) => v,
                    Err(_) => (0, false),
                };
                let attr = make_attr_with(ino, &item.stat, self.uid, self.gid);
                let ttl = if ino == 0 { Duration::ZERO } else { self.ttl };
                let full = reply.add(INodeNo(ino), next_off, &item.name, &ttl, &attr, Generation(0));
                if full {
                    if was_new {
                        mount.rollback_reserved_inode(ino, &child_path);
                    }
                    break;
                }
                if ino != 0 {
                    mount.confirm_reserved_inode(ino);
                    self.mark_cache_dirty();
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
    let mut rw_ttl_ms = 0u64;
    let mut inval_pipe = false;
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
            "--rw-ttl-ms" => {
                let raw = args.get(i + 1).context("--rw-ttl-ms requires a millisecond value")?;
                let parsed: u64 = raw.parse().context("invalid --rw-ttl-ms")?;
                ensure!(parsed <= MAX_RW_TTL_MS, "--rw-ttl-ms exceeds 1000ms safety cap");
                rw_ttl_ms = parsed;
                i += 2;
            }
            "--inval-pipe" => {
                inval_pipe = true;
                i += 1;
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
    let root_stat = host
        .request::<Stat>(json!({"op":"stat","path":""}))
        .map_err(io::Error::from_raw_os_error)
        .context("verify workspace lease")?;
    let bin_meta = io_mode == IoMode::Binary && root_stat.bin_meta;
    let bin_open_inline = io_mode == IoMode::Binary && root_stat.bin_open_inline;
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    // Expose host workspace entries as owned by the unprivileged sandbox user (2000:2000)
    // when the FUSE helper runs as root so Linux VFS `default_permissions` allows
    // chmod/utimensat (git init/commit, npm, pip, tar, cp -p) on writable mounts.
    let (uid, gid) = if euid == 0 { (2000, 2000) } else { (euid, egid) };
    let meta_arc = Arc::new(Mutex::new(WorkspaceMount::new()));
    let cache_dirty = Arc::new(AtomicBool::new(false));
    let effective_ttl_ms = if ro_ttl_ms > 0 { ro_ttl_ms } else { rw_ttl_ms };
    let keep_page_cache = ro_ttl_ms > 0;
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
                        let _ = std::fs::write(&bdi, b"4096\n");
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
    let fs = ProjectFs {
        meta: Arc::clone(&meta_arc),
        host,
        io_mode: AtomicU8::new(io_mode as u8),
        bin_meta: AtomicBool::new(bin_meta),
        bin_open_inline: AtomicBool::new(bin_open_inline),
        inline_files: Mutex::new(HashMap::new()),
        next_inline_id: AtomicU64::new(1),
        cache_dirty: Arc::clone(&cache_dirty),
        ttl: Duration::from_millis(effective_ttl_ms),
        keep_page_cache,
        uid,
        gid,
    };
    if inval_pipe {
        let bg = fuser::spawn_mount2(fs, target, &config).context("mount authorized workspace")?;
        let notifier = bg.notifier();
        let meta_inval = Arc::clone(&meta_arc);
        let dirty_inval = Arc::clone(&cache_dirty);
        let _ = std::thread::Builder::new()
            .name("krun-fuse-inval".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut stdin = io::stdin().lock();
                let mut stdout = io::stdout().lock();
                let mut line = String::new();
                loop {
                    line.clear();
                    match stdin.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if dirty_inval.swap(false, Ordering::AcqRel) {
                                let entries = {
                                    let mount = meta_inval.lock().expect("workspace mount state");
                                    mount.snapshot_invalidation_targets()
                                };
                                let _ = notifier.inval_inode(INodeNo(1), 0, -1);
                                for (ino, parent_ino, leaf) in entries {
                                    let _ = notifier.inval_entry(INodeNo(parent_ino), OsStr::new(&leaf));
                                    let _ = notifier.inval_inode(INodeNo(ino), 0, -1);
                                }
                            }
                            if stdout.write_all(b"K").is_err() || stdout.flush().is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        bg.join().context("workspace mount session")
    } else {
        fuser::mount2(fs, target, &config).context("mount authorized workspace")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readdirplus_reserve_rollback_and_forget_keep_bijection_clean() {
        let mut m = WorkspaceMount::new();
        let (ino_a, new_a) = m.reserve_inode("a.txt").unwrap();
        assert!(new_a);
        assert!(ino_a >= 2);
        // Simulate buffer-full rollback: inode must be removed cleanly with zero leak.
        m.rollback_reserved_inode(ino_a, "a.txt");
        assert!(!m.nodes.contains_key(&ino_a));
        assert!(!m.path_to_inode.contains_key("a.txt"));

        // Now reserve + confirm twice (readdirplus + lookup), then forget 1 -> still live, forget 1 -> reclaimed.
        let (ino_b, new_b) = m.reserve_inode("b.txt").unwrap();
        assert!(new_b);
        m.confirm_reserved_inode(ino_b);
        let (ino_b2, new_b2) = m.reserve_inode("b.txt").unwrap();
        assert!(!new_b2);
        assert_eq!(ino_b, ino_b2);
        m.confirm_reserved_inode(ino_b2);
        assert_eq!(m.lookups.get(&ino_b), Some(&2));
        // Rolling back an already-live inode (was_new == false) must not drop it.
        m.rollback_reserved_inode(ino_b, "b.txt");
        assert!(m.nodes.contains_key(&ino_b));
        m.forget_inode(ino_b, 1);
        assert!(m.nodes.contains_key(&ino_b));
        m.forget_inode(ino_b, 1);
        assert!(!m.nodes.contains_key(&ino_b));
        assert!(!m.path_to_inode.contains_key("b.txt"));
        assert!(!m.lookups.contains_key(&ino_b));
    }

    #[test]
    fn decode_bin_list_payload_roundtrips_and_rejects_truncation() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u32.to_be_bytes());
        // Entry 1: file "foo.txt" size=42 mtime=12345
        buf.push(0);
        buf.extend_from_slice(&42u64.to_be_bytes());
        buf.extend_from_slice(&12345u64.to_be_bytes());
        buf.extend_from_slice(&7u16.to_be_bytes());
        buf.extend_from_slice(b"foo.txt");
        // Entry 2: dir "sub"
        buf.push(1);
        buf.extend_from_slice(&0u64.to_be_bytes());
        buf.extend_from_slice(&999u64.to_be_bytes());
        buf.extend_from_slice(&3u16.to_be_bytes());
        buf.extend_from_slice(b"sub");

        let parsed = decode_bin_list_payload(&buf).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "foo.txt");
        assert_eq!(parsed[0].stat.size, 42);
        assert!(matches!(parsed[1].stat.kind, Kind::Directory));

        // Truncated payloads & trailing garbage must fail cleanly with EIO.
        assert_eq!(decode_bin_list_payload(&buf[..3]).err(), Some(libc::EIO));
        assert_eq!(decode_bin_list_payload(&buf[..buf.len() - 1]).err(), Some(libc::EIO));
        let mut extra = buf.clone();
        extra.push(0);
        assert_eq!(decode_bin_list_payload(&extra).err(), Some(libc::EIO));
    }

    #[test]
    fn decode_bin_open_inline_and_slice_handle_edge_cases() {
        let mut hdr = [0u8; 19];
        hdr[0] = BIN_OP_OPEN_INLINE;
        hdr[1..9].copy_from_slice(&7u64.to_be_bytes());
        hdr[9] = 0;
        hdr[10] = 1;
        hdr[11..19].copy_from_slice(&(42u64).to_be_bytes());
        assert_eq!(
            decode_bin_open_inline_header(&hdr),
            (7, Ok(BinOpenInlineMeta::Inline { len: 42 }))
        );
        // Oversized inline length rejected
        hdr[11..19].copy_from_slice(&((MAX_INLINE_OPEN_BYTES as u64) + 1).to_be_bytes());
        assert_eq!(decode_bin_open_inline_header(&hdr), (7, Err(libc::EIO)));
        // Fallback fd with INLINE_FD_BIT rejected
        hdr[10] = 0;
        hdr[11..19].copy_from_slice(&(INLINE_FD_BIT | 1).to_be_bytes());
        assert_eq!(decode_bin_open_inline_header(&hdr), (7, Err(libc::EIO)));
        // Valid fallback fd accepted
        hdr[11..19].copy_from_slice(&5u64.to_be_bytes());
        assert_eq!(
            decode_bin_open_inline_header(&hdr),
            (7, Ok(BinOpenInlineMeta::Fd(5)))
        );

        let data = b"abcdef";
        assert_eq!(slice_inline_file(data, 0, 3), b"abc");
        assert_eq!(slice_inline_file(data, 4, 10), b"ef");
        assert_eq!(slice_inline_file(data, 6, 10), b"");
        assert_eq!(slice_inline_file(data, u64::MAX, u32::MAX), b"");
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R6c (verification/bmc-rules.md): zero-alloc binary `LIST` wire decoder
    /// (`decode_bin_list_header` + `decode_bin_list_next`) never panics or overflows on
    /// arbitrary wire bytes up to 48 bytes (covers 0, 1, and 2 entries, short headers,
    /// anti-prealloc DoS counts, invalid kinds, truncated names, and trailing garbage).
    #[kani::proof]
    #[kani::unwind(4)] // bound: MAX=48 fits at most (48-4)/19 = 2 entries
    fn fuse_bin_list_decode_wire_safety() {
        const MAX: usize = 48;
        let raw: [u8; MAX] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= MAX); // bound: 48B covers 0, 1, and 2 entries + all error classes
        let slice = &raw[..n];
        let parsed: FsResult<usize> = (|| {
            let count = decode_bin_list_header(slice)?;
            let mut off = 4usize;
            for _ in 0..count {
                let (_, _, _, name_bytes) = decode_bin_list_next(slice, &mut off)?;
                assert!(off <= slice.len());
                assert!(name_bytes.len() <= slice.len());
            }
            if off != slice.len() {
                return Err(libc::EIO);
            }
            Ok(count)
        })();
        kani::cover!(parsed == Ok(0) && n == 4, "empty list ok");
        kani::cover!(parsed == Ok(1) && n >= 23, "single entry ok");
        kani::cover!(parsed == Ok(2) && n >= 42, "two entries ok");
        kani::cover!(parsed.is_err() && n < 4, "short header rejected");
        kani::cover!(parsed.is_err() && n >= 4, "malformed payload rejected");
        if n < 4 {
            assert_eq!(parsed, Err(libc::EIO));
        }
        if let Ok(count) = parsed {
            let hdr = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            assert_eq!(count, hdr);
        }
    }

    /// Rule R6d (verification/bmc-rules.md): unbounded 64-bit inode allocator & `nlookup`
    /// confirm/forget arithmetic never overflows, never underflows, never allocates inode 0/1
    /// or beyond `MAX_INODES`, and drops the inode iff remaining `nlookup` reaches zero.
    #[kani::proof]
    fn fuse_inode_nlookup_reserve_rollback_forget_sound() {
        let live_nodes: usize = kani::any();
        let next_inode: u64 = kani::any();
        let alloc = checked_alloc_inode(live_nodes, next_inode);
        kani::cover!(alloc.is_ok(), "inode allocated");
        kani::cover!(alloc.is_err() && live_nodes >= MAX_INODES, "table full rejected");
        kani::cover!(alloc.is_err() && next_inode == u64::MAX, "u64::MAX overflow rejected");
        if let Ok((ino, next)) = alloc {
            assert!(live_nodes < MAX_INODES);
            assert!(ino >= 2);
            assert_eq!(next, ino + 1);
        } else {
            assert!(live_nodes >= MAX_INODES || next_inode < 2 || next_inode == u64::MAX);
        }

        let cur: u64 = kani::any();
        let nforget: u64 = kani::any();
        let after_confirm = step_nlookup_confirm(cur);
        assert!(after_confirm >= cur);
        let (rem, drop_it) = step_nlookup_forget(Some(cur), nforget);
        kani::cover!(drop_it && nforget >= cur, "dropped on full forget");
        kani::cover!(!drop_it && nforget < cur, "kept on partial forget");
        if nforget >= cur {
            assert_eq!(rem, 0);
            assert!(drop_it);
        } else {
            assert_eq!(rem, cur - nforget);
            assert!(!drop_it);
        }
        let (rem_none, drop_none) = step_nlookup_forget(None, nforget);
        assert_eq!(rem_none, 0);
        assert!(drop_none);
    }

    /// Rule R6f (verification/bmc-rules.md): `decode_bin_open_inline_header` never panics on
    /// arbitrary 19-byte wire headers, enforces `len <= MAX_INLINE_OPEN_BYTES`, rejects fallback
    /// fds colliding with `INLINE_FD_BIT`, and rejects invalid opcodes/flags.
    #[kani::proof]
    fn fuse_bin_open_inline_decode_wire_safety() {
        let hdr: [u8; 19] = kani::any();
        let (id, res) = decode_bin_open_inline_header(&hdr);
        assert_eq!(id, u64::from_be_bytes(hdr[1..9].try_into().unwrap()));
        kani::cover!(matches!(res, Ok(BinOpenInlineMeta::Inline { .. })), "inline ok");
        kani::cover!(matches!(res, Ok(BinOpenInlineMeta::Fd(_))), "fallback fd ok");
        kani::cover!(res.is_err() && hdr[0] != BIN_OP_OPEN_INLINE, "bad opcode rejected");
        kani::cover!(res.is_err() && hdr[0] == BIN_OP_OPEN_INLINE && hdr[9] != 0, "error status");
        kani::cover!(res.is_err() && hdr[0] == BIN_OP_OPEN_INLINE && hdr[9] == 0, "malformed body rejected");
        match res {
            Ok(BinOpenInlineMeta::Inline { len }) => {
                assert_eq!(hdr[0], BIN_OP_OPEN_INLINE);
                assert_eq!(hdr[9], 0);
                assert_eq!(hdr[10], 1);
                assert!(len <= MAX_INLINE_OPEN_BYTES);
            }
            Ok(BinOpenInlineMeta::Fd(fd)) => {
                assert_eq!(hdr[0], BIN_OP_OPEN_INLINE);
                assert_eq!(hdr[9], 0);
                assert_eq!(hdr[10], 0);
                assert_eq!(fd & INLINE_FD_BIT, 0);
            }
            Err(errno) => {
                assert!(errno > 0);
            }
        }
    }

    /// Rule R6g (verification/bmc-rules.md): `slice_inline_file` never panics or overflows across
    /// all arbitrary 64-bit offsets and 32-bit read sizes, and returns exact in-bounds slices.
    #[kani::proof]
    fn fuse_inline_handle_slice_bounds_sound() {
        const N: usize = 16;
        let buf: [u8; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N); // bound: 0..=16 bytes exercises empty, mid, tail, and past-EOF slices
        let offset: u64 = kani::any();
        let size: u32 = kani::any();
        let data = &buf[..len];
        let out = slice_inline_file(data, offset, size);
        kani::cover!(out.is_empty() && offset >= len as u64, "past EOF empty");
        kani::cover!(!out.is_empty() && (out.len() as u32) == size, "full read");
        kani::cover!(!out.is_empty() && (out.len() as u32) < size, "clamped tail read");
        assert!(out.len() <= size as usize);
        assert!(out.len() <= len);
        if offset >= len as u64 || size == 0 {
            assert!(out.is_empty());
        } else {
            let start = offset as usize;
            let expected_len = (len - start).min(size as usize);
            assert_eq!(out.len(), expected_len);
            let i: usize = kani::any();
            if i < out.len() {
                assert_eq!(out[i], data[start + i]);
            }
        }
    }
}
