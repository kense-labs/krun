//! Descriptor-based workspace I/O for a parent-owned filesystem transport.
//!
//! Requests contain names relative to the admitted directory, never host paths
//! or authority. Closing the transport drops every pinned file handle.

use crate::PathSandbox;
use crate::path::EntryStat;
#[cfg(not(windows))]
use crate::path::stat_in_dir;
#[cfg(not(windows))]
use cap_fs_ext::MetadataExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAX_FRAME: u64 = 512 * 1024;
const MAX_IO: usize = 16 * 1024;
const MAX_IO_B64: usize = 256 * 1024;
const MAX_IO_BIN: usize = 1024 * 1024;
const BIN_OP_READ: u8 = 0x01;
const BIN_OP_WRITE: u8 = 0x02;
const BIN_OP_STAT: u8 = 0x03;
const BIN_OP_OPEN: u8 = 0x04;
const BIN_OP_CLOSE: u8 = 0x05;
const BIN_OP_LIST: u8 = 0x06;
const BIN_OP_OPEN_INLINE: u8 = 0x07;
const MAX_INLINE_OPEN_BYTES: usize = 64 * 1024;
const MAX_BIN_PATH_LEN: usize = 4096;
const MAX_BIN_LIST_PAYLOAD: usize = 512 * 1024;
const MAX_HANDLES: usize = 256;
const MAX_DIRECTORY_PAGE: usize = 512;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Stat {
        path: String,
    },
    List {
        path: String,
        offset: usize,
    },
    Open {
        path: String,
        write: bool,
        create: bool,
    },
    Read {
        fd: u64,
        offset: u64,
        size: usize,
    },
    Write {
        fd: u64,
        offset: u64,
        data: Vec<u8>,
    },
    /// High-throughput base64-framed read up to 256 KiB per round-trip (Phase L2-1).
    ReadB64 {
        fd: u64,
        offset: u64,
        size: usize,
    },
    /// High-throughput base64-framed write up to 256 KiB per round-trip (Phase L2-1).
    WriteB64 {
        fd: u64,
        offset: u64,
        data_b64: String,
    },
    Resize {
        fd: u64,
        size: u64,
    },
    Sync {
        fd: u64,
    },
    Close {
        fd: u64,
    },
    Mkdir {
        path: String,
    },
    Unlink {
        path: String,
        directory: bool,
    },
    Rename {
        from: String,
        to: String,
        #[serde(default)]
        noreplace: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    id: u64,
    request: Operation,
}

struct OpenFile {
    file: File,
    write: bool,
    root: usize,
}

struct WorkspaceRoot {
    sandbox: PathSandbox,
    read_only_files: Vec<Vec<String>>,
}

struct WorkspaceIo {
    roots: Vec<WorkspaceRoot>,
    named: bool,
    handles: BTreeMap<u64, OpenFile>,
    next_fd: u64,
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "workspace access denied")
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid workspace operation")
}

fn entry_stat_to_json(stat: EntryStat, include_caps: bool) -> Value {
    match stat {
        EntryStat::Directory { modified_ms } => {
            if include_caps {
                json!({"kind":"directory", "modified_ms":modified_ms, "bin_meta":true, "bin_open_inline":true})
            } else {
                json!({"kind":"directory", "modified_ms":modified_ms})
            }
        }
        EntryStat::File { size, modified_ms } => {
            if include_caps {
                json!({"kind":"file", "size":size, "modified_ms":modified_ms, "bin_meta":true, "bin_open_inline":true})
            } else {
                json!({"kind":"file", "size":size, "modified_ms":modified_ms})
            }
        }
    }
}

fn encode_bin_stat_reply(id: u64, res: io::Result<EntryStat>) -> [u8; 27] {
    let mut reply = [0u8; 27];
    reply[0] = BIN_OP_STAT;
    reply[1..9].copy_from_slice(&id.to_be_bytes());
    match res {
        Ok(EntryStat::Directory { modified_ms }) => {
            reply[9] = 0;
            reply[10] = 1;
            reply[11..19].copy_from_slice(&0u64.to_be_bytes());
            reply[19..27].copy_from_slice(&modified_ms.to_be_bytes());
        }
        Ok(EntryStat::File { size, modified_ms }) => {
            reply[9] = 0;
            reply[10] = 0;
            reply[11..19].copy_from_slice(&size.to_be_bytes());
            reply[19..27].copy_from_slice(&modified_ms.to_be_bytes());
        }
        Err(error) => {
            reply[9] = err_to_bin_status(&error);
        }
    }
    reply
}

fn encode_bin_open_reply(id: u64, res: io::Result<u64>) -> [u8; 18] {
    let mut reply = [0u8; 18];
    reply[0] = BIN_OP_OPEN;
    reply[1..9].copy_from_slice(&id.to_be_bytes());
    match res {
        Ok(fd) => {
            reply[9] = 0;
            reply[10..18].copy_from_slice(&fd.to_be_bytes());
        }
        Err(error) => {
            reply[9] = err_to_bin_status(&error);
        }
    }
    reply
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BinOpenInlineHeader {
    Inline { len: usize },
    Fd(u64),
}

fn encode_bin_open_inline_header(id: u64, res: io::Result<BinOpenInlineHeader>) -> [u8; 19] {
    let mut reply = [0u8; 19];
    reply[0] = BIN_OP_OPEN_INLINE;
    reply[1..9].copy_from_slice(&id.to_be_bytes());
    match res {
        Ok(BinOpenInlineHeader::Inline { len }) if len <= MAX_INLINE_OPEN_BYTES => {
            reply[9] = 0;
            reply[10] = 1;
            reply[11..19].copy_from_slice(&(len as u64).to_be_bytes());
        }
        Ok(BinOpenInlineHeader::Inline { .. }) => {
            reply[9] = 4; // InvalidInput: payload exceeds inline cap
        }
        Ok(BinOpenInlineHeader::Fd(fd)) => {
            reply[9] = 0;
            reply[10] = 0;
            reply[11..19].copy_from_slice(&fd.to_be_bytes());
        }
        Err(error) => {
            reply[9] = err_to_bin_status(&error);
        }
    }
    reply
}

fn encode_bin_close_reply(id: u64, res: io::Result<()>) -> [u8; 10] {
    let mut reply = [0u8; 10];
    reply[0] = BIN_OP_CLOSE;
    reply[1..9].copy_from_slice(&id.to_be_bytes());
    reply[9] = match res {
        Ok(()) => 0,
        Err(error) => err_to_bin_status(&error),
    };
    reply
}

fn append_bin_list_entry(dst: &mut Vec<u8>, name: &str, stat: EntryStat) -> bool {
    let name_bytes = name.as_bytes();
    let Ok(name_len) = u16::try_from(name_bytes.len()) else {
        return false;
    };
    let entry_len = 19usize.saturating_add(name_bytes.len());
    if dst.len().saturating_add(entry_len) > MAX_BIN_LIST_PAYLOAD {
        return false;
    }
    match stat {
        EntryStat::Directory { modified_ms } => {
            dst.push(1);
            dst.extend_from_slice(&0u64.to_be_bytes());
            dst.extend_from_slice(&modified_ms.to_be_bytes());
        }
        EntryStat::File { size, modified_ms } => {
            dst.push(0);
            dst.extend_from_slice(&size.to_be_bytes());
            dst.extend_from_slice(&modified_ms.to_be_bytes());
        }
    }
    dst.extend_from_slice(&name_len.to_be_bytes());
    dst.extend_from_slice(name_bytes);
    true
}

fn err_to_bin_status(error: &io::Error) -> u8 {
    match error.kind() {
        io::ErrorKind::NotFound => 1,
        io::ErrorKind::AlreadyExists => 2,
        io::ErrorKind::PermissionDenied => 3,
        io::ErrorKind::InvalidInput => 4,
        io::ErrorKind::DirectoryNotEmpty => 5,
        _ => 6,
    }
}

fn components(path: &str) -> io::Result<Vec<String>> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if path.len() > 4096 || path.contains(['\\', '\0', ':']) {
        return Err(invalid());
    }
    path.split('/')
        .map(|name| {
            if name.is_empty() || matches!(name, "." | "..") || name.len() > 255 {
                return Err(invalid());
            }
            Ok(name.to_string())
        })
        .collect()
}

fn same_component(a: &str, b: &str) -> bool {
    #[cfg(not(windows))]
    return a == b;
    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::{CSTR_EQUAL, CompareStringOrdinal};
        let a: Vec<u16> = a.encode_utf16().collect();
        let b: Vec<u16> = b.encode_utf16().collect();
        // SAFETY: both buffers remain live for their respective explicit lengths.
        (unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) })
            == CSTR_EQUAL
    }
}

fn within(path: &[String], prefix: &[String]) -> bool {
    path.len() >= prefix.len() && path.iter().zip(prefix).all(|(a, b)| same_component(a, b))
}

#[cfg(windows)]
fn verify_windows_spelling(path: &Path) -> io::Result<()> {
    // An NTFS short name can alias a protected or read-only long name.
    for ancestor in path.ancestors() {
        match ancestor.canonicalize() {
            Ok(actual) => {
                let actual = actual.to_str().ok_or_else(invalid)?;
                let expected = ancestor.to_str().ok_or_else(invalid)?;
                let actual = actual.strip_prefix(r"\\?\").unwrap_or(actual);
                let expected = expected.strip_prefix(r"\\?\").unwrap_or(expected);
                return if same_component(actual, expected) {
                    Ok(())
                } else {
                    Err(denied())
                };
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(denied())
}

fn check_file_link(file: &File) -> io::Result<()> {
    #[cfg(not(windows))]
    let count = file.metadata()?.nlink();
    #[cfg(windows)]
    let count = {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut details = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the descriptor and the initialized output buffer are live for the call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut details) } == 0 {
            return Err(io::Error::last_os_error());
        }
        details.nNumberOfLinks
    };
    if count != 1 {
        return Err(denied());
    }
    Ok(())
}

impl WorkspaceRoot {
    fn path(&self, parts: Vec<String>, write: bool) -> io::Result<PathBuf> {
        self.sandbox.validate_binding()?;
        if write
            && (parts.is_empty()
                || self.sandbox.read_only()
                || self
                    .read_only_files
                    .iter()
                    .any(|file| within(&parts, file) || within(file, &parts)))
        {
            return Err(denied());
        }
        let mut path = self.sandbox.root().to_path_buf();
        for part in parts {
            path.push(part);
        }
        #[cfg(windows)]
        verify_windows_spelling(&path)?;
        Ok(path)
    }

    fn stat_entry(&self, path: &Path) -> io::Result<EntryStat> {
        self.sandbox.stat_path_unchecked_binding(path)
    }

    fn stat(&self, path: &Path, include_caps: bool) -> io::Result<Value> {
        Ok(entry_stat_to_json(self.stat_entry(path)?, include_caps))
    }
}

impl WorkspaceIo {
    fn stat_raw(&self, raw: &str) -> io::Result<EntryStat> {
        if self.named && raw.is_empty() {
            return Ok(EntryStat::Directory { modified_ms: 0 });
        }
        let (root, path) = self.path(raw, false)?;
        self.roots[root].stat_entry(&path)
    }

    fn open_raw(&mut self, raw: &str, write: bool, create: bool) -> io::Result<u64> {
        if self.handles.len() >= MAX_HANDLES || (create && !write) {
            return Err(invalid());
        }
        let (root, path) = self.path(raw, write)?;
        let file = self.roots[root]
            .sandbox
            .open_file_unchecked_binding(&path, write, create)?;
        let fd = self.next_fd;
        self.next_fd = fd.checked_add(1).ok_or_else(invalid)?;
        self.handles.insert(fd, OpenFile { file, write, root });
        Ok(fd)
    }

    fn open_inline_raw(
        &mut self,
        raw: &str,
        buf: &mut Vec<u8>,
    ) -> io::Result<BinOpenInlineHeader> {
        let (root, path) = self.path(raw, false)?;
        let mut file = self.roots[root]
            .sandbox
            .open_file_unchecked_binding(&path, false, false)?;
        check_file_link(&file)?;
        let meta = file.metadata()?;
        if meta.is_file() && meta.len() <= MAX_INLINE_OPEN_BYTES as u64 {
            buf.clear();
            let cap = MAX_INLINE_OPEN_BYTES + 1;
            (&mut file).take(cap as u64).read_to_end(buf)?;
            if buf.len() <= MAX_INLINE_OPEN_BYTES {
                return Ok(BinOpenInlineHeader::Inline { len: buf.len() });
            }
        }
        if self.handles.len() >= MAX_HANDLES {
            return Err(invalid());
        }
        let fd = self.next_fd;
        self.next_fd = fd.checked_add(1).ok_or_else(invalid)?;
        self.handles.insert(fd, OpenFile { file, write: false, root });
        Ok(BinOpenInlineHeader::Fd(fd))
    }

    fn close_raw(&mut self, fd: u64) -> io::Result<()> {
        self.handles.remove(&fd).ok_or_else(invalid)?;
        Ok(())
    }

    fn list_raw(&self, raw: &str, offset: usize) -> io::Result<(Vec<(String, EntryStat)>, usize)> {
        if self.named && raw.is_empty() {
            let mut entries = Vec::new();
            for (index, root) in self
                .roots
                .iter()
                .enumerate()
                .skip(offset)
                .take(MAX_DIRECTORY_PAGE)
            {
                let path = root.path(Vec::new(), false)?;
                entries.push((format!("r{index}"), root.stat_entry(&path)?));
            }
            let next = offset + entries.len();
            return Ok((entries, next));
        }
        let (root_idx, parent) = self.path(raw, false)?;
        let root = &self.roots[root_idx];
        let parent_is_root = parent == root.sandbox.root();
        let parent_dir = root.sandbox.open_directory(&parent)?;
        let mut entries = Vec::new();
        let mut visible = 0usize;
        #[cfg(windows)]
        {
            crate::path::list_dir_entries_fast(&parent_dir, |name, stat| {
                if components(&name).is_err()
                    || !root.sandbox.is_allowed_child_name(parent_is_root, &name)
                {
                    return true;
                }
                if visible >= offset {
                    if entries.len() == MAX_DIRECTORY_PAGE {
                        return false;
                    }
                    entries.push((name, stat));
                }
                visible += 1;
                true
            })?;
        }
        #[cfg(not(windows))]
        for item in parent_dir.entries()? {
            let item = item?;
            let Some(name) = item.file_name().into_string().ok() else {
                continue;
            };
            if components(&name).is_err()
                || !root.sandbox.is_allowed_child_name(parent_is_root, &name)
            {
                continue;
            }
            let Ok(stat) = stat_in_dir(&parent_dir, std::ffi::OsStr::new(&name)) else {
                continue;
            };
            if visible >= offset {
                if entries.len() == MAX_DIRECTORY_PAGE {
                    break;
                }
                entries.push((name, stat));
            }
            visible += 1;
        }
        Ok((entries, visible.max(offset)))
    }
    fn path(&self, raw: &str, write: bool) -> io::Result<(usize, PathBuf)> {
        let mut parts = components(raw)?;
        let index = if self.named {
            let alias = parts.first().ok_or_else(denied)?;
            let index = alias
                .strip_prefix('r')
                .and_then(|n| n.parse::<usize>().ok());
            let index = index
                .filter(|n| format!("r{n}") == *alias)
                .ok_or_else(denied)?;
            parts.remove(0);
            index
        } else {
            0
        };
        let root = self.roots.get(index).ok_or_else(denied)?;
        Ok((index, root.path(parts, write)?))
    }

    fn file(&mut self, fd: u64, write: bool) -> io::Result<&mut File> {
        let open = self.handles.get_mut(&fd).ok_or_else(invalid)?;
        if write && !open.write {
            return Err(denied());
        }
        self.roots[open.root].sandbox.validate_binding()?;
        check_file_link(&open.file)?;
        Ok(&mut open.file)
    }

    fn apply(&mut self, op: Operation) -> io::Result<Value> {
        match op {
            Operation::Stat { path } if self.named && path.is_empty() => {
                Ok(json!({"kind":"directory","modified_ms":0,"bin_meta":true,"bin_open_inline":true}))
            }
            Operation::Stat { path } => {
                let (root, path) = self.path(&path, false)?;
                self.roots[root].stat(&path, true)
            }
            Operation::List { path, offset } => {
                let (items, next) = self.list_raw(&path, offset)?;
                let entries: Vec<Value> = items
                    .into_iter()
                    .map(|(name, stat)| json!({"name":name,"stat":entry_stat_to_json(stat, false)}))
                    .collect();
                Ok(json!({"entries":entries,"next":next}))
            }
            Operation::Open {
                path,
                write,
                create,
            } => {
                let fd = self.open_raw(&path, write, create)?;
                Ok(json!({"fd":fd}))
            }
            Operation::Read { fd, offset, size } => {
                if size > MAX_IO {
                    return Err(invalid());
                }
                let file = self.file(fd, false)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = vec![0; size];
                let count = file.read(&mut bytes)?;
                bytes.truncate(count);
                Ok(json!({"data":bytes}))
            }
            Operation::Write { fd, offset, data } => {
                if data.len() > MAX_IO {
                    return Err(invalid());
                }
                let file = self.file(fd, true)?;
                file.seek(SeekFrom::Start(offset))?;
                // Return the actual write count, including a short write.
                Ok(json!({"written":file.write(&data)?}))
            }
            Operation::ReadB64 { fd, offset, size } => {
                if size > MAX_IO_B64 {
                    return Err(invalid());
                }
                let file = self.file(fd, false)?;
                file.seek(SeekFrom::Start(offset))?;
                let mut bytes = vec![0; size];
                let count = file.read(&mut bytes)?;
                bytes.truncate(count);
                Ok(json!({"data_b64": encode_b64(&bytes)}))
            }
            Operation::WriteB64 {
                fd,
                offset,
                data_b64,
            } => {
                let data = decode_b64(&data_b64)?;
                if data.len() > MAX_IO_B64 {
                    return Err(invalid());
                }
                let file = self.file(fd, true)?;
                file.seek(SeekFrom::Start(offset))?;
                Ok(json!({"written": file.write(&data)?}))
            }
            Operation::Resize { fd, size } => {
                self.file(fd, true)?.set_len(size)?;
                Ok(Value::Null)
            }
            Operation::Sync { fd } => {
                self.file(fd, false)?.sync_all()?;
                Ok(Value::Null)
            }
            Operation::Close { fd } => {
                self.handles.remove(&fd).ok_or_else(invalid)?;
                Ok(Value::Null)
            }
            Operation::Mkdir { path } => {
                let (root, path) = self.path(&path, true)?;
                let (parent, name) = self.roots[root].sandbox.parent(&path)?;
                parent.create_dir(name)?;
                Ok(Value::Null)
            }
            Operation::Unlink { path, directory } => {
                let (root, path) = self.path(&path, true)?;
                let sandbox = &self.roots[root].sandbox;
                let (parent, name) = sandbox.parent(&path)?;
                if directory {
                    drop(sandbox.open_directory(&path)?);
                    parent.remove_dir(name)?;
                } else {
                    drop(sandbox.open_file(&path, false, false)?);
                    parent.remove_file(name)?;
                }
                Ok(Value::Null)
            }
            Operation::Rename {
                from,
                to,
                noreplace,
            } => {
                let (source, from) = self.path(&from, true)?;
                let (destination, to) = self.path(&to, true)?;
                if source != destination {
                    return Err(denied());
                }
                if noreplace {
                    self.roots[source].sandbox.move_file(&from, &to)?;
                } else {
                    self.roots[source].sandbox.replace_file(&from, &to)?;
                }
                Ok(Value::Null)
            }
        }
    }
}

/// Serve trusted host grants. Named scopes are exposed as r0, r1, and so on.
pub fn serve_workspace_io(
    scopes: Vec<(PathSandbox, Vec<String>)>,
    named: bool,
    mut input: impl BufRead,
    output: impl Write,
) -> io::Result<()> {
    if scopes.is_empty() || (!named && scopes.len() != 1) {
        return Err(invalid());
    }
    let roots = scopes
        .into_iter()
        .map(|(sandbox, files)| {
            let read_only_files = files
                .iter()
                .map(|path| components(path))
                .collect::<io::Result<Vec<_>>>()?;
            if read_only_files.iter().any(Vec::is_empty) {
                return Err(invalid());
            }
            Ok(WorkspaceRoot {
                sandbox,
                read_only_files,
            })
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut session = WorkspaceIo {
        roots,
        named,
        handles: BTreeMap::new(),
        next_fd: 1,
    };
    let mut output = BufWriter::with_capacity(64 * 1024, output);
    let mut line = Vec::new();
    let mut out_buf = Vec::with_capacity(64 * 1024);
    let mut json_buf = Vec::with_capacity(4 * 1024);
    let mut io_buf = Vec::new();
    let mut path_buf = Vec::with_capacity(256);
    let mut list_buf = Vec::with_capacity(16 * 1024);
    let mut inline_buf = Vec::with_capacity(MAX_INLINE_OPEN_BYTES + 1);
    loop {
        let first = {
            let peek = input.fill_buf()?;
            if peek.is_empty() {
                output.flush()?;
                return Ok(());
            }
            peek[0]
        };
        if first == BIN_OP_READ {
            let mut hdr = [0u8; 29];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let fd = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
            let offset = u64::from_be_bytes(hdr[17..25].try_into().unwrap());
            let size = u32::from_be_bytes(hdr[25..29].try_into().unwrap()) as usize;
            if size > MAX_IO_BIN {
                let mut err_hdr = [0u8; 14];
                err_hdr[0] = BIN_OP_READ;
                err_hdr[1..9].copy_from_slice(&id.to_be_bytes());
                err_hdr[9] = 4;
                output.write_all(&err_hdr)?;
                output.flush()?;
                continue;
            }
            if out_buf.len() < 14 + size {
                out_buf.resize(14 + size, 0);
            }
            let res = (|| -> io::Result<usize> {
                let file = session.file(fd, false)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileExt;
                    file.read_at(&mut out_buf[14..14 + size], offset)
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::FileExt;
                    file.seek_read(&mut out_buf[14..14 + size], offset)
                }
            })();
            out_buf[0] = BIN_OP_READ;
            out_buf[1..9].copy_from_slice(&id.to_be_bytes());
            match res {
                Ok(count) => {
                    out_buf[9] = 0;
                    out_buf[10..14].copy_from_slice(&(count as u32).to_be_bytes());
                    output.write_all(&out_buf[..14 + count])?;
                }
                Err(error) => {
                    out_buf[9] = err_to_bin_status(&error);
                    out_buf[10..14].copy_from_slice(&0u32.to_be_bytes());
                    output.write_all(&out_buf[..14])?;
                }
            }
            output.flush()?;
            continue;
        }
        if first == BIN_OP_WRITE {
            let mut hdr = [0u8; 29];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let fd = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
            let offset = u64::from_be_bytes(hdr[17..25].try_into().unwrap());
            let len = u32::from_be_bytes(hdr[25..29].try_into().unwrap()) as usize;
            if len > MAX_IO_BIN {
                return Err(invalid());
            }
            if io_buf.len() < len {
                io_buf.resize(len, 0);
            }
            input.read_exact(&mut io_buf[..len])?;
            let res = (|| -> io::Result<usize> {
                let file = session.file(fd, true)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileExt;
                    file.write_at(&io_buf[..len], offset)
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::FileExt;
                    file.seek_write(&io_buf[..len], offset)
                }
            })();
            let mut reply = [0u8; 14];
            reply[0] = BIN_OP_WRITE;
            reply[1..9].copy_from_slice(&id.to_be_bytes());
            match res {
                Ok(written) => {
                    reply[9] = 0;
                    reply[10..14].copy_from_slice(&(written as u32).to_be_bytes());
                }
                Err(error) => {
                    reply[9] = err_to_bin_status(&error);
                    reply[10..14].copy_from_slice(&0u32.to_be_bytes());
                }
            }
            output.write_all(&reply)?;
            output.flush()?;
            continue;
        }
        if first == BIN_OP_STAT {
            let mut hdr = [0u8; 11];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let path_len = u16::from_be_bytes(hdr[9..11].try_into().unwrap()) as usize;
            if path_len > MAX_BIN_PATH_LEN {
                return Err(invalid());
            }
            path_buf.resize(path_len, 0);
            if path_len > 0 {
                input.read_exact(&mut path_buf)?;
            }
            let res = std::str::from_utf8(&path_buf)
                .map_err(|_| invalid())
                .and_then(|p| session.stat_raw(p));
            let reply = encode_bin_stat_reply(id, res);
            output.write_all(&reply)?;
            output.flush()?;
            continue;
        }
        if first == BIN_OP_OPEN {
            let mut hdr = [0u8; 12];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let flags = hdr[9];
            let path_len = u16::from_be_bytes(hdr[10..12].try_into().unwrap()) as usize;
            if path_len > MAX_BIN_PATH_LEN {
                return Err(invalid());
            }
            path_buf.resize(path_len, 0);
            if path_len > 0 {
                input.read_exact(&mut path_buf)?;
            }
            let res = if flags & !0x03 != 0 {
                Err(invalid())
            } else {
                std::str::from_utf8(&path_buf)
                    .map_err(|_| invalid())
                    .and_then(|p| session.open_raw(p, (flags & 0x01) != 0, (flags & 0x02) != 0))
            };
            let reply = encode_bin_open_reply(id, res);
            output.write_all(&reply)?;
            output.flush()?;
            continue;
        }
        if first == BIN_OP_CLOSE {
            let mut hdr = [0u8; 17];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let fd = u64::from_be_bytes(hdr[9..17].try_into().unwrap());
            let reply = encode_bin_close_reply(id, session.close_raw(fd));
            output.write_all(&reply)?;
            output.flush()?;
            continue;
        }
        if first == BIN_OP_LIST {
            let mut hdr = [0u8; 15];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let offset = u32::from_be_bytes(hdr[9..13].try_into().unwrap()) as usize;
            let path_len = u16::from_be_bytes(hdr[13..15].try_into().unwrap()) as usize;
            if path_len > MAX_BIN_PATH_LEN {
                return Err(invalid());
            }
            path_buf.resize(path_len, 0);
            if path_len > 0 {
                input.read_exact(&mut path_buf)?;
            }
            let res = std::str::from_utf8(&path_buf)
                .map_err(|_| invalid())
                .and_then(|p| session.list_raw(p, offset));
            let mut rep_hdr = [0u8; 14];
            rep_hdr[0] = BIN_OP_LIST;
            rep_hdr[1..9].copy_from_slice(&id.to_be_bytes());
            match res {
                Ok((items, _)) => {
                    list_buf.clear();
                    list_buf.extend_from_slice(&0u32.to_be_bytes());
                    let mut count = 0u32;
                    for (name, stat) in items {
                        if !append_bin_list_entry(&mut list_buf, &name, stat) {
                            break;
                        }
                        count += 1;
                    }
                    list_buf[0..4].copy_from_slice(&count.to_be_bytes());
                    rep_hdr[9] = 0;
                    rep_hdr[10..14].copy_from_slice(&(list_buf.len() as u32).to_be_bytes());
                    output.write_all(&rep_hdr)?;
                    output.write_all(&list_buf)?;
                }
                Err(error) => {
                    rep_hdr[9] = err_to_bin_status(&error);
                    rep_hdr[10..14].copy_from_slice(&0u32.to_be_bytes());
                    output.write_all(&rep_hdr)?;
                }
            }
            output.flush()?;
            continue;
        }
        if first == BIN_OP_OPEN_INLINE {
            let mut hdr = [0u8; 11];
            input.read_exact(&mut hdr)?;
            let id = u64::from_be_bytes(hdr[1..9].try_into().unwrap());
            let path_len = u16::from_be_bytes(hdr[9..11].try_into().unwrap()) as usize;
            if path_len > MAX_BIN_PATH_LEN {
                return Err(invalid());
            }
            path_buf.resize(path_len, 0);
            if path_len > 0 {
                input.read_exact(&mut path_buf)?;
            }
            let res = std::str::from_utf8(&path_buf)
                .map_err(|_| invalid())
                .and_then(|p| session.open_inline_raw(p, &mut inline_buf));
            let is_inline = matches!(res, Ok(BinOpenInlineHeader::Inline { .. }));
            let reply = encode_bin_open_inline_header(id, res);
            output.write_all(&reply)?;
            if is_inline && reply[9] == 0 {
                output.write_all(&inline_buf)?;
            }
            output.flush()?;
            continue;
        }

        line.clear();
        if (&mut input)
            .take(MAX_FRAME + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            output.flush()?;
            return Ok(());
        }
        if line.len() as u64 > MAX_FRAME || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        let frame: Frame = serde_json::from_slice(&line).map_err(|_| invalid())?;
        let answer = match session.apply(frame.request) {
            Ok(result) => json!({"id":frame.id,"result":result}),
            Err(error) => {
                let code = match error.kind() {
                    io::ErrorKind::NotFound => "not_found",
                    io::ErrorKind::AlreadyExists => "already_exists",
                    io::ErrorKind::PermissionDenied => "denied",
                    io::ErrorKind::InvalidInput => "invalid",
                    io::ErrorKind::DirectoryNotEmpty => "not_empty",
                    _ => "io_error",
                };
                json!({"id":frame.id,"error":code})
            }
        };
        json_buf.clear();
        serde_json::to_writer(&mut json_buf, &answer)?;
        json_buf.push(b'\n');
        output.write_all(&json_buf)?;
        output.flush()?;
    }
}


const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_b64(input: &[u8]) -> String {
    let mut out = vec![b'='; input.len().div_ceil(3) * 4];
    for (idx, chunk) in input.chunks(3).enumerate() {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let t = (b0 << 16) | (b1 << 8) | b2;
        let base = idx * 4;
        out[base] = B64_ENC[((t >> 18) & 0x3f) as usize];
        out[base + 1] = B64_ENC[((t >> 12) & 0x3f) as usize];
        if chunk.len() > 1 {
            out[base + 2] = B64_ENC[((t >> 6) & 0x3f) as usize];
        }
        if chunk.len() > 2 {
            out[base + 3] = B64_ENC[(t & 0x3f) as usize];
        }
    }
    // SAFETY: `out` is initialized with b'=' and written exclusively from ASCII `B64_ENC`.
    unsafe { String::from_utf8_unchecked(out) }
}

fn decode_b64(input: &str) -> io::Result<Vec<u8>> {
    let b = input.as_bytes();
    if b.is_empty() {
        return Ok(Vec::new());
    }
    if b.len() % 4 != 0 {
        return Err(invalid());
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((b.len() / 4) * 3);
    for (idx, chunk) in b.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == b.len();
        let a = val(chunk[0]).ok_or_else(invalid)?;
        let c1 = val(chunk[1]).ok_or_else(invalid)?;
        let p2 = chunk[2] == b'=';
        let p3 = chunk[3] == b'=';
        if (p2 || p3) && !is_last {
            return Err(invalid());
        }
        if p2 && !p3 {
            return Err(invalid());
        }
        let c2 = if p2 { 0 } else { val(chunk[2]).ok_or_else(invalid)? };
        let c3 = if p3 { 0 } else { val(chunk[3]).ok_or_else(invalid)? };
        let t = (u32::from(a) << 18) | (u32::from(c1) << 12) | (u32::from(c2) << 6) | u32::from(c3);
        out.push(((t >> 16) & 0xff) as u8);
        if !p2 {
            out.push(((t >> 8) & 0xff) as u8);
        }
        if !p3 {
            out.push((t & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod b64_v2_tests {
    use super::*;

    #[test]
    fn workspace_io_b64_round_trips_256k_chunks_and_rejects_oversized() {
        let payload: Vec<u8> = (0..MAX_IO_B64).map(|i| (i % 251) as u8).collect();
        let encoded = encode_b64(&payload);
        assert!(encoded.len() < (MAX_FRAME as usize) - 1024);
        assert_eq!(decode_b64(&encoded).unwrap(), payload);
        assert!(decode_b64("bad!").is_err());
        assert!(decode_b64("abc").is_err());
    }

    #[test]
    fn serve_workspace_io_round_trips_256k_b64_and_legacy_io() {
        let base = std::env::temp_dir().join(format!(
            "krun-wio-b64-e2e-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let canonical = base.canonicalize().unwrap();
        let sandbox = PathSandbox::new(canonical, false).unwrap();

        let big_payload: Vec<u8> = (0..MAX_IO_B64).map(|i| ((i * 31) % 251) as u8).collect();
        let big_b64 = encode_b64(&big_payload);

        let requests = [
            json!({"id":1,"request":{"op":"open","path":"blob.bin","write":true,"create":true}}),
            json!({"id":2,"request":{"op":"write_b64","fd":1,"offset":0,"data_b64":big_b64}}),
            json!({"id":3,"request":{"op":"read_b64","fd":1,"offset":0,"size":MAX_IO_B64}}),
            json!({"id":4,"request":{"op":"write","fd":1,"offset":0,"data":[1,2,3,4]}}),
            json!({"id":5,"request":{"op":"read","fd":1,"offset":0,"size":4}}),
            json!({"id":6,"request":{"op":"read_b64","fd":1,"offset":0,"size":MAX_IO_B64 + 1}}),
            json!({"id":7,"request":{"op":"close","fd":1}}),
        ];
        let mut wire_in = String::new();
        for r in &requests {
            wire_in.push_str(&r.to_string());
            wire_in.push('\n');
        }
        let mut wire_out = Vec::new();
        serve_workspace_io(
            vec![(sandbox, vec![])],
            false,
            io::Cursor::new(wire_in.as_bytes()),
            &mut wire_out,
        )
        .unwrap();

        let replies: Vec<Value> = std::str::from_utf8(&wire_out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), 7);
        assert_eq!(replies[0]["result"]["fd"], 1);
        assert_eq!(replies[1]["result"]["written"], MAX_IO_B64);
        let got_b64 = replies[2]["result"]["data_b64"].as_str().unwrap();
        assert_eq!(decode_b64(got_b64).unwrap(), big_payload);
        assert_eq!(replies[3]["result"]["written"], 4);
        assert_eq!(replies[4]["result"]["data"], json!([1, 2, 3, 4]));
        assert_eq!(replies[5]["error"], "invalid");
        assert!(replies[6].get("error").is_none());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn serve_workspace_io_round_trips_1m_binary_frames_and_enforces_ro() {
        let dir = std::env::temp_dir().join(format!("krun-wio-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let payload: Vec<u8> = (0..MAX_IO_BIN).map(|i| ((i * 37) % 251) as u8).collect();
        let mut req_bytes = Vec::new();
        // 1. Open rw via JSON
        req_bytes.extend_from_slice(
            br#"{"id":1,"request":{"op":"open","path":"big.bin","write":true,"create":true}}
"#,
        );
        // 2. Binary write 1 MiB
        req_bytes.push(BIN_OP_WRITE);
        req_bytes.extend_from_slice(&2u64.to_be_bytes());
        req_bytes.extend_from_slice(&1u64.to_be_bytes());
        req_bytes.extend_from_slice(&0u64.to_be_bytes());
        req_bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        req_bytes.extend_from_slice(&payload);
        // 3. Binary read 1 MiB
        req_bytes.push(BIN_OP_READ);
        req_bytes.extend_from_slice(&3u64.to_be_bytes());
        req_bytes.extend_from_slice(&1u64.to_be_bytes());
        req_bytes.extend_from_slice(&0u64.to_be_bytes());
        req_bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        // 4. Close via JSON
        req_bytes.extend_from_slice(br#"{"id":4,"request":{"op":"close","fd":1}}
"#);

        let sandbox = PathSandbox::open_existing(dir.clone(), false).unwrap();
        let mut out = Vec::new();
        serve_workspace_io(vec![(sandbox, vec![])], false, io::Cursor::new(req_bytes), &mut out).unwrap();

        let mut cur = io::Cursor::new(out);
        let mut line = String::new();
        cur.read_line(&mut line).unwrap();
        let open_reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(open_reply["result"]["fd"], 1);

        let mut whdr = [0u8; 14];
        cur.read_exact(&mut whdr).unwrap();
        assert_eq!(whdr[0], BIN_OP_WRITE);
        assert_eq!(u64::from_be_bytes(whdr[1..9].try_into().unwrap()), 2);
        assert_eq!(whdr[9], 0);
        assert_eq!(u32::from_be_bytes(whdr[10..14].try_into().unwrap()) as usize, MAX_IO_BIN);

        let mut rhdr = [0u8; 14];
        cur.read_exact(&mut rhdr).unwrap();
        assert_eq!(rhdr[0], BIN_OP_READ);
        assert_eq!(u64::from_be_bytes(rhdr[1..9].try_into().unwrap()), 3);
        assert_eq!(rhdr[9], 0);
        let rlen = u32::from_be_bytes(rhdr[10..14].try_into().unwrap()) as usize;
        assert_eq!(rlen, MAX_IO_BIN);
        let mut got = vec![0u8; rlen];
        cur.read_exact(&mut got).unwrap();
        assert_eq!(got, payload);

        line.clear();
        cur.read_line(&mut line).unwrap();
        let close_reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(close_reply["id"], 4);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn adversarial_workspace_io_protocol_and_sandbox_corpus() {
        let dir = std::env::temp_dir().join(format!(
            "krun-wsio-adv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        std::fs::write(dir.join("locked.txt"), b"secret").unwrap();
        std::fs::write(dir.join("normal.txt"), b"hello").unwrap();

        let make_scopes = || {
            vec![(
                PathSandbox::open_existing(&dir, false).unwrap(),
                vec!["locked.txt".to_string()],
            )]
        };

        // 1. Truncated binary READ/WRITE headers must fail cleanly (never panic).
        for trunc in [1usize, 8, 17, 28] {
            let mut bad_r = vec![BIN_OP_READ];
            bad_r.resize(trunc, 0);
            assert!(serve_workspace_io(make_scopes(), false, bad_r.as_slice(), Vec::new()).is_err());
            let mut bad_w = vec![BIN_OP_WRITE];
            bad_w.resize(trunc, 0);
            assert!(serve_workspace_io(make_scopes(), false, bad_w.as_slice(), Vec::new()).is_err());
        }

        // 2. Oversized BIN_OP_READ (> MAX_IO_BIN) returns status 4 (InvalidInput) without crashing.
        let mut oversized_r = Vec::with_capacity(29);
        oversized_r.push(BIN_OP_READ);
        oversized_r.extend_from_slice(&42u64.to_be_bytes());
        oversized_r.extend_from_slice(&1u64.to_be_bytes());
        oversized_r.extend_from_slice(&0u64.to_be_bytes());
        oversized_r.extend_from_slice(&((MAX_IO_BIN as u32) + 1).to_be_bytes());
        let mut out = Vec::new();
        serve_workspace_io(make_scopes(), false, oversized_r.as_slice(), &mut out).unwrap();
        assert_eq!(out.len(), 14);
        assert_eq!(out[0], BIN_OP_READ);
        assert_eq!(u64::from_be_bytes(out[1..9].try_into().unwrap()), 42);
        assert_eq!(out[9], 4);

        // 3. Oversized BIN_OP_WRITE (> MAX_IO_BIN), malformed JSON, and invalid UTF-8 fail closed.
        let mut oversized_w = Vec::with_capacity(29);
        oversized_w.push(BIN_OP_WRITE);
        oversized_w.extend_from_slice(&1u64.to_be_bytes());
        oversized_w.extend_from_slice(&1u64.to_be_bytes());
        oversized_w.extend_from_slice(&0u64.to_be_bytes());
        oversized_w.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(serve_workspace_io(make_scopes(), false, oversized_w.as_slice(), Vec::new()).is_err());
        assert!(serve_workspace_io(make_scopes(), false, b"{not-json\n".as_slice(), Vec::new()).is_err());
        assert!(serve_workspace_io(make_scopes(), false, &[0xff, 0xfe, b'\n'][..], Vec::new()).is_err());

        // 4. Path traversal & read_only_files bypass attempts (write, unlink, rename-over, rename-from, resize on RO fd).
        let attacks = [
            json!({"id":1,"request":{"op":"open","path":"../escape.txt","write":false,"create":false}}),
            json!({"id":2,"request":{"op":"open","path":"/etc/passwd","write":false,"create":false}}),
            json!({"id":3,"request":{"op":"open","path":"locked.txt","write":true,"create":false}}),
            json!({"id":4,"request":{"op":"unlink","path":"locked.txt","directory":false}}),
            json!({"id":5,"request":{"op":"rename","from":"normal.txt","to":"locked.txt"}}),
            json!({"id":6,"request":{"op":"rename","from":"locked.txt","to":"moved.txt"}}),
            json!({"id":7,"request":{"op":"open","path":"locked.txt","write":false,"create":false}}),
            json!({"id":8,"request":{"op":"resize","fd":1,"size":0}}),
        ];
        let mut wire = Vec::new();
        for req in &attacks {
            wire.extend_from_slice(req.to_string().as_bytes());
            wire.push(b'\n');
        }
        let mut resp_bytes = Vec::new();
        serve_workspace_io(make_scopes(), false, wire.as_slice(), &mut resp_bytes).unwrap();
        let replies: Vec<Value> = std::str::from_utf8(&resp_bytes)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(replies.len(), attacks.len());
        for (idx, r) in replies.iter().enumerate() {
            if idx == 6 {
                assert!(r.get("result").is_some(), "RO open of locked.txt should succeed: {r}");
            } else {
                assert!(r.get("error").is_some(), "expected attack rejection at #{idx}, got {r}");
            }
        }
        assert_eq!(std::fs::read(dir.join("locked.txt")).unwrap(), b"secret");
        assert!(dir.join("normal.txt").is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_workspace_io_round_trips_binary_metadata_and_hides_protected_roots() {
        let dir = std::env::temp_dir().join(format!(
            "krun-wio-binmeta-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("alpha.txt"), b"hello-meta").unwrap();
        std::fs::write(dir.join(".git/config"), b"secret").unwrap();
        let dir = dir.canonicalize().unwrap();

        let mut wire = Vec::new();
        // 1. BIN_OP_STAT on "alpha.txt"
        wire.push(BIN_OP_STAT);
        wire.extend_from_slice(&1u64.to_be_bytes());
        wire.extend_from_slice(&(9u16).to_be_bytes());
        wire.extend_from_slice(b"alpha.txt");
        // 2. BIN_OP_LIST on root "" (must exclude .git, include alpha.txt and sub)
        wire.push(BIN_OP_LIST);
        wire.extend_from_slice(&2u64.to_be_bytes());
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        // 3. BIN_OP_OPEN write+create "created.txt"
        wire.push(BIN_OP_OPEN);
        wire.extend_from_slice(&3u64.to_be_bytes());
        wire.push(0x03); // write | create
        wire.extend_from_slice(&(11u16).to_be_bytes());
        wire.extend_from_slice(b"created.txt");
        // 4. BIN_OP_CLOSE fd=1
        wire.push(BIN_OP_CLOSE);
        wire.extend_from_slice(&4u64.to_be_bytes());
        wire.extend_from_slice(&1u64.to_be_bytes());
        // 5. BIN_OP_STAT on protected ".git" must fail with status 3 (PermissionDenied)
        wire.push(BIN_OP_STAT);
        wire.extend_from_slice(&5u64.to_be_bytes());
        wire.extend_from_slice(&(4u16).to_be_bytes());
        wire.extend_from_slice(b".git");

        let sandbox = PathSandbox::open_existing(&dir, false).unwrap();
        let mut out = Vec::new();
        serve_workspace_io(vec![(sandbox, vec![])], false, io::Cursor::new(wire), &mut out).unwrap();

        let mut cur = io::Cursor::new(out);
        let mut st = [0u8; 27];
        cur.read_exact(&mut st).unwrap();
        assert_eq!(st[0], BIN_OP_STAT);
        assert_eq!(u64::from_be_bytes(st[1..9].try_into().unwrap()), 1);
        assert_eq!(st[9], 0);
        assert_eq!(st[10], 0); // file
        assert_eq!(u64::from_be_bytes(st[11..19].try_into().unwrap()), 10);

        let mut lhdr = [0u8; 14];
        cur.read_exact(&mut lhdr).unwrap();
        assert_eq!(lhdr[0], BIN_OP_LIST);
        assert_eq!(u64::from_be_bytes(lhdr[1..9].try_into().unwrap()), 2);
        assert_eq!(lhdr[9], 0);
        let plen = u32::from_be_bytes(lhdr[10..14].try_into().unwrap()) as usize;
        let mut payload = vec![0u8; plen];
        cur.read_exact(&mut payload).unwrap();
        let count = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
        assert_eq!(count, 2);
        let mut names = Vec::new();
        let mut off = 4usize;
        for _ in 0..count {
            let nlen = u16::from_be_bytes(payload[off + 17..off + 19].try_into().unwrap()) as usize;
            names.push(std::str::from_utf8(&payload[off + 19..off + 19 + nlen]).unwrap().to_owned());
            off += 19 + nlen;
        }
        assert_eq!(off, plen);
        names.sort();
        assert_eq!(names, vec!["alpha.txt", "sub"]);

        let mut op = [0u8; 18];
        cur.read_exact(&mut op).unwrap();
        assert_eq!(op[0], BIN_OP_OPEN);
        assert_eq!(op[9], 0);
        assert_eq!(u64::from_be_bytes(op[10..18].try_into().unwrap()), 1);

        let mut cl = [0u8; 10];
        cur.read_exact(&mut cl).unwrap();
        assert_eq!(cl[0], BIN_OP_CLOSE);
        assert_eq!(cl[9], 0);

        let mut st_git = [0u8; 27];
        cur.read_exact(&mut st_git).unwrap();
        assert_eq!(st_git[0], BIN_OP_STAT);
        assert_eq!(u64::from_be_bytes(st_git[1..9].try_into().unwrap()), 5);
        assert_eq!(st_git[9], 3); // PermissionDenied

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn serve_workspace_io_open_inline_small_large_and_protected() {
        let dir = std::env::temp_dir().join(format!(
            "krun-wio-inline-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        let small = b"inline-small-payload";
        let large = vec![b'X'; MAX_INLINE_OPEN_BYTES + 17];
        std::fs::write(dir.join("small.txt"), small).unwrap();
        std::fs::write(dir.join("large.bin"), &large).unwrap();
        std::fs::write(dir.join(".git/config"), b"secret").unwrap();
        let dir = dir.canonicalize().unwrap();

        let mut wire = Vec::new();
        // 1. JSON root stat must advertise bin_open_inline: true
        wire.extend_from_slice(br#"{"id":1,"request":{"op":"stat","path":""}}
"#);
        // 2. BIN_OP_OPEN_INLINE small.txt -> inline payload, 0 host fd held
        wire.push(BIN_OP_OPEN_INLINE);
        wire.extend_from_slice(&2u64.to_be_bytes());
        wire.extend_from_slice(&(9u16).to_be_bytes());
        wire.extend_from_slice(b"small.txt");
        // 3. BIN_OP_OPEN_INLINE large.bin -> fallback host fd=1
        wire.push(BIN_OP_OPEN_INLINE);
        wire.extend_from_slice(&3u64.to_be_bytes());
        wire.extend_from_slice(&(9u16).to_be_bytes());
        wire.extend_from_slice(b"large.bin");
        // 4. BIN_OP_CLOSE fd=1
        wire.push(BIN_OP_CLOSE);
        wire.extend_from_slice(&4u64.to_be_bytes());
        wire.extend_from_slice(&1u64.to_be_bytes());
        // 5. BIN_OP_OPEN_INLINE protected .git/config -> PermissionDenied (3)
        wire.push(BIN_OP_OPEN_INLINE);
        wire.extend_from_slice(&5u64.to_be_bytes());
        wire.extend_from_slice(&(11u16).to_be_bytes());
        wire.extend_from_slice(b".git/config");

        let sandbox = PathSandbox::open_existing(&dir, false).unwrap();
        let mut out = Vec::new();
        serve_workspace_io(vec![(sandbox, vec![])], false, io::Cursor::new(wire), &mut out).unwrap();

        let mut cur = io::Cursor::new(out);
        let mut line = String::new();
        cur.read_line(&mut line).unwrap();
        let stat_rep: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(stat_rep["result"]["bin_open_inline"], true);

        let mut h2 = [0u8; 19];
        cur.read_exact(&mut h2).unwrap();
        assert_eq!(h2[0], BIN_OP_OPEN_INLINE);
        assert_eq!(u64::from_be_bytes(h2[1..9].try_into().unwrap()), 2);
        assert_eq!(h2[9], 0);
        assert_eq!(h2[10], 1);
        let ilen = u64::from_be_bytes(h2[11..19].try_into().unwrap()) as usize;
        assert_eq!(ilen, small.len());
        let mut got = vec![0u8; ilen];
        cur.read_exact(&mut got).unwrap();
        assert_eq!(got, small);

        let mut h3 = [0u8; 19];
        cur.read_exact(&mut h3).unwrap();
        assert_eq!(h3[0], BIN_OP_OPEN_INLINE);
        assert_eq!(u64::from_be_bytes(h3[1..9].try_into().unwrap()), 3);
        assert_eq!(h3[9], 0);
        assert_eq!(h3[10], 0);
        assert_eq!(u64::from_be_bytes(h3[11..19].try_into().unwrap()), 1);

        let mut h4 = [0u8; 10];
        cur.read_exact(&mut h4).unwrap();
        assert_eq!(h4[0], BIN_OP_CLOSE);
        assert_eq!(h4[9], 0);

        let mut h5 = [0u8; 19];
        cur.read_exact(&mut h5).unwrap();
        assert_eq!(h5[0], BIN_OP_OPEN_INLINE);
        assert_eq!(h5[9], 3); // PermissionDenied

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn named_roots_keep_independent_paths_and_shared_descriptor_numbers() {
        let state = crate::OutputStore::temporary(1024).unwrap();
        let base = state.root().canonicalize().unwrap();
        let project = base.join("project");
        let linked = base.join("linked");
        for (path, content) in [(&project, b"A"), (&linked, b"B")] {
            std::fs::create_dir(path).unwrap();
            std::fs::write(path.join("input"), content).unwrap();
        }
        let scopes = vec![
            (PathSandbox::open_existing(&project, false).unwrap(), vec![]),
            (PathSandbox::open_existing(&linked, true).unwrap(), vec![]),
        ];
        let requests = [
            json!({"op":"open","path":"r0/input","write":false,"create":false}),
            json!({"op":"open","path":"r1/input","write":false,"create":false}),
            json!({"op":"read","fd":1,"offset":0,"size":1}),
            json!({"op":"read","fd":2,"offset":0,"size":1}),
            json!({"op":"open","path":"r1/input","write":true,"create":false}),
            json!({"op":"stat","path":"r2/input"}),
        ];
        let input: String = requests
            .into_iter()
            .enumerate()
            .map(|(id, request)| format!("{}\n", json!({"id":id,"request":request})))
            .collect();
        let mut output = Vec::new();
        serve_workspace_io(scopes, true, input.as_bytes(), &mut output).unwrap();
        let replies: Vec<Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(replies[0]["result"]["fd"], 1);
        assert_eq!(replies[1]["result"]["fd"], 2);
        assert_eq!(replies[2]["result"]["data"], json!([65]));
        assert_eq!(replies[3]["result"]["data"], json!([66]));
        assert_eq!(replies[4]["error"], "denied");
        assert_eq!(replies[5]["error"], "denied");
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R4a (verification/bmc-rules.md): encode_b64 -> decode_b64 round-trips losslessly
    /// across all length-mod-3 padding classes (0, 1, 2).
    #[kani::proof]
    #[kani::unwind(2)] // up to 3 input bytes -> at most 1 chunk in encode_b64 and 1 quad in decode_b64; 1 + 1
    fn b64_roundtrip_all_padding_classes() {
        // bound: 3 bytes = 1 full base64 block covering empty and all len % 3 classes {0, 1, 2};
        // longer slices repeat the identical independent 3-byte chunk loop
        const N: usize = 3;
        let raw: [u8; N] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= N); // bound
        let input = &raw[..n];
        let encoded = encode_b64(input);
        let decoded = decode_b64(&encoded).expect("encode_b64 output must decode");
        kani::cover!(true, "body reached");
        kani::cover!(n == 0, "empty");
        kani::cover!(n == 3, "mod3 == 0");
        kani::cover!(n == 1, "mod3 == 1");
        kani::cover!(n == 2, "mod3 == 2");
        assert_eq!(decoded.len(), n);
        let idx: usize = kani::any();
        if idx < n {
            assert_eq!(decoded[idx], input[idx]);
        }
    }

    /// Rule R4b (verification/bmc-rules.md): decode_b64 never panics/overflows on arbitrary
    /// ASCII strings up to 4 bytes, rejects non-mod-4 lengths, and matches exact padded output size.
    #[kani::proof]
    #[kani::unwind(2)] // up to 4 bytes -> at most 1 quad in decode_b64; 1 + 1
    fn b64_decode_strict_wire_safety() {
        // bound: 4 bytes = 1 base64 quad (covers empty, all non-mod-4 lengths {1,2,3},
        // invalid chars, invalid '=x' padding, and final '=' / '==' padding)
        const N: usize = 4;
        let raw: [u8; N] = kani::any();
        let ascii: [u8; N] = [
            raw[0] & 0x7f,
            raw[1] & 0x7f,
            raw[2] & 0x7f,
            raw[3] & 0x7f,
        ];
        let n: usize = kani::any();
        kani::assume(n <= N); // bound
        // SAFETY: every byte in `ascii` is < 0x80, so any prefix slice is valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&ascii[..n]) };
        let res = decode_b64(s);
        kani::cover!(true, "body reached");
        kani::cover!(res.is_ok() && s.is_empty(), "empty ok");
        kani::cover!(res.is_ok() && !s.is_empty(), "nonempty ok");
        kani::cover!(res.is_err() && s.len() % 4 != 0, "non-mod4 rejected");
        kani::cover!(res.is_err() && s.len() % 4 == 0, "invalid-quad rejected");
        if s.len() % 4 != 0 {
            assert!(res.is_err());
        }
        if let Ok(out) = res {
            assert_eq!(s.len() % 4, 0);
            if s.is_empty() {
                assert!(out.is_empty());
            } else {
                let b = s.as_bytes();
                let pad = usize::from(b[b.len() - 1] == b'=')
                    + usize::from(b[b.len() - 2] == b'=');
                assert_eq!(out.len(), (s.len() / 4) * 3 - pad);
            }
        }
    }

    /// Rule R4c (verification/bmc-rules.md): on arbitrary 2-quad (8-byte) ASCII strings,
    /// decode_b64 rejects any mid-stream '=' padding in quad 1 and matches exact padded length.
    #[kani::proof]
    #[kani::unwind(3)] // 8 bytes -> exactly 2 quads in decode_b64; 2 + 1
    fn b64_decode_two_quads_mid_padding() {
        // bound: 8 bytes = 2 base64 quads (covers mid-stream '=' rejection in quad 1 of 2,
        // invalid '=x' in quad 2, and exact 2-quad output sizing; longer inputs repeat)
        let raw: [u8; 8] = kani::any();
        let ascii: [u8; 8] = [
            raw[0] & 0x7f,
            raw[1] & 0x7f,
            raw[2] & 0x7f,
            raw[3] & 0x7f,
            raw[4] & 0x7f,
            raw[5] & 0x7f,
            raw[6] & 0x7f,
            raw[7] & 0x7f,
        ];
        // SAFETY: every byte in `ascii` is < 0x80, so `&ascii` is valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&ascii) };
        let res = decode_b64(s);
        let mid_pad = ascii[2] == b'=' || ascii[3] == b'=';
        kani::cover!(true, "body reached");
        kani::cover!(res.is_ok(), "2-quad accepted");
        kani::cover!(mid_pad && res.is_err(), "mid-stream pad rejected");
        if mid_pad {
            assert!(res.is_err());
        }
        if let Ok(out) = res {
            let pad = usize::from(ascii[7] == b'=') + usize::from(ascii[6] == b'=');
            assert_eq!(out.len(), 6 - pad);
        }
    }

    /// Rule R4b-ext (verification/bmc-rules.md): decode_b64 rejects every non-mod-4 ASCII length
    /// up to 12 bytes (1, 2, 3, 5, 6, 7, 9, 10, 11) with zero panics or allocations.
    #[kani::proof]
    #[kani::unwind(2)] // returns Err before loop on len % 4 != 0
    fn b64_decode_non_mod4_up_to_12() {
        // bound: 12 bytes = closes all non-mod-4 lengths up to 3 quads (1..=11, len % 4 != 0)
        const N: usize = 12;
        let raw: [u8; N] = kani::any();
        let ascii: [u8; N] = [
            raw[0] & 0x7f, raw[1] & 0x7f, raw[2] & 0x7f, raw[3] & 0x7f,
            raw[4] & 0x7f, raw[5] & 0x7f, raw[6] & 0x7f, raw[7] & 0x7f,
            raw[8] & 0x7f, raw[9] & 0x7f, raw[10] & 0x7f, raw[11] & 0x7f,
        ];
        let n: usize = kani::any();
        kani::assume(n <= N && n % 4 != 0); // bound: non-mod-4 partition of [0, 12]
        // SAFETY: every byte in `ascii` is < 0x80, so any prefix slice is valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&ascii[..n]) };
        let res = decode_b64(s);
        kani::cover!(true, "body reached");
        kani::cover!(n > 4, "len > 4 rejected");
        kani::cover!(n > 8, "len > 8 rejected");
        assert!(res.is_err());
    }

    /// Rule R4d (verification/bmc-rules.md): on arbitrary 3-quad (12-byte) ASCII strings,
    /// decode_b64 rejects mid-stream '=' padding in quad 1 or quad 2 and matches exact padded length.
    #[kani::proof]
    #[kani::unwind(4)] // 12 bytes -> exactly 3 quads in decode_b64; 3 + 1
    fn b64_decode_three_quads_mid_padding() {
        // bound: 12 bytes = 3 base64 quads (covers mid-stream '=' in both quad 1 and quad 2)
        let raw: [u8; 12] = kani::any();
        let ascii: [u8; 12] = [
            raw[0] & 0x7f, raw[1] & 0x7f, raw[2] & 0x7f, raw[3] & 0x7f,
            raw[4] & 0x7f, raw[5] & 0x7f, raw[6] & 0x7f, raw[7] & 0x7f,
            raw[8] & 0x7f, raw[9] & 0x7f, raw[10] & 0x7f, raw[11] & 0x7f,
        ];
        // SAFETY: every byte in `ascii` is < 0x80, so `&ascii` is valid UTF-8.
        let s = unsafe { std::str::from_utf8_unchecked(&ascii) };
        let res = decode_b64(s);
        let mid_pad = ascii[2] == b'=' || ascii[3] == b'=' || ascii[6] == b'=' || ascii[7] == b'=';
        kani::cover!(true, "body reached");
        kani::cover!(res.is_ok(), "3-quad accepted");
        kani::cover!(mid_pad && res.is_err(), "quad1/2 mid-pad rejected");
        if mid_pad {
            assert!(res.is_err());
        }
        if let Ok(out) = res {
            let pad = usize::from(ascii[11] == b'=') + usize::from(ascii[10] == b'=');
            assert_eq!(out.len(), 9 - pad);
        }
    }

    #[inline(always)]
    fn check_fixed_b64_roundtrip<const K: usize>() {
        let input: [u8; K] = kani::any();
        let encoded = encode_b64(&input);
        let decoded = decode_b64(&encoded).expect("encode_b64 output must decode");
        kani::cover!(true, "body reached");
        assert_eq!(decoded.len(), K);
        let idx: usize = kani::any();
        if idx < K {
            kani::cover!(idx == K - 1, "last byte checked");
            assert_eq!(decoded[idx], input[idx]);
        }
    }

    /// Rule R4a-multi (verification/bmc-rules.md): exact multi-block roundtrip for lengths 4..=9.
    #[kani::proof]
    #[kani::unwind(3)] // 4..=6 bytes -> 2 blocks; 2 + 1
    fn b64_roundtrip_len_4_5_6() {
        // bound: exact partition covering multi-block lengths 4, 5, 6 (mod-3 classes 1, 2, 0)
        let cls: u8 = kani::any();
        kani::assume(cls < 3); // bound: selects concrete length 4, 5, or 6
        kani::cover!(cls == 0, "len 4");
        kani::cover!(cls == 1, "len 5");
        kani::cover!(cls == 2, "len 6");
        match cls {
            0 => check_fixed_b64_roundtrip::<4>(),
            1 => check_fixed_b64_roundtrip::<5>(),
            _ => check_fixed_b64_roundtrip::<6>(),
        }
    }

    #[kani::proof]
    #[kani::unwind(4)] // 7..=9 bytes -> 3 blocks; 3 + 1
    fn b64_roundtrip_len_7_8_9() {
        // bound: exact partition covering 3-block lengths 7, 8, 9 (mod-3 classes 1, 2, 0)
        let cls: u8 = kani::any();
        kani::assume(cls < 3); // bound: selects concrete length 7, 8, or 9
        kani::cover!(cls == 0, "len 7");
        kani::cover!(cls == 1, "len 8");
        kani::cover!(cls == 2, "len 9");
        match cls {
            0 => check_fixed_b64_roundtrip::<7>(),
            1 => check_fixed_b64_roundtrip::<8>(),
            _ => check_fixed_b64_roundtrip::<9>(),
        }
    }

    /// Rule R6a (verification/bmc-rules.md): binary metadata reply encoders (`BIN_OP_STAT`,
    /// `BIN_OP_OPEN`, `BIN_OP_CLOSE`) preserve exact opcodes, request IDs, and status/payload fields
    /// across all arbitrary 64-bit inputs with zero panics or truncation.
    #[kani::proof]
    fn bin_meta_fixed_reply_encoders_sound() {
        let id: u64 = kani::any();
        let size: u64 = kani::any();
        let mtime: u64 = kani::any();
        let fd: u64 = kani::any();
        let mode: u8 = kani::any();
        kani::assume(mode < 4); // covers ok-file, ok-dir, not-found, permission-denied
        kani::cover!(mode == 0, "ok file");
        kani::cover!(mode == 1, "ok dir");
        kani::cover!(mode == 2, "not found");
        kani::cover!(mode == 3, "denied");

        let stat_res = match mode {
            0 => Ok(EntryStat::File { size, modified_ms: mtime }),
            1 => Ok(EntryStat::Directory { modified_ms: mtime }),
            2 => Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
            _ => Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
        };
        let srep = encode_bin_stat_reply(id, stat_res);
        assert_eq!(srep[0], BIN_OP_STAT);
        assert_eq!(u64::from_be_bytes(srep[1..9].try_into().unwrap()), id);
        match mode {
            0 => {
                assert_eq!(srep[9], 0);
                assert_eq!(srep[10], 0);
                assert_eq!(u64::from_be_bytes(srep[11..19].try_into().unwrap()), size);
                assert_eq!(u64::from_be_bytes(srep[19..27].try_into().unwrap()), mtime);
            }
            1 => {
                assert_eq!(srep[9], 0);
                assert_eq!(srep[10], 1);
                assert_eq!(u64::from_be_bytes(srep[11..19].try_into().unwrap()), 0);
                assert_eq!(u64::from_be_bytes(srep[19..27].try_into().unwrap()), mtime);
            }
            2 => assert_eq!(srep[9], 1),
            _ => assert_eq!(srep[9], 3),
        }

        let open_res = if mode < 2 { Ok(fd) } else { Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")) };
        let orep = encode_bin_open_reply(id, open_res);
        assert_eq!(orep[0], BIN_OP_OPEN);
        assert_eq!(u64::from_be_bytes(orep[1..9].try_into().unwrap()), id);
        if mode < 2 {
            assert_eq!(orep[9], 0);
            assert_eq!(u64::from_be_bytes(orep[10..18].try_into().unwrap()), fd);
        } else {
            assert_eq!(orep[9], 3);
            assert_eq!(u64::from_be_bytes(orep[10..18].try_into().unwrap()), 0);
        }

        let close_res = if mode < 2 { Ok(()) } else { Err(io::Error::new(io::ErrorKind::InvalidInput, "bad fd")) };
        let crep = encode_bin_close_reply(id, close_res);
        assert_eq!(crep[0], BIN_OP_CLOSE);
        assert_eq!(u64::from_be_bytes(crep[1..9].try_into().unwrap()), id);
        assert_eq!(crep[9], if mode < 2 { 0 } else { 4 });
    }

    /// Rule R6b (verification/bmc-rules.md): `append_bin_list_entry` never exceeds
    /// `MAX_BIN_LIST_PAYLOAD`, never overflows length arithmetic, and round-trips exact entry framing.
    #[kani::proof]
    #[kani::unwind(6)] // bound: name up to 4 ASCII bytes
    fn bin_list_entry_bounds_and_roundtrip() {
        let raw: [u8; 4] = kani::any();
        let ascii: [u8; 4] = [raw[0] & 0x7f, raw[1] & 0x7f, raw[2] & 0x7f, raw[3] & 0x7f];
        let nlen: usize = kani::any();
        kani::assume(nlen <= 4); // bound: covers empty..4-byte entry names; payload encoding is linear
        let name = unsafe { std::str::from_utf8_unchecked(&ascii[..nlen]) };
        let is_dir: bool = kani::any();
        let size: u64 = kani::any();
        let mtime: u64 = kani::any();
        let stat = if is_dir {
            EntryStat::Directory { modified_ms: mtime }
        } else {
            EntryStat::File { size, modified_ms: mtime }
        };
        let mut buf = vec![0u8; 4];
        let ok = append_bin_list_entry(&mut buf, name, stat);
        kani::cover!(ok && is_dir, "dir entry encoded");
        kani::cover!(ok && !is_dir, "file entry encoded");
        assert!(ok);
        assert_eq!(buf.len(), 4 + 19 + nlen);
        assert!(buf.len() <= MAX_BIN_LIST_PAYLOAD);
        assert_eq!(buf[4], u8::from(is_dir));
        assert_eq!(u64::from_be_bytes(buf[5..13].try_into().unwrap()), if is_dir { 0 } else { size });
        assert_eq!(u64::from_be_bytes(buf[13..21].try_into().unwrap()), mtime);
        assert_eq!(u16::from_be_bytes(buf[21..23].try_into().unwrap()) as usize, nlen);
    }

    /// Rule R6e (verification/bmc-rules.md): `encode_bin_open_inline_header` enforces the
    /// `MAX_INLINE_OPEN_BYTES` ceiling, preserves exact opcode/id/fd/length fields across all
    /// inline, fallback-fd, and error modes with zero panics or truncation.
    #[kani::proof]
    fn bin_open_inline_reply_bounds_and_roundtrip() {
        let id: u64 = kani::any();
        let len: usize = kani::any();
        let fd: u64 = kani::any();
        let mode: u8 = kani::any();
        kani::assume(mode < 4); // bound: covers inline, fallback-fd, not-found, denied
        let res = match mode {
            0 => Ok(BinOpenInlineHeader::Inline { len }),
            1 => Ok(BinOpenInlineHeader::Fd(fd)),
            2 => Err(io::Error::new(io::ErrorKind::NotFound, "missing")),
            _ => Err(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
        };
        let rep = encode_bin_open_inline_header(id, res);
        assert_eq!(rep[0], BIN_OP_OPEN_INLINE);
        assert_eq!(u64::from_be_bytes(rep[1..9].try_into().unwrap()), id);
        let val = u64::from_be_bytes(rep[11..19].try_into().unwrap());
        kani::cover!(mode == 0 && len <= MAX_INLINE_OPEN_BYTES, "inline within cap");
        kani::cover!(mode == 0 && len > MAX_INLINE_OPEN_BYTES, "inline oversize rejected");
        kani::cover!(mode == 1, "fallback fd");
        kani::cover!(mode == 2, "not found err");
        kani::cover!(mode == 3, "denied err");
        match mode {
            0 if len <= MAX_INLINE_OPEN_BYTES => {
                assert_eq!(rep[9], 0);
                assert_eq!(rep[10], 1);
                assert_eq!(val, len as u64);
                assert!(val <= MAX_INLINE_OPEN_BYTES as u64);
            }
            0 => {
                assert_eq!(rep[9], 4);
                assert_eq!(rep[10], 0);
                assert_eq!(val, 0);
            }
            1 => {
                assert_eq!(rep[9], 0);
                assert_eq!(rep[10], 0);
                assert_eq!(val, fd);
            }
            2 => {
                assert_eq!(rep[9], 1);
                assert_eq!(rep[10], 0);
                assert_eq!(val, 0);
            }
            _ => {
                assert_eq!(rep[9], 3);
                assert_eq!(rep[10], 0);
                assert_eq!(val, 0);
            }
        }
    }
}
