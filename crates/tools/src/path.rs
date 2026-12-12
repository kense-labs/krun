//! Workspace-rooted path sandbox with canonicalization and symlink/reparse defenses.
//!
//! Product contract: paths are Project-relative, never host-absolute
//! (`project-core-v1-v2.tools.json` / Core `projectfs`). Symlink escape is
//! rejected by canonicalizing existing components (`resolve_path`).

use std::path::{Component, Path, PathBuf};

use cap_fs_ext::{DirExt, FollowSymlinks, MetadataExt, OpenOptionsFollowExt};
use thiserror::Error;

/// Top-level names Core `projectfs` / sandbox refuse to mutate under the project.
pub const PROTECTED_ROOTS: &[&str] = &[".git", ".codex", ".agents", ".discovery"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryStat {
    Directory { modified_ms: u64 },
    File { size: u64, modified_ms: u64 },
}

fn system_time_to_ms(value: std::io::Result<std::time::SystemTime>) -> u64 {
    value
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|age| u64::try_from(age.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn stat_in_dir(
    dir: &cap_std::fs::Dir,
    leaf: &std::ffi::OsStr,
) -> std::io::Result<EntryStat> {
    let meta = dir.symlink_metadata(leaf)?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "symbolic links are not allowed",
        ));
    }
    let modified_ms = system_time_to_ms(meta.modified().map(|t| t.into_std()));
    if ft.is_dir() {
        return Ok(EntryStat::Directory { modified_ms });
    }
    if ft.is_file() {
        if meta.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "single-link regular file required",
            ));
        }
        return Ok(EntryStat::File {
            size: meta.len(),
            modified_ms,
        });
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "regular file or directory required",
    ))
}

/// Handle-relative Windows directory enumeration via `GetFileInformationByHandleEx(FileFullDirectoryInfo)`.
/// Reads name, size, timestamp, and attributes (`FILE_ATTRIBUTE_REPARSE_POINT`/`DIRECTORY`) for hundreds
/// of entries per kernel call without invoking `CreateFileW` per child (avoiding ~2.7ms/file EDR hooks).
#[cfg(windows)]
pub(crate) fn list_dir_entries_fast(
    dir: &cap_std::fs::Dir,
    mut on_entry: impl FnMut(String, EntryStat) -> bool,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FULL_DIR_INFO,
        FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx,
    };
    const WINDOWS_TO_UNIX_100NS: i64 = 116_444_736_000_000_000;
    let mut buf = vec![0u64; 8192]; // 64 KiB, 8-byte aligned
    let mut info_class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: `dir` stays live and `buf` is 8-byte aligned with exact byte capacity.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                info_class,
                buf.as_mut_ptr().cast(),
                (buf.len() * std::mem::size_of::<u64>()) as u32,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                return Ok(());
            }
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
        info_class = FileFullDirectoryInfo;
        let bytes = unsafe {
            std::slice::from_raw_parts(
                buf.as_ptr().cast::<u8>(),
                buf.len() * std::mem::size_of::<u64>(),
            )
        };
        let mut off = 0usize;
        loop {
            if off + std::mem::size_of::<FILE_FULL_DIR_INFO>() > bytes.len() {
                break;
            }
            // SAFETY: `off` is bounds-checked within `bytes`.
            let info = unsafe {
                std::ptr::read_unaligned(bytes.as_ptr().add(off).cast::<FILE_FULL_DIR_INFO>())
            };
            let name_off = off + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName);
            let name_bytes = info.FileNameLength as usize;
            if name_bytes >= 2 && name_bytes % 2 == 0 && name_off + name_bytes <= bytes.len() {
                let u16_len = name_bytes / 2;
                let mut wide = Vec::with_capacity(u16_len);
                for idx in 0..u16_len {
                    wide.push(u16::from_le_bytes([
                        bytes[name_off + idx * 2],
                        bytes[name_off + idx * 2 + 1],
                    ]));
                }
                if let Ok(name) = String::from_utf16(&wide)
                    && name != "."
                    && name != ".."
                    && (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                {
                    let modified_ms = if info.LastWriteTime > WINDOWS_TO_UNIX_100NS {
                        ((info.LastWriteTime - WINDOWS_TO_UNIX_100NS) / 10_000) as u64
                    } else {
                        0
                    };
                    let stat = if (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                        EntryStat::Directory { modified_ms }
                    } else {
                        EntryStat::File {
                            size: info.EndOfFile.max(0) as u64,
                            modified_ms,
                        }
                    };
                    if !on_entry(name, stat) {
                        return Ok(());
                    }
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            let next = off.saturating_add(info.NextEntryOffset as usize);
            if next <= off || next >= bytes.len() {
                break;
            }
            off = next;
        }
    }
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("path escapes workspace")]
    Escape,
    #[error("absolute paths are forbidden")]
    Absolute,
    #[error("empty path")]
    Empty,
    #[error("protected project path")]
    Protected,
    #[error("symbolic links are not allowed")]
    Symlink,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct PathSandbox {
    root: PathBuf,
    read_only: bool,
    directory: std::sync::Arc<cap_std::fs::Dir>,
    binding: Option<Vec<DirectoryIdentity>>,
}

/// Stable directory identity. Windows uses the complete 128-bit file ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectoryIdentity {
    volume: u64,
    file: [u8; 16],
}

impl std::fmt::Display for DirectoryIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{:016x}:", self.volume)?;
        for byte in self.file {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn directory_identity(directory: &cap_std::fs::Dir) -> std::io::Result<DirectoryIdentity> {
    #[cfg(unix)]
    {
        let metadata = directory.dir_metadata()?;
        let mut file = [0; 16];
        file[..8].copy_from_slice(&metadata.ino().to_be_bytes());
        Ok(DirectoryIdentity {
            volume: metadata.dev(),
            file,
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
        };
        let mut info = std::mem::MaybeUninit::<FILE_ID_INFO>::uninit();
        // SAFETY: the directory handle remains live and the buffer has the required size.
        if unsafe {
            GetFileInformationByHandleEx(
                directory.as_raw_handle(),
                FileIdInfo,
                info.as_mut_ptr().cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok(DirectoryIdentity {
            volume: info.VolumeSerialNumber,
            file: info.FileId.Identifier,
        })
    }
}

fn open_root_nofollow(root: &Path) -> std::io::Result<(cap_std::fs::Dir, Vec<DirectoryIdentity>)> {
    let denied = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "absolute directory without links or traversal required",
        )
    };
    if !root.is_absolute() {
        return Err(denied());
    }
    let anchor = root.ancestors().last().ok_or_else(denied)?;
    let mut directory = cap_std::fs::Dir::open_ambient_dir(anchor, cap_std::ambient_authority())?;
    let mut identities = vec![directory_identity(&directory)?];
    for component in root
        .strip_prefix(anchor)
        .map_err(|_| denied())?
        .components()
    {
        let Component::Normal(name) = component else {
            return Err(denied());
        };
        #[cfg(windows)]
        if invalid_windows_component(&name.to_string_lossy()) {
            return Err(denied());
        }
        directory = directory.open_dir_nofollow(name)?;
        identities.push(directory_identity(&directory)?);
    }
    if identities.len() < 2 {
        return Err(denied());
    }
    Ok((directory, identities))
}

impl PathSandbox {
    pub fn new(root: impl Into<PathBuf>, read_only: bool) -> std::io::Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        let root = root.canonicalize()?;
        let directory = std::sync::Arc::new(cap_std::fs::Dir::open_ambient_dir(
            &root,
            cap_std::ambient_authority(),
        )?);
        Ok(Self {
            root,
            read_only,
            directory,
            binding: None,
        })
    }

    /// Authorize an existing directory by handles, never by a later pathname open.
    pub fn open_existing(root: impl Into<PathBuf>, read_only: bool) -> std::io::Result<Self> {
        let root = root.into();
        let (directory, binding) = open_root_nofollow(&root)?;
        let sandbox = Self {
            root,
            read_only,
            directory: std::sync::Arc::new(directory),
            binding: Some(binding),
        };
        sandbox.validate_binding()?;
        Ok(sandbox)
    }

    pub fn validate_binding(&self) -> std::io::Result<()> {
        if let Some(expected) = &self.binding {
            let (_, current) = open_root_nofollow(&self.root)?;
            if current != *expected
                || expected.last() != Some(&directory_identity(&self.directory)?)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "authorized directory identity changed",
                ));
            }
        }
        Ok(())
    }

    pub fn identity(&self) -> std::io::Result<DirectoryIdentity> {
        directory_identity(&self.directory)
    }

    pub fn overlaps(&self, other: &Self) -> std::io::Result<bool> {
        let Some(ancestors) = &self.binding else {
            return Err(std::io::Error::other("pinned directory binding required"));
        };
        let Some(other_ancestors) = &other.binding else {
            return Err(std::io::Error::other("pinned directory binding required"));
        };
        Ok(ancestors.contains(&other.identity()?) || other_ancestors.contains(&self.identity()?))
    }

    pub fn with_read_only(&self, read_only: bool) -> Self {
        Self {
            read_only,
            ..self.clone()
        }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Resolve a project-relative path under the workspace root.
    pub fn resolve(&self, rel: &str) -> Result<PathBuf, SandboxError> {
        let rel = rel.trim().trim_start_matches("./");
        if rel.is_empty() || rel == "." {
            return Ok(self.root.clone());
        }
        let p = Path::new(rel);
        if p.is_absolute() {
            return Err(SandboxError::Absolute);
        }
        let mut components: Vec<String> = Vec::new();
        for c in p.components() {
            match c {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SandboxError::Escape);
                }
                Component::CurDir => {}
                Component::Normal(s) => {
                    let s = s.to_string_lossy();
                    if s.contains('\0') {
                        return Err(SandboxError::Escape);
                    }
                    #[cfg(windows)]
                    if invalid_windows_component(&s) {
                        return Err(SandboxError::Escape);
                    }
                    components.push(s.into_owned());
                }
            }
        }
        if components.first().is_some_and(|c| {
            PROTECTED_ROOTS.iter().any(|p| {
                if cfg!(windows) {
                    p.eq_ignore_ascii_case(c)
                } else {
                    *p == c.as_str()
                }
            })
        }) {
            return Err(SandboxError::Protected);
        }

        // Walk existing components with canonicalize checks (`resolve_path`).
        let mut cur = self.root.clone();
        for (i, part) in components.iter().enumerate() {
            let next = cur.join(part);
            if next.is_symlink() {
                return Err(SandboxError::Symlink);
            }
            if next.exists() {
                let canon = next.canonicalize().map_err(SandboxError::Io)?;
                if !canon.starts_with(&self.root) {
                    return Err(SandboxError::Escape);
                }
                // Last component may be the target file; intermediate must stay dirs.
                if i + 1 < components.len() && !canon.is_dir() {
                    return Err(SandboxError::Io(std::io::Error::new(
                        std::io::ErrorKind::NotADirectory,
                        "path ancestor is not a directory",
                    )));
                }
                cur = canon;
            } else {
                // Non-existent suffix: join lexically, still under root.
                for rest in &components[i..] {
                    cur.push(rest);
                }
                let normalized = normalize_lexically(&cur);
                if !normalized.starts_with(&self.root) {
                    return Err(SandboxError::Escape);
                }
                return Ok(normalized);
            }
        }
        Ok(cur)
    }

    pub fn require_writable(&self) -> Result<(), SandboxError> {
        if self.read_only {
            return Err(SandboxError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "workspace is read-only",
            )));
        }
        Ok(())
    }

    fn relative<'a>(&self, path: &'a Path) -> std::io::Result<&'a Path> {
        let relative = path.strip_prefix(&self.root).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "path escapes workspace",
            )
        })?;
        for (index, component) in relative.components().enumerate() {
            let Component::Normal(name) = component else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid workspace path",
                ));
            };
            let name = name.to_string_lossy();
            if index == 0
                && PROTECTED_ROOTS.iter().any(|protected| {
                    if cfg!(windows) {
                        protected.eq_ignore_ascii_case(&name)
                    } else {
                        *protected == name
                    }
                })
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "protected workspace path",
                ));
            }
            #[cfg(windows)]
            if invalid_windows_component(&name) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid Windows path component",
                ));
            }
        }
        Ok(relative)
    }

    pub(crate) fn open_directory(&self, path: &Path) -> std::io::Result<cap_std::fs::Dir> {
        let mut directory = self.directory.try_clone()?;
        for component in self.relative(path)?.components() {
            let Component::Normal(name) = component else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid relative directory",
                ));
            };
            directory = directory.open_dir_nofollow(name)?;
        }
        Ok(directory)
    }

    pub(crate) fn parent(
        &self,
        path: &Path,
    ) -> std::io::Result<(cap_std::fs::Dir, std::ffi::OsString)> {
        let relative = self.relative(path)?;
        let leaf = relative.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "regular file path required",
            )
        })?;
        let parent = path.parent().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "parent required")
        })?;
        Ok((self.open_directory(parent)?, leaf.to_owned()))
    }

    pub(crate) fn is_allowed_child_name(&self, parent_is_root: bool, name: &str) -> bool {
        if parent_is_root
            && PROTECTED_ROOTS.iter().any(|protected| {
                if cfg!(windows) {
                    protected.eq_ignore_ascii_case(name)
                } else {
                    *protected == name
                }
            })
        {
            return false;
        }
        #[cfg(windows)]
        if invalid_windows_component(name) {
            return false;
        }
        true
    }

    pub(crate) fn stat_path_unchecked_binding(&self, path: &Path) -> std::io::Result<EntryStat> {
        let relative = self.relative(path)?;
        if relative.as_os_str().is_empty() {
            let modified_ms = system_time_to_ms(
                self.directory
                    .dir_metadata()?
                    .modified()
                    .map(|time| time.into_std()),
            );
            return Ok(EntryStat::Directory { modified_ms });
        }
        let (parent_dir, leaf) = self.parent(path)?;
        stat_in_dir(&parent_dir, &leaf)
    }

    /// Every path component is opened relative to the pinned root without following links.
    pub fn open_file(
        &self,
        path: &Path,
        writable: bool,
        create_new: bool,
    ) -> std::io::Result<std::fs::File> {
        self.validate_binding()?;
        self.open_file_unchecked_binding(path, writable, create_new)
    }

    pub(crate) fn open_file_unchecked_binding(
        &self,
        path: &Path,
        writable: bool,
        create_new: bool,
    ) -> std::io::Result<std::fs::File> {
        if writable {
            self.require_writable().map_err(std::io::Error::other)?;
        }
        let (directory, leaf) = self.parent(path)?;
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(writable)
            .create_new(create_new)
            .follow(FollowSymlinks::No);
        #[cfg(unix)]
        {
            use cap_std::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK).mode(0o600);
        }
        let file = directory.open_with(&leaf, &options)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "single-link regular file required",
            ));
        }
        Ok(file.into_std())
    }

    #[allow(dead_code)]
    pub(crate) fn entries(&self, path: &Path) -> std::io::Result<cap_std::fs::ReadDir> {
        self.open_directory(path)?.entries()
    }

    pub(crate) fn create_directory(&self, path: &Path) -> std::io::Result<()> {
        self.require_writable().map_err(std::io::Error::other)?;
        let mut directory = self.directory.try_clone()?;
        for component in self.relative(path)?.components() {
            let Component::Normal(name) = component else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "invalid directory component",
                ));
            };
            match directory.create_dir(name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            directory = directory.open_dir_nofollow(name)?;
        }
        Ok(())
    }

    pub(crate) fn move_file(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.rename_inner(from, to, false)
    }

    /// POSIX-compatible atomic rename that overwrites an existing non-symlink target
    /// (required by `git`, `pip`, `npm`, `sed -i`, `mv -f`, and `os.replace` over FUSE).
    pub(crate) fn replace_file(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        self.rename_inner(from, to, true)
    }

    fn rename_inner(&self, from: &Path, to: &Path, replace: bool) -> std::io::Result<()> {
        self.require_writable().map_err(std::io::Error::other)?;
        let is_dir = match self.open_file(from, false, false) {
            Ok(_file) => false,
            Err(_) => {
                // Allow renaming real non-symlink directories (e.g., mv dirA dirB, npm staging).
                drop(self.open_directory(from)?);
                true
            }
        };
        let (from_dir, from_leaf) = self.parent(from)?;
        let (to_dir, to_leaf) = self.parent(to)?;
        if replace {
            match to_dir.symlink_metadata(&to_leaf) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "refusing to replace symbolic link",
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        #[cfg(unix)]
        {
            let _ = is_dir;
            return rename_at_checked(&from_dir, &from_leaf, &to_dir, &to_leaf, replace);
        }
        #[cfg(windows)]
        return rename_at_checked(&from_dir, &from_leaf, &to_dir, &to_leaf, to, is_dir, replace);
    }
}

#[cfg(unix)]
fn rename_at_checked(
    from: &cap_std::fs::Dir,
    from_leaf: &std::ffi::OsStr,
    to: &cap_std::fs::Dir,
    to_leaf: &std::ffi::OsStr,
    replace: bool,
) -> std::io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, io::AsRawFd};
    let source = std::ffi::CString::new(from_leaf.as_bytes())?;
    let destination = std::ffi::CString::new(to_leaf.as_bytes())?;
    // SAFETY: directory handles and both NUL-terminated leaf names live through the syscall.
    let result: i64 = if replace {
        unsafe {
            libc::renameat(
                from.as_raw_fd(),
                source.as_ptr(),
                to.as_raw_fd(),
                destination.as_ptr(),
            ) as i64
        }
    } else {
        #[cfg(target_os = "macos")]
        unsafe {
            libc::renameatx_np(
                from.as_raw_fd(),
                source.as_ptr(),
                to.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_EXCL,
            ) as i64
        }
        #[cfg(target_os = "linux")]
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                from.as_raw_fd(),
                source.as_ptr(),
                to.as_raw_fd(),
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            ) as i64
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic no-replace rename unavailable",
        ));
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn rename_at_checked(
    from: &cap_std::fs::Dir,
    from_leaf: &std::ffi::OsStr,
    to: &cap_std::fs::Dir,
    _to_leaf: &std::ffi::OsStr,
    to_absolute: &Path,
    is_dir: bool,
    replace: bool,
) -> std::io::Result<()> {
    use cap_std::fs::OpenOptionsExt;
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO, FileRenameInfo,
        SetFileInformationByHandle,
    };
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .follow(FollowSymlinks::No);
    if is_dir {
        options.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    }
    let file = from.open_with(from_leaf, &options)?;
    // Keep the validated destination parent open so its namespace cannot be
    // replaced while the absolute target is passed to the Windows rename API.
    let _destination_namespace = to;
    let name: Vec<u16> = to_absolute.as_os_str().encode_wide().collect();
    let size = std::mem::offset_of!(FILE_RENAME_INFO, FileName) + (name.len() + 1) * 2;
    let mut storage = vec![0usize; size.div_ceil(std::mem::size_of::<usize>())];
    // SAFETY: storage is aligned, sized and NUL-terminated for the variable-length structure.
    unsafe {
        let info = &mut *storage.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        info.Anonymous.ReplaceIfExists = replace;
        info.RootDirectory = std::ptr::null_mut();
        info.FileNameLength = u32::try_from(name.len() * 2).map_err(std::io::Error::other)?;
        std::ptr::copy_nonoverlapping(name.as_ptr(), info.FileName.as_mut_ptr(), name.len());
        if SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            storage.as_ptr().cast(),
            u32::try_from(size).map_err(std::io::Error::other)?,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn invalid_windows_component(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    name.contains(':')
        || name.ends_with(['.', ' '])
        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && matches!(stem.as_bytes()[3], b'1'..=b'9'))
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn replace_file_atomically_overwrites_regular_file_and_rejects_symlink() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().canonicalize().unwrap();
        fs::write(root.join("new.lock"), "updated").unwrap();
        fs::write(root.join("config"), "original").unwrap();
        let sandbox = PathSandbox::new(root.clone(), false).unwrap();
        sandbox
            .replace_file(&root.join("new.lock"), &root.join("config"))
            .unwrap();
        assert!(!root.join("new.lock").exists());
        assert_eq!(fs::read_to_string(root.join("config")).unwrap(), "updated");

        #[cfg(unix)]
        {
            fs::write(root.join("src2"), "x").unwrap();
            std::os::unix::fs::symlink(root.join("config"), root.join("sym")).unwrap();
            assert!(
                sandbox
                    .replace_file(&root.join("src2"), &root.join("sym"))
                    .is_err()
            );
        }
    }

    #[test]
    fn move_file_renames_directories_and_preserves_nested_files() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().canonicalize().unwrap();
        let sandbox = PathSandbox::new(root.clone(), false).unwrap();
        let src = root.join("dirA");
        let nested = src.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("hello.txt"), b"BEFORE_RENAME").unwrap();
        let dst = root.join("dirB");
        sandbox.move_file(&src, &dst).unwrap();
        assert!(!src.exists());
        assert_eq!(fs::read(dst.join("nested").join("hello.txt")).unwrap(), b"BEFORE_RENAME");
    }

    #[test]
    fn authorized_roots_pin_identity_and_reject_overlapping_directories() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().canonicalize().unwrap();
        fs::create_dir(root.join("project")).unwrap();
        fs::create_dir(root.join("project/child")).unwrap();
        fs::create_dir(root.join("other")).unwrap();
        let project = PathSandbox::open_existing(root.join("project"), false).unwrap();
        let child = PathSandbox::open_existing(root.join("project/child"), true).unwrap();
        let other = PathSandbox::open_existing(root.join("other"), true).unwrap();
        assert!(project.overlaps(&child).unwrap());
        assert!(child.overlaps(&project).unwrap());
        assert!(!project.overlaps(&other).unwrap());
        assert!(PathSandbox::open_existing(root.join("missing"), true).is_err());
        let replacement = fs::rename(root.join("project"), root.join("old-project"));
        #[cfg(unix)]
        {
            replacement.unwrap();
            fs::create_dir(root.join("project")).unwrap();
            assert!(project.validate_binding().is_err());
            assert!(
                project
                    .open_file(&root.join("project/new"), true, true)
                    .is_err()
            );
            assert!(!root.join("project/new").exists());
            assert!(!root.join("old-project/new").exists());
        }
        #[cfg(windows)]
        {
            // Open directory handles intentionally deny delete-sharing. The
            // replacement must fail at the OS boundary, not invalidate the
            // still-pinned original grant.
            assert!(replacement.is_err());
            assert!(project.validate_binding().is_ok());
            assert!(!root.join("old-project/new").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn authorized_root_ancestors_cannot_be_symbolic_links() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().canonicalize().unwrap();
        fs::create_dir(root.join("actual")).unwrap();
        fs::create_dir(root.join("actual/project")).unwrap();
        std::os::unix::fs::symlink(root.join("actual"), root.join("alias")).unwrap();
        assert!(PathSandbox::open_existing(root.join("alias/project"), false).is_err());
    }

    #[test]
    fn file_handles_reject_hardlinks_and_moves_never_replace_a_destination() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root();
        fs::write(root.join("source"), "source").unwrap();
        fs::write(root.join("destination"), "keep").unwrap();
        let sandbox = PathSandbox::new(root, false).unwrap();
        assert!(
            sandbox
                .move_file(&root.join("source"), &root.join("destination"))
                .is_err()
        );
        assert_eq!(
            fs::read_to_string(root.join("destination")).unwrap(),
            "keep"
        );
        assert_eq!(fs::read_to_string(root.join("source")).unwrap(), "source");
        fs::hard_link(root.join("source"), root.join("alias")).unwrap();
        assert!(
            sandbox
                .open_file(&root.join("source"), true, false)
                .is_err()
        );
        assert!(
            sandbox
                .open_file(&root.join("alias"), false, false)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn swapping_a_validated_parent_for_a_symlink_cannot_redirect_file_io() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().join("workspace");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::write(root.join("nested/file"), "workspace").unwrap();
        fs::create_dir(output.root().join("outside")).unwrap();
        fs::write(output.root().join("outside/file"), "host-secret").unwrap();
        let sandbox = PathSandbox::new(&root, false).unwrap();
        let resolved = sandbox.resolve("nested/file").unwrap();
        fs::rename(root.join("nested"), root.join("saved")).unwrap();
        std::os::unix::fs::symlink(output.root().join("outside"), root.join("nested")).unwrap();
        assert!(sandbox.open_file(&resolved, false, false).is_err());
        assert!(sandbox.open_file(&resolved, true, false).is_err());
        assert_eq!(
            fs::read_to_string(output.root().join("outside/file")).unwrap(),
            "host-secret"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_reparse_points_devices_streams_and_case_aliases_are_denied() {
        let output = crate::OutputStore::temporary(1024).unwrap();
        let root = output.root().join("workspace");
        fs::create_dir(&root).unwrap();
        let outside = output.root().join("outside");
        fs::create_dir(&outside).unwrap();
        let junction = root.join("junction");
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .status()
            .expect("invoke junction creation for the reparse-point security test");
        assert!(
            status.success(),
            "Windows junction creation is required for the reparse-point security test"
        );
        let sandbox = PathSandbox::new(&root, false).unwrap();
        for path in [
            "junction/file",
            ".GIT/config",
            "file:stream",
            "NUL",
            "con.txt",
            "COM1",
            "name.",
        ] {
            assert!(sandbox.resolve(path).is_err(), "{path}");
        }
    }

    #[test]
    fn rejects_escape_absolute_and_protected() {
        let dir = std::env::temp_dir().join(format!("krun-sb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sb = PathSandbox::new(&dir, false).unwrap();
        assert!(sb.resolve("../x").is_err());
        assert!(sb.resolve("/etc/passwd").is_err());
        assert!(matches!(
            sb.resolve(".git/config"),
            Err(SandboxError::Protected)
        ));
        assert!(sb.resolve("ok/a.txt").is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let dir = std::env::temp_dir().join(format!("krun-sb-sy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let outside = dir.join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        let link = dir.join("escape");
        let _ = std::os::unix::fs::symlink(&outside, &link);
        // Put workspace one level deeper so link sibling is inside root.
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let bad = ws.join("link");
        let _ = std::os::unix::fs::symlink("/tmp", &bad);
        let sb = PathSandbox::new(&ws, false).unwrap();
        assert!(matches!(sb.resolve("link"), Err(SandboxError::Symlink)));
        let _ = fs::remove_dir_all(&dir);
    }
}
