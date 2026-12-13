//! Native Unix (`libkrun` macOS HVF / Linux KVM) lifecycle; no external VMM command is invoked.
use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::fs::{self, File};
use std::io::{BufRead, IoSlice, Read, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use crate::protocol::FastSha256;

use crate::{
    HostToolsChannel, Machine, NativeConfig, PrivateBlockVolume, load_machine, machine_dir,
    net_nat, protocol, save_machine, state_root,
};

#[cfg(target_os = "macos")]
const LIBKRUN_REL: &str = "lib/libkrun.dylib";
#[cfg(target_os = "macos")]
const LIBKRUNFW_REL: &str = "lib/libkrunfw.5.dylib";
#[cfg(not(target_os = "macos"))]
const LIBKRUN_REL: &str = "lib/libkrun.so";
#[cfg(not(target_os = "macos"))]
const LIBKRUNFW_REL: &str = "lib/libkrunfw.so.5";

/// Opaque business volume default size (must fit Core binaries + SQLite + receipts).
// Must exceed projectblob.DefaultReservedBytes (1GiB) plus Core journal/blobs
// headroom; 512MiB made every managed Write fail FILE_RETENTION_DISK_SAFETY.
const PRIVATE_BLOCK_DEFAULT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PRIVATE_BLOCK_MIN_BYTES: u64 = 256 * 1024 * 1024;
const PRIVATE_BLOCK_ID: &str = "core-state";
const ROOT_EXT4_MIN_BYTES: u64 = 64 * 1024 * 1024;
const ROOT_EXT4_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const ROOT_EXT4_ALIGN_BYTES: u64 = 16 * 1024 * 1024;
const ROOT_EXT4_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
#[cfg(target_os = "linux")]
const ROOT_UPPER_EXT4_DEFAULT_MIB: u64 = 512;

/// Compute ext4 image size for a read-only unpacked rootfs directory:
/// adds >= 64 MiB + 25% metadata/inode headroom, rounds up to 16 MiB,
/// and clamps cleanly to `[64 MiB, 4 GiB]` without arithmetic overflow.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn compute_root_ext4_size_bytes(dir_bytes: u64) -> u64 {
    let with_overhead = dir_bytes
        .saturating_add(dir_bytes / 4)
        .saturating_add(ROOT_EXT4_HEADROOM_BYTES);
    let clamped = with_overhead.clamp(ROOT_EXT4_MIN_BYTES, ROOT_EXT4_MAX_BYTES);
    let rem = clamped % ROOT_EXT4_ALIGN_BYTES;
    if rem == 0 {
        clamped
    } else {
        clamped
            .saturating_add(ROOT_EXT4_ALIGN_BYTES - rem)
            .min(ROOT_EXT4_MAX_BYTES)
    }
}

#[cfg(target_os = "linux")]
fn root_ext4_enabled() -> bool {
    !matches!(
        std::env::var("KRUN_VM_ROOT_EXT4").as_deref(),
        Ok("0") | Ok("false") | Ok("FALSE")
    )
}

#[cfg(target_os = "linux")]
fn find_mke2fs() -> Option<PathBuf> {
    for bin in ["mke2fs", "mkfs.ext4"] {
        if let Ok(p) = which::which(bin) {
            return Some(p);
        }
    }
    [
        "/usr/sbin/mke2fs",
        "/sbin/mke2fs",
        "/usr/sbin/mkfs.ext4",
        "/sbin/mkfs.ext4",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
fn dir_content_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            total = total.saturating_add(4096);
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(entry.path());
            }
        }
    }
    total
}

#[cfg(target_os = "linux")]
fn build_ro_root_ext4(mke2fs: &Path, tmpl_root: &Path, ext4_path: &Path) -> Result<()> {
    let dir_bytes = dir_content_bytes(tmpl_root);
    let img_bytes = compute_root_ext4_size_bytes(dir_bytes);
    let tmp = ext4_path.with_extension("ext4.tmp");
    let _ = fs::remove_file(&tmp);
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)
        .context("create temporary rootfs.ext4")?;
    file.set_len(img_bytes).context("size temporary rootfs.ext4")?;
    drop(file);
    let status = Command::new(mke2fs)
        .args([
            "-t",
            "ext4",
            "-q",
            "-F",
            "-O",
            "^has_journal,^resize_inode",
            "-E",
            "root_owner=0:0",
            "-L",
            "KRUNROOT",
            "-d",
        ])
        .arg(tmpl_root)
        .arg(&tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("build cached rootfs.ext4 via mke2fs")?;
    if !status.success() {
        let _ = fs::remove_file(&tmp);
        bail!("mke2fs failed building rootfs.ext4 ({status})");
    }
    fs::rename(&tmp, ext4_path).context("publish cached rootfs.ext4")?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn create_persistent_root_upper_ext4(mke2fs: &Path, dst: &Path) -> Result<()> {
    let mib = std::env::var("KRUN_VM_ROOT_UPPER_MIB")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|v| v.clamp(64, 8192))
        .unwrap_or(ROOT_UPPER_EXT4_DEFAULT_MIB);
    let bytes = mib.saturating_mul(1024 * 1024);
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .context("create persistent root-upper.ext4")?;
    file.set_len(bytes).context("size persistent root-upper.ext4")?;
    drop(file);
    let status = Command::new(mke2fs)
        .args([
            "-t",
            "ext4",
            "-q",
            "-F",
            "-J",
            "size=4",
            "-O",
            "^resize_inode",
            "-E",
            "root_owner=0:0",
            "-L",
            "KRUNUPPER",
        ])
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("format persistent root-upper.ext4 via mke2fs")?;
    if !status.success() {
        let _ = fs::remove_file(dst);
        bail!("mke2fs failed formatting root-upper.ext4 ({status})");
    }
    Ok(())
}

fn format_uuid_hex(uuid: [u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in uuid {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

const EXT4_LOCK_RETRY_WINDOW: Duration = Duration::from_millis(250);
const EXT4_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn try_flock_exclusive(file: &File) -> std::io::Result<bool> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return Ok(false);
    }
    Err(err)
}

fn lock_ext4_exclusive(path: &Path, label: &str) -> Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("open {label} for exclusive writer lock"))?;
    let deadline = Instant::now() + EXT4_LOCK_RETRY_WINDOW;
    loop {
        if try_flock_exclusive(&file)
            .with_context(|| format!("lock {label} for exclusive writer"))?
        {
            return Ok(file);
        }
        if Instant::now() >= deadline {
            bail!("{label} writer already held; refuse concurrent guest write");
        }
        thread::sleep(EXT4_LOCK_POLL_INTERVAL);
    }
}

/// Wait until a stopped VMM's kernel file-table teardown releases its exclusive `flock`.
/// On Linux, a multi-threaded libkrun VMM leader can reach state `Z` slightly before sibling
/// KVM vCPU threads finish `exit_files()` -> `put_files_struct()`.
fn wait_ext4_lock_released(path: &Path, deadline: Instant) {
    let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(path) else {
        return;
    };
    while Instant::now() < deadline {
        if matches!(try_flock_exclusive(&file), Ok(true)) {
            return;
        }
        thread::sleep(EXT4_LOCK_POLL_INTERVAL);
    }
}

fn private_block_size_bytes() -> u64 {
    std::env::var("KRUN_PRIVATE_BLOCK_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|mib| mib.saturating_mul(1024 * 1024))
        .filter(|bytes| *bytes >= PRIVATE_BLOCK_MIN_BYTES)
        .unwrap_or(PRIVATE_BLOCK_DEFAULT_BYTES)
}

fn format_private_block_image(image: &Path) -> Result<String> {
    // Prefer native mkfs.ext4 when available (Linux hosts; avoids Docker/network dependency).
    let native_mkfs = which::which("mkfs.ext4").ok().or_else(|| {
        ["/usr/sbin/mkfs.ext4", "/sbin/mkfs.ext4"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
    });
    if let Some(mkfs) = native_mkfs {
        let status = Command::new(mkfs)
            .args(["-q", "-F", "-L", "CORESTATE"])
            .arg(image)
            .status()
            .context("format private block as ext4 via mkfs.ext4")?;
        if status.success() {
            return Ok("ext4".into());
        }
    }
    // Fallback for hosts without local mkfs.ext4 (e.g. macOS with Docker/OrbStack).
    let docker = which::which("docker");
    if docker.is_ok() {
        let status = Command::new("docker")
            .args([
                "run",
                "--rm",
                "-v",
                &format!("{}:/w/disk.raw", image.display()),
                "alpine:3.24",
                "sh",
                "-c",
                "apk add --no-cache e2fsprogs >/dev/null && mkfs.ext4 -F -L CORESTATE /w/disk.raw",
            ])
            .status()
            .context("format private block as ext4 via docker")?;
        if status.success() {
            return Ok("ext4".into());
        }
    }
    // Offline / no docker: leave zeros; guest mkfs.vfat on first boot.
    Ok("vfat".into())
}

fn machine_lock(m: &Machine) -> Result<File> {
    let locks = state_root().join("locks");
    fs::create_dir_all(&locks)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(format!("{}.lock", m.name)))?;
    // Keep the lock outside the removable machine directory across delete/create.
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0,
        "lock native machine failed"
    );
    Ok(file)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    files: BTreeMap<String, String>,
    #[serde(default)]
    chunk_bytes: Option<u64>,
    #[serde(default)]
    file_chunks: BTreeMap<String, Vec<String>>,
}

struct MmapGuard {
    ptr: *mut libc::c_void,
    len: usize,
}
impl Drop for MmapGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

/// Cryptographically verify every byte of `path`. When `chunks` and `chunk_bytes` are
/// present from `bundle.json`, hashes chunks in parallel across CPU cores via `mmap`.
fn verify_file_fast(
    path: &Path,
    expected: &str,
    chunks: Option<&[String]>,
    chunk_bytes: Option<u64>,
) -> Result<()> {
    if let (Some(chunk_list), Some(cb)) = (chunks, chunk_bytes)
        && (1024 * 1024..=64 * 1024 * 1024).contains(&cb)
        && !chunk_list.is_empty()
    {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        ensure!(len > 0, "pinned asset is empty: {}", path.display());
        let expected_chunks = len.div_ceil(cb) as usize;
        ensure!(
            chunk_list.len() == expected_chunks,
            "native runtime asset chunk count mismatch: {}",
            path.display()
        );
        if len <= usize::MAX as u64 {
            let map_len = len as usize;
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    file.as_raw_fd(),
                    0,
                )
            };
            if ptr != libc::MAP_FAILED {
                let _guard = MmapGuard { ptr, len: map_len };
                unsafe {
                    let _ = libc::madvise(ptr, map_len, libc::MADV_SEQUENTIAL | libc::MADV_WILLNEED);
                }
                let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), map_len) };
                let workers = thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(4)
                    .clamp(1, 12)
                    .min(chunk_list.len());
                let next_chunk = std::sync::atomic::AtomicUsize::new(0);
                let cb_usize = cb as usize;
                let results: Vec<Result<()>> = thread::scope(|scope| {
                    let handles: Vec<_> = (0..workers)
                        .map(|_| {
                            let next = &next_chunk;
                            scope.spawn(move || -> Result<()> {
                                loop {
                                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    if idx >= chunk_list.len() {
                                        break;
                                    }
                                    let start = idx * cb_usize;
                                    let end = (start + cb_usize).min(slice.len());
                                    let actual = FastSha256::digest_hex(&slice[start..end]);
                                    ensure!(
                                        actual == chunk_list[idx],
                                        "native runtime asset chunk {idx} digest mismatch"
                                    );
                                }
                                Ok(())
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join()
                                .map_err(|_| anyhow::anyhow!("chunk verify thread panicked"))?
                        })
                        .collect()
                });
                for r in results {
                    r?;
                }
                return Ok(());
            }
        }
    }
    ensure!(
        hash_file(path)? == expected,
        "native runtime asset digest mismatch"
    );
    Ok(())
}

fn hash_file(path: &Path) -> Result<String> {
    let mut source = File::open(path)?;
    let len = source.metadata().map(|m| m.len()).unwrap_or(0);
    if len > 0 && len <= usize::MAX as u64 {
        let map_len = len as usize;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                map_len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                source.as_raw_fd(),
                0,
            )
        };
        if ptr != libc::MAP_FAILED {
            unsafe {
                let _ = libc::madvise(ptr, map_len, libc::MADV_SEQUENTIAL | libc::MADV_WILLNEED);
            }
            let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), map_len) };
            let hex = FastSha256::digest_hex(slice);
            unsafe {
                let _ = libc::munmap(ptr, map_len);
            }
            return Ok(hex);
        }
    }
    let mut hash = FastSha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let size = source.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(hash.finalize_hex())
}

fn boot_trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var("KRUN_VM_BOOT_TRACE").as_deref() == Ok("1"))
}

fn boot_trace(t0: Instant, label: &str) {
    if boot_trace_enabled() {
        eprintln!(
            "[boot-trace] +{:.1}ms {label}",
            t0.elapsed().as_secs_f64() * 1000.0
        );
    }
}

fn verify_bundle(root: &Path) -> Result<Bundle> {
    verify_bundle_assets(root, None)
}

/// Verify `bundle.json` schema, mandatory keys, and cryptographic digests for either all
/// bundle files (`only_assets == None`) or a targeted subset (`Some(&[...])`) needed by a
/// specific phase (e.g. `prepare` only copies `rootfs.tar.gz` and `bin/krun-guest`, while
/// `boot` verifies `libkrunfw`, `libkrun`, and `bin/krun-guest` right before `dlopen`).
fn verify_bundle_assets(root: &Path, only_assets: Option<&[&str]>) -> Result<Bundle> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let bundle_json = root.join("bundle.json");
    // The manifest digest cannot prove that the assets stayed unchanged.
    let bundle: Bundle = serde_json::from_slice(&fs::read(&bundle_json)?)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    for name in [
        LIBKRUN_REL,
        LIBKRUNFW_REL,
        "bin/krun-guest",
        "rootfs.tar.gz",
    ] {
        ensure!(
            bundle.files.contains_key(name),
            "native runtime asset digest missing: {name}"
        );
    }
    let entries: Vec<(&str, &str)> = match only_assets {
        Some(subset) => subset
            .iter()
            .map(|&name| {
                let expected = bundle
                    .files
                    .get(name)
                    .map(String::as_str)
                    .with_context(|| format!("native runtime asset digest missing: {name}"))?;
                Ok((name, expected))
            })
            .collect::<Result<Vec<_>>>()?,
        None => bundle
            .files
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
    };
    // Verify targeted single-file subsets serially so inner chunk threads don't oversubscribe cores.
    if entries.len() <= 2 {
        for (name, expected) in entries {
            ensure!(
                Path::new(name)
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))),
                "invalid native runtime asset path"
            );
            let file = root.join(name).canonicalize()?;
            ensure!(
                file.starts_with(&root),
                "native runtime asset escapes bundle"
            );
            verify_file_fast(
                &file,
                expected,
                bundle.file_chunks.get(name).map(Vec::as_slice),
                bundle.chunk_bytes,
            )
            .with_context(|| format!("native runtime asset digest mismatch: {name}"))?;
        }
        return Ok(bundle);
    }
    let results: Vec<Result<()>> = thread::scope(|scope| {
        let handles: Vec<_> = entries
            .into_iter()
            .map(|(name, expected)| {
                let root_ref = &root;
                let chunks = bundle.file_chunks.get(name).map(Vec::as_slice);
                let cb = bundle.chunk_bytes;
                scope.spawn(move || -> Result<()> {
                    ensure!(
                        Path::new(name)
                            .components()
                            .all(|part| matches!(part, Component::Normal(_))),
                        "invalid native runtime asset path"
                    );
                    let file = root_ref.join(name).canonicalize()?;
                    ensure!(
                        file.starts_with(root_ref),
                        "native runtime asset escapes bundle"
                    );
                    verify_file_fast(&file, expected, chunks, cb)
                        .with_context(|| format!("native runtime asset digest mismatch: {name}"))?;
                    Ok(())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| anyhow::anyhow!("bundle verification thread panicked"))?
            })
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(bundle)
}

fn unpack_rootfs_tar(image: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    // Parent machine/template dir is 0o700 for host confidentiality; preserve standard
    // Linux rootfs 0o755/0o644 permissions inside so unprivileged guest uid=2000 can exec /bin/sh.
    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o755));
    let tar_bin = if Path::new("/usr/bin/tar").is_file() {
        "/usr/bin/tar"
    } else {
        "tar"
    };
    let mut cmd = Command::new(tar_bin);
    cmd.args(["-xzpf"]).arg(image).arg("-C").arg(dest);
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(0o022);
            Ok(())
        });
    }
    let status = cmd.status().context("unpack pinned guest rootfs")?;
    ensure!(status.success(), "unpack guest rootfs failed");
    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o755));
    Ok(())
}

/// Ensure a digest-keyed read-only rootfs template exists with `krun-guest` pre-installed.
/// On Linux KVM, also builds/caches a read-only `rootfs.ext4` image under the same flock so
/// guests mount `/` from `virtio-blk` ext4 (`0` virtiofs VM exits).
fn ensure_rootfs_template(
    image: &Path,
    image_digest: &str,
    guest_bin: &Path,
    guest_digest: &str,
) -> Result<(PathBuf, Option<PathBuf>)> {
    ensure!(
        image_digest.chars().all(|c| c.is_ascii_hexdigit()) && image_digest.len() == 64,
        "invalid rootfs image digest for template key"
    );
    ensure!(
        guest_digest.chars().all(|c| c.is_ascii_hexdigit()) && guest_digest.len() == 64,
        "invalid guest binary digest for template key"
    );
    let key = format!("{image_digest}_{}", &guest_digest[..16]);
    let tmpl_dir = state_root().join("rootfs-templates").join(key);
    let tmpl_root = tmpl_dir.join("rootfs");
    let ready = tmpl_dir.join("READY");
    #[cfg(target_os = "linux")]
    let want_ext4 = root_ext4_enabled();
    #[cfg(target_os = "linux")]
    let ext4_path = tmpl_dir.join("rootfs.ext4");
    #[cfg(target_os = "linux")]
    let ext4_ready = tmpl_dir.join("READY.ext4");

    #[cfg(target_os = "linux")]
    if ready.is_file() && tmpl_root.is_dir() {
        if !want_ext4 {
            return Ok((tmpl_root, None));
        }
        if ext4_ready.is_file() && ext4_path.is_file() {
            return Ok((tmpl_root, Some(ext4_path)));
        }
    }
    #[cfg(not(target_os = "linux"))]
    if ready.is_file() && tmpl_root.is_dir() {
        return Ok((tmpl_root, None));
    }

    fs::create_dir_all(&tmpl_dir)?;
    let lock_path = tmpl_dir.join("lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .context("open rootfs template lock")?;
    let lock_rc = unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
    ensure!(lock_rc == 0, "flock rootfs template failed");

    if !ready.is_file() {
        if tmpl_root.exists() {
            fs::remove_dir_all(&tmpl_root)?;
        }
        unpack_rootfs_tar(image, &tmpl_root)?;
        fs::create_dir_all(tmpl_root.join("usr/local/bin"))?;
        for rel in ["usr", "usr/local", "usr/local/bin"] {
            let _ = fs::set_permissions(tmpl_root.join(rel), fs::Permissions::from_mode(0o755));
        }
        let guest_dst = tmpl_root.join("usr/local/bin/krun-guest");
        fs::copy(guest_bin, &guest_dst)?;
        let _ = fs::set_permissions(&guest_dst, fs::Permissions::from_mode(0o755));
        let tmp = tmpl_dir.join("READY.tmp");
        fs::write(&tmp, b"ok\n")?;
        fs::rename(&tmp, &ready)?;
    }

    #[cfg(target_os = "linux")]
    let root_ext4 = if want_ext4 {
        if ext4_ready.is_file() && ext4_path.is_file() {
            Some(ext4_path)
        } else if let Some(mke2fs) = find_mke2fs() {
            match build_ro_root_ext4(&mke2fs, &tmpl_root, &ext4_path) {
                Ok(()) => {
                    let tmp = tmpl_dir.join("READY.ext4.tmp");
                    let _ = fs::write(&tmp, b"ok\n").and_then(|()| fs::rename(&tmp, &ext4_ready));
                    Some(ext4_path)
                }
                Err(_) => None,
            }
        } else {
            None
        }
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let root_ext4: Option<PathBuf> = None;

    Ok((tmpl_root, root_ext4))
}

/// Materialize per-machine rootfs. Prefer APFS `clonefile` from a digest-keyed
/// template (≈10–20ms) over re-`tar` every create (≈300–400ms). FailClosed:
/// template keyed by image digest already checked against bundle.files.
/// Disable with `KRUN_VM_ROOTFS_TEMPLATE=0`.
fn materialize_guest_rootfs(
    image: &Path,
    dest: &Path,
    image_digest: &str,
    guest_bin: &Path,
    guest_digest: &str,
) -> Result<()> {
    let disabled = matches!(
        std::env::var("KRUN_VM_ROOTFS_TEMPLATE").as_deref(),
        Ok("0") | Ok("false") | Ok("FALSE")
    );
    if disabled {
        unpack_rootfs_tar(image, dest)?;
        fs::create_dir_all(dest.join("usr/local/bin"))?;
        for rel in ["usr", "usr/local", "usr/local/bin"] {
            let _ = fs::set_permissions(dest.join(rel), fs::Permissions::from_mode(0o755));
        }
        let guest_dst = dest.join("usr/local/bin/krun-guest");
        fs::copy(guest_bin, &guest_dst)?;
        let _ = fs::set_permissions(&guest_dst, fs::Permissions::from_mode(0o755));
        return Ok(());
    }
    let (tmpl_root, _) = ensure_rootfs_template(image, image_digest, guest_bin, guest_digest)?;

    ensure!(!dest.exists(), "guest rootfs destination already exists");
    #[cfg(target_os = "macos")]
    {
        let src_c = CString::new(tmpl_root.as_os_str().as_bytes())
            .context("template rootfs path")?;
        let dst_c = CString::new(dest.as_os_str().as_bytes()).context("dest rootfs path")?;
        let clone_rc = unsafe { libc::clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
        if clone_rc == 0 {
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(st) = Command::new("cp")
            .args(["-a", "--reflink=auto"])
            .arg(&tmpl_root)
            .arg(dest)
            .status()
            && st.success()
        {
            return Ok(());
        }
    }
    // Fallback (non-reflink / clone unsupported): full tar unpack.
    unpack_rootfs_tar(image, dest)?;
    fs::create_dir_all(dest.join("usr/local/bin"))?;
    let guest_dst = dest.join("usr/local/bin/krun-guest");
    fs::copy(guest_bin, &guest_dst)?;
    let _ = fs::set_permissions(&guest_dst, fs::Permissions::from_mode(0o755));
    Ok(())
}

fn runtime_dir() -> Result<PathBuf> {
    let root = match std::env::var_os("KRUN_VM_RUNTIME_DIR") {
        Some(value) => PathBuf::from(value),
        None => std::env::current_exe()?
            .parent()
            .context("driver directory missing")?
            .parent()
            .context("runtime directory missing")?
            .to_path_buf(),
    };
    root.canonicalize()
        .context("native runtime bundle missing; run scripts/setup-libkrun-vm.sh")
}

#[cfg(target_os = "macos")]
fn unix_hypervisor_status() -> (&'static str, bool, Option<String>) {
    let mut val: i32 = 0;
    let mut size = std::mem::size_of::<i32>();
    let name = c"kern.hv_support";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut val).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && val == 1 {
        ("hvf", true, None)
    } else {
        (
            "hvf",
            false,
            Some("macOS Hypervisor.framework unavailable (kern.hv_support != 1)".into()),
        )
    }
}

#[cfg(target_os = "linux")]
const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
#[cfg(target_os = "linux")]
const KVM_EXPECTED_API_VERSION: libc::c_int = 12;

#[cfg(target_os = "linux")]
fn linux_kvm_api_version() -> std::result::Result<libc::c_int, String> {
    let kvm = Path::new("/dev/kvm");
    if !kvm.exists() {
        return Err(
            "/dev/kvm does not exist (enable KVM kernel module / CPU virtualization)".into(),
        );
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(kvm)
        .map_err(|e| format!("cannot open /dev/kvm read/write ({e}); add user to `kvm` group"))?;
    let ver = unsafe { libc::ioctl(file.as_raw_fd(), KVM_GET_API_VERSION as _, 0) };
    if ver != KVM_EXPECTED_API_VERSION {
        let err = std::io::Error::last_os_error();
        return Err(format!(
            "KVM_GET_API_VERSION returned {ver} (expected {KVM_EXPECTED_API_VERSION}; {err})"
        ));
    }
    Ok(ver)
}

#[cfg(target_os = "linux")]
fn unix_hypervisor_status() -> (&'static str, bool, Option<String>) {
    match linux_kvm_api_version() {
        Ok(_) => ("kvm", true, None),
        Err(reason) => ("kvm", false, Some(reason)),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn unix_hypervisor_status() -> (&'static str, bool, Option<String>) {
    ("unsupported", false, Some("unsupported Unix host OS".into()))
}

pub(crate) fn probe(hypervisor_only: bool, diagnostics: bool) -> Result<()> {
    let (hypervisor, ready, reason) = unix_hypervisor_status();
    if diagnostics {
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut obj = serde_json::json!({
            "backend": "libkrun",
            "os": std::env::consts::OS,
            "architecture": std::env::consts::ARCH,
            "hypervisor": {
                "kind": hypervisor,
                "state": if ready { "ready" } else { "unavailable" },
                "ready": ready,
                "reason": reason,
            },
            "runtime_dir": runtime_dir().ok().map(|p| p.display().to_string()),
        });
        #[cfg(target_os = "linux")]
        if let Some(map) = obj.as_object_mut() {
            map.insert(
                "kvm_device_present".into(),
                serde_json::json!(Path::new("/dev/kvm").exists()),
            );
            map.insert(
                "kvm_api_version".into(),
                serde_json::json!(linux_kvm_api_version().ok()),
            );
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            map.insert(
                "page_size_bytes".into(),
                serde_json::json!((page_size > 0).then_some(page_size as u64)),
            );
            let read_u64 = |p: &str| {
                fs::read_to_string(p)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            };
            let read_str = |p: &str| {
                fs::read_to_string(p)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            };
            map.insert(
                "kernel_release".into(),
                serde_json::json!(read_str("/proc/sys/kernel/osrelease")),
            );
            let so_buf_force = UnixStream::pair()
                .ok()
                .map(|(a, _)| {
                    let sz: libc::c_int = 2 * 1024 * 1024;
                    unsafe {
                        libc::setsockopt(
                            a.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_SNDBUFFORCE,
                            (&raw const sz).cast(),
                            std::mem::size_of_val(&sz) as libc::socklen_t,
                        ) == 0
                    }
                })
                .unwrap_or(false);
            map.insert("rmem_max".into(), serde_json::json!(read_u64("/proc/sys/net/core/rmem_max")));
            map.insert("wmem_max".into(), serde_json::json!(read_u64("/proc/sys/net/core/wmem_max")));
            map.insert("so_buf_force_supported".into(), serde_json::json!(so_buf_force));
            map.insert(
                "scaling_governor".into(),
                serde_json::json!(read_str("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")),
            );
            map.insert(
                "numa_nodes".into(),
                serde_json::json!(read_str("/sys/devices/system/node/online")),
            );
            map.insert(
                "mke2fs_available".into(),
                serde_json::json!(find_mke2fs().is_some()),
            );
        }
        println!("{obj}");
        return Ok(());
    }
    if hypervisor_only {
        println!(
            "{}",
            serde_json::json!({
                "kind": hypervisor,
                "state": if ready { "ready" } else { "unavailable" },
                "ready": ready,
                "reason": reason,
            })
        );
        return Ok(());
    }
    ensure!(
        ready,
        "{}",
        reason.unwrap_or_else(|| format!("{hypervisor} hypervisor is not ready"))
    );
    let root = runtime_dir()?;
    let bundle = verify_bundle(&root)?;
    let fw_path = root.join(LIBKRUNFW_REL).canonicalize()?;
    let krun_path = root.join(LIBKRUN_REL).canonicalize()?;
    let _fw = unsafe {
        libloading::os::unix::Library::open(
            Some(&fw_path),
            libloading::os::unix::RTLD_NOW | libloading::os::unix::RTLD_GLOBAL,
        )
    }
    .with_context(|| format!("load {}", fw_path.display()))?;
    let _lib = unsafe { libloading::Library::new(&krun_path) }
        .with_context(|| format!("load {}", krun_path.display()))?;
    println!(
        "{}",
        serde_json::json!({
            "backend": "libkrun",
            "hypervisor": hypervisor,
            "architecture": std::env::consts::ARCH,
            "bundle": bundle.schema,
            "ready": true,
        })
    );
    Ok(())
}

fn config(m: &Machine) -> Result<&NativeConfig> {
    m.native.as_ref().context("native VM config missing")
}
fn socket_dir(m: &Machine) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let longest = machine_dir(&m.name)
        .canonicalize()?
        .join("egress-proxy.sock");
    if longest.as_os_str().as_bytes().len() < 100 {
        return Ok(longest
            .parent()
            .context("native socket parent missing")?
            .to_path_buf());
    }
    let instance = &config(m)?.instance;
    ensure!(
        instance.len() == 32 && instance.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid native instance identity"
    );
    let directory = Path::new("/tmp")
        .canonicalize()?
        .join(format!("krun-vm-{}-{instance}", unsafe { libc::geteuid() }));
    if let Ok(metadata) = fs::symlink_metadata(&directory) {
        ensure!(
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o777 == 0o700,
            "unsafe native command socket directory"
        );
    }
    Ok(directory)
}

fn socket_path(m: &Machine) -> Result<PathBuf> {
    Ok(socket_dir(m)?.join("guest.sock"))
}

/// Host-side framed endpoints for guest service channels (libkrun only).
pub(crate) fn core_api_socket_paths(m: &Machine) -> Result<Option<(PathBuf, PathBuf)>> {
    if !config(m)?.expose_core_api {
        return Ok(None);
    }
    let directory = socket_dir(m)?;
    Ok(Some((
        directory.join("core-agent.sock"),
        directory.join("core-broker.sock"),
    )))
}

fn prepare_socket_directory(m: &Machine) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let directory = socket_dir(m)?;
    if directory != machine_dir(&m.name).canonicalize()? {
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        socket_dir(m)?;
    }
    Ok(())
}

fn guest_path_allowed(path: &str) -> bool {
    if path.contains('\0') {
        return false;
    }
    let path = Path::new(path);
    path.is_absolute()
        && path
            .components()
            .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
        && ![
            "/", "/dev", "/proc", "/sys", "/bin", "/sbin", "/usr", "/etc", "/lib",
        ]
        .iter()
        .any(|reserved| {
            path == Path::new(reserved) || (*reserved != "/" && path.starts_with(reserved))
        })
}

fn tools_channel(endpoint: &str) -> Result<HostToolsChannel> {
    let path = Path::new(endpoint);
    ensure!(
        path.is_absolute()
            && path
                .components()
                .all(|part| !matches!(part, Component::ParentDir | Component::CurDir)),
        "absolute private tools endpoint required"
    );
    let canonical = path.canonicalize()?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.file_type().is_socket()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "tools endpoint must be a private same-user socket"
    );
    ensure!(
        canonical == path,
        "tools endpoint ancestors cannot be links"
    );
    Ok(HostToolsChannel {
        endpoint: endpoint.into(),
        device: metadata.dev(),
        inode: metadata.ino(),
        ctime_sec: Some(metadata.ctime()),
        ctime_nsec: Some(metadata.ctime_nsec()),
    })
}

fn validate_tools_channel(channel: &HostToolsChannel) -> Result<()> {
    let current = tools_channel(&channel.endpoint)?;
    let ctime_ok = match (channel.ctime_sec, channel.ctime_nsec) {
        (Some(sec), Some(nsec)) => current.ctime_sec == Some(sec) && current.ctime_nsec == Some(nsec),
        _ => true,
    };
    ensure!(
        current.device == channel.device && current.inode == channel.inode && ctime_ok,
        "tools service endpoint identity changed"
    );
    Ok(())
}

pub(crate) fn prepare(
    m: &mut Machine,
    host_tools_endpoint: Option<&str>,
    expose_core_api: bool,
    private_block_guest: Option<&str>,
    private_block_image: Option<&str>,
) -> Result<()> {
    let env_overlay = matches!(
        std::env::var("KRUN_VM_ROOTFS_OVERLAY").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    );
    prepare_inner(
        m,
        host_tools_endpoint,
        expose_core_api,
        private_block_guest,
        private_block_image,
        env_overlay,
    )
}

fn prepare_inner(
    m: &mut Machine,
    host_tools_endpoint: Option<&str>,
    expose_core_api: bool,
    private_block_guest: Option<&str>,
    private_block_image: Option<&str>,
    root_overlay: bool,
) -> Result<()> {
    ensure!(
        cfg!(any(
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))
        )),
        "libkrun requires macOS Apple Silicon (HVF) or Linux x86_64/aarch64 (KVM)"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        Path::new("/dev/kvm").exists(),
        "Linux KVM device (/dev/kvm) is unavailable"
    );
    let runtime = runtime_dir()?;
    let host_tools = host_tools_endpoint.map(tools_channel).transpose()?;
    // Verify the exact assets `prepare` consumes (`rootfs.tar.gz` + `bin/krun-guest`);
    // `boot()` verifies `libkrunfw`, `libkrun`, and `bin/krun-guest` right before `dlopen`.
    let bundle = verify_bundle_assets(&runtime, Some(&["rootfs.tar.gz", "bin/krun-guest"]))?;
    // Skip redundant 53+ MiB second SHA-256 when `m.image` is the bundle's already-verified `rootfs.tar.gz`.
    let canonical_image = Path::new(&m.image).canonicalize()?;
    let canonical_bundle_rootfs = runtime.join("rootfs.tar.gz").canonicalize()?;
    if canonical_image != canonical_bundle_rootfs {
        verify_file_fast(
            &canonical_image,
            &bundle.files["rootfs.tar.gz"],
            bundle.file_chunks.get("rootfs.tar.gz").map(Vec::as_slice),
            bundle.chunk_bytes,
        )
        .context("guest image does not match native bundle")?;
    }
    let mut paths = Vec::new();
    fs::create_dir_all(state_root())?;
    let private_state = state_root().canonicalize()?;
    for volume in &mut m.volumes {
        ensure!(
            guest_path_allowed(&volume.guest),
            "invalid or reserved guest mount path"
        );
        ensure!(
            !paths
                .iter()
                .any(|path: &PathBuf| path.starts_with(&volume.guest)
                    || Path::new(&volume.guest).starts_with(path)),
            "overlapping guest mount paths"
        );
        paths.push(PathBuf::from(&volume.guest));
        let host = Path::new(&volume.host).canonicalize()?;
        ensure!(host.is_dir(), "host mount must be a directory");
        ensure!(
            !private_state.starts_with(&host) && !host.starts_with(&private_state),
            "task mount overlaps private VM state"
        );
        volume.host = host.to_string_lossy().into_owned();
    }
    if let Some(guest) = private_block_guest {
        ensure!(
            guest_path_allowed(guest),
            "invalid or reserved private block guest path"
        );
        ensure!(
            !paths
                .iter()
                .any(|path: &PathBuf| path.starts_with(guest) || Path::new(guest).starts_with(path)),
            "private block overlaps virtiofs guest mount"
        );
        paths.push(PathBuf::from(guest));
    }
    let cpus: u8 = std::env::var("KRUN_VM_SMP")
        .unwrap_or_else(|_| "2".into())
        .parse()?;
    let memory_mib: u32 = std::env::var("KRUN_VM_MEMORY_MIB")
        .unwrap_or_else(|_| "512".into())
        .parse()?;
    ensure!(
        (1..=32).contains(&cpus) && (128..=32768).contains(&memory_mib),
        "invalid native VM resources"
    );
    let dir = machine_dir(&m.name);
    fs::create_dir_all(dir.parent().unwrap())?;
    fs::create_dir(&dir).context("reserve native VM directory")?;
    let image_digest = bundle.files["rootfs.tar.gz"].clone();
    let guest_digest = bundle.files["bin/krun-guest"].clone();
    let guest_bin = runtime.join("bin/krun-guest");
    let template_disabled = matches!(
        std::env::var("KRUN_VM_ROOTFS_TEMPLATE").as_deref(),
        Ok("0") | Ok("false") | Ok("FALSE")
    );
    let use_root_overlay = root_overlay && !template_disabled;
    let prepared = (|| -> Result<()> {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let (root_overlay_template, root_ext4_template, root_upper_ext4) = if use_root_overlay {
            let (tmpl_root, ext4) = ensure_rootfs_template(
                Path::new(&m.image),
                &image_digest,
                &guest_bin,
                &guest_digest,
            )?;
            let ext4_str = ext4
                .map(|p| p.canonicalize().map(|c| c.to_string_lossy().into_owned()))
                .transpose()?;
            (
                Some(tmpl_root.canonicalize()?.to_string_lossy().into_owned()),
                ext4_str,
                None,
            )
        } else {
            #[cfg(target_os = "linux")]
            let persistent_ext4 = if !template_disabled && root_ext4_enabled() {
                if let Some(mke2fs) = find_mke2fs() {
                    let (tmpl_root, ext4) = ensure_rootfs_template(
                        Path::new(&m.image),
                        &image_digest,
                        &guest_bin,
                        &guest_digest,
                    )?;
                    if let Some(ext4_path) = ext4 {
                        let upper = dir.join("root-upper.ext4");
                        create_persistent_root_upper_ext4(&mke2fs, &upper)?;
                        Some((
                            tmpl_root.canonicalize()?.to_string_lossy().into_owned(),
                            ext4_path.canonicalize()?.to_string_lossy().into_owned(),
                            upper.canonicalize()?.to_string_lossy().into_owned(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            #[cfg(not(target_os = "linux"))]
            let persistent_ext4: Option<(String, String, String)> = None;

            if let Some((tmpl, ext4_str, upper_str)) = persistent_ext4 {
                (Some(tmpl), Some(ext4_str), Some(upper_str))
            } else {
                let root = dir.join("rootfs");
                materialize_guest_rootfs(
                    Path::new(&m.image),
                    &root,
                    &image_digest,
                    &guest_bin,
                    &guest_digest,
                )?;
                (None, None, None)
            }
        };
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(|err| anyhow::anyhow!("native VM identity: {err}"))?;
        if let Some(guest) = private_block_guest {
            let size = private_block_size_bytes();
            let (image, created_new) = match private_block_image {
                Some(path) => {
                    let path = Path::new(path);
                    ensure!(
                        path.is_absolute()
                            && path.components().all(|part| {
                                !matches!(part, Component::ParentDir | Component::CurDir)
                            }),
                        "private block image must be an absolute path"
                    );
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if path.exists() {
                        ensure!(path.is_file(), "private block image must be a file");
                        (path.to_path_buf(), false)
                    } else {
                        let file = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)
                            .context("create external opaque private block image")?;
                        file.set_len(size)
                            .context("allocate external opaque private block image")?;
                        (path.to_path_buf(), true)
                    }
                }
                None => {
                    let image = dir.join("private-state.raw");
                    let file = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&image)
                        .context("create opaque private block image")?;
                    file.set_len(size)
                        .context("allocate opaque private block image")?;
                    (image, true)
                }
            };
            let fstype = if created_new {
                format_private_block_image(&image)?
            } else if disk_has_ext4_signature(&image)? {
                "ext4".into()
            } else if disk_has_fat_signature_host(&image)? {
                "vfat".into()
            } else {
                format_private_block_image(&image)?
            };
            let size_bytes = fs::metadata(&image)?.len().max(size);
            m.private_block = Some(PrivateBlockVolume {
                image: image.canonicalize()?.to_string_lossy().into_owned(),
                guest: guest.to_string(),
                block_id: PRIVATE_BLOCK_ID.to_string(),
                size_bytes,
                fstype,
            });
        }
        m.native = Some(NativeConfig {
            runtime_dir: runtime.to_string_lossy().into_owned(),
            egress_proxy_endpoint: None,
            bundle_sha256: hash_file(&runtime.join("bundle.json"))?,
            instance: token.iter().map(|b| format!("{b:02x}")).collect(),
            cpus,
            memory_mib,
            pid: None,
            root_overlay_template,
            root_ext4_template,
            root_upper_ext4,
            host_tools,
            expose_core_api,
        });
        Ok(())
    })();
    if let Err(error) = prepared {
        fs::remove_dir_all(&dir).context("remove failed native VM preparation")?;
        return Err(error);
    }
    Ok(())
}

fn disk_has_ext4_signature(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 0x438 + 2];
    file.read_exact(&mut buf)?;
    // ext superblock magic 0xEF53 at offset 0x438
    Ok(buf[0x438] == 0x53 && buf[0x439] == 0xEF)
}

fn disk_has_fat_signature_host(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 90];
    file.read_exact(&mut header)?;
    Ok(header[0x36..0x39] == *b"FAT" || header[0x52..0x55] == *b"FAT")
}

/// Exclusive writer lock on the opaque private image for the VMM lifetime.
fn lock_private_block(volume: &PrivateBlockVolume) -> Result<File> {
    lock_ext4_exclusive(Path::new(&volume.image), "private block")
}

pub(crate) fn send_request(stream: &mut UnixStream, request: &protocol::Request) -> Result<()> {
    request.validate()?;
    protocol::write_frame(stream, protocol::REQUEST, &serde_json::to_vec(request)?)?;
    Ok(())
}

fn ping(m: &Machine) -> Result<()> {
    let mut stream = UnixStream::connect(socket_path(m)?)?;
    stream.set_read_timeout(Some(Duration::from_millis(100)))?;
    stream.set_write_timeout(Some(Duration::from_millis(100)))?;
    send_request(&mut stream, &protocol::Request::Ping)?;
    let (kind, bytes) = protocol::read_frame(&mut stream)?;
    ensure!(
        kind == protocol::EXIT && bytes == 0_i32.to_be_bytes(),
        "invalid guest readiness reply"
    );
    Ok(())
}

pub(crate) fn running(m: &Machine) -> Result<bool> {
    let Some(pid) = config(m)?.pid else {
        return Ok(false);
    };
    if !process_exists(pid)? {
        return Ok(false);
    }
    let process = Command::new("/bin/ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "stat=,command="])
        .output()?;
    if !process.status.success() {
        ensure!(
            !process_exists(pid)?,
            "native VMM process inspection failed; retaining recovery state"
        );
        return Ok(false);
    }
    let identity = String::from_utf8(process.stdout)?;
    if identity.trim_start().starts_with('Z') {
        return Ok(false);
    }
    let suffix = format!(" boot --name {} --instance {}", m.name, config(m)?.instance);
    ensure!(
        identity.trim_end().ends_with(&suffix),
        "native VMM process identity mismatch; retaining recovery state"
    );
    Ok(true)
}

fn process_exists(pid: u32) -> Result<bool> {
    let pid: i32 = pid.try_into().context("invalid native VMM PID")?;
    ensure!(pid > 0, "invalid native VMM PID");
    if unsafe { libc::kill(pid, 0) } == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(error).context("native VMM liveness unavailable")
}

#[cfg(target_os = "macos")]
fn sandbox_profile(m: &Machine, executable: &Path) -> Result<String> {
    fn quote(path: &Path) -> Result<String> {
        let text = path.to_str().context("sandbox path is not UTF-8")?;
        ensure!(!text.contains(['\n', '\r', '\0']), "invalid sandbox path");
        Ok(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }
    let mut profile = String::from(
        "(version 1)\n(deny default)\n(import \"system.sb\")\n(allow process-fork sysctl-read mach-lookup iokit-open)\n(allow signal (target self))\n(allow file-read-metadata)\n(allow file-read* (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/dev\"))\n(allow file-write* (literal \"/dev/null\"))\n",
    );
    if Path::new("/System/Library/Sandbox/Profiles/dyld-support.sb").exists() {
        profile.push_str("(import \"/System/Library/Sandbox/Profiles/dyld-support.sb\")\n");
    }
    profile.push_str(&format!(
        "(allow process-exec (literal {}))\n(allow file-read* (literal {}))\n",
        quote(executable)?,
        quote(executable)?
    ));
    profile.push_str(&format!(
        "(allow file-read* (subpath {}))\n",
        quote(Path::new(&config(m)?.runtime_dir))?
    ));
    profile.push_str(&format!(
        "(allow file-read* file-write* (subpath {}))\n",
        quote(&machine_dir(&m.name).canonicalize()?)?
    ));
    if let Some(tmpl) = &config(m)?.root_overlay_template {
        let tmpl_path = Path::new(tmpl).canonicalize()?;
        profile.push_str(&format!(
            "(allow file-read* (subpath {}))\n(deny file-write* (subpath {}))\n",
            quote(&tmpl_path)?,
            quote(&tmpl_path)?
        ));
    }
    for volume in &m.volumes {
        profile.push_str(&format!(
            "(allow file-read* {} (subpath {}))\n",
            if volume.read_only { "" } else { "file-write*" },
            quote(Path::new(&volume.host))?
        ));
    }
    // A read-only share can also be reachable through a writable parent share.
    for volume in m.volumes.iter().filter(|volume| volume.read_only) {
        profile.push_str(&format!(
            "(deny file-write* (subpath {}))\n",
            quote(Path::new(&volume.host))?
        ));
    }
    if let Some(volume) = &m.private_block {
        let image = Path::new(&volume.image).canonicalize()?;
        profile.push_str(&format!(
            "(allow file-read* file-write* (literal {}))\n",
            quote(&image)?
        ));
        if let Some(parent) = image.parent() {
            profile.push_str(&format!(
                "(allow file-read* (subpath {}))\n",
                quote(parent)?
            ));
        }
    }
    for extra in &m.extra_blocks {
        let image = Path::new(&extra.image).canonicalize()?;
        profile.push_str(&format!(
            "(allow file-read* {} (literal {}))\n",
            if extra.read_only { "" } else { "file-write*" },
            quote(&image)?
        ));
    }
    profile.push_str(&format!(
        "(deny file-write* (subpath {}))\n",
        quote(Path::new(&config(m)?.runtime_dir))?
    ));
    profile.push_str(&format!(
        "(deny file-write* (literal {}))\n",
        quote(&machine_dir(&m.name).join("machine.json"))?
    ));
    // Local vsock listeners use a Unix socket under the private machine directory.
    let command_socket = socket_path(m)?;
    let command_directory = command_socket
        .parent()
        .context("native socket parent missing")?;
    profile.push_str(&format!(
        "(allow file-read* file-write* (subpath {}))\n",
        quote(command_directory)?
    ));
    profile.push_str(&format!(
        "(allow network-bind network-inbound (local unix-socket (subpath {})))\n",
        quote(command_directory)?
    ));
    if let Some(channel) = &config(m)?.host_tools {
        validate_tools_channel(channel)?;
        profile.push_str(&format!("(allow network-outbound (remote unix-socket (path-literal {})))\n(allow file-read* (literal {}))\n", quote(Path::new(&channel.endpoint))?, quote(Path::new(&channel.endpoint))?));
    }
    if m.network {
        profile.push_str(
            "(allow network-outbound (remote ip))\n(allow network-bind (local udp))\n(allow network-inbound (local udp))\n(allow file-read* (literal \"/etc/resolv.conf\") (literal \"/private/var/run/resolv.conf\"))\n",
        );
    }
    if let Some(proxy_ep) = &config(m)?.egress_proxy_endpoint {
        profile.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:*\"))\n(allow network-outbound (remote unix-socket (subpath {})))\n",
            quote(command_directory)?
        ));
        if let Some(addr_file) = proxy_ep.strip_prefix('@') {
            if let Ok(canonical) = Path::new(addr_file).canonicalize() {
                profile.push_str(&format!("(allow file-read* (literal {}))\n", quote(&canonical)?));
            }
        }
    }
    if let Some(ssh_spec) = m.ssh_agent.as_deref() {
        let resolved = crate::ssh_agent::resolve_host_ssh_agent_endpoint(ssh_spec)?;
        let resolved_path = Path::new(&resolved);
        let canonical = resolved_path
            .canonicalize()
            .unwrap_or_else(|_| resolved_path.to_path_buf());
        profile.push_str(&format!(
            "(allow network-outbound (remote unix-socket (subpath {})))\n\
             (allow network-outbound (remote unix-socket (path-literal {})))\n\
             (allow network-outbound (remote unix-socket (path-literal {})))\n\
             (allow file-read* (literal {}) (literal {}))\n",
            quote(command_directory)?,
            quote(resolved_path)?,
            quote(&canonical)?,
            quote(resolved_path)?,
            quote(&canonical)?,
        ));
    }
    if let Some(audit_raw) = std::env::var_os("KRUN_AUDIT_LOG")
        && !audit_raw.is_empty()
    {
        let audit_path = PathBuf::from(&audit_raw);
        let canonical = audit_path
            .parent()
            .and_then(|p| p.canonicalize().ok())
            .map(|p| p.join(audit_path.file_name().unwrap_or_default()))
            .unwrap_or_else(|| audit_path.clone());
        profile.push_str(&format!(
            "(allow file-read* file-write* (literal {}) (literal {}))\n",
            quote(&audit_path)?,
            quote(&canonical)?,
        ));
    }
    Ok(profile)
}

fn launch_native_vmm(m: &mut Machine) -> Result<std::process::Child> {
    // FailClosed: verify bundle.json matches create-time pin in a single read;
    // the spawned VMM worker verifies all runtime binaries in parallel before dlopen().
    let runtime_root = Path::new(&config(m)?.runtime_dir).canonicalize()?;
    let raw_bundle = fs::read(runtime_root.join("bundle.json"))?;
    ensure!(
        FastSha256::digest_hex(&raw_bundle) == config(m)?.bundle_sha256,
        "native bundle changed; recreate the machine with the new bundle"
    );
    let bundle: Bundle = serde_json::from_slice(&raw_bundle)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    prepare_socket_directory(m)?;
    if let Some(ssh_spec) = m.ssh_agent.as_deref() {
        let _ = crate::ssh_agent::resolve_host_ssh_agent_endpoint(ssh_spec)?;
    }
    let _ = fs::remove_file(socket_path(m)?);
    let _ = fs::remove_file(socket_dir(m)?.join("egress-proxy.sock"));
    let _ = fs::remove_file(socket_dir(m)?.join("ssh-agent.sock"));
    if let Some((agent, broker)) = core_api_socket_paths(m)? {
        let _ = fs::remove_file(&agent);
        let _ = fs::remove_file(&broker);
    }
    let executable = std::env::current_exe()?.canonicalize()?;
    let log = File::create(machine_dir(&m.name).join("boot.log"))?;
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let profile = sandbox_profile(m, &executable)?;
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.args(["-p", &profile]).arg(&executable);
        c
    };
    #[cfg(not(target_os = "macos"))]
    let mut cmd = Command::new(&executable);
    cmd.args([
            "boot",
            "--name",
            &m.name,
            "--instance",
            &config(m)?.instance,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("KRUN_VM_STATE_DIR", state_root().canonicalize()?)
        .env(
            "KRUN_VM_BOOT_TRACE",
            if boot_trace_enabled() { "1" } else { "0" },
        )
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    if m.ssh_agent.is_some()
        && let Some(sock) = std::env::var_os("SSH_AUTH_SOCK")
        && !sock.is_empty()
    {
        cmd.env("SSH_AUTH_SOCK", sock);
    }
    if let Some(audit) = std::env::var_os("KRUN_AUDIT_LOG")
        && !audit.is_empty()
    {
        cmd.env("KRUN_AUDIT_LOG", audit);
    }
    let mut child = cmd.spawn().context("start native VMM")?;
    m.native.as_mut().unwrap().pid = Some(child.id());
    m.started = true;
    if let Err(error) = save_machine(m) {
        child.kill()?;
        child.wait()?;
        m.native.as_mut().unwrap().pid = None;
        m.started = false;
        return Err(error);
    }
    Ok(child)
}

pub(crate) fn start(m: &mut Machine) -> Result<()> {
    let _lock = machine_lock(m)?;
    *m = load_machine(&m.name)?;
    if running(m)? {
        ping(m)?;
        return Ok(());
    }
    let mut child = launch_native_vmm(m)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let sock_path = socket_path(m)?;
    loop {
        if sock_path.exists() && ping(m).is_ok() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            m.native.as_mut().unwrap().pid = None;
            m.started = false;
            save_machine(m)?;
            bail!(
                "native VMM exited ({status}); see {}/boot.log",
                machine_dir(&m.name).display()
            );
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            m.native.as_mut().unwrap().pid = None;
            m.started = false;
            save_machine(m)?;
            bail!("native guest readiness timeout; see boot.log");
        }
        thread::sleep(Duration::from_micros(500));
    }
}

pub(crate) fn stop(m: &mut Machine) -> Result<()> {
    let _lock = machine_lock(m)?;
    *m = load_machine(&m.name)?;
    stop_locked(m)
}

pub(crate) fn delete(m: &mut Machine, force: bool) -> Result<()> {
    let _lock = machine_lock(m)?;
    *m = load_machine(&m.name)?;
    ensure!(!running(m)? || force, "machine is running; use --force");
    stop_locked(m)?;
    reclaim_instance_sockets(m)?;
    let socket = socket_path(m)?;
    let directory = socket.parent().context("native socket parent missing")?;
    if directory != machine_dir(&m.name).canonicalize()? && directory.exists() {
        fs::remove_dir(directory).context(
            "vm_socket_reclaim_failed: remove native command socket directory",
        )?;
    }
    // Keep external private-block images (core-state.raw); only drop machine files.
    fs::remove_dir_all(machine_dir(&m.name)).context("delete native VM files")
}

/// Remove this instance's host unix sockets so a failed boot cannot block recreate.
fn reclaim_instance_sockets(m: &Machine) -> Result<()> {
    let directory = socket_dir(m)?;
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).context(
                "vm_socket_reclaim_failed: inspect native command socket directory",
            );
        }
    };
    ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == unsafe { libc::geteuid() },
        "vm_socket_reclaim_failed: unsafe native command socket directory"
    );
    for name in [
        "guest.sock",
        "egress-proxy.sock",
        "ssh-agent.sock",
        "core-agent.sock",
        "core-broker.sock",
    ] {
        let path = directory.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).context(format!(
                    "vm_socket_reclaim_failed: remove {name}"
                ));
            }
        }
    }
    Ok(())
}

fn sync_guest(m: &Machine) {
    let Ok(sock) = socket_path(m) else { return };
    let Ok(mut stream) = UnixStream::connect(&sock) else { return };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1000)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if send_request(&mut stream, &protocol::Request::Sync).is_ok() {
        let _ = protocol::read_frame(&mut stream);
    }
}

fn stop_locked(m: &mut Machine) -> Result<()> {
    if running(m)? {
        if config(m)?.root_upper_ext4.is_some() || m.private_block.is_some() {
            sync_guest(m);
        }
        let pid: i32 = config(m)?
            .pid
            .context("native VMM PID missing")?
            .try_into()?;
        // Identity is verified before signaling; never kill an unrelated reused PID.
        ensure!(
            unsafe { libc::kill(pid, libc::SIGTERM) } == 0,
            "signal native VMM failed"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        if !wait_stopped(m, deadline)? {
            ensure!(running(m)?, "native VMM identity unavailable before kill");
            ensure!(
                unsafe { libc::kill(pid, libc::SIGKILL) } == 0,
                "kill native VMM failed"
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            ensure!(wait_stopped(m, deadline)?, "native VMM exit unconfirmed");
        }
        let release_deadline = Instant::now() + Duration::from_secs(2);
        if let Some(upper) = &config(m)?.root_upper_ext4 {
            wait_ext4_lock_released(Path::new(upper), release_deadline);
        }
        if let Some(volume) = &m.private_block {
            wait_ext4_lock_released(Path::new(&volume.image), release_deadline);
        }
    }
    m.native.as_mut().context("native VM config missing")?.pid = None;
    m.started = false;
    save_machine(m)?;
    // Always reclaim Core sockets too — stop used to leave them and break delete.
    let _ = reclaim_instance_sockets(m);
    Ok(())
}

fn wait_stopped(m: &Machine, deadline: Instant) -> Result<bool> {
    loop {
        match running(m) {
            Ok(false) => return Ok(true),
            Ok(true) => {}
            Err(error) => {
                let pid = config(m)?.pid.context("native VMM PID missing")?;
                let status = Command::new("/bin/ps")
                    .args(["-p", &pid.to_string(), "-o", "stat="])
                    .output()?;
                let state = String::from_utf8(status.stdout)?;
                if !process_exists(pid)?
                    || (status.status.success() && state.trim_start().starts_with('Z'))
                {
                    return Ok(true);
                }
                // macOS drops argv while a signaled process is in its E (exiting) state;
                // Linux clears /proc/<pid>/cmdline during exit_mm() before entering state Z.
                // Wait for confirmed exit; never signal that unidentifiable process again.
                #[cfg(target_os = "linux")]
                let exiting = fs::read(format!("/proc/{pid}/cmdline"))
                    .map(|b| b.is_empty())
                    .unwrap_or(true);
                #[cfg(not(target_os = "linux"))]
                let exiting = status.status.success() && state.trim().contains('E');
                if !exiting {
                    return Err(error);
                }
            }
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

pub(crate) fn exec(m: &Machine, interactive: bool, argv: &[String]) -> Result<i32> {
    ensure!(m.started && running(m)?, "native VM is not running");
    let mut stream = UnixStream::connect(socket_path(m)?)?;
    send_request(
        &mut stream,
        &protocol::Request::Exec {
            argv: argv.to_vec(),
        },
    )?;
    let mut input = stream.try_clone()?;
    thread::spawn(move || -> std::io::Result<()> {
        if interactive {
            let mut stdin = std::io::stdin().lock();
            let mut buffer = [0; 16 * 1024];
            loop {
                let size = stdin.read(&mut buffer)?;
                if size == 0 {
                    break;
                }
                protocol::write_frame(&mut input, protocol::INPUT, &buffer[..size])?;
            }
        }
        protocol::write_frame(&mut input, protocol::INPUT_EOF, &[])
    });
    let result = loop {
        let (kind, bytes) = protocol::read_frame(&mut stream)?;
        match kind {
            protocol::OUTPUT => {
                std::io::stdout().write_all(&bytes)?;
                std::io::stdout().flush()?;
            }
            protocol::STDERR => {
                std::io::stderr().write_all(&bytes)?;
                std::io::stderr().flush()?;
            }
            protocol::EXIT if bytes.len() == 4 => {
                break i32::from_be_bytes(bytes.try_into().unwrap());
            }
            _ => bail!("invalid guest output frame"),
        }
    };
    if let Err(error) = stream.shutdown(std::net::Shutdown::Both) {
        if error.kind() != std::io::ErrorKind::NotConnected {
            return Err(error.into());
        }
    }
    Ok(result)
}

/// Bidirectional full-duplex bridge between a host Unix domain socket and a loopback TCP socket.
pub(crate) fn bridge_unix_and_tcp(mut unix: UnixStream, mut tcp: std::net::TcpStream) {
    // BSD/macOS accepted sockets inherit O_NONBLOCK from a nonblocking TcpListener;
    // switch both sides to blocking mode for clean two-thread relay.
    let _ = unix.set_nonblocking(false);
    let _ = tcp.set_nonblocking(false);
    let _ = tcp.set_nodelay(true);
    let Ok(mut unix_w) = unix.try_clone() else {
        return;
    };
    let Ok(mut tcp_r) = tcp.try_clone() else {
        return;
    };
    let t1 = thread::spawn(move || {
        // 64 KiB stays below glibc's 128 KiB mmap threshold (zero mmap/munmap TLB shootdowns per conn).
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tcp_r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if unix_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = unix_w.shutdown(std::net::Shutdown::Write);
    });
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match unix.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if tcp.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = tcp.shutdown(std::net::Shutdown::Write);
    let _ = t1.join();
}

/// Dedicated TX writer thread for host `serve_workspace_io` on Unix with a recycled
/// buffer pool + `writev` batching so 1 MiB FUSE read frames never trigger glibc
/// `mmap`/`munmap` cross-core TLB shootdowns.
struct AsyncUnixWriter {
    direct: Option<UnixStream>,
    inflight: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    tx: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    recycle_rx: std::sync::mpsc::Receiver<Vec<u8>>,
    handle: Option<thread::JoinHandle<std::io::Result<()>>>,
}

fn write_all_vectored(stream: &mut UnixStream, batch: &[Vec<u8>]) -> std::io::Result<()> {
    if batch.len() == 1 {
        return stream.write_all(&batch[0]);
    }
    let mut idx = 0usize;
    let mut off = 0usize;
    while idx < batch.len() {
        let mut slices = [IoSlice::new(&[]); 8];
        let mut n = 0usize;
        for (i, buf) in batch[idx..].iter().enumerate().take(8) {
            let start = if i == 0 { off } else { 0 };
            if start < buf.len() {
                slices[n] = IoSlice::new(&buf[start..]);
                n += 1;
            }
        }
        if n == 0 {
            break;
        }
        match stream.write_vectored(&slices[..n]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "wsio short vectored write",
                ));
            }
            Ok(mut written) => {
                while written > 0 && idx < batch.len() {
                    let rem = batch[idx].len() - off;
                    if written >= rem {
                        written -= rem;
                        idx += 1;
                        off = 0;
                    } else {
                        off += written;
                        written = 0;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl AsyncUnixWriter {
    fn new(mut stream: UnixStream) -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let direct = stream.try_clone().ok();
        let inflight = std::sync::Arc::new(AtomicUsize::new(0));
        let inflight_w = std::sync::Arc::clone(&inflight);
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let (recycle_tx, recycle_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
        let handle = thread::Builder::new()
            .name("krun-wsio-tx".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                let mut batch: Vec<Vec<u8>> = Vec::with_capacity(8);
                while let Ok(first) = rx.recv() {
                    batch.clear();
                    batch.push(first);
                    while batch.len() < 8 {
                        match rx.try_recv() {
                            Ok(next) => batch.push(next),
                            Err(_) => break,
                        }
                    }
                    let count = batch.len();
                    let res = write_all_vectored(&mut stream, &batch);
                    inflight_w.fetch_sub(count, Ordering::Release);
                    for mut b in batch.drain(..) {
                        if b.capacity() <= 2 * 1024 * 1024 {
                            b.clear();
                            let _ = recycle_tx.try_send(b);
                        }
                    }
                    res?;
                }
                Ok(())
            })
            .ok();
        Self {
            direct,
            inflight,
            tx: Some(tx),
            recycle_rx,
            handle,
        }
    }
}

impl Write for AsyncUnixWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use std::sync::atomic::Ordering;
        let mut slice = buf;
        // Zero-wakeup fast path for small replies (STAT/OPEN/CLOSE/WRITE ACKs <= 4 KiB) when
        // the background writer queue is drained, preserving strict FIFO frame ordering.
        if slice.len() <= 4096
            && self.inflight.load(Ordering::Acquire) == 0
            && let Some(ref direct) = self.direct
        {
            let rc = unsafe {
                libc::send(
                    direct.as_raw_fd(),
                    slice.as_ptr().cast(),
                    slice.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if rc > 0 {
                let n = rc as usize;
                if n == slice.len() {
                    return Ok(buf.len());
                }
                slice = &slice[n..];
            }
        }
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "writer closed"))?;
        let mut owned = match self.recycle_rx.try_recv() {
            Ok(mut v) => {
                v.clear();
                v
            }
            Err(_) => Vec::with_capacity(slice.len().max(64 * 1024)),
        };
        owned.extend_from_slice(slice);
        self.inflight.fetch_add(1, Ordering::AcqRel);
        if tx.send(owned).is_err() {
            self.inflight.fetch_sub(1, Ordering::Release);
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "wsio tx closed",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for AsyncUnixWriter {
    fn drop(&mut self) {
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_unix_wsio_accept_thread(
    listener: UnixListener,
    registry: std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>,
) -> Result<thread::JoinHandle<()>> {
    use std::sync::atomic::Ordering;
    listener.set_nonblocking(true)?;
    let leases = registry.leases_map();
    let stop = registry.stop_flag();
    let ep_scope = registry.endpoint_scope();
    Ok(thread::spawn(move || {
        let listen_fd = listener.as_raw_fd();
        while !stop.load(Ordering::Relaxed) {
            let mut pfd = libc::pollfd {
                fd: listen_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc <= 0 {
                continue;
            }
            let stream = match listener.accept() {
                Ok((s, _)) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => break,
            };
            let leases_c = std::sync::Arc::clone(&leases);
            let ep_scope_c = std::sync::Arc::clone(&ep_scope);
            thread::spawn(move || {
                let _ = (|| -> Result<()> {
                    stream.set_nonblocking(false)?;
                    tune_unix_stream_buffers(&stream);
                    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                    let mut writer = stream.try_clone()?;
                    writer.write_all(b"krun.workspace-io.v1\n")?;
                    let mut input = std::io::BufReader::with_capacity(1024 * 1024 + 64, stream);
                    let mut presented = Vec::new();
                    (&mut input).take(65).read_until(b'\n', &mut presented)?;
                    ensure!(
                        presented.len() == 65 && presented.last() == Some(&b'\n'),
                        "invalid dynamic workspace lease"
                    );
                    let token_bytes = &presented[..64];
                    let matched =
                        crate::inline_wsio::InlineLeaseRegistry::lookup_constant_time(
                            &leases_c,
                            token_bytes,
                        )?;
                    let lease = matched.context("workspace lease rejected")?;
                    let sandbox = tools::PathSandbox::open_existing(lease.path, lease.read_only)?;
                    ensure!(
                        !sandbox.overlaps(&ep_scope_c)?,
                        "workspace and transport directory overlap"
                    );
                    input.get_ref().set_read_timeout(None)?;
                    writer.set_write_timeout(None)?;
                    let async_writer = AsyncUnixWriter::new(writer);
                    tools::serve_workspace_io(
                        vec![(sandbox, lease.read_only_files)],
                        false,
                        input,
                        async_writer,
                    )?;
                    Ok(())
                })();
            });
        }
    }))
}

/// Serve dynamic capability-token-authenticated host workspace leases over a private Unix socket.
pub(crate) fn serve_workspace_io_dynamic(endpoint: &Path) -> Result<()> {
    use std::sync::atomic::Ordering;

    let parent = endpoint
        .parent()
        .context("private endpoint directory required")?;
    let endpoint_scope = tools::PathSandbox::open_existing(parent, true)?;

    #[derive(Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    enum LeaseCmd {
        #[serde(rename_all = "camelCase")]
        AddLease {
            token: String,
            path: PathBuf,
            #[serde(default)]
            read_only: bool,
            #[serde(default)]
            read_only_files: Vec<String>,
        },
        RemoveLease {
            token: String,
        },
    }

    let registry = std::sync::Arc::new(crate::inline_wsio::InlineLeaseRegistry::new(endpoint_scope));
    let stop = registry.stop_flag();
    let listener = bind_private_unix_socket(endpoint)?;
    println!("KRUN_WORKSPACE_IO_READY");
    let _ = std::io::stdout().flush();

    let accept_thread = spawn_unix_wsio_accept_thread(listener, std::sync::Arc::clone(&registry))?;

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<LeaseCmd>(trimmed) {
            Ok(LeaseCmd::AddLease { token, path, read_only, read_only_files }) => {
                match registry.add_lease(None, &token, path, read_only, read_only_files) {
                    Ok(()) => serde_json::json!({"ok": true}),
                    Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
                }
            }
            Ok(LeaseCmd::RemoveLease { token }) => {
                if let Ok(mut guard) = registry.leases_map().lock() {
                    guard.remove(&token);
                }
                serde_json::json!({"ok": true})
            }
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}),
        };
        let _ = writeln!(stdout, "{resp}");
        let _ = stdout.flush();
    }
    stop.store(true, Ordering::Relaxed);
    let _ = accept_thread.join();
    let _ = fs::remove_file(endpoint);
    Ok(())
}

/// Serve one static host directory over a private Unix socket (Unix parity with Windows).
pub(crate) fn serve_workspace_io(
    endpoint: &Path,
    root: Option<PathBuf>,
    read_only: bool,
    read_only_files: Vec<String>,
) -> Result<()> {
    let root = root.context("--root required")?;
    let parent = endpoint.parent().context("private endpoint directory required")?;
    let endpoint_scope = tools::PathSandbox::open_existing(parent, true)?;
    let sandbox = tools::PathSandbox::open_existing(&root, read_only)?;
    ensure!(
        !sandbox.overlaps(&endpoint_scope)?,
        "workspace and transport directory overlap"
    );
    let token = std::env::var("KRUN_VM_WORKSPACE_TOKEN").context("workspace lease unavailable")?;
    ensure!(token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()), "invalid workspace token");
    let listener = bind_private_unix_socket(endpoint)?;
    println!("KRUN_WORKSPACE_IO_READY");
    let _ = std::io::stdout().flush();
    let (stream, _) = listener.accept()?;
    tune_unix_stream_buffers(&stream);
    let mut writer = stream.try_clone()?;
    writer.write_all(b"krun.workspace-io.v1\n")?;
    let mut input = std::io::BufReader::with_capacity(1024 * 1024 + 64, stream);
    let mut presented = Vec::new();
    (&mut input).take(65).read_until(b'\n', &mut presented)?;
    ensure!(
        presented.len() == 65 && presented.last() == Some(&b'\n') && &presented[..64] == token.as_bytes(),
        "workspace lease rejected"
    );
    let async_writer = AsyncUnixWriter::new(writer);
    tools::serve_workspace_io(vec![(sandbox, read_only_files)], false, input, async_writer)?;
    let _ = fs::remove_file(endpoint);
    Ok(())
}

/// Bind a private `0o600` AF_UNIX socket, atomically replacing any dead stale socket so Linux
/// ext4 cannot immediately recycle the old inode number before the new socket is allocated.
fn bind_private_unix_socket(endpoint: &Path) -> Result<UnixListener> {
    use std::os::unix::ffi::OsStrExt;
    if endpoint.exists() {
        ensure!(
            UnixStream::connect(endpoint).is_err(),
            "endpoint already in use: {}",
            endpoint.display()
        );
    }
    if let Some(parent) = endpoint.parent() {
        let mut rnd = [0u8; 4];
        let _ = getrandom::fill(&mut rnd);
        let tmp = parent.join(format!(
            ".k-{}-{:02x}{:02x}{:02x}{:02x}.s",
            std::process::id(),
            rnd[0],
            rnd[1],
            rnd[2],
            rnd[3]
        ));
        if tmp.as_os_str().as_bytes().len() < 96 {
            let listener = UnixListener::bind(&tmp)
                .with_context(|| format!("bind {}", tmp.display()))?;
            if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .and_then(|()| fs::rename(&tmp, endpoint))
            {
                let _ = fs::remove_file(&tmp);
                return Err(err).with_context(|| format!("publish {}", endpoint.display()));
            }
            return Ok(listener);
        }
    }
    if endpoint.exists() {
        let _ = fs::remove_file(endpoint);
    }
    let listener = UnixListener::bind(endpoint)
        .with_context(|| format!("bind {}", endpoint.display()))?;
    fs::set_permissions(endpoint, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

pub(crate) fn tune_unix_stream_buffers(stream: &UnixStream) {
    let fd = stream.as_raw_fd();
    #[cfg(target_os = "linux")]
    let opt_groups: [&[libc::c_int]; 2] = [
        &[libc::SO_SNDBUFFORCE, libc::SO_SNDBUF],
        &[libc::SO_RCVBUFFORCE, libc::SO_RCVBUF],
    ];
    #[cfg(not(target_os = "linux"))]
    let opt_groups: [&[libc::c_int]; 2] = [&[libc::SO_SNDBUF], &[libc::SO_RCVBUF]];

    for opts in opt_groups {
        'group: for &opt in opts {
            for sz in [
                4 * 1024 * 1024_i32,
                2 * 1024 * 1024_i32,
                1024 * 1024_i32,
                512 * 1024_i32,
            ] {
                if unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        (&raw const sz).cast(),
                        std::mem::size_of_val(&sz) as libc::socklen_t,
                    )
                } == 0
                {
                    break 'group;
                }
            }
        }
    }
}

pub(crate) fn query_unix_sndbuf(stream: &UnixStream) -> usize {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of_val(&val) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    if rc == 0 && val > 0 {
        val as usize
    } else {
        0
    }
}

struct OwnedFdGuard(libc::c_int);
impl Drop for OwnedFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

fn now_unix_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

fn run_unix_stdio_bridge(
    mut stream: UnixStream,
    send_broker_shutdown_on_eof: bool,
    mut port_forwarder: Option<net_nat::BrokerPortForwarder>,
    inline_wsio: Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>>,
) -> Result<()> {
    let mut wake_fds = [-1 as libc::c_int; 2];
    ensure!(unsafe { libc::pipe(wake_fds.as_mut_ptr()) } == 0, "pipe() for stdio bridge failed");
    let wake_rd = OwnedFdGuard(wake_fds[0]);
    let wake_wr = OwnedFdGuard(wake_fds[1]);
    let mut writer = stream.try_clone()?;
    let eof_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let eof_writer = std::sync::Arc::clone(&eof_flag);
    let (local_tx, local_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    let in_handle = thread::spawn(move || {
        let _wake_wr_guard = wake_wr;
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 64 * 1024];
        let mut filter = inline_wsio.map(crate::inline_wsio::InlineFrameFilter::new);
        let mut out_to_guest = Vec::new();
        let mut local_replies = Vec::new();
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    if send_broker_shutdown_on_eof {
                        let msg = br#"{"id":"__eof__","op":"shutdown"}"#;
                        let mut frame = Vec::with_capacity(4 + msg.len());
                        frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
                        frame.extend_from_slice(msg);
                        let _ = writer.write_all(&frame);
                        let _ = writer.flush();
                        eof_writer.store(true, std::sync::atomic::Ordering::Release);
                    } else {
                        let _ = writer.shutdown(std::net::Shutdown::Write);
                    }
                    let b = 1u8;
                    unsafe {
                        let _ = libc::write(_wake_wr_guard.0, (&raw const b).cast(), 1);
                    }
                    break;
                }
                Ok(n) => {
                    if let Some(ref mut f) = filter {
                        out_to_guest.clear();
                        local_replies.clear();
                        f.feed(&buf[..n], &mut out_to_guest, &mut local_replies);
                        if !out_to_guest.is_empty() && writer.write_all(&out_to_guest).is_err() {
                            break;
                        }
                        if !local_replies.is_empty() {
                            for reply in local_replies.drain(..) {
                                let _ = local_tx.send(reply);
                            }
                            let b = 2u8;
                            unsafe {
                                let _ = libc::write(_wake_wr_guard.0, (&raw const b).cast(), 1);
                            }
                        }
                    } else if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
    let mut stdout = std::io::stdout().lock();
    let mut buf = vec![0u8; 64 * 1024];
    let mut eof_tail: Vec<u8> = Vec::with_capacity(16);
    let mut eof_deadline: Option<Instant> = None;
    let stream_fd = stream.as_raw_fd();
    let wake_rd_fd = wake_rd.0;
    let mut wake_active = true;
    loop {
        while let Ok(reply) = local_rx.try_recv() {
            if stdout.write_all(&reply).is_err() || stdout.flush().is_err() {
                break;
            }
        }
        if eof_deadline.is_none() && eof_flag.load(std::sync::atomic::Ordering::Acquire) {
            eof_deadline = Some(Instant::now() + Duration::from_millis(600));
        }
        let timeout_ms: libc::c_int = if let Some(dl) = eof_deadline {
            let rem = dl.saturating_duration_since(Instant::now()).as_millis();
            if rem == 0 {
                break;
            }
            rem.min(i32::MAX as u128) as libc::c_int
        } else {
            -1
        };
        let mut fds = [
            libc::pollfd {
                fd: stream_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if wake_active { wake_rd_fd } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if rc == 0 {
            if eof_deadline.is_some() {
                break;
            }
            continue;
        }
        if (fds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            let mut drain = [0u8; 16];
            let got = unsafe { libc::read(wake_rd_fd, drain.as_mut_ptr().cast(), drain.len()) };
            while let Ok(reply) = local_rx.try_recv() {
                if stdout.write_all(&reply).is_err() || stdout.flush().is_err() {
                    break;
                }
            }
            if got <= 0 || eof_flag.load(std::sync::atomic::Ordering::Acquire) {
                wake_active = false;
                if eof_deadline.is_none() && eof_flag.load(std::sync::atomic::Ordering::Acquire) {
                    eof_deadline = Some(Instant::now() + Duration::from_millis(600));
                }
            }
        }
        if (fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Some(ref mut fwd) = port_forwarder {
                        fwd.feed(&buf[..n]);
                    }
                    if stdout.write_all(&buf[..n]).is_err() || stdout.flush().is_err() {
                        break;
                    }
                    if send_broker_shutdown_on_eof && eof_flag.load(std::sync::atomic::Ordering::Acquire) {
                        const NEEDLE: &[u8] = b"\"__eof__\"";
                        let mut matched = buf[..n].windows(NEEDLE.len()).any(|w| w == NEEDLE);
                        if !matched && !eof_tail.is_empty() {
                            let take = n.min(NEEDLE.len() - 1);
                            let mut combined = Vec::with_capacity(eof_tail.len() + take);
                            combined.extend_from_slice(&eof_tail);
                            combined.extend_from_slice(&buf[..take]);
                            matched = combined.windows(NEEDLE.len()).any(|w| w == NEEDLE);
                        }
                        if matched {
                            break;
                        }
                        eof_tail.clear();
                        let keep = n.min(NEEDLE.len() - 1);
                        eof_tail.extend_from_slice(&buf[n - keep..n]);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    drop(port_forwarder);
    if send_broker_shutdown_on_eof {
        let _ = in_handle.join();
    }
    Ok(())
}

fn open_broker_stream(sock_path: &Path) -> Result<UnixStream> {
    let mut stream = UnixStream::connect(sock_path)?;
    tune_unix_stream_buffers(&stream);
    send_request(
        &mut stream,
        &protocol::Request::OpenBroker {
            sync_epoch_ms: now_unix_ms(),
        },
    )?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open private guest broker channel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest broker channel was not admitted"
    );
    Ok(stream)
}

/// Open a persistent multiplexed Warm Execution Pool broker channel over stdin/stdout.
pub(crate) fn connect_broker(m: &Machine) -> Result<()> {
    ensure!(m.started && running(m)?, "native VM is not running");
    let sock_path = socket_path(m)?;
    let stream = open_broker_stream(&sock_path)?;
    run_unix_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(sock_path)),
        None,
    )
}

/// Fused cold-boot + broker connect: boots the VMM if needed and uses `OpenBroker`
/// directly as the readiness handshake (1 vsock connection, 1 `save_machine`).
pub(crate) fn start_and_connect_broker(m: &mut Machine) -> Result<()> {
    let sock_path = {
        let _lock = machine_lock(m)?;
        *m = load_machine(&m.name)?;
        if running(m)? {
            socket_path(m)?
        } else {
            let mut child = launch_native_vmm(m)?;
            let deadline = Instant::now() + Duration::from_secs(20);
            let sock = socket_path(m)?;
            let stream = loop {
                if sock.exists()
                    && let Ok(s) = open_broker_stream(&sock)
                {
                    break s;
                }
                if let Some(status) = child.try_wait()? {
                    m.native.as_mut().unwrap().pid = None;
                    m.started = false;
                    save_machine(m)?;
                    bail!(
                        "native VMM exited ({status}); see {}/boot.log",
                        machine_dir(&m.name).display()
                    );
                }
                if Instant::now() >= deadline {
                    child.kill()?;
                    child.wait()?;
                    m.native.as_mut().unwrap().pid = None;
                    m.started = false;
                    save_machine(m)?;
                    bail!("native guest readiness timeout; see boot.log");
                }
                thread::sleep(Duration::from_micros(500));
            };
            drop(_lock);
            return run_unix_stdio_bridge(
                stream,
                true,
                Some(net_nat::BrokerPortForwarder::new(sock)),
                None,
            );
        }
    };
    let stream = open_broker_stream(&sock_path)?;
    run_unix_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(sock_path)),
        None,
    )
}

/// Single-process fused `create` + optional in-process dynamic workspace-io + `start` + `broker`.
/// Eliminates separate `native-workspace-io` and `machine create` CLI spawns, uses zero-copy
/// read-only rootfs templates with guest `overlayfs` when `ephemeral` is set, and runs the
/// Linux KVM VMM in-process on an OS thread (zero child process spawn) for `--ephemeral`.
pub(crate) fn create_start_and_connect_broker(
    m: &mut Machine,
    host_tools_endpoint: Option<&str>,
    egress_proxy_endpoint: Option<&str>,
    inline_workspace_io: bool,
    ephemeral: bool,
) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::Ordering;

    let t0 = Instant::now();
    let mut inline_wsio_dir: Option<PathBuf> = None;
    let mut inline_registry: Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>> = None;

    let effective_tools_owned: Option<String> = if inline_workspace_io {
        let mut rnd = [0u8; 6];
        getrandom::fill(&mut rnd).map_err(|e| anyhow::anyhow!("wsio socket rand: {e}"))?;
        let hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_base = Path::new("/tmp").canonicalize()?;
        let ep_dir = tmp_base.join(format!("kw-{}-{hex}", unsafe { libc::geteuid() }));
        fs::DirBuilder::new().mode(0o700).create(&ep_dir)?;
        let ep_sock = ep_dir.join("w.sock");
        let ep_scope = tools::PathSandbox::open_existing(&ep_dir, true)?;
        let registry = std::sync::Arc::new(crate::inline_wsio::InlineLeaseRegistry::new(ep_scope));
        let listener = bind_private_unix_socket(&ep_sock)?;
        let _accept_h = spawn_unix_wsio_accept_thread(listener, std::sync::Arc::clone(&registry))?;
        inline_wsio_dir = Some(ep_dir);
        inline_registry = Some(registry);
        Some(ep_sock.to_string_lossy().into_owned())
    } else {
        host_tools_endpoint.map(str::to_owned)
    };

    let cleanup_wsio = |reg: &Option<std::sync::Arc<crate::inline_wsio::InlineLeaseRegistry>>,
                        dir: &Option<PathBuf>| {
        if let Some(r) = reg {
            r.stop_flag().store(true, Ordering::Relaxed);
        }
        if let Some(d) = dir {
            let _ = fs::remove_dir_all(d);
        }
    };

    let root_overlay = ephemeral
        || matches!(
            std::env::var("KRUN_VM_ROOTFS_OVERLAY").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        );

    // On Linux ephemeral boots, verify & dlopen libkrunfw/libkrun in parallel with `prepare_inner`
    // (which hashes rootfs.tar.gz + bin/krun-guest), preserving 100% SHA-256 verification while
    // eliminating the sequential 8-10 ms verify+dlopen phase before krun_start_enter.
    #[cfg(target_os = "linux")]
    let preload_handle = if ephemeral {
        runtime_dir().ok().map(|rt| {
            thread::Builder::new()
                .name("krun-preload".into())
                .stack_size(512 * 1024)
                .spawn(move || verify_and_load_krun_libs(&rt, false))
        })
    } else {
        None
    };

    let created = (|| -> Result<()> {
        if crate::machine_path(&m.name).exists() {
            if ephemeral {
                let mut old = load_machine(&m.name)?;
                let _ = delete(&mut old, true);
            } else {
                bail!("machine already exists");
            }
        }
        prepare_inner(
            m,
            effective_tools_owned.as_deref(),
            false,
            None,
            None,
            root_overlay,
        )?;
        if let Some(ep) = egress_proxy_endpoint
            && let Some(ref mut nc) = m.native
        {
            nc.egress_proxy_endpoint = Some(ep.to_owned());
        }
        save_machine(m)
    })();
    boot_trace(t0, "fused: prepare+save done");
    if let Err(err) = created {
        cleanup_wsio(&inline_registry, &inline_wsio_dir);
        return Err(err);
    }

    #[cfg(target_os = "linux")]
    if ephemeral {
        // On Linux KVM, run libkrun in-process on a background thread (zero child process spawn).
        prepare_socket_directory(m)?;
        let sock = socket_path(m)?;
        let _ = fs::remove_file(&sock);
        let m_clone = m.clone();
        let inst = config(m)?.instance.clone();
        let boot_failed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let boot_err = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
        let bf = std::sync::Arc::clone(&boot_failed);
        let be = std::sync::Arc::clone(&boot_err);
        let preloaded = preload_handle
            .and_then(|res| res.ok())
            .and_then(|h| h.join().ok())
            .and_then(|res| res.ok());
        thread::Builder::new()
            .name("krun-vmm".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                if let Err(err) = boot_inner(&m_clone, &inst, preloaded) {
                    if let Ok(mut g) = be.lock() {
                        *g = Some(format!("{err:#}"));
                    }
                    bf.store(true, Ordering::Release);
                }
            })?;
        let deadline = Instant::now() + Duration::from_secs(20);
        let stream = loop {
            if sock.exists()
                && let Ok(s) = open_broker_stream(&sock)
            {
                break s;
            }
            if boot_failed.load(Ordering::Acquire) {
                let msg = boot_err
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "in-process KVM VMM failed".into());
                cleanup_wsio(&inline_registry, &inline_wsio_dir);
                let _ = fs::remove_dir_all(machine_dir(&m.name));
                bail!("native VMM exited: {msg}");
            }
            if Instant::now() >= deadline {
                cleanup_wsio(&inline_registry, &inline_wsio_dir);
                let _ = fs::remove_dir_all(machine_dir(&m.name));
                bail!("native guest readiness timeout");
            }
            thread::sleep(Duration::from_micros(500));
        };
        let bridge_res = run_unix_stdio_bridge(
            stream,
            true,
            Some(net_nat::BrokerPortForwarder::new(sock)),
            inline_registry.clone(),
        );
        cleanup_wsio(&inline_registry, &inline_wsio_dir);
        let _ = reclaim_instance_sockets(m);
        if let Ok(sd) = socket_dir(m)
            && sd != machine_dir(&m.name)
        {
            let _ = fs::remove_dir(&sd);
        }
        let _ = fs::remove_dir_all(machine_dir(&m.name));
        if let Err(err) = bridge_res {
            eprintln!("{err:#}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    // macOS (Seatbelt-confined child VMM) or non-ephemeral Linux: launch child VMM.
    let mut child = match launch_native_vmm(m) {
        Ok(c) => c,
        Err(err) => {
            cleanup_wsio(&inline_registry, &inline_wsio_dir);
            if ephemeral {
                let _ = fs::remove_dir_all(machine_dir(&m.name));
            }
            return Err(err);
        }
    };
    boot_trace(t0, "fused: launch_native_vmm done");
    let deadline = Instant::now() + Duration::from_secs(20);
    let sock = socket_path(m)?;
    let stream_res = loop {
        if sock.exists()
            && let Ok(s) = open_broker_stream(&sock)
        {
            boot_trace(t0, "fused: open_broker_stream ok");
            break Ok(s);
        }
        if let Some(status) = child.try_wait()? {
            m.native.as_mut().unwrap().pid = None;
            m.started = false;
            let _ = save_machine(m);
            let dir = machine_dir(&m.name);
            let detail = ["boot.log", "serial.log"]
                .into_iter()
                .filter_map(|f| fs::read_to_string(dir.join(f)).ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            break Err(anyhow::anyhow!(
                "native VMM exited ({status}){}",
                if detail.is_empty() {
                    format!("; see {}/boot.log", dir.display())
                } else {
                    format!(": {detail}")
                }
            ));
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            m.native.as_mut().unwrap().pid = None;
            m.started = false;
            let _ = save_machine(m);
            break Err(anyhow::anyhow!("native guest readiness timeout; see boot.log"));
        }
        thread::sleep(Duration::from_micros(500));
    };
    let stream = match stream_res {
        Ok(s) => s,
        Err(err) => {
            cleanup_wsio(&inline_registry, &inline_wsio_dir);
            if ephemeral {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reclaim_instance_sockets(m);
                let _ = fs::remove_dir_all(machine_dir(&m.name));
            }
            return Err(err);
        }
    };
    let bridge_res = run_unix_stdio_bridge(
        stream,
        true,
        Some(net_nat::BrokerPortForwarder::new(sock)),
        inline_registry.clone(),
    );
    cleanup_wsio(&inline_registry, &inline_wsio_dir);
    if ephemeral {
        // Ephemeral teardown: broker already acknowledged shutdown and all host workspace I/O
        // is flushed; terminate the ephemeral VMM child immediately instead of waiting on SIGTERM.
        let _ = child.kill();
        let _ = child.wait();
        let _ = reclaim_instance_sockets(m);
        if let Ok(sd) = socket_dir(m)
            && sd != machine_dir(&m.name)
        {
            let _ = fs::remove_dir(&sd);
        }
        let _ = fs::remove_dir_all(machine_dir(&m.name));
    }
    bridge_res
}

/// Forward stdin/stdout over private `vsock:4050` to a guest loopback TCP port.
pub(crate) fn connect_guest_port(m: &Machine, guest_port: u16) -> Result<()> {
    ensure!(m.started && running(m)?, "native VM is not running");
    ensure!(guest_port > 0, "guest_port must be non-zero");
    let mut stream = UnixStream::connect(socket_path(m)?)?;
    send_request(&mut stream, &protocol::Request::OpenReverseTunnel { guest_port })?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open guest reverse preview tunnel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest reverse preview tunnel was not admitted"
    );
    run_unix_stdio_bridge(stream, false, None, None)
}

type VerifiedKrunLibs = (String, libloading::os::unix::Library, libloading::Library);

fn verify_and_load_krun_libs(runtime_root: &Path, verify_guest: bool) -> Result<VerifiedKrunLibs> {
    let runtime_root = runtime_root.canonicalize().unwrap_or_else(|_| runtime_root.to_path_buf());
    let raw_bundle = fs::read(runtime_root.join("bundle.json"))?;
    let bundle_sha = FastSha256::digest_hex(&raw_bundle);
    let bundle: Bundle = serde_json::from_slice(&raw_bundle)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    let verify_one = |name: &str| -> Result<PathBuf> {
        let expected = bundle
            .files
            .get(name)
            .with_context(|| format!("native runtime asset digest missing: {name}"))?;
        let file = runtime_root.join(name).canonicalize()?;
        ensure!(
            file.starts_with(&runtime_root),
            "native runtime asset escapes bundle"
        );
        verify_file_fast(
            &file,
            expected,
            bundle.file_chunks.get(name).map(Vec::as_slice),
            bundle.chunk_bytes,
        )
        .with_context(|| format!("native runtime asset digest mismatch: {name}"))?;
        Ok(file)
    };
    let (fw, lib) = thread::scope(|scope| -> Result<_> {
        let fw_h = scope.spawn(|| -> Result<libloading::os::unix::Library> {
            let fw_path = verify_one(LIBKRUNFW_REL)?;
            let fw = unsafe {
                libloading::os::unix::Library::open(
                    Some(fw_path),
                    libloading::os::unix::RTLD_NOW | libloading::os::unix::RTLD_GLOBAL,
                )
            }?;
            Ok(fw)
        });
        let guest_h = if verify_guest {
            Some(scope.spawn(|| verify_one("bin/krun-guest")))
        } else {
            None
        };
        let krun_path = verify_one(LIBKRUN_REL)?;
        if let Some(h) = guest_h {
            h.join()
                .map_err(|_| anyhow::anyhow!("guest verification thread panicked"))??;
        }
        let fw = fw_h
            .join()
            .map_err(|_| anyhow::anyhow!("firmware verification thread panicked"))??;
        let lib = unsafe { libloading::Library::new(krun_path) }?;
        Ok((fw, lib))
    })?;
    Ok((bundle_sha, fw, lib))
}

pub(crate) fn boot(m: &Machine, instance: &str) -> Result<()> {
    boot_inner(m, instance, None)
}

fn boot_inner(m: &Machine, instance: &str, preloaded: Option<VerifiedKrunLibs>) -> Result<()> {
    let t0 = Instant::now();
    ensure!(
        config(m)?.instance == instance,
        "native VM instance mismatch"
    );
    let runtime = Path::new(&config(m)?.runtime_dir);
    let (_firmware, library) = match preloaded {
        Some((sha, fw, lib)) if sha == config(m)?.bundle_sha256 => (fw, lib),
        _ => {
            let (sha, fw, lib) = verify_and_load_krun_libs(runtime, true)?;
            ensure!(
                sha == config(m)?.bundle_sha256,
                "native bundle changed before VM entry"
            );
            (fw, lib)
        }
    };
    boot_trace(t0, "boot: verify+dlopen done");
    macro_rules! api {
        ($name:literal, $type:ty) => {
            *unsafe { library.get::<$type>(concat!($name, "\0").as_bytes()) }
                .with_context(|| format!("libkrun ABI missing {}", $name))?
        };
    }
    let create = api!("krun_create_ctx", unsafe extern "C" fn() -> i32);
    let set_vm = api!(
        "krun_set_vm_config",
        unsafe extern "C" fn(u32, u8, u32) -> i32
    );
    let add_fs = api!(
        "krun_add_virtiofs3",
        unsafe extern "C" fn(
            u32,
            *const std::ffi::c_char,
            *const std::ffi::c_char,
            u64,
            bool,
        ) -> i32
    );
    let add_disk = api!(
        "krun_add_disk",
        unsafe extern "C" fn(u32, *const std::ffi::c_char, *const std::ffi::c_char, bool) -> i32
    );
    let disable_vsock = api!(
        "krun_disable_implicit_vsock",
        unsafe extern "C" fn(u32) -> i32
    );
    let add_vsock = api!("krun_add_vsock", unsafe extern "C" fn(u32, u32) -> i32);
    let add_port = api!(
        "krun_add_vsock_port2",
        unsafe extern "C" fn(u32, u32, *const std::ffi::c_char, bool) -> i32
    );
    let set_exec = api!(
        "krun_set_exec",
        unsafe extern "C" fn(
            u32,
            *const std::ffi::c_char,
            *const *const std::ffi::c_char,
            *const *const std::ffi::c_char,
        ) -> i32
    );
    let console = api!(
        "krun_set_console_output",
        unsafe extern "C" fn(u32, *const std::ffi::c_char) -> i32
    );
    let enter = api!("krun_start_enter", unsafe extern "C" fn(u32) -> i32);
    #[cfg(target_os = "linux")]
    fn advise_guest_ram_hugepages(maps_file: &mut File, min_bytes: usize, buf: &mut Vec<u8>) -> bool {
        use std::io::{Read as _, Seek as _, SeekFrom};
        if maps_file.seek(SeekFrom::Start(0)).is_err() {
            return false;
        }
        buf.clear();
        if maps_file.read_to_end(buf).is_err() {
            return false;
        }
        let Ok(maps) = std::str::from_utf8(buf) else {
            return false;
        };
        let mut advised = false;
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else { continue };
            let Some(perms) = parts.next() else { continue };
            if perms != "rw-p" {
                continue;
            }
            let _offset = parts.next();
            let _dev = parts.next();
            let _inode = parts.next();
            if parts.next().is_some() {
                continue;
            }
            let Some((s_hex, e_hex)) = range.split_once('-') else { continue };
            let (Ok(start), Ok(end)) = (usize::from_str_radix(s_hex, 16), usize::from_str_radix(e_hex, 16)) else {
                continue;
            };
            let len = end.saturating_sub(start);
            if len >= min_bytes {
                // SAFETY: `start..end` is a live anonymous `rw-p` VMA in our own address space;
                // `MADV_HUGEPAGE` is a pure advisory hint that reduces KVM Stage-2 faults by 512x.
                unsafe {
                    let _ = libc::madvise(start as *mut libc::c_void, len, libc::MADV_HUGEPAGE);
                }
                advised = true;
            }
        }
        advised
    }
    let check = |code: i32| -> Result<u32> {
        ensure!(
            code >= 0,
            "libkrun failed: {}",
            std::io::Error::from_raw_os_error(-code)
        );
        Ok(code as u32)
    };
    let ctx = check(unsafe { create() })?;
    check(unsafe { set_vm(ctx, config(m)?.cpus, config(m)?.memory_mib) })?;
    let (root_path, root_read_only) = match &config(m)?.root_overlay_template {
        Some(tmpl) => (PathBuf::from(tmpl).canonicalize()?, true),
        None => (machine_dir(&m.name).join("rootfs").canonicalize()?, false),
    };
    let root = CString::new(root_path.to_string_lossy().as_bytes())?;
    check(unsafe { add_fs(ctx, c"/dev/root".as_ptr(), root.as_ptr(), 0, root_read_only) })?;
    let mut mounts = Vec::new();
    for (index, volume) in m.volumes.iter().enumerate() {
        let tag = CString::new(format!("krun{index}"))?;
        let host = CString::new(volume.host.as_str())?;
        check(unsafe { add_fs(ctx, tag.as_ptr(), host.as_ptr(), 0, volume.read_only) })?;
        mounts.push(protocol::Mount {
            tag: format!("krun{index}"),
            guest: volume.guest.clone(),
            read_only: volume.read_only,
        });
    }
    // Hold exclusive writer locks on opaque private & persistent root-upper images until VM exit.
    let _private_writer = match &m.private_block {
        Some(volume) => Some(lock_private_block(volume)?),
        None => None,
    };
    let _root_upper_lock = match &config(m)?.root_upper_ext4 {
        Some(path) => Some(lock_ext4_exclusive(Path::new(path), "persistent root-upper.ext4")?),
        None => None,
    };
    let mut block_mounts = Vec::new();
    let mut disk_paths = Vec::new();
    let mut root_block_uuid_hex: Option<String> = None;
    let mut root_upper_uuid_hex: Option<String> = None;
    if let Some(root_ext4) = &config(m)?.root_ext4_template {
        ensure!(
            Path::new(root_ext4).is_file(),
            "cached rootfs.ext4 missing: {root_ext4}"
        );
        let uuid = protocol::read_ext4_uuid(&mut File::open(root_ext4)?)
            .context("read cached rootfs.ext4 UUID")?;
        let block_id = CString::new("krun-root")?;
        let disk = CString::new(root_ext4.as_str())?;
        check(unsafe { add_disk(ctx, block_id.as_ptr(), disk.as_ptr(), true) })?;
        disk_paths.push(block_id);
        disk_paths.push(disk);
        root_block_uuid_hex = Some(format_uuid_hex(uuid));
    }
    if let Some(upper_ext4) = &config(m)?.root_upper_ext4 {
        ensure!(
            Path::new(upper_ext4).is_file(),
            "persistent root-upper.ext4 missing: {upper_ext4}"
        );
        let uuid = protocol::read_ext4_uuid(&mut File::open(upper_ext4)?)
            .context("read persistent root-upper.ext4 UUID")?;
        let block_id = CString::new("krun-upper")?;
        let disk = CString::new(upper_ext4.as_str())?;
        check(unsafe { add_disk(ctx, block_id.as_ptr(), disk.as_ptr(), false) })?;
        disk_paths.push(block_id);
        disk_paths.push(disk);
        root_upper_uuid_hex = Some(format_uuid_hex(uuid));
    }
    if let Some(volume) = &m.private_block {
        ensure!(
            Path::new(&volume.image).is_file(),
            "private block image missing"
        );
        let block_id = CString::new(volume.block_id.as_str())?;
        let disk = CString::new(volume.image.as_str())?;
        check(unsafe { add_disk(ctx, block_id.as_ptr(), disk.as_ptr(), false) })?;
        disk_paths.push(block_id);
        disk_paths.push(disk);
        block_mounts.push(protocol::BlockMount {
            block_id: volume.block_id.clone(),
            guest: volume.guest.clone(),
            fstype: volume.fstype.clone(),
            read_only: false,
            ext4_uuid: None,
        });
    }
    for extra in &m.extra_blocks {
        ensure!(
            Path::new(&extra.image).is_file(),
            "extra block image missing: {}",
            extra.image
        );
        let block_id = CString::new(extra.block_id.as_str())?;
        let disk = CString::new(extra.image.as_str())?;
        let ext4_uuid = if extra.fstype == "ext4" {
            File::open(&extra.image)
                .ok()
                .and_then(|mut f| protocol::read_ext4_uuid(&mut f).ok())
        } else {
            None
        };
        check(unsafe { add_disk(ctx, block_id.as_ptr(), disk.as_ptr(), extra.read_only) })?;
        disk_paths.push(block_id);
        disk_paths.push(disk);
        block_mounts.push(protocol::BlockMount {
            block_id: extra.block_id.clone(),
            guest: extra.guest.clone(),
            fstype: extra.fstype.clone(),
            read_only: extra.read_only,
            ext4_uuid,
        });
    }
    let _disk_paths = disk_paths;
    if m.network {
        let add_net = api!(
            "krun_add_net_unixstream",
            unsafe extern "C" fn(u32, *const c_char, libc::c_int, *const u8, u32, u32) -> i32
        );
        let (nat_stream, vm_stream) = UnixStream::pair().context("create virtio-net socketpair")?;
        tune_unix_stream_buffers(&nat_stream);
        tune_unix_stream_buffers(&vm_stream);
        let policy = net_nat::EgressPolicy {
            block_private: m.block_private,
            allow_domains: m.egress_allow_domains.clone(),
            deny_domains: m.egress_deny_domains.clone(),
            audit_path: Some(machine_dir(&m.name).join("net-audit.json")),
        };
        thread::spawn(move || net_nat::serve_unix(nat_stream, policy));
        let vm_fd = vm_stream.into_raw_fd();
        check(unsafe {
            add_net(
                ctx,
                std::ptr::null(),
                vm_fd,
                net_nat::GUEST_MAC.as_ptr(),
                net_nat::VIRTIO_NET_FEATURES,
                0,
            )
        })
        .context("attach virtio-net unixstream")?;
    }
    check(unsafe { disable_vsock(ctx) })?;
    check(unsafe { add_vsock(ctx, 0) })?;
    let sock = CString::new(socket_path(m)?.to_string_lossy().as_bytes())?;
    check(unsafe { add_port(ctx, protocol::PORT, sock.as_ptr(), true) })?;
    if let Some(channel) = &config(m)?.host_tools {
        validate_tools_channel(channel)?;
        let endpoint = CString::new(channel.endpoint.as_str())?;
        check(unsafe { add_port(ctx, protocol::HOST_TOOLS_PORT, endpoint.as_ptr(), false) })?;
    }
    let mut egress_proxy_cpath: Option<CString> = None;
    if let Some(proxy_ep) = &config(m)?.egress_proxy_endpoint {
        let resolve_loopback_port = |spec: &str| -> Option<u16> {
            spec.trim()
                .strip_prefix("127.0.0.1:")
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|p| *p > 0)
        };
        let relay_path = if let Some(addr_file) = proxy_ep.strip_prefix('@') {
            let addr_path = PathBuf::from(addr_file);
            let p = socket_dir(m)?.join("egress-proxy.sock");
            let _ = fs::remove_file(&p);
            let listener = UnixListener::bind(&p)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
            thread::spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(client) = incoming else { break };
                    let port = fs::read_to_string(&addr_path)
                        .ok()
                        .and_then(|raw| resolve_loopback_port(&raw));
                    let Some(port) = port else {
                        drop(client);
                        continue;
                    };
                    thread::spawn(move || {
                        if let Ok(upstream) = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)) {
                            bridge_unix_and_tcp(client, upstream);
                        }
                    });
                }
            });
            p
        } else if let Some(port) = resolve_loopback_port(proxy_ep) {
            let p = socket_dir(m)?.join("egress-proxy.sock");
            let _ = fs::remove_file(&p);
            let listener = UnixListener::bind(&p)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
            thread::spawn(move || {
                for incoming in listener.incoming() {
                    let Ok(client) = incoming else { break };
                    thread::spawn(move || {
                        if let Ok(upstream) = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)) {
                            bridge_unix_and_tcp(client, upstream);
                        }
                    });
                }
            });
            p
        } else {
            PathBuf::from(proxy_ep)
        };
        let c_ep = CString::new(relay_path.to_string_lossy().as_bytes())?;
        check(unsafe { add_port(ctx, protocol::HOST_EGRESS_PROXY_PORT, c_ep.as_ptr(), false) })?;
        egress_proxy_cpath = Some(c_ep);
    }
    let _egress_proxy_cpath = egress_proxy_cpath;
    let mut ssh_agent_cpath: Option<CString> = None;
    if let Some(ssh_spec) = m.ssh_agent.as_deref() {
        let resolved = crate::ssh_agent::resolve_host_ssh_agent_endpoint(ssh_spec)?;
        let relay_path = socket_dir(m)?.join("ssh-agent.sock");
        let _ = fs::remove_file(&relay_path);
        let listener = UnixListener::bind(&relay_path)?;
        fs::set_permissions(&relay_path, fs::Permissions::from_mode(0o600))?;
        let machine_name = m.name.clone();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        thread::Builder::new()
            .name("krun-ssh-agent".into())
            .spawn(move || {
                use std::sync::atomic::Ordering;
                for incoming in listener.incoming() {
                    let Ok(mut client) = incoming else { break };
                    if !crate::ssh_agent::try_acquire_conn_slot(
                        &active,
                        crate::ssh_agent::MAX_SSH_AGENT_CONNS,
                    ) {
                        drop(client);
                        continue;
                    }
                    let ep = resolved.clone();
                    let name = machine_name.clone();
                    let slot = active.clone();
                    let launched = thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
                            let _ = client.set_write_timeout(Some(Duration::from_secs(30)));
                            let counters = crate::ssh_agent::bridge_ssh_agent_with_connector(
                                &mut client,
                                || crate::ssh_agent::connect_host_ssh_agent(&ep),
                            );
                            if counters.blocked_mutating > 0 || counters.protocol_errors > 0 {
                                crate::policy::emit_audit(
                                    "ssh_agent_filter",
                                    &name,
                                    "blocked",
                                    serde_json::json!({
                                        "allowed_list": counters.allowed_list,
                                        "allowed_sign": counters.allowed_sign,
                                        "blocked_mutating": counters.blocked_mutating,
                                        "protocol_errors": counters.protocol_errors,
                                    }),
                                );
                            }
                            slot.fetch_sub(1, Ordering::AcqRel);
                        });
                    if launched.is_err() {
                        active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })?;
        let c_ep = CString::new(relay_path.to_string_lossy().as_bytes())?;
        check(unsafe { add_port(ctx, protocol::HOST_SSH_AGENT_PORT, c_ep.as_ptr(), false) })?;
        ssh_agent_cpath = Some(c_ep);
    }
    let _ssh_agent_cpath = ssh_agent_cpath;
    // Keep CStrings alive until krun_start_enter returns (paths are borrowed by libkrun).
    let mut core_port_paths = Vec::new();
    if let Some((agent, broker)) = core_api_socket_paths(m)? {
        let agent_c = CString::new(agent.to_string_lossy().as_bytes())?;
        let broker_c = CString::new(broker.to_string_lossy().as_bytes())?;
        check(unsafe {
            add_port(
                ctx,
                protocol::CORE_AGENT_PORT,
                agent_c.as_ptr(),
                true,
            )
        })?;
        check(unsafe {
            add_port(
                ctx,
                protocol::CORE_BROKER_PORT,
                broker_c.as_ptr(),
                true,
            )
        })?;
        core_port_paths.push(agent_c);
        core_port_paths.push(broker_c);
    }
    let serial = CString::new(
        machine_dir(&m.name)
            .join("serial.log")
            .to_string_lossy()
            .as_bytes(),
    )?;
    check(unsafe { console(ctx, serial.as_ptr()) })?;
    let mut environment = vec![
        CString::new("PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")?,
        CString::new("HOME=/root")?,
        CString::new(format!(
            "KRUN_GUEST_MOUNTS={}",
            protocol::encode_guest_env_json(&serde_json::to_string(&mounts)?)
                .map_err(anyhow::Error::msg)?
        ))?,
        CString::new(format!(
            "KRUN_GUEST_BLOCK_MOUNTS={}",
            protocol::encode_guest_env_json(&serde_json::to_string(&block_mounts)?)
                .map_err(anyhow::Error::msg)?
        ))?,
    ];
    if config(m)?.root_overlay_template.is_some() {
        environment.push(CString::new("KRUN_GUEST_ROOT_OVERLAY=1")?);
    }
    if let Some(hex) = root_block_uuid_hex {
        environment.push(CString::new(format!("KRUN_GUEST_ROOT_BLOCK_UUID={hex}"))?);
    }
    if let Some(hex) = root_upper_uuid_hex {
        environment.push(CString::new(format!("KRUN_GUEST_ROOT_UPPER_UUID={hex}"))?);
    }
    if config(m)?.host_tools.is_some() {
        environment.push(CString::new("KRUN_GUEST_HOST_TOOLS=1")?);
        environment.push(CString::new("KRUN_GUEST_HOST_EXT=1")?);
    }
    if config(m)?.expose_core_api {
        environment.push(CString::new("KRUN_GUEST_CORE_API=1")?);
    }
    if config(m)?.egress_proxy_endpoint.is_some() {
        environment.push(CString::new("KRUN_GUEST_EGRESS_PROXY=1")?);
    }
    if m.ssh_agent.is_some() {
        environment.push(CString::new("KRUN_GUEST_SSH_AGENT=1")?);
    }
    let _core_port_paths = core_port_paths;
    let mut envp: Vec<_> = environment.iter().map(|value| value.as_ptr()).collect();
    envp.push(std::ptr::null());
    let argv = [std::ptr::null()];
    check(unsafe {
        set_exec(
            ctx,
            c"/usr/local/bin/krun-guest".as_ptr(),
            argv.as_ptr(),
            envp.as_ptr(),
        )
    })?;
    boot_trace(t0, "boot: calling krun_start_enter");
    #[cfg(target_os = "linux")]
    if let Ok(mut maps_file) = File::open("/proc/self/maps") {
        let target_bytes = (config(m)?.memory_mib as usize) * 1024 * 1024;
        let mut maps_buf = Vec::with_capacity(64 * 1024);
        if !advise_guest_ram_hugepages(&mut maps_file, target_bytes, &mut maps_buf) {
            let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let ready_c = std::sync::Arc::clone(&ready);
            if thread::Builder::new()
                .name("krun-thp-hint".into())
                .stack_size(64 * 1024)
                .spawn(move || {
                    ready_c.store(true, std::sync::atomic::Ordering::Release);
                    for i in 0..800 {
                        if advise_guest_ram_hugepages(&mut maps_file, target_bytes, &mut maps_buf) {
                            break;
                        }
                        if i < 200 {
                            thread::yield_now();
                        } else {
                            thread::sleep(Duration::from_micros(250));
                        }
                    }
                })
                .is_ok()
            {
                let wait_until = Instant::now() + Duration::from_millis(5);
                while !ready.load(std::sync::atomic::Ordering::Acquire)
                    && Instant::now() < wait_until
                {
                    thread::yield_now();
                }
            }
        }
    }
    check(unsafe { enter(ctx) }).context("enter native VM")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_reject_guest_root_and_system_overrides() {
        for path in ["/", "/proc/x", "/usr/bin", "/x/../etc", "relative", "/sys"] {
            assert!(!guest_path_allowed(path), "{path}");
        }
        for path in ["/workspace", "/krun-session", "/task/data"] {
            assert!(guest_path_allowed(path), "{path}");
        }
    }

    #[test]
    fn bundle_verification_rejects_tampered_assets_and_escaping_symlinks() {
        let root = std::env::temp_dir().join(format!(
            "krun-bundle-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("lib")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        let root = root.canonicalize().unwrap();
        let mut files = BTreeMap::new();
        for name in [
            LIBKRUN_REL,
            LIBKRUNFW_REL,
            "bin/krun-guest",
            "rootfs.tar.gz",
        ] {
            fs::write(root.join(name), b"pinned").unwrap();
            files.insert(name, hash_file(&root.join(name)).unwrap());
        }
        fs::write(
            root.join("bundle.json"),
            serde_json::to_vec(&serde_json::json!({
            "schema": "krun.native-runtime.v1", "files": files}))
            .unwrap(),
        )
        .unwrap();
        // Two successes must still re-hash assets (former BUNDLE_CACHE skipped this).
        assert!(verify_bundle(&root).is_ok());
        assert!(verify_bundle(&root).is_ok());
        // Same-length content tamper (6 bytes); manifest unchanged.
        const ORIGINAL: &[u8] = b"pinned";
        const TAMPER: &[u8] = b"tamper";
        assert_eq!(ORIGINAL.len(), TAMPER.len());
        fs::write(root.join("bin/krun-guest"), TAMPER).unwrap();
        assert!(verify_bundle(&root).is_err());
        fs::remove_file(root.join("bin/krun-guest")).unwrap();
        std::os::unix::fs::symlink("/dev/null", root.join("bin/krun-guest")).unwrap();
        assert!(verify_bundle(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tools_channel_pin_rejects_replaced_socket_even_on_inode_reuse() {
        let dir = PathBuf::from("/tmp").join(format!("krun-pin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let ep = dir.join("ws.sock");
        let l1 = bind_private_unix_socket(&ep).unwrap();
        let pinned = tools_channel(ep.to_str().unwrap()).unwrap();
        assert!(pinned.ctime_sec.is_some() && pinned.ctime_nsec.is_some());
        assert!(validate_tools_channel(&pinned).is_ok());
        // Simulate abrupt crash (listener closed, stale socket left on disk) + restart.
        drop(l1);
        let l2 = bind_private_unix_socket(&ep).unwrap();
        assert!(
            validate_tools_channel(&pinned).is_err(),
            "replaced AF_UNIX socket must fail pinned identity check"
        );
        // Replaced listener must still accept connections at the original endpoint path.
        let client = UnixStream::connect(&ep).unwrap();
        let (_accepted, _) = l2.accept().unwrap();
        drop(client);
        drop(l2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compute_root_ext4_size_respects_bounds_alignment_and_headroom() {
        assert_eq!(compute_root_ext4_size_bytes(0), ROOT_EXT4_MIN_BYTES);
        let typical = compute_root_ext4_size_bytes(160 * 1024 * 1024);
        assert!(typical >= 160 * 1024 * 1024 + ROOT_EXT4_HEADROOM_BYTES);
        assert_eq!(typical % ROOT_EXT4_ALIGN_BYTES, 0);
        assert_eq!(compute_root_ext4_size_bytes(u64::MAX), ROOT_EXT4_MAX_BYTES);
    }

    #[test]
    fn lock_ext4_exclusive_refuses_concurrent_and_recovers_after_release() {
        let path = std::env::temp_dir().join(format!(
            "krun-lock-ext4-test-{}-{}.img",
            std::process::id(),
            now_unix_ms().unwrap_or(0)
        ));
        fs::write(&path, b"ext4").unwrap();
        let holder = lock_ext4_exclusive(&path, "test ext4").unwrap();
        // Live concurrent writer must be strictly refused after bounded retry.
        let err = lock_ext4_exclusive(&path, "test ext4").unwrap_err();
        assert!(
            err.to_string().contains("writer already held"),
            "unexpected error: {err:#}"
        );
        // Transient teardown release within retry window must succeed cleanly.
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            drop(holder);
        });
        let reacquired = lock_ext4_exclusive(&path, "test ext4").unwrap();
        releaser.join().unwrap();
        drop(reacquired);
        wait_ext4_lock_released(&path, Instant::now() + Duration::from_millis(100));
        let _ = fs::remove_file(&path);
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Rule R8 (verification/bmc-rules.md): `compute_root_ext4_size_bytes` never overflows on
    /// arbitrary 64-bit directory byte totals, always stays within `[64 MiB, 4 GiB]`, is always
    /// 16 MiB-aligned, and guarantees >= 64 MiB headroom whenever unclipped.
    #[kani::proof]
    fn ext4_template_size_calc_sound() {
        let dir_bytes: u64 = kani::any();
        let sz = compute_root_ext4_size_bytes(dir_bytes);
        assert!(sz >= ROOT_EXT4_MIN_BYTES);
        assert!(sz <= ROOT_EXT4_MAX_BYTES);
        assert_eq!(sz % ROOT_EXT4_ALIGN_BYTES, 0);
        kani::cover!(dir_bytes == 0 && sz == ROOT_EXT4_MIN_BYTES, "empty root min bound");
        kani::cover!(sz > ROOT_EXT4_MIN_BYTES && sz < ROOT_EXT4_MAX_BYTES, "typical aligned size");
        kani::cover!(sz == ROOT_EXT4_MAX_BYTES, "saturated max bound");
        if let Some(with_headroom) = dir_bytes.checked_add(ROOT_EXT4_HEADROOM_BYTES)
            && with_headroom <= ROOT_EXT4_MAX_BYTES
        {
            assert!(sz >= with_headroom);
        }
    }
}
