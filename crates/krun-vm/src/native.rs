//! Native macOS libkrun lifecycle; no external VMM command is invoked.
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{
    HostToolsChannel, Machine, NativeConfig, PrivateBlockVolume, load_machine, machine_dir,
    protocol, save_machine, state_root,
};

/// Opaque business volume default size (must fit Core binaries + SQLite + receipts).
// Must exceed projectblob.DefaultReservedBytes (1GiB) plus Core journal/blobs
// headroom; 512MiB made every managed Write fail FILE_RETENTION_DISK_SAFETY.
const PRIVATE_BLOCK_DEFAULT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PRIVATE_BLOCK_MIN_BYTES: u64 = 256 * 1024 * 1024;
const PRIVATE_BLOCK_ID: &str = "core-state";

fn private_block_size_bytes() -> u64 {
    std::env::var("KRUN_PRIVATE_BLOCK_MIB")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(|mib| mib.saturating_mul(1024 * 1024))
        .filter(|bytes| *bytes >= PRIVATE_BLOCK_MIN_BYTES)
        .unwrap_or(PRIVATE_BLOCK_DEFAULT_BYTES)
}

fn format_private_block_image(image: &Path) -> Result<String> {
    // Prefer ext4 (SQLite + flock). Host formats via Docker/OrbStack when available.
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
}

fn hash_file(path: &Path) -> Result<String> {
    let mut source = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let size = source.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

/// Verify the runtime binaries loaded by `boot()` concurrently (without re-hashing
/// `rootfs.tar.gz`, which is verified and unpacked once in `prepare()`).
fn verify_runtime_binaries_parallel(root: &Path) -> Result<Bundle> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let bundle_json = root.join("bundle.json");
    let bundle: Bundle = serde_json::from_slice(&fs::read(&bundle_json)?)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    const RUNTIME_BINS: [&str; 3] = [
        "lib/libkrun.dylib",
        "lib/libkrunfw.5.dylib",
        "bin/krun-guest",
    ];
    let results: Vec<Result<()>> = thread::scope(|scope| {
        let handles: Vec<_> = RUNTIME_BINS
            .iter()
            .map(|&name| {
                let expected = bundle.files.get(name).cloned();
                let root_ref = &root;
                scope.spawn(move || -> Result<()> {
                    let expected = expected
                        .with_context(|| format!("native runtime asset digest missing: {name}"))?;
                    let file = root_ref.join(name).canonicalize()?;
                    ensure!(
                        file.starts_with(root_ref),
                        "native runtime asset escapes bundle"
                    );
                    ensure!(
                        hash_file(&file)? == expected,
                        "native runtime asset digest mismatch: {name}"
                    );
                    Ok(())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .map_err(|_| anyhow::anyhow!("runtime asset verification thread panicked"))?
            })
            .collect()
    });
    for res in results {
        res?;
    }
    Ok(bundle)
}

fn verify_bundle(root: &Path) -> Result<Bundle> {
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let bundle_json = root.join("bundle.json");
    // The manifest digest cannot prove that the assets stayed unchanged.
    let bundle: Bundle = serde_json::from_slice(&fs::read(&bundle_json)?)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    for name in [
        "lib/libkrun.dylib",
        "lib/libkrunfw.5.dylib",
        "bin/krun-guest",
        "rootfs.tar.gz",
    ] {
        ensure!(
            bundle.files.contains_key(name),
            "native runtime asset digest missing: {name}"
        );
    }
    for (name, expected) in &bundle.files {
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
        ensure!(
            &hash_file(&file)? == expected,
            "native runtime asset digest mismatch: {name}"
        );
    }
    Ok(bundle)
}

fn unpack_rootfs_tar(image: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    // Parent machine/template dir is 0o700 for host confidentiality; preserve standard
    // Linux rootfs 0o755/0o644 permissions inside so unprivileged guest uid=2000 can exec /bin/sh.
    let _ = fs::set_permissions(dest, fs::Permissions::from_mode(0o755));
    let mut cmd = Command::new("/usr/bin/tar");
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

/// Materialize per-machine rootfs. Prefer APFS `clonefile` from a digest-keyed
/// template (≈10–20ms) over re-`tar` every create (≈300–400ms). FailClosed:
/// template keyed by image digest already checked against bundle.files.
/// Disable with `KRUN_VM_ROOTFS_TEMPLATE=0`.
fn materialize_guest_rootfs(image: &Path, dest: &Path, image_digest: &str) -> Result<()> {
    let disabled = matches!(
        std::env::var("KRUN_VM_ROOTFS_TEMPLATE").as_deref(),
        Ok("0") | Ok("false") | Ok("FALSE")
    );
    if disabled {
        return unpack_rootfs_tar(image, dest);
    }
    ensure!(
        image_digest
            .chars()
            .all(|c| c.is_ascii_hexdigit())
            && image_digest.len() == 64,
        "invalid rootfs image digest for template key"
    );
    let tmpl_dir = state_root().join("rootfs-templates").join(image_digest);
    let tmpl_root = tmpl_dir.join("rootfs");
    let ready = tmpl_dir.join("READY");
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
        let tmp = tmpl_dir.join("READY.tmp");
        fs::write(&tmp, b"ok\n")?;
        fs::rename(&tmp, &ready)?;
    }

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
    // Fallback (non-macOS / non-APFS / clone unsupported): full tar unpack.
    unpack_rootfs_tar(image, dest)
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

fn config(m: &Machine) -> Result<&NativeConfig> {
    m.native.as_ref().context("native VM config missing")
}
fn socket_dir(m: &Machine) -> Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let path = machine_dir(&m.name).canonicalize()?.join("guest.sock");
    if path.as_os_str().as_bytes().len() < 100 {
        return Ok(path.parent().context("native socket parent missing")?.to_path_buf());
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
    })
}

fn validate_tools_channel(channel: &HostToolsChannel) -> Result<()> {
    let current = tools_channel(&channel.endpoint)?;
    ensure!(
        current.device == channel.device && current.inode == channel.inode,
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
    ensure!(
        cfg!(all(target_os = "macos", target_arch = "aarch64")),
        "libkrun/HVF requires macOS Apple Silicon"
    );
    ensure!(
        !m.network,
        "native VM egress is disabled; network=true is unsupported"
    );
    let runtime = runtime_dir()?;
    let host_tools = host_tools_endpoint.map(tools_channel).transpose()?;
    let bundle = verify_bundle(&runtime)?;
    ensure!(
        hash_file(Path::new(&m.image))? == bundle.files["rootfs.tar.gz"],
        "guest image does not match native bundle"
    );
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
    let prepared = (|| -> Result<()> {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let root = dir.join("rootfs");
        materialize_guest_rootfs(Path::new(&m.image), &root, &image_digest)?;
        fs::create_dir_all(root.join("usr/local/bin"))?;
        for rel in ["usr", "usr/local", "usr/local/bin"] {
            let _ = fs::set_permissions(root.join(rel), fs::Permissions::from_mode(0o755));
        }
        let guest_dst = root.join("usr/local/bin/krun-guest");
        fs::copy(runtime.join("bin/krun-guest"), &guest_dst)?;
        let _ = fs::set_permissions(&guest_dst, fs::Permissions::from_mode(0o755));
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
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&volume.image)
        .context("open private block image for writer lock")?;
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "private block writer already held; refuse concurrent guest write"
    );
    Ok(file)
}

fn send_request(stream: &mut UnixStream, request: &protocol::Request) -> Result<()> {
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
    Ok(profile)
}

pub(crate) fn start(m: &mut Machine) -> Result<()> {
    let _lock = machine_lock(m)?;
    *m = load_machine(&m.name)?;
    if running(m)? {
        ping(m)?;
        return Ok(());
    }
    // FailClosed: verify bundle.json matches create-time pin here; the spawned VMM
    // worker verifies all runtime binaries in parallel right before dlopen().
    let runtime_root = Path::new(&config(m)?.runtime_dir).canonicalize()?;
    ensure!(
        hash_file(&runtime_root.join("bundle.json"))? == config(m)?.bundle_sha256,
        "native bundle changed; recreate the machine with the new bundle"
    );
    let bundle: Bundle = serde_json::from_slice(&fs::read(runtime_root.join("bundle.json"))?)?;
    ensure!(
        bundle.schema == "krun.native-runtime.v1",
        "unsupported native runtime bundle"
    );
    prepare_socket_directory(m)?;
    let _ = fs::remove_file(socket_path(m)?);
    if let Some((agent, broker)) = core_api_socket_paths(m)? {
        let _ = fs::remove_file(&agent);
        let _ = fs::remove_file(&broker);
    }
    let executable = std::env::current_exe()?.canonicalize()?;
    let log = File::create(machine_dir(&m.name).join("boot.log"))?;
    let profile = sandbox_profile(m, &executable)?;
    let mut child = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile])
        .arg(executable)
        .args([
            "boot",
            "--name",
            &m.name,
            "--instance",
            &config(m)?.instance,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("KRUN_VM_STATE_DIR", state_root().canonicalize()?)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .context("start native VMM")?;
    m.native.as_mut().unwrap().pid = Some(child.id());
    if let Err(error) = save_machine(m) {
        child.kill()?;
        child.wait()?;
        return Err(error);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if ping(m).is_ok() {
            m.started = true;
            save_machine(m)?;
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            m.native.as_mut().unwrap().pid = None;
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
            save_machine(m)?;
            bail!("native guest readiness timeout; see boot.log");
        }
        thread::sleep(Duration::from_millis(2));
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
    for name in ["guest.sock", "core-agent.sock", "core-broker.sock"] {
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

fn stop_locked(m: &mut Machine) -> Result<()> {
    if running(m)? {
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
                // macOS drops argv while a signaled process is in its E (exiting) state.
                // Wait for confirmed exit; never signal that unidentifiable process again.
                if !status.status.success() || !state.trim().contains('E') {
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

fn run_unix_stdio_bridge(mut stream: UnixStream, send_broker_shutdown_on_eof: bool) -> Result<()> {
    let mut writer = stream.try_clone()?;
    let eof_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let eof_writer = std::sync::Arc::clone(&eof_flag);
    let in_handle = thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 64 * 1024];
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
                    break;
                }
                Ok(n) => {
                    if writer.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut stdout = std::io::stdout().lock();
    let mut buf = vec![0u8; 64 * 1024];
    let mut eof_deadline: Option<Instant> = None;
    loop {
        if eof_deadline.is_none() && eof_flag.load(std::sync::atomic::Ordering::Acquire) {
            eof_deadline = Some(Instant::now() + Duration::from_millis(600));
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() || stdout.flush().is_err() {
                    break;
                }
                if send_broker_shutdown_on_eof
                    && eof_flag.load(std::sync::atomic::Ordering::Acquire)
                    && buf[..n].windows(b"\"__eof__\"".len()).any(|w| w == b"\"__eof__\"")
                {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if let Some(dl) = eof_deadline {
                    if Instant::now() >= dl {
                        break;
                    }
                }
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = stream.shutdown(std::net::Shutdown::Both);
    if send_broker_shutdown_on_eof {
        let _ = in_handle.join();
    }
    Ok(())
}

/// Open a persistent multiplexed Warm Execution Pool broker channel over stdin/stdout.
pub(crate) fn connect_broker(m: &Machine) -> Result<()> {
    ensure!(m.started && running(m)?, "native VM is not running");
    let mut stream = UnixStream::connect(socket_path(m)?)?;
    send_request(&mut stream, &protocol::Request::OpenBroker)?;
    let (kind, ack) =
        protocol::read_frame(&mut stream).context("open private guest broker channel")?;
    ensure!(
        kind == protocol::EXIT && ack == [0; 4],
        "guest broker channel was not admitted"
    );
    run_unix_stdio_bridge(stream, true)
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
    run_unix_stdio_bridge(stream, false)
}

pub(crate) fn boot(m: &Machine, instance: &str) -> Result<()> {
    ensure!(
        config(m)?.instance == instance,
        "native VM instance mismatch"
    );
    let runtime = Path::new(&config(m)?.runtime_dir);
    ensure!(
        hash_file(&runtime.join("bundle.json"))? == config(m)?.bundle_sha256,
        "native bundle changed before VM entry"
    );
    verify_runtime_binaries_parallel(runtime)?;
    // Keep both libraries resident for every C function pointer and the entire VM lifetime.
    let _firmware = unsafe {
        libloading::os::unix::Library::open(
            Some(runtime.join("lib/libkrunfw.5.dylib")),
            libloading::os::unix::RTLD_NOW | libloading::os::unix::RTLD_GLOBAL,
        )
    }?;
    let library = unsafe { libloading::Library::new(runtime.join("lib/libkrun.dylib")) }?;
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
    let root = CString::new(
        machine_dir(&m.name)
            .join("rootfs")
            .canonicalize()?
            .to_string_lossy()
            .as_bytes(),
    )?;
    check(unsafe { add_fs(ctx, c"/dev/root".as_ptr(), root.as_ptr(), 0, false) })?;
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
    // Hold exclusive writer for the opaque image until enter returns (VM exit).
    let _private_writer = match &m.private_block {
        Some(volume) => Some(lock_private_block(volume)?),
        None => None,
    };
    let mut block_mounts = Vec::new();
    let mut disk_paths = Vec::new();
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
    check(unsafe { disable_vsock(ctx) })?;
    check(unsafe { add_vsock(ctx, 0) })?;
    let sock = CString::new(socket_path(m)?.to_string_lossy().as_bytes())?;
    check(unsafe { add_port(ctx, protocol::PORT, sock.as_ptr(), true) })?;
    if let Some(channel) = &config(m)?.host_tools {
        validate_tools_channel(channel)?;
        let endpoint = CString::new(channel.endpoint.as_str())?;
        check(unsafe { add_port(ctx, protocol::HOST_TOOLS_PORT, endpoint.as_ptr(), false) })?;
    }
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
    if config(m)?.host_tools.is_some() {
        environment.push(CString::new("KRUN_GUEST_HOST_TOOLS=1")?);
        environment.push(CString::new("KRUN_GUEST_HOST_EXT=1")?);
    }
    if config(m)?.expose_core_api {
        environment.push(CString::new("KRUN_GUEST_CORE_API=1")?);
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
            "lib/libkrun.dylib",
            "lib/libkrunfw.5.dylib",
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
}
