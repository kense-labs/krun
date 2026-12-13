//! `krun-vm` driver: native `libkrun` microVM lifecycle, warm broker, and host bridges.
//!
//! Backends:
//! - **libkrun**: bundled libkrun (Windows WHP, macOS HVF, Linux KVM), virtio-fs / FUSE-over-vsock,
//!   pure-Rust `smoltcp` userspace NAT, and private vsock guest agent.

#[cfg(unix)]
mod native;
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[path = "native_windows.rs"]
mod native;
#[cfg(not(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))))]
#[path = "native_unsupported.rs"]
mod native;
mod native_windows_pe;
#[cfg(all(any(test, kani), any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))))]
#[allow(dead_code)]
mod broker;
#[cfg(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
mod dns;
#[cfg(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
mod inline_wsio;
#[cfg(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
mod net_nat;
mod policy;
mod protocol;
mod ssh_agent;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
use clap::ValueEnum;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};

fn set_private_dir_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        // Windows retains the export root's inherited DACL. DOS readonly is
        // not an access-control boundary; clear it without claiming chmod.
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

#[derive(Debug, Parser)]
#[command(
    name = "krun-vm",
    about = "krun native libkrun microVM driver"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Print active backend.
    Backend,
    /// Decompress a gzipped ext4 template into an NTFS sparse file (Windows only).
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    NativeUnpackSparse {
        #[arg(long)]
        src: PathBuf,
        #[arg(long)]
        dst: PathBuf,
    },
    /// Check that the native hypervisor (HVF / KVM / WHP) and pinned runtime can be loaded.
    NativeProbe {
        /// Query hypervisor readiness without opening or hashing the VM image.
        #[arg(long)]
        hypervisor_only: bool,
        /// Query extended platform hypervisor diagnostics as JSON.
        #[arg(long)]
        diagnostics: bool,
    },
    /// Enable Windows Hypervisor Platform (HypervisorPlatform) natively with UAC elevation when needed.
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    NativeEnableWhp {
        /// Internal flag used by the UAC-elevated child process (communicates status via exit code).
        #[arg(long, hide = true)]
        elevated: bool,
    },
    /// Serve one host-authorized directory on a private native VM endpoint.
    #[cfg(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
    #[command(hide = true)]
    NativeWorkspaceIo {
        #[arg(long)]
        endpoint: PathBuf,
        #[arg(long, required_unless_present_any = ["scopes_stdin", "dynamic_leases"])]
        root: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["root", "dynamic_leases"])]
        scopes_stdin: bool,
        #[arg(long, conflicts_with_all = ["root", "scopes_stdin"])]
        dynamic_leases: bool,
        #[arg(long, requires = "root")]
        read_only: bool,
        #[arg(long = "read-only-file", requires = "root")]
        read_only_files: Vec<String>,
    },
    /// Runtime bundle inspection and deterministic manifest sealing.
    #[command(subcommand)]
    Bundle(BundleCmd),
    #[command(hide = true)]
    Boot {
        #[arg(long)]
        name: String,
        #[arg(long)]
        instance: String,
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        #[arg(long, requires = "owner_created")]
        owner_pid: Option<u32>,
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        #[arg(long, requires = "owner_pid")]
        owner_created: Option<u64>,
    },
    #[command(subcommand)]
    Machine(MachineCmd),
}

#[derive(Debug, Subcommand)]
enum BundleCmd {
    /// Deterministically hash and seal a Windows or Unix native runtime directory into `bundle.json`.
    Seal {
        /// Runtime bundle directory containing `rootfs.ext4` (Windows) or `rootfs.tar.gz` (Unix).
        #[arg(long)]
        dir: PathBuf,
        /// Optional parallel verification chunk size in MiB for Windows `rootfs.ext4` (default: 16; 0 disables chunking).
        #[arg(long, default_value_t = 16)]
        chunk_mib: u64,
        /// Optional Windows root disk mode (`raw` or `overlay`).
        #[arg(long)]
        root_disk_mode: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum MachineCmd {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        image: String,
        /// host:guest:ro|rw
        #[arg(short = 'v')]
        volumes: Vec<String>,
        #[arg(long, default_value_t = false)]
        net: bool,
        #[arg(long, default_value_t = false)]
        block_private: bool,
        /// Private host service exposed through the guest's Linux endpoint.
        #[arg(long)]
        host_tools_endpoint: Option<String>,
        /// Expose host unix sockets for Main→guest Core framed product API.
        #[arg(long, default_value_t = false)]
        expose_core_api: bool,
        /// Opaque host-held raw disk mounted in the guest (virtio-blk), e.g. `/core-state`.
        /// Mutually exclusive with a virtiofs volume at the same guest path.
        #[arg(long, value_name = "GUEST_PATH")]
        private_block: Option<String>,
        /// Optional host path for the opaque raw image (reused across machine recreate).
        /// Default: `<machine-dir>/private-state.raw`.
        #[arg(long, value_name = "HOST_IMAGE")]
        private_block_image: Option<String>,
           /// Read-only auxiliary virtio-blk disk (`<HOST_IMAGE>:<GUEST_PATH>:<FSTYPE>`, e.g. read-only ext4/erofs asset volume).
        #[arg(long = "ro-block", value_name = "HOST_IMAGE:GUEST_PATH:FSTYPE")]
        ro_blocks: Vec<String>,
        /// Writable sparse ext4 cache virtio-blk disk (`<HOST_IMAGE>:<GUEST_PATH>`).
        #[arg(long = "cache-block", value_name = "HOST_IMAGE:GUEST_PATH")]
        cache_blocks: Vec<String>,
        /// Optional host loopback HTTP CONNECT egress proxy endpoint exposed over vsock:4056.
        #[arg(long = "egress-proxy-endpoint", value_name = "ENDPOINT")]
        egress_proxy_endpoint: Option<String>,
        /// Optional comma-separated domain allowlist enforced by the host virtio-net DNS/NAT firewall.
        #[arg(long = "egress-allow-domains", value_delimiter = ',')]
        egress_allow_domains: Vec<String>,
        /// Optional comma-separated domain denylist enforced by the host virtio-net DNS/NAT firewall.
        #[arg(long = "egress-deny-domains", value_delimiter = ',')]
        egress_deny_domains: Vec<String>,
        /// Forward host SSH Agent over private vsock:4058 (read-only LIST/SIGN; private keys stay on host).
        #[arg(
            long = "ssh-agent",
            value_name = "ENDPOINT",
            num_args = 0..=1,
            default_missing_value = "auto"
        )]
        ssh_agent: Option<String>,
    },
    Start {
        #[arg(long)]
        name: String,
    },
    Exec {
        #[arg(long)]
        name: String,
        #[arg(short = 'i', long = "interactive")]
        interactive: bool,
        /// Guest argv after `--` (must allow leading `-` for flags like `uname -a`).
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 1..)]
        argv: Vec<String>,
    },
    /// Stream a private Core channel over stdin and stdout.
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    Connect {
        #[arg(long)]
        name: String,
        #[arg(long)]
        channel: CoreChannel,
    },
    /// Open a persistent multiplexed Warm Execution Pool broker channel over stdin/stdout.
    Broker {
        #[arg(long)]
        name: String,
        /// Start the VM in-process if it is currently stopped before opening the broker channel.
        #[arg(long, default_value_t = false)]
        start: bool,
        /// Optional guest rootfs image path: create the machine in-process if it does not exist yet.
        #[arg(long)]
        image: Option<String>,
        /// Enable virtio-net pure-Rust NAT when creating in-process.
        #[arg(long, default_value_t = false)]
        net: bool,
        /// Block private/RFC1918/loopback egress when creating in-process.
        #[arg(long, default_value_t = false)]
        block_private: bool,
        /// External host tools endpoint when creating in-process.
        #[arg(long)]
        host_tools_endpoint: Option<String>,
        /// Run an in-process dynamic workspace-io FUSE lease server (zero extra process spawn).
        #[arg(long, default_value_t = false)]
        inline_workspace_io: bool,
        /// Ephemeral session: zero-copy root overlay / in-process VMM + automatic cleanup on exit.
        #[arg(long, default_value_t = false)]
        ephemeral: bool,
        /// Read-only auxiliary virtio-blk disks (`<HOST_IMAGE>:<GUEST_PATH>:<FSTYPE>`).
        #[arg(long = "ro-block", value_name = "HOST_IMAGE:GUEST_PATH:FSTYPE")]
        ro_blocks: Vec<String>,
        /// Writable sparse ext4 cache virtio-blk disks (`<HOST_IMAGE>:<GUEST_PATH>`).
        #[arg(long = "cache-block", value_name = "HOST_IMAGE:GUEST_PATH")]
        cache_blocks: Vec<String>,
        /// Optional host loopback HTTP CONNECT egress proxy endpoint exposed over vsock:4056.
        #[arg(long = "egress-proxy-endpoint", value_name = "ENDPOINT")]
        egress_proxy_endpoint: Option<String>,
        /// Optional comma-separated domain allowlist enforced by the host virtio-net DNS/NAT firewall.
        #[arg(long = "egress-allow-domains", value_delimiter = ',')]
        egress_allow_domains: Vec<String>,
        /// Optional comma-separated domain denylist enforced by the host virtio-net DNS/NAT firewall.
        #[arg(long = "egress-deny-domains", value_delimiter = ',')]
        egress_deny_domains: Vec<String>,
        /// Forward host SSH Agent over private vsock:4058 (read-only LIST/SIGN; private keys stay on host).
        #[arg(
            long = "ssh-agent",
            value_name = "ENDPOINT",
            num_args = 0..=1,
            default_missing_value = "auto"
        )]
        ssh_agent: Option<String>,
    },
    /// Forward stdin/stdout to a guest loopback TCP port over private vsock (zero-firewall preview tunnel).
    Forward {
        #[arg(long)]
        name: String,
        #[arg(long = "guest-port")]
        guest_port: u16,
    },
    Stop {
        #[arg(long)]
        name: String,
    },
    Delete {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    Status {
        #[arg(long)]
        name: String,
        #[arg(long)]
        json: bool,
    },
    DataDir {
        #[arg(long)]
        name: String,
    },
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// Legacy alias for `machine share add`.
    #[command(name = "share-add")]
    ShareAdd {
        #[arg(long)]
        name: String,
        #[arg(long)]
        share_id: String,
        /// Optional host directory to materialize into the share (must already live
        /// under the guest-shares host export; no copy/symlink substitute).
        #[arg(long)]
        host_path: Option<String>,
    },
    /// Guest shares under a pre-mounted `/guest-shares` virtiofs export.
    #[command(subcommand)]
    Share(ShareCmd),
}

#[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
#[derive(Clone, Debug, ValueEnum)]
enum CoreChannel {
    Agent,
    Broker,
    Relay,
}

#[derive(Debug, Subcommand)]
enum ShareCmd {
    /// Hot-add a named directory under `/guest-shares` (no VM restart).
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        share_id: String,
        #[arg(long)]
        host_path: Option<String>,
    },
    /// Unregister a share and reclaim its host directory when safe (no VM restart).
    Remove {
        #[arg(long)]
        name: String,
        #[arg(long)]
        share_id: String,
    },
    /// List registered guest shares for a machine.
    List {
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = true)]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Volume {
    host: String,
    guest: String,
    read_only: bool,
}

/// Host-held opaque raw image attached as virtio-blk (not virtiofs).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExtraBlockVolume {
    /// Absolute host path to the disk image (e.g. read-only ext4 asset volume or sparse ext4 cache).
    image: String,
    /// Guest mount point (e.g. `/opt/krun/runtime` or `/var/lib/krun/caches`).
    guest: String,
    /// virtio-blk serial / libkrun block_id.
    block_id: String,
    /// Filesystem type (`squashfs` | `ext4`).
    fstype: String,
    /// True for kernel-enforced read-only attachment.
    read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PrivateBlockVolume {
    /// Absolute host path to the raw disk image.
    image: String,
    /// Guest mount point (e.g. `/core-state`).
    guest: String,
    /// virtio-blk serial / libkrun block_id (also /sys/block/*/serial).
    block_id: String,
    size_bytes: u64,
    /// Guest filesystem type (`ext4` preferred; `vfat` fallback).
    #[serde(default = "default_private_block_fstype")]
    fstype: String,
}


fn parse_extra_block_spec(spec: &str, read_only: bool, index: usize) -> Result<ExtraBlockVolume> {
    let (host, guest, fstype) = if read_only {
        let (rest, fs) = spec
            .rsplit_once(':')
            .context("--ro-block must be <HOST_IMAGE>:<GUEST_PATH>:<FSTYPE>")?;
        let (h, g) = rest
            .rsplit_once(':')
            .context("--ro-block must be <HOST_IMAGE>:<GUEST_PATH>:<FSTYPE>")?;
        (h, g, fs)
    } else {
        let (h, g) = spec
            .rsplit_once(':')
            .context("--cache-block must be <HOST_IMAGE>:<GUEST_PATH>")?;
        (h, g, "ext4")
    };
    ensure!(!host.is_empty(), "extra block host image path cannot be empty");
    ensure!(
        guest.starts_with('/') && !guest.contains("..") && !guest.contains('\0'),
        "extra block guest mount path must be an absolute normalized POSIX path"
    );
    ensure!(
        matches!(fstype, "squashfs" | "erofs" | "ext4"),
        "unsupported extra block fstype: {fstype}"
    );
    if !read_only {
        ensure!(fstype == "ext4", "writable cache block must use ext4");
    }
    let prefix = if read_only { "krun-ro" } else { "krun-cache" };
    Ok(ExtraBlockVolume {
        image: host.to_owned(),
        guest: guest.to_owned(),
        block_id: format!("{prefix}-{index}"),
        fstype: fstype.to_owned(),
        read_only,
    })
}

fn default_private_block_fstype() -> String {
    "ext4".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Machine {
    name: String,
    image: String,
    volumes: Vec<Volume>,
    network: bool,
    block_private: bool,
    backend: String,
    started: bool,
    #[serde(default)]
    container: Option<String>,
    // HVF / qemu fields
    #[serde(default)]
    ssh_port: Option<u16>,
    #[serde(default)]
    ssh_user: Option<String>,
    #[serde(default)]
    ssh_key: Option<String>,
    #[serde(default)]
    disk_path: Option<String>,
    #[serde(default)]
    seed_iso: Option<String>,
    #[serde(default)]
    efi_vars: Option<String>,
    #[serde(default)]
    pid_file: Option<String>,
    #[serde(default)]
    native: Option<NativeConfig>,
    /// Business private volume: host holds the image; guest mounts as block FS.
    #[serde(default)]
    private_block: Option<PrivateBlockVolume>,
    /// Named shares under a pre-mounted `/guest-shares` virtiofs export.
    #[serde(default)]
    guest_shares: BTreeMap<String, String>,
    /// Auxiliary virtio-blk disks (e.g. read-only ext4 volumes + sparse ext4 cache volume).
    #[serde(default)]
    extra_blocks: Vec<ExtraBlockVolume>,
    /// Domain allowlist enforced by host virtio-net DNS/NAT (empty = allow all non-denied domains).
    #[serde(default)]
    egress_allow_domains: Vec<String>,
    /// Domain denylist enforced by host virtio-net DNS/NAT.
    #[serde(default)]
    egress_deny_domains: Vec<String>,
    /// Optional host SSH Agent forwarding endpoint (`auto`, Unix socket path, or Windows `\\.\pipe\...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NativeConfig {
    runtime_dir: String,
    #[serde(default)]
    bundle_sha256: String,
    /// Optional host AF_UNIX endpoint for authenticated HTTP CONNECT proxy (vsock:4056).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress_proxy_endpoint: Option<String>,
    instance: String,
    cpus: u8,
    memory_mib: u32,
    pid: Option<u32>,
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[serde(default)]
    process_created: Option<u64>,
    #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
    #[serde(default)]
    root_overlay_header_sha256: Option<String>,
    /// When set on Unix, `/dev/root` is mounted read-only from this verified template
    /// and the guest mounts a RAM-backed `overlayfs` upper layer in PID 1 (`0` host copy).
    #[cfg(unix)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_overlay_template: Option<String>,
    /// When set on Linux, guest mounts this read-only ext4 image via virtio-blk as the
    /// `overlayfs` lowerdir (`0` virtiofs VM exits for rootfs binaries/libs).
    #[cfg(unix)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_ext4_template: Option<String>,
    /// When set on Linux persistent machines, guest mounts this per-VM sparse ext4 image
    /// as the `overlayfs` upperdir/workdir (persists across stop/start with exclusive flock).
    #[cfg(unix)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    root_upper_ext4: Option<String>,
    #[serde(default)]
    host_tools: Option<HostToolsChannel>,
    /// When true, host listens on agent.sock/broker.sock (vsock 4052/4053 → guest).
    #[serde(default)]
    expose_core_api: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HostToolsChannel {
    endpoint: String,
    device: u64,
    inode: u64,
    #[serde(default)]
    ctime_sec: Option<i64>,
    #[serde(default)]
    ctime_nsec: Option<i64>,
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        bail!("invalid machine name");
    }
    Ok(())
}

fn validate_share_id(share_id: &str) -> Result<()> {
    if share_id.is_empty()
        || share_id.len() > 64
        || !share_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
    {
        bail!("invalid share id");
    }
    Ok(())
}

fn guest_shares_export(m: &Machine) -> Result<&Volume> {
    ensure!(m.backend == "libkrun", "guest shares require libkrun");
    let share_volume = m
        .volumes
        .iter()
        .find(|volume| volume.guest == "/guest-shares")
        .context("machine has no virtiofs volume at /guest-shares")?;
    ensure!(!share_volume.read_only, "/guest-shares must be writable");
    Ok(share_volume)
}

fn machine_share_add(name: &str, share_id: &str, host_path: Option<&str>) -> Result<()> {
    validate_name(name)?;
    validate_share_id(share_id)?;
    let mut m = load_machine(name)?;
    let export_host = guest_shares_export(&m)?.host.clone();
    let root = Path::new(&export_host).canonicalize()?;
    let target = if let Some(source) = host_path {
        let source = Path::new(source)
            .canonicalize()
            .with_context(|| format!("canonicalize host_path {source}"))?;
        // macOS libkrun: hot bind of arbitrary host paths is unavailable
        // without remounting virtiofs (would restart the backend). Only
        // directories already under the pre-mounted export are accepted.
        ensure!(
            source.starts_with(&root),
            "share-add refused: host_path outside /guest-shares export \
             (macOS cannot hot-bind arbitrary absolute paths without VM restart; \
             place the directory under the export or remount at create time)"
        );
        ensure!(
            source.is_dir(),
            "host_path must be a directory under the /guest-shares export"
        );
        source
    } else {
        let target = root.join(share_id);
        // Refuse path escape via share_id (defense in depth; id charset
        // already excludes separators).
        ensure!(
            target.starts_with(&root),
            "share target escaped /guest-shares export"
        );
        fs::create_dir_all(&target)?;
        set_private_dir_permissions(&target)?;
        target
    };
    let relative = target.strip_prefix(&root)?.to_string_lossy().into_owned();
    m.guest_shares
        .insert(share_id.to_string(), relative.clone());
    save_machine(&m)?;
    println!(
        "{}",
        serde_json::json!({
            "share_id": share_id,
            "host": target,
            "guest": format!("/guest-shares/{relative}"),
        })
    );
    Ok(())
}

fn machine_share_remove(name: &str, share_id: &str) -> Result<()> {
    validate_name(name)?;
    validate_share_id(share_id)?;
    let mut m = load_machine(name)?;
    let export_host = guest_shares_export(&m)?.host.clone();
    let relative = match m.guest_shares.remove(share_id) {
        Some(path) => path,
        None => bail!("unknown share_id"),
    };
    let root = Path::new(&export_host).canonicalize()?;
    let target = root.join(&relative);
    ensure!(
        target.starts_with(&root),
        "share target escaped /guest-shares export"
    );
    // Reclaim only when no other registered share still points at this relative.
    let still_used = m.guest_shares.values().any(|other| other == &relative);
    let mut reclaimed = false;
    if !still_used && target.is_dir() {
        fs::remove_dir_all(&target)?;
        reclaimed = true;
    }
    save_machine(&m)?;
    println!(
        "{}",
        serde_json::json!({
            "share_id": share_id,
            "removed": true,
            "reclaimed": reclaimed,
            "guest": format!("/guest-shares/{relative}"),
        })
    );
    Ok(())
}

fn machine_share_list(name: &str) -> Result<()> {
    validate_name(name)?;
    let m = load_machine(name)?;
    let export_host = guest_shares_export(&m)?.host.clone();
    let root = Path::new(&export_host).canonicalize()?;
    let shares: Vec<_> = m
        .guest_shares
        .iter()
        .map(|(share_id, relative)| {
            serde_json::json!({
                "share_id": share_id,
                "host": root.join(relative),
                "guest": format!("/guest-shares/{relative}"),
            })
        })
        .collect();
    println!("{}", serde_json::to_string(&shares)?);
    Ok(())
}

fn state_root() -> PathBuf {
    if let Ok(p) = std::env::var("KRUN_VM_STATE_DIR") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            if !local.is_empty() {
                return PathBuf::from(local).join("krun-vm");
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/krun-vm");
    }
    #[cfg(windows)]
    {
        return std::env::temp_dir().join("krun-vm");
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/tmp/krun-vm")
    }
}

fn machine_path(name: &str) -> PathBuf {
    machine_dir(name).join("machine.json")
}

pub(crate) fn machine_dir(name: &str) -> PathBuf {
    state_root().join("machines").join(name)
}

fn load_machine(name: &str) -> Result<Machine> {
    validate_name(name)?;
    let p = machine_path(name);
    if !p.is_file() {
        // Stable FailClosed for CLI + krun.control.v1 guest_shares/* (state-dir mismatch
        // surfaces as unknown machine when serve uses a different KRUN_VM_STATE_DIR).
        bail!("unknown machine `{name}`");
    }
    let raw = fs::read_to_string(&p).with_context(|| format!("load {}", p.display()))?;
    let machine: Machine = serde_json::from_str(&raw)?;
    if machine.name != name {
        bail!("machine identity mismatch");
    }
    Ok(machine)
}

pub(crate) fn save_machine(m: &Machine) -> Result<()> {
    let p = machine_path(&m.name);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = p.with_extension(format!("json.{}", std::process::id()));
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    file.write_all(serde_json::to_string_pretty(m)?.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, &p)?;
    Ok(())
}

fn parse_volume(spec: &str) -> Result<Volume> {
    let parts: Vec<&str> = spec.rsplitn(3, ':').collect();
    if parts.len() != 3 {
        bail!("volume must be host:guest:ro|rw, got `{spec}`");
    }
    let mode = parts[0];
    let guest = parts[1];
    let host = parts[2];
    let read_only = match mode {
        "ro" => true,
        "rw" => false,
        other => bail!("volume mode must be ro|rw, got `{other}`"),
    };
    if !guest.starts_with('/') {
        bail!("guest path must be absolute, got `{guest}`");
    }
    Ok(Volume {
        host: host.into(),
        guest: guest.into(),
        read_only,
    })
}

fn detect_backend() -> String {
    "libkrun".into()
}

#[cfg_attr(not(test), allow(dead_code))]
fn rewrite_path(path: &str, vols: &[Volume]) -> String {
    let mut best: Option<(&Volume, usize)> = None;
    for v in vols {
        let g = v.guest.trim_end_matches('/');
        if path == g || path == v.guest || path.starts_with(&(g.to_owned() + "/")) {
            let rank = g.len();
            if best.map(|(_, r)| rank > r).unwrap_or(true) {
                best = Some((v, rank));
            }
        }
    }
    let Some((v, _)) = best else {
        return path.to_owned();
    };
    let g = v.guest.trim_end_matches('/');
    let rest = &path[g.len()..];
    let host = v.host.trim_end_matches('/');
    if rest.is_empty() {
        host.to_owned()
    } else {
        format!("{host}{rest}")
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn rewrite_argv(argv: &[String], vols: &[Volume]) -> Vec<String> {
    let mut pairs: Vec<&Volume> = vols.iter().collect();
    pairs.sort_by_key(|v| std::cmp::Reverse(v.guest.len()));
    argv.iter()
        .map(|a| {
            let mut out = a.clone();
            for v in &pairs {
                let g = v.guest.trim_end_matches('/');
                let host = v.host.trim_end_matches('/');
                if out.contains(g) {
                    out = out.replace(g, host);
                }
            }
            out
        })
        .collect()
}

fn main() -> Result<()> {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Backend => {
            println!("{}", detect_backend());
            Ok(())
        }
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        Cmd::NativeUnpackSparse { src, dst } => {
            #[cfg(windows)]
            {
                native::unpack_gzip_sparse(&src, &dst)?;
                return Ok(());
            }
            #[cfg(not(windows))]
            {
                let _ = (src, dst);
                anyhow::bail!("native-unpack-sparse is only supported on Windows");
            }
        }
        Cmd::NativeProbe {
            hypervisor_only,
            diagnostics,
        } => native::probe(hypervisor_only, diagnostics),
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        Cmd::NativeEnableWhp { elevated } => native::enable_whp(elevated),
        #[cfg(any(unix, all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
        Cmd::NativeWorkspaceIo {
            endpoint,
            root,
            scopes_stdin: _,
            dynamic_leases,
            read_only,
            read_only_files,
        } => {
            if dynamic_leases {
                native::serve_workspace_io_dynamic(&endpoint)
            } else {
                native::serve_workspace_io(&endpoint, root, read_only, read_only_files)
            }
        }
        Cmd::Bundle(BundleCmd::Seal {
            dir,
            chunk_mib,
            root_disk_mode,
        }) => seal_runtime_bundle(&dir, chunk_mib, root_disk_mode.as_deref()),
        Cmd::Boot {
            name,
            instance,
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            owner_pid,
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            owner_created,
        } => {
            let machine = load_machine(&name)?;
            let (cpus, mem) = machine
                .native
                .as_ref()
                .map(|n| (Some(n.cpus), Some(n.memory_mib)))
                .unwrap_or((None, None));
            policy::enforce_machine_policy(&machine, cpus, mem)?;
            #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
            return native::boot(&machine, &instance, owner_pid.zip(owner_created));
            #[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
            native::boot(&machine, &instance)
        }
        Cmd::Machine(MachineCmd::Create {
            name,
            image,
            volumes,
            net,
            block_private,
            host_tools_endpoint,
            expose_core_api,
            private_block,
            private_block_image,
            ro_blocks,
            cache_blocks,
            egress_proxy_endpoint,
            egress_allow_domains,
            egress_deny_domains,
            ssh_agent,
        }) => {
            if let Some(ref ep) = ssh_agent {
                ssh_agent::validate_ssh_agent_endpoint(ep, cfg!(windows))
                    .map_err(anyhow::Error::msg)?;
            }
            let mut parsed_extra_blocks = Vec::new();
            for (idx, spec) in ro_blocks.iter().enumerate() {
                parsed_extra_blocks.push(parse_extra_block_spec(spec, true, idx)?);
            }
            for (idx, spec) in cache_blocks.iter().enumerate() {
                parsed_extra_blocks.push(parse_extra_block_spec(spec, false, idx)?);
            }
            let egress_proxy_opt = egress_proxy_endpoint;
            validate_name(&name)?;
            if machine_path(&name).exists() {
                bail!("machine already exists");
            }
            let vols = volumes
                .iter()
                .map(|s| parse_volume(s))
                .collect::<Result<Vec<_>>>()?;
            let backend = detect_backend();
            let supports_native_protocol = backend == "libkrun";
            if host_tools_endpoint.is_some() && !supports_native_protocol {
                bail!("guest host-tools channel is unavailable on the selected driver");
            }
            if expose_core_api && !supports_native_protocol {
                bail!("Core product API exposure requires the libkrun driver");
            }
            if private_block.is_some() && !supports_native_protocol {
                bail!("private block volumes require the libkrun driver");
            }
            if private_block_image.is_some() && private_block.is_none() {
                bail!("--private-block-image requires --private-block");
            }
            if let Some(guest) = private_block.as_deref() {
                if vols.iter().any(|volume| volume.guest == guest) {
                    bail!("private block guest path collides with a virtiofs volume");
                }
            }
            let mut m = Machine {
                name: name.clone(),
                image,
                volumes: vols,
                network: net,
                block_private,
                backend: backend.clone(),
                started: false,
                container: None,
                ssh_port: None,
                ssh_user: None,
                ssh_key: None,
                disk_path: None,
                seed_iso: None,
                efi_vars: None,
                pid_file: None,
                native: None,
                private_block: None,
                guest_shares: BTreeMap::new(),
                    extra_blocks: parsed_extra_blocks.clone(),
                    egress_allow_domains: egress_allow_domains
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    egress_deny_domains: egress_deny_domains
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    ssh_agent,
            };
            let (req_cpus, req_mem) = policy::requested_env_resources();
            policy::enforce_machine_policy(&m, req_cpus, req_mem)?;
            if backend == "libkrun" {
                native::prepare(
                    &mut m,
                    host_tools_endpoint.as_deref(),
                    expose_core_api,
                    private_block.as_deref(),
                    private_block_image.as_deref(),
                )?;
                if let Some(ep) = egress_proxy_opt.clone()
                    && let Some(ref mut nc) = m.native
                {
                    nc.egress_proxy_endpoint = Some(ep);
                    save_machine(&m)?;
                }
                #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
                {
                    policy::emit_audit(
                        "machine_create",
                        &name,
                        "ok",
                        serde_json::json!({
                            "backend": backend,
                            "network": m.network,
                            "block_private": m.block_private,
                            "cpus": m.native.as_ref().map(|n| n.cpus),
                            "memory_mib": m.native.as_ref().map(|n| n.memory_mib),
                        }),
                    );
                    eprintln!("krun-vm: created `{name}` backend={backend}");
                    return Ok(());
                }
            }
            if let Err(error) = save_machine(&m) {
                if backend == "libkrun" {
                    fs::remove_dir_all(machine_dir(&name))
                        .context("remove uncommitted native VM")?;
                }
                return Err(error);
            }
            policy::emit_audit(
                "machine_create",
                &name,
                "ok",
                serde_json::json!({
                    "backend": backend,
                    "network": m.network,
                    "block_private": m.block_private,
                    "cpus": m.native.as_ref().map(|n| n.cpus),
                    "memory_mib": m.native.as_ref().map(|n| n.memory_mib),
                }),
            );
            eprintln!("krun-vm: created `{name}` backend={backend}");
            Ok(())
        }
        Cmd::Machine(MachineCmd::Start { name }) => {
            let mut m = load_machine(&name)?;
            ensure!(m.backend == "libkrun", "unsupported backend: {}", m.backend);
            let (cpus, mem) = m
                .native
                .as_ref()
                .map(|n| (Some(n.cpus), Some(n.memory_mib)))
                .unwrap_or((None, None));
            policy::enforce_machine_policy(&m, cpus, mem)?;
            native::start(&mut m)?;
            policy::emit_audit(
                "machine_start",
                &name,
                "ok",
                serde_json::json!({ "pid": m.native.as_ref().and_then(|n| n.pid) }),
            );
            eprintln!("krun-vm: started `{name}` backend={}", m.backend);
            Ok(())
        }
        Cmd::Machine(MachineCmd::Exec {
            name,
            interactive,
            argv,
        }) => {
            if argv.is_empty() {
                bail!("machine exec requires command after --");
            }
            let m = load_machine(&name)?;
            if !m.started {
                bail!("machine `{name}` not started");
            }
            ensure!(m.backend == "libkrun", "unsupported backend: {}", m.backend);
            let code = native::exec(&m, interactive, &argv)?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
        Cmd::Machine(MachineCmd::Connect { name, channel }) => {
            let m = load_machine(&name)?;
            ensure!(
                m.backend == "libkrun",
                "Core channel requires the libkrun driver"
            );
            native::connect_core(&m, channel)
        }
        Cmd::Machine(MachineCmd::Broker {
            name,
            start,
            image,
            net,
            block_private,
            host_tools_endpoint,
            inline_workspace_io,
            ephemeral,
            ro_blocks,
            cache_blocks,
            egress_proxy_endpoint,
            egress_allow_domains,
            egress_deny_domains,
            ssh_agent,
        }) => {
            if let Some(ref ep) = ssh_agent {
                ssh_agent::validate_ssh_agent_endpoint(ep, cfg!(windows))
                    .map_err(anyhow::Error::msg)?;
            }
            if let Some(image_path) = image {
                ensure!(
                    start,
                    "inline machine creation (`--image`) requires `--start`"
                );
                ensure!(
                    !(inline_workspace_io && host_tools_endpoint.is_some()),
                    "--inline-workspace-io conflicts with --host-tools-endpoint"
                );
                validate_name(&name)?;
                let mut parsed_extra_blocks = Vec::new();
                for (idx, spec) in ro_blocks.iter().enumerate() {
                    parsed_extra_blocks.push(parse_extra_block_spec(spec, true, idx)?);
                }
                for (idx, spec) in cache_blocks.iter().enumerate() {
                    parsed_extra_blocks.push(parse_extra_block_spec(spec, false, idx)?);
                }
                let backend = detect_backend();
                ensure!(
                    backend == "libkrun",
                    "Warm Execution Pool broker requires the libkrun driver"
                );
                let mut m = Machine {
                    name: name.clone(),
                    image: image_path,
                    volumes: Vec::new(),
                    network: net,
                    block_private,
                    backend,
                    started: false,
                    container: None,
                    ssh_port: None,
                    ssh_user: None,
                    ssh_key: None,
                    disk_path: None,
                    seed_iso: None,
                    efi_vars: None,
                    pid_file: None,
                    native: None,
                    private_block: None,
                    guest_shares: BTreeMap::new(),
                    extra_blocks: parsed_extra_blocks,
                    egress_allow_domains: egress_allow_domains
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    egress_deny_domains: egress_deny_domains
                        .into_iter()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty())
                        .collect(),
                    ssh_agent,
                };
                let (req_cpus, req_mem) = policy::requested_env_resources();
                policy::enforce_machine_policy(&m, req_cpus, req_mem)?;
                policy::emit_audit(
                    "broker_open",
                    &name,
                    "ok",
                    serde_json::json!({
                        "auto_start": true,
                        "inline_create": true,
                        "ephemeral": ephemeral,
                        "inline_workspace_io": inline_workspace_io,
                    }),
                );
                return native::create_start_and_connect_broker(
                    &mut m,
                    host_tools_endpoint.as_deref(),
                    egress_proxy_endpoint.as_deref(),
                    inline_workspace_io,
                    ephemeral,
                );
            }
            let mut m = load_machine(&name)?;
            ensure!(
                m.backend == "libkrun",
                "Warm Execution Pool broker requires the libkrun driver"
            );
            let (cpus, mem) = m
                .native
                .as_ref()
                .map(|n| (Some(n.cpus), Some(n.memory_mib)))
                .unwrap_or((None, None));
            policy::enforce_machine_policy(&m, cpus, mem)?;
            policy::emit_audit(
                "broker_open",
                &name,
                "ok",
                serde_json::json!({ "auto_start": start }),
            );
            if start {
                native::start_and_connect_broker(&mut m)
            } else {
                native::connect_broker(&m)
            }
        }
        Cmd::Machine(MachineCmd::Forward { name, guest_port }) => {
            let m = load_machine(&name)?;
            ensure!(
                m.backend == "libkrun",
                "reverse preview tunnel requires the libkrun driver"
            );
            native::connect_guest_port(&m, guest_port)
        }
        Cmd::Machine(MachineCmd::Stop { name }) => {
            let mut m = load_machine(&name)?;
            ensure!(m.backend == "libkrun", "unsupported backend: {}", m.backend);
            native::stop(&mut m)?;
            policy::emit_audit("machine_stop", &name, "ok", serde_json::json!({}));
            eprintln!("krun-vm: stopped `{name}`");
            Ok(())
        }
        Cmd::Machine(MachineCmd::Delete { name, force }) => {
            let p = machine_path(&name);
            if p.exists() {
                let mut m = load_machine(&name)?;
                ensure!(m.backend == "libkrun", "unsupported backend: {}", m.backend);
                native::delete(&mut m, force)?;
            } else if !force {
                bail!("machine `{name}` not found");
            }
            policy::emit_audit(
                "machine_delete",
                &name,
                "ok",
                serde_json::json!({ "force": force }),
            );
            eprintln!("krun-vm: deleted `{name}`");
            Ok(())
        }
        Cmd::Machine(MachineCmd::Status { name, json: _ }) => {
            let m = load_machine(&name)?;
            let running = if m.backend == "libkrun" {
                native::running(&m)?
            } else {
                m.started
            };
            let mut status = serde_json::json!({
                "name": m.name,
                "backend": m.backend,
                "state": if running { "running" } else { "stopped" },
                "pid": m.native.as_ref().and_then(|n| n.pid),
            });
            if m.backend == "libkrun" {
                #[cfg(all(windows, any(target_arch = "x86_64", target_arch = "aarch64")))]
                if m.native
                    .as_ref()
                    .is_some_and(|config| config.expose_core_api)
                {
                    status["core_transport"] = serde_json::json!("stdio");
                    status["expose_core_api"] = serde_json::json!(true);
                }
                #[cfg(not(all(windows, any(target_arch = "x86_64", target_arch = "aarch64"))))]
                if let Some((agent, broker)) = native::core_api_socket_paths(&m)? {
                    status["core_agent_endpoint"] = serde_json::json!(agent);
                    status["core_broker_endpoint"] = serde_json::json!(broker);
                    status["expose_core_api"] = serde_json::json!(true);
                }
            }
            println!("{status}");
            Ok(())
        }
        Cmd::Machine(MachineCmd::DataDir { name }) => {
            let _ = load_machine(&name)?;
            println!("{}", machine_dir(&name).display());
            Ok(())
        }
        Cmd::Machine(MachineCmd::Ls { json: _ }) => {
            let mut entries = Vec::new();
            let root = state_root().join("machines");
            if root.exists() {
                for entry in fs::read_dir(root)? {
                    let name = entry?.file_name().to_string_lossy().into_owned();
                    let m = load_machine(&name)?;
                    entries.push(serde_json::json!({"name": m.name, "backend": m.backend}));
                }
            }
            println!("{}", serde_json::to_string(&entries)?);
            Ok(())
        }
        Cmd::Machine(MachineCmd::ShareAdd {
            name,
            share_id,
            host_path,
        }) => machine_share_add(&name, &share_id, host_path.as_deref()),
        Cmd::Machine(MachineCmd::Share(ShareCmd::Add {
            name,
            share_id,
            host_path,
        })) => machine_share_add(&name, &share_id, host_path.as_deref()),
        Cmd::Machine(MachineCmd::Share(ShareCmd::Remove { name, share_id })) => {
            machine_share_remove(&name, &share_id)
        }
        Cmd::Machine(MachineCmd::Share(ShareCmd::List { name, json: _ })) => {
            machine_share_list(&name)
        }
    }
}

fn sha256_file_and_chunks(path: &Path, chunk_bytes: u64) -> Result<(String, Vec<String>)> {
    use protocol::FastSha256;
    use std::io::Read as _;
    let mut file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut full = FastSha256::new();
    let mut chunks = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];
    if chunk_bytes == 0 {
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            full.update(&buf[..n]);
        }
        return Ok((full.finalize_hex(), chunks));
    }
    let mut chunk_hasher = FastSha256::new();
    let mut in_chunk: u64 = 0;
    loop {
        let to_read = ((chunk_bytes - in_chunk) as usize).min(buf.len());
        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            if in_chunk > 0 {
                chunks.push(chunk_hasher.finalize_hex());
            }
            break;
        }
        full.update(&buf[..n]);
        chunk_hasher.update(&buf[..n]);
        in_chunk += n as u64;
        if in_chunk == chunk_bytes {
            chunks.push(chunk_hasher.finalize_reset_hex());
            in_chunk = 0;
        }
    }
    Ok((full.finalize_hex(), chunks))
}

#[cfg(not(target_os = "linux"))]
fn sha256_gzip_uncompressed(path: &Path) -> Result<String> {
    use protocol::FastSha256;
    use std::io::Read as _;
    let file = fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut decoder = flate2::read::GzDecoder::new(file);
    let mut hash = FastSha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = decoder
            .read(&mut buf)
            .with_context(|| format!("decompress {}", path.display()))?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(hash.finalize_hex())
}

#[cfg(target_os = "linux")]
fn sha256_gzip_uncompressed(path: &Path) -> Result<String> {
    anyhow::bail!(
        "sealing gzipped Windows private-state template {} requires a macOS or Windows host",
        path.display()
    )
}

fn seal_runtime_bundle(dir: &Path, chunk_mib: u64, root_disk_mode: Option<&str>) -> Result<()> {
    let root = dir
        .canonicalize()
        .with_context(|| format!("canonicalize runtime dir {}", dir.display()))?;
    ensure!(root.is_dir(), "runtime bundle path must be a directory");
    let win_rootfs = root.join("rootfs.ext4");
    let unix_rootfs = root.join("rootfs.tar.gz");
    let bundle_path = root.join("bundle.json");

    if win_rootfs.is_file() {
        let chunk_bytes = chunk_mib.saturating_mul(1024 * 1024);
        let priv_raw = root.join("private-state.ext4");
        let priv_gz = root.join("private-state.ext4.gz");
        let (rootfs_res, priv_res) = std::thread::scope(|scope| {
            let rootfs_h = scope.spawn(|| sha256_file_and_chunks(&win_rootfs, chunk_bytes));
            let priv_res: Result<Option<(String, Vec<String>)>> = if priv_raw.is_file() {
                sha256_file_and_chunks(&priv_raw, chunk_bytes).map(Some)
            } else if priv_gz.is_file() {
                // `native_windows::probe/prepare` hashes the DECOMPRESSED ext4 stream;
                // sealing must record the uncompressed digest so `.ext4.gz` bundles verify cleanly.
                sha256_gzip_uncompressed(&priv_gz).map(|sha| Some((sha, Vec::new())))
            } else {
                Ok(None)
            };
            let rootfs_res = rootfs_h
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("rootfs seal thread panicked")));
            (rootfs_res, priv_res)
        });
        let (rootfs_sha256, chunk_hashes) = rootfs_res?;
        let priv_sealed = priv_res?;
        let mut obj = serde_json::Map::new();
        obj.insert(
            "schema".into(),
            serde_json::Value::String("krun.native-windows-runtime.v1".into()),
        );
        obj.insert("rootfs_sha256".into(), serde_json::Value::String(rootfs_sha256));
        let krun_dll = root.join("krun.dll");
        let fw_dll = root.join("libkrunfw.dll");
        if krun_dll.is_file() && fw_dll.is_file() {
            let mut kf = fs::File::open(&krun_dll)?;
            if let Ok(machine) = native_windows_pe::detect_pe_dll_machine(&mut kf) {
                let arch_str = match machine {
                    native_windows_pe::IMAGE_FILE_MACHINE_ARM64 => Some("aarch64"),
                    native_windows_pe::IMAGE_FILE_MACHINE_AMD64 => Some("x86_64"),
                    _ => None,
                };
                if let Some(arch) = arch_str {
                    let krun_sha =
                        native_windows_pe::dll_signing_content_for_machine(&mut kf, machine)?;
                    let mut ff = fs::File::open(&fw_dll)?;
                    let fw_sha =
                        native_windows_pe::dll_signing_content_for_machine(&mut ff, machine)?;
                    obj.insert("architecture".into(), serde_json::Value::String(arch.into()));
                    obj.insert("krun_dll_sha256".into(), serde_json::Value::String(krun_sha));
                    obj.insert(
                        "libkrunfw_dll_sha256".into(),
                        serde_json::Value::String(fw_sha),
                    );
                }
            }
        }
        if let Some((sha, priv_chunks)) = priv_sealed {
            obj.insert("private_state_sha256".into(), serde_json::Value::String(sha));
            if chunk_bytes > 0 && !priv_chunks.is_empty() {
                obj.insert(
                    "private_state_chunk_bytes".into(),
                    serde_json::Value::Number(chunk_bytes.into()),
                );
                obj.insert(
                    "private_state_chunk_sha256".into(),
                    serde_json::Value::Array(
                        priv_chunks
                            .into_iter()
                            .map(serde_json::Value::String)
                            .collect(),
                    ),
                );
            }
        }
        if let Some(mode) = root_disk_mode {
            ensure!(
                matches!(mode, "raw" | "overlay"),
                "root_disk_mode must be `raw` or `overlay`"
            );
            obj.insert(
                "root_disk_mode".into(),
                serde_json::Value::String(mode.to_owned()),
            );
        }
        if chunk_bytes > 0 && !chunk_hashes.is_empty() {
            obj.insert(
                "rootfs_chunk_bytes".into(),
                serde_json::Value::Number(chunk_bytes.into()),
            );
            obj.insert(
                "rootfs_chunk_sha256".into(),
                serde_json::Value::Array(
                    chunk_hashes
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );
        }
        let body = serde_json::to_string_pretty(&serde_json::Value::Object(obj))?;
        fs::write(&bundle_path, format!("{body}\n"))?;
        println!("{}", bundle_path.display());
        return Ok(());
    }

    if unix_rootfs.is_file() {
        fn collect_paths(base: &Path, cur: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
            for entry in fs::read_dir(cur)? {
                let entry = entry?;
                let p = entry.path();
                if p.file_name().and_then(|n| n.to_str()) == Some("bundle.json") && cur == base {
                    continue;
                }
                let meta = fs::symlink_metadata(&p)?;
                if meta.is_dir() {
                    collect_paths(base, &p, out)?;
                } else if meta.is_file() {
                    let rel = p
                        .strip_prefix(base)?
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push((rel, p));
                }
            }
            Ok(())
        }
        let mut paths = Vec::new();
        collect_paths(&root, &root, &mut paths)?;
        // Parallel 4 MiB chunk hashes on large Unix assets (rootfs.tar.gz, libkrunfw, libkrun)
        // cut multi-core bundle verification from ~35–65ms down to ~4–5ms while verifying every byte.
        let unix_chunk_bytes = if chunk_mib > 0 {
            chunk_mib.min(4).saturating_mul(1024 * 1024)
        } else {
            0
        };
        let hashed: Vec<Result<(String, String, Vec<String>)>> = std::thread::scope(|scope| {
            let handles: Vec<_> = paths
                .into_iter()
                .map(|(rel, p)| {
                    scope.spawn(move || -> Result<(String, String, Vec<String>)> {
                        let file_len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                        let cb = if unix_chunk_bytes > 0 && file_len > unix_chunk_bytes {
                            unix_chunk_bytes
                        } else {
                            0
                        };
                        let (sha, chunks) = sha256_file_and_chunks(&p, cb)?;
                        Ok((rel, sha, chunks))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("bundle seal thread panicked")))
                })
                .collect()
        });
        let mut files = BTreeMap::new();
        let mut file_chunks: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for res in hashed {
            let (rel, sha, chunks) = res?;
            files.insert(rel.clone(), sha);
            if !chunks.is_empty() {
                file_chunks.insert(rel, chunks);
            }
        }
        let mut obj = serde_json::Map::new();
        obj.insert(
            "schema".into(),
            serde_json::Value::String("krun.native-runtime.v1".into()),
        );
        obj.insert("files".into(), serde_json::to_value(&files)?);
        if unix_chunk_bytes > 0 && !file_chunks.is_empty() {
            obj.insert(
                "chunk_bytes".into(),
                serde_json::Value::Number(unix_chunk_bytes.into()),
            );
            obj.insert("file_chunks".into(), serde_json::to_value(&file_chunks)?);
        }
        let body = serde_json::to_string_pretty(&serde_json::Value::Object(obj))?;
        fs::write(&bundle_path, format!("{body}\n"))?;
        println!("{}", bundle_path.display());
        return Ok(());
    }

    bail!(
        "runtime directory {} contains neither rootfs.ext4 nor rootfs.tar.gz",
        root.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_names_cannot_escape_state_directory() {
        for name in [
            "",
            ".",
            "..",
            "../other",
            "/tmp/other",
            "name/child",
            "a\\b",
            "a\0b",
        ] {
            assert!(validate_name(name).is_err(), "{name:?}");
        }
        assert!(validate_name("krun-123-g1").is_ok());
    }

    #[test]
    fn share_ids_reject_path_escape() {
        for share_id in ["", "../x", "a/b", "a\\b", "a\0b", &"x".repeat(65)] {
            assert!(validate_share_id(share_id).is_err(), "{share_id:?}");
        }
        assert!(validate_share_id("hot1").is_ok());
        assert!(validate_share_id("a_b-1").is_ok());
    }

    #[test]
    fn parse_and_rewrite() {
        let v = parse_volume("/tmp/sess:/krun-session:rw").unwrap();
        assert_eq!(v.guest, "/krun-session");
        let vols = vec![v];
        assert_eq!(
            rewrite_path("/krun-session/tools.sock", &vols),
            "/tmp/sess/tools.sock"
        );
        let argv = rewrite_argv(
            &[
                "/bin/sh".into(),
                "-c".into(),
                "/krun-session/bin/krun-tools --sock /krun-session/tools.sock".into(),
            ],
            &vols,
        );
        assert!(argv[2].contains("/tmp/sess/bin/krun-tools"));
        assert!(argv[2].contains("/tmp/sess/tools.sock"));
    }

    #[test]
    fn parse_extra_block_spec_handles_windows_drive_colons_and_rejects_traversal() {
        let ro = parse_extra_block_spec(
            r"D:\assets\runtime-linux-x64.ext4:/opt/krun/runtime:ext4",
            true,
            0,
        )
        .unwrap();
        assert_eq!(ro.image, r"D:\assets\runtime-linux-x64.ext4");
        assert_eq!(ro.guest, "/opt/krun/runtime");
        assert_eq!(ro.fstype, "ext4");
        assert!(ro.read_only);
        assert_eq!(ro.block_id, "krun-ro-0");

        let cache = parse_extra_block_spec(
            r"D:\state\exec-cache.ext4:/var/lib/krun/caches",
            false,
            1,
        )
        .unwrap();
        assert_eq!(cache.image, r"D:\state\exec-cache.ext4");
        assert_eq!(cache.guest, "/var/lib/krun/caches");
        assert_eq!(cache.fstype, "ext4");
        assert!(!cache.read_only);

        assert!(parse_extra_block_spec(r"D:\img:../escape:squashfs", true, 0).is_err());
        assert!(parse_extra_block_spec(r"D:\img:/opt/bad:ntfs", true, 0).is_err());
    }

    #[test]
    fn seal_runtime_bundle_generates_chunked_windows_and_unix_manifests() {
        let base = std::env::temp_dir().join(format!(
            "krun-seal-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let win = base.join("win");
        fs::create_dir_all(&win).unwrap();
        let data = vec![0x5au8; 2 * 1024 * 1024 + 123];
        fs::write(win.join("rootfs.ext4"), &data).unwrap();
        let priv_data = vec![0xa5u8; 1024 * 1024 + 77];
        fs::write(win.join("private-state.ext4"), &priv_data).unwrap();
        seal_runtime_bundle(&win, 1, Some("overlay")).unwrap();
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(win.join("bundle.json")).unwrap()).unwrap();
        assert_eq!(v["schema"], "krun.native-windows-runtime.v1");
        assert_eq!(v["root_disk_mode"], "overlay");
        assert_eq!(v["rootfs_chunk_bytes"], 1024 * 1024);
        assert_eq!(v["rootfs_chunk_sha256"].as_array().unwrap().len(), 3);
        assert_eq!(v["private_state_sha256"], protocol::FastSha256::digest_hex(&priv_data));
        assert_eq!(v["private_state_chunk_bytes"], 1024 * 1024);
        assert_eq!(v["private_state_chunk_sha256"].as_array().unwrap().len(), 2);

        #[cfg(not(target_os = "linux"))]
        {
            use std::io::Write as _;
            let win_gz = base.join("win-gz");
            fs::create_dir_all(&win_gz).unwrap();
            fs::write(win_gz.join("rootfs.ext4"), &data).unwrap();
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            enc.write_all(&priv_data).unwrap();
            fs::write(win_gz.join("private-state.ext4.gz"), enc.finish().unwrap()).unwrap();
            seal_runtime_bundle(&win_gz, 1, None).unwrap();
            let vg: serde_json::Value =
                serde_json::from_slice(&fs::read(win_gz.join("bundle.json")).unwrap()).unwrap();
            assert_eq!(
                vg["private_state_sha256"],
                protocol::FastSha256::digest_hex(&priv_data),
                "gzipped private-state template must seal the decompressed ext4 SHA-256"
            );
            assert!(vg.get("private_state_chunk_sha256").is_none());
        }

        let unix = base.join("unix");
        fs::create_dir_all(unix.join("bin")).unwrap();
        fs::write(unix.join("rootfs.tar.gz"), b"tarball").unwrap();
        fs::write(unix.join("bin/krun-guest"), b"guest").unwrap();
        seal_runtime_bundle(&unix, 0, None).unwrap();
        let u: serde_json::Value =
            serde_json::from_slice(&fs::read(unix.join("bundle.json")).unwrap()).unwrap();
        assert_eq!(u["schema"], "krun.native-runtime.v1");
        assert!(u["files"]["rootfs.tar.gz"].is_string());
        assert!(u["files"]["bin/krun-guest"].is_string());
        let _ = fs::remove_dir_all(&base);
    }
}
