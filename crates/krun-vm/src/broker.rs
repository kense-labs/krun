//! Persistent Warm Execution Pool Broker for `krun-guest` (Phase L1–L3).
//!
//! Speaks a 4-byte big-endian length-prefixed JSON frame protocol over private `vsock:4050`:
//! - `health`: reports guest RSS bytes, open FD count, active mounts, uptime
//! - `reclaim`: runs `drop_caches=3`, LRU cache pruning on the configured cache block, `fstrim`
//! - `mount_workspace` / `unmount_workspace`: strict lease & path validation + cache subdir setup
//! - `broker_exec`: 16-slot cgroups v2 + `unshare` + kernel `MS_RDONLY` lock on all configured
//!   read-only blocks + `ext4CacheSubdirs` bind-mount + `uid=2000` privilege drop
//! - `session_open` / `session_stdin` / `session_stdin_eof` / `session_signal`: long-lived
//!   interactive sessions (Python Kernel / MCP stdio) with `SIGINT`/`SIGTERM`/`SIGKILL` forwarding.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[allow(dead_code)]
pub(crate) const POOL_SLOTS: usize = 16;
#[allow(dead_code)]
pub(crate) const DEFAULT_CACHE_ROOT: &str = "/var/lib/krun/caches";
#[allow(dead_code)]
pub(crate) const DEFAULT_GUEST_PATH: &str = "/usr/local/bin:/usr/bin:/bin";
#[allow(dead_code)]
pub(crate) const SCI_PACK_ROOT: &str = "/opt/krun/sci";
#[allow(dead_code)]
pub(crate) const SCI_PACK_BIN: &str = "/opt/krun/sci/bin";
#[allow(dead_code)]
pub(crate) const SCI_PACK_LIB: &str = "/opt/krun/sci/lib";
#[allow(dead_code)]
pub(crate) const SCI_PACK_SITE_PACKAGES: &str = "/opt/krun/sci/site-packages";
#[allow(dead_code)]
pub(crate) const PERSISTENT_TOOL_CACHE_DIRS: &[&str] = &
    [".home", ".tmp", "npm-global", ".npm-cache", ".uv-cache", ".pip-cache", ".cache"];
#[allow(dead_code)]
pub(crate) const LOOPBACK_NETNS_PATH: &str = "/run/krun-loopback-netns";
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_CACHE_BYTES: u64 = 32 * 1024 * 1024 * 1024;
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_CACHE_AGE_SECS: u64 = 14 * 24 * 60 * 60;

/// Internal guest TCP ports reserved for krun relays (never auto-forwarded to host).
const RESERVED_GUEST_PORTS: &[u16] = &[4050, 4055, 4056];

/// Parse listening TCP ports (state `0A`) from Linux `/proc/net/tcp` or `/proc/net/tcp6`.
#[allow(dead_code)]
pub(crate) fn parse_proc_net_tcp_listening_ports(content: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(_sl) = cols.next() else { continue };
        let Some(local_addr) = cols.next() else { continue };
        let Some(_rem_addr) = cols.next() else { continue };
        let Some(state) = cols.next() else { continue };
        if state != "0A" {
            continue;
        }
        let Some((_, hex_port)) = local_addr.rsplit_once(':') else { continue };
        let Ok(port) = u16::from_str_radix(hex_port, 16) else { continue };
        if (port >= 1024 || port == 80 || port == 443)
            && !RESERVED_GUEST_PORTS.contains(&port)
            && !ports.contains(&port)
        {
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports
}
const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Zero-dependency RFC 4648 base64 encoder.
#[allow(dead_code)]
pub(crate) fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Zero-dependency RFC 4648 base64 decoder.
#[allow(dead_code)]
pub(crate) fn decode_base64(input: &str) -> io::Result<Vec<u8>> {
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() % 4 != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid base64 length"));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0]).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad base64 char"))?;
        let b = b64_val(chunk[1]).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad base64 char"))?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected base64 padding"));
        }
        if pad2 && !pad3 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid base64 padding"));
        }
        let c = if pad2 {
            0
        } else {
            b64_val(chunk[2]).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad base64 char"))?
        };
        let d = if pad3 {
            0
        } else {
            b64_val(chunk[3]).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad base64 char"))?
        };
        let triple = (u32::from(a) << 18) | (u32::from(b) << 12) | (u32::from(c) << 6) | u32::from(d);
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

#[allow(dead_code)]
pub(crate) struct CachePruneReport {
    pub freed_bytes: u64,
    pub evicted_dirs: usize,
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return meta.len();
    }
    if meta.is_file() {
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

/// LRU + TTL pruning for the guest cache volume, invoking `claim_for_eviction` right before
/// deleting each candidate so callers can atomically re-verify liveness and stage out-of-lock.
#[allow(dead_code)]
pub(crate) fn prune_cache_dir_lru_guarded<F>(
    root: &Path,
    max_bytes: u64,
    max_age_secs: u64,
    now: SystemTime,
    mut claim_for_eviction: F,
) -> CachePruneReport
where
    F: FnMut(&str, &Path) -> Option<PathBuf>,
{
    let Ok(entries) = fs::read_dir(root) else {
        return CachePruneReport {
            freed_bytes: 0,
            evicted_dirs: 0,
        };
    };

    struct EntryInfo {
        name: String,
        path: PathBuf,
        size: u64,
        modified: SystemTime,
    }

    let mut items = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // Persistent tool cache dirs and the atomic reclaim staging dir are never treated as
        // workspace cache candidates.
        if name == "lost+found"
            || name == ".reclaiming"
            || PERSISTENT_TOOL_CACHE_DIRS.iter().any(|p| *p == name)
        {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let size = dir_size_bytes(&path);
        items.push(EntryInfo {
            name,
            path,
            size,
            modified,
        });
    }

    // Oldest first for deterministic LRU eviction.
    items.sort_by_key(|i| i.modified);

    let mut total_bytes: u64 = items.iter().map(|i| i.size).sum();
    let mut freed_bytes = 0u64;
    let mut evicted_dirs = 0usize;
    let max_age = Duration::from_secs(max_age_secs);

    for item in items {
        let expired = now
            .duration_since(item.modified)
            .map(|age| age > max_age)
            .unwrap_or(false);
        let over_quota = total_bytes > max_bytes;
        if !expired && !over_quota {
            continue;
        }
        let Some(target) = claim_for_eviction(&item.name, &item.path) else {
            continue;
        };
        let removed = if target.is_dir() {
            fs::remove_dir_all(&target).is_ok()
        } else {
            fs::remove_file(&target).is_ok()
        };
        if removed {
            total_bytes = total_bytes.saturating_sub(item.size);
            freed_bytes = freed_bytes.saturating_add(item.size);
            evicted_dirs += 1;
        }
    }

    CachePruneReport {
        freed_bytes,
        evicted_dirs,
    }
}

/// LRU + TTL pruning for the guest cache volume, skipping any actively mounted lease dirs.
#[allow(dead_code)]
pub(crate) fn prune_cache_dir_lru(
    root: &Path,
    max_bytes: u64,
    max_age_secs: u64,
    active_names: &[String],
    now: SystemTime,
) -> CachePruneReport {
    prune_cache_dir_lru_guarded(root, max_bytes, max_age_secs, now, |name, path| {
        if active_names.iter().any(|a| a == name) {
            None
        } else {
            Some(path.to_path_buf())
        }
    })
}


/// BPF instruction matching Linux `struct sock_filter`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[allow(dead_code)]
const BPF_LD: u16 = 0x00;
#[allow(dead_code)]
const BPF_W: u16 = 0x00;
#[allow(dead_code)]
const BPF_ABS: u16 = 0x20;
#[allow(dead_code)]
const BPF_JMP: u16 = 0x05;
#[allow(dead_code)]
const BPF_JEQ: u16 = 0x10;
#[allow(dead_code)]
const BPF_JSET: u16 = 0x40;
#[allow(dead_code)]
const BPF_K: u16 = 0x00;
#[allow(dead_code)]
const BPF_RET: u16 = 0x06;
#[allow(dead_code)]
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
#[allow(dead_code)]
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM(1)
#[allow(dead_code)]
const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0026; // SECCOMP_RET_ERRNO | ENOSYS(38)
#[allow(dead_code)]
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
#[allow(dead_code)]
const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xc000_00b7;
#[allow(dead_code)]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
#[allow(dead_code)]
const SYS_CLONE_X86_64: u32 = 56;
#[allow(dead_code)]
const SYS_CLONE3_X86_64: u32 = 435;
#[allow(dead_code)]
const SYS_CLONE_AARCH64: u32 = 220;
#[allow(dead_code)]
const SYS_CLONE3_AARCH64: u32 = 435;
#[allow(dead_code)]
const CLONE_NEWUSER_FLAG: u32 = 0x1000_0000;

/// Dangerous Linux aarch64 (`asm-generic/unistd.h`) syscalls blocked with `EPERM`.
#[allow(dead_code)]
pub(crate) const BLOCKED_SYSCALLS_AARCH64: &[u32] = &[
    18,  // lookup_dcookie
    39,  // umount2
    40,  // mount
    41,  // pivot_root
    60,  // quotactl
    89,  // acct
    92,  // personality
    97,  // unshare (blocks CLONE_NEWUSER)
    104, // kexec_load
    105, // init_module
    106, // delete_module
    116, // syslog
    117, // ptrace
    142, // reboot
    161, // sethostname
    162, // setdomainname
    170, // settimeofday
    217, // add_key
    218, // request_key
    219, // keyctl
    224, // swapon
    225, // swapoff
    239, // move_pages
    241, // perf_event_open
    264, // name_to_handle_at
    265, // open_by_handle_at
    268, // setns
    270, // process_vm_readv
    271, // process_vm_writev
    272, // kcmp
    273, // finit_module
    280, // bpf
    282, // userfaultfd
    294, // kexec_file_load
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
];

/// Dangerous Linux x86_64 syscalls blocked with `EPERM` inside untrusted guest sandboxes
/// (aligned with Claude Cowork / Docker / bubblewrap defense-in-depth seccomp policies).
#[allow(dead_code)]
pub(crate) const BLOCKED_SYSCALLS_X86_64: &[u32] = &[
    101, // ptrace
    103, // syslog
    134, // uselib
    135, // personality
    155, // pivot_root
    156, // _sysctl
    163, // acct
    164, // settimeofday
    165, // mount
    166, // umount2
    167, // swapon
    168, // swapoff
    169, // reboot
    170, // sethostname
    171, // setdomainname
    172, // iopl
    173, // ioperm
    175, // init_module
    176, // delete_module
    179, // quotactl
    212, // lookup_dcookie
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare (blocks CLONE_NEWUSER SharedRoot-class privesc)
    279, // move_pages
    298, // perf_event_open
    303, // name_to_handle_at
    304, // open_by_handle_at
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
];

/// Build a zero-dependency Linux x86_64 seccomp-bpf denylist filter.
#[allow(dead_code)]
pub(crate) fn build_seccomp_x86_64_filter() -> Vec<SockFilter> {
    // Layout:
    //   0: ld arch (offset 4)
    //   1: jeq AUDIT_ARCH_X86_64 -> 3, else 2
    //   2: ret KILL_PROCESS
    //   3: ld nr (offset 0)
    //   4: jset X32_SYSCALL_BIT -> deny_idx, else 5
    //   5: jeq SYS_clone3 -> enosys_idx (glibc falls back cleanly to SYS_clone), else 6
    //   6: jeq SYS_clone -> 7, else 9
    //   7: ld args[0] low32 (offset 16)
    //   8: jset CLONE_NEWUSER -> deny_idx, else allow_idx
    //   9..(9+N): jeq BLOCKED[i] -> deny_idx, else next
    //   allow_idx  = 9 + N: ret ALLOW
    //   deny_idx   = 10 + N: ret ERRNO(EPERM)
    //   enosys_idx = 11 + N: ret ERRNO(ENOSYS)
    let n = BLOCKED_SYSCALLS_X86_64.len();
    let allow_idx = 9 + n;
    let deny_idx = 10 + n;
    let enosys_idx = 11 + n;
    let mut insns = Vec::with_capacity(enosys_idx + 1);

    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 });
    insns.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt: (deny_idx - 5) as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: (enosys_idx - 6) as u8,
        jf: 0,
        k: SYS_CLONE3_X86_64,
    });
    insns.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 2, k: SYS_CLONE_X86_64 });
    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 16 });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt: (deny_idx - 9) as u8,
        jf: (allow_idx - 9) as u8,
        k: CLONE_NEWUSER_FLAG,
    });
    for (idx, &nr) in BLOCKED_SYSCALLS_X86_64.iter().enumerate() {
        let cur = 9 + idx;
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (deny_idx - (cur + 1)) as u8,
            jf: 0,
            k: nr,
        });
    }
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_ENOSYS });
    insns
}

/// Build a zero-dependency Linux aarch64 seccomp-bpf denylist filter.
#[allow(dead_code)]
pub(crate) fn build_seccomp_aarch64_filter() -> Vec<SockFilter> {
    // Layout:
    //   0: ld arch (offset 4)
    //   1: jeq AUDIT_ARCH_AARCH64 -> 3, else 2
    //   2: ret KILL_PROCESS
    //   3: ld nr (offset 0)
    //   4: jeq SYS_clone3 -> enosys_idx (libc falls back cleanly to SYS_clone), else 5
    //   5: jeq SYS_clone -> 6, else 8
    //   6: ld args[0] low32 (offset 16)
    //   7: jset CLONE_NEWUSER -> deny_idx, else allow_idx
    //   8..(8+N): jeq BLOCKED[i] -> deny_idx, else next
    //   allow_idx  = 8 + N: ret ALLOW
    //   deny_idx   = 9 + N: ret ERRNO(EPERM)
    //   enosys_idx = 10 + N: ret ERRNO(ENOSYS)
    let n = BLOCKED_SYSCALLS_AARCH64.len();
    let allow_idx = 8 + n;
    let deny_idx = 9 + n;
    let enosys_idx = 10 + n;
    let mut insns = Vec::with_capacity(enosys_idx + 1);

    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 });
    insns.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH_AARCH64 });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: (enosys_idx - 5) as u8,
        jf: 0,
        k: SYS_CLONE3_AARCH64,
    });
    insns.push(SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 2, k: SYS_CLONE_AARCH64 });
    insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 16 });
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JSET | BPF_K,
        jt: (deny_idx - 8) as u8,
        jf: (allow_idx - 8) as u8,
        k: CLONE_NEWUSER_FLAG,
    });
    for (idx, &nr) in BLOCKED_SYSCALLS_AARCH64.iter().enumerate() {
        let cur = 8 + idx;
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: (deny_idx - (cur + 1)) as u8,
            jf: 0,
            k: nr,
        });
    }
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_ENOSYS });
    insns
}

#[allow(dead_code)]
pub(crate) fn build_seccomp_filter() -> Vec<SockFilter> {
    #[cfg(target_arch = "aarch64")]
    {
        build_seccomp_aarch64_filter()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        build_seccomp_x86_64_filter()
    }
}

/// Pure forward-jump BPF interpreter for verifying `build_seccomp_*_filter` across
/// arbitrary `(arch, nr, arg0_lo)` inputs without unsafe syscalls. Returns `None` if
/// any jump lands out of bounds, loops backward, or encounters an unsupported opcode.
#[allow(dead_code)]
pub(crate) fn eval_seccomp_bpf(
    insns: &[SockFilter],
    arch: u32,
    nr: u32,
    arg0_lo: u32,
) -> Option<u32> {
    let mut pc: usize = 0;
    let mut acc: u32 = 0;
    let mut result: Option<u32> = None;
    let mut invalid = false;
    for (idx, &insn) in insns.iter().enumerate() {
        if result.is_none() && !invalid && pc == idx {
            if insn.code == (BPF_LD | BPF_W | BPF_ABS) {
                match insn.k {
                    0 => {
                        acc = nr;
                        pc = idx + 1;
                    }
                    4 => {
                        acc = arch;
                        pc = idx + 1;
                    }
                    16 => {
                        acc = arg0_lo;
                        pc = idx + 1;
                    }
                    _ => invalid = true,
                }
            } else if insn.code == (BPF_JMP | BPF_JEQ | BPF_K) {
                let delta = if acc == insn.k { insn.jt } else { insn.jf } as usize;
                pc = idx.saturating_add(1).saturating_add(delta);
            } else if insn.code == (BPF_JMP | BPF_JSET | BPF_K) {
                let delta = if (acc & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                pc = idx.saturating_add(1).saturating_add(delta);
            } else if insn.code == (BPF_RET | BPF_K) {
                result = Some(insn.k);
            } else {
                invalid = true;
            }
        }
    }
    if invalid { None } else { result }
}

#[allow(dead_code)]
pub(crate) fn is_valid_env_entry(k: &[u8], v: &[u8]) -> bool {
    if k.is_empty() {
        return false;
    }
    for &b in k {
        if b == b'=' || b == 0 {
            return false;
        }
    }
    for &b in v {
        if b == 0 {
            return false;
        }
    }
    true
}

#[allow(dead_code)]
pub(crate) fn clamp_sci_threads(default_threads: u8) -> u8 {
    default_threads.clamp(1, 64)
}

fn has_colon_segment(haystack: &str, target: &str) -> bool {
    let tb = target.as_bytes();
    let mut seg_len = 0usize;
    let mut seg_ok = true;
    for &b in haystack.as_bytes() {
        if b == b':' {
            if seg_ok && seg_len == tb.len() {
                return true;
            }
            seg_len = 0;
            seg_ok = true;
        } else {
            if seg_ok && seg_len < tb.len() && b == tb[seg_len] {
                seg_len += 1;
            } else {
                seg_ok = false;
                seg_len += 1;
            }
        }
    }
    seg_ok && seg_len == tb.len()
}

#[allow(dead_code)]
pub(crate) fn prepend_colon_entry(prefix: &str, existing: &str) -> String {
    if existing.is_empty() {
        return prefix.to_owned();
    }
    if has_colon_segment(existing, prefix) {
        return existing.to_owned();
    }
    let mut out = String::with_capacity(prefix.len() + 1 + existing.len());
    out.push_str(prefix);
    out.push(':');
    out.push_str(existing);
    out
}

#[allow(dead_code)]
pub(crate) fn resolve_job_path(caller_path: Option<&str>, sci_pack_active: bool) -> String {
    let base = match caller_path {
        Some(p) if !p.is_empty() => p,
        _ => DEFAULT_GUEST_PATH,
    };
    if sci_pack_active {
        prepend_colon_entry(SCI_PACK_BIN, base)
    } else {
        base.to_owned()
    }
}

/// Sanitize and merge caller environment entries with mandatory POSIX and
/// scientific-computing defaults:
/// - Drops invalid entries (empty key, `=` in key, or embedded NUL bytes).
/// - Guarantees an exported non-empty `PATH` so CPython `sys.executable` and
///   `multiprocessing` never observe `PATH=None` after `env_clear()`.
/// - Auto-prepends `/opt/krun/sci/{bin,site-packages,lib}` when the immutable
///   scientific pack is active.
/// - Supplies headless `MPLBACKEND=Agg`, writable `MPLCONFIGDIR`, UTF-8 locale,
///   and bounded BLAS/OpenMP thread counts without overriding caller values.
#[allow(dead_code)]
pub(crate) fn merge_job_env(
    caller_entries: &[(&str, &str)],
    sci_pack_active: bool,
    default_threads: u8,
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(caller_entries.len() + 14);
    for &(k, v) in caller_entries {
        if !is_valid_env_entry(k.as_bytes(), v.as_bytes()) {
            continue;
        }
        if let Some(slot) = out.iter_mut().find(|(ek, _)| ek == k) {
            slot.1.clear();
            slot.1.push_str(v);
        } else {
            out.push((k.to_owned(), v.to_owned()));
        }
    }

    // Ensure non-empty exported PATH (prepends /opt/krun/sci/bin when active).
    if let Some((_, val)) = out.iter_mut().find(|(k, _)| k == "PATH") {
        *val = resolve_job_path(Some(val.as_str()), sci_pack_active);
    } else {
        out.push(("PATH".to_owned(), resolve_job_path(None, sci_pack_active)));
    }

    if sci_pack_active {
        for (key, prefix) in [
            ("PYTHONPATH", SCI_PACK_SITE_PACKAGES),
            ("LD_LIBRARY_PATH", SCI_PACK_LIB),
        ] {
            if let Some((_, val)) = out.iter_mut().find(|(k, _)| k == key) {
                *val = prepend_colon_entry(prefix, val);
            } else {
                out.push((key.to_owned(), prefix.to_owned()));
            }
        }
    }

    let threads = clamp_sci_threads(default_threads).to_string();
    let defaults: [(&str, &str); 12] = [
        ("HOME", "/tmp"),
        ("TMPDIR", "/tmp"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("MPLBACKEND", "Agg"),
        ("MPLCONFIGDIR", "/tmp/.config/matplotlib"),
        ("HDF5_DISABLE_VERSION_CHECK", "1"),
        ("OPENBLAS_NUM_THREADS", threads.as_str()),
        ("OMP_NUM_THREADS", threads.as_str()),
        ("MKL_NUM_THREADS", threads.as_str()),
        ("NUMEXPR_NUM_THREADS", threads.as_str()),
        ("VECLIB_MAXIMUM_THREADS", threads.as_str()),
    ];
    for (dk, dv) in defaults {
        if !out.iter().any(|(k, _)| k == dk) {
            out.push((dk.to_owned(), dv.to_owned()));
        }
    }
    out
}

/// Parse total OOM kills (`oom_kill` + `oom_group_kill`) from cgroup v2 `memory.events`.
#[allow(dead_code)]
pub(crate) fn parse_cgroup_memory_events_oom(content: &str) -> u64 {
    let mut total = 0u64;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next())
            && matches!(k, "oom_kill" | "oom_group_kill")
            && let Ok(n) = v.parse::<u64>()
        {
            total = total.saturating_add(n);
        }
    }
    total
}

/// Parse `usage_usec` from cgroup v2 `cpu.stat`.
#[allow(dead_code)]
pub(crate) fn parse_cgroup_cpu_usage_usec(content: &str) -> u64 {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if let (Some("usage_usec"), Some(v)) = (parts.next(), parts.next())
            && let Ok(n) = v.parse::<u64>()
        {
            return n;
        }
    }
    0
}

/// Parse `some avg10=<f>` from Linux PSI `memory.pressure`.
#[allow(dead_code)]
pub(crate) fn parse_psi_some_avg10(content: &str) -> f64 {
    for line in content.lines() {
        if !line.starts_with("some ") {
            continue;
        }
        for tok in line.split_whitespace() {
            if let Some(val) = tok.strip_prefix("avg10=")
                && let Ok(parsed) = val.parse::<f64>()
            {
                return parsed;
            }
        }
    }
    0.0
}

/// Bounded in-memory ring buffer for managed background service stdout/stderr logs.
#[allow(dead_code)]
pub(crate) struct RingLogBuffer {
    buf: std::collections::VecDeque<u8>,
    capacity: usize,
    total_bytes: u64,
    truncated: bool,
}

#[allow(dead_code)]
impl RingLogBuffer {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(1024);
        Self {
            buf: std::collections::VecDeque::with_capacity(cap.min(64 * 1024)),
            capacity: cap,
            total_bytes: 0,
            truncated: false,
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
        if data.len() >= self.capacity {
            self.buf.clear();
            let start = data.len() - self.capacity;
            self.buf.extend(&data[start..]);
            self.truncated = true;
            return;
        }
        let overflow = (self.buf.len() + data.len()).saturating_sub(self.capacity);
        if overflow > 0 {
            self.buf.drain(..overflow);
            self.truncated = true;
        }
        self.buf.extend(data);
    }

    pub(crate) fn snapshot(&self, tail_bytes: Option<usize>) -> (String, u64, bool) {
        let slice_len = match tail_bytes {
            Some(max) if max < self.buf.len() => max,
            _ => self.buf.len(),
        };
        let skip = self.buf.len().saturating_sub(slice_len);
        let bytes: Vec<u8> = self.buf.iter().skip(skip).copied().collect();
        let truncated = self.truncated || skip > 0;
        (String::from_utf8_lossy(&bytes).into_owned(), self.total_bytes, truncated)
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_broker {
    use super::*;
    use anyhow::Result;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use crate::protocol::{
        read_broker_frame, validate_broker_lease_id, validate_cache_subdir,
        validate_guest_mount_path,
    };
    use std::collections::{BTreeMap, VecDeque};
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex, OnceLock};
    use std::thread;
    use std::time::{Instant, UNIX_EPOCH};

    const SERVICE_LOG_RING_BYTES: usize = 256 * 1024;
    const MAX_MANAGED_SERVICES: usize = 16;

    static CGROUP_GEN: AtomicU64 = AtomicU64::new(1);

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum NetIsolation {
        Online,
        Loopback,
        Offline,
    }

    impl NetIsolation {
        fn from_str(raw: Option<&str>) -> Self {
            match raw {
                Some("online") => Self::Online,
                Some("loopback") => Self::Loopback,
                _ => Self::Offline,
            }
        }
    }

    struct MountedLease {
        guest_path: String,
        read_only: bool,
        cache_bucket: Option<String>,
        #[allow(dead_code)]
        cache_subdirs: Vec<String>,
        fuse_mount_path: Option<PathBuf>,
        fuse_child: Mutex<Option<Child>>,
        inval_pipe: Mutex<Option<(ChildStdin, std::process::ChildStdout)>>,
    }

    impl MountedLease {
        /// Synchronously flush cached FUSE dentries/attrs before starting a new job so
        /// host-side modifications made between commands are immediately visible (0 ms staleness).
        fn invalidate_cache(&self) {
            if let Ok(mut guard) = self.inval_pipe.lock()
                && let Some((ref mut tx, ref mut rx)) = *guard
            {
                let mut ack = [0u8; 1];
                if tx.write_all(b"I\n").is_err()
                    || tx.flush().is_err()
                    || rx.read_exact(&mut ack).is_err()
                {
                    *guard = None;
                }
            }
        }

        fn teardown(&self) {
            if let Ok(mut guard) = self.inval_pipe.lock() {
                *guard = None;
            }
            if let Some(ref p) = self.fuse_mount_path
                && let Ok(c_path) = CString::new(p.to_string_lossy().as_bytes())
            {
                unsafe {
                    let _ = libc::umount2(c_path.as_ptr(), libc::MNT_DETACH);
                }
            } else if let Ok(c_path) = CString::new(self.guest_path.as_str()) {
                unsafe {
                    let _ = libc::umount2(c_path.as_ptr(), libc::MNT_DETACH);
                }
            }
            if let Ok(mut guard) = self.fuse_child.lock()
                && let Some(mut child) = guard.take()
            {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(ref p) = self.fuse_mount_path {
                let _ = fs::remove_dir(p);
            }
        }
    }

    impl Drop for MountedLease {
        fn drop(&mut self) {
            self.teardown();
        }
    }

    enum SessionWriter {
        Pipe(ChildStdin),
        Pty(File),
    }

    impl SessionWriter {
        fn write_all_and_flush(&mut self, bytes: &[u8]) {
            match self {
                Self::Pipe(p) => {
                    let _ = p.write_all(bytes);
                    let _ = p.flush();
                }
                Self::Pty(f) => {
                    let _ = f.write_all(bytes);
                    let _ = f.flush();
                }
            }
        }

        fn resize(&self, cols: u16, rows: u16) -> bool {
            let Self::Pty(f) = self else {
                return false;
            };
            let ws = libc::winsize {
                ws_row: rows.max(1),
                ws_col: cols.max(1),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe { libc::ioctl(f.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) == 0 }
        }
    }

    struct InteractiveSession {
        pgid: i32,
        writer: Option<SessionWriter>,
        is_pty: bool,
    }

    struct ActiveJob {
        pgid: i32,
        cgroup_dir: Option<PathBuf>,
        cancelled: Arc<AtomicBool>,
    }

    struct ManagedService {
        service_id: String,
        pgid: i32,
        cgroup_dir: Option<PathBuf>,
        ready_port: Option<u16>,
        started_at: Instant,
        running: Arc<AtomicBool>,
        exit_code: Arc<Mutex<Option<i32>>>,
        logs: Arc<Mutex<RingLogBuffer>>,
    }

    static EMPTY_MASK_CSTR: OnceLock<CString> = OnceLock::new();

    struct SlotCgroup {
        dir: PathBuf,
        dir_cstr: CString,
        procs: CString,
        mem_max: CString,
        mem_swap_max: CString,
        pids_max: CString,
        cpu_max: CString,
        mem_events: CString,
        mem_peak: CString,
        cpu_stat: CString,
        pids_peak: CString,
        kill: CString,
        events: CString,
        cached_mem: Option<u64>,
        cached_pids: Option<u64>,
        cached_cpu: Option<u64>,
    }

    impl SlotCgroup {
        fn new(slot: usize) -> Option<Self> {
            let dir_str = format!("/sys/fs/cgroup/krun-slot-{slot}");
            let dir = PathBuf::from(&dir_str);
            fs::create_dir_all(&dir).ok()?;
            let c = |leaf: &str| CString::new(format!("{dir_str}/{leaf}")).ok();
            Some(Self {
                dir,
                dir_cstr: CString::new(dir_str.as_str()).ok()?,
                procs: c("cgroup.procs")?,
                mem_max: c("memory.max")?,
                mem_swap_max: c("memory.swap.max")?,
                pids_max: c("pids.max")?,
                cpu_max: c("cpu.max")?,
                mem_events: c("memory.events")?,
                mem_peak: c("memory.peak")?,
                cpu_stat: c("cpu.stat")?,
                pids_peak: c("pids.peak")?,
                kill: c("cgroup.kill")?,
                events: c("cgroup.events")?,
                cached_mem: None,
                cached_pids: None,
                cached_cpu: None,
            })
        }
    }

    fn write_cpath_bytes(path: &CString, data: &[u8]) {
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
            if fd >= 0 {
                let _ = libc::write(fd, data.as_ptr().cast(), data.len());
                libc::close(fd);
            }
        }
    }

    fn read_cpath_stack<'a>(path: &CString, buf: &'a mut [u8; 512]) -> &'a str {
        unsafe {
            let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if fd < 0 {
                return "";
            }
            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            libc::close(fd);
            if n <= 0 {
                return "";
            }
            std::str::from_utf8(&buf[..n as usize]).unwrap_or("")
        }
    }

    struct BrokerState {
        started_at: Instant,
        mounts: Mutex<BTreeMap<String, Arc<MountedLease>>>,
        next_mount_gen: AtomicU64,
        sessions: Mutex<BTreeMap<String, InteractiveSession>>,
        jobs: Mutex<BTreeMap<String, ActiveJob>>,
        services: Mutex<BTreeMap<String, ManagedService>>,
        active_jobs: AtomicUsize,
        reclaim_in_flight: AtomicBool,
        slot_in_use: Mutex<[bool; POOL_SLOTS]>,
        slot_cgroups: [Mutex<Option<SlotCgroup>>; POOL_SLOTS],
        slot_offline_netns: [Mutex<Option<CString>>; POOL_SLOTS],
        last_ports: Mutex<Vec<u16>>,
    }

    impl BrokerState {
        fn new() -> Self {
            Self {
                started_at: Instant::now(),
                mounts: Mutex::new(BTreeMap::new()),
                next_mount_gen: AtomicU64::new(1),
                sessions: Mutex::new(BTreeMap::new()),
                jobs: Mutex::new(BTreeMap::new()),
                services: Mutex::new(BTreeMap::new()),
                active_jobs: AtomicUsize::new(0),
                reclaim_in_flight: AtomicBool::new(false),
                slot_in_use: Mutex::new([false; POOL_SLOTS]),
                slot_cgroups: std::array::from_fn(|_| Mutex::new(None)),
                slot_offline_netns: std::array::from_fn(|_| Mutex::new(None)),
                last_ports: Mutex::new(Vec::new()),
            }
        }

        fn ensure_slot_offline_netns(&self, slot: usize) -> Option<CString> {
            if slot >= POOL_SLOTS {
                return None;
            }
            let mut guard = self.slot_offline_netns[slot].lock().ok()?;
            if let Some(ref existing) = *guard {
                return Some(existing.clone());
            }
            let path = format!("/run/krun-offline-netns-{slot}");
            if ensure_pinned_isolated_netns(&path)
                && let Ok(c) = CString::new(path)
            {
                *guard = Some(c.clone());
                return Some(c);
            }
            None
        }

        fn acquire_slot(&self) -> Option<usize> {
            let mut slots = self.slot_in_use.lock().unwrap();
            for (idx, used) in slots.iter_mut().enumerate() {
                if !*used {
                    *used = true;
                    return Some(idx);
                }
            }
            None
        }

        fn release_slot(&self, slot: usize) {
            if let Ok(mut slots) = self.slot_in_use.lock()
                && slot < POOL_SLOTS
            {
                slots[slot] = false;
            }
        }
    }

    struct FrameWriter<W: Write + Send + 'static> {
        inner: Mutex<(W, Vec<u8>)>,
    }

    impl<W: Write + Send + 'static> FrameWriter<W> {
        fn new(writer: W) -> Self {
            Self {
                inner: Mutex::new((writer, Vec::with_capacity(4096))),
            }
        }

        fn send(&self, msg: &Value) -> io::Result<()> {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| io::Error::other("writer poisoned"))?;
            let (writer, buf) = &mut *guard;
            buf.clear();
            buf.extend_from_slice(&[0u8; 4]);
            serde_json::to_writer(&mut *buf, msg).map_err(io::Error::other)?;
            let payload_len = buf.len() - 4;
            if payload_len == 0 || payload_len > crate::protocol::MAX_BROKER_FRAME {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "broker frame out of bounds",
                ));
            }
            buf[..4].copy_from_slice(&(payload_len as u32).to_be_bytes());
            writer.write_all(buf)?;
            writer.flush()
        }
    }

    fn cgroup_v2_available() -> bool {
        static AVAIL: OnceLock<bool> = OnceLock::new();
        *AVAIL.get_or_init(|| Path::new("/sys/fs/cgroup/cgroup.controllers").exists())
    }

    struct ExecTask {
        id: String,
        msg: Value,
        cancel_flag: Arc<AtomicBool>,
    }

    struct WorkerPoolInner {
        queue: VecDeque<ExecTask>,
        active_workers: usize,
        total_workers: usize,
        closed: bool,
    }

    /// Lazily-grown reusable thread pool (up to `POOL_SLOTS + 2` workers) eliminating per-exec
    /// OS thread creation (`clone` + stack `mmap`/`munmap`) on warm runs while adding 0ms at boot.
    struct ExecWorkerPool<W: Write + Send + 'static> {
        inner: Arc<(Mutex<WorkerPoolInner>, Condvar)>,
        state: Arc<BrokerState>,
        tx: Arc<FrameWriter<W>>,
    }

    impl<W: Write + Send + 'static> ExecWorkerPool<W> {
        fn new(state: Arc<BrokerState>, tx: Arc<FrameWriter<W>>) -> Self {
            Self {
                inner: Arc::new((
                    Mutex::new(WorkerPoolInner {
                        queue: VecDeque::new(),
                        active_workers: 0,
                        total_workers: 0,
                        closed: false,
                    }),
                    Condvar::new(),
                )),
                state,
                tx,
            }
        }

        fn submit(&self, task: ExecTask) {
            let mut spawn = false;
            {
                let (lock, cv) = &*self.inner;
                let mut g = lock.lock().unwrap();
                g.queue.push_back(task);
                let needed = (g.active_workers + g.queue.len()).min(POOL_SLOTS + 2);
                if g.total_workers < needed {
                    g.total_workers += 1;
                    spawn = true;
                }
                cv.notify_one();
            }
            if spawn {
                let inner = Arc::clone(&self.inner);
                let state = Arc::clone(&self.state);
                let tx = Arc::clone(&self.tx);
                let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || {
                    let (lock, cv) = &*inner;
                    loop {
                        let task = {
                            let mut g = lock.lock().unwrap();
                            loop {
                                if let Some(t) = g.queue.pop_front() {
                                    g.active_workers += 1;
                                    break Some(t);
                                }
                                if g.closed {
                                    break None;
                                }
                                g = cv.wait(g).unwrap();
                            }
                        };
                        let Some(t) = task else { break };
                        run_broker_exec(
                            t.id,
                            t.msg,
                            Arc::clone(&state),
                            Arc::clone(&tx),
                            t.cancel_flag,
                        );
                        if let Ok(mut g) = lock.lock() {
                            g.active_workers = g.active_workers.saturating_sub(1);
                        }
                    }
                });
            }
        }

        fn close(&self) {
            let (lock, cv) = &*self.inner;
            if let Ok(mut g) = lock.lock() {
                g.closed = true;
                cv.notify_all();
            }
        }

        /// Spawn 1 idle worker right after sending `ready` so the 1st exec avoids thread spawn.
        fn prewarm_one(&self) {
            let spawn = {
                let (lock, _) = &*self.inner;
                let mut g = lock.lock().unwrap();
                if g.total_workers == 0 && !g.closed {
                    g.total_workers = 1;
                    true
                } else {
                    false
                }
            };
            if spawn {
                let inner = Arc::clone(&self.inner);
                let state = Arc::clone(&self.state);
                let tx = Arc::clone(&self.tx);
                let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || {
                    let (lock, cv) = &*inner;
                    loop {
                        let task = {
                            let mut g = lock.lock().unwrap();
                            loop {
                                if let Some(t) = g.queue.pop_front() {
                                    g.active_workers += 1;
                                    break Some(t);
                                }
                                if g.closed {
                                    break None;
                                }
                                g = cv.wait(g).unwrap();
                            }
                        };
                        let Some(t) = task else { break };
                        run_broker_exec(
                            t.id,
                            t.msg,
                            Arc::clone(&state),
                            Arc::clone(&tx),
                            t.cancel_flag,
                        );
                        if let Ok(mut g) = lock.lock() {
                            g.active_workers = g.active_workers.saturating_sub(1);
                        }
                    }
                });
            }
        }
    }

    fn init_cgroup_v2_controllers() -> Vec<String> {
        if !cgroup_v2_available() {
            return Vec::new();
        }
        // Enable cpu, memory, pids (and best-effort io) on the root cgroup so every child
        // `krun-slot-*` and `krun-svc-*` cgroup actually enforces memory.max/pids.max/cpu.max.
        for spec in ["+cpu +memory +pids", "+io"] {
            let _ = fs::write("/sys/fs/cgroup/cgroup.subtree_control", spec);
        }
        fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")
            .unwrap_or_default()
            .split_whitespace()
            .map(ToOwned::to_owned)
            .collect()
    }

    fn disable_unprivileged_userns() {
        // Defense-in-depth: block unprivileged CLONE_NEWUSER across unshare/clone/clone3
        // (eliminating the SharedRoot-class kernel privilege escalation vector).
        let _ = fs::write("/proc/sys/user/max_user_namespaces", "0\n");
    }

    fn swap_max_available() -> bool {
        Path::new("/sys/fs/cgroup/memory.swap.max").exists()
    }

    fn read_self_rss_bytes() -> u64 {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map(|pages| pages.saturating_mul(page_size))
            .unwrap_or(0)
    }

    fn read_self_open_fds() -> usize {
        fs::read_dir("/proc/self/fd")
            .map(|it| it.count())
            .unwrap_or(0)
    }

    fn current_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn statvfs_bytes(path: &str) -> (u64, u64) {
        let Ok(c_path) = CString::new(path) else {
            return (0, 0);
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            return (0, 0);
        }
        let frsize = (st.f_frsize as u64).max(st.f_bsize as u64).max(1);
        let total = (st.f_blocks as u64).saturating_mul(frsize);
        let avail = (st.f_bavail as u64).saturating_mul(frsize);
        (total, avail)
    }

    #[derive(Debug, Default, Clone, Copy)]
    struct CgroupJobTelemetry {
        oom_killed: bool,
        memory_peak_bytes: u64,
        cpu_time_ms: u64,
        pids_peak: u64,
    }

    struct CgroupSlotGuard {
        path: Option<PathBuf>,
        dir_cstr: Option<CString>,
        procs_cstr: Option<CString>,
        mem_events_cstr: Option<CString>,
        mem_peak_cstr: Option<CString>,
        cpu_stat_cstr: Option<CString>,
        pids_peak_cstr: Option<CString>,
        kill_cstr: Option<CString>,
        events_cstr: Option<CString>,
        base_oom_kills: u64,
        base_cpu_usec: u64,
        persistent: bool,
        clean_exit: bool,
        slot_index: Option<usize>,
        slot: Option<usize>,
        state: Arc<BrokerState>,
    }

    impl CgroupSlotGuard {
        fn configure_dir(
            dir: &Path,
            memory_max_bytes: Option<u64>,
            pids_max: Option<u64>,
            cpu_quota_percent: Option<u64>,
        ) {
            let _ = fs::create_dir_all(dir);
            if let Some(mem) = memory_max_bytes {
                let _ = fs::write(dir.join("memory.max"), mem.to_string());
                let _ = fs::write(dir.join("memory.swap.max"), "0");
            }
            if let Some(pids) = pids_max {
                let _ = fs::write(dir.join("pids.max"), pids.to_string());
            }
            if let Some(pct) = cpu_quota_percent {
                let clamped = pct.clamp(1, 1600);
                let _ = fs::write(dir.join("cpu.max"), format!("{} 100000", clamped * 1000));
            }
        }

        fn enter(
            state: Arc<BrokerState>,
            memory_max_bytes: Option<u64>,
            pids_max: Option<u64>,
            cpu_quota_percent: Option<u64>,
        ) -> Option<Self> {
            let slot = state.acquire_slot()?;
            let mut guard = Self {
                path: None,
                dir_cstr: None,
                procs_cstr: None,
                mem_events_cstr: None,
                mem_peak_cstr: None,
                cpu_stat_cstr: None,
                pids_peak_cstr: None,
                kill_cstr: None,
                events_cstr: None,
                base_oom_kills: 0,
                base_cpu_usec: 0,
                persistent: true,
                clean_exit: false,
                slot_index: Some(slot),
                slot: Some(slot),
                state: Arc::clone(&state),
            };
            if cgroup_v2_available()
                && let Ok(mut slot_cg) = state.slot_cgroups[slot].lock()
            {
                if slot_cg.is_none() {
                    *slot_cg = SlotCgroup::new(slot);
                }
                if let Some(sc) = slot_cg.as_mut() {
                    if sc.cached_mem != memory_max_bytes {
                        match memory_max_bytes {
                            Some(mem) => {
                                write_cpath_bytes(&sc.mem_max, mem.to_string().as_bytes());
                                write_cpath_bytes(&sc.mem_swap_max, b"0");
                            }
                            None => {
                                write_cpath_bytes(&sc.mem_max, b"max");
                                write_cpath_bytes(&sc.mem_swap_max, b"max");
                            }
                        }
                        sc.cached_mem = memory_max_bytes;
                    }
                    if sc.cached_pids != pids_max {
                        match pids_max {
                            Some(pids) => write_cpath_bytes(&sc.pids_max, pids.to_string().as_bytes()),
                            None => write_cpath_bytes(&sc.pids_max, b"max"),
                        }
                        sc.cached_pids = pids_max;
                    }
                    if sc.cached_cpu != cpu_quota_percent {
                        match cpu_quota_percent {
                            Some(pct) => {
                                let clamped = pct.clamp(1, 1600);
                                let spec = format!("{} 100000", clamped * 1000);
                                write_cpath_bytes(&sc.cpu_max, spec.as_bytes());
                            }
                            None => write_cpath_bytes(&sc.cpu_max, b"max 100000"),
                        }
                        sc.cached_cpu = cpu_quota_percent;
                    }
                    // Snapshot monotonic counters and reset writable peaks (Linux 6.12+).
                    let mut buf = [0u8; 512];
                    guard.base_oom_kills =
                        parse_cgroup_memory_events_oom(read_cpath_stack(&sc.mem_events, &mut buf));
                    guard.base_cpu_usec =
                        parse_cgroup_cpu_usage_usec(read_cpath_stack(&sc.cpu_stat, &mut buf));
                    write_cpath_bytes(&sc.mem_peak, b"1");
                    write_cpath_bytes(&sc.pids_peak, b"1");
                    guard.path = Some(sc.dir.clone());
                    guard.dir_cstr = Some(sc.dir_cstr.clone());
                    guard.procs_cstr = Some(sc.procs.clone());
                    guard.mem_events_cstr = Some(sc.mem_events.clone());
                    guard.mem_peak_cstr = Some(sc.mem_peak.clone());
                    guard.cpu_stat_cstr = Some(sc.cpu_stat.clone());
                    guard.pids_peak_cstr = Some(sc.pids_peak.clone());
                    guard.kill_cstr = Some(sc.kill.clone());
                    guard.events_cstr = Some(sc.events.clone());
                }
            }
            Some(guard)
        }

        fn enter_named(
            state: Arc<BrokerState>,
            name: &str,
            memory_max_bytes: Option<u64>,
            pids_max: Option<u64>,
            cpu_quota_percent: Option<u64>,
        ) -> Self {
            let mut cg_path = None;
            let mut dir_cstr = None;
            let mut procs_cstr = None;
            let mut kill_cstr = None;
            if cgroup_v2_available() {
                let seq = CGROUP_GEN.fetch_add(1, Ordering::Relaxed);
                let safe: String = name
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .take(40)
                    .collect();
                let dir_str = format!("/sys/fs/cgroup/krun-svc-{safe}-{seq}");
                let dir = PathBuf::from(&dir_str);
                Self::configure_dir(&dir, memory_max_bytes, pids_max, cpu_quota_percent);
                dir_cstr = CString::new(dir_str.as_str()).ok();
                procs_cstr = CString::new(format!("{dir_str}/cgroup.procs")).ok();
                kill_cstr = CString::new(format!("{dir_str}/cgroup.kill")).ok();
                cg_path = Some(dir);
            }
            Self {
                path: cg_path,
                dir_cstr,
                procs_cstr,
                mem_events_cstr: None,
                mem_peak_cstr: None,
                cpu_stat_cstr: None,
                pids_peak_cstr: None,
                kill_cstr,
                events_cstr: None,
                base_oom_kills: 0,
                base_cpu_usec: 0,
                persistent: false,
                clean_exit: false,
                slot_index: None,
                slot: None,
                state,
            }
        }

        fn dir_cpath(&self) -> Option<&CString> {
            self.dir_cstr.as_ref()
        }

        fn procs_cpath(&self) -> Option<CString> {
            self.procs_cstr.clone()
        }

        fn attach_pid(&self, pid: u32) {
            if let Some(p) = &self.procs_cstr {
                let s = pid.to_string();
                write_cpath_bytes(p, s.as_bytes());
            }
        }

        fn read_telemetry(&self) -> CgroupJobTelemetry {
            let (Some(me), Some(mp), Some(cs), Some(pp)) = (
                &self.mem_events_cstr,
                &self.mem_peak_cstr,
                &self.cpu_stat_cstr,
                &self.pids_peak_cstr,
            ) else {
                return CgroupJobTelemetry::default();
            };
            let mut buf = [0u8; 512];
            let oom_kills = parse_cgroup_memory_events_oom(read_cpath_stack(me, &mut buf));
            let memory_peak_bytes = read_cpath_stack(mp, &mut buf)
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            let cpu_usec = parse_cgroup_cpu_usage_usec(read_cpath_stack(cs, &mut buf));
            let pids_peak = read_cpath_stack(pp, &mut buf)
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            CgroupJobTelemetry {
                oom_killed: oom_kills > self.base_oom_kills,
                memory_peak_bytes,
                cpu_time_ms: cpu_usec.saturating_sub(self.base_cpu_usec) / 1000,
                pids_peak,
            }
        }

        fn kill_all(&self) {
            if let Some(k) = &self.kill_cstr {
                write_cpath_bytes(k, b"1");
            }
        }

        fn drain_persistent_populated(&self) {
            let Some(ev) = &self.events_cstr else {
                return;
            };
            let mut buf = [0u8; 512];
            for _ in 0..25 {
                if read_cpath_stack(ev, &mut buf)
                    .lines()
                    .any(|l| l == "populated 0")
                {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }

        fn release_slot_now(&mut self, clean: bool) {
            self.clean_exit = clean;
            if self.persistent && !clean {
                self.kill_all();
                self.drain_persistent_populated();
            }
            if let Some(slot) = self.slot.take() {
                self.state.release_slot(slot);
            }
        }
    }

    impl Drop for CgroupSlotGuard {
        fn drop(&mut self) {
            if self.persistent {
                if !self.clean_exit {
                    self.kill_all();
                    self.drain_persistent_populated();
                }
            } else if let Some(dir) = &self.path {
                self.kill_all();
                for _ in 0..25 {
                    if fs::remove_dir(dir).is_ok() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
            if let Some(slot) = self.slot.take() {
                self.state.release_slot(slot);
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct MountGrantInput {
        lease_id: Option<String>,
        host_path: Option<String>,
        guest_path: String,
        #[serde(default)]
        read_only: bool,
        #[serde(default)]
        ext4_cache_subdirs: Vec<String>,
    }

    fn workspace_cache_bucket(host_path: Option<&str>, lease_id: &str) -> String {
        if let Some(hp) = host_path {
            let norm = hp.trim().replace('\\', "/").to_ascii_lowercase();
            let mut h: u64 = 0xcbf29ce484222325;
            for b in norm.as_bytes() {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x100000001b3);
            }
            return format!("ws-{h:016x}");
        }
        lease_id.to_owned()
    }

    fn bring_up_loopback() {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if fd < 0 {
            return;
        }
        #[repr(C)]
        struct IfReqAddr {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_addr: libc::sockaddr_in,
        }
        #[repr(C)]
        struct IfReqFlags {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        name[0] = b'l' as libc::c_char;
        name[1] = b'o' as libc::c_char;
        let addr = IfReqAddr {
            ifr_name: name,
            ifr_addr: libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_be_bytes([127, 0, 0, 1]).to_be(),
                },
                sin_zero: [0; 8],
            },
        };
        let mask = IfReqAddr {
            ifr_name: name,
            ifr_addr: libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_be_bytes([255, 0, 0, 0]).to_be(),
                },
                sin_zero: [0; 8],
            },
        };
        let flags = IfReqFlags {
            ifr_name: name,
            ifr_flags: (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as libc::c_short,
            _pad: [0; 22],
        };
        unsafe {
            let _ = libc::ioctl(fd, libc::SIOCSIFADDR as _, &addr);
            let _ = libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &mask);
            let _ = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &flags);
            libc::close(fd);
        }
    }

    fn ensure_pinned_isolated_netns(path: &str) -> bool {
        let ns_path = Path::new(path);
        let _ = fs::create_dir_all("/run");
        let Ok(c_ns) = CString::new(path) else {
            return false;
        };
        if ns_path.exists() {
            let fd = unsafe { libc::open(c_ns.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd >= 0 {
                let mut st: libc::statfs = unsafe { std::mem::zeroed() };
                let is_nsfs = unsafe { libc::fstatfs(fd, &mut st) } == 0
                    && st.f_type == 0x6e73_6673;
                unsafe { libc::close(fd) };
                if is_nsfs {
                    return true;
                }
            }
        }
        let _ = fs::OpenOptions::new().create(true).write(true).open(ns_path);
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return false;
        }
        if pid == 0 {
            unsafe {
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(1);
                }
                bring_up_loopback();
                let self_ns = c"/proc/self/ns/net";
                if libc::mount(
                    self_ns.as_ptr(),
                    c_ns.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(2);
                }
                libc::_exit(0);
            }
        }
        let mut st: libc::c_int = 0;
        unsafe {
            let _ = libc::waitpid(pid, &mut st, 0);
        }
        libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
    }

    /// Pin a dedicated zero-internet network namespace (lo UP only, no eth0) at
    /// `/run/krun-loopback-netns`.
    fn init_loopback_netns() -> bool {
        ensure_pinned_isolated_netns(LOOPBACK_NETNS_PATH)
    }

    fn init_empty_mask_dir() {
        let path = "/run/.krun-empty";
        let _ = fs::create_dir_all(path);
        let Ok(c_path) = CString::new(path) else {
            return;
        };
        let tmpfs = c"tmpfs";
        let opts = c"size=4k,mode=0000";
        let rc = unsafe {
            libc::mount(
                tmpfs.as_ptr(),
                c_path.as_ptr(),
                tmpfs.as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                opts.as_ptr().cast(),
            )
        };
        if rc == 0 {
            let _ = EMPTY_MASK_CSTR.set(c_path);
        }
    }

    /// Execute closure `f` inside `/run/krun-loopback-netns` on the current thread only,
    /// then restore the original network namespace.
    pub(crate) fn with_loopback_netns<T>(f: impl FnOnce() -> T) -> Option<T> {
        let c_root = c"/proc/thread-self/ns/net";
        let c_lb = CString::new(LOOPBACK_NETNS_PATH).ok()?;
        let root_fd = unsafe { libc::open(c_root.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if root_fd < 0 {
            return None;
        }
        let lb_fd = unsafe { libc::open(c_lb.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if lb_fd < 0 {
            unsafe { libc::close(root_fd) };
            return None;
        }
        let entered = unsafe { libc::setns(lb_fd, libc::CLONE_NEWNET) } == 0;
        unsafe { libc::close(lb_fd) };
        if !entered {
            unsafe { libc::close(root_fd) };
            return None;
        }
        let out = f();
        unsafe {
            let _ = libc::setns(root_fd, libc::CLONE_NEWNET);
            libc::close(root_fd);
        }
        Some(out)
    }

    pub(crate) fn connect_guest_loopback_port(port: u16, timeout: Duration) -> io::Result<TcpStream> {
        let v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into();
        if let Ok(s) = TcpStream::connect_timeout(&v4, timeout) {
            let _ = s.set_nodelay(true);
            return Ok(s);
        }
        let v6 = std::net::SocketAddrV6::new(std::net::Ipv6Addr::LOCALHOST, port, 0, 0).into();
        if let Ok(s) = TcpStream::connect_timeout(&v6, timeout) {
            let _ = s.set_nodelay(true);
            return Ok(s);
        }
        if let Some(res) = with_loopback_netns(|| {
            TcpStream::connect_timeout(&v4, timeout)
                .or_else(|_| TcpStream::connect_timeout(&v6, timeout))
        }) {
            if let Ok(ref s) = res {
                let _ = s.set_nodelay(true);
            }
            return res;
        }
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "loopback port not listening"))
    }

    static CACHE_ROOT_PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    static CACHE_TMP_CSTR: std::sync::OnceLock<CString> = std::sync::OnceLock::new();

    fn parse_guest_block_mounts() -> Vec<(String, String, bool)> {
        let Ok(raw) = std::env::var("KRUN_GUEST_BLOCK_MOUNTS") else {
            return Vec::new();
        };
        let Ok(decoded) = crate::protocol::decode_guest_env_json(&raw) else {
            return Vec::new();
        };
        let Ok(mounts) = serde_json::from_str::<Vec<crate::protocol::BlockMount>>(&decoded) else {
            return Vec::new();
        };
        mounts
            .into_iter()
            .map(|m| (m.block_id, m.guest, m.read_only))
            .collect()
    }

    fn cache_root() -> &'static str {
        CACHE_ROOT_PATH.get_or_init(|| {
            if let Ok(env_root) = std::env::var("KRUN_CACHE_ROOT")
                && !env_root.trim().is_empty()
            {
                return env_root;
            }
            for (tag, guest, ro) in parse_guest_block_mounts() {
                if !ro && tag.starts_with("krun-cache-") {
                    return guest;
                }
            }
            DEFAULT_CACHE_ROOT.to_owned()
        })
    }

    fn init_cache_paths() {
        let root = cache_root();
        if let Ok(c) = CString::new(format!("{root}/.tmp")) {
            let _ = CACHE_TMP_CSTR.set(c);
        }
    }

    fn configured_ro_mount_paths() -> Vec<String> {
        let mut out = Vec::new();
        for (_, guest, ro) in parse_guest_block_mounts() {
            if ro && Path::new(&guest).exists() && !out.contains(&guest) {
                out.push(guest);
            }
        }
        if Path::new("/opt/krun").exists() && !out.iter().any(|p| p == "/opt/krun") {
            out.push("/opt/krun".to_owned());
        }
        out
    }

    fn ensure_persistent_tool_dirs() {
        init_cache_paths();
        let root = Path::new(cache_root());
        if !root.exists() {
            return;
        }
        for name in PERSISTENT_TOOL_CACHE_DIRS
            .iter()
            .copied()
            .chain(["npm-global/bin", "npm-global/lib"])
        {
            let dir = root.join(name);
            let _ = fs::create_dir_all(&dir);
            if let Ok(c_path) = CString::new(dir.to_string_lossy().as_bytes()) {
                unsafe {
                    let _ = libc::chown(c_path.as_ptr(), 2000, 2000);
                    let mode = if name == ".tmp" { 0o1777 } else { 0o755 };
                    let _ = libc::chmod(c_path.as_ptr(), mode);
                }
            }
        }
    }

    /// Async-signal-safe attachment of current process (`0`) into `cgroup.procs`.
    unsafe fn attach_self_to_cgroup_raw(cg_procs: Option<&CString>) {
        if let Some(p) = cg_procs {
            let fd = unsafe { libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd >= 0 {
                let _ = unsafe { libc::write(fd, b"0\n".as_ptr().cast(), 2) };
                unsafe { libc::close(fd) };
            }
        }
    }

    /// Async-signal-safe seccomp-bpf installation (requires `PR_SET_NO_NEW_PRIVS` already set).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    unsafe fn install_seccomp_filter_raw(insns: &[SockFilter]) -> io::Result<()> {
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }
        if insns.is_empty() || insns.len() > u16::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid seccomp filter"));
        }
        let prog = SockFprog {
            len: insns.len() as u16,
            filter: insns.as_ptr(),
        };
        if unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                (&raw const prog) as libc::c_ulong,
                0,
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    unsafe fn install_seccomp_filter_raw(_insns: &[SockFilter]) -> io::Result<()> {
        Ok(())
    }

    /// Async-signal-safe namespace + mount setup (no allocations!).
    #[allow(clippy::too_many_arguments)]
    unsafe fn apply_mount_and_ns_isolation_raw(
        net_mode: NetIsolation,
        pinned_netns_cpath: Option<&CString>,
        new_pid_ns: bool,
        already_unshared: bool,
        lease_binds: &[(CString, CString, bool)],
        cache_binds: &[(CString, CString)],
        ro_locks: &[CString],
        mask_mnt_ws: bool,
        mask_run_krun: bool,
        expose_ssh_agent: bool,
    ) -> io::Result<bool> {
        let mut pid_ns_entered = already_unshared && new_pid_ns;
        let use_pinned_offline = net_mode == NetIsolation::Offline && pinned_netns_cpath.is_some();
        if !already_unshared {
            let mut flags = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
            if net_mode == NetIsolation::Offline && !use_pinned_offline {
                flags |= libc::CLONE_NEWNET;
            }
            let rc = if new_pid_ns {
                let r = unsafe { libc::unshare(flags | libc::CLONE_NEWPID) };
                if r == 0 {
                    pid_ns_entered = true;
                    0
                } else {
                    unsafe { libc::unshare(flags) }
                }
            } else {
                unsafe { libc::unshare(flags) }
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        } else if net_mode == NetIsolation::Offline && !use_pinned_offline {
            if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        match net_mode {
            NetIsolation::Offline => {
                if let Some(ns_c) = pinned_netns_cpath {
                    let fd = unsafe { libc::open(ns_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                    if fd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let set_rc = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
                    let set_err = io::Error::last_os_error();
                    unsafe { libc::close(fd) };
                    if set_rc != 0 {
                        return Err(set_err);
                    }
                } else {
                    bring_up_loopback();
                }
            }
            NetIsolation::Loopback => {
                let ns_c = pinned_netns_cpath.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "loopback netns unavailable")
                })?;
                let fd = unsafe { libc::open(ns_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                let set_rc = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
                let set_err = io::Error::last_os_error();
                unsafe { libc::close(fd) };
                if set_rc != 0 {
                    return Err(set_err);
                }
            }
            NetIsolation::Online => {}
        }

        let root = c"/";
        unsafe {
            if libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        for (src, dst, ro) in lease_binds {
            unsafe {
                if libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                if *ro
                    && libc::mount(
                        std::ptr::null(),
                        dst.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                        std::ptr::null(),
                    ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        let tmpfs = c"tmpfs";
        let mask_opts = c"size=4k,mode=0000";
        let empty_mask = EMPTY_MASK_CSTR.get();
        if mask_mnt_ws {
            let ws_root = c"/mnt/ws";
            let rc = unsafe {
                if let Some(src) = empty_mask {
                    libc::mount(
                        src.as_ptr(),
                        ws_root.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                } else {
                    libc::mount(
                        tmpfs.as_ptr(),
                        ws_root.as_ptr(),
                        tmpfs.as_ptr(),
                        libc::MS_RDONLY,
                        mask_opts.as_ptr().cast(),
                    )
                }
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if expose_ssh_agent {
            let agent_dir = c"/run/krun-agent";
            let agent_src = c"/run/krun/ssh-agent.sock";
            let agent_dst = c"/run/krun-agent/ssh-agent.sock";
            let agent_opts = c"size=64k,mode=0755";
            let rc = unsafe {
                libc::mount(
                    tmpfs.as_ptr(),
                    agent_dir.as_ptr(),
                    tmpfs.as_ptr(),
                    0,
                    agent_opts.as_ptr().cast(),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = unsafe {
                libc::open(
                    agent_dst.as_ptr(),
                    libc::O_CREAT | libc::O_RDONLY | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                libc::close(fd);
            }
            let bind_rc = unsafe {
                libc::mount(
                    agent_src.as_ptr(),
                    agent_dst.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            if bind_rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if mask_run_krun {
            let run_krun = c"/run/krun";
            let rc = unsafe {
                if let Some(src) = empty_mask {
                    libc::mount(
                        src.as_ptr(),
                        run_krun.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                } else {
                    libc::mount(
                        tmpfs.as_ptr(),
                        run_krun.as_ptr(),
                        tmpfs.as_ptr(),
                        libc::MS_RDONLY,
                        mask_opts.as_ptr().cast(),
                    )
                }
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for ro in ro_locks {
            unsafe {
                if libc::mount(
                    ro.as_ptr(),
                    ro.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                ) == 0
                {
                    let _ = libc::mount(
                        std::ptr::null(),
                        ro.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                        std::ptr::null(),
                    );
                }
            }
        }
        if let Some(big_tmp) = CACHE_TMP_CSTR.get() {
            for target in [c"/tmp", c"/var/tmp"] {
                unsafe {
                    let _ = libc::mount(
                        big_tmp.as_ptr(),
                        target.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    );
                }
            }
        }
        for (src, dst) in cache_binds {
            unsafe {
                let _ = libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                );
            }
        }
        // Isolate POSIX shared memory / semaphores per job with guaranteed 1777
        // permissions so multiprocessing, joblib, and DataLoader run cleanly as
        // uid=2000 without leaking /dev/shm segments across concurrent jobs.
        let shm_dir = c"/dev/shm";
        let shm_opts = c"mode=1777";
        unsafe {
            let _ = libc::mount(
                tmpfs.as_ptr(),
                shm_dir.as_ptr(),
                tmpfs.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                shm_opts.as_ptr().cast(),
            );
        }
        if !pid_ns_entered {
            let proc_str = c"proc";
            let proc_dir = c"/proc";
            let hidepid = c"hidepid=2";
            unsafe {
                let _ = libc::mount(
                    proc_str.as_ptr(),
                    proc_dir.as_ptr(),
                    proc_str.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    hidepid.as_ptr().cast(),
                );
            }
        }
        Ok(pid_ns_entered)
    }

    /// Async-signal-safe privilege drop, rlimits, dumpable=0, no_new_privs, seccomp, chdir.
    unsafe fn drop_privs_and_harden_raw(
        uid: u32,
        gid: u32,
        seccomp_insns: &[SockFilter],
        cwd: Option<&CString>,
        max_file_size_bytes: Option<u64>,
    ) -> io::Result<()> {
        unsafe {
            // Core dumps disabled (RLIMIT_CORE = 0).
            let zero_lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_lim);
            // Optional per-job disk write cap (RLIMIT_FSIZE) prevents runaway file writes.
            if let Some(max_bytes) = max_file_size_bytes {
                let lim = libc::rlimit {
                    rlim_cur: max_bytes as libc::rlim_t,
                    rlim_max: max_bytes as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &lim);
            }
            // Cap BOTH soft and hard RLIMIT_NOFILE at <= 4096 so unprivileged workloads cannot raise it.
            let mut nofile = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut nofile) == 0 {
                let cap = 4096u64.min(nofile.rlim_max as u64) as libc::rlim_t;
                let target = libc::rlimit {
                    rlim_cur: cap,
                    rlim_max: cap,
                };
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &target);
            }
            // Use raw Linux syscalls rather than musl libc::setgroups/setresgid/setresuid,
            // which invoke __synccall() and acquire musl's global __tl_lock (unsafe after raw SYS_clone3).
            if libc::geteuid() == 0
                && libc::syscall(libc::SYS_setgroups, 0usize, 0usize) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_setresgid, gid, gid, gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::syscall(libc::SYS_setresuid, uid, uid, uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            install_seccomp_filter_raw(seccomp_insns)?;
            if let Some(dir) = cwd
                && libc::chdir(dir.as_ptr()) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_child_isolation(
        net_mode: NetIsolation,
        loopback_ns_cpath: Option<&CString>,
        uid: u32,
        gid: u32,
        lease_binds: &[(CString, CString, bool)],
        cache_binds: &[(CString, CString)],
        ro_locks: &[CString],
        cwd: Option<&CString>,
        cg_procs: Option<&CString>,
        seccomp_insns: &[SockFilter],
        mask_mnt_ws: bool,
        mask_run_krun: bool,
        expose_ssh_agent: bool,
        max_file_size_bytes: Option<u64>,
    ) -> io::Result<()> {
        unsafe {
            attach_self_to_cgroup_raw(cg_procs);
            let _ = apply_mount_and_ns_isolation_raw(
                net_mode,
                loopback_ns_cpath,
                false,
                false,
                lease_binds,
                cache_binds,
                ro_locks,
                mask_mnt_ws,
                mask_run_krun,
                expose_ssh_agent,
            )?;
            drop_privs_and_harden_raw(uid, gid, seccomp_insns, cwd, max_file_size_bytes)
        }
    }

    fn sci_pack_is_active() -> bool {
        static ACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ACTIVE.get_or_init(|| {
            Path::new(SCI_PACK_SITE_PACKAGES).is_dir() || Path::new(SCI_PACK_BIN).is_dir()
        })
    }

    fn guest_default_threads() -> u8 {
        static THREADS: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
        *THREADS.get_or_init(|| {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(1, 64) as u8)
                .unwrap_or(2)
        })
    }

    fn should_expose_ssh_agent(net_mode: NetIsolation, msg: &Value) -> bool {
        net_mode == NetIsolation::Online
            && msg.get("sshAgent").and_then(Value::as_bool).unwrap_or(true)
            && Path::new(crate::protocol::HOST_SSH_AGENT_SOCKET).exists()
    }

    fn build_merged_job_env(
        env_map: Option<&serde_json::Map<String, Value>>,
        expose_ssh_agent: bool,
    ) -> Vec<(String, String)> {
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        if let Some(m) = env_map {
            for (k, v) in m {
                if let Some(val) = v.as_str() {
                    pairs.push((k.as_str(), val));
                }
            }
        }
        let mut out = merge_job_env(&pairs, sci_pack_is_active(), guest_default_threads());
        if expose_ssh_agent && !out.iter().any(|(k, _)| k == "SSH_AUTH_SOCK") {
            out.push((
                "SSH_AUTH_SOCK".to_owned(),
                crate::protocol::GUEST_JOB_SSH_AGENT_SOCKET.to_owned(),
            ));
        }
        out
    }

    fn resolve_executable_path(program: &str, merged_env: &[(String, String)]) -> Option<CString> {
        if program.contains('/') {
            return CString::new(program).ok();
        }
        let path_val = merged_env
            .iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.as_str())
            .unwrap_or(DEFAULT_GUEST_PATH);
        for dir in path_val.split(':') {
            if dir.is_empty() {
                continue;
            }
            let cand = Path::new(dir).join(program);
            if let Ok(meta) = fs::metadata(&cand)
                && meta.is_file()
                && (meta.mode() & 0o111) != 0
                && let Ok(c) = CString::new(cand.to_string_lossy().as_bytes())
            {
                return Some(c);
            }
        }
        CString::new(program).ok()
    }

    struct SpawnedPidnsChild {
        pid: libc::pid_t,
        pidfd: Option<OwnedFd>,
        in_cgroup: bool,
        stdin: Option<File>,
        stdout: Option<File>,
        stderr: Option<File>,
    }

    impl SpawnedPidnsChild {
        fn try_wait(&self) -> io::Result<Option<i32>> {
            let mut status: libc::c_int = 0;
            let rc = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
            if rc == 0 {
                return Ok(None);
            }
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(decode_wait_status(status)))
        }

        fn wait(&self) -> io::Result<i32> {
            loop {
                let mut status: libc::c_int = 0;
                let rc = unsafe { libc::waitpid(self.pid, &mut status, 0) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                return Ok(decode_wait_status(status));
            }
        }
    }

    fn decode_wait_status(status: libc::c_int) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            1
        }
    }

    fn create_cloexec_pipe() -> io::Result<(RawFd, RawFd)> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((fds[0], fds[1]))
    }

    #[repr(C)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }

    /// Spawn an isolated job in its own dedicated Linux PID + Mount + IPC + UTS (+ Net) namespace
    /// via a single `clone3(CLONE_NEWPID|CLONE_NEWNS|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_INTO_CGROUP|CLONE_PIDFD)`
    /// syscall (eliminating the outer fork, `unshare`, and cgroup migration), with clean `fork()` fallback.
    #[allow(clippy::too_many_arguments)]
    fn spawn_isolated_pidns(
        argv: &[String],
        env_map: Option<&serde_json::Map<String, Value>>,
        want_stdin: bool,
        net_mode: NetIsolation,
        pinned_netns_cpath: Option<&CString>,
        uid: u32,
        gid: u32,
        lease_binds: &[(CString, CString, bool)],
        cache_binds: &[(CString, CString)],
        ro_locks: &[CString],
        cwd: Option<&CString>,
        cg_dir_cpath: Option<&CString>,
        cg_procs: Option<&CString>,
        seccomp_insns: &[SockFilter],
        mask_mnt_ws: bool,
        mask_run_krun: bool,
        expose_ssh_agent: bool,
        max_file_size_bytes: Option<u64>,
    ) -> io::Result<SpawnedPidnsChild> {
        let merged_env = build_merged_job_env(env_map, expose_ssh_agent);
        let exe_c = resolve_executable_path(&argv[0], &merged_env)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid argv[0]"))?;
        let mut argv_c = Vec::with_capacity(argv.len());
        for a in argv {
            argv_c.push(CString::new(a.as_str()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in argv"))?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut env_c = Vec::with_capacity(merged_env.len());
        for (k, v) in &merged_env {
            if let Ok(c) = CString::new(format!("{k}={v}")) {
                env_c.push(c);
            }
        }
        let mut env_ptrs: Vec<*const libc::c_char> = env_c.iter().map(|s| s.as_ptr()).collect();
        env_ptrs.push(std::ptr::null());

        let stdin_pipe = if want_stdin { Some(create_cloexec_pipe()?) } else { None };
        let (out_r, out_w) = create_cloexec_pipe()?;
        let (err_r, err_w) = match create_cloexec_pipe() {
            Ok(p) => p,
            Err(e) => {
                unsafe {
                    libc::close(out_r);
                    libc::close(out_w);
                    if let Some((sr, sw)) = stdin_pipe {
                        libc::close(sr);
                        libc::close(sw);
                    }
                }
                return Err(e);
            }
        };

        let cg_dir_fd: RawFd = cg_dir_cpath
            .map(|p| unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) })
            .unwrap_or(-1);

        const CLONE_PIDFD: u64 = 0x0000_1000;
        const CLONE_INTO_CGROUP: u64 = 0x0000_0002_0000_0000;
        let mut pidfd_out: libc::c_int = -1;
        let mut used_clone3 = false;
        let mut in_cgroup = false;
        let pid: libc::pid_t = {
            let mut flags = (libc::CLONE_NEWPID | libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS) as u64
                | CLONE_PIDFD;
            if cg_dir_fd >= 0 {
                flags |= CLONE_INTO_CGROUP;
            }
            let args = CloneArgs {
                flags,
                pidfd: (&raw mut pidfd_out) as usize as u64,
                child_tid: 0,
                parent_tid: 0,
                exit_signal: libc::SIGCHLD as u64,
                stack: 0,
                stack_size: 0,
                tls: 0,
                set_tid: 0,
                set_tid_size: 0,
                cgroup: if cg_dir_fd >= 0 { cg_dir_fd as u64 } else { 0 },
            };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_clone3,
                    &raw const args,
                    std::mem::size_of::<CloneArgs>(),
                )
            };
            if rc >= 0 {
                used_clone3 = true;
                in_cgroup = cg_dir_fd >= 0;
                rc as libc::pid_t
            } else {
                let err_no = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err_no == libc::ENOSYS || err_no == libc::EINVAL {
                    unsafe { libc::fork() }
                } else {
                    -1
                }
            }
        };

        if pid != 0 && cg_dir_fd >= 0 {
            unsafe { libc::close(cg_dir_fd) };
        }

        if pid < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(out_r);
                libc::close(out_w);
                libc::close(err_r);
                libc::close(err_w);
                if let Some((sr, sw)) = stdin_pipe {
                    libc::close(sr);
                    libc::close(sw);
                }
                if pidfd_out >= 0 {
                    libc::close(pidfd_out);
                }
            }
            return Err(err);
        }

        if pid == 0 {
            // Child process (async-signal-safe code only!).
            // When `used_clone3` is true, we are ALREADY PID 1 inside the new PID+Mount+IPC+UTS
            // namespaces and already placed in the slot cgroup — zero extra outer fork!
            unsafe {
                if !in_cgroup {
                    attach_self_to_cgroup_raw(cg_procs);
                }
                let _ = libc::setpgid(0, 0);
                libc::close(out_r);
                libc::close(err_r);
                if let Some((sr, sw)) = stdin_pipe {
                    libc::close(sw);
                    let _ = libc::dup2(sr, 0);
                    if sr > 2 {
                        libc::close(sr);
                    }
                } else {
                    let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    if devnull >= 0 {
                        let _ = libc::dup2(devnull, 0);
                        if devnull > 2 {
                            libc::close(devnull);
                        }
                    }
                }
                let _ = libc::dup2(out_w, 1);
                let _ = libc::dup2(err_w, 2);
                // Close EVERY inherited fd >= 3 (other concurrent jobs' pipe write ends,
                // broker vsock, pidfds, cgroup dir fds) in one syscall so PID 1 mini-reaper
                // (which never execve's) can never pin another job's stdout/stderr pipe open.
                if libc::syscall(
                    libc::SYS_close_range,
                    3 as libc::c_uint,
                    u32::MAX as libc::c_uint,
                    0 as libc::c_uint,
                ) != 0
                {
                    if out_w > 2 {
                        libc::close(out_w);
                    }
                    if err_w > 2 {
                        libc::close(err_w);
                    }
                }

                let pid_ns_entered = match apply_mount_and_ns_isolation_raw(
                    net_mode,
                    pinned_netns_cpath,
                    true,
                    used_clone3,
                    lease_binds,
                    cache_binds,
                    ro_locks,
                    mask_mnt_ws,
                    mask_run_krun,
                    expose_ssh_agent,
                ) {
                    Ok(v) => v,
                    Err(_) => libc::_exit(126),
                };

                if !pid_ns_entered {
                    if drop_privs_and_harden_raw(uid, gid, seccomp_insns, cwd, max_file_size_bytes).is_err() {
                        libc::_exit(126);
                    }
                    libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                    libc::_exit(127);
                }

                if !used_clone3 {
                    // Fallback fork path: enter PID 1 of the unshared PID namespace.
                    let init_pid = libc::fork();
                    if init_pid < 0 {
                        libc::_exit(126);
                    }
                    if init_pid > 0 {
                        libc::close(0);
                        libc::close(1);
                        libc::close(2);
                        let mut st: libc::c_int = 0;
                        loop {
                            let r = libc::waitpid(init_pid, &mut st, 0);
                            if r == init_pid {
                                libc::_exit(decode_wait_status(st));
                            }
                            if r < 0 && *libc::__errno_location() != libc::EINTR {
                                libc::_exit(1);
                            }
                        }
                    }
                }

                // PID 1 in the brand-new PID namespace! Mount isolated /proc with hidepid=2.
                let proc_s = c"proc";
                let proc_d = c"/proc";
                let hidepid = c"hidepid=2";
                let _ = libc::mount(
                    proc_s.as_ptr(),
                    proc_d.as_ptr(),
                    proc_s.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    hidepid.as_ptr().cast(),
                );

                // Fork PID 2 via raw SYS_clone (not musl libc::fork, which acquires
                // internal allocator/thread locks that raw SYS_clone3 intentionally bypassed).
                let worker_pid = libc::syscall(
                    libc::SYS_clone,
                    libc::SIGCHLD as libc::c_ulong,
                    0usize,
                    0usize,
                    0usize,
                    0usize,
                ) as libc::pid_t;
                if worker_pid < 0 {
                    libc::_exit(126);
                }
                if worker_pid == 0 {
                    if drop_privs_and_harden_raw(uid, gid, seccomp_insns, cwd, max_file_size_bytes).is_err() {
                        libc::_exit(126);
                    }
                    libc::execve(exe_c.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
                    libc::_exit(127);
                }

                // PID 1 mini-reaper: close stdio so EOF happens when worker & its children close them;
                // reap orphans until worker_pid exits, then _exit(code) (kernel kills any remaining procs in pidns).
                libc::close(0);
                libc::close(1);
                libc::close(2);
                loop {
                    let mut st: libc::c_int = 0;
                    let reaped = libc::waitpid(-1, &mut st, 0);
                    if reaped == worker_pid {
                        libc::_exit(decode_wait_status(st));
                    }
                    if reaped < 0 && *libc::__errno_location() != libc::EINTR {
                        libc::_exit(1);
                    }
                }
            }
        }

        // Parent closes child ends and returns handle.
        unsafe {
            libc::close(out_w);
            libc::close(err_w);
            if let Some((sr, _)) = stdin_pipe {
                libc::close(sr);
            }
        }
        Ok(SpawnedPidnsChild {
            pid,
            pidfd: if pidfd_out >= 0 {
                Some(unsafe { OwnedFd::from_raw_fd(pidfd_out) })
            } else {
                None
            },
            in_cgroup,
            stdin: stdin_pipe.map(|(_, sw)| unsafe { File::from_raw_fd(sw) }),
            stdout: Some(unsafe { File::from_raw_fd(out_r) }),
            stderr: Some(unsafe { File::from_raw_fd(err_r) }),
        })
    }

    fn open_pty_pair(cols: u16, rows: u16, uid: u32, gid: u32) -> io::Result<(File, CString)> {
        let master_fd = unsafe { libc::open(c"/dev/ptmx".as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let master = unsafe { File::from_raw_fd(master_fd) };
        let unlock: libc::c_int = 0;
        if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &unlock) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut pty_num: libc::c_uint = 0;
        if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &mut pty_num) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let ws = libc::winsize {
            ws_row: rows.max(1),
            ws_col: cols.max(1),
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let _ = libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
        }
        let slave_path = format!("/dev/pts/{pty_num}");
        let slave_c = CString::new(slave_path.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid slave pty path"))?;
        unsafe {
            let _ = libc::chown(slave_c.as_ptr(), uid, gid);
            let _ = libc::chmod(slave_c.as_ptr(), 0o600);
        }
        Ok((master, slave_c))
    }

    fn prepare_lease_binds(
        state: &BrokerState,
        mounts: &[MountGrantInput],
    ) -> (Vec<(CString, CString, bool)>, Vec<Arc<MountedLease>>) {
        let mut binds = Vec::new();
        let mut pinned = Vec::new();
        {
            let Ok(guard) = state.mounts.lock() else {
                return (binds, pinned);
            };
            for m in mounts {
                if validate_guest_mount_path(&m.guest_path).is_err() {
                    continue;
                }
                let Some(lease_id) = &m.lease_id else {
                    continue;
                };
                let Some(lease) = guard.get(lease_id) else {
                    continue;
                };
                let Some(ref fuse_dir) = lease.fuse_mount_path else {
                    continue;
                };
                let _ = fs::create_dir_all(&m.guest_path);
                if let (Ok(c_src), Ok(c_dst)) = (
                    CString::new(fuse_dir.to_string_lossy().as_bytes()),
                    CString::new(m.guest_path.as_str()),
                ) {
                    binds.push((c_src, c_dst, m.read_only || lease.read_only));
                    pinned.push(Arc::clone(lease));
                }
            }
        }
        // Flush any cached FUSE metadata from prior commands so external host edits
        // between `broker_exec` invocations are visible with 0 ms staleness.
        for lease in &pinned {
            lease.invalidate_cache();
        }
        (binds, pinned)
    }

    fn prepare_cache_binds(
        state: &BrokerState,
        mounts: &[MountGrantInput],
        uid: u32,
        gid: u32,
    ) -> Vec<(CString, CString)> {
        let mut binds = Vec::new();
        let guard = state.mounts.lock().ok();
        for m in mounts {
            if m.read_only || validate_guest_mount_path(&m.guest_path).is_err() {
                continue;
            }
            let Some(lease_id) = &m.lease_id else {
                continue;
            };
            if validate_broker_lease_id(lease_id).is_err() {
                continue;
            }
            let fuse_root = guard
                .as_ref()
                .and_then(|g| g.get(lease_id))
                .and_then(|l| l.fuse_mount_path.as_ref());
            for sub in &m.ext4_cache_subdirs {
                if validate_cache_subdir(sub).is_err() {
                    continue;
                }
                let bucket = workspace_cache_bucket(m.host_path.as_deref(), lease_id);
                let src = PathBuf::from(cache_root()).join(&bucket).join(sub);
                let check_dst = fuse_root
                    .map(|p| p.join(sub))
                    .unwrap_or_else(|| PathBuf::from(&m.guest_path).join(sub));
                let dst = PathBuf::from(&m.guest_path).join(sub);
                let _ = fs::create_dir_all(&src);
                if let Ok(c_src_perm) = CString::new(src.to_string_lossy().as_bytes()) {
                    unsafe {
                        let _ = libc::chown(c_src_perm.as_ptr(), uid, gid);
                        let _ = libc::chmod(c_src_perm.as_ptr(), 0o755);
                    }
                }
                if !check_dst.exists() {
                    let _ = fs::create_dir_all(&check_dst);
                }
                if check_dst.exists()
                    && let (Ok(c_src), Ok(c_dst)) = (
                        CString::new(src.to_string_lossy().as_bytes()),
                        CString::new(dst.to_string_lossy().as_bytes()),
                    )
                {
                    binds.push((c_src, c_dst));
                }
            }
        }
        binds
    }

    fn cached_seccomp_filter() -> &'static [SockFilter] {
        static CACHE: OnceLock<Vec<SockFilter>> = OnceLock::new();
        CACHE.get_or_init(build_seccomp_filter)
    }

    fn cached_ro_locks() -> &'static [CString] {
        static CACHE: OnceLock<Vec<CString>> = OnceLock::new();
        CACHE.get_or_init(|| {
            configured_ro_mount_paths()
                .into_iter()
                .filter_map(|p| CString::new(p).ok())
                .collect()
        })
    }

    fn default_ro_locks() -> Vec<CString> {
        cached_ro_locks().to_vec()
    }

    fn set_nonblocking_fd(fd: RawFd) {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }

    fn drain_pipe_nonblocking<W: Write + Send + 'static>(
        slot: &mut Option<File>,
        buf: &mut [u8],
        tx: &Arc<FrameWriter<W>>,
        id: &str,
        frame_type: &'static str,
    ) {
        let Some(file) = slot.as_mut() else {
            return;
        };
        loop {
            match file.read(buf) {
                Ok(0) => {
                    *slot = None;
                    return;
                }
                Ok(n) => {
                    let b64 = encode_base64(&buf[..n]);
                    if tx
                        .send(&json!({
                            "id": id,
                            "type": frame_type,
                            "data_b64": b64,
                        }))
                        .is_err()
                    {
                        *slot = None;
                        return;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => {
                    *slot = None;
                    return;
                }
            }
        }
    }

    /// Single-thread `poll()` + `pidfd_open` pipe drainer and child waiter for `broker_exec`.
    /// Avoids spawning 2 extra OS threads (and stack mmap/munmap) per command while waking
    /// immediately on output, EOF, exit, cancellation, or exact millisecond timeout.
    fn drain_pidns_pipes_and_wait<W: Write + Send + 'static>(
        spawned: &mut SpawnedPidnsChild,
        id: &str,
        tx: &Arc<FrameWriter<W>>,
        cg_guard: &CgroupSlotGuard,
        cancel_flag: &Arc<AtomicBool>,
        timeout_ms: Option<u64>,
    ) -> Result<(i32, bool)> {
        let mut stdout = spawned.stdout.take();
        let mut stderr = spawned.stderr.take();
        if let Some(ref f) = stdout {
            set_nonblocking_fd(f.as_raw_fd());
        }
        if let Some(ref f) = stderr {
            set_nonblocking_fd(f.as_raw_fd());
        }
        let pidfd: Option<OwnedFd> = spawned.pidfd.take().or_else(|| unsafe {
            let raw = libc::syscall(libc::SYS_pidfd_open, spawned.pid, 0 as libc::c_uint);
            if raw >= 0 {
                Some(OwnedFd::from_raw_fd(raw as RawFd))
            } else {
                None
            }
        });
        let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        let mut timed_out = false;
        let mut killed = false;
        let mut exit_code: Option<i32> = None;
        let mut buf = [0u8; 32 * 1024];

        while stdout.is_some() || stderr.is_some() || exit_code.is_none() {
            if !killed && cancel_flag.load(Ordering::Relaxed) {
                killed = true;
                unsafe {
                    let _ = libc::killpg(spawned.pid, libc::SIGKILL);
                }
                cg_guard.kill_all();
            }
            if !killed
                && let Some(dl) = deadline
                && Instant::now() >= dl
            {
                timed_out = true;
                killed = true;
                unsafe {
                    let _ = libc::killpg(spawned.pid, libc::SIGKILL);
                }
                cg_guard.kill_all();
            }

            let mut pfds = [libc::pollfd {
                fd: -1,
                events: 0,
                revents: 0,
            }; 3];
            let mut roles = [0u8; 3]; // 1=stdout, 2=stderr, 3=pidfd
            let mut nfds = 0usize;
            if let Some(ref f) = stdout {
                pfds[nfds] = libc::pollfd {
                    fd: f.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                roles[nfds] = 1;
                nfds += 1;
            }
            if let Some(ref f) = stderr {
                pfds[nfds] = libc::pollfd {
                    fd: f.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                roles[nfds] = 2;
                nfds += 1;
            }
            if exit_code.is_none()
                && let Some(ref pf) = pidfd
            {
                pfds[nfds] = libc::pollfd {
                    fd: pf.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                roles[nfds] = 3;
                nfds += 1;
            }

            if nfds == 0 {
                break;
            }

            let wait_ms: libc::c_int = if killed {
                10
            } else if let Some(dl) = deadline {
                let rem = dl.saturating_duration_since(Instant::now()).as_millis();
                if pidfd.is_none() {
                    rem.clamp(1, 2) as libc::c_int
                } else {
                    rem.clamp(1, 50) as libc::c_int
                }
            } else if pidfd.is_none() && stdout.is_none() && stderr.is_none() {
                1
            } else {
                // Infinite zero-CPU wait when pidfd/pipes are open; cancel kills child -> instant EOF/pidfd wake.
                -1
            };

            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, wait_ms) };
            if rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
            for i in 0..nfds {
                if pfds[i].revents == 0 {
                    continue;
                }
                match roles[i] {
                    1 => drain_pipe_nonblocking(&mut stdout, &mut buf, tx, id, "stdout"),
                    2 => drain_pipe_nonblocking(&mut stderr, &mut buf, tx, id, "stderr"),
                    3 => {
                        if exit_code.is_none() {
                            exit_code = spawned.try_wait()?;
                        }
                    }
                    _ => {}
                }
            }
            if exit_code.is_none() && (pidfd.is_none() || (stdout.is_none() && stderr.is_none())) {
                exit_code = spawned.try_wait()?;
            }
            if exit_code.is_some() && killed {
                drain_pipe_nonblocking(&mut stdout, &mut buf, tx, id, "stdout");
                drain_pipe_nonblocking(&mut stderr, &mut buf, tx, id, "stderr");
                break;
            }
        }
        let code = match exit_code {
            Some(c) => c,
            None => spawned.wait()?,
        };
        Ok((code, timed_out))
    }

    fn scan_listening_ports() -> Vec<u16> {
        let mut cur: Vec<u16> = Vec::new();
        let collect_from_proc = |ports: &mut Vec<u16>| {
            for path in ["/proc/thread-self/net/tcp", "/proc/thread-self/net/tcp6"] {
                if let Ok(text) = fs::read_to_string(path) {
                    for p in parse_proc_net_tcp_listening_ports(&text) {
                        if !ports.contains(&p) {
                            ports.push(p);
                        }
                    }
                }
            }
        };
        collect_from_proc(&mut cur);
        let _ = with_loopback_netns(|| collect_from_proc(&mut cur));
        cur.sort_unstable();
        cur
    }

    fn broadcast_listening_ports<W: Write + Send + 'static>(
        state: &BrokerState,
        tx: &FrameWriter<W>,
    ) {
        let cur = scan_listening_ports();
        if let Ok(mut last) = state.last_ports.lock() {
            if *last != cur {
                let _ = tx.send(&json!({
                    "type": "guest_ports",
                    "ports": cur,
                }));
                *last = cur;
            }
        }
    }

    fn run_fitrim_on(target: &str) -> bool {
        // Commit ext4 journal transactions from any just-evicted dirs before FITRIM punches holes.
        unsafe { libc::sync() };
        // First try direct Linux FITRIM ioctl (0xC0185879) so fstrim works even without util-linux fstrim binary.
        if let Ok(c_path) = CString::new(target) {
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
            if fd >= 0 {
                unsafe { let _ = libc::syncfs(fd); }
                #[repr(C)]
                struct FsTrimRange {
                    start: u64,
                    len: u64,
                    minlen: u64,
                }
                let mut range = FsTrimRange {
                    start: 0,
                    len: u64::MAX,
                    minlen: 0,
                };
                const FITRIM_IOCTL: libc::c_ulong = 0xc018_5879;
                let rc = unsafe { libc::ioctl(fd, FITRIM_IOCTL as _, &mut range) };
                unsafe { libc::close(fd) };
                if rc == 0 {
                    return true;
                }
            }
        }
        Command::new("fstrim")
            .arg(target)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn pump_pipe<R: Read + Send + 'static, W: Write + Send + 'static>(
        mut reader: R,
        writer: Arc<FrameWriter<W>>,
        id: String,
        frame_type: &'static str,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut buf = [0u8; 32 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let b64 = encode_base64(&buf[..n]);
                        if writer
                            .send(&json!({
                                "id": id,
                                "type": frame_type,
                                "data_b64": b64,
                            }))
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    // Linux PTY master returns EIO when the slave side closes.
                    Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
                    Err(_) => break,
                }
            }
        })
    }

    fn pump_ring_log<R: Read + Send + 'static>(
        mut reader: R,
        ring: Arc<Mutex<RingLogBuffer>>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = ring.lock() {
                            guard.push(&buf[..n]);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
    }

    /// Early kernel/cgroup/netns/seccomp initialization with no block-mount dependency.
    pub(crate) fn prewarm_guest_env_early() -> &'static (bool, Vec<String>) {
        static EARLY: OnceLock<(bool, Vec<String>)> = OnceLock::new();
        EARLY.get_or_init(|| {
            let loopback_ns_ok = init_loopback_netns();
            let enabled_controllers = init_cgroup_v2_controllers();
            disable_unprivileged_userns();
            init_empty_mask_dir();
            let _ = cached_seccomp_filter();
            let _ = cached_ro_locks();
            let _ = ensure_pinned_isolated_netns("/run/krun-offline-netns-0");
            if cgroup_v2_available() {
                let _ = fs::create_dir_all("/sys/fs/cgroup/krun-slot-0");
            }
            // Hint kernel to pull `/bin/sh` into guest page cache before 1st exec arrives.
            unsafe {
                let fd = libc::open(c"/bin/sh".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd >= 0 {
                    let _ = libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_WILLNEED);
                    libc::close(fd);
                }
            }
            (loopback_ns_ok, enabled_controllers)
        })
    }

    /// Pre-initialize persistent tool dirs, loopback netns, cgroup v2 controllers,
    /// empty mask dir, seccomp cache, slot-0 cgroup/netns, and `/bin/sh` page cache.
    pub(crate) fn prewarm_guest_env() -> &'static (bool, Vec<String>) {
        static INIT: OnceLock<(bool, Vec<String>)> = OnceLock::new();
        INIT.get_or_init(|| {
            let early = prewarm_guest_env_early().clone();
            ensure_persistent_tool_dirs();
            early
        })
    }

    /// Zero-fork guest tool & scientific Python package probe via direct `stat()` checks (<0.1ms).
    fn detect_guest_tools() -> Value {
        let bin_dirs = [
            "/opt/krun/sci/bin",
            "/usr/local/bin",
            "/usr/bin",
            "/bin",
        ];
        let find_bin = |name: &str| -> Option<String> {
            for dir in bin_dirs {
                let p = Path::new(dir).join(name);
                if let Ok(meta) = fs::metadata(&p) {
                    if meta.is_file() && (meta.mode() & 0o111) != 0 {
                        return Some(p.to_string_lossy().into_owned());
                    }
                }
            }
            None
        };
        let bash_path = find_bin("bash");
        let shell = bash_path.as_deref().unwrap_or("/bin/sh");
        let python3 = find_bin("python3").is_some();
        let node = find_bin("node").is_some();
        let npm = find_bin("npm").is_some();
        let git = find_bin("git").is_some();
        let ssh = find_bin("ssh").is_some();
        let uv = find_bin("uv").is_some();

        let mut site_dirs: Vec<PathBuf> = Vec::new();
        let sci_sp = PathBuf::from("/opt/krun/sci/site-packages");
        if sci_sp.is_dir() {
            site_dirs.push(sci_sp);
        }
        if let Ok(entries) = fs::read_dir("/usr/lib") {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                if let Some(s) = fname.to_str() {
                    if s.starts_with("python3") {
                        let sp = entry.path().join("site-packages");
                        if sp.is_dir() {
                            site_dirs.push(sp);
                        }
                        let dp = entry.path().join("dist-packages");
                        if dp.is_dir() {
                            site_dirs.push(dp);
                        }
                    }
                }
            }
        }
        let sci_candidates = [
            "numpy",
            "scipy",
            "pandas",
            "matplotlib",
            "sklearn",
            "sympy",
            "statsmodels",
            "h5py",
            "openpyxl",
            "networkx",
        ];
        let mut sci: Vec<&'static str> = Vec::new();
        if python3 {
            for pkg in sci_candidates {
                let present = site_dirs.iter().any(|sp| {
                    sp.join(pkg).is_dir() || sp.join(format!("{pkg}.py")).is_file()
                });
                if present {
                    sci.push(pkg);
                }
            }
        }

        json!({
            "shell": shell,
            "bash": bash_path.is_some(),
            "python3": python3,
            "node": node,
            "npm": npm,
            "git": git,
            "ssh": ssh,
            "uv": uv,
            "sci": sci,
        })
    }

    /// Serve a persistent multiplexed Warm Execution Pool broker session over `reader`/`writer`.
    pub(crate) fn serve_broker_io<R: Read, W: Write + Send + 'static>(
        mut reader: R,
        writer: W,
    ) -> Result<()> {
        let (loopback_ns_ok, enabled_controllers) = prewarm_guest_env().clone();
        let state = Arc::new(BrokerState::new());
        let tx = Arc::new(FrameWriter::new(writer));
        let worker_pool = ExecWorkerPool::new(Arc::clone(&state), Arc::clone(&tx));

        tx.send(&json!({
            "type": "ready",
            "cgroupV2": cgroup_v2_available(),
            "cgroupControllers": enabled_controllers,
            "swapMax": swap_max_available(),
            "guestPid": std::process::id(),
            "poolSlots": POOL_SLOTS,
            "singleThreaded": true,
            "fuseBinaryFrames": true,
            "seccompEnabled": cfg!(any(target_arch = "x86_64", target_arch = "aarch64")),
            "pidNamespaceIsolation": true,
            "loopbackNetnsIsolated": loopback_ns_ok,
            "ptySupported": Path::new("/dev/ptmx").exists(),
            "managedServices": true,
            "sshAgentForwarding": Path::new(crate::protocol::HOST_SSH_AGENT_SOCKET).exists(),
            "readOnlyBlocks": configured_ro_mount_paths(),
            "cacheRoot": cache_root(),
            "guestTools": detect_guest_tools(),
        }))?;
        // Pre-spawn 1 idle worker right after emitting `ready` so the 1st exec skips thread creation.
        worker_pool.prewarm_one();

        let watcher_stop = Arc::new(AtomicBool::new(false));
        {
            let stop = watcher_stop.clone();
            // Use Weak<FrameWriter> so the background port watcher never keeps the broker
            // vsock open for 150-200 ms after shutdown closes the session.
            let tx_ports = Arc::downgrade(&tx);
            let state_ports = Arc::clone(&state);
            let _ = thread::Builder::new().stack_size(128 * 1024).spawn(move || {
                // Avoid contending with cold boot & first command execution.
                thread::sleep(Duration::from_millis(150));
                while !stop.load(Ordering::Acquire) {
                    let Some(tx_live) = tx_ports.upgrade() else {
                        break;
                    };
                    broadcast_listening_ports(&state_ports, &tx_live);
                    drop(tx_live);
                    thread::sleep(Duration::from_millis(200));
                }
            });
        }

        let mut fast_shutdown = false;
        while let Some(raw) = read_broker_frame(&mut reader)? {
            let msg: Value = match serde_json::from_slice(&raw) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let id = msg
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let op = msg.get("op").and_then(Value::as_str).unwrap_or_default();

            match op {
                "shutdown" => {
                    fast_shutdown = msg.get("fast").and_then(Value::as_bool).unwrap_or(false);
                    let _ = tx.send(&json!({ "id": id, "type": "result", "ok": true }));
                    break;
                }
                "clock_sync" => {
                    let target_ms = msg.get("epochMs").and_then(Value::as_u64).unwrap_or(0);
                    if target_ms < 1_577_836_800_000 {
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "error",
                            "error": "INVALID_EPOCH_MS",
                        }));
                        continue;
                    }
                    let prev_ms = current_epoch_ms();
                    let ts = libc::timespec {
                        tv_sec: (target_ms / 1000) as i64,
                        tv_nsec: ((target_ms % 1000) * 1_000_000) as libc::c_long,
                    };
                    let ok = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) } == 0;
                    let new_ms = current_epoch_ms();
                    let drift_ms = target_ms as i64 - prev_ms as i64;
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "ok": ok,
                        "prevEpochMs": prev_ms,
                        "newEpochMs": new_ms,
                        "driftMs": drift_ms,
                    }));
                }
                "health" => {
                    let active_mounts = state.mounts.lock().map(|m| m.len()).unwrap_or(0);
                    let active_services = state
                        .services
                        .lock()
                        .map(|s| s.values().filter(|v| v.running.load(Ordering::Relaxed)).count())
                        .unwrap_or(0);
                    let mem_psi = fs::read_to_string("/sys/fs/cgroup/memory.pressure")
                        .map(|s| parse_psi_some_avg10(&s))
                        .unwrap_or(0.0);
                    let controllers: Vec<String> = fs::read_to_string("/sys/fs/cgroup/cgroup.subtree_control")
                        .unwrap_or_default()
                        .split_whitespace()
                        .map(ToOwned::to_owned)
                        .collect();
                    let (cache_total, cache_avail) = if Path::new(cache_root()).exists() {
                        statvfs_bytes(cache_root())
                    } else {
                        statvfs_bytes("/")
                    };
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "rssBytes": read_self_rss_bytes(),
                        "openFds": read_self_open_fds(),
                        "activeJobs": state.active_jobs.load(Ordering::Relaxed),
                        "activeMounts": active_mounts,
                        "activeServices": active_services,
                        "uptimeMs": state.started_at.elapsed().as_millis() as u64,
                        "guestEpochMs": current_epoch_ms(),
                        "cgroupControllers": controllers,
                        "memoryPressureSome": mem_psi,
                        "cacheDiskTotalBytes": cache_total,
                        "cacheDiskAvailBytes": cache_avail,
                    }));
                }
                "reclaim" => {
                    let drop_caches = msg.get("dropCaches").and_then(Value::as_bool).unwrap_or(true);
                    let gc_disk = msg.get("gcDisk").and_then(Value::as_bool).unwrap_or(true);
                    let max_cache_bytes = msg
                        .get("maxCacheBytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(DEFAULT_MAX_CACHE_BYTES);
                    let max_age_secs = msg
                        .get("maxAgeSeconds")
                        .and_then(Value::as_u64)
                        .unwrap_or(DEFAULT_MAX_CACHE_AGE_SECS);
                    let run_fstrim = msg.get("fstrim").and_then(Value::as_bool).unwrap_or(false);

                    if state
                        .reclaim_in_flight
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "result",
                            "cachesDropped": false,
                            "freedBytes": 0,
                            "evictedDirs": 0,
                            "fstrimOk": false,
                            "inFlight": true,
                        }));
                        continue;
                    }
                    let state_rc = Arc::clone(&state);
                    let tx_rc = Arc::clone(&tx);
                    let id_rc = id.clone();
                    if let Err(err) = thread::Builder::new().stack_size(256 * 1024).spawn(move || {
                        let root = Path::new(cache_root());
                        let staging = root.join(".reclaiming");
                        let _ = fs::remove_dir_all(&staging);
                        let mut claim_seq = 0u64;
                        let prune = if gc_disk {
                            prune_cache_dir_lru_guarded(
                                root,
                                max_cache_bytes,
                                max_age_secs,
                                SystemTime::now(),
                                |name, path| {
                                    // Re-check live mounts under lock and atomically rename into
                                    // `.reclaiming` so a concurrent `mount_workspace` can never
                                    // have its active cache directory deleted.
                                    let mounts = state_rc.mounts.lock().ok()?;
                                    let is_active = mounts.iter().any(|(lease_key, lease)| {
                                        lease_key == name
                                            || lease.cache_bucket.as_deref() == Some(name)
                                    });
                                    if is_active {
                                        return None;
                                    }
                                    if fs::create_dir_all(&staging).is_err() {
                                        return None;
                                    }
                                    claim_seq = claim_seq.wrapping_add(1);
                                    let staged = staging.join(format!("{name}-{claim_seq}"));
                                    fs::rename(path, &staged).ok()?;
                                    Some(staged)
                                },
                            )
                        } else {
                            CachePruneReport {
                                freed_bytes: 0,
                                evicted_dirs: 0,
                            }
                        };
                        let _ = fs::remove_dir_all(&staging);
                        // Flush ext4 journal and drop dentry/inode/page caches AFTER LRU eviction so
                        // freed blocks are committed and released before FITRIM punches NTFS holes.
                        let caches_dropped = if drop_caches {
                            unsafe { libc::sync() };
                            fs::write("/proc/sys/vm/drop_caches", "3\n").is_ok()
                        } else {
                            false
                        };
                        let fstrim_ok = if run_fstrim {
                            let target = if Path::new(cache_root()).exists() {
                                cache_root()
                            } else {
                                "/"
                            };
                            run_fitrim_on(target)
                        } else {
                            false
                        };
                        state_rc.reclaim_in_flight.store(false, Ordering::Release);
                        let _ = tx_rc.send(&json!({
                            "id": id_rc,
                            "type": "result",
                            "cachesDropped": caches_dropped,
                            "freedBytes": prune.freed_bytes,
                            "evictedDirs": prune.evicted_dirs,
                            "fstrimOk": fstrim_ok,
                        }));
                    }) {
                        state.reclaim_in_flight.store(false, Ordering::Release);
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "error",
                            "error": format!("spawn reclaim thread failed: {err}"),
                        }));
                    }
                }
                "mount_workspace" => {
                    let lease_id = msg
                        .get("leaseId")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let guest_path = msg
                        .get("guestPath")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let host_path = msg.get("hostPath").and_then(Value::as_str);
                    let cache_bucket = Some(workspace_cache_bucket(host_path, &lease_id));
                    let read_only = msg.get("readOnly").and_then(Value::as_bool).unwrap_or(false);
                    let cache_subdirs: Vec<String> = msg
                        .get("cacheSubdirs")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(ToOwned::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();

                    if let Err(err) = validate_broker_lease_id(&lease_id)
                        .and_then(|()| validate_guest_mount_path(&guest_path))
                        .and_then(|()| {
                            for s in &cache_subdirs {
                                validate_cache_subdir(s)?;
                            }
                            Ok(())
                        })
                    {
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "error",
                            "error": err.to_string(),
                        }));
                        continue;
                    }

                    let fuse_token = msg
                        .get("fuseToken")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let mut fuse_mount_path: Option<PathBuf> = None;
                    let mut fuse_child: Option<Child> = None;
                    let mut inval_pipe: Option<(ChildStdin, std::process::ChildStdout)> = None;
                    if let Some(ref token) = fuse_token {
                        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                            let _ = tx.send(&json!({
                                "id": id,
                                "type": "error",
                                "error": "invalid fuseToken",
                            }));
                            continue;
                        }
                        let mount_gen = state.next_mount_gen.fetch_add(1, Ordering::Relaxed);
                        let mount_dir = PathBuf::from("/mnt/ws").join(format!("{lease_id}-{mount_gen}"));
                        if let Err(err) = fs::create_dir_all(&mount_dir) {
                            let _ = tx.send(&json!({
                                "id": id,
                                "type": "error",
                                "error": format!("create mount dir failed: {err}"),
                            }));
                            continue;
                        }
                        let orig_dev = fs::metadata(&mount_dir).map(|m| m.dev()).unwrap_or(0);
                        let mut cmd = Command::new("/usr/local/bin/krun-guest");
                        cmd.arg("--workspace-mount").arg(&mount_dir);
                        if read_only {
                            cmd.args(["--ro-ttl-ms", "1000", "--inval-pipe"]);
                        } else {
                            cmd.args(["--rw-ttl-ms", "250", "--inval-pipe"]);
                        }
                        cmd.stdin(Stdio::piped())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::null());
                        match cmd.spawn() {
                            Ok(mut child) => {
                                let mut child_stdin = child.stdin.take();
                                let child_stdout = child.stdout.take();
                                if let Some(ref mut stdin) = child_stdin {
                                    let _ = writeln!(stdin, "{token}");
                                    let _ = stdin.flush();
                                }
                                let deadline = Instant::now() + Duration::from_secs(5);
                                let mut mounted = false;
                                let mut failed_msg = None;
                                let mut wait_us = 200u64;
                                while Instant::now() < deadline {
                                    if fs::metadata(&mount_dir).map(|m| m.dev()).unwrap_or(orig_dev) != orig_dev {
                                        mounted = true;
                                        break;
                                    }
                                    if let Ok(Some(st)) = child.try_wait() {
                                        failed_msg = Some(format!("workspace-mount exited early: {st}"));
                                        break;
                                    }
                                    thread::sleep(Duration::from_micros(wait_us));
                                    wait_us = (wait_us * 2).min(2000);
                                }
                                if !mounted {
                                    drop(child_stdin);
                                    drop(child_stdout);
                                    let _ = child.kill();
                                    let _ = child.wait();
                                    let _ = fs::remove_dir(&mount_dir);
                                    let _ = tx.send(&json!({
                                        "id": id,
                                        "type": "error",
                                        "error": failed_msg.unwrap_or_else(|| "workspace-mount timed out".into()),
                                    }));
                                    continue;
                                }
                                if let (Some(tx_i), Some(rx_i)) = (child_stdin, child_stdout) {
                                    inval_pipe = Some((tx_i, rx_i));
                                }
                                fuse_mount_path = Some(mount_dir);
                                fuse_child = Some(child);
                            }
                            Err(err) => {
                                let _ = fs::remove_dir(&mount_dir);
                                let _ = tx.send(&json!({
                                    "id": id,
                                    "type": "error",
                                    "error": format!("spawn workspace-mount failed: {err}"),
                                }));
                                continue;
                            }
                        }
                    }
                    let _ = fs::create_dir_all(&guest_path);

                    let replaced = if let Ok(mut mounts) = state.mounts.lock() {
                        let old = mounts.remove(&lease_id);
                        mounts.insert(
                            lease_id.clone(),
                            Arc::new(MountedLease {
                                guest_path: guest_path.clone(),
                                read_only,
                                cache_bucket,
                                cache_subdirs,
                                fuse_mount_path,
                                fuse_child: Mutex::new(fuse_child),
                                inval_pipe: Mutex::new(inval_pipe),
                            }),
                        );
                        old
                    } else {
                        None
                    };
                    drop(replaced);
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "leaseId": lease_id,
                        "guestPath": guest_path,
                        "readOnly": read_only,
                        "fuseActive": fuse_token.is_some(),
                    }));
                }
                "unmount_workspace" => {
                    let lease_id = msg.get("leaseId").and_then(Value::as_str).unwrap_or_default();
                    let removed_lease = state
                        .mounts
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(lease_id));
                    let removed = removed_lease.is_some();
                    drop(removed_lease);
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "ok": true,
                        "removed": removed,
                    }));
                }
                "broker_exec" => {
                    let cancel_flag = Arc::new(AtomicBool::new(false));
                    if let Ok(mut jobs) = state.jobs.lock() {
                        jobs.insert(
                            id.clone(),
                            ActiveJob {
                                pgid: 0,
                                cgroup_dir: None,
                                cancelled: Arc::clone(&cancel_flag),
                            },
                        );
                    }
                    worker_pool.submit(ExecTask {
                        id,
                        msg,
                        cancel_flag,
                    });
                }
                "broker_cancel" => {
                    let target_id = msg
                        .get("jobId")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let mut killed = false;
                    if let Ok(jobs) = state.jobs.lock()
                        && let Some(job) = jobs.get(target_id)
                    {
                        job.cancelled.store(true, Ordering::SeqCst);
                        if job.pgid > 0 {
                            unsafe {
                                let _ = libc::killpg(job.pgid, libc::SIGKILL);
                            }
                            killed = true;
                        }
                        if let Some(dir) = &job.cgroup_dir {
                            let _ = fs::write(dir.join("cgroup.kill"), "1");
                            killed = true;
                        }
                    }
                    let _ = tx.send(&json!({ "id": id, "type": "result", "ok": true, "killed": killed }));
                }
                "session_open" => {
                    let tx_s = Arc::clone(&tx);
                    let state_s = Arc::clone(&state);
                    run_session_open(id, msg, state_s, tx_s);
                }
                "session_stdin" => {
                    let sid = msg.get("sessionId").and_then(Value::as_str).unwrap_or_default();
                    if let Some(b64) = msg.get("data_b64").and_then(Value::as_str)
                        && let Ok(bytes) = decode_base64(b64)
                        && let Ok(mut sessions) = state.sessions.lock()
                        && let Some(sess) = sessions.get_mut(sid)
                        && let Some(writer) = sess.writer.as_mut()
                    {
                        writer.write_all_and_flush(&bytes);
                    }
                }
                "session_stdin_eof" => {
                    let sid = msg.get("sessionId").and_then(Value::as_str).unwrap_or_default();
                    if let Ok(mut sessions) = state.sessions.lock()
                        && let Some(sess) = sessions.get_mut(sid)
                    {
                        if sess.is_pty {
                            if let Some(writer) = sess.writer.as_mut() {
                                writer.write_all_and_flush(&[0x04]); // Ctrl-D EOT on PTY
                            }
                        } else {
                            sess.writer = None;
                        }
                    }
                }
                "session_resize" => {
                    let sid = msg.get("sessionId").and_then(Value::as_str).unwrap_or_default();
                    let cols = msg.get("cols").and_then(Value::as_u64).unwrap_or(120).clamp(10, 500) as u16;
                    let rows = msg.get("rows").and_then(Value::as_u64).unwrap_or(36).clamp(4, 200) as u16;
                    let mut ok = false;
                    if let Ok(sessions) = state.sessions.lock()
                        && let Some(sess) = sessions.get(sid)
                        && let Some(writer) = sess.writer.as_ref()
                    {
                        ok = writer.resize(cols, rows);
                        if ok && sess.pgid > 0 {
                            unsafe {
                                let _ = libc::killpg(sess.pgid, libc::SIGWINCH);
                            }
                        }
                    }
                    if !id.is_empty() {
                        let _ = tx.send(&json!({ "id": id, "type": "result", "ok": ok, "cols": cols, "rows": rows }));
                    }
                }
                "session_signal" => {
                    let sid = msg.get("sessionId").and_then(Value::as_str).unwrap_or_default();
                    let sig = match msg.get("signal").and_then(Value::as_str) {
                        Some("SIGINT") => libc::SIGINT,
                        Some("SIGKILL") => libc::SIGKILL,
                        Some("SIGWINCH") => libc::SIGWINCH,
                        _ => libc::SIGTERM,
                    };
                    if let Ok(sessions) = state.sessions.lock()
                        && let Some(sess) = sessions.get(sid)
                        && sess.pgid > 0
                    {
                        unsafe {
                            let _ = libc::killpg(sess.pgid, sig);
                        }
                    }
                }
                "service_start" => {
                    let tx_svc = Arc::clone(&tx);
                    let state_svc = Arc::clone(&state);
                    thread::spawn(move || {
                        run_service_start(id, msg, state_svc, tx_svc);
                    });
                }
                "service_list" => {
                    let mut list = Vec::new();
                    if let Ok(services) = state.services.lock() {
                        for svc in services.values() {
                            let mem_bytes = svc
                                .cgroup_dir
                                .as_ref()
                                .and_then(|d| fs::read_to_string(d.join("memory.current")).ok())
                                .and_then(|s| s.trim().parse::<u64>().ok())
                                .unwrap_or(0);
                            let log_bytes = svc.logs.lock().map(|l| l.len()).unwrap_or(0);
                            let exit_code = svc.exit_code.lock().ok().and_then(|e| *e);
                            list.push(json!({
                                "serviceId": svc.service_id,
                                "pid": svc.pgid,
                                "running": svc.running.load(Ordering::Relaxed),
                                "exitCode": exit_code,
                                "readyPort": svc.ready_port,
                                "uptimeMs": svc.started_at.elapsed().as_millis() as u64,
                                "memoryBytes": mem_bytes,
                                "logBytes": log_bytes,
                            }));
                        }
                    }
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "services": list,
                    }));
                }
                "service_logs" => {
                    let sid = msg.get("serviceId").and_then(Value::as_str).unwrap_or_default();
                    let tail = msg.get("tailBytes").and_then(Value::as_u64).map(|v| v as usize);
                    let found = state
                        .services
                        .lock()
                        .ok()
                        .and_then(|s| s.get(sid).map(|svc| Arc::clone(&svc.logs)));
                    if let Some(ring) = found {
                        let (text, total_bytes, truncated) = ring
                            .lock()
                            .map(|l| l.snapshot(tail))
                            .unwrap_or_else(|_| (String::new(), 0, false));
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "result",
                            "serviceId": sid,
                            "text": text,
                            "totalBytes": total_bytes,
                            "truncated": truncated,
                        }));
                    } else {
                        let _ = tx.send(&json!({
                            "id": id,
                            "type": "error",
                            "error": format!("unknown service: {sid}"),
                        }));
                    }
                }
                "service_stop" => {
                    let sid = msg.get("serviceId").and_then(Value::as_str).unwrap_or_default();
                    let svc = state.services.lock().ok().and_then(|mut s| s.remove(sid));
                    let stopped = if let Some(svc) = svc {
                        stop_managed_service(&svc);
                        broadcast_listening_ports(&state, &tx);
                        true
                    } else {
                        false
                    };
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "result",
                        "ok": true,
                        "stopped": stopped,
                    }));
                }
                _ => {
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "error",
                        "error": format!("unsupported broker op: {op}"),
                    }));
                }
            }
        }
        watcher_stop.store(true, Ordering::Release);
        worker_pool.close();
        if fast_shutdown {
            // Ephemeral fast shutdown: SIGKILL any lingering sessions/services and skip
            // synchronous FUSE umount/child-wait since host workspace writes are already
            // flushed and the host VMM is terminating this ephemeral VM immediately.
            if let Ok(mut sessions) = state.sessions.lock() {
                for (_, sess) in std::mem::take(&mut *sessions) {
                    if sess.pgid > 0 {
                        unsafe {
                            let _ = libc::killpg(sess.pgid, libc::SIGKILL);
                        }
                    }
                }
            }
            if let Ok(mut services) = state.services.lock() {
                for (_, svc) in std::mem::take(&mut *services) {
                    if svc.pgid > 0 {
                        unsafe {
                            let _ = libc::killpg(svc.pgid, libc::SIGKILL);
                        }
                    }
                }
            }
            if let Ok(mut mounts) = state.mounts.lock() {
                let drained = std::mem::take(&mut *mounts);
                std::mem::forget(drained);
            }
            return Ok(());
        }
        if let Ok(mut sessions) = state.sessions.lock() {
            for (_, sess) in std::mem::take(&mut *sessions) {
                if sess.pgid > 0 {
                    unsafe {
                        let _ = libc::killpg(sess.pgid, libc::SIGKILL);
                    }
                }
            }
        }
        if let Ok(mut services) = state.services.lock() {
            for (_, svc) in std::mem::take(&mut *services) {
                stop_managed_service(&svc);
            }
        }
        let drained_mounts = state
            .mounts
            .lock()
            .map(|mut mounts| std::mem::take(&mut *mounts))
            .unwrap_or_default();
        drop(drained_mounts);
        // Flush persistent overlay upper/private ext4 writes before clean broker shutdown exits.
        unsafe { libc::sync() };
        Ok(())
    }

    fn stop_managed_service(svc: &ManagedService) {
        if svc.pgid > 0 {
            unsafe {
                let _ = libc::killpg(svc.pgid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while svc.running.load(Ordering::Relaxed) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        if svc.pgid > 0 {
            unsafe {
                let _ = libc::killpg(svc.pgid, libc::SIGKILL);
            }
        }
        if let Some(dir) = &svc.cgroup_dir {
            let _ = fs::write(dir.join("cgroup.kill"), "1");
        }
    }

    fn run_broker_exec<W: Write + Send + 'static>(
        id: String,
        msg: Value,
        state: Arc<BrokerState>,
        tx: Arc<FrameWriter<W>>,
        cancel_flag: Arc<AtomicBool>,
    ) {
        if cancel_flag.load(Ordering::SeqCst) {
            if let Ok(mut jobs) = state.jobs.lock() {
                jobs.remove(&id);
            }
            let _ = tx.send(&json!({
                "id": id,
                "type": "result",
                "exitCode": 130,
                "timedOut": false,
                "cancelled": true,
                "oomKilled": false,
            }));
            return;
        }
        let Some(mut cg_guard) = CgroupSlotGuard::enter(
            Arc::clone(&state),
            msg.get("memoryMaxBytes").and_then(Value::as_u64),
            msg.get("pidsMax").and_then(Value::as_u64),
            msg.get("cpuQuotaPercent").and_then(Value::as_u64),
        ) else {
            if let Ok(mut jobs) = state.jobs.lock() {
                jobs.remove(&id);
            }
            let _ = tx.send(&json!({
                "id": id,
                "type": "error",
                "error": "BROKER_POOL_SATURATED",
            }));
            return;
        };

        state.active_jobs.fetch_add(1, Ordering::Relaxed);
        let result = execute_isolated_job(&id, &msg, &state, &cg_guard, &tx, &cancel_flag);
        let telemetry = cg_guard.read_telemetry();
        state.active_jobs.fetch_sub(1, Ordering::Relaxed);
        if let Ok(mut jobs) = state.jobs.lock() {
            jobs.remove(&id);
        }
        let isolate_pid = msg.get("isolatePid").and_then(Value::as_bool).unwrap_or(true);
        let clean = isolate_pid
            && matches!(&result, Ok((_, false, false)))
            && !telemetry.oom_killed;
        cg_guard.release_slot_now(clean);

        match result {
            Ok((exit_code, timed_out, cancelled)) => {
                let _ = tx.send(&json!({
                    "id": id,
                    "type": "result",
                    "exitCode": exit_code,
                    "timedOut": timed_out,
                    "cancelled": cancelled,
                    "oomKilled": telemetry.oom_killed,
                    "memoryPeakBytes": telemetry.memory_peak_bytes,
                    "cpuTimeMs": telemetry.cpu_time_ms,
                    "pidsPeak": telemetry.pids_peak,
                }));
            }
            Err(err) => {
                let _ = tx.send(&json!({
                    "id": id,
                    "type": "error",
                    "error": err.to_string(),
                }));
            }
        }
        drop(cg_guard);
    }

    fn execute_isolated_job<W: Write + Send + 'static>(
        id: &str,
        msg: &Value,
        state: &BrokerState,
        cg_guard: &CgroupSlotGuard,
        tx: &Arc<FrameWriter<W>>,
        cancel_flag: &Arc<AtomicBool>,
    ) -> Result<(i32, bool, bool)> {
        let argv: Vec<String> = if let Some(arr) = msg.get("argv").and_then(Value::as_array) {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        } else {
            let cmd = msg
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            vec![
                "/bin/bash".into(),
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                cmd.into(),
            ]
        };
        anyhow::ensure!(!argv.is_empty(), "empty broker_exec argv");

        let cwd = msg.get("cwd").and_then(Value::as_str);
        let uid = msg.get("uid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let gid = msg.get("gid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let net_mode = NetIsolation::from_str(msg.get("network").and_then(Value::as_str));
        let pinned_netns_cpath = match net_mode {
            NetIsolation::Loopback => CString::new(LOOPBACK_NETNS_PATH).ok(),
            NetIsolation::Offline => cg_guard
                .slot_index
                .and_then(|s| state.ensure_slot_offline_netns(s)),
            NetIsolation::Online => None,
        };
        let isolate_pid = msg.get("isolatePid").and_then(Value::as_bool).unwrap_or(true);
        let timeout_ms = msg.get("timeoutMs").and_then(Value::as_u64);
        let max_file_size_bytes = msg
            .get("maxFileSizeBytes")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0);
        let mounts: Vec<MountGrantInput> = msg
            .get("mounts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let (lease_binds, _pinned_leases) = prepare_lease_binds(state, &mounts);
        let cache_binds = prepare_cache_binds(state, &mounts, uid, gid);
        let ro_locks = cached_ro_locks();
        let cwd_cstr = cwd.and_then(|d| CString::new(d).ok());
        let cg_procs = cg_guard.procs_cpath();
        let seccomp_insns = cached_seccomp_filter();
        let mask_mnt_ws = Path::new("/mnt/ws").exists();
        let mask_run_krun = Path::new("/run/krun").exists();
        let expose_ssh_agent = should_expose_ssh_agent(net_mode, msg);

        let stdin_bytes = msg
            .get("stdin_b64")
            .and_then(Value::as_str)
            .and_then(|b| decode_base64(b).ok());

        if isolate_pid {
            let mut spawned = spawn_isolated_pidns(
                &argv,
                msg.get("env").and_then(Value::as_object),
                stdin_bytes.is_some(),
                net_mode,
                pinned_netns_cpath.as_ref(),
                uid,
                gid,
                &lease_binds,
                &cache_binds,
                ro_locks,
                cwd_cstr.as_ref(),
                cg_guard.dir_cpath(),
                cg_procs.as_ref(),
                seccomp_insns,
                mask_mnt_ws,
                mask_run_krun,
                expose_ssh_agent,
                max_file_size_bytes,
            )?;
            if !spawned.in_cgroup {
                cg_guard.attach_pid(spawned.pid as u32);
            }
            if let Ok(mut jobs) = state.jobs.lock()
                && let Some(job) = jobs.get_mut(id)
            {
                job.pgid = spawned.pid;
                job.cgroup_dir = cg_guard.path.clone();
            }
            if cancel_flag.load(Ordering::SeqCst) {
                unsafe {
                    let _ = libc::killpg(spawned.pid, libc::SIGKILL);
                }
                cg_guard.kill_all();
            }
            if let Some(bytes) = stdin_bytes
                && let Some(mut stdin_pipe) = spawned.stdin.take()
            {
                thread::spawn(move || {
                    let _ = stdin_pipe.write_all(&bytes);
                });
            }
            let (code, timed_out) = drain_pidns_pipes_and_wait(
                &mut spawned,
                id,
                tx,
                cg_guard,
                cancel_flag,
                timeout_ms,
            )?;
            let cancelled = cancel_flag.load(Ordering::SeqCst);
            return Ok((if cancelled { 130 } else { code }, timed_out, cancelled));
        }

        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .process_group(0)
            .stdin(if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();

        for (k, v) in build_merged_job_env(
            msg.get("env").and_then(Value::as_object),
            expose_ssh_agent,
        ) {
            command.env(k, v);
        }
        unsafe {
            command.pre_exec(move || {
                apply_child_isolation(
                    net_mode,
                    pinned_netns_cpath.as_ref(),
                    uid,
                    gid,
                    &lease_binds,
                    &cache_binds,
                    ro_locks,
                    cwd_cstr.as_ref(),
                    cg_procs.as_ref(),
                    seccomp_insns,
                    mask_mnt_ws,
                    mask_run_krun,
                    expose_ssh_agent,
                    max_file_size_bytes,
                )
            });
        }

        let mut child = command.spawn()?;
        let pid = child.id();
        cg_guard.attach_pid(pid);
        if let Ok(mut jobs) = state.jobs.lock()
            && let Some(job) = jobs.get_mut(id)
        {
            job.pgid = pid as i32;
            job.cgroup_dir = cg_guard.path.clone();
        }
        if cancel_flag.load(Ordering::SeqCst) {
            unsafe {
                let _ = libc::killpg(pid as i32, libc::SIGKILL);
            }
            cg_guard.kill_all();
        }
        if let Some(bytes) = stdin_bytes
            && let Some(mut stdin_pipe) = child.stdin.take()
        {
            thread::spawn(move || {
                let _ = stdin_pipe.write_all(&bytes);
            });
        }

        let out_h = child
            .stdout
            .take()
            .map(|r| pump_pipe(r, Arc::clone(tx), id.to_owned(), "stdout"));
        let err_h = child
            .stderr
            .take()
            .map(|r| pump_pipe(r, Arc::clone(tx), id.to_owned(), "stderr"));

        let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
        let mut timed_out = false;
        let status = if let Some(dl) = deadline {
            let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) as libc::c_int };
            let status = loop {
                if let Some(status) = child.try_wait()? {
                    break status;
                }
                let rem = dl.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    timed_out = true;
                    unsafe {
                        let _ = libc::killpg(pid as i32, libc::SIGKILL);
                    }
                    cg_guard.kill_all();
                    break child.wait()?;
                }
                if pidfd >= 0 {
                    let mut pfd = libc::pollfd {
                        fd: pidfd,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let wait_ms = rem.as_millis().min(i32::MAX as u128).max(1) as libc::c_int;
                    unsafe {
                        let _ = libc::poll(&mut pfd, 1, wait_ms);
                    }
                } else {
                    thread::sleep(Duration::from_millis(1));
                }
            };
            if pidfd >= 0 {
                unsafe {
                    let _ = libc::close(pidfd);
                }
            }
            status
        } else {
            child.wait()?
        };

        if let Some(h) = out_h {
            let _ = h.join();
        }
        if let Some(h) = err_h {
            let _ = h.join();
        }
        let cancelled = cancel_flag.load(Ordering::SeqCst);
        Ok((status.code().unwrap_or(if cancelled { 130 } else { 137 }), timed_out, cancelled))
    }

    fn run_session_open<W: Write + Send + 'static>(
        id: String,
        msg: Value,
        state: Arc<BrokerState>,
        tx: Arc<FrameWriter<W>>,
    ) {
        let session_id = msg
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_owned();
        let argv: Vec<String> = msg
            .get("argv")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if argv.is_empty() || validate_broker_lease_id(&session_id).is_err() {
            let _ = tx.send(&json!({
                "id": id,
                "type": "error",
                "error": "INVALID_SESSION_OPEN",
            }));
            return;
        }
        let Some(cg_guard) = CgroupSlotGuard::enter(
            Arc::clone(&state),
            msg.get("memoryMaxBytes").and_then(Value::as_u64),
            msg.get("pidsMax").and_then(Value::as_u64),
            msg.get("cpuQuotaPercent").and_then(Value::as_u64),
        ) else {
            let _ = tx.send(&json!({
                "id": id,
                "type": "error",
                "error": "BROKER_POOL_SATURATED",
            }));
            return;
        };

        let cwd = msg.get("cwd").and_then(Value::as_str);
        let uid = msg.get("uid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let gid = msg.get("gid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let use_pty = msg.get("pty").and_then(Value::as_bool).unwrap_or(false);
        let cols = msg.get("cols").and_then(Value::as_u64).unwrap_or(120).clamp(10, 500) as u16;
        let rows = msg.get("rows").and_then(Value::as_u64).unwrap_or(36).clamp(4, 200) as u16;
        let max_file_size_bytes = msg
            .get("maxFileSizeBytes")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0);
        let mounts: Vec<MountGrantInput> = msg
            .get("mounts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let (lease_binds, pinned_leases) = prepare_lease_binds(&state, &mounts);
        let cache_binds = prepare_cache_binds(&state, &mounts, uid, gid);
        let ro_locks = default_ro_locks();
        let cwd_cstr = cwd.and_then(|d| CString::new(d).ok());
        let cg_procs = cg_guard.procs_cpath();
        let seccomp_insns = cached_seccomp_filter().to_vec();
        let mask_mnt_ws = Path::new("/mnt/ws").exists();
        let mask_run_krun = Path::new("/run/krun").exists();

        let pty_setup = if use_pty {
            match open_pty_pair(cols, rows, uid, gid) {
                Ok(pair) => Some(pair),
                Err(err) => {
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "error",
                        "error": format!("PTY_OPEN_FAILED: {err}"),
                    }));
                    return;
                }
            }
        } else {
            None
        };
        let (pty_master, pty_slave_c) = match pty_setup {
            Some((m, s)) => (Some(m), Some(s)),
            None => (None, None),
        };

        let mut command = Command::new(&argv[0]);
        command.args(&argv[1..]).env_clear();
        if pty_slave_c.is_some() {
            command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        } else {
            command
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }
        let net_mode = NetIsolation::from_str(msg.get("network").and_then(Value::as_str));
        let expose_ssh_agent = should_expose_ssh_agent(net_mode, &msg);
        for (k, v) in build_merged_job_env(
            msg.get("env").and_then(Value::as_object),
            expose_ssh_agent,
        ) {
            command.env(k, v);
        }
        if use_pty && msg.get("env").and_then(|e| e.get("TERM")).is_none() {
            command.env("TERM", "xterm-256color");
        }
        let loopback_ns_cpath = (net_mode == NetIsolation::Loopback)
            .then(|| CString::new(LOOPBACK_NETNS_PATH).ok())
            .flatten();
        unsafe {
            command.pre_exec(move || {
                if let Some(ref slave_c) = pty_slave_c {
                    let _ = libc::setsid();
                    let sfd = libc::open(slave_c.as_ptr(), libc::O_RDWR);
                    if sfd < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let _ = libc::ioctl(sfd, libc::TIOCSCTTY as _, 0);
                    let _ = libc::dup2(sfd, 0);
                    let _ = libc::dup2(sfd, 1);
                    let _ = libc::dup2(sfd, 2);
                    if sfd > 2 {
                        libc::close(sfd);
                    }
                }
                apply_child_isolation(
                    net_mode,
                    loopback_ns_cpath.as_ref(),
                    uid,
                    gid,
                    &lease_binds,
                    &cache_binds,
                    &ro_locks,
                    cwd_cstr.as_ref(),
                    cg_procs.as_ref(),
                    &seccomp_insns,
                    mask_mnt_ws,
                    mask_run_krun,
                    expose_ssh_agent,
                    max_file_size_bytes,
                )
            });
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = tx.send(&json!({
                    "id": id,
                    "type": "error",
                    "error": err.to_string(),
                }));
                return;
            }
        };
        let pid = child.id();
        cg_guard.attach_pid(pid);

        let (writer, pty_reader, stdout, stderr) = if let Some(master) = pty_master {
            let reader = master.try_clone().ok();
            (Some(SessionWriter::Pty(master)), reader, None, None)
        } else {
            (
                child.stdin.take().map(SessionWriter::Pipe),
                None,
                child.stdout.take(),
                child.stderr.take(),
            )
        };

        if let Ok(mut sessions) = state.sessions.lock()
            && let Some(old) = sessions.insert(
                session_id.clone(),
                InteractiveSession {
                    pgid: pid as i32,
                    writer,
                    is_pty: use_pty,
                },
            )
            && old.pgid > 0
        {
            unsafe {
                let _ = libc::killpg(old.pgid, libc::SIGKILL);
            }
        }
        state.active_jobs.fetch_add(1, Ordering::Relaxed);
        let _ = tx.send(&json!({
            "id": id,
            "type": "result",
            "ok": true,
            "sessionId": session_id,
            "pty": use_pty,
            "cols": cols,
            "rows": rows,
        }));

        thread::spawn(move || {
            let _pinned_leases = pinned_leases;
            let pty_h = pty_reader.map(|r| pump_pipe(r, Arc::clone(&tx), session_id.clone(), "session_stdout"));
            let out_h = stdout.map(|r| pump_pipe(r, Arc::clone(&tx), session_id.clone(), "session_stdout"));
            let err_h = stderr.map(|r| pump_pipe(r, Arc::clone(&tx), session_id.clone(), "session_stderr"));
            let status = child.wait();
            if let Ok(mut sessions) = state.sessions.lock() {
                sessions.remove(&session_id);
            }
            if let Some(h) = pty_h {
                let _ = h.join();
            }
            if let Some(h) = out_h {
                let _ = h.join();
            }
            if let Some(h) = err_h {
                let _ = h.join();
            }
            state.active_jobs.fetch_sub(1, Ordering::Relaxed);
            drop(cg_guard);
            let exit_code = status.ok().and_then(|s| s.code()).unwrap_or(1);
            let _ = tx.send(&json!({
                "id": session_id,
                "type": "session_exit",
                "exitCode": exit_code,
            }));
        });
    }

    fn run_service_start<W: Write + Send + 'static>(
        id: String,
        msg: Value,
        state: Arc<BrokerState>,
        tx: Arc<FrameWriter<W>>,
    ) {
        let service_id = msg
            .get("serviceId")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_owned();
        let argv: Vec<String> = msg
            .get("argv")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        if argv.is_empty() || validate_broker_lease_id(&service_id).is_err() {
            let _ = tx.send(&json!({
                "id": id,
                "type": "error",
                "error": "INVALID_SERVICE_START",
            }));
            return;
        }
        {
            if let Ok(mut services) = state.services.lock() {
                let active_count = services
                    .iter()
                    .filter(|(k, v)| *k != &service_id && v.running.load(Ordering::Relaxed))
                    .count();
                if active_count >= MAX_MANAGED_SERVICES {
                    let _ = tx.send(&json!({
                        "id": id,
                        "type": "error",
                        "error": "MANAGED_SERVICE_LIMIT_REACHED",
                    }));
                    return;
                }
                while services.len() >= MAX_MANAGED_SERVICES {
                    let oldest_stopped = services
                        .iter()
                        .filter(|(k, v)| *k != &service_id && !v.running.load(Ordering::Relaxed))
                        .min_by_key(|(_, v)| v.started_at)
                        .map(|(k, _)| k.clone());
                    let Some(evict_key) = oldest_stopped else {
                        break;
                    };
                    services.remove(&evict_key);
                }
            }
        }
        // Replace any prior service with the same id cleanly.
        if let Ok(mut services) = state.services.lock()
            && let Some(old) = services.remove(&service_id)
        {
            drop(services);
            stop_managed_service(&old);
        }

        let cg_guard = CgroupSlotGuard::enter_named(
            Arc::clone(&state),
            &service_id,
            msg.get("memoryMaxBytes").and_then(Value::as_u64),
            msg.get("pidsMax").and_then(Value::as_u64),
            msg.get("cpuQuotaPercent").and_then(Value::as_u64),
        );

        let cwd = msg.get("cwd").and_then(Value::as_str);
        let uid = msg.get("uid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let gid = msg.get("gid").and_then(Value::as_u64).unwrap_or(2000) as u32;
        let ready_port = msg
            .get("readyPort")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0);
        let ready_timeout_ms = msg
            .get("readyTimeoutMs")
            .and_then(Value::as_u64)
            .unwrap_or(15_000)
            .clamp(200, 60_000);
        let max_file_size_bytes = msg
            .get("maxFileSizeBytes")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0);
        let mounts: Vec<MountGrantInput> = msg
            .get("mounts")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let (lease_binds, pinned_leases) = prepare_lease_binds(&state, &mounts);
        let cache_binds = prepare_cache_binds(&state, &mounts, uid, gid);
        let ro_locks = default_ro_locks();
        let cwd_cstr = cwd.and_then(|d| CString::new(d).ok());
        let cg_procs = cg_guard.procs_cpath();
        let seccomp_insns = cached_seccomp_filter().to_vec();
        let mask_mnt_ws = Path::new("/mnt/ws").exists();
        let mask_run_krun = Path::new("/run/krun").exists();

        let net_mode = NetIsolation::from_str(msg.get("network").and_then(Value::as_str));
        let expose_ssh_agent = should_expose_ssh_agent(net_mode, &msg);
        let loopback_ns_cpath = (net_mode == NetIsolation::Loopback)
            .then(|| CString::new(LOOPBACK_NETNS_PATH).ok())
            .flatten();

        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear();
        for (k, v) in build_merged_job_env(
            msg.get("env").and_then(Value::as_object),
            expose_ssh_agent,
        ) {
            command.env(k, v);
        }
        unsafe {
            command.pre_exec(move || {
                apply_child_isolation(
                    net_mode,
                    loopback_ns_cpath.as_ref(),
                    uid,
                    gid,
                    &lease_binds,
                    &cache_binds,
                    &ro_locks,
                    cwd_cstr.as_ref(),
                    cg_procs.as_ref(),
                    &seccomp_insns,
                    mask_mnt_ws,
                    mask_run_krun,
                    expose_ssh_agent,
                    max_file_size_bytes,
                )
            });
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = tx.send(&json!({
                    "id": id,
                    "type": "error",
                    "error": err.to_string(),
                }));
                return;
            }
        };
        let pid = child.id();
        cg_guard.attach_pid(pid);
        let cgroup_dir = cg_guard.path.clone();
        let logs = Arc::new(Mutex::new(RingLogBuffer::new(SERVICE_LOG_RING_BYTES)));
        let running = Arc::new(AtomicBool::new(true));
        let exit_code = Arc::new(Mutex::new(None::<i32>));

        let out_h = child.stdout.take().map(|r| pump_ring_log(r, Arc::clone(&logs)));
        let err_h = child.stderr.take().map(|r| pump_ring_log(r, Arc::clone(&logs)));

        if let Ok(mut services) = state.services.lock() {
            services.insert(
                service_id.clone(),
                ManagedService {
                    service_id: service_id.clone(),
                    pgid: pid as i32,
                    cgroup_dir,
                    ready_port,
                    started_at: Instant::now(),
                    running: Arc::clone(&running),
                    exit_code: Arc::clone(&exit_code),
                    logs: Arc::clone(&logs),
                },
            );
        }

        let running_w = Arc::clone(&running);
        let exit_w = Arc::clone(&exit_code);
        let tx_w = Arc::clone(&tx);
        let sid_w = service_id.clone();
        thread::spawn(move || {
            let _pinned_leases = pinned_leases;
            let status = child.wait();
            if let Some(h) = out_h {
                let _ = h.join();
            }
            if let Some(h) = err_h {
                let _ = h.join();
            }
            let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
            if let Ok(mut ec) = exit_w.lock() {
                *ec = Some(code);
            }
            running_w.store(false, Ordering::Release);
            drop(cg_guard);
            let _ = tx_w.send(&json!({
                "id": sid_w,
                "type": "service_exit",
                "serviceId": sid_w,
                "exitCode": code,
            }));
        });

        let mut port_ready = ready_port.is_none();
        if let Some(port) = ready_port {
            let deadline = Instant::now() + Duration::from_millis(ready_timeout_ms);
            while Instant::now() < deadline {
                if !running.load(Ordering::Acquire) {
                    break;
                }
                if connect_guest_loopback_port(port, Duration::from_millis(100)).is_ok() {
                    port_ready = true;
                    // Push updated listening ports immediately so Windows host port forwarder
                    // binds 127.0.0.1:<port> before service_start returns to caller.
                    broadcast_listening_ports(&state, &tx);
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        }

        if !port_ready {
            let (tail, _, _) = logs
                .lock()
                .map(|l| l.snapshot(Some(2048)))
                .unwrap_or_else(|_| (String::new(), 0, false));
            if let Ok(mut services) = state.services.lock()
                && let Some(svc) = services.remove(&service_id)
            {
                drop(services);
                stop_managed_service(&svc);
            }
            let _ = tx.send(&json!({
                "id": id,
                "type": "error",
                "error": format!("SERVICE_READY_PORT_TIMEOUT ({}): {}", ready_port.unwrap_or(0), tail.trim()),
            }));
            return;
        }

        let _ = tx.send(&json!({
            "id": id,
            "type": "result",
            "ok": true,
            "serviceId": service_id,
            "pid": pid,
            "readyPort": ready_port,
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_codec_round_trips_all_padding_cases_and_rejects_malformed() {
        for input in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello-libkrun-256k-frame!\x00\xff\x80",
        ] {
            let encoded = encode_base64(input);
            let decoded = decode_base64(&encoded).unwrap();
            assert_eq!(decoded, input);
        }
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("a=aa").is_err());
        assert!(decode_base64("@@@@").is_err());
    }

    #[test]
    fn lru_cache_pruning_respects_active_leases_and_quota() {
        let base = std::env::temp_dir().join(format!(
            "krun-broker-lru-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("active-lease")).unwrap();
        fs::create_dir_all(base.join("stale-lease")).unwrap();
        fs::write(base.join("active-lease/big.bin"), vec![1u8; 4096]).unwrap();
        fs::write(base.join("stale-lease/old.bin"), vec![2u8; 4096]).unwrap();

        let report = prune_cache_dir_lru(
            &base,
            4096,
            DEFAULT_MAX_CACHE_AGE_SECS,
            &["active-lease".to_owned()],
            SystemTime::now(),
        );
        assert_eq!(report.evicted_dirs, 1);
        assert!(report.freed_bytes >= 4096);
        assert!(base.join("active-lease").exists());
        assert!(!base.join("stale-lease").exists());

        // Persistent tool cache dirs (e.g. npm-global) must not trigger eviction of inactive caches.
        fs::create_dir_all(base.join("npm-global")).unwrap();
        fs::create_dir_all(base.join("ws-keep")).unwrap();
        fs::write(base.join("npm-global/huge.bin"), vec![9u8; 32768]).unwrap();
        fs::write(base.join("ws-keep/ok.bin"), vec![3u8; 2048]).unwrap();
        let report2 = prune_cache_dir_lru(
            &base,
            8192,
            DEFAULT_MAX_CACHE_AGE_SECS,
            &["active-lease".to_owned()],
            SystemTime::now(),
        );
        assert_eq!(report2.evicted_dirs, 0);
        assert!(base.join("ws-keep").exists());
        assert!(base.join("npm-global").exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn prune_cache_dir_lru_guarded_protects_concurrently_mounted_lease() {
        // Replays the 5-step TLA+ BrokerLeaseReclaim counterexample:
        // ReclaimStart -> scan -> MountLease(l1) -> ReclaimPrune(l1).
        let base = std::env::temp_dir().join(format!(
            "krun-broker-lru-race-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("ws-race")).unwrap();
        fs::create_dir_all(base.join("ws-stale")).unwrap();
        fs::write(base.join("ws-race/data.bin"), vec![1u8; 4096]).unwrap();
        fs::write(base.join("ws-stale/old.bin"), vec![2u8; 4096]).unwrap();

        let staging = base.join(".reclaiming");
        let report = prune_cache_dir_lru_guarded(
            &base,
            1024,
            DEFAULT_MAX_CACHE_AGE_SECS,
            SystemTime::now(),
            |name, path| {
                // Simulate `ws-race` being mounted concurrently after scan began.
                if name == "ws-race" {
                    return None;
                }
                fs::create_dir_all(&staging).ok()?;
                let dst = staging.join(name);
                fs::rename(path, &dst).ok()?;
                Some(dst)
            },
        );
        assert_eq!(report.evicted_dirs, 1);
        assert!(base.join("ws-race/data.bin").exists());
        assert!(!base.join("ws-stale").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_proc_net_tcp_listening_ports_and_skips_internal_relays() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0FD8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001\n\
   1: 00000000:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 1002\n\
   2: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 1003\n\
   3: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  2000        0 1004\n\
   4: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000  2000        0 1005\n";
        assert_eq!(parse_proc_net_tcp_listening_ports(sample), vec![80, 3000, 5173]);
    }

    #[test]
    fn seccomp_x86_64_filter_jumps_land_on_allow_and_eperm() {
        let insns = build_seccomp_x86_64_filter();
        let n = BLOCKED_SYSCALLS_X86_64.len();
        let allow_idx = 9 + n;
        let deny_idx = 10 + n;
        let enosys_idx = 11 + n;
        assert_eq!(insns.len(), enosys_idx + 1);
        assert_eq!(insns[allow_idx].k, SECCOMP_RET_ALLOW);
        assert_eq!(insns[deny_idx].k, SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(insns[enosys_idx].k, SECCOMP_RET_ERRNO_ENOSYS);
        // Verify x32 ABI reject jump
        assert_eq!(5 + insns[4].jt as usize, deny_idx);
        // Verify clone3 -> ENOSYS fallback jump
        assert_eq!(6 + insns[5].jt as usize, enosys_idx);
        // Verify clone CLONE_NEWUSER jump offsets
        assert_eq!(9 + insns[8].jt as usize, deny_idx);
        assert_eq!(9 + insns[8].jf as usize, allow_idx);
        // Verify every blocked syscall jumps cleanly to deny_idx
        for idx in 0..n {
            let cur = 9 + idx;
            assert_eq!(cur + 1 + insns[cur].jt as usize, deny_idx);
        }

        // Verify aarch64 filter jump offsets as well
        let a64 = build_seccomp_aarch64_filter();
        let an = BLOCKED_SYSCALLS_AARCH64.len();
        let a_allow = 8 + an;
        let a_deny = 9 + an;
        let a_enosys = 10 + an;
        assert_eq!(a64.len(), a_enosys + 1);
        assert_eq!(a64[a_allow].k, SECCOMP_RET_ALLOW);
        assert_eq!(a64[a_deny].k, SECCOMP_RET_ERRNO_EPERM);
        assert_eq!(a64[a_enosys].k, SECCOMP_RET_ERRNO_ENOSYS);
        assert_eq!(5 + a64[4].jt as usize, a_enosys);
        assert_eq!(8 + a64[7].jt as usize, a_deny);
        assert_eq!(8 + a64[7].jf as usize, a_allow);
        for idx in 0..an {
            let cur = 8 + idx;
            assert_eq!(cur + 1 + a64[cur].jt as usize, a_deny);
        }
    }

    #[test]
    fn cgroup_telemetry_and_ring_log_buffer_behave_accurately() {
        assert_eq!(
            parse_cgroup_memory_events_oom("low 0\nhigh 1\nmax 3\noom 1\noom_kill 2\noom_group_kill 1\n"),
            3
        );
        assert_eq!(
            parse_cgroup_cpu_usage_usec("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\n"),
            123_456
        );
        assert!((parse_psi_some_avg10("some avg10=12.50 avg60=3.10 avg300=0.00 total=100\n") - 12.50).abs() < 1e-6);

        let mut ring = RingLogBuffer::new(1024);
        ring.push(&vec![b'A'; 700]);
        ring.push(&vec![b'B'; 700]);
        let (text, total, truncated) = ring.snapshot(None);
        assert_eq!(total, 1400);
        assert!(truncated);
        assert_eq!(text.len(), 1024);
        assert!(text.ends_with(&"B".repeat(700)));
        assert!(text.starts_with(&"A".repeat(324)));
    }

    #[test]
    fn merge_job_env_exports_path_sci_overlay_and_respects_caller_precedence() {
        let base = merge_job_env(&[], false, 4);
        fn get<'a>(v: &'a [(String, String)], k: &str) -> Option<&'a str> {
            v.iter().find(|(ek, _)| ek == k).map(|(_, ev)| ev.as_str())
        }
        assert_eq!(get(&base, "PATH"), Some(DEFAULT_GUEST_PATH));
        assert_eq!(get(&base, "HOME"), Some("/tmp"));
        assert_eq!(get(&base, "MPLBACKEND"), Some("Agg"));
        assert_eq!(get(&base, "OPENBLAS_NUM_THREADS"), Some("4"));
        assert_eq!(get(&base, "PYTHONPATH"), None);

        let sci = merge_job_env(
            &[
                ("PATH", "/custom/bin:/usr/bin"),
                ("PYTHONPATH", "/mnt/workspace/src"),
                ("OMP_NUM_THREADS", "1"),
                ("", "drop-empty-key"),
                ("BAD=KEY", "drop-eq"),
                ("NUL\0KEY", "drop-nul"),
                ("NULVAL", "a\0b"),
            ],
            true,
            0,
        );
        assert_eq!(get(&sci, "PATH"), Some("/opt/krun/sci/bin:/custom/bin:/usr/bin"));
        assert_eq!(get(&sci, "PYTHONPATH"), Some("/opt/krun/sci/site-packages:/mnt/workspace/src"));
        assert_eq!(get(&sci, "LD_LIBRARY_PATH"), Some("/opt/krun/sci/lib"));
        assert_eq!(get(&sci, "OMP_NUM_THREADS"), Some("1"));
        assert_eq!(get(&sci, "OPENBLAS_NUM_THREADS"), Some("1"));
        assert_eq!(get(&sci, ""), None);
        assert_eq!(get(&sci, "BAD=KEY"), None);
        assert_eq!(get(&sci, "NULVAL"), None);
    }

    #[test]
    fn eval_seccomp_bpf_enforces_denylist_and_allows_scientific_syscalls() {
        let x64 = build_seccomp_x86_64_filter();
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_AARCH64, 9, 0), Some(SECCOMP_RET_KILL_PROCESS));
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, 9, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, 202, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, 319, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, SYS_CLONE3_X86_64, 0), Some(SECCOMP_RET_ERRNO_ENOSYS));
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, SYS_CLONE_X86_64, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(
            eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, SYS_CLONE_X86_64, CLONE_NEWUSER_FLAG),
            Some(SECCOMP_RET_ERRNO_EPERM)
        );
        assert_eq!(eval_seccomp_bpf(&x64, AUDIT_ARCH_X86_64, 165, 0), Some(SECCOMP_RET_ERRNO_EPERM));

        let a64 = build_seccomp_aarch64_filter();
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_X86_64, 222, 0), Some(SECCOMP_RET_KILL_PROCESS));
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, 222, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, 98, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, 279, 0), Some(SECCOMP_RET_ALLOW));
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, SYS_CLONE3_AARCH64, 0), Some(SECCOMP_RET_ERRNO_ENOSYS));
        assert_eq!(
            eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, SYS_CLONE_AARCH64, CLONE_NEWUSER_FLAG),
            Some(SECCOMP_RET_ERRNO_EPERM)
        );
        assert_eq!(eval_seccomp_bpf(&a64, AUDIT_ARCH_AARCH64, 40, 0), Some(SECCOMP_RET_ERRNO_EPERM));
    }
}

#[cfg(kani)]
mod bmc_proofs {
    use super::*;

    /// Unbounded proof across the entire 2^96 `(arch, nr, arg0_lo)` space for x86_64:
    /// BPF program never jumps out of bounds, kills wrong arch, blocks x32 ABI,
    /// returns ENOSYS for clone3, blocks CLONE_NEWUSER & all dangerous syscalls with EPERM,
    /// and permits core scientific-computing syscalls (mmap, futex, shmget, shmat,
    /// sched_getaffinity, memfd_create, non-userns clone).
    #[kani::proof]
    fn seccomp_x86_64_filter_sound_and_allows_sci_syscalls() {
        let insns = build_seccomp_x86_64_filter();
        let arch: u32 = kani::any();
        let nr: u32 = kani::any();
        let arg0: u32 = kani::any();

        let verdict = eval_seccomp_bpf(&insns, arch, nr, arg0);
        assert!(verdict.is_some());
        let v = verdict.unwrap();

        if arch != AUDIT_ARCH_X86_64 {
            assert_eq!(v, SECCOMP_RET_KILL_PROCESS);
            kani::cover!(true, "wrong arch killed");
        } else if (nr & X32_SYSCALL_BIT) != 0 {
            assert_eq!(v, SECCOMP_RET_ERRNO_EPERM);
            kani::cover!(true, "x32 ABI denied");
        } else if nr == SYS_CLONE3_X86_64 {
            assert_eq!(v, SECCOMP_RET_ERRNO_ENOSYS);
            kani::cover!(true, "clone3 returns ENOSYS for clean fallback");
        } else if nr == SYS_CLONE_X86_64 {
            if (arg0 & CLONE_NEWUSER_FLAG) != 0 {
                assert_eq!(v, SECCOMP_RET_ERRNO_EPERM);
                kani::cover!(true, "clone CLONE_NEWUSER denied");
            } else {
                assert_eq!(v, SECCOMP_RET_ALLOW);
                kani::cover!(true, "clone thread/proc allowed");
            }
        } else if matches!(nr, 101 | 165 | 272 | 308 | 321 | 425) {
            assert_eq!(v, SECCOMP_RET_ERRNO_EPERM);
            kani::cover!(true, "dangerous syscall denied");
        } else if matches!(nr, 9 | 10 | 28 | 29 | 30 | 202 | 203 | 204 | 319) {
            assert_eq!(v, SECCOMP_RET_ALLOW);
            kani::cover!(true, "scientific syscall allowed");
        }
    }

    /// Unbounded proof across the entire 2^96 `(arch, nr, arg0_lo)` space for aarch64:
    /// BPF program never jumps out of bounds, kills wrong arch, returns ENOSYS for clone3,
    /// blocks CLONE_NEWUSER & dangerous syscalls with EPERM, and allows core scientific
    /// computing syscalls (mmap, mprotect, madvise, shmget, shmat, futex, sched_*affinity,
    /// memfd_create, non-userns clone).
    #[kani::proof]
    fn seccomp_aarch64_filter_sound_and_allows_sci_syscalls() {
        let insns = build_seccomp_aarch64_filter();
        let arch: u32 = kani::any();
        let nr: u32 = kani::any();
        let arg0: u32 = kani::any();

        let verdict = eval_seccomp_bpf(&insns, arch, nr, arg0);
        assert!(verdict.is_some());
        let v = verdict.unwrap();

        if arch != AUDIT_ARCH_AARCH64 {
            assert_eq!(v, SECCOMP_RET_KILL_PROCESS);
            kani::cover!(true, "wrong arch killed");
        } else if nr == SYS_CLONE3_AARCH64 {
            assert_eq!(v, SECCOMP_RET_ERRNO_ENOSYS);
            kani::cover!(true, "clone3 returns ENOSYS");
        } else if nr == SYS_CLONE_AARCH64 {
            if (arg0 & CLONE_NEWUSER_FLAG) != 0 {
                assert_eq!(v, SECCOMP_RET_ERRNO_EPERM);
                kani::cover!(true, "clone CLONE_NEWUSER denied");
            } else {
                assert_eq!(v, SECCOMP_RET_ALLOW);
                kani::cover!(true, "clone thread/proc allowed");
            }
        } else if matches!(nr, 40 | 97 | 117 | 268 | 280 | 425) {
            assert_eq!(v, SECCOMP_RET_ERRNO_EPERM);
            kani::cover!(true, "dangerous syscall denied");
        } else if matches!(nr, 98 | 122 | 123 | 194 | 196 | 222 | 226 | 233 | 279) {
            assert_eq!(v, SECCOMP_RET_ALLOW);
            kani::cover!(true, "scientific syscall allowed");
        }
    }

    /// Symbolic proof over ALL arbitrary byte sequences up to 8 bytes for key & value
    /// (covering empty keys, '=' in keys, embedded NUL in keys/values, and valid pairs):
    /// `is_valid_env_entry` returns true iff key is non-empty, contains neither '=' nor NUL,
    /// and value contains no NUL byte.
    #[kani::proof]
    #[kani::unwind(10)]
    fn env_entry_validation_sound_all_bytes() {
        const N: usize = 8;
        let kbuf: [u8; N] = kani::any();
        let vbuf: [u8; N] = kani::any();
        let klen: usize = kani::any();
        let vlen: usize = kani::any();
        kani::assume(klen <= N && vlen <= N); // bound: covers empty, single-byte, and multi-byte keys/vals

        let k = &kbuf[..klen];
        let v = &vbuf[..vlen];
        let valid = is_valid_env_entry(k, v);

        let mut bad = k.is_empty();
        for &b in k {
            if b == b'=' || b == 0 {
                bad = true;
            }
        }
        for &b in v {
            if b == 0 {
                bad = true;
            }
        }
        assert_eq!(valid, !bad);
        kani::cover!(valid, "valid env entry accepted");
        kani::cover!(k.is_empty() && !valid, "empty key rejected");
        kani::cover!(!k.is_empty() && !valid, "eq or nul byte rejected");
    }

    /// Symbolic proof over ALL arbitrary ASCII haystack slices up to 10 bytes (no heap
    /// allocation) and ALL `u8` thread counts (0..=255):
    /// - `has_colon_segment` matches exact `:`-delimited tokens only (never substring matches
    ///   like `"ab"` inside `"abc"` or `"xab"`).
    /// - `clamp_sci_threads` always maps any `u8` into `1..=64` monotonically.
    #[kani::proof]
    #[kani::unwind(12)]
    fn sci_colon_segment_and_thread_budget_sound() {
        const N: usize = 10;
        let raw: [u8; N] = kani::any();
        let ascii: [u8; N] = [
            raw[0] & 0x7f, raw[1] & 0x7f, raw[2] & 0x7f, raw[3] & 0x7f, raw[4] & 0x7f,
            raw[5] & 0x7f, raw[6] & 0x7f, raw[7] & 0x7f, raw[8] & 0x7f, raw[9] & 0x7f,
        ];
        let len: usize = kani::any();
        kani::assume(len <= N); // bound: covers empty, single-token, prefix, middle, and suffix segments

        // SAFETY: every byte in `ascii` is < 0x80, so any prefix slice is valid UTF-8.
        let hay = unsafe { std::str::from_utf8_unchecked(&ascii[..len]) };
        let target = "sci";
        let got = has_colon_segment(hay, target);

        // Independent oracle: exists i where hay[i..i+3] == "sci" bounded by start/':' and end/':'.
        let b = hay.as_bytes();
        let mut oracle = false;
        let mut idx = 0usize;
        while idx + 3 <= b.len() {
            let left_ok = idx == 0 || b[idx - 1] == b':';
            let right_ok = idx + 3 == b.len() || b[idx + 3] == b':';
            if left_ok && right_ok && b[idx] == b's' && b[idx + 1] == b'c' && b[idx + 2] == b'i' {
                oracle = true;
            }
            idx += 1;
        }
        assert_eq!(got, oracle);
        kani::cover!(got, "exact colon segment matched");
        kani::cover!(!got && len >= 4, "non-matching or partial-prefix rejected");

        let t1: u8 = kani::any();
        let t2: u8 = kani::any();
        let c1 = clamp_sci_threads(t1);
        let c2 = clamp_sci_threads(t2);
        assert!((1..=64).contains(&c1));
        assert!((1..=64).contains(&c2));
        if t1 <= t2 {
            assert!(c1 <= c2);
        }
        kani::cover!(t1 == 0 && c1 == 1, "zero threads clamped up to 1");
        kani::cover!(t2 > 64 && c2 == 64, "excessive threads clamped down to 64");
    }
}
