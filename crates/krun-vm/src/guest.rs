//! Linux guest command agent. The host reaches it only through a private vsock.
mod broker;
#[cfg(target_os = "linux")]
mod protocol;
#[cfg(target_os = "linux")]
mod program;
#[cfg(target_os = "linux")]
mod workspace_mount;

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("krun-guest runs only inside a Linux VM")
}

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--program-child") {
        anyhow::ensure!(args.len() == 4, "invalid Program launcher arguments");
        return program::child(std::path::Path::new(&args[2]), &args[3]);
    }
    if args.get(1).map(String::as_str) == Some("--workspace-mount") {
        return workspace_mount::run(&args[2..]);
    }
    linux::run()
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use std::io;
    use std::time::Duration;

    use crate::protocol::{self, BlockMount, Mount, Request};
    use anyhow::{Context, Result, bail, ensure};

    enum GuestStream {
        Vsock(File),
    }

    impl GuestStream {
        fn try_clone(&self) -> io::Result<Self> {
            match self {
                Self::Vsock(f) => Ok(Self::Vsock(f.try_clone()?)),
            }
        }

        #[allow(dead_code)]
        fn shutdown_write(&self) {
            match self {
                Self::Vsock(f) => unsafe {
                    libc::shutdown(f.as_raw_fd(), libc::SHUT_WR);
                },
            }
        }

        fn shutdown_both(&self) {
            match self {
                Self::Vsock(f) => unsafe {
                    libc::shutdown(f.as_raw_fd(), libc::SHUT_RDWR);
                },
            }
        }
    }

    impl Read for GuestStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                Self::Vsock(f) => f.read(buf),
            }
        }
    }

    impl Write for GuestStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self {
                Self::Vsock(f) => f.write(buf),
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            match self {
                Self::Vsock(f) => f.flush(),
            }
        }
    }

    fn mount_virtual_fs(source: &str, target: &str, fstype: &str, flags: libc::c_ulong) {
        let _ = std::fs::create_dir_all(target);
        let Ok(src) = CString::new(source) else { return };
        let Ok(dst) = CString::new(target) else { return };
        let Ok(fs) = CString::new(fstype) else { return };
        unsafe {
            libc::mount(src.as_ptr(), dst.as_ptr(), fs.as_ptr(), flags, std::ptr::null());
        }
    }

    fn bring_up_loopback() {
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
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return;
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

    fn bring_up_eth0() {
        if !std::path::Path::new("/sys/class/net/eth0").exists() {
            return;
        }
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
        #[repr(C)]
        struct IfReqMtu {
            ifr_name: [libc::c_char; libc::IFNAMSIZ],
            ifr_mtu: libc::c_int,
            _pad: [u8; 20],
        }
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        for (i, b) in b"eth0".iter().enumerate() {
            name[i] = *b as libc::c_char;
        }
        let mk_sa = |ip: [u8; 4]| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr { s_addr: u32::from_be_bytes(ip).to_be() },
            sin_zero: [0; 8],
        };
        let addr = IfReqAddr { ifr_name: name, ifr_addr: mk_sa([10, 0, 2, 15]) };
        let mask = IfReqAddr { ifr_name: name, ifr_addr: mk_sa([255, 255, 255, 0]) };
        let mtu = IfReqMtu { ifr_name: name, ifr_mtu: 65_000, _pad: [0; 20] };
        let flags = IfReqFlags {
            ifr_name: name,
            ifr_flags: (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short,
            _pad: [0; 22],
        };
        let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::write(&raw mut rt.rt_dst as *mut libc::sockaddr_in, mk_sa([0, 0, 0, 0]));
            std::ptr::write(&raw mut rt.rt_genmask as *mut libc::sockaddr_in, mk_sa([0, 0, 0, 0]));
            std::ptr::write(&raw mut rt.rt_gateway as *mut libc::sockaddr_in, mk_sa([10, 0, 2, 2]));
            rt.rt_flags = (libc::RTF_UP | libc::RTF_GATEWAY) as libc::c_ushort;
            let _ = libc::ioctl(fd, libc::SIOCSIFADDR as _, &addr);
            let _ = libc::ioctl(fd, libc::SIOCSIFNETMASK as _, &mask);
            // Best-effort jumbo MTU (matches host VIRTIO_NET_F_GUEST_TSO4 + 65,014B Ethernet MTU;
            // silently stays at 1500 on hosts without big_packets).
            let _ = libc::ioctl(fd, libc::SIOCSIFMTU as _, &mtu);
            let _ = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &flags);
            let _ = libc::ioctl(fd, libc::SIOCADDRT as _, &rt);
            // Pre-populate permanent gateway ARP entry (10.0.2.2 -> 52:54:00:12:34:02) so the
            // first outbound packet skips a cold ARP round-trip.
            let mut arp: libc::arpreq = std::mem::zeroed();
            std::ptr::write(&raw mut arp.arp_pa as *mut libc::sockaddr_in, mk_sa([10, 0, 2, 2]));
            arp.arp_ha.sa_family = libc::ARPHRD_ETHER;
            let gw_mac: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];
            for (dst, &b) in arp.arp_ha.sa_data.iter_mut().zip(gw_mac.iter()) {
                *dst = b as libc::c_char;
            }
            arp.arp_flags = libc::ATF_COM | libc::ATF_PERM;
            arp.arp_dev = name;
            let _ = libc::ioctl(fd, libc::SIOCSARP as _, &arp);
            libc::close(fd);
        }
        let _ = std::fs::write(
            "/etc/resolv.conf",
            "nameserver 10.0.2.2\noptions ndots:1 timeout:3 attempts:2\n",
        );
        // 1 MiB initial TCP windows + 6 MiB ceiling saturate 65 KB jumbo-MTU bursts on both DL and UL.
        let _ = std::fs::write("/proc/sys/net/core/rmem_max", "6291456\n");
        let _ = std::fs::write("/proc/sys/net/core/wmem_max", "6291456\n");
        let _ = std::fs::write("/proc/sys/net/core/rmem_default", "1048576\n");
        let _ = std::fs::write("/proc/sys/net/core/wmem_default", "1048576\n");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_rmem", "4096 1048576 6291456\n");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_wmem", "4096 1048576 6291456\n");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0\n");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_no_metrics_save", "1\n");
    }
    fn parse_hex_uuid(raw: &str) -> Option<[u8; 16]> {
        let bytes = raw.trim().as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let hex_val = |b: u8| -> Option<u8> {
            match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            }
        };
        let mut out = [0u8; 16];
        for i in 0..16 {
            let hi = hex_val(bytes[i * 2])?;
            let lo = hex_val(bytes[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Some(out)
    }

    /// Scan `/sys/block/vd*` once to resolve both lower and upper ext4 root devices (fail-closed on duplicate UUIDs).
    fn find_ext4_blocks_by_uuids(
        want_lower: Option<[u8; 16]>,
        want_upper: Option<[u8; 16]>,
    ) -> (Option<String>, Option<String>) {
        let Ok(entries) = std::fs::read_dir("/sys/block") else {
            return (None, None);
        };
        let mut lower_dev: Option<String> = None;
        let mut upper_dev: Option<String> = None;
        let mut lower_dup = false;
        let mut upper_dup = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("vd") {
                continue;
            }
            let device = format!("/dev/{name}");
            let Ok(actual) = File::open(&device).and_then(|mut d| protocol::read_ext4_uuid(&mut d)) else {
                continue;
            };
            if want_lower == Some(actual) {
                if lower_dev.is_some() {
                    lower_dup = true;
                } else {
                    lower_dev = Some(device.clone());
                }
            }
            if want_upper == Some(actual) {
                if upper_dev.is_some() {
                    upper_dup = true;
                } else {
                    upper_dev = Some(device);
                }
            }
        }
        (
            if lower_dup { None } else { lower_dev },
            if upper_dup { None } else { upper_dev },
        )
    }

    fn mount_root_overlay_if_requested() -> bool {
        if std::env::var("KRUN_GUEST_ROOT_OVERLAY").as_deref() != Ok("1") {
            return false;
        }
        // Make existing mount propagation private so pivot_root and MS_MOVE always succeed.
        unsafe {
            let _ = libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            );
        }
        mount_virtual_fs("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
        let root_blk_env = std::env::var("KRUN_GUEST_ROOT_BLOCK_UUID").ok();
        let upper_blk_env = std::env::var("KRUN_GUEST_ROOT_UPPER_UUID").ok();
        let lower_uuid = root_blk_env.as_deref().map(|raw| {
            parse_hex_uuid(raw).unwrap_or_else(|| {
                eprintln!("krun-guest: invalid KRUN_GUEST_ROOT_BLOCK_UUID");
                unsafe { libc::_exit(1) };
            })
        });
        let upper_uuid = upper_blk_env.as_deref().map(|raw| {
            parse_hex_uuid(raw).unwrap_or_else(|| {
                eprintln!("krun-guest: invalid KRUN_GUEST_ROOT_UPPER_UUID");
                unsafe { libc::_exit(1) };
            })
        });
        let (found_lower, found_upper) = if lower_uuid.is_some() || upper_uuid.is_some() {
            if !std::path::Path::new("/sys/block").exists() {
                mount_virtual_fs(
                    "sysfs",
                    "/sys",
                    "sysfs",
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                );
            }
            if !std::path::Path::new("/dev/null").exists() {
                mount_virtual_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID);
            }
            find_ext4_blocks_by_uuids(lower_uuid, upper_uuid)
        } else {
            (None, None)
        };

        let mut lower_dev: Option<String> = None;
        let lowerdir = if let Some(raw_uuid) = root_blk_env {
            let Some(dev) = found_lower else {
                eprintln!("krun-guest: root ext4 block device not found for UUID {raw_uuid}");
                unsafe { libc::_exit(1) };
            };
            let _ = std::fs::create_dir_all("/run/.ro-root");
            let c_dev = CString::new(dev.as_str()).expect("root block path");
            let rc = unsafe {
                libc::mount(
                    c_dev.as_ptr(),
                    c"/run/.ro-root".as_ptr(),
                    c"ext4".as_ptr(),
                    libc::MS_RDONLY | libc::MS_NOATIME,
                    c"noload".as_ptr().cast(),
                )
            };
            if rc != 0 {
                eprintln!(
                    "krun-guest: mount root ext4 ({dev}) failed: {}",
                    io::Error::last_os_error()
                );
                unsafe { libc::_exit(1) };
            }
            lower_dev = Some(dev);
            "/run/.ro-root"
        } else {
            "/"
        };

        let (upperdir, workdir) = if let Some(raw_uuid) = upper_blk_env {
            let Some(dev) = found_upper else {
                eprintln!("krun-guest: root upper ext4 device not found for UUID {raw_uuid}");
                unsafe { libc::_exit(1) };
            };
            if lower_dev.as_deref() == Some(dev.as_str()) {
                eprintln!("krun-guest: root upper device collides with lower root device");
                unsafe { libc::_exit(1) };
            }
            let _ = std::fs::create_dir_all("/run/.ovl-persist");
            let c_dev = CString::new(dev.as_str()).expect("root upper path");
            let rc = unsafe {
                libc::mount(
                    c_dev.as_ptr(),
                    c"/run/.ovl-persist".as_ptr(),
                    c"ext4".as_ptr(),
                    libc::MS_NOATIME | libc::MS_NODIRATIME,
                    std::ptr::null(),
                )
            };
            if rc != 0 {
                eprintln!(
                    "krun-guest: mount root upper ext4 ({dev}) failed: {}",
                    io::Error::last_os_error()
                );
                unsafe { libc::_exit(1) };
            }
            let _ = std::fs::create_dir_all("/run/.ovl-persist/upper");
            let _ = std::fs::create_dir_all("/run/.ovl-persist/work");
            ("/run/.ovl-persist/upper", "/run/.ovl-persist/work")
        } else {
            let _ = std::fs::create_dir_all("/run/.ovl/upper");
            let _ = std::fs::create_dir_all("/run/.ovl/work");
            ("/run/.ovl/upper", "/run/.ovl/work")
        };

        let _ = std::fs::create_dir_all("/run/.ovl/merged");
        let opts = CString::new(format!(
            "lowerdir={lowerdir},upperdir={upperdir},workdir={workdir}"
        ))
        .expect("overlay mount opts");
        let rc = unsafe {
            libc::mount(
                c"overlay".as_ptr(),
                c"/run/.ovl/merged".as_ptr(),
                c"overlay".as_ptr(),
                libc::MS_NOATIME,
                opts.as_ptr().cast(),
            )
        };
        if rc != 0 {
            eprintln!("krun-guest: mount root overlayfs failed: {}", io::Error::last_os_error());
            unsafe { libc::_exit(1) };
        }
        let _ = std::fs::create_dir_all("/run/.ovl/merged/.oldroot");
        let pivot_rc = unsafe {
            libc::syscall(
                libc::SYS_pivot_root,
                c"/run/.ovl/merged".as_ptr(),
                c"/run/.ovl/merged/.oldroot".as_ptr(),
            )
        };
        if pivot_rc != 0 {
            eprintln!("krun-guest: pivot_root to overlayfs failed: {}", io::Error::last_os_error());
            unsafe { libc::_exit(1) };
        }
        unsafe {
            let _ = libc::chdir(c"/".as_ptr());
        }
        // Move kernel/device mount trees (including /dev/pts, /dev/fuse, /sys/fs/cgroup) from
        // oldroot onto the new overlay root when libkrun's built-in PID 1 mounted them first.
        for rel in ["proc", "sys", "dev"] {
            let old_p = format!("/.oldroot/{rel}");
            let new_p = format!("/{rel}");
            let _ = std::fs::create_dir_all(&new_p);
            if let (Ok(src), Ok(dst)) = (CString::new(old_p), CString::new(new_p)) {
                unsafe {
                    let _ = libc::mount(
                        src.as_ptr(),
                        dst.as_ptr(),
                        std::ptr::null(),
                        libc::MS_MOVE,
                        std::ptr::null(),
                    );
                }
            }
        }
        unsafe {
            let _ = libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH);
        }
        let _ = std::fs::remove_dir("/.oldroot");
        // Ensure virtual/tmpfs mounts exist on the new overlay root (fresh /run hides .ovl).
        if !std::path::Path::new("/proc/self").exists() {
            mount_virtual_fs("proc", "/proc", "proc", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
        }
        if !std::path::Path::new("/sys/class").exists() {
            mount_virtual_fs("sysfs", "/sys", "sysfs", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
        }
        if !std::path::Path::new("/dev/null").exists() {
            mount_virtual_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID);
        }
        if !std::path::Path::new("/dev/pts/ptmx").exists() {
            mount_virtual_fs("devpts", "/dev/pts", "devpts", libc::MS_NOSUID | libc::MS_NOEXEC);
        }
        mount_virtual_fs("tmpfs", "/dev/shm", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
        mount_virtual_fs("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
        mount_virtual_fs("tmpfs", "/tmp", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
        if !std::path::Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            mount_virtual_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
        }
        true
    }

    fn bootstrap_pid1_if_needed(overlay_mounted: bool) {
        if unsafe { libc::getpid() } != 1 {
            return;
        }
        if !overlay_mounted {
            mount_virtual_fs("proc", "/proc", "proc", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
            mount_virtual_fs("sysfs", "/sys", "sysfs", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
            mount_virtual_fs("devtmpfs", "/dev", "devtmpfs", libc::MS_NOSUID);
            mount_virtual_fs("devpts", "/dev/pts", "devpts", libc::MS_NOSUID | libc::MS_NOEXEC);
            mount_virtual_fs("tmpfs", "/dev/shm", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
            mount_virtual_fs("tmpfs", "/run", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
            mount_virtual_fs("tmpfs", "/tmp", "tmpfs", libc::MS_NOSUID | libc::MS_NODEV);
            mount_virtual_fs("cgroup2", "/sys/fs/cgroup", "cgroup2", libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC);
        }
        bring_up_loopback();

        // Fork the actual krun-guest service worker so PID 1 only reaps adopted orphans
        // without racing waitid(P_PID, WNOWAIT) on direct Exec children.
        let pid = unsafe { libc::fork() };
        if pid > 0 {
            loop {
                let mut status = 0;
                let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
                if reaped == pid {
                    unsafe {
                        libc::sync();
                        libc::reboot(libc::RB_POWER_OFF);
                        libc::_exit(0);
                    }
                }
                if reaped < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    unsafe { libc::_exit(1) };
                }
            }
        }
    }

    fn load_guest_env_json(name: &str) -> Result<String> {
        let raw = std::env::var(name).with_context(|| {
            format!("guest_mount_config_invalid: missing env {name}")
        })?;
        crate::protocol::decode_guest_env_json(&raw).map_err(|error| {
            anyhow::anyhow!("{error}")
        })
    }

    fn mount_shares() -> Result<()> {
        let json = load_guest_env_json("KRUN_GUEST_MOUNTS")?;
        let mounts: Vec<Mount> = serde_json::from_str(&json).context(
            "guest_mount_config_invalid: mounts JSON decode failed",
        )?;
        for mount in mounts {
            std::fs::create_dir_all(&mount.guest)?;
            let source = CString::new(mount.tag)?;
            let target = CString::new(mount.guest)?;
            let fs_type = CString::new("virtiofs")?;
            let flags = libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOATIME
                | if mount.read_only {
                    libc::MS_RDONLY
                } else {
                    libc::MS_NODIRATIME
                };
            // SAFETY: all strings remain live and are NUL terminated; no mount data.
            if unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    fs_type.as_ptr(),
                    flags,
                    std::ptr::null(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).context("mount guest share");
            }
        }
        Ok(())
    }

    fn find_block_device(mount: &BlockMount) -> Result<String> {
        let entries = std::fs::read_dir("/sys/block").context("list block devices")?;
        let mut matched = None;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !name.starts_with("vd") {
                continue;
            }
            let device = format!("/dev/{name}");
            let matches = match mount.ext4_uuid {
                Some(uuid) => File::open(&device)
                    .and_then(|mut disk| protocol::read_ext4_uuid(&mut disk))
                    .is_ok_and(|actual| actual == uuid),
                None => std::fs::read_to_string(entry.path().join("serial"))
                    .is_ok_and(|serial| serial.trim() == mount.block_id),
            };
            if matches {
                ensure!(
                    matched.is_none(),
                    "multiple block devices match {}",
                    mount.block_id
                );
                matched = Some(device);
            }
        }
        matched.with_context(|| format!("private block device not found: {}", mount.block_id))
    }

    fn disk_has_fat_signature(device: &str) -> Result<bool> {
        let mut file = std::fs::File::open(device).context("open private block for probe")?;
        let mut header = [0u8; 90];
        use std::io::Read;
        file.read_exact(&mut header)
            .context("read private block header")?;
        // FAT12/16 type label at 0x36; FAT32 at 0x52.
        Ok(header[0x36..0x39] == *b"FAT" || header[0x52..0x55] == *b"FAT")
    }

    fn mount_block_volumes() -> Result<()> {
        let json = match std::env::var("KRUN_GUEST_BLOCK_MOUNTS") {
            Ok(value) => crate::protocol::decode_guest_env_json(&value).map_err(|error| {
                anyhow::anyhow!("{error}")
            })?,
            Err(_) => return Ok(()),
        };
        let mounts: Vec<BlockMount> = serde_json::from_str(&json).context(
            "guest_mount_config_invalid: block mounts JSON decode failed",
        )?;
        for mount in mounts {
            let device = find_block_device(&mount)?;
            std::fs::create_dir_all(&mount.guest)?;
            let source = CString::new(device.as_str())?;
            let target = CString::new(mount.guest.as_str())?;
            let fs_type = CString::new(mount.fstype.as_str())?;
            let flags = libc::MS_NOSUID
                | libc::MS_NODEV
                | libc::MS_NOATIME
                | if mount.read_only {
                    libc::MS_RDONLY
                } else {
                    libc::MS_NODIRATIME
                };
            let mount_opts = if !mount.read_only && (mount.fstype == "vfat" || mount.fstype == "msdos") {
                Some(CString::new("uid=2000,gid=2000,umask=0022")?)
            } else if mount.read_only && mount.fstype == "ext4" {
                // Skip ext4 journal probing on immutable read-only asset/sci packs.
                Some(CString::new("noload")?)
            } else {
                None
            };
            let mount_data = mount_opts
                .as_ref()
                .map_or(std::ptr::null(), |s| s.as_ptr() as *const libc::c_void);
            let mounted = unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    fs_type.as_ptr(),
                    flags,
                    mount_data,
                )
            } == 0;
            if mounted {
                if !mount.read_only && mount_opts.is_none() {
                    // Make freshly formatted POSIX block roots usable by default uid=2000 broker jobs.
                    if let Ok(meta) = std::fs::metadata(&mount.guest) {
                        use std::os::unix::fs::MetadataExt;
                        if meta.uid() == 0 && meta.gid() == 0 {
                            unsafe {
                                let _ = libc::chown(target.as_ptr(), 2000, 2000);
                            }
                        }
                    }
                }
                continue;
            }
            ensure!(
                !mount.read_only,
                "read-only block mount {} failed (refusing format)",
                mount.guest
            );
            // Format only a never-written opaque image; never wipe an existing FS.
            let has_fat = disk_has_fat_signature(&device)?;
            let has_ext4 = {
                let mut file = std::fs::File::open(&device)?;
                use std::io::Read;
                let mut buf = [0u8; 0x438 + 2];
                file.read_exact(&mut buf)?;
                buf[0x438] == 0x53 && buf[0x439] == 0xEF
            };
            ensure!(
                !has_fat && !has_ext4,
                "private block mount failed but image already has a filesystem"
            );
            ensure!(
                {
                    let mut probe = [0u8; 90];
                    let mut file = std::fs::File::open(&device)?;
                    use std::io::Read;
                    file.read_exact(&mut probe)?;
                    probe.iter().all(|b| *b == 0)
                },
                "private block image is neither empty nor a known FS"
            );
            ensure!(
                mount.fstype == "vfat" || mount.fstype == "msdos",
                "guest cannot format {}; host must preformat (ext4 via docker)",
                mount.fstype
            );
            let status = Command::new("mkfs.vfat")
                .args(["-n", "CORESTATE", &device])
                .status()
                .context("format private block volume")?;
            ensure!(status.success(), "mkfs.vfat failed for private block");
            if unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    fs_type.as_ptr(),
                    flags,
                    mount_data,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error()).context("mount private block volume");
            }
        }
        Ok(())
    }

    fn ensure_writable_tmp_dirs() {
        for dir in ["/tmp", "/var/tmp", "/dev/shm"] {
            let _ = std::fs::create_dir_all(dir);
            if let Ok(c) = CString::new(dir) {
                unsafe {
                    let _ = libc::chmod(c.as_ptr(), 0o1777);
                }
            }
        }
    }

    pub(crate) fn run() -> Result<()> {
        let overlay_mounted = mount_root_overlay_if_requested();
        bootstrap_pid1_if_needed(overlay_mounted);
        ensure_writable_tmp_dirs();
        // Overlap early broker kernel setup (cgroup2, loopback/offline netns, seccomp cache)
        // and eth0 bringup with virtiofs/virtio-blk mounts to shave guest cold-boot latency.
        let prewarm_handle = thread::Builder::new().stack_size(256 * 1024).spawn(|| {
            let _ = crate::broker::linux_broker::prewarm_guest_env_early();
        });
        let eth0_handle = thread::Builder::new().stack_size(128 * 1024).spawn(bring_up_eth0);
        mount_shares()?;
        mount_block_volumes()?;
        // SAFETY: the returned descriptor is immediately owned; sockaddr_vm matches Linux UAPI.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("create guest vsock");
        }
        let listener = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as _,
            svm_reserved1: 0,
            svm_port: protocol::PORT,
            svm_cid: libc::VMADDR_CID_ANY,
            svm_zero: [0; 4],
        };
        if unsafe {
            libc::bind(
                listener.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as _,
            )
        } != 0
            || unsafe { libc::listen(listener.as_raw_fd(), 16) } != 0
        {
            return Err(std::io::Error::last_os_error()).context("listen guest vsock");
        }
        // Start auxiliary proxy listeners & finish eth0/prewarm right after vsock:4050 is
        // already listening so OpenBroker handshakes concurrently in the kernel backlog.
        start_egress_proxy_relay();
        if std::env::var("KRUN_GUEST_SSH_AGENT").as_deref() == Ok("1") {
            if let Err(err) = start_ssh_agent_proxy() {
                eprintln!("SSH agent proxy unavailable: {err}");
            }
        }
        if crate::program::start().is_err() {
            eprintln!("Program endpoint unavailable");
        }
        if std::env::var("KRUN_GUEST_HOST_TOOLS").as_deref() == Ok("1") {
            start_host_tools_proxy()?;
        }
        if std::env::var("KRUN_GUEST_HOST_EXT").as_deref() == Ok("1") {
            start_host_ext_proxy()?;
        }
        if std::env::var("KRUN_GUEST_CORE_API").as_deref() == Ok("1") {
            start_core_api_proxy(protocol::CORE_AGENT_PORT, protocol::CORE_AGENT_SOCKET)?;
            start_core_api_proxy(protocol::CORE_BROKER_PORT, protocol::CORE_BROKER_SOCKET)?;
        }
        if let Ok(h) = eth0_handle {
            let _ = h.join();
        }
        let _ = thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            if let Ok(h) = prewarm_handle {
                let _ = h.join();
            }
            let _ = crate::broker::linux_broker::prewarm_guest_env();
        });
        loop {
            let client = unsafe {
                libc::accept4(
                    listener.as_raw_fd(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_CLOEXEC,
                )
            };
            if client < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(std::io::Error::last_os_error()).context("accept guest vsock");
            }
            // Raise virtio-vsock RX window from 256 KiB default to 4 MiB for streaming payloads.
            let win: u64 = 4 * 1024 * 1024;
            unsafe {
                let _ = libc::setsockopt(client, libc::AF_VSOCK, 2, (&raw const win).cast(), 8);
                let _ = libc::setsockopt(client, libc::AF_VSOCK, 0, (&raw const win).cast(), 8);
            }
            let stream = GuestStream::Vsock(unsafe { File::from_raw_fd(client) });
            thread::spawn(move || {
                if let Err(err) = serve(stream) {
                    eprintln!("guest command failed: {err:#}");
                }
            });
        }
    }

    fn connect_host_vsock(port: u32, unavailable_label: &'static str) -> std::io::Result<File> {
        // SAFETY: the descriptor is immediately owned and sockaddr_vm has the Linux ABI.
        let raw = unsafe {
            libc::socket(
                libc::AF_VSOCK,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let stream = unsafe { File::from_raw_fd(raw) };
        let address = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as _,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: libc::VMADDR_CID_HOST,
            svm_zero: [0; 4],
        };
        if unsafe {
            libc::connect(
                raw,
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as _,
            )
        } != 0
        {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINPROGRESS) {
                return Err(error);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                if std::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("{unavailable_label} connect deadline"),
                    ));
                }
                let mut ready = libc::pollfd {
                    fd: raw,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let result = unsafe { libc::poll(&mut ready, 1, 100) };
                if result < 0 {
                    let error = std::io::Error::last_os_error();
                    if error.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if result == 0 {
                    continue;
                }
                let mut error = 0_i32;
                let mut length = std::mem::size_of_val(&error) as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        raw,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&raw mut error).cast(),
                        &mut length,
                    )
                } != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if error != 0 {
                    return Err(std::io::Error::from_raw_os_error(error));
                }
                if ready.revents & libc::POLLOUT == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        unavailable_label,
                    ));
                }
                break;
            }
        }
        if unsafe { libc::fcntl(raw, libc::F_SETFL, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let timeout = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            if unsafe {
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    option,
                    (&raw const timeout).cast(),
                    std::mem::size_of_val(&timeout) as _,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(stream)
    }

    fn connect_host_channel(port: u32, label: &'static str) -> std::io::Result<GuestStream> {
        connect_host_vsock(port, label).map(GuestStream::Vsock)
    }

    fn connect_host_tools() -> std::io::Result<GuestStream> {
        connect_host_channel(
            protocol::HOST_TOOLS_PORT,
            "host tools unavailable",
        )
    }

    fn connect_host_ext() -> std::io::Result<GuestStream> {
        connect_host_channel(
            protocol::HOST_EXT_PORT,
            "host extension unavailable",
        )
    }

    fn start_host_plane_proxy(
        socket_path: &'static str,
        thread_name: &'static str,
        connect_host: fn() -> std::io::Result<GuestStream>,
        require_greeting: bool,
    ) -> Result<()> {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        std::fs::create_dir_all("/run/krun")?;
        let _ = std::fs::remove_file(socket_path);
        let listener = UnixListener::bind(socket_path)?;
        // Token auth gates host-tools/ext; non-root guest processes may dial.
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666))?;
        let active = Arc::new(AtomicUsize::new(0));
        thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                for client in listener.incoming() {
                    let Ok(client) = client else {
                        break;
                    };
                    #[allow(deprecated)]
                    if active
                        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                            (count < 64).then_some(count + 1)
                        })
                        .is_err()
                    {
                        continue;
                    }
                    let connection_active = active.clone();
                    let launched = thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            let _ = proxy_host_plane(client, connect_host, require_greeting);
                            connection_active.fetch_sub(1, Ordering::AcqRel);
                        });
                    if launched.is_err() {
                        active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })?;
        Ok(())
    }

    fn start_host_tools_proxy() -> Result<()> {
        start_host_plane_proxy(
            protocol::HOST_TOOLS_SOCKET,
            "host-tools-proxy",
            connect_host_tools,
            true,
        )
    }

    fn start_host_ext_proxy() -> Result<()> {
        start_host_plane_proxy(
            protocol::HOST_EXT_SOCKET,
            "host-ext-proxy",
            connect_host_ext,
            false,
        )
    }

    /// Host dials vsock port → this listener → guest service unix socket (stdio framed).
    fn start_core_api_proxy(port: u32, unix_path: &'static str) -> Result<()> {
        use std::sync::atomic::AtomicBool;
        // SAFETY: descriptor is owned immediately; sockaddr_vm matches Linux UAPI.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("create core api vsock");
        }
        let listener = unsafe { OwnedFd::from_raw_fd(fd) };
        let address = libc::sockaddr_vm {
            svm_family: libc::AF_VSOCK as _,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: libc::VMADDR_CID_ANY,
            svm_zero: [0; 4],
        };
        if unsafe {
            libc::bind(
                listener.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as _,
            )
        } != 0
            || unsafe { libc::listen(listener.as_raw_fd(), 2) } != 0
        {
            return Err(std::io::Error::last_os_error()).context("listen core api vsock");
        }
        let occupied = Arc::new(AtomicBool::new(false));
        thread::Builder::new()
            .name(format!("core-api-{port}"))
            .spawn(move || {
                loop {
                    let client = unsafe {
                        libc::accept4(
                            listener.as_raw_fd(),
                            std::ptr::null_mut(),
                            std::ptr::null_mut(),
                            libc::SOCK_CLOEXEC,
                        )
                    };
                    if client < 0 {
                        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    let stream = unsafe { File::from_raw_fd(client) };
                    let slot = occupied.clone();
                    let _ = thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            // Exclusive slot is taken only after the first host
                            // byte (inside proxy_core_api). Connect-only probes
                            // must not hold the Core session open.
                            let _ = proxy_core_api(stream, unix_path, &slot);
                        });
                }
            })?;
        Ok(())
    }

    fn set_socket_timeouts(fd: i32) -> std::io::Result<()> {
        let timeout = libc::timeval {
            tv_sec: 1,
            tv_usec: 0,
        };
        for option in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            if unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    option,
                    (&raw const timeout).cast(),
                    std::mem::size_of_val(&timeout) as _,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn proxy_core_api(
        mut host: File,
        unix_path: &str,
        occupied: &std::sync::atomic::AtomicBool,
    ) -> std::io::Result<()> {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        // Lazy attach: wait for the first host byte before dialing the guest service.
        // Connect-only health probes (host open+close, no payload) must not burn
        // Guest service listener attaches target stdio on first dial.
        set_socket_timeouts(host.as_raw_fd())?;
        let mut first = [0u8; 1];
        // Short window: VZ host connect+drop may not deliver EOF promptly.
        let first_deadline = Instant::now() + Duration::from_secs(3);
        let first_n = loop {
            match host.read(&mut first) {
                Ok(0) => return Ok(()),
                Ok(n) => break n,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) && Instant::now() < first_deadline =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        };
        if occupied
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Another framed session already owns the guest service attach.
            return Ok(());
        }
        let _release = scopeguard_release(occupied);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut core = loop {
            match UnixStream::connect(unix_path) {
                Ok(stream) => break stream,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                    ) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(error) => return Err(error),
            }
        };
        set_socket_timeouts(core.as_raw_fd())?;
        core.write_all(&first[..first_n])?;
        let mut upstream_host = host.try_clone()?;
        let mut upstream_core = core.try_clone()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = stopped.clone();
        let session_deadline = Instant::now() + Duration::from_secs(24 * 3600); // Match host 24h turn budget
        let upstream = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let result = crate::proxy::copy_channel(
                    &mut upstream_host,
                    &mut upstream_core,
                    &flag,
                    session_deadline,
                    false,
                );
                flag.store(true, Ordering::Release);
                unsafe {
                    libc::shutdown(upstream_host.as_raw_fd(), libc::SHUT_RDWR);
                    libc::shutdown(upstream_core.as_raw_fd(), libc::SHUT_RDWR);
                }
                result
            })?;
        let result =
            crate::proxy::copy_channel(&mut core, &mut host, &stopped, session_deadline, false);
        stopped.store(true, Ordering::Release);
        unsafe {
            libc::shutdown(host.as_raw_fd(), libc::SHUT_RDWR);
            libc::shutdown(core.as_raw_fd(), libc::SHUT_RDWR);
        }
        let uploaded = upstream
            .join()
            .map_err(|_| std::io::Error::other("core api relay failed"))?;
        result.and(uploaded)
    }

    /// Release Core exclusive slot when the framed proxy returns (success or fail).
    fn scopeguard_release(
        occupied: &std::sync::atomic::AtomicBool,
    ) -> impl Drop + '_ {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        Release(occupied)
    }

    fn proxy_host_plane(
        client: std::os::unix::net::UnixStream,
        connect_host: fn() -> std::io::Result<GuestStream>,
        require_greeting: bool,
    ) -> std::io::Result<()> {
        match connect_host()? {
            GuestStream::Vsock(host) => crate::proxy::relay_host_plane(client, host, require_greeting),
        }
    }


    fn start_egress_proxy_relay() {
        if std::env::var("KRUN_GUEST_EGRESS_PROXY").as_deref() != Ok("1") {
            return;
        }
        let Ok(listener) = std::net::TcpListener::bind((
            std::net::Ipv4Addr::LOCALHOST,
            protocol::HOST_EGRESS_PROXY_PORT as u16,
        )) else {
            return;
        };
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                thread::spawn(move || {
                    let Ok(vsock) = connect_host_vsock(
                        protocol::HOST_EGRESS_PROXY_PORT,
                        "egress-proxy",
                    ) else {
                        return;
                    };
                    // connect_host_vsock sets 1s SO_RCVTIMEO/SO_SNDTIMEO for short RPCs;
                    // HTTP CONNECT tunnels need unbounded timeouts for TLS handshakes & large downloads.
                    let zero_tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
                    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                        unsafe {
                            let _ = libc::setsockopt(
                                vsock.as_raw_fd(),
                                libc::SOL_SOCKET,
                                opt,
                                (&raw const zero_tv).cast(),
                                std::mem::size_of_val(&zero_tv) as _,
                            );
                        }
                    }
                    let _ = client.set_nodelay(true);
                    let Ok(mut c_in) = client.try_clone() else {
                        return;
                    };
                    let mut c_out = client;
                    let Ok(mut v_out) = vsock.try_clone() else {
                        return;
                    };
                    let mut v_in = vsock;
                    let up = thread::spawn(move || {
                        let mut buf = [0u8; 64 * 1024];
                        loop {
                            match c_in.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if v_out.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        unsafe {
                            let _ = libc::shutdown(v_out.as_raw_fd(), libc::SHUT_WR);
                        }
                    });
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        match v_in.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if c_out.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = c_out.shutdown(std::net::Shutdown::Write);
                    let _ = up.join();
                });
            }
        });
    }

    fn start_ssh_agent_proxy() -> Result<()> {
        use std::os::unix::{fs::PermissionsExt, net::UnixListener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        std::fs::create_dir_all("/run/krun")?;
        std::fs::create_dir_all(protocol::GUEST_JOB_SSH_AGENT_DIR)?;
        std::fs::set_permissions(
            protocol::GUEST_JOB_SSH_AGENT_DIR,
            std::fs::Permissions::from_mode(0o755),
        )?;
        let _ = std::fs::remove_file(protocol::HOST_SSH_AGENT_SOCKET);
        let listener = UnixListener::bind(protocol::HOST_SSH_AGENT_SOCKET)?;
        // `/run/krun` is masked in isolated jobs; online jobs bind-mount this socket explicitly.
        std::fs::set_permissions(
            protocol::HOST_SSH_AGENT_SOCKET,
            std::fs::Permissions::from_mode(0o666),
        )?;
        let active = Arc::new(AtomicUsize::new(0));
        thread::Builder::new()
            .name("ssh-agent-proxy".into())
            .spawn(move || {
                for client in listener.incoming() {
                    let Ok(client) = client else {
                        break;
                    };
                    let mut cur = active.load(Ordering::Acquire);
                    let acquired = loop {
                        if cur >= 16 {
                            break false;
                        }
                        match active.compare_exchange_weak(
                            cur,
                            cur + 1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        ) {
                            Ok(_) => break true,
                            Err(next) => cur = next,
                        }
                    };
                    if !acquired {
                        continue;
                    }
                    let slot = active.clone();
                    let launched = thread::Builder::new()
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            if let Ok(vsock) = connect_host_vsock(
                                protocol::HOST_SSH_AGENT_PORT,
                                "ssh-agent",
                            ) {
                                // Clear connect_host_vsock's 1s RPC timeout so interactive host
                                // approval (e.g. hardware key / TouchID) does not time out early.
                                let zero_tv = libc::timeval {
                                    tv_sec: 0,
                                    tv_usec: 0,
                                };
                                for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
                                    unsafe {
                                        let _ = libc::setsockopt(
                                            vsock.as_raw_fd(),
                                            libc::SOL_SOCKET,
                                            opt,
                                            (&raw const zero_tv).cast(),
                                            std::mem::size_of_val(&zero_tv) as _,
                                        );
                                    }
                                }
                                if let (Ok(mut c_in), Ok(mut v_out)) =
                                    (client.try_clone(), vsock.try_clone())
                                {
                                    let mut c_out = client;
                                    let mut v_in = vsock;
                                    let up = thread::spawn(move || {
                                        let mut buf = [0u8; 32 * 1024];
                                        loop {
                                            match c_in.read(&mut buf) {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => {
                                                    if v_out.write_all(&buf[..n]).is_err() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        unsafe {
                                            let _ =
                                                libc::shutdown(v_out.as_raw_fd(), libc::SHUT_WR);
                                        }
                                    });
                                    let mut buf = [0u8; 32 * 1024];
                                    loop {
                                        match v_in.read(&mut buf) {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                if c_out.write_all(&buf[..n]).is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    let _ = c_out.shutdown(std::net::Shutdown::Write);
                                    let _ = up.join();
                                }
                            }
                            slot.fetch_sub(1, Ordering::AcqRel);
                        });
                    if launched.is_err() {
                        active.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })?;
        Ok(())
    }

    fn serve(mut stream: GuestStream) -> Result<()> {
        let (kind, bytes) = protocol::read_frame(&mut stream)?;
        if kind != protocol::REQUEST {
            bail!("expected guest request");
        }
        let request: Request = serde_json::from_slice(&bytes)?;
        request.validate()?;
        let argv = match request {
            Request::Exec { argv } => argv,
            Request::OpenCore { endpoint } => {
                ensure!(
                    std::env::var("KRUN_GUEST_CORE_COMMAND_PROXY").as_deref() == Ok("1"),
                    "Core channel is disabled"
                );
                let core: OwnedFd = match endpoint {
                    protocol::CoreEndpoint::Agent => {
                        std::os::unix::net::UnixStream::connect(protocol::CORE_AGENT_SOCKET)?.into()
                    }
                    protocol::CoreEndpoint::Broker => {
                        std::os::unix::net::UnixStream::connect(protocol::CORE_BROKER_SOCKET)?.into()
                    }
                    protocol::CoreEndpoint::Relay => std::net::TcpStream::connect((
                        std::net::Ipv4Addr::LOCALHOST,
                        protocol::CORE_RELAY_LOOPBACK_PORT,
                    ))?
                    .into(),
                };
                return relay_core_over_command_channel(stream, File::from(core));
            }
            Request::SetClock { unix_ms } => {
                let time = libc::timespec {
                    tv_sec: (unix_ms / 1000).try_into()?,
                    tv_nsec: ((unix_ms % 1000) * 1_000_000).try_into()?,
                };
                if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const time) } != 0 {
                    return Err(std::io::Error::last_os_error()).context("set guest wall clock");
                }
                protocol::write_frame(&mut stream, protocol::EXIT, &0_i32.to_be_bytes())?;
                return Ok(());
            }
            Request::OpenReverseTunnel { guest_port } => {
                let tcp = crate::broker::linux_broker::connect_guest_loopback_port(
                    guest_port,
                    Duration::from_secs(3),
                )?;
                let _ = tcp.set_nodelay(true);
                let fd: OwnedFd = tcp.into();
                return relay_core_over_command_channel(stream, File::from(fd));
            }
            Request::OpenBroker { sync_epoch_ms } => {
                if let Some(unix_ms) = sync_epoch_ms {
                    let time = libc::timespec {
                        tv_sec: (unix_ms / 1000).try_into()?,
                        tv_nsec: ((unix_ms % 1000) * 1_000_000).try_into()?,
                    };
                    let _ = unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const time) };
                }
                protocol::write_frame(&mut stream, protocol::EXIT, &0_i32.to_be_bytes())?;
                let writer = stream.try_clone()?;
                return crate::broker::linux_broker::serve_broker_io(stream, writer);
            }
            Request::Ping | Request::Sync => {
                if matches!(request, Request::Sync) {
                    // Finish guest filesystem writes before the native worker is reaped.
                    unsafe { libc::sync() };
                }
                protocol::write_frame(&mut stream, protocol::EXIT, &0_i32.to_be_bytes())?;
                return Ok(());
            }
        };
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if std::env::var("KRUN_GUEST_SSH_AGENT").as_deref() == Ok("1")
            && std::path::Path::new(protocol::HOST_SSH_AGENT_SOCKET).exists()
        {
            cmd.env("SSH_AUTH_SOCK", protocol::HOST_SSH_AGENT_SOCKET);
        }
        let mut child = match cmd.spawn()
        {
            Ok(child) => child,
            Err(err) => {
                protocol::write_frame(&mut stream, protocol::STDERR, err.to_string().as_bytes())?;
                protocol::write_frame(&mut stream, protocol::EXIT, &127_i32.to_be_bytes())?;
                return Ok(());
            }
        };
        let pid = child.id() as i32;
        let command_group = Arc::new(Mutex::new(Some(pid)));
        let input_group = command_group.clone();
        let output = Arc::new(Mutex::new(stream.try_clone()?));
        let mut stdin = child.stdin.take();
        let mut input = stream.try_clone()?;
        let input_join = thread::spawn(move || {
            loop {
                match protocol::read_frame(&mut input) {
                    Ok((protocol::INPUT, bytes)) if stdin.is_some() => {
                        if stdin.as_mut().unwrap().write_all(&bytes).is_err() {
                            stdin.take();
                        }
                    }
                    Ok((protocol::INPUT_EOF, bytes)) if bytes.is_empty() => {
                        stdin.take();
                    }
                    _ => break,
                }
            }
            // A dropped host exec owns cancellation of its entire command group.
            kill_group(&input_group);
        });
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let out_join = relay(
            stdout,
            protocol::OUTPUT,
            output.clone(),
            command_group.clone(),
        );
        let err_join = relay(
            stderr,
            protocol::STDERR,
            output.clone(),
            command_group.clone(),
        );
        // Keep the exited leader unreaped until descendants are killed and cancellation retires.
        // This prevents a concurrent relay from signaling a recycled process-group ID.
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        loop {
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as _,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if result == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error.into());
            }
        }
        let status = {
            let mut group = command_group.lock().unwrap();
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            *group = None;
            child.wait()?
        };
        let out_result = out_join.join();
        let err_result = err_join.join();
        use std::os::unix::process::ExitStatusExt;
        let code = status.code().unwrap_or(128 + status.signal().unwrap_or(9));
        let result = protocol::write_frame(
            &mut *output.lock().unwrap(),
            protocol::EXIT,
            &code.to_be_bytes(),
        );
        // Unblock the input reader before joining, even when the host left stdin open.
        stream.shutdown_both();
        input_join
            .join()
            .map_err(|_| anyhow::anyhow!("guest stdin relay panicked"))?;
        out_result.map_err(|_| anyhow::anyhow!("guest stdout relay panicked"))??;
        err_result.map_err(|_| anyhow::anyhow!("guest stderr relay panicked"))??;
        result?;
        Ok(())
    }

    fn relay_core_over_command_channel(mut host: GuestStream, core: File) -> Result<()> {
        use std::os::fd::AsRawFd;

        protocol::write_frame(&mut host, protocol::EXIT, &0_i32.to_be_bytes())?;
        let host_fd = match &host {
            GuestStream::Vsock(f) => f.as_raw_fd(),
        };
        let core_fd = core.as_raw_fd();
        let set_nonblock = |fd: libc::c_int| -> io::Result<()> {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        };
        set_nonblock(host_fd)?;
        set_nonblock(core_fd)?;

        // 64 KiB stays inside L1/L2 cache and musl mallocng slab (zero mmap/munmap TLB shootdowns).
        const BUF_CAP: usize = 64 * 1024;
        const QUOTA: u64 = 256 * 1024 * 1024;
        let mut h2c = vec![0u8; BUF_CAP];
        let mut h2c_off = 0usize;
        let mut h2c_len = 0usize;
        let mut c2h = vec![0u8; BUF_CAP];
        let mut c2h_off = 0usize;
        let mut c2h_len = 0usize;
        let mut host_eof = false;
        let mut core_eof = false;
        let mut h2c_rem = QUOTA;
        let mut c2h_rem = QUOTA;

        let try_read = |fd: libc::c_int, buf: &mut [u8], len: &mut usize, rem: &mut u64| -> io::Result<bool> {
            let space = buf.len() - *len;
            if space == 0 {
                return Ok(false);
            }
            let rc = unsafe { libc::read(fd, buf[*len..].as_mut_ptr().cast(), space) };
            if rc > 0 {
                let n = rc as usize;
                *rem = rem
                    .checked_sub(n as u64)
                    .ok_or_else(|| io::Error::other("host channel byte quota exceeded"))?;
                *len += n;
                Ok(false)
            } else if rc == 0 {
                Ok(true)
            } else {
                let err = io::Error::last_os_error();
                if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                    Ok(false)
                } else {
                    Err(err)
                }
            }
        };
        let try_write = |fd: libc::c_int, buf: &[u8], off: &mut usize, len: &mut usize| -> io::Result<()> {
            while *off < *len {
                let rc = unsafe {
                    libc::write(fd, buf[*off..*len].as_ptr().cast(), *len - *off)
                };
                if rc > 0 {
                    *off += rc as usize;
                } else if rc == 0 {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short relay write"));
                } else {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    return Err(err);
                }
            }
            if *off == *len {
                *off = 0;
                *len = 0;
            }
            Ok(())
        };

        // Single-thread non-blocking full-duplex pump: zero extra thread spawn and zero
        // SO_RCVTIMEO shutdown tail stall on concurrent reverse preview connections.
        loop {
            if !host_eof && h2c_len < h2c.len() {
                if try_read(host_fd, &mut h2c, &mut h2c_len, &mut h2c_rem)? {
                    host_eof = true;
                }
            }
            if h2c_off < h2c_len {
                if try_write(core_fd, &h2c, &mut h2c_off, &mut h2c_len).is_err() {
                    host_eof = true;
                    h2c_off = 0;
                    h2c_len = 0;
                }
            }
            if host_eof && h2c_off == h2c_len {
                unsafe { libc::shutdown(core_fd, libc::SHUT_WR) };
            }

            if !core_eof && c2h_len < c2h.len() {
                if try_read(core_fd, &mut c2h, &mut c2h_len, &mut c2h_rem)? {
                    core_eof = true;
                }
            }
            if c2h_off < c2h_len {
                try_write(host_fd, &c2h, &mut c2h_off, &mut c2h_len)?;
            }
            // Server finished response and all bytes flushed to host: wait briefly (up to 15ms)
            // for host peer close BEFORE sending SHUT_WR, because upstream libkrun calls
            // `shutdown(fd, Write)` immediately upon receiving VSOCK_OP_SHUTDOWN even while
            // its host `txq` still holds buffered tail bytes under small Windows `afunix.sys`
            // socket buffers. Content-Length clients close in <1ms once all bytes arrive;
            // close-delimited clients receive SHUT_WR after 15ms once `txq` has drained.
            if core_eof && c2h_off == c2h_len {
                let wait_host_close = |timeout_ms: u64| -> bool {
                    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
                    let mut drain_buf = [0u8; 256];
                    loop {
                        let rem_ms = deadline
                            .saturating_duration_since(std::time::Instant::now())
                            .as_millis()
                            .min(timeout_ms as u128) as libc::c_int;
                        if rem_ms <= 0 {
                            return false;
                        }
                        let mut pfd = libc::pollfd {
                            fd: host_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let prc = unsafe { libc::poll(&raw mut pfd, 1, rem_ms) };
                        if prc < 0 {
                            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                                continue;
                            }
                            return true;
                        }
                        if prc == 0 {
                            return false;
                        }
                        if (pfd.revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                            return true;
                        }
                        if (pfd.revents & libc::POLLIN) != 0 {
                            let r = unsafe {
                                libc::read(host_fd, drain_buf.as_mut_ptr().cast(), drain_buf.len())
                            };
                            if r <= 0 {
                                return true;
                            }
                        } else if (pfd.revents & libc::POLLHUP) != 0 {
                            return true;
                        }
                    }
                };
                if !host_eof && !wait_host_close(15) {
                    unsafe { libc::shutdown(host_fd, libc::SHUT_WR) };
                    let _ = wait_host_close(200);
                } else {
                    unsafe { libc::shutdown(host_fd, libc::SHUT_WR) };
                }
                break;
            }

            let mut host_ev: libc::c_short = 0;
            if !host_eof && h2c_len < h2c.len() {
                host_ev |= libc::POLLIN;
            }
            if c2h_off < c2h_len {
                host_ev |= libc::POLLOUT;
            }
            let mut core_ev: libc::c_short = 0;
            if !core_eof && c2h_len < c2h.len() {
                core_ev |= libc::POLLIN;
            }
            if h2c_off < h2c_len {
                core_ev |= libc::POLLOUT;
            }
            let mut pfds = [
                libc::pollfd {
                    fd: if host_ev != 0 { host_fd } else { -1 },
                    events: host_ev,
                    revents: 0,
                },
                libc::pollfd {
                    fd: if core_ev != 0 { core_fd } else { -1 },
                    events: core_ev,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 30_000) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.into());
            }
            if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                break;
            }
            // Never mark EOF on POLLHUP alone: when `c2h`/`h2c` is full, `POLLIN` is not
            // armed so `poll()` reports `POLLHUP` while unread tail bytes still sit in the
            // kernel RX buffer. Always let `read() == 0` drain the socket to true EOF.
            if (pfds[1].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 && c2h_len == c2h_off {
                core_eof = true;
            }
        }
        host.shutdown_both();
        unsafe { libc::shutdown(core_fd, libc::SHUT_RDWR) };
        Ok(())
    }

    fn relay(
        mut source: impl Read + Send + 'static,
        kind: u8,
        output: Arc<Mutex<GuestStream>>,
        command_group: Arc<Mutex<Option<i32>>>,
    ) -> thread::JoinHandle<Result<()>> {
        thread::spawn(move || {
            let mut buffer = [0; 16 * 1024];
            loop {
                let size = source.read(&mut buffer)?;
                if size == 0 {
                    return Ok(());
                }
                if let Err(err) =
                    protocol::write_frame(&mut *output.lock().unwrap(), kind, &buffer[..size])
                {
                    kill_group(&command_group);
                    return Err(err.into());
                }
            }
        })
    }

    fn kill_group(command_group: &Mutex<Option<i32>>) {
        if let Some(pid) = *command_group.lock().unwrap() {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
mod proxy {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    pub(super) fn relay_host_plane(
        client: UnixStream,
        host: File,
        require_greeting: bool,
    ) -> io::Result<()> {
        client.set_read_timeout(Some(Duration::from_secs(1)))?;
        client.set_write_timeout(Some(Duration::from_secs(1)))?;
        let mut input = client.try_clone()?;
        let mut target = host.try_clone()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let input_stopped = stopped.clone();
        let deadline = Instant::now() + Duration::from_secs(24 * 3600); // Match host 24h turn budget
        let upstream = thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let result = copy_channel(&mut input, &mut target, &input_stopped, deadline, false);
                if result.is_ok() {
                    // Preserve HTTP half-close: propagate client FIN to host without aborting
                    // the response stream (host -> client).
                    unsafe {
                        libc::shutdown(target.as_raw_fd(), libc::SHUT_WR);
                    }
                } else {
                    input_stopped.store(true, Ordering::Release);
                    unsafe {
                        libc::shutdown(input.as_raw_fd(), libc::SHUT_RDWR);
                        libc::shutdown(target.as_raw_fd(), libc::SHUT_RDWR);
                    }
                }
                result
            })?;
        let result = copy_channel(&mut &host, &mut &client, &stopped, deadline, require_greeting);
        stopped.store(true, Ordering::Release);
        unsafe {
            libc::shutdown(client.as_raw_fd(), libc::SHUT_RDWR);
            libc::shutdown(host.as_raw_fd(), libc::SHUT_RDWR);
        }
        let uploaded = upstream
            .join()
            .map_err(|_| io::Error::other("host channel relay failed"))?;
        result.and(uploaded)
    }

    pub(super) fn write_all_checked(
        target: &mut impl Write,
        mut bytes: &[u8],
        stopped: &AtomicBool,
        deadline: Instant,
    ) -> io::Result<()> {
        while !bytes.is_empty() {
            if stopped.load(Ordering::Acquire) || Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "host channel closed or expired",
                ));
            }
            match target.write(bytes) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write whole buffer",
                    ));
                }
                Ok(written) => {
                    bytes = &bytes[written..];
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn copy_channel(
        source: &mut impl Read,
        target: &mut impl Write,
        stopped: &AtomicBool,
        deadline: Instant,
        require_greeting: bool,
    ) -> io::Result<()> {
        let mut remaining = 256_u64 * 1024 * 1024;
        let mut buffer = vec![0u8; 128 * 1024];
        let greeting_deadline = Instant::now() + Duration::from_secs(3);
        while !stopped.load(Ordering::Acquire) && Instant::now() < deadline {
            if require_greeting
                && remaining == 256_u64 * 1024 * 1024
                && Instant::now() >= greeting_deadline
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "host tools greeting deadline",
                ));
            }
            let count = match source.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(count) => count,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            remaining = remaining
                .checked_sub(count as u64)
                .ok_or_else(|| io::Error::other("host channel byte quota exceeded"))?;
            write_all_checked(target, &buffer[..count], stopped, deadline)?;
        }
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "host channel closed or expired",
        ))
    }
}

#[cfg(all(unix, test))]
mod tests {
    use super::proxy::{copy_channel, relay_host_plane, write_all_checked};
    use std::collections::VecDeque;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    enum WriteStep {
        Err(io::ErrorKind),
        Partial(usize),
    }

    struct FlakyWriter {
        steps: VecDeque<WriteStep>,
        written: Vec<u8>,
    }

    impl FlakyWriter {
        fn new(steps: Vec<WriteStep>) -> Self {
            Self {
                steps: steps.into(),
                written: Vec::new(),
            }
        }
    }

    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                Some(WriteStep::Err(kind)) => Err(io::Error::new(kind, "transient write stall")),
                Some(WriteStep::Partial(max)) => {
                    let count = buf.len().min(max);
                    self.written.extend_from_slice(&buf[..count]);
                    Ok(count)
                }
                None => {
                    self.written.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn copy_channel_without_greeting_allows_slow_first_byte_over_3s() {
        let (mut reader, mut writer) = UnixStream::pair().expect("unix pair");
        reader
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("set_read_timeout");
        let payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(3250));
            writer.write_all(payload).expect("write payload");
            drop(writer);
        });
        let stopped = AtomicBool::new(false);
        let mut out = Vec::new();
        let started = Instant::now();
        let result = copy_channel(
            &mut reader,
            &mut out,
            &stopped,
            Instant::now() + Duration::from_secs(15),
            false,
        );
        let elapsed = started.elapsed();
        sender.join().expect("sender thread");
        assert!(result.is_ok(), "expected Ok(()), got {result:?}");
        assert_eq!(out, payload);
        assert!(
            elapsed >= Duration::from_millis(3200),
            "expected >3.2s delay before first byte, got {elapsed:?}"
        );
    }

    #[test]
    fn copy_channel_with_greeting_enforces_3s_timeout() {
        let (mut reader, _peer) = UnixStream::pair().expect("unix pair");
        reader
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("set_read_timeout");
        let stopped = AtomicBool::new(false);
        let mut out = Vec::new();
        let started = Instant::now();
        let err = copy_channel(
            &mut reader,
            &mut out,
            &stopped,
            Instant::now() + Duration::from_secs(15),
            true,
        )
        .expect_err("expected greeting timeout");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            err.to_string().contains("host tools greeting deadline"),
            "unexpected error message: {err}"
        );
        assert!(
            elapsed >= Duration::from_millis(2900) && elapsed < Duration::from_secs(5),
            "expected ~3s timeout, got {elapsed:?}"
        );
    }

    #[test]
    fn write_all_checked_retries_transient_errors_and_copy_channel_uses_it() {
        let stopped = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut writer = FlakyWriter::new(vec![
            WriteStep::Err(io::ErrorKind::Interrupted),
            WriteStep::Err(io::ErrorKind::WouldBlock),
            WriteStep::Err(io::ErrorKind::TimedOut),
            WriteStep::Partial(4),
            WriteStep::Err(io::ErrorKind::TimedOut),
            WriteStep::Err(io::ErrorKind::WouldBlock),
            WriteStep::Partial(5),
        ]);
        let payload = b"0123456789abcdef";
        write_all_checked(&mut writer, payload, &stopped, deadline).expect("retry write");
        assert_eq!(writer.written, payload);

        // Verify copy_channel itself survives transient write timeouts via write_all_checked.
        let mut copy_writer = FlakyWriter::new(vec![
            WriteStep::Err(io::ErrorKind::TimedOut),
            WriteStep::Partial(3),
            WriteStep::Err(io::ErrorKind::WouldBlock),
        ]);
        let mut source = io::Cursor::new(payload.as_slice());
        copy_channel(&mut source, &mut copy_writer, &stopped, deadline, false)
            .expect("copy_channel with flaky writer");
        assert_eq!(copy_writer.written, payload);

        // Verify stopped flag aborts blocked writes cleanly.
        stopped.store(true, Ordering::Release);
        let mut stopped_writer = FlakyWriter::new(vec![WriteStep::Err(io::ErrorKind::TimedOut)]);
        let err = write_all_checked(&mut stopped_writer, payload, &stopped, deadline)
            .expect_err("stopped must abort");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);

        // Verify expired deadline aborts writes cleanly.
        stopped.store(false, Ordering::Release);
        let expired = Instant::now() - Duration::from_millis(1);
        let mut expired_writer = FlakyWriter::new(vec![]);
        let err = write_all_checked(&mut expired_writer, payload, &stopped, expired)
            .expect_err("expired deadline must abort");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[test]
    fn relay_host_plane_preserves_http_half_close_and_slow_response() {
        let (mut client_app, proxy_client) = UnixStream::pair().expect("client pair");
        let (proxy_host_unix, mut host_app) = UnixStream::pair().expect("host pair");
        proxy_host_unix
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("host read timeout");
        proxy_host_unix
            .set_write_timeout(Some(Duration::from_secs(1)))
            .expect("host write timeout");
        let proxy_host = File::from(OwnedFd::from(proxy_host_unix));

        let relay = thread::spawn(move || relay_host_plane(proxy_client, proxy_host, false));

        let request = b"POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\nping";
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";

        let host_thread = thread::spawn(move || {
            let mut got_req = Vec::new();
            // read_to_end only finishes when upstream propagates SHUT_WR on clean client EOF.
            host_app
                .read_to_end(&mut got_req)
                .expect("host read_to_end");
            assert_eq!(got_req, request);
            // Simulate slow web_search / LLM response > 3.0s before first response byte.
            thread::sleep(Duration::from_millis(3250));
            host_app.write_all(response).expect("host write response");
            drop(host_app);
        });

        client_app.write_all(request).expect("client write request");
        client_app
            .shutdown(Shutdown::Write)
            .expect("client half-close SHUT_WR");

        let mut got_resp = Vec::new();
        client_app
            .read_to_end(&mut got_resp)
            .expect("client read response");
        assert_eq!(got_resp, response);

        host_thread.join().expect("host thread");
        let relay_res = relay.join().expect("relay thread");
        assert!(relay_res.is_ok(), "relay returned error: {relay_res:?}");
    }

    #[test]
    fn relay_host_plane_with_greeting_enforces_3s_timeout() {
        let (_client_app, proxy_client) = UnixStream::pair().expect("client pair");
        let (proxy_host_unix, _host_app) = UnixStream::pair().expect("host pair");
        proxy_host_unix
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("host read timeout");
        proxy_host_unix
            .set_write_timeout(Some(Duration::from_secs(1)))
            .expect("host write timeout");
        let proxy_host = File::from(OwnedFd::from(proxy_host_unix));

        let started = Instant::now();
        let err = relay_host_plane(proxy_client, proxy_host, true)
            .expect_err("host tools proxy must fail closed after 3s greeting deadline");
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("host tools greeting deadline"));
        assert!(
            elapsed >= Duration::from_millis(2900) && elapsed < Duration::from_secs(6),
            "expected ~3s timeout, got {elapsed:?}"
        );
    }

    #[test]
    fn relay_host_plane_upstream_error_aborts_downstream() {
        let (mut client_app, proxy_client) = UnixStream::pair().expect("client pair");
        let (proxy_host_unix, host_app) = UnixStream::pair().expect("host pair");
        proxy_host_unix
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("host read timeout");
        proxy_host_unix
            .set_write_timeout(Some(Duration::from_secs(1)))
            .expect("host write timeout");
        // Shut down proxy_host's write half so upstream write gets immediate BrokenPipe (POSIX on
        // both macOS and Linux), while proxy_host's read half & host_app remain open.
        proxy_host_unix
            .shutdown(Shutdown::Write)
            .expect("proxy_host shutdown write");
        let proxy_host = File::from(OwnedFd::from(proxy_host_unix));

        let relay = thread::spawn(move || relay_host_plane(proxy_client, proxy_host, false));
        client_app
            .write_all(b"trigger upstream broken pipe")
            .expect("client write");

        let started = Instant::now();
        let res = relay.join().expect("relay thread");
        let elapsed = started.elapsed();
        drop(host_app);
        assert!(
            res.is_err(),
            "expected upstream write error to abort relay, got {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "expected upstream error to abort downstream promptly, got {elapsed:?}"
        );
    }
}
