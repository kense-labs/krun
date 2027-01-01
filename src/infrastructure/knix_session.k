namespace krun_knix;

import std;
import channel;
import os;
import src.domain.oci;
import src.domain.cri;
import src.domain.snapshot;
import src.infrastructure.posix;
import src.infrastructure.image_tree;
import src.infrastructure.oci_store;
import src.infrastructure.cri_store;
import src.infrastructure.cri_net;
import src.infrastructure.network_probe;

fn parse_dec_i32(s: const u8[:]) -> i32, bool {
    if s.len == 0 { return 0, false; }
    var neg = false;
    var i: i64 = 0;
    if s[0] == 45 { neg = true; i = 1; }
    if i >= s.len { return 0, false; }
    var v: i64 = 0;
    var digits: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == 10 || c == 13 || c == 32 { break; }
        if c < 48 || c > 57 { return 0, false; }
        v = v * 10 + (c - 48);
        if v > 2147483647 { return 0, false; }
        digits += 1;
        i += 1;
    }
    if digits == 0 { return 0, false; }
    return if neg { -(v as i32) } else { v as i32 }, true;
}

// Resolve symbolic or numeric OCI/CRI User spec against container `<rootfs>/etc/passwd`.
fn resolve_user_in_rootfs(rootfs_dir: const u8[:], user_spec: const u8[:], uid_out: i32&, gid_out: i32&) {
    uid_out = -1;
    gid_out = -1;
    if user_spec.len == 0 { return; }
    if krun_oci::parse_numeric_user(user_spec, uid_out, gid_out) { return; }

    var colon: i64 = -1;
    for i in user_spec.len { if user_spec[i] == 58 { colon = i; break; } }
    let uname = if colon >= 0 { user_spec[..colon] } else { user_spec };
    if uname == "root" { uid_out = 0; gid_out = 0; return; }

    var canonical_root: u8[>..] = [];
    if !realpath(rootfs_dir, canonical_root) || canonical_root.len < 2 { return; }
    var pfile: u8[>..] = [];
    krun_posix::join_path(canonical_root[..], "etc/passwd", pfile);
    var pfile_real: u8[>..] = [];
    if !realpath(pfile[..], pfile_real) || pfile_real.len <= canonical_root.len ||
       pfile_real[..canonical_root.len] != canonical_root[..] || (pfile_real[canonical_root.len] != 47 && !(krun_posix::is_windows() && pfile_real[canonical_root.len] == 92)) {
        return;
    }
    var raw: u8[>..] = [];
    if !os::read_file(pfile_real[..], raw) { return; }

    var pos: i64 = 0;
    while pos < raw.len {
        var nl = pos;
        while nl < raw.len && raw[nl] != 10 { nl += 1; }
        let line = raw[pos..nl];
        pos = nl + 1;
        // Format: name:x:uid:gid:...
        var c0: i64 = -1; var c1: i64 = -1; var c2: i64 = -1; var c3: i64 = -1;
        for i in line.len {
            if line[i] == 58 {
                if c0 < 0 { c0 = i; }
                else if c1 < 0 { c1 = i; }
                else if c2 < 0 { c2 = i; }
                else if c3 < 0 { c3 = i; break; }
            }
        }
        if c0 > 0 && c1 > c0 && c2 > c1 && c3 > c2 && line[..c0] == uname {
            let u, uok = parse_dec_i32(line[(c1 + 1)..c2]);
            let g, gok = parse_dec_i32(line[(c2 + 1)..c3]);
            if uok { uid_out = u; }
            if gok { gid_out = g; }
            return;
        }
    }
}

fn container_base_dir(state_dir: const u8[:], cid: const u8[:], out: u8[>..]&) {
    krun_posix::join_path(state_dir, str("containers/", cid), out);
}

struct SnapshotLink {
    dev: u64 = 0,
    ino: u64 = 0,
    dst: u8[..1023] = "",
}

fn snapshot_impl(image: const u8[:], root: const u8[:], thin: bool, readonly_rootfs: bool, hardlink_base: const u8[:] = "") -> bool {
    var queue: u8[>..] = [];
    var links: SnapshotLink[>..] = [];
    queue.push(0);
    var cursor: i64 = 0;
    while cursor < queue.len {
        var next = cursor;
        while next < queue.len && queue[next] != 0 { next += 1; }
        let rel = queue[cursor..next];
        let is_top = rel.len == 0;
        let src = str(image, rel);
        let dst = str(root, rel);
        cursor = next + 1;
        if !os::make_dir_all(dst[..]) { return false; }
        var names: u8[>..] = [];
        if !os::list_dir(src[..], names) { return false; }
        var pos: i64 = 0;
        while pos < names.len {
            var end = pos;
            while end < names.len && names[end] != 10 { end += 1; }
            let name = names[pos..end];
            pos = end + 1;
            if name.len == 0 || name == "." || name == ".." { continue; }
            if thin && is_top {
                if name == "sys" || name == "proc" || name == "dev" { continue; }
                if name != "etc" && (readonly_rootfs || krun_oci::immutable_code_dir(name)) { continue; }
            }
            let from = str(src, "/", name);
            let to = str(dst, "/", name);
            var target: u8[>..] = [];
            if krun_posix::read_link_target(from[..], target) {
                if !krun_oci::is_symlink_within_rootfs(from[image.len+1..],target[..]) { return false; }
                // An absolute image link is rooted at the guest snapshot.
                var link: u8[>..] = [];
                krun_image_tree::project_link(src[image.len..],target[..],link);
                if !krun_posix::symlink_path(link[..], to[..]) { return false; }
            } else if os::is_dir(from[..]) {
                queue.append(from[image.len..]); queue.push(0);
            } else {
                // Non-regular files (FIFOs, devices, sockets) are rejected fail-closed inside krun_copy_file_cow via lstat/fstat S_ISREG.
                if thin && is_top && readonly_rootfs { continue; }
                var linked = false;
                var dev: u64 = 0; var ino: u64 = 0;
                let multi = krun_posix::file_nlink(from[..]) > 1 && krun_posix::file_dev_ino(from[..], dev, ino);
                if multi {
                    for li in links.len {
                        if links[li].dev == dev && links[li].ino == ino {
                            if !krun_posix::link_path(links[li].dst[..], to[..]) { return false; }
                            linked = true;
                            break;
                        }
                    }
                }
                if !linked && thin && readonly_rootfs && hardlink_base.len > 0 {
                    let rv_from = str(hardlink_base, from[image.len..]);
                    if krun_posix::link_path(rv_from[..], to[..]) {
                        linked = true;
                    }
                }
                if !linked {
                    let mode = (stat_mode(from[..], false) & 511) as u32;
                    if !krun_posix::copy_file_cow(from[..], to[..], mode) { return false; }
                    if multi && to.len <= 1023 {
                        links.push(SnapshotLink { dev: dev, ino: ino, dst: to[..] });
                    }
                }
            }
        }
    }
    return true;
}

fn snapshot(image: const u8[:], root: const u8[:]) -> bool {
    return snapshot_impl(image, root, false, false);
}

fn ensure_ro_view(image: const u8[:], ro_view: const u8[:], expected_tree_sha256: const u8[:] = "") -> bool {
    let stamp = str(ro_view, ".sha256");
    if os::is_dir(ro_view) {
        if expected_tree_sha256.len == 0 { return true; }
        var cur: u8[>..] = [];
        if os::read_file(stamp[..], cur) && cur[..] == expected_tree_sha256 { return true; }
        if krun_image_tree::matches(ro_view, false, expected_tree_sha256) {
            let _ = os::write_file_atomic(stamp[..], expected_tree_sha256);
            return true;
        }
        return false;
    }
    var rv_parent: u8[>..] = [];
    krun_posix::parent_dir(ro_view, rv_parent);
    if rv_parent.len > 0 && !os::make_dir_all(rv_parent[..]) { return false; }
    let tmp = str(ro_view, ".tmp.", getpid(), ".", clock_ns());
    if !snapshot_impl(image, tmp[..], false, false) {
        let _ = os::remove_dir_all(tmp[..]);
        return false;
    }
    if expected_tree_sha256.len > 0 && !krun_image_tree::matches(tmp[..], false, expected_tree_sha256) {
        let _ = os::remove_dir_all(tmp[..]);
        return false;
    }
    if !os::rename_file(tmp[..], ro_view) {
        let _ = os::remove_dir_all(tmp[..]);
        if !os::is_dir(ro_view) { return false; }
    }
    if expected_tree_sha256.len > 0 {
        let _ = os::write_file_atomic(stamp[..], expected_tree_sha256);
    }
    return true;
}

fn snapshot_thin(image: const u8[:], ro_view: const u8[:], root: const u8[:],
                 readonly_rootfs: bool, expected_tree_sha256: const u8[:] = "") -> bool {
    if !ensure_ro_view(image, ro_view, expected_tree_sha256) { return false; }
    if !snapshot_impl(image, root, true, readonly_rootfs, if readonly_rootfs { ro_view } else { "" }) { return false; }
    var base: u8[>..] = [];
    krun_posix::parent_dir(root, base);
    return os::write_file_atomic(str(base[..], "/ro-view"), ro_view);
}

fn read_ro_view_for(root: const u8[:], rv_out: u8[>..]&) -> bool {
    rv_out.clear();
    var base: u8[>..] = [];
    krun_posix::parent_dir(root, base);
    if base.len == 0 { return false; }
    if !os::read_file(str(base[..], "/ro-view"), rv_out) || rv_out.len == 0 {
        rv_out.clear();
        return false;
    }
    while rv_out.len > 0 && (rv_out[rv_out.len - 1] == 10 || rv_out[rv_out.len - 1] == 13) {
        rv_out.resize(rv_out.len - 1, 0);
    }
    return rv_out.len > 0 && os::is_dir(rv_out[..]);
}

fn cleanup_snapshot(state: const u8[:], id: const u8[:]) -> bool {
    var dir: u8[>..] = [];
    container_base_dir(state, id, dir);
    return !os::is_dir(dir[..]) || os::remove_dir_all(dir[..]);
}

fn arg(flat: u8[>..]&, v: const u8[:]) {
    flat.append(v); flat.push(0);
}

fn resolve_entry_in_dir(root: const u8[:], guest: const u8[:], out: u8[>..]&, hdr_out: u8[>..]&) -> i32 {
    // Returns: 1 = ELF64, 2 = Shebang (#!) script, 0 = invalid/missing
    var canonical: u8[>..] = [];
    if !realpath(root, canonical) || canonical.len < 2 { return 0; }
    let path = str(canonical[..], "/", guest);
    out.clear();
    hdr_out.clear();
    if !realpath(path[..], out) || out.len <= canonical.len || (out[canonical.len] != 47 && !(krun_posix::is_windows() && out[canonical.len] == 92)) ||
       out[..canonical.len] != canonical[..] || !os::file_exists(out[..]) { return 0; }
    let fd = os_reader::open(out[..]);
    if fd == 0 { return 0; }
    defer os_reader::close(fd);
    let n = os_reader::read(fd, hdr_out, 256);
    if n >= 64 && hdr_out[0] == 127 && hdr_out[1..4] == "ELF" && hdr_out[4] == 2 { return 1; }
    if n >= 4 && hdr_out[0] == 35 && hdr_out[1] == 33 { return 2; }
    return 0;
}

fn resolve_entry_file(root: const u8[:], guest: const u8[:], out: u8[>..]&, hdr_out: u8[>..]&) -> i32 {
    let k1 = resolve_entry_in_dir(root, guest, out, hdr_out);
    if k1 != 0 { return k1; }
    var rv: u8[>..] = [];
    if read_ro_view_for(root, rv) {
        return resolve_entry_in_dir(rv[..], guest, out, hdr_out);
    }
    return 0;
}

fn resolve_entry(root: const u8[:], guest: const u8[:], out: u8[>..]&) -> bool {
    var hdr: u8[>..] = [];
    return resolve_entry_file(root, guest, out, hdr) == 1;
}

fn find_entry_in_path(root: const u8[:], env_nul: const u8[:], prog: const u8[:],
                      resolved: u8[>..]&, guest_out: u8[>..]&, hdr_out: u8[>..]&) -> i32 {
    guest_out.clear();
    if prog.len == 0 { return 0; }
    if prog[0] == 47 {
        guest_out.append(prog);
        return resolve_entry_file(root, prog, resolved, hdr_out);
    }
    var dirs: u8[>..] = [];
    var p: i64 = 0;
    while p < env_nul.len {
        var e = p;
        while e < env_nul.len && env_nul[e] != 0 { e += 1; }
        if e - p >= 5 && env_nul[p..p+5] == "PATH=" { dirs.append(env_nul[p+5..e]); break; }
        p = e + 1;
    }
    if dirs.len == 0 { dirs.append("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"); }
    p = 0;
    while p < dirs.len {
        var e = p;
        while e < dirs.len && dirs[e] != 58 { e += 1; }
        if e > p && dirs[p] == 47 {
            let cand = str(dirs[p..e], "/", prog);
            let kind = resolve_entry_file(root, cand[..], resolved, hdr_out);
            if kind != 0 {
                guest_out.append(cand[..]);
                return kind;
            }
        }
        p = e + 1;
    }
    return 0;
}

fn bind_targets_guest_dir(binds_nul: const u8[:], guest_path: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < binds_nul.len {
        var e = p; var a: i64 = -1; var b: i64 = -1;
        while e < binds_nul.len && binds_nul[e] != 0 {
            if binds_nul[e] == 9 { if a < 0 { a = e; } else { b = e; } }
            e += 1;
        }
        if a > p && b > a + 1 && b + 2 == e && binds_nul[(a + 1)..b] == guest_path && os::is_dir(binds_nul[p..a]) {
            return true;
        }
        p = e + 1;
    }
    return false;
}

fn append_net_and_mounts(c: const krun_cri_store::ContainerRecord&, root: const u8[:],
                         flat: u8[>..]&, err: u8[>..]&, supervised: bool) -> bool {
    // Zero-trust egress policy annotations from SandboxTemplate/Pod annotations (default: isolated Pod net).
    var net_mode: u8[>..] = [];
    var hn_mode: u8[>..] = [];
    if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/net-mode", net_mode) &&
       (net_mode[..] == "offline" || net_mode[..] == "loopback" || net_mode[..] == "online") {
        arg(flat, "--net"); arg(flat, net_mode[..]);
    } else if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/host-network", hn_mode) &&
              hn_mode[..] == "true" {
        arg(flat, "--net"); arg(flat, str("hostpod:", c.route[..]));
    } else {
        arg(flat, "--net"); arg(flat, str("pod:", c.route[..]));
    }
    var bp: u8[>..] = [];
    if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/block-private", bp) &&
       (bp[..] == "true" || bp[..] == "1") {
        arg(flat, "--block-private");
    }
    var allow_d: u8[>..] = [];
    if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/egress-allow-domains", allow_d) && allow_d.len > 0 {
        arg(flat, "--egress-allow-domains"); arg(flat, allow_d[..]);
    }
    var deny_d: u8[>..] = [];
    if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/egress-deny-domains", deny_d) && deny_d.len > 0 {
        arg(flat, "--egress-deny-domains"); arg(flat, deny_d[..]);
    }
    var ssh_ep: u8[>..] = [];
    if krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/ssh-agent", ssh_ep) &&
       ssh_ep.len > 0 && ssh_ep[..] != "off" && ssh_ep[..] != "false" {
        arg(flat, "--ssh-agent"); arg(flat, ssh_ep[..]);
    }
    // Only supervised Linux services have no user-specified wall-clock deadline.
    if supervised && krun_posix::is_linux() { arg(flat, "--no-timeout"); }
    else { arg(flat, "--timeout"); arg(flat, "259290000"); }
    if c.mem_max > 0 {
        let raw_mb = max(1, c.mem_max / 1048576);
        let mb = if raw_mb > 2047 { 2047 } else { raw_mb };
        arg(flat, "--mem-limit"); arg(flat, str(mb));
    } else {
        arg(flat, "--mem-limit"); arg(flat, "2047");
    }
    arg(flat, "--output-limit"); arg(flat, "64");
    arg(flat, "--max-fds"); arg(flat, "256");
    if c.pids_max > 0 && c.pids_max <= 64 { arg(flat, "--max-procs"); arg(flat, str(c.pids_max)); }
    else { arg(flat, "--max-procs"); arg(flat, "64"); }
    if c.workdir.len > 0 && c.workdir[..] != "/" { arg(flat, "--cwd"); arg(flat, c.workdir[..]); }
    var base: u8[>..] = [];
    krun_posix::parent_dir(root, base);
    let shm = str(base[..], "/shm");
    if !os::make_dir_all(shm[..]) { err.append("cannot prepare private /dev/shm"); return false; }
    arg(flat, "--rw-dir"); arg(flat, "/dev/shm"); arg(flat, shm[..]);
    if !c.readonly_rootfs {
        let layer = str(base[..], "/upper");
        if !os::make_dir_all(layer[..]) { err.append("cannot prepare private root layer"); return false; }
        arg(flat, "--rw-dir"); arg(flat, "/"); arg(flat, layer[..]);
    }
    var names: u8[>..] = [];
    if !os::list_dir(root, names) { err.append("cannot enumerate snapshot"); return false; }
    var p: i64 = 0;
    while p < names.len {
        var e = p;
        while e < names.len && names[e] != 10 { e += 1; }
        let name = names[p..e]; p = e + 1;
        if name.len == 0 || name == "." || name == ".." || name == "sys" || name == "proc" || name == "dev" { continue; }
        let guest_top = str("/", name);
        if bind_targets_guest_dir(c.binds_nul[..], guest_top[..]) { continue; }
        let path = str(root, "/", name);
        if os::is_dir(path[..]) {
            arg(flat, if c.readonly_rootfs || krun_oci::immutable_code_dir(name) { "--ro-dir" } else { "--rw-dir" });
            arg(flat, guest_top[..]); arg(flat, path[..]);
        } else if krun_posix::file_size_bytes(path[..]) <= 2097152 {
            if !c.readonly_rootfs {
                let dst_top = str(base[..], "/upper/", name);
                if !os::file_exists(dst_top[..]) {
                    var tb: u8[>..] = [];
                    if os::read_file(path[..], tb) { let _ = os::write_file_atomic(dst_top[..], tb[..]); }
                }
            } else {
                arg(flat, "--ro");
                arg(flat, guest_top[..]); arg(flat, path[..]);
            }
        }
    }
    // Mount immutable shared image directories directly from ro-view (zero-copy container creation).
    var rv: u8[>..] = [];
    if read_ro_view_for(root, rv) {
        var rv_names: u8[>..] = [];
        if os::list_dir(rv[..], rv_names) {
            var rp: i64 = 0;
            while rp < rv_names.len {
                var re = rp;
                while re < rv_names.len && rv_names[re] != 10 { re += 1; }
                let rname = rv_names[rp..re]; rp = re + 1;
                if rname.len == 0 || rname == "." || rname == ".." || rname == "sys" || rname == "proc" || rname == "dev" { continue; }
                let local_p = str(root, "/", rname);
                if os::is_dir(local_p[..]) || os::file_exists(local_p[..]) { continue; }
                let guest_top = str("/", rname);
                if bind_targets_guest_dir(c.binds_nul[..], guest_top[..]) { continue; }
                let rpath = str(rv[..], "/", rname);
                if os::is_dir(rpath[..]) {
                    arg(flat, "--ro-dir");
                    arg(flat, guest_top[..]); arg(flat, rpath[..]);
                } else if krun_posix::file_size_bytes(rpath[..]) <= 2097152 {
                    if !c.readonly_rootfs {
                        let dst_top = str(base[..], "/upper/", rname);
                        if !os::file_exists(dst_top[..]) {
                            var tb: u8[>..] = [];
                            if os::read_file(rpath[..], tb) { let _ = os::write_file_atomic(dst_top[..], tb[..]); }
                        }
                    } else {
                        arg(flat, "--ro");
                        arg(flat, guest_top[..]); arg(flat, rpath[..]);
                    }
                }
            }
        }
    }
    let cg_dir = str(base[..], "/cgroup");
    if os::is_dir(cg_dir[..]) && !bind_targets_guest_dir(c.binds_nul[..], "/sys/fs/cgroup") {
        arg(flat, "--ro-dir");
        arg(flat, "/sys/fs/cgroup"); arg(flat, cg_dir[..]);
    }
    p = 0;
    while p < c.binds_nul.len {
        var e = p; var a: i64 = -1; var b: i64 = -1;
        while e < c.binds_nul.len && c.binds_nul[e] != 0 {
            if c.binds_nul[e] == 9 { if a < 0 { a = e; } else { b = e; } }
            e += 1;
        }
        if a <= p || b <= a + 1 || b + 2 != e { err.append("invalid mount"); return false; }
        let hsrc = c.binds_nul[p..a];
        let gdst = c.binds_nul[a + 1..b];
        if os::is_dir(hsrc) {
            arg(flat, if c.binds_nul[b + 1] == 49 { "--ro-dir" } else { "--rw-dir" });
            arg(flat, gdst); arg(flat, hsrc);
        } else if gdst == "/dev/termination-log" {
            // Virtual /dev in knix; kubelet termination-log file is optional.
        } else if gdst == "/etc/hosts" || gdst == "/etc/resolv.conf" {
            var fbytes: u8[>..] = [];
            if os::read_file(hsrc, fbytes) {
                let _ = os::make_dir_all(str(root, "/etc"));
                let _ = os::write_file_atomic(str(root, gdst), fbytes[..]);
            }
        } else if os::file_exists(hsrc) {
            var top_end: i64 = 1;
            while top_end < gdst.len && gdst[top_end] != 47 { top_end += 1; }
            let is_virt = (gdst.len >= 5 && gdst[..5] == "/proc") || (gdst.len >= 4 && gdst[..4] == "/sys");
            let in_root_dir = !is_virt && gdst.len > 1 && gdst[0] == 47 && top_end < gdst.len && os::is_dir(str(root, "/", gdst[1..top_end])[..]);
            if (c.binds_nul[b + 1] == 49 || c.readonly_rootfs) && !in_root_dir {
                arg(flat, "--ro");
                arg(flat, gdst); arg(flat, hsrc);
            } else {
                var fbytes: u8[>..] = [];
                if os::read_file(hsrc, fbytes) {
                    let dst_path = if in_root_dir { str(root, gdst) } else { str(base[..], "/upper", gdst) };
                    var dst_parent: u8[>..] = [];
                    krun_posix::parent_dir(dst_path[..], dst_parent);
                    if dst_parent.len > 0 { let _ = os::make_dir_all(dst_parent[..]); }
                    let _ = os::write_file_atomic(dst_path[..], fbytes[..]);
                    if c.binds_nul[b + 1] != 49 {
                        let _ = krun_posix::chmod_path(dst_path[..], 438);
                    }
                }
            }
        }
        p = e + 1;
    }
    return true;
}

fn command(c: const krun_cri_store::ContainerRecord&, argv: const u8[:], env_extra: const u8[:],
           tty: bool, flat: u8[>..]&, err: u8[>..]&, checkpoint_out: const u8[:] = "", live_input: bool = false) -> bool {
    flat.clear();
    var bin: u8[>..] = [];
    if !krun_posix::find_knix_bin(bin) { err.append("knix unavailable"); return false; }
    var n: i64 = 0;
    while n < argv.len && argv[n] != 0 { n += 1; }
    if n == 0 { err.append("empty entrypoint"); return false; }
    let root = c.rootfs_merged[..];
    let prog = argv[..n];
    var resolved: u8[>..] = [];
    var guest_prog: u8[>..] = [];
    var hdr: u8[>..] = [];
    var eff_argv: u8[>..] = [];
    let kind = find_entry_in_path(root, c.env_nul[..], prog, resolved, guest_prog, hdr);
    if kind == 1 {
        eff_argv.append(guest_prog[..]); eff_argv.push(0);
        if n + 1 < argv.len { eff_argv.append(argv[(n + 1)..]); }
    } else if kind == 2 {
        // Bounded depth-1 POSIX/Linux binfmt_script shebang resolution (#! /interp [opt_arg]).
        var is0: i64 = 0; var ie0: i64 = 0; var as0: i64 = 0; var ae0: i64 = 0;
        if !krun_oci::parse_shebang_bounds(hdr[..], is0, ie0, as0, ae0) {
            err.append("invalid shebang script entrypoint");
            return false;
        }
        let interp = hdr[is0..ie0];
        var interp_hdr: u8[>..] = [];
        if resolve_entry_file(root, interp, resolved, interp_hdr) != 1 {
            err.append("shebang interpreter ELF missing from container rootfs");
            return false;
        }
        eff_argv.append(interp); eff_argv.push(0);
        if ae0 > as0 {
            eff_argv.append(hdr[as0..ae0]); eff_argv.push(0);
        }
        eff_argv.append(guest_prog[..]); eff_argv.push(0);
        if n + 1 < argv.len { eff_argv.append(argv[(n + 1)..]); }
    } else {
        err.append("Linux ELF entrypoint missing from container rootfs");
        return false;
    }
    var uid: i32 = 0; var gid: i32 = 0;
    if c.user_spec.len > 0 {
        resolve_user_in_rootfs(root, c.user_spec[..], uid, gid);
        if uid < 0 || gid < 0 { err.append("unresolved container user"); return false; }
    }
    arg(flat, bin[..]); arg(flat, "run");
    if (tty && krun_posix::is_linux()) || ((tty || live_input) && krun_posix::is_macos()) { arg(flat, "--tty"); }
    arg(flat, "--uid"); arg(flat, str(uid)); arg(flat, "--gid"); arg(flat, str(gid));
    arg(flat, "--hostname"); arg(flat, c.hostname[..]);
    if checkpoint_out.len > 0 && krun_posix::is_linux() {
        arg(flat, "--checkpoint-out"); arg(flat, checkpoint_out);
    }
    if !append_net_and_mounts(c, root, flat, err, checkpoint_out.len > 0) { return false; }
    var envv: u8[>..] = [];
    let _ = krun_oci::merge_oci_env_nul(c.env_nul[..], env_extra, envv);
    var p: i64 = 0;
    while p < envv.len {
        var e = p;
        while e < envv.len && envv[e] != 0 { e += 1; }
        if e > p { arg(flat, "--env"); arg(flat, envv[p..e]); }
        p = e + 1;
    }
    arg(flat, "--elf"); arg(flat, resolved[..]);
    arg(flat, "--"); flat.append(eff_argv[..]);
    if eff_argv.len > 0 && eff_argv[eff_argv.len - 1] != 0 { flat.push(0); }
    return true;
}

// Build a `knix restore --snapshot <snap>` command with full sandbox/net/mount policy applied BEFORE resume.
fn command_restore(c: const krun_cri_store::ContainerRecord&, snapshot_path: const u8[:],
                   checkpoint_out: const u8[:], flat: u8[>..]&, err: u8[>..]&) -> bool {
    flat.clear();
    if !krun_snapshot::is_valid_snapshot_path(snapshot_path) || !os::file_exists(snapshot_path) {
        err.append("invalid or missing snapshot path");
        return false;
    }
    var bin: u8[>..] = [];
    if !krun_posix::find_knix_bin(bin) { err.append("knix unavailable"); return false; }
    let root = c.rootfs_merged[..];
    var uid: i32 = 0; var gid: i32 = 0;
    if c.user_spec.len > 0 {
        resolve_user_in_rootfs(root, c.user_spec[..], uid, gid);
        if uid < 0 || gid < 0 { err.append("unresolved container user"); return false; }
    }
    arg(flat, bin[..]); arg(flat, "restore");
    arg(flat, "--snapshot"); arg(flat, snapshot_path);
    arg(flat, "--uid"); arg(flat, str(uid)); arg(flat, "--gid"); arg(flat, str(gid));
    arg(flat, "--hostname"); arg(flat, c.hostname[..]);
    if checkpoint_out.len > 0 && krun_posix::is_linux() {
        arg(flat, "--checkpoint-out"); arg(flat, checkpoint_out);
    }
    if !append_net_and_mounts(c, root, flat, err, checkpoint_out.len > 0) { return false; }
    return true;
}

fn rotate_log(path: const u8[:], files: i32) -> bool {
    var k = files-1;
    while k > 0 {
        let from = if k == 1 { str(path) } else { str(path, ".", k-1) };
        if os::file_exists(from[..]) && !os::rename_file(from[..], str(path, ".", k)) { return false; }
        k -= 1;
    }
    if files == 1 && os::file_exists(path) && !os::delete_file(path) { return false; }
    return true;
}

fn log_chunk(path: const u8[:], stream: const u8[:], chunk: const u8[:], limit: i64, files: i32) -> bool {
    if chunk.len == 0 { return true; }
    if limit < 64 || files < 1 { return false; }
    var used = max(krun_posix::file_size_bytes(path),0);
    var stamp: u8[>..] = [];
    krun_posix::timestamp_rfc3339_ns(stamp);
    var lines: u8[>..] = [];
    var p: i64 = 0;
    while p < chunk.len {
        let max_payload = limit - stamp.len - stream.len - 5;
        if max_payload <= 0 { return false; }
        var e = p;
        while e < chunk.len && chunk[e] != 10 && e-p < max_payload { e += 1; }
        let complete = e < chunk.len && chunk[e] == 10;
        let size = stamp.len + stream.len + 5 + e-p;
        if used + lines.len + size > limit {
            if lines.len > 0 && !os::append_file(path,lines[..]) { return false; }
            lines.clear();
            if !rotate_log(path,files) { return false; }
            used = 0;
        }
        lines.append(stamp[..]); lines.push(32); lines.append(stream);
        lines.append(if complete { " F " } else { " P " });
        lines.append(chunk[p..e]); lines.push(10);
        p = if complete { e+1 } else { e };
    }
    return os::append_file(path, lines[..]);
}

// Respond only from the supervisor owning this launch and its live child.
fn answer_recovery(dir: const u8[:], launch: const u8[:], jid: i64, started: i64) {
    var challenge: u8[>..] = [];
    if launch.len != 32 || !os::read_file(str(dir,"/probe"),challenge) || challenge.len != 32 { return; }
    // A pause after the child check must not make an old observation look fresh.
    let observed_ms = clock_ns()/1000000;
    if krun_posix::c_job_live(jid) != 1 { return; }
    let reply = str(challenge[..],launch,observed_ms,":",started/1000000000);
    let _ = os::write_file_atomic(str(dir,"/live"),reply[..]);
}

fn install_hosts(root: const u8[:], pod_ip: const u8[:], hostname: const u8[:], extra_hosts_nul: const u8[:], host_network: bool = false) -> bool {
    let etc = str(root, "/etc");
    if stat_kind(etc[..], false) == 0 && !os::make_dir_all(etc[..]) { return false; }
    if stat_kind(etc[..], false) != 2 { return false; }
    var buf: u8[>..] = [];
    if host_network {
        buf.append("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n");
    } else {
        buf.append("# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n");
    }
    if pod_ip.len > 0 && hostname.len > 0 && krun_cri::validate_hosts_entry(pod_ip, hostname) {
        buf.append(pod_ip); buf.push(9); buf.append(hostname); buf.push(10);
    }
    var p: i64 = 0;
    while p < extra_hosts_nul.len {
        var e = p;
        while e < extra_hosts_nul.len && extra_hosts_nul[e] != 0 { e += 1; }
        let entry = extra_hosts_nul[p..e];
        p = e + 1;
        var sep: i64 = -1;
        for i in entry.len { if entry[i] == 58 { sep = i; break; } }
        if sep > 0 && sep + 1 < entry.len {
            let h = entry[..sep];
            let ip = entry[(sep + 1)..];
            var line: u8[>..] = [];
            var hp: i64 = 0;
            var ok_all = true;
            var hcnt: i64 = 0;
            while hp < h.len {
                while hp < h.len && (h[hp] == 32 || h[hp] == 9) { hp += 1; }
                var he = hp;
                while he < h.len && h[he] != 32 && h[he] != 9 { he += 1; }
                if he > hp {
                    let tok = h[hp..he];
                    if !krun_cri::validate_hosts_entry(ip, tok) { ok_all = false; break; }
                    if hcnt == 0 { line.append(ip); }
                    line.push(9);
                    line.append(tok);
                    hcnt += 1;
                }
                hp = he;
            }
            if ok_all && hcnt > 0 {
                buf.append(line[..]); buf.push(10);
            }
        }
    }
    return os::write_file_atomic(str(etc[..], "/hosts"), buf[..]);
}

// Synthesize live cgroup v2 + v1 resource view at `<container_base>/cgroup` (mounted read-only at `/sys/fs/cgroup`).
// Stage all 8 tiny (~16B) projection files sequentially in `.cgroup.stage` (avoiding 8 OS thread creations)
// and atomically rename them into place only after `krun_cri::projection_complete` holds.
fn install_cgroup(base_dir: const u8[:], mem_max: i64, cpu_quota: i64, cpu_period: i64, cpu_shares: i64) -> bool {
    let cg = str(base_dir, "/cgroup");
    let cg_cpu = str(cg[..], "/cpu");
    let cg_mem = str(cg[..], "/memory");
    let stg = str(base_dir, "/.cgroup.stage");
    let stg_cpu = str(stg[..], "/cpu");
    let stg_mem = str(stg[..], "/memory");
    if !os::make_dir_all(cg_cpu[..]) || !os::make_dir_all(cg_mem[..]) { return false; }
    if !os::make_dir_all(stg_cpu[..]) || !os::make_dir_all(stg_mem[..]) { return false; }
    defer { let _ = os::remove_dir_all(stg[..]); };
    let eff_period: i64 = if cpu_period > 0 { cpu_period } else { 100000 };
    let eff_shares: i64 = if cpu_shares > 0 { cpu_shares } else { 1024 };
    let weight = krun_cri::cgroup_weight(eff_shares);
    let cpu_max_s = if cpu_quota > 0 { str(cpu_quota, " ", eff_period, "\n") } else { str("max ", eff_period, "\n") };
    let mem_max_s = if mem_max > 0 { str(mem_max, "\n") } else { str("max\n") };
    let q_v1 = if cpu_quota > 0 { str(cpu_quota, "\n") } else { str("-1\n") };
    let m_v1 = if mem_max > 0 { str(mem_max, "\n") } else { str("9223372036854771712\n") };
    var succeeded: i64 = 0;
    if os::write_file_atomic(str(stg[..], "/cgroup.controllers")[..], "cpu memory pids\n") { succeeded += 1; }
    if os::write_file_atomic(str(stg[..], "/cpu.max")[..], cpu_max_s[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg[..], "/cpu.weight")[..], str(weight, "\n")[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg[..], "/memory.max")[..], mem_max_s[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg_cpu[..], "/cpu.cfs_quota_us")[..], q_v1[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg_cpu[..], "/cpu.cfs_period_us")[..], str(eff_period, "\n")[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg_cpu[..], "/cpu.shares")[..], str(eff_shares, "\n")[..]) { succeeded += 1; }
    if os::write_file_atomic(str(stg_mem[..], "/memory.limit_in_bytes")[..], m_v1[..]) { succeeded += 1; }
    if !krun_cri::projection_complete(8, 8, succeeded) { return false; }
    return rename_file(str(stg[..], "/cgroup.controllers")[..], str(cg[..], "/cgroup.controllers")[..]) &&
           rename_file(str(stg[..], "/cpu.max")[..], str(cg[..], "/cpu.max")[..]) &&
           rename_file(str(stg[..], "/cpu.weight")[..], str(cg[..], "/cpu.weight")[..]) &&
           rename_file(str(stg[..], "/memory.max")[..], str(cg[..], "/memory.max")[..]) &&
           rename_file(str(stg_cpu[..], "/cpu.cfs_quota_us")[..], str(cg_cpu[..], "/cpu.cfs_quota_us")[..]) &&
           rename_file(str(stg_cpu[..], "/cpu.cfs_period_us")[..], str(cg_cpu[..], "/cpu.cfs_period_us")[..]) &&
           rename_file(str(stg_cpu[..], "/cpu.shares")[..], str(cg_cpu[..], "/cpu.shares")[..]) &&
           rename_file(str(stg_mem[..], "/memory.limit_in_bytes")[..], str(cg_mem[..], "/memory.limit_in_bytes")[..]);
}

// Pre-create terminationMessagePath (mode 0666) inside the container's writable layer so non-root
// containers (e.g. runAsUser: 1000) can write to custom or default /dev/termination-log paths.
fn prepare_termination_log(base_dir: const u8[:], root: const u8[:], tm_path_in: const u8[:]) {
    let tm_path: const u8[:] = if tm_path_in.len > 1 && tm_path_in[0] == '/' && find(tm_path_in, "..") < 0 { tm_path_in } else { "/dev/termination-log" };
    for ch in tm_path { if ch == 0 { return; } }
    var sl: i64 = 1;
    while sl < tm_path.len && tm_path[sl] != '/' { sl += 1; }
    let top = tm_path[1..sl];
    let use_root = top.len > 0 && top != "dev" && top != "proc" && top != "sys" && os::is_dir(str(root, "/", top));
    let target = if use_root { str(root, tm_path) } else { str(base_dir, "/upper", tm_path) };
    let base_prefix = if use_root { str(root) } else { str(base_dir, "/upper") };
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(target[..], pdir);
    if pdir.len > 0 {
        if !os::make_dir_all(pdir[..]) { return; }
        // Ensure intermediate directories created under root/upper are traversable & writable by non-root users.
        var cur_i: i64 = base_prefix.len;
        while cur_i < pdir.len {
            if pdir[cur_i] == 47 {
                cur_i += 1;
                while cur_i < pdir.len && pdir[cur_i] != 47 { cur_i += 1; }
                let sub = pdir[..cur_i];
                if sub.len > base_prefix.len { let _ = krun_posix::chmod_path(sub, 511); }
            } else {
                cur_i += 1;
            }
        }
    }
    if !os::file_exists(target[..]) {
        let _ = os::write_file_atomic(target[..], "");
    }
    let _ = krun_posix::chmod_path(target[..], 438);
}

fn parse_limits_file(raw: const u8[:], mem_out: i64&) -> bool {
    var v: i64 = 0;
    var digits: i64 = 0;
    for i in raw.len {
        let c = raw[i];
        if c == 32 || c == 10 || c == 13 { break; }
        if c < 48 || c > 57 { return false; }
        if v > 900000000000000000 { return false; }
        v = v * 10 + (c - 48);
        digits += 1;
    }
    if digits == 0 { return false; }
    mem_out = v;
    return true;
}

// Publish the generation last. A missing or mismatched record is never
// permission to terminate a shared supervisor or a stale child PID.
fn save_supervision(dir: const u8[:], launch: const u8[:], jid: i64, kind: const u8[:]) -> bool {
    let child = krun_posix::c_proc_pid(jid);
    return child > 1 && os::write_file_atomic(str(dir, "/sup.pid"), str(getpid())) &&
        os::write_file_atomic(str(dir, "/child.pid"), str(child)) &&
        os::write_file_atomic(str(dir, "/supervisor"), str(kind, ":", launch, ":", getpid(), ":", child));
}

fn supervise(dir: const u8[:], launch: const u8[:], flat: const u8[:], log: const u8[:], max_bytes: i64, files: i32, memory_limit_init: i64, ack: i32) {
    var memory_limit = memory_limit_init;
    if krun_posix::c_sup_wake_init() != 0 { krun_posix::c_fast_exit(126); return; }
    let jid = krun_posix::job_spawn(flat, "", "", "", 0, 0, 0, -1, false);
    if jid <= 0 { krun_posix::c_fast_exit(126); return; }
    if !save_supervision(dir, launch, jid, "single") {
        let _ = krun_posix::c_proc_signal(jid, 9);
        krun_posix::c_proc_close(jid);
        krun_posix::c_fast_exit(126); return;
    }
    let started = krun_cri_store::wall_now_ns();
    let stop = str(dir, "/stop");
    let limits_path = str(dir, "/limits");
    let exit_path = str(dir, "/exit");
    if !krun_posix::write_all_fd(ack, "1") { let _ = krun_posix::c_proc_signal(jid, 9); }
    let _ = krun_posix::c_close(ack);
    var deadline: i64 = 0;
    var code: i32 = 0;
    var data: u8[>..] = [];
    var finished = false;
    var next_stats: i64 = 0;
    var next_memory: i64 = 0;
    var killed_for_memory = false;
    var last_stats_ms: i64 = -1;
    var last_stats_rss: i64 = -1;
    let stats = str(dir, "/stats");
    loop {
        data.clear();
        let so = krun_posix::proc_read_out_vec(jid, data, 16384);
        let logged = log_chunk(log, "stdout", data[..], max_bytes, files);
        data.clear();
        let se = krun_posix::proc_read_err_vec(jid, data, 16384);
        if !log_chunk(log, "stderr", data[..], max_bytes, files) || !logged {
            if !finished { let _ = krun_posix::c_proc_signal(jid, 9); }
        }
        // Sample the supervised process separately from the slower stats publication.
        if !finished && !killed_for_memory && clock_ns() >= next_memory {
            if os::file_exists(limits_path[..]) {
                var lraw: u8[>..] = [];
                var new_mem: i64 = 0;
                if os::read_file(limits_path[..], lraw) && parse_limits_file(lraw[..], new_mem) {
                    memory_limit = new_mem;
                }
            }
            if memory_limit > 0 && krun_posix::c_proc_rss_bytes(jid) > memory_limit {
                killed_for_memory = krun_posix::c_proc_signal(jid, 9) == 0;
            }
            next_memory = clock_ns() + (if krun_posix::is_linux() { 50000000 } else { 10000000 });
        }
        if clock_ns() >= next_stats || finished {
            var ms: i64 = 0; var peak: i64 = 0; var procs: i64 = 0; var killed: i32 = 0;
            let _ = krun_posix::c_proc_metrics(jid, ms, peak, procs, killed);
            let rss = if finished { 0 } else { krun_posix::c_proc_rss_bytes(jid) };
            let eff_rss = max(rss, 0);
            if finished || ms != last_stats_ms || eff_rss != last_stats_rss {
                let _ = os::write_file_atomic(stats[..], str(ms, " ", eff_rss));
                last_stats_ms = ms;
                last_stats_rss = eff_rss;
            }
            if !finished && deadline == 0 { answer_recovery(dir,launch,jid,started); }
            next_stats = clock_ns() + 1000000000;
        }
        if finished {
            if so <= 0 && se <= 0 { break; }
            continue;
        }
        if krun_posix::c_proc_poll_exit(jid, code) != 0 { finished = true; continue; }
        if os::file_exists(stop[..]) {
            data.clear();
            if os::read_file(stop[..], data) {
                let seconds, ok = parse_dec_i32(data[..]);
                if ok && seconds == 0 && deadline >= 0 {
                    let _ = krun_posix::c_proc_signal(jid, 9);
                    deadline = -1;
                } else if ok && seconds > 0 && deadline == 0 {
                    let _ = krun_posix::c_proc_signal(jid, 15);
                    deadline = clock_ns() + (seconds as i64) * 1000000000;
                }
            }
        }
        if deadline > 0 && clock_ns() >= deadline {
            let _ = krun_posix::c_proc_signal(jid, 9);
            deadline = -1;
        }
        if so <= 0 && se <= 0 {
            var wait_ms: i32 = 250;
            if memory_limit > 0 && !killed_for_memory { wait_ms = if krun_posix::is_linux() { 50 } else { 10 }; }
            if deadline > 0 {
                let left_ms = (deadline - clock_ns()) / 1000000;
                if left_ms <= 0 { wait_ms = 0; }
                else if left_ms < wait_ms { wait_ms = left_ms as i32; }
            }
            if wait_ms > 0 { let _ = krun_posix::c_proc_wait_io(jid, wait_ms); }
        }
    }
    krun_posix::c_proc_close(jid);
    let oom_linux = krun_posix::is_linux() && memory_limit > 0 && deadline == 0 && (code == 137 || code == 12);
    let result = if (killed_for_memory && code == 137) || oom_linux { str("137 OOMKilled") } else { str(code) };
    if !os::write_file_atomic(exit_path[..],result[..]) { krun_posix::c_fast_exit(1); }
    krun_posix::c_fast_exit(0);
}

struct SupSlot {
    launching: bool = false,
    reply_fd: i32 = -1,
    reply_stream: u32 = 0,
    cid: u8[..64] = "",
    dir: u8[256] = [0; 256],
    dir_len: i32 = 0,
    launch: u8[32] = [0; 32],
    launch_len: i32 = 0,
    log: u8[512] = [0; 512],
    log_len: i32 = 0,
    jid: i64 = 0,
    started: i64 = 0,
    max_bytes: i64 = 0,
    files: i32 = 1,
    memory_limit: i64 = 0,
    deadline: i64 = 0,
    code: i32 = 0,
    finished: bool = false,
    next_stats: i64 = 0,
    next_memory: i64 = 0,
    killed_for_memory: bool = false,
    last_stats_ms: i64 = -1,
    last_stats_rss: i64 = -1,
}

fn put_be32(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 255) as u8);
    out.push(((v >> 16) & 255) as u8);
    out.push(((v >> 8) & 255) as u8);
    out.push((v & 255) as u8);
}

fn put_be64(out: u8[>..]&, v: u64) {
    put_be32(out, (v >> 32) as u32);
    put_be32(out, (v & 0xffffffff) as u32);
}

fn get_be32(buf: const u8[:], pos: i64&, out: u32&) -> bool {
    if pos + 4 > buf.len { return false; }
    out = ((buf[pos] as u32) << 24) | ((buf[pos + 1] as u32) << 16) |
          ((buf[pos + 2] as u32) << 8) | buf[pos + 3];
    pos += 4;
    return true;
}

fn get_be64(buf: const u8[:], pos: i64&, out: u64&) -> bool {
    var hi: u32 = 0; var lo: u32 = 0;
    if !get_be32(buf, pos, hi) || !get_be32(buf, pos, lo) { return false; }
    out = ((hi as u64) << 32) | lo;
    return true;
}

fn get_bytes_field(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    var n: u32 = 0;
    if !get_be32(buf, pos, n) { return false; }
    let len = n as i64;
    if len < 0 || pos + len > buf.len { return false; }
    if len > 0 { out.append(buf[pos..pos + len]); }
    pos += len;
    return true;
}

fn encode_mux_req(dir: const u8[:], launch: const u8[:], log: const u8[:], flat: const u8[:],
                  max_bytes: i64, files: i32, memory_limit: i64, frame: u8[>..]&) -> bool {
    frame.clear();
    var body: u8[>..] = [];
    put_be64(body, max_bytes as! u64);
    put_be32(body, files as! u32);
    put_be64(body, memory_limit as! u64);
    put_be32(body, dir.len as u32); body.append(dir);
    put_be32(body, launch.len as u32); body.append(launch);
    put_be32(body, log.len as u32); body.append(log);
    put_be32(body, flat.len as u32); body.append(flat);
    if body.len == 0 || body.len > 262144 { return false; }
    put_be32(frame, body.len as u32);
    frame.append(body[..]);
    return true;
}

fn accept_mux_launch(cfd: i32, slots: SupSlot[>..]&, shutdown_requested: bool&) {
    defer { let _ = krun_posix::c_close(cfd); }
    var puid: i32 = -1; var pgid: i32 = -1; var ppid: i32 = -1;
    if !krun_posix::unix_peer_cred(cfd, puid, pgid, ppid) || puid != krun_posix::c_getuid() { return; }
    let _ = krun_posix::c_socket_set_timeouts(cfd, 2000, 2000);
    var hdr: u8[4] = [0; 4];
    if !krun_posix::read_exact_fd(cfd, hdr[..]) { return; }
    var pos: i64 = 0;
    var blen: u32 = 0;
    if !get_be32(hdr[..], pos, blen) {
        let _ = krun_posix::write_all_fd(cfd, "0");
        return;
    }
    // Zero-length control frame requests immediate exit once no containers remain.
    if blen == 0 {
        shutdown_requested = true;
        var rep: u8[5] = [if slots.len == 0 { 49 } else { 50 }, 0, 0, 0, 0];
        let pid_u = getpid() as! u32;
        rep[1] = ((pid_u >> 24) & 255) as u8;
        rep[2] = ((pid_u >> 16) & 255) as u8;
        rep[3] = ((pid_u >> 8) & 255) as u8;
        rep[4] = (pid_u & 255) as u8;
        let _ = krun_posix::write_all_fd(cfd, rep[..]);
        return;
    }
    if blen > 262144 {
        let _ = krun_posix::write_all_fd(cfd, "0");
        return;
    }
    var body: u8[>..] = [];
    body.resize(blen as i64, 0);
    if !krun_posix::read_exact_fd(cfd, body[..]) { return; }
    pos = 0;
    var max_u: u64 = 0; var files_u: u32 = 0; var mem_u: u64 = 0;
    var dir: u8[>..] = []; var launch: u8[>..] = []; var log: u8[>..] = []; var flat: u8[>..] = [];
    if !get_be64(body[..], pos, max_u) || !get_be32(body[..], pos, files_u) ||
       !get_be64(body[..], pos, mem_u) || !get_bytes_field(body[..], pos, dir) ||
       !get_bytes_field(body[..], pos, launch) || !get_bytes_field(body[..], pos, log) ||
       !get_bytes_field(body[..], pos, flat) ||
       dir.len == 0 || dir.len > 256 || launch.len != 32 || log.len == 0 || log.len > 512 {
        let _ = krun_posix::write_all_fd(cfd, "0"); return;
    }
    let receipt = str(dir[..], "/mux.accepted");
    var previous: u8[>..] = [];
    if os::read_file(receipt, previous) && previous[..] == launch[..] {
        let _ = krun_posix::write_all_fd(cfd, "1"); return;
    }
    for i in slots.len {
        if slots[i].dir[..slots[i].dir_len] == dir[..] {
            let _ = krun_posix::write_all_fd(cfd, "0"); return;
        }
    }
    if slots.len >= 248 {
        let _ = krun_posix::write_all_fd(cfd, "0"); return;
    }
    let jid = krun_posix::job_spawn(flat[..], "", "", "", 0, 0, 0, -1, false);
    if jid <= 0 {
        let _ = krun_posix::write_all_fd(cfd, "0");
        return;
    }
    if !save_supervision(dir[..], launch[..], jid, "mux") || !os::write_file_atomic(receipt, launch[..]) {
        let _ = krun_posix::c_proc_signal(jid, 9);
        krun_posix::c_proc_close(jid);
        // Do not reply "rejected" after a process has already existed.
        return;
    }
    var s = SupSlot {
        dir_len: dir.len as i32,
        launch_len: launch.len as i32,
        log_len: log.len as i32,
        jid: jid,
        started: krun_cri_store::wall_now_ns(),
        max_bytes: max_u as! i64,
        files: files_u as! i32,
        memory_limit: mem_u as! i64,
    };
    for i in dir.len { s.dir[i] = dir[i]; }
    for i in launch.len { s.launch[i] = launch[i]; }
    for i in log.len { s.log[i] = log[i]; }
    slots.push(s);
    shutdown_requested = false;
    // Lost acknowledgements leave the accepted job under supervision.
    let _ = krun_posix::write_all_fd(cfd, "1");
}

// Returns true when the slot has finished draining and should be removed from slots.
fn step_mux_slot(s: SupSlot&, data: u8[>..]&, now: i64, did_work: bool&) -> bool {
    let dir = s.dir[..s.dir_len];
    let launch = s.launch[..s.launch_len];
    let log = s.log[..s.log_len];
    data.clear();
    let so = krun_posix::proc_read_out_vec(s.jid, data, 16384);
    let logged = log_chunk(log, "stdout", data[..], s.max_bytes, s.files);
    data.clear();
    let se = krun_posix::proc_read_err_vec(s.jid, data, 16384);
    if !log_chunk(log, "stderr", data[..], s.max_bytes, s.files) || !logged {
        if !s.finished { let _ = krun_posix::c_proc_signal(s.jid, 9); }
    }
    if so > 0 || se > 0 { did_work = true; }
    if !s.finished && !s.killed_for_memory && now >= s.next_memory {
        let limits_path = str(dir, "/limits");
        if os::file_exists(limits_path[..]) {
            var lraw: u8[>..] = [];
            var new_mem: i64 = 0;
            if os::read_file(limits_path[..], lraw) && parse_limits_file(lraw[..], new_mem) {
                s.memory_limit = new_mem;
            }
        }
        if s.memory_limit > 0 && krun_posix::c_proc_rss_bytes(s.jid) > s.memory_limit {
            s.killed_for_memory = krun_posix::c_proc_signal(s.jid, 9) == 0;
        }
        s.next_memory = now + 200000000;
    }
    if now >= s.next_stats || s.finished {
        var ms: i64 = 0; var peak: i64 = 0; var procs: i64 = 0; var killed: i32 = 0;
        let _ = krun_posix::c_proc_metrics(s.jid, ms, peak, procs, killed);
        let rss = if s.finished { 0 } else { krun_posix::c_proc_rss_bytes(s.jid) };
        let eff_rss = max(rss, 0);
        if s.finished || ms != s.last_stats_ms || eff_rss != s.last_stats_rss {
            let _ = os::write_file_atomic(str(dir, "/stats"), str(ms, " ", eff_rss));
            s.last_stats_ms = ms;
            s.last_stats_rss = eff_rss;
        }
        if !s.finished && s.deadline == 0 { answer_recovery(dir, launch, s.jid, s.started); }
        s.next_stats = now + 1000000000;
    }
    if s.finished {
        if so <= 0 && se <= 0 {
            let jid = s.jid;
            let oom_linux = krun_posix::is_linux() && s.memory_limit > 0 && s.deadline == 0 && (s.code == 137 || s.code == 12);
            let result = if (s.killed_for_memory && s.code == 137) || oom_linux { str("137 OOMKilled") } else { str(s.code) };
            let _ = os::write_file_atomic(str(dir, "/exit"), result[..]);
            krun_posix::c_proc_close(jid);
            did_work = true;
            return true;
        }
        did_work = true;
        return false;
    }
    if krun_posix::c_proc_poll_exit(s.jid, s.code) != 0 {
        s.finished = true;
        did_work = true;
        return false;
    }
    let stop_p = str(dir, "/stop");
    if os::file_exists(stop_p[..]) {
        data.clear();
        if os::read_file(stop_p[..], data) {
            let seconds, ok = parse_dec_i32(data[..]);
            if ok && seconds == 0 && s.deadline >= 0 {
                let _ = krun_posix::c_proc_signal(s.jid, 9);
                s.deadline = -1;
            } else if ok && seconds > 0 && s.deadline == 0 {
                let _ = krun_posix::c_proc_signal(s.jid, 15);
                s.deadline = now + (seconds as i64) * 1000000000;
            }
        }
    }
    if s.deadline > 0 && now >= s.deadline {
        let _ = krun_posix::c_proc_signal(s.jid, 9);
        s.deadline = -1;
    }
    return false;
}

// Single detached supervisor multiplexing up to 248 concurrent containers on one node (~2 MiB total vs ~1 MiB/container).
fn supervise_mux(sock_path: const u8[:], lock_fd: i32, ack: i32) {
    let _ = krun_posix::c_sup_detach();
    if krun_posix::c_sup_wake_init() != 0 { krun_posix::c_fast_exit(126); return; }
    let _ = krun_posix::c_sup_enable_term_wake();
    let lfd = krun_posix::unix_listen(sock_path, true);
    if lfd < 0 { krun_posix::c_fast_exit(126); return; }
    if !krun_posix::write_all_fd(ack, "1") {
        let _ = krun_posix::c_close(lfd);
        let _ = os::delete_file(sock_path);
        krun_posix::c_fast_exit(126);
        return;
    }
    let _ = krun_posix::c_close(ack);
    var slots: SupSlot[>..] = [];
    var data: u8[>..] = [];
    var empty_since: i64 = 0;
    var shutdown_requested = false;
    loop {
        var did_work = false;
        while krun_posix::poll_readable_fd(lfd, 0) > 0 {
            let cfd = krun_posix::c_accept(lfd, 0, 0);
            if cfd < 0 { break; }
            accept_mux_launch(cfd, slots, shutdown_requested);
            did_work = true;
            empty_since = 0;
        }
        let now = clock_ns();
        if krun_posix::c_sup_term_requested() != 0 {
            shutdown_requested = true;
            for j in slots.len {
                if !slots[j].finished && slots[j].deadline == 0 {
                    let _ = krun_posix::c_proc_signal(slots[j].jid, 15);
                    slots[j].deadline = now + 2000000000;
                }
            }
        }
        var i: i64 = 0;
        while i < slots.len {
            if step_mux_slot(slots[i], data, now, did_work) {
                let last = slots.len - 1;
                if i != last { slots[i] = slots[last]; }
                slots.pop();
                continue;
            }
            i += 1;
        }
        if slots.len == 0 {
            if empty_since == 0 { empty_since = clock_ns(); }
            if shutdown_requested || clock_ns() - empty_since >= 1500000000 {
                let _ = krun_posix::c_close(lfd);
                let _ = os::delete_file(sock_path);
                // Leave lock_fd to kernel exit teardown so supd.lock clears only after exit.
                let _ = lock_fd;
                krun_posix::c_fast_exit(0);
                return;
            }
        } else {
            empty_since = 0;
        }
        if !did_work {
            var wait_ms: i32 = 200;
            let tnow = clock_ns();
            for j in slots.len {
                if slots[j].deadline > 0 {
                    let left_ms = (slots[j].deadline - tnow) / 1000000;
                    if left_ms <= 0 { wait_ms = 0; break; }
                    if left_ms < wait_ms { wait_ms = left_ms as i32; }
                }
            }
            if wait_ms > 0 { let _ = krun_posix::c_sup_mux_poll(lfd, wait_ms); }
        }
    }
}

fn shutdown_mux_if_idle(state: const u8[:]) {
    if !krun_posix::is_linux() || state.len == 0 { return; }
    let sock_path = str(state, "/supd.sock");
    if sock_path.len >= 100 { return; }
    let fd = krun_posix::unix_connect(sock_path[..]);
    if fd < 0 { return; }
    let _ = krun_posix::c_socket_set_timeouts(fd, 1000, 1000);
    var cmd: u8[4] = [0, 0, 0, 0];
    var rep: u8[5] = [0; 5];
    let ok = krun_posix::write_all_fd(fd, cmd[..]) && krun_posix::read_exact_fd(fd, rep[..]);
    let _ = krun_posix::c_close(fd);
    if !ok || rep[0] != 49 { return; }
    var pos: i64 = 1;
    var pid_u: u32 = 0;
    let has_pid = get_be32(rep[..], pos, pid_u) && pid_u > 1;
    let sup_pid = pid_u as! i32;
    let lock_path = str(state, "/supd.lock");
    var cl: u8[>..] = [];
    krun_posix::make_cstr(lock_path[..], cl);
    let deadline = clock_ns() + 1500000000;
    while clock_ns() < deadline {
        var ec: i32 = 0;
        if has_pid {
            let _ = krun_posix::c_waitpid_nonblock(sup_pid, ec);
            if krun_posix::c_kill(sup_pid, 0) != 0 { return; }
        } else {
            let lfd = krun_posix::c_cri_lock(cl[0]);
            if lfd >= 0 {
                let _ = krun_posix::c_close(lfd);
                return;
            }
        }
        sleep_ms(5);
    }
}

fn connect_or_spawn_supd(state: const u8[:], sock_path: const u8[:]) -> i32 {
    let direct = krun_posix::unix_connect(sock_path);
    if direct >= 0 { return direct; }
    let lock_path = str(state, "/supd.lock");
    var cl: u8[>..] = [];
    krun_posix::make_cstr(lock_path[..], cl);
    let lfd = krun_posix::c_cri_lock(cl[0]);
    if lfd >= 0 {
        let again = krun_posix::unix_connect(sock_path);
        if again >= 0 {
            let _ = krun_posix::c_close(lfd);
            return again;
        }
        var r: i32 = -1; var w: i32 = -1;
        let pid = krun_posix::c_async_fork_pipe(lfd, r, w);
        if pid == 0 {
            let _ = trim_memory();
            supervise_mux(sock_path, lfd, w);
            krun_posix::c_fast_exit(1);
        }
        let _ = krun_posix::c_close(lfd);
        if pid < 0 { return -1; }
        defer { let _ = krun_posix::c_close(r); }
        var ack: u8[1] = [0];
        if krun_posix::poll_readable_fd(r, 3000) <= 0 || krun_posix::c_read(r, ack[0], 1) != 1 || ack[0] != 49 {
            return -1;
        }
        return krun_posix::unix_connect(sock_path);
    }
    let deadline = clock_ns() + 3000000000;
    while clock_ns() < deadline {
        sleep_ms(5);
        let fd = krun_posix::unix_connect(sock_path);
        if fd >= 0 { return fd; }
    }
    return -1;
}

enum MuxOutcome { NotSent, Rejected, Accepted, Unconfirmed }

fn start_via_mux(state: const u8[:], dir: const u8[:], launch: const u8[:], flat: const u8[:],
                 log: const u8[:], limit: i64, files: i32, mem_max: i64) -> MuxOutcome {
    let sock_path = str(state, "/supd.sock");
    if !krun_posix::is_linux() || sock_path.len >= 100 || dir.len > 256 || launch.len > 32 || log.len > 512 {
        return .NotSent; // fallback to per-container supervisor
    }
    var frame: u8[>..] = [];
    if !encode_mux_req(dir, launch, log, flat, limit, files, mem_max, frame) { return .NotSent; }
    for _ in 2 {
        let fd = connect_or_spawn_supd(state, sock_path[..]);
        if fd < 0 { continue; }
        let _ = krun_posix::c_socket_set_timeouts(fd, 5000, 5000);
        if !krun_posix::write_all_fd(fd, frame[..]) {
            let _ = krun_posix::c_close(fd);
            continue;
        }
        var ack: u8[1] = [0];
        let got = if krun_posix::poll_readable_fd(fd, 5000) > 0 { krun_posix::c_read(fd, ack[0], 1) } else { 0 };
        let _ = krun_posix::c_close(fd);
        if got == 1 && ack[0] == 49 { return .Accepted; }
        if got == 1 && ack[0] == 48 { return .Rejected; }
        // Once the frame is complete the guest may already have run. Only
        // evidence for this exact launch permits recovery, never a replay.
        var receipt: u8[>..] = [];
        if os::read_file(str(dir, "/mux.accepted"), receipt) && receipt[..] == launch {
            return .Accepted;
        }
        return .Unconfirmed;
    }
    return .NotSent;
}

fn start(state: const u8[:], c: krun_cri_store::ContainerRecord&, limit: i64, files: i32,
         err: u8[>..]&, dispatched: bool&, restore_snap: const u8[:] = "") -> bool {
    if krun_posix::is_windows() { err.append("standalone restore requires persistent supervisor"); return false; }
    if !krun_posix::random_hex(32, c.launch_id) { err.append("cannot identify restore launch"); return false; }
    c.state = .ContainerUnknown;
    c.started_at_ns = 0;
    c.finished_at_ns = 0;
    c.exit_code = 0;
    c.oom_killed = false;
    var empty: SupSlot[>..] = [];
    return start_tracked(empty, state, c, limit, files, err, dispatched, restore_snap);
}

// The Windows gateway already serializes lifecycle dispatch. It owns live Job
// handles and drains them with the same step routine used by the Unix mux.
fn pump_jobs(slots: SupSlot[>..]&) {
    var scratch: u8[>..] = [];
    var more = false;
    var j: i64 = 0;
    let now = clock_ns();
    while j < slots.len {
        if slots[j].launching { j += 1; continue; }
        if slots[j].jid <= 0 || step_mux_slot(slots[j], scratch, now, more) {
            let last = slots.len - 1;
            if j != last { slots[j] = slots[last]; }
            slots.pop();
        } else { j += 1; }
    }
}

fn stop_tracked(slots: SupSlot[>..]&, state: const u8[:], id: const u8[:], seconds: i32, err: u8[>..]&) -> bool {
    if !krun_posix::is_windows() { return stop(state, id, seconds, err); }
    var dir: u8[>..] = [];
    container_base_dir(state, id, dir);
    let exit_path = str(dir[..], "/exit");
    if os::file_exists(exit_path[..]) { return true; }
    var found = false;
    for i in slots.len { if slots[i].dir[..slots[i].dir_len] == dir[..] {
        if slots[i].launching { err.append("launch still in progress"); return false; }
        found = true; break;
    } }
    if !found { err.append("no live job for this container"); return false; }
    if !os::write_file_atomic(str(dir[..], "/stop"), str(seconds)) { err.append("cannot request stop"); return false; }
    let until = clock_ns() + ((seconds as i64) + 3) * 1000000000;
    while clock_ns() < until {
        pump_jobs(slots);
        if os::file_exists(exit_path[..]) { return true; }
        sleep_ms(2);
    }
    err.append("timed out stopping container job"); return false;
}

fn drain_jobs(slots: SupSlot[>..]&) {
    for i in slots.len {
        if slots[i].launching {
            if krun_posix::c_check_cri_job(slots[i].jid,1) < 1 { slots[i].jid = -1; }
            slots[i].launching = false;
        }
        if !slots[i].finished && slots[i].jid > 0 { let _ = krun_posix::c_proc_signal(slots[i].jid,9); }
    }
    let until = clock_ns() + 3000000000;
    while slots.len > 0 && clock_ns() < until { pump_jobs(slots); sleep_ms(2); }
    for i in slots.len { krun_posix::c_proc_close(slots[i].jid); }
}

fn start_tracked(slots: SupSlot[>..]&, state: const u8[:], c: krun_cri_store::ContainerRecord&, limit: i64, files: i32,
         err: u8[>..]&, dispatched: bool&, restore_snap: const u8[:] = "") -> bool {
    dispatched = false;
    var dir: u8[>..] = [];
    container_base_dir(state, c.id[..], dir);
    let ckpt_live = str(dir[..], "/live.ksnap");
    var snap_override: u8[>..] = [];
    if restore_snap.len > 0 {
        snap_override.append(restore_snap);
    } else if !krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/restore-snapshot", snap_override) {
        let _ = krun_snapshot::find_annotation_value(c.annotations_nul[..], "krun.io/golden-snapshot", snap_override);
    }
    var flat: u8[>..] = [];
    if snap_override.len > 0 {
        if !command_restore(c, snap_override[..], ckpt_live[..], flat, err) { return false; }
    } else {
        if !command(c, c.argv_nul[..], "", false, flat, err, ckpt_live[..]) { return false; }
    }
    var parent: u8[>..] = [];
    krun_posix::parent_dir(c.log_path[..], parent);
    if !os::make_dir_all(parent[..]) { err.append("cannot create log directory"); return false; }
    if !os::append_file(c.log_path[..], "") { err.append("cannot create container log file"); return false; }
    let _ = os::delete_file(str(dir[..], "/exit"));
    let _ = os::delete_file(str(dir[..], "/stop"));
    // Keep a suspended marker until resume has committed. A rejected
    // restore must still be retryable without specifying a path.
    let _ = os::delete_file(str(dir[..], "/child.pid"));
    let _ = os::delete_file(str(dir[..], "/sup.pid"));
    let _ = os::delete_file(str(dir[..], "/supervisor"));
    // Revoke retry permission durably before a supervisor can exist.
    c.launch_prepared = false;
    if !krun_cri_store::save_container(state,c) { err.append("cannot persist launch claim"); return false; }
    if krun_posix::is_windows() {
        if slots.len >= 64 || dir.len > 256 || c.log_path.len > 512 || c.launch_id.len > 32 {
            err.append("container job capacity or path limit"); return false;
        }
        if flat.len == 0 || c.id.len > 64 { err.append("invalid launch arguments"); return false; }
        let jid = krun_posix::c_begin_cri_job(flat[0], flat.len);
        if jid <= 0 { err.append("cannot schedule knix job"); return false; }
        dispatched = true;
        var slot = SupSlot { launching: true, cid: c.id[..], dir_len: dir.len as i32, launch_len: c.launch_id.len as i32,
            log_len: c.log_path.len as i32, jid: jid, started: krun_cri_store::wall_now_ns(),
            max_bytes: limit, files: files, memory_limit: c.mem_max };
        for i in dir.len { slot.dir[i] = dir[i]; }
        for i in c.launch_id.len { slot.launch[i] = c.launch_id[i]; }
        for i in c.log_path.len { slot.log[i] = c.log_path[i]; }
        slots.push(slot);
        return true;
    }
    let mux = start_via_mux(state, dir[..], c.launch_id[..], flat[..], c.log_path[..], limit, files, c.mem_max);
    if mux == .Accepted { dispatched = true; return true; }
    if mux == .Unconfirmed { dispatched = true; err.append("shared supervisor start unconfirmed"); return false; }
    if mux == .Rejected { err.append("shared supervisor rejected launch"); return false; }
    var r: i32 = -1; var w: i32 = -1;
    let worker = krun_posix::c_async_fork_pipe(-1, r, w);
    if worker == 0 { supervise(dir[..], c.launch_id[..], flat[..], c.log_path[..], limit, files, c.mem_max, w); krun_posix::c_fast_exit(1); }
    if worker < 0 { err.append("cannot start knix supervisor"); return false; }
    dispatched = true;
    defer { let _ = krun_posix::c_close(r); }
    var ack: u8[1] = [0];
    if krun_posix::poll_readable_fd(r, 5000) <= 0 || krun_posix::c_read(r, ack[0], 1) != 1 || ack[0] != 49 {
        err.append("knix supervisor start unconfirmed"); return false;
    }
    return true;
}

// Trigger live checkpoint (and optional pause/suspend) on a running knix container, fail-closed on errors.
fn checkpoint_live(state: const u8[:], cid: const u8[:], out_path: const u8[:],
                   pause_after: bool, err: u8[>..]&) -> bool {
    err.clear();
    if !krun_snapshot::is_valid_snapshot_path(out_path) {
        err.append("invalid checkpoint destination path");
        return false;
    }
    if os::file_exists(str(out_path, ".golden")) {
        err.append("golden snapshot is immutable and cannot be overwritten");
        return false;
    }
    var dir: u8[>..] = [];
    container_base_dir(state, cid, dir);
    let live = str(dir[..], "/live.ksnap");
    let ok_f = str(live[..], ".ok");
    let err_f = str(live[..], ".err");
    let req_f = str(live[..], ".req");
    let pause_f = str(live[..], ".pause");
    let _ = os::delete_file(ok_f[..]);
    let _ = os::delete_file(err_f[..]);
    if pause_after {
        if !os::write_file_atomic(pause_f[..], "1\n") { err.append("cannot write pause marker"); return false; }
    } else {
        let _ = os::delete_file(pause_f[..]);
    }
    if !os::write_file_atomic(req_f[..], "1\n") { err.append("cannot request live checkpoint"); return false; }
    let deadline = clock_ns() + 10000000000;
    while clock_ns() < deadline {
        if os::file_exists(err_f[..]) {
            var eraw: u8[>..] = [];
            let _ = os::read_file(err_f[..], eraw);
            let _ = os::delete_file(err_f[..]);
            err.append(if eraw.len > 0 { eraw[..] } else { "checkpoint rejected fail-closed" });
            return false;
        }
        if os::file_exists(ok_f[..]) && os::file_exists(live[..]) {
            let _ = os::delete_file(ok_f[..]);
            var pdir: u8[>..] = [];
            krun_posix::parent_dir(out_path, pdir);
            if pdir.len > 0 { let _ = os::make_dir_all(pdir[..]); }
            if !krun_posix::copy_file_cow(live[..], out_path, 0x180) {
                err.append("failed copying checkpoint artifact");
                return false;
            }
            if pause_after {
                let exit_f = str(dir[..], "/exit");
                let pd = clock_ns() + 5000000000;
                while clock_ns() < pd && !os::file_exists(exit_f[..]) { sleep_ms(2); }
                var code: u8[>..] = [];
                if !os::read_file(exit_f[..], code) || code[..] != "0" {
                    err.append("checkpoint saved but clean pause exit unconfirmed"); return false;
                }
                if !os::write_file_atomic(str(dir[..], "/suspended"), out_path) {
                    err.append("checkpoint saved but cannot persist pause marker"); return false;
                }
            }
            return true;
        }
        sleep_ms(2);
    }
    err.append("live checkpoint timed out");
    return false;
}

fn stop(state: const u8[:], id: const u8[:], seconds: i32, err: u8[>..]&) -> bool {
    var dir: u8[>..] = [];
    container_base_dir(state, id, dir);
    let exit_path = str(dir[..], "/exit");
    if os::file_exists(exit_path[..]) { return true; }
    var spid: i32 = -1;
    var spid_raw: u8[>..] = [];
    if os::read_file(str(dir[..], "/sup.pid"), spid_raw) {
        let p_val, pok = parse_dec_i32(spid_raw[..]);
        if pok && p_val > 1 { spid = p_val; }
    }
    if spid <= 1 || !krun_posix::pid_alive(spid) {
        err.append("supervisor unavailable, exit unconfirmed"); return false;
    }
    if !os::write_file_atomic(str(dir[..], "/stop"), str(seconds)) { err.append("cannot request stop"); return false; }
    let sigusr1: i32 = if krun_posix::is_macos() { 30 } else { 10 };
    let _ = krun_posix::c_kill(spid, sigusr1);
    let deadline = clock_ns() + ((seconds as i64) + 3) * 1000000000;
    while clock_ns() < deadline {
        if os::file_exists(exit_path[..]) { return true; }
        if !krun_posix::pid_alive(spid) { break; }
        sleep_ms(2);
    }
    // Never escalate against the supervisor. Re-read all target information
    // after the grace period and require the current launch generation.
    if os::file_exists(exit_path[..]) { return true; }
    var child: u8[>..] = []; var identity: u8[>..] = [];
    var c = krun_cri_store::ContainerRecord {};
    if !os::read_file(str(dir[..], "/child.pid"), child) ||
       !os::read_file(str(dir[..], "/supervisor"), identity) ||
       !krun_cri_store::load_container(state, id, c) || c.launch_id.len != 32 {
        err.append("cannot confirm child ownership"); return false;
    }
    let cpid, valid = parse_dec_i32(child[..]);
    let suffix = str(":", c.launch_id[..], ":", spid, ":", cpid);
    if !valid || cpid <= 1 || cpid == spid ||
       (identity[..] != str("mux", suffix) && identity[..] != str("single", suffix)) {
        err.append("supervisor generation changed"); return false;
    }
    if !os::file_exists(exit_path[..]) { let _ = krun_posix::c_kill(cpid, 9); }
    let reap_dl = clock_ns() + 500000000;
    while clock_ns() < reap_dl {
        if os::file_exists(exit_path[..]) { return true; }
        sleep_ms(2);
    }
    err.append("container exit unconfirmed"); return false;
}

fn read_stats(state: const u8[:], id: const u8[:], us: i64&, memory: i64&) -> bool {
    var raw: u8[>..] = [];
    if !os::read_file(str(state, "/containers/", id, "/stats"), raw) { return false; }
    var n: i64 = 0;
    for ch in raw[..] {
        if ch == 32 { us = n * 1000; n = 0; }
        else if ch >= 48 && ch <= 57 { n = n*10 + ch - 48; }
        else { return false; }
    }
    memory = n;
    return true;
}

// Execute an ELF64 PIE with one RX segment and a Linux exit(37) syscall.
// The distinct exit status excludes wrappers that return success without running it.
fn probe(state: const u8[:], bin: const u8[:], route: const u8[:] = "") -> bool {
    var arch: u8[>..] = []; let _ = host_arch(arch);
    let arm = arch[..] == "arm64" || arch[..] == "aarch64";
    if !arm && arch[..] != "amd64" && arch[..] != "x86_64" { return false; }
    var elf: u8[>..] = []; elf.resize(120,0);
    elf[0]=127; elf[1]='E'; elf[2]='L'; elf[3]='F';
    elf[4]=2; elf[5]=1; elf[6]=1;
    elf[16]=3; elf[18]=if arm { 183 } else { 62 }; elf[20]=1;
    elf[24]=120; elf[32]=64; elf[52]=64; elf[54]=56; elf[56]=1;
    elf[64]=1; elf[68]=5; elf[114]=1;
    let a64: u8[12] = [160,4,128,210,168,11,128,210,1,0,0,212];
    // Keep the x86-64 probe on the instruction subset accepted by the
    // Windows knix decoder. The shorter mov/exit sequence is rejected by
    // older Windows builds before it reaches the exit syscall.
    let x64: u8[89] = [187,1,0,0,0,191,2,0,0,0,137,222,49,210,184,41,0,0,0,15,5,
                       137,199,72,141,53,43,0,0,0,186,16,0,0,0,184,42,0,0,0,15,5,
                       186,8,0,0,0,184,1,0,0,0,15,5,255,195,131,251,3,117,200,
                       191,37,0,0,0,184,60,0,0,0,15,5,2,0,35,130,10,88,0,3,0,0,0,0,0,0,0,0];
    if route.len > 0 { krun_network_probe::code(arm,elf); }
    else if arm { elf.append(a64[..]); }
    else { elf.append(x64[..]); }
    if elf.len > 255 { return false; }
    elf[96]=elf.len as u8; elf[104]=elf[96];
    var nonce: u8[>..] = [];
    if !krun_posix::random_hex(32,nonce) { return false; }
    let path = str(state,"/.probe-",nonce[..]);
    if !os::write_file(path[..],elf[..]) { return false; }
    defer { let _ = os::delete_file(path[..]); }
    let mode = str("pod:",route);
    let argv: const u8[:][6] = [bin,"run","--net",if route.len > 0 { mode[..] } else { "offline" },"--",path[..]];
    var out: u8[>..] = []; var err: u8[>..] = []; var timeout = false;
    var flat: u8[>..] = [];
    for a in argv { flat.append(a); flat.push(0); }
    let rc = if krun_posix::is_windows() {
        krun_posix::c_probe_exec(flat[0], flat.len, 2000)
    } else {
        krun_posix::run_capture(argv[..],"","",true,"",2000,out,err,timeout)
    };
    return rc == 37 && !timeout;
}

// Separate probe network so checks never reserve a workload IP or publish a host port.
fn network_probe(state: const u8[:], bin: const u8[:]) -> bool {
    var network: u8[>..] = []; var sid: u8[>..] = [];
    if !krun_posix::random_hex(24,network) || !krun_posix::random_hex(32,sid) { return false; }
    let src = krun_cri_net::route(network[..],0x0a580002,sid[..]);
    let dst = krun_cri_net::route(network[..],0x0a580003,sid[..]);
    if !krun_cri_net::manage_directory(src[..],1) { return false; }
    defer { let _ = krun_cri_net::manage_directory(src[..],2); }
    if !krun_cri_net::manage_directory(dst[..],1) { return false; }
    defer { let _ = krun_cri_net::manage_directory(dst[..],2); }
    let dir = krun_cri_net::directory(dst[..]);
    let tcp = krun_posix::unix_listen(str(dir[..],"/t9090"));
    if tcp < 0 { return false; }
    defer { let _ = krun_posix::c_close(tcp); }
    let udp = krun_posix::c_socket(1,2,0);
    if udp < 0 { return false; }
    defer { let _ = krun_posix::c_close(udp); }
    var addr: u8[110] = [0;110];
    let n,ok = krun_posix::build_sockaddr_un(str(dir[..],"/u9090"),addr);
    if !ok { return false; }
    let brc = krun_posix::c_bind(udp,addr[0],n);
    if brc != 0 { return false; }
    if !probe(state,bin,src[..]) { return false; }
    let conn = krun_posix::unix_accept(tcp,0);
    if conn < 0 { return false; }
    defer { let _ = krun_posix::c_close(conn); }
    let expected: u8[8] = [2,0,35,130,10,88,0,3];
    var data: u8[8] = [0;8];
    return krun_posix::poll_readable_fd(conn,0)>0 && krun_posix::read_exact_fd(conn,data[..]) &&
           data[..] == expected[..] && krun_posix::poll_readable_fd(udp,0)>0 &&
           krun_posix::c_read(udp,data[0],8)==8 && data[..] == expected[..];
}
