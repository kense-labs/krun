namespace krun_knix;

import std;
import os;
import domain.oci;
import infrastructure.posix;
import infrastructure.image_tree;
import infrastructure.oci_store;
import infrastructure.cri_store;
import infrastructure.cri_net;
import infrastructure.network_probe;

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
       pfile_real[..canonical_root.len] != canonical_root[..] || pfile_real[canonical_root.len] != 47 {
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

fn snapshot(image: const u8[:], root: const u8[:]) -> bool {
    var queue: u8[>..] = [];
    var links: SnapshotLink[>..] = [];
    queue.push(0);
    var cursor: i64 = 0;
    while cursor < queue.len {
        var next = cursor;
        while next < queue.len && queue[next] != 0 { next += 1; }
        let src = str(image, queue[cursor..next]);
        let dst = str(root, queue[cursor..next]);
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
            let from = str(src, "/", name);
            let to = str(dst, "/", name);
            var target: u8[>..] = [];
            if readlink(from[..], target) {
                if !krun_oci::is_symlink_within_rootfs(from[image.len+1..],target[..]) { return false; }
                // An absolute image link is rooted at the guest snapshot.
                var link: u8[>..] = [];
                krun_image_tree::project_link(src[image.len..],target[..],link);
                if !symlink(link[..], to[..]) { return false; }
            } else if os::is_dir(from[..]) {
                queue.append(from[image.len..]); queue.push(0);
            } else {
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

fn cleanup_snapshot(state: const u8[:], id: const u8[:]) -> bool {
    var dir: u8[>..] = [];
    container_base_dir(state, id, dir);
    return !os::is_dir(dir[..]) || os::remove_dir_all(dir[..]);
}

fn arg(flat: u8[>..]&, v: const u8[:]) {
    flat.append(v); flat.push(0);
}

fn resolve_entry_file(root: const u8[:], guest: const u8[:], out: u8[>..]&, hdr_out: u8[>..]&) -> i32 {
    // Returns: 1 = ELF64, 2 = Shebang (#!) script, 0 = invalid/missing
    var canonical: u8[>..] = [];
    if !realpath(root, canonical) || canonical.len < 2 { return 0; }
    let path = str(canonical[..], "/", guest);
    out.clear();
    hdr_out.clear();
    if !realpath(path[..], out) || out.len <= canonical.len || out[canonical.len] != 47 ||
       out[..canonical.len] != canonical[..] || !os::file_exists(out[..]) { return 0; }
    let fd = os_reader::open(out[..]);
    if fd == 0 { return 0; }
    defer os_reader::close(fd);
    let n = os_reader::read(fd, hdr_out, 256);
    if n >= 64 && hdr_out[0] == 127 && hdr_out[1..4] == "ELF" && hdr_out[4] == 2 { return 1; }
    if n >= 4 && hdr_out[0] == 35 && hdr_out[1] == 33 { return 2; }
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

fn command(c: const krun_cri_store::ContainerRecord&, argv: const u8[:], env_extra: const u8[:],
           tty: bool, flat: u8[>..]&, err: u8[>..]&) -> bool {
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
        eff_argv.append(argv);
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
    if tty && krun_posix::is_linux() { arg(flat, "--tty"); }
    arg(flat, "--uid"); arg(flat, str(uid)); arg(flat, "--gid"); arg(flat, str(gid));
    // Host loopback is shared and cannot provide Pod isolation.
    arg(flat, "--hostname"); arg(flat,c.hostname[..]);
    arg(flat, "--net"); arg(flat, str("pod:",c.route[..]));
    arg(flat, "--timeout"); arg(flat, "259290000");
    if c.mem_max > 0 {
        let mb = max(1, c.mem_max / 1048576);
        arg(flat, "--mem-limit"); arg(flat, str(mb));
    }
    if c.pids_max > 0 && c.pids_max <= 64 { arg(flat, "--max-procs"); arg(flat, str(c.pids_max)); }
    if c.workdir.len > 0 && c.workdir[..] != "/" { arg(flat, "--cwd"); arg(flat, c.workdir[..]); }
    var base: u8[>..] = [];
    krun_posix::parent_dir(root,base);
    let shm = str(base[..],"/shm");
    if !os::make_dir_all(shm[..]) { err.append("cannot prepare private /dev/shm"); return false; }
    arg(flat,"--rw-dir"); arg(flat,"/dev/shm"); arg(flat,shm[..]);
    if !c.readonly_rootfs {
        let layer = str(base[..],"/upper");
        if !os::make_dir_all(layer[..]) { err.append("cannot prepare private root layer"); return false; }
        arg(flat,"--rw-dir"); arg(flat,"/"); arg(flat,layer[..]);
    }
    var names: u8[>..] = [];
    if !os::list_dir(root, names) { err.append("cannot enumerate snapshot"); return false; }
    var p: i64 = 0;
    while p < names.len {
        var e = p;
        while e < names.len && names[e] != 10 { e += 1; }
        let name = names[p..e]; p = e + 1;
        if name.len == 0 || name == "." || name == ".." || name == "sys" || name == "proc" || name == "dev" { continue; }
        let path = str(root, "/", name);
        if os::is_dir(path[..]) { arg(flat, if c.readonly_rootfs || krun_oci::immutable_code_dir(name) { "--ro-dir" } else { "--rw-dir" }); }
        else { arg(flat, "--ro"); }
        arg(flat, str("/", name)); arg(flat, path[..]);
    }
    p = 0;
    while p < c.binds_nul.len {
        var e = p; var a: i64 = -1; var b: i64 = -1;
        while e < c.binds_nul.len && c.binds_nul[e] != 0 {
            if c.binds_nul[e] == 9 { if a < 0 { a = e; } else { b = e; } }
            e += 1;
        }
        if a <= p || b <= a+1 || b+2 != e { err.append("invalid mount"); return false; }
        arg(flat, if c.binds_nul[b+1] == 49 { "--ro-dir" } else { "--rw-dir" });
        arg(flat, c.binds_nul[a+1..b]); arg(flat, c.binds_nul[p..a]);
        p = e+1;
    }
    var envv: u8[>..] = [];
    let _ = krun_oci::merge_oci_env_nul(c.env_nul[..], env_extra, envv);
    p = 0;
    while p < envv.len {
        var e = p;
        while e < envv.len && envv[e] != 0 { e += 1; }
        if e > p { arg(flat, "--env"); arg(flat, envv[p..e]); }
        p = e + 1;
    }
    arg(flat,"--elf"); arg(flat,resolved[..]);
    arg(flat,"--"); flat.append(eff_argv[..]);
    if eff_argv.len > 0 && eff_argv[eff_argv.len-1] != 0 { flat.push(0); }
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

fn supervise(dir: const u8[:], launch: const u8[:], flat: const u8[:], log: const u8[:], max_bytes: i64, files: i32, memory_limit: i64, ack: i32) {
    if krun_posix::c_sup_wake_init() != 0 { krun_posix::c_fast_exit(126); return; }
    let _ = os::write_file_atomic(str(dir, "/sup.pid"), str(getpid()));
    let jid = krun_posix::job_spawn(flat, "", "", "", 0, 0, 0, -1, false);
    if jid <= 0 { krun_posix::c_fast_exit(126); return; }
    let started = krun_cri_store::wall_now_ns();
    let stop = str(dir, "/stop");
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
        if memory_limit > 0 && !finished && !killed_for_memory && clock_ns() >= next_memory {
            if krun_posix::c_proc_rss_bytes(jid) > memory_limit {
                killed_for_memory = krun_posix::c_proc_signal(jid,9) == 0;
            }
            next_memory = clock_ns() + 10000000;
        }
        if clock_ns() >= next_stats || finished {
            var ms: i64 = 0; var peak: i64 = 0; var procs: i64 = 0; var killed: i32 = 0;
            let _ = krun_posix::c_proc_metrics(jid, ms, peak, procs, killed);
            let rss = if finished { 0 } else { krun_posix::c_proc_rss_bytes(jid) };
            let _ = os::write_file_atomic(stats[..], str(ms, " ", max(rss, 0)));
            if !finished && deadline == 0 { answer_recovery(dir,launch,jid,started); }
            next_stats = clock_ns() + 1000000000;
        }
        if finished {
            if so <= 0 && se <= 0 { break; }
            continue;
        }
        if krun_posix::c_proc_poll_exit(jid, code) != 0 { finished = true; continue; }
        if deadline == 0 && os::file_exists(stop[..]) {
            data.clear();
            if os::read_file(stop[..], data) {
                let seconds, ok = parse_dec_i32(data[..]);
                if ok && seconds >= 0 {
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
            if memory_limit > 0 && !killed_for_memory { wait_ms = 10; }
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

fn start(state: const u8[:], c: krun_cri_store::ContainerRecord&, limit: i64, files: i32,
         err: u8[>..]&, dispatched: bool&) -> bool {
    dispatched = false;
    var flat: u8[>..] = [];
    if !command(c, c.argv_nul[..], "", false, flat, err) { return false; }
    var parent: u8[>..] = [];
    krun_posix::parent_dir(c.log_path[..], parent);
    if !os::make_dir_all(parent[..]) { err.append("cannot create log directory"); return false; }
    var dir: u8[>..] = [];
    container_base_dir(state, c.id[..], dir);
    var r: i32 = -1; var w: i32 = -1;
    // Revoke retry permission durably before a supervisor can exist.
    c.launch_prepared = false;
    if !krun_cri_store::save_container(state,c) { err.append("cannot persist launch claim"); return false; }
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

fn stop(state: const u8[:], id: const u8[:], seconds: i32, err: u8[>..]&) -> bool {
    var dir: u8[>..] = [];
    container_base_dir(state, id, dir);
    let exit_path = str(dir[..], "/exit");
    if os::file_exists(exit_path[..]) { return true; }
    if !os::write_file_atomic(str(dir[..], "/stop"), str(seconds)) { err.append("cannot request stop"); return false; }
    var spid_raw: u8[>..] = [];
    if os::read_file(str(dir[..], "/sup.pid"), spid_raw) {
        let spid, spok = parse_dec_i32(spid_raw[..]);
        if spok && spid > 1 {
            let sigusr1: i32 = if krun_posix::is_macos() { 30 } else { 10 };
            let _ = krun_posix::c_kill(spid, sigusr1);
        }
    }
    let deadline = clock_ns() + ((seconds as i64) + 3) * 1000000000;
    while clock_ns() < deadline {
        if os::file_exists(exit_path[..]) { return true; }
        sleep_ms(1);
    }
    err.append("knix exit unconfirmed"); return false;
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
    let x64: u8[12] = [191,37,0,0,0,184,60,0,0,0,15,5];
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
    return krun_posix::run_capture(argv[..],"","",true,"",2000,out,err,timeout) == 37 && !timeout;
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
    if !ok || krun_posix::c_bind(udp,addr[0],n) != 0 || !probe(state,bin,src[..]) { return false; }
    let conn = krun_posix::unix_accept(tcp,0);
    if conn < 0 { return false; }
    defer { let _ = krun_posix::c_close(conn); }
    let expected: u8[8] = [2,0,35,130,10,88,0,3];
    var data: u8[8] = [0;8];
    return krun_posix::poll_readable_fd(conn,0)>0 && krun_posix::read_exact_fd(conn,data[..]) &&
           data[..] == expected[..] && krun_posix::poll_readable_fd(udp,0)>0 &&
           krun_posix::c_read(udp,data[0],8)==8 && data[..] == expected[..];
}
