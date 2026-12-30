namespace krun_oci_runtime;

import std;
import os;
import json;
import src.domain.oci;
import src.domain.cri;
import src.domain.net_policy;
import src.infrastructure.posix;
import src.infrastructure.machine_store;
import src.infrastructure.oci_store;
import kcli;

// Pure-K DDD Application Service for OCI Runtime Specification execution via Zero-HV `./knix`.
// Supports: spec, unpack, create, start, run, state, kill, delete, list.

struct OciCommands {
    c_oci:    i64 = -1,
    c_spec:   i64 = -1,
    c_pull:   i64 = -1,
    c_unpack: i64 = -1,
    c_create: i64 = -1,
    c_start:  i64 = -1,
    c_run:    i64 = -1,
    c_state:  i64 = -1,
    c_kill:   i64 = -1,
    c_delete: i64 = -1,
    c_list:   i64 = -1,
    f_spec_out:      i64 = -1,
    f_spec_net:      i64 = -1,
    f_pull_layout:   i64 = -1,
    f_pull_insecure: i64 = -1,
    f_unp_layout:    i64 = -1,
    f_unp_bundle:    i64 = -1,
    f_cre_bundle:    i64 = -1,
    f_st_timeout:    i64 = -1,
    f_st_net:        i64 = -1,
    f_st_detach:     i64 = -1,
    f_run_image:     i64 = -1,
    f_run_insecure:  i64 = -1,
    f_run_layout:    i64 = -1,
    f_run_bundle:    i64 = -1,
    f_run_timeout:   i64 = -1,
    f_run_net:       i64 = -1,
    f_del_force:     i64 = -1,
}

fn register_oci_commands(app: kcli::AppSpec&) -> OciCommands {
    var o = OciCommands {};
    o.c_oci = kcli::ensure_command_path(app, "oci", "OCI runtime container lifecycle commands");
    app.commands[o.c_oci].require_subcommand = true;

    o.c_spec = kcli::ensure_command_path(app, "oci spec", "Generate an OCI config.json");
    app.commands[o.c_spec].max_args = -1;
    app.commands[o.c_spec].passthrough = true;
    app.commands[o.c_spec].passthrough_after = 1;
    o.f_spec_out = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_spec, name: "output", short: 'o', kind: kcli::KIND_TEXT, value_name: "PATH", default_value: "config.json", has_default: true, summary: "Output config.json path", .. });
    o.f_spec_net = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_spec, name: "net", kind: kcli::KIND_TEXT, value_name: "MODE", summary: "Network mode", .. });

    o.c_pull = kcli::ensure_command_path(app, "oci pull", "Pull an OCI image from a registry");
    app.commands[o.c_pull].max_args = 1;
    o.f_pull_layout = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_pull, name: "layout", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Target OCI layout directory", .. });
    o.f_pull_insecure = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_pull, name: "insecure", kind: kcli::KIND_SWITCH, summary: "Allow insecure HTTP registry", .. });

    o.c_unpack = kcli::ensure_command_path(app, "oci unpack", "Unpack an OCI image layout into a bundle");
    o.f_unp_layout = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_unpack, name: "layout", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Source OCI layout directory", .. });
    o.f_unp_bundle = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_unpack, name: "bundle", short: 'b', kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Destination bundle directory", .. });

    o.c_create = kcli::ensure_command_path(app, "oci create", "Create an OCI container");
    app.commands[o.c_create].max_args = 1;
    o.f_cre_bundle = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_create, name: "bundle", short: 'b', kind: kcli::KIND_TEXT, value_name: "DIR", default_value: ".", has_default: true, summary: "OCI bundle directory", .. });

    o.c_start = kcli::ensure_command_path(app, "oci start", "Start a created OCI container");
    app.commands[o.c_start].max_args = 1;
    o.f_st_timeout = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_start, name: "timeout", kind: kcli::KIND_TEXT, value_name: "MS", summary: "Guest execution timeout in milliseconds (100-119000)", .. });
    o.f_st_net = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_start, name: "net", kind: kcli::KIND_TEXT, value_name: "MODE", summary: "Override network mode", .. });
    o.f_st_detach = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_start, name: "detach", short: 'd', kind: kcli::KIND_SWITCH, summary: "Run container detached", .. });

    o.c_run = kcli::ensure_command_path(app, "oci run", "Create, run, and clean up an OCI container");
    app.commands[o.c_run].max_args = 1;
    o.f_run_image = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "image", kind: kcli::KIND_TEXT, value_name: "REF", summary: "Registry image reference", .. });
    o.f_run_insecure = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "insecure", kind: kcli::KIND_SWITCH, summary: "Allow insecure registry", .. });
    o.f_run_layout = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "layout", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "OCI layout directory", .. });
    o.f_run_bundle = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "bundle", short: 'b', kind: kcli::KIND_TEXT, value_name: "DIR", summary: "OCI bundle directory", .. });
    o.f_run_timeout = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "timeout", kind: kcli::KIND_TEXT, value_name: "MS", summary: "Guest execution timeout in milliseconds (100-119000)", .. });
    o.f_run_net = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_run, name: "net", kind: kcli::KIND_TEXT, value_name: "MODE", summary: "Override network mode", .. });

    o.c_state = kcli::ensure_command_path(app, "oci state", "Query OCI container state");
    app.commands[o.c_state].max_args = 1;

    o.c_kill = kcli::ensure_command_path(app, "oci kill", "Send a signal to a running OCI container");
    app.commands[o.c_kill].max_args = 2;

    o.c_delete = kcli::ensure_command_path(app, "oci delete", "Delete an OCI container");
    app.commands[o.c_delete].max_args = 1;
    o.f_del_force = kcli::app_add_flag(app, kcli::FlagSpec { command: o.c_delete, name: "force", short: 'f', kind: kcli::KIND_SWITCH, summary: "Force delete running/missing container", .. });

    o.c_list = kcli::ensure_command_path(app, "oci list", "List OCI containers", "ls");
    return o;
}

fn resolve_rootfs_dir(bundle_dir: const u8[:], root_rel: const u8[:], out: u8[>..]&) {
    out.clear();
    if root_rel.len > 0 && root_rel[0] == 47 {
        out.append(root_rel);
    } else if root_rel.len > 0 {
        krun_posix::join_path(bundle_dir, root_rel, out);
    } else {
        krun_posix::join_path(bundle_dir, "rootfs", out);
    }
}

fn cmd_oci_spec_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let dst = kcli::resolved_text(inv, o.f_spec_out);
    let net_m = kcli::resolved_text(inv, o.f_spec_net);
    var args_v: const u8[:][>..] = [];
    var env_v: const u8[:][>..] = [];
    for i in inv.positionals.len {
        args_v.push(kcli::positional_text(inv, i));
    }
    if !krun_oci_store::write_oci_config_file(dst, args_v[..], env_v[..], "/", false, net_m) {
        write_stderr("krun oci: failed to write config.json\n");
        return 1;
    }
    return 0;
}

fn cmd_oci_unpack_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let layout = kcli::resolved_text(inv, o.f_unp_layout);
    let bundle = kcli::resolved_text(inv, o.f_unp_bundle);
    if layout.len == 0 || bundle.len == 0 {
        write_stderr("krun oci unpack: --layout and --bundle are required\n");
        return 2;
    }
    var err: u8[>..] = [];
    if !krun_oci_store::unpack_oci_layout(layout, bundle, err) {
        write_stderr(str("krun oci unpack: ", err[..], "\n"));
        return 1;
    }
    return 0;
}

// The owner holds the lock through final status publication. Keep the
// lock outside the removable directory so delete cannot race a fresh run.
fn oci_owner_lock(id: const u8[:]) -> i32 {
    var root: u8[>..] = [];
    krun_oci_store::oci_containers_root(root);
    if !os::make_dir_all(root[..]) { return -1; }
    var path: u8[>..] = [];
    krun_posix::make_cstr(str(root[..], "/.owner-", id), path);
    return krun_posix::c_cri_lock(path[0]);
}

fn reserve_oci(id: const u8[:], dir: u8[>..]&) -> bool {
    krun_oci_store::oci_container_dir(id, dir);
    if krun_posix::reserve_dir(dir[..]) { return true; }
    write_stderr(str("krun oci: cannot reserve container id: ", id, "\n")); return false;
}

fn cmd_oci_create_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let id = kcli::positional_text(inv, 0);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci create: invalid container id\n");
        return 1;
    }
    let fd = oci_owner_lock(id);
    if fd < 0 { return 1; }
    defer { let _ = krun_posix::c_close(fd); }
    var owned: u8[>..] = [];
    if !reserve_oci(id, owned) { return 1; }
    var published = false;
    defer { if !published { let _ = os::remove_dir_all(owned[..]); } }
    let bundle_raw = kcli::resolved_text(inv, o.f_cre_bundle);
    var bundle_abs: u8[>..] = [];
    let bundle: const u8[:] = if realpath(bundle_raw, bundle_abs) { bundle_abs[..] } else { bundle_raw };

    var cfg_p: u8[>..] = [];
    krun_posix::join_path(bundle, "config.json", cfg_p);
    var spec = krun_oci_store::OciSpec {};
    var err: u8[>..] = [];
    if !krun_oci_store::load_oci_config(cfg_p[..], spec, err) {
        write_stderr(str("krun oci create: ", err[..], "\n"));
        return 1;
    }
    var rootfs: u8[>..] = [];
    resolve_rootfs_dir(bundle, krun_machine::fs_view(spec.root_path), rootfs);
    if !os::is_dir(rootfs[..]) {
        write_stderr(str("krun oci create: rootfs directory not found: ", rootfs[..], "\n"));
        return 1;
    }

    let next_st, ok = krun_oci::oci_state_transition(.Creating, 1, false);
    if !ok { return 1; }
    var rec = krun_oci_store::OciContainerRecord { status: next_st, pid: 0, exit_code: 0 };
    krun_machine::fs_set(rec.oci_version, krun_machine::fs_view(spec.oci_version));
    krun_machine::fs_set(rec.id, id);
    krun_machine::fs_set(rec.bundle, bundle);
    if !krun_oci_store::save_container_state(rec) {
        write_stderr("krun oci create: failed to persist state.json\n");
        return 1;
    }
    published = true;
    krun_machine::emit_audit("oci_create", id, "ok", bundle);
    return 0;
}

fn valid_oci_timeout(timeout: const u8[:]) -> bool {
    var ms: i64 = 0;
    for c in timeout {
        if c < 48 || c > 57 || ms > 11900 { return false; }
        ms = ms * 10 + (c - 48);
    }
    return ms >= 100 && ms <= 119000;
}

fn execute_oci_container(rec: krun_oci_store::OciContainerRecord&, net_override: const u8[:], timeout: const u8[:]) -> i64 {
    let id = krun_machine::fs_view(rec.id);
    let bundle = krun_machine::fs_view(rec.bundle);
    var cfg_p: u8[>..] = [];
    krun_posix::join_path(bundle, "config.json", cfg_p);
    var spec = krun_oci_store::OciSpec {};
    var err: u8[>..] = [];
    if !krun_oci_store::load_oci_config(cfg_p[..], spec, err) {
        write_stderr(str("krun oci start: ", err[..], "\n"));
        return 1;
    }
    var rootfs: u8[>..] = [];
    resolve_rootfs_dir(bundle, krun_machine::fs_view(spec.root_path), rootfs);

    let net_mode: const u8[:] = if net_override.len > 0 { net_override }
                                else if spec.net_mode.len > 0 { krun_machine::fs_view(spec.net_mode) }
                                else { "offline" };
    let _, net_ok = krun_net_policy::parse_network_mode(net_mode);
    if !net_ok {
        write_stderr("krun oci start: invalid network mode\n");
        return 1;
    }

    var knix_p: u8[>..] = [];
    if !krun_posix::find_knix_bin(knix_p) {
        write_stderr("krun oci start: knix zero-HV runtime binary not found\n");
        return 1;
    }

    // Locate container entrypoint strictly inside canonicalized rootfs (fail-closed against .. / symlink escape).
    var rootfs_canon: u8[>..] = [];
    if !realpath(rootfs[..], rootfs_canon) || rootfs_canon.len < 2 {
        write_stderr("krun oci start: cannot canonicalize rootfs\n");
        return 1;
    }
    let prog_guest = krun_machine::fs_view(spec.args[0]);
    var prog_host: u8[>..] = [];
    if prog_guest.len > 0 && prog_guest[0] == 47 {
        krun_posix::join_path(rootfs_canon[..], prog_guest[1..], prog_host);
    } else {
        krun_posix::join_path(rootfs_canon[..], prog_guest, prog_host);
    }
    if !os::file_exists(prog_host[..]) {
        // Fallback: look in /usr/bin/<prog> and /bin/<prog> inside rootfs
        var alt: u8[>..] = [];
        krun_posix::join_path(rootfs_canon[..], str("bin/", prog_guest), alt);
        if os::file_exists(alt[..]) { prog_host.clear(); prog_host.append(alt[..]); }
        else {
            krun_posix::join_path(rootfs_canon[..], str("usr/bin/", prog_guest), alt);
            if os::file_exists(alt[..]) { prog_host.clear(); prog_host.append(alt[..]); }
        }
    }
    var prog_canon: u8[>..] = [];
    if !realpath(prog_host[..], prog_canon) || !os::file_exists(prog_canon[..]) {
        write_stderr(str("krun oci start: container entrypoint not found in rootfs: ", prog_guest, "\n"));
        return 1;
    }
    let is_sep_ok = prog_canon.len > rootfs_canon.len &&
                    (prog_canon[rootfs_canon.len] == 47 || prog_canon[rootfs_canon.len] == 92);
    if !is_sep_ok || prog_canon[..rootfs_canon.len] != rootfs_canon[..] {
        write_stderr(str("krun oci start: entrypoint escapes rootfs (fail-closed): ", prog_guest, "\n"));
        return 1;
    }
    prog_host.clear();
    prog_host.append(prog_canon[..]);

    // Validate all OCI host bind mounts BEFORE transitioning state to Running (fail-closed)
    for i in spec.mount_count {
        let src = krun_machine::fs_view(spec.mounts[i].source);
        if !krun_posix::is_windows() {
            var rsrc: u8[>..] = [];
            let chk: const u8[:] = if realpath(src, rsrc) { rsrc[..] } else { src };
            if !krun_cri::validate_host_bind_path(chk) {
                write_stderr(str("krun oci start: unsafe host bind mount rejected: ", src, "\n"));
                return 1;
            }
        }
        var pol_err: u8[>..] = [];
        if !krun_machine::check_host_mount_policy(src, id, pol_err) {
            write_stderr(str("krun oci start: host bind mount denied by policy: ", pol_err[..], "\n"));
            return 1;
        }
    }

    // Transition Created -> Running
    let run_st, rok = krun_oci::oci_state_transition(rec.status, 2, false);
    if !rok {
        write_stderr(str("krun oci start: invalid state transition from ", krun_oci::oci_status_str(rec.status), "\n"));
        return 1;
    }
    // Build zero-HV `./knix run` command with rootfs mounts, OCI mounts, uid/gid, cwd, env, limits
    var flat: u8[>..] = [];
    flat.append(knix_p[..]); flat.push(0);
    flat.append("run"); flat.push(0);
    if timeout.len > 0 {
        flat.append("--timeout"); flat.push(0); flat.append(timeout); flat.push(0);
    }
    flat.append("--uid"); flat.push(0); flat.append(str(spec.uid)); flat.push(0);
    flat.append("--gid"); flat.push(0); flat.append(str(spec.gid)); flat.push(0);
    flat.append("--net"); flat.push(0); flat.append(net_mode); flat.push(0);
    if net_mode == "online" {
        flat.append("--block-private"); flat.push(0);
    }
    if spec.memory_limit >= 1048576 {
        flat.append("--mem-limit"); flat.push(0);
        flat.append(str(spec.memory_limit / 1048576)); flat.push(0);
    }
    if spec.pids_limit > 0 {
        flat.append("--max-procs"); flat.push(0);
        flat.append(str(spec.pids_limit)); flat.push(0);
    }
    let cwd_v = krun_machine::fs_view(spec.cwd);
    if cwd_v.len > 0 && cwd_v[0] == 47 && cwd_v != "/" {
        flat.append("--cwd"); flat.push(0); flat.append(cwd_v); flat.push(0);
    }

    // Mount top-level subdirectories of rootfs cleanly into guest namespace
    var listing: u8[>..] = [];
    if os::list_dir(rootfs[..], listing) {
        var pos: i64 = 0;
        var entry_host: u8[>..] = [];
        var entry_guest: u8[>..] = [];
        while pos < listing.len {
            var nl = pos;
            while nl < listing.len && listing[nl] != 10 { nl += 1; }
            let nm = listing[pos..nl];
            pos = nl + 1;
            if nm.len == 0 || nm == "proc" || nm == "dev" || nm == "sys" { continue; }
            krun_posix::join_path(rootfs[..], nm, entry_host);
            entry_guest.clear();
            entry_guest.push(47);
            entry_guest.append(nm);
            if os::is_dir(entry_host[..]) {
                let use_ro = spec.root_readonly || krun_posix::is_windows() || krun_oci::immutable_code_dir(nm);
                flat.append(if use_ro { "--ro-dir" } else { "--rw-dir" }); flat.push(0);
                flat.append(entry_guest[..]); flat.push(0);
                flat.append(entry_host[..]); flat.push(0);
            } else if os::file_exists(entry_host[..]) {
                flat.append("--ro"); flat.push(0);
                flat.append(entry_guest[..]); flat.push(0);
                flat.append(entry_host[..]); flat.push(0);
            }
        }
    }

    // Apply OCI bind mounts from config.json (already validated above)
    for i in spec.mount_count {
        let src = krun_machine::fs_view(spec.mounts[i].source);
        let dst = krun_machine::fs_view(spec.mounts[i].destination);
        if os::is_dir(src) {
            flat.append(if spec.mounts[i].read_only { "--ro-dir" } else { "--rw-dir" }); flat.push(0);
            flat.append(dst); flat.push(0);
            flat.append(src); flat.push(0);
        }
    }

    for i in spec.env_count {
        flat.append("--env"); flat.push(0);
        flat.append(krun_machine::fs_view(spec.env[i])); flat.push(0);
    }

    flat.append("--"); flat.push(0);
    flat.append(prog_host[..]); flat.push(0);
    for i in 1..spec.arg_count {
        flat.append(krun_machine::fs_view(spec.args[i])); flat.push(0);
    }

    var env_knix: u8[>..] = [];
    if krun_posix::is_windows() {
        let win_sys = ["PATH", "SYSTEMROOT", "SystemDrive", "TEMP", "TMP", "COMSPEC", "LOCALAPPDATA", "USERPROFILE",
                       "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
                       "SSL_CERT_FILE", "CURL_CA_BUNDLE"];
        var wv: u8[>..] = [];
        for wk in win_sys {
            wv.clear();
            if env(wk, wv) && wv.len > 0 {
                env_knix.append(wk); env_knix.push(61); env_knix.append(wv[..]); env_knix.push(0);
            }
        }
    }
    var empty_in: u8[0] = [];
    let jid = krun_posix::job_spawn(flat[..], "", env_knix[..], empty_in[..], 0, 0, 0, -1, false);
    if jid <= 0 {
        write_stderr("krun oci start: failed to spawn knix container process\n");
        return 126;
    }
    rec.status = run_st;
    rec.pid = getpid();
    rec.owner = rec.pid;
    if !krun_oci_store::save_container_state(rec) {
        let _ = krun_posix::c_proc_signal(jid, 9);
        krun_posix::c_proc_close(jid);
        write_stderr("krun oci: cannot publish running state\n"); return 1;
    }
    var cd: u8[>..] = [];
    krun_oci_store::oci_container_dir(id, cd);
    let request = str(cd[..], "/signal-", rec.owner);
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var code: i32 = 0;
    while true {
        out_buf.clear();
        if krun_posix::proc_read_out_vec(jid, out_buf, 65536) > 0 { write_stdout(out_buf[..]); }
        err_buf.clear();
        if krun_posix::proc_read_err_vec(jid, err_buf, 65536) > 0 { write_stderr(err_buf[..]); }
        if krun_posix::c_proc_poll_exit(jid, code) != 0 {
            out_buf.clear();
            while krun_posix::proc_read_out_vec(jid, out_buf, 65536) > 0 {
                write_stdout(out_buf[..]);
                out_buf.clear();
            }
            err_buf.clear();
            while krun_posix::proc_read_err_vec(jid, err_buf, 65536) > 0 {
                write_stderr(err_buf[..]);
                err_buf.clear();
            }
            break;
        }
        // Only this process owns the platform job slot. A control CLI
        // never signals the supervisor PID in place of its guest.
        if os::file_exists(request) {
            var raw: u8[>..] = [];
            if os::read_file(request, raw) {
                let sig: i32 = if raw[..] == "9" { 9 } else if raw[..] == "2" { 2 }
                               else if raw[..] == "15" { 15 } else { 0 };
                if sig != 0 && sig != rec.signal_sent && krun_posix::c_proc_signal(jid, sig) == 0 {
                    rec.signal_sent = sig;
                }
            }
        }
        let _ = krun_posix::c_proc_wait_io(jid, 25);
    }
    krun_posix::c_proc_close(jid);

    let stop_st, _ = krun_oci::oci_state_transition(rec.status, 3, false);
    rec.status = stop_st;
    rec.pid = 0;
    rec.exit_code = code;
    if !krun_oci_store::save_container_state(rec) {
        write_stderr("krun oci: cannot persist exit status\n"); return 1;
    }
    // A one-shot run removes its state on return. Give the controller time
    // to read the final record and acknowledge it by removing the request.
    if rec.signal_sent > 0 {
        for i in 100 {
            if !os::file_exists(request) { break; }
            sleep_ms(5);
        }
    }
    krun_machine::emit_audit("oci_start", id, if code == 0 { "ok" } else { "nonzero" }, str("exit=", code));
    return code as i64;
}

fn start_owned(id: const u8[:], net_ov: const u8[:], timeout: const u8[:]) -> i64 {
    let fd = oci_owner_lock(id);
    if fd < 0 { write_stderr("krun oci: container busy\n"); return 1; }
    defer { let _ = krun_posix::c_close(fd); }
    var rec = krun_oci_store::OciContainerRecord {};
    if !krun_oci_store::load_container_state(id, rec) || rec.status != .Created { return 1; }
    let rc = execute_oci_container(rec, net_ov, timeout);
    if rec.status == .Created {
        rec.status = .Stopped;
        rec.exit_code = rc as i32;
        if !krun_oci_store::save_container_state(rec) { return 1; }
    }
    return rc;
}

fn await_start(id: const u8[:], pid: i32) -> i64 {
    if pid <= 0 { return 1; }
    let deadline = clock_ns() + 5000000000;
    while clock_ns() < deadline {
        var rec = krun_oci_store::OciContainerRecord {};
        if !krun_oci_store::load_container_state(id, rec) { return 1; }
        // The owner survives in Stopped, including immediate guest exits.
        if rec.owner == pid { return 0; }
        if rec.status != .Created || !krun_posix::pid_alive(pid) { break; }
        var code: i32 = 0;
        if !krun_posix::is_windows() && krun_posix::c_waitpid_nonblock(pid, code) == 1 {
            if krun_oci_store::load_container_state(id, rec) && rec.owner == pid { return 0; }
            break;
        }
        sleep_ms(5);
    }
    write_stderr("krun oci: detached startup not confirmed, inspect state before retrying\n");
    return 1;
}

fn cmd_oci_start_kcli(inv: const kcli::Invocation&, o: const OciCommands&, prog0: const u8[:]) -> i64 {
    let id = kcli::positional_text(inv, 0);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci start: invalid container id\n");
        return 1;
    }
    var rec = krun_oci_store::OciContainerRecord {};
    if !krun_oci_store::load_container_state(id, rec) {
        write_stderr(str("krun oci start: container not found: ", id, "\n"));
        return 1;
    }
    let timeout = kcli::resolved_text(inv, o.f_st_timeout);
    if timeout.len > 0 && !valid_oci_timeout(timeout) {
        write_stderr("krun oci: --timeout requires 100-119000 milliseconds\n");
        return 2;
    }
    let net_ov = kcli::resolved_text(inv, o.f_st_net);
    let detach = kcli::resolved_active(inv, o.f_st_detach);
    if detach {
        if krun_posix::is_windows() {
            var flat: u8[>..] = [];
            flat.append(prog0); flat.push(0);
            flat.append("oci"); flat.push(0);
            flat.append("start"); flat.push(0);
            flat.append(id); flat.push(0);
            if timeout.len > 0 {
                flat.append("--timeout"); flat.push(0); flat.append(timeout); flat.push(0);
            }
            if net_ov.len > 0 {
                flat.append("--net"); flat.push(0);
                flat.append(net_ov); flat.push(0);
            }
            return await_start(id, krun_posix::spawn_detached(flat[..]));
        }
        let pid = krun_posix::c_fork();
        if pid == 0 {
            if krun_posix::c_setsid() < 0 { krun_posix::c_fast_exit(1); }
            let rc = start_owned(id, net_ov, timeout);
            krun_posix::c_fast_exit(rc as i32);
        }
        return await_start(id, pid);
    }
    return start_owned(id, net_ov, timeout);
}

fn read_status(id: const u8[:], rec: krun_oci_store::OciContainerRecord&) -> bool {
    if !krun_oci_store::load_container_state(id, rec) { return false; }
    if rec.status == .Running && !krun_posix::pid_alive(rec.pid) {
        // Loss of the owner is not evidence that the guest exited cleanly.
        rec.status = .Stopped; rec.pid = 0; rec.exit_code = -1;
    }
    return true;
}

fn cmd_oci_state_kcli(inv: const kcli::Invocation&) -> i64 {
    let id = kcli::positional_text(inv, 0);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci state: invalid container id\n");
        return 1;
    }
    var rec = krun_oci_store::OciContainerRecord {};
    if !read_status(id, rec) {
        write_stderr(str("krun oci state: container not found: ", id, "\n")); return 1;
    }
    var out: u8[>..] = [];
    krun_oci_store::serialize_container_state(rec, out);
    write_stdout(out[..]);
    return 0;
}

fn request_stop(id: const u8[:], pid: i32, sig: i32) -> bool {
    if !krun_posix::pid_alive(pid) { return false; }
    var dir: u8[>..] = [];
    krun_oci_store::oci_container_dir(id, dir);
    let path = str(dir[..], "/signal-", pid);
    if !os::write_file_atomic(path, str(sig)) { return false; }
    defer {
        var pending: u8[>..] = [];
        if os::read_file(path, pending) && pending[..] == str(sig) { let _ = os::delete_file(path); }
    }
    let deadline = clock_ns() + 5000000000;
    while clock_ns() < deadline {
        var current = krun_oci_store::OciContainerRecord {};
        if !krun_oci_store::load_container_state(id, current) || current.owner != pid { return false; }
        if current.status == .Stopped { return current.signal_sent == sig; }
        sleep_ms(10);
    }
    return false;
}

fn cmd_oci_kill_kcli(inv: const kcli::Invocation&) -> i64 {
    let id = kcli::positional_text(inv, 0);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci kill: invalid container id\n");
        return 1;
    }
    var rec = krun_oci_store::OciContainerRecord {};
    if !krun_oci_store::load_container_state(id, rec) {
        write_stderr(str("krun oci kill: container not found: ", id, "\n"));
        return 1;
    }
    if rec.status != .Running {
        write_stderr("krun oci kill: container is not running\n");
        return 1;
    }
    var sig: i32 = 15;
    if inv.positionals.len >= 2 {
        let a = kcli::positional_text(inv, 1);
        if a == "SIGKILL" || a == "KILL" || a == "9" { sig = 9; }
        else if a == "SIGINT" || a == "INT" || a == "2" { sig = 2; }
        else if a != "SIGTERM" && a != "TERM" && a != "15" {
            write_stderr("krun oci kill: unknown signal\n"); return 1;
        }
    }
    if !request_stop(id, rec.pid, sig) {
        write_stderr("krun oci kill: cannot confirm signal and job exit\n"); return 1;
    }
    krun_machine::emit_audit("oci_kill", id, "ok", str("sig=", sig));
    return 0;
}

fn cmd_oci_delete_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let id = kcli::positional_text(inv, 0);
    let force = kcli::resolved_active(inv, o.f_del_force);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci delete: invalid container id\n");
        return 1;
    }
    var rec = krun_oci_store::OciContainerRecord {};
    if krun_oci_store::load_container_state(id, rec) {
        let _, ok = krun_oci::oci_state_transition(rec.status, 4, force);
        if !ok {
            write_stderr("krun oci delete: cannot delete running container without --force\n");
            return 1;
        }
        if rec.status == .Running && !request_stop(id, rec.pid, 9) {
            write_stderr("krun oci delete: cannot confirm job exit\n"); return 1;
        }
    } else {
        var unknown: u8[>..] = [];
        krun_oci_store::oci_container_dir(id, unknown);
        if force && !os::is_dir(unknown[..]) { return 0; }
        write_stderr("krun oci delete: missing or unreadable state\n"); return 1;
    }
    var fd: i32 = -1;
    for i in 50 {
        fd = oci_owner_lock(id);
        if fd >= 0 { break; }
        sleep_ms(10);
    }
    if fd < 0 { return 1; }
    defer { let _ = krun_posix::c_close(fd); }
    var latest = krun_oci_store::OciContainerRecord {};
    var cd: u8[>..] = [];
    krun_oci_store::oci_container_dir(id, cd);
    if !krun_oci_store::load_container_state(id, latest) {
        if force && rec.status == .Running && !os::is_dir(cd[..]) { return 0; }
        return 1;
    }
    if latest.owner != rec.owner || latest.status == .Running { return 1; }
    if !os::remove_dir_all(cd[..]) { write_stderr("krun oci delete: removal incomplete\n"); return 1; }
    krun_machine::emit_audit("oci_delete", id, "ok", "deleted");
    return 0;
}

fn cmd_oci_list() -> i64 {
    var root: u8[>..] = [];
    krun_oci_store::oci_containers_root(root);
    var listing: u8[>..] = [];
    var out: u8[>..] = [];
    out.push(91);
    var first = true;
    if os::list_dir(root[..], listing) {
        var pos: i64 = 0;
        while pos < listing.len {
            var nl = pos;
            while nl < listing.len && listing[nl] != 10 { nl += 1; }
            let cid = listing[pos..nl];
            pos = nl + 1;
            if cid.len == 0 { continue; }
            var rec = krun_oci_store::OciContainerRecord {};
            if krun_oci::validate_container_id(cid) && read_status(cid, rec) {
                if !first { out.push(44); }
                first = false;
                var raw: u8[>..] = [];
                krun_oci_store::serialize_container_state(rec, raw);
                if raw.len > 0 && raw[raw.len - 1] == 10 { out.append(raw[..(raw.len - 1)]); }
                else { out.append(raw[..]); }
            }
        }
    }
    out.append("]\n");
    write_stdout(out[..]);
    return 0;
}

fn cmd_oci_pull_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let img_ref = kcli::positional_text(inv, 0);
    let layout = kcli::resolved_text(inv, o.f_pull_layout);
    let insecure = kcli::resolved_active(inv, o.f_pull_insecure);
    if img_ref.len == 0 || layout.len == 0 {
        write_stderr("Usage: krun oci pull <IMAGE_REF> --layout <DIR> [--insecure]\n");
        return 2;
    }
    var err: u8[>..] = [];
    if !krun_oci_store::pull_oci_image(img_ref, layout, insecure, err) {
        write_stderr(str("krun oci pull: ", err[..], "\n"));
        return 1;
    }
    krun_machine::emit_audit("oci_pull", img_ref, "ok", layout);
    return 0;
}

fn cmd_oci_run_kcli(inv: const kcli::Invocation&, o: const OciCommands&) -> i64 {
    let id = kcli::positional_text(inv, 0);
    if !krun_oci::validate_container_id(id) {
        write_stderr("krun oci run: invalid container id\n");
        return 1;
    }
    let fd = oci_owner_lock(id);
    if fd < 0 { return 1; }
    defer { let _ = krun_posix::c_close(fd); }
    var owned: u8[>..] = [];
    if !reserve_oci(id, owned) { return 1; }
    defer { let _ = os::remove_dir_all(owned[..]); }
    let image_ref = kcli::resolved_text(inv, o.f_run_image);
    let insecure = kcli::resolved_active(inv, o.f_run_insecure);
    let layout_arg = kcli::resolved_text(inv, o.f_run_layout);
    let b_arg = kcli::resolved_text(inv, o.f_run_bundle);
    let b_short: const u8[:] = "";
    let timeout = kcli::resolved_text(inv, o.f_run_timeout);
    if timeout.len > 0 && !valid_oci_timeout(timeout) {
        write_stderr("krun oci: --timeout requires 100-119000 milliseconds\n");
        return 2;
    }
    let net_ov = kcli::resolved_text(inv, o.f_run_net);

    var layout_dir: u8[>..] = [];
    var own_layout = false;
    if image_ref.len > 0 {
        var cd: u8[>..] = [];
        krun_oci_store::oci_container_dir(id, cd);
        krun_posix::join_path(cd[..], "layout", layout_dir);
        own_layout = true;
        var perr: u8[>..] = [];
        if !krun_oci_store::pull_oci_image(image_ref, layout_dir[..], insecure, perr) {
            write_stderr(str("krun oci run: ", perr[..], "\n"));
            let _ = os::remove_dir_all(layout_dir[..]);
            return 1;
        }
    } else if layout_arg.len > 0 {
        layout_dir.append(layout_arg);
    }

    var bundle_dir: u8[>..] = [];
    if layout_dir.len > 0 {
        if b_arg.len > 0 { bundle_dir.append(b_arg); }
        else if b_short.len > 0 { bundle_dir.append(b_short); }
        else {
            var cd: u8[>..] = [];
            krun_oci_store::oci_container_dir(id, cd);
            krun_posix::join_path(cd[..], "bundle", bundle_dir);
        }
        var err: u8[>..] = [];
        if !krun_oci_store::unpack_oci_layout(layout_dir[..], bundle_dir[..], err) {
            write_stderr(str("krun oci run: ", err[..], "\n"));
            if own_layout { let _ = os::remove_dir_all(layout_dir[..]); }
            return 1;
        }
    } else {
        let raw_b: const u8[:] = if b_arg.len > 0 { b_arg } else if b_short.len > 0 { b_short } else { "." };
        var abs_b: u8[>..] = [];
        if realpath(raw_b, abs_b) { bundle_dir.append(abs_b[..]); }
        else { bundle_dir.append(raw_b); }
    }

    var cfg_p: u8[>..] = [];
    krun_posix::join_path(bundle_dir[..], "config.json", cfg_p);
    var spec = krun_oci_store::OciSpec {};
    var err: u8[>..] = [];
    if !krun_oci_store::load_oci_config(cfg_p[..], spec, err) {
        write_stderr(str("krun oci run: ", err[..], "\n"));
        return 1;
    }
    var rec = krun_oci_store::OciContainerRecord { status: .Created, pid: 0, exit_code: 0 };
    krun_machine::fs_set(rec.oci_version, krun_machine::fs_view(spec.oci_version));
    krun_machine::fs_set(rec.id, id);
    krun_machine::fs_set(rec.bundle, bundle_dir[..]);
    if !krun_oci_store::save_container_state(rec) { return 1; }

    return execute_oci_container(rec, net_ov, timeout);
}

fn dispatch_oci_kcli(inv: const kcli::Invocation&, o: const OciCommands&, prog0: const u8[:]) -> i64 {
    if inv.command == o.c_spec   { return cmd_oci_spec_kcli(inv, o); }
    if inv.command == o.c_pull   { return cmd_oci_pull_kcli(inv, o); }
    if inv.command == o.c_unpack { return cmd_oci_unpack_kcli(inv, o); }
    if inv.command == o.c_create { return cmd_oci_create_kcli(inv, o); }
    if inv.command == o.c_start  { return cmd_oci_start_kcli(inv, o, prog0); }
    if inv.command == o.c_run    { return cmd_oci_run_kcli(inv, o); }
    if inv.command == o.c_state  { return cmd_oci_state_kcli(inv); }
    if inv.command == o.c_kill   { return cmd_oci_kill_kcli(inv); }
    if inv.command == o.c_delete { return cmd_oci_delete_kcli(inv, o); }
    if inv.command == o.c_list   { return cmd_oci_list(); }
    return -1;
}
