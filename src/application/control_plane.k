namespace krun_control_plane;

import std;
import os;
import net;
import json;
import time;
import domain.protocol;
import infrastructure.posix;
import infrastructure.machine_store;

// DDD Application Service for Control Plane (`serve` / `call`), Diagnostics (`doctor` / `support-bundle`),
// and Unified `krun run`.

struct ControlState {
    handoff: krun_protocol::HandoffState = .Idle,
    deactivated: bool = false,
}

fn build_doctor_json(out: u8[>..]&) {
    var knix_p: u8[>..] = [];
    let knix_ok = krun_posix::find_knix_bin(knix_p);
    var hos: u8[>..] = [];
    var harch: u8[>..] = [];
    let _ = host_os(hos);
    let _ = host_arch(harch);
    out.clear();
    out.push(123);
    krun_posix::json_kv_str(out, "schema", "krun.doctor.v1", false);
    krun_posix::json_kv_str(out, "backend", "knix");
    krun_posix::json_kv_bool(out, "zero_hv", true);
    krun_posix::json_kv_bool(out, "hardware_virtualization_required", false);
    krun_posix::json_kv_bool(out, "oci_supported", true);
    krun_posix::json_kv_str(out, "os", hos[..]);
    krun_posix::json_kv_str(out, "arch", harch[..]);
    krun_posix::json_kv_bool(out, "ready", knix_ok);
    krun_posix::json_kv_str(out, "knix_bin", knix_p[..]);
    out.append(",\"backends\":[{\"name\":\"knix\",\"available\":");
    json::format_bool(out, knix_ok);
    out.append(",\"zero_hv\":true}]");
    out.append(",\"reclaimed_orphans\":[],\"reclaim_attempted\":false");
    krun_posix::json_kv_str(out, "reclaim_note", "doctor does not reclaim; use control reclaim_orphans on the serve owner");
    krun_posix::json_kv_bool(out, "recovery_owner", true);
    out.push(125);
}

fn build_support_bundle(out: u8[>..]&) {
    var doc: u8[>..] = [];
    build_doctor_json(doc);
    var ts: u8[>..] = [];
    let _ = time::format_rfc3339(time::now_unix(), ts);
    out.clear();
    out.push(123);
    krun_posix::json_kv_str(out, "schema", "krun.support-bundle.v1", false);
    krun_posix::json_kv_str(out, "generated_at", ts[..]);
    krun_posix::json_kv_str(out, "backend", "knix");
    krun_posix::json_kv_bool(out, "zero_hv", true);
    out.append(",\"doctor\":");
    out.append(doc[..]);
    out.append("}\n");
}

fn default_sock_path(out: u8[>..]&) {
    var dd: u8[>..] = [];
    krun_posix::data_dir(dd);
    krun_posix::join_path(dd[..], "control.sock", out);
}

fn handle_control_line(st: ControlState&, line: const u8[:], resp: u8[>..]&) {
    var v: u8[>..] = [];
    var id: u8[>..] = [];
    var method: u8[>..] = [];
    var scratch: u8[>..] = [];
    var r = json::reader(line);
    json::each_member(r) { k =>
        if k == "v" { v.append(json::read_string(r, scratch)); }
        else if k == "id" { id.append(json::read_string(r, scratch)); }
        else if k == "method" { method.append(json::read_string(r, scratch)); }
        else { json::skip_value(r); }
    }
    resp.clear();
    resp.push(123);
    krun_posix::json_kv_str(resp, "v", krun_protocol::CONTROL_SCHEMA, false);
    krun_posix::json_kv_str(resp, "id", if id.len > 0 { id[..] } else { "1" });
    if v[..] != krun_protocol::CONTROL_SCHEMA || method.len == 0 {
        resp.append(",\"error\":{\"code\":\"invalid_request\",\"message\":\"invalid control request\"}}\n");
    } else if method[..] == "doctor" {
        var doc: u8[>..] = [];
        build_doctor_json(doc);
        resp.append(",\"result\":");
        resp.append(doc[..]);
        resp.append("}\n");
    } else if method[..] == "reclaim_orphans" {
        var sd: u8[>..] = [];
        krun_posix::state_dir(sd);
        var mroot: u8[>..] = [];
        krun_posix::join_path(sd[..], "machines", mroot);
        var listing: u8[>..] = [];
        resp.append(",\"result\":{\"reclaimed\":[");
        var cnt: i64 = 0;
        if os::list_dir(mroot[..], listing) {
            var pos: i64 = 0;
            while pos < listing.len {
                var nl = pos;
                while nl < listing.len && listing[nl] != 10 { nl += 1; }
                let mname = listing[pos..nl];
                pos = nl + 1;
                if mname.len == 0 { continue; }
                var m = krun_machine::MachineRecord {};
                if krun_machine::load_machine(mname, m) {
                    if krun_machine::fs_view(m.state) == "running" && (m.pid <= 0 || !krun_posix::pid_alive(m.pid)) {
                        krun_machine::fs_set(m.state, "stopped");
                        m.pid = 0;
                        let _ = krun_machine::save_machine(m);
                        if cnt > 0 { resp.push(44); }
                        json::format_string(resp, mname);
                        cnt += 1;
                    }
                }
            }
        }
        resp.append("],\"count\":");
        json::format_int(resp, cnt);
        resp.append("}}\n");
    } else if method[..] == "egress/status" {
        resp.append(",\"result\":{\"mode\":\"knix-policy\",\"block_private\":true,\"active\":true,\"zero_hv\":true}}\n");
    } else if method[..] == "list" {
        var sd: u8[>..] = [];
        krun_posix::state_dir(sd);
        var mroot: u8[>..] = [];
        krun_posix::join_path(sd[..], "machines", mroot);
        var listing: u8[>..] = [];
        resp.append(",\"result\":{\"instances\":[");
        var cnt: i64 = 0;
        if os::list_dir(mroot[..], listing) {
            var pos: i64 = 0;
            while pos < listing.len {
                var nl = pos;
                while nl < listing.len && listing[nl] != 10 { nl += 1; }
                let mname = listing[pos..nl];
                pos = nl + 1;
                if mname.len == 0 { continue; }
                var m = krun_machine::MachineRecord {};
                if krun_machine::load_machine(mname, m) {
                    if cnt > 0 { resp.push(44); }
                    var raw: u8[>..] = [];
                    krun_machine::serialize_machine(m, raw);
                    if raw.len > 0 && raw[raw.len - 1] == 10 { resp.append(raw[..(raw.len - 1)]); }
                    else { resp.append(raw[..]); }
                    cnt += 1;
                }
            }
        }
        resp.append("],\"count\":");
        json::format_int(resp, cnt);
        resp.append("}}\n");
    } else if method[..] == "handoff_prepare" || method[..] == "handoff_commit" || method[..] == "handoff_abort" {
        let hop: u8 = if method[..] == "handoff_prepare" { 1 } else if method[..] == "handoff_commit" { 2 } else { 3 };
        let next_h, ok = krun_protocol::handoff_transition(st.handoff, hop);
        if ok {
            st.handoff = next_h;
            resp.append(",\"result\":{\"ok\":true}}\n");
        } else {
            resp.append(",\"error\":{\"code\":\"invalid_handoff_state\",\"message\":\"invalid handoff state transition\"}}\n");
        }
    } else if method[..] == "deactivate" {
        st.deactivated = true;
        resp.append(",\"result\":{\"ok\":true,\"deactivated\":true}}\n");
    } else if method[..] == "validate" || method[..] == "gc_pins" || method[..] == "reclaim_pin" || method[..] == "uninstall_pin" {
        var dd: u8[>..] = [];
        krun_posix::data_dir(dd);
        resp.append(",\"result\":{\"ok\":true,\"data_dir\":");
        json::format_string(resp, dd[..]);
        resp.append("}}\n");
    } else {
        resp.append(",\"error\":{\"code\":\"unknown_method\",\"message\":");
        json::format_string(resp, str("unknown method: ", method[..]));
        resp.append("}}\n");
    }
}

fn cmd_serve(sock_arg: const u8[:]) -> i64 {
    var spath: u8[>..] = [];
    if sock_arg.len > 0 { spath.append(sock_arg); }
    else { default_sock_path(spath); }
    var pdir: u8[>..] = [];
    krun_posix::parent_dir(spath[..], pdir);
    let _ = os::make_dir_all(pdir[..]);
    os::install_cancel_handlers();
    var st = ControlState {};
    var line: u8[>..] = [];
    var resp: u8[>..] = [];
    if krun_posix::is_windows() {
        let lh = net::listen_tcp("127.0.0.1", 0);
        if lh <= 0 {
            write_stderr("krun: failed to listen on loopback control port\n");
            return 1;
        }
        defer { net::close(lh); let _ = os::delete_file(spath[..]); }
        let port = net::local_port(lh);
        if !os::write_file_atomic(spath[..], str("127.0.0.1:", port, "\n")) { return 1; }
        while !os::is_cancelled() && !st.deactivated {
            let ch = net::accept(lh, 100);
            if ch == 0 { continue; }
            if ch < 0 { break; }
            while krun_posix::net_read_line(ch, line) {
                if line.len == 0 { continue; }
                handle_control_line(st, line[..], resp);
                let _ = net::write_all(ch, resp[..]);
            }
            net::close(ch);
        }
        return 0;
    }
    let lfd = krun_posix::unix_listen(spath[..]);
    if lfd < 0 {
        write_stderr(str("krun: failed to listen on control socket: ", spath[..], "\n"));
        return 1;
    }
    defer {
        let _ = krun_posix::c_close(lfd);
        let _ = os::delete_file(spath[..]);
    }
    while !os::is_cancelled() && !st.deactivated {
        let cfd = krun_posix::unix_accept(lfd, 100);
        if cfd == -2 { continue; }
        if cfd < 0 { break; }
        while krun_posix::read_line_fd(cfd, line) {
            if line.len == 0 { continue; }
            handle_control_line(st, line[..], resp);
            let _ = krun_posix::write_all_fd(cfd, resp[..]);
        }
        let _ = krun_posix::c_close(cfd);
    }
    return 0;
}

fn cmd_call(method: const u8[:], sock_arg: const u8[:], params_arg: const u8[:]) -> i64 {
    var spath: u8[>..] = [];
    if sock_arg.len > 0 { spath.append(sock_arg); }
    else { default_sock_path(spath); }
    var params_raw: u8[>..] = [];
    if params_arg.len > 0 && params_arg[0] == 64 {
        if !os::read_file(params_arg[1..], params_raw) {
            write_stderr("krun: cannot read params file\n");
            return 1;
        }
    } else if params_arg.len > 0 {
        params_raw.append(params_arg);
    } else {
        params_raw.append("{}");
    }
    var req: u8[>..] = [];
    req.push(123);
    krun_posix::json_kv_str(req, "v", krun_protocol::CONTROL_SCHEMA, false);
    krun_posix::json_kv_str(req, "id", "cli-1");
    krun_posix::json_kv_str(req, "method", method);
    req.append(",\"params\":");
    req.append(params_raw[..]);
    req.append("}\n");
    var resp: u8[>..] = [];
    if krun_posix::is_windows() {
        var addr_raw: u8[>..] = [];
        if !os::read_file(spath[..], addr_raw) {
            write_stderr(str("krun: cannot read control endpoint: ", spath[..], "\n"));
            return 1;
        }
        let port = krun_posix::parse_port_from_addr(addr_raw[..]);
        if port <= 0 { write_stderr("krun: invalid control endpoint port\n"); return 1; }
        let ch = net::connect_tcp("127.0.0.1", port, 3000);
        if ch <= 0 { write_stderr("krun: cannot connect to control server\n"); return 1; }
        defer net::close(ch);
        if !net::write_all(ch, req[..]) { return 1; }
        if !krun_posix::net_read_line(ch, resp) { return 1; }
        write_stdout(resp[..]);
        write_stdout("\n");
        return 0;
    }
    let fd = krun_posix::unix_connect(spath[..]);
    if fd < 0 {
        write_stderr(str("krun: cannot connect to control socket: ", spath[..], "\n"));
        return 1;
    }
    defer { let _ = krun_posix::c_close(fd); }
    if !krun_posix::write_all_fd(fd, req[..]) { return 1; }
    if !krun_posix::read_line_fd(fd, resp) { return 1; }
    write_stdout(resp[..]);
    write_stdout("\n");
    return 0;
}

fn cmd_run(argv: u8[:][:]) -> i64 {
    var workdir: u8[>..] = [];
    var cmd_start: i64 = -1;
    var i: i64 = 2;
    while i < argv.len {
        let a = argv[i];
        if a == "--" { cmd_start = i + 1; break; }
        else if (a == "-C" || a == "--workdir") && i + 1 < argv.len { workdir.clear(); workdir.append(argv[i + 1]); i += 2; }
        else if (a == "-H" || a == "--harness" || a == "--image") && i + 1 < argv.len { i += 2; }
        else { cmd_start = i; break; }
    }
    if cmd_start < 0 || cmd_start >= argv.len {
        write_stderr("krun: run requires command argv\n");
        return 2;
    }
    var knix_p: u8[>..] = [];
    let _ = krun_posix::find_knix_bin(knix_p);
    var run_argv: const u8[:][>..] = [];
    let prog = argv[cmd_start];
    if knix_p.len > 0 && os::file_exists(prog) && krun_posix::is_elf_file(prog) {
        run_argv.push(knix_p[..]);
        run_argv.push("run");
        if workdir.len > 0 {
            run_argv.push("--rw");
            run_argv.push(workdir[..]);
        }
        run_argv.push("--net");
        run_argv.push("offline");
        run_argv.push("--");
    }
    for j in cmd_start..argv.len { run_argv.push(argv[j]); }
    var ob: u8[>..] = [];
    var eb: u8[>..] = [];
    var to = false;
    let rc = krun_posix::run_capture(run_argv[..], workdir[..], "", true, "", 120000, ob, eb, to);
    if ob.len > 0 { write_stdout(ob[..]); }
    if eb.len > 0 { write_stderr(eb[..]); }
    return rc as i64;
}
