import std;
import os;
import net;
import json;
import krun_core from "../src";
import krun_core.domain.net_policy;
import krun_core.domain.ssh_agent;
import krun_core.domain.policy;
import krun_core.domain.protocol;
import krun_core.domain.sci_env;
import krun_core.infrastructure.posix;
import krun_core.infrastructure.bundle_store;
import krun_core.infrastructure.machine_store;
import krun_core.infrastructure.sparse;
import krun_core.application.wsio;
import krun_core.application.broker;
import krun_core.application.oci_runtime;

fn cmd_native_probe(diagnostics: bool) -> i64 {
    var knix_p: u8[>..] = [];
    let found = krun_posix::find_knix_bin(knix_p);
    var doc_out: u8[>..] = [];
    var doc_err: u8[>..] = [];
    var to = false;
    var knix_ok = false;
    if found {
        let argv: const u8[:][3] = [knix_p[..], "doctor", "--json"];
        let rc = krun_posix::run_capture(argv[..], "", "", true, "", 5000, doc_out, doc_err, to);
        knix_ok = rc == 0 && doc_out.len > 0;
    }
    var hos: u8[>..] = [];
    var harch: u8[>..] = [];
    let _ = host_os(hos);
    let _ = host_arch(harch);

    if diagnostics {
        var out: u8[>..] = [];
        out.push(123);
        krun_posix::json_kv_str(out, "backend", "knix", false);
        krun_posix::json_kv_bool(out, "zero_hv", true);
        krun_posix::json_kv_bool(out, "hardware_virtualization_required", false);
        krun_posix::json_kv_bool(out, "oci_supported", true);
        krun_posix::json_kv_str(out, "os", hos[..]);
        krun_posix::json_kv_str(out, "arch", harch[..]);
        krun_posix::json_kv_bool(out, "ready", knix_ok);
        krun_posix::json_kv_str(out, "knix_bin", knix_p[..]);
        out.append(",\"hypervisor\":{\"ready\":");
        json::format_bool(out, knix_ok);
        out.append(",\"kind\":\"knix-zero-hv\",\"hardware_virtualization\":false}");
        out.append(",\"whp\":{\"state\":");
        json::format_string(out, if knix_ok { "ready" } else { "unavailable" });
        out.append(",\"zero_hv\":true}");
        out.append("}\n");
        write_stdout(out[..]);
        return if knix_ok { 0 } else { 1 };
    }
    if !knix_ok {
        write_stderr("krun-vm: knix zero-HV runtime binary not found\n");
        return 1;
    }
    print(str("knix zero-HV backend ready (", knix_p[..], ")"));
    return 0;
}

fn create_machine_from_args(argv: u8[:][:], start_idx: i64, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var m = krun_machine::MachineRecord {};
    krun_machine::fs_set(m.state, "created");
    krun_machine::fs_set(m.backend, "knix");
    var i: i64 = start_idx;
    while i < argv.len {
        let a = argv[i];
        if a == "--name" && i + 1 < argv.len { krun_machine::fs_set(m.name, argv[i + 1]); i += 2; }
        else if a == "--image" && i + 1 < argv.len { krun_machine::fs_set(m.image, argv[i + 1]); i += 2; }
        else if a == "--net" { m.network = true; i += 1; }
        else if a == "--block-private" { m.block_private = true; i += 1; }
        else if (a == "-v" || a == "--volume") && i + 1 < argv.len {
            if m.volume_count < krun_machine::MAX_VOLUMES {
                var v = krun_machine::VolumeSpec {};
                if !krun_machine::parse_volume_arg(argv[i + 1], v) {
                    err_out.append(str("invalid volume spec: ", argv[i + 1]));
                    return false;
                }
                m.volumes[m.volume_count] = v;
                m.volume_count += 1;
            }
            i += 2;
        } else if a == "--ssh-agent" {
            if i + 1 < argv.len && argv[i + 1].len > 0 && argv[i + 1][0] != 45 {
                if !krun_ssh_agent::validate_endpoint(argv[i + 1], krun_posix::is_windows()) {
                    err_out.append("invalid --ssh-agent endpoint");
                    return false;
                }
                krun_machine::fs_set(m.ssh_agent, argv[i + 1]);
                i += 2;
            } else {
                krun_machine::fs_set(m.ssh_agent, "auto");
                i += 1;
            }
        } else if a == "--egress-proxy-endpoint" && i + 1 < argv.len {
            krun_machine::fs_set(m.egress_proxy, argv[i + 1]);
            i += 2;
        } else if a == "--host-tools-endpoint" && i + 1 < argv.len {
            krun_machine::fs_set(m.host_tools_endpoint, argv[i + 1]);
            if !krun_posix::is_windows() {
                var dv: u64 = 0;
                var ino: u64 = 0;
                if krun_posix::file_dev_ino(argv[i + 1], dv, ino) {
                    m.has_host_tools_pin = true;
                    m.host_tools_dev = dv;
                    m.host_tools_ino = ino;
                }
            }
            i += 2;
        } else if a == "--egress-allow-domains" && i + 1 < argv.len {
            let csv = argv[i + 1];
            var st: i64 = 0;
            while st < csv.len {
                var en = st;
                while en < csv.len && csv[en] != 44 { en += 1; }
                if en > st && m.allow_count < krun_machine::MAX_DOMAINS {
                    krun_machine::fs_set(m.allow_domains[m.allow_count], csv[st..en]);
                    m.allow_count += 1;
                }
                st = en + 1;
            }
            i += 2;
        } else if a == "--egress-deny-domains" && i + 1 < argv.len {
            let csv = argv[i + 1];
            var st: i64 = 0;
            while st < csv.len {
                var en = st;
                while en < csv.len && csv[en] != 44 { en += 1; }
                if en > st && m.deny_count < krun_machine::MAX_DOMAINS {
                    krun_machine::fs_set(m.deny_domains[m.deny_count], csv[st..en]);
                    m.deny_count += 1;
                }
                st = en + 1;
            }
            i += 2;
        } else if a == "--expose-core-api" || a == "--ephemeral" || a == "--inline-workspace-io" || a == "--start" {
            i += 1;
        } else if a == "--private-block" && i + 1 < argv.len {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(argv[i + 1], bsrc, bgst) {
                krun_machine::fs_set(m.private_block_guest, bgst[..]);
            } else {
                krun_machine::fs_set(m.private_block_guest, argv[i + 1]);
            }
            i += 2;
        } else if a == "--cache-block" && i + 1 < argv.len {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(argv[i + 1], bsrc, bgst) {
                krun_machine::fs_set(m.cache_block_guest, bgst[..]);
            } else {
                krun_machine::fs_set(m.cache_block_guest, argv[i + 1]);
            }
            i += 2;
        } else if a == "--ro-block" && i + 1 < argv.len {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(argv[i + 1], bsrc, bgst) {
                krun_machine::fs_set(m.ro_block_src, bsrc[..]);
                krun_machine::fs_set(m.ro_block_guest, bgst[..]);
            } else {
                krun_machine::fs_set(m.ro_block_guest, argv[i + 1]);
            }
            i += 2;
        } else if a == "--private-block-image" && i + 1 < argv.len {
            i += 2;
        } else {
            i += 1;
        }
    }
    let name = krun_machine::fs_view(m.name);
    if !krun_policy::validate_machine_name(name) {
        err_out.append("invalid or missing machine --name");
        return false;
    }
    if m.image.len > 0 && os::file_exists(krun_machine::fs_view(m.image)) {
        if krun_posix::file_nlink(krun_machine::fs_view(m.image)) > 1 {
            err_out.append("image is a hardlink alias (fail-closed)");
            return false;
        }
    }
    var rt_dir: u8[>..] = [];
    if env("KRUN_VM_RUNTIME_DIR", rt_dir) && rt_dir.len > 0 {
        var berr: u8[>..] = [];
        if !krun_bundle::verify_bundle_dir(rt_dir[..], berr) {
            err_out.append(berr[..]);
            return false;
        }
    }
    var pol_err: u8[>..] = [];
    if !krun_machine::enforce_enterprise_policy(m, pol_err) {
        err_out.append(pol_err[..]);
        return false;
    }
    if !krun_machine::save_machine(m) {
        err_out.append("failed to persist machine.json");
        return false;
    }
    krun_machine::emit_audit("machine_create", name, "ok", krun_machine::fs_view(m.image));
    return true;
}

fn cmd_machine_create(argv: u8[:][:]) -> i64 {
    var err: u8[>..] = [];
    if !create_machine_from_args(argv, 3, err) {
        write_stderr(str("krun-vm: ", err[..], "\n"));
        return 1;
    }
    return 0;
}

fn find_flag_val(argv: u8[:][:], flag: const u8[:]) -> const u8[:] {
    for i in argv.len {
        if argv[i] == flag && i + 1 < argv.len { return argv[i + 1]; }
    }
    return "";
}

fn has_flag(argv: u8[:][:], flag: const u8[:]) -> bool {
    for a in argv { if a == flag { return true; } }
    return false;
}

fn cmd_machine_start(name: const u8[:]) -> i64 {
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    var pol_err: u8[>..] = [];
    if !krun_machine::enforce_enterprise_policy(m, pol_err) {
        write_stderr(str("krun-vm: ", pol_err[..], "\n"));
        return 1;
    }
    var rt_dir: u8[>..] = [];
    if env("KRUN_VM_RUNTIME_DIR", rt_dir) && rt_dir.len > 0 {
        var berr: u8[>..] = [];
        if !krun_bundle::verify_bundle_dir(rt_dir[..], berr) {
            write_stderr(str("krun-vm: ", berr[..], "\n"));
            return 1;
        }
    }
    if !krun_posix::is_windows() && m.has_host_tools_pin && m.host_tools_endpoint.len > 0 {
        var dv: u64 = 0;
        var ino: u64 = 0;
        if !krun_posix::file_dev_ino(krun_machine::fs_view(m.host_tools_endpoint), dv, ino) ||
           dv != m.host_tools_dev || ino != m.host_tools_ino {
            write_stderr("krun-vm: host-tools socket inode pin mismatch (fail-closed)\n");
            return 1;
        }
    }
    if krun_machine::fs_view(m.state) == "running" { return 0; }
    krun_machine::fs_set(m.state, "running");
    m.pid = 0;
    let _ = krun_machine::save_machine(m);
    krun_machine::emit_audit("machine_start", name, "ok", "knix zero-hv ready");
    return 0;
}

fn cmd_machine_stop(name: const u8[:]) -> i64 {
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    if m.pid > 0 && krun_posix::pid_alive(m.pid) {
        let _ = krun_posix::c_kill(m.pid, 15);
    }
    krun_machine::fs_set(m.state, "stopped");
    m.pid = 0;
    let _ = krun_machine::save_machine(m);
    krun_machine::emit_audit("machine_stop", name, "ok", "stopped");
    return 0;
}

fn cmd_machine_delete(name: const u8[:], force: bool) -> i64 {
    var m = krun_machine::MachineRecord {};
    if krun_machine::load_machine(name, m) {
        if krun_machine::fs_view(m.state) == "running" && !force {
            write_stderr("krun-vm: cannot delete running machine without --force\n");
            return 1;
        }
        if m.pid > 0 && krun_posix::pid_alive(m.pid) {
            let _ = krun_posix::c_kill(m.pid, 9);
        }
    } else if !force {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    var md: u8[>..] = [];
    krun_machine::machine_dir(name, md);
    let _ = os::remove_dir_all(md[..]);
    krun_machine::emit_audit("machine_delete", name, "ok", "deleted");
    return 0;
}

fn cmd_machine_status(name: const u8[:]) -> i64 {
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    if m.pid > 0 && !krun_posix::pid_alive(m.pid) {
        krun_machine::fs_set(m.state, "stopped");
        m.pid = 0;
        let _ = krun_machine::save_machine(m);
    }
    var raw: u8[>..] = [];
    krun_machine::serialize_machine(m, raw);
    write_stdout(raw[..]);
    return 0;
}

fn cmd_machine_ls() -> i64 {
    var sd: u8[>..] = [];
    krun_posix::state_dir(sd);
    var mroot: u8[>..] = [];
    krun_posix::join_path(sd[..], "machines", mroot);
    var listing: u8[>..] = [];
    var out: u8[>..] = [];
    out.push(91);
    var first = true;
    if os::list_dir(mroot[..], listing) {
        var pos: i64 = 0;
        while pos < listing.len {
            var nl = pos;
            while nl < listing.len && listing[nl] != 10 { nl += 1; }
            let name = listing[pos..nl];
            pos = nl + 1;
            if name.len == 0 { continue; }
            var m = krun_machine::MachineRecord {};
            if krun_machine::load_machine(name, m) {
                if !first { out.push(44); }
                first = false;
                var raw: u8[>..] = [];
                krun_machine::serialize_machine(m, raw);
                if raw.len > 0 && raw[raw.len - 1] == 10 { out.append(raw[..(raw.len - 1)]); }
                else { out.append(raw[..]); }
            }
        }
    }
    out.append("]\n");
    write_stdout(out[..]);
    return 0;
}

fn cmd_machine_exec(argv: u8[:][:]) -> i64 {
    let name = find_flag_val(argv, "--name");
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    var dd: i64 = -1;
    for i in argv.len { if argv[i] == "--" { dd = i; break; } }
    if dd < 0 || dd + 1 >= argv.len {
        write_stderr("krun-vm: machine exec requires -- CMD [ARGS...]\n");
        return 2;
    }
    var knix_p: u8[>..] = [];
    let _ = krun_posix::find_knix_bin(knix_p);
    var gargv: const u8[:][>..] = [];
    let prog = argv[dd + 1];
    if knix_p.len > 0 && os::file_exists(prog) && krun_posix::is_elf_file(prog) {
        gargv.push(knix_p[..]);
        gargv.push("run");
        gargv.push("--net");
        gargv.push(if m.network { "online" } else { "offline" });
        if m.block_private && m.network { gargv.push("--block-private"); }
        gargv.push("--");
    }
    for i in (dd + 1)..argv.len { gargv.push(argv[i]); }
    var ob: u8[>..] = [];
    var eb: u8[>..] = [];
    var to = false;
    let rc = krun_posix::run_capture(gargv[..], "", "", true, "", 60000, ob, eb, to);
    if ob.len > 0 { write_stdout(ob[..]); }
    if eb.len > 0 { write_stderr(eb[..]); }
    return rc as i64;
}

fn main() {
    let argv = args();
    if argv.len < 2 {
        write_stderr("Usage: krun-vm <backend|native-probe|bundle|native-workspace-io|native-unpack-sparse|machine|oci> ...\n");
        exit(2);
    }
    let cmd = argv[1];
    if cmd == "backend" { print("knix"); exit(0); }
    if cmd == "native-probe" { exit(cmd_native_probe(has_flag(argv, "--diagnostics"))); }
    if cmd == "oci" { exit(krun_oci_runtime::dispatch_oci(argv, 1)); }
    if cmd == "bundle" && argv.len >= 3 && argv[2] == "seal" {
        let dir = find_flag_val(argv, "--dir");
        let rdm = find_flag_val(argv, "--root-disk-mode");
        exit(krun_bundle::seal_bundle(dir, 16, rdm));
    }
    if cmd == "native-workspace-io" {
        let ep = find_flag_val(argv, "--endpoint");
        if ep.len == 0 { write_stderr("krun-vm: --endpoint required\n"); exit(2); }
        exit(krun_wsio::serve_wsio(ep));
    }
    if cmd == "native-unpack-sparse" {
        let src = find_flag_val(argv, "--src");
        let dst = find_flag_val(argv, "--dst");
        if src.len == 0 || dst.len == 0 { write_stderr("krun-vm: --src and --dst required\n"); exit(2); }
        exit(krun_sparse::unpack_gzip_sparse(src, dst));
    }
    if cmd == "machine" && argv.len >= 3 {
        let sub = argv[2];
        if sub == "create" { exit(cmd_machine_create(argv)); }
        if sub == "start" { exit(cmd_machine_start(find_flag_val(argv, "--name"))); }
        if sub == "stop" { exit(cmd_machine_stop(find_flag_val(argv, "--name"))); }
        if sub == "delete" || sub == "remove" {
            exit(cmd_machine_delete(find_flag_val(argv, "--name"), has_flag(argv, "--force") || sub == "remove"));
        }
        if sub == "status" { exit(cmd_machine_status(find_flag_val(argv, "--name"))); }
        if sub == "ls" { exit(cmd_machine_ls()); }
        if sub == "data-dir" {
            var md: u8[>..] = [];
            krun_machine::machine_dir(find_flag_val(argv, "--name"), md);
            print(md[..]);
            exit(0);
        }
        if sub == "exec" { exit(cmd_machine_exec(argv)); }
        if sub == "forward" {
            let name = find_flag_val(argv, "--name");
            let gp = find_flag_val(argv, "--guest-port");
            var m = krun_machine::MachineRecord {};
            if !krun_machine::load_machine(name, m) {
                write_stderr(str("krun-vm: machine not found: ", name, "\n"));
                exit(1);
            }
            var port: i32 = 0;
            for i in gp.len {
                if gp[i] >= 48 && gp[i] <= 57 { port = port * 10 + (gp[i] - 48); }
            }
            if port <= 0 || port > 65535 || !krun_net_policy::is_allowed_preview_port(port as u16) {
                write_stderr("krun-vm: invalid or blocked --guest-port\n");
                exit(1);
            }
            exit(krun_posix::c_tcp_forward_stdio(port) as i64);
        }
        if sub == "broker" {
            let name = find_flag_val(argv, "--name");
            let auto_start = has_flag(argv, "--start");
            let ephemeral = has_flag(argv, "--ephemeral") || has_flag(argv, "--create-if-missing");
            var created_ephemeral = false;
            if ephemeral {
                var existing = krun_machine::MachineRecord {};
                if !krun_machine::load_machine(name, existing) {
                    var cerr: u8[>..] = [];
                    if !create_machine_from_args(argv, 3, cerr) {
                        var eframe: u8[>..] = [];
                        eframe.push(123);
                        krun_posix::json_kv_str(eframe, "type", "error", false);
                        krun_posix::json_kv_str(eframe, "id", "");
                        krun_posix::json_kv_str(eframe, "error", cerr[..]);
                        eframe.push(125);
                        let _ = krun_posix::write_be32_frame(1, eframe[..]);
                        exit(1);
                    }
                    created_ephemeral = true;
                }
            }
            let rc = krun_broker::run_broker(name, auto_start || ephemeral);
            if created_ephemeral {
                var md: u8[>..] = [];
                krun_machine::machine_dir(name, md);
                let _ = os::remove_dir_all(md[..]);
            }
            exit(rc);
        }
        if sub == "share" && argv.len >= 4 {
            let ssub = argv[3];
            let name = find_flag_val(argv, "--name");
            var m = krun_machine::MachineRecord {};
            if !krun_machine::load_machine(name, m) { exit(1); }
            if ssub == "add" {
                let host = find_flag_val(argv, "--host");
                let guest = find_flag_val(argv, "--guest");
                if m.volume_count < krun_machine::MAX_VOLUMES && host.len > 0 && guest.len > 0 {
                    krun_machine::fs_set(m.volumes[m.volume_count].host, host);
                    krun_machine::fs_set(m.volumes[m.volume_count].guest, guest);
                    m.volumes[m.volume_count].read_only = has_flag(argv, "--read-only");
                    m.volume_count += 1;
                    let _ = krun_machine::save_machine(m);
                }
                exit(0);
            }
            if ssub == "list" {
                var out: u8[>..] = [];
                out.push(91);
                for i in m.volume_count {
                    if i > 0 { out.push(44); }
                    out.push(123);
                    krun_posix::json_kv_str(out, "host", krun_machine::fs_view(m.volumes[i].host), false);
                    krun_posix::json_kv_str(out, "guest", krun_machine::fs_view(m.volumes[i].guest));
                    krun_posix::json_kv_bool(out, "read_only", m.volumes[i].read_only);
                    out.push(125);
                }
                out.append("]\n");
                write_stdout(out[..]);
                exit(0);
            }
            exit(0);
        }
    }
    write_stderr(str("krun-vm: unsupported command: ", cmd, "\n"));
    exit(2);
}
