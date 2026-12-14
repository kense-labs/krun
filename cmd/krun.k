import std;
import krun_core from "../src";
import krun_core.application.control_plane;
import krun_core.application.oci_runtime;
import krun_core.application.cri_gateway;
import krun_core.domain.cri;
import krun_core.infrastructure.cri_transport;
import krun_core.infrastructure.linux_container;
import krun_core.infrastructure.oci_store;
import krun_core.infrastructure.posix;
import kcli from "../../kcli";

fn parse_octal_mode(s: const u8[:]) -> u32, bool {
    if s.len == 0 { return 0x1b0, true; }
    var v: u32 = 0;
    for i in s.len {
        let c = s[i];
        if c < 48 || c > 55 { return 0, false; }
        v = (v << 3) | (c - 48);
    }
    return v, true;
}

fn main() {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "krun", "2.0.1-k (pure-k, zero-hv, oci, cri-v1)",
                   "KRun zero-HV sandbox, OCI, and CRI control plane CLI");

    let f_ver_short = kcli::app_add_flag(app, kcli::FlagSpec { command: 0, name: "print-version", short: 'V', kind: kcli::KIND_SWITCH, summary: "Print version", .. });
    let c_ver = kcli::ensure_command_path(app, "version", "Print krun version");
    let c_doc = kcli::ensure_command_path(app, "doctor", "Emit JSON environment diagnostics");
    let _     = kcli::app_add_flag(app, kcli::FlagSpec { command: c_doc, name: "json", kind: kcli::KIND_SWITCH, summary: "Emit JSON output", .. });
    let c_sb  = kcli::ensure_command_path(app, "support-bundle", "Emit support bundle diagnostics");
    let f_sb_out = kcli::app_add_flag(app, kcli::FlagSpec { command: c_sb, name: "out", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Write support bundle to file", .. });

    let c_serve = kcli::ensure_command_path(app, "serve", "Run JSON-RPC control-plane server");
    let f_serve_sock = kcli::app_add_flag(app, kcli::FlagSpec { command: c_serve, name: "sock", alias: "socket", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Control socket path", .. });

    let c_call = kcli::ensure_command_path(app, "call", "Invoke a control-plane JSON-RPC method");
    app.commands[c_call].max_args = 1;
    let f_call_sock   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_call, name: "sock", alias: "socket", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Control socket path", .. });
    let f_call_params = kcli::app_add_flag(app, kcli::FlagSpec { command: c_call, name: "params", kind: kcli::KIND_TEXT, value_name: "JSON", summary: "JSON params object", .. });

    let c_run = kcli::ensure_command_path(app, "run", "Run a command inside zero-HV knix sandbox");
    app.commands[c_run].max_args = -1;
    app.commands[c_run].passthrough = true;
    app.commands[c_run].passthrough_after = 1;
    let f_run_wd = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "workdir", short: 'C', kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Working directory", .. });
    let _        = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "harness", short: 'H', kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Harness profile", .. });
    let _        = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "image", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Image path", .. });

    let oci_cmds = krun_oci_runtime::register_oci_commands(app);

    let c_cri = kcli::ensure_command_path(app, "cri", "Kubernetes CRI gateway commands");
    app.commands[c_cri].require_subcommand = true;

    let c_cri_serve = kcli::ensure_command_path(app, "cri serve", "Serve CRI gateway");
    let f_cs_sock   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "socket", alias: "sock", kind: kcli::KIND_TEXT, value_name: "PATH", default_value: "/run/krun-cri.sock", has_default: true, summary: "CRI socket path", .. });
    let f_cs_dsock  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "docker-socket", alias: "kiri-socket", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Upstream Docker/Kiri socket path", .. });
    let f_cs_sdir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_cs_cidr   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "cidr", kind: kcli::KIND_TEXT, value_name: "CIDR", default_value: "10.88.0.0/16", has_default: true, summary: "Pod network CIDR", .. });
    let f_cs_mode   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "socket-mode", kind: kcli::KIND_TEXT, value_name: "OCTAL", default_value: "0660", has_default: true, summary: "Unix socket mode (default 0660)", .. });
    let f_cs_auid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "allowed-uid", kind: kcli::KIND_TEXT, value_name: "UID", summary: "Additional authorized peer UID (SO_PEERCRED)", .. });
    let f_cs_agid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "allowed-gid", kind: kcli::KIND_TEXT, value_name: "GID", summary: "Additional authorized peer GID (SO_PEERCRED)", .. });
    let f_cs_stream = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "stream-addr", kind: kcli::KIND_TEXT, value_name: "IP:PORT", default_value: "127.0.0.1:0", has_default: true, summary: "CRI Streaming Server address or 'off'", .. });
    let f_cs_cnic   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "cni-conf-dir", kind: kcli::KIND_TEXT, value_name: "DIR", default_value: "/etc/cni/net.d", has_default: true, summary: "CNI configuration directory", .. });
    let f_cs_cnib   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "cni-bin-dir", kind: kcli::KIND_TEXT, value_name: "DIR", default_value: "/opt/cni/bin", has_default: true, summary: "CNI plugin binary directory", .. });
    let f_cs_logsz  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "max-log-size", kind: kcli::KIND_TEXT, value_name: "BYTES", default_value: "10485760", has_default: true, summary: "Max CRI container log file size before rotation", .. });
    let f_cs_logn   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "max-log-files", kind: kcli::KIND_TEXT, value_name: "N", default_value: "5", has_default: true, summary: "Max rotated CRI log files retained", .. });
    let f_cs_userns = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "userns", kind: kcli::KIND_SWITCH, summary: "Enable Linux user namespace isolation", .. });

    let c_cri_status = kcli::ensure_command_path(app, "cri status", "Query CRI gateway status");
    let f_cst_sock = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_status, name: "socket", alias: "sock", kind: kcli::KIND_TEXT, value_name: "PATH", default_value: "/run/krun-cri.sock", has_default: true, summary: "CRI socket path", .. });

    let c_cri_load = kcli::ensure_command_path(app, "cri load", "Import a local OCI tar or directory");
    app.commands[c_cri_load].max_args = 1;
    let f_cl_tag  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_load, name: "tag", short: 't', kind: kcli::KIND_TEXT, value_name: "REF", summary: "Image tag", .. });
    let f_cl_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_load, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });

    let c_cri_gc = kcli::ensure_command_path(app, "cri gc", "Garbage-collect unreferenced OCI images and stale exec records");
    let f_cg_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_gc, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });

    let argv = args();
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    let empty_cfg: kcli::ConfigEntry[0] = [];

    let rc = kcli::run_app(app, ctx, argv[1..], empty_cfg) { _a, _c, inv =>
        var out_rc: i32 = 0;
        if inv.command == 0 {
            if kcli::resolved_active(inv, f_ver_short) {
                print("krun 2.0.1-k (pure-k, zero-hv, oci, cri-v1)");
            } else {
                write_stderr("Usage: krun <doctor|support-bundle|serve|call|run|oci|cri|version> ...\n");
                out_rc = 2;
            }
        } else if inv.command == c_ver {
            print("krun 2.0.1-k (pure-k, zero-hv, oci, cri-v1)");
        } else if inv.command == c_doc {
            var doc: u8[>..] = [];
            krun_control_plane::build_doctor_json(doc);
            doc.push(10);
            write_stdout(doc[..]);
        } else if inv.command == c_sb {
            var sb: u8[>..] = [];
            krun_control_plane::build_support_bundle(sb);
            let out_p = kcli::resolved_text(inv, f_sb_out);
            if out_p.len > 0 {
                if !write_file(out_p, sb[..]) {
                    write_stderr(str("krun: failed to write ", out_p, "\n"));
                    out_rc = 1;
                }
            } else {
                write_stdout(sb[..]);
            }
        } else if inv.command == c_serve {
            out_rc = krun_control_plane::cmd_serve(kcli::resolved_text(inv, f_serve_sock)) as i32;
        } else if inv.command == c_call {
            if inv.positionals.len < 1 {
                write_stderr("krun: call requires METHOD\n");
                out_rc = 2;
            } else {
                out_rc = krun_control_plane::cmd_call(
                    kcli::positional_text(inv, 0),
                    kcli::resolved_text(inv, f_call_sock),
                    kcli::resolved_text(inv, f_call_params),
                ) as i32;
            }
        } else if inv.command == c_run {
            var cmd_argv: const u8[:][>..] = [];
            for i in inv.positionals.len { cmd_argv.push(kcli::positional_text(inv, i)); }
            out_rc = krun_control_plane::cmd_run_exec(kcli::resolved_text(inv, f_run_wd), cmd_argv[..]) as i32;
        } else if inv.command == c_cri_serve {
            let sdir_arg = kcli::resolved_text(inv, f_cs_sdir);
            var sdir: u8[>..] = [];
            if sdir_arg.len > 0 { sdir.append(sdir_arg); }
            else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); }
            else { krun_posix::state_dir(sdir); }
            let smode, mok = parse_octal_mode(kcli::resolved_text(inv, f_cs_mode));
            if !mok || !krun_cri::is_safe_socket_mode(smode as i32) {
                write_stderr(str("krun cri serve: unsafe --socket-mode rejected (use 0600..0660): ", kcli::resolved_text(inv, f_cs_mode), "\n"));
                out_rc = 2;
            } else {
                var auid: i32 = -1;
                let auid_s = kcli::resolved_text(inv, f_cs_auid);
                if auid_s.len > 0 { let v, ok = krun_linux_container::parse_dec_i32(auid_s); if ok { auid = v; } }
                var agid: i32 = -1;
                let agid_s = kcli::resolved_text(inv, f_cs_agid);
                if agid_s.len > 0 { let v, ok = krun_linux_container::parse_dec_i32(agid_s); if ok { agid = v; } }
                var log_sz: i64 = 10485760;
                let lsz_s = kcli::resolved_text(inv, f_cs_logsz);
                if lsz_s.len > 0 { let v, ok = krun_linux_container::parse_dec_i32(lsz_s); if ok && v >= 4096 { log_sz = v; } }
                var log_n: i32 = 5;
                let ln_s = kcli::resolved_text(inv, f_cs_logn);
                if ln_s.len > 0 { let v, ok = krun_linux_container::parse_dec_i32(ln_s); if ok && v >= 1 && v <= 32 { log_n = v; } }
                out_rc = krun_cri_transport::serve_cri_gateway(
                    kcli::resolved_text(inv, f_cs_sock),
                    kcli::resolved_text(inv, f_cs_dsock),
                    sdir[..],
                    kcli::resolved_text(inv, f_cs_cidr),
                    smode, auid, agid,
                    kcli::resolved_text(inv, f_cs_stream),
                    kcli::resolved_text(inv, f_cs_cnic),
                    kcli::resolved_text(inv, f_cs_cnib),
                    log_sz, log_n,
                    kcli::resolved_active(inv, f_cs_userns),
                ) as i32;
            }
        } else if inv.command == c_cri_status {
            out_rc = krun_cri_transport::cmd_cri_status(kcli::resolved_text(inv, f_cst_sock)) as i32;
        } else if inv.command == c_cri_gc {
            let sdir_arg = kcli::resolved_text(inv, f_cg_sdir);
            var sdir: u8[>..] = [];
            if sdir_arg.len > 0 { sdir.append(sdir_arg); }
            else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); }
            else { krun_posix::state_dir(sdir); }
            var gw = krun_cri_gateway::CriGateway {};
            gw.state_dir.append(sdir[..]);
            let n_rem = krun_cri_gateway::gw_gc_images(gw);
            print(str("gc removed_images=", n_rem));
        } else if inv.command == c_cri_load {
            if inv.positionals.len < 1 {
                write_stderr("Usage: krun cri load <tar-or-oci-dir> [--tag <name:tag>] [--state-dir <dir>]\n");
                out_rc = 2;
            } else {
                let sdir_arg = kcli::resolved_text(inv, f_cl_sdir);
                var sdir: u8[>..] = [];
                if sdir_arg.len > 0 { sdir.append(sdir_arg); }
                else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); }
                else { krun_posix::state_dir(sdir); }
                var rec = krun_oci_store::OciImageRecord {};
                var err: u8[>..] = [];
                if !krun_oci_store::image_store_import_local(sdir[..], kcli::positional_text(inv, 0), kcli::resolved_text(inv, f_cl_tag), rec, err) {
                    write_stderr(str("krun cri load failed: ", err[..], "\n"));
                    out_rc = 1;
                } else {
                    print(str("loaded ", rec.digest[..], " (", rec.size_bytes, " bytes)"));
                }
            }
        } else {
            let oci_rc = krun_oci_runtime::dispatch_oci_kcli(inv, oci_cmds, if argv.len > 0 { argv[0] } else { "krun" });
            out_rc = if oci_rc >= 0 { oci_rc as i32 } else { 2 };
        }
        out_rc
    };
    exit(rc);
}
