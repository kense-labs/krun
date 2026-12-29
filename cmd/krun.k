namespace krun_cli;
import std;
import sdks.k.krun_client;
import sdks.k.wire;
import src.krun_core;
import src.application.control_plane;
import src.application.oci_runtime;
import src.application.cri_gateway;
import src.domain.cri;
import src.adapters.cri_transport;
import src.infrastructure.knix_session;
import src.infrastructure.oci_store;
import src.infrastructure.posix;
import kcli;

fn parse_octal_mode(s: const u8[:]) -> u32, bool {
    if s.len == 0 { return 0x1b0, true; }
    if s.len > 4 { return 0, false; }
    var v: u32 = 0;
    for i in s.len {
        let c = s[i];
        if c < 48 || c > 55 { return 0, false; }
        v = (v << 3) | (c - 48);
    }
    return v, true;
}

fn run() {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "krun", "2.2.0-k (pure-k, zero-hv, oci, cri-v1)",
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
    let f_run_timeout = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "timeout", kind: kcli::KIND_TEXT, value_name: "MS", summary: "Guest timeout in milliseconds (100-119000)", .. });
    let f_run_ro = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "ro", kind: kcli::KIND_TEXT, arity: 2, repeatable: true, summary: "Grant one host file at an absolute guest path (GUEST HOST)", .. });
    let f_run_wd = kcli::app_add_flag(app, kcli::FlagSpec { command: c_run, name: "workdir", short: 'C', kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Working directory", .. });

    let oci_cmds = krun_oci_runtime::register_oci_commands(app);

    let c_cri = kcli::ensure_command_path(app, "cri", "Kubernetes CRI gateway commands");
    app.commands[c_cri].require_subcommand = true;

    let c_cri_serve = kcli::ensure_command_path(app, "cri serve", "Serve CRI gateway");
    let f_cs_sock   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "socket", alias: "sock", kind: kcli::KIND_TEXT, value_name: "PATH", default_value: "/run/krun-cri.sock", has_default: true, summary: "CRI socket path", .. });
    let f_cs_sdir   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_cs_cidr   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "cidr", kind: kcli::KIND_TEXT, value_name: "CIDR", default_value: "10.88.0.0/16", has_default: true, summary: "Pod network CIDR", .. });
    let f_cs_mode   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "socket-mode", kind: kcli::KIND_TEXT, value_name: "OCTAL", default_value: "0660", has_default: true, summary: "Unix socket mode (default 0660)", .. });
    let f_cs_auid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "allowed-uid", kind: kcli::KIND_TEXT, value_name: "UID", summary: "Additional authorized peer UID (SO_PEERCRED)", .. });
    let f_cs_agid   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "allowed-gid", kind: kcli::KIND_TEXT, value_name: "GID", summary: "Additional authorized peer GID (SO_PEERCRED)", .. });
    let f_cs_stream = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "stream-addr", kind: kcli::KIND_TEXT, value_name: "IP:PORT", default_value: "127.0.0.1:0", has_default: true, summary: "CRI Streaming Server address or 'off'", .. });
    let f_cs_logsz  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "max-log-size", kind: kcli::KIND_TEXT, value_name: "BYTES", default_value: "10485760", has_default: true, summary: "Max CRI container log file size before rotation", .. });
    let f_cs_logn   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "max-log-files", kind: kcli::KIND_TEXT, value_name: "N", default_value: "5", has_default: true, summary: "Max rotated CRI log files retained", .. });
    let f_cs_tier   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_serve, name: "capacity-tier", kind: kcli::KIND_TEXT, value_name: "TIER", default_value: "default", has_default: true, summary: "Concurrency tier: default or node (128+ sandboxes)", .. });

    let c_cri_status = kcli::ensure_command_path(app, "cri status", "Query CRI gateway status");
    let f_cst_sock = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_status, name: "socket", alias: "sock", kind: kcli::KIND_TEXT, value_name: "PATH", default_value: "/run/krun-cri.sock", has_default: true, summary: "CRI socket path", .. });

    let c_cri_load = kcli::ensure_command_path(app, "cri load", "Import a local OCI tar or directory");
    app.commands[c_cri_load].max_args = 1;
    let f_cl_tag  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_load, name: "tag", short: 't', kind: kcli::KIND_TEXT, value_name: "REF", summary: "Image tag", .. });
    let f_cl_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_load, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });

    let c_cri_gc = kcli::ensure_command_path(app, "cri gc", "Garbage-collect unreferenced OCI images and stale exec records");
    let f_cg_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_cri_gc, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });

    let c_snap = kcli::ensure_command_path(app, "snapshot", "Manage sandbox checkpoints, golden snapshots, suspend/resume & fork");
    app.commands[c_snap].require_subcommand = true;
    let c_snap_create = kcli::ensure_command_path(app, "snapshot create", "Checkpoint a running container (optional --golden seal)");
    let f_sc_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_create, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_sc_cid  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_create, name: "container", kind: kcli::KIND_TEXT, value_name: "CID", summary: "Container ID or prefix", .. });
    let f_sc_out  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_create, name: "out", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Destination snapshot path", .. });
    let f_sc_gold = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_create, name: "golden", kind: kcli::KIND_SWITCH, summary: "Seal as read-only immutable Golden Snapshot", .. });

    let c_snap_pause = kcli::ensure_command_path(app, "snapshot pause", "Checkpoint and suspend container (releases 100% RAM)");
    let f_sp_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_pause, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_sp_cid  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_pause, name: "container", kind: kcli::KIND_TEXT, value_name: "CID", summary: "Container ID or prefix", .. });
    let f_sp_out  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_pause, name: "out", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Destination snapshot path", .. });

    let c_snap_resume = kcli::ensure_command_path(app, "snapshot resume", "Resume a suspended container from its snapshot");
    let f_sr_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_resume, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_sr_cid  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_resume, name: "container", kind: kcli::KIND_TEXT, value_name: "CID", summary: "Container ID or prefix", .. });
    let f_sr_snap = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_resume, name: "snapshot", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Optional snapshot path override", .. });

    let c_snap_fork = kcli::ensure_command_path(app, "snapshot fork", "Fork a new isolated CoW sandbox from a Golden Snapshot");
    let f_sf_sdir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_fork, name: "state-dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "CRI state directory", .. });
    let f_sf_cid  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_fork, name: "from-container", kind: kcli::KIND_TEXT, value_name: "CID", summary: "Template container ID", .. });
    let f_sf_snap = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_fork, name: "snapshot", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Golden snapshot path", .. });
    let f_sf_name = kcli::app_add_flag(app, kcli::FlagSpec { command: c_snap_fork, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "New sandbox fork name", .. });

    let argv = args();
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    let empty_cfg: kcli::ConfigEntry[0] = [];

    let rc = kcli::run_app(app, ctx, argv[1..], empty_cfg) { _a, _c, inv =>
        var out_rc: i32 = 0;
        if inv.command == 0 {
            if kcli::resolved_active(inv, f_ver_short) {
                print("krun 2.2.0-k (pure-k, zero-hv, oci, cri-v1)");
            } else {
                write_stderr("Usage: krun <doctor|support-bundle|serve|call|run|oci|cri|snapshot|version> ...\n");
                out_rc = 2;
            }
        } else if inv.command == c_ver {
            print("krun 2.2.0-k (pure-k, zero-hv, oci, cri-v1)");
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
            var files: const u8[:][>..] = [];
            for occ in inv.values {
                if occ.flag == f_run_ro { files.push(inv.pool[occ.span.off..occ.span.off+occ.span.len]); }
            }
            out_rc = krun_control_plane::cmd_run_exec(kcli::resolved_text(inv, f_run_wd), cmd_argv[..], false, false, kcli::resolved_text(inv, f_run_timeout), files[..]) as i32;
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
                var agid: i32 = -1;
                var log_sz: i64 = 10485760;
                var log_n: i32 = 5;
                var args_ok = true;
                let auid_s = kcli::resolved_text(inv, f_cs_auid);
                if auid_s.len > 0 {
                    let v, ok = krun_knix::parse_dec_i32(auid_s);
                    if !ok || v < 0 { write_stderr("krun cri serve: invalid --allowed-uid\n"); args_ok = false; }
                    else { auid = v; }
                }
                let agid_s = kcli::resolved_text(inv, f_cs_agid);
                if args_ok && agid_s.len > 0 {
                    let v, ok = krun_knix::parse_dec_i32(agid_s);
                    if !ok || v < 0 { write_stderr("krun cri serve: invalid --allowed-gid\n"); args_ok = false; }
                    else { agid = v; }
                }
                let lsz_s = kcli::resolved_text(inv, f_cs_logsz);
                if args_ok && lsz_s.len > 0 {
                    let v, ok = krun_knix::parse_dec_i32(lsz_s);
                    if !ok || v < 4096 { write_stderr("krun cri serve: --max-log-size must be >= 4096\n"); args_ok = false; }
                    else { log_sz = v; }
                }
                let ln_s = kcli::resolved_text(inv, f_cs_logn);
                if args_ok && ln_s.len > 0 {
                    let v, ok = krun_knix::parse_dec_i32(ln_s);
                    if !ok || v < 1 || v > 32 { write_stderr("krun cri serve: --max-log-files must be 1..32\n"); args_ok = false; }
                    else { log_n = v; }
                }
                var cap_tier: i32 = 0;
                let tier_s = kcli::resolved_text(inv, f_cs_tier);
                if args_ok && tier_s.len > 0 {
                    let t, tok = krun_cri::parse_capacity_tier(tier_s);
                    if !tok { write_stderr("krun cri serve: --capacity-tier must be default or node\n"); args_ok = false; }
                    else { cap_tier = t; }
                }
                if !args_ok {
                    out_rc = 2;
                } else {
                    out_rc = krun_cri_transport::serve_cri_gateway(
                        kcli::resolved_text(inv, f_cs_sock),
                        sdir[..],
                        kcli::resolved_text(inv, f_cs_cidr),
                        smode, auid, agid,
                        kcli::resolved_text(inv, f_cs_stream),
                        log_sz, log_n, cap_tier,
                    ) as i32;
                }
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
            if n_rem < 0 {
                write_stderr("cannot enumerate container references for image GC\n");
                out_rc = 1;
            } else {
                print(str("gc removed_images=", n_rem));
            }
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
        } else if inv.command == c_snap_create {
            var sdir: u8[>..] = [];
            let sa = kcli::resolved_text(inv, f_sc_sdir);
            if sa.len > 0 { sdir.append(sa); } else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); } else { krun_posix::state_dir(sdir); }
            var err: u8[>..] = [];
            if !krun_cri_gateway::gw_snapshot_create(sdir[..], kcli::resolved_text(inv, f_sc_cid), kcli::resolved_text(inv, f_sc_out), kcli::resolved_active(inv, f_sc_gold), false, err) {
                write_stderr(str("krun snapshot create failed: ", err[..], "\n"));
                out_rc = 1;
            } else {
                print(str("snapshot created: ", kcli::resolved_text(inv, f_sc_out)));
            }
        } else if inv.command == c_snap_pause {
            var sdir: u8[>..] = [];
            let sa = kcli::resolved_text(inv, f_sp_sdir);
            if sa.len > 0 { sdir.append(sa); } else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); } else { krun_posix::state_dir(sdir); }
            var err: u8[>..] = [];
            if !krun_cri_gateway::gw_snapshot_create(sdir[..], kcli::resolved_text(inv, f_sp_cid), kcli::resolved_text(inv, f_sp_out), false, true, err) {
                write_stderr(str("krun snapshot pause failed: ", err[..], "\n"));
                out_rc = 1;
            } else {
                print(str("sandbox suspended: ", kcli::resolved_text(inv, f_sp_out)));
            }
        } else if inv.command == c_snap_resume {
            var sdir: u8[>..] = [];
            let sa = kcli::resolved_text(inv, f_sr_sdir);
            if sa.len > 0 { sdir.append(sa); } else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); } else { krun_posix::state_dir(sdir); }
            var err: u8[>..] = [];
            if !krun_cri_gateway::gw_snapshot_resume(sdir[..], kcli::resolved_text(inv, f_sr_cid), kcli::resolved_text(inv, f_sr_snap), err) {
                write_stderr(str("krun snapshot resume failed: ", err[..], "\n"));
                out_rc = 1;
            } else {
                print(str("sandbox resumed: ", kcli::resolved_text(inv, f_sr_cid)));
            }
        } else if inv.command == c_snap_fork {
            var sdir: u8[>..] = [];
            let sa = kcli::resolved_text(inv, f_sf_sdir);
            if sa.len > 0 { sdir.append(sa); } else if krun_posix::is_linux() { sdir.append("/var/lib/krun"); } else { krun_posix::state_dir(sdir); }
            var ncid: u8[>..] = [];
            var err: u8[>..] = [];
            if !krun_cri_gateway::gw_snapshot_fork(sdir[..], kcli::resolved_text(inv, f_sf_cid), kcli::resolved_text(inv, f_sf_snap), kcli::resolved_text(inv, f_sf_name), ncid, err) {
                write_stderr(str("krun snapshot fork failed: ", err[..], "\n"));
                out_rc = 1;
            } else {
                print(ncid[..]);
            }
        } else {
            let oci_rc = krun_oci_runtime::dispatch_oci_kcli(inv, oci_cmds, if argv.len > 0 { argv[0] } else { "krun" });
            out_rc = if oci_rc >= 0 { oci_rc as i32 } else { 2 };
        }
        out_rc
    };
    exit(rc);
}
