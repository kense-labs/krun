namespace krun_vm_cli;
import std;
import os;
import net;
import json;
import src.krun_core;
import src.domain.net_policy;
import src.domain.ssh_agent;
import src.domain.policy;
import src.domain.protocol;
import src.domain.sci_env;
import src.infrastructure.posix;
import src.infrastructure.bundle_store;
import src.infrastructure.machine_store;
import src.infrastructure.kvmm_session;
import src.infrastructure.sparse;
import src.application.wsio;
import src.application.broker;
import src.application.control_plane;
import src.application.oci_runtime;
import kcli;

fn cmd_native_probe(diagnostics: bool) -> i64 {
    var knix_p: u8[>..] = [];
    let found = krun_posix::find_knix_bin(knix_p);
    var doc_out: u8[>..] = [];
    var doc_err: u8[>..] = [];
    var to = false;
    var knix_ok = false;
    if found {
        let argv: const u8[:][3] = [knix_p[..], "doctor", "--json"];
        let probe_tmo: i64 = if krun_posix::is_windows() { 15000 } else { 5000 };
        var rc = krun_posix::run_capture(argv[..], "", "", true, "", probe_tmo, doc_out, doc_err, to);
        if rc != 0 && to {
            doc_out.clear(); doc_err.clear(); to = false;
            rc = krun_posix::run_capture(argv[..], "", "", true, "", probe_tmo, doc_out, doc_err, to);
        }
        knix_ok = rc == 0 && doc_out.len > 0;
    }
    var hos: u8[>..] = [];
    var harch: u8[>..] = [];
    let _ = host_os(hos);
    let _ = host_arch(harch);

    var kvmm_p: u8[>..] = [];
    let has_kvmm = krun_posix::find_kvmm_bin(kvmm_p);
    var kvmm_ok = false;
    if has_kvmm {
        var ko: u8[>..] = []; var ke: u8[>..] = []; var kto = false;
        let kargv: const u8[:][3] = [kvmm_p[..], "doctor", "--json"];
        kvmm_ok = krun_posix::run_capture(kargv[..], "", "", true, "", 5000, ko, ke, kto) == 0 && ko.len > 0;
    }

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
        krun_posix::json_kv_bool(out, "kvmm_ready", kvmm_ok);
        krun_posix::json_kv_str(out, "kvmm_bin", kvmm_p[..]);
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

struct MachineCreateFlags {
    f_name:       i64 = -1,
    f_image:      i64 = -1,
    f_backend:    i64 = -1,
    f_vcpus:      i64 = -1,
    f_ram_mb:     i64 = -1,
    f_kernel:     i64 = -1,
    f_initrd:     i64 = -1,
    f_net:        i64 = -1,
    f_block_priv: i64 = -1,
    f_volume:     i64 = -1,
    f_ssh_agent:  i64 = -1,
    f_egress_px:  i64 = -1,
    f_host_tools: i64 = -1,
    f_allow_dom:  i64 = -1,
    f_deny_dom:   i64 = -1,
    f_priv_blk:   i64 = -1,
    f_cache_blk:  i64 = -1,
    f_ro_blk:     i64 = -1,
    f_start:      i64 = -1,
    f_ephemeral:  i64 = -1,
    f_create_mis: i64 = -1,
}

fn register_machine_create_flags(app: kcli::AppSpec&, cmd_idx: i64) -> MachineCreateFlags {
    var f = MachineCreateFlags {};
    f.f_name       = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });
    f.f_image      = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "image", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Rootfs image path", .. });
    f.f_backend    = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "backend", kind: kcli::KIND_TEXT, value_name: "BACKEND", default_value: "knix", has_default: true, summary: "Execution backend (knix | kvmm)", .. });
    f.f_vcpus      = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "vcpus", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "4", has_default: true, summary: "vCPU count (kvmm backend)", .. });
    f.f_ram_mb     = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "ram-mb", kind: kcli::KIND_INTEGER, value_name: "MIB", default_value: "2048", has_default: true, summary: "RAM MiB (kvmm backend)", .. });
    f.f_kernel     = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "kernel", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Linux kernel path (kvmm backend)", .. });
    f.f_initrd     = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "initrd", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Linux initrd path (kvmm backend)", .. });
    f.f_net        = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "net", kind: kcli::KIND_SWITCH, summary: "Enable outbound networking", .. });
    f.f_block_priv = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "block-private", kind: kcli::KIND_SWITCH, summary: "Block private CIDR ranges", .. });
    f.f_volume     = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "volume", short: 'v', kind: kcli::KIND_TEXT, value_name: "SPEC", repeatable: true, summary: "Mount volume HOST:GUEST[:ro|rw]", .. });
    f.f_ssh_agent  = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "ssh-agent", kind: kcli::KIND_TEXT, value_name: "ENDPOINT", implicit_value: "auto", summary: "Enable SSH agent forwarding", .. });
    f.f_egress_px  = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "egress-proxy-endpoint", kind: kcli::KIND_TEXT, value_name: "URL", summary: "Egress proxy endpoint", .. });
    f.f_host_tools = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "host-tools-endpoint", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Host tools socket endpoint", .. });
    f.f_allow_dom  = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "egress-allow-domains", kind: kcli::KIND_TEXT, value_name: "CSV", repeatable: true, summary: "Allowed egress domains CSV", .. });
    f.f_deny_dom   = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "egress-deny-domains", kind: kcli::KIND_TEXT, value_name: "CSV", repeatable: true, summary: "Denied egress domains CSV", .. });
    let _          = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "expose-core-api", kind: kcli::KIND_SWITCH, summary: "Expose core API", .. });
    f.f_ephemeral  = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "ephemeral", kind: kcli::KIND_SWITCH, summary: "Ephemeral machine lifecycle", .. });
    let _          = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "inline-workspace-io", kind: kcli::KIND_SWITCH, summary: "Inline workspace I/O", .. });
    f.f_start      = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "start", kind: kcli::KIND_SWITCH, summary: "Auto-start machine", .. });
    f.f_create_mis = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "create-if-missing", kind: kcli::KIND_SWITCH, summary: "Create machine if missing", .. });
    f.f_priv_blk   = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "private-block", kind: kcli::KIND_TEXT, value_name: "SPEC", repeatable: true, summary: "Private block mount spec", .. });
    f.f_cache_blk  = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "cache-block", kind: kcli::KIND_TEXT, value_name: "SPEC", repeatable: true, summary: "Cache block mount spec", .. });
    f.f_ro_blk     = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "ro-block", kind: kcli::KIND_TEXT, value_name: "SPEC", repeatable: true, summary: "Read-only block mount spec", .. });
    let _          = kcli::app_add_flag(app, kcli::FlagSpec { command: cmd_idx, name: "private-block-image", kind: kcli::KIND_TEXT, value_name: "PATH", repeatable: true, summary: "Private block image path", .. });
    return f;
}

fn create_machine_from_inv(inv: const kcli::Invocation&, f: const MachineCreateFlags&, err_out: u8[>..]&) -> bool {
    err_out.clear();
    var m = krun_machine::MachineRecord {};
    krun_machine::fs_set(m.state, "created");
    krun_machine::fs_set(m.backend, "knix");

    let name_arg = kcli::resolved_text(inv, f.f_name);
    if name_arg.len > 0 { krun_machine::fs_set(m.name, name_arg); }
    let img_arg = kcli::resolved_text(inv, f.f_image);
    if img_arg.len > 0 { krun_machine::fs_set(m.image, img_arg); }
    let be_arg = kcli::resolved_text(inv, f.f_backend);
    if be_arg.len > 0 {
        if be_arg != "knix" && be_arg != "kvmm" {
            err_out.append(str("invalid --backend (expected knix|kvmm): ", be_arg));
            return false;
        }
        krun_machine::fs_set(m.backend, be_arg);
    }
    var vc64: i64 = 4;
    if kcli::strict_parse_i64(kcli::resolved_text(inv, f.f_vcpus), vc64) && vc64 >= 1 && vc64 <= 8 { m.vcpus = vc64 as i32; }
    var rm64: i64 = 2048;
    if kcli::strict_parse_i64(kcli::resolved_text(inv, f.f_ram_mb), rm64) && rm64 >= 128 && rm64 <= 16384 { m.ram_mb = rm64 as i32; }
    let kr_arg = kcli::resolved_text(inv, f.f_kernel);
    if kr_arg.len > 0 { krun_machine::fs_set(m.kernel, kr_arg); }
    let rd_arg = kcli::resolved_text(inv, f.f_initrd);
    if rd_arg.len > 0 { krun_machine::fs_set(m.initrd, rd_arg); }
    m.network = kcli::resolved_active(inv, f.f_net);
    m.block_private = kcli::resolved_active(inv, f.f_block_priv);

    for occ in inv.values {
        let val = kcli::pool_get(inv.pool[..], occ.span);
        if occ.flag == f.f_volume {
            if m.volume_count < krun_machine::MAX_VOLUMES {
                var v = krun_machine::VolumeSpec {};
                if !krun_machine::parse_volume_arg(val, v) {
                    err_out.append(str("invalid volume spec: ", val));
                    return false;
                }
                m.volumes[m.volume_count] = v;
                m.volume_count += 1;
            }
        } else if occ.flag == f.f_allow_dom {
            var st: i64 = 0;
            while st < val.len {
                var en = st;
                while en < val.len && val[en] != 44 { en += 1; }
                if en > st && m.allow_count < krun_machine::MAX_DOMAINS {
                    krun_machine::fs_set(m.allow_domains[m.allow_count], val[st..en]);
                    m.allow_count += 1;
                }
                st = en + 1;
            }
        } else if occ.flag == f.f_deny_dom {
            var st: i64 = 0;
            while st < val.len {
                var en = st;
                while en < val.len && val[en] != 44 { en += 1; }
                if en > st && m.deny_count < krun_machine::MAX_DOMAINS {
                    krun_machine::fs_set(m.deny_domains[m.deny_count], val[st..en]);
                    m.deny_count += 1;
                }
                st = en + 1;
            }
        } else if occ.flag == f.f_priv_blk {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(val, bsrc, bgst) {
                krun_machine::fs_set(m.private_block_guest, bgst[..]);
            } else if krun_sci_env::is_safe_block_guest_path(val) {
                krun_machine::fs_set(m.private_block_guest, val);
            } else {
                err_out.append(str("invalid --private-block spec: ", val));
                return false;
            }
        } else if occ.flag == f.f_cache_blk {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(val, bsrc, bgst) {
                krun_machine::fs_set(m.cache_block_guest, bgst[..]);
            } else if krun_sci_env::is_safe_block_guest_path(val) {
                krun_machine::fs_set(m.cache_block_guest, val);
            } else {
                err_out.append(str("invalid --cache-block spec: ", val));
                return false;
            }
        } else if occ.flag == f.f_ro_blk {
            var bsrc: u8[>..] = [];
            var bgst: u8[>..] = [];
            if krun_sci_env::parse_block_spec(val, bsrc, bgst) {
                krun_machine::fs_set(m.ro_block_src, bsrc[..]);
                krun_machine::fs_set(m.ro_block_guest, bgst[..]);
            } else if krun_sci_env::is_safe_block_guest_path(val) {
                krun_machine::fs_set(m.ro_block_guest, val);
            } else {
                err_out.append(str("invalid --ro-block spec: ", val));
                return false;
            }
        }
    }

    if kcli::resolved_present(inv, f.f_ssh_agent) {
        let ep = kcli::resolved_text(inv, f.f_ssh_agent);
        if ep != "auto" && !krun_ssh_agent::validate_endpoint(ep, krun_posix::is_windows()) {
            err_out.append("invalid --ssh-agent endpoint");
            return false;
        }
        krun_machine::fs_set(m.ssh_agent, ep);
    }
    let epx = kcli::resolved_text(inv, f.f_egress_px);
    if epx.len > 0 { krun_machine::fs_set(m.egress_proxy, epx); }
    let hte = kcli::resolved_text(inv, f.f_host_tools);
    if hte.len > 0 {
        krun_machine::fs_set(m.host_tools_endpoint, hte);
        if !krun_posix::is_windows() {
            var dv: u64 = 0;
            var ino: u64 = 0;
            if krun_posix::file_dev_ino(hte, dv, ino) {
                m.has_host_tools_pin = true;
                m.host_tools_dev = dv;
                m.host_tools_ino = ino;
            }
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
    if !krun_machine::create_machine(m) {
        err_out.append("machine already exists or could not be created");
        return false;
    }
    krun_machine::emit_audit("machine_create", name, "ok", krun_machine::fs_view(m.image));
    return true;
}

fn cmd_machine_create_kcli(inv: const kcli::Invocation&, f: const MachineCreateFlags&) -> i64 {
    var err: u8[>..] = [];
    if !create_machine_from_inv(inv, f, err) {
        write_stderr(str("krun-vm: ", err[..], "\n"));
        return 1;
    }
    return 0;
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
    if krun_machine::fs_view(m.backend) == "kvmm" {
        var kerr: u8[>..] = [];
        if !krun_kvmm::start_kvmm_machine(m, kerr) {
            write_stderr(str("krun-vm: ", kerr[..], "\n"));
            return 1;
        }
        return 0;
    }
    krun_machine::fs_set(m.state, "running");
    m.pid = 0;
    if !krun_machine::save_machine(m) { write_stderr("krun-vm: failed to persist machine state\n"); return 1; }
    krun_machine::emit_audit("machine_start", name, "ok", "knix zero-hv ready");
    return 0;
}

fn cmd_machine_stop(name: const u8[:]) -> i64 {
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    if krun_machine::fs_view(m.backend) == "kvmm" {
        if !krun_kvmm::stop_kvmm_machine(m) { return 1; }
        return 0;
    }
    if !krun_machine::terminate_machine(m.pid, 15) {
        write_stderr("krun-vm: cannot confirm machine exit\n"); return 1;
    }
    krun_machine::fs_set(m.state, "stopped");
    m.pid = 0;
    if !krun_machine::save_machine(m) { write_stderr("krun-vm: failed to persist machine state\n"); return 1; }
    krun_machine::emit_audit("machine_stop", name, "ok", "stopped");
    return 0;
}

fn cmd_machine_delete(name: const u8[:], force: bool) -> i64 {
    if !krun_policy::validate_machine_name(name) { return 1; }
    var m = krun_machine::MachineRecord {};
    if krun_machine::load_machine(name, m) {
        if krun_machine::fs_view(m.state) == "running" && !force {
            write_stderr("krun-vm: cannot delete running machine without --force\n");
            return 1;
        }
        if !krun_machine::terminate_machine(m.pid, 9) {
            write_stderr("krun-vm: cannot confirm machine exit\n"); return 1;
        }
    } else if !force {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    var md: u8[>..] = [];
    krun_machine::machine_dir(name, md);
    if os::is_dir(md[..]) && !os::remove_dir_all(md[..]) {
        write_stderr("krun-vm: failed to remove machine directory\n"); return 1;
    }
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
        if !krun_machine::save_machine(m) { write_stderr("krun-vm: failed to persist machine state\n"); return 1; }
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

fn cmd_machine_exec_kcli(name: const u8[:], timeout_ms: const u8[:], inv: const kcli::Invocation&) -> i64 {
    var m = krun_machine::MachineRecord {};
    if !krun_machine::load_machine(name, m) {
        write_stderr(str("krun-vm: machine not found: ", name, "\n"));
        return 1;
    }
    if inv.positionals.len == 0 {
        write_stderr("krun-vm: machine exec requires -- CMD [ARGS...]\n");
        return 2;
    }
    var guest: const u8[:][>..] = [];
    for i in inv.positionals.len { guest.push(kcli::positional_text(inv, i)); }
    if krun_machine::fs_view(m.backend) == "kvmm" {
        if timeout_ms.len > 0 {
            write_stderr("krun-vm: machine exec --timeout is unavailable for kvmm\n");
            return 2;
        }
        return krun_kvmm::exec_kvmm_machine(m, guest[..]);
    }
    return krun_control_plane::cmd_run_exec("", guest[..], m.network, m.block_private, timeout_ms);
}

fn run() {
    var app = kcli::AppSpec { .. };
    kcli::app_init(app, "krun-vm", "2.2.0-k", "KRun zero-HV machine & OCI daemon CLI");
    app.commands[0].require_subcommand = true;

    let c_backend = kcli::ensure_command_path(app, "backend", "Print active backend name");
    let c_probe   = kcli::ensure_command_path(app, "native-probe", "Probe native knix backend readiness");
    let f_probe_d = kcli::app_add_flag(app, kcli::FlagSpec { command: c_probe, name: "diagnostics", kind: kcli::KIND_SWITCH, summary: "Emit JSON diagnostics", .. });
    let _         = kcli::app_add_flag(app, kcli::FlagSpec { command: c_probe, name: "hypervisor-only", kind: kcli::KIND_SWITCH, summary: "Check backend readiness only", .. });

    let oci_cmds = krun_oci_runtime::register_oci_commands(app);

    let c_bseal = kcli::ensure_command_path(app, "bundle seal", "Seal a runtime bundle directory");
    let f_bs_dir = kcli::app_add_flag(app, kcli::FlagSpec { command: c_bseal, name: "dir", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Bundle directory", .. });
    let f_bs_cm  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_bseal, name: "chunk-mib", kind: kcli::KIND_INTEGER, value_name: "MIB", default_value: "16", has_default: true, summary: "Overlay chunk size in MiB", .. });
    let f_bs_rdm = kcli::app_add_flag(app, kcli::FlagSpec { command: c_bseal, name: "root-disk-mode", kind: kcli::KIND_TEXT, value_name: "MODE", summary: "Root disk mode", .. });

    let c_wsio  = kcli::ensure_command_path(app, "native-workspace-io", "Serve workspace I/O lease server");
    let f_ws_ep = kcli::app_add_flag(app, kcli::FlagSpec { command: c_wsio, name: "endpoint", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Socket/pipe endpoint", .. });
    let _       = kcli::app_add_flag(app, kcli::FlagSpec { command: c_wsio, name: "dynamic-leases", kind: kcli::KIND_SWITCH, summary: "Enable dynamic lease protocol on stdin/stdout", .. });

    let c_unpack = kcli::ensure_command_path(app, "native-unpack-sparse", "Unpack gzipped sparse rootfs image");
    let f_unp_src = kcli::app_add_flag(app, kcli::FlagSpec { command: c_unpack, name: "src", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Source .gz file", .. });
    let f_unp_dst = kcli::app_add_flag(app, kcli::FlagSpec { command: c_unpack, name: "dst", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Destination sparse file", .. });

    let c_mach = kcli::ensure_command_path(app, "machine", "Manage zero-HV machines");
    app.commands[c_mach].require_subcommand = true;

    let c_mcreate = kcli::ensure_command_path(app, "machine create", "Create a machine");
    let fm_create = register_machine_create_flags(app, c_mcreate);

    let c_mstart  = kcli::ensure_command_path(app, "machine start", "Start a machine");
    let f_ms_name = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mstart, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let c_mstop   = kcli::ensure_command_path(app, "machine stop", "Stop a machine");
    let f_mst_name = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mstop, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let c_mdel    = kcli::ensure_command_path(app, "machine delete", "Delete a machine");
    let f_md_name = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mdel, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });
    let f_md_frc  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mdel, name: "force", kind: kcli::KIND_SWITCH, summary: "Force delete", .. });

    let c_mrem    = kcli::ensure_command_path(app, "machine remove", "Force-remove a machine");
    let f_mr_name = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mrem, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });
    let _         = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mrem, name: "force", kind: kcli::KIND_SWITCH, summary: "Force delete", .. });

    let c_mstat   = kcli::ensure_command_path(app, "machine status", "Show machine status JSON");
    let f_mstat_n = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mstat, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let c_mls     = kcli::ensure_command_path(app, "machine ls", "List all machines");

    let c_mddir   = kcli::ensure_command_path(app, "machine data-dir", "Print machine data directory");
    let f_mdd_n   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mddir, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let c_mexec   = kcli::ensure_command_path(app, "machine exec", "Execute command inside machine");
    app.commands[c_mexec].max_args = -1;
    app.commands[c_mexec].passthrough = true;
    app.commands[c_mexec].passthrough_after = 1;
    let f_mex_timeout = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mexec, name: "timeout", kind: kcli::KIND_TEXT, value_name: "MS", summary: "Knix guest timeout in milliseconds (100-119000)", .. });
    let f_mex_n   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mexec, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let c_mfwd    = kcli::ensure_command_path(app, "machine forward", "Forward stdio to guest TCP port");
    let f_mfw_n   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mfwd, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });
    let f_mfw_p   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_mfwd, name: "guest-port", kind: kcli::KIND_TEXT, value_name: "PORT", summary: "Guest TCP port", .. });

    let c_mbrok   = kcli::ensure_command_path(app, "machine broker", "Run framed RPC broker for a machine");
    let fm_brok   = register_machine_create_flags(app, c_mbrok);

    let c_ms_add  = kcli::ensure_command_path(app, "machine share add", "Add a shared directory mount");
    let f_msa_n   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ms_add, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });
    let f_msa_h   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ms_add, name: "host", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Host path", .. });
    let f_msa_g   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ms_add, name: "guest", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Guest path", .. });
    let f_msa_ro  = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ms_add, name: "read-only", kind: kcli::KIND_SWITCH, summary: "Read-only mount", .. });

    let c_ms_list = kcli::ensure_command_path(app, "machine share list", "List shared directory mounts");
    let f_msl_n   = kcli::app_add_flag(app, kcli::FlagSpec { command: c_ms_list, name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Machine name", .. });

    let argv = args();
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    let empty_cfg: kcli::ConfigEntry[0] = [];

    let rc = kcli::run_app(app, ctx, argv[1..], empty_cfg) { _a, _c, inv =>
        var out_rc: i32 = 0;
        if inv.command == c_backend {
            print("knix");
        } else if inv.command == c_probe {
            out_rc = cmd_native_probe(kcli::resolved_active(inv, f_probe_d)) as i32;
        } else if inv.command == c_bseal {
            var cm: i64 = 16;
            let _ = kcli::strict_parse_i64(kcli::resolved_text(inv, f_bs_cm), cm);
            if cm <= 0 { cm = 16; }
            out_rc = krun_bundle::seal_bundle(kcli::resolved_text(inv, f_bs_dir), cm, kcli::resolved_text(inv, f_bs_rdm)) as i32;
        } else if inv.command == c_wsio {
            let ep = kcli::resolved_text(inv, f_ws_ep);
            if ep.len == 0 { write_stderr("krun-vm: --endpoint required\n"); out_rc = 2; }
            else { out_rc = krun_wsio::serve_wsio(ep) as i32; }
        } else if inv.command == c_unpack {
            let src = kcli::resolved_text(inv, f_unp_src);
            let dst = kcli::resolved_text(inv, f_unp_dst);
            if src.len == 0 || dst.len == 0 { write_stderr("krun-vm: --src and --dst required\n"); out_rc = 2; }
            else { out_rc = krun_sparse::unpack_gzip_sparse(src, dst) as i32; }
        } else if inv.command == c_mcreate {
            out_rc = cmd_machine_create_kcli(inv, fm_create) as i32;
        } else if inv.command == c_mstart {
            out_rc = cmd_machine_start(kcli::resolved_text(inv, f_ms_name)) as i32;
        } else if inv.command == c_mstop {
            out_rc = cmd_machine_stop(kcli::resolved_text(inv, f_mst_name)) as i32;
        } else if inv.command == c_mdel {
            out_rc = cmd_machine_delete(kcli::resolved_text(inv, f_md_name), kcli::resolved_active(inv, f_md_frc)) as i32;
        } else if inv.command == c_mrem {
            out_rc = cmd_machine_delete(kcli::resolved_text(inv, f_mr_name), true) as i32;
        } else if inv.command == c_mstat {
            out_rc = cmd_machine_status(kcli::resolved_text(inv, f_mstat_n)) as i32;
        } else if inv.command == c_mls {
            out_rc = cmd_machine_ls() as i32;
        } else if inv.command == c_mddir {
            let name = kcli::resolved_text(inv, f_mdd_n);
            if !krun_policy::validate_machine_name(name) {
                write_stderr("krun-vm: invalid machine --name\n");
                out_rc = 1;
            } else {
                var md: u8[>..] = [];
                krun_machine::machine_dir(name, md);
                print(md[..]);
            }
        } else if inv.command == c_mexec {
            out_rc = cmd_machine_exec_kcli(kcli::resolved_text(inv, f_mex_n), kcli::resolved_text(inv, f_mex_timeout), inv) as i32;
        } else if inv.command == c_mfwd {
            let name = kcli::resolved_text(inv, f_mfw_n);
            let gp = kcli::resolved_text(inv, f_mfw_p);
            var m = krun_machine::MachineRecord {};
            if !krun_machine::load_machine(name, m) {
                write_stderr(str("krun-vm: machine not found: ", name, "\n"));
                out_rc = 1;
            } else {
                var port64: i64 = 0;
                if !kcli::strict_parse_i64(gp, port64) || port64 <= 0 || port64 > 65535 || !krun_net_policy::is_allowed_preview_port(port64 as u16) {
                    write_stderr("krun-vm: invalid or blocked --guest-port\n");
                    out_rc = 1;
                } else {
                    out_rc = krun_posix::c_tcp_forward_stdio(port64 as i32);
                }
            }
        } else if inv.command == c_mbrok {
            let name = kcli::resolved_text(inv, fm_brok.f_name);
            let auto_start = kcli::resolved_active(inv, fm_brok.f_start);
            let exclusive = kcli::resolved_active(inv, fm_brok.f_ephemeral);
            let ephemeral = exclusive || kcli::resolved_active(inv, fm_brok.f_create_mis);
            var created_ephemeral = false;
            var ok_init = true;
            if ephemeral {
                var existing = krun_machine::MachineRecord {};
                if exclusive || !krun_machine::load_machine(name, existing) {
                    var cerr: u8[>..] = [];
                    if !create_machine_from_inv(inv, fm_brok, cerr) {
                        var eframe: u8[>..] = [];
                        eframe.push(123);
                        krun_posix::json_kv_str(eframe, "type", "error", false);
                        krun_posix::json_kv_str(eframe, "id", "");
                        krun_posix::json_kv_str(eframe, "error", cerr[..]);
                        eframe.push(125);
                        let _ = krun_posix::write_be32_frame(1, eframe[..]);
                        out_rc = 1;
                        ok_init = false;
                    } else {
                        created_ephemeral = true;
                    }
                }
            }
            if ok_init {
                let brc = krun_broker::run_broker(name, auto_start || ephemeral);
                out_rc = brc as i32;
                if created_ephemeral {
                    var md: u8[>..] = [];
                    krun_machine::machine_dir(name, md);
                    if !os::remove_dir_all(md[..]) {
                        write_stderr("krun-vm: failed to remove ephemeral machine\n"); out_rc = 1;
                    }
                }
            }
        } else if inv.command == c_ms_add {
            let name = kcli::resolved_text(inv, f_msa_n);
            var m = krun_machine::MachineRecord {};
            if !krun_machine::load_machine(name, m) { out_rc = 1; }
            else {
                let host = kcli::resolved_text(inv, f_msa_h);
                let guest = kcli::resolved_text(inv, f_msa_g);
                if m.volume_count >= krun_machine::MAX_VOLUMES || host.len == 0 || !krun_sci_env::is_safe_block_guest_path(guest) {
                    write_stderr("krun-vm: invalid share mount or volume limit exceeded\n");
                    out_rc = 1;
                } else {
                    krun_machine::fs_set(m.volumes[m.volume_count].host, host);
                    krun_machine::fs_set(m.volumes[m.volume_count].guest, guest);
                    m.volumes[m.volume_count].read_only = kcli::resolved_active(inv, f_msa_ro);
                    m.volume_count += 1;
                    var pol_err: u8[>..] = [];
                    if !krun_machine::enforce_enterprise_policy(m, pol_err) {
                        write_stderr(str("krun-vm: ", pol_err[..], "\n"));
                        out_rc = 1;
                    } else if !krun_machine::save_machine(m) {
                        write_stderr("krun-vm: failed to persist machine.json\n");
                        out_rc = 1;
                    }
                }
            }
        } else if inv.command == c_ms_list {
            let name = kcli::resolved_text(inv, f_msl_n);
            var m = krun_machine::MachineRecord {};
            if !krun_machine::load_machine(name, m) { out_rc = 1; }
            else {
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
            }
        } else {
            let oci_rc = krun_oci_runtime::dispatch_oci_kcli(inv, oci_cmds, if argv.len > 0 { argv[0] } else { "krun-vm" });
            out_rc = if oci_rc >= 0 { oci_rc as i32 } else { 2 };
        }
        out_rc
    };
    exit(rc);
}
