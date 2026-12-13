import std;
import krun_core from "../src";
import krun_core.application.control_plane;
import krun_core.application.oci_runtime;

fn find_flag(argv: u8[:][:], f1: const u8[:], f2: const u8[:]) -> const u8[:] {
    for i in argv.len {
        if (argv[i] == f1 || (f2.len > 0 && argv[i] == f2)) && i + 1 < argv.len {
            return argv[i + 1];
        }
    }
    return "";
}

fn main() {
    let argv = args();
    if argv.len < 2 {
        write_stderr("Usage: krun <doctor|support-bundle|serve|call|run|oci|version> ...\n");
        exit(2);
    }
    let cmd = argv[1];
    if cmd == "version" || cmd == "--version" || cmd == "-V" {
        print("krun 2.0.0-k (knix zero-hv, ddd, oci)");
        exit(0);
    }
    if cmd == "doctor" {
        var doc: u8[>..] = [];
        krun_control_plane::build_doctor_json(doc);
        doc.push(10);
        write_stdout(doc[..]);
        exit(0);
    }
    if cmd == "support-bundle" {
        var sb: u8[>..] = [];
        krun_control_plane::build_support_bundle(sb);
        write_stdout(sb[..]);
        exit(0);
    }
    if cmd == "serve" {
        exit(krun_control_plane::cmd_serve(find_flag(argv, "--sock", "--socket")));
    }
    if cmd == "call" {
        if argv.len < 3 { write_stderr("krun: call requires METHOD\n"); exit(2); }
        let sock = find_flag(argv, "--sock", "--socket");
        let params = find_flag(argv, "--params", "");
        exit(krun_control_plane::cmd_call(argv[2], sock, params));
    }
    if cmd == "run" {
        exit(krun_control_plane::cmd_run(argv));
    }
    if cmd == "oci" {
        exit(krun_oci_runtime::dispatch_oci(argv, 1));
    }
    write_stderr(str("krun: unsupported command: ", cmd, "\n"));
    exit(2);
}
