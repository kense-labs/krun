namespace krun_abi_generator;
import std;
import os;
import src.krun_core;
import src.infrastructure.abi_unix;
import src.infrastructure.abi_windows;

fn run() {
    let argv = args();
    var hos: u8[>..] = [];
    if argv.len >= 2 {
        hos.append(argv[1]);
    } else {
        let _ = host_os(hos);
    }
    if hos[..] == "windows" {
        krun_abi_windows::emit_win_shim();
    } else {
        krun_abi_unix::emit_unix_shim();
    }
}
