namespace krun_sci_env;

import std;

// Pure DDD Domain Rules for Scientific Computing (Sci-Pack) Overlays & Compute Environment.
// Zero OS/IO dependencies; directly verifiable by CBMC and unit contracts.

let DEFAULT_SCI_MOUNT: const u8[:] = "/opt/krun/sci";
let MAX_COMPUTE_THREADS: i64 = 64;

// Clamp OpenMP / OpenBLAS thread count to safe [1, 64] range.
fn clamp_compute_threads(requested: i64) -> i64 {
    if requested <= 0 { return 1; }
    if requested > 64 { return 64; }
    return requested;
}

// Parse `--ro-block` spec of the form `<src>:<guest_path>[:<fstype>]` (or bare `<guest_path>`).
// Handles Windows drive prefix `<drive>:\...` in `<src>` without splitting on drive colon!
fn parse_block_spec(spec: const u8[:], src_out: u8[>..]&, guest_out: u8[>..]&) -> bool {
    src_out.clear();
    guest_out.clear();
    if spec.len == 0 || spec.len > 1024 { return false; }
    for i in spec.len {
        if spec[i] == 0 { return false; }
    }
    // Bare guest path (e.g. "/core-state" or "/opt/krun/sci")
    if spec[0] == 47 {
        var c1: i64 = -1;
        for i in 1..spec.len { if spec[i] == 58 { c1 = i; break; } }
        if c1 < 0 {
            guest_out.append(spec);
            return true;
        }
        // "/host/img:/guest/mount[:ext4]"
        src_out.append(spec[..c1]);
        var c2: i64 = spec.len;
        for i in (c1 + 1)..spec.len { if spec[i] == 58 { c2 = i; break; } }
        if c2 <= c1 + 1 || spec[c1 + 1] != 47 { return false; }
        guest_out.append(spec[(c1 + 1)..c2]);
        return true;
    }
    // Host path (possibly Windows "C:\path:/opt/krun/sci:ext4")
    var start: i64 = 0;
    if spec.len >= 2 && spec[1] == 58 { start = 2; }
    var c1: i64 = -1;
    for i in start..spec.len { if spec[i] == 58 { c1 = i; break; } }
    if c1 <= 0 || c1 + 1 >= spec.len { return false; }
    src_out.append(spec[..c1]);
    var c2: i64 = spec.len;
    for i in (c1 + 1)..spec.len { if spec[i] == 58 { c2 = i; break; } }
    if c2 <= c1 + 1 || spec[c1 + 1] != 47 { return false; }
    guest_out.append(spec[(c1 + 1)..c2]);
    return true;
}

// Returns true iff `guest_path` is a valid scientific computing overlay mount point.
fn is_sci_overlay_mount(guest_path: const u8[:]) -> bool {
    return guest_path == "/opt/krun/sci";
}
