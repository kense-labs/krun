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

fn is_safe_block_guest_path(p: const u8[:]) -> bool {
    if p.len < 2 || p.len > 256 || p[0] != 47 { return false; }
    for i in p.len {
        let c = p[i];
        if c < 0x20 || c == 0x7f || c == 92 { return false; }
        if c == 47 && i + 1 < p.len && p[i + 1] == 47 { return false; }
        if c == 46 {
            let prev_ok = i == 0 || p[i - 1] == 47;
            let next_dot = i + 1 == p.len || p[i + 1] == 47;
            if prev_ok && next_dot { return false; }
            if i + 1 < p.len && p[i + 1] == 46 {
                let next_ok = i + 2 == p.len || p[i + 2] == 47;
                if prev_ok && next_ok { return false; }
            }
        }
    }
    return true;
}

// Parse `--ro-block` spec of the form `<src>:<guest_path>[:<fstype>]` (or bare `<guest_path>`).
// Handles Windows drive prefix `<drive>:\...` in `<src>` without splitting on drive colon!
fn parse_block_spec(spec: const u8[:], src_out: u8[>..]&, guest_out: u8[>..]&) -> bool {
    src_out.clear();
    guest_out.clear();
    if spec.len == 0 || spec.len > 1024 { return false; }
    for i in spec.len {
        if spec[i] < 0x20 || spec[i] == 0x7f { return false; }
    }
    // Bare guest path (e.g. "/core-state" or "/opt/krun/sci")
    if spec[0] == 47 {
        var c1: i64 = -1;
        for i in 1..spec.len { if spec[i] == 58 { c1 = i; break; } }
        if c1 < 0 {
            if !is_safe_block_guest_path(spec) { return false; }
            guest_out.append(spec);
            return true;
        }
        // "/host/img:/guest/mount[:ext4]"
        var c2: i64 = spec.len;
        for i in (c1 + 1)..spec.len { if spec[i] == 58 { c2 = i; break; } }
        if c2 <= c1 + 1 || !is_safe_block_guest_path(spec[(c1 + 1)..c2]) { return false; }
        src_out.append(spec[..c1]);
        guest_out.append(spec[(c1 + 1)..c2]);
        return true;
    }
    // Host path (possibly Windows "C:\path:/opt/krun/sci:ext4")
    var start: i64 = 0;
    if spec.len >= 2 && spec[1] == 58 { start = 2; }
    var c1: i64 = -1;
    for i in start..spec.len { if spec[i] == 58 { c1 = i; break; } }
    if c1 <= 0 || c1 + 1 >= spec.len { return false; }
    var c2: i64 = spec.len;
    for i in (c1 + 1)..spec.len { if spec[i] == 58 { c2 = i; break; } }
    if c2 <= c1 + 1 || !is_safe_block_guest_path(spec[(c1 + 1)..c2]) { return false; }
    src_out.append(spec[..c1]);
    guest_out.append(spec[(c1 + 1)..c2]);
    return true;
}

// Returns true iff `guest_path` is a valid scientific computing overlay mount point.
fn is_sci_overlay_mount(guest_path: const u8[:]) -> bool {
    return guest_path == "/opt/krun/sci";
}
