namespace krun_cri;

import std;

// Pure DDD Domain Layer for Kubernetes CRI v1, PodSandbox/Container FSM,
// IPAM/Mount/Port Security Guards, Protobuf v3 Wire Codec, and HTTP/2 (h2c) + gRPC + HPACK Codec.
// Zero OS/IO dependencies; every parser, validator, and state machine is CBMC-verifiable.

// ── 1. PodSandbox & Container Composite State Machine ──

// Only TCP Services carrying source addresses need a route-selection peer.
// An explicit datagram route always owns its own port.
fn needs_source_peer(flags: i32, has_udp: bool, live: bool) -> bool
    ensures scoped: !result || (flags == 1 && live)
    ensures exclusive: !result || !has_udp
    ensures available: result || flags != 1 || !live || has_udp
{
    return live && flags == 1 && !has_udp;
}

enum PodSandboxState {
    SandboxReady,
    SandboxNotReady,
    SandboxRemoved,
}

enum CriContainerState {
    ContainerCreated,
    ContainerRunning,
    ContainerExited,
    ContainerUnknown,
    ContainerRemoved,
}

fn sandbox_state_i32(s: PodSandboxState) -> i32 {
    if s == .SandboxReady { return 0; }
    if s == .SandboxNotReady { return 1; }
    return 2;
}

fn container_state_i32(s: CriContainerState) -> i32 {
    if s == .ContainerCreated { return 0; }
    if s == .ContainerRunning { return 1; }
    if s == .ContainerExited { return 2; }
    if s == .ContainerUnknown { return 3; }
    return 4;
}

// Invariant: Containers may ONLY be created inside a SANDBOX_READY PodSandbox.
fn can_create_container_in_sandbox(sb: PodSandboxState) -> bool {
    return sb == .SandboxReady;
}

// Sandbox events: 1=StopPodSandbox, 2=RemovePodSandbox
// Invariant: RemovePodSandbox requires live_containers == 0 (unless explicit cascade=true)
// and sandbox not already Removed.
fn sandbox_transition(cur: PodSandboxState, ev: u8, live_containers: i32, cascade: bool) -> PodSandboxState, bool {
    if ev == 1 {
        if cur == .SandboxReady || cur == .SandboxNotReady { return .SandboxNotReady, true; }
        return cur, false;
    }
    if ev == 2 {
        if cur == .SandboxRemoved { return cur, false; }
        if live_containers > 0 && !cascade { return cur, false; }
        if cur == .SandboxReady && !cascade { return cur, false; }
        return .SandboxRemoved, true;
    }
    return cur, false;
}

// Container events: 1=Start, 2=Stop/Exit, 3=Remove
// Invariant: Remove requires container not Running (unless stopped first).
fn container_transition(cur: CriContainerState, ev: u8) -> CriContainerState, bool {
    if ev == 1 {
        if cur == .ContainerCreated { return .ContainerRunning, true; }
        return cur, false;
    }
    if ev == 2 {
        if cur == .ContainerRunning || cur == .ContainerCreated || cur == .ContainerExited {
            return .ContainerExited, true;
        }
        return cur, false;
    }
    if ev == 3 {
        if cur == .ContainerCreated || cur == .ContainerExited || cur == .ContainerUnknown {
            return .ContainerRemoved, true;
        }
        return cur, false;
    }
    return cur, false;
}

// ── 2. Security Guards: Hex IDs, Host Bind Paths, Env Entries, Port Mappings, IPAM ──

fn is_hex_char(b: u8) -> bool {
    return (b >= 48 && b <= 57) || (b >= 97 && b <= 102) || (b >= 65 && b <= 70);
}

fn is_valid_cri_hex_id(id: const u8[:]) -> bool {
    if id.len < 12 || id.len > 64 { return false; }
    for i in id.len {
        if !is_hex_char(id[i]) { return false; }
    }
    return true;
}

fn path_has_prefix_seg(path: const u8[:], prefix: const u8[:]) -> bool {
    if path.len < prefix.len { return false; }
    for i in prefix.len {
        if path[i] != prefix[i] { return false; }
    }
    return path.len == prefix.len || path[prefix.len] == 47;
}

// Fail-closed host bind-mount source guard: rejects relative paths, "..", ".", "//", NUL, backslash,
// root "/", and sensitive host kernel/credential/runtime directories.
fn validate_host_bind_path(host_path: const u8[:]) -> bool {
    if host_path.len < 2 || host_path.len > 512 || host_path[0] != 47 { return false; }
    for i in host_path.len {
        let c = host_path[i];
        if c < 0x20 || c == 0x7f || c == 92 { return false; }
        if c == 47 && i + 1 < host_path.len && host_path[i + 1] == 47 { return false; }
        if c == 46 {
            let prev_ok = i == 0 || host_path[i - 1] == 47;
            let next_dot = i + 1 == host_path.len || host_path[i + 1] == 47;
            if prev_ok && next_dot { return false; }
            if i + 1 < host_path.len && host_path[i + 1] == 46 {
                let next_ok = i + 2 == host_path.len || host_path[i + 2] == 47;
                if prev_ok && next_ok { return false; }
            }
        }
    }
    // Reject root-only paths like "//"
    var has_non_slash = false;
    for i in host_path.len { if host_path[i] != 47 { has_non_slash = true; break; } }
    if !has_non_slash { return false; }

    if path_has_prefix_seg(host_path, "/proc") ||
       path_has_prefix_seg(host_path, "/sys") ||
       path_has_prefix_seg(host_path, "/dev") ||
       path_has_prefix_seg(host_path, "/boot") ||
       path_has_prefix_seg(host_path, "/etc/shadow") ||
       path_has_prefix_seg(host_path, "/etc/passwd") ||
       path_has_prefix_seg(host_path, "/private/etc/shadow") ||
       path_has_prefix_seg(host_path, "/private/etc/passwd") ||
       path_has_prefix_seg(host_path, "/root/.ssh") ||
       path_has_prefix_seg(host_path, "/var/run/docker.sock") ||
       path_has_prefix_seg(host_path, "/run/docker.sock") ||
       path_has_prefix_seg(host_path, "/var/run/containerd") ||
       path_has_prefix_seg(host_path, "/run/containerd") {
        return false;
    }
    return true;
}

fn validate_port_mapping(host_port: i32, container_port: i32) -> bool {
    if container_port < 1 || container_port > 65535 { return false; }
    if host_port < 0 || host_port > 65535 { return false; }
    return true;
}

fn validate_env_entry(kv: const u8[:]) -> bool {
    if kv.len < 2 || kv.len > 16384 { return false; }
    var eq_pos: i64 = -1;
    for i in kv.len {
        let c = kv[i];
        if c == 0 { return false; }
        if c == 61 && eq_pos < 0 { eq_pos = i; }
    }
    return eq_pos > 0;
}

// ── 3. Pure IPv4 CIDR & IPAM Allocator ──

fn parse_ipv4_u32(s: const u8[:], out: u32&) -> bool {
    out = 0;
    if s.len < 7 || s.len > 15 { return false; }
    var parts: u32[4] = [0; 4];
    var p_idx: i64 = 0;
    var cur: u32 = 0;
    var digits: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c == 46 {
            if digits == 0 || cur > 255 || p_idx >= 3 { return false; }
            parts[p_idx] = cur;
            p_idx += 1;
            cur = 0;
            digits = 0;
        } else if c >= 48 && c <= 57 {
            cur = cur * 10 + (c - 48);
            digits += 1;
            if digits > 3 || cur > 255 { return false; }
        } else {
            return false;
        }
    }
    if digits == 0 || cur > 255 || p_idx != 3 { return false; }
    parts[3] = cur;
    out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

// Parse IPv4 CIDR (e.g. "10.88.0.0/16"); accepts prefix 16..29.
fn parse_ipv4_cidr(cidr: const u8[:], net_u32_out: u32&, prefix_out: i32&) -> bool {
    net_u32_out = 0;
    prefix_out = 0;
    var slash: i64 = -1;
    for i in cidr.len { if cidr[i] == 47 { slash = i; break; } }
    if slash <= 0 || slash + 1 >= cidr.len { return false; }
    var ip: u32 = 0;
    if !parse_ipv4_u32(cidr[..slash], ip) { return false; }
    var pfx: i32 = 0;
    for i in (slash + 1)..cidr.len {
        let c = cidr[i];
        if c < 48 || c > 57 { return false; }
        pfx = pfx * 10 + (c - 48);
        if pfx > 32 { return false; }
    }
    if pfx < 16 || pfx > 29 { return false; }
    let host_bits: u32 = (32 - pfx) as u32;
    let mask: u32 = 0xffffffff << host_bits;
    net_u32_out = ip & mask;
    prefix_out = pfx;
    return true;
}

// Number of allocatable Pod IPs (excluding .0 network, .1 gateway, and broadcast), capped at 4096.
fn ipam_host_capacity(prefix: i32) -> i32 {
    if prefix < 16 || prefix > 29 { return 0; }
    let shift: u32 = (32 - prefix) as u32;
    let total: u32 = (1 as u32) << shift;
    if total <= 3 { return 0; }
    let avail: u32 = total - 3;
    return if avail > 4096 { 4096 } else { avail as i32 };
}

// Map 0-based slot index to Pod IPv4 (slot 0 -> net + 2, skipping .0 network & .1 gateway).
fn ipam_slot_to_ipv4(net_u32: u32, prefix: i32, slot: i32) -> u32, bool {
    let cap = ipam_host_capacity(prefix);
    if slot < 0 || slot >= cap { return 0, false; }
    return net_u32 + (slot as u32) + 2, true;
}

fn append_u8_dec(out: u8[>..]&, v: u32) {
    if v >= 100 { out.push((48 + (v / 100)) as u8); }
    if v >= 10 { out.push((48 + ((v / 10) % 10)) as u8); }
    out.push((48 + (v % 10)) as u8);
}

fn format_ipv4(ip: u32, out: u8[>..]&) {
    out.clear();
    append_u8_dec(out, (ip >> 24) & 0xff); out.push(46);
    append_u8_dec(out, (ip >> 16) & 0xff); out.push(46);
    append_u8_dec(out, (ip >> 8) & 0xff);  out.push(46);
    append_u8_dec(out, ip & 0xff);
}

// Allocate first free slot in `used` bitmap (`used[i] == 0` -> free, marks `1`). Returns -1 if exhausted.
fn ipam_alloc_slot(used: u8[:], cap: i32) -> i32 {
    if cap <= 0 || used.len == 0 { return -1; }
    let ulen = if used.len > 4096 { 4096 } else { used.len as i32 };
    let limit = if cap < ulen { cap } else { ulen };
    for i in 0..limit {
        if used[i] == 0 {
            used[i] = 1;
            return i;
        }
    }
    return -1;
}

fn ipam_release_slot(used: u8[:], slot: i32) -> bool {
    if slot < 0 || slot >= used.len as i32 { return false; }
    used[slot] = 0;
    return true;
}

// ── Enterprise GA Pure Domain Guards (100% CBMC-Verifiable, Zero OS/IO) ──

let PORT_PROTO_TCP: i32 = 0;
let PORT_PROTO_UDP: i32 = 1;
let LOG_MAX_BYTES_CEILING: i64 = 1073741824; // 1 GiB per file ceiling
let LOG_MAX_FILES_CEILING: i32 = 32;
let STREAM_TOKEN_HEX_LEN: i64 = 64;

// Fail-closed SO_PEERCRED / getpeereid authorization for Unix CRI & Docker sockets.
// Rejects negative/unknown credentials, permits uid==0 only when allow_root is true,
// and permits non-root only when matching explicit allowed_uid or allowed_gid.
fn is_peer_authorized(peer_uid: i32, peer_gid: i32, allow_root: bool,
                      allowed_uid: i32, allowed_gid: i32) -> bool {
    if peer_uid < 0 || peer_gid < 0 { return false; }
    if peer_uid == 0 { return allow_root; }
    if allowed_uid >= 0 && peer_uid == allowed_uid { return true; }
    if allowed_gid >= 0 && peer_gid == allowed_gid { return true; }
    return false;
}

// Reject any world permission bits (o+rwx), execute bits, or setuid/setgid modes on CRI sockets.
fn is_safe_socket_mode(mode: i32) -> bool {
    if mode < 0x180 || mode > 0x1b0 { return false; } // strictly 0600..0660
    if (mode & 0x007) != 0 { return false; } // forbid all world bits (o+rwx)
    if (mode & 0x049) != 0 { return false; } // forbid any execute bits (u+x/g+x/o+x)
    return true;
}

// Bounded CRI log rotation configuration & overflow-safe disk bound proof.
fn validate_log_rotation_config(max_bytes: i64, max_files: i32) -> bool {
    if max_bytes < 4096 || max_bytes > LOG_MAX_BYTES_CEILING { return false; }
    if max_files < 1 || max_files > LOG_MAX_FILES_CEILING { return false; }
    return true;
}

fn log_rotation_should_rotate(cur_bytes: i64, add_bytes: i64, max_bytes: i64) -> bool {
    if max_bytes <= 0 || cur_bytes < 0 || add_bytes < 0 { return false; }
    if cur_bytes >= max_bytes { return true; }
    return add_bytes > (max_bytes - cur_bytes);
}

// Total disk space upper bound = max_bytes * (max_files + 1) (active + rotated backups).
fn log_rotation_total_bound(max_bytes: i64, max_files: i32) -> i64, bool {
    if !validate_log_rotation_config(max_bytes, max_files) { return 0, false; }
    let mult: i64 = max_files + 1;
    return max_bytes * mult, true;
}

// Validate cgroup v2 resource parameters (0 means unset/default).
fn validate_cgroup_resources(mem_max: i64, cpu_quota: i64, cpu_period: i64, pids_max: i64) -> bool {
    if mem_max < 0 { return false; }
    if mem_max > 0 && mem_max < 4194304 { return false; } // minimum 4 MiB
    if pids_max < 0 || pids_max > 1048576 { return false; }
    if cpu_period < 0 || (cpu_period > 0 && (cpu_period < 1000 || cpu_period > 1000000)) { return false; }
    if cpu_quota < -1 { return false; }
    if cpu_quota > 0 && cpu_quota < 1000 { return false; }
    return true;
}

// Single-flight pull & ImageGC reference-count safety.
// An image can ONLY be garbage-collected when refcount == 0, not actively being pulled, and not pinned.
fn can_gc_image(refcount: i32, pull_in_flight: bool, pinned: bool) -> bool {
    if refcount != 0 { return false; }
    if pull_in_flight || pinned { return false; }
    return true;
}

fn image_ref_inc(refcount: i32) -> i32, bool {
    if refcount < 0 || refcount >= 1000000 { return refcount, false; }
    return refcount + 1, true;
}

fn image_ref_dec(refcount: i32) -> i32, bool {
    if refcount <= 0 { return 0, false; }
    return refcount - 1, true;
}

// Constant-time byte slice equality (no early exit on mismatch).
fn const_time_eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len || a.len == 0 { return false; }
    var diff: u8 = 0;
    for i in a.len {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

// CRI Streaming Token guard: single-use, non-expired, exact 64-hex constant-time match.
fn is_stream_token_valid(now_ns: i64, exp_ns: i64, already_used: bool,
                         expected_tok: const u8[:], actual_tok: const u8[:]) -> bool {
    if already_used { return false; }
    if now_ns <= 0 || exp_ns <= 0 || now_ns >= exp_ns { return false; }
    if expected_tok.len != STREAM_TOKEN_HEX_LEN || actual_tok.len != STREAM_TOKEN_HEX_LEN { return false; }
    if !is_valid_cri_hex_id(expected_tok) || !is_valid_cri_hex_id(actual_tok) { return false; }
    return const_time_eq_bytes(expected_tok, actual_tok);
}

// Protocol-aware TCP/UDP hostPort mapping validator & conflict detector.
fn validate_port_proto_mapping(proto: i32, host_port: i32, container_port: i32) -> bool {
    if proto != PORT_PROTO_TCP && proto != PORT_PROTO_UDP { return false; }
    return validate_port_mapping(host_port, container_port);
}

fn port_proto_conflict(proto_a: i32, hp_a: i32, proto_b: i32, hp_b: i32) -> bool {
    if hp_a <= 0 || hp_b <= 0 { return false; }
    return proto_a == proto_b && hp_a == hp_b;
}

// Strict CNI plugin binary name & network name validator (blocks traversal & shell injection).
fn validate_cni_plugin_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 64 { return false; }
    if name[0] == 46 || name[0] == 45 { return false; } // no leading '.' or '-'
    for i in name.len {
        let c = name[i];
        let alnum = (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57);
        let punct = c == 45 || c == 95 || c == 46; // '-', '_', '.'
        if !alnum && !punct { return false; }
        if c == 46 && i + 1 < name.len && name[i + 1] == 46 { return false; } // no '..'
    }
    return true;
}

// ── High-Density Cluster Capacity Tiers, Resource Updates & CRI Stream Validation ──

let CAPACITY_TIER_DEFAULT: i32 = 0;
let CAPACITY_TIER_NODE: i32 = 1;

let HARD_CAP_H2_CONNS: i64 = 256;
let HARD_CAP_ASYNC_JOBS: i64 = 128;
let HARD_CAP_JOB_WAITERS: i64 = 64;
let HARD_CAP_STREAM_TOKENS: i64 = 256;
let HARD_CAP_BROKER_JOBS: i64 = 128;
let HARD_CAP_BROKER_SESSIONS: i64 = 128;
let HARD_CAP_WARM_WORKERS: i64 = 32;

struct CapacityProfile {
    max_h2_conns: i64 = 64,
    max_async_jobs: i64 = 32,
    max_job_waiters: i64 = 32,
    max_stream_tokens: i64 = 64,
    max_broker_jobs: i64 = 16,
    max_broker_sessions: i64 = 16,
    max_warm_workers: i64 = 4,
}

fn parse_capacity_tier(s: const u8[:]) -> i32, bool {
    if s.len == 0 || s == "default" { return CAPACITY_TIER_DEFAULT, true; }
    if s == "node" || s == "high" || s == "cluster" { return CAPACITY_TIER_NODE, true; }
    return CAPACITY_TIER_DEFAULT, false;
}

fn capacity_profile_for_tier(tier: i32) -> CapacityProfile {
    if tier == CAPACITY_TIER_NODE {
        return CapacityProfile {
            max_h2_conns: HARD_CAP_H2_CONNS,
            max_async_jobs: HARD_CAP_ASYNC_JOBS,
            max_job_waiters: HARD_CAP_JOB_WAITERS,
            max_stream_tokens: HARD_CAP_STREAM_TOKENS,
            max_broker_jobs: HARD_CAP_BROKER_JOBS,
            max_broker_sessions: HARD_CAP_BROKER_SESSIONS,
            max_warm_workers: HARD_CAP_WARM_WORKERS,
        };
    }
    return CapacityProfile {};
}

// Fail-closed slot admission check against both configured tier limit and deterministic hard cap.
fn can_admit_slot(active: i64, tier_limit: i64, hard_cap: i64) -> bool {
    if active < 0 || tier_limit <= 0 || hard_cap <= 0 { return false; }
    let eff = if tier_limit > hard_cap { hard_cap } else { tier_limit };
    return active < eff;
}

// Kubernetes CRI v1 Exec/Attach stream flags invariant (critest conformance):
// tty=true with stderr=true is forbidden; at least one of stdin/stdout/stderr must be set.
fn validate_exec_stream_flags(tty: bool, stdin: bool, stdout: bool, stderr: bool) -> bool {
    if tty && stderr { return false; }
    if !stdin && !stdout && !stderr { return false; }
    return true;
}

// Fail-closed live UpdateContainerResources validator (mem ceiling 1 TiB, pids ceiling 65536).
let MAX_LIVE_MEMORY_BYTES: i64 = 1099511627776;
let MAX_LIVE_PIDS: i64 = 65536;

fn validate_resource_update(mem_max: i64, cpu_quota: i64, cpu_period: i64, pids_max: i64) -> bool {
    if !validate_cgroup_resources(mem_max, cpu_quota, cpu_period, pids_max) { return false; }
    if mem_max > MAX_LIVE_MEMORY_BYTES { return false; }
    if pids_max > MAX_LIVE_PIDS { return false; }
    return true;
}

// Strict RFC 1123 hostname validator for /etc/hosts generation (no injection/whitespace).
fn validate_hosts_entry(ip: const u8[:], host: const u8[:]) -> bool {
    var ip_u32: u32 = 0;
    if !parse_ipv4_u32(ip, ip_u32) { return false; }
    if host.len == 0 || host.len > 253 { return false; }
    for i in host.len {
        let c = host[i];
        let alnum = (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57);
        if !alnum && c != 45 && c != 46 && c != 95 { return false; }
    }
    return true;
}

// Only the complete v1 and v2 projection may be advertised to a guest.
fn projection_complete(launched: i64, completed: i64, succeeded: i64) -> bool
    ensures complete: result == (launched == 8 && completed == 8 && succeeded == 8)
{
    if launched != 8 || completed != launched { return false; }
    return succeeded == completed;
}

// The network worker reports 1 only after DNS and hosts both succeed.
fn sandbox_files_ready(joined: bool, received: i64, network: i64, cgroup: bool) -> bool
    ensures complete: result == (joined && received == 1 && network == 1 && cgroup)
{
    if !joined || received != 1 { return false; }
    return network == 1 && cgroup;
}

fn cgroup_weight(shares: i64) -> i64
    ensures bounded: result >= 1 && result <= 10000
    ensures minimum: shares > 2 || result == 1
    ensures maximum: shares < 262144 || result == 10000
{
    if shares <= 2 { return 1; }
    if shares >= 262144 { return 10000; }
    return 1 + ((shares - 2) * 9999) / 262142;
}

// The private caller supplies the status commit acknowledgement. Only the
// current running container in that sandbox may publish its reserved ports.
fn host_ports_publishable(opted_in: bool, ready: bool, owner: bool, running: bool) -> bool
    ensures authorized: result == (opted_in && ready && owner && running)
{
    if !opted_in || !ready { return false; }
    return owner && running;
}

// The guest socket can be readable and revoked in the same poll cycle.
fn udp_transfer_allowed(revoked: bool, ready: bool, size: i64) -> bool
    ensures live: !result || (!revoked && ready)
    ensures complete: !result || (size >= 0 && size <= 4096)
    ensures deliver: result || revoked || !ready || size < 0 || size > 4096
{
    return !revoked && ready && size >= 0 && size <= 4096;
}
