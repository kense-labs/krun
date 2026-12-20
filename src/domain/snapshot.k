namespace krun_snapshot;

// Pure DDD Domain bounded context for Sandbox Checkpoint/Restore, Golden Snapshots & Fork Isolation.
// Zero OS/IO/extern imports — 100% CBMC-verifiable.

let MAX_SNAPSHOT_NAME_LEN: i64 = 64;
let MAX_SNAPSHOT_PATH_LEN: i64 = 4095;
let MAX_FORKS_PER_SNAPSHOT: u32 = 256;

let CRI_CONTAINER_CREATED: i32 = 0;
let CRI_CONTAINER_RUNNING: i32 = 1;
let CRI_CONTAINER_EXITED: i32 = 2;

enum SandboxSnapState {
    SnapCreated,
    SnapRunning,
    SnapCheckpointing,
    SnapSuspended,
    SnapRestoring,
    SnapStopped,
}

enum SnapshotKind {
    SnapKindRegular,
    SnapKindGolden,
}

struct SnapshotMeta {
    kind: SnapshotKind = .SnapKindRegular,
    sealed: bool = false,
    fork_count: u32 = 0,
    mem_released: bool = false,
}

// Fail-closed snapshot identifier validation: 1..64 bytes, [A-Za-z0-9._-], no leading '.' or '-', no "..".
fn is_valid_snapshot_name(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > MAX_SNAPSHOT_NAME_LEN { return false; }
    if name[0] == 46 || name[0] == 45 { return false; }
    for i in name.len {
        let c = name[i];
        let alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
        let punct = c == 46 || c == 95 || c == 45;
        if !alnum && !punct { return false; }
        if c == 46 && i + 1 < name.len && name[i + 1] == 46 { return false; }
    }
    return true;
}

// Fail-closed absolute host path validation for checkpoint/golden snapshot location (no traversal/NUL/ctrl).
fn is_valid_snapshot_path(path: const u8[:]) -> bool {
    if path.len < 2 || path.len > MAX_SNAPSHOT_PATH_LEN || path[0] != 47 { return false; }
    for i in path.len {
        let c = path[i];
        if c == 0 || c == 92 || c < 0x20 || c == 0x7f { return false; }
        if c == 47 && i + 1 < path.len && path[i + 1] == 47 { return false; }
        if c == 46 && i > 0 && path[i - 1] == 47 && i + 1 < path.len && path[i + 1] == 46 {
            if i + 2 == path.len || path[i + 2] == 47 { return false; }
        }
    }
    return true;
}

// State machine transition invariant matching SandboxSnapshotLifecycle.tla.
fn can_transition_snap_state(cur: SandboxSnapState, next: SandboxSnapState) -> bool {
    if next == .SnapStopped { return cur != .SnapStopped; }
    if cur == .SnapCreated { return next == .SnapRunning || next == .SnapRestoring; }
    if cur == .SnapRunning { return next == .SnapCheckpointing; }
    if cur == .SnapCheckpointing { return next == .SnapRunning || next == .SnapSuspended; }
    if cur == .SnapSuspended { return next == .SnapRestoring; }
    if cur == .SnapRestoring { return next == .SnapRunning; }
    return false;
}

// Golden Snapshot immutability invariant: once sealed, a golden snapshot can NEVER be mutated in place.
fn can_mutate_snapshot(meta: const SnapshotMeta&) -> bool {
    if meta.kind == .SnapKindGolden && meta.sealed { return false; }
    return true;
}

// Fork admission invariant: source snapshot must be sealed and below deterministic fork fan-out cap.
fn can_fork_snapshot(meta: const SnapshotMeta&, max_forks: u32) -> bool {
    if !meta.sealed { return false; }
    if max_forks == 0 || max_forks > MAX_FORKS_PER_SNAPSHOT { return false; }
    return meta.fork_count < max_forks;
}

// CRI CheckpointContainer admission invariant: container must be RUNNING and have no active external sockets.
fn can_checkpoint_container(cri_state: i32, has_active_external_socket: bool) -> bool {
    if cri_state != CRI_CONTAINER_RUNNING { return false; }
    if has_active_external_socket { return false; }
    return true;
}

// Extract value for `key` from a NUL-delimited `key=value\0` annotation list.
fn find_annotation_value(annos_nul: const u8[:], key: const u8[:], val_out: u8[>..]&) -> bool {
    val_out.clear();
    if key.len == 0 { return false; }
    var p: i64 = 0;
    while p < annos_nul.len {
        var e = p;
        while e < annos_nul.len && annos_nul[e] != 0 { e += 1; }
        if e - p > key.len && annos_nul[p..(p + key.len)] == key && annos_nul[p + key.len] == 61 {
            val_out.append(annos_nul[(p + key.len + 1)..e]);
            return true;
        }
        p = e + 1;
    }
    return false;
}
