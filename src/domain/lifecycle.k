namespace krun_lifecycle;

// Pure domain invariants for broker execution timeouts, process-group memory
// accounting, and fate-sharing process-group reaper tables. Zero OS/IO.

let MIN_BOUNDED_TIMEOUT_MS: i64 = 100;
let MAX_BOUNDED_TIMEOUT_MS: i64 = 259_290_000;
let MAX_RSS_BYTES: i64 = 9223372036854775807;
let REAPER_MAX_GROUPS: i64 = 256;

enum TimeoutKind { Invalid, Unbounded, Bounded }

// Classify a broker request's execution timeout:
// - negative => Invalid (fail-closed)
// - 0        => Unbounded (supervised long-lived OS/session workload; no 72h forced kill)
// - positive => Bounded, clamped into [MIN_BOUNDED_TIMEOUT_MS, MAX_BOUNDED_TIMEOUT_MS]
fn classify_timeout_ms(requested_ms: i64) -> TimeoutKind, i64 {
    if requested_ms < 0 { return .Invalid, 0; }
    if requested_ms == 0 { return .Unbounded, 0; }
    if requested_ms < MIN_BOUNDED_TIMEOUT_MS { return .Bounded, MIN_BOUNDED_TIMEOUT_MS; }
    if requested_ms > MAX_BOUNDED_TIMEOUT_MS { return .Bounded, MAX_BOUNDED_TIMEOUT_MS; }
    return .Bounded, requested_ms;
}

// Overflow-free saturating sum of resident memory across a process group.
fn saturating_add_rss(total: i64, member_rss: i64) -> i64 {
    let base: i64 = if total < 0 { 0 } else { total };
    if member_rss <= 0 { return base; }
    if base > MAX_RSS_BYTES - member_rss { return MAX_RSS_BYTES; }
    return base + member_rss;
}

// Single-shot OOM decision for a bounded process group.
fn should_oom_kill(mem_limit_bytes: i64, group_rss_bytes: i64, already_killed: bool) -> bool {
    if already_killed { return false; }
    if mem_limit_bytes <= 0 { return false; }
    return group_rss_bytes > mem_limit_bytes;
}

struct ReaperState {
    count: i64 = 0,
    groups: i32[REAPER_MAX_GROUPS] = [0; REAPER_MAX_GROUPS],
}

fn reaper_contains(st: const ReaperState&, pgid: i32) -> bool {
    if pgid <= 1 || st.count <= 0 || st.count > REAPER_MAX_GROUPS { return false; }
    for i in st.count {
        if st.groups[i] == pgid { return true; }
    }
    return false;
}

// Register an isolated child process group for fate-sharing cleanup.
// Rejects PID 0/1/negative and saturates safely at REAPER_MAX_GROUPS.
fn reaper_add(st: ReaperState&, pgid: i32) -> bool {
    if pgid <= 1 || st.count < 0 || st.count > REAPER_MAX_GROUPS { return false; }
    for i in st.count {
        if st.groups[i] == pgid { return true; }
    }
    if st.count >= REAPER_MAX_GROUPS { return false; }
    st.groups[st.count] = pgid;
    st.count += 1;
    return true;
}

// Unregister a child process group before reaping its PID so a reused PID is never signalled.
fn reaper_remove(st: ReaperState&, pgid: i32) -> bool {
    if pgid <= 1 || st.count <= 0 || st.count > REAPER_MAX_GROUPS { return false; }
    for i in st.count {
        if st.groups[i] == pgid {
            let last = st.count - 1;
            st.groups[i] = st.groups[last];
            st.groups[last] = 0;
            st.count = last;
            return true;
        }
    }
    return false;
}

let WARM_MAX_SLOTS: i64 = 32;

// Pure domain slot picker for warm-worker burst dispatch:
// Returns an idle ready slot in [0, eff) first, else a free unspawned slot in [0, eff), else -1.
// Never returns a busy or handshaking slot, and never exceeds [0, WARM_MAX_SLOTS).
fn warm_queue_pick_slot(alive_mask: u32, busy_mask: u32, hs_mask: u32, limit: i64) -> i64 {
    let eff: i64 = if limit <= 0 { 4 } else if limit > WARM_MAX_SLOTS { WARM_MAX_SLOTS } else { limit };
    for i in eff {
        let bit: u32 = 1 << (i as u32);
        if (alive_mask & bit) != 0 && (busy_mask & bit) == 0 && (hs_mask & bit) == 0 {
            return i;
        }
    }
    for i in eff {
        let bit: u32 = 1 << (i as u32);
        if (alive_mask & bit) == 0 {
            return i;
        }
    }
    return -1;
}

// Pure domain slot picker for bounded async Windows worker reaper pool.
fn reaper_pick_slot(used_mask: u32, cap: i64) -> i64 {
    let eff: i64 = if cap <= 0 { 0 } else if cap > WARM_MAX_SLOTS { WARM_MAX_SLOTS } else { cap };
    for i in eff {
        let bit: u32 = 1 << (i as u32);
        if (used_mask & bit) == 0 {
            return i;
        }
    }
    return -1;
}
