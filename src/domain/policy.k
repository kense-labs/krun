namespace krun_policy;

import domain.net_policy;

enum PolicyVerdict {
    Allow,
    DenyCpuCap,
    DenyMemoryCap,
    DenyOnlineNetwork,
    DenySshAgent,
    DenyBlockPrivateRequired,
    DenyAllowDomainsRequired,
    DenyDomainOutsidePolicy,
    DenyMountPrefix,
}

struct PolicyFlags {
    has_max_cpus: bool = false,
    max_cpus: u32 = 0,
    has_max_memory_mib: bool = false,
    max_memory_mib: u32 = 0,
    has_allow_online_network: bool = false,
    allow_online_network: bool = true,
    has_require_block_private: bool = false,
    require_block_private: bool = false,
    has_allow_ssh_agent: bool = false,
    allow_ssh_agent: bool = true,
    require_egress_allow_domains: bool = false,
}

struct MachineRequest {
    cpus: u32 = 2,
    memory_mib: u32 = 512,
    network_online: bool = false,
    block_private: bool = false,
    ssh_agent: bool = false,
    egress_allow_count: i64 = 0,
}

// Fail-closed core enterprise policy decision (CBMC-proven over full input domain).
fn check_core_policy(p: PolicyFlags, req: MachineRequest) -> PolicyVerdict {
    if p.has_max_cpus && req.cpus > p.max_cpus { return .DenyCpuCap; }
    if p.has_max_memory_mib && req.memory_mib > p.max_memory_mib { return .DenyMemoryCap; }
    if p.has_allow_online_network && !p.allow_online_network && req.network_online {
        return .DenyOnlineNetwork;
    }
    if p.has_allow_ssh_agent && !p.allow_ssh_agent && req.ssh_agent {
        return .DenySshAgent;
    }
    if p.has_require_block_private && p.require_block_private && req.network_online && !req.block_private {
        return .DenyBlockPrivateRequired;
    }
    if p.require_egress_allow_domains && req.network_online && req.egress_allow_count <= 0 {
        return .DenyAllowDomainsRequired;
    }
    return .Allow;
}

// Validate leaseId: ^[A-Za-z0-9._-]{1,64}$ and never "." or ".."
fn validate_lease_id(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 64 { return false; }
    if (s.len == 1 && s[0] == 46) || (s.len == 2 && s[0] == 46 && s[1] == 46) { return false; }
    for i in s.len {
        let c = s[i];
        let ok = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
                 (c >= 48 && c <= 57) || c == 46 || c == 95 || c == 45;
        if !ok { return false; }
    }
    return true;
}

// Validate machine name: ^[A-Za-z0-9._-]{1,64}$ and never "." or ".."
fn validate_machine_name(s: const u8[:]) -> bool {
    return validate_lease_id(s);
}

// Validate guest mount path: must start with "/mnt/", have >= 6 bytes, no NUL/control, no ".." segments.
fn validate_guest_mount_path(p: const u8[:]) -> bool {
    if p.len < 6 || p.len > 256 { return false; }
    if p[0] != 47 || p[1] != 109 || p[2] != 110 || p[3] != 116 || p[4] != 47 { return false; }
    if p[5] == 47 || p[p.len - 1] == 47 { return false; }
    var i: i64 = 0;
    while i < p.len {
        if p[i] < 0x20 || p[i] == 0x7f { return false; }
        if p[i] == 47 && i + 1 < p.len && p[i + 1] == 47 { return false; }
        if p[i] == 46 && i + 1 < p.len && p[i + 1] == 46 {
            let left_ok = i == 0 || p[i - 1] == 47;
            let right_ok = i + 2 == p.len || p[i + 2] == 47;
            if left_ok && right_ok { return false; }
        }
        i += 1;
    }
    return true;
}

// Validate 64-hex fuseToken
fn validate_fuse_token(t: const u8[:]) -> bool {
    if t.len != 64 { return false; }
    for i in 64 {
        let c = t[i];
        let hex = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102);
        if !hex { return false; }
    }
    return true;
}

fn is_sep(b: u8) -> bool { return b == 47 || b == 92; }

fn ascii_low(b: u8) -> u8 { return if b >= 65 && b <= 90 { b + 32 } else { b }; }

// Check if `candidate` path matches or is nested under `prefix` path.
// Supports Windows drive/UNC case-insensitivity and explicit `case_insensitive` (e.g. macOS APFS).
fn path_matches_prefix_ci(candidate: const u8[:], prefix: const u8[:], case_insensitive: bool) -> bool {
    var plen = prefix.len;
    while plen > 1 && is_sep(prefix[plen - 1]) { plen -= 1; }
    if plen == 0 || candidate.len < plen { return false; }
    let is_win_drive = (plen >= 2 && prefix[1] == 58) || (candidate.len >= 2 && candidate[1] == 58);
    let is_unc = (plen >= 2 && prefix[0] == 92 && prefix[1] == 92) ||
                 (candidate.len >= 2 && candidate[0] == 92 && candidate[1] == 92);
    let ci = case_insensitive || is_win_drive || is_unc;
    for i in plen {
        let a = candidate[i];
        let b = prefix[i];
        if is_sep(a) && is_sep(b) { continue; }
        if ci {
            if ascii_low(a) != ascii_low(b) { return false; }
        } else {
            if a != b { return false; }
        }
    }
    if candidate.len == plen { return true; }
    if plen == 1 && is_sep(prefix[0]) { return true; }
    return is_sep(candidate[plen]);
}

// Check if `candidate` path matches or is nested under `prefix` path (POSIX + Windows case-insensitive).
fn path_matches_prefix(candidate: const u8[:], prefix: const u8[:]) -> bool {
    return path_matches_prefix_ci(candidate, prefix, false);
}

fn verdict_reason(v: PolicyVerdict) -> const u8[:] {
    if v == .DenyCpuCap { return "policy denied: requested cpus exceeds policy max_cpus"; }
    if v == .DenyMemoryCap { return "policy denied: requested memory_mib exceeds policy max_memory_mib"; }
    if v == .DenyOnlineNetwork { return "policy denied: online networking (--net) is disabled by KRUN_POLICY_FILE"; }
    if v == .DenySshAgent { return "policy denied: SSH Agent forwarding (--ssh-agent) is disabled by KRUN_POLICY_FILE"; }
    if v == .DenyBlockPrivateRequired { return "policy denied: --block-private is required whenever --net is enabled"; }
    if v == .DenyAllowDomainsRequired { return "policy denied: --egress-allow-domains is required by KRUN_POLICY_FILE"; }
    if v == .DenyDomainOutsidePolicy { return "policy denied: egress domain is outside policy required_egress_allow_domains"; }
    if v == .DenyMountPrefix { return "policy denied: host mount path matches denied prefix"; }
    return "";
}
