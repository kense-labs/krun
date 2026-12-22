namespace krun_oci;

import std;

// Pure DDD Domain Model for OCI Runtime & Image Specification (v1.0.2 / v1.2.0).
// Zero OS/IO dependencies; every invariant is directly verifiable by CBMC.

enum OciStatus {
    Creating,
    Created,
    Running,
    Stopped,
    Deleted,
}

// Lifecycle events: 1=FinishCreate, 2=Start, 3=Exit/KillStop, 4=Delete
fn oci_state_transition(cur: OciStatus, ev: u8, force: bool) -> OciStatus, bool {
    if ev == 1 {
        if cur == .Creating { return .Created, true; }
        return cur, false;
    }
    if ev == 2 {
        if cur == .Created { return .Running, true; }
        return cur, false;
    }
    if ev == 3 {
        if cur == .Running { return .Stopped, true; }
        return cur, false;
    }
    if ev == 4 {
        if cur == .Created || cur == .Stopped { return .Deleted, true; }
        if cur == .Running && force { return .Deleted, true; }
        return cur, false;
    }
    return cur, false;
}

fn oci_status_str(s: OciStatus) -> const u8[:] {
    if s == .Creating { return "creating"; }
    if s == .Created { return "created"; }
    if s == .Running { return "running"; }
    if s == .Stopped { return "stopped"; }
    return "deleted";
}

fn is_lower_hex(b: u8) -> bool {
    return (b >= 48 && b <= 57) || (b >= 97 && b <= 102);
}

fn is_id_char(b: u8) -> bool {
    return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) ||
           b == 95 || b == 45 || b == 46;
}

// OCI Runtime Spec container ID: 1..64 bytes, safe filename chars, no leading '.'/'-', no traversal.
fn validate_container_id(id: const u8[:]) -> bool {
    if id.len == 0 || id.len > 64 { return false; }
    if id[0] == 46 || id[0] == 45 { return false; }
    for i in id.len {
        let c = id[i];
        if !is_id_char(c) { return false; }
        if i + 1 < id.len && c == 46 && id[i + 1] == 46 { return false; }
    }
    return true;
}

// OCI spec version: must start with "1." and have at least one digit after.
fn validate_oci_version(ver: const u8[:]) -> bool {
    if ver.len < 3 || ver.len > 32 { return false; }
    if ver[0] != 49 || ver[1] != 46 { return false; }
    if ver[2] < 48 || ver[2] > 57 { return false; }
    for i in ver.len {
        let c = ver[i];
        if c == 0 || c == 10 || c == 13 || c == 47 || c == 92 { return false; }
    }
    return true;
}

// Strict OCI content digest: "sha256:" followed by exactly 64 lowercase hex digits.
fn validate_oci_digest(digest: const u8[:]) -> bool {
    if digest.len != 71 { return false; }
    if digest[0] != 115 || digest[1] != 104 || digest[2] != 97 || digest[3] != 50 ||
       digest[4] != 53 || digest[5] != 54 || digest[6] != 58 {
        return false;
    }
    for i in 7..71 {
        if !is_lower_hex(digest[i]) { return false; }
    }
    return true;
}

// Fail-closed OCI TAR entry path validator & whiteout classifier.
// Returns status code:
//   0 = rejected (unsafe path: NUL, backslash, drive letter, "..", empty/root-only)
//   1 = normal safe relative path (written to `out`, normalized without leading "./" or "/")
//   2 = OCI single-entry whiteout ".wh.<name>" (`out` holds target relative path "<dir>/<name>" or "<name>")
//   3 = OCI opaque directory marker ".wh..wh..opq" (`out` holds relative dir path, "" for root)
fn classify_tar_entry_path(raw: const u8[:], out: u8[>..]&) -> u8 {
    out.clear();
    if raw.len == 0 || raw.len > 512 { return 0; }
    for i in raw.len {
        let c = raw[i];
        if c == 0 || c == 92 { return 0; } // NUL or backslash forbidden
    }
    // Reject Windows drive prefix (e.g. "C:...")
    if raw.len >= 2 && raw[1] == 58 { return 0; }

    // Strip optional leading "./" or "/" (OCI/Docker tarballs often use "./bin/sh" or "/bin/sh")
    var start: i64 = 0;
    while start < raw.len {
        if raw[start] == 47 {
            start += 1;
        } else if start + 1 < raw.len && raw[start] == 46 && raw[start + 1] == 47 {
            start += 2;
        } else {
            break;
        }
    }
    // Strip trailing slashes
    var end: i64 = raw.len;
    while end > start && raw[end - 1] == 47 { end -= 1; }
    if start >= end { return 0; }
    if end - start == 1 && raw[start] == 46 { return 0; }

    // Walk segments: forbid empty, ".", "..", and inspect last segment for OCI whiteouts.
    var pos: i64 = start;
    var seg_count: i64 = 0;
    var last_seg_start: i64 = start;
    var last_seg_end: i64 = start;
    var norm_len_before_last: i64 = 0;

    while pos < end {
        while pos < end && raw[pos] == 47 { pos += 1; }
        if pos >= end { break; }
        let s0 = pos;
        while pos < end && raw[pos] != 47 { pos += 1; }
        let s1 = pos;
        let slen = s1 - s0;
        if slen == 1 && raw[s0] == 46 { continue; }
        if slen == 2 && raw[s0] == 46 && raw[s0 + 1] == 46 {
            out.clear();
            return 0; // ".." traversal rejected fail-closed!
        }
        // Only final segment may begin with ".wh."
        if seg_count > 0 && last_seg_end - last_seg_start >= 4 &&
           raw[last_seg_start] == 46 && raw[last_seg_start + 1] == 119 &&
           raw[last_seg_start + 2] == 104 && raw[last_seg_start + 3] == 46 {
            out.clear();
            return 0;
        }
        norm_len_before_last = out.len;
        if out.len > 0 { out.push(47); }
        out.append(raw[s0..s1]);
        last_seg_start = s0;
        last_seg_end = s1;
        seg_count += 1;
    }

    if seg_count == 0 || out.len == 0 { out.clear(); return 0; }

    let last = raw[last_seg_start..last_seg_end];
    // Check ".wh..wh..opq" (opaque dir whiteout)
    if last == ".wh..wh..opq" {
        var dir_only: u8[>..] = [];
        if norm_len_before_last > 0 {
            dir_only.append(out[..norm_len_before_last]);
        }
        out.clear();
        out.append(dir_only[..]);
        return 3;
    }
    // Check ".wh.<target>" (single entry whiteout)
    if last.len > 4 && last[0] == 46 && last[1] == 119 && last[2] == 104 && last[3] == 46 {
        let target = last[4..];
        if target == "." || target == ".." {
            out.clear();
            return 0;
        }
        var wh_path: u8[>..] = [];
        if norm_len_before_last > 0 {
            wh_path.append(out[..norm_len_before_last]);
            wh_path.push(47);
        }
        wh_path.append(target);
        out.clear();
        out.append(wh_path[..]);
        return 2;
    }
    return 1;
}

// Pure bounded-depth check that a symlink at `entry_rel_path` pointing to `link_target`
// never escapes the container rootfs (depth never drops below 0).
fn is_symlink_within_rootfs(entry_rel_path: const u8[:], link_target: const u8[:]) -> bool {
    if link_target.len == 0 || link_target.len > 512 { return false; }
    for i in link_target.len {
        if link_target[i] == 0 || link_target[i] == 92 { return false; }
    }
    if link_target.len >= 2 && link_target[1] == 58 { return false; }

    // Count parent directory depth of entry_rel_path (e.g., "usr/bin/sh" -> depth 2).
    var depth: i64 = 0;
    if link_target[0] != 47 {
        for i in entry_rel_path.len {
            if entry_rel_path[i] == 47 { depth += 1; }
        }
    }
    var pos: i64 = 0;
    while pos < link_target.len {
        while pos < link_target.len && link_target[pos] == 47 { pos += 1; }
        if pos >= link_target.len { break; }
        let s0 = pos;
        while pos < link_target.len && link_target[pos] != 47 { pos += 1; }
        let seg = link_target[s0..pos];
        if seg == "." { continue; }
        if seg == ".." {
            depth -= 1;
            if depth < 0 { return false; }
        } else {
            depth += 1;
        }
    }
    return true;
}

// Pure OCI mount destination safety guard.
fn validate_oci_mount_dest(dest: const u8[:]) -> bool {
    if dest.len < 2 || dest.len > 256 || dest[0] != 47 { return false; }
    for i in dest.len {
        let c = dest[i];
        if c < 0x20 || c == 0x7f || c == 92 { return false; }
        if c == 47 && i + 1 < dest.len && dest[i + 1] == 47 { return false; }
        if c == 46 {
            let prev_ok = i == 0 || dest[i - 1] == 47;
            let next_dot = i + 1 == dest.len || dest[i + 1] == 47;
            if prev_ok && next_dot { return false; }
            if i + 1 < dest.len && dest[i + 1] == 46 {
                let next_ok = i + 2 == dest.len || dest[i + 2] == 47;
                if prev_ok && next_ok { return false; }
            }
        }
    }
    if dest == "/proc/sysrq-trigger" || dest == "/proc/kcore" ||
       dest == "/sys/firmware" || dest == "/dev/mem" || dest == "/dev/kmem" {
        return false;
    }
    return true;
}

// Pure fail-closed OCI image reference syntax guard (CBMC-verifiable, zero-alloc).
// Rejects empty, >256B, whitespace, control bytes, query/fragment injection ('?','#'), backslash, and '..'.
fn validate_oci_image_ref(raw: const u8[:]) -> bool {
    if raw.len == 0 || raw.len > 256 { return false; }
    let first = raw[0];
    if first == 47 || first == 58 || first == 64 || first == 46 || first == 45 { return false; }
    for i in raw.len {
        let c = raw[i];
        if c <= 32 || c >= 127 { return false; }
        if c == 63 || c == 35 || c == 92 || c == 34 || c == 39 { return false; } // ? # \ " '
        if i + 1 < raw.len && c == 46 && raw[i + 1] == 46 { return false; }
        if i + 1 < raw.len && c == 47 && raw[i + 1] == 47 { return false; }
    }
    if raw[raw.len - 1] == 47 || raw[raw.len - 1] == 58 || raw[raw.len - 1] == 64 { return false; }
    return true;
}

// Parse OCI image reference into (registry, repository, reference[tag or sha256:...]).
fn parse_oci_image_ref(raw: const u8[:], reg_out: u8[>..]&, repo_out: u8[>..]&, ref_out: u8[>..]&) -> bool {
    reg_out.clear();
    repo_out.clear();
    ref_out.clear();
    if !validate_oci_image_ref(raw) { return false; }

    // Split optional @digest or :tag after last '/'
    var at_pos: i64 = -1;
    var last_slash: i64 = -1;
    for i in raw.len {
        if raw[i] == 64 && at_pos < 0 { at_pos = i; }
        if raw[i] == 47 && at_pos < 0 { last_slash = i; }
    }
    var name_part: const u8[:] = raw;
    if at_pos > 0 {
        name_part = raw[..at_pos];
        let dig = raw[(at_pos + 1)..];
        if !validate_oci_digest(dig) { return false; }
        ref_out.append(dig);
    } else {
        var colon_pos: i64 = -1;
        let scan_start = if last_slash >= 0 { last_slash + 1 } else { 0 };
        for i in scan_start..raw.len {
            if raw[i] == 58 { colon_pos = i; break; }
        }
        if colon_pos > 0 {
            name_part = raw[..colon_pos];
            let tag = raw[(colon_pos + 1)..];
            for c in tag { if c == 58 || c == 47 || c == 64 { return false; } }
            ref_out.append(tag);
        } else {
            ref_out.append("latest");
        }
    }
    if name_part.len == 0 || ref_out.len == 0 { return false; }

    // Determine whether first path segment is a registry host (contains '.' or ':' or == "localhost")
    var first_slash: i64 = -1;
    for i in name_part.len {
        if name_part[i] == 47 { first_slash = i; break; }
    }
    if first_slash > 0 {
        let seg0 = name_part[..first_slash];
        var is_host = seg0 == "localhost";
        if !is_host {
            for c in seg0 { if c == 46 || c == 58 { is_host = true; break; } }
        }
        if is_host {
            let host = if seg0 == "docker.io" { "registry-1.docker.io" } else { seg0 };
            let repo = name_part[first_slash+1..];
            if repo.len == 0 { return false; }
            reg_out.append(host);
            if host == "registry-1.docker.io" && !contains(repo,47) { repo_out.append("library/"); }
            repo_out.append(repo);
        } else {
            reg_out.append("registry-1.docker.io");
            repo_out.append(name_part);
        }
    } else {
        reg_out.append("registry-1.docker.io");
        repo_out.append("library/");
        repo_out.append(name_part);
    }
    return reg_out.len > 0 && repo_out.len > 0 && ref_out.len > 0;
}

// Pure bounded check that a TAR hardlink target resolves strictly inside rootfs (no "..", no whiteout, no escape).
fn is_hardlink_within_rootfs(link_target: const u8[:], norm_out: u8[>..]&) -> bool {
    return classify_tar_entry_path(link_target, norm_out) == 1;
}

// Parse numeric OCI/CRI User spec ("1000" or "1000:1000"). Returns false for empty or named users (resolved via /etc/passwd in infra).
fn parse_numeric_user(raw: const u8[:], uid_out: i32&, gid_out: i32&) -> bool {
    uid_out = -1;
    gid_out = -1;
    if raw.len == 0 || raw.len > 64 { return false; }
    var colon: i64 = -1;
    for i in raw.len {
        if raw[i] == 58 { colon = i; break; }
    }
    let u_part = if colon >= 0 { raw[..colon] } else { raw };
    if u_part.len == 0 { return false; }
    var u: i64 = 0;
    for i in u_part.len {
        let c = u_part[i];
        if c < 48 || c > 57 { return false; }
        u = u * 10 + (c - 48);
        if u > 2147483647 { return false; }
    }
    uid_out = u as i32;
    if colon >= 0 {
        let g_part = raw[(colon + 1)..];
        if g_part.len == 0 { return false; }
        var g: i64 = 0;
        for i in g_part.len {
            let c = g_part[i];
            if c < 48 || c > 57 { return false; }
            g = g * 10 + (c - 48);
            if g > 2147483647 { return false; }
        }
        gid_out = g as i32;
    } else {
        gid_out = uid_out;
    }
    return true;
}

// Pure OCI/CRI/Docker command & args merge (flattened NUL-delimited vectors).
// Spec: override_ep replaces image Entrypoint and clears default image Cmd;
// override_cmd replaces image Cmd while keeping effective Entrypoint.
fn push_nul_items(src: const u8[:], out: u8[>..]&) -> i64 {
    var count: i64 = 0;
    var i: i64 = 0;
    while i < src.len {
        var e = i;
        while e < src.len && src[e] != 0 { e += 1; }
        if e > i {
            out.append(src[i..e]);
            out.push(0);
            count += 1;
        }
        i = e + 1;
    }
    return count;
}

fn merge_oci_command_nul(img_ep_nul: const u8[:], img_cmd_nul: const u8[:],
                         override_ep_nul: const u8[:], override_cmd_nul: const u8[:],
                         out_nul: u8[>..]&) -> i64 {
    out_nul.clear();
    var total: i64 = 0;
    let has_ov_ep = override_ep_nul.len > 0;
    let has_ov_cmd = override_cmd_nul.len > 0;
    if has_ov_ep {
        total += push_nul_items(override_ep_nul, out_nul);
        if has_ov_cmd {
            total += push_nul_items(override_cmd_nul, out_nul);
        }
    } else {
        total += push_nul_items(img_ep_nul, out_nul);
        if has_ov_cmd {
            total += push_nul_items(override_cmd_nul, out_nul);
        } else {
            total += push_nul_items(img_cmd_nul, out_nul);
        }
    }
    return total;
}

// Find '=' index in an env entry; returns -1 if missing or empty key.
fn env_key_len(entry: const u8[:]) -> i64 {
    for i in entry.len {
        if entry[i] == 61 { return if i > 0 { i } else { -1 }; }
    }
    return -1;
}

// Pure OCI env merge (NUL-delimited KEY=VAL lists): runtime env overrides matching keys from image env.
fn merge_oci_env_nul(img_env_nul: const u8[:], rt_env_nul: const u8[:], out_nul: u8[>..]&) -> i64 {
    out_nul.clear();
    var count: i64 = 0;
    // Emit image env entries not overridden by rt_env_nul
    var i: i64 = 0;
    while i < img_env_nul.len {
        var e = i;
        while e < img_env_nul.len && img_env_nul[e] != 0 { e += 1; }
        let entry = img_env_nul[i..e];
        i = e + 1;
        let klen = env_key_len(entry);
        if klen <= 0 { continue; }
        let key = entry[..klen];
        var overridden = false;
        var j: i64 = 0;
        while j < rt_env_nul.len {
            var je = j;
            while je < rt_env_nul.len && rt_env_nul[je] != 0 { je += 1; }
            let re = rt_env_nul[j..je];
            j = je + 1;
            let rklen = env_key_len(re);
            if rklen == klen && re[..rklen] == key {
                overridden = true;
                break;
            }
        }
        if !overridden {
            out_nul.append(entry);
            out_nul.push(0);
            count += 1;
        }
    }
    // Emit runtime env entries (last-key-wins if duplicated in rt_env_nul)
    var k: i64 = 0;
    while k < rt_env_nul.len {
        var ke = k;
        while ke < rt_env_nul.len && rt_env_nul[ke] != 0 { ke += 1; }
        let entry = rt_env_nul[k..ke];
        k = ke + 1;
        if env_key_len(entry) > 0 {
            out_nul.append(entry);
            out_nul.push(0);
            count += 1;
        }
    }
    return count;
}

// knix only loads executable files and ELF interpreters from immutable grants.
fn immutable_code_dir(name: const u8[:]) -> bool {
    return name == "bin" || name == "sbin" || name == "lib" || name == "lib64" || name == "usr" || name == "docker-entrypoint.d";
}

// Pure zero-alloc host:port splitter supporting IPv4, hostnames, and bracketed IPv6 literals ([::1]:5000).
// Returns port in 1..65535 (or default_port if omitted/invalid) and sets [host_start_out..host_end_out] slice bounds.
fn parse_registry_host_port(reg: const u8[:], default_port: i32,
                            host_start_out: i64&, host_end_out: i64&) -> i32 {
    host_start_out = 0;
    host_end_out = 0;
    if reg.len == 0 { return default_port; }
    var port_start: i64 = -1;
    if reg[0] == 91 { // '[' bracketed IPv6 literal
        var close_b: i64 = -1;
        for i in 1..reg.len {
            if reg[i] == 93 { close_b = i; break; }
        }
        if close_b <= 1 {
            host_start_out = 0;
            host_end_out = reg.len;
            return default_port;
        }
        host_start_out = 1;
        host_end_out = close_b;
        if close_b + 1 < reg.len && reg[close_b + 1] == 58 {
            port_start = close_b + 2;
        }
    } else {
        var cpos: i64 = -1;
        for i in reg.len {
            if reg[i] == 58 { cpos = i; break; }
        }
        if cpos < 0 {
            host_start_out = 0;
            host_end_out = reg.len;
            return default_port;
        }
        host_start_out = 0;
        host_end_out = cpos;
        port_start = cpos + 1;
    }
    if port_start < 0 || port_start >= reg.len { return default_port; }
    var p: i32 = 0;
    var digits: i64 = 0;
    for i in port_start..reg.len {
        let c = reg[i];
        if c < 48 || c > 57 { return default_port; }
        p = p * 10 + (c - 48);
        digits += 1;
        if p > 65535 { return default_port; }
    }
    return if digits > 0 && p >= 1 && p <= 65535 { p } else { default_port };
}

// Pure zero-alloc Linux fs/binfmt_script.c shebang parser (bounded to 255 bytes).
// Validates '#!' prefix, absolute interpreter path (no NUL, '\\', or '..' segment), and optional single argument.
fn parse_shebang_bounds(hdr: const u8[:],
                        interp_s: i64&, interp_e: i64&,
                        arg_s: i64&, arg_e: i64&) -> bool {
    interp_s = 0; interp_e = 0; arg_s = 0; arg_e = 0;
    if hdr.len < 4 || hdr[0] != 35 || hdr[1] != 33 { return false; }
    let lim = if hdr.len > 255 { 255 } else { hdr.len };
    var lend: i64 = 2;
    while lend < lim && hdr[lend] != 10 {
        if hdr[lend] == 0 { return false; }
        lend += 1;
    }
    while lend > 2 && (hdr[lend - 1] == 13 || hdr[lend - 1] == 32 || hdr[lend - 1] == 9) {
        lend -= 1;
    }
    var p: i64 = 2;
    while p < lend && (hdr[p] == 32 || hdr[p] == 9) { p += 1; }
    if p >= lend || hdr[p] != 47 { return false; }
    let is0 = p;
    while p < lend && hdr[p] != 32 && hdr[p] != 9 {
        if hdr[p] == 92 { return false; }
        p += 1;
    }
    let ie0 = p;
    if ie0 - is0 < 2 { return false; }
    // Reject any ".." path segment inside the interpreter path.
    var seg = is0 + 1;
    while seg < ie0 {
        var se = seg;
        while se < ie0 && hdr[se] != 47 { se += 1; }
        if se - seg == 2 && hdr[seg] == 46 && hdr[seg + 1] == 46 { return false; }
        seg = se + 1;
    }
    while p < lend && (hdr[p] == 32 || hdr[p] == 9) { p += 1; }
    interp_s = is0;
    interp_e = ie0;
    if p < lend {
        arg_s = p;
        arg_e = lend;
    }
    return true;
}

// Pure zero-alloc OCI Bearer WWW-Authenticate realm URL guard (CBMC-verifiable).
// Enforces https:// scheme, non-empty valid host byte, <=512B, and blocks query/fragment/control/quote/backslash injection.
fn validate_bearer_realm_url(realm: const u8[:]) -> bool {
    if realm.len <= 8 || realm.len > 512 { return false; }
    if realm[0] != 104 || realm[1] != 116 || realm[2] != 116 || realm[3] != 112 ||
       realm[4] != 115 || realm[5] != 58 || realm[6] != 47 || realm[7] != 47 {
        return false;
    }
    if realm[8] == 47 || realm[8] == 58 || realm[8] == 64 { return false; }
    for i in realm.len {
        let b = realm[i];
        if b <= 32 || b >= 127 || b == 63 || b == 35 || b == 34 || b == 39 || b == 92 {
            return false;
        }
    }
    return true;
}

fn validate_bearer_param(param: const u8[:]) -> bool {
    if param.len > 256 { return false; }
    for i in param.len {
        let b = param[i];
        if b <= 32 || b >= 127 || b == 38 || b == 35 || b == 34 || b == 39 || b == 92 {
            return false;
        }
    }
    return true;
}
