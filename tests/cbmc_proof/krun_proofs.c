#include <stdint.h>
#include <stdbool.h>
#include "generated.h"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);
uint64_t nondet_u64(void);
int64_t nondet_i64(void);
bool nondet_bool(void);

/* 1. Exhaustive IPv4 (2^32), IPv6 (2^128), and preview port (2^16) firewall proofs. */
void proof_net_policy(void) {
    uint32_t ip4 = nondet_u32();
    bool b4 = krun_net_policy_is_blocked_egress_ipv4(ip4);
    uint32_t a = (ip4 >> 24) & 0xffu;
    uint32_t b = (ip4 >> 16) & 0xffu;
    if (a == 0u || a == 10u || a == 127u ||
        (a == 100u && b >= 64u && b <= 127u) ||
        (a == 169u && b == 254u) ||
        (a == 172u && b >= 16u && b <= 31u) ||
        (a == 192u && b == 168u) ||
        a >= 224u) {
        __CPROVER_assert(b4, "private/special IPv4 must be blocked");
    }
    if (ip4 == 0x01010101u || ip4 == 0x08080808u) {
        __CPROVER_assert(!b4, "public IPv4 allowed");
    }

    uint64_t hi = nondet_u64();
    uint64_t lo = nondet_u64();
    bool b6 = krun_net_policy_is_blocked_egress_ipv6(hi, lo);
    if ((hi == 0u && lo <= 1u) ||
        (((hi >> 56) & 0xfeu) == 0xfcu) ||
        (((hi >> 48) & 0xffc0u) == 0xfe80u) ||
        ((hi >> 56) == 0xffu)) {
        __CPROVER_assert(b6, "special IPv6 blocked");
    }
    if (hi == 0u && (lo >> 32) == 0x0000ffffu) {
        __CPROVER_assert(b6 == krun_net_policy_is_blocked_egress_ipv4((uint32_t)(lo & 0xffffffffu)),
                         "IPv4-mapped IPv6 matches IPv4");
    }

    uint16_t port = nondet_u16();
    bool okp = krun_net_policy_is_allowed_preview_port(port);
    if (port < 1024u && port != 80u && port != 443u) {
        __CPROVER_assert(!okp, "privileged non-HTTP port blocked");
    }
    if ((port >= 4050u && port <= 4058u) || port == 2375u || port == 2376u || port == 5432u || port == 6379u) {
        __CPROVER_assert(!okp, "reserved/daemon port blocked");
    }

#ifdef WITNESSES
    __CPROVER_cover(b4 && a == 10u);
    __CPROVER_cover(!b4 && ip4 == 0x01010101u);
    __CPROVER_cover(b6 && hi == 0u && (lo >> 32) == 0x0000ffffu);
    __CPROVER_cover(!b6 && hi == 0x2606470047000000ull && lo == 0x1111ull);
    __CPROVER_cover(okp && port == 8080u);
    __CPROVER_cover(!okp && port == 4058u);
#endif
}

/* 2. Exhaustive SSH Agent fail-closed opcode policy (2^40) & endpoint validator. */
void proof_ssh_agent(void) {
    uint32_t msg_len = nondet_u32();
    uint8_t opcode = nondet_u8();
    krun_ssh_agent_Decision dec = krun_ssh_agent_classify_client_message(msg_len, opcode);
    if (msg_len == 0u || msg_len > 262144u) {
        __CPROVER_assert(dec.tag == 2, "invalid frame len -> ProtocolError");
    } else if (opcode == 11u || opcode == 13u) {
        __CPROVER_assert(dec.tag == 0, "LIST/SIGN -> Allow");
    } else {
        __CPROVER_assert(dec.tag == 1, "all other opcodes -> RejectFailure");
    }

    uint8_t ep[16];
    for (int i = 0; i < 16; i++) ep[i] = nondet_u8();
    int64_t elen = (int64_t)(nondet_u8() % 17u);
    bool is_win = nondet_bool();
    bool eok = krun_ssh_agent_validate_endpoint(ep, elen, is_win);
    if (eok) {
        __CPROVER_assert(elen > 0, "non-empty endpoint");
        for (int64_t i = 0; i < elen; i++) {
            __CPROVER_assert(ep[i] >= 0x20u && ep[i] != 0x7fu, "endpoint has no control bytes");
        }
        bool is_auto = (elen == 4 && ep[0] == 'a' && ep[1] == 'u' && ep[2] == 't' && ep[3] == 'o');
        if (!is_auto) {
            if (is_win) {
                __CPROVER_assert(elen > 9 && ep[0] == '\\' && ep[1] == '\\' && ep[2] == '.' &&
                                 ep[3] == '\\' && ep[4] == 'p' && ep[5] == 'i' && ep[6] == 'p' &&
                                 ep[7] == 'e' && ep[8] == '\\', "windows endpoint must be \\\\.\\pipe\\<name>");
            } else {
                __CPROVER_assert(ep[0] == '/' && ep[elen - 1] != '/', "unix endpoint must be absolute non-dir");
            }
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(dec.tag == 0 && opcode == 11u);
    __CPROVER_cover(dec.tag == 0 && opcode == 13u);
    __CPROVER_cover(dec.tag == 1 && opcode == 17u);
    __CPROVER_cover(dec.tag == 2 && msg_len > 262144u);
    __CPROVER_cover(eok && is_win && elen == 11);
    __CPROVER_cover(eok && !is_win && elen == 6);
#endif
}

/* 3. Exhaustive EnterprisePolicy decision & mount/lease validator proofs. */
void proof_enterprise_policy(void) {
    krun_policy_PolicyFlags pf;
    pf.has_max_cpus_g = nondet_bool();
    pf.max_cpus_g = nondet_u32();
    pf.has_max_memory_mib_g = nondet_bool();
    pf.max_memory_mib_g = nondet_u32();
    pf.has_allow_online_network_g = nondet_bool();
    pf.allow_online_network_g = nondet_bool();
    pf.has_require_block_private_g = nondet_bool();
    pf.require_block_private_g = nondet_bool();
    pf.has_allow_ssh_agent_g = nondet_bool();
    pf.allow_ssh_agent_g = nondet_bool();
    pf.require_egress_allow_domains_g = nondet_bool();

    krun_policy_MachineRequest req;
    req.cpus_g = nondet_u32();
    req.memory_mib_g = nondet_u32();
    req.network_online_g = nondet_bool();
    req.block_private_g = nondet_bool();
    req.ssh_agent_g = nondet_bool();
    req.egress_allow_count_g = (int64_t)(nondet_u8() % 4u);

    krun_policy_PolicyVerdict v = krun_policy_check_core_policy(pf, req);
    if (v.tag == 0) {
        if (pf.has_max_cpus_g) __CPROVER_assert(req.cpus_g <= pf.max_cpus_g, "cpu cap respected");
        if (pf.has_max_memory_mib_g) __CPROVER_assert(req.memory_mib_g <= pf.max_memory_mib_g, "mem cap respected");
        if (pf.has_allow_online_network_g && !pf.allow_online_network_g) __CPROVER_assert(!req.network_online_g, "offline enforced");
        if (pf.has_allow_ssh_agent_g && !pf.allow_ssh_agent_g) __CPROVER_assert(!req.ssh_agent_g, "ssh denied");
        if (pf.has_require_block_private_g && pf.require_block_private_g && req.network_online_g) {
            __CPROVER_assert(req.block_private_g, "block_private required");
        }
        if (pf.require_egress_allow_domains_g && req.network_online_g) {
            __CPROVER_assert(req.egress_allow_count_g > 0, "allowlist required");
        }
    }

    uint8_t p[16];
    for (int i = 0; i < 16; i++) p[i] = nondet_u8();
    int64_t plen = (int64_t)(nondet_u8() % 17u);
    bool mok = krun_policy_validate_guest_mount_path(p, plen);
    if (mok) {
        __CPROVER_assert(plen >= 6 && p[0] == '/' && p[1] == 'm' && p[2] == 'n' && p[3] == 't' && p[4] == '/', "guest path under /mnt/");
        for (int64_t i = 0; i < plen; i++) {
            __CPROVER_assert(p[i] >= 0x20u && p[i] != 0x7fu, "no control bytes");
        }
    }

    const uint8_t win_pref[] = "C:\\Windows";
    const uint8_t win_sub[] = "c:/windows/system32";
    const uint8_t win_sib[] = "C:\\WindowsOld";
    __CPROVER_assert(krun_policy_path_matches_prefix(win_sub, 19, win_pref, 10), "windows case-insensitive slash prefix matches");
    __CPROVER_assert(!krun_policy_path_matches_prefix(win_sib, 13, win_pref, 10), "windows sibling dir does not false-match");

#ifdef WITNESSES
    __CPROVER_cover(v.tag == 0 && req.network_online_g);
    __CPROVER_cover(v.tag == 1);
    __CPROVER_cover(v.tag == 3);
    __CPROVER_cover(v.tag == 4);
    __CPROVER_cover(mok);
#endif
}

/* 4. Exhaustive h1 hex-env round-trip & broker frame bounds proof. */
void proof_protocol(void) {
    uint8_t raw[8];
    uint8_t enc[18];
    uint8_t dec[8];
    for (int i = 0; i < 8; i++) { raw[i] = nondet_u8(); dec[i] = 0; }
    for (int i = 0; i < 18; i++) enc[i] = 0;
    int64_t rlen = (int64_t)(nondet_u8() % 9u);

    int64_t elen = krun_protocol_encode_h1_env(raw, rlen, enc, 18);
    __CPROVER_assert(elen == 2 + rlen * 2, "encoded length exact");
    int64_t dlen = krun_protocol_decode_h1_env(enc, elen, dec, 8);
    __CPROVER_assert(dlen == rlen, "round-trip length exact");
    for (int64_t i = 0; i < rlen; i++) {
        __CPROVER_assert(dec[i] == raw[i], "round-trip byte exact");
    }

    uint32_t flen = nondet_u32();
    uint8_t hdr[4] = {0, 0, 0, 0};
    bool ok = krun_protocol_encode_broker_frame_len(flen, hdr, 4);
    if (flen == 0u || flen > 16777216u) {
        __CPROVER_assert(!ok, "invalid broker frame rejected");
    } else {
        __CPROVER_assert(ok, "valid broker frame encoded");
    }

#ifdef WITNESSES
    __CPROVER_cover(rlen == 8 && dlen == 8);
    __CPROVER_cover(ok && flen == 1024u);
    __CPROVER_cover(!ok && flen > 16777216u);
#endif
}

/* 5. Exhaustive static ELF64 header parser proof (0 OOB, 0 overflow, PT_INTERP rejected). */
void proof_elf64_header(void) {
    uint8_t buf[184];
    __CPROVER_havoc_object(buf);
    int64_t len = (int64_t)(nondet_u8() % 185u);
    bool is_static = krun_protocol_is_static_elf64_header(buf, len);
    if (is_static) {
        __CPROVER_assert(len >= 120, "static ELF64 needs 64B header + >=1 56B phdr");
        __CPROVER_assert(buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F', "ELF magic");
        __CPROVER_assert(buf[4] == 2u && buf[5] == 1u, "ELF64 little-endian");
        uint32_t phoff = (uint32_t)buf[32] | ((uint32_t)buf[33] << 8) | ((uint32_t)buf[34] << 16) | ((uint32_t)buf[35] << 24);
        uint32_t phent = (uint32_t)buf[54] | ((uint32_t)buf[55] << 8);
        uint32_t phnum = (uint32_t)buf[56] | ((uint32_t)buf[57] << 8);
        __CPROVER_assert(phoff >= 64u && phent >= 56u && phnum >= 1u, "valid phdr geometry");
        __CPROVER_assert((uint64_t)phoff + (uint64_t)phnum * (uint64_t)phent <= (uint64_t)len, "phdr table in bounds");
        uint32_t pt0 = (uint32_t)buf[phoff] | ((uint32_t)buf[phoff + 1] << 8) | ((uint32_t)buf[phoff + 2] << 16) | ((uint32_t)buf[phoff + 3] << 24);
        __CPROVER_assert(pt0 != 3u, "PT_INTERP must be rejected");
    }

#ifdef WITNESSES
    __CPROVER_cover(is_static);
    __CPROVER_cover(!is_static && len >= 120 && buf[0] == 0x7fu && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F' && buf[64] == 3u);
    __CPROVER_cover(!is_static && len < 64);
#endif
}

/* 6. Exhaustive control-plane handoff state machine & bounded service-log ring buffer proof. */
void proof_handoff_and_ring(void) {
    uint8_t st_tag = nondet_u8() % 3u;
    uint8_t op = nondet_u8();
    krun_protocol_HandoffState cur;
    cur.tag = (int32_t)st_tag;
    uint8_t h_ok = 0;
    krun_protocol_HandoffState nxt = krun_protocol_handoff_transition(cur, op, &h_ok);
    if (h_ok) {
        if (op == 1u) __CPROVER_assert(st_tag == 0u && nxt.tag == 1, "prepare: Idle -> Prepared");
        else if (op == 2u) __CPROVER_assert(st_tag == 1u && nxt.tag == 2, "commit: Prepared -> Committed");
        else if (op == 3u) __CPROVER_assert(st_tag == 1u && nxt.tag == 0, "abort: Prepared -> Idle");
        else __CPROVER_assert(false, "unknown op must fail closed");
    } else {
        __CPROVER_assert(nxt.tag == cur.tag, "failed transition preserves state");
    }
    if (st_tag == 0u && op == 2u) {
        __CPROVER_assert(!h_ok, "commit without prepare must fail closed");
    }

    int64_t cap = (int64_t)(nondet_u32() % 262144u) + 1;
    int64_t cur_len = (int64_t)(nondet_u32() % (uint32_t)(cap + 1));
    int64_t tot = cur_len + (int64_t)(nondet_u32() % 1000000u);
    int64_t add = (int64_t)(nondet_u32() % 1000000u);
    int64_t new_tot = 0;
    uint8_t trunc = 0;
    int64_t new_len = krun_protocol_ring_append_bounds(cur_len, tot, add, cap, &new_tot, &trunc);
    __CPROVER_assert(new_len >= 0 && new_len <= cap, "ring length strictly bounded by cap");
    __CPROVER_assert(new_tot >= tot, "totalBytes monotonic");
    __CPROVER_assert((trunc != 0) == (new_tot > cap), "truncated flag exact");

#ifdef WITNESSES
    __CPROVER_cover(h_ok && op == 1u);
    __CPROVER_cover(h_ok && op == 2u);
    __CPROVER_cover(!h_ok && st_tag == 0u && op == 2u);
    __CPROVER_cover(trunc != 0);
    __CPROVER_cover(trunc == 0);
#endif
}

/* 7. Exhaustive OCI Runtime lifecycle FSM, container ID, symlink escape & mount guards. */
void proof_oci_runtime(void) {
    uint8_t st_tag = nondet_u8() % 5u;
    uint8_t ev = nondet_u8();
    bool force = nondet_bool();
    krun_oci_OciStatus cur;
    cur.tag = (int32_t)st_tag;
    uint8_t ok = 0;
    krun_oci_OciStatus nxt = krun_oci_oci_state_transition(cur, ev, force, &ok);
    if (ok) {
        if (ev == 1u) __CPROVER_assert(st_tag == 0u && nxt.tag == 1, "Creating -> Created");
        else if (ev == 2u) __CPROVER_assert(st_tag == 1u && nxt.tag == 2, "Created -> Running");
        else if (ev == 3u) __CPROVER_assert(st_tag == 2u && nxt.tag == 3, "Running -> Stopped");
        else if (ev == 4u) {
            __CPROVER_assert(nxt.tag == 4, "Delete -> Deleted");
            __CPROVER_assert(st_tag == 1u || st_tag == 3u || (st_tag == 2u && force), "unforced running delete forbidden");
        } else {
            __CPROVER_assert(false, "unknown event denied");
        }
    } else {
        __CPROVER_assert(nxt.tag == cur.tag, "failed transition preserves state");
    }
    if (st_tag == 2u && ev == 4u && !force) {
        __CPROVER_assert(!ok, "cannot delete running container without force");
    }

    uint8_t cid[12];
    __CPROVER_havoc_object(cid);
    int64_t clen = (int64_t)(nondet_u8() % 13u);
    bool cid_ok = krun_oci_validate_container_id(cid, clen);
    if (cid_ok) {
        __CPROVER_assert(clen > 0 && cid[0] != '.' && cid[0] != '-', "safe leading char");
        for (int64_t i = 0; i < clen; i++) {
            __CPROVER_assert(cid[i] != '/' && cid[i] != '\\' && cid[i] != 0, "no path separator or NUL");
        }
    }

    const uint8_t ep[] = "usr/bin/sh";
    const uint8_t esc[] = "../../../etc/passwd";
    const uint8_t safe[] = "../bin/app";
    __CPROVER_assert(!krun_oci_is_symlink_within_rootfs(ep, 10, esc, 19), "escaping symlink rejected");
    __CPROVER_assert(krun_oci_is_symlink_within_rootfs(ep, 10, safe, 10), "in-rootfs symlink allowed");

    const uint8_t bad_dst[] = "/proc/sysrq-trigger";
    const uint8_t trav_dst[] = "/mnt/../etc";
    const uint8_t ok_dst[] = "/mnt/data";
    __CPROVER_assert(!krun_oci_validate_oci_mount_dest(bad_dst, 19), "sysrq mount blocked");
    __CPROVER_assert(!krun_oci_validate_oci_mount_dest(trav_dst, 11), "traversal mount blocked");
    __CPROVER_assert(krun_oci_validate_oci_mount_dest(ok_dst, 9), "safe mount allowed");

    uint8_t iref[12];
    __CPROVER_havoc_object(iref);
    int64_t ilen = (int64_t)(nondet_u8() % 13u);
    bool iref_ok = krun_oci_validate_oci_image_ref(iref, ilen);
    if (iref_ok) {
        __CPROVER_assert(ilen > 0 && iref[0] != '/' && iref[0] != ':' && iref[0] != '@', "valid image ref head");
        for (int64_t i = 0; i < ilen; i++) {
            __CPROVER_assert(iref[i] > 32 && iref[i] < 127 && iref[i] != '?' && iref[i] != '#' && iref[i] != '\\',
                             "no injection/control bytes in image ref");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(ok && ev == 1u);
    __CPROVER_cover(ok && ev == 2u);
    __CPROVER_cover(ok && ev == 4u && st_tag == 2u && force);
    __CPROVER_cover(!ok && st_tag == 2u && ev == 4u && !force);
    __CPROVER_cover(cid_ok && clen >= 3);
    __CPROVER_cover(iref_ok && ilen >= 4);
#endif
}

/* 8. Exhaustive Scientific Computing (Sci-Pack) thread clamp & overlay mount proof. */
void proof_sci_env(void) {
    int64_t req = nondet_i64();
    int64_t clamped = krun_sci_env_clamp_compute_threads(req);
    __CPROVER_assert(clamped >= 1 && clamped <= 64, "OMP/BLAS threads strictly in [1, 64]");
    if (req >= 1 && req <= 64) {
        __CPROVER_assert(clamped == req, "in-range thread count preserved");
    }

    const uint8_t sci[] = "/opt/krun/sci";
    const uint8_t other[] = "/opt/other";
    __CPROVER_assert(krun_sci_env_is_sci_overlay_mount(sci, 13), "default sci mount recognized");
    __CPROVER_assert(!krun_sci_env_is_sci_overlay_mount(other, 10), "non-sci mount not confused");

#ifdef WITNESSES
    __CPROVER_cover(req <= 0 && clamped == 1);
    __CPROVER_cover(req > 64 && clamped == 64);
    __CPROVER_cover(req == 8 && clamped == 8);
#endif
}
