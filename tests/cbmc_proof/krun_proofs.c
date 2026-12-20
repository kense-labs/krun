#include <stdint.h>
#include <stdbool.h>
#include "generated.h"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
int32_t nondet_i32(void);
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
            __CPROVER_assert(p[i] >= 0x20u && p[i] != 0x7fu && p[i] != '\\', "no control bytes or backslash");
        }
    }

    const uint8_t win_pref[] = "C:\\Windows";
    const uint8_t win_sub[] = "c:/windows/system32";
    const uint8_t win_sib[] = "C:\\WindowsOld";
    const uint8_t dbl_etc[] = "//etc/shadow";
    const uint8_t dot_etc[] = "/./etc/shadow";
    const uint8_t etc_pref[] = "/etc";
    __CPROVER_assert(krun_policy_path_matches_prefix(win_sub, 19, win_pref, 10), "windows case-insensitive slash prefix matches");
    __CPROVER_assert(!krun_policy_path_matches_prefix(win_sib, 13, win_pref, 10), "windows sibling dir does not false-match");
    __CPROVER_assert(krun_policy_path_matches_prefix(dbl_etc, 12, etc_pref, 4), "double-slash path still matches denied prefix");
    __CPROVER_assert(krun_policy_path_matches_prefix(dot_etc, 13, etc_pref, 4), "dot-segment path still matches denied prefix");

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
    int64_t ov_tot = 0;
    uint8_t ov_trunc = 0;
    int64_t ov_len = krun_protocol_ring_append_bounds(INT64_MAX, INT64_MAX, 1, cap, &ov_tot, &ov_trunc);
    __CPROVER_assert(ov_len == cap && ov_tot == INT64_MAX && ov_trunc != 0, "ring append saturates without signed overflow");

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

/* 9. Exhaustive CRI PodSandbox & Container Composite FSM proof. */
void proof_cri_fsm(void) {
    uint8_t sb_tag = nondet_u8();
    __CPROVER_assume(sb_tag <= 2u);
    krun_cri_PodSandboxState sb = { .tag = sb_tag };
    bool can_create = krun_cri_can_create_container_in_sandbox(sb);
    __CPROVER_assert(can_create == (sb_tag == 0u), "container create allowed ONLY in SANDBOX_READY");

    uint8_t sb_ev = nondet_u8();
    int32_t live = nondet_i32();
    __CPROVER_assume(live >= 0 && live <= 10);
    bool cascade = nondet_bool();
    uint8_t sb_ok = 0;
    krun_cri_PodSandboxState sb_nxt = krun_cri_sandbox_transition(sb, sb_ev, live, cascade, &sb_ok);
    if (sb_ok) {
        if (sb_ev == 1u) {
            __CPROVER_assert(sb_tag <= 1u && sb_nxt.tag == 1u, "StopPodSandbox -> NOTREADY");
        } else if (sb_ev == 2u) {
            __CPROVER_assert(sb_tag != 2u && sb_nxt.tag == 2u, "RemovePodSandbox -> REMOVED");
            __CPROVER_assert(live == 0 || cascade, "non-cascade remove forbidden with live containers");
            __CPROVER_assert(sb_tag == 1u || cascade, "non-cascade remove requires NOTREADY");
        } else {
            __CPROVER_assert(false, "unknown sandbox event rejected");
        }
    } else {
        __CPROVER_assert(sb_nxt.tag == sb.tag, "failed sandbox transition preserves state");
    }
    if (sb_ev == 2u && live > 0 && !cascade) {
        __CPROVER_assert(!sb_ok, "must reject non-cascade remove when live_containers > 0");
    }

    uint8_t c_tag = nondet_u8();
    __CPROVER_assume(c_tag <= 4u);
    krun_cri_CriContainerState cs = { .tag = c_tag };
    uint8_t c_ev = nondet_u8();
    uint8_t c_ok = 0;
    krun_cri_CriContainerState c_nxt = krun_cri_container_transition(cs, c_ev, &c_ok);
    if (c_ok) {
        if (c_ev == 1u) __CPROVER_assert(c_tag == 0u && c_nxt.tag == 1u, "Start: CREATED -> RUNNING");
        else if (c_ev == 2u) __CPROVER_assert(c_tag <= 2u && c_nxt.tag == 2u, "Stop -> EXITED");
        else if (c_ev == 3u) __CPROVER_assert(c_tag != 1u && c_tag != 4u && c_nxt.tag == 4u, "Remove: never RUNNING");
        else __CPROVER_assert(false, "unknown container event rejected");
    } else {
        __CPROVER_assert(c_nxt.tag == cs.tag, "failed container transition preserves state");
    }
    if (c_tag == 1u && c_ev == 3u) {
        __CPROVER_assert(!c_ok, "cannot remove RUNNING container");
    }

#ifdef WITNESSES
    __CPROVER_cover(can_create);
    __CPROVER_cover(!can_create);
    __CPROVER_cover(sb_ok && sb_ev == 2u && live == 0 && !cascade);
    __CPROVER_cover(!sb_ok && sb_ev == 2u && live > 0 && !cascade);
    __CPROVER_cover(c_ok && c_ev == 1u);
    __CPROVER_cover(!c_ok && c_tag == 1u && c_ev == 3u);
#endif
}

/* 10. Exhaustive Pure-K Protobuf v3 Wire Decoder proof (zero OOB / shift overflow / depth escape). */
void proof_cri_protobuf(void) {
    uint8_t buf[12];
    __CPROVER_havoc_object(buf);
    int64_t end = (int64_t)(nondet_u8() % 13u);
    int64_t pos = (int64_t)(nondet_u8() % 13u);

    int64_t np = 0;
    uint8_t vok = 0;
    uint64_t val = krun_cri_pb_decode_varint(buf, 12, pos, end, &np, &vok);
    (void)val;
    if (vok) {
        __CPROVER_assert(pos >= 0 && pos < np && np <= end && end <= 12, "varint next_pos strictly bounded");
        __CPROVER_assert(np - pos <= 10, "varint consumes at most 10 bytes");
    }

    uint8_t wtype = 0, tok = 0;
    int64_t tnp = 0;
    uint32_t fnum = krun_cri_pb_read_tag(buf, 12, pos, end, &wtype, &tnp, &tok);
    if (tok) {
        __CPROVER_assert(fnum > 0u, "protobuf field number strictly > 0");
        __CPROVER_assert(wtype == 0u || wtype == 1u || wtype == 2u || wtype == 5u, "valid proto3 wire type only");
        __CPROVER_assert(tnp > pos && tnp <= end, "tag advances monotonically within bounds");
    }

    int64_t blen = 0, bnp = 0;
    uint8_t bok = 0;
    int64_t bstart = krun_cri_pb_read_bytes_range(buf, 12, pos, end, &blen, &bnp, &bok);
    if (bok) {
        __CPROVER_assert(bstart >= pos && blen >= 0 && bstart + blen == bnp && bnp <= end, "bytes slice strictly in-bounds");
    }

    int32_t depth = nondet_i32();
    __CPROVER_assume(depth >= 0 && depth <= 20);
    uint8_t swt = nondet_u8();
    uint8_t sok = 0;
    int64_t snp = krun_cri_pb_skip_field(buf, 12, pos, end, swt, depth, &sok);
    if (depth > 16) {
        __CPROVER_assert(!sok, "recursion depth > 16 rejected fail-closed");
    }
    if (sok) {
        __CPROVER_assert(snp >= pos && snp <= end, "skip stays in-bounds");
    }

#ifdef WITNESSES
    __CPROVER_cover(vok && (np - pos) >= 2);
    __CPROVER_cover(!vok);
    __CPROVER_cover(tok && wtype == 2u);
    __CPROVER_cover(bok && blen >= 1);
    __CPROVER_cover(!sok && depth > 16);
#endif
}

/* 11. Exhaustive HTTP/2 (h2c) & gRPC Frame Header Parser proof. */
void proof_cri_http2_grpc(void) {
    uint8_t h2b[9];
    __CPROVER_havoc_object(h2b);
    int64_t h2len = (int64_t)(nondet_u8() % 10u);
    uint8_t hok = 0;
    krun_cri_H2FrameHeader fh = krun_cri_h2_parse_frame_header(h2b, h2len, &hok);
    if (h2len < 9) {
        __CPROVER_assert(!hok, "short HTTP/2 header rejected");
    }
    if (hok) {
        __CPROVER_assert(fh.length_g <= 4194304u, "HTTP/2 frame length capped at 4 MiB");
        __CPROVER_assert((fh.stream_id_g & 0x80000000u) == 0u, "HTTP/2 reserved R-bit masked to 0");
    }

    uint8_t gb[5];
    __CPROVER_havoc_object(gb);
    int64_t glen = (int64_t)(nondet_u8() % 6u);
    uint32_t mlen = 0;
    uint8_t gok = 0;
    uint8_t comp = krun_cri_grpc_parse_frame_header(gb, glen, &mlen, &gok);
    if (glen < 5) {
        __CPROVER_assert(!gok, "short gRPC frame header rejected");
    }
    if (gok) {
        __CPROVER_assert(comp == 0u, "compressed gRPC frame rejected");
        __CPROVER_assert(mlen <= 16777216u, "gRPC message length capped at 16 MiB");
    }

#ifdef WITNESSES
    __CPROVER_cover(hok && fh.length_g > 0u);
    __CPROVER_cover(!hok && h2len == 9);
    __CPROVER_cover(gok && mlen > 0u);
    __CPROVER_cover(!gok && glen == 5 && comp != 0u);
#endif
}

/* 12. Exhaustive CRI Host Bind Path, Port Mapping, Hex ID & IPAM Safety proof. */
void proof_cri_guards_ipam(void) {
    int32_t hp = nondet_i32();
    int32_t cp = nondet_i32();
    bool pok = krun_cri_validate_port_mapping(hp, cp);
    if (pok) {
        __CPROVER_assert(cp >= 1 && cp <= 65535, "container_port strictly in 1..65535");
        __CPROVER_assert(hp >= 0 && hp <= 65535, "host_port strictly in 0..65535");
    } else {
        __CPROVER_assert(cp < 1 || cp > 65535 || hp < 0 || hp > 65535, "valid ports accepted");
    }

    uint8_t path[16];
    __CPROVER_havoc_object(path);
    int64_t plen = (int64_t)(nondet_u8() % 17u);
    bool bpok = krun_cri_validate_host_bind_path(path, plen);
    if (bpok) {
        __CPROVER_assert(plen >= 2 && path[0] == '/', "bind mount must be non-root absolute path");
        for (int64_t i = 0; i < plen; i++) {
            __CPROVER_assert(path[i] >= 0x20 && path[i] != 0x7f && path[i] != '\\', "no control or backslash in bind path");
            if (path[i] == '/' && i + 1 < plen) {
                __CPROVER_assert(path[i + 1] != '/', "no consecutive slashes in bind path");
            }
        }
    }
    const uint8_t p_root[] = "/";
    const uint8_t p_proc[] = "/proc/kcore";
    const uint8_t p_dproc[] = "//proc/kcore";
    const uint8_t p_dotshad[] = "/./etc/shadow";
    const uint8_t p_shad[] = "/etc/shadow";
    const uint8_t p_trav[] = "/tmp/../etc";
    const uint8_t p_good[] = "/var/lib/pg";
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_root, 1), "root mount blocked");
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_proc, 11), "/proc mount blocked");
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_dproc, 12), "//proc bypass blocked");
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_dotshad, 13), "/./etc/shadow bypass blocked");
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_shad, 11), "/etc/shadow blocked");
    __CPROVER_assert(!krun_cri_validate_host_bind_path((void *)p_trav, 11), ".. traversal blocked");
    __CPROVER_assert(krun_cri_validate_host_bind_path((void *)p_good, 11), "safe host dir allowed");

    int32_t prefix = nondet_i32();
    __CPROVER_assume(prefix >= 0 && prefix <= 32);
    int32_t cap = krun_cri_ipam_host_capacity(prefix);
    if (prefix < 16 || prefix > 29) {
        __CPROVER_assert(cap == 0, "unsupported prefix has 0 capacity");
    } else {
        __CPROVER_assert(cap > 0 && cap <= 4096, "valid prefix capacity in 1..4096");
        uint32_t base = 0x0a580000u; /* 10.88.0.0 */
        int32_t slot = nondet_i32();
        __CPROVER_assume(slot >= -1 && slot <= cap);
        uint8_t iok = 0;
        uint32_t ip = krun_cri_ipam_slot_to_ipv4(base, prefix, slot, &iok);
        if (iok) {
            __CPROVER_assert(slot >= 0 && slot < cap, "valid slot range");
            __CPROVER_assert(ip >= base + 2u, "never allocates .0 network or .1 gateway");
            uint32_t bcast = base + ((1u << (32 - prefix)) - 1u);
            __CPROVER_assert(ip < bcast, "never allocates broadcast IP");
        } else {
            __CPROVER_assert(slot < 0 || slot >= cap, "in-range slot succeeds");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(pok && hp == 15432 && cp == 5432);
    __CPROVER_cover(!pok && cp == 0);
    __CPROVER_cover(bpok && plen >= 4);
    __CPROVER_cover(prefix == 16 && cap == 4096);
    __CPROVER_cover(prefix == 24 && cap == 253);
#endif
}

/* 13. Exhaustive SO_PEERCRED Peer ACL & Safe Socket Mode proof. */
void proof_cri_peer_acl(void) {
    int32_t puid = nondet_i32();
    int32_t pgid = nondet_i32();
    bool allow_root = nondet_bool();
    int32_t auid = nondet_i32();
    int32_t agid = nondet_i32();
    bool ok = krun_cri_is_peer_authorized(puid, pgid, allow_root, auid, agid);
    if (puid < 0 || pgid < 0) {
        __CPROVER_assert(!ok, "negative peer uid/gid rejected fail-closed");
    }
    if (puid == 0 && pgid >= 0) {
        __CPROVER_assert(ok == allow_root, "root authorized iff allow_root");
    }
    if (ok && puid > 0) {
        __CPROVER_assert((auid >= 0 && puid == auid) || (agid >= 0 && pgid == agid),
                         "non-root authorized only by explicit uid/gid match");
    }

    int32_t mode = nondet_i32();
    bool mok = krun_cri_is_safe_socket_mode(mode);
    if (mok) {
        __CPROVER_assert((mode & 0x002) == 0 && (mode & 0x004) == 0, "never world-readable or world-writable");
        __CPROVER_assert(mode >= 0x180 && mode <= 0x1b0, "mode within 0600..0660");
    }
    __CPROVER_assert(!krun_cri_is_safe_socket_mode(0x1b6), "0666 forbidden");

#ifdef WITNESSES
    __CPROVER_cover(ok && puid == 0);
    __CPROVER_cover(ok && puid > 0 && puid == auid);
    __CPROVER_cover(!ok && puid > 0);
    __CPROVER_cover(mok && mode == 0x1b0);
    __CPROVER_cover(!mok && mode == 0x1b6);
#endif
}

/* 14. Exhaustive CRI Log Rotation Overflow & Disk Upper Bound + cgroup2 resource proof. */
void proof_cri_log_rotation(void) {
    int64_t max_b = nondet_i64();
    int32_t max_f = nondet_i32();
    uint8_t bok = 0;
    int64_t bound = krun_cri_log_rotation_total_bound(max_b, max_f, &bok);
    if (bok) {
        __CPROVER_assert(max_b >= 4096 && max_b <= 1073741824LL, "max_bytes in 4KiB..1GiB");
        __CPROVER_assert(max_f >= 1 && max_f <= 32, "max_files in 1..32");
        __CPROVER_assert(bound > 0 && bound <= 1073741824LL * 33LL, "total disk bound strictly positive & bounded");
        __CPROVER_assert(bound >= max_b, "total bound >= single file cap");
    }

    int64_t cur = nondet_i64();
    int64_t add = nondet_i64();
    __CPROVER_assume(max_b >= 4096 && max_b <= 10485760LL);
    __CPROVER_assume(cur >= 0 && cur <= max_b);
    __CPROVER_assume(add >= 0 && add <= 65536);
    bool rot = krun_cri_log_rotation_should_rotate(cur, add, max_b);
    if (!rot) {
        __CPROVER_assert(cur + add <= max_b, "non-rotating write strictly stays within max_bytes");
    }

    int64_t mem = nondet_i64();
    int64_t cq = nondet_i64();
    int64_t cp = nondet_i64();
    int64_t pm = nondet_i64();
    bool rok = krun_cri_validate_cgroup_resources(mem, cq, cp, pm);
    if (rok) {
        __CPROVER_assert(mem == 0 || mem >= 4194304LL, "cgroup memory >= 4MiB when set");
        __CPROVER_assert(pm >= 0 && pm <= 1048576LL, "pids_max bounded");
    }

#ifdef WITNESSES
    __CPROVER_cover(bok && max_f == 5);
    __CPROVER_cover(!bok);
    __CPROVER_cover(rot);
    __CPROVER_cover(!rot && add > 0);
    __CPROVER_cover(rok && mem >= 4194304LL);
#endif
}

/* 15. Exhaustive CRI Streaming Single-Use Constant-Time Token proof. */
void proof_cri_stream_token(void) {
    int64_t now_ns = nondet_i64();
    int64_t exp_ns = nondet_i64();
    bool used = nondet_bool();
    uint8_t exp_tok[64];
    uint8_t act_tok[64];
    for (int i = 0; i < 64; i++) {
        exp_tok[i] = 'a';
        act_tok[i] = 'a';
    }
    uint8_t mut_idx = nondet_u8();
    __CPROVER_assume(mut_idx < 64u);
    uint8_t mut_val = nondet_u8();
    act_tok[mut_idx] = mut_val;

    bool ok = krun_cri_is_stream_token_valid(now_ns, exp_ns, used, exp_tok, 64, act_tok, 64);
    if (used) {
        __CPROVER_assert(!ok, "consumed token must NEVER replay");
    }
    if (now_ns <= 0 || exp_ns <= 0 || now_ns >= exp_ns) {
        __CPROVER_assert(!ok, "expired or invalid timestamp token rejected");
    }
    if (mut_val != 'a') {
        __CPROVER_assert(!ok, "1-byte tampered token rejected");
    }
    if (ok) {
        __CPROVER_assert(!used && now_ns > 0 && now_ns < exp_ns && mut_val == 'a', "valid token satisfies all invariants");
    }

#ifdef WITNESSES
    __CPROVER_cover(ok);
    __CPROVER_cover(!ok && used);
    __CPROVER_cover(!ok && !used && now_ns >= exp_ns);
    __CPROVER_cover(!ok && !used && now_ns > 0 && now_ns < exp_ns && mut_val != 'a');
#endif
}

/* 16. Exhaustive ImageGC Reference-Count & Single-Flight Pull Safety proof. */
void proof_cri_singleflight_gc(void) {
    int32_t refs = nondet_i32();
    bool pulling = nondet_bool();
    bool pinned = nondet_bool();
    bool gc_ok = krun_cri_can_gc_image(refs, pulling, pinned);
    if (gc_ok) {
        __CPROVER_assert(refs == 0 && !pulling && !pinned, "GC ONLY when refcount==0, not pulling, not pinned");
    }
    if (refs != 0 || pulling || pinned) {
        __CPROVER_assert(!gc_ok, "referenced/pulling/pinned image NEVER garbage-collected");
    }

    uint8_t inc_ok = 0, dec_ok = 0;
    int32_t r_inc = krun_cri_image_ref_inc(refs, &inc_ok);
    if (inc_ok) {
        __CPROVER_assert(refs >= 0 && r_inc == refs + 1, "refcount increment strictly monotonic without overflow");
        int32_t r_back = krun_cri_image_ref_dec(r_inc, &dec_ok);
        __CPROVER_assert(dec_ok && r_back == refs, "inc then dec restores exact refcount");
    }
    uint8_t z_ok = 0;
    (void)krun_cri_image_ref_dec(0, &z_ok);
    __CPROVER_assert(!z_ok, "refcount never underflows below 0");

#ifdef WITNESSES
    __CPROVER_cover(gc_ok);
    __CPROVER_cover(!gc_ok && refs > 0);
    __CPROVER_cover(!gc_ok && pulling);
    __CPROVER_cover(inc_ok && refs == 0);
#endif
}

/* 17. Exhaustive TCP/UDP Port Conflict & CNI Plugin Path Traversal Guard proof. */
void proof_cri_port_proto_and_cni(void) {
    int32_t p1 = nondet_i32();
    int32_t p2 = nondet_i32();
    int32_t hp1 = nondet_i32();
    int32_t hp2 = nondet_i32();
    int32_t cp1 = nondet_i32();
    bool pok = krun_cri_validate_port_proto_mapping(p1, hp1, cp1);
    if (pok) {
        __CPROVER_assert(p1 == 0 || p1 == 1, "only TCP(0) or UDP(1) accepted");
        __CPROVER_assert(cp1 >= 1 && cp1 <= 65535 && hp1 >= 0 && hp1 <= 65535, "valid port bounds");
    }
    bool conf = krun_cri_port_proto_conflict(p1, hp1, p2, hp2);
    if (hp1 > 0 && hp1 == hp2 && p1 == p2) {
        __CPROVER_assert(conf, "same proto + same hostPort must conflict");
    }
    if (p1 != p2) {
        __CPROVER_assert(!conf, "TCP and UDP on same hostPort do not conflict");
    }

    uint8_t cname[12];
    __CPROVER_havoc_object(cname);
    int64_t clen = (int64_t)(nondet_u8() % 13u);
    bool cok = krun_cri_validate_cni_plugin_name(cname, clen);
    if (cok) {
        __CPROVER_assert(clen >= 1 && clen <= 64, "valid CNI name len");
        __CPROVER_assert(cname[0] != '.' && cname[0] != '-', "no leading dot/dash");
        for (int64_t i = 0; i < clen; i++) {
            __CPROVER_assert(cname[i] != '/' && cname[i] != '\\' && cname[i] != 0, "no slash or NUL in CNI name");
            if (i + 1 < clen) {
                __CPROVER_assert(!(cname[i] == '.' && cname[i + 1] == '.'), "no .. in CNI name");
            }
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(pok && p1 == 1);
    __CPROVER_cover(conf);
    __CPROVER_cover(!conf && hp1 > 0 && hp1 == hp2 && p1 != p2);
    __CPROVER_cover(cok && clen >= 3);
    __CPROVER_cover(!cok && clen >= 2);
#endif
}

/* 18. Cross-platform boundary proof: macOS APFS/Windows UNC case-insensitive path prefix & IPv6/IPv4 host:port parser. */
void proof_cross_platform_boundaries(void) {
    /* Part A: Case-insensitive macOS APFS & Windows UNC path prefix guard */
    const uint8_t mac_cand[] = "/users/alice/.ssh/key";
    const uint8_t mac_pref[] = "/Users/alice/.ssh";
    const uint8_t mac_sib[]  = "/users/alice/.ssh2/key";
    __CPROVER_assert(krun_policy_path_matches_prefix_ci(mac_cand, 21, mac_pref, 17, 1),
                     "macOS APFS case-insensitive prefix must match");
    __CPROVER_assert(!krun_policy_path_matches_prefix_ci(mac_cand, 21, mac_pref, 17, 0),
                     "POSIX case-sensitive prefix must not match different case");
    __CPROVER_assert(!krun_policy_path_matches_prefix_ci(mac_sib, 22, mac_pref, 17, 1),
                     "case-insensitive sibling directory must not false-match");

    const uint8_t unc_cand[] = "\\\\server\\share\\sub";
    const uint8_t unc_pref[] = "\\\\SERVER\\SHARE";
    __CPROVER_assert(krun_policy_path_matches_prefix_ci(unc_cand, 18, unc_pref, 14, 0),
                     "Windows UNC path matches case-insensitively even without drive colon");

    /* Part B: Exhaustive bounded IPv6/IPv4 registry host:port parser */
    uint8_t reg[14];
    __CPROVER_havoc_object(reg);
    int64_t rlen = (int64_t)(nondet_u8() % 15u);
    int32_t def_port = nondet_bool() ? 443 : 80;
    int64_t hs = -1, he = -1;
    int32_t port = krun_oci_parse_registry_host_port(reg, rlen, def_port, &hs, &he);
    __CPROVER_assert(port >= 1 && port <= 65535, "parsed registry port strictly in 1..65535");
    __CPROVER_assert(hs >= 0 && he >= hs && he <= rlen, "parsed host slice bounds always valid");

    const uint8_t v6_reg[] = "[::1]:5000";
    int64_t v6s = 0, v6e = 0;
    int32_t v6p = krun_oci_parse_registry_host_port(v6_reg, 10, 443, &v6s, &v6e);
    __CPROVER_assert(v6p == 5000 && v6s == 1 && v6e == 4, "bracketed IPv6 host:port parsed cleanly");

#ifdef WITNESSES
    __CPROVER_cover(rlen >= 5 && reg[0] == '[' && port != def_port);
    __CPROVER_cover(rlen >= 5 && reg[0] != '[' && port != def_port);
    __CPROVER_cover(rlen >= 2 && port == def_port);
    __CPROVER_cover(rlen == 0 && port == def_port);
#endif
}

/* 19. OCI/CRI shebang (#!) entrypoint parser proof (binfmt_script bounds, no NUL/traversal/relative escape). */
void proof_oci_shebang(void) {
    uint8_t hdr[16];
    __CPROVER_havoc_object(hdr);
    int64_t hlen = (int64_t)(nondet_u8() % 17u);
    int64_t is0 = -1, ie0 = -1, as0 = -1, ae0 = -1;
    bool ok = krun_oci_parse_shebang_bounds(hdr, hlen, &is0, &ie0, &as0, &ae0);
    if (ok) {
        __CPROVER_assert(hlen >= 4 && hdr[0] == '#' && hdr[1] == '!', "shebang magic required");
        __CPROVER_assert(is0 >= 2 && ie0 >= is0 + 2 && ie0 <= hlen, "valid interpreter slice");
        __CPROVER_assert(hdr[is0] == '/', "interpreter must be absolute path");
        __CPROVER_assert(as0 >= 0 && ae0 >= as0 && ae0 <= hlen, "valid optional arg slice");
        for (int64_t i = is0; i < ie0; i++) {
            __CPROVER_assert(hdr[i] != 0 && hdr[i] != '\\' && hdr[i] != ' ' && hdr[i] != '\t' && hdr[i] != '\n',
                             "clean interpreter bytes");
        }
    }

    const uint8_t trav[] = "#!/a/../b\n";
    int64_t ti0 = 0, ti1 = 0, ta0 = 0, ta1 = 0;
    __CPROVER_assert(!krun_oci_parse_shebang_bounds(trav, 10, &ti0, &ti1, &ta0, &ta1),
                     "shebang traversal must be rejected");
    const uint8_t env_sh[] = "#!/bin/env sh\r\n";
    __CPROVER_assert(krun_oci_parse_shebang_bounds(env_sh, 15, &ti0, &ti1, &ta0, &ta1) &&
                     ti0 == 2 && ti1 == 10 && ta0 == 11 && ta1 == 13,
                     "shebang with optional arg and CRLF parsed cleanly");

#ifdef WITNESSES
    __CPROVER_cover(ok && ae0 > as0);
    __CPROVER_cover(ok && ae0 == 0);
    __CPROVER_cover(!ok && hlen >= 4 && hdr[0] == '#' && hdr[1] == '!');
    __CPROVER_cover(!ok && hlen < 4);
#endif
}

/* 20. Pass 4-5 domain hardening proof: single-dot block guest path & wildcard domain rule fail-closed guards. */
void proof_domain_hardening_guards(void) {
    uint8_t bp[10];
    __CPROVER_havoc_object(bp);
    int64_t blen = (int64_t)(nondet_u8() % 11u);
    bool b_ok = krun_sci_env_is_safe_block_guest_path(bp, blen);
    if (b_ok) {
        __CPROVER_assert(blen >= 2 && bp[0] == '/', "block guest path starts with / and len >= 2");
        for (int64_t i = 0; i < blen; i++) {
            __CPROVER_assert(bp[i] >= 0x20u && bp[i] != 0x7fu && bp[i] != '\\', "no control or backslash");
            if (bp[i] == '/' && i + 1 < blen) {
                __CPROVER_assert(bp[i + 1] != '/', "no consecutive slashes");
            }
            if (bp[i] == '.') {
                bool prev_sl = (i == 0) || (bp[i - 1] == '/');
                bool next_sl = (i + 1 == blen) || (bp[i + 1] == '/');
                __CPROVER_assert(!(prev_sl && next_sl), "single-dot segment forbidden");
            }
        }
    }
    const uint8_t b_dot[] = "/opt/./a";
    const uint8_t b_enddot[] = "/opt/.";
    const uint8_t b_good[] = "/opt/sci";
    __CPROVER_assert(!krun_sci_env_is_safe_block_guest_path((void *)b_dot, 8), "mid single-dot rejected");
    __CPROVER_assert(!krun_sci_env_is_safe_block_guest_path((void *)b_enddot, 6), "trailing single-dot rejected");
    __CPROVER_assert(krun_sci_env_is_safe_block_guest_path((void *)b_good, 8), "safe block path allowed");

    uint8_t host[10];
    __CPROVER_havoc_object(host);
    int64_t hlen = (int64_t)(nondet_u8() % 11u);
    const uint8_t rule[] = "*.a.b";
    bool d_ok = krun_net_policy_domain_matches_rule(host, hlen, (void *)rule, 5);
    if (d_ok) {
        __CPROVER_assert(hlen >= 3 && host[0] != '.', "matched host non-empty and never starts with dot");
        for (int64_t i = 0; i < hlen; i++) {
            __CPROVER_assert(host[i] > 32u && host[i] < 127u, "no whitespace/control bytes in matched host");
            if (i + 1 < hlen) {
                __CPROVER_assert(!(host[i] == '.' && host[i + 1] == '.'), "no consecutive dots in matched host");
            }
        }
    }
    const uint8_t bad_h1[] = ".a.b";
    const uint8_t bad_h2[] = "..a.b";
    const uint8_t ok_h[] = "x.a.b";
    __CPROVER_assert(!krun_net_policy_domain_matches_rule((void *)bad_h1, 4, (void *)rule, 5), "leading dot rejected");
    __CPROVER_assert(!krun_net_policy_domain_matches_rule((void *)bad_h2, 5, (void *)rule, 5), "double dot rejected");
    __CPROVER_assert(krun_net_policy_domain_matches_rule((void *)ok_h, 5, (void *)rule, 5), "valid subdomain matches");

#ifdef WITNESSES
    __CPROVER_cover(b_ok && blen >= 4);
    __CPROVER_cover(!b_ok && blen >= 2 && bp[0] == '/');
    __CPROVER_cover(d_ok && hlen >= 5);
    __CPROVER_cover(!d_ok && hlen >= 4);
#endif
}

/* 21. Pass 4-5 OCI digest path-safety & Bearer realm/param injection guard proof. */
void proof_oci_digest_and_bearer(void) {
    /* Part A: OCI digest validator (guards images/meta/<hex>.json against 64-byte traversal) */
    uint8_t dig[72];
    dig[0] = 's'; dig[1] = 'h'; dig[2] = 'a'; dig[3] = '2'; dig[4] = '5'; dig[5] = '6'; dig[6] = ':';
    for (int i = 7; i < 71; i++) dig[i] = 'a';
    dig[71] = 'b';
    int64_t dlen = 70 + (int64_t)(nondet_u8() % 3u); /* 70, 71, 72 */
    uint8_t mut_i = nondet_u8() % 71u;
    uint8_t mut_v = nondet_u8();
    dig[mut_i] = mut_v;
    bool dok = krun_oci_validate_oci_digest(dig, dlen);
    if (dok) {
        __CPROVER_assert(dlen == 71, "valid OCI digest length strictly 71");
        __CPROVER_assert(dig[0] == 's' && dig[1] == 'h' && dig[2] == 'a' &&
                         dig[3] == '2' && dig[4] == '5' && dig[5] == '6' && dig[6] == ':', "sha256: prefix required");
        if (mut_i >= 7u) {
            bool is_hex = (mut_v >= '0' && mut_v <= '9') || (mut_v >= 'a' && mut_v <= 'f');
            __CPROVER_assert(is_hex, "digest hex byte strictly [0-9a-f], never /, ., \\, NUL");
        }
    }
    if (dlen != 71) {
        __CPROVER_assert(!dok, "non-71 digest always rejected");
    }

    /* Part B: OCI Bearer WWW-Authenticate realm URL & query param guards */
    uint8_t realm[14];
    __CPROVER_havoc_object(realm);
    int64_t rlen = (int64_t)(nondet_u8() % 15u);
    bool rok = krun_oci_validate_bearer_realm_url(realm, rlen);
    if (rok) {
        __CPROVER_assert(rlen >= 9, "realm must have https:// plus host");
        __CPROVER_assert(realm[0] == 'h' && realm[1] == 't' && realm[2] == 't' && realm[3] == 'p' &&
                         realm[4] == 's' && realm[5] == ':' && realm[6] == '/' && realm[7] == '/',
                         "realm strictly https://");
        __CPROVER_assert(realm[8] != '/' && realm[8] != ':' && realm[8] != '@', "non-empty valid realm host");
        for (int64_t i = 0; i < rlen; i++) {
            __CPROVER_assert(realm[i] > 32u && realm[i] < 127u && realm[i] != '?' &&
                             realm[i] != '#' && realm[i] != '"' && realm[i] != '\'' && realm[i] != '\\',
                             "realm has no query/fragment/quote/control injection");
        }
    }
    const uint8_t http_r[] = "http://a.io/t";
    __CPROVER_assert(!krun_oci_validate_bearer_realm_url((void *)http_r, 13), "http:// downgrade rejected");

    uint8_t param[8];
    __CPROVER_havoc_object(param);
    int64_t plen = (int64_t)(nondet_u8() % 9u);
    bool pok = krun_oci_validate_bearer_param(param, plen);
    if (pok) {
        for (int64_t i = 0; i < plen; i++) {
            __CPROVER_assert(param[i] > 32u && param[i] < 127u && param[i] != '&' &&
                             param[i] != '#' && param[i] != '"' && param[i] != '\'' && param[i] != '\\',
                             "param has no query-split/injection bytes");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(dok);
    __CPROVER_cover(!dok && dlen == 71 && mut_i >= 7u && mut_v == '/');
    __CPROVER_cover(rok && rlen >= 10);
    __CPROVER_cover(!rok && rlen >= 9);
    __CPROVER_cover(pok && plen >= 3);
    __CPROVER_cover(!pok && plen >= 1);
#endif
}

/* 22. Lifecycle timeout policy, saturating process-group RSS accounting,
   single-shot OOM trigger, and fate-sharing reaper table invariants. */
void proof_lifecycle_invariants(void) {
    /* (a) Timeout policy: <0 Invalid, ==0 Unbounded, >0 Bounded in [100, 259290000] */
    int64_t req_ms = nondet_i64();
    int64_t out_ms = -1;
    krun_lifecycle_TimeoutKind tk = krun_lifecycle_classify_timeout_ms(req_ms, &out_ms);
    if (req_ms < 0) {
        __CPROVER_assert(tk.tag == 0 && out_ms == 0, "negative timeout rejected fail-closed");
    } else if (req_ms == 0) {
        __CPROVER_assert(tk.tag == 1 && out_ms == 0, "zero timeout is truly unbounded");
    } else {
        __CPROVER_assert(tk.tag == 2 && out_ms >= 100 && out_ms <= 259290000,
                         "positive timeout clamped to valid bounded interval");
    }

    /* (b) Saturating process-group RSS addition: never negative, never wraps */
    int64_t total = nondet_i64();
    int64_t member = nondet_i64();
    int64_t sum = krun_lifecycle_saturating_add_rss(total, member);
    int64_t base = total < 0 ? 0 : total;
    __CPROVER_assert(sum >= base && sum >= 0, "saturating RSS sum is monotonic and non-negative");
    if (member > 0 && base <= INT64_MAX - member) {
        __CPROVER_assert(sum == base + member, "exact RSS sum when within int64 range");
    }
    if (member > 0 && base > INT64_MAX - member) {
        __CPROVER_assert(sum == INT64_MAX, "RSS sum saturates cleanly at INT64_MAX");
    }

    /* (c) Single-shot OOM trigger */
    int64_t lim = nondet_i64();
    int64_t rss = nondet_i64();
    uint8_t already = nondet_u8() & 1u;
    uint8_t kill_now = krun_lifecycle_should_oom_kill(lim, rss, already);
    __CPROVER_assert(kill_now == (!already && lim > 0 && rss > lim),
                     "OOM kill fires iff not already killed, positive limit, and rss > limit");

    /* (d) Fate-sharing reaper table invariants: never accepts PID <= 1, unique, clean removal */
    krun_lifecycle_ReaperState st;
    st.count_g = 0;
    for (int i = 0; i < 4; i++) st.groups_g.e[i] = 0;

    int32_t p1 = nondet_i32();
    int32_t p2 = nondet_i32();
    uint8_t add1 = krun_lifecycle_reaper_add(&st, p1);
    if (p1 <= 1) {
        __CPROVER_assert(!add1 && st.count_g == 0, "reaper never tracks PID <= 1 (init/self)");
    } else {
        __CPROVER_assert(add1 && st.count_g == 1 && krun_lifecycle_reaper_contains(&st, p1),
                         "valid pgid registered exactly once");
        /* Duplicate add must be idempotent */
        uint8_t dup = krun_lifecycle_reaper_add(&st, p1);
        __CPROVER_assert(dup && st.count_g == 1, "duplicate pgid add does not inflate count");
        uint8_t add2 = krun_lifecycle_reaper_add(&st, p2);
        if (p2 > 1 && p2 != p1) {
            __CPROVER_assert(add2 && st.count_g == 2 && krun_lifecycle_reaper_contains(&st, p2),
                             "second distinct pgid tracked");
        }
        /* Removing p1 must unregister it cleanly so reused PIDs cannot be signalled */
        uint8_t rem1 = krun_lifecycle_reaper_remove(&st, p1);
        __CPROVER_assert(rem1 && !krun_lifecycle_reaper_contains(&st, p1),
                         "removed pgid no longer present in reaper table");
        if (p2 > 1 && p2 != p1) {
            __CPROVER_assert(st.count_g == 1 && krun_lifecycle_reaper_contains(&st, p2),
                             "removing p1 preserves sibling pgid p2");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(tk.tag == 0);
    __CPROVER_cover(tk.tag == 1);
    __CPROVER_cover(tk.tag == 2 && req_ms < 100);
    __CPROVER_cover(tk.tag == 2 && req_ms > 259290000);
    __CPROVER_cover(member > 0 && base > INT64_MAX - member);
    __CPROVER_cover(kill_now != 0);
    __CPROVER_cover(p1 <= 1);
    __CPROVER_cover(p1 > 1 && p2 > 1 && p2 != p1);
#endif
}

/* 23. Dynamic egress domain / IPv4 pin grant validator (fail-closed against
   wildcards, control bytes, private CIDRs, loopback, and 198.18.0.0/15 Fake-IP). */
void proof_dynamic_egress_grant(void) {
    /* (a) General symbolic rule up to 14 bytes (covers host, a.b=1.1.1.1, wildcards, control chars) */
    uint8_t rule[14];
    for (int i = 0; i < 14; i++) rule[i] = nondet_u8();
    uint8_t rlen = nondet_u8();
    __CPROVER_assume(rlen <= 14u);
    uint8_t blk = nondet_u8() & 1u;
    uint8_t ok = krun_net_policy_validate_egress_grant_rule(rule, (int64_t)rlen, blk);
    if (ok) {
        __CPROVER_assert(rlen >= 3u, "accepted rule must have at least two labels");
        for (int i = 0; i < 14; i++) {
            if ((uint8_t)i < rlen) {
                uint8_t c = rule[i];
                __CPROVER_assert(c > 32u && c < 127u && c != '*' && c != ',' && c != '/' && c != '\\',
                                 "accepted rule contains no wildcards, separators, or control bytes");
            }
        }
    }

    /* (b) Symbolic private/reserved IPv4 pin must ALWAYS be rejected under block_private=true */
    uint8_t pin_rule[16];
    /* "a.b=" + dotted private/reserved IPv4 */
    pin_rule[0] = 'a'; pin_rule[1] = '.'; pin_rule[2] = 'b'; pin_rule[3] = '=';
    uint8_t kind = nondet_u8();
    __CPROVER_assume(kind < 4u);
    int64_t plen = 0;
    if (kind == 0u) {
        /* 198.18.0.5 (RFC 2544 / proxy Fake-IP) */
        const char *s = "198.18.0.5";
        for (int i = 0; i < 10; i++) pin_rule[4 + i] = (uint8_t)s[i];
        plen = 14;
    } else if (kind == 1u) {
        /* 127.0.0.1 (loopback) */
        const char *s = "127.0.0.1";
        for (int i = 0; i < 9; i++) pin_rule[4 + i] = (uint8_t)s[i];
        plen = 13;
    } else if (kind == 2u) {
        /* 10.0.0.1 (RFC 1918) */
        const char *s = "10.0.0.1";
        for (int i = 0; i < 8; i++) pin_rule[4 + i] = (uint8_t)s[i];
        plen = 12;
    } else {
        /* 1.1.1.1 (valid public IPv4) */
        const char *s = "1.1.1.1";
        for (int i = 0; i < 7; i++) pin_rule[4 + i] = (uint8_t)s[i];
        plen = 11;
    }
    uint8_t pin_ok = krun_net_policy_validate_egress_grant_rule(pin_rule, plen, 1);
    if (kind < 3u) {
        __CPROVER_assert(!pin_ok, "private/loopback/Fake-IP pin rejected under block_private");
    } else {
        __CPROVER_assert(pin_ok, "public IPv4 pin accepted");
    }

#ifdef WITNESSES
    __CPROVER_cover(ok && rlen >= 3u);
    __CPROVER_cover(!ok && rlen >= 1u);
    __CPROVER_cover(kind == 0u && !pin_ok);
    __CPROVER_cover(kind == 3u && pin_ok);
#endif
}

/* 24. High-density capacity admission, CRI Exec/Attach stream flags,
   live UpdateContainerResources bounds, and /etc/hosts entry validation. */
void proof_cri_capacity_and_resources(void) {
    /* (a) Capacity slot admission never oversubscribes tier limit or hard cap */
    int64_t active = nondet_i64();
    int64_t tier_lim = nondet_i64();
    int64_t hard_cap = nondet_i64();
    uint8_t admitted = krun_cri_can_admit_slot(active, tier_lim, hard_cap);
    if (admitted) {
        __CPROVER_assert(active >= 0 && tier_lim > 0 && hard_cap > 0, "positive bounds");
        __CPROVER_assert(active < tier_lim && active < hard_cap, "never exceeds tier or hard cap");
    }
    if (active >= hard_cap && hard_cap > 0) {
        __CPROVER_assert(!admitted, "saturated hard cap fails closed");
    }

    /* (b) CRI Exec/Attach stream flags: tty+stderr forbidden, >=1 stream required */
    uint8_t tty = nondet_u8() & 1u;
    uint8_t sin = nondet_u8() & 1u;
    uint8_t sout = nondet_u8() & 1u;
    uint8_t serr = nondet_u8() & 1u;
    uint8_t fl_ok = krun_cri_validate_exec_stream_flags(tty, sin, sout, serr);
    if (tty && serr) {
        __CPROVER_assert(!fl_ok, "tty + stderr must fail closed");
    }
    if (!sin && !sout && !serr) {
        __CPROVER_assert(!fl_ok, "zero active streams must fail closed");
    }

    /* (c) Live UpdateContainerResources enforces 4 MiB..1 TiB memory and <= 65536 PIDs */
    int64_t mem = nondet_i64();
    int64_t quota = nondet_i64();
    int64_t period = nondet_i64();
    int64_t pids = nondet_i64();
    uint8_t r_ok = krun_cri_validate_resource_update(mem, quota, period, pids);
    if (r_ok) {
        __CPROVER_assert(mem == 0 || (mem >= 4194304LL && mem <= 1099511627776LL), "mem bounded");
        __CPROVER_assert(pids >= 0 && pids <= 65536LL, "pids bounded");
    }

#ifdef WITNESSES
    __CPROVER_cover(admitted);
    __CPROVER_cover(!admitted && active >= hard_cap && hard_cap > 0);
    __CPROVER_cover(fl_ok && tty);
    __CPROVER_cover(!fl_ok && tty && serr);
    __CPROVER_cover(r_ok && mem >= 4194304LL);
    __CPROVER_cover(!r_ok && mem > 1099511627776LL);
#endif
}

/* 25. Sandbox Snapshot lifecycle, Golden Snapshot immutability, fork cap, and path safety proof. */
void proof_sandbox_snapshot_domain(void) {
    /* (a) Golden snapshot immutability & fork admission bounds */
    krun_snapshot_SnapshotMeta meta;
    uint8_t ktag = nondet_u8() & 1u;
    meta.kind_g.tag = ktag;
    meta.sealed_g = nondet_u8() & 1u;
    meta.fork_count_g = nondet_u32();
    meta.mem_released_g = nondet_u8() & 1u;
    uint8_t can_mut = krun_snapshot_can_mutate_snapshot(&meta);
    if (meta.kind_g.tag == 1 && meta.sealed_g) {
        __CPROVER_assert(!can_mut, "sealed golden snapshot is strictly immutable");
    }
    uint32_t max_forks = nondet_u32();
    uint8_t can_fk = krun_snapshot_can_fork_snapshot(&meta, max_forks);
    if (can_fk) {
        __CPROVER_assert(meta.sealed_g && max_forks >= 1u && max_forks <= 256u && meta.fork_count_g < max_forks,
                         "fork only from sealed snapshot within deterministic cap");
    }

    /* (b) CRI CheckpointContainer rejects non-running or active external socket fail-closed */
    int32_t cstate = nondet_i32();
    uint8_t ext_sock = nondet_u8() & 1u;
    uint8_t can_ck = krun_snapshot_can_checkpoint_container(cstate, ext_sock);
    __CPROVER_assert(can_ck == (cstate == 1 && !ext_sock), "checkpoint requires RUNNING and zero external sockets");

    /* (c) Snapshot path safety: absolute, no '..', no '//', no NUL/backslash */
    uint8_t sp[8];
    __CPROVER_havoc_object(sp);
    int64_t slen = (int64_t)(nondet_u8() % 9u);
    uint8_t pok = krun_snapshot_is_valid_snapshot_path(sp, slen);
    if (pok) {
        __CPROVER_assert(slen >= 2 && sp[0] == '/', "snapshot path absolute");
        for (int64_t i = 0; i < slen; i++) {
            __CPROVER_assert(sp[i] >= 0x20u && sp[i] != 0x7fu && sp[i] != '\\', "clean snapshot path bytes");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(!can_mut && meta.kind_g.tag == 1 && meta.sealed_g);
    __CPROVER_cover(can_fk);
    __CPROVER_cover(!can_ck && ext_sock);
    __CPROVER_cover(pok && slen >= 4);
    __CPROVER_cover(!pok && slen >= 2 && sp[0] == '/');
#endif
}

/* 27. Warm-worker burst queue & async reaper slot selection bounds proof. */
void proof_warm_queue_and_reaper_bounds(void) {
    uint32_t alive = nondet_u32();
    uint32_t busy = nondet_u32();
    uint32_t hs = nondet_u32();
    int64_t limit = (int64_t)(nondet_u8() % 10u); /* 0..9 */
    int64_t eff = (limit <= 0) ? 4 : limit;
    int64_t slot = krun_lifecycle_warm_queue_pick_slot(alive, busy, hs, limit);
    if (slot >= 0) {
        __CPROVER_assert(slot < eff && slot < 32, "picked worker slot strictly within [0, eff)");
        uint32_t bit = 1u << (uint32_t)slot;
        if ((alive & bit) != 0u) {
            __CPROVER_assert((busy & bit) == 0u && (hs & bit) == 0u,
                             "alive picked worker must be neither busy nor handshaking");
        }
    } else {
        __CPROVER_assert(slot == -1, "no-slot sentinel is -1");
        uint32_t mask = (1u << (uint32_t)eff) - 1u;
        __CPROVER_assert((alive & mask) == mask, "all slots alive when returning -1");
        __CPROVER_assert((((busy | hs) & mask) == mask), "all slots busy or handshaking when returning -1");
    }

    uint32_t used = nondet_u32();
    int64_t cap = (int64_t)(nondet_u8() % 9u); /* 0..8 */
    int64_t rslot = krun_lifecycle_reaper_pick_slot(used, cap);
    if (rslot >= 0) {
        __CPROVER_assert(rslot < cap && rslot < 32, "reaper slot within [0, cap)");
        __CPROVER_assert((used & (1u << (uint32_t)rslot)) == 0u, "reaper slot strictly free");
    } else {
        __CPROVER_assert(rslot == -1, "reaper full sentinel is -1");
        if (cap > 0) {
            uint32_t rmask = (1u << (uint32_t)cap) - 1u;
            __CPROVER_assert((used & rmask) == rmask, "reaper returns -1 only when all cap slots used");
        }
    }

#ifdef WITNESSES
    __CPROVER_cover(slot >= 0 && (alive & (1u << (uint32_t)slot)) != 0u);
    __CPROVER_cover(slot >= 0 && (alive & (1u << (uint32_t)slot)) == 0u);
    __CPROVER_cover(slot == -1);
    __CPROVER_cover(rslot >= 0);
    __CPROVER_cover(rslot == -1 && cap > 0);
#endif
}
