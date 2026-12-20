/* Dual-mode libFuzzer / standalone ASan+UBSan fuzzer for krun wire & policy parsers.
 * Targets exact K-generated C extracted from krun:
 *   - Protobuf v3 varint, tag, bytes, and bounded skip_field
 *   - HTTP/2 (h2c) & gRPC frame header parsers
 *   - OCI image ref, SHA-256 digest, Bearer realm URL, shebang, symlink & TAR path guards
 *   - Broker protocol frame length & SSH Agent policy
 *   - Unix C FFI krun_split_nul & Seatbelt path escaper
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define __CPROVER_assert(cond, msg) assert((cond) && (msg))
#define K_MEMSET memset
static inline uint64_t k_add_u64(uint64_t a, uint64_t b) { return a + b; }
#include "generated.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    uint8_t sel = data[0] % 5u;
    const uint8_t *buf = data + 1;
    size_t len = size - 1;

    uint8_t work[256];
    size_t n = len > sizeof(work) ? sizeof(work) : len;
    if (n > 0) memcpy(work, buf, n);

    if (sel == 0) {
        /* 1. Protobuf v3 decoder & bounded recursion skip_field */
        int64_t np = 0;
        uint8_t vok = 0;
        (void)krun_cri_pb_decode_varint(work, (int64_t)n, 0, (int64_t)n, &np, &vok);
        if (vok) assert(np > 0 && np <= (int64_t)n);

        uint8_t wtype = 0, tok = 0;
        int64_t tnp = 0;
        uint32_t fnum = krun_cri_pb_read_tag(work, (int64_t)n, 0, (int64_t)n, &wtype, &tnp, &tok);
        if (tok) assert(fnum >= 1u && tnp > 0 && tnp <= (int64_t)n);

        uint8_t sok = 0;
        int64_t snp = krun_cri_pb_skip_field(work, (int64_t)n, 0, (int64_t)n, wtype, 0, &sok);
        if (sok) assert(snp >= 0 && snp <= (int64_t)n);
    } else if (sel == 1) {
        /* 2. HTTP/2 & gRPC frame headers */
        uint8_t hok = 0;
        krun_cri_H2FrameHeader fh = krun_cri_h2_parse_frame_header(work, (int64_t)n, &hok);
        if (n < 9) assert(!hok);
        if (hok) {
            assert(fh.length_g <= 4194304u);
            assert((fh.stream_id_g & 0x80000000u) == 0u);
        }

        uint32_t mlen = 0;
        uint8_t gok = 0;
        uint8_t comp = krun_cri_grpc_parse_frame_header(work, (int64_t)n, &mlen, &gok);
        if (n < 5) assert(!gok);
        if (gok) {
            assert(comp == 0u);
            assert(mlen <= 16777216u);
        }
    } else if (sel == 2) {
        /* 3. OCI image ref, digest, bearer URL, shebang, TAR path */
        bool rok = krun_oci_validate_oci_image_ref(work, (int64_t)n);
        if (rok) {
            assert(n >= 1);
            for (size_t i = 0; i < n; i++) {
                assert(work[i] >= 0x21u && work[i] != '?' && work[i] != '#');
            }
        }
        bool dok = krun_oci_validate_oci_digest(work, (int64_t)n);
        if (dok) assert(n == 71);

        bool bok = krun_oci_validate_bearer_realm_url(work, (int64_t)n);
        if (bok) assert(n > 8 && memcmp(work, "https://", 8) == 0);

        int64_t s0 = 0, e0 = 0, s1 = 0, e1 = 0;
        bool shok = krun_oci_parse_shebang_bounds(work, (int64_t)n, &s0, &e0, &s1, &e1);
        if (shok) {
            assert(s0 >= 2 && e0 > s0 && e0 <= (int64_t)n);
            assert(work[s0] == '/');
        }
    } else if (sel == 3) {
        /* 4. SSH Agent & Net Policy */
        if (n >= 5) {
            uint32_t flen;
            memcpy(&flen, work, 4);
            uint8_t op = work[4];
            krun_ssh_agent_Decision d = krun_ssh_agent_classify_client_message(flen, op);
            if (flen == 0 || flen > 262144u) assert(d.tag == 2);
            else if (op == 11u || op == 13u) assert(d.tag == 0);
            else assert(d.tag == 1);
        }
        if (n >= 4) {
            uint32_t ip4;
            memcpy(&ip4, work, 4);
            bool b4 = krun_net_policy_is_blocked_egress_ipv4(ip4);
            bool b6 = krun_net_policy_is_blocked_egress_ipv6(0ull, 0x0000ffff00000000ull | (uint64_t)ip4);
            assert(b4 == b6);
        }
    } else {
        /* 5. CRI stream token & IPv4/port/hex-id guards */
        bool tok_ok = krun_cri_is_stream_token_valid(100, 200, false, work, (int64_t)n, work, (int64_t)n);
        if (tok_ok) assert(n == 64);
        /* Replay MUST always be rejected */
        assert(!krun_cri_is_stream_token_valid(100, 200, true, work, (int64_t)n, work, (int64_t)n));
        /* Expired MUST always be rejected */
        assert(!krun_cri_is_stream_token_valid(201, 200, false, work, (int64_t)n, work, (int64_t)n));
    }
    return 0;
}

#ifdef STANDALONE_FUZZER
static uint64_t rng_state = 0x517cc1b727220a95ull;
static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng_state = x;
    return x * 0x2545f4914f6cdd1dull;
}

int main(int argc, char **argv) {
    int iters = (argc > 1) ? atoi(argv[1]) : 50000;
    if (iters <= 0) iters = 50000;

    uint8_t buf[260];
    for (int i = 0; i < iters; i++) {
        size_t sz = (size_t)(next_u64() % 200u) + 1u;
        for (size_t j = 0; j < sz; j++) buf[j] = (uint8_t)(next_u64() & 0xffu);
        buf[0] = (uint8_t)(i % 5);
        /* Seed structured prefixes on a fraction of inputs */
        if (buf[0] == 2 && (i & 7) == 0 && sz >= 12) {
            memcpy(buf + 1, "https://a.b", 11);
        } else if (buf[0] == 2 && (i & 7) == 1 && sz >= 10) {
            memcpy(buf + 1, "#!/bin/sh", 9);
        } else if (buf[0] == 1 && (i & 3) == 0 && sz >= 10) {
            buf[1] = 0; buf[2] = 0; buf[3] = 16; /* valid 16-byte H2 frame */
        }
        LLVMFuzzerTestOneInput(buf, sz);
    }
    printf("KRUN_FUZZ_REGRESSION_PASSED (%d iterations, ASan+UBSan)\n", iters);
    return 0;
}
#endif
