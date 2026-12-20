#include <stdint.h>
#include <stdbool.h>
#include "prod_generated.h"

uint8_t nondet_u8(void);
uint16_t nondet_u16(void);
uint32_t nondet_u32(void);
int64_t nondet_i64(void);
bool nondet_bool(void);

#ifdef WITNESSES
#define WITNESS(cond) __CPROVER_cover(cond)
#else
#define WITNESS(cond) ((void)0)
#endif

/* Verify production cmd/krun_vm.k C extraction (zero --debug drift) for core security guards. */
void proof_prod_krun_vm_security_guards(void) {
    /* 1. Production IPv4 SSRF / IMDS / RFC1918 egress block */
    uint32_t ip = nondet_u32();
    uint8_t blocked = krun_net_policy_is_blocked_egress_ipv4(ip);
    uint8_t o0 = (uint8_t)(ip >> 24);
    uint8_t o1 = (uint8_t)((ip >> 16) & 0xffu);
    if (o0 == 10u || o0 == 127u || o0 == 0u ||
        (o0 == 169u && o1 == 254u) ||
        (o0 == 172u && o1 >= 16u && o1 <= 31u) ||
        (o0 == 192u && o1 == 168u) ||
        (o0 == 100u && o1 >= 64u && o1 <= 127u)) {
        __CPROVER_assert(blocked == 1, "prod krun-vm blocks RFC1918/IMDS/loopback/CGNAT");
    }
    __CPROVER_assert(krun_net_policy_is_blocked_egress_ipv4(0x01010101u) == 0,
                     "prod krun-vm permits public 1.1.1.1");

    /* 2. Production preview port guard (blocks broker/proxy/control ports 4055..4058 & 0) */
    uint16_t port = nondet_u16();
    uint8_t pok = krun_net_policy_is_allowed_preview_port(port);
    if (port == 0u || (port >= 4055u && port <= 4058u)) {
        __CPROVER_assert(pok == 0, "prod krun-vm blocks reserved/zero preview ports");
    }

    /* 3. Production OCI container ID validator (no traversal, no slash, bounded) */
    uint8_t cid[12];
    for (int i = 0; i < 12; i++) cid[i] = nondet_u8();
    int64_t cid_len = nondet_i64();
    __CPROVER_assume(cid_len >= 0 && cid_len <= 12);
    uint8_t cok = krun_oci_validate_container_id(cid, cid_len);
    if (cid_len == 0) {
        __CPROVER_assert(cok == 0, "prod krun-vm rejects empty container id");
    }
    if (cok == 1) {
        for (int i = 0; i < 12; i++) {
            if (i < cid_len) {
                __CPROVER_assert(cid[i] != '/' && cid[i] != '\\' && cid[i] != 0,
                                 "prod krun-vm container id contains no path separator or NUL");
            }
        }
    }

    /* 4. Production SSH agent endpoint validator (Unix + Windows, rejects empty & bad prefix) */
    uint8_t ep[12];
    for (int i = 0; i < 12; i++) ep[i] = nondet_u8();
    int64_t ep_len = nondet_i64();
    __CPROVER_assume(ep_len >= 0 && ep_len <= 12);
    uint8_t eok = krun_ssh_agent_validate_endpoint(ep, ep_len, nondet_bool() ? 1 : 0);
    if (ep_len == 0) {
        __CPROVER_assert(eok == 0, "prod krun-vm rejects empty ssh endpoint");
    }

    WITNESS(blocked == 1);
    WITNESS(blocked == 0);
    WITNESS(pok == 1);
    WITNESS(cok == 1);
    WITNESS(eok == 1);
}
