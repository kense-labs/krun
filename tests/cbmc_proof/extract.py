#!/usr/bin/env python3
"""Extract Pure-K DDD domain security functions from K-generated C for CBMC."""
import re, sys
from pathlib import Path

src = Path(sys.argv[1]).read_text()

PREFIXES = (
    "krun_net_policy_",
    "krun_lifecycle_",
    "krun_ssh_agent_",
    "krun_policy_",
    "krun_protocol_",
    "krun_oci_",
    "krun_cri_",
    "krun_sci_env_",
    "krun_snapshot_",
)

print("#pragma once")
print("#include <stdint.h>")
print("#include <stdbool.h>")
print("#include <stddef.h>")
print("typedef uint8_t k_u8; typedef uint16_t k_u16; typedef uint32_t k_u32; typedef uint64_t k_u64;")
print("typedef int8_t k_i8; typedef int16_t k_i16; typedef int32_t k_i32; typedef int64_t k_i64;")
print("typedef uint8_t k_bool; typedef double k_f64; typedef float k_f32;")
print("typedef k_i32 *r_i32; typedef k_u32 *r_u32; typedef k_i64 *r_i64; typedef k_u64 *r_u64; typedef k_u8 *r_u8;")
print("typedef struct { void *data; int64_t len; } k_sl;")
print("typedef struct { uint8_t *data; int64_t len; } sl_u8;")
print("typedef struct { const uint8_t *data; int64_t len; } csl_u8;")
print("static inline int64_t k_idx_chk(int64_t i, int64_t n) { __CPROVER_assert(i >= 0 && i < n, \"bounds\"); return i; }")
print("#define K_IDX(i, n, ...) k_idx_chk((int64_t)(i), (int64_t)(n))")
print("#define K_UNREACHABLE(...) __CPROVER_assert(0, \"unreachable\")")
print("#define K_RANGE_U(v, hi, ...) (v)")
print("#define K_RANGE(v, lo, hi, ...) (v)")
print("#define K_E_SLICE 0")
print("#define k_abort(...) __CPROVER_assert(0, \"abort\")")
print("#define k_file0 0")
print("#define k_file1 0")
print("#define k_file2 0")
print("#define k_file3 0")
print("#define k_file4 0")
print("#define k_file5 0")
print("#define k_file6 0")
print("#define k_file7 0")
print("#define K_LIKELY(x) (x)")
print("#define K_UNLIKELY(x) (x)")
print("#define K_ALIGN1")
print("#define K_INLINE inline")
print("#define K_NOINLINE")
print("static inline int64_t k_add_i64_impl(int64_t a, int64_t b) { return a + b; }")
print("static inline int64_t k_sub_i64_impl(int64_t a, int64_t b) { return a - b; }")
print("static inline int64_t k_mul_i64_impl(int64_t a, int64_t b) { return a * b; }")
print("static inline int64_t k_div_i64_impl(int64_t a, int64_t b) { return a / b; }")
print("static inline int64_t k_mod_i64_impl(int64_t a, int64_t b) { return a % b; }")
print("static inline int64_t k_neg_i64_impl(int64_t a) { return -a; }")
print("static inline k_bool k_memeq(const void *a, const void *b, int64_t n) {")
print("    const uint8_t *pa = (const uint8_t *)a; const uint8_t *pb = (const uint8_t *)b;")
print("    for (int64_t i = 0; i < n; i++) if (pa[i] != pb[i]) return 0;")
print("    return 1;")
print("}")
print("static inline k_bool k_sl_eq(const void *a, int64_t alen, const void *b, int64_t blen, int64_t esz) {")
print("    if (alen != blen) return 0;")
print("    const uint8_t *pa = (const uint8_t *)a; const uint8_t *pb = (const uint8_t *)b;")
print("    int64_t tot = alen * esz;")
print("    for (int64_t i = 0; i < tot; i++) if (pa[i] != pb[i]) return 0;")
print("    return 1;")
print("}")
print("#define k_add_i64(a, b, ...) k_add_i64_impl((a), (b))")
print("#define k_sub_i64(a, b, ...) k_sub_i64_impl((a), (b))")
print("#define k_add_i32(a, b, ...) ((int32_t)((int32_t)(a) + (int32_t)(b)))")
print("#define k_sub_i32(a, b, ...) ((int32_t)((int32_t)(a) - (int32_t)(b)))")
print("#define k_mul_i32(a, b, ...) ((int32_t)((int32_t)(a) * (int32_t)(b)))")
print("#define k_add_u32(a, b, ...) ((uint32_t)((uint32_t)(a) + (uint32_t)(b)))")
print("#define k_sub_u32(a, b, ...) ((uint32_t)((uint32_t)(a) - (uint32_t)(b)))")
print("#define k_mul_u32(a, b, ...) ((uint32_t)((uint32_t)(a) * (uint32_t)(b)))")
print("#define k_add_u8(a, b, ...) ((uint8_t)((uint8_t)(a) + (uint8_t)(b)))")
print("#define k_sub_u8(a, b, ...) ((uint8_t)((uint8_t)(a) - (uint8_t)(b)))")
print("#define k_mul_i64(a, b, ...) k_mul_i64_impl((a), (b))")
print("#define k_div_i64(a, b, ...) k_div_i64_impl((a), (b))")
print("#define k_mod_i64(a, b, ...) k_mod_i64_impl((a), (b))")
print("#define k_neg_i64(a, ...) k_neg_i64_impl((a))")
print("#define k_shl_u64(a, b, ...) ((uint64_t)(a) << (b))")
print("#define k_shr_u64(a, b, ...) ((uint64_t)(a) >> (b))")
print("#define k_shl_u32(a, b, ...) ((uint32_t)(a) << (b))")
print("#define k_shr_u32(a, b, ...) ((uint32_t)(a) >> (b))")
print("#define k_shl_u16(a, b, ...) ((uint16_t)((uint16_t)(a) << (b)))")
print("#define k_shr_u16(a, b, ...) ((uint16_t)((uint16_t)(a) >> (b)))")
print("#define k_shl_u8(a, b, ...) ((uint8_t)((uint8_t)(a) << (b)))")
print("#define k_shr_u8(a, b, ...) ((uint8_t)((uint8_t)(a) >> (b)))")
print("#define k_shl_i64(a, b, ...) ((int64_t)(a) << (b))")
print("#define k_shr_i64(a, b, ...) ((int64_t)(a) >> (b))")
print("#define k_trap_oob(...) __CPROVER_assert(0, \"oob\")")
print("#define k_trap_overflow(...) __CPROVER_assert(0, \"overflow\")")
print("#define k_trap_div0(...) __CPROVER_assert(0, \"div0\")")

lines = src.splitlines()
i = 0
n = len(lines)
emitted_types = []
emitted_consts = []
emitted_protos = []
emitted_defs = []

EXCLUDED = (
    "krun_oci_store_",
    "krun_oci_runtime_",
    "krun_cri_store_",
    "krun_cri_stream_",
    "krun_cri_gateway_",
    "krun_cri_transport_",
    "krun_machine_",
    "krun_posix_",
    "k_rhdr",
    "k_vec_",
    "k_rref",
    "HpackDynTable",
)

def matches_any(text):
    return any(p in text for p in PREFIXES) and not any(x in text for x in EXCLUDED)

def is_clean(text):
    return not any(x in text for x in EXCLUDED)

while i < n:
    line = lines[i]
    if line.startswith("typedef struct ") or line.startswith("typedef enum") or line.startswith("enum {") or line.startswith("struct ") or (line.startswith("typedef ") and "*r_" in line and matches_any(line)):
        block = [line]
        if not line.rstrip().endswith(";"):
            i += 1
            while i < n:
                block.append(lines[i])
                if lines[i].startswith("}") and lines[i].rstrip().endswith(";"):
                    break
                i += 1
        btxt = "\n".join(block)
        if (matches_any(btxt) or re.search(r"k_tup_\d+", btxt) or re.match(r"^typedef struct \{ [^}]+ \} a\d+_[ui]\d+;$", btxt)) and is_clean(btxt):
            emitted_types.append(btxt)
    elif line.startswith("static const uint8_t k_str") or line.startswith("static const k_u8 k_str"):
        emitted_consts.append(line)
    elif line.startswith("static ") and "(" in line and line.rstrip().endswith(";"):
        if any(f" {p}" in line for p in PREFIXES) and is_clean(line):
            emitted_protos.append(line)
    elif line.startswith("static ") and "(" in line and line.rstrip().endswith("{"):
        if any(f" {p}" in line for p in PREFIXES) and is_clean(line):
            block = [line]
            depth = line.count("{") - line.count("}")
            i += 1
            while i < n and depth > 0:
                block.append(lines[i])
                depth += lines[i].count("{") - lines[i].count("}")
                i += 1
            btxt = "\n".join(block)
            if is_clean(btxt):
                emitted_defs.append(btxt)
            continue
    i += 1

for t in emitted_types:
    print(t)
for c in emitted_consts:
    print(c)
for p in emitted_protos:
    print(p)
for d in emitted_defs:
    print(d)

fn_re = re.compile(r"static\s+(?:(?:K_INLINE|K_NOINLINE)\s+)?\S+\s+((?:krun_net_policy|krun_lifecycle|krun_ssh_agent|krun_policy|krun_protocol|krun_oci|krun_cri|krun_sci_env|krun_snapshot)_[A-Za-z0-9_]+)\s*\(")
seen = set()
for d in emitted_defs:
    m = fn_re.search(d.splitlines()[0])
    if not m:
        continue
    mangled = m.group(1)
    clean = re.sub(r"_g\d+$", "", mangled)
    if clean != mangled and clean not in seen:
        seen.add(clean)
        print(f"#define {clean} {mangled}")

type_re = re.compile(r"(?:typedef\s+struct\s+|struct\s+)((?:krun_net_policy|krun_lifecycle|krun_ssh_agent|krun_policy|krun_protocol|krun_oci|krun_cri|krun_sci_env|krun_snapshot)_[A-Za-z0-9_]+)\b")
for t in emitted_types:
    m = type_re.search(t)
    if not m:
        continue
    mangled = m.group(1)
    clean = re.sub(r"_g\d+$", "", mangled)
    if clean != mangled and clean not in seen:
        seen.add(clean)
        print(f"typedef {mangled} {clean};")
