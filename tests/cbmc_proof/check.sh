#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
K=${K:-/Users/roylin/.local/bin/k}
if [ -z "${CBMC:-}" ]; then
    if command -v cbmc >/dev/null 2>&1; then CBMC=cbmc
    else CBMC=$(ls -1 "$HOME"/.kani/*/bin/cbmc 2>/dev/null | tail -1 || true); fi
fi
out=build/cbmc-proof
mkdir -p "$out"
"$K" -o "$out/domain.c" --standalone --debug tests/domain_contracts.k
python3 tests/cbmc_proof/extract.py "$out/domain.c" > "$out/generated.h"

verify() {
    name=$1
    uw=$2
    log="$out/$name.log"
    if ! "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "krun-cbmc/$name $(grep 'failed (' "$log" | tail -1)"
    clog="$out/$name.cover.log"
    if ! "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out" --function "$name" \
            --sat-solver cadical --drop-unused-functions --unwind "$uw" \
            -DWITNESSES --cover cover > "$clog" 2>&1 || ! grep -q 'covered (100.0%)' "$clog"; then
        tail -20 "$clog"
        exit 1
    fi
    echo "krun-cbmc/$name $(grep 'covered (' "$clog" | tail -1)"
}

verify proof_net_policy 5
verify proof_ssh_agent 20
verify proof_enterprise_policy 20
verify proof_protocol 20
verify proof_elf64_header 4
verify proof_handoff_and_ring 4
verify proof_oci_runtime 24
verify proof_sci_env 16

# Planted mutant checks (all 7 MUST fail with counterexample!)
python3 -c '
import pathlib, re
h = pathlib.Path("build/cbmc-proof/generated.h").read_text()

def emit(name, txt):
    assert txt != h, f"mutant {name} did not mutate generated.h!"
    p = pathlib.Path(f"build/cbmc-proof/{name}/generated.h")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(txt)

emit("m1", re.sub(r"== \(k_u32\)\(10\)", "== (k_u32)(255)", h, count=1))
m2 = h.replace("(uint8_t)(13)))) goto", "(uint8_t)(13)) || ((uint8_t)(opcode_g) == (uint8_t)(17)))) goto")
if m2 == h:
    m2 = re.sub(r"== \(k_u8\)\(13\)\)", "== (k_u8)(13)) || (opcode_g == (k_u8)(17))", h, count=1)
emit("m2", m2)
emit("m3", re.sub(r"DenyCpuCap_g_k;", "Allow_g_k;", h, count=1))
emit("m4", re.sub(r"== \(k_u32\)\(3\)", "== (k_u32)(99)", h, count=1))
emit("m5", re.sub(r"(\.tag = \w+)_Prepared_g_k;", r"\1_Idle_g_k;", h, count=1))
# m6: weaken OCI delete guard to allow unforced delete of Running container
m6 = re.sub(r"if \(!\(force_g\)\) goto", "if (!(1)) goto", h, count=1)
if m6 == h:
    m6 = re.sub(r"\(force_g\)", "(1)", h, count=1)
emit("m6", m6)
# m7: break Sci-Pack thread clamp upper bound (64 -> 128) inside clamp_compute_threads
emit("m7", re.sub(r"\(requested_g\)\) > \(k_i64\)\(64\)", "(requested_g)) > (k_i64)(128)", h, count=1))
# m8: allow query-string injection ("?") in OCI image ref validator
emit("m8", re.sub(r"== \(uint8_t\)\(63\)", "== (uint8_t)(0)", h, count=1))
'

for pair in \
    "m1:proof_net_policy:5" \
    "m2:proof_ssh_agent:20" \
    "m3:proof_enterprise_policy:20" \
    "m4:proof_elf64_header:4" \
    "m5:proof_handoff_and_ring:4" \
    "m6:proof_oci_runtime:24" \
    "m7:proof_sci_env:16" \
    "m8:proof_oci_runtime:24"; do
    mdir=${pair%%:*}; rest=${pair#*:}; fn=${rest%%:*}; uw=${rest#*:}
    if "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out/$mdir" --function "$fn" \
            --sat-solver cadical --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions > "$out/$mdir.log" 2>&1; then
        echo "ERROR: mutant $mdir ($fn) NOT caught!" >&2
        exit 1
    fi
    grep -q 'VERIFICATION FAILED' "$out/$mdir.log"
    echo "krun-cbmc/mutant-$mdir ($fn): CAUGHT (VERIFICATION FAILED)"
done
echo "ALL_8_KRUN_DDD_CBMC_PROOFS_AND_8_MUTANTS_PASSED"

# C FFI layer (abi_gen.k) ASan + UBSan verification gate
"$K" run src/infrastructure/abi_gen.k > "$out/posix-abi.c"
cc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -I "$out" \
    tests/cbmc_proof/abi_sanitizer_test.c -o "$out/abi_sanitizer_test"
"$out/abi_sanitizer_test"
