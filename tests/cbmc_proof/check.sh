#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
K=${K:-$(command -v k 2>/dev/null || echo "$HOME/.local/bin/k")}
if [ -z "${CBMC:-}" ]; then
    if command -v cbmc >/dev/null 2>&1; then CBMC=cbmc
    else CBMC=$(ls -1 "$HOME"/.kani/*/bin/cbmc 2>/dev/null | tail -1 || true); fi
fi
SOLVER_ARGS=""
if "$CBMC" --help 2>&1 | grep -q "cadical"; then
    SOLVER_ARGS="--sat-solver cadical"
fi
out=${KRUN_CBMC_OUT:-build/cbmc-proof}
export KRUN_CBMC_OUT="$out"
mkdir -p "$out"
"$K" --offline --locked --project-test -o "$out/domain.c" --standalone --debug domain_check.k
python3 tests/cbmc_proof/extract.py "$out/domain.c" > "$out/generated.h"

verify() {
    name=$1
    uw=$2
    log="$out/$name.log"
    if ! "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out" --function "$name" \
            $SOLVER_ARGS --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions --unsigned-overflow-check > "$log" 2>&1; then
        tail -30 "$log"
        exit 1
    fi
    grep -q 'VERIFICATION SUCCESSFUL' "$log"
    echo "krun-cbmc/$name $(grep 'failed (' "$log" | tail -1)"
    clog="$out/$name.cover.log"
    if ! "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out" --function "$name" \
            $SOLVER_ARGS --drop-unused-functions --unwind "$uw" \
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
verify proof_cri_fsm 4
verify proof_cri_protobuf 16
verify proof_cri_http2_grpc 4
verify proof_cri_guards_ipam 20
verify proof_cri_peer_acl 4
verify proof_cri_log_rotation 4
verify proof_cri_stream_token 68
verify proof_cri_singleflight_gc 4
verify proof_cri_port_proto_and_cni 16
verify proof_cross_platform_boundaries 18
verify proof_oci_shebang 20
verify proof_domain_hardening_guards 16
verify proof_oci_digest_and_bearer 76
verify proof_lifecycle_invariants 8
verify proof_dynamic_egress_grant 18
verify proof_cri_capacity_and_resources 4
verify proof_sandbox_snapshot_domain 12
verify proof_warm_queue_and_reaper_bounds 11

# Planted mutant checks (all 7 MUST fail with counterexample!)
python3 -c '
import os, pathlib, re
out = pathlib.Path(os.environ["KRUN_CBMC_OUT"])
h = (out / "generated.h").read_text()

def emit(name, txt):
    assert txt != h, f"mutant {name} did not mutate generated.h!"
    p = out / name / "generated.h"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(txt)

emit("m1", re.sub(r"== \(k_u32\)\(10\)", "== (k_u32)(255)", h, count=1))
m2 = h.replace("((uint8_t)(opcode_g)) == (uint8_t)(13)))) goto", "((uint8_t)(opcode_g)) == (uint8_t)(13)) || ((uint8_t)(opcode_g) == (uint8_t)(17)))) goto", 1)
if m2 == h:
    m2 = re.sub(r"((?:opcode_g\)+)\s*==\s*\((?:k_u8|uint8_t)\)\(13\)\)", r"\1 || (opcode_g == (uint8_t)(17))", h, count=1)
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
# m9: weaken CRI RemovePodSandbox guard so non-cascade remove succeeds with live_containers > 0
emit("m9", h.replace("if (cascade_g) goto L12;", "if (1) goto L12;", 1))
# m10: allow protobuf field_num == 0 in pb_read_tag
emit("m10", h.replace("((k_u32)(fnum_g)) == (k_u32)(0)", "((k_u32)(fnum_g)) == (k_u32)(999)", 1))
# m11: allow compressed gRPC frames (comp != 0) in grpc_parse_frame_header
emit("m11", h.replace("((uint8_t)(comp_g)) == (uint8_t)(0)", "((uint8_t)(comp_g)) == (uint8_t)(comp_g)", 1))
# m12: allow container_port == 0 in validate_port_mapping
emit("m12", h.replace("((k_i32)(container_port_g)) < (k_i32)(1)", "((k_i32)(container_port_g)) < (k_i32)(0)", 1))
# m13: weaken is_peer_authorized to permit negative peer_uid (-1)
emit("m13", h.replace("((k_i32)(peer_uid_g)) < (k_i32)(0)", "((k_i32)(peer_uid_g)) < (k_i32)(-100)", 1))
# m14: weaken log_rotation_should_rotate so an overflowing write returns false
emit("m14", h.replace("((k_i64)(add_bytes_g)) > (k_i64)(k_sub_i64", "((k_i64)(add_bytes_g)) > (k_i64)(1 + k_sub_i64", 1))
# m15: weaken is_stream_token_valid to ignore already_used replay guard
emit("m15", h.replace("if (already_used_g) {", "if (0) {", 1))
# m16: weaken can_gc_image to ignore pull_in_flight guard
emit("m16", h.replace("if (pull_in_flight_g) goto", "if (0) goto", 1))
# m17: weaken validate_port_proto_mapping to allow invalid protocol 2
emit("m17", h.replace("((k_i32)(proto_g)) == (k_i32)(1)", "((k_i32)(proto_g)) == (k_i32)(2)", 1))
# m18: weaken parse_registry_host_port upper bound (65535 -> 70000) so out-of-range ports slip through
emit("m18", h.replace("(p_g)) > (k_i32)(65535)", "(p_g)) > (k_i32)(70000)", 1).replace("(p_g)) <= (k_i32)(65535)", "(p_g)) <= (k_i32)(70000)", 1))
# m19: weaken parse_shebang_bounds to skip ".." traversal rejection
emit("m19", re.sub(r"(k_sub_i64\(\(k_i64\)\(se_g\), seg_g,[^)]+\)\)\)) == \(k_i64\)\(2\)", r"\1 == (k_i64)(99)", h, count=1))
# m20: weaken is_safe_block_guest_path to skip single-dot (46) rejection
emit("m20", re.sub(r"(static uint8_t krun_sci_env_is_safe_block_guest_path_g\d+\([^)]*\)\s*\{.*?)== \(uint8_t\)\(46\)", r"\1== (uint8_t)(0)", h, count=1, flags=re.S))
# m21: weaken validate_oci_digest length check (71 -> 70)
emit("m21", h.replace("(digest_g.len))) == (k_i64)(71)", "(digest_g.len))) == (k_i64)(70)", 1))
# m22: weaken validate_bearer_realm_url https 's' check (115 -> allow 'p')
emit("m22", re.sub(r"(static uint8_t krun_oci_validate_bearer_realm_url_g\d+\([^)]*\)\s*\{.*?)== \(uint8_t\)\(115\)", r"\1!= (uint8_t)(0)", h, count=1, flags=re.S))
# m23: break classify_timeout_ms zero-is-unbounded rule (== 0 -> == -99)
emit("m23", h.replace("((k_i64)(requested_ms_g)) == (k_i64)(0)", "((k_i64)(requested_ms_g)) == (k_i64)(-99)", 1))
# m24: weaken reaper_add pgid <= 1 guard to allow PID 1 (launchd/init)
emit("m24", h.replace("((k_i32)(pgid_g)) <= (k_i32)(1)", "((k_i32)(pgid_g)) <= (k_i32)(0)", 1))
# m25: bypass block_private IPv4 check on pinned egress rules in validate_egress_grant_rule
emit("m25", re.sub(r"(static uint8_t krun_net_policy_validate_egress_grant_rule_g\d+\([^)]*\)\s*\{.*?)if \(!\(block_private_g\)\) goto", r"\1if (1) goto", h, count=1, flags=re.S))
# m26: weaken can_admit_slot strict bound (< eff_g -> <= eff_g) allowing hard-cap oversubscription
emit("m26", h.replace("((k_i64)(active_g)) < (k_i64)(eff_g)", "((k_i64)(active_g)) <= (k_i64)(eff_g)", 1))
# m27: weaken validate_exec_stream_flags tty+stderr rejection
emit("m27", re.sub(r"(static uint8_t krun_cri_validate_exec_stream_flags_g\d+\([^)]*\)\s*\{.*?)if \(!\(tty_g\)\) goto", r"\1if (1) goto", h, count=1, flags=re.S))
# m28: weaken Golden Snapshot immutability (can_mutate_snapshot ignores sealed_g)
emit("m28", re.sub(r"(static uint8_t krun_snapshot_can_mutate_snapshot_g\d+\([^)]*\)\s*\{.*?)if \(!\(\(\*meta_g\)\.sealed_g\)\) goto", r"\1if (1) goto", h, count=1, flags=re.S))
# m29: weaken can_checkpoint_container to ignore has_active_external_socket
emit("m29", re.sub(r"(static uint8_t krun_snapshot_can_checkpoint_container_g\d+\([^)]*\)\s*\{.*?)if \(has_active_external_socket_g\)", r"\1if (0)", h, count=1, flags=re.S))
# m31: weaken warm_queue_pick_slot so a handshaking worker can be double-dispatched
emit("m31", re.sub(r"(static k_i64 krun_lifecycle_warm_queue_pick_slot_g\d+\([^)]*\)\s*\{.*?)hs_mask_g", r"\1 0u", h, count=1, flags=re.S))
'

for pair in \
    "m1:proof_net_policy:5" \
    "m2:proof_ssh_agent:20" \
    "m3:proof_enterprise_policy:20" \
    "m4:proof_elf64_header:4" \
    "m5:proof_handoff_and_ring:4" \
    "m6:proof_oci_runtime:24" \
    "m7:proof_sci_env:16" \
    "m8:proof_oci_runtime:24" \
    "m9:proof_cri_fsm:4" \
    "m10:proof_cri_protobuf:16" \
    "m11:proof_cri_http2_grpc:4" \
    "m12:proof_cri_guards_ipam:20" \
    "m13:proof_cri_peer_acl:4" \
    "m14:proof_cri_log_rotation:4" \
    "m15:proof_cri_stream_token:68" \
    "m16:proof_cri_singleflight_gc:4" \
    "m17:proof_cri_port_proto_and_cni:16" \
    "m18:proof_cross_platform_boundaries:18" \
    "m19:proof_oci_shebang:20" \
    "m20:proof_domain_hardening_guards:16" \
    "m21:proof_oci_digest_and_bearer:76" \
    "m22:proof_oci_digest_and_bearer:76" \
    "m23:proof_lifecycle_invariants:8" \
    "m24:proof_lifecycle_invariants:8" \
    "m25:proof_dynamic_egress_grant:18" \
    "m26:proof_cri_capacity_and_resources:4" \
    "m27:proof_cri_capacity_and_resources:4" \
    "m28:proof_sandbox_snapshot_domain:12" \
    "m29:proof_sandbox_snapshot_domain:12" \
    "m31:proof_warm_queue_and_reaper_bounds:11"; do
    mdir=${pair%%:*}; rest=${pair#*:}; fn=${rest%%:*}; uw=${rest#*:}
    if "$CBMC" tests/cbmc_proof/krun_proofs.c -I "$out/$mdir" --function "$fn" \
            $SOLVER_ARGS --drop-unused-functions --slice-formula \
            --unwind "$uw" --unwinding-assertions > "$out/$mdir.log" 2>&1; then
        echo "ERROR: mutant $mdir ($fn) NOT caught!" >&2
        exit 1
    fi
    grep -q 'VERIFICATION FAILED' "$out/$mdir.log"
    echo "krun-cbmc/mutant-$mdir ($fn): CAUGHT (VERIFICATION FAILED)"
done
echo "ALL_25_KRUN_DDD_CBMC_PROOFS_AND_29_MUTANTS_PASSED"

# Production binary C extraction CBMC verification (zero --debug drift against cmd/krun_vm.k)
"$K" --offline --locked --project-test -o "$out/prod_krun_vm.c" --standalone krun_vm.k
python3 tests/cbmc_proof/extract.py "$out/prod_krun_vm.c" > "$out/prod_generated.h"
"$CBMC" tests/cbmc_proof/prod_proofs.c -I "$out" --function proof_prod_krun_vm_security_guards \
    $SOLVER_ARGS --drop-unused-functions --slice-formula \
    --unwind 16 --unwinding-assertions --unsigned-overflow-check > "$out/prod_guards.log" 2>&1
grep -q 'VERIFICATION SUCCESSFUL' "$out/prod_guards.log"
echo "krun-cbmc/prod_krun_vm_security_guards $(grep 'failed (' "$out/prod_guards.log" | tail -1)"
"$CBMC" tests/cbmc_proof/prod_proofs.c -I "$out" --function proof_prod_krun_vm_security_guards \
    $SOLVER_ARGS --drop-unused-functions --unwind 16 -DWITNESSES --cover cover > "$out/prod_guards.cover.log" 2>&1
grep -q 'covered (100.0%)' "$out/prod_guards.cover.log"
echo "krun-cbmc/prod_krun_vm_security_guards $(grep 'covered (' "$out/prod_guards.cover.log" | tail -1)"
python3 -c '
import os, pathlib, re
out = pathlib.Path(os.environ["KRUN_CBMC_OUT"])
h = (out / "prod_generated.h").read_text()
m30 = re.sub(r"== \(k_u32\)\(10\)", "== (k_u32)(255)", h, count=1)
assert m30 != h, "prod mutant m30 did not match"
p = out / "m30/prod_generated.h"
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(m30)
'
if "$CBMC" tests/cbmc_proof/prod_proofs.c -I "$out/m30" --function proof_prod_krun_vm_security_guards \
        $SOLVER_ARGS --drop-unused-functions --slice-formula --unwind 16 --unwinding-assertions > "$out/m30.log" 2>&1; then
    echo "ERROR: prod mutant m30 NOT caught!" >&2
    exit 1
fi
grep -q 'VERIFICATION FAILED' "$out/m30.log"
echo "krun-cbmc/mutant-m30 (prod_krun_vm_security_guards): CAUGHT (VERIFICATION FAILED)"
echo "ALL_27_KRUN_CBMC_PROOFS_AND_31_MUTANTS_PASSED"

# C FFI layer (abi_gen.k) ASan + UBSan verification gate
"$K" run --offline --locked --project-test abi_gen.k > "$out/posix-abi.c"
cc -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -I "$out" \
    tests/cbmc_proof/abi_sanitizer_test.c -o "$out/abi_sanitizer_test"
"$out/abi_sanitizer_test"
