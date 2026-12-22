#!/usr/bin/env bash
# Full-binary ASan + UBSan gate for Pure-K krun, krun-vm, domain contracts, and C FFI ABI.
set -euo pipefail
cd "$(dirname "$0")/.."

K="${K:-$(command -v k 2>/dev/null || echo "$HOME/.local/bin/k")}"
CC="${CC:-cc}"
KNIX="${KNIX:-$(cd ../knix && pwd)/build/knix}"
out="build/san"
mkdir -p "$out"

SAN_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"
SAN_BIN_FLAGS="-O0 -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"

# 1. Domain contracts under ASan + UBSan
"$K" --offline --locked --project-test -o "$out/domain_contracts.c" --standalone --debug domain_check.k
"$CC" $SAN_BIN_FLAGS "$out/domain_contracts.c" -lm -o "$out/domain_contracts"
"$out/domain_contracts"
echo "krun-san/domain_contracts: ASan+UBSan PASS"

# 2. C FFI ABI shim under ASan + UBSan
"$K" run --offline --locked --project-test abi_gen.k > "$out/posix-abi.c"
"$CC" $SAN_FLAGS -I "$out" tests/cbmc_proof/abi_sanitizer_test.c -o "$out/abi_sanitizer_test"
"$out/abi_sanitizer_test"
echo "krun-san/abi_ffi: ASan+UBSan PASS"

# 3. Full krun and krun-vm binaries under ASan + UBSan
"$K" --offline --locked --project-test -o "$out/krun_vm.c" --standalone krun_vm.k
"$CC" $SAN_BIN_FLAGS -pthread "$out/krun_vm.c" "$out/posix-abi.c" -lm -o "$out/krun-vm"
"$K" --offline --locked --project-test -o "$out/krun.c" --standalone krun.k
"$CC" $SAN_BIN_FLAGS -pthread "$out/krun.c" "$out/posix-abi.c" -lm -o "$out/krun"

"$out/krun" version >/dev/null
"$out/krun" doctor >/dev/null
"$out/krun-vm" native-probe --diagnostics >/dev/null
if [ -x "$KNIX" ]; then
    python3 tests/security_escape_e2e.py --krun "$out/krun" --krun-vm "$out/krun-vm" --knix "$KNIX"
fi
echo "ALL_KRUN_ASAN_UBSAN_PASSED"
