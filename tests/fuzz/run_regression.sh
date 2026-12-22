#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

K="${K:-$(command -v k 2>/dev/null || echo "$HOME/.local/bin/k")}"
CC="${CC:-cc}"
out="build/fuzz"
mkdir -p "$out"

"$K" --offline --locked --project-test -o "$out/domain.c" --standalone --debug domain_check.k
python3 tests/cbmc_proof/extract.py "$out/domain.c" > "$out/generated.h"

SAN_FLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all"

if [ "${LIBFUZZER:-0}" = "1" ]; then
    clang $SAN_FLAGS -fsanitize=fuzzer -I "$out" \
        tests/fuzz/fuzz_wire_and_policy.c -o "$out/fuzz_wire_and_policy"
    "$out/fuzz_wire_and_policy" "${@:--max_total_time=30}"
else
    "$CC" $SAN_FLAGS -DSTANDALONE_FUZZER -I "$out" \
        tests/fuzz/fuzz_wire_and_policy.c -o "$out/fuzz_wire_and_policy"
    "$out/fuzz_wire_and_policy" "${1:-50000}"
fi
