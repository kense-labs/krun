#!/usr/bin/env bash
# Run from the krun checkout. Use the same entry points and linker flags as
# local cross builds. Native Windows GNU Make needs an explicit POSIX shell.
set -euo pipefail
K=${1:?expected a path to the K compiler}
knix=${2:-../knix}
"$K" --version
make K="$K" SHELL=bash deps
(cd "$knix" && "$K" install --locked)
make -C "$knix" K="$K" ZIG=zig SHELL=bash windows-x64
make K="$K" ZIG=zig SHELL=bash domain-check windows-x64
