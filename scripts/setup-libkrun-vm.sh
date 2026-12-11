#!/usr/bin/env bash
# Build a self-contained macOS/arm64 runtime from pinned upstream inputs.
# Pass `--minimal` (or set KRUN_MINIMAL_ROOTFS=1) to skip Docker python3/nodejs baking.
set -euo pipefail
MINIMAL_ROOTFS="${KRUN_MINIMAL_ROOTFS:-0}"
for arg in "$@"; do
  [[ "$arg" == "--minimal" ]] && MINIMAL_ROOTFS=1
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 ]] || { echo 'libkrun/HVF requires macOS Apple Silicon' >&2; exit 1; }
BUILD="${KRUN_NATIVE_BUILD_DIR:-$ROOT/target/native-build}"
OUT="$ROOT/target/native-runtime"
CARGO_BIN="${CARGO:-}"
if [[ -z "$CARGO_BIN" ]]; then
  if command -v cargo >/dev/null 2>&1; then
    CARGO_BIN="$(command -v cargo)"
  elif [[ -x "$HOME/.cargo/bin/cargo" ]]; then
    CARGO_BIN="$HOME/.cargo/bin/cargo"
  else
    echo 'FAIL: cargo not found (set CARGO=…)' >&2
    exit 1
  fi
fi
mkdir -p "$BUILD"

fetch() {
  local name="$1" digest="$2" url="$3"
  if [[ ! -f "$BUILD/$name" ]]; then
    curl -fsSL --retry 2 "$url" -o "$BUILD/$name.partial"
    mv "$BUILD/$name.partial" "$BUILD/$name"
  fi
  printf '%s  %s\n' "$digest" "$BUILD/$name" | shasum -a 256 -c - >&2
}

fetch libkrun-1.19.8.tar.gz 8896c71117462f868f41d26efd157c3270091814eaab3af27ca70c6857a85eb2 \
  https://github.com/libkrun/libkrun/archive/refs/tags/v1.19.8.tar.gz
fetch libkrunfw-5.6.4.tgz db126ed9775e0f92fc910a90a8b7ff52bdf55644b5edc75977115f81603e48c9 \
  https://github.com/libkrun/libkrunfw/releases/download/v5.6.4/libkrunfw-prebuilt-aarch64.tgz
fetch rootfs.tar.gz 4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de \
  https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/alpine-minirootfs-3.24.4-aarch64.tar.gz
[[ -d "$BUILD/libkrun-1.19.8" ]] || tar -xzf "$BUILD/libkrun-1.19.8.tar.gz" -C "$BUILD"
[[ -d "$BUILD/libkrunfw" ]] || tar -xzf "$BUILD/libkrunfw-5.6.4.tgz" -C "$BUILD"
make -C "$BUILD/libkrunfw" -j8 >&2
(
  cd "$BUILD/libkrun-1.19.8"
  # blk enables virtio-blk volumes; net enables krun_add_net_unixstream for pure-Rust smoltcp NAT.
  CC_LINUX='zig cc -target aarch64-linux-musl' "$CARGO_BIN" build --release --locked -p libkrun --features blk,net >&2
)
cd "$ROOT"
"$CARGO_BIN" build --release --locked -p cli -p krun-vm --bin krun --bin krun-vm >&2
if "$CARGO_BIN" zigbuild --version >/dev/null 2>&1; then
  "$CARGO_BIN" zigbuild --release --locked -p krun-vm -p tools \
    --bin krun-guest --bin krun-tools --bin krun-tools-probe --target aarch64-unknown-linux-musl >&2
else
  SYSROOT="$(rustc --print sysroot)"
  RUST_LLD="$SYSROOT/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RUST_LLD" \
  RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static" \
  "$CARGO_BIN" build --release --locked -p krun-vm -p tools \
    --bin krun-guest --bin krun-tools --bin krun-tools-probe --target aarch64-unknown-linux-musl >&2
fi
STAGE="$(mktemp -d "$BUILD/bundle.XXXXXX")"
mkdir -p "$STAGE/bin" "$STAGE/lib" "$STAGE/licenses"
cp "$BUILD/libkrun-1.19.8/target/release/libkrun.dylib" "$STAGE/lib/"
cp "$BUILD/libkrunfw/libkrunfw.5.dylib" "$STAGE/lib/"
# Alpine minirootfs has no python3/nodejs; optional guest runtimes can be installed here.
# harness.zip / pack-demo removed from runtime (exited; not packaged).
ROOTFS_SRC="$BUILD/rootfs.tar.gz"
ROOTFS_PY="$BUILD/rootfs-with-python3.tar.gz"
if [[ "$MINIMAL_ROOTFS" == "1" ]]; then
  echo "using minimal Alpine rootfs (Dockerless --minimal mode)" >&2
  cp "$ROOTFS_SRC" "$STAGE/rootfs.tar.gz"
else
  if [[ ! -f "$ROOTFS_PY" ]] || [[ "$ROOTFS_SRC" -nt "$ROOTFS_PY" ]]; then
    if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
      echo "WARN: Docker daemon unavailable; falling back to minimal Alpine rootfs (pass --minimal to silence)" >&2
      cp "$ROOTFS_SRC" "$STAGE/rootfs.tar.gz"
    else
      echo "building rootfs with python3 & nodejs (docker alpine apk)…" >&2
      RF_WORK="$(mktemp -d /tmp/krun-rootfs-py.XXXXXX)"
      cp "$ROOTFS_SRC" "$RF_WORK/minirootfs.tar.gz"
      if ! docker run --rm --platform linux/arm64 -v "$RF_WORK:/work" alpine:3.24 \
        sh -c 'set -euo pipefail
          mkdir -p /work/root
          tar -xzf /work/minirootfs.tar.gz -C /work/root
          cp /etc/apk/repositories /work/root/etc/apk/repositories
          apk add --root /work/root --no-cache python3 nodejs >/dev/null
          rm -rf /work/root/var/cache/apk/*
          tar -C /work/root -czf /work/rootfs-with-python3.tar.gz .'; then
        rm -rf "$RF_WORK"
        echo 'FAIL: docker bake of libkrun rootfs failed (daemon/image/network?)' >&2
        exit 1
      fi
      mv "$RF_WORK/rootfs-with-python3.tar.gz" "$ROOTFS_PY"
      rm -rf "$RF_WORK"
    fi
  fi
  if [[ ! -f "$STAGE/rootfs.tar.gz" ]]; then
    cp "$ROOTFS_PY" "$STAGE/rootfs.tar.gz"
  fi
fi
cp "$ROOT/target/release/krun" "$ROOT/target/release/krun-vm" "$STAGE/bin/"
cp "$ROOT/target/aarch64-unknown-linux-musl/release/krun-guest" \
  "$ROOT/target/aarch64-unknown-linux-musl/release/krun-tools" \
  "$ROOT/target/aarch64-unknown-linux-musl/release/krun-tools-probe" "$STAGE/bin/"
cp "$BUILD/libkrun-1.19.8/LICENSE" "$STAGE/licenses/libkrun.txt"
cp "$BUILD/libkrunfw/LICENSE-GPL-2.0-only" "$STAGE/licenses/kernel.txt"
cp "$BUILD/libkrunfw/LICENSE-LGPL-2.1-only" "$STAGE/licenses/firmware.txt"
codesign --force --sign - "$STAGE/lib/libkrun.dylib" >&2
codesign --force --sign - "$STAGE/lib/libkrunfw.5.dylib" >&2
codesign --force --sign - --entitlements "$ROOT/crates/krun-vm/entitlements.plist" "$STAGE/bin/krun-vm" >&2
python3 - "$STAGE" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
(root / 'SOURCES.txt').write_text('libkrun 1.19.8: https://github.com/libkrun/libkrun/tree/v1.19.8\n'
    'Firmware/kernel 5.6.4: https://github.com/libkrun/libkrunfw/tree/v5.6.4\n'
    'Linux sources: https://github.com/libkrun/linux/tree/v5.6.4-6.12.115\n'
    'Alpine 3.24.4: https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/aarch64/\n')
files = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in root.rglob('*') if p.is_file()}
(root / 'bundle.json').write_text(json.dumps({'schema': 'krun.native-runtime.v1', 'files': files}, indent=2) + '\n')
PY
# Preserve the previous bundle for rollback; never mutate assets of a live VM.
if [[ -e "$OUT" ]]; then mv "$OUT" "$OUT.previous.$(date +%s).$$"; fi
mv "$STAGE" "$OUT"
cat <<EOF
export KRUN_VM_RUNTIME_DIR='$OUT'
export KRUN_VM_BIN='$OUT/bin/krun-vm'
export KRUN_VM_IMAGE='$OUT/rootfs.tar.gz'
export KRUN_VM_BACKEND=libkrun
export KRUN_TOOLS_BIN='$OUT/bin/krun-tools'
export KRUN_TOOLS_PROBE_BIN='$OUT/bin/krun-tools-probe'
export KRUN_PREFERRED=krun
export KRUN_ALLOW_OS_SANDBOX=0
export KRUN_ALLOW_HOST=0
EOF
echo "native libkrun/HVF runtime ready: $OUT" >&2
