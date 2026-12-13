#!/usr/bin/env bash
# Build a self-contained macOS/arm64 (HVF) or Linux x86_64/aarch64 (KVM) runtime
# from SHA-256 pinned upstream libkrun, libkrunfw, and Alpine minirootfs inputs.
# Pass `--minimal` (or set KRUN_MINIMAL_ROOTFS=1) to skip python3/nodejs baking.
# Pass `--sci` (or set KRUN_SCI_ROOTFS=1) to include the scientific Python stack
# (OpenBLAS, LAPACK, NumPy, SciPy, Pandas, Matplotlib, scikit-learn, SymPy, statsmodels, h5py, uv).
set -euo pipefail
MINIMAL_ROOTFS="${KRUN_MINIMAL_ROOTFS:-0}"
SCI_ROOTFS="${KRUN_SCI_ROOTFS:-0}"
for arg in "$@"; do
  [[ "$arg" == "--minimal" ]] && MINIMAL_ROOTFS=1
  [[ "$arg" == "--sci" ]] && SCI_ROOTFS=1
done
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
ALPINE_MIRROR="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"

case "$HOST_OS/$HOST_ARCH" in
  Darwin/arm64)
    PLATFORM_LABEL="libkrun/HVF"
    FW_NAME="libkrunfw-5.6.4.tgz"
    FW_SHA="db126ed9775e0f92fc910a90a8b7ff52bdf55644b5edc75977115f81603e48c9"
    FW_URL="https://github.com/libkrun/libkrunfw/releases/download/v5.6.4/libkrunfw-prebuilt-aarch64.tgz"
    ALPINE_ARCH="aarch64"
    ALPINE_SHA="4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de"
    GUEST_TARGET="aarch64-unknown-linux-musl"
    HOST_TRIPLE="aarch64-apple-darwin"
    DOCKER_PLAT="linux/arm64"
    CC_LINUX_VAL="${CC_LINUX:-zig cc -target aarch64-linux-musl}"
    ;;
  Linux/x86_64)
    PLATFORM_LABEL="libkrun/KVM"
    FW_NAME="libkrunfw-x86_64-5.6.4.tgz"
    FW_SHA="25a5554137dcc11dd71246627264f67539154ee783aa8450acfa79139e802e64"
    FW_URL="https://github.com/libkrun/libkrunfw/releases/download/v5.6.4/libkrunfw-x86_64.tgz"
    ALPINE_ARCH="x86_64"
    ALPINE_SHA="cdaa38cb8de3537967ee5b6c9b6cd00cc962da2b018e6eea48696bb274923012"
    GUEST_TARGET="x86_64-unknown-linux-musl"
    HOST_TRIPLE="x86_64-unknown-linux-gnu"
    DOCKER_PLAT="linux/amd64"
    CC_LINUX_VAL="${CC_LINUX:-gcc}"
    ;;
  Linux/aarch64)
    PLATFORM_LABEL="libkrun/KVM"
    FW_NAME="libkrunfw-aarch64-5.6.4.tgz"
    FW_SHA="c031d9b582b766b921701e2427c0feb318e63c38207796ef196b613f311de98e"
    FW_URL="https://github.com/libkrun/libkrunfw/releases/download/v5.6.4/libkrunfw-aarch64.tgz"
    ALPINE_ARCH="aarch64"
    ALPINE_SHA="4b14c18f7e90a063b61462ea1462a5732c154bf6adad594974fe6487cd98a8de"
    GUEST_TARGET="aarch64-unknown-linux-musl"
    HOST_TRIPLE="aarch64-unknown-linux-gnu"
    DOCKER_PLAT="linux/arm64"
    CC_LINUX_VAL="${CC_LINUX:-gcc}"
    ;;
  *)
    echo "unsupported host $HOST_OS/$HOST_ARCH (expected Darwin/arm64, Linux/x86_64, or Linux/aarch64)" >&2
    exit 1
    ;;
esac

BUILD="${KRUN_NATIVE_BUILD_DIR:-$ROOT/target/native-build}"
OUT="${KRUN_NATIVE_RUNTIME_OUT:-$ROOT/target/native-runtime}"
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

verify_sha256() {
  local digest="$1" file="$2"
  if command -v sha256sum >/dev/null 2>&1; then
    printf '%s  %s\n' "$digest" "$file" | sha256sum -c - >&2
  else
    printf '%s  %s\n' "$digest" "$file" | shasum -a 256 -c - >&2
  fi
}

fetch() {
  local name="$1" digest="$2" url="$3"
  if [[ ! -f "$BUILD/$name" ]]; then
    curl -fsSL --retry 2 "$url" -o "$BUILD/$name.partial"
    mv "$BUILD/$name.partial" "$BUILD/$name"
  fi
  verify_sha256 "$digest" "$BUILD/$name"
}

fetch libkrun-1.19.8.tar.gz 8896c71117462f868f41d26efd157c3270091814eaab3af27ca70c6857a85eb2 \
  https://github.com/libkrun/libkrun/archive/refs/tags/v1.19.8.tar.gz
fetch "$FW_NAME" "$FW_SHA" "$FW_URL"
fetch "rootfs-${ALPINE_ARCH}.tar.gz" "$ALPINE_SHA" \
  "$ALPINE_MIRROR/v3.24/releases/${ALPINE_ARCH}/alpine-minirootfs-3.24.4-${ALPINE_ARCH}.tar.gz"

[[ -d "$BUILD/libkrun-1.19.8" ]] || tar -xzf "$BUILD/libkrun-1.19.8.tar.gz" -C "$BUILD"
if [[ "$HOST_OS" == "Darwin" ]]; then
  [[ -d "$BUILD/libkrunfw" ]] || tar -xzf "$BUILD/$FW_NAME" -C "$BUILD"
  make -C "$BUILD/libkrunfw" -j8 >&2
else
  [[ -d "$BUILD/libkrunfw-linux" ]] || { mkdir -p "$BUILD/libkrunfw-linux" && tar -xzf "$BUILD/$FW_NAME" -C "$BUILD/libkrunfw-linux"; }
fi

(
  cd "$BUILD/libkrun-1.19.8"
  # blk enables virtio-blk volumes; net enables krun_add_net_unixstream for pure-Rust smoltcp NAT.
  CC_LINUX="$CC_LINUX_VAL" "$CARGO_BIN" build --release --locked -p libkrun --features blk,net >&2
)

cd "$ROOT"
"$CARGO_BIN" build --release --locked -p cli -p krun-vm --bin krun --bin krun-vm >&2
if [[ "$HOST_OS" == "Darwin" ]] && "$CARGO_BIN" zigbuild --version >/dev/null 2>&1; then
  "$CARGO_BIN" zigbuild --release --locked -p krun-vm -p tools \
    --bin krun-guest --bin krun-tools --bin krun-tools-probe --target "$GUEST_TARGET" >&2
else
  SYSROOT="$(rustc --print sysroot)"
  RUST_LLD="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld"
  GUEST_LINKER_VAR="CARGO_TARGET_$(printf '%s' "$GUEST_TARGET" | tr 'a-z-' 'A-Z_')_LINKER"
  env "${GUEST_LINKER_VAR}=$RUST_LLD" \
    RUSTFLAGS="-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static" \
    "$CARGO_BIN" build --release --locked -p krun-vm -p tools \
      --bin krun-guest --bin krun-tools --bin krun-tools-probe --target "$GUEST_TARGET" >&2
fi

STAGE="$(mktemp -d "$BUILD/bundle.XXXXXX")"
mkdir -p "$STAGE/bin" "$STAGE/lib" "$STAGE/licenses"
if [[ "$HOST_OS" == "Darwin" ]]; then
  cp "$BUILD/libkrun-1.19.8/target/release/libkrun.dylib" "$STAGE/lib/"
  cp "$BUILD/libkrunfw/libkrunfw.5.dylib" "$STAGE/lib/"
  cp "$BUILD/libkrunfw/LICENSE-GPL-2.0-only" "$STAGE/licenses/kernel.txt"
  cp "$BUILD/libkrunfw/LICENSE-LGPL-2.1-only" "$STAGE/licenses/firmware.txt"
else
  cp "$BUILD/libkrun-1.19.8/target/release/libkrun.so" "$STAGE/lib/libkrun.so"
  FW_SO="$(find "$BUILD/libkrunfw-linux" -name 'libkrunfw.so.5*' \( -type f -o -type l \) | sort | head -n1)"
  [[ -n "$FW_SO" ]] || { echo 'FAIL: libkrunfw.so.5 not found in unpacked tarball' >&2; exit 1; }
  cp -L "$FW_SO" "$STAGE/lib/libkrunfw.so.5"
  for lic in "$BUILD/libkrunfw-linux"/LICENSE* "$BUILD/libkrunfw-linux"/*/LICENSE*; do
    [[ -f "$lic" ]] && cp "$lic" "$STAGE/licenses/"
  done
fi
cp "$BUILD/libkrun-1.19.8/LICENSE" "$STAGE/licenses/libkrun.txt"

ROOTFS_SRC="$BUILD/rootfs-${ALPINE_ARCH}.tar.gz"
HARNESS_APK_PKGS="bash git openssh-client-default curl ca-certificates python3 py3-pip nodejs npm sqlite-libs"
if [[ "$SCI_ROOTFS" == "1" ]]; then
  ROOTFS_PY="$BUILD/rootfs-${ALPINE_ARCH}-sci.tar.gz"
  HARNESS_APK_PKGS="$HARNESS_APK_PKGS py3-numpy py3-scipy py3-pandas py3-matplotlib py3-scikit-learn py3-sympy py3-pillow py3-openpyxl py3-networkx py3-pytest py3-statsmodels py3-h5py uv openblas lapack font-dejavu"
else
  ROOTFS_PY="$BUILD/rootfs-${ALPINE_ARCH}-harness.tar.gz"
fi
if [[ "$MINIMAL_ROOTFS" == "1" ]]; then
  echo "using minimal Alpine rootfs (--minimal mode)" >&2
  cp "$ROOTFS_SRC" "$STAGE/rootfs.tar.gz"
else
  if [[ ! -f "$ROOTFS_PY" ]] || [[ "$ROOTFS_SRC" -nt "$ROOTFS_PY" ]]; then
    if [[ "$HOST_OS" == "Linux" && "$(id -u)" == "0" ]]; then
      echo "building harness rootfs ($HARNESS_APK_PKGS) via native Linux chroot apk…" >&2
      RF_WORK="$(mktemp -d /tmp/krun-rootfs-py.XXXXXX)"
      mkdir -p "$RF_WORK/root"
      tar -xzf "$ROOTFS_SRC" -C "$RF_WORK/root"
      printf '%s/v3.24/main\n%s/v3.24/community\n' "$ALPINE_MIRROR" "$ALPINE_MIRROR" > "$RF_WORK/root/etc/apk/repositories"
      cp /etc/resolv.conf "$RF_WORK/root/etc/resolv.conf"
      # shellcheck disable=SC2086
      chroot "$RF_WORK/root" /sbin/apk add --no-cache $HARNESS_APK_PKGS >&2
      rm -rf "$RF_WORK/root/var/cache/apk/"* "$RF_WORK/root/etc/resolv.conf"
      tar -C "$RF_WORK/root" -czf "$ROOTFS_PY" .
      rm -rf "$RF_WORK"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      echo "building harness rootfs ($HARNESS_APK_PKGS) via docker alpine apk…" >&2
      RF_WORK="$(mktemp -d /tmp/krun-rootfs-py.XXXXXX)"
      cp "$ROOTFS_SRC" "$RF_WORK/minirootfs.tar.gz"
      if ! docker run --rm --platform "$DOCKER_PLAT" -v "$RF_WORK:/work" alpine:3.24 \
        sh -c "set -euo pipefail
          mkdir -p /work/root
          tar -xzf /work/minirootfs.tar.gz -C /work/root
          cp /etc/apk/repositories /work/root/etc/apk/repositories
          apk add --root /work/root --no-cache $HARNESS_APK_PKGS >/dev/null
          rm -rf /work/root/var/cache/apk/*
          tar -C /work/root -czf /work/rootfs-harness.tar.gz ."; then
        rm -rf "$RF_WORK"
        echo 'FAIL: docker bake of libkrun rootfs failed (daemon/image/network?)' >&2
        exit 1
      fi
      mv "$RF_WORK/rootfs-harness.tar.gz" "$ROOTFS_PY"
      rm -rf "$RF_WORK"
    else
      echo "WARN: Docker daemon unavailable (and not root); falling back to minimal Alpine rootfs (pass --minimal to silence)" >&2
      cp "$ROOTFS_SRC" "$STAGE/rootfs.tar.gz"
    fi
  fi
  if [[ ! -f "$STAGE/rootfs.tar.gz" ]]; then
    cp "$ROOTFS_PY" "$STAGE/rootfs.tar.gz"
  fi
fi

cp "$ROOT/target/release/krun" "$ROOT/target/release/krun-vm" "$STAGE/bin/"
cp "$ROOT/target/$GUEST_TARGET/release/krun-guest" \
  "$ROOT/target/$GUEST_TARGET/release/krun-tools" \
  "$ROOT/target/$GUEST_TARGET/release/krun-tools-probe" "$STAGE/bin/"

if [[ "$HOST_OS" == "Darwin" ]]; then
  SIGN_ID="${KRUN_MACOS_SIGN_IDENTITY:--}"
  SIGN_ARGS=(--force --sign "$SIGN_ID")
  if [[ "$SIGN_ID" != "-" ]]; then
    SIGN_ARGS+=(--options runtime --timestamp)
  fi
  codesign "${SIGN_ARGS[@]}" "$STAGE/lib/libkrun.dylib" >&2
  codesign "${SIGN_ARGS[@]}" "$STAGE/lib/libkrunfw.5.dylib" >&2
  codesign "${SIGN_ARGS[@]}" "$STAGE/bin/krun" >&2
  codesign "${SIGN_ARGS[@]}" --entitlements "$ROOT/crates/krun-vm/entitlements.plist" "$STAGE/bin/krun-vm" >&2
fi

cat > "$STAGE/SOURCES.txt" <<EOF
libkrun 1.19.8: https://github.com/libkrun/libkrun/tree/v1.19.8
Firmware/kernel 5.6.4: https://github.com/libkrun/libkrunfw/tree/v5.6.4
Linux sources: https://github.com/libkrun/linux/tree/v5.6.4-6.12.115
Alpine 3.24.4 (${ALPINE_ARCH}): ${ALPINE_MIRROR}/v3.24/releases/${ALPINE_ARCH}/
EOF
"$STAGE/bin/krun-vm" bundle seal --dir "$STAGE" >&2

# Preserve the previous bundle for rollback; never mutate assets of a live VM.
if [[ -e "$OUT" ]]; then mv "$OUT" "$OUT.previous.$(date +%s).$$"; fi
mv "$STAGE" "$OUT"
# If invoked via sudo on Linux (for chroot apk baking), restore ownership to the invoking user.
if [[ "$HOST_OS" == "Linux" && "$(id -u)" == "0" && -n "${SUDO_USER:-}" ]]; then
  chown -R "$SUDO_USER:$SUDO_USER" "$OUT" "$BUILD" "$ROOT/target" 2>/dev/null || true
fi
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
echo "native $PLATFORM_LABEL runtime ready: $OUT" >&2
