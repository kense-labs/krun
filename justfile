set shell := ["bash", "-euo", "pipefail", "-c"]

root := justfile_directory()

default:
    @just --list

test:
    cd '{{ root }}' && cargo test --workspace -- --test-threads=4

build:
    cd '{{ root }}' && cargo build --release --workspace

build-guest-musl:
    cd '{{ root }}' && cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest

doctor:
    cd '{{ root }}' && cargo run -q -p cli -- doctor

smoke:
    @cd '{{ root }}' && if [ -x '{{ root }}/target/native-runtime/bin/krun-vm' ]; then \
        KRUN_VM_RUNTIME_DIR='{{ root }}/target/native-runtime' \
        KRUN_VM_BIN='{{ root }}/target/native-runtime/bin/krun-vm' \
        KRUN_VM_IMAGE='{{ root }}/target/native-runtime/rootfs.tar.gz' \
        cargo run -q -p cli -- run --harness echo -- printf 'ok\n'; \
    else \
        cargo run -q -p cli -- run --harness echo -- printf 'ok\n'; \
    fi
