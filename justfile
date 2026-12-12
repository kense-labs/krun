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

e2e-smoke:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite smoke

e2e-full:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite full

e2e-security:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite security

e2e-perf:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite perf

e2e-chaos:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite chaos

e2e-all:
    cd '{{ root }}' && python3 tests/e2e/run_e2e.py --suite all

soak-quick:
    cd '{{ root }}' && python3 tests/e2e/run_soak.py --profile quick

sdk-test:
    cd '{{ root }}' && node --test sdks/typescript/test/sdk.test.mjs
    cd '{{ root }}' && node --test integrations/deepseek-harness/test/plugin.test.mjs
    cd '{{ root }}' && node --test integrations/e2b/typescript/test/unit.test.mjs integrations/e2b/typescript/test/gateway.test.mjs
    cd '{{ root }}' && PYTHONPATH=sdks/python python3 -W error::ResourceWarning -m unittest discover -s sdks/python/tests -v
    cd '{{ root }}' && PYTHONPATH=integrations/e2b/python:sdks/python python3 -W error::ResourceWarning -m unittest discover -s integrations/e2b/python/tests -p 'test_e2b_unit.py' -v

e2b-live:
    cd '{{ root }}' && node --test integrations/e2b/typescript/test/e2e.live.test.mjs
    cd '{{ root }}' && PYTHONPATH=integrations/e2b/python:sdks/python python3 -W error::ResourceWarning -m unittest discover -s integrations/e2b/python/tests -p 'test_e2b_live.py' -v
