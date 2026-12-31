K ?= $(shell command -v k 2>/dev/null || echo $(HOME)/.local/bin/k)
KFLAGS := --offline --locked --project-test
ZIG ?= $(shell command -v zig 2>/dev/null || echo /opt/homebrew/bin/zig)
OUT ?= build
KNIX ?= $(if $(KRUN_KNIX_BIN),$(KRUN_KNIX_BIN),$(abspath ../knix/build/knix))
CC ?= cc

DOMAIN_SRCS  := k.kcl k.lock src/krun_core.k src/domain/*.k sdks/k/*.k
INFRA_SRCS   := src/infrastructure/*.k
APP_SRCS     := src/application/*.k
ADAPTER_SRCS := src/adapters/*.k

.PHONY: all deps domain-check clean test proof windows-x64 windows-arm64 linux-sources ga-gate

all: $(OUT)/krun-vm $(OUT)/krun

# Populate K_HOME explicitly. Compilation and tests remain offline.
deps:
	$(K) install --locked

$(OUT):
	mkdir -p $(OUT)

$(OUT)/posix-abi.c: Makefile k.kcl k.lock abi_gen.k src/infrastructure/abi_gen.k $(INFRA_SRCS) | $(OUT)
	@set -eu; tmp=$$(mktemp "$@.XXXXXX"); trap 'rm -f "$$tmp"' EXIT; \
	$(K) run $(KFLAGS) abi_gen.k > "$$tmp"; \
	test -s "$$tmp"; mv -f "$$tmp" "$@"

$(OUT)/krun-vm: $(OUT)/posix-abi.c krun_vm.k cmd/krun_vm.k $(DOMAIN_SRCS) $(INFRA_SRCS) $(APP_SRCS) $(ADAPTER_SRCS)
	$(K) $(KFLAGS) -o $(OUT)/krun_vm.c --standalone -O2 krun_vm.k
	$(CC) -O2 -pthread $(OUT)/krun_vm.c $(OUT)/posix-abi.c -lm -o $(OUT)/krun-vm

$(OUT)/krun: $(OUT)/posix-abi.c krun.k krun.build cmd/krun.k $(DOMAIN_SRCS) $(INFRA_SRCS) $(APP_SRCS) $(ADAPTER_SRCS)
	$(K) $(KFLAGS) -o $(OUT)/krun.c --standalone -O2 krun.k
	$(CC) -O2 -pthread $(OUT)/krun.c $(OUT)/posix-abi.c -lm -o $(OUT)/krun

windows-x64:
	mkdir -p $(OUT)/windows-x64
	$(K) run $(KFLAGS) abi_gen.k -- windows x86_64 > $(OUT)/windows-x64/win_abi.c
	$(K) $(KFLAGS) -o $(OUT)/windows-x64/krun_vm.c --standalone -O2 krun_vm.k
	$(K) $(KFLAGS) -o $(OUT)/windows-x64/krun.c --standalone -O2 krun.k
	$(ZIG) cc -target x86_64-windows-gnu -O2 $(OUT)/windows-x64/krun_vm.c $(OUT)/windows-x64/win_abi.c -lws2_32 -lbcrypt -o $(OUT)/windows-x64/krun-vm.exe
	$(ZIG) cc -target x86_64-windows-gnu -O2 $(OUT)/windows-x64/krun.c $(OUT)/windows-x64/win_abi.c -lws2_32 -lbcrypt -o $(OUT)/windows-x64/krun.exe

windows-arm64:
	mkdir -p $(OUT)/windows-arm64
	$(K) run $(KFLAGS) abi_gen.k -- windows arm64 > $(OUT)/windows-arm64/win_abi.c
	$(K) $(KFLAGS) -o $(OUT)/windows-arm64/krun_vm.c --standalone -O2 krun_vm.k
	$(K) $(KFLAGS) -o $(OUT)/windows-arm64/krun.c --standalone -O2 krun.k
	$(ZIG) cc -target aarch64-windows-gnu -O2 $(OUT)/windows-arm64/krun_vm.c $(OUT)/windows-arm64/win_abi.c -lws2_32 -lbcrypt -o $(OUT)/windows-arm64/krun-vm.exe
	$(ZIG) cc -target aarch64-windows-gnu -O2 $(OUT)/windows-arm64/krun.c $(OUT)/windows-arm64/win_abi.c -lws2_32 -lbcrypt -o $(OUT)/windows-arm64/krun.exe

linux-sources: all
	mkdir -p $(OUT)/linux-arm64 $(OUT)/linux-x86_64
	$(K) run $(KFLAGS) abi_gen.k -- linux arm64 > $(OUT)/linux-arm64/posix-abi.c
	$(K) run $(KFLAGS) abi_gen.k -- linux x86_64 > $(OUT)/linux-x86_64/posix-abi.c
	cp $(OUT)/krun_vm.c $(OUT)/krun.c $(OUT)/linux-arm64/
	cp $(OUT)/krun_vm.c $(OUT)/krun.c $(OUT)/linux-x86_64/

ifeq ($(shell uname -s),Darwin)
.PHONY: test-darwin-job-group
test-darwin-job-group: $(OUT)/posix-abi.c
	$(CC) -O2 -I"$(OUT)" tests/darwin_job_group.c -o $(OUT)/darwin-job-group
	$(OUT)/darwin-job-group

test: test-darwin-job-group
endif

domain-check:
	$(K) run $(KFLAGS) domain_check.k

test: all domain-check
	python3 -B tests/architecture.py
	python3 -B tests/cri_client_native.py
	python3 -B tests/probe/generate.py --check
	python3 -B tests/cri_socket_paths.py "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/overlay_proxy_ownership.py "$(abspath $(OUT)/krun)"
	python3 -B tests/service_source_peer.py "$(abspath $(OUT)/krun)"
	python3 -B tests/cri_pull_lifetime.py --krun "$(abspath $(OUT)/krun)"
	python3 -B tests/knix_contract_gate.py --knix "$(KNIX)"
	python3 -B tests/knix_execution_e2e.py --build $(OUT) --knix "$(KNIX)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_gateway_e2e.py --krun "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_sandbox_race.py "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_start_race.py "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_projection.py "$(abspath $(OUT)/krun)" --faults --count 2
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/pod_network_e2e.py --krun "$(abspath $(OUT)/krun)"
	python3 -B tests/oci_e2e.py --krun "$(abspath $(OUT)/krun)" --knix "$(KNIX)"

# Functional Linux regressions use an isolated machine inventory and local guest images.
.PHONY: test-runtime-regressions test-sdk-regressions
test-runtime-regressions: export KRUN_KNIX_BIN := $(KNIX)
test-runtime-regressions: all
	python3 -B tests/machine_state.py "$(abspath $(OUT)/krun-vm)"
	python3 -B tests/cri_inventory.py "$(abspath $(OUT)/krun)"
	python3 -B tests/cri_supervision.py "$(abspath $(OUT)/krun)"
	python3 -B tests/oci_lifecycle.py "$(abspath $(OUT)/krun)" "$(abspath $(OUT)/krun-vm)"
	python3 -B tests/broker_concurrency.py "$(abspath $(OUT)/krun-vm)"
	bash tests/k3s_gateway.sh "$(abspath $(OUT)/krun)" "$(KNIX)"

test-sdk-regressions: export KRUN_KNIX_BIN := $(KNIX)
test-sdk-regressions: all
	bash tests/sdk_live.sh "$(abspath $(OUT)/krun-vm)"
	python3 -B tests/e2b_rollback.py "$(abspath $(OUT)/krun-vm)"
	node tests/e2b_rollback.mjs "$(abspath $(OUT)/krun-vm)"
	python3 -B tests/sdk_packages.py "$(abspath $(OUT)/krun-vm)"
	python3 -B tests/e2b_budget.py "$(abspath $(OUT)/krun-vm)"

proof:
	bash tests/cbmc_proof/check.sh
	bash tests/verify_all_tla.sh
	bash tests/fuzz/run_regression.sh 50000

security-gate: all
	python3 -B tests/knix_contract_gate.py --knix "$(KNIX)"
	python3 -B tests/security_escape_e2e.py --krun "$(abspath $(OUT)/krun)" --krun-vm "$(abspath $(OUT)/krun-vm)" --knix "$(KNIX)"
	python3 -B tests/tla_trace_check.py --krun "$(abspath $(OUT)/krun)" --knix "$(KNIX)"

ga-gate: all
	python3 tests/ga_gate.py

clean:
	rm -rf $(OUT)

.PHONY: verify-launch
verify-launch:
	python3 -B specs/launch/verify.py

.PHONY: verify-projection
verify-projection:
	K="$(K)" python3 -B specs/projection/verify.py

proof: verify-projection
