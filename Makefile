K ?= $(shell command -v k 2>/dev/null || echo $(HOME)/.local/bin/k)
KFLAGS := --offline --locked --project-test
ZIG ?= $(shell command -v zig 2>/dev/null || echo /opt/homebrew/bin/zig)
OUT ?= build
KNIX ?= $(abspath ../knix/build/knix)
CC ?= cc

DOMAIN_SRCS  := k.kcl k.lock src/krun_core.k src/domain/*.k sdks/k/*.k
INFRA_SRCS   := src/infrastructure/*.k
APP_SRCS     := src/application/*.k
ADAPTER_SRCS := src/adapters/*.k

.PHONY: all clean test proof windows-x64 windows-arm64 linux-sources ga-gate

all: $(OUT)/krun-vm $(OUT)/krun

$(OUT):
	mkdir -p $(OUT)

$(OUT)/posix-abi.c: Makefile k.kcl k.lock abi_gen.k src/infrastructure/abi_gen.k $(INFRA_SRCS) | $(OUT)
	@set -eu; tmp=$$(mktemp "$@.XXXXXX"); trap 'rm -f "$$tmp"' EXIT; \
	$(K) run $(KFLAGS) abi_gen.k > "$$tmp"; \
	test -s "$$tmp"; mv -f "$$tmp" "$@"

$(OUT)/krun-vm: $(OUT) $(OUT)/posix-abi.c krun_vm.k cmd/krun_vm.k $(DOMAIN_SRCS) $(INFRA_SRCS) $(APP_SRCS) $(ADAPTER_SRCS)
	$(K) $(KFLAGS) -o $(OUT)/krun_vm.c --standalone -O2 krun_vm.k
	$(CC) -O2 -pthread $(OUT)/krun_vm.c $(OUT)/posix-abi.c -lm -o $(OUT)/krun-vm

$(OUT)/krun: $(OUT) $(OUT)/posix-abi.c krun.k krun.build cmd/krun.k $(DOMAIN_SRCS) $(INFRA_SRCS) $(APP_SRCS) $(ADAPTER_SRCS)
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

test: all
	python3 -B tests/architecture.py
	python3 -B tests/probe/generate.py --check
	python3 -B tests/cri_socket_paths.py "$(abspath $(OUT)/krun)"
	python3 -B tests/service_source_peer.py "$(abspath $(OUT)/krun)"
	python3 -B tests/cri_pull_lifetime.py --krun "$(abspath $(OUT)/krun)"
	$(K) run $(KFLAGS) domain_check.k
	python3 -B tests/knix_execution_e2e.py --build $(OUT) --knix "$(KNIX)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_gateway_e2e.py --krun "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_start_race.py "$(abspath $(OUT)/krun)"
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/cri_projection.py "$(abspath $(OUT)/krun)" --faults --count 2
	KRUN_KNIX_BIN="$(KNIX)" python3 -B tests/pod_network_e2e.py --krun "$(abspath $(OUT)/krun)"
	python3 -B tests/oci_e2e.py --krun "$(abspath $(OUT)/krun)" --knix "$(KNIX)"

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
