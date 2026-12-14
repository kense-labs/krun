# Running DeepSeek Harness (`dsh`) Inside `krun` Sandboxes

English · [简体中文](deepseek-harness.zh-CN.md)

This guide shows how to use [`@kense-labs/dsh-krun`](../../integrations/deepseek-harness) as a drop-in [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) plugin bundle so every agent shell command runs inside an isolated Pure-K zero-HV `krun` sandbox on **macOS Apple Silicon**, **Linux (x86_64 / ARM64)**, or **Windows x64** — with **zero KVM/HVF/WHP**, **zero WSL**, **zero Docker**, **zero build step**, and **~1–2 ms warm command execution**.

## What the adapter does

DeepSeek Harness ships host-shared confinement (`bwrap`/`Landlock` on Linux, `sandbox-exec` on macOS, restricted-token ACL on Windows). `@kense-labs/dsh-krun` replaces the `ctx.shell` (`ShellExecutor`) capability seam cleanly via a standard `dsh.bundle` patch ([`cordis.patch.yml`](../../integrations/deepseek-harness/cordis.patch.yml)):

- Disables host-shared `bash-sandbox`, `pwsh-sandbox`, and `tool-pwsh`.
- Enables `tool-bash` uniformly across **macOS, Linux, and Windows** (giving Windows agents a real Linux microVM shell instead of partial Windows ACL confinement).
- Mounts `krun-shell` (`@kense-labs/dsh-krun`), which lazily boots **one persistent `krun` microVM** via [`@kense-labs/krun-client`](../../sdks/typescript) and reuses its 16-slot `cgroup2` warm broker for every subsequent command.
- Syncs the session's `workspaceRoot` live over FUSE-over-vsock (`/mnt/workspace`), so host file tools (`tool-fs`) and guest shell commands see changes immediately with zero copy delay.

| DeepSeek Harness `SandboxMode` | Guest FUSE mount (`/mnt/workspace`) | Default `krun` network | Reported enforcement |
| --- | --- | --- | --- |
| `read-only` | Read-only (`EROFS` enforced in guest FUSE + host `WsIoLeaseServer`) | `offline` (isolated netns) | `full` (triggers native DSH escalation prompt on denied writes) |
| `workspace-write` | Read-write (`additionalWritableRoots` mounted at `/mnt/extra-*`) | `online` (Pure-K egress policy + `--block-private` SSRF/DNS-rebind firewall) | `full` |
| `danger-full-access` | Read-write inside sandbox (host OS outside workspace remains policy-isolated) | `online` (`--block-private`) | `full` |

## Prerequisites

1. **Node.js `>= 18`** (DeepSeek Harness CLI requires Node `^24.22.3 || >=26.13.1`) and `pnpm` (used by `dsh plugin`).
2. **`krun` Pure-K runtime binaries** (`krun`, `krun-vm`, and bundled `knix`):
   - Download the self-contained archive for your OS from [GitHub Releases](https://github.com/kense-labs/krun/releases) and extract `bin/` onto `PATH`, or build from source with `make all`.
   - Run `krun doctor` to verify `"ready": true`.
3. **DeepSeek Harness CLI**: `npm install -g @deepseek-ai/dsh` (or run via `npx @deepseek-ai/dsh`).

## Out-of-the-box setup (2 commands)

### Option A: Install into a DeepSeek Harness profile (recommended)

```bash
# 1. Initialize a custom profile from the shipped `web` template and link @kense-labs/dsh-krun
dsh --profile web-krun --from-default-profile web --dump-config >/dev/null
dsh plugin --profile web-krun add /absolute/path/to/krun/integrations/deepseek-harness

# 2. Verify the composed profile layers (no VM booted yet)
dsh --profile web-krun --dump-config | grep -E 'id: (bash-sandbox|tool-bash|krun-shell)' -A 3
```

You should see `bash-sandbox` marked `disabled: true`, `tool-bash` marked `disabled: false`, and `krun-shell` (`@kense-labs/dsh-krun`) inserted.

Start the DeepSeek Harness Web UI backed by `krun`:

```bash
# Optional if running outside a krun checkout (auto-discovered inside the repo):
export KRUN_VM_RUNTIME_DIR=/absolute/path/to/krun/target/native-runtime

dsh --profile web-krun
```

For one-shot headless execution, create a profile from the `headless` template instead:

```bash
dsh --profile headless-krun --from-default-profile headless --dump-config >/dev/null
dsh plugin --profile headless-krun add /absolute/path/to/krun/integrations/deepseek-harness
dsh --profile headless-krun "Inspect this workspace and run the test suite"
```

### Option B: Direct programmatic usage (Cordis / custom harness)

```js
import { Context } from "@deepseek-ai/cordis";
import krunShell from "@kense-labs/dsh-krun";

const ctx = new Context();
// Mount your dsh-sandbox-policy, dsh-tools, dsh-tool-bash, etc.
ctx.plugin(krunShell, {
  runtimeDir: "/path/to/krun/target/native-runtime",
  networkMode: "auto", // 'auto' | 'offline' | 'loopback' | 'online'
  memoryMaxBytes: 1024 * 1024 * 1024, // 1 GiB per command cgroup2 limit
  pidsMax: 256,
});
```

Or use `createKrunShellExecutor` directly without Cordis:

```js
import { createKrunShellExecutor } from "@kense-labs/dsh-krun";

const shell = createKrunShellExecutor({ networkMode: "offline" });
try {
  const spec = shell.resolve({
    command: "uname -a && ls -la /mnt/workspace",
    workdir: process.cwd(),
    sandboxPolicy: { mode: "read-only", workspaceRoot: process.cwd() },
  });
  const res = await (await shell.execute(spec)).result();
  console.log(res.stdout.text, res.sandbox);
} finally {
  await shell.dispose();
}
```

## Configuration reference

Configure via environment variables (used by [`cordis.patch.yml`](../../integrations/deepseek-harness/cordis.patch.yml)) or override the `krun-shell` row in `$DSH_HOME/profiles/<name>/cordis.patch.yml`:

| Config key | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `krunVmBin` | `KRUN_VM_BIN` | auto-discovered | Path to `krun-vm` / `krun-vm.exe` |
| `runtimeDir` | `KRUN_VM_RUNTIME_DIR` | auto-discovered | Sealed runtime bundle directory (`bundle.json` + `rootfs.*`) |
| `image` | `KRUN_VM_IMAGE` | auto-discovered | Explicit `rootfs.ext4` or `rootfs.tar.gz` image path |
| `sciPack` | `KRUN_SCI_PACK` | unset | Path to a read-only ext4 Scientific Computing Pack mounted at `/opt/krun/sci` (auto-sizes VM to 4 vCPUs / 2048 MiB RAM if unset) |
| `roBlocks` | `KRUN_DSH_RO_BLOCKS` | `[]` | Additional read-only `--ro-block` specs (`<host_image>:<guest_path>:<fstype>`, comma-separated in env) |
| `cacheBlocks` | `KRUN_DSH_CACHE_BLOCKS` | `[]` | Persistent sparse writable `--cache-block` specs (`<host_image>:<guest_path>`, comma-separated in env) |
| `vcpus` | `KRUN_DSH_VCPUS` | unset (`4` with `sciPack`) | Guest vCPU count (`KRUN_VM_SMP`) for managed VM creation |
| `vmMemoryMiB` | `KRUN_DSH_MEMORY_MIB` | unset (`2048` with `sciPack`) | Guest RAM in MiB (`KRUN_VM_MEMORY_MIB`) for managed VM creation |
| `prewarm` | `KRUN_DSH_PREWARM` | `false` (`1` enables) | Eagerly boot the microVM in the background on plugin load (`executor.warmup()`) so the first shell command executes in **9.8–34.4 ms** |
| `networkMode` | `KRUN_DSH_NETWORK_MODE` | `auto` | `auto` (`offline` in `read-only`, `online` otherwise), `offline`, `loopback`, or `online` |
| `egressAllowDomains` | — | `[]` | Optional domain allowlist enforced by `krun`'s L3/DNS firewall |
| `egressDenyDomains` | — | `[]` | Optional domain denylist enforced by `krun`'s L3/DNS firewall |
| `timeoutMs` | `KRUN_DSH_TIMEOUT_MS` | `120000` | Default per-command timeout in ms |
| `maxTimeoutMs` | `KRUN_DSH_MAX_TIMEOUT_MS` | `600000` | Upper bound for per-call timeout overrides |
| `maxOutputBytes` | `KRUN_DSH_MAX_OUTPUT_BYTES` | `64000` | Per-stream bounded in-memory capture cap (overflow spills lazily to mode-`0600` temp files) |
| `maxSpillBytes` | — | `67108864` | Per-stream overflow spill file ceiling in bytes (64 MiB; deleted on `dispose()` unless `keepSpillFilesOnDispose: true`) |
| `memoryMaxBytes` / `pidsMax` / `cpuQuotaPercent` / `maxFileSizeBytes` | — | unset | Optional per-command `cgroup2` and `RLIMIT_FSIZE` caps |
| `guestWorkspacePath` | — | `/mnt/workspace` | Guest mount point for the session workspace (must start with `/mnt/`) |

## Scientific computing stack (zero-copy `--ro-block` pack)

To keep the default harness rootfs lean (~53–62 MiB compressed with `bash`, `git`, `curl`, `python3`, `pip`, `nodejs`, `npm`, and `sqlite`) while running full scientific Python workloads at native BLAS speed, `krun` ships a modular, immutable ext4 Scientific Computing Pack builder ([`scripts/build-sci-pack.py`](../../scripts/build-sci-pack.py)):

```bash
# Build a standalone 640 MiB read-only ext4 Scientific Computing Pack (~185 MiB .ext4.gz)
python3 scripts/build-sci-pack.py --arch arm64 --out target/sci-pack-arm64.ext4   # Apple Silicon macOS
python3 scripts/build-sci-pack.py --arch amd64 --out target/sci-pack-amd64.ext4   # Windows x64 / Linux x86_64

# Attach it to DeepSeek Harness (mounts read-only at /opt/krun/sci via virtio-blk, 0 copy overhead)
export KRUN_SCI_PACK=/absolute/path/to/sci-pack-arm64.ext4
dsh --profile web-krun
```

Alternatively, attach the generated ext4 image via `KRUN_SCI_PACK` or `--ro-block` at runtime without modifying the base rootfs.

- **Included native precompiled libraries (Alpine 3.24 musl)**: OpenBLAS `0.3.30`, LAPACK `3.12`, NumPy `2.4.6`, SciPy `1.17.1`, Pandas `3.0.3`, Matplotlib `3.10.6` (+ DejaVu fonts), scikit-learn `1.5.2`, SymPy `1.14.0`, statsmodels `0.14.6`, h5py `3.15.1`, Pillow `12.2.0`, openpyxl `3.1.5`, networkx `3.6.1`, pytest `9.0.3`, and `uv 0.11.19`.
- **Automatic runtime plumbing inside `krun` (`src/application/vm_broker.k`)**:
  - Auto-prepends `/opt/krun/sci/{bin,site-packages,lib}` to `PATH`, `PYTHONPATH`, and `LD_LIBRARY_PATH` whenever `/opt/krun/sci` is mounted, and guarantees non-empty `PATH` so CPython `sys.executable` and `multiprocessing` (`Queue`/`Pool`) work reliably.
  - Mounts a fresh **per-job private `tmpfs(mode=1777)` at `/dev/shm`** inside each job's mount namespace so `multiprocessing.shared_memory` and POSIX semaphores work for `uid=2000` without leaking data across concurrent jobs.
  - Sets headless `MPLBACKEND=Agg`, writable `MPLCONFIGDIR=/tmp/.config/matplotlib`, `HDF5_DISABLE_VERSION_CHECK=1`, UTF-8 locale, and bounded BLAS/OpenMP threads (`OPENBLAS_NUM_THREADS`/`OMP_NUM_THREADS`/`MKL_NUM_THREADS`/`NUMEXPR_NUM_THREADS`/`VECLIB_MAXIMUM_THREADS` clamped to `1..=64` without overriding caller env).
  - Enforces kernel `MS_RDONLY` on `/opt/krun/sci` (tampering fails with `EROFS`) and auto-publishes detected core tools + scientific libraries into DeepSeek Harness's `ctx.systemPrompt` (`krun:microvm` section, including a note that top-level workspace `.git` is host-escape protected).

Example profile override (`$DSH_HOME/profiles/web-krun/cordis.patch.yml`) locking egress to PyPI & npm only:

```yaml
- id: krun-shell
  config:
    networkMode: online
    egressAllowDomains:
      - registry.npmjs.org
      - pypi.org
      - files.pythonhosted.org
    memoryMaxBytes: 1073741824
    pidsMax: 256
```

## Verification & measured test results

### 1. Run unit & property tests (no VM required)

```bash
node --test integrations/deepseek-harness/test/plugin.test.mjs
```

Runs 8 suites including a 500-run deterministic property test matching `BoundedStreamBuffer` against an independent byte-slice oracle, lazy overflow spill file lifecycle (`0600` + `maxSpillBytes` + disposal cleanup), host-to-guest path canonicalization & symlink rejection, `resolve()` timeout clamping, `read-only` `EROFS` denial detection, streaming `readOutput()` / `observed` / `kill()`, mutually exclusive `timedOut` vs `aborted` classification, and Cordis `apply()` / `systemPrompt` / `dispose()` lifecycle.

### 2. Run 12-area Harness full-operations E2E & 9-area Scientific Computing E2E

```bash
# 12-area Harness full-operations E2E (Bash, Python, Node.js, Git, spill, cgroup2, concurrency & isolation)
KRUN_DSH_LIVE_E2E=1 node --test integrations/deepseek-harness/test/e2e.live.test.mjs

# 9-area Scientific Computing E2E (OpenBLAS DGEMM, SciPy, Pandas, Matplotlib, sklearn, SymPy, h5py, multiprocessing/shm, RO pack)
KRUN_DSH_SCI_E2E=1 KRUN_SCI_PACK=target/sci-pack-arm64.ext4 node --test integrations/deepseek-harness/test/sci.e2e.live.test.mjs
```

Measured across all three real-hardware platforms using single-process fused `--ephemeral --inline-workspace-io` boot (zero host rootfs copy via RO `overlayfs` on macOS/Linux, 256 MiB QCOW2 Overlay + in-process WHP VMM on Windows, 4 MiB/16 MiB parallel chunk SHA-256, zero-fork `guestTools` in `ready`, leaving **0 leftover `krun-vm` processes** on exit):

| Test suite / metric | macOS Apple Silicon (HVF, M6) | Windows 11 x64 (WHP + EDR, Xeon w5-2445) | Linux x86_64 (KVM, Xeon Gold 5418Y) |
| --- | --- | --- | --- |
| `plugin.test.mjs` (unit + 500-run property + `KrunPythonWorker`) | **9/9 PASS** | **9/9 PASS** | **9/9 PASS** (Node v22.14.0) |
| Cold boot → FUSE 1st cmd (base Harness / +640 MiB `sciPack`) | **152.7–162.3 ms** min (`157.6 ms` P50) | **376.4 ms** min / **383.7 ms** P50 base · **522.5 ms** `sciPack` | **221.3 ms** min / **238.2 ms** P50 base · **313.1 ms** `sciPack` |
| Ephemeral `dispose()` teardown | **2.2–3.4 ms** (`42–50×` vs baseline) | **145.5 ms** (`1.9×` vs baseline) | **31.9–33.6 ms** P50 |
| Perceived 1st FUSE cmd after background `warmup()` (`prewarm: true`) | **9.8 ms** | **34.4 ms** | **16.6 ms** |
| FUSE RW `ls -la flat500` / `find+stat 1000` (0 ms cross-cmd coherence) | **33.3 ms** (`40×`) · **48.1 ms** (`128×`) | **62.0 ms** (`164×`) · **120.5 ms** (`~120×`) | **41.4–57.6 ms** · **65.8 ms** (`214.8 ms` `open+read 500`) |
| 16 MiB stdout stream (`FrameAccumulator` + `collectOutput: false`) | **83.9 ms** · **ΔRSS +8.1 MiB** (`8.9×` less RAM) | **189.5 ms** · **ΔRSS +1.9 MiB** (`22×` less RAM) | **154.5 ms** · **ΔRSS +3.8 MiB** |
| 13-area Harness E2E (`e2e.live.test.mjs`) | **PASS** (`1.75–4.30 s`) · warm **P50 2.86 ms** | **PASS** (`4.33 s`) · warm **P50 6.16 ms** | **PASS** (`4.18–6.13 s`) · raw warm **P50 1.26 ms** |
| 10-area Scientific E2E (`sci.e2e.live.test.mjs`, cold Python 3.14 + `--ro-block`) | **PASS** (`4.77 s`) · boot **189 ms** | **PASS** (`7.81 s`) · boot **492 ms** | **PASS** · `sciPack` boot **313.1 ms** |
| OpenBLAS `DGEMM(1024×1024)` inside microVM (4 vCPUs) | **144.02 GFLOPS** (`14.9 ms`) | **287.2–290.1 GFLOPS** (`7.4–7.5 ms`) | **162.7–174.8 GFLOPS** steady (`12.3–13.2 ms`) |
| Persistent `KrunPythonWorker` 256×256 matmul (vs subprocess `import numpy`) | **0.46–0.87 ms** (vs `112.3 ms` = **~180×**) | **0.82–1.19 ms** (vs `173.8 ms` = **150–200×**) | **0.50–0.55 ms** (vs `188.7 ms` cold `import numpy` = **~350×**) |
| Sci stack + `uv` + `multiprocessing`/private `/dev/shm` + `EROFS` pack tamper block + `read-only` sci analysis | **10/10 libs + `uv` · PASS** | **10/10 libs + `uv` · PASS** | **10/10 libs + `uv` · PASS** |

Both live suites verify:
- `workspace-write` live host↔guest FUSE synchronization (including POSIX atomic overwrite rename, `chmod`/`utimensat`, and protected top-level `.git` host-escape denial), Linux kernel isolation, `uid=2000`, `NoNewPrivs=1`, `Seccomp=2`, and host home invisibility.
- Bash arrays/pipes/process substitution, Python 3.14 (`venv`, `sqlite3`, Unicode, large `stdin`), Node.js 24 (`fs`/`crypto`/`http` loopback), nested `git init`/`commit`/`diff`, concurrent multi-job execution, `cgroup2` OOM & `RLIMIT_FSIZE` caps, and lazy overflow spill files with `dispose()` cleanup.
- Full scientific workflow end-to-end: OpenBLAS DGEMM, SciPy `optimize`/`fft`/`linalg`, Pandas CSV + Excel (`openpyxl`), headless Matplotlib PNG (`Agg` + DejaVu fonts), scikit-learn `Ridge`, SymPy symbolic calculus, `statsmodels` OLS, `h5py` HDF5, `networkx`, `uv`, Python 3.14 `multiprocessing.Queue`/`Pool(2)`/`SharedMemory`, cross-job `/dev/shm` isolation (`VISIBLE=False`), `/opt/krun/sci` `EROFS` tamper rejection, and `read-only` analysis mode.
- Background streaming (`readOutput()` + `observed.stdout.readFrom(0)`), instant `kill()` via `broker_cancel`, and foreground timeout (`timedOut: true`, `aborted: false`).

### 3. Verified against `@deepseek-ai/dsh@0.2.2-rc.5`

Tested directly against the published `@deepseek-ai/dsh@0.2.2-rc.5` release:
- `dsh plugin --profile web-krun add ./integrations/deepseek-harness` links in ~120 ms with zero build step and zero `allowBuilds` prompts.
- Real Cordis composition with `@deepseek-ai/dsh-tools`, `@deepseek-ai/dsh-sandbox-policy`, and `@deepseek-ai/dsh-tool-bash` runs the `bash` model tool inside the microVM and emits DeepSeek Harness's native `[sandbox: file access denied under read-only mode]` escalation prompt on denied writes.
- `dsh --profile web-krun --no-open` boots the full DeepSeek Harness Web UI cleanly and leaves zero leftover `krun-vm` processes on exit.

## Troubleshooting

- **`krun-vm` or `knix` not found**: Install the self-contained `krun` release archive (which bundles `krun`, `krun-vm`, and `knix` side-by-side in `bin/`), or set `KRUN_VM_BIN` / `KRUN_KNIX_BIN` explicitly. Run `krun doctor` to verify readiness.
- **Guest command expects `bash` on minimal Alpine**: `KrunMicroVmRuntime` automatically detects whether `bash` is installed in the guest rootfs and falls back cleanly to `/bin/sh` on minimal Alpine images.
- **Need to remove the plugin from a profile**: Run `dsh plugin --profile web-krun remove @kense-labs/dsh-krun`.
