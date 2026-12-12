# Running DeepSeek Harness (`dsh`) Inside `krun` MicroVMs

English · [简体中文](deepseek-harness.zh-CN.md)

This guide shows how to use [`@kense-labs/dsh-krun`](../../integrations/deepseek-harness) as a drop-in [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) plugin bundle so every agent shell command runs inside a hardware-isolated `krun` Linux microVM on **macOS Apple Silicon (HVF)**, **Linux (KVM)**, or **Windows x64 (WHP)** — with **zero WSL**, **zero Docker**, **zero build step**, and **~1–2 ms warm command execution**.

## What the adapter does

DeepSeek Harness ships host-shared confinement (`bwrap`/`Landlock` on Linux, `sandbox-exec` on macOS, restricted-token ACL on Windows). `@kense-labs/dsh-krun` replaces the `ctx.shell` (`ShellExecutor`) capability seam cleanly via a standard `dsh.bundle` patch ([`cordis.patch.yml`](../../integrations/deepseek-harness/cordis.patch.yml)):

- Disables host-shared `bash-sandbox`, `pwsh-sandbox`, and `tool-pwsh`.
- Enables `tool-bash` uniformly across **macOS, Linux, and Windows** (giving Windows agents a real Linux microVM shell instead of partial Windows ACL confinement).
- Mounts `krun-shell` (`@kense-labs/dsh-krun`), which lazily boots **one persistent `krun` microVM** via [`@kense-labs/krun-client`](../../sdks/typescript) and reuses its 16-slot `cgroup2` warm broker for every subsequent command.
- Syncs the session's `workspaceRoot` live over FUSE-over-vsock (`/mnt/workspace`), so host file tools (`tool-fs`) and guest shell commands see changes immediately with zero copy delay.

| DeepSeek Harness `SandboxMode` | Guest FUSE mount (`/mnt/workspace`) | Default `krun` network | Reported enforcement |
| --- | --- | --- | --- |
| `read-only` | Read-only (`EROFS` enforced in guest FUSE + host `WsIoLeaseServer`) | `offline` (isolated netns) | `full` (triggers native DSH escalation prompt on denied writes) |
| `workspace-write` | Read-write (`additionalWritableRoots` mounted at `/mnt/extra-*`) | `online` (pure-Rust `smoltcp` NAT + `--block-private` SSRF/DNS-rebind firewall) | `full` |
| `danger-full-access` | Read-write inside microVM (host OS outside workspace remains hardware-isolated) | `online` (`--block-private`) | `full` |

## Prerequisites

1. **Node.js `>= 18`** (DeepSeek Harness CLI requires Node `^24.22.3 || >=26.13.1`) and `pnpm` (used by `dsh plugin`).
2. **A `krun` runtime bundle**:
   - **macOS Apple Silicon / Linux**: run `./scripts/setup-libkrun-vm.sh` from this repository (produces `target/native-runtime/`).
   - **Windows x64 (WHP)**: run `.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\krun-runtime -ChunkMiB 16`.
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
| `networkMode` | `KRUN_DSH_NETWORK_MODE` | `auto` | `auto` (`offline` in `read-only`, `online` otherwise), `offline`, `loopback`, or `online` |
| `egressAllowDomains` | — | `[]` | Optional domain allowlist enforced by `krun`'s L3/DNS firewall |
| `egressDenyDomains` | — | `[]` | Optional domain denylist enforced by `krun`'s L3/DNS firewall |
| `timeoutMs` | `KRUN_DSH_TIMEOUT_MS` | `120000` | Default per-command timeout in ms |
| `maxTimeoutMs` | `KRUN_DSH_MAX_TIMEOUT_MS` | `600000` | Upper bound for per-call timeout overrides |
| `maxOutputBytes` | `KRUN_DSH_MAX_OUTPUT_BYTES` | `64000` | Per-stream bounded memory cap |
| `memoryMaxBytes` / `pidsMax` / `cpuQuotaPercent` / `maxFileSizeBytes` | — | unset | Optional per-command `cgroup2` and `RLIMIT_FSIZE` caps |
| `guestWorkspacePath` | — | `/mnt/workspace` | Guest mount point for the session workspace (must start with `/mnt/`) |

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

### 1. Run unit tests (no VM required)

```bash
node --test integrations/deepseek-harness/test/plugin.test.mjs
```

Verifies `BoundedStreamBuffer` tail truncation & lossy cursor tracking, host-to-guest path canonicalization & symlink rejection, `resolve()` timeout clamping, `read-only` `EROFS` denial detection, streaming `readOutput()` / `observed` / `kill()`, mutually exclusive `timedOut` vs `aborted` classification, and Cordis `apply()` / `dispose()` lifecycle.

### 2. Run live hardware microVM E2E tests

```bash
KRUN_DSH_LIVE_E2E=1 node --test integrations/deepseek-harness/test/e2e.live.test.mjs
```

Boots a real `krun` microVM and verifies:
- `workspace-write` live host↔guest FUSE synchronization, Linux kernel isolation, `uid=2000`, `NoNewPrivs=1`, `Seccomp=2`, and host `/Users` invisibility.
- Subdirectory `workdir` mapping, `additionalWritableRoots` (`/mnt/extra-0`), `stdin` piping, and `dshEnv` precedence over caller `env`.
- `read-only` mode: reads succeed while writes fail with `EROFS`, `result.sandbox = { mode: "read-only", denied: true, enforcement: "full" }`, and host files stay untouched.
- Warm pool execution latency across 10 consecutive commands (**P50 1.66 ms, min 1.39 ms** measured on Apple Silicon HVF; **P50 7.39 ms, min 7.09 ms** measured on Windows 11 x64 WHP with enterprise EDR active).
- Background streaming (`readOutput()` + `observed.stdout.readFrom(0)`) and instant `kill()` via `broker_cancel`.
- Foreground timeout (`timedOut: true`, `aborted: false`) and clean teardown with **0 leftover `krun-vm` processes**.

### 3. Verified against `@deepseek-ai/dsh@0.2.2-rc.5`

Tested directly against the published `@deepseek-ai/dsh@0.2.2-rc.5` release:
- `dsh plugin --profile web-krun add ./integrations/deepseek-harness` links in ~120 ms with zero build step and zero `allowBuilds` prompts.
- Real Cordis composition with `@deepseek-ai/dsh-tools`, `@deepseek-ai/dsh-sandbox-policy`, and `@deepseek-ai/dsh-tool-bash` runs the `bash` model tool inside the microVM and emits DeepSeek Harness's native `[sandbox: file access denied under read-only mode]` escalation prompt on denied writes.
- `dsh --profile web-krun --no-open` boots the full DeepSeek Harness Web UI cleanly and leaves zero leftover `krun-vm` processes on exit.

## Troubleshooting

- **`no guest rootfs image found`**: Set `KRUN_VM_RUNTIME_DIR` to the directory produced by `./scripts/setup-libkrun-vm.sh` (macOS/Linux) or `setup-windows-runtime.ps1` (Windows), or set `KRUN_VM_IMAGE` explicitly.
- **Guest command expects `bash` on minimal Alpine**: `KrunMicroVmRuntime` automatically detects whether `bash` is installed in the guest rootfs and falls back cleanly to `/bin/sh` on minimal Alpine images.
- **Need to remove the plugin from a profile**: Run `dsh plugin --profile web-krun remove @kense-labs/dsh-krun`.
