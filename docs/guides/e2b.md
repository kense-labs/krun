# E2B Sandbox & Code Interpreter Compatibility (`@kense-labs/e2b` / `krun-e2b`)

English · [简体中文](e2b.zh-CN.md)

`krun` ships zero-dependency **TypeScript/Node.js** (`integrations/e2b/typescript`) and **Python 3.9+ sync/`asyncio`** (`integrations/e2b/python`) adapters that implement the **E2B Sandbox** and **E2B Code Interpreter** APIs directly on top of local Pure-K zero-HV `krun` sandboxes (**macOS Apple Silicon**, **Linux x86_64/ARM64**, **Windows x64** — zero KVM/HVF/WHP required).

## Supported E2B API surface

| API area | Methods implemented | `krun` backing primitive |
| --- | --- | --- |
| **Lifecycle, Metrics & Registry** | `Sandbox.create`, `Sandbox.connect`, `Sandbox.list` (`SandboxPaginator`), `Sandbox.kill`, `isRunning`, `getInfo`, `getMetrics`, `setTimeout`, `kill` (idempotent), `with` / `async with` / `await using` | Single-process fused `--ephemeral` boot (default), persistent `krun-vm machine` registry, and `/proc/stat`+`/proc/meminfo`+`statvfs` kernel telemetry |
| **Commands (`sandbox.commands`)** | `run` (foreground + `background: true`, `cwd`, `envs`, `user`, `stdin`, `timeout`, `onStdout`/`onStderr`, `CommandExitError`/`TimeoutError`), `start`, `list`, `connect`, `sendStdin`, `kill` | 16-slot `cgroup2` `broker_exec` (foreground, ~1.2 ms) & `session_open` (background) |
| **Filesystem (`sandbox.files`)** | `read` (`text`/`bytes`/`blob`/true O(1) chunked `stream`), `write` (auto parent dirs + >8 MiB chunking), `writeFiles`, `list(depth)`, `getInfo`, `exists`, `makeDir`, `rename`, `remove`, event-driven `watchDir` (Linux kernel `inotify`, <2 ms latency, automatic polling fallback) | Isolated guest I/O via positional argv (zero shell injection), `collectOutput: false` streaming frames, pure-stdlib `ctypes` `inotify_init1`, and optional host `workspaceDir` FUSE-over-vsock mount |
| **Interactive PTY (`sandbox.pty`)** | `create`, `sendInput` / `send_stdin`, `resize`, `connect`, `kill` | Real Linux `/dev/ptmx` PTY via `session_open(pty=true)` & `session_resize` |
| **Host Port Preview** | `sandbox.getHost(port)` / `sandbox.get_host(port)` | Automatic dual-stack host loopback forwarding (`127.0.0.1:<port>` & `[::1]:<port>`) via `BrokerPortForwarder` |
| **Code Interpreter** | `runCode` / `run_code` (stateful Python + JS + Bash, expression result `execution.text`, rich `_repr_*_()`/`display()`/auto `matplotlib` PNG, streaming callbacks, structured `ExecutionError`), `createCodeContext`, `listCodeContexts`, `restartCodeContext`, `removeCodeContext` | Persistent warm Python kernel over `session_open` (~0.4–1.1 ms per warm turn, zero Jupyter/ZMQ bloat) + `--ro-block` `/opt/krun/sci` support |
| **Templates & Local HTTP Gateway** | `scripts/build-e2b-template.py` + `registerTemplate`/`resolveTemplate`/`listTemplates`; `E2bGatewayServer` / `krun-e2b-server` (`POST/GET/DELETE /sandboxes`, `/timeout`, `/connect`, `/metrics`, `/files`, `/commands`, `/code/run`, `/host/{port}`) | Deterministic rootfs template manifests (`<stateDir>/e2b-templates/`) and zero-dependency loopback (`127.0.0.1`) HTTP gateway with timing-safe `X-API-Key` / `X-Access-Token` auth & atomic `maxSandboxes` cap |

## TypeScript / JavaScript quick start

```js
import { Sandbox } from "./integrations/e2b/typescript/src/index.mjs";

const sbx = await Sandbox.create("code-interpreter-v1", {
  timeoutMs: 120_000,
  envs: { APP_ENV: "dev" },
  metadata: { owner: "agent" },
});

try {
  // 1. Run shell commands (~1.2 ms warm)
  const out = await sbx.commands.run("uname -s && id -u");
  console.log(out.stdout);

  // 2. Write & read files (text or binary)
  await sbx.files.write("/home/user/hello.txt", "hello from krun");
  console.log(await sbx.files.read("/home/user/hello.txt"));

  // 3. Stateful Code Interpreter (~0.4–1.1 ms warm)
  await sbx.runCode("x = 21");
  const exec = await sbx.runCode("x * 2");
  console.log(exec.text); // "42"

  // 4. Expose a guest HTTP server on host localhost
  const srv = await sbx.commands.start("python3 -m http.server 18080 --bind 0.0.0.0");
  console.log(`Preview URL: http://${sbx.getHost(18080)}`);
  await srv.kill();
} finally {
  await sbx.kill();
}
```

## Python quick start (sync & `asyncio`)

```python
from krun_e2b import Sandbox

with Sandbox.create("code-interpreter-v1", timeout=120) as sbx:
    print(sbx.commands.run("uname -s").stdout)
    sbx.files.write("note.txt", "hello")
    sbx.run_code("a = 19")
    execution = sbx.run_code("a + 23")
    print(execution.text)  # "42"
```

```python
import asyncio
from krun_e2b import AsyncSandbox

async def main() -> None:
    async with await AsyncSandbox.create(timeout=120) as sbx:
        r1, r2 = await asyncio.gather(
            sbx.run_code("x = 15\nx"),
            sbx.run_code("x = x * 3\nx"),
        )
        print(r1.text, r2.text)  # 15 45

asyncio.run(main())
```

## Local E2B HTTP gateway & custom templates

```bash
# Build & register a reusable template from a Dockerfile, Docker/OCI image, tarball, or ext4 rootfs
python3 scripts/build-e2b-template.py \
  --name my-python-env \
  --from-image-file target/native-runtime/rootfs.ext4 \
  --env APP_MODE=prod --vcpus 2 --memory-mib 1024

# Launch the zero-dependency loopback E2B HTTP control plane (binds 127.0.0.1:49983)
E2B_API_KEY="local-dev-secret" node integrations/e2b/typescript/bin/krun-e2b-server.mjs --max-sandboxes 8

# Create a sandbox over HTTP (official E2B control-plane schema)
curl -sS -X POST http://127.0.0.1:49983/sandboxes \
  -H "X-API-Key: local-dev-secret" -H "Content-Type: application/json" \
  -d '{"templateID":"my-python-env","timeout":120}'
```

Full gateway contract: [`contracts/e2b-gateway.json`](../../contracts/e2b-gateway.json).

## `krun`-native extensions

- **Host directory FUSE mount**: pass `workspaceDir` (`workspace_dir` in Python) to hot-mount a host folder at `/mnt/workspace` over binary FUSE-over-vsock with optional `workspaceReadOnly: true`.
- **Zero-copy Scientific Computing Pack**: pass `sciPack` (`sci_pack` in Python) or set `KRUN_SCI_PACK=/path/to/sci-pack.ext4` to mount `/opt/krun/sci` read-only (`MS_RDONLY`) for OpenBLAS/NumPy/SciPy/Pandas/Matplotlib directly inside `runCode()`.
- **Persistent cross-process sandboxes**: pass `persistent: true` (or `machineName`) so `Sandbox.connect(sandboxId)` and `Sandbox.list()` work across separate processes.
- **Differences from hosted E2B cloud**: `krun` is local-first — `getHost(port)` binds `127.0.0.1:<port>` instead of a public cloud subdomain, and VM memory snapshot `pause()`/`resume()` is replaced by sub-second cold boot + optional persistent disks.

## Formal verification & testing

- **TLA+ / TLC (`specs/tla/E2bSandboxLifecycle.tla`)**: Exhaustively proves 5 concurrency invariants across **2,289** (small) and **187,082** (scaled-up, 979K generated) distinct states with `0` deadlocks, `13/13` actions covered, `5/5` `able-to-fail` mutants `VIOLATION`, and `0` escape hatches:
  1. `StaleTimerNeverKillsExtendedSandbox` — `setTimeout()` advances monotonic `timeoutEpoch` so stale timers never kill extended sandboxes.
  2. `SingleFlightContextUnique` — concurrent `runCode()` calls spawn at most 1 worker session per context.
  3. `ContextExecMutualExclusion` — per-context FIFO queue prevents concurrent frame interleaving on stateful Python kernels.
  4. `NoSessionLeakAfterKillOrRemove` — zero guest worker sessions leak after `removeCodeContext()` or `sandbox.kill()`.
  5. `RegistryConsistentWithLifecycle` — `Sandbox.connect()` and `Sandbox.list()` never return a draining or killed sandbox.
- **TLA+ / TLC (`specs/tla/E2bGatewayLifecycle.tla`)**: Exhaustively proves 5 gateway concurrency & security invariants across **646** (small) and **8,142** (scaled-up, 52.8K generated) distinct states with `0` deadlocks, `12/12` actions covered, `5/5` `able-to-fail` mutants `VIOLATION`, and `0` escape hatches (`AuthFailClosed`, `SandboxCapNeverExceeded`, `NoQuotaLeakOnCreateFailureOrClose`, `NoOpsOnDeletedOrClosedSandbox`, `ZeroVmLeakAfterGatewayClose`).
- **CBMC Bounded Model Checking (`tests/cbmc_proof/check.sh`)**: Exhaustively proves 17/17 Pure-K domain & CRI/OCI/policy/network invariants with 100% cover assertions and 17/17 planted-mutant detection, including `is_forwardable_guest_port` over all $2^{16}$ TCP ports, port-mapping guards, CRI Protobuf/HTTP2 parsers, and fail-closed traversal & control-character guards.
