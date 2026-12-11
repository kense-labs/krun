# krun Architecture

## Process & Trust Boundaries

```
Host OS (Windows WHP / macOS HVF)
├── krun (CLI / krun.control.v1 control server)
├── krun-vm (native libkrun VMM worker + smoltcp NAT + L3/DNS firewall + port forwarder)
├── krun-vm native-workspace-io (capability-gated host workspace lease server)
└── Private vsock mux (ports 4050–4056)
      │
      ▼
Linux MicroVM Guest (libkrunfw kernel + minimal rootfs)
└── krun-guest (PID 1 init + warm execution broker + FUSE workspace mounts)
      ├── 16-slot cgroup2 (/sys/fs/cgroup/krun-slot-*)
      ├── Per-job namespaces: PID (hidepid), Mount (MS_PRIVATE + RO locks), Net (online/loopback/offline)
      ├── Privilege drop: uid=2000, empty groups, NoNewPrivs=1, RLIMIT_NOFILE<=4096, seccomp-bpf (x86_64 & aarch64)
      └── Sparse ext4 cache volume (--cache-block -> $KRUN_CACHE_ROOT or /var/lib/krun/caches)
```

## Cold-Start Fast Path & Runtime Bundle Verification

- **Single-process cold boot (`krun-vm machine broker --name <vm> --start`)**: Starts the microVM in-process if stopped and immediately attaches the persistent multiplexed broker channel over `vsock:4050` on both Windows WHP and macOS HVF, eliminating intermediate CLI exit stalls (especially impactful under enterprise Windows EDR agents).
- **Windows WHP runtime sealing (`bundle.json`)**:
  - `krun.dll` and `libkrunfw.dll` are verified in parallel via Authenticode-normalized PE SHA-256 (`native_windows_pe.rs`, 1 MiB sequential buffers), overlapped with `rootfs.ext4` verification.
  - Optional backwards-compatible `rootfs_chunk_bytes` and `rootfs_chunk_sha256` fields in `bundle.json` enable up to 8-thread parallel chunk verification over a pinned `FILE_SHARE_READ` handle (`nNumberOfLinks == 1`, volume serial + file index verified across worker handles), cutting 461 MiB overlay verification from ~347 ms to ~50 ms.
  - Raw `machine create` hashes while copying in a single 4 MiB streaming pass (`HashingReader`), avoiding a full disk read-back.
  - Worker spawn uses `CREATE_NO_WINDOW | CREATE_SUSPENDED` with a single metadata `fsync`, a scoped `timeBeginPeriod(1)` 2 ms `WaitForSingleObject` readiness wait, and a fused `clock_sync` readiness check.
  - Set `KRUN_VM_BOOT_TRACE=1` to emit per-phase boot latency diagnostics to stderr.
- **Windows WHP diagnostics**: `krun-vm native-probe [--hypervisor-only | --diagnostics]` and `krun-vm native-enable-whp`.
- **macOS HVF runtime sealing**: `boot()` verifies `libkrun.dylib`, `libkrunfw.5.dylib`, and `krun-guest` in parallel with 1 MiB buffers and polls readiness at 2 ms intervals; repeated `machine create` calls clone the pre-unpacked rootfs via APFS `clonefile`.

## Vsock Port Map

| Port | Channel | Direction |
| --- | --- | --- |
| `4050` | Control & Warm Broker RPC (4-byte BE length-prefixed JSON frames) + Reverse TCP Tunnels | Host ↔ Guest |
| `4051` | Host Tools / Workspace FUSE I/O (`--host-tools-endpoint`) | Guest → Host |
| `4052` | Service Channel 1 (`--core-agent`) | Host ↔ Guest |
| `4053` | Service Channel 2 (`--core-broker`) | Host ↔ Guest |
| `4054` | Host Extension Channel (`/run/krun/host-ext.sock`) | Guest → Host |
| `4056` | Egress HTTP Proxy Relay (`--egress-proxy-endpoint`, supports `@<addr-file>`) | Guest → Host |

## Warm Broker RPC Operations (`krun-vm machine broker --name <vm> [--start]`)

| Operation | Description |
| --- | --- |
| `health` | Returns guest RSS, open FD count, active workspace mounts, uptime, and cache disk free space |
| `clock_sync` | Synchronizes guest wall clock (`CLOCK_REALTIME`) from host epoch milliseconds |
| `mount_workspace` / `unmount_workspace` | Dynamically mounts/unmounts a capability-token-authenticated host directory over FUSE |
| `broker_exec` | Runs one-shot command in isolated cgroup2/namespace/seccomp slot with streaming stdout/stderr and timeout/cancellation |
| `broker_cancel` | Sends `SIGKILL` to an active job's cgroup process tree |
| `session_open` / `session_stdin` / `session_resize` / `session_signal` | Long-lived interactive pipe or PTY session |
| `service_start` / `service_logs` / `service_stop` / `service_list` | Cross-turn managed background services with auto-eviction of stopped entries |
| `reclaim` | Asynchronous LRU cache pruning (skipping active leases and persistent tool dirs), `drop_caches=3`, and `FITRIM` hole-punching |
| `shutdown` | Gracefully tears down active sessions, leases, and broker loop |

## Block Volumes

- `--ro-block <HOST_IMG>:<GUEST_PATH>:<FSTYPE>`: Mounted `MS_RDONLY|MS_NOSUID|MS_NODEV` at boot and automatically locked read-only inside every job's mount namespace.
- `--cache-block <HOST_IMG>:<GUEST_PATH>`: Writable sparse ext4 cache volume automatically detected by the broker for `.tmp`, per-workspace `ext4CacheSubdirs` bind-mounts (`ws-<hash>`), LRU eviction, and `FITRIM`.
