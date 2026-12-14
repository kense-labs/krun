# krun Protocol & Compatibility Guarantees

This document defines the wire contracts and compatibility guarantees for `krun` `v2.0.x`.

## Versioned Schemas & Protocols

| Contract / Protocol | Spec / File | Compatibility Guarantee |
| :--- | :--- | :--- |
| **Kubernetes CRI v1** (`runtime.v1.RuntimeService` & `ImageService`) | Pure-K `h2c` HTTP/2 + gRPC + Protobuf v3 (`src/domain/cri.k`, `src/infrastructure/cri_transport.k`) | Standard Kubernetes CRI v1 over AF_UNIX (`crictl` compatible), supporting 64 concurrent `h2c` connections × 32 concurrent streams × 256 KiB payloads and async non-blocking slow RPCs (`PullImage`, `ExecSync`, `StopContainer`). |
| **CRI Streaming Protocol** (`v5.channel.k8s.io`) | Pure-K RFC 6455 WebSocket (`src/infrastructure/cri_stream.k`) | Single-use CSPRNG 64-hex TTL tokens (404 anti-replay) for interactive PTY `Exec` (channel 4 `TIOCSWINSZ` resize), `Attach`, and `PortForward`. |
| **K3s / Kiri HTTP/1.1 Surface** (`--docker-socket`) | Shared `cri_gateway.k` state machine | Covers `/_ping`, `/version`, `/images/create`, `/containers/create`, `/start`, `/json`, `/logs`, `/exec`, `/stop`, `DELETE`, and `/containers/json` for `k3s server --kiri-socket`. |
| **CNI v1.0.0** | `src/infrastructure/cri_net.k` | Standard CNI `ADD` / `DEL` plugin invocation via `CNI_COMMAND`, `CNI_CONTAINERID`, `CNI_NETNS`, `CNI_IFNAME`, `CNI_PATH`, and JSON stdin/stdout. |
| **Warm Broker RPC (`krun.broker.v1`)** | [contracts/broker-rpc.schema.json](../contracts/broker-rpc.schema.json) | 4-byte big-endian length-prefixed UTF-8 JSON frames over `krun-vm machine broker --name <vm> [--start]` stdio. 100% backwards-compatible with `v1.x` SDKs (`krun-client`, E2B, DeepSeek Harness). |
| **Host Control Plane (`krun.control.v1`)** | [contracts/local-endpoints.json](../contracts/local-endpoints.json) | Local AF_UNIX / Windows local-socket JSON-RPC methods (`doctor`, `reclaim_orphans`, `egress/status`, handoff). |
| **Builtin Tools (`krun.tools.v1`)** | [contracts/builtin-tools.json](../contracts/builtin-tools.json) | Descriptor names, required parameters, and fail-closed authorization semantics remain backwards-compatible. |
| **Sealed Runtime Bundles & Audit** | `krun.native-runtime.v1`, `krun.audit.v1`, `krun.sbom.v1` | Deterministic SHA-256 + optional HMAC-SHA256 `bundle.json` manifests, redacted JSONL audit records, and release SBOMs. |

## Stable Broker Error Codes

Clients may match on the following `type: "error"` values:

- `BROKER_POOL_SATURATED` — all 16 warm execution slots are busy; callers may back off and retry.
- `BROKER_INVALID_REQUEST` — malformed JSON frame, empty `argv`, or out-of-range parameter.
- `BROKER_MOUNT_FAILED` / `BROKER_LEASE_UNKNOWN` — workspace lease or capability token rejected.
- `BROKER_SESSION_NOT_FOUND` / `BROKER_SERVICE_NOT_FOUND` — unknown session or managed service ID.

## Evolution Rules

1. **Additive only within a major version**: New optional fields must default safely when omitted by older clients, and clients must ignore unknown fields in `ready` and `result` events.
2. **Honest capability discovery**: Clients inspect boolean flags in the initial `ready` frame (`zeroHv`, `cgroupV2`, `seccompEnabled`, `seatbeltEnabled`, `appContainerEnabled`, `pidNamespaceIsolation`, `loopbackNetnsIsolated`, `ptySupported`, `managedServices`, `fuseBinaryFrames`, `sciComputeReady`, `ociRuntimeReady`) before relying on optional OS-specific capabilities.
3. **Breaking changes require a new major protocol version**: Removing or renaming an `op`, `type`, or required field requires bumping the protocol identifier (e.g., `krun.broker.v2`).
