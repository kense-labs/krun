# krun Protocol & Compatibility Guarantees

This document freezes the wire contracts covered by `krun` v1.x SemVer guarantees.

## Versioned Schemas

| Contract | File | Compatibility Guarantee |
| --- | --- | --- |
| Warm Broker RPC (`krun.broker.v1`) | [contracts/broker-rpc.schema.json](../contracts/broker-rpc.schema.json) | 4-byte big-endian length-prefixed UTF-8 JSON frames over `krun-vm machine broker --name <vm> [--start]` stdio. Additive optional request/event fields only in v1.x; no existing `op`, `type`, or error code may be removed or change semantics. |
| Host Control Plane (`krun.control.v1`) | [contracts/local-endpoints.json](../contracts/local-endpoints.json) | Local AF_UNIX / Windows local-socket JSON-RPC methods (`doctor`, `reclaim_orphans`, `egress/status`, etc.) keep backwards-compatible request/response envelopes across v1.x. |
| Builtin Tools (`krun.tools.v1`) | [contracts/builtin-tools.json](../contracts/builtin-tools.json) | Descriptor names, required parameters, and fail-closed authorization semantics remain backwards-compatible across v1.x. |
| Sealed Runtime Bundles | `krun.native-runtime.v1` / `krun.native-windows-runtime.v1` | Deterministic `bundle.json` SHA-256 manifests (`files` on Unix; `rootfs_sha256` + optional `rootfs_chunk_*` / `private_state_chunk_*` on Windows). Older sealed bundles remain verifiable by newer v1.x drivers. |

## Stable Broker Error Codes

Clients may match on the following `type: "error"` values:

- `BROKER_POOL_SATURATED` — all 16 cgroup2 warm slots are busy; callers may back off and retry.
- `BROKER_INVALID_REQUEST` — malformed JSON frame, empty `argv`, or out-of-range parameter.
- `BROKER_MOUNT_FAILED` / `BROKER_LEASE_UNKNOWN` — workspace FUSE mount or capability token rejected.
- `BROKER_SESSION_NOT_FOUND` / `BROKER_SERVICE_NOT_FOUND` — unknown session or managed service ID.

## Evolution Rules

1. **Additive only in `v1.x`**: New optional fields must default safely when omitted by older clients, and clients must ignore unknown fields in `ready` and `result` events.
2. **Capability discovery**: Clients inspect boolean flags in the initial `ready` frame (`cgroupV2`, `seccompEnabled`, `pidNamespaceIsolation`, `loopbackNetnsIsolated`, `ptySupported`, `managedServices`, `fuseBinaryFrames`) before relying on optional capabilities.
3. **Breaking changes require `v2`**: Removing or renaming an `op`, `type`, or required field requires bumping the protocol identifier (`krun.broker.v2`) and a major release (`2.0.0`).
