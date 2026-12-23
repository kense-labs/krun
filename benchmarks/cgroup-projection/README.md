# CRI cgroup projection on node2

2026-12-23, Ubuntu 24.04.1 x86_64, AMD EPYC 7H12, K v0.9.2, GCC -O2.
The host also ran a Kubernetes conformance campaign. The two krun builds
used identical compiler settings and the same guest ELF. The control is
db608c4cf7e80debae2085c36b28771ced145590. The candidate joins eight pure K
writers, preserving atomic file replacement and file and directory sync.

Run python3 -B tests/cri_projection.py KRUN GUEST --count 20 with a fresh
gateway, state and preloaded local image each run. Alternate AB, BA, AB, BA,
AB. Each sample times one CreateContainer RPC with connection setup after
RunPodSandbox. Check all eight files, remove each container before the next
sample and clean up the sandbox. See [raw nanoseconds](pairs65.jsonl).

| Build | Median ms | P99 ms | Worst ms |
|---|---:|---:|---:|
| Control 44ea4aa | 94.17 | 160.23 | 166.39 |
| Candidate affc3c0 | 48.67 | 78.73 | 102.88 |

Each row aggregates 100 sequential operations. P99 uses nearest rank.
The five paired median reductions were 46.57%, 47.21%, 50.61%, 47.89% and
51.15%. These timings exclude guest launch and concurrent sandbox readiness.
Eight short-lived writers may increase peak CPU and memory demand.

The [fault run](fault65.json) uses --count 4 --faults. Blocking each destination
in turn on UpdateContainerResources must produce gRPC INTERNAL and no success
event. Retrying after repair must publish the requested v1 and v2 values.
Resource metadata precedes the file writes. A failed live update can leave
partial values until retry. The eight files have no shared atomic commit.

The [Linux](proof65.txt) and [macOS](mac-proof.txt) builtin proofs cover CPU
weight bounds and saturation and the success condition on writer counts.
They do not prove filesystem durability or scheduling. The existing [launch
checks](launch.txt) cover launch exclusion and progress with their mutants.
Both Linux builds passed the eight-client single-execution test.

Linux make test first stopped at missing Zig. After staging Zig 0.16.0, the
original Linux knix returned guest status 95 for both krun binaries in the
protected-directory test. After the device fix, a UDP private-loopback
assertion still failed. The [passing Linux suite](linux-test.txt) uses
knix SHA-256 28e6c6c58e10aae4c7e99a1b3d0e15c85163dfc106e1f37ab6910143a9501c7c
with both fixes. The [macOS suite](mac-test.txt) used knix 9029f92.
