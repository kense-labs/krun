# Parallel sandbox file preparation

Linux x86_64 node2, K 0.9.2, 2026-12-23. The control is fd44045, the candidate production change is f44af42. No durability calls were removed. One worker writes the sandbox resolver and hosts in order while the calling thread installs the separate cgroup projection. Creation waits for both paths before fingerprinting, publishing or cleaning up.

Five alternating AB/BA pairs of tests/cri_projection.py with --count 20, same guest ELF and fresh local image store for each run. Each measurement includes the CreateContainer RPC connection. No StartContainer or end-to-end Pod timing is included. Coverage and conformance processes were active on this machine.

| Binary SHA prefix | Median ms | Nearest rank P99 ms | Maximum ms |
|---|---:|---:|---:|
| affc3c01 | 46.72 | 74.29 | 80.06 |
| 02be739d | 42.61 | 68.10 | 74.91 |

The candidate median was lower in all five pairs. The initial 550f980 candidate failed CreateContainer with code 13 because the typed message length prefix exceeded the channel limit. The corrected build passed eight cgroup write failures and two blocked network file cases. Missing acknowledgements and aborted workers fail closed.

The macOS and Linux make test runs used the existing suite. Additional blocked network tests from 9fdfe43 ran separately on both platforms. K v0.9.3-3-g3b7fb1f-dirty checked five uncached production postconditions. The source check binds the decision to the thread join and receive. The launch model covers admission, not all file interleavings. A non-default TLC jar threw an exception on the concurrent mutant. The configured TLC 1.8.0 completed all cases with empty queues and caught both mutants.
