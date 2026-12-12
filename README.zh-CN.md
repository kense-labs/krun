<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v1.1.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v1.1.0)
[![CI](https://github.com/kense-labs/krun/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/ci.yml)
[![Formal Verification](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#核心架构)

[English](README.md) · 简体中文

[核心价值](#核心价值) · [核心架构](#核心架构) · [形式化验证](#形式化验证) · [实测性能](#实测性能) · [Windows 工程能力](#windows-工程能力) · [隔离与网络](#隔离与网络治理) · [工作区结构](#工作区结构) · [下载与安装](#下载与安装) · [快速开始](#快速开始) · [构建与测试](#构建与测试)

`krun` 是基于 [`libkrun`](https://github.com/containers/libkrun)（Windows WHP、macOS Apple Silicon HVF 与 Linux KVM）、使用 Rust 编写的跨平台微虚拟机沙箱运行时。它面向 AI 智能体、开发工具链与不可信工作负载，提供硬件级隔离、亚秒级冷启动与毫秒级暖执行环境——零 WSL、零 Docker Desktop、零虚拟网卡驱动。

## 核心价值

- **真正硬件级隔离，零重型依赖**：直接在原生 Windows x64 WHP、macOS Apple Silicon HVF 与 Linux KVM 上启动经过摘要封存的 Linux 微虚拟机；不依赖 WSL2 或 Docker，无后台 PowerShell、无 TAP/TUN 驱动、无 Windows 防火墙弹窗。
- **极致单进程亚秒冷启、毫秒暖执行与毫秒级销毁**：单进程融合启动 `krun-vm machine broker --start --image ... --inline-workspace-io --ephemeral` 将并行分片完整性校验（Unix 4 MiB / Windows 16 MiB，Linux 侧并行预加载 `libkrunfw`/`libkrun`）、零拷贝根盘（macOS 只读共享 `virtiofs` 模板 + 来宾 `overlayfs`；Linux KVM 缓存只读 `rootfs.ext4` + 持久化稀疏 `root-upper.ext4` / `tmpfs` `overlayfs`，**根盘零 `virtiofs` VM Exit**；Windows 256 MiB 封存盘 + 默认 QCOW2 Overlay）、进程内动态 FUSE 工作区服务、进程内 VMM（Windows WHP / Linux KVM）、时钟同步与零 `fork` `guestTools` 探测收敛为**单个进程**——从零到工作区 FUSE 首条命令执行低至 **152.7 ms**（P50 **157.6 ms**，macOS HVF）、**221.3 ms**（P50 **238.2 ms**，Linux KVM）与 **376.4 ms**（P50 **383.7 ms**，Windows 11 WHP 开启企业 EDR；开启可选后台 `warmup()` 感知首命令仅 **9.8–34.4 ms**；临时微虚拟机 `dispose()` 销毁低至 **2.2–3.4 ms** macOS / **31.9–33.6 ms** Linux / **145.5 ms** Windows）；16 槽位持久化 `cgroup2` 暖执行池通过单系统调用 `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)`、可复用工作线程池与按槽位钉扎的离线网络命名空间调度，**全平台全隔离延迟均收敛至 P50 1.04–1.31 ms**（macOS **1.04–1.23 ms** · Windows **1.18–1.31 ms** · Linux KVM **1.26 ms**，min **1.11 ms**，`health` RTT **0.27–0.30 ms**），每个作业均受独立 PID/挂载/网络命名空间、`RLIMIT_FSIZE` 磁盘写上限与原生 `x86_64`/`aarch64` `seccomp-bpf` 约束。
- **跨平台纯 Rust 巨帧网络与自动 `localhost` 预览**：共享纯 Rust `smoltcp` 用户态 NAT 启用 65,000 B `eth0` Jumbo-MTU（`VIRTIO_NET_F_GUEST_CSUM | GUEST_TSO4`、永久网关静态 ARP 预填、512 KiB 来宾 `tcp_rmem`、零拷贝 TX 线帧 + 自适应 socket 缓冲背压（Linux 启用 `SO_SNDBUFFORCE`/`SO_RCVBUFFORCE`，钳制 `[256 KiB, 2 MiB]`）+ 128 KiB 公平单流配额、可复用 `poll` 集合、64 位字折叠 IPv4 TCP 校验和与 1 MiB TCP 窗口 + Linux `TCP_QUICKACK`）及 L3/DNS 防火墙（Windows **单流 663.0 MB/s · 8 路并发 962.7 MB/s** · macOS **单流 1,141.8–1,384.6 MB/s · 8 路并发 1,017.7 MB/s** · Linux KVM **单流 1,236.8 MB/s · 8 路并发 1,294.4 MB/s**；支持 IPv4 `A` + IPv6 `AAAA` 防 DNS 重绑定、防 SSRF、拦截 DoT TCP/853 与域名黑白名单），内核级强制 `online` / `loopback` / `offline` 三档模式，并通过事件驱动双栈自动绑定宿主机 `127.0.0.1` 与 `[::1]` 预览端口（8 路并发 Windows **144.0 MB/s** · macOS **603.3 MB/s** · Linux KVM **177.7–229.2 MB/s**）。
- **高速动态工作区 I/O 与多语言官方 SDK**：通过 4 线程全双工流水线承载 1 MiB 原始二进制帧及二进制元数据协议（`STAT`/`OPEN`/`CLOSE`/`LIST` + 针对 `<= 64 KiB` 只读小文件的零 RTT `BIN_OP_OPEN_INLINE`、`readdirplus`、`FUSE_PARALLEL_DIROPS`、无锁宿主 RPC、Windows 句柄相对 `GetFileInformationByHandleEx` 绕过 EDR 文件钩子与逐命令 `--inval-pipe` 零陈旧缓存刷新；缓冲池化 `AsyncUnixWriter` + `writev` 批量聚合写消除 1 MiB glibc TLB 核间中断、2 MiB `AF_VSOCK` 窗口、2 MiB BDI 预读、`FOPEN_KEEP_CACHE` + `--ro-ttl-ms`/`--rw-ttl-ms`，Unix 侧 `0600` 原子套接字 / Windows 侧受保护所有者 NTFS DACL）及文件级只读锁（Windows **写 244.7–255.0 MB/s · 读 408.9 MB/s · `ls -la 500` 62.0 ms** · macOS **写 889.0–1,038.7 MB/s · 读 1,554.4–2,246.1 MB/s · `ls -la 500` 33.3 ms** · Linux KVM **写 252.0–375.3 MB/s · 缓冲读 579.5–661.7 MB/s · `ls -la 500` 41.4–57.6 ms**），配合稀疏 ext4 缓存盘与在线 `FITRIM` 打洞回收，并提供 **Rust**（`crates/krun-client`）、零依赖 **TypeScript/Node.js**（`sdks/typescript`，内置 O(N) `FrameAccumulator` 与 `collectOutput: false` 有界流式读取）与零依赖 **Python 3.9+ 同步/`asyncio`**（`sdks/python`）官方 SDK 及冻结的 `v1` 协议兼容性契约（[docs/protocol-compatibility.md](docs/protocol-compatibility.md)）。
- **AI Harness 与零拷贝科学计算开箱即用**：内置 [DeepSeek Harness（`@kense-labs/dsh-krun`）](docs/guides/deepseek-harness.zh-CN.md) 适配插件、可复现只读 `--ro-block` 科学计算扩展包（`/opt/krun/sci`：OpenBLAS/LAPACK/NumPy/SciPy/Pandas/Matplotlib/scikit-learn/SymPy/statsmodels/h5py/`uv`，逐作业私有 `/dev/shm` 与内核 `MS_RDONLY` 防篡改，三端实测 `DGEMM(1024)` **144–290 GFLOPS**）以及跨轮保活 NumPy/SciPy 的持久 `KrunPythonWorker`（256×256 矩阵乘 **0.50–1.19 ms**，较子进程提速 **150×–350×**）。
- **企业治理、可观测性与供应链验证**：支持 `KRUN_POLICY_FILE` 失败关闭宿主机策略上限、`KRUN_AUDIT_LOG` 自动脱敏 JSONL 审计日志（`krun.audit.v1`）、跨平台 `krun-vm native-probe --diagnostics` 与 `krun support-bundle` 诊断包导出，并内置 `cargo-fuzz` 模糊测试、`cargo-deny` 供应链策略、TLA+/Kani CI 门禁与企业安全/运维文档（[SECURITY.md](SECURITY.md)、[docs/threat-model.md](docs/threat-model.md)、[docs/operations.md](docs/operations.md)）。
- **形式化证明护航核心并发与安全边界**：关键并发状态机通过 **TLA+ / TLC** 穷举模型检验（`specs/tla/`，6 个规约、零死锁、100% 动作覆盖、28/28 变异检验命中），核心网络防火墙、工作区二进制与 `BIN_OP_OPEN_INLINE` 编解码器、inode `nlookup` 账本、自适应 NAT 流控、`rootfs.ext4` 尺寸计算与来宾 `seccomp-bpf`/环境净化通过 **Rust Kani / CBMC** 数学证明（25/25 harness `VERIFIED`，覆盖 `krun-vm`/`krun-guest`/`tools`，含全部 $2^{128}$ IPv6 出网地址空间与全部 $2^{96}$ `x86_64`/`aarch64` 系统调用元组）。

## 核心架构

[![krun 核心架构。多语言 SDK 与企业策略/审计治理接入基于 libkrun（WHP/HVF/KVM）的硬件级隔离 Linux 微虚拟机，来宾内运行 16 槽位 cgroup2 clone3 暖执行代理与 FUSE-over-vsock 挂载，宿主侧提供 65 KB 巨帧纯 Rust smoltcp NAT、A/AAAA DNS/DoT 防火墙与 5 项 TLA+ / 21 项 Kani 形式化证明。](docs/diagrams/zh/core-architecture.png)](docs/diagrams/svg/zh/core-architecture.svg)

点击架构图可打开可编辑的 SVG 源文件。

`krun` 通过硬件虚拟化边界与私有 `vsock` 通道（`4050–4056`）将宿主控制面与不可信 Linux 执行环境彻底解耦：

- **宿主 VMM 与安全桥（`krun-vm`）**：负责微虚拟机生命周期管理、确定性运行时包封存（`krun-vm bundle seal`）、企业策略锁（`KRUN_POLICY_FILE`）、脱敏 JSONL 审计日志（`KRUN_AUDIT_LOG`）、动态工作区 FUSE 租约（`native-workspace-io`）、跨平台纯 Rust `smoltcp` `virtio-net` NAT 与 L3/DNS/DoT 出网防火墙（`net_nat.rs`）、无防火墙弹窗的宿主环回端口自动双栈转发（`127.0.0.1` 与 `[::1]`）、单进程冷启暖代理（`krun-vm machine broker --start`）、显式反向预览隧道（`krun-vm machine forward`）及三端统一的 `krun-vm native-probe [--diagnostics]` 探针，覆盖 Windows WHP（含 `native-enable-whp`）、macOS HVF 与 Linux KVM。
- **来宾引导与暖执行代理（`krun-guest`）**：以单个静态链接的 `musl` 二进制（支持 `x86_64` 与 `aarch64`）运行在微虚拟机 PID 1，负责挂载 `--ro-block` 只读卷与 `--cache-block` 稀疏缓存卷、固定零外网环回网络命名空间（`/run/krun-loopback-netns`）、承载二进制帧 FUSE 工作区挂载，并在 16 槽位 `cgroup2` 暖执行池内以 `RLIMIT_FSIZE` 写配额与原生架构 `seccomp-bpf` 调度隔离作业。
- **多语言 SDK、控制面与沙箱工具（`krun-client`、`sdks/typescript`、`sdks/python`、`runtime`、`backend-vm`、`tools`、`cli`）**：提供 Rust、TypeScript/Node.js 与 Python（同步/`asyncio`）官方 Broker SDK、统一接入暖执行池的 `backend-vm`、跨平台本地控制服务（`krun.control.v1`）、工作区内置工具服务（`krun.tools.v1`）、宿主诊断（`krun doctor`、`krun support-bundle`）及可选双向证书钉扎 QUIC 传输层（`pinned-quic`，ALPN `krun-agent/1`）。

更多架构细节、兼容性契约、威胁模型与运维手册见 [docs/architecture.md](docs/architecture.md)、[docs/protocol-compatibility.md](docs/protocol-compatibility.md)、[docs/threat-model.md](docs/threat-model.md) 与 [docs/operations.md](docs/operations.md)。

## 形式化验证

除三端真机端到端测试外，`krun` 对**设计层并发协议（TLA+ / TLC 2.19）**与**实现层安全边界函数（Rust Kani 0.68.0 / CBMC 6.11.0 / CaDiCaL 3.0.0）**均执行了 fail-closed 机器形式化证明，所有不变量与规则经 SHA-256 冻结并完成变异检验（零逃生通道）：

### 设计层并发模型检验（TLA+ / TLC）

| 规约文件（`specs/tla/`） | 证明的并发机制 | 穷举可达状态（小规模 / 扩大规模） | 已证不变量与变异检验 |
| --- | --- | --- | --- |
| [`FuseBulkBarrier.tla`](specs/tla/FuseBulkBarrier.tla) | FUSE-over-vsock 4 线程全双工双向大块流控屏障、TX 写失败回滚与 RX 崩溃唤醒（`workspace_mount.rs`） | **172** / **2,660** 独立状态 · 14/14 动作覆盖 · 0 死锁 | `MutualExclusion`、`NoCounterLeak`、`NoSlotLeak` · **3/3** 变异体 `VIOLATION` |
| [`BrokerLeaseReclaim.tla`](specs/tla/BrokerLeaseReclaim.tla) | 暖代理 `Arc<MountedLease>` 租约引用钉扎（单调路径 `/mnt/ws/<lease>-<gen>` + `Drop` 回收）、锁保护 `.reclaiming` 原子缓存淘汰、`broker_cancel` 与 cgroup 槽位池（`broker.rs`） | **2,454** / **301,932** 独立状态（152 万生成状态）· 14/14 动作覆盖 · 0 死锁 | `NoActiveCacheEviction`、`NoTornDownLeaseUse`、`CancelNeverMissed`、`SlotConservation`、`LeaseRefConservation` · **5/5** 变异体 `VIOLATION` |
| [`DshKrunLifecycle.tla`](specs/tla/DshKrunLifecycle.tla) | `@kense-labs/dsh-krun` 单飞 FUSE 挂载去重、首因互斥中止分类（`timeout` vs `abort` vs `kill`）、溢出暂存文件清理与销毁排空（`executor.mjs`、`runtime.mjs`） | **5,499** / **126,067** 独立状态（57.8 万生成状态）· 11/11 动作覆盖 · 0 死锁 | `ExclusiveFirstCause`、`NoMountLeak`、`NoActiveJobAfterDispose`、`NoSpillLeakAfterDispose`、`SingleFlightMountDedup` · **5/5** 变异体 `VIOLATION` |
| [`SciPackOverlayLifecycle.tla`](specs/tla/SciPackOverlayLifecycle.tla) | 只读 `--ro-block` `/opt/krun/sci` 科学计算扩展包生命周期、逐作业 `MS_RDONLY` 重挂强制、逐作业私有 `/dev/shm` 隔离与 BLAS/OpenMP 线程预算激活（`broker.rs`、`runtime.mjs`） | **128** / **976** 独立状态（2,704 生成状态）· 8/8 动作覆盖 · 0 死锁 | `PackNeverWritable`、`ShmPrivatePerJob`、`SciEnvMatchesPack`、`NoBootWithMissingPack`、`NoShmLeakAfterJob` · **5/5** 变异体 `VIOLATION` |
| [`FuseMetadataConcurrency.tla`](specs/tla/FuseMetadataConcurrency.tla) | 无锁 `WorkspaceMount` 宿主 RPC、`meta_epoch` 防并发 `unlink/rename` 过期复活、`readdirplus` reserve/confirm/rollback `nlookup` 双射及同步 `--inval-pipe` 缓存失效（`workspace_mount.rs`） | **6,964** 独立状态（23,055 生成状态）· 100% 动作覆盖 · 0 死锁 | `BijectionConsistent`、`NoZeroLookupResidentInode`、`LookupBoundedByKernelRefs`、`NoInodeLeakWhenForgotten`、`NoStaleResurrection` · **5/5** 变异体 `VIOLATION` |
| [`RootExt4OverlayLifecycle.tla`](specs/tla/RootExt4OverlayLifecycle.tla) | Linux 摘要键只读 `rootfs.ext4` 模板 `flock` 构建/原子发布、逐 VM 持久化 `root-upper.ext4` 独占 `LOCK_EX\|LOCK_NB` 单写锁、来宾 `pivot_root` + `MNT_DETACH` 及停机前 `sync()` 落盘（`native.rs`、`guest.rs`、`broker.rs`） | **43** 独立状态（74 生成状态）· 9/9 动作覆盖 · 0 死锁 | `TemplateExt4NeverReadUnready`、`RoTemplateNeverMutated`、`UpperExt4SingleWriter`、`RunningVmAlwaysPivotedAndRoLower`、`StoppedVmAlwaysSyncedAndUnlocked` · **5/5** 变异体 `VIOLATION` |

### 实现层有界模型检验（Rust Kani / CBMC）

冻结规则见 [`verification/bmc-rules.md`](verification/bmc-rules.md)（**25/25** harness `VERIFIED`，覆盖 `krun-vm`/`krun-guest`/`tools`，零逃生通道）：

| 验证目标函数 | 数学证明范围 | Harness 与分支覆盖 | 变异检验 |
| --- | --- | --- | --- |
| `net_nat::is_blocked_egress_ipv6` | **全量 $2^{128}$ IPv6 地址空间**（无界）：环回、未指定、组播、ULA、链路本地、站点本地及嵌入私网 IPv4 的 IPv4-mapped / IPv4-compatible / NAT64 / 6to4 | 1 个 harness · **9/9** 覆盖 | `CAUGHT`（`net_nat.rs:97` 移除 ULA 规则） |
| `net_nat::build_dns_refused_reply` | 任意 `0..=22` 字节 RFC 1035 查询报文：零 panic/溢出/越界，精确保留 TXID/RD，置位 `QR=1` 与 `RCODE=5`，清零应答计数 | 1 个 harness · **4/4** 覆盖 | `CAUGHT`（`net_nat.rs:235` 篡改 RCODE） |
| `net_nat::skip_dns_name` 与 `extract_dns_response_records` | 任意 `0..=32` 字节畸形报文（含 `0xC0` 压缩指针环与截断 `RDLEN`）零越界 + 全量 $2^{32}$ IPv4 `A` / $2^{128}$ IPv6 `AAAA` 精确提取 | 3 个 harness · **9/9** 覆盖 | **3/3** `CAUGHT`（`net_nat.rs:248`、`277`、`303`） |
| `net_nat` 自适应 TX 背压与公平单流限额 | 无界 `usize` socket 缓冲钳制（`effective_tx_backpressure` 约束于 `[256 KiB, 2 MiB]`）、发送背压严格阻断与单流配额（`MAX_FLOW_READ_PER_TURN = 128 KiB`）零溢出 | 1 个 harness · **6/6** 覆盖 | `CAUGHT`（背压判断反转） |
| `native::compute_root_ext4_size_bytes` | 全量 `u64` 目录字节数：零溢出、严格落入 `[64 MiB, 4 GiB]`、16 MiB 对齐且未触顶时保证 `>= 64 MiB` 裕量 | 1 个 harness · **3/3** 覆盖 | CI 门禁（`krun-vm`） |
| `workspace_io::encode_b64`、`decode_b64`、二进制元数据与 `BIN_OP_OPEN_INLINE` | 全量 `0..=9` 字节 base64 无损往返、`0..=12` 字节严格解码 + 固定二进制 `STAT`/`OPEN`/`CLOSE`/`OPEN_INLINE`（`<= 64 KiB` 上限）帧往返保真与 `LIST` 512 KiB 上界 | 10 个 harness · **38/38** 覆盖 | **9/9** `CAUGHT` + CI 门禁（`tools`） |
| `workspace_mount` 二进制 `LIST`/`OPEN_INLINE` 解码、内联切片与 inode `nlookup`（`krun-guest`） | 任意 `0..=48` B `LIST` 与 19 B `OPEN_INLINE` 帧头（`<= 64 KiB`、拒收 `INLINE_FD_BIT` 冲突）、全量 64 位 `slice_inline_file` 越界防护及无界 64 位 `checked_alloc_inode` / `step_nlookup_{confirm,forget}` | 4 个 harness · **18/18** 覆盖 | CI 门禁（`krun-guest`） |
| `broker::build_seccomp_{x86_64,aarch64}_filter` | **全量 $2^{96}$ `(arch, nr, arg0_lo)` 空间**（无界）：BPF 有限步停机、架构/x32 校验、`clone3 -> ENOSYS`、`CLONE_NEWUSER`/`ptrace`/`mount`/`bpf`/`io_uring_setup -> EPERM`，科学计算系统调用（`mmap`/`shmget`/`futex`/`sched_*affinity`/`memfd_create`）`ALLOW` | 2 个 harness · **13/13** 覆盖 | **2/2** `CAUGHT`（`broker.rs` 放行 `CLONE_NEWUSER` / `ptrace`） |
| `broker::is_valid_env_entry`、`has_colon_segment` 与 `clamp_sci_threads` | 全量 `[u8; 8]` 环境变量键值校验（拒收 `=` 与 `\0`）、全量 `0..=10` 字节冒号路径精确段匹配及全量 `u8` 线程数 `0..=255` 单调钳制至 `1..=64` | 2 个 harness · **7/7** 覆盖 | **2/2** `CAUGHT`（`broker.rs` 放行 `=` / 子串误判） |

## 实测性能

以下数据均在真机开启全量 `cgroup2`、PID/挂载/网络命名空间与原生架构 `seccomp-bpf` 隔离下实测获得：

- **Windows 11 x64（WHP）**：Intel Xeon w5-2445，`libkrun` + `libkrunfw` Linux `6.18.60 x86_64`，`--net --block-private`，461 MiB Ubuntu 24.04（核心）与 256 MiB Alpine 3.24 + Python 3.14 + Node 24（融合 Harness），开启企业 EDR。
- **macOS Apple Silicon（HVF）**：Apple M6，`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`，`--net --block-private`，Alpine 3.24 + Python 3.14 + Node 24。
- **Linux x86_64（KVM）**：Intel Xeon Gold 5418Y（Ubuntu Linux `6.8.0` 宿主，默认 208 KiB `rmem_max`/`wmem_max`），`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 x86_64`，`--net --block-private`，Alpine 3.24 + Python 3.14 + Node 24。

| 指标 | Windows 11 x64（WHP） | macOS Apple Silicon（HVF） | Linux x86_64（KVM） |
| --- | --- | --- | --- |
| 宿主机就绪诊断（`krun doctor`） | **212–244 ms**（DLL 与分片镜像并行校验） | **11–15 ms** | **4–19 ms** |
| 单进程融合冷启 → FUSE 首命令（`--ephemeral` / `warmup()`） | **376.4 ms** min · **383.7 ms** P50（预热 **34.4 ms**） | **152.7–162.3 ms** min · **157.6 ms** P50（预热 **9.8 ms**） | **221.3 ms** min · **238.2 ms** P50（预热 **16.6 ms**） |
| 冷启 → 首条 `broker_exec`（`--start`，预创建 VM，512 MiB / 2 GiB） | **416.1–451.1 ms**（512M）· **483.2–494.1 ms**（2G） | **P50 114.3–130.1 ms**（min **104.5 ms**） | **P50 223.4 ms**（min **187.1 ms**）· **313.1 ms**（2G+sci） |
| `machine create` 核心耗时 | **70–92 ms**（Overlay）· **648.4 ms**（Raw） | **46–59 ms**（APFS clonefile） | **18–22 ms**（`root-upper.ext4` + 缓存只读 `rootfs.ext4`） |
| `machine start` 核心耗时 | **451.9 ms**（融合 `OpenBroker` + `clock_sync`） | **107–138 ms** | **203 ms** |
| 暖执行池调度延迟（100 次，全加固隔离） | **P50 1.18–1.31 ms** · **P99 1.42–1.54 ms**（min **1.08 ms**） | **P50 1.04–1.23 ms** · **P99 1.30–1.64 ms**（min **0.88 ms**） | **P50 1.26 ms** · **P99 1.93 ms**（min **1.11 ms**；`health` **0.27–0.30 ms**） |
| 单流并发复用压测（4×25 = 100 作业，0 错误） | **62.4–64.8 ms** 总耗时 | **46.9–49.6 ms** 总耗时 | **87.7 ms** 总耗时 |
| `machine stop` / 临时微虚拟机 `dispose()` | **145.5 ms** `dispose()` · 优雅 EOF（`rc=0`） | **2.2–3.4 ms** `dispose()` · **1.0 ms** EOF | **31.9–33.6 ms** `dispose()` · **95 ms** 落盘 stop |
| 动态 FUSE-over-vsock（1 MiB 帧，10–32 MiB 负载） | **写 244.7–255.0 MB/s** · **读 408.9 MB/s** | **写 889.0–1,038.7 MB/s** · **读 1,554.4–2,246.1 MB/s**（另支持 `virtiofs`） | **写 252.0–375.3 MB/s** · **缓冲读 579.5–661.7 MB/s**（另支持 `virtiofs`） |
| FUSE RW 元数据（`ls -la 500` / `find+stat 1000` / `open+read 500`） | **62.0 ms**（**164×**）· **120.5 ms** `find+stat` | **33.3 ms**（**40×**）· **48.1 ms** `find+stat` | **41.4–57.6 ms**（`listdir` **24.3 ms**）· **65.8 ms** `find+stat` · **214.8 ms** `open+read 500` |
| 16 MiB 标准输出流式读取（`FrameAccumulator` + `collectOutput: false`） | **189.5 ms** · **ΔRSS +1.9 MiB**（内存降 **22×**） | **83.9 ms** · **ΔRSS +8.1 MiB**（内存降 **8.9×**） | **154.5 ms** · **ΔRSS +3.8 MiB** |
| 持久 `KrunPythonWorker`（256×256 NumPy 矩阵乘） | **0.82–1.19 ms**（较子进程提速 **150–200×**） | **0.46–0.87 ms**（较子进程提速 **~180×**） | **0.50–0.55 ms**（较 `188.7 ms` 冷 `import numpy` 提速 **~350×**） |
| OpenBLAS `DGEMM(1024×1024)`（4 vCPU，`--ro-block` 科学包） | **287.2–290.1 GFLOPS**（`7.4–7.5 ms`） | **144.0 GFLOPS**（`14.9 ms`） | 稳态 **162.7–174.8 GFLOPS**（`12.3–13.2 ms`） |
| 4 线程并发 FUSE（16 MiB 读写）与只读 200 文件 stat 缓存 | **105.5–110.9 ms** · 暖 stat **0.29–0.32 ms** | **21.6–25.1 ms** · 暖 stat **0.13–0.21 ms** | **55.7 ms** · 暖 stat **0.58 ms**（4 线程 32 MiB 读 **625.6 MB/s**） |
| 纯 Rust `smoltcp` NAT TCP（`mtu=65000`，单流 / 8 路并发） | **单流 663.0 MB/s** · **8 路 962.7 MB/s**（提速 **14.5×**） | **单流 1,141.8–1,384.6 MB/s** · **8 路 1,017.7 MB/s**（提速 **7.8×**） | **单流 1,236.8 MB/s** · **8 路 1,294.4 MB/s**（提速 **3.7–4.8×**，上行 **361.1 MB/s**） |
| 8 路并发双栈环回预览（4 MiB，SHA 一致） | **118.2–144.0 MB/s**（`27.8–33.8 ms`） | **470.5–603.3 MB/s**（`6.6–8.5 ms`） | **177.7–229.2 MB/s**（`17.5–22.5 ms`） |
| 双微虚拟机并行隔离（独立 NAT 与环回预览） | **941–945 ms**（`0` 串扰） | **321–383 ms**（`0` 串扰） | **446 ms**（`0` 串扰） |
| 异步 `reclaim` 期间并发 `health` 延迟 | **0.50–0.71 ms** | **< 1 ms** | **0.88–0.91 ms** |
| 稀疏 ext4 缓存盘回收（`reclaim` + `FITRIM`） | **122 MiB → 28 MiB**（NTFS 稀疏块最高 **94%**） | — | **LRU 回收 96 MiB · `FITRIM = ok`** |
| 长稳压测与泄漏门禁（`500 exec + 50 FUSE + 50 PTY`） | **1.3 s** · **FDs 9→9** · **RSS Δ +0.2 MiB** | **0.8–1.0 s** · **FDs 10→10** · **RSS Δ +0.1 MiB** | **0.8 s** · **FDs 10→10** · **RSS Δ +0.2 MiB** |
| 暖池并发槽位 / 自动环回预览上限 | **16 槽位 cgroup2** · **32 端口 / 128 连接** | **16 槽位 cgroup2** · **32 端口 / 128 连接** | **16 槽位 cgroup2** · **32 端口 / 128 连接** |
| Core VM 硬断电耐受（20 轮强杀，SQLite WAL） | **0 行丢失 · `integrity_check = ok`** | **0 行丢失 · `integrity_check = ok`** | **0 行丢失 · `integrity_check = ok`** |

## Windows 工程能力

在真实消费级与企业级 Windows 终端运行 Linux 微虚拟机，会面临大量平台底层挑战，`krun` 将其直接收敛在运行时内部：

### 部署、终端安全软件（AV/EDR）与极速冷启

| 平台挑战 | `krun` 实现机制 |
| --- | --- |
| **WSL2 脆弱性与杀软/HIPS 拦截** | 直接基于原生 **Windows Hypervisor Platform（WHP）** 启动，通过屏蔽 PE 校验和与签名目录的 Authenticode 归一化 SHA-256（`native_windows_pe.rs`）校验钉扎的 `libkrun`/`libkrunfw` DLL，使签名与未签名构建共享确定性摘要；通过原生 Win32/WHP 调用完成探测与启用（`native-probe` / `native-enable-whp`），零 WSL、零后台 PowerShell。 |
| **企业 EDR 短命 CLI 退出停顿与冷启磁盘开销** | `krun-vm machine broker --name <vm> --start` 在单进程内通过融合的 `OpenBroker` 握手一次完成启动、时钟同步与暖代理直连，消除中间 CLI 退出停顿；结合硬件加速 SHA-256（Windows `ring` SHA-NI/AVX2、macOS ARMv8 Crypto）、4 MiB 单趟流式 `HashingReader` 拷贝、并发 `bundle seal` 封存（含 `.ext4.gz` 解压流校验）、并行 DLL 校验与单句柄 `FILE_FLAG_OVERLAPPED` 12 线程 L2-hot 256 KiB 分片并行校验 `rootfs.ext4` 与 `private-state.ext4`（`bundle.json` 可选 `rootfs_chunk_*` / `private_state_chunk_*`）、`CREATE_SUSPENDED` 单次 `fsync` 启动、局部 `timeBeginPeriod(1)` 1 ms 就绪等待与来宾异步环境及工作线程预热（`KRUN_VM_BOOT_TRACE=1` 输出分阶段耗时）。 |
| **Windows 防火墙弹窗与虚拟网卡驱动** | 控制面、FUSE 与 `virtio-net` 全部走私有 `AF_UNIX` + `vsock` 通道；NAT 完全运行在宿主机用户态；转发的预览端口严格仅绑定 `127.0.0.1` 与 `[::1]`，零驱动、零防火墙弹窗、零局域网暴露。 |

### 网络、`AF_UNIX` 与宿主机 `localhost` 无缝预览

| 平台挑战 | `krun` 实现机制 |
| --- | --- |
| **TSI `127.0.0.1` 冲突与无网卡 DNS 失效** | 挂载真实 `virtio-net` `eth0` 并由宿主机共享纯 Rust `smoltcp` 用户态 NAT 驱动（`net_nat.rs`），Windows 经 `GetNetworkParams`、Unix 经 `/etc/resolv.conf` 自动发现宿主机 DNS 并提供公网兜底；来宾 `lo` 完整保留在 Linux 内核内，`CLONE_NEWNET` 与 `/run/krun-loopback-netns` 在内核层彻底移除 `eth0`。 |
| **DNS 重绑定、SSRF、DoT 与裸 IP 绕过** | 宿主机 NAT 实时解析 RFC 1035 `A` 与 `AAAA` DNS 应答并将私网 IPv4/IPv6/IPv4-mapped 地址改写为 `REFUSED`，TCP-53 与启用域名规则时的 DoT TCP-853 均返回 RST，畸形 UDP-53 默认 fail-closed；`--block-private` 拦截 RFC1918/环回/链路本地/CGNAT，启用 `--egress-allow-domains` 时阻断裸 IP 直连，并记录 `net-audit.json`。 |
| **来宾服务预览、`localhost` → `::1` 与热重启 `EADDRINUSE`** | `krun-guest` 通过 `/proc/thread-self/net/{tcp,tcp6}` 同时扫描 root 与 loopback 两个 netns；宿主机 `BrokerPortForwarder` 通过复用 `vsock` 隧道双栈绑定 `127.0.0.1:<port>` 与 `[::1]:<port>`，屏蔽特权与敏感端口（`<1024`、RDP/Docker/数据库/CDP/vsock），限制 32 端口 / 128 并发连接，停止时同步 `join()` 监听线程；`--egress-proxy-endpoint @<addr-file>` 支持不重建 VM 热切宿主机代理端口。 |
| **`AF_UNIX` 108 字节路径上限、多用户 ACL、`afunix.sys` 卡死与残留 socket** | `native_windows_socket.rs` 通过 Win32 `GetShortPathNameW` 压缩长/中文父目录，应用受保护所有者 NTFS DACL（`D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)`）阻断继承的 `Users`/`Everyone` 访问，采用极简文件名（`a.sock`–`n.sock`）与 `WSA_FLAG_NO_HANDLE_INHERIT`；使用单线程 `WSAEventSelect` + `WaitForMultipleObjects` 桥接，配合 `Arc<OwnedWinEvent>` 句柄生命周期保护与活跃写背压自适应微让步（空闲 CPU ≈ 0%，消除 `FD_WRITE` 丢失停顿），并在启动前自动探测清理陈旧死 socket。 |

### 存储、FUSE 与 Linux 来宾生命周期

| 平台挑战 | `krun` 实现机制 |
| --- | --- |
| **轻量分发 vs `ENOSPC` 与 NTFS 实时缩容** | 通过紧凑 `KRS1` 稀疏 ext4 描述文件在首次启动时经 Win32 `FSCTL_SET_SPARSE` 实体化（64 GiB 逻辑盘初始实占仅 ~6 MiB）；将 `/tmp`、`/var/tmp` 与工作区 `ext4CacheSubdirs` 透明 bind-mount 到原生稀疏 ext4；异步 `reclaim` 严格执行锁保护原子暂存淘汰（`prune_cache_dir_lru_guarded` 在 `mounts` 锁内复核活跃租约并原子重命名至 `.reclaiming/`，锁外递归删除）→ `sync()` + `drop_caches=3` → `syncfs(fd)` → Linux `FITRIM` ioctl（`0xC0185879`，零 `util-linux` 依赖）向 NTFS 打洞回收，同时通过 `Arc<MountedLease>` 与单调挂载路径钉扎在途作业的工作区租约。 |
| **FUSE 吞吐、EDR 元数据卡顿、inode 回收与 NTFS 路径安全** | 通过 4 线程全双工流水线经 `vsock:4051` 直传 **1 MiB 原始二进制帧**与**二进制元数据操作码（`STAT`/`OPEN`/`CLOSE`/`LIST`）**，结合无锁宿主 RPC、`readdirplus` + `FUSE_PARALLEL_DIROPS`、`meta_epoch` 防过期复活、逐命令同步 `--inval-pipe` 缓存失效（0 ms 宿主→来宾一致性）、双向大块流控屏障、`AsyncUnixWriter`、`writev` 零拷贝写、2 MiB `AF_VSOCK` 与宿主 socket 缓冲、2 MiB BDI 预读、宿主定位 I/O（`seek_read`/`read_at`）及 `FOPEN_KEEP_CACHE`；Windows 侧采用句柄相对 `GetFileInformationByHandleEx`（`FileFullDirectoryRestartInfo`/`FileFullDirectoryInfo`，跳过重解析点）绕开企业 EDR 逐文件 ~2.7 ms 拦截钩子（`ls -la 500`：**10,160 ms → 62.0 ms**，提速 **164×**），目录重命名启用 `FILE_FLAG_BACKUP_SEMANTICS`（`crates/tools/src/path.rs`），并强制规范路径沙箱与文件级 `read_only_files` 写保护。 |
| **只读块卷与无 WSL 交叉构建** | 只读资产卷采用 `ext4`/`erofs`（`--ro-block`，并在每个作业内重挂 `MS_RDONLY`）；纯 Windows 环境直接使用 Rust 内置 `rust-lld.exe` 交叉链接静态 `x86_64-unknown-linux-musl` `krun-guest`。 |
| **`cgroup2`、`seccomp-bpf` 兼容性与休眠时钟漂移** | PID 1 显式激活 `+cpu +memory +pids +io` 控制器并复用 16 个持久化槽位子组（`/sys/fs/cgroup/krun-slot-0..15`），以单系统调用 `clone3(CLONE_INTO_CGROUP|CLONE_PIDFD)` 原子拉起隔离作业，结合 `SYS_pidfd_open + poll` 等待回退、预挂载 `/run/.krun-empty` 绑定遮蔽、真实 OOM 判定（`oomKilled`）、`Weak<FrameWriter>` 快速临时销毁与异常路径 `cgroup.kill` 整树清杀；设置 `max_user_namespaces=0`，双架构原生支持 `x86_64`（阻断 x32 ABI）与 `aarch64` `seccomp-bpf`，对 `clone3` 返回 `ENOSYS` 使 glibc/Node.js 24/NumPy 平滑回退至受过滤的 `clone`；通过 `clock_sync` 与融合 `OpenBroker` 即时校时。 |

## 隔离与网络治理

- **逐作业内核级隔离**：每次 `broker_exec`、交互式会话及托管服务均运行在独立 `cgroup2` 子组（`/sys/fs/cgroup/krun-{slot,svc}-*`，支持 `cpu`/`memory`/`pids` 限额与 OOM 检测）、独立 PID 命名空间（`hidepid=2`）、私有挂载命名空间（`MS_PRIVATE`、对全部 `--ro-block` 卷内核级重挂 `MS_RDONLY`、逐作业挂载独立 `tmpfs(mode=1777)` `/dev/shm` 隔离并发作业的 POSIX 共享内存、通过 `/run/.krun-empty` 遮蔽 `/mnt/ws` 与 `/run/krun`）、非特权 `uid=2000`、清空补充组、`PR_SET_NO_NEW_PRIVS`、`RLIMIT_NOFILE <= 4096`、可选 `RLIMIT_FSIZE`（`maxFileSizeBytes`）、自动激活的 `/opt/krun/sci` 科学计算只读叠加层与有界 BLAS/OpenMP 线程预算（`1..=64`），以及原生 `seccomp-bpf`。
- **三档网络模式**：
  - `online`：经纯 Rust `smoltcp` NAT 与 L3/DNS 防火墙出网（`--block-private`、`--egress-allow-domains`、`--egress-deny-domains`、DNS 重绑定私网 IP 清洗、`net-audit.json`），支持通过 `vsock:4056` 对接 `@<addr-file>` 动态宿主机 HTTP 代理。
  - `loopback`：运行在独立的 `/run/krun-loopback-netns`（仅启用 `lo`、无 `eth0`、完全断外网），同时保持宿主机对来宾本地预览端口的可达性。
  - `offline`：进入按槽位独占钉扎的隔离网络命名空间（`/run/krun-offline-netns-*`，无任何外部网卡）。
- **交互式 PTY 与托管服务**：完整支持 `/dev/ptmx` 伪终端（`session_open`、`session_stdin`、`session_resize`、`session_signal` + `killpg` 进程组信号）与跨轮次后台服务（`service_start`、`service_logs`、`service_stop`、`service_list`），已停止服务自动淘汰，宿主机环回端口转发自动屏蔽特权端口与敏感端口。

## 工作区结构

| Crate | 职责 |
| --- | --- |
| `crates/krun-vm` | 微虚拟机宿主驱动（`krun-vm`）、企业策略锁与脱敏审计（`policy.rs`）、共享 `smoltcp` NAT 与端口转发器（`net_nat.rs`）、RFC 1035 DNS 解析器（`dns.rs`）及静态 Linux 来宾守护进程（`krun-guest`） |
| `crates/krun-client` | 强类型持久化暖代理 Rust SDK（`krun.broker.v1`，协议定义见 [contracts/broker-rpc.schema.json](contracts/broker-rpc.schema.json)） |
| `sdks/typescript` 与 `sdks/python` | 零依赖 Node.js/TypeScript ESM SDK 与 Python 3.9+ 同步/`asyncio` SDK（支持 PTY、流式输出、托管服务与 `WsIoLeaseServer`） |
| `integrations/deepseek-harness` | 开箱即用的 [DeepSeek Harness（`dsh`）](https://github.com/deepseek-ai/deepseek-harness) `ctx.shell` 微虚拟机插件包（`@kense-labs/dsh-krun`）、持久 `KrunPythonWorker` 与只读 `--ro-block` `/opt/krun/sci` 科学计算包集成（详见[实战教程](docs/guides/deepseek-harness.zh-CN.md)） |
| `crates/tools` | 工作区路径沙箱、FUSE 宿主 I/O 服务与 `krun.tools.v1` 内置工具集 |
| `crates/runtime` | 跨平台控制面服务（`krun.control.v1`）、能力授权、出网准入与 `doctor` 诊断 |
| `crates/backend-vm` | 基于 `krun-client::BrokerClient` 实现的 `runtime::Backend` 适配层 |
| `crates/cli` | `krun` 命令行工具（`doctor`、`backends`、`serve`、`call`、`run`、`support-bundle`） |
| `crates/pinned-quic` | 可选双向证书钉扎 mTLS QUIC 传输层（`ALPN: krun-agent/1`） |

## 下载与安装

从 [GitHub Releases (`v1.1.0`)](https://github.com/kense-labs/krun/releases/tag/v1.1.0) 获取预编译归档、校验清单（`SHA256SUMS.txt`）与供应链清单（`sbom.json`）：

| 平台 | 发行归档 | 支持级别 |
| --- | --- | --- |
| **Windows x86_64（WHP）** | `krun-v1.1.0-windows-x86_64.zip` | **生产就绪 / 核心 GA**（真机 WHP + 企业 EDR 实测通过） |
| **macOS Apple Silicon（HVF）** | `krun-v1.1.0-darwin-arm64.tar.gz` | **生产就绪 / 核心 GA**（真机 HVF 实测通过） |
| **Linux x86_64（KVM）** | `krun-v1.1.0-linux-x86_64.tar.gz` | **生产就绪 / 核心 GA**（真机 KVM 实测通过） |
| **Linux aarch64（KVM）** | `krun-v1.1.0-linux-aarch64.tar.gz` | 实验支持（CI 交叉构建，待 ARM64 裸机实测） |

> **当前发布状态**：`main`（`v1.1.0+`）已包含全部核心与 Linux KVM 全栈性能优化（缓存只读 `rootfs.ext4` + 持久化稀疏 `root-upper.ext4` 叠加层、缓冲池化 `AsyncUnixWriter` + `writev`、零 RTT `BIN_OP_OPEN_INLINE`、`SO_SNDBUFFORCE` 与自适应 NAT 背压、FUSE 二进制元数据与 EDR 绕过、流式内存、临时微虚拟机极速销毁、DeepSeek Harness 与只读科学计算扩展包、`KrunPythonWorker`）及全部 CI 与形式化门禁（6 个 TLA+ 规约 + 25 个 Kani 证明）。企业级外部公开分发所需的组织证书（macOS `notarytool` 公证与 Windows EV Authenticode 签名 Secrets）、24 小时多租户长稳压测与 Linux `aarch64` 裸机验证留待下游签名发布环节按需启用。

每个归档内置 `krun`、`krun-vm`、静态链接 `krun-guest`、`contracts/` 与 `sbom.json`（Unix 归档另含 `krun-tools` 与 `krun-tools-probe`），并附带 GitHub Build Provenance 供应链证明（`gh attestation verify`）。

```bash
# 使用 SHA256SUMS.txt 校验归档完整性（macOS / Linux）
shasum -a 256 -c SHA256SUMS.txt --ignore-missing   # 或：sha256sum -c --ignore-missing SHA256SUMS.txt

# 通过 GitHub CLI 校验 SLSA Build Provenance 构建出处证明
gh attestation verify krun-v1.1.0-darwin-arm64.tar.gz -R kense-labs/krun
```

- **包管理器清单**：仓库内置即用清单 [`packaging/homebrew/krun.rb`](packaging/homebrew/krun.rb)（macOS / Linux Homebrew）与 [`packaging/winget/kense-labs.krun.yaml`](packaging/winget/kense-labs.krun.yaml)（Windows x64 WinGet）。
- **官方多语言 SDK**：可直接通过 Rust（`crates/krun-client`）、零依赖 TypeScript/Node.js ESM（`sdks/typescript`）或零依赖 Python 3.9+ 同步/`asyncio`（`sdks/python`）接入持久化暖执行代理。
- **DeepSeek Harness（`dsh`）开箱即用适配案例**：两步接入 [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness)（`dsh plugin --profile web-krun add ./integrations/deepseek-harness`），全平台启用硬件级微虚拟机隔离与 1–2 ms 暖执行——详见 [DeepSeek Harness 适配教程](docs/guides/deepseek-harness.zh-CN.md)。

## 快速开始

```bash
# 检查宿主机能力与后端就绪状态
krun doctor

# 经暖代理在隔离微虚拟机中执行单次命令
krun run --harness echo -- printf 'ok\n'

# 封存 Windows 或 Unix 运行时目录为 bundle.json（Windows 默认 16 MiB 并行校验分片）
krun-vm bundle seal --dir /path/to/runtime --chunk-mib 16

# 查询原生虚拟化状态与诊断（Windows WHP / macOS HVF / Linux KVM）
krun-vm native-probe --diagnostics

# 导出自动脱敏的支持诊断包
krun support-bundle --out /tmp/krun-support.json

# 创建微虚拟机（纯 Rust NAT 防火墙、只读资产卷与稀疏缓存盘）
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# 单进程冷启并直连持久化暖代理通道（标准输入/输出 4 字节大端长度前缀 JSON 帧）
krun-vm machine broker --name sandbox --start

# 将来宾本地环回端口透传到宿主标准输入/输出
krun-vm machine forward --name sandbox --guest-port 8080
```

## 构建与测试

依赖 Rust `>= 1.88`（Edition 2024）。

```bash
# 运行工作区全部单元测试
cargo test --workspace -- --test-threads=4

# 运行形式化证明（Rust Kani 有界模型检验 + TLA+/TLC 并发模型检验）
cargo kani -p krun-vm --bin krun-vm
cargo kani -p krun-vm --bin krun-guest --harness fuse_   # Linux 环境
cargo kani -p tools --lib
java -cp tla2tools.jar tlc2.TLC -config specs/tla/FuseBulkBarrier.cfg specs/tla/FuseBulkBarrier.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/BrokerLeaseReclaim.cfg specs/tla/BrokerLeaseReclaim.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/DshKrunLifecycle.cfg specs/tla/DshKrunLifecycle.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/SciPackOverlayLifecycle.cfg specs/tla/SciPackOverlayLifecycle.tla
java -cp tla2tools.jar tlc2.TLC -config specs/tla/FuseMetadataConcurrency.cfg specs/tla/FuseMetadataConcurrency.tla

# 运行实机 L1–L7 端到端、安全隔离、性能 SLO、崩溃持久性与多租户长稳压测集
python3 tests/e2e/run_e2e.py --suite all     # 或：just e2e-all
python3 tests/e2e/run_soak.py --profile quick  # 或：--profile 24h
just sdk-test                                # TypeScript 与 Python SDK 单元测试

# 构建宿主机二进制（krun-vm 与 krun CLI）
cargo build --release -p krun-vm --bin krun-vm
cargo build --release -p cli --bin krun

# 交叉编译静态 Linux x86-64 musl 来宾二进制
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

在 Windows 上无需 WSL，可直接运行 `scripts/setup-windows-runtime.ps1` 构建 `krun-vm.exe`、`krun.exe`，调用 Rust 内置 `rust-lld.exe` 交叉链接静态 `x86_64-unknown-linux-musl` `krun-guest`，并按 16 MiB 并行分片封存 `bundle.json`：

```powershell
.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\path\to\runtime -ChunkMiB 16
```

在 macOS Apple Silicon（HVF）与 Linux（`x86_64` GA / `aarch64` 实验支持 KVM）上，均可直接运行 `./scripts/setup-libkrun-vm.sh` 从 SHA-256 钉扎的上游 `libkrun`（`--features blk,net`）、`libkrunfw` 与 Alpine 3.24 minirootfs 一键构建自包含离线运行时包（传入 `--minimal` 跳过 Python/Node/Git 烘焙，传入 `--sci` 直接烘焙科学计算 Python 栈；macOS 上可设置 `KRUN_MACOS_SIGN_IDENTITY` 使用 `Developer ID Application` 证书签名）。`scripts/build-windows-rootfs.py` 支持从 SHA-256 钉扎的 Alpine 3.24 与静态 musl `krun-guest` 确定性构建 Windows WHP `rootfs.ext4`（可选 `--sci`）与稀疏 `private-state.ext4.gz`；`scripts/build-sci-pack.py` 可独立构建 640 MiB 只读 ext4 `--ro-block` 科学计算扩展包（`/opt/krun/sci`，压缩后约 185 MiB），三端零拷贝挂载即用。

## 许可证

[MIT](LICENSE)
