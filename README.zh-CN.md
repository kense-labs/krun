<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#核心架构)

[English](README.md) · 简体中文

[核心架构](#核心架构) · [Windows 实战避坑](#windows-实战避坑与工程化解决方案) · [隔离与网络](#隔离与网络治理) · [实测指标](#实测性能指标) · [工作区结构](#工作区结构) · [构建与测试](#构建与测试) · [快速开始](#快速开始)

`krun` 是基于 [`libkrun`](https://github.com/containers/libkrun)（Windows WHP、macOS Apple Silicon HVF 与 Linux KVM）、使用 Rust 编写的跨平台微虚拟机沙箱运行时。它面向 AI 智能体、开发工具链与不可信工作负载，提供硬件级虚拟化隔离与毫秒级冷/暖执行能力——在 Windows 上彻底去除 WSL 依赖，内置纯 Rust 用户态网络协议栈、FUSE-over-vsock 宿主工作区挂载与纵深来宾内核隔离。

## 核心架构

[![krun 核心架构。krun 通过 libkrun 启动硬件级隔离的 Linux 微虚拟机，来宾内运行 16 槽位 cgroup2 暖执行代理与 FUSE-over-vsock 挂载，宿主侧提供纯 Rust smoltcp NAT、L3/DNS 防火墙与安全工具桥。](docs/diagrams/zh/core-architecture.png)](docs/diagrams/svg/zh/core-architecture.svg)

点击架构图可打开可编辑的 SVG 源文件。

`krun` 通过硬件虚拟化边界与私有 `vsock` 通道（`4050–4056`）将宿主控制面与不可信 Linux 执行环境彻底解耦：

- **宿主 VMM 与安全桥（`krun-vm`）**：负责微虚拟机生命周期管理、磁盘摘要校验、`native-workspace-io` 动态工作区租约挂载、纯 Rust `smoltcp` `virtio-net` NAT 与 L3/DNS 出网防火墙、无防火墙弹窗的宿主环回端口自动转发（`127.0.0.1` 与 `::1`），并在 Windows WHP 与 macOS HVF 双端提供单进程冷启暖代理（`krun-vm machine broker --start`）及显式反向预览隧道（`krun-vm machine forward`）。在 Windows 上内置 `krun-vm native-probe` / `native-enable-whp` 以探测并引导开启 WHP。
- **来宾引导与暖执行代理（`krun-guest`）**：以单个静态链接的 `musl` 二进制（支持 `x86_64` 与 `aarch64`）运行在微虚拟机 PID 1，负责挂载 `--ro-block` 只读卷与 `--cache-block` 稀疏缓存卷、固定独立的零外网环回网络命名空间（`/run/krun-loopback-netns`）、承载二进制帧 FUSE 工作区挂载，并在 16 槽位 `cgroup2` 暖执行池内以原生架构 `seccomp-bpf`（`x86_64` 与 `aarch64`）调度隔离作业。
- **控制面与沙箱工具（`runtime`、`tools`、`cli`）**：提供跨平台本地控制服务（`krun.control.v1`）、防御符号链接/目录联接/ADS/DOS 设备穿越的工作区内置工具服务（`krun.tools.v1`）、宿主环境诊断（`krun doctor`）及可选双向证书钉扎 QUIC 传输层（`pinned-quic`，ALPN `krun-agent/1`）。

更多 `vsock` 端口映射、Broker RPC 协议与块卷规范见 [docs/architecture.md](docs/architecture.md)。

## Windows 实战避坑与工程化解决方案

在真实消费级与企业级 Windows 终端落地 Linux 微虚拟机，会遇到大量在 Linux/macOS 原型阶段完全不会暴露的底层陷阱。`krun` 将这些高频场景痛点直接收敛在运行时内部：

### 部署、终端安全软件（AV/HIPS）与零防火墙弹窗

| Windows 真实痛点 | `krun` 的工程化解决方案 |
| --- | --- |
| **WSL2 脆弱性与杀软/HIPS 拦截**：WSL2 常因 Store/MSI 缺失、Hyper-V 版本错配与 VHDX 膨胀失效；而频繁拉起 `wsl.exe`、`powershell.exe` 或未签名辅助脚本极易触发 Windows 主动防御弹窗。 | 直接基于原生 **Windows Hypervisor Platform（WHP）** 启动微虚拟机，通过屏蔽 PE 校验和与签名目录的 Authenticode 归一化 SHA-256（`native_windows_pe.rs`）校验钉扎的 `libkrun`/`libkrunfw` DLL，使签名与未签名构建共享确定性摘要；WHP 探测与引导（`native-probe` / `native-enable-whp`）采用原生 Win32/WHP 调用，**零 WSL、零后台 PowerShell**。 |
| **企业 EDR 短命 CLI 退出遥测停顿与冷启磁盘开销**：企业 EDR 代理常使短命 CLI 进程的 `ExitProcess` 额外停顿 ~2 s；叠加 460+ MiB 镜像串行 SHA-256、`create` 二次读盘校验、双次 NTFS `fsync` 与 15.625 ms 轮询，导致冷启耗时拉长至 2.6–2.9 s。 | 新增 `krun-vm machine broker --name <vm> --start` 单进程冷启直连暖代理，彻底消除中间 CLI 退出停顿；`native_windows.rs` 引入单趟流式 `HashingReader`（4 MiB 缓冲，Raw `create` 降耗 56%）、并行 DLL 校验与 16 MiB 分片并行 `rootfs.ext4` SHA-256（`bundle.json` 可选 `rootfs_chunk_bytes`/`rootfs_chunk_sha256`）、`CREATE_SUSPENDED` 单次 `fsync` 启动、局部 `timeBeginPeriod(1)` 2 ms 就绪等待及融合 `clock_sync` 探测，Windows 冷启降幅超 **81%**（`2.6–2.9 s → 416–518 ms`）。设置 `KRUN_VM_BOOT_TRACE=1` 可输出分阶段耗时。 |
| **Windows 防火墙弹窗与虚拟网卡驱动**：安装 TAP/TUN 驱动需要管理员提权，监听 `0.0.0.0` 会在首次运行时弹出 Windows 防火墙拦截框。 | 宿主机与来宾之间的控制面、FUSE 与 `virtio-net` 全部走私有 `AF_UNIX` + `vsock` 通道；NAT 完全运行在宿主机用户态；自动转发的预览端口严格仅绑定 `127.0.0.1` 与 `[::1]`，**零驱动、零防火墙弹窗、零局域网暴露**。 |

### 网络出网与宿主机 `localhost` 无缝预览

| Windows 真实痛点 | `krun` 的工程化解决方案 |
| --- | --- |
| **TSI 劫持来宾 `127.0.0.1` 与无网卡 DNS 失效**：`libkrun` TSI 会在 VMM 层拦截 socket，导致来宾内部绑定 `127.0.0.1` 与宿主机端口冲突（`EACCES`）且绕过 Linux 网络命名空间隔离；若无真实网卡，`npm`/`pip`/`curl` 又会因无 DNS 报 `EAI_AGAIN`。 | 挂载真实 `virtio-net` `eth0` 网卡并由宿主机内嵌纯 Rust `smoltcp` 用户态 NAT 驱动（`native_windows_net.rs`），通过 `GetNetworkParams` 自动读取宿主机 DNS 并提供公网兜底。来宾 `lo` 100% 留在 Linux 内核中，而 `CLONE_NEWNET` 与 `/run/krun-loopback-netns` 可在内核层彻底移除 `eth0`。 |
| **DNS 重绑定、SSRF 与裸 IP 绕过**：普通 NAT/代理易被 `127.0.0.1.nip.io` DNS 重绑定、TCP-53 回退、畸形 UDP-53 报文或直连裸 IP 绕过域名白名单。 | 宿主机用户态 NAT 解析 RFC 1035 DNS 报文，命中私网 IP 应答实时改写为 `REFUSED`，TCP-53 返回 RST，畸形 UDP-53 默认 fail-closed；`--block-private` 在 `0 ms` 阻断 RFC1918/环回/链路本地/CGNAT，启用 `--egress-allow-domains` 时阻断裸 IP 直连，并输出 `net-audit.json` 审计日志。 |
| **宿主机无法访问来宾服务、`localhost` → `::1` 与热重启 `EADDRINUSE`**：来宾内监听 `127.0.0.1`/`0.0.0.0`/`::1` 宿主机不可达；Windows 常将 `localhost` 解析为 `::1`；Linux 工作线程 `setns()` 后读 `/proc/self/net/*` 会误读主线程 root netns；异步停止转发器导致快速重启报 `EADDRINUSE`。 | `krun-guest` 使用 `/proc/thread-self/net/{tcp,tcp6}` 同时扫描 root 与 loopback 两个 netns；宿主机 `BrokerPortForwarder` 通过复用 `vsock` 反向隧道自动双栈绑定 `127.0.0.1:<port>` 与 `[::1]:<port>`，拦截特权与高危端口（`<1024`、RDP/Docker/数据库/CDP/vsock），限 32 端口 / 128 并发连接，停止时同步 `join()` 监听线程。 |
| **宿主机动态代理端口变化触发 VM 重建**：把随机宿主机代理端口写死在 VM 创建参数中，会导致跨重启 `specId` 变化并被迫冷重建虚拟机。 | `--egress-proxy-endpoint @<addr-file>` 在每次 `vsock:4056` 建连时实时读取地址文件，保持 VM 规格稳定并支持不重启虚拟机的代理端口热切换。 |

### Windows `AF_UNIX`、`afunix.sys` 与系统时钟陷阱

| Windows 真实痛点 | `krun` 的工程化解决方案 |
| --- | --- |
| **`SOCKADDR_UN.sun_path` 108 字节上限与中文/长路径失败**：深层 `C:\Users\<用户名>\AppData\Local\...` 路径极易突破 Windows `AF_UNIX` 108 字节限制，导致静默建连失败。 | `native_windows_socket.rs` 自动通过 Win32 `GetShortPathNameW` 将父目录压缩为 8.3 短路径，socket 文件名极简化（`a.sock`、`b.sock`、`c.sock`、`ctl.sock`、`n.sock`），并默认启用 `WSA_FLAG_NO_HANDLE_INHERIT`。 |
| **15.625 ms 时钟抖动、`afunix.sys` `FD_WRITE` 卡死、句柄 UAF 与残留 socket 崩溃**：轮询式桥接每次都会吃满 Windows 15.625 ms 时钟片；`afunix.sys` 在全双工 `WSAEWOULDBLOCK` 后可能丢失 `FD_WRITE` 唤醒；过早关闭 `WSAEVENT` 存在异步线程 UAF；进程强杀后残留的 `AF_UNIX` 文件会导致下次启动报 `WSAEADDRINUSE (10048)`。 | 采用单线程 `WSAEventSelect` + `WaitForMultipleObjects` 零轮询桥接（空闲 CPU ≈ 0%），在 `WSAEWOULDBLOCK` 后补 1 ms 兜底防卡死；事件句柄封装为 `Arc<OwnedWinEv>` 消除 UAF；代理 accept 遇瞬时超时自动重试；启动前探测并清理陈旧死 socket，实现强杀后自动自愈。 |

### NTFS 稀疏磁盘、FUSE 吞吐与跨系统文件系统语义

| Windows 真实痛点 | `krun` 的工程化解决方案 |
| --- | --- |
| **安装包体积 vs `npm`/`pip`/`/tmp` 报 `ENOSPC`，以及删文件不缩容**：打入数 GiB 原始镜像会让安装包暴涨；小根盘又装不下大依赖；FUSE 不适合重型工具链和可执行位；Linux 内删除文件通常不会缩小 Windows 宿主机文件，且若在 ext4 journal 落盘前执行 `FITRIM` 几乎无法回收空间。 | 分发极简 `KRS1` 稀疏 ext4 描述文件，首次启动经 Win32 `FSCTL_SET_SPARSE` 实体化（64 GiB 逻辑盘首日 NTFS 实占仅 ~6 MiB）；将 `/tmp`、`/var/tmp` 与按工作区隔离的 `ext4CacheSubdirs` 透明 bind-mount 到原生稀疏 ext4；后台非阻塞 `reclaim` 严格按 `prune_cache_dir_lru` → `sync()` + `drop_caches=3` → `syncfs(fd)` → 直接调用 Linux `FITRIM` ioctl（`0xC0185879`，零 `util-linux` 依赖）顺序向 NTFS 实时打洞缩容，同时自动保护活跃租约、`lost+found` 与持久化工具缓存。 |
| **FUSE 吞吐瓶颈、inode 内存泄漏与 NTFS 目录/路径穿越**：小块 JSON/Base64 帧拖慢大文件读写；长驻暖池缺少 `forget()` 会持续泄漏 inode；Windows 拒绝不带 `FILE_FLAG_BACKUP_SEMANTICS` 的目录重命名；NTFS 存在符号链接、目录联接/重解析点、ADS 与 DOS 设备名逃逸风险。 | 通过 `vsock:4051` 直传 **1 MiB 原始二进制数据帧**；实现 FUSE `forget()` 引用计数回收与目录 `rename` 整棵子树路径重写；Windows 目录重命名自动使用 `FILE_FLAG_BACKUP_SEMANTICS`（`crates/tools/src/path.rs`）；配合规范路径沙箱与文件级 `read_only_files` 写保护。 |
| **`libkrunfw` 不含 `squashfs` 与无 WSL 交叉编译**：上游 `libkrunfw` 内核未编入 `squashfs`；Windows 上编译静态 Linux 来宾二进制通常不得不装 WSL 或 Docker。 | 只读资产卷采用 `ext4`/`erofs`（`--ro-block`，并在每个作业内重挂 `MS_RDONLY`）；支持在纯 Windows 环境直接用 Rust 自带 `rust-lld.exe` 交叉链接静态 `x86_64-unknown-linux-musl` `krun-guest`。 |

### 长驻多作业 Linux 来宾与桌面生命周期

| Windows 真实痛点 | `krun` 的工程化解决方案 |
| --- | --- |
| **`cgroup2` 限额静默 `ENOENT` 失效**：未向 `/sys/fs/cgroup/cgroup.subtree_control` 写入 `+cpu +memory +pids +io` 即创建子 cgroup，会导致 `memory.max` / `pids.max` 静默失效，无法拦住内存泄漏或 Fork 炸弹。 | `krun-guest` 在 PID 1 初始化阶段显式激活全部控制器，在 `ready`/`health` 中回传 `cgroupControllers`，实现真实 `memory.max`、OOM 判定（`oomKilled`）、`pids.max` 限流与 `cgroup.kill` 整树清杀。 |
| **`seccomp-bpf` 误杀 glibc / Node.js 24 / NumPy 与 userns/x32 逃逸面**：对 `clone3` 返回 `EPERM` 会导致现代线程池直接崩溃；放开 `CLONE_NEWUSER` 或漏过滤 x32 ABI 会留下提权风险。 | 写入 `/proc/sys/user/max_user_namespaces=0`，双架构原生实现 `seccomp-bpf`（`x86_64` 拒绝 x32 ABI，并同步支持 `aarch64` `AUDIT_ARCH_AARCH64`），fail-closed 拦截高危系统调用（`EPERM`），并对 `clone3` 返回 `ENOSYS` 以让 glibc、NumPy/OpenBLAS 与 Node.js 24 无感回退至受过滤的 `clone`。 |
| **Windows 休眠/现代待机导致来宾时钟漂移**：宿主机休眠唤醒后微虚拟机时钟滞后，导致 TLS 证书校验与 OAuth/JWT 令牌失效。 | 提供 `clock_sync`（`clock_settime`）RPC 与 `health.guestEpochMs` 遥测，宿主机唤醒后可立即无感校时。 |

## 隔离与网络治理

- **逐作业内核级隔离**：每次 `broker_exec`、交互式会话及托管服务均运行在独立 `cgroup2` 子组（`/sys/fs/cgroup/krun-{slot,svc}-*`，支持 `cpu`/`memory`/`pids` 限额与 OOM 检测）、独立 PID 命名空间（`hidepid=2`）、私有挂载命名空间（`MS_PRIVATE`、对全部 `--ro-block` 卷内核级重挂 `MS_RDONLY`、屏蔽 `/mnt/ws` 与 `/run/krun`）、非特权 `uid=2000`、清空补充组、`PR_SET_NO_NEW_PRIVS` 以及 `RLIMIT_NOFILE <= 4096` 软硬双上限。
- **三档网络模式**：
  - `online`：经纯 Rust `smoltcp` NAT 与 L3/DNS 防火墙出网（`--block-private`、`--egress-allow-domains`、`--egress-deny-domains`、DNS 重绑定私网 IP 清洗、`net-audit.json`），支持通过 `vsock:4056` 对接 `@<addr-file>` 动态宿主机 HTTP 代理。
  - `loopback`：运行在独立的 `/run/krun-loopback-netns`（仅启用 `lo`、无 `eth0`、完全断外网），同时保持宿主机对来宾本地预览端口的可达性。
  - `offline`：进入全新 `CLONE_NEWNET`，无任何外部网卡。
- **交互式 PTY 与托管服务**：完整支持 `/dev/ptmx` 伪终端（`session_open`、`session_stdin`、`session_resize`、`session_signal` + `killpg` 进程组信号）与跨轮次后台服务（`service_start`、`service_logs`、`service_stop`、`service_list`），已停止服务自动淘汰，宿主机环回端口转发自动屏蔽特权端口与敏感端口。

## 实测性能指标

以下数据均在真机开启全量 `cgroup2`、PID/挂载/网络命名空间与原生架构 `seccomp-bpf` 隔离下实测获得：

### 冷启动与暖执行池（Windows 11 x64 WHP vs. macOS Apple Silicon HVF）

测试环境：**Windows 11 x64 WHP**（Intel Xeon w5-2445，`libkrun` + `libkrunfw` Linux `6.18.60 x86_64`，`--net --block-private`，461 MiB Ubuntu 24.04 rootfs，开启企业 EDR）与 **macOS Apple Silicon HVF**（Apple M6，`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`，Alpine 3.24 + Python 3.14 + Node 24）：

| 指标 | Windows 11 x64 WHP（优化前） | Windows 11 x64 WHP（优化后） | macOS Apple Silicon HVF |
| --- | --- | --- | --- |
| 冷启 → 首条 `broker_exec`（Raw，2 GiB） | 2,618.1 ms | **494.1 ms**（min **462.7 ms**，**-81.1%**） | **238.6 ms**（min **202.3 ms**） |
| 冷启 → 首条 `broker_exec`（Raw，512 MiB） | — | **416.1 ms**（min **399.9 ms**） | — |
| 冷启 → 首条 `broker_exec`（Overlay + 16 MiB 分片校验，2 GiB） | 2,919.2 ms | **517.6 ms**（min **510.4 ms**，**-82.3%**） | — |
| 冷启 → 首条 `broker_exec`（Overlay + 16 MiB 分片校验，512 MiB） | — | **451.1 ms**（min **422.3 ms**） | — |
| `machine create` 核心耗时（Overlay / APFS clonefile） | 82.4 ms（Overlay）/ 1,490.7 ms（Raw） | **89.9–92.3 ms**（Overlay）/ **648.4 ms**（Raw） | **260.5–332.0 ms**（APFS clonefile） |
| `machine start`（独立启动，`n=5`） | 495 ms 核心（+2,025 ms EDR 退出） | **466.9 ms** 核心 | **P50 201.8 ms**（min **196.1 ms**） |
| 暖执行池调度延迟（50 次，全加固隔离） | P50 2.39 ms · P99 17.89 ms | **P50 1.82 ms** · **P99 13.27 ms**（min **1.64 ms**） | **P50 1.61 ms** · **P99 2.32 ms**（min **1.26 ms**） |
| 单流并发复用压测（4×25 = 100 作业，0 错误） | — | **104.4 ms** 总耗时 | **79.3 ms** 总耗时 |
| `machine stop` / Broker EOF 优雅退出 | — | 优雅 EOF（`rc=0`） | **10.8 ms** stop · **1.0 ms** EOF |

### 存储 I/O、资源治理与崩溃耐受（Windows 11 x64 WHP）

| 指标 | 实测结果 |
| --- | --- |
| 工作区 FUSE-over-vsock（1 MiB 二进制帧，10 MiB 负载） | **写 243.7 MB/s** · **读 109.5 MB/s**（SHA-256 校验一致） |
| 异步 `reclaim` 期间并发 `health` 响应延迟 | **0.7 ms** |
| 稀疏 ext4 缓存盘 NTFS 实时缩容（`reclaim` + `FITRIM`） | **122 MiB → 28 MiB**（稀疏块最高回收 **94%**） |
| 暖池并发槽位 / 自动转发上限 | **16 槽位 cgroup2** · **32 端口 / 128 并发连接** |
| Core VM 硬断电耐受（20 轮强杀，SQLite WAL） | **0 行丢失 · `integrity_check = ok`** |

## 工作区结构

| Crate | 职责 |
| --- | --- |
| `crates/krun-vm` | 微虚拟机宿主驱动（`krun-vm`）与静态 Linux 来宾引导/暖代理/FUSE 守护进程（`krun-guest`） |
| `crates/tools` | 工作区路径沙箱、FUSE 宿主 I/O 服务与 `krun.tools.v1` 内置工具集 |
| `crates/runtime` | 跨平台控制面服务（`krun.control.v1`）、暖池管理、能力授权、出网准入与 `doctor` 诊断 |
| `crates/backend-vm` | 基于 `krun-vm` 实现的 `runtime::Backend` 适配层 |
| `crates/cli` | `krun` 命令行工具（`doctor`、`backends`、`serve`、`call`、`run`） |
| `crates/pinned-quic` | 可选双向证书钉扎 mTLS QUIC 传输层（`ALPN: krun-agent/1`） |

## 构建与测试

依赖 Rust `>= 1.85`（Edition 2024）。

```bash
# 运行工作区全部测试
cargo test --workspace -- --test-threads=4

# 构建宿主机二进制（krun-vm 与 krun CLI）
cargo build --release -p krun-vm --bin krun-vm
cargo build --release -p cli --bin krun

# 交叉编译静态 Linux x86-64 musl 来宾二进制
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

在 Windows 上无需 WSL，可直接使用 Rust 内置的 `rust-lld.exe` 交叉链接静态 musl `krun-guest`：

```powershell
$sysroot = (rustc --print sysroot).Trim()
$env:CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = "$sysroot\lib\rustlib\x86_64-pc-windows-msvc\bin\rust-lld.exe"
$env:RUSTFLAGS = "-C linker-flavor=ld.lld -C link-self-contained=yes -C target-feature=+crt-static"
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

在 macOS Apple Silicon（HVF）上，可通过 `./scripts/setup-libkrun-vm.sh` 从钉扎的上游 `libkrun` / `libkrunfw` 源码构建自包含离线运行时包。

## 快速开始

```bash
# 检查宿主机能力与后端就绪状态
krun doctor

# 查询 Windows Hypervisor Platform 状态与诊断（Windows x64）
krun-vm native-probe --diagnostics

# 创建微虚拟机（支持任意自定义只读块卷与稀疏缓存盘）
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# 单进程冷启并直连持久化暖代理通道（标准输入/输出 4 字节大端长度前缀 JSON 帧）
krun-vm machine broker --name sandbox --start

# 或分步启动与挂载
krun-vm machine start --name sandbox
krun-vm machine broker --name sandbox

# 将来宾本地环回端口透传到宿主标准输入/输出
krun-vm machine forward --name sandbox --guest-port 8080
```

## 许可证

[MIT](LICENSE)
