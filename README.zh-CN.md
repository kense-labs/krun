<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#核心架构)

[English](README.md) · 简体中文

[核心架构](#核心架构) · [隔离与网络](#隔离与网络治理) · [实测指标](#实测性能指标) · [工作区结构](#工作区结构) · [构建与测试](#构建与测试) · [快速开始](#快速开始)

`krun` 是基于 [`libkrun`](https://github.com/containers/libkrun)（Windows WHP、macOS Apple Silicon HVF 与 Linux KVM）、使用 Rust 编写的跨平台微虚拟机沙箱运行时。它面向 AI 智能体、开发工具链与不可信工作负载，提供硬件级虚拟化隔离与毫秒级冷/暖执行能力——在 Windows 上彻底去除 WSL 依赖，内置纯 Rust 用户态网络协议栈、FUSE-over-vsock 宿主工作区挂载与纵深来宾内核隔离。

## 核心架构

[![krun 核心架构。krun 通过 libkrun 启动硬件级隔离的 Linux 微虚拟机，来宾内运行 16 槽位 cgroup2 暖执行代理与 FUSE-over-vsock 挂载，宿主侧提供纯 Rust smoltcp NAT、L3/DNS 防火墙与安全工具桥。](docs/diagrams/zh/core-architecture.png)](docs/diagrams/svg/zh/core-architecture.svg)

点击架构图可打开可编辑的 SVG 源文件。

`krun` 通过硬件虚拟化边界与私有 `vsock` 通道（`4050–4056`）将宿主控制面与不可信 Linux 执行环境彻底解耦：

- **宿主 VMM 与安全桥（`krun-vm`）**：负责微虚拟机生命周期管理、磁盘摘要校验、`native-workspace-io` 动态工作区租约挂载、纯 Rust `smoltcp` `virtio-net` NAT 与 L3/DNS 出网防火墙、无防火墙弹窗的宿主环回端口自动转发（`127.0.0.1` 与 `::1`）以及显式反向预览隧道（`krun-vm machine forward`）。在 Windows 上内置 `krun-vm whp-status` / `whp-enable` 以探测并引导开启 WHP。
- **来宾引导与暖执行代理（`krun-guest`）**：以单个静态链接的 `x86_64-unknown-linux-musl` 二进制运行在微虚拟机 PID 1，负责挂载 `--ro-block` 只读卷与 `--cache-block` 稀疏缓存卷、固定独立的零外网环回网络命名空间（`/run/krun-loopback-netns`）、承载二进制帧 FUSE 工作区挂载，并在 16 槽位 `cgroup2` 暖执行池内调度隔离作业。
- **控制面与沙箱工具（`runtime`、`tools`、`cli`）**：提供跨平台本地控制服务（`krun.control.v1`）、防御符号链接/目录联接/ADS/DOS 设备穿越的工作区内置工具服务（`krun.tools.v1`）、宿主环境诊断（`krun doctor`）及可选双向证书钉扎 QUIC 传输层（`pinned-quic`，ALPN `krun-agent/1`）。

更多 `vsock` 端口映射、Broker RPC 协议与块卷规范见 [docs/architecture.md](docs/architecture.md)。

## 隔离与网络治理

- **逐作业内核级隔离**：每次 `broker_exec`、交互式会话及托管服务均运行在独立 `cgroup2` 子组（`/sys/fs/cgroup/krun-{slot,svc}-*`，支持 `cpu`/`memory`/`pids` 限额与 OOM 检测）、独立 PID 命名空间（`hidepid`）、私有挂载命名空间（`MS_PRIVATE`、对全部 `--ro-block` 卷内核级重挂 `MS_RDONLY`、屏蔽 `/mnt/ws` 与 `/run/krun`）、非特权 `uid=2000`、清空补充组、`PR_SET_NO_NEW_PRIVS` 以及 `RLIMIT_NOFILE <= 4096` 软硬双上限。
- **强化 x86-64 `seccomp-bpf`**：阻断提权、嵌套命名空间、密钥环与高危内核面系统调用；对 x32 ABI 返回 `EPERM`；对 `clone3` 返回 `ENOSYS`，确保 glibc 线程库及 NumPy、Node.js 24 等现代运行时无感回退至受过滤的 `clone`。
- **三档网络模式**：
  - `online`：经纯 Rust `smoltcp` NAT 与 L3/DNS 防火墙出网（支持通配符域名白/黑名单、DNS 重绑定私网 IP 清洗、畸形 UDP-53 报文 fail-closed 返回 `REFUSED`、TCP-53 返回 RST、启用域名策略时阻断裸 IP 直连，并输出 `net-audit.json` 审计日志）；支持通过 `vsock:4056` 对接 `@<addr-file>` 动态宿主机 HTTP 代理。
  - `loopback`：运行在独立的 `/run/krun-loopback-netns`（仅启用 `lo`、无 `eth0`、完全断外网），同时保持宿主机对来宾本地预览端口的可达性。
  - `offline`：进入全新 `CLONE_NEWNET`，无任何外部网卡。
- **存储与工作区 I/O**：基于动态能力令牌的 FUSE-over-vsock 挂载，支持 1 MiB 原始二进制数据帧、文件级 `readOnlyFiles` 只读保护、FUSE `forget()` 引用计数回收与完整目录子树重命名（含 Windows `FILE_FLAG_BACKUP_SEMANTICS`）。`KRS1` 稀疏 ext4 缓存盘支持按工作区挂载 `ext4CacheSubdirs`、异步非阻塞 LRU 回收（自动保护活跃租约与持久化工具缓存）、`drop_caches=3` 与 `FITRIM` 实时向 NTFS 打洞缩容。
- **交互式 PTY 与托管服务**：完整支持 `/dev/ptmx` 伪终端（`session_open`、`session_stdin`、`session_resize`、`session_signal` + `killpg` 进程组信号）与跨轮次后台服务（`service_start`、`service_logs`、`service_stop`、`service_list`），已停止服务自动淘汰，宿主机环回端口转发自动屏蔽特权端口与敏感端口。

## 实测性能指标

以下数据在 Windows 11 x64（WHP，`libkrun` + `libkrunfw` Linux 6.18.60）开启全量 `cgroup2`、PID/挂载/网络命名空间与 `seccomp-bpf` 隔离下实测获得：

| 指标 | 实测结果 |
| --- | --- |
| 暖执行池调度延迟（30 次，全加固隔离） | **P50 2.39 ms** · **P99 17.89 ms** |
| 异步 `reclaim` 期间并发 `health` 响应延迟 | **0.7 ms** |
| 稀疏 ext4 缓存盘 NTFS 实时缩容（`reclaim` + `FITRIM`） | **122 MiB → 28 MiB** |
| 工作区 FUSE 数据帧 | **1 MiB 原始二进制帧**（零 JSON/Base64 拷贝） |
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

# 查询 Windows Hypervisor Platform 状态（Windows x64）
krun-vm whp-status

# 创建并启动微虚拟机（支持任意自定义只读块卷与稀疏缓存盘）
krun-vm machine create --name sandbox   --image /path/to/rootfs.ext4   --net --block-private   --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4   --cache-block /path/to/cache.ext4:/var/lib/krun/caches

krun-vm machine start --name sandbox

# 打开持久化暖代理通道（标准输入/输出 4 字节大端长度前缀 JSON 帧）
krun-vm machine broker --name sandbox

# 将来宾本地环回端口透传到宿主标准输入/输出
krun-vm machine forward --name sandbox --guest-port 8080
```

## 许可证

[MIT](LICENSE)
