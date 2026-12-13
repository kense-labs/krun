<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![Release](https://img.shields.io/badge/release-v1.5.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v1.5.0)
[![CI](https://github.com/kense-labs/krun/actions/workflows/ci.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/ci.yml)
[![Formal Verification](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml/badge.svg)](https://github.com/kense-labs/krun/actions/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B%20(2024)-orange.svg)](Cargo.toml)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20WHP%20%7C%20macOS%20HVF%20%7C%20Linux%20KVM-394DF2.svg)](#核心架构)

[English](README.md) · 简体中文

[核心特性](#核心特性) · [下载与安装](#下载与安装) · [快速开始](#快速开始) · [核心架构](#核心架构) · [实测性能](#实测性能) · [形式化验证](#形式化验证) · [平台工程与隔离](#平台工程与隔离) · [构建与测试](#构建与测试)

**基于 Rust 与 [`libkrun`](https://github.com/containers/libkrun) 的跨平台硬件隔离 Linux 微虚拟机沙箱运行时**，原生支持 **Windows WHP**、**macOS Apple Silicon HVF** 与 **Linux KVM**——零 WSL、零 Docker Desktop、零虚拟网卡驱动。

## 核心特性

- **原生微虚拟机，零重型依赖**：直接运行在 WHP、HVF 与 KVM 上，无需 WSL2 或 Docker，无后台 PowerShell、无 TAP/TUN 驱动、无 Windows 防火墙弹窗。
- **亚秒级冷启动与 ~1.2 ms 暖执行**：单进程融合启动到达 FUSE 工作区首条命令仅 **153 ms**（macOS）/ **221 ms**（Linux）/ **376 ms**（Windows+EDR），开启预热后 **10–34 ms**；16 槽位 `cgroup2` 暖池全隔离调度延迟三端均为 **1.0–1.3 ms P50**。
- **高速用户态 NAT 与工作区 FUSE**：纯 Rust `smoltcp` 巨帧 NAT（`mtu=65000`，**0.66–1.38 GB/s**），内置 `A`/`AAAA` 防 DNS 重绑定与 DoT 防火墙、自动 `127.0.0.1`/`[::1]` 预览；1 MiB 二进制 FUSE-over-vsock 支持零 RTT `BIN_OP_OPEN_INLINE` 与 Windows EDR 绕过（**读最高 2.2 GB/s，Windows `ls` 提速 164×**）。
- **逐作业内核级隔离**：每个作业独占 `cgroup2` 子组（`cpu`/`memory`/`pids`/OOM）、PID/挂载/网络命名空间（`online` / `loopback` / `offline`）、非特权 `uid=2000`、`RLIMIT_FSIZE` 与原生 `x86_64`/`aarch64` `seccomp-bpf`。
- **AI Harness、E2B 与科学计算开箱即用**：官方零依赖 Rust / TypeScript / Python SDK、即插即用 [E2B Sandbox、Code Interpreter 与本地 HTTP 网关（`@kense-labs/e2b` / `krun-e2b` / `krun-e2b-server`）](docs/guides/e2b.zh-CN.md) 与 [DeepSeek Harness（`@kense-labs/dsh-krun`）](docs/guides/deepseek-harness.zh-CN.md)、只读 `/opt/krun/sci` 科学包（OpenBLAS **144–290 GFLOPS**）及持久 `KrunPythonWorker`（NumPy 矩阵乘 **0.5–1.2 ms**）。
- **形式化验证与企业治理**：**10 个 TLA+ 规约**（`0` 死锁、`49/49` 变异命中）+ **33 个 Kani 有界证明**（`0` 逃生通道），支持跨平台故障关闭 SSH Agent 转发（`--ssh-agent`，私钥永不进沙箱）、`KRUN_POLICY_FILE`、`KRUN_AUDIT_LOG`、SBOM 与 SLSA 构建出处证明。

## 下载与安装

从 [GitHub Releases (`v1.5.0`)](https://github.com/kense-labs/krun/releases/tag/v1.5.0) 下载预编译归档、`SHA256SUMS.txt` 与 `sbom.json`：

| 平台 | 发行归档 | 支持状态 |
| --- | --- | --- |
| **Windows x86_64（WHP）** | `krun-v1.5.0-windows-x86_64.zip` | **核心 GA**（真机 WHP + 企业 EDR：**37/37 E2E + 9/9 SLO**，Win32 命名管道 SSH Agent + `ssh-add -L` 实测通过） |
| **macOS Apple Silicon（HVF）** | `krun-v1.5.0-darwin-arm64.tar.gz` | **核心 GA**（真机 HVF + Seatbelt：**35/35 E2E + 9/9 SLO**，SSH Agent 实测通过） |
| **Linux x86_64（KVM）** | `krun-v1.5.0-linux-x86_64.tar.gz` | **核心 GA**（真机 KVM：**35/35 E2E + 9/9 SLO**，SSH Agent + `ssh-add -L` 实测通过） |
| **Linux aarch64（KVM）** | `krun-v1.5.0-linux-aarch64.tar.gz` | **核心 GA**（ARM64 KVM：**36/36 E2E + 10/10 SLO**，SSH Agent、Soak、SDK、E2B 与 dsh 实测通过） |

- **包管理器清单**：[`packaging/homebrew/krun.rb`](packaging/homebrew/krun.rb)（Homebrew）· [`packaging/winget/kense-labs.krun.yaml`](packaging/winget/kense-labs.krun.yaml)（WinGet）
- **SDK 与 AI Harness**：Rust（`crates/krun-client`）· TypeScript（`sdks/typescript`）· Python（`sdks/python`）· [E2B 兼容指南](docs/guides/e2b.zh-CN.md) · [DeepSeek Harness 实战教程](docs/guides/deepseek-harness.zh-CN.md)
- **完整性校验**：`shasum -a 256 -c SHA256SUMS.txt --ignore-missing` · `gh attestation verify <归档文件> -R kense-labs/krun`

## 快速开始

```bash
# 1. 检查宿主机虚拟化能力与运行时就绪状态
krun doctor
krun-vm native-probe --diagnostics

# 2. 通过暖代理在隔离微虚拟机中执行命令
krun run --harness echo -- printf 'ok\n'

# 3. 创建微虚拟机（纯 Rust NAT 防火墙、故障关闭 SSH Agent 转发、只读扩展卷与稀疏缓存盘）
krun-vm machine create --name sandbox \
  --image /path/to/rootfs.ext4 \
  --net --block-private --ssh-agent \
  --ro-block /path/to/assets.ext4:/opt/krun/assets:ext4 \
  --cache-block /path/to/cache.ext4:/var/lib/krun/caches

# 4. 单进程冷启并直连持久化暖代理（标准输入/输出 4 字节大端 JSON 帧）
krun-vm machine broker --name sandbox --start

# 5. 转发来宾本地端口或导出脱敏支持诊断包
krun-vm machine forward --name sandbox --guest-port 8080
krun support-bundle --out /tmp/krun-support.json
```

## 核心架构

[![krun 核心架构](docs/diagrams/zh/core-architecture.png)](docs/diagrams/svg/zh/core-architecture.svg)

*点击架构图可打开可编辑 SVG 源文件。*

`krun` 通过硬件虚拟化边界与私有 `vsock` 通道（`4050–4056`）将宿主控制面与不可信 Linux 执行环境彻底解耦：

- **宿主 VMM 与安全桥（`crates/krun-vm`）**：微虚拟机生命周期、封存校验、`KRUN_POLICY_FILE` / `KRUN_AUDIT_LOG`、动态 FUSE 租约、纯 Rust `smoltcp` NAT 与 DNS/DoT 防火墙及双栈 `localhost` 预览。
- **来宾 PID 1 与暖代理（`krun-guest`）**：单个静态 `musl` 二进制（`x86_64`/`aarch64`），负责 `--ro-block`/`--cache-block` 挂载、二进制 FUSE-over-vsock、PTY/托管服务及 16 槽位 `cgroup2` `clone3` 执行池。
- **SDK、控制面与工具**：`crates/krun-client`、`sdks/{typescript,python}`、`integrations/{e2b,deepseek-harness}`、`crates/{tools,runtime,backend-vm,cli,pinned-quic}`。

详细文档：[架构设计](docs/architecture.md) · [协议兼容性 (`v1`)](docs/protocol-compatibility.md) · [威胁模型](docs/threat-model.md) · [运维手册](docs/operations.md) · [安全策略](SECURITY.md)

## 实测性能

四端在全量开启 `cgroup2`、PID/挂载/网络命名空间与原生 `seccomp-bpf` 隔离下实测（Windows 开启企业 EDR；Linux aarch64 为 L2 嵌套 KVM 实测）：

| 指标 | Windows 11 x64（WHP） | macOS Apple Silicon（HVF） | Linux x86_64（KVM） | Linux aarch64（KVM，L2 嵌套） |
| --- | --- | --- | --- | --- |
| 冷启 → 首条命令（`--ephemeral` / `--start`） | **376.4 ms** min · 383.7 P50（预热 **34.4 ms**） | **130.3–157.6 ms** P50（预热 **9.8 ms**） | **221.3 ms** min · 238.2 P50（预热 **16.6 ms**） | **276.5 ms** min · **283.9–323.8 ms** P50 |
| `machine create` | **70–92 ms**（QCOW2 Overlay） | **46–59 ms**（APFS clonefile） | **18–22 ms**（`root-upper.ext4`） | **7–8 ms**（`root-upper.ext4`） |
| 暖执行池 `broker_exec`（100 次，全隔离） | **1.18–1.31 ms** P50（1.54 P99） | **1.04–1.11 ms** P50（1.68 P99） | **1.26 ms** P50（1.93 P99 · 1.11 min） | **1.00–1.04 ms** P50（**1.27–2.02 P99** · 0.78 min） |
| 100 作业并发复用（4×25，0 错误） | **62.4–64.8 ms** | **46.9–49.6 ms** | **87.7 ms** | **48.9–53.8 ms** |
| 纯 Rust `smoltcp` NAT TCP（下载 / 上传） | **663.0 / 962.7 MB/s**（`14.5×`） | **1,217.8 / 939–1,385 MB/s**（`7.8×`） | **1,236.8 / 1,294.4 MB/s**（`3.7–4.8×`） | **617–751 / 638–680 MB/s**（64M：**991 / 1,771 MB/s**） |
| FUSE-over-vsock（1 MiB 帧，读 / 写） | **408.9 / 245–255 MB/s** | **1,747–2,246 / 1,000 MB/s** | **580–662（缓冲）/ 252–375 MB/s** | **886–996 / 547–554 MB/s**（64M 读：**1,370 MB/s**） |
| 8 路并发双栈环回预览（4 MiB） | **118.2–144.0 MB/s** | **470.5–603.3 MB/s** | **177.7–229.2 MB/s** | **297.2 MB/s**（**13.5 ms**） |
| 长稳（`500 exec+50 FUSE+50 PTY`）与 20 次强杀 | **1.3 s** · FDs 9→9 · 0 行丢失 | **0.8–1.0 s** · FDs 10→10 · 0 行丢失 | **0.8 s** · FDs 10→10 · 0 行丢失 | **0.7 s** · FDs 10→10 · ΔRSS +0.2 MiB · 0 行丢失 |

<details>
<summary>展开完整基准数据与测试硬件配置</summary>

- **Windows 11 x64（WHP）**：Intel Xeon w5-2445，`libkrun` + `libkrunfw` Linux `6.18.60 x86_64`，`--net --block-private`，Ubuntu 24.04（461 MiB 核心）与 Alpine 3.24 + Python 3.14 + Node 24（256 MiB Harness），开启企业 EDR。
- **macOS Apple Silicon（HVF）**：Apple M6，`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`，`--net --block-private`，Alpine 3.24 + Python 3.14 + Node 24。
- **Linux x86_64（KVM）**：Intel Xeon Gold 5418Y（Ubuntu Linux `6.8.0`，默认 208 KiB `rmem_max`/`wmem_max`），`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 x86_64`，`--net --block-private`，Alpine 3.24 + Python 3.14 + Node 24。
- **Linux aarch64（KVM，核心 GA）**：openKylin Server 3.0（`7.0.0-2-generic aarch64`，4 KiB 页大小，硬件 EL2 嵌套 KVM `API v12`，默认非特权 `THP=madvise`），`libkrun 1.19.8` + `libkrunfw 5.6.4` Linux `6.12.115 aarch64`，Alpine 3.24 + Python 3.14 + Node 24——全量 **35/35 E2E + 10/10 L7-SLO 全部通过**（即便在 L2 嵌套 KVM 下）：冷启 **283.9–323.8 ms** P50（**276.5 ms** min，`machine start` **237 ms**）、暖 `broker_exec` **1.00–1.04 ms** P50（**1.27–2.02 ms** P99 · **0.78 ms** min）、100 作业并发 **48.9–53.8 ms**、FUSE 10 MiB **写 547.1–554.3 MB/s / 读 885.5–996.1 MB/s**（64 MiB 持续读 **1,370 MB/s**，4 线程 16 MiB **39.9 ms**）、`smoltcp` NAT **下载 616.8–750.6 MB/s / 上传 638.1–680.4 MB/s**（64 MiB 持续 **991 / 1,771 MB/s**，8 路并发 **260.0 MB/s**）、8 路双栈预览 **297.2 MB/s**（**13.5 ms**）、`reclaim` 期间 `health` **0.50–0.53 ms**、500 次执行长稳 **0.7 s**（FDs 10→10，ΔRSS +0.2 MiB）、多租户 `run_soak.py`（1,091 次执行 / 36 次 `SIGKILL` 恢复 / RSS 零增长），Rust/Python/TS SDK、DeepSeek Harness、E2B 与 `krun-v1.4.0-linux-aarch64.tar.gz` SBOM 全部验证通过。

| 补充指标 | Windows 11 x64（WHP） | macOS Apple Silicon（HVF） | Linux x86_64（KVM） |
| --- | --- | --- | --- |
| 宿主机就绪检查（`krun doctor`） | 212–244 ms | 11–15 ms | 4–19 ms |
| 预创建 VM 冷启 → 首条 `broker_exec`（`--start`） | 416–451 ms（512M）· 483–494 ms（2G） | 114–130 ms P50（104.5 min） | 223.4 ms P50（187.1 min）· 313 ms（2G+sci） |
| `machine start` / `machine stop` | 451.9 ms / 优雅 EOF（`rc=0`） | 107–138 ms / 1.0 ms EOF | 203 ms / 95 ms 落盘停机 |
| 16 MiB 标准输出流式读取（`collectOutput: false`） | 189.5 ms · ΔRSS +1.9 MiB（内存降 `22×`） | 83.9 ms · ΔRSS +8.1 MiB（内存降 `8.9×`） | 154.5 ms · ΔRSS +3.8 MiB |
| 4 线程 FUSE（16 MiB 读写）/ 只读 200 stat 暖缓存 | 105.5–110.9 ms / 0.29–0.32 ms | 21.6–25.1 ms / 0.13–0.21 ms | 55.7 ms（4T 读 625.6 MB/s）/ 0.58 ms |
| FUSE `open+read 500`（`BIN_OP_OPEN_INLINE`） | 2,115 ms（开启 EDR） | — | 214.8 ms（`listdir` 24.3 ms） |
| 8 路并发双栈环回预览（4 MiB） | 118.2–144.0 MB/s | 470.5–603.3 MB/s | 177.7–229.2 MB/s |
| 双 VM 并行隔离 / `reclaim` 期间 `health` | 941–945 ms（0 串扰）/ 0.50–0.71 ms | 321–383 ms（0 串扰）/ < 1 ms | 446 ms（0 串扰）/ 0.88–0.91 ms |
| 稀疏 ext4 回收（`reclaim` + `FITRIM`） | 122 MiB → 28 MiB（最高 94% 稀疏） | — | LRU 回收 96 MiB · `FITRIM = ok` |
| 暖池槽位 / 自动环回预览上限 | 16 槽位 · 32 端口 / 128 连接 | 16 槽位 · 32 端口 / 128 连接 | 16 槽位 · 32 端口 / 128 连接 |

</details>

## 形式化验证

核心并发协议与安全解析边界在 CI 中执行 fail-closed 机器形式化证明，零逃生通道（冻结规则见 [`verification/bmc-rules.md`](verification/bmc-rules.md)）：

- **设计层并发模型检验（TLA+ / TLC 2.19）**：`specs/tla/` 下 **10 个规约**，`0` 死锁、`100%` 动作覆盖、**49/49** 变异体命中。
- **实现层有界模型检验（Rust Kani 0.68 / CBMC 6.11）**：覆盖 `krun-vm`/`krun-guest`/`tools` 的 **33/33 harness `VERIFIED`**，包含全量 $2^{128}$ IPv6 出网地址空间、全量 $2^{96}$ `x86_64`/`aarch64` `seccomp-bpf` 系统调用元组、双架构 PE32+（`0x8664`/`0xAA64`）Authenticode 布局解析、全量 `u32 × u8` SSH Agent 协议过滤与全量 $2^{16}$ 预览端口。

<details>
<summary>展开全部 10 个 TLA+ 规约与 33 个 Kani 证明明细</summary>

#### TLA+ / TLC 并发规约

| 规约文件（`specs/tla/`） | 证明的并发机制 | 可达状态与覆盖 | 变异检验 |
| --- | --- | --- | --- |
| [`FuseBulkBarrier.tla`](specs/tla/FuseBulkBarrier.tla) | FUSE-over-vsock 4 线程双向大块屏障、TX 回滚与 RX 崩溃唤醒 | 172 / 2,660 状态 · 14/14 动作 | 3/3 `VIOLATION` |
| [`BrokerLeaseReclaim.tla`](specs/tla/BrokerLeaseReclaim.tla) | `Arc<MountedLease>` 租约钉扎、`.reclaiming` 原子淘汰、`broker_cancel`、槽位守恒 | 2,454 / 301,932 状态 · 14/14 动作 | 5/5 `VIOLATION` |
| [`DshKrunLifecycle.tla`](specs/tla/DshKrunLifecycle.tla) | `@kense-labs/dsh-krun` 单飞挂载去重、首因中止、溢出清理与销毁排空 | 5,499 / 126,067 状态 · 11/11 动作 | 5/5 `VIOLATION` |
| [`SciPackOverlayLifecycle.tla`](specs/tla/SciPackOverlayLifecycle.tla) | 只读 `--ro-block` `/opt/krun/sci`、`MS_RDONLY`、逐作业 `/dev/shm` 与线程预算 | 128 / 976 状态 · 8/8 动作 | 5/5 `VIOLATION` |
| [`FuseMetadataConcurrency.tla`](specs/tla/FuseMetadataConcurrency.tla) | 无锁 FUSE RPC、`meta_epoch`、`readdirplus` `nlookup` 双射与 `--inval-pipe` | 6,964 状态 · 100% 动作 | 5/5 `VIOLATION` |
| [`RootExt4OverlayLifecycle.tla`](specs/tla/RootExt4OverlayLifecycle.tla) | Linux 只读 `rootfs.ext4` `flock` 构建、`root-upper.ext4` 独占锁、`pivot_root` 与 `sync()` | 43 状态 · 9/9 动作 | 5/5 `VIOLATION` |
| [`E2bSandboxLifecycle.tla`](specs/tla/E2bSandboxLifecycle.tla) | E2B `timeoutEpoch` 过期定时器守卫、单飞上下文去重、FIFO 执行互斥、销毁与注册表一致 | 2,289 / 187,082 状态 · 13/13 动作 | 5/5 `VIOLATION` |
| [`E2bGatewayLifecycle.tla`](specs/tla/E2bGatewayLifecycle.tla) | E2B 本地 HTTP 网关 fail-closed 鉴权、原子 `maxSandboxes` 配额、失败回滚与无泄漏 `close()` | 646 / 8,142 状态 · 12/12 动作 | 5/5 `VIOLATION` |
| [`WindowsArm64WhpProvision.tla`](specs/tla/WindowsArm64WhpProvision.tla) | Windows x64/ARM64 WHP 启动纪元回执、EL2 固件探测、DLL 封存摘要与 PE COFF 准入 | 1,056 / 2,000 状态 · 7/7 动作 | 5/5 `VIOLATION` |
| [`SshAgentForwardLifecycle.tla`](specs/tla/SshAgentForwardLifecycle.tla) | 跨平台 SSH Agent 转发（`vsock:4058`）、`allow_ssh_agent` 策略门禁、只读 LIST/SIGN 过滤与离线挂载命名空间隔离 | 538 / 4,926 状态 · 11/11 动作 | 6/6 `VIOLATION` |

#### Rust Kani / CBMC 有界模型检验（`33/33 VERIFIED`）

| 验证目标 | 数学证明范围 | Harness 与覆盖 |
| --- | --- | --- |
| `net_nat::is_blocked_egress_ipv6` | 全量 $2^{128}$ IPv6 地址空间（环回/ULA/链路与站点本地/IPv4-mapped/NAT64/6to4） | 1 · 9/9 覆盖 |
| `net_nat` RFC 1035 DNS（`build_dns_refused_reply`/`skip_dns_name`/`extract_dns_response_records`） | 任意 `0..=32` B 报文（含 `0xC0` 指针环与截断 `RDLEN`），精确提取 `A`（$2^{32}$）/ `AAAA`（$2^{128}$） | 4 · 13/13 覆盖 |
| `net_nat` 自适应 TX 背压与单流限额 | 无界 `usize` 钳制 `[256 KiB, 2 MiB]` 与 128 KiB 单流配额 | 1 · 6/6 覆盖 |
| `net_nat` 预览端口过滤与 `BrokerPortSnooper` | 全量 $2^{16}$ TCP 端口（阻断 `< 1024` 与敏感/内部端口）+ 零分配 O(1) 帧跳过状态机 | 2 · 11/11 覆盖 |
| `native::compute_root_ext4_size_bytes` | 全量 `u64` 尺寸计算：`[64 MiB, 4 GiB]`、16 MiB 对齐、`>= 64 MiB` 裕量 | 1 · 3/3 覆盖 |
| `workspace_io`（`tools`） | Base64 往返/严格解码 + 二进制 `STAT`/`OPEN`/`CLOSE`/`OPEN_INLINE`（`<= 64 KiB`）与 `LIST`（512 KiB） | 10 · 38/38 覆盖 |
| `workspace_mount`（`krun-guest`） | 二进制 `LIST`/`OPEN_INLINE` 解码、64 位内联切片边界与 inode `nlookup` 账本 | 4 · 18/18 覆盖 |
| `broker::build_seccomp_{x86_64,aarch64}_filter` | 全量 $2^{96}$ `(arch, nr, arg0_lo)` 空间（拦截 `x32`/`CLONE_NEWUSER`/`ptrace`/`bpf`/`io_uring`，放行科学计算调用） | 2 · 13/13 覆盖 |
| `broker` 环境变量与线程预算守卫 | `[u8; 8]` 拒收 `=`/`\0`、冒号路径精确段匹配、`clamp_sci_threads`（`1..=64`） | 2 · 7/7 覆盖 |
| `protocol` 租约/挂载/缓存路径校验 | `validate_broker_lease_id`、`validate_guest_mount_path`（`/mnt/`）、`validate_cache_subdir`（防 `..`/控制字符/`\\`/超长） | 2 · 15/15 覆盖 |
| `native_windows_pe::parse_pe_layout` | 无界 `u64` PE32+（`0x8664`/`0xAA64`）Authenticode 偏移、8 字节对齐与跨架构/EXE 混淆拒止 | 2 · 9/9 覆盖 |
| `ssh_agent`（`parse_frame_header`/`classify_client_message`/`validate_ssh_agent_endpoint`） | 全量 `u32 × u8` RFC draft-miller-ssh-agent 故障关闭过滤（仅放行 LIST/SIGN）+ Unix socket 与 Windows `\\.\pipe\...` 端点校验 | 2 · 7/7 覆盖 |

</details>

## 平台工程与隔离

- **Windows WHP 与企业 EDR 适配**：Authenticode 归一化 PE SHA-256 校验（`native_windows_pe.rs`）、16 MiB 并发分片验签、`GetShortPathNameW` + 所有者独占 NTFS DACL `AF_UNIX`（`WSAEventSelect` 桥接）、`KRS1` 稀疏 ext4 + `FITRIM` 打洞，以及句柄相对 `GetFileInformationByHandleEx` 绕过 EDR 文件钩子（**`ls -la` 提速 164×**）。
- **Linux KVM 优化**：摘要键缓存只读 `rootfs.ext4` + 持久化稀疏 `root-upper.ext4` / `tmpfs` `overlayfs`（**根盘零 `virtiofs` VM Exit**）、缓冲池化 `AsyncUnixWriter` + `writev`（消除 glibc TLB 核间中断）与 `SO_SNDBUFFORCE` 自适应 NAT 背压（**1.29 GB/s**）。
- **三档网络模式与交互能力**：`online`（纯 Rust `smoltcp` NAT + `A`/`AAAA`/DoT 防火墙 + 可选 `@<addr-file>` 代理）、`loopback`（`/run/krun-loopback-netns` 断外网但保留宿主机预览）与 `offline`（按槽位隔离网络命名空间）；完整支持 `/dev/ptmx` PTY 与跨轮次托管服务。
- **跨平台 SSH Agent 安全转发（`--ssh-agent`）**：通过私有 `vsock:4058` 转发宿主机 `$SSH_AUTH_SOCK`（macOS/Linux）或 Windows OpenSSH / 1Password 命名管道（`\\.\pipe\openssh-ssh-agent`），使沙箱内 `git`/`ssh` 出站鉴权无需将私钥文件挂载入微虚拟机；宿主机桥接层对写入/锁定/扩展指令（`ADD`/`REMOVE`/`LOCK`/`EXTENSION`）一律 fail-closed 返回 `SSH_AGENT_FAILURE` 并写入 `KRUN_AUDIT_LOG`，guest 侧通过独立挂载命名空间仅向 `online` 作业暴露 `SSH_AUTH_SOCK`（`offline`/`loopback`/`sshAgent: false` 物理隔离），并受 `KRUN_POLICY_FILE` `allow_ssh_agent: false` 强制门禁。
- **企业治理**：`KRUN_POLICY_FILE` 失败关闭策略、`KRUN_AUDIT_LOG` 自动脱敏 JSONL 审计（`krun.audit.v1`）、`krun-vm native-probe --diagnostics` 与 `krun support-bundle`。

<details>
<summary>展开 Windows 与 Linux 平台痛点工程清单</summary>

| 平台痛点 | `krun` 解决方案 |
| --- | --- |
| **WSL2 脆弱性与杀软/HIPS 拦截** | 直接基于原生 WHP 启动，使用 Authenticode 归一化 PE SHA-256 校验 DLL，并通过原生 Win32/WHP 探测与启用（`native-probe` / `native-enable-whp`）；零 WSL、零 PowerShell。 |
| **企业 EDR 短命 CLI 卡顿与磁盘哈希开销** | 单进程融合 `OpenBroker`（`--start`）、硬件 SHA-256（`ring` SHA-NI/AVX2/ARMv8）、12 线程 `FILE_FLAG_OVERLAPPED` 分片验签、`CREATE_SUSPENDED` 与局部 `timeBeginPeriod(1)`。 |
| **防火墙弹窗与 TAP/TUN 驱动** | 私有 `AF_UNIX` + `vsock` 通道、宿主机用户态 NAT、预览端口严格仅绑定 `127.0.0.1` / `[::1]`（屏蔽特权与敏感端口，限制 32 端口 / 128 连接）。 |
| **DNS 重绑定、SSRF、DoT 与裸 IP 绕过** | 宿主 NAT 拦截 RFC 1035 `A`/`AAAA` 私网应答并改写为 `REFUSED`，启用域名规则时 RST 阻断 TCP-53 与 DoT TCP-853，屏蔽 RFC1918/链路本地/CGNAT，记录 `net-audit.json`。 |
| **Windows `AF_UNIX` 108 B 限制、ACL 与 `afunix.sys` 停顿** | `GetShortPathNameW` 压缩路径、受保护所有者 NTFS DACL（`D:P`）、`WSA_FLAG_NO_HANDLE_INHERIT`、`WSAEventSelect` + `Arc<OwnedWinEvent>` 桥接并自动清理死 socket。 |
| **稀疏盘防 `ENOSPC` 与 NTFS 实时缩容** | `KRS1` 稀疏 ext4（`FSCTL_SET_SPARSE`，NTFS 初始仅 ~6 MiB），透明 bind-mount `/tmp` 与缓存子目录，锁保护 `.reclaiming/` LRU 淘汰 → `syncfs` → Linux `FITRIM`（`0xC0185879`）。 |
| **FUSE 吞吐、EDR 钩子与缓存一致性** | 4 线程全双工 1 MiB 帧 + 二进制 `STAT`/`OPEN`/`CLOSE`/`LIST`/`BIN_OP_OPEN_INLINE`（`<= 64 KiB`）、`readdirplus`、`meta_epoch`、`--inval-pipe` 刷新、`GetFileInformationByHandleEx` 绕过 EDR、`read_only_files` 写保护。 |
| **`cgroup2`、`seccomp-bpf` 与休眠时钟漂移** | 16 个持久化 `cgroup2` 槽位 + `clone3(CLONE_INTO_CGROUP\|CLONE_PIDFD)`、`max_user_namespaces=0`、双架构 `seccomp-bpf`（`clone3 -> ENOSYS` 平滑兼容 glibc/Node 24/NumPy）与 `clock_sync` 即时校时。 |

</details>

## 构建与测试

依赖 Rust `>= 1.88`（Edition 2024）。

```bash
# 单元测试与 SDK 测试
cargo test --workspace -- --test-threads=4
just sdk-test

# 真机 L1–L7 端到端、安全隔离、性能 SLO、崩溃持久性与长稳压测
python3 tests/e2e/run_e2e.py --suite all
python3 tests/e2e/run_soak.py --profile quick

# 形式化验证（33 个 Kani 证明 + 10 个 TLA+/TLC 规约）
cargo kani -p krun-vm --bin krun-vm && cargo kani -p tools --lib
cargo kani -p krun-vm --bin krun-guest --harness fuse_   # Linux
for cfg in specs/tla/*.cfg; do java -cp tla2tools.jar tlc2.TLC -config "$cfg" "${cfg%.cfg}.tla"; done

# 编译宿主机发布版与静态 Linux musl 来宾二进制
cargo build --release -p krun-vm --bin krun-vm -p cli --bin krun
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl -p krun-vm --bin krun-guest
```

**运行时包与镜像构建脚本**：
- **Windows（无需 WSL）**：`.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\path\to\runtime -ChunkMiB 16`（使用内置 `rust-lld.exe`），配合 `scripts/build-windows-rootfs.py`。
- **macOS / Linux**：`./scripts/setup-libkrun-vm.sh`（支持 `--minimal` / `--sci`；macOS 可设 `KRUN_MACOS_SIGN_IDENTITY` 签名）。
- **只读科学计算包（`--ro-block`）**：`scripts/build-sci-pack.py` 构建 640 MiB `/opt/krun/sci` ext4 镜像（压缩后约 185 MiB），三端零拷贝挂载即用。

## 许可证

[MIT](LICENSE)
