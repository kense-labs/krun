<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![版本](https://img.shields.io/badge/release-v2.0.1-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v2.0.1)
[![CI](https://img.shields.io/badge/CI-4%E5%B9%B3%E5%8F%B0%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![形式化验证](https://img.shields.io/badge/%E5%BD%A2%E5%BC%8F%E5%8C%96%E9%AA%8C%E8%AF%81-17%20CBMC%20%2B%2013%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![语言](https://img.shields.io/badge/%E8%AF%AD%E8%A8%80-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![平台](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#真机基准与全平台-ga-门禁矩阵)

[English](README.md) · 简体中文

[核心价值](#为什么选择-krun) · [真机基准](#真机基准与全平台-ga-门禁矩阵) · [快速开始](#安装与快速开始) · [核心架构](#核心架构) · [场景指南](#核心场景指南) · [安全与形式化验证](#安全边界与形式化验证) · [源码构建](#从源码构建与验证)

**100% 纯 K 语言构建的零硬件虚拟化 AI Agent 沙箱、OCI 运行时与 Kubernetes CRI v1 / K3s 容器运行时**，原生支持 **macOS Apple Silicon**、**Linux ARM64**、**Linux x86_64**、**Windows 11 x64** 与 **Windows ARM64**——兼具亚毫秒级热执行、生产级多进程 Linux 容器（`pgvector/pgvector:pg17`、`redis:7-alpine`）与全栈数学形式化验证，**零 Docker Desktop、零 WSL、零 KVM/HVF/WHP 依赖、零第三方 gRPC/Protobuf/Rust 依赖**。

---

## 为什么选择 krun

传统 AI Agent 沙箱、本地 Kubernetes（`k3s`）与 CI 隔离环境通常需要拼接超过 120 MB 的重型技术栈（Docker Desktop + `containerd` + `runc` + WSL2 + 数百万行 Go/C++/Rust 依赖）。**`krun v2.0`** 用**两个极简、零外部依赖的纯 K 单二进制**统一了整套运行时底座：

| 核心维度 | 传统容器/沙箱栈 | `krun v2.0`（100% Pure K） |
| :--- | :--- | :--- |
| **二进制体积** | `containerd` + `runc` + `dockerd` + CNI（>120 MB） | **`krun` ~905 KB** / **`krun-vm` ~651 KB**（macOS ARM64） |
| **硬件虚拟化依赖** | 强依赖 KVM / HVF / WHP / WSL2 | **零 HV 依赖**（零 HV `knix` + 原生 Linux namespaces/overlayfs/cgroup2） |
| **热执行延迟** | 15–80 ms（`docker exec`） | **0.01–0.39 ms P50**（最高提速 **1,000×**） |
| **拉镜像并发控制面延迟** | 易阻塞或依赖多守护进程架构 | 并发 `PullImage` 下 `Status` **P99 = 0.29–1.41 ms**（异步 worker + single-flight 去重） |
| **协议栈外部依赖** | 第三方 gRPC / Protobuf / WebSocket / CNI 库 | **零依赖**——纯 K 自研 HTTP/2 `h2c`、gRPC、Protobuf v3、RFC 6455 WebSocket `v5.channel.k8s.io`、CNI v1.0.0 |
| **安全与正确性保障** | 经验式单元测试 | **17/17 CBMC 有界证明（100% Cover）+ 17/17 变异体拦截 + 三端 ASan/UBSan + 13/13 TLA+/TLC 穷举** |

---

## 真机基准与全平台 GA 门禁矩阵

以下全部数据均在**四大真实硬件平台**通过统一企业 GA 门禁（`tests/ga_gate.py`，**100.0% E2E 全通过，0 FAIL**）最新实测获得，并同步完成 Windows ARM64 交叉构建：

| 真机平台 | 统一 GA 门禁 | 冷启动 P50 | 热执行 P50 (P99) | 并发拉镜像 CRI `Status` P99 | 4 MiB 预览 | 10 MiB 工作区 写 / 读 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64 裸金属**（`6.8.0` root） | **9/9 PASS** + **9/9 L7-SLO** + 3× 10 项 CRI 混沌 + ASan/UBSan | **6.7 ms**（L7: 13.6 ms） | **0.05 ms** (0.07 ms) | **1.41 ms** | **651.2 MB/s** | **2,200.2 / 776.2 MB/s** |
| **Linux ARM64**（`aarch64` root） | **9/9 PASS** + **9/9 L7-SLO** + 10 项 CRI 混沌 + ASan/UBSan | **2.5 ms**（L7: 8.1 ms） | **0.01 ms** (0.02 ms) | **0.29–0.46 ms** | **1,977.1 MB/s** | **5,281.5 / 6,625.2 MB/s** |
| **macOS ARM64**（Apple Silicon） | **10/10 PASS** + 17 CBMC + ASan/UBSan + CRI 控制面 | **10.6 ms** | **0.08 ms** (0.20 ms) | **< 1.0 ms** | **2,225.6 MB/s** | **9,673.5 / 1,868.6 MB/s** |
| **Windows 11 x64**（零 WHP / 零 WSL） | **10/10 PASS**（含 TS/Py SDK、DSH、E2B、20× WAL 混沌） | **152.9 ms** | **0.39 ms** (0.67 ms) | N/A（Unix AF_UNIX CRI） | **477.2 MB/s** | **2,927.0 / 614.4 MB/s** |
| **Windows ARM64**（PE32+） | 交叉编译与 Release 打包通过（`krun.exe` 1.0 MB） | — | — | — | — | — |

- **真实多进程 Linux OCI 负载**：原生跑通官方 `pgvector/pgvector:pg17`（SCRAM-SHA-256、20+ postmaster/worker 进程树、`/dev/shm`、PVC 持久卷）+ `redis:7-alpine`（`--requirepass`、`--appendonly yes`、`BGSAVE` fork）+ 跨 Pod IPv4 互通 + `k3s --kiri-socket`。
- **混沌与防泄漏耐久**：守护进程 `SIGKILL` 崩溃恢复 **0 孤儿进程** · **20/20** 硬杀 SQLite WAL 数据完整 · 500 exec + 50 FUSE + 50 PTY 压测 **0 FD 泄漏**（Unix `3 -> 3` / Windows `142 -> 142`）且 RSS 增量仅 **+0.1–0.3 MiB** · Windows **0** PowerShell / **0** WSL 进程。
- **高吞吐网络与并发**：宿主/Pod TCP 数据面 **1,667 / 1,461 MB/s 下行/上行**（Linux ARM64）· CRI `h2c` 支持 **64** 并发连接 × **32** 并发流 × **256 KiB** 载荷。

---

## 安装与快速开始

### 方式一：直接下载 `v2.0.1` 预编译发行包（开箱即用，内置 `knix`）

从 [GitHub Releases (`v2.0.1`)](https://github.com/kense-labs/krun/releases/tag/v2.0.1) 获取带 SHA-256 校验与 `krun.sbom.v1` 的五平台发行包（四大 GA 平台均已内置 `krun`、`krun-vm` 与零 HV `knix`：`darwin-arm64`、`linux-x86_64`、`linux-aarch64`、`windows-x86_64`，另提供 `windows-aarch64`）：

```bash
# 示例：macOS Apple Silicon（Linux 请替换为 linux-x86_64 或 linux-aarch64）
curl -fsSLO https://github.com/kense-labs/krun/releases/download/v2.0.1/krun-v2.0.1-darwin-arm64.tar.gz
tar xzf krun-v2.0.1-darwin-arm64.tar.gz
export PATH="$PWD/krun-v2.0.1-darwin-arm64/bin:$PATH"
```

### 方式二：30 秒上手体验

```bash
# 1. 检查版本与运行时状态
krun version
krun doctor

# 2. 执行零 HV 隔离命令
krun run -- printf 'hello from krun v2.0\n'

# 3. 启动单进程临时暖代理（E2B 与 DeepSeek Harness 使用）
krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

---

## 核心架构

<p align="center">
  <img src="docs/diagrams/zh/core-architecture.png" alt="krun v2.0 核心架构" width="960">
</p>

`krun` 严格遵循 100% 纯 K **领域驱动设计（DDD）** 分层（完整架构说明见 [`docs/architecture.md`](docs/architecture.md)）：

- **双执行后端**：
  - **`LinuxNativeBackend`**：原生 Linux `clone`/`unshare`（PID/MOUNT/NET/IPC/UTS/+USER）、每容器独立 `overlayfs` 可写层与 `readonly_rootfs`、`pivot_root`、`veth`/`krun0` 网桥 + Pod IP 复用自动清理宿主机过期 ARP 防黑洞、`cgroup v2`（`memory.max`、`memory.swap.max=0`、`cpu.max`、`pids.max` 与原子 `OOMKilled` 检测）、`krun-conmon` 有界 CRI 日志轮转与 `SIGUSR1` 重开，以及 `SIGTERM -> SIGKILL` 整棵进程组回收。
  - **零 HV `knix` 与宿主机沙箱**：跨 macOS / Linux / Windows 无 KVM/HVF/WHP 直接运行 Linux ELF 与 OCI 容器，叠加 macOS Seatbelt（`sandbox_init`）、Linux `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`、Windows 零权限 AppContainer + Win32 `JobObject` + `CreateRestrictedToken` + ConPTY。

<details>
<summary><strong>DDD 模块目录树（7 领域 · 5 应用 · 11 基础设施）</strong></summary>

```text
cmd/
  krun.k                      # 薄 CLI 入口 (doctor / serve / call / run / oci / cri)
  krun_vm.k                   # 薄 VM/Broker 入口 (machine / broker / wsio / sparse / bundle / oci)
src/
  krun_core.k                 # 模块根命名空间
  domain/                     # 纯领域层（零 OS/IO 依赖；17/17 CBMC 证明、100% Cover）
    net_policy.k              # IPv4/IPv6 CIDR 出站防火墙、网络模式与预览端口守卫
    policy.k                  # 企业策略、跨平台路径前缀与 FUSE 令牌校验
    protocol.k                # Broker 帧协议、h1 编解码、ELF64 静态头、Handoff 状态机、Ring Buffer
    ssh_agent.k               # 故障关闭 SSH Agent 白名单与端点校验
    oci.k                     # OCI 生命周期状态机、容器 ID/摘要/镜像引用、TAR/白出层与符号链接防逃逸
    sci_env.k                 # 科学计算线程边界夹紧与 --ro-block 规格解析
    cri.k                     # CRI 状态机、Protobuf v3、HTTP/2 h2c + HPACK/Huffman、gRPC、IPAM、
                              # SO_PEERCRED/0660、日志轮转、cgroup2、StreamToken、ImageGC 与 CNI 守卫
  application/                # 应用编排层（用例服务）
    broker.k                  # krun.broker.v1 暖池、PTY、托管服务、SSH 代理、科学计算环境与代理热切换
    oci_runtime.k             # OCI 生命周期编排与零 HV knix 容器执行
    cri_gateway.k             # 统一 CRI v1 + K3s/Docker 状态机、统计、策略与审计编排
    control_plane.k           # 控制面服务/客户端 (`serve`/`call`)、诊断与统一 `run`
    wsio.k                    # 动态工作区租约服务与传输目录重叠守卫
  infrastructure/             # 基础设施层（OS ABI、Linux 内核隔离、传输协议与存储）
    abi_gen.k                 # 零依赖 OS C shim (Seatbelt、seccomp/namespaces/cgroup2/conmon/UDP、AppContainer/NTFS)
    posix.k                   # 跨平台 FFI、架构感知 knix 自动发现、异步管道与 IPC 传输
    linux_container.k         # 原生 Linux 多进程容器后端 (overlayfs、pivot_root、cgroup2、PTY)
    cri_net.k                 # Pod netns/veth/网桥 + ARP 防黑洞、IPAM、TCP/UDP hostPort 与 CNI v1.0.0 执行器
    cri_store.k               # Sandbox/Container/Exec 原子持久化、崩溃恢复与孤儿清理
    cri_stream.k              # 纯 K RFC 6455 WebSocket `v5.channel.k8s.io` 服务端 (Exec PTY/Attach/PortForward)
    cri_transport.k           # 64 连接 × 32 流 h2c gRPC + HTTP/1.1 K3s 服务、SO_PEERCRED 与异步工作池
    machine_store.k           # 机器聚合持久化与 krun.audit.v1 JSONL 审计
    bundle_store.k            # 确定性 HMAC/SHA-256 封包与防篡改/硬链接/符号链接逃逸校验
    sparse.k                  # 纯 K RFC 1952/1951 Gzip/DEFLATE 稀疏解压与内存解压
    oci_store.k               # 纯 K OCI Distribution v2 拉取客户端 (TLS/Bearer/Index)、TAR/TAR.GZ 与白出层
```

</details>

---

## 核心场景指南

### 1. Kubernetes CRI v1 与 K3s 双协议网关（`krun cri`）

单一内部状态机同时提供标准 Kubernetes **CRI v1**（`h2c` gRPC + Protobuf v3 + RFC 6455 WebSocket PTY Streaming + CNI v1.0.0）与可选 **K3s/Kiri HTTP/1.1**（`--docker-socket`）：

```bash
# 启动双协议 CRI v1 + K3s/Kiri + WebSocket Streaming + CNI v1.0.0 守护进程
sudo krun cri serve \
  --socket /run/krun/cri.sock \
  --docker-socket /run/krun/docker.sock \
  --state-dir /var/lib/krun/cri \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5 \
  --cni-conf-dir /etc/cni/net.d \
  --cni-bin-dir /opt/cni/bin

# 查询状态或直接使用官方 Kubernetes crictl
krun cri status --socket /run/krun/cri.sock
crictl --runtime-endpoint unix:///run/krun/cri.sock pull pgvector/pgvector:pg17
crictl --runtime-endpoint unix:///run/krun/cri.sock pull redis:7-alpine
crictl --runtime-endpoint unix:///run/krun/cri.sock stats

# 安全回收未引用镜像（绝不误删在用或拉取中的镜像）
krun cri gc --state-dir /var/lib/krun/cri

# 直接对接 k3s（零 Docker / 零 OrbStack）
k3s server --kiri-socket /run/krun/docker.sock
```

### 2. 独立 OCI 容器运行时（`krun oci`）

支持 OCI Distribution Spec v2（HTTP/HTTPS TLS + RFC 6750 Bearer + 重定向剥离凭证 + `curl -K -` stdin 认证 + 多架构 Image Index）、纯 K `.tar.gz`/`.tar` 多层解包（PAX/GNU 长文件名、硬链接、`.wh.*`/`.wh..wh..opq` 白出层）与三端一致生命周期：

```bash
krun oci spec --output config.json -- /bin/app
krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout
krun oci unpack --layout ./layout --bundle ./bundle
krun oci create app-1 --bundle ./bundle
krun oci start app-1 --net online
krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

### 3. AI Agent 沙箱、科学计算与故障关闭 SSH Agent

- **官方 SDK 与 Agent 集成**：零依赖 Python（`sdks/python`）与 TypeScript（`sdks/typescript`）`krun-client` SDK、[E2B Sandbox / Code Interpreter / HTTP 网关](integrations/e2b/README.md) 与 [DeepSeek Harness](integrations/deepseek-harness/README.md)。
- **科学计算叠加层**：只读块叠加（`--ro-block <pack>:/opt/krun/sci`）、`MPLBACKEND=Agg` 与夹紧 `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`。
- **SSH Agent 与企业治理**：`--ssh-agent` 仅放行 op `11`（列举）/ `13`（签名），支持 Unix Socket 与 Windows 命名管道（`\\.\pipe\...`），配合 `KRUN_POLICY_FILE`、HMAC-SHA256 封包签名（`KRUN_STRICT_BUNDLE=1`）与 `krun.audit.v1` JSONL 审计。

---

## 安全边界与形式化验证

全部纯领域不变量与核心并发/恢复协议均完成形式化证明，并通过变异注入证伪确保每个断言真实有效：

| 验证维度 | 入口 | 证明范围与结果 | 变异注入拦截 |
| :--- | :--- | :--- | :---: |
| **纯 K DDD 领域契约** | `tests/domain_contracts.k` | 全部 **7/7** DDD 领域模块 PASS（**6/7** 文件 **100.0%** 行覆盖；领域层 **92.9%**；全仓 10,689 行合并 **83.7%**） | — |
| **CBMC 有界模型检查** | `tests/cbmc_proof/check.sh` | **17/17 CBMC 证明 PASS**（`0` 失败、**100.0% Cover**）：`net_policy`、`ssh_agent`、`enterprise_policy`、`protocol`、`elf64_header`、`handoff_and_ring`、`oci_runtime`、`sci_env`、`cri_fsm`、`cri_protobuf`、`cri_http2_grpc`、`cri_guards_ipam`、`cri_peer_acl`、`cri_log_rotation`、`cri_stream_token`、`cri_singleflight_gc`、`cri_port_proto_and_cni` | **17/17 CAUGHT** |
| **C FFI 内存与 UB 检测** | `tests/cbmc_proof/abi_sanitizer_test.c` | macOS ARM64 / Linux ARM64 / Linux x86_64 三平台 **ASan + UBSan PASS** | — |
| **TLA+ / TLC 穷举验证** | `specs/tla/*.tla` | **13/13 规约 PASS**（`0` 死锁、`0` 队列残留）：`CriPodLifecycle`、`CriAsyncConcurrency`（193,117 状态）、`KrunZeroHvLifecycle`（317,896 状态）、`OciContainerLifecycle`、`DshKrunLifecycle`、`SciPackOverlayLifecycle`、`SshAgentForwardLifecycle`、`E2bGatewayLifecycle`、`E2bSandboxLifecycle`、`BrokerLeaseReclaim`、`FuseBulkBarrier`、`FuseMetadataConcurrency`、`RootExt4OverlayLifecycle` | **13/13 CAUGHT**（5 KRun + 3 OCI + 5 CRI Async） |

### 隔离与平台边界声明

- **强多租户隔离**：原生 Linux 容器（`LinuxNativeBackend`：命名空间 + `overlayfs`/`readonly_rootfs` + `pivot_root` + `cgroup v2` + seccomp-bpf）与零 HV `knix` Path 1a/1b（Linux `ptrace`+seccomp+`linux_net`、macOS `(deny default)` Seatbelt、Windows 零能力 AppContainer）。
- **宿主机进程回退路径（Path 2 与 `session_open`）**：统一施加 fail-closed Linux `seccomp-bpf`（`offline` 封禁 `connect`/`sendto`/`sendmsg`/`sendmmsg`）、fail-closed macOS Seatbelt（禁止读取 `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` 及写入授权目录外路径）与 Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`。
- **平台说明**：原生 Linux 多进程 CRI 容器依赖 Linux 内核（macOS Apple Silicon 本机运行完整 CRI 控制面与协议栈，真实 Linux ELF 容器运行于 Linux 节点或 OrbStack/microVM Linux 虚拟机）；Windows Session 0 回退为 Pipe 会话；`knix` 强制严格 W^X。

---

## 从源码构建与验证

需安装 [K 编译器（`klang` ≥ v0.5.0）](https://github.com/kense-labs/klang/releases)，并准备同级仓库 [`kcli`](https://github.com/kense-labs/kcli)（`../kcli`）与 [`knix`](https://github.com/kense-labs/knix)（`../knix`）：

```bash
# 编译本机产物 + 交叉编译 Windows x64 / ARM64 PE32+ + 导出 Linux C 源码
make all test windows-x64 windows-arm64 linux-sources

# 运行 CBMC 形式化证明（17 证明 + 17 变异注入）与 C FFI ASan/UBSan
make proof

# 运行统一跨平台企业 GA 门禁（SDK + E2B + DSH + CBMC/ASan + C01-C12 + OCI + CRI + T01-T22 + E2E/Chaos/SLO）
make ga-gate
```

## 许可证

[MIT](LICENSE)
