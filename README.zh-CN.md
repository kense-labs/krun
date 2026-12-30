<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![版本](https://img.shields.io/badge/release-v2.2.0-0A7E3A.svg)](https://github.com/kense-labs/krun/releases/tag/v2.2.0)
[![CI](https://img.shields.io/badge/CI-4%E5%B9%B3%E5%8F%B0%20Pure--K-blue.svg)](.github/workflows/ci.yml)
[![形式化验证](https://img.shields.io/badge/%E5%BD%A2%E5%BC%8F%E5%8C%96%E9%AA%8C%E8%AF%81-23%20CBMC%20%2B%2019%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![语言](https://img.shields.io/badge/%E8%AF%AD%E8%A8%80-100%25%20Pure%20K-7B3FE4.svg)](Makefile)
[![平台](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%20x64%2FARM64-394DF2.svg)](#真机基准与全平台-ga-门禁矩阵)

[English](README.md) · 简体中文

[核心价值](#为什么选择-krun) · [真机基准](#真机基准与全平台-ga-门禁矩阵) · [快速开始](#安装与快速开始) · [核心架构](#核心架构) · [场景指南](#核心场景指南) · [安全与形式化验证](#安全边界与形式化验证) · [源码构建](#从源码构建与验证)

**`krun`** 是 **100% 纯 K 语言**构建的**零硬件虚拟化（`knix`）** AI Agent 沙箱、OCI 容器引擎与 Kubernetes CRI v1 / K3s 容器运行时——在 **macOS ARM64、Linux ARM64、Linux x86_64 与 Windows 11 x64** 四大平台原生运行标准 Linux ELF 负载，**零 Docker Desktop、零 WSL、零 KVM/HVF/WHP 依赖、零宿主机执行回退**，通过 **23 项 CBMC 证明 + 25 项变异注入** 与 **19 套 TLA+ 规约 + 15 项变异注入**形式化验证。

---

## 为什么选择 krun

| 核心能力 | `krun v2.2`（纯 K + `knix`） | 传统虚拟机 / Docker Desktop |
| :--- | :--- | :--- |
| **硬件虚拟化依赖** | **完全零依赖**（云嵌套环境、CI Runner、无特权桌面开箱即跑） | 强依赖 KVM / HVF / WHP / WSL2 |
| **安全执行边界** | **全路径 100% `knix` Linux ELF 系统调用隔离**（零宿主机回退，跨端语义完全一致） | 各平台 VM 包装器差异大或需宿主机 root 守护进程 |
| **冷启动与暖执行** | **2.49 ms** Linux ARM64 / **11.36 ms** macOS / **12.84 ms** Linux x64 冷启动 · **1.17–1.87 ms** 暖执行 · **0.30–0.38 ms** CRI `Status` P99 | 200 ms – 2 s 虚拟机启动 |
| **Pod 虚拟网络** | 零特权 Pod 间 TCP/UDP 虚拟路由（`knix --net pod:<route>`）+ 集群 DNS 代理 | 依赖 root 网桥 / iptables / veth 或 VM NAT 栈 |
| **Kubernetes 一致性认证** | 支撑纯 K [`k3s`](https://github.com/kense-labs/k3s) 通过 **462 / 462（100%）** 官方 Kubernetes v1.37.3 CNCF Conformance（`433` 并行 + `29` `[Serial]`） | 依赖 containerd + runc + 特权 Linux CNI |
| **二进制体量与依赖** | **~904 KB** `krun` · **~686 KB** `krun-vm` · **0** Rust/Go/gRPC/Protobuf 依赖 | 50–300+ MB 庞大守护进程栈 |
| **形式化安全保障** | **23/23 CBMC + 25/25 变异体**、**19/19 TLA+/TLC + 15/15 变异体**、**三端 ASan/UBSan** | 仅常规单元测试 |

---

## 真机基准与全平台 GA 门禁矩阵

以下全部 `v2.2.0` 数据均为四大平台真机/VM 实测结果（启用 4 槽 `KNIXW1` 常驻温池后，macOS ARM64 暖代理执行较 `v2.1.0` 提速 **7.0×** `8.27 -> 1.17 ms`，100 并发突发提速 **3.0×** `180.7 -> 60.5 ms`）：

| 平台 | GA 状态 | 冷启动 (P50) | 暖执行 / 突发 / CRI 延迟 | 数据面吞吐 | 压测与内存卫生 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **macOS Apple Silicon** (`darwin-arm64`) | **GA (14/14)** | **11.36 ms** | 暖代理 **1.174 ms** · 100 并发突发 **60.51 ms** · CRI `Status` P99 **0.35 ms** | 4 MiB 预览转发 **1,413.4 MB/s** · 10 MiB 工作区写/读 **8,584 / 1,949 MB/s** | 500 次压测：FD `5 -> 5`，RSS Δ **+0.3 MiB** · ASan/UBSan PASS |
| **Linux x86_64** (`linux-x86_64` Ubuntu 24.04 物理机) | **GA (10/10)** | **12.84 ms** | 静态 ELF **7.65 ms** · `/bin/echo` **11.03 ms** · 100 并发突发 **145.86 ms** · CRI `Status` P99 **0.38 ms** | 10 MiB 工作区写/读 **1,325 / 698 MB/s** · `T01–T22`、`C01–C12`、`OCI 6/6`、`CRI Chaos 9/9` | 500 次压测：FD `5 -> 5`，RSS Δ **+0.0 MiB** · 20× 强杀 **20/20** |
| **Linux ARM64** (`linux-aarch64` Ubuntu 26.04) | **GA (7/7)** | **2.49 ms** | 静态 ELF **1.76 ms** · 67 KB glibc 动态 **1.87 ms** · 11 MiB `uutils echo` **15.49 ms** · CRI `Status` P99 **0.30 ms** | 4 MiB 预览转发 **842.5 MB/s** · 10 MiB 工作区写/读 **5,976 / 2,006 MB/s** | 500 次压测：FD `5 -> 5`，RSS Δ **+0.1 MiB** · `T01–T22`、`C01–C12`、`CRI Chaos 9/9` |
| **Windows 11 x64** (`windows-x86_64` 物理机) | **GA (22/22 + 6/6)** | **142.63 ms** | 暖代理 **13.72 ms** · `doctor` 同级 `knix.exe` 自动发现、`OCI 6/6`、`T01–T22` | 4 MiB 预览 **350.5 MB/s** · 10 MiB 工作区写/读 **2,905 / 622 MB/s** · NTFS 稀疏 **128 KiB** | AppContainer + Win32 JobObject + ConPTY · `powershell/wsl Δ=0` |
| **Windows ARM64** (`windows-aarch64`) | **PE32+ 发行包** | — | 交叉编译 `krun.exe` 与 `krun-vm.exe`（0 K 警告，附 SHA-256 + `krun.sbom.v1`） | — | GitHub Actions Release 自动产出 |

---

## 安装与快速开始

### 方式一：直接下载 `v2.2.0` 预编译发行包（开箱即用，内置 `knix`）

从 [GitHub Releases (`v2.2.0`)](https://github.com/kense-labs/krun/releases/tag/v2.2.0) 获取带 SLSA 溯源证明、SHA-256 校验与 `krun.sbom.v1` 的五平台发行包（四大 GA 平台均已内置 `krun`、`krun-vm` 与零 HV `knix`：`darwin-arm64`、`linux-x86_64`、`linux-aarch64`、`windows-x86_64`，另提供 `windows-aarch64`）：

```bash
# 示例：macOS Apple Silicon（Linux 请替换为 linux-x86_64 或 linux-aarch64）
curl -fsSLO https://github.com/kense-labs/krun/releases/download/v2.2.0/krun-v2.2.0-darwin-arm64.tar.gz
tar xzf krun-v2.2.0-darwin-arm64.tar.gz
export PATH="$PWD/krun-v2.2.0-darwin-arm64/bin:$PATH"
```

### 方式二：30 秒上手体验

```bash
# 1. 检查版本与零配置 knix 自动发现
krun version
krun doctor

# 2. 在零 HV knix 中执行 Linux ELF 程序（零宿主机回退）
krun run -- /bin/echo "hello from krun v2.2"    # Linux 直接运行，macOS/Windows 传入任意 Linux ELF

# 3. 启动单进程临时暖代理（E2B、DeepSeek Harness 及 K/Python/TS SDK 使用）
krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

---

## 核心架构

<p align="center">
  <img src="docs/diagrams/svg/zh/core-architecture.svg" alt="krun v2.1 核心架构" width="960">
</p>

`krun` 严格遵循 100% 纯 K **领域驱动设计（DDD）** 分层（完整架构说明见 [`docs/architecture.md`](docs/architecture.md)）：

<details>
<summary><strong>DDD 模块目录树（7 领域 · 5 应用 · 13 基础设施 · 3 语言 SDK）</strong></summary>

```text
cmd/
  krun.k                      # 薄 CLI 入口 (doctor / support-bundle / serve / call / run / oci / cri)
  krun_vm.k                   # 薄 VM/Broker 入口 (machine / broker / wsio / sparse / bundle / oci)
src/
  krun_core.k                 # 模块根命名空间
  domain/                     # 纯领域层（零 OS/IO 依赖；21/21 CBMC 证明、100% Cover）
    net_policy.k              # IPv4/IPv6 CIDR 出站防火墙、网络模式与预览端口守卫
    policy.k                  # 企业策略、跨平台路径前缀与 FUSE 令牌校验
    protocol.k                # Broker 帧协议、h1 编解码、ELF64 静态头、Handoff 状态机、Ring Buffer
    ssh_agent.k               # 故障关闭 SSH Agent 白名单与端点校验
    oci.k                     # OCI 生命周期状态机、容器 ID/摘要/镜像引用、TAR/白出层与符号链接防逃逸
    sci_env.k                 # 科学计算线程边界夹紧与 --ro-block 规格解析
    cri.k                     # CRI 状态机、Protobuf v3、HTTP/2 h2c + HPACK/Huffman、gRPC、IPAM、DNS 代理守卫
  application/                # 应用编排层（用例服务）
    broker.k                  # krun.broker.v1 暖池、PTY、托管服务、SSH 代理、科学计算环境与代理热切换
    oci_runtime.k             # OCI 生命周期编排与零 HV knix 容器执行
    cri_gateway.k             # 统一 CRI v1 + K3s/Docker 状态机、统计、策略与审计编排
    control_plane.k           # 控制面服务/客户端 (`serve`/`call`)、诊断与统一 `run`
    wsio.k                    # 动态工作区租约服务与传输目录重叠守卫
  infrastructure/             # 操作系统与协议适配层（全路径零宿主机回退）
    abi_gen.k                 # 跨平台 C ABI 生成器（macOS / Linux ARM64 & x64 / Windows x64 & ARM64）
    posix.k                   # 跨平台 FFI、同级/PATH knix 自动发现、异步管道与 IPC 传输
    knix_session.k            # 零 HV knix 进程监管、RSS/OOMKill 状态协调与 CRI 日志轮转
    image_tree.k              # 容器根文件系统快照物化、绑定挂载与 DNSConfig 注入
    network_probe.k           # 嵌入式 ARM64/x86_64 Linux 系统调用探针（RuntimeReady & NetworkReady）
    cri_net.k                 # Pod 虚拟 TCP/UDP 路由（`--net pod:<route>`）、端口租约与 DNS 代理
    cri_store.k               # Sandbox/Container/Exec 原子持久化、flock 独占锁与孤儿清理
    cri_stream.k              # 纯 K RFC 6455 WebSocket `v5.channel.k8s.io` 服务端 (Exec PTY/Attach/PortForward)
    cri_transport.k           # 64 连接 × 32 流 h2c gRPC + HTTP/1.1 K3s 服务、SO_PEERCRED 与异步工作池
    machine_store.k           # 机器聚合持久化与 krun.audit.v1 JSONL 审计
    bundle_store.k            # 确定性 HMAC/SHA-256 封包与防篡改/硬链接/符号链接逃逸校验
    sparse.k                  # 纯 K RFC 1952/1951 Gzip/DEFLATE 稀疏解压与内存解压
    oci_store.k               # 纯 K OCI Distribution v2 拉取客户端 (TLS/Bearer/Index)、TAR/TAR.GZ 与白出层
sdks/
  k/                          # 原生纯 K 客户端 SDK (`krun_client`)
  python/                     # 零依赖 Python 3.9+ 同步/异步 SDK (`krun-client`)
  typescript/                 # 零依赖 TypeScript / Node.js SDK (`@kense-labs/krun-client`)
```

</details>

---

## 核心场景指南

### 1. Kubernetes CRI v1 与 K3s（`krun cri`）

零第三方 gRPC/Protobuf 依赖的纯 K HTTP/2 (`h2c`) + gRPC + Protobuf v3 + RFC 6455 WebSocket 流式网关：

```bash
# 启动 CRI v1 网关（可选 KRUN_DNS_PROXY 转发本机集群 DNS）
krun cri serve \
  --socket /tmp/krun-cri.sock \
  --state-dir /tmp/krun-cri-state \
  --cidr 10.88.0.0/16 \
  --socket-mode 0660 \
  --max-log-size 10485760 \
  --max-log-files 5

# 查询状态或直接使用官方 Kubernetes crictl
krun cri status --socket /tmp/krun-cri.sock
crictl --runtime-endpoint unix:///tmp/krun-cri.sock version
crictl --runtime-endpoint unix:///tmp/krun-cri.sock pull alpine:3.20
crictl --runtime-endpoint unix:///tmp/krun-cri.sock stats

# 安全回收未引用镜像（绝不误删在用或拉取中的镜像）
krun cri gc --state-dir /tmp/krun-cri-state
```

### 2. 独立 OCI 容器运行时（`krun oci`）

支持 OCI Distribution Spec v2（HTTP/HTTPS TLS + RFC 6750 Bearer + 重定向剥离凭证 + `curl -K -` stdin 认证 + 多架构 Image Index）、纯 K `.tar.gz`/`.tar` 多层解包（PAX/GNU 长文件名、硬链接、`.wh.*`/`.wh..wh..opq` 白出层）与跨平台零 HV `knix` 一致执行：

```bash
krun oci spec --output config.json -- /bin/app
krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout
krun oci unpack --layout ./layout --bundle ./bundle
krun oci create app-1 --bundle ./bundle
krun oci start app-1 --net online
krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

### 3. AI Agent 沙箱、科学计算与故障关闭 SSH Agent

- **官方 SDK 与 Agent 集成**：原生纯 K（`sdks/k`）、零依赖 Python（`sdks/python`）与 TypeScript（`sdks/typescript`）`krun-client` SDK、[E2B Sandbox / Code Interpreter / HTTP 网关](integrations/e2b/README.md) 与 [DeepSeek Harness](integrations/deepseek-harness/README.md)。
- **科学计算叠加层**：只读块叠加（`--ro-block <pack>:/opt/krun/sci`）、`MPLBACKEND=Agg` 与夹紧 `OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS`。
- **SSH Agent 与企业治理**：`--ssh-agent` 仅放行 op `11`（列举）/ `13`（签名），支持 Unix Socket 与 Windows 命名管道（`\\.\pipe\...`），配合 `KRUN_POLICY_FILE`、HMAC-SHA256 封包签名（`KRUN_STRICT_BUNDLE=1`）与 `krun.audit.v1` JSONL 审计。

---

## 安全边界与形式化验证

全部纯领域不变量与核心并发/恢复协议均完成形式化证明，并通过变异注入证伪确保每个断言真实有效：

| 验证维度 | 入口 | 证明范围与结果 | 变异注入拦截 |
| :--- | :--- | :--- | :---: |
| **纯 K DDD 领域契约** | `tests/domain_contracts.k` | 全部 **7/7** DDD 领域模块 PASS（`ALL_DDD_DOMAIN_CONTRACTS_PASSED`） | — |
| **CBMC 有界模型检查** | `tests/cbmc_proof/check.sh` | **23/23 CBMC 证明 PASS**（`0` 失败、**100.0% Cover**）：`net_policy`、`ssh_agent`、`enterprise_policy`、`protocol`、`elf64_header`、`handoff_and_ring`、`oci_runtime`、`sci_env`、`cri_fsm`、`cri_protobuf`、`cri_http2_grpc`、`cri_guards_ipam`、`cri_peer_acl`、`cri_log_rotation`、`cri_stream_token`、`cri_singleflight_gc`、`cri_port_proto_and_cni`、`cross_platform_boundaries`、`oci_shebang`、`domain_hardening_guards`、`oci_digest_and_bearer`、`lifecycle_invariants`、`dynamic_egress_grant` | **25/25 CAUGHT** |
| **C FFI 内存与 UB 检测** | `tests/cbmc_proof/abi_sanitizer_test.c` | macOS ARM64 / Linux ARM64 / Linux x86_64 三平台 **ASan + UBSan PASS** | — |
| **TLA+ / TLC CriStreamBuffer** | `tests/verify_port_lease.sh` | 294 个状态。两条流各两个字节，检查容量、可读范围和槽位复用。 | **3/3 CAUGHT** |
| **TLA+ / TLC PullLifetime** | `tests/verify_port_lease.sh` | 16 个状态。客户端断开保留共享拉取。在轮询和回收获得公平调度时，网关退出后工作进程和下载进程最终退出。 | **4/4 CAUGHT** |
| **TLA+ / TLC Pod 网络与租约** | `tests/verify_port_lease.sh` | `PodPortLease.tla`（**3,334** 状态）+ `PodRoute.tla`（**636** 状态），0 死锁 | **5/5 CAUGHT**（3 + 2） |
| **TLA+ / TLC 核心生命周期模型** | `specs/tla/*.tla`（**共 19 套**） | **19/19 规约 PASS**（`0` 死锁、`0` 队列残留）：`BrokerFateSharing`、`CriPodLifecycle`、`CriAsyncConcurrency`（193,117 状态）、`KrunZeroHvLifecycle`（317,896 状态）、`OciContainerLifecycle`、`PodPortLease`、`PodRoute`、`PullLifetime`、`DshKrunLifecycle`、`SciPackOverlayLifecycle`、`SshAgentForwardLifecycle`、`E2bGatewayLifecycle`、`E2bSandboxLifecycle`、`BrokerLeaseReclaim`、`FuseBulkBarrier`、`FuseMetadataConcurrency`、`RootExt4OverlayLifecycle`, `KnixWarmPool`, `CriStreamBuffer` | **15/15 CAUGHT** |

### 隔离与平台边界声明

- **零宿主机回退**：全部 `krun run`、`krun-vm broker`、`krun oci` 与 `krun cri` 负载均经由 `knix` 执行；`RuntimeReady` 要求客体 ELF 退出探针通过，`NetworkReady` 要求两个独立沙箱间的 TCP 与 UDP 投递探针均通过。
- **独占监管**：每个 CRI 网关独占锁定状态目录与 CRI 套接字；由 `k3s` 托管启动的网关通过私有管道确认就绪，并在父进程退出时自动清理退出。
- **Pod 网络与 DNS 边界**：Pod IP 路由限定于单网关实例内，回环监听仅在本沙箱可见。`CRI DNSConfig` 写入容器私有快照；配置 `KRUN_DNS_PROXY=10.43.0.2:15353` 时在 Pod 网段外的虚拟 IPv4 地址发布 UDP/53 并转发至管理员信任的宿主机回环 `127.0.0.1:15353`。跨主机路由、客体 TCP DNS 与 Windows CRI 监管不在 `v2.2` 覆盖范围内。

---

## 从源码构建与验证

使用 [K 0.9.6 或更新版本](https://github.com/kense-labs/klang/releases)、Zig 0.16.0 和本机 C 编译器。首次构建需联网，按 `k.lock` 将 `kcli` 安装到 K 的依赖缓存，无需单独检出 `kcli`。之后可以离线构建。端到端测试使用与 CI 和发布一致的 [knix](https://github.com/kense-labs/knix) 版本。

```bash
make deps
make all

# 以下命令假设 ../knix 尚不存在。如已有工作区，请在独立目录检出指定提交。
git clone https://github.com/kense-labs/knix.git ../knix
git -C ../knix checkout --detach 347b6828337a81492a76d2e83cc8e2d50b6e1c66
(cd ../knix && k install --locked && make build)

# 编译本机产物 + 运行领域契约、探针校验与 knix/OCI/CRI/Pod-Net 端到端测试
make test

# 交叉编译 Windows x64 / ARM64 PE32+ 并导出 Linux C 源码
make windows-x64 windows-arm64 linux-sources

# 运行形式化验证（23 项 CBMC + 25 项变异注入 + C FFI ASan/UBSan + TLA+ 端口/路由/温池/流缓冲证明）
make proof

# 运行统一跨平台企业 GA 门禁
make ga-gate
```

## 许可证

[MIT](LICENSE)
