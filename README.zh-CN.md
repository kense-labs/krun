<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo/kense-mark-dark.svg">
  <img src="docs/logo/kense-mark-light.svg" alt="krun 的 Kense 标志" width="96" height="96">
</picture>

# krun

[![版本](https://img.shields.io/badge/release-v2.0.0--k-0A7E3A.svg)](CHANGELOG.md)
[![CI](https://img.shields.io/badge/CI-Pure--K%20DDD-blue.svg)](.github/workflows/ci.yml)
[![形式化验证](https://img.shields.io/badge/Formal%20Verification-CBMC%20%2B%20TLA%2B-brightgreen.svg)](.github/workflows/formal-verify.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![语言](https://img.shields.io/badge/language-Pure%20K-7B3FE4.svg)](Makefile)
[![平台](https://img.shields.io/badge/platforms-macOS%20ARM64%20%7C%20Linux%20ARM64%20%7C%20Linux%20x86__64%20%7C%20Windows%2011%20x64-394DF2.svg)](#真机实测性能)

[English](README.md) · 简体中文

[核心特性](#核心特性) · [快速开始](#快速开始) · [OCI 容器运行时](#oci-容器运行时) · [DDD 架构](#ddd-架构) · [真机实测性能](#真机实测性能) · [形式化验证](#形式化验证) · [构建与测试](#构建与测试)

**基于纯 K 语言与零硬件虚拟化 `knix` 的跨平台沙箱与 OCI 容器运行时**，原生支持 **macOS Apple Silicon**、**Linux ARM64**、**Linux x86_64** 与 **Windows 11 x64**——**无需 KVM / HVF / WHP 硬件虚拟化**、**零 Docker Desktop**、**零 WSL**、**零 Rust/Cargo 依赖**。

## 核心特性

- **零硬件虚拟化与极致轻量二进制**：通过零 HV `knix` 直接运行真实 Linux ELF 与 OCI 容器，并在 `broker_exec` 与 `session_open` 统一叠加宿主机原生 fail-closed 隔离（macOS Seatbelt `sandbox_init`、Linux `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`、Windows 零权限 AppContainer + Win32 `JobObject` + `CreateRestrictedToken` + ConPTY）。单二进制仅 **~335 KB（`krun-vm`）** 与 **~145 KB（`krun`）**，支持 **Windows ARM64 PE32+** 交叉构建。
- **10 ms 级冷启动与亚毫秒级热执行**：冷启动 P50 仅 **2.2 ms**（`xplat`）/ **7.9 ms**（L7-SLO，Linux ARM64）、**6.7 ms**（`xplat`）/ **12.9 ms**（L7-SLO，Linux x86_64）、**10.6 ms**（macOS ARM64）与 **179.5 ms**（Windows 11 x64 零 WHP）；热执行 **0.01–0.48 ms P50**；内置零 fork `guestTools` 发现与真实内核 `wait4` / `GetProcessTimes` + `JobObject` 资源计量。
- **完整 OCI 镜像与容器运行时（`krun oci`）**：支持 OCI Distribution Spec v2 远程拉取（`pull`，HTTP/HTTPS + RFC 6750 `401 WWW-Authenticate: Bearer` 动态协商 + `curl -K -` stdin 传凭证零 argv 泄露 + 多架构 OCI Image Index）、纯 K `.tar.gz`/`.tar` 多层解包与 `.wh.<name>` / `.wh..wh..opq` 白出层、逐 Blob SHA-256 防篡改校验、TAR 路径穿越/符号链接逃逸拦截，以及三端一致生命周期（`spec`/`pull`/`unpack`/`create`/`start` 含 Linux/macOS/Windows 全平台 `-d`/`--detach`、`run`/`state`/`kill`/`delete`/`list`）。
- **DeepSeek Harness、E2B 与科学计算开箱即用**：内置单进程临时代理（`--ephemeral --inline-workspace-io`）、零依赖 Python/TypeScript `krun-client` SDK、[E2B Sandbox / Code Interpreter / HTTP 网关](integrations/e2b/README.md)、[DeepSeek Harness](integrations/deepseek-harness/README.md) 与科学计算叠加层（`--ro-block <pack>:/opt/krun/sci`、`MPLBACKEND=Agg`、`OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS` 夹紧）。
- **跨平台故障关闭 SSH Agent 与企业治理**：支持 Unix `AF_UNIX` 与 Windows 命名管道 `\\.\pipe\...` 故障关闭 SSH Agent 转发（仅放行 op `11` 列举与 `13` 签名并落盘结构化审计）、`KRUN_POLICY_FILE`、`krun.audit.v1` JSONL 审计、HMAC-SHA256 封包签名校验（`KRUN_BUNDLE_SIGNING_KEY` 恒定时间比对 + `KRUN_STRICT_BUNDLE=1`）、ext4/xfs 陈旧 AF_UNIX inode 防复用及多 VM 无端口冲突的 `@<addr-file>` 零停机代理热切换。
- **严格 DDD 分层、97.78% 三端 `.k` 覆盖率与全量形式化验证**：纯领域层零 OS/IO 依赖，通过 **8 个 CBMC 有界证明**（`0` 失败、`100.0%` Cover、**8/8 变异体拦截**）、三平台 **C FFI ASan + UBSan**（macOS ARM64 / Linux ARM64 / Linux x86_64）与 **11 套 TLA+/TLC 规约**（`0` 死锁、`0` 错误），全部 6 个 DDD 领域文件覆盖率 **100.0%**。

## 快速开始

```bash
# 1. 编译纯 K `krun` 与 `krun-vm` 并运行领域契约测试
make all test

# 2. 检查零 HV 运行时状态
./build/krun doctor
./build/krun-vm native-probe --diagnostics

# 3. 执行隔离命令
./build/krun run -- printf 'hello from krun\n'

# 4. 启动单进程临时暖代理（E2B 与 DeepSeek Harness 使用）
./build/krun-vm machine broker --name demo --start --ephemeral --inline-workspace-io --net --block-private
```

## OCI 容器运行时

```bash
# 生成 OCI Runtime Spec v1.0.2 config.json
./build/krun oci spec --output config.json -- /bin/app

# 从 OCI Registry v2 拉取镜像并校验所有 SHA-256 Blob 到本地 OCI Image Layout
./build/krun oci pull 127.0.0.1:5000/krun/demo:v1 --layout ./layout

# 解包多层 .tar.gz/.tar 镜像（自动执行 .wh.* 与 .wh..wh..opq 白出层）
./build/krun oci unpack --layout ./layout --bundle ./bundle

# 完整容器生命周期
./build/krun oci create app-1 --bundle ./bundle
./build/krun oci state app-1
./build/krun oci start app-1 --net online
./build/krun oci list
./build/krun oci delete app-1

# 一键远程拉取 + 解包 + 零 HV 运行 + 自动清理
./build/krun oci run app-2 --image 127.0.0.1:5000/krun/demo:v1 --net online
```

## DDD 架构

详见 [`docs/architecture.md`](docs/architecture.md)：

```text
cmd/
  krun.k                      # 薄 CLI 入口 (doctor / serve / call / run / oci)
  krun_vm.k                   # 薄 VM/Broker 入口 (machine / broker / wsio / sparse / bundle / oci)
src/
  krun_core.k                 # 模块根命名空间
  domain/                     # 纯领域层（零 OS/IO 依赖；100% CBMC 证明覆盖）
    net_policy.k              # IPv4/IPv6 出站防火墙、网络模式与预览端口守卫
    policy.k                  # 企业策略、跨平台路径前缀与 FUSE 令牌校验
    protocol.k                # Broker 帧协议、h1 编解码、ELF64 静态头、Handoff 状态机、Ring Buffer
    ssh_agent.k               # 故障关闭 SSH Agent 白名单与端点校验
    oci.k                     # OCI 生命周期状态机、容器 ID、摘要、镜像引用、TAR/白出层与符号链接防逃逸
    sci_env.k                 # 科学计算线程边界夹紧与 --ro-block 规格解析
  application/                # 应用编排层（用例服务）
    broker.k                  # krun.broker.v1 暖池、PTY、托管服务、SSH 代理、科学计算环境与代理热切换
    oci_runtime.k             # OCI 生命周期编排与零 HV knix 容器执行
    control_plane.k           # 控制面服务/客户端 (`serve`/`call`)、诊断与统一 `run`
    wsio.k                    # 动态工作区租约服务与传输目录重叠守卫
  infrastructure/             # 基础设施层（OS ABI、存储、归档、Registry 与 knix 适配）
    abi_gen.k                 # 零依赖 OS C shim 生成器 (Seatbelt/CC_SHA256, seccomp/libcrypto, AppContainer/BCrypt/NTFS sparse)
    posix.k                   # 跨平台 FFI、架构感知 knix 自动发现与 IPC 传输
    machine_store.k           # 机器聚合持久化与 krun.audit.v1 审计落盘
    bundle_store.k            # 确定性 SHA-256 封包与防篡改/硬链接/符号链接逃逸校验
    sparse.k                  # 纯 K RFC 1952/1951 Gzip/DEFLATE 稀疏解压与内存解压
    oci_store.k               # 纯 K OCI Distribution v2 拉取客户端、TAR/TAR.GZ 解包器、白出层与状态存储
```

## 真机实测性能与统一 GA 门禁矩阵

以下均为四大真实硬件平台经统一企业 GA 门禁（`tests/ga_gate.py`，**247 / 247 E2E 全部 PASS = 100.0%，0 FAIL**）的最新实测数据；三端真机合并 `.k` 源码行覆盖率 **97.78%（4,795/4,904）**，全部 6 个 DDD 领域文件 **100.0%**：

| 真机平台 | 统一 GA 门禁 | E2E 总通过率 | Cold Boot P50 | Warm Exec P50 (P99) | 4 MiB Preview | 10 MiB 工作区 写 / 读 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Linux x86_64**（`6.8.0`） | **7/7 PASS** + **9/9 L7-SLO** + ASan/UBSan | **75/75 (100%)** | **6.7 ms**（L7: 12.9 ms） | **0.05 ms** (0.07 ms) | **651.2 MB/s** | **2,200.2 / 776.2 MB/s** |
| **Linux ARM64**（`aarch64`） | **7/7 PASS** + **9/9 L7-SLO** + ASan/UBSan | **75/75 (100%)** | **2.2 ms**（L7: 7.9 ms） | **0.01 ms** (0.02 ms) | **1,977.1 MB/s** | **5,216.6 / 2,050.4 MB/s** |
| **macOS ARM64**（Apple Silicon） | **8/8 PASS** + CBMC + ASan/UBSan | **48/48 (100%)** | **10.6 ms** | **0.08 ms** (0.20 ms) | **2,225.6 MB/s** | **9,673.5 / 1,868.6 MB/s** |
| **Windows 11 x64**（零 WHP） | **10/10 PASS**（含 TS/DSH/E2B） | **49/49 (100%)** | **179.5 ms** | **0.48 ms** (0.69 ms) | **702.7 MB/s** | **2,854.1 / 647.0 MB/s** |

### 零 HV 隔离边界声明

- **强多租户隔离边界**：通过 **`knix` Path 1a / OCI**（Linux `ptrace`+seccomp+`linux_net`、macOS `(deny default)` Seatbelt、Windows 零能力 AppContainer）与 **Linux Path 1b**（`knix` 内动态 ELF + 严格 W^X）执行。
- **宿主机进程回退路径（Path 2 与 `session_open`）**：统一施加 fail-closed Linux `seccomp-bpf`（`offline` 封禁 `connect`/`sendto`/`sendmsg`/`sendmmsg`）、fail-closed macOS Seatbelt（禁止读 `~/.ssh`/`.aws`/`.gnupg`/`.kube`/`.config/gcloud` 与写授权目录外路径，并强制 `offline`/`loopback`/DoT-853）以及 Windows `JobObject` + `JOBOBJECT_BASIC_UI_RESTRICTIONS` + `CreateRestrictedToken`。在 macOS/Windows 上运行不可信多租户负载请通过 `knix` ELF/OCI 路径执行。
- **已知平台约束**：Windows OCI 根文件系统当前只读挂载；Windows Session 0（SSH/服务环境）自动回退至 Pipe 会话；`knix` 强制严格 W^X（拒绝需要 RWX 页的 JIT 负载）。

## 形式化验证

| 套件 | 入口 | 验证结果 | 变异注入拦截 |
| :--- | :--- | :--- | :---: |
| **纯 K 领域契约测试** | `tests/domain_contracts.k` | 全部 6 个 DDD 领域模块 PASS | — |
| **CBMC + C FFI ASan/UBSan** | `tests/cbmc_proof/check.sh` | **8/8 证明 PASS**（`0` 失败、**100.0% Cover**）+ `abi_sanitizer_test` **ASan/UBSan PASS**（macOS ARM64 / Linux ARM64 / Linux x86_64） | **8/8 CAUGHT** |
| **TLA+ / TLC 模型检验** | `specs/tla/*.tla` | **11/11 规约 PASS**（`0` 死锁、`0` 队列残留）——`KrunZeroHvLifecycle`（317,896 状态）、`OciContainerLifecycle`、`DshKrunLifecycle`、`SciPackOverlayLifecycle`、`SshAgentForwardLifecycle`、`E2bGatewayLifecycle`、`E2bSandboxLifecycle`、`BrokerLeaseReclaim`、`FuseBulkBarrier`、`FuseMetadataConcurrency`、`RootExt4OverlayLifecycle` | **8/8 CAUGHT**（5 KRun + 3 OCI） |

## 构建与测试

```bash
# 编译本机产物 + 交叉编译 Windows x64 / ARM64 PE32+ + 导出 Linux C 源码
make all test windows-x64 windows-arm64 linux-sources

# 运行 CBMC 形式化证明（8 证明 + 8 变异注入）与 C FFI ASan/UBSan
make proof

# 运行统一跨平台企业 GA 门禁（SDK + E2B + DSH + CBMC/ASan + C01-C12 + OCI + T01-T22 + E2E/Chaos/SLO）
make ga-gate
```

## 许可证

[MIT](LICENSE)
