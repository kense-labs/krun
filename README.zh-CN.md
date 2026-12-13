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

- **零硬件虚拟化与极致轻量二进制**：通过零 HV `knix` 直接运行真实 Linux ELF 与 OCI 容器，并叠加宿主机原生隔离（macOS Seatbelt `sandbox_init`、Linux `seccomp-bpf`、Windows 零权限 AppContainer + Win32 `JobObject` + ConPTY）。单二进制仅 **~335 KB（`krun-vm`）** 与 **~145 KB（`krun`）**。
- **10 ms 级冷启动与亚毫秒级热执行**：冷启动 P50 仅 **3.3 ms**（Linux ARM64）/ **8.8 ms**（Linux x86_64）/ **10.5 ms**（macOS ARM64）/ **119.7 ms**（Windows 11 x64 零 WHP）；热执行延迟 **0.01–0.43 ms P50**。
- **完整 OCI 镜像与容器运行时（`krun oci`）**：支持 OCI Distribution Spec v2 远程拉取（`pull`，HTTP/HTTPS + Bearer Token + 多架构 OCI Image Index）、纯 K `.tar.gz`/`.tar` 多层解包与 `.wh.<name>` / `.wh..wh..opq` 白出层、逐 Blob SHA-256 防篡改校验、TAR 路径穿越/符号链接逃逸拦截，以及完整生命周期（`spec`/`pull`/`unpack`/`create`/`start`/`run`/`state`/`kill`/`delete`/`list`）。
- **DeepSeek Harness、E2B 与科学计算开箱即用**：内置单进程临时代理（`--ephemeral --inline-workspace-io`）、零依赖 Python/TypeScript `krun-client` SDK、[E2B Sandbox / Code Interpreter / HTTP 网关](integrations/e2b/README.md)（同步沙箱冷启 **11.5 ms**、热 `run_code` **4.69 ms**）、[DeepSeek Harness](integrations/deepseek-harness/README.md) 与科学计算叠加层（`--ro-block <pack>:/opt/krun/sci`、`MPLBACKEND=Agg`、`OMP_NUM_THREADS`/`OPENBLAS_NUM_THREADS` 夹紧）。
- **跨平台故障关闭 SSH Agent 与企业治理**：支持 Unix `AF_UNIX` 与 Windows 命名管道 `\\.\pipe\...` 故障关闭 SSH Agent 转发（仅放行 op `11` 列举与 `13` 签名，拒绝一切密钥变更并落盘结构化审计）、`KRUN_POLICY_FILE`、`krun.audit.v1` JSONL 审计、防篡改/硬链接/符号链接封包校验及 `@<addr-file>` 零停机代理热切换。
- **严格 DDD 分层与全量形式化验证**：纯领域层零 OS/IO 依赖，通过 **8 个 CBMC 有界证明**（`0` 失败、`100.0%` Cover、**8/8 变异体拦截**）与 **11 套 TLA+/TLC 规约**（`0` 死锁、`0` 错误）。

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

## 真机实测性能

以下均为四大真实硬件平台最新实测数据（`tests/cross_platform_e2e.py` + `tests/oci_e2e.py`）：

| 真机平台 | 核心/SSH/科学计算/E2B/DSH E2E | OCI E2E | Cold Boot P50 | Warm Exec P50 (P99) | 4 MiB Preview | 10 MiB 工作区 写 / 读 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **macOS ARM64** (Apple Silicon) | **21/21 PASS** | **6/6 PASS** | **10.46 ms** | **0.172 ms** (3.857 ms) | **2,202.6 MB/s** | **8,820.0 / 2,267.7 MB/s** |
| **Linux ARM64** (`aarch64`) | **22/22 PASS** (+ E2B Live **2/2**) | **6/6 PASS** | **3.33 ms** | **0.125 ms** (0.328 ms) | **526.0 MB/s** | **2,173.4 / 1,033.3 MB/s** |
| **Linux x86_64** (`x86_64`) | **22/22 PASS** | **6/6 PASS** | **8.80 ms** | **0.319 ms** (0.525 ms) | **569.0 MB/s** | **1,274.5 / 627.1 MB/s** |
| **Windows 11 x64**（零 WHP） | **22/22 PASS** | **6/6 PASS** | **119.68 ms** | **0.434 ms** (0.719 ms) | **500.6 MB/s** | **2,939.3 / 646.0 MB/s** |

## 形式化验证

| 套件 | 入口 | 验证结果 | 变异注入拦截 |
| :--- | :--- | :--- | :---: |
| **纯 K 领域契约测试** | `tests/domain_contracts.k` | 全部 6 个 DDD 领域模块 PASS | — |
| **CBMC 有界模型检验** | `tests/cbmc_proof/check.sh` | **8/8 证明 PASS**（`0` 失败、**100.0% Cover**）——网络防火墙、SSH Agent、企业策略、帧协议/h1、ELF64 头、Handoff/Ring、OCI 运行时与镜像引用、科学计算环境 | **8/8 CAUGHT** |
| **TLA+ / TLC 模型检验** | `specs/tla/*.tla` | **11/11 规约 PASS**（`0` 死锁、`0` 队列残留）——`KrunZeroHvLifecycle`（317,896 状态）、`OciContainerLifecycle`、`DshKrunLifecycle`、`SciPackOverlayLifecycle`、`SshAgentForwardLifecycle`、`E2bGatewayLifecycle`、`E2bSandboxLifecycle`、`BrokerLeaseReclaim`、`FuseBulkBarrier`、`FuseMetadataConcurrency`、`RootExt4OverlayLifecycle` | **8/8 CAUGHT**（5 KRun + 3 OCI） |

## 构建与测试

```bash
# 编译本机产物 + 交叉编译 Windows x64 + 导出 Linux C 源码
make all test windows-x64 linux-sources

# 运行 CBMC 形式化证明（8 证明 + 8 变异注入）
make proof

# 运行 OCI 端到端测试（含本地 OCI Registry v2 拉取与 oci run --image）
python3 tests/oci_e2e.py --krun build/krun --knix /path/to/knix

# 运行全功能跨平台端到端测试（核心 + SSH + 科学计算 + E2B/DSH）
python3 tests/cross_platform_e2e.py --krun build/krun --krun-vm build/krun-vm --knix /path/to/knix

# 运行 SDK、DeepSeek Harness 与 E2B 测试套件
PYTHONPATH=sdks/python python3 -m unittest discover -s sdks/python/tests -v
node --test sdks/typescript/test/sdk.test.mjs
node --test integrations/deepseek-harness/test/plugin.test.mjs
PYTHONPATH=integrations/e2b/python:sdks/python python3 -m unittest discover -s integrations/e2b/python/tests -v
node --test integrations/e2b/typescript/test/unit.test.mjs integrations/e2b/typescript/test/gateway.test.mjs
```

## 许可证

[MIT](LICENSE)
