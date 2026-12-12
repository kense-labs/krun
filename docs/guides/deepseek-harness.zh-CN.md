# 在 `krun` 微虚拟机中开箱运行 DeepSeek Harness（`dsh`）

[English](deepseek-harness.md) · 简体中文

本教程展示如何通过开箱即用的 [`@kense-labs/dsh-krun`](../../integrations/deepseek-harness) 插件包，将 [DeepSeek Harness（`dsh`）](https://github.com/deepseek-ai/deepseek-harness) 的命令执行层无缝接入 `krun` 硬件虚拟化 Linux 微虚拟机——同时支持 **macOS Apple Silicon（HVF）**、**Linux（KVM）** 与 **Windows x64（WHP）**，**零 WSL、零 Docker、零构建步骤、暖执行 ~1–2 ms**。

## 适配原理

DeepSeek Harness 默认使用与宿主机共享内核的本地进程沙箱（Linux `bwrap`/Landlock、macOS Seatbelt、Windows ACL 受限令牌）。`@kense-labs/dsh-krun` 通过标准 `dsh.bundle` 配置层（[`cordis.patch.yml`](../../integrations/deepseek-harness/cordis.patch.yml)）直接替换 `ctx.shell`（`ShellExecutor`）能力缝：

- 停用宿主机共享的 `bash-sandbox`、`pwsh-sandbox` 与 `tool-pwsh`。
- 在 **macOS、Linux 与 Windows** 三端统一启用 `tool-bash`（让 Windows 端智能体也能使用硬件隔离的原生 Linux 微虚拟机 Shell，升级至 `full` 级强制隔离）。
- 挂载 `krun-shell`（`@kense-labs/dsh-krun`），通过官方 TypeScript SDK（[`@kense-labs/krun-client`](../../sdks/typescript)）在首次调用时懒启动**单个持久化 `krun` 微虚拟机**，后续所有命令复用 16 槽位 `cgroup2` 暖执行池。
- 通过 FUSE-over-vsock 将会话工作区实时挂载到微虚拟机 `/mnt/workspace`，宿主机文件工具（`tool-fs`）与微虚拟机内 Shell 命令改动即时互见、零拷贝同步延迟。

| DeepSeek Harness `SandboxMode` | 来宾 FUSE 挂载（`/mnt/workspace`） | 默认 `krun` 网络模式 | 上报强制级别 |
| --- | --- | --- | --- |
| `read-only` | 严格只读（来宾 FUSE + 宿主 `WsIoLeaseServer` 双端 `EROFS`） | `offline`（离线独立 netns） | `full`（写拒后自动触发 DSH 原生权限升级审批提示） |
| `workspace-write` | 可写（`additionalWritableRoots` 自动挂载至 `/mnt/extra-*`） | `online`（纯 Rust `smoltcp` NAT + `--block-private` 防 SSRF/DNS 重绑定） | `full` |
| `danger-full-access` | 微虚拟机内可写（工作区外的宿主机文件仍受硬件虚拟化隔离） | `online`（`--block-private`） | `full` |

## 前置准备

1. **Node.js `>= 18`**（DeepSeek Harness CLI 要求 Node `^24.22.3 || >=26.13.1`）及 `pnpm`（`dsh plugin` 依赖）。
2. **`krun` 运行时包**：
   - **macOS Apple Silicon / Linux**：在仓库根目录执行 `./scripts/setup-libkrun-vm.sh`（产出 `target/native-runtime/`）。
   - **Windows x64（WHP）**：执行 `.\scripts\setup-windows-runtime.ps1 -RuntimeDir C:\krun-runtime -ChunkMiB 16`。
3. **DeepSeek Harness CLI**：`npm install -g @deepseek-ai/dsh`（或使用 `npx @deepseek-ai/dsh`）。

## 开箱即用（两步接入）

### 方式一：安装到 DeepSeek Harness Profile（推荐）

```bash
# 1. 基于官方 web 模板初始化独立 profile，并接入 @kense-labs/dsh-krun
dsh --profile web-krun --from-default-profile web --dump-config >/dev/null
dsh plugin --profile web-krun add /绝对路径/krun/integrations/deepseek-harness

# 2. 检查合并后的配置层（不启动 VM）
dsh --profile web-krun --dump-config | grep -E 'id: (bash-sandbox|tool-bash|krun-shell)' -A 3
```

输出中将看到 `bash-sandbox` 已置为 `disabled: true`、`tool-bash` 为 `disabled: false`，并插入了 `krun-shell`（`@kense-labs/dsh-krun`）。

启动接入 `krun` 微虚拟机的 DeepSeek Harness Web UI：

```bash
# 若在 krun 源码仓库外运行，指定运行时包目录（仓库内自动发现）：
export KRUN_VM_RUNTIME_DIR=/绝对路径/krun/target/native-runtime

dsh --profile web-krun
```

如需单次无头任务（`headless`），基于 `headless` 模板创建即可：

```bash
dsh --profile headless-krun --from-default-profile headless --dump-config >/dev/null
dsh plugin --profile headless-krun add /绝对路径/krun/integrations/deepseek-harness
dsh --profile headless-krun "检查当前工作区并运行测试套件"
```

### 方式二：编程接入（Cordis 或自定义智能体）

```js
import { Context } from "@deepseek-ai/cordis";
import krunShell from "@kense-labs/dsh-krun";

const ctx = new Context();
// 挂载 dsh-sandbox-policy、dsh-tools、dsh-tool-bash 等插件
ctx.plugin(krunShell, {
  runtimeDir: "/path/to/krun/target/native-runtime",
  networkMode: "auto", // 'auto' | 'offline' | 'loopback' | 'online'
  memoryMaxBytes: 1024 * 1024 * 1024, // 单作业 1 GiB cgroup2 内存上限
  pidsMax: 256,
});
```

也可不依赖 Cordis 直接调用 `createKrunShellExecutor`：

```js
import { createKrunShellExecutor } from "@kense-labs/dsh-krun";

const shell = createKrunShellExecutor({ networkMode: "offline" });
try {
  const spec = shell.resolve({
    command: "uname -a && ls -la /mnt/workspace",
    workdir: process.cwd(),
    sandboxPolicy: { mode: "read-only", workspaceRoot: process.cwd() },
  });
  const res = await (await shell.execute(spec)).result();
  console.log(res.stdout.text, res.sandbox);
} finally {
  await shell.dispose();
}
```

## 配置说明

支持通过环境变量直接覆盖（见 [`cordis.patch.yml`](../../integrations/deepseek-harness/cordis.patch.yml)），或在 `$DSH_HOME/profiles/<name>/cordis.patch.yml` 中按 `id: krun-shell` 定制：

| 配置项 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `krunVmBin` | `KRUN_VM_BIN` | 自动发现 | `krun-vm` / `krun-vm.exe` 路径 |
| `runtimeDir` | `KRUN_VM_RUNTIME_DIR` | 自动发现 | 封存的运行时包目录（含 `bundle.json` 与 `rootfs.*`） |
| `image` | `KRUN_VM_IMAGE` | 自动发现 | 显式指定 `rootfs.ext4` 或 `rootfs.tar.gz` 镜像路径 |
| `sciPack` | `KRUN_SCI_PACK` | 未设 | 只读 ext4 科学计算扩展包路径，自动挂载至 `/opt/krun/sci`（未显式设资源时默认配置 4 vCPU / 2048 MiB 内存） |
| `roBlocks` | `KRUN_DSH_RO_BLOCKS` | `[]` | 额外只读 `--ro-block` 卷（`<宿主机镜像>:<来宾路径>:<文件系统>`，环境变量用逗号分隔） |
| `cacheBlocks` | `KRUN_DSH_CACHE_BLOCKS` | `[]` | 持久化稀疏可写 `--cache-block` 卷（`<宿主机镜像>:<来宾路径>`，环境变量用逗号分隔） |
| `vcpus` | `KRUN_DSH_VCPUS` | 未设（启用 `sciPack` 时默认 `4`） | 托管 VM 的 vCPU 核数（`KRUN_VM_SMP`） |
| `vmMemoryMiB` | `KRUN_DSH_MEMORY_MIB` | 未设（启用 `sciPack` 时默认 `2048`） | 托管 VM 的内存大小（MiB，`KRUN_VM_MEMORY_MIB`） |
| `prewarm` | `KRUN_DSH_PREWARM` | `false`（设 `1` 启用） | 插件加载时在后台预热微虚拟机（`executor.warmup()`），首条命令感知耗时低至 **9.8–34.4 ms** |
| `networkMode` | `KRUN_DSH_NETWORK_MODE` | `auto` | `auto`（`read-only` 离线，其余在线）、`offline`、`loopback` 或 `online` |
| `egressAllowDomains` | — | `[]` | 可选域名白名单（由 `krun` L3/DNS 防火墙强制执行） |
| `egressDenyDomains` | — | `[]` | 可选域名黑名单（由 `krun` L3/DNS 防火墙强制执行） |
| `timeoutMs` | `KRUN_DSH_TIMEOUT_MS` | `120000` | 默认命令超时（毫秒） |
| `maxTimeoutMs` | `KRUN_DSH_MAX_TIMEOUT_MS` | `600000` | 单次超时上限（毫秒） |
| `maxOutputBytes` | `KRUN_DSH_MAX_OUTPUT_BYTES` | `64000` | 单流内存截断上限（超出部分懒落盘至 `0600` 溢出临时文件） |
| `maxSpillBytes` | — | `67108864` | 单流溢出暂存文件上限（64 MiB；`dispose()` 时自动删除，除非设 `keepSpillFilesOnDispose: true`） |
| `memoryMaxBytes` / `pidsMax` / `cpuQuotaPercent` / `maxFileSizeBytes` | — | 未设 | 可选逐作业 `cgroup2` 与 `RLIMIT_FSIZE` 硬配额 |
| `guestWorkspacePath` | — | `/mnt/workspace` | 来宾内工作区挂载点（必须以 `/mnt/` 开头） |

## 科学计算环境（零拷贝 `--ro-block` 扩展包）

为了保持默认 Harness rootfs 精简（压缩后约 53–62 MiB，含 `bash`、`git`、`curl`、`python3`、`pip`、`nodejs`、`npm` 与 `sqlite`），同时以原生 OpenBLAS 算力运行完整科研 Python 生态，`krun` 提供模块化只读 ext4 科学计算扩展包构建脚本（[`scripts/build-sci-pack.py`](../../scripts/build-sci-pack.py)）：

```bash
# 构建独立 640 MiB 只读 ext4 科学计算扩展包（压缩后约 185 MiB）
python3 scripts/build-sci-pack.py --arch arm64 --out target/sci-pack-arm64.ext4   # Apple Silicon macOS
python3 scripts/build-sci-pack.py --arch amd64 --out target/sci-pack-amd64.ext4   # Windows x64 / Linux x86_64

# 挂载接入 DeepSeek Harness（经 virtio-blk 只读挂载至 /opt/krun/sci，零拷贝开销）
export KRUN_SCI_PACK=/绝对路径/sci-pack-arm64.ext4
dsh --profile web-krun
```

也可在运行 `./scripts/setup-libkrun-vm.sh` 或 `scripts/build-windows-rootfs.py` 时传入 `--sci` 将科学计算栈直接烘焙进基础 rootfs。

- **内置原生预编译科学栈（Alpine 3.24 musl）**：OpenBLAS `0.3.30`、LAPACK `3.12`、NumPy `2.4.6`、SciPy `1.17.1`、Pandas `3.0.3`、Matplotlib `3.10.6`（含 DejaVu 字体）、scikit-learn `1.5.2`、SymPy `1.14.0`、statsmodels `0.14.6`、h5py `3.15.1`、Pillow `12.2.0`、openpyxl `3.1.5`、networkx `3.6.1`、pytest `9.0.3` 与 `uv 0.11.19`。
- **来宾 `krun-guest`（`broker.rs`）自动装配与隔离**：
  - 检测到 `/opt/krun/sci` 挂载后自动前置注入 `PATH`、`PYTHONPATH` 与 `LD_LIBRARY_PATH`，并始终导出非空 `PATH` 保障 CPython `sys.executable` 与 `multiprocessing`（`Queue`/`Pool`）正常启动。
  - 在每个作业私有挂载命名空间内全新挂载**逐作业独立 `tmpfs(mode=1777)` `/dev/shm`**，使非特权 `uid=2000` 可用 `multiprocessing.shared_memory` 与 POSIX 信号量，且并发作业间严格隔离。
  - 自动配置无头绘图 `MPLBACKEND=Agg`、可写 `MPLCONFIGDIR=/tmp/.config/matplotlib`、`HDF5_DISABLE_VERSION_CHECK=1`、UTF-8 语言环境，以及有界 BLAS/OpenMP 线程预算（`OPENBLAS_NUM_THREADS`/`OMP_NUM_THREADS`/`MKL_NUM_THREADS`/`NUMEXPR_NUM_THREADS`/`VECLIB_MAXIMUM_THREADS` 钳制在 `1..=64`，不覆盖调用方显式传值）。
  - 对 `/opt/krun/sci` 内核级强制 `MS_RDONLY`（篡改返回 `EROFS`），并自动将探测到的核心工具与科学库列表注入 DeepSeek Harness `ctx.systemPrompt`（`krun:microvm` 段落，同时提示顶层工作区 `.git` 受防宿主机逃逸写保护）。

例如，在 `$DSH_HOME/profiles/web-krun/cordis.patch.yml` 中仅放行 npm 与 PyPI 域名并限制单命令内存 1 GiB：

```yaml
- id: krun-shell
  config:
    networkMode: online
    egressAllowDomains:
      - registry.npmjs.org
      - pypi.org
      - files.pythonhosted.org
    memoryMaxBytes: 1073741824
    pidsMax: 256
```

## 实际测试与验证结果

### 1. 运行单元与属性测试（无需启动微虚拟机）

```bash
node --test integrations/deepseek-harness/test/plugin.test.mjs
```

共 8 组测试，包含 500 轮确定性随机属性测试（校验 `BoundedStreamBuffer` 与独立字节切片 oracle 逐字节一致）、懒落盘溢出文件（`0600`、`maxSpillBytes` 与销毁清理）、宿主/来宾路径映射与符号链接拒收、`resolve()` 超时钳制、`read-only` `EROFS` 识别、增量流式 `readOutput()` / `observed` / `kill()`、`timedOut` 与 `aborted` 首因互斥判定，以及 Cordis `apply()` / `systemPrompt` / `dispose()` 生命周期。

### 2. 运行 12 项 Harness 全操作 E2E 与 9 项科学计算 E2E 真机测试

```bash
# 12 项 Harness 全操作真机 E2E（Bash、Python、Node.js、Git、溢出暂存、cgroup2、并发与隔离）
KRUN_DSH_LIVE_E2E=1 node --test integrations/deepseek-harness/test/e2e.live.test.mjs

# 9 项科学计算真机 E2E（OpenBLAS DGEMM、SciPy、Pandas、Matplotlib、sklearn、SymPy、h5py、多进程 /dev/shm、只读包防篡改）
KRUN_DSH_SCI_E2E=1 KRUN_SCI_PACK=target/sci-pack-arm64.ext4 node --test integrations/deepseek-harness/test/sci.e2e.live.test.mjs
```

已在全部三端真机采用单进程融合 `--ephemeral --inline-workspace-io` 冷启路径实测通过（macOS/Linux 只读共享 `overlayfs` 零拷贝根盘、Windows 256 MiB QCOW2 Overlay + 进程内 WHP VMM、4 MiB/16 MiB 并行分片 SHA-256、零 `fork` `guestTools` 直报，退出后均 **0 残留 `krun-vm` 进程**）：

| 测试项 / 实测指标 | macOS Apple Silicon（HVF，M6） | Windows 11 x64（WHP + 企业 EDR，Xeon w5-2445） | Linux x86_64（KVM，Xeon Gold 5418Y） |
| --- | --- | --- | --- |
| `plugin.test.mjs`（单元 + 500 轮属性 + `KrunPythonWorker`） | **9/9 PASS** | **9/9 PASS** | **9/9 PASS**（Node v22.14.0） |
| 纯冷启 → FUSE 首命令（标准 Harness / +640 MiB `sciPack`） | **152.7–162.3 ms** min（`157.6 ms` P50） | **376.4 ms** min / **383.7 ms** P50 标准 · **522.5 ms** `sciPack` | **221.3 ms** min / **238.2 ms** P50 标准 · **313.1 ms** `sciPack` |
| 临时微虚拟机 `dispose()` 销毁耗时 | **2.2–3.4 ms**（提速 **42–50×**） | **145.5 ms**（提速 **1.9×**） | **31.9–33.6 ms** P50 |
| 后台 `warmup()`（`prewarm: true`）后首条 FUSE 命令感知耗时 | **9.8 ms** | **34.4 ms** | **16.6 ms** |
| FUSE RW `ls -la flat500` / `find+stat 1000`（0 ms 跨命令一致） | **33.3 ms**（**40×**）· **48.1 ms**（**128×**） | **62.0 ms**（**164×**）· **120.5 ms**（**~120×**） | **41.4–57.6 ms** · **65.8 ms**（`open+read 500` **214.8 ms**） |
| 16 MiB 标准输出流式读取（`FrameAccumulator` + `collectOutput: false`） | **83.9 ms** · **ΔRSS +8.1 MiB**（内存降 **8.9×**） | **189.5 ms** · **ΔRSS +1.9 MiB**（内存降 **22×**） | **154.5 ms** · **ΔRSS +3.8 MiB** |
| 13 项 Harness 全操作 E2E（`e2e.live.test.mjs`） | **PASS**（`1.75–4.30 s`）· 暖执行 **P50 2.86 ms** | **PASS**（`4.33 s`）· 暖执行 **P50 6.16 ms** | **PASS**（`4.18–6.13 s`）· 原生暖执行 **P50 1.26 ms** |
| 10 项科学计算 E2E（`sci.e2e.live.test.mjs`，冷启 Python 3.14 + `--ro-block`） | **PASS**（`4.77 s`）· 冷启 **189 ms** | **PASS**（`7.81 s`）· 冷启 **492 ms** | **PASS** · `sciPack` 冷启 **313.1 ms** |
| 微虚拟机内 OpenBLAS `DGEMM(1024×1024)` 算力（4 vCPU） | **144.02 GFLOPS**（`14.9 ms`） | **287.2–290.1 GFLOPS**（`7.4–7.5 ms`） | 稳态 **162.7–174.8 GFLOPS**（`12.3–13.2 ms`） |
| 持久 `KrunPythonWorker` 256×256 矩阵乘（对比子进程 `import numpy`） | **0.46–0.87 ms**（对比 `112.3 ms` = **~180×**） | **0.82–1.19 ms**（对比 `173.8 ms` = **150–200×**） | **0.50–0.55 ms**（对比 `188.7 ms` 冷 `import numpy` = **~350×**） |
| 科学库栈 + `uv` + 多进程/私有 `/dev/shm` + `EROFS` 防篡改 + 只读分析 | **10/10 库 + `uv` · PASS** | **10/10 库 + `uv` · PASS** | **10/10 库 + `uv` · PASS** |

上述两套实机套件完整验证：
- `workspace-write` 模式下宿主↔来宾 FUSE 实时同步（含 POSIX 原子覆盖重命名、`chmod`/`utimensat` 及顶层 `.git` 防逃逸写拒绝）、Linux 内核隔离、`uid=2000`、`NoNewPrivs=1`、`Seccomp=2`，以及宿主机目录不可见。
- Bash 数组/管道/进程替换、Python 3.14（`venv`、`sqlite3`、Unicode、大 `stdin`）、Node.js 24（`fs`/`crypto`/本地回环 `http`）、子目录 `git init`/`commit`/`diff`、多作业并发、`cgroup2` OOM 与 `RLIMIT_FSIZE` 限额，以及大输出懒落盘与退出清理。
- 端到端科学计算流水线：OpenBLAS DGEMM、SciPy `optimize`/`fft`/`linalg`、Pandas CSV 与 Excel（`openpyxl`）、Matplotlib 无头 PNG 渲染（`Agg` + DejaVu 字体）、scikit-learn `Ridge`、SymPy 符号微积分、`statsmodels` OLS、`h5py` HDF5、`networkx`、`uv`、Python 3.14 `multiprocessing.Queue`/`Pool(2)`/`SharedMemory`、跨作业 `/dev/shm` 隔离（`VISIBLE=False`）、`/opt/krun/sci` `EROFS` 防篡改及 `read-only` 分析模式。
- 后台流式输出（`readOutput()` + `observed.stdout.readFrom(0)`）、`kill()` 经 `broker_cancel` 即时清杀与前台超时分类（`timedOut: true`、`aborted: false`）。

### 3. 真实 `@deepseek-ai/dsh@0.2.2-rc.5` 联调验证

已直接对接 npm 发布的 `@deepseek-ai/dsh@0.2.2-rc.5` 实测通过：
- `dsh plugin --profile web-krun add ./integrations/deepseek-harness` 约 120 ms 完成链接，零编译、零 `allowBuilds` 安全弹窗。
- 真实加载 `@deepseek-ai/cordis` + `@deepseek-ai/dsh-tools` + `@deepseek-ai/dsh-sandbox-policy` + `@deepseek-ai/dsh-tool-bash` 后调用原生 `bash` 模型工具：读写与隔离正常，`read-only` 写拒自动触发 DeepSeek Harness 原生 `[sandbox: file access denied under read-only mode]` 升级审批提示。
- `dsh --profile web-krun --no-open` 完整启动 DeepSeek Harness Web 服务，退出后零残留 `krun-vm` 进程。

## 常见问题

- **提示 `no guest rootfs image found`**：将 `KRUN_VM_RUNTIME_DIR` 指向 `./scripts/setup-libkrun-vm.sh`（macOS/Linux）或 `setup-windows-runtime.ps1`（Windows）生成的目录，或显式设置 `KRUN_VM_IMAGE`。
- **精简 Alpine 镜像缺少 `bash`**：`KrunMicroVmRuntime` 启动时会自动探测镜像内是否安装 `bash`，未安装时透明回退 `/bin/sh`。
- **卸载插件**：执行 `dsh plugin --profile web-krun remove @kense-labs/dsh-krun` 即可同时移除依赖与配置层。
