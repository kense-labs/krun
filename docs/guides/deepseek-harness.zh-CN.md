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
| `networkMode` | `KRUN_DSH_NETWORK_MODE` | `auto` | `auto`（`read-only` 离线，其余在线）、`offline`、`loopback` 或 `online` |
| `egressAllowDomains` | — | `[]` | 可选域名白名单（由 `krun` L3/DNS 防火墙强制执行） |
| `egressDenyDomains` | — | `[]` | 可选域名黑名单（由 `krun` L3/DNS 防火墙强制执行） |
| `timeoutMs` | `KRUN_DSH_TIMEOUT_MS` | `120000` | 默认命令超时（毫秒） |
| `maxTimeoutMs` | `KRUN_DSH_MAX_TIMEOUT_MS` | `600000` | 单次超时上限（毫秒） |
| `maxOutputBytes` | `KRUN_DSH_MAX_OUTPUT_BYTES` | `64000` | 单流内存截断上限（字节） |
| `memoryMaxBytes` / `pidsMax` / `cpuQuotaPercent` / `maxFileSizeBytes` | — | 未设 | 可选逐作业 `cgroup2` 与 `RLIMIT_FSIZE` 硬配额 |
| `guestWorkspacePath` | — | `/mnt/workspace` | 来宾内工作区挂载点（必须以 `/mnt/` 开头） |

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

### 1. 运行单元测试（无需启动微虚拟机）

```bash
node --test integrations/deepseek-harness/test/plugin.test.mjs
```

覆盖 `BoundedStreamBuffer` 尾部截断与失损游标、宿主/来宾路径映射与符号链接拒收、`resolve()` 超时钳制、`read-only` `EROFS` 识别、增量流式 `readOutput()` / `observed` / `kill()`、`timedOut` 与 `aborted` 首因互斥判定，以及 Cordis `apply()` / `dispose()` 生命周期。

### 2. 运行真机微虚拟机端到端测试

```bash
KRUN_DSH_LIVE_E2E=1 node --test integrations/deepseek-harness/test/e2e.live.test.mjs
```

拉起真实 `krun` 微虚拟机并验证：
- `workspace-write` 模式下宿主↔来宾 FUSE 实时同步、Linux 内核隔离、`uid=2000`、`NoNewPrivs=1`、`Seccomp=2`，以及宿主机 `/Users` 不可见。
- 子目录 `workdir` 映射、`additionalWritableRoots`（`/mnt/extra-0`）、`stdin` 管道输入与 `dshEnv` 优先级。
- `read-only` 模式下读成功、写触发 `EROFS`（`result.sandbox = { mode: "read-only", denied: true, enforcement: "full" }`），宿主机源文件毫发无损。
- 连续 10 次暖执行池调度延迟（Apple Silicon HVF 实测 **P50 1.66 ms，最低 1.39 ms**；Windows 11 x64 WHP 开启企业 EDR 实测 **P50 7.39 ms，最低 7.09 ms**）。
- 后台流式输出（`readOutput()` + `observed.stdout.readFrom(0)`）与 `kill()` 经 `broker_cancel` 即时清杀。
- 前台超时分类（`timedOut: true`、`aborted: false`）与退出后**零残留 `krun-vm` 进程**。

### 3. 真实 `@deepseek-ai/dsh@0.2.2-rc.5` 联调验证

已直接对接 npm 发布的 `@deepseek-ai/dsh@0.2.2-rc.5` 实测通过：
- `dsh plugin --profile web-krun add ./integrations/deepseek-harness` 约 120 ms 完成链接，零编译、零 `allowBuilds` 安全弹窗。
- 真实加载 `@deepseek-ai/cordis` + `@deepseek-ai/dsh-tools` + `@deepseek-ai/dsh-sandbox-policy` + `@deepseek-ai/dsh-tool-bash` 后调用原生 `bash` 模型工具：读写与隔离正常，`read-only` 写拒自动触发 DeepSeek Harness 原生 `[sandbox: file access denied under read-only mode]` 升级审批提示。
- `dsh --profile web-krun --no-open` 完整启动 DeepSeek Harness Web 服务，退出后零残留 `krun-vm` 进程。

## 常见问题

- **提示 `no guest rootfs image found`**：将 `KRUN_VM_RUNTIME_DIR` 指向 `./scripts/setup-libkrun-vm.sh`（macOS/Linux）或 `setup-windows-runtime.ps1`（Windows）生成的目录，或显式设置 `KRUN_VM_IMAGE`。
- **精简 Alpine 镜像缺少 `bash`**：`KrunMicroVmRuntime` 启动时会自动探测镜像内是否安装 `bash`，未安装时透明回退 `/bin/sh`。
- **卸载插件**：执行 `dsh plugin --profile web-krun remove @kense-labs/dsh-krun` 即可同时移除依赖与配置层。
