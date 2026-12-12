# E2B Sandbox 与 Code Interpreter 兼容指南（`@kense-labs/e2b` / `krun-e2b`）

[English](e2b.md) · 简体中文

`krun` 内置零依赖 **TypeScript/Node.js**（`integrations/e2b/typescript`）与 **Python 3.9+ 同步/`asyncio`**（`integrations/e2b/python`）适配包，在本地硬件级隔离的 `krun` Linux 微虚拟机（**Windows WHP**、**macOS Apple Silicon HVF**、**Linux KVM**）上直接提供 **E2B Sandbox** 与 **E2B Code Interpreter** 兼容接口。

## 已实现的 E2B 接口覆盖

| 模块 | 支持的方法 | `krun` 底层能力 |
| --- | --- | --- |
| **生命周期、指标与注册表** | `Sandbox.create`、`Sandbox.connect`、`Sandbox.list`（`SandboxPaginator`）、`Sandbox.kill`、`isRunning`、`getInfo`、`getMetrics`、`setTimeout`、`kill`（幂等）、`with` / `async with` / `await using` | 默认单进程融合 `--ephemeral` 启动、持久化跨进程注册表，及 `/proc/stat`+`/proc/meminfo`+`statvfs` 内核实时指标 |
| **命令执行（`sandbox.commands`）** | `run`（前台 + `background: true`、`cwd`、`envs`、`user`、`stdin`、`timeout`、`onStdout`/`onStderr`、`CommandExitError`/`TimeoutError`）、`start`、`list`、`connect`、`sendStdin`、`kill` | 16 槽位 `cgroup2` `broker_exec`（前台 ~1.2 ms）与 `session_open`（后台） |
| **文件系统（`sandbox.files`）** | `read`（`text`/`bytes`/`blob`/真 O(1) 分块 `stream`）、`write`（自动建父目录 + >8 MiB 分块）、`writeFiles`、`list(depth)`、`getInfo`、`exists`、`makeDir`、`rename`、`remove`、事件驱动 `watchDir`（Linux 内核 `inotify`，<2 ms 延迟，自动降级轮询） | 位置参数隔离执行（零 Shell 注入）、`collectOutput: false` 流式帧、纯标准库 `ctypes` `inotify_init1`，及可选宿主 `workspaceDir` FUSE-over-vsock 挂载 |
| **交互式伪终端（`sandbox.pty`）** | `create`、`sendInput` / `send_stdin`、`resize`、`connect`、`kill` | 真实 Linux `/dev/ptmx` PTY（`session_open(pty=true)` 与 `session_resize`） |
| **宿主机端口预览** | `sandbox.getHost(port)` / `sandbox.get_host(port)` | `BrokerPortForwarder` 自动双栈映射 `127.0.0.1:<port>` 与 `[::1]:<port>` |
| **代码解释器（Code Interpreter）** | `runCode` / `run_code`（有状态 Python + JS + Bash、末行表达式 `execution.text`、富文本 `_repr_*_()`/`display()`/自动 `matplotlib` PNG 捕获、流式回调、结构化 `ExecutionError`）、`createCodeContext`、`listCodeContexts`、`restartCodeContext`、`removeCodeContext` | 基于 `session_open` 的持久常驻 Python 解释器（暖轮次 ~0.4–1.1 ms，零 Jupyter/ZMQ 膨胀）+ `/opt/krun/sci` 科学计算扩展包 |
| **自定义模板与本地 HTTP 网关** | `scripts/build-e2b-template.py` + `registerTemplate`/`resolveTemplate`/`listTemplates`；`E2bGatewayServer` / `krun-e2b-server`（`POST/GET/DELETE /sandboxes`、`/timeout`、`/connect`、`/metrics`、`/files`、`/commands`、`/code/run`、`/host/{port}`） | 确定性根盘模板注册表（`<stateDir>/e2b-templates/`）与零依赖环回（`127.0.0.1`）HTTP 网关（常量时间 `X-API-Key`/`X-Access-Token` 鉴权与原子 `maxSandboxes` 配额） |

## TypeScript / JavaScript 快速上手

```js
import { Sandbox } from "./integrations/e2b/typescript/src/index.mjs";

const sbx = await Sandbox.create("code-interpreter-v1", {
  timeoutMs: 120_000,
  envs: { APP_ENV: "dev" },
  metadata: { owner: "agent" },
});

try {
  const out = await sbx.commands.run("uname -s && id -u");
  console.log(out.stdout);

  await sbx.files.write("/home/user/hello.txt", "hello from krun");
  console.log(await sbx.files.read("/home/user/hello.txt"));

  await sbx.runCode("x = 21");
  const exec = await sbx.runCode("x * 2");
  console.log(exec.text); // "42"

  const srv = await sbx.commands.start("python3 -m http.server 18080 --bind 0.0.0.0");
  console.log(`本地预览地址: http://${sbx.getHost(18080)}`);
  await srv.kill();
} finally {
  await sbx.kill();
}
```

## Python 快速上手（同步与 `asyncio`）

```python
from krun_e2b import Sandbox

with Sandbox.create("code-interpreter-v1", timeout=120) as sbx:
    print(sbx.commands.run("uname -s").stdout)
    sbx.files.write("note.txt", "hello")
    sbx.run_code("a = 19")
    execution = sbx.run_code("a + 23")
    print(execution.text)  # "42"
```

```python
import asyncio
from krun_e2b import AsyncSandbox

async def main() -> None:
    async with await AsyncSandbox.create(timeout=120) as sbx:
        r1, r2 = await asyncio.gather(
            sbx.run_code("x = 15\nx"),
            sbx.run_code("x = x * 3\nx"),
        )
        print(r1.text, r2.text)  # 15 45

asyncio.run(main())
```

## 本地 E2B HTTP 控制面网关与自定义模板

```bash
# 从 Dockerfile、Docker/OCI 镜像、rootfs tarball 或 ext4 镜像构建并注册可复用模板
python3 scripts/build-e2b-template.py \
  --name my-python-env \
  --from-image-file target/native-runtime/rootfs.ext4 \
  --env APP_MODE=prod --vcpus 2 --memory-mib 1024

# 启动零依赖本地 E2B HTTP 网关（默认仅监听 127.0.0.1:49983，fail-closed 鉴权）
E2B_API_KEY="local-dev-secret" node integrations/e2b/typescript/bin/krun-e2b-server.mjs --max-sandboxes 8

# 通过标准 E2B REST API 创建沙箱
curl -sS -X POST http://127.0.0.1:49983/sandboxes \
  -H "X-API-Key: local-dev-secret" -H "Content-Type: application/json" \
  -d '{"templateID":"my-python-env","timeout":120}'
```

完整接口契约见 [`contracts/e2b-gateway.json`](../../contracts/e2b-gateway.json)。

## `krun` 原生增强项与差异说明

- **宿主机目录热挂载**：传入 `workspaceDir`（Python 为 `workspace_dir`）即可通过二进制 FUSE-over-vsock 将宿主机目录热挂到 `/mnt/workspace`（支持 `workspaceReadOnly: true` 只读锁）。
- **零拷贝科学计算包**：传入 `sciPack`（或设置 `KRUN_SCI_PACK`）将只读 `/opt/krun/sci`（OpenBLAS/NumPy/SciPy/Pandas/Matplotlib）挂入 `runCode()`。
- **跨进程持久沙箱**：传入 `persistent: true`（或指定 `machineName`）后，可在不同进程间通过 `Sandbox.connect(sandboxId)` 重连。
- **与云端 E2B 的边界差异**：`krun` 是本机优先运行时，`getHost(port)` 返回宿主机 `127.0.0.1:<port>` 而非公网子域名；不做云端内存快照 `pause()`/`resume()`，改由亚秒级冷启动与持久化磁盘替代。

## 形式化验证与测试

- **TLA+ / TLC 并发证明（[`specs/tla/E2bSandboxLifecycle.tla`](../../specs/tla/E2bSandboxLifecycle.tla)）**：小规模 **2,289** 独立状态与扩大规模 **187,082** 独立状态（97.9 万生成状态）均 `PASS`，`0` 死锁、`13/13` 动作覆盖、`5/5` 变异体 `VIOLATION`、`0` 逃生通道，证明过期定时器单调纪元保护、单飞上下文去重、同上下文串行执行互斥、销毁/移除零会话泄漏及注册表一致性。
- **TLA+ / TLC 并发证明（[`specs/tla/E2bGatewayLifecycle.tla`](../../specs/tla/E2bGatewayLifecycle.tla)）**：小规模 **646** 独立状态与扩大规模 **8,142** 独立状态（5.28 万生成状态）均 `PASS`，`0` 死锁、`12/12` 动作覆盖、`5/5` 变异体 `VIOLATION`、`0` 逃生通道，证明 fail-closed 鉴权、并发 `maxSandboxes` 原子配额守恒、创建失败/停机无配额泄漏、禁止向已删除/关闭沙箱派发操作及 `close()` 零 VM 泄漏。
- **Rust Kani / CBMC 有界证明（`crates/krun-vm/src/net_nat.rs`、`crates/krun-vm/src/protocol.rs`）**：证明 `is_forwardable_guest_port` 全量 $2^{16}$ 端口阻断策略、`BrokerPortSnooper::step_frames` 零分配帧扫描器，以及 `validate_broker_lease_id` / `validate_guest_mount_path` / `validate_cache_subdir` 路径穿越与控制字符防线。
