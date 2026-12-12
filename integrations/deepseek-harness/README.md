# `@kense-labs/dsh-krun` — DeepSeek Harness Integration

Out-of-the-box [DeepSeek Harness (`dsh`)](https://github.com/deepseek-ai/deepseek-harness) bundle plugin that replaces host-shared process sandboxes (`bash-sandbox` / `pwsh-sandbox`) with a persistent hardware-isolated `krun` Linux microVM (`ctx.shell` / `ShellExecutor`) across **macOS Apple Silicon (HVF)**, **Linux (KVM)**, and **Windows x64 (WHP)** — with zero WSL, zero Docker Desktop, and zero build step.

Full tutorials:
- English: [docs/guides/deepseek-harness.md](../../docs/guides/deepseek-harness.md)
- 简体中文：[docs/guides/deepseek-harness.zh-CN.md](../../docs/guides/deepseek-harness.zh-CN.md)

## Quick install

```bash
# 1. Create a DeepSeek Harness web profile and attach @kense-labs/dsh-krun
dsh --profile web-krun --from-default-profile web --dump-config >/dev/null
dsh plugin --profile web-krun add /path/to/krun/integrations/deepseek-harness

# 2. Point to your krun runtime bundle (auto-discovered inside a krun checkout) and start
export KRUN_VM_RUNTIME_DIR=/path/to/krun/target/native-runtime
dsh --profile web-krun
```

## Tests

```bash
# Fast unit & Cordis lifecycle tests (no VM required)
node --test test/plugin.test.mjs

# Real-hardware live microVM E2E tests (workspace-write, read-only EROFS, warm latency, streaming kill, timeout)
KRUN_DSH_LIVE_E2E=1 node --test test/e2e.live.test.mjs
```
