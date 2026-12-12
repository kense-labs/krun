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
# Optional: attach a zero-copy read-only Scientific Computing Pack (/opt/krun/sci)
# export KRUN_SCI_PACK=/path/to/krun/target/sci-pack-arm64.ext4
dsh --profile web-krun
```

## Tests

```bash
# Fast unit, 500-run property test, KrunPythonWorker & Cordis lifecycle tests (no VM required)
node --test test/plugin.test.mjs

# 13-area live microVM Harness full-operations E2E (Bash, Python, Node.js, Git, spill, cgroup2, FUSE coherence & isolation)
KRUN_DSH_LIVE_E2E=1 node --test test/e2e.live.test.mjs

# 10-area live microVM Scientific Computing E2E (OpenBLAS, SciPy, Pandas, Matplotlib, sklearn, SymPy, h5py, shm & KrunPythonWorker)
KRUN_DSH_SCI_E2E=1 KRUN_SCI_PACK=/path/to/sci-pack.ext4 node --test test/sci.e2e.live.test.mjs
```
