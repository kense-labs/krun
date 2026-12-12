# E2B Compatibility SDKs for `krun` (`@kense-labs/e2b` & `krun-e2b`)

Drop-in **E2B Sandbox** and **Code Interpreter** compatible SDKs for **TypeScript/Node.js** and **Python (sync + `asyncio`)**, powered by hardware-isolated `krun` Linux microVMs (**Windows WHP**, **macOS Apple Silicon HVF**, **Linux KVM**) with zero WSL, zero Docker, and zero external runtime dependencies.

- **TypeScript / JavaScript**: [`typescript/`](typescript/) (`@kense-labs/e2b` — ESM + `.d.ts` + local HTTP gateway `krun-e2b-server`)
- **Python 3.9+**: [`python/`](python/) (`krun-e2b` / `krun_e2b` — sync `Sandbox` & `AsyncSandbox` + `py.typed`)
- **Template Builder**: [`scripts/build-e2b-template.py`](../../scripts/build-e2b-template.py) (build & register templates from Dockerfile, Docker/OCI image, rootfs tarball, or ext4 image)
- **HTTP Gateway Contract**: [`contracts/e2b-gateway.json`](../../contracts/e2b-gateway.json)
- **Full Guides**: [English Guide](../../docs/guides/e2b.md) · [中文教程](../../docs/guides/e2b.zh-CN.md)

## Quick test

```bash
# TypeScript SDK, HTTP gateway & template builder unit tests (no VM required)
node --test integrations/e2b/typescript/test/unit.test.mjs integrations/e2b/typescript/test/gateway.test.mjs

# Python unit tests (sync + asyncio, zero ResourceWarnings)
PYTHONPATH=integrations/e2b/python:sdks/python python3 -W error::ResourceWarning \
  -m unittest discover -s integrations/e2b/python/tests -p 'test_e2b_unit.py' -v

# Start local E2B-compatible HTTP control plane (binds 127.0.0.1:49983, fail-closed X-API-Key)
node integrations/e2b/typescript/bin/krun-e2b-server.mjs --port 49983

# Real-hardware microVM E2E tests (auto-discovers target/native-runtime or KRUN_VM_RUNTIME_DIR)
node --test integrations/e2b/typescript/test/e2e.live.test.mjs
PYTHONPATH=integrations/e2b/python:sdks/python python3 -W error::ResourceWarning \
  -m unittest discover -s integrations/e2b/python/tests -p 'test_e2b_live.py' -v
```
