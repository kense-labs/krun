# krun-e2b

Use the E2B-compatible Sandbox and AsyncSandbox APIs with a local krun runtime.
The Python package installs krun-client. Install krun-vm and knix separately.

```python
from krun_e2b import Sandbox

with Sandbox.create(allow_internet_access=False) as sandbox:
    print(sandbox.commands.run("echo hello").stdout)
```
