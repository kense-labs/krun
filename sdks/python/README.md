# krun-client

The Python client for the krun-vm broker provides synchronous and asyncio APIs.
Install the krun runtime and knix separately and put krun-vm on PATH.

```python
from krun_client import BrokerClient

with BrokerClient.connect("example", ephemeral=True) as client:
    result = client.exec(["/bin/echo", "hello"])
    print(result.stdout.decode())
```
