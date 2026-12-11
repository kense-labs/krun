# krun-base (Guest Image)

Minimal Debian Bookworm guest rootfs image for `krun-vm`.

```bash
docker build -t krun-base:latest -f guest-image/Dockerfile guest-image
docker image inspect krun-base:latest --format '{{.Id}}'
```

Pin images by digest (`sha256:...`) when configuring `KRUN_VM_IMAGE`.
