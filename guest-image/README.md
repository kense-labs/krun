# krun-base (Guest Rootfs Template)

Minimal Debian Bookworm guest rootfs template for `krun-vm`.

## Export a Unix `rootfs.tar.gz` (macOS HVF / Linux KVM)

```bash
# 1. Cross-compile static musl krun-guest for your guest arch (aarch64 or x86_64)
cargo build --release --target aarch64-unknown-linux-musl -p krun-vm --bin krun-guest

# 2. Build and export the rootfs tarball
docker build -t krun-base:latest -f guest-image/Dockerfile guest-image
cid="$(docker create krun-base:latest)"
docker cp target/aarch64-unknown-linux-musl/release/krun-guest "$cid:/usr/local/bin/krun-guest"
docker export "$cid" | gzip -c > rootfs.tar.gz
docker rm "$cid"

# 3. Seal the runtime directory into bundle.json
krun-vm bundle seal --dir /path/to/runtime
```

For Windows WHP (`rootfs.ext4`), populate an ext4 image from the exported rootfs tree (including `/usr/local/bin/krun-guest` built for `x86_64-unknown-linux-musl`) and seal it with 16 MiB parallel verification chunks:

```powershell
krun-vm bundle seal --dir C:\path\to\runtime --chunk-mib 16
```
