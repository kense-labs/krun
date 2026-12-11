# krun-base — minimal Debian Bookworm guest rootfs template for krun-vm.
# Export the built container filesystem as `rootfs.tar.gz` (macOS HVF / Linux KVM)
# or pack it into an ext4 disk image (`rootfs.ext4`) for Windows WHP, placing
# the static musl `krun-guest` binary at `/usr/local/bin/krun-guest`.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /mnt/ws /run/krun /var/lib/krun/caches /workspace

WORKDIR /
CMD ["/usr/local/bin/krun-guest"]
