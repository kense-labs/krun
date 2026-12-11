# krun-base — minimal guest image for krun-vm.
# Default tag: krun-base:latest
# Runtime always overrides CMD: `docker create … <image> sleep infinity`.
FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*

# Minimal userland for guest sh -c wrapper + tools sock paths.
WORKDIR /

CMD ["sleep", "infinity"]
