#!/usr/bin/env bash
# Minimal Single-Node Developer Topology:
#   Single k3s server directly backed by pure-K `krun cri serve` over unix:///run/krun/cri.sock.
set -euo pipefail

K3S_VERSION="${K3S_VERSION:-v1.37.4+k3s1}"
AGENT_SANDBOX_VERSION="${AGENT_SANDBOX_VERSION:-v1.0.15}"
KRUN_BIN="${KRUN_BIN:-/usr/local/bin/krun}"
KNIX_BIN="${KNIX_BIN:-/usr/local/bin/knix}"
KRUN_SOCK="${KRUN_SOCK:-/run/krun/cri.sock}"
KRUN_STATE_DIR="${KRUN_STATE_DIR:-/var/lib/krun}"

[ -x "${KRUN_BIN}" ] || { echo "error: KRUN_BIN not executable: ${KRUN_BIN}" >&2; exit 1; }
[ -x "${KNIX_BIN}" ] || { echo "error: KNIX_BIN not executable: ${KNIX_BIN}" >&2; exit 1; }

if ! command -v k3s >/dev/null 2>&1; then
    curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${K3S_VERSION}" INSTALL_K3S_SKIP_START=true sh -
fi

mkdir -p "$(dirname "${KRUN_SOCK}")" "${KRUN_STATE_DIR}"
rm -f "${KRUN_SOCK}"

echo "[k3s-single] Starting pure-K krun CRI v1 gateway on ${KRUN_SOCK}..."
KNIX_BIN="${KNIX_BIN}" nohup "${KRUN_BIN}" cri serve \
    --socket "${KRUN_SOCK}" \
    --state-dir "${KRUN_STATE_DIR}" \
    --capacity-tier node \
    --stream-addr 127.0.0.1:0 \
    >/var/log/krun-cri.log 2>&1 &

for _ in $(seq 1 50); do
    [ -S "${KRUN_SOCK}" ] && break
    sleep 0.1
done
[ -S "${KRUN_SOCK}" ] || { echo "error: krun CRI socket failed to start" >&2; exit 1; }

echo "[k3s-single] Starting k3s server --container-runtime-endpoint unix://${KRUN_SOCK}..."
nohup k3s server \
    --container-runtime-endpoint "unix://${KRUN_SOCK}" \
    --write-kubeconfig-mode 0644 \
    --disable traefik,servicelb,metrics-server,local-storage \
    --node-label "sandbox.krun.io/runtime=knix-pure-k" \
    >/var/log/k3s-single.log 2>&1 &

export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
for _ in $(seq 1 60); do
    kubectl get nodes >/dev/null 2>&1 && break
    sleep 1
done
kubectl label node "$(hostname)" node-role.kubernetes.io/agent-sandbox=true --overwrite

echo "[k3s-single] Applying official kubernetes-sigs/agent-sandbox ${AGENT_SANDBOX_VERSION} CRDs..."
kubectl apply -f "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox-with-extensions.yaml"
kubectl get nodes -o wide
