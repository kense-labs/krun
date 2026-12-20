#!/usr/bin/env bash
# Recommended Production Hybrid Topology:
#   - Control-plane node: k3s server (default containerd) running CoreDNS, agent-sandbox-controller,
#     and agent-sandbox-router.
#   - Sandbox worker node: pure-K `krun cri serve --capacity-tier node` + `k3s agent` connected via
#     standard CRI v1 Unix socket (`unix:///run/krun/cri.sock`), labeled & tainted for AI agent workloads.
set -euo pipefail

ROLE="${1:-}"
K3S_VERSION="${K3S_VERSION:-v1.37.4+k3s1}"
AGENT_SANDBOX_VERSION="${AGENT_SANDBOX_VERSION:-v1.0.15}"
KRUN_BIN="${KRUN_BIN:-/usr/local/bin/krun}"
KNIX_BIN="${KNIX_BIN:-/usr/local/bin/knix}"
KRUN_SOCK="${KRUN_SOCK:-/run/krun/cri.sock}"
KRUN_STATE_DIR="${KRUN_STATE_DIR:-/var/lib/krun}"
KRUN_CIDR="${KRUN_CIDR:-10.42.0.0/16}"

usage() {
    cat <<EOF
Usage:
  $0 server                                  # Install k3s server + official agent-sandbox v${AGENT_SANDBOX_VERSION}
  $0 agent <K3S_SERVER_URL> <K3S_TOKEN>      # Start pure-K krun CRI + join k3s agent as agent-sandbox node
EOF
    exit 2
}

install_k3s_bin() {
    if ! command -v k3s >/dev/null 2>&1; then
        curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${K3S_VERSION}" INSTALL_K3S_SKIP_START=true sh -
    fi
}

case "${ROLE}" in
    server)
        install_k3s_bin
        systemctl enable --now k3s 2>/dev/null || \
            nohup k3s server --write-kubeconfig-mode 0644 --disable traefik >/var/log/k3s-server.log 2>&1 &
        export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
        for _ in $(seq 1 60); do
            kubectl get nodes >/dev/null 2>&1 && break
            sleep 1
        done
        echo "[k3s-hybrid] Installing official kubernetes-sigs/agent-sandbox ${AGENT_SANDBOX_VERSION}..."
        kubectl apply -f "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${AGENT_SANDBOX_VERSION}/sandbox-with-extensions.yaml"
        kubectl -n agent-sandbox-system rollout status deployment/agent-sandbox-controller --timeout=180s
        echo "[k3s-hybrid] Server ready. Node token:"
        cat /var/lib/rancher/k3s/server/node-token
        ;;
    agent)
        K3S_URL="${2:-}"
        K3S_TOKEN="${3:-}"
        [ -n "${K3S_URL}" ] && [ -n "${K3S_TOKEN}" ] || usage
        [ -x "${KRUN_BIN}" ] || { echo "error: KRUN_BIN not executable: ${KRUN_BIN}" >&2; exit 1; }
        [ -x "${KNIX_BIN}" ] || { echo "error: KNIX_BIN not executable: ${KNIX_BIN}" >&2; exit 1; }
        install_k3s_bin
        mkdir -p "$(dirname "${KRUN_SOCK}")" "${KRUN_STATE_DIR}"
        rm -f "${KRUN_SOCK}"
        ip route replace local "${KRUN_CIDR}" dev lo 2>/dev/null || true
        echo "[k3s-hybrid] Starting pure-K krun CRI v1 gateway on ${KRUN_SOCK} (capacity-tier=node)..."
        KNIX_BIN="${KNIX_BIN}" nohup "${KRUN_BIN}" cri serve \
            --socket "${KRUN_SOCK}" \
            --state-dir "${KRUN_STATE_DIR}" \
            --cidr "${KRUN_CIDR}" \
            --capacity-tier node \
            --stream-addr 127.0.0.1:0 \
            >/var/log/krun-cri.log 2>&1 &
        for _ in $(seq 1 50); do
            [ -S "${KRUN_SOCK}" ] && break
            sleep 0.1
        done
        [ -S "${KRUN_SOCK}" ] || { echo "error: krun CRI socket failed to start" >&2; exit 1; }
        echo "[k3s-hybrid] Joining k3s agent via unix://${KRUN_SOCK}..."
        nohup k3s agent \
            --server "${K3S_URL}" \
            --token "${K3S_TOKEN}" \
            --container-runtime-endpoint "unix://${KRUN_SOCK}" \
            --node-label "sandbox.krun.io/runtime=knix-pure-k" \
            --node-taint "agent-sandbox=true:NoSchedule" \
            >/var/log/k3s-agent.log 2>&1 &
        echo "[k3s-hybrid] Agent joining; on server run: kubectl label node \$(hostname) node-role.kubernetes.io/agent-sandbox=true"
        ;;
    *)
        usage
        ;;
esac
