#!/usr/bin/env bash
# Zero-config Multi-Node Fleet quickstart for virtax-meter v0.4.0
# Usage:
#   # On Hub + worker-0 host (e.g. boxd Frankfurt node-0, IP 10.0.0.10):
#   ./deploy/multi-node-quickstart.sh hub --listen 0.0.0.0:9110
#   sudo ./deploy/multi-node-quickstart.sh worker --node-id worker-0 --hub http://10.0.0.10:9110 --agent-url http://10.0.0.10:9464
#
#   # On worker-1 host (e.g. boxd Frankfurt node-1, IP 10.0.0.11):
#   sudo ./deploy/multi-node-quickstart.sh worker --node-id worker-1 --hub http://10.0.0.10:9110 --agent-url http://10.0.0.11:9464
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${VIRTAX_METER_BIN:-$REPO_DIR/target/release/virtax-meter}"
BPF_OBJ="${VIRTAX_METER_BPF_OBJ:-$REPO_DIR/ebpf/virtax_meter.bpf.o}"
VX_BIN="${VX_BIN:-$(command -v vx || echo /home/scdo/.local/bin/vx)}"

if [[ ! -x "$BIN" ]]; then
  echo "[quickstart] Building virtax-meter v0.4.0 release binary..."
  (cd "$REPO_DIR" && cargo build --release)
fi

ROLE="${1:-help}"
shift || true

case "$ROLE" in
  hub)
    LISTEN="0.0.0.0:9110"
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --listen) LISTEN="$2"; shift 2 ;;
        *) shift ;;
      esac
    done
    echo "[quickstart] Starting virtax-meter v0.4.0 Fleet Hub on http://$LISTEN"
    exec "$BIN" hub --listen "$LISTEN"
    ;;
  worker)
    NODE_ID="$(hostname)"
    HUB_URL=""
    LISTEN="0.0.0.0:9464"
    AGENT_URL=""
    AUDIT_LOG="/var/log/virtax-meter-audit.jsonl"
    EXTRA_ARGS=()
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --node-id) NODE_ID="$2"; shift 2 ;;
        --hub) HUB_URL="$2"; shift 2 ;;
        --listen) LISTEN="$2"; shift 2 ;;
        --agent-url) AGENT_URL="$2"; shift 2 ;;
        --audit-log) AUDIT_LOG="$2"; shift 2 ;;
        *) EXTRA_ARGS+=("$1"); shift ;;
      esac
    done
    if [[ -z "$HUB_URL" ]]; then
      echo "ERROR: --hub http://<hub-ip>:9110 is required" >&2
      exit 2
    fi
    if [[ -z "$AGENT_URL" ]]; then
      HOST_IP="$(hostname -I | awk '{print $1}')"
      PORT="${LISTEN##*:}"
      AGENT_URL="http://${HOST_IP}:${PORT}"
    fi
    echo "[quickstart] Starting virtax-meter worker node=$NODE_ID listen=$LISTEN agent_url=$AGENT_URL hub=$HUB_URL"
    exec "$BIN" run \
      --bpf-obj "$BPF_OBJ" \
      --vx "$VX_BIN" \
      --listen "$LISTEN" \
      --audit-log "$AUDIT_LOG" \
      --node-id "$NODE_ID" \
      --agent-url "$AGENT_URL" \
      --hub "$HUB_URL" \
      "${EXTRA_ARGS[@]}"
    ;;
  *)
    cat <<'USAGE'
virtax-meter v0.4.0 Multi-Node Quickstart

1. Start the Fleet Hub (control plane / aggregator + Fleet Web Console):
   ./deploy/multi-node-quickstart.sh hub --listen 0.0.0.0:9110

2. Start Worker Agents on each Virtax worker host:
   sudo ./deploy/multi-node-quickstart.sh worker \
     --node-id worker-0 --hub http://<HUB_IP>:9110 --agent-url http://<WORKER0_IP>:9464
   sudo ./deploy/multi-node-quickstart.sh worker \
     --node-id worker-1 --hub http://<HUB_IP>:9110 --agent-url http://<WORKER1_IP>:9464

3. Verify the Fleet:
   curl -s http://<HUB_IP>:9110/fleet/nodes | jq
   curl -s http://<HUB_IP>:9110/fleet/bill | jq
   curl -s http://<HUB_IP>:9110/fleet/lineage | jq
   curl -s http://<HUB_IP>:9110/fleet/audit/verify | jq
USAGE
    ;;
esac
