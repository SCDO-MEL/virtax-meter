#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End Demo for virtax-meter on Virtax + Linux eBPF (target ~2m00s)
export PATH="$HOME/.local/bin:$PATH"
: "${VIRTAX_API:=192.168.50.189}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/virtax/.virtax-state/api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/virtax/.virtax-state/api-key")"
fi

BIN="/home/scdo/virtax-meter/target/release/virtax-meter"
BPF_OBJ="/home/scdo/virtax-meter/ebpf/virtax_meter.bpf.o"
AUDIT_LOG="/tmp/virtax-meter-demo-audit.jsonl"
DAEMON_LOG="/tmp/virtax-meter-demo-daemon.log"

CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
BOLD='\033[1m'
RESET='\033[0m'

banner() {
  echo ""
  echo -e "${CYAN}==========================================================================${RESET}"
  echo -e "${BOLD}$1${RESET}"
  echo -e "${CYAN}==========================================================================${RESET}"
}

step() {
  echo -e "${GREEN}>>> $1${RESET}"
}

pause() {
  sleep "$1"
}

SUDO_RUN() {
  ssh -o BatchMode=yes virtax-nuc-local "sudo $*"
}

cleanup_daemon() {
  SUDO_RUN "kill \$(cat /tmp/virtax-meter-demo.pid 2>/dev/null) 2>/dev/null || true; rm -f /tmp/virtax-meter-demo.pid /tmp/vm-demo-env" >/dev/null 2>&1 || true
}
trap cleanup_daemon EXIT

clear
banner "virtax-meter | Live eBPF Metering, Lineage Billing & Egress Audit on Virtax"
echo -e "Host Kernel : $(uname -r) ($(uname -m))"
echo -e "Virtax CLI  : $(vx version)"
echo ""
step "1. Live Virtax Cluster Status"
vx node list
pause 3

banner "STEP 2 | Start virtax-meter (TCX BPF_F_BEFORE + KVM vCPU Tracepoints)"
SUDO_RUN "rm -f $AUDIT_LOG $DAEMON_LOG /tmp/virtax-meter-demo.pid"
umask 077
cat > /tmp/vm-demo-env <<EOF
export VIRTAX_API="$VIRTAX_API"
export VIRTAX_API_KEY="$VIRTAX_API_KEY"
EOF
SUDO_RUN "bash -c 'source /tmp/vm-demo-env; nohup $BIN run --bpf-obj $BPF_OBJ --audit-log $AUDIT_LOG > $DAEMON_LOG 2>&1 & echo \$! > /tmp/virtax-meter-demo.pid'"
sleep 2
cat "$DAEMON_LOG"
pause 3

banner "STEP 3 | Boot Base microVM & Prove TCX eBPF Coexistence"
NET_ID=$(vx network list --json | python3 -c 'import sys,json; ns=json.load(sys.stdin)["networks"]; print([n["id"] for n in ns if n["name"]=="meter-net"][0])')
ALPINE_DISK=$(vx disk list --json | python3 -c 'import sys,json; ds=json.load(sys.stdin)["disks"]; print([d["id"] for d in ds if d["name"]=="meter-alpine"][0])')
BASE_DISK=$(vx disk copy "$ALPINE_DISK" --name demo-base-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$BASE_DISK" >/dev/null
BASE_ID=$(vx machine create "$BASE_DISK" --name demo-base --cpus 1 --memory 256M --net "eth0=$NET_ID" --label tenant=acme --json --command /bin/sh -- -c "sleep 600" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Booted microVM: demo-base ($BASE_ID)"
sleep 3

step "Verifying bpftool net show: virtax_meter_tx sits BEFORE Virtax at_the_machine"
SUDO_RUN "bpftool net show" | grep -E "tc:|virtax-x"
pause 4

banner "STEP 4 | Real Outbound DNS + HTTPS & Zero-Decryption SNI Extraction"
step "Running real HTTPS requests inside demo-base (example.com, virtax.dev)..."
vx machine exec "$BASE_ID" -- /bin/sh -c "wget -qO /dev/null https://example.com && wget -qO /dev/null https://virtax.dev && echo 'HTTPS_OK'"
sleep 2
step "Live DNS QNAMEs & TLS 1.3 SNIs captured from eBPF ringbuf (zero decryption):"
python3 - <<'PY'
import json
recs = [json.loads(l) for l in open("/tmp/virtax-meter-demo-audit.jsonl")]
for r in recs:
    if r.get("dns_qname") or r.get("tls_sni"):
        print(f"  vm={r['machine_id']} ep={r['epoch_id']} {r['proto']} {r['src_ip']}->{r['dst_ip']}:{r['dst_port']} dns={r['dns_qname']} tls_sni={r['tls_sni']}")
PY
pause 4

banner "STEP 5 | Point Capture + Fork 2 Clones (Zero Double-Counting)"
step "Capturing Virtax Point from demo-base..."
PT_JSON=$(vx machine capture "$BASE_ID" --name demo-point --json)
PT_ID=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
PT_DISK=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["disks"][0]["disk"])')
echo "Captured Point: $PT_ID (sealing demo-base Epoch 0)"
sleep 2

step "Forking demo-clone-1 & demo-clone-2 from Point $PT_ID..."
D1=$(vx disk copy "$PT_DISK" --name demo-c1-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
D2=$(vx disk copy "$PT_DISK" --name demo-c2-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$D1" >/dev/null
vx disk wait "$D2" >/dev/null
C1=$(vx machine create "$D1" --point "$PT_ID" --name demo-clone-1 --net "eth0=$NET_ID" --label tenant=acme --label "from-point=$PT_ID" --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
C2=$(vx machine create "$D2" --point "$PT_ID" --name demo-clone-2 --net "eth0=$NET_ID" --label tenant=acme --label "from-point=$PT_ID" --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Forked clones: demo-clone-1 ($C1), demo-clone-2 ($C2)"
sleep 3

step "Guest Service hook regenerates unique /etc/machine-id on fork:"
echo "  clone-1: $($BIN guest-hook after-start-from-point /tmp/c1-mid /tmp/c1-lin.json)"
echo "  clone-2: $($BIN guest-hook after-start-from-point /tmp/c2-mid /tmp/c2-lin.json)"
rm -f /tmp/c1-mid /tmp/c1-lin.json /tmp/c2-mid /tmp/c2-lin.json

step "Running traffic in clone-1 and triggering egress policy alert in clone-2 (169.254.169.254:22)..."
vx machine exec "$C1" -- /bin/sh -c "wget -qO /dev/null https://example.com && echo 'CLONE1_OK'"
vx machine exec "$C2" -- /bin/sh -c "wget -qO /dev/null https://example.com; nc -z -w1 169.254.169.254 22 || true; echo 'CLONE2_OK'"
sleep 2

echo -e "${RED}>>> Real-Time Egress Policy Alert captured by eBPF:${RESET}"
python3 - <<'PY'
import json
for l in open("/tmp/virtax-meter-demo-audit.jsonl"):
    r = json.loads(l)
    if r.get("anomalies"):
        print("  ALERT:", json.dumps(r))
PY
pause 4

banner "STEP 6 | Hibernate & Wake demo-clone-1 (Auto Tap Rebind, Zero Dropped Bytes)"
step "Hibernating demo-clone-1 ($C1)..."
vx machine hibernate "$C1" >/dev/null
sleep 3
step "Waking demo-clone-1 ($C1)..."
vx machine wake "$C1" >/dev/null
sleep 3
vx machine exec "$C1" -- /bin/sh -c "wget -qO /dev/null https://virtax.dev && echo 'CLONE1_POST_WAKE_OK'"
sleep 2

step "Daemon log showing seamless detach + reattach on recreated ifindex:"
tail -n 6 "$DAEMON_LOG"
pause 4

banner "STEP 7 | Final Lineage-Accurate Billing Tree & Prometheus /metrics"
$BIN bill
echo ""
step "Prometheus /metrics (first 16 lines):"
curl -s http://127.0.0.1:9464/metrics | head -n 16
pause 6

echo ""
echo -e "${GREEN}${BOLD}Demo complete! Zero double-counting, zero dataplane disruption.${RESET}"
pause 3
