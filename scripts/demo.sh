#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End Demo for virtax-meter v0.2.0 on Virtax + Linux eBPF (~85s)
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
step() { echo -e "${GREEN}>>> $1${RESET}"; }
pause() { sleep "$1"; }

SUDO_RUN() {
  ssh -n -o BatchMode=yes virtax-nuc-local "sudo $*"
}

BASE_ID="" C1="" C2="" PT_ID="" BASE_DISK="" D1="" D2="" PT_DISK=""
PREV_BPF_STATS=$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)

cleanup_all() {
  set +e
  SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=0" >/dev/null 2>&1 || true
  for mid in "$C2" "$C1" "$BASE_ID"; do
    [ -n "$mid" ] && vx machine stop "$mid" >/dev/null 2>&1 || true; sleep 2; vx machine remove "$mid" --disks >/dev/null 2>&1 || true
  done
  [ -n "$PT_ID" ] && vx point remove "$PT_ID" >/dev/null 2>&1 || true
  for dsk in "$D2" "$D1" "$BASE_DISK" "$PT_DISK"; do
    [ -n "$dsk" ] && vx disk remove "$dsk" >/dev/null 2>&1 || true
  done
  SUDO_RUN "bash -c 'pkill -x virtax-meter 2>/dev/null || true; rm -f /tmp/virtax-meter-demo.pid /tmp/vm-demo-env'" >/dev/null 2>&1 || true
}
trap cleanup_all EXIT

clear
banner "virtax-meter v0.2.0 | eBPF TCX_DROP Enforcement, Lineage Billing & Web Console"
echo -e "Host Kernel : $(uname -r) ($(uname -m)) | CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
echo -e "Virtax CLI  : $(vx version)"
step "Enable kernel BPF runtime stats BEFORE starting virtax-meter:"
echo "$ sudo sysctl -w kernel.bpf_stats_enabled=1"
SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=1"
echo "kernel.bpf_stats_enabled=$(sysctl -n kernel.bpf_stats_enabled)"
pause 2
SUDO_RUN "bash -c 'pkill -x virtax-meter 2>/dev/null || true; rm -f $AUDIT_LOG $DAEMON_LOG /tmp/virtax-meter-demo.pid'"
umask 077
cat > /tmp/vm-demo-env <<EOF
export VIRTAX_API="$VIRTAX_API"
export VIRTAX_API_KEY="$VIRTAX_API_KEY"
EOF
SUDO_RUN "bash -c 'source /tmp/vm-demo-env; nohup $BIN run --bpf-obj $BPF_OBJ --audit-log $AUDIT_LOG > $DAEMON_LOG 2>&1 & echo \$! > /tmp/virtax-meter-demo.pid'"
sleep 2
cat "$DAEMON_LOG"
echo -e "Web Console (GET /) : HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9464/) | SSE /events + /policy live"
pause 3

banner "STEP 1 | Boot Base microVM & Prove TCX BPF_F_BEFORE Coexistence"
NET_ID=$(vx network list --json | python3 -c 'import sys,json; ns=json.load(sys.stdin)["networks"]; print([n["id"] for n in ns if n["name"]=="meter-net"][0])')
ALPINE_DISK=$(vx disk list --json | python3 -c 'import sys,json; ds=json.load(sys.stdin)["disks"]; print([d["id"] for d in ds if d["name"]=="meter-alpine"][0])')
BASE_DISK=$(vx disk copy "$ALPINE_DISK" --name demo-base-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$BASE_DISK" >/dev/null
BASE_ID=$(vx machine create "$BASE_DISK" --name demo-base --cpus 1 --memory 256M --net "eth0=$NET_ID" --label tenant=acme --json --command /bin/sh -- -c "sleep 600" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Booted microVM: demo-base ($BASE_ID)"
sleep 3
step "bpftool net show — virtax_meter_tx sits BEFORE Virtax at_the_machine:"
SUDO_RUN "bpftool net show" | grep -E "tc:|virtax-x"
pause 3

banner "STEP 2 | Live AUDIT -> ENFORCE Hot-Toggle (Kernel LPM Trie + TCX_DROP)"
step "[AUDIT mode] Triggering blocked destination 169.254.169.254:22 (cloud IMDS + port 22)..."
vx machine exec "$BASE_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true"
sleep 1
grep '169.254.169.254' "$AUDIT_LOG" | tail -n 1 | python3 -c 'import sys,json; r=json.loads(sys.stdin.read()); print("  AUDIT event:", r["dst_ip"] + ":" + str(r["dst_port"]), "enforced=" + str(r["enforced"]), "reason=" + str(r["policy_reason"]))'
curl -s http://127.0.0.1:9464/metrics | grep -E 'virtax_meter_(tx_dropped_packets|policy_enforce)' | sed 's/^/  /'

step "Hot-switching demo-base to ENFORCE via POST /policy/mode (zero restart, zero detach)..."
curl -s -X POST http://127.0.0.1:9464/policy/mode -H 'Content-Type: application/json' \
  -d "{\"machine_id\":\"$BASE_ID\",\"mode\":\"enforce\"}" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("  /policy ->", d["machines"][0]["name"], "mode=" + d["machines"][0]["mode"], "cidrs=" + str(d["denied_cidrs"]), "ports=" + str(d["denied_ports"]))'

step "[ENFORCE mode] Retrying 169.254.169.254:22 -> DROPPED IN-KERNEL by TCX_DROP:"
vx machine exec "$BASE_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true"
sleep 1
echo -e "${RED}  Enforced TCX_DROP ringbuf event:${RESET}"
grep '169.254.169.254' "$AUDIT_LOG" | grep '"enforced":true' | tail -n 1 | python3 -c 'import sys,json; r=json.loads(sys.stdin.read()); print("  DROP event :", r["dst_ip"] + ":" + str(r["dst_port"]), "enforced=" + str(r["enforced"]), "reason=" + str(r["policy_reason"]))'
curl -s http://127.0.0.1:9464/metrics | grep -E 'virtax_meter_(tx_dropped_packets|policy_enforce)' | sed 's/^/  /'

step "[ENFORCE mode] Allowed HTTPS traffic (example.com, virtax.dev) STILL SUCCEEDS with DNS + TLS SNI:"
vx machine exec "$BASE_ID" -- /bin/sh -c "wget -qO /dev/null https://example.com && wget -qO /dev/null https://virtax.dev && echo '  HTTPS_ALLOWED_OK'"
sleep 1
python3 - <<'PY'
import json
seen = set()
for l in open("/tmp/virtax-meter-demo-audit.jsonl"):
    r = json.loads(l)
    key = (r.get("dns_qname"), r.get("tls_sni"))
    if (r.get("dns_qname") or r.get("tls_sni")) and key not in seen:
        seen.add(key)
        print(f"  {r['proto']} {r['dst_ip']}:{r['dst_port']} dns={r['dns_qname']} tls_sni={r['tls_sni']} enforced={r['enforced']}")
PY
pause 4

banner "STEP 3 | Point Fork (Policy Inheritance) + Hibernate/Wake Auto-Rebind"
PT_JSON=$(vx machine capture "$BASE_ID" --name demo-point --json)
PT_ID=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
PT_DISK=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["disks"][0]["disk"])')
D1=$(vx disk copy "$PT_DISK" --name demo-c1-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
D2=$(vx disk copy "$PT_DISK" --name demo-c2-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$D1" >/dev/null && vx disk wait "$D2" >/dev/null
C1=$(vx machine create "$D1" --point "$PT_ID" --name demo-clone-1 --net "eth0=$NET_ID" --label tenant=acme --label "from-point=$PT_ID" --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
C2=$(vx machine create "$D2" --point "$PT_ID" --name demo-clone-2 --net "eth0=$NET_ID" --label tenant=acme --label "from-point=$PT_ID" --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Captured Point $PT_ID -> Forked demo-clone-1 ($C1) & demo-clone-2 ($C2)"
sleep 2

step "Hibernate & Wake demo-clone-1 -> ENFORCE mode & TCX_DROP survive tap recreation:"
vx machine hibernate "$C1" >/dev/null
sleep 2
vx machine wake "$C1" >/dev/null
sleep 2
vx machine exec "$C1" -- /bin/sh -c "wget -qO /dev/null https://virtax.dev && nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true"
vx machine exec "$C2" -- /bin/sh -c "wget -qO /dev/null https://example.com >/dev/null 2>&1"
sleep 2
tail -n 6 "$DAEMON_LOG" | sed 's/^/  /'
pause 4

clear
banner "=== Kernel eBPF Nanosecond Overhead (kernel.bpf_stats_enabled=1) ==="
echo "kernel.bpf_stats_enabled=$(sysctl -n kernel.bpf_stats_enabled)"
echo "$ sudo bpftool -j prog show"
BPFJ=$(SUDO_RUN "bpftool -j prog show")
python3 -c '
import json, sys
progs = json.loads(sys.argv[1])
order = [
    "virtax_meter_tx",
    "virtax_meter_rx",
    "virtax_meter_kvm_entry",
    "virtax_meter_kvm_exit",
    "at_the_machine",
]
print("PROGRAM".ljust(24) + "TYPE".ljust(12) + "RUN_CNT".rjust(10) + "RUN_TIME_NS".rjust(14) + "AVG_NS/CALL".rjust(14))
print("-" * 74)
by_name = {}
for p in progs:
    name = p.get("name", "")
    if name not in order:
        continue
    cnt = int(p.get("run_cnt", 0) or 0)
    if cnt <= 0:
        continue
    prev = by_name.get(name)
    if prev is None or cnt > int(prev.get("run_cnt", 0) or 0):
        by_name[name] = p
for name in order:
    p = by_name.get(name)
    if not p:
        print(name.ljust(24) + "(not observed)")
        continue
    cnt = int(p.get("run_cnt", 0) or 0)
    ns = int(p.get("run_time_ns", 0) or 0)
    avg = (ns / cnt) if cnt else 0.0
    typ = str(p.get("type", "?"))
    print(f"{name:<24}{typ:<12}{cnt:>10}{ns:>14}{avg:>11.1f} ns")
' "$BPFJ"
echo ""
echo "avg ns/call = run_time_ns / run_cnt   (kernel-measured, not estimated)"
pause 5

banner "STEP 5 | Zero-Double-Count Lineage Billing Tree"
step "Final Zero-Double-Count Lineage Billing Tree (virtax-meter bill):"
$BIN bill
pause 6

echo ""
echo -e "${GREEN}${BOLD}virtax-meter v0.2.0 complete! Kernel TCX_DROP + ns stats + zero double-counting.${RESET}"
pause 2
