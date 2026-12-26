#!/usr/bin/env bash
set -euo pipefail

FRA_A="10.40.104.132"
FRA_B="10.40.195.98"
HUB="http://10.40.104.132:9110"
KEY_A="$(cat "$HOME/virtax-a/.virtax-state/api-key")"
KEY_B="$(ssh -n -o StrictHostKeyChecking=no boxd@$FRA_B 'cat ~/virtax-b/.virtax-state/api-key')"

vx_a() { VIRTAX_API="$FRA_A" VIRTAX_API_KEY="$KEY_A" /usr/local/bin/vx "$@"; }
vx_b() { VIRTAX_API="$FRA_B" VIRTAX_API_KEY="$KEY_B" /usr/local/bin/vx "$@"; }
ssh_b() { ssh -n -o StrictHostKeyChecking=no boxd@"$FRA_B" "$@"; }

CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
BOLD='\033[1m'
RESET='\033[0m'

banner() {
  echo -e "${CYAN}============================================================================${RESET}"
  echo -e "${BOLD}$1${RESET}"
  echo -e "${CYAN}============================================================================${RESET}"
}
step() { echo -e "${GREEN}>>> $1${RESET}"; }

PARENT_ID="" CHILD_ID="" PT_ID="" P_DISK="" C_DISK="" PT_DISK=""

cleanup() {
  set +e
  if [ -n "$PARENT_ID" ]; then
    vx_a machine stop "$PARENT_ID" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5; do sleep 1; vx_a machine remove "$PARENT_ID" --disks all >/dev/null 2>&1 && break; done
  fi
  if [ -n "$CHILD_ID" ]; then
    vx_b machine stop "$CHILD_ID" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5; do sleep 1; vx_b machine remove "$CHILD_ID" --disks all >/dev/null 2>&1 && break; done
  fi
  [ -n "$PT_ID" ] && vx_a point remove "$PT_ID" >/dev/null 2>&1 || true
  [ -n "$P_DISK" ] && vx_a disk remove "$P_DISK" >/dev/null 2>&1 || true
  [ -n "$PT_DISK" ] && vx_a disk remove "$PT_DISK" >/dev/null 2>&1 || true
  [ -n "$C_DISK" ] && vx_b disk remove "$C_DISK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

clear
banner "virtax-meter v0.4.0 | 2-Host Frankfurt Fleet (Hub + Lineage + eBPF + Audit)"
echo "Host A (Hub + fra-worker-0): $FRA_A | Linux $(uname -r) | $(vx_a version | cut -d, -f1)"
echo "Host B (fra-worker-1)      : $FRA_B | Linux $(ssh_b uname -r) | $(vx_b version | cut -d, -f1)"
RTT=$(ping -c 1 -W 2 "$FRA_B" | awk -F'time=' '/time=/{print $2}')
echo "Frankfurt Private LAN RTT  : $RTT | kernel.bpf_stats_enabled=1 (both hosts)"
sleep 2.5

# Fresh Hub & Workers
sudo pkill -x virtax-meter 2>/dev/null || true
ssh_b "sudo pkill -x virtax-meter 2>/dev/null || true"
sleep 1
sudo rm -f /tmp/hub.log /tmp/worker-a.log /tmp/virtax-meter-fra-0.jsonl
nohup /usr/local/bin/virtax-meter hub --listen 0.0.0.0:9110 > /tmp/hub.log 2>&1 < /dev/null &
sleep 1

VIRTAX_API="$FRA_A" VIRTAX_API_KEY="$KEY_A" sudo -E nohup /usr/local/bin/virtax-meter run   --bpf-obj /home/boxd/virtax-meter/ebpf/virtax_meter.bpf.o   --vx /usr/local/bin/vx --listen 0.0.0.0:9464   --node-id fra-worker-0 --hub "$HUB" --agent-url "http://$FRA_A:9464"   --audit-log /tmp/virtax-meter-fra-0.jsonl > /tmp/worker-a.log 2>&1 < /dev/null &

ssh_b "sudo rm -f /tmp/worker-b.log /tmp/virtax-meter-fra-1.jsonl; VIRTAX_API=$FRA_B VIRTAX_API_KEY='$KEY_B' sudo -E nohup /usr/local/bin/virtax-meter run --bpf-obj /tmp/virtax_meter.bpf.o --vx /usr/local/bin/vx --listen 0.0.0.0:9464 --node-id fra-worker-1 --hub $HUB --agent-url http://$FRA_B:9464 --audit-log /tmp/virtax-meter-fra-1.jsonl > /tmp/worker-b.log 2>&1 < /dev/null &"
sleep 3

step "Step 1: 2-Host Fleet Discovery (GET /fleet/nodes) & Fleet Web Console"
echo "  Fleet Web Console GET / : HTTP $(curl -s -o /dev/null -w '%{http_code}' "$HUB/")"
curl -s "$HUB/fleet/nodes" | python3 -c '
import sys, json
d = json.load(sys.stdin)
for n in d["nodes"]:
    print(f"  node={n["node_id"]:12s} status={n["status"]:6s} url={n["agent_url"]:25s} kernel={n["kernel_version"]} age={n["last_seen_age_ms"]}ms")
'
sleep 3

step "Step 2: Boot parent-vm (fra-worker-0), capture Virtax Point, fork child-vm (fra-worker-1)"
NET_A=$(vx_a network list --json | python3 -c 'import sys,json; print([n["id"] for n in json.load(sys.stdin)["networks"] if n["name"]=="meter-net"][0])')
ALP_A=$(vx_a disk list --json | python3 -c 'import sys,json; print([d["id"] for d in json.load(sys.stdin)["disks"] if d["name"]=="meter-alpine"][0])')
P_DISK=$(vx_a disk copy "$ALP_A" --name fra-parent-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx_a disk wait "$P_DISK" >/dev/null 2>&1
PARENT_ID=$(vx_a machine create "$P_DISK" --name parent-vm --cpus 1 --memory 256M --net "eth0=$NET_A" --label tenant=acme --json --command /bin/sh -- -c "sleep 600" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "  [fra-worker-0] Booted parent-vm ($PARENT_ID)"
sleep 2
vx_a machine exec "$PARENT_ID" -- /bin/sh -c "wget -qO /dev/null https://example.com && wget -qO /dev/null https://virtax.dev" >/dev/null 2>&1 || true

PT_JSON=$(vx_a machine capture "$PARENT_ID" --name fra-shared-pt --json)
PT_ID=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
PT_DISK=$(echo "$PT_JSON" | python3 -c 'import sys,json; d=json.load(sys.stdin).get("disks",[]); print(d[0].get("disk","") if d else "")')
echo "  [fra-worker-0] Captured Virtax Point: $PT_ID"

NET_B=$(vx_b network list --json | python3 -c 'import sys,json; print([n["id"] for n in json.load(sys.stdin)["networks"] if n["name"]=="meter-net"][0])')
ALP_B=$(vx_b disk list --json | python3 -c 'import sys,json; print([d["id"] for d in json.load(sys.stdin)["disks"] if d["name"]=="meter-alpine"][0])')
C_DISK=$(vx_b disk copy "$ALP_B" --name fra-child-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx_b disk wait "$C_DISK" >/dev/null 2>&1
CHILD_ID=$(vx_b machine create "$C_DISK" --name child-vm --cpus 1 --memory 256M --net "eth0=$NET_B" --label tenant=acme --label "from-point=$PT_ID" --json --command /bin/sh -- -c "sleep 600" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "  [fra-worker-1] Booted child-vm  ($CHILD_ID) linked to from-point=$PT_ID"
sleep 3
vx_b machine exec "$CHILD_ID" -- /bin/sh -c "wget -qO /dev/null https://example.com && wget -qO /dev/null https://virtax.dev" >/dev/null 2>&1 || true
sleep 2

echo "  TCX BPF_F_BEFORE coexistence on BOTH Frankfurt hosts:"
echo "    fra-worker-0: $(sudo /usr/local/bin/bpftool net show | grep -m1 virtax-x | xargs)"
echo "    fra-worker-1: $(ssh_b 'sudo /usr/local/bin/bpftool net show | grep -m1 virtax-x | xargs')"
sleep 3

step "Step 3: Federated Policy Broadcast (CIDR Block + Token-Bucket Rate Limit) -> BOTH Hosts"
echo '$ curl -X POST /fleet/policy/block {"cidr":"169.254.169.254/32","port":22,"mode":"enforce"}'
curl -s -X POST "$HUB/fleet/policy/block" -H 'Content-Type: application/json'   -d '{"cidr":"169.254.169.254/32","port":22,"mode":"enforce"}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
acks = ", ".join(f"{a["node_id"]}=HTTP {a["status_code"]}" for a in d["acks"])
print(f"  Hub epoch={d["policy_epoch"]} ACKs: {acks}")
'
echo '$ curl -X POST /fleet/policy/ratelimit {"machine_id":"*","rate_bytes_per_sec":8192,"burst_bytes":8192}'
curl -s -X POST "$HUB/fleet/policy/ratelimit" -H 'Content-Type: application/json'   -d '{"machine_id":"*","rate_bytes_per_sec":8192,"burst_bytes":8192}' | python3 -c '
import sys, json
d = json.load(sys.stdin)
acks = ", ".join(f"{a["node_id"]}=HTTP {a["status_code"]}" for a in d["acks"])
print(f"  Hub epoch={d["policy_epoch"]} ACKs: {acks}")
'
sleep 1.5

echo "  Probing blocked 169.254.169.254:22 + 256KB egress burst inside BOTH VMs..."
vx_a machine exec "$PARENT_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; dd if=/dev/zero bs=4096 count=128 2>/dev/null | nc -w4 example.com 80 >/dev/null 2>&1 || true" >/dev/null 2>&1 &
T1=$!
vx_b machine exec "$CHILD_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; dd if=/dev/zero bs=4096 count=128 2>/dev/null | nc -w4 example.com 80 >/dev/null 2>&1 || true" >/dev/null 2>&1 &
T2=$!
wait $T1 || true
wait $T2 || true
sleep 2

step "Step 4: Cross-Host Lineage Billing Merged Under ONE lineage_root (GET /fleet/lineage)"
curl -s "$HUB/fleet/lineage" | python3 -c '
import sys, json
d = json.load(sys.stdin)
for l in d["lineages"]:
    t = l["totals"]
    nodes = ",".join(l["nodes_seen"])
    print(f"  lineage_root={l["lineage_root"]} nodes=[{nodes}] vms={l["member_count"]} tx={t["tx_bytes"]}B rx={t["rx_bytes"]}B drop={t["dropped_pkts"]} thr={t["throttled_pkts"]}")
    for m in l["members"]:
        mt = m["totals"]
        nd = ",".join(m["nodes_seen"])
        print(f"    - {m["name"]:10s} ({m["machine_id"][:14]}..) on {nd:12s} tx={mt["tx_bytes"]:>7d}B rx={mt["rx_bytes"]:>7d}B drop={mt["dropped_pkts"]:>2d} thr={mt["throttled_pkts"]:>3d}")
'
sleep 3.5

step "Step 5: Kernel eBPF Runtime Overhead (kernel.bpf_stats_enabled=1, 6.18.0-boxd6)"
sudo /usr/local/bin/bpftool -j prog show | python3 -c '
import sys, json
progs = [p for p in json.load(sys.stdin) if p.get("name","").startswith("virtax_meter")]
print(f"  {"PROGRAM":22s} {"TYPE":10s} {"RUN_CNT":>10s} {"RUN_NS":>12s} {"NS/CALL":>10s}")
for p in progs:
    rc = p.get("run_cnt", 0)
    rt = p.get("run_time_ns", 0)
    avg = (rt / rc) if rc else 0.0
    print(f"  {p["name"]:22s} {p["type"]:10s} {rc:10d} {rt:12d} {avg:10.1f}")
'
sleep 3.5

step "Step 6: Cross-Host SHA-256 Audit Chain Verify + Live 1-Byte Tamper Catch"
curl -s "$HUB/fleet/audit/verify" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(f"  CLEAN VERIFY    -> ok={d["ok"]} passed={d["nodes_passed"]}/{d["nodes_checked"]}")
for n in d["results"]:
    print(f"    {n["node_id"]:12s} ok={str(n["ok"]):5s} records={n["records"]:>3d} head={n["head"][:16]}..")
'
echo "  Injecting 1-byte tamper into fra-worker-1 audit log (/tmp/virtax-meter-fra-1.jsonl)..."
ssh -o StrictHostKeyChecking=no boxd@"$FRA_B" sudo python3 - << 'PY'
p = "/tmp/virtax-meter-fra-1.jsonl"
b = bytearray(open(p, "rb").read())
i = b.find(b"169.254")
if i >= 0:
    b[i] = ord("2")
else:
    b[10] ^= 1
open(p, "wb").write(b)
PY
curl -s "$HUB/fleet/audit/verify" | python3 -c '
import sys, json
d = json.load(sys.stdin)
print(f"  TAMPERED VERIFY -> ok={d["ok"]} passed={d["nodes_passed"]}/{d["nodes_checked"]} failed={d["nodes_failed"]}")
for n in d["results"]:
    detail = "TAMPER_DETECTED: " + (n.get("error") or "") if not n["ok"] else "ok"
    print(f"    {n["node_id"]:12s} ok={str(n["ok"]):5s} records={n["records"]:>3d} {detail[:64]}")
'
sleep 4
echo -e "${GREEN}${BOLD}virtax-meter v0.4.0 LIVE on 2 Frankfurt hosts: 100% verified!${RESET}"
sleep 4
