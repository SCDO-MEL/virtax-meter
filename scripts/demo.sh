#!/usr/bin/env bash
set -euo pipefail

# Live End-to-End Demo for virtax-meter v0.3.0 on Virtax + Linux eBPF (~80s)
# Shows: bpf_stats enable, TCX BPF_F_BEFORE coexistence, AUDIT -> ENFORCE TCX_DROP,
# in-kernel token-bucket rate limiting, Point fork + Hibernate/Wake rebind,
# kernel ns/call overhead, lineage bill with KVM VM-exit top-3, SHA-256 audit verify.
export PATH="$HOME/.local/bin:$PATH"
: "${VIRTAX_API:=192.168.50.189}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/virtax/.virtax-state/api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/virtax/.virtax-state/api-key")"
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${VIRTAX_METER_BIN:-$REPO_DIR/target/release/virtax-meter}"
BPF_OBJ="${VIRTAX_METER_BPF_OBJ:-$REPO_DIR/ebpf/virtax_meter.bpf.o}"
AUDIT_LOG="/tmp/virtax-meter-demo-audit.jsonl"
DAEMON_LOG="/tmp/virtax-meter-demo-daemon.log"

CYAN='\033[1;36m'
GREEN='\033[1;32m'
YELLOW='\033[1;33m'
RED='\033[1;31m'
PURPLE='\033[1;35m'
BOLD='\033[1m'
RESET='\033[0m'

banner() {
  echo -e "${CYAN}========================================================================${RESET}"
  echo -e "${BOLD}$1${RESET}"
  echo -e "${CYAN}========================================================================${RESET}"
}
step() { echo -e "${GREEN}>>> $1${RESET}"; }
pause() { sleep "$1"; }

SUDO_RUN() {
  ssh -n -o BatchMode=yes virtax-nuc-local "sudo $*"
}

show_metrics() {
  curl -s http://127.0.0.1:9464/metrics | grep -E "$2" | grep -F "$1" | sed 's/^/  /' || true
}

BASE_ID="" C1="" PT_ID="" BASE_DISK="" D1="" PT_DISK=""

cleanup_all() {
  set +e
  SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=0" >/dev/null 2>&1 || true
  for mid in "$C1" "$BASE_ID"; do
    if [ -n "$mid" ]; then
      vx machine stop "$mid" >/dev/null 2>&1 || true
      for i in 1 2 3 4 5 6 7 8; do
        sleep 2
        vx machine remove "$mid" --disks all >/dev/null 2>&1 && break
      done
    fi
  done
  [ -n "$PT_ID" ] && vx point remove "$PT_ID" >/dev/null 2>&1 || true
  sleep 1
  for dsk in "$D1" "$BASE_DISK" "$PT_DISK"; do
    [ -n "$dsk" ] && vx disk remove "$dsk" >/dev/null 2>&1 || true
  done
  SUDO_RUN "bash -c 'pkill -x virtax-meter 2>/dev/null || true; rm -f /tmp/virtax-meter-demo.pid /tmp/vm-demo-env'" >/dev/null 2>&1 || true
}
trap cleanup_all EXIT

clear
banner "virtax-meter v0.3.0 | TCX_DROP + Token-Bucket Rate Limit + KVM VM-Exit Profile + SHA-256 Audit"
echo "Host: Linux $(uname -r) $(uname -m) | $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/(R)//; s/(TM)//' | xargs) | $(vx version | cut -d, -f1)"
step "Enable kernel BPF runtime stats BEFORE starting virtax-meter:"
echo '$ sudo sysctl -w kernel.bpf_stats_enabled=1'
SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=1"
echo "kernel.bpf_stats_enabled=$(sysctl -n kernel.bpf_stats_enabled)"
SUDO_RUN "bash -c 'pkill -x virtax-meter 2>/dev/null || true; rm -f $AUDIT_LOG $DAEMON_LOG /tmp/virtax-meter-demo.pid'"
umask 077
cat > /tmp/vm-demo-env <<EOF
export VIRTAX_API="$VIRTAX_API"
export VIRTAX_API_KEY="$VIRTAX_API_KEY"
EOF
SUDO_RUN "bash -c 'source /tmp/vm-demo-env; nohup $BIN run --bpf-obj $BPF_OBJ --audit-log $AUDIT_LOG > $DAEMON_LOG 2>&1 & echo \$! > /tmp/virtax-meter-demo.pid'"
sleep 2
grep -E 'loaded eBPF' "$DAEMON_LOG" | sed 's/ + token-bucket rate limiter//; s/(default_mode/(mode/'
grep -E 'listening' "$DAEMON_LOG" | sed 's#(/, /events, /policy, /policy/ratelimit, /metrics, /bill, /audit, /audit/verify)#(/, /events, /policy/*, /metrics, /bill, /audit)#'
echo "Web Console GET / : HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9464/) | GET /audit/verify : $(curl -s http://127.0.0.1:9464/audit/verify)"
pause 1

banner "STEP 1 | Boot Base microVM & Prove TCX BPF_F_BEFORE Coexistence"
NET_ID=$(vx network list --json | python3 -c 'import sys,json; ns=json.load(sys.stdin)["networks"]; print([n["id"] for n in ns if n["name"]=="meter-net"][0])')
ALPINE_DISK=$(vx disk list --json | python3 -c 'import sys,json; ds=json.load(sys.stdin)["disks"]; print([d["id"] for d in ds if d["name"]=="meter-alpine"][0])')
BASE_DISK=$(vx disk copy "$ALPINE_DISK" --name demo-base-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$BASE_DISK" >/dev/null
BASE_ID=$(vx machine create "$BASE_DISK" --name demo-base --cpus 1 --memory 256M --net "eth0=$NET_ID" --label tenant=acme --json --command /bin/sh -- -c "sleep 900" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Booted microVM: demo-base ($BASE_ID)"
sleep 3
step '$ sudo bpftool net show'
SUDO_RUN "bpftool net show" | grep -E "tc:|virtax-x"
echo "  -> virtax_meter_tx runs BEFORE Virtax at_the_machine on tcx/ingress"
pause 2

banner "STEP 2 | Live AUDIT -> ENFORCE Hot-Toggle (LPM Trie + TCX_DROP)"
step "[AUDIT] probe denied 169.254.169.254:22 -> logged, NOT dropped"
vx machine exec "$BASE_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true"
sleep 1
grep '169.254.169.254' "$AUDIT_LOG" | tail -n 1 | python3 -c 'import sys,json; r=json.loads(sys.stdin.read()); print("  AUDIT event:", r["dst_ip"] + ":" + str(r["dst_port"]), "enforced=" + str(r["enforced"]), "reason=" + str(r["policy_reason"]), "seq=" + str(r["seq"]))'
step "Hot-switch demo-base to ENFORCE: POST /policy/mode"
curl -s -X POST http://127.0.0.1:9464/policy/mode -H 'Content-Type: application/json' \
  -d "{\"machine_id\":\"$BASE_ID\",\"mode\":\"enforce\"}" | python3 -c 'import sys,json; d=json.load(sys.stdin); m=d["machines"][0]; print("  /policy ->", m["name"], "mode=" + m["mode"], "cidrs=" + str(d["denied_cidrs"]), "ports=" + str(d["denied_ports"]))'
step "[ENFORCE] retry 169.254.169.254:22 -> DROPPED IN-KERNEL (TCX_DROP)"
vx machine exec "$BASE_ID" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true"
sleep 1
grep '169.254.169.254' "$AUDIT_LOG" | grep '"enforced":true' | tail -n 1 | python3 -c 'import sys,json; r=json.loads(sys.stdin.read()); print("  DROP event :", r["dst_ip"] + ":" + str(r["dst_port"]), "enforced=" + str(r["enforced"]), "reason=" + str(r["policy_reason"]), "seq=" + str(r["seq"]))'
show_metrics "$BASE_ID" '^virtax_meter_(tx_dropped_packets_total|policy_enforce)'
step "[ENFORCE] allowed HTTPS example.com + virtax.dev still succeed (DNS + TLS SNI):"
vx machine exec "$BASE_ID" -- /bin/sh -c "wget -qO /dev/null https://example.com && wget -qO /dev/null https://virtax.dev && echo '  HTTPS_ALLOWED_OK'"
sleep 1
python3 - "$AUDIT_LOG" <<'PY'
import json, sys
seen = set()
for l in open(sys.argv[1]):
    r = json.loads(l)
    key = (r.get("dns_qname"), r.get("tls_sni"))
    if (r.get("dns_qname") or r.get("tls_sni")) and key not in seen:
        seen.add(key)
        print(f"  {r['proto']} {r['dst_ip']}:{r['dst_port']} dns={r['dns_qname']} tls_sni={r['tls_sni']} enforced={r['enforced']}")
PY
pause 2

banner "STEP 3 | In-Kernel eBPF Token-Bucket Egress Rate Limit (per microVM)"
step 'POST /policy/ratelimit {"rate_bytes_per_sec":16384,"burst_bytes":32768}'
curl -s -X POST http://127.0.0.1:9464/policy/ratelimit -H 'Content-Type: application/json' \
  -d "{\"machine_id\":\"$BASE_ID\",\"rate_bytes_per_sec\":16384,\"burst_bytes\":32768}" \
  | python3 -c 'import sys,json; m=json.load(sys.stdin)["machines"][0]; rl=m["rate_limit"]; print("  /policy ->", m["name"], "rate_limit=" + str(rl["rate_bytes_per_sec"]) + " B/s burst=" + str(rl["burst_bytes"]) + " B")'
step "Outbound burst from inside demo-base: dd 512 KiB | nc example.com 80"
vx machine exec "$BASE_ID" -- /bin/sh -c "dd if=/dev/zero bs=4096 count=128 2>/dev/null | nc -w5 example.com 80 >/dev/null 2>&1 || true"
sleep 1
echo -e "${PURPLE}  Kernel token-bucket throttled counters:${RESET}"
show_metrics "$BASE_ID" '^virtax_meter_(tx_throttled_(packets|bytes)_total|policy_rate_limit_bps)'
grep 'RATE_LIMITED' "$AUDIT_LOG" | tail -n 1 | python3 -c 'import sys,json; r=json.loads(sys.stdin.read()); print("  THROTTLE event:", r["proto"], r["dst_ip"] + ":" + str(r["dst_port"]), "bytes=" + str(r["bytes"]), "enforced=" + str(r["enforced"]), "reason=" + str(r["policy_reason"]))' || true
pause 2

banner "STEP 4 | Point Fork inherits ENFORCE + Rate Limit; Hibernate/Wake rebinds tap"
PT_JSON=$(vx machine capture "$BASE_ID" --name demo-point --json)
PT_ID=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
PT_DISK=$(echo "$PT_JSON" | python3 -c 'import sys,json; print(json.load(sys.stdin)["disks"][0]["disk"])')
for i in $(seq 1 30); do
  if D1=$(vx disk copy "$PT_DISK" --name demo-c1-disk --json 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])' 2>/dev/null) && [ -n "$D1" ]; then
    break
  fi
  sleep 1
done
vx disk wait "$D1" >/dev/null
C1=$(vx machine create "$D1" --point "$PT_ID" --name demo-clone-1 --net "eth0=$NET_ID" --label tenant=acme --label "from-point=$PT_ID" --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Captured Point $PT_ID -> forked demo-clone-1 ($C1)"
sleep 3
grep 'attached TCX' "$DAEMON_LOG" | grep -F "$C1" | tail -n 1 | sed 's/^\[virtax-meter\] /  /'
curl -s http://127.0.0.1:9464/policy | python3 -c 'import sys,json
for m in json.load(sys.stdin)["machines"]:
    rl=m["rate_limit"]; print("  policy:", m["name"], "mode=" + m["mode"], "rate=" + str(rl["rate_bytes_per_sec"]) + " B/s", "ifindex=" + str(m["tap_ifindex"]))'
vx machine exec "$C1" -- /bin/sh -c "nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; dd if=/dev/zero bs=4096 count=64 2>/dev/null | nc -w5 example.com 80 >/dev/null 2>&1 || true"
sleep 1
show_metrics "$C1" '^virtax_meter_(tx_dropped_packets_total|tx_throttled_packets_total)'
OLD_IFX=$(curl -s http://127.0.0.1:9464/policy | python3 -c "import sys,json; print([m['tap_ifindex'] for m in json.load(sys.stdin)['machines'] if m['machine_id']=='$C1'][0])")
step "Hibernate & Wake demo-clone-1 -> tap recreated with a NEW ifindex"
vx machine hibernate "$C1" >/dev/null
sleep 2
vx machine wake "$C1" >/dev/null
sleep 4
grep -E 'HIBERNATED|WOKE UP|attached TCX' "$DAEMON_LOG" | grep -F "$C1" | tail -n 3 | sed 's/^\[virtax-meter\] /  /'
NEW_IFX=$(curl -s http://127.0.0.1:9464/policy | python3 -c "import sys,json; print([m['tap_ifindex'] for m in json.load(sys.stdin)['machines'] if m['machine_id']=='$C1'][0])")
echo "  tap ifindex rebind: $OLD_IFX -> $NEW_IFX"
SUDO_RUN "bpftool net show" | grep -E "virtax-x" | sed 's/^/  /'
vx machine exec "$C1" -- /bin/sh -c "wget -qO /dev/null https://example.com && echo '  HTTPS_ALLOWED_OK after wake'; nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true; dd if=/dev/zero bs=4096 count=64 2>/dev/null | nc -w5 example.com 80 >/dev/null 2>&1 || true"
sleep 1
echo "  after wake: ENFORCE drop + inherited rate limit still active:"
show_metrics "$C1" '^virtax_meter_(tx_dropped_packets_total|tx_throttled_packets_total|policy_enforce|policy_rate_limit_bps)'
pause 6

clear
banner "=== Kernel eBPF Nanosecond Overhead (kernel.bpf_stats_enabled=1) ==="
echo "kernel.bpf_stats_enabled=$(sysctl -n kernel.bpf_stats_enabled)"
echo '$ sudo bpftool -j prog show'
BPFJ=$(SUDO_RUN "bpftool -j prog show")
python3 -c '
import json, sys
progs = json.loads(sys.argv[1])
order = ["virtax_meter_tx", "virtax_meter_rx", "virtax_meter_kvm_entry", "virtax_meter_kvm_exit", "at_the_machine"]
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
    print(f"{name:<24}{str(p.get("type", "?")):<12}{cnt:>10}{ns:>14}{avg:>11.1f} ns")
' "$BPFJ"
echo "avg ns/call = run_time_ns / run_cnt   (kernel-measured, not estimated)"
pause 7

banner "STEP 5 | Lineage Bill: KVM VM-Exit Top-3, Rate Limit, Throttled, Drops"
$BIN bill
pause 6
clear
banner "STEP 6 | SHA-256 Hash-Chained Audit Log Verification"
SUDO_RUN "cp $AUDIT_LOG /tmp/virtax-meter-audit.jsonl"
echo '$ ./target/release/virtax-meter verify-audit /tmp/virtax-meter-audit.jsonl'
./target/release/virtax-meter verify-audit /tmp/virtax-meter-audit.jsonl
pause 3
echo '$ cp /tmp/virtax-meter-audit.jsonl /tmp/audit-tamper-test.jsonl'
cp /tmp/virtax-meter-audit.jsonl /tmp/audit-tamper-test.jsonl
python3 - <<'PYEOF'
from pathlib import Path
p = Path("/tmp/audit-tamper-test.jsonl")
lines = p.read_text().splitlines()
i = len(lines) // 2
line = lines[i]
chars = list(line)
# flip one letter inside a JSON string so the record stays valid JSON
# and verification fails with a SHA-256 hash mismatch
flipped = False
in_str = False
for j, ch in enumerate(chars):
    if ch == '"':
        in_str = not in_str
        continue
    if in_str and ch.isalpha():
        chars[j] = "x" if ch != "x" else "y"
        flipped = True
        break
if not flipped:
    raise SystemExit("no string character to tamper")
lines[i] = "".join(chars)
p.write_text("\n".join(lines) + "\n")
print(f"  tampered 1 character on middle line {i+1} of {len(lines)}")
PYEOF
echo '$ ./target/release/virtax-meter verify-audit /tmp/audit-tamper-test.jsonl || true'
./target/release/virtax-meter verify-audit /tmp/audit-tamper-test.jsonl || true
echo '$ rm -f /tmp/audit-tamper-test.jsonl'
rm -f /tmp/audit-tamper-test.jsonl
pause 3
echo -e "${GREEN}${BOLD}virtax-meter v0.3.0 complete: TCX_DROP + token bucket + KVM exit profile + SHA-256 audit chain.${RESET}"
pause 3.5
touch /tmp/virtax-meter-demo-done
