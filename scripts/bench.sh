#!/usr/bin/env bash
set -euo pipefail

# Real Kernel-Measured eBPF Overhead Microbenchmark for virtax-meter v0.3.0
# Uses Linux kernel.bpf_stats_enabled=1 + bpftool -j prog show to measure exact
# per-invocation nanoseconds (run_time_ns / run_cnt) on real Virtax microVMs,
# plus attached vs detached HTTPS / TCP latency comparison.

export PATH="$HOME/.local/bin:$PATH"
: "${VIRTAX_API:=192.168.50.189}"
if [ -z "${VIRTAX_API_KEY:-}" ] && [ -f "$HOME/virtax/.virtax-state/api-key" ]; then
  export VIRTAX_API_KEY="$(cat "$HOME/virtax/.virtax-state/api-key")"
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${VIRTAX_METER_BIN:-$REPO_DIR/target/release/virtax-meter}"
BPF_OBJ="${VIRTAX_METER_BPF_OBJ:-$REPO_DIR/ebpf/virtax_meter.bpf.o}"
AUDIT_LOG="/tmp/virtax-meter-bench-audit.jsonl"
DAEMON_LOG="/tmp/virtax-meter-bench-daemon.log"

SUDO_RUN() {
  ssh -n -o BatchMode=yes virtax-nuc-local "sudo $*"
}

BENCH_ID=""
BENCH_DISK=""
PREV_BPF_STATS=$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)

cleanup() {
  set +e
  SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=$PREV_BPF_STATS" >/dev/null 2>&1 || true
  [ -n "$BENCH_ID" ] && vx machine stop "$BENCH_ID" >/dev/null 2>&1 || true; sleep 2; vx machine remove "$BENCH_ID" --disks all >/dev/null 2>&1 || true
  [ -n "$BENCH_DISK" ] && vx disk remove "$BENCH_DISK" >/dev/null 2>&1 || true
  SUDO_RUN "bash -c 'kill \$(cat /tmp/virtax-meter-bench.pid 2>/dev/null) 2>/dev/null || true; rm -f /tmp/virtax-meter-bench.pid /tmp/vm-bench-env $AUDIT_LOG $DAEMON_LOG'" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "=========================================================================="
echo "virtax-meter v0.3.0 — Real Kernel eBPF Overhead Microbenchmark"
echo "Host: $(uname -srm) | CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | xargs)"
echo "=========================================================================="

SUDO_RUN "bash -c 'kill \$(cat /tmp/virtax-meter-bench.pid 2>/dev/null) 2>/dev/null || true; rm -f $AUDIT_LOG $DAEMON_LOG /tmp/virtax-meter-bench.pid'"

NET_ID=$(vx network list --json | python3 -c 'import sys,json; ns=json.load(sys.stdin)["networks"]; print([n["id"] for n in ns if n["name"]=="meter-net"][0])')
ALPINE_DISK=$(vx disk list --json | python3 -c 'import sys,json; ds=json.load(sys.stdin)["disks"]; print([d["id"] for d in ds if d["name"]=="meter-alpine"][0])')
BENCH_DISK=$(vx disk copy "$ALPINE_DISK" --name bench-disk --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
vx disk wait "$BENCH_DISK" >/dev/null

BENCH_ID=$(vx machine create "$BENCH_DISK" --name bench-vm --cpus 1 --memory 256M --net "eth0=$NET_ID" --label tenant=bench --json --command /bin/sh -- -c "sleep 600" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
echo "Booted benchmark microVM: $BENCH_ID"
sleep 3

measure_https() {
  local label="$1"
  local raw
  raw=$(vx machine exec "$BENCH_ID" -- /bin/sh -c '
    # Warm up DNS cache
    wget -qO /dev/null https://example.com || true
    for i in $(seq 1 20); do
      t0=$(cat /proc/uptime | cut -d" " -f1)
      wget -qO /dev/null https://example.com
      t1=$(cat /proc/uptime | cut -d" " -f1)
      echo "$t0 $t1"
    done
  ')
  echo "$raw" | python3 -c "
import sys, statistics
diffs = []
for line in sys.stdin:
    parts = line.strip().split()
    if len(parts) == 2:
        diffs.append((float(parts[1]) - float(parts[0])) * 1000.0)
diffs.sort()
p50 = statistics.median(diffs)
avg = statistics.mean(diffs)
p95 = diffs[int(0.95 * (len(diffs) - 1))]
print(f'  {sys.argv[1]:<34} n={len(diffs)} avg={avg:.1f}ms p50={p50:.1f}ms p95={p95:.1f}ms min={diffs[0]:.1f}ms max={diffs[-1]:.1f}ms')
" "$label"
}

echo ""
echo ">>> Phase 1: Baseline (virtax-meter DETACHED) — 20x HTTPS GET https://example.com"
measure_https "DETACHED (Virtax TCX only)"

echo ""
echo ">>> Phase 2: Enabling kernel.bpf_stats_enabled=1 and attaching virtax-meter v0.3.0"
SUDO_RUN "sysctl -w kernel.bpf_stats_enabled=1" >/dev/null
umask 077
cat > /tmp/vm-bench-env <<EOF
export VIRTAX_API="$VIRTAX_API"
export VIRTAX_API_KEY="$VIRTAX_API_KEY"
EOF
SUDO_RUN "bash -c 'source /tmp/vm-bench-env; nohup $BIN run --bpf-obj $BPF_OBJ --audit-log $AUDIT_LOG > $DAEMON_LOG 2>&1 & echo \$! > /tmp/virtax-meter-bench.pid'"
sleep 3

# Switch bench-vm to ENFORCE mode so we benchmark BOTH fast-path allowed AND LPM Trie TCX_DROP!
curl -s -X POST http://127.0.0.1:9464/policy/mode -H 'Content-Type: application/json' \
  -d "{\"machine_id\":\"$BENCH_ID\",\"mode\":\"enforce\"}" >/dev/null
sleep 1

echo ""
echo ">>> Phase 3: Attached + ENFORCE — 20x HTTPS GET + 10x blocked 169.254.169.254:22"
measure_https "ATTACHED + ENFORCE (LPM+TCX_DROP)"
vx machine exec "$BENCH_ID" -- /bin/sh -c '
  for i in 1 2 3 4 5 6 7 8 9 10; do
    nc -z -w1 169.254.169.254 22 >/dev/null 2>&1 || true
  done
'
sleep 2

echo ""
echo ">>> Phase 4: Exact kernel-measured eBPF execution time (bpftool -j prog show)"
BPFJ=$(SUDO_RUN "bpftool -j prog show")
python3 -c '
import json, sys
progs = json.loads(sys.argv[1])
seen = set()
print(f"{chr(39) if False else "ID":>5} {"PROGRAM":<22} {"TYPE":<14} {"RUN_CNT":>12} {"RUN_TIME_NS":>16} {"AVG_NS/CALL":>14}")
print("-" * 89)
for p in progs:
    name = p.get("name", "")
    pid = p.get("id")
    if pid in seen:
        continue
    if name.startswith("virtax_meter_") or name == "at_the_machine":
        seen.add(pid)
        cnt = p.get("run_cnt", 0)
        ns = p.get("run_time_ns", 0)
        avg = (ns / cnt) if cnt > 0 else 0.0
        print(f"{pid:>5} {name:<22} {p.get("type","?"):<14} {cnt:>12} {ns:>16} {avg:>11.1f} ns")
' "$BPFJ" 

echo ""
echo ">>> Phase 5: Live Prometheus Drop & Enforcement Verification"
curl -s http://127.0.0.1:9464/metrics | grep -E 'virtax_meter_(tx_dropped|policy_enforce)'
echo ""
echo "Restoring kernel.bpf_stats_enabled=$PREV_BPF_STATS and cleaning up..."
