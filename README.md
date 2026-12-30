# virtax-meter (v0.7.0)

[![CI](https://github.com/SCDO-MEL/virtax-meter/actions/workflows/ci.yml/badge.svg)](https://github.com/SCDO-MEL/virtax-meter/actions/workflows/ci.yml)

Per-microVM eBPF metering, kernel RingBuffer flow telemetry, cross-host lineage cost accounting (CPU, memory, IO, network), lineage quotas, in-kernel `TCX_DROP` enforcement, SHA-256 hash-chained audit and a fleet web console for [Virtax](https://virtax.dev).

> Built from scratch for the **Virtax Holiday Hackathon** (Dec 2026) — solo entry by Ying Zhang (`SCDO-MEL`).
> Verified live on **Ubuntu 26.04.1 LTS**, **Linux Kernel `7.0.0-56-generic`**, **KVM**, and **Virtax `0.1.21`**, plus two separate 2-host Frankfurt runs (v0.4.0 on 2026-12-26 and v0.5.0 on 2026-12-27).

---

## What's New in v0.7.0 — Restart Counter Baseline Alignment

- When the daemon starts and reuses pinned maps (`bpf_reused_maps > 0`), the first observation of a tap that survived the restart is installed as that machine's ledger baseline instead of being billed. The surviving kernel counters already include usage billed by the previous process, so the first post-restart sample records `delta = 0` and later samples bill exact increments (`new_total - baseline`).
- A tap counts as surviving the restart when its pinned TCX link pair was reused, or when the tap already existed when the daemon started and its kernel counters are non-zero (for example when the link pins were missing and the links were attached fresh). The daemon snapshots host ifindexes at startup for this check.
- The baseline covers every counter that feeds the ledger: `tx_bytes`, `tx_packets`, `rx_bytes`, `rx_packets`, `tx_dropped_packets`, `tx_dropped_bytes`, `tx_throttled_packets`, `tx_throttled_bytes`, `vcpu_ns` and `vm_exits`. A baseline is installed only while the machine's active epoch has not recorded a sample, so it never rewrites an epoch that is already tracking deltas.
- Brand-new VMs created after the restart get a tap that did not exist at startup and has no reused link, so they bill from 0 as before. A fresh start without reused maps (`--reset-pins`, `--no-pin`, or no existing pins) never seeds a baseline.
- If a kernel counter goes backwards after the baseline was seeded (entry recreated, `new < prev`), the delta is the new value, as for any counter reset, so there is no underflow.
- Each seeding is logged (`seeded restart counter baseline for <machine> ...`), and `GET /health` reports `baseline_seeded_vms`.
- The lineage ledger is still held in memory: usage billed before the restart is not restored into the new process, and traffic between the previous process's last sample and the restart is part of the seeded baseline, so it is not billed again by the new process.

---

## What's New in v0.6.0 — bpffs Pinning for Daemon Restarts, `doctor` Preflight & `vx` Discovery

1. **eBPF map and TCX link pinning (`--pin-path`, default `/sys/fs/bpf/virtax_meter`)**
   - After load, the libbpf loader pins every dataplane map (`meter_tap_counters`, `meter_kvm_counters`, `meter_vcpu_entry`, `kvm_exit_reason_map`, `meter_egress_rb`, `flow_events`, `policy_mode_map`, `policy_deny_cidrs`, `policy_deny_ports`, `policy_ratelimit_map`) under the pin directory.
   - On the next start, existing pins are opened with `bpf_obj_get` and reused with `bpf_map__reuse_fd` before `bpf_object__load`, so kernel counters and programmed policy map entries from the previous process remain in place.
   - Each tap's TCX links are pinned as `<pin_dir>/tx_if<ifindex>` and `<pin_dir>/rx_if<ifindex>`. Closing the daemon's link fds does not detach pinned links. On restart, `attach` reopens a pinned link pair when both links are still TCX links on the same ifindex, instead of detaching and re-attaching. An explicit detach (VM stopped or tap replaced) unpins and detaches the links.
   - `--reset-pins` removes existing pins in the directory and starts with fresh maps and links. `--no-pin` disables pinning.
   - If the pin directory cannot be created, is not on bpffs, or is not writable, the loader logs the reason and runs unpinned. If loading with reused maps fails (for example after an incompatible dataplane change), the pins are dropped and the object is loaded again with fresh maps.
   - `GET /health` reports `bpf_pinned`, `bpf_reused_maps`, `bpf_reused_links` and `bpf_pin_path`.
   - On restart, a tap whose pinned TCX links are reused keeps the kernel `policy_mode_map` and `policy_ratelimit_map` entries. The daemon hydrates its in-memory mode and rate limit from those maps, and restores denied CIDRs and ports from the pinned deny maps, so `/policy` and `/metrics` match the kernel. A tap attached fresh after the restart (new ifindex, or links not reused) still receives the configured default policy.
   - `bpf_reused_links` in `GET /health` is read from the loader when the request is served, after taps have been reattached.
   - Scope: pinning preserves kernel state. Since v0.7.0 the rebuilt userspace ledger aligns its counter baseline with the surviving kernel counters; see below.
2. **`vx` discovery** — the previous user-specific default path is removed. `vx` is resolved in this order: `--vx` / `--vx-bin`, `VIRTAX_VX_BIN`, `vx` on `PATH`, `$HOME/.local/bin/vx`, `/home/$SUDO_USER/.local/bin/vx` (plain `sudo`, where `HOME` is `/root`), `/Users/$SUDO_USER/.local/bin/vx`, `/usr/local/bin/vx`, `/usr/bin/vx`, then bare `vx`. The default BPF object path is resolved from `--bpf-obj`, `VIRTAX_METER_BPF_OBJ`, `./ebpf/virtax_meter.bpf.o`, paths relative to the executable, then `/usr/local/lib/virtax-meter/virtax_meter.bpf.o`.
3. **`virtax-meter doctor [--vx-bin <path>] [--bpf-obj <path>] [--pin-path <dir>] [--no-pin] [--json]`** — checks the kernel release (>= 6.17, otherwise WARN), `/dev/kvm` read/write access, bpffs at `/sys/fs/bpf` and pin-directory writability, effective privileges (uid 0, `CAP_SYS_ADMIN`, or `CAP_BPF` + `CAP_NET_ADMIN` from `CapEff`), `vx` resolution, presence of `virtax_meter.bpf.o`, and `virtax-x*` interfaces. Exit code 0 means no FAIL; exit code 1 means at least one FAIL (missing or inaccessible `/dev/kvm`, missing privileges, or missing BPF object). WARN and INFO rows do not change the exit code. Unknown arguments exit 2.

```bash
sudo ./target/release/virtax-meter doctor
./target/release/virtax-meter doctor --json

# Default: pin maps and TCX links under /sys/fs/bpf/virtax_meter
sudo -E ./target/release/virtax-meter run --bpf-obj ./ebpf/virtax_meter.bpf.o
# Restart the daemon: pinned maps and links are reused (health shows bpf_reused_maps > 0)
curl -s http://127.0.0.1:9464/health
```

---

## What's New in v0.5.0 — RingBuffer Security Stream, Unified Resource Cost & Autonomous Anti-Evasion Quotas

`virtax-meter v0.5.0` connects kernel packet and VMM telemetry to cross-host usage accounting and quota enforcement:

```mermaid
flowchart LR
    subgraph W0["Virtax Worker Host A"]
        VM0["Parent microVM (mch_root)"] --> BPF0["eBPF TCX_DROP + flow_events RINGBUF\n+ /proc & cgroupv2 CPU/RSS/IO"]
        BPF0 --> A0["virtax-meter run\n--auth-token <secret>"]
    end
    subgraph W1["Virtax Worker Host B"]
        VM1["Point-Forked Child (mch_fork)"] --> BPF1["eBPF TCX_DROP + flow_events RINGBUF\n+ /proc & cgroupv2 CPU/RSS/IO"]
        BPF1 --> A1["virtax-meter run\n--auth-token <secret>"]
    end
    subgraph HUB["virtax-meter hub (:9110)"]
        AGG["FleetAggregator\nUnified Cost (CPU+Mem+Egress USD)\nCross-Host Lineage Quota Engine\nSHA-256 Hub Audit Chain"]
        UI["Fleet Web Console (GET / + SSE)\nSecurity & Flow Feed | Quota Bars\nPrometheus (GET /fleet/metrics)"]
    end
    A0 -->|"POST /fleet/ingest (Bearer Auth)\nVMs + Compute + RingBuffer Flows"| AGG
    A1 -->|"POST /fleet/ingest (Bearer Auth)\nVMs + Compute + RingBuffer Flows"| AGG
    AGG -->|"QUOTA BREACH -> Auto-Quarantine (0.0.0.0/0)\nor Auto-Throttle Broadcast"| A0
    AGG -->|"QUOTA BREACH -> Auto-Quarantine (0.0.0.0/0)\nor Auto-Throttle Broadcast"| A1
```

### v0.5.0 Capabilities
1. **eBPF Kernel RingBuffer (`BPF_MAP_TYPE_RINGBUF`) Real-Time Flow & Drop Telemetry**:
   - Compact 32-byte `struct flow_event` RingBuffer (`flow_events`, 256 KiB) in `ebpf/virtax_meter.bpf.c` emitting `DROP_CIDR`, `DROP_PORT`, `DROP_RATE` (cooldown-gated so RingBuffer never starves), and `ALLOW_SYN` directly from `virtax_meter_tx`.
   - Consumed via `libbpf`'s `ring_buffer__add` in `ebpf/loader.c`, exposed on Agent (`GET /flows`, SSE `/events`), Hub (`GET /fleet/flows?node_id=&vm_id=&action=`, SSE `/fleet/events`), CLI (`virtax-meter fleet-flows`), and the live **Kernel eBPF Security & Flow Feed** panel in `fleet.html`.
2. **Unified Per-microVM Resource Metering (CPU + Memory + Block IO + Network) & Lineage USD Cost**:
   - Linux `/proc/<pid>/{stat,status,io}` + cgroupv2 sampler in `meter-core::proc_metrics` measures real VMM `cpu_usage_us`, `mem_rss_bytes`, `mem_peak_bytes`, `io_read_bytes`, `io_write_bytes`.
   - Configurable USD unit pricing on Hub (`--price-vcpu-hr 0.04`, `--price-gib-hr 0.005`, `--price-egress-gb 0.09`) computes unified `cost_usd` (`compute_usd` + `memory_usd` + `egress_usd`) per VM and per cross-host `lineage_root`, exported in `GET /fleet/bill`, `GET /fleet/metrics`, `virtax-meter fleet-bill`, and `fleet.html`.
3. **Cross-Host Autonomous Lineage Quota & Auto-Quarantine (`Anti-Evasion`)**:
   - `POST /fleet/quota`, `GET /fleet/quota`, `DELETE /fleet/quota/<lineage_root>`, and `virtax-meter fleet-quota set|list|delete`.
   - Evaluates merged cross-host usage (parent on Node A + Virtax Point-forked descendants on Node B/C/...) on every ingest. The instant a lineage breaches its egress or USD budget, the Hub autonomously broadcasts kernel eBPF `0.0.0.0/0` quarantine or fleet token-bucket throttle to all nodes and seals an immutable `QUOTA_BREACH` record into its SHA-256 audit chain.
4. **Production Security & CI**:
   - Optional constant-time Bearer token auth (`--auth-token <secret>` or `VIRTAX_METER_AUTH_TOKEN`) protecting `/fleet/ingest`, `/fleet/policy/*`, `/fleet/quota*`, and worker `/policy/*` (`401 Unauthorized` on missing/invalid token).
   - GitHub Actions CI (`.github/workflows/ci.yml`) validating `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, and Clang eBPF compilation.

### v0.5.0 Quick CLI Examples

```bash
# Start Hub with Bearer auth and custom USD pricing
virtax-meter hub --listen 0.0.0.0:9110 --auth-token "$TOKEN" \
  --price-vcpu-hr 0.04 --price-gib-hr 0.005 --price-egress-gb 0.09

# Set a 100 KB cross-host lineage egress quota with autonomous quarantine
virtax-meter fleet-quota set --hub http://127.0.0.1:9110 --auth-token "$TOKEN" \
  --lineage mch_root --max-egress 100000 --action quarantine

# Inspect live kernel RingBuffer flows & unified cross-host lineage USD bill
virtax-meter fleet-flows --hub http://127.0.0.1:9110 --action DROP_CIDR
virtax-meter fleet-bill  --hub http://127.0.0.1:9110
```

---

## Why Virtax Needs `virtax-meter`

Virtax provides sub-second **Point Capture**, **Instant Fork** (`vx machine create --point`), **Hibernation/Wake**, and **Live Migration** for KVM microVMs. Out of the box, Virtax's `UsageReports` API only emits cluster-level license inventory counts (total machines/disks/networks) — leaving four systems problems unsolved for production multi-tenant and AI-agent workloads:

1. **Dataplane Coexistence**: Virtax owns each microVM tap device using its own Aya eBPF TCX classifier (`at_the_machine`). Any third-party observability or enforcement hook must coexist cleanly without disrupting overlay routing, ARP/DHCP, or Virtax egress rules.
2. **In-Kernel Active Egress Enforcement**: Operators running untrusted code or AI agents inside microVMs need hot-reloadable, per-microVM **`AUDIT` ↔ `ENFORCE`** switching that drops denied CIDRs (e.g. cloud IMDS `169.254.169.254/32`) and denied ports (e.g. port `22`) at line rate in the kernel (`TCX_DROP`) without restarting VMs or detaching eBPF.
3. **Lineage & Counter Continuity**: When a microVM captures a Point and forks *N* clones, or hibernates and wakes on a recreated tap (`ifindex` changes), naive host counters either double-count pre-capture bytes across clones or lose policy enforcement when the tap is recreated.
4. **Zero-Decryption Egress Audit & Live Telemetry**: Real-time per-VM outbound visibility (DNS QNAME, TLS 1.3 SNI, kernel drop events) streamed to Prometheus (`/metrics`), JSONL (`/audit`), SSE (`/events`), and an embedded Web Console (`/`) without MITM decryption.

---


## What's New in v0.4.0 — Multi-Node Fleet Metering & Federated eBPF Control Plane

`virtax-meter v0.4.0` scales from a single Virtax host to a **multi-node Virtax fleet** (`worker-0`, `worker-1`, ... `worker-N`) via the new `meter-hub` control plane crate:

```mermaid
flowchart LR
    subgraph W0["Virtax Worker Host 0 (worker-0)"]
        VM0["Parent microVM (mch_root)"] --> BPF0["eBPF TCX_DROP + Token Bucket + KVM Tracepoints"]
        BPF0 --> A0["virtax-meter run\n--node-id worker-0\n--hub http://hub:9110"]
    end
    subgraph W1["Virtax Worker Host 1 (worker-1)"]
        VM1["Forked microVM (mch_fork from Point)"] --> BPF1["eBPF TCX_DROP + Token Bucket + KVM Tracepoints"]
        BPF1 --> A1["virtax-meter run\n--node-id worker-1\n--hub http://hub:9110"]
    end
    subgraph HUB["virtax-meter hub (:9110)"]
        AGG["FleetAggregator\nCross-Node Lineage Billing\nPolicy Epoch Auto-Reconcile\nMonotonic SHA-256 Checkpoints"]
        UI["Fleet Web Console (GET / + SSE /fleet/events)\nPrometheus (GET /fleet/metrics)"]
    end
    A0 -->|"POST /fleet/ingest (1s)\n+ pull desired_policy"| AGG
    A1 -->|"POST /fleet/ingest (1s)\n+ pull desired_policy"| AGG
    AGG -->|"Broadcast POST /policy/block & /policy/ratelimit\nProbe GET /audit/verify"| A0
    AGG -->|"Broadcast POST /policy/block & /policy/ratelimit\nProbe GET /audit/verify"| A1
```

### Multi-Node Capabilities
- **Cross-Node Lineage & Migration Billing (`GET /fleet/bill`, `GET /fleet/lineage`)**: Merges a parent microVM running on `worker-0` and its Virtax Point fork running on `worker-1` under a single unified `lineage_root` bill with per-node contribution breakdown and **zero double-counting** (and tracks `nodes_seen: ["worker-0", "worker-1"]` across live migrations).
- **Federated Kernel Policy Broadcast & Auto-Reconcile (`POST/DELETE /fleet/policy/block`, `POST/DELETE /fleet/policy/ratelimit`, `GET /fleet/policy`)**: Broadcasts LPM Trie CIDR/port `TCX_DROP` rules and token-bucket rate limits to all online workers with per-node ACKs and a monotonic `policy_epoch`. Any worker that restarts or reconnects behind NAT automatically receives `desired_policy` in its `/fleet/ingest` response and reconciles its local eBPF maps immediately.
- **Cross-Node Tamper-Evident Audit Verification (`GET /fleet/audit/verify`)**: Probes every worker's `/audit/verify` endpoint AND cross-checks each worker's `(seq, chain_hash)` against the Hub's monotonic checkpoint history — catching **both** on-disk byte tampering and silent log truncation/rollback.
- **Multi-Node Fleet Web Console (`GET /` + `GET /fleet/events` SSE) & Fleet Prometheus (`GET /fleet/metrics`)**: Zero-dependency dark-theme dashboard displaying live worker node cards, cross-node lineage billing, interactive policy broadcast with per-node ACKs, and one-click fleet audit verification.

### 2-Server Deployment Quickstart (boxd Multi-Node Cluster)

```bash
# 1. Start the Fleet Hub on node-0 (listens on :9110)
./deploy/multi-node-quickstart.sh hub --listen 0.0.0.0:9110

# 2. Start Worker Agent on worker-0
sudo ./deploy/multi-node-quickstart.sh worker \
  --node-id worker-0 --hub http://<NODE0_IP>:9110 --agent-url http://<NODE0_IP>:9464

# 3. Start Worker Agent on worker-1
sudo ./deploy/multi-node-quickstart.sh worker \
  --node-id worker-1 --hub http://<NODE0_IP>:9110 --agent-url http://<NODE1_IP>:9464

# 4. Inspect fleet status, cross-node lineage bill, federated policy, and audit integrity
curl -s http://<NODE0_IP>:9110/fleet/nodes | jq
curl -s http://<NODE0_IP>:9110/fleet/bill | jq
curl -s http://<NODE0_IP>:9110/fleet/lineage | jq
curl -s -X POST http://<NODE0_IP>:9110/fleet/policy/block \
  -H 'Content-Type: application/json' \
  -d '{"cidr":"169.254.169.254/32","port":22,"mode":"enforce"}' | jq
curl -s -X POST http://<NODE0_IP>:9110/fleet/policy/ratelimit \
  -H 'Content-Type: application/json' \
  -d '{"machine_id":"*","rate_bps":65536,"burst_bytes":16384}' | jq
curl -s http://<NODE0_IP>:9110/fleet/audit/verify | jq
```

---
## Architecture (v0.3.0)

```mermaid
flowchart TB
    CP["Virtax Control Plane (:7400 gRPC / vx)"] -->|machines, points, phases| D
    subgraph Host["Virtax Worker Host (Linux >= 6.17 + KVM)"]
        VM["microVM (virtax-vmm + KVM)"]
        VM -->|"Guest TX (tap ingress)"| TX["virtax_meter_tx\nSEC(tcx/ingress) BPF_F_BEFORE\nLPM Trie CIDR + Port Hash\nToken-Bucket Rate Limit\nTCX_DROP (ENFORCE) / TCX_NEXT (ALLOW)"]
        TX -->|"TCX_NEXT (-1)"| VX["Virtax at_the_machine\nTCX Order::Last"]
        TX -.->|"TCX_DROP (2)"| DROP["Dropped In-Kernel\n+ tx_dropped_packets/bytes"]
        VX -->|"Guest RX (tap egress)"| RX["virtax_meter_rx\nSEC(tcx/egress) returns TCX_NEXT"]
        RX --> VM
        KVM["tracepoint/kvm/kvm_entry + kvm_exit\n(per-VMM TGID vCPU ns & VM exits\n+ per-reason kvm_exit_reason_map)"]
        MAPS["Kernel Policy Maps (Hot-Reloadable)\npolicy_mode_map (HASH)\npolicy_deny_cidrs (LPM_TRIE)\npolicy_deny_ports (HASH)\npolicy_ratelimit_map (HASH + bpf_spin_lock)"]
        MAPS --> TX
        TX -->|"PERCPU_HASH + 1 MiB RINGBUF (384B sample)"| D
        RX -->|"PERCPU_HASH"| D
        KVM -->|"BPF_MAP_TYPE_HASH"| D
        D["virtax-meter Daemon (Rust + libbpf)"]
        D -->|"Live map updates"| MAPS
        D --> L["LineageLedger\nImmutable UsageEpochs + Persistent PolicyMode\n(Boot / PostCapture / Fork / Wake)"]
        D --> A["Egress Audit Engine\nDNS QNAME + TLS 1.3 SNI + Drop Attribution\nSHA-256 Hash Chain (seq / prev_hash / hash)"]
        D --> OUT["HTTP :9464\n/ (Dark Web Console) | /events (SSE)\n/policy/* | /policy/ratelimit\n/metrics | /bill | /audit | /audit/verify"]
    end
```

---

## Key Technical Highlights

- **Deterministic Tap Resolution (Exact Match to Virtax)**: Computes `format!("{prefix}{fnv1a32(\"{machine_id}/{net}\"):08x}")` truncated to 15 chars (matching `worker/bin/src/vmm.rs:270`) and maps VMM PIDs via `/proc/<pid>/fdinfo/*` (`iff:`).
- **Zero-Conflict TCX Chaining + Line-Rate `TCX_DROP`**: Attaches `virtax_meter_tx` via `bpf_link_create(..., BPF_TCX_INGRESS, BPF_F_BEFORE)` ahead of Virtax's `at_the_machine` (`Order::Last`). Evaluates IPv4 destinations against `BPF_MAP_TYPE_LPM_TRIE` (`policy_deny_cidrs`) and L4 destination ports against `policy_deny_ports`. When matched and the tap's `policy_mode_map` entry is `ENFORCE (1)`, increments per-CPU `tx_dropped_packets/bytes`, emits an `enforced: true` ringbuf alert, and returns `TCX_DROP (2)`; otherwise returns `TCX_NEXT (-1)` so Virtax forwards allowed traffic unchanged.
- **Lineage-Accurate `UsageEpoch` State Machine & Policy Inheritance**:
  - `before-capture` seals Epoch 0 (`SEALED(PointCapture)`) and carries forward the raw tap baseline into Epoch 1 (`PostCapture`).
  - `after-start-from-point` links clones (`parent_machine_id`, `source_point_id`), inherits the parent's `PolicyMode`, regenerates `/etc/machine-id` (via `meter-services` guest hook), and opens Clone Epoch 0 at **0 bytes** — guaranteeing **zero double-counting** across *N* clones.
  - `hibernate` / `after-wake` detaches old tap links, seals the sleep epoch, auto-reattaches to the newly created `ifindex` on wake, and **re-applies the machine's `AUDIT`/`ENFORCE` mode** to the new `ifindex` automatically.
- **In-Kernel Per-microVM Token-Bucket Egress Rate Limiter (v0.3.0)**: `virtax_meter_tx` looks up `policy_ratelimit_map` (keyed by tap `ifindex`, value holds a `bpf_spin_lock`) and refills tokens with `bpf_ktime_get_ns()` (`tokens += elapsed_ns * rate / 1e9`, capped at `burst_bytes`, elapsed clamped to 10 s). Packets that exceed the bucket are dropped in-kernel with `TCX_DROP`, counted in per-CPU `tx_throttled_packets/bytes`, and sampled to the ringbuf as `RATE_LIMITED` (alert cooldown 200 ms). Configure live with `POST /policy/ratelimit` / `DELETE /policy/ratelimit`; the limit is inherited by Point clones and re-programmed onto the new tap `ifindex` after Hibernate/Wake.
- **Per-microVM KVM VM-Exit Reason Profile (v0.3.0)**: `tracepoint/kvm/kvm_exit` reads the Intel VMX `exit_reason` (offset 8 in the trace record) and increments a `PERCPU_HASH` keyed by `(VMM tgid, reason)`. Userspace aggregates per CPU, decodes reasons to labels (`EXTERNAL_INTERRUPT`, `CPUID`, `HLT`, `IO_INSTRUCTION`, `MSR_READ`, `MSR_WRITE`, `EPT_VIOLATION`, `EPT_MISCONFIG`, `PREEMPTION_TIMER`, `APIC_WRITE`, ...; unknown -> `EXIT_<n>`), exports `virtax_meter_kvm_exits_total{machine_id,reason}` and prints the top-3 reasons per VM in `virtax-meter bill`.
- **SHA-256 Hash-Chained Tamper-Evident Audit Log (v0.3.0)**: every `audit.jsonl` record carries `seq`, `prev_hash` and `hash`, where `hash = SHA-256(prev_hash || newline || canonical JSON of the record without the hash field)` (pure-Rust FIPS 180-4 SHA-256 in `meter-common`, zero extra crates). `virtax-meter verify-audit <path>` re-computes the chain, prints `OK: verified N records (head=<hash>)`, or exits non-zero naming the first broken line; `GET /audit/verify` exposes the same check over HTTP.
- **Zero-Dependency Embedded Real-Time Web Console & SSE**: Serves a dark-mode single-HTML dashboard at `GET /` backed by `GET /events` (Server-Sent Events every 500 ms) with live cluster cards, Point-lineage billing DAG, DNS/TLS SNI & `TCX_DROP` feed, and one-click per-microVM `AUDIT ↔ ENFORCE` toggles. v0.3.0 adds interactive controls for policy mode, token-bucket rate limit, denied CIDRs and ports, live per-VM KVM VM-exit reason bars, dropped/throttled counters and the audit-chain head.

---

## Real Kernel Overhead Benchmark (`scripts/bench.sh`)

Measured live on **Intel Core i5-9300H @ 2.40 GHz**, **Linux `7.0.0-56-generic`**, **Virtax `0.1.21`** with `kernel.bpf_stats_enabled=1` and `bpftool -j prog show` under real HTTPS + blocked `TCX_DROP` traffic (`ENFORCE` mode), **v0.3.0** (adds spin-locked token-bucket check on TX and per-reason exit accounting on `kvm_exit`):

| eBPF Program | Attach Point | Invocations (`run_cnt`) | Total Kernel Time (`run_time_ns`) | **Avg Cost / Call** |
|---|---|---:|---:|---:|
| `virtax_meter_tx` (LPM Trie + Port Hash + Token Bucket + Ringbuf + `TCX_DROP`) | `tcx/ingress` (`BPF_F_BEFORE`) | 261 | 1,560,202 ns | **5,977.8 ns (5.98 µs)** |
| `virtax_meter_rx` (Per-CPU RX counters) | `tcx/egress` | 259 | 193,406 ns | **746.7 ns (0.75 µs)** |
| `virtax_meter_kvm_entry` | `tracepoint/kvm/kvm_entry` | 5,179 | 2,532,019 ns | **488.9 ns (0.49 µs)** |
| `virtax_meter_kvm_exit` (+ VM-exit reason histogram) | `tracepoint/kvm/kvm_exit` | 5,179 | 3,442,764 ns | **664.8 ns (0.66 µs)** |
| Virtax `at_the_machine` *(reference, same run)* | `tcx/ingress` (`Order::Last`) | 2,989 | 10,730,879 ns | **3,590.1 ns (3.59 µs)** |

**End-to-End Application Latency (20× HTTPS GET `https://example.com` from inside Virtax microVM)**:
- **Detached (Virtax TCX only)**: `avg = 428.0 ms`, `p50 = 380.0 ms`, `p95 = 550.0 ms`
- **Attached + `ENFORCE` (LPM Trie + Token Bucket + `TCX_DROP`)**: `avg = 532.0 ms`, `p50 = 515.0 ms`, `p95 = 760.0 ms`
- **Kernel drop proof**: all 10 blocked `169.254.169.254:22` SYN packets (740 bytes) were dropped in-kernel via `TCX_DROP` (`virtax_meter_tx_dropped_packets_total 10`).
- `kernel.bpf_stats_enabled` is restored to `0` by the benchmark's EXIT trap. Per-call cost varies between runs with packet mix and CPU frequency; the live demo video shows the same table measured during that recording.

---

## v0.3.0 Live Verification (scdo-NUC, Virtax 0.1.21)

- **TCX coexistence**: `virtax_meter_tx` attached with `BPF_F_BEFORE` ahead of Virtax `at_the_machine` on each tap's `tcx/ingress`.
- **Token-bucket rate limit**: `POST /policy/ratelimit` with `16384` B/s, burst `32768` B on a running microVM, then a 512 KiB outbound burst from inside the guest -> `virtax_meter_tx_throttled_packets_total 7`, `virtax_meter_tx_throttled_bytes_total 46596`, ringbuf events `policy_reason: ["RATE_LIMITED"]`, `enforced: true`.
- **KVM VM-exit profile** (`GET /metrics`): `MSR_WRITE 2895`, `HLT 1613`, `EPT_VIOLATION 1329`, `EPT_MISCONFIG 350`, `EXTERNAL_INTERRUPT 328`, `PREEMPTION_TIMER 162`, `INTERRUPT_WINDOW 100`, `MSR_READ 63`, `CPUID 8`; `virtax-meter bill` printed `KVM VM-exit top3: MSR_WRITE=2895 (#32), HLT=1613 (#12), EPT_VIOLATION=1329 (#48)`.
- **Point fork + Hibernate/Wake**: clone inherited `mode=enforce` and `16384 B/s burst 32768 B`. After wake the tap moved `ifindex 54 -> 55` and was re-attached with `[mode=enforce rate_limit=16384 B/s burst=32768 B]`. Post-wake traffic was again dropped (clone dropped `2 -> 4`) and throttled (`7 -> 14`), and the clone's epochs add up without double counting (`7 + 7 = 14` throttled packets).
- **SHA-256 audit chain**: `virtax-meter verify-audit /tmp/virtax-meter-v03-audit.jsonl` -> `OK: verified 276 records (head=6d58a6fef1695241)`. After copying to `/tmp/audit-check.jsonl` and changing one digit on line 139 -> `FAIL: audit chain broken at line 139: hash mismatch: record content was modified` (exit code 1).
- **Web Console**: `GET /` -> HTTP 200; `GET /audit/verify` -> `{"ok":true,"records":276,...}`.

---

## Verified Live `AUDIT → ENFORCE` & Hibernate/Wake Proof

**1. Real TCX Coexistence (`sudo bpftool net show`)**:
```text
virtax-x8974e0c(24) tcx/ingress virtax_meter_tx prog_id 708 link_id 56
virtax-x8974e0c(24) tcx/ingress at_the_machine  prog_id 539 link_id 55
virtax-x8974e0c(24) tcx/egress  virtax_meter_rx prog_id 709 link_id 57
```

**2. Hot-Toggle `AUDIT → ENFORCE` via HTTP API (zero restart)**:
```bash
# Flip a running microVM to in-kernel TCX_DROP enforcement live
curl -s -X POST http://127.0.0.1:9464/policy/mode \
  -H 'Content-Type: application/json' \
  -d '{"machine_id":"mch_db8d5ef5cdc5b0dc3d33","mode":"enforce"}'
```
Observed Prometheus drop metrics & ringbuf events:
- In `AUDIT` mode: `169.254.169.254:22` logged `"enforced":false,"policy_reason":["DENIED_CIDR","DENIED_PORT"]`, `virtax_meter_tx_dropped_packets_total == 0`.
- After live `POST /policy/mode → enforce`: `169.254.169.254:22` logged `"enforced":true` and incremented `virtax_meter_tx_dropped_packets_total 2` (`148` bytes), while `https://example.com` and `https://virtax.dev` continued succeeding with live DNS QNAME & TLS 1.3 SNI extraction.

**3. Real Lineage Billing Tree with Hibernate/Wake Policy Persistence (`virtax-meter bill`)**:
```text
mch_b933304ff60c4b818e6f (v02-base) tenant=acme tap=virtax-x115f47b mode=ENFORCE [root]
  ├─ Epoch 0 [Boot | SEALED(PointCapture)] tx=2040B rx=6384B vcpu=668.45ms flows=13 anomalies=3 dropped=1pkts(74B)
  ├─ Epoch 1 [PostCapture | ACTIVE] tx=140B rx=0B vcpu=9.79ms flows=0 anomalies=0 dropped=0pkts(0B)
  └─ TOTAL: tx=2180B rx=6384B vcpu=678.24ms flows=13 anomalies=3 dropped=1pkts(74B)
mch_99ee64a5b5e71d364a54 (v02-c1) tenant=acme tap=virtax-x0e813e0 mode=ENFORCE [forked from mch_b933304ff60c4b818e6f via pnt_6a2d87a7657dee34959a]
  ├─ Epoch 0 [ForkFromPoint | SEALED(Hibernate)] tx=466B rx=0B vcpu=10.39ms flows=0 anomalies=0 dropped=0pkts(0B)
  ├─ Epoch 1 [Wake | ACTIVE] tx=14708B rx=469727B vcpu=69.26ms flows=212 anomalies=3 dropped=1pkts(74B)
  └─ TOTAL: tx=15174B rx=469727B vcpu=79.65ms flows=212 anomalies=3 dropped=1pkts(74B)
```
*(Notice `v02-c1` inherited `mode=ENFORCE` on fork, hibernated on `ifindex=26`, woke on recreated tap `ifindex=28`, automatically re-applied `ENFORCE`, and dropped `169.254.169.254:22` in Epoch 1 with zero double-counting.)*

---

## HTTP API & Web Console Reference (`127.0.0.1:9464`)

| Endpoint | Method | Description |
|---|---|---|
| `/` | `GET` | Embedded dark-mode real-time telemetry console (zero external dependencies) |
| `/events` | `GET` | Server-Sent Events (SSE) stream pushing live JSON snapshots every 500 ms |
| `/policy` | `GET` | Current denied CIDRs (LPM Trie), denied ports, and per-machine `audit`/`enforce` modes and rate limits |
| `/policy/mode` | `POST` | Hot-toggle `{"machine_id":"<id|*>", "mode":"audit|enforce"}` in kernel `policy_mode_map` |
| `/policy/cidr` | `POST` / `DELETE` | Live add/remove IPv4 CIDR `{"cidr":"10.20.0.0/16"}` in kernel `BPF_MAP_TYPE_LPM_TRIE` |
| `/policy/port` | `POST` / `DELETE` | Live add/remove destination port `{"port":2375}` in kernel `policy_deny_ports` |
| `/policy/ratelimit` | `POST` | Set per-VM token bucket `{"machine_id":"<id>","rate_bytes_per_sec":16384,"burst_bytes":32768}` (`burst_bytes` optional, defaults to rate; rate `0` clears) |
| `/policy/ratelimit` | `DELETE` | Clear per-VM token bucket `{"machine_id":"<id>"}` |
| `/metrics` | `GET` | Prometheus exposition (`virtax_vm_*`, `virtax_meter_tx_dropped_packets_total`, `virtax_meter_tx_dropped_bytes_total`, `virtax_meter_policy_enforce`, `virtax_meter_tx_throttled_packets_total`, `virtax_meter_tx_throttled_bytes_total`, `virtax_meter_policy_rate_limit_bps`, `virtax_meter_kvm_exits_total{machine_id,reason}`) |
| `/bill` | `GET` | Human-readable Point-lineage billing tree with per-VM rate limit, throttled totals and KVM VM-exit top-3 |
| `/audit` | `GET` | Recent DNS/TLS SNI & kernel drop records (NDJSON) |
| `/audit/verify` | `GET` | Verify the SHA-256 hash chain of the on-disk `audit.jsonl` |
| `/health` | `GET` | Health check JSON, including `bpf_pinned`, `bpf_reused_maps`, `bpf_reused_links`, `bpf_pin_path` |

---

## Build & Run

### Prerequisites (Linux x86-64/arm64, Kernel >= 6.17, KVM, Virtax)
```bash
sudo apt-get install -y clang llvm libbpf-dev gcc make rustc cargo
```

### Build eBPF + Rust Workspace
```bash
make -C ebpf
cargo test --workspace
cargo build --release -p meter-daemon
```

### Run Live on a Virtax Worker
```bash
export VIRTAX_API="<control-plane-ip>"
export VIRTAX_API_KEY="<api-key>"
sudo -E ./target/release/virtax-meter run \
  --bpf-obj ./ebpf/virtax_meter.bpf.o \
  --tap-prefix virtax-x \
  --listen 127.0.0.1:9464 \
  --audit-log /tmp/virtax-meter-audit.jsonl
# Optional: pass --enforce to start newly discovered microVMs in ENFORCE mode by default
```

Run the automated live demo or kernel overhead benchmark:
```bash
./scripts/demo.sh    # Full live end-to-end demo (AUDIT -> ENFORCE, rate limit, Point fork, Hibernate/Wake, ns table, Billing, verify-audit)
./target/release/virtax-meter verify-audit /tmp/virtax-meter-audit.jsonl   # Verify SHA-256 hash-chained audit log
./scripts/bench.sh   # Real kernel.bpf_stats_enabled=1 ns/packet + HTTPS latency benchmark
```

---

## Repository Structure

- `ebpf/virtax_meter.bpf.c` — CO-RE eBPF dataplane (`tcx/ingress` with LPM Trie + `TCX_DROP`, `tcx/egress`, `kvm_entry`, `kvm_exit`)
- `ebpf/loader.c` — Lightweight `libbpf` TCX + `PERCPU_HASH` + `LPM_TRIE` + `RINGBUF` C shim linked into Rust
- `crates/meter-common` — Shared `#[no_std]` ABI structs, pure-Rust SHA-256 + audit hash-chain verifier, KVM VM-exit reason labels, `LpmIpv4Key` CIDR encoder & exact Virtax FNV-1a `virtax_tap_name()`
- `crates/meter-core` — `LineageLedger` state machine, `EgressPolicy`, DNS/TLS SNI parsers, Prometheus & billing tree renderers
- `crates/meter-services` — Virtax Host Service CLI contract & Guest Service lifecycle hook handler (`/etc/machine-id` regeneration)
- `crates/meter-daemon` — Live `virtax-meter` daemon, multi-threaded HTTP/SSE server, embedded `dashboard.html` & CLI
- `scripts/demo.sh` — Reproducible live end-to-end demo script
- `scripts/bench.sh` — Reproducible kernel `bpf_stats_enabled=1` microbenchmark script
- `ARCHITECTURE.md` — Detailed systems design document

---

## Hackathon Work Log

- **v0.1.0 (Dec 26, 2026)**: Initial release — CO-RE eBPF TCX `BPF_F_BEFORE` coexistence with Virtax `at_the_machine`, KVM vCPU tracepoints, zero-double-count Point-lineage `UsageEpoch` ledger, guest `/etc/machine-id` hook, zero-decryption DNS/TLS SNI audit, Prometheus `/metrics`.
- **v0.2.0 (Dec 26, 2026)**: Added in-kernel active egress enforcement (`BPF_MAP_TYPE_LPM_TRIE` CIDR + port hash + `TCX_DROP`), hot-reloadable `/policy/*` HTTP API with policy persistence across Point forks & Hibernate/Wake tap recreation, Prometheus drop counters, real `kernel.bpf_stats_enabled=1` nanosecond overhead benchmark (`scripts/bench.sh`), and zero-dependency embedded dark-mode Web Console (`/` + SSE `/events`).
- **v0.3.0 (Dec 26, 2026)**: Added in-kernel per-microVM token-bucket egress rate limiter (`policy_ratelimit_map` + `bpf_spin_lock`, `/policy/ratelimit`, throttled counters), per-microVM KVM VM-exit reason telemetry (`kvm_exit_reason_map`, `virtax_meter_kvm_exits_total`, bill top-3), SHA-256 hash-chained `audit.jsonl` with `virtax-meter verify-audit`, interactive Web Console controls and KVM exit bars, and rate-limit inheritance across Point forks and Hibernate/Wake tap rebind.
- **v0.6.0 (Dec 30, 2026)**: bpffs map and TCX link pinning for daemon restarts (`--pin-path`, `--no-pin`, `--reset-pins`, `/health` pin status), `vx` and BPF object discovery without user-specific default paths, `virtax-meter doctor` preflight, and separate labelling of the v0.4.0 and v0.5.0 Frankfurt runs.
- **v0.7.0 (Dec 30, 2026)**: Restart counter baseline alignment — when pinned maps are reused, the first observation of a surviving tap seeds the rebuilt ledger baseline, so the first post-restart sample bills `delta = 0` and later samples bill exact increments; brand-new VMs still bill from 0; `baseline_seeded_vms` in `GET /health`.

## Live 2-Host Frankfurt Multi-Node Verification — v0.4.0 run (2026-12-26)

Verified live across two dedicated Frankfurt (`fra`) `boxd` AMD EPYC hosts (8 vCPU / 32 GiB RAM each, Linux `6.18.0-boxd6`, `virtax-host-dkms` 0.1.21 loaded, `vx 0.1.21`, `0.190 ms` private LAN RTT):

- **Host A (`virtax-fra-a`, `10.40.104.132`)**: `virtax-meter hub` (`:9110`) + `fra-worker-0` (`:9464`) + Virtax 0.1.21
- **Host B (`virtax-fra-b`, `10.40.195.98`)**: `fra-worker-1` (`:9464`) + Virtax 0.1.21
- **Fleet Discovery**: `GET /fleet/nodes` reported both `fra-worker-0` and `fra-worker-1` `online` (`GET /` Fleet Web Console HTTP 200).
- **TCX `BPF_F_BEFORE` Coexistence**: Verified via `bpftool net show` on both hosts (`virtax-x5396c28(12)` on `fra-worker-0`, `virtax-x42c7857(11)` on `fra-worker-1`).
- **Federated Policy Broadcast**:
  - `POST /fleet/policy/block` (`169.254.169.254/32`, port `22`, `enforce`) -> Hub `epoch=1`, `fra-worker-0=HTTP 200`, `fra-worker-1=HTTP 200`
  - `POST /fleet/policy/ratelimit` (`8192 B/s`, burst `8192 B`) -> Hub `epoch=2`, `fra-worker-0=HTTP 200`, `fra-worker-1=HTTP 200`
- **Cross-Host Lineage Billing (`GET /fleet/lineage`)**: `parent-vm` (`mch_27ee4a25def8227301f4` on `fra-worker-0`) -> Virtax Point (`pnt_0caf39be2cfa546568c0`) -> `child-vm` (`mch_08e7d75aaac293dda095` on `fra-worker-1`) merged under ONE `lineage_root` with zero double-counting:
  - `parent-vm` (`fra-worker-0`): `tx=32,746 B`, `rx=458,994 B`, `dropped_pkts=1`, `throttled_pkts=4`
  - `child-vm` (`fra-worker-1`): `tx=36,276 B`, `rx=459,938 B`, `dropped_pkts=1`, `throttled_pkts=5`
  - **Merged Lineage Total**: `tx=69,022 B`, `rx=918,932 B`, `dropped_pkts=2`, `throttled_pkts=9`
- **Kernel BPF Overhead (`kernel.bpf_stats_enabled=1`, `6.18.0-boxd6`)**: `virtax_meter_tx` `6,468.8 ns/call` (60 calls), `virtax_meter_rx` `936.8 ns/call` (68 calls).
- **Cross-Host SHA-256 Audit Verify & Tamper Detection (`GET /fleet/audit/verify`)**: Clean fleet passed `2/2` (`fra-worker-0`: 45 records, `fra-worker-1`: 56 records); 1-byte tamper in `fra-worker-1`'s audit log was immediately caught (`ok=false`, `passed=1/2`, `failed=1`).
- **Portability Hardening**: Added `__u64` bounds-narrowing for Clang 18 + Linux 6.18 BPF verifier in `ebpf/virtax_meter.bpf.c` and automatic `tracefs` capability detection in `ebpf/loader.c` so `virtax-meter` runs on both full generic kernels (with KVM tracepoints) and minimal cloud kernels without `tracefs`.

## Live 2-Host Frankfurt Multi-Node Verification — v0.5.0 run (2026-12-27)

A separate run from the v0.4.0 run above, on two Frankfurt `boxd` hosts (Linux `6.18.0-boxd6`, `vx 0.1.21`). Figures below come from the v0.5.0 demo log and release notes and are not comparable one-to-one with the v0.4.0 numbers, because the workload and hosts differed.

- **Private LAN RTT**: `0.396 ms` (v0.4.0 run recorded `0.190 ms`).
- **RingBuffer flows**: 20 events (`ALLOW_SYN=16`, `DROP_CIDR=2`, `DROP_RATE=2`).
- **Unified lineage bill**: `CPU=37,551,095 us`, `RSS=219.7 MB`, `TX=104,390 B`, total `$0.000438 USD`.
- **Kernel BPF overhead** (`kernel.bpf_stats_enabled=1`): `virtax_meter_tx` `5,052.7 ns/call`, `virtax_meter_rx` `1,077.4 ns/call`.
- **Quota breach**: cap `128,966 B`, forked child pushed lineage egress to `171,622 B`; hub `policy_epoch=4` and `0.0.0.0/0` quarantine on both hosts.
- **SHA-256 audit verify**: clean fleet `2/2` (`fra-worker-0`: 20 records, `fra-worker-1`: 28 records); after tampering with `fra-worker-1`, `passed=1/2` (v0.4.0 run recorded 45 and 56 records).

## Limitations

- bpffs pinning keeps kernel maps and TCX links alive across a daemon restart. The lineage ledger, machine phases and audit sequence state held in daemon memory are rebuilt after restart; the audit hash chain resumes from the on-disk JSONL file. Since v0.7.0 the first observation of a tap that survived the restart seeds the rebuilt ledger's counter baseline, so the first post-restart sample bills `delta = 0` and does not count pre-restart traffic twice. Totals billed before the restart are not restored into the new process, and traffic between the previous process's last sample and the restart falls inside the seeded baseline.
- Pinned TCX links keep the program from the run that created them. Use `--reset-pins` after upgrading the eBPF dataplane.
