# virtax-meter (v0.2.0)

**Per-microVM eBPF Metering, In-Kernel `TCX_DROP` Egress Enforcement, Lineage-Accurate Billing & Real-Time Web Console for [Virtax](https://virtax.dev).**

> Built from scratch for the **Virtax Holiday Hackathon** (Dec 2026) — solo entry by Ying Zhang (`SCDO-MEL`).
> Verified live on **Ubuntu 26.04.1 LTS**, **Linux Kernel `7.0.0-56-generic`**, **KVM**, and **Virtax `0.1.21`**.

---

## Why Virtax Needs `virtax-meter`

Virtax unlocks sub-second **Point Capture**, **Instant Fork** (`vx machine create --point`), **Hibernation/Wake**, and **Live Migration** for KVM microVMs. Out of the box, Virtax's `UsageReports` API only emits cluster-level license inventory counts (total machines/disks/networks) — leaving four hard systems problems unsolved for production multi-tenant and AI-agent workloads:

1. **Dataplane Coexistence**: Virtax owns each microVM tap device using its own Aya eBPF TCX classifier (`at_the_machine`). Any third-party observability or enforcement hook must coexist cleanly without disrupting overlay routing, ARP/DHCP, or Virtax egress rules.
2. **In-Kernel Active Egress Enforcement**: Operators running untrusted code or AI agents inside microVMs need hot-reloadable, per-microVM **`AUDIT` ↔ `ENFORCE`** switching that drops denied CIDRs (e.g. cloud IMDS `169.254.169.254/32`) and denied ports (e.g. port `22`) at line rate in the kernel (`TCX_DROP`) without restarting VMs or detaching eBPF.
3. **Lineage & Counter Continuity**: When a microVM captures a Point and forks *N* clones, or hibernates and wakes on a recreated tap (`ifindex` changes), naive host counters either double-count pre-capture bytes across clones or lose policy enforcement when the tap is recreated.
4. **Zero-Decryption Egress Audit & Live Telemetry**: Real-time per-VM outbound visibility (DNS QNAME, TLS 1.3 SNI, kernel drop events) streamed to Prometheus (`/metrics`), JSONL (`/audit`), SSE (`/events`), and an embedded Web Console (`/`) without MITM decryption.

---

## Architecture (v0.2.0)

```mermaid
flowchart TB
    CP["Virtax Control Plane (:7400 gRPC / vx)"] -->|machines, points, phases| D
    subgraph Host["Virtax Worker Host (Linux >= 6.17 + KVM)"]
        VM["microVM (virtax-vmm + KVM)"]
        VM -->|"Guest TX (tap ingress)"| TX["virtax_meter_tx\nSEC(tcx/ingress) BPF_F_BEFORE\nLPM Trie CIDR + Port Hash\nTCX_DROP (ENFORCE) / TCX_NEXT (ALLOW)"]
        TX -->|"TCX_NEXT (-1)"| VX["Virtax at_the_machine\nTCX Order::Last"]
        TX -.->|"TCX_DROP (2)"| DROP["Dropped In-Kernel\n+ tx_dropped_packets/bytes"]
        VX -->|"Guest RX (tap egress)"| RX["virtax_meter_rx\nSEC(tcx/egress) returns TCX_NEXT"]
        RX --> VM
        KVM["tracepoint/kvm/kvm_entry + kvm_exit\n(per-VMM TGID vCPU ns & VM exits)"]
        MAPS["Kernel Policy Maps (Hot-Reloadable)\npolicy_mode_map (HASH)\npolicy_deny_cidrs (LPM_TRIE)\npolicy_deny_ports (HASH)"]
        MAPS --> TX
        TX -->|"PERCPU_HASH + 1 MiB RINGBUF (384B sample)"| D
        RX -->|"PERCPU_HASH"| D
        KVM -->|"BPF_MAP_TYPE_HASH"| D
        D["virtax-meter Daemon (Rust + libbpf)"]
        D -->|"Live map updates"| MAPS
        D --> L["LineageLedger\nImmutable UsageEpochs + Persistent PolicyMode\n(Boot / PostCapture / Fork / Wake)"]
        D --> A["Egress Audit Engine\nDNS QNAME + TLS 1.3 SNI + Drop Attribution"]
        D --> OUT["HTTP :9464\n/ (Dark Web Console) | /events (SSE)\n/policy/* | /metrics | /bill | /audit"]
    end
```

---

## Key Technical Highlights

- **Deterministic Tap Resolution (Exact Match to Virtax)**: Computes `format!("{prefix}{fnv1a32(\"{machine_id}/{net}\"):08x}")` truncated to 15 chars (matching `worker/bin/src/vmm.rs:270`) and maps VMM PIDs via `/proc/<pid>/fdinfo/*` (`iff:`).
- **Zero-Conflict TCX Chaining + Line-Rate `TCX_DROP`**: Attaches `virtax_meter_tx` via `bpf_link_create(..., BPF_TCX_INGRESS, BPF_F_BEFORE)` ahead of Virtax's `at_the_machine` (`Order::Last`). Evaluates IPv4 destinations against `BPF_MAP_TYPE_LPM_TRIE` (`policy_deny_cidrs`) and L4 destination ports against `policy_deny_ports`. When matched and the tap's `policy_mode_map` entry is `ENFORCE (1)`, increments per-CPU `tx_dropped_packets/bytes`, emits an `enforced: true` ringbuf alert, and returns `TCX_DROP (2)`; otherwise returns `TCX_NEXT (-1)` so Virtax forwards allowed traffic seamlessly.
- **Lineage-Accurate `UsageEpoch` State Machine & Policy Inheritance**:
  - `before-capture` seals Epoch 0 (`SEALED(PointCapture)`) and carries forward the raw tap baseline into Epoch 1 (`PostCapture`).
  - `after-start-from-point` links clones (`parent_machine_id`, `source_point_id`), inherits the parent's `PolicyMode`, regenerates `/etc/machine-id` (via `meter-services` guest hook), and opens Clone Epoch 0 at **0 bytes** — guaranteeing **zero double-counting** across *N* clones.
  - `hibernate` / `after-wake` detaches old tap links, seals the sleep epoch, auto-reattaches to the newly created `ifindex` on wake, and **re-applies the machine's `AUDIT`/`ENFORCE` mode** to the new `ifindex` automatically.
- **Zero-Dependency Embedded Real-Time Web Console & SSE**: Serves a dark-mode single-HTML dashboard at `GET /` backed by `GET /events` (Server-Sent Events every 500 ms) with live cluster cards, Point-lineage billing DAG, DNS/TLS SNI & `TCX_DROP` feed, and one-click per-microVM `AUDIT ↔ ENFORCE` toggles.

---

## Real Kernel Overhead Benchmark (`scripts/bench.sh`)

Measured live on **Intel Core i5-9300H @ 2.40 GHz**, **Linux `7.0.0-56-generic`**, **Virtax `0.1.21`** with `kernel.bpf_stats_enabled=1` and `bpftool -j prog show` under real HTTPS + blocked `TCX_DROP` traffic (`ENFORCE` mode):

| eBPF Program | Attach Point | Invocations (`run_cnt`) | Total Kernel Time (`run_time_ns`) | **Avg Cost / Call** |
|---|---|---:|---:|---:|
| `virtax_meter_tx` (LPM Trie + Port Hash + Ringbuf + `TCX_DROP`) | `tcx/ingress` (`BPF_F_BEFORE`) | 668 | 2,961,491 ns | **4,433.4 ns (4.43 µs)** |
| `virtax_meter_rx` (Per-CPU RX counters) | `tcx/egress` | 598 | 415,298 ns | **694.5 ns (0.69 µs)** |
| `virtax_meter_kvm_entry` | `tracepoint/kvm/kvm_entry` | 31,614 | 15,404,725 ns | **487.3 ns (0.49 µs)** |
| `virtax_meter_kvm_exit` | `tracepoint/kvm/kvm_exit` | 31,614 | 12,825,549 ns | **405.7 ns (0.41 µs)** |
| Virtax `at_the_machine` *(reference, same run)* | `tcx/ingress` (`Order::Last`) | 643 | 2,707,365 ns | **4,210.5 ns (4.21 µs)** |

**End-to-End Application Latency (20× HTTPS GET `https://example.com` from inside Virtax microVM)**:
- **Detached (Virtax TCX only)**: `avg = 362.0 ms`, `p50 = 360.0 ms`, `p95 = 370.0 ms`
- **Attached + `ENFORCE` (LPM Trie + `TCX_DROP`)**: `avg = 382.0 ms`, `p50 = 370.0 ms`, `p95 = 400.0 ms` *(~4.4 µs TX / ~0.69 µs RX kernel cost — <0.002% of HTTPS RTT)*
- **Kernel drop proof**: `virtax_meter_tx` processed 668 packets while Virtax's downstream `at_the_machine` saw 643 — all 10 blocked `169.254.169.254:22` SYN packets (740 bytes) were dropped in-kernel via `TCX_DROP` before ever reaching Virtax's classifier.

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
| `/policy` | `GET` | Current denied CIDRs (LPM Trie), denied ports, and per-machine `audit`/`enforce` modes |
| `/policy/mode` | `POST` | Hot-toggle `{"machine_id":"<id|*>", "mode":"audit|enforce"}` in kernel `policy_mode_map` |
| `/policy/cidr` | `POST` / `DELETE` | Live add/remove IPv4 CIDR `{"cidr":"10.20.0.0/16"}` in kernel `BPF_MAP_TYPE_LPM_TRIE` |
| `/policy/port` | `POST` / `DELETE` | Live add/remove destination port `{"port":2375}` in kernel `policy_deny_ports` |
| `/metrics` | `GET` | Prometheus exposition (`virtax_vm_*`, `virtax_meter_tx_dropped_packets_total`, `virtax_meter_tx_dropped_bytes_total`, `virtax_meter_policy_enforce`) |
| `/bill` | `GET` | Human-readable Point-lineage billing tree |
| `/audit` | `GET` | Recent DNS/TLS SNI & kernel drop records (NDJSON) |
| `/health` | `GET` | Health check JSON |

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
./scripts/demo.sh    # Full live end-to-end demo (AUDIT -> ENFORCE, Point fork, Hibernate/Wake, Billing)
./scripts/bench.sh   # Real kernel.bpf_stats_enabled=1 ns/packet + HTTPS latency benchmark
```

---

## Repository Structure

- `ebpf/virtax_meter.bpf.c` — CO-RE eBPF dataplane (`tcx/ingress` with LPM Trie + `TCX_DROP`, `tcx/egress`, `kvm_entry`, `kvm_exit`)
- `ebpf/loader.c` — Lightweight `libbpf` TCX + `PERCPU_HASH` + `LPM_TRIE` + `RINGBUF` C shim linked into Rust
- `crates/meter-common` — Shared `#[no_std]` ABI structs, `LpmIpv4Key` CIDR encoder & exact Virtax FNV-1a `virtax_tap_name()`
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
