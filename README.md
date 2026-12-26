# virtax-meter

**Per-microVM eBPF Metering, Lineage-Accurate Billing & Zero-Decryption Egress Audit for [Virtax](https://virtax.dev).**

> Built from scratch for the **Virtax Holiday Hackathon** (Dec 2026) — solo entry by Ying Zhang (`SCDO-MEL`).
> Verified live on **Ubuntu 26.04.1 LTS**, **Linux Kernel `7.0.0-56-generic`**, **KVM**, and **Virtax `0.1.21`**.

---

## Why Virtax Needs `virtax-meter`

Virtax unlocks sub-second **Point Capture**, **Instant Fork** (`vx machine create --point`), **Hibernation/Wake**, and **Live Migration** for KVM microVMs. Out of the box, Virtax's `UsageReports` API only emits cluster-level license inventory counts (total machines/disks/networks) — leaving three hard systems problems unsolved for production multi-tenant and AI-agent workloads:

1. **Dataplane Coexistence**: Virtax owns each microVM tap device using its own Aya eBPF TCX classifier (`at_the_machine`). Any third-party observability hook must coexist cleanly without disrupting overlay routing, ARP/DHCP, or Virtax egress rules.
2. **Lineage & Counter Continuity**: When a microVM captures a Point and forks *N* clones, or hibernates and wakes on a recreated tap (`ifindex` changes), naive host counters either double-count pre-capture bytes across clones or corrupt deltas when kernel counters reset.
3. **Real-Time Egress Audit**: Operators running untrusted code or AI agents inside Virtax microVMs need per-VM outbound visibility (DNS QNAME, TLS 1.3 SNI, destination IP/port, policy anomaly alerts) without MITM decryption.

---

## Architecture

```mermaid
flowchart TB
    CP["Virtax Control Plane (:7400 gRPC / vx)"] -->|machines, points, phases| D
    subgraph Host["Virtax Worker Host (Linux >= 6.17 + KVM)"]
        VM["microVM (virtax-vmm + KVM)"]
        VM -->|"Guest TX (tap ingress)"| TX["virtax_meter_tx\nSEC(tcx/ingress) BPF_F_BEFORE\nread-only, returns TCX_NEXT (-1)"]
        TX -->|"TCX_NEXT"| VX["Virtax at_the_machine\nTCX Order::Last"]
        VX -->|"Guest RX (tap egress)"| RX["virtax_meter_rx\nSEC(tcx/egress) returns TCX_NEXT"]
        RX --> VM
        KVM["tracepoint/kvm/kvm_entry + kvm_exit\n(per-VMM TGID vCPU ns & VM exits)"]
        TX -->|"PERCPU_HASH + 1 MiB RINGBUF (384B sample)"| D
        RX -->|"PERCPU_HASH"| D
        KVM -->|"BPF_MAP_TYPE_HASH"| D
        D["virtax-meter Daemon (Rust + libbpf)"]
        D --> L["LineageLedger\nImmutable UsageEpochs\n(Boot / PostCapture / Fork / Wake)"]
        D --> A["Egress Audit Engine\nDNS QNAME + TLS 1.3 SNI + Policy Rules"]
        D --> OUT["HTTP :9464\n/metrics (Prometheus) | /bill | /audit (JSONL)"]
    end
```

---

## Key Technical Highlights

- **Deterministic Tap Resolution (Exact Match to Virtax)**: Computes `format!("{prefix}{fnv1a32(\"{machine_id}/{net}\"):08x}")` truncated to 15 chars (matching `worker/bin/src/vmm.rs:270`), e.g. `mch_4748dfb8c3c64329b8a9/eth0` -> `virtax-x2c4421d`, and maps VMM PIDs via `/proc/<pid>/fdinfo/*` (`iff:`).
- **Zero-Conflict TCX Chaining**: Attaches `virtax_meter_tx` via `bpf_link_create(..., BPF_TCX_INGRESS, BPF_F_BEFORE)` ahead of Virtax's `at_the_machine` (`Order::Last`) and unconditionally returns kernel `TCX_NEXT` (`-1`). Running *before* Virtax egress enforcement also audits **attempted policy violations** even when Virtax drops them.
- **Lineage-Accurate `UsageEpoch` State Machine**:
  - `before-capture` / Point creation seals Epoch 0 (`SEALED(PointCapture)`) and carries forward the raw tap baseline into Epoch 1 (`PostCapture`).
  - `after-start-from-point` links clones (`parent_machine_id`, `source_point_id`), regenerates `/etc/machine-id` (via `meter-services` guest hook), and opens Clone Epoch 0 at **0 bytes** — guaranteeing **zero double-counting** across *N* clones.
  - `hibernate` / `after-wake` cleanly detaches old tap links, seals the sleep epoch, and auto-reattaches to the newly created `ifindex` on wake with zero counter-reset spikes.
- **Zero-Decryption Protocol Inspection**: Streams 384-byte L4 payload samples over `BPF_MAP_TYPE_RINGBUF` to extract live **DNS QNAMEs** (UDP/53) and **TLS 1.3 ClientHello SNIs** (TCP/443), evaluating real-time `DeniedCidr`, `UnexpectedPort`, `SuspiciousDomain`, and `ExfilBurst` policy rules.

---

## Verified Live Results (Linux 7.0 + Virtax 0.1.21)

**1. Real TCX Coexistence (`sudo bpftool net show`)**:
```text
virtax-x2c4421d(16) tcx/ingress virtax_meter_tx prog_id 663 link_id 20
virtax-x2c4421d(16) tcx/ingress at_the_machine  prog_id 539 link_id 13
virtax-x2c4421d(16) tcx/egress  virtax_meter_rx prog_id 664 link_id 21
```

**2. Real Lineage Billing Tree (`virtax-meter bill`)**:
```text
mch_4748dfb8c3c64329b8a9 (meter-base) tenant=acme tap=virtax-x2c4421d [root]
  ├─ Epoch 0 [Boot | SEALED(PointCapture)] tx=10908B rx=467677B vcpu=78.30ms flows=149 anomalies=0
  ├─ Epoch 1 [PostCapture | ACTIVE] tx=0B rx=0B vcpu=17.39ms flows=0 anomalies=0
  └─ TOTAL: tx=10908B rx=467677B vcpu=95.70ms flows=149 anomalies=0
mch_ac86d067d2d7a6a08661 (meter-clone-1) tenant=acme tap=virtax-x8c5f3b9 [forked from mch_4748dfb8c3c64329b8a9 via pnt_...]
  ├─ Epoch 0 [ForkFromPoint | SEALED(Hibernate)] tx=2118B rx=6514B vcpu=51.55ms flows=14 anomalies=0
  ├─ Epoch 1 [Wake | ACTIVE] tx=20046B rx=468629B vcpu=96.86ms flows=295 anomalies=0
  └─ TOTAL: tx=22164B rx=475143B vcpu=148.40ms flows=309 anomalies=0
```

**3. Real Zero-Decryption DNS/TLS SNI & Anomaly Audit (`/audit`)**:
- Live DNS QNAMEs extracted: `example.com`, `virtax.dev`
- Live TLS 1.3 SNIs extracted: `example.com`, `virtax.dev`
- Live policy alert on `169.254.169.254:22`: `denied_cidr: 169.254.169.254/32`, `unexpected_port: 22`

---

## Build & Run

### Prerequisites (Linux x86-64/arm64, Kernel >= 6.17, KVM, Virtax)
```bash
sudo apt-get install -y clang llvm libbpf-dev gcc make rustc cargo
```

### Build eBPF + Rust Workspace
```bash
make -C ebpf
gcc -O2 -Wall -Wextra -c ebpf/loader.c -o ebpf/loader.o
ar rcs ebpf/libvirtax_meter_bpf.a ebpf/loader.o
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
```

Query live outputs:
```bash
./target/release/virtax-meter bill           # Lineage billing tree
./target/release/virtax-meter audit          # Real-time JSONL egress audit
./target/release/virtax-meter watch          # Live terminal dashboard
curl -s http://127.0.0.1:9464/metrics        # Prometheus /metrics
```

Run the full automated live demo:
```bash
./scripts/demo.sh
```

---

## Repository Structure

- `ebpf/virtax_meter.bpf.c` — CO-RE eBPF programs (`tcx/ingress`, `tcx/egress`, `kvm_entry`, `kvm_exit`)
- `ebpf/loader.c` — Lightweight `libbpf` TCX + `PERCPU_HASH` + `RINGBUF` C loader linked into Rust
- `crates/meter-common` — Shared `#[no_std]` ABI structs & exact Virtax FNV-1a `virtax_tap_name()`
- `crates/meter-core` — `LineageLedger` state machine, `EgressPolicy`, DNS/TLS SNI parsers, Prometheus & billing tree renderers
- `crates/meter-services` — Virtax Host Service CLI contract & Guest Service lifecycle hook handler (`/etc/machine-id` regeneration)
- `crates/meter-daemon` — Live `virtax-meter` daemon & CLI (`run`, `bill`, `audit`, `watch`, `guest-hook`)
- `scripts/demo.sh` — Reproducible live end-to-end demo script
- `ARCHITECTURE.md` — Detailed systems design document

---

## Hackathon Work Log

All code, eBPF programs, architecture documentation, unit tests, and live screen-recorded demonstrations in this repository were designed and implemented from scratch during the **Virtax Holiday Hackathon (December 2026)** by Ying Zhang (`SCDO-MEL`), verified live against Virtax `0.1.21` on Linux kernel `7.0.0-56-generic`.
