# virtax-meter — Per-microVM eBPF Metering, Lineage Accounting & Egress Audit for Virtax

> Built for the **Virtax Holiday Hackathon** (Solo entry: Ying Zhang / `SCDO-MEL`).
> Targets **Linux x86-64/arm64 + KVM + Kernel >= 6.17** (verified on Ubuntu 26.04.1 LTS, kernel `7.0.0-56-generic`).

---

## 1. Problem Statement & Why Virtax Needs This

Virtax introduces sub-second microVM **Point Capture**, **Instant Fork** (`from = point_id`), **Hibernation/Wake**, and **31ms Live Migration**. Today:
- Virtax's built-in `virtax.control.usage_reports.UsageReport` only emits cluster-level license inventory counts (total machines, disks, networks).
- There is **no per-microVM metering** of network bytes, vCPU runtime, or egress flows.
- Naive host-side monitoring breaks on Virtax's signature primitives:
  1. **Fork Identity Collision**: Clones forked from a Point inherit identical guest state (`/etc/machine-id`, in-memory buffers) until re-identified, risking misattribution or double-counting of pre-capture usage.
  2. **Tap Churn & Counter Resets**: Hibernation, wake, and live migration destroy and recreate host tap devices (`vx<fnv1a32>`), causing raw interface counters to reset to zero or drop tail usage.
  3. **Dataplane Interference**: Virtax owns the tap dataplane with its own Aya eBPF TCX programs (`at_the_machine` / `at_the_connected_machine`); any third-party eBPF program that replaces or conflicts with Virtax's hook breaks overlay routing, ARP/DHCP, or egress filtering.
  4. **No Egress Audit Trail**: Operators running untrusted AI agent sandboxes or multi-tenant workloads on Virtax have no real-time per-microVM egress flow log (destination IP/port, protocol, DNS query, TLS SNI, anomaly flags).

**`virtax-meter`** solves all four cleanly by combining **TCX-coexisting host eBPF**, **Virtax Host Service (`Hosted.WhoIs`)**, **Virtax Guest Service lifecycle hooks**, and a **Lineage-Aware Epoch Ledger**.

---

## 2. Verified Virtax Internals (Grounded in Source Code)

Audited directly against `boxd-sh/virtax` (`/workspace/virtax-research/repo`):

| Component | Exact Virtax Behavior | Source Location |
|---|---|---|
| **Tap Naming** | Deterministic FNV-1a 32-bit hash: `format!("{prefix}{fnv1a32(\"{machine}/{net}\"):08x}")` truncated to 15 chars (`prefix = "vx"`). | `worker/bin/src/vmm.rs:270` |
| **Virtax eBPF Hook** | Uses **TCX** (`aya::programs::links::LinkOrder`). Attaches `at_the_machine` / `at_the_connected_machine` on tap **Ingress** with `Order::Last`. Tap **Egress** has no Virtax program attached. | `worker/network/src/network.rs:522-527, 985-990` |
| **Virtax Pinned Maps** | Pinned under `/sys/fs/bpf/virtax-worker/` (and `virtax-ingress`, `virtax-single-node`): `VIRTAX_TAPS`, `VIRTAX_STAPS`, `VIRTAX_NETS`, `VIRTAX_SEGRESS`, etc. | `worker/ebpf/src/maps.rs`, `installer/src/one_host.rs` |
| **Host Service API** | Worker passes `--listen=<overlay_ip>`, `--config=<path>`, `--worker=<unix_sock>`. Exposes gRPC `virtax.cluster.Hosted` (`WhoIs(address) -> Placed`, `Call(stream)`). | `cluster/proto/virtax/cluster/hosted.proto`, `worker/bin/src/services/hosted.rs` |
| **Guest Service API** | Worker invokes `/virtax.init.Init/Told` -> guest service `virtax.init.Guest/Hook` with 10s timeout for `HOOK_BEFORE_CAPTURE`, `HOOK_AFTER_START_FROM_POINT`, `HOOK_AFTER_WAKE`. | `worker/bin/src/services/hooks.rs`, `guest/init/proto/virtax/init/guest.proto` |
| **Lineage Metadata** | `virtax.cluster.Placed` includes `id`, `name`, `from` (source Point ID!), `on` (worker), `phase`, `shape`, `inside` (IPs/nets), `labels`, `moving`. | `cluster/proto/virtax/cluster/cluster.proto:242` |
| **Cluster Event Stream** | Control plane gRPC `virtax.control.cluster.Cluster/Events` streams live cluster state changes. | `control/api/proto/virtax/control/cluster.proto` |

---

## 3. System Architecture

```
                   ┌────────────────────────────────────────────────────┐
                   │         Virtax Control Plane (:7400 gRPC)          │
                   │  Machine.List / Point.List / Cluster.Events stream │
                   └─────────────────────────┬──────────────────────────┘
                                             │
┌────────────────────────────────────────────▼──────────────────────────────────────────┐
│                                 Virtax Worker Host                                    │
│                                                                                       │
│  ┌──────────────────────┐   TCX Ingress (LinkOrder::First -> TCX_NEXT)                │
│  │  microVM (KVM / VMM) ├───► [virtax_meter_tx] ──► [Virtax at_the_machine (Last)]   │
│  │                      │   TCX Egress  (LinkOrder::First -> TCX_NEXT)                │
│  │  ┌────────────────┐  │◄─── [virtax_meter_rx]                                       │
│  │  │ Guest Service  │  │                                                             │
│  │  │ before-capture │  │   Tracepoints: kvm:kvm_entry / kvm:kvm_exit (per-VMM PID)   │
│  │  │ after-fork     │  │   + cgroup v2 cpu.stat / memory.stat                        │
│  │  │ after-wake     │  │                                                             │
│  │  └───────┬────────┘  │                    │ PERCPU_HASH + RINGBUF                  │
│  └──────────┼───────────┘                    ▼                                        │
│             │ HTTP/gRPC over overlay   ┌───────────────────────────────────────────┐  │
│             ▼                          │          virtax-meter daemon              │  │
│  ┌──────────────────────┐              │  • Tap Resolver (FNV-1a + Netlink)        │  │
│  │  virtax-meter-host   ├─────────────►│  • Lineage Epoch Ledger (zero double-cnt) │  │
│  │  (Virtax Host Svc)   │  unix/HTTP   │  • Egress Audit & Anomaly Engine (SNI/DNS)│  │
│  │  --worker -> WhoIs() │              │  • Prometheus /metrics + JSONL + TUI/CLI  │  │
│  └──────────────────────┘              └───────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Safe eBPF Coexistence Strategy

1. **Tap Ingress (Guest TX / Egress from VM)**:
   - Virtax attaches `at_the_machine` (or `at_the_connected_machine`) using TCX with `Order::Last`.
   - `virtax-meter` attaches `virtax_meter_tx` (`SEC("tcx/ingress")`) with **`LinkOrder::first()`**.
   - `virtax_meter_tx` is **strictly read-only** on packet payload (no skb modification, no redirects) and unconditionally returns **`TCX_NEXT` (0)** so Virtax's program executes immediately after with the exact original packet.
   - Because `virtax_meter_tx` runs *before* `at_the_machine`, it sees every packet the microVM attempts to emit — including packets that Virtax's egress policy subsequently drops, enabling audit of **attempted policy violations**!
2. **Tap Egress (Guest RX / Ingress into VM)**:
   - Virtax does not attach a TCX program on tap egress.
   - `virtax-meter` attaches `virtax_meter_rx` (`SEC("tcx/egress")`) returning `TCX_NEXT`, capturing inbound bytes/packets per microVM.
3. **KVM vCPU Execution Metering**:
   - `SEC("tracepoint/kvm/kvm_entry")` and `SEC("tracepoint/kvm/kvm_exit")` record per-TID guest execution deltas into a `BPF_MAP_TYPE_HASH` keyed by TGID (the Virtax VMM process PID), reconciled with `/proc/<pid>/cmdline` and cgroup v2 stats.
4. **Zero Map Collisions**:
   - All `virtax-meter` BPF maps and TCX links are pinned under `/sys/fs/bpf/virtax-meter/`, completely separate from `/sys/fs/bpf/virtax-worker/`.

---

## 5. Identity & Lineage Continuity Engine (Zero Double-Counting)

Every microVM's metered usage is partitioned into immutable, non-overlapping **`UsageEpoch`** records:

```
Parent VM (m-base)
  ├─ Epoch 0 [BOOT -> BEFORE_CAPTURE]       : 12.4 MB TX, 4.1 MB RX, 1.82s vCPU  (SEALED at Point p-01)
  ├─ Epoch 1 [POST_CAPTURE -> HIBERNATE]    :  3.1 MB TX, 0.9 MB RX, 0.44s vCPU  (SEALED on sleep)
  └─ Epoch 2 [AFTER_WAKE -> RUNNING]        :  2.0 MB TX, 0.5 MB RX, 0.31s vCPU  (ACTIVE)
       │
       ├──► Clone A (m-clone-1, from=p-01)
       │      └─ Epoch 0 [AFTER_START_FROM_POINT -> RUNNING] : starts at 0! (inherits parent_id=m-base, point=p-01)
       ├──► Clone B (m-clone-2, from=p-01)
       │      └─ Epoch 0 [AFTER_START_FROM_POINT -> RUNNING] : starts at 0!
       └──► Clone C (m-clone-3, from=p-01)
              └─ Epoch 0 [AFTER_START_FROM_POINT -> RUNNING] : starts at 0!
```

**Exact Lifecycle Guarantees**:
- **`before-capture`**: Guest service flushes local state and notifies Host Service; daemon performs a final eBPF map read, seals the active epoch with `SealReason::PointCapture`, and starts a fresh post-capture epoch on the parent.
- **`after-start-from-point`**: Guest service detects a fork (different from wake!), **regenerates `/etc/machine-id`** (UUIDv4 hex), writes `/run/virtax-meter/lineage.json`, and calls the Host Service (`Hosted.WhoIs` resolves the new `Placed.id` & `Placed.from`). The daemon opens Clone Epoch 0 at **zero** with `parent_machine_id` and `source_point_id` linked. Pre-capture usage stays exclusively on `m-base` — **zero double-counting** across N clones!
- **`after-wake`**: Guest service preserves `/etc/machine-id`, calls Host Service, and daemon opens a new epoch with `EpochTrigger::Wake` and fresh baseline tap counters (since the host tap was recreated on wake) — **zero counter-reset corruption and zero dropped usage**.
- **Counter Reset / Tap Rebind Safety**: Every sample computes saturating deltas against the epoch's last-seen raw eBPF baseline; if a tap `ifindex` changes (wake/migration), the baseline resets cleanly without losing accumulated epoch totals.

---

## 6. Egress Audit & Anomaly Engine

`virtax_meter_tx` emits compact `EgressFlowEvent` records over a `BPF_MAP_TYPE_RINGBUF` (first packet of a flow + periodic summary + DNS UDP/53 + TLS ClientHello TCP/443 header snippet up to 128 bytes):
- **Metadata Enrichment**: `ifindex -> (machine_id, parent_id, epoch_id, tenant, network)`.
- **Protocol Parsing (Userspace)**: Extracts DNS QNAME from UDP/53 queries and TLS SNI from TCP/443 ClientHello without decrypting traffic.
- **Real-Time Policy & Anomaly Flags**:
  - `DENIED_CIDR`: Egress attempt to blocked CIDR (e.g., cloud metadata `169.254.169.254` other than authorized Host Service IP, RFC1918 lateral movement).
  - `UNEXPECTED_PORT`: Connection to non-allowlisted destination port (e.g., SSH/22, SMTP/25, raw high ports).
  - `EXFIL_BURST`: Machine egress exceeds configurable bytes/sec threshold within rolling window.
  - `SUSPICIOUS_SNI_OR_DNS`: Domain matches watch/deny patterns (e.g., pastebin/tunneling domains).
- **Outputs**:
  - Live ANSI terminal stream / TUI (`virtax-meter watch`)
  - Structured JSONL audit log (`/var/log/virtax-meter/egress-audit.jsonl`)
  - Prometheus `/metrics` endpoint (`:9464/metrics`)
  - Per-tenant & lineage-tree billing CLI (`virtax-meter bill`)

---

## 7. 3-Minute Live Demo Plan (Real Screen Recording on `scdo-NUC`)

1. **0:00–0:25 — Setup & Coexistence Proof**: Show `scdo-NUC` (kernel 7.0, Virtax running), `bpftool net show` proving `virtax_meter_tx` (TCX first) coexisting cleanly ahead of Virtax's `at_the_machine` (TCX last).
2. **0:25–0:55 — Boot Base VM & Generate Real Egress**: Launch `m-base` on Virtax, run real HTTPS/DNS requests inside it; show live `virtax-meter watch` displaying per-VM TX/RX bytes, vCPU ms, DNS QNAME, and TLS SNI in real time.
3. **0:55–1:40 — Point Capture + Fork 3 Clones**: Capture `p-base` (triggering `before-capture` hook -> Epoch 0 sealed). Fork 3 clones (`m-clone-1..3`) from `p-base` (triggering `after-start-from-point` -> unique `/etc/machine-id` verified in each clone). Run distinct workloads in each clone (including a simulated policy-violating egress attempt in `m-clone-3` that fires a live `DENIED_CIDR` / `UNEXPECTED_PORT` alert!).
4. **1:40–2:15 — Hibernate & Wake Continuity**: Hibernate `m-base`, wait 5s, wake `m-base` (triggering `after-wake`), run additional traffic; show tap recreated with new `ifindex` while `m-base`'s billing ledger seamlessly appends Epoch 2 with zero dropped bytes and zero reset spikes.
5. **2:15–2:50 — Lineage Billing Tree & Prometheus Verification**: Run `virtax-meter bill --tree` showing exact attribution (`m-base` pre-capture + post-capture + post-wake vs `m-clone-1..3` isolated post-fork usage, proving `sum(children) + parent == total_host_bytes` with **0% double-counting**), plus `curl localhost:9464/metrics`.
