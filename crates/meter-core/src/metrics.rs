use crate::ledger::LineageLedger;
use crate::model::PolicyMode;
use std::fmt::Write;

/// Render Prometheus exposition format (`/metrics`) with full lineage and drop labels.
pub fn render_prometheus(ledger: &LineageLedger) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP virtax_vm_tx_bytes_total Total egress bytes sent by microVM epoch."
    );
    let _ = writeln!(out, "# TYPE virtax_vm_tx_bytes_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_vm_rx_bytes_total Total ingress bytes received by microVM epoch."
    );
    let _ = writeln!(out, "# TYPE virtax_vm_rx_bytes_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_vm_vcpu_ns_total Total KVM vCPU nanoseconds consumed by microVM epoch."
    );
    let _ = writeln!(out, "# TYPE virtax_vm_vcpu_ns_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_vm_egress_flows_total Total egress flows observed."
    );
    let _ = writeln!(out, "# TYPE virtax_vm_egress_flows_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_vm_egress_anomalies_total Total egress policy anomalies observed."
    );
    let _ = writeln!(out, "# TYPE virtax_vm_egress_anomalies_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_tx_dropped_packets_total Total egress packets dropped in-kernel via TCX_DROP."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_tx_dropped_packets_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_tx_dropped_bytes_total Total egress bytes dropped in-kernel via TCX_DROP."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_tx_dropped_bytes_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_policy_enforce Current per-microVM eBPF policy mode (0=audit, 1=enforce)."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_policy_enforce gauge");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_tx_throttled_packets_total Total egress packets dropped in-kernel by the per-microVM token-bucket rate limiter."
    );
    let _ = writeln!(
        out,
        "# TYPE virtax_meter_tx_throttled_packets_total counter"
    );
    let _ = writeln!(
        out,
        "# HELP virtax_meter_tx_throttled_bytes_total Total egress bytes dropped in-kernel by the per-microVM token-bucket rate limiter."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_tx_throttled_bytes_total counter");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_policy_rate_limit_bps Configured per-microVM egress token-bucket rate in bytes per second (0 = unlimited)."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_policy_rate_limit_bps gauge");
    let _ = writeln!(
        out,
        "# HELP virtax_meter_policy_rate_limit_burst_bytes Configured per-microVM egress token-bucket burst size in bytes."
    );
    let _ = writeln!(
        out,
        "# TYPE virtax_meter_policy_rate_limit_burst_bytes gauge"
    );
    let _ = writeln!(
        out,
        "# HELP virtax_meter_kvm_exits_total KVM VM exits per microVM grouped by Intel VMX exit reason."
    );
    let _ = writeln!(out, "# TYPE virtax_meter_kvm_exits_total counter");

    for (id, epochs, totals) in ledger.all_machines() {
        let parent = id.parent_machine_id.as_deref().unwrap_or("none");
        let point = id.source_point_id.as_deref().unwrap_or("none");
        let enforce_val = match ledger.policy_mode(&id.machine_id) {
            PolicyMode::Audit => 0,
            PolicyMode::Enforce => 1,
        };
        for ep in epochs {
            let labels = format!(
                "machine_id=\"{}\",name=\"{}\",tenant=\"{}\",network=\"{}\",parent_id=\"{}\",source_point=\"{}\",epoch=\"{}\"",
                id.machine_id, id.name, id.tenant, id.network, parent, point, ep.epoch_id
            );
            let _ = writeln!(
                out,
                "virtax_vm_tx_bytes_total{{{labels}}} {}",
                ep.counters.tx_bytes
            );
            let _ = writeln!(
                out,
                "virtax_vm_rx_bytes_total{{{labels}}} {}",
                ep.counters.rx_bytes
            );
            let _ = writeln!(
                out,
                "virtax_vm_vcpu_ns_total{{{labels}}} {}",
                ep.counters.vcpu_ns
            );
            let _ = writeln!(
                out,
                "virtax_vm_egress_flows_total{{{labels}}} {}",
                ep.counters.egress_flows
            );
            let _ = writeln!(
                out,
                "virtax_vm_egress_anomalies_total{{{labels}}} {}",
                ep.counters.egress_anomalies
            );
        }
        let drop_labels = format!("machine_id=\"{}\",parent_id=\"{}\"", id.machine_id, parent);
        let _ = writeln!(
            out,
            "virtax_meter_tx_dropped_packets_total{{{drop_labels}}} {}",
            totals.tx_dropped_packets
        );
        let _ = writeln!(
            out,
            "virtax_meter_tx_dropped_bytes_total{{{drop_labels}}} {}",
            totals.tx_dropped_bytes
        );
        let _ = writeln!(
            out,
            "virtax_meter_policy_enforce{{machine_id=\"{}\"}} {}",
            id.machine_id, enforce_val
        );
        let _ = writeln!(
            out,
            "virtax_meter_tx_throttled_packets_total{{{drop_labels}}} {}",
            totals.tx_throttled_packets
        );
        let _ = writeln!(
            out,
            "virtax_meter_tx_throttled_bytes_total{{{drop_labels}}} {}",
            totals.tx_throttled_bytes
        );
        let rl = ledger.rate_limit(&id.machine_id);
        let _ = writeln!(
            out,
            "virtax_meter_policy_rate_limit_bps{{machine_id=\"{}\"}} {}",
            id.machine_id, rl.rate_bytes_per_sec
        );
        let _ = writeln!(
            out,
            "virtax_meter_policy_rate_limit_burst_bytes{{machine_id=\"{}\"}} {}",
            id.machine_id, rl.burst_bytes
        );
        for r in ledger.kvm_exit_reasons(&id.machine_id) {
            let _ = writeln!(
                out,
                "virtax_meter_kvm_exits_total{{machine_id=\"{}\",reason=\"{}\",reason_code=\"{}\"}} {}",
                id.machine_id, r.label, r.reason, r.count
            );
        }
    }
    out
}

/// Render a human-readable lineage billing tree for CLI / demo output.
pub fn render_billing_tree(ledger: &LineageLedger) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "VIRTAX-METER LINEAGE BILLING REPORT (v0.3.0)");
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    for (id, epochs, totals) in ledger.all_machines() {
        let lineage = match (&id.parent_machine_id, &id.source_point_id) {
            (Some(p), Some(pt)) => format!(" [forked from {p} via {pt}]"),
            (None, Some(pt)) => format!(" [from point {pt}]"),
            _ => String::from(" [root]"),
        };
        let mode_tag = match ledger.policy_mode(&id.machine_id) {
            PolicyMode::Audit => "AUDIT",
            PolicyMode::Enforce => "ENFORCE",
        };
        let _ = writeln!(
            out,
            "{} ({}) tenant={} tap={} mode={}{}",
            id.machine_id, id.name, id.tenant, id.tap_name, mode_tag, lineage
        );
        for ep in epochs {
            let state = match ep.seal_reason {
                Some(r) => format!("SEALED({r:?})"),
                None => String::from("ACTIVE"),
            };
            let _ = writeln!(
                out,
                "  ├─ Epoch {} [{:?} | {}] tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={} dropped={}pkts({}B)",
                ep.epoch_id,
                ep.trigger,
                state,
                ep.counters.tx_bytes,
                ep.counters.rx_bytes,
                ep.counters.vcpu_ns as f64 / 1_000_000.0,
                ep.counters.egress_flows,
                ep.counters.egress_anomalies,
                ep.counters.tx_dropped_packets,
                ep.counters.tx_dropped_bytes,
            );
            if ep.counters.tx_throttled_packets > 0 {
                let _ = writeln!(
                    out,
                    "  │    rate-limited: throttled={}pkts({}B)",
                    ep.counters.tx_throttled_packets, ep.counters.tx_throttled_bytes
                );
            }
        }
        let rl = ledger.rate_limit(&id.machine_id);
        if rl.is_limited() {
            let _ = writeln!(
                out,
                "  ├─ Rate limit: {} B/s burst={} B (in-kernel token bucket)",
                rl.rate_bytes_per_sec, rl.burst_bytes
            );
        }
        let top = ledger.top_kvm_exit_reasons(&id.machine_id, 3);
        if top.is_empty() {
            let _ = writeln!(out, "  ├─ KVM VM-exit top3: (no exits sampled yet)");
        } else {
            let rendered: Vec<String> = top
                .iter()
                .map(|r| format!("{}={} (#{})", r.label, r.count, r.reason))
                .collect();
            let _ = writeln!(out, "  ├─ KVM VM-exit top3: {}", rendered.join(", "));
        }
        let _ = writeln!(
            out,
            "  └─ TOTAL: tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={} dropped={}pkts({}B) throttled={}pkts({}B)",
            totals.tx_bytes,
            totals.rx_bytes,
            totals.vcpu_ns as f64 / 1_000_000.0,
            totals.egress_flows,
            totals.egress_anomalies,
            totals.tx_dropped_packets,
            totals.tx_dropped_bytes,
            totals.tx_throttled_packets,
            totals.tx_throttled_bytes,
        );
    }
    let grand = ledger.cluster_totals();
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        "CLUSTER TOTAL (zero double-count): tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={} dropped={}pkts({}B) throttled={}pkts({}B)",
        grand.tx_bytes,
        grand.rx_bytes,
        grand.vcpu_ns as f64 / 1_000_000.0,
        grand.egress_flows,
        grand.egress_anomalies,
        grand.tx_dropped_packets,
        grand.tx_dropped_bytes,
        grand.tx_throttled_packets,
        grand.tx_throttled_bytes,
    );
    out
}
