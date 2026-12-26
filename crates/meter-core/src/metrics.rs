use crate::ledger::LineageLedger;
use std::fmt::Write;

/// Render Prometheus exposition format (`/metrics`) with full lineage labels.
pub fn render_prometheus(ledger: &LineageLedger) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# HELP virtax_vm_tx_bytes_total Total egress bytes sent by microVM epoch.");
    let _ = writeln!(out, "# TYPE virtax_vm_tx_bytes_total counter");
    let _ = writeln!(out, "# HELP virtax_vm_rx_bytes_total Total ingress bytes received by microVM epoch.");
    let _ = writeln!(out, "# TYPE virtax_vm_rx_bytes_total counter");
    let _ = writeln!(out, "# HELP virtax_vm_vcpu_ns_total Total KVM vCPU nanoseconds consumed by microVM epoch.");
    let _ = writeln!(out, "# TYPE virtax_vm_vcpu_ns_total counter");
    let _ = writeln!(out, "# HELP virtax_vm_egress_flows_total Total egress flows observed.");
    let _ = writeln!(out, "# TYPE virtax_vm_egress_flows_total counter");
    let _ = writeln!(out, "# HELP virtax_vm_egress_anomalies_total Total egress policy anomalies observed.");
    let _ = writeln!(out, "# TYPE virtax_vm_egress_anomalies_total counter");

    for (id, epochs, _) in ledger.all_machines() {
        let parent = id.parent_machine_id.as_deref().unwrap_or("none");
        let point = id.source_point_id.as_deref().unwrap_or("none");
        for ep in epochs {
            let labels = format!(
                "machine_id=\"{}\",name=\"{}\",tenant=\"{}\",network=\"{}\",parent_id=\"{}\",source_point=\"{}\",epoch=\"{}\"",
                id.machine_id, id.name, id.tenant, id.network, parent, point, ep.epoch_id
            );
            let _ = writeln!(out, "virtax_vm_tx_bytes_total{{{labels}}} {}", ep.counters.tx_bytes);
            let _ = writeln!(out, "virtax_vm_rx_bytes_total{{{labels}}} {}", ep.counters.rx_bytes);
            let _ = writeln!(out, "virtax_vm_vcpu_ns_total{{{labels}}} {}", ep.counters.vcpu_ns);
            let _ = writeln!(out, "virtax_vm_egress_flows_total{{{labels}}} {}", ep.counters.egress_flows);
            let _ = writeln!(out, "virtax_vm_egress_anomalies_total{{{labels}}} {}", ep.counters.egress_anomalies);
        }
    }
    out
}

/// Render a human-readable lineage billing tree for CLI / demo output.
pub fn render_billing_tree(ledger: &LineageLedger) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "VIRTAX-METER LINEAGE BILLING REPORT");
    let _ = writeln!(out, "======================================================================");
    for (id, epochs, totals) in ledger.all_machines() {
        let lineage = match (&id.parent_machine_id, &id.source_point_id) {
            (Some(p), Some(pt)) => format!(" [forked from {p} via {pt}]"),
            (None, Some(pt)) => format!(" [from point {pt}]"),
            _ => String::from(" [root]"),
        };
        let _ = writeln!(
            out,
            "{} ({}) tenant={} tap={}{}",
            id.machine_id, id.name, id.tenant, id.tap_name, lineage
        );
        for ep in epochs {
            let state = match ep.seal_reason {
                Some(r) => format!("SEALED({r:?})"),
                None => String::from("ACTIVE"),
            };
            let _ = writeln!(
                out,
                "  ├─ Epoch {} [{:?} | {}] tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={}",
                ep.epoch_id,
                ep.trigger,
                state,
                ep.counters.tx_bytes,
                ep.counters.rx_bytes,
                ep.counters.vcpu_ns as f64 / 1_000_000.0,
                ep.counters.egress_flows,
                ep.counters.egress_anomalies,
            );
        }
        let _ = writeln!(
            out,
            "  └─ TOTAL: tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={}",
            totals.tx_bytes,
            totals.rx_bytes,
            totals.vcpu_ns as f64 / 1_000_000.0,
            totals.egress_flows,
            totals.egress_anomalies,
        );
    }
    let grand = ledger.cluster_totals();
    let _ = writeln!(out, "----------------------------------------------------------------------");
    let _ = writeln!(
        out,
        "CLUSTER TOTAL (zero double-count): tx={}B rx={}B vcpu={:.2}ms flows={} anomalies={}",
        grand.tx_bytes,
        grand.rx_bytes,
        grand.vcpu_ns as f64 / 1_000_000.0,
        grand.egress_flows,
        grand.egress_anomalies,
    );
    out
}
