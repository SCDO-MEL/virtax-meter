use crate::model::{
    AuditHead, BpfProgStat, FleetAuditVerifyReport, FleetBillingSummary, FleetCounters,
    FleetDesiredPolicy, IngestResponse, LineageFamilyBill, LineageMember, LineageNodeContribution,
    MachineBill, NodeAuditVerifyResult, NodeStatus, NodeSummary, TenantBill, WorkerIngestPayload,
    WorkerVmSnapshot,
};
use meter_core::model::RateLimit;
use std::collections::{BTreeMap, BTreeSet};

const STALE_AFTER_MS: u64 = 10_000;
const OFFLINE_AFTER_MS: u64 = 30_000;

#[derive(Clone, Debug)]
pub struct WorkerRecord {
    pub node_id: String,
    pub agent_url: String,
    pub kernel_version: String,
    pub uptime_s: u64,
    pub policy_epoch: u64,
    pub last_seen_ms: u64,
    pub vms: BTreeMap<String, WorkerVmSnapshot>,
    pub bpf_prog_stats: Vec<BpfProgStat>,
    pub audit_head: AuditHead,
    pub max_audit_seq: u64,
    pub audit_checkpoints: BTreeMap<u64, String>,
    pub audit_anomaly: Option<String>,
}

impl WorkerRecord {
    pub fn status(&self, now_ms: u64) -> NodeStatus {
        let age = now_ms.saturating_sub(self.last_seen_ms);
        if age >= OFFLINE_AFTER_MS {
            NodeStatus::Offline
        } else if age >= STALE_AFTER_MS {
            NodeStatus::Stale
        } else {
            NodeStatus::Online
        }
    }
}

/// Multi-node fleet state machine: ingests worker telemetry, reconciles cross-node
/// Point-fork lineage & migration billing, manages federated policy epochs, and
/// tracks monotonic SHA-256 audit checkpoints per worker.
#[derive(Clone, Debug, Default)]
pub struct FleetAggregator {
    nodes: BTreeMap<String, WorkerRecord>,
    /// Cluster-wide map of point_id -> source parent machine_id.
    point_parents: BTreeMap<String, String>,
    /// Authoritative fleet policy state.
    desired_policy: FleetDesiredPolicy,
}

impl FleetAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn policy(&self) -> &FleetDesiredPolicy {
        &self.desired_policy
    }

    pub fn policy_epoch(&self) -> u64 {
        self.desired_policy.policy_epoch
    }

    pub fn online_worker_targets(&self, now_ms: u64) -> Vec<(String, String)> {
        self.nodes
            .values()
            .filter(|n| n.status(now_ms) != NodeStatus::Offline && !n.agent_url.is_empty())
            .map(|n| (n.node_id.clone(), n.agent_url.clone()))
            .collect()
    }

    pub fn all_worker_targets(&self) -> Vec<(String, String)> {
        self.nodes
            .values()
            .map(|n| (n.node_id.clone(), n.agent_url.clone()))
            .collect()
    }

    /// Ingest a heartbeat & telemetry snapshot from a worker agent.
    /// Returns desired_policy whenever the worker's policy_epoch lags the Hub's.
    pub fn ingest(&mut self, payload: WorkerIngestPayload, now_ms: u64) -> IngestResponse {
        for (pt, parent) in &payload.points {
            if !pt.is_empty() && !parent.is_empty() {
                self.point_parents.insert(pt.clone(), parent.clone());
            }
        }

        let mut vm_map = BTreeMap::new();
        for vm in payload.vms {
            if let (Some(pt), Some(parent)) = (&vm.parent_point_id, &vm.parent_machine_id) {
                if !pt.is_empty() && !parent.is_empty() {
                    self.point_parents.insert(pt.clone(), parent.clone());
                }
            }
            vm_map.insert(vm.machine_id.clone(), vm);
        }

        let rec = self
            .nodes
            .entry(payload.node_id.clone())
            .or_insert_with(|| WorkerRecord {
                node_id: payload.node_id.clone(),
                agent_url: payload.agent_url.clone(),
                kernel_version: payload.kernel_version.clone(),
                uptime_s: payload.uptime_s,
                policy_epoch: payload.policy_epoch,
                last_seen_ms: now_ms,
                vms: BTreeMap::new(),
                bpf_prog_stats: Vec::new(),
                audit_head: AuditHead::default(),
                max_audit_seq: 0,
                audit_checkpoints: BTreeMap::new(),
                audit_anomaly: None,
            });

        rec.agent_url = payload.agent_url;
        if !payload.kernel_version.is_empty() {
            rec.kernel_version = payload.kernel_version;
        }
        rec.uptime_s = payload.uptime_s;
        rec.policy_epoch = payload.policy_epoch;
        rec.last_seen_ms = now_ms;
        rec.vms = vm_map;
        rec.bpf_prog_stats = payload.bpf_prog_stats;

        // Track monotonic SHA-256 audit chain checkpoints to detect truncation/rollback.
        let head = payload.audit_head;
        if head.seq < rec.max_audit_seq {
            rec.audit_anomaly = Some(format!(
                "audit rollback detected: reported seq {} < hub checkpoint max_seq {}",
                head.seq, rec.max_audit_seq
            ));
        } else if let Some(prev_hash) = rec.audit_checkpoints.get(&head.seq) {
            if !head.chain_hash.is_empty() && prev_hash != &head.chain_hash {
                rec.audit_anomaly = Some(format!(
                    "audit hash divergence at seq {}: reported {} != checkpoint {}",
                    head.seq,
                    short_hash(&head.chain_hash),
                    short_hash(prev_hash)
                ));
            }
        }
        if head.seq >= rec.max_audit_seq {
            rec.max_audit_seq = head.seq;
            if !head.chain_hash.is_empty() {
                rec.audit_checkpoints
                    .insert(head.seq, head.chain_hash.clone());
                // Keep checkpoint history bounded while retaining the latest 1024 entries.
                while rec.audit_checkpoints.len() > 1024 {
                    if let Some((&oldest_key, _)) = rec.audit_checkpoints.iter().next() {
                        rec.audit_checkpoints.remove(&oldest_key);
                    } else {
                        break;
                    }
                }
            }
        }
        rec.audit_head = head;

        let desired_policy = if payload.policy_epoch < self.desired_policy.policy_epoch {
            Some(self.desired_policy.clone())
        } else {
            None
        };

        IngestResponse {
            ok: true,
            policy_epoch: self.desired_policy.policy_epoch,
            desired_policy,
        }
    }

    /// Mark a worker's policy_epoch as synced after an immediate push ACK succeeds.
    pub fn mark_node_policy_epoch(&mut self, node_id: &str, epoch: u64) {
        if let Some(n) = self.nodes.get_mut(node_id) {
            if epoch > n.policy_epoch {
                n.policy_epoch = epoch;
            }
        }
    }

    pub fn add_block_rule(
        &mut self,
        cidr: Option<String>,
        port: Option<u16>,
        mode: Option<String>,
    ) -> FleetDesiredPolicy {
        if let Some(c) = cidr {
            let trimmed = c.trim().to_owned();
            if !trimmed.is_empty() && !self.desired_policy.blocked_cidrs.contains(&trimmed) {
                self.desired_policy.blocked_cidrs.push(trimmed);
            }
        }
        if let Some(p) = port {
            if p > 0 && !self.desired_policy.blocked_ports.contains(&p) {
                self.desired_policy.blocked_ports.push(p);
                self.desired_policy.blocked_ports.sort_unstable();
            }
        }
        if let Some(m) = mode {
            let m_low = m.trim().to_ascii_lowercase();
            if m_low == "enforce" || m_low == "audit" {
                self.desired_policy.default_mode = m_low;
            }
        }
        self.desired_policy.policy_epoch += 1;
        self.desired_policy.clone()
    }

    pub fn remove_block_rule(
        &mut self,
        cidr: Option<String>,
        port: Option<u16>,
    ) -> FleetDesiredPolicy {
        if let Some(c) = cidr {
            let trimmed = c.trim();
            self.desired_policy
                .blocked_cidrs
                .retain(|x| x != trimmed && x.split('/').next() != Some(trimmed));
        }
        if let Some(p) = port {
            self.desired_policy.blocked_ports.retain(|&x| x != p);
        }
        self.desired_policy.policy_epoch += 1;
        self.desired_policy.clone()
    }

    pub fn set_rate_limit(
        &mut self,
        machine_id: String,
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
    ) -> FleetDesiredPolicy {
        let key = if machine_id.trim().is_empty() {
            "*".to_owned()
        } else {
            machine_id.trim().to_owned()
        };
        let rl = RateLimit::new(rate_bytes_per_sec, burst_bytes);
        if rl.is_limited() {
            self.desired_policy.rate_limits.insert(key, rl);
        } else {
            self.desired_policy.rate_limits.remove(&key);
        }
        self.desired_policy.policy_epoch += 1;
        self.desired_policy.clone()
    }

    pub fn remove_rate_limit(&mut self, machine_id: String) -> FleetDesiredPolicy {
        let key = if machine_id.trim().is_empty() {
            "*".to_owned()
        } else {
            machine_id.trim().to_owned()
        };
        self.desired_policy.rate_limits.remove(&key);
        self.desired_policy.policy_epoch += 1;
        self.desired_policy.clone()
    }

    pub fn nodes(&self, now_ms: u64) -> Vec<NodeSummary> {
        self.nodes
            .values()
            .map(|n| {
                let mut total_vcpu_ns = 0u64;
                let mut total_rx_bytes = 0u64;
                let mut total_tx_bytes = 0u64;
                let mut total_dropped_pkts = 0u64;
                let mut total_throttled_pkts = 0u64;
                let mut active_vm_count = 0usize;
                for vm in n.vms.values() {
                    if vm.active {
                        active_vm_count += 1;
                    }
                    total_vcpu_ns = total_vcpu_ns.saturating_add(vm.vcpu_ns);
                    total_rx_bytes = total_rx_bytes.saturating_add(vm.rx_bytes);
                    total_tx_bytes = total_tx_bytes.saturating_add(vm.tx_bytes);
                    total_dropped_pkts = total_dropped_pkts.saturating_add(vm.dropped_pkts);
                    total_throttled_pkts = total_throttled_pkts.saturating_add(vm.throttled_pkts);
                }
                NodeSummary {
                    node_id: n.node_id.clone(),
                    agent_url: n.agent_url.clone(),
                    kernel_version: n.kernel_version.clone(),
                    uptime_s: n.uptime_s,
                    status: n.status(now_ms),
                    last_seen_age_ms: now_ms.saturating_sub(n.last_seen_ms),
                    active_vm_count,
                    total_vm_count: n.vms.len(),
                    total_vcpu_ns,
                    total_rx_bytes,
                    total_tx_bytes,
                    total_dropped_pkts,
                    total_throttled_pkts,
                    policy_epoch: n.policy_epoch,
                    policy_synced: n.policy_epoch >= self.desired_policy.policy_epoch,
                    bpf_prog_stats: n.bpf_prog_stats.clone(),
                    audit_head: n.audit_head.clone(),
                    audit_anomaly: n.audit_anomaly.clone(),
                }
            })
            .collect()
    }

    /// Resolve parent_machine_id and fleet-wide lineage_root for every machine across all nodes.
    fn resolve_ancestry(&self) -> (BTreeMap<String, Option<String>>, BTreeMap<String, String>) {
        let mut parent_of: BTreeMap<String, Option<String>> = BTreeMap::new();
        let mut reported_root: BTreeMap<String, String> = BTreeMap::new();

        for node in self.nodes.values() {
            for vm in node.vms.values() {
                let resolved_parent = vm.parent_machine_id.clone().or_else(|| {
                    vm.parent_point_id
                        .as_deref()
                        .and_then(|pt| self.point_parents.get(pt).cloned())
                });
                let entry = parent_of.entry(vm.machine_id.clone()).or_insert(None);
                if entry.is_none() && resolved_parent.is_some() {
                    *entry = resolved_parent;
                }
                if !vm.lineage_root.is_empty() && vm.lineage_root != vm.machine_id {
                    reported_root.insert(vm.machine_id.clone(), vm.lineage_root.clone());
                }
            }
        }

        let mut root_of: BTreeMap<String, String> = BTreeMap::new();
        for mid in parent_of.keys() {
            let mut cur = mid.clone();
            let mut seen = BTreeSet::new();
            seen.insert(cur.clone());
            while let Some(Some(p)) = parent_of.get(&cur) {
                if !seen.insert(p.clone()) {
                    break;
                }
                cur = p.clone();
            }
            if cur == *mid {
                if let Some(rr) = reported_root.get(mid) {
                    cur = rr.clone();
                }
            }
            root_of.insert(mid.clone(), cur);
        }

        (parent_of, root_of)
    }

    pub fn billing_summary(&self, now_ms: u64) -> FleetBillingSummary {
        let (parent_of, root_of) = self.resolve_ancestry();

        // 1. Aggregate per machine_id across all nodes where it ran (zero double-counting).
        struct MachineAccum {
            name: String,
            tenant: String,
            lineage_root: String,
            parent_machine_id: Option<String>,
            parent_point_id: Option<String>,
            nodes_seen: BTreeSet<String>,
            active: bool,
            totals: FleetCounters,
        }

        let mut machines: BTreeMap<String, MachineAccum> = BTreeMap::new();
        // Track per-(lineage_root, node_id) contributions for structured lineage view.
        let mut lineage_node_contrib: BTreeMap<(String, String), (BTreeSet<String>, FleetCounters)> =
            BTreeMap::new();

        for (node_id, node) in &self.nodes {
            for vm in node.vms.values() {
                let lroot = root_of
                    .get(&vm.machine_id)
                    .cloned()
                    .unwrap_or_else(|| vm.machine_id.clone());
                let pmid = parent_of
                    .get(&vm.machine_id)
                    .cloned()
                    .flatten()
                    .or_else(|| vm.parent_machine_id.clone());

                let acc = machines
                    .entry(vm.machine_id.clone())
                    .or_insert_with(|| MachineAccum {
                        name: vm.name.clone(),
                        tenant: vm.tenant.clone(),
                        lineage_root: lroot.clone(),
                        parent_machine_id: pmid.clone(),
                        parent_point_id: vm.parent_point_id.clone(),
                        nodes_seen: BTreeSet::new(),
                        active: false,
                        totals: FleetCounters::default(),
                    });
                if acc.name.is_empty() && !vm.name.is_empty() {
                    acc.name = vm.name.clone();
                }
                if acc.parent_machine_id.is_none() && pmid.is_some() {
                    acc.parent_machine_id = pmid;
                }
                if acc.parent_point_id.is_none() && vm.parent_point_id.is_some() {
                    acc.parent_point_id = vm.parent_point_id.clone();
                }
                acc.nodes_seen.insert(node_id.clone());
                acc.active |= vm.active;
                acc.totals.add_vm(vm);

                let (mset, ctrs) = lineage_node_contrib
                    .entry((lroot, node_id.clone()))
                    .or_insert_with(|| (BTreeSet::new(), FleetCounters::default()));
                mset.insert(vm.machine_id.clone());
                ctrs.add_vm(vm);
            }
        }

        let by_machine: Vec<MachineBill> = machines
            .iter()
            .map(|(mid, acc)| MachineBill {
                machine_id: mid.clone(),
                name: acc.name.clone(),
                tenant: acc.tenant.clone(),
                lineage_root: acc.lineage_root.clone(),
                parent_machine_id: acc.parent_machine_id.clone(),
                parent_point_id: acc.parent_point_id.clone(),
                nodes_seen: acc.nodes_seen.iter().cloned().collect(),
                active: acc.active,
                totals: acc.totals,
            })
            .collect();

        // 2. Aggregate by lineage_root (merging parent on worker-0 + fork on worker-1).
        let mut families: BTreeMap<String, Vec<&MachineBill>> = BTreeMap::new();
        for mb in &by_machine {
            families
                .entry(mb.lineage_root.clone())
                .or_default()
                .push(mb);
        }

        let by_lineage: Vec<LineageFamilyBill> = families
            .into_iter()
            .map(|(lroot, members_ref)| {
                let mut nodes_seen = BTreeSet::new();
                let mut totals = FleetCounters::default();
                let mut root_name = lroot.clone();
                let mut tenant = "default".to_owned();
                let mut members = Vec::with_capacity(members_ref.len());

                for mb in &members_ref {
                    if mb.machine_id == lroot {
                        root_name = mb.name.clone();
                        tenant = mb.tenant.clone();
                    } else if tenant == "default" && !mb.tenant.is_empty() {
                        tenant = mb.tenant.clone();
                    }
                    for n in &mb.nodes_seen {
                        nodes_seen.insert(n.clone());
                    }
                    totals.add_assign(&mb.totals);
                    members.push(LineageMember {
                        machine_id: mb.machine_id.clone(),
                        name: mb.name.clone(),
                        parent_machine_id: mb.parent_machine_id.clone(),
                        parent_point_id: mb.parent_point_id.clone(),
                        nodes_seen: mb.nodes_seen.clone(),
                        active: mb.active,
                        totals: mb.totals,
                    });
                }

                let by_node: Vec<LineageNodeContribution> = nodes_seen
                    .iter()
                    .filter_map(|nid| {
                        let (mset, ctrs) =
                            lineage_node_contrib.get(&(lroot.clone(), nid.clone()))?;
                        Some(LineageNodeContribution {
                            node_id: nid.clone(),
                            machine_ids: mset.iter().cloned().collect(),
                            totals: *ctrs,
                        })
                    })
                    .collect();

                LineageFamilyBill {
                    lineage_root: lroot,
                    root_name,
                    tenant,
                    nodes_seen: nodes_seen.into_iter().collect(),
                    member_count: members.len(),
                    members,
                    by_node,
                    totals,
                }
            })
            .collect();

        // 3. Aggregate by tenant and fleet totals.
        struct TenantAccum {
            machine_count: usize,
            lineages: BTreeSet<String>,
            nodes_seen: BTreeSet<String>,
            totals: FleetCounters,
        }
        let mut tenants: BTreeMap<String, TenantAccum> = BTreeMap::new();
        let mut fleet_totals = FleetCounters::default();

        for mb in &by_machine {
            fleet_totals.add_assign(&mb.totals);
            let t = tenants
                .entry(mb.tenant.clone())
                .or_insert_with(|| TenantAccum {
                    machine_count: 0,
                    lineages: BTreeSet::new(),
                    nodes_seen: BTreeSet::new(),
                    totals: FleetCounters::default(),
                });
            t.machine_count += 1;
            t.lineages.insert(mb.lineage_root.clone());
            for n in &mb.nodes_seen {
                t.nodes_seen.insert(n.clone());
            }
            t.totals.add_assign(&mb.totals);
        }

        let by_tenant: Vec<TenantBill> = tenants
            .into_iter()
            .map(|(tenant, acc)| TenantBill {
                tenant,
                machine_count: acc.machine_count,
                lineage_count: acc.lineages.len(),
                nodes_seen: acc.nodes_seen.into_iter().collect(),
                totals: acc.totals,
            })
            .collect();

        let online_nodes = self
            .nodes
            .values()
            .filter(|n| n.status(now_ms) == NodeStatus::Online)
            .count();

        FleetBillingSummary {
            ts_ms: now_ms,
            node_count: self.nodes.len(),
            online_nodes,
            machine_count: by_machine.len(),
            lineage_count: by_lineage.len(),
            totals: fleet_totals,
            by_tenant,
            by_machine,
            by_lineage,
        }
    }

    pub fn lineage_tree(&self, now_ms: u64) -> Vec<LineageFamilyBill> {
        self.billing_summary(now_ms).by_lineage
    }

    /// Evaluate a worker's GET /audit/verify response against the Hub's monotonic
    /// checkpoint history to catch both on-disk tampering AND silent truncation/rollback.
    pub fn evaluate_node_audit(
        &self,
        node_id: &str,
        worker_resp: Result<(bool, u64, String, Option<String>), String>,
    ) -> NodeAuditVerifyResult {
        let Some(rec) = self.nodes.get(node_id) else {
            return NodeAuditVerifyResult {
                node_id: node_id.to_owned(),
                agent_url: String::new(),
                ok: false,
                records: 0,
                head: String::new(),
                hub_max_seq: 0,
                rollback_detected: false,
                tamper_detected: false,
                error: Some(format!("unknown node: {node_id}")),
            };
        };

        let mut rollback_detected = rec
            .audit_anomaly
            .as_deref()
            .map(|s| s.contains("rollback"))
            .unwrap_or(false);
        let mut tamper_detected = rec
            .audit_anomaly
            .as_deref()
            .map(|s| s.contains("divergence"))
            .unwrap_or(false);

        match worker_resp {
            Ok((worker_ok, records, head, worker_err)) => {
                let mut err = worker_err;
                if !worker_ok {
                    tamper_detected = true;
                }
                if records < rec.max_audit_seq {
                    rollback_detected = true;
                    err = Some(format!(
                        "silent truncation/rollback: worker reports {} records < hub checkpoint max_seq {}",
                        records, rec.max_audit_seq
                    ));
                } else if let Some(expected_hash) = rec.audit_checkpoints.get(&records) {
                    if !head.is_empty() && expected_hash != &head {
                        tamper_detected = true;
                        err = Some(format!(
                            "checkpoint mismatch at seq {}: worker head {} != hub checkpoint {}",
                            records,
                            short_hash(&head),
                            short_hash(expected_hash)
                        ));
                    }
                }
                if err.is_none() && rec.audit_anomaly.is_some() {
                    err = rec.audit_anomaly.clone();
                }
                let ok = worker_ok && !rollback_detected && !tamper_detected && err.is_none();
                NodeAuditVerifyResult {
                    node_id: rec.node_id.clone(),
                    agent_url: rec.agent_url.clone(),
                    ok,
                    records,
                    head,
                    hub_max_seq: rec.max_audit_seq,
                    rollback_detected,
                    tamper_detected,
                    error: err,
                }
            }
            Err(e) => NodeAuditVerifyResult {
                node_id: rec.node_id.clone(),
                agent_url: rec.agent_url.clone(),
                ok: false,
                records: rec.audit_head.seq,
                head: rec.audit_head.chain_hash.clone(),
                hub_max_seq: rec.max_audit_seq,
                rollback_detected,
                tamper_detected,
                error: Some(e),
            },
        }
    }

    pub fn build_audit_report(
        &self,
        now_ms: u64,
        results: Vec<NodeAuditVerifyResult>,
    ) -> FleetAuditVerifyReport {
        let nodes_checked = results.len();
        let nodes_passed = results.iter().filter(|r| r.ok).count();
        let nodes_failed = nodes_checked - nodes_passed;
        FleetAuditVerifyReport {
            ok: nodes_failed == 0,
            ts_ms: now_ms,
            nodes_checked,
            nodes_passed,
            nodes_failed,
            results,
        }
    }

    pub fn render_fleet_prometheus(&self, now_ms: u64) -> String {
        let (_parent_of, root_of) = self.resolve_ancestry();
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP virtax_fleet_node_online Worker node online status (1=online, 0=stale/offline).\n");
        out.push_str("# TYPE virtax_fleet_node_online gauge\n");
        for node in self.nodes.values() {
            let up = if node.status(now_ms) == NodeStatus::Online { 1 } else { 0 };
            out.push_str(&format!(
                "virtax_fleet_node_online{{node_id=\"{}\"}} {up}\n",
                esc(&node.node_id)
            ));
        }

        out.push_str("# HELP virtax_fleet_vm_vcpu_ns_total Per-microVM KVM vCPU runtime nanoseconds across fleet.\n");
        out.push_str("# TYPE virtax_fleet_vm_vcpu_ns_total counter\n");
        out.push_str("# HELP virtax_fleet_vm_tx_bytes_total Per-microVM TX bytes across fleet.\n");
        out.push_str("# TYPE virtax_fleet_vm_tx_bytes_total counter\n");
        out.push_str("# HELP virtax_fleet_vm_rx_bytes_total Per-microVM RX bytes across fleet.\n");
        out.push_str("# TYPE virtax_fleet_vm_rx_bytes_total counter\n");
        out.push_str("# HELP virtax_fleet_vm_dropped_pkts_total Per-microVM kernel TCX_DROP policy packets.\n");
        out.push_str("# TYPE virtax_fleet_vm_dropped_pkts_total counter\n");
        out.push_str("# HELP virtax_fleet_vm_throttled_pkts_total Per-microVM kernel token-bucket throttled packets.\n");
        out.push_str("# TYPE virtax_fleet_vm_throttled_pkts_total counter\n");

        for (node_id, node) in &self.nodes {
            for vm in node.vms.values() {
                let lroot = root_of
                    .get(&vm.machine_id)
                    .cloned()
                    .unwrap_or_else(|| vm.machine_id.clone());
                let labels = format!(
                    "node_id=\"{}\",machine_id=\"{}\",lineage_root=\"{}\",tenant=\"{}\"",
                    esc(node_id),
                    esc(&vm.machine_id),
                    esc(&lroot),
                    esc(&vm.tenant),
                );
                out.push_str(&format!("virtax_fleet_vm_vcpu_ns_total{{{labels}}} {}\n", vm.vcpu_ns));
                out.push_str(&format!("virtax_fleet_vm_tx_bytes_total{{{labels}}} {}\n", vm.tx_bytes));
                out.push_str(&format!("virtax_fleet_vm_rx_bytes_total{{{labels}}} {}\n", vm.rx_bytes));
                out.push_str(&format!("virtax_fleet_vm_dropped_pkts_total{{{labels}}} {}\n", vm.dropped_pkts));
                out.push_str(&format!("virtax_fleet_vm_throttled_pkts_total{{{labels}}} {}\n", vm.throttled_pkts));
            }
        }
        out
    }
}

fn short_hash(h: &str) -> &str {
    if h.len() > 16 { &h[..16] } else { h }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vm(
        id: &str,
        name: &str,
        tenant: &str,
        parent: Option<&str>,
        point: Option<&str>,
        vcpu_ns: u64,
        tx: u64,
        drops: u64,
        throttled: u64,
    ) -> WorkerVmSnapshot {
        WorkerVmSnapshot {
            machine_id: id.to_owned(),
            name: name.to_owned(),
            tenant: tenant.to_owned(),
            network: "meter-net".to_owned(),
            lineage_root: id.to_owned(),
            parent_machine_id: parent.map(str::to_owned),
            parent_point_id: point.map(str::to_owned),
            vcpu_ns,
            kvm_entry_count: 100,
            kvm_exit_count: 100,
            kvm_exit_reasons: vec![],
            rx_bytes: tx / 2,
            tx_bytes: tx,
            rx_packets: 10,
            tx_packets: 20,
            dropped_bytes: drops * 64,
            dropped_pkts: drops,
            throttled_bytes: throttled * 100,
            throttled_pkts: throttled,
            egress_flows: 5,
            egress_anomalies: 0,
            mode: "enforce".to_owned(),
            rate_limit: RateLimit::default(),
            active: true,
        }
    }

    #[test]
    fn cross_node_point_fork_lineage_merges_without_double_counting() {
        let mut agg = FleetAggregator::new();

        // worker-0 runs parent VM mch_root and captures pt_snap1
        let mut pts = BTreeMap::new();
        pts.insert("pt_snap1".to_owned(), "mch_root".to_owned());
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.10:9464".to_owned(),
                kernel_version: "7.0.0".to_owned(),
                uptime_s: 120,
                policy_epoch: 0,
                vms: vec![sample_vm("mch_root", "parent-vm", "acme", None, None, 1_000_000, 4096, 2, 1)],
                points: pts,
                bpf_prog_stats: vec![],
                audit_head: AuditHead { seq: 5, chain_hash: "aaaa1111".to_owned() },
            },
            1_000,
        );

        // worker-1 boots forked child mch_child from pt_snap1 (does not even know parent_machine_id locally!)
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.11:9464".to_owned(),
                kernel_version: "7.0.0".to_owned(),
                uptime_s: 90,
                policy_epoch: 0,
                vms: vec![sample_vm(
                    "mch_child",
                    "fork-vm",
                    "acme",
                    None,
                    Some("pt_snap1"),
                    2_500_000,
                    8192,
                    3,
                    4,
                )],
                points: BTreeMap::new(),
                bpf_prog_stats: vec![],
                audit_head: AuditHead { seq: 3, chain_hash: "bbbb2222".to_owned() },
            },
            1_100,
        );

        let bill = agg.billing_summary(1_200);
        assert_eq!(bill.node_count, 2);
        assert_eq!(bill.online_nodes, 2);
        assert_eq!(bill.machine_count, 2);
        assert_eq!(bill.lineage_count, 1);

        let fam = &bill.by_lineage[0];
        assert_eq!(fam.lineage_root, "mch_root");
        assert_eq!(fam.nodes_seen, vec!["worker-0", "worker-1"]);
        assert_eq!(fam.member_count, 2);
        assert_eq!(fam.totals.vcpu_ns, 3_500_000);
        assert_eq!(fam.totals.tx_bytes, 12_288);
        assert_eq!(fam.totals.dropped_pkts, 5);
        assert_eq!(fam.totals.throttled_pkts, 5);
        assert_eq!(fam.by_node.len(), 2);

        // Verify Prometheus metrics include both nodes under same lineage_root
        let prom = agg.render_fleet_prometheus(1_200);
        assert!(prom.contains("node_id=\"worker-0\",machine_id=\"mch_root\",lineage_root=\"mch_root\""));
        assert!(prom.contains("node_id=\"worker-1\",machine_id=\"mch_child\",lineage_root=\"mch_root\""));
    }

    #[test]
    fn migrated_machine_tracks_nodes_seen_and_sums_disjoint_node_counters() {
        let mut agg = FleetAggregator::new();
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.10:9464".to_owned(),
                vms: vec![{
                    let mut v = sample_vm("mch_mig", "migrated-vm", "beta", None, None, 1_000, 500, 1, 0);
                    v.active = false;
                    v
                }],
                ..Default::default()
            },
            1_000,
        );
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.11:9464".to_owned(),
                vms: vec![sample_vm("mch_mig", "migrated-vm", "beta", None, None, 2_000, 700, 2, 3)],
                ..Default::default()
            },
            1_500,
        );

        let bill = agg.billing_summary(2_000);
        assert_eq!(bill.machine_count, 1);
        assert_eq!(bill.by_machine[0].nodes_seen, vec!["worker-0", "worker-1"]);
        assert_eq!(bill.by_machine[0].totals.vcpu_ns, 3_000);
        assert_eq!(bill.by_machine[0].totals.tx_bytes, 1_200);
        assert_eq!(bill.by_machine[0].totals.dropped_pkts, 3);
        assert_eq!(bill.by_machine[0].totals.throttled_pkts, 3);
    }

    #[test]
    fn federated_policy_epoch_auto_reconciles_reconnecting_worker() {
        let mut agg = FleetAggregator::new();
        agg.add_block_rule(Some("1.1.1.1/32".to_owned()), Some(4444), Some("enforce".to_owned()));
        agg.set_rate_limit("*".to_owned(), 64_000, 16_000);
        assert_eq!(agg.policy_epoch(), 2);

        // Worker connects with policy_epoch=0 -> Hub returns desired_policy for immediate apply
        let resp = agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.11:9464".to_owned(),
                policy_epoch: 0,
                ..Default::default()
            },
            1_000,
        );
        assert_eq!(resp.policy_epoch, 2);
        let dp = resp.desired_policy.expect("lagging worker must receive desired_policy");
        assert_eq!(dp.default_mode, "enforce");
        assert_eq!(dp.blocked_cidrs, vec!["1.1.1.1/32"]);
        assert_eq!(dp.blocked_ports, vec![4444]);
        assert!(dp.rate_limits.contains_key("*"));

        // Next heartbeat with policy_epoch=2 -> no redundant desired_policy payload
        let resp2 = agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.11:9464".to_owned(),
                policy_epoch: 2,
                ..Default::default()
            },
            2_000,
        );
        assert!(resp2.desired_policy.is_none());
    }

    #[test]
    fn cross_node_audit_verify_catches_tampering_and_silent_rollback() {
        let mut agg = FleetAggregator::new();
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.10:9464".to_owned(),
                audit_head: AuditHead { seq: 10, chain_hash: "hash_seq_10".to_owned() },
                ..Default::default()
            },
            1_000,
        );

        // 1. Clean verify passes
        let ok = agg.evaluate_node_audit("worker-0", Ok((true, 10, "hash_seq_10".to_owned(), None)));
        assert!(ok.ok);
        assert!(!ok.rollback_detected);
        assert!(!ok.tamper_detected);

        // 2. Silent log truncation (worker reports only 4 records when Hub saw seq 10)
        let trunc = agg.evaluate_node_audit("worker-0", Ok((true, 4, "hash_seq_4".to_owned(), None)));
        assert!(!trunc.ok);
        assert!(trunc.rollback_detected);

        // 3. On-disk byte tamper caught by worker /audit/verify
        let tamper = agg.evaluate_node_audit(
            "worker-0",
            Ok((false, 10, String::new(), Some("hash mismatch at line 5".to_owned()))),
        );
        assert!(!tamper.ok);
        assert!(tamper.tamper_detected);
    }

    #[test]
    fn node_status_transitions_online_stale_offline() {
        let mut agg = FleetAggregator::new();
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.10:9464".to_owned(),
                ..Default::default()
            },
            10_000,
        );
        assert_eq!(agg.nodes(12_000)[0].status, NodeStatus::Online);
        assert_eq!(agg.nodes(25_000)[0].status, NodeStatus::Stale);
        assert_eq!(agg.nodes(45_000)[0].status, NodeStatus::Offline);
    }
}
