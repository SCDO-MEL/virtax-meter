use crate::model::{
    AuditHead, BpfProgStat, FleetAuditVerifyReport, FleetBillingSummary, FleetCounters,
    FleetDesiredPolicy, FleetFlowEvent, IngestResponse, LineageFamilyBill, LineageMember,
    LineageNodeContribution, LineageQuotaRequest, LineageQuotaStatus, MachineBill,
    NodeAuditVerifyResult, NodeStatus, NodeSummary, PricingConfig, QuotaAction, QuotaBreachEvent,
    TenantBill, WorkerIngestPayload, WorkerVmSnapshot,
};
use meter_common::sha256::{AUDIT_GENESIS_HASH, seal_audit_record};
use meter_core::model::RateLimit;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const STALE_AFTER_MS: u64 = 10_000;
const OFFLINE_AFTER_MS: u64 = 30_000;
const MAX_FLEET_FLOWS: usize = 500;
const MAX_HUB_AUDIT_RECORDS: usize = 500;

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

#[derive(Clone, Debug)]
struct QuotaRule {
    lineage_root: String,
    max_egress_bytes: Option<u64>,
    max_cost_usd: Option<f64>,
    action: QuotaAction,
    throttle_bps: Option<u64>,
    breached: bool,
    breached_at_ms: Option<u64>,
    breach_reason: Option<String>,
    enforced_policy_epoch: Option<u64>,
}

/// Multi-node fleet state machine: ingests worker telemetry & RingBuffer flows,
/// reconciles cross-node Point-fork lineage & unified USD billing, evaluates
/// autonomous cross-host lineage quotas (anti-evasion), manages federated policy
/// epochs, and tracks monotonic SHA-256 audit checkpoints.
#[derive(Clone, Debug)]
pub struct FleetAggregator {
    nodes: BTreeMap<String, WorkerRecord>,
    /// Cluster-wide map of point_id -> source parent machine_id.
    point_parents: BTreeMap<String, String>,
    /// Authoritative fleet policy state.
    desired_policy: FleetDesiredPolicy,
    /// Configurable USD unit pricing.
    pricing: PricingConfig,
    /// Bounded fleet-wide kernel RingBuffer flow & security event feed.
    flows: VecDeque<FleetFlowEvent>,
    /// Active cross-host lineage quotas keyed by lineage_root.
    quotas: BTreeMap<String, QuotaRule>,
    /// Hub's own SHA-256 hash-chained audit trail for autonomous quota enforcements.
    hub_audit_next_seq: u64,
    hub_audit_head: String,
    hub_audit_log: VecDeque<Value>,
}

impl Default for FleetAggregator {
    fn default() -> Self {
        Self::with_pricing(PricingConfig::default())
    }
}

impl FleetAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_pricing(pricing: PricingConfig) -> Self {
        Self {
            nodes: BTreeMap::new(),
            point_parents: BTreeMap::new(),
            desired_policy: FleetDesiredPolicy::default(),
            pricing,
            flows: VecDeque::with_capacity(MAX_FLEET_FLOWS),
            quotas: BTreeMap::new(),
            hub_audit_next_seq: 1,
            hub_audit_head: AUDIT_GENESIS_HASH.to_owned(),
            hub_audit_log: VecDeque::with_capacity(MAX_HUB_AUDIT_RECORDS),
        }
    }

    pub fn pricing(&self) -> PricingConfig {
        self.pricing
    }

    pub fn policy(&self) -> &FleetDesiredPolicy {
        &self.desired_policy
    }

    pub fn policy_epoch(&self) -> u64 {
        self.desired_policy.policy_epoch
    }

    pub fn hub_audit_head(&self) -> AuditHead {
        AuditHead {
            seq: self.hub_audit_next_seq.saturating_sub(1),
            chain_hash: self.hub_audit_head.clone(),
        }
    }

    pub fn hub_audit_records(&self) -> Vec<Value> {
        self.hub_audit_log.iter().cloned().collect()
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

    pub fn push_flow(&mut self, ev: FleetFlowEvent) {
        let is_dup = self.flows.iter().rev().take(64).any(|existing| {
            existing.ts_ms == ev.ts_ms
                && existing.node_id == ev.node_id
                && existing.machine_id == ev.machine_id
                && existing.action == ev.action
                && existing.src_ip == ev.src_ip
                && existing.dst_ip == ev.dst_ip
                && existing.dst_port == ev.dst_port
                && existing.bytes == ev.bytes
        });
        if is_dup {
            return;
        }
        if self.flows.len() >= MAX_FLEET_FLOWS {
            self.flows.pop_front();
        }
        self.flows.push_back(ev);
    }

    pub fn flows(
        &self,
        node_id: Option<&str>,
        vm_id: Option<&str>,
        action: Option<&str>,
    ) -> Vec<FleetFlowEvent> {
        self.flows
            .iter()
            .rev()
            .filter(|f| {
                node_id.is_none_or(|n| f.node_id == n)
                    && vm_id.is_none_or(|v| f.machine_id == v || f.lineage_root == v)
                    && action.is_none_or(|a| f.action.eq_ignore_ascii_case(a))
            })
            .cloned()
            .collect()
    }

    fn append_hub_audit(&mut self, mut rec: Value) -> String {
        let seq = self.hub_audit_next_seq;
        let hash = seal_audit_record(&mut rec, seq, &self.hub_audit_head)
            .unwrap_or_else(|_| self.hub_audit_head.clone());
        self.hub_audit_next_seq = seq + 1;
        self.hub_audit_head = hash.clone();
        if self.hub_audit_log.len() >= MAX_HUB_AUDIT_RECORDS {
            self.hub_audit_log.pop_front();
        }
        self.hub_audit_log.push_back(rec);
        hash
    }

    /// Ingest a heartbeat & telemetry snapshot from a worker agent (convenience wrapper).
    pub fn ingest(&mut self, payload: WorkerIngestPayload, now_ms: u64) -> IngestResponse {
        self.ingest_and_evaluate(payload, now_ms).0
    }

    /// Ingest worker telemetry + RingBuffer flows AND autonomously evaluate cross-host
    /// lineage quotas. Returns (IngestResponse, newly_triggered_breaches).
    pub fn ingest_and_evaluate(
        &mut self,
        payload: WorkerIngestPayload,
        now_ms: u64,
    ) -> (IngestResponse, Vec<QuotaBreachEvent>) {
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

        let node_id = payload.node_id.clone();
        let rec = self
            .nodes
            .entry(node_id.clone())
            .or_insert_with(|| WorkerRecord {
                node_id: node_id.clone(),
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

        // Ingest kernel RingBuffer flow events from this worker.
        for mut f in payload.flows {
            if f.node_id.is_empty() {
                f.node_id = node_id.clone();
            }
            self.push_flow(f);
        }

        // Autonomously evaluate cross-host lineage quotas (anti-evasion).
        let breaches = self.evaluate_quotas(now_ms);

        let desired_policy = if payload.policy_epoch < self.desired_policy.policy_epoch {
            Some(self.desired_policy.clone())
        } else {
            None
        };

        (
            IngestResponse {
                ok: true,
                policy_epoch: self.desired_policy.policy_epoch,
                desired_policy,
            },
            breaches,
        )
    }

    pub fn set_quota(
        &mut self,
        req: LineageQuotaRequest,
        now_ms: u64,
    ) -> (LineageQuotaStatus, Vec<QuotaBreachEvent>) {
        let lroot = req.lineage_root.trim().to_owned();
        let rule = QuotaRule {
            lineage_root: lroot.clone(),
            max_egress_bytes: req.max_egress_bytes,
            max_cost_usd: req.max_cost_usd,
            action: req.action,
            throttle_bps: req.throttle_bps,
            breached: false,
            breached_at_ms: None,
            breach_reason: None,
            enforced_policy_epoch: None,
        };
        self.quotas.insert(lroot.clone(), rule);
        let breaches = self.evaluate_quotas(now_ms);
        let status = self
            .list_quotas(now_ms)
            .into_iter()
            .find(|q| q.lineage_root == lroot)
            .expect("inserted quota must exist");
        (status, breaches)
    }

    pub fn delete_quota(&mut self, lineage_root: &str) -> bool {
        self.quotas.remove(lineage_root.trim()).is_some()
    }

    pub fn list_quotas(&self, now_ms: u64) -> Vec<LineageQuotaStatus> {
        let bill = self.billing_summary(now_ms);
        let lineage_map: BTreeMap<&str, &LineageFamilyBill> = bill
            .by_lineage
            .iter()
            .map(|f| (f.lineage_root.as_str(), f))
            .collect();

        self.quotas
            .values()
            .map(|q| {
                let (cur_tx, cur_cost) = lineage_map
                    .get(q.lineage_root.as_str())
                    .map(|f| (f.totals.tx_bytes, f.cost_usd.total_usd))
                    .unwrap_or((0, 0.0));
                let rem_tx = q.max_egress_bytes.map(|lim| lim.saturating_sub(cur_tx));
                let rem_cost = q.max_cost_usd.map(|lim| (lim - cur_cost).max(0.0));
                LineageQuotaStatus {
                    lineage_root: q.lineage_root.clone(),
                    max_egress_bytes: q.max_egress_bytes,
                    max_cost_usd: q.max_cost_usd,
                    action: q.action,
                    throttle_bps: q.throttle_bps,
                    current_egress_bytes: cur_tx,
                    current_cost_usd: cur_cost,
                    remaining_egress_bytes: rem_tx,
                    remaining_cost_usd: rem_cost,
                    breached: q.breached,
                    breached_at_ms: q.breached_at_ms,
                    breach_reason: q.breach_reason.clone(),
                    enforced_policy_epoch: q.enforced_policy_epoch,
                }
            })
            .collect()
    }

    /// Evaluate all active quotas against the merged cross-host lineage totals.
    /// Any quota transitioning breached: false -> true mutates desired_policy,
    /// seals an immutable QUOTA_BREACH entry into the Hub's SHA-256 audit chain,
    /// and emits a QUOTA_BREACH event into the live fleet flows feed.
    pub fn evaluate_quotas(&mut self, now_ms: u64) -> Vec<QuotaBreachEvent> {
        if self.quotas.is_empty() {
            return Vec::new();
        }
        let bill = self.billing_summary(now_ms);
        let usage: BTreeMap<String, (u64, f64, String, Vec<String>)> = bill
            .by_lineage
            .into_iter()
            .map(|f| {
                (
                    f.lineage_root,
                    (
                        f.totals.tx_bytes,
                        f.cost_usd.total_usd,
                        f.root_name,
                        f.nodes_seen,
                    ),
                )
            })
            .collect();

        let keys: Vec<String> = self.quotas.keys().cloned().collect();
        let mut triggered = Vec::new();

        for lroot in keys {
            let Some((cur_tx, cur_cost, root_name, nodes_seen)) = usage.get(&lroot) else {
                continue;
            };
            let (already_breached, max_tx, max_cost, action, throttle_bps) = {
                let q = &self.quotas[&lroot];
                (
                    q.breached,
                    q.max_egress_bytes,
                    q.max_cost_usd,
                    q.action,
                    q.throttle_bps,
                )
            };
            if already_breached {
                continue;
            }

            let mut reason = None;
            if let Some(lim) = max_tx {
                if *cur_tx >= lim {
                    reason = Some(format!(
                        "egress_bytes {} >= limit {} across nodes [{}]",
                        cur_tx,
                        lim,
                        nodes_seen.join(",")
                    ));
                }
            }
            if reason.is_none() {
                if let Some(lim) = max_cost {
                    if *cur_cost >= lim {
                        reason = Some(format!(
                            "cost_usd {:.6} >= limit {:.6} across nodes [{}]",
                            cur_cost,
                            lim,
                            nodes_seen.join(",")
                        ));
                    }
                }
            }

            let Some(reason_str) = reason else {
                continue;
            };

            let throttle_rate = throttle_bps.unwrap_or(1024).max(1);
            let policy = match action {
                QuotaAction::Quarantine => self.add_block_rule(
                    Some("0.0.0.0/0".to_owned()),
                    None,
                    Some("enforce".to_owned()),
                ),
                QuotaAction::Throttle => {
                    self.set_rate_limit("*".to_owned(), throttle_rate, throttle_rate)
                }
            };

            let audit_rec = json!({
                "ts_ms": now_ms,
                "event": "QUOTA_BREACH",
                "lineage_root": lroot,
                "root_name": root_name,
                "action": action.as_str(),
                "policy_epoch": policy.policy_epoch,
                "nodes_seen": nodes_seen,
                "egress_bytes": cur_tx,
                "cost_usd": cur_cost,
                "reason": reason_str,
            });
            let audit_hash = self.append_hub_audit(audit_rec);

            self.push_flow(FleetFlowEvent {
                ts_ms: now_ms,
                node_id: "hub".to_owned(),
                machine_id: lroot.clone(),
                vm_name: root_name.clone(),
                lineage_root: lroot.clone(),
                src_ip: "0.0.0.0".to_owned(),
                dst_ip: "0.0.0.0/0".to_owned(),
                src_port: 0,
                dst_port: 0,
                bytes: (*cur_tx).min(u64::from(u32::MAX)) as u32,
                proto: "POLICY".to_owned(),
                direction: "egress".to_owned(),
                action: "QUOTA_BREACH".to_owned(),
                detail: Some(format!(
                    "auto-{} epoch={} ({}) audit={}",
                    action.as_str(),
                    policy.policy_epoch,
                    reason_str,
                    short_hash(&audit_hash)
                )),
            });

            if let Some(q) = self.quotas.get_mut(&lroot) {
                q.breached = true;
                q.breached_at_ms = Some(now_ms);
                q.breach_reason = Some(reason_str.clone());
                q.enforced_policy_epoch = Some(policy.policy_epoch);
            }

            triggered.push(QuotaBreachEvent {
                lineage_root: lroot,
                action,
                throttle_bps: throttle_rate,
                policy_epoch: policy.policy_epoch,
                reason: reason_str,
                audit_hash,
            });
        }

        triggered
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
        let mut lineage_node_contrib: BTreeMap<
            (String, String),
            (BTreeSet<String>, FleetCounters),
        > = BTreeMap::new();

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

        let pricing = self.pricing;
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
                cost_usd: pricing.calculate(&acc.totals),
            })
            .collect();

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
                        cost_usd: mb.cost_usd,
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
                    cost_usd: pricing.calculate(&totals),
                    totals,
                }
            })
            .collect();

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
                cost_usd: pricing.calculate(&acc.totals),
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
            pricing,
            cost_usd: pricing.calculate(&fleet_totals),
            totals: fleet_totals,
            by_tenant,
            by_machine,
            by_lineage,
        }
    }

    pub fn lineage_tree(&self, now_ms: u64) -> Vec<LineageFamilyBill> {
        self.billing_summary(now_ms).by_lineage
    }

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
        let bill = self.billing_summary(now_ms);
        let mut out = String::with_capacity(8192);
        out.push_str("# HELP virtax_fleet_node_online Worker node online status (1=online, 0=stale/offline).\n");
        out.push_str("# TYPE virtax_fleet_node_online gauge\n");
        for node in self.nodes.values() {
            let up = if node.status(now_ms) == NodeStatus::Online {
                1
            } else {
                0
            };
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
        out.push_str(
            "# HELP virtax_fleet_vm_cpu_usage_us Per-microVM VMM host CPU usage microseconds.\n",
        );
        out.push_str("# TYPE virtax_fleet_vm_cpu_usage_us counter\n");
        out.push_str(
            "# HELP virtax_fleet_vm_mem_rss_bytes Per-microVM VMM resident memory bytes.\n",
        );
        out.push_str("# TYPE virtax_fleet_vm_mem_rss_bytes gauge\n");
        out.push_str(
            "# HELP virtax_fleet_vm_io_read_bytes_total Per-microVM VMM block IO read bytes.\n",
        );
        out.push_str("# TYPE virtax_fleet_vm_io_read_bytes_total counter\n");
        out.push_str(
            "# HELP virtax_fleet_vm_io_write_bytes_total Per-microVM VMM block IO write bytes.\n",
        );
        out.push_str("# TYPE virtax_fleet_vm_io_write_bytes_total counter\n");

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
                out.push_str(&format!(
                    "virtax_fleet_vm_vcpu_ns_total{{{labels}}} {}\n",
                    vm.vcpu_ns
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_tx_bytes_total{{{labels}}} {}\n",
                    vm.tx_bytes
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_rx_bytes_total{{{labels}}} {}\n",
                    vm.rx_bytes
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_dropped_pkts_total{{{labels}}} {}\n",
                    vm.dropped_pkts
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_throttled_pkts_total{{{labels}}} {}\n",
                    vm.throttled_pkts
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_cpu_usage_us{{{labels}}} {}\n",
                    vm.compute.cpu_usage_us
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_mem_rss_bytes{{{labels}}} {}\n",
                    vm.compute.mem_rss_bytes
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_io_read_bytes_total{{{labels}}} {}\n",
                    vm.compute.io_read_bytes
                ));
                out.push_str(&format!(
                    "virtax_fleet_vm_io_write_bytes_total{{{labels}}} {}\n",
                    vm.compute.io_write_bytes
                ));
            }
        }

        out.push_str(
            "# HELP virtax_fleet_lineage_cost_usd_total Unified cross-host lineage cost in USD.\n",
        );
        out.push_str("# TYPE virtax_fleet_lineage_cost_usd_total gauge\n");
        for lin in &bill.by_lineage {
            out.push_str(&format!(
                "virtax_fleet_lineage_cost_usd_total{{lineage_root=\"{}\",tenant=\"{}\"}} {:.8}\n",
                esc(&lin.lineage_root),
                esc(&lin.tenant),
                lin.cost_usd.total_usd
            ));
        }

        out.push_str("# HELP virtax_fleet_quota_breached Whether a cross-host lineage quota has been breached (1=yes, 0=no).\n");
        out.push_str("# TYPE virtax_fleet_quota_breached gauge\n");
        for q in self.quotas.values() {
            let b = if q.breached { 1 } else { 0 };
            out.push_str(&format!(
                "virtax_fleet_quota_breached{{lineage_root=\"{}\",action=\"{}\"}} {b}\n",
                esc(&q.lineage_root),
                q.action.as_str()
            ));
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
    use meter_core::model::ComputeMetrics;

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
            compute: ComputeMetrics::default(),
            mode: "enforce".to_owned(),
            rate_limit: RateLimit::default(),
            active: true,
        }
    }

    #[test]
    fn cross_node_point_fork_lineage_merges_without_double_counting() {
        let mut agg = FleetAggregator::new();
        let mut pts = BTreeMap::new();
        pts.insert("pt_alpha".to_owned(), "mch_parent".to_owned());

        let mut p_vm = sample_vm(
            "mch_parent",
            "parent",
            "acme",
            None,
            None,
            1_000_000,
            10_000,
            2,
            1,
        );
        p_vm.compute = ComputeMetrics {
            cpu_usage_us: 2_000_000,
            mem_rss_bytes: 64 * 1024 * 1024,
            mem_peak_bytes: 128 * 1024 * 1024,
            io_read_bytes: 4096,
            io_write_bytes: 8192,
        };
        let mut c_vm = sample_vm(
            "mch_child",
            "child",
            "acme",
            None,
            Some("pt_alpha"),
            2_000_000,
            20_000,
            3,
            2,
        );
        c_vm.compute = ComputeMetrics {
            cpu_usage_us: 3_000_000,
            mem_rss_bytes: 32 * 1024 * 1024,
            mem_peak_bytes: 64 * 1024 * 1024,
            io_read_bytes: 2048,
            io_write_bytes: 4096,
        };

        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                vms: vec![p_vm],
                points: pts,
                ..Default::default()
            },
            1_000,
        );
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.2:9109".to_owned(),
                vms: vec![c_vm],
                ..Default::default()
            },
            1_200,
        );

        let bill = agg.billing_summary(1_500);
        assert_eq!(bill.lineage_count, 1);
        let fam = &bill.by_lineage[0];
        assert_eq!(fam.lineage_root, "mch_parent");
        assert_eq!(fam.member_count, 2);
        assert_eq!(fam.totals.tx_bytes, 30_000);
        assert_eq!(fam.totals.compute.cpu_usage_us, 5_000_000);
        assert_eq!(fam.totals.compute.mem_rss_bytes, 96 * 1024 * 1024);
        assert_eq!(fam.totals.compute.io_read_bytes, 6144);
        assert!(fam.cost_usd.total_usd > 0.0);
        assert!(fam.cost_usd.compute_usd > 0.0);
        assert!(fam.cost_usd.memory_usd > 0.0);
        assert!(fam.cost_usd.egress_usd > 0.0);
    }

    #[test]
    fn migrated_machine_tracks_nodes_seen_and_sums_disjoint_node_counters() {
        let mut agg = FleetAggregator::new();
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_mig", "mig", "acme", None, None, 100, 500, 0, 0,
                )],
                ..Default::default()
            },
            1_000,
        );
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-1".to_owned(),
                agent_url: "http://10.0.0.2:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_mig", "mig", "acme", None, None, 200, 700, 1, 0,
                )],
                ..Default::default()
            },
            1_100,
        );
        let bill = agg.billing_summary(1_200);
        assert_eq!(bill.machine_count, 1);
        assert_eq!(bill.by_machine[0].nodes_seen, vec!["worker-0", "worker-1"]);
        assert_eq!(bill.by_machine[0].totals.tx_bytes, 1_200);
    }

    #[test]
    fn federated_policy_epoch_auto_reconciles_reconnecting_worker() {
        let mut agg = FleetAggregator::new();
        let pol = agg.add_block_rule(
            Some("1.1.1.1/32".to_owned()),
            Some(4444),
            Some("enforce".to_owned()),
        );
        assert_eq!(pol.policy_epoch, 1);

        let resp = agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-late".to_owned(),
                agent_url: "http://10.0.0.9:9109".to_owned(),
                policy_epoch: 0,
                ..Default::default()
            },
            2_000,
        );
        assert_eq!(resp.policy_epoch, 1);
        let dp = resp
            .desired_policy
            .expect("lagging worker must receive desired_policy");
        assert_eq!(dp.blocked_cidrs, vec!["1.1.1.1/32"]);
        assert_eq!(dp.blocked_ports, vec![4444]);
    }

    #[test]
    fn cross_node_audit_verify_catches_tampering_and_silent_rollback() {
        let mut agg = FleetAggregator::new();
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                audit_head: AuditHead {
                    seq: 5,
                    chain_hash: "aaaa".repeat(16),
                },
                ..Default::default()
            },
            1_000,
        );
        let rb = agg.evaluate_node_audit("worker-0", Ok((true, 2, "bbbb".repeat(16), None)));
        assert!(!rb.ok);
        assert!(rb.rollback_detected);

        let ok = agg.evaluate_node_audit("worker-0", Ok((true, 5, "aaaa".repeat(16), None)));
        assert!(ok.ok);
    }

    #[test]
    fn cross_host_lineage_quota_breach_triggers_autonomous_quarantine_and_audit() {
        let mut agg = FleetAggregator::new();
        let mut pts = BTreeMap::new();
        pts.insert("pt_1".to_owned(), "mch_root".to_owned());

        let (st, initial_breaches) = agg.set_quota(
            LineageQuotaRequest {
                lineage_root: "mch_root".to_owned(),
                max_egress_bytes: Some(100_000),
                max_cost_usd: None,
                action: QuotaAction::Quarantine,
                throttle_bps: None,
            },
            1_000,
        );
        assert!(!st.breached);
        assert!(initial_breaches.is_empty());

        let (_r1, b1) = agg.ingest_and_evaluate(
            WorkerIngestPayload {
                node_id: "node-a".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_root", "root", "acme", None, None, 1000, 60_000, 0, 0,
                )],
                points: pts,
                ..Default::default()
            },
            2_000,
        );
        assert!(b1.is_empty());

        let (r2, b2) = agg.ingest_and_evaluate(
            WorkerIngestPayload {
                node_id: "node-b".to_owned(),
                agent_url: "http://10.0.0.2:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_fork",
                    "fork",
                    "acme",
                    None,
                    Some("pt_1"),
                    1000,
                    50_000,
                    0,
                    0,
                )],
                ..Default::default()
            },
            2_500,
        );
        assert_eq!(b2.len(), 1);
        assert_eq!(b2[0].lineage_root, "mch_root");
        assert_eq!(b2[0].action, QuotaAction::Quarantine);
        assert!(agg.policy().blocked_cidrs.contains(&"0.0.0.0/0".to_owned()));
        assert_eq!(agg.policy().default_mode, "enforce");
        assert!(r2.desired_policy.is_some());
        assert_eq!(agg.hub_audit_head().seq, 1);

        let flows = agg.flows(None, None, Some("QUOTA_BREACH"));
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].lineage_root, "mch_root");

        let quotas = agg.list_quotas(3_000);
        assert!(quotas[0].breached);
        assert_eq!(quotas[0].current_egress_bytes, 110_000);
        assert_eq!(quotas[0].remaining_egress_bytes, Some(0));
    }

    #[test]
    fn cross_host_lineage_quota_breach_triggers_autonomous_throttle() {
        let mut agg = FleetAggregator::new();
        agg.set_quota(
            LineageQuotaRequest {
                lineage_root: "mch_t".to_owned(),
                max_egress_bytes: Some(50_000),
                max_cost_usd: None,
                action: QuotaAction::Throttle,
                throttle_bps: Some(2048),
            },
            1_000,
        );
        let (_r, breaches) = agg.ingest_and_evaluate(
            WorkerIngestPayload {
                node_id: "node-a".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_t", "t", "acme", None, None, 1000, 60_000, 0, 0,
                )],
                ..Default::default()
            },
            2_000,
        );
        assert_eq!(breaches.len(), 1);
        assert_eq!(breaches[0].action, QuotaAction::Throttle);
        assert_eq!(
            agg.policy()
                .rate_limits
                .get("*")
                .unwrap()
                .rate_bytes_per_sec,
            2048
        );
    }

    #[test]
    fn ringbuf_flows_ingest_dedup_and_filter() {
        let mut agg = FleetAggregator::new();
        let ev1 = FleetFlowEvent {
            ts_ms: 1000,
            node_id: "node-a".to_owned(),
            machine_id: "mch_1".to_owned(),
            vm_name: "vm1".to_owned(),
            lineage_root: "mch_1".to_owned(),
            src_ip: "10.0.0.2".to_owned(),
            dst_ip: "1.1.1.1".to_owned(),
            src_port: 50000,
            dst_port: 443,
            bytes: 64,
            proto: "TCP".to_owned(),
            direction: "egress".to_owned(),
            action: "DROP_CIDR".to_owned(),
            detail: None,
        };
        let ev2 = FleetFlowEvent {
            ts_ms: 1001,
            action: "ALLOW_SYN".to_owned(),
            dst_ip: "8.8.8.8".to_owned(),
            ..ev1.clone()
        };
        agg.ingest(
            WorkerIngestPayload {
                node_id: "node-a".to_owned(),
                flows: vec![ev1.clone(), ev1.clone(), ev2],
                ..Default::default()
            },
            1_500,
        );
        assert_eq!(agg.flows(None, None, None).len(), 2);
        assert_eq!(
            agg.flows(Some("node-a"), Some("mch_1"), Some("DROP_CIDR"))
                .len(),
            1
        );
        assert_eq!(agg.flows(None, None, Some("ALLOW_SYN")).len(), 1);
    }
    #[test]
    fn pricing_config_calculates_compute_memory_egress_usd_accurately() {
        let pricing = PricingConfig {
            price_vcpu_hr: 0.04,
            price_gib_hr: 0.005,
            price_egress_gb: 0.09,
        };
        let c = FleetCounters {
            vcpu_ns: 3_600_000_000_000,
            tx_bytes: 1_000_000_000,
            compute: ComputeMetrics {
                cpu_usage_us: 3_600_000_000,
                mem_rss_bytes: 1024 * 1024 * 1024,
                mem_peak_bytes: 1024 * 1024 * 1024,
                io_read_bytes: 0,
                io_write_bytes: 0,
            },
            ..Default::default()
        };
        let cost = pricing.calculate(&c);
        assert!((cost.compute_usd - 0.04).abs() < 1e-9);
        assert!((cost.memory_usd - 0.005).abs() < 1e-9);
        assert!((cost.egress_usd - 0.09).abs() < 1e-9);
        assert!((cost.total_usd - 0.135).abs() < 1e-9);
    }

    #[test]
    fn cost_usd_quota_breach_triggers_autonomous_quarantine() {
        let mut agg = FleetAggregator::new();
        agg.set_quota(
            LineageQuotaRequest {
                lineage_root: "mch_cost".to_owned(),
                max_egress_bytes: None,
                max_cost_usd: Some(0.05),
                action: QuotaAction::Quarantine,
                throttle_bps: None,
            },
            1_000,
        );
        let (_resp, breaches) = agg.ingest_and_evaluate(
            WorkerIngestPayload {
                node_id: "node-a".to_owned(),
                agent_url: "http://10.0.0.1:9109".to_owned(),
                vms: vec![sample_vm(
                    "mch_cost",
                    "costly",
                    "acme",
                    None,
                    None,
                    0,
                    1_000_000_000,
                    0,
                    0,
                )],
                ..Default::default()
            },
            2_000,
        );
        assert_eq!(breaches.len(), 1);
        assert!(breaches[0].reason.contains("cost_usd"));
        assert!(agg.policy().blocked_cidrs.contains(&"0.0.0.0/0".to_owned()));
    }

    #[test]
    fn prometheus_metrics_include_v050_compute_cost_and_quota_gauges() {
        let mut agg = FleetAggregator::new();
        let mut vm = sample_vm(
            "mch_p", "prom", "acme", None, None, 1_000_000, 500_000, 1, 2,
        );
        vm.compute = ComputeMetrics {
            cpu_usage_us: 250_000,
            mem_rss_bytes: 16 * 1024 * 1024,
            mem_peak_bytes: 32 * 1024 * 1024,
            io_read_bytes: 1024,
            io_write_bytes: 2048,
        };
        agg.set_quota(
            LineageQuotaRequest {
                lineage_root: "mch_p".to_owned(),
                max_egress_bytes: Some(1_000_000),
                max_cost_usd: None,
                action: QuotaAction::Quarantine,
                throttle_bps: None,
            },
            1_000,
        );
        agg.ingest(
            WorkerIngestPayload {
                node_id: "worker-0".to_owned(),
                vms: vec![vm],
                ..Default::default()
            },
            1_500,
        );
        let prom = agg.render_fleet_prometheus(1_600);
        assert!(prom.contains("virtax_fleet_vm_cpu_usage_us{"));
        assert!(prom.contains("virtax_fleet_vm_mem_rss_bytes{"));
        assert!(prom.contains("virtax_fleet_vm_io_read_bytes_total{"));
        assert!(prom.contains("virtax_fleet_vm_io_write_bytes_total{"));
        assert!(prom.contains("virtax_fleet_lineage_cost_usd_total{"));
        assert!(prom.contains(
            "virtax_fleet_quota_breached{lineage_root=\"mch_p\",action=\"quarantine\"} 0"
        ));
    }
}
