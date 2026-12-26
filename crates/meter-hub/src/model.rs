use meter_core::model::{KvmExitReasonCount, RateLimit};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// SHA-256 hash-chained audit log head reported by a worker agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHead {
    pub seq: u64,
    pub chain_hash: String,
}

/// Kernel-measured eBPF program overhead from bpftool / bpf_stats_enabled.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BpfProgStat {
    pub name: String,
    pub prog_type: String,
    pub run_cnt: u64,
    pub run_time_ns: u64,
    pub avg_ns: f64,
}

/// Per-microVM telemetry snapshot pushed by a worker agent to the Hub.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerVmSnapshot {
    pub machine_id: String,
    pub name: String,
    pub tenant: String,
    #[serde(default)]
    pub network: String,
    pub lineage_root: String,
    #[serde(default)]
    pub parent_machine_id: Option<String>,
    #[serde(default)]
    pub parent_point_id: Option<String>,
    pub vcpu_ns: u64,
    #[serde(default)]
    pub kvm_entry_count: u64,
    pub kvm_exit_count: u64,
    #[serde(default)]
    pub kvm_exit_reasons: Vec<KvmExitReasonCount>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub tx_packets: u64,
    pub dropped_bytes: u64,
    pub dropped_pkts: u64,
    pub throttled_bytes: u64,
    pub throttled_pkts: u64,
    #[serde(default)]
    pub egress_flows: u64,
    #[serde(default)]
    pub egress_anomalies: u64,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub rate_limit: RateLimit,
    pub active: bool,
}

/// Heartbeat and telemetry snapshot sent by a worker agent to POST /fleet/ingest.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkerIngestPayload {
    pub node_id: String,
    pub agent_url: String,
    #[serde(default)]
    pub kernel_version: String,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default)]
    pub vms: Vec<WorkerVmSnapshot>,
    /// Cluster-wide point_id -> parent_machine_id map observed by the worker.
    #[serde(default)]
    pub points: BTreeMap<String, String>,
    #[serde(default)]
    pub bpf_prog_stats: Vec<BpfProgStat>,
    #[serde(default)]
    pub audit_head: AuditHead,
}

/// Authoritative fleet policy state pushed to workers or returned on ingest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDesiredPolicy {
    pub policy_epoch: u64,
    pub default_mode: String,
    pub blocked_cidrs: Vec<String>,
    pub blocked_ports: Vec<u16>,
    /// Keyed by machine_id or "*" for fleet-wide rate limit.
    pub rate_limits: BTreeMap<String, RateLimit>,
}

impl Default for FleetDesiredPolicy {
    fn default() -> Self {
        Self {
            policy_epoch: 0,
            default_mode: "audit".to_owned(),
            blocked_cidrs: Vec::new(),
            blocked_ports: Vec::new(),
            rate_limits: BTreeMap::new(),
        }
    }
}

/// Response returned by POST /fleet/ingest; carries desired_policy when worker lags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestResponse {
    pub ok: bool,
    pub policy_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desired_policy: Option<FleetDesiredPolicy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Online,
    Stale,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeSummary {
    pub node_id: String,
    pub agent_url: String,
    pub kernel_version: String,
    pub uptime_s: u64,
    pub status: NodeStatus,
    pub last_seen_age_ms: u64,
    pub active_vm_count: usize,
    pub total_vm_count: usize,
    pub total_vcpu_ns: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_dropped_pkts: u64,
    pub total_throttled_pkts: u64,
    pub policy_epoch: u64,
    pub policy_synced: bool,
    pub bpf_prog_stats: Vec<BpfProgStat>,
    pub audit_head: AuditHead,
    pub audit_anomaly: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetCounters {
    pub vcpu_ns: u64,
    pub kvm_entry_count: u64,
    pub kvm_exit_count: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub dropped_bytes: u64,
    pub dropped_pkts: u64,
    pub throttled_bytes: u64,
    pub throttled_pkts: u64,
    pub egress_flows: u64,
    pub egress_anomalies: u64,
}

impl FleetCounters {
    pub fn add_vm(&mut self, vm: &WorkerVmSnapshot) {
        self.vcpu_ns = self.vcpu_ns.saturating_add(vm.vcpu_ns);
        self.kvm_entry_count = self.kvm_entry_count.saturating_add(vm.kvm_entry_count);
        self.kvm_exit_count = self.kvm_exit_count.saturating_add(vm.kvm_exit_count);
        self.rx_bytes = self.rx_bytes.saturating_add(vm.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(vm.tx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(vm.rx_packets);
        self.tx_packets = self.tx_packets.saturating_add(vm.tx_packets);
        self.dropped_bytes = self.dropped_bytes.saturating_add(vm.dropped_bytes);
        self.dropped_pkts = self.dropped_pkts.saturating_add(vm.dropped_pkts);
        self.throttled_bytes = self.throttled_bytes.saturating_add(vm.throttled_bytes);
        self.throttled_pkts = self.throttled_pkts.saturating_add(vm.throttled_pkts);
        self.egress_flows = self.egress_flows.saturating_add(vm.egress_flows);
        self.egress_anomalies = self.egress_anomalies.saturating_add(vm.egress_anomalies);
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.vcpu_ns = self.vcpu_ns.saturating_add(other.vcpu_ns);
        self.kvm_entry_count = self.kvm_entry_count.saturating_add(other.kvm_entry_count);
        self.kvm_exit_count = self.kvm_exit_count.saturating_add(other.kvm_exit_count);
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
        self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
        self.dropped_bytes = self.dropped_bytes.saturating_add(other.dropped_bytes);
        self.dropped_pkts = self.dropped_pkts.saturating_add(other.dropped_pkts);
        self.throttled_bytes = self.throttled_bytes.saturating_add(other.throttled_bytes);
        self.throttled_pkts = self.throttled_pkts.saturating_add(other.throttled_pkts);
        self.egress_flows = self.egress_flows.saturating_add(other.egress_flows);
        self.egress_anomalies = self.egress_anomalies.saturating_add(other.egress_anomalies);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineBill {
    pub machine_id: String,
    pub name: String,
    pub tenant: String,
    pub lineage_root: String,
    pub parent_machine_id: Option<String>,
    pub parent_point_id: Option<String>,
    pub nodes_seen: Vec<String>,
    pub active: bool,
    pub totals: FleetCounters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNodeContribution {
    pub node_id: String,
    pub machine_ids: Vec<String>,
    pub totals: FleetCounters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageMember {
    pub machine_id: String,
    pub name: String,
    pub parent_machine_id: Option<String>,
    pub parent_point_id: Option<String>,
    pub nodes_seen: Vec<String>,
    pub active: bool,
    pub totals: FleetCounters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageFamilyBill {
    pub lineage_root: String,
    pub root_name: String,
    pub tenant: String,
    pub nodes_seen: Vec<String>,
    pub member_count: usize,
    pub members: Vec<LineageMember>,
    pub by_node: Vec<LineageNodeContribution>,
    pub totals: FleetCounters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantBill {
    pub tenant: String,
    pub machine_count: usize,
    pub lineage_count: usize,
    pub nodes_seen: Vec<String>,
    pub totals: FleetCounters,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetBillingSummary {
    pub ts_ms: u64,
    pub node_count: usize,
    pub online_nodes: usize,
    pub machine_count: usize,
    pub lineage_count: usize,
    pub totals: FleetCounters,
    pub by_tenant: Vec<TenantBill>,
    pub by_machine: Vec<MachineBill>,
    pub by_lineage: Vec<LineageFamilyBill>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAck {
    pub node_id: String,
    pub agent_url: String,
    pub ok: bool,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetPolicyAckResponse {
    pub ok: bool,
    pub policy_epoch: u64,
    pub policy: FleetDesiredPolicy,
    pub acks: Vec<NodeAck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAuditVerifyResult {
    pub node_id: String,
    pub agent_url: String,
    pub ok: bool,
    pub records: u64,
    pub head: String,
    pub hub_max_seq: u64,
    pub rollback_detected: bool,
    pub tamper_detected: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetAuditVerifyReport {
    pub ok: bool,
    pub ts_ms: u64,
    pub nodes_checked: usize,
    pub nodes_passed: usize,
    pub nodes_failed: usize,
    pub results: Vec<NodeAuditVerifyResult>,
}
