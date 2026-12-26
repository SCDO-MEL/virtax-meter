use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Authoritative microVM identity synced from Virtax Control API (`Placed`)
/// and verified via Host Service `Hosted.WhoIs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentity {
    pub machine_id: String,
    pub name: String,
    pub tenant: String,
    pub network: String,
    pub overlay_ip: Option<String>,
    pub tap_name: String,
    pub tap_ifindex: Option<u32>,
    pub vmm_pid: Option<u32>,
    pub vcpus: u32,
    pub memory_bytes: u64,
    pub parent_machine_id: Option<String>,
    pub source_point_id: Option<String>,
    pub labels: BTreeMap<String, String>,
}

/// Cumulative resource usage counters (always monotonic within an epoch).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCounters {
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub vcpu_ns: u64,
    pub vm_exits: u64,
    pub egress_flows: u64,
    pub egress_anomalies: u64,
}

impl ResourceCounters {
    pub fn add_assign(&mut self, other: &Self) {
        self.tx_bytes = self.tx_bytes.saturating_add(other.tx_bytes);
        self.tx_packets = self.tx_packets.saturating_add(other.tx_packets);
        self.rx_bytes = self.rx_bytes.saturating_add(other.rx_bytes);
        self.rx_packets = self.rx_packets.saturating_add(other.rx_packets);
        self.vcpu_ns = self.vcpu_ns.saturating_add(other.vcpu_ns);
        self.vm_exits = self.vm_exits.saturating_add(other.vm_exits);
        self.egress_flows = self.egress_flows.saturating_add(other.egress_flows);
        self.egress_anomalies = self.egress_anomalies.saturating_add(other.egress_anomalies);
    }
}

/// Raw snapshot sampled from eBPF maps for delta computation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSample {
    pub ifindex: u32,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub vcpu_ns: u64,
    pub vm_exits: u64,
    pub sampled_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpochTrigger {
    Boot,
    PostCapture,
    ForkFromPoint,
    Wake,
    LiveMigrateIn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealReason {
    PointCapture,
    Hibernate,
    LiveMigrateOut,
    Stop,
}

/// An immutable (once sealed) or active billing epoch for a single microVM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageEpoch {
    pub epoch_id: u64,
    pub machine_id: String,
    pub parent_machine_id: Option<String>,
    pub source_point_id: Option<String>,
    pub trigger: EpochTrigger,
    pub started_at_ms: u64,
    pub ended_at_ms: Option<u64>,
    pub seal_reason: Option<SealReason>,
    pub guest_machine_id: Option<String>,
    pub counters: ResourceCounters,
    /// Last raw eBPF counters observed in this epoch (for wrap/rebind-safe deltas).
    #[serde(skip)]
    pub last_raw: Option<RawSample>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyFlag {
    DeniedCidr { cidr: String },
    UnexpectedPort { port: u16 },
    SuspiciousDomain { domain: String },
    ExfilBurst { bytes_per_sec: u64, limit: u64 },
}

/// Enriched real-time egress audit event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressAuditRecord {
    pub ts_ms: u64,
    pub machine_id: String,
    pub parent_machine_id: Option<String>,
    pub epoch_id: u64,
    pub tenant: String,
    pub network: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: String,
    pub bytes: u64,
    pub dns_qname: Option<String>,
    pub tls_sni: Option<String>,
    pub anomalies: Vec<AnomalyFlag>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantBillingSummary {
    pub tenant: String,
    pub machine_count: usize,
    pub epoch_count: usize,
    pub totals: ResourceCounters,
}
