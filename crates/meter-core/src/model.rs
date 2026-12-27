use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Per-microVM kernel eBPF policy enforcement mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    #[default]
    Audit,
    Enforce,
}

impl PolicyMode {
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Audit => meter_common::POLICY_MODE_AUDIT,
            Self::Enforce => meter_common::POLICY_MODE_ENFORCE,
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "audit" => Some(Self::Audit),
            "enforce" => Some(Self::Enforce),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceCounters {
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_dropped_packets: u64,
    pub tx_dropped_bytes: u64,
    #[serde(default)]
    pub tx_throttled_packets: u64,
    #[serde(default)]
    pub tx_throttled_bytes: u64,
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
        self.tx_dropped_packets = self
            .tx_dropped_packets
            .saturating_add(other.tx_dropped_packets);
        self.tx_dropped_bytes = self.tx_dropped_bytes.saturating_add(other.tx_dropped_bytes);
        self.tx_throttled_packets = self
            .tx_throttled_packets
            .saturating_add(other.tx_throttled_packets);
        self.tx_throttled_bytes = self
            .tx_throttled_bytes
            .saturating_add(other.tx_throttled_bytes);
        self.vcpu_ns = self.vcpu_ns.saturating_add(other.vcpu_ns);
        self.vm_exits = self.vm_exits.saturating_add(other.vm_exits);
        self.egress_flows = self.egress_flows.saturating_add(other.egress_flows);
        self.egress_anomalies = self.egress_anomalies.saturating_add(other.egress_anomalies);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSample {
    pub ifindex: u32,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_dropped_packets: u64,
    pub tx_dropped_bytes: u64,
    #[serde(default)]
    pub tx_throttled_packets: u64,
    #[serde(default)]
    pub tx_throttled_bytes: u64,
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
    pub enforced: bool,
    pub policy_reason: Vec<String>,
    pub anomalies: Vec<AnomalyFlag>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantBillingSummary {
    pub tenant: String,
    pub machine_count: usize,
    pub epoch_count: usize,
    pub totals: ResourceCounters,
}

/// Per-microVM in-kernel token-bucket egress rate limit.
/// `rate_bytes_per_sec == 0` means unlimited (no bucket installed in the kernel map).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimit {
    pub rate_bytes_per_sec: u64,
    pub burst_bytes: u64,
}

impl RateLimit {
    pub fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let burst_bytes = if burst_bytes == 0 {
            rate_bytes_per_sec
        } else {
            burst_bytes
        };
        Self {
            rate_bytes_per_sec,
            burst_bytes,
        }
    }

    pub fn is_limited(&self) -> bool {
        self.rate_bytes_per_sec > 0
    }
}

/// One decoded KVM VM-exit reason bucket for a microVM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvmExitReasonCount {
    pub reason: u32,
    pub label: String,
    pub count: u64,
}

/// Host-measured per-microVM compute & block-IO resource metrics sampled from
/// Linux \`/proc/<pid>/{stat,status,io}\` and cgroupv2.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputeMetrics {
    #[serde(default)]
    pub cpu_usage_us: u64,
    #[serde(default)]
    pub mem_rss_bytes: u64,
    #[serde(default)]
    pub mem_peak_bytes: u64,
    #[serde(default)]
    pub io_read_bytes: u64,
    #[serde(default)]
    pub io_write_bytes: u64,
}

impl ComputeMetrics {
    pub fn add_assign(&mut self, other: &Self) {
        self.cpu_usage_us = self.cpu_usage_us.saturating_add(other.cpu_usage_us);
        self.mem_rss_bytes = self.mem_rss_bytes.saturating_add(other.mem_rss_bytes);
        self.mem_peak_bytes = self.mem_peak_bytes.saturating_add(other.mem_peak_bytes);
        self.io_read_bytes = self.io_read_bytes.saturating_add(other.io_read_bytes);
        self.io_write_bytes = self.io_write_bytes.saturating_add(other.io_write_bytes);
    }
}
