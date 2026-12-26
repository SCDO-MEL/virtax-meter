use crate::model::{
    EpochTrigger, MachineIdentity, RawSample, ResourceCounters, SealReason, TenantBillingSummary,
    UsageEpoch,
};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("unknown machine: {0}")]
    UnknownMachine(String),
    #[error("unknown point: {0}")]
    UnknownPoint(String),
    #[error("machine {0} has no active epoch")]
    NoActiveEpoch(String),
}

#[derive(Clone, Debug)]
struct PointRecord {
    point_id: String,
    source_machine_id: String,
    _captured_at_ms: u64,
    _sealed_epoch_id: u64,
}

#[derive(Clone, Debug)]
struct MachineLedger {
    identity: MachineIdentity,
    epochs: Vec<UsageEpoch>,
    active_epoch_idx: Option<usize>,
    next_epoch_id: u64,
}

impl MachineLedger {
    fn new(identity: MachineIdentity) -> Self {
        Self {
            identity,
            epochs: Vec::new(),
            active_epoch_idx: None,
            next_epoch_id: 0,
        }
    }

    fn open_epoch(
        &mut self,
        trigger: EpochTrigger,
        at_ms: u64,
        guest_machine_id: Option<String>,
    ) -> &UsageEpoch {
        let epoch_id = self.next_epoch_id;
        self.next_epoch_id += 1;
        let epoch = UsageEpoch {
            epoch_id,
            machine_id: self.identity.machine_id.clone(),
            parent_machine_id: self.identity.parent_machine_id.clone(),
            source_point_id: self.identity.source_point_id.clone(),
            trigger,
            started_at_ms: at_ms,
            ended_at_ms: None,
            seal_reason: None,
            guest_machine_id,
            counters: ResourceCounters::default(),
            last_raw: None,
        };
        self.epochs.push(epoch);
        let idx = self.epochs.len() - 1;
        self.active_epoch_idx = Some(idx);
        &self.epochs[idx]
    }

    fn active_epoch_mut(&mut self) -> Option<&mut UsageEpoch> {
        self.active_epoch_idx.map(|i| &mut self.epochs[i])
    }

    fn active_epoch(&self) -> Option<&UsageEpoch> {
        self.active_epoch_idx.map(|i| &self.epochs[i])
    }

    fn seal_active(&mut self, reason: SealReason, at_ms: u64) -> Option<u64> {
        let idx = self.active_epoch_idx.take()?;
        let epoch = &mut self.epochs[idx];
        epoch.ended_at_ms = Some(at_ms);
        epoch.seal_reason = Some(reason);
        Some(epoch.epoch_id)
    }

    fn total_counters(&self) -> ResourceCounters {
        let mut total = ResourceCounters::default();
        for e in &self.epochs {
            total.add_assign(&e.counters);
        }
        total
    }
}

/// Lineage-aware metering ledger guaranteeing:
/// 1. Zero double-counting across Point capture & N-way Instant Fork.
/// 2. Zero counter-reset corruption or dropped usage across Hibernate/Wake and Live Migration.
/// 3. Exact per-epoch, per-machine, per-lineage-tree, and per-tenant attribution.
#[derive(Default)]
pub struct LineageLedger {
    machines: BTreeMap<String, MachineLedger>,
    points: BTreeMap<String, PointRecord>,
    ifindex_to_machine: BTreeMap<u32, String>,
}

impl LineageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly booted microVM and open Epoch 0.
    pub fn on_boot(
        &mut self,
        identity: MachineIdentity,
        at_ms: u64,
        guest_machine_id: Option<String>,
    ) -> u64 {
        let machine_id = identity.machine_id.clone();
        if let Some(ifindex) = identity.tap_ifindex {
            self.ifindex_to_machine.insert(ifindex, machine_id.clone());
        }
        let mut entry = MachineLedger::new(identity);
        let epoch_id = entry
            .open_epoch(EpochTrigger::Boot, at_ms, guest_machine_id)
            .epoch_id;
        self.machines.insert(machine_id, entry);
        epoch_id
    }

    /// Apply a raw eBPF counter sample for a machine.
    ///
    /// Computes monotonic deltas safely even if the host tap `ifindex` changed
    /// (e.g. after wake/replug) or kernel counters reset.
    pub fn record_sample(
        &mut self,
        machine_id: &str,
        sample: RawSample,
    ) -> Result<ResourceCounters, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        let epoch = m
            .active_epoch_mut()
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))?;

        let delta = match epoch.last_raw {
            None => ResourceCounters {
                tx_bytes: sample.tx_bytes,
                tx_packets: sample.tx_packets,
                rx_bytes: sample.rx_bytes,
                rx_packets: sample.rx_packets,
                vcpu_ns: sample.vcpu_ns,
                vm_exits: sample.vm_exits,
                egress_flows: 0,
                egress_anomalies: 0,
            },
            Some(prev) if prev.ifindex != sample.ifindex => {
                // Tap was recreated with a new ifindex: treat new counters as fresh delta
                // starting from 0 so we never subtract old tap values or lose usage.
                ResourceCounters {
                    tx_bytes: sample.tx_bytes,
                    tx_packets: sample.tx_packets,
                    rx_bytes: sample.rx_bytes,
                    rx_packets: sample.rx_packets,
                    vcpu_ns: sample.vcpu_ns.saturating_sub(prev.vcpu_ns),
                    vm_exits: sample.vm_exits.saturating_sub(prev.vm_exits),
                    egress_flows: 0,
                    egress_anomalies: 0,
                }
            }
            Some(prev) => ResourceCounters {
                tx_bytes: delta_or_reset(prev.tx_bytes, sample.tx_bytes),
                tx_packets: delta_or_reset(prev.tx_packets, sample.tx_packets),
                rx_bytes: delta_or_reset(prev.rx_bytes, sample.rx_bytes),
                rx_packets: delta_or_reset(prev.rx_packets, sample.rx_packets),
                vcpu_ns: delta_or_reset(prev.vcpu_ns, sample.vcpu_ns),
                vm_exits: delta_or_reset(prev.vm_exits, sample.vm_exits),
                egress_flows: 0,
                egress_anomalies: 0,
            },
        };

        epoch.counters.add_assign(&delta);
        epoch.last_raw = Some(sample);
        self.ifindex_to_machine
            .insert(sample.ifindex, machine_id.to_owned());
        Ok(delta)
    }

    /// Increment flow / anomaly counters on the machine's active epoch.
    pub fn record_egress_event(
        &mut self,
        machine_id: &str,
        anomalies: usize,
    ) -> Result<u64, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        let epoch = m
            .active_epoch_mut()
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))?;
        epoch.counters.egress_flows += 1;
        epoch.counters.egress_anomalies += anomalies as u64;
        Ok(epoch.epoch_id)
    }

    /// Triggered by Virtax `before-capture` hook (and Point creation).
    ///
    /// Seals the parent's current epoch cleanly at `final_sample`, records the Point
    /// lineage anchor, and opens a fresh post-capture epoch on the parent seeded with
    /// `final_sample` as its baseline so subsequent parent bytes are never double-counted.
    pub fn on_before_capture(
        &mut self,
        machine_id: &str,
        point_id: String,
        final_sample: Option<RawSample>,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        if let Some(sample) = final_sample {
            self.record_sample(machine_id, sample)?;
        }
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        let guest_mid = m.active_epoch().and_then(|e| e.guest_machine_id.clone());
        let last_raw = m.active_epoch().and_then(|e| e.last_raw);
        let sealed_epoch_id = m
            .seal_active(SealReason::PointCapture, at_ms)
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))?;

        self.points.insert(
            point_id.clone(),
            PointRecord {
                point_id,
                source_machine_id: machine_id.to_owned(),
                _captured_at_ms: at_ms,
                _sealed_epoch_id: sealed_epoch_id,
            },
        );

        let new_epoch_id = m
            .open_epoch(EpochTrigger::PostCapture, at_ms, guest_mid)
            .epoch_id;
        // Carry forward the raw baseline on the SAME running parent tap so the next
        // sample computes only post-capture deltas!
        if let Some(active) = m.active_epoch_mut() {
            active.last_raw = last_raw;
        }
        Ok(new_epoch_id)
    }

    /// Triggered by Virtax `after-start-from-point` hook when a clone boots from a Point.
    ///
    /// Opens Clone Epoch 0 at **zero** usage, linked to `parent_machine_id` and `source_point_id`.
    /// Pre-capture usage remains exclusively on the parent -> **zero double-counting**.
    pub fn on_after_start_from_point(
        &mut self,
        mut identity: MachineIdentity,
        point_id: &str,
        new_guest_machine_id: String,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        if let Some(point) = self.points.get(point_id) {
            identity.parent_machine_id = Some(point.source_machine_id.clone());
            identity.source_point_id = Some(point.point_id.clone());
        } else {
            // Allow out-of-band / pre-existing points known via Control API `Placed.from`.
            identity.source_point_id = Some(point_id.to_owned());
        }
        let machine_id = identity.machine_id.clone();
        if let Some(ifindex) = identity.tap_ifindex {
            self.ifindex_to_machine.insert(ifindex, machine_id.clone());
        }
        let mut entry = MachineLedger::new(identity);
        let epoch_id = entry
            .open_epoch(
                EpochTrigger::ForkFromPoint,
                at_ms,
                Some(new_guest_machine_id),
            )
            .epoch_id;
        self.machines.insert(machine_id, entry);
        Ok(epoch_id)
    }

    /// Triggered when a machine hibernates (sleeps). Flushes final sample & seals epoch.
    pub fn on_hibernate(
        &mut self,
        machine_id: &str,
        final_sample: Option<RawSample>,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        if let Some(sample) = final_sample {
            self.record_sample(machine_id, sample)?;
        }
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        if let Some(ifindex) = m.identity.tap_ifindex.take() {
            self.ifindex_to_machine.remove(&ifindex);
        }
        m.seal_active(SealReason::Hibernate, at_ms)
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))
    }

    /// Triggered by Virtax `after-wake` hook when a hibernated machine resumes.
    ///
    /// Opens a fresh epoch with `last_raw = None` because Virtax recreates the tap device.
    pub fn on_after_wake(
        &mut self,
        machine_id: &str,
        new_tap_ifindex: Option<u32>,
        guest_machine_id: Option<String>,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        m.identity.tap_ifindex = new_tap_ifindex;
        if let Some(ifindex) = new_tap_ifindex {
            self.ifindex_to_machine
                .insert(ifindex, machine_id.to_owned());
        }
        let epoch_id = m
            .open_epoch(EpochTrigger::Wake, at_ms, guest_machine_id)
            .epoch_id;
        Ok(epoch_id)
    }

    /// Triggered on machine stop/removal.
    pub fn on_stop(
        &mut self,
        machine_id: &str,
        final_sample: Option<RawSample>,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        if let Some(sample) = final_sample {
            self.record_sample(machine_id, sample)?;
        }
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        if let Some(ifindex) = m.identity.tap_ifindex.take() {
            self.ifindex_to_machine.remove(&ifindex);
        }
        m.seal_active(SealReason::Stop, at_ms)
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))
    }

    pub fn machine_by_ifindex(&self, ifindex: u32) -> Option<&MachineIdentity> {
        let id = self.ifindex_to_machine.get(&ifindex)?;
        self.machines.get(id).map(|m| &m.identity)
    }

    pub fn machine_identity(&self, machine_id: &str) -> Option<&MachineIdentity> {
        self.machines.get(machine_id).map(|m| &m.identity)
    }

    pub fn machine_epochs(&self, machine_id: &str) -> Option<&[UsageEpoch]> {
        self.machines.get(machine_id).map(|m| m.epochs.as_slice())
    }

    pub fn machine_totals(&self, machine_id: &str) -> Option<ResourceCounters> {
        self.machines.get(machine_id).map(MachineLedger::total_counters)
    }

    pub fn active_epoch_id(&self, machine_id: &str) -> Option<u64> {
        self.machines
            .get(machine_id)
            .and_then(|m| m.active_epoch().map(|e| e.epoch_id))
    }

    pub fn all_machines(&self) -> Vec<(&MachineIdentity, &[UsageEpoch], ResourceCounters)> {
        self.machines
            .values()
            .map(|m| (&m.identity, m.epochs.as_slice(), m.total_counters()))
            .collect()
    }

    /// Aggregate exact billing summaries grouped by tenant.
    pub fn tenant_summaries(&self) -> Vec<TenantBillingSummary> {
        let mut by_tenant: BTreeMap<String, TenantBillingSummary> = BTreeMap::new();
        for m in self.machines.values() {
            let entry = by_tenant
                .entry(m.identity.tenant.clone())
                .or_insert_with(|| TenantBillingSummary {
                    tenant: m.identity.tenant.clone(),
                    machine_count: 0,
                    epoch_count: 0,
                    totals: ResourceCounters::default(),
                });
            entry.machine_count += 1;
            entry.epoch_count += m.epochs.len();
            entry.totals.add_assign(&m.total_counters());
        }
        by_tenant.into_values().collect()
    }

    /// Compute grand total across all machines (used to verify conservation / zero double-counting).
    pub fn cluster_totals(&self) -> ResourceCounters {
        let mut total = ResourceCounters::default();
        for m in self.machines.values() {
            total.add_assign(&m.total_counters());
        }
        total
    }
}

fn delta_or_reset(prev: u64, curr: u64) -> u64 {
    if curr >= prev {
        curr - prev
    } else {
        curr
    }
}
