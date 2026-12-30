use crate::model::{
    EpochTrigger, KvmExitReasonCount, MachineIdentity, PolicyMode, RateLimit, RawSample,
    ResourceCounters, SealReason, TenantBillingSummary, UsageEpoch,
};
use meter_common::kvm_exit_reason_label;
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
    policy_mode: PolicyMode,
    rate_limit: RateLimit,
    kvm_exit_reasons: BTreeMap<u32, u64>,
    epochs: Vec<UsageEpoch>,
    active_epoch_idx: Option<usize>,
    next_epoch_id: u64,
}

impl MachineLedger {
    fn new(identity: MachineIdentity, policy_mode: PolicyMode) -> Self {
        Self {
            identity,
            policy_mode,
            rate_limit: RateLimit::default(),
            kvm_exit_reasons: BTreeMap::new(),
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

#[derive(Default)]
pub struct LineageLedger {
    machines: BTreeMap<String, MachineLedger>,
    points: BTreeMap<String, PointRecord>,
    ifindex_to_machine: BTreeMap<u32, String>,
    default_policy_mode: PolicyMode,
    default_rate_limit: RateLimit,
}

impl LineageLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_policy_mode(mode: PolicyMode) -> Self {
        Self {
            default_policy_mode: mode,
            ..Self::default()
        }
    }

    pub fn default_policy_mode(&self) -> PolicyMode {
        self.default_policy_mode
    }

    pub fn set_default_policy_mode(&mut self, mode: PolicyMode) {
        self.default_policy_mode = mode;
    }

    pub fn set_policy_mode(
        &mut self,
        machine_id: &str,
        mode: PolicyMode,
    ) -> Result<Option<u32>, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        m.policy_mode = mode;
        Ok(m.identity.tap_ifindex)
    }

    pub fn set_all_policy_mode(&mut self, mode: PolicyMode) -> Vec<(String, Option<u32>)> {
        self.default_policy_mode = mode;
        let mut updated = Vec::with_capacity(self.machines.len());
        for (id, m) in &mut self.machines {
            m.policy_mode = mode;
            updated.push((id.clone(), m.identity.tap_ifindex));
        }
        updated
    }

    /// Set (or with rate 0 clear) the per-microVM token-bucket rate limit.
    /// Returns the machine's current tap ifindex (if attached) so the caller can program the kernel map.
    pub fn set_rate_limit(
        &mut self,
        machine_id: &str,
        limit: RateLimit,
    ) -> Result<Option<u32>, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        m.rate_limit = if limit.is_limited() {
            RateLimit::new(limit.rate_bytes_per_sec, limit.burst_bytes)
        } else {
            RateLimit::default()
        };
        Ok(m.identity.tap_ifindex)
    }

    pub fn set_all_rate_limit(&mut self, limit: RateLimit) -> Vec<(String, Option<u32>)> {
        let normalized = if limit.is_limited() {
            RateLimit::new(limit.rate_bytes_per_sec, limit.burst_bytes)
        } else {
            RateLimit::default()
        };
        self.default_rate_limit = normalized;
        let mut updated = Vec::with_capacity(self.machines.len());
        for (id, m) in &mut self.machines {
            m.rate_limit = normalized;
            updated.push((id.clone(), m.identity.tap_ifindex));
        }
        updated
    }

    pub fn rate_limit(&self, machine_id: &str) -> RateLimit {
        self.machines
            .get(machine_id)
            .map(|m| m.rate_limit)
            .unwrap_or(self.default_rate_limit)
    }

    /// Record a cluster-wide point -> source machine mapping (e.g. captured on another worker).
    pub fn register_point_parent(&mut self, point_id: String, source_machine_id: String) {
        self.points.entry(point_id.clone()).or_insert(PointRecord {
            point_id,
            source_machine_id,
            _captured_at_ms: 0,
            _sealed_epoch_id: 0,
        });
    }

    /// Walk parent_machine_id up to the root machine of this lineage family.
    pub fn lineage_root(&self, machine_id: &str) -> String {
        let mut cur = machine_id.to_owned();
        let mut depth = 0;
        while depth < 32 {
            let parent = self
                .machines
                .get(&cur)
                .and_then(|m| m.identity.parent_machine_id.as_deref())
                .or_else(|| {
                    self.machines
                        .get(&cur)
                        .and_then(|m| m.identity.source_point_id.as_deref())
                        .and_then(|pt| self.points.get(pt).map(|p| p.source_machine_id.as_str()))
                });
            match parent {
                Some(p) if p != cur => {
                    cur = p.to_owned();
                    depth += 1;
                }
                _ => break,
            }
        }
        cur
    }

    /// Replace the latest per-reason KVM VM-exit profile for a machine.
    pub fn set_kvm_exit_reasons(
        &mut self,
        machine_id: &str,
        reasons: &[(u32, u64)],
    ) -> Result<(), LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        m.kvm_exit_reasons = reasons.iter().copied().filter(|&(_, c)| c > 0).collect();
        Ok(())
    }

    /// All KVM VM-exit reasons for a machine, sorted by count descending (ties: reason ascending).
    pub fn kvm_exit_reasons(&self, machine_id: &str) -> Vec<KvmExitReasonCount> {
        let Some(m) = self.machines.get(machine_id) else {
            return Vec::new();
        };
        let mut v: Vec<KvmExitReasonCount> = m
            .kvm_exit_reasons
            .iter()
            .map(|(&reason, &count)| KvmExitReasonCount {
                reason,
                label: kvm_exit_reason_label(reason),
                count,
            })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then(a.reason.cmp(&b.reason)));
        v
    }

    pub fn top_kvm_exit_reasons(&self, machine_id: &str, n: usize) -> Vec<KvmExitReasonCount> {
        let mut v = self.kvm_exit_reasons(machine_id);
        v.truncate(n);
        v
    }

    pub fn policy_mode(&self, machine_id: &str) -> PolicyMode {
        self.machines
            .get(machine_id)
            .map(|m| m.policy_mode)
            .unwrap_or(self.default_policy_mode)
    }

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
        let mut entry = MachineLedger::new(identity, self.default_policy_mode);
        entry.rate_limit = self.default_rate_limit;
        let epoch_id = entry
            .open_epoch(EpochTrigger::Boot, at_ms, guest_machine_id)
            .epoch_id;
        self.machines.insert(machine_id, entry);
        epoch_id
    }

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
                tx_dropped_packets: sample.tx_dropped_packets,
                tx_dropped_bytes: sample.tx_dropped_bytes,
                tx_throttled_packets: sample.tx_throttled_packets,
                tx_throttled_bytes: sample.tx_throttled_bytes,
                vcpu_ns: sample.vcpu_ns,
                vm_exits: sample.vm_exits,
                egress_flows: 0,
                egress_anomalies: 0,
            },
            Some(prev) if prev.ifindex != sample.ifindex => ResourceCounters {
                tx_bytes: sample.tx_bytes,
                tx_packets: sample.tx_packets,
                rx_bytes: sample.rx_bytes,
                rx_packets: sample.rx_packets,
                tx_dropped_packets: sample.tx_dropped_packets,
                tx_dropped_bytes: sample.tx_dropped_bytes,
                tx_throttled_packets: sample.tx_throttled_packets,
                tx_throttled_bytes: sample.tx_throttled_bytes,
                vcpu_ns: sample.vcpu_ns.saturating_sub(prev.vcpu_ns),
                vm_exits: sample.vm_exits.saturating_sub(prev.vm_exits),
                egress_flows: 0,
                egress_anomalies: 0,
            },
            Some(prev) => ResourceCounters {
                tx_bytes: delta_or_reset(prev.tx_bytes, sample.tx_bytes),
                tx_packets: delta_or_reset(prev.tx_packets, sample.tx_packets),
                rx_bytes: delta_or_reset(prev.rx_bytes, sample.rx_bytes),
                rx_packets: delta_or_reset(prev.rx_packets, sample.rx_packets),
                tx_dropped_packets: delta_or_reset(
                    prev.tx_dropped_packets,
                    sample.tx_dropped_packets,
                ),
                tx_dropped_bytes: delta_or_reset(prev.tx_dropped_bytes, sample.tx_dropped_bytes),
                tx_throttled_packets: delta_or_reset(
                    prev.tx_throttled_packets,
                    sample.tx_throttled_packets,
                ),
                tx_throttled_bytes: delta_or_reset(
                    prev.tx_throttled_bytes,
                    sample.tx_throttled_bytes,
                ),
                vcpu_ns: delta_or_reset(prev.vcpu_ns, sample.vcpu_ns),
                vm_exits: delta_or_reset(prev.vm_exits, sample.vm_exits),
                egress_flows: 0,
                egress_anomalies: 0,
            },
        };

        epoch.counters.add_assign(&delta);
        epoch.last_raw = Some(sample);
        m.identity.tap_ifindex = Some(sample.ifindex);
        self.ifindex_to_machine
            .insert(sample.ifindex, machine_id.to_owned());
        Ok(delta)
    }

    /// Install `baseline` as the active epoch's counter baseline without billing it.
    ///
    /// Used when the daemon restarts and reuses pinned BPF maps: the surviving kernel
    /// counters already include usage that the previous process billed, and the rebuilt
    /// in-memory ledger has no `last_raw`. Without a baseline the first `record_sample`
    /// would bill the whole surviving cumulative value again.
    ///
    /// The baseline is only installed while the active epoch has not recorded any sample
    /// yet (`last_raw == None`), so it never rewrites an epoch that is already tracking
    /// deltas. Returns `Ok(true)` when the baseline was installed, `Ok(false)` otherwise.
    pub fn seed_restart_baseline(
        &mut self,
        machine_id: &str,
        baseline: RawSample,
    ) -> Result<bool, LedgerError> {
        let m = self
            .machines
            .get_mut(machine_id)
            .ok_or_else(|| LedgerError::UnknownMachine(machine_id.to_owned()))?;
        let epoch = m
            .active_epoch_mut()
            .ok_or_else(|| LedgerError::NoActiveEpoch(machine_id.to_owned()))?;
        if epoch.last_raw.is_some() {
            return Ok(false);
        }
        epoch.last_raw = Some(baseline);
        m.identity.tap_ifindex = Some(baseline.ifindex);
        self.ifindex_to_machine
            .insert(baseline.ifindex, machine_id.to_owned());
        Ok(true)
    }

    /// Whether the machine's active epoch already has a counter baseline (`last_raw`).
    pub fn has_sample_baseline(&self, machine_id: &str) -> bool {
        self.machines
            .get(machine_id)
            .and_then(MachineLedger::active_epoch)
            .is_some_and(|e| e.last_raw.is_some())
    }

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
        if let Some(active) = m.active_epoch_mut() {
            active.last_raw = last_raw;
        }
        Ok(new_epoch_id)
    }

    pub fn on_after_start_from_point(
        &mut self,
        mut identity: MachineIdentity,
        point_id: &str,
        new_guest_machine_id: String,
        at_ms: u64,
    ) -> Result<u64, LedgerError> {
        let inherited_mode = if let Some(point) = self.points.get(point_id) {
            identity.parent_machine_id = Some(point.source_machine_id.clone());
            identity.source_point_id = Some(point.point_id.clone());
            self.machines
                .get(&point.source_machine_id)
                .map(|m| m.policy_mode)
                .unwrap_or(self.default_policy_mode)
        } else {
            identity.source_point_id = Some(point_id.to_owned());
            self.default_policy_mode
        };
        let machine_id = identity.machine_id.clone();
        if let Some(ifindex) = identity.tap_ifindex {
            self.ifindex_to_machine.insert(ifindex, machine_id.clone());
        }
        let inherited_limit = identity
            .parent_machine_id
            .as_deref()
            .and_then(|p| self.machines.get(p))
            .map(|m| m.rate_limit)
            .unwrap_or(self.default_rate_limit);
        let mut entry = MachineLedger::new(identity, inherited_mode);
        entry.rate_limit = inherited_limit;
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
        self.machines
            .get(machine_id)
            .map(MachineLedger::total_counters)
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

    pub fn cluster_totals(&self) -> ResourceCounters {
        let mut total = ResourceCounters::default();
        for m in self.machines.values() {
            total.add_assign(&m.total_counters());
        }
        total
    }
}

fn delta_or_reset(prev: u64, curr: u64) -> u64 {
    if curr >= prev { curr - prev } else { curr }
}
