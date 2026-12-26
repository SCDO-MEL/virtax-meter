#![cfg_attr(not(feature = "std"), no_std)]

//! Shared ABI types between the host eBPF dataplane (`ebpf/virtax_meter.bpf.c`)
//! and the `virtax-meter` userspace daemon/services.

pub const DEVICE_NAME_MAX: usize = 15;
pub const PAYLOAD_SAMPLE_LEN: usize = 384;

/// Deterministic tap name calculation matching Virtax's `worker/bin/src/vmm.rs:270`.
///
/// `format!("{prefix}{fnv1a32(\"{machine}/{net}\"):08x}")`, truncated to 15 chars.
#[cfg(feature = "std")]
pub fn virtax_tap_name(prefix: &str, machine: &str, net: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in machine.bytes().chain(core::iter::once(b'/')).chain(net.bytes()) {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    let mut name = format!("{prefix}{hash:08x}");
    name.truncate(DEVICE_NAME_MAX);
    name
}

/// Per-tap lock-free eBPF counter value (matches C `struct tap_counters`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct TapCounters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub last_seen_ns: u64,
}

/// Per-VMM TGID KVM vCPU execution counters (matches C `struct kvm_counters`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct KvmCounters {
    pub vcpu_run_ns: u64,
    pub vm_exits: u64,
    pub last_entry_ns: u64,
}

/// Egress flow event emitted from `virtax_meter_tx` via BPF ringbuf
/// (matches C `struct egress_event`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EgressEventRaw {
    pub ts_ns: u64,
    pub ifindex: u32,
    pub src_ip_v4: u32,
    pub dst_ip_v4: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub sample_len: u16,
    pub pkt_len: u32,
    pub payload_sample: [u8; PAYLOAD_SAMPLE_LEN],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tap_name_matches_virtax_fnv1a() {
        let name = virtax_tap_name("vx", "m", "eth0");
        assert!(name.starts_with("vx"));
        assert_eq!(name.len(), 10);
        // Verify exact FNV-1a 32-bit of "m/eth0"
        let expected_hash: u32 = b"m/eth0".iter().fold(0x811c_9dc5_u32, |h, &b| {
            (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
        });
        assert_eq!(name, format!("vx{expected_hash:08x}"));
    }

    #[test]
    fn tap_name_truncates_to_15_chars() {
        let name = virtax_tap_name("virtaxtap-", "machine-123", "eth0");
        assert_eq!(name.len(), 15);
    }
}
