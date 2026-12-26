#![cfg_attr(not(feature = "std"), no_std)]

//! Shared ABI types between the host eBPF dataplane (`ebpf/virtax_meter.bpf.c`)
//! and the `virtax-meter` userspace daemon/services.

pub const DEVICE_NAME_MAX: usize = 15;
pub const PAYLOAD_SAMPLE_LEN: usize = 384;

pub const POLICY_MODE_AUDIT: u32 = 0;
pub const POLICY_MODE_ENFORCE: u32 = 1;

pub const REASON_NONE: u8 = 0;
pub const REASON_DENIED_CIDR: u8 = 1 << 0;
pub const REASON_DENIED_PORT: u8 = 1 << 1;

/// Deterministic tap name calculation matching Virtax's `worker/bin/src/vmm.rs:270`.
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

/// Key for kernel `BPF_MAP_TYPE_LPM_TRIE` (`policy_deny_cidrs`).
/// `ipv4_be` is stored in network byte order (matching `iphdr::daddr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LpmIpv4Key {
    pub prefixlen: u32,
    pub ipv4_be: u32,
}

/// Parse an IPv4 CIDR string into a canonical masked `LpmIpv4Key`.
#[cfg(feature = "std")]
pub fn parse_cidr_lpm(cidr: &str) -> Option<LpmIpv4Key> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.parse().ok()?;
    let prefixlen: u32 = prefix_str.parse().ok()?;
    if prefixlen > 32 {
        return None;
    }
    let mask = if prefixlen == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefixlen)
    };
    let masked_host = u32::from(ip) & mask;
    let masked_ip = std::net::Ipv4Addr::from(masked_host);
    let ipv4_be = u32::from_ne_bytes(masked_ip.octets());
    Some(LpmIpv4Key { prefixlen, ipv4_be })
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
    pub tx_dropped_packets: u64,
    pub tx_dropped_bytes: u64,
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

/// Egress flow event emitted from `virtax_meter_tx` via BPF ringbuf.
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
    pub enforced: u8,
    pub policy_reason: u8,
    pub _pad: u16,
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

    #[test]
    fn lpm_ipv4_key_encoding_masks_and_matches_network_byte_order() {
        let k32 = parse_cidr_lpm("169.254.169.254/32").unwrap();
        assert_eq!(k32.prefixlen, 32);
        assert_eq!(k32.ipv4_be.to_ne_bytes(), [169, 254, 169, 254]);

        let k16 = parse_cidr_lpm("169.254.99.42/16").unwrap();
        assert_eq!(k16.prefixlen, 16);
        assert_eq!(k16.ipv4_be.to_ne_bytes(), [169, 254, 0, 0]);

        let k0 = parse_cidr_lpm("10.20.30.40/0").unwrap();
        assert_eq!(k0.prefixlen, 0);
        assert_eq!(k0.ipv4_be.to_ne_bytes(), [0, 0, 0, 0]);

        assert!(parse_cidr_lpm("169.254.169.254/33").is_none());
        assert!(parse_cidr_lpm("not-an-ip/24").is_none());
    }
}
