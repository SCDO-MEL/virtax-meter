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
pub const REASON_RATE_LIMITED: u8 = 1 << 2;

pub const FLOW_DIR_EGRESS: u8 = 0;
pub const FLOW_DIR_INGRESS: u8 = 1;

pub const ACTION_ALLOW_TCP_SYN: u8 = 1;
pub const ACTION_DROP_CIDR: u8 = 2;
pub const ACTION_DROP_RATE: u8 = 3;
pub const ACTION_DROP_PORT: u8 = 4;

#[cfg(feature = "std")]
pub mod sha256;

/// Deterministic tap name calculation matching Virtax's `worker/bin/src/vmm.rs:270`.
#[cfg(feature = "std")]
pub fn virtax_tap_name(prefix: &str, machine: &str, net: &str) -> String {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in machine
        .bytes()
        .chain(core::iter::once(b'/'))
        .chain(net.bytes())
    {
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
    pub tx_throttled_packets: u64,
    pub tx_throttled_bytes: u64,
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

/// One aggregated KVM VM-exit reason bucket (matches C `struct kvm_exit_stat`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub struct KvmExitStat {
    pub reason: u32,
    pub _pad: u32,
    pub count: u64,
}

/// Decode an Intel VMX basic exit reason (KVM `kvm_exit` tracepoint `exit_reason`,
/// masked to 16 bits) into a readable label. Unknown reasons render as `EXIT_<n>`.
#[cfg(feature = "std")]
pub fn kvm_exit_reason_label(reason: u32) -> String {
    let name = match reason {
        0 => "EXCEPTION_NMI",
        1 => "EXTERNAL_INTERRUPT",
        2 => "TRIPLE_FAULT",
        3 => "INIT_SIGNAL",
        4 => "STARTUP_IPI",
        5 => "IO_SMI",
        6 => "OTHER_SMI",
        7 => "INTERRUPT_WINDOW",
        8 => "NMI_WINDOW",
        9 => "TASK_SWITCH",
        10 => "CPUID",
        12 => "HLT",
        13 => "INVD",
        14 => "INVLPG",
        15 => "RDPMC",
        16 => "RDTSC",
        18 => "VMCALL",
        19 => "VMCLEAR",
        20 => "VMLAUNCH",
        21 => "VMPTRLD",
        22 => "VMPTRST",
        23 => "VMREAD",
        24 => "VMRESUME",
        25 => "VMWRITE",
        26 => "VMXOFF",
        27 => "VMXON",
        28 => "CR_ACCESS",
        29 => "DR_ACCESS",
        30 => "IO_INSTRUCTION",
        31 => "MSR_READ",
        32 => "MSR_WRITE",
        33 => "INVALID_STATE",
        34 => "MSR_LOAD_FAIL",
        36 => "MWAIT_INSTRUCTION",
        37 => "MONITOR_TRAP_FLAG",
        39 => "MONITOR_INSTRUCTION",
        40 => "PAUSE_INSTRUCTION",
        41 => "MACHINE_CHECK",
        43 => "TPR_BELOW_THRESHOLD",
        44 => "APIC_ACCESS",
        45 => "EOI_INDUCED",
        46 => "GDTR_IDTR",
        47 => "LDTR_TR",
        48 => "EPT_VIOLATION",
        49 => "EPT_MISCONFIG",
        50 => "INVEPT",
        51 => "RDTSCP",
        52 => "PREEMPTION_TIMER",
        53 => "INVVPID",
        54 => "WBINVD",
        55 => "XSETBV",
        56 => "APIC_WRITE",
        57 => "RDRAND",
        58 => "INVPCID",
        59 => "VMFUNC",
        60 => "ENCLS",
        61 => "RDSEED",
        62 => "PML_FULL",
        63 => "XSAVES",
        64 => "XRSTORS",
        _ => return format!("EXIT_{reason}"),
    };
    name.to_owned()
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

/// Compact real-time kernel flow & policy-drop event emitted from `flow_events` ringbuf
/// (matches C `struct flow_event`, 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowEventRaw {
    pub ts_ns: u64,
    pub ifindex: u32,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub bytes: u32,
    pub proto: u8,
    pub direction: u8,
    pub action: u8,
    pub pad: u8,
}

/// Human-readable label for a kernel `flow_event.action` code.
pub fn flow_action_label(action: u8) -> &'static str {
    match action {
        ACTION_ALLOW_TCP_SYN => "ALLOW_SYN",
        ACTION_DROP_CIDR => "DROP_CIDR",
        ACTION_DROP_RATE => "DROP_RATE",
        ACTION_DROP_PORT => "DROP_PORT",
        _ => "UNKNOWN",
    }
}

/// Constant-time byte-slice comparison for Bearer token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

    #[test]
    fn abi_layouts_match_c_structs() {
        assert_eq!(core::mem::size_of::<TapCounters>(), 72);
        assert_eq!(core::mem::offset_of!(TapCounters, tx_throttled_packets), 48);
        assert_eq!(core::mem::offset_of!(TapCounters, tx_throttled_bytes), 56);
        assert_eq!(core::mem::offset_of!(TapCounters, last_seen_ns), 64);
        assert_eq!(core::mem::size_of::<KvmExitStat>(), 16);
        assert_eq!(core::mem::offset_of!(KvmExitStat, count), 8);
        assert_eq!(core::mem::size_of::<KvmCounters>(), 24);
        assert_eq!(core::mem::size_of::<FlowEventRaw>(), 32);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, ifindex), 8);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, src_ip), 12);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, dst_ip), 16);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, src_port), 20);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, dst_port), 22);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, bytes), 24);
        assert_eq!(core::mem::offset_of!(FlowEventRaw, action), 30);
    }

    #[test]
    fn constant_time_eq_checks_exact_match() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn flow_action_labels_decode_cleanly() {
        assert_eq!(flow_action_label(ACTION_ALLOW_TCP_SYN), "ALLOW_SYN");
        assert_eq!(flow_action_label(ACTION_DROP_CIDR), "DROP_CIDR");
        assert_eq!(flow_action_label(ACTION_DROP_RATE), "DROP_RATE");
        assert_eq!(flow_action_label(ACTION_DROP_PORT), "DROP_PORT");
        assert_eq!(flow_action_label(99), "UNKNOWN");
    }

    #[test]
    fn kvm_exit_reason_labels_decode_intel_vmx() {
        let expect = [
            (1, "EXTERNAL_INTERRUPT"),
            (10, "CPUID"),
            (12, "HLT"),
            (30, "IO_INSTRUCTION"),
            (31, "MSR_READ"),
            (32, "MSR_WRITE"),
            (48, "EPT_VIOLATION"),
            (49, "EPT_MISCONFIG"),
            (52, "PREEMPTION_TIMER"),
            (56, "APIC_WRITE"),
        ];
        for (n, label) in expect {
            assert_eq!(kvm_exit_reason_label(n), label);
        }
        assert_eq!(kvm_exit_reason_label(11), "EXIT_11");
        assert_eq!(kvm_exit_reason_label(999), "EXIT_999");
    }

    fn sealed_chain(n: u64) -> String {
        let mut out = String::new();
        let mut prev = sha256::AUDIT_GENESIS_HASH.to_owned();
        for seq in 1..=n {
            let mut rec = serde_json::json!({
                "ts_ms": 1_000 + seq,
                "machine_id": "m_base",
                "dst_ip": "169.254.169.254",
                "dst_port": 22,
                "enforced": true,
            });
            prev = sha256::seal_audit_record(&mut rec, seq, &prev).unwrap();
            out.push_str(&serde_json::to_string(&rec).unwrap());
            out.push('\n');
        }
        out
    }

    #[test]
    fn audit_hash_chain_verifies_and_detects_tampering() {
        let log = sealed_chain(5);
        let report = sha256::verify_audit_log(&log).unwrap();
        assert_eq!(report.records, 5);
        assert_eq!(report.head.len(), 64);
        assert_eq!(sha256::resume_audit_chain(&log), (6, report.head.clone()));

        // Tamper with the payload of line 3 -> hash mismatch on line 3.
        let mut lines: Vec<String> = log.lines().map(str::to_owned).collect();
        lines[2] = lines[2].replace("169.254.169.254", "10.0.0.1");
        let tampered = lines.join("\n");
        let (line, why) = sha256::verify_audit_log(&tampered).unwrap_err();
        assert_eq!(line, 3);
        assert!(why.contains("hash mismatch"), "{why}");

        // Delete line 2 -> seq / prev_hash break on the following line.
        let mut lines: Vec<String> = log.lines().map(str::to_owned).collect();
        lines.remove(1);
        let (line, _) = sha256::verify_audit_log(&lines.join("\n")).unwrap_err();
        assert_eq!(line, 2);

        // Recompute nothing but alter stored hash on last line.
        let mut lines: Vec<String> = log.lines().map(str::to_owned).collect();
        let mut v: serde_json::Value = serde_json::from_str(&lines[4]).unwrap();
        v["hash"] = serde_json::Value::from("ff".repeat(32));
        lines[4] = serde_json::to_string(&v).unwrap();
        let (line, _) = sha256::verify_audit_log(&lines.join("\n")).unwrap_err();
        assert_eq!(line, 5);

        // Empty log is valid with the genesis head.
        let empty = sha256::verify_audit_log("").unwrap();
        assert_eq!(empty.records, 0);
        assert_eq!(empty.head, sha256::AUDIT_GENESIS_HASH);
    }
}
