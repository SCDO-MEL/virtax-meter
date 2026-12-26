pub mod ledger;
pub mod metrics;
pub mod model;
pub mod policy;

#[cfg(test)]
mod tests {
    use super::ledger::LineageLedger;
    use super::metrics::{render_billing_tree, render_prometheus};
    use super::model::{AnomalyFlag, MachineIdentity, RawSample};
    use super::policy::{EgressPolicy, parse_dns_qname, parse_tls_sni};
    use meter_common::virtax_tap_name;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    fn mk_identity(id: &str, name: &str, tenant: &str, ifindex: u32) -> MachineIdentity {
        MachineIdentity {
            machine_id: id.to_owned(),
            name: name.to_owned(),
            tenant: tenant.to_owned(),
            network: "default".to_owned(),
            overlay_ip: Some(format!("10.64.0.{ifindex}")),
            tap_name: virtax_tap_name("vx", id, "eth0"),
            tap_ifindex: Some(ifindex),
            vmm_pid: Some(1000 + ifindex),
            vcpus: 2,
            memory_bytes: 512 * 1024 * 1024,
            parent_machine_id: None,
            source_point_id: None,
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn fork_three_clones_and_sleep_wake_zero_double_counting() {
        let mut ledger = LineageLedger::new();

        // 1. Boot base VM and accumulate 1000 TX / 500 RX / 20ms vCPU
        ledger.on_boot(mk_identity("m-base", "base", "acme", 10), 1000, Some("gid-base".into()));
        ledger.record_sample("m-base", RawSample {
            ifindex: 10, tx_bytes: 1000, tx_packets: 10, rx_bytes: 500, rx_packets: 5,
            vcpu_ns: 20_000_000, vm_exits: 100, sampled_at_ms: 2000,
        }).unwrap();

        // 2. Capture Point p-1 (before-capture flushes +200 TX -> 1200 total pre-capture)
        ledger.on_before_capture("m-base", "p-1".into(), Some(RawSample {
            ifindex: 10, tx_bytes: 1200, tx_packets: 12, rx_bytes: 600, rx_packets: 6,
            vcpu_ns: 25_000_000, vm_exits: 120, sampled_at_ms: 3000,
        }), 3000).unwrap();

        // Parent continues running on SAME tap (cumulative raw = 1500 -> post-capture delta = 300!)
        ledger.record_sample("m-base", RawSample {
            ifindex: 10, tx_bytes: 1500, tx_packets: 15, rx_bytes: 700, rx_packets: 7,
            vcpu_ns: 30_000_000, vm_exits: 150, sampled_at_ms: 4000,
        }).unwrap();

        // 3. Fork 3 clones from p-1: each gets fresh guest machine-id & starts at 0
        for (i, tx) in [(1_u32, 400_u64), (2, 700), (3, 900)] {
            let cid = format!("m-clone-{i}");
            ledger.on_after_start_from_point(
                mk_identity(&cid, &format!("clone-{i}"), "acme", 20 + i),
                "p-1",
                format!("gid-clone-{i}"),
                5000 + u64::from(i),
            ).unwrap();
            ledger.record_sample(&cid, RawSample {
                ifindex: 20 + i, tx_bytes: tx, tx_packets: 4, rx_bytes: 100, rx_packets: 2,
                vcpu_ns: 10_000_000, vm_exits: 50, sampled_at_ms: 6000,
            }).unwrap();
        }

        // 4. Hibernate base VM, then wake on NEW tap ifindex 99 with reset raw counters (250 TX)
        ledger.on_hibernate("m-base", None, 7000).unwrap();
        ledger.on_after_wake("m-base", Some(99), Some("gid-base".into()), 8000).unwrap();
        ledger.record_sample("m-base", RawSample {
            ifindex: 99, tx_bytes: 250, tx_packets: 3, rx_bytes: 100, rx_packets: 1,
            vcpu_ns: 5_000_000, vm_exits: 25, sampled_at_ms: 9000,
        }).unwrap();

        // Verify exact conservation:
        // m-base = 1200 (epoch 0) + 300 (epoch 1) + 250 (epoch 2) = 1750 TX
        // clones = 400 + 700 + 900 = 2000 TX
        // cluster total = 3750 TX (zero double-counting of the 1200 pre-capture bytes!)
        assert_eq!(ledger.machine_totals("m-base").unwrap().tx_bytes, 1750);
        assert_eq!(ledger.machine_epochs("m-base").unwrap().len(), 3);
        assert_eq!(ledger.machine_totals("m-clone-1").unwrap().tx_bytes, 400);
        assert_eq!(ledger.machine_totals("m-clone-2").unwrap().tx_bytes, 700);
        assert_eq!(ledger.machine_totals("m-clone-3").unwrap().tx_bytes, 900);
        assert_eq!(ledger.cluster_totals().tx_bytes, 3750);

        let prom = render_prometheus(&ledger);
        assert!(prom.contains("virtax_vm_tx_bytes_total"));
        assert!(prom.contains("parent_id=\"m-base\""));

        let tree = render_billing_tree(&ledger);
        assert!(tree.contains("CLUSTER TOTAL (zero double-count): tx=3750B"));
    }

    #[test]
    fn egress_policy_and_protocol_parsers() {
        let policy = EgressPolicy::default();
        let flags = policy.evaluate(
            Ipv4Addr::new(169, 254, 169, 254),
            22,
            Some("evil.pastebin.com"),
            None,
            Some(25 * 1024 * 1024),
        );
        assert_eq!(flags.len(), 4);
        assert!(matches!(flags[0], AnomalyFlag::DeniedCidr { .. }));
        assert!(matches!(flags[1], AnomalyFlag::UnexpectedPort { port: 22 }));
        assert!(matches!(flags[2], AnomalyFlag::SuspiciousDomain { .. }));
        assert!(matches!(flags[3], AnomalyFlag::ExfilBurst { .. }));

        // Minimal DNS query for "api.virtax.dev"
        let mut dns = vec![0u8; 12];
        dns[5] = 1; // qdcount = 1
        dns.extend_from_slice(&[3, b'a', b'p', b'i', 6, b'v', b'i', b'r', b't', b'a', b'x', 3, b'd', b'e', b'v', 0]);
        assert_eq!(parse_dns_qname(&dns).as_deref(), Some("api.virtax.dev"));

        // Minimal TLS ClientHello with SNI "api.virtax.dev"
        let host = b"api.virtax.dev";
        let sni_ext_len = (5 + host.len()) as u16;
        let list_len = (3 + host.len()) as u16;
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03];
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&[0, 2, 0x13, 0x01]); // cipher suites
        ch.extend_from_slice(&[1, 0]); // compression
        let exts_len = 4 + sni_ext_len;
        ch.extend_from_slice(&exts_len.to_be_bytes());
        ch.extend_from_slice(&0u16.to_be_bytes()); // SNI ext type
        ch.extend_from_slice(&sni_ext_len.to_be_bytes());
        ch.extend_from_slice(&list_len.to_be_bytes());
        ch.push(0x00); // host_name
        ch.extend_from_slice(&(host.len() as u16).to_be_bytes());
        ch.extend_from_slice(host);
        assert_eq!(parse_tls_sni(&ch).as_deref(), Some("api.virtax.dev"));
    }
}
