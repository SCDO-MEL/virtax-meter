pub mod ledger;
pub mod metrics;
pub mod model;
pub mod policy;
pub mod proc_metrics;

#[cfg(test)]
mod tests {
    use super::ledger::LineageLedger;
    use super::metrics::{render_billing_tree, render_prometheus};
    use super::model::{AnomalyFlag, MachineIdentity, PolicyMode, RawSample};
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

        ledger.on_boot(
            mk_identity("m_base", "base", "acme", 10),
            1_000,
            Some("g-base".into()),
        );
        ledger
            .record_sample(
                "m_base",
                RawSample {
                    ifindex: 10,
                    tx_bytes: 1_000,
                    tx_packets: 10,
                    rx_bytes: 500,
                    rx_packets: 5,
                    vcpu_ns: 20_000_000,
                    vm_exits: 100,
                    sampled_at_ms: 2_000,
                    ..Default::default()
                },
            )
            .unwrap();

        ledger
            .on_before_capture(
                "m_base",
                "pt_1".into(),
                Some(RawSample {
                    ifindex: 10,
                    tx_bytes: 1_500,
                    tx_packets: 15,
                    rx_bytes: 700,
                    rx_packets: 7,
                    vcpu_ns: 30_000_000,
                    vm_exits: 150,
                    sampled_at_ms: 3_000,
                    ..Default::default()
                }),
                3_000,
            )
            .unwrap();

        ledger
            .record_sample(
                "m_base",
                RawSample {
                    ifindex: 10,
                    tx_bytes: 1_800,
                    tx_packets: 18,
                    rx_bytes: 900,
                    rx_packets: 9,
                    vcpu_ns: 35_000_000,
                    vm_exits: 175,
                    sampled_at_ms: 4_000,
                    ..Default::default()
                },
            )
            .unwrap();

        for (i, cid) in ["m_c1", "m_c2", "m_c3"].iter().enumerate() {
            let ifx = 20 + i as u32;
            ledger
                .on_after_start_from_point(
                    mk_identity(cid, cid, "acme", ifx),
                    "pt_1",
                    format!("g-{cid}"),
                    5_000,
                )
                .unwrap();
            ledger
                .record_sample(
                    cid,
                    RawSample {
                        ifindex: ifx,
                        tx_bytes: 200,
                        tx_packets: 2,
                        rx_bytes: 100,
                        rx_packets: 1,
                        vcpu_ns: 5_000_000,
                        vm_exits: 25,
                        sampled_at_ms: 6_000,
                        ..Default::default()
                    },
                )
                .unwrap();
        }

        ledger.on_hibernate("m_c1", None, 7_000).unwrap();
        ledger
            .on_after_wake("m_c1", Some(99), Some("g-m_c1".into()), 8_000)
            .unwrap();
        ledger
            .record_sample(
                "m_c1",
                RawSample {
                    ifindex: 99,
                    tx_bytes: 400,
                    tx_packets: 4,
                    rx_bytes: 250,
                    rx_packets: 3,
                    vcpu_ns: 10_000_000,
                    vm_exits: 50,
                    sampled_at_ms: 9_000,
                    ..Default::default()
                },
            )
            .unwrap();

        assert_eq!(ledger.machine_totals("m_base").unwrap().tx_bytes, 1_800);
        assert_eq!(ledger.machine_totals("m_c1").unwrap().tx_bytes, 600);
        assert_eq!(ledger.cluster_totals().tx_bytes, 2_800);

        let prom = render_prometheus(&ledger);
        assert!(prom.contains("virtax_vm_tx_bytes_total"));
        assert!(prom.contains("parent_id=\"m_base\""));
        let tree = render_billing_tree(&ledger);
        assert!(tree.contains("CLUSTER TOTAL (zero double-count): tx=2800B"));
    }

    #[test]
    fn policy_hot_reload_and_drop_accounting_survive_hibernate_wake() {
        let mut ledger = LineageLedger::new();
        ledger.on_boot(mk_identity("m_sec", "sec-vm", "acme", 42), 1_000, None);
        assert_eq!(ledger.policy_mode("m_sec"), PolicyMode::Audit);

        let ifx = ledger
            .set_policy_mode("m_sec", PolicyMode::Enforce)
            .unwrap();
        assert_eq!(ifx, Some(42));
        assert_eq!(ledger.policy_mode("m_sec"), PolicyMode::Enforce);

        ledger
            .record_sample(
                "m_sec",
                RawSample {
                    ifindex: 42,
                    tx_bytes: 1_000,
                    tx_packets: 10,
                    tx_dropped_packets: 3,
                    tx_dropped_bytes: 222,
                    sampled_at_ms: 2_000,
                    ..Default::default()
                },
            )
            .unwrap();

        ledger.on_hibernate("m_sec", None, 3_000).unwrap();
        ledger
            .on_after_wake("m_sec", Some(77), None, 4_000)
            .unwrap();
        assert_eq!(ledger.policy_mode("m_sec"), PolicyMode::Enforce);

        ledger
            .record_sample(
                "m_sec",
                RawSample {
                    ifindex: 77,
                    tx_bytes: 500,
                    tx_packets: 5,
                    tx_dropped_packets: 2,
                    tx_dropped_bytes: 148,
                    sampled_at_ms: 5_000,
                    ..Default::default()
                },
            )
            .unwrap();

        let totals = ledger.machine_totals("m_sec").unwrap();
        assert_eq!(totals.tx_dropped_packets, 5);
        assert_eq!(totals.tx_dropped_bytes, 370);

        let prom = render_prometheus(&ledger);
        assert!(prom.contains(
            "virtax_meter_tx_dropped_packets_total{machine_id=\"m_sec\",parent_id=\"none\"} 5"
        ));
        assert!(prom.contains(
            "virtax_meter_tx_dropped_bytes_total{machine_id=\"m_sec\",parent_id=\"none\"} 370"
        ));
        assert!(prom.contains("virtax_meter_policy_enforce{machine_id=\"m_sec\"} 1"));

        let mut pol = EgressPolicy::default();
        let (label, key) = pol.add_denied_cidr("10.99.88.77/24").unwrap();
        assert_eq!(label, "10.99.88.0/24");
        assert_eq!(key.prefixlen, 24);
        assert_eq!(key.ipv4_be.to_ne_bytes(), [10, 99, 88, 0]);
        assert!(pol.add_denied_port(2375));
        assert!(!pol.add_denied_port(2375));
        assert!(pol.remove_denied_port(2375));
        let (rm_label, _) = pol.remove_denied_cidr("10.99.88.0/24").unwrap();
        assert_eq!(rm_label, "10.99.88.0/24");
        assert!(
            !pol.denied_cidr_labels()
                .contains(&"10.99.88.0/24".to_owned())
        );
    }

    #[test]
    fn parse_dns_and_tls_sni_and_evaluate_policy() {
        let dns_pkt: &[u8] = &[
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'a', b'p',
            b'i', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01,
            0x00, 0x01,
        ];
        assert_eq!(parse_dns_qname(dns_pkt).as_deref(), Some("api.example.com"));

        let host = b"virtax.dev";
        let sni_ext_len = (5 + host.len()) as u16;
        let ext_total_len = 4 + sni_ext_len;
        let mut tls = vec![
            0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03,
        ];
        tls.extend_from_slice(&[0u8; 32]);
        tls.push(0);
        tls.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        tls.extend_from_slice(&[0x01, 0x00]);
        tls.extend_from_slice(&ext_total_len.to_be_bytes());
        tls.extend_from_slice(&[0x00, 0x00]);
        tls.extend_from_slice(&sni_ext_len.to_be_bytes());
        tls.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        tls.push(0x00);
        tls.extend_from_slice(&(host.len() as u16).to_be_bytes());
        tls.extend_from_slice(host);
        assert_eq!(parse_tls_sni(&tls).as_deref(), Some("virtax.dev"));

        let policy = EgressPolicy::default();
        let flags = policy.evaluate(
            Ipv4Addr::new(169, 254, 169, 254),
            22,
            Some("evil.pastebin.com"),
            None,
            None,
        );
        assert!(
            flags
                .iter()
                .any(|f| matches!(f, AnomalyFlag::DeniedCidr { .. }))
        );
        assert!(
            flags
                .iter()
                .any(|f| matches!(f, AnomalyFlag::UnexpectedPort { port: 22 }))
        );
        assert!(
            flags
                .iter()
                .any(|f| matches!(f, AnomalyFlag::SuspiciousDomain { .. }))
        );
    }

    #[test]
    fn rate_limit_inherited_on_point_fork_and_kept_across_hibernate_wake_rebind() {
        use super::model::RateLimit;
        let mut ledger = LineageLedger::new();
        ledger.on_boot(mk_identity("m_base", "base", "acme", 10), 1_000, None);

        // Configure 256 KiB/s with default burst (= rate).
        let ifx = ledger
            .set_rate_limit("m_base", RateLimit::new(256 * 1024, 0))
            .unwrap();
        assert_eq!(ifx, Some(10));
        assert_eq!(
            ledger.rate_limit("m_base"),
            RateLimit {
                rate_bytes_per_sec: 256 * 1024,
                burst_bytes: 256 * 1024
            }
        );
        assert!(
            ledger
                .set_rate_limit("missing", RateLimit::new(1, 1))
                .is_err()
        );

        ledger
            .on_before_capture("m_base", "pt_rl".into(), None, 2_000)
            .unwrap();
        ledger
            .on_after_start_from_point(
                mk_identity("m_clone", "clone", "acme", 20),
                "pt_rl",
                "g-clone".into(),
                3_000,
            )
            .unwrap();
        // Point clone inherits the parent's token bucket.
        assert_eq!(ledger.rate_limit("m_clone").rate_bytes_per_sec, 256 * 1024);

        // Changing the clone does not affect the parent.
        ledger
            .set_rate_limit("m_clone", RateLimit::new(64 * 1024, 128 * 1024))
            .unwrap();
        assert_eq!(ledger.rate_limit("m_base").rate_bytes_per_sec, 256 * 1024);
        assert_eq!(ledger.rate_limit("m_clone").burst_bytes, 128 * 1024);

        // Hibernate drops the tap; wake rebinds a new ifindex and keeps the limit.
        ledger.on_hibernate("m_clone", None, 4_000).unwrap();
        assert_eq!(
            ledger.machine_identity("m_clone").unwrap().tap_ifindex,
            None
        );
        assert_eq!(ledger.rate_limit("m_clone").rate_bytes_per_sec, 64 * 1024);
        ledger
            .on_after_wake("m_clone", Some(28), None, 5_000)
            .unwrap();
        assert_eq!(
            ledger.machine_identity("m_clone").unwrap().tap_ifindex,
            Some(28)
        );
        assert_eq!(
            ledger.rate_limit("m_clone"),
            RateLimit {
                rate_bytes_per_sec: 64 * 1024,
                burst_bytes: 128 * 1024
            }
        );

        // Clearing (rate 0) removes the limit.
        ledger
            .set_rate_limit("m_clone", RateLimit::default())
            .unwrap();
        assert!(!ledger.rate_limit("m_clone").is_limited());

        // A clone forked after clearing inherits "unlimited".
        ledger
            .on_before_capture("m_clone", "pt_rl2".into(), None, 6_000)
            .unwrap();
        ledger
            .on_after_start_from_point(
                mk_identity("m_clone2", "clone2", "acme", 30),
                "pt_rl2",
                "g-clone2".into(),
                7_000,
            )
            .unwrap();
        assert!(!ledger.rate_limit("m_clone2").is_limited());
    }

    #[test]
    fn throttled_counters_accumulate_across_tap_rebind_without_double_count() {
        let mut ledger = LineageLedger::new();
        ledger.on_boot(mk_identity("m_rl", "rl", "acme", 10), 1_000, None);
        ledger
            .record_sample(
                "m_rl",
                RawSample {
                    ifindex: 10,
                    tx_throttled_packets: 5,
                    tx_throttled_bytes: 500,
                    sampled_at_ms: 2_000,
                    ..Default::default()
                },
            )
            .unwrap();
        ledger
            .record_sample(
                "m_rl",
                RawSample {
                    ifindex: 10,
                    tx_throttled_packets: 8,
                    tx_throttled_bytes: 800,
                    sampled_at_ms: 3_000,
                    ..Default::default()
                },
            )
            .unwrap();
        ledger.on_hibernate("m_rl", None, 4_000).unwrap();
        ledger.on_after_wake("m_rl", Some(28), None, 5_000).unwrap();
        // New tap starts from zero kernel counters.
        ledger
            .record_sample(
                "m_rl",
                RawSample {
                    ifindex: 28,
                    tx_throttled_packets: 2,
                    tx_throttled_bytes: 200,
                    sampled_at_ms: 6_000,
                    ..Default::default()
                },
            )
            .unwrap();
        let t = ledger.machine_totals("m_rl").unwrap();
        assert_eq!(t.tx_throttled_packets, 10);
        assert_eq!(t.tx_throttled_bytes, 1_000);
    }

    #[test]
    fn kvm_exit_profile_top3_and_prometheus_v03_metrics() {
        use super::model::RateLimit;
        let mut ledger = LineageLedger::new();
        ledger.on_boot(mk_identity("m_kvm", "kvm", "acme", 10), 1_000, None);
        ledger
            .set_kvm_exit_reasons(
                "m_kvm",
                &[(12, 500), (1, 900), (48, 700), (30, 50), (31, 0), (200, 20)],
            )
            .unwrap();
        let top = ledger.top_kvm_exit_reasons("m_kvm", 3);
        let labels: Vec<&str> = top.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, vec!["EXTERNAL_INTERRUPT", "EPT_VIOLATION", "HLT"]);
        assert_eq!(ledger.kvm_exit_reasons("m_kvm").len(), 5);

        ledger
            .set_rate_limit("m_kvm", RateLimit::new(1_048_576, 2_097_152))
            .unwrap();
        ledger
            .record_sample(
                "m_kvm",
                RawSample {
                    ifindex: 10,
                    tx_throttled_packets: 3,
                    tx_throttled_bytes: 4_242,
                    sampled_at_ms: 2_000,
                    ..Default::default()
                },
            )
            .unwrap();
        let prom = render_prometheus(&ledger);
        assert!(prom.contains(
            "virtax_meter_tx_throttled_packets_total{machine_id=\"m_kvm\",parent_id=\"none\"} 3"
        ));
        assert!(prom.contains(
            "virtax_meter_tx_throttled_bytes_total{machine_id=\"m_kvm\",parent_id=\"none\"} 4242"
        ));
        assert!(prom.contains("virtax_meter_policy_rate_limit_bps{machine_id=\"m_kvm\"} 1048576"));
        assert!(prom.contains("virtax_meter_kvm_exits_total{machine_id=\"m_kvm\",reason=\"HLT\",reason_code=\"12\"} 500"));
        assert!(prom.contains("reason=\"EXIT_200\""));

        let bill = render_billing_tree(&ledger);
        assert!(bill.contains("KVM VM-exit top3: EXTERNAL_INTERRUPT=900 (#1), EPT_VIOLATION=700 (#48), HLT=500 (#12)"), "{bill}");
        assert!(
            bill.contains("Rate limit: 1048576 B/s burst=2097152 B"),
            "{bill}"
        );
    }
}
