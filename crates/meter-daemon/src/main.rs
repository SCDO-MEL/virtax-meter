mod bpf_ffi;

use bpf_ffi::LiveBpf;
use meter_common::sha256::{resume_audit_chain, seal_audit_record, verify_audit_log};
use meter_common::{
    EgressEventRaw, REASON_DENIED_CIDR, REASON_DENIED_PORT, REASON_RATE_LIMITED, virtax_tap_name,
};
use meter_core::ledger::LineageLedger;
use meter_core::metrics::{render_billing_tree, render_prometheus};
use meter_core::model::{EgressAuditRecord, MachineIdentity, PolicyMode, RateLimit, RawSample};
use meter_core::policy::{EgressPolicy, parse_dns_qname, parse_tls_sni};
use meter_hub::http_client::{http_request, join_url};
use meter_hub::model::{
    AuditHead, BpfProgStat, FleetDesiredPolicy, IngestResponse, WorkerIngestPayload,
    WorkerVmSnapshot,
};
use meter_services::{GuestHook, handle_guest_hook};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

struct DaemonState {
    ledger: LineageLedger,
    policy: EgressPolicy,
    recent_audit: VecDeque<EgressAuditRecord>,
    audit_log_path: String,
    known_points: BTreeSet<String>,
    machine_phases: BTreeMap<String, String>,
    attached_ifindexes: BTreeMap<String, u32>,
    /// Next sequence number and current head hash of the SHA-256 hash-chained audit log.
    audit_next_seq: u64,
    audit_head_hash: String,
    audit_records: u64,
    node_id: String,
    policy_epoch: u64,
    point_parents: BTreeMap<String, String>,
    started_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read_ifindex(tap_name: &str) -> Option<u32> {
    let path = format!("/sys/class/net/{tap_name}/ifindex");
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn find_vmm_pid_for_tap(tap_name: &str) -> Option<u32> {
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let pid_str = entry.file_name();
        let Ok(pid) = pid_str.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() != "virtax-vmm" {
            continue;
        }
        let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
            continue;
        };
        for fd in fds.flatten() {
            if let Ok(text) = fs::read_to_string(fd.path()) {
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("iff:") {
                        if rest.trim() == tap_name {
                            return Some(pid);
                        }
                    }
                }
            }
        }
    }
    None
}

fn run_vx_json(vx_bin: &str, args: &[&str]) -> Option<Value> {
    let output = Command::new(vx_bin).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

unsafe extern "C" fn on_egress_event(ev_ptr: *const EgressEventRaw, user_data: *mut c_void) {
    if ev_ptr.is_null() || user_data.is_null() {
        return;
    }
    let ev = unsafe { &*ev_ptr };
    let shared = unsafe { &*(user_data as *const Arc<Mutex<DaemonState>>) };
    let Ok(mut st) = shared.lock() else {
        return;
    };

    let Some(id) = st.ledger.machine_by_ifindex(ev.ifindex).cloned() else {
        return;
    };

    let src_ip = Ipv4Addr::from(u32::from_be(ev.src_ip_v4));
    let dst_ip = Ipv4Addr::from(u32::from_be(ev.dst_ip_v4));
    let proto_str = match ev.proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "OTHER",
    };

    let sample_len = (ev.sample_len as usize).min(ev.payload_sample.len());
    let sample = &ev.payload_sample[..sample_len];
    let dns_qname = if ev.proto == 17 && ev.dst_port == 53 {
        parse_dns_qname(sample)
    } else {
        None
    };
    let tls_sni = if ev.proto == 6 && ev.dst_port == 443 {
        parse_tls_sni(sample)
    } else {
        None
    };

    let mut policy_reason = Vec::new();
    if (ev.policy_reason & REASON_DENIED_CIDR) != 0 {
        policy_reason.push("DENIED_CIDR".to_owned());
    }
    if (ev.policy_reason & REASON_DENIED_PORT) != 0 {
        policy_reason.push("DENIED_PORT".to_owned());
    }
    if (ev.policy_reason & REASON_RATE_LIMITED) != 0 {
        policy_reason.push("RATE_LIMITED".to_owned());
    }
    let enforced = ev.enforced != 0;

    let anomalies = st.policy.evaluate(
        dst_ip,
        ev.dst_port,
        dns_qname.as_deref(),
        tls_sni.as_deref(),
        None,
    );
    let epoch_id = st
        .ledger
        .record_egress_event(&id.machine_id, anomalies.len())
        .unwrap_or(0);

    let rec = EgressAuditRecord {
        ts_ms: now_ms(),
        machine_id: id.machine_id.clone(),
        parent_machine_id: id.parent_machine_id.clone(),
        epoch_id,
        tenant: id.tenant.clone(),
        network: id.network.clone(),
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        src_port: ev.src_port,
        dst_port: ev.dst_port,
        proto: proto_str.to_owned(),
        bytes: u64::from(ev.pkt_len),
        dns_qname,
        tls_sni,
        enforced,
        policy_reason,
        anomalies,
    };

    append_chained_audit(&mut st, &rec);
    st.recent_audit.push_back(rec);
    while st.recent_audit.len() > 200 {
        st.recent_audit.pop_front();
    }
}

/// Append one JSON record to the hash-chained audit log, sealing it with
/// `seq` / `prev_hash` / `hash`. Returns the sealed record.
fn append_chained_audit(st: &mut DaemonState, rec: &EgressAuditRecord) -> Value {
    let mut value = serde_json::to_value(rec).unwrap_or(Value::Null);
    let seq = st.audit_next_seq;
    match seal_audit_record(&mut value, seq, &st.audit_head_hash.clone()) {
        Ok(head) => {
            st.audit_next_seq = seq + 1;
            st.audit_head_hash = head;
            st.audit_records += 1;
        }
        Err(e) => eprintln!("[virtax-meter] audit chain seal failed: {e}"),
    }
    if let Ok(line) = serde_json::to_string(&value) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&st.audit_log_path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
    value
}

/// Apply the machine's stored policy mode and token-bucket rate limit to a tap ifindex.
/// Called on every fresh attach, including Point-clone creation and Hibernate/Wake rebind.
fn apply_machine_kernel_policy(bpf: &LiveBpf, st: &DaemonState, mid: &str, ifindex: u32) {
    let mode = st.ledger.policy_mode(mid);
    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
    let rl = st.ledger.rate_limit(mid);
    if rl.is_limited() {
        if let Err(e) = bpf.set_ratelimit(ifindex, rl.rate_bytes_per_sec, rl.burst_bytes) {
            eprintln!("[virtax-meter] warning: failed to program rate limit for {mid} on ifindex {ifindex}: {e}");
        }
    } else {
        bpf.clear_ratelimit(ifindex);
    }
}

fn detach_machine_tap(bpf: &LiveBpf, ifindex: u32) {
    bpf.clear_policy_mode(ifindex);
    bpf.clear_ratelimit(ifindex);
    bpf.detach_tap(ifindex);
}

fn build_policy_json(st: &DaemonState) -> Value {
    let machines: Vec<Value> = st
        .ledger
        .all_machines()
        .into_iter()
        .map(|(id, _, _)| {
            let mode = st.ledger.policy_mode(&id.machine_id);
            json!({
                "machine_id": id.machine_id,
                "name": id.name,
                "tap_name": id.tap_name,
                "tap_ifindex": id.tap_ifindex,
                "mode": mode.as_str(),
                "rate_limit": st.ledger.rate_limit(&id.machine_id),
            })
        })
        .collect();

    json!({
        "default_mode": st.ledger.default_policy_mode().as_str(),
        "denied_cidrs": st.policy.denied_cidr_labels(),
        "denied_ports": st.policy.denied_ports,
        "machines": machines,
    })
}

fn build_snapshot_json(st: &DaemonState) -> Value {
    let machines: Vec<Value> = st
        .ledger
        .all_machines()
        .into_iter()
        .map(|(id, epochs, totals)| {
            json!({
                "machine_id": id.machine_id,
                "name": id.name,
                "tenant": id.tenant,
                "network": id.network,
                "tap_name": id.tap_name,
                "tap_ifindex": id.tap_ifindex,
                "parent_machine_id": id.parent_machine_id,
                "source_point_id": id.source_point_id,
                "mode": st.ledger.policy_mode(&id.machine_id).as_str(),
                "rate_limit": st.ledger.rate_limit(&id.machine_id),
                "kvm_exit_reasons": st.ledger.kvm_exit_reasons(&id.machine_id),
                "kvm_exit_top3": st.ledger.top_kvm_exit_reasons(&id.machine_id, 3),
                "epoch_count": epochs.len(),
                "totals": totals,
            })
        })
        .collect();

    json!({
        "ts_ms": now_ms(),
        "cluster_totals": st.ledger.cluster_totals(),
        "machines": machines,
        "policy": {
            "default_mode": st.ledger.default_policy_mode().as_str(),
            "denied_cidrs": st.policy.denied_cidr_labels(),
            "denied_ports": st.policy.denied_ports,
        },
        "recent_audit": st.recent_audit,
        "audit_chain": {
            "algorithm": "sha256",
            "records": st.audit_records,
            "head": st.audit_head_hash,
            "path": st.audit_log_path,
        },
    })
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let mut header_end = None;

    while buf.len() < 65536 {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
            break;
        }
    }

    let hdr_end = header_end?;
    let header_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
    let first_line = header_str.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let raw_path = parts.next()?.to_owned();
    let path = raw_path.split('?').next().unwrap_or(&raw_path).to_owned();

    let content_len: usize = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("content-length") {
                v.trim().parse().ok()
            } else {
                None
            }
        })
        .unwrap_or(0)
        .min(65536);

    while buf.len() < hdr_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body_end = (hdr_end + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[hdr_end..body_end]).to_string();
    Some((method, path, body))
}

fn handle_http_client(
    mut stream: TcpStream,
    state: Arc<Mutex<DaemonState>>,
    bpf: Arc<LiveBpf>,
) {
    let Some((method, path, req_body)) = read_http_request(&mut stream) else {
        return;
    };

    if method == "GET" && path == "/events" {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
        if stream.write_all(hdr.as_bytes()).is_err() {
            return;
        }
        loop {
            let payload = {
                let st = state.lock().unwrap();
                build_snapshot_json(&st).to_string()
            };
            let frame = format!("data: {payload}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        return;
    }

    let (status, content_type, body) = match (method.as_str(), path.as_str()) {
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.to_owned()),
        ("GET", "/metrics") => {
            let st = state.lock().unwrap();
            ("200 OK", "text/plain; version=0.0.4", render_prometheus(&st.ledger))
        }
        ("GET", "/bill") => {
            let st = state.lock().unwrap();
            ("200 OK", "text/plain; charset=utf-8", render_billing_tree(&st.ledger))
        }
        ("GET", "/audit") => {
            let st = state.lock().unwrap();
            let mut out = String::new();
            for rec in &st.recent_audit {
                if let Ok(line) = serde_json::to_string(rec) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            ("200 OK", "application/x-ndjson", out)
        }
        ("GET", "/policy") => {
            let st = state.lock().unwrap();
            ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
        }
        ("POST", "/policy/mode") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let mid = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("*");
                    let mode_str = v.get("mode").and_then(|x| x.as_str()).unwrap_or("");
                    if let Some(mode) = PolicyMode::parse_str(mode_str) {
                        let mut st = state.lock().unwrap();
                        if mid == "*" {
                            let updated = st.ledger.set_all_policy_mode(mode);
                            for (id, ifx_opt) in updated {
                                let ifx = ifx_opt.or_else(|| st.attached_ifindexes.get(&id).copied());
                                if let Some(ifindex) = ifx {
                                    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                }
                            }
                            eprintln!("[virtax-meter] policy mode updated: ALL machines -> {}", mode.as_str());
                            ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                        } else {
                            match st.ledger.set_policy_mode(mid, mode) {
                                Ok(ifx_opt) => {
                                    let ifx = ifx_opt.or_else(|| st.attached_ifindexes.get(mid).copied());
                                    if let Some(ifindex) = ifx {
                                        let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                    }
                                    eprintln!("[virtax-meter] policy mode updated: {mid} -> {}", mode.as_str());
                                    ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                                }
                                Err(e) => (
                                    "404 Not Found",
                                    "application/json",
                                    json!({"error": e.to_string()}).to_string() + "\n",
                                ),
                            }
                        }
                    } else {
                        (
                            "400 Bad Request",
                            "application/json",
                            r#"{"error":"mode must be 'audit' or 'enforce'"}"#.to_owned() + "\n",
                        )
                    }
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
                ),
            }
        }
        ("POST", "/policy/cidr") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed.ok().and_then(|v| v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned)) {
                Some(cidr) => {
                    let mut st = state.lock().unwrap();
                    match st.policy.add_denied_cidr(&cidr) {
                        Ok((label, key)) => {
                            let _ = bpf.add_deny_cidr(key);
                            eprintln!("[virtax-meter] added denied CIDR {label} to kernel LPM Trie");
                            ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                        }
                        Err(e) => (
                            "400 Bad Request",
                            "application/json",
                            json!({"error": e}).to_string() + "\n",
                        ),
                    }
                }
                None => (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing cidr field"}"#.to_owned() + "\n",
                ),
            }
        }
        ("DELETE", "/policy/cidr") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed.ok().and_then(|v| v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned)) {
                Some(cidr) => {
                    let mut st = state.lock().unwrap();
                    match st.policy.remove_denied_cidr(&cidr) {
                        Ok((label, key)) => {
                            let _ = bpf.del_deny_cidr(key);
                            eprintln!("[virtax-meter] removed denied CIDR {label} from kernel LPM Trie");
                            ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                        }
                        Err(e) => (
                            "400 Bad Request",
                            "application/json",
                            json!({"error": e}).to_string() + "\n",
                        ),
                    }
                }
                None => (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing cidr field"}"#.to_owned() + "\n",
                ),
            }
        }
        ("POST", "/policy/port") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed.ok().and_then(|v| v.get("port").and_then(|x| x.as_u64())).and_then(|p| u16::try_from(p).ok()) {
                Some(port) => {
                    let mut st = state.lock().unwrap();
                    st.policy.add_denied_port(port);
                    let _ = bpf.add_deny_port(port);
                    eprintln!("[virtax-meter] added denied port {port} to kernel hash map");
                    ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                }
                None => (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing or invalid u16 port field"}"#.to_owned() + "\n",
                ),
            }
        }
        ("DELETE", "/policy/port") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed.ok().and_then(|v| v.get("port").and_then(|x| x.as_u64())).and_then(|p| u16::try_from(p).ok()) {
                Some(port) => {
                    let mut st = state.lock().unwrap();
                    st.policy.remove_denied_port(port);
                    let _ = bpf.del_deny_port(port);
                    eprintln!("[virtax-meter] removed denied port {port} from kernel hash map");
                    ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                }
                None => (
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing or invalid u16 port field"}"#.to_owned() + "\n",
                ),
            }
        }
        ("POST", "/policy/block") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let cidr = v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned);
                    let port = v.get("port").and_then(|x| x.as_u64()).and_then(|p| u16::try_from(p).ok());
                    let mode_opt = v.get("mode").and_then(|x| x.as_str()).and_then(PolicyMode::parse_str);
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    let mut err_msg: Option<String> = None;
                    if let Some(c) = cidr {
                        match st.policy.add_denied_cidr(&c) {
                            Ok((label, key)) => {
                                let _ = bpf.add_deny_cidr(key);
                                eprintln!("[virtax-meter] federated block CIDR {label} applied to kernel LPM Trie");
                            }
                            Err(e) => err_msg = Some(e),
                        }
                    }
                    if err_msg.is_none() {
                        if let Some(p) = port {
                            if st.policy.add_denied_port(p) {
                                let _ = bpf.add_deny_port(p);
                                eprintln!("[virtax-meter] federated block port {p} applied to kernel map");
                            }
                        }
                        if let Some(mode) = mode_opt {
                            let updated = st.ledger.set_all_policy_mode(mode);
                            for (id, ifx_opt) in updated {
                                let ifx = ifx_opt.or_else(|| st.attached_ifindexes.get(&id).copied());
                                if let Some(ifindex) = ifx {
                                    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                }
                            }
                        }
                        if let Some(ep) = epoch_opt {
                            if ep > st.policy_epoch {
                                st.policy_epoch = ep;
                            }
                        }
                    }
                    match err_msg {
                        Some(e) => ("400 Bad Request", "application/json", json!({"error": e}).to_string() + "\n"),
                        None => ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n"),
                    }
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
                ),
            }
        }
        ("DELETE", "/policy/block") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let cidr = v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned);
                    let port = v.get("port").and_then(|x| x.as_u64()).and_then(|p| u16::try_from(p).ok());
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    if let Some(c) = cidr {
                        if let Ok((label, key)) = st.policy.remove_denied_cidr(&c) {
                            let _ = bpf.del_deny_cidr(key);
                            eprintln!("[virtax-meter] federated unblock CIDR {label}");
                        }
                    }
                    if let Some(p) = port {
                        if st.policy.remove_denied_port(p) {
                            let _ = bpf.del_deny_port(p);
                            eprintln!("[virtax-meter] federated unblock port {p}");
                        }
                    }
                    if let Some(ep) = epoch_opt {
                        if ep > st.policy_epoch {
                            st.policy_epoch = ep;
                        }
                    }
                    ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
                ),
            }
        }
        ("POST", "/policy/ratelimit") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let mid = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("*").to_owned();
                    let rate = v.get("rate_bytes_per_sec").or_else(|| v.get("rate_bps")).and_then(|x| x.as_u64());
                    let burst = v.get("burst_bytes").and_then(|x| x.as_u64()).unwrap_or(0);
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    match rate {
                        Some(rate) => {
                            let mut st = state.lock().unwrap();
                            if let Some(ep) = epoch_opt {
                                if ep > st.policy_epoch {
                                    st.policy_epoch = ep;
                                }
                            }
                            if mid == "*" || mid.is_empty() {
                                let updated = st.ledger.set_all_rate_limit(RateLimit::new(rate, burst));
                                for (id, ifx_opt) in updated {
                                    let ifx = st.attached_ifindexes.get(&id).copied().or(ifx_opt);
                                    if let Some(ifindex) = ifx {
                                        apply_machine_kernel_policy(&bpf, &st, &id, ifindex);
                                    }
                                }
                                eprintln!("[virtax-meter] rate limit updated: ALL machines -> {rate} B/s burst {burst} B");
                                ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                            } else {
                                match st.ledger.set_rate_limit(&mid, RateLimit::new(rate, burst)) {
                                    Ok(ifx_opt) => {
                                        let ifx = st.attached_ifindexes.get(&mid).copied().or(ifx_opt);
                                        if let Some(ifindex) = ifx {
                                            apply_machine_kernel_policy(&bpf, &st, &mid, ifindex);
                                        }
                                        let rl = st.ledger.rate_limit(&mid);
                                        eprintln!(
                                            "[virtax-meter] rate limit updated: {mid} -> {} B/s burst {} B (ifindex={ifx:?})",
                                            rl.rate_bytes_per_sec, rl.burst_bytes
                                        );
                                        ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                                    }
                                    Err(e) => (
                                        "404 Not Found",
                                        "application/json",
                                        json!({"error": e.to_string()}).to_string() + "\n",
                                    ),
                                }
                            }
                        }
                        None => (
                            "400 Bad Request",
                            "application/json",
                            r#"{"error":"u64 rate_bytes_per_sec (or rate_bps) is required"}"#.to_owned() + "\n",
                        ),
                    }
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
                ),
            }
        }
        ("DELETE", "/policy/ratelimit") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let mid = v.get("machine_id").and_then(|x| x.as_str()).unwrap_or("*").to_owned();
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    if let Some(ep) = epoch_opt {
                        if ep > st.policy_epoch {
                            st.policy_epoch = ep;
                        }
                    }
                    if mid == "*" || mid.is_empty() {
                        let updated = st.ledger.set_all_rate_limit(RateLimit::default());
                        for (id, ifx_opt) in updated {
                            let ifx = st.attached_ifindexes.get(&id).copied().or(ifx_opt);
                            if let Some(ifindex) = ifx {
                                bpf.clear_ratelimit(ifindex);
                            }
                        }
                        eprintln!("[virtax-meter] rate limit cleared: ALL machines");
                        ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                    } else {
                        match st.ledger.set_rate_limit(&mid, RateLimit::default()) {
                            Ok(ifx_opt) => {
                                let ifx = st.attached_ifindexes.get(&mid).copied().or(ifx_opt);
                                if let Some(ifindex) = ifx {
                                    bpf.clear_ratelimit(ifindex);
                                }
                                eprintln!("[virtax-meter] rate limit cleared: {mid}");
                                ("200 OK", "application/json", build_policy_json(&st).to_string() + "\n")
                            }
                            Err(e) => (
                                "404 Not Found",
                                "application/json",
                                json!({"error": e.to_string()}).to_string() + "\n",
                            ),
                        }
                    }
                }
                Err(e) => (
                    "400 Bad Request",
                    "application/json",
                    json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
                ),
            }
        }
        ("GET", "/audit/verify") => {
            let path = state.lock().unwrap().audit_log_path.clone();
            match fs::read_to_string(&path) {
                Ok(contents) => match verify_audit_log(&contents) {
                    Ok(r) => (
                        "200 OK",
                        "application/json",
                        json!({"ok": true, "records": r.records, "head": r.head}).to_string() + "\n",
                    ),
                    Err((line, why)) => (
                        "409 Conflict",
                        "application/json",
                        json!({"ok": false, "line": line, "error": why}).to_string() + "\n",
                    ),
                },
                Err(_) => (
                    "200 OK",
                    "application/json",
                    json!({"ok": true, "records": 0, "head": meter_common::sha256::AUDIT_GENESIS_HASH}).to_string() + "\n",
                ),
            }
        }
        ("GET", "/health") => {
            let st = state.lock().unwrap();
            (
                "200 OK",
                "application/json",
                json!({"status": "ok", "role": "worker", "version": "0.4.0", "node_id": st.node_id, "policy_epoch": st.policy_epoch}).to_string() + "\n",
            )
        }
        _ => ("404 Not Found", "text/plain", "not found\n".to_owned()),
    };

    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn sync_policy_maps_initial(bpf: &LiveBpf, policy: &EgressPolicy) {
    for rule in &policy.denied_cidrs {
        if let Err(e) = bpf.add_deny_cidr(rule.to_lpm_key()) {
            eprintln!("[virtax-meter] warning: failed to insert CIDR {}: {e}", rule.label);
        }
    }
    for &port in &policy.denied_ports {
        if let Err(e) = bpf.add_deny_port(port) {
            eprintln!("[virtax-meter] warning: failed to insert port {port}: {e}");
        }
    }
}

fn reconcile_once(
    vx_bin: &str,
    tap_prefix: &str,
    worker_filter: Option<&str>,
    bpf: &LiveBpf,
    state: &Arc<Mutex<DaemonState>>,
) {
    let ts = now_ms();

    // 1. Check points first so parent before-capture seals before clones attach
    if let Some(pts_val) = run_vx_json(vx_bin, &["point", "list", "--json"]) {
        let pts = pts_val
            .get("points")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut st = state.lock().unwrap();
        for p in pts {
            let Some(pid) = p.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            if st.known_points.contains(pid) {
                continue;
            }
            if let Some(of_machine) = p.get("of").and_then(|v| v.as_str()) {
                st.point_parents.insert(pid.to_owned(), of_machine.to_owned());
                st.ledger.register_point_parent(pid.to_owned(), of_machine.to_owned());
                if st.ledger.machine_identity(of_machine).is_some() {
                    let final_sample = st
                        .attached_ifindexes
                        .get(of_machine)
                        .copied()
                        .and_then(|ifx| {
                            let tc = bpf.read_tap(ifx)?;
                            let vmm_pid = st.ledger.machine_identity(of_machine)?.vmm_pid;
                            let kc = vmm_pid.and_then(|p| bpf.read_kvm(p)).unwrap_or_default();
                            Some(RawSample {
                                ifindex: ifx,
                                tx_bytes: tc.tx_bytes,
                                tx_packets: tc.tx_packets,
                                rx_bytes: tc.rx_bytes,
                                rx_packets: tc.rx_packets,
                                tx_dropped_packets: tc.tx_dropped_packets,
                                tx_dropped_bytes: tc.tx_dropped_bytes,
                                tx_throttled_packets: tc.tx_throttled_packets,
                                tx_throttled_bytes: tc.tx_throttled_bytes,
                                vcpu_ns: kc.vcpu_run_ns,
                                vm_exits: kc.vm_exits,
                                sampled_at_ms: ts,
                            })
                        });
                    let _ = st.ledger.on_before_capture(of_machine, pid.to_owned(), final_sample, ts);
                    eprintln!("[virtax-meter] point {pid} captured from {of_machine} -> sealed pre-capture epoch");
                }
            }
            st.known_points.insert(pid.to_owned());
        }
    }

    // 2. Reconcile machines
    let Some(m_val) = run_vx_json(vx_bin, &["machine", "list", "--json"]) else {
        return;
    };
    let machines = m_val
        .get("machines")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut st = state.lock().unwrap();
    for m in machines {
        let Some(mid) = m.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let name = m.get("name").and_then(|v| v.as_str()).unwrap_or(mid).to_owned();
        let phase = m.get("phase").and_then(|v| v.as_str()).unwrap_or("unknown").to_owned();
        let from_point = m
            .get("from")
            .and_then(|v| v.as_str())
            .or_else(|| m.get("labels").and_then(|l| l.get("from-point")).and_then(|v| v.as_str()))
            .map(str::to_owned);
        let tenant = m
            .get("labels")
            .and_then(|l| l.get("tenant"))
            .and_then(|v| v.as_str())
            .unwrap_or("default")
            .to_owned();

        let mut net_name = "eth0".to_owned();
        let mut network = "default".to_owned();
        let mut overlay_ip = None;
        if let Some(devs) = m
            .get("shape")
            .and_then(|s| s.get("devices"))
            .and_then(|d| d.as_array())
        {
            for d in devs {
                if d.get("kind").and_then(|v| v.as_str()) == Some("net") {
                    if let Some(n) = d.get("name").and_then(|v| v.as_str()) {
                        net_name = n.to_owned();
                    }
                    if let Some(nw) = d.get("network").and_then(|v| v.as_str()) {
                        network = nw.to_owned();
                    }
                    overlay_ip = d.get("address").and_then(|v| v.as_str()).map(str::to_owned);
                    break;
                }
            }
        }

        let assigned_worker = m
            .get("worker")
            .or_else(|| m.get("node"))
            .or_else(|| m.get("on"))
            .and_then(|v| v.as_str())
            .or_else(|| m.get("labels").and_then(|l| l.get("worker")).and_then(|v| v.as_str()));
        if let Some(wf) = worker_filter {
            if let Some(aw) = assigned_worker {
                if aw != wf {
                    continue;
                }
            }
        }

        let tap_name = virtax_tap_name(tap_prefix, mid, &net_name);
        let ifindex = read_ifindex(&tap_name);
        // On multi-host clusters, skip machines that are running on another worker node (no local tap).
        if st.ledger.machine_identity(mid).is_none() && phase == "running" && ifindex.is_none() {
            continue;
        }
        let vmm_pid = find_vmm_pid_for_tap(&tap_name);
        let prev_phase = st.machine_phases.get(mid).cloned();

        if st.ledger.machine_identity(mid).is_none() {
            if phase == "removed" || phase == "stopped" || phase == "destroyed" {
                continue;
            }
            let ident = MachineIdentity {
                machine_id: mid.to_owned(),
                name: name.clone(),
                tenant,
                network,
                overlay_ip,
                tap_name: tap_name.clone(),
                tap_ifindex: ifindex,
                vmm_pid,
                vcpus: m.get("shape").and_then(|s| s.get("cpus")).and_then(|v| v.as_u64()).unwrap_or(1) as u32,
                memory_bytes: m.get("shape").and_then(|s| s.get("memory")).and_then(|v| v.as_u64()).unwrap_or(0),
                parent_machine_id: None,
                source_point_id: from_point.clone(),
                labels: BTreeMap::new(),
            };
            if let Some(pt) = from_point.as_deref() {
                let _ = st.ledger.on_after_start_from_point(ident, pt, format!("guest-{mid}"), ts);
                eprintln!("[virtax-meter] registered FORKED machine {mid} ({name}) from point {pt} tap={tap_name} ifindex={ifindex:?} vmm_pid={vmm_pid:?}");
            } else {
                st.ledger.on_boot(ident, ts, Some(format!("guest-{mid}")));
                eprintln!("[virtax-meter] registered ROOT machine {mid} ({name}) tap={tap_name} ifindex={ifindex:?} vmm_pid={vmm_pid:?}");
            }
        } else {
            match (prev_phase.as_deref(), phase.as_str()) {
                (Some("running"), "hibernated") | (Some("hibernating"), "hibernated") => {
                    if let Some(old_ifx) = st.attached_ifindexes.remove(mid) {
                        detach_machine_tap(&bpf, old_ifx);
                    }
                    let _ = st.ledger.on_hibernate(mid, None, ts);
                    eprintln!("[virtax-meter] machine {mid} HIBERNATED -> sealed epoch");
                }
                (Some("hibernated"), "running") | (Some("waking"), "running") => {
                    let _ = st.ledger.on_after_wake(mid, ifindex, None, ts);
                    eprintln!("[virtax-meter] machine {mid} WOKE UP -> opened new epoch tap={tap_name} ifindex={ifindex:?}");
                }
                (Some("running"), "stopped") => {
                    if let Some(old_ifx) = st.attached_ifindexes.remove(mid) {
                        detach_machine_tap(&bpf, old_ifx);
                    }
                    let _ = st.ledger.on_stop(mid, None, ts);
                    eprintln!("[virtax-meter] machine {mid} STOPPED -> sealed epoch");
                }
                _ => {}
            }
        }
        st.machine_phases.insert(mid.to_owned(), phase.clone());

        // Attach TCX eBPF to running machine's tap if not attached yet (or if ifindex changed on wake)
        if phase == "running" {
            if let Some(ifx) = ifindex {
                let already = st.attached_ifindexes.get(mid).copied();
                if already != Some(ifx) {
                    if let Some(old) = already {
                        detach_machine_tap(&bpf, old);
                    }
                    match bpf.attach_tap(ifx) {
                        Ok(()) => {
                            apply_machine_kernel_policy(&bpf, &st, mid, ifx);
                            let mode = st.ledger.policy_mode(mid);
                            let rl = st.ledger.rate_limit(mid);
                            st.attached_ifindexes.insert(mid.to_owned(), ifx);
                            eprintln!(
                                "[virtax-meter] attached TCX ingress(first)+egress to {tap_name}(ifindex={ifx}) for {mid} [mode={} rate_limit={} B/s burst={} B]",
                                mode.as_str(), rl.rate_bytes_per_sec, rl.burst_bytes
                            );
                        }
                        Err(e) => {
                            eprintln!("[virtax-meter] failed attaching to {tap_name}({ifx}): {e}");
                        }
                    }
                }

                // Sample live eBPF tap + KVM vCPU counters
                let tc = bpf.read_tap(ifx).unwrap_or_default();
                let vmm_pid = vmm_pid.or_else(|| st.ledger.machine_identity(mid).and_then(|i| i.vmm_pid));
                let kc = vmm_pid.and_then(|p| bpf.read_kvm(p)).unwrap_or_default();
                if let Some(p) = vmm_pid {
                    let reasons = bpf.read_kvm_exits(p);
                    if !reasons.is_empty() {
                        let _ = st.ledger.set_kvm_exit_reasons(mid, &reasons);
                    }
                }
                let _ = st.ledger.record_sample(
                    mid,
                    RawSample {
                        ifindex: ifx,
                        tx_bytes: tc.tx_bytes,
                        tx_packets: tc.tx_packets,
                        rx_bytes: tc.rx_bytes,
                        rx_packets: tc.rx_packets,
                        tx_dropped_packets: tc.tx_dropped_packets,
                        tx_dropped_bytes: tc.tx_dropped_bytes,
                        tx_throttled_packets: tc.tx_throttled_packets,
                        tx_throttled_bytes: tc.tx_throttled_bytes,
                        vcpu_ns: kc.vcpu_run_ns,
                        vm_exits: kc.vm_exits,
                        sampled_at_ms: ts,
                    },
                );
            }
        }
    }
}


fn read_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "worker-0".to_owned())
}

fn read_kernel_version() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|| "linux".to_owned())
}

fn collect_bpf_prog_stats() -> Vec<BpfProgStat> {
    let enabled = fs::read_to_string("/proc/sys/kernel/bpf_stats_enabled")
        .ok()
        .map(|s| s.trim() == "1")
        .unwrap_or(false);
    if !enabled {
        return Vec::new();
    }
    let Ok(out) = Command::new("bpftool").args(["-j", "prog", "show"]).output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let Ok(arr) = serde_json::from_slice::<Vec<Value>>(&out.stdout) else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?.to_owned();
            if !name.starts_with("vm_") && !name.starts_with("virtax_") {
                return None;
            }
            let prog_type = p.get("type").and_then(|v| v.as_str()).unwrap_or("bpf").to_owned();
            let run_cnt = p.get("run_cnt").and_then(|v| v.as_u64()).unwrap_or(0);
            let run_time_ns = p.get("run_time_ns").and_then(|v| v.as_u64()).unwrap_or(0);
            let avg_ns = if run_cnt > 0 {
                run_time_ns as f64 / run_cnt as f64
            } else {
                0.0
            };
            Some(BpfProgStat {
                name,
                prog_type,
                run_cnt,
                run_time_ns,
                avg_ns,
            })
        })
        .collect()
}

fn build_ingest_payload(
    st: &DaemonState,
    agent_url: &str,
    kernel_version: &str,
) -> WorkerIngestPayload {
    let vms: Vec<WorkerVmSnapshot> = st
        .ledger
        .all_machines()
        .into_iter()
        .map(|(id, _epochs, totals)| {
            let active = st
                .machine_phases
                .get(&id.machine_id)
                .map(|p| p == "running")
                .unwrap_or(false);
            let lineage_root = st.ledger.lineage_root(&id.machine_id);
            WorkerVmSnapshot {
                machine_id: id.machine_id.clone(),
                name: id.name.clone(),
                tenant: id.tenant.clone(),
                network: id.network.clone(),
                lineage_root,
                parent_machine_id: id.parent_machine_id.clone(),
                parent_point_id: id.source_point_id.clone(),
                vcpu_ns: totals.vcpu_ns,
                kvm_entry_count: totals.vm_exits,
                kvm_exit_count: totals.vm_exits,
                kvm_exit_reasons: st.ledger.kvm_exit_reasons(&id.machine_id),
                rx_bytes: totals.rx_bytes,
                tx_bytes: totals.tx_bytes,
                rx_packets: totals.rx_packets,
                tx_packets: totals.tx_packets,
                dropped_bytes: totals.tx_dropped_bytes,
                dropped_pkts: totals.tx_dropped_packets,
                throttled_bytes: totals.tx_throttled_bytes,
                throttled_pkts: totals.tx_throttled_packets,
                egress_flows: totals.egress_flows,
                egress_anomalies: totals.egress_anomalies,
                mode: st.ledger.policy_mode(&id.machine_id).as_str().to_owned(),
                rate_limit: st.ledger.rate_limit(&id.machine_id),
                active,
            }
        })
        .collect();

    WorkerIngestPayload {
        node_id: st.node_id.clone(),
        agent_url: agent_url.to_owned(),
        kernel_version: kernel_version.to_owned(),
        uptime_s: now_ms().saturating_sub(st.started_at_ms) / 1000,
        policy_epoch: st.policy_epoch,
        vms,
        points: st.point_parents.clone(),
        bpf_prog_stats: collect_bpf_prog_stats(),
        audit_head: AuditHead {
            seq: st.audit_records,
            chain_hash: st.audit_head_hash.clone(),
        },
    }
}

fn apply_desired_policy(bpf: &LiveBpf, st: &mut DaemonState, dp: &FleetDesiredPolicy) {
    if let Some(mode) = PolicyMode::parse_str(&dp.default_mode) {
        let updated = st.ledger.set_all_policy_mode(mode);
        for (id, ifx_opt) in updated {
            let ifx = ifx_opt.or_else(|| st.attached_ifindexes.get(&id).copied());
            if let Some(ifindex) = ifx {
                let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
            }
        }
    }
    for cidr in &dp.blocked_cidrs {
        if let Ok((_label, key)) = st.policy.add_denied_cidr(cidr) {
            let _ = bpf.add_deny_cidr(key);
        }
    }
    for &port in &dp.blocked_ports {
        if st.policy.add_denied_port(port) {
            let _ = bpf.add_deny_port(port);
        }
    }
    if let Some(&global_rl) = dp.rate_limits.get("*") {
        let updated = st.ledger.set_all_rate_limit(global_rl);
        for (id, ifx_opt) in updated {
            let ifx = st.attached_ifindexes.get(&id).copied().or(ifx_opt);
            if let Some(ifindex) = ifx {
                apply_machine_kernel_policy(bpf, st, &id, ifindex);
            }
        }
    }
    for (mid, &rl) in &dp.rate_limits {
        if mid == "*" {
            continue;
        }
        if let Ok(ifx_opt) = st.ledger.set_rate_limit(mid, rl) {
            let ifx = st.attached_ifindexes.get(mid).copied().or(ifx_opt);
            if let Some(ifindex) = ifx {
                apply_machine_kernel_policy(bpf, st, mid, ifindex);
            }
        }
    }
    if dp.policy_epoch > st.policy_epoch {
        st.policy_epoch = dp.policy_epoch;
    }
    eprintln!(
        "[virtax-meter] auto-reconciled fleet policy from Hub (epoch={} mode={} cidrs={} ports={})",
        st.policy_epoch,
        dp.default_mode,
        dp.blocked_cidrs.len(),
        dp.blocked_ports.len()
    );
}

fn run_live_daemon(args: &[String]) {
    let mut bpf_obj = "/home/scdo/virtax-meter/ebpf/virtax_meter.bpf.o".to_owned();
    let mut listen = "127.0.0.1:9464".to_owned();
    let mut audit_log = "/tmp/virtax-meter-audit.jsonl".to_owned();
    let mut tap_prefix = "virtax-x".to_owned();
    let mut vx_bin = "/home/scdo/.local/bin/vx".to_owned();
    let mut default_mode = PolicyMode::Audit;
    let mut hub_url: Option<String> = None;
    let mut node_id = read_hostname();
    let mut agent_url: Option<String> = None;
    let mut push_interval_ms: u64 = 1000;
    let mut worker_filter: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bpf-obj" if i + 1 < args.len() => { bpf_obj = args[i + 1].clone(); i += 2; }
            "--listen" if i + 1 < args.len() => { listen = args[i + 1].clone(); i += 2; }
            "--audit-log" if i + 1 < args.len() => { audit_log = args[i + 1].clone(); i += 2; }
            "--tap-prefix" if i + 1 < args.len() => { tap_prefix = args[i + 1].clone(); i += 2; }
            "--vx" if i + 1 < args.len() => { vx_bin = args[i + 1].clone(); i += 2; }
            "--hub" if i + 1 < args.len() => { hub_url = Some(args[i + 1].clone()); i += 2; }
            "--node-id" if i + 1 < args.len() => { node_id = args[i + 1].clone(); i += 2; }
            "--agent-url" if i + 1 < args.len() => { agent_url = Some(args[i + 1].clone()); i += 2; }
            "--push-interval-ms" if i + 1 < args.len() => {
                if let Ok(ms) = args[i + 1].parse::<u64>() {
                    push_interval_ms = ms.max(200);
                }
                i += 2;
            }
            "--worker-filter" if i + 1 < args.len() => { worker_filter = Some(args[i + 1].clone()); i += 2; }
            "--enforce" => { default_mode = PolicyMode::Enforce; i += 1; }
            _ => { i += 1; }
        }
    }

    let resolved_agent_url = agent_url.unwrap_or_else(|| format!("http://{listen}"));
    let policy = EgressPolicy::default();
    let (audit_next_seq, audit_head_hash, audit_records) = match fs::read_to_string(&audit_log) {
        Ok(existing) => {
            let (seq, head) = resume_audit_chain(&existing);
            let n = existing.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            (seq, head, n)
        }
        Err(_) => (1, meter_common::sha256::AUDIT_GENESIS_HASH.to_owned(), 0),
    };
    let state = Arc::new(Mutex::new(DaemonState {
        ledger: LineageLedger::with_default_policy_mode(default_mode),
        policy: policy.clone(),
        recent_audit: VecDeque::new(),
        audit_log_path: audit_log.clone(),
        known_points: BTreeSet::new(),
        machine_phases: BTreeMap::new(),
        attached_ifindexes: BTreeMap::new(),
        audit_next_seq,
        audit_head_hash,
        audit_records,
        node_id: node_id.clone(),
        policy_epoch: 0,
        point_parents: BTreeMap::new(),
        started_at_ms: now_ms(),
    }));

    // Leak a Box<Arc<...>> for the process lifetime so C ringbuf callback has a stable pointer
    let cb_ptr = Box::into_raw(Box::new(Arc::clone(&state))) as *mut c_void;
    let bpf = Arc::new(LiveBpf::open(&bpf_obj, on_egress_event, cb_ptr).expect("load eBPF object"));
    sync_policy_maps_initial(&bpf, &policy);
    eprintln!(
        "[virtax-meter] v0.4.0 node={node_id} loaded eBPF {bpf_obj} + KVM tracepoints + LPM Trie policy + token-bucket rate limiter (default_mode={})",
        default_mode.as_str()
    );

    // Start multi-threaded HTTP server (/, /events SSE, /policy*, /metrics, /bill, /audit, /health)
    let http_state = Arc::clone(&state);
    let http_bpf = Arc::clone(&bpf);
    let listener = TcpListener::bind(&listen).expect("bind HTTP server");
    eprintln!("[virtax-meter] HTTP console & API listening on http://{listen} (/, /events, /policy, /policy/block, /policy/ratelimit, /metrics, /bill, /audit, /audit/verify)");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&http_state);
            let b = Arc::clone(&http_bpf);
            std::thread::spawn(move || {
                handle_http_client(stream, st, b);
            });
        }
    });

    // Optional multi-node Hub push & policy auto-reconcile thread
    if let Some(hub) = hub_url {
        let push_state = Arc::clone(&state);
        let push_bpf = Arc::clone(&bpf);
        let kernel_ver = read_kernel_version();
        let ingest_url = join_url(&hub, "/fleet/ingest");
        eprintln!(
            "[virtax-meter] fleet telemetry pusher active -> {ingest_url} (node_id={node_id}, agent_url={resolved_agent_url}, interval={push_interval_ms}ms)"
        );
        std::thread::spawn(move || {
            loop {
                let payload = {
                    let st = push_state.lock().unwrap();
                    build_ingest_payload(&st, &resolved_agent_url, &kernel_ver)
                };
                if let Ok(body) = serde_json::to_string(&payload) {
                    if let Ok((200, resp_body)) = http_request("POST", &ingest_url, Some(&body), 2500) {
                        if let Ok(resp) = serde_json::from_str::<IngestResponse>(&resp_body) {
                            if let Some(dp) = resp.desired_policy {
                                let mut st = push_state.lock().unwrap();
                                apply_desired_policy(&push_bpf, &mut st, &dp);
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(push_interval_ms));
            }
        });
    }

    // Main loop: reconcile every 500ms, poll ringbuf every 100ms
    let mut tick = 0u64;
    loop {
        if tick % 5 == 0 {
            reconcile_once(&vx_bin, &tap_prefix, worker_filter.as_deref(), &bpf, &state);
        }
        let _ = bpf.poll_ringbuf(100);
        tick = tick.wrapping_add(1);
    }
}

fn run_hub_cmd(args: &[String]) {
    let mut listen = "0.0.0.0:9110".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => { listen = args[i + 1].clone(); i += 2; }
            _ => { i += 1; }
        }
    }
    if let Err(e) = meter_hub::server::run_hub_server(&listen) {
        eprintln!("[virtax-meter-hub] fatal: {e}");
        std::process::exit(1);
    }
}

fn run_guest_hook_cmd(args: &[String]) {
    let hook = match args.first().map(String::as_str) {
        Some("before-capture") => GuestHook::BeforeCapture,
        Some("after-start-from-point") => GuestHook::AfterStartFromPoint,
        Some("after-wake") => GuestHook::AfterWake,
        other => {
            eprintln!("usage: virtax-meter guest-hook <before-capture|after-start-from-point|after-wake> (got {other:?})");
            std::process::exit(2);
        }
    };
    let mid_path = args.get(1).map(String::as_str).unwrap_or("/etc/machine-id");
    let state_path = args.get(2).map(String::as_str).unwrap_or("/run/virtax-meter/lineage.json");
    let notice = handle_guest_hook(
        hook,
        Path::new(mid_path),
        Path::new(state_path),
        now_ms(),
        u64::from(std::process::id()),
    )
    .expect("guest hook failed");
    println!("{}", serde_json::to_string(&notice).unwrap());
}

fn http_get(addr: &str, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    Ok(resp.split_once("\r\n\r\n").map(|(_, b)| b.to_owned()).unwrap_or(resp))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    match cmd {
        "run" => run_live_daemon(&args[2..]),
        "bill" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9464");
            match http_get(addr, "/bill") {
                Ok(body) => print!("{body}"),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        "audit" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9464");
            match http_get(addr, "/audit") {
                Ok(body) => print!("{body}"),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        "watch" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9464");
            loop {
                print!("\x1b[2J\x1b[H");
                if let Ok(body) = http_get(addr, "/bill") {
                    println!("{body}");
                }
                if let Ok(audit) = http_get(addr, "/audit") {
                    println!("--- RECENT EGRESS AUDIT (last 8) ---");
                    let lines: Vec<&str> = audit.lines().collect();
                    for l in lines.iter().rev().take(8).rev() {
                        println!("{l}");
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        "verify-audit" => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: virtax-meter verify-audit <path>");
                std::process::exit(2);
            };
            let contents = match fs::read_to_string(path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("FAIL: cannot read {path}: {e}");
                    std::process::exit(2);
                }
            };
            match verify_audit_log(&contents) {
                Ok(r) => {
                    let short: String = r.head.chars().take(16).collect();
                    println!("OK: verified {} records (head={short})", r.records);
                }
                Err((line, why)) => {
                    eprintln!("FAIL: audit chain broken at line {line}: {why}");
                    std::process::exit(1);
                }
            }
        }
        "hub" => run_hub_cmd(&args[2..]),
        "fleet-bill" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9110");
            match http_get(addr, "/fleet/bill") {
                Ok(body) => print!("{body}"),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        "fleet-verify" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9110");
            match http_get(addr, "/fleet/audit/verify") {
                Ok(body) => print!("{body}"),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
        }
        "guest-hook" => run_guest_hook_cmd(&args[2..]),
        _ => {
            eprintln!("virtax-meter v0.4.0 commands: hub | run | bill | audit | watch | verify-audit <path> | fleet-bill | fleet-verify | guest-hook");
            std::process::exit(1);
        }
    }
}
