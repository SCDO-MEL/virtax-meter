mod bpf_ffi;
mod doctor;

use bpf_ffi::LiveBpf;
use meter_common::sha256::{resume_audit_chain, seal_audit_record, verify_audit_log};
use meter_common::{
    EgressEventRaw, FLOW_DIR_INGRESS, FlowEventRaw, LpmIpv4Key, REASON_DENIED_CIDR,
    REASON_DENIED_PORT, REASON_RATE_LIMITED, constant_time_eq, flow_action_label, virtax_tap_name,
};
use meter_core::ledger::LineageLedger;
use meter_core::metrics::{render_billing_tree, render_prometheus};
use meter_core::model::{
    ComputeMetrics, EgressAuditRecord, MachineIdentity, PolicyMode, RateLimit, RawSample,
};
use meter_core::policy::{CidrRule, EgressPolicy, parse_dns_qname, parse_tls_sni};
use meter_core::proc_metrics::sample_process_compute;
use meter_hub::http_client::{http_request_with_auth, join_url};
use meter_hub::model::{
    AuditHead, BpfProgStat, FleetDesiredPolicy, FleetFlowEvent, IngestResponse, PricingConfig,
    WorkerIngestPayload, WorkerVmSnapshot,
};
use meter_hub::server::HubConfig;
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
    recent_flows: VecDeque<FleetFlowEvent>,
    machine_compute: BTreeMap<String, ComputeMetrics>,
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
    /// bpffs pinning state reported by `GET /health`.
    bpf_pin: BpfPinStatus,
    /// Tap ifindexes that existed on the host when this daemon process started.
    /// A tap created after startup (brand-new VM) is never in this set.
    ifindexes_at_start: BTreeSet<u32>,
    /// Machines whose restart counter baseline was seeded from pinned kernel maps.
    baseline_seeded: BTreeSet<String>,
    /// Machines already sampled once on an attached tap in this process. Only a
    /// machine's first attached observation can be a restart baseline; later epochs
    /// opened in this process (wake, post-capture) start from fresh kernel counters.
    baseline_checked: BTreeSet<String>,
}

/// Pinning configuration for `virtax-meter run`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PinConfig {
    enabled: bool,
    path: String,
    reset: bool,
}

impl Default for PinConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: doctor::DEFAULT_PIN_PATH.to_owned(),
            reset: false,
        }
    }
}

impl PinConfig {
    /// Effective pin directory passed to the loader (`None` when pinning is disabled or invalid).
    fn effective_dir(&self) -> Option<&str> {
        if self.enabled && doctor::valid_pin_path(&self.path) {
            Some(self.path.as_str())
        } else {
            None
        }
    }
}

/// Snapshot of loader pinning state exposed in `/health`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct BpfPinStatus {
    pinned: bool,
    reused_maps: u32,
    reused_links: u32,
    pin_path: Option<String>,
}

fn bpf_pin_status_json(p: &BpfPinStatus) -> Value {
    json!({
        "bpf_pinned": p.pinned,
        "bpf_reused_maps": p.reused_maps,
        "bpf_reused_links": p.reused_links,
        "bpf_pin_path": p.pin_path,
    })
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
                    if let Some(rest) = line.strip_prefix("iff:")
                        && rest.trim() == tap_name
                    {
                        return Some(pid);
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

unsafe extern "C" fn on_flow_event(ev_ptr: *const FlowEventRaw, user_data: *mut c_void) {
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
    let src_ip = Ipv4Addr::from(u32::from_be(ev.src_ip)).to_string();
    let dst_ip = Ipv4Addr::from(u32::from_be(ev.dst_ip)).to_string();
    let proto = match ev.proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        _ => "OTHER",
    }
    .to_owned();
    let direction = if ev.direction == FLOW_DIR_INGRESS {
        "ingress"
    } else {
        "egress"
    }
    .to_owned();
    let lineage_root = st.ledger.lineage_root(&id.machine_id);
    let flow = FleetFlowEvent {
        ts_ms: now_ms(),
        node_id: st.node_id.clone(),
        machine_id: id.machine_id,
        vm_name: id.name,
        lineage_root,
        src_ip,
        dst_ip,
        src_port: ev.src_port,
        dst_port: ev.dst_port,
        bytes: ev.bytes,
        proto,
        direction,
        action: flow_action_label(ev.action).to_owned(),
        detail: None,
    };
    if st.recent_flows.len() >= 500 {
        st.recent_flows.pop_front();
    }
    st.recent_flows.push_back(flow);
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
    if let Ok(line) = serde_json::to_string(&value)
        && let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&st.audit_log_path)
    {
        let _ = writeln!(f, "{line}");
    }
    value
}

/// Apply the machine's stored policy mode and token-bucket rate limit to a tap ifindex.
/// Called on every fresh attach, including Point-clone creation and Hibernate/Wake rebind.
/// True when this attach reopened a TCX link pair pinned by a previous daemon run
/// whose maps were also reused. In that case the kernel still holds the policy that
/// was programmed before the restart, and the fresh in-memory defaults must not overwrite it.
fn should_preserve_kernel_policy(reused_maps: u32, tap_reused: bool) -> bool {
    reused_maps > 0 && tap_reused
}

/// Every interface ifindex currently present on the host.
fn local_ifindexes() -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            if let Ok(raw) = fs::read_to_string(entry.path().join("ifindex"))
                && let Ok(ifindex) = raw.trim().parse::<u32>()
            {
                out.insert(ifindex);
            }
        }
    }
    out
}

/// Whether any surviving kernel counter in `sample` is non-zero.
fn sample_has_kernel_counters(sample: &RawSample) -> bool {
    sample.tx_bytes != 0
        || sample.tx_packets != 0
        || sample.rx_bytes != 0
        || sample.rx_packets != 0
        || sample.tx_dropped_packets != 0
        || sample.tx_dropped_bytes != 0
        || sample.tx_throttled_packets != 0
        || sample.tx_throttled_bytes != 0
        || sample.vcpu_ns != 0
        || sample.vm_exits != 0
}

/// Decide whether the first post-restart observation of a tap must become the ledger
/// baseline instead of being billed.
///
/// Only a daemon that reused pinned maps (`reused_maps > 0`) can see counters left by a
/// previous run, and only while the machine's active epoch has no baseline yet. The tap
/// qualifies when its pinned TCX link pair was reused, or when the tap already existed
/// when this process started and its kernel counters are non-zero (link pins missing or
/// stale, but the counter maps survived). A tap created after startup is not in
/// `ifindexes_at_start` and has no reused link, so a brand-new VM bills from 0.
fn should_seed_restart_baseline(
    reused_maps: u32,
    tap_reused: bool,
    ifindex_present_at_start: bool,
    counters_nonzero: bool,
    already_baselined: bool,
) -> bool {
    if reused_maps == 0 || already_baselined {
        return false;
    }
    tap_reused || (ifindex_present_at_start && counters_nonzero)
}

fn policy_mode_from_kernel(mode: Option<u32>) -> PolicyMode {
    match mode {
        Some(v) if v == PolicyMode::Enforce.as_u32() => PolicyMode::Enforce,
        _ => PolicyMode::Audit,
    }
}

fn cidr_label_from_lpm(key: LpmIpv4Key) -> String {
    let ip = std::net::Ipv4Addr::from(key.ipv4_be.to_ne_bytes());
    format!("{ip}/{}", key.prefixlen)
}

/// Copy preserved kernel deny lists into the daemon's in-memory egress policy.
fn hydrate_deny_lists_from_kernel(st: &mut DaemonState, bpf: &LiveBpf) {
    let mut cidrs = Vec::new();
    for key in bpf.list_deny_cidrs() {
        let label = cidr_label_from_lpm(key);
        if let Some(rule) = CidrRule::parse(&label)
            && !cidrs.iter().any(|r: &CidrRule| r.label == rule.label)
        {
            cidrs.push(rule);
        }
    }
    cidrs.sort_by(|a, b| a.label.cmp(&b.label));
    st.policy.denied_cidrs = cidrs;
    st.policy.denied_ports = bpf.list_deny_ports();
}

fn apply_machine_kernel_policy(bpf: &LiveBpf, st: &DaemonState, mid: &str, ifindex: u32) {
    let mode = st.ledger.policy_mode(mid);
    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
    let rl = st.ledger.rate_limit(mid);
    if rl.is_limited() {
        if let Err(e) = bpf.set_ratelimit(ifindex, rl.rate_bytes_per_sec, rl.burst_bytes) {
            eprintln!(
                "[virtax-meter] warning: failed to program rate limit for {mid} on ifindex {ifindex}: {e}"
            );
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
                "compute": st.machine_compute.get(&id.machine_id).copied().unwrap_or_default(),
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
        "recent_flows": st.recent_flows,
        "audit_chain": {
            "algorithm": "sha256",
            "records": st.audit_records,
            "head": st.audit_head_hash,
            "path": st.audit_log_path,
        },
    })
}

struct HttpReq {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    auth_header: Option<String>,
    body: String,
}

fn check_bearer_auth(expected: Option<&str>, header: Option<&str>) -> bool {
    let Some(secret) = expected.filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(hdr) = header else {
        return false;
    };
    let Some(tok) = hdr
        .strip_prefix("Bearer ")
        .or_else(|| hdr.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(tok.trim().as_bytes(), secret.as_bytes())
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpReq> {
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
    let mut query = BTreeMap::new();
    let path = match raw_path.split_once('?') {
        Some((p, q)) => {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=')
                    && !k.is_empty()
                {
                    query.insert(k.to_owned(), v.to_owned());
                }
            }
            p.to_owned()
        }
        None => raw_path,
    };

    let mut content_len: usize = 0;
    let mut auth_header = None;
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0).min(65536);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header = Some(v.trim().to_owned());
            }
        }
    }

    while buf.len() < hdr_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let body_end = (hdr_end + content_len).min(buf.len());
    let body = String::from_utf8_lossy(&buf[hdr_end..body_end]).to_string();
    Some(HttpReq {
        method,
        path,
        query,
        auth_header,
        body,
    })
}

fn handle_http_client(
    mut stream: TcpStream,
    state: Arc<Mutex<DaemonState>>,
    bpf: Arc<LiveBpf>,
    auth_token: Arc<Option<String>>,
) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };
    let HttpReq {
        method,
        path,
        query,
        auth_header,
        body: req_body,
    } = req;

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

    if path.starts_with("/policy")
        && (method == "POST" || method == "DELETE")
        && !check_bearer_auth(auth_token.as_deref(), auth_header.as_deref())
    {
        let body = r#"{"error":"unauthorized"}"#.to_owned() + "\n";
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let (status, content_type, body) = match (method.as_str(), path.as_str()) {
        ("GET", "/") => (
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.to_owned(),
        ),
        ("GET", "/metrics") => {
            let st = state.lock().unwrap();
            (
                "200 OK",
                "text/plain; version=0.0.4",
                render_prometheus(&st.ledger),
            )
        }
        ("GET", "/bill") => {
            let st = state.lock().unwrap();
            (
                "200 OK",
                "text/plain; charset=utf-8",
                render_billing_tree(&st.ledger),
            )
        }
        ("GET", "/flows") => {
            let st = state.lock().unwrap();
            let vm_id = query.get("vm_id").map(String::as_str);
            let action = query.get("action").map(String::as_str);
            let flows: Vec<&FleetFlowEvent> = st
                .recent_flows
                .iter()
                .rev()
                .filter(|f| {
                    vm_id.is_none_or(|v| f.machine_id == v || f.lineage_root == v)
                        && action.is_none_or(|a| f.action.eq_ignore_ascii_case(a))
                })
                .collect();
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&flows).unwrap_or_default() + "\n",
            )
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
            (
                "200 OK",
                "application/json",
                build_policy_json(&st).to_string() + "\n",
            )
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
                                let ifx =
                                    ifx_opt.or_else(|| st.attached_ifindexes.get(&id).copied());
                                if let Some(ifindex) = ifx {
                                    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                }
                            }
                            eprintln!(
                                "[virtax-meter] policy mode updated: ALL machines -> {}",
                                mode.as_str()
                            );
                            (
                                "200 OK",
                                "application/json",
                                build_policy_json(&st).to_string() + "\n",
                            )
                        } else {
                            match st.ledger.set_policy_mode(mid, mode) {
                                Ok(ifx_opt) => {
                                    let ifx =
                                        ifx_opt.or_else(|| st.attached_ifindexes.get(mid).copied());
                                    if let Some(ifindex) = ifx {
                                        let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                    }
                                    eprintln!(
                                        "[virtax-meter] policy mode updated: {mid} -> {}",
                                        mode.as_str()
                                    );
                                    (
                                        "200 OK",
                                        "application/json",
                                        build_policy_json(&st).to_string() + "\n",
                                    )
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
            match parsed
                .ok()
                .and_then(|v| v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned))
            {
                Some(cidr) => {
                    let mut st = state.lock().unwrap();
                    match st.policy.add_denied_cidr(&cidr) {
                        Ok((label, key)) => {
                            let _ = bpf.add_deny_cidr(key);
                            eprintln!(
                                "[virtax-meter] added denied CIDR {label} to kernel LPM Trie"
                            );
                            (
                                "200 OK",
                                "application/json",
                                build_policy_json(&st).to_string() + "\n",
                            )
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
            match parsed
                .ok()
                .and_then(|v| v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned))
            {
                Some(cidr) => {
                    let mut st = state.lock().unwrap();
                    match st.policy.remove_denied_cidr(&cidr) {
                        Ok((label, key)) => {
                            let _ = bpf.del_deny_cidr(key);
                            eprintln!(
                                "[virtax-meter] removed denied CIDR {label} from kernel LPM Trie"
                            );
                            (
                                "200 OK",
                                "application/json",
                                build_policy_json(&st).to_string() + "\n",
                            )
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
            match parsed
                .ok()
                .and_then(|v| v.get("port").and_then(|x| x.as_u64()))
                .and_then(|p| u16::try_from(p).ok())
            {
                Some(port) => {
                    let mut st = state.lock().unwrap();
                    st.policy.add_denied_port(port);
                    let _ = bpf.add_deny_port(port);
                    eprintln!("[virtax-meter] added denied port {port} to kernel hash map");
                    (
                        "200 OK",
                        "application/json",
                        build_policy_json(&st).to_string() + "\n",
                    )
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
            match parsed
                .ok()
                .and_then(|v| v.get("port").and_then(|x| x.as_u64()))
                .and_then(|p| u16::try_from(p).ok())
            {
                Some(port) => {
                    let mut st = state.lock().unwrap();
                    st.policy.remove_denied_port(port);
                    let _ = bpf.del_deny_port(port);
                    eprintln!("[virtax-meter] removed denied port {port} from kernel hash map");
                    (
                        "200 OK",
                        "application/json",
                        build_policy_json(&st).to_string() + "\n",
                    )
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
                    let port = v
                        .get("port")
                        .and_then(|x| x.as_u64())
                        .and_then(|p| u16::try_from(p).ok());
                    let mode_opt = v
                        .get("mode")
                        .and_then(|x| x.as_str())
                        .and_then(PolicyMode::parse_str);
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    let mut err_msg: Option<String> = None;
                    if let Some(c) = cidr {
                        match st.policy.add_denied_cidr(&c) {
                            Ok((label, key)) => {
                                let _ = bpf.add_deny_cidr(key);
                                eprintln!(
                                    "[virtax-meter] federated block CIDR {label} applied to kernel LPM Trie"
                                );
                            }
                            Err(e) => err_msg = Some(e),
                        }
                    }
                    if err_msg.is_none() {
                        if let Some(p) = port
                            && st.policy.add_denied_port(p)
                        {
                            let _ = bpf.add_deny_port(p);
                            eprintln!(
                                "[virtax-meter] federated block port {p} applied to kernel map"
                            );
                        }
                        if let Some(mode) = mode_opt {
                            let updated = st.ledger.set_all_policy_mode(mode);
                            for (id, ifx_opt) in updated {
                                let ifx =
                                    ifx_opt.or_else(|| st.attached_ifindexes.get(&id).copied());
                                if let Some(ifindex) = ifx {
                                    let _ = bpf.set_policy_mode(ifindex, mode.as_u32());
                                }
                            }
                        }
                        if let Some(ep) = epoch_opt
                            && ep > st.policy_epoch
                        {
                            st.policy_epoch = ep;
                        }
                    }
                    match err_msg {
                        Some(e) => (
                            "400 Bad Request",
                            "application/json",
                            json!({"error": e}).to_string() + "\n",
                        ),
                        None => (
                            "200 OK",
                            "application/json",
                            build_policy_json(&st).to_string() + "\n",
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
        ("DELETE", "/policy/block") => {
            let parsed: Result<Value, _> = serde_json::from_str(&req_body);
            match parsed {
                Ok(v) => {
                    let cidr = v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned);
                    let port = v
                        .get("port")
                        .and_then(|x| x.as_u64())
                        .and_then(|p| u16::try_from(p).ok());
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    if let Some(c) = cidr
                        && let Ok((label, key)) = st.policy.remove_denied_cidr(&c)
                    {
                        let _ = bpf.del_deny_cidr(key);
                        eprintln!("[virtax-meter] federated unblock CIDR {label}");
                    }
                    if let Some(p) = port
                        && st.policy.remove_denied_port(p)
                    {
                        let _ = bpf.del_deny_port(p);
                        eprintln!("[virtax-meter] federated unblock port {p}");
                    }
                    if let Some(ep) = epoch_opt
                        && ep > st.policy_epoch
                    {
                        st.policy_epoch = ep;
                    }
                    (
                        "200 OK",
                        "application/json",
                        build_policy_json(&st).to_string() + "\n",
                    )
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
                    let mid = v
                        .get("machine_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("*")
                        .to_owned();
                    let rate = v
                        .get("rate_bytes_per_sec")
                        .or_else(|| v.get("rate_bps"))
                        .and_then(|x| x.as_u64());
                    let burst = v.get("burst_bytes").and_then(|x| x.as_u64()).unwrap_or(0);
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    match rate {
                        Some(rate) => {
                            let mut st = state.lock().unwrap();
                            if let Some(ep) = epoch_opt
                                && ep > st.policy_epoch
                            {
                                st.policy_epoch = ep;
                            }
                            if mid == "*" || mid.is_empty() {
                                let updated =
                                    st.ledger.set_all_rate_limit(RateLimit::new(rate, burst));
                                for (id, ifx_opt) in updated {
                                    let ifx = st.attached_ifindexes.get(&id).copied().or(ifx_opt);
                                    if let Some(ifindex) = ifx {
                                        apply_machine_kernel_policy(&bpf, &st, &id, ifindex);
                                    }
                                }
                                eprintln!(
                                    "[virtax-meter] rate limit updated: ALL machines -> {rate} B/s burst {burst} B"
                                );
                                (
                                    "200 OK",
                                    "application/json",
                                    build_policy_json(&st).to_string() + "\n",
                                )
                            } else {
                                match st.ledger.set_rate_limit(&mid, RateLimit::new(rate, burst)) {
                                    Ok(ifx_opt) => {
                                        let ifx =
                                            st.attached_ifindexes.get(&mid).copied().or(ifx_opt);
                                        if let Some(ifindex) = ifx {
                                            apply_machine_kernel_policy(&bpf, &st, &mid, ifindex);
                                        }
                                        let rl = st.ledger.rate_limit(&mid);
                                        eprintln!(
                                            "[virtax-meter] rate limit updated: {mid} -> {} B/s burst {} B (ifindex={ifx:?})",
                                            rl.rate_bytes_per_sec, rl.burst_bytes
                                        );
                                        (
                                            "200 OK",
                                            "application/json",
                                            build_policy_json(&st).to_string() + "\n",
                                        )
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
                            r#"{"error":"u64 rate_bytes_per_sec (or rate_bps) is required"}"#
                                .to_owned()
                                + "\n",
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
                    let mid = v
                        .get("machine_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("*")
                        .to_owned();
                    let epoch_opt = v.get("policy_epoch").and_then(|x| x.as_u64());
                    let mut st = state.lock().unwrap();
                    if let Some(ep) = epoch_opt
                        && ep > st.policy_epoch
                    {
                        st.policy_epoch = ep;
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
                        (
                            "200 OK",
                            "application/json",
                            build_policy_json(&st).to_string() + "\n",
                        )
                    } else {
                        match st.ledger.set_rate_limit(&mid, RateLimit::default()) {
                            Ok(ifx_opt) => {
                                let ifx = st.attached_ifindexes.get(&mid).copied().or(ifx_opt);
                                if let Some(ifindex) = ifx {
                                    bpf.clear_ratelimit(ifindex);
                                }
                                eprintln!("[virtax-meter] rate limit cleared: {mid}");
                                (
                                    "200 OK",
                                    "application/json",
                                    build_policy_json(&st).to_string() + "\n",
                                )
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
            ("200 OK", "application/json", {
                let mut v = json!({"status": "ok", "role": "worker", "version": env!("CARGO_PKG_VERSION"), "node_id": st.node_id, "policy_epoch": st.policy_epoch});
                // reused_links grows as attach_tap reopens pinned TCX links, which happens
                // after startup, so read the live loader counter instead of the startup snapshot.
                let mut pin_status = st.bpf_pin.clone();
                pin_status.reused_links = bpf.reused_links();
                pin_status.reused_maps = bpf.reused_maps();
                pin_status.pinned = bpf.is_pinned();
                if let (Some(obj), Some(pin)) = (
                    v.as_object_mut(),
                    bpf_pin_status_json(&pin_status).as_object(),
                ) {
                    for (k, val) in pin {
                        obj.insert(k.clone(), val.clone());
                    }
                }
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "baseline_seeded_vms".to_owned(),
                        json!(st.baseline_seeded.len()),
                    );
                }
                v.to_string() + "\n"
            })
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
            eprintln!(
                "[virtax-meter] warning: failed to insert CIDR {}: {e}",
                rule.label
            );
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
                st.point_parents
                    .insert(pid.to_owned(), of_machine.to_owned());
                st.ledger
                    .register_point_parent(pid.to_owned(), of_machine.to_owned());
                if st.ledger.machine_identity(of_machine).is_some() {
                    let final_sample =
                        st.attached_ifindexes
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
                    let _ =
                        st.ledger
                            .on_before_capture(of_machine, pid.to_owned(), final_sample, ts);
                    eprintln!(
                        "[virtax-meter] point {pid} captured from {of_machine} -> sealed pre-capture epoch"
                    );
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
        let name = m
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(mid)
            .to_owned();
        let phase = m
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_owned();
        let from_point = m
            .get("from")
            .and_then(|v| v.as_str())
            .or_else(|| {
                m.get("labels")
                    .and_then(|l| l.get("from-point"))
                    .and_then(|v| v.as_str())
            })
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
            .or_else(|| {
                m.get("labels")
                    .and_then(|l| l.get("worker"))
                    .and_then(|v| v.as_str())
            });
        if let Some(wf) = worker_filter
            && let Some(aw) = assigned_worker
            && aw != wf
        {
            continue;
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
                vcpus: m
                    .get("shape")
                    .and_then(|s| s.get("cpus"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1) as u32,
                memory_bytes: m
                    .get("shape")
                    .and_then(|s| s.get("memory"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                parent_machine_id: None,
                source_point_id: from_point.clone(),
                labels: BTreeMap::new(),
            };
            if let Some(pt) = from_point.as_deref() {
                let _ = st
                    .ledger
                    .on_after_start_from_point(ident, pt, format!("guest-{mid}"), ts);
                eprintln!(
                    "[virtax-meter] registered FORKED machine {mid} ({name}) from point {pt} tap={tap_name} ifindex={ifindex:?} vmm_pid={vmm_pid:?}"
                );
            } else {
                st.ledger.on_boot(ident, ts, Some(format!("guest-{mid}")));
                eprintln!(
                    "[virtax-meter] registered ROOT machine {mid} ({name}) tap={tap_name} ifindex={ifindex:?} vmm_pid={vmm_pid:?}"
                );
            }
        } else {
            match (prev_phase.as_deref(), phase.as_str()) {
                (Some("running"), "hibernated") | (Some("hibernating"), "hibernated") => {
                    if let Some(old_ifx) = st.attached_ifindexes.remove(mid) {
                        detach_machine_tap(bpf, old_ifx);
                    }
                    let _ = st.ledger.on_hibernate(mid, None, ts);
                    eprintln!("[virtax-meter] machine {mid} HIBERNATED -> sealed epoch");
                }
                (Some("hibernated"), "running") | (Some("waking"), "running") => {
                    let _ = st.ledger.on_after_wake(mid, ifindex, None, ts);
                    eprintln!(
                        "[virtax-meter] machine {mid} WOKE UP -> opened new epoch tap={tap_name} ifindex={ifindex:?}"
                    );
                }
                (Some("running"), "stopped") => {
                    if let Some(old_ifx) = st.attached_ifindexes.remove(mid) {
                        detach_machine_tap(bpf, old_ifx);
                    }
                    let _ = st.ledger.on_stop(mid, None, ts);
                    eprintln!("[virtax-meter] machine {mid} STOPPED -> sealed epoch");
                }
                _ => {}
            }
        }
        st.machine_phases.insert(mid.to_owned(), phase.clone());

        // Attach TCX eBPF to running machine's tap if not attached yet (or if ifindex changed on wake)
        if phase == "running"
            && let Some(ifx) = ifindex
        {
            let already = st.attached_ifindexes.get(mid).copied();
            if already != Some(ifx) {
                if let Some(old) = already {
                    detach_machine_tap(bpf, old);
                }
                match bpf.attach_tap(ifx) {
                    Ok(()) => {
                        if should_preserve_kernel_policy(bpf.reused_maps(), bpf.tap_was_reused(ifx))
                        {
                            // Kernel policy survived the restart. Hydrate userspace from it;
                            // do not write the rebuilt default (audit / unlimited) back.
                            let mode = policy_mode_from_kernel(bpf.get_policy_mode(ifx));
                            let rl = match bpf.get_ratelimit(ifx) {
                                Some((rate, burst)) if rate > 0 => RateLimit {
                                    rate_bytes_per_sec: rate,
                                    burst_bytes: burst,
                                },
                                _ => RateLimit::default(),
                            };
                            let _ = st.ledger.set_policy_mode(mid, mode);
                            let _ = st.ledger.set_rate_limit(mid, rl);
                            eprintln!(
                                "[virtax-meter] preserved kernel policy for {mid} on ifindex {ifx} across restart [mode={} rate_limit={} B/s burst={} B]",
                                mode.as_str(),
                                rl.rate_bytes_per_sec,
                                rl.burst_bytes
                            );
                        } else {
                            apply_machine_kernel_policy(bpf, &st, mid, ifx);
                        }
                        let mode = st.ledger.policy_mode(mid);
                        let rl = st.ledger.rate_limit(mid);
                        st.attached_ifindexes.insert(mid.to_owned(), ifx);
                        eprintln!(
                            "[virtax-meter] attached TCX ingress(first)+egress to {tap_name}(ifindex={ifx}) for {mid} [mode={} rate_limit={} B/s burst={} B]",
                            mode.as_str(),
                            rl.rate_bytes_per_sec,
                            rl.burst_bytes
                        );
                    }
                    Err(e) => {
                        eprintln!("[virtax-meter] failed attaching to {tap_name}({ifx}): {e}");
                    }
                }
            }

            // Sample live eBPF tap + KVM vCPU counters
            let tc = bpf.read_tap(ifx).unwrap_or_default();
            let vmm_pid =
                vmm_pid.or_else(|| st.ledger.machine_identity(mid).and_then(|i| i.vmm_pid));
            let kc = vmm_pid.and_then(|p| bpf.read_kvm(p)).unwrap_or_default();
            if let Some(p) = vmm_pid {
                let reasons = bpf.read_kvm_exits(p);
                if !reasons.is_empty() {
                    let _ = st.ledger.set_kvm_exit_reasons(mid, &reasons);
                }
                let compute = sample_process_compute(p);
                st.machine_compute.insert(mid.to_owned(), compute);
            }
            let sample = RawSample {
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
            };
            // Restart with pinned maps: the surviving kernel counters include usage the
            // previous process already billed. Install them as the baseline before the
            // first billing sample so this tick records delta 0 instead of re-billing them.
            if st.attached_ifindexes.get(mid).copied() == Some(ifx)
                && should_seed_restart_baseline(
                    bpf.reused_maps(),
                    bpf.tap_was_reused(ifx),
                    st.ifindexes_at_start.contains(&ifx),
                    sample_has_kernel_counters(&sample),
                    st.ledger.has_sample_baseline(mid) || st.baseline_checked.contains(mid),
                )
                && matches!(st.ledger.seed_restart_baseline(mid, sample), Ok(true))
            {
                st.baseline_seeded.insert(mid.to_owned());
                eprintln!(
                    "[virtax-meter] seeded restart counter baseline for {mid} on ifindex {ifx} [tx_bytes={} rx_bytes={} tx_dropped_packets={} tx_throttled_packets={} vcpu_ns={} vm_exits={}]; first post-restart sample bills delta 0",
                    sample.tx_bytes,
                    sample.rx_bytes,
                    sample.tx_dropped_packets,
                    sample.tx_throttled_packets,
                    sample.vcpu_ns,
                    sample.vm_exits
                );
            }
            let _ = st.ledger.record_sample(mid, sample);
            if st.attached_ifindexes.get(mid).copied() == Some(ifx) {
                st.baseline_checked.insert(mid.to_owned());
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
    let Ok(out) = Command::new("bpftool")
        .args(["-j", "prog", "show"])
        .output()
    else {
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
            let prog_type = p
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("bpf")
                .to_owned();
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
                compute: st
                    .machine_compute
                    .get(&id.machine_id)
                    .copied()
                    .unwrap_or_default(),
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
        flows: st.recent_flows.iter().rev().take(64).cloned().collect(),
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
    let mut bpf_obj_explicit: Option<String> = None;
    let mut listen = "127.0.0.1:9464".to_owned();
    let mut audit_log = "/tmp/virtax-meter-audit.jsonl".to_owned();
    let mut tap_prefix = "virtax-x".to_owned();
    let mut vx_explicit: Option<String> = None;
    let mut pin_cfg = PinConfig::default();
    let mut default_mode = PolicyMode::Audit;
    let mut hub_url: Option<String> = None;
    let mut node_id = read_hostname();
    let mut agent_url: Option<String> = None;
    let mut push_interval_ms: u64 = 1000;
    let mut worker_filter: Option<String> = None;
    let mut auth_token: Option<String> = std::env::var("VIRTAX_METER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bpf-obj" if i + 1 < args.len() => {
                bpf_obj_explicit = Some(args[i + 1].clone());
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--audit-log" if i + 1 < args.len() => {
                audit_log = args[i + 1].clone();
                i += 2;
            }
            "--tap-prefix" if i + 1 < args.len() => {
                tap_prefix = args[i + 1].clone();
                i += 2;
            }
            "--vx" | "--vx-bin" if i + 1 < args.len() => {
                vx_explicit = Some(args[i + 1].clone());
                i += 2;
            }
            "--pin-path" if i + 1 < args.len() => {
                pin_cfg.path = args[i + 1].clone();
                pin_cfg.enabled = true;
                i += 2;
            }
            "--no-pin" => {
                pin_cfg.enabled = false;
                i += 1;
            }
            "--reset-pins" => {
                pin_cfg.reset = true;
                i += 1;
            }
            "--hub" if i + 1 < args.len() => {
                hub_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--node-id" if i + 1 < args.len() => {
                node_id = args[i + 1].clone();
                i += 2;
            }
            "--agent-url" if i + 1 < args.len() => {
                agent_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--push-interval-ms" if i + 1 < args.len() => {
                if let Ok(ms) = args[i + 1].parse::<u64>() {
                    push_interval_ms = ms.max(200);
                }
                i += 2;
            }
            "--worker-filter" if i + 1 < args.len() => {
                worker_filter = Some(args[i + 1].clone());
                i += 2;
            }
            "--auth-token" if i + 1 < args.len() => {
                auth_token = Some(args[i + 1].clone());
                i += 2;
            }
            "--enforce" => {
                default_mode = PolicyMode::Enforce;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let resolved_agent_url = agent_url.unwrap_or_else(|| format!("http://{listen}"));
    let bpf_obj = doctor::resolve_bpf_obj(bpf_obj_explicit.as_deref());
    let vx_bin = doctor::resolve_vx_bin(vx_explicit.as_deref());
    eprintln!("[virtax-meter] vx binary: {vx_bin}");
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
        recent_flows: VecDeque::new(),
        machine_compute: BTreeMap::new(),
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
        bpf_pin: BpfPinStatus::default(),
        ifindexes_at_start: local_ifindexes(),
        baseline_seeded: BTreeSet::new(),
        baseline_checked: BTreeSet::new(),
    }));

    // Leak a Box<Arc<...>> for the process lifetime so C ringbuf callback has a stable pointer
    let cb_ptr = Box::into_raw(Box::new(Arc::clone(&state))) as *mut c_void;
    let pin_dir = pin_cfg.effective_dir().map(str::to_owned);
    if pin_cfg.enabled && pin_dir.is_none() {
        eprintln!(
            "[virtax-meter] warning: invalid --pin-path '{}'; running without bpffs pinning",
            pin_cfg.path
        );
    }
    let bpf = Arc::new(
        LiveBpf::open_with_pins(
            &bpf_obj,
            pin_dir.as_deref(),
            pin_cfg.reset,
            on_egress_event,
            cb_ptr,
        )
        .expect("load eBPF object"),
    );
    let pin_status = BpfPinStatus {
        pinned: bpf.is_pinned(),
        reused_maps: bpf.reused_maps(),
        reused_links: bpf.reused_links(),
        pin_path: if bpf.is_pinned() {
            pin_dir.clone()
        } else {
            None
        },
    };
    state.lock().unwrap().bpf_pin = pin_status.clone();
    if pin_dir.is_some() {
        eprintln!(
            "[virtax-meter] bpffs pinning: active={} path={} reused_maps={} reset_pins={}",
            pin_status.pinned,
            pin_dir.as_deref().unwrap_or("-"),
            pin_status.reused_maps,
            pin_cfg.reset
        );
    } else {
        eprintln!("[virtax-meter] bpffs pinning: disabled");
    }
    bpf.set_flow_cb(on_flow_event, cb_ptr);
    if bpf.reused_maps() > 0 {
        // Pinned deny maps already contain the previous run's rules, including custom
        // CIDRs and any default the operator removed. Adopt them instead of rewriting defaults.
        let mut st = state.lock().unwrap();
        hydrate_deny_lists_from_kernel(&mut st, &bpf);
        eprintln!(
            "[virtax-meter] restored denied CIDRs {:?} and ports {:?} from pinned kernel maps",
            st.policy.denied_cidr_labels(),
            st.policy.denied_ports
        );
    } else {
        sync_policy_maps_initial(&bpf, &policy);
    }
    let auth_arc = Arc::new(auth_token.filter(|s| !s.is_empty()));
    eprintln!(
        "[virtax-meter] v{} node={node_id} loaded eBPF {bpf_obj} + flow_events RingBuffer + /proc compute sampler + KVM tracepoints + LPM Trie policy + token-bucket rate limiter (default_mode={}, auth={})",
        env!("CARGO_PKG_VERSION"),
        default_mode.as_str(),
        if auth_arc.is_some() { "bearer" } else { "open" }
    );

    // Start multi-threaded HTTP server (/, /events SSE, /policy*, /metrics, /bill, /audit, /health)
    let http_state = Arc::clone(&state);
    let http_bpf = Arc::clone(&bpf);
    let http_auth = Arc::clone(&auth_arc);
    let listener = TcpListener::bind(&listen).expect("bind HTTP server");
    eprintln!(
        "[virtax-meter] HTTP console & API listening on http://{listen} (/, /events, /flows, /policy, /policy/block, /policy/ratelimit, /metrics, /bill, /audit, /audit/verify)"
    );
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&http_state);
            let b = Arc::clone(&http_bpf);
            let a = Arc::clone(&http_auth);
            std::thread::spawn(move || {
                handle_http_client(stream, st, b, a);
            });
        }
    });

    // Optional multi-node Hub push & policy auto-reconcile thread
    if let Some(hub) = hub_url {
        let push_state = Arc::clone(&state);
        let push_bpf = Arc::clone(&bpf);
        let push_auth = Arc::clone(&auth_arc);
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
                if let Ok(body) = serde_json::to_string(&payload)
                    && let Ok((200, resp_body)) = http_request_with_auth(
                        "POST",
                        &ingest_url,
                        Some(&body),
                        push_auth.as_deref(),
                        2500,
                    )
                    && let Ok(resp) = serde_json::from_str::<IngestResponse>(&resp_body)
                    && let Some(dp) = resp.desired_policy
                {
                    let mut st = push_state.lock().unwrap();
                    apply_desired_policy(&push_bpf, &mut st, &dp);
                }
                std::thread::sleep(Duration::from_millis(push_interval_ms));
            }
        });
    }

    // Main loop: reconcile every 500ms, poll ringbuf every 100ms
    let mut tick = 0u64;
    loop {
        if tick.is_multiple_of(5) {
            reconcile_once(&vx_bin, &tap_prefix, worker_filter.as_deref(), &bpf, &state);
        }
        let _ = bpf.poll_ringbuf(100);
        tick = tick.wrapping_add(1);
    }
}

fn run_hub_cmd(args: &[String]) {
    let mut listen = "0.0.0.0:9110".to_owned();
    let mut pricing = PricingConfig::default();
    let mut auth_token: Option<String> = std::env::var("VIRTAX_METER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" if i + 1 < args.len() => {
                listen = args[i + 1].clone();
                i += 2;
            }
            "--auth-token" if i + 1 < args.len() => {
                auth_token = Some(args[i + 1].clone());
                i += 2;
            }
            "--price-vcpu-hr" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    pricing.price_vcpu_hr = v;
                }
                i += 2;
            }
            "--price-gib-hr" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    pricing.price_gib_hr = v;
                }
                i += 2;
            }
            "--price-egress-gb" if i + 1 < args.len() => {
                if let Ok(v) = args[i + 1].parse::<f64>() {
                    pricing.price_egress_gb = v;
                }
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    let cfg = HubConfig {
        listen,
        pricing,
        auth_token,
    };
    if let Err(e) = meter_hub::server::run_hub_server_with_config(cfg) {
        eprintln!("[virtax-meter-hub] fatal: {e}");
        std::process::exit(1);
    }
}

fn normalize_hub_url(raw: &str) -> String {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_owned()
    } else {
        format!("http://{raw}")
    }
}

fn run_fleet_flows_cmd(args: &[String]) {
    let mut hub = "http://127.0.0.1:9110".to_owned();
    let mut node: Option<String> = None;
    let mut vm: Option<String> = None;
    let mut action: Option<String> = None;
    let mut auth: Option<String> = std::env::var("VIRTAX_METER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hub" if i + 1 < args.len() => {
                hub = normalize_hub_url(&args[i + 1]);
                i += 2;
            }
            "--node" if i + 1 < args.len() => {
                node = Some(args[i + 1].clone());
                i += 2;
            }
            "--vm" if i + 1 < args.len() => {
                vm = Some(args[i + 1].clone());
                i += 2;
            }
            "--action" if i + 1 < args.len() => {
                action = Some(args[i + 1].clone());
                i += 2;
            }
            "--auth-token" if i + 1 < args.len() => {
                auth = Some(args[i + 1].clone());
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    let mut params = Vec::new();
    if let Some(n) = node {
        params.push(format!("node_id={n}"));
    }
    if let Some(v) = vm {
        params.push(format!("vm_id={v}"));
    }
    if let Some(a) = action {
        params.push(format!("action={a}"));
    }
    let path = if params.is_empty() {
        "/fleet/flows".to_owned()
    } else {
        format!("/fleet/flows?{}", params.join("&"))
    };
    let url = join_url(&hub, &path);
    match http_request_with_auth("GET", &url, None, auth.as_deref(), 3000) {
        Ok((code, body)) if (200..300).contains(&code) => print!("{body}"),
        Ok((code, body)) => {
            eprintln!("HTTP {code}: {body}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn run_fleet_quota_cmd(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let mut hub = "http://127.0.0.1:9110".to_owned();
    let mut lineage = String::new();
    let mut max_egress: Option<u64> = None;
    let mut max_cost: Option<f64> = None;
    let mut action = "quarantine".to_owned();
    let mut throttle_bps: Option<u64> = None;
    let mut auth: Option<String> = std::env::var("VIRTAX_METER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--hub" if i + 1 < args.len() => {
                hub = normalize_hub_url(&args[i + 1]);
                i += 2;
            }
            "--lineage" | "--lineage-root" if i + 1 < args.len() => {
                lineage = args[i + 1].clone();
                i += 2;
            }
            "--max-egress" | "--max-egress-bytes" if i + 1 < args.len() => {
                max_egress = args[i + 1].parse().ok();
                i += 2;
            }
            "--max-cost" | "--max-cost-usd" if i + 1 < args.len() => {
                max_cost = args[i + 1].parse().ok();
                i += 2;
            }
            "--action" if i + 1 < args.len() => {
                action = args[i + 1].clone();
                i += 2;
            }
            "--throttle-bps" if i + 1 < args.len() => {
                throttle_bps = args[i + 1].parse().ok();
                i += 2;
            }
            "--auth-token" if i + 1 < args.len() => {
                auth = Some(args[i + 1].clone());
                i += 2;
            }
            other if !other.starts_with("--") && lineage.is_empty() => {
                lineage = other.to_owned();
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let res = match sub {
        "list" => http_request_with_auth(
            "GET",
            &join_url(&hub, "/fleet/quota"),
            None,
            auth.as_deref(),
            3000,
        ),
        "set" => {
            if lineage.is_empty() || (max_egress.is_none() && max_cost.is_none()) {
                eprintln!(
                    "usage: virtax-meter fleet-quota set --hub <url> --lineage <root> [--max-egress <bytes>] [--max-cost <usd>] [--action quarantine|throttle] [--throttle-bps <bps>]"
                );
                std::process::exit(2);
            }
            let body = json!({
                "lineage_root": lineage,
                "max_egress_bytes": max_egress,
                "max_cost_usd": max_cost,
                "action": action,
                "throttle_bps": throttle_bps,
            })
            .to_string();
            http_request_with_auth(
                "POST",
                &join_url(&hub, "/fleet/quota"),
                Some(&body),
                auth.as_deref(),
                3000,
            )
        }
        "delete" | "del" => {
            if lineage.is_empty() {
                eprintln!("usage: virtax-meter fleet-quota delete --hub <url> --lineage <root>");
                std::process::exit(2);
            }
            let path = format!("/fleet/quota/{lineage}");
            http_request_with_auth(
                "DELETE",
                &join_url(&hub, &path),
                None,
                auth.as_deref(),
                3000,
            )
        }
        other => {
            eprintln!("unknown fleet-quota subcommand '{other}' (expected set | list | delete)");
            std::process::exit(2);
        }
    };

    match res {
        Ok((code, body)) if (200..300).contains(&code) => print!("{body}"),
        Ok((code, body)) => {
            eprintln!("HTTP {code}: {body}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn run_fleet_bill_cmd(args: &[String]) {
    let mut hub = "http://127.0.0.1:9110".to_owned();
    let mut raw_json = false;
    let mut auth: Option<String> = std::env::var("VIRTAX_METER_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hub" if i + 1 < args.len() => {
                hub = normalize_hub_url(&args[i + 1]);
                i += 2;
            }
            "--json" => {
                raw_json = true;
                i += 1;
            }
            "--auth-token" if i + 1 < args.len() => {
                auth = Some(args[i + 1].clone());
                i += 2;
            }
            other if !other.starts_with("--") => {
                hub = normalize_hub_url(other);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    match http_request_with_auth(
        "GET",
        &join_url(&hub, "/fleet/bill"),
        None,
        auth.as_deref(),
        3000,
    ) {
        Ok((code, body)) if (200..300).contains(&code) => {
            if raw_json {
                print!("{body}");
                return;
            }
            if let Ok(v) = serde_json::from_str::<Value>(&body) {
                println!(
                    "Fleet Billing Summary | nodes={}/{} online | VMs={} | lineages={} | total_usd=${:.6}",
                    v["online_nodes"].as_u64().unwrap_or(0),
                    v["node_count"].as_u64().unwrap_or(0),
                    v["machine_count"].as_u64().unwrap_or(0),
                    v["lineage_count"].as_u64().unwrap_or(0),
                    v["cost_usd"]["total_usd"].as_f64().unwrap_or(0.0),
                );
                println!(
                    "{:<18} {:<10} {:<18} {:>10} {:>10} {:>10} {:>11}",
                    "LINEAGE_ROOT",
                    "TENANT",
                    "NODES",
                    "CPU_US",
                    "RSS_BYTES",
                    "TX_BYTES",
                    "COST_USD"
                );
                if let Some(arr) = v["by_lineage"].as_array() {
                    for lin in arr {
                        let nodes: Vec<&str> = lin["nodes_seen"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
                            .unwrap_or_default();
                        println!(
                            "{:<18} {:<10} {:<18} {:>10} {:>10} {:>10} ${:>10.6}",
                            lin["lineage_root"].as_str().unwrap_or("-"),
                            lin["tenant"].as_str().unwrap_or("-"),
                            nodes.join(","),
                            lin["totals"]["compute"]["cpu_usage_us"]
                                .as_u64()
                                .unwrap_or(0),
                            lin["totals"]["compute"]["mem_rss_bytes"]
                                .as_u64()
                                .unwrap_or(0),
                            lin["totals"]["tx_bytes"].as_u64().unwrap_or(0),
                            lin["cost_usd"]["total_usd"].as_f64().unwrap_or(0.0),
                        );
                    }
                }
            } else {
                print!("{body}");
            }
        }
        Ok((code, body)) => {
            eprintln!("HTTP {code}: {body}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn run_guest_hook_cmd(args: &[String]) {
    let hook = match args.first().map(String::as_str) {
        Some("before-capture") => GuestHook::BeforeCapture,
        Some("after-start-from-point") => GuestHook::AfterStartFromPoint,
        Some("after-wake") => GuestHook::AfterWake,
        other => {
            eprintln!(
                "usage: virtax-meter guest-hook <before-capture|after-start-from-point|after-wake> (got {other:?})"
            );
            std::process::exit(2);
        }
    };
    let mid_path = args.get(1).map(String::as_str).unwrap_or("/etc/machine-id");
    let state_path = args
        .get(2)
        .map(String::as_str)
        .unwrap_or("/run/virtax-meter/lineage.json");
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
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    Ok(resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or(resp))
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
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "audit" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9464");
            match http_get(addr, "/audit") {
                Ok(body) => print!("{body}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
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
        "doctor" => {
            let code = doctor::run_doctor(&args[2..]);
            std::process::exit(code);
        }
        "hub" => run_hub_cmd(&args[2..]),
        "fleet-bill" => run_fleet_bill_cmd(&args[2..]),
        "fleet-flows" => run_fleet_flows_cmd(&args[2..]),
        "fleet-quota" => run_fleet_quota_cmd(&args[2..]),
        "fleet-verify" => {
            let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9110");
            match http_get(addr, "/fleet/audit/verify") {
                Ok(body) => print!("{body}"),
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "guest-hook" => run_guest_hook_cmd(&args[2..]),
        _ => {
            eprintln!(
                "virtax-meter v{} commands: doctor | hub | run | bill | audit | watch | verify-audit <path> | fleet-bill | fleet-flows | fleet-quota <set|list|delete> | fleet-verify | guest-hook",
                env!("CARGO_PKG_VERSION")
            );
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_auth_and_hub_url_normalization() {
        assert!(check_bearer_auth(None, None));
        assert!(!check_bearer_auth(Some("tok123"), None));
        assert!(!check_bearer_auth(Some("tok123"), Some("Bearer wrong")));
        assert!(check_bearer_auth(Some("tok123"), Some("Bearer tok123")));
        assert_eq!(normalize_hub_url("127.0.0.1:9110"), "http://127.0.0.1:9110");
        assert_eq!(
            normalize_hub_url("http://10.0.0.1:9110"),
            "http://10.0.0.1:9110"
        );
    }

    #[test]
    fn pin_config_defaults_and_effective_dir() {
        let d = PinConfig::default();
        assert!(d.enabled);
        assert!(!d.reset);
        assert_eq!(d.path, "/sys/fs/bpf/virtax_meter");
        assert_eq!(d.effective_dir(), Some("/sys/fs/bpf/virtax_meter"));

        let disabled = PinConfig {
            enabled: false,
            ..PinConfig::default()
        };
        assert_eq!(disabled.effective_dir(), None);

        let custom = PinConfig {
            path: "/sys/fs/bpf/custom_meter".to_owned(),
            reset: true,
            ..PinConfig::default()
        };
        assert_eq!(custom.effective_dir(), Some("/sys/fs/bpf/custom_meter"));
        assert!(custom.reset);

        let invalid = PinConfig {
            path: "relative/pins".to_owned(),
            ..PinConfig::default()
        };
        assert_eq!(invalid.effective_dir(), None);
    }

    #[test]
    fn health_pin_status_serialization() {
        let fresh = bpf_pin_status_json(&BpfPinStatus::default());
        assert_eq!(fresh["bpf_pinned"], false);
        assert_eq!(fresh["bpf_reused_maps"], 0);
        assert!(fresh["bpf_pin_path"].is_null());

        let restarted = bpf_pin_status_json(&BpfPinStatus {
            pinned: true,
            reused_maps: 10,
            reused_links: 4,
            pin_path: Some("/sys/fs/bpf/virtax_meter".to_owned()),
        });
        let text = restarted.to_string();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["bpf_pinned"], true);
        assert_eq!(parsed["bpf_reused_maps"], 10);
        assert_eq!(parsed["bpf_reused_links"], 4);
        assert_eq!(parsed["bpf_pin_path"], "/sys/fs/bpf/virtax_meter");
    }

    #[test]
    fn preserved_kernel_policy_only_when_maps_and_tap_links_were_reused() {
        assert!(should_preserve_kernel_policy(10, true));
        assert!(!should_preserve_kernel_policy(10, false));
        assert!(!should_preserve_kernel_policy(0, true));
        assert!(!should_preserve_kernel_policy(0, false));
    }

    #[test]
    fn kernel_policy_mode_hydration_maps_enforce_and_missing_entries() {
        assert_eq!(policy_mode_from_kernel(Some(1)), PolicyMode::Enforce);
        assert_eq!(policy_mode_from_kernel(Some(0)), PolicyMode::Audit);
        assert_eq!(policy_mode_from_kernel(None), PolicyMode::Audit);
        let key = LpmIpv4Key {
            prefixlen: 32,
            ipv4_be: u32::from_ne_bytes([1, 1, 1, 1]),
        };
        assert_eq!(cidr_label_from_lpm(key), "1.1.1.1/32");
    }

    #[test]
    fn health_reports_live_reused_links_after_attach() {
        let startup = BpfPinStatus {
            pinned: true,
            reused_maps: 10,
            reused_links: 0,
            pin_path: Some("/sys/fs/bpf/virtax_meter".to_owned()),
        };
        let mut live = startup.clone();
        live.reused_links = 2;
        let parsed = bpf_pin_status_json(&live);
        assert_eq!(parsed["bpf_pinned"], true);
        assert_eq!(parsed["bpf_reused_maps"], 10);
        assert_eq!(parsed["bpf_reused_links"], 2);
    }

    #[test]
    fn restart_baseline_only_seeded_for_taps_that_survived_restart() {
        // Fresh start (no reused maps): never seed.
        assert!(!should_seed_restart_baseline(0, true, true, true, false));
        // Reused maps + reused TCX link: seed even when counters are still zero.
        assert!(should_seed_restart_baseline(10, true, true, false, false));
        // Reused maps, links not reused, tap existed at startup with surviving counters.
        assert!(should_seed_restart_baseline(10, false, true, true, false));
        // Tap existed at startup but has no counters: nothing to skip, bill from 0.
        assert!(!should_seed_restart_baseline(10, false, true, false, false));
        // Brand-new VM created after restart: tap did not exist at startup, no reused link.
        assert!(!should_seed_restart_baseline(10, false, false, true, false));
        // Already baselined (later tick, epoch already sampled, or machine already
        // observed once in this process before a wake / post-capture epoch): never reseed.
        assert!(!should_seed_restart_baseline(10, true, true, true, true));
    }

    #[test]
    fn sample_counter_presence_covers_every_kernel_counter() {
        let zero = RawSample {
            ifindex: 3,
            tx_bytes: 0,
            tx_packets: 0,
            rx_bytes: 0,
            rx_packets: 0,
            tx_dropped_packets: 0,
            tx_dropped_bytes: 0,
            tx_throttled_packets: 0,
            tx_throttled_bytes: 0,
            vcpu_ns: 0,
            vm_exits: 0,
            sampled_at_ms: 0,
        };
        assert!(!sample_has_kernel_counters(&zero));
        for mutate in [
            (|s: &mut RawSample| s.tx_bytes = 1) as fn(&mut RawSample),
            |s| s.tx_packets = 1,
            |s| s.rx_bytes = 1,
            |s| s.rx_packets = 1,
            |s| s.tx_dropped_packets = 1,
            |s| s.tx_dropped_bytes = 1,
            |s| s.tx_throttled_packets = 1,
            |s| s.tx_throttled_bytes = 1,
            |s| s.vcpu_ns = 1,
            |s| s.vm_exits = 1,
        ] {
            let mut s = zero;
            mutate(&mut s);
            assert!(sample_has_kernel_counters(&s));
        }
        assert!(local_ifindexes().contains(&1), "loopback ifindex 1 exists");
    }
}
