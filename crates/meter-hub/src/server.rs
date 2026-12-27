use crate::aggregator::FleetAggregator;
use crate::http_client::{http_request_with_auth, join_url};
use crate::model::{
    FleetPolicyAckResponse, LineageQuotaRequest, NodeAck, PricingConfig, QuotaAction,
    QuotaBreachEvent, WorkerIngestPayload,
};
use meter_common::constant_time_eq;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FLEET_HTML: &str = include_str!("fleet.html");

#[derive(Clone, Debug)]
pub struct HubConfig {
    pub listen: String,
    pub pricing: PricingConfig,
    pub auth_token: Option<String>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:9110".to_owned(),
            pricing: PricingConfig::default(),
            auth_token: None,
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct ParsedRequest {
    method: String,
    path: String,
    query: BTreeMap<String, String>,
    auth_header: Option<String>,
    body: String,
}

fn parse_query_params(raw_query: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in raw_query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() {
                map.insert(k.to_owned(), v.to_owned());
            }
        }
    }
    map
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedRequest> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    let mut header_end = None;

    while buf.len() < 1024 * 1024 {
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
    let (path, query) = match raw_path.split_once('?') {
        Some((p, q)) => (p.to_owned(), parse_query_params(q)),
        None => (raw_path, BTreeMap::new()),
    };

    let mut content_len: usize = 0;
    let mut auth_header = None;
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0).min(1024 * 1024);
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
    Some(ParsedRequest {
        method,
        path,
        query,
        auth_header,
        body,
    })
}

fn check_bearer_auth(expected: Option<&str>, header: Option<&str>) -> bool {
    let Some(secret) = expected.filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(hdr) = header else {
        return false;
    };
    let Some(token) = hdr
        .strip_prefix("Bearer ")
        .or_else(|| hdr.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(token.trim().as_bytes(), secret.as_bytes())
}

fn requires_auth(method: &str, path: &str) -> bool {
    if path == "/fleet/ingest" && method == "POST" {
        return true;
    }
    if (path.starts_with("/fleet/policy") || path.starts_with("/fleet/quota"))
        && (method == "POST" || method == "DELETE" || method == "PUT")
    {
        return true;
    }
    false
}

fn broadcast_to_workers(
    agg: &Arc<Mutex<FleetAggregator>>,
    auth_token: Option<&str>,
    method: &str,
    path: &str,
    payload: &Value,
    epoch: u64,
    ts: u64,
) -> Vec<NodeAck> {
    let targets = agg.lock().unwrap().online_worker_targets(ts);
    let body_str = payload.to_string();
    let mut acks = Vec::with_capacity(targets.len());

    for (node_id, agent_url) in targets {
        let url = join_url(&agent_url, path);
        match http_request_with_auth(method, &url, Some(&body_str), auth_token, 2500) {
            Ok((code, _resp_body)) if (200..300).contains(&code) => {
                agg.lock().unwrap().mark_node_policy_epoch(&node_id, epoch);
                acks.push(NodeAck {
                    node_id,
                    agent_url,
                    ok: true,
                    status_code: Some(code),
                    error: None,
                });
            }
            Ok((code, resp_body)) => {
                acks.push(NodeAck {
                    node_id,
                    agent_url,
                    ok: false,
                    status_code: Some(code),
                    error: Some(resp_body.trim().to_owned()),
                });
            }
            Err(e) => {
                acks.push(NodeAck {
                    node_id,
                    agent_url,
                    ok: false,
                    status_code: None,
                    error: Some(e),
                });
            }
        }
    }
    acks
}

fn enforce_breaches_on_workers(
    agg: &Arc<Mutex<FleetAggregator>>,
    auth_token: Option<&str>,
    breaches: &[QuotaBreachEvent],
    ts: u64,
) {
    for b in breaches {
        match b.action {
            QuotaAction::Quarantine => {
                let body = json!({
                    "cidr": "0.0.0.0/0",
                    "mode": "enforce",
                    "policy_epoch": b.policy_epoch,
                    "reason": b.reason,
                });
                let _ = broadcast_to_workers(
                    agg,
                    auth_token,
                    "POST",
                    "/policy/block",
                    &body,
                    b.policy_epoch,
                    ts,
                );
            }
            QuotaAction::Throttle => {
                let body = json!({
                    "machine_id": "*",
                    "rate_bytes_per_sec": b.throttle_bps,
                    "rate_bps": b.throttle_bps,
                    "burst_bytes": b.throttle_bps,
                    "policy_epoch": b.policy_epoch,
                    "reason": b.reason,
                });
                let _ = broadcast_to_workers(
                    agg,
                    auth_token,
                    "POST",
                    "/policy/ratelimit",
                    &body,
                    b.policy_epoch,
                    ts,
                );
            }
        }
    }
}

fn build_sse_snapshot(agg: &FleetAggregator, ts: u64) -> Value {
    let nodes = agg.nodes(ts);
    let bill = agg.billing_summary(ts);
    let flows: Vec<_> = agg.flows(None, None, None).into_iter().take(80).collect();
    let quotas = agg.list_quotas(ts);
    json!({
        "ts_ms": ts,
        "policy": agg.policy(),
        "nodes": nodes,
        "bill": bill,
        "flows": flows,
        "quotas": quotas,
        "hub_audit_head": agg.hub_audit_head(),
    })
}

fn handle_client(
    mut stream: TcpStream,
    agg: Arc<Mutex<FleetAggregator>>,
    auth_token: Arc<Option<String>>,
) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };

    if req.method == "GET" && req.path == "/fleet/events" {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
        if stream.write_all(hdr.as_bytes()).is_err() {
            return;
        }
        loop {
            let payload = {
                let guard = agg.lock().unwrap();
                build_sse_snapshot(&guard, now_ms()).to_string()
            };
            let frame = format!("data: {payload}\n\n");
            if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        return;
    }

    if requires_auth(&req.method, &req.path)
        && !check_bearer_auth(auth_token.as_deref(), req.auth_header.as_deref())
    {
        let body = r#"{"error":"unauthorized"}"#.to_owned() + "\n";
        let resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let ts = now_ms();
    let tok_ref = auth_token.as_deref();
    let (status, content_type, body) = match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", FLEET_HTML.to_owned()),
        ("GET", "/health") => (
            "200 OK",
            "application/json",
            json!({
                "status": "ok",
                "role": "hub",
                "version": "0.5.0",
                "auth_enabled": auth_token.is_some(),
            })
            .to_string()
                + "\n",
        ),
        ("POST", "/fleet/ingest") => match serde_json::from_str::<WorkerIngestPayload>(&req.body) {
            Ok(payload) => {
                if payload.node_id.trim().is_empty() {
                    (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"node_id is required"}"#.to_owned() + "\n",
                    )
                } else {
                    let (resp, breaches) = agg.lock().unwrap().ingest_and_evaluate(payload, ts);
                    if !breaches.is_empty() {
                        enforce_breaches_on_workers(&agg, tok_ref, &breaches, ts);
                    }
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_string(&resp).unwrap_or_default() + "\n",
                    )
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid ingest payload: {e}")}).to_string() + "\n",
            ),
        },
        ("GET", "/fleet/nodes") => {
            let guard = agg.lock().unwrap();
            let resp = json!({
                "ts_ms": ts,
                "policy_epoch": guard.policy_epoch(),
                "nodes": guard.nodes(ts),
            });
            ("200 OK", "application/json", resp.to_string() + "\n")
        }
        ("GET", "/fleet/flows") => {
            let node_id = req.query.get("node_id").map(String::as_str);
            let vm_id = req.query.get("vm_id").map(String::as_str);
            let action = req.query.get("action").map(String::as_str);
            let flows = agg.lock().unwrap().flows(node_id, vm_id, action);
            let resp = json!({
                "ts_ms": ts,
                "count": flows.len(),
                "flows": flows,
            });
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
            )
        }
        ("GET", "/fleet/bill") => {
            let bill = agg.lock().unwrap().billing_summary(ts);
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&bill).unwrap_or_default() + "\n",
            )
        }
        ("GET", "/fleet/lineage") => {
            let lineages = agg.lock().unwrap().lineage_tree(ts);
            let resp = json!({
                "ts_ms": ts,
                "lineages": lineages,
            });
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
            )
        }
        ("GET", "/fleet/metrics") => {
            let prom = agg.lock().unwrap().render_fleet_prometheus(ts);
            ("200 OK", "text/plain; version=0.0.4", prom)
        }
        ("GET", "/fleet/quota") => {
            let guard = agg.lock().unwrap();
            let resp = json!({
                "ts_ms": ts,
                "quotas": guard.list_quotas(ts),
                "hub_audit_head": guard.hub_audit_head(),
            });
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
            )
        }
        ("POST", "/fleet/quota") => match serde_json::from_str::<LineageQuotaRequest>(&req.body) {
            Ok(qreq) => {
                if qreq.lineage_root.trim().is_empty()
                    || (qreq.max_egress_bytes.is_none() && qreq.max_cost_usd.is_none())
                {
                    (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"lineage_root and at least one of max_egress_bytes or max_cost_usd are required"}"#
                            .to_owned()
                            + "\n",
                    )
                } else {
                    let (qstatus, breaches) = agg.lock().unwrap().set_quota(qreq, ts);
                    if !breaches.is_empty() {
                        enforce_breaches_on_workers(&agg, tok_ref, &breaches, ts);
                    }
                    let resp = json!({
                        "ok": true,
                        "quota": qstatus,
                        "breaches_triggered": breaches,
                    });
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
                    )
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid quota payload: {e}")}).to_string() + "\n",
            ),
        },
        ("DELETE", p) if p.starts_with("/fleet/quota/") => {
            let lroot = p.trim_start_matches("/fleet/quota/").trim();
            let removed = agg.lock().unwrap().delete_quota(lroot);
            if removed {
                (
                    "200 OK",
                    "application/json",
                    json!({"ok": true, "deleted": lroot}).to_string() + "\n",
                )
            } else {
                (
                    "404 Not Found",
                    "application/json",
                    json!({"ok": false, "error": format!("no quota for {lroot}")}).to_string()
                        + "\n",
                )
            }
        }
        ("GET", "/fleet/policy") => {
            let guard = agg.lock().unwrap();
            let node_sync: Vec<Value> = guard
                .nodes(ts)
                .into_iter()
                .map(|n| {
                    json!({
                        "node_id": n.node_id,
                        "status": n.status,
                        "policy_epoch": n.policy_epoch,
                        "synced": n.policy_synced,
                    })
                })
                .collect();
            let resp = json!({
                "policy": guard.policy(),
                "nodes": node_sync,
            });
            (
                "200 OK",
                "application/json",
                serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
            )
        }
        ("POST", "/fleet/policy/block") => match serde_json::from_str::<Value>(&req.body) {
            Ok(v) => {
                let cidr = v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned);
                let port = v
                    .get("port")
                    .and_then(|x| x.as_u64())
                    .and_then(|p| u16::try_from(p).ok());
                let mode = v
                    .get("mode")
                    .and_then(|x| x.as_str())
                    .map(str::to_owned)
                    .or_else(|| Some("enforce".to_owned()));
                if cidr.is_none() && port.is_none() {
                    (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"provide cidr and/or port"}"#.to_owned() + "\n",
                    )
                } else {
                    let policy =
                        agg.lock()
                            .unwrap()
                            .add_block_rule(cidr.clone(), port, mode.clone());
                    let broadcast_body = json!({
                        "cidr": cidr,
                        "port": port,
                        "mode": mode,
                        "policy_epoch": policy.policy_epoch,
                    });
                    let acks = broadcast_to_workers(
                        &agg,
                        tok_ref,
                        "POST",
                        "/policy/block",
                        &broadcast_body,
                        policy.policy_epoch,
                        ts,
                    );
                    let all_ok = acks.iter().all(|a| a.ok);
                    let resp = FleetPolicyAckResponse {
                        ok: all_ok,
                        policy_epoch: policy.policy_epoch,
                        policy,
                        acks,
                    };
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
                    )
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
            ),
        },
        ("DELETE", "/fleet/policy/block") => match serde_json::from_str::<Value>(&req.body) {
            Ok(v) => {
                let cidr = v.get("cidr").and_then(|x| x.as_str()).map(str::to_owned);
                let port = v
                    .get("port")
                    .and_then(|x| x.as_u64())
                    .and_then(|p| u16::try_from(p).ok());
                if cidr.is_none() && port.is_none() {
                    (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"provide cidr and/or port"}"#.to_owned() + "\n",
                    )
                } else {
                    let policy = agg.lock().unwrap().remove_block_rule(cidr.clone(), port);
                    let broadcast_body = json!({
                        "cidr": cidr,
                        "port": port,
                        "policy_epoch": policy.policy_epoch,
                    });
                    let acks = broadcast_to_workers(
                        &agg,
                        tok_ref,
                        "DELETE",
                        "/policy/block",
                        &broadcast_body,
                        policy.policy_epoch,
                        ts,
                    );
                    let all_ok = acks.iter().all(|a| a.ok);
                    let resp = FleetPolicyAckResponse {
                        ok: all_ok,
                        policy_epoch: policy.policy_epoch,
                        policy,
                        acks,
                    };
                    (
                        "200 OK",
                        "application/json",
                        serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
                    )
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
            ),
        },
        ("POST", "/fleet/policy/ratelimit") => match serde_json::from_str::<Value>(&req.body) {
            Ok(v) => {
                let mid = v
                    .get("machine_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("*")
                    .to_owned();
                let rate = v
                    .get("rate_bps")
                    .or_else(|| v.get("rate_bytes_per_sec"))
                    .and_then(|x| x.as_u64());
                let burst = v.get("burst_bytes").and_then(|x| x.as_u64()).unwrap_or(0);
                match rate {
                    Some(rate_bps) => {
                        let policy =
                            agg.lock()
                                .unwrap()
                                .set_rate_limit(mid.clone(), rate_bps, burst);
                        let broadcast_body = json!({
                            "machine_id": mid,
                            "rate_bytes_per_sec": rate_bps,
                            "rate_bps": rate_bps,
                            "burst_bytes": burst,
                            "policy_epoch": policy.policy_epoch,
                        });
                        let acks = broadcast_to_workers(
                            &agg,
                            tok_ref,
                            "POST",
                            "/policy/ratelimit",
                            &broadcast_body,
                            policy.policy_epoch,
                            ts,
                        );
                        let all_ok = acks.iter().all(|a| a.ok);
                        let resp = FleetPolicyAckResponse {
                            ok: all_ok,
                            policy_epoch: policy.policy_epoch,
                            policy,
                            acks,
                        };
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
                        )
                    }
                    None => (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"rate_bps (or rate_bytes_per_sec) is required"}"#.to_owned()
                            + "\n",
                    ),
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
            ),
        },
        ("DELETE", "/fleet/policy/ratelimit") => match serde_json::from_str::<Value>(&req.body) {
            Ok(v) => {
                let mid = v
                    .get("machine_id")
                    .and_then(|x| x.as_str())
                    .unwrap_or("*")
                    .to_owned();
                let policy = agg.lock().unwrap().remove_rate_limit(mid.clone());
                let broadcast_body = json!({
                    "machine_id": mid,
                    "policy_epoch": policy.policy_epoch,
                });
                let acks = broadcast_to_workers(
                    &agg,
                    tok_ref,
                    "DELETE",
                    "/policy/ratelimit",
                    &broadcast_body,
                    policy.policy_epoch,
                    ts,
                );
                let all_ok = acks.iter().all(|a| a.ok);
                let resp = FleetPolicyAckResponse {
                    ok: all_ok,
                    policy_epoch: policy.policy_epoch,
                    policy,
                    acks,
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_string_pretty(&resp).unwrap_or_default() + "\n",
                )
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
            ),
        },
        ("GET", "/fleet/audit/verify") => {
            let targets = agg.lock().unwrap().all_worker_targets();
            let mut results = Vec::with_capacity(targets.len());
            for (node_id, agent_url) in targets {
                let probe = if agent_url.is_empty() {
                    Err("worker has no agent_url".to_owned())
                } else {
                    let url = join_url(&agent_url, "/audit/verify");
                    match http_request_with_auth("GET", &url, None, tok_ref, 3000) {
                        Ok((_code, body)) => match serde_json::from_str::<Value>(&body) {
                            Ok(v) => {
                                let ok = v.get("ok").and_then(|x| x.as_bool()).unwrap_or(false);
                                let records =
                                    v.get("records").and_then(|x| x.as_u64()).unwrap_or(0);
                                let head = v
                                    .get("head")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_owned();
                                let err =
                                    v.get("error").and_then(|x| x.as_str()).map(str::to_owned);
                                Ok((ok, records, head, err))
                            }
                            Err(e) => Err(format!("invalid /audit/verify json: {e}")),
                        },
                        Err(e) => Err(e),
                    }
                };
                let evaluated = agg.lock().unwrap().evaluate_node_audit(&node_id, probe);
                results.push(evaluated);
            }
            let report = agg.lock().unwrap().build_audit_report(ts, results);
            let status_str = if report.ok { "200 OK" } else { "409 Conflict" };
            (
                status_str,
                "application/json",
                serde_json::to_string_pretty(&report).unwrap_or_default() + "\n",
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

/// Start the blocking multi-node Fleet Control Plane Hub server with default config.
pub fn run_hub_server(listen: &str) -> std::io::Result<()> {
    run_hub_server_with_config(HubConfig {
        listen: listen.to_owned(),
        ..Default::default()
    })
}

/// Start the blocking multi-node Fleet Control Plane Hub server with pricing and auth config.
pub fn run_hub_server_with_config(cfg: HubConfig) -> std::io::Result<()> {
    let agg = Arc::new(Mutex::new(FleetAggregator::with_pricing(cfg.pricing)));
    let auth_token = Arc::new(cfg.auth_token.filter(|s| !s.is_empty()));
    let listener = TcpListener::bind(&cfg.listen)?;
    eprintln!(
        "[virtax-meter-hub] v0.5.0 Fleet Control Plane listening on http://{} (auth={}, pricing: vcpu=USD {}/hr gib=USD {}/hr egress=USD {}/GB)",
        cfg.listen,
        if auth_token.is_some() {
            "bearer"
        } else {
            "open"
        },
        cfg.pricing.price_vcpu_hr,
        cfg.pricing.price_gib_hr,
        cfg.pricing.price_egress_gb,
    );
    eprintln!(
        "[virtax-meter-hub] Endpoints: / (Fleet Console), /fleet/events (SSE), /fleet/ingest, /fleet/nodes, /fleet/flows, /fleet/bill, /fleet/lineage, /fleet/quota, /fleet/metrics, /fleet/policy, /fleet/audit/verify"
    );
    for stream in listener.incoming().flatten() {
        let state = Arc::clone(&agg);
        let tok = Arc::clone(&auth_token);
        std::thread::spawn(move || handle_client(stream, state, tok));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::http_request;
    use crate::model::{AuditHead, FleetFlowEvent, WorkerVmSnapshot};
    use meter_core::model::{ComputeMetrics, RateLimit};
    use std::collections::BTreeMap;

    fn spawn_test_hub(auth: Option<String>) -> String {
        let agg = Arc::new(Mutex::new(FleetAggregator::new()));
        let auth_arc = Arc::new(auth);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&agg);
                let tk = Arc::clone(&auth_arc);
                std::thread::spawn(move || handle_client(stream, st, tk));
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn hub_http_endpoints_end_to_end() {
        let hub_url = spawn_test_hub(None);

        let (code, body) = http_request("GET", &join_url(&hub_url, "/health"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(body.contains("0.5.0"));

        let (code, html) = http_request("GET", &join_url(&hub_url, "/"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(html.contains("Kernel eBPF Security &amp; Flow Feed"));

        let qreq = json!({
            "lineage_root": "mch_parent",
            "max_egress_bytes": 2500,
            "action": "quarantine"
        });
        let (code, _) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/quota"),
            Some(&qreq.to_string()),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);

        let mut pts = BTreeMap::new();
        pts.insert("pt_1".to_owned(), "mch_parent".to_owned());
        let p0 = WorkerIngestPayload {
            node_id: "worker-0".to_owned(),
            agent_url: "http://127.0.0.1:1".to_owned(),
            kernel_version: "7.0.0".to_owned(),
            uptime_s: 42,
            policy_epoch: 0,
            vms: vec![WorkerVmSnapshot {
                machine_id: "mch_parent".to_owned(),
                name: "parent".to_owned(),
                tenant: "team-a".to_owned(),
                lineage_root: "mch_parent".to_owned(),
                vcpu_ns: 500_000,
                tx_bytes: 1000,
                rx_bytes: 500,
                compute: ComputeMetrics {
                    cpu_usage_us: 1_500_000,
                    mem_rss_bytes: 32 * 1024 * 1024,
                    mem_peak_bytes: 64 * 1024 * 1024,
                    io_read_bytes: 4096,
                    io_write_bytes: 8192,
                },
                active: true,
                rate_limit: RateLimit::default(),
                ..Default::default()
            }],
            points: pts,
            bpf_prog_stats: vec![],
            audit_head: AuditHead {
                seq: 2,
                chain_hash: "h2".to_owned(),
            },
            flows: vec![FleetFlowEvent {
                ts_ms: 1000,
                node_id: "worker-0".to_owned(),
                machine_id: "mch_parent".to_owned(),
                vm_name: "parent".to_owned(),
                lineage_root: "mch_parent".to_owned(),
                src_ip: "10.0.0.2".to_owned(),
                dst_ip: "1.1.1.1".to_owned(),
                src_port: 44444,
                dst_port: 443,
                bytes: 74,
                proto: "TCP".to_owned(),
                direction: "egress".to_owned(),
                action: "ALLOW_SYN".to_owned(),
                detail: None,
            }],
        };
        let (code, resp) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&serde_json::to_string(&p0).unwrap()),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);
        assert!(resp.contains("\"ok\":true"));

        let p1 = WorkerIngestPayload {
            node_id: "worker-1".to_owned(),
            agent_url: "http://127.0.0.1:1".to_owned(),
            kernel_version: "7.0.0".to_owned(),
            uptime_s: 30,
            policy_epoch: 0,
            vms: vec![WorkerVmSnapshot {
                machine_id: "mch_fork".to_owned(),
                name: "fork-1".to_owned(),
                tenant: "team-a".to_owned(),
                lineage_root: "mch_fork".to_owned(),
                parent_point_id: Some("pt_1".to_owned()),
                vcpu_ns: 700_000,
                tx_bytes: 2000,
                rx_bytes: 800,
                active: true,
                rate_limit: RateLimit::default(),
                ..Default::default()
            }],
            points: BTreeMap::new(),
            bpf_prog_stats: vec![],
            audit_head: AuditHead {
                seq: 1,
                chain_hash: "h1".to_owned(),
            },
            flows: vec![],
        };
        let (code, resp1) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&serde_json::to_string(&p1).unwrap()),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);
        assert!(
            resp1.contains("0.0.0.0/0"),
            "expected auto-quarantine in desired_policy: {resp1}"
        );

        let (code, bill_str) =
            http_request("GET", &join_url(&hub_url, "/fleet/bill"), None, 2000).unwrap();
        assert_eq!(code, 200);
        let bill: Value = serde_json::from_str(&bill_str).unwrap();
        assert_eq!(bill["node_count"], 2);
        assert_eq!(bill["lineage_count"], 1);
        assert_eq!(bill["by_lineage"][0]["lineage_root"], "mch_parent");
        assert_eq!(bill["by_lineage"][0]["totals"]["vcpu_ns"], 1_200_000);
        assert_eq!(bill["by_lineage"][0]["totals"]["tx_bytes"], 3000);
        assert!(
            bill["by_lineage"][0]["cost_usd"]["total_usd"]
                .as_f64()
                .unwrap()
                > 0.0
        );

        let (code, flows_str) = http_request(
            "GET",
            &join_url(&hub_url, "/fleet/flows?action=QUOTA_BREACH"),
            None,
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);
        let flows_v: Value = serde_json::from_str(&flows_str).unwrap();
        assert_eq!(flows_v["count"], 1);

        let (code, q_str) =
            http_request("GET", &join_url(&hub_url, "/fleet/quota"), None, 2000).unwrap();
        assert_eq!(code, 200);
        let qv: Value = serde_json::from_str(&q_str).unwrap();
        assert_eq!(qv["quotas"][0]["breached"], true);

        let (code, _) = http_request(
            "DELETE",
            &join_url(&hub_url, "/fleet/quota/mch_parent"),
            None,
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);

        let (code, metrics) =
            http_request("GET", &join_url(&hub_url, "/fleet/metrics"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(metrics.contains("virtax_fleet_vm_vcpu_ns_total"));
        assert!(metrics.contains("virtax_fleet_lineage_cost_usd_total"));
        assert!(metrics.contains("virtax_fleet_vm_mem_rss_bytes"));
    }

    #[test]
    fn hub_bearer_auth_rejects_unauthenticated_and_accepts_valid_token() {
        let hub_url = spawn_test_hub(Some("super-secret-v050".to_owned()));

        let payload = serde_json::to_string(&WorkerIngestPayload {
            node_id: "worker-auth".to_owned(),
            agent_url: "http://127.0.0.1:1".to_owned(),
            ..Default::default()
        })
        .unwrap();

        let (code, _) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&payload),
            2000,
        )
        .unwrap();
        assert_eq!(code, 401);

        let (code, _) = http_request_with_auth(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&payload),
            Some("wrong-token"),
            2000,
        )
        .unwrap();
        assert_eq!(code, 401);

        let (code, body) = http_request_with_auth(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&payload),
            Some("super-secret-v050"),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);
        assert!(body.contains("\"ok\":true"));

        let qreq = json!({"lineage_root": "m1", "max_egress_bytes": 1000, "action": "quarantine"})
            .to_string();
        let (code, _) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/quota"),
            Some(&qreq),
            2000,
        )
        .unwrap();
        assert_eq!(code, 401);
        let (code, _) = http_request_with_auth(
            "POST",
            &join_url(&hub_url, "/fleet/quota"),
            Some(&qreq),
            Some("super-secret-v050"),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);
    }
}
