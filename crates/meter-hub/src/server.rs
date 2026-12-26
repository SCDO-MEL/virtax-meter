use crate::aggregator::FleetAggregator;
use crate::http_client::{http_request, join_url};
use crate::model::{
    FleetPolicyAckResponse, NodeAck, WorkerIngestPayload,
};
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FLEET_HTML: &str = include_str!("fleet.html");

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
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
        .min(1024 * 1024);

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

fn broadcast_to_workers(
    agg: &Arc<Mutex<FleetAggregator>>,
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
        match http_request(method, &url, Some(&body_str), 2500) {
            Ok((code, resp_body)) if (200..300).contains(&code) => {
                let _ = resp_body;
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

fn build_sse_snapshot(agg: &FleetAggregator, ts: u64) -> Value {
    let nodes = agg.nodes(ts);
    let bill = agg.billing_summary(ts);
    json!({
        "ts_ms": ts,
        "policy": agg.policy(),
        "nodes": nodes,
        "bill": bill,
    })
}

fn handle_client(mut stream: TcpStream, agg: Arc<Mutex<FleetAggregator>>) {
    let Some((method, path, req_body)) = read_http_request(&mut stream) else {
        return;
    };

    if method == "GET" && path == "/fleet/events" {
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

    let ts = now_ms();
    let (status, content_type, body) = match (method.as_str(), path.as_str()) {
        ("GET", "/") => ("200 OK", "text/html; charset=utf-8", FLEET_HTML.to_owned()),
        ("GET", "/health") => (
            "200 OK",
            "application/json",
            r#"{"status":"ok","role":"hub","version":"0.4.0"}"#.to_owned() + "\n",
        ),
        ("POST", "/fleet/ingest") => match serde_json::from_str::<WorkerIngestPayload>(&req_body) {
            Ok(payload) => {
                if payload.node_id.trim().is_empty() {
                    (
                        "400 Bad Request",
                        "application/json",
                        r#"{"error":"node_id is required"}"#.to_owned() + "\n",
                    )
                } else {
                    let resp = agg.lock().unwrap().ingest(payload, ts);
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
        ("POST", "/fleet/policy/block") => match serde_json::from_str::<Value>(&req_body) {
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
                    let policy = agg.lock().unwrap().add_block_rule(cidr.clone(), port, mode.clone());
                    let broadcast_body = json!({
                        "cidr": cidr,
                        "port": port,
                        "mode": mode,
                        "policy_epoch": policy.policy_epoch,
                    });
                    let acks = broadcast_to_workers(
                        &agg,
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
        ("DELETE", "/fleet/policy/block") => match serde_json::from_str::<Value>(&req_body) {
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
        ("POST", "/fleet/policy/ratelimit") => match serde_json::from_str::<Value>(&req_body) {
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
                        let policy = agg
                            .lock()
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
                        r#"{"error":"rate_bps (or rate_bytes_per_sec) is required"}"#.to_owned() + "\n",
                    ),
                }
            }
            Err(e) => (
                "400 Bad Request",
                "application/json",
                json!({"error": format!("invalid json: {e}")}).to_string() + "\n",
            ),
        },
        ("DELETE", "/fleet/policy/ratelimit") => match serde_json::from_str::<Value>(&req_body) {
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
                    match http_request("GET", &url, None, 3000) {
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
                                let err = v
                                    .get("error")
                                    .and_then(|x| x.as_str())
                                    .map(str::to_owned);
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

/// Start the blocking multi-node Fleet Control Plane Hub server.
pub fn run_hub_server(listen: &str) -> std::io::Result<()> {
    let agg = Arc::new(Mutex::new(FleetAggregator::new()));
    let listener = TcpListener::bind(listen)?;
    eprintln!(
        "[virtax-meter-hub] v0.4.0 Fleet Control Plane listening on http://{listen}"
    );
    eprintln!(
        "[virtax-meter-hub] Endpoints: / (Fleet Console), /fleet/events (SSE), /fleet/ingest, /fleet/nodes, /fleet/bill, /fleet/lineage, /fleet/metrics, /fleet/policy, /fleet/policy/block, /fleet/policy/ratelimit, /fleet/audit/verify"
    );
    for stream in listener.incoming().flatten() {
        let state = Arc::clone(&agg);
        std::thread::spawn(move || handle_client(stream, state));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuditHead, WorkerVmSnapshot};
    use meter_core::model::RateLimit;
    use std::collections::BTreeMap;

    #[test]
    fn hub_http_endpoints_end_to_end() {
        let agg = Arc::new(Mutex::new(FleetAggregator::new()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_url = format!("http://{addr}");

        let agg_srv = Arc::clone(&agg);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st = Arc::clone(&agg_srv);
                std::thread::spawn(move || handle_client(stream, st));
            }
        });

        let (code, body) = http_request("GET", &join_url(&hub_url, "/health"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(body.contains("0.4.0"));

        let (code, html) = http_request("GET", &join_url(&hub_url, "/"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(html.contains("Multi-Node Fleet Console"));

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
                active: true,
                rate_limit: RateLimit::default(),
                ..Default::default()
            }],
            points: pts,
            bpf_prog_stats: vec![],
            audit_head: AuditHead { seq: 2, chain_hash: "h2".to_owned() },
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
            audit_head: AuditHead { seq: 1, chain_hash: "h1".to_owned() },
        };
        let (code, _) = http_request(
            "POST",
            &join_url(&hub_url, "/fleet/ingest"),
            Some(&serde_json::to_string(&p1).unwrap()),
            2000,
        )
        .unwrap();
        assert_eq!(code, 200);

        let (code, bill_str) = http_request("GET", &join_url(&hub_url, "/fleet/bill"), None, 2000).unwrap();
        assert_eq!(code, 200);
        let bill: Value = serde_json::from_str(&bill_str).unwrap();
        assert_eq!(bill["node_count"], 2);
        assert_eq!(bill["lineage_count"], 1);
        assert_eq!(bill["by_lineage"][0]["lineage_root"], "mch_parent");
        assert_eq!(bill["by_lineage"][0]["totals"]["vcpu_ns"], 1_200_000);
        assert_eq!(bill["by_lineage"][0]["totals"]["tx_bytes"], 3000);

        let (code, metrics) = http_request("GET", &join_url(&hub_url, "/fleet/metrics"), None, 2000).unwrap();
        assert_eq!(code, 200);
        assert!(metrics.contains("virtax_fleet_vm_vcpu_ns_total"));
    }
}
