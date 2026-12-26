use crate::model::AnomalyFlag;
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct CidrRule {
    pub network: u32,
    pub mask: u32,
    pub label: String,
}

impl CidrRule {
    pub fn parse(cidr: &str) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefix: u32 = prefix_str.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        Some(Self {
            network: u32::from(ip) & mask,
            mask,
            label: cidr.to_owned(),
        })
    }

    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

#[derive(Clone, Debug)]
pub struct EgressPolicy {
    pub denied_cidrs: Vec<CidrRule>,
    pub allowed_ports: Vec<u16>,
    pub watched_domains: Vec<String>,
    pub exfil_bytes_per_sec_limit: u64,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            denied_cidrs: vec![
                CidrRule::parse("169.254.169.254/32").unwrap(),
                CidrRule::parse("192.168.0.0/16").unwrap(),
            ],
            allowed_ports: vec![53, 80, 443, 8080],
            watched_domains: vec![
                "pastebin.com".to_owned(),
                "ngrok.io".to_owned(),
                "transfer.sh".to_owned(),
            ],
            exfil_bytes_per_sec_limit: 10 * 1024 * 1024, // 10 MB/s
        }
    }
}

impl EgressPolicy {
    pub fn evaluate(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        dns_qname: Option<&str>,
        tls_sni: Option<&str>,
        observed_bps: Option<u64>,
    ) -> Vec<AnomalyFlag> {
        let mut flags = Vec::new();
        for rule in &self.denied_cidrs {
            if rule.matches(dst_ip) {
                flags.push(AnomalyFlag::DeniedCidr {
                    cidr: rule.label.clone(),
                });
            }
        }
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&dst_port) {
            flags.push(AnomalyFlag::UnexpectedPort { port: dst_port });
        }
        for domain in [dns_qname, tls_sni].into_iter().flatten() {
            let lower = domain.to_ascii_lowercase();
            if self
                .watched_domains
                .iter()
                .any(|w| lower == *w || lower.ends_with(&format!(".{w}")))
            {
                flags.push(AnomalyFlag::SuspiciousDomain {
                    domain: domain.to_owned(),
                });
            }
        }
        if let Some(bps) = observed_bps {
            if bps > self.exfil_bytes_per_sec_limit {
                flags.push(AnomalyFlag::ExfilBurst {
                    bytes_per_sec: bps,
                    limit: self.exfil_bytes_per_sec_limit,
                });
            }
        }
        flags
    }
}

/// Extract the first DNS question QNAME from a raw UDP/53 DNS payload.
pub fn parse_dns_qname(payload: &[u8]) -> Option<String> {
    if payload.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12;
    let mut labels = Vec::new();
    while pos < payload.len() {
        let len = payload[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || pos + len > payload.len() {
            return None;
        }
        let label = core::str::from_utf8(&payload[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Extract TLS ClientHello Server Name Indication (SNI) from a raw TCP/443 payload.
pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    // TLS record header (5 bytes): ContentType=0x16 (Handshake)
    if payload.len() < 43 || payload[0] != 0x16 {
        return None;
    }
    // Handshake type = 0x01 (ClientHello)
    if payload[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + hs_hdr(4) + ver(2) + random(32)
    if pos >= payload.len() {
        return None;
    }
    let session_id_len = payload[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name list
            let name_type = payload[pos + 2];
            let name_len = u16::from_be_bytes([payload[pos + 3], payload[pos + 4]]) as usize;
            if name_type == 0x00 && pos + 5 + name_len <= ext_end {
                return core::str::from_utf8(&payload[pos + 5..pos + 5 + name_len])
                    .ok()
                    .map(str::to_owned);
            }
        }
        pos += ext_len;
    }
    None
}
