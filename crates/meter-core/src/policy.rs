use crate::model::AnomalyFlag;
use meter_common::{LpmIpv4Key, parse_cidr_lpm};
use std::net::Ipv4Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CidrRule {
    pub network: u32,
    pub mask: u32,
    pub prefixlen: u32,
    pub label: String,
}

impl CidrRule {
    pub fn parse(cidr: &str) -> Option<Self> {
        let (ip_str, prefix_str) = cidr.split_once('/')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let prefixlen: u32 = prefix_str.parse().ok()?;
        if prefixlen > 32 {
            return None;
        }
        let mask = if prefixlen == 0 {
            0
        } else {
            u32::MAX << (32 - prefixlen)
        };
        let masked = u32::from(ip) & mask;
        let canonical_ip = Ipv4Addr::from(masked);
        Some(Self {
            network: masked,
            mask,
            prefixlen,
            label: format!("{canonical_ip}/{prefixlen}"),
        })
    }

    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }

    pub fn to_lpm_key(&self) -> LpmIpv4Key {
        let ip = Ipv4Addr::from(self.network);
        LpmIpv4Key {
            prefixlen: self.prefixlen,
            ipv4_be: u32::from_ne_bytes(ip.octets()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct EgressPolicy {
    pub denied_cidrs: Vec<CidrRule>,
    pub denied_ports: Vec<u16>,
    pub allowed_ports: Vec<u16>,
    pub watched_domains: Vec<String>,
    pub exfil_bytes_per_sec_limit: u64,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            denied_cidrs: vec![
                CidrRule::parse("169.254.169.254/32").unwrap(),
                CidrRule::parse("169.254.0.0/16").unwrap(),
            ],
            denied_ports: vec![22],
            allowed_ports: vec![53, 80, 443, 8080],
            watched_domains: vec![
                "pastebin.com".to_owned(),
                "ngrok.io".to_owned(),
                "transfer.sh".to_owned(),
            ],
            exfil_bytes_per_sec_limit: 10 * 1024 * 1024,
        }
    }
}

impl EgressPolicy {
    pub fn add_denied_cidr(&mut self, cidr: &str) -> Result<(String, LpmIpv4Key), String> {
        let rule = CidrRule::parse(cidr).ok_or_else(|| format!("invalid IPv4 CIDR: {cidr}"))?;
        let key = rule.to_lpm_key();
        let label = rule.label.clone();
        if !self.denied_cidrs.iter().any(|r| r.label == label) {
            self.denied_cidrs.push(rule);
        }
        Ok((label, key))
    }

    pub fn remove_denied_cidr(&mut self, cidr: &str) -> Result<(String, LpmIpv4Key), String> {
        let rule = CidrRule::parse(cidr).ok_or_else(|| format!("invalid IPv4 CIDR: {cidr}"))?;
        let key = parse_cidr_lpm(&rule.label).ok_or_else(|| format!("invalid CIDR: {cidr}"))?;
        self.denied_cidrs.retain(|r| r.label != rule.label);
        Ok((rule.label, key))
    }

    pub fn add_denied_port(&mut self, port: u16) -> bool {
        if !self.denied_ports.contains(&port) {
            self.denied_ports.push(port);
            self.denied_ports.sort_unstable();
            true
        } else {
            false
        }
    }

    pub fn remove_denied_port(&mut self, port: u16) -> bool {
        let before = self.denied_ports.len();
        self.denied_ports.retain(|&p| p != port);
        self.denied_ports.len() != before
    }

    pub fn denied_cidr_labels(&self) -> Vec<String> {
        self.denied_cidrs.iter().map(|r| r.label.clone()).collect()
    }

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
        if self.denied_ports.contains(&dst_port)
            || (!self.allowed_ports.is_empty()
                && dst_port != 0
                && !self.allowed_ports.contains(&dst_port))
        {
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

pub fn parse_tls_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 43 || payload[0] != 0x16 {
        return None;
    }
    if payload[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32;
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
