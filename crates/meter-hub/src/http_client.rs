use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub fn parse_http_url(url: &str) -> Result<(String, String), String> {
    let stripped = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    if host_port.is_empty() {
        return Err(format!("empty host in url: {url}"));
    }
    let addr = if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:80")
    };
    Ok((addr, path.to_owned()))
}

pub fn join_url(base: &str, path: &str) -> String {
    let b = base.trim_end_matches('/');
    let p = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    format!("{b}{p}")
}

pub fn http_request(
    method: &str,
    url: &str,
    body: Option<&str>,
    timeout_ms: u64,
) -> Result<(u16, String), String> {
    let (addr, path) = parse_http_url(url)?;
    let timeout = Duration::from_millis(timeout_ms.max(100));
    let sock_addr = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolve {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address for {addr}"))?;
    let mut stream =
        TcpStream::connect_timeout(&sock_addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let body_bytes = body.unwrap_or("").as_bytes();
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).map_err(|e| format!("write headers {addr}: {e}"))?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).map_err(|e| format!("write body {addr}: {e}"))?;
    }
    let mut resp = Vec::with_capacity(4096);
    stream.read_to_end(&mut resp).map_err(|e| format!("read response {addr}: {e}"))?;
    let resp_str = String::from_utf8_lossy(&resp).to_string();
    let (hdr, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .or_else(|| resp_str.split_once("\n\n"))
        .ok_or_else(|| format!("malformed HTTP response from {addr}"))?;
    let status_code = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing HTTP status from {addr}"))?;
    Ok((status_code, resp_body.to_owned()))
}
