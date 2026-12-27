//! Pure-Rust SHA-256 (FIPS 180-4), no external crates.
//!
//! Used by the tamper-evident, hash-chained `audit.jsonl` ledger and by
//! `virtax-meter verify-audit <path>`.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Incremental SHA-256 hasher.
#[derive(Clone, Debug)]
pub struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: H0,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let add = [a, b, c, d, e, f, g, h];
        for (s, v) in self.state.iter_mut().zip(add) {
            *s = s.wrapping_add(v);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        // padding must not count toward the message length
        self.total_len = self.total_len.wrapping_sub(1);
        while self.block_len != 56 {
            self.update(&[0]);
            self.total_len = self.total_len.wrapping_sub(1);
        }
        self.update(&bit_len.to_be_bytes());
        let mut out = [0u8; 32];
        for (i, s) in self.state.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&s.to_be_bytes());
        }
        out
    }
}

/// One-shot SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Lowercase hex SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256(data))
}

/// Genesis `prev_hash` for the first record of a hash chain (64 hex zeros).
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Compute the chain hash of one audit record:
/// `sha256(prev_hash_hex || "\n" || canonical_json_without_hash_field)`.
#[cfg(feature = "std")]
pub fn audit_chain_hash(prev_hash: &str, record_without_hash: &serde_json::Value) -> String {
    let canonical = serde_json::to_string(record_without_hash).unwrap_or_default();
    let mut h = Sha256::new();
    h.update(prev_hash.as_bytes());
    h.update(b"\n");
    h.update(canonical.as_bytes());
    hex_encode(&h.finalize())
}

/// Append `seq`, `prev_hash` and `hash` to a JSON object record, returning the new head hash.
#[cfg(feature = "std")]
pub fn seal_audit_record(
    record: &mut serde_json::Value,
    seq: u64,
    prev_hash: &str,
) -> Result<String, String> {
    let obj = record
        .as_object_mut()
        .ok_or_else(|| "audit record must be a JSON object".to_owned())?;
    obj.remove("hash");
    obj.insert("seq".to_owned(), serde_json::Value::from(seq));
    obj.insert("prev_hash".to_owned(), serde_json::Value::from(prev_hash));
    let hash = audit_chain_hash(prev_hash, record);
    if let Some(obj) = record.as_object_mut() {
        obj.insert("hash".to_owned(), serde_json::Value::from(hash.clone()));
    }
    Ok(hash)
}

/// Result of verifying a hash-chained audit log.
#[cfg(feature = "std")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub records: u64,
    pub head: String,
}

/// Verify every non-empty line of a hash-chained JSONL audit log.
/// On failure returns `(1_based_line_number, reason)`.
#[cfg(feature = "std")]
pub fn verify_audit_log(contents: &str) -> Result<AuditVerifyReport, (usize, String)> {
    let mut expected_seq = 1u64;
    let mut prev = AUDIT_GENESIS_HASH.to_owned();
    let mut records = 0u64;
    for (idx, raw) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let mut value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| (line_no, format!("invalid JSON: {e}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| (line_no, "record is not a JSON object".to_owned()))?;
        let seq = obj
            .get("seq")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| (line_no, "missing seq".to_owned()))?;
        let prev_hash = obj
            .get("prev_hash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| (line_no, "missing prev_hash".to_owned()))?
            .to_owned();
        let hash = obj
            .get("hash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| (line_no, "missing hash".to_owned()))?
            .to_owned();
        if seq != expected_seq {
            return Err((
                line_no,
                format!("seq mismatch: expected {expected_seq}, found {seq}"),
            ));
        }
        if prev_hash != prev {
            return Err((
                line_no,
                "prev_hash does not match previous record hash".to_owned(),
            ));
        }
        if let Some(o) = value.as_object_mut() {
            o.remove("hash");
        }
        let computed = audit_chain_hash(&prev_hash, &value);
        if computed != hash {
            return Err((
                line_no,
                "hash mismatch: record content was modified".to_owned(),
            ));
        }
        prev = hash;
        expected_seq += 1;
        records += 1;
    }
    Ok(AuditVerifyReport {
        records,
        head: prev,
    })
}

/// Recover `(next_seq, head_hash)` from an existing audit log so a restarted daemon
/// continues the same chain. Falls back to `(1, genesis)` if the tail is unchained.
#[cfg(feature = "std")]
pub fn resume_audit_chain(contents: &str) -> (u64, String) {
    let Some(last) = contents.lines().rev().find(|l| !l.trim().is_empty()) else {
        return (1, AUDIT_GENESIS_HASH.to_owned());
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(last) else {
        return (1, AUDIT_GENESIS_HASH.to_owned());
    };
    match (
        v.get("seq").and_then(serde_json::Value::as_u64),
        v.get("hash").and_then(serde_json::Value::as_str),
    ) {
        (Some(seq), Some(hash)) if hash.len() == 64 => (seq + 1, hash.to_owned()),
        _ => (1, AUDIT_GENESIS_HASH.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // Multi-block + incremental update across odd chunk boundaries.
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        let mut inc = Sha256::new();
        for chunk in million_a.chunks(7) {
            inc.update(chunk);
        }
        assert_eq!(hex_encode(&inc.finalize()), sha256_hex(&million_a));
    }
}
