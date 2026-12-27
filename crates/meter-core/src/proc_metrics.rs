use crate::model::ComputeMetrics;
use std::fs;

/// Default Linux USER_HZ (100 ticks/sec => 10_000 us per tick).
const DEFAULT_CLK_TCK: u64 = 100;

/// Parse total CPU time (utime + stime) in microseconds from \`/proc/<pid>/stat\`.
/// Handles process names containing spaces or parentheses by splitting on the last ')'.
pub fn parse_proc_stat_cpu_us(stat_content: &str, clk_tck: u64) -> Option<u64> {
    let close_paren = stat_content.rfind(')')?;
    let after = stat_content.get(close_paren + 1..)?.trim();
    let fields: Vec<&str> = after.split_whitespace().collect();
    // After ')', field index 0 is state (field 3 in proc(5)).
    // utime is field 14 -> index 11; stime is field 15 -> index 12.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let ticks = utime.saturating_add(stime);
    let hz = clk_tck.max(1);
    Some(ticks.saturating_mul(1_000_000) / hz)
}

/// Parse \`VmRSS\` and \`VmHWM\` (peak RSS) in bytes from \`/proc/<pid>/status\`.
pub fn parse_proc_status_mem_bytes(status_content: &str) -> (u64, u64) {
    let mut rss_bytes = 0u64;
    let mut peak_bytes = 0u64;
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                rss_bytes = kb.saturating_mul(1024);
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                peak_bytes = kb.saturating_mul(1024);
            }
        }
    }
    if peak_bytes < rss_bytes {
        peak_bytes = rss_bytes;
    }
    (rss_bytes, peak_bytes)
}

/// Parse \`read_bytes\` and \`write_bytes\` from \`/proc/<pid>/io\`.
pub fn parse_proc_io_bytes(io_content: &str) -> (u64, u64) {
    let mut read_bytes = 0u64;
    let mut write_bytes = 0u64;
    for line in io_content.lines() {
        if let Some(rest) = line.strip_prefix("read_bytes:") {
            if let Some(v) = rest.trim().parse::<u64>().ok() {
                read_bytes = v;
            }
        } else if let Some(rest) = line.strip_prefix("write_bytes:") {
            if let Some(v) = rest.trim().parse::<u64>().ok() {
                write_bytes = v;
            }
        }
    }
    (read_bytes, write_bytes)
}

/// Parse \`usage_usec\` from cgroupv2 \`cpu.stat\`.
pub fn parse_cgroup_cpu_stat_us(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("usage_usec") {
            if let Some(v) = rest.trim().parse::<u64>().ok() {
                return Some(v);
            }
        }
    }
    None
}

/// Sample real Linux \`/proc/<pid>\` (and cgroupv2 if accessible) compute metrics for a VMM PID.
/// Gracefully returns zeroed fields for unreadable files (e.g. non-root \`/proc/<pid>/io\`).
pub fn sample_process_compute(pid: u32) -> ComputeMetrics {
    let mut out = ComputeMetrics::default();

    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(us) = parse_proc_stat_cpu_us(&stat, DEFAULT_CLK_TCK) {
            out.cpu_usage_us = us;
        }
    }

    if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
        let (rss, peak) = parse_proc_status_mem_bytes(&status);
        out.mem_rss_bytes = rss;
        out.mem_peak_bytes = peak;
    }

    if let Ok(io) = fs::read_to_string(format!("/proc/{pid}/io")) {
        let (r, w) = parse_proc_io_bytes(&io);
        out.io_read_bytes = r;
        out.io_write_bytes = w;
    }

    // If process lives in a dedicated cgroupv2 slice (not root "/"), enrich cpu_usage_us / memory.peak.
    if let Ok(cg) = fs::read_to_string(format!("/proc/{pid}/cgroup")) {
        for line in cg.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel = rel.trim();
                if !rel.is_empty() && rel != "/" && rel.contains("virtax") {
                    let base = format!("/sys/fs/cgroup{rel}");
                    if let Ok(cpu_stat) = fs::read_to_string(format!("{base}/cpu.stat")) {
                        if let Some(us) = parse_cgroup_cpu_stat_us(&cpu_stat) {
                            out.cpu_usage_us = out.cpu_usage_us.max(us);
                        }
                    }
                    if let Ok(mem_peak) = fs::read_to_string(format!("{base}/memory.peak")) {
                        if let Ok(v) = mem_peak.trim().parse::<u64>() {
                            out.mem_peak_bytes = out.mem_peak_bytes.max(v);
                        }
                    }
                }
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_status_io_and_cgroup_cleanly() {
        let stat = "227026 (virtax-vmm (v1)) S 1 227026 227026 0 -1 4194304 100 0 0 0 125 45 0 0 20 0 4 0 12345 551856000 2022";
        assert_eq!(parse_proc_stat_cpu_us(stat, 100), Some(1_700_000));

        let status =
            "Name:\tvirtax-vmm\nVmPeak:\t  551856 kB\nVmHWM:\t   16384 kB\nVmRSS:\t    8192 kB\n";
        assert_eq!(
            parse_proc_status_mem_bytes(status),
            (8192 * 1024, 16384 * 1024)
        );

        let io = "rchar: 999\nwchar: 888\nread_bytes: 409600\nwrite_bytes: 819200\n";
        assert_eq!(parse_proc_io_bytes(io), (409_600, 819_200));

        let cg_cpu = "usage_usec 2450123\nuser_usec 1800000\nsystem_usec 650123\n";
        assert_eq!(parse_cgroup_cpu_stat_us(cg_cpu), Some(2_450_123));
    }

    #[test]
    fn samples_current_process_on_linux() {
        let m = sample_process_compute(std::process::id());
        assert!(
            m.mem_rss_bytes > 0,
            "expected positive VmRSS for test process"
        );
        assert!(m.mem_peak_bytes >= m.mem_rss_bytes);
    }
}
