//! Host preflight checks (virtax-meter doctor) and vx binary discovery.

use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_PIN_PATH: &str = "/sys/fs/bpf/virtax_meter";
pub const MIN_KERNEL: (u32, u32) = (6, 17);
const CAP_NET_ADMIN: u32 = 12;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_BPF: u32 = 39;

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Inputs for resolve_vx_bin_with, separated from the process environment for testing.
#[derive(Debug, Default, Clone)]
pub struct VxSearch<'a> {
    pub explicit: Option<&'a str>,
    pub env_vx_bin: Option<&'a str>,
    pub path_var: Option<&'a str>,
    pub home: Option<&'a str>,
    /// Original login user when the process runs under sudo (`HOME` is then often `/root`).
    pub sudo_user: Option<&'a str>,
    pub system_candidates: &'a [&'a str],
}

pub const SYSTEM_VX_CANDIDATES: &[&str] = &["/usr/local/bin/vx", "/usr/bin/vx"];

fn valid_sudo_user(user: &str) -> bool {
    !user.is_empty() && user != "." && user != ".." && !user.contains('/') && !user.contains('\\')
}

/// Resolve the vx CLI path.
///
/// Precedence: explicit --vx/--vx-bin > VIRTAX_VX_BIN > vx on PATH >
/// $HOME/.local/bin/vx > /home/$SUDO_USER/.local/bin/vx > /Users/$SUDO_USER/.local/bin/vx >
/// /usr/local/bin/vx > /usr/bin/vx > bare "vx".
pub fn resolve_vx_bin_with(s: &VxSearch<'_>, exists: &dyn Fn(&Path) -> bool) -> String {
    if let Some(x) = s.explicit.map(str::trim).filter(|x| !x.is_empty()) {
        return x.to_owned();
    }
    if let Some(x) = s.env_vx_bin.map(str::trim).filter(|x| !x.is_empty()) {
        return x.to_owned();
    }
    if let Some(path_var) = s.path_var {
        for dir in path_var.split(':').filter(|d| !d.is_empty()) {
            let cand = Path::new(dir).join("vx");
            if exists(&cand) {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    if let Some(home) = s.home.filter(|h| !h.is_empty()) {
        let cand = Path::new(home).join(".local/bin/vx");
        if exists(&cand) {
            return cand.to_string_lossy().into_owned();
        }
    }
    if let Some(user) = s.sudo_user.map(str::trim).filter(|u| valid_sudo_user(u)) {
        for prefix in ["/home", "/Users"] {
            let cand = Path::new(prefix).join(user).join(".local/bin/vx");
            if exists(&cand) {
                return cand.to_string_lossy().into_owned();
            }
        }
    }
    for cand in s.system_candidates {
        if exists(Path::new(cand)) {
            return (*cand).to_owned();
        }
    }
    "vx".to_owned()
}

/// Resolve the vx binary from the current process environment.
pub fn resolve_vx_bin(explicit: Option<&str>) -> String {
    let env_vx = std::env::var("VIRTAX_VX_BIN").ok();
    let path_var = std::env::var("PATH").ok();
    let home = std::env::var("HOME").ok();
    let sudo_user = std::env::var("SUDO_USER").ok();
    resolve_vx_bin_with(
        &VxSearch {
            explicit,
            env_vx_bin: env_vx.as_deref(),
            path_var: path_var.as_deref(),
            home: home.as_deref(),
            sudo_user: sudo_user.as_deref(),
            system_candidates: SYSTEM_VX_CANDIDATES,
        },
        &is_executable_file,
    )
}

/// Locate virtax_meter.bpf.o without relying on a user-specific checkout path.
pub fn resolve_bpf_obj(explicit: Option<&str>) -> String {
    if let Some(x) = explicit.filter(|x| !x.is_empty()) {
        return x.to_owned();
    }
    if let Ok(x) = std::env::var("VIRTAX_METER_BPF_OBJ")
        && !x.is_empty()
    {
        return x;
    }
    let mut candidates: Vec<PathBuf> = vec![PathBuf::from("ebpf/virtax_meter.bpf.o")];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("ebpf/virtax_meter.bpf.o"));
        candidates.push(dir.join("../../ebpf/virtax_meter.bpf.o"));
    }
    candidates.push(PathBuf::from(
        "/usr/local/lib/virtax-meter/virtax_meter.bpf.o",
    ));
    for c in &candidates {
        if c.is_file() {
            return c.to_string_lossy().into_owned();
        }
    }
    "ebpf/virtax_meter.bpf.o".to_owned()
}

/// Parse major.minor from a kernel release string such as 6.18.0-boxd6.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let release = release.trim();
    let mut parts = release.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

pub fn kernel_supports_tcx(release: &str) -> bool {
    parse_kernel_version(release)
        .map(|v| v >= MIN_KERNEL)
        .unwrap_or(false)
}

/// Parse the CapEff hex mask from /proc/self/status.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapCheck {
    pub bpf: bool,
    pub net_admin: bool,
    pub sys_admin: bool,
}

pub fn check_caps(cap_eff: u64) -> CapCheck {
    CapCheck {
        bpf: cap_eff & (1u64 << CAP_BPF) != 0,
        net_admin: cap_eff & (1u64 << CAP_NET_ADMIN) != 0,
        sys_admin: cap_eff & (1u64 << CAP_SYS_ADMIN) != 0,
    }
}

/// Return the mount point of the bpffs mounted at target, if present in /proc/mounts.
pub fn bpffs_mount_from_proc_mounts(mounts: &str, target: &str) -> Option<String> {
    mounts.lines().find_map(|line| {
        let mut f = line.split_whitespace();
        let _src = f.next()?;
        let mnt = f.next()?;
        let fstype = f.next()?;
        if fstype == "bpf" && mnt == target {
            Some(mnt.to_owned())
        } else {
            None
        }
    })
}

/// bpffs pin paths must be absolute, bounded, and free of whitespace or parent traversal.
pub fn valid_pin_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() < 400
        && !path.chars().any(char::is_whitespace)
        && !path.split('/').any(|c| c == "..")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Info,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<Check>,
}

impl DoctorReport {
    pub fn failures(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count()
    }

    pub fn warnings(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count()
    }

    /// Exit code: 0 when no hard failure, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        if self.failures() == 0 { 0 } else { 1 }
    }

    pub fn render_table(&self) -> String {
        let mut out = String::from("virtax-meter doctor - host preflight\n");
        out.push_str(&format!("{:<6}  {:<22}  {}\n", "STATUS", "CHECK", "DETAIL"));
        out.push_str(&format!("{}\n", "-".repeat(78)));
        for c in &self.checks {
            out.push_str(&format!(
                "{:<6}  {:<22}  {}\n",
                c.status.as_str(),
                c.name,
                c.detail
            ));
        }
        out.push_str(&format!("{}\n", "-".repeat(78)));
        out.push_str(&format!(
            "result: {} ({} fail, {} warn) - exit {}\n",
            if self.failures() == 0 {
                "OK"
            } else {
                "NOT READY"
            },
            self.failures(),
            self.warnings(),
            self.exit_code()
        ));
        out
    }

    pub fn render_json(&self) -> String {
        let checks: Vec<_> = self
            .checks
            .iter()
            .map(|c| json!({"name": c.name, "status": c.status.as_str(), "detail": c.detail}))
            .collect();
        json!({
            "tool": "virtax-meter",
            "version": env!("CARGO_PKG_VERSION"),
            "ok": self.failures() == 0,
            "failures": self.failures(),
            "warnings": self.warnings(),
            "exit_code": self.exit_code(),
            "checks": checks,
        })
        .to_string()
            + "\n"
    }
}

fn read_trim(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
}

fn kvm_check() -> Check {
    let p = Path::new("/dev/kvm");
    if !p.exists() {
        return Check {
            name: "kvm",
            status: CheckStatus::Fail,
            detail: "/dev/kvm not present".to_owned(),
        };
    }
    match fs::OpenOptions::new().read(true).write(true).open(p) {
        Ok(_) => Check {
            name: "kvm",
            status: CheckStatus::Pass,
            detail: "/dev/kvm present and read/write accessible".to_owned(),
        },
        Err(e) => Check {
            name: "kvm",
            status: CheckStatus::Fail,
            detail: format!("/dev/kvm present but not read/write accessible: {e}"),
        },
    }
}

fn status_field(name: &str) -> Option<String> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix(name))
        .map(|v| v.trim().to_owned())
}

fn effective_uid() -> Option<u32> {
    status_field("Uid:")?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn effective_gid() -> Option<u32> {
    status_field("Gid:")?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn dir_writable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_dir() {
        return false;
    }
    let euid = effective_uid().unwrap_or(u32::MAX);
    if euid == 0 {
        return true;
    }
    use std::os::unix::fs::MetadataExt;
    let mode = meta.permissions().mode();
    let egid = effective_gid().unwrap_or(u32::MAX);
    if meta.uid() == euid {
        mode & 0o300 == 0o300
    } else if meta.gid() == egid {
        mode & 0o030 == 0o030
    } else {
        mode & 0o003 == 0o003
    }
}

fn bpffs_check(pin_path: &str, pinning_enabled: bool) -> Check {
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mounted = bpffs_mount_from_proc_mounts(&mounts, "/sys/fs/bpf").is_some();
    if !pinning_enabled {
        return Check {
            name: "bpffs",
            status: CheckStatus::Info,
            detail: format!(
                "pinning disabled (--no-pin); /sys/fs/bpf bpffs {}",
                if mounted { "mounted" } else { "not mounted" }
            ),
        };
    }
    if !valid_pin_path(pin_path) {
        return Check {
            name: "bpffs",
            status: CheckStatus::Warn,
            detail: format!("invalid --pin-path '{pin_path}'; daemon will run unpinned"),
        };
    }
    if !mounted {
        return Check {
            name: "bpffs",
            status: CheckStatus::Warn,
            detail: "bpffs not mounted at /sys/fs/bpf; daemon falls back to unpinned mode"
                .to_owned(),
        };
    }
    let pin = Path::new(pin_path);
    let probe = if pin.is_dir() {
        pin.to_path_buf()
    } else {
        pin.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/sys/fs/bpf"))
    };
    let writable = dir_writable(&probe);
    Check {
        name: "bpffs",
        status: if writable {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        detail: if writable {
            format!("bpffs mounted at /sys/fs/bpf; pin path {pin_path} writable")
        } else {
            format!(
                "bpffs mounted at /sys/fs/bpf; {} not writable by this user (run as root to pin)",
                probe.display()
            )
        },
    }
}

fn privilege_check() -> Check {
    let euid = effective_uid();
    let caps = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_cap_eff(&s))
        .map(check_caps);
    if euid == Some(0) {
        return Check {
            name: "privileges",
            status: CheckStatus::Pass,
            detail: "effective uid 0 (root)".to_owned(),
        };
    }
    match caps {
        Some(c) if (c.bpf && c.net_admin) || c.sys_admin => Check {
            name: "privileges",
            status: CheckStatus::Pass,
            detail: format!(
                "euid={} CAP_BPF={} CAP_NET_ADMIN={} CAP_SYS_ADMIN={}",
                euid.unwrap_or(u32::MAX),
                c.bpf as u8,
                c.net_admin as u8,
                c.sys_admin as u8
            ),
        },
        Some(c) => Check {
            name: "privileges",
            status: CheckStatus::Fail,
            detail: format!(
                "euid={} lacks root, CAP_SYS_ADMIN, or CAP_BPF+CAP_NET_ADMIN (CAP_BPF={} CAP_NET_ADMIN={}); loading TCX programs will fail",
                euid.unwrap_or(u32::MAX),
                c.bpf as u8,
                c.net_admin as u8
            ),
        },
        None => Check {
            name: "privileges",
            status: CheckStatus::Warn,
            detail: "cannot read CapEff from /proc/self/status".to_owned(),
        },
    }
}

fn vx_check(explicit: Option<&str>) -> Check {
    let resolved = resolve_vx_bin(explicit);
    let runnable = if resolved.contains('/') {
        is_executable_file(Path::new(&resolved))
    } else {
        std::env::var("PATH")
            .ok()
            .map(|p| {
                p.split(':')
                    .any(|d| !d.is_empty() && is_executable_file(&Path::new(d).join(&resolved)))
            })
            .unwrap_or(false)
    };
    if !runnable {
        return Check {
            name: "vx",
            status: CheckStatus::Warn,
            detail: format!(
                "vx not found (resolved '{resolved}'); pass --vx <path> or set VIRTAX_VX_BIN"
            ),
        };
    }
    let version = Command::new(&resolved)
        .arg("version")
        .output()
        .ok()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).trim().to_owned();
            if s.is_empty() {
                s = String::from_utf8_lossy(&o.stderr).trim().to_owned();
            }
            s.lines().next().unwrap_or("").to_owned()
        })
        .unwrap_or_default();
    Check {
        name: "vx",
        status: CheckStatus::Pass,
        detail: if version.is_empty() {
            format!("{resolved} (version output unavailable)")
        } else {
            format!("{resolved} ({version})")
        },
    }
}

fn bpf_obj_check(explicit: Option<&str>) -> Check {
    let path = resolve_bpf_obj(explicit);
    if Path::new(&path).is_file() {
        Check {
            name: "bpf_object",
            status: CheckStatus::Pass,
            detail: path,
        }
    } else {
        Check {
            name: "bpf_object",
            status: CheckStatus::Fail,
            detail: format!("{path} not found; build with 'make -C ebpf' or pass --bpf-obj <path>"),
        }
    }
}

fn tap_check(prefix: &str) -> Check {
    let mut taps: Vec<String> = fs::read_dir("/sys/class/net")
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(prefix))
                .collect()
        })
        .unwrap_or_default();
    taps.sort();
    Check {
        name: "tap_interfaces",
        status: CheckStatus::Info,
        detail: if taps.is_empty() {
            format!("no {prefix}* interfaces under /sys/class/net")
        } else {
            format!("{} found: {}", taps.len(), taps.join(", "))
        },
    }
}

pub fn run_doctor(args: &[String]) -> i32 {
    let mut explicit_vx: Option<String> = None;
    let mut explicit_obj: Option<String> = None;
    let mut pin_path = DEFAULT_PIN_PATH.to_owned();
    let mut pinning_enabled = true;
    let mut json_out = false;
    let mut tap_prefix = "virtax-x".to_owned();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vx" | "--vx-bin" if i + 1 < args.len() => {
                explicit_vx = Some(args[i + 1].clone());
                i += 2;
            }
            "--bpf-obj" if i + 1 < args.len() => {
                explicit_obj = Some(args[i + 1].clone());
                i += 2;
            }
            "--pin-path" if i + 1 < args.len() => {
                pin_path = args[i + 1].clone();
                i += 2;
            }
            "--tap-prefix" if i + 1 < args.len() => {
                tap_prefix = args[i + 1].clone();
                i += 2;
            }
            "--no-pin" => {
                pinning_enabled = false;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => {
                eprintln!("doctor: unknown argument '{other}'");
                eprintln!(
                    "usage: virtax-meter doctor [--vx-bin <path>] [--bpf-obj <path>] [--pin-path <dir>] [--no-pin] [--tap-prefix <prefix>] [--json]"
                );
                return 2;
            }
        }
    }

    let kernel = read_trim("/proc/sys/kernel/osrelease").unwrap_or_default();
    let kernel_check = match parse_kernel_version(&kernel) {
        Some(_) if kernel_supports_tcx(&kernel) => Check {
            name: "kernel",
            status: CheckStatus::Pass,
            detail: format!(
                "Linux {kernel} (>= {}.{}, TCX BPF_F_BEFORE supported)",
                MIN_KERNEL.0, MIN_KERNEL.1
            ),
        },
        Some(_) => Check {
            name: "kernel",
            status: CheckStatus::Warn,
            detail: format!(
                "Linux {kernel} is older than {}.{}; TCX links need >= {}.{}",
                MIN_KERNEL.0, MIN_KERNEL.1, MIN_KERNEL.0, MIN_KERNEL.1
            ),
        },
        None => Check {
            name: "kernel",
            status: CheckStatus::Warn,
            detail: format!("cannot parse kernel release '{kernel}'"),
        },
    };

    let report = DoctorReport {
        checks: vec![
            kernel_check,
            kvm_check(),
            bpffs_check(&pin_path, pinning_enabled),
            privilege_check(),
            vx_check(explicit_vx.as_deref()),
            bpf_obj_check(explicit_obj.as_deref()),
            tap_check(&tap_prefix),
        ],
    };
    if json_out {
        print!("{}", report.render_json());
    } else {
        print!("{}", report.render_table());
    }
    report.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exists_in<'a>(paths: &'a [&'a str]) -> impl Fn(&Path) -> bool + 'a {
        move |p: &Path| paths.iter().any(|x| Path::new(x) == p)
    }

    #[test]
    fn vx_explicit_flag_wins_over_env_and_path() {
        let s = VxSearch {
            explicit: Some("/opt/vx"),
            env_vx_bin: Some("/env/vx"),
            path_var: Some("/bin"),
            home: Some("/home/u"),
            sudo_user: None,
            system_candidates: SYSTEM_VX_CANDIDATES,
        };
        assert_eq!(
            resolve_vx_bin_with(&s, &exists_in(&["/bin/vx", "/env/vx"])),
            "/opt/vx"
        );
    }

    #[test]
    fn vx_env_wins_over_path() {
        let s = VxSearch {
            explicit: None,
            env_vx_bin: Some("/env/vx"),
            path_var: Some("/bin"),
            home: None,
            sudo_user: None,
            system_candidates: SYSTEM_VX_CANDIDATES,
        };
        assert_eq!(resolve_vx_bin_with(&s, &exists_in(&["/bin/vx"])), "/env/vx");
    }

    #[test]
    fn vx_found_on_path_before_home_and_system() {
        let s = VxSearch {
            explicit: Some("  "),
            env_vx_bin: Some(""),
            path_var: Some("/usr/bin:/opt/tools"),
            home: Some("/home/u"),
            sudo_user: None,
            system_candidates: SYSTEM_VX_CANDIDATES,
        };
        assert_eq!(
            resolve_vx_bin_with(
                &s,
                &exists_in(&[
                    "/opt/tools/vx",
                    "/home/u/.local/bin/vx",
                    "/usr/local/bin/vx"
                ])
            ),
            "/opt/tools/vx"
        );
    }

    #[test]
    fn vx_home_then_system_then_bare_fallback() {
        let base = VxSearch {
            explicit: None,
            env_vx_bin: None,
            path_var: Some("/nowhere"),
            home: Some("/home/u"),
            sudo_user: None,
            system_candidates: SYSTEM_VX_CANDIDATES,
        };
        assert_eq!(
            resolve_vx_bin_with(&base, &exists_in(&["/home/u/.local/bin/vx", "/usr/bin/vx"])),
            "/home/u/.local/bin/vx"
        );
        assert_eq!(
            resolve_vx_bin_with(&base, &exists_in(&["/usr/bin/vx", "/usr/local/bin/vx"])),
            "/usr/local/bin/vx"
        );
        assert_eq!(
            resolve_vx_bin_with(&base, &exists_in(&["/usr/bin/vx"])),
            "/usr/bin/vx"
        );
        assert_eq!(resolve_vx_bin_with(&base, &exists_in(&[])), "vx");
    }

    #[test]
    fn vx_sudo_user_home_used_when_home_is_root() {
        let s = VxSearch {
            explicit: None,
            env_vx_bin: None,
            path_var: Some("/usr/sbin:/sbin"),
            home: Some("/root"),
            sudo_user: Some("scdo"),
            system_candidates: SYSTEM_VX_CANDIDATES,
        };
        assert_eq!(
            resolve_vx_bin_with(&s, &exists_in(&["/home/scdo/.local/bin/vx", "/usr/bin/vx"])),
            "/home/scdo/.local/bin/vx"
        );
        assert_eq!(
            resolve_vx_bin_with(&s, &exists_in(&["/Users/scdo/.local/bin/vx"])),
            "/Users/scdo/.local/bin/vx"
        );
        let bad = VxSearch {
            sudo_user: Some("../etc"),
            ..s.clone()
        };
        assert_eq!(
            resolve_vx_bin_with(&bad, &exists_in(&["/home/../etc/.local/bin/vx"])),
            "vx"
        );
    }

    #[test]
    fn kernel_version_parser() {
        assert_eq!(parse_kernel_version("6.18.0-boxd6"), Some((6, 18)));
        assert_eq!(parse_kernel_version("6.17.0"), Some((6, 17)));
        assert_eq!(parse_kernel_version("7.0.0-56-generic"), Some((7, 0)));
        assert_eq!(parse_kernel_version("6.12.5"), Some((6, 12)));
        assert_eq!(parse_kernel_version("garbage"), None);
        assert!(kernel_supports_tcx("6.18.0-boxd6"));
        assert!(kernel_supports_tcx("6.17.0"));
        assert!(!kernel_supports_tcx("6.12.5"));
        assert!(!kernel_supports_tcx("5.15.0"));
    }

    #[test]
    fn cap_eff_bitmask() {
        let status = "Name:\tvirtax-meter\nCapEff:\t000001ffffffffff\n";
        let all = parse_cap_eff(status).unwrap();
        let c = check_caps(all);
        assert!(c.bpf && c.net_admin && c.sys_admin);
        let none = check_caps(parse_cap_eff("CapEff:\t0000000000000000\n").unwrap());
        assert!(!none.bpf && !none.net_admin && !none.sys_admin);
        let bpf_only = check_caps(1u64 << 39);
        assert!(bpf_only.bpf && !bpf_only.net_admin);
        let net_only = check_caps(1u64 << 12);
        assert!(net_only.net_admin && !net_only.bpf);
        assert_eq!(parse_cap_eff("No caps here"), None);
    }

    #[test]
    fn proc_mounts_bpffs_parser() {
        let mounts = "proc /proc proc rw 0 0\nbpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime,mode=700 0 0\n";
        assert_eq!(
            bpffs_mount_from_proc_mounts(mounts, "/sys/fs/bpf").as_deref(),
            Some("/sys/fs/bpf")
        );
        let no_bpf = "proc /proc proc rw 0 0\ntmpfs /sys/fs/bpf tmpfs rw 0 0\n";
        assert_eq!(bpffs_mount_from_proc_mounts(no_bpf, "/sys/fs/bpf"), None);
        assert!(valid_pin_path("/sys/fs/bpf/virtax_meter"));
        assert!(!valid_pin_path("relative/path"));
        assert!(!valid_pin_path("/sys/fs/bpf/../x"));
    }

    #[test]
    fn doctor_json_and_exit_codes() {
        let ok = DoctorReport {
            checks: vec![
                Check {
                    name: "kernel",
                    status: CheckStatus::Pass,
                    detail: "Linux 6.18.0-boxd6".to_owned(),
                },
                Check {
                    name: "bpffs",
                    status: CheckStatus::Warn,
                    detail: "not writable".to_owned(),
                },
            ],
        };
        assert_eq!(ok.exit_code(), 0);
        let v: serde_json::Value = serde_json::from_str(&ok.render_json()).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["warnings"], 1);
        assert_eq!(v["failures"], 0);
        assert_eq!(v["checks"][1]["status"], "WARN");
        assert!(ok.render_table().contains("PASS"));

        let bad = DoctorReport {
            checks: vec![Check {
                name: "kvm",
                status: CheckStatus::Fail,
                detail: "/dev/kvm not present".to_owned(),
            }],
        };
        assert_eq!(bad.exit_code(), 1);
        let v: serde_json::Value = serde_json::from_str(&bad.render_json()).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["exit_code"], 1);
    }
}
