//! Virtax Host Service & Guest Service protocol implementations for `virtax-meter`.
//!
//! - **Host Service** matches Virtax's exact worker invocation contract:
//!   `--listen=<overlay_ip> --config=<path> --worker=<unix_socket>`
//!   talking to `virtax.cluster.Hosted/WhoIs` and `Hosted/Call`.
//! - **Guest Service** matches Virtax's `virtax.init.Guest/Hook` contract for:
//!   `before-capture`, `after-start-from-point`, and `after-wake`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("missing required flag: {0}")]
    MissingFlag(&'static str),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// CLI flags passed by Virtax worker when launching a Host Service container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostServiceFlags {
    pub listen: String,
    pub config: PathBuf,
    pub worker_socket: PathBuf,
}

impl HostServiceFlags {
    pub fn parse<I, S>(args: I) -> Result<Self, ServiceError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut listen = None;
        let mut config = None;
        let mut worker = None;
        for arg in args {
            let s = arg.as_ref();
            if let Some(v) = s.strip_prefix("--listen=") {
                listen = Some(v.to_owned());
            } else if let Some(v) = s.strip_prefix("--config=") {
                config = Some(PathBuf::from(v));
            } else if let Some(v) = s.strip_prefix("--worker=") {
                worker = Some(PathBuf::from(v));
            }
        }
        Ok(Self {
            listen: listen.ok_or(ServiceError::MissingFlag("--listen="))?,
            config: config.ok_or(ServiceError::MissingFlag("--config="))?,
            worker_socket: worker.ok_or(ServiceError::MissingFlag("--worker="))?,
        })
    }
}

/// Virtax `virtax.init.Hook` lifecycle moments delivered to Guest Services.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuestHook {
    BeforeCapture,
    AfterStartFromPoint,
    AfterWake,
}

/// Attestation payload written inside the guest (`/run/virtax-meter/lineage.json`)
/// and reported to the Host Service on lifecycle transitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestLifecycleNotice {
    pub hook: GuestHook,
    pub guest_machine_id: String,
    pub machine_id_regenerated: bool,
    pub timestamp_ms: u64,
}

/// Deterministic/pseudo-random 32-hex-char `/etc/machine-id` generator (no extra crate needed).
pub fn generate_machine_id_hex(seed_a: u64, seed_b: u64) -> String {
    let mut x = seed_a ^ 0x9e37_79b9_7f4a_7c15;
    let mut y = seed_b ^ 0xbf58_476d_1ce4_e5b9;
    let splitmix = |s: &mut u64| -> u64 {
        *s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let hi = splitmix(&mut x);
    let lo = splitmix(&mut y);
    format!("{hi:016x}{lo:016x}")
}

/// Execute a Virtax Guest Service lifecycle hook safely against the given paths
/// (uses real `/etc/machine-id` and `/run/virtax-meter/lineage.json` in production,
/// or temp paths in unit tests).
pub fn handle_guest_hook(
    hook: GuestHook,
    machine_id_path: &Path,
    lineage_state_path: &Path,
    now_ms: u64,
    entropy: u64,
) -> Result<GuestLifecycleNotice, ServiceError> {
    let (guest_machine_id, regenerated) = match hook {
        GuestHook::AfterStartFromPoint => {
            // Forked clone MUST get a fresh /etc/machine-id so telemetry & logs never collide.
            let fresh = generate_machine_id_hex(now_ms, entropy);
            if let Some(parent) = machine_id_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(machine_id_path, format!("{fresh}\n"))?;
            (fresh, true)
        }
        GuestHook::BeforeCapture | GuestHook::AfterWake => {
            // Preserve existing /etc/machine-id across capture and hibernation wake.
            let existing = std::fs::read_to_string(machine_id_path)
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|_| generate_machine_id_hex(now_ms, entropy));
            (existing, false)
        }
    };

    let notice = GuestLifecycleNotice {
        hook,
        guest_machine_id,
        machine_id_regenerated: regenerated,
        timestamp_ms: now_ms,
    };

    if let Some(parent) = lineage_state_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(lineage_state_path, serde_json::to_vec_pretty(&notice)?)?;
    Ok(notice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_service_flags_parse_virtax_contract() {
        let flags = HostServiceFlags::parse([
            "--listen=10.64.0.2",
            "--config=/etc/virtax-meter/config.toml",
            "--worker=/run/virtax/hosted.sock",
        ])
        .unwrap();
        assert_eq!(flags.listen, "10.64.0.2");
        assert_eq!(
            flags.worker_socket,
            PathBuf::from("/run/virtax/hosted.sock")
        );
    }

    #[test]
    fn guest_hook_regenerates_machine_id_only_on_fork() {
        let dir = std::env::temp_dir().join(format!("virtax-meter-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mid_path = dir.join("machine-id");
        let state_path = dir.join("lineage.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&mid_path, "00000000000000000000000000000001\n").unwrap();

        let cap =
            handle_guest_hook(GuestHook::BeforeCapture, &mid_path, &state_path, 100, 1).unwrap();
        assert!(!cap.machine_id_regenerated);
        assert_eq!(cap.guest_machine_id, "00000000000000000000000000000001");

        let wake = handle_guest_hook(GuestHook::AfterWake, &mid_path, &state_path, 200, 2).unwrap();
        assert!(!wake.machine_id_regenerated);
        assert_eq!(wake.guest_machine_id, "00000000000000000000000000000001");

        let fork = handle_guest_hook(
            GuestHook::AfterStartFromPoint,
            &mid_path,
            &state_path,
            300,
            3,
        )
        .unwrap();
        assert!(fork.machine_id_regenerated);
        assert_eq!(fork.guest_machine_id.len(), 32);
        assert_ne!(fork.guest_machine_id, "00000000000000000000000000000001");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
