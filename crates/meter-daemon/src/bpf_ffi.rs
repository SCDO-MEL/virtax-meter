use meter_common::{
    EgressEventRaw, FlowEventRaw, KvmCounters, KvmExitStat, LpmIpv4Key, TapCounters,
};
use std::ffi::{CString, c_char, c_void};

#[repr(C)]
pub struct MeterBpfCtx {
    _opaque: [u8; 0],
}

pub type EgressCb = unsafe extern "C" fn(ev: *const EgressEventRaw, user_data: *mut c_void);
pub type FlowCb = unsafe extern "C" fn(ev: *const FlowEventRaw, user_data: *mut c_void);

unsafe extern "C" {
    #[allow(dead_code)] // legacy unpinned entry point kept for ABI compatibility
    pub fn meter_bpf_open_and_load(
        obj_path: *const c_char,
        cb: Option<EgressCb>,
        user_data: *mut c_void,
    ) -> *mut MeterBpfCtx;
    pub fn meter_bpf_open_and_load_ex(
        obj_path: *const c_char,
        pin_dir: *const c_char,
        reset_pins: i32,
        cb: Option<EgressCb>,
        user_data: *mut c_void,
    ) -> *mut MeterBpfCtx;
    pub fn meter_bpf_is_pinned(ctx: *const MeterBpfCtx) -> i32;
    pub fn meter_bpf_reused_maps(ctx: *const MeterBpfCtx) -> i32;
    pub fn meter_bpf_reused_links(ctx: *const MeterBpfCtx) -> i32;
    pub fn meter_bpf_set_flow_cb(ctx: *mut MeterBpfCtx, cb: Option<FlowCb>, user_data: *mut c_void);
    pub fn meter_bpf_attach_tap(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_detach_tap(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_read_tap(ctx: *mut MeterBpfCtx, ifindex: u32, out: *mut TapCounters) -> i32;
    pub fn meter_bpf_read_kvm(ctx: *mut MeterBpfCtx, tgid: u32, out: *mut KvmCounters) -> i32;
    pub fn meter_bpf_set_policy_mode(ctx: *mut MeterBpfCtx, ifindex: u32, mode: u32) -> i32;
    pub fn meter_bpf_clear_policy_mode(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_add_deny_cidr(ctx: *mut MeterBpfCtx, ipv4_be: u32, prefixlen: u32) -> i32;
    pub fn meter_bpf_del_deny_cidr(ctx: *mut MeterBpfCtx, ipv4_be: u32, prefixlen: u32) -> i32;
    pub fn meter_bpf_add_deny_port(ctx: *mut MeterBpfCtx, dst_port: u16) -> i32;
    pub fn meter_bpf_del_deny_port(ctx: *mut MeterBpfCtx, dst_port: u16) -> i32;
    pub fn meter_bpf_set_ratelimit(
        ctx: *mut MeterBpfCtx,
        ifindex: u32,
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
    ) -> i32;
    pub fn meter_bpf_clear_ratelimit(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_read_kvm_exits(
        ctx: *mut MeterBpfCtx,
        tgid: u32,
        out: *mut KvmExitStat,
        max_out: i32,
    ) -> i32;
    pub fn meter_bpf_poll_ringbuf(ctx: *mut MeterBpfCtx, timeout_ms: i32) -> i32;
    pub fn meter_bpf_close(ctx: *mut MeterBpfCtx);
    pub fn meter_bpf_tap_was_reused(ctx: *const MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_get_policy_mode(ctx: *mut MeterBpfCtx, ifindex: u32, mode: *mut u32) -> i32;
    pub fn meter_bpf_get_ratelimit(
        ctx: *mut MeterBpfCtx,
        ifindex: u32,
        rate_bytes_per_sec: *mut u64,
        burst_bytes: *mut u64,
    ) -> i32;
    pub fn meter_bpf_list_deny_cidrs(
        ctx: *mut MeterBpfCtx,
        out: *mut LpmIpv4Key,
        max_out: i32,
    ) -> i32;
    pub fn meter_bpf_list_deny_ports(ctx: *mut MeterBpfCtx, out: *mut u16, max_out: i32) -> i32;
}

pub struct LiveBpf {
    ptr: *mut MeterBpfCtx,
}

unsafe impl Send for LiveBpf {}
unsafe impl Sync for LiveBpf {}

impl LiveBpf {
    /// Open and load without bpffs pinning (legacy behaviour).
    #[allow(dead_code)]
    pub fn open(obj_path: &str, cb: EgressCb, user_data: *mut c_void) -> Result<Self, String> {
        Self::open_with_pins(obj_path, None, false, cb, user_data)
    }

    /// Load the eBPF object, optionally pinning maps and TCX links under `pin_dir` (bpffs).
    ///
    /// When `pin_dir` is `None` or empty, or bpffs is unavailable, the loader falls back to
    /// unpinned mode. `reset_pins` discards pins left by a previous run before loading.
    pub fn open_with_pins(
        obj_path: &str,
        pin_dir: Option<&str>,
        reset_pins: bool,
        cb: EgressCb,
        user_data: *mut c_void,
    ) -> Result<Self, String> {
        let c_path = CString::new(obj_path).map_err(|e| e.to_string())?;
        let c_pin = CString::new(pin_dir.unwrap_or("")).map_err(|e| e.to_string())?;
        let ptr = unsafe {
            meter_bpf_open_and_load_ex(
                c_path.as_ptr(),
                c_pin.as_ptr(),
                i32::from(reset_pins),
                Some(cb),
                user_data,
            )
        };
        if ptr.is_null() {
            Err(format!("failed to open/load eBPF object at {obj_path}"))
        } else {
            Ok(Self { ptr })
        }
    }

    /// Whether bpffs map/link pinning is active for this loaded object.
    pub fn is_pinned(&self) -> bool {
        unsafe { meter_bpf_is_pinned(self.ptr) != 0 }
    }

    /// Number of maps reused from pins left by a previous daemon run.
    pub fn reused_maps(&self) -> u32 {
        unsafe { meter_bpf_reused_maps(self.ptr).max(0) as u32 }
    }

    /// Number of TCX links reused from pins left by a previous daemon run.
    pub fn reused_links(&self) -> u32 {
        unsafe { meter_bpf_reused_links(self.ptr).max(0) as u32 }
    }

    pub fn set_flow_cb(&self, cb: FlowCb, user_data: *mut c_void) {
        unsafe {
            meter_bpf_set_flow_cb(self.ptr, Some(cb), user_data);
        }
    }

    pub fn attach_tap(&self, ifindex: u32) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_attach_tap(self.ptr, ifindex) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn detach_tap(&self, ifindex: u32) {
        unsafe {
            meter_bpf_detach_tap(self.ptr, ifindex);
        }
    }

    pub fn read_tap(&self, ifindex: u32) -> Option<TapCounters> {
        let mut out = TapCounters::default();
        let rc = unsafe { meter_bpf_read_tap(self.ptr, ifindex, &mut out) };
        if rc == 0 { Some(out) } else { None }
    }

    pub fn read_kvm(&self, tgid: u32) -> Option<KvmCounters> {
        let mut out = KvmCounters::default();
        let rc = unsafe { meter_bpf_read_kvm(self.ptr, tgid, &mut out) };
        if rc == 0 { Some(out) } else { None }
    }

    pub fn set_policy_mode(&self, ifindex: u32, mode: u32) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_set_policy_mode(self.ptr, ifindex, mode) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn clear_policy_mode(&self, ifindex: u32) {
        unsafe {
            let _ = meter_bpf_clear_policy_mode(self.ptr, ifindex);
        }
    }

    pub fn add_deny_cidr(&self, key: LpmIpv4Key) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_add_deny_cidr(self.ptr, key.ipv4_be, key.prefixlen) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn del_deny_cidr(&self, key: LpmIpv4Key) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_del_deny_cidr(self.ptr, key.ipv4_be, key.prefixlen) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn add_deny_port(&self, port: u16) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_add_deny_port(self.ptr, port) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn del_deny_port(&self, port: u16) -> Result<(), i32> {
        let rc = unsafe { meter_bpf_del_deny_port(self.ptr, port) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    /// Install (or, with rate 0, remove) the per-tap token bucket in `policy_ratelimit_map`.
    pub fn set_ratelimit(
        &self,
        ifindex: u32,
        rate_bytes_per_sec: u64,
        burst_bytes: u64,
    ) -> Result<(), i32> {
        let rc =
            unsafe { meter_bpf_set_ratelimit(self.ptr, ifindex, rate_bytes_per_sec, burst_bytes) };
        if rc == 0 { Ok(()) } else { Err(rc) }
    }

    pub fn clear_ratelimit(&self, ifindex: u32) {
        unsafe {
            let _ = meter_bpf_clear_ratelimit(self.ptr, ifindex);
        }
    }

    /// Read the aggregated per-reason KVM VM-exit profile for a VMM TGID as `(reason, count)` pairs.
    pub fn read_kvm_exits(&self, tgid: u32) -> Vec<(u32, u64)> {
        const MAX_REASONS: usize = 256;
        let mut buf = [KvmExitStat::default(); MAX_REASONS];
        let n = unsafe {
            meter_bpf_read_kvm_exits(self.ptr, tgid, buf.as_mut_ptr(), MAX_REASONS as i32)
        };
        if n <= 0 {
            return Vec::new();
        }
        buf[..(n as usize).min(MAX_REASONS)]
            .iter()
            .map(|s| (s.reason, s.count))
            .collect()
    }

    /// Whether this ifindex's TCX link pair was reopened from pins left by a previous run.
    pub fn tap_was_reused(&self, ifindex: u32) -> bool {
        unsafe { meter_bpf_tap_was_reused(self.ptr, ifindex) != 0 }
    }

    /// Kernel `policy_mode_map` value for `ifindex`, or `None` when no entry exists.
    pub fn get_policy_mode(&self, ifindex: u32) -> Option<u32> {
        let mut mode = 0u32;
        let rc = unsafe { meter_bpf_get_policy_mode(self.ptr, ifindex, &mut mode) };
        if rc == 0 { Some(mode) } else { None }
    }

    /// Kernel token bucket `(rate_bytes_per_sec, burst_bytes)` for `ifindex`, or `None` if unlimited.
    pub fn get_ratelimit(&self, ifindex: u32) -> Option<(u64, u64)> {
        let mut rate = 0u64;
        let mut burst = 0u64;
        let rc = unsafe { meter_bpf_get_ratelimit(self.ptr, ifindex, &mut rate, &mut burst) };
        if rc == 0 { Some((rate, burst)) } else { None }
    }

    /// Every key currently present in the pinned `policy_deny_cidrs` LPM trie.
    pub fn list_deny_cidrs(&self) -> Vec<LpmIpv4Key> {
        const MAX: usize = 1024;
        let mut buf = [LpmIpv4Key::default(); MAX];
        let n = unsafe { meter_bpf_list_deny_cidrs(self.ptr, buf.as_mut_ptr(), MAX as i32) };
        if n <= 0 {
            return Vec::new();
        }
        buf[..(n as usize).min(MAX)].to_vec()
    }

    /// Every port currently present in the pinned `policy_deny_ports` hash.
    pub fn list_deny_ports(&self) -> Vec<u16> {
        const MAX: usize = 1024;
        let mut buf = [0u16; MAX];
        let n = unsafe { meter_bpf_list_deny_ports(self.ptr, buf.as_mut_ptr(), MAX as i32) };
        if n <= 0 {
            return Vec::new();
        }
        let mut ports = buf[..(n as usize).min(MAX)].to_vec();
        ports.sort_unstable();
        ports
    }

    pub fn poll_ringbuf(&self, timeout_ms: i32) -> i32 {
        unsafe { meter_bpf_poll_ringbuf(self.ptr, timeout_ms) }
    }
}

impl Drop for LiveBpf {
    fn drop(&mut self) {
        unsafe {
            meter_bpf_close(self.ptr);
        }
    }
}
