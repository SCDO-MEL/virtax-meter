use meter_common::{EgressEventRaw, KvmCounters, TapCounters};
use std::ffi::{CString, c_void};

#[repr(C)]
pub struct MeterBpfCtx {
    _private: [u8; 0],
}

pub type EgressCb = unsafe extern "C" fn(ev: *const EgressEventRaw, user_data: *mut c_void);

unsafe extern "C" {
    pub fn meter_bpf_open_and_load(
        obj_path: *const std::ffi::c_char,
        cb: Option<EgressCb>,
        user_data: *mut c_void,
    ) -> *mut MeterBpfCtx;
    pub fn meter_bpf_attach_tap(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_detach_tap(ctx: *mut MeterBpfCtx, ifindex: u32) -> i32;
    pub fn meter_bpf_read_tap(ctx: *mut MeterBpfCtx, ifindex: u32, out: *mut TapCounters) -> i32;
    pub fn meter_bpf_read_kvm(ctx: *mut MeterBpfCtx, tgid: u32, out: *mut KvmCounters) -> i32;
    pub fn meter_bpf_poll_ringbuf(ctx: *mut MeterBpfCtx, timeout_ms: i32) -> i32;
    pub fn meter_bpf_close(ctx: *mut MeterBpfCtx);
}

pub struct LiveBpf {
    ptr: *mut MeterBpfCtx,
}

unsafe impl Send for LiveBpf {}

impl LiveBpf {
    pub fn open(obj_path: &str, cb: EgressCb, user_data: *mut c_void) -> Result<Self, String> {
        let c_path = CString::new(obj_path).map_err(|e| e.to_string())?;
        let ptr = unsafe { meter_bpf_open_and_load(c_path.as_ptr(), Some(cb), user_data) };
        if ptr.is_null() {
            Err(format!("failed to open/load eBPF object at {obj_path}"))
        } else {
            Ok(Self { ptr })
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
