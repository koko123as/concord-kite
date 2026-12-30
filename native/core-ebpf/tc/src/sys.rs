//! The `tc_control` / `tc_bypass_marks` writer over raw bpf(2) (`updateMap(controlMapFD, 0, &control)`
//! and `bypassPolicyMap.Put(0, policy)`).

use core_ebpf_abi::tc::{TcBypassPolicy, TcControl};
use core_ebpf_maps::{MapFd, Plain};

use crate::control::ControlWriter;
use crate::error::KernelError;

/// `struct sb_tc_control` as a map value: 32 bytes, explicit `reserved`, no padding.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
struct ControlValue(TcControl);
// SAFETY: TcControl is #[repr(C)] of integers and a byte array with an explicit trailing u16, size
// asserted 32 in core-ebpf-abi: no implicit padding, every bit pattern valid.
unsafe impl Plain for ControlValue {}

/// `struct sb_tc_bypass_policy`: u32 count + 16 × (u32, u32), 132 bytes, no padding.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
struct BypassValue(TcBypassPolicy);
// SAFETY: as above; size asserted 132 = 4 + 16 * 8 in core-ebpf-abi.
unsafe impl Plain for BypassValue {}

/// The two maps of a loaded TC object, by fd.
pub struct MapControlWriter {
    pub control: MapFd,
    pub bypass_marks: MapFd,
}

const BPF_ANY: u64 = 0;

impl ControlWriter for MapControlWriter {
    fn write_bypass_policy(&mut self, policy: &TcBypassPolicy) -> Result<(), KernelError> {
        self.bypass_marks.update(&0u32, &BypassValue(*policy), BPF_ANY).map_err(|e| KernelError::errno(e.0))
    }

    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
        self.control.update(&0u32, &ControlValue(*control), BPF_ANY).map_err(|e| KernelError::errno(e.0))
    }
}
