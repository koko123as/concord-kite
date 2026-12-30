//! The `tc_control` / `tc_bypass_marks` writer over raw bpf(2) (`updateMap(controlMapFD, 0, &control)`
//! and `bypassPolicyMap.Put(0, policy)`), and the assignment-keyed maps of the TC object
//! (`tc_assignment`, `tc_udp_lookup`, `tc_assignment_claim`) as [`ElemMap`]s.

use core_ebpf_abi::tc::{TcAssignKey, TcAssignValue, TcAssignmentClaim, TcBypassPolicy, TcControl};
use core_ebpf_maps::{Errno, MapFd, Plain};

use crate::assignment_store::ElemMap;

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

/// `struct sb_tc_assign_key` as a map key: 44 bytes with an explicit `reserved`, no padding.
#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct AssignKeyRaw(pub TcAssignKey);
// SAFETY: #[repr(C, align(4))] of u8/u16/u32 and byte arrays, size asserted 44 in core-ebpf-abi:
// no implicit padding, every bit pattern valid.
unsafe impl Plain for AssignKeyRaw {}

/// `struct sb_tc_assign_value`: 40 bytes, no padding (offsets asserted in core-ebpf-abi).
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct AssignValueRaw(pub TcAssignValue);
// SAFETY: as above.
unsafe impl Plain for AssignValueRaw {}

/// `struct sb_tc_assignment_claim`: 24 bytes with an explicit `reserved`, no padding.
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct ClaimRaw(pub TcAssignmentClaim);
// SAFETY: as above.
unsafe impl Plain for ClaimRaw {}

/// A map value type and its raw layout.
pub trait RawValue: Copy + Default + Send + Sync + 'static {
    type Raw: Plain;
    fn to_raw(self) -> Self::Raw;
    fn from_raw(raw: Self::Raw) -> Self;
}

impl RawValue for TcAssignValue {
    type Raw = AssignValueRaw;
    fn to_raw(self) -> AssignValueRaw {
        AssignValueRaw(self)
    }
    fn from_raw(raw: AssignValueRaw) -> Self {
        raw.0
    }
}

impl RawValue for TcAssignmentClaim {
    type Raw = ClaimRaw;
    fn to_raw(self) -> ClaimRaw {
        ClaimRaw(self)
    }
    fn from_raw(raw: ClaimRaw) -> Self {
        raw.0
    }
}

/// An assignment-keyed map over raw bpf(2): `lookupMap`, `updateMapWithFlags`, `deleteMap` and the
/// element commands of `consumeMapElement`.
pub struct TypedMap<V> {
    pub fd: MapFd,
    _value: std::marker::PhantomData<fn() -> V>,
}

impl<V> TypedMap<V> {
    pub fn new(fd: MapFd) -> Self {
        Self { fd, _value: std::marker::PhantomData }
    }
}

impl<V: RawValue> ElemMap<TcAssignKey, V> for TypedMap<V> {
    fn lookup(&self, key: &TcAssignKey) -> Result<V, Errno> {
        let mut raw = V::Raw::default();
        self.fd.lookup(&AssignKeyRaw(*key), &mut raw)?;
        Ok(V::from_raw(raw))
    }

    fn update(&self, key: &TcAssignKey, value: &V, flags: u64) -> Result<(), Errno> {
        self.fd.update(&AssignKeyRaw(*key), &value.to_raw(), flags)
    }

    fn delete(&self, key: &TcAssignKey) -> Result<(), Errno> {
        self.fd.delete(&AssignKeyRaw(*key))
    }

    fn command(&self, command: u32, key: &TcAssignKey, value: &mut V) -> Result<(), Errno> {
        let raw_key = AssignKeyRaw(*key);
        let mut raw = value.to_raw();
        // SAFETY: key and value are Plain and live across the call.
        let result = unsafe {
            core_ebpf_maps::sys::map_operation(
                command,
                self.fd.raw(),
                (&raw_key as *const AssignKeyRaw).cast(),
                (&mut raw as *mut V::Raw).cast(),
                0,
            )
        };
        if result.is_ok() {
            *value = V::from_raw(raw);
        }
        result
    }
}
