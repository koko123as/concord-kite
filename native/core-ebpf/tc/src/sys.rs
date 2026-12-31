//! The `tc_control` / `tc_bypass_marks` writer over raw bpf(2) (`updateMap(controlMapFD, 0, &control)`
//! and `bypassPolicyMap.Put(0, policy)`), and the assignment-keyed maps of the TC object
//! (`tc_assignment`, `tc_udp_lookup`, `tc_assignment_claim`) as [`ElemMap`]s.

use core_ebpf_abi::tc::{TcAssignKey, TcAssignValue, TcAssignmentClaim, TcBypassPolicy, TcControl, TcReturnValue};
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
        // tc.go:688 `bypassPolicyMap.Put` is cilium's Map.Update (N-E4); write_control is the raw
        // `updateMap` (map.go:98-104), a bare errno.
        self.bypass_marks.update(&0u32, &BypassValue(*policy), BPF_ANY).map_err(|e| KernelError::cilium_map_update(e.0))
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

/// `struct sb_tc_return_value`: 40 bytes, no padding (size and offsets asserted in core-ebpf-abi).
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct ReturnValueRaw(pub TcReturnValue);
// SAFETY: #[repr(C)] of u64/u32 and byte arrays filling 40 bytes exactly: no implicit padding,
// every bit pattern valid.
unsafe impl Plain for ReturnValueRaw {}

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

impl RawValue for TcReturnValue {
    type Raw = ReturnValueRaw;
    fn to_raw(self) -> ReturnValueRaw {
        ReturnValueRaw(self)
    }
    fn from_raw(raw: ReturnValueRaw) -> Self {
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

    fn next_key(&self, current: Option<&TcAssignKey>, next: &mut TcAssignKey) -> Result<(), Errno> {
        let current = current.map(|k| AssignKeyRaw(*k));
        let mut raw = AssignKeyRaw(*next);
        self.fd.next_key(current.as_ref(), &mut raw)?;
        *next = raw.0;
        Ok(())
    }

    fn batch_lookup(
        &self,
        cursor: &mut core_ebpf_maps::BatchCursor,
        keys: &mut [TcAssignKey],
        values: &mut [V],
    ) -> (u32, Result<(), Errno>) {
        let n = keys.len().min(values.len());
        let mut raw_keys = vec![AssignKeyRaw::default(); n];
        let mut raw_values = vec![V::Raw::default(); n];
        let (count, result) = core_ebpf_maps::sys::batch_lookup(&self.fd, cursor, &mut raw_keys, &mut raw_values);
        for i in 0..(count as usize).min(n) {
            keys[i] = raw_keys[i].0;
            values[i] = V::from_raw(raw_values[i]);
        }
        (count, result)
    }
}

/// `tc_host_ipv4` / `tc_host_ipv6` by fd (`sb_tc_ipv4_key` / `sb_tc_ipv6_key` → `uint8`), the
/// backend's [`HostAddressMaps`](crate::host_policy::HostAddressMaps).
pub struct FdHostAddressMaps {
    pub ipv4: MapFd,
    pub ipv6: MapFd,
}

impl crate::host_policy::HostAddressMaps for FdHostAddressMaps {
    fn update(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        // UpdateAny (BPF_ANY = 0), value uint8(1)
        if ipv6 {
            self.ipv6.update(&<[u8; 16]>::try_from(key).map_err(|_| Errno(libc::EINVAL))?, &1u8, 0)
        } else {
            self.ipv4.update(&<[u8; 4]>::try_from(key).map_err(|_| Errno(libc::EINVAL))?, &1u8, 0)
        }
    }
    fn delete(&mut self, ipv6: bool, key: &[u8]) -> Result<(), Errno> {
        if ipv6 {
            self.ipv6.delete(&<[u8; 16]>::try_from(key).map_err(|_| Errno(libc::EINVAL))?)
        } else {
            self.ipv4.delete(&<[u8; 4]>::try_from(key).map_err(|_| Errno(libc::EINVAL))?)
        }
    }
}
