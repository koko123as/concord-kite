//! The bpf(2) commands of map.go: map.go::mapOperation (`mapElementAttr`) for the per-element
//! commands, and the `BPF_MAP_*_BATCH` commands cilium/ebpf's `Map.BatchLookup`, `BatchUpdate`
//! and `BatchDelete` issue (`sys.MapLookupBatchAttr` and friends).

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::Plain;

pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
pub const BPF_MAP_LOOKUP_AND_DELETE_ELEM: u32 = 21;
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub const BPF_MAP_UPDATE_BATCH: u32 = 26;
pub const BPF_MAP_DELETE_BATCH: u32 = 27;

/// map.go::bpfNoExist
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_ANY: u64 = 0;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;

/// A syscall errno (Go `syscall.Errno`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Errno(pub i32);

/// Go `syscall.Errno.Error()` (syscall_unix.go:110-118 over zerrors_linux_arm64.go:1633-1765):
/// map.go::mapOperation returns the raw `unix.Errno`, so the text is Go's table, not the C
/// library's ("Operation not supported (os error 95)", musl's "Out of memory", "unknown error 524").
impl std::fmt::Display for Errno {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&core_ebpf_probe::go_errno::go_errno_text(self.0 as i64))
    }
}

impl std::error::Error for Errno {}

impl From<Errno> for std::io::Error {
    fn from(e: Errno) -> Self {
        std::io::Error::from_raw_os_error(e.0)
    }
}

fn last_errno() -> Errno {
    Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
}

/// # Safety
/// Every pointer inside `attr` must be valid for the command for the duration of the call.
unsafe fn sys_bpf(command: u32, attr: &mut [u8]) -> Result<i64, Errno> {
    // SAFETY: attr is a valid buffer of its length; the caller vouches for embedded pointers.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command as libc::c_long, attr.as_mut_ptr(), attr.len()) };
    if r < 0 {
        Err(last_errno())
    } else {
        Ok(r as i64)
    }
}

fn put_u32(attr: &mut [u8], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

fn put_u64(attr: &mut [u8], off: usize, v: u64) {
    attr[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

fn get_u32(attr: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(attr[off..off + 4].try_into().unwrap())
}

/// map.go::mapOperation — one `mapElementAttr` command. A negative fd is errBackendClosed.
///
/// # Safety
/// `key` and `value` must be null or valid for the map's key / value size for the command.
pub unsafe fn map_operation(command: u32, fd: RawFd, key: *const u8, value: *mut u8, flags: u64) -> Result<(), Errno> {
    if fd < 0 {
        return Err(crate::ERR_BACKEND_CLOSED);
    }
    let mut attr = [0u8; 32];
    put_u32(&mut attr, 0, fd as u32);
    put_u64(&mut attr, 8, key as u64);
    put_u64(&mut attr, 16, value as u64);
    put_u64(&mut attr, 24, flags);
    // SAFETY: the caller vouches for key and value.
    unsafe { sys_bpf(command, &mut attr) }.map(drop)
}

/// An owned BPF map file descriptor.
#[derive(Debug)]
pub struct MapFd(OwnedFd);

impl MapFd {
    /// Takes ownership of a map fd (from a loaded object or a pin).
    pub fn from_owned(fd: OwnedFd) -> Self {
        Self(fd)
    }

    pub fn raw(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// BPF_MAP_CREATE with a name-less spec (the privileged tests' throwaway maps).
    pub fn create(map_type: u32, key_size: u32, value_size: u32, max_entries: u32, flags: u32) -> Result<Self, Errno> {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, map_type);
        put_u32(&mut attr, 4, key_size);
        put_u32(&mut attr, 8, value_size);
        put_u32(&mut attr, 12, max_entries);
        put_u32(&mut attr, 16, flags);
        // SAFETY: no pointers in a map create attr.
        let fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut attr) }?;
        // SAFETY: the kernel returned a new descriptor we own.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd as RawFd) }))
    }

    /// map.go::lookupMap
    pub fn lookup<K: Plain, V: Plain>(&self, key: &K, value: &mut V) -> Result<(), Errno> {
        // SAFETY: Plain key and value live across the call.
        unsafe { map_operation(BPF_MAP_LOOKUP_ELEM, self.raw(), (key as *const K).cast(), (value as *mut V).cast(), 0) }
    }

    /// map.go::updateMapWithFlags (updateMap is flags 0)
    pub fn update<K: Plain, V: Plain>(&self, key: &K, value: &V, flags: u64) -> Result<(), Errno> {
        // SAFETY: Plain key and value live across the call; the kernel only reads the value.
        unsafe {
            map_operation(
                BPF_MAP_UPDATE_ELEM,
                self.raw(),
                (key as *const K).cast(),
                (value as *const V).cast_mut().cast(),
                flags,
            )
        }
    }

    /// map.go::deleteMap
    pub fn delete<K: Plain>(&self, key: &K) -> Result<(), Errno> {
        // SAFETY: Plain key lives across the call.
        unsafe { map_operation(BPF_MAP_DELETE_ELEM, self.raw(), (key as *const K).cast(), std::ptr::null_mut(), 0) }
    }

    /// BPF_MAP_GET_NEXT_KEY: `current` None asks for the first key.
    pub fn next_key<K: Plain>(&self, current: Option<&K>, next: &mut K) -> Result<(), Errno> {
        let current = current.map_or(std::ptr::null(), |k| (k as *const K).cast());
        // SAFETY: Plain keys live across the call.
        unsafe { map_operation(BPF_MAP_GET_NEXT_KEY, self.raw(), current, (next as *mut K).cast(), 0) }
    }
}

/// The batch attr: in_batch, out_batch, keys, values, count, map_fd, elem_flags, flags.
fn batch_attr(
    fd: RawFd,
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    elem_flags: u64,
) -> [u8; 56] {
    let mut attr = [0u8; 56];
    put_u64(&mut attr, 0, in_batch);
    put_u64(&mut attr, 8, out_batch);
    put_u64(&mut attr, 16, keys);
    put_u64(&mut attr, 24, values);
    put_u32(&mut attr, 32, count);
    put_u32(&mut attr, 36, fd as u32);
    put_u64(&mut attr, 40, elem_flags);
    attr
}

/// cilium `Map.BatchLookup(cursor, keys, values, nil)`: fills up to `keys.len()` entries and
/// returns how many; `ENOENT` (ErrKeyNotExist) once the map is exhausted, with the count valid.
pub fn batch_lookup<K: Plain, V: Plain>(
    map: &MapFd,
    cursor: &mut crate::BatchCursor,
    keys: &mut [K],
    values: &mut [V],
) -> (u32, Result<(), Errno>) {
    let n = keys.len().min(values.len());
    // The token is the hash bucket (u32) or the generic key; key size covers both.
    let size = std::mem::size_of::<K>().max(8);
    let mut out = vec![0u8; size];
    let in_batch = cursor.token.as_ref().map_or(0, |t| t.as_ptr() as u64);
    let mut attr = batch_attr(
        map.raw(),
        in_batch,
        out.as_mut_ptr() as u64,
        keys.as_mut_ptr() as u64,
        values.as_mut_ptr() as u64,
        n as u32,
        0,
    );
    // SAFETY: keys / values hold n Plain elements, the token buffers hold `size` bytes.
    let result = unsafe { sys_bpf(BPF_MAP_LOOKUP_BATCH, &mut attr) }.map(drop);
    let count = get_u32(&attr, 32).min(n as u32);
    if result.is_ok() || count > 0 {
        cursor.token = Some(out);
    }
    (count, result)
}

/// cilium `Map.BatchUpdate(keys, values, &BatchOptions{ElemFlags: flags})`
pub fn batch_update<K: Plain, V: Plain>(map: &MapFd, keys: &[K], values: &[V], flags: u64) -> (u32, Result<(), Errno>) {
    let n = keys.len().min(values.len());
    let mut attr = batch_attr(map.raw(), 0, 0, keys.as_ptr() as u64, values.as_ptr() as u64, n as u32, flags);
    // SAFETY: keys / values hold n Plain elements the kernel only reads.
    let result = unsafe { sys_bpf(BPF_MAP_UPDATE_BATCH, &mut attr) }.map(drop);
    (get_u32(&attr, 32).min(n as u32), result)
}

/// cilium `Map.BatchDelete(keys, nil)`
pub fn batch_delete<K: Plain>(map: &MapFd, keys: &[K]) -> (u32, Result<(), Errno>) {
    let mut attr = batch_attr(map.raw(), 0, 0, keys.as_ptr() as u64, 0, keys.len() as u32, 0);
    // SAFETY: keys hold len Plain elements the kernel only reads.
    let result = unsafe { sys_bpf(BPF_MAP_DELETE_BATCH, &mut attr) }.map(drop);
    (get_u32(&attr, 32).min(keys.len() as u32), result)
}
