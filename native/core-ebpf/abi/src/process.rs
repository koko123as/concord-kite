//! Map value layouts of sing-ebpf `internal/core/process_tracker.go` and
//! `internal/core/self_bypass.go` (maps the Go loader creates itself).

/// `sb_proc_owner` value: `ProcessSocketOwner` (key: u64 socket cookie). LRU hash.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessSocketOwner {
    pub process_id: u32,
    pub user_id: u32,
}
const _: () = assert!(core::mem::size_of::<ProcessSocketOwner>() == 8);

/// `sb_proc_stats` (per-CPU array, key u32, value u64) indices.
pub const STAT_OWNER_UPDATE_FAILURE: u32 = 0;
pub const STAT_METADATA_UPDATE_FAILURE: u32 = 1;
pub const STAT_COUNT: u32 = 2;

/// `sb_proc_uid`: LPM trie, key 8 bytes (prefixlen u32 + uid u32), value u8.
pub const PROC_UID_KEY_SIZE: u32 = 8;
pub const PROC_UID_VALUE_SIZE: u32 = 1;

/// `sb_self_sockets`: hash, key u64 socket cookie, value u32.
pub const SELF_SOCKETS_KEY_SIZE: u32 = 8;
pub const SELF_SOCKETS_VALUE_SIZE: u32 = 4;
/// `sb_self_store`: sk_storage, key int (4), value u32 (4).
pub const SELF_STORE_VALUE_SIZE: u32 = 4;
