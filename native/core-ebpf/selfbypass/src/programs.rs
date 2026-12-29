//! The hand-assembled cgroup programs of self-bypass and the process tracker.
//!
//! Ported from reF1nd/sing-ebpf @ c897f17c110c:
//! - `internal/core/self_bypass.go::{selfBypassOwnerCheckInstructions,
//!   selfBypassStorageMarkInstructions, selfBypassCreateInstructions,
//!   selfBypassReleaseInstructions, socketCookieDeleteInstructions,
//!   selfBypassSocketAddrInstructions}`
//! - `internal/core/process_tracker.go::{processTrackerReleaseInstructions,
//!   processTrackerInstructions, processTrackerIncrementStatInstructions,
//!   processTrackerPolicyMetadata}`
//! - `internal/core/cgroup_mark_probe.go::cgroupMarkProbeInstructions`
//!
//! Map arguments are kernel map FDs, `-1` for an absent map, exactly as upstream; the loader
//! encodes them with [`crate::asm::marshal`] and loads the bytes under the name and attach type
//! of the [`ProgramSpec`].

use crate::asm::{self, helper, Insn, Size, R0, R1, R2, R3, R4, R5, R6, R7, RFP};
use crate::kernel::ProgramSpec;
use crate::process_tracker::{
    process_tracker_policy_metadata, STAT_METADATA_UPDATE_FAILURE, STAT_OWNER_UPDATE_FAILURE,
};
use crate::self_bypass::BPF_SOCK_ADDR_SOCKET_OFFSET;

/// abi.go::SocketMetadataSelfBypass as an instruction immediate.
const SOCKET_METADATA_SELF_BYPASS: i32 = crate::direct::SOCKET_METADATA_SELF_BYPASS as i32;

/// self_bypass.go::selfBypassOwnerCheckInstructions — skip recording unless the current task
/// belongs to `owner_tgid`; the context stays in R6 across the helper and is restored to R1.
pub fn self_bypass_owner_check_instructions(owner_tgid: u32) -> Vec<Insn> {
    vec![
        asm::mov_reg(R6, R1),
        asm::call(helper::GET_CURRENT_PID_TGID),
        asm::rsh_imm(R0, 32),
        asm::jne_imm(R0, owner_tgid as i32, "allow"),
        asm::mov_reg(R1, R6),
    ]
}

/// self_bypass.go::selfBypassStorageMarkInstructions
pub fn self_bypass_storage_mark_instructions(storage_fd: i32, socket_addr: bool) -> Vec<Insn> {
    if storage_fd < 0 {
        return Vec::new();
    }
    let mut insns = vec![asm::load_map_ptr(R1, storage_fd)];
    if socket_addr {
        insns.push(asm::load_mem(R2, R6, BPF_SOCK_ADDR_SOCKET_OFFSET as i16, Size::DWord));
        insns.push(asm::jeq_imm(R2, 0, "storage_done"));
    } else {
        insns.push(asm::mov_reg(R2, R6));
    }
    insns.extend([
        asm::mov_imm(R3, 0),
        asm::mov_imm(R4, 1), // BPF_LOCAL_STORAGE_GET_F_CREATE
        asm::call(helper::SK_STORAGE_GET),
        asm::jeq_imm(R0, 0, "storage_done"),
        asm::store_imm(R0, 0, SOCKET_METADATA_SELF_BYPASS as i64, Size::Word),
        asm::mov_reg(R1, R6).with_symbol("storage_done"),
    ]);
    insns
}

/// self_bypass.go::selfBypassCreateInstructions (`storage_fd` -1 = no socket-local storage).
pub fn self_bypass_create_instructions(map_fd: i32, owner_tgid: u32, storage_fd: i32) -> Vec<Insn> {
    let mut insns = self_bypass_owner_check_instructions(owner_tgid);
    insns.extend(self_bypass_storage_mark_instructions(storage_fd, false));
    insns.extend([
        asm::call(helper::GET_SOCKET_COOKIE),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_mem(RFP, -8, R0, Size::DWord),
        asm::store_imm(RFP, -12, 1, Size::Word),
        asm::load_map_ptr(R1, map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::mov_reg(R3, RFP),
        asm::add_imm(R3, -12),
        asm::mov_imm(R4, 0),
        asm::call(helper::MAP_UPDATE_ELEM),
        asm::mov_imm(R0, 1).with_symbol("allow"),
        asm::ret(),
    ]);
    insns
}

/// self_bypass.go::selfBypassReleaseInstructions
pub fn self_bypass_release_instructions(map_fd: i32) -> Vec<Insn> {
    socket_cookie_delete_instructions(&[map_fd])
}

/// self_bypass.go::socketCookieDeleteInstructions — maps evict independently, so a missing entry
/// in one does not skip the others.
pub fn socket_cookie_delete_instructions(map_fds: &[i32]) -> Vec<Insn> {
    let mut insns = vec![
        asm::call(helper::GET_SOCKET_COOKIE),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_mem(RFP, -8, R0, Size::DWord),
    ];
    for &fd in map_fds {
        if fd < 0 {
            continue;
        }
        insns.extend([
            asm::load_map_ptr(R1, fd),
            asm::mov_reg(R2, RFP),
            asm::add_imm(R2, -8),
            asm::call(helper::MAP_DELETE_ELEM),
        ]);
    }
    insns.extend([asm::mov_imm(R0, 1).with_symbol("allow"), asm::ret()]);
    insns
}

/// self_bypass.go::selfBypassSocketAddrInstructions
pub fn self_bypass_socket_addr_instructions(map_fd: i32, owner_tgid: u32, storage_fd: i32) -> Vec<Insn> {
    let mut insns = self_bypass_owner_check_instructions(owner_tgid);
    insns.extend(self_bypass_storage_mark_instructions(storage_fd, true));
    insns.extend([
        asm::call(helper::GET_SOCKET_COOKIE),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_mem(RFP, -8, R0, Size::DWord),
        asm::load_map_ptr(R1, map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, "mark"),
        asm::load_mem(R0, R0, 0, Size::Word),
        asm::mov_reg(R5, R0),
        asm::and_imm(R5, SOCKET_METADATA_SELF_BYPASS),
        asm::jne_imm(R5, 0, "allow"),
        asm::or_imm(R0, SOCKET_METADATA_SELF_BYPASS),
        asm::store_mem(RFP, -12, R0, Size::Word),
        asm::ja("update"),
        asm::store_imm(RFP, -12, SOCKET_METADATA_SELF_BYPASS as i64, Size::Word).with_symbol("mark"),
        asm::load_map_ptr(R1, map_fd).with_symbol("update"),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::mov_reg(R3, RFP),
        asm::add_imm(R3, -12),
        asm::mov_imm(R4, 0),
        asm::call(helper::MAP_UPDATE_ELEM),
        asm::mov_imm(R0, 1).with_symbol("allow"),
        asm::ret(),
    ]);
    insns
}

/// process_tracker.go::processTrackerReleaseInstructions
pub fn process_tracker_release_instructions(owner_map_fd: i32, metadata_map_fd: i32) -> Vec<Insn> {
    socket_cookie_delete_instructions(&[owner_map_fd, metadata_map_fd])
}

/// process_tracker.go::processTrackerIncrementStatInstructions
pub fn process_tracker_increment_stat_instructions(
    stats_map_fd: i32,
    index: u32,
    symbol: &str,
    next: &str,
) -> Vec<Insn> {
    vec![
        asm::store_imm(RFP, -32, index as i64, Size::Word).with_symbol(symbol),
        asm::load_map_ptr(R1, stats_map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -32),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, next),
        asm::load_mem(R1, R0, 0, Size::DWord),
        asm::add_imm(R1, 1),
        asm::store_mem(R0, 0, R1, Size::DWord),
        asm::ja(next),
    ]
}

/// process_tracker.go::processTrackerInstructions
pub fn process_tracker_instructions(
    owner_map_fd: i32,
    stats_map_fd: i32,
    policy_uid_map_fd: i32,
    metadata_map_fd: i32,
    default_bypass: bool,
) -> Vec<Insn> {
    let mut insns = vec![
        asm::call(helper::GET_SOCKET_COOKIE),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_mem(RFP, -8, R0, Size::DWord),
        asm::call(helper::GET_CURRENT_PID_TGID),
        asm::rsh_imm(R0, 32),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_mem(RFP, -16, R0, Size::Word),
        asm::call(helper::GET_CURRENT_UID_GID),
        asm::store_mem(RFP, -12, R0, Size::Word),
        asm::load_map_ptr(R1, owner_map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, "update_owner"),
        asm::mov_reg(R6, R0),
        asm::load_mem(R1, R6, 0, Size::Word),
        asm::load_mem(R2, RFP, -16, Size::Word),
        asm::jne_reg(R1, R2, "update_owner"),
        asm::load_mem(R1, R6, 4, Size::Word),
        asm::load_mem(R2, RFP, -12, Size::Word),
        asm::jeq_reg(R1, R2, "policy"),
        asm::load_map_ptr(R1, owner_map_fd).with_symbol("update_owner"),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::mov_reg(R3, RFP),
        asm::add_imm(R3, -16),
        asm::mov_imm(R4, 0),
        asm::call(helper::MAP_UPDATE_ELEM),
        asm::jeq_imm(R0, 0, "policy"),
    ];
    insns.extend(process_tracker_increment_stat_instructions(
        stats_map_fd,
        STAT_OWNER_UPDATE_FAILURE,
        "owner_update_failure",
        "policy",
    ));
    if policy_uid_map_fd < 0 || metadata_map_fd < 0 {
        insns.extend([
            asm::mov_reg(R0, R0).with_symbol("policy"),
            asm::mov_imm(R0, 1).with_symbol("allow"),
            asm::ret(),
        ]);
        return insns;
    }
    insns.extend([
        asm::store_imm(RFP, -24, 32, Size::Word).with_symbol("policy"),
        asm::load_map_ptr(R1, metadata_map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, "metadata_empty"),
        asm::load_mem(R0, R0, 0, Size::Word),
        asm::and_imm(R0, SOCKET_METADATA_SELF_BYPASS),
        asm::store_mem(RFP, -28, R0, Size::Word),
        asm::ja("lookup_policy_uid"),
        asm::store_imm(RFP, -28, 0, Size::Word).with_symbol("metadata_empty"),
        asm::load_mem(R0, RFP, -12, Size::Word).with_symbol("lookup_policy_uid"),
        // UID trie keys are network order; the classic END instruction also works before ISA v4.
        asm::host_to_be(R0, Size::Word),
        asm::store_mem(RFP, -20, R0, Size::Word),
        asm::load_map_ptr(R1, policy_uid_map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -24),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, "policy_unmatched"),
        asm::load_mem(R0, RFP, -28, Size::Word),
        asm::or_imm(R0, process_tracker_policy_metadata(default_bypass, true)),
        asm::store_mem(RFP, -28, R0, Size::Word),
        asm::ja("policy_update"),
        asm::load_mem(R0, RFP, -28, Size::Word).with_symbol("policy_unmatched"),
        asm::or_imm(R0, process_tracker_policy_metadata(default_bypass, false)),
        asm::store_mem(RFP, -28, R0, Size::Word),
        asm::load_map_ptr(R1, metadata_map_fd).with_symbol("policy_update"),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::mov_reg(R3, RFP),
        asm::add_imm(R3, -28),
        asm::mov_imm(R4, 0),
        asm::call(helper::MAP_UPDATE_ELEM),
        asm::jeq_imm(R0, 0, "allow"),
    ]);
    insns.extend(process_tracker_increment_stat_instructions(
        stats_map_fd,
        STAT_METADATA_UPDATE_FAILURE,
        "metadata_update_failure",
        "allow",
    ));
    insns.extend([asm::mov_imm(R0, 1).with_symbol("allow"), asm::ret()]);
    insns
}

/// cgroup_mark_probe.go::cgroupMarkProbeValue
pub const CGROUP_MARK_PROBE_VALUE: i32 = 0x1234_5678;

/// cgroup_mark_probe.go::cgroupMarkProbeInstructions — for the probe socket (`cookie`) only,
/// read `SO_MARK` with `bpf_getsockopt` and store `{called = 1, status}` in the probe array
/// (`status` is `-EINVAL` when the mark read back differs); every socket is allowed.
pub fn cgroup_mark_probe_instructions(map_fd: i32, cookie: u64) -> Vec<Insn> {
    vec![
        asm::mov_reg(R6, R1),
        asm::call(helper::GET_SOCKET_COOKIE),
        asm::load_imm64(R1, cookie as i64),
        asm::jne_reg(R0, R1, "allow"),
        asm::mov_reg(R1, R6),
        asm::mov_imm(R2, libc::SOL_SOCKET),
        asm::mov_imm(R3, libc::SO_MARK),
        asm::mov_reg(R4, RFP),
        asm::add_imm(R4, -4),
        asm::mov_imm(R5, 4),
        asm::call(helper::GETSOCKOPT),
        asm::mov_reg(R7, R0),
        asm::jne_imm(R0, 0, "save"),
        asm::load_mem(R0, RFP, -4, Size::Word),
        asm::jeq_imm(R0, CGROUP_MARK_PROBE_VALUE, "save"),
        asm::mov_imm(R7, -libc::EINVAL),
        asm::store_imm(RFP, -8, 0, Size::Word).with_symbol("save"),
        asm::load_map_ptr(R1, map_fd),
        asm::mov_reg(R2, RFP),
        asm::add_imm(R2, -8),
        asm::call(helper::MAP_LOOKUP_ELEM),
        asm::jeq_imm(R0, 0, "allow"),
        asm::store_imm(R0, 0, 1, Size::Word),
        asm::store_mem(R0, 4, R7, Size::Word),
        asm::mov_imm(R0, 1).with_symbol("allow"),
        asm::ret(),
    ]
}

impl ProgramSpec {
    /// The instructions sing-ebpf's `newSelfBypass*Program` / `newProcessTracker*Program` load.
    pub fn instructions(&self) -> Vec<Insn> {
        match *self {
            ProgramSpec::SelfCreate { map_fd, owner_tgid, storage_fd } => {
                self_bypass_create_instructions(map_fd, owner_tgid, storage_fd)
            }
            ProgramSpec::SelfRelease { map_fd } => self_bypass_release_instructions(map_fd),
            ProgramSpec::SelfSocketAddr { map_fd, owner_tgid, storage_fd, .. } => {
                self_bypass_socket_addr_instructions(map_fd, owner_tgid, storage_fd)
            }
            ProgramSpec::ProcessTracker {
                owner_map_fd,
                stats_map_fd,
                policy_uid_map_fd,
                metadata_map_fd,
                default_bypass,
                ..
            } => process_tracker_instructions(
                owner_map_fd,
                stats_map_fd,
                policy_uid_map_fd,
                metadata_map_fd,
                default_bypass,
            ),
            ProgramSpec::ProcessRelease { owner_map_fd, metadata_map_fd } => {
                process_tracker_release_instructions(owner_map_fd, metadata_map_fd)
            }
        }
    }
}
