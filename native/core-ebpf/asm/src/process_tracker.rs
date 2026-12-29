//! sing-ebpf `internal/core/process_tracker.go`: the process-owner tracking hooks
//! (`sb_proc_conn4/6`, `sb_proc_send4/6`, `sb_proc_release`).

use crate::insn::{
    call, exit, func, host_to_be, ja, load_map_ptr, load_mem, store_imm, store_mem, Alu, Jmp, Program, Reg, Size, RFP,
};
use crate::self_bypass::{socket_cookie_delete_instructions, SOCKET_METADATA_SELF_BYPASS};

/// `abi.go::SocketMetadataPolicyBypass`.
pub const SOCKET_METADATA_POLICY_BYPASS: i32 = 1 << 1;
/// `abi.go::SocketMetadataPolicyIntercept`.
pub const SOCKET_METADATA_POLICY_INTERCEPT: i32 = 1 << 2;
/// `processTrackerStatOwnerUpdateFailure`.
pub const STAT_OWNER_UPDATE_FAILURE: u32 = 0;
/// `processTrackerStatMetadataUpdateFailure`.
pub const STAT_METADATA_UPDATE_FAILURE: u32 = 1;

/// process_tracker.go::processTrackerReleaseInstructions (`sb_proc_release`).
pub fn release_instructions(owner_map_fd: i32, metadata_map_fd: i32) -> Program {
    socket_cookie_delete_instructions(&[owner_map_fd, metadata_map_fd])
}

/// process_tracker.go::processTrackerPolicyMetadata
pub fn policy_metadata(default_bypass: bool, matched: bool) -> i32 {
    if matched == default_bypass {
        SOCKET_METADATA_POLICY_INTERCEPT
    } else {
        SOCKET_METADATA_POLICY_BYPASS
    }
}

/// process_tracker.go::processTrackerIncrementStatInstructions
pub fn increment_stat_instructions(stats_map_fd: i32, index: u32, symbol: &str, next: &str) -> Program {
    [
        store_imm(RFP, -32, index as i32, Size::Word).sym(symbol),
        load_map_ptr(Reg::R1, stats_map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -32),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, next),
        load_mem(Reg::R1, Reg::R0, 0, Size::DWord),
        Alu::Add.imm(Reg::R1, 1),
        store_mem(Reg::R0, 0, Reg::R1, Size::DWord),
        ja(next),
    ]
    .into_iter()
    .collect()
}

/// process_tracker.go::processTrackerInstructions: records `{tgid, uid}` per socket cookie and,
/// with a UID policy and metadata map, the socket's policy metadata. `policy_uid_map_fd` /
/// `metadata_map_fd` < 0: owner tracking only.
pub fn tracker_instructions(
    owner_map_fd: i32,
    stats_map_fd: i32,
    policy_uid_map_fd: i32,
    metadata_map_fd: i32,
    default_bypass: bool,
) -> Program {
    let mut p: Program = [
        call(func::GET_SOCKET_COOKIE),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_mem(RFP, -8, Reg::R0, Size::DWord),
        call(func::GET_CURRENT_PID_TGID),
        Alu::RSh.imm(Reg::R0, 32),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_mem(RFP, -16, Reg::R0, Size::Word),
        call(func::GET_CURRENT_UID_GID),
        store_mem(RFP, -12, Reg::R0, Size::Word),
        load_map_ptr(Reg::R1, owner_map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "update_owner"),
        Alu::Mov.reg(Reg::R6, Reg::R0),
        load_mem(Reg::R1, Reg::R6, 0, Size::Word),
        load_mem(Reg::R2, RFP, -16, Size::Word),
        Jmp::JNE.reg(Reg::R1, Reg::R2, "update_owner"),
        load_mem(Reg::R1, Reg::R6, 4, Size::Word),
        load_mem(Reg::R2, RFP, -12, Size::Word),
        Jmp::JEq.reg(Reg::R1, Reg::R2, "policy"),
        load_map_ptr(Reg::R1, owner_map_fd).sym("update_owner"),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        Alu::Mov.reg(Reg::R3, RFP),
        Alu::Add.imm(Reg::R3, -16),
        Alu::Mov.imm(Reg::R4, 0),
        call(func::MAP_UPDATE_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "policy"),
    ]
    .into_iter()
    .collect();
    p.extend(increment_stat_instructions(stats_map_fd, STAT_OWNER_UPDATE_FAILURE, "owner_update_failure", "policy").0);
    if policy_uid_map_fd < 0 || metadata_map_fd < 0 {
        p.extend([
            Alu::Mov.reg(Reg::R0, Reg::R0).sym("policy"),
            Alu::Mov.imm(Reg::R0, 1).sym("allow"),
            exit(),
        ]);
        return p;
    }
    p.extend([
        store_imm(RFP, -24, 32, Size::Word).sym("policy"),
        load_map_ptr(Reg::R1, metadata_map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "metadata_empty"),
        load_mem(Reg::R0, Reg::R0, 0, Size::Word),
        Alu::And.imm(Reg::R0, SOCKET_METADATA_SELF_BYPASS),
        store_mem(RFP, -28, Reg::R0, Size::Word),
        ja("lookup_policy_uid"),
        store_imm(RFP, -28, 0, Size::Word).sym("metadata_empty"),
        load_mem(Reg::R0, RFP, -12, Size::Word).sym("lookup_policy_uid"),
        // UID trie keys are network-order; the classic END instruction works before ISA v4.
        host_to_be(Reg::R0, 32),
        store_mem(RFP, -20, Reg::R0, Size::Word),
        load_map_ptr(Reg::R1, policy_uid_map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -24),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "policy_unmatched"),
        load_mem(Reg::R0, RFP, -28, Size::Word),
        Alu::Or.imm(Reg::R0, policy_metadata(default_bypass, true)),
        store_mem(RFP, -28, Reg::R0, Size::Word),
        ja("policy_update"),
        load_mem(Reg::R0, RFP, -28, Size::Word).sym("policy_unmatched"),
        Alu::Or.imm(Reg::R0, policy_metadata(default_bypass, false)),
        store_mem(RFP, -28, Reg::R0, Size::Word),
        load_map_ptr(Reg::R1, metadata_map_fd).sym("policy_update"),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        Alu::Mov.reg(Reg::R3, RFP),
        Alu::Add.imm(Reg::R3, -28),
        Alu::Mov.imm(Reg::R4, 0),
        call(func::MAP_UPDATE_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
    ]);
    p.extend(
        increment_stat_instructions(stats_map_fd, STAT_METADATA_UPDATE_FAILURE, "metadata_update_failure", "allow").0,
    );
    p.extend([Alu::Mov.imm(Reg::R0, 1).sym("allow"), exit()]);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_only_and_policy_variants_assemble() {
        let owner_only = tracker_instructions(3, 4, -1, -1, false).assemble().unwrap();
        assert!(!owner_only.iter().any(|i| i.code == 0xdc));
        let policy = tracker_instructions(3, 4, 5, 6, true).assemble().unwrap();
        assert!(policy.iter().any(|i| i.code == 0xdc && i.imm == 32));
        // default_bypass: a matched UID intercepts, an unmatched one bypasses.
        let ors: Vec<i32> = policy.iter().filter(|i| i.code == 0x47).map(|i| i.imm).collect();
        assert_eq!(ors, vec![SOCKET_METADATA_POLICY_INTERCEPT, SOCKET_METADATA_POLICY_BYPASS]);
        for raw in [owner_only, policy] {
            for (slot, i) in raw.iter().enumerate() {
                if i.code & 0x07 == 0x05 && i.code != 0x85 && i.code != 0x95 {
                    let t = slot as i64 + 1 + i.off as i64;
                    assert!(t > slot as i64 && (t as usize) < raw.len());
                }
            }
        }
    }

    #[test]
    fn policy_metadata_table() {
        assert_eq!(policy_metadata(false, false), SOCKET_METADATA_POLICY_INTERCEPT);
        assert_eq!(policy_metadata(false, true), SOCKET_METADATA_POLICY_BYPASS);
        assert_eq!(policy_metadata(true, true), SOCKET_METADATA_POLICY_INTERCEPT);
        assert_eq!(policy_metadata(true, false), SOCKET_METADATA_POLICY_BYPASS);
        let raw = release_instructions(3, 4).assemble().unwrap();
        assert_eq!(raw.iter().filter(|i| i.imm == func::MAP_DELETE_ELEM && i.code == 0x85).count(), 2);
    }
}
