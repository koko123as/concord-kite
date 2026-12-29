//! Instruction tests from sing-ebpf c897f17c110c `internal/core/self_bypass_test.go` and
//! `internal/core/process_tracker_test.go`.

use crate::asm::{self, alu, helper, jmp, marshal, ByteOrder, Insn, Size, R0, R1, R6};
use crate::kernel::{AttachType, CgroupHook, ProgramSpec};
use crate::programs::*;

fn calls(insns: &[Insn], id: i32) -> usize {
    insns.iter().filter(|i| i.builtin() == Some(id)).count()
}

fn assembles(name: &str, insns: &[Insn]) {
    for order in [ByteOrder::Little, ByteOrder::Big] {
        if let Err(e) = marshal(insns, order) {
            panic!("{name} instructions do not assemble ({order:?}): {e}");
        }
    }
}

// self_bypass_test.go::TestSelfBypassInstructionsUseSocketCookie
#[test]
fn self_bypass_instructions_use_socket_cookie() {
    for (name, insns) in [
        ("create", self_bypass_create_instructions(1, 1, -1)),
        ("release", self_bypass_release_instructions(1)),
        ("socket_addr", self_bypass_socket_addr_instructions(1, 1, -1)),
    ] {
        assert!(
            calls(&insns, helper::GET_SOCKET_COOKIE) > 0,
            "{name} self-bypass instructions do not read the socket cookie"
        );
    }
}

// self_bypass_test.go::TestSelfBypassStorageInstructionsPublishAndShadow
#[test]
fn self_bypass_storage_instructions_publish_and_shadow() {
    for (name, insns) in [
        ("create", self_bypass_create_instructions(1, 1, 2)),
        ("socket_addr", self_bypass_socket_addr_instructions(1, 1, 2)),
    ] {
        let storage = calls(&insns, helper::SK_STORAGE_GET) > 0;
        let cookie = calls(&insns, helper::GET_SOCKET_COOKIE) > 0;
        assert!(storage && cookie, "{name} storage writer helpers: storage={storage} cookie={cookie}");
        assembles(name, &insns);
    }
    // No storage FD, no storage helper.
    assert_eq!(calls(&self_bypass_create_instructions(1, 1, -1), helper::SK_STORAGE_GET), 0);
    assert!(self_bypass_storage_mark_instructions(-1, true).is_empty());
}

// self_bypass_test.go::TestSelfBypassInstructionsRecordOwner
#[test]
fn self_bypass_instructions_record_owner() {
    const OWNER: u32 = 4242;
    for (name, insns) in [
        ("create", self_bypass_create_instructions(1, OWNER, -1)),
        ("socket_addr", self_bypass_socket_addr_instructions(1, OWNER, -1)),
    ] {
        let pid = insns.iter().position(|i| i.builtin() == Some(helper::GET_CURRENT_PID_TGID));
        let cookie = insns.iter().position(|i| i.builtin() == Some(helper::GET_SOCKET_COOKIE));
        let owner_jump = insns.iter().any(|i| {
            i.jump_op() == Some(jmp::JNE) && i.constant == OWNER as i64 && i.reference.as_deref() == Some("allow")
        });
        let (Some(pid), Some(cookie)) = (pid, cookie) else {
            panic!("{name}: pid={pid:?} cookie={cookie:?}");
        };
        assert!(pid < cookie && owner_jump, "{name} self-bypass instructions do not skip sockets of other processes");
        let first = &insns[0];
        assert!(
            first.alu_op() == Some(alu::MOV) && first.dst == R6 && first.src == R1,
            "{name} self-bypass instructions do not preserve the context: {first}"
        );
        let restore = &insns[cookie - 1];
        assert!(
            restore.alu_op() == Some(alu::MOV) && restore.dst == R1 && restore.src == R6,
            "{name} self-bypass instructions do not restore the context before the cookie helper: {restore}"
        );
        assembles(name, &insns);
    }
    assert_eq!(
        calls(&self_bypass_release_instructions(1), helper::GET_CURRENT_PID_TGID),
        0,
        "release instructions must delete any registered cookie regardless of the releasing task"
    );
}

#[test]
fn socket_addr_storage_mark_reads_the_socket_pointer_at_offset_64() {
    let insns = self_bypass_socket_addr_instructions(1, 1, 2);
    assert!(insns.iter().any(|i| *i == asm::load_mem(asm::R2, R6, 64, Size::DWord)));
    let create = self_bypass_create_instructions(1, 1, 2);
    assert!(create.iter().any(|i| *i == asm::mov_reg(asm::R2, R6)));
}

#[test]
fn socket_cookie_delete_skips_absent_maps() {
    let insns = socket_cookie_delete_instructions(&[-1, 3, -1, 4]);
    assert_eq!(calls(&insns, helper::MAP_DELETE_ELEM), 2);
    let fds: Vec<i64> = insns.iter().filter(|i| i.is_load_map_ptr()).map(|i| i.constant).collect();
    assert_eq!(fds, vec![3, 4]);
    assembles("delete", &insns);
}

// process_tracker_test.go::TestProcessTrackerInstructions
#[test]
fn process_tracker_instructions_assemble() {
    let insns = process_tracker_instructions(1, 2, -1, -1, false);
    assert!(!insns.is_empty(), "empty process tracker instructions");
    assembles("process tracker", &insns);
}

// process_tracker_test.go::TestProcessTrackerUIDUsesClassicNetworkByteOrder
#[test]
fn process_tracker_uid_uses_classic_network_byte_order() {
    let insns = process_tracker_instructions(1, 2, 3, 4, false);
    let bswap = asm::bswap(R0, Size::Word).op;
    let host_to = asm::host_to_be(R0, Size::Word).op;
    assert!(!insns.iter().any(|i| i.op == bswap), "UID policy requires an ISA v4 unconditional swap");
    let conversions = insns.iter().filter(|i| i.op == host_to && i.constant == 32).count();
    assert_eq!(conversions, 1, "UID network-order conversions");
    assembles("process tracker", &insns);
}

// process_tracker_test.go::TestProcessTrackerInstructionsCountOnlyUpdateFailures
#[test]
fn process_tracker_instructions_count_only_update_failures() {
    let insns = process_tracker_instructions(1, 2, 3, 4, false);
    let updates = calls(&insns, helper::MAP_UPDATE_ELEM);
    let lookups = calls(&insns, helper::MAP_LOOKUP_ELEM);
    assert_eq!((updates, lookups), (2, 5), "unexpected helper calls: updates={updates} lookups={lookups}");
}

// process_tracker_test.go::TestProcessTrackerReleaseInstructions
#[test]
fn process_tracker_release_instructions_delete_each_map() {
    for (name, metadata_fd, deletes) in [("owner_only", -1, 1), ("with_policy_metadata", 2, 2)] {
        let insns = process_tracker_release_instructions(1, metadata_fd);
        let cookies = calls(&insns, helper::GET_SOCKET_COOKIE);
        let got = calls(&insns, helper::MAP_DELETE_ELEM);
        assert_eq!((cookies, got), (1, deletes), "{name} release calls");
        assembles(name, &insns);
    }
}

#[test]
fn process_tracker_policy_branch_metadata_follows_default() {
    use crate::process_tracker::{SOCKET_METADATA_POLICY_BYPASS as B, SOCKET_METADATA_POLICY_INTERCEPT as I};
    let ors = |default_bypass| -> Vec<i64> {
        process_tracker_instructions(1, 2, 3, 4, default_bypass)
            .iter()
            .filter(|i| i.alu_op() == Some(alu::OR) && i.dst == R0 && i.constant != 1)
            .map(|i| i.constant)
            .collect()
    };
    // matched branch first, then unmatched.
    assert_eq!(ors(true), vec![I as i64, B as i64]);
    assert_eq!(ors(false), vec![B as i64, I as i64]);
}

#[test]
fn program_spec_selects_the_upstream_builder() {
    let hook = CgroupHook {
        hook_name: "connect4",
        kernel_program_name: crate::kernel::program_name::SELF_CONNECT4,
        attach_type: AttachType::Inet4Connect,
    };
    assert_eq!(
        ProgramSpec::SelfCreate { map_fd: 5, owner_tgid: 9, storage_fd: 6 }.instructions(),
        self_bypass_create_instructions(5, 9, 6)
    );
    assert_eq!(ProgramSpec::SelfRelease { map_fd: 5 }.instructions(), self_bypass_release_instructions(5));
    assert_eq!(
        ProgramSpec::SelfSocketAddr { map_fd: 5, hook, owner_tgid: 9, storage_fd: -1 }.instructions(),
        self_bypass_socket_addr_instructions(5, 9, -1)
    );
    assert_eq!(
        ProgramSpec::ProcessTracker {
            hook,
            owner_map_fd: 1,
            stats_map_fd: 2,
            policy_uid_map_fd: 3,
            metadata_map_fd: 4,
            default_bypass: true
        }
        .instructions(),
        process_tracker_instructions(1, 2, 3, 4, true)
    );
    assert_eq!(
        ProgramSpec::ProcessRelease { owner_map_fd: 1, metadata_map_fd: -1 }.instructions(),
        process_tracker_release_instructions(1, -1)
    );
}

// cgroup_mark_probe.go::cgroupMarkProbeInstructions (no upstream unit test; the probe runs in
// cgroup_mark_integration_test.go). Checks the shape the kernel loads: the 64-bit cookie
// immediate, SOL_SOCKET / SO_MARK arguments and the result written through the array slot.
#[test]
fn cgroup_mark_probe_instructions_shape() {
    let cookie = 0x1122_3344_5566_7788u64;
    let insns = cgroup_mark_probe_instructions(7, cookie);
    assembles("cgroup mark probe", &insns);
    assert_eq!(calls(&insns, helper::GETSOCKOPT), 1);
    assert_eq!(calls(&insns, helper::GET_SOCKET_COOKIE), 1);
    assert_eq!(calls(&insns, helper::MAP_LOOKUP_ELEM), 1);
    let bytes = marshal(&insns, ByteOrder::Little).unwrap();
    // mov r6,r1 (8) + call (8), then lddw r1, cookie: low word at +4, high word at +12.
    assert_eq!(&bytes[16..18], &[0x18, 0x01]);
    assert_eq!(&bytes[20..24], &0x5566_7788u32.to_le_bytes());
    assert_eq!(&bytes[28..32], &0x1122_3344u32.to_le_bytes());
    assert!(insns.iter().any(|i| i.constant == libc::SO_MARK as i64 && i.dst == asm::Reg(3)));
    assert!(insns.iter().any(|i| i.constant == CGROUP_MARK_PROBE_VALUE as i64));
    assert!(insns.iter().any(|i| i.is_load_map_ptr() && i.constant == 7));
    assert_eq!(insns.last().unwrap().op, jmp::EXIT | 0x05);
}
