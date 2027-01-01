//! The self-bypass and process-tracker programs core-ebpf-selfbypass loads.
//!
//! * Byte parity: `golden/selfbypass_programs.txt` holds the little-endian images the former
//!   assembler of core-ebpf-selfbypass (`selfbypass/src/{asm,programs}.rs`, removed when this
//!   crate became the single instruction source) produced for these inputs; every program must
//!   still assemble to exactly those bytes.
//! * Instruction tests migrated from `selfbypass/src/programs_tests.rs`, i.e. sing-ebpf
//!   c897f17c110c `internal/core/self_bypass_test.go` and `internal/core/process_tracker_test.go`
//!   (mapping in native/concordd/tests/MIGRATION.md).

use core_ebpf_asm::insn::{call, exit, func, Alu, Program, RawInsn, Reg};
use core_ebpf_asm::process_tracker::{
    self as pt, SOCKET_METADATA_POLICY_BYPASS as BYPASS, SOCKET_METADATA_POLICY_INTERCEPT as INTERCEPT,
};
use core_ebpf_asm::{probes, self_bypass as sb};

const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;
const MOV64_REG: u8 = 0xbf;
const JNE_IMM: u8 = 0x55;
const LDDW: u8 = 0x18;
const LDX_DW: u8 = 0x79;
const OR64_IMM: u8 = 0x47;
const MOV64_IMM: u8 = 0xb7;
/// `BPF_ALU | BPF_END | BPF_TO_BE`, the classic byte swap.
const END_TO_BE: u8 = 0xdc;
/// `BPF_ALU64 | BPF_END`, the ISA v4 unconditional swap.
const BSWAP64: u8 = 0xd7;
const SO_MARK: i32 = 36;

fn raw(p: &Program) -> Vec<RawInsn> {
    p.assemble().expect("program assembles")
}

fn calls(p: &Program, id: i32) -> usize {
    raw(p).iter().filter(|i| i.code == CALL && i.src == 0 && i.imm == id).count()
}

fn position(p: &Program, id: i32) -> Option<usize> {
    raw(p).iter().position(|i| i.code == CALL && i.src == 0 && i.imm == id)
}

fn map_fds(p: &Program) -> Vec<i32> {
    raw(p).iter().filter(|i| i.code == LDDW && i.src == 1).map(|i| i.imm).collect()
}

fn opt(fd: i32) -> Option<i32> {
    (fd >= 0).then_some(fd)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The program a golden line names (`kind/arg/arg...`).
fn build(name: &str) -> Program {
    let parts: Vec<&str> = name.split('/').collect();
    let i = |n: usize| parts[n].parse::<i32>().unwrap();
    match parts[0] {
        "create" => sb::create_instructions(i(1), parts[2].parse().unwrap(), opt(i(3))),
        "socket_addr" => sb::socket_addr_instructions(i(1), parts[2].parse().unwrap(), opt(i(3))),
        "release" => sb::release_instructions(i(1)),
        "delete" => {
            let fds: Vec<i32> = parts[1].split(',').map(|f| f.parse().unwrap()).collect();
            sb::socket_cookie_delete_instructions(&fds)
        }
        "tracker" => pt::tracker_instructions(i(1), i(2), i(3), i(4), parts[5].parse().unwrap()),
        "tracker_release" => pt::release_instructions(i(1), i(2)),
        "cgroup_mark_probe" => {
            let cookie = u64::from_str_radix(parts[2].trim_start_matches("0x"), 16).unwrap();
            probes::cgroup_mark_probe_instructions(i(1), cookie)
        }
        "kernel_current_tgid" => sb::kernel_current_tgid_instructions(),
        // selfbypass real.rs: HaveProgramHelper load probes (`call helper; r0 = N; exit`).
        "helper_probe" => {
            let ret = parts[2].trim_start_matches("ret").parse().unwrap();
            [call(i(1)), Alu::Mov.imm(Reg::R0, ret), exit()].into_iter().collect()
        }
        other => panic!("unknown golden program {other}"),
    }
}

#[test]
fn programs_match_the_former_selfbypass_assembler_byte_for_byte() {
    let golden = include_str!("golden/selfbypass_programs.txt");
    let mut n = 0;
    for line in golden.lines().filter(|l| !l.is_empty()) {
        let (name, want) = line.split_once(' ').unwrap();
        assert_eq!(hex(&build(name).to_bytes().unwrap()), want, "{name}");
        n += 1;
    }
    assert_eq!(n, 34);
}

// self_bypass_test.go::TestSelfBypassInstructionsUseSocketCookie
#[test]
fn self_bypass_instructions_use_socket_cookie() {
    for (name, p) in [
        ("create", sb::create_instructions(1, 1, None)),
        ("release", sb::release_instructions(1)),
        ("socket_addr", sb::socket_addr_instructions(1, 1, None)),
    ] {
        assert!(
            calls(&p, func::GET_SOCKET_COOKIE) > 0,
            "{name} self-bypass instructions do not read the socket cookie"
        );
    }
}

// self_bypass_test.go::TestSelfBypassStorageInstructionsPublishAndShadow
#[test]
fn self_bypass_storage_instructions_publish_and_shadow() {
    for (name, p) in [
        ("create", sb::create_instructions(1, 1, Some(2))),
        ("socket_addr", sb::socket_addr_instructions(1, 1, Some(2))),
    ] {
        let storage = calls(&p, func::SK_STORAGE_GET) > 0;
        let cookie = calls(&p, func::GET_SOCKET_COOKIE) > 0;
        assert!(storage && cookie, "{name} storage writer helpers: storage={storage} cookie={cookie}");
    }
    // No storage FD, no storage helper.
    assert_eq!(calls(&sb::create_instructions(1, 1, None), func::SK_STORAGE_GET), 0);
    assert!(sb::storage_mark_instructions(-1, true).is_empty());
}

// self_bypass_test.go::TestSelfBypassInstructionsRecordOwner
#[test]
fn self_bypass_instructions_record_owner() {
    const OWNER: u32 = 4242;
    for (name, p) in [
        ("create", sb::create_instructions(1, OWNER, None)),
        ("socket_addr", sb::socket_addr_instructions(1, OWNER, None)),
    ] {
        let insns = raw(&p);
        let pid = position(&p, func::GET_CURRENT_PID_TGID);
        let cookie = position(&p, func::GET_SOCKET_COOKIE);
        let (Some(pid), Some(cookie)) = (pid, cookie) else {
            panic!("{name}: pid={pid:?} cookie={cookie:?}");
        };
        // the owner jump goes to "allow", `r0 = 1` right before the exit.
        let allow = insns.len() - 2;
        let owner_jump = insns.iter().enumerate().any(|(slot, i)| {
            i.code == JNE_IMM && i.imm == OWNER as i32 && slot as i64 + 1 + i.off as i64 == allow as i64
        });
        assert!(pid < cookie && owner_jump, "{name} self-bypass instructions do not skip sockets of other processes");
        let first = insns[0];
        assert!(
            first.code == MOV64_REG && first.dst == 6 && first.src == 1,
            "{name} self-bypass instructions do not preserve the context: {first:?}"
        );
        let restore = insns[cookie - 1];
        assert!(
            restore.code == MOV64_REG && restore.dst == 1 && restore.src == 6,
            "{name} self-bypass instructions do not restore the context before the cookie helper: {restore:?}"
        );
        assert_eq!(insns[allow].code, MOV64_IMM);
        assert_eq!(insns[allow].imm, 1);
    }
    assert_eq!(
        calls(&sb::release_instructions(1), func::GET_CURRENT_PID_TGID),
        0,
        "release instructions must delete any registered cookie regardless of the releasing task"
    );
}

#[test]
fn socket_addr_storage_mark_reads_the_socket_pointer_at_offset_64() {
    let insns = raw(&sb::socket_addr_instructions(1, 1, Some(2)));
    assert!(insns.iter().any(|i| i.code == LDX_DW && i.dst == 2 && i.src == 6 && i.off == 64));
    let create = raw(&sb::create_instructions(1, 1, Some(2)));
    assert!(create.iter().any(|i| i.code == MOV64_REG && i.dst == 2 && i.src == 6));
}

#[test]
fn socket_cookie_delete_skips_absent_maps() {
    let p = sb::socket_cookie_delete_instructions(&[-1, 3, -1, 4]);
    assert_eq!(calls(&p, func::MAP_DELETE_ELEM), 2);
    assert_eq!(map_fds(&p), vec![3, 4]);
}

// process_tracker_test.go::TestProcessTrackerInstructions
#[test]
fn process_tracker_instructions_assemble() {
    let p = pt::tracker_instructions(1, 2, -1, -1, false);
    assert!(!p.is_empty(), "empty process tracker instructions");
    raw(&p);
}

// process_tracker_test.go::TestProcessTrackerUIDUsesClassicNetworkByteOrder
#[test]
fn process_tracker_uid_uses_classic_network_byte_order() {
    let insns = raw(&pt::tracker_instructions(1, 2, 3, 4, false));
    assert!(!insns.iter().any(|i| i.code == BSWAP64), "UID policy requires an ISA v4 unconditional swap");
    let conversions = insns.iter().filter(|i| i.code == END_TO_BE && i.imm == 32).count();
    assert_eq!(conversions, 1, "UID network-order conversions");
}

// process_tracker_test.go::TestProcessTrackerInstructionsCountOnlyUpdateFailures
#[test]
fn process_tracker_instructions_count_only_update_failures() {
    let p = pt::tracker_instructions(1, 2, 3, 4, false);
    let updates = calls(&p, func::MAP_UPDATE_ELEM);
    let lookups = calls(&p, func::MAP_LOOKUP_ELEM);
    assert_eq!((updates, lookups), (2, 5), "unexpected helper calls: updates={updates} lookups={lookups}");
}

// process_tracker_test.go::TestProcessTrackerReleaseInstructions
#[test]
fn process_tracker_release_instructions_delete_each_map() {
    for (name, metadata_fd, deletes) in [("owner_only", -1, 1), ("with_policy_metadata", 2, 2)] {
        let p = pt::release_instructions(1, metadata_fd);
        let cookies = calls(&p, func::GET_SOCKET_COOKIE);
        let got = calls(&p, func::MAP_DELETE_ELEM);
        assert_eq!((cookies, got), (1, deletes), "{name} release calls");
    }
}

#[test]
fn process_tracker_policy_branch_metadata_follows_default() {
    let ors = |default_bypass| -> Vec<i32> {
        raw(&pt::tracker_instructions(1, 2, 3, 4, default_bypass))
            .iter()
            .filter(|i| i.code == OR64_IMM && i.dst == 0 && i.imm != 1)
            .map(|i| i.imm)
            .collect()
    };
    // matched branch first, then unmatched.
    assert_eq!(ors(true), vec![INTERCEPT, BYPASS]);
    assert_eq!(ors(false), vec![BYPASS, INTERCEPT]);
}

// cgroup_mark_probe.go::cgroupMarkProbeInstructions (no upstream unit test; the probe runs in
// cgroup_mark_integration_test.go): the 64-bit cookie immediate, SOL_SOCKET / SO_MARK
// arguments and the result written through the array slot.
#[test]
fn cgroup_mark_probe_instructions_shape() {
    let cookie = 0x1122_3344_5566_7788u64;
    let p = probes::cgroup_mark_probe_instructions(7, cookie);
    assert_eq!(calls(&p, func::GET_SOCKOPT), 1);
    assert_eq!(calls(&p, func::GET_SOCKET_COOKIE), 1);
    assert_eq!(calls(&p, func::MAP_LOOKUP_ELEM), 1);
    let bytes = p.to_bytes().unwrap();
    // mov r6,r1 (8) + call (8), then lddw r1, cookie: low word at +4, high word at +12.
    assert_eq!(&bytes[16..18], &[0x18, 0x01]);
    assert_eq!(&bytes[20..24], &0x5566_7788u32.to_le_bytes());
    assert_eq!(&bytes[28..32], &0x1122_3344u32.to_le_bytes());
    let insns = raw(&p);
    assert!(insns.iter().any(|i| i.code == MOV64_IMM && i.dst == 3 && i.imm == SO_MARK));
    assert!(insns.iter().any(|i| i.imm == probes::CGROUP_MARK_PROBE_VALUE));
    assert_eq!(map_fds(&p), vec![7]);
    assert_eq!(insns.last().unwrap().code, EXIT);
}

// formerly selfbypass/src/asm.rs::labels_resolve_to_slot_offsets_across_lddw
#[test]
fn labels_resolve_to_slot_offsets_across_lddw() {
    use core_ebpf_asm::insn::{load_map_ptr, Jmp};
    let p: Program =
        [Jmp::JEq.imm(Reg::R0, 0, "out"), load_map_ptr(Reg::R1, 7), Alu::Mov.imm(Reg::R0, 1).sym("out"), exit()]
            .into_iter()
            .collect();
    let bytes = p.to_bytes().unwrap();
    assert_eq!(bytes.len(), 5 * 8);
    // jeq r0, 0, +2 (skips both lddw slots)
    assert_eq!(&bytes[0..8], &[0x15, 0x00, 0x02, 0x00, 0, 0, 0, 0]);
    // lddw r1, map_fd 7
    assert_eq!(&bytes[8..24], &[0x18, 0x11, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&bytes[24..32], &[0xb7, 0x00, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&bytes[32..40], &[0x95, 0, 0, 0, 0, 0, 0, 0]);
}
