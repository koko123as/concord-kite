//! Byte parity between this crate's assembler (`asm` + `programs`) and `core-ebpf-asm`, the
//! single instruction source they are being unified onto (REMAINING.md item 7): every program
//! the crate loads must assemble to the same little-endian bytes from both.

use core_ebpf_asm::{probes, process_tracker as pt, self_bypass as sb};

use crate::asm::{self, helper, marshal, ByteOrder, R0};
use crate::programs::*;

fn ours(insns: &[asm::Insn]) -> Vec<u8> {
    marshal(insns, ByteOrder::Little).unwrap()
}

fn theirs(p: &core_ebpf_asm::insn::Program) -> Vec<u8> {
    p.to_bytes().unwrap()
}

fn opt(fd: i32) -> Option<i32> {
    (fd >= 0).then_some(fd)
}

#[test]
fn self_bypass_programs_match() {
    for tgid in [1u32, 4242, u32::MAX] {
        // owner check alone ends without a fall-through target; check it inside create
        for storage in [-1, 9] {
            assert_eq!(
                ours(&self_bypass_create_instructions(5, tgid, storage)),
                theirs(&sb::create_instructions(5, tgid, opt(storage))),
                "create tgid={tgid} storage={storage}"
            );
            assert_eq!(
                ours(&self_bypass_socket_addr_instructions(6, tgid, storage)),
                theirs(&sb::socket_addr_instructions(6, tgid, opt(storage))),
                "socket_addr tgid={tgid} storage={storage}"
            );
        }
    }
    assert_eq!(ours(&self_bypass_release_instructions(7)), theirs(&sb::release_instructions(7)));
    for fds in [&[3][..], &[3, 4], &[3, -1, 4], &[-1, -1]] {
        assert_eq!(
            ours(&socket_cookie_delete_instructions(fds)),
            theirs(&sb::socket_cookie_delete_instructions(fds)),
            "delete {fds:?}"
        );
    }
}

#[test]
fn process_tracker_programs_match() {
    for (policy, meta) in [(-1, -1), (11, 12), (11, -1), (-1, 12)] {
        for default_bypass in [false, true] {
            assert_eq!(
                ours(&process_tracker_instructions(8, 10, policy, meta, default_bypass)),
                theirs(&pt::tracker_instructions(8, 10, policy, meta, default_bypass)),
                "tracker policy={policy} meta={meta} default_bypass={default_bypass}"
            );
        }
    }
    assert_eq!(ours(&process_tracker_release_instructions(8, 12)), theirs(&pt::release_instructions(8, 12)));
    assert_eq!(ours(&process_tracker_release_instructions(8, -1)), theirs(&pt::release_instructions(8, -1)));
}

#[test]
fn probes_match() {
    for cookie in [0u64, 1, 0x5eed_0000_0000_0001, u64::MAX] {
        assert_eq!(
            ours(&cgroup_mark_probe_instructions(13, cookie)),
            theirs(&probes::cgroup_mark_probe_instructions(13, cookie)),
            "cgroup mark probe cookie={cookie:#x}"
        );
    }
    // real.rs::kernel_current_tgid probe
    let tgid = [asm::call(helper::GET_CURRENT_PID_TGID), asm::rsh_imm(R0, 32), asm::ret()];
    assert_eq!(ours(&tgid), theirs(&sb::kernel_current_tgid_instructions()));
}
