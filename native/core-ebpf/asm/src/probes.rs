//! The small one-purpose programs sing-ebpf assembles in Go: capability probes, the Android
//! netd placeholder and the netns-cookie guards put in front of C programs.

use crate::insn::{
    call, exit, func, load_imm64, load_map_ptr, load_mem, store_imm, store_mem, Alu, Jmp, Program, Reg, Size, RFP,
};

/// `return 1` (`cgroup_getpeername.go::probeGetpeernameSupport`,
/// `cgroup_maps.go::probeSocketReleaseSupport` = `sb_rel_probe`,
/// `cgroup_netd.go` netd placeholder = `sb_hook_allow`).
pub fn allow_instructions() -> Program {
    [Alu::Mov.imm(Reg::R0, 1), exit()].into_iter().collect()
}

/// `cgroup_mark_probe.go::cgroupMarkProbeValue`.
pub const CGROUP_MARK_PROBE_VALUE: i32 = 0x1234_5678;
const SOL_SOCKET: i32 = 1;
const SO_MARK: i32 = 36;
const EINVAL: i32 = 22;

/// cgroup_mark_probe.go::cgroupMarkProbeInstructions: for the probe socket (`cookie`), reads
/// `SO_MARK` with `bpf_getsockopt` and stores `{1, result}` in the probe map (result is
/// `-EINVAL` when the mark read back differs).
pub fn cgroup_mark_probe_instructions(map_fd: i32, cookie: u64) -> Program {
    [
        Alu::Mov.reg(Reg::R6, Reg::R1),
        call(func::GET_SOCKET_COOKIE),
        load_imm64(Reg::R1, cookie),
        Jmp::JNE.reg(Reg::R0, Reg::R1, "allow"),
        Alu::Mov.reg(Reg::R1, Reg::R6),
        Alu::Mov.imm(Reg::R2, SOL_SOCKET),
        Alu::Mov.imm(Reg::R3, SO_MARK),
        Alu::Mov.reg(Reg::R4, RFP),
        Alu::Add.imm(Reg::R4, -4),
        Alu::Mov.imm(Reg::R5, 4),
        call(func::GET_SOCKOPT),
        Alu::Mov.reg(Reg::R7, Reg::R0),
        Jmp::JNE.imm(Reg::R0, 0, "save"),
        load_mem(Reg::R0, RFP, -4, Size::Word),
        Jmp::JEq.imm(Reg::R0, CGROUP_MARK_PROBE_VALUE, "save"),
        Alu::Mov.imm(Reg::R7, -EINVAL),
        store_imm(RFP, -8, 0, Size::Word).sym("save"),
        load_map_ptr(Reg::R1, map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_imm(Reg::R0, 0, 1, Size::Word),
        store_mem(Reg::R0, 4, Reg::R7, Size::Word),
        Alu::Mov.imm(Reg::R0, 1).sym("allow"),
        exit(),
    ]
    .into_iter()
    .collect()
}

/// `runtime/tc_redirect_peer_probe.go::probePeer` (`sb_peer_probe`): reflects one frame of
/// EtherType 0x88b5 through `bpf_redirect_peer` to `ifindex`, drops everything else.
pub fn redirect_peer_probe_instructions(ifindex: i32) -> Program {
    // binary.NativeEndian.Uint16([]byte{0x88, 0xb5}): __sk_buff.protocol is network order.
    let protocol = u16::from_ne_bytes([0x88, 0xb5]) as i32;
    [
        load_mem(Reg::R0, Reg::R1, 16, Size::Word), // __sk_buff.protocol
        Jmp::JNE.imm(Reg::R0, protocol, "drop"),
        Alu::Mov.imm(Reg::R1, ifindex),
        Alu::Mov.imm(Reg::R2, 0),
        call(func::REDIRECT_PEER),
        exit(),
        Alu::Mov.imm(Reg::R0, 2).sym("drop"), // TC_ACT_SHOT
        exit(),
    ]
    .into_iter()
    .collect()
}

/// tc_netns.go::withTCNetnsFilter guard, put in front of the four
/// `classifier/local_egress_*` programs: packets whose socket is in another network namespace
/// (or that have no socket) return `TC_ACT_UNSPEC` untouched; matching packets continue into
/// the original program with the skb back in R1.
pub fn tc_netns_guard(netns_cookie: u64) -> Program {
    [
        Alu::Mov.reg(Reg::R6, Reg::R1),
        call(func::GET_SOCKET_COOKIE),
        Jmp::JEq.imm(Reg::R0, 0, "tc_netns_no_socket"),
        // Helper calls clobber R1-R5: restore the skb before bpf_get_netns_cookie.
        Alu::Mov.reg(Reg::R1, Reg::R6),
        call(func::GET_NETNS_COOKIE),
        load_imm64(Reg::R1, netns_cookie),
        Jmp::JEq.reg(Reg::R0, Reg::R1, "tc_netns_match"),
        Alu::Mov.imm(Reg::R0, -1), // TC_ACT_UNSPEC
        exit(),
        Alu::Mov.imm(Reg::R0, -1).sym("tc_netns_no_socket"),
        exit(),
        Alu::Mov.reg(Reg::R1, Reg::R6).sym("tc_netns_match"),
    ]
    .into_iter()
    .collect()
}

/// The sections tc_netns.go::withTCNetnsFilter guards.
pub const TC_NETNS_GUARDED_SECTIONS: [&str; 4] = [
    "classifier/local_egress_ethernet_isolated",
    "classifier/local_egress_raw_ip_isolated",
    "classifier/local_egress_ethernet_isolated_process",
    "classifier/local_egress_raw_ip_isolated_process",
];

/// cgroup_netns.go::withCgroupNetnsFilter guard, put in front of every cgroup sock_addr
/// program: sockets of another network namespace are allowed untouched (`return 1`).
pub fn cgroup_netns_guard(netns_cookie: u64) -> Program {
    [
        Alu::Mov.reg(Reg::R6, Reg::R1),
        call(func::GET_NETNS_COOKIE),
        load_imm64(Reg::R1, netns_cookie),
        Jmp::JEq.reg(Reg::R0, Reg::R1, "cgroup_netns_match"),
        Alu::Mov.imm(Reg::R0, 1),
        exit(),
        Alu::Mov.reg(Reg::R1, Reg::R6).sym("cgroup_netns_match"),
    ]
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_fall_through_into_the_program() {
        // The match label is the guard's last instruction, so the original program's first
        // instruction directly follows it.
        let raw = tc_netns_guard(0xdead_beef_0000_0001).assemble().unwrap();
        assert_eq!(raw.len(), 13);
        assert_eq!(raw[12].code, 0xbf);
        assert_eq!((raw[12].dst, raw[12].src), (1, 6));
        // JEq r0, r1 -> slot 12
        let jeq = raw.iter().position(|i| i.code == 0x1d).unwrap();
        assert_eq!(jeq as i64 + 1 + raw[jeq].off as i64, 12);
        assert_eq!(raw[5].imm as u32, 0x0000_0001);
        assert_eq!(raw[6].imm as u32, 0xdead_beef);
        let cg = cgroup_netns_guard(42).assemble().unwrap();
        assert_eq!(cg.len(), 8);
        assert_eq!(cg[7].code, 0xbf);
    }

    #[test]
    fn probes_assemble() {
        assert_eq!(allow_instructions().to_bytes().unwrap().len(), 16);
        let m = cgroup_mark_probe_instructions(3, 99).assemble().unwrap();
        assert!(m.iter().any(|i| i.code == 0x85 && i.imm == func::GET_SOCKOPT));
        assert!(m.iter().any(|i| i.imm == -EINVAL));
        let p = redirect_peer_probe_instructions(5).assemble().unwrap();
        assert_eq!(p[1].imm, 0xb588);
        assert_eq!(p[1].off, 4);
    }
}
