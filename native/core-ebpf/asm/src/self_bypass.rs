//! sing-ebpf `internal/core/self_bypass.go`: the self-bypass socket hooks
//! (`sb_self_create`, `sb_self_release`, `sb_self_conn4/6`, `sb_self_send4/6`) and the kernel
//! TGID probe.

use crate::insn::{
    call, exit, func, ja, load_map_ptr, load_mem, store_imm, store_mem, Alu, Jmp, Program, Reg, Size, RFP,
};

/// `abi.go::SocketMetadataSelfBypass`.
pub const SOCKET_METADATA_SELF_BYPASS: i32 = 1 << 0;
/// `self_bypass.go::bpfSockAddrSocketOffset`: `offsetof(struct bpf_sock_addr, sk)`.
pub const BPF_SOCK_ADDR_SOCKET_OFFSET: i16 = 64;
/// `BPF_LOCAL_STORAGE_GET_F_CREATE`.
const BPF_LOCAL_STORAGE_GET_F_CREATE: i32 = 1;

/// self_bypass.go::selfBypassOwnerCheckInstructions: skips recording unless the current task
/// belongs to `owner_tgid`; the context stays in R6 across the helper call.
pub fn owner_check_instructions(owner_tgid: u32) -> Program {
    [
        Alu::Mov.reg(Reg::R6, Reg::R1),
        call(func::GET_CURRENT_PID_TGID),
        Alu::RSh.imm(Reg::R0, 32),
        Jmp::JNE.imm(Reg::R0, owner_tgid as i32, "allow"),
        Alu::Mov.reg(Reg::R1, Reg::R6),
    ]
    .into_iter()
    .collect()
}

/// self_bypass.go::selfBypassStorageMarkInstructions: marks the socket's local storage when
/// an SK_STORAGE map is in use (`storage_fd < 0`: none).
pub fn storage_mark_instructions(storage_fd: i32, socket_addr: bool) -> Program {
    let mut p = Program::new();
    if storage_fd < 0 {
        return p;
    }
    p.push(load_map_ptr(Reg::R1, storage_fd));
    if socket_addr {
        p.push(load_mem(Reg::R2, Reg::R6, BPF_SOCK_ADDR_SOCKET_OFFSET, Size::DWord));
        p.push(Jmp::JEq.imm(Reg::R2, 0, "storage_done"));
    } else {
        p.push(Alu::Mov.reg(Reg::R2, Reg::R6));
    }
    p.extend([
        Alu::Mov.imm(Reg::R3, 0),
        Alu::Mov.imm(Reg::R4, BPF_LOCAL_STORAGE_GET_F_CREATE),
        call(func::SK_STORAGE_GET),
        Jmp::JEq.imm(Reg::R0, 0, "storage_done"),
        store_imm(Reg::R0, 0, SOCKET_METADATA_SELF_BYPASS, Size::Word),
        Alu::Mov.reg(Reg::R1, Reg::R6).sym("storage_done"),
    ]);
    p
}

/// self_bypass.go::selfBypassCreateInstructions (`sb_self_create`, cgroup `sock_create`).
pub fn create_instructions(map_fd: i32, owner_tgid: u32, storage_fd: Option<i32>) -> Program {
    let mut p = owner_check_instructions(owner_tgid);
    p.extend(storage_mark_instructions(storage_fd.unwrap_or(-1), false).0);
    p.extend([
        call(func::GET_SOCKET_COOKIE),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_mem(RFP, -8, Reg::R0, Size::DWord),
        store_imm(RFP, -12, 1, Size::Word),
        load_map_ptr(Reg::R1, map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        Alu::Mov.reg(Reg::R3, RFP),
        Alu::Add.imm(Reg::R3, -12),
        Alu::Mov.imm(Reg::R4, 0),
        call(func::MAP_UPDATE_ELEM),
        Alu::Mov.imm(Reg::R0, 1).sym("allow"),
        exit(),
    ]);
    p
}

/// self_bypass.go::selfBypassReleaseInstructions (`sb_self_release`).
pub fn release_instructions(map_fd: i32) -> Program {
    socket_cookie_delete_instructions(&[map_fd])
}

/// self_bypass.go::socketCookieDeleteInstructions: deletes the socket cookie from every map
/// (`fd < 0` skipped); maps evict independently, so a missing entry never skips the others.
pub fn socket_cookie_delete_instructions(map_fds: &[i32]) -> Program {
    let mut p: Program = [
        call(func::GET_SOCKET_COOKIE),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_mem(RFP, -8, Reg::R0, Size::DWord),
    ]
    .into_iter()
    .collect();
    for &fd in map_fds {
        if fd < 0 {
            continue;
        }
        p.extend([
            load_map_ptr(Reg::R1, fd),
            Alu::Mov.reg(Reg::R2, RFP),
            Alu::Add.imm(Reg::R2, -8),
            call(func::MAP_DELETE_ELEM),
        ]);
    }
    p.extend([Alu::Mov.imm(Reg::R0, 1).sym("allow"), exit()]);
    p
}

/// self_bypass.go::selfBypassSocketAddrInstructions (`sb_self_conn4/6`, `sb_self_send4/6`).
pub fn socket_addr_instructions(map_fd: i32, owner_tgid: u32, storage_fd: Option<i32>) -> Program {
    let mut p = owner_check_instructions(owner_tgid);
    p.extend(storage_mark_instructions(storage_fd.unwrap_or(-1), true).0);
    p.extend([
        call(func::GET_SOCKET_COOKIE),
        Jmp::JEq.imm(Reg::R0, 0, "allow"),
        store_mem(RFP, -8, Reg::R0, Size::DWord),
        load_map_ptr(Reg::R1, map_fd),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        call(func::MAP_LOOKUP_ELEM),
        Jmp::JEq.imm(Reg::R0, 0, "mark"),
        load_mem(Reg::R0, Reg::R0, 0, Size::Word),
        Alu::Mov.reg(Reg::R5, Reg::R0),
        Alu::And.imm(Reg::R5, SOCKET_METADATA_SELF_BYPASS),
        Jmp::JNE.imm(Reg::R5, 0, "allow"),
        Alu::Or.imm(Reg::R0, SOCKET_METADATA_SELF_BYPASS),
        store_mem(RFP, -12, Reg::R0, Size::Word),
        ja("update"),
        store_imm(RFP, -12, SOCKET_METADATA_SELF_BYPASS, Size::Word).sym("mark"),
        load_map_ptr(Reg::R1, map_fd).sym("update"),
        Alu::Mov.reg(Reg::R2, RFP),
        Alu::Add.imm(Reg::R2, -8),
        Alu::Mov.reg(Reg::R3, RFP),
        Alu::Add.imm(Reg::R3, -12),
        Alu::Mov.imm(Reg::R4, 0),
        call(func::MAP_UPDATE_ELEM),
        Alu::Mov.imm(Reg::R0, 1).sym("allow"),
        exit(),
    ]);
    p
}

/// self_bypass.go::kernelCurrentTGID: a raw tracepoint program run once, returning the TGID
/// BPF helpers observe for the caller.
pub fn kernel_current_tgid_instructions() -> Program {
    [call(func::GET_CURRENT_PID_TGID), Alu::RSh.imm(Reg::R0, 32), exit()].into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jumps_resolve(p: &Program) {
        let raw = p.assemble().unwrap();
        for (slot, i) in raw.iter().enumerate() {
            if i.code & 0x07 == 0x05 && i.code != 0x85 && i.code != 0x95 {
                let target = slot as i64 + 1 + i.off as i64;
                assert!(target > slot as i64 && (target as usize) < raw.len(), "jump at {slot}");
            }
        }
        assert_eq!(raw.last().unwrap().code, 0x95);
    }

    #[test]
    fn create_with_and_without_storage() {
        let plain = create_instructions(3, 1234, None);
        jumps_resolve(&plain);
        let raw = plain.assemble().unwrap();
        // owner check (5) + cookie..update (13, the map pointer is two slots) = 19
        assert_eq!(raw.len(), 19);
        assert_eq!(raw[3].imm, 1234);
        let stored = create_instructions(3, 1234, Some(4));
        jumps_resolve(&stored);
        assert_eq!(stored.assemble().unwrap().len(), 19 + 9);
    }

    #[test]
    fn socket_addr_reads_sk_before_storage() {
        let p = socket_addr_instructions(3, 7, Some(4));
        jumps_resolve(&p);
        let raw = p.assemble().unwrap();
        assert!(raw.iter().any(|i| i.code == 0x79 && i.off == BPF_SOCK_ADDR_SOCKET_OFFSET && i.src == 6));
        assert!(raw.iter().any(|i| i.code == 0x85 && i.imm == func::SK_STORAGE_GET));
        jumps_resolve(&socket_addr_instructions(3, 7, None));
    }

    #[test]
    fn delete_skips_missing_maps() {
        let p = socket_cookie_delete_instructions(&[3, -1, 5]);
        jumps_resolve(&p);
        let deletes = p.assemble().unwrap().iter().filter(|i| i.code == 0x85 && i.imm == func::MAP_DELETE_ELEM).count();
        assert_eq!(deletes, 2);
        jumps_resolve(&release_instructions(9));
        jumps_resolve(&kernel_current_tgid_instructions());
    }
}
