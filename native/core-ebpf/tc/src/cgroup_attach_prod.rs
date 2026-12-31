//! A3 T (kernel side): [`CgroupAttachOps`] over raw `bpf(2)` on the backend's cgroup descriptor
//! (sing-ebpf 57b271b `internal/core/cgroup_attachment.go::Attach` via cilium
//! `link.AttachRawLink` / `link.RawAttachProgram` / `link.RawDetachProgram` / `link.QueryPrograms`,
//! and `loader.go::{attachProgramRawWithMode, cgroupMultiAttachUnavailable}`).
//!
//! Behaviour list:
//! - TP1 each slot's attach type is the kernel `enum bpf_attach_type` value of
//!   `cgroupProgramDefinitions` (cgroup_backend.go:48-58); unit test.
//! - TP2 the legacy attach tries `BPF_F_ALLOW_MULTI` (`legacy_multi`); only an EINVAL / EPERM /
//!   ENOTSUP / EOPNOTSUPP / 524 refusal goes on; a hook that `BPF_PROG_QUERY` shows occupied is
//!   refused with `refusing to replace existing cgroup program owner on <attach> (id=…)`;
//!   otherwise the unflagged attach (`legacy_exclusive`) (loader.go:179-237); unit test of the
//!   decision, privileged test of the multi path.
//! - TP3 an occupied hook (loader.go:205-222, `replacePassThrough=true` for the interception
//!   backend): a single pass-through owner of a takeable single-program hook is replaced with the
//!   hook's flags (`legacy_netd_replace`) and kept open for the restore on detach
//!   ([`crate::cgroup_netd`] ND1–ND6); any other owner is refused naming the owners `id=N name=X`
//!   and why it was kept.
//! - TP4 link create, close and raw detach against a real cgroup (privileged, `KITE_EBPF_PRIV=1`).
//!
//! Error texts are cilium's wrappers (`create link: …`; `attach program: …`, link/program.go:65;
//! `can't detach program: …`, link/program.go:104) over the Go errno text; the
//! eBPFOperationError reason classes use the bare errno anyway.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use core_ebpf_loader::plan::CgroupSlot;
use core_ebpf_probe::go_errno::go_errno_text;

use crate::cgroup_attach::{mode, AttachFailure, CgroupAttachOps, LegacyAttachment};
use crate::cgroup_program::{slot_index, CGROUP_PROGRAM_COUNT};
use crate::error::KernelError;

const BPF_PROG_ATTACH: i64 = 8;
const BPF_PROG_DETACH: i64 = 9;
const BPF_PROG_QUERY: i64 = 16;
const BPF_LINK_CREATE: i64 = 28;
const BPF_F_ALLOW_MULTI: u32 = 1 << 1;
const ENOTSUPP: i32 = 524;
/// loader.go `ErrCgroupHookOccupied`
pub const ERR_CGROUP_HOOK_OCCUPIED: &str = "refusing to replace existing cgroup program owner";

/// cgroup_backend.go:48-58: the kernel attach type and cilium's name of each slot (TP1).
pub fn slot_attach_type(slot: CgroupSlot) -> (u32, &'static str) {
    match slot {
        CgroupSlot::Connect4 => (10, "CGroupInet4Connect"),
        CgroupSlot::Udp4Sendmsg => (14, "CGroupUDP4Sendmsg"),
        CgroupSlot::Udp4Recvmsg => (19, "CGroupUDP4Recvmsg"),
        CgroupSlot::Connect6 => (11, "CGroupInet6Connect"),
        CgroupSlot::Udp6Sendmsg => (15, "CGroupUDP6Sendmsg"),
        CgroupSlot::Udp6Recvmsg => (20, "CGroupUDP6Recvmsg"),
        CgroupSlot::SocketRelease => (34, "CgroupInetSockRelease"),
        CgroupSlot::Getpeername4 => (29, "CgroupInet4GetPeername"),
        CgroupSlot::Getpeername6 => (30, "CgroupInet6GetPeername"),
    }
}

pub(crate) fn bpf(command: i64, attr: &mut [u8; 72]) -> Result<i64, i32> {
    // SAFETY: attr is a zero-padded bpf_attr large enough for every command used here.
    let r = unsafe { libc::syscall(libc::SYS_bpf, command, attr.as_mut_ptr(), attr.len() as u32) };
    if r < 0 {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(r)
    }
}

pub(crate) fn put_u32(attr: &mut [u8], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}

/// cilium link/program.go:65 RawAttachProgram
const ERR_ATTACH_PROGRAM: &str = "attach program";
/// cilium link/program.go:104 RawDetachProgram
const ERR_DETACH_PROGRAM: &str = "can't detach program";

fn wrap(cause: &str, errno: i32) -> AttachFailure {
    AttachFailure {
        error: KernelError { errno: Some(errno), message: format!("{cause}: {}", go_errno_text(errno as i64)) },
        not_supported: false,
    }
}

/// loader.go::cgroupMultiAttachUnavailable
pub fn cgroup_multi_attach_unavailable(errno: i32) -> bool {
    matches!(errno, libc::EINVAL | libc::EPERM | libc::EOPNOTSUPP | ENOTSUPP)
}

/// The step after a refused multi attach (loader.go:199-237 without the netd replacement, TP2/TP3).
#[derive(Debug, PartialEq, Eq)]
pub enum LegacyNext {
    /// the multi refusal is final
    Fail,
    /// the hook is occupied by these program ids
    Occupied(Vec<u32>),
    /// try the unflagged attach
    Exclusive,
}

/// loader.go:199-237: what follows a refused `BPF_F_ALLOW_MULTI` attach. `query` is
/// `BPF_PROG_QUERY`'s answer (an error keeps the historical exclusive fallback).
pub fn legacy_next(multi_errno: i32, query: Result<Vec<u32>, i32>) -> LegacyNext {
    if !cgroup_multi_attach_unavailable(multi_errno) {
        return LegacyNext::Fail;
    }
    match query {
        Ok(ids) if !ids.is_empty() => LegacyNext::Occupied(ids),
        _ => LegacyNext::Exclusive,
    }
}

/// [`CgroupAttachOps`] on `cgroup` (the backend's `cgroupFile`, borrowed) with the loaded
/// programs' descriptors by slot.
pub struct ProdCgroupAttachOps {
    pub cgroup: RawFd,
    pub programs: [Option<RawFd>; CGROUP_PROGRAM_COUNT],
    links: [Option<OwnedFd>; CGROUP_PROGRAM_COUNT],
    /// `legacyCgroupAttachment.displaced`: netd's owner and the hook's flags, by slot
    displaced: [Option<(OwnedFd, u32)>; CGROUP_PROGRAM_COUNT],
}

impl ProdCgroupAttachOps {
    pub fn new(cgroup: RawFd, programs: [Option<RawFd>; CGROUP_PROGRAM_COUNT]) -> Self {
        ProdCgroupAttachOps { cgroup, programs, links: Default::default(), displaced: Default::default() }
    }

    fn program(&self, slot: CgroupSlot) -> RawFd {
        self.programs[slot_index(slot)].unwrap_or(-1)
    }

    fn prog_attach(&self, slot: CgroupSlot, flags: u32) -> Result<(), i32> {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, self.cgroup as u32);
        put_u32(&mut attr, 4, self.program(slot) as u32);
        put_u32(&mut attr, 8, slot_attach_type(slot).0);
        put_u32(&mut attr, 12, flags);
        bpf(BPF_PROG_ATTACH, &mut attr).map(drop)
    }

    fn prog_query(&self, slot: CgroupSlot) -> Result<Vec<u32>, i32> {
        query_cgroup_programs(self.cgroup, slot_attach_type(slot).0).map(|(ids, _)| ids)
    }
}

/// cilium link/query.go:64-110 `QueryPrograms` over one `BPF_PROG_QUERY` call `query(ids)`, which
/// answers `(prog_cnt, attach_flags)`: the count is read first (an empty buffer), then the ids into
/// a buffer of that size; a count that shrank between the calls truncates (TQ1).
pub fn query_programs_two_step(
    mut query: impl FnMut(&mut [u32]) -> Result<(u32, u32), i32>,
) -> Result<(Vec<u32>, u32), i32> {
    let (count, flags) = query(&mut [])?;
    if count == 0 {
        return Ok((Vec::new(), flags));
    }
    let mut ids = vec![0u32; count as usize];
    let (now, flags) = query(&mut ids)?;
    ids.truncate((now as usize).min(count as usize));
    Ok((ids, flags))
}

/// `BPF_PROG_QUERY` on `cgroup` for `attach_type`: the attached program ids and the hook's attach
/// flags (`queryCgroupProgramIDs`, `queryCgroupHookFlags`, cgroup_attachment.go:377-387, :499-509).
pub fn query_cgroup_programs(cgroup: RawFd, attach_type: u32) -> Result<(Vec<u32>, u32), i32> {
    query_programs_two_step(|ids| {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, cgroup as u32);
        put_u32(&mut attr, 4, attach_type);
        if !ids.is_empty() {
            attr[16..24].copy_from_slice(&(ids.as_mut_ptr() as u64).to_ne_bytes());
        }
        put_u32(&mut attr, 24, ids.len() as u32);
        bpf(BPF_PROG_QUERY, &mut attr)?;
        let count = u32::from_ne_bytes(attr[24..28].try_into().expect("4 bytes"));
        let flags = u32::from_ne_bytes(attr[12..16].try_into().expect("4 bytes"));
        Ok((count, flags))
    })
}

const BPF_PROG_GET_FD_BY_ID: i64 = 13;
const BPF_OBJ_GET_INFO_BY_FD: i64 = 15;

/// A program's descriptor by id (`CiliumEBPF.NewProgramFromID`).
pub fn program_fd_by_id(id: u32) -> Result<OwnedFd, i32> {
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, id);
    let fd = bpf(BPF_PROG_GET_FD_BY_ID, &mut attr)?;
    // SAFETY: the kernel returned a new descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `bpf_prog_info` of `fd` with the translated instructions read into `insns` (empty: none).
fn prog_info(fd: RawFd, insns: &mut [u8]) -> Result<[u8; 256], i32> {
    let mut info = [0u8; 256];
    // xlated_prog_len @20, xlated_prog_insns @32
    info[20..24].copy_from_slice(&(insns.len() as u32).to_ne_bytes());
    if !insns.is_empty() {
        info[32..40].copy_from_slice(&(insns.as_mut_ptr() as u64).to_ne_bytes());
    }
    let mut attr = [0u8; 72];
    put_u32(&mut attr, 0, fd as u32);
    put_u32(&mut attr, 4, info.len() as u32);
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr)?;
    Ok(info)
}

/// The kernel id of the program behind `fd` (`None` when it cannot be read).
pub fn program_id(fd: RawFd) -> Option<u32> {
    if fd < 0 {
        return None;
    }
    prog_info(fd, &mut []).ok().map(|i| u32::from_ne_bytes(i[4..8].try_into().expect("4 bytes")))
}

/// cgroup_netd.go:189-225 `readTranslatedInstructions` (limit 8): up to the limit and the total.
pub fn read_translated_instructions(fd: RawFd) -> Result<(Option<Vec<crate::cgroup_netd::RawInsn>>, usize), i32> {
    use crate::cgroup_netd::{RawInsn, MAX_PASS_THROUGH_INSTRUCTIONS};
    let mut buf = vec![0u8; MAX_PASS_THROUGH_INSTRUCTIONS * 8];
    let info = prog_info(fd, &mut buf)?;
    let total = u32::from_ne_bytes(info[20..24].try_into().expect("4 bytes")) as usize / 8;
    let pointer = u64::from_ne_bytes(info[32..40].try_into().expect("8 bytes"));
    if total == 0 || total > MAX_PASS_THROUGH_INSTRUCTIONS || pointer == 0 {
        return Ok((None, total));
    }
    Ok((Some(buf[..total * 8].chunks(8).map(RawInsn::decode).collect()), total))
}

/// loader.go:26-39 `describeCgroupProgram`.
pub fn describe_cgroup_program(id: u32) -> String {
    let name = program_fd_by_id(id)
        .ok()
        .and_then(|fd| crate::cgroup_prepare_prod::program_name(std::os::fd::AsFd::as_fd(&fd)).ok());
    crate::cgroup_netd::describe_program(id, name.as_deref())
}

/// cgroup_netd.go:271-286 `netdPinnedProgramWithID`.
pub fn netd_pinned_program_with_id(id: u32) -> bool {
    crate::cgroup_prepare_prod::netd_pinned_programs("prog_").iter().any(|fd| program_id(fd.as_raw_fd()) == Some(id))
}

impl ProdCgroupAttachOps {
    /// loader.go:205-222 with `replacePassThrough`: displace a pass-through owner or refuse.
    fn replace_pass_through(&mut self, slot: CgroupSlot, ids: &[u32]) -> Result<LegacyAttachment, AttachFailure> {
        use crate::cgroup_netd::{
            displace_decision, hook_occupied_message, owner_examined, pass_through_verdict, takeable,
        };
        let (attach, attach_name) = slot_attach_type(slot);
        let refuse = |reason: Option<&str>| {
            let owners: Vec<String> = ids.iter().map(|id| describe_cgroup_program(*id)).collect();
            AttachFailure {
                error: KernelError::other(hook_occupied_message(attach_name, &owners, reason)),
                not_supported: false,
            }
        };
        let flags = query_cgroup_programs(self.cgroup, attach).map(|(_, f)| f);
        let Some(flags) = owner_examined(ids, takeable(slot), flags) else {
            return Err(refuse(None));
        };
        let owner = match program_fd_by_id(ids[0]) {
            Ok(fd) => fd,
            Err(e) => {
                let reason = format!("open the program on this hook: get program by id: {}", go_errno_text(e as i64));
                return Err(refuse(Some(&reason)));
            }
        };
        let verdict = pass_through_verdict(read_translated_instructions(owner.as_raw_fd()));
        if let Err(reason) = displace_decision(&verdict, || netd_pinned_program_with_id(ids[0])) {
            return Err(refuse(Some(&reason)));
        }
        self.prog_attach(slot, flags).map_err(|e| wrap(ERR_ATTACH_PROGRAM, e))?;
        self.displaced[slot_index(slot)] = Some((owner, flags));
        Ok(LegacyAttachment { mode: mode::NETD_REPLACE, displaced: true })
    }
}

impl CgroupAttachOps for ProdCgroupAttachOps {
    fn link_create(&mut self, slot: CgroupSlot) -> Result<(), AttachFailure> {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, self.program(slot) as u32);
        put_u32(&mut attr, 4, self.cgroup as u32);
        put_u32(&mut attr, 8, slot_attach_type(slot).0);
        let fd = bpf(BPF_LINK_CREATE, &mut attr).map_err(|e| wrap("create link", e))?;
        // SAFETY: the kernel returned a new descriptor we own.
        self.links[slot_index(slot)] = Some(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        Ok(())
    }

    fn legacy_attach(&mut self, slot: CgroupSlot) -> Result<LegacyAttachment, AttachFailure> {
        let multi = match self.prog_attach(slot, BPF_F_ALLOW_MULTI) {
            Ok(()) => return Ok(LegacyAttachment { mode: mode::LEGACY_MULTI, displaced: false }),
            Err(e) => e,
        };
        match legacy_next(multi, self.prog_query(slot)) {
            LegacyNext::Fail => Err(wrap(ERR_ATTACH_PROGRAM, multi)),
            LegacyNext::Occupied(ids) => self.replace_pass_through(slot, &ids),
            LegacyNext::Exclusive => self
                .prog_attach(slot, 0)
                .map(|()| LegacyAttachment { mode: mode::LEGACY_EXCLUSIVE, displaced: false })
                .map_err(|e| wrap(ERR_ATTACH_PROGRAM, e)),
        }
    }

    fn close_link(&mut self, slot: CgroupSlot) -> Result<(), String> {
        let Some(link) = self.links[slot_index(slot)].take() else {
            return Ok(());
        };
        let fd = std::os::fd::IntoRawFd::into_raw_fd(link);
        // SAFETY: the descriptor was ours and is closed exactly once here.
        if unsafe { libc::close(fd) } != 0 {
            let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO);
            return Err(go_errno_text(e as i64));
        }
        Ok(())
    }

    fn restore_displaced(&mut self, slot: CgroupSlot) -> Result<(), KernelError> {
        use crate::cgroup_netd::{restore_error, restore_step, RestoreStep};
        let i = slot_index(slot);
        let Some((owner, flags)) = self.displaced[i].as_ref().map(|(fd, f)| (fd.as_raw_fd(), *f)) else {
            return Ok(());
        };
        let attach = slot_attach_type(slot).0;
        let ours = program_id(self.program(slot));
        match restore_step(query_cgroup_programs(self.cgroup, attach).map(|(ids, _)| ids), ours) {
            RestoreStep::LeaveAlone => {
                self.displaced[i] = None;
                return Ok(());
            }
            RestoreStep::DetachThenRestore => match self.raw_detach(slot) {
                Err(e) if e.errno != Some(libc::ENOENT) => return Err(e),
                _ => {}
            },
            RestoreStep::Restore => {}
        }
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, self.cgroup as u32);
        put_u32(&mut attr, 4, owner as u32);
        put_u32(&mut attr, 8, attach);
        put_u32(&mut attr, 12, flags);
        bpf(BPF_PROG_ATTACH, &mut attr).map_err(restore_error)?;
        self.displaced[i] = None;
        Ok(())
    }

    fn raw_detach(&mut self, slot: CgroupSlot) -> Result<(), KernelError> {
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, self.cgroup as u32);
        put_u32(&mut attr, 4, self.program(slot) as u32);
        put_u32(&mut attr, 8, slot_attach_type(slot).0);
        bpf(BPF_PROG_DETACH, &mut attr).map(drop).map_err(|e| wrap(ERR_DETACH_PROGRAM, e).error)
    }
}

/// The link of `slot`, while attached through `BPF_LINK_CREATE`.
impl ProdCgroupAttachOps {
    pub fn link_fd(&self, slot: CgroupSlot) -> Option<RawFd> {
        self.links[slot_index(slot)].as_ref().map(|l| l.as_raw_fd())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup_attach::{attach, detach_programs, CgroupAttachState};

    // cgroup_backend.go:48-58 against include/uapi/linux/bpf.h enum bpf_attach_type
    #[test]
    fn tp1_attach_types() {
        let v: Vec<u32> = CgroupSlot::ALL.iter().map(|s| slot_attach_type(*s).0).collect();
        assert_eq!(v, [10, 14, 19, 11, 15, 20, 34, 29, 30]);
    }

    // loader.go:199-237
    #[test]
    fn tp2_legacy_decision() {
        assert_eq!(legacy_next(libc::EBUSY, Ok(vec![])), LegacyNext::Fail);
        assert_eq!(legacy_next(libc::EINVAL, Ok(vec![7, 9])), LegacyNext::Occupied(vec![7, 9]));
        assert_eq!(legacy_next(libc::EPERM, Ok(vec![])), LegacyNext::Exclusive);
        assert_eq!(legacy_next(524, Err(libc::EINVAL)), LegacyNext::Exclusive, "unqueryable keeps the fallback");
        assert_eq!(legacy_next(libc::EOPNOTSUPP, Ok(vec![])), LegacyNext::Exclusive);
    }

    // cilium link/program.go:65 (`attach program: %w`) and :104 (`can't detach program: %w`)
    #[test]
    fn tq1_query_reads_the_count_first() {
        // cilium link/query.go:64-110
        let mut calls = Vec::new();
        let r = query_programs_two_step(|ids| {
            calls.push(ids.len());
            if ids.is_empty() {
                return Ok((3, 2));
            }
            ids[0] = 7;
            ids[1] = 8;
            Ok((2, 2))
        });
        assert_eq!(r, Ok((vec![7, 8], 2)));
        assert_eq!(calls, vec![0, 3]);
        assert_eq!(query_programs_two_step(|_| Ok((0, 0))), Ok((vec![], 0)));
        assert_eq!(query_programs_two_step(|_| Err(libc::EINVAL)), Err(libc::EINVAL));
    }

    #[test]
    fn tp5_attach_detach_error_texts() {
        let attach = wrap(ERR_ATTACH_PROGRAM, libc::EBUSY).error;
        assert_eq!(attach.errno, Some(libc::EBUSY));
        assert_eq!(attach.message, format!("attach program: {}", go_errno_text(libc::EBUSY as i64)));
        assert!(!attach.message.starts_with("can't"));
        let detach = wrap(ERR_DETACH_PROGRAM, libc::ENOENT).error;
        assert_eq!(detach.message, format!("can't detach program: {}", go_errno_text(libc::ENOENT as i64)));
    }

    fn privileged() -> bool {
        std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1")
    }

    /// `r0 = 1; exit` as BPF_PROG_TYPE_CGROUP_SOCK_ADDR for connect4.
    fn load_allow_connect4() -> OwnedFd {
        let code: [u8; 16] = [0xb7, 0, 0, 0, 1, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
        let license = b"GPL\0";
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, 18); // BPF_PROG_TYPE_CGROUP_SOCK_ADDR
        put_u32(&mut attr, 4, 2);
        attr[8..16].copy_from_slice(&(code.as_ptr() as u64).to_ne_bytes());
        attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
        put_u32(&mut attr, 68, 10); // expected_attach_type BPF_CGROUP_INET4_CONNECT
        let fd = bpf(5, &mut attr).expect("BPF_PROG_LOAD");
        unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
    }

    fn child_cgroup(name: &str) -> (String, OwnedFd) {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let root = core_ebpf_config::cgroup_mount::detect_cgroup2_root(&mountinfo).expect("cgroup2 mount");
        let path = format!("{root}/kite-cg-attach-{}-{name}", std::process::id());
        std::fs::create_dir(&path).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        (path, OwnedFd::from(file))
    }

    /// TP4 — cgroup_attachment.go:535-542, :578-617 on a real cgroup: the connect4 program goes in
    /// through BPF_LINK_CREATE and out with the link's close; the legacy multi attach and the raw
    /// detach work on the same hook.
    #[test]
    #[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2"]
    fn tp4_privileged_attach_and_detach() {
        if !privileged() {
            return;
        }
        let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
        let program = load_allow_connect4();
        let (path, cgroup) = child_cgroup("a");
        let mut programs = [None; CGROUP_PROGRAM_COUNT];
        programs[slot_index(CgroupSlot::Connect4)] = Some(program.as_raw_fd());
        let mut ops = ProdCgroupAttachOps::new(cgroup.as_raw_fd(), programs);
        let mut state = CgroupAttachState::default();
        state.programs[slot_index(CgroupSlot::Connect4)] = true;
        attach(&mut state, &mut ops).unwrap();
        assert_eq!(state.modes[0], mode::LINK_CREATE, "{:?}", state.rejections);
        assert_eq!(ops.prog_query(CgroupSlot::Connect4).unwrap().len(), 1);
        detach_programs(&mut state, &mut ops).unwrap();
        assert!(ops.prog_query(CgroupSlot::Connect4).unwrap().is_empty());

        let legacy = ops.legacy_attach(CgroupSlot::Connect4).unwrap();
        assert_eq!(legacy.mode, mode::LEGACY_MULTI);
        assert_eq!(ops.prog_query(CgroupSlot::Connect4).unwrap().len(), 1);
        ops.raw_detach(CgroupSlot::Connect4).unwrap();
        let again = ops.raw_detach(CgroupSlot::Connect4).unwrap_err();
        assert_eq!(again.errno, Some(libc::ENOENT), "{}", again.message);
        drop(cgroup);
        std::fs::remove_dir(&path).unwrap();
    }

    /// TP3 / ND1–ND6 against the kernel: a pass-through owner attached without flags (as Android 15
    /// netd does) is displaced by the legacy attach and put back by the restore; an owner that does
    /// work (`r0 = 0`) is refused with its `id=N name=…`.
    #[test]
    #[ignore = "privileged: KITE_EBPF_PRIV=1, root, cgroup v2"]
    fn tp3_privileged_netd_displace_and_restore() {
        if !privileged() {
            return;
        }
        let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
        let netd = load_allow_connect4();
        let ours = load_allow_connect4();
        let (path, cgroup) = child_cgroup("netd");
        let attach_type = slot_attach_type(CgroupSlot::Connect4).0;
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, cgroup.as_raw_fd() as u32);
        put_u32(&mut attr, 4, netd.as_raw_fd() as u32);
        put_u32(&mut attr, 8, attach_type);
        bpf(BPF_PROG_ATTACH, &mut attr).expect("exclusive owner");
        let netd_id = program_id(netd.as_raw_fd()).unwrap();
        let mut programs = [None; CGROUP_PROGRAM_COUNT];
        programs[slot_index(CgroupSlot::Connect4)] = Some(ours.as_raw_fd());
        let mut ops = ProdCgroupAttachOps::new(cgroup.as_raw_fd(), programs);
        let a = ops.legacy_attach(CgroupSlot::Connect4).expect("displace");
        assert_eq!((a.mode, a.displaced), (mode::NETD_REPLACE, true));
        assert_eq!(ops.prog_query(CgroupSlot::Connect4).unwrap(), vec![program_id(ours.as_raw_fd()).unwrap()]);
        ops.restore_displaced(CgroupSlot::Connect4).expect("restore");
        assert_eq!(ops.prog_query(CgroupSlot::Connect4).unwrap(), vec![netd_id]);
        // an owner that denies is kept
        let deny = {
            let mut attr = [0u8; 72];
            let code: [u8; 16] = [0xb7, 0, 0, 0, 0, 0, 0, 0, 0x95, 0, 0, 0, 0, 0, 0, 0];
            let license = b"GPL\0";
            put_u32(&mut attr, 0, 18);
            put_u32(&mut attr, 4, 2);
            attr[8..16].copy_from_slice(&(code.as_ptr() as u64).to_ne_bytes());
            attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
            attr[48..55].copy_from_slice(b"kt_deny");
            put_u32(&mut attr, 68, attach_type);
            let fd = bpf(5, &mut attr).expect("load deny");
            unsafe { OwnedFd::from_raw_fd(fd as RawFd) }
        };
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, cgroup.as_raw_fd() as u32);
        put_u32(&mut attr, 4, deny.as_raw_fd() as u32);
        put_u32(&mut attr, 8, attach_type);
        bpf(BPF_PROG_ATTACH, &mut attr).expect("replace with deny");
        let e = ops.legacy_attach(CgroupSlot::Connect4).unwrap_err();
        assert!(e.error.message.contains("name=kt_deny"), "{}", e.error.message);
        assert!(e.error.message.contains("does more than allow"), "{}", e.error.message);
        let mut attr = [0u8; 72];
        put_u32(&mut attr, 0, cgroup.as_raw_fd() as u32);
        put_u32(&mut attr, 4, deny.as_raw_fd() as u32);
        put_u32(&mut attr, 8, attach_type);
        bpf(BPF_PROG_DETACH, &mut attr).expect("detach deny");
        drop(cgroup);
        std::fs::remove_dir(&path).unwrap();
    }
}
