//! Raw `bpf(2)` feature probes, the way cilium/ebpf's `features` package does them.
//!
//! Ported from cilium/ebpf (the library sing-ebpf @ c897f17c110c probes with)
//! `features/map.go::{HaveMapType, createMapTypeAttr}`, `features/prog.go::{HaveProgramType,
//! HaveProgramHelper, createProgLoadAttr}` and sing-ebpf `internal/core/kernel_compat.go::
//! probeLPMTrieUpdate`. Every object is closed before returning; nothing is attached.

use core_ebpf_config::kernel_probe::{BpfHelper, BpfMapType, BpfProgramType, ProbeError, ProbeErrorKind};
use std::os::fd::{FromRawFd, OwnedFd};

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_PROG_LOAD: libc::c_long = 5;

const BPF_F_NO_PREALLOC: u32 = 1;

// uapi/linux/bpf.h
const BPF_MAP_TYPE_HASH: u32 = 1;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
const BPF_MAP_TYPE_LRU_HASH: u32 = 9;
const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
const BPF_MAP_TYPE_SOCKMAP: u32 = 15;

const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
const BPF_PROG_TYPE_CGROUP_SOCK: u32 = 9;
const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
const BPF_PROG_TYPE_SK_LOOKUP: u32 = 30;

const BPF_CGROUP_INET4_CONNECT: u32 = 10;
const BPF_SK_LOOKUP: u32 = 36;

/// The size of `union bpf_attr` passed; larger than every field used, zero-filled.
const ATTR_SIZE: usize = 128;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Go `unix.Errno.Error()` (syscall_unix.go:110-118 over zerrors_linux_arm64.go:1633-1765) for the
/// errno of a call outside bpf(2) (setrlimit, getrlimit, socket, setsockopt): ENOTSUPP (524) is
/// out of the table, so `errno 524`.
pub fn errno_text(e: i32) -> String {
    crate::go_errno::go_errno_text(e as i64)
}

/// cilium internal/sys/syscall.go:13 `ENOTSUPP = unix.Errno(524)`.
pub const ENOTSUPP: i32 = 524;

/// The text of a bpf(2) errno as cilium/ebpf reports it: every bpf(2) failure is a
/// `wrappedErrno` (internal/sys/syscall_other.go:44-46), whose `Error()` (internal/sys/syscall.go:
/// 200-205) words ENOTSUPP as `operation not supported` and any other errno as `unix.Errno`.
pub fn bpf_errno_text(e: i32) -> String {
    if e == ENOTSUPP {
        return "operation not supported".into();
    }
    errno_text(e)
}

/// cilium `Map.Update`'s error text (map.go:1072-1074 `"update: %w"` over syscalls.go:172-194
/// wrapMapError): ENOENT / EEXIST / ENOTSUPP become ErrKeyNotExist / ErrKeyExist /
/// ErrNotSupported (syscalls.go:25-27, map.go:28-29, internal/feature.go:13), E2BIG gets
/// `key too big for map: `, anything else is the wrappedErrno.
pub fn map_update_error_text(e: i32) -> String {
    let text = match e {
        libc::ENOENT => "key does not exist".into(),
        libc::EEXIST => "key already exists".into(),
        ENOTSUPP => "not supported".into(),
        libc::E2BIG => format!("key too big for map: {}", bpf_errno_text(e)),
        _ => bpf_errno_text(e),
    };
    format!("update: {text}")
}

/// cilium `NewMap`'s error text for the LPM probe map (`LPMTrie`, `BPF_F_NO_PREALLOC`, one
/// entry): map.go:383 `"creating map: %w"` over :654 handleMapCreateError, which adds the memlock
/// hint to EPERM (:678-680) and otherwise ends in :733 `"map create: %w"`. The EINVAL hints
/// (:682-695) do not apply to this spec (max entries 1, LPMTrie must have no-prealloc,
/// types.go:180-186); the no-prealloc feature check (:718-722) passes on every kernel with LPM
/// tries (推断: Linux >= 4.6), so it is not reproduced.
pub fn lpm_map_create_error_text(e: i32) -> String {
    if e == libc::EPERM {
        return format!(
            "creating map: map create: {} (MEMLOCK may be too low, consider rlimit.RemoveMemlock)",
            bpf_errno_text(e)
        );
    }
    format!("creating map: map create: {}", bpf_errno_text(e))
}

/// A raw errno as a probe error, with `context: <errno text>`.
pub fn errno_error(context: &str, e: i32) -> ProbeError {
    ProbeError::errno(e, format!("{context}: {}", errno_text(e)))
}

/// A bpf(2) errno as a probe error, with `context: <cilium wrappedErrno text>`.
pub fn bpf_errno_error(context: &str, e: i32) -> ProbeError {
    ProbeError::errno(e, format!("{context}: {}", bpf_errno_text(e)))
}

/// N-P1: an inconclusive cilium feature probe, internal/feature.go:152-155
/// `"detect support for %s: %w"` with the feature's name (map types features/map.go:259-261,
/// program types features/prog.go:200-201: the type's String()).
fn detect_support(name: &str) -> String {
    format!("detect support for {name}")
}

/// A failed BPF_PROG_LOAD of a feature probe as cilium words it: prog.go:540 / 589
/// `ErrorWithLog("load program", err, log)` = "load program: <errno>" (internal/errors.go:79;
/// the verifier log is not reproduced, 推断: the probes' failures that reach here carry none),
/// with the memlock hint on EPERM before the verifier ran (prog.go:551-556).
fn load_program_error(context: &str, e: i32, empty_log: bool) -> ProbeError {
    let hint =
        if e == libc::EPERM && empty_log { " (MEMLOCK may be too low, consider rlimit.RemoveMemlock)" } else { "" };
    ProbeError::errno(e, format!("{context}: load program: {}{hint}", bpf_errno_text(e)))
}

/// cilium internal/feature.go:37-42 `UnsupportedFeatureError.Error()`: what a FeatureTest
/// returns once its probe reported ErrNotSupported (:138-151), with the test's minimum version
/// (`Version.String()`, internal/version.go:39-44) when it has one.
fn unsupported_feature(name: &str, minimum_version: Option<&str>) -> ProbeError {
    let message = match minimum_version {
        Some(v) => format!("{name} not supported (requires >= v{v})"),
        None => format!("{name} not supported"),
    };
    ProbeError::new(ProbeErrorKind::NotSupported, message)
}

/// cilium features/map.go:98-118 haveMapTypeMatrix versions of the map types probed here.
fn map_type_minimum_version(map: BpfMapType) -> &'static str {
    match map {
        BpfMapType::Array | BpfMapType::Hash => "3.19",
        BpfMapType::PerCpuArray => "4.6",
        BpfMapType::LruHash => "4.10",
        BpfMapType::LpmTrie => "4.11",
        BpfMapType::SockMap => "4.14",
    }
}

/// cilium features/prog.go:51-69,170-171 haveProgramTypeMatrix versions of the program types
/// probed here.
fn program_type_minimum_version(program: BpfProgramType) -> &'static str {
    match program {
        BpfProgramType::SchedCls => "4.1",
        BpfProgramType::CgroupSock => "4.10",
        BpfProgramType::CgroupSockAddr => "4.17",
        BpfProgramType::SkLookup => "5.9",
    }
}

/// cilium features/prog.go:214-221 helperCache FeatureTest name: `"%s for program type %s"`
/// over `asm.BuiltinFunc.String()` (FnXxx) and `ProgramType.String()`; it has no version.
fn helper_feature_name(program: BpfProgramType, helper: BpfHelper) -> String {
    format!("Fn{helper:?} for program type {}", program.as_str())
}

fn sys_bpf(cmd: libc::c_long, attr: &mut [u8; ATTR_SIZE]) -> Result<i64, i32> {
    // SAFETY: attr is a valid, writable buffer of ATTR_SIZE bytes for the kernel to read.
    let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), ATTR_SIZE as libc::c_uint) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(r as i64)
    }
}

fn put_u32(attr: &mut [u8; ATTR_SIZE], off: usize, v: u32) {
    attr[off..off + 4].copy_from_slice(&v.to_ne_bytes());
}
fn put_u64(attr: &mut [u8; ATTR_SIZE], off: usize, v: u64) {
    attr[off..off + 8].copy_from_slice(&v.to_ne_bytes());
}

/// BPF_MAP_CREATE: (map_type, key_size, value_size, max_entries, map_flags).
pub fn map_create(map_type: u32, key: u32, value: u32, max: u32, flags: u32) -> Result<OwnedFd, i32> {
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, map_type);
    put_u32(&mut attr, 4, key);
    put_u32(&mut attr, 8, value);
    put_u32(&mut attr, 12, max);
    put_u32(&mut attr, 16, flags);
    let fd = sys_bpf(BPF_MAP_CREATE, &mut attr)?;
    // SAFETY: the kernel returned a new file descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// BPF_MAP_UPDATE_ELEM with BPF_ANY.
pub fn map_update(fd: &OwnedFd, key: &[u8], value: &[u8]) -> Result<(), i32> {
    use std::os::fd::AsRawFd;
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, fd.as_raw_fd() as u32);
    put_u64(&mut attr, 8, key.as_ptr() as u64);
    put_u64(&mut attr, 16, value.as_ptr() as u64);
    put_u64(&mut attr, 24, 0);
    sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(|_| ())
}

/// One BPF instruction.
#[derive(Clone, Copy)]
pub struct Insn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl Insn {
    /// `r0 = 0` (BPF_ALU64 | BPF_MOV | BPF_K)
    pub const MOV_R0_0: Insn = Insn { code: 0xb7, regs: 0, off: 0, imm: 0 };
    /// `exit` (BPF_JMP | BPF_EXIT)
    pub const EXIT: Insn = Insn { code: 0x95, regs: 0, off: 0, imm: 0 };
    /// `call helper` (BPF_JMP | BPF_CALL)
    pub fn call(helper: i32) -> Insn {
        Insn { code: 0x85, regs: 0, off: 0, imm: helper }
    }
    fn encode(self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.code;
        b[1] = self.regs;
        b[2..4].copy_from_slice(&self.off.to_ne_bytes());
        b[4..8].copy_from_slice(&self.imm.to_ne_bytes());
        b
    }
}

/// BPF_PROG_LOAD; on failure the errno and the verifier log (when `with_log`).
pub fn prog_load(
    prog_type: u32,
    expected_attach_type: u32,
    insns: &[Insn],
    with_log: bool,
) -> Result<OwnedFd, (i32, String)> {
    let code: Vec<u8> = insns.iter().flat_map(|i| i.encode()).collect();
    let license = b"GPL\0";
    let mut log = vec![0u8; if with_log { 4096 } else { 0 }];
    let mut attr = [0u8; ATTR_SIZE];
    put_u32(&mut attr, 0, prog_type);
    put_u32(&mut attr, 4, insns.len() as u32);
    put_u64(&mut attr, 8, code.as_ptr() as u64);
    put_u64(&mut attr, 16, license.as_ptr() as u64);
    if with_log {
        put_u32(&mut attr, 24, 1); // log_level
        put_u32(&mut attr, 28, log.len() as u32);
        put_u64(&mut attr, 32, log.as_mut_ptr() as u64);
    }
    // kern_version @40, prog_flags @44, prog_name @48..64, prog_ifindex @64
    put_u32(&mut attr, 68, expected_attach_type);
    match sys_bpf(BPF_PROG_LOAD, &mut attr) {
        // SAFETY: the kernel returned a new file descriptor we own.
        Ok(fd) => Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }),
        Err(e) => {
            let end = log.iter().position(|&b| b == 0).unwrap_or(log.len());
            Err((e, String::from_utf8_lossy(&log[..end]).into_owned()))
        }
    }
}

/// cilium features/map.go::createMapTypeAttr — (type, key, value, max, flags).
pub fn map_type_attr(map: BpfMapType) -> (u32, u32, u32, u32, u32) {
    match map {
        BpfMapType::Array => (BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0),
        BpfMapType::Hash => (BPF_MAP_TYPE_HASH, 4, 4, 1, 0),
        BpfMapType::LruHash => (BPF_MAP_TYPE_LRU_HASH, 4, 4, 1, 0),
        BpfMapType::PerCpuArray => (BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, 1, 0),
        // an LPM key is a 4-byte prefix length plus data; tries must not preallocate
        BpfMapType::LpmTrie => (BPF_MAP_TYPE_LPM_TRIE, 8, 8, 1, BPF_F_NO_PREALLOC),
        BpfMapType::SockMap => (BPF_MAP_TYPE_SOCKMAP, 4, 4, 1, 0),
    }
}

/// cilium features/prog.go: program type and the expected attach type its probe needs.
pub fn program_type_attr(program: BpfProgramType) -> (u32, u32) {
    match program {
        BpfProgramType::SchedCls => (BPF_PROG_TYPE_SCHED_CLS, 0),
        BpfProgramType::CgroupSock => (BPF_PROG_TYPE_CGROUP_SOCK, 0),
        BpfProgramType::CgroupSockAddr => (BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT),
        BpfProgramType::SkLookup => (BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP),
    }
}

/// uapi/linux/bpf.h helper ids.
pub fn helper_id(helper: BpfHelper) -> i32 {
    use BpfHelper::*;
    match helper {
        MapLookupElem => 1,
        MapUpdateElem => 2,
        MapDeleteElem => 3,
        KtimeGetNs => 5,
        SkbStoreBytes => 9,
        L3CsumReplace => 10,
        L4CsumReplace => 11,
        GetCurrentPidTgid => 14,
        GetCurrentUidGid => 15,
        Redirect => 23,
        SkbLoadBytes => 26,
        CsumDiff => 28,
        SkbChangeType => 32,
        SkbPullData => 39,
        SkbChangeHead => 43,
        GetSocketCookie => 46,
        GetSocketUid => 47,
        SkLookupUdp => 85,
        SkRelease => 86,
        SkcLookupTcp => 99,
        GetNetnsCookie => 122,
        SkAssign => 124,
        RedirectPeer => 155,
        KtimeGetCoarseNs => 160,
    }
}

/// cilium features/map.go::HaveMapType — EINVAL / E2BIG mean the type is unknown.
pub fn classify_map_create(map: BpfMapType, result: Result<(), i32>) -> Result<(), ProbeError> {
    match result {
        Ok(()) => Ok(()),
        Err(libc::EINVAL | libc::E2BIG) => Err(unsupported_feature(map.as_str(), Some(map_type_minimum_version(map)))),
        Err(e) => Err(bpf_errno_error(&detect_support(map.as_str()), e)),
    }
}

/// cilium features/prog.go::HaveProgramType — EINVAL / E2BIG mean the type is unknown.
pub fn classify_prog_type_load(program: BpfProgramType, result: Result<(), i32>) -> Result<(), ProbeError> {
    match result {
        Ok(()) => Ok(()),
        Err(libc::EINVAL | libc::E2BIG) => {
            Err(unsupported_feature(program.as_str(), Some(program_type_minimum_version(program))))
        }
        Err(e) => Err(load_program_error(&detect_support(program.as_str()), e, false)),
    }
}

/// cilium features/prog.go::HaveProgramHelper — EACCES / E2BIG mean the helper exists (the
/// probe's arguments were rejected); EINVAL with an unknown-function verifier message means it
/// does not.
pub fn classify_helper_load(
    program: BpfProgramType,
    helper: BpfHelper,
    result: Result<(), (i32, String)>,
) -> Result<(), ProbeError> {
    let what = helper_feature_name(program, helper);
    match result {
        Ok(()) => Ok(()),
        Err((libc::EACCES | libc::E2BIG, _)) => Ok(()),
        Err((libc::EINVAL, log))
            if log.contains("invalid func ")
                || log.contains("unknown func ")
                || log.contains("cannot call")
                || log.contains("cannot use helper") =>
        {
            Err(unsupported_feature(&what, None))
        }
        // cilium prog.go:233-236 FeatureCache name; LogLevel 1, so an empty log on EPERM gets the
        // memlock hint (prog.go:551-556)
        Err((e, log)) => Err(load_program_error(
            &detect_support(&what),
            e,
            log.trim_matches(['\t', '\r', '\u{b}', '\n', ' ', '\0']).is_empty(),
        )),
    }
}

pub fn have_map_type(map: BpfMapType) -> Result<(), ProbeError> {
    let (t, k, v, m, f) = map_type_attr(map);
    classify_map_create(map, map_create(t, k, v, m, f).map(drop))
}

pub fn have_program_type(program: BpfProgramType) -> Result<(), ProbeError> {
    let (t, attach) = program_type_attr(program);
    classify_prog_type_load(
        program,
        prog_load(t, attach, &[Insn::MOV_R0_0, Insn::EXIT], false).map(drop).map_err(|(e, _)| e),
    )
}

pub fn have_program_helper(program: BpfProgramType, helper: BpfHelper) -> Result<(), ProbeError> {
    helper_probe(have_program_type(program), program, helper, || {
        let (t, attach) = program_type_attr(program);
        let insns = [Insn::call(helper_id(helper)), Insn::MOV_R0_0, Insn::EXIT];
        prog_load(t, attach, &insns, true).map(drop)
    })
}

/// N-P3: cilium features/prog.go:240-247 haveProgramHelper probes the program type first and
/// returns its result when it is not available (an unknown type is the type's
/// UnsupportedFeatureError, an inconclusive one its "detect support for <Type>: ..."), before
/// loading the helper probe. That result then passes the helper's own FeatureTest
/// (internal/feature.go:138-155): ErrNotSupported (the type's UnsupportedFeatureError `Is` it,
/// :45-47) becomes the helper's UnsupportedFeatureError, anything else gets
/// `"detect support for <helper feature>: %w"`; the errno stays reachable (kind kept).
pub fn helper_probe(
    program_type: Result<(), ProbeError>,
    program: BpfProgramType,
    helper: BpfHelper,
    load: impl FnOnce() -> Result<(), (i32, String)>,
) -> Result<(), ProbeError> {
    if let Err(e) = program_type {
        let name = helper_feature_name(program, helper);
        if e.kind == ProbeErrorKind::NotSupported {
            return Err(unsupported_feature(&name, None));
        }
        return Err(ProbeError::new(e.kind, format!("{}: {}", detect_support(&name), e.message)));
    }
    classify_helper_load(program, helper, load())
}

/// kernel_compat.go::probeLPMTrieUpdate — a real one-entry LPM trie update.
pub fn probe_lpm_trie_update() -> Result<(), String> {
    let fd = map_create(BPF_MAP_TYPE_LPM_TRIE, 8, 1, 1, BPF_F_NO_PREALLOC).map_err(lpm_map_create_error_text)?;
    let mut key = [0u8; 8];
    key[..4].copy_from_slice(&32u32.to_ne_bytes());
    key[4..].copy_from_slice(&[192, 0, 2, 1]);
    map_update(&fd, &key, &[1]).map_err(map_update_error_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifications_follow_cilium() {
        assert_eq!(
            classify_map_create(BpfMapType::SockMap, Err(libc::EINVAL)).unwrap_err().kind,
            ProbeErrorKind::NotSupported
        );
        let e = classify_map_create(BpfMapType::LpmTrie, Err(libc::EPERM)).unwrap_err();
        assert_eq!(e.kind, ProbeErrorKind::Errno(libc::EPERM));
        assert_eq!(e.message, "detect support for LPMTrie: operation not permitted");
        assert_eq!(
            classify_prog_type_load(BpfProgramType::SkLookup, Err(libc::E2BIG)).unwrap_err().kind,
            ProbeErrorKind::NotSupported
        );
        assert!(classify_helper_load(
            BpfProgramType::SchedCls,
            BpfHelper::SkAssign,
            Err((libc::EACCES, "R1 type=ctx".into()))
        )
        .is_ok());
        let e = classify_helper_load(
            BpfProgramType::SchedCls,
            BpfHelper::SkAssign,
            Err((libc::EINVAL, "0: (85) call unknown#124\ninvalid func unknown#124\n".into())),
        )
        .unwrap_err();
        assert_eq!(e.kind, ProbeErrorKind::NotSupported);
        // internal/feature.go:41 / features/prog.go:216: helper tests have no version
        assert_eq!(e.message, "FnSkAssign for program type SchedCLS not supported");
        let e = classify_helper_load(
            BpfProgramType::SchedCls,
            BpfHelper::SkAssign,
            Err((libc::EINVAL, "something else".into())),
        )
        .unwrap_err();
        assert_eq!(e.kind, ProbeErrorKind::Errno(libc::EINVAL));
    }

    // N-E3: errno text per call path. cilium @862b60f0fc93 (sing-ebpf 57b271b go.mod):
    // internal/sys/syscall.go:13 ENOTSUPP, :200-205 wrappedErrno.Error(); syscalls.go:172-194
    // wrapMapError; map.go:1072-1074 "update: %w"; Go syscall_unix.go:110-118 for the rest.
    #[test]
    fn errno_text_follows_the_go_call_path() {
        // outside bpf(2): unix.Errno, 524 is out of zerrors_linux_arm64.go:1633-1765
        assert_eq!(errno_text(ENOTSUPP), "errno 524");
        assert_eq!(errno_text(libc::EPERM), "operation not permitted");
        assert_eq!(errno_text(libc::ENOMEM), "cannot allocate memory"); // musl: "Out of memory"
        assert_eq!(errno_error("setrlimit", ENOTSUPP).message, "setrlimit: errno 524");
        // bpf(2): wrappedErrno
        assert_eq!(bpf_errno_text(ENOTSUPP), "operation not supported"); // syscall.go:201-202
        assert_eq!(bpf_errno_text(libc::EOPNOTSUPP), "operation not supported"); // :204, zerrors :1726
        assert_eq!(bpf_errno_text(libc::EPERM), "operation not permitted");
        let e = classify_map_create(BpfMapType::LpmTrie, Err(ENOTSUPP)).unwrap_err();
        assert_eq!(
            (e.kind, e.message.as_str()),
            (ProbeErrorKind::Errno(524), "detect support for LPMTrie: operation not supported")
        );
        let e = classify_prog_type_load(BpfProgramType::SkLookup, Err(ENOTSUPP)).unwrap_err();
        assert_eq!(e.message, "detect support for SkLookup: load program: operation not supported");
        let e = classify_helper_load(BpfProgramType::SchedCls, BpfHelper::SkAssign, Err((ENOTSUPP, String::new())))
            .unwrap_err();
        assert_eq!(
            e.message,
            "detect support for FnSkAssign for program type SchedCLS: load program: operation not supported"
        );
        // N-P1: EPERM before the verifier (empty log) gets the memlock hint, prog.go:551-556
        let e = classify_helper_load(BpfProgramType::SchedCls, BpfHelper::SkAssign, Err((libc::EPERM, "\0".into())))
            .unwrap_err();
        assert_eq!(
            e.message,
            "detect support for FnSkAssign for program type SchedCLS: load program: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)"
        );
        let e = classify_prog_type_load(BpfProgramType::SchedCls, Err(libc::EPERM)).unwrap_err();
        assert_eq!(e.message, "detect support for SchedCLS: load program: operation not permitted"); // LogDisabled
                                                                                                     // NewMap for the LPM probe (N-P2): map.go:383, :678-680, :733
        assert_eq!(
            lpm_map_create_error_text(libc::EPERM),
            "creating map: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)"
        );
        assert_eq!(lpm_map_create_error_text(libc::EINVAL), "creating map: map create: invalid argument");
        assert_eq!(lpm_map_create_error_text(ENOTSUPP), "creating map: map create: operation not supported");
        // Map.Update: wrapMapError — ENOTSUPP syscalls.go:185-187, ENOENT :177-179, EEXIST :181-183,
        // E2BIG :189-191, anything else as is :193
        assert_eq!(map_update_error_text(ENOTSUPP), "update: not supported");
        assert_eq!(map_update_error_text(libc::ENOENT), "update: key does not exist");
        assert_eq!(map_update_error_text(libc::EEXIST), "update: key already exists");
        assert_eq!(map_update_error_text(libc::E2BIG), "update: key too big for map: argument list too long");
        assert_eq!(map_update_error_text(libc::ENOMEM), "update: cannot allocate memory");
    }

    // N-P3: features/prog.go:245-247 — the program type's result comes first.
    #[test]
    fn helper_probe_checks_the_program_type_first() {
        let (p, h) = (BpfProgramType::SkLookup, BpfHelper::SkAssign);
        let unknown = classify_prog_type_load(p, Err(libc::EINVAL));
        let mut loaded = false;
        let e = helper_probe(unknown, p, h, || {
            loaded = true;
            Ok(())
        })
        .unwrap_err();
        assert!(!loaded);
        // internal/feature.go:138-151 over :45-47: the helper's own UnsupportedFeatureError
        assert_eq!(
            (e.kind, e.message.as_str()),
            (ProbeErrorKind::NotSupported, "FnSkAssign for program type SkLookup not supported")
        );
        // internal/feature.go:155: the helper FeatureTest wraps the type's inconclusive result
        let e = helper_probe(classify_prog_type_load(p, Err(libc::EPERM)), p, h, || Ok(())).unwrap_err();
        assert_eq!(e.kind, ProbeErrorKind::Errno(libc::EPERM));
        assert_eq!(
            e.message,
            "detect support for FnSkAssign for program type SkLookup: detect support for SkLookup: load program: operation not permitted"
        );
        assert!(helper_probe(Ok(()), p, h, || Err((libc::EACCES, String::new()))).is_ok());
    }

    // N-P3: cilium internal/feature.go:37-42 + internal/version.go:39-44 with the matrices
    // features/map.go:98-139 and features/prog.go:51-171.
    #[test]
    fn unsupported_types_name_their_minimum_version() {
        for (map, want) in [
            (BpfMapType::Array, "Array not supported (requires >= v3.19)"),
            (BpfMapType::Hash, "Hash not supported (requires >= v3.19)"),
            (BpfMapType::PerCpuArray, "PerCPUArray not supported (requires >= v4.6)"),
            (BpfMapType::LruHash, "LRUHash not supported (requires >= v4.10)"),
            (BpfMapType::LpmTrie, "LPMTrie not supported (requires >= v4.11)"),
            (BpfMapType::SockMap, "SockMap not supported (requires >= v4.14)"),
        ] {
            let e = classify_map_create(map, Err(libc::EINVAL)).unwrap_err();
            assert_eq!((e.kind, e.message.as_str()), (ProbeErrorKind::NotSupported, want));
        }
        for (program, want) in [
            (BpfProgramType::SchedCls, "SchedCLS not supported (requires >= v4.1)"),
            (BpfProgramType::CgroupSock, "CGroupSock not supported (requires >= v4.10)"),
            (BpfProgramType::CgroupSockAddr, "CGroupSockAddr not supported (requires >= v4.17)"),
            (BpfProgramType::SkLookup, "SkLookup not supported (requires >= v5.9)"),
        ] {
            let e = classify_prog_type_load(program, Err(libc::E2BIG)).unwrap_err();
            assert_eq!((e.kind, e.message.as_str()), (ProbeErrorKind::NotSupported, want));
        }
    }

    #[test]
    fn instruction_encoding() {
        assert_eq!(Insn::call(124).encode(), [0x85, 0, 0, 0, 124, 0, 0, 0]);
        assert_eq!(Insn::MOV_R0_0.encode(), [0xb7, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Insn::EXIT.encode(), [0x95, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn ids_and_attrs() {
        assert_eq!(helper_id(BpfHelper::KtimeGetCoarseNs), 160);
        assert_eq!(helper_id(BpfHelper::SkcLookupTcp), 99);
        assert_eq!(map_type_attr(BpfMapType::LpmTrie), (11, 8, 8, 1, 1));
        assert_eq!(program_type_attr(BpfProgramType::CgroupSockAddr), (18, 10));
        assert_eq!(program_type_attr(BpfProgramType::SkLookup), (30, 36));
    }
}
