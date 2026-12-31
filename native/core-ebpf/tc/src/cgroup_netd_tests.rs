//! A3 ND1–ND6 (cgroup_netd.rs). Upstream lines are sing-ebpf 57b271b `internal/core/`.

use super::*;

fn i(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> RawInsn {
    RawInsn { code, dst, src, off, imm }
}
const MOV64_K: u8 = 0xb7;
const MOV32_K: u8 = 0xb4;
const MOV64_X: u8 = 0xbf;
const EXIT: u8 = 0x95;

/// ND1: cgroup_netd.go:227-259 `instructionsAlwaysAllow`.
#[test]
fn nd1_always_allow() {
    assert!(instructions_always_allow(&[i(MOV64_K, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0)]));
    // 32-bit move plus the verifier's zero-extension (mov32 r0, r0)
    assert!(instructions_always_allow(&[i(MOV32_K, 0, 0, 0, 1), i(0xbc, 0, 0, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    // through another register
    assert!(instructions_always_allow(&[i(MOV64_K, 2, 0, 0, 1), i(MOV64_X, 0, 2, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    // r0 = 0, unknown r0 (from r1, the context), a call, a branch, a store, missing exit, exit not last
    assert!(!instructions_always_allow(&[i(MOV64_K, 0, 0, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(MOV64_X, 0, 1, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(0x85, 0, 0, 0, 14), i(MOV64_K, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(MOV64_K, 0, 0, 0, 1), i(0x05, 0, 0, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(0x63, 10, 0, -4, 0), i(MOV64_K, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(MOV64_K, 0, 0, 0, 1)]));
    assert!(!instructions_always_allow(&[i(MOV64_K, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0), i(EXIT, 0, 0, 0, 0)]));
    // an add is not a move; a nonzero offset on a move is not a plain move
    assert!(!instructions_always_allow(&[i(0x07, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0)]));
    assert!(!instructions_always_allow(&[i(MOV64_K, 0, 0, 8, 1), i(EXIT, 0, 0, 0, 0)]));
    // 32-bit move of -1 zero-extends; 64-bit keeps the sign: neither is 1
    assert!(!instructions_always_allow(&[i(MOV32_K, 0, 0, 0, -1), i(EXIT, 0, 0, 0, 0)]));
    assert_eq!(RawInsn::decode(&[0xbf, 0x21, 0, 0, 7, 0, 0, 0]), i(0xbf, 1, 2, 0, 7));
}

/// ND2: cgroup_netd.go:156-179 `inspectPassThrough`.
#[test]
fn nd2_verdict() {
    let allow = vec![i(MOV64_K, 0, 0, 0, 1), i(EXIT, 0, 0, 0, 0)];
    assert_eq!(pass_through_verdict(Err(libc::EPERM)), PassThroughVerdict::default());
    assert_eq!(pass_through_verdict(Ok((None, 0))), PassThroughVerdict::default());
    let v = pass_through_verdict(Ok((None, 9)));
    assert_eq!((v.known, v.pass_through, v.detail.as_str()), (true, false, "9 translated instructions"));
    assert_eq!(pass_through_verdict(Ok((None, 2))), PassThroughVerdict::default());
    let v = pass_through_verdict(Ok((Some(allow), 2)));
    assert!(v.known && v.pass_through);
    let v = pass_through_verdict(Ok((Some(vec![i(MOV64_K, 0, 0, 0, 0), i(EXIT, 0, 0, 0, 0)]), 2)));
    assert!(v.known && !v.pass_through);
    assert!(v.detail.starts_with("instructions [code=0xb7 dst=r0"), "{}", v.detail);
}

/// ND3: cgroup_netd.go:110-126.
#[test]
fn nd3_which_owners_are_examined() {
    assert_eq!(owner_examined(&[33], true, Ok(0)), Some(0));
    assert_eq!(owner_examined(&[33], true, Ok(1)), Some(1), "ALLOW_OVERRIDE is single-program");
    assert_eq!(owner_examined(&[33], true, Ok(2)), None, "multi");
    assert_eq!(owner_examined(&[33], true, Err(libc::EINVAL)), None);
    assert_eq!(owner_examined(&[33, 34], true, Ok(0)), None);
    assert_eq!(owner_examined(&[33], false, Ok(0)), None);
    assert!(takeable(CgroupSlot::Connect4) && !takeable(CgroupSlot::SocketRelease));
}

/// ND4: cgroup_netd.go:128-149 `findDisplaceableOwner`.
#[test]
fn nd4_displace_decision() {
    let pass = PassThroughVerdict { pass_through: true, known: true, detail: String::new() };
    assert_eq!(displace_decision(&pass, || panic!("no pin lookup for a known pass-through")), Ok(()));
    let work = PassThroughVerdict { known: true, detail: "9 translated instructions".into(), ..Default::default() };
    assert_eq!(
        displace_decision(&work, || true),
        Err("the program on this hook does more than allow, so it is kept (9 translated instructions)".into())
    );
    let unknown = PassThroughVerdict::default();
    assert_eq!(displace_decision(&unknown, || true), Ok(()));
    assert_eq!(displace_decision(&unknown, || false), Err(ERR_OWNER_UNVERIFIABLE.into()));
}

/// ND5: loader.go:26-83.
#[test]
fn nd5_occupied_message() {
    assert_eq!(describe_program(33, Some("connect4_inet4_connect_4_19_v")), "id=33 name=connect4_inet4_connect_4_19_v");
    assert_eq!(describe_program(33, Some("")), "id=33");
    assert_eq!(describe_program(33, None), "id=33");
    let owners = vec!["id=33 name=x".to_owned(), "id=34".to_owned()];
    assert_eq!(
        hook_occupied_message("CGroupInet4Connect", &owners, None),
        "refusing to replace existing cgroup program owner on CGroupInet4Connect (id=33 name=x, id=34)"
    );
    assert_eq!(
        hook_occupied_message("CGroupInet4Connect", &owners[..1], Some(ERR_OWNER_HAS_EFFECT)),
        "refusing to replace existing cgroup program owner on CGroupInet4Connect (id=33 name=x): the program on \
         this hook does more than allow, so it is kept"
    );
}

/// ND6: cgroup_netd.go:350-394 `restoreDisplacedCgroupOwner`.
#[test]
fn nd6_restore_steps() {
    assert_eq!(restore_step(Err(libc::EINVAL), Some(7)), RestoreStep::DetachThenRestore);
    assert_eq!(restore_step(Ok(vec![]), Some(7)), RestoreStep::Restore);
    assert_eq!(restore_step(Ok(vec![7]), Some(7)), RestoreStep::Restore);
    assert_eq!(restore_step(Ok(vec![7]), None), RestoreStep::Restore, "unreadable id counts as ours");
    assert_eq!(restore_step(Ok(vec![9]), Some(7)), RestoreStep::LeaveAlone, "netd re-attached its own");
    assert_eq!(restore_step(Ok(vec![7, 9]), Some(7)), RestoreStep::LeaveAlone);
    let e = restore_error(libc::EPERM);
    assert_eq!(e.message, "restore displaced cgroup program: attach program: operation not permitted");
    assert_eq!(e.errno, Some(libc::EPERM));
}
