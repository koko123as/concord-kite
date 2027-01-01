//! S1-S8 of [`super`] (sing-ebpf @57b271b line numbers). The kernel test is `#[ignore]`d:
//! `KITE_EBPF_PRIV=1 cargo test -p core-ebpf-tc populate_sys -- --ignored --test-threads=1`.

use super::*;
use core_ebpf_config::policy::{CompiledPolicy, DualStackCidrPrefixes, TcPortKey};
use core_ebpf_maps::sys::BPF_NOEXIST as MAPS_NOEXIST;

use crate::populate::{populate_compiled_policy_maps, TC_POLICY_SCOPE};

/// S1 — tc.go:460-479: 17 distinct C names; a map the object lacks is `None`.
#[test]
fn s1_targets_by_c_name() {
    let mut names: Vec<&str> = CIDR_TARGETS.iter().map(|(_, n)| *n).collect();
    names.push(UID_TARGET);
    names.extend(PORT_TARGETS.iter().map(|(_, n)| *n));
    names.extend(MAC_TARGETS.iter().map(|(_, n)| *n));
    let mut uniq = names.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), 17);
    assert_eq!(CIDR_TARGETS[0], (TcCidrMap::LocalForce4, "tc_local_force4"));
    assert_eq!(CIDR_TARGETS[11], (TcCidrMap::ExcludeSource6, "tc_exclude_source_ipv6"));
    let mut asked = Vec::new();
    let mut maps = FdPolicyMaps::from_maps(
        |n| {
            asked.push(n.to_owned());
            None
        },
        |_| unreachable!("no map, no capacity"),
    )
    .unwrap();
    asked.sort_unstable();
    assert_eq!(asked, uniq);
    assert!(maps.uid(&[UidLpmKey { prefix_length: 32, uid: [0, 0, 3, 232] }]).is_none());
    assert!(maps.ports(TcPortMap::Shared, &[]).is_none());
    assert!(maps.cidr(TcCidrMap::SharedBypass6).is_none());
    assert!(maps.macs(TcMacMap::Exclude, &[[1; 6]]).is_none());
    // an error reading a present map is returned
    let e = FdPolicyMaps::from_maps(|n| (n == UID_TARGET).then(|| Err(TcError::kernel("dup"))), |_| Ok(0));
    assert!(e.is_err());
}

/// S2 — policy_runtime.go:41-51 / policy.go uidLPMKey: 8-byte key (host-order prefix length, uid
/// in network order), value 1.
#[test]
fn s2_uid_key_bytes() {
    let k = UidLpmKey { prefix_length: 24, uid: 10_000u32.to_be_bytes() };
    let b = k.to_ne_bytes();
    assert_eq!(&b[..4], &24u32.to_ne_bytes());
    assert_eq!(&b[4..], &10_000u32.to_be_bytes());
}

/// S3 — policy_runtime.go:22-32 with cilium map.go:1073: per-entry `update: <err>`.
#[test]
fn s3_port_error_text() {
    assert_eq!(
        format!("update: {}", cilium_map_error(Errno(libc::E2BIG))),
        "update: key too big for map: argument list too long"
    );
    let k = TcPortKey { protocol: 6, reserved: 0, port: 443 };
    let b = k.to_ne_bytes();
    assert_eq!(b[0], 6);
    assert_eq!(&b[2..], &443u16.to_ne_bytes());
}

/// S4 — abi.go:17-20: `tcMACKey` is the address then two zero bytes.
#[test]
fn s4_mac_key() {
    assert_eq!(mac_key(&[1, 2, 3, 4, 5, 6]), [1, 2, 3, 4, 5, 6, 0, 0]);
}

/// S5 — policy.go:27-35, policy_runtime.go:296-314: key by `Addr().Is4()`, 4in6 stays IPv6;
/// EEXIST / ENOENT classes.
#[test]
fn s5_cidr_key_and_classes() {
    match cidr_key(&Prefix::must("10.1.0.0/16")) {
        CidrKey::V4(k) => {
            assert_eq!(&k[..4], &16u32.to_ne_bytes());
            assert_eq!(&k[4..], &[10, 1, 0, 0]);
        }
        CidrKey::V6(_) => panic!("IPv4 prefix"),
    }
    match cidr_key(&Prefix::must("::ffff:10.0.0.0/104")) {
        CidrKey::V6(k) => assert_eq!(&k[..4], &104u32.to_ne_bytes()),
        CidrKey::V4(_) => panic!("4in6 is IPv6"),
    }
    assert_eq!(prefix_map_error(Errno(libc::EEXIST)), PrefixMapError::Exist);
    assert_eq!(prefix_map_error(Errno(libc::ENOENT)), PrefixMapError::NotExist);
    assert_eq!(prefix_map_error(Errno(libc::ENOSPC)), PrefixMapError::Other("no space left on device".into()));
    assert_eq!(MAPS_NOEXIST, BPF_NOEXIST);
}

/// S6 — map.go:309-339, cilium map.go:1434: wrapped while the batch command is tried, bare once
/// it is unsupported.
#[test]
fn s6_batch_error_text() {
    let s = CommandSupport::new();
    assert_eq!(batch_update_error(Errno(libc::ENOSPC), &s), "batch update: no space left on device");
    s.mark_unsupported();
    assert_eq!(batch_update_error(Errno(libc::ENOSPC), &s), "no space left on device");
    assert_eq!(batch_update_error(Errno(libc::EEXIST), &s), "file exists");
}

/// S7 — cilium syscalls.go:172-194.
#[test]
fn s7_cilium_error_classes() {
    assert_eq!(cilium_map_error(Errno(libc::ENOENT)), "key does not exist");
    assert_eq!(cilium_map_error(Errno(libc::EEXIST)), "key already exists");
    assert_eq!(cilium_map_error(Errno(524)), "not supported");
    assert_eq!(cilium_map_error(Errno(libc::EPERM)), "operation not permitted");
}

fn privileged() -> bool {
    if std::env::var("KITE_EBPF_PRIV").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set KITE_EBPF_PRIV=1 (needs CAP_BPF / root)");
    false
}

/// S1-S5 in the kernel: `populateCompiledPolicyMaps` over real maps of the declared shapes
/// (tc.rs: LPM tries u8 values, port hash, MAC hash), read back by key.
#[test]
#[ignore]
fn s_kernel_populate_round_trip() {
    if !privileged() {
        return;
    }
    const LPM: u32 = 11;
    const HASH: u32 = 1;
    let mut fds: std::collections::BTreeMap<&str, (u32, u32, u32, u32)> = Default::default();
    fds.insert(UID_TARGET, (LPM, 8, 1, 1));
    for (_, n) in PORT_TARGETS {
        fds.insert(n, (HASH, 4, 1, 0));
    }
    for (_, n) in MAC_TARGETS {
        fds.insert(n, (HASH, 8, 1, 0));
    }
    for (m, n) in CIDR_TARGETS {
        let v6 = format!("{m:?}").ends_with('6');
        fds.insert(n, (LPM, if v6 { 20 } else { 8 }, 1, 1));
    }
    let created: std::collections::BTreeMap<&str, MapFd> = fds
        .iter()
        .filter(|(n, _)| **n != "tc_shared_force6") // one nil target
        .map(|(n, (t, k, v, f))| (*n, MapFd::create(*t, *k, *v, 16, *f).expect("create")))
        .collect();
    let dup = |fd: &MapFd| {
        use std::os::fd::BorrowedFd;
        // SAFETY: the fd is open for the borrow.
        MapFd::from_owned(unsafe { BorrowedFd::borrow_raw(fd.raw()) }.try_clone_to_owned().unwrap())
    };
    let mut maps = FdPolicyMaps::from_maps(|n| created.get(n).map(|fd| Ok(dup(fd))), |_| Ok(16)).unwrap();
    let mut policy = CompiledPolicy::default();
    policy.uid_entries = vec![UidLpmKey { prefix_length: 32, uid: 10_123u32.to_be_bytes() }];
    policy.local_bypass_port_entries =
        vec![CompiledPortDecision { key: TcPortKey { protocol: 17, reserved: 0, port: 53 }, action: 2 }];
    policy.local_force.ipv4 = vec![Prefix::must("10.0.0.0/8")];
    policy.shared_force.ipv6 = vec![Prefix::must("fd00::/8")]; // nil target: skipped
    policy.exclude_source.ipv6 = vec![Prefix::must("fe80::/10")];
    policy.include_source_mac = vec![[2, 0, 0, 0, 0, 1]];
    populate_compiled_policy_maps(&mut maps, TC_POLICY_SCOPE, &policy, &|_, _| Ok(())).unwrap();
    let mut v = 0u8;
    created[UID_TARGET].lookup(&policy.uid_entries[0].to_ne_bytes(), &mut v).unwrap();
    assert_eq!(v, 1);
    created["tc_local_bypass_port"].lookup(&policy.local_bypass_port_entries[0].key.to_ne_bytes(), &mut v).unwrap();
    assert_eq!(v, 2);
    let CidrKey::V4(k4) = cidr_key(&policy.local_force.ipv4[0]) else { panic!() };
    created["tc_local_force4"].lookup(&k4, &mut v).unwrap();
    let CidrKey::V6(k6) = cidr_key(&policy.exclude_source.ipv6[0]) else { panic!() };
    created["tc_exclude_source_ipv6"].lookup(&k6, &mut v).unwrap();
    created["tc_include_source_mac"].lookup(&mac_key(&policy.include_source_mac[0]), &mut v).unwrap();
    assert_eq!(v, 1);
    // S3 in the kernel: a port write into a full map reports cilium's wording
    let full = MapFd::create(HASH, 4, 1, 1, 0).unwrap();
    let mut one =
        FdPolicyMaps::from_maps(|n| (n == "tc_shared_bypass_port").then(|| Ok(dup(&full))), |_| Ok(1)).unwrap();
    let two: Vec<CompiledPortDecision> = (1..=2)
        .map(|p| CompiledPortDecision { key: TcPortKey { protocol: 6, reserved: 0, port: p }, action: 1 })
        .collect();
    assert_eq!(
        one.ports(TcPortMap::Shared, &two),
        Some(Err("update: key too big for map: argument list too long".into()))
    );
}

/// S8 — policy_runtime.go:254, :272: the keys are the first prefix's family; cilium map.go:1434,
/// :1482: a batch error is wrapped by its command while the command is tried and bare once it is
/// unsupported; EEXIST / ENOENT keep their classes through the wrapping (`errors.Is`).
#[test]
fn s8_cidr_batch_keys_and_errors() {
    let CidrKeys::V4(k) =
        cidr_keys(&[Prefix::must("10.0.0.0/8"), Prefix::must("fd00::/8"), Prefix::must("192.0.2.0/24")])
    else {
        panic!("first prefix is IPv4")
    };
    assert_eq!(k.len(), 2);
    assert_eq!(&k[1][4..], &[192, 0, 2, 0]);
    assert!(matches!(cidr_keys(&[Prefix::must("fd00::/8")]), CidrKeys::V6(k) if k.len() == 1));
    let s = CommandSupport::new();
    assert_eq!(batch_delete_error(Errno(libc::EPERM), &s), "batch delete: operation not permitted");
    assert_eq!(
        batch_prefix_error(Errno(libc::ENOSPC), |e| batch_update_error(e, &s)),
        PrefixMapError::Other("batch update: no space left on device".into())
    );
    assert_eq!(batch_prefix_error(Errno(libc::EEXIST), |_| unreachable!()), PrefixMapError::Exist);
    assert_eq!(batch_prefix_error(Errno(libc::ENOENT), |_| unreachable!()), PrefixMapError::NotExist);
    s.mark_unsupported();
    assert_eq!(batch_delete_error(Errno(libc::EPERM), &s), "operation not permitted");
}

/// S8 in the kernel (c3 r28): a CIDR policy replace over real LPM tries goes through the batch
/// commands, which answer (policy_runtime.go:259-283, map.go:316-329 / :371-384): afterwards the
/// process-wide supports are no longer unknown and the `policy_cidr_*_batch` selections read
/// `batch` or `per_key`, verified (selection.go:129-130, :174-184).
#[test]
#[ignore]
fn s8_kernel_cidr_batch_supports_answer() {
    use crate::selection_registry::{append_policy_selections_with, PolicyBatchModes};
    use core_ebpf_config::ruleset::replace_dual_stack_cidr_policy;
    use core_ebpf_selfbypass::selection::BackendSelections;
    if !privileged() {
        return;
    }
    let _ = core_ebpf_selfbypass::bpf_permission::raise_memlock_limit();
    const LPM: u32 = 11;
    let mut m4 = FdPrefixSet { fd: MapFd::create(LPM, 8, 1, 16, 1).expect("v4 trie"), max_entries: 16 };
    let mut m6 = FdPrefixSet { fd: MapFd::create(LPM, 20, 1, 16, 1).expect("v6 trie"), max_entries: 16 };
    let first = DualStackCidrPrefixes {
        ipv4: vec![Prefix::must("10.0.0.0/8"), Prefix::must("192.0.2.0/24"), Prefix::must("198.51.100.0/24")],
        ipv6: vec![Prefix::must("fd00::/8")],
    };
    assert!(replace_dual_stack_cidr_policy(
        &mut m4,
        &mut m6,
        &DualStackCidrPrefixes::default(),
        &first,
        "TC ",
        "bypass CIDR"
    )
    .unwrap());
    let next = DualStackCidrPrefixes { ipv4: vec![Prefix::must("10.0.0.0/8")], ipv6: vec![] };
    assert!(replace_dual_stack_cidr_policy(&mut m4, &mut m6, &first, &next, "TC ", "bypass CIDR").unwrap());
    let mut v = 0u8;
    let CidrKey::V4(k) = cidr_key(&next.ipv4[0]) else { panic!() };
    m4.fd.lookup(&k, &mut v).unwrap();
    assert_eq!(v, 1);
    for gone in &first.ipv4[1..] {
        let CidrKey::V4(k) = cidr_key(gone) else { panic!() };
        assert_eq!(m4.fd.lookup(&k, &mut v), Err(Errno(libc::ENOENT)), "{gone}");
    }
    let CidrKey::V6(k) = cidr_key(&first.ipv6[0]) else { panic!() };
    assert_eq!(m6.fd.lookup(&k, &mut v), Err(Errno(libc::ENOENT)));
    let modes = PolicyBatchModes::current();
    assert_ne!(modes.cidr_update, SupportMode::Unknown);
    assert_ne!(modes.cidr_delete, SupportMode::Unknown);
    eprintln!("CIDR batch update {:?}, delete {:?}", modes.cidr_update, modes.cidr_delete);
    let mut states = BackendSelections::new();
    append_policy_selections_with(&mut states, modes);
    for name in ["policy_cidr_update_batch", "policy_cidr_delete_batch"] {
        let s = &states[name];
        assert!(s.verified && ["batch", "per_key"].contains(&s.selected.as_str()), "{name}: {s:?}");
    }
}
