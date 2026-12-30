//! Behaviour inventory of the batch scratch against reF1nd/sing-box @ 8fcc403
//! `protocol/ebpf/udp_batch_scratch.go` (docs/port-review-udp-nat-2.md, items BS*). Upstream
//! `udp_batch_scratch_test.go` has only benchmarks (not ported: no behaviour to assert).

use super::*;

fn a(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

// BS1 — udp_batch_scratch.go:13, 54-68: a listener batch keeps slice storage up to 256 slots and
// drops storage past it, per slice.
#[test]
fn bs1_listener_retain_limit_is_256_per_slice() {
    let pool = ScratchPool::<UdpListenerBatch<u8>>::default();
    let mut b = pool.acquire();
    b.ipv4.buffers.reserve_exact(256);
    b.ipv4.packet_infos.reserve_exact(257);
    b.ipv4.destinations.reserve_exact(256);
    pool.release(b);
    let b = pool.acquire();
    assert!(b.ipv4.buffers.capacity() >= 256 && b.ipv4.destinations.capacity() >= 256);
    assert_eq!(b.ipv4.packet_infos.capacity(), 0);
}

// BS2 — listener.go:369-372 (the caller): a source with Is6 (an IPv4-mapped one too) goes to
// the IPv6 group, every other source to the IPv4 group.
#[test]
fn bs2_family_split_follows_is6() {
    let mut b = UdpListenerBatch::<u8>::default();
    b.group(&a("1.2.3.4:1")).buffers.push(1);
    b.group(&a("[::ffff:1.2.3.4]:1")).buffers.push(2);
    b.group(&a("[::1.2.3.4]:1")).buffers.push(3);
    assert_eq!((b.ipv4.buffers.clone(), b.ipv6.buffers.clone()), (vec![1], vec![2, 3]));
}

// BS3 — udp_batch_scratch.go:73-105: metadata is sized to the batch with empty slots; release
// clears every slot and drops storage past 256.
#[test]
fn bs3_metadata_sized_cleared_and_trimmed() {
    let pool = ScratchPool::<UdpBatchMetadata>::default();
    let mut m = pool.acquire();
    m.sized(300);
    m.packet_infos[299] = vec![1];
    pool.release(m);
    let mut m = pool.acquire();
    assert_eq!((m.packet_infos.capacity(), m.sources.capacity()), (0, 0));
    m.sized(4);
    m.sources[3] = Some("10.0.0.1".parse().unwrap());
    pool.release(m);
    let mut m = pool.acquire();
    m.sized(4);
    assert!(m.sources.iter().all(Option::is_none) && m.packet_infos.iter().all(Vec::is_empty));
}

// BS4 — udp_batch_scratch.go:128-142: groups by source in first-seen order; a new source reuses
// the next retained group slot.
#[test]
fn bs4_groups_first_seen_and_slot_reuse() {
    let pool = ScratchPool::<UdpPacketGroups<u8>>::default();
    let mut g = pool.acquire();
    assert!(g.group(a("10.0.0.2:1")).1);
    assert!(g.group(a("10.0.0.1:1")).1);
    assert!(!g.group(a("10.0.0.2:1")).1);
    g.push(a("10.0.0.1:1"), 7, a("192.0.2.1:9"));
    let order: Vec<_> = g.groups().iter().map(|x| x.source.unwrap()).collect();
    assert_eq!(order, vec![a("10.0.0.2:1"), a("10.0.0.1:1")]);
    g.groups[1].buffers.reserve(10);
    pool.release(g);
    let mut g = pool.acquire();
    g.group(a("10.0.0.9:1"));
    g.group(a("10.0.0.8:1"));
    assert!(g.groups()[1].buffers.capacity() >= 10, "slot storage is reused (:133-134)");
    assert!(g.groups()[1].buffers.is_empty());
}

// BS5 — udp_batch_scratch.go:148-152: the index map is replaced when it held more than 256
// sources, cleared otherwise.
#[test]
fn bs5_index_map_reset() {
    let mut g = UdpPacketGroups::<u8>::default();
    for i in 0..256u16 {
        g.group(SocketAddr::new("10.0.0.1".parse().unwrap(), i));
    }
    g.reset();
    assert!(g.indices.is_empty() && g.indices.capacity() >= 256);
    for i in 0..257u16 {
        g.group(SocketAddr::new("10.0.0.1".parse().unwrap(), i));
    }
    g.reset();
    assert_eq!(g.indices.capacity(), 0);
}

// BS6 — udp_batch_scratch.go:153-173: every group is cleared (source zeroed, slots trimmed past
// 256) and the group slice itself is dropped past 256.
#[test]
fn bs6_groups_cleared_and_trimmed() {
    let mut g = UdpPacketGroups::<u8>::default();
    g.push(a("10.0.0.1:1"), 1, a("192.0.2.1:9"));
    g.groups[0].destinations.reserve_exact(300);
    g.reset();
    assert!(g.groups[0].source.is_none() && g.groups[0].destinations.capacity() == 0);
    for i in 0..300u16 {
        g.group(SocketAddr::new("10.0.0.1".parse().unwrap(), i));
    }
    g.reset();
    assert!(g.groups.is_empty() && g.groups.capacity() == 0);
}
