//! Reusable scratch for UDP batches: sing-box `protocol/ebpf/udp_batch_scratch.go`.
//!
//! Writers and listeners run concurrently, so Go keeps the parallel slices of a batch in
//! `sync.Pool`s instead of writer-owned state. Here [`ScratchPool`] is that pool (a bounded free
//! list); every scratch type clears its slots on release and drops any backing storage that grew
//! past [`UDP_BATCH_SCRATCH_RETAIN_LIMIT`] slots, so one burst does not pin memory.
//!
//! - [`UdpListenerBatch`] (`udpListenerBatchScratch`): a listener batch split by family;
//! - [`UdpBatchMetadata`] (`udpBatchMetadataScratch`): packet-info control data and sources of
//!   a reply batch;
//! - [`UdpPacketGroups`] (`udpPacketGroupScratch`): datagrams grouped by an address in
//!   first-seen order (the reply path groups by the address replies leave from), so each group
//!   is one batch.
//!
//! Upstream has only benchmarks for these (`udp_batch_scratch_test.go`); the tests here check
//! the reuse and retain-limit behaviour the benchmarks rely on.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

/// `udpBatchScratchRetainLimit`
pub const UDP_BATCH_SCRATCH_RETAIN_LIMIT: usize = 256;

/// How many released scratch values a pool keeps (Go's `sync.Pool` is unbounded but drops its
/// contents at GC; a small bound plays that part).
pub const SCRATCH_POOL_KEEP: usize = 64;

/// Clears `v` and keeps its storage only within the retain limit.
fn reset_vec<T>(v: &mut Vec<T>) {
    if v.capacity() > UDP_BATCH_SCRATCH_RETAIN_LIMIT {
        *v = Vec::new();
    } else {
        v.clear();
    }
}

/// Scratch a pool can hand out again once [`reset`](Scratch::reset).
pub trait Scratch: Default + Send {
    fn reset(&mut self);
}

/// `sync.Pool` of scratch values.
pub struct ScratchPool<T> {
    free: Mutex<Vec<T>>,
}

impl<T: Scratch> Default for ScratchPool<T> {
    fn default() -> Self {
        ScratchPool { free: Mutex::new(Vec::new()) }
    }
}

impl<T: Scratch> ScratchPool<T> {
    pub fn acquire(&self) -> T {
        self.free.lock().unwrap_or_else(|e| e.into_inner()).pop().unwrap_or_default()
    }

    /// `release*`: resets `t` and keeps it for the next acquire.
    pub fn release(&self, mut t: T) {
        t.reset();
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        if free.len() < SCRATCH_POOL_KEEP {
            free.push(t);
        }
    }
}

/// `udpListenerBatchGroup`
#[derive(Debug)]
pub struct UdpListenerBatchGroup<B> {
    pub buffers: Vec<B>,
    pub packet_infos: Vec<Vec<u8>>,
    pub destinations: Vec<SocketAddr>,
}

impl<B> Default for UdpListenerBatchGroup<B> {
    fn default() -> Self {
        UdpListenerBatchGroup { buffers: Vec::new(), packet_infos: Vec::new(), destinations: Vec::new() }
    }
}

impl<B> UdpListenerBatchGroup<B> {
    fn reset(&mut self) {
        reset_vec(&mut self.buffers);
        reset_vec(&mut self.packet_infos);
        reset_vec(&mut self.destinations);
    }
}

/// `udpListenerBatchScratch`
#[derive(Debug)]
pub struct UdpListenerBatch<B> {
    pub ipv4: UdpListenerBatchGroup<B>,
    pub ipv6: UdpListenerBatchGroup<B>,
}

impl<B> Default for UdpListenerBatch<B> {
    fn default() -> Self {
        UdpListenerBatch { ipv4: UdpListenerBatchGroup::default(), ipv6: UdpListenerBatchGroup::default() }
    }
}

impl<B> UdpListenerBatch<B> {
    /// The group of an address's family (`netip.Addr.Is4`: an IPv4-mapped IPv6 address is IPv6).
    pub fn group(&mut self, destination: &SocketAddr) -> &mut UdpListenerBatchGroup<B> {
        match destination.ip() {
            IpAddr::V4(_) => &mut self.ipv4,
            IpAddr::V6(_) => &mut self.ipv6,
        }
    }
}

impl<B: Send> Scratch for UdpListenerBatch<B> {
    /// `releaseUDPListenerBatch`
    fn reset(&mut self) {
        self.ipv4.reset();
        self.ipv6.reset();
    }
}

/// `udpBatchMetadataScratch`
#[derive(Debug, Default)]
pub struct UdpBatchMetadata {
    pub packet_infos: Vec<Vec<u8>>,
    pub sources: Vec<Option<IpAddr>>,
}

impl UdpBatchMetadata {
    /// `acquireUDPBatchMetadata(length)`: both slices sized to `length`, empty slots.
    pub fn sized(&mut self, length: usize) {
        self.packet_infos.clear();
        self.packet_infos.resize_with(length, Vec::new);
        self.sources.clear();
        self.sources.resize(length, None);
    }
}

impl Scratch for UdpBatchMetadata {
    /// `releaseUDPBatchMetadata`
    fn reset(&mut self) {
        reset_vec(&mut self.packet_infos);
        reset_vec(&mut self.sources);
    }
}

/// `udpPacketGroup`
#[derive(Debug)]
pub struct UdpPacketGroup<B> {
    pub source: Option<SocketAddr>,
    pub buffers: Vec<B>,
    pub destinations: Vec<SocketAddr>,
}

impl<B> Default for UdpPacketGroup<B> {
    fn default() -> Self {
        UdpPacketGroup { source: None, buffers: Vec::new(), destinations: Vec::new() }
    }
}

/// `udpPacketGroupScratch`: groups by source; a released group keeps its (bounded) storage for
/// reuse.
#[derive(Debug)]
pub struct UdpPacketGroups<B> {
    indices: HashMap<SocketAddr, usize>,
    groups: Vec<UdpPacketGroup<B>>,
    /// live groups (`len(groups)`; slots past it are retained storage)
    len: usize,
}

impl<B> Default for UdpPacketGroups<B> {
    fn default() -> Self {
        UdpPacketGroups { indices: HashMap::new(), groups: Vec::new(), len: 0 }
    }
}

impl<B> UdpPacketGroups<B> {
    /// `group`: the group of `source` and whether it was just created.
    pub fn group(&mut self, source: SocketAddr) -> (&mut UdpPacketGroup<B>, bool) {
        if let Some(&i) = self.indices.get(&source) {
            return (&mut self.groups[i], false);
        }
        let i = self.len;
        if i == self.groups.len() {
            self.groups.push(UdpPacketGroup::default());
        }
        self.len += 1;
        self.indices.insert(source, i);
        let g = &mut self.groups[i];
        g.source = Some(source);
        (g, true)
    }

    /// Adds one datagram to its source's group.
    pub fn push(&mut self, source: SocketAddr, buffer: B, destination: SocketAddr) {
        let (g, _) = self.group(source);
        g.buffers.push(buffer);
        g.destinations.push(destination);
    }

    /// The live groups in first-seen order.
    pub fn groups(&self) -> &[UdpPacketGroup<B>] {
        &self.groups[..self.len]
    }

    /// Moves the live groups out (source, buffers, destinations), leaving their storage.
    pub fn drain(&mut self) -> Vec<(SocketAddr, Vec<B>, Vec<SocketAddr>)> {
        let out = self.groups[..self.len]
            .iter_mut()
            .filter_map(|g| Some((g.source?, std::mem::take(&mut g.buffers), std::mem::take(&mut g.destinations))))
            .collect();
        self.reset_groups();
        out
    }

    fn reset_groups(&mut self) {
        if self.indices.len() > UDP_BATCH_SCRATCH_RETAIN_LIMIT {
            self.indices = HashMap::new();
        } else {
            self.indices.clear();
        }
        for g in &mut self.groups {
            g.source = None;
            reset_vec(&mut g.buffers);
            reset_vec(&mut g.destinations);
        }
        if self.groups.capacity() > UDP_BATCH_SCRATCH_RETAIN_LIMIT {
            self.groups = Vec::new();
        }
        self.len = 0;
    }
}

impl<B: Send> Scratch for UdpPacketGroups<B> {
    /// `releaseUDPPacketGroups`
    fn reset(&mut self) {
        self.reset_groups();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    // udp_batch_scratch_test.go: grouping keeps first-seen order and per-group datagram order;
    // release clears every slot and drops storage past the retain limit.
    #[test]
    fn packet_groups_keep_order_and_reuse_storage() {
        let pool = ScratchPool::<UdpPacketGroups<u32>>::default();
        let mut g = pool.acquire();
        g.push(a("10.0.0.2:1000"), 1, a("1.1.1.1:53"));
        g.push(a("10.0.0.3:1000"), 2, a("8.8.8.8:53"));
        g.push(a("10.0.0.2:1000"), 3, a("9.9.9.9:53"));
        let (_, created) = g.group(a("10.0.0.2:1000"));
        assert!(!created);
        let groups = g.groups();
        assert_eq!(groups.len(), 2);
        assert_eq!((groups[0].source, &groups[0].buffers[..]), (Some(a("10.0.0.2:1000")), &[1, 3][..]));
        assert_eq!(groups[0].destinations, vec![a("1.1.1.1:53"), a("9.9.9.9:53")]);
        assert_eq!(groups[1].buffers, vec![2]);
        pool.release(g);
        let mut g = pool.acquire();
        assert!(g.groups().is_empty() && g.indices.is_empty());
        assert_eq!(g.groups.len(), 2, "group storage retained");
        assert!(g.groups.iter().all(|x| x.source.is_none() && x.buffers.is_empty()));
        // an oversized burst is not retained
        for i in 0..300u32 {
            g.push(SocketAddr::new("10.0.0.2".parse().unwrap(), 1000 + i as u16), i, a("1.1.1.1:53"));
        }
        let drained = g.drain();
        assert_eq!(drained.len(), 300);
        assert_eq!(drained[299], (a("10.0.0.2:1299"), vec![299], vec![a("1.1.1.1:53")]));
        assert!(g.groups.is_empty() && g.indices.capacity() == 0);
        pool.release(g);
    }

    #[test]
    fn listener_batch_splits_families_and_trims() {
        let pool = ScratchPool::<UdpListenerBatch<Vec<u8>>>::default();
        let mut b = pool.acquire();
        b.group(&a("1.1.1.1:53")).buffers.push(vec![1]);
        b.group(&a("[::ffff:1.1.1.1]:53")).buffers.push(vec![2]);
        b.group(&a("[2001:db8::1]:53")).buffers.push(vec![3]);
        assert_eq!((b.ipv4.buffers.len(), b.ipv6.buffers.len()), (1, 2));
        b.ipv6.destinations.reserve(UDP_BATCH_SCRATCH_RETAIN_LIMIT + 1);
        pool.release(b);
        let b = pool.acquire();
        assert!(b.ipv4.buffers.is_empty() && b.ipv4.buffers.capacity() > 0);
        assert_eq!(b.ipv6.destinations.capacity(), 0);
    }

    #[test]
    fn metadata_is_sized_and_cleared() {
        let pool = ScratchPool::<UdpBatchMetadata>::default();
        let mut m = pool.acquire();
        m.sized(3);
        m.packet_infos[1] = vec![1, 2];
        m.sources[2] = Some("10.0.0.1".parse().unwrap());
        assert_eq!((m.packet_infos.len(), m.sources.len()), (3, 3));
        pool.release(m);
        let mut m = pool.acquire();
        assert!(m.packet_infos.is_empty() && m.sources.is_empty());
        m.sized(2);
        assert!(m.packet_infos.iter().all(Vec::is_empty) && m.sources.iter().all(Option::is_none));
    }
}

#[cfg(test)]
#[path = "batch_scratch_parity_tests.rs"]
mod parity;
