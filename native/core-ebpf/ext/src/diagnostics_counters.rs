//! The counter sources of the diagnostics snapshot other than `cgroup`: sing-box 8fcc403
//! protocol/ebpf/diagnostics_snapshot.go:379-446 (`shared_rewrite`, `fakeip_icmp`, `tc`,
//! `process`), each recorded with `recordCounterSample` (:491-507, the listener's
//! [`CounterSampleRecorder`]) like the `cgroup` source (diagnostics_snapshot.rs CS1–CS3).
//!
//! The listener reads its running owners into a [`CounterReads`] (I/O, [`read_shared_rewrite`],
//! [`read_fakeip_icmp`], [`read_tc`], [`read_process`]); [`apply_counter_reads`] turns it into
//! the snapshot's counters and samples (pure). Behaviour list (each has a test below):
//! - CR1 `shared_rewrite` (:379-407): with a running shared packet-rewrite backend, token
//!   reservation failures, rewrite failures, ingress and egress fragment passes are read in that
//!   order; a counter is set only when its read succeeded, the failed reads' errors are joined one
//!   per line and make the sample unavailable. Without a backend there is no sample.
//! - CR2 `fakeip_icmp` (:408-418, `addFakeIPICMPCounters` :595-610): recorded only when the TC
//!   backend or the shared backend has ICMP echo-reply enabled; each enabled source's replies,
//!   pass-throughs and rewrite-failure drops are added (a failed read adds 0) and every failed
//!   read joins the sample error; the owner is the pair of both backends.
//! - CR3 `tc` (:420-436): with a TC backend, `Stats()` is read and recorded; the twelve `tc_*`
//!   counters are set only when it succeeded (a failed read leaves them zero, unavailable).
//! - CR4 `process` (:438-446): with a process tracker, `Stats()` is read and recorded; the two
//!   `process_*` counters are set only when it succeeded.
//! - CR5 the samples are appended in the order shared_rewrite, fakeip_icmp, tc, process, after
//!   `cgroup` (:375); each source keeps its instance id while its owner is the same.
//!
//! Decisions (推断 in the reports):
//! - the owner of a source is its backend's allocation, held as a [`SampleOwner`] so a replaced
//!   backend can never take the recorded address (S2, review §198; Go compares the backend
//!   pointers its map keeps alive); the `fakeip_icmp` owner is the pair of both (Go compares the
//!   pair).
//! - `shared_rewrite`: the four `shared_stats` counters are read through the listener's
//!   [`SharedFlowBackend`] ([`FlowBackendCounters`]: `token_reservation_failures` and
//!   `shared_stat(index)`, sing-ebpf shared_network_flow.go:521-566). The `shared_rewrite.`
//!   selections (:384) are not reachable from the listener and stay absent.
//! - `fakeip_icmp` reads the TC backend itself (its `ICMPEchoReplyEnabled` and responder
//!   counts, icmp-reply) and the shared packet-rewrite backend through the listener's
//!   [`SharedFlowBackend`] ([`FlowBackendIcmp`], tc shared_backend_ops SI9).

use core_ebpf_config::runtime_diagnostics::{CounterSampleRecorder, EbpfCounters, EbpfRuntimeDiagnostics, SampleOwner};
use core_ebpf_selfbypass::process_tracker::ProcessTrackerStats;
use core_ebpf_tc::shared_backend_ops::SharedFlowBackend;
use core_ebpf_tc::shared_flow_sweep::{STAT_EGRESS_FRAGMENT_PASS, STAT_INGRESS_FRAGMENT_PASS, STAT_REWRITE_FAILURE};
use core_ebpf_tc::tc_stats::TcStats;

/// One source's read: its owner identity, what was read and the joined error of the failed reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CounterRead<T> {
    pub owner: SampleOwner,
    pub value: T,
    pub error: Option<String>,
}

/// CR1: each counter `Some` only when its read succeeded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedRewriteCounters {
    pub token_reservation_failures: Option<u64>,
    pub rewrite_failures: Option<u64>,
    pub ingress_fragment_passes: Option<u64>,
    pub egress_fragment_passes: Option<u64>,
}

/// CR2: the sums over the enabled sources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FakeIpIcmpCounters {
    pub replies: u64,
    pub pass_through: u64,
    pub rewrite_failure_drops: u64,
}

/// What the listener read at snapshot time (None: the source's owner does not run).
#[derive(Debug, Clone, Default)]
pub struct CounterReads {
    pub shared_rewrite: Option<CounterRead<SharedRewriteCounters>>,
    pub fakeip_icmp: Option<CounterRead<FakeIpIcmpCounters>>,
    /// CR3: `Some(stats)` only when `Stats()` succeeded.
    pub tc: Option<CounterRead<Option<TcStats>>>,
    /// CR4: `Some(stats)` only when `Stats()` succeeded.
    pub process: Option<CounterRead<Option<ProcessTrackerStats>>>,
}

fn join(errors: Vec<String>) -> Option<String> {
    (!errors.is_empty()).then(|| errors.join("\n"))
}

/// The identity of an `Arc`'s allocation (Go's pointer comparison), holding the allocation so it
/// is not reused while recorded (S2, [`SampleOwner::of`]).
pub fn owner_of<T: ?Sized + Send + Sync + 'static>(arc: &std::sync::Arc<T>) -> SampleOwner {
    SampleOwner::of(arc)
}

/// CR2: the `fakeip_icmp` owner, the pair of both backends' identities (diagnostics_snapshot.go:
/// 414-417; `None` for a missing backend, Go's nil slot).
pub fn pair_owner(tc: Option<&SampleOwner>, shared: Option<&SampleOwner>) -> SampleOwner {
    SampleOwner::pair(tc, shared)
}

/// CR1: the shared backend's counters as diagnostics_snapshot.go:385-405 reads them.
pub trait SharedRewriteCounterSource {
    fn token_reservation_failures(&self) -> Result<u64, String>;
    fn rewrite_failures(&self) -> Result<u64, String>;
    fn ingress_fragment_passes(&self) -> Result<u64, String>;
    fn egress_fragment_passes(&self) -> Result<u64, String>;
}

/// CR1 over the shared backend the listener reaches: sing-ebpf shared_network_flow.go:521-542
/// (`TokenReservationFailures`, `RewriteFailures`, `IngressFragmentPasses`,
/// `EgressFragmentPasses`, each `sharedStat(index)`).
pub struct FlowBackendCounters<'a>(pub &'a dyn SharedFlowBackend);

impl SharedRewriteCounterSource for FlowBackendCounters<'_> {
    fn token_reservation_failures(&self) -> Result<u64, String> {
        self.0.token_reservation_failures().map_err(|e| e.to_string())
    }
    fn rewrite_failures(&self) -> Result<u64, String> {
        self.0.shared_stat(STAT_REWRITE_FAILURE).map_err(|e| e.to_string())
    }
    fn ingress_fragment_passes(&self) -> Result<u64, String> {
        self.0.shared_stat(STAT_INGRESS_FRAGMENT_PASS).map_err(|e| e.to_string())
    }
    fn egress_fragment_passes(&self) -> Result<u64, String> {
        self.0.shared_stat(STAT_EGRESS_FRAGMENT_PASS).map_err(|e| e.to_string())
    }
}

/// CR1: diagnostics_snapshot.go:385-405.
pub fn read_shared_rewrite(
    owner: impl Into<SampleOwner>,
    source: &dyn SharedRewriteCounterSource,
) -> CounterRead<SharedRewriteCounters> {
    let mut errors = Vec::new();
    let mut read = |r: Result<u64, String>| r.map_err(|e| errors.push(e)).ok();
    let value = SharedRewriteCounters {
        token_reservation_failures: read(source.token_reservation_failures()),
        rewrite_failures: read(source.rewrite_failures()),
        ingress_fragment_passes: read(source.ingress_fragment_passes()),
        egress_fragment_passes: read(source.egress_fragment_passes()),
    };
    CounterRead { owner: owner.into(), value, error: join(errors) }
}

/// CR2: diagnostics_snapshot.go:588-593 `fakeIPICMPCounterSource`.
pub trait FakeIpIcmpCounterSource {
    fn icmp_echo_reply_enabled(&self) -> bool;
    fn icmp_echo_reply_count(&self) -> Result<u64, String>;
    fn icmp_echo_pass_through_count(&self) -> Result<u64, String>;
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, String>;
}

/// CR2 for a backend without ICMP echo reply: the counts
/// are `errBackendClosed` (tc_icmp_echo_reply.go:77-91 with a nil `icmpEchoReply`) and never read.
pub struct IcmpEchoReplyNotLoaded;

impl FakeIpIcmpCounterSource for IcmpEchoReplyNotLoaded {
    fn icmp_echo_reply_enabled(&self) -> bool {
        false
    }
    fn icmp_echo_reply_count(&self) -> Result<u64, String> {
        Err(core_ebpf_tc::TcError::closed().to_string())
    }
    fn icmp_echo_pass_through_count(&self) -> Result<u64, String> {
        Err(core_ebpf_tc::TcError::closed().to_string())
    }
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, String> {
        Err(core_ebpf_tc::TcError::closed().to_string())
    }
}

/// CR2 for the TC backend: tc_icmp_echo_reply.go:19-26, 77-91 (`ICMPEchoReplyEnabled` and the
/// three counts the responder keeps; `errBackendClosed` without it).
impl FakeIpIcmpCounterSource for core_ebpf_tc::backend::TcBackend {
    fn icmp_echo_reply_enabled(&self) -> bool {
        core_ebpf_tc::backend::TcBackend::icmp_echo_reply_enabled(self)
    }
    fn icmp_echo_reply_count(&self) -> Result<u64, String> {
        core_ebpf_tc::backend::TcBackend::icmp_echo_reply_count(self).map_err(|e| e.to_string())
    }
    fn icmp_echo_pass_through_count(&self) -> Result<u64, String> {
        core_ebpf_tc::backend::TcBackend::icmp_echo_pass_through_count(self).map_err(|e| e.to_string())
    }
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, String> {
        core_ebpf_tc::backend::TcBackend::icmp_echo_rewrite_failure_count(self).map_err(|e| e.to_string())
    }
}

/// CR2 for the shared packet-rewrite backend, read through the listener's [`SharedFlowBackend`]
/// (shared_network_backend.go:578-585, 607-630; tc shared_backend_ops SI9): its
/// `ICMPEchoReplyEnabled` and the responder's three counts (`errBackendClosed` without one).
pub struct FlowBackendIcmp<'a>(pub &'a dyn SharedFlowBackend);

impl FakeIpIcmpCounterSource for FlowBackendIcmp<'_> {
    fn icmp_echo_reply_enabled(&self) -> bool {
        self.0.icmp_echo_reply_enabled()
    }
    fn icmp_echo_reply_count(&self) -> Result<u64, String> {
        self.0.icmp_echo_reply_count().map_err(|e| e.to_string())
    }
    fn icmp_echo_pass_through_count(&self) -> Result<u64, String> {
        self.0.icmp_echo_pass_through_count().map_err(|e| e.to_string())
    }
    fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, String> {
        self.0.icmp_echo_rewrite_failure_count().map_err(|e| e.to_string())
    }
}

/// A source of [`read_fakeip_icmp`] with its owner identity.
pub type IcmpSource<'a> = Option<(SampleOwner, &'a dyn FakeIpIcmpCounterSource)>;

/// An [`IcmpSource`] that is there.
pub fn icmp_source(owner: impl Into<SampleOwner>, source: &dyn FakeIpIcmpCounterSource) -> IcmpSource<'_> {
    Some((owner.into(), source))
}

fn icmp_enabled(source: &IcmpSource<'_>) -> bool {
    source.as_ref().is_some_and(|(_, s)| s.icmp_echo_reply_enabled())
}

/// CR2: diagnostics_snapshot.go:412-418 with `addFakeIPICMPCounters` (:595-610); `None` when
/// neither source has ICMP echo reply enabled (no sample).
pub fn read_fakeip_icmp(tc: IcmpSource<'_>, shared: IcmpSource<'_>) -> Option<CounterRead<FakeIpIcmpCounters>> {
    if !icmp_enabled(&tc) && !icmp_enabled(&shared) {
        return None;
    }
    let owner = pair_owner(tc.as_ref().map(|(o, _)| o), shared.as_ref().map(|(o, _)| o));
    let mut value = FakeIpIcmpCounters::default();
    let mut errors = Vec::new();
    for (_, source) in [tc, shared].into_iter().flatten() {
        if !source.icmp_echo_reply_enabled() {
            continue;
        }
        let mut read = |r: Result<u64, String>| {
            r.unwrap_or_else(|e| {
                errors.push(e);
                0
            })
        };
        value.replies = value.replies.wrapping_add(read(source.icmp_echo_reply_count()));
        value.pass_through = value.pass_through.wrapping_add(read(source.icmp_echo_pass_through_count()));
        value.rewrite_failure_drops =
            value.rewrite_failure_drops.wrapping_add(read(source.icmp_echo_rewrite_failure_count()));
    }
    Some(CounterRead { owner, value, error: join(errors) })
}

/// CR3: diagnostics_snapshot.go:421-422.
pub fn read_tc(owner: impl Into<SampleOwner>, stats: Result<TcStats, String>) -> CounterRead<Option<TcStats>> {
    let owner = owner.into();
    match stats {
        Ok(s) => CounterRead { owner, value: Some(s), error: None },
        Err(e) => CounterRead { owner, value: None, error: Some(e) },
    }
}

/// CR4: diagnostics_snapshot.go:441-442.
pub fn read_process(
    owner: impl Into<SampleOwner>,
    stats: Result<ProcessTrackerStats, String>,
) -> CounterRead<Option<ProcessTrackerStats>> {
    let owner = owner.into();
    match stats {
        Ok(s) => CounterRead { owner, value: Some(s), error: None },
        Err(e) => CounterRead { owner, value: None, error: Some(e) },
    }
}

fn apply_tc(c: &mut EbpfCounters, s: &TcStats) {
    // diagnostics_snapshot.go:424-435
    c.tc_socket_lookup_failures = s.socket_lookup_failures;
    c.tc_sk_assign_failures = s.sk_assign_failures;
    c.tc_assignment_update_failures = s.assignment_update_failures;
    c.tc_return_update_failures = s.return_update_failures;
    c.tc_return_conflicts = s.return_conflicts;
    c.tc_return_lookup_failures = s.return_lookup_failures;
    c.tc_return_flow_missing = s.return_flow_missing;
    c.tc_return_generation_mismatch = s.return_generation_mismatch;
    c.tc_return_fragment_missing = s.return_fragment_missing;
    c.tc_return_fragment_expired = s.return_fragment_expired;
    c.tc_local_fragment_passes = s.local_fragment_passes;
    c.tc_shared_fragment_passes = s.shared_fragment_passes;
}

/// CR1–CR5: diagnostics_snapshot.go:379-446 over what the listener read.
pub fn apply_counter_reads(
    d: &mut EbpfRuntimeDiagnostics,
    reads: &CounterReads,
    samples: &mut CounterSampleRecorder,
    mut new_instance_id: impl FnMut() -> String,
) {
    if let Some(r) = &reads.shared_rewrite {
        let v = &r.value;
        let c = &mut d.counters;
        if let Some(n) = v.token_reservation_failures {
            c.token_reservation_failures = n;
        }
        if let Some(n) = v.rewrite_failures {
            c.rewrite_failures = n;
        }
        if let Some(n) = v.ingress_fragment_passes {
            c.shared_ingress_fragment_passes = n;
        }
        if let Some(n) = v.egress_fragment_passes {
            c.shared_egress_fragment_passes = n;
        }
        samples.record(d, "shared_rewrite", &r.owner, r.error.as_deref(), &mut new_instance_id);
    }
    if let Some(r) = &reads.fakeip_icmp {
        let c = &mut d.counters;
        c.fakeip_icmp_replies = c.fakeip_icmp_replies.wrapping_add(r.value.replies);
        c.fakeip_icmp_pass_through = c.fakeip_icmp_pass_through.wrapping_add(r.value.pass_through);
        c.fakeip_icmp_rewrite_failure_drops =
            c.fakeip_icmp_rewrite_failure_drops.wrapping_add(r.value.rewrite_failure_drops);
        samples.record(d, "fakeip_icmp", &r.owner, r.error.as_deref(), &mut new_instance_id);
    }
    if let Some(r) = &reads.tc {
        samples.record(d, "tc", &r.owner, r.error.as_deref(), &mut new_instance_id);
        if let Some(s) = &r.value {
            apply_tc(&mut d.counters, s);
        }
    }
    if let Some(r) = &reads.process {
        samples.record(d, "process", &r.owner, r.error.as_deref(), &mut new_instance_id);
        if let Some(s) = &r.value {
            d.counters.process_owner_update_failures = s.owner_update_failures;
            d.counters.process_metadata_update_failures = s.metadata_update_failures;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Shared(Vec<Result<u64, String>>);
    impl SharedRewriteCounterSource for Shared {
        fn token_reservation_failures(&self) -> Result<u64, String> {
            self.0[0].clone()
        }
        fn rewrite_failures(&self) -> Result<u64, String> {
            self.0[1].clone()
        }
        fn ingress_fragment_passes(&self) -> Result<u64, String> {
            self.0[2].clone()
        }
        fn egress_fragment_passes(&self) -> Result<u64, String> {
            self.0[3].clone()
        }
    }

    fn ids() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("id{n}")
        }
    }

    /// CR1 — diagnostics_snapshot.go:379-407: a counter is set only when its read succeeded; the
    /// failed reads join the sample error and make the sample unavailable.
    #[test]
    fn cr1_shared_rewrite_counters_and_sample() {
        let ok = read_shared_rewrite(7u64, &Shared(vec![Ok(1), Ok(2), Ok(3), Ok(4)]));
        assert_eq!(ok.error, None);
        let mut d = EbpfRuntimeDiagnostics::default();
        let mut rec = CounterSampleRecorder::default();
        apply_counter_reads(&mut d, &CounterReads { shared_rewrite: Some(ok), ..Default::default() }, &mut rec, ids());
        let c = &d.counters;
        assert_eq!(
            (
                c.token_reservation_failures,
                c.rewrite_failures,
                c.shared_ingress_fragment_passes,
                c.shared_egress_fragment_passes
            ),
            (1, 2, 3, 4)
        );
        assert_eq!((d.counter_samples[0].source.as_str(), d.counter_samples[0].available), ("shared_rewrite", true));

        let failed = read_shared_rewrite(7u64, &Shared(vec![Ok(5), Err("a".into()), Ok(6), Err("b".into())]));
        assert_eq!(failed.error.as_deref(), Some("a\nb"));
        let mut d = EbpfRuntimeDiagnostics::default();
        d.counters.rewrite_failures = 99;
        apply_counter_reads(
            &mut d,
            &CounterReads { shared_rewrite: Some(failed), ..Default::default() },
            &mut rec,
            ids(),
        );
        assert_eq!(d.counters.token_reservation_failures, 5);
        assert_eq!(d.counters.rewrite_failures, 99, "a failed read leaves the counter alone");
        assert_eq!(d.counters.shared_ingress_fragment_passes, 6);
        assert!(!d.counter_samples[0].available);
        assert!(d.available_counters().is_none());
    }

    /// CR1 over a listener's shared backend — sing-ebpf shared_network_flow.go:521-542: each
    /// counter is its `shared_stats` index (token reservation failures through
    /// `TokenReservationFailures`), a failed read keeps its errno text; a nil backend (the
    /// trait's defaults) reads all four as failed.
    #[test]
    fn cr1_flow_backend_counters_read_the_shared_stats() {
        use core_ebpf_tc::shared_network::FlowHandle;
        use core_ebpf_tc::TcError;
        struct Stats(bool);
        impl SharedFlowBackend for Stats {
            fn lookup_flow(
                &self,
                _: u8,
                _: std::net::SocketAddr,
                _: std::net::SocketAddr,
            ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
                Err(TcError::kernel("unused"))
            }
            fn release_flow(&self, _: &FlowHandle) {}
            fn token_reservation_failures(&self) -> Result<u64, TcError> {
                self.shared_stat(core_ebpf_tc::shared_flow_sweep::STAT_TOKEN_RESERVATION_FAILURE)
            }
            fn shared_stat(&self, index: u32) -> Result<u64, TcError> {
                if self.0 && index == STAT_INGRESS_FRAGMENT_PASS {
                    return Err(TcError::kernel("read shared_stats").with_errno(Some(libc::EPERM)));
                }
                Ok(10 + u64::from(index))
            }
        }
        let r = read_shared_rewrite(1u64, &FlowBackendCounters(&Stats(false)));
        assert_eq!(r.error, None);
        assert_eq!(
            r.value,
            SharedRewriteCounters {
                token_reservation_failures: Some(10),
                rewrite_failures: Some(11),
                ingress_fragment_passes: Some(12),
                egress_fragment_passes: Some(13),
            }
        );
        let r = read_shared_rewrite(1u64, &FlowBackendCounters(&Stats(true)));
        assert_eq!(r.value.ingress_fragment_passes, None);
        assert_eq!((r.value.rewrite_failures, r.value.egress_fragment_passes), (Some(11), Some(13)));
        assert_eq!(r.error.as_deref().map(|e| e.lines().count()), Some(1));

        struct Nil;
        impl SharedFlowBackend for Nil {
            fn lookup_flow(
                &self,
                _: u8,
                _: std::net::SocketAddr,
                _: std::net::SocketAddr,
            ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
                Err(TcError::kernel("unused"))
            }
            fn release_flow(&self, _: &FlowHandle) {}
        }
        let r = read_shared_rewrite(1u64, &FlowBackendCounters(&Nil));
        assert_eq!(r.value, SharedRewriteCounters::default());
        assert_eq!(r.error.unwrap().lines().count(), 4);
    }

    /// CR2 over a listener's shared backend — shared_network_backend.go:578-585, 607-630 (tc
    /// shared_backend_ops SI9): [`FlowBackendIcmp`] is the backend's enabled flag and the
    /// responder's three counts (a failed read adds 0 and joins the error); a nil backend is not
    /// enabled, so no sample.
    #[test]
    fn cr2_flow_backend_icmp_reads_the_shared_responder() {
        use core_ebpf_tc::shared_network::FlowHandle;
        use core_ebpf_tc::TcError;
        struct Responder;
        impl SharedFlowBackend for Responder {
            fn lookup_flow(
                &self,
                _: u8,
                _: std::net::SocketAddr,
                _: std::net::SocketAddr,
            ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
                Err(TcError::kernel("unused"))
            }
            fn release_flow(&self, _: &FlowHandle) {}
            fn icmp_echo_reply_enabled(&self) -> bool {
                true
            }
            fn icmp_echo_reply_count(&self) -> Result<u64, TcError> {
                Ok(41)
            }
            fn icmp_echo_pass_through_count(&self) -> Result<u64, TcError> {
                Err(TcError::kernel("read icmp_echo_reply_stats"))
            }
            fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, TcError> {
                Ok(43)
            }
        }
        struct Nil;
        impl SharedFlowBackend for Nil {
            fn lookup_flow(
                &self,
                _: u8,
                _: std::net::SocketAddr,
                _: std::net::SocketAddr,
            ) -> Result<(std::net::SocketAddr, Vec<u8>, FlowHandle), TcError> {
                Err(TcError::kernel("unused"))
            }
            fn release_flow(&self, _: &FlowHandle) {}
        }
        let r = read_fakeip_icmp(None, icmp_source(2u64, &FlowBackendIcmp(&Responder))).unwrap();
        assert_eq!((r.value.replies, r.value.pass_through, r.value.rewrite_failure_drops), (41, 0, 43));
        assert!(r.error.unwrap().contains("read icmp_echo_reply_stats"));
        assert!(!FlowBackendIcmp(&Nil).icmp_echo_reply_enabled());
        assert!(FlowBackendIcmp(&Nil).icmp_echo_reply_count().is_err());
        assert!(read_fakeip_icmp(None, icmp_source(2u64, &FlowBackendIcmp(&Nil))).is_none());
    }

    struct Icmp {
        enabled: bool,
        counts: [Result<u64, String>; 3],
    }
    impl FakeIpIcmpCounterSource for Icmp {
        fn icmp_echo_reply_enabled(&self) -> bool {
            self.enabled
        }
        fn icmp_echo_reply_count(&self) -> Result<u64, String> {
            self.counts[0].clone()
        }
        fn icmp_echo_pass_through_count(&self) -> Result<u64, String> {
            self.counts[1].clone()
        }
        fn icmp_echo_rewrite_failure_count(&self) -> Result<u64, String> {
            self.counts[2].clone()
        }
    }

    /// CR2 — diagnostics_snapshot.go:408-418, :595-610: no enabled source, no sample; enabled
    /// sources are summed, a failed read adds 0 and joins the error; the owner follows the pair.
    #[test]
    fn cr2_fakeip_icmp_sums_the_enabled_sources() {
        let off = Icmp { enabled: false, counts: [Ok(100), Ok(100), Ok(100)] };
        assert!(read_fakeip_icmp(icmp_source(1u64, &off), icmp_source(2u64, &off)).is_none());
        assert!(read_fakeip_icmp(None, None).is_none());
        assert!(read_fakeip_icmp(icmp_source(1u64, &IcmpEchoReplyNotLoaded), None).is_none(), "not loaded");

        let tc = Icmp { enabled: true, counts: [Ok(1), Ok(2), Ok(3)] };
        let shared = Icmp { enabled: true, counts: [Ok(10), Err("pass".into()), Ok(30)] };
        let r = read_fakeip_icmp(icmp_source(1u64, &tc), icmp_source(2u64, &shared)).unwrap();
        assert_eq!(r.value, FakeIpIcmpCounters { replies: 11, pass_through: 2, rewrite_failure_drops: 33 });
        assert_eq!(r.error.as_deref(), Some("pass"));
        let only_tc = read_fakeip_icmp(icmp_source(1u64, &tc), icmp_source(2u64, &off)).unwrap();
        assert_eq!(only_tc.value, FakeIpIcmpCounters { replies: 1, pass_through: 2, rewrite_failure_drops: 3 });
        assert_eq!(only_tc.error, None);
        assert_eq!(only_tc.owner, r.owner, "same pair, same owner");
        assert_ne!(read_fakeip_icmp(icmp_source(1u64, &tc), None).unwrap().owner, r.owner);

        let mut d = EbpfRuntimeDiagnostics::default();
        apply_counter_reads(
            &mut d,
            &CounterReads { fakeip_icmp: Some(r), ..Default::default() },
            &mut CounterSampleRecorder::default(),
            ids(),
        );
        assert_eq!((d.counters.fakeip_icmp_replies, d.counters.fakeip_icmp_rewrite_failure_drops), (11, 33));
        assert_eq!(
            (d.counter_samples[0].source.as_str(), d.counter_samples[0].error.as_str()),
            ("fakeip_icmp", "pass")
        );
    }

    /// CR3/CR4 — diagnostics_snapshot.go:420-446: counters only from a successful `Stats()`; the
    /// sample records the error.
    #[test]
    fn cr3_cr4_tc_and_process_counters() {
        let tc = TcStats {
            sk_assign_failures: 4,
            return_lookup_failures: 9,
            shared_fragment_passes: 2,
            ..Default::default()
        };
        let process = ProcessTrackerStats { owner_update_failures: 5, metadata_update_failures: 6 };
        let reads = CounterReads {
            tc: Some(read_tc(1u64, Ok(tc))),
            process: Some(read_process(2u64, Ok(process))),
            ..Default::default()
        };
        let mut d = EbpfRuntimeDiagnostics::default();
        apply_counter_reads(&mut d, &reads, &mut CounterSampleRecorder::default(), ids());
        let c = &d.counters;
        assert_eq!((c.tc_sk_assign_failures, c.tc_return_lookup_failures, c.tc_shared_fragment_passes), (4, 9, 2));
        assert_eq!((c.process_owner_update_failures, c.process_metadata_update_failures), (5, 6));
        assert!(d.available_counters().is_some());

        let reads = CounterReads {
            tc: Some(read_tc(1u64, Err("bad file descriptor".into()))),
            process: Some(read_process(2u64, Err("eBPF backend is closed".into()))),
            ..Default::default()
        };
        let mut d = EbpfRuntimeDiagnostics::default();
        apply_counter_reads(&mut d, &reads, &mut CounterSampleRecorder::default(), ids());
        assert_eq!(d.counters, EbpfCounters::default());
        let errors: Vec<_> =
            d.counter_samples.iter().map(|s| (s.source.as_str(), s.available, s.error.as_str())).collect();
        assert_eq!(errors, vec![("tc", false, "bad file descriptor"), ("process", false, "eBPF backend is closed")]);
    }

    /// CR5 — diagnostics_snapshot.go:379-446, :491-507: the order of the samples, and each
    /// source's instance id kept while its owner is the same.
    #[test]
    fn cr5_sample_order_and_instance_ids() {
        let on = Icmp { enabled: true, counts: [Ok(0), Ok(0), Ok(0)] };
        let reads = |tc_owner: u64| CounterReads {
            shared_rewrite: Some(read_shared_rewrite(3u64, &Shared(vec![Ok(0), Ok(0), Ok(0), Ok(0)]))),
            fakeip_icmp: read_fakeip_icmp(icmp_source(tc_owner, &on), None),
            tc: Some(read_tc(tc_owner, Ok(TcStats::default()))),
            process: Some(read_process(4u64, Ok(Default::default()))),
        };
        let mut rec = CounterSampleRecorder::default();
        let mut next = ids();
        let mut snapshot = |tc_owner| {
            let mut d = EbpfRuntimeDiagnostics::default();
            apply_counter_reads(&mut d, &reads(tc_owner), &mut rec, &mut next);
            d.counter_samples
        };
        let a = snapshot(1);
        let sources: Vec<_> = a.iter().map(|s| s.source.as_str()).collect();
        assert_eq!(sources, ["shared_rewrite", "fakeip_icmp", "tc", "process"]);
        let b = snapshot(1);
        assert!(a.iter().zip(&b).all(|(x, y)| x.instance_id == y.instance_id));
        let c = snapshot(2);
        assert_eq!(a[0].instance_id, c[0].instance_id);
        assert_ne!(a[1].instance_id, c[1].instance_id, "the TC backend changed the pair");
        assert_ne!(a[2].instance_id, c[2].instance_id);
        assert_eq!(a[3].instance_id, c[3].instance_id);
    }

    #[test]
    fn owner_of_is_the_allocation() {
        let a = std::sync::Arc::new(1u8);
        let b = std::sync::Arc::new(1u8);
        assert_eq!(owner_of(&a), owner_of(&a.clone()));
        assert_ne!(owner_of(&a), owner_of(&b));
        let (one, two) = (SampleOwner::id(1), SampleOwner::id(2));
        assert_ne!(pair_owner(Some(&one), Some(&two)), pair_owner(Some(&two), Some(&one)));
        assert_ne!(pair_owner(Some(&one), None), pair_owner(None, Some(&one)));
    }

    /// S2 (review §198) — diagnostics_snapshot.go:486-507: a TC backend replaced after the old one
    /// was dropped never shares the recorded owner, so its sample draws a new instance id; the
    /// same backend keeps its id (also through the `fakeip_icmp` pair).
    #[test]
    fn s2_replaced_tc_backend_draws_a_new_instance_id() {
        let mut rec = CounterSampleRecorder::default();
        let mut next = ids();
        let mut sample = |owner: SampleOwner| {
            let mut d = EbpfRuntimeDiagnostics::default();
            let reads = CounterReads { tc: Some(read_tc(owner, Ok(TcStats::default()))), ..Default::default() };
            apply_counter_reads(&mut d, &reads, &mut rec, &mut next);
            d.counter_samples[0].instance_id.clone()
        };
        let old = std::sync::Arc::new([1u64; 8]);
        let first = sample(owner_of(&old));
        assert_eq!(sample(owner_of(&old)), first);
        let old_address = std::sync::Arc::as_ptr(&old) as usize;
        drop(old);
        let new = std::sync::Arc::new([2u64; 8]);
        assert_ne!(std::sync::Arc::as_ptr(&new) as usize, old_address, "the recorded allocation is kept");
        let second = sample(owner_of(&new));
        assert_ne!(second, first);
        assert_eq!(sample(owner_of(&new)), second);
    }
}
