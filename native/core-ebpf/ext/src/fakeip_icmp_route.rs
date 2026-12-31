//! D6a: sing-box @e04d310 `protocol/ebpf/fakeip_icmp_route.go:28-51`
//! `warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)` as the inbound runs it: after the TC data
//! plane starts (lifecycle_start.go:359) and after each successful TC reconcile
//! (interface_reconcile.go:203), through the inbound's one `interfaceWarnings.fakeIPICMPRoute`
//! limiter (warning_limiter.go:141). The route lookup and the WARN text are
//! `core_ebpf_probe::netlink::local_fakeip_icmp_ipv6_route_warning` /
//! `core_ebpf_config::fakeip_icmp`.
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | F1 | nothing is checked unless the local interface is set, `fakeip_icmp: reply`, local IPv6 is on and there is an IPv6 FakeIP range | fakeip_icmp_route.go:29-31 |
//! | F2 | the check gets the inbound's `fakeIPICMPReply`, `localIPv6` (= local enabled and its IPv6 on, inbound.go:338) and `fakeIPIPv6Prefix`, and the start's local interface | fakeip_icmp_route.go:29, 32; lifecycle_start.go:359 |
//! | F3 | a warning goes out through the `fakeIPICMPRoute` limiter at WARN (a repeat inside its interval is suppressed and counted); no warning, nothing logged | fakeip_icmp_route.go:40-49; warning_limiter.go:104-113 |
//! | F4 | the start and the reconcile paths share that one limiter | warning_limiter.go:132-142 |
//! | F5 | diagnostic only: it never fails the start or the round | fakeip_icmp_route.go:16-27 |

use core_ebpf_config::prefix::Prefix;
use core_ebpf_config::warning_limiter::WarningLimiter;

/// The inbound fields `warnIfLocalFakeIPICMPIPv6Unroutable` reads (F2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalFakeIpIcmpRoute {
    /// `i.fakeIPICMPReply`
    pub fakeip_icmp_reply: bool,
    /// `i.localIPv6`
    pub local_ipv6: bool,
    /// `i.fakeIPIPv6Prefix`
    pub fakeip_v6: Option<Prefix>,
}

impl LocalFakeIpIcmpRoute {
    /// F1–F3 with the route check passed in (`local_fakeip_icmp_ipv6_route_warning` in production).
    pub fn warn_with(
        &self,
        local_interface: &str,
        limiter: &WarningLimiter,
        route_warning: impl FnOnce(&str, bool, bool, Option<Prefix>) -> Option<String>,
        log: impl FnOnce(String),
    ) {
        if let Some(line) = route_warning(local_interface, self.fakeip_icmp_reply, self.local_ipv6, self.fakeip_v6) {
            limiter.warn(&line, log);
        }
    }

    /// `warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)` on this host.
    pub fn warn(&self, local_interface: &str, limiter: &WarningLimiter) {
        self.warn_with(
            local_interface,
            limiter,
            core_ebpf_probe::netlink::local_fakeip_icmp_ipv6_route_warning,
            |line| tracing::warn!("{line}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn cfg() -> LocalFakeIpIcmpRoute {
        LocalFakeIpIcmpRoute { fakeip_icmp_reply: true, local_ipv6: true, fakeip_v6: Some(Prefix::must("fc00::/18")) }
    }

    /// F1 + F2: the production check is gated by the inbound fields (fakeip_icmp_route.go:29-31);
    /// an unset field or no local interface never reaches the route lookup.
    #[test]
    fn f1_f2_inputs_and_gate() {
        let seen = RefCell::new(None);
        let limiter = WarningLimiter::default();
        cfg().warn_with(
            "wlan0",
            &limiter,
            |l, r, v6, p| {
                *seen.borrow_mut() = Some((l.to_string(), r, v6, p));
                None
            },
            |_| panic!("no warning"),
        );
        assert_eq!(seen.into_inner(), Some(("wlan0".into(), true, true, Some(Prefix::must("fc00::/18")))));
        // the real check with each gate off: no lookup, no line (F1, F5)
        for c in [
            LocalFakeIpIcmpRoute { fakeip_icmp_reply: false, ..cfg() },
            LocalFakeIpIcmpRoute { local_ipv6: false, ..cfg() },
            LocalFakeIpIcmpRoute { fakeip_v6: None, ..cfg() },
        ] {
            c.warn_with("wlan0", &limiter, core_ebpf_probe::netlink::local_fakeip_icmp_ipv6_route_warning, |l| {
                panic!("{l}")
            });
        }
        cfg()
            .warn_with("", &limiter, core_ebpf_probe::netlink::local_fakeip_icmp_ipv6_route_warning, |l| panic!("{l}"));
    }

    /// F3 + F4: one limiter; a second warning inside the interval is suppressed (whichever path
    /// raised it).
    #[test]
    fn f3_f4_warns_through_the_one_limiter() {
        let limiter = WarningLimiter::default();
        let lines = RefCell::new(Vec::new());
        let route =
            |_: &str, _, _, _| Some("fakeip-icmp=reply has no IPv6 route out local interface wlan0".to_string());
        cfg().warn_with("wlan0", &limiter, route, |l| lines.borrow_mut().push(l));
        cfg().warn_with("wlan0", &limiter, route, |l| lines.borrow_mut().push(l));
        assert_eq!(*lines.borrow(), vec!["fakeip-icmp=reply has no IPv6 route out local interface wlan0".to_string()]);
        let (last, at) = limiter.last();
        assert!(last.contains("no IPv6 route") && at.is_some());
        // no warning: nothing logged, nothing recorded on a fresh limiter
        let fresh = WarningLimiter::default();
        cfg().warn_with("wlan0", &fresh, |_, _, _, _| None, |l| panic!("{l}"));
        assert_eq!(fresh.last(), (String::new(), None));
    }
}
