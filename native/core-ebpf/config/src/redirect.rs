//! Internal redirect prefix selection: sing-box `protocol/ebpf/redirect_route.go::selectRedirectPrefixes`
//! and sing-ebpf `internal/core/redirect_route.go::SelectRedirectPrefix` /
//! `internal/core/redirect_address.go::ValidateRedirectPrefix`, plus the kite `local.fake6` rule
//! (docs/ebpf-config.md §3.4, §5): the selection avoids the fake6 address like a FakeIP range, and the
//! selected IPv6 prefix is checked against it once more (`local.fake6 overlaps <prefix>`).
//!
//! Pure data: the part of `SelectRedirectPrefix` that reads the system (interface addresses and routes
//! of every table, `checkRedirectRouteConflict`) is passed in as a callback by the runtime.

use std::net::IpAddr;

use crate::config::{DataPlaneKind, REDIRECT_IPV4_CANDIDATES, REDIRECT_IPV6_CANDIDATES};
use crate::inbound::{check_fake6_overlap, InboundSpec};
use crate::prefix::{prefixes_overlap, Prefix};
use crate::{Error, Result};

/// `unix.AF_INET` / `unix.AF_INET6` as `SelectRedirectPrefix` takes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// sing-ebpf `internal/core/redirect_route.go::candidateFamily` (`None` = `AF_UNSPEC`).
pub fn candidate_family(p: &Prefix) -> Option<Family> {
    if p.is_4() {
        Some(Family::V4)
    } else if !p.is_4in6() {
        Some(Family::V6)
    } else {
        None
    }
}

/// sing `E.Errors` (sing `common/exceptions/multi.go:24-38`) over the conflicts
/// `SelectRedirectPrefix` collects (redirect_route.go:66-73): nil dropped, duplicates (by text)
/// dropped, one error as is, more as `(a | b)`.
///
/// Every input is one error, never a `multiError`, so ExpandAll has nothing to expand: the
/// excluded-range conflict is an `E.New`, and `checkRedirectRouteConflict`
/// (redirect_route_conflict.go:21-62), which `route_conflict` stands for, returns only `E.New` /
/// `E.Cause`. Crate-private for that reason: a caller with a joined error to join again needs the
/// expanding join (runtime-core `cleanup::join_errors`), which a text-only [`Error`] cannot carry.
pub(crate) fn join_errors(errors: Vec<Error>) -> Option<Error> {
    let mut uniq: Vec<String> = Vec::new();
    for e in errors {
        if !uniq.contains(&e.0) {
            uniq.push(e.0);
        }
    }
    match uniq.len() {
        0 => None,
        1 => Some(Error(uniq.pop().unwrap())),
        _ => Some(Error(format!("({})", uniq.join(" | ")))),
    }
}

/// sing-ebpf `internal/core/redirect_route.go::SelectRedirectPrefix`: the first candidate that overlaps
/// no excluded prefix and passes `route_conflict` (`checkRedirectRouteConflict`: interface addresses
/// and routes of every table, read by the runtime). Every candidate must be of `family`.
pub fn select_redirect_prefix(
    family: Family,
    candidates: &[Prefix],
    excluded: &[Prefix],
    mut route_conflict: impl FnMut(Family, &Prefix) -> Result<()>,
) -> Result<Prefix> {
    let mut conflicts: Vec<Error> = Vec::new();
    for candidate in candidates {
        if candidate_family(candidate) != Some(family) {
            return Err(Error::new(format!("redirect prefix address family mismatch: {candidate}")));
        }
        if let Some(excl) = excluded.iter().find(|p| prefixes_overlap(candidate, p)) {
            conflicts.push(Error::new(format!(
                "eBPF redirect address {candidate} conflicts with excluded range {}",
                excl.masked()
            )));
            continue;
        }
        if let Err(e) = route_conflict(family, candidate) {
            conflicts.push(e);
            continue;
        }
        return Ok(*candidate);
    }
    Err(join_errors(conflicts).unwrap_or_else(|| Error::new("no redirect prefix candidates")))
}

/// sing-ebpf `internal/core/redirect_address.go::redirectIPv4Range`
const REDIRECT_IPV4_RANGE: &str = "127.0.0.0/8";
/// sing-ebpf `internal/core/redirect_address.go::redirectIPv6Range`
const REDIRECT_IPV6_RANGE: &str = "fc00::/7";

/// sing-ebpf `internal/core/redirect_address.go::ValidateRedirectPrefix`
pub fn validate_redirect_prefix(prefix: &Prefix) -> Result<()> {
    let p = prefix.masked();
    if p.is_4() {
        let range = Prefix::must(REDIRECT_IPV4_RANGE);
        if p.bits() < 8 || p.bits() > 10 || !range.contains(&p.addr()) {
            return Err(Error::new(format!("IPv4 eBPF redirect address must use a /8-/10 prefix in {range}")));
        }
        return Ok(());
    }
    if !p.is_4in6() && p.bits() == 64 && Prefix::must(REDIRECT_IPV6_RANGE).contains(&p.addr()) {
        return Ok(());
    }
    Err(Error::new(format!("invalid IPv6 eBPF redirect address: {p}")))
}

/// sing-box `protocol/ebpf/redirect_route.go` selected prefixes (`redirectIPv4Prefix` /
/// `redirectIPv6Prefix`, the latter only when `requiresIPv6Redirect`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectPrefixes {
    pub v4: Prefix,
    pub v6: Option<Prefix>,
}

/// sing-box `protocol/ebpf/ipv6.go::requiresIPv6Redirect`
pub fn requires_ipv6_redirect(spec: &InboundSpec) -> bool {
    (spec.data_planes.local == DataPlaneKind::Cgroup && spec.local_ipv6)
        || (spec.data_planes.shared == DataPlaneKind::PacketRewrite && spec.shared_ipv6)
}

/// sing-box `protocol/ebpf/fakeip.go::fakeIPPrefixes` + kite: the ranges the redirect prefixes avoid
/// (docs/ebpf-config.md §3.4: FakeIP ranges and the `local.fake6` address as a /128).
pub fn redirect_excluded(spec: &InboundSpec) -> Vec<Prefix> {
    let mut out: Vec<Prefix> = spec.fakeip_v4.into_iter().chain(spec.fakeip_v6).collect();
    if let Some(a) = spec.fake6 {
        out.push(Prefix::new(IpAddr::V6(a), 128).expect("/128"));
    }
    out
}

fn candidates(list: &[&str]) -> Vec<Prefix> {
    list.iter().map(|s| Prefix::must(s)).collect()
}

/// sing-box `protocol/ebpf/redirect_route.go::selectRedirectPrefixes` (+ kite `local.fake6`).
pub fn select_redirect_prefixes(
    spec: &InboundSpec,
    mut route_conflict: impl FnMut(Family, &Prefix) -> Result<()>,
) -> Result<RedirectPrefixes> {
    let excluded = redirect_excluded(spec);
    let v4 = select_redirect_prefix(Family::V4, &candidates(REDIRECT_IPV4_CANDIDATES), &excluded, &mut route_conflict)
        .map_err(|e| e.cause("select internal IPv4 redirect prefix"))?;
    let v6 = if requires_ipv6_redirect(spec) {
        let p =
            select_redirect_prefix(Family::V6, &candidates(REDIRECT_IPV6_CANDIDATES), &excluded, &mut route_conflict)
                .map_err(|e| e.cause("select internal IPv6 redirect prefix"))?;
        Some(p)
    } else {
        None
    };
    // kite (docs/ebpf-config.md §5): the fake6 address never sits inside the selected IPv6 prefix.
    if let (Some(a), Some(p)) = (spec.fake6, v6) {
        check_fake6_overlap(&a, &[p])?;
    }
    Ok(RedirectPrefixes { v4, v6 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::{new_inbound, InboundEnv};
    use crate::options::decode;
    use std::collections::HashSet;
    use std::net::Ipv6Addr;

    fn spec(v: serde_json::Value, fakeip_v6: Option<&str>) -> InboundSpec {
        let known = HashSet::new();
        let env = InboundEnv {
            goos: "android",
            fakeip_v4: None,
            fakeip_v6: fakeip_v6.map(Prefix::must),
            rule_providers: &known,
            network_manager: true,
            self_bypass: true,
        };
        new_inbound(&decode(&v).unwrap(), &env).unwrap()
    }

    fn ok(_: Family, _: &Prefix) -> Result<()> {
        Ok(())
    }

    #[test]
    fn select_first_free_candidate() {
        let c = candidates(REDIRECT_IPV4_CANDIDATES);
        assert_eq!(select_redirect_prefix(Family::V4, &c, &[], ok).unwrap(), Prefix::must("127.128.0.0/9"));
        // an excluded range overlapping the first candidate moves the choice to the second
        let p = select_redirect_prefix(Family::V4, &c, &[Prefix::must("127.200.0.0/16")], ok).unwrap();
        assert_eq!(p, Prefix::must("127.64.0.0/10"));
        // a route / address conflict likewise
        let p = select_redirect_prefix(Family::V4, &c, &[], |_, p| {
            if p.bits() == 9 {
                Err(Error::new(format!("eBPF redirect address {p} conflicts with interface address 127.128.0.1/32")))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(p, Prefix::must("127.64.0.0/10"));
    }

    #[test]
    fn select_reports_every_conflict() {
        let c = candidates(REDIRECT_IPV4_CANDIDATES);
        let e = select_redirect_prefix(Family::V4, &c, &[Prefix::must("127.0.0.0/8")], ok).unwrap_err().0;
        assert_eq!(
            e,
            "(eBPF redirect address 127.128.0.0/9 conflicts with excluded range 127.0.0.0/8 | \
             eBPF redirect address 127.64.0.0/10 conflicts with excluded range 127.0.0.0/8)"
        );
        assert_eq!(select_redirect_prefix(Family::V4, &[], &[], ok).unwrap_err().0, "no redirect prefix candidates");
        assert_eq!(
            select_redirect_prefix(Family::V6, &c, &[], ok).unwrap_err().0,
            "redirect prefix address family mismatch: 127.128.0.0/9"
        );
    }

    // redirect_route.go:66-73: `conflictErr = E.Errors(conflictErr, err)` per candidate; the same
    // route-conflict text for two candidates is kept once (multi.go:30 UniqBy), one conflict left
    // is that error itself (multi.go:31-34), not `(…)`.
    #[test]
    fn select_joins_conflicts_as_incremental_e_errors() {
        let c = candidates(REDIRECT_IPV4_CANDIDATES);
        let same = |_: Family, _: &Prefix| Err(Error::new("list routes for eBPF redirect address: EPERM"));
        assert_eq!(
            select_redirect_prefix(Family::V4, &c, &[], same).unwrap_err().0,
            "list routes for eBPF redirect address: EPERM"
        );
        let e = select_redirect_prefix(Family::V4, &c, &[Prefix::must("127.128.0.0/9")], same).unwrap_err().0;
        assert_eq!(
            e,
            "(eBPF redirect address 127.128.0.0/9 conflicts with excluded range 127.128.0.0/9 | \
             list routes for eBPF redirect address: EPERM)"
        );
        assert_eq!(join_errors(vec![]), None);
    }

    #[test]
    fn candidates_are_valid_redirect_prefixes() {
        for p in candidates(REDIRECT_IPV4_CANDIDATES).iter().chain(&candidates(REDIRECT_IPV6_CANDIDATES)) {
            validate_redirect_prefix(p).unwrap();
        }
        assert!(validate_redirect_prefix(&Prefix::must("127.0.0.0/16")).is_err());
        assert!(validate_redirect_prefix(&Prefix::must("10.0.0.0/8")).is_err());
        assert!(validate_redirect_prefix(&Prefix::must("fd00::/48")).is_err());
        assert_eq!(
            validate_redirect_prefix(&Prefix::must("2001:db8::/64")).unwrap_err().0,
            "invalid IPv6 eBPF redirect address: 2001:db8::/64"
        );
    }

    #[test]
    fn ipv6_redirect_only_for_cgroup_or_packet_rewrite() {
        // local socket_assign: no IPv6 redirect prefix
        let s = spec(serde_json::json!({"local": {"data-plane": "socket_assign"}}), None);
        assert!(!requires_ipv6_redirect(&s));
        assert_eq!(select_redirect_prefixes(&s, ok).unwrap().v6, None);
        // local cgroup (the default) with IPv6
        let s = spec(serde_json::json!({}), None);
        let r = select_redirect_prefixes(&s, ok).unwrap();
        assert_eq!(r.v4, Prefix::must("127.128.0.0/9"));
        assert_eq!(r.v6, Some(Prefix::must("fd53:696e:672d:626f::/64")));
        let s = spec(serde_json::json!({"local": {"ipv6": false}}), None);
        assert_eq!(select_redirect_prefixes(&s, ok).unwrap().v6, None);
    }

    #[test]
    fn fake6_is_avoided_by_the_ipv6_redirect_prefix() {
        // fake6 inside the first IPv6 candidate: the second one is selected
        let s = spec(serde_json::json!({"local": {"fake6": "fd53:696e:672d:626f::1"}}), None);
        assert_eq!(redirect_excluded(&s), vec![Prefix::must("fd53:696e:672d:626f::1/128")]);
        let r = select_redirect_prefixes(&s, ok).unwrap();
        assert_eq!(r.v6, Some(Prefix::must("fd53:696e:672d:6270::/64")));
        // the other candidate taken by a route: the fake6 conflict is reported with the route's
        let e = select_redirect_prefixes(&s, |f, p| {
            if f == Family::V6 && p.addr() == "fd53:696e:672d:6270::".parse::<IpAddr>().unwrap() {
                Err(Error::new(format!("eBPF redirect address {p} conflicts with route fd53:696e:672d:6270::/64")))
            } else {
                Ok(())
            }
        })
        .unwrap_err()
        .0;
        assert_eq!(
            e,
            "select internal IPv6 redirect prefix: (eBPF redirect address fd53:696e:672d:626f::/64 conflicts with \
             excluded range fd53:696e:672d:626f::1/128 | eBPF redirect address fd53:696e:672d:6270::/64 conflicts \
             with route fd53:696e:672d:6270::/64)"
        );
        // FakeIP v6 ranges are avoided too
        let s = spec(serde_json::json!({"local": {"fake6": "fd00:c0c0::1"}}), Some("fd53:696e:672d:626f::/64"));
        assert_eq!(
            redirect_excluded(&s),
            vec![Prefix::must("fd53:696e:672d:626f::/64"), Prefix::must("fd00:c0c0::1/128")]
        );
        assert_eq!(select_redirect_prefixes(&s, ok).unwrap().v6, Some(Prefix::must("fd53:696e:672d:6270::/64")));
    }

    #[test]
    fn fake6_overlapping_the_selected_prefix_is_refused() {
        // the runtime's callback cannot hand back a prefix holding fake6, but the guard holds on its own
        let a: Ipv6Addr = "fd53:696e:672d:626f::1".parse().unwrap();
        assert_eq!(
            check_fake6_overlap(&a, &[Prefix::must("fd53:696e:672d:626f::/64")]).unwrap_err().0,
            "local.fake6 overlaps fd53:696e:672d:626f::/64"
        );
    }
}
