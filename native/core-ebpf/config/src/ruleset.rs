//! Rule-set (concord rule-provider) handling for the eBPF bypass CIDR maps.
//!
//! Ports sing-box `protocol/ebpf/inbound_policy.go`:
//! `staticRouteRuleSetPrefixes` (via `route/rule/static_packet.go::StaticDestinationPrefixes`),
//! the `ExtractIPSet` read of explicit `bypass-rule-set` entries in `refreshRuleSetsLocked` /
//! `prepareScopeSubscriptionPlan` (with its startup WARN), `applyRuleSetPolicyToBackends` (backends in
//! order, LIFO revert, `left inconsistent on`) and `revertBypassCIDRBackends`; plus the per-map
//! in-place add/remove that the sing-ebpf backends do for `UpdateDestinationDecisions`
//! (`policy_runtime.go::replaceDualStackCIDRPolicy` / `replaceCIDRPolicyMap`, the only map
//! write path). Map writes go through [`PrefixSetMap`] / [`PolicyBackend`] so the kernel stays out of
//! this crate.
//!
//! Concord side (docs/ebpf-config.md §7): `bypass-rule-set` names concord `rule-providers`. Only
//! destination IP CIDRs reach the kernel: `behavior: ipcidr` → every entry; `behavior: classical` →
//! the non-source `IP-CIDR` / `IP-CIDR6` rules; `behavior: domain` → nothing (startup WARN
//! `no destination IP CIDR rules found in rule-provider`).

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::action_policy::{combine_destination_decisions, compile_bypass_cidr_decisions};
use crate::policy::{CidrDecision, Decision};
use crate::prefix::Prefix;
use crate::Error;

/// One rule-provider rule as far as the eBPF data plane cares (sing-box rule items seen through
/// `ExtractIPSet` / `StaticDestinationPrefixes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleItem {
    /// destination `ip_cidr` (concord `IP-CIDR` / `IP-CIDR6`, or an `ipcidr` provider entry)
    IpCidr(Prefix),
    /// source `ip_cidr` (concord `SRC-IP-CIDR`): never a destination bypass
    SourceIpCidr(Prefix),
    /// any other rule (domain, port, process, logical...): makes the set non-static
    Other,
}

/// concord rule-provider `behavior`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderBehavior {
    IpCidr,
    Classical,
    Domain,
}

impl ProviderBehavior {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ipcidr" => Some(Self::IpCidr),
            "classical" => Some(Self::Classical),
            "domain" => Some(Self::Domain),
            _ => None,
        }
    }
}

/// An address or prefix as rule-providers write it: `a.b.c.d/n`, `x::/n`, or a bare address (a host
/// prefix).
fn parse_cidr_or_addr(s: &str) -> Option<Prefix> {
    let s = s.trim();
    if s.contains('/') {
        return Prefix::parse(s).ok();
    }
    let a: IpAddr = s.parse().ok()?;
    Prefix::new(a, if a.is_ipv4() { 32 } else { 128 })
}

/// One payload line of a concord rule-provider (text format, or one `payload:` entry) as a
/// [`RuleItem`]; `None` for blank lines and comments. A line that cannot be read is [`RuleItem::Other`]:
/// it never becomes a bypass.
pub fn parse_provider_line(behavior: ProviderBehavior, line: &str) -> Option<RuleItem> {
    let line = line.trim().trim_matches(|c| c == '\'' || c == '"');
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return None;
    }
    Some(match behavior {
        ProviderBehavior::IpCidr => parse_cidr_or_addr(line).map_or(RuleItem::Other, RuleItem::IpCidr),
        ProviderBehavior::Domain => RuleItem::Other,
        ProviderBehavior::Classical => {
            let mut parts = line.split(',').map(str::trim);
            let kind = parts.next().unwrap_or_default().to_ascii_uppercase();
            let value = parts.next().unwrap_or_default();
            match kind.as_str() {
                "IP-CIDR" | "IP-CIDR6" => parse_cidr_or_addr(value).map_or(RuleItem::Other, RuleItem::IpCidr),
                "SRC-IP-CIDR" => parse_cidr_or_addr(value).map_or(RuleItem::Other, RuleItem::SourceIpCidr),
                _ => RuleItem::Other,
            }
        }
    })
}

/// A rule-provider's content as the eBPF inbound reads it (docs/engine-hooks.rs `RuleProviderView`).
pub trait RuleProviderSource {
    fn name(&self) -> &str;
    fn items(&self) -> Vec<RuleItem>;
}

/// A rule-provider snapshot built from its payload lines (`type: file` text providers such as
/// `kite-bypass` / `kite-cn`, or the lines the core hands over).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderSnapshot {
    pub name: String,
    pub behavior: ProviderBehavior,
    pub items: Vec<RuleItem>,
}

impl ProviderSnapshot {
    pub fn from_lines<'a>(
        name: impl Into<String>,
        behavior: ProviderBehavior,
        lines: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let items = lines.into_iter().filter_map(|l| parse_provider_line(behavior, l)).collect();
        ProviderSnapshot { name: name.into(), behavior, items }
    }
}

impl RuleProviderSource for ProviderSnapshot {
    fn name(&self) -> &str {
        &self.name
    }
    fn items(&self) -> Vec<RuleItem> {
        self.items.clone()
    }
}

/// sing-box `adapter.RuleSet.ExtractIPSet` as the eBPF inbound uses it: every destination IP CIDR,
/// whatever else the set holds.
pub fn extract_ip_set(items: &[RuleItem]) -> Vec<Prefix> {
    items
        .iter()
        .filter_map(|i| match i {
            RuleItem::IpCidr(p) => Some(*p),
            _ => None,
        })
        .collect()
}

/// sing-box `route/rule/static_packet.go::StaticDestinationPrefixes`: only a non-empty set made of
/// destination IP CIDR rules alone is static (`ok == false` otherwise). Each item's prefixes come out
/// of its own `IPSet` (masked); items are only appended, the union is canonicalised later by
/// `compileBypassCIDRDecisions`.
pub fn static_destination_prefixes(items: &[RuleItem]) -> Option<Vec<Prefix>> {
    if items.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        match item {
            RuleItem::IpCidr(p) => out.push(p.masked()),
            RuleItem::SourceIpCidr(_) | RuleItem::Other => return None,
        }
    }
    Some(out)
}

/// sing-box `protocol/ebpf/inbound_policy.go::ruleSetScope` names (:73, :75), the field written
/// kebab-case as the user's config spells it (docs/ebpf-config.md §3: NetProxy's texts name the
/// field as its sing-box JSON spells it, `bypass_rule_set`; kite's listener config spells it
/// `bypass-rule-set`). Every rule-set warning and error starts from this name.
pub fn rule_set_scope_name(shared: bool) -> &'static str {
    if shared {
        "shared.bypass-rule-set"
    } else {
        "local.bypass-rule-set"
    }
}

/// The destination prefixes of one scope's explicit `bypass-rule-set` providers, in order
/// (sing-box `refreshRuleSetsLocked` / `prepareScopeSubscriptionPlan`, explicit entries), plus the
/// startup WARN lines for providers without any destination IP CIDR.
pub fn scope_rule_set_prefixes(
    shared: bool,
    providers: &[&dyn RuleProviderSource],
    startup: bool,
) -> (Vec<Prefix>, Vec<String>) {
    let name = rule_set_scope_name(shared);
    let mut prefixes = Vec::new();
    let mut warnings = Vec::new();
    for provider in providers {
        let ip_set = extract_ip_set(&provider.items());
        if startup && ip_set.is_empty() {
            warnings.push(format!("{name}: no destination IP CIDR rules found in rule-provider: {}", provider.name()));
        }
        prefixes.extend(ip_set);
    }
    (prefixes, warnings)
}

/// sing-box `protocol/ebpf/inbound_policy.go::refreshRuleSetsLocked` (the compile part): the scope's
/// rule-provider prefixes as canonical pass decisions combined with the scope's initial (static)
/// destination passes. Returns the policy and the startup WARN lines.
pub fn refresh_rule_set_policy(
    shared: bool,
    initial: &[CidrDecision],
    providers: &[&dyn RuleProviderSource],
    startup: bool,
) -> crate::Result<(Vec<CidrDecision>, Vec<String>)> {
    let (prefixes, warnings) = scope_rule_set_prefixes(shared, providers, startup);
    let dynamic = compile_bypass_cidr_decisions(&prefixes);
    Ok((combine_destination_decisions(initial, &dynamic)?, warnings))
}

/// One kernel backend of a scope's bypass policy (sing-box `inbound_policy.go::bypassPolicyBackend`):
/// `TC` (socket_assign), `cgroup`, `packet_rewrite`. `apply` replaces the backend's destination pass
/// decisions with `policy` (sing-ebpf `Update*DestinationDecisions`: `compileDestinationPassDecisions`
/// then [`replace_dual_stack_cidr_policy`], an in-place delta per family map).
pub trait PolicyBackend {
    fn name(&self) -> &str;
    fn apply(&mut self, policy: &[CidrDecision]) -> Result<(), String>;
    /// sing-ebpf `RequiresRebuild`: a failed apply left the backend's maps unknown.
    fn requires_rebuild(&self) -> bool {
        false
    }
}

/// sing-box `inbound_policy.go::bypassRuleSetBackendVersion`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackendVersion {
    pub version: u64,
    pub known: bool,
}

/// The policy half of sing-box `inbound_policy.go::bypassRuleSetState` for one scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassRuleSetState {
    /// confirmed policy and its version
    pub policy: Vec<CidrDecision>,
    pub policy_version: u64,
    /// last requested policy and its version (moves only when the policy changes)
    pub expected_policy: Vec<CidrDecision>,
    pub expected_version: u64,
    /// `expectedPolicy` is no longer nil: Go's `reflect.DeepEqual(nil, []CIDRDecision{})` is false,
    /// so the first apply moves the version even for an empty policy (inbound_policy.go:304-306).
    pub expected_set: bool,
    pub inconsistent: bool,
    /// per backend, by name (`TC`, `cgroup`, `packet_rewrite`)
    pub backends: BTreeMap<String, BackendVersion>,
}

/// The backends of a scope in sing-box `inbound_policy.go::policyBackends` order: local → TC
/// (socket_assign) then cgroup; shared → TC (socket_assign) then packet_rewrite.
pub fn policy_backend_names(shared: bool, socket_assign: bool, cgroup_or_rewrite: bool) -> Vec<&'static str> {
    let mut out = Vec::new();
    if socket_assign {
        out.push("TC");
    }
    if cgroup_or_rewrite {
        out.push(if shared { "packet_rewrite" } else { "cgroup" });
    }
    out
}

/// sing-box `inbound_policy.go::applyRuleSetPolicyToBackends` + `revertBypassCIDRBackends`: apply
/// `policy` to every backend in order; on the first failure put the already applied backends back to
/// the confirmed policy in LIFO order. Backends whose revert fails make the scope inconsistent and the
/// error reads `<scope> left inconsistent on: <backends>: <cause>`. `warn` gets each revert failure.
pub fn apply_rule_set_policy_to_backends(
    state: &mut BypassRuleSetState,
    name: &str,
    policy: &[CidrDecision],
    targets: &mut [&mut dyn PolicyBackend],
    mut warn: impl FnMut(String),
) -> crate::Result<()> {
    // inbound_policy.go:304-307: compileBypassCIDRDecisions never returns nil, so only a never
    // requested (nil) expectedPolicy differs from an empty policy
    if !state.expected_set || state.expected_policy != policy {
        state.expected_version += 1;
    }
    state.expected_policy = policy.to_vec();
    state.expected_set = true;
    let mut applied: Vec<usize> = Vec::new();
    for idx in 0..targets.len() {
        let backend_name = targets[idx].name().to_string();
        if let Err(err) = targets[idx].apply(policy) {
            if targets[idx].requires_rebuild() {
                state.backends.entry(backend_name).or_default().known = false;
                state.inconsistent = true;
            }
            let mut failed = Vec::new();
            for &j in applied.iter().rev() {
                let target = targets[j].name().to_string();
                match targets[j].apply(&state.policy) {
                    Ok(()) => {
                        state.backends.insert(target, BackendVersion { version: state.policy_version, known: true });
                    }
                    Err(e) => {
                        state.backends.entry(target.clone()).or_default().known = false;
                        warn(format!("{name}: revert {target}: {e}"));
                        failed.push(target);
                    }
                }
            }
            if !failed.is_empty() {
                state.inconsistent = true;
                return Err(Error::new(err).cause(format!("{name} left inconsistent on: {}", failed.join(", "))));
            }
            return Err(Error::new(err));
        }
        state.backends.insert(backend_name, BackendVersion { version: state.expected_version, known: true });
        applied.push(idx);
    }
    state.policy = policy.to_vec();
    state.policy_version = state.expected_version;
    state.inconsistent = false;
    Ok(())
}

/// A kernel CIDR policy map entry operation error (sing-ebpf map helpers: `ENOENT` /
/// `ErrKeyNotExist`, `EEXIST` / `ErrKeyExist`, anything else).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrefixMapError {
    NotExist,
    Exist,
    Other(String),
}

impl std::fmt::Display for PrefixMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PrefixMapError::NotExist => f.write_str("key does not exist"),
            PrefixMapError::Exist => f.write_str("key already exists"),
            PrefixMapError::Other(e) => f.write_str(e),
        }
    }
}

/// One LPM bypass CIDR map of a family (`*_bypass_ipv4` / `*_bypass_ipv6`, value `1`), the kernel map
/// in production and a fake in tests.
pub trait PrefixSetMap {
    /// `MaxEntries()`; 0 means unknown. Not read by [`replace_cidr_policy_map`] (V2d-1).
    fn capacity(&self) -> u32;
    /// `BPF_NOEXIST` when `no_exist`, otherwise `BPF_ANY`.
    fn insert(&mut self, prefix: &Prefix, no_exist: bool) -> Result<(), PrefixMapError>;
    fn delete(&mut self, prefix: &Prefix) -> Result<(), PrefixMapError>;
    /// sing-ebpf @57b271b `policy_runtime.go:246-266` `updateCIDRMapEntries`: write `prefixes` (one
    /// family, value 1) through the map's batch command (`updateMapBatch`, map.go:270-340, falling
    /// back per entry once the command is unsupported); returns how many were written, also on
    /// error. `None`: this map has no batch command (test fakes), [`replace_cidr_policy_map`] then
    /// writes entry by entry from the first, which is the outcome of a batch that stopped at once.
    fn insert_batch(&mut self, _prefixes: &[Prefix], _no_exist: bool) -> Option<(u32, Result<(), PrefixMapError>)> {
        None
    }
    /// sing-ebpf @57b271b `policy_runtime.go:268-284` `deleteCIDRMapEntries` (`deleteMapBatch`,
    /// map.go:342-400); `None` as for [`PrefixSetMap::insert_batch`].
    fn delete_batch(&mut self, _prefixes: &[Prefix]) -> Option<(u32, Result<(), PrefixMapError>)> {
        None
    }
}

/// sing-ebpf `internal/core/map.go::policyRollbackError` / `policyUpdateError`: the text is
/// `errors.Join(update, rollback)`; `rollback_failed` is `policyRollbackFailed` (the backend must be
/// invalidated: the map holds neither policy).
///
/// HA7-1: `parts` are the members sing `E.Expand` yields for this error
/// (`policyRollbackError.Unwrap() []error`, map.go:451-453; sing common/exceptions/multi.go:23-49):
/// `[update, rollback]` for a top-level `policyRollbackError`, empty for a single error (including
/// one wrapped by `E.Cause`, whose `Unwrap` returns one error and is not expanded). A backend that
/// passes the error to `invalidateLocked` (`E.Errors(cause, disableErr, rebuildRequired)`) joins the
/// parts as separate ` | ` members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyUpdateError {
    pub message: String,
    pub rollback_failed: bool,
    pub parts: Vec<String>,
}

impl PolicyUpdateError {
    /// A single error (no rollback failed).
    pub fn single(message: impl Into<String>) -> Self {
        PolicyUpdateError { message: message.into(), rollback_failed: false, parts: Vec::new() }
    }
    /// map.go:455-460 `policyUpdateError(update, rollback)`.
    pub fn new(update: String, rollback: Option<String>) -> Self {
        match rollback {
            None => Self::single(update),
            Some(r) => {
                PolicyUpdateError { message: format!("{update}\n{r}"), rollback_failed: true, parts: vec![update, r] }
            }
        }
    }
    /// sing `E.Cause(err, msg)`: keeps the rollback marker (`errors.As` unwraps through the cause);
    /// the result is one error (`causeError.Unwrap() error`), so `parts` are cleared.
    fn cause(self, msg: String) -> Self {
        PolicyUpdateError {
            message: format!("{msg}: {}", self.message),
            rollback_failed: self.rollback_failed,
            parts: Vec::new(),
        }
    }
}

impl std::fmt::Display for PolicyUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// How a CIDR policy map write stopped: a batch count out of range (`E.New`, no rollback) or a map
/// error (rolled back by the caller).
enum CidrWriteFailure {
    Count(String),
    Map(PrefixMapError),
}

/// sing-ebpf @57b271b `policy_runtime.go:222-242`: the removals through the batch delete
/// (`deleteCIDRMapEntries`); what it processed counts as removed; from the first ENOENT the rest go
/// per entry (`deleteCIDRMapEntry`), missing keys skipped and not reported as removed.
fn delete_cidr_policy_prefixes<M: PrefixSetMap + ?Sized>(
    m: &mut M,
    removals: &[Prefix],
    removed: &mut Vec<Prefix>,
) -> Result<(), CidrWriteFailure> {
    // :268-271: an empty list issues no command
    let batch = if removals.is_empty() { Some((0, Ok(()))) } else { m.delete_batch(removals) };
    let rest = match batch {
        None => removals,
        Some((processed, result)) => {
            // :224-226
            if processed as usize > removals.len() {
                return Err(CidrWriteFailure::Count(format!("invalid eBPF batch delete count: {processed}")));
            }
            removed.extend_from_slice(&removals[..processed as usize]);
            match result {
                Ok(()) => return Ok(()),
                Err(PrefixMapError::NotExist) => &removals[processed as usize..],
                // :229-231
                Err(e) => return Err(CidrWriteFailure::Map(e)),
            }
        }
    };
    for p in rest {
        match m.delete(p) {
            Ok(()) => removed.push(*p),
            Err(PrefixMapError::NotExist) => {}
            Err(e) => return Err(CidrWriteFailure::Map(e)),
        }
    }
    Ok(())
}

/// sing-ebpf @57b271b `policy_runtime.go:286-301` `rollbackCIDRPolicyMap`: put back what was
/// removed (`BPF_ANY`), then delete what was added (missing is fine); every failure is kept, in
/// that order.
fn rollback_cidr_policy_map<M: PrefixSetMap + ?Sized>(
    m: &mut M,
    added: &[Prefix],
    removed: &[Prefix],
) -> Option<String> {
    let mut errs = Vec::new();
    for p in removed {
        if let Err(e) = m.insert(p, false) {
            errs.push(e.to_string());
        }
    }
    for p in added {
        match m.delete(p) {
            Ok(()) | Err(PrefixMapError::NotExist) => {}
            Err(e) => errs.push(e.to_string()),
        }
    }
    // sing `E.Errors`: unique by text, one error as is, several as `(a | b)`
    let mut uniq: Vec<String> = Vec::new();
    for e in errs {
        if !uniq.contains(&e) {
            uniq.push(e);
        }
    }
    match uniq.len() {
        0 => None,
        1 => uniq.pop(),
        _ => Some(format!("({})", uniq.join(" | "))),
    }
}

/// sing-ebpf @57b271b `internal/core/policy_runtime.go:192-244` `replaceCIDRPolicyMap`: move a map
/// from `current` to `next` in place. The additions go in first (`BPF_NOEXIST`, an existing key is
/// fine), then the removals are deleted (a missing key is fine). A map with no room for an addition
/// refuses it (the kernel's ENOSPC) and the map is rolled back to `current`; any other failure rolls
/// back the same way (`rollbackCIDRPolicyMap(added, removed)`).
///
/// V2d-1 (review §130): no removal is deleted before the additions, whatever the capacity;
/// `_capacity` is not read (kept so the callers' signature stays), as upstream has no capacity input
/// here. The additions and the removals go through the map's batch command when it has one
/// ([`PrefixSetMap::insert_batch`] / [`PrefixSetMap::delete_batch`], upstream `updateCIDRMapEntries`
/// / `deleteCIDRMapEntries`), falling back per entry from the first EEXIST / ENOENT (c3 r28: the
/// batch supports behind the `policy_cidr_*_batch` selections, selection.go:129-130).
pub fn replace_cidr_policy_map_with_capacity<M: PrefixSetMap + ?Sized>(
    m: &mut M,
    current: &[Prefix],
    next: &[Prefix],
    _capacity: u32,
) -> Result<(), PolicyUpdateError> {
    replace_cidr_policy_map(m, current, next)
}

/// sing-ebpf @57b271b `internal/core/policy_runtime.go:192-244` `replaceCIDRPolicyMap` (see
/// [`replace_cidr_policy_map_with_capacity`]).
pub fn replace_cidr_policy_map<M: PrefixSetMap + ?Sized>(
    m: &mut M,
    current: &[Prefix],
    next: &[Prefix],
) -> Result<(), PolicyUpdateError> {
    // :193-196
    let (additions, removals) = crate::policy::destination_cidr_policy_delta(current, next);
    if additions.is_empty() && removals.is_empty() {
        return Ok(());
    }
    // :200-221: additions first, through the batch update (`updateCIDRMapEntries`, BPF_NOEXIST);
    // what it processed counts as added; from the first EEXIST the rest go per entry with EEXIST
    // skipped; anything else (ENOSPC on a full map) rolls back what was added
    let mut added = Vec::with_capacity(additions.len());
    // :246-249: an empty list issues no command
    let batch = if additions.is_empty() { Some((0, Ok(()))) } else { m.insert_batch(&additions, true) };
    let rest = match batch {
        None => &additions[..],
        Some((processed, result)) => {
            // :203-205
            if processed as usize > additions.len() {
                return Err(PolicyUpdateError::single(format!("invalid eBPF batch update count: {processed}")));
            }
            added.extend_from_slice(&additions[..processed as usize]);
            match result {
                Ok(()) => &additions[additions.len()..],
                Err(PrefixMapError::Exist) => &additions[processed as usize..],
                Err(e) => {
                    // :207-209
                    let rb = rollback_cidr_policy_map(m, &added, &[]);
                    return Err(PolicyUpdateError::new(e.to_string(), rb));
                }
            }
        }
    };
    for p in rest {
        match m.insert(p, true) {
            Ok(()) => added.push(*p),
            Err(PrefixMapError::Exist) => {}
            Err(e) => {
                let rb = rollback_cidr_policy_map(m, &added, &[]);
                return Err(PolicyUpdateError::new(e.to_string(), rb));
            }
        }
    }
    // :222-242: then the removals; ENOENT is skipped, anything else rolls back both
    let mut removed = Vec::new();
    match delete_cidr_policy_prefixes(m, &removals, &mut removed) {
        Ok(()) => {}
        Err(CidrWriteFailure::Count(e)) => return Err(PolicyUpdateError::single(e)),
        Err(CidrWriteFailure::Map(e)) => {
            let rb = rollback_cidr_policy_map(m, &added, &removed);
            return Err(PolicyUpdateError::new(e.to_string(), rb));
        }
    }
    Ok(())
}

/// sing-ebpf `internal/core/policy_runtime.go::replaceDualStackCIDRPolicy`: IPv6 first, then IPv4; a
/// failed IPv4 update puts the IPv6 map back. `scope` is the backend label with its trailing space
/// (`"TC "`), `policy_name` e.g. `"bypass CIDR"`. Returns whether anything changed.
pub fn replace_dual_stack_cidr_policy<M4: PrefixSetMap + ?Sized, M6: PrefixSetMap + ?Sized>(
    ipv4_map: &mut M4,
    ipv6_map: &mut M6,
    current: &crate::policy::DualStackCidrPrefixes,
    next: &crate::policy::DualStackCidrPrefixes,
    scope: &str,
    policy_name: &str,
) -> Result<bool, PolicyUpdateError> {
    let v4_changed = current.ipv4 != next.ipv4;
    let v6_changed = current.ipv6 != next.ipv6;
    if !v4_changed && !v6_changed {
        return Ok(false);
    }
    if v6_changed {
        let cap = ipv6_map.capacity();
        replace_cidr_policy_map_with_capacity(ipv6_map, &current.ipv6, &next.ipv6, cap)
            .map_err(|e| e.cause(format!("update {scope}IPv6 {policy_name} map")))?;
    }
    if !v4_changed {
        return Ok(true);
    }
    let cap = ipv4_map.capacity();
    if let Err(e) = replace_cidr_policy_map_with_capacity(ipv4_map, &current.ipv4, &next.ipv4, cap) {
        let mut err = e.cause(format!("update {scope}IPv4 {policy_name} map"));
        if v6_changed {
            let cap = ipv6_map.capacity();
            if let Err(rb) = replace_cidr_policy_map_with_capacity(ipv6_map, &next.ipv6, &current.ipv6, cap) {
                let rb = rb.cause(format!("rollback {scope}IPv6 {policy_name} map"));
                // policy_runtime.go:184 policyUpdateError(updateErr, E.Cause(rollbackErr, ...))
                err = PolicyUpdateError::new(err.message, Some(rb.message));
            }
        }
        return Err(err);
    }
    Ok(true)
}

/// The capacity guard of sing-ebpf `tc.go::updateDestinationCIDRPolicy`,
/// `cgroup_policy_runtime.go::UpdateDestinationDecisions` and
/// `shared_network_policy_runtime.go::UpdateDestinationDecisions`: either family over
/// `maxDestinationCIDRPolicyEntries` is refused before any map is touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BypassBackendKind {
    Tc,
    Cgroup,
    SharedNetwork,
}

pub fn check_destination_cidr_capacity(
    kind: BypassBackendKind,
    policy: &crate::policy::DualStackCidrPrefixes,
) -> crate::Result<()> {
    use crate::consts::MAX_DESTINATION_CIDR_POLICY_ENTRIES as MAX;
    if policy.ipv4.len() <= MAX && policy.ipv6.len() <= MAX {
        return Ok(());
    }
    Err(Error::new(match kind {
        BypassBackendKind::Tc => "TC eBPF bypass CIDR policy exceeds map capacity",
        BypassBackendKind::Cgroup => "eBPF cgroup bypass CIDR policy exceeds map capacity",
        BypassBackendKind::SharedNetwork => "shared-network bypass CIDR policy exceeds eBPF map capacity",
    }))
}

/// Build intercept/pass decisions for a static rule set's prefixes.
pub fn decisions_for(prefixes: &[Prefix], action: Decision) -> Vec<CidrDecision> {
    prefixes.iter().map(|p| CidrDecision::new(*p, action)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(s: &str) -> CidrDecision {
        CidrDecision::new(Prefix::must(s), Decision::INTERCEPT)
    }

    #[test]
    fn static_prefixes_only_ip_cidr() {
        let items = vec![RuleItem::IpCidr(Prefix::must("10.1.2.3/8")), RuleItem::IpCidr(Prefix::must("10.0.0.0/8"))];
        assert_eq!(
            static_destination_prefixes(&items),
            Some(vec![Prefix::must("10.0.0.0/8"), Prefix::must("10.0.0.0/8")])
        );
        assert_eq!(static_destination_prefixes(&[]), None);
        assert_eq!(static_destination_prefixes(&[RuleItem::SourceIpCidr(Prefix::must("10.0.0.0/8"))]), None);
        assert_eq!(static_destination_prefixes(&[RuleItem::IpCidr(Prefix::must("1.1.1.1/32")), RuleItem::Other]), None);
    }

    fn snap(name: &str, behavior: &str, lines: &str) -> ProviderSnapshot {
        ProviderSnapshot::from_lines(name, ProviderBehavior::parse(behavior).unwrap(), lines.lines())
    }

    #[test]
    fn provider_lines_follow_the_behaviour() {
        let ip = snap("kite-bypass", "ipcidr", "# reserved\n10.0.0.0/8\n\n2001:db8::/32\n192.0.2.1\nnot-an-ip\n");
        assert_eq!(
            ip.items,
            vec![
                RuleItem::IpCidr(Prefix::must("10.0.0.0/8")),
                RuleItem::IpCidr(Prefix::must("2001:db8::/32")),
                RuleItem::IpCidr(Prefix::must("192.0.2.1/32")),
                RuleItem::Other,
            ]
        );
        let cl = snap(
            "mixed",
            "classical",
            "IP-CIDR,1.0.0.0/8,no-resolve\nIP-CIDR6,2400::/12\nSRC-IP-CIDR,192.168.0.0/16\nDOMAIN-SUFFIX,example.com\n",
        );
        assert_eq!(extract_ip_set(&cl.items), vec![Prefix::must("1.0.0.0/8"), Prefix::must("2400::/12")]);
        assert_eq!(static_destination_prefixes(&cl.items), None);
        let dom = snap("ads", "domain", "+.example.com\nexample.org\n");
        assert!(extract_ip_set(&dom.items).is_empty());
        assert_eq!(ProviderBehavior::parse("IPCIDR"), Some(ProviderBehavior::IpCidr));
        assert_eq!(ProviderBehavior::parse("nope"), None);
    }

    #[test]
    fn scope_prefixes_warn_for_providers_without_ip() {
        let a = snap("kite-bypass", "ipcidr", "10.0.0.0/8\n");
        let b = snap("ads", "domain", "example.com\n");
        let c = snap("kite-cn", "ipcidr", "1.0.1.0/24\n1.0.2.0/23\n");
        let providers: Vec<&dyn RuleProviderSource> = vec![&a, &b, &c];
        let (p, w) = scope_rule_set_prefixes(false, &providers, true);
        assert_eq!(p.len(), 3);
        assert_eq!(
            w,
            vec!["local.bypass-rule-set: no destination IP CIDR rules found in rule-provider: ads".to_string()]
        );
        // no WARN outside startup (sing-box logs it at startup only)
        assert!(scope_rule_set_prefixes(true, &providers, false).1.is_empty());
        let initial = vec![CidrDecision::new(Prefix::must("192.168.0.0/16"), Decision::PASS)];
        let (policy, _) = refresh_rule_set_policy(true, &initial, &providers, false).unwrap();
        let got: Vec<String> = policy.iter().map(|d| d.prefix.to_string()).collect();
        assert_eq!(got, ["1.0.1.0/24", "1.0.2.0/23", "10.0.0.0/8", "192.168.0.0/16"]);
        assert!(policy.iter().all(|d| d.action == Decision::PASS));
    }

    struct Backend {
        name: &'static str,
        fail_on: Option<usize>,
        calls: usize,
        rebuild: bool,
        current: Vec<CidrDecision>,
    }
    impl Backend {
        fn new(name: &'static str) -> Self {
            Backend { name, fail_on: None, calls: 0, rebuild: false, current: Vec::new() }
        }
    }
    impl PolicyBackend for Backend {
        fn name(&self) -> &str {
            self.name
        }
        fn apply(&mut self, policy: &[CidrDecision]) -> std::result::Result<(), String> {
            self.calls += 1;
            if self.fail_on == Some(self.calls) {
                return Err(format!("{} broke", self.name));
            }
            self.current = policy.to_vec();
            Ok(())
        }
        fn requires_rebuild(&self) -> bool {
            self.rebuild
        }
    }

    // sing-box protocol/ebpf/inbound_policy_test.go (applyRuleSetPolicyToBackends): versions move only
    // on change, a failure reverts earlier backends in LIFO order, a failed revert is inconsistent.
    #[test]
    fn backends_apply_in_order_and_revert() {
        let v1 = vec![i("10.0.0.0/8")];
        let v2 = vec![i("10.0.0.0/8"), i("192.0.2.0/24")];
        let (mut tc, mut cg) = (Backend::new("TC"), Backend::new("cgroup"));
        let mut st = BypassRuleSetState::default();
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &v1, &mut [&mut tc, &mut cg], |_| {})
            .unwrap();
        assert_eq!((st.policy_version, st.expected_version), (1, 1));
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &v1, &mut [&mut tc, &mut cg], |_| {})
            .unwrap();
        assert_eq!(st.policy_version, 1, "same policy: no new version");
        // cgroup fails: TC goes back to v1
        cg.fail_on = Some(cg.calls + 1);
        let e =
            apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &v2, &mut [&mut tc, &mut cg], |_| {})
                .unwrap_err();
        assert_eq!(e.0, "cgroup broke");
        assert_eq!(tc.current, v1);
        assert_eq!((st.policy_version, st.expected_version), (1, 2));
        assert!(!st.inconsistent);
        assert_eq!(st.backends["TC"], BackendVersion { version: 1, known: true });
        // cgroup fails and TC's revert fails too: inconsistent
        let mut sh = Backend::new("TC");
        let mut pr = Backend::new("packet_rewrite");
        pr.fail_on = Some(1);
        sh.fail_on = Some(2);
        let mut warns = Vec::new();
        let mut st = BypassRuleSetState::default();
        let e =
            apply_rule_set_policy_to_backends(&mut st, "shared.bypass-rule-set", &v2, &mut [&mut sh, &mut pr], |w| {
                warns.push(w)
            })
            .unwrap_err();
        assert_eq!(e.0, "shared.bypass-rule-set left inconsistent on: TC: packet_rewrite broke");
        assert!(st.inconsistent);
        assert_eq!(warns, vec!["shared.bypass-rule-set: revert TC: TC broke".to_string()]);
        assert!(!st.backends["TC"].known);
        // a backend that needs a rebuild after a failed apply marks the scope inconsistent
        let mut cg = Backend::new("cgroup");
        cg.fail_on = Some(1);
        cg.rebuild = true;
        let mut st = BypassRuleSetState::default();
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &v1, &mut [&mut cg], |_| {}).unwrap_err();
        assert!(st.inconsistent && !st.backends["cgroup"].known);
        assert_eq!(policy_backend_names(false, true, true), vec!["TC", "cgroup"]);
        assert_eq!(policy_backend_names(true, false, true), vec!["packet_rewrite"]);
    }

    fn pass(s: &str) -> CidrDecision {
        CidrDecision::new(Prefix::must(s), Decision::PASS)
    }

    /// A backend that records every apply in a shared log (`name` alone) and fails the listed calls.
    struct Logged<'a> {
        name: &'static str,
        fail: Vec<usize>,
        calls: usize,
        log: &'a std::cell::RefCell<Vec<&'static str>>,
    }
    impl<'a> Logged<'a> {
        fn new(name: &'static str, fail: &[usize], log: &'a std::cell::RefCell<Vec<&'static str>>) -> Self {
            Logged { name, fail: fail.to_vec(), calls: 0, log }
        }
    }
    impl PolicyBackend for Logged<'_> {
        fn name(&self) -> &str {
            self.name
        }
        fn apply(&mut self, _policy: &[CidrDecision]) -> std::result::Result<(), String> {
            self.calls += 1;
            self.log.borrow_mut().push(self.name);
            if self.fail.contains(&self.calls) {
                return Err(format!("{} failed", self.name));
            }
            Ok(())
        }
    }

    // inbound_policy.go:304-307 (e04d310): `reflect.DeepEqual(nil, []CIDRDecision{})` is false, so
    // the first apply of an empty policy moves the versions to 1; a second empty one does not.
    // Found by the B1 differential (config/tests/goref_bypass_rule_set.rs).
    #[test]
    fn first_empty_policy_moves_the_version_like_a_nil_expected_policy() {
        let mut state = BypassRuleSetState::default();
        apply_rule_set_policy_to_backends(&mut state, "local.bypass-rule-set", &[], &mut [], |_| {}).unwrap();
        assert_eq!((state.expected_version, state.policy_version), (1, 1));
        apply_rule_set_policy_to_backends(&mut state, "local.bypass-rule-set", &[], &mut [], |_| {}).unwrap();
        assert_eq!((state.expected_version, state.policy_version), (1, 1));
    }

    /// State with a confirmed `previous` policy at version 5 and every named backend at 5.
    fn state_at_5(previous: &[CidrDecision], backends: &[&str]) -> BypassRuleSetState {
        BypassRuleSetState {
            policy: previous.to_vec(),
            policy_version: 5,
            expected_policy: previous.to_vec(),
            expected_version: 5,
            expected_set: true,
            inconsistent: false,
            backends: backends.iter().map(|b| (b.to_string(), BackendVersion { version: 5, known: true })).collect(),
        }
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestRevertBypassCIDRBackendsRevertsMostRecentFirst
    #[test]
    fn test_revert_bypass_cidr_backends_reverts_most_recent_first() {
        let log = std::cell::RefCell::new(Vec::new());
        let (mut tc, mut cg, mut sh) =
            (Logged::new("TC", &[], &log), Logged::new("cgroup", &[], &log), Logged::new("shared", &[], &log));
        let mut last = Logged::new("last", &[1], &log);
        let mut st = BypassRuleSetState::default();
        let mut warned = 0;
        let e = apply_rule_set_policy_to_backends(
            &mut st,
            "local.bypass-rule-set",
            &[pass("10.0.0.0/8")],
            &mut [&mut tc, &mut cg, &mut sh, &mut last],
            |_| warned += 1,
        )
        .unwrap_err();
        assert_eq!(e.0, "last failed");
        assert_eq!(warned, 0, "no revert should fail in this case");
        assert_eq!(*log.borrow(), ["TC", "cgroup", "shared", "last", "shared", "cgroup", "TC"]);
        assert!(!st.inconsistent);
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestRevertBypassCIDRBackendsReportsEveryFailedPath
    #[test]
    fn test_revert_bypass_cidr_backends_reports_every_failed_path() {
        let log = std::cell::RefCell::new(Vec::new());
        let mut tc = Logged::new("TC", &[2], &log);
        let mut cg = Logged::new("cgroup", &[], &log);
        let mut sh = Logged::new("shared", &[2], &log);
        let mut last = Logged::new("last", &[1], &log);
        let mut st = BypassRuleSetState::default();
        let mut warned = Vec::new();
        let e = apply_rule_set_policy_to_backends(
            &mut st,
            "local.bypass-rule-set",
            &[pass("10.0.0.0/8")],
            &mut [&mut tc, &mut cg, &mut sh, &mut last],
            |w| warned.push(w),
        )
        .unwrap_err();
        // both failures reported, in revert order, although TC is tried after cgroup succeeded
        assert_eq!(e.0, "local.bypass-rule-set left inconsistent on: shared, TC: last failed");
        assert_eq!(
            warned,
            ["local.bypass-rule-set: revert shared: shared failed", "local.bypass-rule-set: revert TC: TC failed"]
        );
        assert!(st.inconsistent);
        assert!(!st.backends["shared"].known && !st.backends["TC"].known && st.backends["cgroup"].known);
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestApplyBypassCIDRPolicyRevertsAnEarlierBackendWhenALaterOneFails
    #[test]
    fn test_apply_bypass_cidr_policy_reverts_an_earlier_backend_when_a_later_one_fails() {
        let previous = vec![pass("10.0.0.0/8")];
        let next = vec![pass("192.168.0.0/16")];
        let mut tc = Backend::new("TC");
        tc.current = previous.clone();
        let mut cg = Backend::new("cgroup");
        cg.fail_on = Some(1);
        let mut st = state_at_5(&previous, &["TC"]);
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &next, &mut [&mut tc, &mut cg], |_| {})
            .unwrap_err();
        assert!(!st.inconsistent, "TC's own revert had no reason to fail");
        assert_eq!(st.policy, previous);
        assert_eq!(tc.current, previous, "TC reverted to the previous policy");
        assert_eq!(st.policy_version, 5, "a fully reverted attempt does not advance the version");
        assert_eq!(st.expected_version, 6);
        assert_eq!(st.backends["TC"], BackendVersion { version: 5, known: true });
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestApplyBypassCIDRPolicyLeavesBackendVersionOnFailedRevert
    #[test]
    fn test_apply_bypass_cidr_policy_leaves_backend_version_on_failed_revert() {
        let previous = vec![pass("10.0.0.0/8")];
        let next = vec![pass("192.168.0.0/16")];
        let mut tc = Backend::new("TC");
        tc.fail_on = Some(2); // the revert
        let mut cg = Backend::new("cgroup");
        cg.fail_on = Some(1);
        let mut st = state_at_5(&previous, &["TC"]);
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &next, &mut [&mut tc, &mut cg], |_| {})
            .unwrap_err();
        assert!(st.inconsistent);
        assert_eq!(st.policy_version, 5);
        // the last confirmed point (its own forward apply), not confirmed now
        assert_eq!(st.backends["TC"], BackendVersion { version: 6, known: false });
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestApplyBypassCIDRPolicyVersionUnchangedForIdenticalContent
    #[test]
    fn test_apply_bypass_cidr_policy_version_unchanged_for_identical_content() {
        let policy = vec![pass("192.168.0.0/16")];
        let mut tc = Backend::new("TC");
        let mut st = BypassRuleSetState::default();
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &policy, &mut [&mut tc], |_| {}).unwrap();
        let first = st.policy_version;
        assert_ne!(first, 0, "the first apply advances the version");
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &policy, &mut [&mut tc], |_| {}).unwrap();
        assert_eq!(st.policy_version, first);
        let changed = vec![pass("10.0.0.0/8")];
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &changed, &mut [&mut tc], |_| {}).unwrap();
        assert_eq!(st.policy_version, first + 1);
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestApplyBypassCIDRPolicySucceedsAcrossRealBackends
    // (the real TC backend replaced by the in-memory one)
    #[test]
    fn test_apply_bypass_cidr_policy_succeeds_across_backends() {
        let next = vec![pass("192.168.0.0/16")];
        let mut tc = Backend::new("TC");
        let mut st = state_at_5(&[], &["TC"]);
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &next, &mut [&mut tc], |_| {}).unwrap();
        assert_eq!(st.policy, next);
        assert!(!st.inconsistent);
        assert_eq!(st.policy_version, 6);
        assert_eq!(st.backends["TC"], BackendVersion { version: 6, known: true });
    }

    // sing-box protocol/ebpf/inbound_policy_test.go::TestBypassRuleSetExpectedVersionTracksTheLatestAttemptEvenOnFailure
    #[test]
    fn test_bypass_rule_set_expected_version_tracks_the_latest_attempt_even_on_failure() {
        let mut tc = Backend::new("TC");
        let mut cg = Backend::new("cgroup");
        cg.fail_on = Some(usize::MAX);
        let broken = |cg: &mut Backend| cg.fail_on = Some(cg.calls + 1);
        let mut st = BypassRuleSetState::default();
        let first = vec![pass("10.0.0.0/8")];
        broken(&mut cg);
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &first, &mut [&mut tc, &mut cg], |_| {})
            .unwrap_err();
        assert_eq!((st.expected_version, st.policy_version), (1, 0));
        let second = vec![pass("172.16.0.0/12")];
        broken(&mut cg);
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &second, &mut [&mut tc, &mut cg], |_| {})
            .unwrap_err();
        assert_eq!((st.expected_version, st.policy_version), (2, 0));
        // the cgroup backend goes away: the retry of the latest expected content succeeds
        apply_rule_set_policy_to_backends(&mut st, "local.bypass-rule-set", &second, &mut [&mut tc], |_| {}).unwrap();
        assert_eq!(st.policy_version, st.expected_version);
        assert_eq!(st.policy_version, 2);
        assert_eq!(st.policy, second);
    }

    /// A fake LPM set map that can fail the next insert/delete of a given prefix.
    #[derive(Default)]
    struct FakeSet {
        set: std::collections::BTreeSet<Prefix>,
        cap: u32,
        fail_insert: Option<Prefix>,
        fail_delete: Option<Prefix>,
        max_seen: usize,
        log: Vec<String>,
    }
    impl PrefixSetMap for FakeSet {
        fn capacity(&self) -> u32 {
            self.cap
        }
        fn insert(&mut self, p: &Prefix, no_exist: bool) -> std::result::Result<(), PrefixMapError> {
            self.log.push(format!("ins {p}"));
            if self.fail_insert == Some(*p) {
                return Err(PrefixMapError::Other(format!("insert {p} refused")));
            }
            if no_exist && self.set.contains(p) {
                return Err(PrefixMapError::Exist);
            }
            if !self.set.contains(p) && self.cap > 0 && self.set.len() >= self.cap as usize {
                return Err(PrefixMapError::Other("E2BIG".into()));
            }
            self.set.insert(*p);
            self.max_seen = self.max_seen.max(self.set.len());
            Ok(())
        }
        fn delete(&mut self, p: &Prefix) -> std::result::Result<(), PrefixMapError> {
            self.log.push(format!("del {p}"));
            if self.fail_delete == Some(*p) {
                return Err(PrefixMapError::Other(format!("delete {p} refused")));
            }
            if self.set.remove(p) {
                Ok(())
            } else {
                Err(PrefixMapError::NotExist)
            }
        }
    }
    fn pfx(v: &[&str]) -> Vec<Prefix> {
        v.iter().map(|s| Prefix::must(s)).collect()
    }
    fn fake(cap: u32, v: &[&str]) -> FakeSet {
        FakeSet { set: pfx(v).into_iter().collect(), cap, ..Default::default() }
    }

    // sing-box route/rule TestStaticPacketRuleSetWithdrawal intent, on the single map write path
    // (sing-ebpf policy_runtime.go::replaceCIDRPolicyMap): a withdrawn prefix is removed in
    // place and nothing else is written.
    #[test]
    fn static_packet_rule_set_withdrawal() {
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24"]);
        let next = pfx(&["10.0.0.0/8"]);
        let mut m = fake(0, &["10.0.0.0/8", "192.0.2.0/24"]);
        replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 0).unwrap();
        assert_eq!(m.set, next.iter().copied().collect());
        assert_eq!(m.log, vec!["del 192.0.2.0/24".to_string()]);
    }

    #[test]
    fn unchanged_set_writes_nothing() {
        let p = pfx(&["10.0.0.0/8"]);
        let mut m = fake(0, &["10.0.0.0/8"]);
        replace_cidr_policy_map_with_capacity(&mut m, &p, &p, 0).unwrap();
        assert!(m.log.is_empty());
    }

    // sing-ebpf rollbackCIDRPolicyMap: a failed removal deletes the additions and the map is back at
    // `current`.
    #[test]
    fn failure_rolls_back_to_current() {
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24"]);
        let next = pfx(&["10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"]);
        let mut m = fake(0, &["10.0.0.0/8", "192.0.2.0/24"]);
        m.fail_delete = Some(Prefix::must("192.0.2.0/24"));
        let before = m.set.clone();
        let e = replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 0).unwrap_err();
        assert!(!e.rollback_failed);
        assert_eq!(m.set, before);
        assert_eq!(
            m.log,
            [
                "ins 198.51.100.0/24",
                "ins 203.0.113.0/24",
                "del 192.0.2.0/24",
                "del 198.51.100.0/24",
                "del 203.0.113.0/24"
            ]
            .map(String::from)
            .to_vec()
        );
    }

    // a pre-deleted entry that cannot be put back leaves the map holding neither policy
    #[test]
    fn rollback_failure_marks_inconsistent() {
        let cur = pfx(&["192.0.2.0/24"]);
        let next = pfx(&["198.51.100.0/24"]);
        let mut m = fake(0, &["192.0.2.0/24"]);
        m.fail_delete = Some(cur[0]);
        assert!(!replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 0).unwrap_err().rollback_failed);
        struct NoInsert(FakeSet);
        impl PrefixSetMap for NoInsert {
            fn capacity(&self) -> u32 {
                self.0.cap
            }
            fn insert(&mut self, _p: &Prefix, _n: bool) -> std::result::Result<(), PrefixMapError> {
                Err(PrefixMapError::Other("E2BIG".into()))
            }
            fn delete(&mut self, p: &Prefix) -> std::result::Result<(), PrefixMapError> {
                self.0.delete(p)
            }
        }
        // V2d-1 (policy_runtime.go:200-219, 286-301): the addition fails first, nothing was added or
        // removed, so the rollback has nothing to undo and the map still holds `current`
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24"]);
        let mut f = NoInsert(fake(2, &["10.0.0.0/8", "192.0.2.0/24"]));
        let e = replace_cidr_policy_map_with_capacity(&mut f, &cur, &next, 2).unwrap_err();
        assert!(!e.rollback_failed, "{e}");
        assert_eq!(e.message, "E2BIG");
        assert_eq!(f.0.set, cur.iter().copied().collect());
        // a removal that fails after the addition, and a put-back that fails: neither policy
        // (rollbackCIDRPolicyMap puts the removed back first, then deletes the added)
        struct FailAfter(FakeSet, Prefix);
        impl PrefixSetMap for FailAfter {
            fn capacity(&self) -> u32 {
                0
            }
            fn insert(&mut self, p: &Prefix, n: bool) -> std::result::Result<(), PrefixMapError> {
                if !n {
                    return Err(PrefixMapError::Other(format!("put back {p} refused")));
                }
                self.0.insert(p, n)
            }
            fn delete(&mut self, p: &Prefix) -> std::result::Result<(), PrefixMapError> {
                if *p == self.1 {
                    return Err(PrefixMapError::Other(format!("delete {p} refused")));
                }
                self.0.delete(p)
            }
        }
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24"]);
        let mut f = FailAfter(fake(0, &["10.0.0.0/8", "192.0.2.0/24"]), Prefix::must("192.0.2.0/24"));
        let e = replace_cidr_policy_map_with_capacity(&mut f, &cur, &next, 0).unwrap_err();
        assert!(e.rollback_failed, "{e}");
        assert_eq!(e.message, "delete 192.0.2.0/24 refused\nput back 10.0.0.0/8 refused");
        assert_eq!(
            f.0.log,
            ["ins 198.51.100.0/24", "del 10.0.0.0/8", "del 198.51.100.0/24"].map(String::from).to_vec()
        );
        assert_eq!(f.0.set, pfx(&["192.0.2.0/24"]).into_iter().collect());
        // HA7-1: map.go:451-453 policyRollbackError.Unwrap() []error — two members for E.Expand
        assert_eq!(e.parts, vec!["delete 192.0.2.0/24 refused".to_string(), "put back 10.0.0.0/8 refused".to_string()]);
    }

    // HA7-1: policy_runtime.go:173/180 E.Cause around a policyRollbackError is one error (sing
    // common/exceptions/cause.go:3-14 Unwrap() error, not expanded by multi.go:39-47); :184
    // policyUpdateError(updateErr, E.Cause(rollbackErr, ...)) at the top level has two members.
    #[test]
    fn test_policy_update_error_members_ha7_1() {
        let inner = PolicyUpdateError::new("a".into(), Some("b".into()));
        assert_eq!(inner.parts, vec!["a".to_string(), "b".to_string()]);
        let wrapped = inner.cause("update TC IPv4 bypass CIDR map".into());
        assert!(wrapped.rollback_failed);
        assert!(wrapped.parts.is_empty());
        assert_eq!(wrapped.message, "update TC IPv4 bypass CIDR map: a\nb");
        assert!(PolicyUpdateError::new("a".into(), None).parts.is_empty());
    }

    // V2d-1: sing-ebpf @57b271b policy_runtime.go:192-244 `replaceCIDRPolicyMap` inserts every
    // addition before any removal, so a swap in a full map is refused (the kernel's ENOSPC, here the
    // fake's E2BIG) and rolled back to `current`; nothing is deleted first, whatever the capacity.
    #[test]
    fn test_replace_cidr_policy_map_full_map_is_refused_and_rolled_back() {
        let a = pfx(&["10.0.0.0/8", "172.16.0.0/12"]);
        let b = pfx(&["192.168.0.0/16", "100.64.0.0/10"]);
        let mut m = fake(2, &[]);
        replace_cidr_policy_map_with_capacity(&mut m, &[], &a, 2).unwrap();
        m.log.clear();
        let e = replace_cidr_policy_map_with_capacity(&mut m, &a, &b, 2).unwrap_err();
        assert!(!e.rollback_failed, "clean rollback: {e}");
        assert_eq!(e.message, "E2BIG");
        assert_eq!(m.set, a.iter().copied().collect());
        assert_eq!(m.log, ["ins 192.168.0.0/16"].map(String::from).to_vec(), "no removal before the additions");
        // room for one: the first addition goes in, the second is refused, the first is deleted again
        let mut m = fake(3, &["10.0.0.0/8", "172.16.0.0/12"]);
        let e = replace_cidr_policy_map_with_capacity(&mut m, &a, &b, 3).unwrap_err();
        assert_eq!(e.message, "E2BIG");
        assert!(!e.rollback_failed);
        assert_eq!(m.set, a.iter().copied().collect());
        assert_eq!(m.max_seen, 3);
        assert_eq!(m.log, ["ins 192.168.0.0/16", "ins 100.64.0.0/10", "del 192.168.0.0/16"].map(String::from).to_vec());
        // the same swap with room for both succeeds
        let mut m = fake(4, &["10.0.0.0/8", "172.16.0.0/12"]);
        replace_cidr_policy_map_with_capacity(&mut m, &a, &b, 4).unwrap();
        assert_eq!(m.set, b.iter().copied().collect());
        assert_eq!(m.max_seen, 4);
    }

    // V2d-1: policy_runtime.go:200-242: additions, then removals; an existing addition (EEXIST) and a
    // missing removal (ENOENT) are not errors; the capacity argument is not read.
    #[test]
    fn test_replace_cidr_policy_map_inserts_before_deleting() {
        let cur = pfx(&["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        let next = pfx(&["10.0.0.0/8", "100.64.0.0/10"]);
        let mut m = fake(4, &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 4).unwrap();
        assert_eq!(m.set, next.iter().copied().collect());
        assert_eq!(m.max_seen, 4);
        assert_eq!(m.log, ["ins 100.64.0.0/10", "del 172.16.0.0/12", "del 192.168.0.0/16"].map(String::from).to_vec());
        let mut same = fake(4, &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]);
        replace_cidr_policy_map(&mut same, &cur, &next).unwrap();
        assert_eq!((same.set, same.log), (m.set.clone(), m.log.clone()), "the capacity is not read");
        // already present addition and already missing removal
        let mut m = fake(0, &["100.64.0.0/10"]);
        replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 0).unwrap();
        assert_eq!(m.set, pfx(&["100.64.0.0/10"]).into_iter().collect());
        // unchanged: nothing touched
        let mut m = fake(1, &[]);
        m.fail_insert = Some(cur[0]);
        replace_cidr_policy_map_with_capacity(&mut m, &cur, &cur, 1).unwrap();
        assert!(m.log.is_empty());
    }

    // a failed rollback is reported with both errors and marks the backend for rebuild
    #[test]
    fn test_replace_cidr_policy_map_failed_rollback() {
        let cur = pfx(&["10.0.0.0/8"]);
        let next = pfx(&["192.168.0.0/16"]);
        let mut m = fake(0, &["10.0.0.0/8"]);
        m.fail_delete = Some(cur[0]);
        let e = replace_cidr_policy_map_with_capacity(&mut m, &cur, &next, 0).unwrap_err();
        // the addition was rolled back (deleted) cleanly
        assert!(!e.rollback_failed);
        assert_eq!(m.set, cur.iter().copied().collect());
        let mut m = fake(0, &["10.0.0.0/8"]);
        m.fail_delete = Some(cur[0]);
        m.fail_insert = None;
        // make the rollback delete of the added prefix fail as well
        struct Both(FakeSet);
        impl PrefixSetMap for Both {
            fn capacity(&self) -> u32 {
                0
            }
            fn insert(&mut self, p: &Prefix, n: bool) -> std::result::Result<(), PrefixMapError> {
                self.0.insert(p, n)
            }
            fn delete(&mut self, _p: &Prefix) -> std::result::Result<(), PrefixMapError> {
                Err(PrefixMapError::Other("EPERM".into()))
            }
        }
        let mut both = Both(m);
        let e = replace_cidr_policy_map_with_capacity(&mut both, &cur, &next, 0).unwrap_err();
        assert!(e.rollback_failed);
        assert_eq!(e.message, "EPERM\nEPERM");
    }

    // sing-ebpf policy_runtime.go::replaceDualStackCIDRPolicy: IPv6 first; an IPv4 failure puts IPv6
    // back; the error names the scope, family and policy.
    #[test]
    fn test_replace_dual_stack_cidr_policy() {
        use crate::policy::DualStackCidrPrefixes;
        let cur = DualStackCidrPrefixes { ipv4: pfx(&["10.0.0.0/8"]), ipv6: pfx(&["2001:db8::/32"]) };
        let next = DualStackCidrPrefixes { ipv4: pfx(&["192.168.0.0/16"]), ipv6: pfx(&["fd00::/8"]) };
        let (mut m4, mut m6) = (fake(0, &["10.0.0.0/8"]), fake(0, &["2001:db8::/32"]));
        assert!(!replace_dual_stack_cidr_policy(&mut m4, &mut m6, &cur, &cur, "TC ", "bypass CIDR").unwrap());
        m4.fail_insert = Some(next.ipv4[0]);
        let e = replace_dual_stack_cidr_policy(&mut m4, &mut m6, &cur, &next, "TC ", "bypass CIDR").unwrap_err();
        assert_eq!(e.message, "update TC IPv4 bypass CIDR map: insert 192.168.0.0/16 refused");
        assert!(!e.rollback_failed);
        assert_eq!(m6.set, cur.ipv6.iter().copied().collect(), "IPv6 put back");
        assert_eq!(m4.set, cur.ipv4.iter().copied().collect());
        m4.fail_insert = None;
        assert!(replace_dual_stack_cidr_policy(&mut m4, &mut m6, &cur, &next, "TC ", "bypass CIDR").unwrap());
        assert_eq!(m6.set, next.ipv6.iter().copied().collect());
        // IPv6 failure: IPv4 untouched
        let (mut m4, mut m6) = (fake(0, &["10.0.0.0/8"]), fake(0, &["2001:db8::/32"]));
        m6.fail_insert = Some(next.ipv6[0]);
        let e = replace_dual_stack_cidr_policy(&mut m4, &mut m6, &cur, &next, "", "bypass CIDR").unwrap_err();
        assert_eq!(e.message, "update IPv6 bypass CIDR map: insert fd00::/8 refused");
        assert_eq!(m4.set, cur.ipv4.iter().copied().collect());
    }

    // sing-ebpf tc.go::updateDestinationCIDRPolicy capacity guard (and the cgroup / shared-network texts)
    #[test]
    fn test_destination_cidr_capacity_guard() {
        use crate::consts::MAX_DESTINATION_CIDR_POLICY_ENTRIES as MAX;
        use crate::policy::DualStackCidrPrefixes;
        let v4: Vec<Prefix> = (0..=MAX as u32)
            .map(|i| Prefix::new(std::net::IpAddr::from((10u32 << 24 | i * 4).to_be_bytes()), 32).unwrap())
            .collect();
        let over = DualStackCidrPrefixes { ipv4: v4.clone(), ipv6: vec![] };
        let fits = DualStackCidrPrefixes { ipv4: v4[..MAX].to_vec(), ipv6: vec![] };
        assert!(check_destination_cidr_capacity(BypassBackendKind::Tc, &fits).is_ok());
        assert_eq!(
            check_destination_cidr_capacity(BypassBackendKind::Tc, &over).unwrap_err().0,
            "TC eBPF bypass CIDR policy exceeds map capacity"
        );
        assert_eq!(
            check_destination_cidr_capacity(BypassBackendKind::Cgroup, &over).unwrap_err().0,
            "eBPF cgroup bypass CIDR policy exceeds map capacity"
        );
        assert_eq!(
            check_destination_cidr_capacity(BypassBackendKind::SharedNetwork, &over).unwrap_err().0,
            "shared-network bypass CIDR policy exceeds eBPF map capacity"
        );
    }

    /// RB: a [`FakeSet`] with a batch command that writes in order and stops at the first error (the
    /// kernel's `generic_map_update_batch` / `generic_map_delete_batch`), or reports `count`.
    #[derive(Default)]
    struct BatchSet {
        inner: FakeSet,
        count: Option<u32>,
    }
    impl PrefixSetMap for BatchSet {
        fn capacity(&self) -> u32 {
            self.inner.cap
        }
        fn insert(&mut self, p: &Prefix, no_exist: bool) -> std::result::Result<(), PrefixMapError> {
            self.inner.insert(p, no_exist)
        }
        fn delete(&mut self, p: &Prefix) -> std::result::Result<(), PrefixMapError> {
            self.inner.delete(p)
        }
        fn insert_batch(
            &mut self,
            ps: &[Prefix],
            no_exist: bool,
        ) -> Option<(u32, std::result::Result<(), PrefixMapError>)> {
            self.inner.log.push(format!("batch ins {}", ps.len()));
            if let Some(n) = self.count {
                return Some((n, Ok(())));
            }
            for (i, p) in ps.iter().enumerate() {
                let len = self.inner.log.len();
                let r = self.inner.insert(p, no_exist);
                self.inner.log.truncate(len);
                if let Err(e) = r {
                    let e = match e {
                        PrefixMapError::Other(t) => PrefixMapError::Other(format!("batch update: {t}")),
                        e => e,
                    };
                    return Some((i as u32, Err(e)));
                }
            }
            Some((ps.len() as u32, Ok(())))
        }
        fn delete_batch(&mut self, ps: &[Prefix]) -> Option<(u32, std::result::Result<(), PrefixMapError>)> {
            self.inner.log.push(format!("batch del {}", ps.len()));
            if let Some(n) = self.count {
                return Some((n, Ok(())));
            }
            for (i, p) in ps.iter().enumerate() {
                let len = self.inner.log.len();
                let r = self.inner.delete(p);
                self.inner.log.truncate(len);
                if let Err(e) = r {
                    let e = match e {
                        PrefixMapError::Other(t) => PrefixMapError::Other(format!("batch delete: {t}")),
                        e => e,
                    };
                    return Some((i as u32, Err(e)));
                }
            }
            Some((ps.len() as u32, Ok(())))
        }
    }

    fn batch_set(v: &[&str]) -> BatchSet {
        let mut m = BatchSet::default();
        m.inner.set = pfx(v).into_iter().collect();
        m
    }

    // RB1 (c3 r28): sing-ebpf 57b271b policy_runtime.go:200-202, :222-223 — a map with a batch
    // command takes the additions and then the removals as one batch each, no entry written alone.
    #[test]
    fn rb1_replace_cidr_policy_map_goes_through_the_batch_command() {
        let mut m = batch_set(&["10.0.0.0/8", "192.0.2.0/24"]);
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24"]);
        let next = pfx(&["10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"]);
        replace_cidr_policy_map(&mut m, &cur, &next).unwrap();
        assert_eq!(m.inner.log, ["batch ins 2", "batch del 1"]);
        assert_eq!(m.inner.set, next.iter().copied().collect());
    }

    // RB2: policy_runtime.go:206-218 — a batch stopped by EEXIST keeps what it processed as added and
    // writes the rest per entry (BPF_NOEXIST), skipping existing keys; a later failure rolls back only
    // what this update added (the key that already existed stays).
    #[test]
    fn rb2_batch_eexist_falls_back_per_entry_and_rolls_back_only_the_added() {
        let mut m = batch_set(&["192.0.2.0/24"]);
        let next = pfx(&["10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]);
        m.inner.fail_insert = Some(Prefix::must("203.0.113.0/24"));
        let e = replace_cidr_policy_map(&mut m, &[], &next).unwrap_err();
        assert_eq!(
            m.inner.log,
            [
                "batch ins 4",
                "ins 192.0.2.0/24",
                "ins 198.51.100.0/24",
                "ins 203.0.113.0/24",
                "del 10.0.0.0/8",
                "del 198.51.100.0/24",
            ]
        );
        assert_eq!(e.message, "insert 203.0.113.0/24 refused");
        assert!(!e.rollback_failed);
        assert_eq!(m.inner.set, pfx(&["192.0.2.0/24"]).into_iter().collect());
    }

    // RB3: policy_runtime.go:207-209 — any other batch error rolls back what the batch processed and
    // keeps the batch command's text (`batch update: <err>`, cilium map.go:1434).
    #[test]
    fn rb3_batch_error_rolls_back_the_processed_prefix() {
        let mut m = batch_set(&[]);
        m.inner.fail_insert = Some(Prefix::must("192.0.2.0/24"));
        let e = replace_cidr_policy_map(&mut m, &[], &pfx(&["10.0.0.0/8", "192.0.2.0/24"])).unwrap_err();
        assert_eq!(m.inner.log, ["batch ins 2", "del 10.0.0.0/8"]);
        assert_eq!(e.message, "batch update: insert 192.0.2.0/24 refused");
        assert!(m.inner.set.is_empty());
    }

    // RB4: policy_runtime.go:203-205, :224-226 — a batch reporting more than it was given is an
    // error of its own, without a rollback.
    #[test]
    fn rb4_batch_count_beyond_the_request_is_refused() {
        let mut m = batch_set(&["192.0.2.0/24"]);
        m.count = Some(3);
        let e = replace_cidr_policy_map(&mut m, &[], &pfx(&["10.0.0.0/8", "198.51.100.0/24"])).unwrap_err();
        assert_eq!((e.message.as_str(), e.rollback_failed), ("invalid eBPF batch update count: 3", false));
        assert_eq!(m.inner.log, ["batch ins 2"]);
        let mut m = batch_set(&["192.0.2.0/24"]);
        m.count = Some(2);
        let e = replace_cidr_policy_map(&mut m, &pfx(&["192.0.2.0/24"]), &[]).unwrap_err();
        assert_eq!(e.message, "invalid eBPF batch delete count: 2");
        assert_eq!(m.inner.log, ["batch del 1"]);
    }

    // RB5: policy_runtime.go:227-242 — a batch delete stopped by ENOENT keeps what it processed as
    // removed and deletes the rest per entry (missing keys skipped); a later failure puts back the
    // removed keys and deletes the added ones (rollbackCIDRPolicyMap, :286-301).
    #[test]
    fn rb5_batch_delete_enoent_falls_back_and_a_failure_rolls_both_back() {
        let mut m = batch_set(&["10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"]);
        let cur = pfx(&["10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]);
        m.inner.fail_delete = Some(Prefix::must("203.0.113.0/24"));
        let e = replace_cidr_policy_map(&mut m, &cur, &pfx(&["100.64.0.0/10"])).unwrap_err();
        assert_eq!(
            m.inner.log,
            [
                "batch ins 1",
                "batch del 4",
                "del 192.0.2.0/24",
                "del 198.51.100.0/24",
                "del 203.0.113.0/24",
                "ins 10.0.0.0/8",
                "ins 198.51.100.0/24",
                "del 100.64.0.0/10",
            ]
        );
        assert_eq!(e.message, "delete 203.0.113.0/24 refused");
        assert_eq!(m.inner.set, pfx(&["10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"]).into_iter().collect());
    }
}
