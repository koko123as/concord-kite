//! The shared packet-rewrite backend's state machine (B6, `SharedPacketRewriteBackend`): the
//! configuration checks and the first control value of `PrepareSharedPacketRewrite`, and the
//! control's lifecycle — enable, disable, invalidate after a failed rollback, close — with the
//! usable / closed gates every other operation goes through.
//!
//! sing-ebpf @57b271b `internal/core/shared_network_backend.go` and `map.go::{validateMapCapacity,
//! backendHealth}`. Loading the objects and populating the maps (`prepareSharedNetworkRuntime`,
//! `populateCompiledPolicyMaps`) are the production side's; the value in memory is what the next
//! write publishes, the way [`crate::control::TcControlState`] does it for the TC backend.
//!
//! Behaviour list (one test each, in `shared_backend_tests.rs`):
//!
//! | # | behaviour | Go source |
//! |---|---|---|
//! | SB1 | a proxy or bypass capacity of 0 or above `1 << 20` is `invalid shared-network <proxy\|bypass> map capacity: <n>` | shared_network_backend.go:91-98, map.go:419-424 |
//! | SB2 | more than 1024 include or exclude source MACs is `shared-network source MAC policy exceeds eBPF map capacity` | shared_network_backend.go:99-102 |
//! | SB3 | listener port 0 is `missing shared-network listener port` | shared_network_backend.go:103-105 |
//! | SB4 | the UDP timeout error is returned as is (after the capacity, MAC and port checks) | shared_network_backend.go:106-109 |
//! | SB5 | each redirect prefix is masked, then `ValidateRedirectPrefix`d | shared_network_backend.go:110-121 |
//! | SB6 | neither redirect prefix is `missing shared-network redirect address` | shared_network_backend.go:122-124 |
//! | SB7 | the first control: port, UDP seconds, the flags from the policy vector (IPv4/IPv6 from which redirect prefix is set; no host / bypass / cache flag yet), the token prefixes and bits, disabled | shared_network_backend.go:187-209 |
//! | SB8 | Enable needs a usable backend, sets enabled = 1 and restores it when the write fails | shared_network_backend.go:371-387 |
//! | SB9 | Disable on a closed backend writes nothing; otherwise sets enabled = 0 even when a rebuild is required, restoring it on a failed write | shared_network_backend.go:407-423 |
//! | SB10 | invalidate: records `shared-network backend requires rebuild after failed <op> rollback`, publishes enabled = 0 and returns cause, `disable unusable shared-network backend: <e>` (if that write failed) and the marker, joined | shared_network_backend.go:393-405, map.go:436-439 |
//! | SB11 | requireUsable: closed is EBADF before the rebuild marker | shared_network_backend.go:389-391, map.go:430-435 |
//! | SB12 | Close: a closed backend writes nothing; otherwise one best-effort enabled = 0 write (its error dropped), then closed | shared_network_backend.go:505-551 |
//! | SB13 | the program descriptors are visible while open, even when a rebuild is required; the programs themselves only while usable | shared_network_backend.go:425-471 |
//! | SB14 | updatePolicyFlagsLocked keeps the new flags in memory when the write fails; Prepare reports it as `initialize shared-network control: <e>` | shared_network_policy_runtime.go:255-277, shared_network_backend.go:228-235 |
//! | SB15 | KnownFlowUsage is the flows userspace tracks against the proxy capacity | shared_network_backend.go:480-494 |
//! | SB16 | RequiresRebuild / IsClosed report the health marker and the closed state | shared_network_backend.go:553-572 |
//!
//! Divergences (推断):
//! - SB1: Go ranges over a map, so when both capacities are invalid either message may come first;
//!   here proxy is always checked first.
//! - SB12: Go's Close also clears the policy and flow bookkeeping; those live in the callers'
//!   structures here ([`crate::shared_flow_release::FlowBook`], [`SharedPolicyState`]) and are
//!   dropped with them.

use core_ebpf_abi::policy_vector::PolicyVector;
use core_ebpf_abi::shared_network::SharedControl;
use core_ebpf_config::maintenance::MapUsage;
use core_ebpf_config::redirect::validate_redirect_prefix;
use core_ebpf_config::Prefix;
use std::net::IpAddr;

use crate::config::MAX_CONFIGURABLE_MAP_CAPACITY;
use crate::error::{join, KernelError};
use crate::shared_network::udp_timeout_seconds;
use crate::shared_network_policy::{policy_flags, SharedPolicyState, MAX_SOURCE_MAC_POLICY_ENTRIES};
use crate::{TcError, TcErrorKind};

/// The `shared_control` map, key 0. Production writes the BPF map.
pub trait SharedControlWriter {
    fn write_control(&mut self, control: &SharedControl) -> Result<(), KernelError>;
}

/// What `PrepareSharedPacketRewrite` checks before it loads anything, and the counts of the
/// compiled policy its first control flags come from.
#[derive(Debug, Clone, Default)]
pub struct SharedPrepareConfig {
    pub redirect_ipv4: Option<Prefix>,
    pub redirect_ipv6: Option<Prefix>,
    pub listener_port: u16,
    /// Go `time.Duration`
    pub udp_timeout_ns: i64,
    pub enable_tcp: bool,
    pub enable_udp: bool,
    pub proxy_capacity: u32,
    pub bypass_capacity: u32,
    pub shared_default_bypass: bool,
    /// include / exclude source CIDRs, both families
    pub include_source: usize,
    pub exclude_source: usize,
    pub include_source_mac: usize,
    pub exclude_source_mac: usize,
    pub force_ipv4: usize,
    pub force_ipv6: usize,
}

/// map.go:419-424 `validateMapCapacity`.
fn validate_map_capacity(name: &str, capacity: u32) -> Result<(), TcError> {
    if capacity == 0 || capacity > MAX_CONFIGURABLE_MAP_CAPACITY {
        return Err(TcError::invalid(format!("invalid {name} map capacity: {capacity}")));
    }
    Ok(())
}

fn redirect(prefix: Option<Prefix>) -> Result<Option<Prefix>, TcError> {
    match prefix {
        None => Ok(None),
        Some(p) => {
            let p = p.masked();
            validate_redirect_prefix(&p).map_err(|e| TcError::invalid(e.0))?;
            Ok(Some(p))
        }
    }
}

/// shared_network_backend.go:88-124 and :187-209: the checks, then the first control value.
pub fn prepare_control(config: &SharedPrepareConfig) -> Result<SharedControl, TcError> {
    validate_map_capacity("shared-network proxy", config.proxy_capacity)?;
    validate_map_capacity("shared-network bypass", config.bypass_capacity)?;
    if config.include_source_mac > MAX_SOURCE_MAC_POLICY_ENTRIES
        || config.exclude_source_mac > MAX_SOURCE_MAC_POLICY_ENTRIES
    {
        return Err(TcError::invalid("shared-network source MAC policy exceeds eBPF map capacity"));
    }
    if config.listener_port == 0 {
        return Err(TcError::invalid("missing shared-network listener port"));
    }
    let udp_timeout_seconds = udp_timeout_seconds(config.udp_timeout_ns).map_err(TcError::invalid)?;
    let ipv4 = redirect(config.redirect_ipv4)?;
    let ipv6 = redirect(config.redirect_ipv6)?;
    if ipv4.is_none() && ipv6.is_none() {
        return Err(TcError::invalid("missing shared-network redirect address"));
    }
    let mut control = SharedControl {
        listener_port: config.listener_port,
        udp_timeout_seconds,
        flags: PolicyVector {
            enable_tcp: config.enable_tcp,
            enable_udp: config.enable_udp,
            enable_ipv4: ipv4.is_some(),
            enable_shared_ipv6: ipv6.is_some(),
            shared_default_bypass: config.shared_default_bypass,
            include_source: config.include_source > 0,
            exclude_source: config.exclude_source > 0,
            include_source_mac: config.include_source_mac > 0,
            exclude_source_mac: config.exclude_source_mac > 0,
            force_intercept_ipv4: config.force_ipv4 > 0,
            force_intercept_ipv6: config.force_ipv6 > 0,
            ..Default::default()
        }
        .shared_flags(),
        ..Default::default()
    };
    if let Some(p) = ipv4 {
        if let IpAddr::V4(a) = p.addr() {
            control.token_ipv4_prefix = a.octets();
            control.token_ipv4_prefix_bits = p.bits();
        }
    }
    if let Some(p) = ipv6 {
        if let IpAddr::V6(a) = p.addr() {
            control.token_ipv6_prefix = a.octets();
            control.token_ipv6_prefix_bits = p.bits();
        }
    }
    Ok(control)
}

fn write(w: &mut dyn SharedControlWriter, control: &SharedControl) -> Result<(), TcError> {
    // updateMap returns the bare errno (map.go:98-104, 398-415)
    w.write_control(control).map_err(|e| TcError::kernel(e.message))
}

/// The control and health half of `SharedPacketRewriteBackend`.
#[derive(Debug, Clone)]
pub struct SharedBackendState {
    control: SharedControl,
    /// `health.rebuildRequired`
    rebuild_required: Option<TcError>,
    /// `runtime == nil`
    closed: bool,
    proxy_capacity: u32,
}

impl SharedBackendState {
    pub fn new(control: SharedControl, proxy_capacity: u32) -> Self {
        Self { control, rebuild_required: None, closed: false, proxy_capacity }
    }

    pub fn control(&self) -> &SharedControl {
        &self.control
    }

    /// `updateControl`: a closed backend has no map (errBackendClosed).
    fn publish(&self, w: &mut dyn SharedControlWriter) -> Result<(), TcError> {
        if self.closed {
            return Err(TcError::closed());
        }
        write(w, &self.control)
    }

    /// requireUsableLocked
    pub fn require_usable(&self) -> Result<(), TcError> {
        if self.closed {
            return Err(TcError::closed());
        }
        match &self.rebuild_required {
            Some(e) => Err(e.clone()),
            None => Ok(()),
        }
    }

    /// RequiresRebuild
    pub fn requires_rebuild(&self) -> bool {
        self.rebuild_required.is_some()
    }

    /// IsClosed
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Enable
    pub fn enable(&mut self, w: &mut dyn SharedControlWriter) -> Result<(), TcError> {
        self.require_usable()?;
        let previous = self.control.enabled;
        self.control.enabled = 1;
        if let Err(e) = self.publish(w) {
            self.control.enabled = previous;
            return Err(e);
        }
        Ok(())
    }

    /// Disable
    pub fn disable(&mut self, w: &mut dyn SharedControlWriter) -> Result<(), TcError> {
        if self.closed {
            return Ok(());
        }
        let previous = self.control.enabled;
        self.control.enabled = 0;
        if let Err(e) = self.publish(w) {
            self.control.enabled = previous;
            return Err(e);
        }
        Ok(())
    }

    /// invalidateLocked
    pub fn invalidate(&mut self, w: &mut dyn SharedControlWriter, operation: &str, cause: TcError) -> TcError {
        let rebuild = TcError::new(
            TcErrorKind::RebuildRequired,
            format!("shared-network backend requires rebuild after failed {operation} rollback"),
        );
        self.rebuild_required = Some(rebuild.clone());
        self.control.enabled = 0;
        let disable = self.publish(w).err().map(|e| e.cause("disable unusable shared-network backend"));
        let mut joined = join([Some(cause), disable, Some(rebuild)]).expect("cause is present");
        joined.kind = TcErrorKind::RebuildRequired;
        joined
    }

    /// updatePolicyFlagsLocked: the flags stay in memory when the write fails.
    pub fn update_policy_flags(
        &mut self,
        w: &mut dyn SharedControlWriter,
        policy: &SharedPolicyState,
    ) -> Result<(), TcError> {
        self.control.flags = policy_flags(self.control.flags, policy);
        self.publish(w)
    }

    /// `b.control.Flags = oldFlags` (shared_network_policy_runtime.go:142, 218): the flags put back
    /// in memory after a failed publish, unpublished.
    pub fn restore_flags(&mut self, flags: u32) {
        self.control.flags = flags;
    }

    /// Prepare's last control step (shared_network_backend.go:228-235): record the initial
    /// bypass counts and publish the policy flags.
    pub fn initialize_policy(
        &mut self,
        w: &mut dyn SharedControlWriter,
        policy: &SharedPolicyState,
    ) -> Result<(), TcError> {
        self.update_policy_flags(w, policy).map_err(|e| e.cause("initialize shared-network control"))
    }

    /// Close: one best-effort disable write, then closed. Returns whether this call closed it.
    pub fn close(&mut self, w: &mut dyn SharedControlWriter) -> bool {
        if self.closed {
            return false;
        }
        self.control.enabled = 0;
        let _ = self.publish(w);
        self.closed = true;
        true
    }

    /// IngressProgramFD / EgressProgramFD: the descriptor while open.
    pub fn program_fd(&self, fd: i32) -> i32 {
        if self.closed {
            -1
        } else {
            fd
        }
    }

    /// IngressProgram / EgressProgram: the program only while usable.
    pub fn program_usable(&self) -> bool {
        self.require_usable().is_ok()
    }

    /// KnownFlowUsage
    pub fn known_flow_usage(&self, tracked_flows: usize) -> MapUsage {
        MapUsage { entries: tracked_flows as u32, capacity: self.proxy_capacity }
    }
}

#[cfg(test)]
#[path = "shared_backend_tests.rs"]
mod tests;
