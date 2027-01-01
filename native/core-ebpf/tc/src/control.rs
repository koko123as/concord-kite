//! The `tc_control` value and its writes, each rolled back in memory when the map write fails.
//!
//! sing-ebpf `internal/core/tc.go`: `TCBackend.{updateControlLocked, Enable, Disable,
//! SetRoutingMark, SetDeliveryTarget, SetNetworkGeneration, requireUsableLocked, invalidateLocked,
//! RequiresRebuild, IsClosed}` and `map.go::backendHealth`. The value in memory is what the next
//! write publishes, so it must equal the map after every operation: a failed write restores it.
//! When even a rollback fails the backend is invalidated: the data path is switched off and every
//! later operation is refused until a rebuild.

use core_ebpf_abi::tc::{flag, TcBypassPolicy, TcControl, DELIVERY_PEER};

use crate::config::normalize_network_generation;
use crate::error::{ebpf_operation_error, join, KernelError};
use crate::{TcError, TcErrorKind};

/// The two control maps (`tc_control`, `tc_bypass_marks`), key 0 of each. Production is
/// [`crate::sys::MapControlWriter`].
pub trait ControlWriter {
    fn write_bypass_policy(&mut self, policy: &TcBypassPolicy) -> Result<(), KernelError>;
    fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError>;
}

/// The control half of `TCBackend`.
#[derive(Debug, Clone)]
pub struct TcControlState {
    control: TcControl,
    bypass_policy: TcBypassPolicy,
    bypass_policy_pending: bool,
    /// `health.rebuildRequired`
    rebuild_required: Option<TcError>,
    /// `runtime == nil`
    closed: bool,
    /// `peerProgramLoaded(b.sharedRedirect)`
    peer_redirect_available: bool,
}

impl TcControlState {
    /// The state `prepareTC` creates: the bypass policy is written with the first control update.
    pub fn new(control: TcControl, bypass_policy: TcBypassPolicy, peer_redirect_available: bool) -> Self {
        Self {
            control,
            bypass_policy,
            bypass_policy_pending: true,
            rebuild_required: None,
            closed: false,
            peer_redirect_available,
        }
    }

    pub fn control(&self) -> &TcControl {
        &self.control
    }

    pub fn flags(&self) -> u32 {
        self.control.flags
    }

    /// selection.go: TCP / UDP paths of this load.
    pub fn tcp_enabled(&self) -> bool {
        self.control.flags & flag::TCP != 0
    }

    pub fn udp_enabled(&self) -> bool {
        self.control.flags & flag::UDP != 0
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

    /// Close's `runtime = nil`: later operations report a closed backend.
    pub fn mark_closed(&mut self) {
        self.closed = true;
    }

    /// updateControlLocked: the pending bypass policy first (once), then the control value.
    pub fn publish(&mut self, w: &mut dyn ControlWriter) -> Result<(), TcError> {
        if self.bypass_policy_pending {
            w.write_bypass_policy(&self.bypass_policy)
                .map_err(|e| ebpf_operation_error("update TC eBPF bypass mark policy", &e))?;
            self.bypass_policy_pending = false;
        }
        w.write_control(&self.control).map_err(|e| ebpf_operation_error("update TC eBPF control", &e))
    }

    /// One control change: apply `change`, publish, and put the previous value back when the
    /// write fails (each upstream setter restores the field it changed; the whole value is the
    /// same thing under the backend lock).
    pub fn update(&mut self, w: &mut dyn ControlWriter, change: impl FnOnce(&mut TcControl)) -> Result<(), TcError> {
        let previous = self.control;
        change(&mut self.control);
        if let Err(e) = self.publish(w) {
            self.control = previous;
            return Err(e);
        }
        Ok(())
    }

    /// A control change kept in memory without publishing it: what an upstream setter leaves in
    /// `b.control` when its put-back fails and it invalidates (sing-ebpf tc.go:1155-1186,
    /// 1229-1264 set the flags before `updateControlLocked` and do not restore them on that path),
    /// so the invalidate's disable write carries the new flags.
    pub fn set_unpublished(&mut self, change: impl FnOnce(&mut TcControl)) {
        change(&mut self.control);
    }

    /// invalidateLocked: record that a rollback failed, switch the data path off and return the
    /// cause joined with the disable failure (if any) and the rebuild marker.
    pub fn invalidate(&mut self, w: &mut dyn ControlWriter, operation: &str, cause: TcError) -> TcError {
        let rebuild = TcError::new(
            TcErrorKind::RebuildRequired,
            format!("TC backend requires rebuild after failed {operation} rollback"),
        );
        self.rebuild_required = Some(rebuild.clone());
        self.control.enabled = 0;
        let disable = self.publish(w).err().map(|e| e.cause("disable unusable TC backend"));
        let mut joined = join([Some(cause), disable, Some(rebuild)]).expect("cause is present");
        joined.kind = TcErrorKind::RebuildRequired;
        joined
    }

    /// Enable
    pub fn enable(&mut self, w: &mut dyn ControlWriter) -> Result<(), TcError> {
        self.require_usable()?;
        self.update(w, |c| c.enabled = 1)
    }

    /// Disable: a closed backend is already off; an unusable one may still be switched off.
    pub fn disable(&mut self, w: &mut dyn ControlWriter) -> Result<(), TcError> {
        if self.closed {
            return Ok(());
        }
        self.update(w, |c| c.enabled = 0)
    }

    /// SetRoutingMark
    pub fn set_routing_mark(&mut self, w: &mut dyn ControlWriter, mark: u32) -> Result<(), TcError> {
        if mark == 0 {
            return Err(TcError::invalid("invalid TC eBPF routing mark"));
        }
        self.require_usable()?;
        self.update(w, |c| c.routing_mark = mark)
    }

    /// SetDeliveryTarget: the forwarding mode with the pair it was verified on.
    pub fn set_delivery_target(
        &mut self,
        w: &mut dyn ControlWriter,
        interface_index: u32,
        hardware_address: [u8; 6],
        peer: bool,
        private_lookup: bool,
    ) -> Result<(), TcError> {
        self.require_usable()?;
        if interface_index & DELIVERY_PEER != 0 {
            return Err(TcError::invalid("invalid TC delivery interface index"));
        }
        let mut ifindex = interface_index;
        if peer {
            if interface_index == 0 || !self.peer_redirect_available {
                return Err(TcError::invalid("TC peer redirection is unavailable"));
            }
            ifindex |= DELIVERY_PEER;
        }
        self.update(w, |c| {
            c.flags &= !flag::PRIVATE_LOOKUP;
            if private_lookup && c.flags & flag::UDP != 0 {
                c.flags |= flag::PRIVATE_LOOKUP;
            }
            c.delivery_ifindex = ifindex;
            c.delivery_mac = hardware_address;
        })
    }

    /// SetDeliveryInterface
    pub fn set_delivery_interface(
        &mut self,
        w: &mut dyn ControlWriter,
        interface_index: u32,
        hardware_address: [u8; 6],
    ) -> Result<(), TcError> {
        self.set_delivery_target(w, interface_index, hardware_address, false, false)
    }

    /// SetNetworkGeneration: existing assignments stay for asynchronous reclaim but stop matching.
    pub fn set_network_generation(&mut self, w: &mut dyn ControlWriter, generation: u32) -> Result<(), TcError> {
        let generation = normalize_network_generation(generation);
        self.require_usable()?;
        self.update(w, |c| c.network_generation = generation)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Records the values written; `fail_control` / `fail_bypass` make the next N writes fail.
    #[derive(Default)]
    pub(crate) struct FakeWriter {
        pub controls: Vec<TcControl>,
        pub bypass: Vec<TcBypassPolicy>,
        pub fail_control: usize,
        pub fail_bypass: usize,
    }

    impl ControlWriter for FakeWriter {
        fn write_bypass_policy(&mut self, policy: &TcBypassPolicy) -> Result<(), KernelError> {
            if self.fail_bypass > 0 {
                self.fail_bypass -= 1;
                return Err(KernelError::other("bypass write failed"));
            }
            self.bypass.push(*policy);
            Ok(())
        }
        fn write_control(&mut self, control: &TcControl) -> Result<(), KernelError> {
            if self.fail_control > 0 {
                self.fail_control -= 1;
                return Err(KernelError::other("control write failed"));
            }
            self.controls.push(*control);
            Ok(())
        }
    }

    pub(crate) fn state(flags: u32) -> TcControlState {
        TcControlState::new(
            TcControl { flags, network_generation: 1, ..Default::default() },
            TcBypassPolicy::default(),
            false,
        )
    }

    #[test]
    fn bypass_policy_is_written_once_before_the_control() {
        let mut s = state(0);
        let mut w = FakeWriter { fail_bypass: 1, ..Default::default() };
        let e = s.publish(&mut w).unwrap_err();
        assert_eq!(e.message, "update TC eBPF bypass mark policy: bypass write failed");
        assert!(w.controls.is_empty());
        s.publish(&mut w).unwrap();
        s.publish(&mut w).unwrap();
        assert_eq!((w.bypass.len(), w.controls.len()), (1, 2));
    }

    #[test]
    fn failed_write_restores_the_previous_value() {
        let mut s = state(flag::UDP);
        let mut w = FakeWriter::default();
        s.enable(&mut w).unwrap();
        assert_eq!(s.control().enabled, 1);
        w.fail_control = 1;
        let e = s.set_routing_mark(&mut w, 0x99).unwrap_err();
        assert_eq!(e.message, "update TC eBPF control: control write failed");
        assert_eq!(s.control().routing_mark, 0);
        w.fail_control = 1;
        s.set_delivery_target(&mut w, 4, [1; 6], false, true).unwrap_err();
        assert_eq!((s.control().delivery_ifindex, s.flags()), (0, flag::UDP));
        s.set_delivery_target(&mut w, 4, [1; 6], false, true).unwrap();
        assert_eq!(s.flags(), flag::UDP | flag::PRIVATE_LOOKUP);
        assert_eq!(*w.controls.last().unwrap(), *s.control());
    }

    #[test]
    fn delivery_target_checks() {
        let mut s = state(flag::TCP);
        let mut w = FakeWriter::default();
        assert_eq!(
            s.set_delivery_target(&mut w, DELIVERY_PEER | 1, [0; 6], false, false).unwrap_err().message,
            "invalid TC delivery interface index"
        );
        assert_eq!(
            s.set_delivery_target(&mut w, 3, [0; 6], true, false).unwrap_err().message,
            "TC peer redirection is unavailable"
        );
        // private lookup only with the UDP path
        s.set_delivery_target(&mut w, 3, [0; 6], false, true).unwrap();
        assert_eq!(s.flags() & flag::PRIVATE_LOOKUP, 0);
        let mut p = TcControlState::new(TcControl::default(), TcBypassPolicy::default(), true);
        p.set_delivery_target(&mut w, 3, [0; 6], true, false).unwrap();
        assert_eq!(p.control().delivery_ifindex, 3 | DELIVERY_PEER);
        assert_eq!(s.set_routing_mark(&mut w, 0).unwrap_err().message, "invalid TC eBPF routing mark");
    }

    #[test]
    fn generation_is_normalized() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        s.set_network_generation(&mut w, 0x8000_0000).unwrap();
        assert_eq!(s.control().network_generation, 1);
    }

    #[test]
    fn invalidated_backend_is_off_and_refuses_everything_but_disable() {
        let mut s = state(0);
        let mut w = FakeWriter::default();
        s.enable(&mut w).unwrap();
        let e = s.invalidate(&mut w, "bypass CIDR policy", TcError::kernel("update failed"));
        assert_eq!(e.kind, TcErrorKind::RebuildRequired);
        assert_eq!(e.message, "(update failed | TC backend requires rebuild after failed bypass CIDR policy rollback)");
        assert!(s.requires_rebuild());
        assert_eq!(w.controls.last().unwrap().enabled, 0);
        assert_eq!(s.enable(&mut w).unwrap_err().kind, TcErrorKind::RebuildRequired);
        assert_eq!(s.set_network_generation(&mut w, 2).unwrap_err().kind, TcErrorKind::RebuildRequired);
        s.disable(&mut w).unwrap();
        s.mark_closed();
        assert_eq!(s.enable(&mut w).unwrap_err().kind, TcErrorKind::Closed);
        let writes = w.controls.len();
        s.disable(&mut w).unwrap();
        assert_eq!(w.controls.len(), writes);
    }

    #[test]
    fn invalidate_reports_a_failed_disable() {
        let mut s = state(0);
        let mut w = FakeWriter { fail_control: 1, ..Default::default() };
        w.bypass.clear();
        let e = s.invalidate(&mut w, "policy", TcError::kernel("x"));
        assert!(e.message.contains("disable unusable TC backend: update TC eBPF control: control write failed"), "{e}");
    }
}
