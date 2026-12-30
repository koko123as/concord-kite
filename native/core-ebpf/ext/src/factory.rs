//! `type: ebpf` listeners (native/core-patches 0001/0002 `ext::ListenerFactory`).
//!
//! sing-box registers the type with `include/ebpf.go::registerEBPFInbound`
//! (`inbound.Register[option.EBPFInboundOptions](registry, C.TypeEBPF, ebpf.NewInbound)`); the
//! options are read by `protocol/ebpf/config.go` and `inbound.go::NewInbound`, ported as
//! `core_ebpf_config::factory::parse_listener`. The self-bypass is prepared where sing-box
//! prepares it before the inbounds are built (`common/dialer/ebpf_self_bypass_linux.go::
//! PrepareEBPFSelfBypass`); concord's earliest point for that is [`ListenerFactory::build`].

use std::any::Any;
use std::sync::Arc;

use concord_common::ext::{ExtError, ExtensionListener, ListenerDeps, ListenerFactory, ListenerSpec, ParseEnv};
use core_ebpf_config::inbound::InboundSpec;
use core_ebpf_selfbypass::{SelfBypass, SelfBypassHook};

use crate::listener::EbpfListener;
use crate::socket_hook::{network, Tracker};

/// sing-box `C.TypeEBPF`.
pub const TYPE_EBPF: &str = "ebpf";

/// A parsed `type: ebpf` listener: the fields sing-box's `Inbound` keeps after `NewInbound`.
#[derive(Debug)]
pub struct EbpfSpec(pub InboundSpec);

impl ListenerSpec for EbpfSpec {
    fn same_as(&self, other: &dyn ListenerSpec) -> bool {
        other.as_any().downcast_ref::<EbpfSpec>().is_some_and(|o| o.0 == self.0)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    /// The listener's own `dns-hijack` (docs/ebpf-config.md §2, kite contract).
    fn dns_hijack(&self) -> &[String] {
        &self.0.dns_hijack
    }
}

pub struct EbpfFactory;

/// concord's `ParseEnv` as the config crate's, plus the two extension points `NewInbound`
/// checks: the engine hooks reach every listener this factory builds (`ListenerDeps::engine`,
/// sing-box `missing network manager`), and [`crate::extensions`] always installs the socket
/// hook the self-bypass registers through (`eBPF self-bypass sockets were not prepared`).
pub fn parse_env(env: &ParseEnv) -> core_ebpf_config::factory::ParseEnv<'_> {
    core_ebpf_config::factory::ParseEnv {
        fake_ip_v4: env.fake_ip_v4,
        fake_ip_v6: env.fake_ip_v6,
        rule_provider_names: &env.rule_provider_names,
        os: env.os,
        same_type_count: env.same_type_count,
        network_manager: true,
        self_bypass: true,
    }
}

/// ebpf_self_bypass_linux.go::PrepareEBPFSelfBypass for the one local listener (the factory
/// already refuses a second `type: ebpf` listener): Android takes the compact capacity
/// (`commonEBPF.NewSelfBypassWithCapacity(CompactSelfBypassSocketCapacity)`), others the default
/// (`NewSelfBypass`); neither creates a kernel object yet. The local socket-assign flag is set
/// when the listener initializes ([`EbpfListener::initialize`]).
pub fn prepare_self_bypass(os: &str) -> Result<Tracker, String> {
    let capacity = if os == "android" {
        core_ebpf_selfbypass::direct::COMPACT_SOCKET_CAPACITY
    } else {
        core_ebpf_selfbypass::direct::SOCKET_CAPACITY
    };
    let bypass = SelfBypass::with_capacity(
        capacity,
        Box::new(core_ebpf_selfbypass::real::SysKernel::default()),
        Box::new(core_ebpf_selfbypass::procfs::SoCookie),
        Box::new(core_ebpf_selfbypass::procfs::ProcSelfFd),
    )
    .map_err(|e| e.to_string())?;
    let tracker: Tracker = Arc::new(SelfBypassHook::new(Arc::new(bypass)));
    if let Err(e) = network().set(tracker.clone()) {
        let _ = tracker.registry().close();
        return Err(e);
    }
    Ok(tracker)
}

impl ListenerFactory for EbpfFactory {
    fn type_name(&self) -> &'static str {
        TYPE_EBPF
    }

    fn parse(
        &self,
        name: &str,
        raw: &serde_json::Map<String, serde_json::Value>,
        env: &ParseEnv,
    ) -> Result<Arc<dyn ListenerSpec>, ExtError> {
        let spec = core_ebpf_config::factory::parse_listener(name, raw, &parse_env(env))?;
        Ok(Arc::new(EbpfSpec(spec)))
    }

    /// inbound.go::NewInbound after the options (the self-bypass lookup, `warnBypassPortConflicts`).
    fn build(
        &self,
        name: &str,
        spec: Arc<dyn ListenerSpec>,
        deps: ListenerDeps,
    ) -> Result<Arc<dyn ExtensionListener>, ExtError> {
        let spec = spec.as_any().downcast_ref::<EbpfSpec>().ok_or("invalid eBPF inbound options")?.0.clone();
        let self_bypass =
            if spec.data_planes.local_enabled() { Some(prepare_self_bypass(std::env::consts::OS)?) } else { None };
        for warning in &spec.warnings {
            tracing::warn!("{warning}");
        }
        Ok(Arc::new(EbpfListener::new(name, spec, deps, self_bypass)))
    }
}
