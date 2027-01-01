//! The ICMP echo-reply backend over its loaded runtime: sing-ebpf @57b271b
//! `internal/core/icmp_echo_reply_backend.go` `PrepareICMPEchoReply` (:102-142), the program
//! accessors (:144-219), the stats (:221-255) and `Close` (:257-264). The plan it loads is
//! [`crate::icmp_echo_reply`]; the aya runtime is [`AyaIcmpRuntime`].
//!
//! Behaviour list (one test each below):
//! - IP1 the order of `PrepareICMPEchoReply` (:107-141): answered policy and its refusal (IE2)
//!   before any load; load (error `load icmp_echo_reply eBPF resources: <e>`); populate the four
//!   force maps with scope `ICMP echo reply`; write the control at key 0 last.
//! - IP2 a failed populate closes what loaded and answers `E.Errors(err, closeErr)` (:121-123).
//! - IP3 a failed control write closes what loaded and answers
//!   `E.Errors(E.Cause(err, "populate icmp_echo_reply eBPF control"), closeErr)` (:131-135); the
//!   cause is the bare errno (`updateMap`, map.go:98-104).
//! - IP4 the populate sees only the answered sets (IE1): the local / shared force maps get the
//!   echo-reply selection or the force prefixes; no UID, port, source or bypass target exists.
//! - IP5 the program accessors (:144-219): a program by framing (IE7) while open; none once
//!   closed, for an unknown framing, or past the loaded programs (`-1` for the FD forms).
//! - IP6 the stats (:221-255): a closed backend answers `errBackendClosed` (EBADF,
//!   `bad file descriptor`, map.go:417); otherwise the per-CPU sum of the category (IE8).
//! - IP7 `Close` (:257-264): once; the second close and a closed backend's close answer nothing.

use std::collections::BTreeMap;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::RwLock;

use core_ebpf_abi::icmp::IcmpEchoReplyControl;
use core_ebpf_config::policy::CompiledPolicy;
use core_ebpf_loader::plan::MapMetadata;
use core_ebpf_loader::MapOverride;
use core_ebpf_maps::{MapFd, Plain};

use crate::aya_load::{dup, load_error, load_program_set, ProgramSet};
use crate::error::{join, KernelError};
use crate::icmp_echo_reply::{
    answered_policy, icmp_control, icmp_map_metadata, icmp_plan, local_reply_program, shared_reply_program, stat_total,
    IcmpPrepareInputs, LinkFraming, CONTROL_MAP, ICMP_ECHO_REPLY_CONTROL, ICMP_ECHO_REPLY_LOAD,
    ICMP_ECHO_REPLY_PROGRAMS, ICMP_ECHO_REPLY_SCOPE, LOCAL_FORCE4, LOCAL_FORCE6, SHARED_FORCE4, SHARED_FORCE6,
    STATS_MAP,
};
use crate::populate::{populate_compiled_policy_maps, PolicyPopulateMaps, TcCidrMap};
use crate::populate_sys::{FdPolicyMaps, FdPrefixSet, CIDR_TARGETS};
use crate::{LpmCheck, TcError};

/// What the backend needs of its loaded object (`runtime *tcRuntime` and `controlFD`).
pub trait IcmpRuntime {
    /// The four force maps as `policyMapTargets` (:117-120).
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps;
    /// `updateMap(controlFD, &zero, &control)` (:131-132): the bare errno on failure.
    fn write_control(&mut self, control: &IcmpEchoReplyControl) -> Result<(), KernelError>;
    /// `runtime.programs[index].FD()`; `None` past the loaded programs.
    fn program_fd(&self, index: usize) -> Option<i32>;
    /// `statsMap.Lookup(&index, &perCPU)` (:247-249); `None` without the stats map.
    fn stat_per_cpu(&self, index: u32) -> Option<Result<Vec<u64>, TcError>>;
    /// `closeObjectResources(programs, maps)`.
    fn close(self) -> Result<(), TcError>;
    /// runtime_resources.go:129-131 `r.add(b.runtime.programs, b.runtime.maps, ...)`: nothing by
    /// default (test runtimes).
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        crate::owner_resources::OwnerInfos::default()
    }
    /// `b.runtime.mapMetadata` (icmp_echo_reply_backend.go:96, 140).
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        BTreeMap::new()
    }
}

/// `b.icmpEchoReply` as TCBackend (tc.go:234) and the shared backend
/// (shared_network_backend.go:84) hold it: the calls they delegate (tc_icmp_echo_reply.go,
/// shared_network_backend.go:574-630, runtime_resources.go:77, :120, tc.go:1469).
pub trait IcmpPrograms: Send + Sync {
    fn local_reply_program_fd(&self, framing: LinkFraming) -> i32;
    fn shared_reply_program_fd(&self, framing: LinkFraming) -> i32;
    fn stat(&self, index: u32) -> Result<u64, TcError>;
    fn close(&self) -> Result<(), TcError>;
    /// `RuntimeResources()` (runtime_resources.go:123-133): nothing once closed.
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources;
}

impl<R: IcmpRuntime + Send + Sync> IcmpPrograms for IcmpEchoReplyBackend<R> {
    fn local_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        IcmpEchoReplyBackend::local_reply_program_fd(self, framing)
    }
    fn shared_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        IcmpEchoReplyBackend::shared_reply_program_fd(self, framing)
    }
    fn stat(&self, index: u32) -> Result<u64, TcError> {
        IcmpEchoReplyBackend::stat(self, index)
    }
    fn close(&self) -> Result<(), TcError> {
        IcmpEchoReplyBackend::close(self)
    }
    fn runtime_resources(&self) -> crate::runtime_resources::RuntimeResources {
        let mut r = crate::runtime_resources::RuntimeResources::default();
        self.with_runtime(|rt| crate::owner_resources::add_owner_infos(&mut r, rt.runtime_infos(), &rt.map_metadata()));
        r
    }
}

/// `loadICMPEchoReplyResources(policy)` (:69-100) over the answered policy.
pub trait IcmpLoader {
    type Runtime: IcmpRuntime;
    fn load(&mut self, answered: &CompiledPolicy) -> Result<Self::Runtime, TcError>;
}

/// `ICMPEchoReplyBackend` (:25-30): the runtime under the access lock, `None` once closed.
pub struct IcmpEchoReplyBackend<R> {
    runtime: RwLock<Option<R>>,
}

/// IP1-IP4: icmp_echo_reply_backend.go:102-142 `PrepareICMPEchoReply`.
pub fn prepare_icmp_echo_reply<L: IcmpLoader>(
    inputs: &IcmpPrepareInputs,
    loader: &mut L,
    lpm: LpmCheck<'_>,
) -> Result<IcmpEchoReplyBackend<L::Runtime>, TcError> {
    let answered = answered_policy(&inputs.policy)?;
    let mut runtime = loader.load(&answered).map_err(|e| e.cause(ICMP_ECHO_REPLY_LOAD))?;
    if let Err(e) = populate_compiled_policy_maps(runtime.policy_targets(), ICMP_ECHO_REPLY_SCOPE, &answered, lpm) {
        let close = runtime.close().err();
        return Err(join([Some(e), close]).expect("the populate error"));
    }
    let control = icmp_control(inputs.ipv4, inputs.local_ipv6, inputs.shared_ipv6);
    if let Err(e) = runtime.write_control(&control) {
        let err = TcError::kernel(e.message).with_errno(e.errno).cause(ICMP_ECHO_REPLY_CONTROL);
        let close = runtime.close().err();
        return Err(join([Some(err), close]).expect("the control error"));
    }
    Ok(IcmpEchoReplyBackend { runtime: RwLock::new(Some(runtime)) })
}

impl<R: IcmpRuntime> IcmpEchoReplyBackend<R> {
    /// IP5: `programFD(index)` (:144-162).
    fn program_fd(&self, index: Option<usize>) -> i32 {
        let Some(index) = index else { return -1 };
        let runtime = self.runtime.read().unwrap_or_else(|e| e.into_inner());
        runtime.as_ref().and_then(|r| r.program_fd(index)).unwrap_or(-1)
    }

    /// `LocalReplyProgramFD(framing)` (:164-173).
    pub fn local_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        self.program_fd(local_reply_program(framing))
    }

    /// `SharedReplyProgramFD(framing)` (:187-196).
    pub fn shared_reply_program_fd(&self, framing: LinkFraming) -> i32 {
        self.program_fd(shared_reply_program(framing))
    }

    /// IP6: `stat(index)` (:236-255).
    pub fn stat(&self, index: u32) -> Result<u64, TcError> {
        let runtime = self.runtime.read().unwrap_or_else(|e| e.into_inner());
        let runtime = runtime.as_ref().ok_or_else(TcError::closed)?;
        let per_cpu = runtime.stat_per_cpu(index).ok_or_else(TcError::closed)??;
        Ok(stat_total(&per_cpu))
    }

    /// `ReplyCount` (:224-226).
    pub fn reply_count(&self) -> Result<u64, TcError> {
        self.stat(core_ebpf_abi::icmp::STAT_REPLY)
    }

    /// `PassThroughCount` (:228-230).
    pub fn pass_through_count(&self) -> Result<u64, TcError> {
        self.stat(core_ebpf_abi::icmp::STAT_PASS_THROUGH)
    }

    /// `RewriteFailureCount` (:232-234).
    pub fn rewrite_failure_count(&self) -> Result<u64, TcError> {
        self.stat(core_ebpf_abi::icmp::STAT_REWRITE_FAILURE)
    }

    /// IP7: `Close` (:257-264).
    pub fn close(&self) -> Result<(), TcError> {
        let runtime = self.runtime.write().unwrap_or_else(|e| e.into_inner()).take();
        match runtime {
            Some(r) => r.close(),
            None => Ok(()),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.runtime.read().unwrap_or_else(|e| e.into_inner()).is_none()
    }

    /// The loaded runtime, for its resources (`runtime_resources.go:77`, :120).
    pub fn with_runtime<T>(&self, f: impl FnOnce(&R) -> T) -> Option<T> {
        self.runtime.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(f)
    }
}

// ---- production: the runtime over aya ----

/// `struct sb_icmp_echo_reply_control` as a map value (4 bytes, asserted in core-ebpf-abi).
#[repr(transparent)]
#[derive(Clone, Copy, Default)]
pub struct IcmpControlRaw(pub IcmpEchoReplyControl);
// SAFETY: #[repr(C)] struct of one u32; every bit pattern is valid.
unsafe impl Plain for IcmpControlRaw {}

/// The loaded object: every planned map by C name, the four programs, the force-map targets.
pub struct AyaIcmpRuntime {
    maps: BTreeMap<String, OwnedFd>,
    programs: ProgramSet,
    control: MapFd,
    targets: FdPolicyMaps,
    metadata: BTreeMap<String, MapMetadata>,
}

fn need(maps: &BTreeMap<String, OwnedFd>, name: &str) -> Result<MapFd, TcError> {
    let fd = maps.get(name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {name}")))?;
    dup(fd.as_fd(), name).map(MapFd::from_owned)
}

/// IP4: icmp_echo_reply_backend.go:117-120 as [`FdPolicyMaps`]: only the four force slots;
/// `max_entries` is the planned capacity.
pub fn icmp_policy_targets(
    maps: &BTreeMap<String, OwnedFd>,
    planned: &BTreeMap<String, MapOverride>,
) -> Result<FdPolicyMaps, TcError> {
    let mut targets = FdPolicyMaps { uid: None, ports: [None, None], cidrs: Default::default(), macs: [None, None] };
    for (map, name) in [
        (TcCidrMap::LocalForce4, LOCAL_FORCE4),
        (TcCidrMap::LocalForce6, LOCAL_FORCE6),
        (TcCidrMap::SharedForce4, SHARED_FORCE4),
        (TcCidrMap::SharedForce6, SHARED_FORCE6),
    ] {
        let i = CIDR_TARGETS.iter().position(|(m, _)| *m == map).expect("cidr target");
        let max_entries = planned.get(name).map_or(0, |o| o.max_entries);
        targets.cidrs[i] = Some(FdPrefixSet { fd: need(maps, name)?, max_entries });
    }
    Ok(targets)
}

/// icmp_echo_reply_backend.go:69-100 over aya: the maps load, then the four programs over them.
pub fn load_icmp_runtime(object: &[u8], answered: &CompiledPolicy, pin_dir: &Path) -> Result<AyaIcmpRuntime, TcError> {
    let plan = icmp_plan(answered);
    let maps_plan = core_ebpf_loader::Plan { programs: Vec::new(), ..plan.clone() };
    let ebpf =
        core_ebpf_loader::load(object, &maps_plan, &[], pin_dir).map_err(|e| load_error(&e, "create eBPF maps"))?;
    let mut maps = BTreeMap::new();
    for (c_name, o) in &plan.maps {
        let m = ebpf.map(&o.name).ok_or_else(|| TcError::invalid(format!("eBPF object is missing map {c_name}")))?;
        maps.insert(c_name.clone(), dup(crate::aya_load::map_data(m).fd().as_fd(), c_name)?);
    }
    drop(ebpf);
    let programs = load_program_set(object, &plan, &maps, pin_dir, &ICMP_ECHO_REPLY_PROGRAMS)?;
    let targets = icmp_policy_targets(&maps, &plan.maps)?;
    let control = need(&maps, CONTROL_MAP)?;
    Ok(AyaIcmpRuntime { maps, programs, control, targets, metadata: icmp_map_metadata(answered) })
}

impl IcmpRuntime for AyaIcmpRuntime {
    fn policy_targets(&mut self) -> &mut dyn PolicyPopulateMaps {
        &mut self.targets
    }
    fn write_control(&mut self, control: &IcmpEchoReplyControl) -> Result<(), KernelError> {
        self.control.update(&0u32, &IcmpControlRaw(*control), 0).map_err(|e| KernelError::errno(e.0))
    }
    fn program_fd(&self, index: usize) -> Option<i32> {
        use std::os::fd::AsRawFd;
        let (_, kernel) = ICMP_ECHO_REPLY_PROGRAMS.get(index)?;
        let program = self.programs.ebpf.program(kernel)?;
        program.fd().ok().map(|fd| fd.as_fd().as_raw_fd())
    }
    fn stat_per_cpu(&self, index: u32) -> Option<Result<Vec<u64>, TcError>> {
        let fd = self.maps.get(STATS_MAP)?;
        Some(read_percpu(fd, index))
    }
    fn close(self) -> Result<(), TcError> {
        drop(self);
        Ok(())
    }
    /// runtime_resources.go:129-131: the four classifiers' infos and every map's by C name.
    fn runtime_infos(&self) -> crate::owner_resources::OwnerInfos {
        use crate::runtime_resources_prod::{map_info_by_fd, program_info_by_fd};
        let mut infos = crate::owner_resources::OwnerInfos::default();
        for (_, kernel) in ICMP_ECHO_REPLY_PROGRAMS {
            if let Some(fd) = self.programs.ebpf.program(kernel).and_then(|p| p.fd().ok()) {
                infos.programs.push(program_info_by_fd(fd.as_fd()));
            }
        }
        infos.maps = self.maps.iter().map(|(n, fd)| (n.clone(), map_info_by_fd(fd.as_fd()))).collect();
        infos
    }
    fn map_metadata(&self) -> BTreeMap<String, MapMetadata> {
        self.metadata.clone()
    }
}

fn read_percpu(fd: &OwnedFd, index: u32) -> Result<Vec<u64>, TcError> {
    let owned = dup(fd.as_fd(), STATS_MAP)?;
    let data = aya::maps::MapData::from_fd(owned).map_err(|e| TcError::kernel(e.to_string()))?;
    let array = aya::maps::PerCpuArray::<_, u64>::try_from(aya::maps::Map::PerCpuArray(data))
        .map_err(|e| TcError::kernel(e.to_string()))?;
    let values = array.get(&index, 0).map_err(|e| TcError::kernel(e.to_string()))?;
    Ok(values.iter().copied().collect())
}

/// `loadICMPEchoReply` (loader.go:123) over the object built into this binary.
pub struct AyaIcmpLoader<'a> {
    pub object: &'a [u8],
    pub pin_dir: std::path::PathBuf,
}

impl IcmpLoader for AyaIcmpLoader<'_> {
    type Runtime = AyaIcmpRuntime;
    fn load(&mut self, answered: &CompiledPolicy) -> Result<AyaIcmpRuntime, TcError> {
        load_icmp_runtime(self.object, answered, &self.pin_dir)
    }
}

#[cfg(test)]
#[path = "icmp_echo_reply_prod_tests.rs"]
mod tests;
