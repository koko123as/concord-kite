# B1b / B1c / B1d 用户态接线清单（给集成代理照做）

> 2026-12-30，对照代理（只读，未编译）。依据：`docs/integration-ext-plan.md`（下称「计划」）§2/§4/§6、
> integrate/ebpf @0eea129 的 `native/core-ebpf/*`、`feat/b1-bpf-programs` @0b09b4f（loader / abi / asm，未合入）、
> 上游 sing-box `protocol/ebpf/*.go` @8fcc403、sing-ebpf @c897f17c110c。每条标「确认」/「推断」。
> 「新建」的 crate / 模块名是建议（推断），集成代理可改名，但要保持「B1 crate 不依赖 concord-common，适配只在 ext」（计划 §2）。

## 0. 总骨架（三块都依赖这一层，先做）

| # | 改哪个文件 / 函数 | 做什么 | 上游对照 | 依据 |
|---|---|---|---|---|
| 0.1 | `native/core-ebpf/ext/src/lib.rs::extensions()` | 返回 `Extensions { listeners: vec![Arc::new(EbpfFactory)], socket_hook: Some(..), tools: vec![Arc::new(EbpfTool)], on_exit: vec![..], .. }`；去掉 `use concord_core_ebpf as _` | `include/ebpf.go::registerEBPFInbound`、`cmd/sing-box/cmd_tools_ebpf.go`、`box_ebpf_cleanup.go::retryRetainedEBPFResourcesOnClose` | 计划 §2 第 3–5 条（确认 ext 现为桩） |
| 0.2 | 新建 `ext/src/factory.rs`：`EbpfFactory: ListenerFactory`、`EbpfSpec: ListenerSpec` | `parse` = `core_ebpf_config::factory::parse_listener(name, raw, &parse_env(env, ..))`；`same_as` 比 `InboundSpec`；`dns_hijack()` 返回 spec 的 listener 级 `dns-hijack` | `protocol/ebpf/inbound.go::NewInbound`、`config.go` | 计划 §2 第 1、4 条 |
| 0.3 | 新建 `ext/src/listener.rs`：`EbpfListener: ExtensionListener` | `initialize` = 上游 `Start(StartStateInitialize)` 段：`claimSelfBypass` → `retryRetainedInbounds` → （local cgroup 或 shared rewrite 时）`ReclaimRedirectRoutes` + `ReclaimSharedRewriteLocalnet` → `udpNat.start` → `selectRedirectPrefixes` → （local 启用）`startSelfBypass`（失败只 Debug）；`start` = `runtime_core::start::start_inbound(cfg, &mut EbpfExecutor, &mut resources)`，失败 `combine_start_error(err, cleanup_start_failure())`；`close` = `lifecycle_close.go::Close` | `lifecycle_start.go::Start`（第 30–60 行）、`startInbound`、`lifecycle_close.go::{Close, cleanupStartFailure, closeResources}` | runtime-core `claim.rs::{claim_self_bypass, initialize}`、`start.rs::start_inbound`、`lifecycle.rs::{start_with_rollback, combine_start_error}`（确认已移植） |
| 0.4 | 新建 `ext/src/executor.rs`：`EbpfExecutor: runtime_core::start::StartExecutor` | `run(stage, cfg, resources)` 按 `StartStage` 分派到下面 B1b/B1c/B1d 的函数；`runtime()` 报 `RuntimeState { tc_backend, tc_data_plane, cgroup_backend, shared_rewrite }` | `lifecycle_start.go::startInbound` 的各段 | `runtime-core/src/start.rs` 的 `StartStage::ORDER`（25 段，确认） |
| 0.5 | `ext/src/socket_hook.rs`：`SocketHookAdapter(Arc<SelfBypassHook<SelfBypass>>)` | 穷举 `match` 转 `SocketRole`；token 直转；（若采纳 01 文档）`before_connect` / `redial_after` | `common/dialer/ebpf_self_bypass_linux.go`、`ebpf_outbound_port_linux.go` | 计划 §2 第 2 条；docs/next-gaps/01 |
| 0.6 | `ext/src/tools.rs`：`EbpfTool: ToolCommand` + `RealEbpfTools: core_ebpf_config::tools::EbpfTools` | 先接 `probe_kernel`（`core-ebpf-probe`）与 `cleanup_stale_tc_filters`（`config::tc_cleanup`），其余三项随 B1b/B1c 接（见下） | `cmd/sing-box/cmd_tools_ebpf.go` | 计划 §2 第 3 条 |
| 0.7 | `ext/Cargo.toml` | 依赖 `core-ebpf-config`、`core-ebpf-runtime-core`、`core-ebpf-selfbypass`、`core-ebpf-probe`、`core-ebpf-abi`、`core-ebpf-asm`、`core-ebpf-loader` 与下文新 crate | — | 计划 §2 末段 |
| 0.8 | `native/core-patches/0005-desktop-tools-install.patch` 的 `Cargo.lock` 段 | ext 依赖图每变一次就按计划 §5 重生成 | — | 计划 §5（确认 `--locked`） |
| 0.9 | `.github/workflows/release.yml` core 作业 cache key | 追加每个新接入的 `native/core-ebpf/<crate>/**` | — | 计划 §5 附带（本代理不改 yml，只登记） |
| 0.10 | `xtask/src/core.rs::crate_files` 与 `native/core-ebpf/Cargo.toml` `exclude` | 排除 `ebpf-progs`（BPF workspace 不进 `kite/`） | — | 计划 §5 附带（推断） |

`StartStage` → 责任块对照（确认 stage 名取自 `runtime-core/src/start.rs`，上游函数取自 `lifecycle_start.go` 及其被调文件）：

| StartStage | 上游 文件::函数 | 块 |
|---|---|---|
| ResetDefaultInterfaceWarnings | `lifecycle_start.go::startInbound`（`interfaceWarnings.defaultInterfaceState.reset`） | B1b |
| ReclaimPreviousTcDataPlane | `lifecycle_resources.go::closeTCDataPlane` | B1b |
| ResolveAndroidUidPolicy | `android_uid.go::resolveAndroidUIDPolicy` | 公共（config `android_uid.rs` 已移植，确认；读 `/data/system/packages.list` 的系统访问放 ext） |
| StartPolicySubscriptions / CompileInitialPolicy / CommitInitialPolicy | `inbound_policy.go::{startPolicySubscriptions, prepareInitialPolicyLocked, commitInitialPolicyCandidateLocked}` | 公共（config `ruleset.rs` / `action_policy.rs` / `policy.rs`，确认；订阅接 `EngineHooks::subscribe` 的 `RuleProviderUpdated` / `Reloaded`） |
| CheckKernelCapabilities | `lifecycle_start.go::checkKernelCapabilities` | 公共（runtime-core `start.rs::check_kernel_capabilities` + `core-ebpf-probe`） |
| StartProcessTracker | `lifecycle_start.go::startProcessTracker` | B1c（`selfbypass::process_tracker` 已移植；条件 `EngineHooks::need_find_process()`，见 02 文档缺口 3） |
| StartTcListeners | `lifecycle_start.go::startTCListenersIfNeeded` → `listener.go::startTCListeners` | B1b |
| StartCgroupDataPlane | `lifecycle_start.go::startCgroupDataPlane` | B1c |
| SetupLocalRoutes | `redirect_route.go::setupLocalRoutes` | B1b（路由属 TC/redirect 公共件，local cgroup 与 shared rewrite 都要） |
| StartTcDataPlane | `lifecycle_start.go::startTCDataPlane` | B1b |
| StartSharedRewriteDataPlane | `lifecycle_start.go::startSharedRewriteDataPlane` → `shared_rewrite.go::sharedRewrite.Start` | B1b |
| RecordInitialPolicyBackends | `inbound_policy.go::recordInitialPolicyBackendsLocked` | 公共 |
| AttachCgroupBackend / StartCgroupRecoveryScheduler / StartCgroupUdpReleaseReader | `CgroupBackend.Attach`、`cgroup_recovery.go::startCgroupRecoveryScheduler`、`lifecycle_start.go::startCgroupUDPReleaseReader` | B1c |
| EnableTcBackend / StartTcAssignmentJanitor / StartTcInterfaceMonitor / WakePolicyUpdateIfDirty | `TCBackend.Enable`、`tc_maintenance.go::startTCAssignmentJanitor`、`interface_events.go::startTCInterfaceMonitor`、`inbound_policy.go::wakePolicyUpdateIfDirty` | B1b |
| LogCgroupRuntime / LogTcRuntime / LogStartupSummary | `lifecycle_start.go::{logCgroupRuntime, startInbound 尾段, logStartupSummaryLocked}` | 公共（config `events.rs`） |
| StartUdpReplySweeper | `lifecycle_start.go:258-260` → `udp_reply_socket_pool.go::startSweeper` | B1d（已接：`ext/src/local_udp_nat.rs` RW1–RW6，池随 NAT 在 `closeUDPResources` 顺序关闭） |

## 1. B1b：TC（local socket_assign、shared socket_assign / packet_rewrite）、路由、接口事件

新建 crate `native/core-ebpf/tc`（`core-ebpf-tc`，只依赖 config / abi / loader / probe / libc）承载 sing-ebpf 的 TC 后端与 runtime；
`ext/src/tc.rs` 只做胶水（推断）。

| # | concord-kite 文件 / 函数（新建或修改） | 上游 | 内容 |
|---|---|---|---|
| b.1 | `core-ebpf-tc/src/backend.rs::prepare_tc(TcConfig) -> TcBackend`，`TcBackend::{register_tcp_listener, register_udp_listener, enable, disable, update_policy, update_local_destination_decisions, update_shared_destination_decisions, update_host_addresses, set_delivery_interface, set_network_generation, set_routing_mark, lookup_assignment, remove_assignment_if_match, acquire_return_route, acquire_reply_route, release_return_route, sweep_flows, stats, requires_rebuild, close}` | sing-ebpf `api.go::PrepareTC` + `TCBackend.*`（第 380–541 行）；`internal/core/tc.go`、`tc_assignment.go`、`tc_return.go`、`tc_release_queue.go`、`tc_flow_store.go`、`tc_redirect.go`、`tc_helpers.go`、`policy_update.go`（TC 部分）、`policy_vector.go`（`tcFlags`） | 用 `core-ebpf-loader::rewrite(object, &Plan)` 改写 `feat/b1-bpf-programs` 的 tc `.o` 后交 aya 加载；`tc_control` 值按 `policy_vector.go::tcFlags` 计算（见 04 文档「TC 控制标志位」）；Android 用 `CompactTCAssignmentCapacity`（`lifecycle_start.go` 第 309 行） |
| b.2 | `core-ebpf-tc/src/runtime.rs::{new_tc_runtime, new_unstarted_tc_runtime}`，`TcRuntime::{tc_diagnostics, reconcile, close}` | sing-ebpf `runtime/api.go::{NewTCRuntime, NewUnstartedTCRuntime}`；`runtime/tc_dataplane.go`、`tc_delivery*.go`、`tc_reconcile.go`、`tc_routing.go`、`tc_netlink.go`、`tc_netkit_linux.go`、`tc_namespace.go`、`tc_isolated_delivery.go`、`tc_health.go`、`tc_redirect_peer_probe.go`、`tc_topology.go`、`tc_udev.go`；`internal/core/tcx_order.go`、`tc_netns.go` | netlink 封装复用 `core-ebpf-probe::netlink`（已有 `request_messages` / `link_by_name`，确认）；**local egress 额外挂 `concord6`**（定案 Q8）；`tc_priority` 来自 spec |
| b.3 | `ext/src/executor.rs` 的 `StartTcListeners` / `StartTcDataPlane` / `EnableTcBackend` 三臂 | `listener.go::startTCListeners`、`lifecycle_start.go::startTCDataPlane`（含「PrepareTC 失败且有进程跟踪器 → 关跟踪器、`TrackProcess=false` 重试」与 `registerTCListeners` 失败时 `newUnstartedTCRuntime` + `closeTCDataPlane`）、`TCBackend.Enable` | 监听 socket 由扩展自建（不走核心 `Sockets`），按上游 `Inbound.registerListenerSocket` 直接向 `SelfBypass` 注册（推断：不经 `SocketHook`，因为不是核心建的） |
| b.4 | `ext/src/tc_conn.rs::{on_tcp, on_udp}`（`tcListenerHandler` 的对应物） | `tc_listener.go::tcListenerHandler.{NewConnection, NewPacket, NewOOBPacketBatch}`、`tc_connection.go::{newTCConnection, applyTCPAssignment, newTCPacket, prepareTCPacket, lookupProcessInfo, deleteTCAssignments, tcPacketWriter.*, newTCUDPReplySocket}` | TCP：`lookup_assignment` 得原目的 → `FlowMeta` → `ListenerDeps::handler.handle_tcp`；UDP 交 B1d 的 NAT 服务；进程信息只在 `EngineHooks::need_find_process()` 为真时查（`process_info_cache.go`）；`udp-fragment` sockopt 用 `config::udp::udp_fragment_sockopts`（确认已移植） |
| b.5 | `core-ebpf-tc/src/redirect_route.rs::{setup_local_routes, remove_local_routes, reclaim_redirect_routes}` | sing-box `redirect_route.go::{setupLocalRoutes, removeLocalRoutes}`、`routing_helpers.go`、`ipv6.go`；sing-ebpf `internal/core/redirect_route.go`、`redirect_route_interface.go`、`redirect_route_conflict.go`、`redirect_route_reclaim.go`、`redirect_address.go` | 前缀选择已在 `config::redirect::select_redirect_prefixes`（确认）；`reclaim_redirect_routes` 同时接 `EbpfTools::reclaim_redirect_routes`（`tools reclaim`）；注意：concordd 不执行 ip，路由全在核心进程里用 rtnetlink 做（硬规则） |
| b.6 | `core-ebpf-tc/src/shared_rewrite.rs`：`prepare_shared_packet_rewrite`、`SharedPacketRewriteBackend::*`、`SharedPacketRewriteRuntime`、`reclaim_shared_rewrite_localnet` | sing-ebpf `api.go::PrepareSharedPacketRewrite` + 方法（第 556–675 行）；`internal/core/shared_network_*.go`；`runtime/shared_rewrite_dataplane.go`、`localnet_restore.go`、`sysctl_lease.go` | `route_localnet` sysctl 由核心进程写 `/proc/sys`（推断允许：不是 ip/iptables/tc 命令）；`reclaim_shared_rewrite_localnet` 接 `EbpfTools` 与 `initialize` |
| b.7 | `ext/src/shared.rs`（`sharedRewrite` 对应物） | sing-box `shared_rewrite.go`、`shared_rewrite_connection.go`、`shared_rewrite_udp_state.go`、`shared_rewrite_maintenance.go`、`shared_runtime.go` | `StartSharedRewriteDataPlane` 臂；`shared_map_pressure` 事件（04 文档） |
| b.8 | `ext/src/interfaces.rs`：`InterfaceMonitor::{start, stop}`、`update_tc_interfaces`、`tc_interface_health_check`、`repair_tc_infrastructure`、`host_addresses` | sing-box `interface_events.go::{InterfaceUpdated, startTCInterfaceMonitor, advanceNetworkGeneration, defaultInterfaceUpdated}`、`interface_reconcile.go::{tcInterfaceHealthCheck, updateTCInterfaces, sweepTCAssignments}`、`interface_retry.go::{runTCInterfaceUpdates, runTCInterfaceUpdateLoopWithPolicy, tcRealRetryTimer}`、`interface_topology.go`、`listener_netns.go` | 默认接口变化来自 `EngineHooks::subscribe_network_change`（0002：`Engine::reset_network` 之后，确认）；网卡增删需自建 rtnetlink 订阅（`RTMGRP_LINK|IPV4_IFADDR|IPV6_IFADDR`，推断）；**规则集重试**挂在这里（`interface_reconcile.go` 第 96 行 `retryBypassRuleSetIfNeededLocked`，见 04 文档）；网络代际用 runtime-core `lifecycle::Generation`（确认） |
| b.9 | `ext/src/tc_maintenance.rs::{start_tc_assignment_janitor, maintain_tc_assignments}` | `tc_maintenance.go`、`maintenance_scheduler.go`；sing-ebpf `runtime/maintenance.go::{NewMaintenanceJob, UpdateMapPressure}` | `tc_map_pressure` 事件（04 文档）；只在 `backend != nil && !shared_rewrite` 时启动（`startInbound`） |
| b.10 | `ext/src/tools.rs::RealEbpfTools::{reclaim_redirect_routes, reclaim_shared_rewrite_localnet}` | `cmd_tools_ebpf.go` | 接 b.5 / b.6 |
| b.11 | `ext/src/listener.rs::close` 的 TC 段 | `lifecycle_resources.go::{closeTCDataPlane, closeTakenTCDataPlane, reconcileTCDataPlane}`、`lifecycle_close.go::closeResources` | 顺序按 runtime-core `lifecycle::Resources`（hooks 先于依赖，确认） |

## 2. B1c：cgroup（local `data-plane: cgroup`）

新建 crate `native/core-ebpf/cgroup`（`core-ebpf-cgroup`）。先把 `selfbypass` 里的 `cgroup_attach.rs`、`bpf_permission.rs`、
`kernel_compat.rs` 挪进共享位置（`selfbypass/REMAINING.md` 第 1 条、计划 §3，确认），B1c 与 selfbypass 共用。

| # | concord-kite 文件 / 函数 | 上游 | 内容 |
|---|---|---|---|
| c.1 | `core-ebpf-cgroup/src/backend.rs::prepare_cgroup(CgroupConfig) -> CgroupBackend`，`CgroupBackend::{load_programs, attach, update_host_addresses, update_policy, read_udp_release, udp_userspace_cleanup_mode, network_namespace_cookie, diagnostics, close}` | sing-ebpf `api.go::PrepareCgroup`（第 313 行）；`internal/core/cgroup_backend.go`、`cgroup_program.go`、`cgroup_maps.go`、`cgroup_abi.go`、`cgroup_attachment.go`、`cgroup_lifecycle.go`、`cgroup_runtime.go`、`cgroup_policy_runtime.go`、`cgroup_socket.go`、`cgroup_getpeername.go`、`cgroup_network_state.go` | 16 个 cgroup 变体 `.o` 在 `feat/b1-bpf-programs` 已编出（确认）；按内核能力选变体（`selection.rs` 模型）后经 loader 改写加载；LPM 兼容检查在 `update_policy` 与 UID 表写入前（04 文档） |
| c.2 | `core-ebpf-cgroup/src/mount.rs::detect_cgroup2_root`、`reclaim.rs::reclaim_cgroup` | `internal/core/cgroup_mount.go`、`cgroup_reclaim.go`、`cgroup_recovery_store.go` | 同时接 `EbpfTools::{detect_cgroup2_root, reclaim_cgroup}`（计划 §2 第 3 条） |
| c.3 | `core-ebpf-cgroup/src/netd.rs` | `internal/core/cgroup_netd.go` | Android netd 已占 cgroup 钩子时的替换 / 共存（selfbypass `cgroup_attach` 明确「不含 netd 替换」，确认）；真机清单第 2 项验证 |
| c.4 | `core-ebpf-cgroup/src/netns.rs`、`udp_reclaim.rs` | `internal/core/cgroup_netns.go`、`cgroup_udp_reclaim.go`、`socket_destroy.go`、`socket_diag.go` | `local.netns-filter`；UDP 回收 |
| c.5 | `ext/src/executor.rs` 的 `StartProcessTracker` / `StartCgroupDataPlane` / `AttachCgroupBackend` / `StartCgroupRecoveryScheduler` / `StartCgroupUdpReleaseReader` 臂 | `lifecycle_start.go::{startProcessTracker, startCgroupDataPlane, startCgroupUDPReleaseReader}`、`cgroup_recovery.go::startCgroupRecoveryScheduler`、`lifecycle_resources.go::prepareCgroupBackend` | 恢复调度用 runtime-core `claim::CgroupRecovery`（确认已移植）+ sing-ebpf `runtime/udp_recovery.go::NewUDPRecoveryScheduler`（未移植）；release 事件同时喂 B1d 的 `udpNat.ReleaseSocket` |
| c.6 | `ext/src/cgroup_conn.rs`（cgroup 监听连接） | `inbound_connection.go::{NewConnection, NewPacket, handlePacket, NewOOBPacketBatch, newCgroupPacket, NewPacketConnectionEx, preparePacketConnection, socketControl, registerListenerSocket, redirectAddressFromOOB, packetDestinationsFromOOB}`、`listener.go::{newListener, internalListenerSet.*}`、`cgroup_packet_writer.go` | cgroup 数据面的监听在 redirect 前缀地址上，原目的从 `getpeername` / OOB 取；UDP 交 B1d |
| c.7 | `selfbypass/src/cgroup_mark_integration_tests.rs` 后半段 | `cgroup_mark_integration_test.go`（`PrepareCgroup` 段） | `selfbypass/REMAINING.md` 第 3 条：随 B1c 补回（确认） |
| c.8 | `ext/src/listener.rs::close` 的 cgroup 段 | `lifecycle_close.go::closeCgroupBackendOwner`、`lifecycle_resources.go::reclaimCgroupBackend` | — |

## 3. B1d：入站连接、UDP NAT、FakeIP ICMP、核心外挂点

UDP NAT 服务要用核心的 `FlowHandler` / `UdpReply`，所以本体放 ext（`ext/src/udp/`），纯逻辑留在 `config::udp`（确认已有
会话键、队列预算、socket 释放登记）。

| # | concord-kite 文件 / 函数 | 上游 | 内容 |
|---|---|---|---|
| d.1 | `ext/src/udp/nat.rs`：`UdpNatService::{new, start, new_packet, new_packet_buffer_batch, purge, release_socket, diagnostics, close}`、`UdpNatConn::{enqueue, read_packet}` | `udp_nat.go::{newUDPNATService, udpNATService.*, udpNATConn.*}` | 每会话一个 `UdpFlow` 交 `FlowHandler::handle_udp` / `open_udp_assoc`；回包经 `UdpReply` → 回包 socket（d.3）；队列预算 `config::udp::{UdpNatQueueBudget, admit_packet, packet_memory_cost}` |
| d.2 | `ext/src/udp/cleanup.rs`、`client_state.rs`、`session_registry.rs`、`batch.rs` | `udp_nat_cleanup.go`（超时堆）、`udp_client_state.go`、`udp_session_registry.go`、`udp_batch_scratch.go` | `udp-timeout` 来自 spec（默认 5m，定案）；socket 释放用 `config::udp::SocketReleaseRegistry` |
| d.3 | `ext/src/udp/reply_pool.rs` + `StartUdpReplySweeper` 臂 | `udp_reply_socket_pool.go` | 回包 socket 由扩展自建（透明 bind 到原目的），**自行**向 `SelfBypass` 注册（不经 `SocketHook`，推断；计划 §4.3 同此判断） |
| d.4 | `ext/src/process_info.rs` | `process_info_cache.go::{processInfoCache.loadOrResolve}`、`tc_connection.go::lookupProcessInfo`（`FindProcessInfoByPID`） | 进程跟踪器命中时直接给 uid/pid；否则留给核心按 `find-process-mode` 查；Android UID → 包名映射用 config `android_uid.rs` |
| d.5 | `ext/src/fakeip.rs` | `fakeip.go`、`fakeip_icmp_route.go::{warnIfLocalFakeIPICMPIPv6Unroutable, interfaceRoutesIPv6Prefix}` | FakeIP 段来自 `ParseEnv::fake_ip_v4/v6`（确认替代 `store_ebpf.go::FakeIPRanges`）；`RTM_GETROUTE` 见 04 文档；在 `startTCDataPlane` 成功后调用 |
| d.6 | `ext/src/dns.rs` | 上游 `dns_mode`（`action_policy.go`）+ concord 0002 listener 级 `dns-hijack` | `ListenerDeps::dns` 存在时，命中的 UDP/TCP 53 交 `ListenerDns::resolver`（TUN 同款）；Direct 模式运行时 dns-mode=off 由 concordd 投影（定案） |
| d.7 | `ext/src/events.rs` | `counters.go`、`inline_map.go`、`warning_limiter.go`、`kernel_runtime_adapter.go`、`logging.go` | config 已有 `events.rs`、`warning_limiter.rs`（10 秒限流，确认在 b1h 合入） |
| d.8 | `ext/src/diagnostics.rs`（可选，0004） | `adapter/ebpf.go`、`daemon/started_service_ebpf.go`、`cmd/sing-box/cmd_api_ebpf.go`、`diagnostics_*.go` | `config::runtime_diagnostics` 已有模型（确认）；主路径是 `tools ebpf status --json`（定案 Q4，已接：tools crate `SystemTools` + concordd ebpfdiag.rs）。钩子已做（fix/r16-d8-status）：`ext/src/diagnostics.rs` 的 `EbpfDiagnosticsHook`（route `ebpf`、2s 请求上下文、单槽 provider，回包 `{schema_version, inbounds[], kernel_runtime}`、非 deep 印 `kernel_runtime: null`、kernel runtime 合并，H1–H9）已注册；监听器 provider 已接（wip/feat/r16-diag-snapshot：`ext/src/diagnostics_snapshot.rs` S1–S11，start 成功注册、close 注销，无监听时仍答 H2 文档）；快照中需执行器运行时状态的部分（selections、self-bypass、cgroup/UDP、TC、attachments、counters、recovery、规则集 worker 状态、kernel runtime owners）未接，kernel runtime 暂答 `status: unknown`（S10 决定） |
| d.9 | `ext/src/socket_hook.rs`（同 0.5） | `common/dialer/ebpf_self_bypass_linux.go`、`common/listener/ebpf_self_bypass_linux.go`、`route/network_ebpf.go` | 0003 缺口按 02 文档修；出站端口预留按 01 文档 |
| d.10 | `ext/src/lib.rs` `on_exit` | `box_ebpf_cleanup.go`、`internal/ebpfcleanup/registry.go` | `runtime_core::cleanup::global().retry()`（确认已移植） |

## 4. 建议顺序（与计划 §6 一致，细化到可派 CI 的粒度）

1. 0.1 + 0.6 + 0.10（只注册 `tools ebpf` 与 `on_exit`）→ 重生成 0005 → release.yml。
2. 0.2 + 0.3（`build` 先返回「data plane not wired」）+ 0.5（socket 钩子，先不含端口预留）→ release.yml。
3. 合 `feat/b1-bpf-programs`（loader）后：B1b 的 b.1/b.2/b.3/b.4/b.5（local socket_assign 最小闭环：新装默认就是它）→ release.yml + 真机（docs/device-check.md）。
4. B1d 的 d.1–d.4（UDP），再 b.8/b.9（接口事件、janitor）。
5. B1c 全部（cgroup 是手动兼容选项，定案 §12）。
6. b.6/b.7（shared packet_rewrite）与 d.5（FakeIP ICMP）。
7. d.8 诊断钩子（可选）。

## 5. 不在本清单内 / 需要用户定的

- 预检文案常量 `kernel_probe::RUNTIME_FEATURE_PROBE_LINE`：已按 Q-F 决定逐字照搬 sing-ebpf@57b271b kernel_probe_render.go:86（确认）。
- 核心 4 crate 单测作业放 core 作业内还是独立作业（docs/next-gaps/02）。
- 出站端口预留补 0001/0003（docs/next-gaps/01 建议补）。
