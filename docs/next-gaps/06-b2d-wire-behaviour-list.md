# B2d 接线行为清单（StartTcListeners / StartTcDataPlane / EnableTcBackend / janitor / 规则集后端）

接 `05-b2d-behaviour-list.md`（D1–D12）。基线 reF1nd/sing-box e04d310 `protocol/ebpf/`、reF1nd/sing-ebpf 57b271b。
每条落地时一单测并注上游 文件:行号。状态：`done` = 已在 wip/feat/b1b-b2d-wire 实现并有单测；`todo` = 未做；`gap` = 本轮不做（写明归属）。

可测逻辑放在 `core-ebpf-tc`（`tc_start.rs`、`tc_listeners.rs`、`tc_runtime.rs`、`prepare_prod.rs`，本机 `cargo test -p core-ebpf-tc` 能跑），
ext `executor.rs` 只做胶水（ext 只能在准备好的核心源码里编，单测以 CI `core-ebpf-ext` 作业为准）。

## startInbound 前段（W0）

| # | 行为 | 上游 | 状态 |
|---|---|---|---|
| W0 | `defaultInterface = currentDefaultInterfaceName()`；`hostAddresses = hostAddresses()`；`localInterface` 只在 local socket_assign 时取默认接口；`sharedInterfaces = activeSharedInterfaces(Interface, default, AllowDefaultUpstreamInterface)`；TC 侧 `tcSharedInterfaces` 只在 shared socket_assign 时取 `sharedInterfaces`，否则 nil | lifecycle_start.go:89-104 | done（ext 胶水，CI 编译） |

## TC 监听（L，`startTCListenersIfNeeded` → `startTCListeners` → `internalListenerSet`）

| # | 行为 | 上游 | 状态 |
|---|---|---|---|
| L1 | local 与 shared socket_assign 都关时不起监听（runtime-core `stage_applies(StartTcListeners)` 已有） | lifecycle_start.go:265-270 | done（runtime-core 已有用例） |
| L2 | 第一次起监听时建 TC 私有 netns（`newTCNamespace`），失败原样返回；已有则复用 | listener.go:80-89 | done（ext `tc_dataplane::start_tc_listeners`，CI 编译） |
| L3 | `start`：已起（任一槽非空或 port≠0）→ `internal eBPF listeners are already started`；顺序 tcp4、udp4（enableIPv4，TC 恒 true）、tcp6、udp6（enableIPv6 = `socketAssignIPv6Enabled` = local SA&&localIPv6 ‖ shared SA&&sharedIPv6）；后续监听复用第一个选出的端口 | listener.go:113-147, 172-184；inbound.go:201-203 | done（core-ebpf-tc 单测；ext 接线） |
| L4 | 每个监听：建立失败 → 返回（`E.Errors(err, Close)`）；注册失败 → `E.Errors(err, Close(current))`；注册成功后才放进槽位（失败时不留已关的槽） | listener.go:148-160 | done（core-ebpf-tc 单测；ext 接线） |
| L5 | 端口取第一个监听的本地端口；为 0 → `internal eBPF listener selected an invalid port`；没有任何监听 → `internal eBPF listener has no enabled address family or protocol` | listener.go:172-187 | done（core-ebpf-tc 单测；ext 接线） |
| L6 | 监听地址：TCP 在私有 netns 监听 0.0.0.0 / ::；UDP 在私有 netns 监听 127.0.0.1 / ::1；端口 0 由内核选 | listener.go:41-50 | done（core-ebpf-tc 单测；ext 接线） |
| L7 | socketControl（bind 前）：IPv6 设 IPV6_TRANSPARENT、IPV6_V6ONLY，UDP 再设 IPV6_RECVPKTINFO、IPV6_RECVORIGDSTADDR；udp4 设 IP_TRANSPARENT、IP_PKTINFO、IP_RECVORIGDSTADDR；tcp4 设 IP_TRANSPARENT；不用 MPTCP | inbound_connection.go:207-247；listener.go:69-72 | done（core-ebpf-tc 单测；ext 接线） |
| L8 | registerListenerSocket：只有 `selfBypass.NeedsUserspaceRegistration()` 才注册；先 TCP 后 UDP；出错时把已注册的倒序注销，错误合并 | inbound_connection.go:250-295 | done（core-ebpf-tc 单测；ext 接线） |
| L9 | `closeWithCleanup`：四个槽全清、port=0，逐个关闭，错误合并 | listener.go:190-215 | done（core-ebpf-tc 单测；ext 接线） |
| L10 | `registerTCListeners`：tcp4、tcp6 依次 `RegisterTCPListener(ipv6, fd)`，然后 udp4、udp6 `RegisterUDPListener(ipv6, fd)`；空槽跳过；第一个错误原样返回 | listener.go:267-323 | done（core-ebpf-tc 单测；ext 接线） |
| L11 | 监听的 accept / 收包循环（`tcListenerHandler`、`tc_connection.go`）| tc_listener.go、tc_connection.go；common/listener/listener_tcp.go:103-143、listener.go:104-111/146-168 | 部分（wip/feat/b1b-l11）：TCP accept 循环 L11a–L11k 在 `tc/src/tc_listeners.rs`（`accept_loop`、`TcpAcceptor`、`spawn_accept_loop`、`ProdListener::acceptor`、`tc_listener_new_connection`），每条一单测；wip/feat/r17-l11-ext：`tc/src/tc_conn.rs` C1–C6（newTCConnection）、U1–U6（packetDestinationsFromOOB、prepareTCPacket、NewPacket、NewOOBPacketBatch 分组），每条一单测；ext `ext/src/tc_conn.rs` 在 StartTcListeners 成功后为 tcp4/tcp6 起 accept 循环，连接经 `CurrentTcBackend` 取后端、spawn_blocking 跑 newTCConnection，交 `FlowHandler::handle_tcp`（`OwnedTcp` 守卫在流关闭时释放 return route，C5）；inbound 用 `InboundKind::TProxy` + 监听名（推断：concord 无 eBPF 类型）；进程 owner / 源 MAC 核心 `FlowMeta` 无字段，算出不传（gap）。UDP 收包循环 L11u1–L11u6 在 `tc/src/tc_udp_loop.rs`（loopUDPIn OOB 单读路径、`ProdListener::udp_receiver`、Close 以 shutdown 唤醒 recvmsg），每条一单测；recvmmsg/GRO 批读（oob_batch_linux.go）未移植（同一循环的快路径）。未做：ext 起 UDP 收包循环——其 NewPacket 交 udpNat（NAT 服务、udpClientTable、tcPacketWriter 归 B1d），在 B1d 前起循环只会读后丢，故不起。生产 PrepareTC 在 TC 对象未嵌入前必然失败，见 N3 |

## StartTcDataPlane（D2–D6 细化）

| # | 行为 | 上游 | 状态 |
|---|---|---|---|
| D2 | `TCConfig`：ListenerPort=监听选出端口、EnableLocal/Shared=两侧 socket_assign、EnableIPv4=true、EnableLocalIPv6=local&&localIPv6、EnableSharedIPv6=shared&&sharedIPv6、EnableTCP/UDP、Policy=compiledPolicy、BypassMarks、FilterNetns、SelfBypass、TrackProcess=有进程跟踪器、ICMPEchoReply=fakeip_icmp reply、NetworkGeneration=`tcNetworkGeneration(ensureNetworkGeneration())`（0→1、掩码）；Android（`runtime.GOOS=="android"`）AssignmentCapacity=`CompactTCAssignmentCapacity`(8192)，否则 0（默认 32768） | lifecycle_start.go:295-314；interface_events.go:73-89；tc.go:35-36 | done（core-ebpf-tc 单测；ext 接线） |
| D3 | 两侧都关不 PrepareTC，返回 (nil,nil,nil)，之后不注册监听、不建 runtime | lifecycle_start.go:315-319, 339-341 | done（core-ebpf-tc 单测；ext 接线） |
| D4 | PrepareTC 失败且有跟踪器：先摘下跟踪器再关；关后仍开着 → 放回并返回 `E.Errors(prepErr, E.Cause(closeErr,"cleanup eBPF process tracker"))`（不重试）；关掉了 → trackingErr=`E.Errors(prepErr, closeErr)`，TrackProcess=false 重试一次；重试成功 Debug `eBPF cgroup process tracking unavailable; using userspace process search: <trackingErr>`；重试失败返回重试的错误 | lifecycle_start.go:320-338 | done（core-ebpf-tc 单测；ext 接线） |
| D5 | registerTCListeners 失败：`setTCDataPlane(newUnstartedTCRuntime(backend))` 再 `closeTCDataPlane()`，返回 `E.Errors(regErr, closeErr)`；unstarted runtime 的 Close = backend.Disable() 后 backend.Close()，关不掉就留在槽里（closeTakenTCDataPlane） | lifecycle_start.go:342-345；runtime/api.go:130-141；tc_dataplane.go:1108-1143；lifecycle_resources.go:204-221 | done（core-ebpf-tc 单测；ext 接线） |
| D6 | `newTCRuntime(backend, {Namespace, IPv6Enabled=socketAssignIPv6Enabled, LocalInterface, SharedInterfaces, HostAddresses, SharedSourceMACPolicy=include+exclude MAC>0, Priority=tc_priority})`；无论成败先 `setTCDataPlane`（失败时是 runtime 返回的残留 plane，可为空），失败返回错误；成功后 `warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)`；返回后 RuntimeState.tc_backend/tc_data_plane=true | lifecycle_start.go:346-360 | done（core-ebpf-tc 单测；ext 接线） |
| D6a | `warnIfLocalFakeIPICMPIPv6Unroutable`：localInterface 空、未开 fakeip_icmp reply、未开 localIPv6、无 FakeIP IPv6 前缀 → 什么都不做；`LinkByName` 失败 → 不告警（topology 告警已覆盖）；`RouteGet(prefix.Masked().Addr())`：ENETUNREACH/EHOSTUNREACH = 无路由，其他错误 → `inspect local IPv6 route for fakeip_icmp on interface <if>: resolve IPv6 route to <addr>: <err>`；选中路由（含 MultiPath 下一跳）不经该接口 → `fakeip_icmp=reply has no IPv6 route out local interface <if>; …`；经 `interfaceWarnings.fakeIPICMPRoute` 限频 WARN；只在 newTCRuntime 成功后与 reconcileTCDataPlane 成功后调用，从不使启动/本轮失败 | fakeip_icmp_route.go:16-78；lifecycle_start.go:359；interface_reconcile.go:198-203；inbound.go:338；warning_limiter.go:104-142；fakeip_icmp_route_test.go:15-117 | done（48e86b9 / bb7b309：config `fakeip_icmp.rs` route_check、test_interface_routes_ipv6_prefix；probe `netlink.rs` `local_fakeip_icmp_ipv6_route_warning` + 特权 interface_routes_ipv6_prefix_selects_the_kernel_route（对照 TestInterfaceRoutesIPv6Prefix，integrate run 53155284816 core-ebpf 作业 sudo 步实跑 ok）；tc `tc_start_tests.rs` 成功后 "icmp warning"、d6_runtime_failure 不告警；tc `interfaces/tests.rs` reconcile 成功告警/失败不告警；ext `fakeip_icmp_route.rs` F1–F5；日志文案里配置名沿用本仓 `fakeip-icmp`，见 docs/ebpf-config.md:90） |
| W1 | PrepareTCWithSelfBypass：有 self-bypass 时取 `PreparedMap()`（失败原样返回），local 时 `beginStorageSelection()`；成功且用了 storage → `ActivateStorage()`，成功未用 → `setStorageFallback(reason)` | sing-ebpf internal/core/access.go:59-78 | done（core-ebpf-tc 单测；ext 接线） |
| W2 | 生产 PrepareTC：`prepare_tc` 校验（已移植）→ 每次加载新建一个 `ReplacementPinDir` 并把 path 交给 `AyaTcLoader.pin_dir`，加载结束（成败）即析构 → `load_tc_resources` → `into_loaded(split)` → `TcBackend::assemble`（首次 control 写 + populate）；pin 目录建不了的错误原样返回 | tc.go:246-479；loader.go:423-447；pin_dir.rs P1–P5 | done（core-ebpf-tc 单测；ext 接线） |
| W2a | `LoadPrivateLookup`（tc.go:1374-1400）同样每次持有一个 `ReplacementPinDir` | tc.go:1374-1400 | gap（private lookup 加载归 b1b-b B7；本轮提供 `with_replacement_pin_dir` 助手，B7 调用） |

## EnableTcBackend / janitor / 规则集 / 回收

| # | 行为 | 上游 | 状态 |
|---|---|---|---|
| D7 | `backend != nil` 才 `backend.Enable()`，错误原样返回（runtime-core 只在 tc_backend 时跑此段，已有） | lifecycle_start.go:137-141 | done（core-ebpf-tc 单测；ext 接线） |
| D8w | janitor：`tcBackend()==nil` 或已起不重复起；sweeper 用 `CurrentSweeper`，每次从当前 TC runtime 取 backend 的 store；起后把 requester 放进 `Interfaces.maintenance` | tc_maintenance.go:64-75, 126-145 | done（`CurrentTcBackend` 独立锁 + `CurrentSweeper`，§113；单测 d11a_current_backend_slot_has_its_own_lock） |
| D11 | `ReclaimPreviousTcDataPlane` = closeTCDataPlane：取出当前 runtime 关闭；关后仍开着 → 放回，错误为空则 `TC eBPF data plane remained open after close` | lifecycle_resources.go:204-221 | done（core-ebpf-tc 单测；ext 接线） |
| D11a | `tcBackend()` = 当前 runtime 的 `Backend()`；runtime 关掉 backend 后为 nil | lifecycle_resources.go:50-57；runtime/api.go:134-141 | done（core-ebpf-tc 单测；ext 接线） |
| W3 | `RuleSetHost.backends`：shared → shared SA 且有 TC backend 时 TC(`UpdateSharedDestinationDecisions`)；local → local SA 且有 TC backend 时 TC(`UpdateLocalDestinationDecisions`)；cgroup / packet_rewrite 归 B1c/B1d | inbound_policy.go:49-69 | gap（`TcBackend` 还没有 `update_{local,shared}_destination_decisions`：bypass 前缀 trie 的 fd 在 AyaTcObjects 里，归 b1b-b；本轮接 provider，TC 目标等方法落地） |

## 待定项（按 NetProxy 定案）

| # | 决定 | 参考 NetProxy | 理由 |
|---|---|---|---|
| N1 | Android 构建（`target_os = "android"`）用 Compact 容量 8192，其它 0（默认 32768） | NetProxy 打包的 sing-box 内核以 `GOOS=android GOARCH=arm64` 构建（.github/workflows/update-resources.yml:100-108），所以走 lifecycle_start.go:312-314 的 Compact 分支 | 与 NetProxy 实际运行条件一致 |
| N2 | `fakeip_icmp: reply` 时生产 PrepareTC 在 TC 后端组装后加载 ICMP echo-reply 对象（`PrepareICMPEchoReply`，族开关 EnableIPv4/EnableLocalIPv6/EnableSharedIPv6、TC 策略），后端持有；失败关后端并合并 Close 错误。构建未嵌入 `icmp_echo_reply.o` 时在任何加载前拒绝：`TC eBPF ICMP echo reply is not available in this build` | NetProxy 允许 `fakeip_icmp` = off/reply（src/netproxyd/internal/inbound/ebpf.go:22）；sing-ebpf 57b271b tc.go:480-487、icmp_echo_reply_backend.go:102-142 | 决定（icmp-reply，第二十九轮）：按上游移植加载；上游 bpf2go 总带对象，本移植对象由 CI 经 CORE_EBPF_TC_OBJ_DIR 可选嵌入，缺对象时提前拒绝（不做无用的 TC 加载），失败而非静默不回 ICMP |
| N3 | 生产 TC 对象来源可注入；`tc/build.rs` 在 `CORE_EBPF_TC_OBJ_DIR`（含 `tc.o` / `tc_storage.o` / `private_lookup.o`，CI 由 ebpf-progs 编出）存在时把三个对象 8 字节对齐嵌入，`built_in_tc_objects()` 给出 Some，`later_loads` 由此取 private_lookup（K2 生产来源）；未设该变量的构建仍为 None → PrepareTC 返回 `TC eBPF objects are not built into this binary` | NetProxy 用 sing-ebpf 的 bpf2go 内嵌对象（BPFGen.LoadTC），没有「无对象」状态 | 对齐 NetProxy：发布构建（core 作业）嵌入；无对象构建保留明确失败。**排序：含嵌入的分支须在 L11（TC 监听 accept 循环）合入后再合**，否则生产会出现「有监听无人接」。单测 `n3_*`（prepare_prod_tests.rs） |


## 交接备注

- b1b-b 的 wip/feat/b1b-b7k@57bf996（未审）给 `AyaTcLoader` 加了 `later_loads`；合入后 `prepare_prod::prepare_tc_backend` 构造 loader 时要传 `Some(AyaLaterLoads::new(objects.private_lookup))`。已接（merge b7k@f0bcb1a，`prepare_prod::later_loads`）；生产来源（连同 tc/tc_storage）见 N3（wip/feat/b1b-n3-embed）。
- ext 只在 CI `core-ebpf-ext` 作业编译；本机未编译 ext（推断：类型已按 tc crate 公开 API 核对）。
