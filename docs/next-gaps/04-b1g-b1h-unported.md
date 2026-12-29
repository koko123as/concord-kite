# b1g 未移植 6 项与 b1h 的 tc_map_pressure / shared_map_pressure：上游位置、NetProxy 是否有、工作量

> 2026-12-30，对照代理（只读，未编译）。上游 reF1nd/sing-box @8fcc403、reF1nd/sing-ebpf @c897f17c110c、NetProxy main @dfa0788；
> 本仓库 integrate/ebpf @0eea129（已含 b1g@15eafdd、b1h@f6217f8）。每条标「确认」/「推断」。

## 判定「NetProxy 有没有」的口径（原则 2）

- 「确认」NetProxy 不自己实现 eBPF 数据面，它打包 reF1nd/sing-box `v1.15.0-beta.6-reF1nd.1`（`with_ebpf`）：
  `.github/resources.json::singBox`、`src/netproxyd/go.mod` 的 `replace`。该 tag 的 `protocol/ebpf` 与 8fcc403 只有小差异
  （`git diff --stat` 29 个文件，主要是 `udp_pre_match`、`udp_nat`、`udp_client_state` 的增量与测试）。
- 「确认」NetProxy 的 UI / 校验允许 `local.data_plane: socket_assign | cgroup`、`shared.data_plane: socket_assign | packet_rewrite`、
  `fakeip_icmp: off | reply`、`udp_fragment`（`src/manager/shared/.../sing-box.schema.json` 第 3668、3899、9105 行；
  `src/netproxyd/internal/inbound/ebpf.go` 第 22 行；`InboundViewModelTest.kt`），本仓库 §3 字段表也全部保留了这些值（确认）。
- 因此：**凡是上述配置能走到的上游代码路径，都算「NetProxy 有」**；只有 NetProxy 配置走不到的（如 checksumoffload 测试工具、
  非 Android 平台分支）才按原则 2 删。下面 7 项全部能走到 → 建议全部移植，不删。

## 汇总

| 项 | 上游 文件::函数 | NetProxy 可达 | 建议 | 工作量（推断） | 归属 |
|---|---|---|---|---|---|
| 1 批量 map | sing-ebpf `internal/core/map.go` | 是（所有后端的策略更新与清扫） | 移植 | 中：~300 行 + 3 单测 + 1 特权测 | B1b（与 tc map 写入一起） |
| 2 LPM 兼容检查接线 | sing-ebpf `internal/core/kernel_compat.go::checkLPMTriePolicyCompatibility` 的 10 个调用点 | 是（Android 15 GKI 6.6 设备） | 移植（逻辑已在，接线） | 小：每个写 LPM 处 1–3 行，~10 处 | B1b / B1c / selfbypass |
| 3 TC 控制标志位 | sing-ebpf `internal/core/policy_vector.go::policyVector.tcFlags`、`tc.go::{tcFlags, prepareTC 第 388–410 行}`、`policy_update.go`（动态位） | 是（每次 TC 加载与策略更新） | 移植 | 小–中：~150 行 + 2 单测 | B1b |
| 4 规则集重试调度 | sing-box `protocol/ebpf/interface_retry.go`、`interface_reconcile.go::tcInterfaceHealthCheck`（第 96 行）、`inbound_policy.go::{reconcilePolicyLocked, retryBypassRuleSetIfNeededLocked}` | 是（`bypass_rule_set: [geoip/cn]` 是 NetProxy 默认） | 移植 | 中：~450 行 + ~12 单测 | B1b（接口监视循环） |
| 5 UDP NAT 会话服务本体 | sing-box `protocol/ebpf/udp_nat.go`、`udp_nat_cleanup.go`、`udp_client_state.go`、`udp_session_registry.go`、`udp_reply_socket_pool.go`、`udp_batch_scratch.go` | 是（`network: [tcp, udp]` 默认） | 移植 | 大：~2100 行 Go，Rust 约 1500 行 + 迁移上游单测 | B1d（ext 内，依赖 `FlowHandler`） |
| 6 fakeip_icmp RTM_GETROUTE | sing-box `protocol/ebpf/fakeip_icmp_route.go::{warnIfLocalFakeIPICMPIPv6Unroutable, interfaceRoutesIPv6Prefix}` | 是（`fakeip_icmp: reply` 可选） | 移植 | 小：~80 行（netlink 请求 + 解析） | B1d / probe |
| 7 tc_map_pressure / shared_map_pressure | sing-box `tc_maintenance.go::sweepTCAssignmentMaintenance`（第 166–175 行）、`shared_rewrite_maintenance.go::runFlowJanitor`（第 189–198 行）、`maintenance_scheduler.go::updateMapPressure`；sing-ebpf `runtime/maintenance.go::{UpdateMapPressure, MapUsageAtLeastPercent, MapUsageAbovePercent}` | 是 | 移植（纯逻辑先行，事件随 janitor） | 小：纯函数 ~60 行 + 4 单测；事件接线随 B1b janitor | config（纯）+ B1b |

## 1. 批量 map 操作

- 上游（确认）：`map.go::updateMapBatch` / `updateMapBatchChunk`（每批 ≤ `mapBatchMaxEntries = 1024`，`BPF_MAP_UPDATE_BATCH`，
  不支持时降级逐条 `updateMap`，结果记在 `mapBatchSupport` 原子三态：unknown / supported / unsupported）、`deleteMapBatch` /
  `deleteMapBatchChunk`、`mapScanScratch::{scan, scanBatch, scanFallback}`（`BPF_MAP_LOOKUP_BATCH` 按预算分段扫描、游标续扫，
  `ENOSPC` / 不支持时降级 `GET_NEXT_KEY` 遍历）、`mapBatchUnsupportedError`（`ErrNotSupported`、`ENOSYS`、`EINVAL`、`EOPNOTSUPP`、
  `ENOTSUPP(524)`）。
- 调用点（确认）：`policy_runtime.go` 第 49（UID 策略）、299/305（bypass CIDR 写）、317/323（bypass CIDR 删）、371（源 MAC）；
  `shared_network_policy_runtime.go` 第 88；扫描：`cgroup_socket.go:440`、`cgroup_udp_reclaim.go:107/119`、`map_occupancy.go:416`、
  `shared_network_flow.go:362/440`、`tc_assignment.go:559`、`tc_return.go:276/315`。
- 本仓库现状（确认）：`config/src/ruleset.rs` 的 `CidrMapWriter { put, delete }` / `PrefixSetMap` 是逐条接口，
  `replace_cidr_policy_map_with_capacity` 已做容量预删与回滚；内核实现层尚不存在（B1b 未开始）。
- 移植建议：在将来的 `core-ebpf-tc`（或共享的 map 层，推断放 `core-ebpf-loader` 旁的 `core-ebpf-maps`）实现
  `update_batch` / `delete_batch` / `ScanScratch`，用 `bpf(2)` 原始调用（本仓库用 aya 0.16；其是否提供 batch 高阶 API 未核，推断需手写 `bpf_attr`，可复用 selfbypass `sys.rs` / probe `bpf.rs` 的封装）；
  `CidrMapWriter` 增加默认实现的 `put_many` / `delete_many`，由真实实现覆写为批量（纯逻辑与回滚不变）。迁移
  `map_test.go::{TestBatchScanResumesWithinBudget, TestBatchScanYieldsAfterShortNonterminalBatch}`、`selection_test.go::TestBatchSelectionUsesObservedCommandResult`，
  特权 `map_integration_test.go::TestMapBatchIntegration` 走 `#[ignore]` + `KITE_EBPF_PRIV=1`。

## 2. LPM 兼容检查接线

- 上游（确认）：`kernel_compat.go::checkLPMTriePolicyCompatibility(scope, entries)`：`entries == 0` 直接通过；首次调用
  `detectLPMTrieKernelSafety`（6.6.0–6.6.46 且 BTF 无修复 → 拒绝，文案 `refusing to update <scope> LPM trie on kernel <rel>: …`），
  再一次性 `probeLPMTrieUpdate`（建 1 项 `LPMTrie` 写一次）。调用点：`cgroup_backend.go:215`（"UID"）、`cgroup_policy_runtime.go:45`、
  `kernel_probe.go:268`（"policy"，预检）、`policy_runtime.go:123`、`policy_update.go:109`、`process_tracker.go:122`、
  `shared_network_policy_runtime.go:18/95`、`tc.go:297`。
- 本仓库现状（确认）：逻辑**已移植两份**——`runtime-core/src/kernel.rs::{known_unsafe_lpm_trie_release, detect_lpm_trie_kernel_safety,
  LpmTrieChecker}`（含「entries 为 0 跳过、探测只跑一次」单测）与 `selfbypass/src/kernel_compat.rs`；`core-ebpf-probe` 预检侧
  有 6.6.0–6.6.46 检查（计划 §2，确认）。缺的只是在写 LPM map 前调用。
- 移植建议：先把两份合成一份（计划 §3 已建议放 `core-ebpf-probe` 或共享 crate），暴露 `pub fn check_lpm_trie_policy_compatibility(scope:&str,
  entries:usize) -> Result<(), String>`（进程级 `OnceLock` 缓存，照上游 `sync.Once`）；然后在 B1b（TC 策略 / 共享网络策略）、B1c（cgroup
  策略、UID 表）、selfbypass（`process_tracker` UID 表）写入前各加一行，scope 文案逐字照上游。工作量小，但必须在 B1b/B1c 的 map 写入代码出现时同步加，
  否则 Android 15 的 GKI 6.6 早期补丁级设备可能内核 panic（上游注释：LPM trie UBSAN 缺陷）。

## 3. TC 控制标志位

- 上游（确认）：`policy_vector.go::policyVector::{tcFlags, cgroupFlags, sharedFlags}`；`tc.go::tcFlags(config, policy)`（第 642 行）在
  `prepareTC`（第 388–410 行）里组成 `tcControl{Enabled, Flags, DeliveryInterface, RoutingMark, ListenerPort, ReservedPolicy,
  NetworkGeneration, DeliveryMAC}`，再按 bypass mark / include-exclude source / source MAC 补位；`policy_update.go` 第 657–683 行只改
  `tcDynamicPolicyFlags` 那部分并在失败时回滚；`selection.go:76/93` 读 TCP/UDP 位。单测 `policy_vector_test.go::TestPolicyVectorEncodesEachDataPlane`、
  `tc_test.go::TestTCIPv6PathFlags`。
- 本仓库现状（确认）：BPF 侧位定义已在 `feat/b1-bpf-programs` 的 `abi/src/tc.rs::flag`（`IPV4`…`PRIVATE_LOOKUP`，与 `SB_TC_FLAG_*` 对齐）、
  `abi/src/misc.rs`（ICMP echo）、`abi/src/shared_network.rs::flag`；用户态的 `policyVector` 编码与 `tcControl` 组装**没有**（`git grep tcFlags` 只有
  `tools.rs` 的 CLI 标志，无关）。
- 移植建议：`config/src/policy.rs`（或新 `policy_vector.rs`）加 `PolicyVector` 与三个编码函数，常量引用 `core-ebpf-abi`（需 config 依赖 abi，
  或把纯编码放进 abi crate，推断后者更顺：abi 已是 `no_std` 共享层）；迁移上面 2 个单测。动态位的回滚随 B1b 的 `update_policy`。

## 4. 规则集重试调度

- 上游（确认）：`inbound_policy.go::reconcilePolicyLocked(isRetry)` 维护 `bypassRuleSetState.{dirty, needsRetry, inconsistent}`；
  非确定性错误（`isDeterministicPolicyError` 为假）置 `needsRetry`；重试只由接口监视循环触发：`interface_reconcile.go::tcInterfaceHealthCheck`
  第 96 行 `outcome.bypassRuleSet = i.retryBypassRuleSetIfNeededLocked()`，`interface_retry.go::{runTCInterfaceUpdateLoopWithPolicy,
  newTCRetryTimer, nextTCRetryDelay}` 为每个组件（general / bypass rule set）独立退避。单测：`inbound_policy_test.go::{TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries,
  TestBypassRuleSetExpectedVersionTracksTheLatestAttemptEvenOnFailure, TestUpdateBypassRuleSetWakesTheSchedulerOnFailure}`、
  `interface_monitor_retry_components_test.go`（7 个）、`interface_monitor_retry_test.go`（5 个）。
- 本仓库现状（确认）：`config/src/ruleset.rs` 已有编译、按后端顺序应用、LIFO 回退、`BackendVersion`；没有 `needsRetry` 状态机与定时器。
- 移植建议：状态机（`dirty/needsRetry/inconsistent` + 确定性错误分类）放 `config/src/ruleset.rs`（纯逻辑可测）；重试定时器与退避（可注入时钟）放
  `runtime-core`（新 `retry.rs`，照 `interface_retry.go`，`tcRetryTimer` trait 化）；由 B1b 的接口监视循环（03 文档 b.8）驱动。工作量中等，单测较多但都是纯逻辑。

## 5. UDP NAT 会话服务本体

- 上游（确认）：`udp_nat.go`（965 行：`newUDPNATService`、`udpNATService::{start, NewPacket, NewPacketBuffer, NewPacketBufferBatch, connection,
  reserveQueueBytes, Purge, ReleaseSocket, diagnostics, registerReleaseConnection, Close}`、`udpNATConn::{newPacket*, enqueuePacketLocked,
  dequeuePacketLocked, ReadPacketContext, waitPacket}`）、`udp_nat_cleanup.go`（超时堆 + `cleanupLoop`）、`udp_client_state.go`（553）、
  `udp_session_registry.go`、`udp_reply_socket_pool.go`、`udp_batch_scratch.go`。
- 本仓库现状（确认）：`config/src/udp.rs` 只移植了纯部分（会话键 `UdpSessionKey`、`UdpNatQueueBudget`、`admit_packet`、`packet_memory_cost`、
  `SocketReleaseRegistry`、`udp_fragment_sockopts`）与 b1g 迁来的相关单测；会话、任务、LRU、超时、回包 socket 池都没有。
- 移植建议：本体放 ext（`ext/src/udp/`，03 文档 d.1–d.3），因为它要把每个会话交给核心 `FlowHandler::handle_udp` / `open_udp_assoc`，回包经
  `UdpReply`；goroutine → tokio task，超时堆用 `tokio::time::DelayQueue` 或照搬二叉堆（推断照搬以便迁移 `udp_nat_cleanup` 单测）。ext 只在
  准备好的核心树里编，单测须经 release.yml（见 02 文档 CI 登记，可在测试命令里加 `-p concord-core-ebpf-ext`）。若想沙箱可测，可把不依赖
  `concord-common` 的队列 / 超时 / 登记部分再抽进 `config::udp`。这是 7 项里最大的一块。

## 6. fakeip_icmp 的 RTM_GETROUTE

- 上游（确认）：`fakeip_icmp_route.go::warnIfLocalFakeIPICMPIPv6Unroutable(localInterface)`：local 启用、`fakeip_icmp=reply`、有 IPv6 FakeIP 段
  时，`netlink.LinkByName` + `interfaceRoutesIPv6Prefix`（`netlink.RouteGet(prefix 内一个地址)`，看返回路由的出接口是否本地 TC 接口），否则经接口
  警告限流器 WARN；从不阻止启动。
- 本仓库现状（确认）：`config/src/fakeip_icmp.rs` 有纯部分（目标地址选择、结果判定与文案）；`core-ebpf-probe/src/netlink.rs` 已有
  `build_request` / `parse_messages` / `request_messages` / `link_by_name`，没有 `RTM_GETROUTE`。
- 移植建议：`probe/src/netlink.rs` 加 `route_get(dst: Ipv6Addr) -> Result<Vec<RouteInfo{oif, table, ..}>, NlError>`（`RTM_GETROUTE` +
  `RTA_DST`，解析 `RTA_OIF`），约 60–80 行 + 一个解析单测（用录制的 netlink 字节）；调用放 B1b `startTCDataPlane` 成功之后（03 文档 b.3 / d.5）。

## 7. b1h：tc_map_pressure / shared_map_pressure

- 上游（确认）：滞回参数两处相同：进入 70%、退出 50%、连续 3 轮低于退出线才清除、压力下 `max_idle` 15 秒（`tc_maintenance.go` 第 14–19 行、
  `shared_rewrite.go` 第 21–24 行）；`maintenance_scheduler.go::updateMapPressure` 转调 sing-ebpf `runtime/maintenance.go::UpdateMapPressure`
  （`Capacity == 0` 不变；未激活时 `≥ enter%` 进入；激活时 `> exit%` 保持并清零计数，否则计数满 `ExitRounds` 退出）。TC 侧取 assignment 与 return
  两表中占比更高者（第 156–159 行注释）；共享侧 `reservationPressure` 强制保持。事件：进入 WARN `tc_map_pressure {entries, capacity, max_idle}` /
  `shared_map_pressure {…}`，退出 INFO `*_cleared {entries, capacity}`。单测：`maintenance_test.go::{TestTCAssignmentPressureHysteresis,
  TestTCAssignmentPartialUsageIsNotPressureEvidence}`、`shared_rewrite_test.go::{TestUpdateSharedRewriteFlowPressure, TestFlowUsagePressure,
  TestSharedFlowWakeMaintainsPressureSweeps}`、sing-ebpf `runtime/maintenance_test.go::TestUpdateMapPressure`。
- 本仓库现状（确认）：`config/src/runtime_diagnostics.rs` 已有 `map_pressure` 字段与 `derive_current_issue → "map_pressure"`；`events.rs` 没有这两个事件，
  滞回函数没有。
- 移植建议：纯函数 `update_map_pressure` / `map_usage_at_least_percent` / `map_usage_above_percent` 与常量放 `config`（新 `maintenance.rs`），事件名与字段
  加进 `config/src/events.rs`，迁移上面 6 个单测中的纯逻辑部分（`TestSharedFlowWakeMaintainsPressureSweeps` 依赖 janitor，随 B1b）；发事件的调用放 B1b 的
  `tc_maintenance` 与共享 janitor（03 文档 b.7 / b.9）。可现在单独做（不编核心、沙箱可测）。

## 可立即开工（不依赖 B1b 骨架、不编核心）的子集

项 3（PolicyVector 编码）、项 4 的状态机部分、项 6 的 `route_get`、项 7 的纯函数与事件定义、项 2 的「两份合一」——都在 `native/core-ebpf` workspace 内，
沙箱可 `cargo test`（需拿编译锁）。
