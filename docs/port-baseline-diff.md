# 旧基线移植 vs 钉住版：待对齐项（verify，2026-12-30）

对照基线（用户定案 2026-12-30）：NetProxy go.sum 实际编进的 reF1nd/sing-box `v1.15.0-beta.6-reF1nd.1`（e04d310）、
sing-ebpf `57b271b`、sing-tun `6aa3075`（reF1nd）、sing `12cf03d`（reF1nd）、netlink `b006b90`（sing-tun/sing 按 sing-box go.mod 的
replace；第六轮由 `302c492`/`36ef201` 切换，见文末「基线切换」）。旧基线 sing-box `8fcc403`、
sing-ebpf `c897f17`、sing-tun `561a769` 只作参考。本文件登记本仓库按旧基线移植、而钉住版没有或不同的部分。
行号均为钉住版行号，除非写明「旧」。udp-nat 的 D1–D4（表级 bindTCAssignment、ReadPacketContext、freelru Inserts、
udp-timeout 回绕）已由 integ 另行登记，交 netproxy，本文件不重复。

每项格式：现状（Rust 文件）→ 钉住版行为 → 决定（按定案：一律按 NetProxy 钉住版）→ 归属建议。

## 0. 版本关系（确认）

- sing-ebpf：`57b271b` 是 `c897f17` 的祖先，中间隔 3 个提交：`882e951`（依赖）、`a780119`（tc：选中后丢弃指定目的端口）、
  `c897f17`（策略运行时动态更新 `UpdatePolicy`）。即旧基线比钉住版**新**，本仓库移植了钉住版没有的功能。
- sing-box：钉住 `beta.6-reF1nd.1` 的 `protocol/ebpf` 与旧 `8fcc403` 相比：`inbound_policy.go` 370 行 vs 1121 行；
  钉住版没有 `pre_match.go`；`action_policy.go`、`interface_retry.go`、`shared_rewrite.go`、`lifecycle_start.go`、
  `inbound.go` 有差异。钉住版 sing-box 不调用 sing-ebpf 的 `UpdatePolicy`（grep 确认），只调
  `Update{Local,Shared}DestinationDecisions` / `UpdateDestinationDecisions`。
- 钉住版 sing-box go.mod 有 `replace sing-ebpf => reF1nd/sing-ebpf v0.1.0-beta.8`；NetProxy 在 sing-box 目录里构建，replace 生效。
  proxy.golang.org 的 `.info`：reF1nd/sing-ebpf `v0.1.0-beta.8` 与 require 的 CHIZI-0618/sing-ebpf 伪版本是同一提交
  `57b271b3ef80bf9fec8348b2c48d572943b5a9a5`，两种读法结论相同（确认）。

## B1 运行时策略更新：编译策略整体替换 → 只更新 bypass 目的 CIDR（确认差异，最大项）

- 现状：`config/src/policy_update.rs`（PolicyUpdater，注明移植自旧 8fcc403 inbound_policy.go：
  `startPolicySubscriptions`、`onRouteRuleStatusChanged`、`preparePolicyPlanLocked`、`reconcilePolicyLocked` +
  `maxPolicyCoalescePasses=4`、`applyCompiledPolicyToBackends`、fingerprint）；`tc/src/policy_update.rs` + `tc/src/target.rs`
  （sing-ebpf c897f17 `TCBackend.UpdatePolicy`，所有可变策略图事务更新 + LIFO 回滚 + ErrImmutablePolicy/ErrPolicyCapacity）；
  ext `executor.rs:321` 建 PolicyUpdater，`interfaces.rs` 把它当 `UpdaterRuleSet` 接进 TC 接口循环。
- 钉住版：`inbound_policy.go:19-370`。每个 scope（local/shared）一个 `bypassRuleSetState`（generation / appliedGeneration /
  dirty / needsRetry / inconsistent / expectedVersion / 各后端 version）。
  - `startBypassRuleSets`（:78-99）：对 `state.ruleSets`（只有显式 `bypass_rule_set`）IncRef + RegisterCallback，
    `refreshRuleSetsLocked(shared, startup=true)`，失败则 stop 并返回错误；之后起 worker。
  - 规则集回调 `updateRuleSet`（:179-193）：generation++、dirty=true、非阻塞发 `policyWake`。
  - 独立 goroutine `bypassRuleSetWorker`（:135-145）收 `policyWake` → `refreshDirtyRuleSets`（:147-161）：失败时
    needsRetry=true、`policyWarnings.warn("refresh ", name, ": ", err)`、`notifyTCInterfaceUpdate()`（交给 TC 接口循环重试）。
  - 重试 `retryRuleSetLocked`（:203-234）：先看任一后端 RequiresRebuild → Unrecoverable；否则 needsRetry 时 retryCount++
    再 refresh；警告文案 `"retry ", name, ": ", err`。
  - `refreshRuleSetsLocked`（:242-266）：只取 `ExtractIPSet` 前缀 → `compileBypassCIDRDecisions` → 与 initial 合并 →
    `applyRuleSetPolicyLocked`；startup 且无 IP 集时 WARN `no destination IP CIDR rules found in rule-set: <name>`。
  - `applyRuleSetPolicyToBackends`（:303-337）：后端依次 apply，失败时 LIFO revert（`revertBypassCIDRBackends` :269-277），
    revert 失败 → `"<name> left inconsistent on: a, b"`。shared scope 先发布 `sharedDestinationPolicy`（:287-293）。
  - 后端只有 `UpdateSharedDestinationDecisions`（TC shared）、`UpdateLocalDestinationDecisions`（TC local）、
    cgroup / packet_rewrite 的 `UpdateDestinationDecisions`（:49-69）。动作策略（端口、源 CIDR/MAC、force、UID）启动后不变。
- 决定：按钉住版。运行时只做 bypass 目的 CIDR 更新；PolicyUpdater 的编译策略候选/fingerprint/coalesce 路径与
  tc `UpdatePolicy` 不再接线（是否删除代码及其测试按 MIGRATION.md 退役流程登记，由审查定）。
  **r28-c3（交审查）**：删。`tc/src/policy_update.rs`（`update_tc_policy` 等）+ `policy_update_goref.rs`、`tc::error::policy_error`、
  `config::ruleset_retry::{PolicyError, PolicyErrorKind}`、`config::tc_flags::tc_dynamic_policy_flags`、`abi::TC_DYNAMIC_POLICY_FLAGS`
  退役；依据：全仓无生产调用者（`git grep` 确认，仅各自测试），钉住 sing-ebpf 57b271b 无 `UpdatePolicy`/`policy_update.go`/三个错误类、
  e04d310 只调 `UpdateLocal/SharedDestinationDecisions`。`TcCidrMap`/`TcPortMap`/`TcMacMap` 移到 `tc::populate`。登记见 MIGRATION.md。`config/src/ruleset.rs`
  已有 `applyRuleSetPolicyToBackends` / `revertBypassCIDRBackends` 的移植，但其模块注释仍引旧版
  `staticRouteRuleSetPrefixes` / `prepareScopeSubscriptionPlan`（钉住版没有，grep 确认），需按 :242-266 复核。
  参考：钉住 inbound_policy.go 全文。理由：定案 1、2。
- 归属建议：netproxy（与 Q-I「去掉 tc/monitor.rs 策略唤醒轮」同一处，见 B2），ext 接线由 b1b 配合。

- 进展（netproxy，第七轮）：N1a 新模块 `config/src/bypass_rule_set.rs`（`BypassRuleSetScopes` 锁内状态机 +
  `BypassRuleSets` worker，宿主接口 `BypassRuleSetHost`），按钉住 :17-266、:283-294 移植，单测 `bypass_rule_set_tests.rs`
  逐条注明行号（含 inbound_policy_test.go:295、:391、:458 三条移植）。ext/tc 接线（替换 PolicyUpdater / UpdaterRuleSet）
  为 N1b，未做。
- 「确定性错误不重试」核对（确认）：钉住 e04d310 没有 `isDeterministicPolicyError`（grep 无），sing-ebpf 57b271b 也没有
  `ErrPolicyCapacity` / `ErrImmutablePolicy`（grep 无；容量超限是普通 `E.New("TC eBPF bypass CIDR policy exceeds map capacity")`，
  tc.go:1112-1114）。所以 `ruleset_retry.rs` 的 `is_deterministic_policy_error` → `Settled` 分支**不等于**钉住的
  `requiresRebuild` 分支：钉住版刷新失败一律 `needsRetry = true`（:155），重试失败只有任一后端 `RequiresRebuild` 才
  `Unrecoverable` 并停止重试（:208-219、:225-228），否则 `Recoverable`、每轮再试（容量错误也是）。
  决定：按钉住版（新模块不做确定性分类，单测 `retry_failure_is_recoverable_even_for_a_capacity_error`）；
  参考 inbound_policy.go:147-161、:203-234；理由：定案 1。`ruleset_retry.rs` 与旧 PolicyUpdater 在 N1b 接线换掉后按
  MIGRATION.md 退役流程登记。

## B2 TC 接口循环没有策略唤醒通道（确认差异；与 netproxy Q-I 重叠）

- 现状：`tc/src/monitor.rs` `run_tc_interface_monitor_with_updater` / `_with_policy_warnings`（policy_update 钩子、
  记录 `{Unknown,Unknown,policy}` outcome）。
- 钉住版：`interface_retry.go:150` 调 `runTCInterfaceUpdateLoopWithHealth(ctx, updates, drift, health, update, onScheduleChange)`，
  没有 `policyUpdates` 通道与 `triggeredByPolicy` 分支（旧 :226-296）；规则集刷新在 B1 的独立 worker 里，失败只
  `notifyTCInterfaceUpdate()`，由下一轮 `update` 里的 `retryBypassRuleSetIfNeededLocked` 重试。
- 决定：按钉住版去掉策略轮；bypass 规则集重试只经 update 轮。归属：netproxy（Q-I 已在做，本项补充依据）。
- 核实（N2，确认，已随 Q-I 完成）：`runtime-core/src/retry.rs` `Wake` 只有 Update/DriftCheck/Timer，对应钉住
  interface_retry.go:239-247 的三个 select 分支；`TcUpdateOutcome` 三个分量（shared_rewrite/general/bypass_rule_set）对应
  :264-268；tc/runtime-core/ext 无 `Wake::Policy`、`notify_policy`、`triggered_by_policy`（grep）。worker 的
  `refresh_dirty_rule_sets`（tc/src/monitor.rs，inbound_policy.go:135-161）失败只 `notify_update`，成功不唤醒；update 轮里
  `update_tc_interfaces` 先 sweep 再 rule-set 重试（interface_reconcile.go:95-96）。NetProxy 出货核心即 e04d310，故以此为准。单测：monitor.rs
  `failed_rule_set_is_retried_by_the_interface_round_and_arms_the_timer`、Settled 不唤醒一条，及 retry/tests.rs
  `loop_wakes_are_exactly_the_pinned_select_cases`。残留：config `policy_update.rs` 的 `wake_policy_update*`、ext
  `WakePolicyUpdateIfDirty` 启动步是旧 PolicyUpdater 的 worker 唤醒（不是接口循环），随 B3/N1c 删除并经 MIGRATION.md 退役。

## 定案 B2（8fcc403 整套动态策略）：按 e04d310 不做（用户 2027-01-01 定案）

- 决定：按 NetProxy 出货核心 e04d310 不做 8fcc403 的整套动态编译策略（运行期重编动作策略、`currentCompiledPolicy()`、
  PolicyUpdater 会话/合并/指纹、sing-ebpf c897f17 `UpdatePolicy`）。运行期只做 bypass 目的 CIDR 的按 scope 刷新（B1）。
- 参考：`protocol/ebpf/shared_rewrite.go` e04d310:98-127（`prepareBackend` 用启动时 `compiledPolicy` 准备后端，再套
  `sharedStartingPolicy()`）对 8fcc403:134-154（`currentCompiledPolicy()`，无 starting policy 步骤）；
  `protocol/ebpf/dynamic_policy_test.go` 仅 8fcc403 有，e04d310 没有（确认，ls）；`inbound_policy.go` e04d310 370 行对 8fcc403 1121 行。
- 理由：NetProxy 出货不依赖动态编译策略；稳定优先。与上节 B2（接口循环无策略唤醒）及 B5/E1 一致。
- 落地（第二十七轮 c3）：删除残留的 8fcc403 合并 reconcile 形态（`ruleset_retry::reconcile_policy` 等、`tc::monitor::RuleSetRetry`），
  测试迁移登记 native/concordd/tests/MIGRATION.md。

## B3 启动顺序：初始策略 = compileActionPolicy，bypass 规则集在后端启动后接入（确认差异）

- 钉住 `lifecycle_start.go:82-86`：`compiledPolicy, err := i.compileActionPolicy()`；`:122-124` 在后端就绪后
  `startBypassRuleSets()`，失败报 `initialize TC eBPF bypass_rule_set`。没有 `startPolicySubscriptions` /
  `prepareInitialPolicyLocked` / `commitInitialPolicyCandidateLocked` / `recordInitialPolicyBackendsLocked`（旧 :82-87, :128）、
  也没有 `wakePolicyUpdateIfDirty`（旧 :148）。`:304` 用 `i.compiledPolicy`（旧 `currentCompiledPolicy()`）。
- 钉住 `:564-583` 判断是否需要规则路径：不看 `preMatch`（旧 :565-567），只看 `len(ruleSets) > 0`。
- Rust（确认）：`runtime-core/src/start.rs:284-310` `StartStage::ORDER` 按旧顺序：`StartPolicySubscriptions`（第 4 步，编译前）、`CompileInitialPolicy`/`CommitInitialPolicy`（候选）、`RecordInitialPolicyBackends`（在 `StartSharedRewriteDataPlane` 之后）、`WakePolicyUpdateIfDirty`（在 `StartTcInterfaceMonitor` 之后）；ext `executor.rs:460-490` 实现这三步。
- 钉住顺序（lifecycle_start.go:78-130）：resolveAndroidUIDPolicy → compileActionPolicy → checkKernelCapabilities → startProcessTracker → startTCListenersIfNeeded → startCgroupDataPlane → setupLocalRoutes → startTCDataPlane → **startBypassRuleSets**（:122，TC 之后、startSharedRewriteDataPlane 之前）→ startSharedRewriteDataPlane → cgroup attach …。即 Rust 应删 3 个旧步骤、在 StartTcDataPlane 与 StartSharedRewriteDataPlane 之间加 StartBypassRuleSets（失败文案 `initialize TC eBPF bypass_rule_set`），并更新 ORDER 的单测。
- 决定：按钉住版顺序与错误文案。归属：b1b（ext 接线）+ netproxy（config）。
- 完成（N1c/B3，feat/netproxy-n1c-b3）：`StartStage::ORDER` 22 步按 lifecycle_start.go:70-160（`CompileActionPolicy`、
  `StartBypassRuleSets` 在 `StartTcDataPlane` 与 `StartSharedRewriteDataPlane` 之间），单测 `start_order_is_the_pinned_start_inbound`；
  ext 以 `tc::bypass_host::RuleSetHost` 运行 `BypassRuleSets`；旧 PolicyUpdater、`wake_policy_update*`、`WakePolicyUpdateIfDirty`、
  ruleset_retry 确定性分支退役（MIGRATION.md）。

## B4 pre_match.go 钉住版不存在（确认）

- 现状：`config/src/pre_match.rs`（611 行，旧 `pre_match.go` 184 行 + `compileCurrentPreMatch`、`fakeIPPrefixesForScopeCandidate`、
  `fakeIPForceInterceptRequiredFor`、`buildScopePolicyFingerprint`，旧 action_policy.go:121-363）。concord 侧 pre-match 恒为空
  （docs/ebpf-config.md 已定），所以多数分支不可达（推断）。
- 钉住 `action_policy.go`：无上述函数（diff 204 行）。
- 决定：按钉住版；不可达代码与其测试走退役流程登记，可观察行为须与钉住 action_policy.go 一致（逐函数复核）。归属：netproxy。
- 完成（N4，feat/netproxy-b4）：删 `config/src/pre_match.rs`；`compile_action_policy`（:118-171）、
  `fake_ip_force_intercept_required`（:187-210）、`needs_lpm_policy`（lifecycle_start.go:564-587）与 runtime-core `start.rs` 同名函数
  去掉 pre-match 项；常量移入 action_policy.rs（:99-116）。fingerprint / `build_candidate_policy` 属旧 PolicyUpdater，随 N1c/B3 退役；N2 已并入 `compile_action_policy`（e04d310 :118-171）。
  退役用例登记 native/concordd/tests/MIGRATION.md。新单测 `b4_*` 三条。

## B5 shared packet-rewrite：flow cache 判定与初始目的策略（确认差异）

- 钉住 `shared_rewrite.go:54-56`：bypass flow cache 开启条件 = `len(sharedBypassRules.ruleSets) > 0 || 源 CIDR/MAC 包含或排除非空`；
  旧 `sharedBypassFlowCachePossible`（旧 :69-105）还看 `sharedBypassPrivate`、preMatch 与路由规则的静态 bypass 条件。
- 钉住 `:116-124`：后端建好后立即 `UpdateDestinationDecisions(sharedStartingPolicy())`，失败则 Close 后端并返回合并错误；
  `:109` 用 `compiledPolicy`。
- Rust：`config/src/events.rs`、`config/src/maintenance.rs` 引 shared_rewrite.go（packet_rewrite 后端本身尚未移植，B1c/B1d 范围）。
- 决定：按钉住版条件；移植 shared 后端时照 :109-124。归属：b1b（B1d）。
- E1 定案（A+B1，用户 2027-01-01 确认）：
  - A：维持钉住 e04d310 的 `prepareBackend`（:98-127，用选项编译的策略准备后端，再套 starting policy）；不跟旧/上游
    8fcc403 `prepareBackend`（:134-154，`currentCompiledPolicy()` 动态策略、无 starting policy 步骤）。偏离登记在
    `native/core-ebpf/tc/src/shared_rewrite.rs` 模块头「Deviation E1」。
  - B1：bypass flow cache 判定只追加 8fcc403 `sharedBypassFlowCachePossible`（:69-75，调用点 :55）中的
    `sharedBypassPrivate` 一项：只开 shared `bypass-private-address`（默认开）时 bypass 流缓存不再只有 1 格
    （此前私网目的地每包重走 LPM 判定）。preMatch 与路由静态规则项（:73-101）属动态策略，不跟。
    实现：`SharedRewriteOptions::bypass_private` + `bypass_flow_cache_possible`（K2-1a），ext
    `executor.rs::shared_rewrite_options`；单测 `k2_1a_*`，特权用例
    `e2e_shared_bypass_private_caches_private_destinations_over_the_kernel`（BP1–BP3）。
  - 参考 NetProxy：出货核心即 e04d310，不依赖动态编译策略，稳定优先。B2（整套动态策略，数千行；只删 starting policy
    会把应 bypass 的流量误代理）另立项，不在第二十六轮。

## B6 sing-ebpf 端口「选中后丢弃」（a780119）钉住版没有（确认）

- 现状：`config/src/policy.rs:55,164,299-303`（`drop_if_selected`、`PORT_ACTION_DROP_SELECTED=3`）、`action_policy.rs:74-99,409,688`、
  eBPF 程序 `ebpf-progs/src/bin/tc.rs:407-440,1489,1538`、`ebpf-progs/src/force.rs`、`abi`（注明 c897f17 `native/*.h`）。
- 钉住 57b271b：`internal/policy/model.go` 无 `DropIfSelected`；`policy_compiler.go` 无 `portActionDropSelected` 与
  `invalid <name> selected port drop` 校验；`native/tc.bpf.c`、`force_intercept_policy.h`、`shared_network*.{c,h}` 无对应分支。
- concord 配置能否产生 drop_if_selected：`action_policy.rs:409` 恒为 false（推断：不可达）。即便不可达，eBPF 程序
  字节码与钉住版不同。
- 决定：按钉住版去掉端口丢弃动作（config、abi、eBPF 程序三处），abi 与程序注明基线 57b271b。归属：b1b（程序/abi/loader）。

## B7 策略图容量与标志（c897f17）钉住版不同（确认，b1b PrepareTC 直接相关）

- 钉住 `internal/core/tc.go:295-321`（mapOverrides）：
  - `tc_{include,exclude}_source_ipv{4,6}`：LPMTrie，`maxEntries = max(len(...), 1)`，`BPF_F_NO_PREALLOC`；
    旧：`sourceCIDRCap = max(各表最大长度, maxSharedSourceCIDRPolicyEntries)`。
  - `tc_{include,exclude}_source_mac`：Hash，`maxEntries = sourceMACMapCapacity(len)`（policy_runtime.go:335-340：<=0 → 1），
    **无** `BPF_F_NO_PREALLOC`；旧：共用 `sourceMACCap` 且带 NO_PREALLOC。
  - `tc_{local,shared}_bypass_port`：Hash，`max(len, 1)`，NO_PREALLOC；旧：`max(len, TCPolicyPortCapacity)`。
  - force 图：`addForceMapOverrides`（policy_runtime.go:148-151，`max(len,1)`）；旧 `addDynamicForceMapOverrides`
    （`max(len, maxDestinationCIDRPolicyEntries)`）。
  - 钉住版 TCBackend 没有 `enableLocal/enableShared/*Cap/policy/policyOps` 字段（旧 :230-237, :462-472），
    `Close` 不清 `b.policy`（旧 :1508）；`UpdateLocal/SharedDestinationDecisions` 不回写 `policy.*InitialBypass`（旧 :1174-1217）。
- 同一模式也在 cgroup 与 shared 后端（确认，B1c/B1d 移植时照钉住版）：`cgroup_maps.go:80` `cgroup_bypass_port` = `max(len,1)`（旧 `max(len, TCPolicyPortCapacity)`）、`:109` `addForceMapOverrides`（旧 Dynamic 版）；`shared_network_backend.go` `shared_{include,exclude}_source_mac` 无 NO_PREALLOC、`shared_bypass_port` = `max(len,1)`。`TC_POLICY_PORT_CAPACITY`（4096）在钉住版仍是配置期上限校验（config.rs:393），只是不再用来预留图容量。
- 现状：`loader/src/plan.rs`（注明 c897f17）、`tc/src/policy_update.rs`（r28-c3 已退役，见 B1）；b1b 下一步 PrepareTC 的 mapOverrides 纯函数。
- 决定：按钉住版容量与标志（`max(len,1)`；MAC 表不带 NO_PREALLOC）。单测逐表断言 (type, max_entries, flags)。归属：b1b。
- 另：sing-ebpf `api.go` 钉住版没有 `MaxSourceCIDRPolicyEntries` / `MaxSourceMACPolicyEntries` /
  `MaxDestinationCIDRPolicyEntries`、`ErrImmutablePolicy` / `ErrPolicyCapacity` / `ErrUnsupportedPolicy`、两个 `UpdatePolicy`
  （旧 api.go:126-128, 179-181, 502-515, 631-641）。`config/src/ruleset_retry.rs`（`is_deterministic_policy_error` 用到容量/不可变错误）需随 B1 复核。

## B8 策略编译：源 MAC 规范化（c897f17）钉住版没有（确认）

- 钉住 `policy_compiler.go:137` 起：`includeSourceMAC` / `excludeSourceMAC` 不排序不去重；旧 :140-141 `canonicalizeMACAddresses`
  （排序 + Compact）。重复 MAC 写入 Hash 图结果相同，但 `sourceMACMapCapacity(len)` 会按未去重长度建图（钉住版）。
- 现状（确认）：`config/src/policy.rs:290-291,319-320` `canonicalize_mac_addresses`（注明移植自 policy_compiler.go::canonicalizeMACAddresses，钉住版无此函数）；`action_policy.rs:72-75` 的 fingerprint 去重属 B4。
- 决定：按钉住版不规范化（容量按原长度）。归属：netproxy（config）。

## B9 sing-tun 监视器（b1b 已登记两项，本文件只做索引）

- `monitor_linux.go` RTNLGRP_TC：1f47547（470cea7 合入）按 302c492 去掉；基线切换后按 6aa3075 :89-95 恢复（见文末）。
- `monitor_shared.go` defaultInterfaceMonitor 无 closed 标志、`monitor_linux_default.go` 去掉 runInNetworkNamespace：b1b 已登记待审查定。
- `tun_rules.go` 差异只是旧版新增的 Windows split routes（旧 :113-115,154-159,213-218，`runtime.GOOS == "windows"`），`BuildAndroidRules`/`userEnd` 未变，`config/src/android_uid.rs` 无需改（确认）。
- 另有差异文件（未逐行核）：`monitor.go`、
  `redirect_route_*_android.go`；钉住版没有 `redirect_tethering_*_linux.go`、`redirect_route_{bypass,vpnservice}_linux.go`。

## B10 UDP 回写 GSO 分组（UDP_SEGMENT）：出货核心有，按 e04d310 移植（第二十七轮 c3）

- 核实（确认，读代码）：e04d310 `common/udpio/batch_offload_linux.go`（`datagramBatchOffload`，:59-138）由
  `oob_batch_linux.go:393-424` 的 writer 持有（`disabled: disableGSO`），:486-490 每个 sendmmsg 窗口都经它发送；
  TC 回写（`tc_connection.go:282-316` → `udp_reply_socket_pool.go:81,108-115`）与 shared/cgroup 回写（`listener.go:162`、
  `writeUDPBatch` :353-410）都以 `udpgso.Disabled(nil)` 创建 writer——`common/udpgso/gso.go:9-13`：只有进程级
  `SING_BOX_DISABLE_GSO` 为真时才关，即出货默认开。sing 12cf03d 的 `common/bufio/packet_batch_offload_linux.go`、`gso.go`、
  `network/gso.go` 是 sing 通用批量写的同一算法（不含控制数据分组），ebpf 回写不走它（reply pool 仅在 udpio 创建失败时回落
  `bufio.NewUDPConnWithoutGSO`，:113）。sing-tun 6aa3075 不涉及本回写路径。
- 原 Rust 偏离：`tc/src/udp_oob_batch.rs` 模块头 D5「writer 不移植 batch_offload_linux.go，即 disableGSO 路径」。
- 决定：按 e04d310 移植（G1-G11，见 udp_oob_batch.rs 模块头），D5 退役；`gso_disabled`（gso.go）一并移植。
  参考 batch_offload_linux.go:26-138、oob_batch_linux.go:393-424/:486-490、gso.go:9-13。理由：定案 1（行为按 NetProxy 出货核心）。
- 遗留（已解决，批 58，review §209）：原 TC 回写（udp-nat `tc_packet_writer.rs` 逐包 `send_to`）与 shared/cgroup 回写
  （ext `shared_udp.rs` 逐包 sendmsg，review §193 / SH9）未接批量 writer。7c4369f 让 TC 池化回写套接字带
  `UdpReplyBatchSocket`（udp_reply_socket_pool.go:81、:108-116），每个目的地组一次 `WritePacketBatch`（tc_connection.go:310）；
  9b24c4c 让 UDP 监听器带 `udp4Batch`/`udp6Batch`（listener.go:161-169），shared 与 cgroup 回写按族一次
  `WriteOOBPacketBatch`（`writeGroup` :372-397）。GSO 分组现在对三条回写路径都生效。

## 基线切换：sing-tun 302c492 → 6aa3075、sing 36ef201 → 12cf03d（verify 第六轮，fix/baseline-6aa3075）

依据：reF1nd/sing-box e04d310 go.mod:88、:92 的 replace（`reF1nd/sing v0.9.7-0.20261223121007-12cf03d6104f`、
`reF1nd/sing-tun v0.9.7-0.20261226052615-6aa30750120b`），NetProxy 在该目录 go build，replace 生效。完整 SHA 与 h1 见仓库外
Go 参照的 PINS.txt。302c492 是 6aa3075 的祖先（中间 11 个提交），36ef201 是 12cf03d 的祖先（中间 4 个提交）（确认）。

- sing-tun 302c492..6aa3075 中本仓库移植过的文件只有 `monitor_linux.go` 变了：0fa7810 在 :89-95 加回 Android 的
  `NETLINK_ADD_MEMBERSHIP RTNLGRP_TC`（失败 `logger.Debug("TC notifications unavailable: ", err)`）。
  `monitor_shared.go`、`monitor_linux_default.go`、`monitor_android.go`、`packages.go`、`tun_rules.go` 无差异（确认，git diff）。
  - 决定：按 6aa3075 恢复（`tc/src/rtnl_monitor.rs::join_tc_notifications`），测试 14b `android_subscription_joins_tc_group`、
    14c `tc_membership_refusal_only_logs_debug`；替换 1f47547 的 `android_subscription_has_no_tc_group`。
  - 6aa3075 的 `monitor_linux.go` 与旧 561a769 逐字相同，原注明 @561a769 的行号继续有效；`monitor_shared.go` 与 302c492
    相同，447e3c4/579b101 的 close 行为（只注销回调、已排定检查照跑、失败照样每秒重排）与 6aa3075 一致，不改行为，只把
    注释的版本号改为 @6aa3075。`monitor_linux_default.go` 行号 :48-52（561a769）→ :44-48，`checkDefaultRoute` → `checkUpdate`
    （6aa3075/302c492 没有 runInNetworkNamespace）；`monitor.go:48` → :47。
- sing 36ef201..12cf03d：只改 `common/bufio`、`common/network/gso.go`、`common/udpnat/service.go`、`common/udpnat2/conn.go`
  （ReadPacket：缓冲区满返回 `io.ErrShortBuffer`，否则 `Write(packet.Bytes())`，零长度包不再当 EOF）。本仓库移植/引用的
  `contrab/freelru/lru.go`、`common/buf/buffer.go`、`alloc.go` 无差异，udp-nat 里注明 @36ef201 的行号与常量（GO_PACKET_OVERHEAD
  等）继续有效（确认）。本仓库没有移植 sing 的 udpnat/udpnat2。
- udp-nat ReadPacket（sing-box `protocol/ebpf/udp_nat.go`:614-626，与 sing 12cf03d udpnat2 同形：缓冲区满 →
  `io.ErrShortBuffer`，包照样出队并释放；否则写入；零长度包返回 0 字节 + 目的地址）：由 netproxy D1
  （feat/netproxy-align@3bd8f24 起）的 `UdpNatConn::read_packet_into` + `PacketRead::ShortBuffer` 移植，
  测试 `udp-nat/src/service_tests.rs` 的 TestUDPNATReadPacketEmptyDatagram（udp_nat_test.go:699-749）含满缓冲段。
  与 6aa3075/12cf03d 一致，本分支不改（确认：ReadPacket 在 e04d310 与基线切换无关，sing 改动不进本仓库移植的文件）。

## 复核方法（可复现）

```
diff -rq <旧>/sing-ebpf <钉住>/ebpf -x .git
diff -rq <旧>/sing-box/protocol/ebpf <钉住>/sb/protocol/ebpf
git -C <旧>/sing-ebpf merge-base --is-ancestor 57b271b c897f17   # 为真
grep -rn "UpdatePolicy" <钉住>/sb --include=*.go                    # 无调用
```
