# W3 行为清单（规则集 → TC 后端：本机 / 共享目的地决策）

基线：sing-ebpf 57b271b（`internal/core/tc.go`、`decision.go`、`policy_runtime.go`、`map.go`），sing-box e04d310（`protocol/ebpf/inbound_policy.go`、`inbound.go`），NetProxy dfa0788。
代码：`native/core-ebpf/tc/src/backend.rs`（`TcBackend::update_{local,shared}_destination_decisions`、`TcObjects::destination_tries`）、`native/core-ebpf/tc/src/destination_backend.rs`（`TcDestinationBackend`、`tc_policy_backends`、`DestinationTrieMaps`）、`native/core-ebpf/tc/src/aya_load.rs`（`AyaTcMaps::destination_tries` / `AyaTcObjects`）。
单测：`backend_destination_tests.rs`（14 个非特权 + 1 个 `#[ignore]` 特权 `w11_aya_destination_tries_over_the_kernel`，`KITE_EBPF_PRIV=1`，CI 两处 `--lib --ignored` 会带上）。生产 LPM 闸为 `process_lpm_check`；`TcDestinationBackend::with_lpm_gate` / `tc_policy_backends_with_lpm_gate` 供测试注入。
已有纯函数（不改语义，本清单只是把它接到后端上）：`policy.rs::update_destination_decisions` / `update_destination_cidr_policy`（其单测 `update_moves_maps_flags_and_record_together` 等覆盖 W2/W5–W8 的纯逻辑）。
分工：本清单只含 core-ebpf-tc 侧。ext 侧（`RuleSetHost.backends` 的 provider 从 `CurrentTcBackend` 取当前后端、按 data_plane 决定是否列出）属 wire 分支（wip/feat/b1b-b2d-wire，正在审，本分支不改），接入说明见队列 T20 交接。

| # | 行为 | 上游 | 单测 | 状态 |
|---|---|---|---|---|
| W1 | `UpdateLocal/SharedDestinationDecisions`：先编译决策；前缀无效 / 动作无效 → `invalid eBPF destination decision`，非 pass → `destination decision updates require pass actions`；编译失败不碰 map、不碰 control | tc.go:1089-1107；decision.go:11-24 | `w1_invalid_decisions_write_nothing` | done |
| W2 | 容量（任一族 > maxDestinationCIDRPolicyEntries → `TC eBPF bypass CIDR policy exceeds map capacity`）与 LPM 闸（scope `TC eBPF bypass CIDR`，条目数 v4+v6）都在拿锁 / requireUsable 之前 | tc.go:1110-1115 | `w2_capacity_and_lpm_gate_come_before_the_backend_state` | done |
| W3 | requireUsable：已关闭 → EBADF（`bad file descriptor`），需重建 → 原 rebuild 错误；都不写 map | tc.go:1116-1120, 640-642 | `w3_closed_or_rebuild_required_backend_refuses` | done |
| W4 | 按 scope 选 map 与 flag：本机 `tc_local_bypass_ipv4/6` + flag 1<<8/1<<9（BYPASS_IPV4/6），共享 `tc_shared_bypass_ipv4/6` + SHARED_BYPASS_IPV4/6；两个 scope 的记录互不影响 | tc.go:1121-1127 | `w4_w5_scopes_pick_their_tries_flags_and_records` | done |
| W5 | 以后端自己的记录（`b.bypassIPv4/6`、`b.sharedBypassIPv4/6`）为 diff 基准写 trie；成功后记录 = 新策略、flag 按族非空置位 / 清除、写 control；返回 changed（未变化为 false，仍发布 control，与上游一致） | tc.go:1128-1166；policy_runtime.go:158-190 | `w4_w5_scopes_pick_their_tries_flags_and_records` | done |
| W6 | 写 trie 失败且自身回滚成功 → 原错误，记录 / flag 不变，后端仍可用 | tc.go:1136-1146 | `w6_failed_write_keeps_the_record` | done |
| W7 | 写 trie 失败且回滚失败 → invalidate(`bypass CIDR policy`)：RebuildRequired、enabled=0 已发布、之后一切操作被拒 | tc.go:1141-1143, 675-697 | `w7_failed_rollback_invalidates` | done |
| W8 | control 写失败 → 把 trie 放回旧策略；放回成功：记录 / flag 回旧值、返回 control 错误；放回失败：记录与内存 flag 留新值，invalidate 写出 {enabled 0, 新 flags}（review §125） | tc.go:1147-1195 | `w8_failed_control_write_restores_the_tries` | done |
| W9 | Close 清空两个 scope 的记录（`b.bypassIPv4 … = nil`）；关闭后的更新为 EBADF | tc.go:1475-1478 | `w9_close_clears_the_records` | done |
| W10 | 对象缺该 map（`runtime.maps[name]` 为 nil）：有增删时 `replaceCIDRPolicyMap` 返回 errBackendClosed（EBADF），无增删时成功 | policy_runtime.go:192-199；map.go:417 | `w10_missing_trie_is_ebadf_only_with_a_delta` | done |
| W11 | `AyaTcObjects` 按 C 名给出该 scope 的两个 trie（新 dup 的 fd，容量 = 内核 `max_entries`，键 `{prefixlen u32, addr}`、值 u8 1，populate_sys S5）；缺 map 的一侧为 None（→ W10） | tc.go:1121-1133；populate_sys S5 | `w11_aya_objects_name_the_scope_tries`；特权 `w11_aya_destination_tries_over_the_kernel` | done（特权待 CI） |
| W12 | 规则集的 TC 目标：名 `TC`，apply = 该 scope 的 Update…DestinationDecisions，requires_rebuild = 后端 RequiresRebuild；仅当该 scope 的 data_plane 为 socket_assign 且有当前 TC 后端时列出（本机列表 TC 在 cgroup 前，共享列表 TC 在 packet_rewrite 前，由调用方拼接） | inbound_policy.go:36-42, 49-69；inbound.go:198-212 | `w12_policy_backend_adapter`、`w12_tc_policy_backends_follow_the_data_plane` | done |
| W13 | 后端切换：provider 每次查找取当时的后端；新后端的记录为空（prepareTC 不设 bypass 记录），maps 里是 populate 写入的初始 bypass；版本状态按名 `TC` 跨后端保留 | tc.go:414-450；inbound_policy.go:53, 62 | `w13_a_new_backend_starts_from_an_empty_record` | done |
| W14 | 回退（revert）= 对同一后端再 apply 上一份已确认策略，可重复调用、diff 基于最新记录 | inbound_policy.go:325-332 | `w14_revert_is_another_apply` | done |

## 待定项（按 NetProxy 定案）

- **P1 初始记录为空但 map 已有初始 bypass。** 决定：照上游，新后端记录为空；首次更新按 diff 对 map 插入（BPF_NOEXIST，EEXIST 视为已存在，port 的 `replace_cidr_policy_map_with_capacity` 已如此，config ruleset.rs:416 起）。参考：NetProxy 生成的配置本机 / 共享都可以是 `socket_assign` 且都带 `bypass_rule_set`（`src/netproxyd/internal/inbound/testdata/ebpf-both.golden.json:4-5`，校验 `ebpf.go:27, 45`），NetProxy 不改 sing-box 这段行为。理由：规则集策略总是 `initial ∪ dynamic`（inbound_policy.go:359-369），初始条目不会被删除；自行把记录预置为初始策略会改变之后删除哪些条目，偏离上游。
- **P2 后端切换后版本状态沿用。** 决定：照上游，按名 `TC` 保留（config `BypassRuleSetState.backends`），TcBackend 不自行重放规则集策略；新后端在下一次规则集刷新 / 重试时得到动态前缀。参考：同上，NetProxy 只经配置启用，切换 / 重建由 sing-box 生命周期决定。理由：重放需要拿 `bypassRuleSetAccess`，会把 TC 准备流程与规则集锁耦合（sing-box 特意在 :287-292 先发布再查后端以避免）。
- **P3 「是否列出 TC 目标」在哪判断。** 决定：`tc_policy_backends(backend, enabled)` 由调用方传入该 scope 的 socket_assign 判断（ext 持有 data_plane 配置）。参考：NetProxy `ebpf.go:27, 45` 的两个 data_plane 取值（本机 socket_assign/cgroup，共享 packet_rewrite/socket_assign）。理由：core-ebpf-tc 不持有 inbound 配置；判断与 inbound.go:198-212 一一对应。

## W3 接线（wire 侧：`RuleSetHost.backends`）

代码：`native/core-ebpf/tc/src/destination_backend.rs`（`rule_set_backend_provider`、`LaterPolicyBackends`）；ext `executor.rs::start_bypass_rule_sets` 设 `host.backends = Some(rule_set_backend_provider(state.tc_backend, local==socket_assign, shared==socket_assign, 空))`。单测在 `backend_destination_tests.rs`。

| # | 行为 | 上游 | 单测 | 状态 |
|---|---|---|---|---|
| R1 | 本机 scope：本机 data_plane 为 socket_assign 且有当前后端才列 TC，写本机 trie | sing-box inbound_policy.go:61-63；inbound.go:198-200 | `r1_r2_each_scope_follows_its_data_plane` | done |
| R2 | 共享 scope：共享 data_plane 为 socket_assign 才列 TC，写共享 trie；两 scope 互不影响 | inbound_policy.go:52-54；inbound.go:207-209 | `r1_r2_each_scope_follows_its_data_plane` | done |
| R3 | 顺序：TC 在前，其后本机 cgroup / 共享 packet_rewrite（B1c/B1d 未接，生产传空） | inbound_policy.go:52-59, 61-66 | `r3_tc_comes_before_cgroup_and_packet_rewrite` | done |
| R4 | 每次查找取当时的当前后端（后设/重建的后端下一次即被写） | inbound_policy.go:52, 61；lifecycle_resources.go:50-57, 167-172 | `r4_each_lookup_reads_the_current_backend` | done |
| R5 | 无当前后端：只列其后目标 | inbound_policy.go:52, 61（`backend != nil`）；lifecycle_resources.go:53-55 | `r5_no_backend_lists_only_the_later_targets` | done |
| R6 | 已关闭后端不列（关闭后 runtime 丢弃 backend） | sing-ebpf runtime/tc_dataplane.go:1136-1140 | `r6_a_closed_backend_is_not_listed` | done |
| R7 | 只拿 CurrentTcBackend 锁（`tcDataPlaneAccess`），不拿 Interfaces（`lifecycleAccess`），且在问其后目标前已释放 | lifecycle_resources.go:50-57；review §113 | `r7_only_the_current_backend_lock_and_not_held_across_the_lookup` | done |
