# feat/b1g-port 测试映射（并入 native/concordd/tests/MIGRATION.md 前的暂存登记）

> integrate/ebpf 上尚无 native/concordd/tests/MIGRATION.md（它只在 b3-settings 分支）；为免 add/add 冲突，
> 本分支的映射先记在这里，b3 合入后由集成代理并入 MIGRATION.md 并删除本文件。
> 上游：reF1nd/sing-box @8fcc403（下称 sb）、reF1nd/sing-ebpf @c897f17c110c（下称 se）。

## 迁移（本仓库内移动，无删除）

| 原位置 | 新位置 | 说明 |
|---|---|---|
| runtime-core kernel.rs::known_unsafe_lpm_trie_release_table | probe lib.rs::known_unsafe_lpm_trie_releases（表并入） | LPM 闸门只留 probe 一份 |
| runtime-core kernel.rs::lpm_refused_on_affected_kernel_without_fix_btf | probe kernel_compat.rs::refused_on_affected_kernel_without_fix_btf | 同上 |
| runtime-core kernel.rs::lpm_allowed_when_btf_carries_fix_or_release_unaffected | probe kernel_compat.rs::allowed_when_btf_carries_fix_or_release_unaffected | 同上 |
| runtime-core kernel.rs::lpm_zero_entries_skips_and_probe_runs_once | probe kernel_compat.rs::zero_entries_skip_and_probe_runs_once | 同上 |
| selfbypass kernel_compat.rs::unsafe_lpm_releases | probe lib.rs::known_unsafe_lpm_trie_releases（表并入） | 同上 |
| selfbypass kernel_compat.rs::lpm_safety_uses_btf_as_positive_signal | probe lib.rs::lpm_trie_safety_fails_closed_without_btf_evidence（已覆盖） | 同上 |
| selfbypass kernel_compat.rs::lpm_policy_check | probe kernel_compat.rs::message_text | 同上 |

## 新增（上游单测移植）

| 上游 | 本仓库 |
|---|---|
| sb fakeip_icmp_route_test.go::TestInterfaceRoutesIPv6Prefix（特权） | probe netlink.rs::interface_routes_ipv6_prefix_selects_the_kernel_route（#[ignore]+KITE_EBPF_PRIV=1） |
| se runtime/maintenance_test.go::{TestUpdateMapPressure, TestMaintenanceJobSchedule, TestMaintenanceDeadlineCannotPostponePendingWork} | config maintenance.rs::test_* |
| sb maintenance_test.go::{TestTCAssignmentPressureHysteresis, TestTCAssignmentPartialUsageIsNotPressureEvidence} | config maintenance.rs::test_* |
| sb shared_rewrite_test.go::{TestUpdateSharedRewriteFlowPressure, TestFlowUsagePressure, TestSharedFlowWakeMaintainsPressureSweeps, TestSharedFlowWakeContinuesIncompleteScan} | config maintenance.rs::test_* |
| se map_test.go::{TestBatchScanResumesWithinBudget, TestBatchScanYieldsAfterShortNonterminalBatch} | maps tests.rs::test_* |
| se selection_test.go::TestBatchSelectionUsesObservedCommandResult | maps tests.rs::test_batch_selection_uses_observed_command_result |
| se map_integration_test.go::{TestMapBatchIntegration, TestLRUFallbackBoundedIntegration, TestMapScanBudgetIntegration}（特权） | maps tests.rs::test_*（#[ignore]+KITE_EBPF_PRIV=1） |
| sb interface_monitor_retry_test.go（12 个：TestNextTCRetryDelay … TestRetryLoopStopsBeforeUpdateWhenCancelled） | runtime-core retry/tests.rs::test_*（Go 协程+通道 harness 改为脚本化 LoopSource，同步驱动） |
| sb interface_monitor_retry_components_test.go（7 个） | runtime-core retry/tests.rs::test_*（时序型 health-check 测试改为脚本化 drift tick） |
| sb inbound_policy_test.go::{TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries, TestUpdateBypassRuleSetWakesTheSchedulerOnFailure} | config ruleset_retry.rs::test_*（TestBypassRuleSetExpectedVersionTracksTheLatestAttemptEvenOnFailure 早已在 ruleset.rs） |

## 未移植（随所属骨架）
- sb maintenance_test.go 其余（TestTCReturnReleaseSchedulesEarlierThanNormalCooldown、TestReleasedReturnRoutesAreReclaimedInTime、TestTCSweepReportsIndependentMapValidity）：依赖 tc_return 释放调度与 TC sweep 结果，随 B1b。
- sb udp_nat_test.go / udp_nat_activity_test.go / udp_state_test.go / udp_reply_socket_pool_test.go：依赖 UDP NAT 服务本体（ext），未移植。
