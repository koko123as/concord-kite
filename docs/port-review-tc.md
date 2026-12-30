# 独立审查：native/core-ebpf/tc 的 UpdatePolicy 与 control 回滚

审查对象：`native/core-ebpf/tc/src/{policy_update.rs, control.rs}`（integrate/ebpf@65c3ba2，来自
feat/b1b-tc@6d2234f）及其依赖 `core-ebpf-config::{policy::compile_action_policy,
ruleset::replace_cidr_policy_map_with_capacity}`。
Go 参照（只读，仓库外）：reF1nd/sing-ebpf @ c897f17c110c `internal/core/policy_update.go`、`tc.go`、
`map.go`、`policy_runtime.go`、`policy_compiler.go`、`icmp_echo_reply_backend.go`。

严重度/结论口径同 port-review-udp-nat.md。

## 差异表

| # | Go 位置 | Rust 位置 | 差异 | 严重度 | 结论 | 处理 |
|---|---|---|---|---|---|---|
| T1 | policy_update.go:493-695（UpdatePolicy 全流程：不可变字段、容量、changed、LPM 门、事务顺序、控制位、记录） | policy_update.rs `update_tc_policy` | 未发现差异：差分测试 384 例（含 423 次成功更新、98 容量拒绝、290 不可变拒绝、46 LPM 拒绝、113 次注入失败其中 43 次回滚失败致失效）结果类别、可用性、flags、enabled、16 张 map 内容全部一致 | — | 确认（差分，模型化存储） | — |
| T2 | policy_update.go:319-347（`run`：失败步本身不入栈，已应用步 LIFO 撤销，每个 undo 独立尝试并合并错误） | policy_update.rs `Transaction` | 未发现差异 | — | 确认（差分：注入任一前向 CIDR 写失败±后续全部写失败） | — |
| T3 | policy_update.go:674-686（控制写失败：恢复 flags，回滚全部 map；回滚失败才失效） | policy_update.rs 末段 + control.rs `update` | Rust `update` 失败时恢复整个 `TcControl`，Go 只恢复 `Flags`；在后端锁内两者等价 | 低 | 确认（读码+差分） | 不改 |
| T4 | map.go:455-465（`policyRollbackError` 用 errors.As 判定）；policy_update.go:610-615 | policy_update.rs（`PolicyUpdateError.rollback_failed`，失败步内部回滚失败的标记经 `..e` 保留） | 判定口径一致（失败步自身内部回滚失败也会失效） | — | 确认（读码） | — |
| T5 | tc.go:698-706（invalidateLocked：先标记 rebuildRequired，再 Enabled=0 并真写，错误合并） | control.rs `invalidate` | 未发现差异；Rust 错误 kind 定为 RebuildRequired（Go 为 joined error，调用方用 RequiresRebuild 判定） | 低 | 确认（读码） | 不改 |
| T6 | policy_update.go:145-309（`replacePortPolicyMap`/`replaceMACPolicyMap`：预删除、逐键写、内部 LIFO 回滚、ENOENT 容忍） | 仅 trait `TcPolicyMaps::{replace_ports, replace_macs}`，无实现 | 内核实现随 b.1 移植；当前差分测试对端口/MAC 只比最终内容（Rust 侧整表替换），部分失败时的内部回滚未比 | 中（缺口，非差异） | 确认（读码） | 待 b.1 实现后补端口/MAC 差分（Go 驱动已按 per-op 注入） |
| T7 | policy_runtime.go:233-288（CIDR 批量写失败遇 EEXIST 回退逐条写） | config/ruleset.rs `replace_cidr_policy_map_with_capacity`（逐条 no_exist 写，Exist 跳过） | 写系统调用次数不同，最终内容与回滚集合相同 | 低 | 推断（读码） | 不改 |
| T8 | policy_update.go:470-475 `tcDynamicPolicyFlags` / policy_vector tcFlags | config tc_flags::`tc_dynamic_policy_flags` | 未发现差异（差分比对 flags，初始 flags 取随机 u32） | — | 确认（差分） | — |

## 差分测试

- `native/core-ebpf/tc/src/policy_update_goref.rs`（tc crate 内 `#[cfg(test)]`，需用 control 的测试替身）：
  proptest 生成初始 ActionPolicy、enable_local/shared、ICMP echo-reply 开关、四个容量（多为默认，偶尔 1-3）、
  随机初始 flags，然后 1-5 次更新，每次可注入：某一前向 CIDR map 写失败（可选“此后所有写失败”以触发回滚失败）、
  控制写失败、LPM 拒绝。Go 侧是 sing-ebpf 真实 `(*TCBackend).UpdatePolicy` + `CompileActionPolicy`，经上游测试同款
  `policyMapOps` 注入点驱动（`tcpolicy/zz_goref_driver_test.go`（Go 参照驱动在仓库外维护，仓库不含 Go 代码），build.sh 复制到外部检出的副本中
  `go test -c` 成二进制）。编译期拒绝（echo reply 需 intercept、selected port drop 需 intercept 且非 after-selectors、
  local 源选择器 / shared UID 不支持）两侧也逐例比对一致。
- 运行：同 port-review-udp-nat.md，`CK_GOREF_BIN=<输出> cargo test -p core-ebpf-tc --lib goref`。

## 待确认

- T6 的端口/MAC 内核实现与差分补齐归 b1b（b.1）。
