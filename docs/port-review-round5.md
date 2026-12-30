# 第五轮移植审查（review/round5）

对照基线（用户定案）：reF1nd/sing-box v1.15.0-beta.6-reF1nd.1、sing-ebpf@57b271b（v0.1.0-beta.7.0.20261223183959-57b271b3ef80）、
sing-tun@302c492（v0.9.7-0.20261222125858-302c4921e72c）、sing@36ef201、sagernet/netlink@b006b90；NetProxy 9.2.7（dfa0788）。
Go 源码取自仓库外的模块缓存副本（verify 建的 ck-goref-np），行号均为铉住版。每条标「确认」（读源码/跑测试核实）或「推断」。
仓库 Go 文件检查：`git ls-files | grep -E '\.go$|go\.(mod|sum)$'` 在每个被审分支头均为空（确认）。

## 1. Q-I：feat/netproxy-align 0bbb0aa + 478bb1d — 退回（仅 rustfmt）

478bb1d 是 0bbb0aa 的编译修正（0bbb0aa 的 `SharedRuleSet` 用了 `lock(&SharedInterfaces)`，类型不符，单独不能编译，确认），必须一起合。

行为清单（对照 `protocol/ebpf/inbound_policy.go`、`interface_retry.go`、`interface_events.go`）：
| 项 | 铉住版 | Rust | 结论 |
|---|---|---|---|
| 循环无策略轮 | `interface_retry.go`:219-340 只有 updates/ticker/timer，每轮跑完整 update | `run_tc_interface_update_loop_with_health`，`Wake::Policy`/`policy_update` 删除 | 一致（确认） |
| 规则集刷新放独立 worker | `bypassRuleSetWorker` :135-145 消费 `policyWake`，跑 `refreshDirtyRuleSets` | `ebpf-policy-wake` 线程 `refresh_dirty_rule_sets` | 一致（确认） |
| 失败处理 | :155-158 `needsRetry = true`、告警、`notifyTCInterfaceUpdate()` | 非 Settled → `ch.notify_update()`；needs_retry 由 PolicyUpdater 置 | 一致（确认）；确定性编译错误 Rust 按 Settled 不通知（8fcc403 语义），属已登记的 PolicyUpdater 对齐项（推断影响小） |
| 锁 | worker 全程持 `bypassRuleSetAccess`（:148）；循环 `retryBypassRuleSetIfNeededLocked` 也取它（:195-198） | `Arc<Mutex<PolicyRuleSet>>` 两边共用 | 一致（确认）。锁序：循环 interfaces→rule_set；worker 只取 rule_set，闭包当前 targets 为 `&mut []` 不取 interfaces 锁，无 ABBA（确认）。b.1 接入 TC target 时闭包不得再取 interfaces 锁（推断风险，需届时复核） |
| 告警限流 | `i.policyWarnings` 是 inbound 级（inbound.go:106） | 一个 `Arc<WarningLimiter>` 两线程共用 | 一致（确认）；文案仍是 8fcc403 的 `compile eBPF dynamic policy:`，铉住版 `refresh <scope>.bypass_rule_set:`（:156）/`retry …`（:224），已登记待对齐 |
| 计数 | retryCount 只在重试路径 +1（:216；`TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries` :295） | PolicyUpdater `is_retry` 才 +1 | 一致（确认） |
| 通知无效时 | `notifyTCInterfaceUpdate` 在 monitor 未激活（network==nil）时什么都不做（interface_events.go:302-312） | 无条件置 update 槽 | 差异，无可观察影响（循环未跑时无人读；推断） |
| worker 只刷 dirty 的 scope | :150-154 `started && dirty` 才刷，成功不清 needsRetry | PolicyUpdater `pending = dirty || needs_retry`，成功清 needs_retry | 差异（确认），属已登记 PolicyUpdater 对齐项，不在 Q-I 范围 |

测试：删除 `policy_wake_runs_only_the_rule_set_refresh` 已在 MIGRATION.md 登记（功能退役，合规）；新增/改写 4 条注了铉住版行号。
本地跑 `core-ebpf-runtime-core --lib retry` 27/0、`core-ebpf-tc --lib monitor interfaces` 46/0/1 ignored（确认，@478bb1d）。ext 未单独编（需替身，未跑）。

**退回原因**：rustfmt 1.101（`native/core-ebpf/rustfmt.toml`）报 `runtime-core/src/retry.rs`:272 `run_tc_interface_update_loop` 一行需拆行（确认）。改完即可放行，行为无需改。

## 2. Q-H：feat/netproxy-align 970a860 — 退回

对照 NetProxy `src/netproxyd/internal/host/ebpf.go`:11-57、`httpapi/response.go`:40-43、
manager `InboundViewModel.kt`:252-262、`ConfigRepository.kt`:86-89。
| 项 | NetProxy | Rust@970a860 | 结论 |
|---|---|---|---|
| raw 成功原样输出 | :43 `content := probeOutput` | `Diag::Raw(o.stdout)`，CLI `print!` 不加换行 | 一致（确认） |
| raw 解析失败 | :34-40 `ebpf.status_invalid`，Message=解析错误，content=原文 | `Diag::Invalid{error, content}` | 一致（确认） |
| 非 raw 解析失败 | :29-33 content=「无法读取 eBPF 诊断报告，请检查内核版本与核心日志。」，有 probeErr 时「eBPF 诊断命令未能完成，请检查核心文件与 Root 权限。\n」+probeErr | `Err(parse error)`，无 content | **差异（确认）** |
| HTTP 状态 | status_invalid / unsupported → 422 | 500 | **差异（确认）** |
| 能力未通过 | :53-55 probeErr 或 result≠preflight_passed → `ebpf.unsupported`（422），data 同成功（raw 时 content=原文） | raw 时一律 ok:true；非 raw 时 ok:true + 文本 | **差异（确认）** |
| 面板显示 | manager 失败时优先显示 `data.content`（非空），否则错误消息（InboundViewModel.kt:258-259）；成功显示 content | 面板 `ebpfDiagnostics` 只读 `text`，失败只显示 message/detail | **决定：面板显示 content**（见下） |

**面板是否显示 content 的决定**（按 NetProxy 行为）：显示。决定 + 参考 manager `InboundViewModel.kt`:256-260 + 理由：NetProxy 面板在
诊断请求失败时，`data.content` 非空就把它当诊断结果展示，空才退回错误文案；concord 面板 `ebpfDiagnostics` 应同样在 ApiError 带非空
`content` 时展示 content。

**要改**：
1. rustfmt：`native/concordd/src/ebpfdiag.rs`:150 `Invalid { error, content }` 需按 rustfmt 1.101 拆成多行（确认）。
2. 非 raw 解析失败也回 `ok:false` + `content`，文案逐字照 ebpf.go:30/32（probeErr 对应「核心退出码非 0」，文案后接退出信息）；
   CLI 非 `--json` 打印该 content、退出 1。
3. `?a=ebpf_diag` 的 status_invalid / unsupported 改 422（与 NetProxy response.go:42 一致）。
4. 退出码非 0 或 `result != preflight_passed`：回 `ok:false`（422），仍带 content（raw 原文 / 非 raw 格式化文本）与 report；CLI 退出 1。
5. 面板 `panel/src/api.ts` `ebpfDiagnostics`：ApiError 带非空 content 时返回 content；需要 ApiError 保留响应里的 `content`。
6. 每条补单测并注 `host/ebpf.go`:行号；NetProxy `host/ebpf_test.go`:44-57 的 10 个用例（passed/tun/raw/unsupported/inconclusive/nonzero/
   unsupported-raw/invalid/invalid-nonzero/invalid-raw）逐条移植到 `ebpfdiag.rs` 的 stub 核心测试。
（推断）stdout 为空且退出码非 0 时 Rust 先报「核心还没有子命令 / 诊断失败」，NetProxy 走 status_invalid；这是 concord 特有提示，可保留但应同样带 content 并走 422。
