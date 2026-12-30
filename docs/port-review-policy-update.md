# 独立审查：config::policy_update（PolicyUpdater）、probe::default_iface、maintenance_test.go 与 janitor.rs 的对应

审查代理 verify-review，2026-12-30。基准是 feat/b1b-ext-2@d087720 里的这几个文件；只读代码，未改产品代码。

参照（只作测试参照）：

- reF1nd/sing-box @8fcc40340e75：`protocol/ebpf/inbound_policy.go`、`action_policy.go`、`warning_limiter.go`、
  `maintenance_test.go`、`tc_maintenance.go`
- reF1nd/sing-tun @561a769：`monitor_android.go`、`monitor_linux_default.go`、`monitor_shared.go`
- sagernet/netlink @b006b90aa077（sing-tun go.mod 钉的版本）：`route_linux.go`
- reF1nd/sing-ebpf @c897f17：`runtime/tc_delivery.go`、`tc_delivery_host.go`、`internal/core/tc_assignment.go`
- sagernet/sing `common/exceptions/cause.go`（`E.Cause` 的格式是 `message + ": " + cause`）

标记：确认 = 读两边代码得出；推断 = 依据推理，未实测。本轮**没有**为 PolicyUpdater 做 Go/Rust 差分
（test/port-verify 上的 3812f83 做的是 TC `UpdatePolicy` 的差分，不是 PolicyUpdater）；见文末「未完成」。

## 一、config/src/policy_update.rs ↔ inbound_policy.go

结论：主流程（会话、generation/dirty、合并循环 `maxPolicyCoalescePasses`、指纹与版本、needKernelApply、按顺序应用 + 倒序回滚 + 分类、提交）逐行对上了。差异集中在日志文字、限流和 stop 之后的状态。**没有阻塞项**。

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| P1 | 错误分类（文字） | 回滚失败时的错误：Go `E.Cause(err, "eBPF policy left inconsistent on: ", names)` → `eBPF policy left inconsistent on: TC: <err>`；Rust `format!("{err}: eBPF policy left inconsistent on: {failed}")`，前后顺序**反了** | 日志「update eBPF policy: …」的文字和 Go 不同 | 确认 | 须修：改成 `eBPF policy left inconsistent on: {failed}: {err}` |
| P2 | 计数口径（限流） | Go 的三条策略警告（compile / update / revert）都走 `policyWarnings` 这个 `warningLimiter`：每 10 秒最多一条，后面加「(N similar warnings suppressed)」，`last()` 进诊断。Rust 把行收进 `Vec<String>`，ext 的 `run_tc_interface_monitor_with_updater` 再交给 `tracing::warn!` 直接打出，**不限流** | 规则集一直失败时，每次重试和唤醒都打一条 WARN；诊断里也没有 last policy warning | 确认 | 须跟进：ext 那边接一个 `WarningLimiter`（config::warning_limiter 已经有了） |
| P3 | 回滚顺序 / 状态 | `stop()`：Go `drainBypassRuleSetsLocked` 还会 `dirty=false`、`ruleSets=explicit`、清 `routeSets/callbacks`；Rust 只清 started、订阅和 live，保留 `dirty` 和 `rule_sets` | 同一个 updater 停了再启动时，`wake_if_dirty` 可能因为残留的 dirty 多唤醒一次；`scope_view().rule_sets` 显示的是旧值而不是 explicit。现在每次启动都新建 updater，碰不到 | 确认 | 登记；要复用 updater 时照 Go 清 |
| P4 | 生命周期 | Rust `stop()` 把唤醒状态永久标成 `closed`，`start_subscriptions` 不会清掉，所以复用之后 `wait_for_wake` 永远返回 Closed。Go 的 `policyWake` 跟着 inbound 走，不会关 | 同 P3 | 确认 | 登记 |
| P5 | 边界值 | 「零指纹」：Go 在编译失败后把 expected 指纹置成零值，比较用 `reflect.DeepEqual`；Rust 用 `None`，按注释的说法「没有候选会等于它」。Go 的 DeepEqual 会区分 nil 切片和空切片，而 `buildScopePolicyFingerprint` 对空作用域给 nil 还是空切片取决于 `netipx.IPSet.Prefixes()`、`slices.Clone(nil)` 这些。因此 Go 里存在「候选指纹等于零值」（不涨版本）或者「只因 nil 和空不同就涨版本」的可能；Rust 的 `Vec ==` 不区分这两者 | expected_version 涨不涨可能不同，进而影响 needKernelApply（多应用一次或少应用一次，策略内容本身相同） | 推断 | 须跟进：用差分确认（构造空作用域、全空的策略） |
| P6 | 错误分类（文字） | 启动时的空集警告：Go `"<scope>: no destination IP CIDR rules found in rule-set: <tag>"`；Rust 写成 `…in rule-provider: <tag>` | 文字不同 | 确认 | 按 docs/ebpf-config.md 的「concord 用 rule-provider 称呼」，登记成决定，或者改回原文 |
| P7 | 行为 | 找不到 provider：Go 的 explicit 规则集在配置期就解析成 `adapter.RuleSet`，不存在会直接配置报错；Rust 运行时 `destination_prefixes(tag)` 返回 None，按空集处理（启动时打上面那条警告） | 写错 provider 名时，Rust 照常启动，只打一条警告 | 确认 | 已在模块文档的「concord differs」里说明；建议补进行为清单 |
| P8 | 计数口径 | 额外 API：`set_explicit_rule_sets`（运行时替换 explicit 并 `update_rule_set`）在 Go 里没有对应物，ext 里也没人调用 | 无 | 确认 | 没有用户就删掉，或者标注为测试用 |
| P9 | 锁与并发顺序 | Go 每一轮在 superseded 检查之后**重新取** `compiledPolicyBackends()`；Rust 整个 reconcile 用调用方传进来的同一组 targets | Go 在 lifecycle 锁下取，期间 backend 不会变，等价 | 推断 | b.1 接 target 时保证 reconcile 期间 target 集合不变（见 port-review-b1b-ext-2.md 的 E5） |
| P10 | 错误分类 | `compileBypassCIDRDecisions`：Go 会返回错误（IPSetBuilder 出错），但非法前缀先被跳过，所以实际不会出错；Rust 的函数不会失败 | 无 | 确认 | — |
| P11 | 边界值 | `record_compile_failure`、`apply_to_backends` 的 needs_retry、unrecoverable、deterministic 规则，回滚成功写 prev 版本、失败把 known 置 false 并标 inconsistent，与 :860-990 一致；Go 按「`localState != nil`」判断，与 `local` 等价（compiledPolicyBackends:142-180） | 无 | 确认 | — |
| P12 | 锁与并发顺序 | 订阅：Go 在锁外 `IncRef` 加 `RegisterCallback`，被移除的订阅在解锁后才 Unregister/DecRef；Rust 在锁里把订阅推进 `live`，`release` 也在锁里（concord 没有引用计数和逐集回调） | 等价 | 确认 | — |

## 二、probe/src/default_iface.rs ↔ monitor_android.go / monitor_linux_default.go

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| D1 | 行为 | Android 规则遍历：Go 按顺序看；mask 0x20000 且有 UIDRange 的规则记下 `vpnEnabled`，只有 `overrideAndroidVPN` 时才用它的表；否则找第一条 mask 0xFFFF 的。Rust 先滤掉「0x20000 + uid_range」的规则，再找第一条 0xFFFF 的。concord 没有 override_android_vpn 选项，在 override=false 时两者等价 | 无 | 确认 | 若以后加 override，要照 Go 的顺序语义 |
| D2 | 错误分类 | Android 默认表里第一条路由的 LinkIndex 为 0（比如多路径路由）：Go `LinkByIndex(0)` 出错 → 打「check interface: find link by index…」，1 秒后重查，**保留**旧默认接口；Rust `android_default_link` 把 0 滤掉 → `Ok(None)` → 当作没有路由，emit None，清掉默认接口 | 默认表第一条是多路径或无 OIF 的路由时，Rust 认为「没有默认接口」（TC local 进入 waiting），Go 认为「暂时出错、沿用旧值」 | 确认 | 须跟进：0 返回 `Err`（打日志并重查），不要返回 `None` |
| D3 | 计数口径 | Android VPN 状态（`androidVPNEnabled`、`FlagAndroidVPNUpdate`）没有移植；Go 在 VPN 状态变化、接口没变时也会回调 | TC 循环不看 flags；规则变化会触发网络监视器回调（Android 订阅了规则组），循环照样被唤醒 | 推断 | 登记 |
| D4 | 边界值 | 路由和规则的 dump：Go 一次 `FAMILY_ALL`（AF_UNSPEC）；Rust 先 AF_INET 再 AF_INET6 各一次。内核对 AF_UNSPEC 的 dump 也是按 v4、v6 的顺序 | 「第一条」的选择应该一样 | 推断 | 真机核对 |
| D5 | 边界值 | 非 Android 主表：dst 为空、类型 unicast、多路径时取第一个非 DEAD 下一跳、取到 0 就继续找；按 RTA_TABLE 和头部表号过滤；跳过 RTM_F_CLONED，与 monitor_linux_default.go:17-37 和 netlink route_linux.go:1061-1078 一致 | 无 | 确认 | — |
| D6 | 错误分类 | 路由消息畸形：Go `deserializeRoute` 出错会让整个列表报「list routes」错误；Rust `parse_route_entry` 遇到短的 u32 属性返回 None，**静默跳过**这条路由 | 只有畸形输入会碰到 | 推断 | 登记 |
| D7 | 行为 | `is_tc_delivery_interface`：前缀 `sbt` 加 8 位小写十六进制，与 sing-ebpf tc_delivery.go:52-54、tc_delivery_host.go:160-168 一致 | 无 | 确认 | — |
| D8 | 行为 | `is_android()` 看 `/system/build.prop` 是否存在；Go 看编译期 GOOS（同 port-review-b1b-ext-2.md 的 N7） | 见 N7 | 推断 | 登记 |
| D9 | 行为 | `default_interface_name()`（executor 的 `current_default_interface_name`）每次都现查 netlink；Go `currentDefaultInterfaceName` 读监视器缓存的值 | 只用在启动时的探测上；结果一样，只是时间点不同 | 推断 | — |

## 三、maintenance_test.go（5 个测试）↔ Rust

| Go 测试 | Rust 对应 | 状态 | 标记 |
|---|---|---|---|
| `TestTCAssignmentPressureHysteresis` (:13) | `config::maintenance::test_tc_assignment_pressure_hysteresis`，以及 `janitor::pressure_enters_shortens_idle_and_clears_after_three_rounds` | 已覆盖 | 确认 |
| `TestTCAssignmentPartialUsageIsNotPressureEvidence` (:64) | `config::maintenance::test_tc_assignment_partial_usage_is_not_pressure_evidence` | 已覆盖 | 确认 |
| `TestReleasedReturnRoutesAreReclaimedInTime` (:71) | `janitor::release_interval` 覆盖了间隔的三个分支（25/100 → 250 ms、24/100 → 1 s、容量 0 → 1 s） | **部分**：少了「`tcAssignmentMaintenanceSchedule().Cooldown <= 2s`」这条断言，也没用 32768 这个容量；`partial_sweep_continues_and_failure_backs_off` 断言的 2 s 是失败退避，不是冷却 | 确认 |
| `TestTCReturnReleaseSchedulesEarlierThanNormalCooldown` (:31) | `janitor::released_routes_pull_the_next_round_in` | **部分**：Rust 只断言「armed ≤ 250 ms」（上界）。Go 用自定义的 30 秒冷却，断言了两件事：宽限期没过就不能就绪（1.5 s 时为 false），宽限期过后要能把 30 秒冷却提前（3 s 时为 true），然后用最小释放间隔再测一遍（0.5 s 时 false，2 s 时 true）。下界和自定义 schedule 都没测 | 确认 |
| `TestTCSweepReportsIndependentMapValidity` (:87) | 没有。`recordTCAssignmentSweep` 的诊断计数没移植，`JanitorEvent::Swept` 被 ext 丢掉了（d.8） | **未移植**；应在 MIGRATION 或 d.8 的清单里写明原因 | 确认 |

顺带发现（janitor.rs，计数口径）：Go `SweepFlows` 出错时也会带回非零的结果（比如 `Failure: "closed"`、部分扫描的计数，tc_assignment.go:533-567），`sweepTCAssignmentMaintenance` 在检查错误**之前**就把它记下了。Rust 的 `TcFlowSweeper::sweep_flows` 返回的是 `Result<TcFlowSweep, TcError>`，出错时只能发 `Swept(TcFlowSweep::default())`，Failure 和部分计数都丢了。janitor 的注释写着「upstream records the (zero) result」，这个说法**不对**。现在不影响行为（Swept 被丢掉），但 d.8 接诊断之前要把接口改成能同时带回结果和错误。确认。

## 须跟进汇总

1. P1：回滚失败的错误文字前后顺序反了，改正（一行）。
2. P2：策略警告接上 `WarningLimiter`。
3. D2：Android 默认表首条路由 LinkIndex 为 0 时改成报错重查，不要当作没有路由。
4. janitor：`sweep_flows` 出错时也要能带回结果；改掉错误的注释。
5. 测试：补 `TestReleasedReturnRoutesAreReclaimedInTime` 缺的冷却断言，补 `TestTCReturnReleaseSchedulesEarlierThanNormalCooldown` 的下界和自定义 schedule 两个场景，`TestTCSweepReportsIndependentMapValidity` 登记未移植的原因。
6. P3/P4/P6/P7/P8/D3/D6：登记成「决定 + 参考 + 理由」，或者照 Go 改。→ 已登记，见文末「决定（第四轮）」；P7 的运行期半边和 D6 未定，列入 docs/open-questions.md。
7. P5：用差分确认零指纹以及 nil 和空切片带来的差别。

## 未完成

- PolicyUpdater 的 Go/Rust proptest 差分没做（需要在 Go 侧抽出一个不依赖 `adapter.Router` 的驱动，本轮用量不够）。

## 补充（test/port-verify-3，第二个验证代理）

- **差分已做**（config/src/policy_update_goref.rs + goref/policyupdate/，驱动真实 sing-box 8fcc403 `*Inbound`）：
  状态机 512 例（每例 1–13 步：规则集更新含超 65536 条导致编译失败、规则状态变化、wake/retry 两种 reconcile，
  有/无始终失败的 TC 后端）+ `applyCompiledPolicyToBackends` 512 例（1–3 个脚本化后端，正向/回滚各自成功、失败、
  容量错误，可要求重建）。每步比对 outcome、两个 scope 的全部字段、TC 后端版本、零指纹标志、待处理 wake、订阅数。
  修 P1 后全部一致（确认）。
- P1：已修（267e4d1），差分首轮正是在这里不一致（确认）。
- P5：**无可观察差异**（确认）。Go 候选指纹的 `destinations` 恒为非 nil 空切片（compileBypassCIDRDecisions 用
  `make(...,0,n)`，`slices.Clone` 保留非 nil），所以候选永远不等于零值；ports/MAC 的 nil 与空在同一配置下各轮一致，
  不会只因 nil/空涨版本。差分中 Go 出现「部分 nil、部分非 nil」的指纹约 5000 次，expected_version 与零指纹标志仍逐步一致。
- P2：已修（33d74a6），ext 用一个 `WarningLimiter`。诊断里的 last policy warning 仍未接（随 d.8）。
- D2：已修（b0a9ecc），首条路由 ifindex 0 走 `link_name(0)` 失败 → 「check interface」+ 1 秒重查 + 保留旧接口。
- maintenance_test.go：两条部分覆盖已补齐（7210ca3）；SweepReportsIndependentMapValidity 登记在 MIGRATION.md。
- 差分未覆盖：WARN 文字（P6）、stop 后复用（P3/P4）、Go 侧路由规则（concord pre-match 恒空，按设计不测）。

## 决定（第四轮，test/port-verify-4-ci，验证代理 verify，2026-12-30）

格式：决定 + 参考哪部分 + 理由。不改行为的照现状登记；不确定的标「推断」，列入 docs/open-questions.md，不自行决定。

| # | 决定 | 参考 | 理由 | 标记 |
|---|---|---|---|---|
| P3 | **保持现状**：`stop()` 不清 `dirty`、不把 `rule_sets` 复位成 explicit；`PolicyUpdater` 定为**一次性**对象，停了不再复用 | Go `drainBypassRuleSetsLocked`（inbound_policy.go）；ext `executor.rs::start_policy_subscriptions` 每次先 `stop_policy()` 再 `PolicyUpdater::new(...)`，旧实例只剩 `Weak` 回调（`weak.upgrade()` 失败即返回） | 唯一的调用方每次启动都新建 updater，旧实例停后的残留状态没有读者；照 Go 清字段只为一个不存在的复用路径加代码。以后若要复用，先照 Go 清 `dirty`/`rule_sets`，并补「stop 后复用」差分 | 确认（读 ext 代码） |
| P4 | **保持现状**：`stop()` 后唤醒状态永久 `closed`，`wait_for_wake` 恒返回 `Closed` | Go `policyWake` 随 `*Inbound` 存亡（inbound 关闭后整个对象丢弃，sing-box 不重启已关闭的 inbound）；Rust 同 P3 的一次性约定 | 与 P3 同一约定：Go 里 inbound 是一次性的，Rust 里 updater 是一次性的，`Closed` 正是让 policy worker 退出的信号。复用时须同时清 P3 和本项 | 确认（Go 侧「inbound 不重启」为读 sing-box 生命周期得出，推断程度低） |
| P6 | **保持** `…no destination IP CIDR rules found in rule-provider: <tag>` | docs/ebpf-config.md §2（第 73 行「`rule-set` → `rule-provider`」）与 §7（第 217 行，已把这条 WARN 写成 rule-provider 文字） | concord 的用户配置只有 `rule-providers`，`bypass-rule-set` 引用的就是 provider 名；配置层的错误（`parse <scope>.bypass-rule-set: rule-provider not found`）已用同一称呼，警告保持一致，用户能按名字找到配置项。差分不比 WARN 文字（policy_update_goref.rs 文件头），单测 `policy_update.rs` 第 958 行固定这条文字 | 确认 |
| P7 | **配置期**：与 Go 一致，保持——不存在的 provider 在配置解析时报 `parse <scope>.bypass-rule-set: rule-provider not found: <名>`（config/src/inbound.rs:167，单测 inbound.rs:388、factory.rs:162）。**运行期**（provider 在 updater 存活期间消失，`destination_prefixes` 返回 `None` → 空集、非启动期不打警告）：**不定**，列入 open-questions「Q-I」 | Go 在配置期把 explicit 解析成 `adapter.RuleSet`；sing-box 重载会重建整个 box，运行期不可能「provider 不见」 | 配置期两边等价（确认）。运行期这条路径只有在 concord 重载删掉 provider 而 ext 不重建 updater 时才会走到；ext 在 `Reloaded` 时是否重建 updater、核心重载是否先换 spec，本轮没查到底 | 配置期确认；运行期推断 |
| P8 | **定为测试用**：`set_explicit_rule_sets` 加 `#[cfg(test)]`，产物里不再有 | 审查建议「没有用户就删掉，或者标注为测试用」；Go `*Inbound` 的 explicit 规则集只在构造时给定，没有运行期替换 | ext、integrate/ebpf、feat/b1b-ext-3 都没有调用方（git grep 确认）；唯一的使用是单测 `dropped_rule_sets_are_unsubscribed_on_commit`。不删是因为该单测覆盖了 `commitLocked` 退订被移除规则集的分支（Go 里由路由规则集变化触发，concord 的 pre-match 恒空，只能这样构造） | 确认 |
| D3 | **不移植** `androidVPNEnabled` / `FlagAndroidVPNUpdate` | sing-tun monitor_android.go:14-64（只有 VPN 状态变时以 `FlagAndroidVPNUpdate` 回调）；sing-box protocol/ebpf/interface_events.go:255 `defaultInterfaceUpdated(_, _ int)` **不看 flags**，只用来 `setDefaultInterfaceName` → 唤醒 TC；VPN 状态只被 route/network.go:719 拿来打日志 | eBPF 入站对这次回调唯一的反应是唤醒 TC 循环；而 VPN 开关伴随 ip rule 变化，Android 上网络监视器订阅了 v4/v6 rule 组且非路由消息一律算更新（tc/src/rtnl_monitor/tests.rs 第 1、2 条，对应 monitor_linux.go:21-25、74-76、133-135），Go 的 `networkMonitor` 回调同样会唤醒，所以 Rust 少的这次唤醒是重复唤醒。concord 也没有 `override_android_vpn` 选项（D1） | 代码对照确认；真机上 VPN 开关是否总伴随 rule 事件为推断（docs/device-check.md 待验） |
| D6 | **不定**，列入 open-questions「Q-J」。现状保持：属性头畸形时 `attributes` 截断、u32 属性过短时 `parse_route_entry` 返回 `None` 跳过这条路由 | sagernet/netlink @b006b90 route_linux.go:1071-1074（`deserializeRoute` 出错 → 整个 `RouteListFiltered` 报错）、:1117-1122（`ParseRouteAttr` → nl_linux.go:914-918 属性长度不对返回 `EINVAL`）、:1157（`RTA_OIF` 取 `attr.Value[0:4]`，过短 **panic**） | Go 有两种畸形：属性头长度错 → 返回错误（可照搬：整张表报错 → 「check interface」+ 1 秒重查 + 保留旧接口）；属性值过短 → panic（不能照搬，同 port-review-b1b-ext-2.md N4 的处理）。前者照不照 Go 改，应与 b1b 的 N1–N3（`is_network_update` 按 Go 解析规则改）一起定口径 | 推断（内核不会发这类消息，没有差分） |
