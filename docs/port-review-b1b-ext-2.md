# 独立审查：feat/b1b-ext-2@d087720（b.8 / b.9 / b.1 第一块）

审查代理 verify-review，2026-12-30。只读代码 + 一个仓库外的差分驱动，未改产品代码。

参照（Go 只作测试参照，不进产物）：

- reF1nd/sing-box `reF1nd-testing-next` @8fcc40340e75：`protocol/ebpf/interface_events.go`、
  `interface_reconcile.go`、`interface_topology.go`、`interface_retry.go`、`tc_maintenance.go`、
  `warning_limiter.go`、`diagnostics_state.go`、`inbound_policy.go`、`lifecycle_start.go`、`lifecycle_close.go`、
  `route/network.go`
- reF1nd/sing-tun @561a769：`monitor_linux.go`、`monitor_shared.go`、`monitor_linux_default.go`
- reF1nd/sing-ebpf @c897f17：`internal/core/tc_assignment.go`、`network_generation.go`、`abi.go`
- Go 1.26 标准库 `syscall/netlink_linux.go`（`ParseNetlinkMessage` / `ParseNetlinkRouteAttr`）

注意：sing-box 的 8fcc403 已不在 `reF1nd-testing-next` 分支头的历史里（分支被改写，当前头 846ffdc18），
要用完整 SHA `8fcc40340e7596d4e65396c363e121b79eaaa5e4` fetch 才能拿到。

审查范围：`native/core-ebpf/tc/src/{interfaces.rs, rtnl_monitor.rs, assignment.rs}`、
`native/core-ebpf/ext/src/{interfaces.rs, tc_maintenance.rs}`，以及它们在 `ext/src/executor.rs` 里的接线。
不在范围：`core-ebpf-runtime-core::retry`（重试循环本体）与 `core-ebpf-tc::janitor`（已有自己的审查/后续任务）。

## 结论

**放行（附条件）**。没有发现会在真实内核输入、当前接线状态下改变可观察行为的阻塞差异。
下表「须跟进」各项要在 b.1 接上 TC backend target / b.2 数据面之前修掉或登记成「决定」；
都不需要在合入 b1b-ext-2 之前处理。

标记：确认 = 读两边代码或跑差分得出；推断 = 依据推理，未实测。

## 差分测试

仓库外驱动（审查代理沙箱里，不提交）（Go：把 `isNetworkUpdate` 原样抄出来，只把 `nl.DeserializeRtMsg` 内联，
按 `loopRead` 的方式放进一页大小的缓冲再切 `[:n]`，panic 会被捕获并记成 `panic`；Rust：从本分支原样抄出
`rtnl_monitor::is_network_update` 和 `probe::netlink::attributes`）。

| 输入 | 例数 | 一致 | 结论 |
|---|---|---|---|
| 格式正确的 rtnetlink 缓冲（随机 0–3 条消息，类型 RTM_NEWROUTE/DELROUTE/NEWLINK/NEWADDR，随机 dst_len，随机 OIF/GATEWAY/VIA/其他属性） | 20000 | 20000 | 确认一致 |
| 混入畸形输入（截断、未对齐、属性长度错、尾部碎字节、带标志位的属性类型） | 4009 | 3582 | 427 例不一致，全部落在下表 N1–N4，确认 |

## 差异清单

### tc/src/interfaces.rs（interface_events.go / interface_reconcile.go / interface_topology.go）

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| I1 | 边界值 | `tc_network_generation`、`NetworkGeneration::{ensure, advance, current}`：31 位掩码、0→1、从 0 先归 1 再加、跳过低 31 位为 0 的值，与 interface_events.go:73-109 逐行一致 | 无 | 确认 | — |
| I2 | 锁与并发顺序 | `apply_tc_network_generation`：Go 在 `tcDataPlaneAccess` 下比较 `i.tcDataPlane == tcDataPlane`，数据面被换掉就不写 pending（events.go:113-130）；Rust 没有这个身份检查，靠调用方在 lifecycle 锁下借出数据面来保证不会被换 | ext 的三个调用点（round / healthy / 网络变化回调）都在 `Interfaces` 锁下借出，等价 | 推断 | b.2 接入换数据面（rebuild）时必须也在同一把锁下换，否则要补身份检查 |
| I3 | 计数口径 | `recordTCHealthCheck`（reconcile.go:19 的 defer）、`recordTCReconcile`（:88，取锁前、ctx 检查后就记）、`recordTCUpdateOutcome`、`recordNextRetryDeadline`：Rust 都没有记。`runtime_diagnostics.rs` 已有 `last_health_check_at` / `last_reconcile_at` 字段但无人写 | 诊断里这几项一直为空 | 确认 | 须跟进（d.8 之前）：在 `Updater::healthy/round` 和 `schedule_changed` 里补上；注意 Go 的 reconcile 时间戳在被取消（锁后 ctx 检查失败）时也会记 |
| I4 | 边界值 | `collect_host_addresses`：Go 先 `Unmap` 再滤 unspecified/loopback，按 `netip.Addr.Compare` 排序（BitLen → 字节 → zone），`slices.Compact`。Rust `IpAddr` 的 Ord（V4<V6，再按字节）结果相同；`netip.Prefix` 不带 zone，所以 Rust 丢 zone 不造成差异；Go 跳过 `!prefix.IsValid()`，Rust 输入已是合法地址 | 无 | 确认 | — |
| I5 | 错误分类 / 顺序 | `update_tc_interfaces` 的步骤顺序、每步失败时的 outcome（general/shared/bypass 的 Unknown/Settled/Recoverable/Unrecoverable）、提前返回点、各 limiter 的选择与消息文字，与 reconcile.go:84-221 逐行一致 | 无 | 确认 | — |
| I6 | 边界值 | 默认接口 waiting/restored：`default_interface_transition` 每轮 waiting 都 `record`（不打日志），状态变化才打 Warn/Info，与 :114-133 一致 | 无 | 确认 | — |
| I7 | 边界值 | 附件变化比较：Go `slices.EqualFunc(previous, current, Equal)` 下 nil 与空切片相等。Rust 用 `Option<&[..]>` 经 `attachments_equal` 比较；本次没逐行核 `attachments_equal` 对 None vs Some(空) 的处理 | 若不等价，会多打一条 tc/shared_attachments_changed 日志 | 推断 | 须跟进：补一个 None vs Some(&[]) 的单测 |
| I8 | 锁与并发顺序 | 健康检查：Go 在 lifecycle 锁内、`tcDataPlaneAccess` 读锁下查；Rust 在 `Interfaces` 锁下借出数据面。Go 健康检查不看 `IsClosed`，Rust 也不看 | 等价 | 确认 | — |

### ext/src/interfaces.rs（startTCInterfaceMonitor / stopTCInterfaceMonitor / InterfaceUpdated / runTCInterfaceUpdates）

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| E1 | 行为 | `InterfaceUpdated` 的默认接口来源：Go 用 `networkManager.InterfaceMonitor()`；监视器归自己所有时（`== nil`）走 `setDefaultInterfaceName("")`（events.go:52-56），也就是说每次网络切换都会把默认接口清空，直到自有默认接口监视器下一次报变化。Rust 读自有监视器的当前默认接口（ext interfaces.rs:304、313），不清空 | Rust 在切换后不会出现一段「TC local path waiting for default interface」；Go 在自有监视器路径（sing-box 在 Linux 上通常不走这条，因为 NetworkManager 自带监视器，route/network.go:137-153）会出现 | 确认 | 须登记成「决定 + 参考 + 理由」：concord 没有 networkManager 监视器，把自有监视器当作它的对应物；这算偏离字面语义，不能当成未登记的「改进」 |
| E2 | 锁与并发顺序 | 上面那个读取发生在拿 `Interfaces` 锁**之前**；Go 在 lifecycle 锁**之内**读 | 读取和加锁之间默认接口又变了的话，这次用旧值；默认监视器的回调随后还会再 `set_default_interface_name`，最终一致 | 推断 | 建议挪到锁内（一行改动） |
| E3 | 超时与过期 | 取消检查：Go 检查的是 `ResetNetwork` 传进来的 ctx（锁前锁后各一次）；Rust 检查的是监视器通道的 cancel | Go 在 box 关闭时跳过，Rust 在监视器停止后跳过；订阅本身也会在 stop 时先撤掉 | 推断 | 登记 |
| E4 | 生命周期 | Go 的 `InterfaceUpdated` 是 inbound 的方法，在 inbound 整个生命周期里都会被 `ResetNetwork` 调用（route/network.go:604-629），与监视器是否在跑无关；Rust 只在监视器 start 到 stop 之间订阅 | 监视器启动前、停止后来的网络切换不推进 generation、不 purge（purge/reset 现在本来就是 `NoResets`）。Go 只在有 TC/cgroup/shared 后端时才启动监视器（lifecycle_start.go:144），所以差别只在启动/关闭窗口 | 推断 | 登记；B1c/B1d 接入真正的 purge 时再看是否要把订阅提前到 listener 级 |
| E5 | 锁与并发顺序 | 策略唤醒那一轮：Go `reconcilePolicyUpdate` 先查 ctx、再拿 lifecycle 锁、再查 ctx，取消时返回 Unknown，结束后 `recordTCUpdateOutcome`（inbound_policy.go:667-677，interface_retry.go:150-160）。Rust 的 policy 闭包（tc monitor.rs:105-109 → executor 的 `PolicyRuleSet`）既不拿 `Interfaces` 锁，也不查取消、不记 outcome | 现在 target 是 `&mut []`，而且策略和接口轮次都在同一个循环线程里串行跑，没有可观察差异 | 推断 | 须跟进（b.1 接上 `TcPolicyTarget` 之前）：policy 轮要在拿到持有 backend 的同一把锁后再动 target；取消时返回 Unknown |
| E6 | 回滚顺序 | stop：Go 先清状态，再注销两个回调，再 cancel，再关默认接口监视器、网络监视器，**不等**循环 goroutine 退出。Rust 先撤掉网络变化订阅，`deactivate` 时清状态并 cancel（cancel 比注销回调早一步），再注销、关闭，最后 **join** 循环线程和策略线程 | cancel 提前无害（回调此时 `active=false`，是 no-op）。join 带来新的约束：调用 stop 时不能持有 `Interfaces` 锁或 PolicyUpdater 的锁，否则循环线程卡在拿锁上就死锁。当前 `WorkersResource::close` 不持有这些锁 | 推断 | 在 `WorkersResource` 注释里写明这条约束 |
| E7 | 回滚顺序 | `stopInboundWorkers` 的顺序是 janitor → 监视器 → `stopPolicySubscriptions`（lifecycle_close.go:87-92）。Rust 的 `WorkersResource` 只做前两步，订阅由 `StartState` 的 `subscriptions.clear()` 处理；两者的相对顺序这次没核 | 未知 | 推断 | 须跟进：核对 hooks 关闭顺序 |
| E8 | 边界值 | 启动顺序：先起循环线程，再 `network.start()`，再默认接口监视器 start（它的第一次同步检查会回调），最后 `notify_update`，与 events.go:198-209 一致；启动失败时 `stop()` 的错误用 `E.Errors` 拼接，一致；状态初值 `host_default_interface_name(None)=""` 与 :196 自有监视器尚未启动时一致 | 无 | 确认 | — |
| E9 | 超时与过期 | 策略唤醒桥接线程每 200 ms 轮询 `wait_for_wake` 来检查取消；`Woken` 会立即转发，两边都合并成一个槽 | 唤醒延迟不变；停止最多晚 200 ms | 确认 | — |
| E10 | 错误分类 | `link_exists`：只把 ENODEV 当作「不存在」。Go `AvailableLocalTCInterface` → `tcLinkNotFound`（sing-ebpf runtime/tc_netlink.go:301-307）把 ENODEV、**ENOENT** 和 `netlink.LinkNotFoundError` 都当作不存在 | 内核对这个名字回 ENOENT 时：Go 认为「没有本地目标」（general Settled，打 waiting 事件）；Rust 认为查询出错（健康检查判不健康；reconcile 打 topology 警告、general Recoverable 并提前返回，于是进入退避重试） | 确认 | 须跟进：加上 ENOENT（只改一行）；名字走 dump 回退时 LinkNotFoundError 的情形没有对应物，登记 |
| E11 | 边界值 | `update_interfaces` 是 no-op、地址每轮现读 getifaddrs：Go `UpdateInterfaces` 刷新 finder，失败会让 general 变 Recoverable；Rust 永远不会走到这个失败分支 | 一个错误分支在 Rust 里到不了 | 确认 | 已在代码注释里写明，可接受 |

### tc/src/rtnl_monitor.rs（sing-tun monitor_linux.go / monitor_shared.go / monitor_linux_default.go）

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| N1 | 边界值 | `is_network_update`：缓冲末尾不足 16 字节时，Go `ParseNetlinkMessage` 的 `for len(b) >= NLMSG_HDRLEN` 直接结束循环、不报错；Rust 返回 true | 只有畸形输入会碰到；Rust 会多发一次更新 | 确认（差分） | 须跟进：改成忽略尾部碎字节 |
| N2 | 边界值 | 长度检查：Go 用**对齐后**的长度 `nlmAlignOf(h.Len) > len(b)` 判 EINVAL（→ true）；Rust 用未对齐的 `len > rest.len()` | 最后一条消息没补齐时，Go 判「是更新」，Rust 会继续解析 | 确认（读码；差分里被别的分支盖住了） | 须跟进 |
| N3 | 错误分类 | 属性解析：Go `ParseNetlinkRouteAttr` 遇到属性长度 <4 或越界返回 EINVAL → 整个缓冲算更新；Rust `attributes()` 静默 break，按已解析出的属性判断，可能得到 false。另外 Rust 把属性类型 `& 0x3fff`（去掉 NLA_F_NESTED / NLA_F_NET_BYTEORDER），Go 拿原始类型比较 | 例：属性长度坏了，Go=true、Rust=false（**会少发一次更新**）；类型带标志位的 OIF，Go=false、Rust=true | 确认（差分：`true false` 103 例、`false true` 250 例） | 须跟进：在 rtnl_monitor 里用自己的严格属性解析器（遇错返回 true、不做掩码），不要改动共用的 `probe::attributes` |
| N4 | 错误分类 | RTM_*ROUTE 的 payload 不足 12 字节且 dst_len≠0：Go `m.Data[SizeofRtMsg:]` 越界 **panic**（拖垮整个进程）；Go 的 dst_len 还会读到 cap 里的旧字节。Rust 返回 true | 只有畸形输入会碰到；没法照搬 panic | 确认（差分：74 例 `panic`） | 登记成「决定」：保留 true |
| N5 | 错误分类 | 读到 0 字节：Go 的 `os.File` 设了 `ZeroReadIsEOF`，返回 `io.EOF` → 打 Error「read netlink socket」并**退出** loopRead；Rust 把 n=0 当成功读，非 Android 下 `is_network_update(&[])=false` 后继续 | netlink 数据报不会是 0 字节 | 推断 | 登记 |
| N6 | 日志级别 | Android 下 RTNLGRP_TC 加组失败：Go 打 `Debug`（monitor_linux.go:93）；Rust 走 `self.log`，ext 的 `monitor_log()` 映射到 `tracing::error!` | 在拒绝 TC 组的设备上，每次启动多一条 ERROR | 确认 | 须跟进：给 MonitorLog 加级别，或者单独用一个 debug 回调 |
| N7 | 行为 | 是否 Android：Go 看编译期 `runtime.GOOS == "android"`；Rust 看运行时 `is_android()` | 跟 GOOS=android 构建的 sing-box（NetProxy 打包的就是这种）一致；拿 GOOS=linux 构建的 sing-box 跑在 Android 上则不一致 | 推断 | 登记 |
| N8 | 生命周期 | Start/Close：Go Close 关掉 socket 后不等 goroutine；重复 Start 会再开一个 socket；Close 之后再 Start 会泄漏一个 reader。Rust 重复 Start 是 no-op，Close 之后 Start 返回 `Closed`，Close 会 join（最多等一个 200 ms 的 poll 周期） | 只有误用时才有差别 | 确认 | 可接受，登记 |
| N9 | 超时与过期 | 去抖：第一次更新立刻发出，窗口 1 秒，窗口内合并成一次、在窗口结束时发出并开新窗口，空窗口结束；计时器在 emit 返回后重置。两边一致（`UpdateDebounce` + `update_loop`）；Rust 停止最多晚 200 ms | 无 | 确认 | — |
| N10 | 计数口径 | 默认接口比较：Go `InterfaceChanged` 比较 index、MTU、name、flags、硬件地址、地址；Rust 只比 index+name（代码里已写明是已知差异）。Go 只改地址也会回调 → `setDefaultInterfaceName(同名)` → 发更新；Rust 不回调，但同一个 netlink 事件已经让网络监视器回调发出了 `notify_update` | 循环拿到的唤醒一样（合并成一个槽）| 推断 | 已登记，维持 |
| N11 | 错误分类 | `postCheckUpdate`：Go 先 `interfaceFinder.Update()`，失败打「update interface」并延迟重查；还会因 `ByIndex` 失败打「find updated interface: <name>」。Rust 两条都没有；「list routes」「find link by index」两条文字一致 | Rust 少两个失败分支 | 确认 | 可接受（concord 没有 finder），登记 |
| N12 | 锁与并发顺序 | 默认接口监视器：`checkAccess` 串行化检查、`emit` 在锁外复制回调列表、无路由只发一次 None、错误时 1 秒后重查、网络更新把 1 秒延迟检查推后，两边一致。Rust Close 会 join 计时线程（不是本线程时），Go 只是 Stop 计时器 | 无 | 确认 | — |

### tc/src/assignment.rs（tc_assignment.go:160-182, 320-341）

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| A1 | 边界值 | `make_tc_assign_key`：v4/v6 判定（v4-mapped v6 算 v6）、字节布局、端口、ifindex、错误文字，与 :160-182 一致；Go 的 `!IsValid()` 在 `SocketAddr` 上不会出现；zone / scope_id 两边都忽略 | 无 | 确认 | — |
| A2 | 计数口径 | `same_tc_assignment`：清零 last_seen、清 no-mirror 位、generation 掩掉 released 位后整体比较。Rust `TcAssignValue` 的 8 个字段与 Go `TCAssignment` 一一对应，没有填充字段参与 `PartialEq`（abi tc.rs:164-176，size 40） | 无 | 确认 | — |
| A3 | 边界值 | `assignment_reclaimable`：三条规则和 `<=` 的包含边界一致。Go 用的是 `b.control.NetworkGeneration`（写入时经 `normalizeNetworkGeneration` 掩码并把 0 归 1）；Rust 由调用方传 `control_generation` | 调用方若传未规整的值，结果会不同 | 推断 | b.1 的 SweepFlows 必须传规整后的值，并补一个对应单测 |
| A4 | 测试 | 上游 tc_assignment_test.go 的用例全都要读写 map（Lookup/Remove/Sweep）。纯函数这部分用 5 个新单测覆盖，合理；那些 map 用例要随 b.1 的 map I/O 一起移植 | — | 确认 | 跟随 b.1 |

### ext/src/tc_maintenance.rs（tc_maintenance.go:64-145）

| # | 类别 | 差异 | 影响 | 标记 | 处理 |
|---|---|---|---|---|---|
| M1 | 超时与过期 | 唤醒通道：Go 的 `tcAssignmentWake`（容量 1）在 NewInbound 时就建好，janitor 启动前或停止期间收到的请求会留在通道里，janitor 启动后第一次 select 立刻处理。Rust 的 requester 只在 janitor 活着时有效，之前的请求丢掉 | janitor 启动后的第一次清扫要等下一次请求或 watchdog | 推断 | 登记；影响很小 |
| M2 | 锁与并发顺序 | SweepFailed 事件在 janitor 线程里拿 `Interfaces` 锁去用 reconcile limiter；Go 的 limiter 有自己的锁，不碰 lifecycle 锁。Rust `stop()` 会 join janitor 线程 → 如果有人持有 `Interfaces` 锁时 stop janitor，就会死锁 | 当前没有这样的调用路径（janitor 还是 not_wired） | 推断 | 须跟进（接线 janitor 之前）：把 `InterfaceWarnings` 放进单独的 `Arc`，或者至少把约束写进注释 |
| M3 | 生命周期 | Go `startTCAssignmentJanitor` 幂等（已在跑就返回）；Rust 每调一次就起一个新 handle，幂等要靠调用方 | runtime-core 的阶段只跑一次，等价 | 推断 | — |
| M4 | 计数口径 | `recordTCAssignmentSweep` 的诊断计数没接（`Swept` 事件被丢掉，注释写了 d.8） | 诊断为空 | 确认 | 已登记 |
| M5 | 错误分类 | 清扫失败的消息「sweep TC eBPF assignments: <err>」和 limiter 选择（reconcile）一致；pressure 事件的级别一致 | 无 | 确认 | — |
| M6 | 超时与过期 | `TcAssignmentJanitorHandle::stop` 用 `try_unwrap` + `yield_now` 自旋，等 requester 手上的临时强引用放掉；requester 只在一次 `request()` 调用期间持有 | 有界的忙等；Go 是直接 `cancel(); <-done` | 确认 | 可接受 |

## 须跟进汇总（不阻塞本次合入）

1. N1–N3：`is_network_update` 按 Go 的解析规则改（尾部碎字节忽略、按对齐长度判越界、属性错误返回 true、不对类型做掩码），并把这次的差分用例变成 proptest。N4 登记「决定」。
2. N6：Android 下 TC 组失败的日志降到 debug。
3. I3 / M4：诊断时间戳和计数（d.8 之前）。
4. E1 / E3 / E4 / N7 / N8 / N11 / M1：在 MIGRATION 或 b.8 的行为清单里登记成「决定 + 参考 + 理由」。
5. E5 / A3 / M2 / I2：b.1 接上 backend target、janitor，或者 b.2 接上换数据面之前必须处理。
6. I7 / E7：补单测，核对关闭顺序。
7. E2：把读默认接口挪进锁里。
8. E10：`link_exists` 把 ENOENT 也当作「不存在」。

复现差分：仓库外驱动（`gen.py`、`genok.py`，`godiff` / `rsdiff` 都从标准输入读十六进制，一行一例）。驱动放在仓库外，不提交。
