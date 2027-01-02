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

## 3. fix/d2-iface-ext@9c8b2af — 放行

范围：`origin/integrate/ebpf...9c8b2af` 只有 fbd697c（ext 改用对齐后的默认接口检查与 tc 的告警循环）与 681ec3a（删仓库内 Go 驱动）。
| 项 | 铉住版 | Rust | 结论 |
|---|---|---|---|
| currentDefaultInterfaceName | interface_events.go:274-280 读核心 monitor 持有的 DefaultInterface，经 hostDefaultInterfaceName（:282-288） | StartState 持一个 listener 生命周期的 `DefaultInterfaceMonitor`，每次调用先 `post_check_update` 再读持有值 | 等价于「持有值 + 失败保留旧值」；同步查一次是 concord 无核心 monitor 的近似，Q-D2 已登记（推断） |
| 查找失败 | monitor_shared.go:87-104 `check interface: ` 日志 + 1 秒重查、保留旧值 | 同文案；未 start 的 monitor 无定时线程（`kick_timer` 在 timer 为 None 时不动作），不会泄漏线程 | 一致（确认） |
| 默认路由查找 | sing-tun checkDefaultRoute / Android checkUpdate | `system_default_interface` → `check_default_interface`（O1-O3 已审） | 一致（确认） |
| 告警限流 | inbound 级 `policyWarnings` | ext 本地 `policy_warning` 删除，改用 `tc::monitor::run_tc_interface_monitor_with_policy_warnings`；原单测同断言在 tc/monitor.rs:371 | 一致，非删测（确认） |
旧 `default_interface_index` 无其他调用方（git grep 确认）。rustfmt 通过、仓库无 Go 文件（确认）。测试按送审：probe 35/0/4、tc 205/0/2、ext 1/0、gen 1/0（未复跑）。

**合入注意（确认）**：与 Q-I（feat/netproxy-align 0bbb0aa）在 `ext/src/interfaces.rs` 同一段冲突——d2 删了 ext 的 `policy_warning`、
改调 `run_tc_interface_monitor_with_policy_warnings`；Q-I 的 worker 用 ext 的 `policy_warning` 和 `Arc<WarningLimiter>`。建议先合 d2，
netproxy 合 integrate 后把 worker 改用 `core_ebpf_tc::monitor::policy_warning`，循环传 `&*policy_warnings`（同一个 Arc）。

## 4. test/verify-6-baseline 1e302a0、30e752d — 放行（纯文档）

逐条核对铉住版（确认）：
- B3：lifecycle_start.go:78-138 顺序 resolveAndroidUIDPolicy → compileActionPolicy → checkKernelCapabilities → startProcessTracker →
  startTCListenersIfNeeded → startCgroupDataPlane → setupLocalRoutes → startTCDataPlane → startBypassRuleSets（失败 `initialize TC eBPF bypass_rule_set`）→
  startSharedRewriteDataPlane → cgroup attach/recovery/release reader，与文档一致；Rust `start.rs` ORDER 现状描述属实。
  补充（推断）：「删 3 个旧步骤」应精确为删 StartPolicySubscriptions、RecordInitialPolicyBackends、WakePolicyUpdateIfDirty，
  CompileInitialPolicy/CommitInitialPolicy 合为 compileActionPolicy（无候选/提交），实现时照此写单测。
- B9：sing-tun 302c492 与 561a769 的 tun_rules.go 差异只有 Windows split routes（旧 :113-115、:154-159、:213-218），确认。
- B7：sing-ebpf 57b271b `internal/core/cgroup_maps.go`:80 `cgroup_bypass_port` = `max(localPortEntries,1)` + NO_PREALLOC、:109 `addForceMapOverrides`；
  `shared_network_backend.go`:272-274 MAC 表无 NO_PREALLOC（容量 `sharedSourceMACMapCapacity` :337-342 = max(n,1)）、`shared_bypass_port` = `max(n,1)`，确认。

## 5. docs/maintenance-test-mapping@643dc75 — 放行（纯文档）
- 铉住版 `maintenance_test.go`、`tc_maintenance.go` 与 8fcc403 逐字节相同（cmp 确认）；Test 起始行 31/71/87 与登记一致（确认）。
- `tc/src/janitor.rs`:470 `released_return_routes_are_reclaimed_in_time`、:485 `return_release_schedules_earlier_than_normal_cooldown`、
  :518 `released_routes_are_not_swept_before_their_release_interval` 存在（确认）；:87 那条随 d.8 仍未移植，登记属实。基于 9a93813，无 Go 文件。

## 6. feat/b1b-ext-3：95c82ce、93edf67、825dcaf、54cdcbf — 放行；097fb60 — 退回（一处顺序）

对照 sing-ebpf 57b271b `internal/core/{tc.go, policy_runtime.go, loader.go, map_occupancy.go, selection.go, tc_redirect.go,
tc_netns.go, cgroup_netns.go, tc_assignment.go, internal/selection/model.go}`。本地 @097fb60：`core-ebpf-loader` lib 23/0、
abi_tables 1/0/1 ignored、rewrite 11/0；`core-ebpf-abi` 8/0；`core-ebpf-tc` lib 215/0/2 ignored；rustfmt 通过；无 Go 文件（均确认）。ext 未编（需替身）。

### 95c82ce mapOverrides（tc.go:296-354、500-508）
| 项 | 结论 |
|---|---|
| 固定表名/类型/容量/标志 | 逐表一致（确认）；MAC 表无 NO_PREALLOC（tc.go:313-314），abi tables.rs 同改 |
| 策略表 `max(uint32(len),1)` 各自独立 | 一致（确认）；`uint32` 回绕保留（2^32→0→1），T10 有测 |
| sourceMACMapCapacity 0→1 否则 len（policy_runtime.go:335-340） | 一致（确认） |
| force 表 `addForceMapOverrides`（:148-151）configured policy | 一致（确认）；cgroup 仍用 Dynamic 版，已登记随 B1c |
| 元数据（setMapMetadata 只改已存在名；未设 = unknown/none，map_occupancy.go:129-137；self 表 selfBypassMapMetadata :123） | 一致（确认） |
| 元数据取基集（tc.go:417 用 prepareTC 的 mapOverrides；loadTCResources :491-495 先复制再删） | 一致（确认） |
| tc_self_sockets 在共享 self map 时容量 1（:332-336）、storage 只在 local+SelfBypassStorage（:341-348） | 一致（确认）；storage 的 BTF key/value 类型由对象自带声明保持（推断，见 rewrite） |

### 93edf67 prepareTC 前置检查（tc.go:247-294、372-375）
检查顺序与文案逐字一致：delivery peer 位 → 端口 → 地址族 → 协议 → 数据路径 → 路由标记默认 1<<29（:81）→ 容量默认 32768（:35）/上限 1<<20（cgroup_abi.go:31，文案 `: <n>`）
→ 标记规范化 → 两条 local-only → LPM 门（确认）。初始 generation 只做 0→1（:372-375），不掩高位（确认）。
**顺序差异（确认）**：铉住版在 local-only 检查之后、LPM 门之前调 `prepareTCNetnsFilter`（:280-284），Rust `prepare_tc` 把 LPM 门放在
函数里、netns 留给加载步，两者都失败时 Go 报 netns 错、Rust 报 LPM 错。改法放在 097fb60 的退回项里（同一处）。

### 825dcaf 加载决策（tc.go:526-595、selection.go:17-42、tc_redirect.go:22-48）
程序选择（含 `_process`、delivery 四种后缀先匹配先赢、sk_lookup 条件、isolated_return 字面名）、可选 sk_lookup 单独加载失败只 reject、
`selectTCResources` 降级顺序（storage → legacy TCP 并恢复 storage → 无 SOCKMAP 并恢复 storage；第三步三条 reject，udp_sk_lookup 不带错误）、
redirect peer 探测/peer 段重试/状态（probe/fail → object_load/pass，失败 `redirect_peer_load_failed` 带错误、探测失败 `redirect_peer_unavailable`），
均一致（确认）。Go 每次 loadTCResources 都重建 `shared_redirect` 状态并覆盖写入；Rust 每次调用返回新状态，接线时须每次覆盖（推断，b.2 复核）。
错误文本的空白归一与 MaxFallbackAttempts 上限在 selection model（model.go:68-74, 90-93），接线时由记录方处理（推断）。

### 54cdcbf StoreSweeper（tc.go:660-667、tc_assignment.go:531-543、tc_maintenance.go:130-145）
`closed()` = runtime 为空（确认）；参数非法先于 closed 判断报 EINVAL（:535-537，测试覆盖），关闭后 EBADF「bad file descriptor」+ FAILURE_CLOSED（确认）。

### 097fb60 prepareTCNetnsFilter / currentNetnsCookie（tc_netns.go:19-37、cgroup_netns.go:26-36）
函数本身逐行一致（禁用→0 且不探测；探测失败 E.Cause 文案；监听 cookie 优先且不读；读失败文案；0 cookie 拒绝；IPv4 不支持时退 IPv6；
socket 错误前缀 `create netns cookie socket: `、getsockopt 裸 errno），确认。
**要改**：把 netns 一步接进 `prepare_tc` 的铉住版位置——`filter_netns` local-only 检查之后、LPM 门之前（tc.go:276-284 → 286-294），
`PreparedTc` 带回 cookie；补单测「netns 失败与 LPM 拒绝同时出现时报 netns 错」，注 tc.go:280-294。

## 7. test/verify-5@ee700a0（core-ebpf-ext CI 作业，退回后重送）— 放行
- `e84b5f3..ee700a0` 只改两处：`cargo test -j2` → `-j1`（release.yml:305），kite-mini printf 加 `'[lints]' 'workspace = true'`（:289），确认。
- release.yml 再无 `-j2`；YAML 可解析；无 Go 文件（确认）。本地等价脚本 ext 2/0（verify 送审数据，未复跑）。合入后先不加进 build needs（integ 决定）。

## 8. feat/b1b-ext-3@447e3c4（defaultInterfaceMonitor 关闭行为）— 退回（rustfmt + 一处自持有）
对照 sing-tun 302c492 `monitor_shared.go`:38-110（go mod download 原包）。
| 项 | 铉住版 | Rust | 结论 |
|---|---|---|---|
| 无 closed 标志 | 结构体 :38-53 无此字段 | 删 `closed` | 一致（确认） |
| Close | :105-110 只在 element 非空时注销网络回调 | `close` 只 take element 并 unregister；不停定时器、不清 callbacks | 一致（确认）；ext stop 路径先注销自己的 default 回调再 close（interfaces.rs:395-398 ↔ interface_events.go:236-249），一致 |
| delayCheckUpdate | :71-79 无关闭检查，首次 AfterFunc、之后 Reset(1s) | 无条件重设 `check_at` 并唤醒 | 一致（确认，13a/13e） |
| 关闭后失败仍每秒重排 | :97-99 → delayCheckUpdate | 同（13c） | 一致（确认） |
| AfterFunc 持有 m | :75 闭包引用 m，触发前 monitor 不被回收 | `armed: Option<Arc<Self>>` 持有到检查跑完；空闲线程只持 Weak，Drop 时 kick 让线程退出 | 一致（确认，13f） |

**要改**：
1. rustfmt（crate edition 2021，`cargo +1.101.0 fmt -p core-ebpf-tc --check`）：`rtnl_monitor.rs`:18 `use std::sync::{Arc, Mutex, mpsc};` 应为 `{mpsc, Arc, Mutex}`（确认，唯一一处）。
2. 未 `start` 的 monitor（d2 合入的 `StartState::current_default_interface_name` 用的就是这种）没有定时线程，但 `delay_check_update` 仍把 `armed` 设成自身的 Arc：
   查找失败一次后 monitor 自己持有自己、`check_at` 永不消费，listener 每次重建泄漏一个（确认，读码）。Go 里 AfterFunc 总会触发并释放，
   故应只在定时线程存在时设 `armed`（或 `post_check_update` 成功时清掉），并补一条单测（未 start + 查找失败后 drop 能释放，注 monitor_shared.go:75）。
测试：送审 core-ebpf-tc --lib 221/0/2、ext 替身 1/0（未复跑）。

## 9. feat/b1b-ext-3@74a6f5a + 579b101（§6、§8 退回项跟进）— 放行
- 74a6f5a：`prepare_tc(config, netns, lpm)`，netns 在 filter_netns local-only 检查之后、LPM 门之前（tc.go:277-294），`TcConfig.netns_cookie`
  进、`PreparedTc.netns_cookie` 出；三条新测覆盖「netns 错优先于 LPM 且不问 LPM」「local-only 拒绝时不跑 netns」「cookie 带回/关闭为 0」（确认）。
  仓库内无其他 `prepare_tc` 调用方（git grep 确认），ext 不受影响。
- 579b101：use 顺序已按 rustfmt；`delay_check_update` 只在定时线程存在时持有自身（未 start 的 monitor 不再自持有），13g 覆盖（确认）。
  锁序 state → timer → armed，定时线程只短取 armed，无反序（确认）。start 与 delay 并发时最坏是该次检查不被持有，仍会执行（推断，无害）。
- 本地 @579b101：`cargo +1.101.0 fmt -p core-ebpf-tc -p core-ebpf-loader --check` 干净；core-ebpf-tc --lib 225/0/2（确认）。

## 10. feat/netproxy-align@0667b72（Q-J 畸形 rule/route dump）— 放行（合入仍受 §1、§2 退回项阻塞）
对照 sagernet/netlink b006b90 `nl/nl_linux.go`:787-814（每数据报一份 `rb2`，`syscall.ParseNetlinkMessage` 的 Data 容量到数据报尾）、
:900-920 `ParseRouteAttr`、`route_linux.go`:629-645 `Via.Decode`、:1049-1112 `RouteListFilteredIter`、:1115-1310 `deserializeRoute`、
`rule_linux.go`:201-276、`rule.go`:50-60、`nl/syscall.go`:5-30；sing-tun 302c492 `monitor_android.go`:15-45。
| 项 | 结论 |
|---|---|
| 属性头 Len<4 或 >剩余 → EINVAL；剩余 <4 忽略；不掩类型 | 一致（确认） |
| `b = b[alen:]` 下界按 len 检查 → 未对齐末属性越界 panic | 一致（确认）；Rust 改为整表失败（GoPanic），决定已登记 Q-J（不复制崩溃，最接近的可观察行为） |
| 值 `Value[0:n]` 按容量读到同数据报后续字节、过数据报尾 panic | `GoBytes` 在接收缓冲上解码，一致（确认） |
| 克隆路由在解析属性前跳过；带表过滤时其他表照样解码，畸形整表失败（:1061-1074） | 一致（确认） |
| multipath：<8 / Len>剩余 → `lack of bytes`；Len<8 `value[8:Len]` panic；按不对齐 Len 前进（:1224）；VIA/NEWDST/ENCAP_TYPE | 一致（确认） |
| metrics u32 列表（RTAX 2-15、17，CC_ALGO 16 除外） | 一致（确认） |
| 规则：rtmsg 不足 12 panic；各 FRA_* 读宽度；空 IIF/OIF 名、空 IP_PROTO panic；无 FRA_TABLE → -1（NewRule） | 一致（确认）；`Mask` 缺省 Go 为 -1、Rust 为 0，比较对象只有 0xFFFF/0x20000，无可观察差异（推断） |
| FRA_FWMASK 11 → 16 | 确认缺陷修正（iota 计数核对：FWMARK 10、FLOW 11、TABLE 15、FWMASK 16） |
| 表 -1 时 | Go 请求不带表（route_linux.go:878 只在 >0 时设）、过滤后无路由 → `no route in default table -1`；Rust 无匹配 → ErrNoRoute，一致（确认） |
未覆盖（已登记，推断影响小）：Go 用 FAMILY_ALL 一次 dump，Rust 分 AF_INET/AF_INET6 两次（AF_MPLS 路由与其 RTA_DST/NEWDST 解码不可达）；
ENCAP 的 MPLS/SEG6/BPF 解码器报错；消息分帧的对齐判定。
本地 @0667b72：core-ebpf-probe --lib 61/0/4（qj_* 26/0）、rustfmt 通过、无 Go 文件（确认）。

## 11. wip/feat/netproxy-align-qa@51d98a2（Q-A 安装时旧版自停）— 退回
对照 NetProxy `src/packaging/android/customize.sh`:96-129、:264-279、:317-325。
| 项 | NetProxy | Rust | 结论 |
|---|---|---|---|
| 旧版自停 | :99-111 旧 `netproxyd stop`，先 `pidof` 记核心是否在跑 | 旧 `concordd service stop`，先 `pidof` | 一致（确认）；r9 停止路径会跑 aux_down（netproxy 已核，确认） |
| 停止失败 | 函数返回 stop 的退出码，:274 `stop_proxy_if_running \|\| return 1` → 热更新不提交、:319-322 恢复服务、保留暂存到下次开机 | 结果忽略，继续 `concordd install` 覆盖 | **差异（确认）**；open-questions 写「结果忽略，同 :110」是误引 |
| 恢复 | :115-120 只要停过就重启守护进程：核心原在跑 `resume`，否则 `idle`；等就绪 30 秒，失败记 WARN | 只在核心原在跑时 `service start`；新版 `service stop/start` 只停/启核心，面板守护进程（concordd）不重启 | **差异（推断：旧 concordd 守护进程升级后仍跑旧二进制，需核）** |
| 测试 | — | golden 升级用例没有旧 concordd，stop/start 未被录到 | 缺覆盖（确认） |
**要改**：
1. 停止失败按 :274/:319-322：不做本次热安装（`abort` 或跳过 live 覆盖、提示重启生效），并恢复原状态；或在 open-questions 写明偏离理由。改正「同 :110」引用。
2. 恢复按 :115-120：停过就让守护进程跑新二进制（核心原在跑则连核心一起起，否则只起守护进程/面板），失败只告警；先核 r9 `service stop` 是否连守护进程一起停。
3. `tests/entries.sh` 加旧版桩（`/data/adb/concord/bin/concordd` 记录参数），覆盖「核心在跑 / 不在跑 / stop 失败」三种调用序列，注 customize.sh 行号。

## 12. test/verify-7-goref@7a2436d（prepare_tc 对 57b271b prepareTC 的 proptest 差分）— 放行
- 仅新增 `tc/tests/goref_prepare_tc.rs`；无 `CK_GOREF_BIN` 跳过（本地确认 1/0 跳过路径），`CK_GOREF_REQUIRED=1` 才强制；驱动在仓库外，仓库无 Go 文件（确认）。
- 本地用仓库外驱动（非 root，只比到检查阶段）跑 512 例全一致（确认）；verify 送审的 sudo 2000 例（486 例真加载逐值相等）未复跑。
- 覆盖面（推断，属已知限制，非缺陷）：策略为空，LPM 门与策略相关 flag 不经差分（由 config.rs 单测覆盖）；OK 行不比 netns cookie。rustfmt 通过。
- 依赖 feat/b1b-ext-3@579b101 的三参 `prepare_tc`，须在其后合入。

## 13. feat/b1b-ext-3@48f1e75（b.2 第一块：TcBackend::assemble / close）— 放行（附一条接线时复核）
对照 sing-ebpf 57b271b `internal/core/tc.go`:414-479、:1450-1482。
| 项 | 结论 |
|---|---|
| 首次 control 发布（先 pending bypass policy 再 control，enabled 0）失败 → `E.Errors(err, Close())`（:457-459） | 一致（确认，K1/K2） |
| populateCompiledPolicyMaps 失败 → 同上（:460-479） | 一致（确认，K3）；ICMP echo reply 段未移植（非本块） |
| 每个 backend 新 flow store / ReturnState（:424-430） | 一致（确认，K4） |
| Close：runtime 为空直接 nil；enabled 0 发布忽略错误；runtime.close 带外部 self map/storage 标志；flowStore.reset；selfMapExternal=false | 一致（确认，K5/K6）；icmpEchoReply/bypass 缓存字段 Rust 无对应（推断无影响） |
| 锁序 sweepAccess → access → returns.access（:1457-1462） | Rust：sweep → backend inner → store.access(write) → returns（reset 内取），顺序一致（确认，K8）。Go 在 runtime.close **之前**就持 returns.access；Rust 的 returns 锁只在 objects.close 之后的 reset 里取（确认）。当前 store 的 map fd 不随 objects.close 关闭、在 store close 时才释放，推断无竞态；b.2 接 TcDataPlaneOps/return 路径时需复核「objects.close 后到 store reset 之间」无 return 操作 |
本地 @48f1e75：`cargo +1.101.0 fmt -p core-ebpf-tc --check` 干净、无 Go 文件（确认）；送审 tc --lib 234/0/2（未复跑，用量所限）。

## 14. feat/b1b-ext-3@7d0f44d（verify-6 B7 cgroup 部分）— 放行（附边界值一条）
- `cgroup_bypass_port` = max(len,1)+NO_PREALLOC（cgroup_maps.go:80）、`cgroup_force4/6` = max(len,1) LPM+NO_PREALLOC（:109、policy_runtime.go:148-151）、
  删除铉住版没有的 dynamic（65536 下限）版本，均确认。`TC_POLICY_PORT_CAPACITY` 仍只作配置上限（确认）。
- 边界值（确认差异，推断不可达）：cgroup 侧用 `clamp_u32(n)`（饱和），Go 是 `uint32(len)`（回绕），TC 侧 95c82ce 已按回绕；
  建议下次顺手改成 `n as u32` 并加一条 2^32 用例与 T10 一致，不阻塞。

## 15. feat/netproxy-align@3bd8f24 + 9a63575（D1）— 退回（集成测试编译不过）
- 行为（确认）：删表级 `bindTCAssignment`/`deleteIfUnownedEmpty`，与钉住版 tc_connection.go:135-139「loadOrCreate 后 state 级绑一次、失败只告警不删」一致；
  `waitPacket`（udp_nat.go:422-443）先查 deadline、再出队、空队列等 包/关闭/deadline，Rust 一致（Go select 多路同时就绪时随机，Rust 固定先 deadline，推断无影响）；
  `ReadPacket`（:614-626）满缓冲 ErrShortBuffer、否则按 sing buf.Buffer.Write（sing@36ef201 buffer.go:102-112）部分拷贝不报错，一致。MIGRATION 登记了退役用例。rustfmt 通过、无 Go 文件。
- **要改（确认）**：`native/core-ebpf/udp-nat/tests/goref_client_state.rs`:393、:441 仍调已删除的 `UdpClientTable::bind_tc_assignment` / `delete_if_unowned_empty`，
  `cargo test -p core-ebpf-udp-nat`（CI release.yml:257 不带 --lib）编译失败；送审只跑了 `--lib`。需把差分的 `Op::Bind`/`Op::DeleteUnowned` 改为钉住版语义（state 级一次、无表级删除），
  并同步仓库外 Go 驱动到 beta.6-reF1nd.1；文件头仍写 8fcc403，一并改。改完跑 `cargo test -j1 -p core-ebpf-udp-nat`（全部 target）。

# 第六轮（review/round6，接第五轮）

基线同第五轮页首，但 sing-tun / sing 按出货核心改为 reF1nd/sing-tun@6aa3075、reF1nd/sing@12cf03d（handoff r5 一.2）。
本轮 Go 源码从 proxy.golang.org 取模块 zip（仓库外）。附带核实（确认）：reF1nd/sing-box e04d310 go.mod 的 replace 块里还有
`github.com/CHIZI-0618/sing-ebpf => github.com/reF1nd/sing-ebpf v0.1.0-beta.8`；proxy 的 `.info` 显示 v0.1.0-beta.8 的
Origin.Hash 就是 `57b271b3ef80bf9fec8348b2c48d572943b5a9a5`，与 require 的 CHIZI-0618 伪版本同一提交，所以 sing-ebpf 基线不受 replace 影响。

## 16. feat/netproxy-align@7965ff9（B8 源 MAC 不规范化）— 放行
对照 CHIZI-0618/sing-ebpf 57b271b `internal/core/policy_compiler.go`:128-137、`policy_runtime.go`:335-340。
- 行为（确认）：Go 逐条 `append` 到 include/exclude，先校验 `Action.Valid()`，不排序不去重；Rust 删 `canonicalize_mac_addresses` 后循环与 Go 逐行一致
  （无效动作报 `invalid <name> source MAC decision`，PASS → exclude，否则 include）。下游只用 `is_empty()`（tc_flags）和长度（loader plan 的
  `source_mac_map_capacity`），重复键写 Hash 图结果相同，推断无其他影响。
- 单测 `b8_source_macs_keep_rule_order_and_duplicates` 注明 policy_compiler.go:128-137（确认）；上游 policy_test.go 只有单 MAC 用例（:157），已有移植。
- 清单外改动：无（diff 只有 policy.rs 与 docs/open-questions.md）。小瑕疵不阻塞：open-questions.md 写的函数名 `compile_scope_policy`，实际是 `compile_action_scope`。
- 本地 @7965ff9：`cargo +stable test --release -j1 -p core-ebpf-config`（release.yml:262）253/0（确认）；policy.rs rustfmt 干净（确认）；
  `fmt --all --check` 在该提交仍报 runtime-core/src/retry.rs:269（Q-I 已知退回项，非 B8）；concordd fmt 报 ebpfdiag.rs:147、settings.rs:1085（Q-H 范围）。
  无 Go 文件、无本机路径（确认）。

## 17. feat/b1b-ext-3@48f1e75 中 `TcAssignmentStore::close` 先取 sweep 锁（对已放行 4f1f3b2 的改动）— 放行
对照 57b271b `tc.go`:1450-1482、`tc_flow_store.go`:13-38、`tc_assignment.go`:539-542。
- 4f1f3b2：先 `access` 写锁清 runtime/returns/consume/release，放掉 `access` 后才取 sweep 锁重置 SweepState。
  48f1e75：先 sweep 锁 → `access` 写锁 → 同样的清理 → 在仍持 sweep 锁时重置 SweepState。
- Go（确认）：`tcAssignmentStore.reset` 自身不取锁，唯一调用点是 `Close` 里的 `flowStore.reset()`（:1473），此时已持 sweepAccess → access → returns.access；
  sweepRemoved/sweepScratch/candidates 在锁内清。新版 Rust 与之一致，旧版是在锁外清（旧版的偏离）。
- 死锁（确认）：Rust sweep 是 sweep → store.access(read)（flow_sweep.rs:147-148）；Close 是 sweep → backend inner → store.access(write)，次序同向。
  生产路径只有 `TcBackend::close` 走 `close_with_sweep`；独立的 `store.close()` 只被测试调用（grep）。
- 单测 K8 `k8_close_waits_for_the_sweep_lock` 注明 tc.go:1454-1462（确认）。returns 锁比 Go 取得晚的问题沿用 §13 的接线复核，不变。
- 测试：该提交已随 75f0491 合入 integrate/ebpf，CI 52709918404@3b0a6cf success（队列记录，未本地复跑，推断覆盖 `-p core-ebpf-tc`）。

## 18. feat/netproxy-align@24049e0（Q-I 重送，§1 退回项）— 放行
- 只把 runtime-core/src/retry.rs:272 的调用拆行（rustfmt），无行为改动（确认，diff 6 行）。行为部分沿用 §1 结论。
- 本地 @0fecf26（含 24049e0）：`cargo +stable fmt --all --check`（release.yml:152，native/core-ebpf）无 Diff（确认）；runtime-core 测试未本地复跑（送审 71/0）。

## 19. feat/netproxy-align@0fecf26（D1 重送，§15 退回项）— 放行
- `goref_client_state.rs`：`Op::Bind`（表级）改 `Op::LoadBind` = `table.load_or_create(k)` 后 `state.bind_tc_assignment(..)` 一次，失败不删 state，
  与 reF1nd/sing-box e04d310 `protocol/ebpf/tc_connection.go`:135-139 一致（确认）；`Op::DeleteUnowned` 删除（钉住版无 `deleteIfUnownedEmpty`，确认）；
  文件头改为 beta.6-reF1nd.1 @ e04d310；MIGRATION.md 登记（确认）。清单外改动：无。
- 新基线复核（确认）：reF1nd/sing@12cf03d 与 sing@36ef201 的 `common/buf/buffer.go` 完全相同，§15 对 `ReadPacket`（udp_nat.go:614-626，e04d310 行号不变）
  满缓冲 ErrShortBuffer / 部分拷贝的结论在出货基线下仍成立。
- 本地 @0fecf26：`cargo +stable test --release -j1 -p core-ebpf-udp-nat -- --test-threads=1`（release.yml:257）lib 124/0，goref_batch_scratch、
  goref_client_state、goref_deadline_pool、goref_lru 各 1/0（无 CK_GOREF_BIN 跳过差分体）（确认）；fmt 干净；无 Go 文件（确认）。
- 遗留（仓库外）：Go 驱动 ck-goref-review 要加同名 `load_bind` 操作、删 `delete_unowned`，否则设 CK_GOREF_BIN 跑时会对不上（推断）。

## 20. docs/device-check-fwmask@08eba2e（§1a 默认接口优先验证）— 放行（纯文档）
- 对照 reF1nd/sing-tun 6aa3075 `monitor_android.go`:8-46（确认）：遍历规则，掩码 0x20000 且有 UIDRange 记 VPN（overrideAndroidVPN 才取其表），
  第一条掩码 0xFFFF 的规则取表，表为 0 → ErrNoRoute，再取该表路由；文档 1a.1–1a.3 的描述与此一致。`live_default_interface` 测试存在
  （netproxy-align probe/src/default_iface.rs:1279，确认）；只对含 0667b72 的构建有意义，文档已写明。无本机路径（`/data/local/tmp` 是手机路径）、无 Go 文件（确认）。

## 21. feat/b1b-ext-3@7d0f44d + 4261bbc（B7 cgroup 容量，§14 跟进）— 放行
- 对照 57b271b `cgroup_maps.go`:66-70、:80，`policy_runtime.go`:148-151（确认）：`uidCapacity := uint32(uidEntries)`，0 → 1；`cgroup_bypass_port` =
  `max(uint32(localPortEntries), 1)`；force4/6 = `max(uint32(len), 1)`，都是 Go 的 uint32 截断（回绕）。4261bbc 把 `clamp_u32`（饱和）换成 `n as u32`
  再 `.max(1)`，四处与 Go 逐条一致，与 TC 侧 T10 同口径（确认）。§14 的边界值意见已落实。
- 单测 `cgroup_policy_sizes_wrap_like_go_uint32` 注明三处行号，覆盖 2^32 → 1、2^32+5 → 5、2^33+7 → 7、2^32−1 → u32::MAX（确认）。清单外改动：无。
- 本地 @4261bbc：`cargo +stable test --release -j1 -p core-ebpf-abi -p core-ebpf-asm -p core-ebpf-loader`（release.yml:208）abi 8/0、asm 14/0 + 13/0、
  loader lib 25/0、abi_tables 1/0（1 ignored，CI 另跑 --ignored）、privileged 0/0（7 ignored，需 sudo）、rewrite 11/0（确认）；fmt 干净；无 Go 文件（确认）。
  分支头另有 1b35cc0（合回 integrate 3b0a6cf），不在本次审查范围。

## 22. fix/baseline-6aa3075@2c03718（基线切换：sing-tun 6aa3075 / sing 12cf03d，回退 470cea7）— 退回（一处日志文案 + 一处文档）
对照 reF1nd/sing-tun 6aa3075（raw.githubusercontent 取文件，仓库外）。
- 文件比对（确认）：`monitor_linux.go` 6aa3075 与 561a769 逐字相同，与 302c492 只差 :89-95 的 Android RTNLGRP_TC 块；
  `monitor_shared.go`、`monitor_linux_default.go`、`monitor.go`、`monitor_android.go`、`packages.go`、`tun_rules.go` 与 302c492 逐字相同。
  所以 447e3c4/579b101 的 close 行为在新基线下不变（确认），只改注释版本号合理；`monitor_linux_default.go`:44-48、`monitor.go`:47 行号核对无误。
- 行为（确认）：`join_tc_notifications` 位置 = bind 成功之后、SO_RCVBUFFORCE 之前（:89-95 在 :73-88 与 :96-99 之间）；bind 被 EOPNOTSUPP/EACCES 拒时
  直接返回、不加入（与 Go 的 `return nil` 一致）；只在 Android；失败只记 Debug、不影响 Start。单测 14b、14c 注明 monitor_linux.go:73-95、:89-95。
- sing 12cf03d：`common/buf/buffer.go` 与 36ef201 逐字相同（确认，§19）。
- 本地 @2c03718：`cargo +stable test --release -j1 -p core-ebpf-tc`（release.yml:237）lib 243/0（2 ignored）、goref_prepare_tc 1/0、goref_rtnl 1/0（确认）；
  `fmt --all --check` 干净；无 Go 文件、无本机路径（确认）。privileged 未本地跑（需 sudo + clsact）。
- **要改 1（确认）**：rtnl_monitor.rs:310 的 Debug 文案用 `std::io::Error::from_raw_os_error(e)` 的 Display，得到 `Protocol not available (os error 92)`；
  Go `logger.Debug("TC notifications unavailable: ", err)` 打的是 `unix.Errno.Error()` = `protocol not available`。改用本 crate 已有的
  `assignment_store::errno_text(Errno(e))`，14c 断言整串（UDP 套接字上 SOL_NETLINK 选项为 ENOPROTOOPT → `TC notifications unavailable: protocol not available`）。
  同文件 :366（`subscribe netlink groups: …`，Go `E.Cause(err, …)`）、:452（`read netlink socket: …`）是旧有同类差异，建议一并改、各加一条断言（不强制）。
- **要改 2（确认）**：docs/port-baseline-diff.md「基线切换」写「Rust 返回自有 Vec<u8>，没有调用方缓冲区，ShortBuffer 不可表达」，只对 integrate 3b0a6cf 成立；
  feat/netproxy-align 的 D1（3bd8f24，§15 已放行）已新增 `read_packet_into`（满缓冲 ErrShortBuffer 并丢包，否则部分拷贝）。改成引用 D1 的 `read_packet_into`
  与其单测 `d1_read_packet_short_buffer`，避免两枝合并后文档自相矛盾。

## 23. feat/b1b-ext-3@d11e2ef（b.2 续：prepareTC 对象加载 + selectTCResources 重试 → LoadedTc）— 放行（附两条接线复核）
对照 57b271b `tc.go`:350-371、:412-441、:491-598，`selection.go`:17-46，`tc_redirect.go`:22-49。
| 项 | 结论 |
|---|---|
| L1 请求变体：legacy = forceLegacyTCP ∨ ¬EnableTCP（:350）；storage = EnableLocal ∧ SelfBypassStorage（:355）；sockmap=true（:365） | 一致（确认） |
| L2 种子 tcp_listener/udp_listener=sockmap、udp_sk_lookup=sk_lookup，storage 尝试时加 self_visibility（:357-364） | 一致（确认） |
| L3 map 加载失败原样返回（:510-512） | 一致（确认） |
| L4/L5 程序加载经 loadTCIngressPrograms；失败 `E.Errors(err, closeMaps(maps))`，外部 self map/storage 不关（:565-580） | 一致（确认）；shared_redirect 在回退 load 之前就写入（tc_redirect.go:41），Rust 无论成败都回传 state、尝试内先写再判错，一致 |
| L6 可选 sk_lookup：EnableUDP ∧ sockmap，失败只 reject udp_sk_lookup / sk_lookup_program_load_failed（:585-597） | 一致（确认） |
| L7 重试顺序 storage→legacy（恢复 preferredStorage）→无 sockmap（三条 reject）→返回最后错误（selection.go:21-43） | 沿用已审的 `select_tc_resources`，整次尝试为单位，一致（确认） |
| L8/L9 tcpListenerMap、udpListenerMap、selfStorageExternal=最终 useStorage、fallback `tc_storage_object_load_failed`、shared_redirect 取出、peerProgramLoaded、selfMapExternal（:412-441） | 一致（确认） |
- 行号小偏差（不阻塞）：L3 写 :509-512（509 是 withTCNetnsFilter，加载在 :510），L5 写 :567-580（`if err != nil` 在 :565）。
- 接线复核（推断，不阻塞）：① Go 每次尝试都对 loadSpec 套 `withTCNetnsFilter(loadSpec, config.netnsCookie)`（:509），`TcObjectLoader::load_maps` 文档未提，
  内核侧实现必须在每次尝试都套（097fb60 的 prepareTCNetnsFilter）；② 外部 self map/storage 在 map 加载成功后替换并关掉自建那份（:513-524），归 loader 实现，接线时加测试。
  `explainBPFPermissionError` 留给调用方，已在模块文档写明。
- 清单外改动：无（只新增 load.rs、load_tests.rs，lib.rs 加 mod）。本地 @d11e2ef：`cargo +stable test --release -j1 -p core-ebpf-tc` lib 251/0（2 ignored）、
  goref_prepare_tc 1/0、goref_rtnl 1/0（确认）；fmt 干净；无 Go 文件（确认）。

## 24. feat/netproxy-align@b021b19（Q-H 重送，§2 退回项）— 退回（超时答复两处 + 缺核心文案一处）
对照 NetProxy-Project/NetProxy dfa0788 `src/netproxyd/internal/host/ebpf.go`:11-57、`host/ebpf_test.go`:33-204、`inbound/diagnostic.go`:28-31、:107-129、
`httpapi/response.go`:20-50、`contract/result.go`:38-44、manager `InboundViewModel.kt`:256-260（raw.githubusercontent 取文件，仓库外）。
- 已对齐（确认）：status_failed（范围无效，文案 `eBPF 检查范围无效: <x>`，无 data，500——response.go 默认分支）；status_invalid（message=解析错误；
  content：raw→stdout，否则命令失败 `eBPF 诊断命令未能完成…\n<err>`，否则 `无法读取 eBPF 诊断报告…`，:29-41）；unsupported（probeErr≠nil 或 result≠preflight_passed，
  message `eBPF 能力检查未通过`，data 同通过答复，:43-55）；二者 422（response.go:42-43）；RunProbe 错误 `exit status N[: <trim stderr>]`（:122-127）；
  mode = trim+lower，"" → configured（diagnostic.go:28-31）；面板失败时 content 非空白就显示、否则抛错（与 Kotlin `isNotBlank` 等价）。
  TestProbeEBPFReport :48-57 十例逐条、:157-174 范围/缺核心部分已移植并注明行号；`not_implemented` 退役已登记 MIGRATION.md。
- 答复形状：concordd 用自有的 `{ok:false, code, error, …data 平铺}`，NetProxy 是 contract.Result；面板只走 concordd 协议，推断可接受，不要求改。
- **要改 1（确认）**：超时 `DiagError::Aborted` 的 code 已写成 `api.timeout`，但 api.rs 走 500 分支；NetProxy 同一 code 是 504 Gateway Timeout（response.go:34-35），
  且 contract.Failure 对 DeadlineExceeded 给的 message 是 `操作超时`（result.go:40-41）。改为 504 + `操作超时`（CLI 的 stderr 文案可保留现有中文说明），加一条 api 测试。
- **要改 2（推断，Go os/exec 行为）**：核心文件不存在时 Rust content 是 `…\n找不到核心 <路径>`（自拟）。NetProxy 对一个非空但不存在的路径，
  `exec.CommandContext(..).Output()` 返回 `fork/exec <路径>: no such file or directory`，stderr 为空不再拼接（diagnostic.go:119-127）；
  「sing-box 路径为空」只对应空路径，concordd 无此情况。改为 Go 的文本，并改 `probe_errors_scope_and_missing_core` 断言；open-questions.md 的决定行同步。
- 本地 @b021b19（native/concordd）：`cargo +stable fmt --check` 干净；`cargo +stable test --release -j1 --bins` 123/0（确认）；clippy、`--tests --no-run`、panel tsc 未复跑（送审报过）。
  无 Go 文件（确认）。

## 25. feat/b1b-ext-3@56a33e0（b.2 续：populateCompiledPolicyMaps）— 放行
对照 57b271b `policy_runtime.go`:22-51、:77-146、:192-240、:321-333 与 `tc.go`:460-479。
- P1 顺序（UID → local/shared port → 12 张 CIDR 表同 Go 顺序 → include/exclude MAC）、P2 空 scope → `eBPF`、P3 UID 有表才写且空列表不写（populateUIDPolicyMap :42-44）、
  P4 缺表或空列表跳过（:95、:120、:138）、P5 LPM 门在写之前且错误原样返回（:123-125）、P6 `replaceCIDRPolicyMap(m, nil, prefixes)` 错误包 `populate <scope> <name> policy`、
  P7 端口 `… bypass policy` / MAC `… policy`、首错即停：逐条一致（确认）。TC 侧 scope `TC eBPF`（tc.go:461）一致。
- CIDR 写用 `replace_cidr_policy_map_with_capacity(m, &[], prefixes, 0)`：capacity 0 不做预删，顺序退化为 57b271b 的「先 NOEXIST 增、后删」，EEXIST 跳过（确认）；
  Go 的批量更新 + 失败后逐条回退在 Rust 是逐条插入，结果集合相同（推断，沿用既有 ruleset 实现）。清单外改动：无。
- 本地 @56a33e0：`cargo +stable test --release -j1 -p core-ebpf-tc` lib 258/0（2 ignored）、goref_prepare_tc 1/0、goref_rtnl 1/0；fmt 干净；无 Go 文件（确认）。

## 26. feat/netproxy-align-qa@b78a9b0（Q-A 重送，§11 退回项）— 放行
对照 NetProxy dfa0788 `src/packaging/android/customize.sh`:99-111、:115-125、:262-325。
- ① 旧版 `service stop` 退出码非 0 → 恢复服务并 abort、不更新（:274 `stop_proxy_if_running || return 1`，:319-322 未提交时 restore_live_service）：一致（确认）。
  `stopped=true` 在调 stop 之前置位，同 :109 `SERVICE_STOPPED=true` 在 stop 之前（确认）。
- ② 停过就恢复，安装失败也恢复；核心原先在跑 → `service start`（= NETPROXY_START=resume）。原先不在跑时 NetProxy 以 idle 拉起守护进程，Rust 不另起：
  r9 `service stop`（main service.rs:537-544）只停核心与 eBPF、不停面板守护进程，新守护进程由 `concordd install` 拉起，等价（确认 stop 范围，推断等价）。
- ③ BOOTMODE=false 不停不起：一致（确认，:99-103 只在已安装且运行时）。restore 失败 NetProxy 只记 WARN，Rust 忽略结果（推断无可见差异）。
- 本地 @b78a9b0：用本分支 concordd（release 构建）跑 `tests/entries.sh`（release.yml:490）mksh / busybox sh / dash 各 22 ok、0 bad（确认）；无 Go 文件（确认）。

## 27. docs/maintenance-test-lines@6f31b77（verify-4，只改注释与 MIGRATION.md）— 放行
- 对 reF1nd/sing-box e04d310 `protocol/ebpf/maintenance_test.go` 与 sing-ebpf 57b271b `runtime/maintenance_test.go` 原文核对（确认）：函数首行到右括号
  13-29、31-62、64-69、71-85、87-116；runtime 13-56、58-74、76-89，全部与提交一致。janitor.rs 两条 Rust 用例的断言与 Go 逐条相同（31-62 四个 Ready 断言、71-85 四个），确认。
- 只动注释/文档（diff 确认）；送审报 config 255/0、tc 242/0，未本地复跑（注释改动不影响）。

## 28. fix/baseline-6aa3075@da696ad（§22 退回项重送）— 放行
- ① rtnl_monitor.rs 三处改用 `assignment_store::errno_text`：TC Debug（monitor_linux.go:93）、`subscribe netlink groups: <errno>`（:87 `E.Cause(err, …)`，Bind 的 Errno）、
  `read netlink socket: <err>`（:114）；14c 断言整串 `TC notifications unavailable: protocol not available`（确认）。
- ② port-baseline-diff.md 的 udp-nat 段改为引用 D1 `read_packet_into`（3bd8f24 起），与 §15/§19 一致（确认）。
- 遗留（推断，不阻塞，Go os 包行为）：Go 的 `m.socket` 是 `os.NewFile(fd, "netlink")`，`Read` 失败时错误是 `*PathError`，文本为 `read netlink: <errno>`，
  所以 :114 完整文本应是 `read netlink socket: read netlink: <errno>`；Rust 少中间一段。只出现在 Error 日志里，建议随 N1–N3 一起补。
- 本地 @da696ad：`cargo +stable test --release -j1 -p core-ebpf-tc` lib 243/0（2 ignored）、goref_prepare_tc 1/0、goref_rtnl 1/0；fmt 干净；无 Go 文件（确认）。

## 29. feat/b1b-ext-3@17c5bed + 66a5546（Close 先持 flow store；I2 换/取数据面清 pending 代号）— 放行
- 17c5bed（确认）：`TcBackend::close` 现为 sweep → inner → store.access(write) → 判 runtime → enabled 0 → objects.close → reset，与 tc.go:1457-1468
  「三把锁都在 runtime 判断与 runtime.close 之前取」一致，§13 记的「returns 锁取得比 Go 晚」已消除。Rust 的 return 状态只经 store.access 可达，lookup 读锁与
  close 写锁互斥；sweep 是 sweep → store.access(read)，锁序同向无死锁（确认）。K9 `k9_close_waits_for_a_lookup_in_flight` 注明 tc.go:1459-1462、1468。
- 66a5546（确认）：`replace_tc_data_plane` 换/取槽位同时 `pending_tc_network_generation = 0`，与 e04d310 `lifecycle_resources.go`:167-180 一致；ext 的
  `set_tc_data_plane` / `take_tc_data_plane` 在 `Interfaces` 的 `&mut self`（同一把锁）下调用。
- 差异（推断，不阻塞）：① Go `applyTCNetworkGenerationLocked`（interface_events.go:111-130）在锁外调 `SetNetworkGeneration` 再按身份复核；Rust 靠同一把锁串行，
  结果相同、只是阻塞次序不同。② Go `setTCDataPlane` 不返回旧值，调用点（lifecycle_start.go:343、:355，lifecycle_resources.go:211）都发生在槽位为空时；
  Rust `set_tc_data_plane` 会 drop 旧值，接线时须保证同样只在空槽调用（或 debug_assert），否则旧 TcPlane 的 Drop 可能关闭资源。
- 本地 @66a5546：`cargo +stable test --release -j1 -p core-ebpf-tc --lib` 260/0（2 ignored）（确认）；fmt（含 ext/src/interfaces.rs）干净；无 Go 文件（确认）。
  ext crate 未编译（替身工作区属 b1b，未动；CI core-ebpf-ext 作业会覆盖，推断可编译）。

## 30. feat/netproxy-align@0447a31（Q-H 第二次重送，§24 退回项；diff 对 b32e0a2，排除合并提交）— 放行
- 要改 1 已改（确认）：`DiagError::Aborted` 现走独立分支 504 Gateway Timeout，body `{ok:false,code:"api.timeout",error:"操作超时"}`，无 data
  （response.go:34-35；result.go:40-41 的 `操作超时` 沿用 §24 取证，本次未在本地复核原文——推断）。抽出 `ebpf_diag_answer` 便于直测，
  `api::tests::ebpf_diag_answers` 新断言状态与整段 body（确认）。CLI 侧超时文案也一并改为 `操作超时`，§24 允许保留但改了无害（推断可接受）。
- 要改 2 已改（确认）：缺核心 content 为 `fork/exec <路径>: no such file or directory`；Go 源 os/exec_posix.go:61 `PathError{Op:"fork/exec"}`，
  diagnostic.go:118-127 stderr 为空不拼接，一致。`probe_errors_scope_and_missing_core` 与 open-questions.md 决定行同步（确认）。
- 本地 @0447a31（native/concordd）：`cargo +stable fmt --check` 净；`cargo +stable test --release -j1 --bins` 123/0 + 1/0（确认）。无 Go 文件、无本机路径（确认）。

## 31. feat/netproxy-align@a677fab（删 `UdpSessionRegistry::remove_if`，D1 遗留）— 放行
- 钉住版 reF1nd/sing-box e04d310 `protocol/ebpf/udp_session_registry.go`（raw.githubusercontent 取，仓库外）方法只有
  load/current/loadOrCreate(+Locked)/withCurrent/apply/claim/remove/count/shard，无条件删除入口（确认）；`remove`（:117-125）只在仍为 expected 时删、
  `retire` 总是执行，与 Rust `remove` 一致（确认）。
- 删除后仓库内无 `remove_if(` 调用（`remove_if_match` 是 tc 无关测试名，确认）；测试只去掉 remove_if 三条断言，其余不变；MIGRATION D1 节已登记（确认）。
- 旁注（不阻塞）：udp_session.rs 文件头仍写 `@ 8fcc403`，与基线 e04d310 不符，建议后续顺手改。
- 本地 @a677fab：rustfmt（core-ebpf/ext/concordd）净；`cargo +stable test --release -j1 -p core-ebpf-config` 257/0（确认）。无 Go 文件（确认）。

# 第七轮（review/round7，自 review/round6@687df77 续写）

## 32. I1 合入审查：integrate@8c47874 ← feat/netproxy-align@a677fab（ffbe1a6）← feat/netproxy-align-qa@b78a9b0（8b828d7）— 放行
审的是 integ 本地合并 ffbe1a6 + 8b828d7（审时尚未 push）；整枝各提交已在 §16、§18、§19、§26、§30、§31 逐项放行，本节只审合并本身。
- 冲突处理（确认）：`git merge-tree --write-tree 8c47874 a677fab` = 11c6efb = ffbe1a6 的树；`git merge-tree --write-tree ffbe1a6 b78a9b0` = 609cf97 = 8b828d7 的树。
  两个合并都是 git 自动合并结果，没有人工改动，也就没有清单外改动。
- 双方都改过的文件（合并基 7822a1b）：`ext/src/interfaces.rs`、`tc/src/interfaces.rs`、`tc/src/interfaces/tests.rs`、`MIGRATION.md`。
  hunk 互不相交：integrate 侧是 I2 `set_tc_data_plane`/`take_tc_data_plane`/`replace_tc_data_plane`（§29），netproxy 侧是 Q-I 的 `SharedRuleSet` + rule-set worker、
  删 `LoopChannel::notify_policy`/`Wake::Policy`（§18）。语义交叉（确认）：合并树里 `notify_policy`、`Wake::Policy`、`remove_if(` 已无代码调用（只剩 MIGRATION 退役记录）；
  rule-set worker 只取 `Arc<Mutex<PolicyRuleSet>>`，不碰 `Interfaces` 锁，I2 的 set/take 在 `Interfaces` 的 `&mut self` 下，锁序不受影响。
- qa 段（确认）：`tests/entries/golden.txt` 两侧都把 settings.def 哈希改成 3a2464212a06（integrate c408f50、qa 51d98a2），合并后与 8c47874 相同，不用重录；
  `MIGRATION.md` r9 `aux_down` 行取 qa 版（Q-A 停止路径），无重复节。
- 本地 @8b828d7（CARGO_TARGET_DIR 独立）：`cargo +stable fmt --all --check`（native/core-ebpf）与 `cargo +stable fmt --check`（native/concordd）净；
  `cargo +stable test --release -j1`：`-p core-ebpf-tc` lib 262/0（2 ignored）+ goref_prepare_tc 1/0 + goref_rtnl 1/0；`-p core-ebpf-maps -p core-ebpf-probe` 7/0、61/0；
  `-p core-ebpf-config` 257/0；`-p core-ebpf-udp-nat -- --test-threads=1` 128/0 + 4 个 goref 各 1/0；`-p core-ebpf-runtime-core` 71/0；
  concordd `--bins` 122/123 通过，余下 `yaml::tests::alias_bomb_is_refused` 被主机 OOM 杀（其他代理并行编译，可用内存约 700M；yaml.rs 本次未改，推断与合并无关，CI 覆盖）；
  release concordd 跑 `tests/entries.sh`：mksh / busybox sh / dash 各 22 ok、0 bad；入口脚本 dash/mksh/busybox `-n` 全过（确认）。
  无 Go 文件、合并引入的行无本机路径（确认）。
- 未本地跑（推断由 CI 覆盖）：根包 `concord-core-ebpf` 的 `cargo test`（需 nightly 构建 eBPF；本次合并只经 config 依赖影响它）、ext crate（需替身工作区）、特权作业。

## 33. N5 子项核实：rtnl_monitor 读错误文本（§28 遗留推断）— 确认需改
- Go 侧（确认）：sing-tun 6aa3075 `monitor_linux.go`:100 `m.socket = os.NewFile(uintptr(netlinkSocket), "netlink")`，:106-113 `loopRead` 读错（非 ENOBUFS）记
  `m.logger.Error("read netlink socket: ", err)`。`os.(*File).Read`（Go 源 os/file.go:140-146）把错误经 `wrapErr`（:466-476）包成
  `&PathError{Op:"read", Path:f.name}`，`PathError.Error()`（io/fs/fs.go:270）= `op + " " + path + ": " + err`。
  仓库外最小程序实跑（go1.27.5，`os.NewFile(fd, "netlink")` 读目录 fd）输出 `read netlink socket: read netlink: is a directory`（确认）。
  所以完整文本是 `read netlink socket: read netlink: <errno 文本>`。
- Rust 侧（确认，integrate@8c47874 / 合并树 8b828d7）：`tc/src/rtnl_monitor.rs`:454 为 `read netlink socket: {errno_text}`，少 `read netlink: ` 一段。
  改法：该处格式串加 `read netlink: `，并加单测断言整串（注明 monitor_linux.go:100、:113 与 Go os/file.go `wrapErr`）。只影响 Error 日志文案。
- 旁注（推断，不阻塞）：Go 的 `os.NewFile` 文件 `ZeroReadIsEOF: true`（os/file_unix.go:149），recv 返回 0 时 `Read` 得 `io.EOF`（不包 PathError），
  会记 `read netlink socket: EOF` 并退出读循环；Rust 把 n==0 当作一次更新继续读。NETLINK_ROUTE 原始套接字实际不会收到 0 长报文，建议改文案时一并对齐（EOF → 记日志并 return）。

## 34. N0：feat/netproxy-b1@c2dcfac（基于 feat/netproxy-align@a677fab，单提交）— 放行（本地测试受主机内存所限未跑完，见末条）
- scope 名（确认）：reF1nd/sing-box e04d310 `protocol/ebpf/inbound_policy.go`:71-76 `ruleSetScope` 返回 `"shared.bypass_rule_set"` / `"local.bypass_rule_set"`；
  `config/src/ruleset.rs` 的 `rule_set_scope_name` 两个返回值已改，其余 22 处测试断言、`policy_update.rs` 1 处断言随之改（diff 25+/25-，全部为字面量）。
  诊断文本（diagnostics_render.go:76-77）也用下划线形式，一致。
- 保留的连字符形式（确认，非清单外）：`factory.rs`/`inbound.rs`/`options.rs` 的 `bypass-rule-set` 是 concord 配置键；解析错误
  `parse <scope>.bypass-rule-set: rule-provider not found: <tag>`（Go inbound.go:397 为 `parse <scope>.bypass_rule_set: rule-set not found: <tag>`）
  沿用 port-review-policy-update.md P6 决定（concord 用户配置键与 rule-provider 称呼），本次不动合理。
- `udp_session.rs` 文件头 8fcc403 → e04d310（确认）：8fcc403 与 e04d310 的 `udp_session_registry.go`、`udp_nat_cleanup.go` 逐字节相同，
  `udp_client_state.go::shardIndexForAddrPort` 函数体相同（文件其余部分有差异，不影响该头注）。
- 清单外改动：无（3 文件，均在送审摘要内）。无 Go 文件、无本机路径；`cargo +stable fmt --all --check`（native/core-ebpf）净（确认）。
- 测试：送审方报 `cargo test --release -p core-ebpf-config` 257 passed。本地三次编译 config 测试 crate（release 两次、debug 一次）均被主机 OOM 杀
  （其他代理并行构建，可用内存 300–600M），未能复跑；改动只涉及字面量且 fmt/grep 核对完整，推断测试结果可信，CI core-ebpf 作业会复核。

## 35. N5a：fix/n5-rtnl-read-text@e6d7aec（基于 integrate@8b828d7，单提交）— 放行
- 对照 sing-tun 6aa3075 `monitor_linux.go`:100（`os.NewFile(fd, "netlink")`）、:106-116 `loopRead`，与 §33 的 Go 标准库核实（os/file.go:140-146、:466-476，
  io/fs PathError.Error，os/file_unix.go:149 `ZeroReadIsEOF`）。新 `read_step` 逐支一致（确认）：
  其他 errno → `read netlink socket: read netlink: <errno 文本>` 并结束；n==0 且无错 → `read netlink socket: EOF` 并结束（Go `io.EOF` 不被 wrapErr 包）；
  ENOBUFS → 当作更新且不过滤（Go 此时 n=0、err≠nil，:117 的过滤条件 `err == nil` 不成立）；EAGAIN/EINTR → 重试（Go poller 等待 / ignoringEINTRIO）；
  关闭后不记日志保持原样。单测 `read_step_texts_and_eof`（行为表 15b，注 monitor_linux.go:100、108-116）覆盖 6 种输入。
- 清单外改动：无（rtnl_monitor.rs + tests.rs）。fmt 净、无 Go 文件（确认）。
- 测试：送审方报 tc 263/263（+1）及 config/probe/runtime-core/udp-nat 全过。本地复跑再次被主机 OOM 杀（config 库编译 SIGKILL），未复核；推断可信，CI 覆盖。

## 36. V4：test/verify-8-qj@fca8d24（bf0b38f + fca8d24，基于 integrate@8b828d7）— 放行
- bf0b38f 缺陷修正（确认）：sagernet/netlink b006b90 `route_linux.go`:1291-1292 `route.Congctl = nl.BytesToString(metric.Value)`，
  `nl/nl_linux.go`:870-873 `n := bytes.Index(b, []byte{0}); return string(b[:n])`，值里无 NUL（含空值）时 n=-1 → 切片越界 panic。
  Rust 在 RTA_METRICS 逐项循环里同一位置返回 `Malformed::GoPanic("RTAX_CC_ALGO without a NUL")`，按 Q-J 既定决定整表失败；有 NUL 的值不受影响。
  原单测「空值可以」与 Go 不符，改为三例（`cubic\0\0\0` 通过、空值与 `bbr2` 失败），合理，非「删测试求绿」。
- `decode_datagram` / `decode_dump` 抽取（确认）：`dump_decoded` 的分帧、按 reply 类型过滤、首错即停并结束 dump 的逻辑原样移入，返回值语义（`Ok(done)`）不变；
  `decode_dump` 只供差分测试，dump 结束后的数据报不再读，与 socket 路径一致。
- fca8d24：`probe/tests/goref_qj.rs` 无 `CK_GOREF_BIN` 直接返回（`CK_GOREF_REQUIRED=1` 才报错），无新依赖、无 Go 代码、无本机路径；open-questions.md Q-J 第 9 条记录范围与未覆盖项（AF_MPLS、ENCAP MPLS/SEG6/BPF、分帧，已登记 N5）。
- 本地 @fca8d24（确认）：fmt 净；`cargo +stable test --release -j1 -p core-ebpf-probe` lib 61/0（4 ignored）、goref_qj 1/0；
  另用独立种子复跑差分 `CK_GOREF_BIN=…/ck-goref-review/bin CK_QJ_SEED=12345 CK_QJ_CASES=3000`：3000 个 dump 0 差异（其中 Go panic 478、错误 577）。无 Go 文件。

## 37. N1a：feat/netproxy-b1@35afd99（B1 第一块：config/src/bypass_rule_set.rs，未接线）— 放行（本地测试受主机内存所限未跑）
逐函数对照 reF1nd/sing-box e04d310 `protocol/ebpf/inbound_policy.go`（确认，读源码）：
- `startBypassRuleSets`（:78-99）→ `BypassRuleSetScopes::start` + `BypassRuleSets::start`：local→shared；已 started 跳过；先订阅再置 started 再刷新（startup=true）；
  失败 `stopBypassRuleSetsLocked` 后返回；成功后才起 worker；一致。
- `stopBypassRuleSets`（:101-106）/`stopBypassRuleSetWorker`（:121-133）：先停 worker（不持 scopes 锁等待），再持锁退订；一致。
  Rust 的 `policyCancel/policyDone` 放在独立 `worker` 互斥量而不是 `bypassRuleSetAccess` 下（差异，推断无可见影响：只保护 worker 句柄）。
- `startBypassRuleSetWorkerLocked`（:108-119）：已有 worker 或两 scope 都无规则集不启；一致。worker（:135-145）一格唤醒 + epoch 取消，
  停止后残留的唤醒会被下一个 worker 消费，同 Go 带缓冲 channel（确认）。锁序：worker 先放 signal 再取 scopes；start 持 scopes 取 worker/signal；
  update_rule_set 放 scopes 后才取 signal；无 ABBA（确认）。
- `refreshDirtyRuleSets`（:147-161）：started&&dirty 才刷，先清 dirty，失败 needsRetry=true、`refresh <scope>.bypass_rule_set: <err>`、notifyTCInterfaceUpdate；一致。
- `updateRuleSet`（:179-193）：未 started 忽略；generation++、dirty；锁外非阻塞唤醒；一致。
- `retryRuleSetLocked`（:203-234）：未 started → Settled；先查 RequiresRebuild → needsRetry=false、Unrecoverable；不需重试 → Settled；retryCount++；
  失败告警 `retry <scope>…`，再查 RequiresRebuild，否则 Recoverable；成功清 needsRetry；一致。`retryBypassRuleSetIfNeededLocked`（:195-199）取 max，local 先；一致。
  确认钉住版无 isDeterministicPolicyError / ErrPolicyCapacity，容量错误每轮重试（与 8fcc403 不同，B1 决定已记 port-baseline-diff.md）。
- `refreshRuleSetsLocked`（:242-266）：startup 空集告警（rule-provider 文字沿用 P6）、编译、合并 initial、apply、成功才推进 appliedGeneration；一致。
  Go `compileBypassCIDRDecisions` 可返回 IPSetBuilder 错误，Rust 版不报错（推断：无效前缀已跳过，netipx 此处实际不出错）。
- `applyRuleSetPolicyLocked`（:283-294）：shared 先发布 sharedDestinationPolicy 再取 backends；一致。
- 单测 17 条，含 inbound_policy_test.go:295（retry 计数）、:391（expected version 失败也跟踪）、:458（update 记 dirty 代号）移植，行号已注。
- 清单外改动：无（新模块 + lib.rs 一行 + port-baseline-diff.md B1 记录）。fmt 净、无 Go 文件、无本机路径（确认）。
- 测试：送审方报 config 全绿。本地 config 测试 crate 编译两次被主机 OOM/超时打断，未复跑（推断可信，CI 覆盖）。接线（N1b）时需复核：
  interface loop 的 retry 与 worker 共用 `BypassRuleSets::lock`，闭包内不得再取 ext `Interfaces` 锁（§1 同类风险）。

## 38. V5-B1：test/verify-9-b1@471549f（b65e876 + 471549f，基于 feat/netproxy-b1@35afd99）— 放行（附一条未完成项）
- b65e876（确认）：e04d310 `inbound_policy.go`:303-307 `if !reflect.DeepEqual(state.expectedPolicy, policy) { expectedVersion++ }; expectedPolicy = policy`。
  进入这里的 policy 来自 `combineDestinationDecisions`（:359-370）→ `compileBypassCIDRDecisions`（:339-）的 `make([]…, 0, n)`，从不为 nil；
  初始 `expectedPolicy` 为 nil，`DeepEqual(nil, []T{})` 为 false，故首次应用空策略也升版本到 1，第二次空策略不升。Rust 新增 `expected_set`
  区分「从未请求」与「空」，单测 `first_empty_policy_moves_the_version_like_a_nil_expected_policy` 覆盖两步；改动最小，无清单外改动。
- 471549f：`config/tests/goref_bypass_rule_set.rs` 无 `CK_GOREF_BIN` 跳过（`CK_GOREF_REQUIRED=1` 才失败），无新依赖（Cargo.toml 未动），无 Go 代码、无本机路径；
  fmt 净（确认）。登记不比项：启动告警 rule-provider vs rule-set（P6），合理。
- 测试：送审方报差分 4×512 0 差异、假驱动反证失败；但 **config 全量 `cargo test -j1 -p core-ebpf-config` 送审方未跑完**，本地也因主机内存不足未能编译。
  合入前须有一次完整 config 测试结果（integ 合入或 CI core-ebpf 作业均可），否则不算放行条件满足。
- 合入顺序：本分支基于 35afd99（N1a），应与 N1a 一起或在其后合。

## 39. N2 核实（B2：TC 接口循环无策略唤醒通道）@ integrate/ebpf 0902d91 — 已完成（确认），余项归 N1b/N1c/B3

对照钉住 e04d310 `protocol/ebpf/interface_retry.go`、`inbound_policy.go`、`interface_events.go`。注意：「tc/runtime-core/ext 无
`Wake::Policy`、`notify_policy`」只在 integrate 头成立；review/round7 等旧分支工作树里仍有，核实须按 integrate 读（确认）。
| 项 | 钉住版 | Rust@0902d91 | 结论 |
|---|---|---|---|
| 循环无策略通道 | interface_retry.go:148-154 `runTCInterfaceUpdates` 调 `runTCInterfaceUpdateLoopWithHealth`；全文 grep 无 `policyUpdates`/`triggeredByPolicy`/`WithPolicy` | runtime-core/src/retry.rs `Wake` 只有 `Update`/`DriftCheck`/`Timer`，`LoopHooks` 无 `policy_update`；`git grep 'Wake::Policy\|notify_policy\|policy_update:'` 在 native/ 下非文档命中为 0 | 一致（确认） |
| 每轮都跑完整 update | :257-263 健康检查通过才 continue，否则 `update(ctx)` | retry.rs `run_tc_interface_update_loop_with_health` 同序：wait → cancelled → DriftCheck 健康则 continue → `update` | 一致（确认） |
| 三个重试组件 | :264-268 sharedRewrite / general / bypassRuleSet | `TcUpdateOutcome` 三字段，`bypass_rule_set` 由 `update_with_rule_set` 填 | 一致（确认） |
| 规则集刷新独立 worker | inbound_policy.go:135-145 `bypassRuleSetWorker` 收 `policyWake` | ext/src/interfaces.rs `ebpf-policy-wake` 线程，`refresh_dirty_rule_sets`（tc/monitor.rs） | 一致（确认）；Rust 用 200ms 超时轮询取消，Go 阻塞 select，无可观察差异（推断） |
| 失败通知循环 | :155-158 needsRetry=true、warn、`notifyTCInterfaceUpdate()` | 非 Settled → `ch.notify_update()`（`Wake::Update`） | 一致（确认） |
| 退役登记 | — | MIGRATION.md:405-418 登记 `Wake::Policy`、`LoopHooks::policy_update`、`LoopChannel::notify_policy` 退役与改写测试 | 合规（确认） |

余项（不在 B2 范围，已有归属）：
1. `refreshDirtyRuleSets` 按 scope、只刷 `started && dirty`、先清 dirty、每个失败 scope 各告警「refresh <name>: 」各通知一次（:147-161）；
   Rust 仍是旧 PolicyUpdater 整体 `reconcile(false)`、`pending = dirty || needs_retry`、文案 `compile eBPF dynamic policy:` —
   差异（确认），由 N1b/N1c 用 `BypassRuleSets` 替换后消除（§1、§37 已登记）。
2. `notifyTCInterfaceUpdate` 在 monitor 未激活时不发（interface_events.go:302-312），Rust 无条件置槽 — 差异，无可观察影响（推断，§1 已记）。
3. ext executor.rs:495-501 启动步骤 `WakePolicyUpdateIfDirty`：钉住版全文无 `wakePolicyUpdateIfDirty`（grep 确认），
   属 B3 启动顺序项（port-baseline-diff.md B3 已列删除），不在 N2。
结论：N2 可从「空闲可领」移除，标已完成；不需要新代码。未跑测试（只读核实；Q-I 测试见 §1、§18）。

## 40. B2a 预审：wip/feat/b1b-ext-4@6eba1ae（TcObjectLoader over aya，未正式送审）— 需改（D1）

对照 sing-ebpf 57b271b `internal/core/tc.go`:491-598、`loader.go`:323-513。零 Go（确认，`git ls-tree` 计数 0）；diff 无本机路径
（确认）；清单外改动只有 `sys.rs` 的 `ReturnValueRaw`（A8 split 的 `tc_return`/`tc_return_frag` 要用，属范围内，确认）与
Cargo.lock / 0005 补丁同步。测试未跑（b1b 正在跑，本节只读源码）。

**D1 ARRAY 占位 `tc_listener_sockets` — 需改（确认）。**
- 占位本身可以接受：loader 已登记「未命名的 map 按声明（size 1）留在对象里，因为 aya 重定位对象里所有函数」（loader/src/rewrite.rs 模块注释），
  声明是 SOCKMAP，不能建 SOCKMAP 的内核上必须换类型，ARRAY 不被所选的 direct 程序读取（tc.rs:900 `lookup_udp_socket_direct` 不引用）。
- 但占位漏进了 attempt 的 map 集：`load_maps` 遍历 `plan.maps`（含占位）把 fd 存进 `AyaTcMaps.maps`，于是 `names()` 含它、
  `map_fd("tc_listener_sockets")` 返回 Some。Go 里该键在 `maps` 中**不存在**（tc.go:500-501 删 override → loader.go:333-336 删 spec map →
  `maps` 只含 collection 建出的），下游按「键是否存在」分支：
  - tc.go:861-867 `RegisterUDPListener`：`listenerMap, loaded := b.runtime.maps["tc_listener_sockets"]; if !loaded` → 模式 ByPort +
    `rejectBackend(... "udp_listener_map_unavailable")`。若照搬到 Rust 而键存在，`updateMap` 对 ARRAY 写 u32 会**成功**，模式变成
    InSockmap、无拒绝记录 —— 诊断与行为都偏离（推断，B2c 接线时必现）。
  - tc.go:1396 `LoadPrivateLookup` 的 MapReplacements、runtime_resources.go:94 的资源/元数据清单同样以该键取 map。
  按定案 1，attempt 对外的 map 集必须与 Go 相同。
- 要求：① `AyaTcMaps.maps` 只收 `tc_maps(inputs, attempt…)` 的键（占位只存在于 rewrite 计划，不进 `maps`、不作 program 加载的 replacement，
  由各 `Ebpf` 自己持有并随之关闭）；② 加单测：无 SOCKMAP 的 attempt（`attempt(false,false,false)`，以及 legacy+无 UDP）下
  `names()` 不含、`map_fd` 为 None（纯函数可抽 `attempt_map_names`；另加一条 `#[ignore]` 特权测试真加载 `sockmap=false` attempt，
  因为现有 a5_a6_a8 只覆盖 sockmap=true）；③ 模块注释 D1 改写成「占位只为满足 aya 重定位，不进入 attempt 的 map 集」，注 tc.go:861 依据。

**D2 `closeMaps` 合并 Close 错误 — 可接受（推断）。** loader.go:503-513 把每个 `Map.Close()` 错误 `E.Errors` 合并，tc.go:595 再与加载错误合并。
Map.Close 即 close(2)；Linux 上对有效 fd 的 close 总会释放 fd，fd 由 OwnedFd 独占不可能 EBADF，实际不产生错误，Rust 返回 Ok 无可观察差异。
要求在注释里写明此理由（现只写「closing an fd here reports none」）。

**D3 替换 map 经 bpffs 临时 pin — 可接受，附两条要求。** cilium 用 fd 做 MapReplacements，aya 0.16 只能按 pin 复用；load.rs:96-131
pin 名 `kite_repl_<pid>_<seq>`、所有路径 `Pins` Drop 删除（确认）。新增的可观察面：(a) pin_dir 必须在可写 bpffs 上，否则替换失败
（`LoadError::Replacement` → kernel 错误），Go 无此失败模式；(b) 进程在加载中被 SIGKILL 时残留 pin 会让 map 永久存活。
要求：B2d 接线时 pin_dir 取 `/sys/fs/bpf` 下私有子目录并在启动时清理残留 `kite_repl_*`（可放 B2d，非本提交阻塞项）；
docs/device-check.md 加一条真机核对 Android SELinux 下 bpffs pin 是否允许（推断风险）。

**其它（非阻塞，建议补进行为清单）**
- loader.go:440-458 verifier-log 掩盖 EINVAL 的无日志重试：aya 0.16 `retry_with_verifier_logs`（sys/bpf.rs:1626-1651）首次不带日志、
  日志缓冲上限 `u32::MAX >> 8`，不会超过 pre-5.2 内核的 16 MiB 限制，因此不会出现被掩盖的 EINVAL（推断）。建议清单加 A9 写明此论证。
- 校验顺序：Go 在加载前按 spec 顺序先报 `unknown type` 再报 `missing program section`；Rust A3 缺节在 rewrite 先报，unknown type 在 aya load 之后
  才查。只在畸形对象上两种错误并存时文案不同（推断，影响可忽略），建议注释记一笔。
结论：D1 改完 + 补测试、D2 注释补理由后可正式送审；A1–A8 其余对照一致（确认，按源码）。

## 41. B2a 正式送审：feat/b1b-ext-4@49a2f2c（6eba1ae + 49a2f2c，基于 1b35cc0）— 放行（附两条随 B2b 的注释跟进）

承 §40。`git merge-tree` 与 integrate/ebpf@2ecc63f 无冲突（确认）；零 Go（确认）；`cargo fmt --all --check` 净（确认，本地）。
- **D1 已改为一致（确认）**：`load_maps` 只按 `attempt_map_names`（= `tc_maps` 的键，tc.go:491-508）收 fd，占位 ARRAY 只在 rewrite 计划里、
  随创建它的 `Ebpf` 关闭；`map_fd("tc_listener_sockets")` 为 None、`names()` 不含，tc.go:812、861-867、1396 与 runtime_resources.go 的读者
  看到与 Go 相同的「不存在」。单测 `d1_dropped_listener_map_is_not_a_sockmap`（纯）与 `d1_sockmapless_attempt_has_no_listener_map`
  （特权，attempt legacy=true/sockmap=false 真加载 direct 程序）覆盖。
- **b1b 自报残留（legacy=false、sockmap=false 且 TCP 时 Rust 由校验器 EACCES 拒绝、Go 链接时 `missing map`）在生产路径不可达（确认）**：
  tc.go:365 `selectTCResources(legacyTCP, useStorage, true, …)` 初始 sockmap 恒为 true；selection.go:34-37 置 sockmap=false 时同时置
  legacy=true；legacy 只会 false→true。故不存在 (legacy=false, sockmap=false) 的尝试，诊断 FallbackAttempt 文案不会出现差异。
  跟进（非阻塞）：B2b 首个提交把 aya_load.rs D1 注释里的「Residual (inferred…)」改写为上述不可达论证（引 tc.go:365、selection.go:34-37）。
- **D2 可接受（推断）**：理由同 §40；跟进（非阻塞）：把「close(2) 对 OwnedFd 独占的 map fd 只可能 EBADF/EINTR，Linux 均已释放，Go 合并结果恒 nil」写进模块注释。
- **D3 可接受**：pin 所有路径删除，特权测试断言 pin 目录为空（b1b 自测）；B2d 选 `/sys/fs/bpf` 私有子目录并清残留 `kite_repl_*`，
  device-check 加 SELinux bpffs pin 核对（§40 要求，转 B2d）。
测试：审查本地 @49a2f2c（touch 本 worktree 源码后编，避免共用 target 误用产物）`cargo +stable test -j1 -p core-ebpf-tc`：lib 266 passed / 4 ignored，goref_prepare_tc 1、goref_rtnl 1（无 CK_GOREF_BIN 跳过）；`sudo -E env KITE_EBPF_PRIV=1 <lib 测试程序> aya_load --ignored --test-threads=1`：a5_a6_a8、d1_sockmapless 两条 ok（确认，真 bpf()+bpffs；clsact 挂载类 2 条留 CI）。与 b1b 自报一致。合入需 merge（基于 1b35cc0）。

## 42. N1b：feat/netproxy-b1@51a5956（2f4d3d1 + 51a5956，快进自 35afd99）— 放行（未接线，锁要求转 N1c）

对照 e04d310 inbound_policy.go:147-161、:195-234。
| 项 | 钉住版 | Rust | 结论 |
|---|---|---|---|
| `reconcile(false)` = worker 刷新 | :147-161 只刷 started&&dirty，先清 dirty，失败 needsRetry/warn/notify | `refresh_dirty` 返回是否失败，失败 → `Recoverable` | 一致（确认） |
| `reconcile(true)` = 循环重试 | :195-199 local 先、取 max | `retry_if_needed` | 一致（确认，N1a §37 已审） |
| 循环重试不在轮内唤醒 | :203-234 无 notify | 51a5956 断言 `notified` 不变 | 一致（确认） |
| 计数 | :216 只在重试 +1 | `retry_count` 2 | 一致（确认） |
清单外改动：无（只 bypass_rule_set.rs / _tests.rs，确认）。零 Go、fmt 净（确认）。
测试：审查本地 `cargo +stable test -j1 -p core-ebpf-config` @51a5956 先 touch 本 worktree 源码再编（共用 target 会误用别的 worktree 产物，见队列全体注意）：274 passed / 0 failed（确认；首次未 touch 得 275 系误用他人产物，作废）。
随 N1c 复核（转 netproxy）：① worker 失败时 config `host.notify_tc_interface_update` 与 tc `refresh_dirty_rule_sets` 的 `notify_update` 会各发一次——
单槽合并无可观察差异（推断），但须在 ext 适配器里二选一并加测试；② `host.policy_warn` 必须走 tc 传入的 `warnings`（同一 10 s 限流器，inbound.go:106）；
③ 循环内重试回调（`retry_if_needed` 的 host / policy_backends）不得再 `lock(Interfaces)`（ext interfaces.rs:163 round 内已持）。
本结果亦满足 V5 合入条件（N1a 之后一次完整 config 测试）。

## 43. N2：test/netproxy-n2-b2@c324ab3（基于 integrate@2ecc63f）— 放行

与 §39 独立结论一致。新增 `loop_wakes_are_exactly_the_pinned_select_cases`：穷尽 match，`Wake` 加回变体即编译失败，作为回归护栏合理（确认）；
行号 interface_retry.go:239-247、:264-268、inbound_policy.go:159 核对无误（确认；§39 表中 `:155-158` 应读 `:155-159`）。
port-baseline-diff.md B2 核实段与 §39 余项一致（refreshDirtyRuleSets 按 scope 归 N1c，WakePolicyUpdateIfDirty 归 B3）。
测试：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-runtime-core` 72/0，新测试在列（确认）；fmt 净、零 Go（确认）。

## 44. V6-N1b：test/verify-10-n1b@8e1291c（ed7e36e merge feat/netproxy-b1@51a5956 + 8e1291c，基于 integrate@2ecc63f）— 放行

8e1291c 只改 `config/tests/goref_bypass_rule_set.rs`（+11/-1，确认）：加 `Op::Reconcile{is_retry}`，Rust 侧调 `scopes.reconcile`；Go 驱动
（仓库外 zz_ckdiff_b1_test.go:246-258）`true` → `retryBypassRuleSetIfNeededLocked`，`false` → `refreshDirtyRuleSets` 后以本步 `ckNotifs>0`
判 recoverable；每步比较 res/calls/lines/notify 计数与两 scope 全状态（确认）。行号 inbound_policy.go:157-159 正确（确认）。
无 CK_GOREF_BIN 时跳过、`CK_GOREF_REQUIRED=1` 强制（确认，tests 行 60-66）。零 Go、无本机路径（确认）。
测试：审查本地 touch 后 `CK_GOREF_BIN=<驱动目录> CK_GOREF_REQUIRED=1 cargo +stable test -j1 -p core-ebpf-config --test goref_bypass_rule_set`
跑 2 次 × 512 例 0 差异（确认；CK_GOREF_BIN 是目录，harness 拼 `goref-b1`）。注意：同时设 CK_GOREF_BIN 跑整个 config 会让 lib 内
`policy_update::goref` 两条用 b1 驱动而失败——不是回归，跑差分时须 `--test goref_bypass_rule_set` 限定（确认）。合入须在 feat/netproxy-b1 之后。

## 45. N4/B4：feat/netproxy-b4@86a92fe（基于 integrate@2ecc63f，单提交）— 放行（ext 未本地编译，靠 CI；两处小注释跟进）

决定（netproxy）：按钉住 e04d310 退役 pre_match。对照 action_policy.go:99-116、:118-171、:178-185、:187-210，lifecycle_start.go:564-587；
`grep -n 'preMatch\|PreMatch\|supportsSharedSourceMACPolicy' protocol/ebpf/*.go`（非测试）为空（确认）。
| 项 | 钉住版 | Rust@86a92fe | 结论 |
|---|---|---|---|
| 私有前缀表 | :99-116 13 项 | `EBPF_PRIVATE_DESTINATION_PREFIXES` 13 项同序 | 一致（确认） |
| compileActionPolicy | :118-171 只读 inbound 选项；initial = 两 scope pass CIDR | `compile_action_policy` → `build_candidate_policy(&[],&[],…)`，无动态 CIDR 时等价 | 一致（确认） |
| fakeIPForceInterceptRequired | :187-210 无前缀 false → ICMP reply true → scope 自身选项 | 同序同项，`has_rule_sets` 外传 | 一致（确认） |
| needsLPMPolicy | :564-587 五段，无 preMatch | config `needs_lpm_policy` 与 runtime-core start.rs 同五段 | 一致（确认） |
| 退役登记 | — | MIGRATION.md 新节列 9 条删除用例 + 2 条断言 | 合规（确认） |
清单外改动：无（9 文件均为 pre_match 删除的直接连带，确认）。零 Go（确认）。
测试：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-config -p core-ebpf-runtime-core`：config lib 268 + goref 1（跳过）、runtime-core 71，全绿；
fmt 净（确认）。ext 改动只删 import / 参数 / 4 字段初始化，本地未编（无替身时间），以 CI core-ebpf-ext 作业为准（推断可编）。
跟进（非阻塞）：① ext executor.rs `RtPolicy {` 里残留注释「concord's pre-match is always empty」已无所指，下次改 executor.rs 时删；
② docs/ebpf-config.md 若仍描述预匹配（Q1），随 B3 文档更新改为「钉住版无 pre_match」。
合入提示（integ）：与 b1b 的 ext executor.rs 改动可能文本冲突（netproxy 自报 :21、:110、:160-163、:211）。

## 46. B2b：feat/b1b-ext-5@d5a9aaa（717a5dd + merge ext-4@f2e614a）— 放行

f2e614a（ext-4 上 §41 之后的补充）只改 aya_load.rs D2 注释，补 close(2) 只可能 EBADF/EINTR 的论证（确认，§41 跟进②已办）；
§41 跟进①（D1「Residual」改为不可达论证）尚未改，仍随下一提交（非阻塞）。
717a5dd 对照 57b271b tc.go:460-479、policy_runtime.go:22-51、:77-137、:192-333、map.go:270-340、cilium syscalls.go:172-194、map.go:1434：
| # | 钉住版 | Rust | 结论 |
|---|---|---|---|
| S1 | 17 个目标按 C 名，缺 map = nil（populate 里 nil 即跳过，:82、:95、:120） | `FdPolicyMaps::from_maps`，`None` | 一致（确认） |
| S2/S4 | UID / MAC 值 1（u8）、flags 0、`updateMapBatch` 各自 batch support；MAC 键 8 字节（6+2 保留 0） | `update_map_batch` + 两个静态 `CommandSupport` | 一致（确认） |
| S3 | 端口逐条 `Map.Update(Any)`，首错返回，cilium 包 `update: %w` | 同，`update: <cilium_map_error>` | 一致（确认） |
| S5 | CIDR 键 `{u32 前缀长, 4/16 字节}` 按 `Addr().Is4()`，值 1，NOEXIST/ANY；EEXIST/ENOENT 分类 | `cidr_key` / `prefix_map_error`，capacity = 内核 max_entries | 一致（确认） |
| S6 | 批命令错 `batch update: <wrapMapError>`；判不支持后逐条为裸 errno | `batch_update_error` 按 support 模式 | 一致（确认） |
| S7 | wrapMapError：ENOENT/EEXIST/ENOTSUPP/E2BIG 文案 | `cilium_map_error` | 一致（确认，对 cilium 862b60f 原文） |
偏离（推断，可接受）：① CIDR 逐条写（= updateCIDRMapEntries 逐条回退路径），Go 先试 BATCH——与已放行的 populate P6 同一登记；新建 map
结果相同，只在内核中途报非 EEXIST 错误时错误文案多/少 `batch update:` 前缀（populate 前已按容量建 map，实际触发需 ENOMEM 类，推断罕见）。
② 批命令「成功但计数不符」Go 返回裸 EIO，Rust 与批命令 EIO 同按 `batch update:` 文案——内核成功返回时 count 必等于请求数（推断不可达）。
零 Go、无本机路径、fmt 净（确认）。测试：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-tc`：lib 273 passed / 5 ignored，goref_prepare_tc 1、goref_rtnl 1；
`sudo -E env KITE_EBPF_PRIV=1 <lib 测试程序> aya_load populate_sys --ignored --test-threads=1`：3 条 ok（含 s_kernel_populate_round_trip）（确认）。
合入顺序：B2a（ext-4）之后。

## 47. V7-B2a：test/verify-11-b2a@be9b65c（基于 feat/b1b-ext-4@49a2f2c，单提交）— 放行

新增 `tc/tests/goref_aya_load.rs`（仅此文件，+213，确认）：72 组网格（容量 1/2/1023/1024/1025/4096/32768/65536 × local/shared × tcp/udp），
Rust `AyaTcLoader` + `load_tc_resources` 与仓库外 57b271b 真 `prepareTC`（CKDIFF=aya）各自进内核加载，比对回读的 map 集（C 名、内核名、type、
max_entries、flags）与程序内核名。无 CK_GOREF_BIN / KITE_EBPF_PRIV 时跳过（确认）。零 Go、无本机路径（确认）。
测试：审查本地 touch 后编，`sudo -E env KITE_EBPF_PRIV=1 CK_GOREF_BIN=<驱动目录> CK_GOREF_REQUIRED=1 <goref_aya_load 程序>` 1 passed（72 组，12.4 s）（确认）。
局限（推断）：Rust 侧对象是 `loader/tests/fixtures/tc.o`，其与当前 ebpf-progs 源码是否同步不在本差分内（verify「确认 ebpf-progs 构建」项）；
空策略、无 self-bypass、仅 IPv4，D1 的 sockmap=false 路径由 §41 特权测试覆盖，不在网格内。

## 48. N5 分帧：fix/n5-qj-framing@fd4d5ce（基于 integrate@2ecc63f，单提交）— 放行（附三条跟进）

对照 Go 1.27 syscall/netlink_linux.go:125-146、sagernet/netlink b006b90 nl/nl_linux.go:496-610、:790-813、route_linux.go:1055-1080、
rule_linux.go:200-218。
| 项 | 钉住版 | Rust@fd4d5ce | 结论 |
|---|---|---|---|
| 分帧 | len<16 或对齐长度越过剩余 → 整报 EINVAL；不足 16 字节尾部忽略；下一条从对齐长度起 | `parse_netlink_message` | 一致（确认） |
| Receive 顺序 | 短报文 `Got short response from netlink` → 解析 → `Wrong sender portid %d, expected 0` | `datagram` 同序同文案 | 一致（确认） |
| 每条消息 | Seq 不符报错（非共享 socket）→ 他人 portid 跳过 → DONE/ERROR → resType 过滤（continue，不看 MULTI）→ f → 非 MULTI 结束 | 同序 | 一致（确认） |
| DONE/ERROR | `Data[0:4]`（可读到 cap）errno；0 结束；否则 `Errno(-errno)`；`Flags\|NLM_F_ACK_TLVS != 0` 恒真，只按 `len>16` 跳回显请求、逐个 NLMSGERR_ATTR_MSG 注 `%w: %s`；越界即 panic | `done_or_error`：GoBytes 的 len/cap 语义与 Go 切片一致（`[lo:hi]` 到 cap、`[lo:]` 到 len），panic → dump 失败（Q-J 定案） | 一致（确认）；带错 DONE 原 Rust 当成功，已修 |
| Errno 文案 | syscall_unix.go Errno.Error：表内非空取表，否则 `errno <int(e)>`（负值经 uintptr 回 int 仍为负） | go_errno.rs arm64 表 134 项，`errno -5` 等 | 一致（确认） |
| 路由 / 规则 | 路由 `ExecuteIter(…,0,f)`，f 内首个解析错误即停并为结果；规则 `Execute(RTM_NEWRULE)` 收齐后逐条解析 | `DumpCall::Iter` / `Collect(RTM_NEWRULE)` | 一致（确认） |
17 条 n5_* 单测在列（确认）。零 Go、无本机路径、fmt 净（确认）。
测试：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-probe` 79 passed / 4 ignored + goref_qj 1（无驱动跳过）；`live_default_interface --ignored` 本机 eth0 通过，走了新的
`request_dump_datagrams`（确认）。差分未跑（本地无 goref-qj 驱动；生成器仍只出规整分帧，推断需 verify 扩展异常分帧后补跑）。
跟进（非阻塞，转 netproxy）：
1. **socket 超时缺失（确认差异）**：ExecuteIter 新建 socket 后设 SO_SNDTIMEO / SO_RCVTIMEO = `SocketTimeoutTv` 60 s（nl_linux.go:41、:517-522），
   dump 停滞 60 s 后以 EAGAIN（`resource temporarily unavailable`）失败；`request_dump_datagrams`（及旧 `request_datagrams`/`request_messages`）无超时会一直阻塞。
   内核 NETLINK_ROUTE dump 实际不会停滞（推断不可达），但按定案 1 应补上并加单测。
2. RTM_GETLINK（`dump` / `request_messages`，default_iface.rs:423、:689）仍走旧分帧，不在本提交范围；若 Q-J 范围包括链路查询，需同样换成 `DumpState`（推断，待 netproxy 判定）。
3. NLMSGERR_ATTR_MSG 文本 Go `string(attrData)` 保留原始字节，Rust `from_utf8_lossy` 对非 UTF-8 字节换成 U+FFFD——只影响非 UTF-8 的内核 extack 文本（推断罕见），可改为按字节保留或注释登记。

## 49. 批 9 合入核对：integrate/ebpf 911262f（cc735cc ← 51a5956、049288d ← c324ab3、911262f ← f2e614a）— 确认

三个 merge 的树均等于 `git merge-tree --write-tree <父1> <父2>` 的结果（确认），即合入内容恰为 §42、§43、§41（含 f2e614a 注释）放行的提交，
无合入时附加改动；零 Go（确认）；提交身份 fk-box bot（确认）。CI run 结果由 integ 查。

## 50. V8-compile：test/verify-12-compile@5dcb8aa（基于 integrate@911262f，单提交）— 放行

只新增 `tc/tests/goref_compile.rs`（+313，确认）：proptest 512 例随机 ActionPolicy（80% 经 sanitize 合法、5% 非支持形状、其余走错误路径）对
57b271b `CompileActionPolicy`（CKDIFF=compile）：Go 拒则 Rust 必拒且文案相同；Go 收则 CompiledPolicy 全字段相同；`CK_GOREF_SUDO=1` 时 Go 以 root
跑 `prepareTC`，回读每个 map（内核名、type、max、flags）须等于 Rust `tc_maps(编译计数)`（attempt legacy=false/sockmap=true；若 Go 落到别的 attempt，
map 集不同会直接失败，不会漏判，确认）。无 CK_GOREF_BIN 跳过（确认）。零 Go、无本机路径（确认）。
测试：审查本地 touch 后编，`CK_GOREF_BIN=<驱动目录> CK_GOREF_REQUIRED=1 CK_GOREF_SUDO=1` 512 例 1 passed（20.2 s）（确认）。
此即第七轮未重建的「compile 驱动（非空策略容量差分）」，可从遗留清单划掉。

## 51. N5 RTA_ENCAP：fix/n5-encap@4f4aed0（基于 fix/n5-qj-framing@fd4d5ce，单提交）— 放行

对照 netlink b006b90 route_linux.go:133-148、:203-223、:281-312、:484-524、:1210-1222、:1298-1326，nl/seg6_linux.go:78-123，nl/lwt_linux.go:4-28。
只取结果（成功 / Go 文案错误 / Go panic → 整表失败，Q-J 定案），不保存 encap 字段——default-interface 查询不读 encap（确认）。
| 项 | 钉住版 | Rust | 结论 |
|---|---|---|---|
| 选择 | RTA_ENCAP 与 RTA_ENCAP_TYPE 都非空才按 `Value[0:2]`（可读到 cap）选；下一跳只解 MPLS；其他类型不解 | `decode_encap(…, next_hop)`，替换原 `encap_type` 同一位置 | 一致（确认） |
| MPLS / SEG6 头 | <4 或 len<l → `lack of bytes`；`buf[:l]` 后 `Uint16(buf[2:])`，l<4 panic；类型不符各自文案 | `lwt_encap_header` | 一致（确认） |
| SEG6 体 | `DecodeSEG6Encap`：len<12 panic（`buf[10:12]` 可到 cap，`buf[12:]` 按 len），余数 %16 错误文案 | 同 | 一致（确认） |
| SEG6_LOCAL | ParseRouteAttr 错误；定长值 `Value[0:n]` 到 cap；SRH `DecodeSEG6Srh` len<8 panic，错误存 `err`，后一个覆盖，最后返回 | 同 | 一致（确认） |
| BPF | <4 `lwt bpf decode: lack of bytes`；外层解析错 `…failed parsing attribute. err: invalid argument`；类型不掩码 >4 报错；内层解析错、未知内层属性（len = 值长+4）、PROG_FD <4 panic；类型 4（XMIT_HEADROOM，LWT_BPF_MAX=4、MAX_HEADROOM=256）先解内层后 `progs[4]` 越界 panic | 同序 | 一致（确认） |
零 Go、fmt 净（确认）。测试：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-probe` 85 passed / 4 ignored + goref_qj 1（无驱动跳过）（确认）。
差分未跑（本地无 goref-qj 驱动；推断 verify 以 CK_QJ_ENCAP=1 生成器重跑即可）。合入须在 fix/n5-qj-framing 之后。

## 52. N5 MPLS 路由：fix/n5-mpls-routes@e295149（基于 fix/n5-encap@4f4aed0）— 放行

对照 netlink b006b90 rule_linux.go:200-204、route_linux.go:1045-1053、:1143-1155、nl/mpls_linux.go:22-37，sing-tun 6aa3075 monitor_linux_default.go:15-26。
- 一次 FAMILY_ALL（AF_UNSPEC）dump：规则请求 `NewIfInfomsg(0)` 16 字节、路由 `RtMsg{Family:0}` 12 字节，取代原 AF_INET/AF_INET6 两次 dump；
  内核按族顺序返回（含 AF_MPLS），与 Go 一致（确认读源码；顺序推断按 rtnl_dump_all）。
- AF_MPLS 的 RTA_DST：`DecodeMPLSStack` 长度非 4 的倍数 → nil、读到 BoS 位即停，标签数 ≠1 → `invalid MPLS RTA_DST`；Dst 保持 nil，因而可被选作默认路由（与 Go 相同）（确认）。
- 未做（推断等价）：`prepareRouteReq`（:876-890）把表号放进 rtmsg / RTA_TABLE，非严格检查的 dump 内核忽略——已登记。
零 Go、fmt 净（确认）。

## 53. N5 非 Android 找到即停：fix/n5-linux-route-stop@69541e4（基于 e295149）— 放行

monitor_linux_default.go:15-26 的 f：非 main 表（route_linux.go:1077-1078 先过滤）、有 Dst、非 RTN_UNICAST → 继续；否则取 LinkIndex 或首个非 DEAD 下一跳，
`return linkIndex == 0`。Rust `main_default_stop` = `main_default_link([r]).is_some()`，Iter 在 f 为假处 `Ok(true)` 结束、不再读后续消息（nl_linux.go:598-601），
`decode_dump_until` 单测覆盖「其后畸形消息不被解码」与「他表默认路由不停」（确认）。Android 路径（出货）不变，仍读完整 dump（monitor_android.go 用 RouteListFiltered）。零 Go（确认）。
测试（覆盖 §52、§53）：审查本地 touch 后 `cargo +stable test -j1 -p core-ebpf-probe` @69541e4 89 passed / 4 ignored + goref_qj 1；`live_default_interface --ignored` 通过；fmt 净（确认）。
合入顺序：n5-qj-framing → n5-encap → n5-mpls-routes → n5-linux-route-stop。

## 54. 批 10 预核对（integ 本地 a79b260，尚未 push）— 确认

五个 merge（ca767cf ← 8e1291c、822362d ← 86a92fe、fd4a05b ← d5a9aaa、83d4623 ← be9b65c、ccd238c ← fd4d5ce）的树均等于
`git merge-tree --write-tree` 结果，即恰为 §44、§45、§46、§47、§48 放行内容（确认）。a79b260 只把 ext executor.rs 的
`build_candidate_policy(…)` 调用合成一行（rustfmt，+1/-6，无语义改动，确认），补 §45 的 ext fmt。push 后若 SHA 不变无需复核；
若 integ 重做合并，以 origin 为准重核。§50–§53（V8、N5 encap/mpls/linux-route-stop）尚未进批。

## 55. B2c 预审（只读）：wip/feat/b1b-ext-6 的 4bdf60f（Close 顺序，未送审）— 行为一致，无意见

对照 57b271b runtime/tc_dataplane.go:360-366（`closeTCInterfaceAttachments` 倒序）、:1088-1144、tc_isolated_delivery.go:49-54、tc_routing.go:647-649。
C1 顺序：Disable → 当前 attachments 倒序 → closeRetired（retired attachments 倒序、retired deliveries 正序、留未关的）→ 仍有 attachment 即返回；
否则 routing 在 namespace 内关（routing 为 nil 也照样进 namespace，Go `d.inNamespace(d.routing.Close)` 同）→ delivery → 有剩即返回 → backend Close 成功才置空，
错误全部合并（确认，逐行对照）。C5 IsClosed 六项（确认）。未跑测试（wip，b1b 自测中）；part 1（attach，af00439）与 part 3（start，ae8b198）留待正式送审时审。

## 56. 批 10–11 合入核对：integrate/ebpf 911262f..5d7dab3 — 确认

首父链上的 merge：ca767cf←8e1291c（§44）、822362d←86a92fe（§45）、fd4a05b←d5a9aaa（§46）、83d4623←be9b65c（§47）、ccd238c←fd4d5ce（§48）、
448ab53←4f4aed0（§51）、2a4b887←e295149（§52）、a6297bd←69541e4（§53）、5d7dab3←5dcb8aa（§50）；树均等于 `git merge-tree --write-tree` 结果（确认）。
首父链唯一非 merge 提交 a79b260 = §54 已核的 rustfmt（确认）。N5 四项按 framing→encap→mpls→route-stop 顺序（确认）。零 Go（确认）。CI run 由 integ 查。

## 57. B2c 预审（只读）：wip/feat/b1b-ext-6@ae8b198 part 1（T1–T7，af00439）与 part 3（P1–P6，ae8b198）— 一处须改，其余一致

对照 57b271b runtime/tc_dataplane.go:159-167、:218-366、:430-558、:632-760、:974-1086，tc_routing.go:49-90，tc_isolated_delivery.go:49-85，
tc_netlink.go:42-48、:301-307，netlink b006b90 link_linux.go:1735-1748。

须改（确认，读源码）：
- **P4 漏了 routing 的残留**。`startTCPolicyRouting`（tc_routing.go:64-70）在自身清理没关干净时返回 `(routing, err)`，
  Go 用 `dataPlane.routing, err = …`（:243-247）保留它，交给 `dataPlane.Close` 再关。Rust `StartSteps::start_routing_in_namespace -> Result<R, _>`
  出错时丢掉了这个 routing（锁/规则不再有人关）。建议改成与 `create_delivery` 相同的 `(Option<R>, Result<(), TcError>)`，
  先写入 `plane.parts.routing` 再 `?`，并在 P4 单测加「routing 失败且关不干净 → 平面被交回、routing 在内」。

一致（确认，逐行对照）：
- T1 角色合并、按名排序；T2 仅 shared 且 not-found 跳过，其他 `find TC eBPF interface <name>: <e>`；Go `LinkByName` 不存在时文本为
  `Link not found`（execGetLink ENODEV / 空结果），与 Rust `LINK_NOT_FOUND` 同。
- T3 失败即倒序关已挂项、`openTCAttachments` 只留仍持资源者、错误 `(start | close)`；失败的那次 attach 若仍持资源也被收入列表（:317-320）。
- T4 顺序：再取 index（`changed while attaching`）→ shared+MAC 非以太网 → 锁为空（直接返回、不 Close）；锁为空检查在前两项之后，与 Go 同。
- T5 clsact → local → local ICMP → shared → shared ICMP，原因文本四条与 :499-544 一致；slot 取自锁（`tcLockSlot`）。
- T6 Close：filters 按 shared ICMP、shared、local ICMP、local 解除，仍有 filter 即返回；锁关失败返回 `(filters | lock)` 且不清锁；成功后清 lock/lockOwned/类型。
- T7 退役队列上限 16、丢最旧、已关闭不入队。
- P1 无命名空间也走 cleanup（Disable + backend Close），P2 顺序、P3 只给 routing mark 加原因、P5 交回未关平面、P6 名字在 attach 后、host 在 backend 接受后记录。

已登记偏离（推断，可接受）：clsact 复用 update 路径，失败时先 rollback 再 Close，detach 持续失败时错误出现两次；index 读两次。
新增两条小偏离（推断，建议注释登记即可）：
1. 失败且仍持 filter 的 attachment，Go 的 `attachmentType` 已是 `clsact`（:494），Rust 由 update 路径同样先置 `Clsact`（attach.rs:158），一致；
   但 `attach_tc_interface_with_lock` 先把 role 清成默认再交 update，失败后才恢复——若诊断在两者之间读不到（单线程，无影响）。
2. ICMP 开关：Go 用 backend 单一 `ICMPEchoReplyEnabled()`，开着时程序 FD 缺失会让内核报错；Rust 按 `RolePrograms.local_icmp/shared_icmp`
   是否为 `Some` 逐角色跳过，T5 单测用了「local 有、shared 无」这一 Go 达不到的组合。须保证 `RolePrograms` 由同一开关构造（两者同为 Some 或同为 None）。
未跑测试（wip，b1b 自测）；零 Go 检查待正式送审时做。part 2（Close）见 §55。

## 58. docs/ebpf-config.md 与代码 / 钉住版一致性抽查（integrate/ebpf@5d7dab3，只读）— 三处文档过时，代码无问题

抽查方法：取 §2–§4 全部带反引号的报错文本在 `native/` 的 .rs 中检索，并对照 e04d310 protocol/ebpf/*.go。
- 一致（确认）：§2 `ebpf listener must be named kite-ebpf`、`only one ebpf listener is allowed`、`ebpf listener does not take listen/port`、
  `unknown field <名> in ebpf listener`；§3 的 bypass-mark 三条、bypass-port 端口 0 / invalid range 三条 / 容量文本、uid range 五条、
  `invalid <字段> prefix`、`parse fakeip-icmp: unknown fakeip-icmp:`、`unknown eBPF dns_mode`、MAC 48 位、shared.interface 三条、
  android 两条、`local.fake6` 两条、`eBPF UDP timeout must be at least 5s`；§4 第 10、11、13 步文本均在 config/ext 代码中（确认）。
须改文档（确认，读源码）：
1. **文首基线过时**：仍写 sing-box `8fcc403` / sing-ebpf `c897f17c110c`；钉住版是 e04d310 / 57b271b / sing-tun 6aa3075 / sing 12cf03d /
   netlink b006b90（docs/port-baseline-diff.md:3-6 已记）。docs/integration-ext-plan.md:5 同。建议文首改为钉住版并指向 port-baseline-diff.md。
2. **§8 预匹配**：写「`pre_match.go` 全部函数与上游单测照搬到 core-ebpf」；e04d310 没有 pre_match.go，N4 已整体退役
   （MIGRATION.md:448-460）。§8/Q2 应改为「钉住版无预匹配，规则不进内核」，§9 表格「预匹配对 concord 恒为空前缀」同改。（已在队列 N4f。）
3. **§7 rule-set 更新**：「先订阅再读快照、最多 4 轮合并、指纹变化才升版本、TC → cgroup → packet_rewrite、`eBPF policy left inconsistent on: …`」
   是 8fcc403 的 1121 行 inbound_policy.go。e04d310（370 行）是：回调只 `generation++`、置 dirty、非阻塞唤醒 worker（:179-193）；
   worker 依次刷新 local、shared（:147-161），失败置 needsRetry、限流告警 `refresh <scope>: <e>` 并通知 TC 接口更新；
   后端顺序 local = TC → cgroup，shared = TC → packet_rewrite（:49-69）；不一致报错 `<scope>.bypass_rule_set left inconsistent on: <后端>: <e>`（:320），
   启动时空集告警 `<scope>.bypass_rule_set: no destination IP CIDR rules found in rule-set: <名>`（:248）。
   代码 ruleset.rs:160-180、:661、:773 已按钉住版（scope 名保持上游 snake_case，`rule-set`→`rule-provider`），文档应随 N1c+B3 改写。
小不一致（推断，需定）：§3 写「报错文本字段名写成 kebab-case」，而 rule-set 的运行期告警 / 错误保留上游 `local.bypass_rule_set`（snake_case）。
建议在 §3 注明「运行期 rule-set 告警的 scope 名照上游 snake_case」，或代码改 kebab——按定案 1（照 NetProxy，即上游原文）倾向前者。
另提醒（推断）：§10「不 pin 到 bpffs」与队列 B2d「bpffs pin_dir 选址 / 残留 pin 清理」相冲，57b271b runtime/*.go 未见 pin 用法（grep PinPath/pinDir 无结果）；B2d 动手前应先定。

## 59. EJOIN 审查（feat/netproxy-ejoin@59b3b8c）— 通过；附 B2c-1 预审（wip/feat/b1b-ext-7@8c9d484）

### 59.1 EJOIN：tc/src/error.rs 的 join 展开嵌套多错误 — 通过（确认）
对照 sing 12cf03d common/exceptions/multi.go:23-51、cause.go:3-14：
- `Errors` = FilterNotNil → ExpandAll（递归，仅直接的 `MultiError`）→ UniqBy(Error()) → 0 个 nil / 1 个原样 / 多个 `(a | b)`。
  Rust `join`：flatten None → `expand` 递归展开 `parts` → 按 message 去重保首个 → 同样三分支（确认，逐行）。
- `E.Cause` 产出 causeError（Unwrap 单个），Expand 不打开：Rust `cause()` 改为 `TcError::new(...)`，`parts` 清空（确认），
  单测 `join_keeps_a_caused_multi_error_whole` 断言 `(a | ctx: (b | c))`。
- kind（Rust 独有）：展开前任一成员或被标记的整体为 RebuildRequired 即胜出；control.rs:118-128 `invalidate` 的 joined 本就含 rebuild 成员，
  不受影响（确认）。
- 单测三个均注上游 文件:行号；core-ebpf-tc `cargo +stable test --release -j1` 279 passed / 0 failed / 5 ignored（review 本地复跑，ckbuild 2，确认）；
  rustfmt --check 通过；`git ls-files` 无 .go / go.mod / go.sum；diff 无本机路径；未删 / 未跳过测试（确认）。
- 结构体新增私有 `parts` 字段：native/core-ebpf 内无 `TcError { .. }` 字面构造，`.kind =` 赋值仅 control.rs:127 与新测试（grep，确认），
  其他 crate 编译不受影响；`PartialEq` 现比较 `parts`，tc 全部测试仍通过（确认）。
小意见（不阻塞，推断）：
1. 测试 `join_expands_nested_multi_errors` 的注释「members collapse with the rest to one error is that error as is」与断言 `(a | b)` 不符，
   建议改注释为「重复成员按文本去重」。
2. 单成员分支（1 => pop）忽略 rebuild 标记；被标记的 joined 至少两个不同成员，展开后不会只剩一个，故不可达，可不改。
后续项（推断，netproxy 已记）：runtime-core/src/cleanup.rs:18、config/src/redirect.rs:36 的字符串 join 仍不展开，
嵌套可能出现在 cleanup.rs:108、lifecycle.rs:38/:103；建议另立小项，不并入本批。§57 登记的「detach 持续失败错误报两次」
只有两次文本都是顶层成员时才会被去重，带 cause 前缀的仍会重复（推断，B2c-3 送审时复核）。
结论：**通过，移「待合」**。

### 59.2 B2c-1 预审（tc_reconcile.go 全文 + tc_dataplane_lock_test 移植，wip，随 B2c-3 正式送审）
对照 57b271b runtime/tc_reconcile.go:1-682、tc_topology.go:47-87、tc_netlink.go:221-322、tc_routing.go:127-130、tc_dataplane.go:1088-1144，
逐条核清单 R1–R15（ck31-review-notes/b2c1-reconcile-checklist.md）：
- 一致（确认）：closed 检查与文本（:25-27）；先 closeRetired（:28-30）；plan 先于 MTU（:31 → :35）；MTU 先写 delivery.replyMTU 再进 ns 配 peer，
  出错即返回且不回滚 MTU（:40-45，与 Go 同样下轮不再重配）；host 先于 closeStale，closeStale 失败还原 host 并 join（:55-68）；
  closeStale 只把关干净的移出 current 与 attachments（:645-659）；三分支（复用 / 原地 update 含 reset+restore / 新锁+attach，部分 attach 入 created）
  及错误前缀文本全部一致（:91-152）；staged local 留在 current 到提交阶段关（:157-159）；rollback 遍历当前 d.attachments、created 倒序关、未关干净入退役（:69-90）；
  提交阶段 local 非空才写、shared/host 克隆写入（:161-176）；retainLocalAttachmentStates / tcAttachmentIndexClaimed（:242-280）；
  filtersAttached / clearStaleAttachments 的 clsact 分支与四条错误文本（:338-378、:419-443），clearStaleTCFilter 空引用不查内核（:459-462）；
  tcFilterAttached 的 ENOENT/ENODEV/ESRCH 与匹配条件（tc_netlink.go:221-248）；repairInfrastructure 各分支（:550-597）。
- U1（确认）：8c9d484 给出证明并穷举 729 组单测 `can_stage_does_not_depend_on_which_local_entry_is_first`——Go 取哪个 local 项结果都相同，
  不需要定序决定；review 独立按三种情形（无项在旧 index / 被取项在旧 index / 另一项在旧 index）推导，结论一致。
- U2 提交阶段关闭顺序按名（Go map 随机），已登记（确认）。
须登记或对齐（推断，均为 Go 中不可达路径，不阻塞）：
1. repair 时 routing 为 None：Go `d.routing.ensure()` 对 nil 返回 `TC eBPF policy routing is unavailable`（tc_routing.go:127-130），
   Rust 返回 Ok。Go 中 Close 置 closing=true 且不复位（tc_dataplane.go:1113），故 backend 非空且未 closing 时 routing 不会是 nil。建议对齐文本（成本低）或在文首偏离表登记。
2. create_delivery 返回 (None, Ok)：Rust 保留旧 delivery 并返回 (changed, routingErr)；Go 会把 d.delivery 置 nil 再关旧并返回 true（:588-596）。
   selectTCDeliveryLink 成功必有链路（推断），建议文首登记。
3. update_host_addresses 无 backend 时 Rust 仍记录 host（Go 会 nil 解引用 panic），已有注释，可接受。
4. TestTCInterfaceLockSlotsArePerIndex 归 B2c-3（接口锁），正式送审时须有对应单测。
测试未复跑（wip，正式送审时跑 ckbuild）。

## 60. N5f 审查（feat/n5f-netlink-timeout@6bcc823）— 代码可保留；超时的上游依据说错，须改注释并登记决定后入待合

对照 sagernet/netlink b006b90 nl/nl_linux.go:36-44、:482-610、:633-653、:779-829，link_linux.go:1621-1675、:1723-1756、:2096-2108。
一致（确认，逐行）：
- `execGetLink`：Execute(NETLINK_ROUTE, 0) 不滤类型（:595 `resType != 0 &&`）；ENODEV → `Link not found`；0 条 `Link not found`、
  1 条解析、多条 `More than one link found`（errno 无）。`exec_get_link` 与单测 `n5f_link_by_name_exec_get_link`、`n5f_collect_zero_keeps_every_type` 覆盖。
- LinkByName：EINVAL → 置 lookupByDump 并改走 dump；dump 未找到 `Link <name> not found`（:1621-1633）；LinkByIndex 无回退。LinkList 走 Execute(RTM_NEWLINK)。
- NLMSG_ERROR 的 extack：Go 只有在 `EnableErrorMessageReporting`（默认 false，:43）时才设 ExtAck，Rust 不设，二者得到的都是裸 errno（推断，等价）；
  非 UTF-8 决定（U+FFFD，NUL 保留）已写「决定 + NetProxy + 理由」并有单测 `n5f_extack_non_utf8`（确认）。
- `NlError::errno` 文本改 Go `Errno.Error()`：与 NetProxy 展示的上游文本一致（确认）。
- 测试（review 复跑，ckbuild 1，确认）：maps+probe 7+94 passed、probe `--ignored n5f_` 1 passed（本机内核）、core-ebpf-tc 276 passed；
  rustfmt --check 通过；零 Go；diff 无本机路径；未删测试（唯一删除的 `fn errno` 是改为 `pub(crate)`）。
须改（确认源码事实，运行行为推断）：
1. **Go 的接收超时实际不生效**。getNetlinkSocket 先 `unix.SetNonblock(fd, true)` 再 `os.NewFile`（:633-653），文件进 netpoller；
   `Receive` 用 `rawConn.Read`，`Recvfrom` 返回 EWOULDBLOCK 即交给 poller 等可读，且全程未设 read deadline（:779-800）。
   SO_RCVTIMEO 只对阻塞式 recv 有效，所以 Go 的 ExecuteIter 在内核不回时是**无限等待**，并不会 60 秒后报 EAGAIN；
   `SetReceiveTimeout` 的注释（:825-829）描述的是意图而非这条路径的效果。发送同理：非阻塞 Sendto 满则立即 EAGAIN。
   因此提交说明「a stalled receive fails with EAGAIN … as Go's does」、`receive()` 文档注释、单测 `n5f_receive_times_out_with_eagain`
   引的 :543-546/:790-801 都不成立。
2. 按定案 1 需写明决定。建议（推断）：**保留 60 秒 SO_SNDTIMEO/SO_RCVTIMEO 作为有意偏离**——理由：Rust 侧是同步阻塞 fd，没有 netpoller，
   照搬「无限等待」会让 reconcile / 默认接口监视线程永久卡住；NetProxy 只是原样运行上游，无可参照的超时配置（推断）。
   把单测改名/改注释为偏离测试（例如 `n5f_receive_timeout_is_a_port_decision`），文首或 MIGRATION 偏离表登记一行。
次要（推断，可接受，无需改）：Go 的 LinkByName/LinkByIndex 带 NLM_F_ACK 与 IFLA_EXT_MASK=RTEXT_FILTER_VF，Rust 未带（:419 已注释，回复首条无 NLM_F_MULTI 时
两边都在首条后停止）；Go 先 Bind 再 GetPid，Rust 靠首次 send 隐式绑定后 getsockname，portid 校验等价；qdisc_kinds/route_get/tc.rs 仍走旧 request_messages
（已有 60s 超时），留作 N5 后续。
结论：**代码通过；须完成第 1、2 条（只改注释/提交说明/测试名与偏离登记，不必再审代码），改后可直接移「待合」**。

## 61. V-B2b 审查（test/verify-13-populate@8fdcc6f，tc/tests/goref_populate.rs）— 通过

- 目标集合（确认）：`TARGETS` 17 个 C 名与 sing-ebpf 57b271b internal/core/tc.go:460-476 `policyMapTargets{…}` 逐一相同；
  字段定义见 internal/core/policy_runtime.go:53-72。头注释写的 `tc.go:246-479` 建议补成 `internal/core/tc.go`（小意见）。
- 比较方法（确认，读代码）：Rust 侧用仓库 TC 对象经 `load_tc_resources` + `FdPolicyMaps` + `populate_compiled_policy_maps` 灌入，
  再以 GET_NEXT_KEY/LOOKUP_ELEM 按 OBJ_GET_INFO 的键值长度逐条导出，按键排序与 Go 驱动导出逐字节比；先比两边目标集合，再比每个 map；
  Go 拒绝的策略要求 Rust 同文本拒绝；结束断言 bpffs 无残留 pin、至少一条策略进内核。
- review 独立复跑（确认）：`CK_POPULATE_SEED=7 CK_POPULATE_CASES=48`，用 ck-goref-review 的 goref-prepare-tc.test（仓库外），
  root 下 48 条策略、1135 个条目 0 差异，用时 10.75 s；与 verify 报告的 4 种子×512、约 5.3 万条 0 差异一致方向。
- 规则检查（确认）：单提交只增一个测试文件；无 .go / go.mod / go.sum；diff 无本机路径（bpffs 挂载点取 `std::env::temp_dir()`，运行期生成）；
  rustfmt --check 通过；CI 未设 `CK_GOREF_BIN`，测试在 CI 内直接返回，不影响七作业；作者身份 fk-box bot。
- 小意见（推断，不阻塞）：策略生成器里 `drop_if_selected` 恒为 false、端口协议只有 6/17，若 compile 协议支持该字段，后续可加一档覆盖；
  CI 中 skip 走的是 `return`，在测试名上看是 ok，`CK_GOREF_REQUIRED=1` 已可把缺驱动变成失败，够用。
结论：**通过，移「待合」**。

## 62. B2c-1+B2c-2 预审（wip/feat/b1b-ext-7@a90be93：reconcile、health、policy routing）— 一处须改，其余一致

对照 sing-ebpf 57b271b runtime/tc_routing.go:1-677、tc_health.go:1-127、tc_topology.go:11-35/:89-97、internal/ownership/instance_slot.go:140-165，
sagernet/netlink b006b90 rule.go:50-60、rule_linux.go:205-270。复跑（确认）：core-ebpf-tc `cargo +stable test --release -j1` 345 passed / 5 ignored，
rustfmt --check 通过（review 本地，ckbuild 1）。§59.2 三条已按上游对齐并加单测（a90be93：routing 为 None 报 `TC eBPF policy routing is unavailable`、
create (None, Ok) 置空并关旧、无 backend 报 Closed 不记 host，确认）；§57 的 `start_routing_in_namespace` 已改 `(Option<R>, Result)` 且 P4 有单测（确认）。

health（H1–H7）一致（确认）：H1 四个条件、H2 退役/host、H3 带 local 保留的 desired 与 topologyChanged 四字段、H4 逐个 filtersAttached、
H5 在 ns 内查 routing（nil 为不健康）、H6 私有 lookup 代数 / ns 内 MTU / delivery 自检、H7 local 为空时已无链路的保留 local 跳过。

routing（Q1–Q12）一致（确认）：路由前缀/scope/type/proto（:247-278）、规则 fwmark=mask=mark（:284-293）、槽位首选（:304-310，mark = 1<<29 >> slot）、
分配顺序与三条「no unused …」文本（:324-423）、选 mark 30→0（:462-476）、preferredStateFound（:427-460）、路由匹配含掩码后目的地址与 4in6 拒绝（:490-518）、
rule 归属判定（:577-641，含短字、suppress 全 1、未知属性、mark/mask 比较）、inspect→全部 inspect 完再删 stale（规则先、路由倒序，ENOENT/ESRCH 忽略）、
ensure/healthy、Close（规则倒序→全删完才删路由→最后释放槽位，失败保留并 join）。
**须改（确认，读代码）**：文首写「Decision: the instance mutex is held … also across a failed start's cleanup」，但 `_allocation` 是 `start_steps` 的局部变量，
`start_steps` 返回 Err 时即被 drop（InstanceMutex 内是 UnixDatagram，drop 即释放），随后才在 `start_tc_policy_routing` 里 `routing.close()`。
Go 中 `defer allocation.Close()` 在 `return cleanup(err)` 求值之后才执行，清理期间仍持锁（tc_routing.go:84-88、:65-71）。
建议把 mutex 提到 `start_tc_policy_routing`（或让 `start_steps` 返回它），在 close 之后再 drop，并加一条单测（假 Mutex 记录 drop 时刻，断言 drop 在 rule_del/route_del 之后）。
登记即可（推断，Go 不可达或等价）：
1. `parse_listed_rule` 以 rtmsg 头的 table 作缺省；Go RuleList 缺省 -1 只取 FRA_TABLE（rule_linux.go:219-227）。内核 fib_nl_fill_rule 总发 FRA_TABLE，等价。
2. `parse_listed_rule` 遇畸形属性块返回 None 丢这条规则；Go RuleList 会整体返回 ParseRouteAttr 错误（:213-216）→ 分配报 `inspect TC eBPF policy rules: …`。不可达，建议对齐或登记。
3. mark 位：Go `rule.MarkSet || rule.Mark != 0`，而 RuleList 不置 MarkSet，故 FRA_FWMARK=0 且无 mask 时 Go 计 0 位、Rust 计全位；内核只在 mark≠0 时发 FRA_FWMARK，不可达。
4. rule/route dump 走旧 `request_messages` 分帧（无 Seq/portid 校验）；Go 的 RuleList / listTCPolicyRules / RouteListFiltered 都走 Execute（nl_linux.go:482-610）。
   N5f（09359de，待合）已提供 `default_iface::execute`，B2c-3 送审前建议改用，与 N5f 一致。
结论：**预审：除 mutex 生命周期一处须改外一致**；B2c-3 完成后整体正式送审时复核此条与 TestTCInterfaceLockSlotsArePerIndex。

## 63. N1c+B3（feat/netproxy-n1c-b3@7189600）与 N4f（feat/netproxy-n4f@46babd8）审查 — 均通过

对照 reF1nd/sing-box e04d310 protocol/ebpf/lifecycle_start.go:70-150、inbound_policy.go:36-69/:78-99/:147-161/:200-234。
- 启动顺序（确认）：`StartStage::ORDER` 22 步与 startInbound 逐项一致——CompileActionPolicy 在 CheckKernelCapabilities 前（:82-86），
  StartBypassRuleSets 紧跟 StartTcDataPlane、在 StartSharedRewriteDataPlane 前（:118-129），且无条件执行（stage_applies 默认分支），
  失败文案 `initialize TC eBPF bypass_rule_set`（:122-124）；8fcc403 的四个 PolicyUpdater 阶段删除。
- 重试分类（确认）：e04d310 无 isDeterministicPolicyError；refreshDirtyRuleSets 失败一律 needsRetry（:155），retryRuleSetLocked
  只有 RequiresRebuild 才 Unrecoverable（:203-234）。`record_failure` / `reconcile_policy` 已改为「非 unrecoverable 即重试」，
  单测改名 `every_recoverable_failure_is_retried_and_rebuild_is_unrecoverable` 并改断言（不是删除）。
- §42 三条（确认，读代码+单测名）：① 只保留 worker 的 notify_tc_interface_update（:158），loop 不调 refresh，无 loop 时唤醒丢弃；
  ② worker 与 loop 共用一个 `Arc<WarningLimiter>`；③ loop 重试只取 BypassRuleSets 互斥，后端由 RuleSetHost 自持，不经 Interfaces。
- 测试退役（确认）：MIGRATION.md 新表逐条列出删除的 config/policy_update.rs 12 条、policy_update_goref.rs 3 条、tc/target.rs 1 条，
  以及 ruleset_retry / policy_error_classification / start tests 的改断言，均给出新位置或「钉住版无此行为」的理由。
- 复跑（确认，review 本地 @46babd8）：rustfmt --check 全工作区通过；core-ebpf-tc 279 passed/5 ignored、runtime-core 73 passed（ckbuild 1）；
  **ext crate 首次本地编过**：`cargo +1.100.0 check -j1 -p concord-core-ebpf-ext --lib --tests`（prepare 后的 core-src，私有 target）EXIT=0、0 warning；
  config 254 未复跑（采信 netproxy 报告）。零 Go；diff 无本机路径；与当前 integrate/ebpf（含 EJOIN、N5f）`git merge-tree` 无冲突。
- N4f 文档（确认）：ebpf-config.md 文首基线改 e04d310/57b271b 并指向 port-baseline-diff.md；§7 改写与 inbound_policy.go:49-69、:147-193、:269-337、
  inbound.go:106 一致；§8 标「已退役」，pre_match.rs 已不在树中（git ls-tree 确认），与 MIGRATION.md:448-460 一致；executor.rs 注释改指 needLPMPolicy。
  §58 的 kebab/snake 小不一致与 §10 pin 冲突未动，留待 B2d（已在队列）。
须跟进（推断，不阻塞本批）：RuleSetHost 的 local/shared 后端是静态 Vec（B2d 前为空，规则集刷新暂不落内核）。Go `policyBackends(shared)` 每次刷新按
当前 tcBackend()/cgroup/rewrite 实例和开关现取（inbound_policy.go:49-69），版本状态挂在 inbound（i.localBypassRules.tc 等）。B2d 接线须按需取当前后端，
后端重建后不得沿用旧实例；建议届时加「重建后规则集写入新后端」单测。
结论：**N1c+B3 通过、N4f 通过，均移「待合」；须按 n1c-b3 → n4f 顺序合入**（n4f 基于 7189600）。

## 64. B2c-3 第 1 部分：接口锁（wip/feat/b1b-ext-7@2498d6b）— 通过；整批仍待 §62 mutex 修复与 B2c-3 余下部分

对照 sing-ebpf 57b271b runtime/tc_netlink.go:24-48、:108-173，tc_dataplane_lock_test.go:59-103。
- L1–L4 一致（确认）：槽名 `@sing-ebpf-tc-<index>`（slot 0）/ `…/<n>`；16 槽满 `interface <n> is already managed by 16 sing-ebpf runtimes`，其他错误
  `lock TC eBPF interface <n>: <e>`；取到槽后 reclaim，失败先释放槽再 cause `reclaim stale TC filters on interface <n>`（Go 的 slot.Close 不会失败）；
  reclaim：链路不在即返回，ingress→egress，列举 absent（ENOENT/ENODEV/ESRCH/EINVAL）跳过，只删本槽各角色各代与 slot 0 的 legacy `sb[ioc]`+1–3 位 hex，
  删 absent 也算成功；legacy 判定拒 `+`、长度 4–6，与 Go `strconv.ParseUint(s,16,16)` 一致。
- TestTCInterfaceLockSlotsArePerIndex 对应 `l1_slots_are_per_index`（逐槽 0..15、满后再取失败、另一 index 从 0 起、释放的槽被下一个取到）（确认）。
- 复跑（确认）：core-ebpf-tc 348 passed / 5 ignored，rustfmt --check 通过（ckbuild 2）；零 Go；无本机路径。
未完（确认）：§62 的 routing allocation mutex 生命周期尚未修（2498d6b 未动 routing.rs）；isolated delivery、TcDataPlaneOps 实现未到。
结论：**接口锁部分通过**；ext-7 整支仍按「B2c-3 完成 + §62 修复」后一次正式送审，届时只复核增量。

## 65. §62 mutex 修复：wip/feat/b1b-ext-7@1d83a47（相对 2498d6b 单提交，基于 ae8b198 一支）— 通过

对照 sing-ebpf 57b271b runtime/tc_routing.go:55-120（cleanup 闭包 :65-71，`AcquireInstanceMutex` + `defer allocation.Close()` :84-88）。
- 生命周期（确认，读代码）：`allocation: Option<N::Mutex>` 提到 `start_tc_policy_routing`，`start_steps` 经 `&mut` 填入；`match` 内先 `routing.close()`
  （删规则、路由、释放槽位）再在函数尾 `drop(allocation)`。与 Go 一致：成功路径在返回时释放；失败路径在 cleanup（含 `routing.Close()` 释放槽位）之后释放；
  取锁前失败（找 lo）不持锁；取锁本身失败时 `cleanup(err)` 不持锁——Rust 同（`?` 在赋值前返回，allocation 仍为 None）；close 失败保留 routing 时同样在返回时释放。
- 生产类型（确认）：routing_netlink.rs:180 `type Mutex = InstanceMutex`，drop 即释放，语义由所有权保证。
- 单测（确认）：假 `Mutex` 的 Drop 写日志「mutex released」；q8_start 成功路径断言日志共 7 条、第 7 条为释放（在 4 条 route add、2 条 rule add 之后）；
  rule_add 失败路径断言最后一条为释放且其前有 2 条 route del。**变异检验**（review 本地，确认）：在 `start_steps` 返回后立即 `drop(allocation.take())`
  （即修复前的行为），q8_start 于 routing_tests.rs:388 失败；还原后通过。
- 文档（确认）：routing_netlink.rs 文首新增「Registered deviations (review §62, not yet changed)」登记 §62 的第 2、4 条（畸形属性块、dump 未走 N5f execute），
  标为 B2c-3 续做，与队列 B3 一致。
- 复跑（确认，review 本地 detached worktree @1d83a47，ckbuild 1）：`cargo +stable test --release -j1 -p core-ebpf-tc` lib 348 passed / 5 ignored，
  goref_prepare_tc 1、goref_rtnl 1 通过（CI 无驱动，直接返回）；三个改动文件 rustfmt --check 通过；零 Go；diff 无本机路径；作者 fk-box bot。
结论：**§62 mutex 一条关闭，通过**。ext-7 整支仍待 B2c-3 余下（isolated delivery、TcDataPlaneOps 等）与 §62 第 2、4 条落地后一次正式送审（队列 B4），届时只审增量。

## 66. 批 12 合入核对（integ 本地 8704c72→aeed7f1→af6c57f→18350f0，push 前）— 确认，无冲突解决可审

- 三个合并提交（确认）：aeed7f1 = 8704c72 + test/verify-13-populate@8fdcc6f；af6c57f = aeed7f1 + feat/netproxy-n1c-b3@7189600；
  18350f0 = af6c57f + feat/netproxy-n4f@46babd8。父提交与 §61/§63 放行的 SHA 一致，顺序 n1c-b3 → n4f 符合 §63 要求；作者 fk-box bot，无 Co-authored-by。
- **无冲突解决**（确认）：review 独立以 `git merge-tree --write-tree` 逐步模拟同一顺序，三步均无文本冲突，模拟树 236a447 / 1df0ef0 / 9170a50
  与 integ 三个提交的树逐一相同——合并提交里没有手工改动，故无「冲突解决」内容需审。
- 语义交叉（确认，读 diff）：5d7dab3 以来 EJOIN+N5f 与本批三支只共同改动 `tc/src/error.rs`，区段不相交（EJOIN 改 TcError 结构/`join` 展开，
  n1c-b3 只改 `policy_error` 注释与分类）；EJOIN 给 TcError 加了私有 `parts` 字段，合并树中除 error.rs 自身外无 `TcError { … }` 字面量构造，不会编不过。
- 零 Go（确认）：18350f0 `git ls-tree` 无 .go / go.mod / go.sum。
- 测试（确认，采信 integ 日志 /tmp/integ-pretest.log，ck31-integ@18350f0）：release.yml core-ebpf 作业同款非特权十步全部 rc=0（fmt、ebpf main.rs fmt、
  config、tc 282 passed / 5 ignored（含新 goref_populate，CI 无驱动直接返回）、runtime-core 73、workspace、udp-nat、maps+probe、selfbypass、abi+asm+loader）。
- 未覆盖（推断）：ext crate（core-ebpf-ext 作业）与 privileged-tc 不在 pretest 内；§63 只在 46babd8 单独上 check 过 ext，与 EJOIN/N5f 合后的 ext 编译待 PR run 的 core-ebpf-ext 作业确认。
结论：**批 12 可 push**；最终以 PR #36 run 七作业结论为准（队列 I3）。

## 67. netproxy N1+N3：feat/netproxy-r10@f2c8340（7f91182、5b717c4、f2c8340，基于 8704c72）— 通过，附一条登记

对照 sagernet/sing 12cf03d common/exceptions/multi.go:11-51、error.go:21-34、cause.go:3-27；sing-box e04d310 protocol/ebpf/lifecycle_close.go:32-84、
lifecycle_start.go:589-594、lifecycle_retry.go:30。
- runtime-core `cleanup::join_errors`（确认，读代码）：新 `SingError{text, parts}`，单个错误 parts=[text]，join 结果 parts=去重后的成员；join 时逐个展开 parts
  再按文本去重保序，0→None、1→该错误本身、≥2→`(a | b)` 且 parts 保留成员——与 `E.Errors` = FilterNotNil→ExpandAll（递归）→UniqBy→switch 一致；
  因成员本身已是叶子，递归展开等价。`cause()` 产出普通文本（再经 `SingError::new` 成单个错误），与 `causeError.Unwrap() error`（单个，不被 Expand）一致。
- 调用点（确认）：Resources::close 每项 `name: err` 为 cause 保持整体，最终一次 join；close_resources 对 resources 与 self_bypass 一次 join（:84 单个 E.Errors）；
  retry 一次 join 后再 cause（lifecycle_retry.go:30）；combine_start_error 展开 start 错误、cleanup 错误在 cause 下保持整体（:589-594）。单测 E6/E7 与
  named_resource_error_stays_whole 覆盖三种形态。
- config `redirect::join_errors`（推断，未在 up/ 定位 redirect_route.go:66-73 原文，JuiceFS 上 grep 超时）：改 `pub(crate)`，文档说明输入只有 E.New/E.Cause 单错误、无需展开；
  新单测断言同文本冲突去重为单错误、两条为 `(…)`。依据成立的前提是调用方不传 joined 错误，crate 内可见性已收紧，可接受。
- N3（确认）：tc error.rs 测试只改注释与变量名，断言未变（`(a | b)` 与 `join(a,a)==a`），与 multi.go:30-34 一致。
- **登记（推断，不阻塞）**：Go 的 `Expand` 按接口 `MultiError{Unwrap() []error}` 判定，标准库 `errors.Join` 与 `E.Cause1` 的结果也会被展开；
  `SingError::new` 文档称「来自 sing exceptions 之外的文本」一律单错误，对 errors.Join 不成立。钉住版关闭路径里有 errors.Join（如 sing-ebpf runtime/deadline_pool.go:426、
  internal/core/self_bypass.go:1408），若其错误经 Rust 端以文本传入上述 join，会与 Go 的展开/去重不同（且 Go 的 errors.Join 文本以 "\n" 分隔）。
  建议改文档或在对应资源移植时用 joined `SingError` 承载；列入 netproxy 后续。
- 复跑（确认，review 本地 detached @f2c8340，ckbuild 1）：fmt --all --check 0；runtime-core 82 passed；config 270 passed（另 goref_bypass_rule_set 1，CI 无驱动返回）；
  tc `--lib error` 30 passed。零 Go；diff 无本机路径；作者 fk-box bot。ext 的两处改动（interfaces.rs `.map(String::from)`、listener.rs 类型改 SingError）
  未本地编译（推断类型正确），以合入后 PR run 的 core-ebpf-ext 作业为准。与 integrate/ebpf@18350f0 `git merge-tree` 无冲突（树 17d2544）。
结论：**N1、N3 通过，移「待合」**；登记一条 errors.Join 展开差异（推断）。

## 68. netproxy N2+N4：feat/netproxy-r10-n2n4@b8b98d3（7b59654、1c08d47、b8b98d3，基于 18350f0）— 通过

对照 reF1nd/sing-box e04d310 protocol/ebpf/action_policy.go:118-210、inbound_policy.go:73/:75、lifecycle_start.go:123。
- N2（确认，读代码）：`compile_action_policy` 与 compileActionPolicy 逐段一致——local/shared 默认 intercept；IncludeUIDConfigured 置 pass 并加 intercept UID、
  ExcludeUID 加 pass；fakeIPPrefixesForScope(false) → appendDestinationPolicy；sharedSourceDefault、include/exclude 源 CIDR 与 MAC；fakeIPPrefixesForScope(true)
  → appendDestinationPolicy；两 scope 初始目的取 destinationPassDecisions（:168-169）后 CompileActionPolicy（:170）。动态 CIDR 参数、combine、
  `ScopePolicyFingerprint`/`build_scope_policy_fingerprint` 删除——e04d310 无此物（MIGRATION 称 protocol/ebpf 全目录无 fingerprint，未复核全目录，推断）；
  `fake_ip_*_for` 变体并回 :173-210 的单参形态，rule-set 存在取 `*_has_rule_sets`。树内已无旧名残留（git grep 确认，MIGRATION 除外）。
  被删/改的单测在 MIGRATION.md 新表逐条登记去向（fingerprint 测试改为断言 `fake_ip_prefixes_for_scope`，确认读 diff）。
- N4（确认）：定案把规则集 scope 名写 `local.bypass-rule-set` / `shared.bypass-rule-set`，`initialize TC eBPF bypass-rule-set`——与 docs/ebpf-config.md §3
  既有约定「报错文本与上游逐字相同，只把字段名换成 kebab-case」一致，且 kite listener 实际键为 `bypass-rule-set`（concordd gen.rs:1050 写出，确认）；
  settings.ini 的 `[local.bypass_rule_set: …]` 是 concordd 设置标签，不是 listener 字段，不冲突。诊断与 RetryComponent 名保持上游，文档已写明。
  V6 差分 b8b98d3 上 ×5 轮过、去掉映射的负对照失败（采信 verify/netproxy 队列记录，未复跑）。
- 复跑（确认，review 本地 detached @b8b98d3，ckbuild 1）：fmt --all --check 0；config 253 passed（+goref_bypass_rule_set 1）；runtime-core 73；
  tc `--lib bypass_host` 4。零 Go；diff 无本机路径；无 Co-authored-by。ext 只改类型名与一处注释（executor.rs），未本地编译（推断），以 core-ebpf-ext 作业为准。
- 合入（确认）：与 feat/netproxy-r10@f2c8340 `git merge-tree` 无冲突（树 8003f20）；二者均基于/可并入 18350f0，建议 integ 一批合 r10 → r10-n2n4。
结论：**N2、N4 通过，移「待合」**。

## 69. netproxy N5：feat/netproxy-r10-n5@db4f776（f2c8340 之上单提交）— 通过，§67 登记项关闭

对照 sagernet/sing 12cf03d common/exceptions/error.go:21-23（MultiError 接口）、:36-41（Cause1）、cause.go:16-27（causeError1）、multi.go:39-51；Go 标准库 errors/join.go。
- `SingError::go_join`（确认，读代码）：丢 nil、全 nil 为 None；文本为成员文本以 "\n" 连接、不去重（joinError.Error）；parts 为各成员已展开 parts 的拼接，
  与 `Expand(joinError)` = ExpandAll(Unwrap()) 递归展开一致（单成员的 Join 也按 MultiError 展开，结果同）。
- `SingError::cause1`（确认）：文本 `err: cause`（causeError1.Error），parts = err.parts ++ cause.parts，与 Unwrap() []error{err, cause} 被展开一致；
  `cause()` 包 Join 仍为单错误（E14，causeError.Unwrap 返回单个）。`new` 的文档已改为只适用于无 `Unwrap() []error` 的错误，§67 的文档问题修正。
- Go 参照（确认，review 独立复跑）：ck-goref-np/sing-errors（PINS：up/sing 12cf03d）`go run . | diff - expected.txt` 无差异，E10–E15 期望与新单测
  `join_errors_expands_a_go_errors_join`、`join_errors_expands_cause1`、`join_errors_keeps_a_caused_go_join_whole` 的断言逐字一致。
- 复跑（确认，review 本地 detached @db4f776，ckbuild 1）：fmt --all --check 0；runtime-core 85 passed。只改 runtime-core 两个文件；零 Go；无本机路径。
- 说明（推断）：本提交只提供载体；现有关闭路径尚无调用 go_join/cause1 的移植点（对应 Go errors.Join 的资源如 deadline_pool、self_bypass 删除在别处移植时须使用），
  不影响现有行为。
结论：**N5 通过，移「待合」；须在 feat/netproxy-r10@f2c8340 之后合**（基于其上）。

## 70. B4 ext-7 增量（wip/feat/b1b-ext-7@3a40e14）第 1 部分：§62.2 / §62.4 两修复 — 通过；isolated delivery / hooks（1d83a47..95ed522）未审完

对照 sagernet/netlink b006b90 rule_linux.go:205-216、nl/nl_linux.go:482-610。
- a9a5a8a §62.2（确认，读代码）：`parse_listed_rule` 改为 `Result<Option<_>, NlError>`，属性块 `parse_route_attrs` 失败即 `?` 返回错误；
  新 `listed_rules` 遇第一个失败即整个列表失败，与 RuleListFiltered 中 `ParseRouteAttr` 出错 `return nil, err`（:213-216）一致；
  头部不足或值短于 4 字节仍为跳过（Go 此处不检查直接读，不可达，文档已注明）。单测 NL5（routing_netlink.rs:355-363）断言好/坏/好三条时整体 EINVAL。
- 3a40e14 §62.4（确认）：规则/路由的增删请求与 dump 改走 N5f `default_iface::execute`（Go `req.Execute(NETLINK_ROUTE, resType)`：套接字超时、分帧、
  Seq/portid 校验、NLMSG_ERROR），dump 以 resType 过滤只收应答类型，请求 resType=0；文首登记的偏差删除、改记 NL6。
  **特权复跑（确认）**：review 本地以 sudo 运行 `--ignored dumps_through_execute`，真内核规则 dump 含 local 表规则、local 表路由非空，通过。
- 65c649f（确认）：merge integrate/ebpf@18350f0 入分支，自动合并；未审内容。
- 复跑（确认，review 本地 detached @3a40e14，ckbuild 1）：fmt --all --check 0；core-ebpf-tc lib 389 passed / 6 ignored，集成测试 5 个各 1 passed（CI 无驱动返回）。
- **未审（如实）**：① `git diff 1d83a47 95ed522` 的 delivery.rs D1–D22（约 1100 行 + 1185 行测试）与 delivery_hooks.rs K1–K10（534 + 583 行），
  以及定案「TCX 不做→记 tcx_hook_unavailable 走 clsact」、netkit 请求字节金样（仓库外 ck-goref-np/netkit-req）、probe 与 delivery 两处
  `is_tc_delivery_interface` 重复。仅抽查 D8 `select_tc_delivery_link` 与 tc_isolated_delivery.go:60-86 一致（三错误 join 顺序与去重等价，确认）。
  另抽查 D18 `TcDeliveryLink::close`（delivery.rs:1047 起）与 closeIsolated（iso:510-542）逐步一致：hooks→return filter→（持有时）ns 内 delivery filter→
  UDP lookup link→同名链路仅在 index 未知或未变时删除、ENODEV 忽略、非 not-found 查询错误返回、任一错误中止且保留 pair，最后清 redirect/delivery（确认，读代码）。
- 另核（确认）：D7 netkit 请求金样——review 独立 `go run` 仓库外 ck-goref-np/netkit-req（b006b90 编码器），两组十六进制与 delivery_tests.rs:546-551 断言逐字相同。
- **须跟进（推断，非本增量引入）**：`KernelError::errno`（tc/src/error.rs:182，integrate 已有）用 Rust `io::Error` 文本（如 `Operation not supported (os error 95)`），
  Go 为 `unix.Errno.Error()`（`operation not supported`）；delivery 单测已把前者写进期望（`create netkit L2 pair: Operation not supported (os error 95)`）。
  生产路径 sys.rs:38/42 也在用。B2 落生产 DeliveryKernel/HookKernel 时应改用 probe `go_errno::go_errno_text` 并改单测期望，或登记偏差。
结论：**§62.2、§62.4 两条关闭，通过**；ext-7 整支**暂不放行**，待下一轮审完 ①（delivery/hooks）后再定。

## 71. B4 ext-7 第 2 部分：isolated delivery（9f7416d，tc/src/delivery.rs D1–D22，读 95ed522 树）— 逐条一致，一处小偏差登记，不阻塞

对照 reF1nd/sing-ebpf 57b271b runtime/tc_delivery.go（del）、tc_delivery_host.go（host）、tc_isolated_delivery.go（iso）、tc_netkit_linux.go；
Go 1.x syscall/syscall_unix.go:120-132（Errno.Is）。全部为读代码逐行对照（review 本轮未重编译，沿用 §70 在 3a40e14 上 tc lib 389 passed 的复跑）。
- D1 新 MAC（确认）：`address[0] & !0x01 | 0x02` 与 del:33 `&^0x01 | 0x02` 同（Rust `&` 优先于 `|`）。D2（确认）：恰 6 字节才有效（del:37-45）。
- D3 名字（确认）：每轮 sequence 取一次、两侧都查；两者 not-found 即返回；否则先报 redirect 侧、再报 delivery 侧的非 not-found 错误
  （Rust 或模式 `(Err(e), _) | (_, Err(e))` 按先匹配左支，与 del:67-75 顺序同）；1024 次后 `unable to allocate …`；>15 字节报错（del:62-64）。
- D4（确认）：`sbt`+恰 8 位小写十六进制（host:153-163）。
- D5（确认）：ENOENT/EACCES/EPERM/EROFS 视为可选不可用；`os.ErrInvalid` 不对应任何 errno——Errno.Is 只把 ErrPermission→EACCES/EPERM、
  ErrNotExist→ENOENT 映射（syscall_unix.go:120-132），故 Rust 不收 EINVAL 与 Go 等价。D6（确认）：读、trim 比较、不同才写（del:96-108）。
- D7（确认，§70 金样）：序列化 `Attr` 与 nl.RtAttr 一致（叶子 len 为未补齐长度、嵌套为含子项全长）；headroom 非 0 才加 attr 8；peer 带 NLA_F_NESTED 与零
  ifinfomsg；flags REQUEST|CREATE|EXCL|ACK；错误前缀 `create netkit L2 pair: `。生产发送须走 resType=0 的 execute（B2，未落地）。
- D8（§70 已确认）。
- D9–D12 候选创建（确认）：顺序与 iso:90-211 逐步对应——名字→（veth）两枚 MAC 及两种 cause 文案→udev begin→加 pair（关闭的 namespace 返回
  `file already closed` = os.ErrClosed 文本，udev close；失败 cause `create isolated TC <kind> pair`）→此后返回 owner（Rust 返回 `(Some(owner), Err)`）；
  udev wait→查 host（`find TC eBPF redirect link`；not-found 文本 `Link not found` 同 netlink LinkNotFoundError）→netkit 类型检查→
  `TC eBPF program is unavailable`→dormant（忽略错误）→up→ns 内查 peer（类型检查、不加 cause）→configure(repair)→UDP lookup 四分支与 Selection
  Reject/Verify（attach 失败不报错）→ns 错误统一 cause `configure TC namespace`→shared redirect→hooks→peer MAC→SetDeliveryTarget(host index, mac,
  peer_redirect, private_lookup_attached)→记 MAC。Rust 多出的「private_udp_lookup 时 mode=private_sk_lookup」对应 hooks 侧 attachIsolatedHooks（§72 核）。
  host 未查到前 redirect 记为 index 0 的请求设备，配合 D18「index 未知时按名删」（确认）。
- D13 configureIsolatedPeer（确认）：lo 与 peer 未 up 则不健康并（repair）up；六项 sysctl 与可选 tw_buckets（读失败/写失败两处都按可选跳过）；
  每族地址比较只看 IP+前缀长（netlink Addr.Equal 不比 flags）、邻居比 IP/PERMANENT/MAC、路由比 index/Gw/默认目的/unicast/MTU，缺则（repair）
  AddrAdd/NeighSet/RouteReplace。**推断**：`DeliveryRoute` 无 protocol/scope 字段，Go wantRoute 为 RTPROT_STATIC、SCOPE_UNIVERSE、RTNH_F_ONLINK，
  生产 route_replace（B2）须按此编码——B2 送审时核。IPv4 网关比较依赖生产 route/neigh 解析不出 v4-mapped 地址（推断，B2 核）。
- D14（确认）：pair 不全、任一侧 not-found 或 index 变化→不活；查询/ns 错误返回；活则刷新两侧（iso:353-380）。
- D15 healthyIsolated（确认）：live→host up→host clean→MAC 不变→clsact 查 return filter / 否则 native hooks→ns 内 configure(false) 与（clsact）
  delivery filter→持有 UDP lookup link 时 Info 失败返回错误（iso:382-422）；Go 出错时 live 恒 false，Rust 以 Err 表达，等价。
- D16 repairIsolated（确认，有一处偏差）：UDP lookup Info 失败、私有 lookup 代数不同、native hooks 不健康→替换；cleanHostLink 与 pair 修复的错误
  以未 join 的列表合并，对应 `E.Errors(cleanErr, err)` 的展开（cleanErr 本身是 E.Errors）。
  **偏差（确认，影响推断为无）**：inspect 出错时 Go 返回 `(false, !live=true, err)`（iso:425-428），Rust 返回 `(false, false, Err)`。
  唯一调用者 tc_reconcile.go:571-574 先判 err 再看 replace，Rust dataplane_reconcile 同构（§62 已审），故不可观测。建议改为 `(false, true, Err(e))`
  并在 d16 单测加一例以与 Go 逐值一致（b1b，非阻塞）。
- D17 repairIsolatedPair（确认）：MAC 无效→替换；MAC 变→SetDeliveryTarget，失败 cause `update TC eBPF delivery address`；host 不 up→up；
  非 clsact 只在 ns 内 configure(true)（出错也算 changed，同 Go `!healthy`）；clsact 先修 return filter（出错返回已累计 changed）再 ns 内 configure
  与 delivery filter。ensureTCClsact/attachTCFilter 及 delivery 程序 fd 按是否持有 UDP lookup 选择，下沉到 hooks（§72 核）。
- D18（§70 已确认）。D19（确认）：IsClosed = hooks 侧 8 项全空 且 redirect/delivery 皆无（del:110-112，hooks 侧见 delivery_hooks.rs:520-529）。
- D20/D21（确认）：running 即不 clean / 先 dormant（cause `keep TC eBPF redirect link dormant`）；每族先地址后路由，列举失败 cause 后 continue
  （路由列举失败同样跳过本族剩余，Go `continue` 在循环末尾，等价）；EADDRNOTAVAIL/ENOENT/ESRCH 忽略；默认路由补零长目的再删（host:115-126）。
- D22（确认）：空名跳过、not-found 跳过、错误返回、MTU>0 取小、仍为 65535 则 1500（iso:26-47）。
结论：**delivery.rs D1–D22 通过**（D16 偏差登记 b1b，非阻塞；D13 两条推断留 B2 生产 kernel 送审核）。hooks K1–K10 见 §72。

## 72. B4 ext-7 第 3 部分：delivery hooks（95ed522，tc/src/delivery_hooks.rs K1–K10）— 通过；ext-7 R5 范围整体放行

对照 sing-ebpf 57b271b runtime/tc_delivery_hooks.go（hk，全文 1-257）、tc_redirect_peer_probe.go:21-60（pp）、tc_netlink.go:301-307（tcLinkNotFound）。
读代码逐行对照（确认）；单测沿用 §70 在 3a40e14 上的复跑（tc lib 389 passed / 6 ignored，含 delivery_hooks_tests）。
- K1/K2 netkit（确认）：requested 先 `tcx` 再改 `netkit`；实验 (peer, headroom) 默认 (false,false)；peer 时先 probe，peer 取「selected==bpf_redirect_peer」；
  首次原生 attach 失败且 peer||reserved：close hooks（失败返回 join(err, closeErr)），peer 时 Reject `bpf_redirect_peer/attach/netkit_peer_attach_failed`
  + Verify `bpf_redirect/fallback`，再以 (false,false) 重试；成功 Verify `netkit/attach`；仍失败 Reject `netkit/setup/netkit_hook_unavailable`、close hooks
  （失败返回 join）后落到 TCX（hk:27-60）。
- K3 TCX（确认代码 = hk:61-79）：无 return 程序→`TC eBPF program is unavailable`；host ingress 挂 return、ns 内 peer ingress 挂 delivery（持有 UDP lookup
  link 时取 sk_lookup 变体）；成功 Verify `tcx/attach`，失败 Reject `tcx/attach/tcx_hook_unavailable` 并 close hooks。
  **定案「TCX 不做」（推断可接受）**：与总定案「TCX 不做」及 dataplane_attach 同口径；生产 attach_tcx 恒失败时行为等同 Go 在无 TCX 内核上的路径
  （记 tcx_hook_unavailable 后走 clsact），可观测差异仅在于选择记录里的 err 文本。附带后果：netkit 的 peer 实验（默认关）在本移植里必然回退原生。
- K4 clsact（确认，hk:80-100）：ensure clsact→return filter `sb_tc_return`/0x5349（TC_RETURN_FILTER_HANDLE）→ns 内 ensure clsact + `sb_tc_deliver`/0x5346，
  程序按是否持有 UDP lookup 选 sk_lookup 变体；错误原样返回；成功 Verify `clsact/attach`。
- K5 attachNativeDelivery（确认，hk:103-161）：PrivateLookupReady 否→`native netkit requires registered SOCKMAP listeners`；记 generation；
  LoadPrivateLookup(peer index, gen)；ns 内 AttachNetNs，nil→`missing private lookup link`；LoadNetkitDeliveryPrograms 后先存 programs（attach 失败也由
  close 回收，同 Go）；peer：ns 内 TCX 挂 programs[0]，否则 netkit primary；return 为 netkit peer（ifindex 用 host，同 Go）；关闭 UDP lookup link（失败返回）；
  记 reserved；UDP 启用时置 `udp_private_lookup`，由 delivery.rs 在 hooks 成功后改写为 mode `private_sk_lookup`、无 selection/fallback——
  Go 在 attachIsolatedHooks 内改写，二者之间（hk 返回到 iso:199 之间）无其他读取，等价（确认）。programs 少于 2 个两边都会越界 panic（同 Go）。
- K6 closeDeliveryHooks（确认，hk:163-186）：delivery→return hook→private lookup link（首错中止、其余保留）；Collection.Close 无返回值，Rust 忽略错误并取走；
  netkit programs 逐个关、首错中止保留其余。
- K7 deliveryHookAttached（确认）：None / fd<0→false；Info 错误为 EBADF/EBADFD/ENODEV/ENOENT（tcLinkNotFound 即 ENODEV/ENOENT/LinkNotFoundError）→false，
  其余返回；非 TCX/netkit→false；比较 ifindex 与挂载点。os.ErrClosed 无 errno，由 fd<0 覆盖（推断，依赖生产 HookResource::fd 关闭后为负）。
- K8 isolatedHooksHealthy（确认，hk:212-257）：netkit：private lookup 与其 link 皆在、link Info 错误返回；peer redirect 时查 peer 的 TCX ingress（不进 ns，同 Go），
  否则 host 的 netkit primary；return hook 查 peer index 的 NetkitPeer；TCX：host return hook 后在 ns 内查 delivery hook。
- K9 selectSharedRedirect（确认，pp:21-36）：两侧皆 veth 才 probe；否则 backend 有 requested 时取 ordinaryRedirect(`delivery_link`)，字段逐一同。
- K10 probeSharedRedirect（确认，pp:38-60）：requested 空不动；ready 则 probe，再无条件释放 return hook 与 return filter（两者都执行后 join，
  失败 cause `detach TC peer probe`），成功 Verify `bpf_redirect_peer/runtime_probe`，失败 Reject `redirect_peer_delivery_failed`；否则/之后 Verify
  `bpf_redirect/fallback`。probePeer 本体在 HookKernel::probe_peer（B2 生产实现，未审）。
- 其余接口（确认）：attach_udp_lookup 的 nil link 视为成功（Go 同样置 mode sk_lookup）；private_generation 仅在持有 private lookup 时 Some（对应
  `privateLookup != nil &&`）；repair 用的 attach_return/delivery_filter 内含 ensure clsact + attachTCFilter，delivery 程序按 UDP lookup 选择（iso:486-506）。
- 重复函数（确认，不阻塞）：probe default_iface.rs:177 与 delivery.rs:339 的 `is_tc_delivery_interface` 实现相同，tc 已依赖 probe（interfaces.rs:27 用 probe 版）；
  建议 delivery.rs 改为 `pub use core_ebpf_probe::default_iface::is_tc_delivery_interface` 并保留 D4 单测（b1b，非阻塞）。
- 65c649f 自动合并处 tc/src/lib.rs（确认）：95ed522→3a40e14 只有 integrate 带来的 `bypass_host` 加入、`target` 移除；delivery/delivery_hooks 模块声明未动。
- **留 B2 核（推断）**：生产 HookKernel/HookBackend 的 fd 语义（关闭后为负、filter 资源 close 即 detach、program_fd 与 Go 的 *ProgramFD/ *Program 一一对应）、
  probe_peer、KernelError errno 文本（§70 登记 B6）。
结论：**delivery_hooks.rs K1–K10 通过**。连同 §70（§62.2/§62.4）、§71（D1–D22），**R5 范围（1d83a47..3a40e14）整体通过，ext-7 至 3a40e14 可放行**；
非阻塞跟进三条交 b1b：D16 出错时 replace 应为 true（§71）、is_tc_delivery_interface 去重、B6 errno 文本。a16c32b 及以后（B2）另行送审。

## 73. B6 errno 文本：fix/errno-go-text@742ab3d（3ab2143 之上单提交）— 提交本身通过；与 ext-7 同时在 integrate 时须同批改 delivery 单测期望

对照 Go go1.27.5（review 仓库外工具链，`go version` = go1.27.5）src/syscall/syscall_unix.go:110-118（`Errno.Error`）、
src/syscall/zerrors_linux_arm64.go:1633-1765（`var errors` 表）；sing-ebpf 57b271b internal/core/bpf_runtime.go:37-48（eBPFOperationError）；
sagernet/netlink b006b90 nl/nl_linux.go:568（`syscall.Errno(-errno)`）。
- 表（确认，脚本逐项比对）：probe/src/go_errno.rs（fd4d5ce 引入，本提交未改）`GO_ERRNO_TEXT` 134 项与 zerrors 表 1634-1764 行的 131 个条目逐字一致，
  缺位 0/41/58 为空串，0 差异。`go_errno_text`：0 ≤ e < len 且非空取表，否则 `errno <e>`，同 :111-117（负数两边都打印为 `errno -N`）。
  x/sys/unix 的 `Errno` 是 `syscall.Errno` 的别名（cmd/vendor/golang.org/x/sys/unix/aliases.go:12），cilium/ebpf 与 netlink 报出的文本都走这张表；
  x/sys 自带的 zerrors errorList 只供 ErrnoName，不影响文本（确认）。表注释所称「NetProxy 用的 Go 版本间不变」：sing-ebpf/sing-box go.mod 为 go 1.26.11，
  本地仅有 1.27.5，未逐版比对（推断）。
- 调用面（确认，git grep）：`KernelError::errno` 唯一生产调用 tc/src/sys.rs:38/42（bypass_marks / control map update），经 error.rs `ebpf_operation_error`
  得到 `<类别>: <operation>: operation not supported`，与 bpf_runtime.go:42-48 `E.Cause(errno, prefix, operation)` 文本一致（新单测断言 EOPNOTSUPP/EBUSY 两例）。
  `assignment_store::errno_text` 调用者 assignment_store Display、flow_sweep:270、populate_sys:78-130、prepare:283/296、rtnl_monitor:315/369/483、
  tc_return:106/108 一并改为 Go 文本；glibc 下与旧文本（小写首字母、去 os error 后缀）对已断言的 errno 相同，故原有单测不变；musl 下 ENOMEM/EBUSY 等
  文本将改变（推断，设备端未实测）。tc 已依赖 core-ebpf-probe（tc/Cargo.toml:23），无新依赖。
- 测试（确认）：diff 只增不删，无 `#[ignore]` 新增；新单测 `kernel_error_errno_is_go_text` 每条注 zerrors 行号（抽查 :1634/:1635/:1644/:1645/:1649/:1655/:1726 均对）。
  未退役/改写任何测试，MIGRATION.md 无需登记（确认）。
- 复跑（确认，review 本地 detached @742ab3d，ckbuild 2）：`cargo fmt --all -- --check` 0；`cargo +stable test --release -j1 -p core-ebpf-tc` lib 283 passed / 5 ignored，集成测试全过。
- **合入陷阱（确认，已实测）**：ext-7@3a40e14 的 delivery_tests.rs 用 `kernel_err = KernelError::errno` 并把 Rust 文本写进期望（如
  `create netkit L2 pair: Operation not supported (os error 95)`，16314bc 上共 9 处）。review 本地 3a40e14 + merge 742ab3d（无冲突）跑 tc lib：
  **383 passed / 7 failed**（d3/d7/d9/d10/d13/d16/d21）。批 14 正在合 3a40e14，此后单独合 742ab3d 会令 CI 变红。
  → I2 须与 N-B6b（把这些期望按 Go 文本改写，例 `operation not supported`；为期望变更，非退役，按 §73 记入 MIGRATION.md 的改写条目即可）同批合入，
  或先在 ext-7 上合 742ab3d 并改期望、送审后随 ext-7 合。
- 未覆盖（推断，交 N-E1..E3）：maps/src/sys.rs:32-36 `Errno` Display、aya_load::kernel_error、probe/src/bpf.rs errno_text（524）；
  另 delivery_kernel.rs 的 io_err（§74）。
结论：**742ab3d 通过**（表与调用面一致、测试未删未跳过）。**可合，条件：与 N-B6b 期望改写同批**（否则 tc lib 7 个失败）。

## 74. B4 ext-7 第 4 部分：B2 起步增量 a16c32b..16314bc（5 提交，OwnedDelivery / D24 / delivery_kernel.rs DK1–DK5）— 通过；B7③ 不在本增量，留 B2-K/B2-H

对照 sing-ebpf 57b271b runtime/tc_delivery.go（del）、tc_isolated_delivery.go（iso）、tc_health.go、tc_reconcile.go、tc_delivery_host.go（host）、
tc_dataplane.go、tc_netlink.go；sagernet/netlink b006b90 link_linux.go（nl）、nl/route_linux.go、route_linux.go。读代码逐行对照（确认）。
- a16c32b D23 `OwnedDelivery`（确认）：Closable = `Close`/`IsClosed`（del:110-119，Close 即 closeIsolated iso:510）；DeliveryOps 的 reply_mtu 读写、
  `configure_isolated_peer` = `configureIsolatedPeer(true)`（tc_reconcile.go:35-47 已在 ns 内调用，故 kernel 句柄按当前 ns 动作）、`repair` = repairIsolated
  （iso:424）；DeliveryHealth 的 private_generation（tc_health.go:52 `privateLookup != nil &&` 由 hooks 返回 Option 表达）、reply_mtu、
  `healthy` = `healthy(priority)` → healthyIsolated（tc_health.go:122-127、iso:382）。单测 d23 覆盖 MTU 改写后不健康、ns 内 route_replace 带新 MTU、代数不同要求替换、close。
- 465a2ed D24（确认）：`create_isolated_tc_delivery_link` = iso:56-58 `selectTCDeliveryLink(createIsolatedTCDeliveryCandidate)`；候选配置
  （enableIPv6、当前 replyMTU）在取句柄前读出，与 Go 每个候选读 `d.*` 同（reconcile 已先改 replyMTU，tc_reconcile.go:38-41）；每个候选新 hooks；
  返回 `(Option<link>, Err)` 保留带错误的遗留链路（同 §71 D8）。`IsolatedDeliveryFactory` 供 tc_reconcile.go:578、StartSteps 供 tc_dataplane.go:260。
  「取句柄失败什么都不建」为 Rust 独有（Go 无句柄），可接受。d24 单测：成功时 netkit/setup/verified、MTU 1400；两种都在 add 失败时两错误 join。
- c860fa2/1b160c2/16314bc delivery_kernel.rs（确认，与 Go 一致部分）：
  DK1 LinkDeserialize 字段：index、flags→IFF_UP/IFF_RUNNING、IFLA_INFO_KIND 去末尾 NUL（无 LINKINFO 为 `device`）、IFLA_ADDRESS 全零不记、IFLA_MTU 取 u32，
  名字取最后一个 IFLA_IFNAME（nl:1760-1803、1945-1958、2031-2033）。
  DK2：get 出错 EINVAL → 置 lookupByDump 并 dump（nl:1672-1677），此后直接 dump；ENODEV/ENOENT/无应答 = not found（execGetLink + tcLinkNotFound
  tc_netlink.go:301-307）；多于一条 `More than one link found`；dump 取第一条同名（nl:1621-1632）。
  DK4：`tcVethSequence.Add(1)` = fetch_add+1 回绕、进程级（tc_dataplane.go:31）；pid；6 字节随机。
  DK5：dormant = RTM_SETLINK|ACK、ifinfomsg(index)、IFLA_LINKMODE=1 再 IFLA_OPERSTATE=5（host:48-59，顺序一致）；up = RTM_NEWLINK|ACK、flags=change=IFF_UP
  （nl:378-391）；del = RTM_DELLINK|ACK（nl:1606-1619）；经 `default_iface::execute` resType=0。
- **偏差（确认，非阻塞，交 b1b）**：
  ① DK2 请求字节：Go LinkByName 为 `RTM_GETLINK, NLM_F_ACK` 且在 IFLA_IFNAME 前加 `IFLA_EXT_MASK = RTEXT_FILTER_VF`（nl:1659-1669）；LinkList 的 dump
  也带 IFLA_EXT_MASK（nl:2099-2104）。Rust 两处都只有 NLM_F_REQUEST(|DUMP) 且无 EXT_MASK。解析出的字段不受影响（VF 信息不读），但与「请求字节同 Go」的
  标准不符，建议补齐并加字节断言（或在文首登记偏差）。② dump 返回 ENODEV/ENOENT 时 Rust 报错，Go 调用者经 tcLinkNotFound 视为 not found；dump 中某条
  LinkDeserialize 失败 Go 整体报错（nl:2112-2116），Rust `find_map` 跳过；get 应答解析失败 Go 报错、Rust 为 not found。均为异常内核路径（推断影响小）。
  ③ DK3/DK4 `io_err` 用 Rust `io::Error` 文本（`No such file or directory (os error 2)`）；Go `os.ReadFile/WriteFile` 为 `*PathError`：
  `open <path>: no such file or directory`（configureIsolatedPeer 原样返回，iso:252-268），属 B6 范畴，建议用 go_errno_text 拼 `<op> <path>: <text>`。
  getrandom：Go 1.26 起 `crypto/rand.Read` 不返回错误（失败即终止），Rust 返回错误——不可观测（推断）。
- **B7③ 核对（确认：本增量未实现，不能放行也无阻塞）**：路由 RTPROT_STATIC / RT_SCOPE_UNIVERSE / RTNH_F_ONLINK（iso:326-328，netlink 默认
  Protocol 为 RTPROT_BOOT nl/route_linux.go:13-21，故须显式编码 4/0/ONLINK）、v4 网关 `To4()` 非 v4-mapped（iso:277）、地址/邻居/路由 replace、
  关闭后 fd（HookResource 关闭后 fd<0，§72 K7）、`HookKernel::probe_peer`（pp:38-60 之外的探测本体）——全部属 B2-K ProdDeliveryKernel 与 B2-H，
  16314bc 树中 `DeliveryKernel` 尚无生产 impl（delivery_kernel.rs 只有自由函数）。B2-K/B2-H 送审时逐条核，并要求 route_replace 的 rtmsg 字节断言。
- 测试：DK1–DK5 各一单测并注 Go 行号（确认）；无删改既有测试（确认，增量只增）。DK2/DK5 未做 Go 差分（推断，V2-a 负责）。
- 复跑（确认，review 本地 detached @16314bc，ckbuild 2）：fmt --all --check 0；core-ebpf-tc lib 396 passed / 6 ignored。
结论：**a16c32b..16314bc 通过，可放行到 wip/feat/b1b-ext-7@16314bc**；偏差 ①–③ 非阻塞交 b1b；B7③ 留 B2-K/B2-H 送审。
注意：16314bc 的 delivery_tests 期望仍是 Rust errno 文本（9 处），与 742ab3d 同批合入时须同时改写（§73）。

## 75. ext-7 增量 16314bc..700736f（B7-1 f65bd7a、B7-2 700736f）— 通过

对照 sing-ebpf 57b271b runtime/tc_isolated_delivery.go:353-380（inspectIsolatedLinks）、:424-428（repairIsolated）、tc_delivery_host.go:157-166（IsTCDeliveryInterface）。
- f65bd7a B7-1（确认）：inspect 出错改返回 `(false, true, Err)`。Go inspectIsolatedLinks 每个错误出口都带 `false`（:362/:373），故 `return false, !live, err`
  恒为 replace=true，与 Rust 一致，§71 D16 偏差关闭。新单测覆盖 host 查询错误（EPERM）与 ns 进入错误两路；未改既有断言。
- 700736f B7-2（确认）：delivery.rs 的实现删去，改 `pub use core_ebpf_probe::default_iface::is_tc_delivery_interface`；probe 版（default_iface.rs:589-592，
  前缀 `sbt`、后缀 8、字节长度判定 + 小写十六进制）与 Go `CutPrefix` + `len(suffix)` + IndexFunc 等价，与已删 Rust 版逐行等价。D4 单测保留并加两条与
  本模块常量 `TC_REDIRECT_NAME_PREFIX`/`TC_DELIVERY_NAME_SUFFIX_LENGTH` 对齐的断言，§72 重复函数项关闭。
- 复跑（确认，review 本地 detached @700736f，ckbuild 2）：fmt --all --check 0；core-ebpf-tc lib 397 passed / 6 ignored。
结论：**通过，可放行到 wip/feat/b1b-ext-7@700736f**。注意 d24（465a2ed）期望仍为 Rust errno 文本，N-B6b（910f140）只改到 3a40e14 的 8 处（§76）。

## 76. B6 续：fix/errno-go-text-b 742ab3d..ed30aef（N-E3 7730e51、N-E1 1fb63d5、N-E2 ed30aef）+ fix/errno-go-text-b6b ed30aef..910f140（N-B6b）— 通过

对照 cilium/ebpf 862b60f0fc93（sing-ebpf 57b271b go.mod:6 钉住）internal/sys/syscall.go:13（ENOTSUPP=524）、:194-206（wrappedErrno，Unwrap 为 unix.Errno，
Error 对 ENOTSUPP 为 `operation not supported`）、internal/sys/syscall_other.go:44-46（bpf(2) 失败一律 wrappedErrno）、syscalls.go:24-27、:172-194（wrapMapError）、
map.go:28-29、:1072-1074（`update: %w`）、internal/feature.go:13（`not supported`）；sing-ebpf internal/core/bpf_runtime.go:37-52；Go syscall_unix.go:110-118。
- N-E3 7730e51（确认）：probe `errno_text` 改为 go_errno（非 bpf(2) 调用：setrlimit 等，524 为 `errno 524`）；新增 `bpf_errno_text`（ENOTSUPP→
  `operation not supported`，余同表）用于 classify_map_create / prog_type / helper 的非 not-supported 分支与 LPM probe 的 map create；
  `map_update_error_text` = `update: ` + wrapMapError（ENOENT `key does not exist`、EEXIST `key already exists`、ENOTSUPP `not supported`，均为
  sys.Error 包装后的外层文本；E2BIG `key too big for map: <wrappedErrno>`；其余 wrappedErrno），逐项与上列行号一致。原 524 → "unknown error 524" 消失。
- N-E1 1fb63d5（确认）：maps `Errno` Display 改 go_errno；maps 新依赖 core-ebpf-probe，probe 依赖仅 config（probe/Cargo.toml:16），config 只依赖 abi，无环。
  native/core-patches/0005-desktop-tools-install.patch 中内嵌的核心 Cargo.lock 片段同步加 `"core-ebpf-probe"` 一行并调整 hunk 头（+1927,91 / +4431 / +4973），
  与依赖改动一致（确认，读 diff）；补丁能否应用以 CI core-ebpf-ext 作业为准（推断，本地无核心源码）。
- N-E2 ed30aef（确认 + 决定合理）：`ebpf_operation_reason` 从 ebpf_operation_error 拆出（类别与 bpf_runtime.go:40-48 同）。aya 链中找到 errno 时：
  属可归类 errno 或 io 错误在最外层→消息即 Go errno 文本，对应 Go `errors.As(err, &errno)` 穿过 wrappedErrno.Unwrap 取到裸 `syscall.Errno` 后
  `E.Cause(errno, …)`（故 524 为 `errno 524`，非 cilium 的 `operation not supported`，与新单测一致）；不可归类→`<aya 外层文本>: <Go errno 文本>`。
  后者与 Go（cilium 错误链文本）措辞不同，属 aya↔cilium 不可消除差异，已在文档注明决定与 NetProxy 依据（loader.go:367-369/466-468），可接受（推断）。
- N-B6b 910f140（确认）：67caaa7 为 ed30aef ⊕ 3a40e14 的干净自动合并（merge-tree 与提交树一致——同法核对见 §77）；delivery_tests 7 个用例 8 处期望由
  `<C 库文本> (os error N)` 改为 Go 文本，逐条与 go_errno 表一致（EPERM/EOPNOTSUPP/EBUSY/ENOENT/EIO）；用例数与意图不变。MIGRATION.md 新节登记决定 + 依据 +
  逐项（确认）。**注意（确认）**：只覆盖到 3a40e14；ext-7 之后的 d24（465a2ed，delivery_tests.rs `create isolated TC netkit pair: Operation not supported
  (os error 95) | …`）仍是旧文本，ext-7@700736f 与 910f140 同在时 d24 会失败，须 b1b 同步时按同法改写（队列已写此约定）。
- 测试未删未跳过（确认，增量只增/改期望）；零 Go（确认）。
- 复跑（确认，review 本地 detached @910f140，ckbuild 2）：fmt --all --check 0；`cargo +stable test --release -j1 -p core-ebpf-tc -p core-ebpf-maps -p core-ebpf-probe` 全过：tc lib 391 passed / 6 ignored，probe 95 / 5 ignored，maps 8 / 3 ignored，集成测试各过。
结论：**通过**。I2 合 `fix/errno-go-text-b6b@910f140`（含 742ab3d、N-E1/E2/E3、3a40e14）可行；之后 ext-7 推进到 700736f 合入前须先在 ext-7 上改 d24 期望。

## 77. 合入核对：integrate/ebpf 批 14（75b990a）— 与已审 SHA 一致

- 三个合并提交的第二父（确认，git rev-parse）：903c3db = 3ab2143 + **b8b98d3**（§68 n2n4）；075fc61 = 903c3db + **db4f776**（§69 n5，在 r10 之后，顺序满足）；
  75b990a = 075fc61 + **3a40e14**（§70–§72 ext-7 只到已审 SHA，未带入 a16c32b 以后）。
- 三个合并树均等于 `git merge-tree --write-tree` 的自动合并结果（确认），即合并时未夹带手工改动；`git ls-files` 无 .go / go.mod / go.sum（确认）。
- 本批 head_sha 75b990a 的 run 52911283605 review 查询时为 in_progress（确认）；结论以 integrate 跟进为准。
结论：**批 14 合入 SHA 与已审一致**。下一批（I2）按 §73/§76：合 fix/errno-go-text-b6b@910f140；ext-7 再推进到 700736f 前须改 d24 期望。

## 78. integrate 直接修复 dbdd519 + fix/errno-go-text-b6b 910f140..1e2041a（N-E4 c943832、N-P2 08a7cba、N-P1 1e2041a）— 通过

- dbdd519（integrate/ebpf 上的单提交，非合并；确认）：run 52911283605 core 作业 `--locked` 失败的修复，只改 native/core-patches/0005 内嵌核心 Cargo.lock：
  core-ebpf-tc 依赖列表补 `core-ebpf-selfbypass` 并调三处 hunk 头（+91/+4431/+4973）。review 脚本比对：补丁内 core-ebpf-tc/maps/probe/selfbypass/runtime-core
  的依赖与仓库 native/core-ebpf/Cargo.lock 一致，差别只在 dev-dependencies（proptest、serde_json/serde_yaml，路径依赖的 dev 依赖不进使用方锁文件，推断正确）。
  tc/Cargo.toml:26 确有 selfbypass 依赖（确认）。补丁应用以 CI 为准；与 1fb63d5 同处改动，netproxy 已在 b6b 合并时取两行并改 +92（队列日志，未推送，未审）。
- c943832 N-E4（确认）：sing-ebpf internal/core/tc.go:688-690 bypass 策略写入是 cilium `bypassPolicyMap.Put`（Map.Update，map.go:1072-1074 `update: %w`
  over wrapMapError），而 :693-695 control 写入是裸 `updateMap`。`KernelError::cilium_map_update`：可归类 errno 仍为裸 errno（errors.As 穿过包装，
  bpf_runtime.go:38-49），否则 `update: <wrapMapError 文本>`；sys.rs 只改 bypass 一处、control 保持 `KernelError::errno`。单测四例（ENOENT/ENOMEM/524/E2BIG）
  逐字可由上列 Go 代码推出。
- 08a7cba N-P2（确认）：kernel_compat.go:51-57 `CiliumEBPF.NewMap` 失败原样返回；cilium map.go:383 `creating map: %w`、:678-680 EPERM 加 MEMLOCK 提示、
  :733 `map create: %w`，内层为 wrappedErrno（ENOTSUPP→operation not supported）。EINVAL 提示分支对此 spec 不触发的判断为推断，可接受。
- 1e2041a N-P1（确认）：不确定结果文案 `detect support for <Name>: %w`（internal/feature.go:155）；map 类型探测走 sys.MapCreate（features/map.go:68-80），
  内层为裸 wrappedErrno；程序类型探测 probeProgram 用 `NewProgramWithOptions(LogDisabled)`（features/prog.go:24-48）→ `load program: <errno>`，
  logBuf 为空故无 MEMLOCK 提示（prog.go:551-556 要求 `len(logBuf)>0 && logBuf[0]==0`），Rust 传 false 一致；helper 探测名 `%s for program type %s`
  （prog.go 的 helperCache，`FnSkAssign`/`SchedCLS`）、LogLevel 1 时空日志 EPERM 加提示。
  **小偏差（推断，非阻塞）**：Rust 以「日志去掉空白/NUL 后为空」判空，Go 只看首字节 NUL；有日志时 Go 的 ErrorWithLog 会附 verifier 日志尾行，Rust 未附——
  均只影响诊断文本细节。另 bpf.rs 测试里 `// LogDisabled` 与下一行注释被 rustfmt 对齐到行尾（fmt 通过，观感问题，可改为独立行）。
  MIGRATION.md 已登记 `classifications_follow_cilium` 期望改写（确认）。
- 复跑（确认，review 本地 detached @1e2041a，ckbuild 2）：fmt --all --check 0；tc lib 391 passed / 6 ignored，probe lib 95 passed / 5 ignored。
结论：**dbdd519 与 910f140..1e2041a 通过**；I2 可合 fix/errno-go-text-b6b 到 1e2041a（若 netproxy 推出 496a35f 合并 integrate，须另审该合并的 0005 hunk）。

## 79. verify 差分入仓：test/goref-delivery@538cca0（tc/tests/goref_delivery.rs，基于 ext-7@700736f）+ b6b 合并 496a35f 核对 — 均通过

- 538cca0（确认，读代码）：单文件 387 行，仓库零 Go；Go 驱动在仓库外（`goref-delivery.test`，CKDIFF=delivery，sing-ebpf 57b271b）。无 `CK_GOREF_BIN` 时三个
  测试直接返回（CI 行为），`CK_GOREF_REQUIRED=1` 时缺驱动即失败；与既有 goref_prepare_tc 等同型。覆盖：D5 errno 0..=140 裸与 PathError 包装两答一致、
  D4 300 个名字、D22 300 例（查找错误文本原样返回）、D3（sudo，驱动私有 netns 里用 veth 占名，同 pid/sequence）300 例、DK1/DK2/DK5（root，同 netns
  双胞胎链路：LinkByName 各字段、not found、内核拒绝的名字只比双方都失败；dormant/up/delete 后 RawFlags/OperState/存在性）。文首写明不比内核错误文本
  （B6 另案）。无本机路径（确认）。
- 复跑（确认，review 独立，detached @538cca0，ckbuild 2）：`CK_GOREF_BIN=<仓库外>/bin CK_GOREF_REQUIRED=1 CK_GOREF_SUDO=1 KITE_EBPF_PRIV=1`（sudo runner）
  `--test goref_delivery`：3 passed——delivery_pure 141 errno / 300 名 / 300 MTU、delivery_names 300、delivery_kernel 13 项，0 差异；无环境变量时 3 passed（跳过）。
  负对照未由 review 复跑，采信 verify 日志（ifname 转小写 / MTU 1500→1400 / dormant 换 LinkSetDown 均 FAILED，推断有效）。
- 496a35f（b6b ← integrate@dbdd519，确认）：唯一冲突在 MIGRATION.md，解决为两节都保留（integrate 的 N2/N4 节在前、B6 节在后），内容逐字未改；
  0005 补丁自动合并后手工把 hunk 头改为 +1927,92 / +4432 / +4974，内嵌锁段同时含 maps→probe 与 tc→selfbypass 两行（与两侧依赖一致）。
  1e2041a..496a35f 的其余内容即批 14（§77 已核）。
结论：**538cca0 通过，可在 ext-7 合到 ≥700736f 后合入**；**fix/errno-go-text-b6b@496a35f 通过，I2 可合到 496a35f**（与 integrate@dbdd519 无冲突）。

## 80. ext-7 增量 700736f..a7353bc（B2-K 3ea4609 DK6–DK12、a7353bc DK13–DK17）第 1 部分：B7③ 核对 — B7③ 通过；其余未逐条审，暂不放行

对照 sagernet/netlink b006b90 route_linux.go:727-1000（routeHandle）、nl/route_linux.go:13-34（NewRtMsg/NewRtDelMsg）、nl GetIPFamily；
sing-ebpf 57b271b runtime/tc_isolated_delivery.go:277、:326-329、tc_namespace.go:22-140。
- **B7③ 路由（确认）**：delivery.rs configure_isolated_peer 的 want route 新增 `extra: RouteExtra { protocol: RTPROT_STATIC, .. }`（scope 默认 0 = SCOPE_UNIVERSE），
  onlink=true、MTU=reply MTU，对应 iso:326-328。`delivery_netlink::route_request`：先置 NewRtMsg（main/universe/boot/unicast），`protocol > 0` 时覆盖为 4，
  `msg.Flags = flags | RTNH_F_ONLINK`、`msg.Scope = route.Scope` 无条件写（同 route_linux.go:983-984，删除时亦然），RTA_DST/PREFSRC/GATEWAY/TABLE/PRIORITY/
  FLOW/METRICS{RTAX_MTU} 顺序与 routeHandle 一致，RTA_OIF 最后且非 GET 恒加（:994-998）。单测 dk11 以字节断言 rtmsg `[AF_INET,0,0,0,254,RTPROT_STATIC,0,
  RTN_UNICAST]` + RTA_GATEWAY 4 字节。
- **B7③ v4 网关（确认）**：`go_ip_family` 把 v4-mapped IPv6 归为 v4 并发 4 字节（GetIPFamily + To4），dk11 断言 `::ffff:169.254.0.1` 与 `169.254.0.1` 请求字节相同。
- **B7③ 关闭后句柄（确认）**：TcNamespace（DK15）`acquire` 在已关闭时返回 `file already closed`（os.ErrClosed 文本，ns:66-69），`close` 等待在用者后只关一次、二次 close
  无害（ns:128-140）；`with` 在新线程 setns 后执行、线程随块结束（Go 为 LockOSThread + 恢复原 ns，恢复失败则线程不归还调度器，对调用者可观测行为相同，推断）。
  句柄为 -1（未打开）时不 setns，同 Go `target.IsOpen()` 判断。`add_pair` 持有 namespace 期间关闭则 `Ok(false)`（iso:93-128，DK17）。
- **B7③ probe_peer（确认）**：本增量无 HookKernel 生产实现，`probe_peer` 留 B2-H。
- 偏差（确认，非阻塞，同 §74③ 一类）：setns/unshare/open 失败的 KernelError 用 Rust io 文本；Go netns.Set 失败为 unix.Errno 文本；`Close` 时句柄关闭错误被忽略
  （Go 返回 handle.Close() 的错误）。RouteDel 只回送解析保留的 RTAX_MTU，Go 回送全部非零 metrics——内核删除匹配不看 metrics（推断无影响）。
- **未审（如实）**：DK6–DK10（veth/netkit pair、地址、邻居请求与 dump 解析，link_linux.go:1211-1597、addr_linux.go:30-276、neigh_linux.go:106-340）、
  DK12 路由 dump 解析、DK13/DK14 udev 监听、DK16 新 namespace 的细节，仅读了文首行为表与上列片段。建议 verify 对 DK6–DK12 补 Go 字节/状态差分（同 538cca0 方式）。
- 复跑（确认，review 本地 detached @a7353bc，ckbuild 2）：fmt --all --check 0；tc lib 407 passed / 9 ignored（新增 3 个特权用例未以 sudo 复跑）。
结论：**B7③ 四项通过**；**700736f..a7353bc 整体暂不放行**，下一节审完 DK6–DK14 后再定（可放行仍到 700736f）。

## 81. ext-7 B2-K 第 2 部分：DK6 / DK7 / DK10 请求字节（3ea4609，读 a7353bc 树）— 一致；DK8/DK9/DK12–DK14/DK16 仍未审

对照 sagernet/netlink b006b90 link_linux.go:1211-1600（linkModify / veth）、addr_linux.go:71-165（addrHandle）、neigh_linux.go neighAdd/neighHandle；
sing-ebpf 57b271b tc_isolated_delivery.go:96-120、:304-323。读代码逐项对照（确认）。
- DK6 veth（确认）：Go `Veth{LinkAttrs{Name, MTU 65535, HardwareAddr}, PeerName, PeerHardwareAddr, PeerNamespace: NsFd}`（iso:106-109）经 linkModify：
  零 ifinfomsg（无 Flags/Index）→ IFLA_IFNAME(NUL) → IFLA_MTU → IFLA_TXQLEN 0（字面量 LinkAttrs 的 TxQLen 为 0，`>= 0` 成立）→ IFLA_ADDRESS →
  IFLA_LINKINFO{ KIND `veth`（NonZeroTerminated）, INFO_DATA{ VETH_INFO_PEER{ ifinfomsg, IFNAME, TXQLEN 0, MTU, ADDRESS, NET_NS_FD } } }，
  标志 CREATE|EXCL|ACK；Rust `pair_request` 逐项同序（peer 的 ifinfomsg 作为属性数据在子项前，序列化等价于 NewIfInfomsgChild）。netkit 复用 §70 已核金样请求。
- DK7 地址（确认）：ifaddrmsg family=GetIPFamily、prefixlen、IFA_F_NODAD(≤0xff) 入头部 flags、scope 0、index；IFA_LOCAL、IFA_ADDRESS（无 Peer 时同 local）；
  v4 且前缀 <31 才加 IFA_BROADCAST（/32 不加）；add CREATE|EXCL|ACK、del ACK。
  偏差（推断无影响）：D21 删除列出的地址时 Go 回送列出的 Addr（含 Flags/Scope/Broadcast/Label），Rust 的 LinkAddress 只带 IP/前缀/NODAD；内核按 local/prefixlen 匹配删除。
- DK10 邻居（确认）：RTM_NEWNEIGH CREATE|REPLACE|ACK（NeighSet），ndmsg{family, index, state PERMANENT}，NDA_DST（To4 否则 To16）、NDA_LLADDR。
  Go family 取 wantNeighbor.Family（显式 AF_INET/AF_INET6，iso:304-305），Rust 由 IP 推出，对 169.254.0.1 / fe80::1 结果相同；HardwareAddr 为空切片时 Go 仍发空属性、
  Rust 不发（host MAC 恒存在，推断不可达）。
- 未审（如实）：DK8/DK9（AddrList / InterfaceAddresses 解析）、DK12 路由 dump 解析与过滤、DK13/DK14 udev、DK16 新 namespace 细节。
结论：**DK6/DK7/DK10 通过**；700736f..a7353bc 仍**暂不放行**，待余项审完（下一轮 review 从 DK8 起）。

## 82. ext-7 B2-K 第 3 部分：DK9 / DK12（读 a7353bc 树）— 一致；余 DK8、DK13、DK14、DK16

对照 sagernet/netlink b006b90 route_linux.go:1049-1160（RouteListFilteredIter / deserializeRoute）；sing-ebpf 57b271b internal/core/netlink_dump.go:300-345（dumpAddresses）、
:393-425（ListInterfaceRoutes / listRoutesWithHandle）。读代码对照（确认）。
- DK12 `route_list_main`（确认）：Go `RouteListFiltered(family, {Table: main}, RT_FILTER_TABLE)`：ExecuteIter resType 0（Rust 同为 0）、RTM_F_CLONED 跳过、
  带 TABLE 掩码故头部 table≠main 不预先跳过，按 deserializeRoute 后的 Table（RTA_TABLE 覆盖头部）比较；解析错误使整个 dump 失败（`parseErr`）——Rust
  `parse_route_list` 逐项同。字段：Protocol/Scope/Type/Tos/Flags（ONLINK 拆出为 onlink）、DST/PREFSRC 带头部长度、GATEWAY、OIF、PRIORITY、FLOW、TABLE、
  METRICS 中的 RTAX_MTU（u32 不足 4 字节时按 Go 越界 panic 处理为 dump 失败，Q-J 定案）。
- DK12 `interface_routes`（确认）：ListInterfaceRoutes = `{Table: UNSPEC, LinkIndex}` + TABLE|OIF 掩码（所有表、按 OIF 过滤）；ENOENT/ENODEV 为空表；
  结果只留 `Family == 0 || Family == family`——Rust 解析时非 INET/INET6 的 family 回落为所问 family，再 `retain(family == asked)`，等价。
  Go 另开 Handle 并 `SetStrictCheck(true)`（内核侧按请求过滤），Rust 在用户侧过滤，结果相同（推断）。
- DK9 `interface_addresses`（确认）：dumpAddresses 的 family/index 过滤、IFA_ADDRESS 与 IFA_LOCAL 互补、IFA_FLAGS 覆盖头部 flags、前缀取头部 prefixlen、
  index≠0 时 ENODEV 为空；Rust 逐项同（`each_netlink_attribute` 去掉 NLA_F_* 位，同 core:167-176）。
  偏差（推断，罕见）：Go netlinkDump 自有实现（dump 中断时 `begin()` 清空重来），Rust 走 default_iface::execute，中断重试语义未核。
- 未审（如实）：DK8 AddrList（netlink 版）、DK13/DK14 udev 监听、DK16 新 namespace（含 lo up 与错误 cause）。
结论：**DK9、DK12 通过**；连同 §80/§81，700736f..a7353bc 只剩 DK8/DK13/DK14/DK16 未审，**仍暂不放行**（放行点保持 700736f）。

## 83. ext-7 B2-K 第 4 部分：DK8 / DK13 / DK14 / DK16（读 a7353bc 树）— 一致；700736f..a7353bc 整体通过

对照 sagernet/netlink b006b90 addr_linux.go:177-276（AddrList / parseAddr）；sing-ebpf 57b271b runtime/tc_udev.go:57-174、tc_namespace.go:22-43。读代码对照（确认）。
- DK8 AddrList（确认）：RTM_GETADDR dump、resType RTM_NEWADDR；每条先 parse（属性解析失败即整个列表报错，Go `return res, err` 的部分结果调用方不用），再按 index、
  family 过滤；IPNet：有 IFA_LOCAL 时，v4 且与 IFA_ADDRESS 相同取 IFA_ADDRESS+前缀，否则取 local 全掩码；无 local 取 IFA_ADDRESS+前缀；IFA_FLAGS 覆盖头部
  flags（短于 4 字节按 Go 越界 panic 处理为失败，Q-J）。**偏差（确认，非阻塞）**：Go 的 dump 请求 ifaddrmsg 只填 family（index 为 0），Rust
  `addr_dump_request` 还写入 index——非 strict 套接字下内核忽略，结果在用户侧同样过滤；建议与 Go 字节一致（index 置 0），或登记。
- DK13（确认）：udev:145-174 头部长度/前缀/大端 magic/本机序 offset 与 length 边界、NUL 分隔 KEY=value、ACTION=add & SUBSYSTEM=net & INTERFACE 非空，逐项同。
- DK14（确认）：tcUdevManagesNetworkNamespace = /run/udev/control 存在且本线程 net ns 与 PID 1 同 dev/ino（udev:86-95）；begin：NETLINK_KOBJECT_UEVENT
  RAW|CLOEXEC|NONBLOCK、SO_RCVBUFFORCE 失败退 SO_RCVBUF、bind 组 2，任一失败为 None（同 Go 返回 nil）；wait：剩余时间 ms+1 的 poll，EINTR 重试，
  其他 poll 错误结束；recv 的 EINTR/ENOBUFS 继续读，其余（含 EAGAIN）回到 poll；收齐或超时后 close（defer close）。Android 无 udevd，生产上恒为 None（推断）。
- DK16（确认）：新线程内 unshare(CLONE_NEWNET) + 打开 /proc/thread-self/ns/net（= netns.New），lo `LinkByName` + `LinkSetUp`，任一错误 cause
  `create TC socket-assignment network namespace`，失败时句柄随 OwnedFd 释放（Go `handle.Close()`）。错误内文为 Rust io 文本（同 §74③ / §80 偏差）。
- 测试：3ea4609/a7353bc 新增 delivery_netlink_tests（DK6–DK12）、delivery_prod_tests（DK13–DK17），无删改既有断言（确认，增量对 delivery_tests 只补 `extra` 字段）；
  tc lib 407 passed / 9 ignored（§80 复跑）。ext-7 内仍为 Rust errno 文本的断言共 9 处、无新增（确认，git grep）。
结论：**700736f..a7353bc 通过，ext-7 可放行到 a7353bc**。非阻塞跟进交 b1b：§74 ①–③（LinkByName ACK/EXT_MASK、dump not-found、PathError 文本）、
§80/§83 的 Rust io 文本（setns/unshare/sysctl）、AddrList dump 请求 index 置 0；与 b6b 同批时改写 9 处 errno 期望（§73/§76）。HookKernel 生产实现与 probe_peer（B2-H）待送审。

## 84. 批 15 预合核对 wip/integrate-batch15@00ea90a + fix/errno-go-text-b6b 496a35f..4febe13（N-P3）— 批 15 一致；N-P3 行为通过、文本有一处偏差（非阻塞）

- 00ea90a（确认）：dbdd519 + **496a35f**（§79 已审），树等于自动合并结果；零 Go。未含 4febe13（在其后推送），合入点与已审一致。
- 4febe13 N-P3（确认行为）：cilium 862b60f features/prog.go:240-247 haveProgramHelper 先 `HaveProgramType(pt)`，不可用即返回其错误、不加载 helper 探测；
  Rust `helper_probe` 先返回 program_type 结果，单测断言此时不调用 load。复跑（确认，detached @4febe13，ckbuild 2）：fmt 0；probe lib 96 passed / 5 ignored。
- **文本偏差（确认，非阻塞，交 netproxy）**：Go 的 helper 探测外面还有一层 helperCache FeatureTest（internal/feature.go:104-156 execute）：
  ① 类型不支持时 errors.Is(ErrNotSupported) 为真，结果换成 helper 自己的 `UnsupportedFeatureError{Name: "FnSkAssign for program type SkLookup"}`，
  文本 `FnSkAssign for program type SkLookup not supported`；Rust 返回类型的 `program type SkLookup: not supported`（kind 同为 NotSupported）。
  ② 类型探测不确定时 Go 再包一层：`detect support for FnSkAssign for program type SkLookup: detect support for SkLookup: load program: operation not permitted`；
  Rust 只有内层 `detect support for SkLookup: …`。建议 `helper_probe` 对 Err 按 helper 名再套一层（①转 NotSupported 带 helper 名、②加
  `detect support for <helper name>: ` 前缀）并改单测期望。另：既有 `not_supported` 文本形式 `<what>: not supported` 与 cilium `<Name> not supported[ (requires >= v)]`
  不同（早于本提交，推断由上层 kernel_probe 渲染覆盖，未核）。
结论：**批 15（00ea90a）合入 SHA 与已审一致，可推**；**4febe13 行为通过，可随后合**，文本偏差 ①② 建议下一提交修正（不阻塞）。

## 85. 批 16 合入核对 integrate/ebpf@1a49589（fix/errno-go-text-b6b@4febe13，N-P3）— 与已审一致

- 1a49589（确认）：父提交 00ea90a（批 15）+ **4febe13**（§84 已审），作者 fk-box bot；树 65fe0e6 等于 `git merge-tree 00ea90a 4febe13` 自动合并结果；
  00ea90a..1a49589 只改 native/core-ebpf/probe/src/bpf.rs（+40/−3），与 496a35f..4febe13 增量逐行相同；零 Go。origin/fix/errno-go-text-b6b 头仍为 4febe13，合入点未越过已审 SHA。
- CI（确认）：release.yml PR run 52918537454 head_sha = 1a49589，七作业 panel、core、core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、concordd、build 全部 success；
  PR #36 head = 1a49589，正文第十一轮节批 16 行（SHA、§84、run id、七作业全绿）与之相符。
- §84 文本偏差 ①②（helper 探测外层 FeatureTest 包装）仍未修，非阻塞，留 netproxy。
结论：**批 16 合入核对通过**。

## 86. R85 B0：wip/feat/b1b-ext-7@4f23645（e288e26 merge integrate/ebpf + 4f23645 d24 期望改 Go 文本）— 通过

- e288e26（确认）：父提交 a7353bc（§83 已审 ext-7 头）+ 1a49589（integrate/ebpf 当前头，批 16），作者 fk-box bot；树 67fe285 等于
  `git merge-tree --write-tree a7353bc 1a49589` 自动合并结果（与 §85 预审树相同），无手工改动、无冲突解决。
- 9 处 errno 期望（确认）：a7353bc 的 delivery_tests.rs 457/563/668/705/893/1002/1200/1206/1303。合并后前 8 处取 integrate 侧
  （910f140 已改）Go 文本；4f23645 只改 1303（d24）一行为
  `(create isolated TC netkit pair: operation not supported | create isolated TC veth pair: operation not supported)`，外层 `( … | … )`
  结构与 465a2ed 相同，只换 errno 文本。errno 95 的 Go 文本 = `operation not supported`（Go syscall zerrors_linux_arm64.go 95 项；
  1/2/5/16 项亦与其余 8 处一致，确认）。
- 遗漏检查（确认）：4f23645 全树 `git grep "os error" -- '*.rs'` 只剩 aya_load_tests.rs:196 的反向断言（`!contains("os error")`），
  无其余 Rust errno 期望。另搜 C 库大写文本：delivery_prod_tests.rs:90 `contains("Invalid argument")`（setns/unshare/open 的 Rust io 文本，
  即 §85 前给 B0 的非阻塞建议，属 b1b B-NB，不在 9 处之内，不阻塞）。
- MIGRATION.md（确认）：原 B6 行加 d24（注明 ext-7 465a2ed、合入 integrate 前改），用例数与意图不变，未新增行。
- 1a49589..4f23645 只动 tc/src（delivery*、lib.rs）与 MIGRATION.md，零 Go；fmt --check 通过（本审 detached 4f23645+18d0eb4 合并树上跑，确认）。
- B0 合并提交信息（判断）：e288e26 为 git 默认 `Merge remote-tracking branch 'origin/integrate/ebpf' into wip/feat/b1b-ext-7`，不符合
  Conventional Commits。**可接受，不要求改写**：①已 push，禁 force push，无合规改法；②仓库无 commitlint 类检查（.github 下无
  commitlint/conventional，确认），CI 不受影响；③历史已有同类先例 cf4b64a `Merge remote-tracking branch 'origin/feat/ext-runtime' …`
  已在 integrate/ebpf 中（确认）；④合入 integrate 时由 integ 写 `merge: …` 提交，PR 层面信息合规。今后分支内同步 integrate 请用
  `git merge --no-ff -m "chore: merge integrate/ebpf (<sha>) into <branch>"`（先例 1b35cc0、d5a9aaa）。
- 测试：b1b 报 core-ebpf-tc 非特权 409/0、sudo 409/0、sudo --ignored --lib 9/0（b1b 报告，本审未全量复跑）。
结论：**R85 通过 @4f23645**，可按 I2 合入 integrate/ebpf（之后叠 test/goref-delivery@538cca0 / R87 两支）。

## 87. R87 差分测试入仓：test/goref-hostclean@53c52f1、test/goref-dk@18d0eb4（V2-c / V2-DK，叠在 ext-7@a7353bc）— 通过（附 1 项非阻塞）

- 结构（确认）：53c52f1 父 a7353bc，18d0eb4 父 53c52f1，作者 fk-box bot，Conventional（test(core-ebpf-tc): …）。a7353bc..18d0eb4 只新增
  tc/tests/goref_hostclean.rs（+304）、tc/tests/goref_dk.rs（+587），不动生产代码、Cargo 清单与锁文件。
- 零 Go（确认）：`git ls-tree -r 18d0eb4 | grep -E '\.go$|go\.(mod|sum)$'` 为空；Go 驱动（goref-delivery.test，CKDIFF=delivery，
  命令 hostclean/cleanhost/dump/udev/…）在仓库外构建。
- 跳过语义（确认）：三个用例开头先查 `CK_GOREF_BIN`，未设即 return（`CK_GOREF_REQUIRED=1` 时改为断言失败）；需 root 的
  hostclean_matches_go、delivery_netlink_matches_go 另要 `KITE_EBPF_PRIV=1`。实跑：无 CK_GOREF_BIN 时 goref_dk 2 passed、goref_hostclean
  1 passed（均 0.00s，即跳过）；`CK_GOREF_REQUIRED=1` 时 hostclean 在 goref_hostclean.rs:252 失败。CI release.yml 不设 CK_GOREF_BIN，
  故 CI 中恒跳过。
- 无本机路径（确认）：两文件只经 env `CK_GOREF_BIN` 拼驱动路径，无 /tmp、/workspace、/home 等字面路径。hostclean 在 test 线程
  `unshare(CLONE_NEWNET)` 后起驱动与 `ip`，只动新 netns，不碰宿主网络。
- 合并（确认）：`git merge-tree --write-tree 4f23645 18d0eb4` 无冲突（树 543a90a）；再叠 test/goref-delivery@538cca0（4f23645+538cca0
  树 4bb080b，再 +18d0eb4 树 a289659）亦无冲突。
- 编译（确认）：detached 4f23645+18d0eb4 合并树上 `cargo +stable fmt --all --check` 通过；`cargo test -j1 --locked -p core-ebpf-tc
  --test goref_dk --test goref_hostclean --no-run` 成功、0 warning（CARGO_TARGET_DIR 独立，debug=0；lib 源码与 4f23645 相同，
  ext-7 B0 后 API 仍兼容）。未跑 `--tests` 全量（本机磁盘/内存吃紧，第一次 lib test 构建被 SIGKILL，推断为 OOM）。
- 结果数据（verify 报告，本审未复跑特权部分）：D20/D21 3 轮×64 例 0 差异，负对照 2 项 FAILED；DK6–DK12 3 轮×64 例 0 差异，
  负对照 3 项 FAILED。本审用仓库外 goref-delivery.test 跑 udev_message_matches_go（非特权）1 次：passed（确认）。
- **非阻塞问题（确认）**：goref_dk.rs 头注释自述 DK13 开放差异（INTERFACE 非合法 UTF-8 时 Go 原样字节、Rust
  delivery_prod.rs from_utf8_lossy），而 udev_message_matches_go 用 proptest 随机种子，有驱动时是否命中该类消息不确定
  ——即有驱动时此用例**间歇失败**（本审 1 次未命中）。CI 无驱动不受影响。建议：B-U8 修 tc_udev_added_interface 保留原始字节后，
  该用例应稳定 0 差异；在 B-U8 合入前跑差分请固定 `PROPTEST_RNG_SEED` 或接受此已知失败。
- DK14–DK17 未覆盖（与 verify 自述一致，留 V2-DK2）。
结论：**R87 通过 @53c52f1、@18d0eb4**；合入顺序：ext-7@4f23645 → test/goref-delivery@538cca0 → test/goref-dk@18d0eb4（含 53c52f1）。

## 88. R-NP4 fix/netproxy-r12-np4 05337eb + 8627f10（selfbypass 建图错误文本）— 通过 @8627f10（review-b）

- 文本逐字（确认）：cilium 862b60f map.go:383 `creating map: %w`；:665-733 handleMapCreateError 在 Linux 上分支顺序为 ErrTokenCapabilities → EPERM
  `map create: %w (MEMLOCK may be too low, consider rlimit.RemoveMemlock)` → EINVAL 四条（MaxEntries 为 0 / UnspecifiedMap / NO_PREALLOC 不兼容 / 须 NO_PREALLOC）
  → 嵌套/可变性/mmapable/inner/no-prealloc 特性探测 → ringbuf → `map create: %w`。`sys::map_create_error_text` 前两段与 EINVAL 四条的顺序、条件、措辞逐字相同；
  `MapType.String()`（Hash/Array/PerCPUArray/LRUHash/LPMTrie/SkStorage/UnspecifiedMap）与 types.go:180-199 mustHaveNoPrealloc/mustHaveZeroMaxEntries 对本仓库用到的类型一致；
  errno 文本经 internal/sys/syscall.go:200-205 wrappedErrno（524→`operation not supported`），单测覆盖。
- errno 保留（确认）：MapFd::create 把文本放进 `ErrnoMessage{code}`，`io::Error::new(e.kind(), …)` 保留 kind；`cgroup_attach::errno_of` 已识别 ErrnoMessage，
  real.rs:64 `explain_bpf_permission_error` → bpf_permission.rs:163/168/229 都经 errno_of，EPERM 解释链不断；`error::errno` 新增 ErrnoMessage / BpfPermissionError 穿透
  （对应 bpf_permission.go:121-123 Unwrap / errors.Is）。selfbypass 内其他 `raw_os_error()` 调用点（sys.rs:227/242 ENOENT、outbound_port、real.rs:291）不接 MapFd::create 的结果，不受影响（git grep 逐处核）。
- BTF 重试（确认）：map.go:646-651 条件 `(ENOTSUPP || EINVAL) && attr.BtfFd != 0` → 清 BtfFd/KeyTypeId/ValueTypeId 重试一次；Rust `spec.btf.is_some() && errno ∈ {524, EINVAL}`
  → 清 attr 48/52/56 重试一次，错误取第二次 errno，等价。
- BpfPermissionError（确认）：bpf_permission.go:115 常量逐字，:117-119 `strings.ReplaceAll(err, hint, "")` ↔ `replace(CILIUM_MEMLOCK_HINT, "")`。
- 单测与登记（确认）：8 个非特权 + 1 个特权用例，各注 cilium/sing-ebpf 文件:行号；夹具 = bpf_permission_test.go:16 `ciliumMapCreateEPERM`，require_explained 补 :48-50 断言；
  MIGRATION.md 两行（bpf_permission 夹具与期望、memory.rs 假内核文本）登记理由与行号正确，无删测。
- 复跑（确认，@859ae31 含本提交，CARGO_TARGET_DIR=/tmp/ck-target-rb，-j1）：fmt --check 0；selfbypass 102 passed / 9 ignored（非特权与 sudo runner 同）；
  sudo `--lib -- --ignored` 9 passed（含 privileged_map_create_error_text，本机内核真返回 `creating map: map create: invalid argument (MaxEntries may be incorrectly set to zero)`）。
- 非阻塞（确认）：① release.yml selfbypass 特权步不带 `--ignored`，新特权用例与既有 8 个一样不在 CI 跑（沿用既有约定）；② 未复现 ErrTokenCapabilities、特性探测分支、
  storage map `load BTF:` 路径——提交信息已写明，推断生产不可达或另立项。
结论：**np4 05337eb + 8627f10 通过 @8627f10**。

## 89. R-NP3b fix/netproxy-r12-np3 859ae31（叠在 np4@8627f10 上；N-P3 余项 = §84 文本偏差 ①②）— 通过 @859ae31（review-b）

- UnsupportedFeatureError（确认）：internal/feature.go:37-42 `"%s not supported"` / `"%s not supported (requires >= %s)"`，Version.String()（internal/version.go:39-44）
  `v%d.%d`（补丁位为 0 时）；`unsupported_feature(name, Some("x.y"))` 输出 `… (requires >= vx.y)`，逐字一致。
- 版本表（确认）：features/map.go 矩阵 Hash/Array 3.19、PerCPUArray 4.6、LRUHash 4.10、LPMTrie 4.11、SockMap 4.14；features/prog.go SchedCLS 4.1、CGroupSock 4.10、
  CGroupSockAddr 4.17、SkLookup 5.9——与 `map_type_minimum_version` / `program_type_minimum_version` 全部相同；矩阵名 = `MapType/ProgramType.String()`
  （map.go:259-261、prog.go:199-201），与 config::kernel_probe `as_str` 相同。
- helper 名（确认）：prog.go:214-221 helperCache `Name: "%s for program type %s"`（asm.BuiltinFunc.String() = `Fn…`），无 Version → `… not supported`；
  脚本核对 config BpfHelper 22 个变体加 `Fn` 前缀全部存在于 cilium asm/func_string.go。
- 外层包装（确认）：feature.go:138-151 helper FeatureTest 对 `errors.Is(err, ErrNotSupported)`（类型的 UnsupportedFeatureError 经 :45-47 Is 为真）换成 helper 自己的
  UnsupportedFeatureError（丢版本）；:155 其余错误 `detect support for <helper 名>: %w`。`have_program_helper` 对 Err 分两支实现，kind（含 Errno(EPERM)）保留。
  §84 ①② 两处期望现为 `FnSkAssign for program type SkLookup not supported`、`detect support for FnSkAssign for program type SkLookup: detect support for SkLookup: load program: operation not permitted`。
- 单测与登记（确认）：新增 unsupported_types_name_their_minimum_version（注 feature.go/version.go/map.go/prog.go 行号），两处改期望在 MIGRATION.md 各一行登记，无删测。
- 复跑（确认，@859ae31，-j1）：fmt 0；maps+probe 非特权 8 + 96 + 1 passed（probe 97）；sudo `--lib -- --ignored` 3 + 5 passed。零 Go（ls-files 0）。
- 非阻塞（推断）：load program 错误未带 verifier-log 尾部（提交已注明）；FeatureTest 结果缓存（:131-149 conclusive 才缓存）未核 Rust 是否同语义，留作后续对齐项。
结论：**np3 859ae31 通过 @859ae31**；合入时合 np3 即含 np4（§88），建议同批。

## 90. R86 wip/feat/b1b-b2h 4f23645..d044f99（B2-H 第 1–3 部分 HP1–HP7 / L1–L9 / PB1–PB6，B2-R R1–R4）— 行为通过；合入 integrate 前须补一次带 clsact/cls_bpf（及 netkit）内核的特权实跑（review-b）

审 5 个提交 4243833、8930320、1393c79、abb9a7e、d044f99（基于 ext-7@4f23645），16 文件 +2093/−0，无删改既有断言；提交信息均为 Conventional（确认）。
- 复跑（确认，detached @d044f99，CARGO_TARGET_DIR=/tmp/ck-target-rb，-j1）：fmt --check 0；零 Go；tc 非特权 lib 432 passed / 15 ignored + goref 集成 5 个各 1 passed；
  sudo `--lib -- --ignored --test-threads=1` 15 passed，其中 **hp2_hp4_netkit_links、hp5_hp6_filters…、hp7_probe_peer_on_veth 打印 `skipped: kernel without Netkit pairs / clsact` 后返回**，
  真执行的只有 hp3_netns_link、r2_failed_candidates_leave_nothing、r4_attachment_close_over_netlink（本机内核无 sch_ingress/cls_bpf/netkit，与 b1b 所报一致）。
- HP1–HP7 对照（确认）：
  · probe_peer = tc_redirect_peer_probe.go:65-141：程序指令（core-ebpf-asm probes.rs:59-74，`__sk_buff.protocol` 比较 NativeEndian 0x88b5、FnRedirectPeer、drop=TC_ACT_SHOT）、
    `load TC peer probe` / `attach TC peer probe` cause、clsact 宿主端 ingress `sb_peer_probe` + tcReturnFilterHandle + 调用方 priority、命名空间内 AF_PACKET
    `SOCK_RAW|CLOEXEC|NONBLOCK`、bind 协议 htons、60 字节帧布局（MAC 截 6、名字自 14 起截 46）、61 字节接收缓冲、100 ms 截止、poll EINTR 继续、recv EAGAIN/EINTR 继续、
    ifindex + 非 PACKET_OUTGOING + 全帧相等、`TC peer probe frame was not received`——逐项一致。TCX 分支按定案 4 不做，直接 clsact（HP1 返回 cilium `tcx not supported (requires >= v6.6)`，与 syscalls.go:147 版本一致）。
  · 上层 probe_shared_redirect（tc_redirect_peer_probe.go:38-60）与 K10 一致：先关 return hook/filter（失败 cause `detach TC peer probe`），再 verify/reject。
  · bpf_link_info 解码（type@0、union@16 ifindex、@20 attach_type）与内核 uapi 布局一致；netkit/netns Info 错误 `%s` 丢 errno（netkit.go:84）一致。
- 命名空间句柄复制（确认代码，等价性推断）：OwnedFilter 在挂载时 `F_DUPFD_CLOEXEC` 复制当前已进入的 ns 句柄，Close 时 `run_in_namespace(dup, detach)`，成功后才清句柄（失败可重试）；
  Drop 随 OwnedFd 关闭不泄漏。与 Go `d.namespace.with(detachTCFilterOwned)`（tc_isolated_delivery.go:514-521）在「过滤器先于命名空间关闭」的所有路径上等价；
  命名空间先关时 Go 报 `file already closed`、Rust 仍拆除——模块头已登记为决定，可接受。代价：dup 句柄会把 netns 生命期延到过滤器关闭（推断无害）。
- backend.rs 监听器使能标志推导（确认等价）：Go tc.go:418/440-449 用 config.EnableTCP/UDP/IPv4/LocalIPv6/SharedIPv6；`tcFlags`（tc.go:619-638 → policy_vector.go:35-51）把这五项
  一一映射到 control flags 的 TCP/UDP/IPV4/LOCAL_IPV6/SHARED_IPV6 位且不受其它条件影响，Rust 从 `prepared.control.flags` 反推，结果相同；`legacy_tcp:false, sockmap:true` 只是占位，
  `tcp_map/udp_map` 随后被加载结果（`!legacyTCP && sockmap`、`sockmap`）覆盖，`TcListenerState::new` 里只有这两项用到它们。udp_lookup_mode 用 control 的 UDP 位（tc.go:891-893）一致；
  udp_sk_lookup_ready 用 TcObjects::program_fd 不置 programs_exposed，与 Go 直接读 `runtime.programs[...]` 一致；PrivateLookupReady、SharedRedirectCandidate/peerProgramLoaded、
  SharedRedirectState→BackendSelection（tc_redirect.go:28-48）一致。
- selfbypass `pub use core_ebpf_asm as asm`（推断可接受）：tc 已依赖 selfbypass，再导出避免给 tc 新增直接依赖，从而不必同步 0005 Cargo.lock 段（本范围 Cargo.toml/Cargo.lock 未变，确认）；
  代价是 tc 通过 selfbypass 的公开面取汇编器。保留；若日后 tc 需更多 asm 接口，再改为直接依赖并同步 0005。
- B0 merge 提交 e288e26 信息为 git 默认 `Merge remote-tracking branch …`（确认）：已 push，硬规则禁 force push，不改；Conventional Commits 工具通常放过 git 生成的 merge 信息（推断）。
  判定：接受并记录；之后的同步合并用 `merge: …` 前缀（同 integrate 惯例）。
- 已知缺口（确认，均已在日志登记）：PB6 LoadPrivateLookup / LoadNetkitDeliveryPrograms 为临时错误 → netkit 对走 clsact；TcBackend 尚无 RegisterTCP/UDPListener 入口，
  故启用 TCP/UDP 时 PrivateLookupReady 恒 false、UDPSKLookupReady 恒 false（native netkit 与私有 sk_lookup 实际不可达）。

**给 b1b 的修改项**
1. （合入 integrate 前必做）让特权跳过可判失败：`kernel_has` 在 `KITE_TC_REQUIRE_FEATURES=1` 时 panic 而不是 skip；在有 sch_ingress/cls_bpf 的内核上（CI core-ebpf-privileged-tc 作业，
   ubuntu-24.04-arm 推断具备）跑一次 `cargo +stable test --release -j1 -p core-ebpf-tc --lib --config "target.'cfg(all())'.runner = ['sudo','-E','env','KITE_EBPF_PRIV=1','KITE_TC_REQUIRE_FEATURES=1']" -- --ignored --test-threads=1 delivery_hook_prod delivery_handles_prod`，
   要求 HP5/HP6/HP7 实跑通过（netkit 若内核 <6.7 或未编译可仍跳过 HP2/HP4，须在报告里写明），记 run id。现 release.yml 的 tc 特权步不带 `--ignored`，这些用例从未在 CI 执行。
2. `kernel_has` 现把任何 ENOENT 当「无 clsact」跳过，可能掩盖真实错误（如 qdisc 未建导致的 ENOENT）：只在探测 clsact 的那一步按 ENOENT 跳过，其它步骤 ENOENT 直接失败。
3. HP2 `attach_netkit`：link/netkit.go:59-62 失败时先查 haveNetkit（syscalls.go:149-182，版本 6.7），不支持时返回 `netkit not supported (requires >= v6.7)`（无 errno），否则才是 `attach netkit link: <errno>`；
   补实现与单测（可用注入的 feature 结果）。模块头 HP2 引用 netkit.go:59-63 却未实现该分支。
4. HP3 `attach_netns`（非阻塞）：Go 顺序是 Program.Type() 类型检查（无系统调用）→ haveBPFLink（5.7）→ target<0 `invalid target` → prog fd<0 `invalid program`；
   Rust 先查 prog fd、再用 OBJ_GET_INFO 取类型（多出 `get program info:` 错误）。建议 HookKernel::attach_netns 带上程序类型或在模块头登记此偏差。
5. OwnedFilter::close 把 netlink 错误的 errno 置 None（非阻塞）：保留 errno（Go detachTCFilter 返回的错误 errors.Is 可见）。
6. B2-H 第 4 部分与 TcBackend::register_tcp/udp_listener 接线（listener.rs L2–L5 已有逻辑）列为 B2d 前置；在 MIGRATION.md 或 docs 缺口表登记「netkit 对暂走 clsact」的临时决定（决定 + NetProxy 参考 + 理由）。
结论：**4243833..d044f99 行为与上游一致，可继续叠 B2-R/B2d（通过 @d044f99，条件：修改项 1 在合入 integrate/ebpf 前完成并记录 run；2–6 非阻塞）**。

## 91. R86 增量 wip/fix/b1b-u8@9587d57、wip/feat/b1b-b2h 4f0bad3 / ff1a7f8 / 508d44b（B-U8、§90 ①②、ReclaimNetlink 生产实现）— 通过 @508d44b（review-c）

- 9587d57 B-U8（确认）：`tc_udev_added_interface` 返回 `Option<Vec<u8>>`，INTERFACE 值原样拷贝，与 tc_udev.go:162-180 `string(value)`（不做 UTF-8 校验/替换）一致；
  `bytes.Cut` 首个 `=`、无 `=` 跳过、同键后者覆盖、action/subsystem 字节比较均对应；settle 的 pending 改字节比较（Go string `==` 即字节比较）。新单测覆盖非 UTF-8 字节与重复 INTERFACE（手工改 m[20..24] 属性长度，正确）。
- 4f0bad3（确认）：`merge:` 前缀，仅把 9587d57 并入 b2h，无冲突改动。
- ff1a7f8 §90 ①②（确认）：`kernel_has_with` 只把 EOPNOTSUPP 当缺特性；`KITE_TC_REQUIRE_FEATURES=1` 时 panic；其余错误（含普通 ENOENT、无 errno）一律失败，单测覆盖三种分支。
  ENOENT→EOPNOTSUPP 映射只在 `clsact()`（ensure_clsact 文本等于 Go ENOENT 文本时）。
  备注（推断，非阻塞）：内核有 sch_ingress 而缺 cls_bpf 时，filter add 的未知分类器也是 ENOENT，现会直接失败而非跳过——在「要求全特性」语义下可接受；若想在此类内核上跳过，需在 filter 挂载那一步同样映射。
  §90 ①的另一半（在有 clsact/cls_bpf 的内核上带 `KITE_TC_REQUIRE_FEATURES=1 --ignored` 实跑并记 run id）仍未完成，合入 integrate 前置条件不变。③–⑥ 未处理（非阻塞，照旧）。
- 508d44b ReclaimNetlink（确认）：`link_by_index_request` = RTM_GETLINK、`NLM_F_REQUEST|NLM_F_ACK`、AF_UNSPEC ifinfomsg.index、IFLA_EXT_MASK=RTEXT_FILTER_VF（link_linux.go:1723-1733）；
  `exec_get_link`：0 条→ENODEV「Link not found」（LinkNotFoundError）、1 条→该链路、多条→「More than one link found」（:1735-1756）；`tc_link_exists_with` 把 Execute 的 ENODEV/ENOENT 与 LinkNotFound 视为不存在，
  与 tcLinkNotFound（tc_netlink.go:301-307）及 :141-147 的 `return nil` 一致；FilterList/FilterDel 接到 probe::tc 既有实现。
  偏差（推断，非阻塞）：Rust 对唯一一条回复不做 LinkDeserialize，Go 在该消息畸形时返回解析错误、Rust 视为存在；内核回复不会畸形，可在模块头登记即可。
- 复跑（确认，/tmp/wt-b1b @508d44b，CARGO_TARGET_DIR=/tmp/ck-target-r，-j1，非特权）：fmt --check 0；`-p core-ebpf-tc -p core-ebpf-probe --lib` tc 435 passed / 15 ignored，probe 98 passed / 5 ignored。未跑 sudo --ignored。

结论：**9587d57、4f0bad3、ff1a7f8、508d44b 通过 @508d44b**（§90 修改项 1 的特权实跑仍是合入 integrate 前置条件）。

## 92. R87b test/goref-dk@5c7c0d7（goref_dk2.rs DK14–DK17 差分）— 有条件通过：可入 test/ 分支，合入 integrate 前须满足下列前置（review-c）

审 1 个提交 5c7c0d7（叠在 18d0eb4），仅新增 native/core-ebpf/tc/tests/goref_dk2.rs（+429），无 Go 代码入仓，提交信息 Conventional（确认）。无 CK_GOREF_BIN 或无 KITE_EBPF_PRIV=1 时三个用例均 skip，`CK_GOREF_REQUIRED=1` 时缺驱动判失败（确认代码）。
- 已知每轮失败的 `new_namespace_error_matches_go`（DK16 文本差异）（判断，推断）：**不得以「必败」状态合入 integrate**。它是真实偏差（Go errno 文本 vs Rust io 文本），测试本身正确，
  但带 `CK_GOREF_REQUIRED=1` 的差分作业会被它常红，从而掩盖新回归。前置（二选一）：(a) 先合 B-DK16（delivery_prod.rs `TcNamespace::new` 及 `run_in_namespace` setns 的错误改 `go_errno_text`），使其转绿；
  (b) 暂加 `#[ignore = "B-DK16: open difference, see module header"]`，B-DK16 合入时同一提交去掉。推荐 (a)。test/goref-dk 分支上保持现状可以接受。
  另：该用例在线程内 `SYS_setresuid(1000…)` 只降本线程，线程结束即丢弃，不污染其它用例（确认）；uid 1000 无需真实存在（推断）。
- udev 用例副作用（判断，推断）：可接受，但限于一次性 CI 机/VM：
  · /run/udev/control：仅在原本不存在时创建（空普通文件），Drop 中删除，目录也只在原本不存在时 remove_dir；已存在（真 udevd 的套接字）时不触碰、跳过 absent 组合。panic 展开时 Drop 会执行；被 SIGKILL 或 panic=abort 时会残留，
    残留期间 tc_udev_manages_network_namespace 在该主机为真 → 后续 TC 后端会等待 udev settle（最多超时）。
  · PID 1 netns 中 NETLINK_KOBJECT_UEVENT 组 2 组播：需 root，伪造的 `add net ckua…` / `block` 事件会被该主机上不带子系统过滤器的 libudev 监听者（NetworkManager、systemd-networkd 等）收到（发送者 uid 0、pid≠0 能通过 sd-device 的凭据检查），
    名字均为不存在的 ck* 接口，通常只是查找失败，但属于对宿主的可见副作用。
  · 要求：模块头写明「只在一次性 CI 机/VM 以 root 运行，勿在开发机或运行 kite 的设备上跑」；建议再加一道显式开关（如 `CK_DK2_HOST_UDEV=1`，未设时 skip udev_settle_matches_go）。非阻塞，但建议与 B-DK16 同批。
  · 时序：Rust 侧以 `elapsed < 250ms` 判定 settle（等待 300ms），负载高时可能抖动（推断，非阻塞，可放宽到 280ms 或用 wait 返回值）。
- **合入前置条件（确认）**：B-U8（9587d57）把 `tc_udev_added_interface` 改为返回 `Vec<u8>` 后，test/goref-dk 中 goref_dk.rs:155 `hex(n.as_bytes())` 无法编译（`Vec<u8>` 无 `as_bytes`）。
  test/goref-dk 与含 B-U8 的分支（b1b-b2h 或 integrate）汇合时，必须在同一 merge 或紧随其后的提交中改为 `hex(&n)`，否则 tc 集成测试整体编译失败。goref_dk2.rs 本身不调用该函数，不受影响。
- 本节未复跑 goref_dk2（无 CK_GOREF_BIN 驱动、需 root）；DK14–DK17 0 差异与负对照结果取自 verify2 的报告（未独立复现）。

结论：**5c7c0d7 有条件通过 @5c7c0d7**：测试逻辑与 tc_udev.go / tc_namespace.go 对照合理；合 integrate 前置 = ① `hex(&n)` 修正；② B-DK16 修好或 DK16 用例临时 `#[ignore]`；③ 模块头补「仅一次性 CI 机运行」说明（建议加开关）。

## 93. R1 wip/fix/b1b-u8@3a57509（B-DK16）、wip/feat/b1b-b2h@1e6507f（merge u8+DK16）— 通过 @3a57509 / @1e6507f（review）

- 3a57509 命名空间错误文本（确认）：对照 vishvananda/netns v0.0.5（sing-ebpf 57b271b go.mod:14；模块缓存取得）netns_linux.go:35-37 `Set` = `unix.Setns`、:41-45 `New` = `unix.Unshare` 失败直接 `return -1, err`、
  :101-105 `GetFromPath` = `unix.Open` 失败直接返回——三处均为裸 `unix.Errno`，文本即 Go `Errno.Error()`。sing-ebpf runtime/tc_namespace.go:25-43 `NewTCNamespace` 只在外层 `E.Cause(err, "create TC socket-assignment network namespace")`，
  :103-107 `runTCNamespaceThread` 的 `netns.Set(target)` 错误不包装原样返回。Rust `last_errno()` = `go_errno_text(errno)`，`TcNamespace::new` 的 unshare/open 与 `run_in_namespace` 的 setns 三处全部替换，errno 保留，无遗漏（确认 grep）。
  Go `Get()` 打开 `/proc/<pid>/task/<tid>/ns/net`，Rust 打开 `/proc/thread-self/ns/net`：同一对象，失败时文本只有 errno，无差异（推断）。errno=0 时两边都是 "errno 0"（确认 go_errno 表）。
- 3a57509 sysctl 文本（确认）：tc_delivery.go:97 `os.ReadFile`、:104 `os.WriteFile(path, v, 0o644)`（及 tc_isolated_delivery.go:252 同一 ReadFile）的错误是 `*fs.PathError`「<op> <path>: <errno 文本>」；
  Rust `path_err` 按 open/read/write 分 op，open 用 `O_WRONLY|O_CREAT|O_TRUNC` + 0o644 与 Go OpenFile 一致；errno 保留，`tc_optional_sysctl_unavailable` 按 errno（ENOENT/EACCES/EPERM/EROFS）判断不受文本改动影响
  （Go `os.ErrInvalid` 不匹配任何 Errno，Rust 不列 EINVAL 正确）。
  非阻塞偏差（推断）：① Go `os.WriteFile` 还会返回 `close <path>: …`（f.Close 错误），Rust 丢弃 close 错误；procfs 写错误在 write(2) 即返回，实际不可见。② `read_to_string` 对非 UTF-8 内容报 "stream did not contain valid UTF-8"（errno None），
  Go 不校验；sysctl 文件是 ASCII，不可见。③ `last_errno_for_test` 用 `libc::__errno_location`，仅 cfg(test)，bionic 目标上不存在该符号——CI 不在 Android 目标跑单测，可接受，日后可改为纯函数 `errno_error(n)`。
  ④ `random_bytes`（getrandom）仍用 Rust io 文本，已在 B-NB 余项，照旧。
- 单测（确认）：`dk3_sysctl_errors_are_go_path_errors`（ENOENT「open <p>: no such file or directory」、对目录写 EISDIR「open <d>: is a directory」，errno 同断言）；
  `dk16_new_namespace_error_is_go_errno_text`（非 root 时走 Err 分支断言完整文本；root 时只断言 `last_errno_for_test(EINVAL)`）；dk15 改为 `== "invalid argument"`。注释带上游 文件:行号。
  建议（非阻塞）：补一条 `read_sysctl_file(<目录>)` → `read <d>: is a directory`，覆盖 read op 分支。
- MIGRATION.md（确认）：新增「B-DK16」节，写决定 + NetProxy 参考（sing-ebpf 57b271b、netns v0.0.5 行号）+ 理由，登记 dk15 断言变更与两条新增用例；用例数与意图不变，无删除/跳过。
- 1e6507f（确认）：`merge:` 前缀，父 508d44b + 3a57509，merge-base 9587d57；`git merge-tree --write-tree 508d44b 3a57509` 的树 = 1e6507f 的树（3347a5c），即无手工冲突解决；
  508d44b→1e6507f 的 diff 与 9587d57→3a57509 逐行相同（仅 delivery_prod.rs blob 索引不同）。b2h 新增代码中无其它 unshare/setns/open 用 Rust io 文本（grep 确认；interface_lock / routing lock / rtnl_monitor 的 io 文本不属 DK16 范围）。
- 零 Go（确认）：3a57509、1e6507f 的 `git ls-tree -r` 中 `\.go$|go\.(mod|sum)$` 均为 0。提交身份 fk-box bot、Conventional、无 Co-authored-by、无本机路径（确认）。
- 复跑（确认，CARGO_TARGET_DIR=/tmp/ck-target-r，-j1，非特权 uid 1000）：两处 `cargo +stable fmt --all --check` 0；`cargo +stable test -p core-ebpf-tc --lib`：@3a57509 412 passed / 9 ignored，@1e6507f 437 passed / 15 ignored（= §91 的 435 + 2 新用例）。
  未跑 sudo --ignored；Go 参照复跑 goref_dk2（DK16 0 差异）归 verify V2，本节未独立复现。

结论：**3a57509 通过、1e6507f 通过**。必改项：无。§92 前置 ②(a)「先合 B-DK16」由 3a57509 满足（待 V2 用 Go 参照确认 DK16 0 差异）；b2h 合入 integrate 仍以 §90 ① 特权实跑 run id 为前置。

## 94. R3 ci/tc-privileged-ignored@74853c1（release.yml 特权 tc 加 KITE_TC_REQUIRE_FEATURES=1 步骤）与 §90 ① 实跑 run 52934222524（wip/ci/b2h-privileged-tc@b617033）— 74853c1 通过；§90 ① 未满足（b2h 2 个特权用例失败，须 b1b 修）（review）

- 前提更正（确认，看 74853c1 与 08308ad 的 release.yml）：`core-ebpf-privileged-tc` 的「Privileged core-ebpf-tc tests (sudo)」与 core-ebpf 作业的「TC runtime tests (privileged, sudo)」**本来就带 `-- --ignored`**，
  b2h 的 delivery_hook_prod / delivery_handles_prod 特权用例在任何含它们的分支上都会跑（run 52934222524 两个作业里都跑了）；缺的只是 `KITE_TC_REQUIRE_FEATURES=1`（缺特性时 panic 而非静默 return）。第十二轮交接里「不带 --ignored」不准确。
- 74853c1 本身（确认）：新增一步，`working-directory: native/core-ebpf`、env `KITE_TC_REQUIRE_FEATURES=1`，经 `sudo -E env KITE_EBPF_PRIV=1` 传入测试进程；模块文件不存在时 notice 并 0 退出（integrate@08308ad 上无害）；
  `/boot/config-$(uname -r)` 无 `CONFIG_NETKIT=y` 时 `--skip hp2_hp4_netkit_links`（NETKIT 是 bool，只判 `=y` 正确；config 缺失时 grep 失败→走 skip 分支，也安全）；`set -euo pipefail` + tee 保留 cargo 退出码；
  `^test result: ok\. [1-9]` 防止过滤器零匹配假绿。`"${skip[@]}"` 空数组在 bash 5 + `set -u` 下可用。过滤器 delivery_hook_prod / delivery_handles_prod 是子串，匹配 `delivery_*_prod::tests::*`（确认用例路径）。零 Go、Conventional、身份正确（确认）。
  非阻塞建议：① 同一批特权用例已在前一步无开关跑过一次，可改为直接给前一步加该 env（省一次编译外的重复执行），或保留但给新步加 `if: ${{ !cancelled() }}`——本次前一步失败导致新步 skipped，看不到「要求全特性」下的结果。
  ② ubuntu-24.04-arm 是否 `CONFIG_NETKIT=y` 本 run 未打印出来（步骤被跳过）；r2 的现象（见下）推断该内核能建 netkit 对。
- run 52934222524 结果（确认，job 163884249009 / 163884248863 日志）：core-ebpf-privileged-tc 与 core-ebpf 两个作业的特权 tc 步骤都是 `13 passed; 2 failed`：
  hp2_hp4_netkit_links、hp3_netns_link、hp5_hp6_filters_in_and_out_of_the_namespace、r4_attachment_close_over_netlink、dk16_new_namespace、dk17 等通过；失败两条：
  1. `delivery_hook_prod::tests::hp7_probe_peer_on_veth`：`k.probe_peer(...)` 返回「TC peer probe frame was not received」（delivery_hook_prod_tests.rs:326）。
     **根因（代码确认，运行未复现）**：delivery_hook_prod.rs `sockaddr_ll()` 写 `a.sll_protocol = PEER_PROBE_PROTOCOL.to_be()`，注释称「unix.SockaddrLinklayer.Protocol goes through htons」——不对。
     sing-ebpf 57b271b 锁定 golang.org/x/sys v0.50.0，unix/syscall_linux.go:450-461 `sa.raw.Protocol = sa.Protocol`，**不做 htons**；tc_redirect_peer_probe.go:66 的 `protocol = NativeEndian.Uint16({0x88,0xb5})` 本身已是网络序的内存布局。
     Rust 多一次 `to_be()` 后 bind/sendto 的协议在内存里是 b5 88（0xb588），AF_PACKET 套接字按 0xb588 过滤，帧的 EtherType 是 0x88b5（frame[12..14] 用 to_ne_bytes 正确；BPF 程序 asm/src/probes.rs:59-73 的比较值也正确），
     所以经 bpf_redirect_peer 回到 peer 的帧收不到。**必改**：`a.sll_protocol = PEER_PROBE_PROTOCOL;`（不转序），删掉错误注释，并加一条纯单测断言 `sockaddr_ll(i).sll_protocol.to_ne_bytes() == [0x88, 0xb5]`（注 x/sys unix/syscall_linux.go:455、tc_redirect_peer_probe.go:66,102）。
  2. `delivery_handles_prod::tests::r2_failed_candidates_leave_nothing`：错误文本是「TC eBPF program is unavailable」，断言 `contains("netkit")` 失败（delivery_handles_prod_tests.rs:80）。
     判断（推断，依据确认的上游代码）：这是**用例对环境的假设错误**，不是移植偏差。tc_isolated_delivery.go:60-82 `selectTCDeliveryLink` 用 `E.Errors(preferredErr, fallbackErr)`，sing exceptions/multi.go:23-33 按 `Error()` 文本去重、只剩一条时原样返回；
     在能建 netkit 的内核上 netkit 与 veth 两个候选都在挂 filter 时以同一文本失败，合并后只剩「TC eBPF program is unavailable」；只在不能建 netkit 的内核（本沙箱）里 netkit 错误才带 "netkit"。
     上游同一性质的用例 tc_delivery_link_netns_test.go:346-367 只断言 contains「TC eBPF program is unavailable」。**必改**：去掉 `contains("netkit")`，或改为「仅当 netkit 候选失败于建对时」才断言（例如先探测能否建 netkit 对）；不得 `#[ignore]` 或删除用例。
  另：§93 的 3a57509 / 1e6507f 结论不受影响（这两条失败与 DK16 文本无关，确认改动范围）。
- 由此（确认）：§90 ① 未满足——b2h（含 1e6507f）**不能合入 integrate/ebpf**；修好上述两条后在同一 wip/ci 分支（或 b2h + 74853c1）重新 workflow_dispatch，要求两个特权 tc 步骤与新 REQUIRE 步骤全绿并记 run id。
  74853c1 本身可与批 18 或 b2h 同批合入（在 integrate 上为 notice 空跑，无害）。

结论：**74853c1 通过**（建议①非阻塞）。**§90 ① 不通过 @b617033（run 52934222524）**：必改 = hp7 的 `sll_protocol` 去掉 `to_be()` 并加单测；r2 去掉环境相关的 `contains("netkit")` 断言；修后重跑特权作业记 run id，再审增量。

## 95. R2 test/goref-dk-pre@f4ecffb（§92 前置 ①③ 补丁）与 merge 89409d0 — 通过 @f4ecffb（review）

- 89409d0（确认）：`merge:` 前缀，父 5c7c0d7 + 3a57509；`git merge-tree --write-tree 5c7c0d7 3a57509` 的树 = 89409d0 的树（4ebc07d），无手工冲突解决。
  相对 integrate/ebpf@08308ad 只多出 9587d57、3a57509、5c7c0d7、89409d0、f4ecffb（`git log f4ecffb ^integrate/ebpf`），即 I1 合本分支会同时带入 B-U8 + B-DK16（均已审：§91、§93）。
- f4ecffb ①（确认）：goref_dk.rs:155 `hex(n.as_bytes())` → `hex(&n)`（`Vec<u8>` 解引用为 `&[u8]`），tests/ 下无其它 `tc_udev_added_interface` 调用。
- f4ecffb ③（确认）：goref_dk2 模块头写明 udev_settle_matches_go 改宿主 /run/udev/control、向 PID 1 netns 组播伪 libudev 消息、只在一次性机器跑；`CK_DK2_HOST_UDEV=1` 才执行，否则 eprintln 原因后早退（在 `setup()` 之后判断，
  `CK_GOREF_REQUIRED=1` 下也只跳过该用例，模块头已说明）；用例未删、未 `#[ignore]`。DK16 段改为「B-DK16 后两边文本相等」。
- §92 ②（确认）：本节在 f4ecffb 上用 verify 重建的驱动（/workspace/work 下 ck-goref-review/bin/goref-delivery.test，08:48 构建）以 root + `KITE_EBPF_PRIV=1 CK_GOREF_REQUIRED=1` 跑 goref_dk2：
  namespace_matches_go（16 轮）与 new_namespace_error_matches_go 均 ok，udev_settle_matches_go 打印 skipped（未设 CK_DK2_HOST_UDEV）——DK16 0 差异，独立确认。
  goref_dk（DK6–DK13）未能复跑：该驱动的 `CKDIFF=delivery` 读到 `udev …` 直接 PASS 退出（推断 V1 重建时 dk 驱动尚未编入），属仓库外驱动问题，不影响本提交结论；交 verify V1/V2 复跑。
- 复跑（确认，CARGO_TARGET_DIR=/tmp/ck-target-r，-j1）：`cargo +stable fmt --all --check` 0；`cargo +stable test -p core-ebpf-tc --test goref_dk --test goref_dk2` 编译通过，无驱动时 2 + 3 用例 skip-ok。零 Go（ls-tree 0）、身份/Conventional 正确。
- 非阻塞：goref_dk.rs:27-31 模块头仍写「Open difference (DK13) … fails until the parser keeps the bytes」，B-U8 后已过时，建议照 goref_dk2 的写法改成「found … B-U8 keeps the bytes」（可在 I1 后的小提交里做）。
- 给 integrate（确认）：f4ecffb 与 integrate@08308ad 在 native/concordd/tests/MIGRATION.md 末尾冲突（两边各追加），解法 = 保留两边：N-P4/N-P3b 行留在原表，B-DK16 节放其后（与 wip/ci/b2h-privileged-tc@b617033 一致）；合后需重跑 tc 测试编译。

结论：**89409d0、f4ecffb 通过 @f4ecffb**；§92 前置 ①②③ 均已满足，test/goref-dk-pre@f4ecffb 可作为 I1 批 18 的合入对象（同时带入 wip/fix/b1b-u8@3a57509）。

## 96. R4 wip/feat/b1b-b2r@b7dcac3（B2-R 第 3 部分：生产 ReconcileOps，O1–O9）— 有条件通过 @b7dcac3（review）

审 1 个提交 b7dcac3（父 1e6507f），新增 tc/src/dataplane_ops_prod.rs（+292）、dataplane_ops_prod_tests.rs（+358）、lib.rs 一行；行为清单 O1–O9 在模块头，每条一单测并注上游 文件:行号；零 Go、身份/Conventional 正确（确认）。
- O1（确认）：internal/core/tc.go:1269-1311 `LocalEgressProgramFD/SharedIngressProgramFD` 按 framing 取 tcProgramLocalEgressEthernet/RawIP、tcProgramSharedIngressEthernet/RawIP，:1424-1435 `programFD` 对 nil 后端/未加载程序返回 -1、
  否则置 `programsExposed = true`；Rust `role_programs` 用 TC_LOCAL_ETHERNET/TC_LOCAL_RAW_IP/TC_SHARED_ETHERNET/TC_SHARED_RAW_IP，`TcBackend::program_fd`（backend.rs:211-216）同样只在拿到 fd 时置 programs_exposed；关闭后端 → -1。
  ICMP echo-reply fd 恒 None（`ICMP_ECHO_REPLY_ENABLED=false`，模块头登记为推断偏差：本移植未加载 icmp_echo_reply 对象，等价于 Go 无该对象的后端）——可接受，需在后续加载该对象时一起改。
- **O1/O4/O7 偏差（确认代码，影响推断）**：Go 只在真正要挂 filter 时才读 fd（tc_dataplane.go:710-760 `role.local && localFilter == nil` 等分支内调用 `LocalEgressProgramFD(...)`；:497-540 attach 同理），
  Rust 在 `update_attachment` / `attach` 一开始就 `role_programs()` 把 local+shared 两个 fd 都读出，于是「只挂 local」「filter 已存在」「随后因改号/源 MAC 策略提前失败」等情况下也会把 `programs_exposed` 置真。
  programsExposed 在 Go 里决定 TCP SOCKMAP 注册遇 EOPNOTSUPP 时能否回退到 direct 监听程序（tc.go:824、:955 `cannot replace exposed TC listener programs`）。B6（TcBackend RegisterTCP/UDPListener 接 SOCKMAP）接线后这会变成可见差异。
  **必改（在 B6 合入前，非本提交阻塞）**：按需读 fd——把 `RolePrograms` 改为惰性（例如传 `&TcBackend` + framing，由 attach/update 在各分支内取），或给 `update_interface_attachment`/`attach_tc_interface_with_lock` 传取 fd 的闭包；
  加单测：只挂 local 角色、已挂 filter 的 update、因改号失败的 update 之后 `programs_exposed` 与 Go 一致。
- O2/O3/O5/O6/O9（确认）：link_lookup / filter_attached / ReclaimNetlink 均转到既审实现（§91）；filters_attached / clear_stale_attachments 带平面 priority 与 ICMP=false；
  reset 对应 tc_dataplane.go:949-958（closeFilters 顺序 sharedICMP→shared→localICMP→local，:1006-1020；`closeLinks` 只有 TCX，本移植不做），全部成功才清 attachmentType，role 不动，单测含 EBUSY 失败保留类型与 filter；
  isolated_reply_mtu 与 tc_isolated_delivery.go:26-47 一致（65535 起、跳过空名与不存在、只取正 MTU、无则 1500、其它错误原样返回）。
  小偏差（推断，非阻塞）：`ProdReconcileNetlink::link_mtu` 用 `TcError::kernel(e.message)` 丢了 errno，Go 原样返回 netlink 错误；建议保留 errno。
- O7（确认）：attach 用平面 backend/policy/priority 调 `attach_tc_interface_with_lock`；`(None, Ok)` 分支返回「TC eBPF interface lock is unavailable」，与 tc_dataplane.go:469-471 文本一致且实际不可达；失败时释放自有锁、返回残留，单测覆盖改号「changed while attaching」（:462-464）。
- O8（确认 + 推断）：无命名空间就地执行，有则 `TcNamespace::with`（新线程 setns，tc_namespace.go:62-126），关闭后「file already closed」、setns 失败「invalid argument」（B-DK16 文本）且块不执行，单测覆盖。
  `AssertSend` 的 `unsafe impl Send`：调用线程在 scoped join 中阻塞，块不会被两个线程同时使用，无数据竞争（推断，论证成立）；但若块内用 thread_local!，读到的是新线程的 TLS（语义差异，非 UB）。
  建议（非阻塞）：测试 fake 改为 `Arc`/`Mutex` 后把 `ReconcileOps::in_namespace` 的参数收紧为 `&mut (dyn FnMut() -> … + Send)`，去掉 unsafe；`production_parts_are_send` 编译期检查保留。
- 复跑（确认，CARGO_TARGET_DIR=/tmp/ck-target-r、CARGO_INCREMENTAL=0、-j1、非特权）：fmt --check 0；`cargo +stable test -p core-ebpf-tc --lib` 447 passed / 15 ignored（= §93 的 437 + 10 个 O 用例）。第一次编译被 OOM 杀（SIGKILL，本机 /tmp 占内存），关增量后重跑通过。
- 依赖（确认）：b7dcac3 基于 1e6507f，继承 §94 的两个特权失败（hp7 `sll_protocol`、r2 断言）；b2r 与 b2h 一样在 §94 必改项修完、特权作业全绿前不得合入 integrate。

结论：**b7dcac3 有条件通过 @b7dcac3**：可继续在其上叠 TcDataPlaneOps / StartSteps；条件 = programs_exposed 惰性读 fd 在 B6 接线前修好并加单测；§94 必改项同样适用。其余为非阻塞建议。

## 97. R4 增量 wip/feat/b1b-b2r@0c1a3fe（B5 HostAddressBackend：TCBackend.UpdateHostAddresses，HA1–HA7）— 通过 @0c1a3fe（review）

审 1 个提交 0c1a3fe（父 b7dcac3），新增 tc/src/host_policy.rs（+184）、host_policy_tests.rs（+337），backend.rs `update_host_addresses`、sys.rs `FdHostAddressMaps`、`SharedTcBackend` 实现 reconcile 的 `HostAddressBackend`；行为清单 HA1–HA7 每条一单测注 文件:行号；零 Go、Conventional（确认）。
- HA1–HA3（确认，对照 internal/core/policy_runtime.go:365-410 `replaceHostAddressMap`）：added 按 next 顺序、removed 按 current 顺序；先全部 Update(UpdateAny, 1) 再 Delete；
  Delete 的 ENOENT/ErrKeyNotExist 忽略（Rust `e.0 == ENOENT`，cilium 的 ErrKeyNotExist 即 ENOENT）；add 失败只删本次已加的；delete 失败重加已删 + 删全部 added；
  文本「update: …」「delete: …」走既审 `cilium_map_error`；回滚错误按 sing `E.Errors`（ExpandAll + 按文本去重、单个原样、多个「(a | b)」，exceptions/multi.go:23-33）合并，再 `E.Cause(…, "rollback added host addresses" / "rollback host address update")`。
- policyRollbackError（确认，map.go:442-465）：`Error()` = `errors.Join(update, rollback)` 即换行连接，Rust `"{update}\n{what}: {r}"` 一致；`policyRollbackFailed` 用 errors.As，sing causeError 有 `Unwrap`（cause.go:12），
  故 IPv4/IPv6 外层 `E.Cause` 后标记仍可见——Rust `cause()` 保留 `rollback_failed`，一致。
- **偏差（确认上游、决定合理）**：Go 在回滚全部成功（或首个 add 即失败、无可回滚）时仍调用 `E.Cause(nil, …)`，sing error.go:29-33 对 nil 直接 panic——即上游任何一次 map 写失败且回滚干净都会让进程崩溃。
  Rust 改为返回更新错误本身、不打回滚标记（= `policyUpdateError(err, nil)` 的本意，map.go:455-458），模块头写了「决定 + NetProxy 参考 + 理由」，单测 `ha2_first_add_failure_has_no_rollback_mark`、`ha3_delete_failure_rollback_ok` 覆盖。
  此时 map 与记录一致，不失效后端是正确选择（推断）。建议（非阻塞）：把这条也登记到 MIGRATION.md 或 docs 缺口表，便于日后对照上游修复。
- HA4（确认，:342-363）：IPv4 先；IPv6 失败后用 (next4→current4) 回滚 IPv4，回滚失败「rollback TC eBPF IPv4 host addresses: …」换行连接并打标记；文本前缀「update TC eBPF IPv4/IPv6 host addresses」一致。
- HA5–HA7（确认，tc.go:1198-1266）：容量 4096 检查在加锁与 `requireUsable` 之前；替换失败且回滚失败 → `invalidate("host address policy", err)`，否则原样返回；成功后记录列表、HOST_IPV4 = 1<<16 / HOST_IPV6 = 1<<17 仅对非空族置位并发布控制；
  发布失败 → 用 (next→previous) 还原 map，还原失败则以「发布错误\n还原错误」失效后端，否则恢复列表与 flags 并返回发布错误。
  已登记偏差（推断，可接受）：失效时 Go 的 control.Flags 仍是新值，Rust 的共享 `TcControlState::update` 已回到旧值，disable 写入带旧 host flags；Enabled=0，数据路径关闭，两者等价。
  小偏差（推断，非阻塞）：`TcError::kernel(e.message)` 丢失 errno（Go 错误链可 errors.Is）；Go 对 nil 后端先返回 errBackendClosed，Rust 无 nil 后端，不适用。
- FdHostAddressMaps（确认）：键长转换失败报 EINVAL（不可达），value `1u8`、flags 0 = BPF_ANY。aya 拆分里 tc_host_ipv4/6 以 fd 进入 `LoadedTc.host_addresses`，load/aya_load/测试桩同步补字段。
- 复跑（确认，CARGO_TARGET_DIR=/tmp/ck-target-r、CARGO_INCREMENTAL=0、-j1、非特权）：fmt --check 0；`cargo +stable test -p core-ebpf-tc --lib` 456 passed / 15 ignored（= §96 的 447 + 9 个 HA 用例）。
  本机内存紧张，带调试信息编译两次被 OOM 杀，第三次用 `CARGO_PROFILE_DEV_DEBUG=0` 通过（只影响调试信息，不影响测试语义）。

结论：**0c1a3fe 通过 @0c1a3fe**（无必改项）；b2r 整体合入仍受 §94 必改项与 §96 条件约束。

## 98. R5 fix/netproxy-r13-ebpf-cross-key@8805b37（caf1675 N1-a、8805b37 N1-e，基于 integrate@08308ad）— 通过 @8805b37（review）

- caf1675（确认，对照 NetProxy dfa0788 src/netproxyd/internal/inbound/ebpf.go:13-48）：新增 `settings::validate_ebpf`，在 POST `a=settings` 的逐键校验之后、任何写入之前，只要本次写入含 `EBPF_` 键，就以「写入后的设置」
  （本次行优先、后写覆盖前写，否则取 settings.ini 现值）检查：本机与共享都关 → 「本机或共享网络至少需要启用一条 eBPF 数据路径」（:14-17）；共享开且接口列表按空白切分后为空 → 「启用共享网络时至少需要一个下游接口」（:46-48），先后顺序同 Go。
  文本逐字等于 NetProxy（确认）。空值读作 settings.def 默认（本机 1、共享 0、接口 wlan2），与 gen.rs 读法一致（推断，依据代码注释与单测）；
  sing-box option/ebpf.go:78-83 `EffectiveEnablement`「两者皆未设 = 本机开」与此等价，而「只设其一则另一者视为关」在 kite 不出现（设置总有默认值，推断）。
  ebpf.go:28-30 cgroup 路径检查未移植，提交内写了「决定 + 理由」（面板不能编辑 EBPF_LOCAL_CGROUP_PATH，移植后会卡住此后所有数据平面修改；核心仍拒绝），接受；属 N1-b，留主代理定。
  ebpf.go:51-54「下游接口名称不能为空」在 kite 不可达（按空白切分不产生空名，确认）。
  单测 `ebpf_cross_key_checks_follow_netproxy` 覆盖默认、两关、单开、空白接口、空值=默认、共享关不看接口、两错先报 path；API golden 两条（400 + NetProxy 文本，{"ok":false,"error":…} 与既有 golden 同形）。
  非阻塞（推断）：同一请求同时有逐键错误与跨键错误时，kite 先报逐键错误，NetProxy 先报 path_required（validateEBPF 第一条）；仅影响多错时的报错次序。
- 8805b37（确认，对照 inbound/config.go:270-285、:301-305，filters.go:12-17）：本机开时先 `validateRootUsers`（root_policy=include、名单非空且不含 0）再 `validateAppFilters`；
  冲突文本改为 NetProxy 原文「共用应用策略与原生 package/user 筛选冲突，请关闭应用策略或清理原生筛选」；Root 检查从 root_policy 的 include 分支挪到 app 冲突检查之前，条件不变；单测覆盖两错先报 Root、APP_MODE=proxy 也算分应用；docs/ebpf-config.md 同步。
  建议（非阻塞）：Root 文本仍是 kite 版「…需在 include-android-user 中包含…」，NetProxy 为「…需在原生 include_android_user 中包含…」；若按「文本照 NetProxy」一致处理应同改，或在 docs 写明保留 kite 键名的决定。
  另（推断，非阻塞）：NetProxy 的 validateSection 先跑 EBPFOptions→validateEBPF 再查 Root/App；kite 的 fake6 检查是 kite 自有项，现排在 Root/App 之后，无对应上游次序，可不动。
- 零 Go（ls-tree 0）、身份/Conventional、无本机路径（确认）。
- 复跑（确认，native/concordd，CARGO_TARGET_DIR=/tmp/ck-target-r、CARGO_INCREMENTAL=0、CARGO_PROFILE_DEV_DEBUG=0、-j1）：`cargo +stable fmt --check` 0；`cargo +stable test --bins`：debug 下 `yaml alias_bomb_is_refused` 被本机 OOM 杀（CI 为 --release，b1b-np 本地同样 --skip，非本提交引入），
  `--skip alias_bomb_is_refused` 后 123 passed、含 `settings::tests::ebpf_cross_key_checks_follow_netproxy` 与 gen 各用例。tests/api.rs golden 未本地跑（CI 在打包二进制上跑），仅核对文本。

结论：**caf1675、8805b37 通过 @8805b37**（无必改项；Root 文本是否照 NetProxy 由主代理定）。

## 99. R6 wip/feat/b1b-b2h@af365d1（§94 必改项修复）与 §90 ① 重跑 run 52937211845（wip/ci/b2h-privileged-tc@7dd637a）— 通过；§90 ① 满足（review）

- af365d1（确认）：`sockaddr_ll()` 改为 `a.sll_protocol = PEER_PROBE_PROTOCOL`（不转序），注释引 x/sys v0.50.0 syscall_linux.go:450-458 与 tc_redirect_peer_probe.go:102；
  纯单测 `hp7_probe_frame` 新增 `sockaddr_ll(5).sll_protocol.to_ne_bytes() == [0x88, 0xb5]` 及 family/ifindex 断言。r2 删除环境相关的 `contains("netkit")`，保留「TC eBPF program is unavailable」与无残留链路两项断言，
  与上游 tc_delivery_link_netns_test.go:347-367 同强度；用例未删、未 `#[ignore]`。父 1e6507f，3 文件 +9/−3；零 Go、Conventional、身份正确。
- 7dd637a（确认）：`merge:` 前缀，父 b617033 + af365d1；`git merge-tree --write-tree` 结果树 = 7dd637a 的树（c987e99），无手工冲突解决，相对 b617033 只多 af365d1 的 3 文件改动。
- run 52937211845（确认，workflow_dispatch，head 7dd637a）：panel、concordd、core-ebpf、core-ebpf-ext、core、core-ebpf-privileged-tc 全部 success（读取时 build 作业仍在跑，与特权验证无关）。
  core-ebpf-privileged-tc（job 163894235990）：runner 内核 `CONFIG_NET_SCH_INGRESS=m`、`CONFIG_NET_CLS_BPF=m`、`CONFIG_NETKIT=y`，故未跳过 netkit 用例；
  「Privileged core-ebpf-tc tests (sudo)」15 passed / 0 failed（含 hp7_probe_peer_on_veth、r2_failed_candidates_leave_nothing）；
  「Delivery hook / handle kernel steps (sudo, KITE_TC_REQUIRE_FEATURES=1)」6 passed：r2、r4_attachment_close_over_netlink、hp2_hp4_netkit_links、hp3_netns_link、hp5_hp6_filters_in_and_out_of_the_namespace、hp7_probe_peer_on_veth。
  core-ebpf 作业的「TC runtime tests (unprivileged/privileged, sudo)」与 Format 步骤同样 success（含 af365d1 的新断言与 rustfmt）。本节未在本机重编（本机无 clsact/cls_bpf/netkit，且内存紧张），以 CI 结果为准。
- 由此（确认）：§90 ①「在有 clsact/cls_bpf 的内核上以 KITE_TC_REQUIRE_FEATURES=1 跑 --ignored delivery_hook_prod delivery_handles_prod，HP5–HP7 真跑通并记 run id」已满足，run id = 52937211845；§94 两条必改项已修。

结论：**af365d1、7dd637a 通过**；**b2h@af365d1 满足合入 integrate/ebpf 的 §90 ① 前置**（I2 可做，建议与 ci/tc-privileged-ignored@74853c1 同批合入，使 integrate 上 REQUIRE 步骤常驻）。
§90 ③–⑤、§91 非阻塞项仍照旧挂在 B8。b2r（基于 b2h）另受 §96 条件约束。

## 100. R7 fix/netproxy-r13-n1d@37b8b9d（N1-d d1：packages.list 读失败使 eBPF 生成失败，基于 integrate@08308ad）— 通过 @37b8b9d（review2）

范围：1 提交，仅 native/concordd/src/gen.rs（+59）。

对照 NetProxy dfa0788：
- `BuildWithResolver`（src/netproxyd/internal/inbound/runtime.go:150-170）：validateOuter → validateSection（含 Root 用户 config.go:279-281、分应用冲突 config.go:283-284）→ 仅 `local && !Desktop && App.Enabled` 时 resolveApplications，失败即 `return BuildResult{}, err`（确认）。
- `resolvePackageUIDs`（applications.go:113-127）：refs 为空直接返回空表不调包服务；任一用户 list 失败整体失败（确认）。`parsePackageUIDCommandResult`（:152-159）文本「读取 Android 用户 %d 的应用 UID 失败: …」（确认）。
- 37b8b9d：eb_spec 仅在本机开、名单非空时 `File::open(pkg_list)` 失败记 `pkg_list_err`；ebpf_listener 在 include-android-user 冲突、fake6、Root 策略检查之后返回该错误（gen.rs:1161-1165）。顺序与 NetProxy validateSection→resolve 一致（确认）。只共享/空名单不报错，与 runtime.go:166-167、applications.go:114-116 一致（确认）。文本改为「读取 Android 应用 UID 失败: <路径>: <io 错误>」，因 concordd 读 packages.list 而非逐用户 `cmd package`，属来源适配（推断，可接受）。

验证（确认）：
- `cargo fmt --check`（native/concordd）过；`git ls-files` 零 Go。
- `cargo test --bins gen_`（dev，CARGO_INCREMENTAL=0、debug=0、-j1、/tmp/ck-target-2）：10 过 0 败，含新用例 gen_unreadable_package_list_fails_like_netproxy。
- 全量 `cargo test --bins`：124 个用例全部打印 ok，但测试进程在结束时被 SIGKILL（rc 137）；`--skip gen_` 时同样被杀、只跑 `gen_` 时 rc 0，故与本提交无关（确认）；推断是本机共享沙箱里其他代理/某个用例的 pid 文件交互所致，CI 上同作业在 run 52938241052 为绿。建议 integrate 合入后以 PR run 的 concordd 作业（release --bins）为准。

非阻塞建议：
1. `File::open` 只能捕获打不开；packages.list 是目录或读时出错时 open 成功、`apps.rs:127 read_text(..).unwrap_or_default()` 仍静默当空表。更彻底：让 `pkg_uids` 返回读错误（或此处直接 `fs::read`）（确认，边角）。
2. 出错时仍先 warn「未安装的应用已忽略」列出全部包名，是噪声；可在 `pkg_list_err.is_some()` 时跳过（推断）。
3. 用例中冲突检查断言 `assert_ne!(.., "pkg")` 偏弱，可改为 contains("include-android-user")（非必须）。

结论：通过 @37b8b9d，可进批次合入（与 fix/netproxy-r13-ebpf-cross-key 无冲突，见 N1 记录）。

## 101. R4 增量 wip/feat/b1b-b2r 345e29f / 91e4a5a / cc64d66（merge b2h、TC 命名空间 Arc 化、B4 ProdTcDataPlane S1–S8）— 只读审，有条件通过 @cc64d66（review2）

**未编译、未跑测试**（确认）：根盘约 1.1G、/tmp/ck-target-2 内无 core-ebpf-tc 产物，从零编 core-ebpf-tc 有撑满根盘的风险，且日额度已到 85%，按规则只做只读审。合入前须由 b1b/integrate 跑 CI 同命令 `cargo +stable test --release -j1 -p core-ebpf-tc`（含 dataplane_prod 的 S1–S8）并记 run id。

345e29f（merge wip/feat/b1b-b2h@af365d1 into b2r）：`git show --cc` 无冲突块，内容即 §99 已审的 af365d1（确认）。通过。

91e4a5a（delivery kernel/handles 共享 `Arc<TcNamespace>`，HookResource + Send）：
- `acquire_owned` = `acquire()` 后 `leak` 保留读锁，`OwnedNamespaceGuard::drop` → `release()`（readers-1 + notify_all），与 NamespaceGuard 同一把读锁，Close 仍会等它（ns:62-72 语义保持，确认）。重复 `enter_namespace` 会先 drop 旧 guard 再持新 guard，计数不漏（确认）。
- Send 安全：`run` 每次 `run_in_namespace` 起新线程 setns，进入状态不绑定调用线程，故 kernel 跨线程移动不改变所在 netns（确认）。sing-ebpf api.go:92-104「Namespace 由调用方持有且须长于 runtime」→ Arc 共享是合理替代（推断）。通过。

cc64d66（ProdTcDataPlane，对照 sing-ebpf 57b271b）：
- S1 `NewTCRuntime`（runtime/api.go:106-127）：priority 0→DEFAULT_TC_PRIORITY=1（api.go:18）；Go 的 `Backend == nil` 分支在 Rust 由 `Arc<TcBackend>` 类型排除（确认）。无命名空间走 cleanup「socket assignment requires a private listener namespace」（tc_dataplane.go:233-235，确认）。
- S2 `startTCDataPlane`（tc_dataplane.go:218-278）：顺序 reply MTU → 命名空间内起 policy routing → SetRoutingMark（错误包「set TC eBPF routing mark」，dataplane_start.rs:119）→ delivery → attach → UpdateHostAddresses，与 Go 一致（确认）。`TcBackend::set_routing_mark` → control.rs:146-152：mark 0「invalid TC eBPF routing mark」、require_usable、`update` 失败回滚，对应 tc.go:601-617（确认；回滚依赖 `update` 既有实现，§前节已审）。
- 命名空间：`NetlinkRouting` 每次调用新开 netlink socket（routing_netlink.rs:183-196），故 routing 的 ensure/healthy/close 必须在命名空间内执行；cc64d66 的 start（in_tc_namespace）、Close（parts.close 传 in_tc_namespace）、health（dataplane_health.rs:110 ops.in_namespace）、repair（dataplane_reconcile.rs:537）都包了命名空间（确认）。
- S3 `attachTCInterfaces`/`lockAndAttachInterface`（:280-351）：shared-only 且不存在跳过、按名排序、framing→锁→attach(lock_owned=true)（确认）。偏差：Go 把 attachTCInterfaces 找到的 link 直接传入，Rust `lock_and_attach` 再 `link_lookup` 一次（注释已说明）；两次查询间接口消失会报「Link not found」而非继续用旧 link、或拿到新 index（推断，窗口极小，非阻塞，建议把 finder 的 LinkInfo 直接传入）。
- S5 `SetNetworkGeneration`（api.go:73-90）：closed/closing→「TC eBPF data plane is closed」，后端错误直接返回，仅 private lookup 存在且代号不同才 repair（`private_generation()` 为 Some 即 privateLookup != nil，确认）。Go 先解锁再 repair；Rust `&mut self` 独占，无锁序问题（确认）。
- S6 diagnostics（:369-404）：已说明不带 `attachment`、`shared_redirect` 两个 selection（commit 与模块头登记「推断」）；另 Go icmpEchoReply 还看 `localICMPLink/sharedICMPLink`（TCX），TCX 不做故等价（确认）。建议把这两个缺项登记 MIGRATION.md 或 B6 前补 `shared_redirect`（ordinaryRedirect("interface_classification")/delivery.sharedRedirect），因为面板诊断会读它（推断）。
- S7 Close（:1108-1140）：交由已审 `DataPlaneParts::close`，顺序 Disable → attachments → retired → routing（命名空间内）→ delivery → backend（确认）。
- S8 Send：编译期断言（确认存在，未编译验证）。

问题：
1. **§96 必改项仍未修且范围扩大**（确认）：`lock_and_attach` 在 attach 前就 `role_programs(backend, framing)`，dataplane_ops_prod.rs:65-77 无条件读 local+shared 两个 fd → `program_fd` 置 programs_exposed；现在启动路径也会提前暴露（Go 只在真正挂 filter 时读，tc_dataplane.go:497-540/710-760）。B6 接线前必须改成按需取 fd 并加单测（同 §96 条件）。
2. 测试覆盖（确认，非阻塞）：S2–S4 只覆盖到第一个需要 clsact/私有命名空间的内核步骤失败为止，成功全路径（start 成功、repair 新建 delivery 用新 MTU）没有用例跑到；建议加 `#[ignore]` 特权用例（veth + 私有 netns），在 core-ebpf-privileged-tc 作业跑 `--ignored`，与 §90① 同法。
3. PlaneOps/ProdStartSteps 的 reply_mtu 只在本次调用内更新，repair 改的 MTU 是否写回 `plane.reply_mtu` 依赖 dataplane_reconcile（模块头已注明，推断与 Go 等价，需上面的特权用例证实）。

结论：345e29f、91e4a5a 通过；**cc64d66 有条件通过 @cc64d66（只读）**：条件 = ① CI 同命令编译测试全过并记 run id；② §96 programs_exposed 惰性取 fd（含本提交 lock_and_attach）在 B6 合入前修好并加单测；③ S6 缺项登记 MIGRATION.md。b2r 与 b2h 一同，在上述条件满足前不得合入 integrate。

## 102. R1 wip/feat/b1b-b2r@cc64d66 CI 同命令补 §101 条件① — 通过 @cc64d66（review）

审的 SHA：cc64d66（未改动，仅编译测试）。命令以 .github/workflows/release.yml（core-ebpf 作业，working-directory native/core-ebpf）为准。

本机（确认，CARGO_TARGET_DIR 独立、CARGO_INCREMENTAL=0、-j1、ckbuild 锁 2）：
- `cargo +stable test --release -j1 -p core-ebpf-tc`：lib 464 passed / 0 failed / 15 ignored；集成测试 goref_aya_load、goref_compile、goref_populate、goref_prepare_tc、goref_rtnl 各 1 passed；doctest 0。合计 469 passed / 15 ignored，rc 0。
  （与 §97 的 456 passed 相比多 8 个，为 cc64d66 的 dataplane_prod S1–S8 等新增用例，推断。）
- `cargo +stable fmt --all --check`：rc 0。

CI（确认）：PR #36 / 该分支此前无 cc64d66 的 run（release.yml 只在 tag、PR→main、dispatch 触发；`head_sha=cc64d66` 查询 0 条）。
为记 run id，把 cc64d66 原样推到 wip/ci/review-b2r-cc64d66（新分支，非 force）并 workflow_dispatch release.yml：run 52946099898。
- core-ebpf-privileged-tc（job 163923962433）success：「Privileged core-ebpf-tc tests (sudo)」15 passed / 0 failed / 464 filtered out（含 r2_failed_candidates_leave_nothing、r4_attachment_close_over_netlink、hp2_hp4_netkit_links、hp3、hp5_hp6、hp7、dk16/dk17、populate/routing/rtnl 特权用例）。
  注：cc64d66 基于 b2h，尚无 ci/tc-privileged-ignored 的 REQUIRE 步骤，故该作业里没有「Delivery hook / handle kernel steps」步骤（确认），这一项以 integrate 合入后的 PR run 为准。
- core-ebpf（job 163923962077）success：「TC runtime tests (unprivileged)」即同命令，lib 464 passed / 0 failed / 15 ignored + 5 个 goref 集成测试各 1 passed，与本机一致；「TC runtime tests (privileged, sudo)」15 passed / 0 failed；Format 等其余步骤 success。
- concordd、panel、core-ebpf-ext success；core（sing-box 源码构建）读取时仍在跑，与本条件无关。

结论：**§101 条件① 满足（确认：本机 469 passed / 15 ignored；CI run 52946099898 同命令 464+5 passed / 15 ignored）**。§101 条件②（§96 惰性取 fd）、③（MIGRATION.md 登记 S6 缺项）仍待 A1，b2r 仍不得合入 integrate。

## 103. R2 fix/netproxy-r13-n1d@37b8b9d × integrate/ebpf@46dc926 合并可行性 + §100 非阻塞①定案 — 通过（可合）（review）

审的 SHA：37b8b9d（§100 已审，基于 integrate@08308ad）、integrate/ebpf@46dc926；merge-base 08308ad。

合并检查（确认）：
- `git merge-tree --write-tree --name-only 46dc926 37b8b9d`：rc 0、无冲突文件，结果树 c247eec。本地 worktree 在 46dc926 上 `git merge 37b8b9d` 得同一树（c247eec），仅 gen.rs 自动合并。
- 46dc926 自 08308ad 起也改了 gen.rs（Root 用户检查前移到分应用冲突检查之前、冲突文本换成 NetProxy filters.go 原文）。合并后 `ebpf_listener` 顺序：Root 用户 → 分应用冲突 → fake6 → ROOT_POLICY 投影 → `pkg_list_err`，仍是 NetProxy validateSection（config.go:278-285）先于 resolveApplications（runtime.go:154,168-170）（确认）。
- `EbSpec` 新增字段 `pkg_list_err`：唯一的两处构造为 eb_spec（已补字段）与测试 `spec()`（`..Default::default()`），不破坏编译（确认，编译通过）。37b8b9d 用例里「Root 先报」断言 `contains("Android 用户 0")` 与 46dc926 的文本一致（确认）。
- 零 Go：合并树 `git ls-files | grep -E '\.go$|go\.(mod|sum)$'` 为空（确认）。

验证（合并树，确认）：native/concordd `cargo +stable fmt --check` rc 0；`cargo +stable test --release -j1 --bins -- gen_ apps`：14 passed / 0 failed（含 gen_unreadable_package_list_fails_like_netproxy 与 46dc926 的 gen_ 冲突/Root 用例）。全量 `--bins` 本机会被 SIGKILL（§100 已记，与本改动无关），以 I1 合入后 PR #36 run 的 concordd 作业为准。

§100 非阻塞①（apps.rs:127 `read_text(..).unwrap_or_default()`）定案：
- 决定：**需按 NetProxy 修，但不阻塞本次合入**。
- 参考 NetProxy dfa0788：`resolvePackageUIDs`（inbound/applications.go:113-127）任一次包服务读取失败即整体失败；`parsePackageUIDCommandResult`（:152-164）命令出错或 stderr 非空都报「读取 Android 用户 %d 的应用 UID 失败」；`parsePackageUIDs` 扫描出错（:189-191）也失败。即「名单非空时，读不出包表 = 构建失败」，没有当空表的分支。
- 理由：37b8b9d 只拦 `File::open` 失败。open 成功而读失败时（packages.list 被替换成目录：open 成功、read 返回 EISDIR，本机 python 复现确认；或读时 EIO），`pkg_uids` 仍得到空表，bypass 模式全部代理、proxy 模式全部不接管且无报错——正是 N1-d 要消除的静默失败（确认）。真机上 packages.list 为系统文件，触发概率低（推断），故列为后续小修而非合入阻塞。
- 建议实现（后续 N1-d2，小改动）：让 `apps::pkg_uids` 在名单非空时返回读错误（`fs::read` 的 Err），eb_spec 用它填 `pkg_list_err`，去掉单独的 `File::open` 预检（同时消除先 open 后 read 的 TOCTOU）；单测把 CONCORD_PKG_LIST 指向一个目录，断言生成失败且文本以「读取 Android 应用 UID 失败: 」开头。§100 非阻塞②（出错时仍 warn 未安装应用）可顺带处理。

结论：**通过 @37b8b9d，可与 integrate@46dc926 无冲突合并（确认）**；I1 可做。§100 非阻塞①定为后续按 NetProxy 修（N1-d2），不挡 I1。

## 104. R3 wip/feat/b1b-b2r c513a8c（A1：§96/§101②③ 按需取 fd）+ 3a44ac3（A2：merge integrate@46dc926）— 通过 @3a44ac3（review）

审的 SHA：c513a8c、3a44ac3（b2r 当前头）。对照 sing-ebpf 57b271b runtime/tc_dataplane.go、internal/core/tc.go。

c513a8c：
- 机制（确认）：新 trait `ProgramFds { icmp_echo_reply_enabled(role), program_fd(role) }`；生产实现 `BackendPrograms { backend, framing }` 构造时不读任何 fd，`program_fd` 才调 `TcBackend::program_fd`（= Go `programFD`，tc.go:1424-1435：backend 关闭或程序未加载返回 -1 且不置位，否则置 `programsExposed=true` 再返回 FD）。旧的 `role_programs()`（一次读 local+shared 两个 fd）已删除，`git grep role_programs` 在 3a44ac3 为空。
- fd 只在挂 filter 时取（确认）：`update_interface_attachment` 的步骤表只放「是否需要/slot/角色/错误上下文」，循环里 `if !wanted || slot 已占 { continue }` 之后才 `programs.program_fd(filter_role)`。对应 Go 更新路径 tc_dataplane.go:671-680（链接/重编号/MAC 策略/类型检查都在任何 fd 之前）与 :711-745（`role.local && attachment.localFilter == nil` 时才把 `rawTCBackend(backend).LocalEgressProgramFD(framing)` 作为 attachSlotFilter 实参求值）；挂接路径 :491-546（ensure clsact 之后按 Local → LocalICMP → Shared → SharedICMP 逐个求值）。顺序一致（确认）。
- 三个入口都改了（确认）：`ProdReconcileOps::update_attachment`、`::attach`（dataplane_ops_prod.rs）、启动路径 `dataplane_prod::lock_and_attach`（`let programs = BackendPrograms { backend, framing }`，tc_dataplane.go:332-351）。其余 `.program_fd(` 调用只剩 delivery_hooks / delivery_backend_prod（交付钩子各自在挂接时取，属 §90 已审范围）与 backend 内部探测，不涉及 TC filter 预读（确认）。
- programs_exposed 置位时机（确认）：在被挂的那个 filter 挂接调用之前一刻取 fd 时置位，与 Go 相同（Go 也是实参求值即置位，即便随后 attachSlotFilter 失败）。拒绝于首个 filter 之前（重编号、MAC 策略、链接消失）、更新时所有 filter 已在、只摘掉角色——均不置位；local-only 只读 local。注意：「只在真正挂 filter 后置位」应理解为「只在要挂某 filter 时取其 fd 时置位」，挂接本身失败（如 fail_attach 于 sb_tc_local）仍已置位，这与 Go 一致，不是偏差（确认）。
- ICMP：生产 `icmp_echo_reply_enabled` 恒为 `ICMP_ECHO_REPLY_ENABLED=false`、ICMP 角色 fd -1，与 Go `backend.ICMPEchoReplyEnabled()` 为 false 时不进分支等价（未加载 icmp_echo_reply 对象，模块头既有「推断」偏差）（确认）。
- 单测覆盖（确认，本机均跑过）：attach::descriptors_are_read_only_for_the_filters_attached（拒绝前不读；local-only 读 [Local, LocalIcmp]；已有 filter 不再读；摘角色不读；挂接失败停在失败步）；dataplane_ops_prod O1（构造不置位、读后置位、未加载程序 -1 且不置位、关闭后 -1）；O10 update / attach / lock_and_attach 三个用例（链接不存在、重编号、MAC 策略拒绝均不置位；shared-only 只读 shared fd 24；partial backend 证明 local-only 不读 shared）。行号注释指向 tc_dataplane.go:332-351/455-466/491-546/671-680/711-745、tc.go:1424-1435，与上游一致（确认）。
- §101③：MIGRATION.md 新增「core-ebpf：B2-R 诊断未带的两项选择」：`attachment`（TCX 不做，按规则不移植）、`shared_redirect`（待 B2d 接诊断时补并加对照用例），去向清楚（确认）。
- 零 Go、Conventional、身份 fk-box bot（确认）。

3a44ac3（merge 46dc926 into b2r）：
- `git merge-tree --write-tree c513a8c 46dc926` 结果树 6b1a791 与 3a44ac3 树 88e7dff 仅差 tc/tests/goref_dk2.rs 3 处：`TcNamespace` 包 `Arc::new`、`ProdDeliveryKernel::new(Some(ns.clone()))`。这是 integrate 侧 goref_dk2（DK14–DK17）与 b2r 91e4a5a 改 `ProdDeliveryKernel::new` 签名（§101 已审 Arc 化）的语义冲突修正，必要且最小（确认）。
  非阻塞：合并提交信息只写「chore: merge …」，未提这处手工修正（队列 A2 已记）；建议以后在合并提交正文写一行。

验证（3a44ac3）：
- 本机（确认）：`cargo +stable fmt --all --check` rc 0；CI 同命令 `cargo +stable test --release -j1 -p core-ebpf-tc`：lib 468 passed / 0 failed / 15 ignored，集成测试 14 passed（goref_* 含 integrate 带来的 goref_dk/dk2/delivery 等，无 CK_GOREF_BIN 时按设计跳过 Go 侧），合计 482 passed / 15 ignored，与 A2 自报一致。
- CI（确认）：推 wip/ci/review-b2r-3a44ac3 并 dispatch release.yml，run 52947528311。core-ebpf-privileged-tc（job 163928722698）success：「Privileged core-ebpf-tc tests」15 passed；integrate 带来的「Delivery hook / handle kernel steps (KITE_TC_REQUIRE_FEATURES=1)」6 passed（runner CONFIG_NETKIT=y，未跳过 hp2_hp4_netkit_links）。concordd、panel、core-ebpf-ext success；core-ebpf（job 163928722081）success，「TC runtime tests (unprivileged)」lib 468 passed / 15 ignored + 集成 14 passed，与本机一致。core（sing-box 源码构建）读取时仍在跑，与本节无关。

结论：**c513a8c、3a44ac3 通过 @3a44ac3（确认）**。§96 必改与 §101 ②③ 已满足；§101 ① 见 §102（cc64d66）且 3a44ac3 本机同命令复跑通过。b2r@3a44ac3 满足 I2 合入前置（§101 三条件 + R3）。§101 非阻塞（lock_and_attach 二次 link 查询竞态、S2–S4 缺成功全路径特权用例）仍挂着，不挡合入。

## 105. R4（部分）wip/feat/b1b-b8 6f61e7e（B1：§90③④⑤）+ 80a5579 / cab83aa（B2：§91 非阻塞）— 通过 @cab83aa（review）

审的 SHA：6f61e7e、80a5579、cab83aa（b8 当前头，基于 b2r@cc64d66）。B3 与 A3（B6）在本节写作时尚未 push，留待下一节。
基线：cilium/ebpf 862b60f、sagernet/netlink b006b90、sing-ebpf 57b271b。

6f61e7e（B1）：
- ③ netkit 特性检查（确认）：`attach_netkit` 创建失败时先跑 `HAVE_NETKIT`，缺特性返回「netkit not supported (requires >= v6.7)」且无 errno，否则「attach netkit link: <errno>」——同 link/netkit.go:58-63。探测同 syscalls.go:149-182：最小 SchedCLS（mov r0,0; exit）加载失败=不支持；`BPF_LINK_CREATE` 目标 ifindex ^0、BPF_NETKIT_PRIMARY，ENODEV=支持，其他错=不支持，成功=「syscall succeeded unexpectedly」（未定）。
  `FeatureTest` 同 internal/feature.go:118-155：成功与 ErrNotSupported 结果缓存，其他错误为「detect support for <name>: %w」（保留 errno）且不缓存；`UnsupportedFeatureError` 文本「<name> not supported (requires >= v<ver>)」与 Version.String()（v6.7、v5.7）一致（确认）。负 ifindex 在创建前报「interface N is out of bounds」、不触发特性探测（确认，用例覆盖）。
- ④ attach_netns 顺序（确认）：类型（netns.go:20-27）→ `haveBPFLink`（link_other.go:33-35；探测同 syscalls.go:77-92：TargetFd/ProgFd 均 ^0、AttachCGroupInetIngress，EINVAL=不支持，EBADF=支持）→ target<0「invalid target: use of closed file」（:37-39）→ 程序 fd<0「invalid program: use of closed file」（:41-44）→「create link: <errno>」。多余的「get program info:」步骤已去掉。决定「读不出类型按 SkLookup 处理」写明了依据（调用方只传 sk_lookup 程序；Go 关闭的程序仍报类型），可接受（推断）。
- ⑤ OwnedFilter::close 保留 errno（确认）：`detach_filter_errno` 返回 NlError 原样，`filter_close_error` 映射为 KernelError{errno, message}；对应 tc_netlink.go:252-275 直接返回 netlink 的 syscall.Errno。`NetlinkTcOps::detach_filter` 改为包一层 `nl()`，行为不变。
- 单测（确认）：hp2_netkit_failure_checks_the_feature_first、feature_test_caches_conclusive_results_only、hp3_netns_attach_checks_in_go_order、hp6_filter_close_keeps_the_errno；原 hp2/hp3 用例改用 `*_with` 注入，未删未 ignore。
- 非阻塞（确认）：`program_type_name` 只给 SchedCLS/FlowDissector/SkLookup 起名，其余写「ProgramType(N)」；cilium 的 stringer（types_string.go:127-148）对 0..=32 都有名字，`ProgramType(5).String()` 是「TracePoint」。新用例 `hp3_netns_attach_checks_in_go_order` 断言 `Some(5)` → 「can't attach ProgramType(5) to network namespace」，与 Go 文本不符。生产调用方只传 sk_lookup 程序，走不到（推断），但用例把错误文本固化了：建议补全 0..=32 名称表（UnspecifiedProgram…Netfilter），或把该断言改用 ≥33 的值（Go 也输出「ProgramType(N)」）。

80a5579（B2 ①，§91：有 sch_ingress 无 cls_bpf 时跳过）：
- 测试辅助 `cls_bpf()` 在宿主端挂一个临时 `sb_cls_probe` SchedCLS filter 再关掉；ENOENT（未知分类器种类）映射为 EOPNOTSUPP 交给 `kernel_has` 走「跳过」，其他错误仍失败（确认）。hp5_hp6 与 hp7 在 clsact 之后加此检查。`cls_bpf_enoent_is_unsupported` 覆盖 ENOENT 跳过、EPERM 仍 panic（确认）。只改测试文件，不影响生产路径（确认）。
- 推断：KITE_TC_REQUIRE_FEATURES=1 时 `kernel_has` 对缺特性仍 panic，故 REQUIRE 步骤的强制性不受影响（沿用 §90② 的 kernel_has 语义）。

cab83aa（B2 ②，§91：ReclaimNetlink 回复再解析）：
- `tc_link_exists_with` 对唯一回复先跑 `link_deserialize_errors`，再判存在（确认）。对照 netlink b006b90 LinkDeserialize（link_linux.go:1760-2020）中全部 `return nil, err` 点：顶层 ParseRouteAttr；IFLA_LINKINFO 内层；IFLA_INFO_DATA（不分 kind）；IFLA_INFO_SLAVE_DATA 仅 bond/vrf 且 slave kind 先出现；IFLA_STATS/STATS64 的 binary.Read（空=「EOF」、短=「unexpected EOF」；LinkStatistics32/64 各 23 字段，确认）；IFLA_XDP（parseLinkXdp :2895-2899）；IFLA_VFINFO_LIST 与 parseVfInfoList（:3235-3249，「Incorrect element type in vf info list: %d」）；IFLA_PROTINFO 仅 hdr!=nil 才解析而 execGetLink 传 nil。逐一对上，无遗漏（确认）。
- 决定「Go 会 panic 的畸形值接受，只有 ifinfomsg 不足 16 字节报错」已写明（推断，真内核回复格式正确，可接受）。
- 单测 rn3_link_deserialize_errors 逐项覆盖上述分支（含 slave kind 顺序、bridge 不解析）；tc_link_exists_with 用例加畸形回复→EINVAL（确认）。`Malformed::into_nl` 改 pub(crate)，范围最小（确认）。

验证：
- 合并性（确认）：`git merge-tree --write-tree --name-only 3a44ac3 cab83aa` 无冲突（树 9791292），b8 只动 delivery_hook_prod(+tests)、netlink.rs、probe/tc.rs、probe/default_iface.rs，与 b2r 的 A1 改动不相交。零 Go；身份、Conventional 正确。
- CI（确认）：推 wip/ci/review-b8-cab83aa 并 dispatch release.yml，run 52948560226：core-ebpf-privileged-tc（job 163932196574）success，「Privileged core-ebpf-tc tests」15 passed（hp2_hp4_netkit_links、hp3_netns_link、hp5_hp6、hp7 均 ok；runner 有 cls_bpf 模块，推断 hp5/hp7 走完全程而非提前跳过）；concordd、panel、core-ebpf-ext success。core-ebpf（job 163932196791）success：「TC runtime tests (unprivileged)」lib 469 passed / 15 ignored + 5 个 goref 各 1 passed，「Maps and probe tests」success（含 rn3）。（先前为 6f61e7e 起的 run 52947635816 已被本 run 取代并取消；其特权作业 163929087797 同为 15 passed。）
- 本机未重编 b8（b1b-b 自报 tc lib 469/15、probe lib 99/5），以 CI 为准。

结论：**6f61e7e、80a5579、cab83aa 通过 @cab83aa（确认）**，非阻塞 1 项（ProgramType 名称表/用例文本）。b8 合入前须先 merge 最新 b2r（或在 b2r 进 integrate 后 merge integrate），并补审 B3。

## 106. R4（续）wip/feat/b1b-b8 11456b9 + 8563bdb（B3：B-NB 交付 netlink 跟进）— 通过 @8563bdb（review）

审的 SHA：11456b9（probe）、8563bdb（tc，b8 当前头）。基线 sing-ebpf 57b271b internal/core/netlink_dump.go、sagernet/netlink b006b90、Go 1.24+ crypto/internal/sysrand。

- AddrList dump index 置 0（确认）：`addr_list_request(family)` 只填 ifaddrmsg 的 family，同 nl addr_linux.go:187-190 `NewIfAddrmsg(family)`；按链接过滤仍在 parse_addr_list。core `InterfaceAddresses` 另用 `interface_addresses_header(index, family)`（family+index，core netlink_dump.go:301-303），两者分开，与上游一致。
- InterfaceAddresses 走 netlinkDump（确认）：新 netlink_dump.rs 逐条对照 core netlink_dump.go:33-163——请求 nlmsghdr（REQUEST|DUMP，seq/pid 0）+ header + 8 字节属性；5 次尝试，第 n 次前睡 n ms，每次先 `begin`（清空已收集）；独立 NETLINK_ROUTE 套接字、STRICT_CHK 与 10 s SO_RCVTIMEO（错误忽略）；sendto/recvfrom(MSG_TRUNC) EINTR 重试；32 KiB 缓冲，超长「netlink message of <n> bytes exceeds the receive buffer」；非内核（pid≠0 或非 netlink 地址）跳过；消息长度 <16 或越界「malformed netlink message」，按 4 字节对齐前进（封顶）；任一 NLM_F_DUMP_INTR 标记中断；DONE/ERROR 负码为该 errno，否则中断/完成；NOOP 跳过；each 返回 false 即完成；5 次都中断为「network state kept changing while it was read」。常量 5 / 32<<10 / 10 s 与 :35-45 一致。ND1–ND5 各有用例（ND3 真内核 dump）。ENODEV 且 index≠0 为空表沿旧逻辑（core:427-436）。
- ListInterfaceRoutes SetStrictCheck（确认）：`execute_strict` 在 route socket 上 `setsockopt(SOL_NETLINK, NETLINK_GET_STRICT_CHK, 1)`、错误忽略，同 core netlink_dump.go:401-412 `_ = handle.SetStrictCheck(true)` 与 handle_linux.go:110-123；请求体沿用已审的 route_dump_request（rtmsg + RTA_OIF），本地过滤保留（老内核无 strict 时仍正确）。strict_check_sets_the_socket_option 回读为 1（或 ENOPROTOOPT 跳过）。
- RouteDel 不带 RTA_METRICS / RTA_MULTIPATH（决定，确认已写明）：Go 会把 deserializeRoute 读回的全部 metrics 与下一跳重发（route_linux.go:795-950）；本移植只保留 RTAX_MTU，带一部分反而让删除依赖保留了哪些。内核删除匹配只比较请求里带的 metrics（IPv4 fib_table_delete→fib_metrics_match 在请求无 fc_mx 时直接为真；IPv6 ip6_route_del 不比 metrics），故不带与 Go 全带匹配同一条路由（推断，依据内核源码；NetProxy dfa0788 不删路由，无可参照）。可接受。dk11_route_del_has_no_metrics 覆盖 replace 仍带 MTU、delete 不带。
- 16 字节 NDA_LLADDR（确认）：同 nl neigh_linux.go:307-322——4 字节为 LLIPAddr（无硬件地址）；16 字节时 `LinkByIndex(linkIndex).EncapType == "tunnel6"` 则为 IP，否则硬件地址；其他长度为硬件地址。生产 neigh_list 注入 `core_ebpf_probe::tc::link_encap_type_by_index`（RN1 请求 + execGetLink + link_deserialize_errors + parse_link 的 encap_type，失败当 None 即「非 tunnel6」，同 Go `err == nil &&` 条件）。dk10_sixteen_byte_lladdr 用注入覆盖三种情形。
- random_bytes（确认）：getrandom 直到填满、EINTR 重试、ENOSYS 回退 /dev/urandom（rand.go:59-77：Open 后读到满，0 字节为「EOF」，错误为 *fs.PathError 文本）、其他错误带 Go fatal 文本「crypto/rand: failed to read random data (see https://go.dev/issue/66821): <err>」（本机 Go 1.24.4 源码 crypto/internal/sysrand/rand.go 核对一致）。Go 在此 fatal，本移植返回错误（沿 Q-J 决定）。dk4_random_bytes_errors_are_go_text 覆盖。
- 合并性：`git merge-tree --write-tree --name-only 3a44ac3 8563bdb` 无冲突；零 Go；身份、Conventional 正确（确认）。

非阻塞：
1. `core_ebpf_probe::tc::link_encap_type_by_index` 是新的生产函数，没有直接用例（只经 dk10 的注入间接覆盖判定）。建议加一个真内核用例：lo（index 1）→「loopback」，极大 index → ENODEV「Link not found」（推断，几行）。
2. Go `urandomRead` 用 sync.Once 缓存打开结果/错误，本移植每次重开；只在 <3.17 内核走到，行为差异可忽略（确认）。

验证：CI dispatch run 52950120882（wip/ci/review-b8-8563bdb）：core-ebpf-privileged-tc（job 163937436752）15 passed / 0 failed（lib 共 494 个，479 filtered）；concordd、panel、core-ebpf-ext success；core-ebpf 作业 success（补读确认）。本机未重编（b1b-b 自报 tc lib 479/15、probe lib 100/5）。

结论：**11456b9、8563bdb 通过 @8563bdb（确认）**。b8@8563bdb（B1–B3）待 b2r 进 integrate 后 merge integrate 再合入。

## 107. R4（续）wip/feat/b1b-b6 584e172 + 990bb31 + ada1cf6（A3：B6 监听注册 + PrivateLookupReady 决定）— 有条件通过 @ada1cf6（review）

审的 SHA：584e172（B6 LP1–LP4，原 WIP）、990bb31（merge b2r@3a44ac3）、ada1cf6（B6 决定与单测，b6 当前头）。对照 sing-ebpf 57b271b internal/core/tc.go:795-880、950-980、1351-1366，runtime/tc_delivery_hooks.go:30-60、107-135。

- 990bb31（确认）：`git merge-tree --write-tree 3a44ac3 584e172` = af484ae = 990bb31 的树，纯自动合并，无手工修改。
- LP1/LP2 `register_tcp_listener`（确认）：持锁内依次 tcpListenerMap 关→nil、fd<0「invalid TC eBPF listener socket」、requireUsable、SO_PROTOCOL 为 MPTCP 时删槽（ENOENT/EINVAL 忽略，否则「unregister previous TC eBPF TCP listener」）→ by-port + `tcp_listener/socket_protocol/mptcp_listener` 拒绝；update 失败为「register TC eBPF TCP listener」；EOPNOTSUPP 且 `!programsExposed && Enabled==0` 时尝试直连重载，失败则两错 join——与 tc.go:795-836 一致。`direct_allowed` 读取的 programs_exposed 正是 §104 修好的按需置位语义（确认）。
- LP3 `register_udp_listener`（确认）：同 tc.go:843-880——对象无 map 时关 UDP map、by-port、`udp_listener_map_unavailable`；update 失败删槽（忽略错误）、by-port、`udp_sockmap_registration_failed`，不报错。
- LP4（确认）：`FdListenerMap` 走 BPF_MAP_UPDATE_ELEM(BPF_ANY)/DELETE_ELEM 裸 errno（map.go updateMap/deleteMap）；`MissingListenerMap` 在 Go 会空指针的位置返回「eBPF object is missing map tc_listener_sockets」，合理防御（推断）。aya_load 把 `tc_listener_sockets` 交给 TcObjectParts→LoadedTc→Inner（确认）。
- 已知缺口（确认，已写为偏差）：`useDirectTCPListenersLocked`（tc.go:954-980，重载 classifier/isolated_delivery_legacy）未移植，SOCKMAP 拒 TCP 监听（EOPNOTSUPP）时返回「register TC eBPF TCP listener: operation not supported」join「direct TC listener program reload is not available in this port」，等同 Go 重载失败的分支（tc.go:829-831）。队列 A4 已列「做不完则登记 MIGRATION.md（含 direct-listener reload 缺口）」。
- PrivateLookupReady 决定（ada1cf6，确认）：不强制 false，保持 Go 语义（tc.go:1351-1366）。依据：tc_delivery_hooks.go:38-57 对 `attachNativeDelivery` 任何失败都 Reject(`netkit/setup/netkit_hook_unavailable`)、关钩子、再走 TCX→clsact；:107-112 未就绪与 LoadPrivateLookup 失败都落在这条路径。peer/reserved 实验分支的重试与 sharedRedirect 拒绝两种情形也相同。Go 失败后 `d.privateGeneration` 留值，但 SetNetworkGeneration 只在 `privateLookup != nil` 时 repair，Rust `private_generation()` 以 lookup 存在为准，二者等价（确认）。故 B7 前就绪=true 只让拒绝 detail 从「native netkit requires registered SOCKMAP listeners」变为「native netkit delivery is not available in this port」，候选不失败、不强制 veth、无私有残留。单测 b6_private_lookup_ready_without_loader_falls_back_like_not_ready（两种就绪状态下 fallback_attempts、最终 clsact、无私有残留、除 load_private_lookup 外日志相同）与 listener_prod b6_private_lookup_ready_with_interim_native_loads 覆盖（确认）。队列里的 B6 风险项据此解除。
- 零 Go；身份正确（确认）。

必改（合入 integrate 前）：
1. LP4 的内核半边没有用例：listener_prod.rs 模块头写「its kernel half runs with the privileged object tests」，但 `git grep FdListenerMap` 在 ada1cf6 只有 aya_load 的构造，无任何特权/`#[ignore]` 用例真正对 SOCKMAP update/delete（确认）。请补一个 `#[ignore]` 特权用例（建 BPF_MAP_TYPE_SOCKMAP，`FdListenerMap::update` 一个 TCP 监听 fd 成功或得 EOPNOTSUPP、空槽 delete 为 ENOENT/EINVAL），在 core-ebpf-privileged-tc 作业跑；或删掉该句并在 MIGRATION.md 登记（推断，前者更好，SOCKMAP 拒 TCP 正是直连重载缺口的触发条件，CI 内核上的实际结果值得记录）。

非阻塞：
1. 584e172 的提交类型为 `wip(core-ebpf-tc)`、标题仍写「unverified」；ada1cf6 已补验证与决定。integrate 合入时建议在合并提交正文注明 584e172 已由 ada1cf6 验证（推断）。
2. A4（B7）前保持 MIGRATION.md 登记 direct-listener reload 缺口（队列已列）。

验证：本机未重编（b1b-a 自报 core-ebpf-tc 488 passed / 15 ignored）；CI dispatch run 52950179700（wip/ci/review-b6-ada1cf6）：core-ebpf-privileged-tc（job 163937629774）「Privileged core-ebpf-tc tests」15 passed、「Delivery hook / handle kernel steps (REQUIRE)」6 passed；特权用例数仍为 15，与「LP4 无特权用例」一致（确认）。concordd、panel、core-ebpf-ext success；core-ebpf 作业 success（补读确认）。

结论：**990bb31、ada1cf6 通过；584e172 有条件通过 @ada1cf6（确认）**：条件 = 上述必改 1（LP4 特权用例或删去不实描述并登记）。b6 依赖 b2r，须在 I2 之后合入。

## 108. R6 fix/netproxy-r14-n1d2 09728a1 + b02c8cb（N1-d2：packages.list 读失败一律报错）— 通过 @b02c8cb（review）

审的 SHA：09728a1、b02c8cb（基于 integrate@f052257，即 I1 合入后）。对照 NetProxy dfa0788 src/netproxyd/internal/inbound/applications.go:113-127、152-164、189-191，runtime.go:154、166-170。即 §103 定案的 N1-d2。

- `apps::pkg_uids` 改为 `Result<(uids, missing), String>`（确认）：空/全空白名单直接 Ok(空)，不读文件（applications.go:113-115 refs 为空不调包服务）；非空名单 `fs::read(packages.list)` 失败（不存在、目录 EISDIR、读时 EIO）返回「读取 Android 应用 UID 失败: <路径>: <io 错误>」，且不报任何 missing（:122-125 包服务错误先于 missing 统计返回）。§103 指出的「open 成功、read 失败当空表」与先 open 后 read 的 TOCTOU 一并消除。
- `gen.rs::eb_spec`（确认）：去掉单独的 `File::open` 预检，直接用 `pkg_uids` 的错误填 `pkg_list_err`；出错时不再打印「未安装的应用已忽略」WARN（§100 非阻塞② 顺带解决），uids 为空；`ebpf_listener` 仍在 Root/分应用冲突检查之后返回该错误（与 §103 合并后顺序一致）。只共享、本机关闭时不读（runtime.go:166-167）不变。
- 其余调用方（确认）：`resolve_uids`（契约解析器）保持宽松，读不出给空表，注释写明「生成路径才失败」；`selected_uids`（kited 名单）读不出时 report 模式记一行日志、返回空——与旧行为同为空表，只多日志，合理（推断：kited 名单不属 NetProxy 生成语义，不需失败）。
- 单测（确认）：apps::unreadable_package_list_is_an_error（目录 EISDIR、文件不存在、空/空白名单不读、resolve_uids 宽松）；gen_unreadable_package_list_fails_like_netproxy 新增「packages.list 为目录 → 仍报错、uids 空、ebpf_listener 返回同一错误」。原有 apps 用例改 `.unwrap()`，未删未 ignore。
- b02c8cb 只删 apps.rs 不再使用的 `read_text` 导入（确认）。

验证（确认）：
- `git merge-tree --write-tree --name-only 29572f3 b02c8cb`（integrate 当前头，含 I2）无冲突，树 c7c1e1a；零 Go。
- 合并树 native/concordd：`cargo +stable fmt --check` rc 0；`cargo +stable test --release -j1 --bins -- gen_ apps`：15 passed / 0 failed（比 §103 多 1 个即新 apps 用例），无编译警告。全量 --bins 本机 SIGKILL 问题同 §100，以 PR run 的 concordd 作业为准。

结论：**09728a1、b02c8cb 通过 @b02c8cb（确认）**，可进下一批合入；§100 非阻塞①② 关闭。

## 109. R5 fix/netproxy-r14-validate 143e6c7 + 09631ca + 35b38d7（F1：validateOuter/validateEBPF 文本与整节检查）— 通过 @35b38d7（合并需手工解 MIGRATION.md）（review）

审的 SHA：143e6c7、09631ca、35b38d7（基于 f65d9f6 = 37b8b9d + 8805b37，§98/§100 已审）。对照 NetProxy dfa0788 src/netproxyd/internal/inbound/ebpf.go:13-93、config.go:146-185/278-305、runtime.go:150-170。

- 143e6c7 文本（确认）：`Def::validate` 先跑 kite 原校验，被拒时对代表 NetProxy 字段的键换成 NetProxy 原文；接受的值域不变。逐条核对原文：ROOT_POLICY「Root 进程策略只能是 default、include 或 exclude」(config.go:156-158)；EBPF_UDP_TIMEOUT 仅非零且 <5「UDP 会话超时不能小于 5 秒」(ebpf.go:18-20，超 32 位或非数字仍用 kite 文本，属值域适配)；EBPF_FAKEIP_ICMP (:21-23)；EBPF_LOCAL_DATA_PLANE (:25-28)；EBPF_SHARED_DATA_PLANE (:43-46)；两个 DNS_MODE (:88-93)；两个 BYPASS_PORT (:73-76)；两个 BYPASS_PORT_RANGE (:77-84)；两个 MAC (:61-68)。全部一字不差。netproxy_field_texts 覆盖，kite 独有键（APP_MODE）保持 kite 文本。
- 09631ca 整节 validateEBPF（确认）：`validate_ebpf` 现按 Go 顺序跑全部字段——path_required(:14-17) → udp_timeout → fakeip_icmp → 本机（数据平面 → DNS → 端口 → 端口区间）→ 共享（数据平面 → 接口必填 → DNS → 端口 → 端口区间 → include MAC → exclude MAC），禁用路径的字段也检查（Go 同样不看启用与否），与 ebpf.go:13-71 一致。未移植项写明：cgroup 路径 :29-31（N1-b 待用户）、validateUIDFilters :35-37（无对应键，UID 表由 gen 生成）、:50-54 空白接口名（按空白切分不可能出现）——合理（推断）。ebpf_section_checks_follow_netproxy_order 逐对断言先后顺序。
  gen 侧新增 `eb_check_settings`：ROOT_POLICY、APP_MODE（validateOuter :156-158、:178-180，APP_MODE 用 kite 值名与文本）→ validate_ebpf，在 eb_from_settings 里先于 Root 用户/分应用检查与包表读取执行，即 BuildWithResolver 的 validateOuter → validateSection → resolveApplications 顺序（runtime.go:150-170）。手改 settings.ini 的非法值现在在生成时报错，面板 API 与 gen 共用同一函数（确认）。gen_checks_settings_like_netproxy_build 覆盖顺序（UDP 超时先于 Root 用户与包表）。
- 35b38d7（确认）：Root 用户冲突文本改为 NetProxy 原文「接管 Root 进程需在原生 include_android_user 中包含 Android 用户 0」(config.go:301-305，§98 建议)；`ROOT_USER_CONFLICT` 常量化，gen_root_policy 断言与 docs/ebpf-config.md §12.2 同步。37b8b9d 用例的 `contains("Android 用户 0")` 仍成立。
- MIGRATION.md 登记了全部改动的用例期望（确认）；未删未 ignore 用例。零 Go、身份、Conventional 正确。

合并检查（确认）：
- `git merge-tree --write-tree --name-only 29572f3 35b38d7`（integrate 当前头）：gen.rs、settings.rs 自动合并，**native/concordd/tests/MIGRATION.md 冲突**——两边都在文件末尾追加新节（integrate 侧是 B-DK16 与 §101③ 两节，F1 侧是「eBPF 入站设置的拒绝文本按 NetProxy」一节）。解法：两段都保留、先 integrate 后 F1，无内容取舍。integrate 合入时需手工解这一处。
- 本地验证树：29572f3 → merge b02c8cb（N1-d2，§108）→ merge 35b38d7（按上法解 MIGRATION.md），零 Go；native/concordd `cargo +stable fmt --check` rc 0；`cargo +stable test --release -j1 --bins -- gen_ apps settings netproxy ebpf udp_timeout inbound retired int_range root`：67 passed / 0 failed（含 netproxy_field_texts、ebpf_section_checks_follow_netproxy_order、gen_checks_settings_like_netproxy_build、gen_root_policy、gen_unreadable_package_list_fails_like_netproxy、apps::unreadable_package_list_is_an_error）。N1-d2 与 F1 在 gen.rs 的改动互不干扰（确认）。全量 --bins 与 tests/api.rs 金标用例以 PR run 的 concordd/build 作业为准。

非阻塞：
1. validateOuter 还逐条 `ParsePackageRef` 校验 proxy_apps/bypass_apps（config.go:181-185，非法即构建失败，且两份名单都查，不看模式）。`eb_check_settings` 只查 ROOT_POLICY/APP_MODE；手改 settings.ini 写入非法包名时，gen 仍按「未安装」WARN 后忽略，而面板 API 会拒（BYPASS_PACKAGES/PROXY_PACKAGES 已有 kite 校验）。建议在 APP_MODE 之后对这两个键也跑 `def.validate`（kite 文本，与 APP_MODE 同样处理），几行加一个用例（推断，按 NetProxy 逻辑应失败）。
2. 生成时开始拒绝手改的非法值，是有意的行为变化（与 NetProxy BuildWithResolver 一致）；建议在 CHANGELOG 或 docs 注一句升级后旧的手改非法值会让 eBPF 生成失败（推断）。

结论：**143e6c7、09631ca、35b38d7 通过 @35b38d7（确认）**；合入 integrate 时手工解 MIGRATION.md 末尾追加冲突（两段都留）。建议与 N1-d2（§108）同批。

## 110. R7 wip/feat/b1b-b6 fab2ee6（B7 NL1–NL4）+ 6eedbf4（§101 非阻塞）+ §107 必改复核 — fab2ee6、6eedbf4 通过；b6 整体仍有条件（§107 必改未补）（review2）

审的 SHA：fab2ee6、6eedbf4（ada1cf6 之后 b6 上仅此两个提交，远端头 6eedbf4）。对照 sing-ebpf 57b271b internal/core/tc.go:1322-1411、:425-436、:640-642，runtime/tc_dataplane.go:305-351、:452-466。本节只读代码 + 查 CI，未本机编译。

fab2ee6（B7，native_load.rs NL1–NL4）：
- NL1（确认）：`TcBackend::load_private_lookup` 先 `require_usable`（closed / rebuild_required），再判 `ifindex == 0 || generation != control.network_generation` → `stale private delivery entry`（tc.go:1379-1384 文本、顺序一致），均在调 `TcObjects::load_private_lookup` 之前；`objects` 为 None 时另报 closed（Go 的 `runtime != nil` 由 require_usable 覆盖，此为防御分支，无害）。Go 用 RLock、Rust 用同一把互斥锁，语义上更严，无可见差异（推断）。
- NL2（确认）：`freeze_private_entry` = put key 0 `[ifindex, generation]` → Freeze；put 或 freeze 失败都 `close()` 并原样返回该错误、不返回 collection（tc.go:1402-1410）。map/程序改名与 MapReplacements（:1389-1401）留给 `TcObjects` 内核侧，trait 文档写明，loader 侧 `PRIVATE_LOOKUP_REPLACEMENTS` 已有特权用例（loader/tests/privileged.rs:398）。
- NL3（确认）：选择表逐字对上 tc.go:1335-1348：delivery `classifier/isolated_netkit_delivery`/`sb_nk_deliver`，privateIngress→TCX ingress 否则 netkit primary；reply `classifier/isolated_return`，reservedHeadroom→`classifier/netkit_reserved_return`，`sb_nk_return`@netkit peer；顺序 delivery→return。storage 对象取 `self_storage_external`：Go `selfStorageExternal`/`selfStorageActive` 都由 `useStorage` 赋值（tc.go:432-433）且 `selfStorageActive` 全仓仅此一处赋值，Rust 该字段也只读，等价。
- NL4（确认）：`TcObjects` 两个默认实现返回 `native netkit delivery is not available in this port`，`AyaTcObjects` 未覆写，于是走 B6 已确认的 netkit_hook_unavailable → 回退路径；旧的 PB6 临时实现从 delivery_backend_prod.rs 删除，模块头 PB6 同步改写。
- 单测（确认）：nl1–nl4 各一，带 Go 行号；nl2 覆盖 put 失败（不 freeze 且 close）、freeze 失败、load 自身错误原样；nl3 覆盖两种参数组合、storage=true、closed 后不加载。MIGRATION.md 新节登记三项未移植内核侧（private_lookup 加载+冻结、netkit 程序加载、SOCKMAP EOPNOTSUPP direct-listener reload tc.go:824-833/954-980），去向写清。未删/未 ignore 既有用例（listener_prod_tests、delivery_backend_prod_tests 只是改调用/引用）。

6eedbf4（§101 非阻塞 + S2–S4 特权成功路径）：
- `attach_tc_interfaces` 的 `find` 改为返回 `Option<K>` 并把找到的 link 交给 `lock_and_attach`，`lock_and_attach` 去掉二次 `link_lookup`，framing、锁、AttachmentState 都用传入 link 的 index（确认）——与 tc_dataplane.go:311-319 传 `link`、:332-351 `tcLinkFraming(link)` / `acquireTCInterfaceLock(name, link.Attrs().Index)` 一致；锁下 `linkByName` + index 复查（:458-464）仍在 `attach_tc_interface_with_lock` 里（确认，决定写入 dataplane_prod.rs 头注）。共享-only 且不存在 → continue、其余 → `find TC eBPF interface <n>: Link not found` 行为未变（s3_attach_interfaces_finds_links 仍断言）。
- s3_lock_and_attach_uses_the_found_link（确认）：名字已不存在但传入 infiniband link → 得到 framing 错误而非 `Link not found`，正好钉住「不再二次查找」。
- privileged_paths::s2_s3_start_success_path / s4_runtime_calls_success_path（确认读码）：netns 隔离、veth + r0=0 替身程序（SCHED_CLS×6，SK_LOOKUP×2），断言 reply MTU、routing mark 写入 control、delivery、HOST_IPV4 flag、单 attachment 在找到的 index 上且锁拥有、tc filter 名可见、诊断 local/l2/clsact、Close 后 filter 消失；S4 覆盖 health/changed/repair 无事、host 地址更新、reconcile 去掉/加回 local。`setup()` 无 clsact 时经 `clsact()`→`kernel_has` 处理，`KITE_TC_REQUIRE_FEATURES=1` 下失败而非跳过（沿用 HP 系列 helper，推断与 §90 一致）。release.yml REQUIRE 步过滤加 `dataplane_prod`（确认），前一步全量 `--ignored` 本就会跑到。
- CI：A6 dispatch run 52951396922 @6eedbf4，写作时 panel success，core / core-ebpf / core-ebpf-ext / core-ebpf-privileged-tc / concordd 仍 in_progress（确认）；特权用例真实内核结果待该 run 结束，由下轮或 integrate 前补读。fab2ee6、6eedbf4 均无单独 run；A4/A5 自报本机 492 passed/15 ignored、479+goref 14 passed（未复跑）。

§107 必改复核（确认）：**未补**。b6@6eedbf4 的 listener_prod.rs 模块头 LP4 仍写「its kernel half runs with the privileged object tests」，全仓无对 `FdListenerMap` 的 `#[ignore]` SOCKMAP 特权用例（lp4_socket_protocol 只测 SO_PROTOCOL；loader/tests/privileged.rs:398 只比 map id），MIGRATION.md 也未登记。

非阻塞：
1. NL1 用例只测了 closed，未测 rebuild_required 分支（require_usable 已有他处用例，推断风险低）。
2. aya `SchedClassifier::load` 无 expected attach type 对 netkit/tcx link 的影响仍是推断，已登记 MIGRATION.md，随内核侧实现走特权 CI。

结论：**fab2ee6 通过、6eedbf4 通过（确认，6eedbf4 特权用例的真实内核结果待 run 52951396922）**；**b6 整体仍为有条件通过 @6eedbf4**——必改：§107 LP4（`FdListenerMap` 加 `#[ignore]` SOCKMAP update/delete 特权用例，或删模块头不实描述并在 MIGRATION.md 登记），交 b1b-a。

## 111. wip/feat/b1b-b8 42feadc（merge b2r@3a44ac3）+ df2077b（B5）— 合并干净，通过 @df2077b（review2）

- 42feadc 父 8563bdb（§106 已审）+ 3a44ac3（§104 已审）：`git merge-tree --write-tree` 自动合并无冲突，树 4dd722c 与 42feadc 的树完全相同（确认）——合并提交未夹带手改。
- df2077b 只改 interface_lock.rs 模块头 L5 一行文档（补 RN3 LinkDeserialize 说明与 link_linux.go:1760-2020 出处），无代码变更（确认）。
- 零 Go（确认）；身份 fk-box bot、Conventional 正确。b8 上无 CI run（三个 SHA 查 workflow_runs 均 0）；B5 自报本机 tc 483/15 + goref 14、probe 101/5 + goref_qj 1（未复跑），合入 integrate 时以 PR #36 run 为准。

结论：**42feadc、df2077b 通过 @df2077b（确认，只看合并是否干净）**。

## 112. R7（续）wip/feat/b1b-b6 83fc83e（S4 修复后 reply MTU 回写）+ d91438f（§107 必改 LP4 SOCKMAP 特权用例；S2–S4 断言按 run 52951396922 修正）— 通过 @d91438f，§107 必改已关闭（review-112）

审的 SHA：83fc83e、d91438f（6eedbf4 之后 b6 上仅此两个提交，远端头 d91438f）。对照 sing-ebpf 57b271b internal/core/tc.go:795-860、native/tc.bpf.c:85、:281，runtime/tc_reconcile.go:230-239、:550-577，runtime/tc_topology.go:11-38。读代码 + 读 CI，未本机编译。

CI：dispatch run 52952305255（wip/ci/b1b-b6-privileged @d91438f960958c3d4d22f5adfce2890956b4d327，workflow_dispatch，attempt 1）**completed / success**，7 个作业全部 success（确认）：
- core（job 163944873444）success：xtask build-core --prepare / build-core、bpfel nightly 构建、xtask stackcheck 均过。
- core-ebpf（job 163944873793）success：`cargo fmt --all --check` 过；core-ebpf-tc lib 479 passed / 18 ignored；同作业的 tc `--ignored` 特权步里 `lp4_sockmap_by_fd_over_the_kernel ... ok`。
- core-ebpf-privileged-tc（job 163944873966）success：「Privileged core-ebpf-tc tests (sudo)」18 passed / 0 failed（runner = `sudo -E env KITE_EBPF_PRIV=1`，`-- --ignored --test-threads=1`），含 `listener_prod::tests::lp4_sockmap_by_fd_over_the_kernel ... ok`、`dataplane_prod::tests::privileged_paths::s2_s3_start_success_path ... ok`、`s4_runtime_calls_success_path ... ok`；「Delivery hook / handle kernel steps (REQUIRE)」8 passed（内核 CONFIG_NETKIT=y，hp2_hp4_netkit_links 未 skip）。
- core-ebpf-ext（job 163944873716）、concordd（163944874119）、panel（163944873704）、build（163950361761）success。
- 对照：上一 run 52951396922 @6eedbf4 的 core-ebpf-privileged-tc 在特权步失败（core / core-ebpf / build 被取消）；d91438f 正是按它修正 S2–S4 断言（确认）。

逐提交：
- 83fc83e（确认）：S4 在健康平面上把 sbv0a MTU 改为 1400 后 `repair_infrastructure`，断言 `plane.reply_mtu == 1400` 且 delivery 的 `reply_mtu == 1400`、修复后仍健康。对应 tc_reconcile.go:562-568 `d.replyMTU, d.delivery.replyMTU = mtu, mtu`（只在 namespace≠nil 时，用例在隔离 netns 中跑）。注释引用 564-570 与上游行号对得上（偏差 ≤2 行，可接受）。CI 已过。
- d91438f S2–S4（确认）：
  - filter 名改为匹配 `sb_tc_local`（tc 打印的 TCA_BPF_NAME），由 run 52951396922 的真实输出得出，属测试断言修正，不改产品代码。
  - S4 原断言「空本地接口 → attachment_state_changed 为真、filters 被拆」与上游相反：tc_reconcile.go:234-238 `retainLocalAttachmentStates` 在本地接口为空（移动网络切换）时保留旧的 local attachment，tc_topology.go:11-38 对 local 且 LinkByName 仍在的接口照常查 filters → 无变化。新断言（空 → 不变、仍 1 个 attachment、filter 仍在；改到 sbv0b → 变化、只在 sbv0b、sbv0a 上消失；再回 sbv0a）与上游一致，且比原用例多覆盖了「迁移到新接口」路径。不是削弱用例求绿（确认）。
- d91438f LP4 特权用例 `lp4_sockmap_by_fd_over_the_kernel`（确认）：
  - 真实覆盖生产路径：直接构造 `FdListenerMap(MapFd)`，调用的就是 aya_load.rs:326 交给 TcObjectParts 的同一实现（listener_prod.rs:38-46，BPF_MAP_UPDATE_ELEM(BPF_ANY) / DELETE_ELEM，裸 errno → `KernelError::errno`）。
  - 自建 map 参数与对象一致：BPF_MAP_TYPE_SOCKMAP(15)、key/value 4/4、max_entries 4，对应 tc.bpf.c:281 `MAP(tc_listener_sockets, __u32, __u32, BPF_MAP_TYPE_SOCKMAP, SB_TC_LISTENER_COUNT)` 与 :85 `SB_TC_LISTENER_COUNT 4U`。
  - 断言：监听 TCP 与已绑定 UDP 的 SO_PROTOCOL；TCP4/UDP4 写入成功（tc.go:833 / 856-860）；BPF_ANY 原地替换；删槽成功、再删空槽为 ENOENT 或 EINVAL（tc.go:814-816 的注释与忽略条件一致）；未 listen 的 TCP 套接字写入得 EOPNOTSUPP，且错误文本等于 Go errno 文本（tc.go:823 `errors.Is(err, unix.EOPNOTSUPP)` 触发 direct-listener reload 的那个 errno）。
  - 在 run 52952305255 中真实跑过并通过：两个特权步都列出 `... ok`，特权用例数 18 = ada1cf6 时的 15 + 6eedbf4 的 S2/S3、S4 两个 + d91438f 的 lp4（确认，job 日志逐条列出）；runner 显式设置 KITE_EBPF_PRIV=1，因此用例开头的「未设变量即 return」分支不会走到（确认，依据 runner 配置）。
  - listener_prod.rs 模块头 LP4 行改为指名该用例与 core-ebpf-privileged-tc，§107 指出的不实描述已消除。
- 行为清单与上游注释（确认）：LP1–LP4 每行都注 tc.go 行号；新用例 doc 注释含 tc.go:833、856-860、823-831、815-816；S4 注释含 tc_reconcile.go:235-238 / 564-570、tc_topology.go:11-38。逐一与 /tmp/up 57b271b 比对，行号准确（815-816 实为 814-816 的 if 头与条件，可接受）。
- MIGRATION.md（确认）：两提交未删、未跳过任何用例，无需新登记；direct-listener reload 缺口仍登记在 MIGRATION.md「core-ebpf：B7 原生 netkit 加载与 direct-listener reload 未完成部分」节（tc.go:824-833、954-980）。
- 零 Go（确认）：`git ls-files | grep -E '\.go$|go\.(mod|sum)$'` @d91438f 为空。身份 fk-box bot、Conventional Commits（`test(core-ebpf-tc): …`）、无 Co-authored-by（确认）。

非阻塞：
1. LP4 只测 IPv4 键（TCP4/UDP4）；TCP6/UDP6 键与 MPTCP 删槽路径（tc.go:813-821）没有内核用例。键只是不同的 u32 下标，推断风险低；MPTCP 依赖 runner 内核开 CONFIG_MPTCP，可随 A4（B7 direct-listener reload 特权用例）一起补（推断）。
2. 特权用例「未设 KITE_EBPF_PRIV 即 return 并判过」是全仓一致的模式；若日后有人改 workflow runner 去掉该变量，18 个用例会静默变空跑。建议 workflow 在特权步后 grep `test result: ok. 18 passed` 或每个用例在未设变量时 panic 于 CI 环境（推断，非本批范围）。
3. §110 非阻塞（NL1 未测 rebuild_required）仍开着，归 T7。

结论：**83fc83e 通过、d91438f 通过（确认）；§107 必改已关闭（确认：lp4_sockmap_by_fd_over_the_kernel 真实覆盖 FdListenerMap SOCKMAP update/delete，并在 run 52952305255 的特权 tc `--ignored` 中跑过且通过）。wip/feat/b1b-b6 整体 @d91438f 通过，可合入 integrate（依据 §107/§110/§112）**。b6 已含 b2r@3a44ac3（990bb31），integrate 已在批21 合入 b2r。

合入提示（给 T6，确认：`git merge-tree --write-tree`）：
- 对当前 integrate/ebpf@29572f3 合 d91438f：干净（树 64500ca）。
- 但 T1 批22 要先合 wip/feat/b1b-b8@df2077b 与 fix/netproxy-r14-validate@35b38d7，之后再合 b6 会冲突：
  1. native/core-ebpf/tc/src/delivery_hook_prod_tests.rs（b8 80a5579 把 clsact 的 ENOENT 判定抽成 `kind_unsupported` 并新增 `cls_bpf` 步与 `cls_bpf_enoent_is_unsupported` 用例；b6 6eedbf4 把 `clsact` 改为 `pub(crate)` 供 dataplane_prod_tests.rs:220 `use crate::delivery_hook_prod::tests::{clsact, …}`）。解法：取 b8 版本整段，仅把 `fn clsact` 改为 `pub(crate) fn clsact`；两边用例都保留。
  2. native/concordd/tests/MIGRATION.md（b6 的「B7 原生 netkit 加载与 direct-listener reload 未完成部分」节与 35b38d7 的末尾追加段同处文件末尾）：两段都留，integrate 已有的在前，b6 段在后（同 §109 惯例）。
  3. 解冲突后须跑 rustfmt 与 CI 同款 core-ebpf-tc 测试（含 `cls_bpf_enoent_is_unsupported`）。
- 推断（非阻塞）：b6 的 S2–S4 特权用例只检查 clsact，不走 b8 的 `cls_bpf` skip；在有 clsact 无 cls_bpf 的内核上会失败而非跳过。GitHub runner 有 cls_bpf，不影响 CI；可在合并后顺手让 privileged_paths 也调用 `cls_bpf`（T7）。

## 113. B2d wip/feat/b1b-b2d 3e34a1d（D1）+ b46a168（D8）+ 4444248（D10 pin_dir）+ 540a62a（merge b6@d91438f）+ 清单 05-b2d-behaviour-list.md — 有条件通过 @540a62a（review-b2d）

审查对象：origin/wip/feat/b1b-b2d 头 540a62a（审查期间未变，确认）。范围 ada1cf6..4444248 三个提交与 540a62a 合并提交；上游对照 /tmp/up（sing-box e04d310、sing-ebpf 57b271b、NetProxy dfa0788）。以读代码为主，本机未编译；非特权测试结果引用 b1b-b 在 540a62a 上的本机结果（core-ebpf-tc 500 passed/0 failed/19 ignored，队列日志），该数字本审查未复跑（推断）。

逐提交：
- 3e34a1d D1 `RuleSetHost::backends`（确认）：`policy_backends(shared)` 每次先调提供者、用返回值替换该 scope 的列表，对应 inbound_policy.go:49-69 每次读 `i.tcBackend()` / `cgroupBackendInstance()` / `sharedRewriteInstance()`（行号准确）。规则集状态（版本、`backends` 按名的 `BackendVersion`）存在 `BypassRuleSetState`（config/src/ruleset.rs），按名称而非按句柄实例保存，替换句柄不丢状态，与 Go `&i.localBypassRules.tc` 存在 inbound 上一致。`requires_rebuild` 的查询（bypass_rule_set.rs:223）也走同一入口，也会取到新后端。`rebuilt_backend_receives_the_next_write` 断言重建前全写后端 1、重建后全写后端 2，覆盖意图。未设提供者时行为不变（既有用例不受影响）。
- b46a168 D8 `CurrentSweeper`（确认）：每次 `closed()` / `sweep_flows()` 都取当前 store，None 或已关 → janitor.rs:145-147 `(true, 0, false)`，即 tc_maintenance.go:130-134 `return true, 0, nil`；两次读取之间被关闭时返回 Closed 错误并照常 `Swept(result)` + 告警，与 Go 中 `IsClosed` 后 `SweepFlows` 报错的竞态路径一致。用例覆盖 无后端 / 首个后端 / 重建后旧后端关闭不影响 / 新后端关闭 四态。
- 4444248 D10 `pin_dir.rs`（代码确认，用例见必改 3）：
  - 决定按 NetProxy 定案写明（确认）：决定 = 不留任何 bpffs 路径，aya 0.16 的替换临时 pin 放进每次加载新建、析构即删的私有目录；参考 NetProxy host/google_firewall_coloros_android.go:29-34（只打开别家 pin、无 pin 目录设置，行号准确）与 sing-ebpf loader.go 以 fd 作 `MapReplacements`；理由 = 保持 Go「无我方 pin、他进程无法按路径打开」。清单 D10 行与模块头 P1–P5 表一致。
  - P1 0700 + `create`（已存在即错，不复用）+ `<pid>-<seq>`；P2 statfs `BPF_FS_MAGIC` 0xcafe4a11 检查、不 mount、报错文本与用例逐字一致；P4 Drop 删条目再删目录；P5 只清 `kite-repl-<数字>-<数字>` 且非本进程、`/proc/<pid>` 不存在的目录，非目录与他名不动。pid 复用只会让残留多留一轮（保守，不会误删活进程的目录，推断）。P3 引 loader.go:331-333（`clear(spec.Programs)` 后只装 map，无替换）准确；P5 引 tc_netlink.go:140-167 `reclaimTCSlotFilters` 准确（文件在 sing-ebpf runtime/）。
  - `aya_load.rs` 只改注释；生产接线（每次 loadTCResources / LoadPrivateLookup 持 guard、把 path 交给 `AyaTcLoader.pin_dir`）尚未做，清单标 partial，归 T3/T4（确认）。
- 540a62a merge（确认）：父 4444248 + d91438f，`git merge-tree --write-tree 4444248 d91438f` 得树 12f3423 = 540a62a^{tree}，即无手工改动的自动合并；两侧唯一共改文件 lib.rs（相邻两行 `pub mod`，自动合并正确）。`attach_tc_interfaces` 新签名（`<O, L, K>`、`Ok(None)` 回调、四参闭包）的调用点全部来自 b6 侧（dataplane_prod.rs:224、dataplane_attach_tests.rs 5 处），b2d 的三个提交不含任何调用点，故无需改动；合并后调用点与 d91438f 逐字相同。身份 fk-box bot、消息 `merge: …`（确认）。
- 零 Go（确认）：`git ls-tree -r 540a62a` 无 `.go` / go.mod / go.sum。三个提交 Conventional Commits、fk-box bot、无 Co-authored-by（确认）。

清单 docs/next-gaps/05-b2d-behaviour-list.md 与 /tmp/up 逐条对照（确认）：
| # | 清单所注 | 实际（e04d310 / 57b271b） | 判定 |
|---|---|---|---|
| D1 | inbound_policy.go:49-69 | 49-69 | 准确 |
| D2 | lifecycle_start.go:289-310 | 函数 289，TCConfig 295-311，Android `CompactTCAssignmentCapacity` 312-314 | 偏：漏 312-314（清单文字提到了 Android） |
| D3 | 311-315, 336-338 | `if localEnabled \|\| sharedEnabled` 317-319；`backend == nil → nil,nil,nil` 339-341 | 不准（差 3–6 行） |
| D4 | 316-332 | 320-335 | 不准；另：文字漏了重试前 `trackingErr = E.Errors(trackingErr, closeErr)`（:329），Debug 行打印的是合并后的错误 |
| D5 | 339-342 | 342-345 | 不准（差 3 行） |
| D6 | 343-360 | 346-360 | 偏（起点早 3 行） |
| D7 | 137-141 | 137-141（cgroup Attach 130-136 在前、janitor 142-144 在后） | 准确 |
| D8 | lifecycle_start.go:142-144；tc_maintenance.go:64-140 | 准确；提交/代码注释里的 129-131 实为 130-134 | 准确（注释偏 1–3 行，可接受） |
| D9 | tc_netns.go:43-90；cgroup_netns.go:26-36 | `withTCNetnsFilter` 43-92、`currentNetnsCookie` 26-36 | 准确；建议补 TC 侧入口 tc.go:277-281（`FilterNetns && !EnableLocal` 报错 + `prepareTCNetnsFilter`）、tc.go:509 |
| D10 | loader.go:419-438 | 替换 map 规格 423-443，`MapReplacements` 444-447（419-422 是程序段缺失检查） | 偏（应为 423-447） |
| D11 | lifecycle_resources.go（无行号） | `closeTCDataPlane` 219-221 → `closeTakenTCDataPlane` 205-217 | 缺行号 |
| D12 | tc_dataplane.go:391-397 | runtime/tc_dataplane.go 392-397 | 准确 |

必改（合入 integrate 前，均小改）：
1. 清单 D2–D6、D10、D11 行号按上表改正（D3/D4/D5 偏 3–6 行，不满足「注上游 文件:行号且准确」），D4 补 :329 的错误合并。D2–D6、D11 目前是 todo，但清单是 T3 的移植依据，错行号会被照抄进用例注释（推断）。
2. MIGRATION.md 登记 P2 移植限制：pin_dir.rs 模块头 P2 写「a port limit, see MIGRATION.md」，但 ada1cf6..4444248 未改 MIGRATION.md，540a62a 里也没有 bpffs / pin_dir 条目（确认：grep 无结果；540a62a 相对 ada1cf6 的 MIGRATION.md 13 行增量全部来自 b6）。补一行：Go 无 bpffs 依赖 → 本移植要求 /sys/fs/bpf 为 bpffs、否则 `replacement eBPF map pins need bpffs at …`，原因 aya 0.16 无 fd 替换。
3. `p2_p4_real_bpffs`：doc 注释称「the loader's pins live in the directory」，用例实际只 mount bpffs、建目录、drop，从未 pin 任何对象，P4 在真实 bpffs 上「删残留 pin」没有被测到（确认）。二选一（推荐前者）：在目录里 BPF_OBJ_PIN 一个真实 map（或用 `core_ebpf_loader::load` 带替换走一次），断言 drop 后 mount 为空；或把注释改成实情。另须在真实内核跑过：该用例是 `--lib` 内 `#[ignore]`，release.yml 的 core-ebpf「TC runtime tests (privileged, sudo)」与 core-ebpf-privileged-tc 的 `-p core-ebpf-tc --lib -- --ignored` 都会自动带上它（确认，读 540a62a 的 release.yml:241-245、336-340），但 b2d 头尚无任何 CI run；以 T4 的特权 dispatch 日志中出现 `pin_dir::tests::p2_p4_real_bpffs ... ok` 为准。

非阻塞：
1. D1 接线（给 T3）：Go `tcBackend()` 读的是独立的 `tcDataPlaneAccess` RWMutex（lifecycle_resources.go:50-57），不是 lifecycleAccess。提供者在 `bypassRuleSetAccess` 下被调用，且 loop 的重试在持 ext `Interfaces` 时进入（§42 ③），所以提供者绝不能取 `Interfaces`，应读一个与 tcDataPlaneAccess 等价的独立锁/槽，否则自锁（推断）。返回的句柄须把 `requires_rebuild` 转给后端，并带上 Go 的启用条件（shared：`sharedSocketAssignEnabled`、`sharedRewriteEnabled`；local：`localSocketAssignEnabled`、`localCgroupEnabled`）。bypass_host.rs 模块头 §42 ③ 那段「reaches its backends through RuleSetHost's own list」应补一句提供者的情形。
2. `p2_p4_real_bpffs` 若在 mount 之后断言失败会留下挂载点（umount2 在末尾），Scratch 的 remove_dir_all 随之失败；可用 guard 在 Drop 里 umount（推断，仅影响 CI 机器）。
3. `CurrentSweeper` 一轮读两次提供者（closed + sweep）；与 Go 单次读 + IsClosed 等价，仅多一次锁，无需改。

结论：**3e34a1d（D1）、b46a168（D8）代码通过；4444248（D10）代码通过、按 NetProxy 的决定写明；540a62a 合并正确（确认：自动合并树一致，attach_tc_interfaces 调用点只在 b6 侧、无需改）。b2d @540a62a 有条件通过：必改 1（清单行号）、2（MIGRATION.md 登记 P2）、3（p2_p4_real_bpffs 真 pin 或改注释，并在特权 CI 跑过）完成后可合入 integrate（确认为文档/用例层面，产品代码无必改）。**

## 114. T7 扫尾批审：fix/r15-b8-nb 3574694 + ee59d6d（§105/§106 非阻塞）、fix/r15-nl1 adf2333（§110 非阻塞）、fix/r15-pkgcheck 580a3d7（§109 非阻塞）— 三个分支均通过（review-t9）

方式：读代码 + 上游对照（cilium/ebpf 862b60f、netlink b006b90、sing-ebpf 57b271b、NetProxy dfa0788）；sweep-t7 已在本机跑过各包测试（core-ebpf-probe 102/5ign、core-ebpf-tc 484/15ign @ee59d6d；core-ebpf-tc 480/18ign @adf2333；concordd --bin 128 过 @580a3d7），本节不重复编译。

### 114.1 fix/r15-b8-nb @ee59d6d（基于 b8@df2077b）— 通过
- §105 `program_type_name`（确认）：`PROGRAM_TYPE_NAMES` 33 项与 types.go:205-239 常量顺序一一对应；用例把整表拼接比对 `_ProgramType_name_0`、累计偏移比对 `_ProgramType_index_0`（types_string.go:127,133），逐字一致（已对照上游文件）。Windows：`WINDOWS_TAG = 1<<28` 即 platform/constants.go:8-11 的 `WindowsTag`（`iota<<platformShift`，shift 28）；`WindowsTag|1..4` → WindowsXDP/Bind/CGroupSockAddr/SockOps、`|998..999` → WindowsXDPTest/Sample（types.go:244-251），区间与 String() 的三个 case（types_string.go:138-151）相同，其余 `ProgramType(<n>)`。边界用例覆盖 32/33、tag 本身、两段 Windows 的两端外一位与 u32::MAX。
- 旧用例 `ProgramType(5)` → `TracePoint` 的改动正当，不是求绿削弱（确认）：唯一调用点 `attach_netns_with` 的文本对应 link/netns.go:26 `fmt.Errorf("can't attach %v to network namespace", t)`，`%v` 走 Stringer，Go 实际输出就是 `can't attach TracePoint to network namespace`；旧断言是按旧的 3 项残表写的，本身与上游不符。数字回退路径没有丢：同一用例新增 `Some(33)` → `ProgramType(33)`。integrate/3ef3724 内无其他 `ProgramType(` 断言（git grep 确认）。
- §106 `rn_link_encap_type_by_index_over_the_kernel`（确认）：lo（index 1）→ "loopback"（nl_linux.go:177 `EncapType`、:244 ARPHRD_LOOPBACK），大 index → ENODEV 映射为 `Link not found`（link_linux.go:1738-1741 execGetLink）；实现走 LinkByIndex 同一请求（:1723-1733，IFLA_EXT_MASK RTEXT_FILTER_VF）。非特权，lo 在每个 netns 都是 index 1（推断，Linux 注册顺序；CI 容器同样成立）。注释行号（:1723-1756、:1738-1741、:1772）核对准确。

### 114.2 fix/r15-nl1 @adf2333（基于 b6@d91438f）— 通过
- 行为对照（确认）：`LoadPrivateLookup` 先 `requireUsableLocked`（tc.go:1379-1381 → :640-642 → map.go:430-435：runtime 为空先报 closed，否则返回 rebuildRequired），再判 `ifindex==0 || generation!=` stale（:1382-1384），最后才 `BPFGen.LoadPrivateLookup`。用例经 host address 更新失败且回滚失败进入 invalidate（tc.go:1225 `invalidateLocked("host address policy", err)` → :675-683 → map.go:437-440），断言文本 `TC backend requires rebuild after failed host address policy rollback` 与 `E.New(scope," backend requires rebuild after failed ",operation," rollback")` 拼出的文本逐字一致；ifindex 0 与错代都先得 RebuildRequired（顺序正确）；`LoadNetkitDeliveryPrograms` 同样先 requireUsable（tc.go:1328-1330）；全程 `o.log()` 为空即未加载；close 后 closed 优先于 rebuild 标记（map.go:431-433）。
- `backend_with_host` 拆分不影响其他用例（确认）：`backend_over` 现在只是 `backend_with_host(objects, storage, FakeHost::default())`，与原先内联的 `Box::new(FakeHost::default())` 等价；其它用例只经 `backend`/`backend_over`，行为不变（sweep-t7 本机 480/18ign 全绿佐证）。

### 114.3 fix/r15-pkgcheck @580a3d7（基于 fix/netproxy-r14-validate@35b38d7）— 通过，符合「按 NetProxy」定案
- 决定 + 参考 + 理由齐全（确认，gen.rs `eb_check_settings` 文档注释）：决定 = APP_MODE 之后依次校验 PROXY_PACKAGES、BYPASS_PACKAGES 每一项，两张名单都查、与模式无关，非法即生成失败；参考 = NetProxy validateOuter（inbound/config.go:178-187：先 app.mode，再 `for _, values := range [][]string{ProxyApps, BypassApps}` 逐项 `ParsePackageRef`，applications.go:20-51）；理由 = NetProxy 拒收此类配置，而 gen 以前把非法项交给 pkg_uids 当「未安装」警告后丢弃，拼错会静默改变代理对象。顺序（mode → Proxy → Bypass → validateEBPF）与上游一致，用例逐条断言（APP_MODE 错先报、Proxy 先于 Bypass、Bypass 先于 EBPF_UDP_TIMEOUT）。
- 条目语法与报错文本用 kite 的（确认，属于可接受的有意偏离）：kite apps::Entry 允许裸包名、user ≤ MAX_USER(21473)，文本 `<KEY> 每项要是 包名 或 用户ID:包名` / `<KEY> 含不允许的字符` 来自 settings.rs:198-214（面板 API Kind::Packages 同一函数 `def.validate`）。NetProxy 强制 `<用户ID>:<包名>`、user ≤ u32、三种文本。kite 的 settings.ini 名单格式本就不同于 NetProxy JSON（裸包名是 kite 既有语义），且 §109 已有 APP_MODE「kite 值名与文本」先例；保持「面板接受的值一定能生成」比照抄上游文本更重要（推断：与 §109 定案精神一致）。包名字符集 `[A-Za-z0-9._]` 两边相同。
- docs/ebpf-config.md 同步（确认）：设置检查段落补了 `PROXY_PACKAGES` 再 `BYPASS_PACKAGES`、config.go:181-187、两张都查、与 APP_MODE 无关、沿用 kite 文本、以前只当未安装忽略。
- 调用面（确认）：`eb_check_settings` 只在 `eb_from_settings`（gen.rs:908，p.ebpf 生成入口）调用；tests/api.rs:470 的 `settings-pkgs` 是面板 API 拒写用例，不经 gen，不受影响。
- tests/gen.rs（本机缺 qjs 未跑）：读 fixture，只有 `PROXY_PACKAGES="com.example.chat com.example.gone"`（:282）与 `BYPASS_PACKAGES="com.example.video"`（:298），均为合法裸包名；`com.example.gone` 仍走「未安装已忽略」分支，不会被新检查拦下（推断：读代码，未执行）。CI 复核：wip/ci/review-r15-sweep @80fd073（= 3ef3724 依次 merge 三个分支）workflow_dispatch release.yml，run 52956958297，提交本节时未结束，结论待读（concordd 作业含 tests/gen.rs）。

### 114.4 与 integrate 的合入（git merge-tree，确认）
| 分支 | × integrate/ebpf abd8b60（批22） | × 3ef3724（批23，尚未 push） |
|---|---|---|
| fix/r15-b8-nb@ee59d6d | 干净 | 干净 |
| fix/r15-nl1@adf2333 | 冲突：MIGRATION.md、delivery_hook_prod_tests.rs（即 §112 已知的 b6 冲突，来自 d91438f 而非 adf2333） | 干净 |
| fix/r15-pkgcheck@580a3d7 | 干净 | 干净 |

在 3ef3724 上按 b8-nb → nl1 → pkgcheck 依次合并全程无冲突，结果树相对 3ef3724 的 diff 恰为三个分支自身改动之和（6 文件 +217/-10）；合并后 `can't attach TracePoint…`、`pub(crate) fn clsact`、hp3a 均在；零 Go 为空（确认）。
建议：批24 必须在批23（3ef3724）push 之后做，基于 integrate/ebpf=3ef3724 依次 merge 三个分支，无需手工解冲突。若批23 因故未合，fix/r15-nl1 不可单独先合（会把 b6 整体带进来），只合 b8-nb 与 pkgcheck，nl1 等 b6。

结论：**fix/r15-b8-nb@ee59d6d、fix/r15-nl1@adf2333、fix/r15-pkgcheck@580a3d7 全部通过（代码层面确认），可在批23 之后进批24；pkgcheck 的 tests/gen.rs 以 run 52956958297 或批24 PR run 的 concordd 作业为准。T7d（privileged_paths 补 cls_bpf skip）仍待在批23 之后基于 integrate 开 fix/r15-s2s4-skip。**

## 115. B7K 独立审查：wip/feat/b1b-b7k @57bf996（66e019e 清单、492673e aya_later、9b7bb01 merge b2d@b45950c、57bf996 行号）— 有条件通过（review-b7k）

基线：sing-ebpf 57b271b `internal/core/{tc.go,loader.go}`、cilium/ebpf 862b60f `map.go`。审查方式：读代码 + 读 CI，未本机编译。

### 115.1 K1–K6 对照上游
- K1（确认）：`AyaTcLoader.later_loads` 为 `Some` 时每个 attempt 的 `AyaTcMaps` 带 `LaterContext`（plain/storage 对象、map inputs、attempt、netns cookie），`programs_plan` = `maps_plan(attempt)` + 后续 selections，即 Go 把 `b.runtime.maps` 整体交给 `loadObjectPrograms`（tc.go:967、1343）与 `MapReplacements`（tc.go:1395-1396；loader.go:423-447）。`None` 时三条路径仍是 NL4/LP2 过渡错误（`k1_without_later_loads_keeps_the_interim_errors`）。`program_fd` 改为倒序且按 `names` 过滤，使 K5 替换后查到新程序（确认）。
- K2（确认）：map 改名 `sb_private_ctl/sb_private_sock/sb_private_gate`、程序 `sb_private_lkup` 对 tc.go:1389-1392；替换 `private_control_map←tc_control`、`private_listeners←tc_listener_sockets` 对 :1394-1397。runtime 缺 map 时报 `eBPF object is missing map <name>`：Go 此处传 nil map（推断会以 cilium 自己的文本失败），生产 runtime 恒有这两个 map，属移植内防御，可接受。特权用例按 map id 断言两张替换 map 复用、gate 为对象自有（强于上游无测试的现状）。
- K3（确认）：key 0 = `[2]uint32{ifindex, generation}` 本机序、`BPF_ANY` 对 tc.go:1403 + map.go:1032-1034；put 失败 `update: <e>`（`map_update_error_text`）；Freeze `can't freeze map: <errno>` 对 map.go:1604-1616（V3：<5.2 特性缺失文本不复刻，Android 5.4+ 无影响，推断）。put/freeze 失败关闭 collection 在 native_load.rs:80-84，对 tc.go:1406-1408。特权用例断言冻结后用户态写 EPERM、值保留、二次 put 文本 = `update: operation not permitted`、owned fd 名为 `sb_private_lkup`。非特权 `k3` 只断言前缀（非 root 时 bpf() 先报 EPERM，无法固定 errno），可接受。
- K4（确认）：`selfStorageActive` → storage 对象（tc.go:1331-1334），未配置报 `parse eBPF object: no TC storage object`（loader.go:394-397 的 `E.Cause(err,"parse eBPF object")` 形态）；两个 selection 的 section/内核名/顺序对 :1339-1346；每程序独立 fd（DetachProgram 语义，loader.go:470-480）。特权用例四种 (privateIngress, reserved) 组合全加载、关一个不影响另一个。
- K5（确认）：仅 runtime 已有 `sb_tc_deliver` 时加载 `classifier/isolated_delivery_legacy`（tc.go:961-966），用 plain 对象（:967 `loadTC`，storage attempt 亦然）；加载失败返回错误且保留旧程序（:968-970）；成功后关旧程序、关闭错误作为结果（:971-977）。`programsExposed`/`Enabled` 前置检查与 `tcpListenerMap=false` 在 listener.rs L4（已审）。aya `unload()` 会卸掉 aya 自持的 link，而 Go `Close()` 只关 fd；但 :955 保证此时程序未暴露、未挂载，结果相同（推断，读代码）。
- K6（确认）：每次后续加载各建 `ReplacementPinDir`，drop 即删；非 bpffs 根在解析前报 `replacement eBPF map pins need bpffs at <root>: <e>`。Go 无 pin（MIGRATION.md 已登记为移植限制，§113②）。三个特权用例末尾断言 bpffs 目录为空。

### 115.2 单测注释行号（确认，逐条对 /tmp/up 核对）
tc.go:954-980、961-966、966、967、973、1325-1349、1331-1348、1343、1376-1411、1385-1401、1389-1392、1391、1392、1395-1396、1402-1411、1403；loader.go:380-481（函数止于 481）、423-447；map.go:1032-1034、1604-1616 —— 全部准确。57bf996 的修正（970→967、965→966、1393/1394→1391/1392、973-976→973、490→481、419-438→423-447）均正确。

### 115.3 已知差异评估
- V2 private lookup 非 errno 类错误用 aya 措辞（推断可接受）：Go 文本为 cilium `NewCollectionWithOptions` 链（如 `program sb_private_lkup: load program: …`），调用方只把任何错误当作 netkit 不可用 → 回退（B6 决定），不解析文本；errno 类只给裸 errno 文本，同样比 Go 少前缀。非阻塞：建议在 MIGRATION.md B7 表补一行登记 V2–V4（目前只登记 V1）。
- V4 runtime 未加载 delivery 时不再解析对象（推断可接受）：两边都不替换、返回 nil。唯一可观察差异是 storage attempt 下 plain 对象缺 storage 专有 map 时 Go 会报 `eBPF object is missing map …`（loader.go:428-432）而这里返回 Ok；该情形需 TCP listener 注册却没有 delivery 程序，生产路径不出现。
- V1 netkit 程序不带 expected attach type（推断可接受）：内核 `bpf_prog_load_check_attach` 对 SCHED_CLS 不看 expected_attach_type，netkit/tcx link 只校验 link 的 attach_type 与 prog type（`bpf_prog_attach_check_attach_type`），verifier 对 SCHED_CLS 返回码也不依赖它。CI 内核 CONFIG_NETKIT=y，`k4_netkit_programs_load_over_the_runtime_maps` 与 `hp2_hp4_netkit_links` 均 ok；但前者只加载不 attach，后者用的不是 aya_later 加载的程序，所以「aya 加载的 sb_nk_* 能 attach 到 netkit」尚无直接内核证据。非阻塞：建议 B2d 接线后在 hp2_hp4 风格用例里用 `load_native_programs` 的 fd 做一次 netkit primary/peer attach（MIGRATION.md 新表第 2 行已写此去向）。

### 115.4 merge 9b7bb01 的 MIGRATION.md（确认）
B7 节标题改为「b6 决策 + b7k 内核侧」，新增已移植说明与三个特权用例名；删去的三行（LoadPrivateLookup/LoadNetkitDeliveryPrograms 内核侧、direct-listener reload）现均由 K2–K5 实现并有用例，不是误删；LP2 的「reload 失败则两错误 join」行为保留在新第 1 行（`later_loads: None`）。b2d 的「B2d 替换 pin 目录需要 bpffs」节完整保留在其后。无其他登记丢失（diff b45950c..9b7bb01 只动该节）。

### 115.5 CI：dispatch run 52957702771（wip/ci/b1b-b7k-privileged @57bf996）
- core-ebpf-privileged-tc success（确认，作业日志）：`--lib --ignored` 22 passed/0 failed，含 `aya_later::tests::k2_k3_private_lookup_over_the_runtime_maps`、`k4_netkit_programs_load_over_the_runtime_maps`、`k5_direct_reload_swaps_the_delivery_program` 三个 ok；第二步 delivery 8 passed（含 hp2_hp4_netkit_links，CONFIG_NETKIT=y）。`pin_dir::tests::p2_p4_real_bpffs ... ok` 但这是 b45950c 的旧版（未真实 pin），**不能**作为 §113③ 关闭依据。
- panel、concordd success；core、core-ebpf、core-ebpf-ext 提交本节时仍在跑 → 待读（确认）。

### 115.6 结论
**有条件通过**（代码层面确认）。必改/合入前提：
1. b7k 须再 merge 一次 b2d 当前头 f5026dd（§113③ 真实 pin 的 p2_p4_real_bpffs；`git merge-tree` 确认干净）。真实 pin 版 p2_p4_real_bpffs 已在 b2d 的特权 run 52957800709 @f5026dd 跑过 ok（§116，确认）；merge 后对 b7k 新头再 dispatch 一次特权 CI，确认组合后 p2_p4_real_bpffs 与 K2–K5 三个特权用例仍 ok。
2. run 52957702771 的 core、core-ebpf（fmt + 非特权 tc）、core-ebpf-ext 须全绿。
3. 合入顺序：b7k 依赖 b2d，b2d（§113 三项关闭后）先合或与 b7k 同批、b2d 在前。
非阻塞：V2–V4 补登记 MIGRATION.md；V1 的 netkit attach 直接内核用例留给接线；生产 `AyaLaterLoads` 构造与 private_lookup 对象字节来源归 b1b-a（T3）。零 Go 为空（确认）。

## 116. b2d §113 复核：2cd400a（①清单行号）+ b45950c（②MIGRATION.md 登记 bpffs 限制）+ f5026dd（③p2_p4_real_bpffs 真实 pin）— §113 必改全部关闭，b2d @f5026dd 通过（b2d-recheck）

（§115 留给并行的 review-b7k。）审查对象：origin/wip/feat/b1b-b2d 头 f5026dd（540a62a..f5026dd 三个提交，确认）；上游对照 sing-box e04d310、sing-ebpf 57b271b。读 diff 与 CI 日志，本机未编译 b2d。

- 2cd400a docs（§113 ① 关闭，确认）：清单 D2 改为 lifecycle_start.go:289-311 + Android 312-314，D3 317-319/339-341，D4 320-335 并写明 :329 `trackingErr = E.Errors(trackingErr, closeErr)` 与 Debug 打印合并后错误、重试失败返回重试错误（336-338），D5 342-345，D6 346-360，D10 loader.go:423-447（规格 423-443、`MapReplacements` 444-447），D11 lifecycle_resources.go:205-221（`closeTCDataPlane` 219-221 → `closeTakenTCDataPlane` 205-217）。与 §113 对照表逐项一致，并对上游源码抽查 317-319、:329、339-346、loader.go:423/444-447、lifecycle_resources.go:205/219-221 均准确。pin_dir.rs 模块头与 aya_load.rs A5 的 419-438 同步改为 423-447。§113 对 D9 补 tc.go:277-281/509 的建议未做（原为建议，非必改）。
- b45950c docs（§113 ② 关闭，确认）：MIGRATION.md 末尾新增「core-ebpf：B2d 替换 pin 目录需要 bpffs（移植限制）」节：原因（aya 0.16 无 fd 替换，`map_pin_path` 复用）、报错文本 `replacement eBPF map pins need bpffs at <root>: <e>` 与 pin_dir.rs P2 一致、Go 对照 loader.go:423-447，表列五个 pin_dir 用例与去向（aya 提供 fd 替换后去掉）；只追加，既有条目未动。
- f5026dd test（§113 ③ 与非阻塞② 关闭，确认）：`p2_p4_real_bpffs` 在 `ReplacementPinDir` 内 BPF_MAP_CREATE 一个 array map（type 2，key/value 4，1 项）并 BPF_OBJ_PIN 为 `kite_repl_1_0`，断言按路径 BPF_OBJ_GET 可开、目录内只有该 pin；drop 后目录不存在、mount 为空、BPF_OBJ_GET 失败、map 经 fd 的 BPF_OBJ_GET_INFO_BY_FD 仍得 type=2。bpf_attr 偏移核对：OBJ_PIN/GET 的 pathname@0、bpf_fd@8，GET_INFO 的 bpf_fd@0、info_len@4、info@8，命令号 0/6/7/15，均正确。`Mounted` guard 在 Drop 里 umount2，晚于 `Scratch` 声明故先于其析构，断言失败也不留挂载点。原断言全保留，用例名不变。
- 特权 CI run 52957800709（wip/ci/b1b-b2d-privileged，checkout 确为 f5026dd27493d503ccb7367f6e99f6444f18778b，确认）：core-ebpf-privileged-tc 作业 success；「Privileged core-ebpf-tc tests (sudo)」命令为 `cargo +stable test --release -j1 -p core-ebpf-tc --lib --config "target.'cfg(all())'.runner = ['sudo', '-E', 'env', 'KITE_EBPF_PRIV=1']" -- --ignored --test-threads=1`，19 passed/0 failed，其中 `test pin_dir::tests::p2_p4_real_bpffs ... ok`（确认）。runner 以 `env KITE_EBPF_PRIV=1` 启动测试二进制，用例开头 `KITE_EBPF_PRIV != "1"` 才走跳过分支，故未跳过（确认，依命令行；被捕获的 stderr 本身不可见）；同一二进制的其他 root 用例（lp4_sockmap_by_fd_over_the_kernel、hp2_hp4_netkit_links 等）同步通过亦佐证。「Delivery hook / handle kernel steps」8/8 通过。同 run 的 panel success；core、core-ebpf（其「TC runtime tests (privileged, sudo)」也会跑该用例）、core-ebpf-ext、concordd 读取时仍 in_progress → 待读（三提交只动文档、MIGRATION.md 与一个 `#[ignore]` 用例，推断不影响这些作业）。

结论：**§113 必改 ①②③ 全部关闭（确认），b2d @f5026dd 通过，可合入 integrate（依据 §113/§116）。合入顺序：在批23（b6@d91438f，b2d 已含）与批24 之后；b2d 合入后 b7k 才能在其上审合。run 52957800709 余下作业结论在合入前补读（或以批次 PR run 为准）。**

## 117. fix/r15-s2s4-skip @09b1629：privileged_paths setup() 加 cls_bpf 跳过 — 通过（review-t17）

审查对象：fix/r15-s2s4-skip 09b16291951d4959cfe7f2acbbca9c7e4eea983e，父提交即 integrate/ebpf 85ce1bc（单提交 `test(core-ebpf-tc): skip S2-S4 privileged paths on a kernel without cls_bpf`，2 文件 +8/−4，确认）。来源：§112 非阻塞 / T7d。只读代码与 CI 日志，本机未编译。

- 改动（确认）：delivery_hook_prod_tests.rs `fn cls_bpf` → `pub(crate)`（函数体未动）；dataplane_prod_tests.rs `privileged_paths` 的 use 加 `cls_bpf`，`setup()` 在 `clsact` 检查后加 `if !cls_bpf(&mut k, index) { return None; }`；模块注释与 setup 文档同步。S2/S3/S4 用例体与断言一字未动，未削弱。
- REQUIRE 语义（确认，读代码）：`cls_bpf` 以 `kernel_has("cls_bpf", r.map_err(kind_unsupported))` 判定——仅分类器 ENOENT 被映射为 EOPNOTSUPP 才跳过；`KITE_TC_REQUIRE_FEATURES=1` 时 EOPNOTSUPP 转 panic，其他错误一律 panic（`kernel_has_with` 及 `kernel_has_skips_only_unsupported`/`cls_bpf_enoent_is_unsupported` 单测覆盖）。release.yml「Delivery hook / handle kernel steps」带 `KITE_TC_REQUIRE_FEATURES: '1'` 且过滤串含 `dataplane_prod`，并要求 `test result: ok. N passed`（N≥1），故 CI 上缺 cls_bpf 会失败而非静默跳过。与 HP5/HP6（delivery_hook_prod_tests.rs:455、499 同样 `clsact || cls_bpf`）一致。
- 临时探测 filter 清理（确认/推断）：探测为 sbv0a 上 ingress `sb_cls_probe`，handle=prio=0x7ffe，经 `attach_owned_filter` 在当前（isolated）netns 挂上后立即 `close()`，走 `NetlinkTcOps::delete`（RTM_DELTFILTER 按 ifindex/handle/prio，kind bpf），只删该 filter，不动 clsact qdisc（确认）。0x7ffe 与平面使用的 DEFAULT_TC_PRIORITY=1、TC_RETURN_FILTER_HANDLE=0x5349 不冲突，S2–S4 对 `tc filter show` 的断言是 `contains/!contains(LOCAL_FILTER)`，探测名不同且已删除，不会误中（确认）。close 失败会 `unwrap` panic 而非留下残留（确认）。探测程序 fd 在函数返回时关闭，filter 已先删（推断无影响）。返回 None 时 veth 留在 `isolated` 的临时 netns 内随之销毁，与原 clsact 跳过路径相同（推断）。
- 零 Go：`git ls-tree -r 09b1629 | grep -E '\.go$|go\.(mod|sum)$'` 为空（确认）。
- 真实内核证据：
  - PR #36 run 52957967102 @85ce1bc（不含本提交）core-ebpf-privileged-tc：18/18 与 REQUIRE 步 8/8 通过，日志 `CONFIG_NET_SCH_INGRESS=m / CONFIG_NET_CLS_BPF=m / CONFIG_NETKIT=y`，s2_s3/s4 ok（确认）→ CI 内核有 cls_bpf，新增探测在 CI 上应走 `true` 分支（推断）。
  - dispatch run 52958516232（wip/ci/review-s2s4 = 09b1629，workflow_dispatch release.yml）：提交本节时 core-ebpf-privileged-tc in_progress，其余 queued → 待读（确认）。读取点：两步中 `dataplane_prod::tests::privileged_paths::s2_s3_start_success_path`、`s4_runtime_calls_success_path` 仍 ok，且无 `skipped: kernel without cls_bpf`。

结论：**通过（代码层面确认）**。可并入批 25（与 b2d@f5026dd 同批或其后，二者文件不相交，推断无冲突）。合入前补读 run 52958516232 的 core-ebpf-privileged-tc（或以批次 PR run 为准）。wip/ci/review-s2s4 读完可删（推断）。

## 118. b2d 接线审查：wip/feat/b1b-b2d-wire @92100de（b59c313、d2c734f、0bb048a、1b6da54、076ab69、92100de）— 有条件通过，当前头不可合（review-wire）

基线：sing-box e04d310、sing-ebpf 57b271b、NetProxy dfa0788。只读代码 + 读 CI，未本机编译。

### 118.1 ext executor.rs 五段接线（对照 lifecycle_start.go:68-144、lifecycle_resources.go:50-57/167-221、lifecycle_close.go:31-47、tc_maintenance.go:64-75）
- ReclaimPreviousTcDataPlane → `close_tc_data_plane`：take → close → 仍开放回、空错误补 `TC eBPF data plane remained open after close`；Cause「reclaim previous TC data plane」由 runtime-core start.rs:303 加（确认）。
- StartTcListeners → `tc_dataplane::start_tc_listeners`：私有 netns 首次建、复用；plan = tcp/udp、IPv4 恒真、IPv6 = socketAssignIPv6Enabled（inbound.go:201-203）；注册走 L8（确认）。
- StartTcDataPlane：W0 默认接口/主机地址/local 只在 local SA、shared 只在 shared SA（lifecycle_start.go:93-104）；D2–D6 交给 `tc_start::start_tc_data_plane`；有 backend 才置 tc_backend/tc_data_plane（确认）。
- EnableTcBackend → `enable_tc_backend(started_backend)`（:137-141）（确认）。
- StartTcAssignmentJanitor：已起/无 backend 不起；`!shared_rewrite` 门在 runtime-core start.rs:337（:142）；sweeper = `CurrentSweeper(janitor_store_source(CurrentTcBackend))`（确认）。
- 关闭顺序：`TcHookResource::close` = take runtime → Disable → 关 TC 监听 → closeTaken（仍开放回），与 closeResources 的 TC 部分（lifecycle_close.go:34-41）同序（确认）；namespace 作为 dependency 后关（:49-57）（推断：依赖 runtime-core 资源次序，未逐行核）。
- 锁：`CurrentTcBackend` 独立 Mutex，`Interfaces::set/take_tc_data_plane` 同步发布（相当 tcDataPlaneAccess）；锁序只有 Interfaces→CurrentTcBackend 单向。janitor 线程只取 `CurrentTcBackend` 短锁 + `InterfaceWarnings` Arc + 诊断 Arc，不拿 Interfaces 锁；requester 只 `h.request()`；`start_tc_assignment_janitor` 里 workers 锁是 if 条件里的临时 guard，Interfaces 锁每次临时取 → 无自锁、无反序（确认，读代码）。

### 118.2 core-ebpf-tc：tc_start D2–D7/D11/D11a、tc_listeners L2–L10、prepare_prod W1/W2
- D2 TCConfig 字段与 :295-314 逐项一致（generation `max(1)` 再掩码 = tcNetworkGeneration；Android 8192）；D3/D4/D5/D6 的顺序与错误合并与 :315-360 一致，含 D4「关不掉不重试」「重试失败返回重试错误」、D6「无论成败先 set」（确认）。
- L3–L5/L9/L10 与 listener.go:113-215/267-323 一致（已起判定、tcp4→udp4→tcp6→udp6、复用首端口、注册成功才发布、端口 0/无监听两条错误）（确认）。L8 rollback 倒序注销（inbound_connection.go:250-295）（确认）。
- W1 与 access.go:59-78 一致（PreparedMap 错误原样返回、storage 仅 local、失败时既不 Activate 也不 fallback）（确认）。
- W2：`with_replacement_pin_dir` 每次加载 `ReplacementPinDir::create()`，path 交 `AyaTcLoader.pin_dir`，load 返回即 drop（成败都删），建不了原样报错；单测 w2_each_load_holds_its_own_pin_dir 覆盖成/败/建失败，特权 w2_prepare_tc_backend_over_the_kernel 在 CI 实跑 ok（确认）。
- 单测注释行号抽查：lifecycle_start.go 289/312-314/320-338/326-328/339-345/346-360/137-141、listener.go 80/113/148-160/172-187/190-215/267-323、inbound_connection.go 207-247/250 均准确（确认）。断言不弱于上游：D4 断言完整 log 与合并文本，D11 覆盖三种结局（确认）；d11a_current_backend_slot_has_its_own_lock 只持一个无关 Mutex，证明力弱（非阻塞）。

### 118.3 NetProxy 定案 N1–N3
- N1：决定+参考+理由齐全；update-resources.yml:100-108 确为 GOOS=android GOARCH=arm64 构建（确认）→ 合理。
- N2：决定与理由合理（失败而不是静默不回 ICMP），但**参考行号错**：tc.go:466-473 是 policy map 列表；ICMP 对象加载及失败 `E.Errors(err, backend.Close())` 在 tc.go:480-486（确认）。NetProxy ebpf.go:21-22 正确。
- N3：写明决定+理由；参考写「NetProxy 无此状态」合理；启动前失败避免 L11 黑洞，合理（推断）。注意 N3 下每次 TC 启动都会经 D4 关掉 process tracker 再重试失败——与上游语义一致，启动本就失败，无害（推断）。

### 118.4 其他
- backend.rs `pub(crate) mod tests` 与 backend_tests.rs 三个辅助 pub(crate)：仅 cfg(test)，无害（确认）。
- probe：GetNetnsCookie=122、RedirectPeer=155 与 linux uapi bpf.h 一致（推断，凭 uapi 枚举）。
- 零 Go：`git ls-files | grep -E '\.go$|go\.(mod|sum)$'` 为空（确认）。
- MIGRATION.md：wire 未退役/跳过任何测试，无需登记（确认）；建议把 N2/N3、L11 作为移植限制各记一句（非阻塞）。

### 118.5 CI：dispatch run 52957841405（wip/ci/b1b-b2d-wire @076ab69）
- panel、concordd、core-ebpf-privileged-tc success：`prepare_prod::tests::w2_prepare_tc_backend_over_the_kernel ... ok`、`tc_listeners::tests::l6_l7_prod_listener_binds_and_reports_its_port ... ok`，21 passed/0 failed（确认）。
- **core-ebpf-ext failure**：`error[E0433]: cannot find flow_sweep in core_ebpf_tc` @ ext/src/executor.rs:575（确认）。`flow_sweep` 是 assignment_store.rs:48-49 的私有子模块，经 `pub use flow_sweep::CurrentSweeper` 再导出。
- core-ebpf、core 写本节时 in_progress → 待读。

### 118.6 必改（归 b1b-a）
1. （阻塞，确认）executor.rs:575 改为 `core_ebpf_tc::assignment_store::CurrentSweeper`，重跑 core-ebpf-ext 至绿。
2. （确认）TC 监听关闭缺 self-bypass 注销：上游 closeListeners 对 tcListeners 用 `closeWithCleanup(i.unregisterListenerSockets)`（inbound_connection.go:26-31、33-…），`TcHookResource` 用的是 `close()`（=closeWithCleanup(nil)）。无 sk_release 钩子（NeedsUserspaceUnregister）时 L8 注册的 cookie 永不删除，self-bypass sockets map 随重启泄漏。改：`InternalListenerSet` 增 `close_with_cleanup`，TcHookResource 传 socket_cookie+unregister_cookie（needs_userspace_unregister 才做），清单 L9 同步，加单测。
3. （确认）executor.rs:521 `generation.current()` 改 `generation.ensure()`：上游 :310 `ensureNetworkGeneration` 把 0 写成 1，之后 diagnostics（diagnostics_snapshot.go:33）与 reconcile（interface_reconcile.go:94）读到 1；现实现状态仍为 0。
4. （确认，文档）06 清单与 prepare_prod.rs 模块头 N2 参考改为 tc.go:480-486。

### 118.7 非阻塞
- ReclaimPreviousTcDataPlane / TcHookResource 在持 Interfaces 锁时 Close runtime（上游在 tcDataPlaneAccess 外关）；tc crate 不回调 ext，推断无死锁，只延长 monitor round 等待。
- start_tc_listeners 取到 namespace 后放锁再起监听（上游整段持 tcNamespaceAccess）；lifecycle 串行，推断无影响。
- prepare_prod.rs / prepare_prod_tests.rs / 06 清单仍写 loader.go:419-438，b2d f5026dd 已改 423-447，merge 时同步。

### 118.8 合并检查（git merge-tree，确认）
- wire × b2d@f5026dd：唯一冲突 docs/next-gaps/05-b2d-behaviour-list.md（wire 改状态列、f5026dd 改行号列）。解法：取 f5026dd 的行号 + wire 的状态列。
- wire × b7k@57bf996（及当前 b7k 头 f0bcb1a）：同一个 05 清单冲突，tc/src/lib.rs 自动合并；**但有语义冲突**：b7k 给 `AyaTcLoader` 加了 `later_loads` 字段（aya_load.rs:456），wire 的 prepare_prod.rs:208 结构体字面量没有它 → 合后编译失败。合 b7k 时补 `later_loads: Some(AyaLaterLoads::new(objects.private_lookup))`（或 N3 期间写 None 并注明）。
- 建议顺序：wire 先 merge b2d@f5026dd（解 05 清单）并修必改①–④ → 重跑 dispatch；b7k 审完（§115）后再 merge b7k 并补 later_loads。

### 118.9 结论
有条件通过（确认）：接线结构、关闭顺序、独立锁与 janitor 无自锁、D2–D7/D11/D11a、L2–L10、W1/W2 与上游一致，N1/N3 合理。当前头 92100de **不可合**：ext 编译失败（必改①）。必改①–④修完、core-ebpf-ext 和整个 dispatch run 绿后可合，小改动可由下一轮 review 成批复核。

## 119. §118 复核：wip/feat/b1b-b2d-wire @d572048（5251447 merge b2d@f5026dd、de11518、1872b8c、8119bfc、d572048）— 必改 ①–④ 全部关闭，通过（review-r16）

基线同 §118。只读代码（`git diff 5251447 d572048`，7 文件 +262/−9）与 CI 日志，本机未编译。

### 119.1 必改逐项
- ①（确认）executor.rs:578 改为 `core_ebpf_tc::assignment_store::CurrentSweeper(source)`；`CurrentSweeper` 定义在 flow_sweep.rs:280，经 assignment_store.rs:53-54 `pub use flow_sweep::{CurrentSweeper, …}` 公开，路径有效。CI 证据：run 52960142245 core-ebpf-ext 编译通过（见 119.2）。
- ②（确认）`InternalListenerSet::close_with_cleanup(Cleanup)`：先 take 四槽（tcp4、tcp6、udp4、udp6）、port=0，再每个监听「cleanup → close」，全部错误 join、不中断——与 listener.go:194-215 逐行一致（上游 udp4Batch/udp6Batch 在本移植无对应字段）；`close()` = `close_with_cleanup(None)`（:190-192）。`unregister_listener_socket`：`needs_userspace_unregister` 为假直接 Ok，否则 `socket_cookie(fd)` → `unregister_cookie`，cookie 错误返回且不注销——对应 inbound_connection.go:33-59（selfBypass 为 nil 的分支由 ext `close_tc_listeners(None)` 承担）。`TcHookResource` 新增 `self_bypass: Option<Arc<SelfBypass>>`，executor.rs:476 由 `self.self_bypass.map(|t| t.registry().clone())` 填入；close 中次序仍为 take → Disable → `close_tc_listeners(registry)` → close_taken（lifecycle_close.go:34-41 + inbound_connection.go:26-31 的 tcListeners 半）。单测：tc `l9a_close_with_cleanup_runs_before_each_close_and_joins`（交错顺序、`(u | c)` 合并、空集不调 cleanup）、`l9b_unregister_listener_socket`（三分支）、ext `closing_the_tc_hook_unregisters_listener_sockets`（需要/不需要注销/无 self-bypass 三种）；断言不弱于上游。差异（推断，非阻塞）：上游一个 `listener.Listener` 可能同时有 TCPListener 与 UDPConn 两个 socket，本移植每槽一个 fd，对 TC 集合（每槽单协议）等价。
- ③（确认）executor.rs:522 改走 `tc_dataplane::tc_start_network_generation(&state.generation)` = `generation.ensure()`（interfaces.rs:61-67：0 写回 1 并返回），与 lifecycle_start.go:310 + interface_events.go:81-89 一致；单测 `d2_start_ensures_the_network_generation`（0→1 且持久、7 保持）。
- ④（确认）06 清单 N2 与 prepare_prod.rs:13 均改为 tc.go:480-486；对照上游 tc.go:480-486 正是 `if config.ICMPEchoReply { PrepareICMPEchoReply … E.Errors(err, backend.Close()) }`。§118.7 提到的 loader.go:419-438 也已随 f5026dd merge 改为 423-447（prepare_prod.rs:6、prepare_prod_tests.rs:97，确认）。

### 119.2 CI：dispatch run 52960142245（wip/ci/b1b-b2d-wire @d572048）
- core-ebpf-ext（确认）：`cargo test -p concord-core-ebpf-ext --lib`：`d2_start_ensures_the_network_generation ... ok`、`closing_the_tc_hook_unregisters_listener_sockets ... ok`，`test result: ok. 3 passed; 0 failed`。
- core-ebpf-privileged-tc（确认）：21 passed/0 failed，含 `tc_listeners::tests::l6_l7_prod_listener_binds_and_reports_its_port ... ok`、`prepare_prod::tests::w2_prepare_tc_backend_over_the_kernel ... ok`、`pin_dir::tests::p2_p4_real_bpffs ... ok`；REQUIRE 步（CONFIG_NETKIT=y、cls_bpf/sch_ingress=m）8/8 ok。
- panel、concordd、core-ebpf success（确认）。core：写本节时 in_progress → 待补（见 119.4）。

### 119.3 非阻塞（新增）
- 06 清单 L9 行未拆出 L9a/L9b（单测注释已有），D2 行已写 ensure；可在下次改清单时补（确认）。
- §118.7 非阻塞（持 Interfaces 锁关 runtime、d11a 证明力弱、rejectBackend、explainBPFPermissionError、D6a、D12、L11）仍未处理，已排给 b1b-b（确认，队列 B1）。
- 零 Go：d572048 树 `git ls-files | grep -E '\.go$|go\.(mod|sum)$'` 为空（确认）。

### 119.4 结论
§118 必改 ①–④ 全部关闭（确认）。**通过**，可合前提：run 52960142245 的 core 作业 success（待补）。合入顺序：批 25（b2d@f5026dd）之后；wire 若在合入前再 merge b7k / w3（队列 A1），须在新头重跑 dispatch 并由 review 成批复核 later_loads 补字段与 RuleSetHost.backends 接线。

## 120. W3 规则集 TC 目标：wip/feat/b1b-w3 @ac250c1（a8537a6 清单、eaef364 实现、6017d16 W12–W14 单测、ac250c1 清单补注；基于 b7k@f0bcb1a）— 通过（review-r16）

基线：sing-ebpf 57b271b（internal/core/tc.go、policy_runtime.go、decision.go）、sing-box e04d310（protocol/ebpf/inbound_policy.go、inbound.go）、NetProxy dfa0788。只读代码（`git diff f0bcb1a ac250c1`，6 文件 +839/−14）与 CI，本机未编译。

### 120.1 TcBackend::update_{local,shared}_destination_decisions（W1–W10，对照 tc.go:1089-1197）
- 次序（确认）：编译决策（W1，decision.go 文本 `invalid eBPF destination decision` / `destination decision updates require pass actions`）→ 每族容量 `TC eBPF bypass CIDR policy exceeds map capacity`（:1110-1112）→ LPM 闸 `TC eBPF bypass CIDR`、v4+v6 计数（:1113-1115）→ require_usable（:1118-1120）→ 选 map/flag/记录（:1121-1127）→ `replace_dual_stack_cidr_policy`（:1128-1135）→ flag 按族置/清并写 control（:1147-1166）。实现复用已审的 `policy::update_destination_cidr_policy`（policy.rs:61-103），本分支只把对象的 trie 与后端记录接上（backend.rs `update_destination_decisions_with`）。差异：port 先拿后端锁再做容量/LPM 检查（上游在 `b.access.Lock()` 前）；仅影响持锁时长，无可观测差别（推断）；W2 单测用已关闭后端证明两项检查先于 usable（确认）。
- map/flag（确认）：Local = `tc_local_bypass_ipv4/6` + 1<<8/1<<9，Shared = `tc_shared_bypass_ipv4/6` + SHARED_BYPASS_IPV4/6（policy.rs:40-45 map_names、which.flags()）；名字与 ebpf-progs/src/bin/tc.rs:90 起的 map 名、populate_sys.rs:54 一致。
- W5 未变化仍发布 control、返回 false（上游 replaceDualStackCIDRPolicy 早返回 false 后仍走 updateControlLocked）（确认）。W6/W7（自身回滚成功→原错误；回滚失败→invalidate「bypass CIDR policy」）与 :1136-1146 一致（确认）。
- W8（确认，有一处细差，非阻塞）：control 写失败→trie 放回；放回成功→记录/flag 回旧、返回 control 错误，与 :1167-1195 一致。放回失败：上游此时记录**已是新策略**（:1149-1155 在 updateControl 前赋值）且 flag 保持新值后 invalidate；port 的 `current` 只在成功后赋值（policy.rs:101），`state.update` 失败时把 flags 还原（control.rs:106-113），所以 invalidate 后记录与 flag 是**旧值**。backend 已 RebuildRequired、enabled=0、之后一切操作被拒、Close 清空记录，故对数据面与后续行为无可观测影响（推断）；但 07 清单 W8 写「记录不回退」与代码不符，且 w8 单测第二段未断言记录。建议：要么照上游在 invalidate 分支设 `*current = next`（flag 同理）并加断言，要么把清单改成「记录保持旧值（不可观测，backend 已失效）」并在 MIGRATION.md 或清单注明。
- W9 Close 清两 scope 记录（:1475-1478）（确认）；W10 缺 map 仅有 delta 时 EBADF（policy_runtime.go:192-199；`UnavailableTrie::missing()`），取 fd 失败把错误延到真正写入时、且不 invalidate（确认）。设计细节：`destination_tries` 在 require_usable 之前调用（会 dup fd / 读 map info），但错误被包成 UnavailableTrie，不会抢在 EBADF/rebuild 错误之前（确认，W3 单测覆盖）。
- 上游 TCBackend 在 prepare 时不设 bypassIPv4/6（tc.go 全文无赋值，cgroup_backend.go:338 才用初始策略），P1 的前提成立（确认）。

### 120.2 W11 AyaTcObjects::destination_tries
- 按名取 fd（map_fd 返回新 dup），容量读内核 `max_entries`（抽出的 `policy_map_max_entries` 与原 policy_maps 闭包一字一致），包成 `FdPrefixSet`；缺则 None；已关闭对象 EBADF（确认）。
- 特权 `w11_aya_destination_tries_over_the_kernel`：自建 LPM trie（key 8/20、value 1、max 16、NO_PREALLOC），经 TcBackend 写入后内核 lookup 命中、删除后 miss、flag 置位（确认）。证明力边界：未从真实 tc.o 取 map（推断，非阻塞；接 N3 嵌入对象后可加一条从真实对象取 trie 的用例）。

### 120.3 W12–W14 与 NetProxy 定案
- `TcDestinationBackend`：name `TC`、apply 丢弃 changed（applyRuleSetPolicyToBackends `if _, err := backend.apply(policy)`）、requires_rebuild = 后端（inbound_policy.go:36-42、52-54、61-63）（确认）。`tc_policy_backends(backend, scope, enabled)`：Some 且 enabled 才列出（确认）；排序 TC 在 cgroup/packet_rewrite 前由调用方保证（上游 :50-67 先 append TC）（确认，接线时需复核）。
- W13/W14 与 inbound_policy.go:53/62（每次查找取当前后端）、:325-332（revert = 再 apply 上一份策略）一致（确认）。
- P1/P2/P3：决定+参考+理由齐全。P1 参考 ebpf-both.golden.json:4-5（两侧 socket_assign 且带 bypass_rule_set）与 ebpf.go:27/45（两个 data_plane 取值校验）核对无误；P2 理由引 inbound_policy.go:287-292「先发布再查后端」准确；P3 合理（确认）。
- 零 Go：ac250c1 树为空（确认）。未退役/跳过测试，无需登记 MIGRATION.md（确认）。

### 120.4 CI：dispatch run 52959936362（wip/ci/b1b-w3-privileged @ac250c1）
- core-ebpf-privileged-tc（确认）：23 passed/0 failed，含 `backend::destination_tests::w11_aya_destination_tries_over_the_kernel ... ok`，另 k2_k3/k4/k5、p2_p4_real_bpffs、s2_s3/s4 ok；REQUIRE 步 8/8。
- core-ebpf（确认）：core-ebpf-tc lib `507 passed; 0 failed; 23 ignored`，W1–W14 十四个非特权用例全 ok。
- core（确认）：`xtask build-core` success（20:07 读）。ext、concordd、panel success；build 写本节时 in_progress（非本分支相关的 gen.rs 实跑，待 integrate 读，推断不影响）。

### 120.5 结论
**通过**（确认）。无阻塞必改。非阻塞：① W8 放回失败分支记录/flag 与上游的细差（改代码或改清单二选一，见 120.1）；② W11 特权用例改用真实对象 map（N3 之后）。合入方式：按队列 A1 由 wire merge w3 并接 RuleSetHost.backends（TC 排在 cgroup/packet_rewrite 前、provider 每次查找只拿 CurrentTcBackend 锁），接线后由 review 复核排序与锁序（TcBackend inner 锁在规则集锁内取，与上游 bypassRuleSetAccess → b.access 同向）。w3 基于 b7k，合入须在 b7k（批 26）之后。

## 121. §115 合入前提关闭：wip/feat/b1b-b7k @f0bcb1a（= 57bf996 + merge b2d@f5026dd）重跑 run 52958473554 — b7k 可排批 26（批 25 之后）（review-r16）

- 前提①（确认）：f0bcb1a 是 `merge: wip/feat/b1b-b2d (f5026dd) into wip/feat/b1b-b7k`，`git merge-base --is-ancestor f5026dd f0bcb1a` 成立；树中 pin_dir.rs `p2_p4_real_bpffs` 为真实 pin 版（`obj_pin` 到 `kite_repl_1_0`、`obj_get` 可开、drop 目录后路径不可开，map 仍由 fd 存活）。
- dispatch run 52958473554（wip/ci/b1b-b7k-privileged-2 @f0bcb1adb94f…，workflow_dispatch），读于 20:2x CST：
  - core-ebpf-privileged-tc success（确认）：`--lib --ignored` 22 passed/0 failed，含 `aya_later::tests::k2_k3_private_lookup_over_the_runtime_maps`、`k4_netkit_programs_load_over_the_runtime_maps`、`k5_direct_reload_swaps_the_delivery_program`、`pin_dir::tests::p2_p4_real_bpffs`（真实 pin 版）均 ok；REQUIRE 步 8/8（CONFIG_NETKIT=y）。
  - core-ebpf success（确认）：core-ebpf-tc lib `493 passed; 0 failed; 22 ignored`（与交接所记本机 493/22 一致）。
  - core-ebpf-ext success（确认，128 passed/0 failed）；core（build-core）success（确认）；concordd、panel success（确认）。
  - build（含 tests/gen.rs 实跑）：写本节时 in_progress（20:05 开始，正在「Integration tests (cargo, against the packed concordd)」）→ 待补（见下）。b7k 未改 concordd / gen 相关文件，推断不受影响。
- 前提②（确认）：run 52957702771 当时待读的 core、core-ebpf、core-ebpf-ext 已由本 run 在新头 f0bcb1a 上全部覆盖为 success。
- 前提③ 顺序（确认）：b7k 含 b2d@f5026dd，必须在批 25（09fe35b merge b2d@f5026dd + 715b860 s2s4）推上 integrate/ebpf 之后作为批 26 合入；对 integrate/ebpf@715b860 merge b7k 时 b2d 部分已在、应为快进式无冲突（推断，integrate 在 wip/integrate/batch26 用 merge-tree 确认）。

结论：§115 合入前提全部关闭（确认，build 作业待补读），**b7k@f0bcb1a 可排批 26，在批 25 之后**。§115 非阻塞（MIGRATION.md 另三处差异补登）已由 b1b-b 在 fix/r16-b7k-migration 处理，可与批 26 同批或随后小批。合入 wire 时须补 prepare_prod.rs AyaTcLoader `later_loads`（§118.8、队列 A1）。

## 122. 小批：fix/r16-b7k-migration @e2b17bc（§115 非阻塞）通过；§119/§121 补读；wire@1b56988（merge b7k）预审（review-r16）

### 122.1 fix/r16-b7k-migration @e2b17bc — 通过（确认）
- 单提交 `docs(migration): register b7k divergences V2-V4 (review §115)`，父 = b7k@f0bcb1a，仅 MIGRATION.md B7 表 +3 行；零 Go 为空。
- 三行分别登记 V2（private lookup 非 errno 错误文本，tc.go:1385-1401）、V3（Freeze 不报特性缺失，cilium map.go:1604-1616）、V4（无 sb_tc_deliver 时不解析对象，tc.go:954-980、loader.go:428-432）；V1（netkit expected attach type，tc.go:1343-1348）原已登记。上游行号逐条核对准确；所引用例 `k2_private_lookup_object_and_replacements`、`k3_gate_value_and_freeze_error_text`、`k5_direct_reload_selection_and_nothing_loaded` 均在 aya_later_tests.rs 中存在；内容与 aya_later.rs 模块头 V1–V4 及 §115.3 评估一致。§115 的 MIGRATION 非阻塞项关闭。
- 合入：可与批 26（b7k）同批，排在 b7k 之后（纯文档，推断无冲突；若 integrate 已在 batch26 解过 MIGRATION.md 冲突，需在其上再 merge-tree 一次）。

### 122.2 补读
- §119：run 52960142245 core（build-core）**success**（确认，20:1x 读）→ wire@d572048 可合前提满足。build 作业（gen.rs）该 run 晚起、in_progress，不属 §119 前提（推断无关）。
- §121：节内「读于 20:2x CST」系笔误，实为 20:10 CST 读取（确认）。该 run build 作业仍 in_progress，结论不变；integrate 推批 26 前以 batch26 预跑 run 52961624963 全绿为准。
- §121 再补读（确认）：run 52958473554 build 作业 **success** → 该 run 七作业全绿，§115 前提完全关闭。

### 122.3 wire@1b56988（`merge: wip/feat/b1b-b7k (f0bcb1a) into wip/feat/b1b-b2d-wire`）预审 — 代码层面无问题，待 CI 与 A1 后续（w3 merge + RuleSetHost.backends）再成批复核
- prepare_prod.rs 补 `later_loads: Some(later_loads(&objects))`，`later_loads()` = `AyaLaterLoads::new(objects.private_lookup.map(Arc::from))`（pin_root 默认 bpffs 根），即 §118.8 要求的字段；新增单测 `k2_later_loads_carry_the_private_lookup_object`（确认）。N3 期间 `built_in_tc_objects()` 仍为 None，生产 PrepareTC 先于此失败，行为不变（确认）。
- docs/next-gaps/05 冲突已按「行号列取 f5026dd、状态列取 wire」解决，全树无冲突标记（确认）。
- 非阻塞：docs/next-gaps 现有两个 06 文件（06-b7k-behaviour-list.md、06-b2d-wire-behaviour-list.md），建议后续改号避免引用歧义（确认）。
- 尚无该头的 dispatch run（确认，runs 列表）；A1 合 w3 后请推新的 wip/ci/* 跑一次，review 复核：later_loads、TC 目标在 cgroup/packet_rewrite 前、provider 只拿 CurrentTcBackend 锁。

## 123. fix/r16-tc-close-host @8795ddf：TcBackend::close 清 host 地址记录（w3 范围外项，上游 tc.go:1479-1480）— 通过（review-r16）

- 对象：单提交 `fix(core-ebpf-tc): clear the host address record on TcBackend::close`，父 = w3@ac250c1，3 文件 +38/−1（确认）。
- 上游（确认）：sing-ebpf tc.go:1470-1481 Close 尾段依次清 icmpEchoReply、runtime、controlMapFD、flowStore、selfMapExternal、bypassIPv4/6、sharedBypassIPv4/6（1475-1478）、**hostIPv4/6（1479-1480）**。port 在 W9 清 bypass 记录后 `host_ipv4.clear(); host_ipv6.clear()`，位置与上游一致（对象关闭之后），只改记录、不写 host map（确认）。
- 清单 host_policy.rs 模块头新增 HA8 行、单测 `ha8_close_clears_the_host_address_record`：更新后记录 = (A, X)，Close 后为空、host map 日志不增、关闭后 update 仍 EBADF、二次 Close 幂等（确认）。新增 `host_address_record()` 只读访问器，诊断/测试用（确认）。
- rustfmt --check 两文件通过（本机，确认）；零 Go 为空（确认）。未本机跑单测，依赖批次 CI（core-ebpf 作业）（推断会过：只加一个 clear 与访问器）。
- 合入：基于 w3，须在批 27（w3@ac250c1）之后，可作为小批与 wire 一起或单独；合入批次的 core-ebpf 作业须见 `ha8_close_clears_the_host_address_record ... ok`。

## 124. wire@261e21c（`merge: wip/feat/b1b-w3 (ac250c1) into wip/feat/b1b-b2d-wire`，RuleSetHost.backends 接线）— 代码通过，可合待 run 52962506484 全绿（review-r16）

- 对象（确认）：wip/feat/b1b-b2d-wire = wip/ci/b1b-wire-r16 = 261e21c，父 1b56988（§122.3 预审的 merge b7k）+ w3@ac250c1。merge 本身新增：`destination_backend.rs::rule_set_backend_provider{,_with_lpm_gate}` / `LaterPolicyBackends`、ext `executor.rs::start_bypass_rule_sets` 设 `host.backends`、`bypass_host.rs` 文档注释、清单 docs/next-gaps/07 「W3 接线」R1–R7、单测 r1–r7（backend_destination_tests.rs +158 行）。零 Go 为空、无冲突标记、executor.rs / destination_backend.rs rustfmt --check 通过（本机，确认）。
- 复核点（均确认，对照 sing-box e04d310 protocol/ebpf）：
  1. **TC 排序**：provider 先 `tc_policy_backends_with_lpm_gate(current.get(), scope, enabled)` 再 `extend(later(shared))`，与 inbound_policy.go:49-69 一致（共享 :52-54 TC → :55-59 packet_rewrite；本机 :61-63 TC → :64-66 cgroup）。生产 `later` 传空（B1c/B1d 未接），单测 r3 用假 cgroup/packet_rewrite 证明顺序。
  2. **列出条件**：`local_socket_assign = spec.data_planes.local == SocketAssign`、shared 同理，对应 inbound.go:198-200 / 207-209；r1_r2 证明两 scope 互不影响且写各自 trie。
  3. **只拿 CurrentTcBackend 锁**：`CurrentTcBackend::get()`（tc_start.rs:244-246）锁内只 clone + `is_closed()`，返回前释放；不经 ext `Interfaces`，对应 lifecycle_resources.go:50-57 `tcDataPlaneAccess.RLock`。r7 在 `later` 内另起线程 `set(None)` 并 5s 超时，证明查找 `later` 时该锁已释放。
  4. **锁序**：唯一嵌套为 CurrentTcBackend → TcBackend 内锁（`is_closed` 取 `self.lock()`），与上游 tcDataPlaneAccess → runtime/backend 方向相同；`set()` / `store()` 不再取其他锁，未发现反向持有路径（确认，grep tc_start.rs/executor.rs）。apply 发生在 provider 返回之后，不持 CurrentTcBackend 锁（确认）。
  5. **每次查找取当时后端 / 已关闭不列**：r4（后设后端下一次即写新对象）、r5（无后端只列其后目标）、r6（Close 后不列）。R6 port 以 `filter(!is_closed)` 表达，上游是 runtime 关闭时 `d.backend = nil`（runtime/tc_dataplane.go:1136-1140）；关闭但仍被引用时上游 apply 会得 EBADF，port 直接不列——规则集的结果相同（不写、不报 rebuild），可接受（推断）。
  6. **单测注上游行号**：r1–r7 每个均注 inbound_policy.go / inbound.go / lifecycle_resources.go / tc_dataplane.go 行号，逐条核对准确（确认）。
- 可合顺序（确认 merge-tree）：wire 已含 b2d@f5026dd、b7k@f0bcb1a、w3@ac250c1，但不含 integrate 的 merge 提交 → 须在**批 27（204680f）之后**合；`merge-tree 204680f 261e21c` 无冲突；与 fix/r16-tc-close-host@8795ddf、fix/r16-b7k-migration@e2b17bc 两两 merge-tree 亦无冲突，可同批（顺序：wire → tc-close-host，migration 随批 26 或此批均可）。
- 可合前提：dispatch run **52962506484**（wip/ci/b1b-wire-r16 @261e21c，20:13 起）全绿，且日志须见 core-ebpf `r1_r2…`–`r7…` ok、core-ebpf-ext「Ext unit tests」ok、core-ebpf-privileged-tc 中 `l6_l7`、`w2`、`w11_aya_destination_tries_over_the_kernel` ok、core success。20:2x 读时仅 panel success，其余 in_progress（确认）→ 结论待补读。
- 非阻塞：N3（三对象未嵌入）未变，生产 PrepareTC 仍先失败，故生产路径上 provider 实际只会列出空 TC（推断）；V1 isolated 差分需在 N3 后再做。

## 125. §120 遗留 W8 细差定案：control 写失败且 trie 放不回时 → **对齐上游（记录 / flag 留新值）**（review-r16）

- 差异（确认，sing-ebpf 57b271b internal/core/tc.go）：上游在 `replaceDualStackCIDRPolicy` 成功后**先**把记录（`b.bypassIPv4/6` 或 `b.sharedBypassIPv4/6`，:1147-1154）与 `b.control.Flags`（:1155-1164）改成新值，再 `updateControlLocked`（:1165）；失败时尝试放回旧 trie（:1169-1176），放回失败直接 `invalidateLocked`（:1177-1186），**不**回退记录与 Flags（注释原文：恢复内存字段会让下次增量 diff 基于内核并不处于的状态），而 `invalidateLocked`（:675-683）把 `Enabled=0` 后再写一次 control，故写入内核的 control 值 = {enabled 0, flags = **新** flags}。放回成功才回退记录与 Flags（:1187-1192）。
- port（确认，wire@261e21c policy.rs:61-105 `update_destination_cidr_policy`）：flags 经 `state.update` 写失败即回退（control.rs:106-114），放回失败分支 `current` 不赋 next、直接 `state.invalidate` → 内核收到 {enabled 0, flags = **旧** flags}；`destination_record()` 读到旧记录。放回成功分支与上游一致。
- 可观测性（确认/推断）：invalidate 后 require_usable 拒绝一切操作、Close 清记录（W9），数据面因 enabled=0 关闭，flags 不影响转发（推断）；但 control map 的 flags 位与诊断访问器 `destination_record()` 可被观测，Go 参照差分（goref）读 control map 会出现差异（推断）。
- **决定：对齐上游。** 参考：NetProxy 不涉及此路径（只经配置启用 socket_assign + bypass_rule_set，`ebpf.go:27, 45`），按定案「NetProxy 无规定时照上游」；理由：①上游注释明确是有意设计（失败后不让内存状态假装回到旧值）；②port 的唯一好处（记录不误导下次 diff）在 invalidate 之后不存在——之后不会再有 diff；③保持 control map 与上游逐字节一致，后续差分无需登记 MIGRATION。改清单而保留 port 行为没有对应收益。
- **必改（非阻塞，不挡 wire / w3 合入；指派 b1b-b，基于 w3@ac250c1 或 fix/r16-tc-close-host 起小分支 `fix/r16-w8-upstream`，policy.rs / control.rs 不在 A1 占用文件内）：**
  1. policy.rs 放回失败分支：invalidate 之前 `*current = next`，并把 flags 新值只改内存不发布（建议 control.rs 加 `TcControlState::stage(|c| …)` 或让 `invalidate` 前先应用同一 closure），使 invalidate 写出 {enabled 0, 新 flags}；注释改引 tc.go:1147-1164、1177-1186、675-683。
  2. 单测：policy.rs `failed_restore_invalidates` 断言 `cur == next`、`s.flags()` 含新 flag、最后写出的 control `enabled==0` 且 flags 为新值；backend_destination_tests.rs `w8_failed_control_write_restores_the_tries` 第二段断言 `destination_record(LOCAL).ipv4 == [192.168.0.0/16]` 与 `w.last()` 的 enabled/flags。
  3. docs/next-gaps/07 W8 行「放回失败：invalidate，记录不回退」改为「放回失败：invalidate，记录 / flag 留新值（随 enabled=0 写出）」；policy.rs 模块头 :6 同步。
  4. 放回成功分支、W6/W7 不变。送审：core-ebpf-tc --lib 全过 + rustfmt；无需特权 dispatch（纯逻辑，推断）。
- 范围外（未核）：`apply_dynamic_policy_flags`（policy_update.go 657-683）在 rollback 失败时的 flags 取值，本机 /tmp/up 无该文件，未核对，不下结论。

## 126. 小批：fix/r16-d8-maintenance @936e6e0 通过；§124 wire run 补读（部分）；integrate 侧 run 补记（review-r16）

### 126.1 fix/r16-d8-maintenance @936e6e0 — 通过（确认代码；单测待 run 52962842153）
- 单提交 `test(core-ebpf-tc): port TestTCSweepReportsIndependentMapValidity (d.8)`，父 = integrate/ebpf@715b860，2 文件 +70/−3；零 Go 为空（确认）。
- 对照 sing-box e04d310 protocol/ebpf/maintenance_test.go:87-116（确认逐行）：三次 record 的输入（7/40 complete；8 + FailureMap `sb_tc_return` / Failure `scan`；1/2 complete）与六项断言（:97-99 有效性分开、:100-102 两表条目、:103-105 failure map、:106-108 失败扫描不动峰值、:113-115 低占用不降峰值）及失败消息逐字一致；注释行号准确。清单 M4e–M4i 每行注测试行号 + tc_maintenance.go 行号，指向同一用例（一测多行，可接受）。
- MIGRATION.md：三处「未移植（随 d.8）」改为已移植并写明两条原阻塞原因的消除（TcSweepDiagnostics、`sweep_flows` 返回 `(TcFlowSweep, Result)` + janitor 报错前发 Swept）——与 §122 前所知现状一致（推断，未逐行复核 janitor 该段）。
- merge-tree（确认）：对 204680f（批 27）无冲突；在「204680f + wire@261e21c + tc-close-host@8795ddf」模拟合并之上再合 d8、fix/r16-b7k-migration 均无冲突。注：d8 直接对 wire 头 merge 会在 MIGRATION.md 冲突（wire 不含 validate 节），但 integrate 路径不经过此组合，无影响。
- 可合前提：run 52962842153（wip/ci/r16-d8 @936e6e0）全绿且 core-ebpf 日志见 `tc_sweep_reports_independent_map_validity ... ok`（20:2x 仅 panel 绿，待读）。可与 wire 同批或其后。

### 126.2 §124 补读 run 52962506484 @261e21c（部分，确认）
- core-ebpf-privileged-tc **success**：`w11_aya_destination_tries_over_the_kernel`、`w2_prepare_tc_backend_over_the_kernel`、`l6_l7_prod_listener_binds_and_reports_its_port` ok，25 passed / 0 ignored；delivery 步 8 passed。
- core-ebpf-ext **success**：`cargo test -p concord-core-ebpf-ext --lib` 3 passed。concordd、panel success。
- 仍 in_progress：core、core-ebpf（r1–r7 所在）→ §124 可合前提尚缺这两项。

### 126.3 integrate 侧补记（确认，只读 run，不编译）
- 52959936362（w3@ac250c1）：**七作业全绿含 build** → §120 收尾。
- 52962166103（wip/ci/integrate-batch27 @204680f）：privileged-tc 23/23 含 k2_k3/k4/k5、w11、s2_s3/s4、p2_p4_real_bpffs ok，无 skip；ext、concordd、panel success；core、core-ebpf in_progress。
- 52961624963（batch26 @808aa8a）：privileged-tc 22/22（k2_k3/k4/k5、s2_s3/s4、p2_p4 ok）；core-ebpf-ext、concordd、panel success；core in_progress（core-ebpf 已 success）。
- 52961697277（PR @715b860 批 25）：privileged-tc 19/19（s2_s3/s4、p2_p4 ok）；ext、concordd、panel、core-ebpf success；core in_progress。
- 52960142245（wire@d572048）：除 build in_progress 外全绿（不属前提）。
- 推送判断（推断，交 integrate）：四个 run 的剩余项都是 core（及 batch27 的 core-ebpf），无失败；按 I2 交接，等其完成后可一次推 204680f。

## 127. 大移植独立审：wip/feat/b1b-l11 @0d406c0（L11/b.4 TC 监听 TCP accept 循环）→ 有条件通过（review-r16）

对象：单提交 0d406c0（基于 wire@d572048），改 `tc/src/tc_listeners.rs`（+346）、`tc_listeners_tests.rs`（+274）、docs/next-gaps/06 L11 行。零 Go 空（确认）。`git merge-tree` 对 wire 头 261e21c 无冲突（确认）；对 batch27 直接合有冲突（预期，须在 wire 之后经 wire 线合）。

逐项对照上游（sing-box e04d310、Go 1.24.4 源码，确认）：

| # | 上游 | 结论 |
|---|---|---|
| L11a | listener.go:104-111 `ListenTCP` 后 `go loopTCPIn`；listener_tcp.go:128 `go handleTCPConnection` | 一致（`spawn_accept_loop`、`accept_loop` 的 handle 回调）。生产侧尚无调用者（ext 未接，06 行已写「部分」） |
| L11b | listener_tcp.go:109-111；sing exceptions/error.go:54-67 closedErrors（EOF/ErrClosed/EPIPE/ECONNRESET/ENOTCONN…） | 一致；accept 只可能产出 errno 或 ErrClosed，其余项不可达 |
| L11c | listener_tcp.go:113-121；net.go OpError.Temporary（accept 时 ECONNRESET/ECONNABORTED）+ Errno.Temporary（EINTR/EMFILE/ENFILE/Timeout=EAGAIN/ETIMEDOUT） | 一致；退避 5ms→×2→≤1s、日志 `<err>, retrying in <d>`、`go_delay_text` 对 5ms…640ms/1s 与 Duration.String 一致 |
| L11d | listener_tcp.go:127 | 一致 |
| L11e | listener_tcp.go:123-125 | 行为一致（见非阻塞②） |
| L11f | net/tcpsock.go:376-383 `OpError{Op:"accept", Net: l.fd.net, Addr: l.fd.laddr}` | **不一致（必改①）**：TC 监听 IPv4 地址是 `netip.IPv4Unspecified()`（protocol/ebpf/listener.go:42），listener_tcp.go:78-80 用 `M.NetworkFromNetAddr("tcp", addr)` → sing metadata/network.go:5-9 对 IPv4Unspecified 返回 `"tcp4"`，所以 `fd.net="tcp4"`，上游文本是 `accept tcp4 0.0.0.0:<p>: accept4: …`；IPv6（`::`）才是 `accept tcp [::]:<p>: …`。现实现与 l11b/l11c/l11e/l11f 断言都写成 `accept tcp 0.0.0.0:…` |
| L11g | internal/poll/fd_unix.go Accept：EINTR、ECONNABORTED 重试，EAGAIN 等 poller | 一致（阻塞 accept4 下 EAGAIN 不会出现；ProdListener 用阻塞 socket，`SOCK_CLOEXEC` 无 NONBLOCK，确认无忙等） |
| L11h | tcpsock_posix.go:158-164 newTCPConn：setNoDelay(true)；KeepAliveConfig{Enable, Idle 5m, Interval 75s, Count 0→默认 9}（listener_tcp.go:42-61，constant/timeout.go:6-7） | 一致，顺序 NODELAY→KEEPALIVE→IDLE→INTVL→CNT 同 SetKeepAliveConfig；TC 监听 ListenOptions 未设 DisableTCPKeepAlive（protocol/ebpf/listener.go:56-62），走默认分支，正确 |
| L11i | listener_tcp.go:132-142 `SocksaddrFromNet(...).Unwrap()` | 一致（getpeername 来自 accept4 输出、getsockname 取本地；4in6 解包） |
| L11j | listener.go:146-168 先 `shutdown.Store(true)` 再关 | 一致；`shutdown(SHUT_RDWR)` 唤醒阻塞 accept4（Linux inet_shutdown 对 LISTEN 态走 disconnect，阻塞方得 EINVAL）、shutdown 后读作 ErrClosed，口径合理（推断，CI l11j 用例证实前） |
| L11k | tc_listener.go:19-26 | 一致 |

必改：
1. **L11f 网络名**：`AcceptFailure::new` 需按监听族给出 `tcp4`（IPv4 监听）/`tcp`（IPv6 监听）。建议 `TcpAcceptor` 带 `net: &'static str`（由 `local.is_ipv4()` 决定；`ProdListener::acceptor` 与 `TcpAcceptor::new` 同口径），改 l11b/l11c/l11e/l11f 断言为 `accept tcp4 0.0.0.0:1: …`，l11f 保留 `[::]` 的 `accept tcp` 例；L11f 行注上 sing metadata/network.go:5-9、sing-box listener_tcp.go:78-80、protocol/ebpf/listener.go:42。改动小，可随 W8 小件成批复核。

非阻塞（推断）：
1. 生产接线未做（ext 启动循环 + newTCConnection、UDP loopUDPIn/NewOOBPacketBatch），06 已如实标「部分」；N3 前生产 PrepareTC 必失败，故不会出现「有监听无人接」。
2. L11e 致命错误后上游 `tcpListener.Close()` 真正关 fd，之后 `Listener.Close` 再关会返回 `close tcp4 …: use of closed network connection` 并经 closeWithCleanup 合并进错误；本实现 `close()` 只 shutdown 唤醒、不置 shutdown、fd 由 Arc 持有到 ProdListener 关闭，后续关闭不报错。可观测差异仅为关闭时多/少一条错误，建议登记 MIGRATION.md 或在 06 L11 行注明。
3. `l11j_prod_listener_close_ends_its_accept_loop` 为 #[ignore]+KITE_EBPF_PRIV，privileged-tc 作业的 `core-ebpf-tc --lib -- --ignored` 会跑到它（release.yml:340，确认）；需在 run 52963312374 privileged-tc 日志见其 ok。

可合前提：必改①落实 + run（52963312374 或修正后新 run）全绿，privileged-tc 见 l11j_prod_listener_close_ends_its_accept_loop ok、core-ebpf 见 l11a–l11k ok。合入顺序：wire（§124）之后。run 52963312374 @0d406c0 截至审查时仅 panel 绿，其余 in_progress（确认）。

## 128. 小批：fix/r16-d8-status @f10f9a3 代码通过；§124/§127 run 补读；§125 apply_dynamic_policy_flags 补核 + HA7 同类细差（review-r16）

### 128.1 fix/r16-d8-status @f10f9a3（基于 d8-maintenance@936e6e0，单提交）→ 代码通过（确认）
- 对照 sing-box e04d310 daemon/started_service_ebpf.go:11-35、cmd/sing-box/cmd_api_ebpf.go:13-41、adapter/ebpf.go:10：H1 route `ebpf`、H3/H4 deep 才调 `EBPFKernelRuntime(ctx)`、H5 `context.WithTimeout(2s)`、H6 `defer cancel()`、H7 schema_version 40 + snake_case，均一致（确认）。`with_request_context` 计时线程在 f 返回后 drop 通道即醒、join，不泄漏线程（确认）；provider 先克隆出锁再调用，请求不持槽锁（确认）。零 Go 空（确认）；本分支只加 `ext/src/diagnostics.rs` + lib.rs 一行注册 + docs/next-gaps/03 d.8 行。
- 非阻塞（建议登记 MIGRATION.md 或 docs/integration-ext-plan.md，推断无用户可见影响）：
  1. 回包形状：上游是 `{schema_version, inbounds:[…], kernel_runtime:<合并>}`（:19、:31-33），kite 是单条 inbound 条目平铺（形状来自既有 `config::runtime_diagnostics::get_ebpf_diagnostics`，H8 单槽定案）；
  2. H2 注释引 :16-18 不准：:16-18 是「服务未启动 → os.ErrInvalid」；服务已启动但无 eBPF inbound 时上游回 `{schema_version:40}`（:19-22 / 空 inbounds），kite 回 None→404。属定案差异，建议 H2 改写为「决定 + 理由」并注 :16-22；
  3. 上游 protojson `EmitUnpopulated:true`，非 deep 时条目带 `kernel_runtime: null`，kite 省略该键（H3 断言省略）。
- 可合前提：run 52963759477 @f10f9a3（wip/ci/r16-d8-status）全绿，core-ebpf-ext 见 diagnostics::tests::h1–h8 + registered_with_the_extensions ok；截至 20:5x 仅 panel 绿（确认）。合入顺序：d8-maintenance@936e6e0 之后（它是其父），两者可同批。

### 128.2 run 补读（确认）
- §124 wire@261e21c run 52962506484：core-ebpf success——`backend::destination_tests::r1_r2…`、`r3_tc_comes_before_cgroup_and_packet_rewrite`、`r4`、`r5`、`r6`、`r7_only_the_current_backend_lock…` 全 ok，core-ebpf-tc lib 542 passed/0 failed/25 ignored；ext、concordd、panel、privileged-tc success。**仅剩 core in_progress** → §124 可合前提 = 该 core success（待补）。
- §126.1 d8-maintenance@936e6e0 run 52962842153：ext、concordd、panel、privileged-tc success；core-ebpf、core in_progress → 仍待读 tc_sweep_reports_independent_map_validity。
- §127 L11@0d406c0 run 52963312374：privileged-tc success，`tc_listeners::tests::l11j_prod_listener_close_ends_its_accept_loop ... ok`、22 passed/0 ignored（确认，§127 非阻塞③关闭）；ext、concordd、panel success；core-ebpf、core in_progress。§127 必改①仍需修（该 run 不改变结论）。

### 128.3 §125 范围外补核：`apply_dynamic_policy_flags`（policy.rs:120-147）
- 基线 sing-ebpf 57b271b 与 sing-box e04d310 中**不存在** policy_update.go（`find /tmp/up -name 'policy_update*'` 为空，确认）；`TCBackend` 公开方法（sing-ebpf api.go:408-541）没有运行时策略更新入口，TC 的动态 flag 只在 `updateDestinationCIDRPolicy`（tc.go:1109-1196）与 `UpdateHostAddresses`（tc.go:1198-1267）里改；sing-box protocol/ebpf/inbound_policy.go:53-65 对 TC 只调 `Update{Local,Shared}DestinationDecisions`（确认）。`policy.rs` 注释引的「policy_update.go 657–683」来自旧基线（docs/port-baseline-diff.md 记的 8fcc403 一系，推断）。
- wire 头上 `apply_dynamic_policy_flags` 除自身单测外无调用者（`git grep` 确认）。**结论：无基线对应物，不存在「对齐」问题**；建议（非阻塞，交 b1b-b 随 W8 小件）：要么退役（删函数及其 4 个单测，在 MIGRATION.md 登记「旧基线 policy_update.go 动态位，e04d310/57b271b 已无对应」），要么在注释改标「旧基线遗留、当前无调用者」。倾向退役（推断：留着会被误接线，且其失败语义与 57b271b 的 W8/HA7 不同）。

### 128.4 新发现：HA7（host address）与 §125 W8 同类细差（确认）
- 上游 tc.go:1229-1264：先改 `hostIPv4/6` 与 `control.Flags`（bit16/17）再 `updateControlLocked`；失败且放回 map 失败 → `invalidateLocked`，**记录与 Flags 都留新值**（只有放回成功才回退，:1262-1263），所以 invalidate 写出 {enabled 0, 新 host flags}。
- port（wire@261e21c backend.rs:281-321 `update_host_addresses`）：记录已先换新（与上游同），但 flags 经 `control.update` 写失败即回退（control.rs:106-114），放回失败后 `invalidate` 写出 {enabled 0, **旧** host flags}。可观测面同 §125（control map flags 位、goref 差分），数据面无影响（推断）。
- **必改（非阻塞，并入 fix/r16-w8-upstream，点名 b1b-b）**：用 §125 为 W8 设计的同一机制（`TcControlState::stage` 或 invalidate 前应用 closure），让 HA7 放回失败分支的 invalidate 写出新 host flags；补单测断言最后一次 control 写入 enabled==0 且 flags 含/不含 HOST_IPV4/IPV6 与新地址一致；HA7 清单行与注释引 tc.go:1243-1264。

## §129 第十六轮 R4：run 补读与可合清单（待审：W8/HA7、L11 tcp4、N3 未出现）

时间 2026-12-31 20:25 CST（12:25 UTC）读 run 作业表。

### 129.1 run 补读（确认，均为作业表结论）
- 52962506484 wire@261e21c：core **仍 in_progress**；其余五作业 success（§126/§128.2 已确认 privileged-tc 25/25、core-ebpf r1–r7 ok）。→ §124 可合前提**未关闭**。
- 52962842153 fix/r16-d8-maintenance@936e6e0：core **仍 in_progress**；其余五作业 success，core-ebpf 见 tc_sweep_reports_independent_map_validity ok（槽1 I5 已读日志，确认）。→ §126.1 只差 core。
- 52963312374 wip/feat/b1b-l11@0d406c0：core-ebpf、core **仍 in_progress**；privileged-tc（l11j_prod ok）、ext、concordd、panel success。→ l11a–l11k 未能核对；且 §127 必改① 未修，本 run 不能作为合入前提（修正后需新 run）。
- 52963759477 fix/r16-d8-status@f10f9a3：core-ebpf-ext、core-ebpf、core **仍 in_progress**；concordd、privileged-tc、panel success。→ h1–h8 未能核对，§128.1 CI 前提未关闭。
- integrate 线（供 integrate 参考）：52961624963 @808aa8a（批 26）**七作业全绿**；52961697277 @715b860（批 25 PR run）与 52962166103 @204680f（批 27）仅剩 build in_progress，其余六作业 success；52963934067 @8756930（批 28 预跑）仅 concordd、panel 绿，余四作业 in_progress。

### 129.2 新分支（确认）
fetch 后 origin 上无 fix/r16-w8-upstream、无 L11 tcp4 修正提交（wip/feat/b1b-l11 仍 0d406c0）、无 b1b-a N3 分支（wip/feat/b1b-b2d-wire 仍 261e21c）。→ 任务 2、3 **待审**；§125 W8、§128.4 HA7、§127 必改① 仍未落实。

### 129.3 给 integrate 的可合清单（以 integrate/ebpf@715b860 为基）
| 顺序 | 对象@SHA | 审查结论 | CI 前提 |
|---|---|---|---|
| 1 | 批 26 wip/integrate/batch26@808aa8a（b7k@f0bcb1a） | §121 通过 | **已满足**（52961624963 七作业全绿；52958473554 全绿）。推送仍需批 25 PR run 52961697277 结束（同 ref 防取消） |
| 2 | 批 27 wip/integrate/batch27@204680f（w3@ac250c1） | §120 通过 | 未满足：52962166103 build in_progress（余六绿） |
| 3 | 批 28 @8756930（e2b17bc §122、8795ddf §123、936e6e0 §126） | 均通过 | 未满足：52963934067 四作业在跑（需 core-ebpf 见 ha8_close_clears_the_host_address_record ok）；52962842153 core 在跑 |
| 4 | wire wip/feat/b1b-b2d-wire@261e21c | §124 通过 | 未满足：52962506484 core 在跑 |
| 5 | fix/r16-d8-status@f10f9a3（须在 936e6e0 之后） | §128.1 通过 | 未满足：52963759477 ext/core-ebpf/core 在跑（ext 需见 diagnostics h1–h8 ok） |
| — | wip/feat/b1b-l11@0d406c0 | §127 有条件 | **不可合**：必改① tcp4 未修；修正后新 run 全绿（含 l11a–l11k、l11j_prod）且在 wire 之后 |
| — | fix/r16-w8-upstream / N3 | 未出现 | 待审 |

注：批 26+27 可按 I2 建议合成一次 push 204680f（待 52962166103 build 绿 + 52961697277 结束）（推断，省一次 PR run）。wire 并入批次时以批 28 头为基（若已推）。

## §130 第十六轮 V1 预备：V2-d 差分（tc 目的地决策更新）与 run 补读

### 130.1 V2-d 差分 wip/feat/r16-v1-diff@d8c5c78（基于 wire@261e21c，只加测试文件）
- 文件 `native/core-ebpf/tc/tests/goref_tc_policy_v2d.rs`：`policy::update_destination_decisions`（W1–W8）对 sing-ebpf 57b271b
  `UpdateLocal/SharedDestinationDecisions` → `updateDestinationCIDRPolicy`（internal/core/tc.go:1089-1196、decision.go:11-26、policy_runtime.go:158-244）。
  Go 驱动在仓库外（`goref-tc-policy-v2d.test`，`GOREF_DRIVER=1`，`TestGorefV2dDriver`，57b271b 副本 internal/core 包内测试文件，`go test -c -tags with_ebpf`），
  跑真实内核 LPM trie 与真实 control array map（需 root）；故障用内核自身：小 max_entries 的 trie（插入 ENOSPC）、BPF_MAP_FREEZE 的 control map（写 EPERM）。
  每步比：是否出错、错误全文、changed、usable/rebuild、enabled、flags、两 scope 内存记录、四个 trie 内容。零 Go（确认）。
- 结果（确认，本机 root，GOTOOLCHAIN=auto go1.26.11）：512 例×2、4096 例 **0 差异**（在下条 V2d-1 关闭容量上报的前提下）；无 CK_GOREF_BIN 时跳过、通过。
- **差异 V2d-1（确认）**：Rust `config/src/ruleset.rs::replace_cidr_policy_map_with_capacity` 在 `current + additions > capacity`（生产 populate_sys 报 max_entries）时先删部分 removals 再插入；
  57b271b 无 `replaceCIDRPolicyMapWithCapacity`，`replaceCIDRPolicyMap`（policy_runtime.go:192-244）总是先插后删，满则 ENOSPC 失败并回滚。
  复现：`CK_V2D_CAPACITY=1`，例 caps=[1,0,0,0]，local 10.0.0.0/8 → 10.1.0.0/16：Go `update TC IPv4 bypass CIDR map: no space left on device`，Rust Ok(true)。
  影响（推断）：仅当 bypass trie 满到 256 附近时 Rust 成功而上游失败；Rust 先删还会在删插之间短暂漏判。**必改（点名 b1b-b，非阻塞 wire 合入）**：对齐基线（去掉 pre-delete，capacity 不参与顺序），
  或若该函数来自其他上游版本有意保留，则在 MIGRATION.md 登记来源与理由；改后把测试里 capacity() 恢复为真实 cap 并删 `CK_V2D_CAPACITY` 开关。
- 未覆盖（确认）：放回失败（W8 invalidate 路径，真实 map 无法让回滚失败；W8 差异已由 §125 代码确认）、LPM 拒绝、256 条容量错误；HA7 UpdateHostAddresses 未做差分（§128.4 代码确认）；
  isolated 模式差分未做（本段用量到线）。

### 130.2 run 补读（确认，作业表/日志）
- 52962506484 wire@261e21c 七作业全绿（core、build success）→ **§124 可合前提关闭**。
- 52963759477 d8-status@f10f9a3：六作业 success，ext 日志 diagnostics::tests h1–h8 + registered 共 10 passed；build queued → §128.1 只差 build。
- 52963934067 批 28@8756930：core-ebpf 见 ha8_close_clears_the_host_address_record ok、tc_sweep_reports_independent_map_validity ok；只差 core。
- 52962842153 d8@936e6e0：只差 core。
- origin 未出现 fix/r16-w8-upstream、L11 tcp4 修正、N3 分支；fix/r16-d8-status 仍 f10f9a3（确认）。

### 130.3 可合清单更新（以 §129.3 为准，仅改状态）
- wire@261e21c：CI 前提已满足（在批 27 之后、tc-close-host 之前）。
- d8-status@f10f9a3：待 52963759477 build。批 28：待 52963934067 core、52962842153 core。
- wip/feat/r16-v1-diff@d8c5c78：单测试文件，可在 wire 之后随任一批合（推断；CI 中无 CK_GOREF_BIN 即跳过）。
- L11@0d406c0 仍不可合（tcp4）。

## §131 第十七轮：§127 复核 wip/feat/b1b-l11 @4a70a82（tcp4 修正 + MIGRATION 登记）→ **通过**（review-r17）

对象：4a70a82 = 0d406c0 + 单提交 `fix(core-ebpf-tc): name the accept error network tcp4 for 0.0.0.0 (L11f)`，3 文件 +58/−22（tc_listeners.rs、tc_listeners_tests.rs、MIGRATION.md）。零 Go 为空（确认）。

- **§127 必改① 关闭（确认）**：新增 `listen_network(&SocketAddr)`：IPv4 unspecified → `tcp4`，其余 → `tcp`，逐字对应 sing 12cf03d common/metadata/network.go:5-9（`addr == netip.IPv4Unspecified()` 才加 `4`）；
  调用口径 = sing-box e04d310 common/listener/listener_tcp.go:78-80 `M.NetworkFromNetAddr(N.NetworkTCP, bindAddr.Addr)`；TC 监听 TCP 地址 0.0.0.0 / ::（protocol/ebpf/listener.go:42-45，port `listen_address` tc_listeners.rs:275-282 一致）；
  OpError 的 Net 来自 `l.fd.net`（Go 1.24.4 net/tcpsock.go:382）。`TcpAcceptor` 带 `network` 字段，`ProdListener::acceptor` 与 `TcpAcceptor::new` 同用 `listen_network(&local)`，三处 `AcceptFailure::new` 都传入（确认）。
  断言：l11b/l11c/l11e 改为 `accept tcp4 0.0.0.0:1: …`；l11f 同时覆盖 v4→`tcp4`、`[::]`→`tcp`、`127.0.0.1`→`tcp`，以及 `TcpAcceptor::new` 两族的 network 字段；L11f 清单行注 network.go:5-9、listener_tcp.go:78-80、tcpsock.go:382（确认）。
  说明：UDP 监听地址 127.0.0.1/::1 不受影响（本函数只用于 TCP accept 文本）。
- **§127 非阻塞② 已登记（确认）**：MIGRATION.md 新节「L11 accept 循环致命错误后不关 fd」，两行写明上游行为（listener_tcp.go:124 关 fd；listener.go:146-168 之后 Close 多回 `close tcp4 …: use of closed network connection`）、现状与去向；理由「shutdown 后不再完成握手」合理（推断）。
- **§127 非阻塞③ 关闭（确认）**：见下 run。非阻塞①（生产接线 ext accept 循环/newTCConnection/UDP）仍为 b1b-a 余项，06 行标「部分」，不挡合入。
- run 52965346808（wip/ci/b1b-l11-2 @4a70a82）**七作业全绿含 build**（确认，作业表）；core-ebpf 日志 l11a、l11b、l11c、l11d、l11e、l11f、l11g、l11h_l11i、l11j_shutdown、l11k 均 `ok`，lib 524 passed/0 failed/22 ignored；
  privileged-tc `l11j_prod_listener_close_ends_its_accept_loop ... ok`，22 passed/0 ignored（确认）。
- 合入：`git merge-tree --write-tree origin/integrate/ebpf(5eca3e1，批 28+29 已推，含 wire@261e21c) 4a70a82` 无冲突（确认）。**可排批 30 首位**（wire 之后的条件已满足）。

## §132 第十七轮：fix/r16-w8-upstream @0e84ff2（W8 c0ffefb + HA7 0e84ff2）与 fix/r16-retire-dyn-flags @773a459 → **通过**（合入有两处追加型冲突，见末条）（review-r17）

对象：wire@261e21c → c0ffefb（W8）→ 0e84ff2（HA7）→ 773a459（退役），线性链（确认）。零 Go 为空（确认）。

### 132.1 W8（c0ffefb，§125 必改 1–4）— 通过（确认）
- 机制：control.rs 新增 `TcControlState::set_unpublished(change)`，只改内存 control 不写内核；policy.rs `update_destination_cidr_policy` 把 flag 闭包提成 `set_flags`（`move` 捕获 Copy，可用两次），放回失败分支先 `*current = next`、`state.set_unpublished(set_flags)`，再 `invalidate`。
  `state.update` 写失败时已把 flags 回退（control.rs:106-114），再施同一闭包 → 内存 flags = 新值，`invalidate` 置 enabled=0 后写出 {enabled 0, 新 flags}。
- 对照 sing-ebpf 57b271b internal/core/tc.go（确认逐行）：:1147 previousFlags；:1148-1154 先换记录；:1155-1164 先改 Flags；:1165 updateControlLocked；:1169-1176 放回；:1177-1186 放回失败直接 invalidateLocked（注释：恢复内存字段会让下次 diff 基于内核不处于的状态）；:1187-1192 放回成功才回退记录与 Flags；
  invalidateLocked :675-683 `Enabled = 0` 后 updateControlLocked。port 两分支与之一致。
- 单测：policy.rs `failed_restore_invalidates` 断言 cur==新记录、`s.flags()==BYPASS_IPV4`、最后一次 control 写 (enabled 0, BYPASS_IPV4)；backend_destination_tests.rs `w8_failed_control_write_restores_the_tries` 第二段改为 v4+v6 新策略，断言两族记录为新值、`control().flags == flags|BYPASS_IPV6`、`w.last()` = (0, 新 flags)（确认，§125 必改 2 满足且更强）。
- 文档：07 W8 行改「记录与内存 flag 留新值，invalidate 写出 {enabled 0, 新 flags}（review §125）」并把行号改为 tc.go:1147-1195；policy.rs 模块头同步（确认，必改 3）。放回成功分支、W6/W7 未动（必改 4，确认）。

### 132.2 HA7（0e84ff2，§128.4 必改）— 通过（确认）
- backend.rs `update_host_addresses`：host flag 闭包 `host_flags`（捕获 has4/has6），放回失败分支 `control.set_unpublished(host_flags)` 后 invalidate；记录此前已换新（:296-297，未回退）。
- 对照 tc.go:1229-1264（确认）：:1229-1232 先换 hostIPv4/6 与 previousFlags；:1233-1242 bit16/17；:1243 updateControlLocked；:1248-1255 replaceHostAddressPolicy 放回；:1256-1260 放回失败 invalidateLocked，不回退；:1262-1263 放回成功才回退。port 一致；`flag::HOST_IPV4/IPV6` = 1<<16/1<<17（沿用既有常量，未改）。
- 单测 `ha7_failed_restore_invalidates_with_the_new_flags`：先 {10.0.0.1}，再让下一次 control 写失败 + 10.0.0.1 放回失败，断言 requires_rebuild、内存 flags 含 HOST_IPV4|HOST_IPV6、最后一次写 enabled 0 且两位都在（确认）。测试 Writer 加 `fail_next(n)`，不改既有用例语义。host_policy.rs 模块头 HA7 注释改为对齐说明（确认）。
- 小瑕（非阻塞，推断）：模块头引 `tc.go:1229-1264`，§128.4 建议 :1243-1264，两者都覆盖该路径，不改也可。

### 132.3 退役 apply_dynamic_policy_flags（773a459，§128.3 建议）— 通过（确认）
- 删 policy.rs `apply_dynamic_policy_flags` 与单测 `dynamic_flags_publish_and_roll_back`，去掉无用 import；MIGRATION.md 新节登记（无上游对应：57b271b 无 policy_update.go，`TCBackend` 无运行时策略入口，§128.3 已确认；无调用者）。
- `git grep` 确认分支上已无 `apply_dynamic_policy_flags` 调用；`tc_dynamic_policy_flags` 仍被 tc/src/policy_update.rs:450 使用、`dynamic_flags_match_upstream_mask` 仍在且 ok，MIGRATION 文字属实（确认）。退役用例登记于 MIGRATION.md，非跳过/删测求绿（确认，理由成立）。
- 注（推断，非本分支范围）：policy_update.rs、tc_flags.rs 仍注引旧基线 policy_update.go 657–672，属已登记的旧基线状态机路径，不在本次退役范围。

### 132.4 CI run 52965766992（wip/ci/b1b-w8-ha7 @773a459）— **七作业全绿含 build**（确认，作业表）
core-ebpf 日志：`failed_restore_invalidates ... ok`、`w8_failed_control_write_restores_the_tries ... ok`、`ha7_failed_publish_restores_the_maps ... ok`、`ha7_failed_restore_invalidates_with_the_new_flags ... ok`、`dynamic_flags_match_upstream_mask ... ok`；core-ebpf-tc lib 542 passed/0 failed/25 ignored（确认）。

### 132.5 合入注意（确认，merge-tree）
- 该 run 的基底是 wire@261e21c，**不含**批 28 的 tc-close-host@8795ddf 与 L11。`git merge-tree origin/integrate/ebpf(5eca3e1) fix/r16-w8-upstream`：`host_policy_tests.rs` 冲突——8795ddf 在文件末尾加 `ha8_close_clears_the_host_address_record`，0e84ff2 在同处加 `ha7_failed_restore_invalidates_with_the_new_flags`；
  在「5eca3e1 + L11@4a70a82」之上再合 773a459 时另有 `MIGRATION.md` 冲突（L11 与退役各在文末追加一节）。**两处都是纯追加，解决 = 两段都保留（顺序任意）**，无语义交叉（推断）。
- 因解决冲突后的组合未经 CI，integrate 需在 wip/ci/ 预跑批 30 头，core-ebpf 见 ha7_failed_restore_invalidates_with_the_new_flags、ha8_close_clears_the_host_address_record、failed_restore_invalidates、w8_ 均 ok 后再推。顺序：L11@4a70a82 → fix/r16-retire-dyn-flags@773a459（含 W8/HA7，直接合链尾即可）。

## §133 第十七轮：wip/feat/b1b-n3-embed @f2c7574（N3 生产 TC 对象嵌入）→ **代码与 CI 通过；合入有条件：须等 ext 侧启动 accept 循环，仅排在 L11 后不够**（review-r17）

对象：单提交 f2c7574（基于 wire@261e21c），8 文件 +160/−20：tc/build.rs、build_gen.rs（新）、prepare_prod.rs、aya_later.rs、prepare_prod_tests.rs、Cargo.toml 注释、docs/next-gaps/06 N3 行、release.yml。零 Go 为空（确认）。

### 133.1 代码（确认）
- build.rs：`CORE_EBPF_TC_OBJ_DIR` 非空时把 `tc.o / tc_storage.o / private_lookup.o` 拷入 OUT_DIR（缺文件 panic，带路径），生成 `tc_objects.rs`；未设时生成 `fn built_in() -> None`。`rerun-if-env-changed` + 每个对象 `rerun-if-changed`，增量正确。
  生成源 `#[repr(C, align(8))] struct Aligned<B: ?Sized>(B)` + `&Aligned(*include_bytes!(…))` 经非定长强转得 8 字节对齐切片（`include_bytes!` 本身只保证 1），解析 ELF 时对齐安全。build_gen.rs 被 build.rs `include!` 与单测 `#[path]` 共用，生成逻辑可单测（确认）。
- prepare_prod.rs `built_in_tc_objects()` 改为 `embedded::built_in()`；ext 唯一调用点 ext/src/tc_dataplane.rs:206 `prepare_tc_backend(c, built_in_tc_objects(), …)` 不变，未嵌入时仍回 `TC_OBJECTS_UNAVAILABLE`（prepare_prod.rs:203）。`later_loads` 由同一对象取 private_lookup（K2 生产来源，§121 交接项关闭）。
- aya_later.rs `load_private_lookup_collection` 改经 `with_replacement_pin_dir`（prepare_prod.rs:127-135：建目录 → load → drop），与原先「先 `ctx.pin_dir()?` 再 load 再 drop」等价，只是与 W2 同一收口（W2a），无行为变化（确认）。
- 上游对照：NetProxy 用 sing-ebpf bpf2go 内嵌对象（`BPFGen.LoadTC` / `LoadTCStorage` / `LoadPrivateLookup`，无「无对象」状态）；决定=发布构建嵌入、无对象构建保留明确失败。**按 NetProxy 逻辑定案成立**（参考 NetProxy 打包的内核必含对象；理由：发布物应与 NetProxy 同为可启 TC 的状态，测试构建不需 nightly/bpf-linker）（确认/推断）。
- 单测：`n3_generated_source_without_objects_is_none`、`n3_generated_source_embeds_the_three_objects_aligned`、`n3_built_in_objects_follow_the_build`（按编译期 `option_env!` 两分支：有目录则三对象均 8 对齐、`\x7fELF`、小端、e_machine 247、private_lookup 含 `sk_lookup` 且经 later_loads 传出；无目录则必须 None）（确认）。

### 133.2 release.yml 改动合理性（确认）
- core 作业新增「TC eBPF objects (ebpf-progs, aarch64)」：`AYA_BPF_TARGET_ARCH=aarch64`（与同作业 kited 对象一致，发布物跑在 arm64）、独立 `CARGO_TARGET_DIR=$RUNNER_TEMP/bpf-progs`、`-j1`、bins `tc private_lookup` + `tc --features tc-storage`，与 core-ebpf 作业「BPF objects」步骤的构建方式相同；照搬无构建机路径检查与 `tools/bpf-no-r11.sh`；`CORE_EBPF_TC_OBJ_DIR` 写入 GITHUB_ENV，随后 `xtask build-core` 继承。
  xtask/src/core.rs `crate_files` 只排除顶层 target/ebpf/ebpf-progs/Cargo.lock/.gitignore/dist，tc/build.rs 与 build_gen.rs 会进 target/core-src/kite/core-ebpf（确认）；core 缓存键含 `native/core-ebpf/tc/**`，对象变化由 rerun-if-changed 兜底（推断足够）。
- core-ebpf 作业两步 TC 测试设 `CORE_EBPF_TC_OBJ_DIR: ${{ env.KITE_EBPF_OBJ_DIR }}`（该目录含 tc.o、tc_storage.o、private_lookup.o，确认），所以 n3_built_in_objects_follow_the_build 在 CI 走的是嵌入分支；该处对象为宿主架构构建，只用于单测，合理。
- 小注（非阻塞，推断）：core 作业的新步骤没有对 TC 对象跑 `xtask stackcheck`（kited 对象有）。stackcheck 针对 <6.3 未写栈读，TC 程序同样上 GKI 5.15 内核；建议后续给 `$CORE_EBPF_TC_OBJ_DIR/*.o` 补一步，或说明 stackcheck 只适用 kited 对象。
- run 52964599025（wip/ci/b1b-n3-embed @f2c7574）**七作业全绿含 build**（确认）：core 日志 tc-objs 三文件（tc.o 864984、tc_storage.o 846400、private_lookup.o 78312 字节）、三个 `no r11`、`Compiling core-ebpf-tc … target/core-src/kite/core-ebpf/tc`，环境含 `CORE_EBPF_TC_OBJ_DIR=/home/runner/work/_temp/tc-objs`；core 作业 14 分钟（缓存命中，推断）；
  core-ebpf 日志 `n3_built_in_objects_follow_the_build`、`n3_generated_source_*`、`n3_refusals`、`n3_attribute_errors_and_raw_types` 均 ok，环境 `CORE_EBPF_TC_OBJ_DIR=/home/runner/work/_temp/bpf-objs`（确认）。

### 133.3 合入顺序 —— **新发现，阻塞（确认）**
- brief 要求「排在 L11 之后」，理由是避免「生产 PrepareTC 成功却无 accept 循环」。但 L11@4a70a82 只提供 `tc_listeners::accept_loop` / `spawn_accept_loop`（tc_listeners.rs:548、:724），**生产无调用者**：`git grep spawn_accept_loop` 在 4a70a82 与 f2c7574 上都只有 tc_listeners.rs 自身（确认）；§127 非阻塞① 早已写明 ext 启动循环未接。
- 因而「integrate + L11 + N3」的发布 concord 在 TC 模式下：PrepareTC 成功、TC 程序把流量导向监听 socket，但没人 accept → 握手进 backlog 后挂起，比现在的明确失败更糟（推断，未真机）。上游 listener.go:104-111 在 ListenTCP 后立即 `go loopTCPIn`，没有这种中间态。
- **结论：N3 有条件通过**。合入前提 = L11@4a70a82 已合 **且** b1b-a 的 L11 余项「ext 侧启动 accept 循环 + newTCConnection」已审已合（UDP 收包循环同理，若 TC UDP 监听在同一路径上也需一并，推断）；可与该余项同批，但不得早于它。integrate 批 30 **不要**带 N3。
- merge-tree（确认）：f2c7574 对 integrate/ebpf@5eca3e1、对「5eca3e1 + L11@4a70a82」均无冲突。

## §134 第十七轮：fix/r16-d8-status @03ab05d（GET /ebpf 回包改 daemon 形状，H1–H9）→ **通过（空值语义与 EmitUnpopulated 一致）；附键名更正，非阻塞须登记**（review-r17）

对象：03ab05d = f10f9a3（§128.1 已审）+ 单提交 `fix(core-ebpf-ext): answer GET /ebpf with the daemon response shape (d.8)`，3 文件：ext/src/diagnostics.rs、config/src/runtime_diagnostics.rs（仅注释）、docs/next-gaps/03 d.8 行。零 Go 为空（确认）。§128.1 非阻塞 1–3 均已处理。

### 134.1 无监听时回 `{schema_version:40, inbounds:[], kernel_runtime:null}` —— 空值语义与上游一致（确认）
- 上游 sing-box e04d310 daemon/started_service_ebpf.go:11-35：服务未启动 → `os.ErrInvalid`（:16-18）；已启动则 `response := &EBPFDiagnosticsResponse{SchemaVersion: 40}`（:19），无 inbound manager 或无 provider 时 `Inbounds` 为 nil、`KernelRuntime` 为 nil 原样返回（:20-22、:23-34）；
  started_service_ebpf_test.go:351-366 断言 Deep=true 时 schema 版本与 0 个 inbound。
- cmd/sing-box/cmd_api_ebpf.go:37-41 用 `protojson.MarshalOptions{UseProtoNames, EmitUnpopulated}`：EmitUnpopulated 下空 repeated 印 `[]`、未设的消息字段印 `null`、int32 零值也印（protojson 语义，推断来自 Go protobuf 文档，未本机跑）。故上游此时内容 = inbounds 空数组 + kernelRuntime null + 版本 40，**与 kite 的 `inbounds:[]`、`kernel_runtime:null` 一致，deep 与否相同**（kite h2 两种 deep 均断言，确认）。
- H2 决定「控制器在即服务已启动 → 无 os.ErrInvalid 对应，不回 404」成立：钩子只在 concord 控制器运行时可达（推断），客户端可区分「无监听」与「无路由」；注释已改引 :16-22 与 test:351-366（§128.1 非阻塞 2 关闭）。
- 非 deep 时条目与顶层都印 `kernel_runtime: null`（H3，response() 对条目 `entry("kernel_runtime").or_insert(Null)`），对应 protojson 对 `EBPFInboundDiagnostics.kernelRuntime`（proto 字段 73）与 `EBPFDiagnosticsResponse.kernelRuntime`（字段 2）的 EmitUnpopulated（§128.1 非阻塞 3 关闭，确认）。
- H4/H9：deep 时条目带 kernel runtime 并 `merge_kernel_runtime` 进顶层；对照 started_service_ebpf.go:29-31、:298-336 逐条一致：空聚合以 `{ObservedAt: current, MapOccupancy{Status:"pass"}}` 起（:299-301）、ObservedAt 取 max（:302）、program/map 按 id 去重追加（:303-323）、非空 Error 覆盖（:324-326）、rank pass0/unknown1/warning2/degraded3 取更差（:327-330，未列状态记 0，Rust `status_rank` 同）、非空 ProgramsError 覆盖（:332-334）；h9 覆盖不变原条目（test:420-433）（确认）。
  细差（推断，无影响）：上游比较毫秒整数，Rust 比 RFC3339 到纳秒；同一毫秒内取较晚者，上游输出本就截到毫秒。

### 134.2 更正 §128.1 H7「snake_case 与上游一致」——**键名与上游 CLI 输出不一致（确认），非阻塞**
- daemon/started_service.proto:892-896、:973-994 的字段名就是 camelCase（`inbounds`、`kernelRuntime`、`schemaVersion`、`instanceID`、`observedAt`、`fakeIPICMPReply`…，started_service.pb.go:8161-8163 `name=schemaVersion`），`UseProtoNames:true` 印的是这些 proto 名，所以上游 `sing-box api ebpf` 实际是 `{"inbounds": [], "kernelRuntime": null, "schemaVersion": 40}`；
  另 int64（`observedAt` 毫秒）在 protojson 里是 JSON 字符串。kite 外壳用 `schema_version / inbounds / kernel_runtime`，条目沿用 adapter/ebpf.go:94-110 的 Go json 标签（snake_case、`observed_at` 时间文本、omitempty）——这是 `EBPFRuntimeDiagnostics` 的 encoding/json 形状，不是 daemon 的 protojson 形状。§128.1 把两者混为一谈，此处更正。
- 影响（推断）：NetProxy 不读 `api ebpf`/GET /ebpf（`grep -rn 'schemaVersion\|schema_version\|kernelRuntime\|api ebpf'` 于 NetProxy dfa0788 无命中，确认）；concordd 诊断走 `tools ebpf status --json`（Q4 定案），GET /ebpf 当前无消费者。
- **决定（按 NetProxy 逻辑：NetProxy 无规定 → 保留现行，登记）**：保留 adapter 的 snake_case 键与时间文本，外壳取 daemon 结构；理由：条目模型 `config::runtime_diagnostics` 已按 adapter json 标签移植并测过，换成 protojson 要改全部字段命名、int64 字符串化与 EmitUnpopulated 全字段输出，无消费者收益。
  **必改（非阻塞，不挡合入；指派 b1b-a 随 diag-snapshot 小件）**：① diagnostics.rs 模块头 H7 去掉「`UseProtoNames` → snake_case」的说法，改写为上述决定并注 started_service.proto:892-896、adapter/ebpf.go:94-110；② MIGRATION.md 登记一行「GET /ebpf：外壳同 daemon，键名/时间编码用 adapter encoding/json 而非 protojson（camelCase、int64 字符串）」。

### 134.3 CI 与合入（确认）
- run 52964728347（wip/ci/r16-d8-status-2 @03ab05d）七作业全绿含 build；core-ebpf-ext 日志 `diagnostics::tests::{h1,h2_no_listener_answers_the_schema_version_only,h3_plain_request_prints_null_kernel_runtime,h4_deep_adds_and_merges_kernel_runtime,h5,h6,h7_response_shape_and_upstream_keys,h8,h9_merge_deduplicates_shared_resources,registered_with_the_extensions}` 全 ok，11 passed。
- 父 936e6e0（d8-maintenance）已在 integrate/ebpf（批 28）；`git merge-tree origin/integrate/ebpf(5eca3e1) 03ab05d` 无冲突。**可合**，与 L11/W8 无文件交叉（推断），可同批 30。

## §135 第十七轮：wip/feat/r16-diag-snapshot @74ea088（监听 provider S1–S11）→ **有条件通过：派生逻辑与上游一致；但空 RuntimeView 时注册会给运行中的监听报错误状态，须随 RuntimeView 接线同批合**（review-r17）

对象：单提交 74ea088（父 = d8-status@03ab05d），5 文件 +432/−6：ext/src/diagnostics_snapshot.rs（新，S1–S11）、listener.rs（start 成功后注册、close 先注销）、lib.rs、diagnostics.rs 注释、docs/next-gaps/03 d.8 行。零 Go 为空（确认）。

### 135.1 逐项对照 sing-box e04d310 protocol/ebpf（确认）
| # | 上游 | 结论 |
|---|---|---|
| S1 | diagnostics_snapshot.go:54-56 `rand.Text()` 一次 | 一致；`rand_text` = Go 1.24 crypto/rand.Text（26 字节、`base32alphabet[b%32]`），getrandom 处理 EINTR |
| S2 | :59-68 头字段 | 一致（Selections 空、schema 40、tag、observed_at、两路 enabled、fakeip_icmp_reply） |
| S3 | :69-70、:101-103 data_plane 仅启用时设置 | 一致 |
| S4 | :166-168 按接口名排序 | 一致 |
| S5 | :534-577 waitingAttachmentDiagnostics | 一致：local 条件 `localSocketAssignEnabled()`（inbound.go:198-200，= socket_assign）、默认接口空时 `"default"`、shared 无附着时逐个 active 接口或 `"configured interface"`、角色/接口各去重 |
| S6 | interface_topology.go:34-41 | 一致 |
| S7 | :282-322 规则集与 epoch | converged 公式逐项一致；BackendState 未接（见下） |
| S8 | :449-450 先 state 后 current_issue | 一致（派生函数在 config，已测） |
| S9 | diagnostics_api.go:17-28 500ms 缓存 | 一致 |
| S10 | diagnostics_api.go:64-101 门 + 5s 缓存 | 门/缓存一致；无 owner 时答 `unknown` + `kernel runtime owners not wired` 为自定决定（已写理由），可接受（推断） |
| S11 | 上游经 inbound manager 枚举 | H8 单槽定案的生命周期：start 成功注册、close 先注销；start 失败不注册（确认） |

### 135.2 阻塞合入的问题（确认，按上游派生函数推出）
- 生产注册用 `RuntimeView::default`（attachments 空、默认接口空、cgroup attach mode 空）。上游 deriveDiagnosticsState（diagnostics_snapshot.go:614-639）：
  cgroup 本地路径 `CgroupAttachMode == ""` → `needs_attention`（:626-628），current_issue `data_plane_unavailable`；socket_assign 本地无 local 附着 → `waiting_for_interface`（:629-631）；shared 启用无附着同（:632-634）。
  所以**正常运行的 kite 监听在 GET /ebpf 上会报 needs_attention / waiting_for_interface 和对应 waiting_roles**，本单测 s8 也证实了这一点。这正是 f10f9a3 当初选择「不注册而答空」要避免的「把未知状态当已知报」（§128.1，确认），S10 只挡住了 kernel runtime 一项。
- 影响（推断）：GET /ebpf 目前无消费者（concordd 走 `tools ebpf status --json`，NetProxy 不读），属可观测错误而非数据面问题；但一旦合入，诊断会误导排障。
- **决定**：不进批 30。合入前提（二选一，倾向 a）：
  a. 与 b1b-a 的 RuntimeView 接线（selections、self-bypass、cgroup attach mode、TC/UDP、attachments、counters、recovery、规则集 worker、默认接口）**同批**合，届时 S8 状态为真实状态；
  b. 若要先合：未接线期间不注册（listener.rs 去掉 register，保留模块与单测），或注册但把 `state`/`recovery.current_issue` 标为未接线（自定值须写「决定+理由」并登记 MIGRATION），二者任一并补单测。
- 非阻塞：S7 的 `backend_state`（:291-310 TC/cgroup/packet_rewrite 的 version/known）未填，接线时补；diagnostics.rs 模块头的 §134.2 必改（H7 键名说明）可同批顺手改。

### 135.3 CI 与合入（确认）
- run 52965810018（wip/ci/r16-diag-snapshot @74ea088）**七作业全绿含 build**；core-ebpf-ext 日志 `diagnostics_snapshot::tests::s1…s11` 11 个 + `diagnostics::tests::h1…h9、registered` 全 ok，22 passed/0 failed。
- `git merge-tree origin/integrate/ebpf(5eca3e1) 74ea088` 无冲突。须在 d8-status@03ab05d 之后（父子关系）。

## §136 第十七轮小批：wip/feat/b1b-nk-attach @61b56e5 → **通过**；fix/r16-d12-shared-redirect @9d1c116 → **代码通过，待 run 52969585152**（review-r17）

### 136.1 nk-attach @61b56e5（单提交，仅测试：aya_later_tests.rs +61、delivery_hook_prod_tests.rs `add_pair` 改 `pub(crate)`）— 通过（确认）
- 新特权用例 `hp2_hp4_netkit_links_with_the_aya_loaded_programs`（#[ignore]+KITE_EBPF_PRIV）：用 `load_native_programs`（aya，无 expected attach type）载入 netkit 程序，对真实 netkit 对把 `sb_nk_deliver` 挂主链路、`sb_nk_return` 挂 peer 链路，两种 return 变体（reserved false/true）都走；断言 link info 为 (host, NetkitPrimary) 与 (peer, NetkitPeer)，最后 K6 无 pin 残留。
- 上游对照：sing-ebpf 57b271b internal/core/tc.go:1335-1348（`deliveryAttach = AttachNetkitPrimary`，节 `classifier/isolated_netkit_delivery`→`sb_nk_deliver`，reply `classifier/netkit_return` / `netkit_reserved_return`→`sb_nk_return` 带 `AttachNetkitPeer`）；runtime/tc_delivery_hooks.go:145-150 在 host 端建两条 link，:237-244 主链路按 redirect（host）ifindex、peer 链路按 delivery（peer）ifindex 核对——与本用例断言一致（确认）。关闭 §115.3 的 V1 内核侧疑问（aya 不带 expected attach type 也能挂 netkit）。
- CONFIG_NETKIT=y 而建不出 netkit 对时用例失败而非跳过（读 /boot/config-$(uname -r)，推断合理）。
- run 52964267513（wip/ci/b1b-nk-attach @61b56e5）七作业全绿；privileged-tc 日志 `aya_later::tests::hp2_hp4_netkit_links_with_the_aya_loaded_programs ... ok`、23 passed/0 ignored，作业里「no CONFIG_NETKIT=y」notice 未输出（即 runner 有 netkit，未 skip）（确认）。
- `git merge-tree origin/integrate/ebpf(5eca3e1) 61b56e5` 无冲突（确认）。**可入批 30**，无顺序约束（推断）。

### 136.2 d12 @9d1c116（基于 wire@d572048，4 文件 +109/−10）— 代码通过（确认）
- `attachment_diagnostics(attachments, delivery_redirect)`：仅 shared 角色（含 local+shared）且 plane 有交付链路时加 `shared_redirect`；Ethernet 取交付链路 `hooks.shared_redirect`，非 Ethernet 取 `ordinary_redirect("interface_classification")`；无交付链路或纯 local 不加。
  对照 sing-ebpf 57b271b runtime/tc_dataplane.go:391-397（`attachment.role.shared && d.delivery != nil`、`framing == Ethernet` 取 `d.delivery.sharedRedirect.Snapshot()`）与 runtime/tc_redirect_peer_probe.go:22-24 `ordinaryRedirect`（requested/selected `bpf_redirect`、probed `unknown`、verified true）逐项一致（确认）。`ebpf_backend_selection` 逐字段拷贝含 fallback_attempts（= Snapshot 复制尝试列表）。
- 单测 `s6a_d12_shared_redirect_selection` 覆盖：无链路全无、纯 local 无、Ethernet 带尝试原样、raw 为 ordinary、排序与 framing 仍在（确认）。05 D12 行改 done；MIGRATION.md 该缺口行改「已报」并给用例名（属关闭登记，非删测，确认）。
- 注（推断）：模块头 S6a 与 05 文档行号引的是 tc_dataplane.go 而未注目录（实际在 sing-ebpf runtime/ 下），不影响。
- 合入：对 integrate/ebpf@5eca3e1 merge-tree 无冲突（确认）。CI：已建 wip/ci/r17-d12 = c80439e（`merge: fix/r16-d12-shared-redirect (9d1c116) onto integrate/ebpf (5eca3e1) for CI`，零 Go），dispatch **run 52969585152**（21:5x 在跑）。
  可合前提：该 run 七作业全绿，core-ebpf 见 `s6a_d12_shared_redirect_selection ... ok`。integrate 可直接合 9d1c116（与 c80439e 同树）。

**追记（review-r17d，22:4x）**：d12 run 52969585152（wip/ci/r17-d12@c80439e）core/concordd/core-ebpf-ext/core-ebpf/privileged-tc/panel 六作业 success；core-ebpf 日志见 `dataplane_prod::tests::s6a_d12_shared_redirect_selection ... ok`、`delivery::tests::d12_hooks_then_delivery_target ... ok`（确认）；`build` 作业 22:4x 仍 in_progress → **待读**，build 绿即通过。

**追记（verify-r17，21:3x）**：run 52969585152（head_branch wip/ci/r17-d12，head_sha c80439eb026993fb1640b8ff6bfea9402ccdb6e4 = merge 9d1c116 onto 5eca3e1）七作业全部 completed/success，含 build（确认）→ **§136.2 d12 通过，可合 fix/r16-d12-shared-redirect@9d1c1164b4ad1bc70a10cff49dec1e2102e15f36**；wip/ci/r17-d12 已删（确认）。

## §137 第十七轮：fix/r16-netproxy-n1b-d6-d7 @fcbde3b（N1-b、d6、d7）→ **不通过：build 作业 tests/api.rs 24 项失败（测试桩缺 check-settings）**；产品代码对照 NetProxy 基本通过（review-r17）

对象：715b860 → b3c6dfb（N1-b + d7）→ 01ef8bd（d6）→ fcbde3b（文档），15 文件 +326/−19。零 Go 为空（确认）。

### 137.1 run 52966014204（wip/ci/r16-netproxy @fcbde3b）— **build failure**（确认）
- 六作业 success（concordd 单测 135/0，含 `d6_core_check_reason_takes_the_error_line`、n1b/d7 用例），**build 作业 failure**：`api (daemon): 24 check(s) failed`（tests/common/mod.rs:175），每个 regen 写入都回 `{"error": "配置检查失败：脚本没有任何输出", "ok": false}`，如 settings-subdns、settings-check-ok、settings-bypass-cn、settings-fake6-prefer、settings-ebpf-shared/app-mode/dns-upstreams/dns-mode 均 400；settings-check-fail 期望 `核心配置检查失败：stub` 也得到同一句。
- 根因（确认）：api 测试里 `concordd service` 由多调用桩 `tests/common/stub.rs::api_service`（:204-231）扮演，它没有 `check-settings` 分支，`_ => {}` 无输出 → `check_before_save` 走 `配置检查失败：脚本没有任何输出`。本分支只改了 tests/api.rs:197 写进 `scripts/concord.sh` 的 sh 桩字符串（该桩在这条路径上不被调用，推断为旧桩残留），没改 stub.rs。
- **必改①（阻塞，指派 netproxy 作者/机动）**：stub.rs `api_service` 加
  `"check-settings" => if rec_file("check.fail").exists() { out("ERROR 核心配置检查失败：stub\n") } else { let _ = fs::copy(arg(args, 1), rec_file("check.ini")); out("OK 配置检查通过\n") }`（rec_file = STUB_DIR，与 api.rs 的 `t.join("check.fail" / "check.ini")` 同目录，确认 stub.rs:135-137）；
  api.rs:197 的 sh 桩改动若确认无用就回退，避免两份桩不一致。送审前须跑与 CI build 作业相同的 `cargo test --release --tests`（tests/api.rs），新 run 七作业全绿。

### 137.2 产品代码（确认，除注明推断）
- **N1-b**：`validate_ebpf_for_gen` 只在 gen（`eb_check_settings`）启用 cgroup 路径检查，位置在 data plane 之后、DNS 模式之前；条件与文本逐字同 NetProxy dfa0788 src/netproxyd/internal/inbound/ebpf.go:29-31（非空且（plane≠cgroup 或不以 `/` 开头）→「本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面」），空 plane 按默认 socket_assign（ebpf.go:95-100 同）。面板 API 仍用 `validate_ebpf`（用户拍板方案③，理由已写）。单测 n1b_* 覆盖顺序与两入口。
- **d7**：上限 `MAX_ANDROID_USER = ((u32::MAX-1)-(100000-1))/100000 = 42948`，同 sing-box e04d310 protocol/ebpf/config.go:181-185；首个越界项报错（Go 循环首个返回）。文本 `invalid include-android-user: N` 与 core-ebpf config.rs:244 / docs/ebpf-config.md:115 一致，上游原文为 `include_android_user`（下划线），属 kite 既有键名约定（推断可接受，不改）。gen 前再校一次以免 eb_spec 解析静默丢弃。`user:包名` 名单仍 ≤21473（§109 不变）。
- **d6**：regen 键有实际变化才检查（`changes_regen_key`）；候选 = 现 settings.ini 拷贝 + 本次写入（跳过 virtual 键），`service check-settings` = `concordd gen`（`CONCORD_GEN_CHECK_SETTINGS` 指向候选，输出 run/profile.check.yaml）+ `concord -t -c … --android`（60s 限时），失败回 400、不写不 apply；对照 NetProxy host/config.go:169-197（CreateTemp 候选 → validateInboundTree）与 config_validation.go:20-41（Prepare 到临时 runtime 目录 → checkPreparedConfiguration）思路一致。检查模式下 mode.rs 不记 genDirect、kite-bypass.txt / kite-cn 只在缺失时写（确认，gen.rs generate 内只有这两处写与 providers 建目录）。
- 非阻塞（推断）：② 候选文件名固定 `run/settings.check.ini`，两个并发保存会互相覆盖（NetProxy 用 `os.CreateTemp`）；建议加 pid/序号或沿用 API 已有的串行锁说明。③ MIGRATION.md 新行是空行后的孤立表格行，接在 pin_dir 节下，缺小节标题与表头，建议补「## concordd：d7 include-android-user 上限」标题+表头。④ 检查在 run 目录下跑 `concord -t`，相对路径（rule-set、providers）行为需真机验证（作者已注明）。
- merge-tree 对 integrate/ebpf@5eca3e1 无冲突（确认）。

**结论：不通过**（仅因 CI build 失败，产品逻辑可在修①后直接复核）；修①后新 run 全绿即可通过，不需要重审产品代码。

**追记（review-r17b，22:2x）**：修①已做，fix/r16-netproxy-n1b-d6-d7@ea670e39237be74b516cbd5e11db9536f83aec37（只改测试：stub.rs `api_service` 加 `check-settings` 分支；api.rs:197 旧 CGI sh 桩的 check-settings 分支回退，旧 CGI 不走 d6、d6 用例在 `if daemon` 内，确认）。本机 `cargo test --release --test api`（daemon，cargo 构建的 concordd）141/0，d6 七项 ok（确认）；API_SERVER=cgi 本机缺 busybox 未跑。新 run 52970217279（wip/ci/r17-netproxy），全绿即按本节结论转通过，见 §139。

## §138 第十七轮：给 integrate 的可合清单（以 integrate/ebpf@5eca3e1 为基，22:0x 读）（review-r17）

现状（确认）：integrate/ebpf = 5eca3e1（批 28+29），PR run 52968353682 六作业 success、build in_progress。integrate 已备 wip/integrate/batch30 = 7712b82（85c469f v1-diff、f82ba12 L11、7712b82 retire 含 W8/HA7）：
host_policy_tests.rs 同时含 `ha8_close_clears_the_host_address_record` 与 `ha7_failed_restore_invalidates_with_the_new_flags`、MIGRATION.md 同时含 L11 与退役两节、无冲突标记、零 Go（确认）——§132.5 的两处追加冲突已按「两段都留」解决。

| 顺序 | 对象@SHA | 审查结论 | CI 前提 |
|---|---|---|---|
| 1 | wip/feat/r16-v1-diff@d8c5c78 | §130 可合（单测试文件，无 CK_GOREF_BIN 跳过） | 随批 30 预跑 |
| 2 | wip/feat/b1b-l11@4a70a82 | **§131 通过** | 52965346808 七作业全绿 ✔；批 30 预跑仍需全绿 |
| 3 | fix/r16-retire-dyn-flags@773a459（含 W8 c0ffefb、HA7 0e84ff2） | **§132 通过** | 52965766992 七作业全绿 ✔；批 30 头（7712b82）预跑须 core-ebpf 见 ha7_failed_restore_invalidates_with_the_new_flags、ha8_close_clears_the_host_address_record、failed_restore_invalidates、w8_failed_control_write_restores_the_tries ok |
| 4 | fix/r16-d8-status@03ab05d | **§134 通过**（键名必改非阻塞，后补） | 52964728347 七作业全绿 ✔；对 5eca3e1 无冲突，可加入批 30 或批 31 |
| 5 | wip/feat/b1b-nk-attach@61b56e5 | **§136.1 通过** | 52964267513 七作业全绿 ✔；无冲突，可加入批 30/31 |
| 6 | fix/r16-d12-shared-redirect@9d1c116 | §136.2 代码通过 | **待 run 52969585152**（wip/ci/r17-d12=c80439e = 5eca3e1+9d1c116，22:0x 仅 panel 绿）全绿且 core-ebpf 见 s6a_d12_shared_redirect_selection ok |
| — | wip/feat/b1b-n3-embed@f2c7574 | §133 有条件 | **不进批 30**：须在 L11 之后 **且** b1b-a「ext 启动 accept 循环 + newTCConnection」审过合入（可同批），否则生产 TC 有监听无人 accept |
| — | wip/feat/r16-diag-snapshot@74ea088 | §135 有条件 | **不进批 30**：须与 b1b-a RuntimeView 接线同批（或改为未接线不注册）；父 03ab05d 先合 |
| — | fix/r16-netproxy-n1b-d6-d7@fcbde3b | **§137 不通过** | build 作业 tests/api.rs 24 项失败（stub.rs 缺 check-settings）；修后新 run 七作业全绿即通过 |

建议（推断）：批 30 = 7712b82 先预跑一次；若 4、5 也想并入，以 7712b82 为基再合 03ab05d、61b56e5（均无文件交叉）后**只预跑一次**，避免同 ref 取消；d12 run 绿后可进下一批。PR run 52968353682 build 结束前不要推 integrate/ebpf。

## §139 第十七轮：§137 修①复核 fix/r16-netproxy-n1b-d6-d7 @ea670e3 → **代码通过，待 run 52970217279**（review-r17b）

- 对象：fcbde3b → ea670e39237be74b516cbd5e11db9536f83aec37 `test(concordd): stub check-settings in the api service stub`，2 文件 +12/−1，只动 native/concordd/tests/common/stub.rs、tests/api.rs，不改产品逻辑、不删测试（确认）。
- stub.rs `api_service` 新分支：`check.fail` 存在 → 输出 `ERROR 核心配置检查失败：stub`；否则 `fs::copy(arg(args,1), $STUB_DIR/check.ini)` 并输出 `OK 配置检查通过`，与 §137.1 修法逐字一致；`flag`/`rec_file` 均落 STUB_DIR，与 api.rs `t.join("check.fail"/"check.ini")` 同目录（确认）。
- api.rs:197 旧 CGI 的 sh 桩回退到 715b860 原文（旧 CGI 不调用 check-settings；d6 用例在 `if daemon` 块内，cgi 模式不跑，确认），两份桩不再分叉。
- 本机：`cargo +stable test --release -j1 --test api`（daemon，CARGO_TARGET_DIR 用后已删）→ `api (daemon): passed 141, failed 0`，settings-check-fail/ok/none 与 d6 七项 ok（确认）。CI build 作业用打包的静态 concordd 与 `API_SERVER=cgi` 第三条命令，本机缺 busybox 未跑（以 CI 为准）。
- §137.2 非阻塞②③④仍开放（候选文件名固定、MIGRATION 小节标题、run 目录相对路径真机验证），不阻塞合入。
- 零 Go（确认）。

**结论：代码通过，待 run 52970217279**（七作业全绿、build 作业 `api (daemon)` 无失败 → 通过，可入批 31）。

**追记（review-r17c，22:3x）**：run 52970217279 读时（22:3x）concordd/core-ebpf-ext/core-ebpf-privileged-tc/panel success，core、core-ebpf 仍 in_progress；`build` 作业（needs core/core-ebpf/concordd/panel，跑 tests/api.rs daemon+cgi）尚未创建（确认）。结论不变：**待读**，build 作业 `api (daemon)`、`api (cgi)` 均无失败且七作业全绿 → 通过。另：本分支与 wip/feat/r17-l11-ext、fix/r17-d8-status-h7 在 native/concordd/tests/MIGRATION.md 末尾均为纯追加冲突（merge-tree 确认），合并时各段都留。

**追记（review-r17d，22:4x）**：run 52970217279 22:4x 再读：core 仍 in_progress，build 作业未建，其余五作业 success（确认）→ **仍待读**。

**追记（verify-r17，21:3x）**：run 52970217279（wip/ci/r17-netproxy@ea670e3）六作业 success，**build failure**（确认）。build 作业日志：`api (daemon): passed 141, failed 0`（d6 七项 ok）、daemon 83/0、gen 48/0、kitecn 47/0、lock 14/0 均过；但同一条 `cargo +stable test --release --tests` 中 **tests/panel_e2e.rs 20 项失败**：`settings: 网络 / …`、`EBPF_LOCAL_IPV6 regenerates the profile`、`kite-cn: switching the local path re-generates the profile`、`status dnsMode.local follows the setting` 等，以及 `no unexpected 4xx/5xx: 400 POST …/cgi-bin/api?a=settings`（确认）。原因：panel_e2e 的 `concordd service` 桩是 tests/common/stub.rs 的 `panel_service`（panel-service 角色，panel_e2e.rs:75-81），§139 修①只给 `api_service` 加了 check-settings；`panel_service` 的 match 无 `check-settings` 分支 → 改 regen 键的 settings POST 走 d6 预检失败返回 400（确认，读 stub.rs:552-592 与 api.rs:704-716）。`API_SERVER=cgi` 那条命令因 bash -e 在前一条失败后未执行（确认）。→ **不通过；必改②：stub.rs `panel_service` 加 `check-settings` 分支（建议照 api_service 写 check.ini 并输出 `OK 配置检查通过`，或转发真实 `STUB_CONCORDD service check-settings`），只改测试**；修后新 run 全绿（含 build 的 api cgi）即通过。本分支第 2 轮失败（与 §137 同类：测试桩缺分支），未达 3 轮。wip/ci/r17-netproxy 保留。

## §140 第十七轮：fix/r16-wire-nonblock @48e86b9（rejectBackend→selections、explainBPFPermissionError、D6a）→ **代码通过，待 run 52970527233**（review-r17b）

对象：wire@261e21c → 6939cd2（L10/W4）→ 2fed58f（W3/E1–E5）→ 48e86b9（D6a F1–F5），14 文件 +575/−23。零 Go；对 wip/integrate/batch30@0d53a9e 及 r17-l11-ext@4434792 merge-tree 均无冲突（确认）。

### 140.1 rejectBackend 记入 selections（6939cd2）（确认）
- `seeded_tc_selections` = sing-ebpf 57b271b internal/core/tc.go:357-364（三项 + storageAttempted 时 self_visibility，`Probed:"unknown"`、`Stage:"object_load"`）。
- `record_rejection` = selection.go:51-58 `rejectBackend`（缺键先零值再 Reject）；load_tc_resources 把 select_tc_resources 的回退拒绝（selection.go:17-46）与可选 sk_lookup 拒绝（tc.go:595 `sk_lookup_program_load_failed`）都记入同一 selections，同时仍回调原 `reject`。
- shared_redirect 仍单列（tc.go:412-413 取出并删除；kite 本就不进 selections），outcome.selections 经 prepare_prod W4 `set_load_selections` 交给 backend（tc.go:415），在 backend 共享前设置。单测 k10、l10_selections_carry_the_load_rejections、l10_rejection_of_an_unseeded_name。

### 140.2 explainBPFPermissionError（2fed58f）（确认，除注明推断）
- prepare_prod W3：`raise_memlock_limit().err()` 保留（tc.go:298），最终加载错误经 `explain_tc_bpf_permission_error`（tc.go:369-371）。
- TcError 新增 errnos / 已解释标记，`ebpf_operation_error`、`cause`、`join` 保留 errno（errors.Is 语义，sing cause.go / multi.go:53-57）；PartialEq 只比 kind+text+parts，原有相等断言不受影响。aya_load.rs:198/292 的加载错误都经 `ebpf_operation_error(kernel_error(..))` 带 errno，故生产路径可触发解释（确认）。
- 判定顺序与文本复用 selfbypass 已移植的 bpf_permission.go:129-164（用户命名空间 → 无 CAP_BPF/SYS_ADMIN（root/非 root 两种措辞）→ 旧内核 memlock）；E2 未识别原样返回、E3 幂等（:133-136，含 cause 包裹）、E4 `E.Errors(err, E.Cause(memlockErr,"remove memlock limit"))`（:165-167）改为真正 join 保留成员。单测 e1×4、e2、e3、e4、e5 对应 bpf_permission_test.go:60-124。
- 非阻塞（推断）：① bpf_permission.rs 表头行号略偏（E1 写 129-162 实为 129-164，E4 写 163-165 实为 165-167，E2 的 167 实为 168），下次顺手改；② E4 以 `out.to_string() != err.message` 判断 selfbypass 是否走了 memlock 分支，依赖其文本约定，较脆，建议改为直接复用 state 判断（不阻塞，e4 用例已覆盖两向）。

### 140.3 D6a 本机 fakeip_icmp IPv6 路由告警（48e86b9）（确认）
- 门控与文本在已有 config/fakeip_icmp.rs + probe netlink.rs（sing-box e04d310 fakeip_icmp_route.go:28-51），本提交只接线：输入 `fakeip_icmp_reply`、`local_ipv6`（= local 启用且 IPv6 开，inbound.rs:251 对 inbound.go:338）、`fakeip_v6`。
- 调用点：TC 启动成功后（tc_start.rs:172 在 start_runtime 之后，对 lifecycle_start.go:359 在 setTCDataPlane 成功后）、每次 TC reconcile 成功后、更新 cgroup host 地址前（tc/interfaces.rs:753，对 interface_reconcile.go:203）。两处共用 `InterfaceWarnings.fakeip_icmp_route` 一个限流器（warning_limiter.go:141），只告警不失败（F5）。单测 f1_f2、f3_f4。

**结论：代码通过，待 run 52970527233**（wip/ci/r17-wnb=48e86b9；七作业全绿 → 通过，可入批 31）。V2d-1（fix/r17-v2d1）尚未推送，未审。

**追记（review-r17c，22:3x）**：run 52970527233 读时 core-ebpf-ext/privileged-tc/concordd/panel success，core、core-ebpf in_progress（确认），**待读**。b1b-b 另有合并 CI 52970946764（wip/ci/r17-wire-nonblock@05a0648 = 48e86b9 + fix/r17-v2d1@33b1e7d 的 merge，确认父提交），同样在跑；两 run 任一全绿即可放行本分支，V2d-1 见 §143。

**追记（review-r17d，22:4x）**：52970527233 与 52970946764 22:4x 均 core、core-ebpf in_progress，其余 success（确认）→ **仍待读**。

**追记（verify-r17，21:3x）**：52970527233（wip/ci/r17-wnb@48e86b9）与 52970946764（wip/ci/r17-wire-nonblock@05a0648）core、core-ebpf 及其余五作业均 success，只差 **build**（前者 in_progress，后者 in_progress）（确认）→ **待读**；分支保留。

## §141 第十七轮：wip/feat/r17-l11-ext @4434792（newTCConnection、prepareTCPacket、OOB 批分组，tc 侧纯规则）→ **代码通过（规则层），待 run 52970533380；ext 接线未到，暂不合**（review-r17b）

对象：L11@4a70a82 → 4434792，3 文件 +858（tc/src/tc_conn.rs、tc_conn_tests.rs、lib.rs）。零 Go；对 batch30@0d53a9e、wire-nonblock@48e86b9 merge-tree 无冲突（确认）。

- C1–C6 对 sing-box e04d310 protocol/ebpf/tc_connection.go:29-65（确认）：source=RemoteAddr、destination=LocalAddr，`LookupAssignment(TCP,…,0,remove=true)`；查找后无论成败都请求维护（:39）；失败 → `recordAssignmentLookupFailure`（counters.go:30-38：failures 加一，NotFound→missing、Stale→stale）+ tcpWarnings `lookup TC eBPF TCP assignment: ` + 关闭；`AcquireReturnRoute` 失败 → `retain TC eBPF TCP return route: ` + 关闭（:46-51）；返回句柄 OnceRelease 一次释放（:52 OnceClose，drop 兜底）；元数据进程 cookie（0→无）与仅 shared 且 SourceMACValid≠0 时的源 MAC（:58-65）。
- U1 对 inbound_connection.go:302-343 + x/sys sockcmsg_unix.go:57-74（确认）：IP_PKTINFO data[8:12]/ifindex data[:4]、IPV6_PKTINFO data[:16]/ifindex data[16:20]，短于 12/20 报 `invalid IPv4/IPv6 packet info length: n`；ORIGDSTADDR 端口 BE data[2:4]、v4 地址 data[4:8]（≥8）、v6 data[8:24]（≥24），短则忽略；头非法 `parse IP packet info: invalid argument`；无 pktinfo `IP packet info is missing`。缓冲短于头部时报 EINVAL 为自定（x/sys 未检查直接读，推断合理）。
- U2–U4 对 tc_connection.go:97-142（确认）：OOB 错/缺原目的走 packetInfo 限流器并丢包；`LookupAssignment(UDP, client, destination, 0, false)`，维护仅在 requestMaintenance 时；失败计数 + originalDestination 限流器；会话键 source/scope（shared→SharedTc 否则 LocalTc）/socket_cookie/InterfaceIndex，`bind_tc_assignment` 失败 `retain TC eBPF UDP return route: `。
- U5/U6 对 tc_listener.go:28-80（确认）：无 backend 不处理（批路径也不请求维护，与 defer 在判空之后一致）；批内逐个 prepare（不请求维护），丢弃项跳过，相邻同键成组（组源=首个 source，目的逐包），末尾一次维护。
- 待 ext 接线时须补（非本提交阻塞）：tc_listener.go:19-25 `NewConnection` 无 backend 时关闭连接；`routeMetadata` 的其余字段；udpNat 的 takeOwnership 分支（newTCPacket0 :82-91）。

**结论：规则层代码通过，待 run 52970533380**（wip/ci/r17-l11ext=4434792）。按 §133，N3 与本分支须等 ext 侧「启动 accept 循环 + newTCConnection/UDP 收包接线」提交并审过后同批合；单独合入此提交无生产调用者，不建议先进批。

**追记（review-r17c，22:3x）**：run 52970533380 读时 core-ebpf-ext/privileged-tc/concordd/panel success，core、core-ebpf in_progress（确认），**待读**。ext 接线与 UDP 读循环已推，审于 §142；§141 要求三处中「无 backend 关闭连接」已满足，其余见 §142。

**追记（review-r17d，22:4x）**：52970533380 22:4x core in_progress，core-ebpf 已 success，其余 success（确认）→ **仍待读**（只差 core）。

## §142 第十七轮：wip/feat/r17-l11-ext @cd1748c（ext accept 接线 54d6994、UDP 读循环 63a00b7、文档 cd1748c）→ **代码通过（TCP 接线 + UDP 读循环规则层），待 run 52971213329；§141 三处补充仍有两处待 b1b-a-2，与 N3 同批**（review-r17c）

对象：4434792 → 54d6994 → 63a00b7 → cd1748c，11 文件 +548/−11（ext/src/tc_conn.rs 新、executor.rs、listener.rs、ext/Cargo.toml + 0005 lock 段；tc/src/tc_udp_loop.rs + tests 新、tc_listeners.rs）。零 Go（确认）。merge-tree 对 batch30@0d53a9e、wire-nonblock@48e86b9、d12@9d1c116 无冲突；对 netproxy@ea670e3 仅 MIGRATION.md 末尾纯追加冲突（确认）。CI：b1b-a 的 run 52971213329（wip/ci/r17-l11-ext-2@cd1748c，22:3x 在跑）、旧 run 52970423361（@54d6994，在跑），**待读**。

### 142.1 ext 接线 54d6994（对 sing-box e04d310 tc_listener.go:19-26、tc_connection.go:29-56、listener_tcp.go:103-143、listener.go:104-111）
- 确认：StartTcListeners 成功后为 tcp4/tcp6 各起一个 accept 循环（`listener.Start` → `go loopTCPIn`）；每个连接按次读 `CurrentTcBackend`（`h.inbound.tcBackend()`），`None` → `tc_listener_new_connection` 丢弃 `AcceptedConn` 即关 fd（= :20-23 `_ = conn.Close()`，§141 第一处已满足）。
- 确认：`new_tc_connection` 失败返回 None → fd drop 关闭（:41-50）；成功后 return 句柄包 `OnceRelease`（Drop 也释放，tc_conn.rs:197-201），挂在 `OwnedTcp` 上随流关闭释放（:52 OnceClose）；fd 转 tokio 流失败时句柄随 drop 释放，不泄漏。
- 确认：`spawn_blocking` 在引擎 runtime 上执行（查找可能等待发布者），blocking 线程内有 runtime 上下文，`TcpStream::from_std` 合法。
- routeMetadata（routing_helpers.go:12-18）：Inbound=监听名（确认同 Tag）、Source/Destination=meta.source/destination（Remote/Local，确认）；InboundType 上游为 `ebpf`，kite 用 `InboundKind::TProxy`（推断可接受：concord 无 eBPF 类型，NetProxy 按 tag 路由；副作用是 `IN-TYPE,TPROXY` 规则会命中 eBPF 流，建议在 06 文档 L11 行注明）。ProcessInfo / SourceMACAddress（applyTCPAssignment :58-65）核心 FlowMeta 无字段，算出不传，已登记 gap（确认）。listener_tcp.go:133-138 的 `InboundDetour`（NetProxy 不用）与 `inbound connection from` info 日志未移植（推断非阻塞）。
- **§141 第二处「routeMetadata 其余字段」：未全补**——`InboundInfo.addr/arrived` 为 None（mihomo tproxy 填监听地址，IN-PORT/IN-ADDR 规则依赖它；推断），留给 b1b-a-2；不阻塞 TCP 接线本身。
- 非阻塞（推断）：① `start_tc_accept_loops` 在 `Handle::try_current()` 失败时只记 error 并返回 Ok，监听已开但无人 accept，连接会挂在 backlog；ext 由引擎 reconcile 在 runtime 内调用（0002 patch `ExtensionListeners::reconcile` → `listener.start()`），实际应有 runtime，但建议改为返回 Err 让启动失败可见。② tcp6 起循环失败时 tcp4 循环已在跑，返回 Err 后由 start 的 close 回滚关 fd、循环随 shutdown 结束（L11j），可接受。

### 142.2 UDP 读循环 63a00b7（对 listener_udp.go:107-167、listener.go:146-168）
- 确认：L11u1 16 KiB 包缓冲（sing buf.UDPBufferSize，NetProxy 无 with_low_memory）+ 1024 字节 OOB；L11u2 shutdown 且 E.IsClosed 静默结束；L11u3 其它错误关 socket、记 `udp listener closed: <err>`、结束，无重试；L11u5 Close 先置 shutdown 再 `shutdown(SHUT_RDWR)` 唤醒阻塞的 recvmsg（Linux 关 fd 不唤醒；对未连接 UDP，inet_shutdown 返回 ENOTCONN 但仍设 RCV_SHUTDOWN 并唤醒，推断成立，以 CI 用例为准）；EINTR/EAGAIN 重读。
- **偏差须登记（非阻塞，推断）**：上游 Linux 上 `tcListenerHandler` 实现 `NewOOBPacketBatch`，且 `udpio.NewOOBPacketBatchReadWaiter`（oob_batch_linux.go:69-84）在 Linux 恒返回 created=true，所以生产实际走 `loopUDPInOOBBatch`（recvmmsg、`UDP_GRO=1`、`SO_RXQ_OVFL=1`、错误文本 `UDP listener closed: `、一批一次维护请求），单读路径在 Linux 不会走到。提交注释「upstream 在 reader 未创建时用单读」字面对但易误读；须在 06 文档/MIGRATION 写明「Linux 上游走批路径，kite 暂用单读；GRO 未开故无合并段」，待 B1d 接 udpNat 时再决定是否移植批读。
- **§141 第三处 takeOwnership（newTCPacket0 :82-91）：未做**，ext 不起 UDP 循环（无 udpNat，B1d），06 文档已写明（cd1748c，确认）。属 B1d，不阻塞本批。

**结论：代码通过，待 run 52971213329**（七作业全绿 → 通过）。按 §133，与 N3（wip/feat/b1b-n3-embed@f2c7574）同批合；b1b-a-2 若在本头上再推 §141 补充（addr/arrived、try_current 报错等），以其最新头 + 新 run 为准复核增量即可。

**追记（review-r17d，22:4x）**：52971213329 22:4x core、core-ebpf、core-ebpf-ext in_progress，concordd/privileged-tc/panel success（确认）→ **待读**。origin/wip/feat/r17-l11-ext 头仍 cd1748c，b1b-a-2 未推增量（确认）。

**追记（verify-r17，21:3x）**：52970533380（wip/ci/r17-l11ext@4434792）core 已 success，只差 build（in_progress）；52971213329（wip/ci/r17-l11-ext-2@cd1748c）core-ebpf/core-ebpf-ext/privileged-tc/concordd/panel success，core in_progress（确认）→ 均 **待读**；分支保留。

## §143 第十七轮：fix/r17-v2d1 @33b1e7d（V2d-1：replaceCIDRPolicyMap 先插后删）→ **通过（代码），待 run 52970946764**（review-r17c）

对象：d8c5c78 → af63389 → 33b1e7d，3 文件 +107/−54（config/src/ruleset.rs、tc/src/populate.rs 注释、tc/tests/goref_tc_policy_v2d.rs）。零 Go（确认）。

- 对 sing-ebpf 57b271b internal/core/policy_runtime.go:192-244（确认）：delta 为空直接返回；additions 先以 NOEXIST 插入，EEXIST 跳过，其它错误（满 map 的 ENOSPC）→ `rollbackCIDRPolicyMap(added, nil)`；再删 removals，ENOENT 跳过，其它错误 → `rollback(added, removed)`。kite 去掉了容量预删，`_capacity` 不读，`replace_cidr_policy_map_with_capacity` 转调新 `replace_cidr_policy_map`。上游批量 update/delete 首个 EEXIST/ENOENT 后逐条回退，结果集与逐条执行相同（推断，注释已写）。
- rollback 顺序对 :286-301（确认）：先 BPF_ANY 放回 removed，再删 added（ENOENT 忽略），错误按序累积；kite 文本去重沿用 sing E.Errors（既有）。
- 单测：满 map 交换被拒并回滚到 current、无预删（log 仅 `ins`）；容量 3 时第一项进、第二项拒、第一项删回；容量 4 成功；FailAfter 覆盖删失败 + 放回失败的错误顺序；capacity 不影响结果（确认读码）。goref_tc_policy_v2d 的 Trie 恢复真实 `cap`，满插返回 ENOSPC 文本，CK_V2D_CAPACITY 已删（确认）。
- 非阻塞（推断）：`replace_dual_stack_cidr_policy`（ruleset.rs:487-498）仍读 `capacity()` 传给不读它的参数，可后续删参数与 `PrefixSetMap::capacity`；不影响行为。

**结论：代码通过**。CI 以 b1b-b 的合并 run 52970946764（wip/ci/r17-wire-nonblock@05a0648 = wire-nonblock 48e86b9 + 33b1e7d）为准，**待读**（core-ebpf 作业须见 ruleset 三个 V2d 用例与 goref_tc_policy_v2d ok）；全绿 → 与 wire-nonblock 同入批 31。

**追记（review-r17d，22:4x）**：52970946764 状态见 §141 追记，仍待读。

## §144 第十七轮：fix/r17-d8-status-h7 @b5bec5c（§134.2 H7 注释 + MIGRATION 登记）→ **通过**（review-r17c）

- 只改 ext/src/diagnostics.rs 模块注释与 native/concordd/tests/MIGRATION.md 新节，零 Go、无代码改动（确认）。
- 引用核对（确认）：daemon/started_service.proto:892-896 `EBPFDiagnosticsResponse{inbounds, kernelRuntime, schemaVersion}`；cmd_api_ebpf.go:37-41 protojson `UseProtoNames`+`EmitUnpopulated`；NetProxy dfa0788 仅 module.yaml 有 `schemaVersion`（模块清单字段，非诊断），无 `kernelRuntime`/GET /ebpf 消费者。MIGRATION 新节有标题+表头，格式合规（§137 ③ 的问题此处没有）。
- 对 batch30@0d53a9e 仅 MIGRATION.md 末尾纯追加冲突，两段都留（确认）。无需 CI（注释+文档；合入批后随批 run 覆盖）。

**结论：通过，可入批 31**。

## §145 第十七轮：wip/feat/r17-l11-ext @e3d4890（增量 566b621 U7 takeOwnership、e3d4890 routeMetadata 字段 + 无 backend 关闭）→ **代码通过；待 run 52971997394（全部作业在跑）；仍与 N3 同批**（review-r17e）

增量相对 §142 头 cd1748c：仅 ext/src/tc_conn.rs、tc/src/tc_conn.rs、tc/src/tc_conn_tests.rs 三文件 +176/−8，零 Go（确认）。

1. **566b621 U7（确认通过）**：`new_tc_packet`/`new_tc_packet0` 与 sing-box e04d310 tc_connection.go:67-92 逐支对齐——prepare 失败返回原 buffer（Go `false`，调用方 Release）；`take_ownership` → `new_packet_buffer` 交出所有权并返回 `None`（Go `true`）；否则 `new_packet` 传切片、buffer 返还调用方；`newTCPacket` 置 requestMaintenance=true、`newTCPacket0(false)` 不请求维护。`u7_take_ownership_branch` 覆盖四种情形含维护计数 1→2→2。`TcUdpNatSink` 无生产调用方（NewOOBPacketBatch 归 B1d），提交信息已注明，可接受。
2. **e3d4890 routeMetadata（确认通过）**：`tcp_flow_meta` 对 routing_helpers.go:12-18 `Inbound/InboundType/Source/Destination` 四字段对齐（name/kind=TProxy/src/dst）。
3. **决定：InboundInfo.addr 放 OriginDestination、arrived 置空——同意**（确认）。参考 concord 7305c41 crates/inbound/src/ctx.rs:203-249：TProxy TCP 走 `tcp_meta → inbound_for(kind, Some(peer.local))`，`inbound()` 写 `addr: self.shown.or(local)`、`arrived: self.shown.and(local)`；ebpf-in 没有 `shown`（`inbound_info()` 只设 kind+name），故等价于 addr=已接受套接字本地地址（即 listener_tcp.go:134-138 的 OriginDestination）、arrived=None。理由：与 concord 原生 TProxy 入站字节级同形，下游消费者行为一致——rules/eval.rs:266 `in-port` 取 addr.port、api/convert.rs:260-261 inbound_ip/port、tunnel/route.rs:58 listen_port、common/meta.rs:234 对 TProxy 走 `dst` 分支不读 arrived。tun/stack/mod.rs:84 同样把 flow.dst 放 addr，先例一致。显式 `arrived = None` 防御 deps.inbound 将来带值，保留。
4. **无 backend 关闭（确认通过）**：`new_connection_without_backend_closes` 对 tc_listener.go:19-25：空 `CurrentTcBackend` → 服务端 fd drop，客户端 read=0，Recorder 无流。§142 所列「无 backend 关连接」由此有 ext 级单测。
5. 小注（推断，不阻塞）：Go 注释「Each path supplies its own process owner, source MAC」——`TcRouteMeta.process_socket_cookie/source_mac` 未进 FlowMeta（concord FlowMeta 无对应字段）；若 §141/§142 的 MIGRATION 登记未覆盖这两项，b1b-a 合入前在 MIGRATION.md 补一行「eBPF 入站 process cookie / source MAC 暂不进 FlowMeta（无消费者，B1d/进程规则接线时再议）」。§142 余项「try_current 失败宜报错」「Linux 上游 OOB 批读登记」本增量未动，仍随 N3 同批前处理。
6. CI（确认，21:3x 读）：52971997394@e3d4890 仅 panel success，core/core-ebpf/ext/privileged-tc/concordd 在跑 → 待读（ext 须见 `route_metadata_fields`、`new_connection_without_backend_closes` ok）。旧 run：52970423361@54d6994 五作业绿、core 在跑；52971213329@cd1748c ext/privileged/concordd/panel 绿、core 与 core-ebpf 在跑；均无失败。

**结论：代码通过；合入前提 = 52971997394 全绿 + 第 5 点 MIGRATION 一行（若缺）+ 与 N3 wip/feat/b1b-n3-embed 同批**。

## §146 第十七轮：wip/feat/r17-ha7-diff @17ad534（f0c6962 HA5–HA7 差分 + 17ad534 invalidate 路径与 HA7-1 记录）→ **测试通过，可入批（仅测试文件）；HA7-1 决定：对齐上游，交 b1b-b 实施**（review-r17e）

范围（确认）：相对 batch30@7712b82 只新增 native/core-ebpf/tc/tests/goref_tc_host_ha7.rs（418 行），`git ls-tree -r 17ad534 | grep -E '\.go$|go\.(mod|sum)$'` 为空；Go 驱动在仓库外 /workspace/work/goref-ha7/（zz_goref_ha7_driver_test.go 211 行 + build-ha7.sh）。

1. **测试文件（确认通过）**：Rust 侧内存 hash map 规则（新键入满表 E2BIG、覆盖允许、删不存在 ENOENT、第 k 次操作 EPERM）与驱动「冻结同形 map 走真内核」语义一致；比较项齐全（err、错误文本、操作次数、usable/rebuild、in-memory enabled/flags、内核最后接受的 control、record、两张 map 内容）。`invalidate_paths_match_sing_ebpf` 两条定例分别命中 HA4/HA5（tc.go:1219-1225）与 HA7（tc.go:1243-1260），不依赖 proptest 抽样。无 `CK_GOREF_BIN` 时跳过、`CK_GOREF_REQUIRED=1` 才失败，CI 不受影响。HA7-1 默认按「\n≡ | 」归一、`CK_HA7_STRICT=1` 可见，作为过渡合理；HA7-1 修好后应把默认改为严格（见下 ④）。
2. **build-ha7.sh（确认通过）**：校验 HEAD=57b271b；补丁只在 `replaceHostAddressMap` 函数体内，且用 grep 计数断言（CauseOrNil 2、Update 2、Delete 3、残留 `mapInstance.` 0），HA2/HA3 守卫与 host_policy.rs 既定分歧一致。差分结果 4096 例 16450 步 0 差异（归一后）采信 integrate-r17b 记录（推断：本段未复跑）。

### HA7-1 决定
- **决定：对齐上游（不登记 MIGRATION 分歧）**。invalidate 时 cause 若为 policyRollbackError，多错误文本按上游展开为 `(update | rollback… | [disable…] | TC backend requires rebuild …)`；非 invalidate 路径（直接返回的 policyRollbackError）仍保持 errors.Join 的 `\n`。
- **参考**：sing c2d2d0790875 common/exceptions/multi.go:23-49（`Errors`→`ExpandAll`→`Expand` 只展开实现 `Unwrap() []error` 的错误，再 `UniqBy(Error)`）；sing-ebpf 57b271b internal/core/map.go:442-460（`policyRollbackError.Error()=errors.Join(...)`，`Unwrap()=[]error{update, rollback}`）；tc.go:675-683 `invalidateLocked`，调用点 tc.go:1143、1182、1225、1257（shared_network_policy_runtime.go:125/152/206/227 同形）。NetProxy dfa0788：全仓无对该错误文本的解析/分隔符依赖（grep `requires rebuild`/`" | "` 无消费者），只作日志/状态展示。
- **理由**：① 无下游依赖文本 → 对齐成本只在本端，而对齐后日志与上游逐字节一致，排障可直接对照 sing-box 日志与 issue；② 端口已有现成结构：error.rs `TcError.parts` + `join()` 已实现 Expand/UniqBy（§ 既有单测 join_expands_nested_multi_errors），只是这几处 cause 用 `TcError::kernel(format!("{}\n{}"))` 丢了结构——属实现遗漏而非设计分歧，登记 MIGRATION 反而固化遗漏；③ 展开还带来 UniqBy 去重（模块头已指出端口目前做不到）。
- **实施要点（交 b1b-b-3）**：
  a. error.rs 加 `pub fn policy_rollback(update: TcError, rollback: TcError) -> TcError`：`message = "{update}\n{rollback}"`（errors.Join），`parts = [update, rollback]`，kind 取 update 的。注意 `TcError::cause()`（error.rs:58）已丢 parts——这与 Go `E.Cause` 产生非 MultiError 一致，**保持不变**（被 Cause 包住的 policyRollbackError 不展开）。
  b. host_policy.rs：`HostPolicyError` 改为携带结构（或直接返回 TcError），`with_rollback`（:72-77）与 :174 的 IPv6-失败/IPv4-回滚拼接改用 `policy_rollback`；rollback 内层若本身是 policyRollbackError（restore 的 restore 失败），parts 须递归保留，`join` 的 `expand` 已递归。`errors()`（:96-105，rollback 步骤的 E.Errors）若其结果被 `E.Cause` 包住则保持平文本即可。
  c. 调用点全部改为保结构：backend.rs:293（HA4/HA5 直传）、:320-322（HA7）；policy.rs:80（`policy_error` 现只取 message，:49-51）、:101-104（W8）；policy_update.rs:444-445、:456-458。
  d. 测试：goref_tc_host_ha7.rs 的 `message()` 默认改为严格（删去归一或反转开关为 `CK_HA7_LOOSE=1`），模块头 HA7-1 段改为「已对齐」；error.rs/host_policy.rs 加单测：invalidate 文本为 `(u | r | TC backend requires rebuild …)`、直接返回时为 `u\nr`、被 cause 包住时不展开、重复文本去重。上游注 multi.go:23-49、map.go:442-460、tc.go:675-683。
  e. 若 parts 改动牵涉 `TcError` 的 PartialEq/公开 API，保持 `parts()` 只读接口不变。
- **W8 policy.rs 放回失败是否同类：是（确认代码同形）**。policy.rs:101 `TcError::kernel(format!("{}\n{}", err.message, restore.message))` 对应 tc.go:1182-1185 `invalidateLocked("bypass CIDR policy", policyUpdateError(err, restoreErr))`，同样丢了 Unwrap 结构 → 文本应为 ` | ` 展开而端口为 `\n`；policy.rs:80（tc.go:1143 直传 rollback 失败）与 policy_update.rs:445/458（compiled policy，推断对应 sing-ebpf 编译策略事务的同类 invalidate，未逐行核）也同类。未差分验证（推断，按代码判断）；b1b-b-3 一并修，W8 现有单测若断言了 `\n` 文本需随改。

**结论：17ad534 可入批 31/32（仅测试，CI 无需 Go 驱动；随批 run 覆盖编译）；HA7-1 按上述对齐，修复分支送审时附 CK_HA7_STRICT 默认严格下的差分复跑记录（0 差异）**。

## §147 第十七轮：wip/feat/r17-diag-runtime @6d0f8c0（71fdfa8 合 diag-snapshot 74ea088 + 6d0f8c0 生产 RuntimeView S12/S13）→ **代码通过，§135.2 阻塞解除；待 run 52972312470（仅 panel 绿，其余在跑）**（review-r17e）

范围（确认）：基于 fix/r16-wire-nonblock@48e86b9；新提交 6d0f8c0 只改 ext/src/diagnostics_snapshot.rs（+199）、interfaces.rs（+7）、listener.rs（+16），零 Go（`git ls-tree` 检查为空）。74ea088 部分已在 §135 审过。

1. **S12（确认通过）**：`bypass_rule_set_diagnostics` 对 sing-box e04d310 diagnostics_snapshot.go:283-310 字段逐一对齐（consistent=!inconsistent、pending=needsRetry、两版本号、retryCount）；记录中缺失的 backend 报 `{0,false}` = Go 零值。backend 键名与 config/ruleset.rs:243-249 `policy_backend_names`（"TC"/"cgroup"/"packet_rewrite"）一致。
2. **S13（确认通过）**：附着顺序 TC 先、shared 后（:125、:152-156）；local 报 "TC" 条件 = localSocketAssignEnabled && tcBackend（:292-294）；shared 报 "packet_rewrite" 条件 = sharedBackendInstance 存在（:306-308）、"TC" 条件 = sharedSocketAssignEnabled && tcBackend（:309-311），先后与上游一致；默认接口取监视器 `monitoredDefaultInterfaceName`（interface_topology.go:23）；规则集未启动 = Go 零状态。`ListenerRuntime::view` 三把锁（interfaces → workers → bypass）逐个取放，从不同时持两把，与 H8 provider 槽锁无嵌套（确认）。
3. **§135.2 是否解除：是（确认）**。§135.2 的误报来自「运行中 socket_assign 监听的 attachments/默认接口为空」与「cgroup attach mode 为空」。前者现读真实附着与默认接口（s13 单测：有附着读 normal/recovering，无附着才 waiting_for_interface+["default"]，与 deriveDiagnosticsState :629-631 一致）；后者在本构建不可达——cgroup 与 shared rewrite 启动阶段拒绝，不存在运行中的 cgroup 本地监听，故不会出现 needs_attention 误报。按 §135.2 选项 b 的精神处理（接线决定 state 的部分，其余留零值并写明理由），可接受。
4. 小注（推断，不阻塞）：`diagnostics_runtime()` 在 start 成功后一次性克隆 `owned.start.interfaces`（Option<Arc>）；若后续有路径会替换（而非就地修改）该 Option，快照会读旧值。目前 start 后不替换（读 listener.rs 推断），cgroup/shared rewrite 接线（B1c/B1d）时须复核；届时 selections/self-bypass/cgroup/UDP/TC 状态/计数/恢复史也须补接（模块头已列）。
5. 合入条件：52972312470 全绿；依赖 fix/r16-wire-nonblock（批 31 ②）同批或其后；d8-status、d8-status-h7（§144）为其祖先/兄弟，MIGRATION.md 纯追加冲突两段都留。

**结论：代码通过，可入批 31/32（以 52972312470 全绿 + wire-nonblock 已在批内为前提）；§135 有条件项关闭**。

## §148 第十七轮：wip/feat/r17-isolated-diff @6009dd2（isolated 模式 `configureIsolatedPeer` 真实内核差分）→ **0 差异，无新 ISO-n；测试可入批（仅测试文件，零 Go）**（verify-r17）

- 对象：基于 integrate/ebpf@5eca3e1，新增 native/core-ebpf/tc/tests/goref_isolated_peer.rs（3edc04b + 6009dd2），只加测试，零 Go（`git ls-files | grep -E '\.go$|go\.(mod|sum)$'` 空，确认）。
- 覆盖（确认）：D13 `TcDeliveryLink::configure_isolated_peer` over `ProdDeliveryKernel` 对 sing-ebpf 57b271b runtime/tc_isolated_delivery.go:215-351 `configureIsolatedPeer`。每例两次各在新 netns + 新驱动中跑（接口号一致）：Go 驱动造相同起始态（veth gx/gxp，随机 lo/gxp/gx up、6 个 sysctl 0/1/2、想要/错长/他址地址 ±NODAD、网关/他址邻居 ±他 MAC ±permanent、main 表默认路由随机 MTU/proto/onlink/`/0`/窄目的），两端各自 LinkByName 快照（15% 快照后再 down gxp 造陈旧 up），依次 `(false)`、`(true)`、重新快照 `(false)`；比较每次应答（healthy 或错误全文）与 Go 读出的命名空间状态（up 位、6 个 sysctl、gxp 两族地址/非组播邻居/非 kernel main 路由）。随机 enableIPv6、replyMTU∈{0,1000,1280,1400,1500,9000,65535}，5% deliveryName=`nope`（sysctl 目录不存在的错误路径）。
- 本机结果（确认，aarch64 内核 6.12，sudo）：`CK_ISO_CASES=4096` → 1 passed，12288 次调用（2961 healthy、8198 unhealthy、1129 出错），2961 例修复后 healthy；双方出错文本一致的三类：`file exists`、`network is down`、`open /proc/sys/net/ipv4/conf/nope/rp_filter: no such file or directory`。**0 差异，未新增 ISO-n**。
- Go 驱动在仓库外：/tmp/goref-v1/iso/（sing-ebpf 57b271b 未打补丁 worktree + runtime/zz_goref_iso_driver_test.go + build-iso.sh，GOTOOLCHAIN=auto，未动 HA7、v2d 驱动）；运行：`sudo -n env KITE_EBPF_PRIV=1 CK_GOREF_BIN=/tmp/goref-v1/iso CK_GOREF_REQUIRED=1 CK_ISO_CASES=4096 <goref_isolated_peer 测试二进制>`。无 CK_GOREF_BIN 时 skip，故 CI 不受影响。
- 未覆盖（推断，留后续）：`inspectIsolatedLinks`/`healthyIsolated`/`repairIsolated(Pair)` 涉及 clsact 过滤器与 netkit/TCX 钩子（本机无 clsact/cls_bpf/netkit）、`tcp_max_tw_buckets` 只读/不存在的可选分支（需特制 /proc）、`createIsolatedTCDeliveryCandidate`（已由 goref_delivery/goref_dk 的 DK6 等部分覆盖）。

## §149 第十八轮：fix/r17-ha7-1 @de1cf596b7d7250f96c5182196031d2bb60ded19（HA7-1 + W7/W8 同类修，父 17ad534）→ **代码通过，与 §146「对齐上游」一致；可入批（需 run 52973394370 的 core/build 收绿）**（review-r18）

范围（确认）：单提交 de1cf59，10 文件 +179/−50：config/ruleset.rs（`PolicyUpdateError.parts` + `single`/`new` 公开、`cause` 清 parts）、tc/error.rs（`TcError::rollback`）、host_policy.rs（`parts`、`rolled_back`、`into_tc_error`、`cause` 清 parts）、backend.rs:291/:320、policy.rs:49-55/:105、policy_update.rs:231、policy_update_goref.rs、三处单测文件与 goref_tc_host_ha7.rs（去掉 `\n`≡` | ` 归一，默认严格）。零 Go。

1. **与 §146 决定逐条核对（确认）**：
   - a. `TcError::rollback(update, rollback)`：文本 `update\nrollback`（errors.Join，map.go:446-448），parts=[update, rollback]（map.go:451-453 `Unwrap() []error`），kind 取 update 的——与 §146.a 一致；`TcError::cause` 未改（仍丢 parts，对应 E.Cause 的 `Unwrap() error`，sing cause.go:3-14）。
   - b. host_policy.rs：`with_rollback`（policy_runtime.go:394/407）与 IPv6 失败/IPv4 回滚（policy_runtime.go:359）都走 `rolled_back` 保留两成员；`cause`（policy_runtime.go:351 的 E.Cause）清 parts——新单测 `ha7_1_cause_wrapped_rollback_failure_stays_one_member` 断言被 Cause 包住的回滚失败保持一个成员（内含 `\n`），`ha7_1_rollback_failure_members_are_separate_items` 断言顶层为 ` | ` 三成员且无 `\n`。
   - c. 调用点：backend.rs:291 HA4/HA5（tc.go:1224-1225）`into_tc_error`；:320 HA7（tc.go:1257-1260）`TcError::rollback(e, restore.into_tc_error())`，restore 若本身是顶层 policyRollbackError 则 parts 递归保留（ExpandAll 递归，multi.go:39-49）；policy.rs `policy_error`（W7，tc.go:1143 直传）保结构、:105 W8（tc.go:1182-1185 `policyUpdateError(err, restoreErr)`）同。ruleset.rs `replace_dual_stack_cidr_policy` 的 IPv4 失败 + IPv6 回滚失败对应 policy_runtime.go:184，两侧 E.Cause（:173/:180/:184 内层）均清 parts，与上游逐行一致。
   - d. 单测：W7/W8/HA7 均改为逐字断言 ` | ` 展开文本；ruleset 加 `test_policy_update_error_members_ha7_1`。goref_tc_host_ha7.rs 改严格比较（`CK_HA7_STRICT` 接受但忽略），提交说明记严格差分 2048/4096 例 0 差异（采信，推断：本段未复跑，按 §146 要求附了记录）。
   - e. `HostPolicyError`/`PolicyUpdateError` 加公开字段 `parts`，PartialEq 随之比较；仓内构造点均已改（CI concordd/core-ebpf/ext 编译通过即证，确认）。

2. **policy_update.rs:231 `PolicyUpdateError::new` 的上游对应（确认）**：基线 sing-ebpf 57b271b **无** policy_update.go（§128.3 已确认，`grep -rn 'UpdatePolicy\|rollbackAll' /tmp/up/sing-ebpf` 为空，本段复核确认），故无基线对应物。旧基线 reF1nd/sing-ebpf c897f17c110c125d9a7d3915c9ede699325dfbad（GitHub commit_get 解析出完整 SHA）internal/core/policy_update.go:319-330 `(*policyTransaction).run`：`do` 失败 → `undoErr := tx.rollbackAll()` → 非 nil 时 `policyUpdateError(err, undoErr)`，否则原样返回 err——端口 `Transaction::run`（:228-233）同形，`new` 只是把原手写结构换成带 parts 的构造，文本不变。行为影响：该 parts 的唯一消费点 :444 `TcError::kernel(e.message)` 不读 parts，**对外文本零变化（确认）**。

3. **非阻塞备注（推断，均属旧基线遗留路径，57b271b 无对应，不要求本分支改）**：
   - 3.1 policy_update.rs:444（c897f17 policy_update.go:610-613 `fail`→`invalidateLocked("compiled policy", err)`）与 :457（c897f17 :682-683 `policyUpdateError(err, rollbackErr)`）仍用 `TcError::kernel(..."\n"...)`，按旧基线应展开为 ` | `。§146.c 曾把这两处列入实施要点，但既然 57b271b 无此路径，按「无基线对应物不存在对齐问题」（§128.3 口径）不改是自洽的；建议在 policy_update.rs 头注补一句「HA7-1 未覆盖：旧基线遗留路径」。
   - 3.2 `Step::apply` 的 `map_err(|e| PolicyUpdateError { message: …, ..e })`（:211，对应 c897f17 :363-366 的 `E.Cause(err, "update ", label)`）保留了内层 parts，未像 `cause` 那样清空；因 3.1 的消费点不读 parts，当前无可观察影响，但语义上应清空，顺手可改为 `parts: Vec::new()`。
   - 3.3 `rollback_all` 以 `\n` 连接多个 undo 失败，c897f17 :339-347 为 `E.Errors`（`(a | b)`）；同属旧基线路径，未改。
   - 3.4 host_policy.rs 中 HA7-1 的 `///` 段写在 `#[derive]` 之后，rustdoc 会合并，无功能影响。

4. **CI（确认，读于 2026-12-31 约 21:50 CST）**：run 52973394370（wip/ci/r17-ha7-1@de1cf59）core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、concordd、panel 成功，core 运行中，build 未出现/未结束。

**结论：de1cf59 代码通过（§146 HA7-1 关闭条件满足：结构保留、严格差分 0 差异记录、W7/W8 同类一并修）；入批 31 的前提是 run 52973394370 剩余作业全绿（integrate 合前自查）。依赖 17ad534，二者同批。**

## §150 第十八轮：CI 读数——diag-runtime run 52972312470、批 32 预跑 52973194065、l11-ext 旧 run 四个（review-r18，读于 2026-12-31 约 21:55 CST）

1. **run 52972312470（wip/ci/r17-diag-runtime@6d0f8c0c01462c8309d2e8d284396d548ee1cdce）**：core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、concordd、panel、core 六作业成功（确认）；build 作业 21:37 CST 起运行中，未出结论（确认）。→ §147 的「待 run」更新为：**仅差 build**。diag-runtime 入批 31 前提：build 收绿，且与 wire-nonblock（48e86b9）同批或之后（§147 原条件不变）。
2. **run 52973194065（批 32 预跑，wip/ci/integrate-batch32@b0898d93e1f7794efc164adb01876dd6c0d2ee47）**：concordd、core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、panel 成功；core 运行中；build 尚未出现（确认）。
   - ext 硬指标（确认，job 164013966528 日志）：`cargo test -j1 -p concord-core-ebpf-ext --lib` → `executor::tc_accept_runtime_tests::no_runtime_is_an_error ok`、`executor::tc_accept_runtime_tests::inside_a_runtime_returns_its_handle ok`、`tc_conn::tests::route_metadata_fields ok`、`tc_conn::tests::new_connection_without_backend_closes ok`，`test result: ok. 19 passed; 0 failed`。**ext 条件满足**。
   - N3 tc/build.rs（部分确认）：core-ebpf 作业（job 164013966377）已 `Compiling core-ebpf-tc`（build.rs 执行）并测试成功；release.yml 的 build 作业尚未运行，**「build 过 N3 tc/build.rs」仍待 build 作业**（未确认）。
   - 结论：批 32 **有条件**——core 与 build 收绿后可推（仍须批 31 先推，或 31+32 合一次推；若批 31 追加内容，批 32 须基于新批 31 重合并重跑预跑）。l11-ext 头 8ebcf30 包含 e3d4890、892edc1、b2db926（`git merge-base --is-ancestor` 确认均在 b0898d9 中）。
3. **l11-ext 旧 run（被批 32 预跑覆盖）**：
   - 52970533380（wip/ci/r17-l11ext@443479263cf5）：七作业全绿，completed/success（确认）。
   - 52971213329（wip/ci/r17-l11-ext-2@cd1748c347c2）：七作业全绿，completed/success（确认）。
   - 52971997394（wip/ci/r17-l11-ext-3@e3d489043ec4）：六作业成功，build 21:38 CST 起运行中（确认）。§145 的「待 run 52971997394」→ 除 build 外绿。
   - 52972584422（wip/ci/r17-l11-ext-4@b2db926e5105）：五作业成功，core 运行中，build 未出现（确认）。
   - 处理：四个均为批 32（b0898d9）的祖先头，结论以批 32 预跑为准；52970533380、52971213329 已完结可删对应 wip/ci（r17-l11ext、r17-l11-ext-2）；-3/-4 待其 run 结束再删（删会让 run 失去分支引用但不取消，仍建议等完结，推断）。

## §151 第十八轮：成批小审——netproxy b52d989、新批 31 wip/integrate/batch31@1178fa7、新批 32 wip/integrate/batch32-r18@ddf267d（review-r18，读于约 22:05 CST）

1. **fix/r16-netproxy-n1b-d6-d7 @b52d9898cc29a3369747fcd9f102edf4c3e4d4d8（相对 ea670e3 仅 tests/common/stub.rs +11）→ 代码通过（确认）**：`panel_service` 桩加 `check-settings` 分支，输出与 `api_service` 桩（stub.rs:232-239）同形（`ERROR 核心配置检查失败：stub` / `OK 配置检查通过`，退出码同为 0，由 api.rs:705-716 `check_before_save` 按文本判定）。失败标志改用 `settings-check.fail`，理由成立：panel 侧 curl 桩已用 `check.fail`（stub.rs:626「check.fail fails both parts」），共用会让更新检查用例连带失败；panel_e2e 无用例需要该失败路径（`git grep settings-check` 只在桩里，失败路径由 tests/api.rs:504-517 走 api_service 覆盖）。只改测试，符合 §139 修法。**CI**：run 52974864030（wip/ci/r18-netproxy）concordd、panel、core-ebpf-privileged-tc 成功，core/core-ebpf/ext 运行中，build 未出（确认）。入批条件不变：build 作业里 `API_SERVER=cgi` 那步实际执行且全绿（第 3 轮；再失败即停下汇报）。
2. **新批 31 @1178fa7d17d60fc9d4a97540ca01f4a3580ea3b7（2631a67 之上四个 merge）→ 合并通过（确认）**：5a601d5（05a0648 = wnb 48e86b9 + v2d1 33b1e7d）、228a3cc（diag-runtime 6d0f8c0）、821cf1f（ha7-diff 17ad534）、1178fa7（isolated-diff 6009dd2），`git show --remerge-diff` 四个均无冲突、无手工改动。05a0648 的合并 run 52970946764 现已 completed/success（确认）→ §143/§140 的「只差 build/core」关闭。未含 ha7-1（§149 已通过，可追加：de1cf59 父为 17ad534，已在批内，预期快进式无冲突，推断）。预跑 run 52974974305：concordd、panel 成功，其余运行中（确认）。
3. **新批 32 @ddf267d5cde05041298dd33f6324354fc3a4499a（新批 31 + 9455691 l11-ext 8ebcf30 + ddf267d N3 f2c7574）→ 合并通过（确认）**：9455691 唯一冲突在 native/concordd/tests/MIGRATION.md 末尾，两侧节（「退役 apply_dynamic_policy_flags」「d8-status camelCase 分歧」与「L11 ext inbound 类型与 UDP 批读」）并存，仅删冲突标记并补一空行，无内容丢失；ddf267d 无冲突。0d53a9e、wnb、v2d1、diag-runtime、ha7-diff、isolated-diff、l11-ext、N3 均为 ddf267d 祖先；`git ls-tree -r ddf267d | grep -E '\.go$|go\.(mod|sum)$'` 为空；0d53a9e..ddf267d 34 个提交作者全为 fk-box bot、无 Co-authored-by，新增行无本机路径（确认）。预跑 run 52975060409：仅 panel 成功，其余运行中（确认）；ext 三项/N3 build 指标须在此 run 上重看（§150.2 的读数属旧 b0898d9）。
4. **PR run 52972959569（integrate/ebpf@0d53a9e）**：七作业全绿，completed/success（确认）——批 30 推送前提之一满足。

**结论：三者代码/合并均通过；推送仍按 CI：52974974305 + 52975060409 全绿（若追加 ha7-1 则以追加后的新预跑为准）+ fetch 确认 integrate/ebpf 仍 0d53a9e。netproxy 等 52974864030 build。**

## §152 第十八轮：Q3d 补读 CI + 小审批 31b/32b 合并（review-r18 第 2 段，读于 2026-12-31 约 22:15 CST）

1. **已完结（确认）**：
   - run 52972312470（diag-runtime@6d0f8c0）：七作业全绿（build 收绿）→ §147/§150.1 的「仅差 build」关闭，diag-runtime 入批前提满足。
   - run 52971997394（l11-ext-3@e3d4890）：七作业全绿 → 可删 wip/ci/r17-l11-ext-3。
   - 批 32 预跑 run 52975060409（wip/ci/r18-integrate-batch32@ddf267d）ext 作业（job 164020159794）：`tc_accept_runtime_tests::no_runtime_is_an_error ok`、`inside_a_runtime_returns_its_handle ok`、`tc_conn::tests::route_metadata_fields ok`、`tc_conn::tests::new_connection_without_backend_closes ok`，`34 passed; 0 failed` → 批 32 的 ext 三项硬指标在新合并上满足。
2. **未完结（确认，读时状态）**：52973394370（ha7-1）仅 core 运行中、build 未出；52972584422（l11-ext-4）仅 build 运行中；52974864030（netproxy）core/core-ebpf 运行中、build 未出；52974974305（批 31@1178fa7）core/core-ebpf 运行中；52975060409（批 32@ddf267d）core/core-ebpf 运行中、build 未出；新预跑 52975537248（批 31b@6ade611）、52975541756（批 32b@d02153c）刚起。后续读数见下一节。
3. **wip/integrate/batch31 @6ade61113d14377892458f45d073b35f9b7cc060（1178fa7 + de1cf59）→ 合并通过（确认）**：唯一冲突 native/core-ebpf/config/src/ruleset.rs 测试 `test_policy_update_error…`（1054 行附近）：保留 v2d1 侧的真实失败文本 `delete 192.0.2.0/24 refused\nput back 10.0.0.0/8 refused` 与 log/set 断言，HA7-1 侧 parts 断言改为同两成员——与 map.go:451-453 `Unwrap() []error` 的「parts=[update, rollback]」一致（§149.1.a），未丢任何断言。作者 fk-box bot、无 Co-authored-by。
4. **wip/integrate/batch32-r18 @d02153c（ddf267d + 6ade611）→ 合并通过（确认）**：`--remerge-diff` 无冲突无手改；零 Go；6ade611 为其祖先。
5. **推送条件（不变）**：以 52975537248 + 52975541756 全绿为准（含 52975541756 的 ext 三项与 build 过 N3 tc/build.rs）；旧预跑 52974974305/52975060409 仅作参考，旧批 32 的 ext 已绿可预期新批同绿（推断）。

**结论：diag-runtime、l11-ext-3 CI 关闭；批 31b/32b 合并通过；其余 run 待完结后续节补。**

## §153 第十八轮：静态审计——「interfaces 在 start 时克隆，B1c/B1d 需复核」→ 接口变化处理的行为清单（供 b1b 实现）（review-r18 第 2 段，2026-12-31 约 22:25 CST）

对照：kite = wip/integrate/batch32-r18@d02153c；上游 sing-box e04d310（protocol/ebpf）、sing-ebpf 57b271b、sing-tun 6aa3075。只读代码，未编译。

**0. 「克隆」本身（确认，可关闭 §147.4）**：`diagnostics_runtime()`（ext listener.rs:131）每次 GET /ebpf 调用时才克隆 `owned.start.interfaces`（`Option<Arc<Mutex<Interfaces>>>`），不是 start 时一次性快照；`EbpfExecutor::interfaces()`（executor.rs:429-452）用 `get_or_insert_with`，整个 listener 生命周期只建一次、从不替换。故当前无陈旧读。**不变式（B1c/B6/B1d 须守）**：只在同一个 Arc 内就地改 `Interfaces` 字段（`tc`/`shared`/`state`），不得换掉 `start.interfaces` 本身。`TcInterfaceState::new` 在首用时拷 `shared_options.interface` 等（executor.rs:437-442）——上游每轮读 `i.sharedOptions`（interface_reconcile.go:134），但选项在 inbound 生命周期内不变，等价（确认）。

真正需要 B1c/B1d/B6 复核的是下面这些接口变化相关行为：

| # | 归属 | 上游行为（文件:行号） | kite 现状（d02153c 文件:行号） | 需要实现 |
|---|---|---|---|---|
| K1 | B6/B1c（及 TC 已有） | startInbound **一次**读默认接口与 host 地址（lifecycle_start.go:93-94），同一快照传给 startCgroupDataPlane(:109→:283 `UpdateHostAddresses`)、startTCDataPlane(:117)、startSharedRewriteDataPlane(:124→:363-366→shared_rewrite.go:86 `Reconcile`) | start_tc_data_plane 自己现读（executor.rs:552-554），且 `current_default_interface_name` 每次都 `post_check_update` 重查（tc rtnl_monitor.rs:749-752）——三个阶段各读一次可能得到不同默认接口/地址 | StartState 加一次性「启动拓扑快照」（default_interface + host_addresses，在 StartProcessTracker 之后、StartTcListeners 之前取，start 结束清空），cgroup/TC/shared 三阶段都用它；单测：快照取后默认接口变化，三阶段仍拿同一值（推断为必要，确认上游取一次） |
| K2 | B6 | 漂移检查间隔在环路启动时定一次：有 TC 数据面或 sharedRewrite 实例 → 10 min，否则 0（interface_retry.go:150、157-165；常量 :21）；startSharedRewriteDataPlane 在 startTCInterfaceMonitor 之前（lifecycle_start.go:123-126 先于 :145-149） | `interface_drift_check_interval(i.tc.is_some(), i.shared.is_some())` 在 TcInterfaceMonitor::start 时读一次（ext interfaces.rs:306-309）；`Interfaces.shared` 目前永远 None（executor.rs:444） | B6 的 StartSharedRewriteDataPlane 须在 monitor 阶段之前把数据面放进 `Interfaces.shared`（同一把锁），否则纯 shared rewrite 的 drift=0、无 10 分钟看门狗；sharedRewrite Close/takeDataPlane（shared_rewrite.go:214-226）也须在同锁内把槽清 None；单测：shared 先就位时 drift=10min |
| K3 | B6 | shared reconcile 有变化（attachment 增删/替换、host 变化、enable 翻转）就在解锁后回调 `PurgeUserspaceFlow`（shared_rewrite_dataplane.go:241-249、:165-181），接到的是 **sharedRewrite 自己的** `udpNat.Purge`（shared_runtime.go:19-27；shared_rewrite.go:33、:65）；`InterfaceUpdated` 只清 **inbound 的** `i.udpNat`（interface_events.go:57），不清 shared 的 | 无 shared 数据面 | B6 的 SharedDataPlaneOps 实现须带 hooks：PrepareBackend、PurgeUserspaceFlow（=shared udpNat）、Ready、WarnFlowPurge（janitorWarnings，文本 "purge shared packet-rewrite state for "+name+": "+err）；回调在释放数据面锁后派发；K8 的 purge_udp_nat **不要**连带清 shared 的 udpNat |
| K4 | B6 | e04d310 interface_reconcile.go:154-155 shared reconcile 成功后只设 Settled + 比较 attachments 打 Debug，**没有**任何「同步 prepared policy 版本」调用（`grep -rni 'syncPrepared\|preparedSharedRewritePolicy' /tmp/up/sing-box /tmp/up/sing-ebpf` 为空，确认） | `InterfaceEnv::sync_prepared_shared_rewrite_policy_version`（tc/src/interfaces.rs:425-426，默认空）在 :694 被调用，来自 fafbd5d（b.8） | **B6 不要给它实现行为**（否则多出上游没有的步骤）；建议删此钩子或在注释写明「e04d310 无对应，保持空」（决定待 b1b-b，倾向删除，推断） |
| K5 | B6 | shared reconcile 失败计数 `counters.sharedReconcileFailures.Add(1)`（interface_reconcile.go:147） | `shared_reconcile_failed` 默认空（tc/src/interfaces.rs:427-428，调用 :689） | 接到 ext 计数器并进诊断（counters.go 对应字段） |
| K6 | B1c | `updateCgroupHostAddresses`：无 cgroup backend → nil，否则 `backend.UpdateHostAddresses`（interface_topology.go:70-76；sing-ebpf cgroup_policy_runtime.go:110-140：超 maxHostAddressPolicyEntries 报 "eBPF cgroup host address policy exceeds map capacity"，requireUsable，replaceDualStackCIDRPolicy）；调用点为 attachments 未变分支（interface_reconcile.go:183-186）与 TC reconcile 成功后（:204-207），失败 → hostPolicy 告警 + general=Recoverable | `InterfaceEnv::update_cgroup_host_addresses` 默认 Ok（tc/src/interfaces.rs:420-422），调用点 :733、:754 已对齐 | ext SystemEnv 实现它（经 Interfaces 新增的 cgroup backend 槽，同锁）；健康检查**不含** cgroup（interface_reconcile.go:18-59 只查 TC 与 shared，确认），纯 cgroup 只靠事件+重试 |
| K7 | B1c | `InterfaceUpdated` 中 `backend.ResetNetworkState()`（interface_events.go:61-67）：推进 cgroup 网络代际并 `updateCgroupControl`，失败回滚代际、`E.Cause(err,"advance cgroup eBPF network generation")`（sing-ebpf cgroup_network_state.go:22-38）；**刻意不清** redirect token / connected peer / sk_storage（同文件 :9-21 注释）。成功后 `requestCgroupRecoveryExpirySweep`：scheduler 未起时置 pending（cgroup_recovery.go:72-82），起 scheduler 时消费（:39-43），stop 时清（:53） | `NetworkResetHooks::reset_cgroup_network_state` 默认 None、`request_cgroup_recovery_expiry_sweep` 默认空（tc/src/interfaces.rs:533-543）；ext 用 `NoResets`（ext interfaces.rs:176-179、:393） | ext 实现 NetworkResetHooks 替换 NoResets：cgroup backend 存在 → Some(ResetNetworkState)；expiry sweep 带 pending 标志语义；单测：scheduler 未起时请求 → 起时立即补一次 expiry sweep；stop 清 pending |
| K8 | B1d | 同处 `i.udpNat.Purge()`（nil 安全，udp_nat.go:457-463）→ `udpReplySockets.reset()`（udp_reply_socket_pool.go:135-138 → sing-ebpf deadline_pool.go:404-409：池已关返回 nil，否则关闭全部值、errors.Join），失败告警 "reset TC eBPF UDP reply sockets after network change: "（interface_events.go:58-60） | interface_updated 顺序（purge → reply reset → cgroup reset → TC 代际，tc/src/interfaces.rs:567-586）已与 :57-70 一致；钩子均为空 | B1d 的 UDP NAT 与回包 socket 池落地后接到 NetworkResetHooks；单测覆盖 reset 失败只告警、不影响后续 cgroup/TC 代际 |
| K9 | B1c/B1d（§E4 跟进） | `InterfaceUpdated` 是 inbound 方法，整个生命周期都会被 NetworkManager 调用；startInbound 持 `lifecycleAccess`（lifecycle_start.go:70-71），期间到来的切换在 :46 阻塞，start 结束后照常执行（推进代际、purge、cgroup reset） | 订阅只在 TcInterfaceMonitor::start（最后一个 start 阶段）注册、stop 时撤（ext interfaces.rs:368-399、:417）——start 过程中到来的切换**整个丢失**，TC 用旧代际启动（推断，读码） | 建议：listener 级订阅（initialize 或 start 起点注册，close 撤），start 进行中到来的切换记 pending，在 start 结束后（释放 owned 锁时）补跑一次 interface_updated；monitor 未起（无任何 backend）时仍推进代际并 purge（与上游一致）。需单测：start 中触发切换 → start 后代际=2 |
| K10 | B6/B1c | 监视器启动条件 `backend != nil \|\| cgroupBackendInstance() != nil \|\| sharedRewriteInstance() != nil`（lifecycle_start.go:145） | runtime-core start.rs:338 `rt.tc_backend \|\| rt.cgroup_backend \|\| rt.shared_rewrite` 已对齐 | B1c/B6 阶段成功时**必须**置 `runtime.cgroup_backend` / `runtime.shared_rewrite`，否则纯 cgroup / 纯 shared 不起监视器（executor 目前只置 tc 两位，executor.rs:614-617） |
| K11 | — | 默认接口回调忽略 TC delivery 接口并只唤醒（interface_events.go:255-264）；host 地址 Unmap/去 0/去回环/排序/去重（interface_topology.go:82-101） | is_tc_delivery_interface 已用（tc/src/interfaces.rs:366、:382）；collect_host_addresses（:122-134）一致（IpAddr 排序 V4<V6 与 netip.Compare 同序，确认） | 无需改 |
| K12 | — | E1：自有监视器路径下上游 `setDefaultInterfaceName("")`（interface_events.go:52-56） | 已按「决定+参考+理由」读自有监视器当前值（ext interfaces.rs:375-383） | 保持；K9 若改成 listener 级订阅，此决定一并搬过去 |

**给 b1b 的落地顺序建议（推断）**：B6 先做 K2、K3、K4、K5、K10（shared 部分）→ B1c 做 K6、K7、K10（cgroup 部分）→ K1 可在 B6 或 B1c 第一个落地时一起做（TC 阶段同时改用快照）→ B1d 做 K8；K9 跨 B1c/B1d，建议 B1d 接 udp NAT purge 时一起做。每条按规则一单测并注上游 文件:行号。

**结论：§147.4 的「克隆」担忧关闭（每次现读、Arc 不替换）；接口变化相关的未实现行为 K1–K10 列为 B6/B1c/B1d 待办，其中 K4 是「现有空钩子没有上游对应、不应实现」的反向项。**

## §154 第十八轮：逐项审——B6 第 1–3 步 wip/feat/r18-b6-shared-abi @9c3a4fe、diag TC status wip/feat/r18-diag-tc-status @6edea93（review-r18 第 2 段，约 22:35 CST）

通用（确认）：两分支作者均 fk-box bot、无 Co-authored-by；零 Go（`git ls-tree -r` 检查空）；新增行无本机路径；`git merge-tree --write-tree d02153c <头>` 均无冲突（可直接叠到批 32b 之上）。

### 1. B6 b9f0b1c（SN1–SN16，tc/src/shared_network.rs）→ **通过（确认）**
- 对照 sing-ebpf 57b271b internal/core/shared_network_abi.go 与 shared_network_policy.go 逐项：grace 1s（abi:16）；UDP 超时 < 最小值报错、整秒向上取整、> u32::MAX 报错（abi:54-66）；策略/bypass-flow 标志组与 `bypassFlowCacheRequired`（abi:177-196）；listener key 编码、unmap、族不一致文本（abi:198-217 + cgroup_abi.go:307-322 `encodeAddress` 先 Unmap）；`sharedNetworkAddress` 按族解码与错误文本（abi:224-233）；MAC 拷贝（abi:235-237）；两种 handle 构造与 `listenerKey` 往返、`InterfaceIndex` nil→0（abi:118-134、239-268）；sweep failure 四个短语（abi:150-153）；compileHostPrefixes 去映射/去重/按族排序（policy.go:8-35）。均一致。
- 非阻塞（确认）：注释里的上游行号普遍偏 1–2 行（如 UDP 超时写 :52-64，实为 :54-66；listener key 写 :199-218，实为 :198-217；flags 写 :157-176，实为 :156-175），建议顺手校正。SN16 分歧说明措辞自相矛盾（先说 Go 保留 zone 又说 PrefixFrom 去掉），结论（无影响）正确，可改为「PrefixFrom 去 zone，IpAddr 无 zone，结果相同」。

### 2. B6 45a6dc6（SP1–SP10，tc/src/shared_network_policy.rs）→ **通过（确认）**
- `policy_flags` 与 shared_network_policy_runtime.go:255-276 `updatePolicyFlagsLocked` 逐行一致（先取 BYPASS_FLOW_CACHE、清策略组、vector→sharedFlags∧组、需要时补 cache 位、或回）。守卫顺序：source CIDR 先 LPM 门（:18-23，计四表之和）；MAC 容量先于 nil 检查（:55-57）；bypass CIDR 先 LPM 门后容量（:95-100）；host 地址 compile 后容量（:184-187）；populate 两个 Cause 文本（:65、:71）；MAC 批写 key 补零 value=1、空表不写（:78-90）。上限 65536/4096/4096/1024 与 policy.go:18-19、policy_runtime.go:18-19 一致。
- 备注（推断）：`MAX_SOURCE_CIDR_POLICY_ENTRIES` 本步未用（上游 initializeSourceCIDRPolicy 也不查它），留待后续步骤确认用途。

### 3. B6 9c3a4fe（SF1–SF11，tc/src/shared_flow_release.rs）→ **有条件：须修 1 处（确认）**
- 与 shared_network_flow_release.go 对照：retain/releaseReference/deferRelease/ReleaseFlow/forget（含 >1024 收缩）/superseded/nextRelease/noteUsage 滞回/NextFlowReleaseDelay/FlushReleasedFlows 的 EINVAL、按序弹出、先 forget 后 delete、遇未到期即停、错误 E.Errors 合并后继续——逐项一致（:134-314）。monotonicNS（:40-42 `max(time.Until(now),0)`）一致。
- **须修 SF-1（确认）**：`flush_released` 的 `delete` 回调签名是 `Result<bool, TcError>`，无法表达上游「已删除且同时出错」：`deleteReleasedFlowLocked`→`deleteFlowGenerationLocked` 在原始键删成功后 `return removed, b.deleteTokenGenerationLocked(flow)`（shared_network_flow.go:296），即 removed=true 与 token 删除错误可同时返回；上游 `FlushReleasedFlows` 对此既 `removed++` 又合并错误（flow_release.go:288-293）。端口在这种情况下少计一次 removed。修法：回调改为返回 `(bool, Option<TcError>)`（或等价结构），两者分别处理；加一单测「removed=true + 错误 → removed 计 1 且错误被合并」，注 shared_network_flow.go:296 / flow_release.go:288-293。
- 非阻塞（推断）：SF11 用 VecDeque，仅在**完全清空**时收缩；上游 chunk 链在持续不清空的队列上也会逐块释放已消费内存。分歧说明里写了「drained 时收缩」，建议补一句「持续非空时保持峰值容量」。
- CI：run 52975875304（wip/ci/r18-b6-shared @45a6dc6，未含 9c3a4fe）读时 concordd/panel/ext/privileged-tc 成功，core、core-ebpf 运行中（确认）。9c3a4fe 尚无 run（推断：需 b1b-b 另行 dispatch）。

### 4. diag TC status：6bfbac7（T1–T9，tc/src/tc_diagnostics.rs 等）+ 6edea93（S14）→ **代码通过（确认）**
- `tc_diagnostics` 对 sing-ebpf runtime/api.go:146-230 `TCDiagnostics` 逐支一致：nil→零值；namespace Path（tc_namespace.go:50-59，关闭后空）；delivery 名与 index（无 attrs→0）；routing 四字段；attachment mode（跳空、一致取之、不同为 mixed）；backend SelectionSnapshot（关闭→空）；delivery 存在时 UDP mode/fallback 覆盖、delivery_link/delivery_hook、shared_redirect 循环「仅 Ethernet 时 break，非 Ethernet 先写 ordinary」、udp_delivery 的 verify(mode,"attach")+fallback 再被 link 的 selection 覆盖；最后删 udp_sk_lookup；计数与 priority。
- S14 `tc_status` 对 sing-box diagnostics_snapshot.go:127-150 一致（backend_mode 固定 socket_assign，health_status 三分支顺序 requires_rebuild → attachment_count==0 → attached）。未接部分（`tc.` 前缀 selections :127、health/reconcile 时间与 degraded/recovering 调整、代际、sweep 计数，以及 selection.go:71-127 的派生条目）已在模块头登记，可接受；注意因派生条目未移植，`udp_delivery` 在无 link selection 时以默认 selection 起算（与上游会读到加载程序的 udp_sk_lookup 不同），已被登记覆盖（推断）。
- 锁（推断）：S14 在 `Interfaces` 锁内调用 `tc_diagnostics`，其内再取 namespace 与 backend 的锁；janitor/规则集取 backend 走 CurrentTcBackend 不经 Interfaces（§113），未见反向嵌套。
- 基点：b56521d 合的是作废的旧批 32（b0898d9）+ diag-runtime；与 d02153c 无冲突（确认），入批时由 integrate 叠到新批 32b 之上即可。CI：run 52975913449（wip/ci/r18-diag-tc-status）读时运行中（确认）。

**结论：b9f0b1c、45a6dc6、6bfbac7+6edea93 代码通过（入批以各自 run 全绿为准）；9c3a4fe 有条件——修 SF-1（delete 回调需同时返回 removed 与错误）后通过。**

## §155 第十八轮：小审 d132aad（批 31c 语义冲突修复）+ CI 续读（review-r18 第 2 段，约 22:40 CST）

1. **批 31b/32b 预跑失败原因（确认）**：run 52975537248（6ade611）core-ebpf 作业 `error[E0063]: missing fields bpf_permission_explained and errnos in initializer of error::TcError`（tc/src/error.rs:117，de1cf59 的 `TcError::rollback` 写于 TcError 新增两字段之前，合并无文本冲突但语义冲突）；52975541756（d02153c）同因 core/ext/core-ebpf/privileged-tc 失败、build skipped。§152.3/.4「合并通过」只覆盖文本层面，此语义冲突我未发现（更正）。
2. **wip/integrate/batch31 @d132aad（6ade611 + 1 提交）→ 通过（确认）**：只补两字段为空/false。语义正确：rollback 错误自身不带 errno，`is_errno`（error.rs:65-67）与 `is_bpf_permission_explained`（:70-72）都递归 parts，等价于上游 `policyRollbackError.Unwrap() []error` 让 `errors.Is` 遍历两成员（map.go:451-453）；`cause`（:130-136）以 `all_errnos()` 收拢成员 errno，与 causeError 的单链 Unwrap 可达性一致。`wip/integrate/batch32-r18 @4000c05`（d02153c + d132aad）为普通合并。预跑：31c run 52976470756、32c run 52976519521（读时运行中/排队，确认）。推送以这两个全绿为准。
3. **CI 续读（确认，约 22:40 CST）**：52972584422（l11-ext-4）七作业全绿 → 可删 wip/ci/r17-l11-ext-4（-3 已于 §152 可删）。52973394370（ha7-1）六作业绿、build 运行中。52974864030（netproxy）core 运行中、build 未出。52974974305/52975060409（批 31/32 旧头）core 运行中（仅参考）。52975875304（B6 @45a6dc6）、52975913449（diag-tc-status）core/core-ebpf 运行中。

**结论：d132aad 通过；批 31c/32c 以 52976470756 + 52976519521 全绿为推送条件。**

## §156 第十八轮：审 Q6 iso-priv @a877dae（仅测试）与 B6 第 4 步 bbca0eb（F1–F13）（review-r18 第 2 段，约 22:50 CST）

### 1. wip/feat/r18-iso-priv @a877dae2b365bf9bd4479fc3ebf6699aee8152c5（基于 0d53a9e）→ **通过（确认）**
- 只加 tc/src/dataplane_prod_isolated_tests.rs（I1–I6，`#[ignore]` 特权）与 dataplane_prod_tests.rs 5 行（setup 改 pub(super)、挂 mod）。零 Go、作者合规。
- 覆盖 sing-ebpf runtime/tc_isolated_delivery.go 的 healthyIsolated（:382-422）/ repairIsolated（:424-445）/ repairIsolatedPair（:455-503）在 clsact 钩子上的四类漂移（host 端 return filter、私有端 deliver filter、host 端 down、veth 私有端 MAC 变更）与 peer 删除要求替换（:353-380、:425-428）。断言「修复后 changed=true、replace=false、再查 healthy」以及「健康时修复无变化」与上游返回语义一致。
- CI（确认）：run 52976101071 core-ebpf-privileged-tc 成功，日志可见 `isolated_paths::i1_i5_clsact_paths_on_veth ok`、`i1_i4_clsact_paths_on_netkit ok`、`i6_peer_gone_asks_for_a_replacement ok`（两处汇总 30 passed / 11 passed）；作业设 `KITE_TC_REQUIRE_FEATURES: 1`。netkit 用例只有在 runner 能读到 /boot/config-<release> 且含 CONFIG_NETKIT=y 时才会因建不出 netkit 对而失败，否则静默跳过——日志里 eprintln 被测试框架吞掉，**无法从日志确认 netkit 对真的建成**（推断：交接记 runner CONFIG_NETKIT=y）。建议（非阻塞）：跳过时改为打印到 stdout 并在作业里 grep，或在 KITE_TC_REQUIRE_FEATURES=1 下读不到 config 也判失败。core/core-ebpf 读时运行中。原生 netkit 钩子未覆盖已如实登记。可随批（仅测试）。

### 2. B6 bbca0eb（F1–F13，tc/src/shared_flow.rs）→ **有条件：SF-1 同源问题扩大到 F5/F6（确认）**
- 对照 sing-ebpf internal/core/shared_network_flow.go：LookupFlow（:17-57）、ReserveUDPReplyFlow（:59-183）逐支一致，包括：base 非 UDP 文本、端口 0/未指定地址、族变化（:67-81）；先查已有回复流（:89-91，`lookupUDPReplyFlowLocked` 带生成校验并 retain）；token 序列跳过无效 token 不计数（:117-122）、generation=now^seq、NOEXIST 插 token 表 EEXIST 换下一个（:139-141）、原始表插入失败先删 token 代际、EEXIST 时取胜出者且「cleanup 失败则释放胜出者引用后返回 cleanup 错误」（:159-174）、其它错误 `E.Errors(Cause(...), cleanup)`（:176）、成功 retain（:179）、32 次耗尽文本（:182）；`userspaceReplyToken`（redirect_address.go:18-43）。
- 决定「无法产出 token 的前缀直接报耗尽」：上游 :117-122 对无效 token `continue` 不计数，确会无限循环（确认读码）；参考 NetProxy 的 redirect 前缀选择不会给出此类前缀、可观察行为不变——理由成立，同意。时钟改由调用方传 `now_ns`（丢掉 `read monotonic clock` 错误分支）已登记，可接受。
- **须修（扩大 §154 SF-1，确认）**：`delete_flow_generation`（shared_flow.rs:124-137）末行 `delete_token_generation(maps, flow).map(|()| removed)`，在原始表已删除（removed=true）而 token 表删除出错时丢掉 removed；上游 shared_network_flow.go:296 `return removed, b.deleteTokenGenerationLocked(flow)` 两者同时返回。`delete_released`（:140-）转发它，同样受影响。上游使用 removed 的调用点有两个：flush（shared_network_flow_release.go:312 → :288-293）与 :497（另一条带 removed 的删除路径），:462 只取错误。修法：F5/F6 改返回 `(bool, Option<KernelError>)`（或 `Result` 之外另带 removed），flush 回调同改（§154.3），并各加一单测「原始已删 + token 删除失败 → removed=true 且带错误」。
- CI：bbca0eb 推到 wip/ci/r18-b6-shared-2（推送 wip/* 不触发 release.yml，需 dispatch；读时未见 run，推断）。

**结论：a877dae 通过、可随批；bbca0eb 除 F5/F6/flush 的 removed+错误并存问题外通过——SF-1 一次修三处后 B6 第 3–4 步整体通过。**

## §157 第十八轮：审 B1d 第 1 步 wip/feat/r18-b1d @2cfa684（tcPacketWriter W1–W7）（review-r18 第 2 段，约 22:55 CST）

范围（确认）：基于作废旧批 32 b0898d9；只改 native/core-ebpf/udp-nat/src/{lib.rs,tc_packet_writer.rs,tc_packet_writer_tests.rs}（+469/−1）；零 Go；作者合规。

1. **一致（确认）**：对照 sing-box e04d310 protocol/ebpf/tc_connection.go:221-327——`WritePacket`：binding 失败→rejected 丢弃（:230-235）；池满→限流告警+rejected，其它池错误原样返回（:236-245、:316-323，告警文本一致）；发往 `key.Source`（:247）。`ensureReplyBinding` 三个错误文本与顺序、「无自定义工厂且 binding 无 tcReturn 才取 backend 并 retain」、无 backend 文本（:251-279）一致。`DatagramWriteResult` 的分类（EMSGSIZE=ErrPacketTooBig→too_large，ENOBUFS/ENOMEM→busy，其它致命；common/udpio/write_error.go:25-53，sing network/packet_errno_posix.go:7）一致。批：空批 os.ErrInvalid（:282-286）、按 destination 首见顺序分组（udp_batch_scratch.go）、每组 binding 失败/池满整组 rejected 后继续、其它池错误并入、rejected 最后合并（:287-312）一致。
2. **须修 W-1（确认，行为分歧）**：每组的发送上游是 `entry.writer.WritePacketBatch`——回复池给每个 socket 配的是无 GSO 的 OOB sendmmsg 写器（udp_reply_socket_pool.go:78-85 → udpio oob_batch_linux.go:430-484、:492-525）。其语义：①逐个 drop 只跳过当前包继续（drops.Add），**遇到非 drop 的 errno 立即停止该组、剩余包不发**，返回 `sendmmsg` 系统调用错误；②该组的 drop 汇总为**一个** `DatagramWriteDrops{Busy, TooLarge}` 再与致命错误 errors.Join（:480-483）；③EAGAIN 交 netpoll 等待而非丢弃。端口（tc_packet_writer.rs `write_batch` 内 `for data in group`）逐包 `send_to`，致命错误后**仍继续发送剩余包**，且每个 drop 各推一个 `WriteError::Drops`。修法：组内遇 `WriteError::Fatal` 即 break；组内 drop 累加成一个 WriteDrops 后与致命错误合并；单测「组内第 2 包致命 → 第 3 包未发、结果=drops(1 busy)+fatal」。③取决于工厂建的 socket 是否非阻塞——若非阻塞，WouldBlock 不能当致命错误，须等待可写（建议在工厂/ReplySend 注释里定下阻塞语义，推断）。
3. 非阻塞（推断）：单包路径的 `lease.value().socket()` 为 None 时报 "use of closed network connection"，上游无此分支（entry.conn 恒非 nil），属端口 lease 模型的防御，可接受但宜注明。

**结论：2cfa684 有条件——修 W-1（组内致命即停 + 组内 drop 汇总）后通过；入批需叠到批 32b/c 之上（基点为作废的 b0898d9）。**

## §158 第十八轮：小审 iso-priv 第 2 步 @77c19eb（I7–I11，仅测试）+ CI 续读（review-r18 第 2 段，约 23:00 CST）

1. **wip/feat/r18-iso-priv @77c19eb（a877dae + 1，仅 tc/src/dataplane_prod_isolated_tests.rs +210/−3）→ 代码通过（确认），待 CI**：原生 netkit 钩子用 `r0=1` sk_lookup 私有查找 + `r0=0` SchedCLS 替身。I7（netkit 选中 native 钩子且健康、修复无变化）、I8（host 端 down → 修复置 up 并配置 peer，无 filter 步骤）、I9/I10（delivery / return 钩子 link 关闭 → 要求替换）、I11（backend 网络代际越过私有查找代际 → 仍 healthy 但修复要求替换）与 sing-ebpf runtime/tc_isolated_delivery.go:424-445 `repairIsolated`（:434-436 代际不符→replace；:437-439 钩子不健康→replace）及 tc_delivery_hooks.go 一致；I11「health 不看代际」与 tc_health.go 分工一致（推断，未逐行核 tc_health.go）。CI：run 52976845694（wip/ci/r18-iso-priv-2）读时排队。§156.1 的 netkit 是否真建成的疑问对 I7–I11 同样适用（KITE_TC_REQUIRE_FEATURES=1 时建不出会 panic，前提是 runner 可读 /boot/config）。
2. **CI 续读（确认）**：52973394370（fix/r17-ha7-1@de1cf59）**七作业全绿**（build 收绿）→ §149 入批前提满足。52974864030（netproxy）六作业绿、build 运行中——API_SERVER=cgi 实跑与否待 build 结束再看。31c 52976470756：ext/privileged-tc/concordd/panel 绿，core、core-ebpf 运行中；32c 52976519521 运行中。52975875304（B6@45a6dc6）、52975913449（diag-tc-status）、52976101071（iso-priv@a877dae）均仅剩 core/core-ebpf。

## §159 第十八轮：审 B1d 第 2 步 @9a31d25（newTCUDPReplySocket R1–R4）、B6 第 5 步 @1346766（sweep W1–W11）；更正 §156.2（review-r18 第 2 段，约 23:05 CST）

### 1. wip/feat/r18-b1d @9a31d25（tc/src/udp_reply_socket.rs +191，tc_listeners.rs 1 行改 pub(crate)）→ **通过（确认）**
- 对照 sing-box e04d310 tc_connection.go:381-447 `newTCUDPReplySocket` 与 sing common/control：选项顺序 = Go 的默认 SO_BROADCAST（net 包对 SOCK_DGRAM 默认设置，错误为 `setsockopt`）→ `UDPSocketBuffer`（socket_buffer.go:9-19，FORCE 失败回退普通、错误忽略）→ 分片控制（frag_linux.go:13-58：udp4 关分片 PMTUDISC_DO 时 EOPNOTSUPP 忽略、其余三种失败报 `SETSOCKOPT …` 文本）→ SO_REUSEADDR、IP_TRANSPARENT / IPV6_TRANSPARENT + IPV6_V6ONLY（:397-409）；命名空间关闭文本（:413-416）；错误形如 `bind TC eBPF UDP reply socket to <src>: listen udp4 <src>: <cause>`（:420-423 + net.OpError 格式）一致。
- 非阻塞（推断）：①Go 对 udp6 在默认选项阶段已设 IPV6_V6ONLY=1，端口在 Control 阶段才设同值，仅失败时的错误文本位置不同；②Go socket 走 netpoll（对调用方表现为阻塞写），端口建的是阻塞 socket——语义等价，但 ext 若在 tokio worker 上直接 `send_to`，需确认不会长时间阻塞运行时线程（与 §157 W-1③ 一并在 B1d 接线时定）。自注册 self-bypass（:430-445）留给调用方工厂，模块头已写明。

### 2. B6 1346766（tc/src/shared_flow_sweep.rs +249）→ **有条件：须修 W-2（确认）**
- 对照 sing-ebpf internal/core/shared_network_flow.go:327-470、472-499、544-566：EINVAL 条件、`now ≤ maxIdle` 的空结果、候选条件 `last_seen≠0 && ≤ now−maxIdle`、scan 失败 `scan`、引用中候选 retained、ENOENT/已变化跳过、`delete` 失败标记、restarted 清累计、complete 时 entries−累计（下限 0）并清零；purge 的 EINVAL、换接口重置 scratch、首个删除错误即返回已删数；per-CPU 求和 wrapping——均一致。
- **须修 W-2（确认）**：sweep 的错误合并用了模块内自写 `join`（shared_flow_sweep.rs 约 :76-83）：两两拼成 `(a | b)`，第三个错误时变成 `((a | b) | c)`，且只与上一次比较去重。上游 `E.Errors(sweepErr, removeErr)`（shared_network_flow.go:396）会先 ExpandAll 展开已有 multiError 再整体按文本去重（sing common/exceptions/multi.go:23-49），≥3 个删除错误时文本为 `(a | b | c)`。修法：改用 crate::error 已有的 E.Errors 语义实现（tc/src/error.rs `join`，或给 KernelError 加同等的展开+去重），并加「三个不同 + 一个重复删除错误」的单测。shared_flow.rs 里同名的两元 `join` 只在 reserve 中用一次（两个错误），无此问题。

### 3. 更正 §156.2（确认）
§156.2 说 SF-1 也影响 shared_network_flow.go:497 那条路径：该处 removed 由 `removeOrphanedFlowCandidate` 返回，但其调用方 SweepOrphanedFlows（:389-398）在 removeErr≠nil 时直接 continue、不计 removed，PurgeInterfaceFlows（:462）也只取错误——所以「removed=true + 错误」只在 flush（flow_release.go:312 → :288-293）可观察。修法不变（delete_flow_generation / delete_released / flush 回调返回 removed 与错误两者），但影响面只有 flush 的 removed 计数；1346766 的 Candidate 处理（失败即不计）与上游一致。

**结论：9a31d25 通过；1346766 修 W-2（错误合并展开+去重）后通过；SF-1 影响面更正为仅 flush。**

## §160 第十八轮：复审 W-1 修复 @13a32bf；审 B1d 第 3 步 @df8e630（ext 启动 TC UDP 读循环 + UDP NAT，D1–D6）；CI 续读（review-r18 第 3 段，约 23:15 CST）

### 1. W-1 修复 13a32bf（确认读码）
对照 sing-box e04d310 protocol/ebpf/tc_connection.go:282-321 与 udp_nat.go:715-735 `collectUDPWriteDrops`：上游逐组 `entry.writer.WritePacketBatch` 的结果（每组一个 `DatagramWriteDrops` 与致命错误）按组序 Join，`udpReplyRejected` 最后 Join；唯一消费者 collectUDPWriteDrops 把 Busy/TooLarge/rejected 累加、只返回致命错误的 Join。13a32bf：组内首个致命发送 break（与 sendmmsg writer 遇致命 errno 即返回一致），所有组的 busy/too_large/rejected 合成一个 WriteDrops 放在致命错误之后。经 collect 后计数与致命错误序列与上游相同；仅「未经 collect 的整体错误文本」分组方式不同，上游无处打印该整体文本（推断：只在 udp_nat 经 collect 使用），不要求改。新单测 w7_fatal_send_stops_group_and_drops_are_one_count 覆盖 break 与跨组单计数。**W-1 关闭，2cfa684+13a32bf 通过。**

### 2. B1d D1–D6 df8e630（确认读码）
- D1/D2：TcAssign/TcUdpBackend 映射与 tc_assignment.go 一致；Stale 保持可识别。
- D3：键接口索引 0 对应 tc_connection.go:113-115 `assignmentKeyInterfaceIndex := 0`；无后端文本 "TC eBPF backend is closed" 与 :135-136 一致。
- D4：prepare 与 :171-192 `prepareTCPacketConnection` 同序（claimNATState → tcPacketWriter → close 时 deleteWithCleanup、释放 tcReturns、deleteTCAssignments）；cgroup 分支不在 TC 路径，正确省略。deleteTCAssignments（:194-219）作用域/后端关闭判断一致。
- D5：每个 NAT 会话一个 conn id（对应 log.ContextWithNewID），回包经会话 writer，core 结束 → handle_close。
- D6：每个已启动 UDP 监听器起读循环，`tc_listener_new_packet` 走 requestMaintenance=true、takeOwnership=false（tc_listener.go:28-32 → newTCPacket → newTCPacket0(…, true)），NAT 复制载荷。
- 非阻塞备注 W-3（建议顺手改）：tc_udp.rs delete_tc_assignments 只把 `AssignmentError::Closed` 视为安静；上游 `errors.Is(err, unix.EBADF)` 也覆盖内核返回 EBADF（Rust 为 `Kernel(Errno(EBADF))`，例如 map fd 已关）。改为 `e.errno() == Some(Errno(libc::EBADF))` 即可，加一条单测。
- 已登记缺口同意：newTCUDPReplySocket 自旁路注册（:425-445）未接；OOB 批读（tc_listener.go:34-80 NewOOBPacketBatch → NewPacketBufferBatch）未移植，takeOwnership=true 分支无生产调用者；FlowMeta 无进程/源 MAC。
- 决定（推断，同意）：NAT 服务在循环启动时建、由循环持有；上游 newIdleUDPNATService 在 inbound.go:420 建、Start 时启动，且 TC 与主监听器共用一个 udpNat——本构建主监听器 UDP 不走此服务，单独一个无可观察差异。需 B1c/重启路径复核：若 start 在网络切换后再次调用，旧循环与旧 NAT 是否随监听器关闭而结束（推断：读循环在 receiver 关闭时退出，Arc 随之释放）。
- 单测只覆盖 D1–D3；D4–D6 依赖 core 引擎与真实套接字，靠 ext/privileged CI。df8e630/13a32bf 尚无 CI run（读时）。

**结论：W-1 关闭（13a32bf 通过）；df8e630 代码通过（W-3 非阻塞）。入批前需一次覆盖 ext 的 CI 全绿。**

### 3. CI 续读（读时 23:1x CST，确认）
- netproxy 52974864030：六作业绿，build 在「Integration tests」步运行中，API_SERVER=cgi 是否实跑尚无日志可读。
- 批 31c 52976470756、32c 52976519521：panel/concordd/privileged-tc/ext 绿，core、core-ebpf 运行中。
- diag-tc-status 52975913449：仅 core 运行中，其余五作业绿。
- iso-priv 52976845694（77c19eb，I7–I11）：concordd/panel 绿，privileged-tc 在「Privileged core-ebpf-tc tests」步运行中。
- B6@45a6dc6 52975875304：六作业绿，仅 build 运行中；iso-priv@a877dae 52976101071：core、core-ebpf 运行中（privileged-tc 已绿，§156）。

## §161 第十八轮：审 B5 第 1 步 @49c87f3（redirect 前缀路由纯逻辑 RR1–RR9）；CI 补记（review-r18 第 3 段，约 23:20 CST）

### 1. B5 49c87f3（确认读码，对照 sing-ebpf 57b271b internal/core/redirect_route.go、redirect_route_interface.go、redirect_route_reclaim.go 与 sing-box e04d310 protocol/ebpf/redirect_route.go:38-53）
- RR1 协议 83/84、优先级 0x53000000+ifindex、loopback 为 0：一致。
- RR2 setupLocalRoutes 前缀顺序（IPv4 有效 → cgroupIPv6 或 sharedRewriteIPv6 时 IPv6）：一致；上游在 IPv6 开关为真时无条件追加 redirectIPv6Prefix，Rust 用 Option 追加——ipv6.go:5-15 两个开关都要求前缀有效，无差异。
- RR3 candidateFamily、RR4 addLocalRoute 的路由字段（:265-279，lo/host scope/local 表/local 类型/协议 84，掩码后目的）与错误文本 `invalid eBPF redirect prefix: <p>`：一致。冲突检查/存在检查/RouteAdd EEXIST 重查不在本步（随 rtnetlink 路由集移植）。
- RR5 prefixFromIPNet（:334-348）：v4-mapped 地址配 128 位掩码 Unmap 后位宽不符 → 无效，Rust 对 mapped V6 返回 None，等价；结果 Masked 一致。
- RR6 routePrefixContains（:322-332）、RR7 isRedirectRoute（reclaim.go:70-97，IPv4 才查 scope，84 要 lo+无 Src+IPv4 时优先级 0，83 要 Src+接口优先级）：一致。
- RR8 用户槽名 `@sing-ebpf-redirect-route/<masked>` 经 InstanceSlotName、互斥名 `redirect-routes`：一致。
- RR9 reclaim 仅在 16 槽全为死槽时删路由（:61-66）、other users = 16−free−1（:125-132）：一致。非阻塞备注：reclaimRedirectPrefix 删除失败即 break 并 `E.Errors(err, CloseInstanceSlots(users))` 合并——rtnetlink 一侧移植时须照此（并留意 §159 W-2 的 E.Errors 展开/去重语义）。
- 本步只新增纯逻辑与测试，lib.rs 一行，未接线。**结论：49c87f3 通过。** CI：wip/ci/r18-b5-route run 52977446184 排队中（52977422242 已被取代取消）。

### 2. CI 补记（确认）
- 旧批 31 预跑 52974974305 @1178fa7 全绿（已被 31c 取代，可删 wip/ci/r18-integrate-batch31）；31b/32b 52975537248/52975541756 失败已知（§155），可删对应 wip/ci。
- 新排队：B1d 52977524789 @df8e630（不含 W-1 修复 13a32bf，13a32bf 仍需一次 CI）；B6 52977463670 @1346766；B6 bbca0eb 52976739238 运行中。
- SF-1（9c3a4fe/bbca0eb/flush）与 W-2（1346766）修复读时尚未推送，b6 分支头仍 1346766。

## §162 第十八轮：复审 SF-1/W-2 修复 @3c4fc54、K4 @5b332ca、B1d K8 @6642f24；netproxy run 52974864030 build 实读（review-r18 第 3 段，约 23:30 CST）

### 1. SF-1 + W-2 修复 3c4fc54（确认读码）
- SF-1：delete_flow_generation / delete_released 改返回 `(bool, Option<KernelError>)`，token 删除错误与 removed 同时返回（sing-ebpf 57b271b shared_network_flow.go:296 `return removed, b.deleteTokenGenerationLocked(flow)`）；flush 回调同形，removed 与错误各自计入（shared_network_flow_release.go:288-293，:292 removed++）。sweep 候选在有错误时不计（:389-398）、PurgeInterfaceFlows 只取错误（:462），与 §159.3 更正一致。新单测 f5_f6_removed_and_error_together、sf9_removed_with_error_is_counted、w7_removed_with_error_is_not_counted 覆盖三处。
- W-2：`Errors` 累加器按文本全局去重、平铺，1 个返回原错误、≥2 个 `(a | b | c)`，与 sing 12cf03d common/exceptions/multi.go:23-35 `Errors`（FilterNotNil → ExpandAll → UniqBy(Error) → 0/1/multi）一致；成员均为单 errno 错误，无嵌套 MultiError 需展开。单测 w7_errors_join_flat_and_unique 覆盖三异一重。
- **SF-1、W-2 关闭；B6 9c3a4fe/bbca0eb/1346766 + 3c4fc54 通过。**

### 2. K4 5b332ca（确认）
interfaces.rs 删除 sync_prepared_shared_rewrite_policy_version 钩子（树内已无引用），与 §153 K4「e04d310 interface_reconcile.go:154-155 无对应，勿实现」一致。**通过。**

### 3. B1d K8 6642f24（确认读码）
网络切换时 udp_resets 替换原 NoResets：purge_udp_nat → reset_udp_reply_sockets，顺序与 sing-box e04d310 interface_events.go:57-60 一致（Purge 再 reset，reset 错误只告警）；cgroup ResetNetworkState 仍为 B1c 无操作（K7 待办）。NAT 弱引用持有、共享改写 NAT 不在此清（K3）合理。reset 恒 Ok 的决定（推断）可接受：上游错误来自 UDPConn.Close 的 Join，Rust drop 不报错。单测 k8_network_reset_hooks 覆盖未注册/注册/NAT 已释放。**通过。** 6642f24 CI：wip/ci/r18-b1d-2（读时未查 run id）。

### 4. netproxy run 52974864030 build 实读（确认，重要）
七作业 conclusion 全为 success，但 build 的「Integration tests」步中 `API_SERVER=cgi BENCH=1 cargo +stable test --release --test api -- --nocapture | grep -E '^bench|passed'` **实际执行且失败**：`api (cgi): passed 68, failed 14`，`test result: FAILED`。管道末端 grep 匹配成功、步骤未设 pipefail，失败被吞，作业显示绿。
- 对照：integrate/ebpf@0d53a9e 的 PR run 52972959569 与旧批 31 预跑 52974974305 的 build 日志**同样** `api (cgi): passed 68, failed 14`，14 条失败项文本集合与 netproxy 逐项相同（摘要 md5 相同）。即 cgi 失败是基线既有，**不是 netproxy b52d989 引入**；netproxy 的 daemon 路径 135 过、panel_e2e/settings 等全过（基线 daemon 131，多出的为 netproxy 新增用例）。
- 14 项涉及：status 体缺/多 `dataplaneActive` 字段（多个 status 检查）、settings editable 体、check-settings 返回非 JSON（Python Traceback）、ebpf 数据路径/共享接口校验返回「不能修改 EBPF_*」而非期望文案、退役键 BLOCK_IPV6 返回 200 且写入、module 升级 500——即 cgi 后端与 daemon 后端行为漂移。
- 结论：按「API_SERVER=cgi 实跑全绿」的要求，netproxy **未达标**，但阻塞原因是仓库级既有缺陷（cgi 后端漂移 + workflow 管道吞失败），不应算作 netproxy 第 3 轮自身失败（推断）。建议：①新开修复项：让 cgi 后端对齐 daemon（14 项），并给该步加 `set -o pipefail`（或 `bash -eo pipefail` shell）让失败可见——两者须同一提交/同批，否则加 pipefail 后所有分支 build 变红；②netproxy b52d989 可按「不劣于基线」进批 32 之后的批次，由主代理决定。

## §163 第十九轮：审 B1d self-bypass S1–S4 + W-3 @0ead841（6642f24..0ead841）；CI 52978871353、52977860131（review-r19，约 22:45 CST）

### 1. S1–S4：TC UDP 回复套接字注册 self-bypass（确认读码，对照 sing-box e04d310 protocol/ebpf/tc_connection.go:381-447）
- 接线：executor.rs:550 `self_bypass: self.self_bypass.map(|t| t.registry().clone())`，与同文件 :502/:516/:616 其他监听器取注册表方式一致，对应上游 :396 `dialer.EBPFSelfBypassRegistryFrom(i.networkManager)`（common/dialer/ebpf_self_bypass_linux.go:32-38，取不到即 nil）。tc_udp.rs `TcUdpDeps::reply_socket` 在 bind 之后、命名空间之外调用 `register_reply_socket`，与上游在 ListenNetworkNamespace 返回后注册（:426-446）同序。
- S1 无注册表 → 返回套接字、无 cleanup（:431-432、:447）：一致，单测 s1_no_registry_no_cleanup。
- S2 每个套接字都调 RegisterSocket（是否真需用户态登记由注册表自己判，测试注册表 needs_userspace_registration=false 仍被调用）；出错即关闭套接字并包成 `register TC eBPF UDP reply socket: <cause>`（:438-441）：一致（Rust 以 `?` 让 UdpSocket 在函数内 drop 即 close），单测 s2_register_error_closes_and_wraps 校验文本与调用一次；「已关闭」本身未断言（无法从外部观察，可接受）。上游 :433-437 SyscallConn 失败分支在 Rust 无对应（裸 fd 恒可取），不需移植。
- S3 registration 非活跃（cookie 0）→ 无 cleanup（:443）：一致，单测 s3_inactive_registration_no_cleanup。
- S4 活跃 → cleanup 闭包 UnregisterCookie(cookie) 一次、忽略错误（:443-444）：一致，单测 s4_active_registration_cleanup_unregisters（测试注册表的 unregister 返回 ENOENT，验证被忽略）。cleanup 类型 `Box<dyn FnOnce()+Send>` 与 udp-nat reply_socket_pool.rs:32 `Cleanup` 同型，由池在丢弃套接字时执行（§156 RS6 已审）。
- 非阻塞小修（行号）：udp_reply_socket.rs 表格行号偏 1 —— S1 写 `:446` 应为 `:447`（return），S3 写 `:442` 应为 `:443`，S4 写 `:442-444` 应为 `:443-444`；模块头 `:425-445` 应为 `:431-447`。不影响行为，可在下一次触碰该文件时顺手改，**不阻塞入批**。

### 2. W-3（§158）修复：删除 assignment 时任何 EBADF 都静默（确认读码）
- tc_udp.rs `is_ebadf` 以 `AssignmentError::errno()==EBADF` 判定，`Closed`（后端已关）与内核 EBADF 同样静默，其他错误经 cleanup_warning 告警，对应 tc_connection.go:205-217（`backend.IsClosed()` 早退 + `!errors.Is(err, unix.EBADF)`）。单测 d4_delete_assignment_ebadf_is_quiet 注 tc_connection.go:215，覆盖 Closed / Kernel(EBADF) 静默、EPERM / NotFound(ENOENT) / ClaimUnavailable 告警。**W-3 关闭。**

### 3. CI（确认）
- run 52978871353（wip/ci/r18-b1d-3 @0ead841，dispatch）七作业全 success；core-ebpf 中 s1–s4 四项 ok；core-ebpf-ext `test result: ok. 24 passed; 0 failed; 0 ignored`（含 d4_delete_assignment_ebadf_is_quiet、k8_network_reset_hooks、d1–d3）；privileged-tc 28+8 passed 0 ignored；build：daemon 131/0，cgi 68/14，失败集合与基线同（12 个检查名去重后与 B5/B6/diag 三个 run 完全相同）。
- run 52977860131（wip/ci/r18-b1d-2 @6642f24）七作业全 success；ext 23 passed 0 failed（比 0ead841 少 d4 一项，符合）；privileged-tc 28+8；build daemon 131/0、cgi 68/14 同基线。

### 4. 结论
**B1d 6642f24..0ead841 通过**（S1–S4、W-3 均有单测且注上游文件:行号，行号小偏差为非阻塞备注）。入批 34 条件（推断）：分支基于旧批 32 b0898d9，须由 integrate 合到 4000c05（含 l11-ext 8ebcf30）后本机预编译 + wip/ci 预跑全绿；B1d 已知未完成项（NAT 统计进 GET /ebpf、U7 takeOwnership OOB 批读）不阻塞，已登记。

## §164 第十九轮：审 B5 第 2 步 @f9ccda7（49c87f3..f9ccda7，LocalRouteSet RS1–RS11）；CI 52978675992（review-r19，约 22:50 CST）

对照 sing-ebpf 57b271b internal/core/redirect_route.go、redirect_route_conflict.go、redirect_route_reclaim.go 逐条读码（确认）：
- RS1 checkRedirectRouteConflict 地址段（conflict.go:16-33）：lo 地址只对 IPv4 跳过、最后一个重叠地址（Masked）被命名：一致。RS2 路由段（:34-65）：IPv4 跳过 lo 路由、无目的或短于 /8（v4）/ /7（v6）跳过、恰为本前缀的 local 路由（lo 上或协议 83）跳过、首个重叠即停并命名：一致（Rust `destination == *prefix` 与 Go 比较未掩码的 prefix 同义）。RS3 两处包装文本（:27-28、:58-60）：一致。
- RS4 localRouteExists（:70-83）：local 表、非协议 83、RTN_LOCAL、目的位宽 ≤ 前缀且包含前缀地址，任一即真；错误包 `list local routes`：一致。
- RS5 SelectRedirectPrefix（redirect_route.go:48-82）：族不符立即失败、排除段重叠 / 路由冲突 E.Errors 累加后试下一个、无候选 `no redirect prefix candidates`、lo 查找失败 `find loopback interface`：一致。
- RS6 addLocalRoute（:265-299）：非法前缀 → 冲突检查 → 已存在则返回不拥有 → RouteAdd，EEXIST 且重查为真则不拥有，否则 `add local route for <p>: …`：一致（顺序上 Go 先建 route 再查冲突，Rust loopback_route 先报非法前缀，结果相同）。
- RS7 NewLocalRouteSet（:90-117）：先 lo、再互斥（错误原样返回）、每前缀先占用户槽（失败包 `lock eBPF redirect prefix <p>`）再加路由，失败时在持锁状态下 closeAfterFailedStart（:199-203）并 E.Errors 合并：一致（Rust `_mutex` 守卫活到返回）。
- RS8 Close / closeSharedLocked / forgetPrefixLocked（:135-151、:155-195、:206-216）：无用户槽直接 closeOwned；否则取互斥（失败包 `lock eBPF redirect routes`）；listRedirectRoutes 失败直接返回；逐前缀 redirectPrefixHasOtherUsers，出错包 `check users of eBPF redirect prefix <p>` 并跳过；非共享删除该前缀全部 redirect 路由（不论谁装的），全部成功或共享则 forget；有错误即返回，否则 closeOwned：一致。
- RS9 deleteLocalRoute / closeOwnedLocked / releaseUsersLocked（:119-125、:220-244、:246-253）：ENOENT/ESRCH 视为已删；逆序删除、失败者保留原顺序；有错误或仍有路由不释放槽；释放时 users 置空：一致。interfaceRoutes 部分（:207-211、:222-228、:247）因 ReconcileInterfaceRoutes 未移植而缺省，模块头已声明（推断：接入 B5 后续步时须补）。
- RS10 listRedirectRoutes（reclaim.go:99-120）：按族、先 84 后 83、local 表、只收 isRedirectRoute 认可者、按前缀分组：一致。Go 以 map 分组、Rust 以首见顺序 Vec，删除只按前缀查找，顺序差异无行为影响。Go `prefix, _ :=` 不检查有效性而 Rust 跳过无目的路由——isRedirectRoute 已要求有效目的（RR7），等价。
- RS11 IsClosed（:256-263）、已关闭再 Close 不取锁（:141-144）：一致。
- 单测：rs1–rs11 各一，注上游文件:行号；Fake 覆盖共享前缀保留路由（RS8）、删除失败重试并保留槽（RS9）、槽失败撤销前一前缀（RS7）、锁失败原样/包装两种文本。

非阻塞小修（行号，确认）：redirect_route_set.rs 模块头与 RS6–RS11 行号多处偏 2 行（以 57b271b 实际为准）：NewLocalRouteSet 90-117、deleteLocalRoute 119-125、Close 135-151、closeSharedLocked 155-195、closeAfterFailedStart 199-203、forgetPrefixLocked 206-216、closeOwnedLocked 220-244、releaseUsersLocked 246-253、IsClosed 256-263、addLocalRoute 265-299（模块头写 263-299）；RS11 的 141-143 应为 141-144。49c87f3 的 RR4 已正确写 :265-279。建议 B2（RouteSetOps 系统实现）首个提交顺带改正，不单独返工。

系统实现提示（推断，给 B2）：上游 dumpAddresses/dumpRoutes 带 reset 回调（conflict.go:18、:73），即 NLM_F_DUMP_INTR 重试时清空已收集结果；RouteSetOps::addresses/routes 的系统实现须保证返回一次完整、一致的 dump（中断则整体重来），否则 RS1「最后一个命名」和 RS4 结果可能混入半截 dump。

CI（确认）：run 52978675992（wip/ci/r18-b5-route-2 @f9ccda7）七作业全 success；core-ebpf 中 rr1–rr9、rs1–rs11 全 ok；privileged-tc 27+8 passed 0 ignored；ext 13 passed；build daemon 131/0、cgi 68/14 且失败集合同基线。49c87f3 的 52977446184 fmt 失败已由 f9ccda7 修复。

**结论：B5 f9ccda7 通过。** 仍为 trait + 假实现、未接线（RouteSetOps 系统实现、ReconcileInterfaceRoutes、ReclaimRedirectRoutes、setupLocalRoutes 接入待 B2），单独入批无运行时影响（推断），可与 B2 一起入批更有意义。

## §165 第十九轮：B6 run 52977885842、diag-tc-status run 52975913449 结论；审 cgi 方案 A 说明提交 7d06265；批 34 试合一瞥（review-r19，约 22:55 CST）

### 1. CI 结论（确认，读作业日志）
| 分支@SHA | run | 七作业 | core-ebpf-privileged-tc | core-ebpf-ext | build daemon / cgi |
|---|---|---|---|---|---|
| wip/feat/r18-b6-shared-abi @5b332ca | 52977885842（wip/ci/r18-b6-shared-4） | 全 success | 27+8 passed, 0 ignored | 13 passed | 131/0；68/14，失败集合同基线 |
| wip/feat/r18-diag-tc-status @6edea93 | 52975913449（wip/ci/r18-diag-tc-status） | 全 success | 27+8 passed, 0 ignored | 35 passed | 131/0；68/14，失败集合同基线 |
| wip/feat/r18-b1d @6642f24 | 52977860131 | 全 success | 28+8 | 23 passed | 131/0；68/14 同基线 |
| wip/feat/r18-b1d @0ead841 | 52978871353 | 全 success | 28+8 | 24 passed | 131/0；68/14 同基线 |
| wip/feat/r18-b5-redirect-route @f9ccda7 | 52978675992 | 全 success | 27+8 | 13 passed | 131/0；68/14 同基线 |
- 「失败集合同基线」：五个 run 的 cgi 失败行逐项与 7d06265 MIGRATION.md 登记的 14 项一致（含两条 `settings: retired BLOCK_IPV6 not written`、`settings: a retired key runs no helper rules`）。按用户 22:24 定案，五个分支 cgi 步均达标。
- B6 5b332ca：代码 §159/§162 已全部通过，本 run 全绿 → **B6 可入批 34**（K2/K3/K10 数据面、K5 ext 计数仍是登记缺口，不阻塞）。
- diag-tc-status 6edea93：§157 已通过，本 run 全绿，已在批 33 合入（710fde5），批 33 预跑 52982219552 读时在跑。

### 2. cgi 方案 A 说明提交 7d06265（wip/integrate/batch33，确认读码）
- 只改 release.yml（Integration tests 步 cgi 行上方注释两行）与 native/concordd/tests/MIGRATION.md（末尾新节「API_SERVER=cgi 对比步的已知漂移」），不改测试、不加 pipefail，命令行本身未动：符合用户方案 A。
- 14 项名单与五个 run 的实际失败行逐项相同（确认）；说明了冻结参照位置（tests/api.rs:5、:346）、grep 不断步是设计、验收口径（失败集合同 14 项 + daemon 全绿）。
- 小瑕疵（非阻塞）：release.yml 注释引用节名「cgi 对比步的已知漂移」，MIGRATION.md 实际标题为「API_SERVER=cgi 对比步的已知漂移（用户 2026-12-31 定案方案 A）」，可检索到但不完全同名。**通过。**

### 3. 批 34 试合 1c28003（推断，未本机编译）
- B1d 与 D6a 的冲突解法：ext `Interfaces` 同时保留 `fakeip_icmp_route`（D6a）与 `udp_resets`（K8），executor.rs 构造处两字段并存、monitor 中 `SystemEnv::new(i, …)` 取自基线、`i.udp_resets.clone()` 置于其后。语义正确；能否编译（借用顺序、测试里的 `Interfaces { .. }` 字面量是否都补了两字段，对照第十八轮 E0063 教训）以 run 52982376770 的 core-ebpf-ext / core 作业为准。

## §166 第十九轮：审 B1d 剩余 NAT/回复套接字/self-bypass 统计进 GET /ebpf @bc509e6（N1–N8）；批 33/34 预跑读数（review2-r19，约 23:00 CST）

范围：wip/feat/r19-b1d-nat 0ead841..bc509e6 = 合并 2faa72d（integrate/ebpf 4000c05，取 diagnostics_snapshot provider）+ 功能提交 bc509e6（ext 四文件：diagnostics_snapshot.rs、tc_udp.rs、executor.rs、listener.rs）。上游对照 sing-box e04d310 protocol/ebpf/diagnostics_snapshot.go、diagnostics_model.go、udp_nat.go、adapter/ebpf.go。

### 1. 合并 2faa72d（确认读码）
- `git show --cc` 只有两处冲突块：executor.rs `Interfaces{..}` 构造、interfaces.rs 结构体字段，均为 K8 `udp_resets` 与 D6a `fakeip_icmp_route` 两字段并存，monitor 中 `SystemEnv::new(i, …)` 取自基线、`i.udp_resets.clone()` 置后，与批 34 试合 1c28003 的解法语义相同。
- 与 1c28003 对比，ext 冲突区只差两字段的书写顺序（`git diff 1c28003 bc509e6` 中 executor/interfaces 仅顺序 + 本功能新增），故批 34 若改取 bc509e6 代替 0ead841，再合会在同两处出现纯顺序冲突，任取一种顺序即可（推断）。

### 2. 行为逐项（确认读码，对照上游）
| 项 | 上游 | Rust | 结论 |
|---|---|---|---|
| N1 udp.nat = 本地 NAT + 共享 rewrite NAT 求和 | diagnostics_snapshot.go:328、:329-333；diagnostics_model.go:68-92 | `d.udp.nat.add(&view.udp.nat)`；`EbpfUdpNatDiagnostics::add` 23 个字段逐项相加，与 addUDPNATDiagnostics 字段一一对应；共享 NAT 缺省（K3 未做） | 一致；共享部分为登记缺口 |
| N2 NAT 计数进 JSON `udp.nat` | udp_nat.go:504-530；adapter/ebpf.go:156、:311-335 | `TcUdpNat::diagnostics()`（字段映射早已移植测过）；`n1_n2` 断言 JSON 键 | 一致 |
| N3 nil 服务为零；cgroup 6 项 omitempty | udp_nat.go:505-507；adapter/ebpf.go:329-334 | 未启动 → `UdpStatsView::default()`；`n3_no_nat…` 断言 6 键缺席 | 一致 |
| N4 session_count = 客户端表 count | diagnostics_snapshot.go:325 | `table.count() as i64` | 一致 |
| N5 reply_sockets = 池 snapshot | diagnostics_snapshot.go:376；udp_reply_socket_pool.go:97 | `sockets.snapshot()` | 一致 |
| N6 self-bypass 块仅在 local 启用且 registry 存在时填 | diagnostics_snapshot.go:70-95 | `if d.local.enabled { if let Some(..) }`；13 字段映射逐个核对，`StorageWriteFails→storage_failures` | 一致 |
| N7 reclaim_last_at 仅非零 | :96-99 `time.Unix(0, ns)` | `div_euclid/rem_euclid` 拆秒纳秒 → `Timestamp::from_unix`（RFC3339Nano，Z） | 一致；单测值 1_700_000_000_123_000_000 → `2023-11-14T22:13:20.123Z` 正确 |
| N8 selections 加 `self.` 前缀 | :74、:472-484 appendBackendSelections | `append_backend_selections` 7 字段 + attempts 逐个转换 | 一致 |

- 接线：`StartState.udp_stats` 在 UDP 路径启动处（executor.rs，与 K8 `udp_resets.set` 并列）`set(nat, table, sockets)`；`ListenerRuntime` 取 `udp` 与 `self_bypass.registry()`，`view()` 时读。上游表与池为监听器字段、生命周期同监听器，Rust 以 Arc 强持有表/池、Weak 持 NAT：与上游一致（推断）。
- 单测：n1_n2、n3（diagnostics_snapshot）、n3_n5（tc_udp，真实 NAT/表/池）、n6_n7、n8，每条注上游文件:行号；旧 S11/runtime_view 用例补 `..Default::default()` / 新字段，未删测试（确认）。
- concordd 两桩：本提交不新增服务命令，只扩充既有 GET /ebpf provider 的 JSON 内容（concordd 透传），api_service / panel_service 无需改动（确认：bc509e6 未触 native/concordd）。

### 3. 观察（非阻塞）
- O1（推断）：Go `i.udpNat` 在构造时建立（inbound.go:420）、从不置 nil，读循环结束后累计计数仍可读；Rust 以 Weak 持 NAT，读循环结束、NAT 被释放后 `udp.nat` 归零（单测有意断言此行为，注释称"loops ended reads as a nil service"）。窗口只在读循环结束到监听器关闭/重启 `set` 之间，影响仅诊断显示。建议后续若做 recovery/重启历史，改为保留最后一次读数或强持有。
- O2（推断，既有，不是本提交引入）：`EbpfSelfBypassDiagnostics.fallback_attempts` 在 Go 无 omitempty，无 registry 时序列化为 `null`，Rust 恒为 `[]`；有 registry 时双方都是 `[]`。若面板/客户端区分 null 与 []，需在 config 结构上处理。
- 行号小偏（非阻塞）：模块头 N4 `:326` 应为 `:325`；N2 `udp_nat.go:504-529` 末行实为 :530；N6 `:69-72` 实为 :70-72。可在下一提交顺带改。
- 仍未做（登记，模块头已声明）：`udp.receive`（读循环批统计，:326-327）、共享 rewrite NAT/表（:329-333，K3）、cgroup 段（:334-375）、counters/recovery。

### 4. CI（读时状态，确认）
- run 52982651296（wip/ci/r19-b1d-nat @bc509e6）：读时仅 panel success，core / core-ebpf / core-ebpf-ext / concordd / privileged-tc 在跑，build 未开始。**代码通过；入批前以该 run 七作业全绿（ext 含 n3_n5、diagnostics_snapshot n1–n8）为准。**

### 5. 批 33 / 批 34 预跑读数（给 integrate，读时状态）
| 批 | run | 头 | 已完成 | 未完成 |
|---|---|---|---|---|
| 批 33（netproxy b52d989 + cgi 方案 A + diag-tc-status + iso-priv） | 52982219552（wip/ci/batch33-r19） | 7d06265 | privileged-tc、core-ebpf-ext、panel、concordd（xtask+单测）均 success；core-ebpf 前三步（Loader 两步、Unit tests）success | core-ebpf 余下步、core、build（daemon/cgi 步在 build 作业 release.yml:258 起，needs core/core-ebpf/concordd/panel） |
| 批 34 试合（B6 + B1d 0ead841） | 52982376770（wip/ci/batch34-try-r19） | 1c28003 | panel、core-ebpf-ext、concordd、privileged-tc 均 success | core-ebpf、core、build |
- 批 34 的 ext 作业 success 说明 B1d/D6a 两字段并存解法能编译并通过 ext 单测（确认，回应 §165.3 的担忧中 ext 部分）；core 作业（连带编译 ext 的 --locked 构建）尚未出结果。
- cgi 失败集合 / daemon 步：两 run 的 build 作业读时未开始，**未能确认**。integrate 验收口径：build 作业中 daemon 全绿，cgi 失败行逐项等于 MIGRATION.md 登记的 14 项（auth-localhost、auth-origin-ok、status、settings、update-check、settings-ebpf-no-path、settings-ebpf-shared-no-iface、settings-ifaces、settings-after、status-running、settings-retired-key、`settings: retired BLOCK_IPV6 not written`、`settings: a retired key runs no helper rules`、update-module），passed 68。若 §167 未出现，以 integrate 自读 build 日志为准。

## §167 第十九轮：审 C1 diag-extra X1–X8 @bec4d60（7d06265..bec4d60）；CI 52983708131；与 A1 append_backend_selections 的重复（review3-r19，约 22:50 CST）

范围：新文件 `native/core-ebpf/ext/src/diagnostics_tc_extra.rs`（324 行），`diagnostics_snapshot.rs` 只加 `RuntimeView::tc_extra` / `RuntimeParts::tc_extra` / `ListenerRuntime::sweep` 三字段与 `build_snapshot` 一行调用，`lib.rs` 一行 mod，`listener.rs` 一字段。无服务命令，两桩无需改（确认）。

| # | 上游（sing-box e04d310 protocol/ebpf/diagnostics_snapshot.go） | 实现 | 结论 |
|---|---|---|---|
| X1 | :123-127 有 TC 数据面才 `appendBackendSelections(.., "tc.", tc.Selections)` | `apply`：`if let Some(tc)` 才 `append_tc_selections` | 一致（确认） |
| X2 | :472-484 七字段 + attempts 逐条 | `backend_selection` 逐字段拷贝 | 一致（确认）；与 A1 重复，见下 |
| X3 | :209-215 有健康检查时间才填，不健康只把 `attached` 改 `degraded` | `TcOutcomeHistory::fill`（tc/outcome_history.rs:111，已审 I3a） | 一致；无 TC 数据面时时间仍报、状态为空也与 Go 同（Go 读 `i.diagnostics` 不看 tcDataPlane）（确认） |
| X4 | :216-219 | 同上 | 一致（确认） |
| X5 | :220 `runtime.networkGeneration` 无条件 | `d.tc.network_generation = view.network_generation`，listener 从 `i.state.generation.current()` 取 | 一致（确认） |
| X6 | :221-251 23 个 sweep 字段无条件 | `TcSweepDiagnostics::fill`（sweep_diagnostics.rs:112）逐字段对过：scanned/removed/missing/superseded/in_flight/complete/entries/return entries/两 sampled_peak/return capacity/scanned/removed/两 usage_known/failure_map/capacity/pressure/runs/partial/failure/last_at/partial_at | 一致（确认）；:252-256 cgroup 队列溢出登记未移植，合理（cgroup 起步阶段拒绝） |
| X7 | :257-281 pending/unrecoverable 取三组件；非空 health 改 needs_reconcile/recovering；last_recovery/next_retry | `fill` 同序 | 一致（确认） |
| X8 | 顺序：S14 tc_status → 历史调整 → :449 state | `apply` 紧接 `tc_status` 之后、`finish_diagnostics` 之前 | 一致（确认） |

- 单测 8 条均注上游行号；X1 用 BTreeMap 断言键序，Go map 无序、JSON 序列化按键排序，等价（确认）。
- CI 52983708131（wip/ci/r19-diag-extra）：**core-ebpf-ext success**，日志中 `diagnostics_tc_extra::tests::x1..x8` 8 项 ok，ext lib test 43 passed（确认）；concordd、panel、privileged-tc success；core、core-ebpf 读时仍在跑（core 连带 --locked 编 ext，结论待 integrate 预跑）。ext 两条 `unused import: SharedDataPlaneOps / TcDataPlaneOps` 警告非本分支引入（推断，bec4d60 未改相关文件）。
- **代码通过**（确认），行号无偏差。

### 与 A1（r19-b1d-nat bc509e6）的重复与合并建议
同一 `appendBackendSelections` 现有三份实现（确认）：
1. `tc/src/dataplane_prod.rs:343 ebpf_backend_selection(&BackendSelection) -> EbpfBackendSelection`（单条，S6 附件 selections 用）；
2. A1 `ext/src/diagnostics_snapshot.rs:292 append_backend_selections(target, prefix, states)` + 私有 `fallback_attempt`（`self.` 前缀，N8）；
3. C1 `diagnostics_tc_extra.rs backend_selection` + `append_tc_selections`（`tc.` 前缀，X1/X2）。

建议（推断，按上游一函数一处）：合批（批 34 之后）时以 A1 的 `append_backend_selections(target, prefix, states)` 为唯一入口（签名即 Go :472），其循环体改调 `core_ebpf_tc::dataplane_prod::ebpf_backend_selection(state)`，删 A1 私有 `fallback_attempt`；C1 删 `backend_selection` / `append_tc_selections`，`apply` 改为 `append_backend_selections(&mut d.selections, "tc.", &tc.selections)`；X2 单测改测 `ebpf_backend_selection`（或并入 A1 的 N8 单测，保留 X2 断言内容不删）。X1 单测保留。

合批手解点（批 34 99f725a 上叠 bec4d60，确认读码）：`RuntimeView`（及其手写 `Default`）、`RuntimeParts`、`runtime_view` 构造、`ListenerRuntime` 字段与 `view()`、`listener.rs::diagnostics_runtime`（`udp`/`self_bypass` 与 `sweep` 并存）、测试中 `RuntimeParts {..}`（:716）与 `ListenerRuntime {..}`（:748）两处字面量需同时补 `udp`/`self_bypass`/`tc_extra`/`sweep`；文件头「Not wired yet」取并集后应只剩：cgroup selections、cgroup/shared UDP、`udp.receive`、cgroup 队列溢出、恢复以外的 counters 与 samples、last error。合并后必须实际编 ext（E0063 风险，确认同类事故见第十八轮）。

## §168 第十九轮：审 FlowMeta P1–P10 @f97f092（process_info_cache.rs）与 docs/flowmeta-owner-plan.md 设计；0006 是否合规；CI 52984673956（review3-r19，约 22:55 CST）

### 代码 P1–P10（sing-box e04d310 protocol/ebpf/process_info_cache.go、tc_connection.go:144-169、common/process/searcher_linux.go:131-155）
- P1–P4 `load_locked` / `store_locked`：到期判断 `now >= expires`（Go `!now.Before`）、仅在 `next_expiry` 已过时扫表、满 256 且新键才逐出任意一条、失败 200ms / 成功 1s、`next_expiry` 只提前不推迟——逐行一致（确认）。
- P5 `load_or_resolve`：Go 用每键 `done` channel + `continue` 重查；Rust 用一个 Condvar，等到 `in_flight` 不含该键再回循环重查，语义等价（确认）；单测名对应 Go TestProcessInfoCacheCombinesConcurrentMisses（:87），P1–P4 也一一对应 :15/:31/:55/:72/:160（确认）。resolve panic 会使等待者永久阻塞，Go 同样（panic 不 close），非阻塞（推断）。
- P6–P9 `lookup_process_info`：cookie 0 先返回不问 tracker（:145）、无 tracker、tracker 错误 trace 文本、仅解析者 trace path 错误且仍返回部分 owner——一致（确认）。
- P10 `find_process_info_by_pid`：readlink `/proc/<pid>/exe`、去 " (deleted)"、Android 过滤 `/system/bin/app_process*`、出错仍返回 pid/uid——一致（确认）。`completeProcessInfo`（包管理器）登记未移植。注意 `android` 是运行时参数：核心是 aarch64-linux-musl，Go 的 `C.IsAndroid` 是编译期常量；接线时必须在手机上传 true（推断，接线步须加单测）。
- `load_or_resolve` 是阻塞调用（Mutex+Condvar+readlink），接线到 ext 异步路径时放 `spawn_blocking` 或确认只在阻塞上下文调用（推断，非阻塞）。
- CI 52984673956：core-ebpf-ext、privileged-tc、concordd、panel success（确认）；selfbypass 单测在 core-ebpf 作业，读时在跑，本机 9 新 + selfbypass 111 过（c1 报告，未复跑）。**代码通过**（确认），行号无偏差。

### 设计与 0006 合规性
规则原文：不改上游核心源码，只走 native/core-patches；core-patches/README.md「补丁只加不带 eBPF 语义的通用扩展点，补丁之间不共享文件，尽量小」。
1. **0006 本身合规**（确认依据 README）：`InboundInfo` 上的「入站已知的进程归属」是通用的入站元数据（任何监听器都可填，不含 eBPF 语义），走新补丁 0006；拟改文件 crates/common/src/meta.rs、crates/common/src/serve.rs、crates/inbound/src/ctx.rs、crates/tunnel/src/flow.rs 均不在 0001–0005 的文件清单中（逐补丁 `+++ b/` 核对，确认），不违反「补丁不共享文件」。需同步 README 表格加一行、补丁首行描述。
2. **计划文档事实修正**（确认，读 /tmp/up/concord @7305c41）：`InboundInfo` 字面量构造只有 3 处（meta.rs:147 `new`、serve.rs:70、inbound/ctx.rs:237），不是 8 处；设计第 4 点「concord 已有 Android uid→包名查找（platform/owner/linux.rs）」不成立——linux.rs:141-155 只给 `uid` + exe 路径 + 路径 basename 作 name，无包名。
3. **补丁落点建议改到 `FlowState::new`**（推断，更小更贴上游）：concord 已有同型先例——flow.rs:134-141 对 `InboundKind::Inner` 预置 `process` 并置 `process_looked_up = inner`。0006 只需 `process: meta.inbound.owner.clone().or_else(inner 那段)`、`process_looked_up: inner || owner.is_some()`，`route.rs::lookup_process` 不动；效果等于 Go route/process_cache.go:47「已有 ProcessInfo 就不查」，且 `FindProcessMode::Off/Strict`（route.rs:310-314）路径下预置值同样保留，与 sing-box 预置 metadata.ProcessInfo 的行为一致。F9 单测写在 tunnel 的 flow 测试里。
4. **source_mac 先不进 0006**（推断，按「补丁尽量小」）：concord 规则无 source MAC 项（F10 未移植），连接视图也不显示，加字段无消费者；登记为缺口，等有消费者再加（届时同文件改 0006 即可）。若主代理要保留，也合规，只是多一字段。
5. **owner→ProcessInfo 映射定案建议**（决定 + 参照 + 理由）：`uid = Some(owner.user_id)`，`path` = 过滤后的 exe 路径（空则空），`name` = path 的 basename（参照 concord platform/owner/linux.rs:147-150 的同一取法；NetProxy 侧用 sing-box 包管理器补包名，本构建无包管理器，登记未移植）。已知差异：Android 应用流 name/path 为空（上游同样过滤 app_process，再靠包名补），concord 自查会给 "app_process64"；两者对 PROCESS-NAME 规则都不命中应用包名，不劣化（推断）。
6. 接线顺序维持计划：先 0006（需 `cargo xtask build-core --prepare` 的环境，core 作业 --locked 验证；无新依赖不动 0005 的 Cargo.lock 段），再 ext TCP；UDP（F7–F8）等 B1d UDP 路径入批后。
**结论：P1–P10 代码通过；0006 方向合规，按上 2–5 修订计划后可开工**（确认/推断如各条所标）。

## §169 第十九轮：批 34 合写 diagnostics_snapshot.rs 一瞥 @99f725a；审 B1c b577589..245a5eb（C1–C11 + K6/K7/K10 接线）；CI 52984547101（review3-r19，约 23:00 CST）

### 批 34 diagnostics_snapshot.rs（wip/integrate/batch34-try@99f725a）
- 无冲突标记；`build_snapshot` 顺序：local（N8 `self.` selections + N6 self-bypass）→ shared → 附件排序/等待 → S14 tc_status → policy epoch → N1–N5 UDP → `finish_diagnostics`（state、current_issue 最后），与 Go :66-450 顺序一致（确认）。
- `RuntimeView` 手写 `Default`、`RuntimeParts`、`runtime_view`、`ListenerRuntime::view` 都已并入 udp/self_bypass，listener.rs `diagnostics_runtime` 填 `udp`/`self_bypass`（确认）。头注「Not wired yet」与实现一致（integrate 已自检，确认）；C1 入批后按 §167 取并集改写。
- 非阻塞：头注行号区间写法较粗（:100-121 等），不影响。

### B1c config C1–C11（b577589，config/src/cgroup_network.rs）
- 抽查 C1（sing-ebpf internal/core/network_generation.go:9-21：掩码 0x7fffffff、0→1、`wrapping_add`）与 C9（cgroup_network_state.go:22-38：先 requireUsable、推进代、改 control 失败回滚代并包 `advance cgroup eBPF network generation: `）逐行一致（确认）。C2–C8、C10–C11 读行为表与 c1 报告的 266 config 单测，未逐行复核（推断通过）。
### B1c ext 接线（fce8efd + 245a5eb）
- K7：tc/interfaces.rs:575-583 `Some(Err)` 记 reconcile 警告文本「reset cgroup eBPF network state after network change: 」、`Some(Ok)` 才请求 expiry sweep、无后端跳过——对 sing-box interface_events.go:61-67 一致（确认）；位置在 UDP purge/回复套接字重置之后、apply generation 之前，同 Go 顺序（确认）。
- C10/K7：`CgroupRecoverySlot` 无调度器时置 pending、启动时补一次（cgroup_recovery.go:39-43、:72-82），ext 单测 k7 覆盖（确认）。
- K6：`SystemEnv::update_cgroup_host_addresses` 无后端返回 Ok，否则转后端（interface_topology.go:70-76）一致（确认）。
- K10：`publish_cgroup_backend` 置 `Interfaces::cgroup` + `RuntimeState::cgroup_backend`，单测验证 `StartTcInterfaceMonitor` 因此适用（lifecycle_start.go:145）（确认）；StartCgroupDataPlane 仍 `not_wired`，此函数暂无生产调用方（确认，标为「推断」的决定合理，登记缺口）。
- 245a5eb：E0502 修法为先 `i.network_resets()` 克隆再借 `i.tc`，语义不变（Arc 克隆，后端同一实例）（确认）。
- CI 52984547101：core-ebpf-ext、privileged-tc、concordd、panel success；core、core-ebpf 读时在跑（确认）。前次 52983860360 ext 失败即此 E0502（队列记录）。
- **B1c 通过**（代码确认；core/core-ebpf 以 CI 结束为准）。合批注意：与 C1 diag-extra 同改 `Interfaces` 读取处不冲突；与批 34 的 interfaces.rs `udp_resets` 一处已在本分支取代（`network_resets()`），integrate 合并时以本分支为准（推断）。

## §170 第十九轮：审 B5 RN1–RN9 @7b613eb（f9ccda7..7b613eb）并定三处差异；B6 SB1–SB16 + K5 @f800610；D1 null/[] @c610350（review3-r19，约 23:10 CST）

### B5 rtnetlink RouteSetOps + ReclaimRedirectRoutes（f371cd6、f4515f1、7b613eb）
- RN1 请求编码（table<256 进 rtmsg 否则 RTA_TABLE、priority 非 0 才带、OIF）、RN2 解码（跳过 RTM_F_CLONED、PREFSRC→has_src、GATEWAY/VIA/MULTIPATH/ENCAP→has_next_hop）、RN3 过滤、RN4 地址（IFA_ADDRESS 优先 IFA_LOCAL）对 sagernet/netlink route_linux.go 与 sing-ebpf netlink_dump.go 读过，一致（确认）。
- RN9 对 sing-ebpf redirect_route_reclaim.go:37-68：持 `redirect-routes` 互斥 → 列 v4/v6 → 每前缀取死槽，全死（== MaxInstanceSlots）才删、ENOENT/ESRCH 视为已删、遇错即停、错误包 `reclaim eBPF redirect routes of <p>: ` 后 join（确认）。小差：Go `E.Errors(err, CloseInstanceSlots(users))` 会并入关槽错误，Rust `close_instance_slots` 无返回值（既有 ownership.rs API，抽象套接字 close 实际不失败），非阻塞登记（推断）。
- ext listener 初始化阶段 `reclaim_redirect_routes` 由 not_wired 改接真实实现（确认）。
- CI：52984821952（@f371cd6）privileged-tc 中 `rn8_loopback_route_added_and_removed_in_netns ... ok`（真实内核，确认），ext/concordd/panel 绿，core/core-ebpf 读时在跑；52985153989（@7b613eb）concordd/panel 绿，ext/privileged-tc/core/core-ebpf 在跑（RN9 特权用例结果待读）。
- **三处已知差异定案**：
  1. 删 protocol 83 路由不带 RTA_PREFSRC —— **改（小，非阻塞，可下一提交）**。决定：`RouteView.has_src: bool` 改存 `src: Option<IpAddr>`，删除请求带 RTA_PREFSRC。参考：NetProxy 所用 sing-ebpf `deleteLocalRoute(route)` 传回列出的完整 `netlink.Route`（含 Src），redirect_route_reclaim.go:92 正是以 `Src != nil` 认定 protocol 83 接口路由。理由：IPv4 `fib_table_delete` 只在给了 prefsrc 时比较，缺省时可能匹配到同 dst/table/priority 但 prefsrc 不同的别家路由；虽 priority 取我方专用值使风险极低（推断），照搬上游成本只有一字段，不必再靠内核行为论证。改后 RN1/RN2 单测补 PREFSRC 断言。
  2. 遍历顺序固定（RN9 错误按首见顺序）—— **不改**。Go map 遍历随机，固定顺序是 Go 合法输出之一；单测不得依赖顺序以外的东西（确认）。
  3. 两容量同时非法先报 proxy（B6 SB1）—— **不改**。同理：Go shared_network_backend.go:91-98 遍历 map 字面量，任一先报均合法；固定 proxy 先报便于测试（确认）。
- **B5 RN1–RN9 通过**（PREFSRC 作为跟进项，不阻塞入批）。

### B6 shared_backend SB1–SB16 + K5（38275bb、f800610）
- 抽查 SB1（:91-98）、SB9 Disable（:407-423：closed 不写，否则置 0、写失败还原）、SB10 invalidate 文本，与 sing-ebpf 一致（确认）；其余按行为表与 16 单测（b1b-b 本机过）推断通过。
- K5：`SystemEnv.shared_reconcile_failures`，更新轮 Some、健康检查 None，对 interface_reconcile.go:147 计数（确认）；诊断读取尚未接（登记）。
- CI 52983519960（@f800610）：core、core-ebpf、ext、privileged-tc、concordd、panel 六作业 success，build 读时在跑（确认）。
- **合批注意（确认读码）**：f800610 基于 5b332ca，仍用 `SystemEnv { maintenance, .. }` 字面量；批 34/b1c 已改为 `SystemEnv::new(i, maint)` 并加 `fakeip_icmp_route/warnings/cgroup` 字段、`Interfaces` 也多了 `udp_resets/cgroup/cgroup_recovery/fakeip_icmp_route`。合并时须把 `shared_reconcile_failures` 收进 `SystemEnv::new`（新增参数或由调用方区分更新轮/健康检查：健康检查处必须仍为 None），并在 executor.rs 与各测试 `Interfaces {..}` 字面量补字段——E0063 高风险，合后必须实编 ext。
- **B6 SB1–SB16 + K5 通过**。

### D1 fallback_attempts null vs []（wip/feat/r19-d1-null@c610350，基于 bc509e6）
- 对 sing-box diagnostics_snapshot.go:70-82（有 registry 才 `make` 切片）、adapter/ebpf.go:139（无 omitempty）核对：无 registry 或本地路径关闭为 `null`，有 registry 无尝试为 `[]`——`Option<Vec<_>>` 建模正确（确认）。
- 只改 `EbpfSelfBypassDiagnostics.fallback_attempts`；`EbpfBackendSelection.fallback_attempts` 仍为 Vec，与 Go :474 `make(len)` 恒为 `[]` 一致（确认）。仓库其余（panel/concordd）无 `fallback_attempts` 读取（git grep，确认），无下游破坏。单测 2 条 + 差分 goref_diag_udp_selfbypass.rs（无 CK_GOREF_BIN 跳过，零 Go 文件）。
- **D1 通过**（CI 未读，以其 run 为准）。

## §171 第十九轮：审 A3 cgroup 后端子段 1（f14864c..1866217：C12–C16 关闭路径、M1–M8 cgroup2 探测、§166 行号修正）并定两处决定；CI 52985612756、52985490107（review4-r19，约 23:15 CST）

### §166 行号修正（f14864c）
- udp_nat.go:504-530（`diagnostics` 至右括号 :530）、diagnostics_snapshot.go:325（`SessionCount`）、:70-72（`localEnabled` 与 `selfBypass != nil`）对 sing-box e04d310 核对正确（确认）。

### C12–C16 关闭路径（df20433）
- 对 lifecycle_close.go:108-127、cgroup_recovery.go:48-58 逐行核对：C12 `stop_scheduler` 锁内清 scheduler 与 expiry_pending、锁外 Stop 一次；C13 无后端直接返回、不停调度器（:110-112）；C14 先停调度器（:114）再 `close`（:115）；C15 仍开着放回、原错误优先，无错时补 `cgroup eBPF backend remained open after close`（:120-125，`result.and(Err)` 语义一致）；C16 已关有错返回错误不保留（确认）。
- 保留的后端作为 hook 留在 `Resources.hooks`，`Resources::close` 在 hooks 非空时不关 dependencies，等价 :46 的「cgroup 仍在则不删路由/self-bypass/netns」（确认，runtime-core lifecycle.rs:38-44）。
- trait 默认 `close()=Ok`、`is_closed()=true`：现有无内核对象的后端（仅网络状态）关闭即放下，合理（确认）；真实后端须覆写两者（随 cgroup_lifecycle.go:7-76 移植，plan 第 4 项）。
- **决定 1：cgroup hook 排在 TC hook 前 —— 接受，不改**。上游顺序是 TC Disable(:38) → cgroup 关(:40) → 监听器/UDP(:41) → TC 数据面关(:42)。本构建 TC disable+监听器+runtime 合在一个 hook，只能整体放 cgroup 前或后：放后则 cgroup 程序在监听器关闭后仍把套接字导向已关监听器，违反上游「cgroup 先于监听器」这一真正的不变量；放前只把「TC Disable 与 cgroup detach」两者互换，二者是独立挂载点（cgroup 仅本地路径 localCgroupEnabled，TC 可同时承担 shared 路径），互换只影响拆除瞬间哪条路径先失去拦截，不留悬空状态（推断）。可见差异仅在两者同时失败时：E.Errors 中 cgroupErr 在 Go 排在 dataPlaneErr 之后，本构建排在 TC 错误之前——多错误文本顺序不同，非阻塞登记（推断）。
- **接线提醒（推断，StartCgroupDataPlane 接线时必须处理）**：上游 cgroup 路径的监听器是 `i.listeners`（lifecycle_start.go:276），不是 TC 监听器；纯 cgroup（无 TC）时 `register_tc_resources` 不会被调用，`register_cgroup_backend_resource` 的 `position(TC_HOOK)` 回落到末尾。届时 cgroup 监听器的关闭 hook 必须排在 cgroup hook **之后**，否则重现上面的悬空问题；建议接线提交加一条单测断言 hooks 顺序 cgroup → 监听器。
- **决定 2：`cgroupReleaseWait.Wait()`（:116）暂缺 —— 接受**。WaitGroup 只由 `startCgroupUDPReleaseReader`（lifecycle_start.go:464-490，`Add(1)` 于 :468）计数，该读取器未移植，现在 Wait 恒为零计数空操作，行为等价（确认）。条件：移植读取器（plan 第 7 项）时必须在同一提交里于 `backend.close()` 之后、`is_closed()` 之前 join 读取器线程（读取器靠 Close 后 `ReadUDPRelease` 返回 os.ErrClosed 退出），并补单测「close 返回前读取器已退出、不再调 ReleaseSocket/Enqueue」。
- ext `CgroupBackendResource`：锁内 take、锁外关闭、仍开着再锁内放回；上游全程持 lifecycleAccess，本构建 close 由生命周期串行调用，无并发 publish 竞争（推断）。注册去重 + 插在 TC_HOOK 前（确认）。
- **C12–C16 通过**。

### M1–M8 cgroup2 探测（e2c320a，config cgroup_mount.rs）
- 对 sing-ebpf 57b271b internal/core/cgroup_mount.go:18-121 逐函数核对：M1 ` - ` 切分、左 ≥5 字段、右首字段 cgroup2（:75-83）；M2 选择条件原样（:86）；M3 文本（:94）；M4 四个转义一遍替换（NewReplacer 的旧串互不重叠，逐字符扫描等价）；M5 `SplitN(":",3)` 与首个 `0` 行（:31-38）；M6 Clean 后前缀判定与截根（:99-107）；M7 空余部分返回挂载路径、否则 Join=Clean(拼接)（:108-112）；M8（:44-50）（确认）。
- `clean_path` 抽查 `""→"."`、`".."` 在根下丢弃、相对路径保留 `..`，与 Go filepath.Clean 一致；`0::`（空路径）→ Clean 为 "." → Join(path,".")=path，两侧一致（确认）。差异仅文件读取错误包装（E.Cause "read process cgroup"/"open process mount info"）留给调用方、bufio.Scanner 64KiB 单行上限不建模，非阻塞（推断）。
- **M1–M8 通过**。

### CI
- 52985612756（wip/ci/r19-cgroup-backend@df20433）：core-ebpf-ext success，`c14_listener_close_stops_recovery_and_retries_open_backend ... ok`、48 passed；privileged-tc/concordd/panel success；core、core-ebpf 读时在跑（C12–C16、M1–M8 config 单测在 core-ebpf 作业，结果待读）（确认）。注：CI 分支在 df20433，未含 e2c320a（M1–M8），M 系仅 b1b-a2 本机 279 过为据（推断）。
- 52985490107（D1 @c610350，补 §170）：core-ebpf-ext success，`d1_self_bypass_fallback_attempts_null_vs_empty ... ok`、45 passed；privileged-tc/concordd/panel success；core、core-ebpf 在跑（确认）。

### 结论
- **A3 子段 1（f14864c..1866217）通过**，两处决定均接受；接线提交须满足上面两条条件（cgroup 监听器 hook 在 cgroup 之后；读取器移植时同提交补 join）。D1 ext 侧 CI 已绿。

## §172 第二十轮：审 B6 数据面 cedbdb1..706ab7d（SystemEnv::new 构造、B3 第一段 shared_dataplane.rs D1–D23，shared_rewrite_dataplane.go）；CI 52986498476（机动-r20，约 23:15–23:22 CST）

### cedbdb1 SystemEnv::new（review §170 跟进）
- 本分支三处构造与 k5 单测都改走 `SystemEnv::new(maintenance, shared_reconcile_failures)`；更新轮 Some、健康检查 None 的 K5 语义保持（interface_reconcile.go:147，确认读码）。
- **合批冲突（确认读码）**：批 34（integrate/ebpf 现头 99f725a）与 B1c 245a5eb 里已有 `SystemEnv::new(i: &Interfaces, maintenance)`（填 fakeip_icmp_route、warnings，B1c 再加 cgroup），executor.rs 测试还有 3 处 `SystemEnv::new(&ifs.lock().unwrap(), None)`。本提交的同名二参 `new(maintenance, failures)` 签名不同：文本冲突必现，硬解成两个 `new` 会 E0201/E0061。
- **需修（编码 1，下一步先做）**：把 integrate/ebpf@99f725a 合进 wip/feat/r19-b6-dataplane（merge，不 rebase），保留批 34 的 `new(i, maintenance)` 签名不动（executor.rs 测试零改动），`shared_reconcile_failures` 默认 None，另加 `fn counting_shared_failures(mut self, c: &Arc<AtomicU64>) -> Self`（或等价），只在两个更新轮调用处（Updater::update 与 monitor 回调）链上；健康检查与 executor 测试保持 None。k5 单测改用新写法。合后本机至少 `cargo check -p core-ebpf-ext --tests` 不可行就用 wip/ci dispatch（jobs=ext）。

### 706ab7d B3 第一段 D1–D23（tc/src/shared_dataplane.rs 855 行 + 测试 668 行）
逐段对 sing-ebpf 57b271b runtime/shared_rewrite_dataplane.go 读过：
- D1 `sharedTCInterfaceLock`（:45-82）：share 计数 +1；Close 仅最后持有者关槽、关槽失败不减计数不放手；无锁 Index=0（确认）。Rust `index()` 用构造时缓存的 slot，Go 每次读 `slot.Index()`，槽号不变，等价（推断）。
- D2 `replacementGenerationLocked`（:85-102）：16 代、previous 代与同 index+slot 且未关的 retired 代占用，取最小空闲；文本一致（确认）。
- D3 `retainRetiredAttachment`（:117-127）：已关不留、满 16 丢最旧（确认）。
- D4/D5/D14 事件：Go 的 defer 次序是「changed→Purge」先于 `closeRetiredLocked` 的 WarnFlowPurge，再解锁后 dispatch；Rust `reconcile` 先推 Purge 再 close_retired、最后 dispatch，顺序一致；closed 时直接报错不派发（:235-237）（确认）。
- D6（:251-267）：未找到跳过、其他查错 `find shared packet-rewrite interface <n>: <e>`、framing 错原样、非以太网文本一致（确认）。
- D7/D8（:269-294）：仅「有想要的接口且无后端」时 prepare；无工厂/失败文本一致；新后端更新地址失败时 Close 并与原错 join，后端不留（Rust 先置 Some 后置 None，等价 Go 局部变量未提交）（确认）。
- D9/D10（:325-358）：同 index 先修 route_localnet（`repair route_localnet for`）再查 healthy（`inspect shared packet-rewrite attachment on`），健康则保留；否则 previous 进 retired，同 index 且锁仍持有时取替换代共享锁（`replace shared packet-rewrite interface`），attach 错 `attach shared packet-rewrite interface`（确认）。Rust 用 `retired.last().filter(name)` 取刚推入的 previous，非同名不会误取（确认读码）。
- D11/D12 回滚 `cleanupCandidates`（:303-323、:364-376）：created 逆序关、未关的进 retired；地址回滚文本；新后端在 retired 为空时关、否则保留（Go `d.backend = backend`）。Go 不动 `d.attachments`，Rust 先 take 再在回滚里把 current/candidate 中的保留者/retired 中的 previous 放回，提交态等价（确认读码）。
- D13（:378-405）：替换者无租约时接过 previous 的 route_localnet 租约；detach 失败包 `detach shared packet-rewrite interface`、留 retired、changed=true、仍提交（确认）。**「租约转交无单测」接受**：上游 `claimSharedRewriteLocalnet`（sysctl_lease.go:102-150）成功 attach 后替换者必有自己的租约，转交分支只在租约为空时走，成功路径不可达，属防御代码；d10_d13 已断言替换者持新租约 2、旧租约 1 在提交后释放（确认读码，推断不可达）。
- D15 `detachLocked`（:496-503）：有后端先按 proxy 容量 purge、失败入 WarnFlowPurge，再 Close（确认）。
- D16 `healthCheck`（:436-494）：closed 或有 retired 即不健康；查错/framing 错返回错误，非以太网仅不健康；enabled/数量/后端可用/地址/index/route_localnet=="1"（缺文件不健康，其他读错返回）/过滤器（确认）。
- D17/D18 attach（:627-753）：先锁（acquire 错原样、不走 cleanup，与 Go 同）→ 槽/代名柄 → claim localnet → ensure clsact → egress、ingress、（ICMP 开时）ICMP；任一失败 Close 并 join；成功 `Verify("clsact","attach")`=Selected/Stage/Verified（selection/model.go:57-64）（确认）。
- D19 attachment Close（:774-798）：过滤器仍有残留即只返回错误；再释放租约（失败与过滤器错 join 且不关锁）；再关锁（确认）。
- D20 Close（:562-609）、D21 描述/诊断（:505-560）、D22 route_localnet 读写文本（:800-845）、D23（:847-852）一致（确认）。
- 差异登记：TCX 不做（定案）——上游首次 attach 在 TCX 不可用内核上会记一条 `tcx_attach_unavailable` fallback 后选 clsact，之后 `tcxSupport` 已知不可用即跳过 TCX 分支；本移植恒走后者，诊断里无该 fallback 条目，requested 仍为 "tcx"（推断，可接受，已在模块头登记）。D22 OS 错误文本为 io::Error（推断，非阻塞）。
- CI 52986498476（wip/ci/r19-b6-dataplane-3 @706ab7d）：core-ebpf success，`shared_dataplane::tests::d1…d23` 20 个用例全部 ok；ext、privileged-tc、concordd、panel success；core 读时在跑（确认）。
- **B3 第一段 D1–D23 通过**。cedbdb1 本身通过，但入批前必须按上面「需修」先与 99f725a 合并改签名（阻塞批 35 的 B6 项）。

## §173 第二十轮：审 B5 c87854e（RTA_PREFSRC 跟进，§170 定案 1）；CI 52986129534（机动-r20）
- `RouteView.has_src: bool` → `src: Option<IpAddr>`；解码 RTA_PREFSRC 4/16 字节为地址；请求在 RTA_DST 之后、RTA_TABLE 之前带 RTA_PREFSRC，与 sagernet/netlink b006b90 route_linux.go:746（DST）→:797（PREFSRC）→:883（TABLE）→:892（PRIORITY）→:997（OIF）顺序一致（确认）。`is_redirect_route` 的 protocol 83/84 判定改用 `src.is_some()/is_none()`，语义不变（确认）。
- 小差（非阻塞，推断）：Go 编码 Src 时还写 `msg.Src_len = Src.Mask.Size()`（:794-795），Src 掩码取自列出路由的 rtm_src_len（:1139-1141）；本移植 rtmsg src_len 恒 0。协议 83 接口路由与 84 本地路由的 rtm_src_len 都是 0（非源路由），结果相同。非 4/16 字节的 PREFSRC 记为 None（Go 会留异常长度），内核不会给出，忽略。
- 单测：rn2 补 PREFSRC 解码与删请求属性顺序断言；rs8/rs10/rr4/rr7 夹具改 `src`（确认）。
- CI 52986129534（wip/ci/r19-b5-routeset-3 @c87854e）：七作业全 success；build daemon 全绿、cgi 68/14=登记 14 项（ck-cgi14 VERDICT OK）（确认）。
- **c87854e 通过**；B5（7b613eb+c87854e）可入批 35。

## §174 第二十轮：审 FlowMeta b07ce75..141eb69（0006 inbound owner、F1–F5 process_owner.rs、release.yml 新步）；CI 52986067134、52986372767（机动-r20）

### b07ce75 native/core-patches/0006-inbound-owner.patch（F9）
- 落点与 §168 定案⑤一致：`InboundInfo.owner: Option<Arc<ProcessInfo>>`（默认 None，meta.rs `new`、serve.rs、inbound ctx.rs 三处字面量补齐）；`FlowState::new` 中 `process = owner.or_else(inner→core)`、`process_looked_up = inner || owner.is_some()`，route::lookup_process 遇 looked_up 直接返回 = sing-box e04d310 route/process_cache.go:47「已有 ProcessInfo 不再查」（确认读码）。owner 与 Inner 同时存在时 owner 优先：上游 Inner 不经 eBPF 入站，不会同时出现（推断，无害）。
- 不改上游核心源码，只走 core-patches（硬规则，确认）；README 加行（确认）。source_mac 不加（定案⑤，确认）。
- 3 个 f9_* 单测覆盖「有 owner 保留且跳过查找」「无 owner 照查」「Inner 仍为 core」（确认）。
- CI 52986067134（@b07ce75）：七作业 success（core 作业按 --locked 打 0006 编译通过）；build daemon 全绿、cgi VERDICT OK（确认）。

### a57a3b7 F1–F5 ext/src/process_owner.rs + tc_conn 接线
- 对 sing-box e04d310 protocol/ebpf/tc_connection.go:58-60（applyTCPAssignment 设 ProcessInfo）与 :144-169（lookupProcessInfo）：cookie 0→None 且不问 tracker（F2）；tracker 未起→None（F3，每连接读共享槽 = `processOwners.Load()`）；LookupOwner 错→trace 后 None（F4）；按 (pid,uid) 缓存 `loadOrResolve`，路径错仍返回部分 owner 并 trace（F5）（确认）。None 时 core 自行按元组查，与上游 `ProcessInfo=nil` 后路由再查一致（确认）。
- owner→concord ProcessInfo：uid、首个过滤后 exe 路径、name=basename（concord owner/linux.rs:147-150）；Android 过滤 `/system/bin/app_process*`（searcher_linux.go:133-140）；包名部分（PackageManager）未移植——concord 同样没有，已登记（确认读码）。
- 阻塞调用在 `route_blocking` 的 spawn_blocking 线程里（确认读码）。
- E0063 风险核查：`TcConnDeps {` 字面量在 99f725a 与 B1c 245a5eb 中都只有 executor.rs 与 tc_conn.rs 测试两处，本提交都已补 `owners`；repo 内无其他 `InboundInfo {` 字面量（git grep，确认）。合批时仍须实编 ext。
- 单测 6+1（f1_f5、f2、f3、f4、f5、f5_android、tc_conn f1）（确认）。

### 141eb69 release.yml core-ebpf-ext 作业加「Core patch unit tests (0006)」
- 新步 `working-directory: target/core-src`，`cargo "+$CORE_TOOLCHAIN" test -j1 -p concord-tunnel --lib flow::tests`，位于该作业已有 ext 单测步之后，复用同一 toolchain 与已准备的 core-src；不改触发、并发、其他作业（确认读码）。f9_* 在 flow.rs `mod tests` 内，过滤器命中（确认读码）。
- 与 CI 快通道 d390f47（wip/ci/r20-fastlane，只在各作业头加 `if:`、dispatch 加 inputs）改动区域不重叠，合并不冲突（推断，按 diff 位置）。
- CI 52986372767（@141eb69）：core、core-ebpf、privileged-tc、concordd、panel success；core-ebpf-ext（含新步）与 build 读时在跑——新步结果待读（确认）。
- **FlowMeta 0006 + F1–F5 通过**；141eb69 读码通过，以 52986372767 core-ebpf-ext 作业新步 ok 为入批条件。

## §175 第二十轮：审 B5 第 4 步 @00b3028（c87854e..00b3028，ReconcileInterfaceRoutes IR1–IR14）（机动-r20 第 2 段，约 23:30 CST）

范围：新 `tc/src/redirect_route_interface.rs`（454 行）+ 测试 635 行；`redirect_route_netlink.rs` 系统实现（links / 带 scope+flags 的地址 / 本地表 protocol 83 路由 / RouteGet / 安装请求）；`redirect_route_set.rs` 让 `LocalRouteSet` 持有接口路由并在 close 时先删。对照 sing-ebpf 57b271b `internal/core/redirect_route_interface.go`、`redirect_route.go:204-261`、`netlink_dump.go`。

| # | 对照 | 结论 |
|---|---|---|
| IR1 | :303-313 源地址判定；Unmap 用 `to_ipv4_mapped`（不是 `to_ipv4`，不误收 ::a.b.c.d 兼容地址） | 一致（确认） |
| IR2 | :204-224、:318-320 每接口首个、被弃用者让位、只认 up；结果 Unmap | 一致（确认） |
| IR3 | :232-283 uplink 最前 → kind 档（""=1 / veth 等 9 种=3 / 其他=2）→ 已有同族路由者先 → 小 index；≤limit 不动；`installed` 取自内核列出的 current（不是 set 自己持有的），与 Go 同 | 一致（确认）；publicRouteInterface 只在超限时才问，与 Go 同（确认） |
| IR4 | :144-200 loopback 只给 IPv4、源 127.0.0.1、优先级 0；接口优先级 `localInterfaceRoutePriority(link, loopback)`（:28-33）；每族源只算一次 | 一致；遍历顺序固定为 §170 定案（确认） |
| IR5 | :149-166 IFF_LOOPBACK 先判、否则 IFF_UP；无 loopback / 两条列举错误文字 | 一致（确认） |
| IR6 | :324-363 RTN_LOCAL、目的恰为集合前缀、优先级 0 或 0x53000000+自身 index；按族各列一次 | 一致（确认）；Go 靠 routeSelector 让内核过滤 table/protocol，这里用户态再滤一遍，等价 |
| IR7–IR9 | :81-137 删不再需要的（内核仍列出才删、否则只忘记；失败保留并 join）；相同则收养、不同则 REPLACE、缺则 EXCL；EEXIST 既不拥有也不报错；changed 与错误并存 | 一致（确认）；列出路由与期望比较用整结构相等（prefix/link/source/priority），同 Go `installed == route` |
| IR10 | :371-395 rtmsg 与 RTA_DST/PREFSRC/OIF/PRIORITY（0 也带）；族不符报 invalid | 一致（确认）；source 为 None 也报 invalid，Go 对零值 Addr 在 v6 前缀下会放过——期望路由的源恒有效，不可达分支（推断） |
| IR11 | :397-408 删请求无源、带优先级；ENOENT/ESRCH 视为已删 | 一致（确认） |
| IR12 | redirect_route.go:204-261 close 先删接口路由再删 loopback 路由；失败保留且不放用户槽；forget 前缀连带其接口路由；IsClosed 三者皆空 | 一致（确认读码） |
| IR13 | 特权 netns 用例（redirect_route_integration_test.go:32-110） | 本机 ignore，待 wip/ci privileged-tc（未见本提交的 dispatch run） |
| IR14 | netlink_dump.go:300-378 解码、route_linux.go:1355-1434 RouteGet（RTM_F_LOOKUP_TABLE + RTA_DST，取首条 RTA_OIF，错即 0） | 一致（确认读码） |

### 需修（给编码 3，中等）：列举不认 NLM_F_DUMP_INTR
- 上游 `ReconcileInterfaceRoutes` 注释（:77-79）与 `netlink_dump.go:26-28, :134-146`：内核标 NLM_F_DUMP_INTR 的 dump 不可信，「Nothing is removed on the word of an inventory the kernel reports as interrupted」——netlinkDump 每次尝试先 reset、最多 5 次，仍中断报 `network state kept changing while it was read`。
- 本提交 links / interface_addresses / local_protocol_routes 走 `core_ebpf_probe::default_iface::execute` → `probe::netlink::request_dump_datagrams(_strict)`，`git grep NLM_F_DUMP_INTR` 在 probe 中无匹配（确认）：中断的 dump 被当完整结果，IR8 可能把仍需要的已拥有路由删掉（下一轮再加回，推断）。同一路径也用于 RS/RN 的 `addresses` / `routes`（§170 已审时未提，此处一并记）。
- 建议：这些 dump 改走已移植的 `tc/src/netlink_dump.rs`（ND1–ND5，5 次重试 + begin 清空 + 中断报错，§第十八轮已审），或至少在 probe 解析里识别 DUMP_INTR 并整体失败；补一条「中断 dump → reconcile 报错且不删任何路由」的单测（夹具 ops 返回 Err）。
- 其余通过。CI：本提交尚无 wip/ci run（确认，runs 列表无 00b3028）；本机编码 3 报 tc redirect_route 41 过 / 3 ignored（转述，未复跑）。

## §176 第二十轮：审 A3 cgroup 程序加载 @854e5d1（1866217..854e5d1，P1–P13，cgroup_program.go）（机动-r20 第 2 段）

范围：新 `tc/src/cgroup_program.rs`（422 行）+ 测试 369 行、docs/cgroup-backend-plan.md 一行。对照 sing-ebpf 57b271b `internal/core/cgroup_program.go:15-330`、`cgroup_abi.go:97-103`。

| # | 对照 | 结论 |
|---|---|---|
| P1–P4 | :20-40 关闭→EBADF、需重建→该错误、已加载→EALREADY、端口 0、先写 control 失败清端口并 `update cgroup control map: …` | 一致（确认） |
| P5 | :288-330 updateCgroupControl：PolicyVector 14 个字段（HostIPv6 = enableIPv6 && …）、UDP_RELEASE_NOTIFY、IPv4 前缀/主机掩码、端口、TGID、标记最多 MAX_BYPASS_MARKS 但计数为全长、IPv6 前 8 字节 | 一致（确认）；`cgroup_ipv4_redirect` bits=0 → 掩码 0xFFFFFFFF、bits=32 → 0，与 Go `uint32(1<<(32-bits))-1` 在 int 上截断后的结果相同（确认推算） |
| P6 | :53-74、:129-181 变体 `findCgroupObjectVariant(direct_tgid, marks, sk_storage, coarse)` 与启用槽按槽序 | 一致（确认）；section 不依赖 coarse，P8 重载沿用同一 selections 与 Go `normalSelections` 等价 |
| P7 | :75-81 getpeername 任一开且失败 → 两者关、从头来 | 一致（确认） |
| P8 | :82-91、:196-200 coarse 不可用错误集（ErrNotSupported/EINVAL/ENOSYS/ENOTSUP=EOPNOTSUPP）→ reject udp_time、关 coarse、只重载一次 | 一致（确认） |
| P9 | :93-100、:183-194 release observer：reject、记 fallback reason、关读取器、改写 control、从头来 | 逻辑一致；**错误文字见下** |
| P10 | :101-115 direct TGID 回退 cookie 路径、端口非 0 才重写 control | 逻辑一致；Go 有 `if b.selfBypass != nil` 才回退，这里总调 `ops.fallback_direct_cgroup()`，生产实现须在无 self-bypass 时返回 Ok（推断，记给接线） ；**错误文字见下** |
| P11 | :41-45 最终 `load eBPF cgroup programs[: verifier rejected program: …]: …`，原因类取链中裸 errno | 一致（确认） |
| P12 | :118-126、:202-217 UDP 时 socket_release 程序与探测不符 → 关程序并拒绝 | 一致（确认）；Go 的 `incomplete cgroup program set` 分支在固定长度 9 的数组下不可达（推断） |
| P13 | :46-50 成功后 direct TGID 仍开 → verifyDirectCgroup | 一致（确认） |

### 需修（给编码 2，小）：E.Errors 文字
- sing `E.Errors` 的多错误文字是 `"(" + join(" | ") + ")"`，且展开嵌套并去重（sing 12cf03d common/exceptions/multi.go:15-31，确认）。仓库已有对应实现 `core_ebpf_runtime_core::cleanup::join_errors`（runtime-core/src/cleanup.rs:132-150，确认）。
- 本提交 P9 / P10 / `disable_udp_release_observer` 用 `format!("{} | {}")` / `join(" | ")` 手拼，缺括号、不去重、不展开：Go 为 `load eBPF cgroup programs: (ringbuf rejected | close ring)`，这里得 `…: ringbuf rejected | close ring`（p9/p10 单测断言的就是无括号文字，确认）。
- 建议：`disable_udp_release_observer` 返回 `Option<SingError>`（`join_errors([close, update])`），三处外层改 `join_errors([Some(load_err), Some(disable_or_cause)])`；p9/p10 期望改带括号；补一条「关读取器与改写 control 都失败 → `(load | close | update)` 三段展开」的单测。
- 其余通过。CI：本提交尚无 wip/ci run（确认）。

## §177 第二十轮：审 A3 PrepareCgroup 前置检查 @dbc0363（854e5d1..dbc0363，R1–R9）；批 35 预备合并记录（机动-r20 第 2 段，约 23:35 CST）

### dbc0363 `tc/src/cgroup_prepare.rs`（对照 sing-ebpf 57b271b cgroup_backend.go:152-213）
| # | 对照 | 结论 |
|---|---|---|
| R1 | cgroup_policy_runtime.go:12-25 五个容量 1..=1<<20（cgroup_abi.go:31），文字 `invalid eBPF <name> map capacity: <v>` | 一致（确认）；Go 遍历 map 字面量顺序随机，这里固定 tcp_redirect→…→socket_bypass，提交写了「决定 + NetProxy 不写容量 + 理由」，接受 |
| R2 | :160-165 + cgroup_netns.go:38-56 关→0；开→先探 helper、监听器 cookie 非 0 直接用、否则 SO_NETNS_COOKIE、0 拒绝；三段文字 | 一致（确认） |
| R3 | :166-169 bypass marks 在地址检查之前 | 顺序一致（确认） |
| R4/R5 | :170-187 先 Masked 再判族（IPv6 还拒 4in6）再 ValidateRedirectPrefix | 一致（确认） |
| R6 | :188-196 三条缺地址/无族错误，判定顺序 | 一致（确认） |
| R7 | :197-203、redirect_address.go:67-79 UDP 才算；<5s 拒、向上取整、>u32 拒；文字用 Go Duration 格式 | 一致（确认） |
| R8 | :204-207 LPM 门 scope "UID" | 一致（确认） |
| R9 | :208-213 空路径取 cgroup2 根 | 一致（确认）；之后的 memlock / validateCgroup2Mount（:214-220）不在本段，属下一段 |
- 错误分类（invalid/kernel）不改文字，不影响对齐（确认）。**dbc0363 通过**，无需修。CI：wip/ci/r20-cgroup-backend-1 run 52990784253（@dbc0363，读时在跑）。

### 批 35 预备（wip/integrate/batch35 = wip/ci/r20-batch35-pre @77fd9f2，基于 integrate/ebpf 99f725a）
- 顺序：快进 d390f47（快通道单独提交）→ e841940 D1 c610350 → 39cc27c B1c 245a5eb → 61c0a6b diag-extra bec4d60 → 77fd9f2 B5 c87854e（确认）。
- diag-extra 手解（§167 所列手解点全部命中）：`RuntimeView`/`Default`/`RuntimeParts`/`runtime_view`/`ListenerRuntime`/`view()`/listener `diagnostics_runtime`/S13 测试字面量取 B1d `udp`/`self_bypass` 与 diag-extra `tc_extra`/`sweep` 并集；文件头 N1–N8 与 S15 并存，「Not wired yet」只剩 cgroup selections、cgroup/shared UDP、udp.receive、cgroup 队列溢出、恢复以外的计数与样本、last error（确认）。
- 定案①落实：`append_backend_selections(target, prefix, states)` 为唯一入口，循环体调 `core_ebpf_tc::dataplane_prod::ebpf_backend_selection`；`diagnostics_tc_extra::{backend_selection, append_tc_selections}` 删除，`apply` 调入口传 `"tc."`；X2 断言不删，改经入口（`tc.attach` 键）测；A1 私有 `fallback_attempt` 保留——self-bypass 块自身的 attempts（diagnostics_snapshot.go:82）仍用它（判断，§167 建议删它时未计这处调用）（确认）。
- 顺带：c610350 的 d1 单测一行超 120 列，ext 不在 core-ebpf workspace（Cargo.toml exclude），CI fmt 不查；合并提交里一并 rustfmt（确认）。
- 预跑：本机 core-ebpf-config 267/0、`cargo fmt --all --check` 过、core-ebpf-tc 见队列；ext 本机无 core-src 编不了，以 run 52990869996（jobs=all）为准（确认）。

## §178 第二十轮：复审 B6 需修 @4091ab7（§172）；审 B6 B3 第二段 @a6bbba3（route_localnet 租约 L1–L9、恢复记录 R1–R8、生产 kernel P1–P4）（机动-r20 第 2 段，约 23:50 CST）

### 4091ab7（merge integrate/ebpf 99f725a）
- `SystemEnv::new(i: &Interfaces, maintenance)` 保留；唯一字面量在 `from_parts`，`shared_reconcile_failures` 默认 None；`counting_shared_failures(self, &Arc<AtomicU64>)` 只链在 Updater 更新轮（interfaces.rs:231）与 monitor 回调（:417），健康检查 `SystemEnv::new(i, None)` 不计数——与 §172 要求一致（确认读码）。**§172 需修已解决**。
- 与批 35 头 77fd9f2 试合：只有 `ext/src/interfaces.rs` 冲突（确认 merge-tree）：B1c 的 `SystemEnv.cgroup` 字段 / `new` 里 `cgroup: i.cgroup.clone()` / `update_cgroup_host_addresses` 与 B6 的 `shared_reconcile_failures` / `from_parts` / `shared_reconcile_failed` 三处，取并集即可：`from_parts` 增 `cgroup` 参数（或 `new` 里 `Self { cgroup: i.cgroup.clone(), ..Self::from_parts(..) }`），两个 trait 方法并存（推断，未实际编译）。

### a6bbba3
| # | 对照（sing-ebpf 57b271b runtime/） | 结论 |
|---|---|---|
| L1–L9 | sysctl_lease.go:37-172 键 FNV-64a、claim 有租约且读到 "1" 直接返回、先锁后 ensure、changed→"0"/持租约→沿用/首次→继承非 "-"、无则看恢复记录、record 失败 join restore、renew 先取新再关旧、失败且 changed 无租约 join forget+restore；release 末位且非 "-" 才 restore+forget 再关租约；列不出租约不恢复 | 一致（确认逐分支对读） |
| R1–R7 | localnet_restore.go:19-170 记录路由形状、回读 index、foreign 冲突、replace、recorded/forget/reclaim（非记录跳过、链路不在或优先级不符删、无他人租约才恢复再删、跨记录 join） | 一致（确认）；小差（非阻塞，推断）：Go reclaim 对 `restoreSharedRewriteLocalnet` 的 `os.ErrNotExist` 整体忽略（含写入时文件消失），这里只在读时 NotFound 返回 Ok，读后写前接口消失会报错——竞态窄，记录不改 |
| R8 | 记录路由请求/解码 | 读码一致（确认）；dump 只带 family、用户态过滤，与 routing_netlink 同法 |
| P1–P4 | shared_rewrite_dataplane.go:478-487、:627-729（clsact 半）、:651/:789 | 一致（确认）；P4 读错文字为 io::Error 已登记 |
- **a6bbba3 通过**。CI：wip/ci/r20-b6-dataplane-1 run 52991304563（@3bee976，读时在跑）。B6 入下一批条件：该 run ext/core-ebpf/privileged-tc 绿 + 合批时按上面并集解 interfaces.rs 后实际编译。

## §179 第二十轮：审 B5 第 5 步 @9d3c1d1（setupLocalRoutes SL1–SL4）；§175 定级修正（机动-r20 第 2 段）
- SL1 前缀选择 = redirect_route.go:39-46 + ipv6.go:5-15（IPv4 有则加；IPv6 需 local cgroup+localIPv6 或 shared rewrite+sharedIPv6，且已选前缀）（确认）；阶段门 `local_cgroup() || shared_rewrite()` 与 cause `configure eBPF redirect routes` 在 runtime-core start.rs:308/:331，对 lifecycle_start.go:113-117（确认）。SL2 失败原样返回不注册、SL3 依赖序在 process tracker 前、SL4 Close 后 IsClosed 才释放（redirect_route.go:55-64）（确认读码）。**9d3c1d1 通过**。
- **§175 定级修正**：`git grep ReconcileInterfaceRoutes` 在 sing-box e04d310 非测试代码中无调用（确认），9d3c1d1 也据此不调用。故 §175 的 DUMP_INTR 问题当前不可达，从「需修（中等）」降为「接线前必修（非阻塞）」：谁将来接入 reconcile（上游若跟进）时一并改走 netlink_dump.rs。B5 IR1–IR14 可随 B5 入批。

## §180 第二十轮：审 A3 cgroup 挂载 T1–T9 @d72f064、启动编排 D3 @f1dc222（机动-r20 第 2 段）
- T1–T9 对 cgroup_attachment.go:511-617、:41-50、:135-155，cgroup_getpeername.go:38-41，cgroup_maps.go:306-313：socket_release 先挂、LINK_CREATE→不可用错误集（ENOTSUP=EOPNOTSUPP）回退 legacy（允许替换 netd 占位）、getpeername 槽对链接或 legacy 的不可用错误都跳过、其他失败先 detach 再报 `attach eBPF cgroup programs: <kernel 名>: …`、UDP 清理未挂报 EINVAL；detach 逆序、链接关闭无论成败都遗忘、displaced 恢复失败保留、ENOENT/ESRCH 视为已拆（确认逐条）。
- 同 §176 的文字问题：`detach_programs` 多错误 `join(" | ")` 缺括号/不去重（Go `E.Errors`），并入 §176 给编码 2 的需修一起改用 `join_errors`（确认）。
- D3 `start_cgroup_data_plane`：监听器→prepare→publish+注册→`initialize_cgroup_host_addresses`→`LoadPrograms(selectedPort)`，与 lifecycle_start.go:272-290 同序（Go 这里也不调 Attach）（确认）；cgroup 后端 hook 注册在 cgroup 监听器 hook 之前、二者都在 TC hook 前，满足定案③并有 d3_* 单测断言顺序（确认读码）。定案④（释放读取器 join）尚未涉及。
- **d72f064 逻辑通过（文字随 §176 修）、f1dc222 通过**。CI：wip/ci/r20-cgroup-backend-2 run 52991543156（@f1dc222，读时在跑）。

## §181 第二十轮：审 B5 §175 修 @080c791+1327694；B6 B3 P5–P7 @f68c4e5、@23beedd；B6 合并残留修 @bb8be96（机动-r20 第 3 段，约 00:00 CST）

### 080c791 + 1327694（B5）
- RS/RN 的 `addresses`/`routes` 改走 `delivery_netlink::netlink_dump`（对 core/netlink_dump.go:57-87 `netlinkDump`：NLM_F_DUMP_INTR 重试、五次仍中断则报错），删掉自带的 `dump()`/`NLM_F_DUMP`、`RTM_NEWADDR`；`core_dump` 返回 `KernelError` 以便按 errno 判 ENOENT（确认读码）。
- `routes` 在给定 table 时把 ENOENT 当作空：对 netlink_dump.go:236（dumpRoutes，表随首条路由创建）与 :412（listRoutesWithHandle，ENOENT/ENODEV 皆为空）。差异（非阻塞，推断）：Rust 请求头只带 family、table/protocol 在用户态过滤（与 routing_netlink 同法），内核不会因表不存在回 ENOENT，此分支实际不可达但无害；Go 的 ListRoutes 走 vishvananda handle，中断时不重试直接报错——Rust 重试后再报错，更保守、结论一致。
- 新单测 `ir8_interrupted_inventory_removes_nothing`：路由清单或地址清单中断 → reconcile 报错、不删不遗忘、仍持有（对 redirect_route_interface.go:77-80、:90-92）（确认）。
- **§175 已修**（原定级已降为接线前必修，此次一并落实）。**080c791、1327694 通过**。CI：wip/ci/r20-b5-routeset-1 run 52991849887（@1327694，全量，含 00b3028/9d3c1d1；读时 concordd/panel 绿，其余在跑）。

### f68c4e5（B6 P5–P6）
| # | 对照（sing-ebpf 57b271b runtime/api.go） | 结论 |
|---|---|---|
| P5 | :304-309 `NewSharedPacketRewriteRuntime` 优先级 0 → `DefaultTCPriority`（=1，dataplane_prod.rs:78 与 config 同值） | 一致（确认） |
| P6 | :273-281 状态四字段；:343-357 `BackendClosed = closed \|\| backendClosed`；:332-339 `IsClosed`；:311-318 `Backend` | 一致（确认）；Go nil 接收者分支（返回 Closed+BackendClosed）在 Rust 无对应，不需要 |
- 命名 `runtime_state` 与 `SharedDataPlaneOps::state` 的二元组区分，合理（确认）。**f68c4e5 通过**。

### 23beedd（B6 P7）
- `SharedPacketRewriteHookFns`：四个钩子皆 `Option`，对 api.go:289-294 的 nil func；PrepareBackend 缺失 → `None`（缺工厂，由 plane 报错），其余缺失跳过（对 shared_rewrite_dataplane.go:129-182、:269-275）（确认读码）。
- 接线注意（非阻塞，推断）：Go 注释保证 Purge/Ready/Warn 在释放运行时锁后调用、可回调运行时；Rust 版由持有 `&mut` 的调用方驱动，钩子内不能回调同一 runtime——接线（ext）时钩子只发消息/置标志，由所有者在调用返回后处理，否则会借用冲突或死锁。
- **23beedd 通过**。

### bb8be96（B6）
- 删去 4091ab7 合并在 `counting_shared_failures` 后留下的多余 `}`（run 52991304563 core-ebpf-ext 失败原因，与编码 1 说法一致，推断未读日志全文）。**通过**；B6 以 run 52992096109（wip/ci/r20-b6-dataplane-2 @299a61f）ext 绿为准。

## §182 第二十轮：A3 cgroup 后端合审 854e5d1..e3d4279 + f9bd6d0（P1–P13、R1–R9、T1–T9、D3、TP1–TP4、§176/§180 文字修）；CI 52992405153（机动-r20 第 5 段，约 23:55 CST）

范围：wip/feat/r19-cgroup-backend 1866217..f9bd6d0，10 文件 +2257/-7。P/R/T/D3 已分别在 §176/§177/§180 审过，本节只复核其后改动，重点审新提交 e3d4279（tc `cgroup_attach_prod.rs`，生产 `CgroupAttachOps`）与 f9bd6d0（§176/§180 需修）。对照 sing-ebpf 57b271b、cilium-ebpf 862b60f、sing `common/exceptions/multi.go`。

### 854e5d1 / dbc0363 / d72f064 / f1dc222（复核）
- e3d4279、f9bd6d0 未改 P/R/T 的判定逻辑与 D3 启动顺序（`git diff` 确认，ext/src/executor.rs 自 f1dc222 后未动）；§176 P1–P13、§177 R1–R9、§180 T1–T9/D3 结论维持（确认）。

### f9bd6d0（§176/§180 需修）
- `disable_udp_release_observer` 返回 `SingError` = `join_errors([close, update])`，对 cgroup_program.go:183-194 `E.Errors(closeErr, updateErr)`（确认）。
- :97 `E.Errors(err, disableErr)` → `join_errors([load, disable])`，disable 为多错误时按 parts 平铺（对 multi.go:24-38 ExpandAll+UniqBy）（确认）。
- :106 `E.Errors(err, E.Cause(fallbackErr, "activate cookie-based self-bypass fallback"))` → Cause 先拼成单串再 join，Cause 不展开，与 runtime-core/src/cleanup.rs `cause` 注释一致（确认）。
- :111 `E.Errors(err, updateErr)`（确认）。
- `detach_programs` 返回 `SingError`，逐个错误累积后一次 `join_errors`，等价于 cgroup_attachment.go:596/:614 的 `detachErr = E.Errors(detachErr, err)` 迭代折叠（每次都展开，结果相同）（确认推算）。`attach` 里 `let _ = detach_programs(...)` 对 :556/:562 `_ = b.detachProgramsLocked()`（确认）。
- trait 文档补 `fallback_direct_cgroup` 无 self-bypass 时返回 Ok（:104）。目前仍无 `CgroupProgramOps` 生产实现，落实留到写实现时（推断，同编码 2 说法）。
- 单测：p9 `(ringbuf rejected | close ring)`、`p9_disable_errors_expand_and_dedup`（三段展开、单个不包、同文去重）、p10 带括号与 :111、t8 带括号与 `t8_detach_errors_join_like_sing`（确认读码）。
- **f9bd6d0 通过，§176、§180 关闭。**

### e3d4279（TP1–TP4，生产 attach/detach）
| # | 对照 | 结论 |
|---|---|---|
| TP1 | cgroup_backend.go:48-58 `cgroupProgramDefinitions` 的 attachType；uapi `enum bpf_attach_type`：INET4_CONNECT 10、INET6_CONNECT 11、UDP4/6_SENDMSG 14/15、UDP4/6_RECVMSG 19/20、INET4/6_GETPEERNAME 29/30、INET_SOCK_RELEASE 34；名字对 cilium attachtype_string.go | 一致（确认逐个） |
| TP2 | loader.go:179-237 `attachProgramRawWithMode`：先 `BPF_F_ALLOW_MULTI`；非 `cgroupMultiAttachUnavailable`（:239-243，EINVAL/EPERM/ENOTSUP=EOPNOTSUPP/524）→ 直接返回；`QueryPrograms` 成功且非空 → `ErrCgroupHookOccupied`；查询失败保留历史回退 → 无标志 attach | 判定一致（确认），`legacy_next` 单测覆盖四分支 |
| TP3 | :208-221 `replacePassThrough`：拦截后端 Attach 传 true（cgroup_attachment.go:546），这里按 false 处理，`restore_displaced` 恒 Ok | 与上游有意不同，已写「决定 + NetProxy 默认 TC 数据面 + Android 15+ 启用 cgroup 前须移植 cgroup_netd.go」，接受为决定（确认文档在 cgroup-backend-plan.md 第 3 项） |
| TP4 | cgroup_attachment.go:535-542 链接、:578-617 拆除；cilium link/link_other.go:60 `AttachRawLink`、program.go:78-104 `RawDetachProgram` | 逻辑一致（确认）；特权 tp4 在 CI run 52992405153 privileged-tc 作业 `tp4_privileged_attach_and_detach ... ok`（确认读日志） |
- bpf_attr 偏移：PROG_ATTACH(target@0/bpf_fd@4/type@8/flags@12)、PROG_QUERY(target@0/type@4/prog_ids@16/prog_cnt@24)、LINK_CREATE(prog@0/target@4/type@8)、测试 PROG_LOAD(expected_attach_type@68) 与 uapi 布局一致，72 字节覆盖（确认）。

#### 需修（给编码 2，小）：cilium 包装文字
- `wrap("can't attach program", …)` 用于 multi 失败与 exclusive 失败两处，但 cilium `RawAttachProgram` 包装是 `attach program: %w`（cilium link/program.go:65，确认）；只有 detach 是 `can't detach program: %w`（:104）。Go 实际文字：`attach eBPF cgroup programs: <kernel 名>: attach program: invalid argument`，这里得 `…: can't attach program: invalid argument`。→ 两处改 `"attach program"`；补一条文字单测（例如对 `wrap` 或 legacy 失败路径断言前缀）。模块注释「推断 from cilium」一句同步改成确认的出处。
- 非阻塞（推断，可同修）：
  - 占用报错 owner 只写 `id=N`；上游 `describeCgroupProgram`（loader.go:28-39）能取到程序名时写 `id=N name=X`（`BPF_PROG_GET_FD_BY_ID` + `BPF_OBJ_GET_INFO_BY_FD`）。诊断文字差异，不影响判定。
  - `prog_query` 用定长 64 的 id 缓冲；挂了 >64 个程序时内核回 ENOSPC，Rust 走「查询失败→exclusive」，上游 cilium `QueryPrograms`（link/query.go 先取 count 再分配）会报占用。实际挂满 64 个极少见。
  - multi 失败为不可用之外的 errno 时仍多发一次 PROG_QUERY（上游短路），无害。
  - cgroup-backend-plan.md 第 3 项「⬜ 其余」清单仍列着已移植的 Attach/detachProgramsLocked/legacy 回退，文字过时。
- **e3d4279：TP1/TP2/TP4 逻辑通过，TP3 决定接受；需修文字一处（小，不阻塞入批，但须在接线前修）。**

### CI
- wip/ci/r20-cgroup-backend-3 run 52992405153（@e3d4279，全量）：core-ebpf、ext、concordd、privileged-tc、panel 五绿，core 在跑（23:55 读）（确认）。f9bd6d0 尚无 wip/ci run（确认，编码 2 未 dispatch）；改动只在 tc，本机 `cgroup_` 36/0/1 ignored（编码 2 报告，推断未复跑）。

## §183 第二十轮：复核 B5 §175 修 @080c791+1327694（RN10）；CI 52991849887（机动-r20 第 5 段）

说明：这两个提交 §181 已审并通过；本节按派工再读一遍码，补上 §181 标为推断的两处，并更新 CI。

- RS/RN `addresses`/`routes`、IR 的 `links`/`interface_addresses`/`local_protocol_routes` 全部经 `core_dump` → `delivery_netlink::netlink_dump::netlink_dump`（tc/src/redirect_route_netlink.rs:378-396），`begin` 回调清空已收集项，对 core netlink_dump.go:57-87 `netlinkDump`（每次尝试重新收集、NLM_F_DUMP_INTR 重试）（确认读码）。
- 中断五次的报错 `network state kept changing while it was read`（netlink_dump.go:35 `errNetlinkDumpInterrupted`）、begin 次数与 1/2/… ms 退避由 tc/src/netlink_dump.rs `nd2_retries_interrupted_dumps` 覆盖；`ir8_interrupted_inventory_removes_nothing` 在假 ops 层注入列表失败，验证 reconcile 不删、不遗忘（redirect_route_interface.go:77-80、:90-92）。两层合起来覆盖了「中断 dump → 整体失败 → 不删路由」（确认；§181 中「中断即失败」由此从推断改为确认）。
- `addresses` 以 index 0 dump：上游 dumpAddresses(family, 0) 的 ENODEV→空只在 index≠0 时适用（netlink_dump.go:427-436），这里不处理 ENODEV 正确（确认）。
- `routes` 给定 table 时 ENOENT→空，对 :236；请求只带 family，内核不会因表不存在回 ENOENT，此分支不可达但无害（推断，同 §181）。
- 1327694 只删未用常量 `RTM_NEWADDR`（确认）。
- **080c791、1327694 通过（维持 §181），§175 已关闭。**
- CI：wip/ci/r20-b5-routeset-1 run 52991849887（@1327694，全量）core、core-ebpf、ext、privileged-tc、concordd、panel 六作业 success，build in_progress（23:57 读）（确认）。build 出结果后按 ck-cgi14 读 VERDICT 即可决定 B5 是否随下批（推断）。

## §184 第二十轮：审 udp-recovery bb91ebd+26f7c9f（UDPRecoveryScheduler UR1–UR19、释放读取器 RL1–RL5、定案④）；CI 52992668949、52993848047（机动-r20 第 5 段，约 00:00 CST）

范围：wip/feat/r20-udp-recovery 1866217..26f7c9f，config 新增 `udp_recovery.rs`（1276 行）+ 测试 788 行、`udp_release.rs` 309 行，`cgroup_network.rs` +52。对照 sing-ebpf 57b271b `runtime/udp_recovery.go:171-711`、`runtime/udp_destroy.go:15-82`，sing-box e04d310 `protocol/ebpf/lifecycle_start.go:464-484`、`cgroup_recovery.go:12-94`、`lifecycle_close.go:109-127`、`diagnostics_snapshot.go:252-256`。

### bb91ebd（UR1–UR19）
| # | 对照 | 结论 |
|---|---|---|
| UR1 | udp_recovery.go:257-295 默认值（30 s / 1024 / 1024 / 100 ms / 10 s / 10 s / 1 s / destroy 30 s；SweepBudget 只在 0 时替换）；cgroup_recovery.go:12-24 MaxIdle 30 s + EnableDestroyNotifications | 一致（确认） |
| UR2 | :110-169 JSON 30 个名字：四处 rename（released_socket_candidate_duplicates、destroy_loss_incidents、destroy_queue_overflows、destroy_reader_failures）+ 三个 omitempty 字符串；`kernel_event_drops_known` 初值 false | 一致（确认逐个对 json tag；单测断 27 键 + reclaim_backend） |
| UR3 | :171-180 sweep 计数 | 一致（确认） |
| UR4 | :182-221 reclaim：退避窗口内不调后端、返回 Complete+存储的 skip 原因；liveness/scanned 先累加；not_required 清退避并 leave pressure；其他 skip 计数、存原因、`min(max(fb, 2·d), max(fb, 5min))`、重置 traversal；扫描清退避并计数 | 一致（确认） |
| UR5 | :223-246 投影 `entries + reclaims·interval/elapsed`（interval=watchdogNS，≤0 用 fallback），封顶 capacity，70/50/3 滞回 | 一致（确认）；u128 防溢出比 Go 更稳 |
| UR6 | :300-331 Start：只一次、stop 后不可再启；event-driven 设 cgroup_release/watchdog/队列并把 pendingExpiry 变 wake；否则 socket_diag、fallback 间隔、丢 pending | 一致（确认） |
| UR7 | :356-384 Enqueue：stopped 或无队列 → false；满 → 计 overflow、hook(now)、RequestSweep | 一致（确认） |
| UR8 | :386-432 合并唤醒；sweep/reader 唤醒只在 event-driven；ReaderFailed 总计数；RequestExpirySweep 启动前存 pending、stopped 后丢 | 一致（确认） |
| UR9 | :333-351、:460-472 Stop：join worker 后清队列/wake/pending；并发第二个 Stop 等 `finished`；watchdogNS 归 0 | 一致（确认）；start 释放锁后才存 handle，若 stop 插在中间则 handle 为 None，靠 `finished` 等待，不死锁（确认推算） |
| UR10–UR15、UR18 | :545-711 runEventDriven：事件入截止堆（满则 deadlineOverflow+followup+sweep）；sweepWake/expiryWake/continuation/lossFollowup/readerError/fallback/timer/watchdog 各分支；`scheduleLossFollowup` :571-585、`runSweep` :592-634（关闭后端清 pass 状态、未完成等 continuation、完成后按 latestFollowupDue 重臂/挂起）；删除失败且后端未关 → debug + continuation；watchdog 读 drop 计数、失败标 unknown、变化 → followup+sweep；从不 reclaim | 逐分支一致（确认读码）；`after()` 对 `max(delay, 1ms)`；堆按 deadline 最小、同值按入队序（Go heap 不稳定，Rust 更确定，无害） |
| UR16 | :474-543 runFallback 维护：sweep → 有 reclaimer 且 sweep 成功才 reclaim；complete 取与；pressure = reclaimPressure && 未 skip；job.Finish | 一致（确认）；`maintenanceJob` :539-543 参数（Watchdog=fallback、Continuation=Cooldown=continuation、Pressure、MaxFailures 5）由 `config.maintenance()` 提供（推断，未逐字段核） |
| UR17 | udp_destroy.go:28-82 + :482-519：关/不支持/打开失败存原因；打开 → sock_diag_destroy + destroy watchdog；cookie 计数、reclaimed 计数、成功则跳过维护；失败 → 停源、存原因、回 socket_diag 与 fallback 间隔；ENOBUFS(105)/EMSGSIZE(90) 计 loss 并唤醒；cookie 队列满计 overflow+loss | 一致（确认）；读线程在 cancelled 时退出、worker 先 `reader.close()` 再 join，对 Go `context.AfterFunc(ctx, closeReader)` + `<-done`（确认） |
| UR19 | sing-box cgroup_recovery.go:24-31 hooks（`<op>: <err>`、overflow 计数 + 最新纳秒时间）；diagnostics_snapshot.go:252-256 计数照抄、时间非 0 才填 | 一致（确认） |
- 文档里写明的两处差异（select 随机 → 固定顺序、ticker 相位 → 处理时刻 + 间隔）可接受，同 §170 定案②「遍历顺序固定」（确认）。另：一次 step 里所有事件共用同一个 `now`（Go 每个事件各自 `time.Now()`），截止时间最多差一次唤醒的处理时长，可接受（推断）。

### 26f7c9f（RL1–RL5、定案④）
| # | 对照 | 结论 |
|---|---|---|
| RL1 | lifecycle_start.go:465-468 只在 `ringbuf` 模式起读取线程，并计入 wait group | 一致（确认）；backend==nil 分支由调用方类型保证 |
| RL2 | :480-481 先 `udpNat.ReleaseSocket(cookie)` 再 enqueue | 一致（确认，rl2 断顺序） |
| RL3 | :472-478 `os.ErrClosed`/EOPNOTSUPP 静默结束；其他 → Warn `read cgroup eBPF UDP socket-release event: <err>` + `signalCgroupRecoveryReaderError` 后结束 | 一致（确认） |
| RL4 | lifecycle_close.go:114-120：stopScheduler → backend.Close → `cgroupReleaseWait.Wait()` → IsClosed | **定案④满足**：`close_cgroup_backend_owner` 在 `backend.close()` 后、`is_closed()` 前调 `wait_release_readers`，rl4 用日志断言 `scheduler stopped → backend closed → reader ended → is_closed`（确认） |
| RL5 | cgroup_recovery.go:60-94 enqueue/sweep/reader-failure 转给正在运行的调度器，无调度器时丢弃 | 一致（确认）；`ExpirySweeper` 新增三个默认方法，编码 2 已有实现者不受影响（确认） |
- 锁：`scheduler()` 在槽锁内只克隆 Arc，转发在锁外；`wait_release_readers` 用 `mem::take` 取出句柄后释放锁再 join，读取线程在 join 期间仍可进槽锁，不会死锁（确认读码）。`slot.start` 在槽锁内调 `scheduler.start`，对 Go 在 `cgroupRecoveryAccess` 内 Start（:33-45）；调度器 start 不取槽锁（确认）。

### 非阻塞（推断）
- `thread::Builder::spawn(..).expect(..)` 三处（recovery worker、destroy reader、release reader）在线程创建失败时 panic，Go 的 goroutine 不会失败。守护进程里建议接线时改成返回错误/记 warn 并按「未启动」处理；不影响当前移植的行为对照。
- 生产接线未做：仓库里除本模块单测外没有调用 `UdpRecoveryScheduler::new` / `start_cgroup_udp_release_reader` / `cgroup_recovery_hooks`（`git grep` 确认）；需等编码 2 的 cgroup 后端实现 `UdpRecoveryBackend`/`UdpReleaseSource` 后在 ext 接（`udp_timeout > 0` 门控、`mode == "ringbuf"`、快照 `overflow.apply`）。
- 合并：26f7c9f 与 wip/feat/r19-cgroup-backend@f9bd6d0、wip/integrate/batch35 各自 `git merge-tree` 无冲突；零 Go（确认）。依赖 cgroup 线（基于 1866217），须在其后合（推断，同编码 3）。

- **bb91ebd、26f7c9f 通过，无需修；定案④满足。**
- CI：wip/ci/r20-udp-recovery-1 run 52992668949（@bb91ebd）五绿、core 在跑；wip/ci/r20-udp-recovery-2 run 52993848047（@26f7c9f，全量，本段 dispatch）panel 绿、其余在跑（00:00 读）（确认）。

## §185 第二十一轮：审 B6 P8 @3b56223、cgroup §182 文字修 @f31ff30；批 35/36 合并记录；待读 run 五个（机动-r21，约 01:00 CST）

### 3b56223（B6 P8，共享改写 map 容量）
| # | 对照 | 结论 |
|---|---|---|
| P8 常量 | sing-ebpf 57b271b internal/core/cgroup_abi.go:22-24 `SharedPacketRewriteProxyCapacity` 32768 / `SharedPacketRewriteBypassCapacity` 16384 / `CompactSharedPacketRewriteBypassCapacity` 8192 | 一致（确认逐个） |
| P8 默认/紧凑 | cgroup_abi.go:123-135 `DefaultSharedPacketRewriteMapCapacity` / `CompactSharedPacketRewriteMapCapacity`（Proxy 都是 32768，只 Bypass 不同） | 一致（确认） |
| P8 选择 | sing-box e04d310 protocol/ebpf/shared_rewrite.go:47-58 `newSharedRewrite`：`runtime.GOOS == "android"` 用紧凑；:70-78 `effectiveSharedPacketRewriteMapCapacity`：无 bypass flow cache → Bypass=1，Proxy 不变 | 一致（确认）；`p8_map_capacity` 覆盖 2×2 四种组合 |
- 调用方须按 shared_rewrite.go:51-54 算 `bypass_flow_cache` = `sharedBypassRules.ruleSets` 非空 ∨ Include/ExcludeSourceCIDR 非空 ∨ Include/ExcludeMACAddress 非空；目前 `shared_map_capacity` 只有单测调用（`git grep` 确认），接线时补一条断言这四个来源的用例（非阻塞，推断）。
- 模块注释表 P8 行插在 P7 与 P6 之间，顺序小瑕疵，不改。
- **3b56223 通过。**

### f31ff30（§182 需修：cilium attach 包装文字）
- 两处 legacy attach 失败（multi 失败且非不可用、exclusive 失败）改用 `ERR_ATTACH_PROGRAM = "attach program"`，对 cilium-ebpf link/program.go:65 `fmt.Errorf("attach program: %w", err)`；detach 仍是 :104 `can't detach program: %w`（确认读上游）。Go 实际文字 `attach eBPF cgroup programs: <kernel 名>: attach program: <errno>` 现可对上（确认推算）。
- 新单测 `tp5_attach_detach_error_texts` 断言两个前缀与 errno 保留；模块注释改为确认出处（确认）。
- 差异（非阻塞，推断）：cilium 在 PROG_ATTACH/DETACH 失败时先跑 `haveProgAttach()`（link/program.go:62、:101），内核不支持 BPF_PROG_ATTACH 时返回特性错误而非包装错误；Rust 不做此探测。BPF_PROG_ATTACH 自 4.10 起可用，NetProxy 目标 Android 内核都满足，文字差异实际不可达，记录不改。
- §182 其余非阻塞项（占用报错只写 `id=N` 无 `name=`、`prog_query` 定长 64、多余一次 PROG_QUERY、cgroup-backend-plan.md 第 3 项「⬜ 其余」文字过时）f31ff30 未涉及，仍开着（确认 diff 只动 cgroup_attach_prod.rs）。
- **f31ff30 通过，§182 需修关闭。**

### 批 35（机动-r21）
- run 52991849887（wip/ci/r20-b5-routeset-1 @1327694）build：cgi 68/14，失败集合 = MIGRATION.md 登记 14 项，daemon 131/0，其余 10 个 suite 全绿 → ck-cgi14 VERDICT OK（确认）。按派工把 B5 @1327694 合入 wip/integrate/batch35：fdbff54 = 77fd9f2 + merge 1327694。
- 冲突只在 `ext/src/executor.rs` 的 `StartState`：批 35 已有的 `listener_name`/`lookup_counters`/`conn_warnings`/`udp_stats` + `tc_accept_runtime()`，与 B5 SL 的 `redirect: Option<RedirectPrefixes>` 字段，取并集（确认）；B5 的 `StartState` 字面量在 listener.rs:67 已带 `redirect: None`。tc 本机 `cargo test --release -p core-ebpf-tc --no-run` 通过（确认）。
- 预跑 run 52999125361（wip/ci/r21-batch35-1 @fdbff54，jobs=all）：七作业全 success；build daemon 141/0、cgi 68/14 = 登记 14 项（ck-cgi14 VERDICT OK）（确认）。00:46 CST 快进推 integrate/ebpf 99f725a → fdbff54；PR run 53002348271 自动起（读时在跑）。**批 35 已推入。**。

### 批 36 预备（基于 fdbff54）
- 6f8faf4 merge FlowMeta @141eb69（0006 + F1–F5 + ci 0006 单测步）：无冲突；`TcConnDeps` 两处字面量（executor.rs `start_tc_accept_loops`、tc_conn.rs 单测）都已带 `owners`（确认 grep），本批未见 E0063 源。
- db083ca merge B6 @3b56223：`ext/src/interfaces.rs` 四处冲突，按 §178 的并集方案解：`Interfaces` 同时有 `shared_reconcile_failures` 与 `cgroup`/`cgroup_recovery`；`SystemEnv::from_parts(fakeip, warnings, cgroup, maintenance)` 为唯一字面量，`new` 传 `i.cgroup.clone()`；`update_cgroup_host_addresses` 与 `shared_reconcile_failed` 并存；monitor 回调 `SystemEnv::new(..).counting_shared_failures(..)` + `i.network_resets()`。另补 executor.rs 单测 `interfaces()` 字面量缺的 `shared_reconcile_failures`（合并才出现的 E0063，确认读码）、interfaces.rs 单测 `from_parts` 多一个 `None`。
- 5de9542 merge cgroup @f31ff30、3976166 merge udp-recovery @26f7c9f：无冲突（确认）。零 Go（确认）。
- 本机：tc/config/selfbypass `--no-run` 通过（确认）；预跑 run 52999724227（wip/ci/r21-batch36-1 @3976166，jobs=all）：core、core-ebpf、privileged-tc、concordd、panel、build 绿，build ck-cgi14 VERDICT OK（daemon 141/0、cgi 68/14）；core-ebpf-ext 读时在跑（run 52999724227 ext 读时在跑，00:50 CST）。批 36 未推，等 ext 结果与批 35 的 PR run 跑完（推断：此时推会取消 PR run）。。

### 待读 run（全部 jobs=all，七作业 success；build 经 ck-cgi14 VERDICT OK：cgi 68/14 = 登记 14 项、daemon 131/0）（确认）
- 52991543156（wip/ci/r20-cgroup-backend-2 @f1dc222）、52992405153（-3 @e3d4279）、52995684656（-4 @f31ff30）——cgroup 线；§180/§182 的「读时在跑」更新为全绿。
- 52992668949（wip/ci/r20-udp-recovery-1 @bb91ebd）、52993848047（-2 @26f7c9f）——udp-recovery；§184 的「读时在跑」更新为全绿。

### 预审（编码线本轮新提交，未入批 36，未见 wip/ci run 与队列登记）
#### cgroup 2e539de（A3 MP1–MP10，prepareCgroupMaps + PrepareCgroup 去 sk_storage 重试）
- MP1 清 fallback reason（cgroup_maps.go:50-52）、MP2 对象变体（:95-104 loadCgroup/Storage/StorageCoarse）、MP3 ringbuf 探测与 `ringbuf_unsupported`（:118-125）、MP4 ringbuf 建 map 失败拒绝记录 + 去 events 重试（:136-146，判定 `cgroup_release_observer` = socket_release ∧ ringbuf ∧ ¬failed，与 Go 的 `overrides[events].mapType == RingBuf` 等价）、MP5 self-bypass 缺失/克隆失败（:151-157）、MP6 `validateCgroupUDPCleanupMaps`（:238-260，文字逐字）、MP7 reader 打开失败拒绝并删 events（:166-177）、MP9/MP10 sk_storage 重试与 EPERM explain / ENOMEM+memlock join（cgroup_backend.go:292-312）——一致（确认逐段对读）。
- 小差（非阻塞，推断）：Go 克隆后关旧 map 失败直接返回 closeErr（:158-161），trait 只表达克隆失败；Go 只在 `selections != nil` 时改 Probed（:118），Rust 总写 `udp_release_probed`。
- **2e539de 通过。**
#### B6 3904623（BL1–BL12，共享改写对象加载与 map 填充）
- BL1/BL2 15 个 map 的内核名/类型/容量/标志与 metadata 对 shared_network_backend.go:258-283 逐行一致；BL3 回退 bypass 树 :336-351 一致（合进一次 maps load 的决定已写）；BL4 程序名 program_name.go:52-54；BL6 `eBPFBackendOperationError` 文字（bpf_runtime.go:36-59）与 EPERM/ENOMEM 分支（:150-162）；BL8 顺序（检查→memlock→load→源 CIDR→源 MAC→populateCompiledPolicyMaps→初始 bypass 计数→`initialize shared-network control`→ICMP）与 shared_network_policy_runtime.go:14-89 逐行一致（确认）。BL12 Close 只读了主干（推断）。
- 小差（非阻塞，推断）：Go 用 `errors.As` 取链上**第一个** errno 再判是否具名，Rust 按具名表顺序找链上任一具名 errno；链上同时有非具名与具名 errno 时（多错误合并才会出现）文字不同。ICMP echo reply 按 TC 侧 N2 拒绝=决定。
- **3904623 通过**；两提交入批前须有 wip/ci all 绿 + 队列登记（批 37）。

## §186 第二十二轮：批 37 整批审查（B6 至 bf8315c、cgroup 至 93171ac、udp-recovery 至 59a3479、flowmeta-udp d384026、selfbypass-join 2c61734）（机动-r22，约 01:40 CST）

基线：sing-box e04d310、sing-ebpf 57b271b、sing 12cf03d（仓库外参照，完整 SHA fetch）。2e539de（MP1–MP10）、3904623（BL1–BL12）已在 §185 预审通过，本节不重复。

### B6（3b56223..bf8315c）
- **4a2a272 BL7**：release.yml core 作业 `build --bin shared_network` 并拷 `shared_network.o` 进 `CORE_EBPF_TC_OBJ_DIR`（tc/build.rs 视为可选）；新测 `bl_plans_fit_the_built_in_object` 用内置对象跑 maps/programs 两个计划，缺对象时打印 skipped 返回（与既有内置对象测试同一写法，非跳过求绿，推断）。**通过**。
- **21900c4 BL13–BL16**：对 shared_network_policy_runtime.go:91-250 逐段读：BL13 先 `checkLPMTriePolicyCompatibility("shared-network bypass CIDR")` 再每族容量（`exceeds eBPF map capacity` 归 invalid，其余归 LpmRefused）、`requireUsableLocked`、`replaceDualStackCIDRPolicy(…, "shared-network ", "bypass CIDR")`，回滚失败 → `invalidateLocked("bypass CIDR policy")`；BL14 记录/计数/flags 先改后发布，发布失败全部放回并以 `"bypass CIDR"` 名回滚 maps，回滚失败 `E.Errors(err, E.Cause(rb, "rollback bypass CIDR maps"))` 再 invalidate；BL15 host 同构（`host` / `host address` / `rollback host address maps`）；BL16 读记录计数——一致（确认）。Go `UpdateHostAddresses` 对 nil backend 先返回 closed，Rust 无 nil 概念，非 nil 时顺序（编译+容量 → usable）一致（确认）。**通过**。
- **fed1e72 K2**：shared_rewrite.go:47-200 对读：`newSharedRewrite` 的 bypass flow cache 五个来源与 P8 选择、`Start`（先 listeners，失败 join closeListeners；新 runtime 设为数据面后 Reconcile，失败 join Close；janitor；无 backend 记 `shared_waiting`）、`prepareBackend` 配置九字段（IPv6 前缀只在 sharedRewriteIPv6Enabled 时给）、starting policy/更新失败 join backend.Close、`sharedRewriteReady`（无数据面或未 Enabled 直接返回）、`Close`（停 janitor → take → 仍开则放回并只返回该错或 `shared packet-rewrite runtime remained open after close`）、`IsClosed`——一致（确认）。ext `reclaim_shared_rewrite_localnet` 接到 initialize（localnet_restore.go:124-136）（确认 diff）。
  - 小差（非阻塞，推断）：`shared_active` 字段以字符串对列出，`attachments` 用 Rust `{:?}` 格式（`["wlan0"]`）而 Go 结构化事件是 JSON 数组；只影响 debug 日志文字。
- **bf8315c K3**：`kernelRuntimeHooks`（shared_runtime.go:19-28）四钩子：PrepareBackend 原样，其余三个只入队 `SharedHookEvent`，由 `handle_hook_event` 在持有者线程执行（purge 仅在有 UDP NAT 时调用 = `(*udpNATService)(nil).Purge` 空操作；warn 文字 `purge shared packet-rewrite state for <n>: <e>` 经 janitor 限流器）——文字与分支一致（确认）。
  - 偏离（已登记的决定，推断）：Go 钩子同步执行，入队后 `Ready` → janitor 启动会晚于 runtime 回调返回；消费循环尚未接线（编码1 剩余项），接线时须保证事件不会在 Close 之后再触发 `ready`（Close 后数据面为 None，`ready` 首行即返回，现实现已安全，确认读码）。
- **B6 小结：4a2a272、21900c4、fed1e72、bf8315c 通过。** §185 风险仍在：ext `StartSharedRewriteDataPlane` 仍 not_wired；`shared_map_capacity` 的四来源断言用例待接线时补。

### cgroup（f31ff30..93171ac）
- **e16de32 AY1–AY8 / a606d8f**：aya 建 map 与加载 cgroup 程序；a606d8f 让 map 计划带一个只解析不加载的 connect4（aya 不认 `cgroup/*_cookie` 段），偏离已写入模块文档（推断合理：只为通过 aya-obj 解析，不进内核）。e16de32 的 `ay_privileged` 据编码2 报告在 CI 真跑过（run 53001818238 privileged-tc 作业绿为确认，其中是否含该用例未逐行核，推断）。**通过**。
- **24ffd8a O1–O9**：模块行为表逐条对 cgroup_attachment.go:157-497：槽位名 `@sing-ebpf-cgroup-<dev hex>-<ino hex>`（:239-246）、16 槽耗尽文字（:219-236）、LOCK_EX|LOCK_NB → EWOULDBLOCK 走共享锁、5 ms 重试 2 s 后 EBUSY 文字（:162、:179-211）、/proc/locks 外来持有者判定（:286-316）、程序名槽位解析（:332-349）、可回收判定与回收循环（ESTALE 二次查询、ENOENT 忽略、netd 占位恢复，:416-497）——本节只核对了模块行为表与 Go 行号范围的对应，未逐段对读（推断）；单测覆盖每条。**通过**。
- **314ed75 PO1–PO8**：PrepareCgroup 后半（cgroup_backend.go:216-354：打开 → 槽 → 锁 → 回收 → 探测 → maps → policy），顺序与失败时逆序释放按模块行为表（推断，未逐段对读）。**通过**。
- **70d13db L1–L6**：对 cgroup_lifecycle.go:7-76 逐行：nil/已关返回 nil；reader 先关且置空；detach 失败保留 runtime 并返回 `E.Errors(readerErr, E.Cause(err, "detach eBPF cgroup programs"))`；否则 objects → cgroupFile → slot 依次 join，runtime 置空；recovery 锁先于 backend 锁、关闭后 `recovery.reset()`；IsClosed/RequiresRebuild——一致（确认）。
  - 小差（非阻塞，推断）：Go 关闭时还清 `bypassIPv4CIDR/bypassIPv6CIDR` 记录与各 map fd；Rust 清 host 与 listener_port，bypass 记录若在 `CgroupNetworkState` 之外则随 runtime 一起丢弃，等价；若后续把 bypass 记录放进 state 需同步清。
- **6800b25 RP1–RP4 / b0a3f13 RP5**：`updateCgroupControl`（cgroup_program.go:288-330）先改 load state 再写整块 control；load/attach/detach 走已审的 `load_programs` / `attach` / `detach_programs`；close 步骤顺序同 L4（确认读码）。
  - 小差（非阻塞，推断）：`update_control` 在 maps 已关时也先改了 load state 再报 `ERR_BACKEND_CLOSED`；backend 已关后不再使用该 state，无可见影响。
- **93171ac（loader 修）**：IPv6 关闭时选 `recvmsg6_mapped` / `getpeername6_mapped`，其规范 aya 段名被未选的原生程序占用；现在把未选程序改名为 `.kite.unselected.<idx>`、去 SHF_EXECINSTR、同步 .BTF.ext 记录，两个**被选**程序撞名仍报 `two selected programs map to section`。对 sing-ebpf loader.go:397-418 `loadObjectPrograms` 只加载被选程序的语义等价（确认读码）；新测 `mapped_selection_hides_the_unselected_sibling` 覆盖改名、func/line info 跟随与撞名报错。修的是 run 53002437425 中 `rp_privileged_load_attach_update_close` 的失败（确认日志）。**通过**，真内核验证以批 37 预跑 privileged-tc 为准。
- **cgroup 小结：e16de32、a606d8f、24ffd8a、314ed75、70d13db、6800b25、b0a3f13、93171ac 通过。** §182 旧非阻塞项（`name=`、prog_query 定长、多一次 PROG_QUERY、plan 文档过时）仍开着。

### udp-recovery（26f7c9f..59a3479）
- **737066d RL6–RL9、UR20–UR21、C17–C18**：`startCgroupRecoveryScheduler`（cgroup_recovery.go:14-46）：无 backend 或 udpTimeout ≤ 0 不起；cgroup 调度（MaxIdle 30 s、destroy 通知）与 Debug/QueueOverflow 钩子；已有调度器则新者不保留不启动；pending expiry 在 Start 前请求；`ringbuf` 模式才 event-driven——一致（确认）。线程起不来时的报错（UR20/UR21/RL6）是 goroutine 不会失败处的 Rust 决定，失败时恢复 expiry pending、调度器留作已停（推断合理）。`.expect` 全部去掉（确认 diff）。
- **59a3479 X1–X5**：ext `cgroup_udp.rs`：`CgroupUdpState` 挂在 `StartState.cgroup_udp`（不加 Interfaces 字段），`StartCgroupRecoveryScheduler` / `StartCgroupUdpReleaseReader` 两阶段接线（lifecycle_start.go:133-134），释放事件经 `TcUdpResets::release_socket` 到 UDP NAT（udp_nat.go:475-479）；无 backend 时两阶段都是 Ok 空操作（确认）。`publish_cgroup_udp_backend` 尚无生产调用者（编码3 剩余项，确认 grep）。**通过**。

### flowmeta-udp（141eb69..d384026）
- **bbcc1c5 F8**：`session_owner` 取 client state 的 socket cookie（0 视为无），按 inbound_connection.go:182-186 / udp_client_state.go:508-512 查同一个 `FlowOwners`（TCP 与 UDP 共用一个 processInfoCache）；无 client state 不查——一致（确认）。
- **d384026 P11–P12**：`completeProcessInfo`（searcher.go:46-65）：uid ≠ -1 且无用户名才查 `user.LookupId`；有 package manager 且 uid 已知时 app id = uid % 100000，先 shared package 再 packages，`common.Uniq` 保序去重；`FindProcessInfoByPID` 读路径后补全，读失败也补（searcher_linux.go:144-155）——一致（确认）。决定：ProcessInfo 无用户名/包名字段，暂不读包列表（无消费者，已写入模块文档）。**通过**。

### selfbypass-join（2c61734）
- cgroup_attach.rs:230 的 `E.Errors(linkErr, err)` 改走 `crate::error::join`（sing multi.go:24-38：嵌套展开、同文字去重、否则 `(a | b)`），attach 错误的 errno 与 kind 保留；删除 `WithErrno`。本机复跑 `cargo test --release -p core-ebpf-selfbypass` 103/0/9，`link_and_attach_errors_join_like_sing` ok（确认）。**通过**。

### 批 37 合并（wip/integrate/batch37，基于 3976166）
- f45ee53 B6@bf8315c、70bce4d cgroup@b0a3f13：无冲突。947219a udp-recovery@59a3479：`ext/src/executor.rs` 两处冲突取并集——`StartState` 同时有 B5 `redirect` 与 `cgroup_udp`；`SetupLocalRoutes`（B5 SL）与 `StartCgroupRecoveryScheduler` / `StartCgroupUdpReleaseReader`（X1–X4）都接线，其余仍 not_wired（确认）。14bc02f flowmeta-udp@d384026：`ext/src/tc_udp.rs` 测试模块相邻插入，R1 与 F8 两测试都保留（确认）。92ac47f selfbypass-join、02a5229 cgroup@93171ac：无冲突。零 Go（确认）。
- 取舍：派工写 cgroup 至 b0a3f13；因 b0a3f13 带已知特权失败（run 53002437425），一并合入其后的修复 93171ac（本节已审）。
- 本机（02a5229）：selfbypass 115/0/9、config 313/0、loader `--test rewrite` 12/0、tc `--lib` 916/0/42（确认）。预跑 run 53006159430（wip/ci/r22-batch37-1 @02a5229，jobs=all）七作业全 success；privileged-tc 真内核 42/0，含 `rp_privileged_load_attach_update_close`、`ay_privileged_maps_and_programs_load`、`bl_prepare_over_the_kernel`；build daemon 141/0、cgi 68/14 = 登记 14 项（ck-cgi14 VERDICT OK）（确认）。
- 批 36 的 PR run 53006064230（@3976166）七作业全 success、VERDICT OK 后，快进推 integrate/ebpf 3976166 → 02a5229；PR run 53009883593 自动起（读时在跑）。**批 37 已推入。**

## §187 第二十二轮：批 38 审查（cgroup 93171ac..1c4d3af：PK1–PK13、NR1–NR3、PK 用例修、ND1–ND6）（机动-r22，约 01:55 CST）

### 9866035 PK1–PK13（生产 CgroupPrepareKernel）
- 模块行为表对 cgroup_backend.go:216-354、bpf_runtime.go:14-70、cgroup_attachment.go:157-509、cgroup_maps.go:262-313、cgroup_getpeername.go:17-31、cgroup_netns.go:22-36 的行号范围对应（确认读表）。
- PK6 逐行对 cgroup_maps.go:262-313 `probeSocketReleaseSupport`：加载失败 EINVAL/ENOTSUP/EOPNOTSUPP/524/EPERM/EACCES → (false, nil)；attach（只 MULTI）同类 → false；其余返回；detach 失败返回（确认）。小差（非阻塞，推断）：Go 在 attach/detach 失败与成功后都 join `program.Close()` 的错误，Rust 由 OwnedFd drop 关闭、close 错误不上报；加载失败的文字 Rust 为裸 errno，cilium 为 `load program: …` 包装。
- PK12 决定（推断）：`probeCgroupMarkSupport`（cgroup_mark_probe.go:22-110）未移植，非空 bypass-mark 策略以 `the cgroup socket mark probe is not available in this build` 拒绝，等同上游在探测失败内核上的结果；「NetProxy 不配 bypass mark」为编码2 的说法，本节未核（推断）。须登记为待补项。
- 其余 PK1–PK5、PK7–PK11、PK13 按表（推断，未逐段对读）；特权用例 `pk_privileged_prepare_load_attach_close` 在 run 53010212168 真内核 ok（确认日志）。

### 58ac31f NR1–NR3（陈旧单程序拦截所有者换回 netd）
- 对 cgroup_netd.go:288-334、:396-425 的意图：只在六个 netd 持有的 socket-address 钩子、且存在 `/sys/fs/bpf/netd_shared` 时，把陈旧单程序所有者换成 netd 钉住的 `prog_netd_<hook>_*` 程序，否则换成 `sb_hook_allow` 直通，保留钩子 flags，避免空钩子被下次 attach 变成 multi 模式（按模块表与 Go 注释，推断）。**通过**。

### a757a8a（PK 特权用例修）
- 只改测试：给特权 PrepareCgroup 用例补 cgroup 对象需要的 self-bypass map（确认 diff 只动 cgroup_prepare_prod_tests.rs）。非跳过、非删断言（确认）。

### 1c4d3af ND1–ND6（netd 直通所有者的替换与恢复）
- ND1 `instructions_always_allow` 对 cgroup_netd.go:227-259 逐行：只允许 MOV（偏移 0、dst ≤ R9）、imm 符号扩展、src ≤ R10 取已知值、32 位 ALU 截断，最后一条且为 EXIT 时要求 r0 已知且 = 1，其余一律 false——一致（确认）。
- ND5 占用报错对 loader.go:26-83：`refusing to replace existing cgroup program owner on <attach type> (id=N name=X, …)[: detail]`，名字读不到时 `id=N`（按模块表，推断；§182 的「缺 name=」旧项由此关闭，推断）。
- ND6 对 cgroup_netd.go:350-394 逐行：查询失败 → 先 raw detach（ENOENT 忽略）再恢复；空钩子或只有我们（读不到我们的 id 视为我们）→ 恢复；其他所有者 → 关闭 displaced 不动钩子；恢复失败 `restore displaced cgroup program: attach program: …` 且保留以便重试——一致（确认读 `restore_step` / `restore_displaced`）。
- ND2–ND4 按表；ND2 指令摘要用 `code/dst/src/off/imm` 而非 cilium 反汇编，已标偏离（推断，只影响错误文字）。
- 特权用例 `tp3_privileged_netd_displace_and_restore` 在 run 53010212168 真内核 ok（确认日志）。

- **9866035、58ac31f、a757a8a、1c4d3af 通过。** 待补：PK12 mark 探测移植。
- 批 38：wip/integrate/batch38 @cceca57（02a5229 + merge 1c4d3af，无冲突，零 Go）；本机 fmt --check、tc --lib 936/0/44（确认）；预跑 run 53011185450（wip/ci/r22-batch38-1，jobs=all）已起。
- 预跑 run 53011185450（@cceca57，jobs=all）七作业全 success，build daemon 141/0、cgi 68/14 = 登记 14 项（VERDICT OK）；批 37 PR run 53009883593 全绿后快进推 integrate/ebpf 02a5229 → cceca57，PR run 53014125510 自动起（确认）。**批 38 已推入。** 下一节 §188。

## §188 第二十二轮：批 39 审查（udp-recovery-diag 5a8dc20、selfbypass join2 1d6f858）（编码3+机动-r22，约 03:00 CST）
注：本节审查人与作者同为编码3 线（本轮编码3 兼机动），独立性弱于常规（推断）；结论以逐行对读为据。

### 5a8dc20 N9/N10/UR22（cgroup 恢复诊断；dc43613 rebase 到 cceca57）
- UR22 `apply_cgroup_recovery_diagnostics` 对 diagnostics_snapshot.go:336-363 逐字段：Scans/ScannedEntries/CandidateDuplicates(=ReleasedSocketDuplicates)/ReclaimedSockets/SkippedScans/LastSkipReason/Failures/Pressure/PressureActivations/NamespaceChecks/SocketDumps/DumpCookies/NamespaceTimeNS/DumpTimeNS/Backend/FallbackReason/ReconcileIntervalNS/DestroyEvents/DestroyReclaimed/DestroyLossIncidents/DestroyQueueOverflows/DestroyReaderFailures，及 ringbuf drops(+known)/deadline overflows/reader failures/三个 sweep 计数——一致（确认）。单测 ur22 每字段不同值，且断言不碰 last_error 与 queue_overflows（确认）。
- N9 对 :252-256：overflow 计数每次写、时间仅非零时写（`CgroupRecoveryOverflow::apply`）——一致（确认）。Rust 在 S15 之后写，字段互不相交，顺序无影响（推断）。
- N10 对 :334-336：只在 `i.cgroup`（cgroupBackend）存在时读调度器；Rust 在 interfaces 锁内只克隆 slot，释放后再取 slot 自己的锁——避免锁嵌套（确认读 view()）。
- rebase 冲突（S15 tc_extra/sweep 与 N9/N10 字段相邻）取并集；diagnostics_tc_extra.rs「Not ported :252-256」改指 N9（确认）。
- CI：run 53014865790（wip/ci/c3-diag-1）core-ebpf、privileged-tc 绿，ext 绿（确认）。本机 config 314/0（确认）。

### 1d6f858 selfbypass 另两处 join
- bpf_permission.rs（bpf_permission.go:163-165）`E.Errors(err, E.Cause(memlockErr, "remove memlock limit"))` 改走 crate::error::join + cause：文字仍为 `(err | remove memlock limit: …)`（原测试不变即证，确认）；二次解释因 join 展开去重而幂等（新测，确认）；is_eperm 改读 crate::error::errno，能穿过 MultiError/Caused/ErrnoMessage/BpfPermissionError，覆盖原 errno_of 两分支（确认读 error.rs:94-115）。
- real.rs cgroup_mark_probe.go `E.Errors(retErr, attached.Close())` 抽 join_probe_and_close：单错原样、双错 `(a | b)` 且 errno 可达、同文去重——与 sing multi.go:24-38 一致（确认，新测）。
- 本机 selfbypass 117/0/9（确认）。

- **5a8dc20、1d6f858 通过。** 未入批：wip/feat/r22-cgroup-udp-prod（含编码2 77293a4/a0fc974，未审，等编码2 批次）。
- 批 39：wip/integrate/batch39 @1d10a41；预跑 run 53018535386（jobs=all）已起。

## §189 第二十三轮：批 40 整批审查（cgroup 93171ac..a9e430e、cgroup-udp-prod 57a2a2f；release.yml core job「TC eBPF objects」）（机动-r23，非作者线，约 03:40 CST）
审查人为机动线，与编码2（cgroup）、编码3（cgroup-udp-prod）均非同线（确认）。

### 合并结构
- wip/integrate/batch40：1d10a41 → 92c1ea2（merge a9e430e）→ 6563205（merge 57a2a2f，无冲突）→ 022545b（ext rustfmt）→ 42d3fa7（diagnostics_snapshot.rs:114 未用 `SharedDataPlaneOps as _, TcDataPlaneOps as _` 导入删去，CI 警告原文确认）。零 Go（确认）。Cargo.lock 两边都未改（确认）。
- build.rs / build_gen.rs / release.yml：B6 BL7 shared_network.o 与 A3 CO 八个 cgroup 变体两边都保留（确认）。生成文件 tc_objects.rs / cgroup_objects.rs / shared_network_object.rs 各自 include 进不同模块，`Aligned` 同名不冲突（推断，以编译为证）。
- **b5dcd05（A3 RR1–RR9）不合入（确认，决定）**：它与 integrate 上已有、§170 审过的 B5 redirect_route{,_set,_netlink,_interface,_setup}.rs 移植的是同一组 sing-ebpf redirect_route*.go 函数（add/add 冲突即证）。保留 B5；907b5fd 中 B5 未覆盖的唯一行为——initialize 选前缀时 `checkRedirectRouteConflict`（redirect_route.go:48-83 SelectRedirectPrefix 的冲突检查）——改接 B5 `redirect_route_set::check_redirect_route_conflict` + `redirect_route_netlink::NetlinkRouteSet`；SetupLocalRoutes 用 B5 阶段，initialize 用 B5 `reclaim_redirect_routes`；ext 用例 lr_local_route_prefixes 改读 B5 `LocalRoutesPlan::prefixes`，四个断言不变。参考 NetProxy/上游：上游只有一套 redirect route 实现；理由：两套并存会让 SetupLocalRoutes / Reclaim 分叉。A3 的 rr1–rr8、rr_messages、rr_join、rr_privileged_route_set_over_the_kernel 随重复模块一起未入（不是删 integrate 上的测试；B5 的 RS1–RS11、RN1–RN9（RN8 特权）、IR1–IR14、SL1–SL4 覆盖同一批函数，推断）。待办：编码2 逐条对照 rr* 与 B5 用例，B5 缺的边角补到 B5 测试（批 41）。
- executor start 阶段：保留 cgroup_udp 的 StartCgroupRecoveryScheduler / StartCgroupUdpReleaseReader 真实现（backend 未发布时 `start_cgroup_recovery_scheduler(None)`→Ok(false)、`start_release_reader` 早退，确认读 udp_release.rs:122-136、cgroup_udp.rs），删去编码2「!enable_udp 时空跑」臂；StartCgroupDataPlane / AttachCgroupBackend 用 A3 E；StartSharedRewriteDataPlane、StartUdpReplySweeper 仍 not_wired（确认）。

### release.yml core job「TC eBPF objects (ebpf-progs, aarch64)」0..7 循环（0950eca，专审）
- 位运算到特性/文件名：bit0 cg-direct-tgid→_tgid、bit1 cg-sk-storage→_storage、bit2 cg-coarse-time→_coarse；拼名顺序与 loader `cgroup_object_variant`（plan.rs:279-289：tgid, mark, storage, coarse）及 sing-ebpf cgroup_program.go:173-181 `findCgroupObjectVariant` 的四元组一致；八个文件名与 build_gen.rs `CGROUP_OBJECT_FILES` 逐一相同（确认）。
- 特性名与 ebpf-progs/Cargo.toml（cg-direct-tgid / cg-sk-storage / cg-coarse-time，注释对应 SB_EBPF_DIRECT_TGID / SB_EBPF_USE_SK_STORAGE / SB_EBPF_USE_COARSE_TIME）一致（确认）；与 core-ebpf job「BPF objects (all variants)」0..15 循环同一写法，只去掉 mark 位（确认）。
- bash：`f=() n=cgroup` 同一简单命令内两个赋值合法；`(( i & k )) && …` 在 `bash -e` 下左侧为假不触发退出；i=0 时 `--features ""` 被 cargo 接受（run 53015037325 core job 构建成功即证，确认）。每次 build 后立刻 cp，`$rel/cgroup` 覆盖无串味（确认）。
- 八个对象同样经过本步已有的 build-host 路径 `strings` 检查与 `tools/bpf-no-r11.sh "$out"/*.o`（glob 覆盖，确认）。
- 不含 mark 变体：与 PK12（`probeCgroupMarkSupport` 未移植，非空 bypass-mark 策略拒绝）一致；PK12 移植时须同时加 bit3 与 `_mark` 文件（推断，登记）。
- 小项（非阻塞，推断）：TC 对象未跑 `xtask stackcheck`（只查 CORE_EBPF_BPF_OBJ），是本步既有缺口，非本批引入；cgroup 对象的「未写栈读」由 core-ebpf job 的 abi_tables / 特权加载间接覆盖程度未核。core 二进制多嵌八个对象，体积增加（未量）。
- **0950eca 通过**；co1–co3 单测在 core-ebpf job（KITE_EBPF_OBJ_DIR 含 16 变体）下走「嵌入」分支（确认读 workflow）。

### 77293a4 S1–S8（cgroup_socket.rs）、a0fc974（S 特权）
- S3 `delete_udp_recovery` 对 cgroup_socket.go:113-156 逐行：cookie 0→EINVAL；关闭→EBADF；generation 非 0 且不等→false；查 ENOENT→false、其他 `lookup UDP recovery entry for expiry`；cookie 不同或 releasedAt≠0 且 created_at 不同→false；删 ENOENT→false、其他 `delete expired UDP recovery entry`——一致（确认）。Go 先 makeListenerLookupKey 再判关闭，Rust 的 SocketAddr 恒合法，无 invalid 分支，等价（推断）。recovery.access 锁在 CgroupBackend 方法层（:789），未逐行核（推断）。
- S6 `delete_redirect` 对 :350-401 逐行：UDP 且有 flow map 时查到值→created_at=单调时钟、BPF_ANY 写 recovery（失败 `retain recoverable UDP original destination`）、cookie≠0 删 flow（ENOENT 忽略，其他 `delete UDP flow cache`）；查失败非 ENOENT→`lookup UDP flow cache key`；最后删 redirect，ENOENT 忽略、其他 `delete redirect mapping`——一致（确认）。
- S1、S2、S4、S5、S7、S8 按模块行为表与行号（推断，未逐段对读）；a0fc974 特权用例只加测试（确认 diff 只动 cgroup_socket_tests.rs）。
- **通过。**

### 66fbbfe / d3c5cf8 / 74333b1 E1–E4（ext cgroup_dataplane.rs）
- `start_cgroup_data_plane` 顺序对 lifecycle_start.go:272-290：listeners.start → prepareCgroupBackend → UpdateHostAddresses（`initialize cgroup eBPF host address policy` 包装在 config 层）→ LoadPrograms(selectedPort)；每个资源一出现即登记回滚（确认读 executor.rs）。
- enable_udp 时在开监听器前拒绝启动（CGROUP_UDP_NOT_WIRED）：偏离上游（NetProxy 配置是 tcp+udp，故 NetProxy 配置下 cgroup 仍起不来），已登记为编码2 队列②（推断）。
- d3c5cf8 bypass mark 类型转换、74333b1 用例 network 写成列表：只为对齐配置类型（确认 diff）。
- **通过**（带 UDP 拒绝的已知限制）。

### a2258b4 / 58f54bc / 57a2a2f（编码3 cgroup_udp_prod）
- U1–U7 行为表对 cgroup_runtime.go:196-201、:322-473 与 cgroup_socket.go:113-156、:419-488 的范围（确认读表）。决定 U7（推断）：释放读取器以 200ms READ_POLL 轮询而非 Close 唤醒阻塞读——关闭最多晚 200ms，换来不动 cgroup 后端的关闭顺序；可接受。U6 sweep 出错不带部分结果（Go 返回 result+err），影响仅为出错那次的诊断计数（推断，登记）。
- 58f54bc GET /ebpf 六个 admission 失败计数（N11/UR23）按表（推断）；57a2a2f 只补 Debug（确认）。
- 接入点 `publish_prod_cgroup_udp_backend` 本批尚无调用方（确认 grep），由编码2 队列②接；故批 40 的 cgroup UDP 仍不跑（确认）。
- **通过。**

### 结论
- **批 40 通过**（含 b5dcd05 不合入的决定）。待办：①编码2 核对 A3 rr* 用例并补到 B5；②cgroup UDP（newCgroupPacket 等）与删 UDP 拒绝；③PK12 mark 探测 + release.yml bit3；④U6 部分结果。
- 本机 @42d3fa7：core-ebpf fmt --check、tc 970/0/45、config 315/0、workspace build+test 全过；release.yml「TC eBPF objects」步原样本机跑通（八个 cgroup 变体 md5 互异、无构建机路径、无 r11）（确认）。
- 预跑 run 53025350042（wip/ci/r23-batch40-1 @42d3fa7，jobs=all）七作业全 success；ext 86/0 且零 Rust warning（42d3fa7 生效）；build cgi 68/14 = 登记 14 项（VERDICT OK）（确认）。批 39 PR run 53021353988 七绿 VERDICT OK（确认）。
- **批 40 已推入**：integrate/ebpf 1d10a41 → 42d3fa7（快进，只推一次）；PR run 53028278228 自动起；PR #36 正文加批 40 节。下一节 §190。
- 补记（04:0x CST）：编码 1 独立核对同一重复（b5dcd05 734 行 redirect_route.rs vs integrate B5 180 行 + _set/_setup/_netlink/_interface），倾向同上：保留 B5、907b5fd 改用 B5 接口（已在 92c1ea2 做到）、A3 的 RR 用例与特权用例对到 B5 实现上（未做，列为编码 2 批 41 待办：逐条对照 rr1–rr8/rr_messages/rr_join/rr_privileged_route_set_over_the_kernel 与 B5 RS/RN/IR/SL，B5 缺的补进 B5 测试，不另起模块）。两线结论一致（确认）。diagnostics_snapshot 未用导入：批 40 的 42d3fa7 与编码 1 的 ad9d575 删的是同一行，批 41 合入无冲突（确认 3a3ede1 自动合并）。
- 批 40 PR run 53028278228 @42d3fa7：七作业全 success，build cgi 68/14 = 登记 14 项（ck-cgi14 VERDICT OK）（确认）。

## §190 第二十三轮：批 41 整批审查（编码1 B6 shared 42d3fa7..7adf012：BO1–BO9、K2–K8/K3、K5、SR1–SR5/K10）（机动-r23 续跑，非作者线，约 04:30 CST）
审查人为机动线，非编码1（作者线）（确认）。

### 合并结构
- wip/integrate/batch41：42d3fa7 → d763b46（merge 236c1e9，diagnostics_snapshot.rs N11 cgroup_stats 与 K5 shared_reconcile_failures 相邻冲突，两边保留）→ 3a3ede1（merge ad9d575，自动合并）→ b31815a（merge 7adf012 BO9，无冲突）。cargo +s100 fmt --all 无改动（确认）。
- 7 个非合并提交：9230c4d BO1–BO5、00ae58f K2–K8、a71783b K5、236c1e9 SR1–SR5+K2+K10、c8032ca BO6–BO8、ad9d575（Send 约束/plane 借用修编译、删未用导入）、7adf012 BO9。12 文件 +1451/−5；零 Go、无本机路径、无删除的 #[test]（确认 grep diff）。Cargo.lock 未改（确认）。
- 每个行为编号都有同名单测（bo1_bo2…bo9、k2_1…k2_8、k3_1…k3_4、k5_…、sr1…sr5），测试注上游 文件:行号（确认 grep）。

### BO（tc/src/shared_backend_ops.rs）
- BO3 `purge_interface_flows` 对 shared_network_flow.go:421-470：interface 0 / budget 0 → EINVAL 在关闭检查之前；runtime 为 None → EBADF（errBackendClosed）；扫描 shared_flow_by_original、按 control.ListenerPort 与 generation 删除——顺序一致（确认）。换接口时重置 purge scratch 在 sweeps 内部（推断，未逐行读 shared_flow_sweep）。计数/complete 在 trait 层丢弃，依据 shared_rewrite_dataplane.go:496-503 只读 err（推断，可接受）。
- BO6 `lookup_flow` 对 :17-57：先 listener key 错误、再关闭 EBADF；查 token map 失败包 `lookup shared-network original destination`（shared_flow.rs:172，用例 shared_backend_ops_tests.rs:342 断言）（确认）。
- BO7 `release_flow` 对 shared_network_flow_release.go:134-150：关闭时什么都不做、最后一个引用延迟释放并唤醒（FlowWake 单槽，signal 不阻塞，二次 signal 合一）（确认读代码）。
- BO8 Close 清 flows/释放队列/两个 scan 对 shared_network_backend.go:536-549（推断，按用例 bo8）。
- BO1 ABI 包装：四个 #[repr(transparent)] Raw 类型 `unsafe impl Plain`，依赖 core-ebpf-abi 的尺寸断言（40/40/44/40）；插入用 BPF_NOEXIST（确认）。bo1_bo2 为特权用例（真 map，CI privileged-tc 覆盖）。
- BO9 `SharedBackendRef` = Arc<Mutex<SharedRewriteBackend>>，plane 与监听器同一后端（对 shared_network_backend.go:47-85 单一 *SharedPacketRewriteBackend）（确认）。
- **偏离（推断，非阻塞，登记）**：Go 用 access RWMutex（LookupFlow/ReleaseFlow/Purge 取读锁，可并发）+ flowAccess/flowSweepAccess 细锁；Rust 一把 Mutex 串行化全部操作。正确性不变，高并发连接建立时 LookupFlow 会互相排队、并会被 purge 扫描阻塞（扫描受 budget 限制）。真机压测后再决定是否拆锁。

### K2–K8 / K3（tc/src/shared_rewrite.rs）、K5、SR1–SR5（ext/src/shared_rewrite.rs）
- SR4 `SharedRewriteResource::close` 对 lifecycle_close.go:94-106：take → Close → 未关则放回、无错时报 `shared packet-rewrite runtime remained open after close`（REMAINED_OPEN）；无 owner 返回 Ok——一致（确认）。错误文本带 hook 名前缀（runtime-core Resources::close），Go 裸 join；NetProxy 只看成败（推断，已在模块决定里登记）。
- SR2 `SharedPlaneHandle::close` 对 shared_rewrite.go:170-182、220-226：关后 is_closed 才清槽，否则留槽（确认）。Go 在 takeDataPlane 前 stopFlowJanitor——janitor 未移植（编码1 下一步 4），故此处无对应（确认，登记）。
- SR3 对 lifecycle_start.go:363-367 + :145：先 setSharedRewrite、置 runtime.shared_rewrite（K10，monitor 起动条件）、注册 close hook 于 WORKERS 之后，再 Start（确认）。start 期间持 owner 锁并可能取 interfaces 锁，锁序 owner→interfaces 与 hook 循环一致（推断）。
- SR5 hook 事件：Go 在调用方 goroutine 同步派发；Rust 只入队、单线程按序应用，避免在 interface 锁下取 owner 锁（推断，可接受；事件与状态间可有短暂延迟）。
- K5 对 interface_reconcile.go:147：shared reconcile 失败计数经 SystemEnv::counting_shared_failures 增加，GET /ebpf 读 `shared_reconcile_failures`（确认 interfaces.rs:253、diagnostics_snapshot.rs:593）。
- **接线状态（确认）**：executor.rs:838 `StartSharedRewriteDataPlane` 仍 `not_wired`；`start_shared_rewrite_data_plane` / `spawn_shared_hook_events` 本批无生产调用方，只有单测。故批 41 不改变运行时行为——shared rewrite 路径仍不能端到端启动（生产接线 = 编码1 下一步 3 shared_rewrite_prod.rs，上游 shared_rewrite_connection.go:23-68）。

### 结论
- **批 41 通过**（BO 单锁偏离与 SR5 异步派发登记为推断偏离；janitor、生产接线、shared UDP、policy backends 接 packet_rewrite 为编码1 后续）。
- 本机 @b31815a（用户 04:26 新规则前已跑完，仅参考）：fmt --check OK、tc 978/0/46、config 315/0、workspace build+test 全过（确认）。
- 预跑 run 53031026082（wip/ci/r23-batch41-3 @b31815a，jobs=all）七作业全 success；ext 零 Rust warning；build cgi 68/14 = 登记 14 项（VERDICT OK）（确认）。试跑 #2 run 53029206744 @3a3ede1（ext,core-ebpf,privileged-tc）三绿（确认）。
- **批 41 已推入**：integrate/ebpf 42d3fa7 → b31815a（快进，只推一次）；PR run 53034498534 自动起；PR #36 正文加批 41 节。下一节 §191。

## §191 第二十四轮：批 42 整批审查（编码2 cgroup UDP b3f87ba..82c12eb；release.yml 全覆盖 8d9d90a/da24de0）（机动-r24，非作者线，约 05:30 CST）
审查人为机动线，非编码2（作者线）（确认）。release.yml/xtask/tools 改动为机动线自己的 CI 基础设施，非移植代码，本节只记事实，独立复核留给下一节审查人（确认）。

### 合并结构
- batch42 = integrate/ebpf b31815a → 8d9d90a（ci：release.yml 全覆盖）→ d76d55f（merge wip/feat/r19-cgroup-backend 2d5687c，无冲突；编码2 已在 b30aeb6 先合 b31815a）→ da24de0（ci：golden 表、符号哈希归一、覆盖脚本修）→ abda429（merge 82c12eb SD1–SD8，无冲突，用户 05:14 指示批 42 用到 82c12eb）（确认）。
- 编码2 非合并提交 6 个：b3f87ba CU1–CU10（udp-nat cgroup_packet）、831a113 RC1–RC8（tc cgroup_udp_reclaim）、eb1e4cb G1–G7/E5（ext cgroup_udp_packet、executor 接线、删 UDP 拒绝）、6173f64（重复 RR 用例转 B5）、bb74a82 CE0–CE6（特权端到端）、2d5687c N12–N13（GET /ebpf 合并两路 UDP 统计）。b31815a..2d5687c 共 23 文件 +3314/−56（确认）。
- 零 Go、无本机路径、fmt --check 通过（确认）。删除的 #[test] 只有 `e2_udp_refused_before_listeners`，已在 MIGRATION.md 登记退役、去向 e5（确认）。Cargo.lock 只多 tc → core-ebpf-udp-nat（dev-dependency，供 CE 用例）（确认）。listener.rs 删的 `owned.start.redirect = Some(prefixes)` 与同函数 :213 `owned.start.redirect = owned.redirect` 重复，删后行为不变（确认）。

### 重点一：cgroup 自有 client table / NAT 与 TC 并存
- 上游 sing-box e04d310：`dataPlanes.local` 只有一个值（inbound.go:199-207 localSocketAssignEnabled / localCgroupEnabled），所以**本地 cgroup 与本地 TC 互斥**（确认读 inbound.go、lifecycle_start.go:96-140）。编码2 的决定「本地 cgroup 与本地 TC 不同时跑」成立（确认）。
- 但 `dataPlanes.shared == socket_assign`（shared TC）可以与 local cgroup 同时开；上游 shared socket-assign 走 inbound 的同一个 `i.udpNat` / `i.udpClientTable`（只有 shared rewrite 有自己的 NAT，shared_rewrite.go:64）（确认）。本移植在 local=cgroup + shared=socket_assign 时会有两个 NAT、两张表（ext executor.rs start_cgroup_data_plane 与 start_tc_udp_loops 各建一个）（确认读代码）。模块文档里「the shared TC path keeps its own」与上游不符（推断：作者指 shared rewrite）。
- 影响（推断，非阻塞）：① 会话互不重叠（key 带 scope：LocalCgroup / SharedTc），转发正确性不受影响；② 两个服务各有自己的容量 / 队列上限，合计上限是上游的两倍；③ `TcUdpResets::release_socket` 对两个 NAT 都调用，`socket_release_events`、未匹配时的 pending release 各记一次，GET /ebpf 求和后该组计数翻倍（上游 udp_nat.go:496-515 只记一次）。NetProxy 是否会同时开 local cgroup + shared socket_assign 未确认。
- 建议（登记，编码2 后续）：要么让 cgroup 与 TC 共用一个 NAT / 表（按 scope 分派 prepare），要么在 release_socket 里只把 cookie 交给持有该会话的 NAT 并修正文档；加 local=cgroup+shared=socket_assign 组合的单测。
- 生命周期（推断）：cgroup NAT 与 TC NAT 同样只由读循环强持有、诊断与 reset 弱引用；`TcUdpStats` 对 cgroup 表是强引用，监听器关闭后表计数仍可读——与 TC 侧现状一致，不新增风险。

### 重点二：GET /ebpf UDP 统计未含 cgroup
- 已由 2d5687c（N12–N13）补上：`TcUdpStats::set_cgroup` 在 cgroup UDP 起动时登记，`read()` 把两张表的 count 相加、两个 NAT 的 diagnostics 用 `add` 合并（对 diagnostics_model.go:68-92 addUDPNATDiagnostics），reply_sockets 仍只取 TC 池（cgroup 回包走 cgroup 监听器，cgroup_packet_writer.go:49-58）（确认读代码与用例 n12_n13_udp_stats_add_the_cgroup_path）。
- 剩余偏差（推断）：同重点一 ③，两 NAT 并存时 queue_byte_capacity 等容量字段与 release 计数是两份之和；单 NAT 的上游只有一份。只在 local cgroup + shared socket_assign 组合出现。

### 其余
- CU1–CU10（udp-nat/src/cgroup_packet.rs）：行为表逐条对 inbound_connection.go:125-173、cgroup_packet_writer.go:24-91、tc_connection.go:347-379，11 个单测注上游行号（确认 grep）。takeOwnership 分支不走（无主监听器批读）登记为推断决定（确认）。
- RC1–RC8（tc/src/cgroup_udp_reclaim.rs，对 sing-ebpf 57b271b cgroup_udp_reclaim.go / socket_diag.go）：12 个单测；sock_diag 解析的错误码（EBADMSG / ENOBUFS / EINTR）与 cookie 偏移 44 有用例（确认读测试名与行为表，未逐行对 Go）。
- CE0–CE6（tc/src/cgroup_udp_e2e_tests.rs）：特权用例 `#[ignore]`，在 privileged-tc job 与本批起 core-ebpf job 的 workspace 特权步都会跑（确认 release.yml）。只用 fixtures 的 cgroup / cgroup_storage，关 coarse 变体（推断，已在文件里登记）。
- ext cgroup_udp_packet.rs：G1、G6 有单测，G3 由 cgroup_dataplane_tests e5 覆盖；**G2（new_packet 丢非 redirect 地址）、G4（prepare/写端 close）、G5（会话送核心）在 ext 层无单测**，规则逻辑在 udp-nat 已测、kernel 路径在 CE 覆盖（确认）。按「每函数至少一条单测」登记为编码2 待补（非阻塞，推断）。

### 补审：82c12eb socket_destroy.go（SD1–SD8，编码2 05:14 追加）
- 新增 tc/src/socket_destroy.rs（455 行）+ socket_destroy_tests.rs（10 个单测，SD7 特权用例 `#[ignore]`，需 CAP_NET_ADMIN）；cgroup_udp_prod.rs 接 `UdpRecoveryBackend::open_udp_destroy_reader`（确认）。行为表逐条注 socket_destroy.go 行号（确认）。
- **放锁后再 2 秒探测**：Go `OpenUDPDestroyReader`（:44-56）持后端读锁跨越整个 newUDPDestroyReader（含最多 2 s 的探测校验），期间 Close 要等；本移植在锁内只读 cleanup mode 与 IPv6、放锁后探测（socket_destroy.rs:443-450）（确认读代码）。差别：① 后端在探测期间被关闭时，Go 的 Close 会等探测结束、返回的 reader 对应仍开着的后端；Rust 会返回一个后端已关的 reader，由恢复调度器停止时关掉（config udp_recovery.rs open_destroy_source / 停止路径，推断未逐行读停止）；② 其他持锁者不再被阻塞 2 s。判定可接受（推断）。**建议**（非阻塞）：探测后再查一次 `closed()`，已关则关掉 reader 并返回 errBackendClosed，使可观察结果与 Go 一致。
- 其余：close 用 eventfd 唤醒 poll、描述符在 drop 时释放（避免并发读时 fd 复用）；探测打开错误文本近似 net.OpError——均已在文件内登记为推断决定（确认）。

### 补审：tc dev-dep core-ebpf-udp-nat 与手改 Cargo.lock
- tc/Cargo.toml 只在 `[dev-dependencies]` 加 `core-ebpf-udp-nat = { path = "../udp-nat" }`；Cargo.lock 只在 core-ebpf-tc 的 dependencies 列表插入一行 "core-ebpf-udp-nat"（按字母序，位于 core-ebpf-selfbypass 之后）（确认 git diff）。udp-nat 依赖只有 config，tc 本身不依赖 udp-nat 的生产路径，无环（确认）。手改是否与 cargo 生成一致由 CI 的 `cargo test`（非 --locked）实测；若 cargo 需要改写锁文件会在 CI 内静默更新而不报错（推断），下一轮可在 CI 加 `--locked` 收紧。

### release.yml 全覆盖（机动线自审，事实记录）
- core-ebpf job：一次 `cargo test --workspace --no-fail-fast`（单线程）+ 一次特权 `--workspace --lib --bins --tests -- --ignored`；`tools/cargo-test-coverage.sh` 用 cargo metadata 比对成员与两份日志的 Running 行（含新 build-dir 布局 build/<pkg>/<hash>/out/），缺一个即失败；旧流程从未测 common、runtime-core、tools（确认 run 53036647394 日志与旧 release.yml）。
- `tools/bpf-objects-check.sh`：core-ebpf job 对 21 个 ebpf-progs 对象 + build.rs 嵌入对象 + fixtures，core job 对核心嵌入的 13 个对象：无构建机路径、无 r11、`xtask stackcheck --functions`、md5 两两不同、fixtures 代码一致（Rust 符号 crate 哈希归一）、`tools/bpf-golden.sha256`。run 53036647394：路径 / r11 / 逐函数栈检查 / md5 全过；fixtures 4/5 一致，tc.o 只差符号 crate 哈希（确认）；golden 表首轮为空（预期）。
- BPF_NIGHTLY 固定 nightly-2026-12-29（与 fixtures 同一 rustc 543beefeb）；核心 job（x86 主机）与 core-ebpf job（arm）同名对象中 C 命名的 10 个哈希完全一致，Rust 命名的 3 个只差符号哈希（确认 run 53036647394 两份表；归一后一致待 run 53038561263 确认）。
- stackcheck 新增 helper 57（bpf_getsockopt 写 optval），否则 selfbypass golden 的 cgroup_mark_probe 被误报（确认 run 53036647394）。

### 结论
- **批 42 通过**（重点一的双 NAT 偏差、ext G2/G4/G5 单测缺口、SD 探测后复查 closed 登记为编码2 后续，非阻塞；推断）。合入前提：预跑 jobs=all VERDICT OK（结果补在下方）。
- CI：run 53036647394（@8d9d90a）红，预期内（golden 空）+ 3 个真问题，已修；run 53038561263（wip/ci/m-r24-2 @da24de0，jobs=all）七作业全绿，覆盖 36/36、fixtures 5/5、golden 22/22，core job（x86 主机构建）golden 亦过（确认）。预跑 run 53039461319（wip/ci/m-r24-3 @abda429，jobs=all）七作业全绿 VERDICT OK（确认）。
- **批 42 已推入**：integrate/ebpf b31815a → abda429（快进，只推一次）（确认）。下一节 §192。

## §192 第二十四轮：批 43 审查（编码1 B6 b31815a..24efe03：SR6/SC1–SC8、SP1–SP8/PR1–PR2、J1–J10/JB1–JB4、PB1–PB2）（机动-r24，非作者线，约 05:35 CST）
审查人为机动线，非编码1（作者线）（确认）。

### 合并结构
- batch43 = batch42 abda429 → 486af98（merge wip/feat/r19-b6-dataplane 24efe03）（确认）。冲突两处，均为编码1 / 编码2 交叉：
  - tc/src/lib.rs：`pub mod socket_destroy;`（编码2）与 `pub mod shared_rewrite_prod;`（编码1）同位，两者都留、按字母序（确认）。
  - ext/src/executor.rs StartExecutor 分派：编码2 已把 StartCgroupDataPlane / AttachCgroupBackend 上移（并加 cgroup UDP 后端发布），编码1 侧仍是旧位置的两行 + `StartSharedRewriteDataPlane => self.start_shared_rewrite_data_plane(...)`。取编码2 的 cgroup 两臂（不重复）、取编码1 的 shared rewrite 臂，`StartUdpReplySweeper` 仍 not_wired（确认）。
  - `rule_set_backend_provider` 的 later 闭包（编码1 由 `|_| Vec::new()` 改为读 shared 后端槽调 `shared_rewrite_policy_backends`）与 StartState 新字段自动合并，无重名字段（确认 grep）。cargo fmt --check 通过、零 Go（确认）。
- 编码1 非合并提交 4 个：b96c16a SR6+SC1–SC8、e3a5c18 SP1–SP6+PR1–PR2、4599751 J1–J10+JB1–JB4+SP7、24efe03 PB1–PB2+SP8；16 文件 +2127/−6，新增 35 个单测，无删除的 #[test]，Cargo.lock / MIGRATION.md 未改（确认 git diff）。行为表注 shared_rewrite_connection.go / shared_rewrite.go / shared_rewrite_maintenance.go / inbound_policy.go 行号（确认）。

### 行为变化（确认）
- `StartSharedRewriteDataPlane` 不再 not_wired：shared=packet_rewrite 且不开 UDP 时起动 shared rewrite（监听器 + 生产后端工厂 + runtime 发布 + flow janitor）；开 UDP 时在监听器阶段以 `SHARED_UDP_NOT_WIRED` 拒绝。与当初 cgroup UDP 的临时拒绝同类，上游无此拒绝，登记为 shared UDP 移植前的临时决定（推断，可接受）。

### 审查要点
- SC7 releaseFlow 失败无告警：Rust release_flow 只入队，Go 该路径也返回 nil（推断，可接受）。SC6 源 MAC 不传（concord flow 无字段，同 tc_conn C6）（确认）。
- SC8 / SP5：flow 查找经接口锁读平面，reconcile 期间查找排队；Go 用独立 dataPlaneAccess（推断偏离，非阻塞，与 §190 BO 单锁登记合并观察）。
- J：TC 一半（maintainTCAssignments）改由独立 TC assignment janitor 线程；JB1 flush 整轮持后端锁（Go 每条取 flow 锁）；停止延迟 ≤200 ms（推断，可接受，均已在文件登记）。
- PB2：当前后端 = 工厂最近一次成功 prepare 的后端，关闭则不列；失败的 prepare 不发布（确认读 shared_destination_backend.rs 与用例）。
- 未单测、留特权用例：IP_TRANSPARENT 监听、percpu 统计读、SP8 成功路径（作者已登记）（确认）。

### 结论
- **批 43 通过**（接口锁偏离、shared UDP 临时拒绝登记；shared UDP、特权用例为编码1 后续）。合入前提：预跑 run 53040929272（wip/ci/m-r24-4 @486af98，jobs=all）VERDICT OK。
- CI：预跑 run 53040929272 七作业全绿 VERDICT OK（确认）。
- **批 43 已推入**：integrate/ebpf abda429 → 486af98（快进，只推一次）（确认）。下一节 §193。

## §193 第二十五轮：批 44 审查（编码1 B6 shared UDP 24efe03..248f8f3：BO10、SU1–SU10、SH1–SH11、SU-E1–SU-E7、SP9、N14）（机动-r25，非作者线，约 06:10 CST）
审查人为机动线，非编码1（作者线）（确认）。上游参照：reF1nd/sing-box 8fcc403（protocol/ebpf）与 reF1nd/sing-ebpf c897f17c110c（internal/core/shared_network_flow.go），仓库外只读（确认）。

### 范围与结构
- 5 个提交：c8ff66c BO10（ReserveUDPReplyFlow 接后端与监听器视图）、73adc97 SU1–SU10（shared UDP 客户端表）、356dc7d（E0597 借用修复）、946b7b8 SH1–SH11（数据报绑定、会话关闭、写回）、248f8f3 SU-E1–SU-E7/SP9/N14（ext 接线、去掉 SHARED_UDP_NOT_WIRED、GET /ebpf 计入）；17 文件 +2481/−34（确认 git diff --stat）。
- 新增 24 个 #[test]；删除 1 个：shared_rewrite_prod_tests `sp1_udp_refused_before_listeners`（被测的临时拒绝随功能删除，改为 `sp2_sp9_close_listeners_and_udp_nat`，保留「未起动集合关闭干净」意图并加 udpNat.Close）（确认）。Cargo.lock、MIGRATION.md 未改（确认）。
- 行为清单写在各模块头（shared_udp_state.rs SU、shared_packet.rs SH、shared_udp.rs SU-E、shared_backend_ops.rs BO10），提交说明正文为空（确认）。
- 模块头写的基线是 sing-box `@e04d310`；对照得 shared_rewrite_udp_state.go、shared_rewrite_connection.go、listener.go、diagnostics_snapshot.go 在 e04d310 与 8fcc403 间无差异，仅 shared_rewrite.go 有差异（SP9 引的 :151-164/:185 在 8fcc403 是 :178-191/:212），行号对 e04d310 成立（确认 git diff）。

### 行为清单逐条（确认，对照上游源码）
- BO10 ↔ shared_network_flow.go:59-183：F9 校验（非 UDP base、非法/未指定/端口 0、族变化）在关闭检查之前；关闭 EBADF；查已有回复 flow（F10）、token 前缀、`replyTokenSequence`、`BPF_NOEXIST` 两表插入与 EEXIST 回退在既有 shared_flow::reserve_udp_reply_flow（F10–F13）；本批只把它接到 SharedRewriteBackend 与 SharedFlowBackend（nil 后端 EBADF，api.go:588-590）。单测 bo10 覆盖校验先于关闭、保留计数、F10 复用、trait 默认（确认）。
- SU1–SU10 ↔ shared_rewrite_udp_state.go:63-487：claimNATState 三分支与 redirectSessions 迁移、cachedPacketState 的 generation 比对与 binding_ready、setClientBinding 的无变化/别名上限 64/源 MAC/连接 binding 刷新/旧 token 原始项删除/unconnected retain/被替换 binding release、retireClient 的索引删除与 release、redirectBinding/replyTemplate/setConnected 全部对上；锁顺序 shard → state → redirectAccess 与上游一致（确认逐行）。
- SH1–SH11 ↔ shared_rewrite_connection.go:70-266、listener.go:339-410：缓存命中不查后端、查找失败告警文本与限流器、未装入的已查 flow 先于被替换 flow 释放（顺序同上游）、release 失败告警、claim/deleteShared、写回拒绝计数、族选监听器与错误文本、批量空为 InvalidInput、按族分组 IPv4 先、模板优先带 shared flow、未装入释放新 flow、回读失败文本，均对上（确认）。
- SU-E1–SU-E7 / SP9 / N14：UDP 查找用 PROTOCOL_UDP、interface_index 取 original_key.ifindex（sing-ebpf shared_network_abi.go:129-134）；token 从 OOB 读、无后端静默丢；`newUDPNATService(shared, preparePacketConnection, udpTimeout)` 只在 enable_udp 时建（shared_rewrite.go:64-66，SharedRewrite.udp_nat = options.enable_udp 一致）；Close 调 udpNat.Close；K3-2 purge 由 hook 线程经弱引用调 nat.purge()（不持接口锁，确认读 run_shared_hook_events）；GET /ebpf 把 shared 表计数加到 udp.session_count、NAT 诊断加到 udp.nat（diagnostics_snapshot.go:329-333）（确认）。

### 与上游差异（第二十四轮 c1.md 清单已丢，本节从 diff 重新找出，逐条判）
1. `connectedBinding` 由原子指针改为 state 锁内字段（SU 决定）：读写点相同，读者多一次读锁；**可接受**（确认）。
2. setClientBinding 读锁快路径折叠成一次写锁检查：结果相同，无锁升级；**可接受**（确认）。
3. inlineMap 遍历顺序：Go 首项 + map 随机序，Rust 插入序（replyTemplate 取同族最旧）；Go 的序本就不确定，Rust 为其一个实例；**可接受**（推断）。
4. `NewOOBPacketBatch`（takeOwnership=true，:118-128）未接：读循环逐个数据报交付，同 TC 监听器 B1d D6；功能等价、少批处理吞吐；**可接受**，登记为性能后续（推断）。
5. `lifecycleAccess.RLock` 包写回（:180-181/:196-197）未移植：发送时取监听器集合锁，关闭竞态下找不到监听器按 writeUDP 失败；**可接受**（推断）。
6. `udpReplyRejected` 只保留计数、不记原因；批量 drops 合成一个在 fatal 之后 join（上游每族 `errors.Join(drops.Err(), err)`）：NAT 求和相同，同 TC 写回 W1/W-1（§158）；**可接受**（确认）。
7. writeUDPBatch 无 `WriteOOBPacketBatch`（sendmmsg）分支，只有逐包回退；且逐包取监听器锁（上游整批一次读锁），批中途关闭时已发部分保留、余下报族不可用；**可接受**，性能后续（推断）。
8. 监听器集合是 `Mutex`（上游 RWMutex）：所有会话写回与读循环每包 `selected_port()` 串行，阻塞 sendmsg（套接字为阻塞模式，确认 tc_listeners.rs open_at 无 SOCK_NONBLOCK）期间读循环也等；正确性无碍，**可接受**，登记为吞吐观察（推断）。
9. 后端来源 `plane_flow_backend_source` 每次取接口锁（SC8 已登记偏离）：读循环每个数据报都取一次（上游 sharedBackendInstance 很轻）；写回路径仅在需要新回复别名（reserveReplyBinding）或 release 时取，在核心的 poll_write_back 里同步执行，接口 reconcile 期间会阻塞一个 tokio worker（TCP 路径为此用了 spawn_blocking，UDP 写回没有）；**可接受但须登记**（见须修 4）（推断）。
10. 源 MAC 不传给核心（NewPacketConnectionEx :133-135）：concord flow 无字段，同 SC6/F8；**可接受**（确认）。
11. `udp.receive` 未加 packet_rewrite 读统计（diagnostics_snapshot.go:331）：整个 udp.receive 在 Rust 侧尚未接（diagnostics_snapshot.rs:96 已登记），属队列④；**可接受**（确认）。
12. `RedirectRelease.reference` 为 Option（上游值类型，未装入时为零值引用）：仅用于表示上游的零值；**可接受**（确认）。
13. `udp_reply_original_key` 在包装与内部各算一次：重复校验无副作用；**可接受**（确认）。
14. BO10 包装先读 CLOCK_MONOTONIC（上游在查已有 flow 之后才读，读失败返回错误）：Rust 读时钟不失败，只多一次读；**可接受**（推断）。
- 未发现正确性或死锁问题：reserve/release 路径不嵌套持锁；purge 走 hook 通道线程不持接口锁；claim 回调在 state 锁释放后改 redirectSessions（确认逐段读）。

### 单测与规则
- 有单测并注上游行号：BO10、SU1–SU10、SH1–SH11、SU-E1/E2/E3/E6/E7、N14、SP2/SP9（确认）。
- 无单测的新函数：`SharedUdpDeps::new_packet`、`new_session`、`SharedReply::{poll_write_back, session_ended}`、`SharedForward::new_packet`（SU-E4）、`start_shared_udp_loops`（SU-E5）。它们与 tc_udp.rs 的 NatReply/CoreForward 同构（后者同样无单测），且可不依赖内核测（假 FlowHandler、无 UDP 监听器的集合）（确认）。
- 上游单测意图：udp_state_test.go `TestSharedUDPClientTableSeparatesIngressInterfaces`（同一客户端两个 ifindex 两个会话、token 索引选对会话）未移植——测试 key 固定 ifindex 4；`TestSharedUDPClientStateReplacementKeepsNewBindings`（旧 generation 的 deleteShared 不动新 generation 的新 binding）只部分由 su7 末段覆盖（确认 grep）。diagnostics_test.go:616 的意图由 sue7/n14 覆盖（确认）。
- 删除的 `sp1_udp_refused_before_listeners` 未在 native/concordd/tests/MIGRATION.md 登记（AGENTS.md「删掉功能的用例…映射表写 MIGRATION.md」）（确认）。

### 须修项（交编码1，下一批前补；不影响本批正确性）
1. 补 SU-E4/SU-E5 单测：SharedReply 对域名地址回 InvalidInput、对 socket 地址经 conn 写回；SharedForward 把 inbound/src/conn/dst 交给 handler；new_session 设置 handler；start_shared_udp_loops 在无 UDP 监听器时 Ok 且不起线程；new_packet 绑定后进 NAT。注 shared_rewrite_connection.go:130-137、udp_nat.go:258、listener.go loopUDPIn。
2. 移植上游两个用例意图并在提交说明写明对应名：`TestSharedUDPClientTableSeparatesIngressInterfaces`、`TestSharedUDPClientStateReplacementKeepsNewBindings`（udp_state_test.go:138-182）。
3. MIGRATION.md 加一行：`shared_rewrite_prod_tests::sp1_udp_refused_before_listeners` 随 SHARED_UDP_NOT_WIRED 删除，意图（未起动集合关闭干净）由 `sp2_sp9_close_listeners_and_udp_nat` 接续。
4. shared_udp.rs 决定里登记差异 9（写回路径在核心 poll 中同步取接口锁/后端锁，reconcile 期间阻塞 worker）与差异 7/8（无 sendmmsg、监听器 Mutex 串行）；可选：bind_packet 先读 OOB 再取后端，或缓存命中时不取后端（上游顺序是先取后端，改顺序须写决定）。
5. 文档小修：模块头基线 `@e04d310` 改注明「protocol/ebpf 这几文件 e04d310 = 8fcc403」，SP9 的 shared_rewrite.go 行号补 8fcc403 对应（:178-191、:212）。

### 结论
- **批 44 审查：过**（行为清单齐，与上游差异 14 条均可接受，无正确性问题；须修 1–5 为测试/文档缺口，交编码1 在下一批前补。判为「过」是本审查人的取舍：缺的单测是与 TC 同构的胶水函数，且 §192 有同类先例；主代理可改判）。合入前提：编码1 CI run 53043061742（@248f8f3）GREEN（确认），批 44 预跑 jobs=all 全部非跳过作业绿。
- CI：编码1 run 53043061742（@248f8f3）GREEN；批 44 预跑 run 53046063632（wip/ci/m-r25-1 @b5c67ce，jobs=all）七作业全绿 VERDICT: GREEN（确认）。批 44 = 486af98 → d028f8d（ci(release): core-ebpf workspace 测试加 `--locked`，非特权/特权两步，预跑中两步均绿）→ b5c67ce（merge 248f8f3）。编码1 之后推的 f6d745d（仅文档）/138df56 合入时尚未绿，未纳入，留批 45（确认）。
- 486af98 PR run 53043699824 七绿（确认）；批 42 PR run 53042289559 取消系 `concurrency: release-${{ github.ref }}` 同 PR 被顶掉（确认 release.yml:32-34）。
- **批 44 已推入**：integrate/ebpf 486af98 → b5c67ce（快进，只推一次）（确认）。下一节 §194。

## §194 第二十五轮：批 45 审查（编码2 486af98..2102983：LN1–LN4 本地 UDP NAT 收敛、G2/G4/G5 单测、SD9 destroy reader 复查）（机动-r25，非作者线，约 06:40 CST）
审查人为机动线，非编码2（作者线）（确认）。上游参照：reF1nd/sing-box 8fcc403（protocol/ebpf）与 reF1nd/sing-ebpf c897f17c110c（internal/core/socket_destroy.go），仓库外只读（确认）。

### 范围与结构
- 3 个提交（在 integrate/ebpf 486af98 之上）：ffa85b1 LN1–LN4（新模块 ext/src/local_udp_nat.rs，tc_udp.rs TcUdpPath 与 TcUdpResets/TcUdpStats 去重，cgroup_udp_packet.rs CgroupUdpPath，executor 两条路径从 `StartState::local_udp` 取 NAT/表）、3113b1f G2/G4/G5 无内核单测、2102983 SD9 `recheck_backend_closed`；8 文件 +586/−38（确认 git diff --stat）。
- 新增 #[test] 10 个（local_udp_nat ln1/ln2/ln3_ln4；tc_udp ln1_shared_nat_counted_once、ln3_tc_udp_path_prepares_on_the_shared_table；cgroup_dataplane_tests ln3_cgroup_udp_path_on_the_inbound_nat、g2/g4/g5；socket_destroy_tests sd9），删除 0 个（确认）。Cargo.toml/Cargo.lock、release.yml、MIGRATION.md 未改（确认）。
- 行为清单：LN1–LN4 在 ffa85b1 提交说明与 local_udp_nat.rs 模块头；G2/G4/G5 在 3113b1f 提交说明（编号沿用 cgroup_udp_packet.rs 模块头 G1–G6）；SD9 在 2102983 提交说明与 socket_destroy.rs 表格（确认）。

### 上游事实核对（确认，8fcc403 逐处读）
- inbound.go:81 一个 `udpClientTable`；:422-424 `enableUDP && (localEnabled() || sharedSocketAssignEnabled())` 时 `newIdleUDPNATService(inbound, preparePacketConnection, udpTimeout)`，在 `NewInbound` 里建，一个 inbound 一份，lifecycle_start.go:46-47 `start()`，lifecycle_close.go:131 `Close()`。
- tc_connection.go:170-192 `prepareTCPacketConnection`：同一张表 claimNATState；`key.Scope == LocalCgroup` → cgroupPacketWriter，否则 tcPacketWriter；close 时 deleteWithCleanup 后释放 tcReturns、cgroup 重定向、TC assignment（后者只对 LocalTC/SharedTC，:194-195）。
- lifecycle_start.go:480 release reader 只 `i.udpNat.ReleaseSocket` 一次；interface_events.go:57 `Purge` 一次；diagnostics_snapshot.go:325 SessionCount = 一张表的 count，:328 只加一次 `i.udpNat.diagnostics()`；shared packet_rewrite 的 NAT 另建（shared_rewrite.go:64）并在 :330-332 另加。
- sing-ebpf c897f17 socket_destroy.go:44-56：`OpenUDPDestroyReader` 持 `b.access.RLock()` 跨 `newUDPDestroyReader`（含 2 s 探测），close 无法落在中间（与当前 sing-ebpf HEAD fd2e10a 无差异）。

### 重点逐条
1. **何时复用已有 NAT（LN1/LN2，作者自定）**：`LocalUdpNat::acquire` 在 `Weak` 能升级且 `!is_closed()` 时复用，否则新建 NAT + 新表并清空两条路由。上游 NAT 生命周期 = inbound 生命周期（New 建、Close 关）；本仓库 `StartState` 也是每个监听器对象一份（listener.rs:69 `StartState::default()`），一次启动内 TC 与 cgroup 两次 acquire 拿到同一个（第一条路径的读循环/`CgroupUdpStart` 持强引用），与上游「一个 inbound 一份」一致（确认读 executor.rs:596-622、:738-763）。已释放不复用：若某路径没有 UDP 监听器、读循环未起，NAT 在该函数结束即被 drop，下一条路径会新建并清路由——此时先登记的 resets/stats 槽只剩死 Weak，读为空，无害（推断）。已关闭不复用：本仓库生产路径目前没有显式关闭本地 NAT（close_resources 的 `owned.udp_nat` 是 StartOnce 占位，非此 NAT；上游 lifecycle_close.go:131 `i.udpNat.Close()` 无对应），所以 `is_closed` 分支只在测试（ln2）里走到；关闭靠读循环结束、Arc 归零。此缺口**先于本批存在**（批前 TC NAT 同样只靠 drop），本批未变坏；**可接受，登记为待办 T1**（确认 grep；影响为推断：监听器关闭后会话最多存活到空闲超时，持有的 writer 发不出去）。
2. **按同一对象去重的写法**：`TcUdpResets::nats()` 用 `Arc::ptr_eq` 把 TC 槽与 cgroup 槽的同一 NAT 合并为一个，release/purge 各调一次；`TcUdpStats::read` 对表与 NAT 分别按指针去重（表相同不重复加 count，NAT 相同不重复 `add`），两者独立判断，TC 槽 NAT 已死而 cgroup 槽活时仍按 cgroup 计一次。与上游 :325/:328/:480/interface_events.go:57「各一次」等价；单测 ln1_shared_nat_counted_once 断言 release 事件 1、session_count 1、queue_byte_capacity 为单份（确认）。写法正确；c2.md 提的「cgroup 槽可收成单槽」是可选简化，不阻塞（推断）。
3. **保留 n12_n13 的理由**：通用相加逻辑仍在（两个不同注册仍相加），只是生产路径不再走到；保留其用例守住「不同 NAT 仍相加」这一分支，并与新增 ln1 的「同一 NAT 只算一次」互补；tc_udp.rs N12–N13 文档已改写说明。**可接受**（确认）。删掉这一分支会让 `CgroupUdpDeps::nat`（cgroup_udp_packet.rs 文档注明仅供单独构建的测试用）的测试失去覆盖，故保留合理（推断）。
4. **探测失败换成 closed 的取舍（SD9）**：探测期间放锁是先前决定（不让后端其他用户等最长 2 s）；SD9 在探测后再看 `network.runtime.is_none()`，已关闭则关掉已验证的 reader 并回 `errBackendClosed`，探测失败也换成 closed。Go 的读锁只允许两种顺序：close 在 open 之前（回 closed）或之后（open 的结果原样返回，reader 由调用方随后关）；后端已关闭时「open 在前」的那种顺序下探测错误会原样上抛，release reader（lifecycle_start.go:474-477）对非 ErrClosed/EOPNOTSUPP 告警并 `signalCgroupRecoveryReaderError`——对一个已关闭的后端触发恢复没有意义，选「close 在前」把它变成安静停止。**可接受**（确认语义；对调用方的效果为推断）。仍在探测与复查之间存在窄窗（复查通过后立刻 close），此时交出的 reader 与 Go 的「open 在前」顺序一致，由调度器停止时关闭（推断）。
5. **LN4 无路由会话直接 close**：上游 NewPacketConnectionEx 总是路由；本仓库在 prepare 已要求有路径的前提下，只有 prepare 与 new_session 之间路由被清（新一轮 acquire）才会走到，关闭会话合理（推断）。
6. **行为清单与单测上游行号**：LN1 inbound.go:81、:422-424、udp_nat.go:75（32<<20）、:101（1024）；LN3 inbound_connection.go:194-202、tc_connection.go:177-181；LN4 inbound_connection.go:176-192；G2 inbound_connection.go:131-138；G4 tc_connection.go:176-189、cgroup_packet_writer.go:26-32/:50-57、:355-360；G5 inbound_connection.go:176-192；SD9 socket_destroy.go:44-56/:48-49——逐一在 8fcc403 / c897f17 打开核对，行号均对（确认）。每个新函数（acquire/set_tc/set_cgroup/Routes::{path,prepare,new_session,clear}、TcUdpPath、CgroupUdpPath、TcUdpResets::nats、recheck_backend_closed）至少一条单测覆盖（确认）。

### 与上游差异（本批引入或触及）
1. NAT 以 Weak 保存、按需新建（上游在 NewInbound 建、Close 关）：同一启动内等价；**可接受**（确认，见重点 1）。
2. 本地 NAT 无显式 Close（lifecycle_close.go:131），先于本批存在：**可接受，待办 T1**（确认）。
3. reply socket 池仍是 TC 启动各一份（上游 inbound.go:82 `udpReplySockets` 一个 inbound 一份）；cgroup 回复走 cgroup 监听器不用池，本批不涉及；**可接受**（确认）。
4. SD9 探测期间不持后端锁（Go 持读锁），复查后按「close 在前」处理：**可接受**（确认，见重点 4）。
5. LN4 无路由时关闭会话：**可接受**（推断，见重点 5）。
- 未发现正确性或死锁问题：`acquire` 只持 `current` 锁，回调（prepare/new_session）只取 routes 的短锁并在锁外调用路径；路由不持 NAT，无引用环（确认逐段读）。

### 另查：ext 的格式检查（确认）
- native/core-ebpf/Cargo.toml:33 `exclude = ["ebpf", "ebpf-progs", "ext"]`；release.yml core-ebpf 作业 Format 步（:216-219）只跑 `cargo +stable fmt --all --check`（workspace 成员）和 `rustfmt … ebpf/src/main.rs`；core-ebpf-ext 作业（:326-367）只有 test，无 fmt。故 ext 的格式**CI 不检查**，编码2 的说法属实。
- 一行修复且安全：在 Format 步加 `rustfmt +stable --edition 2021 --check ext/src/lib.rs`（rustfmt 沿 mod/#[path] 进子模块，按 native/core-ebpf/rustfmt.toml 读配置；ext/Cargo.toml edition 2021）。本地验证：2102983 上 rc=0；人为在 local_udp_nat.rs 与 #[path] 引入的 cgroup_dataplane_tests.rs 各放一处错格式，两处都报 Diff、rc=1（确认）。**但合并后不安全**：合入 2102983 后的批 45 树（761556a）上同一检查报两处未格式化，均来自批 44 编码1 的 248f8f3（ext/src/shared_udp.rs:246 `SharedReply::poll_write_back` 的 io::Error::new 行超 120 列；ext/src/diagnostics_snapshot.rs:843 `n14_shared_udp_adds_to_the_view` 的 Arc::new 折行），本批文件全部干净（确认）。加这一行会让 core-ebpf 作业红，而修这两处须改编码1 的文件，故本批**不改 CI**，已撤回本地未推送的 ci 提交（确认）。

### 须修项 / 待办（不阻塞本批）
- T1（待办，交主代理排队）：本地 UDP NAT 在 close_resources 中按 lifecycle_close.go:131 显式 `close()`（可经 `LocalUdpNat` 取当前 NAT），并补单测；同时决定关闭后 `LocalUdpNat` 是否清 current。
- T2（可选，编码2）：TcUdpResets/TcUdpStats 的 cgroup 槽在生产已与 TC 槽同一 NAT，可收成单槽；须写决定。
- T3（待办，批 46 前）：编码1 在 ext/src/shared_udp.rs、ext/src/diagnostics_snapshot.rs 跑 `rustfmt --edition 2021`（native/core-ebpf/rustfmt.toml）；之后 release.yml core-ebpf Format 步加 `rustfmt +stable --edition 2021 --check ext/src/lib.rs`（一行，已本地验证能覆盖 #[path] 子模块）。在此之前各线须手动 `rustfmt --check ext/src/lib.rs` 自查。
- 文档小修（编码2，可选）：G2 单测注释写 :131-135，与提交说明 :131-138 统一。

### 结论
- **批 45 审查：过**（LN1–LN4、G2/G4/G5、SD9 行为清单齐、上游行号均对；差异 5 条均可接受；无正确性/死锁问题）。合入前提：编码2 快通道 run 53045868185（@ffa85b1）、53046155123（@3113b1f）、53046315012（@2102983，core-ebpf/ext/privileged-tc 三绿）VERDICT GREEN（确认 ck-cgi14），批 45 预跑 jobs=all 全部非跳过作业绿。
- 编码1 的 138df56 及须修项提交不在本批，留批 46（确认）。
- CI 与推送：批 45 预跑 run 53049577847（wip/ci/m-r25-2 @761556a，jobs=all）panel/concordd/core/core-ebpf/core-ebpf-ext/core-ebpf-privileged-tc/build 七作业全绿，VERDICT: GREEN（确认）。批 45 = b5c67ce → 761556a（merge 2102983，无冲突）；**已推入** integrate/ebpf b5c67ce → 761556a（快进，只推一次）（确认）。下一节 §195。

## §195 第二十五轮：批 46 审查（编码1 B6 761556a..a2fe159：§193 须修 1–5、send_msg 去重、特权用例；编码2 2102983..a4412a3：cgroup 诊断 CD1–CD6/C1–C3）（机动-r25，非作者线，约 07:10 CST）

### 范围（确认）
- 编码1 wip/feat/r19-b6-dataplane @a2fe159，相对 248f8f3 新增：f6d745d（diagnostics_snapshot 文档）、138df56（合 integrate 486af98=批 43，冲突仅文档注释）、5a3a9de（send_msg 去重 US1–US2）、c80b1f9 + 9b75cf5（特权用例 SE1–SE7）、022ecdf（上游 udp_state_test.go:138-182 两用例）、2c96177（MIGRATION.md）、e0f16b4（基线/行号/并发差异登记）、a2fe159（SU-E4/SU-E5 单测）。快通道 run 53049580130（wip/ci/c1-r25-5 @a2fe159）ext/core-ebpf/privileged-tc 三绿，VERDICT GREEN（确认 ck-cgi14）。
- 编码2 wip/feat/r19-cgroup-backend @a4412a3（在 2102983 之上一个提交，10 文件 +550/−9）。快通道 run 53049841034（wip/ci/c2-r25-4 @a4412a3）三绿，VERDICT GREEN（确认 ck-cgi14）。
- 两线均无删测；新增函数均有单测（确认读 diff）。

### 编码1：§193 须修 1–5 落实情况
1. **部分落实**（确认）：a2fe159 加 sue4_new_packet_reaches_the_core_through_new_session（new_packet→NAT→new_session→SharedForward，断言 inbound 名、源=客户端、目的=original、一会话一核心流、第二包走表）、sue4_shared_reply_writes_through_the_session_and_ends_it（poll_write_back 写回、另一源 reserve 回复 token、无监听器时发送失败、session_ended 释放两 flow）、sue5_no_started_udp_listener_starts_no_loop（start_shared_udp_loops 无监听器 Ok）。**缺**：SharedReply 收到域名目的时回 `InvalidInput`（shared_udp.rs 中 "shared eBPF UDP reply from a domain"）无用例 → 留须修 M1。
2. **落实**（确认）：022ecdf 移植 `TestSharedUDPClientTableSeparatesIngressInterfaces`（:138-158）、`TestSharedUDPClientStateReplacementKeepsNewBindings`（:160-182），提交说明写名。
3. **落实**（确认）：2c96177 在 native/concordd/tests/MIGRATION.md 登记 `sp1_udp_refused_before_listeners`，去向写到 sp2_sp9_close_listeners_and_udp_nat 与 SU-E5。
4. **落实**（确认）：e0f16b4 在 shared_udp.rs 模块头登记 4 条并发差异（写回同步取接口锁阻塞 tokio worker、读循环每包取接口锁、无 sendmmsg、监听器 Mutex 串行）。可选优化（ArcSwap/RwLock）未做，写为差异即可，不另要决定（推断）。
5. **落实**（确认）：shared_udp.rs/shared_packet.rs/shared_udp_state.rs 写明所引文件 e04d310 = 8fcc403；SP9 补 @8fcc403:63-65、178-191、212（executor.rs、shared_rewrite_prod.rs、其测试）。

### 编码1：c1.md 差异清单逐条
- **A1** connectedBinding 由 atomic.Pointer 改为 RwLock 内字段：写入点一致，读者所见值一致，只多一次读锁 → **可接受**（确认语义，开销为推断）。
- **B1** 未接 NewOOBPacketBatch，逐包 NewPacket：与 TC 监听器 D6 同，按包分派结果相同 → **可接受**（推断）；做 recvmmsg 时再接。
- **B2** 写不取 lifecycleAccess.RLock，改由 send 时取监听器集合锁：与 close 竞争时回 "listener is unavailable"，与 Go 在已关闭集合上 writeUDP 结果一致 → **可接受**（确认读 ListenerSend 与 close 路径）。
- **B5** 批写恒走逐包 sendmsg 回退，无 sendmmsg：结果相同仅性能差，已在 e0f16b4 登记 → **可接受**，列性能待办（确认）。

### 编码1：send_msg 去重（5a3a9de）
- 新 core_ebpf_tc::udp_send::send_msg 与删去的 ext shared_udp::send_msg、cgroup_udp_packet::send_msg 逐行相同（sockaddr_in/in6 含 scope_id、控制消息空则不设、errno 原样），**语义不变**（确认逐行比对）。两个 ListenerSend 仍按源族取监听器、无监听器回 None；放在 tc crate 理由（tc 已依赖 libc，udp-nat 不宜加）成立（推断）。
- 测试迁移不删：g6_send_msg_delivers→tc us1_g6_send_msg_delivers_with_packet_info、sue6_send 的 sendmsg 半段→us1_sue6_send_without_control，新增 us1_send_msg_ipv6、us2_send_msg_error_is_errno、g6_listener_send_without_listener_is_none（确认）。

### 编码1：特权用例（c80b1f9/9b75cf5）
- SE1–SE5（shared_udp_e2e_tests）、SE6 jb4（per-CPU shared_stats 求和/回绕/越界）、SE7 sp8（生产 prepare 的后端为唯一 packet_rewrite 目标）：内容合理（确认读）。**未挂 TC 改写**，客户端看到的是 token 源而非 original——真正 veth+netns 端到端仍缺（确认）。
- **问题（待办）**：jb4、sp8 在 KITE_EBPF_PRIV=1 下缺 shared_network.o 时 `eprintln!("skipped…"); return;` 静默通过（确认读 shared_backend_prod_tests.rs、shared_rewrite_prod_tests.rs），CI 日志只见 `ok` 看不出是否真跑。应在 KITE_EBPF_PRIV=1 时缺对象即 panic → 待办 M2（不阻塞：同 job 内同门控的既有对象用例在跑，推断本次真跑）。

### 编码2：cgroup_diagnostics.rs 对照 sing-ebpf c897f17 cgroup_runtime.go:41-195（确认逐段）
- UdpStateDiagnostics/CgroupDiagnostics 字段与 :43-67 一致（Selections 除外）。CD1 nil→closed、三模式 disabled（:69-72）；CD2 runtime 无→closed、保留 path、UDP 为 disabled 态（:73-81、:153-158）；CD3 attach_mode 遍历已 attach 槽，disabled/单一/mixed（:89-98）；CD4 enable_udp 时 coarse/precise、socket_storage/lru（:99-107）；CD5 udpStateDiagnosticsLocked（:151-184）：cleanup 模式复用 RC1、userspace 模式复用 U4、observer 需 reader、fallback reason 默认 socket_release_unsupported、release_program sb_ebpf_rel(_notify)、state socket_release/release_notification/timeout_fallback；CD6 consume 三值（:186-195）。均一致。
- 差异 1（可接受，推断）：上游 udpRecoveryConsumeMode 挂在 backend 上，runtime 为 nil 时仍读出探测值；本仓库存在 runtime.socket 中，runtime 关闭后读 unknown。关闭时 C1 整体不采用，GET /ebpf 无可见差异（确认 apply_cgroup_diagnostics 的 closed 过滤）。
- 差异 2：selections（:82-84、:108-136，含 udp_storage/udp_time/udp_release、cgroup_attachment、recovery_batch、recovery_consume）不填。**取舍可接受**（推断）：它们不参与 state/current_issue（deriveDiagnosticsState 只看 cgroup_attach_mode），半填会把缺的机制读成"未选"；决定已写模块头（参考 NetProxy e04d310 从 registry 填）。代价：GET /ebpf 的 `cgroup.*` selections 与上游/NetProxy 不同，客户端若依此展示会看到空（推断）→ 待办 M5，等 cgroup selection registry 移植时补。

### 编码2：diagnostics_snapshot.rs 对照 8fcc403 diagnostics_snapshot.go（确认）
- C1 字段赋值与 Go `if !cgroup.Closed {…}` 一一对应（attach_mode、cleanup/userspace/storage/time、state、recovery_mode、map_pressure、network_generation、release_observer/fallback/program）。C2 仅 local=cgroup 时加 path/local/cgroup 附件（`localCgroupEnabled()`）。C3 有后端即 local scope 报 `cgroup`。语义一致。
- **行号偏差**（确认在 8fcc403 打开）：C1 实为 :102-118（selections 在 :103，代码注 :101）；C2 :157-165 正确；C3 实为 :294-296（注 :286-288 错）。→ 须修 M3（文档）。
- reader 选择：有 UDP 侧走 ProdCgroupUdp（present 即 reader!=nil），否则当前后端 reader=false；start() 时捕获，与既有 cgroup_stats 同时效（推断无回归）。C1 的 reader 只取后端自己的锁，不与快照其它锁嵌套（确认读 listener.rs 调用处）。

### 编码2：s8 与特权用例断言的改动
- s8_state_and_issue_are_derived **未改**（确认 diff）：它测的是 RuntimeView 无 cgroup（无后端）→ needs_attention/data_plane_unavailable，在 C1 下仍成立（无后端或已关闭不赋 attach_mode，上游同），保留合理；"有后端变 normal"由新 c1_c2 用例覆盖。
- cgroup_runtime_prod_tests rp_privileged_load_attach_update_close：原 `close_cgroup_runtime(&mut slot)` 改为包进 CgroupBackend 后 diagnostics→close_backend→diagnostics.closed。仍覆盖关闭（经 backend 路径，内部同函数，推断），并追加 attach_mode≠disabled、generation=3、state timeout_fallback/lru_fallback 断言。**合理**（确认读）。注意该断言把 CI 内核"无 socket release"写死；换内核可能需放宽（推断）。

### 须修项 / 待办（均不阻塞批 46）
- M1（编码1）：补 SharedReply 域名目的→`InvalidInput` 单测（§193 须修 1 的剩余半条）。
- M2（编码1）：特权用例在 KITE_EBPF_PRIV=1 下缺对象时 panic 而非静默跳过（jb4、sp8 及同类）。
- M3（编码2）：C1/C3 上游行号改为 8fcc403 :102-118（selections :103）、:294-296。
- M4（编码1）：veth+netns 挂 shared TC 程序的真端到端（客户端从 original 收回包）。
- M5（编码2，挂起）：cgroup selections 待 selection registry 移植后补。
- 仍挂：E1 上游 e04d310→8fcc403 shared_rewrite.go 漂移（prepareBackend 不再单独应用 starting policy、容量判断改 sharedBypassFlowCachePossible），待用户定。

### 结论
- **批 46 审查：过**（§193 须修 2–5 落实、1 大部分落实；A1/B1/B2/B5 可接受；send_msg 去重逐行等价；cgroup 诊断与上游一致，差异 2 条可接受；无正确性/死锁问题）。合入后预跑 jobs=all 全绿方可推 integrate/ebpf。
- CI 与推送（确认）：合并 761556a → 3587d27（merge a2fe159，无冲突）→ 2cadab1（merge a4412a3，文档头与字段冲突两边保留）。预跑 1 run 53052736178（wip/ci/m-r25-3 @6648e5b）core-ebpf-ext 编译红 E0063：编码1 N14 用例的 ListenerRuntime 缺编码2 新增 `cgroup` 字段（合并语义冲突，与 T3 无关；该 run 的 core-ebpf 连同新 Format 行为绿）。补 d94048a fix(core-ebpf-ext)，再放 T3：171c8cb style(core-ebpf-ext) rustfmt、d578a05 ci(release) Format 步加 `rustfmt +stable --edition 2021 --check ext/src/lib.rs`。预跑 2 run 53053498007（wip/ci/m-r25-4 @d578a05，jobs=all）七作业全绿，VERDICT: GREEN。**已推入** integrate/ebpf 761556a → d578a05（只推一次）。下一节 §196。

## §196 批 47 审查（编码1 r19-b6-dataplane @9906e72 + 编码2 r19-cgroup-backend @d4e233f，基于 integrate/ebpf d578a05；机动线非作者审）

范围（确认 `git log d578a05..`）：
- 编码1：2f8e1ef M1（SU-E4 域名回包单测）、494dc83 + 9906e72 M2（特权用例缺对象改 panic，改用 loader fixture shared_network.o）。4 文件 +64/−16。快通道 run 53056931970（@9906e72）VERDICT GREEN（确认 ck-cgi14）。
- 编码2：47e3db2 M3（上游行号注释）、d4e233f T1（本地 UDP NAT 关闭时显式 close，LN5）。6 文件 +99/−18。快通道 run 53056541810（@d4e233f）VERDICT GREEN（确认 ck-cgi14）。
- 新增单测 4 条（sue4_shared_reply_from_a_domain_is_invalid_input、privileged_object_is_an_aligned_elf、ln5_close_closes_the_nat_and_the_next_start_is_fresh、ln5_listener_close_closes_the_local_udp_nat），删 0（确认 diff）。

### 编码1 M1（2f8e1ef）
- 对照 8fcc403 shared_rewrite_connection.go:178-189（确认打开）：WritePacket 在 :182 `ensureReplyBinding(destination.AddrPort())`，FQDN 的 AddrPort 无效 → 拒绝。用例断言 InvalidInput、文案与 shared_udp.rs:229 一致、无 reserve、会话保留、session_ended 后表清空。**§193 须修 1 全部落实**（确认）。
- 差异（可接受，推断）：上游错误经 udpReplyRejected 包装并带 "recover missing shared-network UDP token for <dst>"；本仓库在写回前即以 InvalidInput 拒绝，文案不同。对客户端均为该次写失败，无行为差异。

### 编码1 M2（494dc83、9906e72）
- 494dc83 暴露出 BL/JB4/SP8 此前在 privileged-tc 中一直静默跳过（run 53056434586 三条 panic，确认编码1 报告）；§195 中「推断真跑」的判断错，此处更正。
- **测试专用函数放在非测试文件**：`privileged_shared_network_object` 在 tc/src/shared_backend_prod.rs，**已加 `#[cfg(test)]`、`pub(crate)`**（确认读 diff），不进生产构建，不进公开 API。放在此处而非某个 *_tests.rs 的理由成立：shared_backend_prod_tests 与 shared_rewrite_prod_tests 两个测试模块共用，且与 `built_in_shared_network_object` 相邻便于对照（推断）。有单测 privileged_object_is_an_aligned_elf（8 字节对齐、ELF 小端、有内置对象时即内置对象）。**可接受**。
- 8 字节对齐：`Aligned<[u8]>` 经 unsize 强转，与 embedded 一致；CI 编译并跑过（确认 run 53056931970 privileged-tc 日志 bl_prepare/jb4/sp8/se_shared_udp 四条 ok）。
- **测 fixture 而非构建产物的取舍**：privileged-tc 作业不设 CORE_EBPF_TC_OBJ_DIR，测的是提交入库的 loader/tests/fixtures/shared_network.o。fixture 与构建对象的一致性由 core-ebpf 作业「BPF objects (paths, r11, stack, md5, fixtures, golden)」步（release.yml:307-312，`--fixtures native/core-ebpf/loader/tests/fixtures`）保证（确认读 release.yml），所以 jobs=all 下 fixture 过期会在 core-ebpf 作业红；但 jobs=privileged-tc 单跑时若 ebpf-progs 改了而 fixture 未更新，特权用例测的是旧对象（推断）。**可接受，记待办 P1**：privileged-tc 改为拿 bpf-objects 产物并设 CORE_EBPF_TC_OBJ_DIR（需动 release.yml、作业依赖，单跑 privileged-tc 时无上游产物须保留 fixture 回退）。
- 注：tools/bpf-golden.sha256 记的是代码段哈希，不是文件 sha256（文件 sha256 d43704bd… ≠ 表中 b4547dac…，属正常，确认 release.yml:175 注释「code hashes」）。

### 编码2 M3（47e3db2）
- 仅注释（确认 diff 无代码行）。C1 :102-118（selections :103）、C3 :294-296 与 §195 核对一致；G2 改为 inbound_connection.go:100-111 → :125-169 并逐用例标子段。**§195 M3 落实**（确认）。

### 编码2 T1（d4e233f）对照 8fcc403 lifecycle_close.go:32-47、:129-135，udp_nat.go:130-139、:582-602（确认打开）
- 上游 closeResources 顺序：:36-39 TC dataPlane.Disable → :40 closeCgroupBackendOwner → :41 closeUDPResources（:130 closeListeners、:131 udpNat.Close）→ :42 closeTakenTCDataPlane → :46 保留检查。本仓库：stop_policy → udp_nat(StartOnce) → resources.close()（hooks：监听器、cgroup、TC hook 全部关闭）→ **close_local_udp** → 保留检查。监听器→NAT 相对顺序与上游一致；「保留失败 detach 时也关 NAT」与上游 :41 在 :46 之前一致（确认）。
- **差异 D1：NAT 在 TC data plane 完全关闭之后才关**（上游 NAT 在 :42 之前，此时 TC 仅 Disable 未 Close）。影响：NAT 关闭时逐会话的 TC 返回释放落到已关闭后端 → EBADF，按 tc_connection.go:215（tc_udp.rs:146-149 is_ebadf）静默，不告警；映射随后端一起释放，无残留（推断）。cgroup 侧两边都是后端先关（上游 :40 亦早于 :41），CU10 删除 redirect 对已关后端的告警行为两边相同（推断；udp-nat cgroup_packet.rs:380 限流告警）。**可接受**，且不晚于改动前（改动前 NAT 只在最后持有者 drop 时关，更晚）。
- **差异 D2：关闭后下次启动新建 NAT，上游同一 NAT 关闭后不可再 start**（udp_nat.go:133 `if s.started || s.closed.Load()`，NAT 只在 inbound.go:423 New 时建一次）。本仓库 LocalUdpNat::close 取走 current、清 routes，下次 acquire 新建 NAT+表（沿用 LN2「已关闭的不复用」）。上游 inbound 关闭后不重启，新配置生成新 inbound → 新 NAT；本仓库监听器可再 start，新建 NAT 与「新 inbound」语义等价，且不会把已关闭 NAT 交给新读循环（确认 acquire :88 过滤 is_closed）。**可接受**（推断）。
- 关闭实现：`current.lock().take()` 的守卫在语句末释放，nat.close() 在锁外（确认读），无锁嵌套；弱引用已失效（NAT 已因 drop 关闭）时无操作；重复 close 无操作（LN5c，有单测）。close 与 acquire 都在监听器 owned 锁内串行，routes.clear 不会误清新一轮 start 的路径（推断，依据 close_resources 持 &mut Owned）。
- 用例：local_udp_nat ln5 覆盖空 close、活会话被关、已关 NAT 不收包、新 NAT/新表、旧路径不再使用；listener ln5 覆盖 close_resources 路径调用。**足够**（确认读）。
- **§194 T1 落实**（确认）。

### 须修项 / 待办（均不阻塞批 47）
- P1（编码1 或机动，可选）：privileged-tc 拿 bpf-objects 产物测真实构建对象，fixture 作为单跑回退。
- 沿用：M4（veth+netns 挂 shared TC 的真端到端）、M5（cgroup selections 待 registry）、T2（resets/stats cgroup 槽收单槽，可选）、编码2 项 2（recordCounterSample cgroup 样本）、项 3（PK12 bypass-mark 探测运行/判定）、E1（上游 shared_rewrite.go e04d310→8fcc403 漂移，待用户定）。

### 结论
- **批 47 审查：过**（确认逐段读 diff 并对照上游 8fcc403）。M1/M2/M3/T1 落实；`privileged_shared_network_object` 已 `#[cfg(test)]`；D1/D2 可接受；无正确性/死锁问题。合入后预跑 jobs=all 全绿方可推 integrate/ebpf。
- CI 与推送（确认）：合并 d578a05 → 9fdf3b4（merge 9906e72，无冲突）→ 158c9f2（merge d4e233f，无冲突），10 文件 +163/−34；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。编码2 分支在合并期间已前进到 ef971a8（CS1-CS3，不在本节范围，未合，留下一批）。预跑 run 53059665552（wip/ci/m-r25-5 @158c9f2，jobs=all）七作业全绿，VERDICT: GREEN；privileged-tc 日志 bl_prepare/jb4/sp8/se_shared_udp 四条 ok、51 passed（合并树上真跑）。**已推入** integrate/ebpf d578a05 → 158c9f2（只推一次）。下一节 §197。

## §197 批 48 审查（编码2 r19-cgroup-backend d4e233f..72022a7：ef971a8 CS1–CS3 cgroup 计数样本、72022a7 PK12 bypass-mark 内核探测接入生产；基于 integrate/ebpf 158c9f2；机动线非作者审）

范围（确认 `git diff 158c9f2...72022a7`）：5 文件 +208/−31（docs/cgroup-backend-plan.md、native/concordd/tests/MIGRATION.md、ext/src/diagnostics_snapshot.rs、tc/src/cgroup_prepare_prod.rs、tc/src/cgroup_prepare_prod_tests.rs）。新增单测 4 条（cs1_cgroup_counter_sample_carries_the_stat_errors、cs2_cs3_cgroup_sample_instance_follows_the_backend、pk12_bypass_marks_probe_only_a_non_empty_policy、特权 pk12_privileged_mark_probe_on_this_kernel），退役 1 条（pk12_bypass_marks_without_the_mark_probe，已登记）。快通道 run 53059601296（@ef971a8）、53059879881（@72022a7，含 concordd）VERDICT GREEN（确认 ck-cgi14）。本批不含编码1。

### ef971a8 CS1–CS3 对照 8fcc403 diagnostics_snapshot.go:333-375、:485-507（确认打开）
- CS1：上游 readStat（:360-367）失败计 0 并 `errors.Join` 进 sampleError，:375 `recordCounterSample(&diagnostics, "cgroup", backend, sampleError)`。本仓库 N11 之后 `samples.record(&mut d, "cgroup", owner, sample_error, rand_text)`，位置同在 admission 计数之后、finish 之前；available = err 为空；error 为逐行连接（用例断言 `"stat 2: …\nstat 5: …"`，与 errors.Join 的换行连接一致）；失败读仍计 0（用例断言 redirect_admission_failures=1 即另一读的 1）；instance id 26 字符对应 rand.Text()。无后端无样本（确认读 diff 与用例）。
- CS2：CounterSampleRecorder.record（config runtime_diagnostics.rs:734-753，既有）= recordCounterSample：owner 不同或无 id 时重抽，否则沿用。一致（确认）。
- **CS3 来源标识：Arc 地址代 Go backend 指针**。风险在于 Go 的 map 里 `owner any` 持有指针、对象不会被回收、地址不会复用；本仓库 recorder 只存 u64，若旧 reader 释放后新 reader 分配到同址，会误沿用旧 id。核实生产路径（确认读 listener.rs:319-332、diagnostics_snapshot.rs:514-522）：每次 start 成功都新建一个 ListenerDiagnostics（含新 recorder），其 view 闭包捕获本次 start 的 ListenerRuntime（含 `cgroup_stats` 的 Arc 克隆），所以同一 recorder 看到的 reader 在其整个生命周期内被自己持有、地址不可能复用；close 先 unregister 再关。结论：**可接受**（确认）。附注（推断）：生产中同一 recorder 的 owner 实际恒定，CS2「换 owner 重抽」分支只在单测可达；上游 Inbound 跨重启保留 diagnosticsCounterSources，换 backend 重抽，本仓库重启即新 recorder 新 id，对外等价。
- `build_snapshot` 保留签名、每次一次性 recorder，仅测试与旧调用点用；生产走 `ListenerDiagnostics::diagnostics` → `build_snapshot_sampled`（持 Mutex，外层 DiagnosticsApiCache 串行，无锁嵌套问题，推断）。
- 文档头「未接」清单同步删去 cgroup 样本（确认）。

### 72022a7 PK12 对照 sing-ebpf c897f17 cgroup_mark.go:11-47、cgroup_mark_probe.go:22-110（确认打开；c897f17 与 fd2e10a 这两个文件及 cgroup_attachment.go 无差异，确认 git diff）
- 行为：`prepare_bypass_marks_with` 直接调既有 `core_ebpf_selfbypass::cgroup_mark::prepare_cgroup_bypass_marks`（normalize → 空则返回 → 探测一次 → E.Cause 前缀），与 cgroup_mark.go:38-47 一致；单测用假探测覆盖 PK12a/b/c 与文案逐字（确认读用例）。
- **时机**（确认）：上游 PrepareCgroup（cgroup_backend.go:152-176）顺序 validateCgroupMapCapacity → prepareCgroupNetnsFilter → prepareCgroupBypassMarks → 之后才校验 redirect、打开 cgroup、占槽、回收 hook。本仓库 prepare_cgroup_checks（tc/src/cgroup_prepare.rs:162-172）同序，探测在打开配置的 cgroup 之前。一致。
- **挂载位置与清理**（确认读 selfbypass real.rs:380-470，本批未改）：读 /proc/thread-self/cgroup 取**调用线程**的 cgroup（不是配置的拦截 scope，与上游 :33-40 注释一致；Rust 线程固定在 OS 线程，无需 LockOSThread）；AttachPolicy::Shared（= attachCgroupProgramShared 的 multi-only，不顶替既有 owner）；connect 127.0.0.1:9（PROBE_PORT=9）；结果读完后无论成败都 `attached.close()`，错误与探测错误按 E.Errors 合并（join_probe_and_close）；attach 失败时 attach_cgroup_program 关闭 program fd 与 cgroup fd（cgroup_attach.rs:209-229），其余 hook 程序在 close 之后 drop。与上游 defer 顺序（attached.Close 先于各 program.Close）一致。探测窗口内该 cgroup 所有 connect4 都会经过探测程序，但程序恒放行、只在私有 cookie 上写结果，与上游相同（推断，依据指令与上游注释 :72-73）。
- **失败对启动的影响**：上游 PrepareCgroup 直接返回错误 → cgroup 后端启动失败；本仓库 map_err(TcError::invalid) 返回，监听器 start 失败并回滚（确认 listener.rs:320-324）。一致。错误分类为 Invalid 是既有映射（本批未改）。**空策略不探测**：NetProxy 不配 bypass marks，生产常规路径不新增任何内核动作（确认 PK12b 用例）。
- 特权用例：未钉时接受成功或上游 cause+not supported/helper 缺失，与上游 cgroup_mark_integration_test.go:25-36（SING_EBPF_TEST_CGROUP_MARK 未设时 nil 或 ErrNotSupported 皆可）同口径（确认）。run 53059879881 privileged-tc 中该用例 ok（确认，编码2 报告与 ck-cgi14）；走的分支未打印（推断为成功）。
- **MIGRATION 登记**：native/concordd/tests/MIGRATION.md 新节列出退役用例、原锁定行为（临时拒绝 MARK_PROBE_NOT_PORTED，上游无此拒绝）与去向（新单测 + 特权用例），格式与前节一致（确认）。常量 MARK_PROBE_NOT_PORTED 全仓无残留引用（确认 grep 72022a7 树）。docs/cgroup-backend-plan.md 旧决定划掉并注明（确认）。

### 须修项 / 待办（均不阻塞批 48）
- R1（可选，编码2）：privileged-tc 给 pk12_privileged_mark_probe_on_this_kernel 设 `KITE_EBPF_TEST_CGROUP_MARK=required`（ubuntu-24.04-arm 6.x 内核 ≥5.12）或以 --nocapture 打印结果，把「成功」分支钉住；否则内核回退到 unsupported 也会静默通过。
- 沿用：P1、M4、M5、T2、E1；其它 counter 源样本（:378-447）、udp.receive 未接。

### 结论
- **批 48 审查：过**（确认逐段读 diff 并对照上游）。CS1–CS3 与 recordCounterSample 一致，Arc 地址作 owner 在生产中无复用风险；PK12 探测时机、挂载（调用线程 cgroup、multi-only）、清理与失败语义与上游一致；退役用例已登记。合入后预跑 jobs=all 全绿方可推 integrate/ebpf。
- CI 与推送（确认）：合并 158c9f2 → d559e48（merge 72022a7，无冲突，5 文件 +208/−31）；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。预跑 run 53062765979（wip/ci/m-r25-6 @d559e48，jobs=all）七作业全绿，VERDICT: GREEN。**已推入** integrate/ebpf 158c9f2 → d559e48（只推一次）。编码1 b55890a（M4 veth+netns E2E）在预跑开始后才到，未纳入，留批 49。下一节 §198。

## §198 批 49 审查（编码1 r19-b6-dataplane 9906e72..b55890a：M4 veth+netns shared UDP 真端到端；编码2 r19-cgroup-backend 72022a7..987a54e：CR1–CR6 / TS1–TS3 计数样本；基于 integrate/ebpf d559e48；机动线非作者审）

范围（确认 `git log d559e48..b55890a`、`git log d559e48..987a54e` 各只一个提交）：
- b55890a：2 文件 +440（tc/src/lib.rs 挂模块、新 tc/src/shared_udp_netns_e2e_tests.rs 437 行），1 条特权用例 `e2e_shared_udp_through_the_tc_rewrite_over_the_kernel`（#[ignore] + KITE_EBPF_PRIV=1，两种校验和模式）+ 1 条非特权单测 `is_token_is_the_upper_half_of_loopback`；不改生产代码。快通道 run 53060271093 VERDICT GREEN，privileged-tc 52 passed（此前 51，新用例真跑，确认 c1 报告与 ck-cgi14）。编码1 分支上其后的 79f6b4b（P1 改 release.yml）及更新提交不在本批。
- 987a54e：9 文件 +778/−2（新 tc/src/tc_stats.rs + tc_stats_tests.rs、新 ext/src/diagnostics_counters.rs；tc backend.rs / aya_load.rs / lib.rs，ext diagnostics_snapshot.rs / listener.rs / lib.rs），新增单测 9 条（ts1_ts2_*、ts1_first_failed_read_is_the_error、ts3_*、cr1_shared_rewrite_counters_and_sample、cr1_unexposed_shared_counters_read_as_failed、cr2_*、cr3_cr4_*、cr5_*、owner_of_is_the_allocation、cr6_read_counters_from_the_running_owners），删 0。快通道 run 53063362892（jobs=ext,core-ebpf,privileged-tc）VERDICT GREEN（确认）。

### b55890a M4 对照 sing-ebpf c897f17 runtime/shared_rewrite_traffic_netns_test.go（确认打开；该文件 c897f17 与 fd2e10a 无差异，git diff 为空）
- **生产路径**（确认逐行读）：E2E1 用 `new_prod_shared_runtime` + `SharedKernelRuntime::reconcile(&[router], &[host])`，后端由 `prepare_prod_shared_backend(&config, Some(privileged_shared_network_object()), …)` 经生产 PrepareBackendFn 建；route_localnet 由 reconcile 自己写（测前断言 "0"、后断言 "1"），clsact ingress/egress direct-action 由生产 attach 挂；flow backend 取自 `SharedKernelRuntime::flow_backend`。监听器 `ProdListener::open_at` + `InternalListenerSet::start`、读循环 `spawn_udp_read_loop`、绑定 `shared_packet_binding`、回包 `SharedPacketWriter::write`、关会话 `close_shared_session` 全是生产函数。上游测试是直接 `PrepareSharedPacketRewrite` + `attachSharedRewriteOrSkip` + 手动 `enableSharedRewriteLocalnet` 的后端级测试，本用例走的是更上一层的 runtime reconcile/close，覆盖面大于上游（确认）。
- 测试内的两个适配器 `Flows`、`ListenerSend` 与 ext/src/shared_udp.rs:78-122 `UdpFlows`、`ListenerSend` 逐行相同（仅 Mutex 中毒处理 unwrap vs into_inner 不同）；tc crate 不能依赖 ext，复制可接受（确认对比）。
- **E2E1–E2E8 对照**：
  - E2E1 ↔ :48-98（veth、10.253.0.1/24、客户端 netns、关 tx 校验和、localnet、attach、Enable）：一致；上游 4 例含 tcx/*，本仓库只跑 clsact 两例（TCX 不做，符合定案）。
  - E2E2/E2E4 ↔ :215-266 `exchangeSharedRewriteUDP` 8 个 64+100·i 字节报文、目的为 127.128.0.0/9 token、回包负载一致：一致；本用例另断言收包 ifindex = router、回包源 = 203.0.113.20:4433（上游用 connected socket 隐式校验源），更严（确认）。
  - E2E3 走真实后端 LookupFlow 取原目的 + ifindex（上游只在 TCP 段 :164-171 做 LookupFlow），扩展（确认）。
  - E2E5 ↔ :268-297「no checksum」：上游从客户端 netns 发原始帧（校验和 0），本用例用 SO_NO_CHECK(11) 套接字让内核发 UDP 校验和 0，进入同一 ingress 分支；只断言源 IP 不同端口（上游断言完整 source 40002），可接受（推断：SO_NO_CHECK 在 IPv4 UDP 发送路径确实写 0 校验和，CI 两模式均过为佐证）。
  - E2E6 另一目的回包预留 reply token：上游无流量测试，本仓库新增（确认）。
  - E2E7 ↔ :100-113 rewrite failures / token reservation failures = 0：一致；rewrite failures 经 `loaded.shared_stat(STAT_REWRITE_FAILURE)` 读（也说明 shared_stat 在 SharedFlowRuntime 上已有，只是未经 SharedFlowBackend 暴露，见 987a54e S1）。
  - E2E8 close 后 filter 无 direct-action、route_localnet 回 "0"：上游靠 t.Cleanup，本用例显式断言，更严（确认）。
  - 未覆盖（已在模块头登记）：TCP 交换 :144-213、页分片帧 :270-282（sendPagedFrame）、TCX。记为待办 M4a（TCP）/M4b（paged frame），不阻塞。
- **netns / route_localnet 清理**（确认读 delivery_hook_prod_tests.rs:372-381 `isolated`）：整个用例在 `isolated` 的线程里 `unshare(CLONE_NEWNET)`，`ip` 子进程 fork 自该线程继承其 netns；客户端另一线程再 unshare，并以 `/proc/<pid>/task/<tid>/ns/net` 路径移入 veth 对端（iproute2 对含 '/' 的 netns 参数按路径打开）。veth、clsact、route_localnet 都在私有 netns 内，线程退出 netns 即销毁，**宿主 netns 不受影响，失败/panic 也不残留**（确认）。panic 时 scope 闭包捕获的 `done_tx` 随展开 drop，客户端线程 `done.recv()` 返回，不会挂死；客户端线程失败则路由侧 recv_timeout 超时 panic（确认读控制流）。
- 小问题（不须修）：`set_transmit_checksum_offload` 的 `name.len()` 未限 ≤15（仅测试常量 6 字符）；IfReq 布局 16+8+16=40 = IFNAMSIZ+24 与上游一致（确认）。当前 privileged-tc 用的是 loader fixture 对象（P1 未合），P1 合入后自动改测 CI 构建对象（推断）。
- 结论：**过**。

### 987a54e CR1–CR6 / TS1–TS3 对照 sing-box 8fcc403 diagnostics_snapshot.go:379-446、:491-507、:595-610 与 sing-ebpf c897f17 internal/core/tc.go:43-76、:1047-1110（确认打开）
- **TS1–TS3**：`read_tc_stats` 按 tc.go:1075-1107 索引顺序读 11 项、首个失败即返回（无部分结果）；abi `stat::*` 0..10 与 tcStat* iota 一致（确认 abi/src/tc.rs:78-91）；return_lookup_failures = 四项 wrapping 和（Go uint64 溢出回绕，同）；逐 CPU 求和 wrapping（同）。关闭（objects=None）与无 `tc_stats` map 皆 EBADF（tc.go:1049-1059 errBackendClosed），`TcObjects::tc_stat` 默认 closed（确认）。`read_tc_stat_fd` 在 map_fd 已 dup 后又 try_clone 一次，多一次 dup、随即关闭，无泄漏（确认），可接受。Go 取 access.RLock，本仓库 `self.lock()` 互斥——只读 11 次 map，持锁时间短，可接受（推断）。
- **CR1 shared_rewrite**（:379-407）：四读顺序、成功才赋值、错误 errors.Join（本仓库换行连接，与 §197 CS1 同口径）、sample 不可用：一致。`shared_rewrite.` selections（:384）未接，已登记。
- **CR2 fakeip_icmp**（:408-418、:595-610）：任一端启用才记；各启用源三读、失败加 0 并 join；owner 为二元组。一致。生产两端 ICMP echo reply 均未加载（ICMP_ECHO_REPLY_ENABLED=false、shared BO5），故生产永不记样本，与上游「未启用不记」一致（确认）。二元组用 DefaultHasher 混成 u64：碰撞概率可忽略（推断）。
- **CR3/CR4 tc / process**（:420-446）：先记样本再成功才写 12 个 tc_* / 2 个 process_*，一致（确认逐字段对照 :424-435）。
- **CR5**：位于 cgroup（:375）与 `i.counters.snapshot()`（:378）之后，顺序 shared_rewrite→fakeip_icmp→tc→process，一致（确认 build_snapshot_sampled 调用点）。
- **CR6 锁**：interfaces 锁内只克隆 Arc（tc_backend.get()、未关闭 shared plane 的 flow_backend），放锁后再读各自的锁；process tracker 槽的锁单独取。无锁嵌套（确认读 diff）。`SharedKernelRuntime::flow_backend` 返回存储 Arc 的克隆（shared_backend_ops.rs:510-512），同一后端多次快照 owner 稳定（确认）。
- **取舍 1：shared 三项未暴露按读失败处理**（确认 diagnostics_counters.rs FlowBackendCounters）。后果：只要 shared packet_rewrite 后端在跑，shared_rewrite 样本恒 available=false，`available_counters()`（config runtime_diagnostics.rs:554-556，任一样本不可用即 None）整组为 None，diagnostics_render.rs:202-220 把**全部**计数显示为「未知」并列出三行相同的 "not exposed" 错误——包括本可读的 tc/process/cgroup 计数。相比本批之前（无 shared_rewrite 样本、计数可见为 0）是可见的退化；但不编造 0、语义诚实，且修复面很小。判定：**可接受合入，记须修 S1**（见下）。
- **取舍 2：Arc 地址作来源标识**。§197 CS3 可接受的前提是「recorder 生命周期内 owner 被 ListenerRuntime 持有、地址不可能复用」。本批**前提不成立**：tc backend 与 shared flow backend 是每次快照从 interfaces 现取的，同一 start（同一 recorder）内 shared 后端会在接口全部消失时 close 并置 None（shared_dataplane.rs:785-793），接口回来时 prepare 新后端（:563-569）；tc data plane 亦可经 set_tc_data_plane 替换（ext interfaces.rs:121-130）。旧 Arc 释放后同类型新分配落到同址的概率不低（同尺寸类，推断），此时 recorder 看到相同 owner、不重抽 instance id，而新后端计数已从 0 开始——正是上游 :489-490 注释「reconciliation may replace a source and reset its counter maps」要防的情况。Go 的 map 持有 owner 指针使其不被回收，无此问题。判定：只影响诊断的 instance id（消费方据此判断计数重置），不影响数据面，**不阻塞，记须修 S2**。
- 结论：**过**（附 S1、S2）。

### 须修项 / 待办（均不阻塞批 49）
- **S1（须修，编码1 + 编码2）**：编码1 在 `SharedFlowBackend` 暴露 `shared_stat(index)`（或 rewrite_failures / ingress / egress fragment passes 三个 accessor，默认实现可返回错误），内部转 `SharedFlowRuntime::shared_stat`；随后编码2 把 ext/src/diagnostics_counters.rs `FlowBackendCounters` 三个方法改为真读，`cr1_unexposed_shared_counters_read_as_failed` 改写或退役登记 MIGRATION。在此之前 shared packet_rewrite 运行时整组计数显示「未知」。
- **S2（须修，编码2）**：计数样本 owner 防地址复用。建议二选一：CounterSampleRecorder 在条目里持有 owner 的 Arc/`Arc<dyn Any + Send + Sync>` 克隆（与 Go 保持指针同义），或各后端带单调递增的实例序号作 owner（shared plane 每次 prepare_backend +1、set_tc_data_plane +1）。加单测：释放旧后端、新后端（可构造同址或直接注入相同 u64 + 不同序号）必须重抽 instance id。cgroup（CS3）可顺带统一。
- 待办：M4a TCP 交换、M4b 页分片帧（上游 :144-213、:270-282）；P1（79f6b4b，下一批）；R1（3bd4e96 已在编码1 分支）；T2、M5、E1；udp.receive（需 batch reader，单独立项）；`shared_rewrite.` / `cgroup.` selections。

### 结论
- **批 49 审查：过**（确认逐段读 diff 并对照上游）。b55890a 走生产 runtime reconcile/close 路径，E2E1–E2E8 覆盖并严于上游 UDP 段，netns/route_localnet 全在私有 netns 内、无残留；987a54e TS/CR 行为与上游一致，S1、S2 为诊断层须修项，不阻塞。合入顺序 b55890a → 987a54e，合入后预跑 jobs=all 全绿方可推 integrate/ebpf。
- CI 与推送（确认）：合并 d559e48 → 0cb9a0d（merge b55890a，无冲突）→ 0815031（merge 987a54e，tc/src/lib.rs 自动合并无冲突），10 文件 +1218/−2；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。预跑 run 53066412756（wip/ci/m-r25-7 @0815031，jobs=all）七作业全绿，VERDICT: GREEN。**已推入** integrate/ebpf d559e48 → 0815031（只推一次）。编码1 的 79f6b4b（P1）、3bd4e96（R1）等不在本批。下一节 §199。

## §199 批 50 审查（编码1 r19-b6-dataplane 0815031..89d4a3c：79f6b4b P1 privileged-tc 测 CI 构建对象、3bd4e96 R1 钉 pk12 成功分支、89d4a3c JB5/CR1 shared_stat 暴露与计数真读；另两个合并提交 5461ba6 = integrate/ebpf d559e48、bac978a = 编码2 987a54e，均已在 0815031；基于 integrate/ebpf 0815031；机动线非作者审）

- CI（确认 ck-cgi14）：快通道 run 53066289366（wip/ci/c1-r25-14 @89d4a3c，jobs=ext,core-ebpf,privileged-tc）GREEN；jobs=all run 53065846264（wip/ci/c1-r25-13 @3bd4e96）七作业 GREEN；单跑回退 run 53063188742（@79f6b4b，jobs=privileged-tc）GREEN（编码1 报告所列，core-ebpf skipped 时 privileged-tc 照跑）。
- 两个合并提交：`git log 0815031..89d4a3c --no-merges` 只有上述三个提交；5461ba6/bac978a 合入的 d559e48、987a54e 均为 0815031 的祖先，合批不引入未审内容（确认）。

### 79f6b4b P1（release.yml + tc 测试支撑）
- **作业组合**（确认读 89d4a3c:.github/workflows/release.yml:386-440）：`needs: [core-ebpf]` + `if: !cancelled() && (…原条件…)`。
  - jobs=all / push / PR：core-ebpf 成功 → download-artifact `bpf-objects` → 「Object source」步 find shared_network.o 所在目录、核对 tc/tc_storage/private_lookup/shared_network 四个 .o 非空、写 `CORE_EBPF_TC_OBJ_DIR` 入 GITHUB_ENV，后续两个 cargo test 步均生效；tc/build.rs:11 `rerun-if-env-changed=CORE_EBPF_TC_OBJ_DIR` 保证嵌入被重建（确认）。
  - 单跑 privileged-tc：core-ebpf skipped，默认 success() 会连带跳过，`!cancelled()` 覆盖之；下载步 `if: needs.core-ebpf.result == 'success'` 不执行，回退 fixture 并打 notice（确认逻辑；run 53063188742 佐证）。
  - core-ebpf 失败：privileged-tc 仍以 fixture 跑；整体已因 core-ebpf 红而红，不会掩盖（确认）。workflow 被取消：不跑（确认）。
  - artifact 上传（:315-322）为 `always()`、`if-no-files-found: warn`，路径为 KITE_EBPF_OBJ_DIR/*.o 与 KITE_CORE_BPF_OBJ 两处，upload-artifact 取公共祖先，故下载后目录层级不定——用 find 定位是必要且正确的（确认）。若 core-ebpf 成功而 artifact 内缺对象，Object source 步 exit 1（显式红，不静默回退，确认）。
  - `build` 仍只 needs [core, core-ebpf, concordd, panel]，不等 privileged-tc；privileged-tc 由并行改为排在 core-ebpf（timeout 75 分）之后，jobs=all 墙钟增加约 privileged-tc 本身时长（推断），可接受。
- **po_privileged_object_source_is_reported**（shared_backend_prod_tests.rs）：三分支——运行时有 CORE_EBPF_TC_OBJ_DIR 且内置 ⇒ 内置对象与该目录 shared_network.o 逐字节相等、TC 对象已嵌入；内置而无运行时变量 ⇒ 来源为 built；无内置 ⇒ 运行时不得设该变量且与 fixture 逐字节相等。钉住了「下载成功但未嵌入」这一最可能的静默退化（确认）。该用例非 #[ignore]，也会在 core-ebpf 作业工作区测试中跑（走分支一），无副作用（确认）。测试支撑函数 `#[cfg(test)]`，无上游对应，已注明（确认）。
- 小问题（不须修）：Object source 步只核对四个 TC 对象，cgroup 变体对象不核；build.rs 在目录缺 cgroup_*.o 时的行为由 N3 既有用例覆盖（推断）。

### 3bd4e96 R1
- 只给 privileged-tc 的「Privileged core-ebpf-tc tests (sudo)」步加 `KITE_EBPF_TEST_CGROUP_MARK: required`；runner 为 `sudo -E env KITE_EBPF_PRIV=1`，-E 保留该变量（确认）。tc/src/cgroup_prepare_prod_tests.rs:257-279 读取 required|unsupported，未知值 panic（确认），与上游 cgroup_mark_integration_test.go 的 SING_EBPF_TEST_CGROUP_MARK 同义。run 53065834573/53065846264 日志 pk12 ok（编码1 报告，确认 GREEN）。
- 备注（不须修）：core-ebpf 作业的特权工作区步（也跑 tc 的 pk12）未钉，仍接受两种结果；selfbypass 的 cgroup_mark_integration_tests 亦未钉。可选 T4：在 core-ebpf 特权步同样设 required。

### 89d4a3c JB5 / CR1（对照 sing-ebpf c897f17 internal/core/shared_network_flow.go:515-566，确认打开，该段在 c897f17 与 fd2e10a 一致）
- 索引：abi/src/shared_network.rs:14-17 TOKEN_RESERVATION_FAILURE=0、REWRITE_FAILURE=1、INGRESS_FRAGMENT_PASS=2、EGRESS_FRAGMENT_PASS=3 ↔ 上游 :515-518 常量 0..3（确认）。
- `shared_flow_janitor::shared_stat(backend, index)` ↔ `sharedStat`（:544-566）：runtime None ⇒ EBADF（errBackendClosed）；有 runtime ⇒ `SharedFlowRuntime::shared_stat`，生产 AyaSharedRuntime（shared_backend_prod.rs:819-837）无 `shared_stats` map ⇒ EBADF（上游 statsMap nil ⇒ errBackendClosed），否则 PerCpuArray 逐 CPU wrapping 求和（Go uint64 回绕，同）。`token_reservation_failures` 改为调它（:521-523 同形，确认）。
- `SharedFlowBackend::shared_stat` 默认 EBADF（nil backend）；唯一实现是 `Mutex<SharedRewriteBackend<R>>`（git grep 确认无其他转发包装会落到默认实现）。上游 RLock、本仓 Mutex 独占——读一次 map，持锁短，可接受（推断，与 §198 TS 同口径）。
- ext `FlowBackendCounters` 三项改真读，`SHARED_STAT_NOT_EXPOSED` 删除（89d4a3c 树内 git grep 无残留，确认）；模块头决定改写（selections 仍缺，已登记）。
- 测试：tc jb5（四索引、越界错误、close 后 EBADF、无 map EBADF、nil 默认 EBADF）；ext cr1 新用例（四项按索引、单项失败只缺该项且错误一行、nil 四项失败四行）；cr6 断言 rewrite_failures / shared_egress_fragment_passes 真值与样本 available（确认读 diff）。退役 `cr1_unexposed_shared_counters_read_as_failed` 已登记 MIGRATION.md 新节（确认），符合「不删测试、退役登记」。
- **§198 S1 关闭**（确认）：shared packet_rewrite 后端在跑时 shared_rewrite 样本四读成功即 available，`available_counters()` 不再整组 None；生产真机未验（推断）。
- S2（owner 防 Arc 地址复用）不在本批范围，仍开放。

### 结论
- **批 50 审查：过**（确认逐提交读 diff、对照上游）。无新须修项；可选 T4（core-ebpf 特权步也钉 R1）。开放：S2；M4a/M4b；T2、M5、E1；udp.receive；selections。
- 合入：integrate/ebpf 0815031 ← `merge --no-ff 89d4a3c`，预跑 jobs=all 全绿并在 privileged-tc 日志确认 built object 来源与 E2E 用例 ok 后方可推。
- CI 与推送（确认）：合并 0815031 → 177017d（merge --no-ff 89d4a3c，无冲突），9 文件 +232/−29；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。预跑 run 53069350160（wip/ci/m-r25-8 @177017d，jobs=all）七作业全绿，VERDICT: GREEN；privileged-tc（job 164336729714）日志：`object source: built objects (bpf-objects artifact of core-ebpf, …/bpf-objs)`、`shared_network.o source: built object (CORE_EBPF_TC_OBJ_DIR); 359544 bytes; TC objects … built in: true`、env `KITE_EBPF_TEST_CGROUP_MARK: required`、pk12 / e2e_shared_udp_through_the_tc_rewrite_over_the_kernel ok、53 passed + delivery 15 passed。**已推入** integrate/ebpf 0815031 → 177017d（只推一次）。下一节 §200。

## §200 批 51 审查（编码2 r19-cgroup-backend 0815031..154b858：单个提交 154b858 fix(core-ebpf-ext) S2 计数样本 owner 防地址复用；基于 integrate/ebpf 0815031，合入目标 177017d；机动线非作者审）

- CI（确认 ck-cgi14）：快通道 run 53069559451（wip/ci/c2-r25-9 @154b858，jobs=ext,core-ebpf,privileged-tc）core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc 全 success，VERDICT: GREEN。`git log 177017d..154b858` 只有 154b858 一个提交，merge-base = 0815031（确认）。
- 改动面（确认读 diff）：config/src/runtime_diagnostics.rs（新 `SampleOwner`、`CounterSampleRecorder::record` owner 参数 `u64` → `&SampleOwner`、三条 s2_* 单测、既有用例字面量改 `&1u64.into()`）；ext/src/diagnostics_counters.rs（只动 owner 相关：import、`CounterRead.owner`、`owner_of`/`pair_owner`、`read_*`/`icmp_source` 参数 `impl Into<SampleOwner>`、`record` 传 `&r.owner`、测试字面量加 `u64`、新 s2 用例）；ext/src/diagnostics_snapshot.rs（`cgroup_sample_owner` 返回 `SampleOwner`、新 s2_cs3 用例）。`FlowBackendCounters` 未动。

### 对照上游语义（sing-box 8fcc403 protocol/ebpf/diagnostics_snapshot.go，确认打开）
- :486-489 `counterSourceIdentity{owner any; instanceID}`，注释「Comparable runtime-owner pointers, or a tuple of those pointers」；:491-507 `recordCounterSample`：`identity.owner != owner` 则 `rand.Text()` 重抽并写回 map，否则沿用；样本 `Available: err == nil`。
- Rust `record`：条目不存在时以 (owner.clone(), "") 插入，`entry.0 != *owner || entry.1.is_empty()` 则替换为 (owner.clone(), new_instance_id())——与 Go 零值 identity（owner=nil）首次必不等而重抽同义（确认）。
- 指针比较：Go `any` 里存的是后端指针，相等即同一对象；Go map 持有该指针，GC 不回收，故记录期间该地址不可能被另一后端占用。Rust `SampleOwner::of(&Arc<T>)` 的键是 `Weak::as_ptr` 转瘦指针的地址（与 `Arc::as_ptr` 同址），并把 `Weak<T>` 装进 `Arc<dyn Any+Send+Sync>` 随键保存（确认）。
- fakeip_icmp（:408-418）：Go owners 是 `struct{tc *TCBackend; shared *SharedPacketRewriteBackend}` 按值比较，逐字段指针相等，nil 为独立值；两槽都放入，**不论**该后端 ICMP 是否启用。Rust `SampleOwner::pair(Some/None, Some/None)`：keys 依次拼接，None 为 `OwnerKey::Absent`；`read_fakeip_icmp` 取 `tc.as_ref().map(|(o,_)| o)`，`read_counters` 对在场后端恒给 `icmp_source`，故槽位与 Go 一致（确认）。替换原 DefaultHasher 混合（原方案有理论哈希碰撞，现为精确比较，属改进）。
- cgroup（:375 owner=`backend`）：仍以发布的 `UdpStatReader` 闭包 Arc 分配作身份（CS3 既定决定，每发布一个后端一个分配，cgroup_udp.rs:73），改走同一 `SampleOwner::of`（确认）。

### Weak 保证地址不复用的论证（确认，std 语义）
- `Arc` 的分配（ArcInner：strong、weak 计数 + 值）在 strong 归零时只 drop 值；**只有 weak 计数也归零才释放内存**（std `Arc::drop` → `drop_slow` 中 `drop(Weak{..})`，隐式 weak 引用）。持有任意 `Weak` 即保住 ArcInner 不归还分配器。
- 一个仍被占用的分配区间不可能被另一次分配返回，故在 recorder 条目持有 owner 期间，任何新建后端的 `Arc`（含 `Arc<dyn …>`、ZST 亦有计数头，非零尺寸）的数据指针都不可能等于记录的地址 ⇒ 新后端必不等 ⇒ 重抽 instance id（S2a）。同一后端每次 `of` 得同一地址 ⇒ 相等 ⇒ 保持（S2b）。
- `Weak` 不增加 strong，后端的 `Drop`（TcBackend 关 fd、ProcessTracker 清理、cgroup 闭包释放其捕获的 udp 后端）照常发生（S2c，config s2_sample_owner_does_not_keep_the_backend_alive 锁定）。
- 条目换 owner 时旧 `SampleOwner` 被覆盖释放，旧分配随之归还；之后该旧地址可被复用，但只与**当前**记录值比较，当前记录值仍被持有——不变式「记录值的地址不被他人占用」始终成立（确认）。
- 键种类：`Id(u64)`（替身/无分配源）与 `Allocation(usize)` 是不同枚举分支，不会互相碰撞；`pair` 的 keys 长度不同于单 owner，也不会误等（确认，s2_sample_owner_pair_compares_each_slot 覆盖）。
- 代价：每个 source 至多滞留一块被替换后端的 ArcInner（值已 drop，仅内存），到下次换 owner 才释放；TcBackend/SharedFlowBackend 实现体量小、条目数固定（5 个 source），可接受（推断）。
- 单测确定性：config s2_replaced… 与 ext s2_replaced_tc… / s2_cs3… 的「新分配地址 ≠ 旧地址」断言在 owner 被持有时是确定成立的（不依赖分配器行为，非偶然通过），且若未来有人去掉 `_keep`，这些断言会在常见分配器（同尺寸块 LIFO 复用）上变红——能起到回归作用（推断，取决于分配器）。

### 公共 API 变化与调用方（确认 git grep 177017d+154b858 合并树）
- `CounterSampleRecorder::record` 调用方：config 测试 7 处（均已改）；ext diagnostics_counters.rs `apply_counter_reads` 4 处（`&r.owner`）；ext diagnostics_snapshot.rs :442 cgroup 1 处（`&cgroup_sample_owner(read)`）。concordd、tc、udp-nat、selfbypass 等其他 crate 不引用 `CounterSampleRecorder`/`SampleOwner`（确认）。
- `owner_of`/`read_*`/`icmp_source` 调用方：`read_counters`（diagnostics_snapshot.rs）传 `dc::owner_of(b)`（`Arc<TcBackend>`、`Arc<dyn SharedFlowBackend>`（trait 有 Send+Sync 超 trait）、`Arc<ProcessTracker>`），满足 `T: ?Sized+Send+Sync+'static`（CI 编译确认）。这些 Arc 取自监听器长期持有的后端（tc_backend.get()、shared plane 的 flow_backend、StartState.process_tracker），快照间不重新包裹，同一后端身份稳定（确认读 read_counters；来源持有关系 §198 已核）。
- `CounterRead<T>` 仍 derive Default/Clone/PartialEq/Eq/Debug：`SampleOwner` 提供 Default、Clone、手写 PartialEq/Eq（只比 keys）、手写 Debug（确认）。
- `From<u64>`：测试与替身用 `7u64` 等；裸整数字面量在 `impl Into<SampleOwner>` 处无法推断（会回落 i32 编译失败），故所有字面量须带 `u64` 后缀——这是与批 50 的语义冲突点（见下）。

### 与 89d4a3c（已在 177017d）在 diagnostics_counters.rs 的冲突（确认，实合并）
- 文本冲突 1 处：测试区——89d4a3c 把 `cr1_unexposed_shared_counters_read_as_failed`（`Tokens` 替身）改写为 `cr1_flow_backend_counters_read_the_shared_stats`（已登记 MIGRATION.md），154b858 在旧用例里把 `read_shared_rewrite(1, &Tokens)` 改成 `1u64`。解法：保留 89d4a3c 的新用例（旧用例已退役，无需复活），并把新用例中三处 `read_shared_rewrite(1, …)` 改为 `1u64`（采纳 154b858 的类型变更），两边意图都保留。
- 自动合并：模块头两段各改各的 bullet（owner 段取 154b858、shared_rewrite 段取 89d4a3c）；import 两行各自保留（`SampleOwner` + `shared_flow_sweep::STAT_*`）；`SHARED_STAT_NOT_EXPOSED` 已随 89d4a3c 删除，154b858 不引用（git grep 仅 MIGRATION.md 历史说明，确认）。diagnostics_snapshot.rs 自动合并（89d4a3c 只改 cr6 测试的 Flows 替身与断言，不涉 owner）。
- 合并树内已无裸整数 owner 字面量（git grep `read_shared_rewrite(`/`icmp_source(`/`read_tc(`/`read_process(` 确认）。

### 结论
- **批 51 审查：过**（确认逐段读 diff、对照上游 :408-418、:486-507）。SampleOwner 以 Weak 保分配的做法与 Go「map 持有 owner」同构，论证成立；API 变化调用方已全覆盖；fakeip_icmp 由哈希改为逐槽精确比较，更贴近上游。**§198 S2 在此关闭**（确认）。
- 小建议（不须修）：`SampleOwner::of` 的 `_keep` 可直接存 `Weak<T>` 的类型擦除（现为多一层 `Arc` 包装），属微优化；`Debug` 打印地址仅用于诊断。
- 合入：integrate/ebpf 177017d ← `merge --no-ff 154b858`，冲突按上文解，预跑 jobs=all 全绿后推。
- CI 与推送（确认）：合并 177017d → 6129414（merge --no-ff 154b858，冲突按上文解），3 文件 +255/−58；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。预跑 run 53072257736（wip/ci/m-r25-9 @6129414，jobs=all）七作业全绿（panel、core-ebpf、concordd、core、core-ebpf-ext、core-ebpf-privileged-tc、build），VERDICT: GREEN，第 1 轮即绿。**已推入** integrate/ebpf 177017d → 6129414（只推一次）。编码1 e669215（M4a）/c37f840（T4）/4b45986（M4b）不在本批。下一节 §201。

## §201 批 52 审查：编码1 M4a（e669215）/ T4（c37f840）/ M4b（4b45986）

范围：origin/wip/feat/r19-b6-dataplane @4b45986，相对 177017d（已在 integrate/ebpf）的 3 个非合并提交；2 文件 +425/−22（.github/workflows/release.yml +8；native/core-ebpf/tc/src/shared_udp_netns_e2e_tests.rs）。审查者：机动线（非作者）。上游：sing-ebpf c897f17（runtime/shared_rewrite_traffic_netns_test.go、runtime/paged_frame_netns_test.go、.github/scripts/run-kernel-tests.sh）。
快通道（ck-cgi14 确认）：M4a run 53072165096 @e669215、T4 run 53072241740 @c37f840、M4b run 53072652553 @4b45986，均 VERDICT: GREEN。

### 1. TCP 用例在 tc 内直调后端（偏离生产 ext 路径）的合理性
- 用例：同一 plane 开 TCP+UDP 监听器（new_prod_shared_runtime + reconcile、ProdListener、spawn_accept_loop 均为生产代码），accept 后直接 `flows.lookup_flow(PROTOCOL_TCP, accepted.source, token)`，回显完、两端关闭后 `flows.release_flow(&flow)`（确认读 diff）。
- 生产 ext 路径 `SharedConnDeps::route`（ext/src/shared_rewrite_prod.rs:183-211）：`shared_tcp_decision` 对同一后端做同一 `lookup_flow(PROTOCOL_TCP, conn.source, conn.origin_destination)`（:117-132），成功后把 `SharedFlowRelease` 作为流的 guard，连接结束 drop 时 `release_flow`（:136-148）。对内核/后端而言两条路径发出的调用、参数与先后次序相同（lookup 在首字节前、release 在连接关闭后）（确认）。
- 未被本用例覆盖的只是 ext 用户态胶水：ENOENT→`missing_shared_tcp_redirect` 告警、`shared_flow_meta`、tokio 注册与 handler 分发——这些已有 ext 单测（shared_rewrite_prod_tests.rs，假后端）覆盖（确认存在；覆盖面推断足够）。tc 不能依赖 ext（依赖方向 ext→tc），把用例放 ext 则需要特权 netns 支架迁移，代价不成比例。
- **上游对照（确认）**：c897f17 shared_rewrite_traffic_netns_test.go:168-174 本身也是直接 `backend.LookupFlow(commonEBPF.ProtocolTCP, accepted.RemoteAddr, token)`，且上游连 sing-box 的连接处理都不经过、用裸 `net.ListenTCP`。本仓走生产监听器 + accept 循环，并额外做 release_flow（上游无）、检查回显端关闭后客户端读到 EOF（上游只等 echoErr）——严于上游。
- 判定：偏离合理，等价性对数据面成立（确认），对 ext 胶水由单测兜底（推断）。
- T1–T5 与上游 :144-213 逐条一致：目的 203.0.113.20:443、客户端 peer=original、accept 本地为 127.128.0.0/9 token 且端口=监听端口、1 MiB 回显逐字节（上游 crypto/rand，本仓 xorshift 确定性载荷，有单测 pseudo_random_payload_is_deterministic_and_varied）、CloseWrite 后回显结束。先 TCP 后 UDP 同上游 :95-96（确认）。
- 小点（不须修）：accept 校验 `accepted.source == CLIENT_ADDRESS:conn.local_port`，比上游只校验 token 多一条；10 s 读写超时同上游 deadline。

### 2. E2E9 对照上游页分片/无校验和原始帧（paged_frame_netns_test.go、traffic_netns_test.go:268-297）
- 常量一致：MTU 9000（:22）、载荷 6000（:23）；两帧 = 「headers in page fragments」10.253.0.2:40001 6000B 带校验和、「no checksum」10.253.0.2:40002 512B 校验和 0；目的 203.0.113.20:4433；载荷全 'r'（确认）。
- `build_ethernet_ipv4_udp` 与 Go `buildEthernetIPv4UDP`+`putEthernetIPv4Header`+`ipv4TransportChecksum`（:58-95、:113-123）逐字段一致：以太类型 0x0800、IHL 0x45、总长、TTL 64、proto 17、IP 头校验和（跳 :10）、UDP 长度、伪首部校验和跳 offset 12+6、计算得 0 则发 0xffff；不带校验和时字段为 0（确认）。`internet_checksum` 与 Go internetChecksum（跳指定字、奇数尾字节高位）一致，RFC 1071 例单测（确认）。
- `send_raw_frame` = sendPagedFrame 的发送半（:47-54）：AF_PACKET SOCK_RAW、sockaddr_ll ifindex + halen 6 + 路由端 MAC；两端 MTU 9000 先设（路由端在主 ns、客户端在客户端 ns 的 job 内）（确认）。MAC 在移入 ns 前读取（veth 移 ns 不改 MAC，推断正确；CI 通过可证）。
- 「只有以太头在线性区」的前提：与上游注释同一机制——packet_snd 在 帧长 > PAGE_SIZE 时 linear 只取 hard_header_len（14），veth 原样转交对端（推断，依内核源码行为；两边都未在用例内断言 skb 布局，上游亦然）。
- 断言：负载逐字节、目的为 token、接收接口 = 路由端 index、源 = 帧源端口，对应上游 :289-296（上游不查接收接口，本仓更严）。原始帧不建会话不回复，同上游（确认）。
- 次序偏离：E2E9 插在 E2E5 之后、E2E6 之前（上游在 UDP 交换末尾）；之后 E2E6/E2E7 在 MTU 9000 下进行。E2E6 回包 ≤ 数十字节，MTU 变大不影响语义；E2E7 失败计数 0 在 E2E9 之后仍检查，反而把原始帧纳入「rewrite failures = 0」（推断无害，CI 两模式均绿确认）。
- E2E5（SO_NO_CHECK 会话）保留，与 E2E9 的原始无校验和帧互补（前者覆盖绑定+回复，后者同上游）——合理。

### 3. ClientNamespace::run 改动对原 UDP 用例的影响
- 旧：客户端线程 `done.recv()` 阻塞到结束；M4a 中间版为 ConnectRequest 通道；M4b 改为通用 job 通道 `ClientJob = Box<dyn FnOnce()+Send>`，`run` 发 job 后 `recv_timeout(10s)` 取结果（确认）。
- UDP 用例（tcp=false）：前段 E2E1–E2E5 不经 job 通道，行为不变；新增的只有 E2E9 两次 job（设 MTU + 发帧）。线程生命周期：`drop(namespace)` 关通道 → 客户端循环退出 → `client_thread.join()`，与旧 `drop(done_tx)` 同义，netns 仍活到交换结束（确认）。
- job 内 `sh(ip link set … mtu 9000)`：fork 出的子进程继承调用线程的 netns（nsproxy 按任务），故在客户端 ns 执行（推断，CI 成功确认结果）。job panic 时 tx 被丢弃，`recv_timeout` 得 Disconnected 立即 panic 带 what，不会挂 10 s 以上；随后 scope join 传播 panic（确认读码）。
- 客户端 UDP socket 仍在客户端线程创建后交回（socket 属创建者 ns），不受 job 化影响（确认）。
- UDP 用例断言集合只增不减：E2E1–E2E8 原断言未改（diff 确认），run 53072652553 两条 netns 用例均 ok、privileged-tc 54 passed（编码1 报告，日志确认）。

### 4. T4 对照 run-kernel-tests.sh:38-39
- 上游 :37-40：`4.19.*|5.4.*|5.10.*` → SING_EBPF_TEST_CGROUP_MARK=unsupported，其它 → required（确认）。本仓 c37f840 在 core-ebpf 作业「Workspace tests (privileged #[ignore], sudo, every member)」步无条件设 `KITE_EBPF_TEST_CGROUP_MARK: required`（sudo -E 保留），与 R1（3bd4e96，core-ebpf-privileged-tc 步）同形（确认）。
- 无条件 required 的依据：GitHub runner 内核为 6.x，落在上游 `*)` 分支（推断；run 53072241740 日志 pk12、cgroup_bypass_mark_capability 走成功分支 ok，确认）。若将来换到 ≤5.10 内核会显式变红而非静默——与上游「Test rejection, not a generic helper-load skip」意图一致。读取此变量的只有 tc cgroup_prepare_prod_tests.rs:268（pk12）与 selfbypass cgroup_mark_integration_tests.rs:29（git grep 确认），无其它副作用。
- 建议（可选，不须修）：若日后加旧内核矩阵，按 `uname -r` 分支设 unsupported，照抄上游 :37-40。

### 结论
- **批 52 审查：过**（确认）。无须修项。
- 可选：O1 用例文件名 shared_udp_netns_e2e_tests.rs 现含 TCP，可在无关批次改名（需同步 MIGRATION/测试标识）；O2 T4 旧内核分支如上。
- 合入：integrate/ebpf 6129414 ← `merge --no-ff 4b45986`，预跑 jobs=all（含 core、privileged-tc），在 privileged-tc 日志确认 e2e_shared_tcp_* 与 e2e_shared_udp_* ok 后推。
- CI 与推送（确认）：合并 6129414 → 97a64c5（merge --no-ff 4b45986，无冲突），2 文件 +425/−22；本地 fmt（concordd、core-ebpf、ext rustfmt --check）通过、零 Go、无本机路径。预跑 run 53075602304（wip/ci/m-r25-10 @97a64c5，jobs=all）七作业全绿，VERDICT: GREEN，第 1 轮即绿。privileged-tc job 164356419328：built objects（shared_network.o 359544 bytes，TC objects built in: true）、KITE_EBPF_TEST_CGROUP_MARK: required、e2e_shared_tcp_* 与 e2e_shared_udp_* ok、pk12 ok、54 passed + 15；core-ebpf job 164353125704：T4 env 生效，pk12 与 cgroup_bypass_mark_capability ok，两条 netns 用例 ok。**已推入** integrate/ebpf 6129414 → 97a64c5（只推一次）。下一节 §202。

## §202 批 53 审查：编码1 E1-B1（26c0560 / 3a5b531）+ c3 O1 改名（00c41fe）/ S2 注释与单测（a4a38d6）

范围：origin/wip/feat/r19-b6-dataplane @3a5b531（相对 97a64c5 两个提交）与 origin/wip/feat/r26-c3 @a4a38d6（两个提交）；合并树 8 文件 +457/−31。审查者：机动线（非作者）。上游：sing-box 8fcc403 protocol/ebpf/shared_rewrite.go、inbound.go、diagnostics_snapshot.go；sing-ebpf c897f17 shared_network_flow.h。
快通道（ck-cgi14 确认）：c1 run 53093038320 @3a5b531、c3 run 53092860801 @00c41fe（VERDICT: GREEN）。

### 1. E1-B1：bypass 流缓存判定（26c0560）
- 上游（确认打开 8fcc403）：`newSharedRewrite` :53-56 以 `inbound.sharedBypassFlowCachePossible(options)` 决定容量；:69-75 首个 if 的各项依次为 `sharedBypassPrivate`、`sharedBypassRules.hasRuleSets()`、include/exclude source CIDR、include/exclude MAC，:73-74 为 preMatch 四项，:77-100 为 router 静态 bypass 规则。`sharedBypassPrivate` 默认开（inbound.go:344 `BypassPrivateAddress == nil || *...`）。
- Rust：`SharedRewriteOptions::bypass_flow_cache_possible` = `bypass_private` ∪ e04d310 五项（rule sets、两 CIDR、两 MAC），preMatch / router 项不跟——与用户 2027-01-01 定案 A+B1 一致（确认）。`SharedRewrite::new` 改用该函数，其余 K2-1 字段不变（确认读 diff）。
- 接线：ext `executor.rs::shared_rewrite_options(spec)` 把原内联构造抽成函数并加 `bypass_private: spec.shared_bypass_private`；启动路径改调此函数，字段逐一等同原内联（确认）。单测 `k2_1a_shared_rewrite_options_carry_bypass_private` 覆盖默认开与显式 false 两种 inbound；`k2_1a_bypass_flow_cache_possible` 覆盖逐项与「无项时 false」；`k2_1_new` 追加 bypass_private 单开 → 全容量、Android → compact 容量（确认）。
- 偏离登记：shared_rewrite.rs 模块头「Deviation E1」与 docs/port-baseline-diff.md 均写「决定 + 参考 NetProxy（出货 e04d310，不依赖动态编译策略）+ 理由（只删 starting policy 会误代理；B2 另立项）」，符合定案规则（确认）。行号核对：e04d310 prepareBackend :98-127、8fcc403 :134-154 两处为作者引用，未逐行复核 e04d310（推断无误，§K2 前批已核 e04d310 :97-126）。

### 2. E1-B1 特权用例 BP1–BP3（3a5b531）
- `over_veth` 把原 `shared_end_to_end` 的 veth+netns 支架抽成闭包参数，原 UDP/TCP 用例调用方式等价（`exchange(..., tcp)` 原样作 body）（确认读 diff）。
- BP1：按 bypass_private 单开算容量 = SHARED_BYPASS_CAPACITY，并以 BPF_OBJ_GET_INFO_BY_FD 读已加载 `shared_bypass_flow` 的 max_entries 等于该值——验证的是内核真实 map，而非仅 Rust 计算（确认）。
- BP2：三个私网目的地（192.168/10/172.16 段，均不在客户端子网，经路由端）各发一包，首包后立刻出现在缓存，三条发完后仍同时在——容量为 1 时第二条会挤掉第一条，故能区分 E1 前后行为（确认逻辑）。监听器 300 ms 内无包（bypass 未被改写），token 预留失败 0（确认）。
- BP3：把条目写成 last_seen 过期两个活动间隔 + `reserved` 哨兵，再发一包：last_seen 被刷新且哨兵保留 ⇒ 走 `load_cached_bypass` + `refresh_activity_timestamp`（命中），未命中会经 `cache_bypass` 整值重写清掉哨兵（作者依 shared_network_flow.h 论证；推断正确，CI 真内核通过确认结果）。
- 特权门：`#[ignore]`，`KITE_EBPF_PRIV` 未设时 eprintln+return——与同文件 e2e_shared_udp/tcp 既有写法一致，属环境原因；其余缺条件处皆 expect/assert panic，不静默跳过（确认）。
- CI：run 53093038320 privileged-tc job 164412249322 日志 `e2e_shared_bypass_private_caches_private_destinations_over_the_kernel ... ok`，55 passed（确认）。
- 新辅助函数各有单测并注出处：map_max_entries（非 BPF fd 报错）、monotonic_ns、bypass_key（c897f17 shared_network.bpf.c:150-247）（确认）。

### 3. c3：O1 改名（00c41fe）与 S2 外层 Arc（a4a38d6）
- O1：`git mv` 纯改名 shared_udp_netns_e2e_tests.rs → shared_netns_e2e_tests.rs，lib.rs 模块声明随之改、文件头一行措辞；用例函数名不变；MIGRATION.md 登记测试路径前缀变化；合并树 `git grep shared_udp_netns_e2e` 除 MIGRATION 外无残留，release.yml 不按该前缀过滤（确认）。
- S2：决定**保留**外层 `Arc`（队列⑤原写「去外层 Arc」）。理由成立：owner 含非 Sized 类型（`Arc<dyn SharedFlowBackend>`、cgroup 读取闭包 `Arc<dyn Fn>`），`Weak<dyn Trait>` 不能 unsize 成 `Weak<dyn Any>`（无 trait upcast 到 Any），需要一次装箱；用 `Arc` 装箱令 `Clone` 为计数 +1（确认，Rust 语义）。只加文档与单测 `s2_cloned_and_paired_owners_keep_the_allocation`（clone 与 pair 在原 owner、后端都 drop 后仍保住分配、仍与记录值相等），无行为变化（确认读 diff）。§200 的小建议就此以「不改 + 说明」关闭。
- 与 c1 的交叉：c1 改旧文件名、c3 改名，试合并由 rename 检测自动合并，无冲突；合并后文件同时含 BP1–BP3 与新模块名（确认）。

### 结论
- **批 53 审查：过**（确认）。无须修项。
- 小建议（不须修）：shared_netns_e2e_tests.rs 首行模块说明可补一句 BP（bypass-private 缓存）用例。
- CI 与推送（确认）：97a64c5 → a92ca07（merge --no-ff 3a5b531）→ 65c9dfc（merge --no-ff a4a38d6），无冲突，c1 的 BP1–BP3 / over_veth 落在改名后的 shared_netns_e2e_tests.rs，lib.rs 只剩新 mod；本地 fmt 三项过、零 Go、无本机路径、无删 #[test]。预跑 run 53094950227（wip/ci/m-r26-1 @65c9dfc，jobs=all）七作业全绿（panel、core、core-ebpf、core-ebpf-ext、concordd、core-ebpf-privileged-tc、build），VERDICT: GREEN，第 1 轮即绿；privileged-tc job 164418075495：`shared_netns_e2e_tests::e2e_shared_bypass_private_caches_private_destinations_over_the_kernel`、`…e2e_shared_tcp_*`、`…e2e_shared_udp_*` ok，55 passed。**已推入** integrate/ebpf 97a64c5 → 65c9dfc（只推一次）。编码2 b18aafb/3e6b879 不在本批（见第 4 小节）。下一节 §203。

### 4. 附：编码2 udp.receive 批 a（b18aafb）/ 批 b（3e6b879）只审不合
范围：origin/wip/feat/r19-cgroup-backend @3e6b879，相对 97a64c5 两个提交。作者快通道 run 53093431281 @b18aafb、run 53095228764 @3e6b879 在批 53 预跑时仍 PENDING，按收尾指示不并入批 53，留第二十七轮合入（确认）。
- 批 a（oob_batch，tc/src/udp_oob_batch.rs + 测试）：逐段对照 sing-box 8fcc403 common/udpio/oob_batch_linux.go——:69-84 创建（UDP_GRO 成功才置 gro、SO_RXQ_OVFL 忽略错误、SO_RCVBUF 失败为 0）、:86-96 初始化（batch≤0→1，窗口 min(4,batch)）、:96-141 recvmmsg（EINTR 重试、EAGAIN 交还、0 → EOF、其它 `raw read: recvmmsg:`）、:142-198 逐消息（TRUNC/CTRUNC 与无效 cmsg 计 truncated、overflow 存最新值、4in6 解包、满批/部分批、max batch）、:245-257 adaptWindow、:281-286 缓冲大小、:288-334 appendDatagrams（GRO 缓冲压缩拷贝/分段 ceil、非 GRO 首段原地）、:336-365 cmsg 解析、:430-484/:492-524 writer 与 writeMMsgBatch——行为一致（确认读码）。D1–D5 偏离各有「决定 + NetProxy + 理由」，合理（确认）。测试 OB1–OB22 均注上游 文件:行号（含 oob_batch_linux_test.go 对应用例），全部为非特权回环套接字用例，无 #[ignore] 需求；零 Go、无 iptables、无删测试（确认）。
- 批 b（读循环切换，tc_udp_loop.rs / tc_listeners.rs）：对照 common/listener/listener_udp.go:131-152 `loopUDPIn`（批处理接口 + reader 建成才走批路径，先 Initialize(BatchSize=64) 再发布 udpBatchReader，否则回落单包）、:221-229 `UDPReadDiagnostics`、:231-251 `loopUDPInOOBBatch`（读前记 FullBatches、错误时 shutdown∧IsClosed 静默返回，否则 Close + `UDP listener closed: `、满批判定 `len>=batchSize || FullBatches 增长` 后 Gosched）——LB1–LB7 一致（确认）。注：Rust 注释写 `listener_udp.go` 未带目录，上游实为 common/listener/listener_udp.go（不须修，下批顺手补）。
- 小建议（不须修）：`write_oob_packet_batch` 把 `&[mmsghdr]` 的指针转 `*mut` 交给 sendmmsg（内核回写 msg_len），宜改从 `messages.as_mut_ptr()` 派生；`raw_read` 注释「recvmmsg returns 0 after shutdown」与 ob6 测试注释（空读计作 0 长消息）不一致，实际由 shutdown 标志判定，行为无碍。
- 结论：**批 a、批 b 审查：过，无须修项**（确认读码；正确性待作者两次 run 与合批 jobs=all 预跑）。第二十七轮：两 run GREEN 后由机动线合为批 54。

## §203 批 54：编码2 udp.receive 批 a / 批 b 合入（第二十六轮机动线）
- 内容：编码2 b18aafb（oob_batch，批 a，作者 run 53093431281 GREEN）+ 3e6b879（读循环切换，批 b，作者 run 53095228764 GREEN）；审查见 §202 第 4 小节，过，无须修（确认）。合批前复核分支头 origin/wip/feat/r19-cgroup-backend = 3e6b879，相对 65c9dfc 仅此两提交，无增量（确认）。
- 合并：integrate/ebpf 65c9dfc → db19f3b（merge --no-ff 3e6b879，"merge: wip/feat/r19-cgroup-backend (3e6b879) into batch54"），无冲突，6 个文件 +1968/−10（确认）。本地 fmt 三项过、零 Go、无本机路径、无删 #[test]（确认）。
- 预跑：wip/ci/m-r26-2 @db19f3b，jobs=all，run 53097462028：七作业全绿（panel、core、core-ebpf、core-ebpf-ext、concordd、core-ebpf-privileged-tc、build），**VERDICT: GREEN**，第 1 轮即绿（确认）。
- 推送：**已推入** integrate/ebpf 65c9dfc → db19f3b（只推一次）（确认）。
- 遗留小建议（不须修，随批 c 顺手处理）：§202 第 4 小节的 sendmmsg 指针派生（改从 `messages.as_mut_ptr()`）、`raw_read` 注释与 ob6 不一致、`listener_udp.go` 注释补目录 common/listener/。
- 下一节 §204：编码2 批 c（TC/cgroup NewOOBPacketBatch + udp.receive 诊断）与编码1 shared 部分。

## §204 批 55 审查：编码2 批 c（194d907 / 937a370 / 00854bb，含 c1 shared 部分）——须修，未合
范围：origin/wip/feat/r19-cgroup-backend @00854bb，相对 db19f3b 三个提交 194d907、937a370、00854bb，分支头复核 = 00854bb（确认）。14 文件 +558/−57。上游对照 sing-box 8fcc403（确认打开）：protocol/ebpf/tc_listener.go:34-80、inbound_connection.go:100-169、shared_rewrite_connection.go:74-128、listener.go:233-265、diagnostics_snapshot.go:325-333。作者 run：194d907 → 53100597564 GREEN；937a370 → 53100696131 RED（EPERM）；00854bb → 53101973322 GREEN（据 c2.md，未复查日志，推断）。

### 1. LC1–LC6 批 handler 与读循环接线（194d907）
- LC1 `tc_conn::oob_batch_datagrams`：三切片长度不等 → None（整批 drop，对应 `buf.ReleaseMulti`），否则按读序 zip 成 `OobDatagram`；与 tc_listener.go:36、inbound_connection.go:114-117、shared_rewrite_connection.go:119-122 一致（确认）。单测 lc1 覆盖相等/oobs 短/sources 短/空批（确认）。
- LC2/LC3 TC：`tc_new_oob_packet_batch` 先判后端、再判长度，再交既有 U6 `tc_listener_new_oob_packet_batch`（连续同 key 分组、每包保留自己的 destination、结尾请求维护，tc_listener.go:39-80）；flush = `nat.new_packet_buffer_batch(key, buffers, groupSource, destinations)`，对应 :48-55 `NewPacketBufferBatch(groupKey, buffers[...], groupSource, sources[...]=destinations)`（确认）。上游后端缺失或长度不等都在 `defer requestTCAssignmentMaintenance` 之前返回，Rust 两处也不请求维护（确认）。单测 lc2（无后端：无会话、表空）、lc3（一组一会话、空组不建）（确认）。lc2 只覆盖无后端分支，长度不等分支由 lc1 覆盖（确认）。
- LC5 cgroup：`bind_packet` 由原 `new_packet` 抽出（行为不变，G2 测试仍覆盖）；`new_oob_packet_batch` 逐包 bind，绑定成功 `new_packet_buffer`（移交所有权，:163-166），失败 drop（:119-121 `buffer.Release()`）（确认）。上游 `handlePacket` 非 cgroup 地址走 TC 路径，Rust 丢弃——沿用 G2/E3 既有决定（确认，已登记于模块头）。单测 lc5 覆盖无 packet info、非重定向前缀、无后端三类丢弃与长度不等（确认）；绑定成功分支只有特权 E2E（推断：cgroup_udp_e2e 现经批 reader）。
- LC6 shared（C-S7/C-S8）：`SharedUdpDeps::new_oob_packet_batch` 同构，绑定复用 SU-E2 `bind_packet`（cachedPacketState / LookupFlow / setSharedBinding 两分支共用，:74-108），成功 `new_packet_buffer`（:109-111）（确认）。单测 sue8：两包同 client 一个 NAT 会话一条核心流、坏 oob 包丢、长度不等整批丢、LookupFlow 只 1 次（确认）。
- LC4 三处 `start_*_udp_loops` 由 `spawn_udp_read_loop` 改 `spawn_udp_in_loop`（批 reader 建不成回落单包 NewPacket），对应 common/listener/listener_udp.go:131-143（确认）。
- LC9 §203 遗留：sendmmsg 待发窗口改为下标切片，指针 `messages.as_mut_ptr().add(m[0])`；`write_mmsg_batch` 泛型化后只在 `!pending.is_empty()` 时调用 send，故 `m[0]` 不越界（确认读码）；`raw_read` 注释已与 ob6 统一；`listener_udp.go` 引用全部补 `common/listener/`（确认）。

### 2. LC7–LC8 udp.receive 诊断（937a370 + 00854bb）
- LC7 `InternalListenerSet::udp_read_diagnostics(prefix)`：udp4 后 udp6，空槽或未发布批 reader 跳过，`prefix/family`，13 字段逐一拷贝；与 listener.go:233-265 一致（确认）。`udp_receive_entry` 字段逐一对应 adapter.EBPFUDPReceiveDiagnostics（确认）。锁：上游在 set 的 RLock 下读，Rust 由调用方持 set 的 Mutex（确认）。
- LC8 `UdpReceiveListeners::read`：cgroup → socket_assign → packet_rewrite，各自单独加锁；对应 diagnostics_snapshot.go:326-327、:331（确认）。上游仅 `sharedRewrite != nil` 时读 packet_rewrite，Rust 恒读、空集合不出条目——等价（推断，依赖「无 shared rewrite 时 shared_listeners 无已启动 UDP listener」，作者已登记为推断）。删除模块头「udp.receive 未接」登记（确认）。
- 单测：lc7_udp_receive_entry_copies_every_counter、lc7_set_udp_read_diagnostics_order_and_skips、lc7_prod_set_reports_only_published_batch_readers、lc8_udp_receive_order_and_prefixes（含 JSON 序列化 `udp.receive[0].listener`）均注上游行号（确认）。

### 3. 审查要点：`ProdListener::udp_from_bound`（00854bb）——**须修**
- 现状（确认读码）：`core_ebpf_tc::tc_listeners::ProdListener::udp_from_bound(UdpSocket)` 是无条件 `pub` 的生产构造函数，文档自述用途为「tests … run unprivileged over it」；全仓调用者只有 tc 的 lc7_prod 与 ext 的 lc8 测试（`git grep` 确认），无生产调用，无上游对应。
- 问题（确认）：它跳过 L7 `socket_options`——不仅是需 CAP_NET_ADMIN 的 IP(V6)_TRANSPARENT，还有 IP(V6)_RECVORIGDSTADDR / IPV6_RECVPKTINFO / IPV6_V6ONLY。生产代码若误用它建 listener，读到的数据报没有 packet info，`packet_destinations_from_oob` 失败，每包都被静默丢弃（cgroup/shared/TC 三路径均如此）。这是一个绕过不变式、无上游依据的公开 API。
- 为何不能简单 `#[cfg(test)]` / `pub(crate)`（确认）：ext 的 lc8 测试跨 crate 调用它（还连带 `UdpReceiver::batch_slot`），`cfg(test)` 与 `pub(crate)` 对依赖方不可见。
- 须修做法（建议，按仓内先例）：仿 core-ebpf-udp-nat 的 `test-clock`（udp-nat/Cargo.toml `[features] test-clock = []` + `#[cfg(any(test, feature = "test-clock"))]`，注明「never enabled by a product build」）——
  1. tc/Cargo.toml 加 `[features] test-listener = []`（注释同 test-clock：仅测试，产品构建不开）；
  2. `udp_from_bound` 加 `#[cfg(any(test, feature = "test-listener"))]`；
  3. ext/Cargo.toml 加 `[dev-dependencies] core-ebpf-tc = { path = "../tc", features = ["test-listener"] }`（dev 依赖特性在 resolver 2 下不进产品构建；ext 在 concord 工作区内构建，须确认该工作区为 resolver 2——推断，作者核实并在提交说明里写明）；
  4. 顺带（建议，不单列须修）：`UdpReceiver::batch_slot` 同样只被测试使用（批 b 引入、§202 已放行），一并放到同一 feature 后面；
  5. 若 feature 方案在 concord 工作区不可行（resolver 1），退而改 ext lc8 不依赖 `ProdListener`（例如让 `UdpReceiveListeners::read` 对 `InternalListenerSet<L: UdpReadDiagnosticsSource>` 泛型化，ext 测试用假 listener），同样可去掉这个公开 API。
  修后重跑作者快通道 jobs=ext,core-ebpf,privileged-tc（动 ext 的 Cargo 依赖，推断不需 concordd）。

### 4. 其它核查
- 无被删测试：diff 中无删除的 `#[test]` 或测试函数；新增 9 个 `#[test]`（确认）。零 Go（确认）。无 iptables、无本机路径（确认 diff）。
- 每个新函数有单测并注上游行号：`oob_batch_datagrams`、`flush_packet_buffer_batch`、`tc_new_oob_packet_batch`、`CgroupUdpDeps::{new_oob_packet_batch, bind_packet}`、`SharedUdpDeps::new_oob_packet_batch`、`udp_receive_entry`、`InternalListenerSet::udp_read_diagnostics`、`UdpReceiveListeners::read` 均有（确认）；`udp_from_bound` 无上游行号（测试支架，见第 3 小节）。

### 结论
- **批 55（c2 批 c）审查：须修 1 项，不合并**（确认）。
  - **M-204-1（须修，确认）**：`ProdListener::udp_from_bound` 为只供测试的无条件 `pub` 生产构造函数，跳过 L7 全部套接字选项（含 RECVORIGDSTADDR/RECVPKTINFO），误用即静默丢包；按 test-clock 先例放到 `#[cfg(any(test, feature = "test-listener"))]` 后，ext 以 dev-dependency 开该 feature（或改 ext 测试不依赖它）。`UdpReceiver::batch_slot` 建议同批处理。
- 其余 LC1–LC9 行为与上游一致，无须修（确认读码；正确性由作者 run GREEN 佐证）。
- integrate/ebpf 保持 db19f3b，未推（确认）。修好并 GREEN 后由机动线复审 M-204-1 增量、合为批 55（合前 jobs=all 预跑）。下一节 §205。

## §205 批 55 复审：M-204-1 增量（e2f33b7 / 0428635）——无须修（第二十六轮机动线）
- 分支头：origin/wip/feat/r19-cgroup-backend = 0428635（确认）。只审 §204（00854bb）之后的增量 e2f33b7（feature 方案，CI RED 已弃）与 0428635（备选方案，最终）；净 diff 00854bb..0428635 仅 3 文件：ext/src/diagnostics_snapshot.rs、tc/src/tc_listeners.rs、tc/src/tc_udp_loop.rs，+63/−20（确认）。
- 作者快通道：0428635 run 53104948623（wip/ci/c2-r26-7）core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc 全 success，VERDICT: GREEN（确认，ck-cgi14 复查）。e2f33b7 run 53104609915 RED 原因为 ext 非工作区成员不能带 dev-dependencies 测试，与决定理由一致（确认，c2.md 记录）。

### 1. cfg(test) 门控
- `ProdListener::udp_from_bound`（tc_listeners.rs:461）与 `UdpReceiver::batch_slot`（tc_udp_loop.rs:149）均为 `#[cfg(test)]`（确认读码）。全仓调用者只剩 tc_listeners_tests.rs（:721、:726）与 tc_udp_loop_tests.rs（:265、:329、:355），两者分别由 tc_listeners.rs:865、tc_udp_loop.rs:353 的 `#[cfg(test)]` 模块引入；无生产调用、ext 不再引用（确认 git grep）。注释写明决定与理由（M-204-1、run 53104609915）（确认）。

### 2. feature 与 dev-dependency 撤净
- 00854bb..0428635 净 diff 不含 tc/Cargo.toml、ext/Cargo.toml、Cargo.lock（确认）；全仓 `test-listener`/`test_listener` 仅余两处解释性注释（diagnostics_snapshot.rs:704、tc_listeners.rs:456），无 `[features]` 项、无 cfg(feature) 引用（确认 git grep）。

### 3. UdpReceiveListeners 泛型化
- `UdpReceiveListeners<L = ProdListener>` 三字段为 `Option<Arc<Mutex<InternalListenerSet<L>>>>`；ext 的 `CgroupListeners`（cgroup_dataplane.rs:55）、`TcListeners`（tc_dataplane.rs:40）、`SharedListeners`（shared_rewrite_prod.rs:223）均是 `Arc<Mutex<InternalListenerSet<ProdListener>>>` 别名，故 L=ProdListener 时字段类型与原先逐字相同（确认）。`ListenerRuntime.receive: UdpReceiveListeners`（:767）取默认参数，listener.rs:161 的生产构造不变（确认）。
- `read()` 体未改：cgroup → socket_assign → packet_rewrite，各自单独加锁、poison 取 inner、调用 `InternalListenerSet::udp_read_diagnostics(prefix)`；约束 `L: UdpReadDiagnosticsSource`，ProdListener 已实现（tc_listeners.rs:531）——产品行为不变（确认读码）。`view()` 仍为 `parts.udp.receive = self.receive.read()`（:812）（确认）。
- 手写 Clone/Default：Clone 只克隆三个 `Option<Arc<..>>`（共享同一 set，与原 derive 语义一致），Default 三个 None；均不对 L 加约束，正确（确认）。原 derive 在 L 无约束时本就会要求 `L: Clone/Default`，ProdListener 两者皆无，手写是必要的（确认）。

### 4. lc8 测试覆盖
- `FakeUdpListener(Option<OobPacketBatchReadDiagnostics>)` 实现 `UdpReadDiagnosticsSource`，`Some` = 已发布批 reader、`None` = 单包读（对应 LB7 语义）（确认）。
- 仍覆盖：空集合不出条目（`default().read().is_empty()`）；顺序与前缀（cgroup 已发布、socket_assign 未发布、packet_rewrite 已发布 → `["cgroup/udp4","packet_rewrite/udp4"]`，顺序 + 跳过未发布）；socket_assign 前缀（单独一组 → `socket_assign/udp4`）；build_snapshot 与 JSON `udp.receive[0].listener`（确认）。
- 变化（推断，不须修）：ext 不再经真套接字验证「已发布的 ProdListener 经 `ListenerRuntime::view` 出条目」；现为产品集合（无已启动 UDP 监听器）经 view 不出条目 + `read()` 结果直接喂 RuntimeView。ProdListener 侧由 tc `lc7_prod_set_reports_only_published_batch_readers` 覆盖，view 侧只是 `self.receive.read()` 一行委托，风险低。
- 无删测试：`#[test]` 总数 00854bb 与 0428635 同为 2458；diff 无删除的 `#[test]`/测试函数（确认）。

### 结论
- **M-204-1 已修，无须修项**（确认）。可选：无。批 c 五个提交（194d907、937a370、00854bb、e2f33b7、0428635）以分支头 0428635 合为批 55（jobs=all 预跑七绿后推 integrate/ebpf）。

### 合并（批 55）
- ck22-m db19f3b → fbc9042（`merge: wip/feat/r19-cgroup-backend (0428635) into batch55`，--no-ff，无冲突，14 文件 +601/−57）（确认）。本地 fmt 三项、零 Go、无本机路径、无删 #[test]（确认）。
- 预跑：wip/ci/m-r26-3 @fbc9042，jobs=all，run 53107440601：core、concordd、panel、core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、build 七作业全 success，VERDICT: GREEN（确认）。
- 推送：integrate/ebpf db19f3b → fbc9042（只推一次）（确认）。

## §206 批 56 审查（一）：c3 PolicyUpdater 对齐 + B2 登记（6dc0f2b）/ TC 写路径 GSO 分组（0e1644e）（第二十七轮机动线，非作者审）
范围：origin/wip/feat/r26-c3 @0e1644e，相对 fbc9042 两个提交；9 文件 +809/−348。上游（确认打开）：e04d310 protocol/ebpf/inbound_policy.go、common/udpio/batch_offload_linux.go、common/udpio/oob_batch_linux.go、common/udpgso/gso.go。
作者快通道（ck-cgi14 复查，确认）：6dc0f2b run 53111954428（ext,core-ebpf,privileged-tc,concordd）GREEN；0e1644e run 53112533065（ext,core-ebpf,privileged-tc）GREEN。

### 1. PolicyUpdater 对齐 / 退役 8fcc403 合并 reconcile（6dc0f2b）
- 删除 `ruleset_retry::{RuleSetRetryState, ReconcileStep, reconcile_policy}` 与 `tc::monitor::RuleSetRetry`，`run_tc_interface_monitor` 去掉 `rule_set` 参数；生产调用点 ext interfaces.rs:446 原即传 `None`，改后只调 `update()`，行为不变（确认读 diff）。
- 生产路径 `config::bypass_rule_set::BypassRuleSetScopes` 未改；对照 e04d310 inbound_policy.go：:147-161 `refreshDirtyRuleSets`（:158 `refresh <scope>: <err>`）、:195-199 两 scope 取较差、:203-234 `retryRuleSetLocked`（RequiresRebuild 先判，:225 `retry <scope>: <err>`，失败后再判 RequiresRebuild）、:303-337 `applyRuleSetPolicyToBackends`（回滚失败只标 inconsistent 并 `left inconsistent on:`，:316 revert 告警）——迁移用例的断言与这些行一致（确认逐行）。
- 迁移用例（MIGRATION.md 新节逐条登记，确认）：3 条 ruleset_retry 用例 → bypass_rule_set_tests.rs `migrated_*`（真 `BypassRuleSetScopes` 驱动）；其中「回滚失败无 RequiresRebuild → Recoverable 且保留 needsRetry」按钉住版改判，依据 :225-230 + :318-321，正确（确认）。monitor.rs 两条改经 `BypassRuleSetScopes` + `run_tc_interface_monitor_with_updater`，新增告警文案断言与每轮 `bypass_rule_set` 分量断言；限流用例文案换成 :158/:225/:316 三种（确认）。无用例被删（ruleset_retry 另补 2 条小测）（确认）。
- scope 名保持 N4 kebab-case（`local.bypass-rule-set`），决定 + 参考（:73/:75、docs/ebpf-config.md §3）+ 理由齐全（确认）。
- B2 登记：docs/port-baseline-diff.md「定案 B2：按 e04d310 不做」写明决定、参考 shared_rewrite.go e04d310:98-127 对 8fcc403:134-154、dynamic_policy_test.go 仅 8fcc403 有、理由（确认）。open-questions Q-I 更新（确认）。
- 小建议（不须修）：`failed_rule_set_is_retried_by_the_interface_round_and_arms_the_timer` 去掉了 `updater.updates == 2`，由 `outcomes.len() == 2` 等价覆盖（每轮 update 都 record_outcome），可顺手恢复。遗留 `PolicyError` / tc `UpdatePolicy`（c897f17，钉住版不调用）：保留，只服务文案，不在本批处理（推断无害）。

### 2. TC 写路径 GSO 分组（0e1644e）
- 核实结论（确认读上游）：e04d310 回写路径 udp_reply_socket_pool.go:81、listener.go:162 均以 `udpgso.Disabled(nil)` 建 writer（默认开 GSO），oob_batch_linux.go:486-490 `write` 经 `w.offload.send`——故 D5（不移植 UDP_SEGMENT 分组）是偏离，撤销正确；docs/port-baseline-diff.md B10 登记（确认）。
- 逐段对照 batch_offload_linux.go：:36-53 `validMessageControl` = `valid_message_control`；:64-66 disabled/<2 原样发；:76 组首条件（控制合法且 len+CmsgSpace(2)≤64、iov 长度>0）；:80-96 组内条件（≤64 个、长度>0 且≤段长、累计≤65507、namelen 相同、首个 Name 非 nil 时逐字节比较、控制逐字节相同、短包收入即止）；:97-110 组控制 = 首控制 + UDP_SEGMENT(IPPROTO_UDP, CmsgLen(2), native u16)、iovlen=组长；:117-119 组数=报文数发原始；:121-132 错误分类（EINVAL/EIO/ENOPROTOOPT/EOPNOTSUPP 置 disabled 改发原始、EMSGSIZE/ENOBUFS/ENOMEM 改发原始、其余 (0, errno)）；:133-137 按已发组累加原始数——全部一致（确认逐行）。gso.go:9-13 `Disabled` 与 ParseBool 拼写集一致（确认）。
- iovec 连续性：writer 的 `iovecs` 与 `messages` 同下标一一对应（udp_oob_batch.rs 写路径），pending 窗口是连续后缀，故组内 `msg_iovlen = count` 覆盖相邻 iovec 正确（确认读码）。地址比较用整个 `sockaddr_storage`（128 字节、先清零再写），Go 比 `RawSockaddrAny`（112 字节）——因清零，等价（推断）。
- 单测 g1–g11 各注上游行号（确认）；g10 真回环套接字。注（不须修）：g10 在内核不支持 UDP_SEGMENT 时会走 EINVAL 回落仍然通过，故它不能单独证明「确已成组发送」——分组逻辑由 g2–g8 的纯函数测试覆盖。
- 生产接线未做（TC 回写 udp-nat `ReplySend::send_to`、shared 回写 ext shared_udp 仍逐包），作者已列遗留，与 §193/SH9 一致（确认）。

### 3. 须修
- **M-206-1（须修，确认）**：`OobPacketBatchWriter::offload_disabled()`（udp_oob_batch.rs:1059）是无条件 `pub` 的只读访问器，全仓调用者只有 udp_oob_batch_tests.rs:874、:886（`git grep` 确认），无生产调用、无上游对应（上游只有 `DisableGSO`，Rust 已有 `disable_gso()`）。按规则「测试专用 API 不得无条件 pub」改为 `#[cfg(test)]`（测试模块在同 crate 内，可见）。修后重跑快通道（ext,core-ebpf,privileged-tc）。

### 结论
- **6dc0f2b：过，无须修**（确认）→ 以提交 6dc0f2b 并入批 56。
- **0e1644e：须修 1 项（M-206-1），暂不合**（确认）；修好并 GREEN 后机动线复审增量再合。

## §207 批 56 审查（二）：c2 Recovery.LastError（2f221f6）过；c1 M5 selections（33ca8df / 242fa36）须修（第二十七轮机动线，非作者审）

### 1. c2 warning limiter last error（2f221f6，origin/wip/feat/r19-cgroup-backend 上的第一个 R27 提交）
作者 run 53112193967（ext,core-ebpf,privileged-tc）GREEN（ck-cgi14 复查，确认）。分支头此后又有 B1/B2/B3 提交（096d106、1d4d6f6、de6ec2f…），未报待审，本批只取 2f221f6。上游 e04d310 protocol/ebpf/diagnostics_snapshot.go:170-206、warning_limiter.go（确认打开）。
- `newer_warning` = :199 `at.After(lastErrorAt)` 严格更新（平局保留先者）；`newest_warning` 按序折叠；`apply_last_error` 无记录两者不设（:204-206）（确认）。
- 遍历顺序 `ListenerWarnings::newest`：interfaceWarnings 七个（inventory、defaultInterface、topology、infrastructure、hostPolicy、reconcile、fakeIPICMPRoute）→ policy → tcp → udp 四个（packetInfo、originalDestination、cleanup、replySocketCapacity）→ shared（tcp、janitor、udp 三个），与 :172-196 逐项一致（确认）。无接口状态时略去 interface 七项：Go 该七个限流器从未记录则不会胜出，等价（推断）。
- D-A1 shared `replySocketCapacity` 省略：`grep` 确认 e04d310 shared 路径只写 packetInfo(:81)/originalDestination(:93)/cleanup(:168)，永不胜出，等价（确认）。
- LE3 共用限流器：`TcConnWarnings` 各字段改 `Arc`，cgroup TCP 查找失败改走 `tcp_warning.error_context`（inbound_connection.go:78，原为直接 error!，属缺口修正），cgroup UDP 三个、TC UDP cleanup/capacity 都取 listener 的同一组（tc_connection.go:216/:325/:368、inbound_connection.go:128-152）（确认读 diff，executor.rs 三处）。
- 锁：接口状态锁内只克隆 `Arc<InterfaceWarnings>`，锁外读；shared owner 锁单独最后取（确认）。D-A2 单调→墙钟换算，推断等价，已登记。
- 单测：config 4 条、tc 1 条、ext LE1×2/LE2、SW1/SW2，均注上游行号（含 diagnostics_test.go:643-665 两条）（确认）。新 pub 函数均有生产调用者（`git grep` 确认）。零 Go、无本机路径、无删测试（确认）。
- 结论：**过，无须修**（确认）→ 以 2f221f6 并入批 56。

### 2. c1 M5 selections（33ca8df / 242fa36，分支头 242fa36）
作者 run 53112323033 @33ca8df、53112678506 @242fa36 均 GREEN（确认）。上游 sing-ebpf 57b271b internal/core/selection.go、cgroup_runtime.go:75-138、cgroup_backend.go:268-273、cgroup_maps.go:117-122（确认打开）。
- SR1–SR5：`probe_status`(:44-49)、`reject_backend`(:51-58/:186-193，nil 表先建)、`batch_selection`(:174-184)、`map_consume_selection`(:162-172)、`append_policy_selections_with`(:127-132) 一致（确认）。D1（policy_cidr_* 恒 unknown，因 CIDR 逐条更新）决定 + 参考 + 理由齐全（确认）。
- CD7–CD9：种子三项（requested/probed/stage=probe，udp_release 用重探值）→ 回放 rejections；UDP 开时三项 loaded 才 Activate、udp_release 带 ReleaseFallbackReason；policy、recovery_batch、cgroup_attachment（disabled 时清 selected/verified）、recovery_consume——与 cgroup_runtime.go:82-136 逐行一致（确认）。D3 保存初始探测值正确（确认）。注：Go 在 `result.Selections == nil` 时跳过 :108-136，Rust 恒有种子故恒非空，等价（确认：cgroup_backend.go:268 种子恒非 nil）。
- SR6 `tc_effective_selections` 对照 selection.go:71-125：TCP/UDP 标志两分支、ready 判定、`udp_sk_lookup`、`self_visibility`、`assignment_batch`、policy——一致（确认）；`udp_lookup_mode(true)` 在 UDP 分支内，等价 tc.go:891 `udpListenerLookupModeLocked`（确认）。D4 锁序 sweep→access 合理（推断）。SR7 / SH1 / C4 前缀与 closed 处理一致（确认）。
- **M-207-1（须修，确认）**：`selection_registry::support_batch_selection`（selection_registry.rs:67）与 `selection_registry::append_policy_selections`（:115）为无条件 `pub`，全仓调用者只有 selection_registry_tests.rs:31/:38/:83，生产全走 `batch_selection` / `append_policy_selections_with(PolicyBatchModes::current())`（`git grep` 确认）。按规则二选一：(a) 两函数加 `#[cfg(test)]`；或 (b) 让生产路径改调它们（例如 cgroup/shared/tc 处 `append_policy_selections_with(.., PolicyBatchModes::current())` 改为 `append_policy_selections`），使其有生产调用者。修后重跑快通道。
- 其余：单测均注上游行号，零 Go、无本机路径、无删测试（确认）。
- 结论：**须修 1 项，暂不合**（确认）。

### 3. 与 c2 的合并冲突提示（确认，试合并）
c1 242fa36 与 c2 2f221f6 在 ext/src/diagnostics_snapshot.rs 有文本冲突（模块头「Not wired yet」列表、`RuntimeView` 新字段、Default、`runtime_view` 构造，均为两边各加一项），机械合并即可；批 56 先合 c2，c1 修 M-207-1 时请先 `git merge origin/integrate/ebpf`（批 56 推送后）解决冲突再推，机动线再审增量。

## §208 批 57 审查：c1 M-207-1 修复（a8fa994，含 7b714b8 预合 2f221f6）+ c2 R27 B1–B3（096d106 / 1d4d6f6 / de6ec2f）+ c3 M-206-1 修复（e061e81）（第二十七轮机动线，非作者审）
用量收紧下的合并审查（用户指示合成少批次），以合批 jobs=all 预跑为正确性闸门。
- **M-207-1 复审（确认）**：`support_batch_selection`、`append_policy_selections` 改 `#[cfg(test)] pub(crate)`，`CommandSupport` 导入同步 cfg(test)；生产仍走 `_with`/`batch_selection`，无行为变化。7b714b8 是 c1 把 2f221f6 预合进自己分支（普通 merge），冲突解法与 §207 第 3 小节一致。**已修，无须修**。
- **M-206-1 复审（确认）**：`OobPacketBatchWriter::offload_disabled()` 改 `#[cfg(test)] pub(crate)`，唯一调用者 udp_oob_batch_tests.rs（同 crate）。**已修，无须修**。故 0e1644e 随 e061e81 一并合入。c3 之后的 7c4369f（GSO 写入器接入 TC/shared 回写）不在本批，待 c3.md 标 CI 全绿后另审。
- **c2 B1–B3（作者 run 53113150931 / 53113307476 / 53113523682 均 GREEN，据 c2.md 与主代理转告）**：B1 `tc::runtime_resources`（sing-ebpf 57b271b runtime_resources.go / map_occupancy.go / map_count.go 的检查与预算枚举）、B2 `runtime_resources_prod`（BPF_OBJ_GET_INFO_BY_FD、BPF_MAP_GET_FD_BY_ID、NextKey；element-count 迭代器不加载 → Hash/LRUHash 报 kernel_count_unavailable，按无 BTF 路径处理，已登记）、B3 ext `ListenerRuntime::kernel_owners`（lifecycle 锁内快照运行中的 owners，K2 对未接资源读取的 owner 报 unknown 点名）。抽查：7 文件 +1614/−6；新增 pub 函数均有生产调用者（`git grep` 逐个确认：kernel_owner_resources、inspect_kernel_owners、register_listener_with_kernel_owners、read_kernel_map_counts、map_occupancy_status、inspect_socket_metadata 等）；特权用例 RP2 为 `#[ignore]` + KITE_EBPF_PRIV=1；零 Go、无本机路径、无删测试（确认）。未逐行对照 57b271b 全部 runtime_resources.go（推断一致，依作者行为清单与 CI）。owner 自身资源读取未接属已登记遗留，不作须修（主代理定）。**过，无须修**。
- 合并冲突（确认）：de6ec2f 与批 56/c1 在 ext/src/diagnostics_snapshot.rs 模块头「Not wired yet」列表、tc/src/lib.rs 模块声明冲突；解法：列表保留 c2 的 owners 遗留说明、删去已接的 `cgroup.` 行；lib.rs 三个模块按字母序并存。

### 批 56 合入（确认）
- ck22-m fbc9042 → bce1dca（`merge: wip/feat/r19-cgroup-backend (2f221f6) into batch56`）→ 5f8cfb2（`merge: wip/feat/r26-c3 (6dc0f2b) into batch56`），--no-ff，无冲突。
- 预跑 wip/ci/m-r27-1 @5f8cfb2，jobs=all，run 53115085959：panel、core、core-ebpf、core-ebpf-ext、concordd、core-ebpf-privileged-tc、build 七作业全 success，VERDICT: GREEN。
- 推送：integrate/ebpf fbc9042 → 5f8cfb2（只推一次）。

### 批 57 合入（确认）
- ck22-m 5f8cfb2 → c9765d7（`merge: wip/feat/r19-b6-dataplane (7b714b8) into batch57`）→ a3e8292（`merge: wip/feat/r19-cgroup-backend (de6ec2f) into batch57`，解冲突见 §208）→ f56d6b7（`merge: wip/feat/r26-c3 (e061e81) into batch57`），--no-ff。
- 预跑 wip/ci/m-r27-2 @f56d6b7，jobs=all，run 53116101805：七作业全 success，VERDICT: GREEN（第 1 轮）。
- 推送：integrate/ebpf 5f8cfb2 → f56d6b7（只推一次）。
- 未合：c3 7c4369f 之后的 GSO 写入器接入回写（分支头 9b24c4c），待 c3.md 标 CI 全绿后另审。下一节 §209、批 58。

## §209 批 58 审查：c3 GSO 写入器接入 TC / shared / cgroup 回写（7c4369f / 9b24c4c）（第二十八轮机动线，非作者审）
范围：origin/wip/feat/r26-c3 @9b24c4c，相对 e061e81（已在 integrate/ebpf f56d6b7 内）两个提交；15 文件 +829/−88，全在 native/core-ebpf/{tc,udp-nat,ext}。上游（确认打开）：e04d310 protocol/ebpf/listener.go:161-169、:353-410，tc_connection.go:244-248、:282-316，udp_reply_socket_pool.go:28-32、:74-87、:108-116，udp_reply_socket_pool_test.go:82-121、:123-159；common/udpio/oob_batch_linux.go:426-436、:474-483、:526-529，common/udpgso/gso.go:9-13；sing 12cf03d common/network/gso.go:15-23（`IsGSODisabled`）。
作者快通道（ck-cgi14 复查，确认）：7c4369f run 53115897749（wip/ci/c3-r27-4：core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc success）GREEN；9b24c4c run 53116307437（wip/ci/c3-r27-5，同三作业）GREEN。

### 1. TC 回写（7c4369f）
- P1：`UdpReplyBatchSocket::for_source` = udp_reply_socket_pool.go:81 `newUDPReplyBatchWriter(socket, source.Addr().Is6(), udpgso.Disabled(nil))`；`gso_disabled(None)` = gso.go:9-13（进程级 `SING_BOX_DISABLE_GSO`）（确认）。:111-115 回落 sing bufio 只在拿不到原始描述符时走，Rust 恒有 fd，决定已写入模块头（确认，合理）。
- P3 单发 = tc_connection.go:246 `entry.conn.WriteToUDPAddrPort`，同一描述符（ManuallyDrop 借用，p3 用例证明不关 fd）（确认）。P4 批量 = :310 `entry.writer.WritePacketBatch` → oob_batch_linux.go:526-529 `WriteOOBPacketBatch(buffers, nil, destinations)`（确认）。
- `TcPacketWriter::write_batch` 每个目的地组一次 `ReplySend::send_batch`（:287-312）；组序、绑定失败/池满拒收、其它池错误加入结果均未改（确认读 diff）。`reply_batch_error` = oob_batch_linux.go:430-436（`os.ErrInvalid`）、:477-483（`errors.Join(&DatagramWriteDrops{..}, sendmmsg err)`，drops 在前）（确认）。
- 差异（可接受，沿用 W7 既有约定，§158）：上游把 writer 的 drops 以 `errors.Join(batchErr, rejected.err())` 分开挂，Rust 把 busy/too_large/rejected 合成一个计数、fatal 在前；经 `collectUDPWriteDrops`（udp_nat.go:715-731）消费后计数与致命错误集合等价（推断）。
- 默认 `ReplySend::send_batch`（非 ext 的 std 套接字）逐包、drops 跳过本包、fatal 截断并排在 drops 后，等价 sendmmsg writer 的结果（w7_send_batch_default_drops_then_fatal）（确认）。

### 2. shared / cgroup 回写（9b24c4c）
- LW1：`ProdListener` 启动 UDP 监听器时建 `udp_batch_writer`（= listener.go:161-169 `udp4Batch`/`udp6Batch`，`udpgso.Disabled(nil)`），TCP 为 None，close 时丢弃（确认）。两个监听器集类型均为 `InternalListenerSet<ProdListener>`（shared_rewrite_prod.rs:223、cgroup_dataplane.rs:55），故生产路径确已接上（确认 `git grep`）。
- SU-E9 `listener_set_send_batch` = `writeGroup`（:372-397）：无该族监听器/已关 → :382-384 文案 `eBPF UDP redirect listener is unavailable for batch address family`；有 writer → :386-388 `WriteOOBPacketBatch(buffers, packetInfos, destinations)`（每包自带 packet info，目的地全为 client）；无 writer → :389-396 逐包 `WriteMsgUDPAddrPort`（drops 跳过，fatal 截断）（确认逐行）。
- `SharedPacketWriter::write_batch` / `CgroupPacketWriter::write_batch`：按族分组、IPv4 先（:368-374、:398-401），空组跳过（:379-381），每组一次 `send_batch`（确认）。
- 差异（可接受，推断无可观察影响）：上游 `writeUDPBatch` 整批持一次 `s.access.RLock()`（:364-365），Rust 每族组各取一次集合 Mutex；只在 v4 组与 v6 组之间恰逢监听器替换时表现不同，且旧实现是逐包取锁，本改动更接近上游。

### 3. 规则核对
- 单测均注上游 文件:行号：test_udp_reply_batch_writer_respects_gso_policy（:82-121）、test_udp_reply_socket_pool_respects_global_gso_disable（:123-159，子进程按值设 `SING_BOX_DISABLE_GSO`，断言子测确实跑了「1 passed」）、p1/p3/p4、lw1×2、sh9×2、cu9、w7×2、su_e9×2、reply_batch_error、tc_reply_socket_sends_single_and_batch（确认）。
- 新 pub 项生产调用者（`git grep`，确认）：udp_batch_writer_for（tc_listeners.rs:457/:484）、listener_set_send_batch（shared_udp.rs:138、cgroup_udp_packet.rs:136）、reply_batch_error（tc_udp.rs:214、shared_udp.rs:180）、write_group_per_packet（shared_packet.rs:109、cgroup_packet.rs:200、shared_udp.rs:184）、UdpReplyBatchSocket::for_source/new（tc_udp.rs:243）。`UdpReplyBatchSocket::disable_gso` 只有测试调用，但有上游对应（sing network/gso.go:17 `IsGSODisabled` → `DisableGSO`），与 §206 对 `OobPacketBatchWriter::disable_gso` 的处理一致，不按 M-206-1 规则判须修（确认）。
- 无清单外改动：15 个文件全部属于提交说明列出的 TC/shared/cgroup 回写接线及其测试；reply_socket_pool.rs 只改模块头注释（确认）。零 Go（`git ls-tree -r 9b24c4c` 无 .go/go.mod/go.sum）、无本机路径、无删测试、无 Cargo 依赖变化（确认）。

### 4. 销项（随批 58 落实）
- review §193 第 7 条 / SH9「writeUDPBatch 无 WriteOOBPacketBatch（sendmmsg）分支、只有逐包回退」：已由 9b24c4c 解决（依据：SU-E9 `listener_set_send_batch` 走 listener 的 `OobPacketBatchWriter`，shared_packet.rs SH9 行已改；ext shared_udp.rs 模块头「replies go out one sendmsg per datagram」一条已删）（确认）。§193 差异 8「监听器 Mutex 串行」部分保留（见 2 小节差异），不属本项。
- docs/port-baseline-diff.md B10「遗留：TC 回写逐包、shared 回写逐包未接批量 writer」：已由 7c4369f（TC：`TcReplySocket` → `UdpReplyBatchSocket::write_packet_batch`）与 9b24c4c（shared/cgroup：`listener_set_send_batch`）解决；B10 文档在批 58 合入提交后由机动线改为「已解决」。

### 结论
- **7c4369f、9b24c4c：过，无须修**（确认）→ 以分支头 9b24c4c 并入批 58（预跑 jobs=all）。

### 批 58 合入（确认）
- ck22-m f56d6b7 → f6d0506（`merge: wip/feat/r26-c3 (9b24c4c) into batch58`，--no-ff；ext/src/tc_udp.rs `TcUdpDeps.sockets` 一处文本冲突：取 c3 的 `UdpReplySocketPool<TcReplySocket>`，保留批 57 的 `Recovery.LastError` 注释）→ d817060（`docs(baseline): B10 reply paths wired to the batch writer (review §209)`，B10 遗留改为已解决）。
- 预跑 wip/ci/m-r28-1 @d817060，jobs=all，run 53121046801：panel、core、core-ebpf、core-ebpf-ext、concordd、core-ebpf-privileged-tc、build 七作业全 success，VERDICT: GREEN（第 1 轮）。
- 推送：integrate/ebpf f56d6b7 → d817060（快进，只推一次）；integrate/ebpf 自身 run 53123248964（pull_request）。
- 销项：§193 第 7 条 / SH9（无 sendmmsg 分支）与 port-baseline-diff.md B10 遗留——已解决，依据见 §209 第 4 小节。下一节 §210、批 59。

## §210 批 59 审查：c3 cgroup.* selections 特权用例（347232b）（第二十八轮机动线，非作者审）
范围：origin/wip/feat/r28-c3 @347232b，相对 f56d6b7 一个提交；只改 native/core-ebpf/tc/src/cgroup_runtime_prod_tests.rs（+141/−11）。上游（确认打开）：sing-ebpf 57b271b internal/core/cgroup_runtime.go:79-81、:106-136、:160-168，selection.go:44-49、:127-132、:174-184，cgroup_backend.go:268-273，selection/model.go:49-54；sing-box e04d310 protocol/ebpf/diagnostics_snapshot.go:102-103、:472-484。
作者快通道（ck-cgi14 复查，确认）：run 53123927722（wip/ci/c3-r28-1：core-ebpf、core-ebpf-privileged-tc success）GREEN；c3.md 记日志中新用例在两处特权步均 ok（推断，未逐行翻日志）。

- 重构：原 `rp_privileged_load_attach_update_close` 的装配抽成 `privileged_runtime(tag)`（pin 目录、self-bypass map 随结构体存活），cgroup 子组名与实例槽名按 tag 区分，RP2–RP4 断言不变（确认读 diff）。`mops` 提前在 helper 内 drop，后续断言不用它（确认）。
- 新用例 `cd7_cd9_privileged_selections_of_a_running_backend`（`#[ignore]` + KITE_EBPF_PRIV=1），逐条对照：
  - 键集 10 个 = 三种子（cgroup_backend.go:268-273）+ 四个 policy batch（selection.go:127-132）+ recovery_batch、cgroup_attachment、recovery_consume（cgroup_runtime.go:124-135）（确认）。
  - 种子 requested/probed = probeStatus（selection.go:44-49）；loaded 时 Activate(backend, "object_load")（:112-115）；udp_release 的 FallbackReason（:116-118），关 socket release 时为 `socket_release_unsupported`（:165-167）（确认）。
  - batch 类断言 = `mapBatchSupport.selection()`（selection.go:174-184）：requested batch / probed unknown（model.go:49-54 `SelectedBackend` 恒 Probed "unknown"）/ stage operation；未答空、batch 已验证、per_key + batch_unavailable（确认）。该断言同时兼容 D1（policy_cidr_* 恒未答）与上游（可能已答），不预判 c3 项 2 的结论（确认）。
  - cgroup_attachment：requested bpf_link，非 disabled 时以 attach mode 在 attach 激活（:127-133）；recovery_consume = `selectedBackend("lookup_and_delete", mode, "operation", mode != "unknown" && enable_udp)`（:135），用例 UDP 开（确认）。
  - 关闭后 selections 为空（:79-81，runtime nil 时直接返回无 Selections）（确认）。
- 规则：测试注明上游 文件:行号；只加测试，不改生产代码、不删测试；零 Go、无本机路径（确认）。小注（不须修）：断言失败时 cgroup 子组不清理，与原 rp 用例同。

### 结论
- **347232b：过，无须修**（确认）→ 并入批 59（预跑 jobs=all）。

### 批 59 合入（确认）
- ck22-m d817060 → 6d0b7a7（`merge: wip/feat/r28-c3 (347232b) into batch59`，--no-ff，无冲突）。
- 预跑 wip/ci/m-r28-2 @6d0b7a7，jobs=all，run 53125954717：七作业全 success，VERDICT: GREEN（第 1 轮）。
- 推送：integrate/ebpf d817060 → 6d0b7a7（快进，只推一次）；integrate/ebpf 自身 run 53128269735（pull_request）。下一节 §211、批 60。

## §211 批 60 审查：c2 内核元素计数接入（b98b701 / 87b1054 / 3372e03）（第二十八轮机动线，非作者审）
范围：origin/wip/feat/r28-c2 @3372e03，相对 f56d6b7 三个提交；7 文件 +509/−16（release.yml 4 行、Cargo.lock 1 行、tc/Cargo.toml +core-ebpf-asm、lib.rs 1 行、新 map_count_prod.rs / _tests.rs、runtime_resources_prod.rs）。上游（确认打开）：sing-ebpf 57b271b internal/core/map_count.go:16-91、runtime_resources.go:190-201。
作者快通道（ck-cgi14 复查，确认）：87b1054 run 53123926716（core-ebpf,privileged-tc,ext）GREEN；3372e03 run 53127631191（core-ebpf,privileged-tc，privileged-tc 步带 `KITE_EBPF_TEST_KERNEL_COUNT=required`）GREEN。

- `read_kernel_map_counts_with` 对照 map_count.go:19-67（确认逐行）：空 id 返回空（:23-25）；`ids.len() > 256`（按原始长度，非去重）报 `too many maps for kernel counter request: <n>`（:26-28）；加载失败即返回（:29-38）；逐 id `Put(id, 1)`、失败即停不 attach，requested 为去重集（:40-49）；attach + open 失败即返回（:50-59）；读上限 `len(requested)*16+1`（:60）；解码沿用 asm `decode_kernel_map_counts`（:74-91：长度 16 倍数且记录数 ≤ 去重数、未请求/重复 id 报错、计数钳到 0..=capacity）（确认）。
- 释放顺序（MK9，确认）：`IterStream` 字段 stream 先于 link 析构，session（map + prog fd）在读完后 drop，任何出错路径经 `?` 提前返回时同样按 RAII 释放；对应 :39/:54/:59 三个 defer。无 FD 留存（:16-18）。
- 内核接口（确认对照 uapi bpf_attr 布局）：MAP_CREATE map_type@0/key@4/value@8/max_entries@12/map_name@28；PROG_LOAD prog_type@0/insn_cnt@4/insns@8/license@16/prog_name@48/expected_attach_type@68/attach_btf_id@108（TRACING + BPF_TRACE_ITER，vmlinux kfunc 无需 fd_array）；LINK_CREATE prog_fd@0/attach_type@8；ITER_CREATE link_fd@0。名 `sb_count_req` / `sb_map_count`（:33-34）（确认）。
- D1（逐 id ctx 检查交给调用侧 read_kernel_map_counts 前后检查）：可接受；过期请求仍以 ctx 错误收尾，调用侧统一落 `kernel_count_unavailable`（runtime_resources.go:197-201）（推断等价）。D2（内核 BTF 每进程解析一次并缓存结果）：合理，无可观察差异（推断）。
- 差异（可接受，确认不可观察）：出错文案加了 `load kernel map counter:` / `read kernel map counters:` 等前缀；上游调用侧只看 `counterErr != nil`，文案不外露（:198-201）。
- RP4：`ProdRuntimeKernel::kernel_map_counts` 接到 `ProdCounterLoader`，删 `KERNEL_COUNTS_NOT_WIRED`；`rp4_kernel_counts_not_wired` 因行为改变被 `rp4_kernel_counts_wired_no_id_asks_nothing` 取代（属行为替换，非删测试求绿；core-ebpf 用例不走 concordd MIGRATION.md）（确认）。rp1_rp3 特权用例按内核是否有计数 BTF 分两支断言（确认）。
- CI 变更：release.yml privileged-tc 步加 `KITE_EBPF_TEST_KERNEL_COUNT: required`（对应 map_count_integration_test.go 的 `SING_EBPF_TEST_KERNEL_COUNT`），使 runner 内核缺计数 BTF 时失败而非跳过；3372e03 的 run 已证明 runner 内核走计数成功分支（据 c2.md，推断）。风险注：换 runner 内核（<6.6）会让该作业变红——这是有意的闸门，可接受。
- 规则：单测 MK1–MK10 与特权用例均注上游行号；新 pub 项（`read_kernel_map_counts_with`、`ProdCounterLoader`、`kernel_map_count_btf`）均有生产调用者（runtime_resources_prod.rs）；零 Go、无本机路径、无删测试求绿；依赖只加仓内 path crate（确认）。

### 结论
- **b98b701 / 87b1054 / 3372e03：过，无须修**（确认）→ 以分支头 3372e03 并入批 60（预跑 jobs=all）。

### 批 60 合入（确认）
- ck22-m 6d0b7a7 → 3e5bae1（`merge: wip/feat/r28-c2 (3372e03) into batch60`，--no-ff，无冲突）。
- 首次预跑 wip/ci/m-r28-3 @3e5bae1，jobs=all，run 53129519049：**RED**——core 作业 `cannot update the lock file target/core-src/Cargo.lock because --locked was passed`：core-ebpf-tc 新依赖 core-ebpf-asm 未进 native/core-patches/0005-desktop-tools-install.patch 的 Cargo.lock 段（其余作业已取消）。
- 机动线补 d18dae0（`fix(core-patches): add core-ebpf-asm to core-ebpf-tc in the 0005 Cargo.lock hunk`，同 dbdd519 先例；后续 hunk 头行数同步，脚本校验 0005 各 hunk 计数一致）。属 §211 清单外的机械修补，记于此。
- 重跑 run 53129907414 @d18dae0：七作业全 success，VERDICT: GREEN（第 2 轮）。
- 推送：integrate/ebpf 6d0b7a7 → d18dae0（快进，只推一次）；integrate/ebpf 自身 run 53132536012（pull_request，推送时进行中）。
- 提醒各编码线：tc/ext 等被核心引用的 crate 加依赖时，须同步 0005 补丁的 Cargo.lock 段；快通道不跑 core 作业时发现不了。下一节 §212（待审：c1 d5339b1）。

## §212 批 61 审查：c1 kernel-runtime owners 的 RuntimeResources（TC / cgroup / shared，K4–K6）（第二十八轮机动线，非作者审）
范围：origin/wip/feat/r28-c1 @2efa0c0，相对 f56d6b7 六个提交（864ad18+d5339b1 TC/K4，86373f1+f57d1bf cgroup/K5，95c680b+2efa0c0 shared/K6）；28 文件 +1388/−28，无 Cargo.toml / Cargo.lock 改动（不涉 0005 补丁）。上游（确认打开）：sing-ebpf 57b271b internal/core/runtime_resources.go:32-133、runtime/api.go:55-72、cgroup_maps.go:71-152、loader.go:295-311；sing-box e04d310 protocol/ebpf/diagnostics_api.go:78-94、kernel_runtime_adapter.go:14-25。
作者快通道（ck-cgi14 复查，确认）：run 53127492818、53129498038、53131471771（core-ebpf,ext,privileged-tc）均 GREEN。

- `add`（:32-60）→ `add_owner_infos`：info 失败 join 进 Error 并跳过，无 id 跳过不报错，先 programs 后 maps，缺元数据取 normalized 零值（`MapMetadata::UNKNOWN`）（确认）。
- TC（:68-98、api.go:57-72）：无 backend 空；backend 的资源 + 仅当前 `d.delivery`（不含 retired）的 netkit 程序、private lookup 的程序与 map（private_control_map←tc_control、private_listeners←tc_listener_sockets、private_entry_map=ConfiguredPolicy）；backend 关闭时只加 netkit 程序（:88）；ICMP echo-reply 部分恒空（本移植 prepare 拒绝 ICMPEchoReply）（确认逐行）。元数据 = `tc_map_metadata(map_inputs)`（tc.go:417 `mapMetadataFromOverrides`）（确认）。
- cgroup（:100-110、cgroup_maps.go:71-152）：`cgroup_map_metadata` 逐键对照 overrides 表——cgroup_control / release_stats 无元数据；tcp_redirect/recovery/flow = runtime cache；udp_redirect/token/token_reverse/socket_bypass = critical；bypass_port/uid/bypass4/6/host4/6/force4/6 = configured policy；sk_storage 分支 peer_storage=runtime，否则 tcp_peer=cache、udp_peer=critical；shared self-bypass 时 socket_bypass=self-bypass；release_watch 恒 runtime（确认：:85-87 该键总在 overrides 里，`setMapMetadata`（loader.go:303-311）只改已有键，故 :136/:146 总生效）。元数据取重试成功那组 inputs（:141-152）（确认）。
- shared（:111-122）：两条 classifier + 全部 map，元数据含 fallback bypass（BL3 既有分歧，shared_network_backend.go:355）；关闭/无 backend 为空（确认）。
- ext kernel_owners（diagnostics_api.go:81-93）：cgroup 取 owner、资源在扫描时于 backend 自身锁下读（与 Go 锁外调用一致）；TC / shared 在接口锁下快照资源、锁外扫描（D1：本移植 plane 无自身锁，接口锁即 `d.access`；info 取值是 owned fd 上的 OBJ_GET_INFO，在接口锁内的开销可接受）（确认实现，推断等价）。有 shared plane 即 wired（无 backend 报空）与 Go「typed-nil owner → 空资源」等价（确认）。cgroup reader 缺失时仍列 unwired：Go 无此态，仅为保守兜底（推断不可达于生产装配）。
- 决定 1–7（c1.md）均有参考 + 理由，单测 RT1–RT6、RD1–RD3、DP1、CG1–CG3、SH1–SH4、K4–K6 注上游行号（确认）。程序集合差异（Go 下标切片含 nil vs 此处在用集合）由检查阶段按 id 排序去重吸收（runtime_resources.go:178-189）（推断不可观测）。
- 规则：零 Go、无本机路径、无删测试；trait 默认实现只供 test doubles（生产路径均覆写，确认 grep）。

### 结论
- **864ad18 / d5339b1 / 86373f1 / f57d1bf / 95c680b / 2efa0c0：过，无须修**（确认）→ 以分支头 2efa0c0 并入批 61（预跑 jobs=all）。
- 非阻塞备注：剩余 SelfBypass（:134-145）、ProcessTracker（:146-162）owner 仍 unwired，留空闲可领。

## §213 审查：c3 policy_cidr 走 batch（5ac5305）、退役 c897f17 UpdatePolicy / PolicyError（7ceabc8）（第二十八轮机动线，非作者审）
范围：origin/wip/feat/r28-c3 相对 347232b（已于批 59 合入）两个提交。作者 run：5ac5305 53128383271、7ceabc8 53130961358（core-ebpf,privileged-tc,ext）均 GREEN（ck-cgi14 复查，确认）。

### 1. 5ac5305：推翻 §207 SR5 D1，重新定性（确认）
- §207 接受的 D1 前提是「CIDR 逐条更新，故 `policy_cidr_*_batch` 无 batch 命令作答、恒 unknown」。对照 57b271b：`replaceCIDRPolicyMap`（policy_runtime.go:192-244）先 `updateCIDRMapEntries`/`deleteCIDRMapEntries`（:246-284），二者经 `updateMapBatch`/`deleteMapBatch`（map.go:270-390）更新进程级 `bypassCIDRUpdateBatchSupport`/`bypassCIDRDeleteBatchSupport`（:36-37），selection.go:129-130 读它们、:174-184 映射 batch / per_key+batch_unavailable。故上游首写之后即非 unknown，§207 D1 的前提（移植逐条写）本身是与上游不一致的实现选择，不是上游行为。**定性：D1 作废，按 5ac5305 改为 batch**（确认）。§207 的审查结论当时依据移植实现成立，此处更正，记于此。
- 实现对照（确认逐行）：空列表不发命令（:246-249/:268-271）；batch 计数越界报 `invalid eBPF batch update/delete count: N` 且不回滚（:203-205/:224-226）；已处理部分计入 added/removed；EEXIST/ENOENT 从 processed 处起逐条并跳过已存在/缺失键；其余错误回滚（update 失败只回滚 added，delete 失败双向回滚，:286-301 顺序先复原 removed 再删 added）；错误文本 `batch update:`/`batch delete:`，unsupported 后为裸 errno（map.go:309-339、cilium map.go:1434/:1482）。unsupported 判定沿用既有 `update_map_batch`/`delete_map_batch`（map.go:392-396）。
- 作用面：生产中 `PrefixSetMap` 只有 `FdPrefixSet`（TC / cgroup / shared 的 CIDR 目标共用，与 Go 三后端共用同一进程级 support 一致）；host 地址图走 `host_policy::replace_host_address_map`（对应 :366 起逐条 Update），不触 CIDR support（确认 grep）。
- `cidr_keys` 按首项族过滤异族前缀：上游 `As4()` 遇 v6 会 panic、调用侧从不混族（推断不可达）。
- 单测 RB1–RB5、S8、特权 s8（6.12：update=Unsupported 因 BPF_NOEXIST elem_flags 被 generic batch 拒 EINVAL，与 Go 同——推断）；sr5 末段改断言已登记 MIGRATION.md（行为替换，非删测试求绿）（确认）。

### 2. 7ceabc8：同意删除（确认）
- 57b271b `git grep` 无 `UpdatePolicy` / `PolicyError` / policy_update.go（确认）；e04d310 运行期只调 `UpdateLocal/SharedDestinationDecisions`。c3 分支头全仓 grep：被删符号除注释外无引用；`tc::policy::policy_error`（生产，返回 TcError）保留（确认）。
- 10 条退役用例逐条登记 MIGRATION.md，去向写明（目的 CIDR 路径由 `tc::policy` W 系列、RB1–RB5、goref_tc_policy_v2d 覆盖）；port-baseline-diff.md B1 收口（确认）。属被测代码退役，符合「退役才删」。

### 结论
- **5ac5305：过，无须修；7ceabc8：过，不 revert**（确认）→ 以分支头 7ceabc8 并入批 62（预跑 jobs=all，含 concordd / core 作业，c3 快通道未跑）。

## §214 审查：c2 S1 接口/按钮全量扫（origin/wip/feat/r28-s1 @29854fd，F1–F4 + docs/interface-sweep.md + device-check §8a）（第二十八轮机动线，非作者审）
范围：相对 6d0b7a7 九个提交；9 文件 +263/−11（panel 4 页、concordd 测试替身 2 个、tests/panel/e2e.py、docs 2 个），无 Rust 生产代码 / Cargo 改动。作者 run 53135850931（core,concordd,panel,build）GREEN（据 queue/c2.md；批前预跑 jobs=all 复验）。

- F1 8a78dcc（tools.tsx `optional(...)`）：只放行空值，非空仍走原正则；对应键（EBPF_LOCAL/SHARED_BYPASS_EXCLUDE、*_BYPASS_PORT(_RANGE)、SHARED_INCLUDE/EXCLUDE_SOURCE_CIDR/MAC、EBPF_SHARED_INTERFACE）在 settings.rs validate_kite 的 Cidrs/Ports/PortRanges/Macs/IfNames 分支对空串 `split_whitespace().all(..)` 为真（确认读 :229-266）。清空 EBPF_SHARED_INTERFACE 而共享开启时的合法性由后端 validate_ebpf 在应用时裁决，前端不重复（推断可接受）。
- F2 cb86ce9（dashboard 更新）：与 profiles 页 `applyToast` 同判 `applyFailed(r.apply)`；stub `apply.fail` 旗标 + e2e 断言 `.banner.error` 含「生成配置失败」（确认）。
- F3 4da8453/469c054/29854fd（proxies 组延迟）：`CoreError` 504/408 → 全员记超时，其余仍 toast；MockController 对 AUTO 组恒回 504「get delay: all proxies timeout」；e2e 全局 4xx/5xx 白名单只豁免 `/group/AUTO/delay` 的 504（确认）。备注（非阻塞）：替身里 AUTO 组延迟从此恒 504，以后若有用例要测 AUTO 组的成功延迟需另选组。
- F4 9610df9（自定义规则目标）：`a=groups` 失败（groups 为空）时改输入框，校验非空且不含逗号，编辑时回填原目标；e2e 以 page.route 造坏 JSON 覆盖（确认）。
- docs/interface-sweep.md：82 行矩阵，结论逐条标确认/推断，文件:行引用抽查 api.rs 路由表、settings.rs 对得上（确认抽查）；device-check §8a S1-1…S1-17 为待上机清单（无真机结果，正确标注）。
- 待定 P1/P2：用户已于 20:27 定（P1 按 NetProxy 逻辑处理 DNS_UPSTREAMS 清空；P2 给 EBPF_UDP_FRAGMENT / EBPF_FAKEIP_ICMP 加面板控件），由 c2 另推，不在本批。
- 规则：零 Go、无本机路径、无删测试；测试替身改动只加分支不改原有行为（确认）。

### 结论
- **04e1463…29854fd：过，无须修**（确认）→ 以分支头 29854fd 并入批 63（预跑 jobs=all）。

### 批 61–63 合入（第二十八轮机动线，确认）
- 批 61：ck22-m d18dae0 → a0fd643（`merge: wip/feat/r28-c1 (2efa0c0) into batch61`，无冲突）。预跑 wip/ci/m-r28-4 jobs=all，run 53138656698 七作业全 success，VERDICT GREEN。推送 integrate/ebpf d18dae0 → a0fd643。
- 批 62：a0fd643 → 9d25c3a（`merge: wip/feat/r28-c3 (7ceabc8) into batch62`，docs/port-baseline-diff.md、tc lib.rs、shared_backend_ops_tests.rs、shared_backend_prod.rs 自动合并无冲突）。预跑 wip/ci/m-r28-5 jobs=all，run 53139126221 GREEN。推送 a0fd643 → 9d25c3a。
- 批 63：9d25c3a → ff70426（`merge: wip/feat/r28-s1 (29854fd) into batch63`，无冲突）。预跑 wip/ci/m-r28-6 jobs=all，run 53139130212 GREEN。推送 9d25c3a → ff70426。
- 三批均无 Cargo 依赖改动，0005 补丁 Cargo.lock 段无需同步（core 作业绿即证）。
- integrate/ebpf 自身 run：a0fd643 的 53141154206 与 9d25c3a 的 53142009645 被并发组取消（后一次推送所致），覆盖三批的是 ff70426 的 run 53142077658。

## §215 批 64 审查：c1 SelfBypass owner RuntimeResources（K7）（origin/wip/feat/r28-c1b @007e2b5）（第二十八轮机动线，非作者审）
范围：相对 2efa0c0（已随批 61 合入）三个提交 d10f424（selfbypass 暴露 runtime fds）、963f9ad（tc SB1–SB3）、007e2b5（ext K7）；8 文件 +254/−6，无依赖改动。上游（确认打开）：sing-ebpf 57b271b runtime_resources.go:134-145、map_occupancy.go:123-127（selfBypassMapMetadata = runtime + admissionCritical + socket metadata）、self_bypass.go:59、:1039-1092、:1736-1766；sing-box e04d310 diagnostics_api.go:85。作者 run 53140616880（core-ebpf,ext,privileged-tc）GREEN（ck-cgi14 复查，确认）。

- `with_runtime_fds`：在 SelfBypass 读锁下给出 programs（每个持有的 cgroup link 的程序 fd）、sockets、storage，nil = −1；`KernelRuntimeOwner for SelfBypass` 在同一闭包内按 fd 读 info（`BorrowedFd::borrow_raw` 的 SAFETY 依据是读锁期间 fd 不关，成立）（确认）。
- 元数据：sockets = `SELF_BYPASS`，storage = `RUNTIME`（:140-143）；−1 跳过对应 Go nil（:34-36、:48-50）（确认）。
- ext K7：有 self_bypass 即 wired，扫描时于其自身锁下读（与 cgroup K5 同模式，对应 Go 锁外调 RuntimeResources）（确认）。process_tracker 分支未动（留 c3b）。
- 决定（程序随 link 保存）：Go `closeHooks` 在全部 link 关完前保留 programs（:1742-1763），本移植 link 关闭成功即丢其程序，部分失败关闭后只报仍持有 link 的程序。参考 + 理由写明（无独立 program 槽；窗口仅在 legacy detach 失败重试期间）；影响只是诊断里程序条目少于 Go（推断不可观测于常规路径），可接受。
- 单测 SB1–SB3（SB3 特权真建 map）、selfbypass SB1、ext K7，均注上游行号（确认）。零 Go、无本机路径、无删测试（确认）。

### 结论
- **d10f424 / 963f9ad / 007e2b5：过，无须修**（确认）→ 并入批 64（预跑 jobs=all）。
- 追加（同 §215）：c1 后推 5c8aea4（`CgroupLink::program_fd` 改 `Option<i32>`、MemoryLink 假 fd 改 1000+id、`with_runtime_fds` 以 `unwrap_or(-1)` 保持 −1=nil），与 c3b 48d2f7f 签名逐字一致以免两条 owner 分支冲突；纯签名重构，行为不变（确认）。**过，无须修** → 批 64 已按 007e2b5 预跑，5c8aea4 入批 65。

## §216 审查：c2 LRUHash 内核元素计数特权用例（origin/wip/feat/r28-c2b @855b566）（第二十八轮机动线，非作者审）
范围：相对 ff70426 一个提交，只改 native/core-ebpf/tc/src/map_count_prod_tests.rs（+22）。上游：57b271b map_count.go:70-72 `kernelCountSupported` = Hash || LRUHash（确认打开）；上游集成测试只覆盖 Hash。作者 run 53141868459（core-ebpf,privileged-tc，privileged 步 `KITE_EBPF_TEST_KERNEL_COUNT=required`）GREEN（ck-cgi14 复查，确认）。

- 新断言位于 `mk_privileged_counts_on_this_kernel` 中 Hash 计数成功之后，故只在计数分支真实执行（缺 BTF 的内核仍按原逻辑 skip / required 时失败）（确认）。
- LRU_HASH 容量 4096 存 37 项 → 37；覆盖写不变、删一项 → 36。容量远大于条目，避免 per-CPU 空闲链不足触发驱逐造成不确定（推断足够）。补上 §211 遗留的「LRU 更新路径 elem_count」未覆盖项（确认销项）。
- 规则：只加断言、注上游行号，无删改既有断言（确认）。

### 结论
- **855b566：过，无须修**（确认）→ 入批 66（预跑 jobs=all）。

## §217 审查：c3 ProcessTracker owner RuntimeResources（K8）（origin/wip/feat/r28-c3b @48d2f7f，经 67128ed 合 integrate edfe6b0）（第二十八轮机动线，非作者审）
范围：对批 66 树（ebb30b8）的净改动 6 文件 +362/−5（selfbypass process_tracker.rs `with_kernel_objects` + pt_o1；tc 新 tracker_resources.rs PT1–PT5；ext kernel_owners process_tracker 分支 + K8）。上游（确认打开）：57b271b runtime_resources.go:146-162、map_occupancy.go:123-127、loader.go:289-293、process_tracker.go:74、:150-160、:403-407；e04d310 diagnostics_api.go:87-89。作者 run 53143879679（core-ebpf,ext,privileged-tc）GREEN（据 queue；批前预跑复验）。

- 元数据 PT1（确认）：owners = `RUNTIME_CACHE`（= runtime + lru_safe_cache，loader.go:289-293 / plan.rs:584）、stats = runtime、policy = configured policy、metadata = `SELF_BYPASS`（与 SelfBypass owner 对同一 map 报相同语义，:156-158）。
- 程序随 link、读锁内读 info、ext 取 Arc 后由扫描读：与 §215 SelfBypass 同一决定，参考 + 理由齐全，可接受（确认）。
- **须修 M1（c3b）**：`with_kernel_objects` 把 `metadata_fd` 当作追踪器自有描述符交给 `BorrowedFd::borrow_raw`（tracker_resources.rs SAFETY 注释「the descriptors are the tracker's own」）。但 `metadata_fd` 是 attach 时从 config 拷来的裸 fd 号（process_tracker.rs:296-301），map 归 SelfBypass，追踪器不持有引用；且 PT5 明确「关闭后仍报告 metadata」。SelfBypass 先关后该 fd 号可能被复用，扫描会读到别的文件/别的 BPF 对象（误报一个不属于它的 map id + SELF_BYPASS 元数据），SAFETY 前提不成立。Go 侧 `t.metadata` 是共享的 `*Map`，SelfBypass 关闭后 `Info()` 报错（不会读到别的对象）。修法（二选一，须注上游行号与单测）：(a) attach 时记下 metadata map 的内核 id，读 info 时 id 不符（或 info 失败）按「map 已关闭」join 错误，对应 Go 关闭后 Info 报错；或 (b) 取 metadata 时经 SelfBypass 的锁拿其当前 fd（SelfBypass 已关则视为 nil/错误）。不建议 dup 出自有 fd（会延长内核 map 生命周期，偏离 Go）。同时改正 SAFETY 注释。
- 合入注意（非须修）：ext diagnostics_snapshot.rs 顶部「Not wired yet」注释在 c1b（K7）+ c3b（K8）合并后应改为「全部 owner 已接线，K2 unwired 仅作防御」——m 合批时修。

### 结论
- **ba8c568 / 7a4516e / 48d2f7f：须修 M1，暂不合**（确认）。修后 c3 在 queue 登记新 SHA，m 复审后入批。

### 批 64–66 合入（第二十八轮机动线，确认）
- 批 64：ff70426 → edfe6b0（`merge: wip/feat/r28-c1b (007e2b5) into batch64`，无冲突）；预跑 wip/ci/m-r28-7 jobs=all run 53143371550 GREEN；推送 integrate ff70426 → edfe6b0。
- 批 65：edfe6b0 → be52187（`merge: wip/feat/r28-c1b (5c8aea4) into batch65`）；预跑 wip/ci/m-r28-8 run 53144609996 GREEN；推送 → be52187。
- 批 66：be52187 → ebb30b8（`merge: wip/feat/r28-c2b (855b566) into batch66`）；预跑 wip/ci/m-r28-9 run 53144876561 GREEN；推送 → ebb30b8。
- 无依赖改动，0005 无需同步。integrate 自身 run：edfe6b0 53145742516、be52187 53147470722 被并发取消，ebb30b8 run 53147511056 覆盖三批（推送时进行中）。批 61–63 的 integrate run 53142077658 GREEN（确认）。
- 未合：c3b（§217 须修 M1）；c2 r28-s2（作者 run 53141643463 RED，未登记待审）。

## §218 审查：c1 后端有前端无入口的决定 + 删 clash.ts 死代码（origin/wip/feat/r28-c1c @23592ff）（第二十八轮机动线，非作者审）
范围：相对 ff70426 四个提交；3 文件 +28/−11（panel/src/clash.ts 删 `getEbpf`/`EbpfState`/`getVersion`，tests/panel/e2e.py 新断言，docs/interface-sweep.md §5）。作者 run 53144291394（core,concordd,panel,build）GREEN（据 queue/c1.md）。
- D-S2a（GET a=mode 不加面板入口）、D-S2b（ebpf_diag 的 scope/raw=1 不加）：对照 NetProxy dfa07887 管理端——ServiceRepository.kt:49-51 只 `PUT /mode`，ConfigRepository.kt:86-87 `ebpfStatus(mode="configured")` 无 raw（确认打开）。与出货面板一致，决定 + 参考 + 理由齐全（确认）。
- D-S3：删除的三项全仓无调用者（tsc 通过即证，build 作业绿）；e2e 钉住「从不请求核心 /ebpf、/version」「ebpf_diag 只默认 scope、无 raw」「a=mode 只 POST」（确认）。
- 规则：无删测试、零 Go（确认）。
### 结论
- **3444f87 / aceaccf / 8f7ae3b / 23592ff：过，无须修**（确认）→ 入批 67（预跑 jobs=all）。

## §219 审查：c2 P1 DNS_UPSTREAMS 允许清空 + P2 UDP 分片 / FakeIP ICMP 面板控件（origin/wip/feat/r28-s2b @fbc3fff）（第二十九轮机动线，非作者审）
范围：相对 ebb30b8 八个提交（5864ec4、6195cd2、c3108ea、c859a52、d79d960、6cb6be2、d87387f、fbc3fff）；19 文件 +144/−45（concordd settings.rs / gen.rs 单测，panel tools.tsx，e2e，settings.def / settings.ini 注释，entries golden、迁移样例 .out，docs）。无依赖改动。作者 run 53147186335（wip/ci/c2-r28-s2b @d87387f：core、concordd、panel、build）GREEN（ck-cgi14 复查，确认）；fbc3fff 相对 d87387f 只改 docs/interface-sweep.md 4 行（确认）。
上游（确认打开）：NetProxy dfa0788 `internal/host/config_validation.go:125-137`（dns.servers 只查 routing_mark，无非空要求）；sing-box e04d310 `box.go:559-566`、`dns/transport_manager.go:45-53`（无默认 DNS 时回落 local）。

- P1 后端：`Kind::Ipv4List` 在原字符白名单之上逐项 `Ipv4Addr` 解析，空值合法（空串 split 后 `all` 为真）；前导零 `01.2.3.4`、`256.1.1.1`、`1.2.3`、逗号 / Tab 分隔均拒（单测逐条，确认）。前端 `ipv4list` 正则 `(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)` 与 std 规则一致，只按空格分隔、Tab 被拒，与后端同（确认）。
- P1 生成：空上游时 kite-bypass 仍写出并被 bypass-rule-set 引用，内容只剩 RESERVED4+RESERVED6，`gen_kite_providers_empty_upstreams` 钉住（确认）；核心 DEFAULT_DNS_UPSTREAMS（build.rs）只用于无模块默认，不受影响（确认）。
- P2：UDP 分片 Bool、FakeIP ICMP 枚举（off/reply，fallback off）走 `a=settings`（regen），默认值同 settings.def；reply 在本构建 TC 启动被拒，选项说明写明（与 prepare_prod.rs `ICMP_ECHO_REPLY_UNAVAILABLE` 一致，确认）。e2e 覆盖默认显示、切换、apply 计数与 6cb6be2 的选项文本误点（确认）。
- 决定 + 参考 + 理由齐全（interface-sweep §6 P1/P2），device-check §8a 新增 S1-18/S1-19（确认）。零 Go、无本机路径、无删测试（确认）。
- 提示（非须修）：service.rs:370 gidrun 失败时日志仍写「exempting core by routing-mark and DNS_UPSTREAMS only」，DNS_UPSTREAMS 为空时只剩路由标记，措辞可在后续顺手改；tests/api/cgi-r8-fix29 是旧 CGI 夹具（只查字符），不参与新规则（推断无需动）。

### 结论
- **s2b 八个提交：过，无须修**（确认）→ 入批 68。与批 67（c1c）在 interface-sweep §5 冲突：保留 c1c 的 D-S2a / D-S2b / D-S3 三行，取 s2b 的 P2 行（m 合并时解决）。
- 注意（给 ⑤）：s2b 已占用 S1-18/S1-19 编号，c3f prerelease-check.md 建议的「S1-18..S1-20」在 ⑤ 并入时应改为 S1-20..S1-22。

## §220 审查：c3 zip 校验 + 预发布检查清单（origin/wip/feat/r28-c3f @330e6cc）（第二十九轮机动线，非作者审）
范围：相对 ebb30b8 三个提交 a1ac54d（tools/zip-check.sh）、7a7d157（build job「Check the zip」步）、330e6cc（docs/prerelease-check.md）；3 文件 +210。无依赖改动。作者 run 53147721513（core、concordd、panel、build）GREEN，build 作业含新步且通过（ck-cgi14 复查，确认）。

- Z1–Z7：sha256、写死 28 项清单（面板 hash 资源按模式归一）、权限（*.sh 与 files/bin 755，concord.tag 644）、module.prop 必备键 + 与仓库逐字相同、update.json version/versionCode 一致、concord/concordd 为 aarch64 ELF（e_machine 0xb7）且不含 `/lib/ld-`、文本无构建机路径（确认逐项读过）。`set -eu` 下 `[ … ] && ok` 非末条命令失败不退出，`bad` 置位后末尾统一 exit 1，逻辑正确（确认）。
- 位置在 Package 之后、Release 之前，tag 构建时坏包不会发出（D-Z2，确认）；只用 sh/unzip/od（D-Z3）。
- D-Z1 写死清单：以后加进包的文件须同步改 zip-check.sh（文档已写明，确认）。
- ② 点按清单核对：20 行中 17 覆盖、2 缺、1 部分缺，结论与两份文档对照一致（确认）；编号与 s2b 冲突见 §219 注意。
- 规则：未动 device-check.md、未改版本号（确认）；零 Go、无本机路径（确认）。

### 结论
- **a1ac54d / 7a7d157 / 330e6cc：过，无须修**（确认）→ 入批 68。

## §221 审查：c1 Q-G 热重载后读核心日志的 listener 故障（origin/wip/feat/r28-c1d @e0df633）（第二十九轮机动线，非作者审）
范围：相对 ebb30b8 三个提交 b82aa51（service.rs apply/reload/rollback 读 listener_faults）、af2372e（tests/service.rs 同意图用例 + stub 204listen/204ebpf/204late）、e0df633（tests/core_listener.rs 对打包核心实测 204）；5 文件 +498/−8。无依赖改动。作者 run 53148656174（core、concordd、panel）审查时 PENDING。
上游（确认打开）：NetProxy dfa0788 `internal/host/lifecycle_diagnostics.go:105-165`（coreLogCheckpoint：size + 尾部 anchor，增长且 anchor 相同才读，`lifecycleEvidenceLimit = 16 << 10`，:19）、`lifecycle.go:450-460`（reload 前 checkpoint，ready 失败时 `checkpoint.failure(coreLog, err)`）、`config.go:325-326` → `config_transaction.go:337` rollbackConfigApply。

- 事实基础：核心对起不来的 listener 仍回 204、故障只进日志，由 core_listener.rs 在打包核心上实测（CONCORDD 设时必跑），推翻 Q-G 原前提；于是 concordd 侧按 NetProxy「reload 后读核心日志取失败证据」补检测（确认逻辑；CI 结果待定）。
- 语义对照：sing-box 重载时 inbound 起不来则服务 ready 失败 → NetProxy 回滚配置事务；本移植 apply / rollback 遇故障 → REJECTED（rc 2）+ 把 run/profile.gen.yaml 再 PUT 一次放回 + last_error；reload（同一份配置）只报 ERROR（rc 1），与 reloadTransaction 恢复同一快照一致（确认）。
- `log_mark` / `log_since`：size + 64 字节 anchor，日志被 trim / 清空 / 改写时不读；截断首行、未完成末行留待下次（单测 log_since_reads_what_came_after_the_mark 覆盖，确认）。FAULT_SETTLE 300 ms 轮询兜住核心异步打印（204late 用例，确认）。
- `listener_faults` 只认 `[ERROR]/[WARNING] Start … server error:` 与 `listener … is not started:`，去重，INFO 行与普通 ERROR 不算（单测，确认）；故障文本经 redact 去 token（确认）。
- **须修 N1（小）**：`FAULT_EVIDENCE = 64 << 10` 注释写「NetProxy lifecycleEvidenceLimit」，但上游是 `16 << 10`（lifecycle_diagnostics.go:19）。改为 16 << 10，或保留 64K 并把注释改成「上游 16K，此处因 … 放大」的决定 + 理由。
- 文档未随改：docs/open-questions.md Q-G（仍写「方案 1、不自行补 concordd 侧检测」）与 MIGRATION.md 第 202-203 行（F1-1 删除依据）须更新为本次实测 + 决定（即队列 c1d-docs 项）。

### 结论
- **b82aa51 / af2372e / e0df633：代码逻辑过；须修 N1 + 补 c1d-docs 两处文档后入批**（确认）；另须 run 53148656174 GREEN。

## §222 记录：模拟器 wip/feat/r28-emu @ff83d37（第二十九轮机动线）
- run 53147843573（wip/ci/c2-emu-3）RED：两个 API 作业的 `reactivecircus/android-emulator-runner@v2` 步失败（ck-cgi14，确认）。未达可审状态，不入批；留在「空闲可领」emu 项（再跑用 wip/ci/c2-emu-4）。
- 预读（非结论）：独立 workflow 只在 `wip/ci/*-emu*` push 与 dispatch 触发，不动 release.yml（确认）；tests/emulator/gidrun 用 `Command::exec`（execvp，按 PATH 查找）而原件是裸 execve，调用方都给绝对路径时无差别（推断），复审时再看。

### 批 67 合入 + c1d 追记（第二十九轮机动线，确认）
- integrate ebb30b8 自身 run 53147511056 GREEN。批 67 96603cc（`merge: wip/feat/r28-c1c (23592ff) into batch67`，ebb30b8 后代）预跑 wip/ci/m-r28-10 run 53148314926 GREEN → 快进推 integrate ebb30b8 → 96603cc；integrate run 53150891115。
- c1d 作者 run 53148656174 RED：build 作业 `tests/core_listener.rs` 三项失败。原因（确认，读日志 + 测试源码）：① `Bg::spawn` 把子进程 stdout/stderr 改到 /dev/null，测试读的 concord.log 恒为空；② 第二、三份 profile 放在核心 home 之外，控制器回 400 `open …/second.yaml: permission denied`，所以「PUT 回 204」这一前提在 CI 上**尚未被验证**。核对核心上游 concord-net/concord 7305c41：standalone.rs 以 eprintln 打印 `[LEVEL] text`（:259）且控制器先于 start 起（:109-124）；inbound lib.rs:83 `Start {label} server error: listen {addr}: {source}`；engine listeners.rs:48-80 hand_over 记 error 日志并把故障放进服务状态（确认）。
- m 修（c1d-docs 项一并做，非作者审，需后续另线复核）：e6cd51f（N1：FAULT_EVIDENCE = 16 << 10）、79d965f（open-questions Q-G「更新」决定 + 参考 + 理由，MIGRATION 两行更正）、0083c68（core_listener 保留日志、等 `[INFO] started`、profile 放进 home）。预跑 wip/ci/m-r29-3 run 53151178289。若核心实际回非 2xx，79d965f 的「实测 204」须改写。

## §223 审查：c3 musl 产物冒烟 job（origin/wip/feat/r28-c3e @c4cc239）（第二十九轮机动线，非作者审）
范围：相对 ebb30b8 四个提交 1c700c5（tests/smoke/musl-smoke.sh）、c3188bb（release.yml `musl-smoke` job）、a8a07d4（docs/musl-smoke.md D-M1..D-M6）、c4cc239（M2 前把二进制路径转绝对）；3 文件 +263/−2。无依赖改动。上一次 run 53147325491 RED（M2 `cd` 后相对路径 not found，确认为脚本问题）；修后 run 53149853942（wip/ci/c3-r29-1，core、concordd、musl-smoke）GREEN（ck-cgi14，确认）。

- job：`needs: [core, concordd]`，`!cancelled()` 且两者 success 才跑，快通道可单点；不进 build 的 needs，打包/发版路径不变（D-M4，确认）。push / PR 时也跑，即 integrate 上多一个作业。
- 执行环境：ubuntu-24.04-arm 上 `docker run` digest 钉死的 alpine:3.21.3（arm64 原生），`--network none`、仓库只读挂载；checkout / download-artifact 在 runner 上做（D-M2：JS action 不支持 arm64 Alpine 容器，理由成立，确认）。产物先按 .sha256 校验（D-M6）。
- 脚本 M1–M4：版本、`-t -c`、`run -c -d` 起核心（控制器 /version + 经 mixed 端口一次 DIRECT 请求）、`CONCORD_NO_SUPERVISE=1 concordd serve` 面板 API 带 token 200 / 不带 401；失败打印日志、退出 1；`trap` 清理后台进程（确认）。c4cc239 的 `abspath` 对相对 / 绝对路径都正确（确认）。
- 规则：零 Go、无本机路径、无删测试（确认）。

### 结论
- **1c700c5 / c3188bb / a8a07d4 / c4cc239：过，无须修**（确认）→ 入批 69（与 c1d 一起，视 c1d CI）。merge-tree 对批 68 头 9bece8b 无冲突（确认）。

## 批 69（大批）合入（第二十九轮机动线，确认）
- 用户 22:35 新指令：不再分批预跑，攒齐直接推 integrate，用 integrate 自己的 run 作唯一 CI；审查与 CI 并行，问题下一提交修。
- 批 67 integrate run 53150891115 GREEN（96603cc）。批 68 预跑 53150364643 也已 GREEN（9bece8b，顺带）。
- 96603cc → 509f9e7：9bece8b（s2b fbc3fff + c3f 330e6cc）→ 8f762a7 c3e c4cc239 → d846474 ② wip/feat/r29-c1 d921671 → de95823 c1d 0083c68 → 96d1050 c3b 546e39a → 509f9e7 emu 50a4dc3；逐个合并零冲突；零 Go；无 Cargo 依赖改动（tests/emulator/gidrun 为独立 crate，不在 0005）；改动的 .rs 全部 rustfmt --check 通过。integrate run 53153034261。
- 未含：④ wip/feat/r29-c2-qg-start（待 CI/送审）、icmp-reply（c1 进行中）、emu 新头 5cf753e（下批）。

## §224 审查：c1 ② StartUdpReplySweeper 接线（origin/wip/feat/r29-c1 @d921671）（非作者审，与 CI 并行）
范围：相对 ebb30b8 d3cd04a（ext executor.rs / listener.rs / local_udp_nat.rs）+ d921671（checklist）；4 文件 +193/−5。上游（确认打开）：e04d310 protocol/ebpf inbound.go:82、lifecycle_start.go:258-260、lifecycle_close.go:129-135、tc_connection.go:236/305、interface_events.go:58、diagnostics_snapshot.go:376、udp_reply_socket_pool.go:125。
- 池：`LocalUdpNat::reply_sockets()` 一个 inbound 一个池（RW2）；executor 建 TC UDP 表时传同一 Arc（executor.rs:633），网络变化 reset（tc_udp.rs:497 取 `t.sockets`）与 GET /ebpf 快照读的也是它（确认，与 Go 同一字段语义）。
- StartUdpReplySweeper 不再 not_wired：调 `start_reply_sweeper`，二次启动仍一个 sweeper（RW1）；阶段门控仍在 runtime-core stage_applies（确认）。
- 关闭顺序 NAT → stop_sweeper → pool.close（RW3，lifecycle_close.go:131-133），无池/二次关闭无操作（RW4），启动失败清理走同一 close（RW5，listener 测试），再次启动新池（RW6）（确认）。单测 RW1–RW6 逐条注上游行号。
### 结论
- **d3cd04a / d921671：过，无须修**（确认）。已入批 69；真机/模拟器仍须验证默认 TCP+UDP + socket_assign 起得来（推断本项即挡发版 ② 的修复）。

## §225 复审：c3b M1 修法 (a)（origin/wip/feat/r28-c3b @546e39a）（非作者审，与 CI 并行）
- 5d184ac：attach 时 `map_id(metadata_fd)` 记内核 id（0/失败为 None）；扫描对 `metadata` 不再 `BorrowedFd`，改 `map_info_by_raw_fd` 裸读，id 相符才取，否则（他 id / 无记录 / info 失败 / 非 map）按 Go 关闭后 `Info()` 报 `get map info: bad file descriptor` join（PT6）；自有描述符的 SAFETY 注释收窄为 programs/owners/stats/policy（确认）。
- PT5 特权用例加「SelfBypass 先关 metadata、再建 map 复用 fd 号、然后扫描」，断言报关闭错误、不报复用 map（确认）。id 唯一，相符即同一内核对象（确认）。无记录 id 一律不信任比 Go 保守（Go 会报），影响仅诊断少一项（推断可接受，已写入决定）。
- 546e39a：ext diagnostics_snapshot.rs 顶部注释改为「K4–K8 全部接线，K2 unwired 仅作防御」（§217 合入注意项，确认已做，m 无需再改）。
### 结论
- **5d184ac / 546e39a：§217 M1 已修，过**（确认）。已入批 69。

## §226 记录：模拟器 emu @50a4dc3 入批 69（按用户指令）
- 50a4dc3 相对 ff83d37 只改 tests/emulator/drive.py（takeover 检查在 runner 侧解析主机、N1–N3 标签、保留 s2b 的 S1-18/S1-19 标签），不影响 release.yml 各作业（确认）。
- 注意：emulator.yml 只在 `wip/ci/*-emu*` push / dispatch 触发，integrate run 不跑它；其自身最近 run 53150502891（02a5228）仍 RED（两 API 作业 android-emulator-runner 步，确认）。§8b 结果表未写。emu 线须继续修并以 5cf753e 之后的头复跑，合入不代表模拟器已绿。

## §227 独立复核：上一任 m 自做的 c1d 三提交（origin/wip/feat/r28-c1d e6cd51f / 79d965f / 0083c68）（第二十九轮机动线接任者，非作者审）
- e6cd51f：`FAULT_EVIDENCE = 16 << 10`，与 NetProxy dfa0788 `src/netproxyd/internal/host/lifecycle_diagnostics.go:19` `lifecycleEvidenceLimit = 16 << 10` 同值（确认打开）；读法 `from = mark.len.max(len - FAULT_EVIDENCE.min(len))` 与 :145 `offset := max(size, info.Size()-lifecycleEvidenceLimit)` 等价，`from > mark.len` 时丢首个残行与 Go 一致（确认）。§221 N1 已修。
- 79d965f：open-questions Q-G「更新」小节决定 + 参考 + 理由 + 测试齐全；行号核对 lifecycle_diagnostics.go:19 正确（确认），其余 NetProxy 行号沿用 §221 已核部分（推断无误）。「实测 204」**无须改**：wip/ci/c2-r29-2 run 53152399719（ce79d68，含 0083c68）build 作业 164599437915 日志 `ok Q-G: PUT /configs answers 204 although the new mixed listener did not start`、`ok … kite-ebpf listener answers 204 on an unprivileged runner`、`core_listener: passed 7, failed 0, skipped 0`（确认）。MIGRATION 第 202–203 行两处〔第二十九轮更正〕与 Q-G 决定一致；202 行「④ 未定」已由 ④ ce79d68 改写为已定（同批合入即一致，确认）。
- 0083c68：`Bg(cmd.spawn())` 直接持子进程，stdout/stderr 走同一 `File`（try_clone 共享偏移，不互相覆盖，确认）；`common::Bg` 为 `pub struct Bg(pub Child)`，drop 时照旧清理（确认）；等 `/version` 200 且日志含 `[INFO] started`（standalone.rs:128 `eprintln!` 无条件打印，不受 log-level 影响，确认打开 up/concord 7305c410）；第二、三份 profile 放 `-d home` 内，绕开控制器「home 外路径拒绝」（53148656174 的 permission denied，确认）。
### 结论
- **e6cd51f / 79d965f / 0083c68：过，无须修**（确认）。已在批 69（509f9e7）；integrate run 53153034261 的 build 作业为其在 integrate 上的首次验证。

## §228 审查：c2 ④ `service start` 时 listener 失败按 NetProxy 算启动失败（origin/wip/feat/r29-c2-qg-start @ce79d68）（非作者审）
范围：相对 c1d 0083c68 一提交，5 文件 +102/−4（service.rs、tests/service.rs、stub.rs、open-questions Q-G ④、MIGRATION 202 行）。
- 行为：控制器端口起来后等日志 `[INFO] started`（≤10 s，核心退出即不等），再以空 LogMark 走 `listener_faults_since`（日志在 start_core 开头已 `fs::write(&logf, "")` 清空，确认）；有故障 → service.log ERROR、run/last_error `监听器没有启动：…`、不拷 good、不存 start 修订、`start()` 走既有 `!start_core()` → `stop_core()` → rc 1（确认）。不走内置 DNS / good 回退：那两条只挂在「核心拒绝配置」分支（确认）。
- 对照上游（确认打开 np dfa0788）：lifecycle.go:247-251 ready 失败 → failServiceStart；sing-box 起不来 inbound 即退出。concord 核心继续运行只记日志（core_listener 实测），读日志是对齐结果的唯一办法，理由成立。
- 等待条件：`[INFO] started` 为 standalone.rs:128 无条件 `eprintln!`，默认 `log-level: warning`（gen.rs:376）下也出现，不会每次白等 10 s（确认）。替身核心 `STUB_CORE=controller` 也打印该行；`listen` 模式不打印；该模式若走到本检查会多等至多 10 s，只影响测试时长、不影响结论（推断，53152399719 全绿）。
- 注意（推断，不阻合）：N1 启动日志超过 16 KiB 时只读末尾 16 KiB，早期故障行可能漏读——与 NetProxy 同一上限，行为一致，不改。N2 真核心若启动阶段 listener 失败即令 `start()` 返回 Err 退出，则走原「core exits」路径，不经本检查；两条路径结果都是启动失败（推断）。
- 测试：tests/service.rs 3 条（失败 rc 1 + 文案；last_error / 停核心 / 修订数不变 / good 不变；去掉故障后正常启动并清 last_error），在 golden 之外（确认）。零 Go、无本机路径、无删测试（确认）。
- CI：wip/ci/c2-r29-2 run 53152399719 GREEN（core / concordd / panel / build，确认）。
### 结论
- **ce79d68：过，无须修**（确认）→ 入批 70（须在 c1d 之后，c1d 已在 integrate）。

## 批 69 结论（确认）
- integrate 509f9e7 run 53153034261 **GREEN**（core-ebpf / core-ebpf-ext / core-ebpf-privileged-tc / core / concordd / panel / build / musl-smoke 全 success）。build 作业含 core_listener（§227）。

## §229 审查：emu 新头 5cf753e、⑤ devcheck bb12e94（非作者审，与 CI 并行）
- emu 5cf753e（相对 50a4dc3 仅 tests/emulator/drive.py +10/−5）：接管检查的 curl 改为 runner 线程里阻塞跑一次 `adb shell`（`sh(cmd, timeout=40)`，`threading` 已导入，`sh` 接受 timeout，确认），主线程轮询 /connections，`t.join(45)`；去掉 `&` 后台与 pkill（确认）。不影响 release.yml（确认）。
  - 其预跑 wip/ci/c2-emu-5 run 53152659550 仍 RED：API34 25 PASS / 1 FAIL / 3 KNOWN / 4 SKIP，FAIL 仍为接管检查 `seen=False … curl=rc=28 200`（curl 本身拿到 200、25 s 超时，请求未经 kite-ebpf）；同一 run 默认 TCP+UDP 启动日志 `listener kite-ebpf is not started: eBPF StartUdpReplySweeper: not available in this build`（确认）——该分支基于 ff83d37，不含 ②。推断：接管检查是 TCP-only 子项，但须在含 ② 的 integrate 头（0071990）上复跑才能判定；交 c3 线用新 wip/ci 名复跑。
- ⑤ bb12e94（基于 ff83d37，docs/device-check.md）：新行编号 S1-20..S1-22，与 s2b 的 S1-18/S1-19 不撞号（确认）；记录表改 S1-1…S1-22。合并时只在相邻行冲突，保留双方六行 + 表尾 S1-1…S1-22（m 手工解，确认无冲突标记残留）。
  - 注意（推断，不阻合）：S1-19 写「FakeIP ICMP=reply 本构建预期 eBPF 入站启动失败」——icmp-reply 合入后须改为正常工作的预期，由 icmp 线随改。§8b 结果表仍未写（emulator.yml 未绿）。
### 结论
- **5cf753e、bb12e94：过**（确认）→ 已入批 70。

## 批 70（大批）合入（第二十九轮机动线接任者，确认）
- 509f9e7 → 0071990：3db55db ④ wip/feat/r29-c2-qg-start ce79d68 → b006341 emu 5cf753e → 0071990 ⑤ wip/feat/r29-c3-devcheck bb12e94（device-check 相邻行冲突手工解）。零 Go；无 Cargo 依赖改动；改动 .rs（service.rs、tests/service.rs、tests/common/stub.rs）rustfmt --check 通过。integrate run 53155284816（唯一 CI）。
- 未含：icmp-reply（c1 local TC 路径 + c2 shared 后端，仍在做，未送审）。

## §230 审查：c3 ⑥ 发版准备草稿（origin/wip/feat/r29-c3-release @7a62553）（非作者审）
范围：CHANGELOG.md +27、docs/release-prep.md 新文件 +31；未动 module.prop / update.json（确认）。现值核对：module.prop `version=v0.1.1+3-r9-fix3`、`versionCode=903`，update.json 四字段、release.yml:5 `tags: ['r*']`、:761 `--notes-file CHANGELOG.md` 均与清单一致（确认）。
- 需修 N1（确认过时）：CHANGELOG 草稿说明块与 release-prep §1 都写「挡发版项（默认 TCP+UDP + socket_assign 下 eBPF 入站的 UDP NAT / reply sweeper）待解决」——② 已随批 69 合入（509f9e7，run 53153034261 GREEN），应改为「已修，待模拟器 / 真机确认」。
- 需修 N2（确认遗漏）：CHANGELOG 未写已合入的行为变化：Q-G（apply / reload / rollback 在核心回 2xx 后读日志，listener 没起按 REJECTED / ERROR 报、放回运行中的配置；`service start` 时 listener 没起按启动失败、停核心，批 69/70）；② reply sweeper 接线；device-check S1-18..S1-22。icmp-reply 合入后再补一行。
- 需修 N3（确认）：release-prep §1「`docs/prerelease-check.md`（c3f 分支合入后）」——c3f 已合（批 69），文件在 integrate 上，去掉括注。
- 其余：版本号格式、versionCode 须 > 903、update.json 须在 zip 发布后随 main 生效的提醒正确（推断，与 module.prop `updateJson` 指向 main 一致）。
### 结论
- **7a62553：需修 N1–N3 后再审**（纯文档，无需 CI；不含版本号，合入不等于发版）。交 c3（或空闲线）在同分支加一提交。

## 批 70 结论（确认）
- integrate 0071990 run 53155284816 **GREEN**（core-ebpf / core-ebpf-ext / core-ebpf-privileged-tc / core / concordd / panel / build / musl-smoke 全 success）。④ 的 service 用例与 core_listener 在 integrate 上首次同跑通过。

## §231 审查：dead 清理线（origin/wip/feat/r29-dead @a5af178，基于 509f9e7）（非作者审，与其预跑并行）
范围：5 提交，11 文件 +19/−65。
- d24b0b6 删 gen.rs `flag()`：integrate 上全仓 `\bflag(` 在 concordd/src 只剩定义（tests/common/stub.rs 的 `flag` 是另一个本地函数，确认）；`#[allow(dead_code)]` 掩盖，删除无行为变化（确认）。
- 9f222c0 gen.rs / module.rs 两份逐字相同的 `setting()` 合并为 settings.rs `pub fn setting`（函数体逐字一致，确认）；两处 `use crate::settings::{setting, Ini}`；行为不变（确认）。
- 0d623d5 删 tests/common `msecs()`：全仓零引用（确认）；未删任何测试用例（确认）。
- 9f7db96 panel 删 6 个导出 `applyText` / `getConnections` / `GROUP_TYPES` / `selectionKey` / `isPending` / `messageDialog`：在该分支全仓 `git grep -w` 均 0 处（确认）；panel 作业已 success（53157003846，确认）。
- a5af178 两处过时 TODO 注释改写，拒绝逻辑与报错文本不变（确认；「TCX 不做」与定案一致）。
- 对 integrate 0071990 merge-tree 无冲突（确认）；不碰 ④/⑤/emu/icmp 在改文件（确认）。零 Go、无本机路径。
- 报告里 A（根 crate 退役）、B（零引用条目）只列未删，判断合理：A 与 CI 步骤耦合、需另立项并登记 MIGRATION；B 的上游镜像常量保留，「本仓自加访问器」留待 icmp 合入后另行处理（推断，避免与 tc 在改文件冲突）。
### 结论
- **d24b0b6 / 9f222c0 / 0d623d5 / 9f7db96 / a5af178：过，无须修**（确认）→ 入批 71。

## §232 审查：icmp-reply（c1 local TC origin/wip/feat/r29-c1-icmp @e0a8349 + c2 shared origin/wip/feat/r29-c2-icmp-shared @61878f3，后者已 merge 前者）（非作者审，与 CI 并行）
范围：相对 integrate 20 文件 +2024/−94（tc icmp_echo_reply*.rs 新文件、backend.rs、prepare_prod.rs、shared_backend_{prod,ops}.rs、dataplane_ops_prod.rs、build.rs/build_gen.rs、ext diagnostics_*、release.yml 一行 `--bin icmp_echo_reply`）。上游（确认打开 up/ebpf-57b 57b271b）：icmp_echo_reply_backend.go 全文、tc.go:480-487 与 1450-1476、shared_network_backend.go:230-246。
- IE1–IE8（icmp_echo_reply.rs）：`echo_reply_policy` 每 scope/族「有 EchoReply 选集用选集，否则全部 force 段」、其余字段丢弃；四集合全空即 `ICMP echo reply requires a configured force-intercept prefix`；map 覆盖 sb_icmp_ctl / sb_icmp_stat（per-CPU 3）/ sb_icmp_{l,s}force{4,6}；四个程序按 local-eth / local-raw / shared-eth / shared-raw 索引；control 只置 Enabled + IPv4 / LocalIPv6 / SharedIPv6，ForceIntercept 两族标志从不置——与 Go 逐项一致（确认）。
- prepare_icmp_echo_reply：populate 失败、control 写失败都先 close 再 join 错误（:112-136 `E.Errors(err, closeObjectResources)`，确认）。
- TC（prepare_prod N2 / backend IT1–IT5）：组装并 set_load_selections 后才加载 responder，失败 `join(err, backend.close())`（tc.go:484-486），Close 先关 runtime 再关 responder 并 join、置空（tc.go:1468-1470），RuntimeResources 合并其资源（确认）。对象缺失时「加载前拒绝」是本移植决定（上游 bpf2go 必带对象），结果同为启动失败，理由成立（推断）。
- shared（SI1–SI8）：`initialize shared-network control` 之后才调，参数 `(redirectIPv4.IsValid(), false, redirectIPv6.IsValid(), {sharedForce, sharedEchoReply})`，失败 `_ = backend.Close()` 丢 close 错误、原样返回（:236-245，确认）；Close 顺序与 join 同 Go :505-522（确认）。
- 构建：tc/build.rs 对 icmp_echo_reply.o 可选嵌入（8 字节对齐）；release.yml core 作业多编 `--bin icmp_echo_reply` 并拷入 TC_OBJ_DIR；tools/bpf-golden.sha256 已有 `icmp_echo_reply.o` 条目，md5 两两不同检查仍成立（推断，由 integrate run 的 core 作业判定）。零 Go、无 Cargo 依赖改动（ext 用命名方法不加 abi 依赖，免改 0005，确认）。
- CI：c1 wip/ci/c1-r29-4 53155488915、c1-r29-5 53155817069 GREEN；c2 c2-r29-3 53156371644 core-ebpf GREEN，c2-r29-4 53156751941 core-ebpf success / ext 进行中（确认）。
- 合入后须跟改（确认，不阻合）：F1 tests/emulator/drive.py:386-390 S1-19「FakeIP ICMP=reply 被拒（本构建无 ICMP 回应程序）」断言拒绝，合入后应改为「reply 起得来」（且 emulator.yml 的 x86_64 对象步骤须同样编 icmp_echo_reply，否则模拟器仍拒绝）；F2 docs/device-check.md S1-19 预期文字；F3 docs/next-gaps/06 N2 行（c1 已改 1 行，复核随批）；F4 D6a warnIfLocalFakeIPICMPIPv6Unroutable 仍未移植（c1 已领）。
### 结论
- **c1 2b1f08c…e0a8349、c2 b52bc0c / bed391f / 61878f3：过**（确认）→ 入批 71（以 c2 头 61878f3 合入，含 c1 全部）。F1/F2 交 c3（emu 线），F4 c1 进行中。

## 批 71（大批）合入（确认）
- 0071990 → cb74707：78c4507 dead a5af178 → cb74707 icmp-reply c2 61878f3（含 c1 e0a8349）；merge-tree 零冲突；零 Go；无 Cargo/0005 改动；改动 .rs rustfmt --check 通过。integrate run 53159019487。未含 ⑥（§230 待修）。

## §233 审查：c1 D6a 表状态更正（origin/wip/feat/r29-c1-d6a @9439551，基于 cb74707）（非作者审）
- 仅改 docs/next-gaps/06 D6a 一行：「gap」→ 已移植。核对（确认）：integrate 上 config/src/fakeip_icmp.rs（`warnIfLocalFakeIPICMPIPv6Unroutable` 早返回条件 + WARN 行）与 ext/src/fakeip_icmp_route.rs（inbound 在 TC 数据面后调用）均在；原「gap」是过时状态。纯文档，无需 CI。
### 结论
- **9439551：过**（确认）→ 入批 72。

## §234 审查：c1 icmp-follow（origin/wip/feat/r29-c1-icmp-follow @385dd8d，基于 cb74707）（非作者审，§232 F1/F2）
- 83bcf18：emulator.yml x86_64 TC 对象步骤加 `--bin icmp_echo_reply` 并拷 `icmp_echo_reply.o`，与 release.yml 一致（确认）。
- 6a37f21：drive.py S1-19 改为「reply 后任一网卡 tc 过滤器出现含 icmp 的程序（内核名 sb_icmp_*，确认 IE4）、核心日志无 ICMP echo reply 错误；改回 off 后过滤器消失」，对应 tc_dataplane.go:508-519 / tc_reconcile.go:298（确认）；device-check S1-19 预期同步改写（确认）。
- 385dd8d：面板 FakeIP ICMP「本机回应」说明去掉「当前版本尚未加载…会启动失败」，tests/panel/e2e.py 只查标签「本机回应」不受影响（确认）。
- 注意（推断）：S1-19 真正判定要等 emulator.yml 在含本分支的头上复跑（不在 integrate run 内）。
### 结论
- **83bcf18 / 6a37f21 / 385dd8d：过**（确认）→ 入批 72。

## §235 审查：c3 reserved6 修复（origin/wip/feat/r29-c3-reserved6 @2f98e2a，基于 cb74707）（非作者审，挡发版 ②）
- 依据复核 1（确认）：sing-ebpf 57b271b `internal/core/policy.go:169-171` compileCIDRPrefixes：`Is4In6() && Bits() >= 96` 时 `PrefixFrom(Unmap(), Bits()-96)`，`::ffff:0:0/96` → `0.0.0.0/0`；本仓 `config/src/policy.rs:435-450` + `prefix.rs:88-96 unmap_4in6` 逐行同。缺陷成立：kite-bypass 经 bypass-rule-set 编进目的直连表后 IPv4 全部绕过核心（local 与 shared 同路）。
- 依据复核 2（确认）：sing-box e04d310 `protocol/ebpf/action_policy.go:102-116` eBPFPrivateDestinationPrefixes 共 13 项，无 `::ffff:0:0/96`、无 `64:ff9b::/96`（上游亦无 100::/64、2001:db8::/32，本仓保留二者属既有决定，非本分支范围，且二者非 4in6 不会被还原，推断无害）。
- 依据复核 3（确认）：去掉 `64:ff9b::/96` 与本仓既有口径一致：CHANGELOG.md:257（快速拒绝链不再放行 DNS64 合成地址）、README.md:75（64:ff9b::/96 导入核心）、core-ebpf/ebpf/src/main.rs:394（「RESERVED6 minus 64:ff9b::/96，NAT64 answers ARE steered」）；RFC 6052 §2.1 知名前缀内嵌公网 IPv4，直连即绕过核心。c3 判断成立。
- 升级路径（确认）：RESERVED6 是 settings.def `@list`，concordd 读编译时嵌入的副本（settings.def:6），不落 settings.ini，升级后无需迁移；`#!` 注释不拷入 settings.ini，tests/settings/*.out 不受影响。
- golden（确认）：新 settings.def sha256 前 12 位 = c790c23248c8，旧 = 3b91966bdac8，golden.txt 6 处替换一致。
- 测试（确认）：`gen_kite_bypass_has_every_reserved_range` 去掉两项；新增 `gen_kite_bypass_never_covers_public_ipv4`：逐行断言 IPv4 前缀 ≥/4、无 /80–/128 的 ::ffff 前缀、无 ≤/96 的 64:ff9b 前缀、无覆盖 ::/80 的短前缀，并字面断言两项不在。本地未复跑（重建沙箱离线 registry 缺 saphyr-parser），c3 报本地 gen_kite 5 条过；以批 72 integrate run 的 concordd 作业为准。
- 非阻断建议（推断）：① 更强的测试是把 kite-bypass 体喂 core-ebpf config `compile_cidr_prefixes`，断言 v4 结果不含 0.0.0.0/0 且不覆盖 1.1.1.1/8.8.8.8（跨 crate，可放 core-ebpf config 测试或 concordd dev-dep）；② 包含检查漏了 `64::/16` 这类含 64:ff9b::/96 但首段非零的短前缀（当前列表无此项，不影响结论）。
- 模拟器旁证：run 53160540862（wip/ci/c2-emu-9 @59f826b）审时仍 PENDING，由 c3 跟进，不卡合入（规则）。
### 结论
- **2f98e2a：过**（确认）→ 入批 72。建议①②可作后续小提交。

## §236 复审：c3/c2 ④ 发版准备（origin/wip/feat/r29-c3-release @3790f9f = 7a62553 + a5e7c21 + 3790f9f，基于 ebb30b8）（非作者审，§230 N1–N3）
- N1（确认已修）：CHANGELOG 草稿块与 release-prep §1 改为「已修（批 69 509f9e7），待模拟器 / 真机确认」。
- N2（确认已修）：CHANGELOG 补齐 reply sweeper（lifecycle_start.go:258-260、关闭顺序 lifecycle_close.go:129-135）、FakeIP ICMP reply（本机 TC + 共享 packet_rewrite，诊断 `fakeip_icmp_reply` 见 ext/src/diagnostics.rs:352）、RESERVED6（policy.go:169-171）、Q-G（lifecycle.go:247-251，service start / apply / reload / rollback）、device-check S1-18…S1-22。逐条与已合入内容一致。
- N3（确认已修）：release-prep §1 去掉 prerelease-check.md 的「c3f 合入后」括注。
- 3790f9f 只把架构条目并成一个列表（确认）。未动 module.prop / update.json（确认）；release.yml 发布步骤现为 :763 `--notes-file CHANGELOG.md`，文档未引行号不受影响。
- 依赖：CHANGELOG 的 RESERVED6 一行对应 2f98e2a，已随批 72（3c50ffb）推入 integrate，本分支可入下一批（确认）。与 3c50ffb merge-tree 无冲突（确认）。
### 结论
- **3790f9f：过**（确认）→ 入批 73（纯文档，不是发版；版本号 / tag 仍等用户点头）。

## §237 审查：c2 ⑤a 无引用访问器清理（origin/wip/feat/r30-c2-accessors @12dd77c = 774ced6 + 12dd77c，基于 cb74707）（非作者审，与预跑 run 53162692739 并行）
- 774ced6（确认）：删 `Insn::raw_insn`（asm/insn.rs）、`decisions_for`（config/ruleset.rs，`Decision` 导入移进 tests 模块，非测试代码不再用）、`EbpfMapDiagnostics::known_entries`（config/runtime_diagnostics.rs）、`InboundLifecycle::with_resources`（runtime-core/cleanup.rs）、`ProdCgroupAttachOps::link_fd`（tc/cgroup_attach_prod.rs）。全仓（含 ext、core-patches、xtask、docs 除审查文档）grep 零引用；删后各文件原导入仍有他用（AsRawFd 15 处、Mutex 9 处、RawInsn 多处），无新增 unused 告警（推断，以预跑 clippy 为准）。
- 12dd77c（确认）：删 tc/src/flow.rs（TcFlowTarget / TcNetwork）与 lib.rs 的 `pub mod flow` 及文档行，Cargo.toml 注释去掉「see `flow`」。零引用（TcNetworkInfo 是 tc_diagnostics 的别的类型，不受影响）。模块文档里描述的 ext tc_conn 接法已由 ext 自己实现，不再需要此中间记录（推断）。
- 保留 `set_delivery_interface`（确认正确）：对应 sing-ebpf 57b271b `api.go:452 TCBackend.SetDeliveryInterface` 公共 API，按定案对齐上游保留。
- 范围：release.yml:184/:484 过时注释留给 c1 ⑤b，避免同文件两线（确认与队列一致）。
### 结论
- **774ced6 / 12dd77c：过**（确认），预跑 run 53162692739 GREEN 后入批 73；RED 则在本分支加提交修。

## §238 审查：c2 ⑤a 第二批（origin/wip/feat/r30-c2-accessors2 @d25bd82，基于 12dd77c）（非作者审）
- 删 `UnstartedTcRuntime::backend_ref`（tc/tc_start.rs:290，3 行）；全仓 grep 唯一命中即定义本身（`backend_destination_tests.rs:219` 的 `w3_closed_or_rebuild_required_backend_refuses` 是函数名子串，非调用）（确认）。上游无对应 API，本仓自加（确认）。
### 结论
- **d25bd82：过**（确认），预跑 run 53163469504 GREEN 后以 accessors2 头（含 12dd77c）入批 73。

## §239 审查：c3 ③ §8b 结果表（origin/wip/feat/r30-c3-8b @cb8b3f3 = ab0d808 + 8e2f00d + cb8b3f3，基于 cb74707）（非作者审）
- ab0d808 / 8e2f00d（确认）：drive.py 新增 `takeover_diag`（路由、进程上下文、绕过集、TC 计数，curl uid 2000/uid 0/IPv6、toybox nc、Chrome 域名与 IPv4 字面量），只写 takeover-diag.{txt,json}，不改任何结果项；与 integrate 3c50ffb（含 icmp-follow 的 drive.py 改动）merge-tree 无冲突。
- cb8b3f3（确认）：device-check §8b-1 结果表与 run 53160540862 一致：API34 PASS 28 / FAIL 0 / SKIP 4 / KNOWN 1，「接管 uid 2000」PASS（修复前 run 53159418900 FAIL），takeover-diag 的 IPv4 三项 true；API30 的 12 FAIL 全由 5.4 缺 TC bpf_sk_assign（continue-on-error）。uid=0、toybox nc false 均标推断 / 诊断项，措辞恰当。
- 非阻断建议（推断）：① `takeover_diag(host, hip)` 裸调用，若其中抛异常（例如 adb 超时）会中断整个驱动、丢后续项；建议 try/except 记进 takeover-diag.txt。② 写入的 /data/local/tmp/chrome-command-line 未删（模拟器一次性，无害）。
### 结论
- **ab0d808 / 8e2f00d / cb8b3f3：过**（确认）→ 入批 73；建议①下一提交修。

## §240 判断：c2 线索 `NetworkSelfBypass::close_unclaimed` 零调用（ext/socket_hook.rs:68）
- 上游（确认）：sing-box e04d310 box.go:261-272 在 PrepareEBPFSelfBypass 后 defer「未转交即 CloseUnclaimedEBPFSelfBypass」（New 失败回滚），box.go:603-609 把 CloseUnclaimed + retryRetained 注册为 scope 第一项（Close 时最后跑）。
- 本仓（确认）：factory.rs:65-79 `prepare_self_bypass` 在 listener build 时 `network().set`，回收只在 listener.rs:108-130 `close_resources`（经 `close()`）；EbpfListener 无 Drop；`close_unclaimed` 全仓零调用。
- 判断（推断）：若 kite-ebpf 已 build 但未 start / 未 close（同一配置后续 listener 构建失败、核心拒配置回滚），槽内 tracker 不回收，下次 build 的 `set` 报「eBPF self-bypass tracker is already configured」——与 Q-G 回滚路径直接相关。是否真发生取决于 concord 核心对已 build 未启动 listener 是否调 close（需读 core-patches 0003 与核心构建路径确认）。
- **决定：开项 ⑦**（「决定 + 参考 + 理由」按定案）：按 box.go:261-272 / 603-609 在核心构建 inbound 的失败回滚处与关闭末尾接 `close_unclaimed`，加测试「第二个 listener 构建失败后重新构建 kite-ebpf 成功、tracker 已关闭」。先写复现测试，证实缺口再接线；若核心已有等价回收则记录依据关项。

## 批 72 结论（确认）
- integrate 3c50ffb（8ef03a1 D6a 9439551、b353290 icmp-follow 385dd8d、3c50ffb reserved6 2f98e2a）run 53161958754 **GREEN**（concordd / core-ebpf / core / core-ebpf-ext / panel / core-ebpf-privileged-tc / build / musl-smoke 全 success）。挡发版 ② 代码侧已合入；组合模拟器 run 53161859622 API34 接管 uid 2000 PASS、S1-19 reply PASS（c3 报，确认见 §8b-1）。

## §241 复审：c3 §8b 后续（origin/wip/feat/r30-c3-8b @2724a92 = cb8b3f3 + c876dda + 2724a92）
- c876dda（确认）：§8b-1 补批 72 组合 run 53161859622（wip/ci/c1-emu-2@b836c0b）：API34 28/0/4/1，接管 uid 2000 PASS，S1-19 reply 加载 sb_icmp_local、off 后卸下 PASS；替换原「见 run 53159418900」的说法，更准确。
- 2724a92（确认）：§239 建议①② 已落实：takeover_diag 包 try/except，异常写 takeover-diag-error.txt 并 log，finally 删 chrome-command-line；`log`/`save`/`sh` 均为模块级函数（drive.py:39/67/43），语法检查过；与 3c50ffb merge-tree 无冲突。
### 结论
- **c876dda / 2724a92：过**（确认）→ §8b 以头 2724a92 入批 73。

## §242 审查：c1 ⑤b 旧根 crate 退役（origin/wip/feat/r30-c1-root-retire @20bc3c9 = 2430c23 + 4790485 + 20bc3c9，基于 cb74707）（非作者审）
- 依赖面（确认）：全仓 grep `core-ebpf/(src|common|ebpf)/`、`core-ebpf.bpf.o`、`CORE_EBPF_BPF_OBJ`、`KITE_CORE_BPF_OBJ`、`concord_core_ebpf`（不含 _ext）、`core-ebpf-common`：代码与 CI 零残留；命中的 `concord-core-ebpf-ext` 是现行 ext crate，不相干。
- 2430c23（确认）：concordd fake6.rs 由 include_str! 读 common/src/lib.rs 改为常量 REDIRECTED6=14、FAKE6_DROP=17（值与原文件一致，`stat_indices_from_kited` 保留）；fake6 地址用例原样迁 config `inbound::tests::fake6_address_rule_cases`；self-bypass 金样 r11/栈检查迁 xtask/src/stackcheck.rs；tests/settings.rs 把「build.rs 含 settings.def」改为「无根包自带保留表」的断言，保留了原意（只一份保留地址表）。
- 4790485（确认）：Cargo.toml 改虚拟 workspace，显式 `resolver = "2"`（原 edition 2021 根包隐含，正确）；release.yml 删旧对象构建 / 检查 / artifact，bpf-objects-check 去 `--core`，缓存键去 src/common；emulator.yml 删 ebpf/ 编译（模拟器对象出自 ebpf-progs，不受影响）；bpf-golden 删旧对象行；MIGRATION.md 逐项登记退役用例与去向。0005 Cargo.lock 段无需改（核心锁本无这两个包）。
- 预跑（确认）：release run 53162480167 jobs=all 8 作业 GREEN；emulator run 53162443259 API34 仅「接管 uid 2000」FAIL（基线缺 reserved6，已知），合并 integrate 版 run 53165149556 在跑，不卡合入。
- 需修 N1（确认，文档，非阻断）：ARCHITECTURE.md:95（「eBPF 程序由 native/core-ebpf/build.rs … 或经 CORE_EBPF_BPF_OBJ 传入」）与 :246（core 任务「eBPF 对象先单独编好经 CORE_EBPF_BPF_OBJ 传入…core-ebpf 任务编库与 eBPF 对象…含嵌入对象的栈检查」）仍写旧流程，下一提交改为 ebpf-progs / CORE_EBPF_TC_OBJ_DIR。
### 结论
- **2430c23 / 4790485 / 20bc3c9：过**（确认）→ 入批 74；N1 随后补（可同批）。

## §243 审查：c3 ⑦ self-bypass 槽回收（origin/wip/feat/r30-c3-selfbypass @e6f6527，基于 3c50ffb）（非作者审，§240 开项）
- 结论复核（确认）：核心补丁 0002 `crates/engine/src/ext.rs` 构建 listener 只有一处：`factory.build` → 紧接 `initialize()` → `start()`（0002 patch :794-799），reconcile 先 close 规格变了 / 被删的旧 listener（:742、:768）；`EbpfListener::initialize` 失败即 close（listener.rs:328-337，注释对应 sing-box lifecycle scope），`start` 失败即 close（:339-343）；close → close_resources → `network().clear`。factory.rs:102-115 在 `prepare_self_bypass` 之后只剩不失败的 `EbpfListener::new`。故本仓无上游 box.go:261-272 那种「已建未启」窗口，不接 `close_unclaimed` 成立。
- 残留差异（确认，c3 已写明）：钩子卸载失败时 tracker 留槽且已 claim，下次构建报 already configured 直到 ebpfcleanup 重试成功；`close_unclaimed` 不碰已 claim 的 tracker，接上也不改变——与上游同（上游 CloseUnclaimed 同样跳过已 claim）。
- 测试（确认）：socket_hook.rs 三个单测用独立 `NetworkSelfBypass::default()` 槽（不碰共享 `network()`），覆盖 set 拒第二个 / 同一个可重复、clear 后可 set、close_unclaimed 关闭未 claim 并清槽、已 claim 不动、陈旧 tracker 不能 claim。预跑 run 53165314945（jobs=core-ebpf-ext）审时 PENDING。
- 文档（确认）：docs/ebpf-config.md 新条按「决定 + 参考 + 理由」写，引用行号与代码一致。
### 结论
- **e6f6527：过**（确认）→ 入批 74（⑦ 关项：核心已等价回收）。

## 批 73 结论（确认）
- integrate 8f57419（69517e7 release 3790f9f、28f1177 accessors2 d25bd82+12dd77c、8f57419 §8b 2724a92）run 53164361421 **GREEN**（8 作业全 success）。

## §244 审查：c1 ⑤b N1（a75106c）+ c2 ⑧ r10 发版改动（origin/wip/feat/r30-c2-r10 @fd5e208，基于 8f57419）（非作者审；用户 2027-01-02 00:21 CST 点头发 r10）
- a75106c（确认）：只改 ARCHITECTURE.md 5 行，去掉 build.rs / CORE_EBPF_BPF_OBJ 旧流程，§242 N1 已修。
- fd5e208 版本号（确认）：module.prop `version=v0.1.2`、`versionCode=1000`（>903）；update.json 四字段同步指向 r10 zip 与 r10/CHANGELOG.md，与规则末条一致。全仓无残留 r9-fix3 / versionCode 903（测试里的 v0.1.1+3-r8-fixTEST 等是桩，concord.tag 是核心版本，均不相干）。
- 发布说明（确认）：新 tools/release-notes.sh 抽 `## <tag>` 段（`r1` 不误配 `r10`），`--check` 校验 zipUrl / changelog / version / versionCode 与 module.prop 一致且段非空；release.yml 用它替换旧「Check version matches tag」（旧步骤按 `v0.1.1+3-` 前缀剥版本，新版本号下必红，替换是必要的），非 tag run 用 update.json 里的 tag 预检；发布步骤 `--notes-file "$RELEASE_NOTES"`。本地跑 tests/release/release-notes-test.sh 全过、`--check r10` ok、抽段首行正确（确认）。
- CHANGELOG（确认）：草稿标题改 `## r10（2027-01-02）`，草稿说明块改为版本说明。打包仍按 `GITHUB_REF_NAME` 命名 zip（tag r10 → concord_tproxy-r10.zip，与 zipUrl 一致）。
### 结论
- **a75106c / fd5e208：过**（确认）→ 与 ⑤b、⑦ 同入批 74。

## 批 74 与 r10 发版（确认）
- integrate 3c4bf46（14f51db ⑤b a75106c、0d4485d ⑦ e6f6527、3c4bf46 ⑧ r10 fd5e208）run 53166902396 **GREEN**。
- 用户 2027-01-02 00:21 CST 点头发 r10：main 合并 f8164b3（parents 49e4d9a 3c4bf46，树同 integrate，非 force；PR #36 显示 merged）；release.yml 不在 push main 触发，dispatch main jobs=all run 53169596167 **GREEN**；tag r10（annotated 3badf7b → f8164b3）已推，tag run 53172114303 跟进。
- r10 已发布：tag run 53172114303 **GREEN**，https://github.com/koko123as/concord-kite/releases/tag/r10（资产 concord_tproxy-r10.zip + .sha256，说明为 CHANGELOG r10 段）（确认）。下一节 §245。

## §245 审查：c2 fake6 状态清理（origin/wip/feat/r30-c2-fake6 @8b5d8e4，基于 3c4bf46，r10 之后）（非作者审）
- 决定复核（确认）：status 的 fake6 只留 enabled / prefer / configured；去掉的 7 键读 run/kited/state.json、ebpf.features、ebpf.probe.json、KITED_STATS，r30 起无写入者（⑤b 已退役 kited 库），保留只会显示永远为空的状态。参考 NetProxy dfa07887 状态接口不读数据面、诊断走 a=ebpf_diag，与本仓 docs/ebpf-config.md §5 一致。
- 消费方（确认）：panel api.ts / tools.tsx 同步（新说明指向「eBPF 诊断」）；webroot、tests、concordd 源码对 7 键零残留引用（除单测 `no_kited_era_keys` 的断言）；api golden 6 份、e2e.py 随改；api.rs 调用签名同步。fake6.rs 新单测 status_from_settings / no_kited_era_keys / reads_no_retired_files。预跑 run 53170911586（concordd,panel）GREEN（c2 报）。
- CHANGELOG 新开「未发布（r10 之后）」节（确认），不影响 r10 说明抽段（release-notes.sh 只取 `## r10`）。
### 结论
- **8b5d8e4：过**（确认）→ 入批 75（r10 之后的第一批）。

## §246 审查：放回的配置监听器仍起不来时停核心（origin/fix/audit-listener-state @bdf54ee，基于 4f7dcae）（非作者审）
- 引用核对（确认，对照 NetProxy dfa0788 / sing-box e04d310）：`config_transaction.go:337-359` rollbackConfigApply → `:361` restoreConfigApply（affectedRuntime && WasRunning 时调 configRestoreReload = `lifecycle.go:417` reloadConfigSnapshot）；reloadTransaction `lifecycle.go:360-390` 失败同样进 rollbackConfigApply。sing-box `cmd_run.go:202-206` 重载后 `create` 出错直接 `return createErr`（进程退出），所以 reloadConfigSnapshot 走 `!ProcessRunning → startCore`，startCore 就绪失败 → `failServiceStart`（`lifecycle.go:604-630`：terminate、state=failed）。commit 中的调用链与行号均准确。
- 实现（确认，代码）：`put_back_checked` 在 put_back 前取日志 mark，只有 HTTP 200/204（`PUT_BACK_OK`）才再读 `listener_faults_since`；`stop_if_still_faulty` 停核心、重写 run/last_error 为放回后的故障、答复行加尾。apply / rollback 仍 rc 2，reload 仍 rc 1；reload 把「同一份配置」再放回一次，等同 NetProxy 恢复同一快照。放回未被接受（HTTP 非 2xx / 无答复）时保持旧行为（核心留着），与 NetProxy「恢复失败只报错」一致（推断：NetProxy 该分支状态由 restoreReloadState 写 failed，concord 不写，属既有差异，不阻断）。
- 副作用（确认）：kitecn.rs:120、updater.rs:210 调 reload 不看 rc，现在放回仍故障时会留下停止的核心——与 NetProxy 启动失败结局一致，是本分支的目的，不算回归。
- 测试（确认，读码）：tests/service.rs 新增 apply / rollback / reload 三个「放回仍故障 → 核心停、last_error、再 start 能起」用例 + reload 放回成功保留核心用例；替身 stub.rs:538-544 的 `204ebpf` 队列已存在；不在 golden 记录内，不影响现有 transcript。未删/跳测试。
- 文档（确认）：open-questions.md Q-G ⑤ 记「决定 + NetProxy 引用 + 理由」；CHANGELOG 未发布节一行。
- CI（确认）：dispatch run 53184949843（bdf54ee）**GREEN**。
- 合并提示：service.rs 与 fix/audit-life-stop-timeout（§252）同文件，二者都改 stop_core 周边；fb53d68 改 stop_core 返回值的话，这里 `self.stop_core();` 需随之处理（见 §252）。
### 结论
- **bdf54ee：可合**（确认）。

## §247 审查：保留的 eBPF listener 让出 self-bypass 槽（origin/fix/audit-selfbypass-slot @1fe0953，基于 4f7dcae）（非作者审）
- 问题复核（确认，代码）：旧 `close_resources` 在钩子卸不掉时提前返回，tracker 仍在进程级槽内且已 claim；下一个 listener 的 build `prepare_self_bypass` → `NetworkSelfBypass::set` 报 `eBPF self-bypass tracker is already configured`，走不到 initialize 的 `System::retry_retained`，kite-ebpf 要到核心重启才回来。§243/docs 原句「直到 ebpfcleanup 重试成功」确实不成立，本分支在 docs/ebpf-config.md 就地更正。
- 上游核对（确认，sing-box e04d310）：`protocol/ebpf/lifecycle_close.go:43-46` 卸载失败保留 owner 与依赖（含 self-bypass）；`route/network_ebpf.go` 槽 `ebpfSelfBypassState` 挂在每个箱子的 network manager 上；`cmd/sing-box/cmd_run.go:202-206` 重载即新建箱子；`common/dialer/ebpf_self_bypass_linux.go:350-395` PrepareEBPFSelfBypass 新建 tracker 放进（新箱子的空）槽。引用准确。
- 实现（确认）：抽出 `close_owned(owned, slot)`；保留分支只 `slot.clear(tracker)`，tracker 留在实例上、registry 不关（不违反上游「钩子仍挂时不撤 self-bypass」的注释，已登记的 socket 仍旁路）。`clear` 是 ptr_eq 的 CAS（socket_hook.rs:96-102，对应 ClearEBPFSelfBypass），重试关闭时对旧 tracker 的 clear 不会清掉后继的 tracker——单测末段断言了这一点。非保留分支与旧代码逐行等价（仅 `network()` 换成参数 `slot`）。
- 残留差异（推断，非阻断）：保留期间旧钩子只认旧 tracker，后继 listener 新建的自身 socket 登记在新 tracker；这与上游「旧箱子 ebpfcleanup 里的 inbound + 新箱子新 tracker」的局面相同，不是本分支引入的偏离。
- 测试（确认，读码）：`retained_close_lets_the_slot_go_for_the_next_listener`（StuckHook 可切换失败），覆盖保留 → 槽空 → 后继 set 成功 → 重试关闭只关旧的。注释带上游文件:行号。
- CI（确认）：run 53184861892（1fe0953）**GREEN**。
### 结论
- **1fe0953：可合**（确认）。

## §248 审查：内核能力检查的启动错误写出失败项（origin/fix/audit-probe-text @4a27c17，基于 4f7dcae）（非作者审）
- 上游核对（确认）：sing-ebpf 57b271b `internal/core/kernel_probe_plan.go:195-203` RequiredError 按 Findings 顺序取第一个 Required 且 FAIL/UNKNOWN 的项，`fmt.Errorf("eBPF capability %s: %s (%s)", Status, Feature, Detail)`；状态字面 `:33-36` 为 PASS/WARN/FAIL/UNKNOWN。sing-box e04d310 `protocol/ebpf/lifecycle_start.go:555-560` 探测出错与 RequiredError 都 `E.Cause(err, "probe eBPF kernel capabilities")`。本分支 `required_error` 与之逐字一致（筛选条件、顺序、格式、前缀 `probe eBPF kernel capabilities: `）。
- 行为（确认）：无 Required 问题时仍 Ok；probe 自身出错路径不变（旧单测 `kernel_check_fails_on_required_issue_only` 的 `no bpf` 断言、`starts_with` 断言仍成立，未改旧测试）。Performance 级 FAIL、Required 级 WARN 不触发，与上游一致。
- 消费方（确认，全仓 grep）：除 CHANGELOG 和 docs/device-check.md 的历史记录外，无代码 / 面板 / golden 解析旧文本 `required failure(s)`；`required_failures()` 等计数方法仍留给诊断，不是死代码问题。
- 测试（确认，读码）：`kernel_check_error_names_the_first_required_finding` 两例（FAIL 先于后面的 UNKNOWN、跳过 Pass/Performance/WARN），注上游 文件:行号。
- CI（确认）：run 53185123787（4a27c17）**GREEN**。
### 结论
- **4a27c17：可合**（确认）。

## §249 审查：kite-bypass 不含私有目的网段（origin/fix/audit-config-bypass-private @6ddf8ea = 30a2c54 + 6ddf8ea，基于 4f7dcae）（非作者审）
- 上游核对（确认）：sing-box e04d310 `protocol/ebpf/action_policy.go:102-116` eBPFPrivateDestinationPrefixes 13 项与 gen.rs 注释逐项一致；`:141-142`（local）、`:166-167`（shared）appendDestinationPolicy 以各路 BypassPrivateAddress 为条件。NetProxy dfa0788 `src/defaults/inbound/android.json:21-22,30-31` 两路 `bypass_private_address: true`、`bypass_rule_set: ["geoip/cn"]`，没有额外的私有网段规则集。引用准确。
- 问题复核（确认）：kite-bypass 是两路 bypass-rule-set 的固定第一项（gen.rs:1086-1087），旧 body 含 RESERVED4/6 全部私有前缀，`EBPF_*_BYPASS_PRIVATE_ADDRESS=0` 因此无效。
- 实现（确认）：只在 `kite_providers` 过滤，判定为「条目被某私有前缀包含」（`p.bits() <= e.bits() && p.contains(e.addr())`），保留 192.0.0.0/24、240.0.0.0/4、100::/64、2001:db8::/32 与 DNS_UPSTREAMS（即便上游是私有地址，如 10.0.0.53，仍写入——DNS 上游直连是 kite-bypass 本来的目的）。settings.def 两张表未改；全仓 RESERVED4/6 仅 kite_providers 消费（settings.rs:850 只是注释），无其他路径受影响。
- 默认行为（确认）：settings.def:193、:226 两开关默认 1，core 侧按同一 13 项放行，默认用户结果不变；只有关掉开关的用户行为改变，这正是修复点。
- 测试（确认，读码）：新单测 `gen_bypass_private_off_is_not_undone_by_kite_bypass`（逐行对 13 项断言不被包含、DNS 上游照写、开关 0 时 listener 仍写 false 并引用 kite-bypass）；4 个旧单测的期望改动登记在 tests/MIGRATION.md（未删测试）。单测注上游 文件:行号。
- CI（确认）：run 53187241689（6ddf8ea）**GREEN**。
- 合并提示：docs/ebpf-config.md、CHANGELOG 与 §250 fakeip、§253 cgroup-mark-fallback 同文件；gen.rs、settings.def、MIGRATION.md 与 §253 同文件（cgroup 分支改 golden，integ 合后若 golden 含 kite-bypass 正文需重生，推断 golden 只记 profile yaml、不含 kite-bypass.txt，合后以 CI 为准）。
### 结论
- **6ddf8ea：可合**（确认）。

## §250 审查：扩展 listener 只拿 DNS 在用的 FakeIP 段（origin/fix/audit-config-fakeip @6c6870e，基于 4f7dcae）（非作者审）
- 上游核对（确认）：sing-box e04d310 `protocol/ebpf/inbound.go:369-375` FakeIP 前缀只来自 `dnsTransportManager.FakeIP()` 的 store（`FakeIPRanges()`），没有 fakeip transport 就为空，随后 `normalizeFakeIPPrefixes` / `validateFakeIPICMP`。补丁 0002 新 `listener_fake_ip_ranges` 以 `dns.enable && enhanced-mode == FakeIp` 为前提、再取 `DnsConfig::fake_ip_ranges(ipv6)`，对应「DNS 实际建池」；旧代码直接读带默认值 198.18.0.1/16 的 `fake_ip_range`，redir-host / normal 下也给出段，是偏离。
- 无法本地核对的部分（推断）：concord 核心源码（`crates/dns/src/build.rs` 建池条件、`DnsConfig::fake_ip_ranges` 签名）不在 /workspace/work/up；以 CI 为准——补丁能应用、能编译且新单测通过即说明签名与 `general.ipv6` 在 load_raw 作用域内可用。
- 行为影响（确认，读码）：gen.rs:1146-1147 在 `EBPF_FAKEIP_ICMP=reply` 时不看 DNS 模式照写 `fakeip-icmp: reply`；合入后 redir-host + reply 的组合会在 listener 构造时报 `fakeip-icmp=reply requires a FakeIP range…`（listener 故障，叠加 §246 会停核心）。这与 sing-box / NetProxy 一致（NetProxy `internal/inbound/ebpf.go:21-22` 只校验取值，不看 DNS 模式），默认 off，不阻断；**跟进建议**（非本分支）：gen 在 fake-ip 以外模式遇到 reply 时提前报错或 WARN，并进 C5 一类的生成期校验。
- 与 Q2（C3 自动补 fake-ip-range6）的配合（推断）：v6 段现在还需顶层 `ipv6` 与 `dns.ipv6` 同开；C3 自动补段时要同时满足这两项，否则补了也不会传给 listener——Q2 审查时核对。
- 测试 / CI（确认）：补丁内单测 `listener_fake_ip_ranges_follow_the_running_pools`（双池、dns.ipv6 关、redir-host、normal、默认模式、DNS 关）注上游 inbound.go:369-375；release.yml 新增 core-ebpf-ext 步骤「Core patch unit tests (0002 FakeIP ranges)」。run 53186681211（6c6870e）**GREEN**，jobs：core success、core-ebpf-ext success（含新步骤 success），其余按 dispatch 选择 skipped（补丁不涉 concordd / panel，可接受）。
- 合并提示：release.yml 与其他分支无冲突；docs/ebpf-config.md、CHANGELOG 与 §247/§249/§253 同文件。
### 结论
- **6c6870e：可合**（确认；FakeIP ICMP 生成期提前报错记为跟进项，推断）。

## §251 审查：面板窄屏溢出 / 长错误折叠 / 退役 cgroup 接管状态行（origin/fix/panel-overflow @9722a7f = 510e706 + aab7478 + 9722a7f，基于 4f7dcae）（非作者审）
- 布局（确认，读码）：styles.css 用 `minmax(0,1fr)`、`min-width:0`、`overflow-wrap:anywhere`、`.page{overflow-x:clip}` 解决网格 / flex 轨道被长 token 撑宽；Chip 包 `.chip-text` 可省略；seg 等宽收缩。e2e.py 在 360px 下量卡片 / 速度块 / 模式按钮边界与 error-text scrollWidth，断言具体，可信。aab7478 连接进程行换行同理。
- A5 退役（确认）：9722a7f 删 `LocalPlaneState` / `localPlaneState` 与 `LocalPlaneStatus.state`；concordd 自 b3 不发 `localPlane.state`（读取者无写入者），做法与 §245 fake6 一致；MIGRATION.md 登记、device-check S1-21 改写、e2e 加反向断言。未删自动用例。tools.tsx 不再 import `localPlaneSetting`，api.ts 里它现在无调用者——正是 Q3 `fix/panel-local-plane-unused` 要删的，**两者同改 api.ts 219-225 附近，Q3 应基于本分支合入后的 integrate 做**（确认）。
- **问题（确认，代码）：「监听器故障」徽章会误报。** 510e706 的 `degraded = running && listenerFault(lastError)`，而 concordd 在 apply / rollback / reload 被拒时**无论放回是否成功**都写 `run/last_error = 监听器没有启动：…`（fix/audit-listener-state 的 service.rs:604、:708、:754；旧代码 apply / rollback 同样）。放回成功时核心跑的是旧配置、数据面正常，面板却显示红色「监听器故障」、eBPF 红色 Chip、错误卡标题「监听器没有启动」，直到下一次成功启动清掉 last_error。§246 合入后，真正「核心在跑但监听器没起」只剩放回 HTTP 失败一种罕见情形，所以合并后这枚徽章几乎只会误报。NetProxy 参考（CatalogDashboardContent.kt / DashboardSnapshotReducer：ready 才算运行中）讲的是服务状态，不是 last_error 文本，推不出用 last_error 正则判故障（推断）。
- 需改（二选一，建议 ①）：
  ① 本分支去掉 `degraded` 分支（徽章、eBPF Chip 着色、ErrorCard 的「running → 监听器没有启动」标题），保留「未运行 + 监听器故障 → 启动失败」标题与折叠 / 复制 / 窄屏全部改动；e2e 里三条 degraded 断言（「badged 监听器故障」「no 运行中 badge」「error cleared -> 运行中 again」的前半）随之改为未运行场景或删去（本分支新增、未上 main，不需登记 MIGRATION）。
  ② 保留徽章，但要 concordd 给信号：放回成功时 last_error 改写为带前缀的文本（如「配置未生效，已恢复运行中的配置：…」）或 status 增加 listener 故障字段，面板据此判断并锚定 `^`；这会改 service.rs（与 §246、§252 同文件），宜在 §246 合入后另开分支做。
- CI（确认）：run 53188027227（9722a7f）panel / core / concordd **success**，build 作业审查时仍 in_progress（e2e 结论待 integ 跟进）。
### 结论
- **9722a7f：需改**（确认）——误报的「监听器故障」徽章；按 ① 改后复审（只看 dashboard.tsx / e2e.py 的差异即可放行）。

## §252 审查：停核心给 10 秒、强杀即停止失败（origin/fix/audit-life-stop-timeout @fb53d68，基于 4f7dcae）（非作者审）
- 上游核对（确认，NetProxy dfa0788 `src/netproxyd/internal/host/`）：`lifecycle.go:24` serviceStopTimeout = 10s；`lifecycle_process.go:132` ErrForcedTermination 文案、`:134-157` terminateService（SIGTERM → 每 100 ms 轮询至 10 s → SIGKILL → `waitServiceExit(pid, 1s)`，返回 Join(ErrForcedTermination, …)）；`lifecycle.go:285-317` StopService 把 terminate 错误作为 service.stop_failed 返回；`:100-103` restart 仅在 stop 成功后 start。commit 引用准确。
- 实现（确认，读码）：`supervisor::terminate` 与 terminateService 同构（50 ms 轮询、僵尸算已退出，可接受）；文案把「sing-box」换成「核心」，其余逐字。`stop_core` → bool、`service stop` 失败 rc 1、`restart` 失败不 start、启动前残留核心同样 terminate、强杀则本次启动失败，supervisor `Ev::Stop` 回 `ERROR …`，`core_kill` 解析 `ERROR ` 前缀。web.rs:48 core-stop 读超时 20 s > 10 s + 1 s，不会在 supervisor 还在等时退回 pid 直杀（确认）。
- 与 §246 的合并（确认）：§246 的 `stop_if_still_faulty` 调 `self.stop_core();` 忽略返回值——本分支把 stop_core 改为返回 bool，合并后能编译（bool 非 `#[must_use]`），但强杀时 last_error 会被 §246 随后写的「监听器没有启动：…」覆盖，丢失 ErrForcedTermination。integ 合并时在 `stop_if_still_faulty` 里：stop_core 返回 false 则保留强杀文案（或两者拼接）再返回答复尾。（推断为小冲突修补，不单独开分支。）
- **CI（确认）：run 53187141148（fb53d68）build 作业 FAIL**「Integration tests (cargo, against the packed concordd)」：tests/service.rs 新增两条失败——「stale core that had to be killed: the start fails」（rc 1 但 stale 仍活着，输出是 `port 41005 already in use by another app`）与「stale core kill logged」。日志存 /workspace/work/ck32-review-stop-build.txt。早先 run 53186519974 只跑了 concordd 作业（success），不覆盖 build 的集成测试。
- 原因（确认，读码）：`procs_matching("<bin>/concord run")` 按 /proc/*/cmdline 找残留；替身 `core_loader`（tests/common/stub.rs:467-470）以 `arg0("concord-fake-core")` exec 自身，残留进程 cmdline 变成 `concord-fake-core run -c x -d y`，匹配不到，于是没被 terminate，随后端口检查（service.rs:359-365）报端口占用。产品代码对真核心（cmdline 以 bin 路径开头）无此问题（推断），是测试替身与新用例不匹配。
- 需改：让这个用例的残留进程 cmdline 含 `<d>/bin/concord run`（例如 stub 在某个测试专用变量下 exec 时 `arg0(me)` 保留原路径，或用例直接 spawn 不经 loader 改名的进程），然后重跑含 build 的完整 dispatch（jobs=all 或至少 concordd+build）至 GREEN。其余设计可合。
### 结论
- **fb53d68：需改**（确认）——build 集成测试红（新用例的替身 cmdline 问题）；修后只需复核 stub / 用例差异与 CI。
- §251 补记（确认）：run 53188027227 的 build 作业（含 e2e）随后 **success**；§251「需改」结论不变（问题是行为，不是 CI）。

## §253 审查：两种数据平面都不自动写 ROUTING_MARK + fake6 运行时（origin/fix/cgroup-mark-fallback @6fe7be0 = 99b0a99 + 39d27cf + 4c72e7f + 6fe7be0，基于 4f7dcae）（非作者审）
- bypass-mark 决定核对（确认）：NetProxy dfa0788 `src/defaults/inbound/android.json` 默认 data_plane socket_assign、无 bypass_mark，inbound/ebpf.go / runtime.go 不注入；本分支 `local_bypass_marks` 只投影 `EBPF_LOCAL_BYPASS_MARK`，空则不写键。核心自身流量放行依据：sing-ebpf 57b271b `native/tc.bpf.c:960-963` 本机出口先查 socket storage / cookie 元数据的 SELF_BYPASS；cgroup 平面同样有（`native/cgroup.bpf.c:177-184` 元数据 + self_bypass_tgid，:750、:837 调用）——cgroup 路径去掉 mark 不会造成核心自捕获。`internal/core/cgroup_netd.go:24-31`（Android 15 netd 根 cgroup 单程序模式，任何 multi 挂载 EPERM）与 `cgroup_mark_probe.go:22-110`（探测走 multi 挂载）说明非空 mark 在 cgroup 平面上必然失败，对上设备事实 `attach cgroup SO_MARK probe: Operation not permitted`。主代理备注（SO_MARK 探测只经 PrepareCgroup，socket_assign 走不到）与 6fe7be0 的定位一致：6fe7be0 是「socket_assign 也按 NetProxy 不写 ROUTING_MARK」的对齐，不是修探测路径（确认，读码：gen 测试只断言投影，未编造调用链）。
- 迁移与文档（确认）：settings.def / settings.ini / tests/settings/*.out 只改两行注释；28 个 golden 只删 `bypass-mark` 键；MIGRATION.md 两节登记所有期望改动，未删测试。settings-schema-6.md、ebpf-config.md §12.1 同步。用户已有的 `EBPF_LOCAL_BYPASS_MARK` 照写，含 cgroup 平面——用户自己填了 mark 仍会触发 SO_MARK 探测（推断，与 NetProxy 同：用户配置什么就探测什么），可在面板说明里提示，非阻断。
- fake6 运行时 39d27cf（确认，读码）：无上游对应（kite 唯一扩展，Q6）；规划规则取自 r9 kited（F1–F8 行为表，fake6_runtime_tests.rs 每条一测，F8 为特权 netns 用例）。挂接：listener `start_inbound` 成功后才建，作为 hook 资源压入 `resources.hooks`（关闭时一并拆；拆不掉按 §247 的保留语义留待下次关闭，推断一致），失败则整次启动失败并回收（§5「不静默关闭」）；网络变更走 `subscribe_network_change` 重算，Close 先 drop 订阅再拆。socket_assign 下不应用、记 warn（Q8 egress 未移植时应用会把应用 IPv6 送进 dummy 丢弃），决定合理。
- 残留风险（推断，非阻断，记给 Q8）：cgroup 平面下被放行的 IPv6 流量（bypass-private、排除 UID、kite-bypass 命中、核心自身）在无真实 IPv6 的网络上会走 concord6 默认路由被静默丢弃，表现为超时而不是 ENETUNREACH；该网络本无 IPv6 出口，结果都是失败，只是失败方式变慢。Q8 挂 egress 时可考虑对这类包回 ICMPv6 unreachable。
- 上游 / 单测注释（确认）：gen 两个新单测注 NetProxy android.json:18 与 tc.bpf.c:960-963、access.go:59-78。
- CI（确认）：4c72e7f run 53183779750 **GREEN**（39d27cf 的 run 53182169711 concordd 失败已由 4c72e7f 修正）；6fe7be0 的 run 53189414937 core-ebpf / concordd / panel success，其余作业 **cancelled**（分支随后推进到 5683283，run 53190158091 进行中）；另 integ 预合 wip/integrate-batch76 run 53189574893（jobs=all）覆盖 6fe7be0。
- 范围（确认）：分支头已是 5683283（Go errno 文本，Q1 新提交），不在本节；作为 Q1 产物另审。
### 结论
- **6fe7be0：可合**（确认；放行条件：batch76 run 53189574893 或 5683283 的完整 run GREEN，二者任一绿即可证明 6fe7be0 完整作业通过）。integ 若要合到 5683283，需等 Q1 产物审查。

## CI 覆盖提示（确认，release.yml）
- `jobs=concordd` 只跑 `cargo test --release --bins` 与 `--tests --no-run`（release.yml:498-499）；tests/gen.rs 金样、tests/service.rs、tests/daemon.rs 等集成测试只在 **build** 作业「Integration tests (cargo, against the packed concordd)」（:674-686）里跑。§252 就是 concordd 绿、build 红。凡改 concordd 行为或 tests/gen/golden 的分支，放行前必须有含 build 作业的 run（jobs=all 或 concordd+build）GREEN。

## §254 审查：Q3 三个小分支（基于 4f7dcae）（非作者审）
### fix/a7-start-fault-wait @51ca01d（A7）
- 上游核对（确认）：NetProxy dfa0788 `internal/host/lifecycle.go:23` serviceReadyTimeout = 30s；`:247-251` 启动后立刻 waitForServiceReady；`lifecycle_process.go:97` `context.WithTimeout(ctx, timeout)` 从调用时起算。本分支 START_FAULT_WAIT 10→30 s，截止时间改为「核心拉起时刻 + 30 s」（`spawned` 在控制端口等待循环之前取），与上游起算点一致。决定 + 引用 + 理由写进 open-questions.md 与代码注释，单测 `start_fault_wait_is_netproxys_service_ready_timeout` 注上游行号。
- 影响（推断）：只在核心迟迟不打 `[INFO] started` 时多等；不改停超时（未碰 §252 的 stop 代码，但同为 service.rs，hunk 相邻于 :434-492，integ 合并留意）。
- CI：run 53190044065 jobs=concordd **success**；build（tests/service.rs 的 start 用例）未跑。
- **结论：可合**（确认；放行条件：含 build 的 run GREEN）。
### fix/c6-store-fake-ip @1358c35（C6）
- 上游核对（确认）：NetProxy dfa0788 `src/defaults/config/singbox/config.json:6` 只有 `cache_file.enabled`，无 `store_fakeip`；`tests/module_scripts_test.sh:70-72` 默认配置出现 `store_fakeip` 即失败。concord 7305c41 keys.rs:490 默认 false 不在本地上游克隆里（推断，按作者引用）。gen `profile_section()` 改 false，两份模板同改，28 份金样只改该行；单测注上游行号。
- 代价（推断，作者已记）：核心重启后旧假地址失映射，受 fake-ip TTL 限制为数秒级；Android 应用若自缓存 DNS 更久会短暂失败。可接受，与 NetProxy 同。
- 冲突（确认）：金样与 §253（删 bypass-mark）、§255（加 fake-ip-range6）改同一批文件不同行，预计自动合并；合后以 build 作业的 gen 金样测试为准。
- CI：run 53190146805 jobs=concordd 审查时 in_progress；金样测试需 build 作业。
- **结论：可合**（确认；放行条件：含 build 的 run GREEN）。
### fix/panel-local-plane-unused @ce46294（api.ts localPlaneSetting）
- 内容（确认）：删 `localPlaneSetting`，tools.tsx 的 `LocalPlaneState` 直接比 `lp.setting`。理由（concordd 自 b3 报迁移后的值、面板与 concordd 同包）成立。
- **问题（确认）：与 §251 fix/panel-overflow 直接冲突且部分过时**——9722a7f 已把 `LocalPlaneState` 整个删掉并去掉 tools.tsx 的 import，本分支改的正是被删的那几行；CHANGELOG 新行还写着「『cgroup 接管状态』直接比对 setting，显示不变」，与 §251 删行矛盾；另 CHANGELOG 该行前多一空行，把「### 面板」列表断开。
- 需改：在 panel-overflow（按 §251 改完后）之上重做，只删 api.ts 的 `localPlaneSetting` 与 `LocalPlaneStatus` 注释里的引用，CHANGELOG 一行（去掉「cgroup 接管状态」那半句、去掉空行）；或直接并入 panel-overflow 的修改提交。
- CI：run 53190198671 jobs=panel **success**（对当前内容）。
- **结论：需改**（确认）——需在 panel-overflow 之后重做。

## §255 审查：C3 自动补 fake-ip-range6 + C5 单测（origin/fix/c3-fake6-range @e24a240 = 1455e44 + e24a240，基于 4f7dcae）（非作者审）
- 决定与偏离（确认）：NetProxy dfa0788 `src/defaults/config/singbox/config.json:49` `"strategy": "ipv4_only"`、默认无 fakeip 服务器，不需要 v6 池；kite 保留 IPv6 接管，用户已批准偏离。open-questions.md C3 节写了「决定 + NetProxy 引用 + 理由」，代码注释同。
- 触发条件（确认，读码）：gen 的 `v6`（IPV6 选项或启用路径的 EBPF_*_IPV6）且 `dns.enable` 非 false、`enhanced-mode == fake-ip`、profile 未写（缺省 / 空串 / null）`fake-ip-range6` 时补；自己写的段照用。候选 4 个 /18 互不重叠，避开 fd00:c0c0::1、2001:db8:c0c0::1、fd53:696e:672d::/48 与 listener 的 `local.fake6`（单测逐一断言）。
- 与 §250 的配合（确认）：补丁 0002 `listener_fake_ip_ranges` 要求顶层 `ipv6` 与 `dns.ipv6` 同开才给 v6 段；C3 的同一个 `v6` 也写进 `dns.ipv6`（单测 `c3_gen_adds_fake_ip_range6_with_ipv6_and_fake_ip` 断言 `dns.ipv6 == true`），两者条件一致，补出的段能传到 listener。
- 与 §249 的配合（确认）：fc00::/18 ⊂ fc00::/7（私有前缀）；sing-box e04d310 `protocol/ebpf/action_policy.go:233-265` appendDestinationPolicy 先放私有 Pass 再放 FakeIP Intercept，按 LPM 更长的 /18 胜出，且 sing-ebpf 有 FakeIP 强制接管标志（`internal/core/cgroup_abi.go:55-56`）；§249 合入后 kite-bypass 也不再含 fc00::/7。所以默认 `bypass-private-address: true` 不会把假 v6 地址放行（确认读码；LPM 语义为推断，以真机 AAAA / 连接验证为准）。
- 行为影响（推断）：25 份 IPv6 + fake-ip 金样 dns 末尾多一键，`full-ipv6-paths-off` 不变；双栈网络按 RFC 6724 fc00::/7 优先级 3 < IPv4 35，仍先走 IPv4 假地址；无 IPv6 网络下 AAAA 假地址主要配合 IPV6_FAKE 才有用。
- C5（确认）：行为已存在，只补单测 `c5_fake6_without_local_ipv6_fails_generation`（本机路径关时不投影、不报错也断言了），引用 NetProxy runtime.go:150-154 与 core-ebpf inbound.rs:145-149。
- 建议（推断，非阻断）：§250 跟进项「非 fake-ip 模式 + EBPF_FAKEIP_ICMP=reply 在 gen 提前报错」与 C5 同类，可在本分支或下一支补。
- CI：run 53190249943 jobs=concordd 审查时 in_progress；金样改动必须由 build 作业验证。
### 结论
- **e24a240：可合**（确认；放行条件：含 build 的 run GREEN）。

## §256 审查：Q1 产物 cgroup SO_MARK 探测挂载错误用 Go 文本（origin/fix/cgroup-mark-fallback 6fe7be0..5683283）（非作者审）
- 上游核对（确认）：cilium-ebpf `link/link_other.go:58-61` `create link: %w`、`link/program.go:63-66` `attach program: %w`；Go errno 文本走 core_ebpf_probe::go_errno（已有，tc cgroup_attach_prod 同做法）。设备原文 `attach cgroup SO_MARK probe: Operation not permitted (os error 1)` 改为 `(create link: operation not permitted | attach program: operation not permitted)`，与 sing-ebpf 经 cilium 报出的一致，且两半文本不同后不再被 join 去重成一条。
- errno 可达性（确认，读码）：`cilium_errno` 包成 `ErrnoMessage{code}`；`errno_of`（cgroup_attach.rs:275）、`error::errno`（error.rs:95-110）、bpf_permission.rs:164/227 都认 ErrnoMessage，`cgroup_link_unavailable` / `cgroup_multi_attach_unavailable` 的回退判断不受影响（单测断言）；`join_link_and_attach_errors` 改用 `errno_of` 取码。直接用 `raw_os_error` 的只剩 detach 路径（cgroup_attach.rs:150，prog_detach 未包装）与无关处。
- gen 单测 `gen_device_socket_assign_settings_never_reach_cgroup`（确认）：按设备设置（带引号）断言 socket_assign、无 bypass-mark、fake6 写出——与主代理备注一致，没有编造 socket_assign → 探测的调用链。
- 未完成（确认）：Q1 的 Q8（concord6 上挂本机 egress）尚无提交；§253 提到的 socket_assign 下 fake6 不应用仍是现状。
- CI：run 53190158091（5683283）panel / concordd success，core / core-ebpf / core-ebpf-ext / build **cancelled**（同分支后续 dispatch 取消，release.yml:33-35 concurrency 按 ref cancel-in-progress）。
### 结论
- **5683283：可合**（确认；放行条件：同分支最新完整 run GREEN）。Q8 提交出来后另审。

## §257 复审：面板去 degraded 徽章 + 并入 localPlaneSetting 删除（origin/fix/panel-overflow @2c836fc = 9722a7f + 2c836fc，基于 4f7dcae）（非作者审）
- §251 ①（确认，读码）：dashboard.tsx 删 `degraded`，徽章只剩 运行中 / 启动失败（`failed = !running && lastError`）/ 未运行，eBPF Chip 只按 running 着色；ErrorCard 标题改为 `!running && listenerFault → 启动失败`，其余「上次错误」。`listenerFault` 注释写明只在核心停止时用、运行中的监听器故障文本来自被拒的 apply / reload / rollback（§246 放回旧配置）。折叠 / 复制 / 窄屏改动未动。
- e2e（确认）：三条 degraded 断言改为「运行中 + 上次错误 标题 + 无 监听器故障 Chip」；窄屏溢出、折叠、展开、清除后「运行中 again」断言保留。本分支新增用例，未上 main，无需 MIGRATION。非阻断（推断）：e2e 没有「核心停止 + 监听器故障 → 启动失败」标题用例，可后补。
- §254 localPlaneSetting 并入（确认）：api.ts 删函数，LocalPlaneStatus 注释改写；`git grep localPlaneSetting|LocalPlaneState|degraded` 在 panel/ 与 tests/panel/ 无残留。CHANGELOG 三行与行为一致，无空行断开列表。`fix/panel-local-plane-unused` 作废，不合。
- CI（确认）：run 53190959955（2c836fc）panel / concordd / core / **build success**（含 e2e）。
### 结论
- **2c836fc：通过**（确认）。

## §258 复审：停超时用例的残留核心保留命令行（origin/fix/audit-life-stop-timeout @de62825 = fb53d68 + de62825，基于 4f7dcae）（非作者审）
- 修法（确认，读码）：stub.rs core_loader 在 `STUB_KEEP_ARGV0=1` 时直接在本进程跑 fake_core，不再 `exec(/proc/self/exe)` 改名 concord-fake-core，残留进程 cmdline 保持 `<d>/bin/concord run -c x -d y`，正好是 service.rs `procs_matching("<bin>/concord run")` 的模式——对上 §252 的红因。只在「stale core that had to be killed」一例临时 `stub_with(..., stale_cfg)`，用例末尾 `stub_with(..., &core_cfg)` 复原，且强杀后本次启动失败、不会用该替身再拉核心；不影响其它用例与 golden transcript。产品代码未改。未删/跳测试。
- CI（确认）：run 53191046467（de62825）concordd / core / panel / **build success**（§252 两条失败用例在 build 的集成测试里转绿）。
- 与 §246 合并（确认，git merge-tree 实测 wip/integrate-batch76b@f0900ae × de62825）：service.rs 自动合并；文本冲突只有 native/concordd/tests/MIGRATION.md 末尾两节同位追加（两节都留）。**语义点**：合并结果 `stop_if_still_faulty` 仍是 `self.stop_core(); let _ = fs::write(errf, "监听器没有启动：…")`——stop_core 强杀时写入的 ErrForcedTermination 文案会被覆盖。integ 合并提交里应改为：`let stopped = self.stop_core();`，`stopped` 为 false 时 last_error 写「监听器没有启动：{why}」+ 换行 + 强杀文案（或只留强杀文案），答复尾同样带上「核心已强制终止…」；日志行照旧。（推断：改动 ≤5 行，放在合并提交里即可，不单开分支；合后需含 build 的 run 绿。）
- 另（确认）：CHANGELOG 与 a7、c6 同位追加冲突，保留双方即可。
### 结论
- **de62825：通过**（确认；合并条件：按上条在合并 §246 时保留强杀文案）。

## §259 审查：batch76b 的 entries 金样与 service 金样（origin/wip/integrate-batch76b 73b8c40 + f0900ae，基于 4f7dcae）（非作者审）
- 73b8c40 entries 19 行（确认，本地 sha256sum 前 12 位，算法同 tests/entries.sh:128）：73b8c40 树上 `files/scripts/settings.def` = `a1b30a17cb9f`（6 行）、`files/settings.ini` = `7fd6920d8493`（600 ×4、644 ×2、settings.ini.new ×3，共 9 行）；按 tests/entries.sh:83 `set_ini` 对模板复算：`WEB_AUTO_START 0` = `15679edd000a`、`AUTO_START 0` = `ac3f7f257dc5`、`WEB_AUTO_START 0` + `AUTO_START "1"` = `94637e8c4ff3`，与金样逐行一致（18/19）。剩 1 行 r7 升级场景 `settings.ini 600 1a167719100a` 经 concordd 合并产生，本地不编译无法复算，取自 CI 打印；run 53192269499 build 作业 tests/entries.sh 在 mksh / busybox sh / dash 下均 `passed 22, failed 0`，含该行（确认）。改动只有哈希行，settings.def / settings.ini 的实际改动来源 = 6ddf8ea（bypass-private 注释 2 行）+ 6fe7be0（ROUTING_MARK 注释各 2 行），与提交说明一致。
- run 53192269499 能否替代 §253 的完整 run 条件（确认）：@73b8c40 七个作业中 concordd / panel / core / core-ebpf / core-ebpf-ext / core-ebpf-privileged-tc / musl-smoke 全 success，覆盖 6fe7be0；build 唯一失败是 tests/service.rs「service revisions」size 期望 3279、实得 3160。差值 119 字节 = 6fe7be0 在生成配置里删掉的 `"bypass-mark": [{ "mark": 33554432, "mask": 33554432 }]` 六行（本地对 tests/gen/golden/full-basic.yaml 4f7dcae→73b8c40 的删除行计字节 = 119），即 6fe7be0 自身的预期变化、分支未同步金样，不是回归。cargo 测试在 service.rs 处停止，其后的 tests/settings.rs、static_checks.rs 在该 run 未跑。**结论：认可 53192269499 替代 §253 的非 build 作业条件；build 条件由 f0900ae 的 run 补足。**
- f0900ae（C1 修复，确认）：只改 tests/service/golden.txt 一行 3279→3160，值与上面的 119 字节推算及 CI 实得一致。MIGRATION.md 未登记此期望变更（非阻断；§253 登记的是 gen 金样删 bypass-mark，可在 integ 合并时补一行「service revisions size 3279→3160（6fe7be0 删 bypass-mark 119B）」）。
- 合并提示（确认，git merge-tree）：batch76b 与 fix/cgroup-mark-fallback@d4c62fd 合并只在 tests/entries/golden.txt 冲突（6 行 settings.def：本侧 `a1b30a17cb9f`、对侧 09ad9eb `dce0292f0200`），应取 **`a1b30a17cb9f`**——合并后 settings.def 内容等于 batch76b 的（cgroup 分支 6fe7be0 之后未再改它，bypass-private 注释只在 batch76b 侧）；tests/service/golden.txt 不冲突，取 3160 正确。
- CI：f0900ae 的 run 53195592380 审查时 in_progress。
### 结论
- **73b8c40：可合**（确认）。**f0900ae：可合**（确认）。放行 batch76b@f0900ae 的条件：run 53195592380 含 build GREEN（build 需跑完 service.rs 之后的 settings.rs / static_checks）。

## §260 审查：C6 金样补提交 + C3 service size 行与合并取值（origin/fix/c6-store-fake-ip 1358c35..5c7cb32、origin/fix/c3-fake6-range e24a240..53a2c14，基于 4f7dcae）（非作者审）
- c6 0298fc0 entries 金样（确认，本地 sha256sum 前 12 位）：0298fc0 树上 `files/profile.yaml` 与 `files/scripts/profile.default.yaml` 均 = `2cde0e05bda3`，金样 12 行（`./profile.yaml 600` ×6、`./scripts/profile.default.yaml 755` ×6）全部由 `df98b2ce4f39` 换成它，无遗留旧哈希；entries 场景里 profile 都是模板直拷，无派生哈希。MIGRATION.md 登记了这 12 行与 28 份 gen 金样、新增单测，未删测试。
- c6 5c7cb32 service size（确认）：3279→3280，`"store-fake-ip": true` → `false` 多 1 字节；MIGRATION.md 登记。run 53193555360（含 build）**GREEN**。
- c3 53a2c14 service size（确认）：3279→3314，+35 字节 = dns 段 `]` → `],`（+1）加一行 `    "fake-ip-range6": "fc00::/18"` + 换行（34），与 tests/gen/golden/full-basic.yaml 4f7dcae→53a2c14 的差异逐字节一致。run 53193468880（含 build）**GREEN**。缺 MIGRATION.md 一行（非阻断，建议合并时补「service revisions size 3279→3314（C3 fake-ip-range6 +35B）」）。
- 同行冲突的取值（确认，git merge-tree：c3×c6 冲突在 tests/service/golden.txt 该行与 docs/open-questions.md 末尾两节）：三处改动互相独立、各自字节数可加（c6 改 profile 段一个值、c3 在 dns 段加一键、6fe7be0 删 local.bypass-mark），
  - 只合 c3 + c6（基于 4f7dcae）：**3315** = 3279 + 35 + 1；
  - 合进 batch76b@f0900ae（已含 6fe7be0 的 −119）之上：**3196** = 3160 + 35 + 1；
  - 再叠 fix/cgroup-mark-fallback 的 e35be13..d4c62fd 不变（这几个提交不改生成配置；B4 只加 gen 的 WARN 行与 status 字段）。
  理由：size 是 `run/revisions/<ts>.yaml`（生成配置副本，api.rs:873 `fs::metadata().len()`）的字节数，各分支对生成配置的改动不重叠。以合并后含 build 的 run 实得值为准，若不等于上面的数说明还有未计入的生成配置改动，需查而不是照抄。
- docs/open-questions.md 冲突：两边都在末尾追加（c3 的「C3」「C5」两节、c6 的「C6」节），全部保留、按 C3、C5、C6 顺序即可（确认）。
- 提醒（§255 已记）：合并后若新增 IPv6 + fake-ip 金样要补 `fake-ip-range6`。
### 结论
- **0298fc0：可合**；**5c7cb32：可合**；**53a2c14：可合**（确认；各自含 build 的 run 已 GREEN）。合并时 size 行按上面取值，MIGRATION.md 补 c3 / f0900ae 两行（非阻断）。

## §261 审查：Q8 concord6 挂本机 egress + entries 金样 + B4 fake6.projected（origin/fix/cgroup-mark-fallback 5683283..d4c62fd = e35be13 + 09ad9eb + d4c62fd）（非作者审）
### e35be13（Q8）
- 上游对照（确认，读码）：NetProxy dfa0788 与 sing-ebpf 57b271b 无 fake6 / concord6（Q6 kite 扩展，提交说明已写）；挂载方式对照 sing-ebpf `runtime/tc_dataplane.go:435-546` attachTCInterfaceWithLock：`:463` 链路 index 变化即失败 ↔ Rust `update_interface_attachment`（attach.rs:178-181）同检；`:474-491` 先试 TCX 再退 clsact ↔ kite TCX 未移植（attach.rs:187-190，用户既定），concord6 只用 clsact，与 kite 上行接口一致；`:492-496` ensureTCClsact ↔ `ensure_clsact`；`:497-520` local 角色挂 `LocalEgressProgramFD(framing)`，`ICMPEchoReplyEnabled()` 时再挂 local ICMP 过滤器 ↔ `InterfaceRole{local:true,shared:false}` + steps 表（attach.rs:195-210），失败逆序回滚（attach.rs:212-219，对应上游 cleanup）；优先级用 listener 的 tc-priority（上游 `priority` 参数同源）。分帧：dummy 为 ARPHRD_ETHER、MAC 6 字节，按 sing-ebpf `tc_netlink.go:314` ClassifyTCLinkFraming 也应是 Ethernet（推断：未在真机读 concord6 的 link 属性）。
- 作用链（确认，读 sing-ebpf `native/tc.bpf.c:933-976` local_egress_mark）：本机出口程序只看 egress 包（`ingress_ifindex != 0` 放行），先查 SELF_BYPASS（:960-963），选中后 `redirect(delivery_ifindex)` 到投递对，sk_assign 在投递侧做——所以 concord6 上只需挂 egress，不需要 ingress 程序。回包回到 concord6 的效果（SB_TC_RETURN_ETHERNET 路径）仍待真机验（推断，交接已列）。
- 槽 0 无实例锁（确认差异，可接受）：上游每接口 `acquireTCInterfaceLock` + `reclaimTCSlotFilters`（tc_netlink.go:24-35、:140）回收死持有者的同槽过滤器；kite concord6 固定 `FAKE6_SLOT = 0` 不取锁。残留由 `NetlinkTcOps::attach_filter`（netlink.rs:234-247 `plan_attach` 的 Replace：同名旧过滤器先删）兜住；concord6 由 Fake6 启动时沿用（fake6_runtime F3），上次崩溃留下的过滤器会被替换，不会 EEXIST。同机两个 kite 实例同开 fake6 会抢同一槽（推断，现无此部署）。
- 启动失败语义（确认）：listener.rs:262-283 在 start_inbound 成功后建资源，`started_backend` 为空时报 `local.fake6: the TC data plane has no backend for concord6`，挂载失败报 `local.fake6: attach TC eBPF interface concord6: …`，都让整次启动失败并回收（§5 不静默关闭）；单测覆盖无链路、ICMP 过滤器失败回滚 local、程序 fd 不可用三种。
- 切网（确认）：订阅回调先 `fake6.reconcile` 再 `refresh_fake6_egress`，仅在 concord6 ifindex 变了时重挂。
- 问题清单（非阻断，可执行）：
  1. **切网只比 ifindex，不查过滤器是否还在**。上游 `tc_reconcile.go:284-382` filtersAttached 按槽查 local / local ICMP 过滤器，缺了就 `clearStaleAttachments`（:384）后重挂。建议 `refresh_fake6_egress` 在 index 相同时用 `TcFilterQuery::filter_attached`（ProdReconcileNetlink 已有，dataplane_ops_prod.rs）查 `tc_slot_filter(FAKE6_SLOT,0,Local/LocalIcmp)`，缺失则 `close_filters` 后 `attach_fake6_egress`，补一条单测。
  2. **关闭时摘过滤器失败就不删链路**（fake6.rs `Fake6State::close` 的 `?`）：concord6 与假默认路由会留到下次关闭重试，期间应用 IPv6 进 dummy 被丢。删链路本身会带走 clsact 与过滤器，建议摘过滤器失败后仍执行 `fake6.close`，两个错误 join 返回（保留 §247 的「拆不掉就保留」语义）。
  3. 切网重挂失败只 `warn`：此时假路由在、程序不在，应用 IPv6 静默黑洞直到下次切网。可接受（运行期无「启动失败」可报），建议诊断 attachments 单列 `fake6` role 时一并显示（交接「未做」项）。
  4. 与 §253 残留同类（推断）：socket_assign 下被放行的 IPv6（核心自身 SELF_BYPASS、排除 UID、bypass-private / kite-bypass 命中）走 concord6 后 TC 返回 UNSPEC，被 dummy 丢弃，表现为超时；Q8 之后这一路径从 cgroup 扩到 socket_assign。
  5. Android 默认接口判定（确认读码，风险低）：`android_default_link`（probe default_iface.rs:565）取该网络表第一条路由，FAMILY_ALL 转储 IPv4 在前，fake6 只在已有 IPv4 默认路由的表里加 v6 默认路由，默认接口不会变成 concord6；真机切网后以 `status`/诊断的 default interface 复核（推断）。
- CI（确认）：run 53190467720 除 build 外全绿；build 见下。
### 09ad9eb（entries 金样）
- 确认（本地 sha256sum）：09ad9eb / d4c62fd 树上 settings.def = `dce0292f0200`（6 行）、settings.ini = `7fd6920d8493`（同 batch76b，派生 4 行哈希亦同）；与 73b8c40 的差别只在 settings.def 6 行（本分支无 bypass-private 注释），正确。run 53193663344 build 中 entries 三个 shell 均 passed 22 / failed 0。合入 batch76b 时该 6 行冲突取 `a1b30a17cb9f`（见 §259）。
### d4c62fd（B4）
- 确认：`settings::fake6_projected` = `IPV6_FAKE=="1" && EBPF_LOCAL_ENABLED=="1"`；status `fake6` 末尾加 `projected`，6 份 API 金样只多 `"projected":false`（逐份替换比对一致）；gen 在 IPV6_FAKE=1 且本机路径关时出 WARN、listener 不含 fake6（单测断言）；panel api.ts 只加类型、面板未显示（非阻断）。无上游对应（NetProxy 无 fake6），单测注明。
- 问题（非阻断，可执行）：「与 gen 同一判断」不完全成立。gen `eb_spec` 用 `settings::setting(ini,k,def)`（settings.rs:435：值为**空串**时取 settings.def 缺省，另有环境变量兜底），`fake6_projected` 用 `Ini::get`（settings.rs:477：键存在即用原值，空串不回落缺省）。`EBPF_LOCAL_ENABLED=`（空）时 gen 按缺省 1 写出 local.fake6，而 status 报 `projected:false` 且 gen 误打「本机路径已关闭」WARN。改法：`fake6_projected` 改用与 eb_spec 相同的 `setting(ini, k, &def_default(DEF,k))` 取两键（或让 eb_spec 反过来调用它），补单测 `IPV6_FAKE=1\nEBPF_LOCAL_ENABLED=\n` → projected true、无 WARN。
- 语义提示（推断）：projected=true 仅表示配置写出，C5（EBPF_LOCAL_IPV6=0）时 gen 直接失败、运行期挂载失败时启动失败，面板若展示应称「已写入配置」而非「已生效」。
### CI
- run 53193663344（d4c62fd）：除 build 外全 success；build 红在 tests/service.rs「service revisions」size 期望 3279、实得 3160（确认，作业日志）——与 §259 同因（本分支含 6fe7be0，未同步 service 金样），cargo 在 service.rs 停止，其后 settings.rs / static_checks 未跑。api.rs（6 份 API 金样）、gen.rs、entries 在该 run 通过（确认）。
### 结论
- **e35be13：可合**（确认；问题 1–2 建议下一提交修，非阻断）。**09ad9eb：可合**（确认）。**d4c62fd：有条件**——需本分支补一行 tests/service/golden.txt 3279→3160（同 f0900ae）并有含 build 的 run GREEN；`fake6_projected` 空串分歧建议同批修（非阻断）。

## §262 审查：settings.ini 值按 shell 赋值读 + fake6 注释去 kited（origin/fix/settings-ini-trim @d2421af，基于 4f7dcae）（非作者审）
- B5 实现（确认，读码）：`unquote_ini` 对双 / 单引号取到同种闭合引号为止（其后空白 / `# 注释` 丢弃；不闭合沿用旧读法去掉开引号并去尾空白）；不加引号的值截到第一个「空白 + #」前并去尾空白，`https://h/p#frag` 这种非空白前导的 # 保留——与 POSIX sh 对这几种写法一致。Ini::parse 先去 \r，take_key（迁移）同用 unquote_ini，读法一致。单测 `b5_ini_values_like_shell_assignments` 覆盖 10 种写法。上游：NetProxy 无 settings.ini（host 读 config.json），按 concord.sh 曾 source 此文件定 shell 语义，注释已写明（确认）。
- 非阻断（推断）：① take_key 的文档注释仍写「one leading / trailing quote off」，已过时，顺手改；② `A="x"y`、`\"` 转义、同键多次取首个（shell 取末个，既有行为，tests/entries.sh:220 有意为之）不在本次范围；③ ini_set 整行替换会丢掉用户行尾注释（既有行为）。
- B6（确认）：settings.def / settings.ini 一行注释 kited → the core；6 份 tests/settings/*.out 同行同改。v4-direct-cn-{strict,true}.out 仍含旧注释——来自输入 .ini 原样保留（迁移逐字保留用户文件），不应改（确认，输入 .ini 也含该行）。settings.def 的 @retired 说明里的 kited 是历史说明，保留合理。
- entries 哈希（确认，本地 sha256sum 复算，不编译）：settings.def 1f3488c64949、settings.ini 6e9c903cf5fa 与 golden 15 处替换一致。**但漏了 4 处由模板派生的哈希**：按 tests/entries.sh:83 set_ini 复算，WEB_AUTO_START=0 安装 7e92967f7944→**5cf34ef31377**（golden 第 278 行）、boot AUTO_START=0 050bd0e1d34a→**8926b5b4ec0b**（303 行）、boot WEB_AUTO_START=0+AUTO_START 引号 b1b358c30998→**03c1cd550dee**（311 行）；升级 r7 / r8-fix28 迁移产物 e4e7caeb4cab→**a9b348fafcc2**（208 行，取自 CI 日志）。09ad9eb（cgroup-mark-fallback）同类改动就是 19 行，这里只改了 15 行。
- **CI（确认）：run 53194499250 build 作业 FAIL**「Module manager entries」：22 项过 21，失败即上述 4 行（日志前三个实得值与本地复算一致）。build 在该步停止，后续 Integration tests（tests/settings 金样、service/daemon）**未跑**。concordd / panel / core success。日志存 /tmp/r2-settings-build.txt（临时）。
- 合并冲突（确认，merge-tree）：tests/entries/golden.txt 与 cgroup-mark-fallback、c6、batch76b 同行冲突（都改 settings.def / settings.ini 哈希）；CHANGELOG 同位追加。因哈希取决于合并后的文件内容，合并时不能取任一侧，须按合并后的 settings.def / settings.ini 用 sha256sum（派生 4 行按 set_ini 复算，迁移行看 CI）重写。
### 结论
- **d2421af：问题**（确认）——补 tests/entries/golden.txt 上述 4 行哈希后重触发含 build 的 run，绿且 Integration tests（settings 金样）过后即可合；代码部分通过。
- 补记（确认）：e3b299c 只改 tests/entries/golden.txt 上述 4 行，新值与本节复算 / CI 实得逐一相同。**e3b299c：有条件通过**——含 build 的 run 53196269574 绿（含 Integration tests 的 settings 金样）即可合。

## §263 审查：核心就绪前退出算启动失败、每次启动记自己的错误（origin/fix/life-start-exit @8badecf = a97f0ed + 8badecf，基于 4f7dcae）（非作者审）
- 上游核对（确认，NetProxy dfa0788 `src/netproxyd/internal/host/`）：`lifecycle_process.go:103-104` 与 `:121-122` 就绪轮询里进程不在 → `service.core_exit`「sing-box 进程在就绪前退出」；`lifecycle.go:242-243` 先写 starting 态且错误为空、`:247-250` 就绪失败走 failServiceStart 并附 `checkpoint.failure` 日志证据；`lifecycle_diagnostics.go:158-178` coreFailureLine 只取 `FATAL[..]` / `FATAL ` / `panic: ` / `fatal error: `。commit 引用准确。
- B1（确认，读码）：`start_core` 在 `start_listener_faults` 之后复查 is_running（两次、隔 100 ms，沿用 fix15 的双看法）；已退出 → 记日志、`note_exit_before_ready`、返回 false，不再打「core started」、不 copy 到 profile.good.yaml、不 save_rev。僵尸 / 已退出进程 cmdline 为空，util.rs:114 alive 判 false，检测可靠。start_listener_faults 的等待循环本身遇 !is_running 即退（a7 合入后 30 s 上限也不会空等）。
- B2（确认）：supervisor.rs on_exit（本分支 :168-180；合入 stop-timeout 后 :156-168）先写通用「核心意外退出」再删 concord.pid；`note_exit_before_ready` 等 pid 文件消失（≤1 s）再写「核心在就绪前退出：<失败行>」，顺序正确。exit_reason 比 coreFailureLine 宽（另收 `[FATAL] `、`Error: `、首个 `[ERROR] ` 行、再退日志末 5 行）——concord 核心是 Rust、日志级别格式不同，作为扩展合理（推断）；经 redact 去 token。
- B3（确认）：start() 在核心未运行时先删 last_error（对 lifecycle.go:242-243）；端口占用、supervisor 应答非 OK / 无 pid、控制器未监听各写自己的中文原因。核心在跑时保留其错误，合理。
- 测试（确认）：stub.rs 加 `core.readyexit`（控制器应答后 600 ms 打 `[ERROR] …SO_MARK…` 退出，无 `[INFO] started`）；service.rs 三条新检查（B2「fatal: boom」、B3 端口占用原因替换旧错误、B1 rc 1 + last_error + 修订数与 good 不变）都在 golden transcript 之外，golden 未改。未删/跳测试。
- 非阻断（确认，读码）：① a97f0ed 把 `/// B1/B2: why a core exited…` 文档插在 listener_faults 原文档注释与函数之间（service.rs:1195-1204，本分支），结果 listener_faults 的说明挂到了 exit_reason 上、listener_faults 自己没文档；应把 exit_reason 整段移到那段注释之上。② 监听器故障分支（核心自己随后退出的罕见情形）写「监听器没有启动」后没等 supervisor，on_exit 的通用文本可能覆盖它（推断，竞态窗口小；核心通常带故障继续跑，start() 的 stop_core 置 stopping，on_exit 不写）。③ B1 测试里 good 不变的断言在同配置下可能恒真，真正起作用的是修订数与「core started」不出现（推断，不影响结论）。
- 与 a7、stop-timeout 的冲突（确认，git merge-tree / 实际合并模拟）：三者两两 merge-tree 对 service.rs、stub.rs、tests/service.rs **均自动合并无冲突**；唯一文本冲突是 CHANGELOG「未发布」节同位追加（与 batch76b、cgroup-mark-fallback、c3、settings-ini-trim 亦然），保留双方即可。在 batch76b@f0900ae 上依次合 panel-overflow → a7 → stop-timeout → life-start-exit，service.rs 无冲突标记。语义核对：合并后 rejected 分支用 stop-timeout 的 `core_kill`（强杀即失败）、B1/B2 路径后 start() 的 `stop_core()` 对已退出核心返回 Ok 不覆盖原因；残留核心强杀路径在 B3 清空之后写强杀文案，stop-timeout 用例仍成立（推断，需合并后含 build 的 run 证实）。
- CI（确认）：run 53194066990（8badecf）concordd / panel / core / **build success**（集成测试全过）。
### 结论
- **8badecf：通过**（确认；非阻断 ① 文档注释错位建议顺手修，可在合并后小提交）。

## §264 审查：batch77 合并修改 + lse 注释 + cmf 三提交 + sit 金样（wip/integrate-batch77@1d70840 / 94c5595、fix/life-start-exit d5c1612、fix/cgroup-mark-fallback 8d29927..3d24fa0、fix/settings-ini-trim e3b299c）（非作者审）
- **94c5595 stop_if_still_faulty（§258 条件）**（确认，读码 `git show --remerge-diff`）：改为 `if self.stop_core() {""} else {cat(errf)}`；stop_core 失败分支先把 supervisor 的错误（强杀文案）写入 last_error，此处读回并拼在「监听器没有启动：{why}」下一行；答复尾在强杀时为「；回退后监听器仍没有启动：{why}；{强杀文案}」，不再谎称「核心已停止」；日志行照旧。三处调用（:645/:749/:795）共用。符合 §258。
- **batch77 四个 merge**（确认）：父为 f0900ae→2c836fc(§257)→51ca01d(§254)→de62825(§258)→8badecf(§263)，均为已审 SHA；remerge-diff 只在 MIGRATION.md、open-questions.md、CHANGELOG.md（同位追加）与上条 service.rs 语义修改，无其它代码冲突改动。d5c1612 未并入（后补）。run 53197959595 八作业全 success 含 build。
- **d5c1612**（确认）：仅把 listener_faults 的文档注释从 exit_reason 注释之上挪到 `fn listener_faults` 之上，7 行原样移动，无代码改动；run 53197419955 core/concordd/panel/build 绿（ebpf 三作业、musl-smoke 按 jobs 设计 skipped）。
- **8d29927**（确认）：tests/service/golden.txt revisions size 3279→3160，与 C1 f0900ae 同因（6fe7be0 删 bypass-mark −119B）。
- **8013f1f**（确认）：新增 `settings::gen_value`（setting + settings.def 缺省），`fake6_projected` 与 gen 警告的 IPV6_FAKE 判定都走它，与 gen.rs eb_spec 的 `sv/fl`（同样 setting+def_default）一致；`EBPF_LOCAL_ENABLED=` 空值按缺省 1 算已投影、不报警；fake6.rs/gen.rs 各加单测。
- **3d24fa0**（确认，对照 sing-ebpf runtime/tc_reconcile.go:284-382 filtersAttached / :384 clearStaleAttachments）：refresh 在 concord6 ifindex 未变时按 Local（+LocalIcmp 若启用）查过滤器，齐则不动，缺则 clear_stale_attachments 后 update_interface_attachment 只补缺的（单测 refresh_puts_back_a_removed_filter 只 attach icmp、无 detach）；与上游「查→清陈旧引用→增量补」同序。close 改 close_fake6_egress_then_link：摘过滤器失败仍删 concord6，两者都失败时 `(f | l)` 合并、保留 attachment，任一成功即清空（单测覆盖）。§261 两条非阻断建议已落实。run 53198241530 八作业全绿含 build/ext/privileged-tc。
- **e3b299c**（确认）：只改 tests/entries/golden.txt 4 行（§262 已复算一致）；run 53196269574 八作业全绿含 build → §262「有条件通过」条件满足。
### 结论
- 94c5595（及 batch77@1d70840 合并）：**通过 @1d70840**（确认）。
- d5c1612：**通过**（确认）。
- 8d29927、8013f1f、3d24fa0：**通过 @3d24fa0**（确认；§261 d4c62fd 条件项满足）。
- e3b299c：**通过**（确认；由有条件转通过）。

## §265 审查：F1a 诊断单列 concord6 fake6 role + F1b 非 fake-ip 时 fakeip-icmp=reply 不提前报错（origin/fix/f1-diag-fake6 @715484c 基于 cmf@3d24fa0；origin/fix/f1-fakeip-icmp @247e6fd 基于 f0900ae，仅文档）（非作者审）

### F1a @715484c（run 53198151929 八作业 success 含 build/ext/privileged-tc，确认）
- 字段对照 sing-ebpf 57b271b runtime/tc_dataplane.go:369-404 `attachmentDiagnostics`（确认）：name/index/framing/mechanism（clsact|tcx，同 tc_dataplane.go:478 与 shared_rewrite_dataplane.go:726 的取值）/ICMPEchoReply（local_icmp||shared_icmp，同 :375-376）/slot/`framing` 选择（auto/unknown/verified/interface_classification，同 :380）一致；排序由 build_snapshot S4 按名排，单测 `f6_concord6_listed_with_the_fake6_role` 钉住 ap0/concord6/wlan0。
- role `fake6` 不计入 `local`（attachment_has_role 单测 + waiting_roles 仍为 ["local"]），不改 S5/状态推导（确认）。
- 读取走资源自身锁、每次现读，关闭/无过滤器返回 None；listener 启动前把 reader 置 None，启动失败不残留（确认）。
- 非阻断：上游条目另有 `attachment` 选择（tc_dataplane.go:379 `attachment.selection.Snapshot()`），fake6 条目只有 `framing`；与现有 S6 移植（dataplane_prod.rs 只列 framing）一致，不单独要求（推断无消费方依赖）。
- 结论：**通过 @715484c**（确认）；并入需随 cmf 一批（父为 3d24fa0）。

### F1b @247e6fd（run 53198343204 success 含 build，确认）
- 引用核对（确认）：NetProxy dfa0788 `src/netproxyd/internal/inbound/ebpf.go`:21-23 只校验 off/reply 取值；`host/config_validation.go`:20-41 `validateInboundTree` = Prepare + checkPreparedConfiguration（sing-box check），保存时由核心报错；sing-box e04d310 `protocol/ebpf/config.go`:240-241 原文一致。
- 决定「gen 不提前报错、交核心」与 NetProxy 宿主行为一致，理由（避免复刻 DNS 生效规则漂移）成立（确认）。
- 结论：**通过 @247e6fd**（确认）。与 F1c 同在 docs/open-questions.md 末尾追加，合并时两节都保留。

## §266 审查：F1c concord6 不回 ICMPv6 unreachable + BUG-1 settings 热重载被拒回滚 settings.ini（origin/fix/f1-concord6-icmp6 @ed88156 仅文档；origin/fix/bug1-settings-rollback @fe92051 基于 integrate/ebpf 1d70840）（非作者审）

### F1c @ed88156（run 53198429330 success 含 build，确认）
- 引用核对（确认）：sing-ebpf 57b271b `native/icmp_echo_reply.bpf.c`:344 只认 echo request（type 128），:431 改写为 echo reply（129），无 dest-unreach 生成；`runtime/localnet_restore.go`:37 `RTN_UNREACHABLE` 为 route_localnet 恢复记录；NetProxy dfa0788 `src/` grep unreachable/prohibit/blackhole 无生成路径。
- 决定维持 Q6、不回 ICMPv6，三种替代均违反既有约束（改 BPF / iptables / 破坏 fake6 前提），理由成立（确认；影响小为推断）。
- 后续项核对：integrate/ebpf 上 files/scripts/settings.def:106-107 `IPV6_FAKE` 注释「fails fast and apps fall back to IPv4」确实过时（确认），改时同步 tests/entries/golden.txt，建议入队。
- 结论：**通过 @ed88156**（确认）。

### BUG-1 @fe92051（最新头即 fe92051；run 53198933062：core/concordd/panel success，build 审查时仍 in_progress，确认）
- 对照 NetProxy host/config.go:322-326（applyErr → rollbackConfigApply）、config_transaction.go:337-383（rollback 末尾 transaction.restore() 把磁盘配置恢复）：本修在 regen 写入后 apply 非 OK/SAVED 时把 settings.ini 写回快照，答复 `restored:true`、`changed` 清空、不唤醒 updater/wifipolicy，语义对应磁盘回滚（确认）。
- apply 状态集合核对：service.rs 只出 OK/SAVED/REJECTED/ERROR（确认），apply_kept 白名单 OK/SAVED 正确；测试替身 `apply.reject` + golden settings-apply-rejected 覆盖 REJECTED 路径（确认）。
- 与 BUG-2 merge-tree 无冲突（确认）。
- 非阻断问题：
  1. `before = fs::read(&sp).ok()`：非 NotFound 的读错误也成 None，回滚时会 remove_file 删掉 settings.ini；建议只在 NotFound 时记「原本不存在」，其他读错误直接 500 不写。
  2. ERROR 中的「apply 超时已终止」：核心可能已换上新 profile，磁盘却回旧值（NetProxy 回滚同时恢复运行实例，这里只恢复磁盘）；可接受（下次启动按旧值且旧值已知可用），建议 message 注明需重启生效（推断）。
  3. restore 用 write_atomic 0o600，建议确认与 ini_set 原文件权限一致（未核实，推断）。
- 结论：**有条件通过 @fe92051**：run 53198933062 build 作业 success 后即通过（确认代码面，build 待出）。

## §267 审查：BUG-2 面板把 REJECTED 当失败 + BUG-3 pid 按可执行文件与 boot_id 认进程（origin/fix/bug2-panel-rejected @5bc38ee = 2c3a073 + 5bc38ee；origin/fix/bug3-alive-pid @9ab2041）（非作者审）

### BUG-2 @5bc38ee（4b4600d 已不在分支历史，现头 5bc38ee 仅挪 tools.tsx 的 import 行，确认）
- applyFailed 改为「非 OK/SAVED 即失败」，与 service.rs 状态集合及 NetProxy host/config.go:325-326 一致；settings.ts:42/:89、tools.tsx:596、profiles.tsx:30、dashboard.tsx:274 全部走 applyFailed，无残留 `/^ERROR/` 判断（确认，git grep）。
- e2e.py 加 REJECTED 横幅用例，stub `apply.reject` 与 BUG-1 同名旗标，merge-tree bug1×bug2、integrate×bug2 均无冲突（确认）。
- CI：run 53199074226 @2c3a073 core/concordd/panel/build success（确认）；5bc38ee 未跑。
- 非阻断：BUG-1 合入后答复带 `restored:true`，面板宜在此时重读设置以免表单仍显示被回滚的新值（推断，现仅 toast）。
- 结论：**有条件通过 @5bc38ee**：5bc38ee 只动 import 位置，代码面通过；按守则需一个含 build 的 run 在 5bc38ee（jobs=panel,build 即可）绿后放行。

### BUG-3 @9ab2041（run 53199686327：core/concordd/panel success，build 审查时 in_progress，确认）
- pid_matches/exe_matches 对照 NetProxy service/control.go:381-406 `processMatches`/`executableMatches`：排除 pid≤0 与自身、readlink exe 失败退 cmdline 首段、去 " (deleted)"、路径规范化比较，一致（确认）；另加 Z/X 状态排除、`<pidfile>.boot` boot_id 比对、boot 时 clean_stale_run 清旧 pid/api.lock。
- write_pid 统一写 pid 与 boot 戳（main.rs concordd、service.rs/supervisor.rs concord），core 认 bin/concord 或 bin/gidrun（确认）。
- 非阻断问题：
  1. clean_stale_run 对 api.lock：无 pid 文件（mkdir 后尚未写 pid 的窗口）holder=0 即删目录；仅在 boot 调用、窗口极小，建议 holder 解析失败时看目录 mtime 或跳过（推断）。
  2. 无 .boot 戳的 pid 文件（旧版本写的）在 boot 时一律删除、运行中 alive_exe 则接受；同一 boot 内模块升级后再跑 boot 可能丢失对旧核心的跟踪（推断，概率低）。
  3. module.rs:224 迁移旧 httpd/updater/watchdog 与 web.rs:133 legacy guard 仍用 cmdline 子串 `alive()`，属遗留迁移路径，可保留（确认范围）。
- 结论：**有条件通过 @9ab2041**：run 53199686327 build success 后即通过。

## §268 审查：eBPF 诊断未定结论不算通过（422）且结论不写「可用」（origin/fix/diag-fake6-accuracy @fa667e6 = d850ee2 + 65019f2 + fa667e6，基于 integrate/ebpf 6500aa8）（非作者审，r12 R3）

### fa667e6（git diff 65019f2 fa667e6，确认）
- `ebpfview.rs`：`Verdict` 新增 `Inconclusive`；判定顺序 必要项失败→不可用、`req_unknown > 0 || !err_explained`→无法确认、警告/可选项未确认/假 IPv6 注意事项→可用但有注意事项、其余→可用。`passed = req_fail == 0 && req_unknown == 0 && err_explained`，并 `debug_assert_eq!(passed, Usable|UsableWithNotes)`。与 NetProxy host/ebpf.go:53-55（`probeErr != nil || report.Result != "preflight_passed"` → 422 `ebpf.unsupported`）对齐（确认）。
- 结论文字：`无法确认：必要检查「<标题>」查不出，见「未确认」项；eBPF 能力检查未通过`；核心报告未列项时为「N 项必要检查查不出（核心报告未列出是哪项…）」；命令错误解释不了时为「诊断命令未正常完成…」。三种文案均不含「可用」（确认，逐字读 format!）。
- `ebpfdiag.rs::run`：`passed` 直接取 `v.passed`，不通过走 `DiagError::Unsupported(data)`，api.rs 回 422 且仍带 `text`（确认）。`Verdict` 只在 ebpfview.rs 内 match，其余调用方只读 `.passed`（git grep，确认）。
- 单测：`probe_report_inconclusive` 期望恢复为 `ebpf.unsupported`（与 6500aa8 基线及 NetProxy host/ebpf_test.go:52 相同；d850ee2 曾改为通过，本提交撤销）；`api.rs::ebpf_diag_answers` 加 inconclusive → 422 + 「结论: 无法确认：1 项必要检查查不出」+ 不含「结论: 可用」；`ebpf_diag_parse_and_format`、`real_required_unknown_says_what_why_and_how` 改断言为「无法确认」且 `!passed`；新增 `inconclusive_is_not_a_pass_and_never_reads_usable`（6 组表驱动 + 核心 inconclusive 未列项 + 无法解释的命令错误，均断言 passed ⇔ 结论行以「可用」开头）（确认）。
- 削弱测试检查：整分支（6500aa8..fa667e6）被删的 assert 只有 4 行，均是旧文案（「eBPF 能力预检通过」「部分必要检查无法确认」等）换成新文案的等价断言；无 `#[ignore]`、无删测试函数；MIGRATION.md 已登记每处断言变化（确认）。
- 文档：open-questions.md「eBPF 诊断结论」第 1 条改为四种结论、撤销 inconclusive 回 200 的偏离；CHANGELOG「未发布」同步（确认）。

### 整分支其余部分（d850ee2 / 65019f2，确认读过 diff）
- options API 加 `IPV6_EFFECTIVE` / `IPV6_BY_EBPF`，由 `settings::core_ipv6` 统一（gen.rs 同用），面板覆写页在 eBPF IPv6 强制时锁定开关；`fake6_not_projected_reason` 增加 EBPF_LOCAL_IPV6=0 一项。golden options*.body 更新；release.yml cgi 对比已知漂移 14→16（options / options-after），MIGRATION.md 已登记。

### CI：run 53283863520 @fa667e6（workflow_dispatch，8 作业全 success，确认）
- concordd 作业 `cargo test --release --bins`：168 passed，其中 `ebpfdiag::tests::probe_report_inconclusive`、`ebpfdiag::tests::ebpf_diag_parse_and_format`、`api::tests::ebpf_diag_answers`、`ebpfview::tests::inconclusive_is_not_a_pass_and_never_reads_usable`、`settings::tests::core_ipv6_follows_the_ebpf_paths` 均 ok（日志逐条见到）。
- build 作业：bins 168 passed、tests/api.rs 通过、panel-e2e 209 passed 0 failed（含「覆写 / IPv6 on and locked while eBPF IPv6 forces it」三条）；cgi 对比步 `16 check(s) failed` 正好等于登记的 16 项已知漂移（仅对比、不计）。
- 非阻断（推断）：核心因无内置对象必然 inconclusive 时，若其余必要项均通过，concordd 把「selected … eBPF object」改判「需启动验证」后仍回 200「可用…」——这是 open-questions 第 2 条明示的有意差别，不属本修复回退；待 core-ebpf-tools 接上 AyaTcLoader 后应自然消失。
- 结论：**通过 @fa667e6**，可进 r12 合并。

## §269 审查：r12a 中缺 § 的 4 个分支补审（origin/fix/fake6-core-route @f02c1e9、origin/fix/supervisor-adopt @2812e6b、origin/fix/wifipolicy-egress @101e3d7、origin/wip/panel-upgrade @152b480，均基于 integrate/ebpf 6500aa8）（非作者审，r12 R3b）

审法：逐分支 `git diff 6500aa8 <分支>` 与提交信息、对照 NetProxy dfa0788 源码行号、查被删断言 / `#[ignore]` / 被删测试函数、零 Go（4 分支与 r12a@147f0ce `git ls-files` 均无 .go / go.mod / go.sum，确认）；CI 读各分支最新 dispatch run 与 r12a 的 run 53287785355（8 作业全 success）日志逐条找测试名。未本地编译。

### supervisor-adopt @2812e6b（fix14-2 #7，1 提交，只改 supervisor.rs）
- 决定 + 参考 + 理由齐全（确认）：pidfd_open 失败时 `adopt_by_proc` 仍记 pid，线程每 1 s 看 /proc（消失 / 僵尸 / starttime 字段 22 变 = pid 复用）后发 `Ev::Exited`；`stop_core` 只在 `self.pid != 0` 时删 concord.pid。NetProxy 无接管子进程的监视器，StopService 每次按状态 pid 在 /proc 找并先终止再清运行文件（host/lifecycle.go:293-304、service/control.go:343-370/:376-379、host/lifecycle_process.go:159-172），1 s 间隔标「推断」为自定，合理。
- 正确性（确认，读全文件）：`adopt_by_proc` 与 pidfd 路径一样 `gen += 1`，过期 `Exited` 被 `gen == self.gen` 过滤；`stop_core` 不改 gen、`stopping=true`，其后到达的 Exited 走 `on_exit` 的 stopping 早退；新 Start 先 `spawn_core` 使 gen 自增，旧监视线程的事件作废。`proc_start_time` 取 `)` 之后第 20 个字段 = 字段 22，正确。
- 单测：`adopt_by_proc_keeps_the_pid_and_sees_the_exit`、`stop_without_a_pid_keeps_the_pid_file` 新增；无删断言（确认）。run 53282136460 全绿；r12a run 53287785355 concordd 作业日志见两条 `supervisor::tests::… ok`（确认）。
- 非阻断（推断）：starttime 在接管时读取而非与 pid 文件写入时比对，接管前已复用的 pid 仍靠 `core_alive` 的可执行文件 / boot 戳判断（BUG-3 §267 已有），不属本改动回退。
- 结论：**通过 @2812e6b**（确认）。

### wifipolicy-egress @101e3d7（DP-3、API-4、fix14 #6、bughunt2 #3，3 提交，只改 wifipolicy.rs + 文档）
- 8a4d03c DP-3 / API-4：open-questions「DP-3 / API-4」节决定 + NetProxy worker/network_route_unix.go:36-88、worker/worker.go:25-26/:297-350 + 理由齐全；单测 `uplink_464xlat_wifi_is_wlan0`、`uplink_skips_unusable_links_and_sorts_routes`、`uplink_tables_in_rule_order`、`rtnl_link_and_route_parse`、`retry_backoff_like_netproxy`（确认）。
- 3014b89 fix14 #6：`evaluate` 返回 `Outcome{Settled,LockBusy,SwitchFailed}`，`Pending::switch` 只由 SwitchFailed 置、只由 Settled 清；锁忙只重判不切换。对照 NetProxy host/network.go:35-41（`EvaluateNetwork` 先 `lockManagedConfig`，锁错直接返回，未应用任何东西）与 worker/network.go:176-189，一致（确认，读源码）。
- 101e3d7 bughunt2 #3：`Sub`/`Resub` 常驻订阅，先订阅再判定；失败 / 断开 1 s 翻倍封顶 30 s，存活满 30 s 归 1 s；新订阅成功补一次判定。对照 NetProxy worker/network.go:16（30 s）、:194-219 `runNetworkEventSource`（`time.Since(started) >= 30s` 归 1 s、`retry*2` 封顶）、worker/network_events_unix.go:89-101（订阅后 `notify()`），一致（确认，逐行读）。`drain` 区分 EAGAIN/ENOBUFS/EINTR 与真错误；策略关闭时 `reset` 关 fd（确认）。
- 削弱检查：删掉的断言只有 `assert!(evaluate(..))` / `p.done(bool)` → `assert_eq!(.., Outcome::Settled)` / `p.done(Outcome::…)` 的等价改写，`evaluate_retry_settles_and_clears_the_failure_note` 三处断言保留；无 `#[ignore]`、无删测试（确认）。新增 `lock_busy_retries_the_judgment_not_the_switch`、`lock_busy_pass_is_lock_busy`、`subscription_backoff_like_netproxy`、`subscribe_before_judging_and_retry_a_failed_subscription`。
- CI：run 53281908917 全绿；r12a run 53287785355 concordd 作业见 `wifipolicy::tests::` 18 条全 ok（含上述 4 条新测，确认）。
- 必改（文档，确认；不动代码，单独无需重跑 CI）：
  1. `docs/open-questions.md`（分支行号 513-514；r12a@147f0ce 行号 607-608）API-4 段「重试时即使判定未变也再调一次 `mode::switch`（它只在核心模式与目标不同时动作，幂等）」已被 3014b89 推翻。改为：「状态锁忙（`Outcome::LockBusy`）的重试只重新判定、判定变了才切换；只有 `mode::switch` 失败（`Outcome::SwitchFailed`，`Pending::switch`）才在判定未变时再调一次切换，`Settled` 才清除（fix14 #6，NetProxy host/network.go:35-41、worker/network.go:176-189）」，单测行补 `lock_busy_retries_the_judgment_not_the_switch`、`lock_busy_pass_is_lock_busy`。
  2. 同节末尾补一条「bughunt2 #3（订阅先于判定、失败订阅退避重试）」：决定 / 参考（worker/network.go:16、:103-107、:154、:194-219，network_events_unix.go:100）/ 理由 / 单测，内容照 101e3d7 提交信息即可。
  3. `CHANGELOG.md`（分支第 7 行后；r12a 第 11 行后）「Wi-Fi 策略」补一条：「网络事件订阅失败或中断时按 1 秒起、最长 30 秒退避重新订阅，订阅先于判定，订阅恢复后补判定一次；状态锁忙时只重新判定、不再无谓执行切换」。
- 结论：**有条件通过 @101e3d7**：代码与测试通过（确认）；上面 3 处纯文档必改，可在 R5 合 integrate 时随并集修正，或由作者在分支追加一个 `docs(wifipolicy): …` 提交。

### fake6-core-route @f02c1e9（F1d、DP-2/4/5、问题 4/7/13/14，8 提交）
- 决定 + 参考 + 理由（确认）：F1d（专用表 0xc0c6 + `not fwmark <核心 mark>/<核心 mark>` 规则放在最后一条 unreachable 之前）、F1e（DP-2 自带 NetworkUpdateMonitor、DP-4 `closed`、DP-5 `link_needs_ensure`）、问题 7/13/14 均在 open-questions 有完整节；NetProxy 无 fake6 的事实与替代参照（host/config_validation.go:94-110、google_firewall.go:232-275「unfamiliar rule shapes must remain untouched」、worker/network_events_unix.go:89-101、worker/network.go:144-155）写明。f02c1e9 问题 4（先订阅后建 concord6、建在 state 锁下、失败走 Resource::close）在提交信息里写足。问题 14 延后合理：dp1（`StartState::listener_network()`）不在 6500aa8（git grep 确认），待 dp1 合入后改。
- **settings 哈希改 kv: 不是削弱（确认）**：b62b891 只对 `./settings.ini`、`./settings.ini.new`、`./scripts/settings.def` 三个路径改为去掉 `#` 注释行与空行后再 sha256（`kv:` 前缀），其它文件仍全文哈希；94b610b 重录的 19 行全部是这三个路径的哈希列，模式列与其它行未动（逐行比对 diff）。注释逐字仍有两处覆盖：`native/concordd/tests/settings.rs:24-30`「files/settings.ini is generated from settings.def」（整文件相等）与 `:252-275` 迁移样本 `tests/settings/*.ini` 迁移后逐字节等于 `*.out`（本分支同步改了 6 个 `.out`）。任何键 / 值变化仍改 kv 哈希。残余（推断，低）：entries 安装流程里「值不变、只有注释没刷新」的情况不再被 entries 金样发现，但该流程调用的是同一个 `concordd settings migrate`，已由 settings.rs 逐字节覆盖。
- 削弱检查：被删断言集中在 `fake6_runtime_tests.rs` 旧设计「假路由进各网络表 1020/1030」（`route_add 1020`、`present_tables == [1020]`、`route_del 1020` 等 ~10 处），均由新设计的 F2b / F4 / F5b / F6 / F9 断言替代（路由只进专用表、规则先删等），属行为有意改变；48dd3ca F8 把 `default via 2001:4860::1 table 1020` 改为无网关 `default dev up0 table 1020`，理由（on-link /64 在 main，表内网关不可达即 EHOSTUNREACH）成立，断言「真实 IPv6 对核心 / 非核心都优先」未放松；FakeKernel `rule_del` 改为按整条规则删，更贴近内核（更严）。无 `#[ignore]`、无删测试函数（确认）。
- CI：run 53283342071 全绿；r12a run 53287785355：core-ebpf 作业 `fake6_runtime::tests::` f1–f9 含 `f2b_rule_priority_after_netd`、`f6_p7_*` 两条、`f6b_p13_rule_dump_header_is_a_fib_rule_hdr`、`f9_reconcile_repairs_concord6` 全 ok；core-ebpf-privileged-tc 作业 `f8_system_kernel_in_netns ... ok`（非特权作业里为 ignored，符合特权用例约定）；core-ebpf-ext 作业 `fake6::tests::subscribe_then_build_replans_an_update_during_the_build`、`update_waiting_on_close_does_nothing`、`network_update_after_close_does_nothing` ok；config `inbound::tests::fake6_rules` ok；build 作业 entries 三次均 ok（确认）。
- 必改（确认）：
  1. 提交里不写本机路径：`docs/open-questions.md:500`「调查 /workspace/work/ck33-fake6-eperm.md」与 `:545`「审计 /workspace/work/ck33-audit-dp.md」（分支与 r12a@147f0ce 行号相同）去掉路径，改为「（确认，按代码；ck33 调查）」「（确认，按代码；ck33 数据面审计）」。
  2. `native/concordd/tests/MIGRATION.md` 末尾补「fake6-core-route（2027-01-02）」一节，表格登记：① `tests/entries.sh` tree 对 settings.ini / settings.ini.new / settings.def 改为 `kv:` 哈希（注释由 tests/settings.rs:24-30、:252-275 逐字覆盖），golden 19 行重录；② `fake6_runtime_tests.rs` 旧「各网络表 1020/1030 假路由」断言 → F2b/F4/F6 专用表断言；③ F8 改无网关默认路由及原因；④ FakeKernel `rule_del` 按整条规则删。
- 结论：**有条件通过 @f02c1e9**：代码、测试、CI 通过（确认）；上面 2 处纯文档必改。

### panel-upgrade @152b480（N-1、BUG-8、API-7、问题 2/3/4，5 提交）
- ab6b1e7 问题 2/4、e94cae9 问题 3：决定 + NetProxy 参考 + 理由齐全且行号核对无误（worker/update.go:46-87 applyRuntimeSync 的持久化 pending；customize.sh apply_hot_update :264-279、commit_hot_update :238-256、flock :177-203）（确认）。问题 3 的持锁链：job 进程（setsid 的 `update module-job`）在校验 zip 后 `cli_lock` 取锁、`CONCORD_LOCKED=<pid>` 传给安装器，`web restart` 不结束它，锁在安装器返回后、写结果前释放；进程被杀时 api.lock pid 失活视为陈旧（确认，读 update.rs / web.rs）。
- **42ced45（N-1 / BUG-8 / API-7 主体）提交信息为空且标 `[wip]`**：决定只散在代码注释（update.rs 模块注释引 NetProxy customize.sh schedule_hot_update / apply_hot_update；api.rs、updater.rs、profile.rs 注释写了 BUG-8 但无 NetProxy 行号），open-questions 无节、CHANGELOG 无条目、API-7 只在 api.rs 一处注释出现。接口有外部可见变化：POST `a=update&op=module` 200 → 202 `{"ok":true,"state":"running"}`、新增 GET `op=progress`、结果文案「重启手机后生效」→「并已生效…」。
- 削弱检查（确认）：tests/daemon.rs 两条失败用例由「500 + 文案」改为「202 + progress 的 state=error 且 message 以同一文案开头」，信息量等价；新增 N-1 端到端用例（真实 customize.sh、假 ksud、持锁者 = job 且 ≠ 面板后台、后台被重启、MODPATH/files 删除、锁释放）与 BUG-8「下载期间 apply 立即 200」；e2e.py 一条断言换成新文案；golden `update-module.meta/.body` 随接口改。e94cae9 去掉的「升级期间 apply 立即 200」是 42ced45 本分支内新增又去掉的，不是相对基线删除。无 `#[ignore]`、无删测试函数。
- CI：run 53280716567 全绿；r12a run 53287785355：concordd 作业 `kitecn::tests::reload_marker_compare_and_clear`、`one_download_at_a_time`、`updater::tests::plan_from_files` ok；build 作业 daemon 95/0（含「kite-cn download holds no state lock … (27 ms)」及 module upgrade 10 条 ok，含「installer runs under the state lock held by the job (CONCORD_LOCKED)」）、kitecn 59/0（owed reload 各条 ok）、panel-e2e 209/0（「module upgrade (background job) says it is applied」ok）；cgi 对比仍 16 失败，`update-module` 本就在 MIGRATION.md:652 已知漂移表内，数量不变（确认）。
- 必改（确认，纯文档）：
  1. `docs/open-questions.md` 末尾补「N-1 / BUG-8 / API-7：面板模块升级改后台任务、自动更新下载不持锁」一节：决定（202 + op=progress + run/upgrade.json、setsid 的 module-job、下载 / 校验不持锁、BUG-8 profile `fetch_update`/`commit_update` 拆分且写入时校验 URL 未变）、参考（NetProxy src/packaging/android/customize.sh schedule_hot_update :283 起 / apply_hot_update :264-279；BUG-8 参考 worker/update.go:25-87 UpdateGroup 先下载持久化再 applyRuntimeSync——这一参照为审查者推断，请作者核对后写定）、理由（面板后台持锁时安装器 `service stop` 等锁 120 s 被杀，即 N-1 自锁）、单测（tests/daemon.rs N-1 用例与 BUG-8 用例、golden update-module）。
  2. `native/concordd/tests/MIGRATION.md` 补一节登记断言变化：golden `tests/api/golden/update-module.{meta,body}` 200 → 202；tests/daemon.rs 「module upgrade: the reason with host…」「DNS failure in words」由同步 500 改为后台任务 progress 的 error；tests/panel/e2e.py「重启手机后生效」→「并已生效」。
  3. CHANGELOG 条目按 R3 日志草案由 R6 补（已记录，不在本分支强制）。
- 非阻断（推断）：`job_status` 对 pid 0 给 15 s 启动宽限，若 fork 后 15 s 内子进程未写第一步会被判「意外结束」，实际子进程立即写 `check`，风险低。
- 结论：**有条件通过 @152b480**：代码、测试、CI 通过（确认）；42ced45 的决定/参考/理由缺文档落地，按上面 1、2 补一个文档提交（禁改写历史）。

### 汇总
| 分支 | 结论 | 必改 |
|---|---|---|
| fix/supervisor-adopt @2812e6b | 通过（确认） | 无 |
| fix/wifipolicy-egress @101e3d7 | 有条件通过（确认） | open-questions API-4 过时句 + 补 bughunt2 #3 节；CHANGELOG 补一条 |
| fix/fake6-core-route @f02c1e9 | 有条件通过（确认） | open-questions :500/:545 去本机路径；MIGRATION 登记 |
| wip/panel-upgrade @152b480 | 有条件通过（确认） | open-questions 补 N-1/BUG-8/API-7 节；MIGRATION 登记 |

必改全是文档，不影响 r12a@147f0ce 的代码与 run 53287785355 结论；可在 R5 合 integrate 时以一个 `docs: …` 提交一并落地（三处 open-questions / MIGRATION 都是追加或行内替换，与 R3 的并集解法不冲突），落地后跑一次 jobs 含 build 的 run 作为 r12 候选即可。

## §270 审查：B1 升级安装失败 / 超时后锁内补启动核心 + B4 Wi-Fi 策略事件合并 4 秒上限（origin/wip/panel-upgrade 152b480..a014747 = 79083b6 + e4f85fc + a014747；origin/fix/wifipolicy-egress 101e3d7..f9cc3fe = acfd46b + f9cc3fe）（非作者审，r12 R4a）

审法：`git diff 152b480 a014747`、`git diff 101e3d7 f9cc3fe` 逐行读，并读 update.rs / util.rs（`cli_lock`、`StateLock::take`、`core_alive`、`self_exe`）、service.rs `take_lock`、wifipolicy.rs `start` 全段与 panel/src/api.ts、pages/tools.tsx 的调用方；对照 NetProxy dfa0788 源码核行号；查被删断言 / `#[ignore]` / 零 Go；读 run 53290589094、53290747343 作业日志找新测试名。未本地编译。

### B1 wip/panel-upgrade @a014747（update.rs +121、api.ts、open-questions「B1」节）
- 锁内补启动不死锁（确认）：job 取锁时 `StateLock::take` 写 `run/api.lock/pid` = `<job pid>\n`；`holder` = 本进程 pid（自己持锁）或继承的、已被 `cli_lock` 验证为活持有者的 `CONCORD_LOCKED`（终端持锁）；`start_core` 以 `CONCORD_LOCKED=holder` 运行 `concordd service start`，service.rs `take_lock` 比较 `cat(api.lock/pid)`（`cat` 去尾部 `\n`）== holder 且 `/proc/<holder>` 存在 → `lock_mine=false` 直接进入，不等锁、退出时也不删锁；`drop(held)` 移到 `recover_core` 之后，补启动全程仍在锁内，其他命令插不进来。holder 为空只可能在无持锁时出现（不会发生，`cli_lock` 返回 Ok(None) 必有活持有者），此时 `env_remove` 也不会误借锁。
- 「原来在跑」判定时机正确（确认）：`was_running = fetch::core_running(lay)`（`core_alive`：concord.pid + 可执行文件为 bin/concord 或 gidrun，含「(deleted)」后缀匹配）在取锁之后、`step("install")` 与安装器运行之前读，即 customize.sh `service stop` 之前、且锁内无人能改核心状态；与 customize.sh 自己 `pidof` 的时机（NetProxy stop_proxy_if_running :105-106 PROXY_WAS_RUNNING 在 `netproxyd stop` 前）同义。
- 恢复条件照 NetProxy（确认）：`recover_core` 只在 was_running && 现在不在跑时启动；启动返回 0 仍以再读 `running()` 为准才报「核心已恢复运行」（对应 restore_live_service 等 daemon.pid.ready）；未跑过 → 不拉起。成功路径不变（`drop(held)` 后记日志返回 `applied_message`）。
- 结果文案与面板一致（确认）：job_run 把 Err 原样写入 run/upgrade.json 的 message；面板 `upgradeModule` 在 state=error 时 `throw new ApiError(j.message …)`，tools.tsx:419 `run('正在升级模块', …)` 直接显示该 message，即「安装超时（300 秒）：<末行>；核心已恢复运行 / 核心仍在运行 / 核心升级前未运行，保持停止 / 核心未能恢复（原因），请在面板手动启动核心」。终端 `update module` 同一 Err。
- 进度 `restore` 状态（确认）：面板调用 `upgradeModule()` 未传 `onStep`，step 只用于后台记录，不按 step 名分支，新增的 `restore` 对面板无影响；`job_status` 对 running 记录只看 pid 存活，补启动期间 job 进程仍在（`job_alive` 认 `module-job` cmdline），不会被误判「意外结束」。`UPGRADE_WAIT_MS` = (180+120+300+120+60) s = 780 s ≥ 后台最坏 720 s（下载 180 + 等锁 120 + 安装 300 + 启动 `Limit::Start` 120）+ 余量，tools.tsx 再加 30 s（确认，按代码算）。
- NetProxy 参考行号（确认，逐行核 dfa0788 src/packaging/android/customize.sh）：stop_proxy_if_running :99-111（`PROXY_WAS_RUNNING=true` 在 :106，`if pidof` 在 :105）、restore_live_service :115-128（:116 未停服即返回、:118 resume 条件、:121-127 最多等 30 s daemon.pid.ready）、:278 成功后恢复失败记 service.restore_failed、:321 失败路径恢复；open-questions 写的「:320-321」覆盖 `write_log` + restore 两行，亦准确。
- 削弱检查（确认）：两分支 diff 无被删的 assert / `#[test]` / 测试函数，无 `#[ignore]`；`git ls-tree` 零 Go。
- CI（确认）：run 53290589094 head a0147479730c193e957fd3387646d62a3c0d7b10，8 作业全 success；concordd 作业日志 `failed_install_restores_a_core_that_ran_before ... ok`（concordd 单测 159 passed）；build 作业 module upgrade 集成用例 13 条均在（202、409、customize.sh、CONCORD_LOCKED 持锁、backend 重启、MODPATH 清除、面板 e2e「says it is applied」）。
- 非阻断（推断）：
  1. 超时 / 失败恢复路径只有注入式单测覆盖 `recover_core`，`start_core` 的真实链路（`CONCORDD_SERVICE_CMD` 替身 + `CONCORD_LOCKED` 借锁）没有 daemon 集成用例；建议 r13 在 tests/daemon.rs 加一条「假 ksud 睡过 `CONCORDD_LIMIT_INSTALL=2` → progress error 含『核心已恢复运行』且替身收到 start、api.lock 未被替身删除」。
  2. 安装器在 `concordd install` 复制 bin 中途被 kill 时，`start_core` 用的 `self_exe`（bin/concordd）/ bin/concord 可能是新旧混合；若复制是原子替换则无碍，否则启动失败会如实报「核心未能恢复」，不会误报成功。
  3. customize.sh 自身失败路径若已自行 `restore` 把核心拉起，文案写「核心仍在运行」，字面略不准（实为已恢复），不影响判断。
- 结论：**通过 @a014747**（确认）。

### B4 fix/wifipolicy-egress @f9cc3fe（wifipolicy.rs +107、open-questions「B4」节）
- 合并窗口边界（确认，读代码 + 手算）：`settle_wait_ms(first, now)` = min(SETTLE_MS 800, SETTLE_MAX 4 s − 已过)，剩余为 0 即 None；`ms_until` 向上取整到毫秒，不会出现 0 ms 空转；`settle` 每轮先 drain 再等，None 轮只 drain 不等随即结束，所以到 4 s 时已到事件被读完再判定，不会多等一个 800 ms；安静 800 ms 仍提前结束。原「所有 fd < 0 即结束」语义由 `Some(ms) if any(fd >= 0)` 否则 false 保持。事件风暴下外层循环每约 4 s（+ 判定耗时）`pass` 一次，retry_at / `ensure` 检查也随之每轮执行，B4 的「重试被无限推迟」消除。
- 注入时钟单测有效（确认，逐条手算）：`settle_on` 用 Cell 时钟，round 内推进到下一事件或等满 wait；250 ms 一条持续 1 小时 → 结束于 4000 ms、17 轮（0…3750 共 16 轮 + 4000 的 None 轮）；300 ms → 3900 时等待被截为 100 ms、14 轮、结束 4000 ms；1 ms → 4000 ms；三条事件后安静 → 200+800 ms、3 轮、最长等待 800。若去掉上限（None 分支），这些用例会跑满一小时的虚拟时钟、结束时间 ≠ SETTLE_MAX，断言能发现上限失效。`settle_waits_for_quiet_but_never_past_its_limit` 覆盖 3500→500、3999→1、=4 s 与超出→None 的边界。
- NetProxy 参考行号（dfa0788 src/netproxyd/internal/worker/network.go，确认）：:15 `networkDebounceInterval = time.Second` 准确；`scheduleEvaluation` 实际是 :137-142（:136 为空行），文档写「:136-142」差 1 行，内容无误；:161-162 `case <-events: scheduleEvaluation(debounceInterval)`、:163-166 `case <-debounce` → `startEvaluation()` 准确。NetProxy 确无总时长上限，4 s 上限为有意不同，文档已写明「用户定案」与理由。
- 削弱检查（确认）：无被删断言 / 测试，无 `#[ignore]`，零 Go。
- CI（确认）：run 53290747343 head f9cc3feaa427a2a4959a28c7a6336ff2cb4daea1，8 作业全 success；concordd 作业日志 `settle_waits_for_quiet_but_never_past_its_limit`、`settle_ends_a_burst_that_goes_quiet`、`settle_judges_at_its_limit_while_events_never_stop` 均 `... ok`（concordd 单测 169 passed）。
- 非阻断（推断）：settle 期间不看唤醒 fd（efd：设置变更 / 关闭策略），最多延后 4 s 才响应；改前是无上限，属改进，不需修。
- 可选文档微调（非必改）：open-questions「B4」节「:136-142」改「:137-142」。
- 结论：**通过 @f9cc3fe**（确认）。

### 汇总
| 分支 | 范围 | 结论 | 必改 |
|---|---|---|---|
| wip/panel-upgrade @a014747 | B1 79083b6/e4f85fc/a014747 | 通过（确认） | 无（§269 的 panel-upgrade 文档必改仍待 R5 落地） |
| fix/wifipolicy-egress @f9cc3fe | B4 acfd46b/f9cc3fe | 通过（确认） | 无（§269 的 wifipolicy 文档必改仍待 R5；可顺带改 :136→:137） |

R5 合 integrate 时用这两个新头替换 r12a 里的 152b480 / 101e3d7；open-questions 末尾「B1」「B4」两节与其他分支的追加节按 R3 并集法处理。

## §271 审查：R1 应用事务中强制终止后不再拉起 + R1-3 恢复预算 90 s + N-5 + B2 + A1–A3（origin/wip/apply-transaction 16f3860..74754f9 = e0745ff + d376ddd + c812056 + f75e8d3 + 74754f9；本审文档修 a08f2a9）（非作者审，r12 R4b）

依据：`git diff 16f3860 74754f9` 逐行、NetProxy dfa0788 `src/netproxyd/internal/host/` 逐行、run 53292419251 的 concordd / build 作业日志；未本地编译。

### 1. 语义：同一次开机手动启动也被拒绝，需重启设备（按 NetProxy，确认）
- NetProxy 确实如此（确认）：`config_transaction.go`:332-335 `markCleanupFailed`（BootID + phase cleanup_failed）；:339 回滚预算；:341-351 `ErrForcedTermination` 只恢复磁盘、「内核被强制终止，自动恢复运行已暂停，请重启设备后重试」；:363-368 `restoreConfigApply` 见 cleanup_failed 且 boot 相同或任一 boot id 为空 → `ErrForcedTermination`；`lifecycle.go`:114-120 `startService` 先 `recoverConfigApply`（:118），所以 `start` 也失败；:100-103 restart 停止失败不启动。concordd `service.rs` `start`（:633-644）在核心未运行时 `util::start_blocked` → 返回 1、last_error = `CLEANUP_PAUSED`，与之等价。
- 事务外手动 stop 被强杀不受影响（确认）：`service.rs` `stop`（:664-671）只 `stop_core`，不写标记。NetProxy `lifecycle.go`:87-92 只有存在未提交 journal 时 stop 的强杀才 `markCleanupFailed`；concordd 的事务在状态锁内同步执行（API `lock!`、CLI `take_lock`），手动 stop 不可能与事务并发，故等价（推断）。concordd 没有跨进程持久 journal（concordd 在事务中被杀后不做 `recoverConfigApply`），是既有差异，非本分支引入（推断）。
- boot_id 读不到（bughunt C3，确认）：`util::cleanup_blocks` 对空标记或空当前 boot 都返回 true，`clean_stale_run`（util.rs:237-242）因此不删，重启后仍拒绝启动——与 NetProxy :365 相同。按定案保持；本审在 open-questions「R1（r12）」第 2 条补了手动 `rm /data/adb/concord/run/cleanup_failed` 的说明（a08f2a9）。
- 面板显示「请重启设备后重试」（确认，读代码）：启动被拒时 last_error = `CLEANUP_PAUSED`，`dashboard.tsx` `errorTitle` → 「核心已强制终止」、`stoppedBadge` → 「已停止」，错误卡正文是 last_error 全文（含「请重启设备后重试」）；`stop_if_still_faulty` 路径 last_error 以「应用/回滚/重载失败，核心已停止：」开头，标题按原因命名，正文带 `forced_message`（同样含该句）；事务应答 `runtime:"failed"`、`runtime_error` = `CLEANUP_PAUSED`，toast 经 `undoSummary` 显示「核心运行：恢复失败：…请重启设备后重试」。e2e 只覆盖 stopCause 前缀与 undo toast，`forcedKill` 标题无 e2e（非阻断，推断足够：正则单一）。

### 2. Txn::finish / RuntimeFix::Forced 的误判与漏判
- 标记点（确认）：apply 的 restart 分支（service.rs:808-818，`me service restart` 非 0 且 last_error 为强杀文本）与 `stop_if_still_faulty`（:998-1005，覆盖 apply / rollback / reload 三处回退后停核心）。`runtime_fix` 见 phase cleanup_failed 一律 `Forced`，优先于 was_running / running_now（api.rs:256-258，单测 `forced_kill_is_never_started_again` 三组合）。
- 不会误判（确认）：`is_forced` 只认 `FORCED_TEXT`「核心已强制终止」（`forced_message` 前缀）；restart 内 `start` 先删 last_error（:634），stop 失败时 last_error 是本次 `stop_core` 写的，读不到陈旧文本；`CLEANUP_PAUSED` 不含 `FORCED_TEXT`，拒绝启动不会再次写标记（无害）。
- **漏判（必改 M1，确认）**：`api.rs`:404-416 `RuntimeFix::Start` 的恢复 `service start` 若在 `start_core` 失败后 `stop_core`（service.rs:648-650）不得不强杀核心，last_error 为强杀文本、应答 `runtime_error` 也带「请重启设备后重试」，但**不写 `run/cleanup_failed`、phase 也不是 cleanup_failed**，同一次开机的下一次手动启动会被放行。NetProxy `config_transaction.go`:390-394：`restoreRuntime` 返回 `ErrForcedTermination` → `markCleanupFailed`。
  - 修法：把 `Svc::mark_cleanup_failed` 的两次写入（`run/apply.phase` = cleanup_failed、`run/cleanup_failed` = `boot_id()`）抽成 `util::mark_cleanup_failed(p: &Paths)`，service.rs 两处改调它；api.rs `RuntimeFix::Start` 分支在 `o.code != 0 && crate::supervisor::is_forced(&e)` 时调用，并把 `runtime_error` 设为 `CLEANUP_PAUSED`（与 Forced 同一文案）。普通手动 `service start` 失败时的强杀**不要**标记（NetProxy `failServiceStart` 不标记），所以只能放在 API 恢复路径。单测：把判定抽成纯函数（如 `start_recovery_forced(code, last_error) -> bool`）加两组断言，或 tests/api.rs 用 stub 让恢复启动失败且 last_error 为强杀文本、断言 `run/cleanup_failed` 存在。改动约 20 行，需 CI。
  - `Reapply`（api.rs:417-427）无此问题：重新应用的 `service apply` 自己走上面两个标记点，`r.phase == "cleanup_failed"` → `CLEANUP_PAUSED`（确认）。
- 锁与超时（确认 / 推断）：`finish` 在 `post_then_apply` / settings 的 `lock!` 内执行，恢复脚本经 `run_service(…, true, …)` 借锁（`CONCORD_LOCKED`），不会自锁。`Limit::Recover` 超时时 `run_limited` 杀的是脚本进程组；核心由 web 监管进程经 `ctl core-start` 拉起（service.rs `start_core`），不在该进程组，所以恢复启动超时后核心可能仍在启动 / 已运行，「已终止，未再次启动核心」字面可能不准（推断，非阻断；原 START 120 s 同样如此，且脚本内就绪等待 30 s 远小于 90 s，实际很难触发）。
- 90 s 来源（确认）：`config_transaction.go`:339 `2*serviceReadyTimeout+2*serviceStopTimeout+10*time.Second`，`lifecycle.go`:23-24 = 30 s / 10 s → 90 s；`APPLY_RECOVER_SECS = 2*APPLY_READY_SECS + 2*(APPLY_STOP_SECS-1) + 10`，单测断言 `APPLY_STOP_SECS-1 == supervisor::STOP_TIMEOUT`。

### 3. 面板（确认）
- N-5：`STOP_CAUSE` 以 `^` 锚定 `stopped_error` 的前缀；优先级 stopCause > forcedKill > listenerFault；`undoSummary` 先文件后运行，unchanged / restored 不附错误。e2e「N-5」5 项在 run 53292419251 ok，panel-e2e 212/0。
- `BACKEND_WORST_SECS`：`panel_waits_at_least_the_daemons_worst_case` 先断言面板 8 个常量 = Rust `LOCK_WAIT` / `Limit::{Apply,Recover,Download,UpdateAll,Start,Stop,Quick}`，再按面板表达式求值 + margin ≥ 守护进程「锁 + 各步 Limit」，并断言 `timeoutFor` 用到每一项。`script_url`（20+180+150+90=440）与 `core_stop`（20+45+15=80）都在表里；`script` 分支 `post && q.url` 与 profiles.tsx `post('script', {id, url}, code)` 一致。mode 只会 apply 或 PATCH 其一（mode.rs:213-235），LOCK+Apply 正确；kitecn_update 按 `Limit::Apply` reload（kitecn.rs:120）正确。

### 4. A2、测试、MIGRATION
- A2（确认）：`options_bool` 对三个开关逐一要求空 / 0 / 1（api.rs:468-470、:890-892）；金样 `options-bad-v6-multi` / `options-bad-sniffer` = 400 `{"ok":false,"error":"bad value"}`，与 `options-bad-subdns` 同形；tests/api.rs 另断言 options 文件未变。daemon api 160/0；cgi 对比 68/14，失败集合与 §登记的 14 项相同。
- 测试没削弱（确认）：16f3860..74754f9 无被删 assert / check / `#[test]`，无 `#[ignore]`；零 Go。
- MIGRATION：分支原未登记（确认）。本审提交 **a08f2a9**（docs only，wip/apply-transaction 与 wip/ci/r12-apply，普通 push）新增一节：两个新 400 金样、`run/apply.phase` = cleanup_failed 与 `run/cleanup_failed`、`runtime:"failed"` 的 Forced / 恢复超时应答、`Limit::Recover`（`CONCORDD_LIMIT_RECOVER`）、面板等待与 N-5 标题；dispatch run 53295063872。

### 结论
| 范围 | 结论 | 必改 |
|---|---|---|
| e0745ff R1-1 | 有条件通过（确认） | **M1**（代码）：api.rs:404-416 恢复启动被强杀时补写 cleanup_failed 标记（NetProxy config_transaction.go:390-394） |
| d376ddd R1-3 | 通过（确认） | 无 |
| c812056 N-5 | 通过（确认） | 无 |
| f75e8d3 B2 / 74754f9 A1–A3 | 通过（确认） | 无；MIGRATION 已由 a08f2a9 补 |

R5 合 integrate 前须有 M1 的修复提交及其绿 run；wip/apply-transaction 现头 a08f2a9。

## §272 审查：应用图标恢复、HTTP 方法与静态页 HEAD、面板图标加载、B3、A4（origin/fix/http-api-icons 6500aa8..2e1dadc = 1a9d8d0 + 31a1a61 + 4cdca95 + 70c5f75 + 3a77a1a + 71fc5dc + 7f1dfb7 + d826300 + f1d9466 + e252486 + 684e3b7 + 2e1dadc；本审修 baaf7e4 + 9030e18）（非作者审，r12 R4c）

依据：`git diff 6500aa8 2e1dadc` 逐行，NetProxy dfa0788 `src/netproxyd/internal/httpapi/` 逐行，run 53294238990 build 作业日志（第 1179、1299 行），run 53297839649（2e1dadc）与 53298130721（9030e18）各作业日志；未本地编译。

### 1. HTTP 顺序：HEAD / 405 / 413 / 401（与 NetProxy 一致，确认）
- NetProxy `server.go` ServeHTTP：Host（:285-301）→ Origin（allowBrowser）→ 查询串 400（:305-315）→ **GET/HEAD 且非 /api/ 走面板、免 secret**（:316-318）→ secret 错 **401**（:320-324）→ **HEAD → unmatched 405 + 路由 Allow**（:326-329，unmatched :119-135）→ stopping 503 → mux（方法不匹配同样落到 unmatched 405）→ handler 读正文，超限 **413**（request.go:21-40）。面板静态文件经 `http.ServeContent`（panel.go:56），HEAD 得 GET 的状态与全部头、无正文。
- concordd：
  - 静态路径 `api.rs` `static_gate`（:239-251）：GET/HEAD 放行，其他方法 405 + `Allow: GET, HEAD`；带正文 413、chunked 411、坏长度 400，均在 `http.rs` `read_request`（:282-298）的 gate 阶段、读正文前。HEAD 由 `write_response`（:303-330）按 `head || r.head_only` 只写头，Content-Length 与 GET 相同（单测 `head_on_static_files_is_get_without_the_body` 比对 HEAD 与 GET 头逐字相同、正文为空）。
  - API `access`（:253-298）：Host 403 → Origin 403 → held_full 503（bughunt2 #8，既有登记）→ token 错 401（延迟 1 s，`answer_held` 写出时 `head_only` 经 `mark` 保留，HEAD 的 401 也无正文）→ **GET/POST 以外任何方法 405 + `Allow: GET, POST`**（e252486，A4）。正文只在 gate 通过后读，超 MAX_BODY 413——所以 401 → 405 → 413 的先后与 NetProxy 相同（401 先于 405：无 token 的 PUT 回 401，单测 `head_on_the_api_refused_before_any_action` 断言）。
- 与 NetProxy 的剩余差别（均非本轮引入或已登记，非阻断，推断可接受）：静态路径的 POST 等方法 concordd 直接 405（NetProxy 会先 401 再 404）；静态 GET 带正文 concordd 413（NetProxy 忽略正文 200），已登记 MIGRATION「fix/http-api-icons（r12 审查）」节；MAX_CONN 满时 `refuse_busy` 不读请求行，对 HEAD 也写正文（既有，影响极小）。

### 2. iconload 协议与并发（与 concordd 一致，确认）
- concordd `appicon`（api.rs:1016-1051）/ `groupicon`（:1174-）/ `icon_busy`（:954-958）：200 image/*（`Cache-Control: private, max-age=86400`）；槽满或同键在办 → 404 + `Retry-After: 2`、不写缓存；无图标 404 无 Retry-After（`.none` 缓存）；坏包名 / 地址 400；两处都不产生 5xx。`iconload.ts` 逐条对应：`retryAfter>0` 的 404 重试（≤4 次、单次 ≤10 s、不记住）；404 / 400 / 非图片 2xx 会话内记住 ''；0（无应答、超时）/ 401 / 5xx 返回 null 不记住。
- 并发：`MAX = { appicon: 2, groupicon: 4 }` = `APP_ICONS = Slots::new(2)`、`GROUP_ICONS = Slots::new(4)`；同键 `inflight` 去重对应 Slots 的同键拒绝。槽在每次请求前取、请求后还，等待 Retry-After 时不占槽（确认）。
- 非阻断（推断）：A6 未改——面板对 appicon 仍用默认 GET 20 s，首次查包最坏 2×15 s `pm` + 解析；超时只降级为占位、下次再问，不崩溃，留 r13。groupicon 的 `knownIcon` 判断对 data: 图标多绕一次，无害。

### 3. B3（上限正确、无越界，确认）
- `Zip::read`（apk.rs:276-300）：stored 要求 `csize == usize_ && usize_ <= max`，deflate 要求 `csize <= max && usize_ <= max`，其余方法拒绝；判断在分配 `vec![0; csize]` 之前，分配上限即 max；`read_exact_at` 越过文件尾返回 Err → None，不越界；`inflate(&c, max)` 输出同样 ≤ max。`ARSC_MAX = 16 MiB`，两个槽峰值约 2×(16+16) MiB + 表解析。单测 `entry_sizes_bounded_before_reading` 覆盖 stored 超限 / 两种大小 / 声明超大 / deflate 压缩数据超限 / 未知方法。
- 非阻断：`oversized_resource_table_means_no_icon` 的样本 csize=4 ≠ usize=ARSC_MAX+1，实际是被「两种大小」规则拒绝，未单独证明 ARSC_MAX 这条界（建议 r13 改成 csize == usize == ARSC_MAX+1 的声明）。api.rs:949 注释仍写 64 MiB——已由 9030e18 改为 16 MiB。

### 4. e2e 25→60 s 不是合理修复；真正根因是测试自身（确认）
- run 53294238990 build 日志：第 1179 / 1299 行该项 FAIL，但诊断里 answers 已含 `('com.android.settings', 404)`、asked 三项、failed 为空、img 已是 `data:image/svg` 占位。设置行是客户端过滤（`显示系统应用` 只 `setShowSys`，不重拉列表），请求一出即由面板 20 s 中止计时约束，failed 为空说明 404 在 20 s 内到达；25 s 等待仍失败，与「pm 慢」不符。
- 根因：检查写成 `wait_for(lambda: (pkg, 404) in appicon_answers and page.evaluate(...))`，左边为假即短路，循环里没有任何 Playwright 调用；`wait_for`（e2e.py:39-48）用 `time.sleep`，而 Playwright sync API 只在调用进行中派发 `response` 事件，所以 404 一直没进 `appicon_answers`，直到等待结束后的 `settings_img = page.evaluate(...)` 才入列——与日志完全吻合。71fc5dc、7f1dfb7、684e3b7 三个版本同一写法，三轮同因（53287975657 / 53292302460 / 53294238990）；改 IntersectionObserver（7f1dfb7）与 60 s（2e1dadc）都没碰到它。**功能本身正确**：请求已发、回 404、显示占位、每应用一次。
- 修复 **baaf7e4**（仅测试）：lambda 先 `page.evaluate` 再看 `appicon_answers`，等待回 25 s（面板 appicon 20 s 中止 + 余量），注释写明原因与三个 run。未放宽任何断言。
- 2e1dadc 的 run 53297839649（wip/ci/r12-icons-2）：7 作业 success，**build failure**——panel_e2e 207/1，同一项同一诊断（404 已到、已是占位），用时 220.8 s 比上轮 184.6 s 多约 36 s，正是多等满的 35 s：证实 60 s 无效，也证实上面的根因（确认）。
- 修复后 run **53298130721**（wip/ci/r12-icons-3 @9030e18）：**全 8 作业 success**（panel、concordd、core、core-ebpf、core-ebpf-ext、core-ebpf-privileged-tc、musl-smoke、build）。build：panel-e2e 208/0，三项 appicon 检查 ok（answers chat 200 / video 200 / settings 404，每应用一次）；daemon 96/0（5 项 appicon）；api(daemon) 149/0（5 个 appicon 金样 ok）；cgi 冻结对比 73/14（14 项 = 登记漂移，只对比不计；比 68/14 多的 5 项是恢复的 appicon 金样，冻结 CGI 本有 appicon）；concordd 作业单测含 B3 / HEAD / A4 全过（确认）。

### 5. 测试未削弱、MIGRATION、文档
- 6500aa8..HEAD：无 `#[ignore]`，无被删 `#[test]`；唯一删除的断言是 daemon.rs 反向「appicon: gone」和 e2e 反向「no icons from the APKs」，均因恢复功能改为正向并登记（MIGRATION 两节，含 5 个 appicon 金样恢复、静态 HEAD/405/413、API 405 Allow: GET, POST、e2e 三项正向）。http.rs / api.rs 的改动是签名变化与断言随有意行为改写（HEAD 405→放行），已登记。零 Go（确认）。
- 文档缺口已补 **9030e18**：CHANGELOG 补 A4（API 其他方法 405）与 B3（resources.arsc >16 MiB 显示占位）；open-questions 补 B3 决定 + NetProxy apps.go:93-137 / :109 + 理由；api.rs APP_ICONS 注释。

### 结论
| 范围 | 结论 | 必改 |
|---|---|---|
| 1a9d8d0 / 31a1a61 / 4cdca95 / 70c5f75（原有） | 通过（确认） | 无 |
| 3a77a1a 静态 HEAD、e252486 A4 | 通过（确认）：顺序 = NetProxy server.go:316-329 / :119-135、panel.go:56 | 无 |
| 71fc5dc / 7f1dfb7 面板图标、iconload.ts | 通过（确认）：协议与槽数 = concordd | 无（A6 留 r13） |
| d826300 / f1d9466 B3 | 通过（确认） | 无（文档已补 9030e18） |
| 684e3b7 / 2e1dadc e2e | **2e1dadc 不通过**：60 s 未触及根因（run 53297839649 build 失败） | 已修 baaf7e4，run 53298130721 全绿 |

**总结论：fix/http-api-icons @9030e18 通过（确认）**，可由 R5 并入；现头 9030e182decd61e32b4d27a115861d1cbbd7f3bb，绿 run 53298130721。非阻断留 r13：A6 appicon 面板等待、ARSC_MAX 单测样本、静态路径非 GET/HEAD 先 405（NetProxy 先 401）。
