# 独立审查（二）：udp-nat 的 TC 绑定、reply_socket_pool、batch_scratch、deadline_pool

接续 `docs/port-review-udp-nat.md`（U1–U11，会话缓存部分）。本篇覆盖那篇「未覆盖」里的四块：

| Rust | Go 参照（只读，仓库外检出） |
|---|---|
| `udp-nat/src/client_state.rs` 的 TC 路径 | reF1nd/sing-box @ 8fcc40340e75 `protocol/ebpf/udp_client_state.go`（含 `inline_map.go`、`udp_session_registry.go`），x/net v0.63.0（go.mod 固定） |
| `udp-nat/src/reply_socket_pool.rs` | 同上 `protocol/ebpf/udp_reply_socket_pool.go` |
| `udp-nat/src/batch_scratch.rs` | 同上 `protocol/ebpf/udp_batch_scratch.go`（调用方 `listener.go:365-402`、`tc_connection.go:286-300`） |
| `udp-nat/src/deadline_pool.rs` | reF1nd/sing-ebpf @ c897f17c110c `runtime/deadline_pool.go` |

基线：test/port-verify@2cadd53。结论标注：「确认」＝有单测或 Go 驱动差分实跑证实；「推断」＝读码得出、未用测试证实。
严重度沿用上篇：高＝会话错关/泄漏/数据面错误；中＝可观察的生命周期或计数差异；低＝诊断、精度、不可观察的顺序。

## 差异表

| # | Go 位置 | Rust 位置 | 差异 | 严重度 | 结论 | 处理 |
|---|---|---|---|---|---|---|
| C9 | udp_client_state.go:515-520；x/net ipv6/control.go:89 | client_state.rs `source_packet_info` | IPv4 映射的 IPv6 重定向地址（`::ffff:a.b.c.d`）：Go 交给 `ipv6.ControlMessage`，其 `Marshal` 只在 `Src.To4()==nil` 时写 `IPV6_PKTINFO`，否则返回 nil（不带控制消息）；Rust 写了含映射地址的 `IPV6_PKTINFO` | 低（重定向地址来自配置分配，是否会出现映射形式未核；推断不可达） | 确认（Go 驱动实跑 `pkt_info=""`；差分测试修复前失败、修复后 512 例一致） | 已修（38ac43d），按 Go 返回空 |
| C10 | udp_client_state.go:494（遍历 `bindings.all()`，首键之后是 Go map 顺序） | `retain_tc_reply_return`（按插入顺序取第一个） | 有多个同族原始绑定时借用哪一条返回路由：Go 首个插入的键优先，其余随机；Rust 取最早插入的 | 低（每个候选都持有已固定的路由，借哪条都能成功） | 推断（Go 本身不确定；Rust 的选择属于 Go 可能结果之一） | 不改；单测 c10 固定 Rust 行为，差分测试不记录借用来源 |
| C-E | udp_client_state.go:481-486（`E.New("TC UDP session is closed")`，不是哨兵 `errTCUDPSessionClosed`） | `retain_tc_reply_return` 返回 `ClientStateError::SessionClosed` | 错误身份：Go 对该错误 `errors.Is(err, errTCUDPSessionClosed)` 为假；Rust 与 bind 路径同一个变体。文本相同 | 低 | 确认（读码；唯一调用方 tc_connection.go:274 只透传错误，不判身份） | 不改；差分测试比的是错误文本 |
| C13 | udp_client_state.go:162-169、400-405 | `set_cgroup_reply_binding` | 两边一致的 Go 行为：cgroup 回复别名覆盖一条持有 TC 返回路由的绑定时，旧句柄不 Release，随旧结构丢弃（引用计数不再下降，要等内核侧清扫） | 中（Go 自身的引用泄漏） | 确认（差分测试的 refs 两边同样留着该 pin；单测 c13） | 照搬，不改（改即偏离 Go）；列入待确认 |
| C15 | udp_client_state.go:393-395（`replyAliasCount--`，uint16） | `saturating_sub(1)` | Go 计数为 0 时下溢到 65535；Rust 饱和为 0 | 低 | 推断不可达：每条别名绑定都至少给计数贡献过 1（`setCgroupReplyBinding` 覆盖同一目的地时还会重复 +1），claim/retire 同步搬运或清零计数，所以减到 0 以下的路径不存在；差分测试含 70 连发别名（burst）未出现分歧 | 不改 |
| DP-T | deadline_pool.go:245-257（按分片顺序、分片内堆数组顺序，严格 `<`） | deadline_pool.rs `evict_oldest_idle`（遍历 HashMap） | `lastUsed` 完全相同时淘汰哪一个：Go 由堆布局决定，Rust 由哈希顺序决定 | 低（纳秒时钟下几乎不会相同） | 推断 | 不改；差分测试每次 acquire 前两边各推进 1ns 以避开并列 |
| DP-C | deadline_pool.go:183、209（`time.Now().UnixNano()`，墙钟）；:369（`time.Unix(0, …)` 丢弃单调读数） | `Instant` 单调时钟 | Go 的空闲判断受墙钟跳变影响；Rust 不受 | 低 | 推断 | 不改 |
| DP-E | deadline_pool.go:404-446（`Reset`/`Close` 返回 `errors.Join` 的关闭错误） | `reset()`/`close()` 无返回值；`close` 回调不返回错误 | 关闭错误不再上报。Go 侧 `udpReplySocketPool.reset/close` 把它交给调用方 | 低（诊断） | 确认（读码） | 不改；Rust 里 socket 关闭即 drop，无错误可报 |
| DP-L | deadline_pool.go:113-118（只有显式 `Release`） | `Lease` 的 `Drop` 也会 release | 忘记 Release 时 Go 的条目永远 in-use，Rust 在 lease 释放时归还 | 低 | 推断（Go 调用方都会 Release，可观察行为一致） | 不改 |
| RS-E | udp_reply_socket_pool.go:27、88-93（容量错误可 `errors.Is(err, errUDPReplySocketCapacity)`） | reply_socket_pool.rs `get`（`io::Error::other("deadline pool is at capacity")`） | 容量错误只剩文本，调用方无法按类型区分 | 低 | 确认（读码；ext 尚无调用方） | 不改，接线（B1c/B1d）时如需区分再加 |
| RS-W | udp_reply_socket_pool.go:78-87、108-116（池条目里带 OOB 批量写入器） | 不在本 crate | 写入器依赖内核心的 UDP I/O，放在 ext | — | 确认（设计如此） | 上游 GSO 测试 udp_reply_socket_pool_test.go:82-159 不在此移植 |
| BS7 | Go `append` 扩容（<256 翻倍，之后约 1.25 倍）并按 size class 取整；`make([]T, n)` 取整 | `Vec` 翻倍 / `resize` 的 `max(2*cap, n)` | 保留上限按容量判断（>256 丢弃），两边容量序列不同，所以某些规模（例如 137–256 个 80 字节的分组）是否被保留会不同 | 低（只影响内存保留，不影响内容） | 推断（size class 推算；差分测试不比容量） | 不改 |
| BS8 | `sync.Pool`（无上限，GC 时清空） | `ScratchPool` 最多留 64 个 | 空闲 scratch 数量上限 | 低 | 确认（读码） | 不改 |

## 行为清单与单测（每条一个测试，测试注释里写明 Go 文件:行号）

deadline_pool（`udp-nat/src/deadline_pool_parity_tests.rs`，sing-ebpf runtime/deadline_pool.go）：
DP1 容量/空闲超时非正则 panic（121-129）；DP2 分片数≤0 视为 1（124-126）；DP3 InUseRetry 默认 min(idle,1s)、配置值封顶 idle（130-134）；
DP4 已关闭的池在 create 前拒绝（151-153、165-167）；DP5 已有键直接租用、刷新 lastUsed、in-use+1、不动调度（156-160、208-212）；
DP6 满容量淘汰最久未用的空闲值，evicted+1、count 不变（175、240-276）；DP7 全部被租用时拒绝且计数（175-178）；
DP8 create 失败原样返回，先前为腾位置做的淘汰保留（179-182）；DP9 peak 为历史最大值（230-238）；DP10 Release 只生效一次（113-118）；
DP11 未到期返回最早 deadline，恰好等于 deadline 时视为到期（369-374、393-398）；DP12 调度后被用过则改排到 lastUsed（376-381）；
DP13 到期但被租用则 InUseRetry 后再查（382-386）；DP14 到期空闲则关闭、count-1、evicted+1（387-391）；DP15 已关闭的池不清扫（360-362）；
DP16 跨分片取最早 deadline、空池返回无（363-401）；DP17 Reset 关闭全部（含被租用）、不计 evicted、清空调度、池仍可用、已关闭时无操作（404-409、418-439）；
DP18 Close 只执行一次（411-416）；DP19 create 期间池被关闭则关闭新值并返回 Closed（192-195）；DP20 Start 幂等、Stop 等待线程、未启动时 Stop 无操作（278-320）；
DP21 分片下标取模（219-226）；DP22 无空闲候选时淘汰失败（248-260；262-266 的并发复查只读码）。
上游测试逐条移植：TestDeadlinePoolBoundsAndEvicts、TestDeadlinePoolLeasePreventsIdleEviction、TestDeadlinePoolSweeperAndReset；BenchmarkDeadlinePoolAcquireHit 是基准，不移植。

client_state 的 TC 路径（`udp-nat/src/client_state_parity_tests.rs`，udp_client_state.go）：
C1 当前发布（只差 LastSeenNS）命中、不调后端；接口下标不同不算同一发布（288-295、306-316）；C2 shared 路径且 MAC 有效时还要求 MAC 相同，写锁复查命中后只回写 MAC（309-311、369-374）；
C3 已关闭状态在调后端前返回 SessionClosed（363-367）；C4 以 map 为准的过期检查：忽略 LastSeenNS、其余不同即 Stale、lookup 错误原样返回、都不固定也不释放（377-386）；
C5 先固定新路由再释放旧的，固定失败不改任何东西，替换别名归还别名额度（387-395）；C6 整条绑定替换、cookie 取自 assignment、MAC 只在 shared 路径更新（396-405）；
C7 表级绑定在状态被关闭时重试一次后返回 SessionClosed，且不触发 deleteIfUnownedEmpty（326-338）；C8 其他错误只删除「仍为当前代、非 NAT 所有、未关闭、无绑定无 cgroup 原始目的地」的状态（335、341-355）；
C9 retainTCReplyReturn：已关闭/缺绑定/已有路由（不调后端）/借用同族原始路由（映射地址算 IPv6）/无可借（481-507）；C10 多候选时取最早插入（494，见差异表）；
C11 sourcePacketInfo 三种地址族（515-520 + x/net）；C12 退休返回全部固定路由与带键 assignment、关闭并清空、只删仍指向本代的重定向引用、不在 retire 里释放（444-479）；
C13 别名覆盖 TC 绑定时句柄不释放（162-169，见差异表）；C14 别名上限 64：cgroup 别名覆盖同一目的地也计数，direct 别名只在新建时计数，额度用尽后 hasAddressFamily 为假（155-178、409-430、532）。
上篇已移植的 udp_state_test.go 用例仍在 `client_state_tests.rs`；`sharedUDPClientTable` 系列（shared_rewrite_udp_state.go）不在本范围。

reply_socket_pool（`udp-nat/src/reply_socket_pool_parity_tests.rs`，udp_reply_socket_pool.go）：
RS1 默认 4096 个、空闲 5 分钟、重试 1 秒（21-25、42-51、118-123）；RS2 每个源地址一个条目、只创建一次（68-95）；RS3 已关闭返回 net.ErrClosed（88-90）；
RS4/RS5 容量错误文本与 create 错误透传（27、74-77、91-93）；RS6 关闭条目先跑 cleanup 再关 socket（58-63）；RS7 snapshot 四个计数（97-106）；
RS8 reset 关闭全部（含被租用）且池可用，close 后拒绝（135-143）；RS9 分片函数为 shardIndexForAddrPort（54-57；udp_client_state.go:244-258）。
上游测试：TestUDPReplySocketLifecycle、TestUDPReplySocketPoolSharesAcrossClients、TestUDPReplySocketPoolPreservesCapacityPolicy（容量 2 版）本次移植；
ReusesWriterAndRunsCleanup、ResetsForNetworkChange、ShardsSpreadAcrossDestinationPort 已在 `reply_socket_pool.rs` 的 tests；两个 GSO 测试见 RS-W。

batch_scratch（`udp-nat/src/batch_scratch_parity_tests.rs`，udp_batch_scratch.go）：
BS1 每个切片保留上限 256（13、54-68）；BS2 listener 按 `Is6` 分族，映射地址进 IPv6 组（listener.go:369-372）；BS3 metadata 按批次长度建空槽、释放时清空并裁剪（73-105）；
BS4 按源地址首见顺序分组、新源复用保留的组槽（128-142）；BS5 索引表超过 256 项则换新、否则清空（148-152）；BS6 每组清空、组切片超过 256 则丢弃（153-173）。上游只有基准测试，无可移植的断言。

## 差分测试（proptest，Go 驱动只作测试参照，沿用 2cadd53 的放置和做法）

驱动在 `native/core-ebpf/goref/`，由 `goref/build.sh` 从仓库外的检出复制 Go 源码、只做下表所列替换后编译；Rust 侧在 `udp-nat/tests/`。
未设 `CK_GOREF_BIN` 时跳过，`CK_GOREF_REQUIRED=1`（CI 的 core-ebpf-difftest 草稿作业，已加入这三套）下缺驱动即失败。

| 测试 | Go 驱动 | 对 Go 源码的唯一改动 | 每步比对 | 例数与结果（本地 2026-12-30） |
|---|---|---|---|---|
| `goref_deadline_pool` | `goref-deadline-pool`（`goref/deadlinepool/main.go`） | `time.Now().UnixNano()`（2 处）换成假时钟 `FakeNowNs`；加导出的 `SweepIdleAtForTest` | 结果、create 是否执行、租到的值、被关闭的值、下次 deadline、snapshot 四项 | 512 例，一致（确认） |
| `goref_client_state` | `goref-client-state`（`goref/clientstate/`） | 包名改 main；sing-ebpf 换成 `fakeebpf`（TCAssignment/TCReturnHandle 形状同真实 API，后端应答按步脚本化）、sing exceptions 换成 `fakee` | 结果、后端调用序列、各 key 当前代、所有已见代的可观察状态（含每条绑定的 packet info 与 assignment）、表计数、固定路由计数 | 512 例；修 C9 前失败，修后一致（确认） |
| `goref_batch_scratch` | `goref-batch-scratch`（`goref/batchscratch/`） | 包名改 main；sing buf/metadata 换成桩类型 | 分组顺序与内容、created 标志、metadata 槽数与是否残留、listener 分族 | 512 例，一致（确认） |

为消除 Go 自身的不确定性，两边测试框架做了同样的约束：deadline pool 每次 acquire 前各推进 1ns（DP-T）；client state 不记录回复路由借自哪条原始路由（C10），退休清单两边排序后比较、并按 id 顺序释放（Go 为 map 顺序）。

运行：`CK_GOREF_DIR=<含 sing-box@8fcc403 与 sing-ebpf@c897f17 的外部目录> CK_GOREF_BIN=<输出> native/core-ebpf/goref/build.sh`，然后
`CK_GOREF_BIN=<输出> cargo test -p core-ebpf-udp-nat --test goref_deadline_pool --test goref_client_state --test goref_batch_scratch`。

## 实现改动（git diff 自查）

- `client_state.rs`：`source_packet_info` 对 IPv4 映射地址返回空（C9）。唯一的行为改动。
- `deadline_pool.rs`：新增 `DeadlinePool::with_clock`（注入纳秒时钟）与 `sweep_idle_at_nanos`，只供差分测试；`new` 路径行为不变。
  决定：加可注入时钟而不是让测试跑真实时间。参考 2cadd53 的 freelru 做法（Go 侧换假时钟）。理由：两边都要逐纳秒确定，否则淘汰与清扫的比较会随调度抖动。
- 其余均为测试与驱动文件。`git diff 2cadd53 -- native/core-ebpf/udp-nat/src` 中非测试的改动只有以上两处（确认）。

## 待确认（不自行决定）

1. C13：别名覆盖 TC 绑定时 Go 不释放旧返回路由（引用泄漏到内核侧清扫）。是否要在 Rust 里补 Release（会偏离 Go）。
2. C9 的修法是对齐 Go（映射地址不带 PKTINFO，回复源地址交给内核选择）。若认为 Go 这里是缺陷，可改回带 PKTINFO 并登记为有意偏离。
3. RS-E：容量错误是否需要可按类型区分（目前只有文本），等 B1c/B1d 接线时定。
4. 上篇的 U6/U7/U8 与 Go 驱动放在仓库内的问题仍待定（见 docs/port-review-udp-nat.md 与交接第五节）。
