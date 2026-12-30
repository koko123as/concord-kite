# 独立审查：native/core-ebpf/udp-nat（UDP NAT 服务）

审查对象：`native/core-ebpf/udp-nat`（integrate/ebpf@65c3ba2，来自 feat/udp-nat-service@0c24b86）与
它复用的 `core-ebpf-config::{udp, udp_session}`。
Go 参照（只读，仓库外临时拉取）：reF1nd/sing-box @ 8fcc403（`protocol/ebpf/udp_nat.go`、
`udp_nat_cleanup.go`、`udp_client_state.go`、`inline_map.go`），其 go.mod 固定的
reF1nd/sing @ b6594e4a6a59（`contrab/freelru/lru.go`），reF1nd/sing-ebpf @ c897f17c110c
（`runtime/deadline_pool.go`）。

严重度：高＝会话错关/泄漏/数据面错误；中＝可观察的会话生命周期或计数差异；低＝诊断、时间精度、
不可观察的顺序。结论：「确认」＝读码并有单测或差分测试证实；「推断」＝读码得出、未能用测试证实。

## 差异表

| # | Go 位置 | Rust 位置（审查时） | 差异 | 严重度 | 结论 | 处理 |
|---|---|---|---|---|---|---|
| U1 | freelru lru.go:683-704（`getAndRefreshOrAdd` 用 `findKeyNoExpire`，453-471） | udp-nat/src/lru.rs `get_and_refresh_or_add`（经 `find`） | Go：已过期但健康的会话在上行包到达时被刷新复用（updated=true）；Rust：按过期删除→`closeFromCache`→onClose，再 prepare 新会话 | 中 | 确认（Go 驱动实跑：过期 150ms 后 `updated=true`；差分测试） | 已修 |
| U2 | lru.go:697、853-871（新增前 `purgeExpiredAt`） | lru.rs `insert` | Go 新增条目前清掉全部过期条目（各自走 onEvict 关闭）；Rust 不清，满容量时会淘汰仍存活的最旧条目，`capacity_evictions` 偏多 | 中 | 确认（单测+差分） | 已修 |
| U3 | lru.go:730-760（`updateLifetime` 只比 key/value） | lru.rs `update_lifetime`（经 `find`） | Go：`refresh()`（写回成功）/`SetTimeout` 对已过期未清理的会话照样续期；Rust：先按过期删除并返回 false（写回路径把会话关掉、`set_timeout` 返回 false） | 中 | 确认（单测+差分） | 已修 |
| U4 | lru.go:778-791（`Remove` 用 `findKeyNoExpire`，不健康时 removeAt 后返回 false） | lru.rs `remove` | 返回值不同（Rust 返回被删条目）；两边都删除并回调。udp_nat.go 从不读 `Remove` 的返回值 | 低 | 确认（读码） | 不改；差分测试不比 remove 返回值 |
| U5 | lru.go:834-846（`Purge` 末尾 `lru.metrics = Metrics{}`） | lru.rs `purge` | Go 在 Purge（网络切换 `Purge()`、服务 `Close`）后 `capacity_evictions` 归零；Rust 一直累计 | 低（诊断） | 确认（单测+差分） | 已修 |
| U6 | lru.go:382-397（`now()`=UnixMilli，`expireAt` 用 `lifetime.Milliseconds()`） | lru.rs 用 `Instant` 纳秒 | 过期判断精度：Go 毫秒截断（<1ms 的非零 lifetime 立即过期），Rust 纳秒 | 低 | 确认（读码） | 不改，列入待确认（只影响亚毫秒，配置 timeout 以秒计） |
| U7 | udp_nat_cleanup.go:171-179（`lifetime.IsZero()`；freelru 对“永不过期”返回 `time.UnixMilli(0)`，不是零值） | service.rs `cleanup_entry`（`Some(None)` 直接返回） | Go：timeout=0 的会话若与 cleanup 竞态被弹出，会以 1970 年为 deadline 重新入队，cleanup 循环空转直到会话关闭；Rust 视为永不过期直接返回 | 低 | 推断（需竞态窗口，未复现） | 不改（照搬即空转），列入待确认 |
| U8 | udp_nat.go:414-420（`memoryCost` = 池化后 backing cap + `Sizeof(udpNATPacket)`(56) + `Sizeof(buf.Buffer)`(56)，64 位） | service.rs `UdpNatPacket::memory_cost`（`Vec::capacity()` + `size_of::<UdpNatPacket>()`） | Rust 少计 `buf.Buffer` 头（约 56B/包），且 Vec 容量不按 sing buf 池档位取整；同样 212992B 会话上限下 Rust 能多排队小包（0 字节包约 2 倍） | 低-中 | 确认（读码；数值为 64 位推算） | 不改，列入待确认（Rust 没有 buf.Buffer，补常数属“改行为”需用户定） |
| U9 | udp_nat_cleanup.go:97-125（heap，同 deadline 顺序不稳定） | config/src/udp_session.rs `UdpNatCleanupQueue`（同 deadline 按 id） | 同一时刻到期的多个会话关闭顺序 | 低 | 推断（不可观察） | 不改 |
| U10 | udp_nat.go:252（`time.Now().Add(s.timeout)`，prepare 之后取时间） | service.rs `connection`（用 prepare 之前取的 `now`） | 首个清理 deadline 早 prepare 耗时 | 低 | 确认（读码） | 不改 |
| U11 | lru.go:429-451（`findKey` 同时做健康检查：Peek/PeekWithLifetime 遇到已关闭会话即 removeAt） | lru.rs `find` 只看过期 | Rust `peek()` 会返回已关闭会话；`cleanup_entry` 结果相同（随后 is_closed→remove） | 低 | 确认（单测） | 已修（peek 加健康检查） |

## 已核对、未发现差异（推断，读码抽查关键路径）

- `udp_nat.go` 的 `connection`（关闭检查、prepare 拒绝、socket release 预登记、清理入队、关闭后回滚）、
  `enqueuePacketLocked`/`dequeuePacketLocked`（每会话与全服务字节预算、半消费压缩、64 槽保留）、
  `waitPacket`（截止时间先于出队检查）、`WaitReadPackets`、`SetHandler`（关闭后关 handler、转交排队包）、
  `writeResult`/`collectUDPWriteDrops`（仅显式 drop 可恢复，joined 中任一致命即致命，至少一个包送达才 refresh）、
  `SetTimeout`（0 移出清理队列）、`Close`/`close`/`closeFromCache`/`handleClose`（once、先停收再 onClose）、
  `ReleaseSocket`/`register`/`unregister`（cookie 0、容量 1024、TTL 5s、过期 pending 惰性清理）、服务 `Close` 顺序。
- `udp_client_state.go` 的 `claimNATState`（旧代关闭清空、新代继承 bindings/别名计数、redirect 引用改指新代；
  inlineMap.clear 只置零结构，Go 新代保留数据，与 Rust `take()` 一致）、`retireState`。
- sing-ebpf `runtime/deadline_pool.go`：容量满先淘汰最久未用的空闲值再 create、in-use 重试
  （默认 min(idle, 1s)、上限 idle）、`Reset`/`Close` 不计 evicted。

## 未覆盖

- `udp_client_state.go` 的 TC 绑定（`bindTCAssignment`/`replaceTCAssignment`/`retainTCReplyReturn`）只粗读；
  `udp_reply_socket_pool.go`、`udp_batch_scratch.go` 未逐行比对。
- 上游未移植部分（`sharedUDPClientTable`、GSO/OOB 批量写回）不在本审查范围。

## 差分测试

- `native/core-ebpf/udp-nat/tests/goref_lru.rs`：proptest 生成 get/update/peek/remove/purge/close/时间推进序列，
  同时喂 Rust `LifetimeLru` 与 freelru（Go 驱动 `lru/main.go`（Go 参照驱动在仓库外维护，仓库不含 Go 代码），其 `build.sh` 从外部
  sing-box 检出解析 reF1nd/sing 并只把 freelru 的时钟换成假时钟），逐步比对返回值、被逐出条目、Len、Evictions。
  512 例。修复前 U1 由 Go 驱动单独复现；修复后 512 例全部一致（本地 2026-12-30）。
- 运行：`CK_GOREF_DIR=<外部检出> CK_GOREF_BIN=<输出> <仓库外驱动目录>/build.sh`，然后
  `CK_GOREF_BIN=<输出> cargo test -p core-ebpf-udp-nat --test goref_lru`。未设 `CK_GOREF_BIN` 时跳过；
  `CK_GOREF_REQUIRED=1` 下缺驱动直接失败（CI 已不跑差分，仅本地仓库外运行）。

## 待确认

1. U6/U7/U8 是否要逐字对齐 Go（毫秒时钟、空转缺陷、buf.Buffer 头与池档位）。当前保持 Rust 行为。
2. Go 驱动源码：已决定不放仓库内（2026-12-30 用户指示「仓库里不要有 Go 代码出现」）。Go 参照驱动在仓库外维护，仓库不含 Go 代码；差分在本地仓库外运行，CI 不再跑。
