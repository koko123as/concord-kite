# 待用户定的问题（2026-12-30 整理）

只整理，不决定：每项写现状、可选方案、参考与建议，由用户拍板；定案后在对应文档 / MIGRATION.md 记录
「用户 YYYY-MM-DD 定案」并从这里划掉。结论标「确认」（读过代码或文档）或「推断」。

**用户 2026-12-30 定案：所有待定项一律按 NetProxy 的行为实现。** 逐项决定写在文末「NetProxy 对齐决定」节
（决定 + 参考 NetProxy 哪部分 + 理由 + 单测）。参照版本按 NetProxy（Fanju6/NetProxy-Magisk dfa0788）
`src/netproxyd/go.mod` / `go.sum` 实际编进去的模块（依赖模块里的 `replace` 不生效，确认）：
reF1nd/sing-box v1.15.0-beta.6-reF1nd.1、CHIZI-0618/sing-ebpf v0.1.0-beta.7.0.20261223183959-57b271b3ef80、
sagernet/sing-tun v0.9.7-0.20261222125858-302c4921e72c、sagernet/sing v0.9.7-0.20261221092956-36ef201ba833、
sagernet/netlink v0.0.0-20261125120807-b006b90aa077。下文「sing-box」「sing」等行号均指这些版本。

---

## Q-A：r9 旧 iptables 规则的清理放在 customize.sh 还是 concordd 安装代码

- 现状（确认）：`customize.sh` 第 8–31 行，升级安装且 `BOOTMODE=true` 时，用 `iptables` / `ip6tables` 删除 r9
  `rules.rs::aux_down` 留下的 `CONCORD_EB_*` 链与跳转、`CONCORD_EB_FC*`，以及 `run/ebpf.v6fwd` 记录的 FORWARD REJECT；
  命令失败忽略，不加规则。这是 Q9 的用户决定（MIGRATION.md「安装脚本」节）。`tests/entries.sh` 静态检查该块只删不加，
  其余部分仍 ≤4 行。行为用例未补（需要 iptables 桩记录 `-S/-D/-F/-X`）。
- 可选方案：
  1. 保持在 Shell（现状）。
  2. 挪进 `concordd install`（Rust 调 iptables 二进制做同样的删除），`customize.sh` 回到只调 `concordd install`。
  3. 不在安装时清理，只在文档里写「升级后重启一次」（iptables 规则不跨重启）。
- 参考：AGENTS / 硬规则「不加回 iptables 数据面」（删除不算数据面，推断）；NetProxy-Magisk 的 `customize.sh`
  只做文件安装与权限（确认，本次未逐行复核）。
- 建议：方案 2 稍好——安装逻辑单源在 Rust、可用 `tests/` 里的桩写行为用例；代价是 concordd 里重新出现 iptables
  调用（只删除）。方案 1 已能工作且有静态检查，若用户更看重「concordd 不碰 iptables」，保持现状即可。

## Q-B：核心 IPv6 开关的推导规则

- 现状（确认）：`native/concordd/src/gen.rs` 约 738–742 行：核心配置的 `ipv6 = 覆写里 IPV6=1 || (EBPF_LOCAL_ENABLED=1 且
  EBPF_LOCAL_IPV6=1) || (EBPF_SHARED_ENABLED=1 且 EBPF_SHARED_IPV6=1)`；`EBPF_*_IPV6` 默认 1、`EBPF_LOCAL_ENABLED` 默认 1，
  所以新装默认核心开 IPv6。schema 6 前是 `IPV6_TPROXY`。本轮未改。
- 可选方案：
  1. 保持（任一启用路径要 IPv6 就开核心 IPv6）。
  2. 只看覆写 `IPV6`，eBPF 路径的 IPv6 只决定是否接管 IPv6 流量，不顺带打开核心 IPv6。
  3. 两者都要（`IPV6=1` 且任一路径 IPv6）。
- 参考：NetProxy 里 eBPF 入站 `local.ipv6` / `shared.ipv6` 默认开（`enabledByDefault`，diagnostic.go:54–59，确认）；
  核心 DNS / 出站是否走 IPv6 由核心自己的配置决定（推断）。
- 建议：保持方案 1（接管了 IPv6 流量而核心不出 IPv6 会出现无法连通的连接，推断）；需要真机验证 IPv6-only 与无 IPv6
  网络下的行为后再定。

## Q-C：UDP NAT 本体放独立 crate（native/core-ebpf/udp-nat）而非 ext

- 现状（确认）：feat/udp-nat-service@0c24b86 把 UDP NAT 服务本体放在 `native/core-ebpf/udp-nat`（53 个测试可在沙箱
  本地跑），ext 只放 `ext/src/udp_nat.rs` 适配层；`sharedUDPClientTable`、GSO/OOB 批量写回未移植。
- 可选方案：
  1. 接受独立 crate（现状）。
  2. 并回 ext（与 sing-box 的目录形状更近，但 ext 依赖核心 crate，测试只能走 release.yml）。
- 参考：sing-box `protocol/ebpf/udp_nat*.go` 在 inbound 包内（确认）；ext 依赖核心、核心 4 crate 不本地编（交接二）。
- 建议：方案 1——可本地测、可差分测试，且不改核心；0005 Cargo.lock 段已含 core-ebpf-udp-nat（交接三，确认）。

## Q-D：核心 crate 单测放 release.yml 的 core 作业还是独立作业

- 现状（确认）：`docs/next-gaps/02-b2-patch-gaps.md`「核心 4 crate 单测」节给了 yaml 草案（未改 release.yml），
  `cargo test -p concord-common -p concord-config -p concord-engine -p concord-inbound -p concord-net`。
- 可选方案：
  1. 放进 `core` 作业（失败阻塞 release；关键路径约 +20–30 分钟，推断）。
  2. 新作业 `core-tests`，不进 `build` 的 `needs`（不阻塞 release，但 run 结论显示失败）。
- 参考：上游 concord `ci.yaml` job `test` 是无特权 `cargo test --workspace --locked`（确认，见 02 文档）。
- 建议：方案 2（不拉长关键路径）；但它影响「同一失败 3 轮不过就停」的计数口径，需用户一并确认。

## Q-E：a377754 的测试夹具曾带本机路径，是否改历史

- 现状（确认）：a377754 加入的 `native/core-ebpf/loader/tests/fixtures/*.o` 含构建机绝对路径（构建沙箱里的 cargo registry、
  rustup 工具链与检出目录的路径字符串）。之后 0b09b4f「scrub build-host paths from the fixture objects」
  与 b35bbdb「trim build-host paths from the BPF objects」已清理，当前 integrate/ebpf 上 5 个夹具 `strings` 均无此类路径。
  历史提交里仍在。
- 可选方案：
  1. 不改历史（现状；硬规则禁止 force push）。
  2. 改写历史（filter-repo / rebase 后强推）——与硬规则冲突，只有用户明确允许才可行，且所有分支 / worktree 要重建。
  3. 不改历史，但在发布前确认 tag / release 产物不含这些对象（它们只在测试里用，推断不进模块 zip）。
- 参考：硬规则「禁止 force push」「仓库里不许有本机路径/用户名」。
- 建议：方案 1 + 3：路径只是沙箱目录名、不含用户名（确认）；在 release.yml 打包步骤加一条
  「zip 内无构建机绝对路径」检查即可，需用户定是否接受历史里残留。

## Q-F：预检文案常量 RUNTIME_FEATURE_PROBE_LINE 是否保留

- 现状（确认）：`native/core-ebpf/config/src/kernel_probe.rs` 约 1666 行，`write_kernel_probe_report` 的一行改写为
  "Runtime feature probe: direct bpf(2) and rtnetlink probes (no shell, bpftool, or tc dependency)"；上游
  `kernel_probe_render.go::writeKernelProbeReport` 写的是 cilium/ebpf 的探测（本移植不用 cilium/ebpf）。
  `docs/next-gaps/03-b1bcd-wiring-checklist.md` §5 已列为待定。
- 可选方案：
  1. 保留改写（如实描述 Rust 实现）。
  2. 逐字照搬上游（与实现不符，但与 sing-box 输出逐字一致，利于差分测试）。
  3. 删掉这一行。
- 参考：移植规则「不许自行改进行为」与「如实」之间的取舍；差分测试比对输出时需把这一行列为已知差异。
- 建议：方案 1，并在差分测试里把这一行登记为唯一允许的文本差异。

## Q-G：F1-1 用例删除的依据（核心对 listener 失败是否回非 2xx）

- 现状（确认）：MIGRATION.md b3 第 5 步节，`tests/service.rs` 四个 F1-1 用例（热重载后数据面出错的报告）随 ebpf.rs 删除；
  依据是「listener 在核心重载内重建，拒绝即 `PUT /configs` 错误，走 "apply: controller 500 is REJECTED" 同一路径」。
  这一前提（核心在 kite-ebpf listener 建立失败时对 `PUT /configs` 回非 2xx）尚未在 CI 或真机上验证（交接六）。
- 可选方案：
  1. 先接受删除，B1d 接上真实 listener 后在 release.yml 特权作业 / 真机上验证；不成立就恢复同意图用例。
  2. 现在就恢复一个同意图用例（假核心模拟「PUT 200 但 listener 失败」），在 concordd 侧补检测。
- 参考：0002 listener-factory 补丁（核心 listener 构建失败的传播，推断在 `concord-engine` 重载路径）；docs/device-check.md。
- 建议：方案 1，并把验证项写进 docs/device-check.md 与 CI 特权作业清单；不自行补 concordd 侧检测（那是新行为）。
- **更新（第二十九轮，c1d）— 决定：前提不成立，改按方案 2，concordd 在热重载后读核心日志判定 listener 故障。**
  - 实测（确认）：`native/concordd/tests/core_listener.rs` 在打包核心（files/bin/concord，CI 设 `$CONCORDD` 时必跑）上对
    一个端口被占的 listener 做 `PUT /configs`，核心回 **204**，故障只写日志（`[ERROR] Start … server error: …`；扩展 listener
    如 kite-ebpf 为 `listener <name> is not started: …`，core-patches 0002 engine/ext.rs），引擎把它记在服务故障里
    （engine/listeners.rs hand_over），standalone `concord run` 只在日志里显示。
  - 决定：apply / rollback 在 `PUT /configs` 2xx 后读 run/concord.log 自重载前标记以来新增的故障行（service.rs
    `listener_faults_since`，等 300 ms 兜异步打印）；有故障 → REJECTED（rc 2）、把运行中的 run/profile.gen.yaml 再 PUT 回去、
    写 run/last_error、不重启核心；reload（同一份配置）有故障 → ERROR（rc 1）。
  - 参考：NetProxy dfa0788 `internal/host/lifecycle.go:450-460`（reload 前 checkpointCoreLog，ready 失败时
    `checkpoint.failure(coreLog, err)` 读日志取证据）、`lifecycle_diagnostics.go:105-165`（coreLogCheckpoint：size + 尾部
    anchor，日志被截断/改写不读；`lifecycleEvidenceLimit = 16 << 10`，:19，本移植 FAULT_EVIDENCE 同值）、`config.go:325-326` →
    `config_transaction.go:337` rollbackConfigApply（应用失败回滚到上一份配置）、`lifecycle.go` reloadTransaction（恢复同一快照）。
  - 理由：sing-box 重载时 inbound 起不来会让服务 ready 失败，NetProxy 因此回滚并报错；concord 核心回 204 不报错，不读日志就会
    把「配置已换、listener 没起」报成「已热重载」。读日志是核心不改时唯一能对齐 NetProxy 结果的办法。
  - 测试：tests/service.rs 八个同意图用例（替身核心 204listen / 204ebpf / 204late）、service.rs 单测
    `listener_faults_are_the_cores_service_faults`、`log_since_reads_what_came_after_the_mark`、tests/core_listener.rs。
  - **④ `service start` 时 listener 失败（第二十九轮 c2）— 决定：按 NetProxy 算启动失败。**
    - 参考（确认打开）：NetProxy dfa0788 `src/netproxyd/internal/host/lifecycle.go:172-265` startCore（:247-251
      `waitForServiceReady` 失败 → `failServiceStart(..., "service.ready_failed", checkpoint.failure(log, err))`）、
      `lifecycle_process.go:80-131`（进程就绪前退出 → `service.core_exit`，:104、:122）、`lifecycle.go:604-630` failServiceStart
      （终止进程、清运行文件、状态写 failed、错误带日志证据）；sing-box e04d310 `box.go:626-633` Start 出错即 Close 返回、
      `cmd/sing-box/cmd_run.go:176-180, :203-205, :29-36` `start service` 错误 → `log.Fatal` 退出——inbound（含 eBPF
      入站）起不来时 sing-box 进程退出，NetProxy 启动失败。
    - 决定：`start_core` 在控制器端口起来后，等核心日志出现 `[INFO] started`（bins/desktop standalone.rs：控制器先于
      引擎启动；至多 30 s，自核心启动起算，核心退出则不再等；A7 见下），再用与热重载相同的 `listener_faults`（FAULT_SETTLE 300 ms）读本次启动的
      run/concord.log（启动前已清空）。有故障 → service.log 记 `ERROR: the core started but its listeners did not: …`、
      写 run/last_error `监听器没有启动：…`、不更新 profile.good.yaml、不存 start 修订；`start` 随后停核心、返回 1。
      不退回内置 DNS / 上一份可用配置（NetProxy 启动失败不换配置；那两个回退只针对核心拒绝配置）。
    - 理由：concord 核心起不来 listener 仍继续运行、只记日志（tests/core_listener.rs），不读日志就会把「核心在跑、
      eBPF 入站没起」报成「running」；NetProxy 的结果是启动失败并停掉核心，读日志是核心不改时对齐它的唯一办法。
    - 测试：tests/service.rs「start: a listener the core did not start fails the start」「start: listener fault: in
      run/last_error, core stopped, no revision, last good profile kept」「start: listeners started: running, last_error
      cleared」（替身核心 `core.listenfault`：`[INFO] started` 后 120 ms 再打故障行）。
    - A7（ck32，2027-01-02）等 `[INFO] started` 的上限 START_FAULT_WAIT 由 10 s 改为 30 s，自核心启动起算。
      决定：照 NetProxy。NetProxy 引用（确认打开）：dfa0788 `src/netproxyd/internal/host/lifecycle.go:23`
      `serviceReadyTimeout = 30 * time.Second`，`:248` 在拉起 sing-box 后即调 `waitForServiceReady(..., serviceReadyTimeout, 0)`，
      `lifecycle_process.go:97` 探测上下文 `context.WithTimeout(ctx, timeout)` 从那时起算（:103-111 等核心报告已启动）。
      理由：10 s 到点并不判失败，只是提前读故障行；慢机上 10 s 后才打出的监听故障会被当成启动成功。30 s 与面板
      `Limit::Start` 120 s 相比仍有余量（控制器端口最多约 16 s 加 30 s）。单测：service.rs
      `start_fault_wait_is_netproxys_service_ready_timeout`（注 lifecycle.go:23、:248，lifecycle_process.go:97）。
  - **⑤ 放回的配置监听器也起不来（fix/audit-listener-state，审计）— 决定：停核心。**
    - 现状（确认，代码）：apply / rollback 失败后 `put_back` 把运行中的配置 PUT 回去，只看 HTTP 码，不读放回后的故障；
      reload 有故障只报 ERROR、核心照跑。放回的配置若同样起不来 kite-ebpf（同一设备条件，如 cgroup 挂载 EPERM），
      核心仍在跑、`a=status` 的 running 为 true，面板显示「运行中」与绿色 eBPF，实际没有数据面。`kitecn.rs:120`、
      `updater.rs:210` 调 reload 不看返回码，同样留下这种状态。
    - 决定：`put_back_checked` 在放回后再读一次故障（`listener_faults_since`，同 FAULT_SETTLE）；仍有故障 →
      `stop_core`，run/last_error 写放回后的故障，答复行加「；回退后监听器仍没有启动，核心已停止：…」。reload 有故障时
      先把同一份配置再放回一次（等同 NetProxy 恢复同一快照），放回后仍有故障同样停核心。放回成功则保持原行为。
    - 参考：NetProxy dfa0788 `host/config_transaction.go:337-359` rollbackConfigApply → restoreConfigApply →
      `host/lifecycle.go` reloadConfigSnapshot（sing-box 在失败的重载里已退出，sing-box e04d310
      `cmd/sing-box/cmd_run.go:202-206`，所以快照是一次全新 startCore）→ waitForServiceReady 失败 →
      failServiceStart（`lifecycle.go:604-630`：终止进程、状态 failed）。
    - 理由：NetProxy 的结局是「启动失败、核心不在」；concord 核心对 listener 失败不退出，不停核心就会把没有数据面的
      核心报成运行中。
    - 测试：tests/service.rs「apply / rollback / reload: the put-back profile's listeners did not start either: core
      stopped」「…: put-back fault: the core starts again」「reload: listener fault, the profile put back starts them:
      core kept」（替身核心队列 `204ebpf 204ebpf`）。

## Q-D2（第四轮 d2fix）：默认接口查找里没法照搬 Go 的三处（只登记，不改行为）

fix/d2-iface-align 按 sing-tun @561a769 对齐了 O1–O3（先列规则再列路由、无默认表不列路由、"list rules" 文字、
LinkByIndex 后再按 ByIndex 查一次、executor 读监视器持有的默认接口且出错保留旧值，均确认有单测）。下面三处是
concord 没有对应物、只能近似的地方，全部标「推断」：

1. 接口查找器没有缓存（推断）。Go `postCheckUpdate` 先 `interfaceFinder.Update()`（monitor_shared.go:96-101，失败打
   "update interface: " 并 1 秒后重查），`ByIndex` 先查这份缓存、没有再重新加载（sing bind_finder_default.go:100-117）。
   concord 没有接口查找器，Rust 的 `finder_by_index` 每次现查一份 RTM_GETLINK 列表，也不做 Update 这一步。差别只在
   两次列表之间接口刚好消失/出现，或加载失败时日志前缀不同（Go "update interface: "，Rust "check interface: find
   updated interface: <名>: "）。可选：1. 保持；2. 在 DefaultInterfaceMonitor 里补一个查找器缓存和 Update 步骤。建议 1。
2. 列表只读链路的序号和名字（推断）。Go `control.Interfaces()` 还对每个接口读地址（`InterfaceFromNet` → `Addrs()`），
   读地址失败会让 ByIndex 整体失败；Rust 不读地址，这种失败不会出现。建议保持，随 1 一起定。
3. executor 读的是「监听器自己的」监视器（推断）。Go `currentDefaultInterfaceName`（interface_events.go:274-280）读核心
   `networkManager.InterfaceMonitor()` 持续维护的值，核心没有监视器时返回空串。concord 核心没有监视器，Rust 在
   StartState 里放一个跟监听器同寿命、不起定时器的 `DefaultInterfaceMonitor`，每次读之前先做一次 `postCheckUpdate`
   再读它持有的值：新默认覆盖、ErrNoRoute 清空、出错保留上一次的值并打 "check interface: " 错误日志（原来是 debug 级
   "eBPF default interface lookup:"、出错返回空串）。第一次检查就出错时仍是空串（与 Go 核心监视器刚启动时一致，推断）。
   可选：1. 保持；2. 改为只读 TC 监视器（但启动探测时它还没起，等于永远空串）；3. 恢复每次现查、出错空串。建议 1。

## Q-H（本轮新增）：ebpfdiag 报告读取与 Go json/v2 的取舍

- 现状（确认，docs/migration-merge 分支）：concordd `ebpfdiag` 改用 core-ebpf-config `parse_probe_report`；差分测试（NetProxy
  dfa0788 diagnostic.go，Go 1.26 `GOEXPERIMENT=jsonv2`，仓库外）发现 core-ebpf-config 原实现与 Go 在 null、负数计数、数组冒充
  对象、超出 i64 的数上不一致，已按 Go 修正并加单测；旧 concordd 自带解析对类型错误宽松（`"ipv6":"yes"` 当 false 等），
  现与 Go 一样报解析失败（MIGRATION.md 登记）。
- 待定：`--json`（面板 `?a=ebpf_diag&raw=1`）仍输出 concordd 重新压缩后的 JSON，而 NetProxy host/ebpf.go:43 原样输出核心
  stdout；解析失败时 NetProxy 在 `data.content` 里给原文（raw）或提示文案，concordd 只回错误信息。
- 可选方案：1. 保持 concordd 现状；2. 改成与 NetProxy 一致（原样输出 / 失败时附原文）。
- 建议：方案 1 保持（面板已按现状写，改动属 b4 面板迁移范围）；若要对齐 NetProxy，随 b4 一起做并补用例。

## Q-I（第四轮新增）：bypass-rule-set 引用的 provider 在运行期消失时怎么办（P7 运行期半边）

- 现状（确认，test/port-verify-3 起的 config/src/policy_update.rs）：配置期与 Go 一致，不存在的 provider 报
  `parse <scope>.bypass-rule-set: rule-provider not found: <名>`（config/src/inbound.rs:167）。运行期若 provider 在
  `PolicyUpdater` 存活期间不见了，`RuleSetSource::destination_prefixes` 返回 `None`，按空集编译，且只在启动那一轮打
  `no destination IP CIDR rules found in rule-provider` 警告，之后静默。
- Go：sing-box 重载会重建整个 box，explicit 规则集在构造时解析成 `adapter.RuleSet`，运行期不会「不见」（确认，读
  inbound_policy.go）。concord 的核心重载是否会先换 ext 的 spec / 重建 updater，本轮未查到底（推断：`Reloaded` 只触发
  `on_route_rule_status_changed`，不重建 updater）。
- 可选方案：
  1. 保持（按空集继续，静默）。
  2. 运行期 `None` 也打一条（限流的）警告，提示 provider 已不存在。
  3. ext 在核心重载后重新校验 `bypass-rule-set`，不存在就按配置错误处理（与配置期一致）。
- 参考：docs/port-review-policy-update.md P7 与「决定（第四轮）」；docs/ebpf-config.md §7。
- 建议：先查清 concord 重载路径（b.1/b.2 接线时）；若重载确实可能删掉 provider 而不重建 updater，倾向方案 3
  （最接近 Go「配置期报错」的语义）。不自行实现。

## Q-J（第四轮新增）：默认路由 dump 里畸形 netlink 消息的处理（D6）

- 现状（确认，probe/src/default_iface.rs::parse_route_entry、probe/src/netlink.rs::attributes）：属性头长度不对时
  `attributes` 截断（前面已解析的属性照用）；`RTA_TABLE` / `RTA_OIF` 值不足 4 字节时这条路由返回 `None`，被静默跳过。
- Go（确认，sagernet/netlink @b006b90 route_linux.go）：属性头长度不对 → `ParseRouteAttr` 返回 `EINVAL`
  （nl/nl_linux.go:914-918）→ `deserializeRoute` 出错 → 整个 `RouteListFiltered` 报错（:1071-1074）→ sing-tun 打
  「check interface」并 1 秒后重查、保留旧默认接口；`RTA_OIF` 值过短 → `attr.Value[0:4]` 越界 **panic**（:1157）。
- 可选方案：
  1. 保持现状。
  2. 属性头畸形照 Go 改成整张表报错（走现有的「lookup error → 1 秒重查 + 保留旧接口」路径）；值过短（Go panic）
     保留跳过，登记成决定（同 port-review-b1b-ext-2.md N4）。
- 参考：docs/port-review-policy-update.md D6 与「决定（第四轮）」；b1b 的 N1–N3（`is_network_update` 按 Go 解析规则改）。
- 建议：方案 2，与 N1–N3 同一口径、同一批做并补 proptest；内核不会发这类消息（推断），优先级低。

---

## NetProxy 对齐决定（用户 2026-12-30 定案后逐项实现）

### U6：UDP NAT 会话缓存的时钟（docs/port-review-udp-nat.md U6）

- 决定：`udp-nat/src/lru.rs` 改用 freelru 的毫秒时钟：`Instant` 先按进程内原点换成整毫秒（向下取整，加
  `CLOCK_OFFSET_MS` 保证真实时间不为 0），`expire = now + lifetime.Milliseconds()`（截断），0 = 永不过期，
  过期判断 `expire != 0 && expire <= now`；`peek_with_lifetime` 交出原始毫秒值（同 `time.UnixMilli(expire)`）。
  亚毫秒的非零 lifetime 立即过期；1.9 ms 按 1 ms 算；当前时间也先截断再加。
- 参考：sagernet/sing @36ef201 `contrab/freelru/lru.go`:382-398（`now`/`expire`/`expireAt`）、:438（`findKey`
  过期判断）、:718-728（`PeekWithLifetime`）、:745（`updateLifetime` 用 `expire(lifetime)`）。与 ck-goref 的
  reF1nd/sing @b6594e4 该文件逐字相同（确认，diff 为空）。
- 理由：用户定案要求行为一致；原 Rust 用纳秒 `Instant`，亚毫秒与截断边界与 Go 不同（确认，读码）。唯一保留的差别：
  Go 用墙钟毫秒，这里用单调时钟按原点换算，截断的相位不同（同样是整毫秒边界，推断不可观察）。
- 单测：`lru.rs` `u6_clock_is_whole_milliseconds`、`u6_sub_millisecond_lifetime_expires_at_once`、
  `u6_now_is_truncated_before_adding_the_lifetime`；原有用例改为比较毫秒值；`tests/goref_lru.rs` 差分改比原始毫秒值。


### U7：timeout 被关掉的会话在 cleanup 里的处理（docs/port-review-udp-nat.md U7）

- 决定：照 NetProxy。`cleanup_entry` 不再把「永不过期」（freelru `expire == 0`）当成直接返回；`PeekWithLifetime`
  交出的是 `time.UnixMilli(0)`（1970，不是零值 `time.Time`），所以条目以「已到期」的 deadline 重新入队，cleanup
  循环每一轮都会再弹出、再入队，直到会话关闭（健康检查失败被移除）、重新设了非零 timeout 或服务关闭。Rust 里 1970
  对应 `lru::instant_at(0)`（时钟原点，早于服务设的所有 deadline，同样立即到期）。
- 参考：sing-box beta.6-reF1nd.1 `protocol/ebpf/udp_nat_cleanup.go`:158-180（`popDue` 内层循环 + `cleanupEntry` 的
  `lifetime.IsZero()`）、`udp_nat.go`:839-856（`SetTimeout(0)` 只 `cleanup.remove`）；sagernet/sing @36ef201
  `contrab/freelru/lru.go`:718-728（`time.UnixMilli(expire)`）。
- 理由：用户定案要求行为一致。这是 Go 的空转缺陷（CPU 忙等，非 panic），只在「cleanup 已弹出条目、尚未拿到
  cacheAccess 时 `SetTimeout(0)` 插进来」的竞态里出现（推断，未在真机复现）；NetProxy 下 `SetTimeout` 只由 sing
  `canceler`（common/canceler/packet.go:30）以路由给的 UDP 超时调用，正常不为 0，所以实际几乎不可达（推断）。
- 单测：`service_tests.rs` `u7_cleanup_requeues_a_disabled_timeout_already_due`（直接驱动 `cleanup_pop_due` /
  `cleanup_entry` 复现竞态顺序：重新入队且已到期、连续多轮都入队、关闭后移除且不再入队）。

### U8：UDP NAT 队列的包成本（docs/port-review-udp-nat.md U8）

- 决定：`UdpNatPacket::memory_cost` = 缓冲容量 + `GO_PACKET_OVERHEAD`（112 = `unsafe.Sizeof(udpNATPacket{})` 56 +
  `unsafe.Sizeof(buf.Buffer{})` 56，64 位）；`new_packet` 复制路径按 sing `buf.NewSize(n)` 的池档位分配容量
  （0 → 0；1–64 → 64；≤64 KiB → 2 的幂；≤72 KiB → 73728；更大按实际）。调用方交来的 `Vec`（`new_packet_buffer*`）
  照旧按其容量计（对应 Go 调用方自带的 `*buf.Buffer`）。
- 参考：sing-box beta.6-reF1nd.1 `protocol/ebpf/udp_nat.go`:271（`readWaitOptions.NewBufferSize(dataLen)`）、
  :409-420（`udpNATPacket` / `memoryCost`）；sagernet/sing @36ef201 `common/buf/buffer.go`:40-56、`alloc.go`:40-80。
  数值用 Go 1.26 对这两个版本实跑确认（0→112、1→176、1500→2160、2049→4208、65537→73840、100000→100112 等，确认）。
- 理由：用户定案要求行为一致；原 Rust 少计 `buf.Buffer` 头、不按池档位取整，同样 212992 B 会话上限下能多排小包
  （确认，读码）。现在 100 个 4096 B 包与 Go 一样收 50 个（4208 × 50）。没有 `readWaitOptions` 的头/尾预留（concord
  没有该接口，推断默认 0 与 NetProxy 常见路径一致）。
- 单测：`service_tests.rs` `u8_copied_packet_cost_matches_go`（16 个尺寸逐一对 Go 输出）、
  `u8_session_queue_admits_go_packet_count`。

### RS-E：回复 socket 池容量错误可按类型区分（docs/port-review-udp-nat-2.md RS-E）

- 决定：`reply_socket_pool.rs` 新增错误类型 `UdpReplySocketCapacity`（文本仍是 "deadline pool is at capacity"），
  `get` 满时返回 `io::Error::other(UdpReplySocketCapacity)`；`is_reply_socket_capacity(&io::Error)` 对应 Go 的
  `errors.Is(err, errUDPReplySocketCapacity)`。关闭仍是 `NotConnected`（Go `net.ErrClosed`），创建失败原样返回。
- 参考：sing-box beta.6-reF1nd.1 `protocol/ebpf/udp_reply_socket_pool.go`:27（`errUDPReplySocketCapacity =
  ebpfRuntime.ErrDeadlinePoolCapacity`）、:88-93；调用方 `tc_connection.go`:239、308、324 按它分流；
  CHIZI-0618/sing-ebpf @57b271b `runtime/deadline_pool.go`:15。
- 理由：NetProxy 的 TC 回复路径靠哨兵错误区分「池满」与 socket 错误（确认，读码），B1c/B1d 接线时需要同样的判断；
  只有文本无法可靠区分（同文本的创建错误会被误认）。
- 单测：`reply_socket_pool.rs` `test_udp_reply_socket_pool_preserves_capacity_policy` 加 `is_reply_socket_capacity`
  断言；新增 `rs_e_capacity_error_is_distinguishable`（同文本创建错误不算、池满算、关闭不算）。

### C9：IPv4 映射 IPv6 重定向地址的 PKTINFO（docs/port-review-udp-nat-2.md C9）

- 决定：保持现状（38ac43d 已按 Go：映射地址不带 `IPV6_PKTINFO`，回复源地址交给内核）。不改代码。
- 参考：sing-box beta.6-reF1nd.1 `protocol/ebpf/udp_client_state.go`:474-479 `sourcePacketInfo`（与 8fcc403 相同，确认）；
  golang.org/x/net `ipv6/control.go` `Marshal` 只在 `Src.To4()==nil` 时写 PKTINFO。
- 理由：已与 NetProxy 一致；差分 512 例一致（port-review-udp-nat-2.md，确认）。
- 单测：已有 `client_state_parity_tests.rs` C9 段与 `client_state.rs::source_packet_info` 相关用例。

### C13：cgroup 回复别名覆盖 TC 绑定时不释放旧返回路由（docs/port-review-udp-nat-2.md C13）

- 决定：保持照搬（不补 Release），与 NetProxy 一样把引用留给内核侧清扫。不改代码。
- 参考：sing-box beta.6-reF1nd.1 `protocol/ebpf/udp_client_state.go`:152-172 `setCgroupReplyBinding`（`bindings.set` 直接覆盖，
  旧 `returnRoute` 不 Release，确认读码）。
- 理由：用户定案要求行为一致；补 Release 即偏离。
- 单测：已有 `client_state_parity_tests.rs` C13 段（`c13`）。

### 其余旧待定项（Q-A–Q-I、Q-J）的决定（本轮登记，实现状态逐条写明）

- Q-A（r9 iptables 清理位置）— 决定：照 NetProxy 的做法，安装器不自己操作 iptables，而是先让旧版本自己的程序停服
  （NetProxy `src/packaging/android/customize.sh`:97-111 `stop_proxy_if_running` 调 `$LIVE_DIR/bin/netproxyd stop`，
  :113-121 再按原状态恢复），清理由旧程序自己的停止路径完成。**未实现**（推断：需改 `customize.sh` 调 r9 的
  `concordd service stop` 并核实 r9 的停止路径会跑 `rules.rs::aux_down`，且与现有「接管运行中核心」的升级流程冲突），
  现有 Shell 清理块保留到实现为止。**已实现（wip 分支，待重录 golden）**：核实 r9-fix3（确认）——
  `concordd service stop` → `ebpf down` → `Eb::down` → `aux_down(true)`（删 CONCORD_EB_* 与 v6fwd 记录）。customize.sh
  删 iptables 块，改为 BOOTMODE=true 且 `/data/adb/concord/bin/concordd` 可执行时先 `pidof` 记核心是否在跑，再调旧版
  `service stop`（结果忽略，同 :110）；`concordd install` 之后核心原先在跑就 `service start`（同 :113-121 恢复）。
  与旧流程「升级时接管运行中的核心」的差异：现在核心会被停一次再由新版启动（推断：与 NetProxy 热更新一致）。
  **审查退回后补齐（决定 + 参考 + 理由）**：① 旧版 `service stop` 失败（退出码非 0，同 NetProxy :110 只看退出码）时不更新、恢复服务
  并 abort（参考 customize.sh:274 `stop_proxy_if_running || return 1`、:319-322 未提交则 restore_live_service；理由：NetProxy 停服失败
  不提交热更新，本模块的热更新就是 `concordd install` 本身，abort 让管理器保留旧模块，推断这是最接近「保留暂存、不提交」的等价）；
  ② 停过就恢复（:115-120，以 SERVICE_STOPPED 为条件，安装失败时也恢复 :319-322）：核心原先在跑 → `service start`（= NETPROXY_START=resume）；
  原先不在跑（idle）只需守护进程，r9 的 `service stop` 只停核心与 eBPF、不停面板守护进程（确认：main 分支 service.rs `fn stop`
  = web core-stop + ebpf down + stop_core），新版守护进程由 `concordd install` 的 `web restart` 拉起，故不另起；
  ③ BOOTMODE=false（Recovery）不停不起。`tests/entries.sh` 新增 pidof 桩与旧版 concordd 桩六例：核心在跑/不在跑、stop 失败×2、
  Recovery、停后安装失败。
- Q-B（核心 IPv6 推导）— 决定：保持现状。NetProxy 没有独立的「核心 IPv6」开关，eBPF 入站 `local.ipv6`/`shared.ipv6`
  默认开（diagnostic.go:54-59），核心 DNS/出站随配置（推断）；现状与之等价。不改代码。
- Q-C（UDP NAT 独立 crate）、Q-D（核心单测放哪个 CI 作业）、Q-E（历史里的夹具路径）、Q-G（F1-1 用例删除依据）—
  NetProxy 没有对应物（仓库/CI 组织问题，确认），按原建议：Q-C 方案 1、Q-D 方案 2、Q-E 方案 1+3、Q-G 方案 1（Q-G 已于第二十九轮改为方案 2，见 Q-G 节「更新」）。不改代码。
- Q-F（预检文案）— 决定：逐字照搬 NetProxy：`Runtime feature probe: cilium/ebpf direct bpf(2) probes (no shell, bpftool,
  or tc dependency)`（CHIZI-0618/sing-ebpf @57b271b `internal/core/kernel_probe_render.go`:86）。理由：用户定案「行为必须一样」，
  文本报告与 NetProxy 逐字一致后差分测试无需登记例外。**已实现**：`config/src/kernel_probe.rs` `RUNTIME_FEATURE_PROBE_LINE`，
  单测 `runtime_feature_probe_line_matches_netproxy`（第 3 行逐字比对）与 `write_kernel_probe_report_text`（对应 kernel_probe_test.go:152）。
- Q-H（ebpfdiag 答复契约）— 决定：整体照 NetProxy dfa0788 `host/ebpf.go` ProbeEBPF（:11-57）与 `httpapi/response.go`:42-43。
  参考：ProbeEBPF 的 status_failed / status_invalid / unsupported 三种结构化错误、`data` 四字段、RunProbe（diagnostic.go:107-129）
  的错误文本；InboundViewModel.kt:256-260 失败时显示 `data.content`。理由：用户定案「行为必须一样」。**已实现**（审查退回后重做）：
  `ebpfdiag::run` → `Result<ProbeData, DiagError>`：范围无效 `StatusFailed`（500，无 data）；报告解析失败 `Invalid{message, raw, content}`
  ——content 在 `raw` 时为核心 stdout，否则 `无法读取 eBPF 诊断报告…`，命令失败时 `eBPF 诊断命令未能完成…\n<exit status N: stderr>`
  （:29-36，非 raw 也带 content）；核心退出码非 0 或 result≠preflight_passed 为 `Unsupported(data)`，message
  `eBPF 能力检查未通过`（:53-55）；二者 HTTP 422，body `{ok:false, code, error, …data}`。核心不存在按 RunProbe 的命令失败处理
  （content 带 Go os/exec 原文 `fork/exec <路径>: no such file or directory`，diagnostic.go:118-127）。原 `not_implemented`（核心无子命令时的专门提示）NetProxy 没有，删除，走 status_invalid
  （MIGRATION.md「Q-H」）。面板 `ebpfDiagnostics` 在错误带非空 content 时显示 content。单测：host/ebpf_test.go
  TestProbeEBPFReport :48-57 十例逐条（`ebpfdiag::tests::probe_report_*`）、TestProbeEBPFErrorsAndCancellation :157-174
  （`probe_errors_scope_and_missing_core`）、`api::tests::ebpf_diag_answers`（422/500/200 与 data 字段）。超时（concordd 20 秒）
  按 ctx 截止：`api.timeout`「操作超时」、HTTP 504、无 data（host/ebpf.go:25-27，contract/result.go:40-41，response.go:34-35；review §24 退回后改）。
- Q-I（bypass-rule-set provider 运行期消失）— 决定：照 NetProxy：钉住的 sing-box beta.6-reF1nd.1 没有运行期策略唤醒
  （`interface_retry.go` 只有 `runTCInterfaceUpdateLoopWithHealth`，无 `policyWake`；`dynamic_policy_test.go` 不存在，确认），
  规则集只在构造时解析、重载时整体重建。与「tc/monitor.rs 策略唤醒轮」一并按钉住版移除。
  **已实现（策略唤醒轮部分）**：复核钉住版（确认）——`inbound_policy.go`:135-161 仍有 `policyWake`，但由独立的
  `bypassRuleSetWorker` 消费，跑 `refreshDirtyRuleSets`；失败时 `needsRetry = true` 并 `notifyTCInterfaceUpdate()`；
  `interface_retry.go`:219-340 的循环每轮都跑完整 `update`。Rust 对应改动：`runtime-core::retry`
  去掉 `Wake::Policy` / `LoopHooks::policy_update`，函数改名 `run_tc_interface_update_loop_with_health`；
  `tc::interfaces::LoopChannel` 去掉 `notify_policy`；`tc::monitor` 去掉策略轮与 `{Unknown,Unknown,policy}` 记录，新增
  `refresh_dirty_rule_sets` / `RuleSetRetry::refresh_dirty`（不 Settled 就 notify_update）；ext `interfaces.rs` 的
  `ebpf-policy-wake` 线程改为自己跑刷新，规则集用 `Arc<Mutex<_>>`（= `bypassRuleSetAccess`）与循环共用，
  `policyWarnings` 限流器两边共用。单测见 MIGRATION.md「Q-I」节。
  **PolicyUpdater 对齐（用户 2027-01-01 定案「对齐」，已实现）**：8fcc403 的 `PolicyUpdater`（合并 4 轮、确定性编译错误按
  Settled 不重试、告警 `compile eBPF dynamic policy:` / `update eBPF policy:`）已随 N1c/B3 退役，生产路径是按 scope 的
  `config::bypass_rule_set::BypassRuleSetScopes`（e04d310 inbound_policy.go:147-161 `refreshDirtyRuleSets`：任何错误都
  `needsRetry` 并告警 `refresh <scope>: <err>`（:155-158）；:203-234 `retryRuleSetLocked`：告警 `retry <scope>: <err>`（:224-225），
  只有后端 RequiresRebuild 才 Unrecoverable）。第二十七轮 c3 删除残留的 8fcc403 合并 reconcile 形态
  （`ruleset_retry::{RuleSetRetryState, ReconcileStep, reconcile_policy}`、`tc::monitor::RuleSetRetry`），测试迁移见
  native/concordd/tests/MIGRATION.md 同名节。scope 名按 N4 写 `local.bypass-rule-set` / `shared.bypass-rule-set`
  （docs/ebpf-config.md §3）。
  provider 运行期消失（本项原问题）：钉住版规则集是 `adapter.RuleSet` 引用、构造时解析，运行期不会消失（确认）；
  Rust 宿主 `BypassRuleSetHost::extract_ip_set` 对已不存在的 provider 读作空集（与钉住版「不会发生」的差别仅在 concord
  重载不重建 ext 时可见，推断），按空集刷新，不另加告警（钉住版 :247-249 只在 startup 告警）。
- Q-J（默认路由 dump 畸形消息）— **已实现（第五轮）**。参考 sagernet/netlink @b006b90（NetProxy 出货核心的 netlink，
  A/B 两个版本集相同）`nl/nl_linux.go`:900-920（`ParseRouteAttr`）、:808-810（每个数据报一份 `rb2`，消息 `Data` 的容量到数据报尾）、
  `route_linux.go`:1060-1075 / :1115-1310（`RouteListFiltered` + `deserializeRoute`）、`rule_linux.go`:213-276、`rule.go`:50-60。
  决定与理由（用户定案「行为必须一样」，Go 会 panic 的地方没法照搬崩溃，统一改为整张表失败）：
  1. 属性头 `Len < 4` 或 `> 剩余长度` → 整张表 `EINVAL`（"invalid argument"），走 sing-tun「list routes/list rules: invalid argument」
     → check interface + 1 秒重查 + 保留旧接口。剩余不足 4 字节的尾巴忽略（:901）。属性类型不再按 0x3fff 掩码（Go 不掩码）。
  2. 最后一个属性按 4 对齐后越过消息尾：Go `b = b[alen:]` 的下界按 len 检查，**panic**（第四轮记成「读到后续字节」是错的，已更正）。
     Rust：整张表失败（`Malformed::GoPanic`，文案 `malformed netlink message: ...`）。理由：Go 这次查询拿不到任何路由，Rust 不崩溃时
     最接近的可观察行为就是本次查询失败、保留旧接口、1 秒后重查。
  3. `RTA_OIF`/`RTA_TABLE`/`RTA_IIF`/`RTA_PRIORITY`/`RTA_FLOW`、各 u32 metric、规则的 `FRA_TABLE`/`FRA_FWMASK` 等值不足：Go
     `Value[0:n]` 按容量读到同一数据报里后面的字节（padding、下一个属性、下一条消息）——Rust 现在直接在接收缓冲里解码
     （`GoBytes`），读法相同；超出数据报尾 Go panic → 同第 2 条整表失败。
  4. 克隆路由先按 rtmsg 跳过、不解析属性（:1061-1064）；带表过滤时其他表的路由照样解码，畸形就整表失败（:1065-1074）。
  5. `RTA_MULTIPATH`：剩余 < 8 或 `rtnh_len` 超过剩余 → `lack of bytes`；`rtnh_len < 8` Go panic → 整表失败；下一跳按**不对齐**的
     `rtnh_len` 前进（:1225，原 Rust 按对齐长度，已改）；下一跳内属性走 `ParseRouteAttr`。
  6. `RTA_VIA` 按 `Via.Decode` 报错（原文案）；非 MPLS 族出现 `RTA_NEWDST` Go 对 nil `Destination` 调 Decode panic → 整表失败；
     `RTA_METRICS` 走 `ParseRouteAttr`；`RTA_ENCAP`+`RTA_ENCAP_TYPE` 都非空时读 `ENCAP_TYPE[0:2]`。
  7. 规则：rtmsg 不足 12 字节 Go panic → 整表失败；`FRA_UID_RANGE` 读 `[0:8]`、`FRA_TUN_ID` `[0:8]`、端口范围 `[0:4]`、空
     `FRA_IIFNAME`/`FRA_OIFNAME`/`FRA_IP_PROTO` Go panic；没有 `FRA_TABLE` 时表为 `-1`（`NewRule`，不是 rtmsg 里的表字节）。
  8. **顺带修的确认缺陷**：`probe/src/default_iface.rs` 的 `FRA_FWMASK` 原写成 11（那是 `FRA_FLOW`），应为 16（nl/syscall.go:22、
     linux/fib_rules.h）。原实现在 Android 上永远读不到 netd 的 `fwmark 0x0/0xffff` 规则 → 默认表找不到 → 一直 ErrNoRoute（推断：
     真机上 owned monitor 拿不到默认接口）。
  `RTA_ENCAP` 解码器（N5，fix/n5-encap，已实现）：MPLS（route_linux.go:133-148）、SEG6（:203-223 + nl/seg6_linux.go:78-100）、
  SEG6_LOCAL（:281-312 + :102-123，SRH 错误留到最后返回、后一个 SRH 覆盖）、BPF（:484-524，类型 4 `progs[4]` 越界 Go panic → 整表失败）；
  下一跳只解 MPLS（:1212-1221）；报错文案照 Go，越界处按 Q-J 决定整表失败。单测 `n5_encap_*` 6 条；`goref_qj` 生成器默认带这四类
  （`CK_QJ_ENCAP=0` 关）。
  MPLS 路由（N5，fix/n5-mpls-routes，已实现）：`rule_list`/`route_list` 改为与 sing-tun 相同的一次 FAMILY_ALL（AF_UNSPEC）dump
  （rule_linux.go:201-204 IfInfomsg、route_linux.go:1049-1052 RtMsg；原 Rust 分 AF_INET/AF_INET6 两次，拿不到 AF_MPLS 与组播路由表项），
  AF_MPLS 的 `RTA_DST` 按 route_linux.go:1143-1155 只认恰好一个标签（否则「invalid MPLS RTA_DST」），`Dst` 为空 → 可被
  monitor_linux_default.go / monitor_android.go 当作无目的路由选中（与 Go 同）；`RTA_NEWDST` 在 MPLS 族照旧不报错。单测 `n5_mpls_*`、
  `n5_family_all_requests`。登记（推断等价，未实现）：Go 请求里的表过滤（prepareRouteReq :878-887）只在严格校验 dump 里生效，默认 dump
  内核忽略，故未加。非 Android 路径（fix/n5-linux-route-stop，已实现）：`RouteListFilteredIter` 的回调在第一条可用的 main 表默认路由处
  返回 false，dump 就此结束、后面的消息不再解码（monitor_linux_default.go:15-26、route_linux.go:1107、nl_linux.go:598-601）；
  Rust `main_route_list` 同样停止。单测 `n5_linux_default_route_stops_the_dump`。
  分帧（N5，fix/n5-qj-framing，已实现）：`default_iface` 的 rule/route dump 改按 Go `syscall.ParseNetlinkMessage`
  （syscall/netlink_linux.go:125-146：按**对齐**长度判越界 → 整个数据报 EINVAL，不足 16 字节的尾巴忽略）与 sagernet/netlink
  b006b90 `ExecuteIter`（nl/nl_linux.go:542-606）：数据报 < 16 字节「Got short response from netlink」（:803-805）；发送方 portid 非 0
  「Wrong sender portid N, expected 0」；Seq 不符「Wrong Seq nr N, expected M」；portid 不符跳过；NLMSG_DONE / NLMSG_ERROR 读
  `Data[0:4]`，0 结束（ack 也结束，原 Rust 继续读）、非 0 为 `syscall.Errno(-errno)`（Go 文案表，go_errno.rs，原 Rust 把带错误的
  DONE 当成功），echo 之后的 NLMSGERR_ATTR_MSG 追加「: msg」，越界处 Go panic → 整表失败；resType 不符先跳过，再看 NLM_F_MULTI，
  没有就结束。路由走 `ExecuteIter(.., 0, f)`（route_linux.go:1059，所有类型都解码，第一处解码错即停），规则走 `Execute(RTM_NEWRULE)`
  （rule_linux.go:206-218，整个 dump 收完再解码）。单测 `n5_*` 17 条。`request_messages`（sing-ebpf 预检的 LinkList 等，
  vishvananda/netlink）不在本项。
  单测：`probe/src/default_iface.rs` `qj_*` 共 26 个（每个注上游行号）。
  9. **差分（第七轮 verify-3）**：`probe/tests/goref_qj.rs` 把随机 rule/route dump（各种属性类型、长短/未对齐长度、multipath、
     metrics、克隆路由、截断 rtmsg）同时喂给仓库外的 Go 驱动（sagernet/netlink b006b90 真 `RuleList(FAMILY_ALL)` /
     `RouteListFiltered(FAMILY_ALL, {Table}, RT_FILTER_TABLE)`，只替换 socket 收发）与 `decode_dump`（`rule_list`/`route_list`
     的同一套分帧与解码）。找到并修正一处（确认）：`RTAX_CC_ALGO`（16）的值 Go 用 `nl.BytesToString` 截到第一个 NUL
     （route_linux.go:1291-1292、nl/nl_linux.go:870-873），值里没有 NUL（含空值）时 Go panic → 按本决定整表失败；原单测把空值当
     「可以」是错的，已改。修后 5 个种子各 20000 个 dump 0 差异。差分不覆盖上面「未移植」三项（生成器只出 AF_INET/AF_INET6 路由、
     不出未移植的 ENCAP 类型（`CK_QJ_ENCAP=1` 可打开）、分帧全部规整）。

### 推断差异复核（2026-12-30 第三轮，对照钉住版）

- freelru `UpdateLifetime` 计 Inserts — **确认差异，已对齐**：sing@36ef201 `contrab/freelru/lru.go`:754 成功更新时
  `lru.metrics.Inserts++`；Rust `udp-nat/src/lru.rs::update_lifetime` 原来不计。现成功时 `inserts += 1`，单测
  `update_lifetime_counts_an_insert`。理由：用户定案行为一致（计数口径）。
- udp-timeout 整数秒溢出 — **确认差异，已对齐**：reF1nd/sing-box beta.6-reF1nd.1 `option/inbound.go`:157-163
  `time.Second * time.Duration(valueNumber)` 为 int64 乘法，溢出回绕；Rust `config/src/options.rs::UdpTimeoutCompat`
  原用 `saturating_mul`，改 `wrapping_mul`（回绕后多为负值，随后被 inbound.rs「至少 5s」下界拒绝，与 Go 同路径）。
  单测 `udp_timeout_seconds_wrap_like_go`。freelru `expireAt` 的毫秒加法在 Go Duration 值域内不会溢出（推断：
  now≈1.8e12 ms + 最大 9.2e12 ms ≪ i64），Rust 的 saturating_add 只在不可达区间与 Go 不同，不改。
- D1 `udp_client_state.go` — **已对齐（第五轮）**。决定：删掉 Rust `udp-nat/src/client_state.rs` 的表级
  `bind_tc_assignment`（两轮重试 + 失败时 `delete_if_unowned_empty`）与 `delete_if_unowned_empty`。参考：钉住版
  reF1nd/sing-box beta.6-reF1nd.1 `protocol/ebpf/tc_connection.go`:135-139 只 `loadOrCreate` 后调一次 state 级
  `bindTCAssignment`（udp_client_state.go:297），失败只告警丢包、不删状态、不重试；表级包装与 `deleteIfUnownedEmpty`
  只在 8fcc403（:319-355）。理由：用户定案行为一致。退役测试（钉住版没有 udp_client_state_test.go）：parity C7、C8、
  `test_udp_client_table_initial_bind_failure_cleans_up_unowned_state`，登记在 native/concordd/tests/MIGRATION.md「D1」；新单测
  `d1_closed_state_bind_is_reported_once`、`d1_failed_first_bind_keeps_the_created_state`。`config::udp_session::remove_if`
  现无调用方（保留，推断随 janitor 对齐再定）。
- D1 `udp_nat.go` `waitPacket` — **已对齐（第五轮）**。决定：`UdpNatConn::read_packet()` / `read_packets(n)` 去掉单次 deadline
  参数，只看 `set_read_deadline`：先查 deadline、再出队、空队列等包/关闭/deadline（钉住版 udp_nat.go:422-443，无
  `ReadPacketContext`）；新增 `read_packet_into`（:614-626 `ReadPacket`：缓冲满 → `io.ErrShortBuffer` 且丢包，否则拷能放下的
  部分）。单测 `d1_wait_packet_checks_the_deadline_before_the_queue`、`d1_wait_packet_after_close_is_closed`、
  `d1_read_packet_short_buffer`；原 `read_deadlines_and_close_wake_readers` 改用连接 deadline。

### B8：源 MAC 不规范化（第五轮，netproxy）

- 决定：`config/src/policy.rs::compile_scope_policy` 去掉 `canonicalize_mac_addresses`（排序 + 去重），源 MAC 按规则顺序原样追加、
  保留重复。参考：CHIZI-0618/sing-ebpf @57b271b `internal/core/policy_compiler.go`:128-137（无 `canonicalizeMACAddresses`，
  该函数只在 c897f17 :140-141）；图容量按原长度（`policy_runtime.go`:335-340 `sourceMACMapCapacity`）。理由：用户定案 1、2
  （docs/port-baseline-diff.md B8，verify-6）。单测 `b8_source_macs_keep_rule_order_and_duplicates`。
- 未动（登记）：`action_policy.rs` 的 fingerprint `canonical_macs` 属 B4（pre_match/fingerprint 整体退役）；`tc/src/policy_update.rs`
  的 `canonical_macs` 属 c897f17 `UpdatePolicy`（B1/B7，钉住版没有运行期整体策略更新）。

## N1-b / d6 / d7（netproxy）：已定（用户 2026-12-31 拍板）

- N1-b：方案③。决定：gen 生成时按 NetProxy inbound/ebpf.go:29-31 查 EBPF_LOCAL_CGROUP_PATH（非空须以 / 开头且本机数据平面为 cgroup，空数据平面按 :95-100 视为 socket_assign），报原文「本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面」；面板 API 不查（该键面板不能编辑）；不改 settings.def。实现 settings.rs `validate_ebpf_for_gen`，gen.rs `eb_check_settings`。
- d6：决定：面板保存设置时，若改到 regen 键，先把写入套到候选 settings 文件、完整生成并跑核心 `concord -t --android`，失败不保存并返回错误。参考 NetProxy 保存流程 host/config.go:169-197（候选临时文件 → validateInboundTree = Prepare + `sing-box check`，config_validation.go:20-41、lifecycle_process.go:32-40 → 才 rename）。理由：单键合法的值仍可能让生成（Root/分应用冲突、cgroup 路径）或核心失败，以前会先保存再 apply 失败，settings.ini 与运行配置不一致。只改非 regen 键不检查（生成不读它们）。检查期间 gen 不改 run/mode.json、已存在的 kite-bypass.txt 不重写（推断无其他依赖 settings 的副作用）。
- d7：决定：EBPF_LOCAL_INCLUDE_ANDROID_USER 每项 0..=42948（(2³²−2−99999)/100000，sing-box protocol/ebpf/config.go:181-185），超出报 `invalid include-android-user: <值>`（docs/ebpf-config.md:115）；非整数仍报 kite 文本；面板 API 与 gen 都查；应用名单「用户ID:包名」≤21473 不变（§109）。

## F1b（第十三轮跟进）：非 fake-ip DNS 且 EBPF_FAKEIP_ICMP=reply 时 gen 是否提前报错：已定

- 决定：gen（concordd）**不**提前报错，也不加 WARN；照常写 `fakeip-icmp: reply`，由核心报错。
- NetProxy 引用：NetProxy dfa0788 宿主只查取值，`src/netproxyd/internal/inbound/ebpf.go`:21-23（非 off/reply 报
  `ebpf.fakeip_icmp_invalid`「FakeIP ICMP 模式只能是 off 或 reply」，concordd `settings.rs` 已同文案）；是否有 FakeIP 段不在宿主判断，
  交给核心：sing-box e04d310 `protocol/ebpf/inbound.go`:369-375 只从 DNS 真正运行的 FakeIP transport 取段，:379-383 →
  `config.go`:240-241 无段即 `fakeip_icmp=reply requires a FakeIP range to be configured (dns fakeip transport)`。NetProxy 保存设置时
  `host/config_validation.go`:20-41 跑 `sing-box check`（box.New 即构造入站），所以这个错误在保存时就出来，不靠宿主预查。
- 理由：
  1. 「核心缺省 v4 段」已在核心侧修掉（确认）：`native/core-patches/0002-listener-factory-engine-hooks.patch`
     `listener_fake_ip_ranges`（6c6870e，已在 batch76b）只在 `dns.enable` 且 `enhanced-mode: fake-ip` 时把段交给扩展监听器，
     redir-host / normal / DNS 关闭一律 `(None, None)`，不再因 `fake-ip-range` 有缺省值而放过；随后
     `core-ebpf/config/src/factory.rs::parse_listener` → `inbound.rs`:241 `validate_fakeip_icmp`（`config.rs`:278-280）报
     `fakeip-icmp=reply requires a FakeIP range to be configured (dns.fake-ip-range)`（单测 `factory.rs::profile_values_reach_new_inbound`）。
  2. 报错时机与 NetProxy 对齐（推断 `concord -t` 走同一加载路径：patch 0002 把监听器解析放进 `load_raw`）：面板改 regen 键（含
     `EBPF_FAKEIP_ICMP`、`SUB_DNS`）时 d6 `service check-settings` 先 gen 再 `concord -t -c … --android`，失败不保存、返回核心原文；
     订阅自带 dns 块变成非 fake-ip 之类不经面板的变化，则在启动时由核心报同一句并记入 last_error。
  3. gen 自己判断要复刻核心的 DNS 生效规则（`SUB_DNS=1` 用订阅 dns 块、`dns.enable`、`enhanced-mode` 缺省 redir-host、
     `dns.ipv6` 决定 v6 段），两处判断会漂移；NetProxy 宿主同样不做。
- 不改代码，无新单测（既有覆盖：核心 `factory.rs::profile_values_reach_new_inbound`、patch 0002
  `listener_fake_ip_ranges_follow_the_running_pools`、`config.rs` validate_fakeip_icmp 表驱动用例）。

## F1c（第十三轮跟进）：放行的 IPv6 进 concord6 被静默丢弃，要不要回 ICMPv6 unreachable：已定（不回）

- 现象（推断，按代码）：`local.fake6` 在无真实 IPv6 的网络上加 `default dev concord6 src <fake6> metric 4096`
  （`core_ebpf_tc::fake6_runtime` F5）。cgroup 平面下被接管的 IPv6 在 connect()/sendmsg() 就已改写、不走这条路由；
  策略放行（不接管）的 IPv6 则按这条路由进 dummy，被内核静默丢弃，TCP 要等到应用自己的超时（socket_assign 平面下
  concord6 上的 local egress 程序放行的包同样进 dummy）。
- 决定：不回 ICMPv6 目的不可达，维持 Q6「BPF 无 fake6 逻辑、未接管的 fake6 流量进 dummy 自然丢弃」。
- NetProxy / sing-ebpf 引用（确认，grep 钉住版）：NetProxy dfa0788 没有 fake6，也没有任何生成 ICMP/ICMPv6 不可达的代码
  （`src/` 无 unreachable/prohibit/blackhole）；sing-ebpf 57b271b 唯一的 ICMP 程序 `native/icmp_echo_reply.bpf.c` 只把
  FakeIP 目的的 echo request（:344 type 128）改写成 echo reply（:431 type 129），不产生目的不可达；`runtime/localnet_restore.go`:37
  的 `RTN_UNREACHABLE` 是 route_localnet 恢复记录，不承载流量。无可对照的上游行为。
- 理由：
  1. 回 ICMPv6 只能三种做法，都不可取：(a) 在 concord6 egress/BPF 里造 ICMPv6 dest-unreach —— 违反 Q6（上游程序逐文件照搬、
     不为 fake6 改）；(b) ip6tables `REJECT` —— 项目禁用 iptables；(c) 把假默认路由换成 `unreachable` 类型 —— connect() 立即
     ENETUNREACH 虽然快，但 fake6 的前提（应用看到可用的 IPv6 路由，如 bionic 对 2000:: 的 UDP connect 探测）随之失效（推断），
     等于关掉 fake6。
  2. 实际影响小（推断）：缺省 `FAKE6_PREFER=ipv4`（`fd00:c0c0::1`，ULA），按 RFC 6724 ULA 源对全局目的地输给 IPv4，双栈站点走
     IPv4，不会进 concord6；会进 concord6 又被放行的只有纯 IPv6 目的地，这类目的地在无真实 IPv6 的网络上本来就不通，差别只是
     失败快慢。`FAKE6_PREFER=ipv6` 时应用优先 IPv6，放行流量受影响更明显，属用户主动选择。
- 方案（留给后续，不在本轮做）：`files/scripts/settings.def`:106-107 `IPV6_FAKE` 注释「IPv6 the core would not get fails fast
  and apps fall back to IPv4」是 kited 时代（ip6tables 兜底）的说法，现与行为不符，应改成「放行的 IPv6 会超时，双栈站点在
  FAKE6_PREFER=ipv4 下本就走 IPv4」；改 settings.def 要同步 `tests/entries/golden.txt` 的 settings.def 哈希（含 tests/entries.sh
  set_ini 派生行），单独一个小提交、跑含 build 的 run。面板「虚拟 IPv6」说明如有同样措辞一并改（待查）。
- 不改代码，无新单测。

## F1d（r11 真机跟进）：核心自己连 IPv6 节点走进 concord6 假路由：已定（核心出站不走 concord6，专用表 + 规则）

- 现象（确认，按代码；ck33 调查）：fake6 原先在每个无真实 IPv6 的网络表里加
  `default dev concord6 src <fake6> metric 4096`。核心出站套接字只打 routing-mark（ROUTING_MARK|0x20000 = 0x2020000，
  低 16 位 netId = 0），走 netd 默认网络规则（Android 13 RULE_PRIORITY_DEFAULT_NETWORK 31000）进默认网络的表，
  命中 concord6 默认路由；concord6 上的 local egress 程序对核心自身套接字放行，包进 dummy 被丢。结果是开了假 IPv6 后
  IPv6 节点超时 / 报 EPERM（EPERM 来源推断在主机侧出站过滤），不开时是内核立即 ENETUNREACH。F1c 只讨论了应用放行的 IPv6。
- 决定：核心自身的出站一律不走 concord6。假默认路由改放专用表 `FAKE6_TABLE`（0xc0c6），加 IPv6 规则
  `not fwmark <核心 mark>/<核心 mark> lookup FAKE6_TABLE`，优先级 = 最后一条（优先级数值最大的）非 fake6 `unreachable`
  规则 − 1（netd 兜底 32000 → 31999），没有则 32768（main 32766、default 32767 之后）；核心 mark 由 concordd 投影为
  listener `local.fake6-core-mark`（= profile 的 routing-mark）。关闭时先删规则（链路已不在也删），再删路由与链路；
  切网 / 重启时旧版本留在各网络表里的 concord6 默认路由一并删掉，优先级或 mark 不对的旧规则换成新的。
- NetProxy 引用（确认）：NetProxy dfa0788 没有 fake6（`src/` 下无 fake6；ext/src/fake6.rs:6 记录），eBPF 模式下核心出站
  完全按内核路由走（host/config_validation.go:94-110 只在 TUN 时要求 auto_detect_interface / default_interface），v6-less
  网络上核心连 IPv6 就是 ENETUNREACH 快速失败。
- netd 规则优先级（确认：android.googlesource.com platform/system/netd android13-release server/RouteController.h）：
  VPN_OVERRIDE_SYSTEM 10000、VPN_OVERRIDE_OIF 11000、VPN_OUTPUT_TO_LOCAL 12000、SECURE_VPN 13000、PROHIBIT_NON_VPN 14000、
  UID_EXPLICIT_NETWORK 15000、EXPLICIT_NETWORK 16000、OUTPUT_INTERFACE 17000、LEGACY_SYSTEM 18000、LEGACY_NETWORK 19000、
  LOCAL_NETWORK 20000、TETHERING 21000、UID_IMPLICIT_NETWORK 22000、IMPLICIT_NETWORK 23000、
  BYPASSABLE_VPN_NO_LOCAL_EXCLUSION 24000、UID_LOCAL_ROUTES 25000、LOCAL_ROUTES 26000、BYPASSABLE_VPN_LOCAL_EXCLUSION 27000、
  VPN_FALLTHROUGH 28000、UID_DEFAULT_NETWORK 29000、UID_DEFAULT_UNREACHABLE 30000、DEFAULT_NETWORK 31000、UNREACHABLE 32000。
  31999 排在全部 VPN / explicit / local / tethering / 默认网络规则之后，所以：有真实 IPv6 的网络（任一规则查到的表有 IPv6
  路由）照旧走真实路由；没有时应用落到专用表（同以前）；显式绑定某网络的应用套接字查不到路由时同样落到专用表（以前是该网络
  表里的假路由，行为相同）；UID_DEFAULT_UNREACHABLE（30000，unreachable 类型）先命中的 uid 不变。
- 理由：
  1. fake6 是 kite 唯一扩展（Q6），作用对象是「应用看到可用的 IPv6」，不是核心；让核心回到与 NetProxy 一致是扩展不改上游语义的
     最小做法。BPF 不动（符合 Q6），只改内核路由层。
  2. 规则不能同时写 `iif lo`：FIB_RULE_INVERT 取反的是整条规则的全部条件（内核 fib_rules.c fib_rule_match 末尾
     `(rule->flags & FIB_RULE_INVERT) ? !ret : ret`，推断按 v5.15 源码），`not iif lo fwmark` 会变成「非本机或未标记」。
     所以转发流量（网络共享）无 IPv6 时也落到专用表；以前网络共享规则查上游网络表，那里同样有假路由，行为基本不变（推断）。
  3. mask 用核心 mark 本身（含 0x20000 protect 位），只有同时带 ROUTING_MARK 位与 protect 位的套接字被排除；只带 protect
     位的 VPN / 系统套接字照旧能用假 IPv6。第三方 VPN 不支持 IPv6 时 Android 在其表里加 `unreachable ::/0`（Vpn.java，推断），
     在 13000 就命中，不会到 31999（以前旧实现可能把假路由加进 VPN 的表，现已不会）。
  4. 备选 `not uidrange 0-0`（不用改配置）会把所有 root 进程和转发流量（flowi uid 0）都排除，不采用；在 ext SocketHook 里拒绝
     AF_INET6 出站拿不到目的地址、会误伤双栈 UDP 与局域网 ULA，不采用。
- 单测：`core_ebpf_tc::fake6_runtime_tests` F2b（优先级：netd 布局 31999、只有 uid unreachable 时 29999、纯 Linux 32768、
  fake6 自己的规则不参与、规则匹配）、F4（路由只进专用表、切网不动、旧表路由与错位规则被替换、无 mark 时不带条件、纯 Linux
  32768、错误汇总）、F5 / F5b（路由与规则请求、dump 解码）、F6（先删规则、链路已删也删规则、失败保留状态）、F8（特权 netns：
  未标记查询走 concord6、核心 mark 查询 unreachable、加 netd 式 32000 unreachable 后规则移到 31999、真实 IPv6 优先、关闭删规则）；
  config `inbound.rs fake6_rules`（`fake6-core-mark` 十六进制 / 数字、缺 fake6、为 0）；concordd `gen.rs`
  `gen_device_socket_assign_settings_never_reach_cgroup`（默认 33685504）与 tests/gen 金样 `ebpf-settings`（67239936）。
- 附带：`settings.def` IPV6_FAKE 注释改为新行为（核心 IPv6 不走假路由、IPv6 节点需要真实 IPv6、放行的应用 IPv6 超时），同步
  `files/settings.ini`、tests/settings/*.out 与 tests/entries 金样哈希；面板「虚拟 IPv6」说明加「IPv6 节点需要真实 IPv6 网络」。
  FAKE6_PREFER 只决定假地址，与核心能否连 IPv6 节点无关（调查结论 4，推断）。

## F1e（ck33 数据面审计 DP-2 / DP-4 / DP-5）：fake6 的重算时机、关闭后回调、concord6 丢失：已定

- 现象（确认，按代码；ck33 数据面审计）：DP-2 fake6 只在协调切网回调里重算，默认接口不变时（netd 重建网络表、
  RA 变化、concord6 被删/被 down）不会补；DP-4 回调不检查是否已关闭，关闭与回调并发时可能把旧后端的 egress 程序挂到重载后新建的
  concord6 上；DP-5 reconcile 只用启动时的 ifindex，concord6 丢失后每次只报 WARN、永不恢复。
- 决定：
  1. DP-2：Fake6Resource 自带一个 `core_ebpf_tc::rtnl_monitor::NetworkUpdateMonitor`（与 TC 接口循环同一个 sing-tun 移植，
     link/addr/route，Android 另加 rule 组，1 秒去抖），每次更新调用同一个重算；创建/启动失败只 WARN，协调切网回调照旧。
     自己加删路由/规则/链路会再触发一次，那次重算无事可做（present==wanted、链路健康），不会循环。
  2. DP-4：Fake6State 加 `closed`，close 一开始置位；回调拿锁后先判 closed 直接返回；close 后 attachment 已清空时同时释放旧
     backend（egress = None）。Resource::close 先注销订阅与监视器回调并 join 监视器线程（在 state 锁外），再锁 state 关闭。
  3. DP-5：`Fake6::reconcile` 先读链路与地址，`link_needs_ensure`（不存在 / ifindex 变了 / 没 up / 假地址不在）为真就重跑
     `ensure_link`，再按新 ifindex 补路由与规则；egress 的 refresh 已按 ifindex 变化重挂。已关闭（index=None）时不重建。
- 引用：NetProxy dfa0788 没有 fake6（无对照）；重算触发照 sing-tun @6aa3075 monitor_linux.go（`NetworkUpdateMonitor`，
  loopUpdate 1 秒）与 sing-box e04d310 route/network.go:132-153 的监视器用法；关闭后回调直接返回照 ext/src/interfaces.rs
  回调先查 `is_cancelled()`（sing-box interface_events.go stop 先清状态再注销，port-review E6）。kited r9 的 fake6 也是由自己的
  网络事件驱动（fake6_runtime.rs 头注释）。
- 理由：fake6 的正确性取决于路由表与链路的实际状态，而不只是默认接口；事件驱动 + 幂等重算是最小且不改 BPF 的做法。
  DP-1（reset_network 接线）由 fix/dp1-reset-network 另做，本节不涉及。
- 单测：tc `fake6_runtime_tests` F9（`link_needs_ensure` 四种情况、down 后修复、删除后重建、健康时无动作、关闭后不重建、重建失败
  报错）、F8 特权 netns 增加 down / 删除后重算修复；ext `fake6::tests::network_update_after_close_does_nothing`。


## 2027-01-02 静态审查（问题 7、13、14）：fake6 关闭只删自己的、规则 dump 头长、与 DP-1 的监视器重复

- 问题 7（确认，按代码）：`Fake6::close` 删掉 FAKE6_TABLE 里所有规则、按名字找 concord6 删路由和链路；重载时新 listener 先起、
  旧的后关，旧的会删掉新 listener 的规则（另一个核心 mark）和新 listener 重建的 concord6（另一个 ifindex）。
  决定：close 只删与自己精确匹配的规则（上次 reconcile 装上的那条 `Fake6::rule`，加上按当前 dump 与自己核心 mark 算出的
  `Fake6Rule::wanted`，用 `Fake6Rule::matches` 比较），FAKE6_TABLE 里别的形状不碰；删路由与链路前核对 concord6 的 ifindex
  等于自己记下的 `self.index`，不等（或已没有、或自己从未建过）就视为自己的已随链路消失，只清状态。
  参照 NetProxy dfa0788 `src/netproxyd/internal/host/google_firewall.go:232-275`（`repairGoogleFirewall` 先 `-S` 列规则，只删
  `isGoogleFirewallRule` 精确匹配的，注释「unfamiliar rule shapes must remain untouched」）。
  未解决（推断）：新旧 listener 核心 mark 相同（常见的同配置重载）时两边的规则是内核里同一条、链路也是被新 listener 接管的同一个
  ifindex，旧的关闭仍会删掉；新 listener 的 fake6 监视器在 link 事件（及 Android 的 rule 事件）后 1 秒内 reconcile 补回
  （F4 / F9），非 Android 的 Linux 上规则被删不会触发重算，要等下一次网络事件。彻底解决需进程内按规则 / ifindex 记引用，另议。
- 问题 13（确认，按代码）：fake6 的 RTM_GETRULE dump 头原用 `IFINFOMSG_LEN`（16）；规则请求的固定头是 `struct fib_rule_hdr`
  （12，`FIB_RULE_HDR_LEN`），内核在 NETLINK_GET_STRICT_CHK 套接字上会把多出的 4 字节当「header 后的非法数据」拒绝，普通套接字忽略。
  改为 `fake6_rule_dump_header()`（12 字节，只填 family）。NetProxy dfa0788 无 fake6；它的规则 dump
  （`src/netproxyd/internal/worker/network_route_unix.go:36` `handle.RuleList`）经 sagernet/netlink `RuleListFiltered`
  （rule_linux.go:201-204）发的是 ifinfomsg、非 strict 套接字——这里不照搬，按内核 UAPI；TC 策略规则 dump（routing_netlink.rs NL4）
  保持上游形状不动。
- 问题 14（确认，按代码；不改代码）：本分支 `Fake6Resource` 自建一个 `NetworkUpdateMonitor`（DP-2），fix/dp1-reset-network 把
  网络 / 默认接口监视器提到 listener 级（`StartState::listener_network()`）。两分支都合入后同一 listener 会有两个 rtnl 监视器，
  一次网络变化 fake6 会被重算两次（第二次无事可做，但多一份 netlink 套接字和线程）。两分支未合并前无法在单分支修。
  待办：**合入 dp1 后 Fake6Resource 改用 `StartState::listener_network()` 的 `NetworkUpdateMonitor`**（注册 / 注销回调，不自建、不自己 close），
  并删掉 `start_fake6_monitor`（listener 级监视器是同一个 `NetworkUpdateMonitor`，Android 上同样订阅 rule 组，`network_groups(android)`）。
- 单测：tc `fake6_runtime_tests` `f6_p7_close_leaves_what_is_not_ours`、`f6_p7_close_removes_the_recorded_rule_after_the_priority_moved`、
  `f6b_p13_rule_dump_header_is_a_fib_rule_hdr`；FakeKernel 的 `rule_del` 改为按整条规则（优先级 + 选择器 + 表）删，与内核一致。

## DP-3 / API-4（第十四轮修复）：Wi-Fi 策略的出口判定与失败重试：已定（按 NetProxy）

- DP-3 决定：`wifipolicy::rtnl::pick_uplink` 逐条移植 NetProxy dfa0788 `src/netproxyd/internal/worker/network_route_unix.go:36-88`
  `ReadActiveNetworkInterface`：两族规则合并按 Priority 稳定排序，逐条试 `fwmark 0x0/0xffff` 默认网络规则的表（:43-54）；
  表内两族默认路由（dst_len 0）按 Priority（RTA_PRIORITY）稳定排序（:66），跳过无出接口、链路不存在、名称为空、未 up、
  `tun`/`tuntap`/`wireguard`（IFLA_LINKINFO/IFLA_INFO_KIND）、loopback（:71-84）。kite 额外：排除 concord6（核心的 fake6 dummy）
  和 `sbt` + 8 位小写十六进制的投递接口（同 core-ebpf probe `is_tc_delivery_interface`；concordd 不依赖该 crate，按同规则在本地实现）；
  保留原有的 uid range / oif / 保留表过滤与「没有默认网络规则就用 main 表」（NetProxy Linux 分支只看表 254，:48-51），
  保留只认 unicast 默认路由（blackhole/unreachable 默认路由本就没有可用出接口）。
  理由：Android 13 起 Wi-Fi 也有 clat，IPv6-only Wi-Fi 的网络表里 IPv4 默认路由出口是 tun 设备 `v4-wlan0`，旧代码取第一条
  IPv4 默认路由，Wi-Fi 被当成「非 Wi-Fi」（审计 ck33 DP-3）。单测：`uplink_464xlat_wifi_is_wlan0`、
  `uplink_skips_unusable_links_and_sorts_routes`、`uplink_tables_in_rule_order`、`rtnl_link_and_route_parse`。
- API-4 决定：`evaluate` 在状态锁 60 秒仍拿不到、或 `mode::switch` 失败时返回「未完成」，策略线程记待判定（`Pending`），
  事件循环的 poll 改用有限超时到期重试；退避照 NetProxy `worker/worker.go:25-26` 瞬时失败 `workerTransientRetryBase` 1 分钟、
  `workerTransientRetryMax` 1 小时与 `workerRetryDelay`（:330-350，每次翻倍、封顶）；NetProxy 对 `subscription.busy` /
  `runtime_sync_failed` 归为瞬时失败按退避重试而不丢弃（:297-330、:365）。状态锁忙（`Outcome::LockBusy`）的重试只重新判定、判定变了才切换；
  只有 `mode::switch` 失败（`Outcome::SwitchFailed`，记在 `Pending::switch`）才在判定未变时再调一次切换，`Settled` 才清除
  （fix14 #6，NetProxy host/network.go:35-41 先取锁、锁错即返回且未应用任何东西；worker/network.go:176-189 评估出错只是
  不推进 lastEvaluatedState，下一次事件再评估）；第一次判定未完成时保留「未知网络按默认模式」的首轮语义直到完成。网络事件 / 设置变化
  仍立即判定，不等退避。理由：旧代码放弃后要等下一次 netlink 事件，出站模式可能一直错（审计 ck32 API-4）；锁忙时还没碰到运行时，
  不能当成运行时失败去重切（否则每个事件都白跑一次 `service apply`）。
  单测：`retry_backoff_like_netproxy`、`evaluate_retry_settles_and_clears_the_failure_note`、`lock_busy_retries_the_judgment_not_the_switch`、
  `lock_busy_pass_is_lock_busy`。
- bughunt2 #3 决定（订阅先于判定、失败订阅退避重试）：策略线程先打开 rtnetlink 与 nl80211（mlme）事件订阅，再做判定；策略开着时
  两个订阅常驻，不再每轮判定后重建。订阅失败、或读取时出现 EAGAIN / ENOBUFS / EINTR 以外的错误（断开），按 1 秒起、每次翻倍、
  最长 30 秒退避重新订阅，一个订阅存活满 30 秒后退避归 1 秒；每个新建成功的订阅补一次判定（断开期间的变化没听到）。一串失败只记
  一次日志、恢复记一次。关闭策略时关掉两个订阅，下次开启从头来；待判定的重试有自己的到期时间，订阅重试唤醒 poll 不会提前判定。
  参考 NetProxy dfa0788 `src/netproxyd/internal/worker/network.go`：:103-107 先启动事件源、:154 才做第一次评估；:194-219
  `runNetworkEventSource` 事件源失败或结束时 1 秒起翻倍重试、封顶 `networkEventRetryInterval`（30 秒，:16），运行满该时长归位；
  `worker/network_events_unix.go:100` 订阅成功后立即 notify 一次。理由：先判定后订阅时，两者之间的链路 / 路由 / SSID 变化要等下一条
  无关事件才被发现；订阅失败以前只记日志、从不重试，策略对网络变化一直失聪直到设置改动。单测：`subscription_backoff_like_netproxy`、
  `subscribe_before_judging_and_retry_a_failed_subscription`。

## B4（r12 bughunt）：Wi-Fi 策略事件合并没有总时长上限：已定（4 秒上限，与 NetProxy 有意不同）

- 问题（推断，r12-bughunt）：`wifipolicy.rs` 线程收到 rtnetlink / nl80211 事件后「读完、再等 800 ms，期间又有事件就继续」，只有连续
  800 ms 没有事件才判定。事件一直比 800 ms 密（RA / 地址频繁变化、VPN 或热点抖动、扫描时的 MLME 事件）就一直不判定，挂着的
  重试（retry_at 在合并之后才检查）也一直不跑。
- 决定：合并窗口从第一条事件起最多 4 秒（`SETTLE_MAX`）；每次等待取 800 ms（`SETTLE_MS`）与窗口剩余时间的较小者，到 4 秒时读完已到
  的事件就强制判定一次（`settle_wait_ms` / `settle`）。安静 800 ms 仍照旧提前结束。
- 参考 NetProxy（dfa0788 `src/netproxyd/internal/worker/network.go`，确认）：事件去抖是 1 秒的尾随定时器
  （`networkDebounceInterval` :15；`scheduleEvaluation` :137-142 每来一条事件就停掉旧定时器、重新计 1 秒；:161-162 事件分支调用它；
  :163-166 定时器到点才 `startEvaluation`），同样没有总时长上限。所以 NetProxy 没有可照搬的上限逻辑，这里是有意不同（用户定案
  4 秒上限）。
- 理由：
  1. 判定只读路由规则 / 表与 Wi-Fi 状态，多判一次的代价是一次 dump 和（判定变化时）一次模式切换；永远不判定则策略失效、重试不跑，
     代价更大。
  2. 4 秒远长于一次连接的事件串（几百毫秒），正常连接时行为不变；上限只在事件持续不断时起作用，此时每 4 秒最多判定一次，不会
     因事件风暴频繁切换。
  3. 窗口剩余时间参与等待计算，到点不会多等一个 800 ms。
- 单测（注入时钟）：`wifipolicy.rs` `settle_waits_for_quiet_but_never_past_its_limit`、`settle_ends_a_burst_that_goes_quiet`、
  `settle_judges_at_its_limit_while_events_never_stop`（每 250 / 300 / 1 ms 一条事件持续一小时，均在 4 秒判定）。

## B1（r12 bughunt）：模块升级安装超时 / 失败后核心停着无人恢复：已定（concordd 侧兜底）

- 问题（确认，r12-bughunt）：`update.rs` 的安装器运行超过 `CONCORDD_LIMIT_INSTALL`（默认 300 s）时，`run_limited` 对整个进程组
  kill -9，`customize.sh` 一并被杀，它末尾的 `restore`（升级前在跑的核心再 `service start`）不会执行；核心可能停着，job 只写
  「安装超时」，不说核心状态。
- 决定：concordd 的升级流程在拿到状态锁后、运行安装器前记下核心是否在跑（`fetch::core_running`，与 `customize.sh` 的 `pidof`
  同义）。安装器超时或以非 0 结束时，仍在锁内：原来在跑、现在没跑就补一次 `service start`（`Limit::Start`，`CONCORD_LOCKED`
  传给它，沿用锁持有者），结束后再看核心是否在跑。job 结果（面板显示的 message）在原来的「安装超时 / 安装失败：…」后写明核心
  状态：「核心已恢复运行」/「核心仍在运行」/「核心升级前未运行，保持停止」/「核心未能恢复（原因），请在面板手动启动核心」；
  恢复前 job 的 step 为 `restore`。面板等待上限 `UPGRADE_WAIT_MS` 加上这一次启动的 120 s。`customize.sh` 不改。
- 参考 NetProxy（dfa0788 `src/packaging/android/customize.sh`，确认）：`stop_proxy_if_running` :99-111 停服前记
  `PROXY_WAS_RUNNING`（:105-106）；`restore_live_service` :115-128 只在停过服且原来在跑时以 `mode=resume` 启动，并等守护进程
  报就绪才算恢复；热更新成功（:278）和失败（:320-321）都走它，恢复不成记 `service.restore_failed`。
- 理由：
  1. 兜底必须在不会被一起杀掉的一方：安装器整组被 SIGKILL，`customize.sh` 里的 `trap` 收不到 SIGKILL，靠 trap 的方案对超时这个
     场景无效；job 进程本身不在安装器进程组里，安装器结束后仍在、仍持锁，所以由它补启动。
  2. 只在「原来在跑且现在没跑」时启动，照 NetProxy 的 resume 条件；原来就停着的核心不会被升级失败拉起来。
  3. 「恢复」以启动后核心确实在跑为准（NetProxy 等 daemon.pid.ready），`service start` 返回 0 但核心没起来也报未能恢复。
  4. 成功路径不变：安装成功时由 `customize.sh` 的 `restore` 按原状态恢复（`applied_message`）。
- 单测：`update.rs` `failed_install_restores_a_core_that_ran_before`（注入「核心是否在跑」与「启动」两个函数，覆盖未运行 / 仍在跑 /
  恢复成功 / 启动成功但没起来 / 启动失败五种情况）。

## eBPF 诊断结论（diag-fake6-accuracy，2027-01-02）：已定

用户 r11 真机（5.15.119-android13、arm64、本机/共享 socket_assign、IPv6）看到「部分必要检查无法确认，尚不能判断是否可用」，统计 通过 46 / 警告 3 / 失败 0 / 未确认 1，警告是英文原文。

- 机理（确认，按代码）：`concord tools ebpf status` 走 `core_ebpf_tools::SystemTools`，其 `SystemProber` 用 `NoObjects`（`native/core-ebpf/tools/src/lib.rs`:53-55，注释「without eBPF objects until the loader is wired in」），而 `status_options` 固定 `verify_object_load: true`（`native/core-ebpf/config/src/tools.rs`:391）。于是 `probe_selected_object_loads` 必然得到 `ProbeError::other("the eBPF objects are not built into this binary")`，`classify_kernel_probe_error` 把非 errno 错误归为 UNKNOWN、重要度 required → 每台设备都 `inconclusive`、命令退出 1。用户那 1 项未确认就是「selected TC eBPF object」（推断：与统计一致，且 socket_assign 下 `needs_socket_assignment()` 只加这一项对象加载）。
- 这是移植缺口（bug），不是内核问题。上游 sing-box `tools ebpf status` 用真正嵌入的对象加载（NetProxy 通过它得到 `exact_object_load=true` 的真实结论）。修复建议（未做，属核心改动，需单独分支送审）：在 `core-ebpf-tools` 里给 `SystemProber` 接上 `core_ebpf_tc` 的 `AyaTcLoader`（`tc/src/aya_load.rs`:529 已实现 `TcObjectLoader`）实现 `ObjectLoader`；在那之前也可让 `status_options` 在无对象时 `verify_object_load=false`。
- 决定（concordd 格式化层，`src/ebpfview.rs`）：
  1. 结论四种：不可用（有必要项失败）/ 无法确认（必要项查不出，或诊断命令报错而报告解释不了）/ 可用但有注意事项（警告、可选项未确认或假 IPv6 注意事项）/ 可用。NetProxy diagnostic.go FormatProbeOutput 的「部分必要检查无法确认，尚不能判断是否可用」改写为明确的「无法确认：必要检查「<哪几项>」查不出，…；eBPF 能力检查未通过」，未确认的必要项逐项写明是哪项、系统返回什么、怎么自查。API 判定已按 NetProxy 对齐（2027-01-02 审查后修正，原先 inconclusive 回 200 的偏离撤销）：host/ebpf.go:53-55 `probeErr != nil || report.Result != "preflight_passed"` 即 422 `ebpf.unsupported`；concordd 的 `passed` = 无必要项失败 且 无必要项未确认（req_unknown == 0）且 命令错误可由报告解释，不通过时结论文字一定是「不可用」或「无法确认」，不会写「可用」。仅剩的差别（推断，属第 2 条）：核心报告里被 concordd 改判为「需启动验证」/ 已实测通过的必要项不再算未确认，所以这版核心因无内置对象必然给出的 inconclusive 在其余必要项都通过时仍回 200。
  2. 「selected … eBPF object」报「not built into this binary」时列为「需启动验证」，不算必要项未确认（程序类型、各 helper 已在预检里以最小程序实测加载；完整对象加载在启动时由核心真正执行）。
  3. 「TC namespace isolation」：sing-ebpf 对套接字分配**总是**加一条 required WARN（`kernel_probe.go` probeCommonCapabilities，本仓 `kernel_probe.rs` 同处），不做任何检测。它对 socket_assign **是**必要项（私有网络命名空间 + veth 投递），不是无关项；concordd 在预检时实测：/proc/config.gz 的 CONFIG_NET_NS、CONFIG_VETH（读不到时 CONFIG_NET_NS 以 /proc/self/ns/net 是否存在判断），/proc/self/status CapEff 的 CAP_SYS_ADMIN、CAP_NET_ADMIN。任一缺失判失败；都满足判通过；读不到列「需启动验证」并给自查命令。
  4. 「local TC interface」（没传 --local-interface）、「downstream interface」（没配共享网卡名）改为「说明」，不计警告。NetProxy 引用：`src/netproxyd/internal/inbound/diagnostic.go` ProbeOptions.Args 从不传 `--local-interface`（本仓 `ebpfdiag.rs::ProbeOptions::args` 同），所以 NetProxy 上同样每次出现这条 WARN；它描述的是「没有检查」，不是检查结果。
  5. 所有 finding 在 concordd 映射成中文标题 / 说明（不改核心源码）；`every_core_sentence_and_feature_is_translated` 钉住核心每个固定句子都有译文，新句子会让单测失败。
- 假 IPv6 与「IPv6 节点」（用户：「开启假 IPv6 之后要把 IPv6 优先级选出 IPv6 才能使用 IPv6 节点」）：
  - 确认：RFC 6724 §2.1 策略表与安卓 bionic `getaddrinfo.c` `_get_label`/`_get_precedence`（ULA fc00::/7 标签 13、优先级 3；其余全局 IPv6 标签 1、优先级 40；IPv4 映射标签 4、优先级 35）。源地址 fd00:c0c0::1（ULA）对全局 IPv6 目的地标签不匹配（Rule 5），IPv4 源/目的标签匹配 → 双栈目标选 IPv4；源 2001:db8:c0c0::1 标签 1 与全局目的匹配且优先级 40>35 → 选 IPv6。bionic `_have_ipv6` 以 UDP connect 2000:: 判断有无 IPv6，concord6 的默认路由让它成立，与优先级无关。
  - 确认（mihomo `dns/middleware.go` withFakeIP）：fake-ip 模式下没有 `fake-ip-range6` 时 AAAA 返回空。r11 的 integrate 还没合 c3（fake-ip-range6），所以走 fake-ip 的域名应用只拿到 IPv4 假地址；假 IPv6 与「IPv6 优先级」只影响拿到真实 AAAA 的流量（fake-ip-filter 域名、自带 DoH 的应用、IP 字面量）。
  - 推断：本项目里「IPv6 节点」有两种含义。(a) 节点服务器本身是 IPv6 地址：核心自己的连接被自旁路放行，按真实网络路由；在无真实 IPv6 的网络上它走不通，假 IPv6 帮不上（核心出站不经 concord6 接管）。(b) 经节点访问 IPv6 / 双栈目标：应用按上面的 RFC 6724 选地址族，`FAKE6_PREFER=ipv4` 时双栈目标走 IPv4，所以用户观察到「选优先 IPv6 才用上 IPv6」——这是 ULA 的设计后果，按 settings.def:109-112 的注释属预期，不是 bug；诊断现在明确提示。
  - 发现的缺陷（推断，未改）：c3 合入后 fake-ip-range6 取 fc00::/18 起的 ULA 段；目的是 ULA（标签 13、优先级 3）时，无论源是 fd00:c0c0::1 还是 2001:db8:c0c0::1，IPv4（优先级 35）都胜出 → 双栈域名在 fake-ip 下**永远**走 IPv4，「优先 IPv6」失效。修复建议：`FAKE6_PREFER=ipv6` 时 fake-ip-range6 改用非 ULA 段（如 2001:db8 下与 FAKE6_DOC 不重叠的 /18…/96，标签 1、优先级 40 胜 IPv4），或文档说明 fake-ip 下只对纯 IPv6 域名有效。不改默认值。
  - FlClash 对照（推断，未逐行核对源码）：FlClash 的 VpnService 给 TUN 配的 IPv6 也是 ULA（fdfe:dcba:9876::1），同样受 RFC 6724 影响，双栈目标默认走 IPv4；NetProxy dfa0788 没有 fake6（确认，grep 钉住版）。
- 假 IPv6 未投射原因：`settings::fake6_not_projected_reason`（本机路径关闭 / 本机 IPv6 关闭）；`fake6_projected` 改为同时要求 EBPF_LOCAL_IPV6=1（以前 IPV6_FAKE=1 + EBPF_LOCAL_IPV6=0 时状态报 projected:true，但 gen 必然报错）。gen 的 FAKE6_NOT_PROJECTED 警告仍只对本机路径关闭（本机 IPv6 关闭时 gen 直接报错）。
- 核心 IPv6 有效值：`settings::core_ipv6`（gen、`?a=options` 的 `IPV6_EFFECTIVE`/`IPV6_BY_EBPF`、诊断共用）。面板不再自己猜。
- 单测见 tests/MIGRATION.md「diag-fake6-accuracy」。

## N-1 / BUG-8 / API-7（r12 panel-upgrade）：面板模块升级改后台任务、自动更新下载不持锁：已定（按 NetProxy）

- 问题（确认，按代码）：N-1 面板「升级模块」在面板后台里同步跑，后台持状态锁时安装器里 `customize.sh` 的 `service stop` 要等同一把锁，
  等满 120 s 被杀，升级自己把自己锁死；API-7 面板按普通请求等待，升级耗时超过面板等待就报超时，但后台仍在安装；BUG-8 订阅 /
  kite-cn 自动更新在下载期间持状态锁，慢网络下面板的应用、切换模式都被卡住。
- N-1 / API-7 决定：`POST ?a=update&op=module` 只启动后台任务并立即回 202 `{"ok":true,"state":"running"}`；任务是 setsid 的独立进程
  `concordd update module-job`（后台被安装重启也不结束它），进度与结果写 `run/upgrade.json`（步骤 check / download / verify /
  lock / install / restore，结果 ok / error），面板用新接口 `GET ?a=update&op=progress` 轮询到结束（重启间隙读失败会等过去），任务进行中
  再 POST 回 409。下载与校验不持状态锁；校验通过的 zip 才由任务取状态锁（`CONCORD_LOCKED=<任务 pid>` 传给安装器，`customize.sh` 的
  `service stop` 认出锁持有者直接进入），锁在安装器返回后、写结果前释放；任务进程被杀时 api.lock 的 pid 失活按陈旧锁处理。面板最长
  跟随 `UPGRADE_WAIT_MS`（下载 180 s + 安装 300 s + B1 恢复启动 120 s + 余量），任务自身按这些上限结束。结果文案由「重启手机后生效」
  改为「…并已生效」（安装即热生效，只有模块列表里的版本号等下次重启）。
- BUG-8 决定：订阅自动更新拆成 `profile::fetch_update`（不持锁下载）与 `profile::commit_update`（持锁写入并应用）；写入时重读订阅的
  `url`，与下载时不同就放弃这次结果（下载期间用户改了订阅）。kite-cn 列表下载不持锁、原子写入，只有核心重载取锁；列表逐个下载。
- 参考 NetProxy dfa0788：`src/packaging/android/customize.sh` `schedule_hot_update` :283-288（经 `launch_detached_root_shell` :218
  把热更新交给脱离安装器的后台 root shell，调用方不持锁）、`apply_hot_update` :264-279（后台里等安装器结束、校验、停服、提交、恢复，
  结果写日志供之后读取）；BUG-8：`src/netproxyd/internal/subscription/update.go` :105 取 catalog 根锁读元数据、:143-144 记快照后释放，
  下载期间不持根锁，:260 提交时重新 `AcquireRoot`、:270-276 重读元数据并 `sameUpdateSnapshot` 比对、变了即冲突放弃；
  `src/netproxyd/internal/worker/update.go` :25-45 `UpdateGroup` 先下载并持久化，:47-87 `applyRuntimeSync` 再做运行时应用、失败记
  pending（§269 标为审查者推断的 update.go:25-87 参照，本节按上述源码核对后写定，确认）。
- 理由：
  1. 升级期间后台会被安装重启，同步请求必然断开；任务独立于后台、结果落文件，面板才读得到真实结果（同 NetProxy 热更新脱离安装器）。
  2. 持锁从「校验通过的 zip」开始，下载慢不挡面板的其他操作；安装器沿用任务的锁，`service stop` 不再等自己。
  3. 下载不持锁、提交时比对，与 NetProxy 订阅更新的快照比对同义，慢网络不再卡住应用 / 切换。
- 单测：`native/concordd/tests/daemon.rs`「module upgrade: a background job (202 at once)」「module upgrade: a second one while it runs is
  refused (409)」、N-1 端到端（真实 customize.sh + 假 ksud：「the installer runs under the state lock held by the job (CONCORD_LOCKED)」
  「customize.sh stopped the installed version」「the backend was restarted by the install」「MODPATH/files removed」）、BUG-8「kite-cn
  download holds no state lock: apply meanwhile runs at once」；`kitecn::tests::one_download_at_a_time`、
  `reload_marker_compare_and_clear`；`updater::tests::plan_from_files`；金样 `tests/api/golden/update-module.{meta,body}`；
  `tests/panel/e2e.py`「module upgrade (background job) says it is applied」。

## R1（r12）：应用事务里核心被强制终止后不再拉起：已定

- 决定：`service apply` / `rollback` / `reload` 改配置期间，核心停止超时（STOP_TIMEOUT 10 s）后被 SIGKILL（强制终止），
  或事务里 `restart` 的停止一步被强制终止时，concordd 写 `run/apply.phase = cleanup_failed` 与 `run/cleanup_failed`（本次开机的
  boot_id）。之后：
  1. API 的事务恢复（`api.rs` `runtime_fix` → `RuntimeFix::Forced`）只还原设置文件，**不** start、**不** re-apply；应答
     `restored:true, runtime:"failed"`，`runtime_error` 为「核心在应用配置时被强制终止，无法确认入站及路由清理，自动恢复运行已暂停，请重启设备后重试」。
  2. 同一次开机内任何 `service start`（面板启动、restart、重试）都被拒绝（`service.rs` `start` → `util::start_blocked`），
     last_error 同上；重启设备后 `concordd boot`（`util::clean_stale_run`）删掉上次开机的标记。boot_id 缺失时按 NetProxy 视为同一次开机。
     boot_id 读不到（标记内容为空，或当前开机读不到）时重启设备也不会自动清除（`util::cleanup_blocks`，与 NetProxy :363-368 相同）；
     确认核心已退出、入站与路由已清理后，可手动 `rm /data/adb/concord/run/cleanup_failed` 解除（r12 bughunt C3，review §271）。
  3. 事务外的手动 `service stop` 被强制终止只让这次停止失败（status 1，已有行为），不写标记，之后仍可启动——与 NetProxy 一致。
  4. M1（review §271）：API 事务恢复里的 `service start`（`RuntimeFix::Start`）若启动失败、清理时不得不强制终止核心
     （last_error 为「核心已强制终止…」），同样写上述标记（`util::mark_cleanup_failed`，与 `service apply` 共用），`runtime_error`
     改为上面那句「…自动恢复运行已暂停，请重启设备后重试」，同一次开机之后的启动被拒绝（NetProxy `config_transaction.go`:390-394
     `restoreRuntime` 返回 `ErrForcedTermination` → `markCleanupFailed`）。普通手动 `service start` 失败时的强制终止**不**写标记
     （NetProxy `lifecycle.go`:604-616 `failServiceStart` 只终止、不 `markCleanupFailed`）。
- NetProxy 引用（dfa0788 `src/netproxyd/internal/host/`）：`config_transaction.go`:332-335 `markCleanupFailed`（phase
  cleanup_failed + BootID）、:341-349 `rollbackConfigApply`（`ErrForcedTermination`：只恢复磁盘，「内核被强制终止，自动恢复运行已暂停，
  请重启设备后重试」，`config.unsafe_recovery`）、:363-368 `restoreConfigApply`（cleanup_failed 且同一 boot 或无 boot id →
  `ErrForcedTermination`）；`lifecycle.go`:114-120 `startService` 先 `recoverConfigApply`（:118），所以同一次开机的启动也失败；
  `lifecycle.go`:89-91 只有存在事务时 stop 的强制终止才 `markCleanupFailed`；:100-103 restart 停止失败不启动；
  `lifecycle_process.go`:132 `ErrForcedTermination`、:134-157 `terminateService`。
- 理由：被 SIGKILL 的核心来不及拆掉自己的 eBPF 程序、入站监听与路由，新核心在旁边起来会抢同样的端口和挂载点，结果不可预期；
  NetProxy 用同样的文案要求重启设备。此前 `Txn::finish` 看到「之前在跑、现在没跑」就 `RuntimeFix::Start`，正好在强制终止后把核心拉了起来。
- 单测：`api.rs` `forced_kill_is_never_started_again`、`recovery_start_killed_is_forced`（M1）；`util.rs`
  `cleanup_marker_blocks_its_own_boot_only`、`cleanup_marker_is_phase_and_boot`（M1）；
  `supervisor.rs` `forced_text_is_recognised`；集成 `tests/service.rs`（同 boot 标记拒绝启动且不起核心、旧 boot 标记照常启动）。

## R1-3（r12）：应用事务各阶段的超时上限：已定

- 决定：
  - 停核心：STOP_TIMEOUT 10 s 后 SIGKILL（`supervisor::terminate`，既有），脚本内按 `APPLY_STOP_SECS` = 11 s 计；被强制终止的按 R1 处理（不再拉起）。
  - 启动：就绪等待 `APPLY_READY_SECS` = 30 s（既有，`lifecycle.go`:23）。
  - 应用：`Limit::Apply` = `APPLY_WORST_SECS` = 150 s（既有 API-3，脚本按 `CONCORDD_DEADLINE_MS` 自裁每一步）。
  - 回滚（应用失败后的核心运行恢复）：新增 `Limit::Recover` = `APPLY_RECOVER_SECS` = 2×30 + 2×10 + 10 = 90 s，恢复里的 `service start`
    和「按原设置重新应用」都在这个预算里跑（原来分别是 START 120 s 和又一整次 APPLY）。超时即终止脚本及其子进程，应答
    `runtime:"failed"`、`runtime_error` =「启动超时（90 秒），已终止，未再次启动核心」/「重新应用原设置超时（90 秒），已终止，未再次启动核心」，
    不重试、不再启动；重新应用里核心被强制终止（phase cleanup_failed）时按 R1 报「自动恢复运行已暂停」。
  - 面板等待：`panel/src/api.ts` `timeoutFor` 的 settings / options 为 2×APPLY + RECOVER + 30 s，其余 POST 为 APPLY + 30 s（原来 210 s / 150 s，
    比守护进程的上限短，会先于应答放弃）。
  - B2：mode / profile_add / profile_update（单个、全部）/ kitecn_update 的面板等待由 `BACKEND_WORST_SECS`（锁等待 20 s + 下载
    180 s 或 update-all 300 s + APPLY 150 s）+ 30 s 推出：200 / 380 / 380 / 500 / 380 s（原来 165 / 300 / 300 / 420 / 210 s，都短于后台最坏耗时）；
    `api.rs` `panel_waits_at_least_the_daemons_worst_case` 断言面板常量与 Rust 上限一致、公式在用、等待 ≥ 后台最坏耗时。
  - A1 / A3：`script` POST 带远程地址（当前配置）= 锁 20 + 下载 180 + APPLY 150 + RECOVER 90 = 440 s（原来 270 s）；`core` op=stop =
    锁 20 + STOP 45 + QUICK 15 = 80 s（原来 75 s），start/restart = 20 + 120 + 15；settings/options 与其余配置编辑 POST 也计入锁等待。
    全部进 `BACKEND_WORST_SECS`，测试逐项从面板常量求值并与 Rust 上限比较。
- A2（r12）：`a=options` 的 IPV6 / SNIFFER / SUB_DNS 各自只收 ""、"0"、"1"（`api.rs` `options_bool`）；原来三者拼起来查每个字符，
  `IPV6=11`、`SNIFFER=10` 能写进 override/options。单测 `options_switches_are_single_bits`，金样 `options-bad-v6-multi`、`options-bad-sniffer`（400 bad value，文件不变）。
- NetProxy 引用（dfa0788 `src/netproxyd/internal/host/`）：`lifecycle.go`:23-24 `serviceReadyTimeout` 30 s / `serviceStopTimeout` 10 s；
  `config_transaction.go`:337-340 `rollbackConfigApply` 用 `context.WithTimeout(..., 2*serviceReadyTimeout+2*serviceStopTimeout+10*time.Second)`，
  「旧实例已受影响后，调用方取消也不能跳过有界恢复」；`lifecycle_process.go`:134-157 `terminateService`。
- 理由：恢复阶段原来没有自己的上限（一次 120 s 的 start 或一整次 150 s 的 apply），状态锁可被占到请求自身预算的两倍以上；
  NetProxy 给回滚一个固定的有界预算，超时就是失败，不会再追加一次启动。
- 单测：`util.rs` `recover_limit_is_netproxys_rollback_budget`、`panel_waits_for_the_apply_and_recover_limits`；`api.rs`
  `recovery_timeout_is_said_with_its_limit`。

## N-5：面板把「文件已还原」和「核心运行状态」分开显示：已定（72cffc9 的 docs pending 补齐）

- 接口约定（concordd `api.rs`）：`a=settings` / `a=options` / 当前配置的 yaml / rules / script 编辑走应用事务；应用没留下新设置时应答
  200，除 `apply{state,message}` 外带 `restored:true`（文件已放回快照）与 `runtime`：`unchanged`（核心没被动过或之前没在跑）、
  `restored`（已按原设置恢复运行）、`failed`（恢复失败，原因在 `runtime_error`；含 R1 强制终止后「自动恢复运行已暂停」与 R1-3 恢复超时）、
  `unknown`（控制器无应答且没有时间重启，核心原样留着，`runtime_error` 说明）。文件放不回去时是 500，`error` 写「磁盘恢复失败」，
  核心不动。写入本身失败（`Txn::write_failed`）是 500，`restored` 表示文件是否已放回。
- last_error 前缀（`service.rs` `stopped_error`）：回退的配置也起不来监听器而把核心停掉时，`run/last_error` 以
  `<what>失败，核心已停止：` 开头（what = 应用 / 回滚 / 重载），后接监听器错误，强制终止时再接一行强制终止文案。
- 面板（`panel/src`）：
  - `api.ts` `undoSummary` / `applyResultText`：提示条写「设置文件：已还原 · 核心运行：恢复失败：…」，文件与运行分两段；
    `settings.ts`（设置、覆写）和 `pages/profiles.tsx` `applyToast`（配置编辑）都用它。
  - `pages/dashboard.tsx` `errorTitle`：错误卡标题先看 last_error 前缀（「应用失败，核心已停止」等），再看强制终止（核心未运行时
    「核心已强制终止」），再看监听器故障（「启动失败」），否则「上次错误」；`stoppedBadge`：核心未运行且是上述前缀或强制终止时状态徽章为
    「已停止」，不再一律「启动失败」。
- NetProxy 引用：dfa0788 `src/netproxyd/internal/host/config_transaction.go`:361-400 `restoreConfigApply`（磁盘恢复与旧 runtime
  恢复分别失败、分别报告：「磁盘恢复失败」/「旧 runtime 恢复失败」），:341-349（强制终止：`partial`，`config.unsafe_recovery`）。
- 理由：原面板只看 `apply.message`，文件已还原但核心没起来时和「什么都没改」看起来一样；错误卡把应用引起的停止叫「启动失败」，
  用户会去查启动问题。
- 单测：`api.rs` `undo_answer_keys`、`forced_kill_is_never_started_again`；`service.rs` `stopped_error_names_the_cause`；
  面板 e2e（`tests/panel/e2e.py`）：last_error 前缀 → 错误卡标题「应用失败，核心已停止」；覆写应答 restored/runtime → 提示条两段。

## 应用图标恢复与 HTTP 加固（fix/http-api-icons，2027-01-02）
- 决定：恢复访问控制的应用图标。面板优先用管理器 WebUI 的 `ksu://icon/<包名>`（KernelSU、KernelSU Next #674、APatch WebUIActivity.shouldInterceptRequest、MMRL WebUI X IconPathHandler 均支持；旧版 KernelSU Next / AxManager 有 `ksu.getPackagesIcons`；Magisk 无 WebUI），不可用时回退 concordd 纯 Rust 读 APK（恢复 b3 删除的 apk.rs 与 `?a=appicon`，位图优先、自适应图标取前景/背景位图、矢量不渲染→占位；缓存 run/icons 按 APK mtime 失效，7 天/8 MB 清理；最多 2 个并发、同包去重，忙时 404+Retry-After；图标上限 512 KiB），都失败显示占位。
- 引用：NetProxy 其实有 Android 应用图标：`/api/v1/apps/icons/{key}`（httpapi/apps.go:53、:93-137，缓存上限 256 KiB、7 天 immutable），由 androidplatform 以 app_process + dex 调 PackageManager 生成（androidplatform/client.go:31）。本项目只用 Rust，不能跑 dex，故用 APK 解析替代。
- 理由：用户要求恢复图标（偏离 b3「NetProxy 没有 APK 图标读取」的删除理由；该理由只对「解析 APK」成立，NetProxy 有图标功能）。
- 决定（API-1/2/8/10）：HTTP 读完请求头即做 Host/Origin/X-Token 检查（http.rs gate → api.rs access），未通过不读不分配正文；头部总长 16 KiB（431）、头 5 s / 整请求 15 s 期限（408）、写 30 s 期限；正文按到达增量读；Transfer-Encoding 一律 411，Content-Length 非纯数字或多值不一致 400；/cgi-bin/api 的 HEAD 回 405（Allow: GET, POST）。groupicon 去掉全局锁：按 URL 去重、最多 4 个并发，忙时立即 404+Retry-After，缓存原子写。引用 NetProxy httpapi/server.go:159（ReadHeaderTimeout 5s/ReadTimeout 15s/MaxHeaderBytes 16<<10）、:321-328（鉴权在处理前、管理 API 不收 HEAD）、request.go:21-40（正文按 limit 读，超限 413）。
- 面板（r12 审查补齐）：access.tsx 行进入视野才取图标；有 `window.ksu` 时先用 `ksu://icon/<包名>`，一次失败后全部改走 `?a=appicon`；ui/iconload.ts 按 concordd 协议（200 image/* 图标；404+Retry-After 忙→按秒数重试，至多 4 次、单次等待 ≤10 s、不记住；404 无 Retry-After 或 400→会话内记住并显示占位；无应答/超时/401/5xx→占位、下次再问），appicon 最多 2 个、groupicon 最多 4 个同时请求（对应 APP_ICONS/GROUP_ICONS 槽），同一图标同一时刻只一个请求。`ksu.getPackagesIcons`（旧版 KernelSU Next / AxManager）未接：无法在 CI 验证，推断收益小。e2e.py 正向断言：chat/video 显示 APK 图标，settings 404→占位，每个应用只请求一次。
- 决定（r12 审查，静态页 HEAD）：非 /cgi-bin/api 的静态路径允许 GET 与 HEAD，HEAD 返回与 GET 相同的状态与全部头（含同一 Content-Length）、不带正文；其他方法 405（Allow: GET, HEAD）；HEAD 带正文同 GET 一样 413/411/400。/cgi-bin/api 的 HEAD 保持不变：先 Host/Origin、再 token（错 401），通过后 405（Allow: GET, POST），不进任何动作；凡回应 HEAD 的拒绝（405/401/413…）也一律不带正文。
- 引用：NetProxy httpapi/server.go:316-318（GET/HEAD 且非 /api/ 走 servePanel，无需 secret）、panel.go:56（http.ServeContent：HEAD 得 GET 的头、无正文）、server.go:320-324（先验 secret）与 :326-329（随后 HEAD→unmatched 405，:119-135 按路由给 Allow）、server_test.go:274 TestHeadNeverEntersResourcesOrEvents。
- 理由：静态文件无副作用，HEAD 只是无正文的 GET，按 NetProxy 放行；API 的 GET 会跑动作（更新检查、eBPF 探测），HEAD 仍拒绝；Go net/http 从不给 HEAD 写正文，拒绝也一样。单测 api.rs static_files_get_only_refused_on_the_headers / head_on_the_api_refused_before_any_action，http.rs head_on_static_files_is_get_without_the_body。
- 决定（r12 bughunt B3，APK 读取上限）：`Zip::read` 先按中央目录声明的大小判断再分配：stored 条目要求压缩前后大小相同且 ≤ 上限，deflate 条目压缩后与解压后都 ≤ 上限（原来放行到 4×上限+1 KiB）；resources.arsc 上限 64 MiB→16 MiB（`apk::ARSC_MAX`），超出即无图标（写 `.none`，面板显示占位）。单测 apk.rs entry_sizes_bounded_before_reading / oversized_resource_table_means_no_icon。
- 引用：NetProxy 不解析 APK，由 PackageManager 出图，daemon 只收 ≤256 KiB 的图标（httpapi/apps.go:93-137 readAppIcon，:109）。
- 理由：两个 APP_ICONS 槽同时读大 APK 时，原上限可分配数百 MiB，concordd 受 OOM 保护，内存压力转给前台应用；16 MiB 覆盖常见应用，超出者退化为占位（有意与 NetProxy 不同：NetProxy 没有这一步）。
## DP-1（ck33 数据面审计）：切网时谁调用 `Engine::reset_network`：已定（listener 的默认接口监视器）

- 现象（确认，按代码）：核心只在控制 API `network.update`（`interface_changed=true`）里 reset；Linux/Android 上核心自带的
  网络监视只移 epoch；本仓库此前没有任何 `reset_network()` 调用，所以切网后核心不关旧连接、不清 DNS、不重置出站会话，
  `subscribe_network_change` 的订阅方（ext interfaces 的 `interface_updated`、fake6）从不执行。
- 决定：ext 新增 `network_reset`：listener 级的一对网络监视器 / 默认接口监视器（`StartState::listener_network`，TC 接口监视器
  改为注册在同一对上，不再各建一对），inbound 全部起好后（含 fake6）在默认接口监视器上挂 reset 回调，默认接口真的变化时调
  `deps.engine.reset_network()`（通用扩展点，补丁 0001 已有，不改核心补丁）；listener 关闭时先摘回调再关这对监视器。
  - 启动首检不 reset（包括首检失败、之后才拿到结果的那次）；A→A 不 reset（监视器只在变化时回调）；默认路由消失（None）不 reset，
    之后出现的默认接口算一次变化（A→无→B、A→无→A 各 reset 一次）。
- sing-box 引用（确认，e04d310）：route/network.go:132-153（Linux/Android 默认建 NetworkUpdateMonitor + DefaultInterfaceMonitor）、
  :201-206（`interfaceMonitor.RegisterCallback(r.notifyInterfaceUpdate)`）、:638-646（置 `networkResetPending`，started 后才分发）、
  :673-677（无默认接口时 "missing default interface" 返回、不 reset）、:720-735（更新默认接口后 `ResetNetwork`）、
  :584-611（`ResetNetwork` → inbound `InterfaceUpdated` → `router.ResetNetwork`）。NetProxy dfa0788 用的就是这个 sing-box。
- 与上游的差别（决定 + 理由）：sing-box 的首检也置 `networkResetPending`，:257-259 启动时分发，于是 box 启动时 reset 一次；
  那时还没有连接，等于空操作。kite-ebpf listener 是在运行中的核心里起的，每次应用配置都会重建，照搬会在每次改配置时关掉所有
  连接，所以首检不 reset。reset 按 `tokio::runtime::Handle::try_current` 在 listener 启动时所在的运行时里执行（监视器回调在
  自己的计时线程上）。gen 只产生一个 `type: ebpf` listener（gen.rs 丢弃 profile 自带的），故每次切网只 reset 一次（推断：
  手写多个 ebpf listener 会各自 reset，后果只是多关一次连接）。
- 顺带（推断）：E4「监视器启停窗口外的切网」在 listener 内不再出现——reset 只由这个 listener 自己在起好之后发起。
- 单测：`ext/src/network_reset.rs` 四个（启动首检/A→A/A→B、首检迟到、无默认路由、关闭后不调），reset 以计数闭包代替
  `EngineHooks::reset_network`。经核心事件总线到订阅方的测试见下文「r13 接口修复 / ① DP-1 合入」。
- 2027-01-02 静态审查补丁（问题 8、9）：
  - 问题 8（确认，按代码）：`NetworkReset::arm` 与 `TcInterfaceMonitor::start` 原先先读 `default_interface()` 再 `register`，
    两步之间的默认接口变化两边都收不到（reset 会把之后第一次真变化当成启动首检、TC 环停在旧默认接口）。改为先 register 再读：
    reset 在 gate 锁内 register + 读基线，与基线相同的那次回调在 `ResetGate::on_default` 里丢掉；TC 监视器先注册、再读、再
    `activate`（未激活时回调只记名字不通知，`start` 末尾的 `notify_update` 补一轮）。参照 NetProxy dfa0788
    `src/netproxyd/internal/worker/network_events_unix.go:89-101`（先订阅 netlink 再首次 `notify()` 读状态）、`network.go:232`（指纹相同跳过）。
  - 问题 9（确认，按代码）：回调在 gate 锁外调 reset，`disarm` 返回后仍可能 reset。改为 reset 在 gate 锁内执行，`disarm`
    在同一把锁上关 gate，因此会等正在跑的 reset 结束，之后不再 reset。参照 NetProxy `network.go:143-151`（取消后
    `evaluationWait.Wait()` 等在跑的评估结束）。等待上限是一次 `Engine::reset_network`（推断：concord 7305c41
    `crates/engine/src/engine.rs:566-574` 只关连接、清 DNS、重置出站会话，不关 listener、不等本 listener，不会反向等 disarm）。
  - 单测：`network_reset.rs` `dp1_p8_change_during_arm_is_not_lost`、`dp1_p8_gate_drops_the_baseline_repeat`、
    `dp1_p9_disarm_waits_for_a_running_reset`；`interfaces.rs` `p8_tc_monitor_keeps_a_change_made_while_attaching`。

## r13 接口修复

### r13 ebpf-iface（fix/r13-ebpf-iface，ebpf-interface-review-819ee8f 五条）

- ① 切网不调 `reset_network`（DP-1）：决定 = 合入 fix/dp1-reset-network（f7c3760、ce79cf0，merge 保留原提交），实现与决定见上节「DP-1」。
  参考：sing-box e04d310 route/network.go:720-735（新默认接口就位后 `ResetNetwork`）、:584-611（→ 各 inbound `InterfaceUpdated`）；
  NetProxy dfa0788 跑的就是这个 sing-box（切网时核心 reset、eBPF inbound `InterfaceUpdated` 照跑），其 worker 对同样的 netlink 事件
  重新评估（src/netproxyd/internal/worker/network.go:154-166）、先订阅再读（network_events_unix.go:89-101）。理由：kite 的核心不自带
  默认接口监视，listener 自己的监视器是唯一能发起 reset 的地方。补测：ext `dp1_bus_tests::tc::r13_dp1_default_change_reaches_the_tc_monitor_through_the_bus`
  （默认接口 wlan0→rmnet_data0 → `NetworkReset` → `EngineHooks::reset_network` → 按补丁 0002 总线形状的投递线程 → 真实
  `TcInterfaceMonitor` 的订阅跑 `InterfaceUpdated`：generation 前进、cgroup `ResetNetworkState` 一次；停止后不再送达）、
  `fake6::tests::r13_dp1_default_change_replans_fake6_through_the_bus`（同一链路到 fake6 订阅，`Fake6State::network_changed` 重算路由与规则）；
  核心一侧 0002 `ext::tests::reset_network_reaches_network_subscribers`（真实 `Hooks::reset_network` → `Engine::reset_network` →
  `concord-ext-events` 线程投递给 `subscribe_network_change` 订阅方，订阅丢弃后不再送达）。为什么拆成两半（确认）：ext 不在核心 workspace
  成员里，dev-dependency 解析不到 concord-engine，且 core 作业 `--locked`，加依赖要改 0005 的 Cargo.lock 段；总线是 engine 的 pub(crate)。
  未做：上节问题 14「fake6 改用 listener 级 `NetworkUpdateMonitor`」仍是待办（不在本次五条内）。
- ② bypass_rule_set.rs 工作线程 spawn `expect`：决定 = 返回 `Err("start bypass rule-set worker: …")`，先 `scopes.stop(host)` 释放刚订阅的
  规则集，listener 照常回滚（executor.rs `start_bypass_rule_sets` 已有 `Err` 分支）。参考：sing-box e04d310 inbound_policy.go:89-93
  （启动刷新失败 `stopBypassRuleSetsLocked()` 后返回 err）；Go 的 `go`（:118）不会失败，NetProxy 无对应（没有规则集工作线程），按启动刷新失败
  路径处理。理由：panic 发生在 listener start 里、无 `catch_unwind`，self-bypass 槽等不回滚。单测 config
  `bypass_rule_set::tests::r13_worker_spawn_failure_is_an_error_and_stops_the_scopes`。
- ③ 诊断锁：决定 = `DiagnosticsApiCache` 只在读 / 写时持锁、`compute` 放锁外，写回时只替换更旧的值；所有 `lock().unwrap()` 改
  `unwrap_or_else(into_inner)`（runtime_diagnostics.rs、diagnostics_snapshot.rs `instance_id` / `samples`）；`KernelRuntimeGate` 的 busy
  用 drop guard（`GateSlot`）释放。参考：sing-box diagnostics_api.go:17-28（`defer Unlock()`，Go mutex 不会中毒、net/http 恢复 handler panic）、
  :66-67（`defer func(){ <-gate }()`）；NetProxy dfa0788 无诊断缓存（无对应），其 API 一律 `defer` 释放请求占用（httpapi/server.go:343
  `defer group.Done()`、:352-353 `defer func(){ <-s.writeSlots }()`）。与上游差别：上游锁内计算只算一次；放锁外后同一过期窗口内的并发请求
  可能各算一次（推断代价只是多一次快照）。理由：一次 panic 让 GET /ebpf 永久 panic、deep 永久 unknown。单测 config
  `r13_cache_computes_outside_the_lock_and_survives_a_panic`、`r13_slow_compute_does_not_overwrite_a_fresher_value`、
  `r13_kernel_gate_is_freed_when_the_scan_panics`；ext `diagnostics_snapshot::tests::r13_a_panicking_snapshot_does_not_break_later_requests`。
- ④ 0004 JoinError 回 404：决定 = 只改 native/core-patches/0004：`Ok(Some)` 200、`Ok(None)` 404、`Err(JoinError)` 500，正文是控制器统一的
  `{"message": "<route> diagnostics failed: <JoinError>"}`（含 panic 文本，同文件其它 500 的写法）。参考：NetProxy 无对应（不经 sing-box
  控制器读诊断）；H2「永不 404」（sing-box started_service_ebpf.go:16-22）。理由：404 分不清「无此路由」与内部故障。单测 0004
  `routes::extension_diagnostics_tests::a_panicking_hook_answers_500_with_the_reason`（CI core-ebpf-ext 作业新增步骤）；本地
  `cargo xtask build-core --prepare` 六个补丁全部应用（确认）。
- ⑤ diagnostics.rs H8 注释：原文「推断 0002 `ExtensionListeners::reconcile` 可能先起新 listener 再关旧的」与补丁不符——reconcile 先关
  spec 变了 / 被删的 listener 再起新的，`ListenerSet::stop` 全关（确认，0002 ext.rs）。改为如实描述，实例校验保留为防御。NetProxy 无对应。
  同一错误前提还出现在上文「问题 7」（fake6 close，「重载时新 listener 先起、旧的后关」），不在本次范围，未改（待另议）。
- 审查第 5 条（GET /ebpf 与 `sing-box api ebpf` schema 不兼容）：不改，diagnostics.rs H7 已登记为有意偏离（concordd 不消费 GET /ebpf）。

### HTTP 层（fix/r13-http-hardening，2027-01-02，审查：http-review-819ee8f 全 11 条）

NetProxy 参照 dfa07887feae3994c6a1470ec9ed10461689054b（路径相对 `src/netproxyd/internal/`）。

1. **错误 token 排队满时正确 token 也被 503**：已定——先常量时间比对 token，正确的一律放行；错误的才看 HELD：满则立即 503 + Retry-After，不满则 401 延迟 1 s。api() 里第二次 access 因此不会再把已放行的请求翻成 503。参考 `httpapi/server.go:320-324`（错误 secret 立即 401，无上限无等待）。理由：延迟是本项目自己的防猜测措施，不能反过来挡住面板；503 只给错误 token，给猜测者的信息不多于 NetProxy 的立即 401。实现 `api.rs check_token`，单测 `api::tests::right_token_passes_with_the_held_answers_full`。
2. **全局 32 槽可被未认证连接占满**：已定——总线程上限 64；头阶段最多 32（`HeadSlot`，满时新连接关掉最早仍在头阶段的连接）；静态文件应答最多 24（满回 503）；余下至少 8 个始终留给 API。写超时改为最低速率：前 n 字节须在 5 s + n/32 KiB/s 内写完。参考 `httpapi/server.go:159`（ReadHeaderTimeout 5 s / ReadTimeout 15 s，Go net/http 无连接上限）、`httpapi/apps.go:136` 与 `httpapi/panel.go:55`（固定写截止 15 s / 1 min）。理由：NetProxy 每连接一个 goroutine 不设上限；这里是线程，必须设上限，于是按阶段分开计数并让空闲连接让位。单测 `http::tests::idle_connections_give_way_to_new_ones`、`static_answers_are_capped`、`write_deadline_is_a_minimum_rate`。
3. **STATE_LOCK 陈旧判定**：已定——pid 为空/不可解析且锁目录 mtime 超过 5 s 视为遗留；pid 不是存活的 concordd（`util::pid_matches`，对 self_exe 与当前可执行文件，僵尸不算）视为遗留；写 pid 失败即删目录并放弃取锁。参考 `service/control.go:381-394`（processMatches）、`host/service_process_unix.go:52`（Z/X 不算存活）、`host/service_lock.go:58-70`（写 pid 失败删锁目录）；NetProxy 另用 flock（`processlock/lock.go:23-65`）由内核在持有者死亡时释放，本项目保留目录锁（脚本与 CLI 认它），改为核对持有者身份。理由：所有持锁者都是 concordd（守护进程、`concordd service`、升级任务、安装器；被升级替换的二进制以 " (deleted)" 名仍匹配）。`wifipolicy::tests::lock_busy_pass_is_lock_busy` 原用 pid 1 充当持锁者，改为以 sleep 拷贝成 bin/concordd 的进程（断言不变）。单测 `util::state_lock_tests::*`。未动：`service.rs take_lock`（CLI 自己的取锁循环，同样只看 /proc/<pid>，审查未列；tests/lock.rs 以 sleep 作持锁者），推断有同类问题，留待后续。
4. **thread::spawn 失败 panic**：已定——`thread::Builder::spawn`，失败时闭包（含连接与槽位守卫）被丢弃、连接关闭、槽位归还，记一行 stderr（web.log）。NetProxy 无对应（Go 起 goroutine 不会失败），按「丢弃该连接、服务继续」处理。
5. **成功路径不 linger**：已定——成功应答后同样 shutdown(Write) + 有界排空（64 KiB / 500 ms）。参考 Go net/http closeWriteAndWait（NetProxy 经 `httpapi/server.go:159` 的 http.Server 得到）。单测 `http::tests::answer_survives_bytes_past_the_request`。
6. **appicon 返回 SVG**：已定——只收位图（`api::bitmap_type`，apk::icon 取图标与 appicon 应答都用它）。参考 `httpapi/apps.go:133`（应用图标只以 image/png 返回）。groupicon 保持原样（SVG + CSP sandbox）。单测 `api::tests::app_icons_are_bitmaps_only`。
7. **静态路径把 + 当空格**：已定——静态路径用 `http::path_decode`（只解 %XX），查询串仍用表单解码。参考 `httpapi/panel.go:21`（r.URL.Path，Go 按路径规则反转义，+ 不变）。单测 `http::tests::decode`、`static_file_with_a_plus_in_its_name`。
8. **端口截断 / 端口 80**：已定——`web::port_of`：WEB_PORT 在 1–65535 内取之，否则默认 9091（与 CONTROLLER_PORT 的 settings::port_value 一致）；serve 绑定时记下（`http::serving_port`），access 用同一个值；端口 80 时 Host/Origin 可不带端口。参考 `config/config.go:46-49`（无有效端口拒绝）、`httpapi/server.go:285-287`（80 端口补 ":80" 再比）。与 NetProxy 不同处：非法值不拒绝启动而回落默认值，理由是本项目已有 CONTROLLER_PORT 同样的回落约定，且面板挂掉无人拉起。service.rs 的三处面板地址提示也改用 port_of。单测 `api::tests::host_and_origin_on_the_panel_port`。
9. **urandom 失败 token 变全 0**：已定——先 getrandom(2)，失败再读 /dev/urandom，都失败返回 Err，调用方不写 token（空 token 时 API 拒绝一切）并记日志。参考 Go crypto/rand（getrandom，失败报错）。单测 `web::tests::token_is_32_hex`。
10. **JSON 代理项 / 非有限数**：已定——高代理后非低代理的 \uXXXX：高代理出 U+FFFD，回退游标让后一转义按自身解析；超出 f64 范围的数字报错 "number out of range"。参考 Go encoding/json（NetProxy `httpapi/request.go:56` 用它解码：越界数字报错、无效代理对出 U+FFFD 不吞后续）。单测 `json::tests::surrogates_and_out_of_range_numbers`。
11. **Map 键查重 O(N²)**：已定——键数超过 32 时建 HashMap 索引（重复键保留第一个位置，与线性查找一致；remove/retain 后重建），相等比较忽略索引。NetProxy 无对应（Go map），按「小图线性、大图索引」处理。单测 `json::tests::big_maps_are_indexed`（20 万键）。

### fix/r13-panel-contract（api-review-819ee8f 第 2、5、7、8、9、12 条）
- ② 决定：面板 store.ts run()/runOr() 的守卫不再固定 360 秒：调用方传 api.ts `runLimitFor(action)` = 该动作请求自己的上限 `timeoutFor`（BACKEND_WORST_SECS + WAIT_MARGIN_SECS 30 s）+ 同一忙碌标记内的读回（READ_LIMIT_SECS 20 s，settings/options 读回已保存值）+ RUN_MARGIN_SECS 10 s；未传时默认 `RUN_LIMIT_SECS` 620 s（≥ 最长的 update-all 560+30 s + 读回 20 s + 余量 10 s；原 540 s，合入 fix/r13-profile-txn 给 update-all 加了 RECOVER 90 s 后调大）。api.rs `panel_waits_at_least_the_daemons_worst_case` 同时校验 store.ts 的 RUN_LIMIT_SECS 覆盖每个 BACKEND_WORST_SECS、runLimitFor 的算式与 360 s 常量已去掉。
  引用：NetProxy 管理端请求超时 = 服务端路由上限 + 15 s（manager …/core/api/NetProxyApiClient.kt:29-35：写 135 s 对 httpapi/resources.go:21 resourceWriteTimeout 120 s，订阅 615 s 对 :22 的 10 min）。理由：客户端等待必须晚于服务端自己的上限，否则面板先报「未完成」而后台仍在改；守卫只兜底，先由 api.ts 的 abort 说明是哪个请求超时。
- ⑤ 决定：a=settings / a=options 的应用未保留而被撤销（文件已还原，`restored` / `runtime` 照旧）时不再回 200 ok:true，改回 500 `ok:false`，`error`/`message` 为撤销说明，`detail` 为 apply 的「STATE 消息」，并附 `restored`、`runtime`、`runtime_error`、`apply`（a=settings 另有 `changed:""`）。只改 settings/options 两处（api.rs `undone_answer`），profile 系列与 post_then_apply 不动。面板 api.ts `postApply` 把带 `restored` 的错误应答交回为结果，settings.ts 的 saveSettings / saveOptions 在 `!ok`、`restored` 或 applyFailed 时回 false、红色提示（文件 / 核心运行分开显示照旧，N-5）；access.tsx 保存成功后按读回的已保存值重置列表，未保存时保留编辑并保持「未保存」状态，「放弃」回到已保存值。
  引用：NetProxy host/config.go:325-326（`配置应用失败` → rollbackConfigApply）、config_transaction.go:337-359（回滚成功也返回原因 error）、contract/result.go:35-59（无自带码 → api.internal_error）、httpapi/response.go:15-18,44-48（→ 500）。理由：撤销后的写入没有生效，按成功回报会让面板清掉「未保存」；状态码取 NetProxy 对应用失败的 500。判断（推断）：「保存后重置」只在保存成功时做，失败时保留用户编辑以便重试。
- ⑦ 决定：a=mode 的 POST 拿到状态锁后重新 `Ini::load(settings.ini)`（api.rs `mode_ini`），切换与应答视图都用锁内读到的设置；GET 仍用请求开头读的。引用：NetProxy host/mode.go:25-31（ApplyMode 先 lockManagedConfig，再读配置）。理由：等锁的 20 秒内 settings 写入或 Wi-Fi 策略可能已改设置。
- ⑧ 决定：saveOptions 的请求体取自最近一次成功读取的 override/options，LOG_LEVEL 原样回传（空 = 跟随配置文件自己的 log-level，gen.rs build 的空值分支；原来强写 info）；读取失败时先重读一次，仍失败则不保存并提示（不再用默认值覆盖）。settings.ts `optionsBody`。
  引用：NetProxy 无完全对应；最接近的是其配置保存要求带上读到的 revision，不一致即 config.conflict（host/config.go:31-52、httpapi/configs.go:79-80），即「只基于读到的内容写」。按此处理。
- ⑨ 决定：kitecn_update 应答加 `pending`（run/kite-cn-reload.pending 仍在）与 `reloaded`（本次跑了重载时：true 已生效 / false 失败，核心仍用旧列表；未跑重载时不带）。下载成功但状态锁忙不再回 409，改 200 `pending:true`（更新器已被唤醒补做）。面板 api.ts `kitecnToastLevel`：`reloaded:false` 红色，`pending:true` 普通提示，否则绿色。
  引用：NetProxy worker/update.go:46-87（订阅已持久化、运行时未同步时记 runtime_sync_pending）、:119-132（runtime_synced / runtime_sync_pending 字段）、httpapi/response.go:38（runtime_sync_failed → 502）。理由与偏离：字段语义按 NetProxy；状态码有意保留 200——列表下载与写盘本身成功，面板的 post() 对非 2xx 不读应答字段，且 brief 要求以字段区分提示样式（推断可接受，若要完全对齐 502 需另改面板错误路径）。
- ⑫ 决定：a=appicon 单独超时 `APPICON_LIMIT_SECS` = 2×Limit::Quick（15 s）+ 15 s = 45 s（不再走 20 s 默认）：apk_path 最多两次 `pm`（`list packages -f`、`path`），再读 APK。引用：NetProxy 图标请求 15 s（manager …/BrowserModuleTransport.kt:35），但其图标由 PackageManager 预生成并缓存（httpapi/apps.go:93-137），请求内不跑 pm；本项目请求内要跑 pm，故按后端步骤取上限。理由：前端 20 s 早于后端最坏 30 s+，图标被当作失败显示占位。

### fix/r13-profile-txn：配置增删改切换的事务、订阅下载出锁、update-all、profile_set 校验（api 审查 #1 #3 #4 #6 #10 #11）

- #1 决定：profile_add（成为当前配置时）、profile_update（单个 / 全部里的当前配置）、profile_delete（删当前配置）、profile_select、profile_set 改 mode（当前配置）都进 apply 事务：写之前快照要改的文件（profiles/current、profiles/order、profile 的 meta / url，或整个 profile 目录：新建的目录记为「创建」，回滚时删掉），复用 `Txn::finish` 的磁盘先还原、再按 runtime_fix 恢复核心。apply 没留下改动（REJECTED / ERROR / 超时前核心未接受）时返回 **500、ok:false**，error 为还原说明，detail 为 apply 原文，另带 restored / runtime / runtime_error / apply；写到一半失败同样先还原再回原错误。
  参考：NetProxy host/config.go:254-257（先 beginConfigApply 再写）、:325-326（apply 出错 → rollbackConfigApply，返回的是错误）、config_transaction.go:337-359 / :361-400（先磁盘后 runtime）、httpapi/response.go:15-18 与 :44-48（未分类错误 500、ok:false）。
  理由：NetProxy 应用失败即还原且请求算失败；此前这几处仍 200 ok:true，面板提示「已切换 / 已删除」而实际未生效甚至文件已改。选非 2xx 而非「200 + 失败字段」：面板 run()/runOr() 把非 2xx 当错误，旧面板缓存也不会误报成功。
  未改：yaml / rules / script 编辑（post_then_apply）撤销时仍是 200 + restored（属 #5 范围，留给负责 #5 的分支统一）。
- #3 决定：API 的 profile_add（URL）与 profile_update（单个 / 全部）先在状态锁外下载（`profile::fetch_new` / `fetch_update` / `fetch_all`），下载完再拿锁写盘（commit_new / commit_update，后者仍校验下载期间地址未改、配置未删）并应用。
  参考：updater.rs run_profile（BUG-8，锁外下载、COMMIT_WAIT 内拿锁写）；NetProxy subscription/update.go:184（fetchSubscription 在提交锁之外）与 :258-262（下载完才 AcquireRoot 提交）。
  理由：下载最长 180 s / 300 s，期间占着状态锁会让其它面板操作全部 409。代价：update-all 先把各订阅下载结果放在内存（每个 ≤ 20 MiB）再一次性写盘。
- #4 决定：update-all 每个订阅独立：下载或写入失败只记这一条（写到一半会还原该目录），其余照常写盘；当前配置写盘成功就应用（在事务里，失败只还原当前配置）。答复带 `results`（每个订阅 id / name / ok / error）与 apply；全部成功 200，有任一失败 500 ok:false，error「订阅更新：成功 N 个，失败 M 个」（后接当前配置已应用 / 已还原），detail 列出失败项。当前配置没有写新内容时不再 apply（以前无论如何都 apply）。
  参考：NetProxy host/subscriptions.go:248-260（逐个 UpdateGroup，各自持久化，失败收集）、:261-279（汇总为错误，Data 带 updated / failed）。
  理由：以前任一失败就 400 且不 apply，已写盘的当前配置不生效。
- #6 决定：profile_set 先用 `profile::check_set`（name / mode / interval）与 `check_url` 校验所有字段，再在事务（meta、url 快照）里逐项写；任何写失败或 mode 应用失败都还原。check_url 统一规则：小写 http:// 或 https:// 开头，不含空白、控制字符、`"`、反引号、`$`、`\`；面板 `URL_RE`（panel/src/api.ts）与之一致，添加 / 编辑 / 脚本三处 URL 输入都用它（以前面板允许大写 scheme 和 `"$\``）。
  参考：NetProxy subscription/edit.go:75-221（Edit 先校验全部字段与 ValidateSettings）、:234（只在最后一次性保存 metadata）、:307-312（validateEditText 拒绝制表符 / 换行）。
  理由：以前 name 先写、interval 再失败时名字已改但请求 400。
- #10 决定：更新间隔必须整串是 ASCII 数字、0～8760（存储去前导零），否则 400「间隔必须是 0 到 8760 的整数小时」；超过上限仍是「间隔最多 8760 小时」。CLI `profile set ID interval` 同一规则。订阅响应头 profile-update-interval 的解析不变。
  参考：NetProxy httpapi/catalog.go:44（update_interval_seconds 是 *int64，JSON 严格解码，非整数即请求无效）、httpapi/response.go:28-29（api.invalid_request → 400）、subscription/edit.go:59-73（范围外拒绝）。
  理由：以前 digits() 从任意字符串挑数字，「12h」「-1」被当成 12、1。
- #11 决定：put-script 的远程地址走 check_url（以前只看 scheme）；地址与非空白代码同时给时 400「远程脚本地址和脚本代码只能给一个」（以前静默丢弃代码）。面板脚本页填了地址时不再发送代码（代码框显示的是已下载的远程脚本，并提示不会保存）。
  参考：NetProxy httpapi/configs.go:79-80（content 与 reset 只能指定一个，否则 invalid 400）。
  理由：两者互斥时明确报错，避免用户以为代码已保存。
- 单测：src/api.rs profile_dir_snapshot_restored、undone_profile_change_is_an_error、panel_waits_at_least_the_daemons_worst_case（profile_add / update / update_all 加上 Recover）；src/profile.rs interval_whole_digits_only、names_urls_rules；tests/api.rs 新用例 profile-select-rejected、profile-set-mode-rejected、profile-delete-current-rejected、profile-set-half、profile-set-badurl、script-url-and-code、script-url-bad；tests/profile/golden.txt 按新行为重录（见 MIGRATION.md）。
