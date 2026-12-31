# B2d 行为清单（StartTcDataPlane / EnableTcBackend 接线）

基线：reF1nd/sing-box e04d310 `protocol/ebpf/`、reF1nd/sing-ebpf 57b271b。每条落地时一单测并注上游 文件:行号。
状态：`done` = 已在 wip/feat/b1b-b2d 实现并有单测；`todo` = 未做。

| # | 行为 | 上游 | 状态 |
|---|---|---|---|
| D1 | `policyBackends(shared)` 每次调用按当前运行的后端求值：local → TC（`localSocketAssignEnabled && tcBackend != nil`，写 `UpdateLocalDestinationDecisions`）、cgroup；shared → TC（`UpdateSharedDestinationDecisions`）、packet_rewrite；后端重建后下一次规则集写入新后端 | inbound_policy.go:49-69 | done（`RuleSetHost::backends` 提供者 + `rebuilt_backend_receives_the_next_write`） |
| D2 | `startTCDataPlane` 的 `TCConfig`：ListenerPort=已选端口、EnableLocal/Shared、EnableIPv4=true、EnableLocalIPv6=local&&localIPv6、EnableSharedIPv6=shared&&sharedIPv6、TCP/UDP、Policy、BypassMarks、FilterNetns、SelfBypass、TrackProcess=有进程跟踪器、ICMPEchoReply、NetworkGeneration；Android 用 `CompactTCAssignmentCapacity` | lifecycle_start.go:289-310 | todo |
| D3 | local 与 shared 都关时不 PrepareTC，返回 (nil, nil, nil) | lifecycle_start.go:311-315, 336-338 | todo |
| D4 | PrepareTC 失败且有进程跟踪器：关跟踪器（关失败 → `E.Errors(err, E.Cause(closeErr, "cleanup eBPF process tracker"))` 返回），否则 TrackProcess=false 重试；重试成功 Debug `eBPF cgroup process tracking unavailable; using userspace process search: <err>` | lifecycle_start.go:316-332 | todo |
| D5 | `registerTCListeners` 失败：`setTCDataPlane(newUnstartedTCRuntime(backend))`，返回 `E.Errors(err, closeTCDataPlane())` | lifecycle_start.go:339-342 | todo（依赖 StartTcListeners 接线，listener 归 b1b-a） |
| D6 | `newTCRuntime(backend, {Namespace, IPv6Enabled, LocalInterface, SharedInterfaces, HostAddresses, SharedSourceMACPolicy = include/exclude MAC 非空, Priority})`；无论成败先 `setTCDataPlane`，失败返回错误；成功后 `warnIfLocalFakeIPICMPIPv6Unroutable` | lifecycle_start.go:343-360 | todo（ProdTcDataPlane 归 b1b-a） |
| D7 | `EnableTcBackend`：backend 非空时 `backend.Enable()`，错误原样返回；顺序在 cgroup Attach 之后、janitor 之前 | lifecycle_start.go:137-141 | todo |
| D8 | janitor：`backend != nil && !sharedRewriteEnabled` 才起；已起或无后端不重复起；Watchdog ticker + maintenance job + wake（冷却期内不消费 wake）；`sweepTCAssignmentMaintenance` 每次取当前 `tcBackend()`，nil/已关 → 完成；maxIdle 按压力取 normal/pressure；`SweepFlows(maxIdle, budget)` | lifecycle_start.go:142-144；tc_maintenance.go:64-140 | 部分 done：生产 sweeper `CurrentSweeper`（每次取当前后端，单测 `current_sweeper_follows_the_backend`）；ext executor 接线 todo |
| D9 | withTCNetnsFilter：FilterNetns 时 cookie 取当前 netns 的 `SO_NETNS_COOKIE`，装入 loader plan 的 `tc_netns_cookie`（加载侧已移植：aya_load A2 / tc_netns.go:43-90） | sing-ebpf internal/core/tc_netns.go:43-90 | done（已有：tc prepare.rs `current_netns_cookie` / cgroup_netns.go:26-36，确认）；executor 接线随 D2 |
| D10 | pin_dir 不 pin（决定）：sing-ebpf loader.go:419-438 以 fd 作 MapReplacements、从不 pin TC 对象，NetProxy 也无 pin 目录设置（只读别家 pin：host/google_firewall_coloros_android.go:29-34），所以我们不留任何 bpffs 路径。aya 0.16 无 fd 替换 → `core_ebpf_loader::load` 的临时 pin 放进 `tc::pin_dir::ReplacementPinDir`：`/sys/fs/bpf/kite-repl-<pid>-<seq>`（0700、每次加载新建，P1）；根必须是 bpffs，否则报 `replacement eBPF map pins need bpffs at <root>: <e>` 且不自行 mount（P2，Go 无此限制，属移植限制）；只有带替换的加载需要（P3）；guard 析构删残留条目与目录，成功失败都删（P4）；新建前清掉已死进程的 `kite-repl-<pid>-*`（P5，仿 reclaimTCSlotFilters 回收死持有者）。接线（StartTcDataPlane 每次 loadTCResources / LoadPrivateLookup 持有一个 guard 并把 path 交给 AyaTcLoader.pin_dir）随 D2–D6 做 | pin_dir.rs 模块头 P1–P5；loader.go:419-438 | partial（模块+单测 done，接线 todo） |
| D11 | `ReclaimPreviousTcDataPlane` = `closeTCDataPlane`：关上一次的 runtime/backend | lifecycle_resources.go | todo |
| D12 | 诊断：shared attachment 的 `shared_redirect` 选择（MIGRATION.md 登记的缺口）在接线后补并加对照用例 | tc_dataplane.go:391-397 | todo |
