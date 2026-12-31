# B7k 行为清单（B7 内核侧：private lookup / netkit 程序 / direct-listener reload 的 aya 加载）

基线：sing-ebpf 57b271b（`internal/core/tc.go`、`loader.go`）、cilium/ebpf 862b60f（`map.go`）。
代码：`native/core-ebpf/tc/src/aya_later.rs`（模块头同表），单测 `aya_later_tests.rs`；`#[ignore]` 的是特权用例（`KITE_EBPF_PRIV=1`，CI core-ebpf-privileged-tc 跑）。
分工：本清单只含 core-ebpf 侧对象加载；`AyaLaterLoads` 在生产中由谁构造、private_lookup 对象字节从哪来，属 B2d 接线（b1b-a：StartTcDataPlane / loadTCResources 构造 `AyaTcLoader` 时给 `later_loads: Some(AyaLaterLoads::new(Some(<private_lookup.o>)))`）。

| # | 行为 | 上游 | 单测 | 状态 |
|---|---|---|---|---|
| K1 | loader 带 `AyaLaterLoads` 时每个 attempt 的 maps 携带 `LaterContext`（plain/storage 对象、attempt、map inputs、netns cookie）；后续加载复用该 attempt 的 map 计划，所有 runtime map 都作替换（Go `b.runtime.maps`）；不带时三种后续加载保持 NL4 / LP2 的错误 | tc.go:967, 1343, 1395-1396；loader.go:423-447 | `k1_without_later_loads_keeps_the_interim_errors`、`k1_later_plan_is_the_attempts_map_plan`；特权 `runtime()` 内断言 | done |
| K2 | LoadPrivateLookup 对象：未配置 private_lookup 对象 → `native netkit delivery is not available in this port`（B6 回退）；`plan::private_lookup`（`sb_private_ctl/sb_private_sock/sb_private_gate`，程序 `sb_private_lkup`）；`private_control_map`/`private_listeners` 换成 runtime 的 `tc_control`/`tc_listener_sockets`（缺则 `eBPF object is missing map <name>`）；gate 为对象自有 | tc.go:1385-1401 | `k2_private_lookup_object_and_replacements`；特权 `k2_k3_private_lookup_over_the_runtime_maps` | done（特权待 CI） |
| K3 | gate：key 0 = `[ifindex, generation]`（两个本机序 u32，BPF_ANY），put 失败为 cilium `update: <e>` 文本；随后 BPF_MAP_FREEZE，失败 `can't freeze map: <errno>`；冻结后用户态写 EPERM、值保留；返回资源 fd 为 `sb_private_lkup` | tc.go:1402-1411；map.go:1032-1034, 1604-1616 | `k3_gate_value_and_freeze_error_text`；特权同上 | done（特权待 CI） |
| K4 | LoadNetkitDeliveryPrograms：仅 `selfStorageActive` 时用 storage 对象（未配置 → `parse eBPF object: no TC storage object`）；选择的 section 按内核名、按序加载于 runtime maps 之上；每个程序一个调用方持有的资源（独立 fd，可单独关闭） | tc.go:1331-1348；loader.go:380-481 | `k4_netkit_object_and_sections`；特权 `k4_netkit_programs_load_over_the_runtime_maps` | done（特权待 CI） |
| K5 | useDirectTCPListenersLocked：仅当 runtime 已加载 `sb_tc_deliver` 时，从 plain 对象（`loadTC`，storage attempt 亦然）加载 `classifier/isolated_delivery_legacy` 为 `sb_tc_deliver`；成功后关旧程序（关闭错误即 reload 的 close 错误），delivery fd 变为新程序；加载失败保留旧程序并返回错误；未加载 delivery → Ok 且不替换 | tc.go:954-980（调用方 tc.go:824-833 的条件在 listener.rs L4） | `k5_direct_reload_selection_and_nothing_loaded`；特权 `k5_direct_reload_swaps_the_delivery_program` | done（特权待 CI） |
| K6 | 每次带替换的后续加载各自建 `ReplacementPinDir`（context 的 bpffs 根下），任何路径都删除；根不是 bpffs → `replacement eBPF map pins need bpffs at <root>: <e>`，在解析对象前 | pin_dir.rs P1-P4；loader.go:423-447 | `k6_later_loads_refuse_a_pin_root_that_is_not_bpffs`；三个特权用例末尾断言 bpffs 无残留 | done |

偏差（推断，模块头 V1-V4）：V1 aya 0.16 `SchedClassifier::load` 不带 expected attach type（Go 带 NetkitPrimary/Peer/TCXIngress），内核对 SCHED_CLS 不校验，attach 结果相同，netkit attach 本身由 B6 delivery hooks 特权用例覆盖；V2 private lookup 加载错误除 errno 类外文本为 aya 措辞；V3 cilium Freeze 在 <5.2 内核报特性缺失，这里保留 errno 文本；V4 无 delivery 程序时 Go 仍解析对象，这里不解析。
