# 测试迁移映射（schema 6 / B3）

规则（AGENTS.md）：测试只迁移或增加，不删减；删掉的功能，其用例在新位置有同意图的用例，或在此写明去向。

## settings（b3-settings）

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `src/settings.rs` `schema_6_leaves_a_new_key_the_user_set`：新键已存在时删旧行 | 同名用例 | 按 docs/settings-schema-6.md §1 改为：新键全部已手写时不覆盖、旧行留作退役行并写 INFO；只存在其中一个新键时旧行删除、另一个新键取旧值 |
| `schema_6_keeps_what_it_does_not_rename` 中 `DNS_HIJACK` 原样保留 | `schema_6_dns_hijack_becomes_dns_mode` | DNS_HIJACK 已定案改名为 EBPF_LOCAL_DNS_MODE / EBPF_SHARED_DNS_MODE（1 → hijack，其他 → off） |
| `bypass_cn_setting_is_a_switch`、`schema_6_direct_cn_becomes_bypass_cn`、`schema_5_keeps_the_direct_cn_value` 中的 `EBPF_BYPASS_CN` | 同名用例 | 拆为 EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN，两键都断言 |
| `sing_box_fields_have_keys_with_their_defaults` 的 sing-box 默认（cgroup / packet_rewrite / 空 network / 通配展开接口） | 同名用例 + `fresh_install_is_netproxy_android_json` | 新装默认改为 NetProxy android.json |
| `tests/settings.rs` settings.def lint 正则 | 同处 | 新增类型 ints / ifnames / networks / marks / cidrs / ports / portranges / macs |
| `tests/settings.rs` 旧装缺 `DNS_HIJACK` 补 1（r5） | 同处 | 改断言 `EBPF_LOCAL_DNS_MODE` / `EBPF_SHARED_DNS_MODE="hijack"`，且无 `DNS_HIJACK=` 行 |
| `tests/settings.rs` `EBPF_DIRECT_CN` 默认 / 4→5 三档保留 / 3→4 补键 | 同处 | 改断言 `EBPF_LOCAL_BYPASS_CN` / `EBPF_SHARED_BYPASS_CN`（新装默认 1；旧值 1、2 → 1，其他 → 0），旧行消失；"2 = loose" 注释用例随旧键退役 |
| `tests/settings.rs` `WIFI_DIRECT_SSIDS` 默认空 / 用户值保留 | 同处 | 改断言 `WIFI_BLACKLIST`（原样搬入）、非空时 `WIFI_POLICY_ENABLED=1`，新装 `WIFI_POLICY_ENABLED=0` |
| `tests/settings.rs` `EBPF_LOCAL_PLANE` 默认 tc / 用户 cgroup 保留 | 同处 | 改断言 `EBPF_LOCAL_DATA_PLANE`（tc → socket_assign，cgroup 保留），单行、旧行消失 |
| `tests/settings.rs` 旧装 `HOTSPOT_IFACES="ap+ wlan9"` 原样保留 | 同处 | 改断言 `EBPF_SHARED_INTERFACE` 含用户精确名 wlan9、无通配，且无 `HOTSPOT_IFACES=` 行（settings-schema-6 §3） |
| `tests/settings.rs` 补键带注释 `experimental (needs IPV6_TPROXY=1)` | 同处 | IPV6_FAKE 注释改指 `EBPF_LOCAL_IPV6=1` |
| `tests/settings.rs` 3→4 日志 `EBPF_DIRECT_CN added` | 同处 | 同一次迁移里 step_6 改名，日志改断言 `EBPF_LOCAL_BYPASS_CN=0 (EBPF_DIRECT_CN unset…` |
| `tests/settings/*.out` / `*.log` 12 组样例（schema 5 结果） | 同名文件重录（schema 6 结果） | 用例数不变；仍断言文件逐字节、日志与退出码一致，第二次迁移无输出不改文件 |
| `tests/common/mod.rs::bre` 把 `\?` 当字面量 | 同处 | 按 GNU grep BRE 扩展把 `\?`、`\+` 译为可选 / 重复（schema 6 用例的 `="\?1"\?$` 依赖它）；现有用例无字面 `\?` / `\+` |

## 安装脚本

| 原行为 | 新位置 | 说明 |
|---|---|---|
| r9 `rules.rs::aux_down` 拆除 `CONCORD_EB_*` iptables / ip6tables 链、`CONCORD_EB_FC*`、`run/ebpf.v6fwd` 的 FORWARD REJECT | 旧版本自己的停止路径：`customize.sh` 在 BOOTMODE=true 且已装旧版时调 `/data/adb/concord/bin/concordd service stop`（r9 的停止路径跑 `ebpf.rs` → `aux_down(true)`），结果忽略；装前核心在跑的话装完 `service start` | Q-A（docs/open-questions.md），照 NetProxy `src/packaging/android/customize.sh`:97-111 `stop_proxy_if_running`（调 `$LIVE_DIR/bin/netproxyd stop`）与 :113-121 `restore_live_service`。旧版 stop 失败（退出码非 0）则恢复服务并 abort、不更新（:274、:319-322）；停过后安装失败也恢复（`tests/entries.sh` 六个行为用例）。安装器本身不再运行任何 iptables（原 Q9 的 Shell 清理块退役）。`tests/entries.sh` 静态检查：该块调 `service stop` 与 `service start`、不含 iptables/ip6tables，其余仍 ≤4 行；golden `tests/entries/golden.txt` 按新 customize.sh 重录（`UPDATE_GOLDEN=1 sh tests/entries.sh`）。r9 停止路径是否覆盖所有链：推断（按 r9 源码 `ebpf.rs` 停止时 `aux_down(true)`），真机待核 |

## 按原则 2 删除的功能（NetProxy 没有；用户 2026-12-30 定案第 5 项）

键在 `settings.def` 改为 `@retired KEY | 原因`（docs/settings-schema-6.md §1），迁移保留用户行与值、每键一行 `INFO: <KEY> 已不再使用（原因）`；新增用例 `src/settings.rs::retired_keys_logged_kept_and_ignored`。

| 删除的用例 | 删除原因 |
|---|---|
| `tests/gen.rs` `nodes-sanitize`（含"provider file cleaned"断言）、`full-sanitize`、`full-sanitize-off` 及其 golden（`tests/gen/golden/*sanitize*.{yaml,err,skipped}`、fixture `sanitize.yaml`） | SKIP_BAD_NODES 删除：gen 不再用一次性核心跳过不能解析的节点（gen.rs `sanitize` / `rejected` / `drop_nodes` 删除），配置原样交给核心校验；NetProxy 没有节点跳过 |
| `src/gen.rs` `drop_nodes_with_groups` | 同上（`drop_nodes` 只服务于 sanitize） |
| `tests/gen.rs` `full-health-tune`、`full-health-min-90`、`full-no-tune` 及 golden、fixture `providers.yaml` | HEALTH_TUNE / HEALTH_MIN_INTERVAL / KEEPALIVE_TUNE 删除：gen 不再改写 proxy-groups / proxy-providers 健康检查与 keep-alive；NetProxy 没有 |
| `tests/gen.rs` 其余用例里的 `g.ini("SKIP_BAD_NODES", "0")` | 键已退役，行为即原 0 |
| `src/settings.rs` `validation_messages` 中 `HEALTH_MIN_INTERVAL 要在 60 到 86400 秒之间`、`definition_parses` 的可编辑键 `HEALTH_MIN_INTERVAL` | 键已退役 |
| `tests/daemon.rs` "update via core: through the probe listener (-x, -K)"、"credentials in the -K file"、"token not on the command line"、"direct while the core is stopped" | UPDATE_VIA_CORE 删除：模块更新检查一律直连；NetProxy httpapi/updates.go::latestRelease 直连 GitHub，没有经核心下载 |
| `src/profile.rs` SUB_TLS_VERIFY=0 的 `--insecure`（无专门用例） | SUB_TLS_VERIFY 删除：订阅下载一律校验证书 |

迁移（非删除）：`tests/api.rs` `settings-interval` 改用 `GEO_UPDATE_HOURS=5`（唯一剩下的可编辑整数键），`settings-crlf` 改用 `GEO_AUTO_UPDATE=0\r`，golden 按 concordd 的回答改写；`tests/api/golden/settings.body`、`settings-after.body` 去掉退役键。`tests/gen/golden/*` 重录（keep-alive-interval / keep-alive-idle / tcp-concurrent 不再写入）。注意：API_SERVER=cgi 对比步（r8-fix29 shell CGI）仍认这些键，`settings*` 用例在该步会多出失败。

## b3：wifidirect.rs → wifipolicy.rs（NetProxy internal/worker/network_wifi_unix.go、network_events_unix.go）

`src/wifidirect.rs`（r9 Wi-Fi 自动直连：轮询 `GET /ebpf` 默认网络、`cmd wifi status` / `dumpsys wifi` 读 SSID、`PATCH /configs` 改核心模式）已在 b3-settings 2b054e1 起不再被调用（watch.rs 不再驱动它），本提交删除源文件与端到端用例 `tests/wifi_direct.rs`。各断言的去向：

| `tests/wifi_direct.rs` 断言 | 新位置 / 删除原因 |
|---|---|
| "Cafe is not on the list: mode left alone"、"Home: core switched to direct"、"left the Wi-Fi: mode restored to rule"、"back home: direct again" | `src/wifipolicy.rs` `wifi_policy_blacklist_and_whitelist`（黑名单命中才 direct，离开恢复默认模式）；模式恢复走 `src/mode.rs` `mode_actual_follows_policy_then_saved_then_profile` |
| "state: the Wi-Fi seen"、"state: active"、"state: not active after leaving" | `status.wifiPolicy`（`api.rs`，字段 active / ssid / wifi）；判定在 `wifipolicy.rs::decide`（同上用例） |
| "state: the mode to restore (rule)"、"state: global to restore"、"the user's global stays" | `src/mode.rs` `mode_state_round_trip_and_defaults`：NetProxy 把默认模式持久化（run/mode.json），Wi-Fi 策略只改实际模式，不再记录 prevMode |
| "manual mode change recorded (manual)"、"manual choice kept while on that Wi-Fi"、"leaving clears the manual mark"、"nothing restored over the manual choice"、"restart is not a manual change" | 删除：NetProxy 没有「手动改模式标记」，面板切模式即改默认模式（`?a=mode`，mode.go::ApplyMode），无需 manual 标记 |
| "core restarted: direct again"、"profile reloaded: direct again" | `service.rs` start / apply / reload 后调用 `mode::calibrate`（b3-settings 7d3ab4f）；用例 `mode_actual_follows_policy_then_saved_then_profile` |
| "reads the SSID with cmd wifi status"、"SSID from dumpsys wifi"、"hidden SSID: dumpsys wifi asked too"、"slow dumpsys wifi: answered"、"hidden SSID: the location note in the state" | 删除：NetProxy 经 nl80211 读 SSID，不执行 cmd / dumpsys（brief 三：concordd 不执行外部命令读网络）；nl80211 解析见 `wifipolicy.rs` `nl80211_messages`，读不到 SSID 保持现状见 `wifi_policy_non_wifi_unknown_and_off` |
| "hidden SSID: still direct"、"hidden SSID: nothing restored" | `wifi_policy_non_wifi_unknown_and_off`（读不到名字：None = 保持） |
| "service.log says why the mode changed" | `wifipolicy.rs` 切换时写 service.log（`wifi-policy:` 行；无独立用例，推断由 b4 / 集成端到端覆盖） |
| "list emptied: mode restored"、"list emptied: state file removed"、"off: the core's mode is not polled" | `wifi_policy_non_wifi_unknown_and_off`（关闭 = 默认模式）；事件驱动（rtnetlink + nl80211），不轮询 `GET /configs`，见 `default_network_rule`、`rtnl_message_parse` |
| 名单含空格 / 引号 | `names_with_spaces`、`list_and_validation` |

`src/wifidirect.rs` 单元用例的去向：

| 原单元用例 | 新位置 / 删除原因 |
|---|---|
| `list_and_validation`、`names_with_spaces` | `src/wifipolicy.rs` 同名用例（WIFI_BLACKLIST / WIFI_WHITELIST 同一套名单语法与 32 字节校验） |
| `nl80211_messages` | `src/wifipolicy.rs` `nl80211_messages` |
| `default_network_interfaces`、`moved_only_when_the_interface_changes` | `src/wifipolicy.rs` `default_network_rule`、`rtnl_message_parse`（默认网络改由 rtnetlink 事件判定，不再解析核心 `GET /ebpf` 的签名） |
| `switches_on_and_back`、`global_is_restored_too`、`list_emptied_restores` | `src/wifipolicy.rs` `wifi_policy_blacklist_and_whitelist`、`wifi_policy_non_wifi_unknown_and_off`；恢复的是 run/mode.json 的默认模式：`src/mode.rs` `mode_actual_follows_policy_then_saved_then_profile` |
| `unreadable_name_keeps_the_state`、`unreadable_name_on_another_network_restores` | `wifi_policy_non_wifi_unknown_and_off`（读不到 SSID：保持现状，NetProxy network_wifi_unix.go） |
| `state_round_trip` | `src/mode.rs` `mode_state_round_trip_and_defaults`（状态改存 run/mode.json） |
| `manual_choice_is_not_overridden`、`short_drop_keeps_a_manual_choice`、`direct_by_hand_is_not_taken_over`、`reload_or_restart_switches_again` | 删除：NetProxy 没有手动标记与 prevMode，面板切模式即改默认模式（mode.go::ApplyMode），重载后由 `mode::calibrate` 校准 |
| `short_drop_keeps_the_direct_mode`、`taking_the_wifi_off_the_list_is_not_debounced` | 删除：NetProxy 事件驱动无离开去抖（network_events_unix.go 每个事件重新判定） |
| `framework_answers`（`cmd wifi status` / `dumpsys wifi` 解析） | 删除：NetProxy 只经 nl80211 读 SSID，concordd 不执行 cmd / dumpsys |
## b3：删除核心单独更新（NetProxy 没有；brief 二.2）

`update.rs::core` / `core_info` / `CoreInfo` / `vlt`、`concordd update core`、`?a=update&op=core`、`&channel=`（只用于核心 Release 通道）、`corebin.rs`（只为核心替换前识别上游动态发布版）、安装时保留面板升级核心（`bin/concord.user`）的逻辑一并删除；核心只随模块更新。模块更新检查保留并对齐 NetProxy `internal/httpapi/updates.go::latestRelease`：只读 update.json 元数据，12 秒、至多 16 KiB、version 1–64 字符、versionCode ≥ 1。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `src/corebin.rs` `elf_kinds`、`tags` | 删除：corebin.rs 随核心更新删除 |
| `src/module.rs` `tags_like_the_awk` | 删除：`tag_newer` 只用于判断面板升级的核心是否比随包核心新 |
| `src/update.rs` `versions`（vlt、asset_matches） | 删除：只用于核心 Release；新增 `release_metadata_like_latest_release`（latestRelease 的 version / versionCode 校验） |
| `tests/daemon.rs` "update: bad channel -> exit 2 with usage" | 改为反向断言 "update core: gone (usage, exit 2)" |
| `tests/daemon.rs` "hung update check: each part {error, detail}"、"update check: each part says its host and curl's reason"、"update check: versions from update.json and the releases" | 迁移：只剩 module 部分，并断言回答里没有 core |
| `tests/daemon.rs` "core upgrade: DNS failure in words" | 迁移为 "module upgrade: DNS failure in words"（同一 DNS 失败文案经模块更新路径） |
| `tests/daemon.rs` "update check: bad channel refused" | 删除：channel 只选核心 Release 通道，随核心更新删除；新增反向断言 "core upgrade: gone (bad op)" |
| `tests/daemon.rs` "core upgrade: an upstream asset (dynamic / static without eBPF) refused, the core kept"、`tests/common/mod.rs::fake_core_elf` | 删除：没有核心替换 |
| `tests/api.rs` `update-bad-channel` 及 golden | 删除（同上）；`update-check.body` 去掉 core 部分 |
| `tests/entries.sh` "panel-upgraded core newer than the bundled one"（golden 中 "Keeping the core upgraded from the panel"）、"a dynamic core upgraded from the panel is replaced…" | 迁移：静态 / 动态两种面板升级核心都被随包核心替换，ui 文案 "the core comes with the module"（`tests/entries/golden.txt` 本就落后于 schema 6，未重录，见 b3 报告） |

## b3：删除 apk.rs（APK 图标 / 应用名读取；NetProxy 没有）

`src/apk.rs`（zip / inflate / 二进制 XML / resources.arsc 读取）、`?a=appicon`、`run/icons` 缓存与清理、`?a=apps` 的 `n`（应用名）删除。`image_type` 移到 `api.rs`（代理组图标仍用），模块 zip 是否含 module.prop 改用 `update.rs::zip_has`（只读 EOCD 与中央目录）。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `src/apk.rs` `inflate_fixed_and_stored` | 删除：不再解压 APK |
| `src/apk.rs` `image_types` | 迁移到 `src/api.rs` `image_types` |
| （无）模块 zip 校验 | 新增 `src/update.rs` `module_zip_needs_module_prop` |
| `tests/daemon.rs` "appicon: obfuscated names…"、"appicon: zh-CN label (X-App-Label)"、"appicon: adaptive icon -> foreground WebP"、"appicon: framework icon -> 404"、"pm list packages -f once for all icons"、"no pm path per package"、"apps: labels from the APKs"、"no-icon cache records the APK's mtime"、"updated APK read again despite the no-icon cache" | 删除（APK 图标与应用名读取已删除）；新增反向断言 "appicon: gone (unknown action)"；代理组图标的测试图片改由 `common/apk.rs::png` 生成 |
| `tests/api.rs` `appicon-png`、`appicon-webp`、`appicon-none`、`appicon-bad`、`appicon-noapk` 及 golden | 删除（同上） |
| `tests/panel_e2e.rs` 仍用 `apk::make` 列出测试应用（图标显示为占位） | 留给 b4（面板去掉图标请求） |

## b3：kite-cn 改从 MetaCubeX meta-rules-dat 下载，删除 mmdb.rs

NetProxy 的 `geoip/cn` 来自 `.github/resources.json`：`https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/geoip/cn.srs`（sing-box 二进制规则集）。concord 读文本规则集，故取同仓库 `meta` 分支同路径的 `geo/geoip/cn.list`（`https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/cn.list`，每行一个 IPv4 / IPv6 网段）。新模块 `src/kitecn.rs`：只用打包的 curl（`fetch::get`）下载到 `run/providers/kite-cn.txt`，逐行校验为网段且不少于 1000 条才替换；updater 在任一路径 `*_BYPASS_CN=1` 时于文件缺失 / 为空时立即、此后每天刷新一次（sing-box 远程规则集默认 update_interval 1d），变化后 `service reload`。gen 不再联网，文件缺失时写空文件。`src/mmdb.rs`（从 Country.mmdb 抽 CN 网段写 run/kited/cn4.txt、cn6.txt）、`geo.rs::cn_lists`、`gen.rs::kite_cn_from_lists` / `merge_cidr_lists` 及 gen 里旧 direct-cn 列表写出删除。Country.mmdb 仍随包、仍由 geo 更新（供核心的 GEOIP 规则）。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `src/mmdb.rs` `extracts_cn_v4_and_v6_with_aliases_once`、`record_sizes_28_and_32_decode_the_same`、`ipv4_only_database`、`rejects_garbage_and_truncation`、`merge_sorts_dedups_and_joins`、`writes_lists_atomically`、`direct_cn_switch_defaults_off`、`shipped_country_mmdb` | 删除：不再从 mmdb 抽网段；新增 `src/kitecn.rs` `kite_cn_list`（网段校验、去重、至少 1000 条、拒绝 HTML） |
| `src/gen.rs` `gen_kite_providers_merge` 中 `merge_cidr_lists` 三条断言 | 删除（函数随 mmdb 来源删除）；provider 路径断言保留 |
| `tests/geo.rs` "direct-cn: new Country.mmdb -> updated, core reloaded"、"direct-cn: cn4.txt only IPv4 CIDRs, cn6.txt only IPv6 CIDRs"、"direct-cn: service.log counts the lists"、"direct-cn: no IPv4-mapped / 6to4 / Teredo alias in cn6.txt"、"direct-cn: same database, lists present -> no rewrite, no reload"、"direct-cn: a missing list is written again and the core reloads"、"direct-cn: no temporary files left in run/kited"、"direct-cn off: the database is updated, no lists written" | 删除：geo 更新不再写 CN 列表（kite-cn 由 kitecn.rs 下载） |
| `src/updater.rs` `plan_from_files` | 迁移：加 kite-cn 任务（缺文件立即、否则 stamp + 1 天、失败退避） |
| （无）订阅失败重试 | 新增 `src/updater.rs` `retry_like_netproxy_worker`：照 NetProxy worker.go workerRetryDelay / classifyWorkerError（网络类 1 分钟起翻倍至 1 小时，其余 15 分钟起翻倍至 6 小时；原固定 30 分钟） |

## b3 第 5 步（部分）：删除 exitip.rs、ebpfprobe.rs；localPlane 读 EBPF_LOCAL_DATA_PLANE

`?a=exitip`（经核心 probe 监听查出口 IP，NetProxy 没有）与 `concordd ebpf probe` / `?a=ebpf_probe` / 启动前能力预检（ebpfprobe.rs）删除：NetProxy 只在请求时探测（host/ebpf.go ProbeEBPF，即 b3 的 `?a=ebpf_diag` → `concord tools ebpf status --json`），能力不足由核心监听器启动失败报告。`exitip::dechunk` 移到 `service.rs`（控制接口 chunked 回答仍需要）。`status.localPlane.setting` 改报 `EBPF_LOCAL_DATA_PLANE`（socket_assign / cgroup），不再读旧键 `EBPF_LOCAL_PLANE`。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `src/exitip.rs` `fields` | 迁移到 `src/service.rs` `dechunk_joins_chunks`（chunked 解码部分）；出口字段解析随功能删除 |
| `src/exitip.rs` `base64`、`through_the_core` | 删除：probe 监听的 Basic 认证与代理请求只服务于出口查询 |
| `src/ebpfprobe.rs` `reasons`、`a_capable_phone_passes`、`missing_required_capabilities_are_reasons`、`cgroup_hooks_are_required_only_for_the_cgroup_plane`、`btf_and_risky_kernels_only_warn`、`conflicts_and_no_root`、`json_has_the_contract_fields_and_the_raw_checks` | 删除：预检本体删除；按需诊断见 `src/ebpfdiag.rs` 的用例（解析 `concord tools ebpf status --json`） |
| `src/ebpf.rs` `probe_config_follows_local_plane` | 删除：`Eb::probe_config` 只供预检 |
| `src/ebpf.rs` `local_plane_status_reads_the_cgroup_feature` | 迁移：改用 `EBPF_LOCAL_DATA_PLANE`，并断言旧键 `EBPF_LOCAL_PLANE=cgroup` 不再被读取（回落定义默认 socket_assign） |
| `tests/daemon.rs` "exitip: core stopped -> running:false"、"exitip: through the core's probe listener"、"exitip: absolute-form proxy request with the panel token"、"exitip: node down -> 502…"、"exitip: no listener -> says the port…"、"exitip failure logged" | 删除（功能删除）；新增反向断言 "exitip: gone (unknown action)" |
| `tests/api.rs` "ebpf_probe: the probe's JSON"、"runs concordd ebpf probe --json"、"POST too"、"a failing probe is an error with its reason" | 删除（功能删除）；新增反向断言 "ebpf_probe: gone (unknown action)"；按需诊断见 `?a=ebpf_diag` 用例 |
| `tests/service.rs` "preflight: start refused, no core"、"reason in service.log"、"reason in run/last_error"、"run/ebpf.probe.json written"、"preflight passed: core started"、"warning logged, report saved" | 改为反向断言 "no preflight: start not refused by a failing probe, nothing probed" |

## b3：gen golden 重录（listener 投影）

基线确认（b3-settings @c3e2a60 本地跑）：`tests/gen.rs` 全部 golden 本就落后于 1e46de3 / a54762c 起的 listener 投影（gen 输出改为 JSON 文本、去掉顶层 `ebpf:`）。`UPDATE_GOLDEN=1` 重录 28 个 `tests/gen/golden/*.yaml` 与 `ebpf-apps-proxy.err`；逐文件按 YAML 语义比对，差异只在 `ebpf`（删）、`listeners`（加 kite-ebpf）、`rule-providers`（加 kite-bypass / kite-cn）、`keep-alive-*` / `tcp-concurrent`（KEEPALIVE_TUNE 退役不再写）、`proxy-groups`（HEALTH_TUNE 退役不再改 lazy / interval，16 个）。用例数不变。
仍失败、留待第 5 步随 cngate / cnx / ebpf.rs 删除处理的断言：`cn-gate:*`、`cn-loose:*`、`cnx:*`、`cnx-loose:*`、`local-plane: EBPF_LOCAL_PLANE=cgroup`、`ebpf-apps-proxy: uid-file written`（都断言旧 `ebpf:` 段 / run/kited 文件）。

## b3：service golden

`tests/common/stub.rs` 假核心控制接口补 `GET /configs`（回 `{"mode":"rule"}`），供 7d3ab4f 起 `mode::calibrate` 在 start / apply / reload 后读取；不补则每次都多出"读不到核心模式，未校准"日志。`tests/service/golden.txt` 重录，唯一差异是修订记录里生成配置的 size（3351 → 3305，KEEPALIVE_TUNE 退役后不再写 keep-alive 三行）。用例数不变。

## b3：dataplane golden

`tests/dataplane/golden.txt` 本就落后于 6191bab / schema 6（失败输出只显示前 80 行 diff，故基线看到的只是 FORWARD REJECT）。重录后差异全部是 b3 已做的删除：r9 `FORWARD -j REJECT` 与 `run/ebpf.v6fwd`（改由 customize.sh 一次清理）、热点 `CONCORD_EB_DNS_PRE` 重定向、旧键回显（DNS_HIJACK、EBPF_DIRECT_CN、EBPF_LOCAL_PLANE、EBPF_TC_PRIO、IPV6_TPROXY、HOTSPOT_IFACES、PROXY_HOTSPOT）、`ebpf probe` 用法。用例数不变；rules.rs 其余 iptables 调用随第 5 步删除。

## b3：tests/api.rs 迁到 schema 6 键

| 原用例（golden） | 新用例（golden） | 说明 |
|---|---|---|
| `status-wifi-direct`、`status-wifi-hidden`（写 `run/wifi_direct.json`，断言 `wifiDirect`） | `status-wifi-policy`、`status-wifi-hidden`（写 `run/mode.json`，断言 `wifiPolicy`） | 设 `WIFI_POLICY_ENABLED=1`、`WIFI_BLACKLIST`；隐藏 SSID 的提示改为 wifipolicy.rs 的「读不到 … 的 Wi-Fi 名称（nl80211 没有给出），保持当前模式」 |
| `settings-ifaces`（`HOTSPOT_IFACES=ap+ wl;an`） | 同名（`EBPF_SHARED_INTERFACE=ap+ wl;an`） | 类型 ifnames，同样拒绝 |
| `settings-direct-cn-bad`（`EBPF_DIRECT_CN=3`） | `settings-bypass-cn-bad`（`EBPF_LOCAL_BYPASS_CN=2`） | 开关只收 0 / 1 |
| `settings-direct-cn-loose`（`EBPF_DIRECT_CN=2` 宽松档 regen） | `settings-bypass-cn-shared`（`EBPF_SHARED_BYPASS_CN=0` regen） | 宽松 / 严格两档随 cngate 删除；同意图：改动走 service apply |
| `settings-direct-cn`（`EBPF_DIRECT_CN=1` regen） | `settings-bypass-cn`（`EBPF_LOCAL_BYPASS_CN=0` regen） | 同上 |
| `settings-wifi-direct-bad` / `-long` / （写入） / `-off`（`WIFI_DIRECT_SSIDS`） | `settings-wifi-blacklist-bad` / `-long` / `settings-wifi-blacklist` / `settings-wifi-blacklist-off`（`WIFI_BLACKLIST`） | 同一套名单语法与 32 字节校验；不 apply、不 ebpf up |
| （无） | `settings-wifi-policy-on`、`settings-wifi-policy-mode-bad` | 新增：`WIFI_POLICY_ENABLED` / `WIFI_POLICY_MODE` 改动不重新生成；枚举校验 |
| `settings-fake6-prefer`："re-applies eBPF"（ebpf up）、`CONCORD_CALLER` 经 ebpf 桩断言 | 同名：反向断言不 ebpf up；`CONCORD_CALLER` 改由 api-service 桩记录（`service … caller=`） | schema 6 没有辅助规则，fake6 属 listener |
| `settings-ebpf-hotspot`（`PROXY_HOTSPOT=0`，先 apply 后 ebpf up） | `settings-ebpf-shared`（`EBPF_SHARED_ENABLED=1`，只 apply） | 同上；`settings-ebpf-app-mode`、`settings-ebpf-dns-upstreams` 同样改断言；新增 `settings-ebpf-dns-mode`（`EBPF_LOCAL_DNS_MODE=hijack`） |
| `settings-dp-key`（`BLOCK_IPV6=0` → ebpf up） | `settings-retired-key`（`BLOCK_IPV6=0` → 400「不能修改」、未写入、不 ebpf up） | BLOCK_IPV6 第 4 步退役（最后一个 dp 键） |
| `status*` golden 的 `dnsHijack`（读 `DNS_HIJACK`） | `dnsMode: {local, shared}`（`EBPF_LOCAL_DNS_MODE` / `EBPF_SHARED_DNS_MODE`） | 旧键读取删除；面板改读留给 b4 |
| API_SERVER=cgi 的新增键列表（`EBPF_DIRECT_CN`、`wifiDirect`、`WIFI_DIRECT_SSIDS`、`EBPF_LOCAL_PLANE`） | 换成 schema 6 键名 | cgi 对比步本就不计这些差异 |

`settings*`、`status*` 其余 golden 按 concordd 的回答重录（退役键与改名键从 editable / readonly 里消失）。

## b3 第 4 步：退役 TPROXY_PORT、BLOCK_IPV6、FAIL_MODE、WATCHDOG、WATCHDOG_MAX

`settings.def` 改为 `@retired`（docs/settings-schema-6.md §2.4）；`retired_keys_logged_kept_and_ignored` 加这 5 键。行为：

- gen 不再写 `tproxy-port`（订阅里的仍被丢弃）；核心 `ipv6` 由 override `IPV6=1` 或「启用的路径且其 `EBPF_*_IPV6=1`」决定（原 `IPV6_TPROXY=1`；推断：这是 IPV6_TPROXY「让核心讲 IPv6」的直接继承）。
- `service start` 不再检查 / 等待 TProxy 端口，以控制器端口监听为就绪（NetProxy waitForServiceReady 以 Service API 就绪）；报错改为 `controller port N not listening`。
- 核心总由 concordd 托管（原 WATCHDOG=1 的行为）；`CONCORD_NO_SUPERVISE`（仅测试，同 `concordd serve`）时直接运行。
- supervisor：意外退出只记 service.log 与 run/last_error、删 pid 文件，不重启、不拆辅助规则、不做 Ebpf::cleanup（NetProxy lifecycle.go unexpectedExit 只上报；遗留由核心 eBPF 入站下次启动回收）。
- status `dnsHijack` → `dnsMode`；diag 的 `IPV6_TPROXY` / tcp6 监听行改报 `EBPF_LOCAL_IPV6` / `EBPF_SHARED_IPV6`。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `tests/daemon.rs` "crash (FAIL_MODE=open): data plane down"、"crash: the core's eBPF leftovers cleaned up by the daemon (Ebpf::cleanup)" | 改为反向断言 "crash: no data plane command (no rules down / up)"、"crash: no eBPF clean-up in the daemon" |
| `tests/daemon.rs` "core restarted after the backoff, data plane up"、"scripts run with the daemon's lock (CONCORD_LOCKED)"、"lock released after the restart"、"lock busy: crash handling waits"、"lock free again: crash handled (retry)"、"restarted after the retry"、"gives up after WATCHDOG_MAX crashes"、"adopted core restarted" | 删除：NetProxy 不自动重启 sing-box（WATCHDOG / WATCHDOG_MAX 退役），没有要等锁的崩溃处理；新增 "crash: run/last_error says …"、"crash: pid file removed"、"crash: not restarted (core-start starts a new one)"、"no lock left behind"、"adopted core's crash: no data plane command"；"crash logged"、"new core pid"、"adopted core's crash noticed" 保留（日志改为 `…; not restarted`）。CONCORD_LOCKED 传递仍由 api / service 用例覆盖 |
| `tests/daemon.rs`、`tests/service.rs` 里设 `TPROXY_PORT`、`WATCHDOG`、`WATCHDOG_MAX` | 删除这些设置（键已退役）；假核心仍按 `STUB_TP` 监听 |
| `src/settings.rs` `definition_parses`：`BLOCK_IPV6` 是 dp、不是 regen | 改为「没有任何 dp 键」 |
| `tests/gen.rs` `full-ipv6-tproxy`（`IPV6_TPROXY=1`） | `full-ipv6-paths-off`（两路 `EBPF_*_IPV6=0`，核心 `ipv6` 只随 override） |
| `tests/gen.rs` `ebpf-settings` 的 `PROXY_HOTSPOT` / `HOTSPOT_IFACES` / `IPV6_TPROXY` / `TPROXY_PORT` / `EBPF_TC_PRIO`，`ebpf-apps-bypass-no-hotspot` 的 `PROXY_HOTSPOT` | 改用 `EBPF_SHARED_ENABLED`、`EBPF_SHARED_INTERFACE`（精确名）、`EBPF_LOCAL_IPV6` / `EBPF_SHARED_IPV6`、`EBPF_TC_PRIORITY`；TPROXY_PORT 退役不再设 |
| `tests/settings/*.out` / `*.log` | 重录：迁移不再补 5 个退役键，旧装里的行保留并各写一行 INFO |
| `tests/gen/golden/*` | 重录：去掉 `tproxy-port`；`ipv6` 随启用路径（新装默认 local IPv6=1 → true） |

## b3 第 5 步：删除 ebpf.rs、watch.rs、rules.rs、cngate.rs、cnx.rs（kited 时代的数据面与国内直连门控；NetProxy 没有）

数据面只剩核心的 eBPF 入站（listener `kite-ebpf`，gen.rs 从 settings.ini 写出，docs/ebpf-config.md §12）：它随核心启动、随 `PUT /configs` 热重载重建，内核拒绝时由核心自己报错（启动失败或重载 REJECTED）。concordd 不再加任何 netfilter 辅助规则（`concordd service rules up|down`）、不再跟随 `GET /ebpf` 的状态（FAIL_MODE=closed 守卫、特性回退、热重载后再查数据面），也不再按规则顺序门控国内直连（cngate.rs 严格 / 宽松档、cnx.rs 进程规则按 uid 排除、`run/cn_direct.json`、`status.cnDirect`）：kite-cn 只是两路的 `bypass-rule-set`（NetProxy android.json geoip/cn 同样无门控）。`concordd ebpf status|diag [--json]` 改为核心预检 `concord tools ebpf status --json`（ebpfdiag.rs，NetProxy host/ebpf.go ProbeEBPF）；`service diag` 的 iptables / ip rule / `GET /ebpf` 段改为同一预检。`status` 去掉 `dataplaneActive`、`ebpfIgnored`、`cnDirect`，`localPlane` 改为 `{"setting": EBPF_LOCAL_DATA_PLANE}`。`concord-core-ebpf` 路径依赖（只为 `Ebpf::cleanup`）与 `.cargo/config.toml` 空对象去掉，Cargo.lock 重生成。

| 删除 / 改写的用例 | 去向 / 删除原因 |
|---|---|
| `tests/dataplane.rs` 全文件与 `tests/dataplane/golden.txt`（辅助规则 up / down 调用序列 golden、`GET /ebpf` 状态、`concordd ebpf status|diag` 输出、FAIL_MODE=closed 守卫、last_error、特性回退、STUB_NOISE / STUB_FAIL 分支覆盖） | 删除：被测对象 rules.rs / ebpf.rs / watch.rs 随功能删除（concordd 不再执行 ip / iptables / tc，brief 三；NetProxy 没有辅助规则也不轮询数据面）。`concordd ebpf status|diag` 的新实现由 `src/ebpfdiag.rs` `ebpf_diag_parse_and_format`、`ebpf_diag_options_from_settings` 与 `tests/api.rs` 的 `a=ebpf_diag` 覆盖；`service diag` 经假核心 `tools ebpf status` 应答进 `tests/service/golden.txt` |
| `tests/gen.rs` `cn-gate:*`、`cn-loose:*`、`cnx:*`、`cnx-loose:*`（约 317–560 行）与 fixture `tests/gen/fixtures/cn-gate.yaml` | 删除：旧 `ebpf:` 段的 direct-cn / direct-cn-modes / direct-v4-file / direct-cn-exclude-uid-file 与 `run/cn_direct.json` 随 cngate.rs / cnx.rs 删除。同意图新增 `kite-cn:*`（默认两路命名 kite-cn、file rule-provider、缺文件时 gen 写空文件不联网、已下载列表不被覆盖、只开一路时只该路命名、手写 rule set 去重排序） |
| `tests/gen.rs` `local-plane: tc (default)…`、`local-plane: EBPF_LOCAL_PLANE=cgroup…` | 迁移为 `local data plane:*`：默认 socket_assign、`EBPF_LOCAL_DATA_PLANE=cgroup` → listener local `data-plane: cgroup`，并反向断言退役键 `EBPF_LOCAL_PLANE=cgroup` 不被读取 |
| `tests/gen.rs` `ebpf-apps-proxy: uid-file written with the selected apps' uids`（`run/kited/uids`） | 迁移：断言所选应用在用户 0 / 10 的 uid 出现在 listener `include-uid`，且不再写 `run/kited` |
| `tests/api.rs` `status-cn-direct`、`status-cn-loose` 及 golden | 删除（cngate.rs 删除）；新增反向断言 "status: no cnDirect / dataplaneActive"（遗留 `run/cn_direct.json` 不再被读） |
| `tests/lock.rs` 读 `src/ebpf.rs`（"concordd service rules / ebpf status take no lock of their own"）、`src/watch.rs`（"the core watch tries the state lock without waiting"） | 改为 `src/ebpfdiag.rs` 不取锁，并断言 ebpf.rs / watch.rs / rules.rs 已删除 |
| `tests/lock.rs` "lock: holder pid recorded, CONCORD_LOCKED exported to the data plane child"（`service stop` 的 `ebpf down` 子进程，role `lock-child`） | 删除：`service stop` 不再有数据面子进程；CONCORD_LOCKED 传给子进程仍由 `tests/daemon.rs`（`daemon-cmd` 记录 `locked=`）覆盖；"stop released the lock" 保留 |
| `tests/settings.rs` 读 `src/ebpf.rs`："concordd ebpf reads RESERVED4/6 from the settings definition"、"no hard-coded reserved list" | 迁移到 `src/gen.rs`（kite-bypass 由 RESERVED4 / RESERVED6 生成；硬编码检查只看单元测试之外的代码） |
| `tests/common/stub.rs` `api-ebpf`（含 `probe` 分支：`concordd ebpf probe --json`）、`service-ebpf`（`ebpf.fail`）、`lock-child`、按名字的 `ip` / `iptables` / `ip6tables` / `tc` / `pidof`（只服务 dataplane.rs）、`cmd` / `dumpsys`（只服务已删的 wifi_direct.rs）；假核心控制接口的 `GET /ebpf` 与 `ebpf.after.json` | 删除（调用方全部删除）；假核心新增 `tools ebpf status …` 应答（`$STUB_DIR/ebpf.status.json` 或一份通过的报告），供 `service diag` / `a=ebpf_diag` 运行时不误启动假核心 |
| `tests/common/doubles.rs` `mock_probe`（核心 probe 监听替身，回答出口 IP 查询 exitip） | 删除：exitip.rs 已删（见上节）。`tests/panel/e2e.py` 的出口 IP 卡片检查（"dashboard: exit IP card…"、"exit lookup failure…"、"exit lookup retry"）在面板去掉该卡片前会失败——留给 b4 |
| `tests/service.rs` "service start (data plane refused)"（`ebpf.fail`）与 golden 中的 `ebpf.sh up / down / status` 调用行 | 删除：start / stop / status 不再执行数据面命令；内核拒绝 listener 由核心启动失败覆盖（"service start (core exits)"）。〔第二十九轮更正：tests/core_listener.rs 实测核心起不来 listener 时并不退出、只记日志（Q-G），`service start` 时按 NetProxy 算启动失败（Q-G ④，第二十九轮 c2）：同意图用例 "start: a listener the core did not start fails the start"、"start: listener fault: in run/last_error, core stopped, no revision, last good profile kept"〕 |
| `tests/service.rs` "apply: data plane error after the hot reload is reported, not 已热重载"、"apply: data plane error in run/last_error"、"apply: data plane still running after the hot reload: OK"、"reload: data plane error after the hot reload is reported"（F1-1，`GET /ebpf` 前后对比） | 删除：`Ebpf::after_reload` / `data_plane_refused` 随 ebpf.rs 删除。〔第二十九轮更正：原依据「listener 拒绝即 `PUT /configs` 错误」不成立——tests/core_listener.rs 在打包核心上实测回 204、故障只进日志（docs/open-questions.md Q-G）。同意图用例已恢复为 "apply: a listener the core did not start after the hot reload is REJECTED, not 已热重载"、"apply: listener fault: the running profile is put back"、"apply: listener fault in run/last_error, core not restarted"、"apply: the kite-ebpf listener not started …"、"apply: a fault line printed just after the core's answer is still read"、"apply: listeners started after the hot reload: OK …"、"reload: a listener the core did not start after the reload is reported"、"rollback: a revision whose listener did not start is REJECTED …"（service.rs listener_faults，c1d b82aa51 / af2372e）〕 |
| `tests/service.rs`、`tests/api.rs`、`tests/daemon.rs`、`tests/lock.rs`、`tests/panel_e2e.rs` 设置的 `CONCORDD_EBPF_CMD` | 删除：concordd 不再读该变量（`util::run_ebpf` / `ebpf_cmd` 删除）。daemon 崩溃用例的 "no data plane command" 反向断言保留（同时查 `service rules`） |
| `src/settings.rs` `controller_port` 用例里 `ebpf.rs` 的 include_str 检查 | 删除该项（文件已删）；service / wifipolicy / mode / api / gen 照旧检查 |

## b3 第 5 步：退役 TPROXY_MARK、ROUTE_TABLE、RULE_PREF、EBPF_STEER_MARK、EBPF_ROUTE_TABLE、EBPF_RULE_PREF

`settings.def` 改为 `@retired`（只读键，原供热点 TPROXY 兜底与 kited 引流的 fwmark / 路由表 / ip rule；eBPF 入站用 socket_assign / packet_rewrite，不走策略路由，concordd 早已不读）。"EBPF_STEER_*" 按组理解为 kited 引流三键（推断）。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `tests/settings.rs` "migrate: eBPF keys added"（`EBPF_STEER_MARK=0x10000000`） | 改断言 `EBPF_TC_PRIORITY=1` |
| `src/settings.rs` `retired_keys_logged_kept_and_ignored` | 加这 6 键 |
| `tests/api/golden/settings*.body`、`tests/settings/*.out` / `*.log` | 重录：readonly 里去掉这 6 键；旧装里的行保留并各写一行 INFO |

## core-ebpf：selfbypass 汇编器并入 core-ebpf-asm（feat/asm-unify）

`native/core-ebpf/selfbypass/src/{asm,programs}.rs` 删除，`core-ebpf-asm` 成为唯一指令来源（只出 bpfel；selfbypass 的大端编码 `ByteOrder::Big` 随之删除）。`ProgramSpec::instructions()` 返回 `core_ebpf_asm::insn::Program`，`sys::load_program` 加载 `Program::to_bytes()`。

| 原用例（selfbypass） | 新位置 | 说明 |
|---|---|---|
| `programs_tests.rs::self_bypass_instructions_use_socket_cookie`（self_bypass_test.go::TestSelfBypassInstructionsUseSocketCookie） | `core-ebpf/asm/tests/selfbypass_programs.rs` 同名 | 断言改在汇编后的 `RawInsn` 上 |
| `programs_tests.rs::self_bypass_storage_instructions_publish_and_shadow`（TestSelfBypassStorageInstructionsPublishAndShadow） | 同上 同名 | 大端 `marshal` 能否编码的检查删除（只出 bpfel） |
| `programs_tests.rs::self_bypass_instructions_record_owner`（TestSelfBypassInstructionsRecordOwner） | 同上 同名 | `jne … "allow"` 改为断言跳转目标槽位即 `r0 = 1` |
| `programs_tests.rs::socket_addr_storage_mark_reads_the_socket_pointer_at_offset_64` | 同上 同名 | |
| `programs_tests.rs::socket_cookie_delete_skips_absent_maps` | 同上 同名 | |
| `programs_tests.rs::process_tracker_instructions_assemble`（process_tracker_test.go::TestProcessTrackerInstructions） | 同上 同名 | |
| `programs_tests.rs::process_tracker_uid_uses_classic_network_byte_order`（TestProcessTrackerUIDUsesClassicNetworkByteOrder） | 同上 同名 | 按操作码 0xdc（END/TO_BE）/ 0xd7（ISA v4 bswap）判定 |
| `programs_tests.rs::process_tracker_instructions_count_only_update_failures`（TestProcessTrackerInstructionsCountOnlyUpdateFailures） | 同上 同名 | |
| `programs_tests.rs::process_tracker_release_instructions_delete_each_map`（TestProcessTrackerReleaseInstructions） | 同上 同名 | |
| `programs_tests.rs::process_tracker_policy_branch_metadata_follows_default` | 同上 同名 | |
| `programs_tests.rs::cgroup_mark_probe_instructions_shape` | 同上 同名 | |
| `programs_tests.rs::program_spec_selects_the_upstream_builder` | `selfbypass/src/kernel.rs` `program_spec_tests` 同名 | 另补 storage_fd = -1 → `None` 一例 |
| `asm_parity_tests.rs::{self_bypass_programs_match, process_tracker_programs_match, probes_match}`（两套汇编器字节一致） | `asm/tests/selfbypass_programs.rs::programs_match_the_former_selfbypass_assembler_byte_for_byte` | 旧汇编器删除前把同样 32 组输入（另加 real.rs 两个 HaveProgramHelper 探测，共 34 行）的小端字节录成 `asm/tests/golden/selfbypass_programs.txt`，新用例逐字节比对 |
| —（新增） | `selfbypass/src/kernel.rs::metadata_and_stat_constants_match_the_programs` | selfbypass 用户态常量（metadata 位、stat 下标、sockaddr sk 偏移、policy_metadata）与 asm crate 一致 |
| `sys.rs::privileged_map_roundtrip_and_program_load`（`#[ignore]` + KITE_EBPF_PRIV=1） | 同处 | 改用 `core_ebpf_asm::self_bypass::create_instructions` 与 `insn::exit` |
| `asm.rs::labels_resolve_to_slot_offsets_across_lddw` | `asm/tests/selfbypass_programs.rs` 同名 | 同样的字节断言，改用 asm crate 构造器 |
| `asm.rs::missing_and_duplicate_symbols_fail` | `asm/src/insn.rs::label_errors` | 已有同意图用例（`AsmError::UnknownLabel` / `DuplicateLabel`） |
| `asm.rs::big_endian_swaps_register_nibbles_and_fields` 小端一半 | `asm/src/insn.rs::encodes_like_the_kernel`（`store_mem(RFP, -8, R0, DWord)` 同字节） | 大端一半删除：定案只出 bpfel（brief 二.3），大端编码随 `ByteOrder::Big` 删除 |
| `asm.rs::opcode_classification` | `asm/src/insn.rs::encodes_like_the_kernel`（`host_to_be` = 0xdc） | 其余断言针对 selfbypass `Insn` 的内省方法（`builtin` / `jump_op` / `alu_op` / `is_load_map_ptr`），该类型随 asm.rs 删除；迁移后的指令用例改在汇编结果 `RawInsn` 上判定 |

### feat/asm-unify-2（程序名与 metadata / stat 常量单源）

`core-ebpf-asm::program_name` 成为程序名唯一来源（含 `ASM_PROGRAM_NAMES`）；`core-ebpf-abi::tables::ASM_PROGRAM_NAMES` 删除，selfbypass `kernel::program_name` 改为 re-export；selfbypass 的 `SOCKET_METADATA_*`、`STAT_*`、sockaddr 偏移由 asm 派生。

| 原用例 / 位置 | 新位置 | 说明 |
|---|---|---|
| `selfbypass/src/kernel.rs::metadata_and_stat_constants_match_the_programs`（上表「新增」行） | 同文件 `metadata_and_stat_constants_keep_the_upstream_values` | 常量已同源，「两份相等」改为钉住上游取值（metadata 1/2/4、stat 0/1、偏移 64、`policy_metadata` 四组真值表） |
| `core-ebpf-abi::tables::ASM_PROGRAM_NAMES`（原处无用例；abi 的 `all_short` 只查 MAPS / PROGRAMS） | `asm/src/program_name.rs`（新增 `all_short` 编译期断言 ≤15 字节 + `names_are_unique_and_upstream`） | 只增不减：唯一、`sb_` 前缀、共 13 个 |
| —（新增） | `selfbypass/src/kernel.rs::program_names_come_from_the_asm_table` | 用户态加载的 11 个名字都在 asm 表里 |

## core-ebpf：feat/b1g-port（LPM 闸门收口 + 上游单测移植）

原暂存于 `native/core-ebpf/MIGRATION-b1g-port.md`（integrate/ebpf 当时还没有本文件，为免 add/add 冲突），b3 合入后并入此处，原文件删除（条目逐条照搬，仅把小节降一级；末尾「后续」为并入时补注）。
上游：reF1nd/sing-box @8fcc403（下称 sb）、reF1nd/sing-ebpf @c897f17c110c（下称 se）。

### 迁移（本仓库内移动，无删除）

| 原位置 | 新位置 | 说明 |
|---|---|---|
| runtime-core kernel.rs::known_unsafe_lpm_trie_release_table | probe lib.rs::known_unsafe_lpm_trie_releases（表并入） | LPM 闸门只留 probe 一份 |
| runtime-core kernel.rs::lpm_refused_on_affected_kernel_without_fix_btf | probe kernel_compat.rs::refused_on_affected_kernel_without_fix_btf | 同上 |
| runtime-core kernel.rs::lpm_allowed_when_btf_carries_fix_or_release_unaffected | probe kernel_compat.rs::allowed_when_btf_carries_fix_or_release_unaffected | 同上 |
| runtime-core kernel.rs::lpm_zero_entries_skips_and_probe_runs_once | probe kernel_compat.rs::zero_entries_skip_and_probe_runs_once | 同上 |
| selfbypass kernel_compat.rs::unsafe_lpm_releases | probe lib.rs::known_unsafe_lpm_trie_releases（表并入） | 同上 |
| selfbypass kernel_compat.rs::lpm_safety_uses_btf_as_positive_signal | probe lib.rs::lpm_trie_safety_fails_closed_without_btf_evidence（已覆盖） | 同上 |
| selfbypass kernel_compat.rs::lpm_policy_check | probe kernel_compat.rs::message_text | 同上 |

### 新增（上游单测移植）

| 上游 | 本仓库 |
|---|---|
| sb fakeip_icmp_route_test.go::TestInterfaceRoutesIPv6Prefix（特权） | probe netlink.rs::interface_routes_ipv6_prefix_selects_the_kernel_route（#[ignore]+KITE_EBPF_PRIV=1） |
| se runtime/maintenance_test.go::{TestUpdateMapPressure, TestMaintenanceJobSchedule, TestMaintenanceDeadlineCannotPostponePendingWork} | config maintenance.rs::test_* |
| sb maintenance_test.go::{TestTCAssignmentPressureHysteresis, TestTCAssignmentPartialUsageIsNotPressureEvidence} | config maintenance.rs::test_* |
| sb shared_rewrite_test.go::{TestUpdateSharedRewriteFlowPressure, TestFlowUsagePressure, TestSharedFlowWakeMaintainsPressureSweeps, TestSharedFlowWakeContinuesIncompleteScan} | config maintenance.rs::test_* |
| se map_test.go::{TestBatchScanResumesWithinBudget, TestBatchScanYieldsAfterShortNonterminalBatch} | maps tests.rs::test_* |
| se selection_test.go::TestBatchSelectionUsesObservedCommandResult | maps tests.rs::test_batch_selection_uses_observed_command_result |
| se map_integration_test.go::{TestMapBatchIntegration, TestLRUFallbackBoundedIntegration, TestMapScanBudgetIntegration}（特权） | maps tests.rs::test_*（#[ignore]+KITE_EBPF_PRIV=1） |
| sb interface_monitor_retry_test.go（12 个：TestNextTCRetryDelay … TestRetryLoopStopsBeforeUpdateWhenCancelled） | runtime-core retry/tests.rs::test_*（Go 协程+通道 harness 改为脚本化 LoopSource，同步驱动） |
| sb interface_monitor_retry_components_test.go（7 个） | runtime-core retry/tests.rs::test_*（时序型 health-check 测试改为脚本化 drift tick） |
| sb inbound_policy_test.go::{TestBypassRuleSetRetryCountOnlyCountsSchedulerRetries, TestUpdateBypassRuleSetWakesTheSchedulerOnFailure} | config ruleset_retry.rs::test_*（TestBypassRuleSetExpectedVersionTracksTheLatestAttemptEvenOnFailure 早已在 ruleset.rs） |

### 未移植（随所属骨架）
- sb maintenance_test.go 其余三条：已核对，见下文「core-ebpf：maintenance_test.go 未移植的一条」节（两条已在 tc::janitor 移植；TestTCSweepReportsIndependentMapValidity 已随 d.8 移植到 tc::sweep_diagnostics，fix/r16-d8-maintenance）。
- sb udp_nat_test.go / udp_nat_activity_test.go / udp_state_test.go / udp_reply_socket_pool_test.go：依赖 UDP NAT 服务本体（ext），未移植。

后续（并入时核对，2026-12-30）：
- 上面 udp_nat 四个文件：已由 feat/udp-nat-service@0c24b86 移植到 `native/core-ebpf/udp-nat`（`service_tests.rs` 对 udp_nat_test.go / udp_nat_activity_test.go，`client_state_tests.rs` 对 udp_state_test.go 的 `udpClientTable` 部分，`reply_socket_pool.rs` 内 udp_state_test.go 的 ReplySocketPool 用例）；`sharedUDPClientTable`（shared_rewrite_udp_state.go）仍未移植（确认，见 `client_state_tests.rs` 文件头）。udp_reply_socket_pool_test.go 是否逐条对上未核（推断：需在 udp-nat crate 内逐名比对）。
- maintenance_test.go 其余 3 个（已核对，铉住版 reF1nd/sing-box beta.6-reF1nd.1 的 `protocol/ebpf/maintenance_test.go` 与 `tc_maintenance.go` 和 8fcc403 逐字节相同，行号通用）：
  | 上游（铉住版行号） | 本仓库 |
  |---|---|
  | maintenance_test.go:31-62 TestTCReturnReleaseSchedulesEarlierThanNormalCooldown | tc janitor.rs::return_release_schedules_earlier_than_normal_cooldown（另有 released_routes_are_not_swept_before_their_release_interval 走 `maintain` 的同一路径） |
  | maintenance_test.go:71-85 TestReleasedReturnRoutesAreReclaimedInTime | tc janitor.rs::released_return_routes_are_reclaimed_in_time |
  | maintenance_test.go:87-116 TestTCSweepReportsIndependentMapValidity | tc sweep_diagnostics.rs::tc_sweep_reports_independent_map_validity（d.8，见下文「core-ebpf：maintenance_test.go 未移植的一条」节） |
  `release_interval`、`released_routes_pull_the_next_round_in`、`partial_sweep_continues_and_failure_backs_off` 是本仓库自加用例，不对应上游测试名。
  逐条核对（第六轮 verify-4，对 ck-goref-np 铉住版原文；行号为函数首行到右括号，第五轮记的 31-61 / 71-86 / 87-115 已更正，确认）：
  - 31-62：两段自定义 schedule（30 s 冷却 + 1 s continuation/pressure；第二段只有 Watchdog/Cooldown）、`Finish(now, true, false, nil)` 后
    以 2 s 与 `tcReturnReleaseInterval(1, 100)`（=1 s）调度，断言 1.5 s / 500 ms 未就绪、3 s / 2 s 就绪——Rust 4 个断言逐条相同。
    Rust 直接调 `job.schedule`，`releaseDue <= 0` 不调度的守卫（tc_maintenance.go:51-54）在 `maintain` 里（janitor.rs `release_due > ZERO`）。
  - 71-85：`tcAssignmentMaintenanceSchedule().Cooldown <= 2s`、`(1, 32768)`→1 s、`(8192, 32768)`→250 ms、`(1, 0)`→1 s——4 个断言逐条相同。
  - 87-116：断言 `recordTCAssignmentSweep` 的 6 组原子量（两张表的 UsageKnown 分开、失败扫描保留上次 return 计数与峰值、FailureMap、
    峰值不随低占用下降），已移植（d.8）：同样三次 record、同样 6 项断言，经 `TcSweepDiagnostics::fill` 读出（M4e–M4i）。
  config maintenance.rs 里另外 5 条（sing-box 13-29、64-69；sing-ebpf runtime 13-56、58-74、76-89）注释补上行号。

## ebpfdiag 改用 core-ebpf-config::diagnostic（docs/migration-merge）

`src/ebpfdiag.rs` 自带的 `parse_report` / `format_report`（concordd `json::Value` 读报告）删除，改用 core-ebpf-config
`parse_probe_report` / `format_probe_output`（NetProxy `src/netproxyd/internal/inbound/diagnostic.go` 的唯一一份移植）；
`ProbeOptions` / `options_from_settings` / `run` 不变。差分参照：NetProxy dfa0788 `diagnostic.go::ParseProbeReport` +
`FormatProbeOutput`，Go 1.26 `GOEXPERIMENT=jsonv2`，仓库外构建，39 组输入（正常报告、各结论、null、错类型、负数 / 超界 /
小数计数、重复键、大小写键、未知字段、顶层数组 / null / `{}`、尾随垃圾、Unicode）；修正后 core-ebpf-config 与 Go 39/39 一致
（解析失败只比前缀「解析 concord eBPF JSON 诊断报告失败: 」，其后的库错误文本 Go 与 serde 本就不同）。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `src/ebpfdiag.rs::ebpf_diag_parse_and_format` | 同名 | 改调 `parse_probe_report` / `format_probe_output`，断言不变 |
| —（新增） | `src/ebpfdiag.rs::ebpf_diag_text_unchanged_for_the_stub_report` | 桩核心报告（`tests/common/stub.rs` 同形）的面板全文逐字等于改动前 concordd 的输出 |
| —（新增） | `src/ebpfdiag.rs::ebpf_diag_raw_keeps_the_core_report` | `--json` / `?a=ebpf_diag&raw=1` 仍是核心报告压缩后的原样（未知字段与顺序保留） |
| 旧 concordd 读报告：字段类型不对时按缺省（`"ipv6":"yes"` → 不检测、`"findings":{}` 忽略、`"pass":1.0` / `-1` / `1e2` → 截断或 0、`"preflight":"true"` → 未返回预检报告、重复键取其一、`network` 里非字符串元素丢弃） | core-ebpf-config `diagnostic.rs::unmarshal_follows_go_json_v2` | **行为变化**：与 Go json/v2 一致，均报「解析 concord eBPF JSON 诊断报告失败: …」；负数计数照 Go `int` 原样显示（`通过 -1 项`）。核心按 sing-box 稳定格式输出时不会出现这些输入（推断） |
| core-ebpf-config 原 `parse_probe_report`：null 字段报错、`summary` 计数 u64（负数报错、超 i64 仍接受）、顶层或 `summary` / finding 为数组时按位置填充 | 同上 | 修正为 Go 语义：null → 零值；计数 i64（diagnostic.go:159 `int`）；数组处报解析失败；重复键仍报错 |
| —（新增） | core-ebpf-config `diagnostic.rs::format_matches_go_reference` | FAIL / UNKNOWN / WARN 混合、未知 reason / scope、exact_object_load、命令错误行的全文与 Go 参照逐字一致 |

## b4：面板迁到 schema 6（feat/b4-panel-2；tests/panel/e2e.py）

面板（panel/src）改用 b3 后的设置键与状态：网络页按 NetProxy inbound 分「本机 / 共享」两路（EBPF_LOCAL_* / EBPF_SHARED_*）、Wi-Fi 策略（WIFI_POLICY_* / WIFI_BLACKLIST / WIFI_WHITELIST）、出站模式经 concordd `?a=mode`（不再直接 PATCH 核心）、eBPF 诊断读 `?a=ebpf_diag` 的 `{text}`、状态读 `dnsMode {local, shared}`；出口 IP 卡片、应用图标 / 应用名、退役键的开关、核心更新行随后端功能删除。e2e 用例数不减：每条退役断言改为同意图新断言或反向断言（功能不在了就断言它确实不在）。

| 原断言（e2e.py） | 新断言 / 去向 |
|---|---|
| "dashboard: exit IP card (looked up through the core)"、"dashboard: organisation shown" | "dashboard: DNS modes shown (status dnsMode local / shared)"、反向 "dashboard: no exit address card (a=exitip gone)"（exitip.rs 在 b3 删除，NetProxy 没有） |
| "dashboard: exit IP follows the selected node"、"organisation of the selected node"、"exit lookup failure shows the core's answer"、"failed lookup says so instead of a dash"、"exit lookup retry"、"mode: back to rule after the exit tests" | 删除（同上，功能删除）；新增反向 "dashboard: the core's GET /ebpf is never asked (kited-era state gone)"；"the browser never asks an IP service itself" 保留 |
| "mode: PATCH /configs global" | 同名加注 "(through concordd a=mode)"：面板改 POST `?a=mode`，由 concordd PATCH 核心；新增 "mode: default mode saved by concordd (run/mode.json)" |
| "cn-direct: the strict generation is read…"、"no global-mode note in rule mode (strict)"、"core switched to global"、"strict + global says the core pauses CN direct…"、"strict + global no longer claims…"、"core back to rule"、"global-mode note gone back in rule mode"、末尾 "network: strict + global asked the core's GET /ebpf" | 删除：cngate.rs / status.cnDirect / GET /ebpf 在 b3 第 5 步删除（kite-cn 只是两路的 bypass_rule_set，无门控）；同意图见下方 kite-cn 行 |
| "cn-direct: choice on 网络"、"settings: 网络 / 国内 IP 直连 -> 严格 / 宽松 / 关闭 (EBPF_DIRECT_CN=1/2/0)"、"cn-direct: switching it re-generates the profile"、"loose re-generates the profile" | 反向 "kite-cn: no strict / loose choice left (EBPF_DIRECT_CN retired)"；"settings: 网络 / 绕过中国大陆 IP (EBPF_LOCAL_BYPASS_CN …)"（两次往返）、"kite-cn: switching the local path re-generates the profile" |
| "cn-direct: reason with the rule shown"、"no global-mode note in strict mode"、"loose shown as active"、"loose says global mode still sends CN IPs direct"、"loose lists the overridden rule"、"loose counts the overridden rules…"、"loose notes without rules…"、"pending change shown"、"no overridden rules once off"、"uid-covered process rules listed" | 删除：严格 / 宽松档、规则顺序门控、cnx 按 uid 排除随 cngate.rs / cnx.rs 删除（MIGRATION「b3 第 5 步」）；"被覆盖的规则" 不再出现并入上面的反向断言 |
| "settings: 网络 / 代理热点 / USB 共享 (PROXY_HOTSPOT)"、"settings: data plane re-applied after a dp key"（ebpf up） | "settings: 网络 / 接管共享流量 (EBPF_SHARED_ENABLED …)"、"settings: the profile is applied again after a regen key"（schema 6 没有 dp 键，改动走 service apply） |
| "settings: 网络 / 共享网卡 (HOTSPOT_IFACES=ap+ rndis+)" | "settings: 网络 / 共享网卡 (EBPF_SHARED_INTERFACE=wlan2 rndis0)"、新增 "共享网卡 wildcard refused"（精确名，settings-schema-6 §3） |
| "settings: 网络 / IPv6 透明代理 (IPV6_TPROXY)"、"IPV6_TPROXY restarts the core" | "settings: 网络 / IPv6 (EBPF_LOCAL_IPV6 …)"（两次往返）、"EBPF_LOCAL_IPV6 regenerates the profile" |
| "fake6: changing the priority re-applies the data plane"（ebpf up） | "fake6: changing the priority regenerates the profile"（与 tests/api.rs settings-fake6-prefer 一致） |
| "local-plane: choice on 网络, tc by default"（EBPF_LOCAL_PLANE） | "local data plane: choice on 网络, socket_assign by default"、新增 "数据面 -> cgroup / socket_assign" 往返与 "cgroup regenerates the profile" |
| "settings: DNS / 接管 DNS (DNS_HIJACK)" | 反向 "settings: no 接管 DNS switch on DNS"；"settings: 网络 / DNS 模式 -> 劫持 / 遵循策略 (EBPF_LOCAL_DNS_MODE)"、"dns mode: … regenerates"、"dns mode: status dnsMode.local follows the setting (was dnsHijack)" |
| "wifi-direct: list on 网络"、"settings: 网络 / Wi-Fi 名称 (WIFI_DIRECT_SSIDS=…)" ×3、"saving the list regenerates nothing"、"a quote left open is refused"、"refused value not saved" | "wifi-policy: blacklist on 网络"、"settings: 网络 / 黑名单 (WIFI_BLACKLIST=…)" ×2 + "启用 (WIFI_POLICY_ENABLED)"、"wifi-policy: saving the switch and the list regenerates nothing"、引号两条同名迁移 |
| "wifi-direct: switched state with the Wi-Fi shown (status wifiDirect)"、"hidden SSID reason shown (Android 10+ location)"、"off when the list is empty" | "wifi-policy: switched state with the Wi-Fi shown (status wifiPolicy)"（写 run/mode.json）、"name not read: the reason shown (status wifiPolicy note)"（nl80211 读不到名字，b3 不再读 dumpsys / 定位提示）、"off when switched off (the list is kept)" + "turning it off keeps the list" |
| "settings: 网络 / 阻止 IPv6 (BLOCK_IPV6)" | 反向 "settings: no 阻止 IPv6 switch (BLOCK_IPV6 retired)"（b3 第 4 步退役） |
| "settings: 覆写 / 健康检查优化 (HEALTH_TUNE)"、"最短检查间隔 (HEALTH_MIN_INTERVAL)"、"保活优化 (KEEPALIVE_TUNE)"、"跳过无效节点 (SKIP_BAD_NODES)" | 反向 "settings: 覆写 has no retired rows (…)"（MIGRATION「按原则 2 删除的功能」） |
| "settings: 常规 / 核心守护 (WATCHDOG)"、"settings: 常规 / 校验证书 (SUB_TLS_VERIFY)" | 反向 "settings: no 核心守护 switch (WATCHDOG retired…)"、"settings: no 校验证书 switch (SUB_TLS_VERIFY retired…)" |
| "update: no core upgrade button (the core ships with the module)" | 同意图：无核心行、只有模块的升级按钮 |
| "hung: update check rows say they did not finish in time"、"hung: module row has its own reason" | "hung: the update check row says it did not finish in time (module only since b3)"、反向 "hung: no core row waiting (core update gone)" |
| "update: failed core part names its host" | 反向 "update: no core part to fail (core update gone…)"（b3 删除核心单独更新） |
| "update: module part still shown when the core part fails"、"update: core part's own error with curl's reason" | "update: module part shown although the core release fails (the check asks no core release)"；核心部分的错误随核心更新删除 |
| "update: via-core switch shown" | 反向 "update: no via-core switch (UPDATE_VIA_CORE retired)" |
| "access: app icons read from the APKs (appicon, no BB, no cache)"、"access: app label from the APK shown (聊天)" | 反向 "access: no icons from the APKs (a=appicon gone), placeholders only"、"access: the package name shown, no label from the APK (was 聊天)"（apk.rs 在 b3 删除）；"every row has a visible icon or the placeholder" 保留 |
| "mode: card names Wi-Fi auto direct as the source of direct (F2-5)"、"no source note while the mode is not the automatic direct"、"no note without Wi-Fi auto direct" | "mode: the policy keeps the core direct while global is chosen (PATCH direct)"、"mode: card names the Wi-Fi policy as the source of direct (F2-5)"、"no source note once the policy no longer sends it direct"、"back to rule once the policy lets go"、"no note with the Wi-Fi policy off" |
| "mode: card says a manual choice paused Wi-Fi auto direct" | 删除：NetProxy 没有手动标记（MIGRATION「wifidirect.rs → wifipolicy.rs」），面板切模式即改默认模式 |
| 关于页等待 `TPROXY_PORT` | 改等 `CONTROLLER_PORT`（TPROXY_PORT 在 b3 第 4 步退役） |

面板源码里随之删除的类型与函数：`ExitIp`、`CnDirectStatus`、`WifiDirectStatus`、`EbpfProbe(Item)`、`useExitIp`、`cnDirectText` / `CnDirectSection`、`LocalPlaneSection`（并入网络页「数据面」）、`clash.ts::setMode` / `getEbpf`、`access.tsx` 的图标队列。`timeoutFor` 去掉 appicon / exitip / ebpf_probe。

## b3 geo：删除 geo.rs（Geo 数据库单独更新；NetProxy 没有），改 `concordd kitecn update`

NetProxy 只刷新规则集（sing-box 远程规则集，本模块即 kite-cn），Country.mmdb / GeoSite.dat 随模块包更新，不单独下载。`src/geo.rs`（`concordd geo update [force]`、`?a=geo_update`、updater 的 Geo 任务、run/geo.stamp）删除；`GEO_AUTO_UPDATE`、`GEO_UPDATE_HOURS` 改为 `@retired`（迁移保留用户行、记 INFO，concordd 忽略）。立即刷新改为 `concordd kitecn update` 与面板 `?a=kitecn_update`（`kitecn::update_now`：下载 → 变化才 `service reload`；坏列表 / 下载失败保留旧文件、不写 stamp、不 reload）。面板 `api.ts` 的 `geo_update` → `kitecn_update` 由 b4 迁移。

| 删除 / 改写的用例 | 去向 / 原因 |
|---|---|
| `tests/geo.rs` 整个文件及 `tests/geo/golden.txt`（9 次运行的转录：无数据库 / Country.mmdb 新 / 全部相同 / 未到期 / GEO_AUTO_UPDATE=0 / GeoIP.dat 新 + GeoSite.dat sha256 不符 / geoip.metadb 404 / `geo bogus` 用法 / 多余参数） | 删除：Geo 数据库下载、sha256 校验、到期判断随 geo.rs 删除。下载→校验→原子替换→reload 的同类路径由新增 `tests/kitecn.rs` 覆盖："update: OK with the number of networks"、"run/providers/kite-cn.txt written"、"file mode 644"、"kite-cn.stamp written"、"service.log names count and host"、"core reloaded"、"no scratch directory left"；"相同不重写不 reload" 对应 "same list: …"；坏数据保留旧文件对应 "bad list html/short/prefix/empty: …" 与 "404: …"；用法对应 "usage: unknown subcommand -> rc 2"、"usage: no subcommand -> rc 2" |
| `tests/geo.rs` "automatic run: lock busy -> ERROR busy (75)" | 删除：只有 updater 的自动 Geo 运行用非等待锁（`geo update` 不带 force）；`kitecn update` 只由用户 / 面板触发，等锁（`cli_lock(.., true)`，最多 120 秒），自动刷新在 updater 进程内持锁运行，不经 CLI |
| `tests/geo.rs` "run under the lock holder (CONCORD_LOCKED) does not wait"、"holder's lock left alone" | 迁移：`tests/kitecn.rs` 同名两条 |
| `src/geo.rs` `update_hours_like_geo_sh` | 删除：GEO_UPDATE_HOURS 退役 |
| `src/settings.rs` `definition_parses` 可编辑键 `GEO_UPDATE_HOURS`；`validation_messages` 中 `GEO_UPDATE_HOURS` 三条 | 键已退役；带单位整数范围的错误信息已由同用例 `EBPF_UDP_TIMEOUT 要在 5 到 4294967295 秒之间` 覆盖，"只能是数字" / 上限改用 `EBPF_UDP_TIMEOUT`；`retired_keys_logged_kept_and_ignored` 加 GEO_AUTO_UPDATE、GEO_UPDATE_HOURS |
| `src/updater.rs` `plan_from_files` 的 Geo 任务断言（`(5000 + 6 * 3600, Job::Geo)` 等） | 改写：留着的 GEO_* 行不再排任何任务；kite-cn 断言不变 |
| `tests/api.rs` `geo-update`（golden `geo-update.*`：`{"ok":true,"message":"已是最新"}`） | 改写为 `kitecn-update`（仅 daemon：r8-fix29 CGI 没有该动作；KITE_CN_URL 指向 api-curl 替身的 1000 条 cn.list → `kite-cn 网段已更新（1000 条）`，断言文件写出、下载了 KITE_CN_URL、`service reload`），新增 `kitecn-update-get`（GET → 405 use POST）与 "geo_update: gone (unknown action)"（404） |
| `tests/api.rs` `settings-hours-big`（GEO_UPDATE_HOURS=169）、`settings-interval`（GEO_UPDATE_HOURS=5）及 golden | 删除：已无可由面板修改的整数键（schema 6 起），面板 API 的整数范围校验无入口；校验函数本身见 `src/settings.rs` `validation_messages`（EBPF_UDP_TIMEOUT） |
| `tests/api.rs` `settings-bad-second`（第二行 GEO_UPDATE_HOURS=5） | 迁移：第二行改 `AUTO_START=2`（同样验证"后面一行不合法则一行都不写"），golden 改为 `AUTO_START 只能是 0 或 1`（与 CGI 同文） |
| `tests/api.rs` `settings-write`（…GEO_UPDATE_HOURS=48）、`settings-crlf`（GEO_AUTO_UPDATE=0\r） | 迁移：改 `WEB_AUTO_START=0`、`AUTO_START=0\r`（CGI 也认的可编辑键），golden `changed` 相应改写；`settings.body`、`settings-after.body` 去掉 GEO_* 两键（settings-after 的 WEB_AUTO_START 为 "0"）。API_SERVER=cgi 对比步的 CGI 仍输出 GEO_* 两键，`settings` / `settings-after` 在该步会多出失败（同上节 HEALTH_* 的说明） |
| `tests/daemon.rs` "updater: failed geo job not repeated"、"updater: geo failure logged in-process (host and curl's reason)" | 迁移到 kite-cn（daemon 设 KITE_CN_URL）："updater: kite-cn failure logged in-process (host and curl's reason)"、"updater: failed kite-cn job not repeated at once (retry delay)"，新增 "failed kite-cn download keeps the old list"、"failed kite-cn download reloads nothing" |
| `tests/daemon.rs` "hung geo_update: 504"、"hung geo_update answered at its limit"、"timeout answer names what timed out"（更新 Geo 数据超时）、"timeout logged"（geo update force timed out） | 迁移：同样的挂死下载改走 `?a=kitecn_update`（daemon-curl 替身对 `/cn.list` 挂死），文案 `更新 kite-cn 网段超时（3 秒），已终止`、日志 `kite-cn update timed out after 3 s, killed`；"lock released"、"whole process group killed"、"next locked action runs at once" 不变 |
| `tests/service.rs` 设 `GEO_AUTO_UPDATE=0` 一行 | 删除（键已退役） |
| `tests/entries/golden.txt` "ui: - settings.ini: GEO_AUTO_UPDATE added"、"GEO_UPDATE_HOURS added" 与 settings.def / settings.ini 哈希 | 重录（`UPDATE_GOLDEN=1 sh tests/entries.sh`）：两键不再写入，其余转录不变 |
| `files/settings.ini`、`tests/settings/*.out` / `*.log` | 重生成（`concordd settings ini`、逐个 `concordd settings migrate`）：不再写 GEO_* 两键；装有旧值的样本多两行 `INFO: GEO_* 已不再使用` |

## b4 kite-cn：面板资源页 geo_update → kitecn_update（feat/b4-panel-kitecn；tests/panel/e2e.py、tests/panel_e2e.rs）

面板资源页的「全部更新」（`?a=geo_update`，b3 geo 起 404）改为「更新国内网段」（`?a=kitecn_update`，回 `{ok,message}`，失败保留旧列表）；`api.ts` 超时表 `geo_update` 改名 `kitecn_update`（同为下载时限 180 秒）；更新页删除 `GEO_AUTO_UPDATE` / `GEO_UPDATE_HOURS` 两行（键已 `@retired`），随之删除只有它用的 `IntSetting`（schema 6 起没有可编辑整数键）。资源页脚注改为「Geo 数据随模块更新」。

| 原断言（e2e.py） | 新断言 / 去向 |
|---|---|
| "resources: geo update (geo_update, concordd geo: newer databases)" | "resources: kite-cn update (kitecn_update: the new list's count)"（panel-curl 替身对 `/cn.list` 回 1000 条，横幅 `kite-cn 网段已更新（1000 条）`）；新增反向 "resources: no Geo database update (geo_update gone; the databases ship with the module)" |
| "resources: core reloaded after the geo update" | "resources: core reloaded after the kite-cn update"（同样断言 `service reload`） |
| "settings: 更新 / 自动更新 Geo 数据 (GEO_AUTO_UPDATE …)"（toggle） | 反向 "settings: no 自动更新 Geo 数据 switch (GEO_AUTO_UPDATE retired with geo.rs)" |
| "settings: 更新 / Geo 更新间隔 (GEO_UPDATE_HOURS=48)"（text_setting） | 反向 "settings: no Geo 更新间隔 row (GEO_UPDATE_HOURS retired with geo.rs)" |
| "settings: GET settings returns the saved values"（含 `GEO_UPDATE_HOURS == "48"`） | 同意图 "settings: GET settings returns the saved values (no retired GEO_* key)"：SUB_UA 仍断言已保存，GEO_UPDATE_HOURS 改为断言不在 `editable` 中 |

`tests/panel_e2e.rs`：`run/geo.stamp`（让自动 Geo 更新不到期）改为写 `run/providers/kite-cn.txt` 与新的 `run/kite-cn.stamp`（updater 的每日刷新不到期，只有面板按钮下载），daemon 设 `KITE_CN_URL`；`common/stub.rs` panel-curl 的 Geo 分支（country-lite.mmdb / geosite.dat 及其 .sha256sum）换成 `/cn.list`，`sha256sum_stdin` 随之删除。

## core-ebpf：maintenance_test.go 未移植的一条（test/port-verify-3）
- reF1nd/sing-box @8fcc403（铉住版 beta.6-reF1nd.1 同文件逐字节相同）`protocol/ebpf/maintenance_test.go:87` `TestTCSweepReportsIndependentMapValidity`
  **未移植**。它断言 `recordTCAssignmentSweep` 写进 TC 诊断的计数（assignment map 与 return map 的有效性分开记录）。
  原因：TC 诊断计数属于 d.8（未做）——`JanitorEvent::Swept` 在 ext 里被丢弃，Rust 没有对应的诊断状态可断言；
  且 `TcFlowSweeper::sweep_flows` 出错时只返回错误，带不回 Go 会先记录的部分结果（tc_assignment.go:533-567，
  见 docs/port-review-policy-update.md 第三节）。d.8 接通诊断时一并移植此测试。
  后续（fix/r16-d8-maintenance）：两条原因均已消除——M4 加了 `tc::sweep_diagnostics::TcSweepDiagnostics`（tc_maintenance.go:191-228，
  ext tc_maintenance.rs 把 `JanitorEvent::Swept` 交给它），`sweep_flows` 改为返回 `(TcFlowSweep, Result)`，janitor 在报错前先发
  `Swept`（tc_maintenance.go:139-144）。此测试已移植为 sweep_diagnostics.rs::tc_sweep_reports_independent_map_validity，
  对 reF1nd/sing-box e04d310 maintenance_test.go:87-116 逐行注号（M4e–M4i），**已移植**。
- 同文件其余 4 条已覆盖：Hysteresis、PartialUsage（config::maintenance）；ReleasedReturnRoutesAreReclaimedInTime、
  ReturnReleaseSchedulesEarlierThanNormalCooldown（tc::janitor，含 ≤2 s 冷却断言、下界与 30 s 自定义冷却场景）。

## core-ebpf：Q-I 退役接口更新循环里的策略唤醒轮（feat/netproxy-align）
- 依据：用户 2026-12-30 定案按 NetProxy 钉住版对齐。reF1nd/sing-box v1.15.0-beta.6-reF1nd.1
  `protocol/ebpf/interface_retry.go` 只有 `runTCInterfaceUpdateLoopWithHealth`（:219-340），循环里没有策略通道；
  规则集变化由独立 worker 处理（`inbound_policy.go:135-161` `bypassRuleSetWorker` / `refreshDirtyRuleSets`），
  失败时置 `needsRetry` 并 `notifyTCInterfaceUpdate()`，由下一轮完整更新重试。旧移植（8fcc403 的
  `runTCInterfaceUpdateLoopWithPolicy`）随之退役：`Wake::Policy`、`LoopHooks::policy_update`、`LoopChannel::notify_policy`、
  以及策略轮记录的 `{Unknown, Unknown, policy}`。
- 删除的测试：`runtime-core/src/retry/tests.rs::policy_wake_runs_only_the_rule_set_refresh`（断言策略唤醒只跑规则集一项，
  功能已退役）。同意图新增 `rule_set_refresh_failure_runs_a_full_update_round`。
- 改写的测试（意图保留、触发源从 `Wake::Policy` 改成 worker 刷新 + `Wake::Update`）：`tc/src/monitor.rs` 的
  `failed_rule_set_is_retried_by_the_interface_round_and_arms_the_timer`、
  `updater_rule_set_runs_plain_in_the_worker_and_as_retry_in_rounds`（原 `..._plain_on_policy_wakes`）、
  `loop_policy_warnings_share_the_limiter_across_rounds`；`tc/src/interfaces/tests.rs::loop_channel_wakes`
  （`notify_policy` 一段改为断言 `updates` 单槽合并）。新增 `settled_refresh_does_not_notify_the_loop`。

## core-ebpf：D1 退役表级 bindTCAssignment（feat/netproxy-align）

钉住版 reF1nd/sing-box beta.6-reF1nd.1 没有 `(*udpClientTable).bindTCAssignment` 与 `deleteIfUnownedEmpty`（只在 8fcc403
udp_client_state.go:319-355），`tc_connection.go`:135-139 只调一次 state 级 `bindTCAssignment`。对应 Rust 与测试一并删除：

| 删除的测试 | 原依据 | 说明 |
|---|---|---|
| `client_state_parity_tests.rs` `c7_table_bind_retries_then_reports_closed` | 8fcc403 :326-338 | 改为 `d1_closed_state_bind_is_reported_once`（只一次） |
| `client_state_parity_tests.rs` `c8_failed_bind_removes_only_unowned_empty_state` | 8fcc403 :335, :341-355 | 改为 `d1_failed_first_bind_keeps_the_created_state`（失败不删） |
| `client_state_tests.rs` `test_udp_client_table_initial_bind_failure_cleans_up_unowned_state` | 8fcc403 udp_client_state_test.go | 钉住版无此测试文件 |

其余用到表级入口的用例改为 `load_or_create(&k).bind_tc_assignment(..)`（= tc_connection.go:135-136），断言不变。
差分 `udp-nat/tests/goref_client_state.rs`：`bind` 操作改为 `load_bind`（`load_or_create` 后调一次 state 级 bind，= tc_connection.go:135-139，失败不删 state），`delete_unowned` 操作删除（钉住版无 `deleteIfUnownedEmpty`）；仓库外 Go 驱动需同步改为同名操作。
`config::udp_session::UdpSessionRegistry::remove_if`（只服务 deleteIfUnownedEmpty，钉住版 udp_session_registry.go 只有 load/current/loadOrCreate/withCurrent/apply/claim/remove/count）一并删除，`udp_session.rs` 注册表测试去掉其三条断言。
`UdpNatConn::read_packet(deadline)` 的单次 deadline 参数随钉住版 `waitPacket`（udp_nat.go:422-443）去掉，相关用例改用连接 deadline。

## concordd：Q-H ebpfdiag 按 NetProxy ProbeEBPF 契约（feat/netproxy-align）

NetProxy dfa0788 `host/ebpf.go` 没有「核心缺 `tools ebpf status` 子命令」的专门提示：退出码非 0、stdout 空即报告解析失败，
走 `ebpf.status_invalid`，content 带命令错误。对应 Rust 删除：

| 删除 | 原依据 | 说明 |
|---|---|---|
| `ebpfdiag::not_implemented` 及 `ebpf_diag_options_from_settings` 末两条断言 | concordd 自有 | NetProxy 无此分支；现由 `probe_report_invalid_nonzero` 一类覆盖 |
| `ebpfdiag::tests::ebpf_diag_raw_invalid_report_carries_the_output` | host/ebpf.go:28-41 | 改为 `ebpf_diag_invalid_report_carries_content`（raw 与非 raw 都带 content） |

新增 host/ebpf_test.go TestProbeEBPFReport 十例（`probe_report_*`）与 `probe_errors_scope_and_missing_core`、`api::tests::ebpf_diag_answers`。

## core-ebpf-config：B4 pre_match 退役（feat/netproxy-b4）

钉住版 e04d310 没有 `protocol/ebpf/pre_match.go` / `pre_match_test.go`（8fcc403 有，git diff --stat 删 184 + 213 行），
`action_policy.go` 也去掉了预匹配（`compileCurrentPreMatch`、`supportsSharedSourceMACPolicy`、
`fakeIPForceInterceptRequiredFor` 的 preMatch 项）；`lifecycle_start.go:564-587` `needsLPMPolicy` 不看 preMatch。concord 的
预匹配恒为空（docs/ebpf-config.md Q1），可观察行为不变。`config/src/pre_match.rs` 整体删除，对应用例：

| 删除 | 原依据 | 说明 |
|---|---|---|
| `pre_match::tests::test_static_packet_bypass` / `_barrier` / `_rule_set` / `_port_order` / `_drop_boundaries` / `_capacity_keeps_whole_rules` | 8fcc403 pre_match_test.go | 钉住版无此文件与被测函数 |
| `pre_match::tests::disabled_rules_are_skipped_and_private_expands`、`concord_pre_match_is_empty` | kite 自有（compilePacketPolicy） | 被测函数随文件退役 |
| `action_policy::tests::test_static_packet_bypass_needs_lpm` | 8fcc403 pre_match_test.go::TestStaticPacketBypass | 钉住 needsLPMPolicy / fakeIPForceInterceptRequired 无 preMatch 项；由 `b4_needs_lpm_policy_clauses`、`b4_fake_ip_force_intercept_required_terms` 覆盖钉住行为 |
| runtime-core `start/tests.rs` `needs_lpm_policy_reserves_for_rule_sets_and_scopes_by_plane` 中 `pre_match_sources` 两条断言 | 8fcc403 lifecycle_start.go needsLPMPolicy | `StartConfig.policy.pre_match_*` 四个字段删除；其余断言保留 |

`EBPF_PRIVATE_DESTINATION_PREFIXES` 移到 `action_policy.rs`（钉住 action_policy.go:99-116）。`build_candidate_policy`（旧
PolicyUpdater 候选与 fingerprint）去掉 pre-match 参数，其余保留到 N1c/B3 随 PolicyUpdater 退役。

## core-ebpf：N1c/B3 退役旧 PolicyUpdater（feat/netproxy-n1c-b3）

决定：按 NetProxy 出货核心 reF1nd/sing-box e04d310。启动顺序 = lifecycle_start.go:70-160（`compileActionPolicy` 在前，
`startBypassRuleSets` 在 TC 数据面之后、shared rewrite 之前，失败文案 `initialize TC eBPF bypass_rule_set`）；规则集运行时 =
`config::bypass_rule_set::BypassRuleSets`（inbound_policy.go:78-193），ext 经 `tc::bypass_host::RuleSetHost` 接入。8fcc403 的
PolicyUpdater（startPolicySubscriptions / commitInitialPolicyCandidate / recordInitialPolicyBackends / wakePolicyUpdateIfDirty /
isDeterministicPolicyError）在钉住版不存在，随之退役。理由：定案 1（待定项一律按 NetProxy）。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `config/src/policy_update.rs` 12 条：`initial_plan_compiles_subscribes_and_confirms_version_one`、`startup_warns_for_providers_without_destination_ranges`、`update_during_initial_compile_is_not_lost`、`updates_are_scoped_to_subscribed_tags_and_the_current_session`、`rule_status_change_skips_disabled_scopes`、`reconcile_applies_changes_and_skips_the_kernel_when_nothing_moved`、`updates_while_compiling_are_coalesced`、`compile_failures_retry_only_when_not_deterministic`、`a_failed_apply_reverts_the_applied_backends`、`a_failed_revert_or_a_rebuild_is_unrecoverable`、`dropped_rule_sets_are_unsubscribed_on_commit`、`a_failed_compile_releases_the_new_subscriptions` | `config/src/bypass_rule_set_tests.rs`（启动订阅/启动告警/updateRuleSet/refreshDirty/retry/revert/stop，N1a/N1b 已审）、`ruleset.rs` 的 applyRuleSetPolicyToBackends 用例、`tc/src/bypass_host_tests.rs` | 钉住版无会话、无路由规则状态回调（e04d310 不注册 ruleStatus）、无合并编译、无确定性错误；对应行为在新位置按钉住版各有用例 |
| `config/src/policy_update_goref.rs` 3 条差分：`reconcile_state_machine_matches_go`、`apply_to_backends_matches_go`、`report_mixed_nil_fingerprints` | `config/tests/goref_bypass_rule_set.rs`（V6 差分 4×512 0 差异） | 驱动对 8fcc403 状态机；钉住版状态机的差分已由 goref-b1 覆盖 |
| `tc/src/target.rs` `target_applies_and_classifies`（TC 作 `CompiledPolicyTarget`） | 无（钉住核心不调 sing-ebpf `UpdatePolicy`，见 docs/port-baseline-diff.md B1）；`tc/src/policy_update.rs` 的 UpdatePolicy 本体与 `policy_error_classification` 保留 | 规则集只改目的 bypass 决策，后端经 `RuleSetHost` 的 `PolicyBackend`（B2d 接 TC） |
| `config/src/ruleset_retry.rs` `deterministic_and_unrecoverable_failures`（容量/不支持/不可变错误 Settled、不重试） | 同文件 `every_recoverable_failure_is_retried_and_rebuild_is_unrecoverable` | inbound_policy.go:155、:203-234：失败一律 needsRetry，只有 RequiresRebuild 不可恢复（与 `bypass_rule_set_tests` `retry_failure_is_recoverable_even_for_a_capacity_error` 一致） |
| `ruleset_retry.rs` `test_update_bypass_rule_set_wakes_the_scheduler_on_failure` 中两处 `wake_if_dirty` 断言 | 同名用例改断言 `generation != applied_generation` | `wakePolicyUpdateIfDirty`（8fcc403）退役；钉住版 worker 由 updateRuleSet 直接唤醒（`bypass_rule_set_tests` 覆盖） |
| `tc/src/policy_update.rs` `policy_error_classification` 用 `is_deterministic_policy_error` | 同名用例改断言 `kind == Immutable` | 分类保留供文案，不再决定是否重试 |
| `runtime-core/src/start/tests.rs` 断言 `CommitInitialPolicy` 在内核探测前、`CompileInitialPolicy` 失败文案 | 同文件改为 `CompileActionPolicy`；新增 `start_order_is_the_pinned_start_inbound`、`StartBypassRuleSets` 失败文案与回滚 | lifecycle_start.go:82-86、:122-124 |
| ext `executor.rs` 的 `StartPolicySubscriptions` / `CommitInitialPolicy` / `RecordInitialPolicyBackends` / `WakePolicyUpdateIfDirty` 四步、`interfaces.rs` 的 `ebpf-policy-wake` 线程 | `StartBypassRuleSets`（BypassRuleSets 自带 worker）；§42 三条见 `tc/src/bypass_host_tests.rs` 四条 | ext 无单测（CI core-ebpf-ext 作业编译） |

## core-ebpf：N2 `build_candidate_policy` / fingerprint 并入 `compile_action_policy`（feat/netproxy-r10-n2n4）

决定：按 NetProxy 出货核心 reF1nd/sing-box e04d310 `action_policy.go:118-171`：`compileActionPolicy` 只编译入站自身选项、
记下两个 scope 的初始目的（`destinationPassDecisions`，:168-169）并返回 `CompiledPolicy`；钉住版没有候选、动态 CIDR 参数与
`scopePolicyFingerprint`（`protocol/ebpf` 全目录无 fingerprint，确认）。8fcc403 PolicyUpdater 已随 N1c/B3 退役，
`build_candidate_policy` 只剩无动态 CIDR 的调用。理由：定案 1。`CompiledPolicyCandidate` → `CompiledActionPolicy`
（`compiled` + 两个 `*_initial_destinations`），`fake_ip_prefixes_for_scope_candidate` / `fake_ip_force_intercept_required_for`
→ `fake_ip_prefixes_for_scope` / `fake_ip_force_intercept_required`（:173-210，rule-set 存在取自 `*_has_rule_sets`）。

| 原用例 | 新位置 | 说明 |
|---|---|---|
| `action_policy::tests::test_fingerprint_force_follows_fakeip_force_intercept`（8fcc403 dynamic_policy_test.go::TestStaticPacketFakeIPAfterInitiallyDisabledRule 的 fingerprint 部分） | 同文件 `fakeip_prefixes_follow_force_intercept_required` | 同一组输入改断言 `fakeIPPrefixesForScope` 与编译结果（e04d310 :173-185） |
| `action_policy::tests::test_fingerprint_is_canonical`（8fcc403 buildScopePolicyFingerprint） | 无 | 被测函数在钉住版不存在；`compile_bypass_cidr_decisions` 的规范化仍由 `ruleset.rs` / `bypass_rule_set_tests.rs` 覆盖 |
| `action_policy::tests::b4_compile_action_policy_initial_destinations` 末条断言 `local_destinations == combine_destination_decisions(want, [])` | 无（其余断言保留） | `local_destinations` 是旧候选的「初始 + 动态」合并，随候选退役；合并本身由 `bypass_rule_set_tests.rs` / `ruleset.rs` 覆盖（inbound_policy.go:268） |

## core-ebpf：N4 规则集告警的字段名写 kebab-case（feat/netproxy-r10-n2n4）

决定：按 NetProxy——NetProxy dfa0788 的用户配置是 sing-box JSON（`docs/config/ebpf.md`、`src/defaults/inbound/*.json` 写
`bypass_rule_set`），出货核心 e04d310 的告警里 scope 名同为 `bypass_rule_set`（inbound_policy.go:73、:75），即文案与用户配置写法一致；
kite 的 listener 配置写 `bypass-rule-set`，故按 docs/ebpf-config.md §3 写 `local.bypass-rule-set` / `shared.bypass-rule-set`，
`initialize TC eBPF bypass-rule-set`（lifecycle_start.go:123）同；诊断渲染与 `RetryComponent` 名（不面向配置）保持上游。
未删用例；以下断言只改文本：`config/src/bypass_rule_set_tests.rs` 3 处、`config/src/ruleset.rs` 测试内 scope 名、
`tc/src/bypass_host_tests.rs` 2 处、`runtime-core/src/start/tests.rs` 1 处。V6 差分 `config/tests/goref_bypass_rule_set.rs`
登记第二处映射（把 `.bypass-rule-set` 映回 Go 的 `.bypass_rule_set` 后比较），须复跑。

## core-ebpf：B6 errno 文本按 Go（fix/errno-go-text、fix/errno-go-text-b、N-B6b）

决定：按 NetProxy（sing-ebpf 57b271b + sagernet/netlink b006b90 + cilium/ebpf 862b60f0fc93）。errno 文本是 Go
`syscall.Errno.Error()`（syscall_unix.go:110-118 over zerrors_linux_arm64.go:1633-1765，probe `go_errno`），不是 Rust
`io::Error` 的 C 库文本（"Operation not permitted (os error 1)"，musl 措辞还不同）。理由：定案 1，设备端（musl）文案与 Go 一致。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `tc/src/delivery_tests.rs` d3、d7、d9、d10、d13、d16、d21、d24（ext-7 465a2ed，合入 integrate 前改）断言里的 `"<C 库文本> (os error N)"`（EPERM/EOPNOTSUPP/EBUSY/ENOENT/EIO） | 同名用例，期望改为 Go 文本（`operation not permitted`、`operation not supported`、`device or resource busy`、`no such file or directory`、`input/output error`） | 生产代码文本来自 742ab3d（netlink `NlError` 与 `assignment_store::errno_text` 用 go_errno）；sagernet/netlink nl/nl_linux.go:568 `syscall.Errno(-errno)`；用例数与意图不变 |
| `probe/src/bpf.rs` errno_text 的 `524 => "unknown error 524"` | `bpf::tests::errno_text_follows_the_go_call_path` | 原无断言；bpf(2) 路径按 cilium wrappedErrno 为 "operation not supported"，非 bpf 调用为 "errno 524"（7730e51） |
| `probe/src/bpf.rs` `classifications_follow_cilium` 的 `"map type LPMTrie: operation not permitted"` | 同名用例，期望改为 `"detect support for LPMTrie: operation not permitted"` | N-P1：cilium internal/feature.go:152-155 不确定结果的文案，经 sing-ebpf kernel_probe.go:519-521 `Probe was inconclusive: ` 用户可见；程序类型/helper 探测另加 `load program: `（prog.go:540、:589，internal/errors.go:79），helper 名为 asm.BuiltinFunc 的 `Fn…`（prog.go:214-216）；新增 EPERM 内存锁提示用例（prog.go:551-556） |
| `selfbypass/src/bpf_permission.rs` 测试夹具 `eperm()` 的 `"map create: operation not permitted"`（及 `explain_leaves_unidentified_causes`、`explain_appends_memlock_error_on_accounting_kernel_without_cause` 的期望） | 同名用例，夹具改为上游 `ciliumMapCreateEPERM` 文本 `"creating map: map create: operation not permitted (MEMLOCK may be too low, consider rlimit.RemoveMemlock)"`；`require_explained` 补「不含 MEMLOCK 提示」断言 | N-P4：sing-ebpf 57b271b bpf_permission_test.go:14-16、:48-50（与移植基线 c897f17c110c 逐字节相同）；cilium map.go:383 `creating map: %w` + :678-680；BpfPermissionError 去提示按 bpf_permission.go:115-119 |
| `selfbypass/src/memory.rs` MemoryKernel 无 sk_storage 时的 `"map create: invalid argument (sk_storage requires BTF)"`（假内核文本，无断言） | 改为 `"creating map: map create: invalid argument"` | N-P4：cilium map.go:646-651 BTF 重试后 EINVAL、:665-733 对 SkStorage 规格无提示 |
| `probe/src/bpf.rs` `classifications_follow_cilium` 的 `"bpf_sk_assign for program type SchedCLS: not supported"` | 同名用例，期望改为 `"FnSkAssign for program type SchedCLS not supported"` | N-P3：cilium internal/feature.go:37-42 UnsupportedFeatureError（helper 测试无版本，features/prog.go:214-221 名为 `Fn… for program type …`）；映射/程序类型不支持改为 `"<Type> not supported (requires >= vX.Y)"`（features/map.go:98-139、prog.go:51-171，internal/version.go:39-44），新增 `unsupported_types_name_their_minimum_version` |
| `probe/src/bpf.rs` `helper_probe_checks_the_program_type_first` 的 `"program type SkLookup: not supported"`、`"detect support for SkLookup: load program: operation not permitted"` | 同名用例，期望改为 `"FnSkAssign for program type SkLookup not supported"`、`"detect support for FnSkAssign for program type SkLookup: detect support for SkLookup: load program: operation not permitted"` | N-P3：helper 的 FeatureTest 再包一层（internal/feature.go:138-155；类型的 UnsupportedFeatureError `Is` ErrNotSupported，:45-47） |

## core-ebpf：B-DK16 命名空间与 sysctl 错误文本按 Go（wip/fix/b1b-u8）

决定：按 NetProxy（sing-ebpf 57b271b，vishvananda/netns v0.0.5）。`TcNamespace::new`（unshare/open）与
`run_in_namespace`（setns）的错误是裸 `unix.Errno`（netns_linux.go:35-45、101-105），文本用 probe `go_errno_text`；
sysctl 读写（tc_delivery.go:97、:104 `os.ReadFile`/`os.WriteFile`）是 `*fs.PathError`「open <path>: <errno 文本>」。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `tc/src/delivery_prod_tests.rs` dk15_namespace_without_handle 的 `contains("Invalid argument")` | 同名用例，期望改为 `== "invalid argument"` | 用例数与意图不变 |
| 无（新增） | `delivery_prod_tests::dk16_new_namespace_error_is_go_errno_text`、`delivery_kernel_tests::dk3_sysctl_errors_are_go_path_errors` | goref_dk2 new_namespace_error_matches_go 修后应过 |

## core-ebpf：B2-R 诊断未带的两项选择（wip/feat/b1b-b2r，review §101③）

`ProdTcDataPlane::attachment_diagnostics`（tc/src/dataplane_prod.rs S6）对照 sing-ebpf 57b271b
`runtime/tc_dataplane.go:369-404 attachmentDiagnostics`，只报 `framing` 选择；以下两项未移植，暂无用例，登记去向：

| 上游行为 | 现状 | 去向 |
|---|---|---|
| 每个 attachment 的 `attachment` 选择（`attachment.selection`：TCX 先试被拒 → clsact `Verify("clsact","attach")`，tc_dataplane.go:491-493、566-630） | 未报：本移植不做 TCX（规则「TCX 不做」），每个 attachment 都走 clsact，不记录选择过程 | 不移植（TCX 不做）；若以后需要，按 clsact 已验证固定写 `requested=auto, selected=clsact, stage=attach` 并加用例对照 Go 无 TCX 内核的输出 |
| 每个 shared attachment 的 `shared_redirect` 选择（`d.delivery != nil` 时：Ethernet 取 `d.delivery.sharedRedirect.Snapshot()`，否则 `ordinaryRedirect("interface_classification")`，tc_dataplane.go:391-397） | 已报（D12，fix/r16-d12-shared-redirect）：`attachment_diagnostics` 取 plane 交付链路 hooks 的 `shared_redirect`，规则同 Go | 用例 `dataplane_prod::tests::s6a_d12_shared_redirect_selection`；本行不再是缺口 |

## concordd：eBPF 入站设置的拒绝文本按 NetProxy（fix/netproxy-r14-validate）

决定：按 NetProxy dfa0788 src/netproxyd/internal/inbound/ 的 validateOuter / validateEBPF 原文。代表 NetProxy 入站字段的键
（ROOT_POLICY、EBPF_UDP_TIMEOUT 1–4、EBPF_FAKEIP_ICMP、EBPF_*_DATA_PLANE、EBPF_*_DNS_MODE、EBPF_*_BYPASS_PORT(_RANGE)、
EBPF_SHARED_*_MAC_ADDRESS）被拒时用 NetProxy 文本；接受的值域不变，kite 独有的键与 NetProxy 另有说法的值（非数字、超出 32 位）保留 kite 文本。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `src/settings.rs` `int_range_checks_the_whole_value` 的 `EBPF_UDP_TIMEOUT=4` → `EBPF_UDP_TIMEOUT 要在 5 到 4294967295 秒之间` | 同名用例，期望改为 `UDP 会话超时不能小于 5 秒` | inbound/ebpf.go:18-20；上限/超 u64 两条仍断言 kite 区间文本 |
| `src/settings.rs` `udp_timeout_zero_is_the_default` 的 1、4 → kite 区间文本 | 同名用例，期望改为 NetProxy 文本，另加 4294967296 → kite 区间文本 | 同上 |
| `src/settings.rs` `inbound_value_validation` 末尾 `EBPF_UDP_TIMEOUT=4` 的 kite 区间文本 | 同名用例，期望改为 NetProxy 文本 | 同上 |
| `src/settings.rs` `retired_keys_logged_kept_and_ignored` 的 `EBPF_SHARED_DNS_MODE=1` → `EBPF_SHARED_DNS_MODE 只能是 hijack 或 respect_policy 或 off` | 同名用例，期望改为 `eBPF DNS 模式只能是 hijack、respect_policy 或 off` | inbound/ebpf.go:88-93 |
| `src/gen.rs` `gen_root_policy` 的 `接管 Root 进程需在 include-android-user 中包含 Android 用户 0` | 同名用例，期望改为 NetProxy 原文 `接管 Root 进程需在原生 include_android_user 中包含 Android 用户 0` | inbound/config.go:303（review §98 建议）；docs/ebpf-config.md §12.2 同步 |
| `src/settings.rs` `include_android_user_takes_user_ids` 的 `"4294967295"` 可接受、`-1`/`4294967296`/`99999999999` 报 kite 文本 | 同名用例，上限改 42948；越界（含 -1）期望 `invalid include-android-user: <值>`，非整数期望 `… 每项要是 0 到 42948 的整数` | d7 用户 2026-12-31 拍板；sing-box e04d310 protocol/ebpf/config.go:181-185；用例数不减，新增 d7_include_android_user_bound_is_sing_box_max_android_user |

## core-ebpf：B7 原生 netkit 加载与 direct-listener reload（wip/feat/b1b-b6 决策 + wip/feat/b1b-b7k 内核侧）

已移植（`tc/src/native_load.rs` NL1–NL4，`TcBackend::{load_private_lookup, load_netkit_delivery_programs}`）：
sing-ebpf 57b271b `internal/core/tc.go` LoadPrivateLookup（1376-1411）的 requireUsable / `stale private delivery entry`
检查、gate 写 key 0=`[ifindex, generation]` 后 Freeze、失败关闭 collection；LoadNetkitDeliveryPrograms（1325-1349）的
requireUsable、storage 对象选择（`selfStorageActive`）、两个程序的 section / 内核名 / attach 类型与顺序。

内核侧已移植（`tc/src/aya_later.rs` K1–K6，清单 docs/next-gaps/06-b7k-behaviour-list.md）：`AyaTcObjects` 的
`load_private_lookup`（tc.go:1385-1401，map 替换 + gate Freeze）、`load_native_programs`（tc.go:1343-1348）、
`use_direct_tcp_listeners`（tc.go:954-980，`classifier/isolated_delivery_legacy` 替换 `sb_tc_deliver`）。特权用例
`aya_later::tests::{k2_k3_private_lookup_over_the_runtime_maps, k4_netkit_programs_load_over_the_runtime_maps,
k5_direct_reload_swaps_the_delivery_program}` 由 core-ebpf-privileged-tc 跑。仍未完成：

| 上游行为 | 现状 | 去向 |
|---|---|---|
| 生产路径给 `AyaTcLoader.later_loads`（private_lookup 对象字节、bpffs 根） | `later_loads: None` 时三种后续加载仍返回 NL4 / LP2 的过渡错误（`k1_without_later_loads_keeps_the_interim_errors`）；生产尚无 `AyaTcLoader` 构造点 | B2d 接线（StartTcDataPlane / loadTCResources，b1b-a）构造 `AyaLaterLoads::new(Some(private_lookup 对象))` |
| netkit 程序的 expected attach type（`AttachNetkitPrimary`/`AttachTCXIngress`/`AttachNetkitPeer`，tc.go:1343-1348） | aya 0.16 `SchedClassifier::load` 不带；推断内核对 SCHED_CLS 不校验（aya_later V1） | 由 B6 delivery hooks 的特权 netkit attach 用例在支持 netkit 的内核上核实 |
| private lookup 加载的非 errno 类错误文本（cilium `NewCollectionWithOptions` 链，如 `program sb_private_lkup: load program: …`，tc.go:1385-1401；aya_later V2，review §115.3） | errno 类只给裸 errno 文本（比 Go 少前缀），其余为 aya 措辞；调用方（B6 决定）把任何错误都当作 netkit 不可用而回退，不解析文本（推断可接受） | 不复刻 cilium 文本；`k2_private_lookup_object_and_replacements`、`k3_gate_value_and_freeze_error_text` 固定本移植自己的文本（K2 缺 map `eBPF object is missing map <name>`、K3 `update: <e>` / `can't freeze map: <errno>`） |
| cilium `Map.Freeze` 在无 map 可变性修饰的内核（< 5.2）报特性缺失（map.go:1604-1616；aya_later V3） | 保留 `can't freeze map: <errno>` 的 errno 文本，不报特性缺失；Android 5.4+ 内核恒有 BPF_MAP_FREEZE，生产不出现（推断） | 不复刻；`k3_gate_value_and_freeze_error_text`、特权 `k2_k3_private_lookup_over_the_runtime_maps` 固定 errno 文本 |
| runtime 未加载 `sb_tc_deliver` 时 `useDirectTCPListenersLocked` 仍解析对象（无 selection 的加载，tc.go:954-980；aya_later V4） | 不解析对象，直接 `Ok` 且不替换；两边对合法对象都不替换、返回 nil。唯一可观察差异：storage attempt 下 plain 对象缺 storage 专有 map 时 Go 报 `eBPF object is missing map …`（loader.go:428-432）而这里 `Ok`，该情形需注册 TCP listener 却无 delivery 程序，生产路径不出现（推断可接受） | 不复刻；`k5_direct_reload_selection_and_nothing_loaded` 固定「无 delivery 即 Ok、不替换」 |

## core-ebpf：B2d 替换 pin 目录需要 bpffs（移植限制，wip/feat/b1b-b2d，review §113②）

`tc/src/pin_dir.rs` P2：aya 0.16 没有按 fd 的 map 替换，`core_ebpf_loader::load` 只能先把替换 map pin 再经 `map_pin_path`
复用，所以 `ReplacementPinDir` 要求 bpffs 根（`/sys/fs/bpf`，Android 恒挂载）是 bpffs（statfs `BPF_FS_MAGIC`）；
根不存在或不是 bpffs 时报 `replacement eBPF map pins need bpffs at <root>: <e>`，不自行 mount。Go 无此依赖：sing-ebpf 57b271b
`internal/core/loader.go:423-447` 以 fd 作 `CollectionOptions.MapReplacements`，从不 pin TC 对象。这是移植限制，不是退役用例。

| 上游行为 | 现状 | 去向 |
|---|---|---|
| 替换 map 以 fd 传入，无任何 bpffs 路径（loader.go:423-447） | 每次带替换的加载在 `<root>/kite-repl-<pid>-<seq>`（0700）放临时 pin，guard 析构删除（P1/P4），无 bpffs 时加载失败（P2） | 用例 `pin_dir::tests::{p1_fresh_private_directory, p2_requires_bpffs, p4_drop_removes_leftovers, p5_sweeps_dead_owners_only, p2_p4_real_bpffs}`；aya 提供 fd 替换后去掉 pin 目录与本限制 |

## core-ebpf：L11 accept 循环致命错误后不关 fd（wip/feat/b1b-l11，review §127 非阻塞）

`tc/src/tc_listeners.rs` L11e：`loopTCPIn` 遇非临时、非（关闭后）关闭类错误时，sing-box 1.13
`common/listener/listener_tcp.go:123-125` 调 `l.tcpListener.Close()` 真正关闭监听 fd；之后 `Listener.Close`
（listener.go:146-168）再关一次，Go 的 `net.TCPListener.Close` 返回 `close tcp4 0.0.0.0:<p>: use of closed network connection`，
该错误并入 Close 的返回。本移植的 `AcceptSocket::close` 只 `shutdown(SHUT_RDWR)` 唤醒（不关 fd），fd 由 `Arc<OwnedFd>`
持有到循环返回且 `ProdListener::close` 丢弃最后一份引用为止，`ProdListener::close` 恒返回 `Ok(())`。

| 上游行为 | 现状 | 去向 |
|---|---|---|
| 致命 accept 错误后监听 fd 立即关闭，端口立即释放（listener_tcp.go:124） | 监听 fd 保持打开（已 shutdown，不再接受连接）直到 `ProdListener::close` | 推断无可观测影响：shutdown 后的监听套接字不再完成握手，上游同端口之后也只在 `Close`→重建时复用；不加用例 |
| 之后 `Close` 多返回一条 `close tcp4 …: use of closed network connection`（listener.go:146-168） | `close` 返回 `Ok(())`，不多报这条错误 | 若以后需要对齐 Close 错误文本，在 `ProdListener` 记录致命关闭并让 `close` 返回该 OpError，加用例对照 |

## core-ebpf：退役 `tc::policy::apply_dynamic_policy_flags`（fix/r16-retire-dyn-flags，review §128.3/§128⑤）

该函数按 `policy_update.go` 657–683 写成「运行时策略更新的 TC 控制步」，但基线 sing-ebpf 57b271b 无 `policy_update.go`、
`TCBackend` 无运行时策略入口，仓库内无调用者（确认）。删除函数与其单测，flag 计算本身仍由
`core_ebpf_config::tc_flags::tc_dynamic_policy_flags`（T8 差分）与 `tc/src/policy_update.rs` 使用。

| 用例 | 处理 | 理由 |
|---|---|---|
| `tc/src/policy.rs` `tests::dynamic_flags_publish_and_roll_back` | 随函数删除 | 被测函数无上游对应、无调用者；若以后上游加运行时 TC 策略入口，按其源码重新移植并加用例 |

## core-ebpf：GET /ebpf 键名用 adapter encoding/json 而非 protojson（fix/r16-d8-status，review §134.2）

外壳同 daemon（sing-box e04d310 started_service_ebpf.go:19 `EBPFDiagnosticsResponse{SchemaVersion: 40}`），但键名与时间编码沿用
adapter/ebpf.go:94-110 的 encoding/json 标签。不是退役用例，是有意的输出差异。

| 上游行为 | 现状 | 理由 |
|---|---|---|
| `sing-box api ebpf` 以 protojson `UseProtoNames`+`EmitUnpopulated` 输出（cmd_api_ebpf.go:37-41），proto 名为 camelCase（started_service.proto:892-896、:973-994：`schemaVersion`、`inbounds`、`kernelRuntime`、`observedAt`…），int64（`observedAt` 毫秒）为 JSON 字符串 | `ext/src/diagnostics.rs` 回 `{schema_version, inbounds, kernel_runtime}`，条目为 `config::runtime_diagnostics` 的 snake_case 键、`observed_at` 时间文本、omitempty；用例 `diagnostics::tests::h7_response_shape_and_upstream_keys` | NetProxy 不读 `api ebpf`/GET /ebpf（dfa0788 无 `schemaVersion`/`kernelRuntime` 引用），concordd 诊断走 `tools ebpf status --json`；改 protojson 需重写全部字段命名、int64 字符串化与全字段输出，无消费者收益 |

## core-ebpf：L11 ext 的 inbound 类型与 UDP 批读（wip/feat/r17-l11-ext，review §142 非阻塞）

`ext/src/tc_conn.rs`：上游 TC 监听收到的流以 sing-box inbound 类型 `ebpf`（e04d310 `constant/proxy.go:5` `TypeEBPF`）进路由；
concord 没有 eBPF inbound 类型，本移植用 `InboundKind::TProxy`、名字取监听名（`TcConnDeps::inbound_info`）。
`tc/src/tc_udp_loop.rs`：上游 Linux 上 `loopUDPIn`（listener_udp.go:110-120）先建
`udpio.NewOOBPacketBatchReadWaiter`（`common/udpio/oob_batch_linux.go:69-84`：recvmmsg 批读、`UDP_GRO`、`SO_RXQ_OVFL`）走
`loopUDPInOOBBatch`；本移植只有单次 `recvmsg` 路径（L11u1–6，即上游批读器建不成时的路径）。

| 上游行为 | 现状 | 去向 |
|---|---|---|
| eBPF 流的 inbound 类型是 `ebpf`，按类型的规则（如 `IN-TYPE,TPROXY`）不命中它（constant/proxy.go:5） | inbound 类型为 TProxy：`IN-TYPE,TPROXY` 类规则会命中 eBPF 流；按名字（NetProxy 的 `inbound: ebpf-in`）路由不受影响 | 用例 `tc_conn::tests::inbound_info_is_tproxy_named` 锁定现状；concord 有 eBPF inbound 类型后改用它并改该用例 |
| Linux 上 UDP 以 recvmmsg 批读，开 `UDP_GRO` 时一次读出 GRO 合并段再拆分，开 `SO_RXQ_OVFL`（oob_batch_linux.go:69-84） | 每个数据报一次 `recvmsg`（16 KiB 缓冲 + 1024 字节 OOB），不开 GRO/RXQ_OVFL | 推断仅吞吐差异，逐报语义同上游非批路径（listener_udp.go:140-167）；以后移植批读器时加 B 系用例对照 oob_batch_linux.go |
| `applyTCPAssignment` 把 `ProcessInfo`（按 `SocketCookie` 查 `lookupProcessInfo`）与 shared 路径的 `SourceMACAddress`（`SourceMACValid != 0` 时）写入路由元数据，供进程/MAC 类规则匹配（tc_connection.go:58-65） | 两者已计算（C6：`TcRouteMeta.process_socket_cookie`、`source_mac`）但未放入 FlowMeta：concord @7305c41 `meta.rs::FlowMeta` 无进程属主与源 MAC 字段，进程/MAC 类规则不命中 TC 流 | review §145 小注；concord FlowMeta 加这两个字段后在 `tcp_flow_meta` 传入，并加用例对照 tc_connection.go:58-65 |

## API_SERVER=cgi 对比步的已知漂移（用户 2026-12-31 定案方案 A）

cgi-r8-fix29 冻结参照的 16 项为已知漂移，不计。`tests/api/cgi-r8-fix29` 冻结在 r8-fix29（`tests/api.rs:5`、`:346`；
release.yml 该步注释），golden 已随 daemon 前进（本文件 `迁移（非删除）` 一段与 `settings-write`/`settings-crlf` 行登记过
settings* 会多出失败），所以该步按设计只 grep `bench|passed`、不断步；不改测试、不加 pipefail。验收时 cgi 步以失败集合与下列
16 项相同为准（基线 0d53a9e 与 run 52974864030 均为 passed 68 / failed 14；diag-fake6-accuracy 起 `?a=options` 多两个字段 `IPV6_EFFECTIVE` / `IPV6_BY_EBPF`，冻结 CGI 没有，加 `options`、`options-after` 两项，run 53269877621 为 passed 66 / failed 16），daemon 步须全绿。

`auth-localhost`、`auth-origin-ok`、`status`、`settings`、`update-check`、`settings-ebpf-no-path`、
`settings-ebpf-shared-no-iface`、`settings-ifaces`、`settings-after`、`status-running`、`settings-retired-key`、
`settings: retired BLOCK_IPV6 not written`、`settings: a retired key runs no helper rules`、`update-module`、
`options`、`options-after`

## core-ebpf：重复的 redirect route 移植与 cgroup UDP（wip/feat/r19-cgroup-backend，第二十三轮编码 2）

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `ext` `cgroup_dataplane::tests::e2_udp_refused_before_listeners` | 本移植的临时决定：cgroup 数据面开 UDP 时在开监听器前以 `eBPF cgroup UDP redirection is not available in this build` 拒绝启动（上游无此拒绝） | cgroup UDP 已移植（udp-nat `cgroup_packet` CU1–CU10、ext `cgroup_udp_packet` G1–G6、tc `cgroup_udp_reclaim` RC1–RC8），拒绝删除；改由 `cgroup_dataplane::tests::e5_udp_listeners_planned_and_loops_start` 锁定 UDP 监听器计划与读循环启动（lifecycle_start.go:272-287） |
| `tc` `redirect_route::tests::rr*`（b5dcd05，编码 2 第二十二轮重复移植 sing-ebpf redirect_route.go / redirect_route_conflict.go / redirect_route_reclaim.go；批 40 未合入，机动定案保留 B5） | 同一组上游函数 | 逐条对到 B5：rr1_parse_route_entry→`redirect_route_netlink::rn2_route_decode`（零长度无 RTA_DST：B5 为 None、Go parseRouteEntry 为 /0，冲突检查里两者都因 <8/<7 位被跳过，结果相同，推断）；rr1_parse_address_entry→rn4_address_decode；rr2_conflicts→`redirect_route_set::rs1/rs2/rs3`；rr3_local_route_exists→rs4；rr4_add_local_route→rs6；rr5_is_redirect_route→`redirect_route::rr7_is_redirect_route`；rr6_rr7_new_and_close_last_user、rr6_failure_rolls_back→rs7/rs8；rr7_shared_prefix_keeps_routes→rs8；rr7_last_user_removes_adopted_routes→**新增** `rs8_last_user_removes_an_adopted_loopback_route`；rr7_failed_removal_is_retried→rs9；rr8_reclaim→`redirect_route::rr9_reclaim_decisions` + rn9；rr_messages→rn1_request_layout；rr_join→runtime-core `join_errors` 自身用例；rr_privileged_route_set_over_the_kernel→rn8 + rn9（**新增**未 close 即丢弃的集合留路由、回收后清掉一段） |

## core-ebpf：shared packet_rewrite 的 UDP（wip/feat/r19-b6-dataplane 248f8f3，第二十四轮编码 1；review §193 须修 3）

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `ext` `shared_rewrite_prod::tests::sp1_udp_refused_before_listeners` | 本移植的临时决定：shared=packet_rewrite 开 UDP 时在开监听器前以 `SHARED_UDP_NOT_WIRED` 拒绝启动（上游无此拒绝） | shared UDP 已移植（udp-nat `shared_udp_state` SU1–SU10、`shared_packet` SH1–SH11，ext `shared_udp` SU-E1–SU-E7），拒绝与常量删除；用例改名为 `sp2_sp9_close_listeners_and_udp_nat`，锁定未启动的监听器集合 close 无事可做（startListeners/newListener：shared_rewrite.go @8fcc403:178-191）与 Close 关闭 UDP NAT（`udpNat.Close()`，@8fcc403:212）；UDP 监听器读循环启动由 `shared_udp::tests` 的 SU-E5 用例锁定 |

## core-ebpf：cgroup bypass-mark 内核探测接入（wip/feat/r19-cgroup-backend，第二十五轮编码 2）

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `tc` `cgroup_prepare_prod::tests::pk12_bypass_marks_without_the_mark_probe` | 本移植的临时决定：生产 `ProdCgroupPrepareProbes` 对非空 mark 策略以 `MARK_PROBE_NOT_PORTED` 拒绝（上游无此拒绝） | 生产探测改跑 `core_ebpf_selfbypass::real::SysMarkProbe`（sing-ebpf cgroup_mark_probe.go:22-110），常量删除；`pk12_bypass_marks_probe_only_a_non_empty_policy` 以假探测锁定 cgroup_mark.go:13-47（先 normalize、空策略不探测、非空探测一次、失败带 E.Cause 前缀），特权用例 `pk12_privileged_mark_probe_on_this_kernel` 在真内核上跑 |

## core-ebpf：shared_rewrite 诊断计数真读（wip/feat/r19-b6-dataplane，第二十五轮编码 1，应编码 2 请求）

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `ext` `diagnostics_counters::tests::cr1_unexposed_shared_counters_read_as_failed` | 本移植的临时决定：监听器可达的 shared 后端只暴露 token reservation failures，rewrite failures / 入向、出向分片放行三项以 `SHARED_STAT_NOT_EXPOSED` 读失败（上游无此限制），shared_rewrite 样本恒不可用 | `SharedFlowBackend::shared_stat(index)`（sing-ebpf shared_network_flow.go:521-566 `sharedStat`）暴露，`FlowBackendCounters` 三项改为真读，常量删除；改为正向用例 `cr1_flow_backend_counters_read_the_shared_stats`（四项按索引读、单项失败只缺该项且带错误、nil 后端四项失败），tc `jb5_shared_stat_reads_each_index_through_the_listener_view` 锁定后端侧索引与 EBADF，`cr6_read_counters_from_the_running_owners` 断言样本可用 |

## core-ebpf：shared 端到端测试模块改名（第二十六轮 c3，队列⑤ O1）

| 原位置 | 新位置 | 说明 |
|---|---|---|
| `tc` `shared_udp_netns_e2e_tests`（文件 `tc/src/shared_udp_netns_e2e_tests.rs`）下全部用例 | `tc` `shared_netns_e2e_tests`（文件 `tc/src/shared_netns_e2e_tests.rs`），用例函数名不变 | 纯改名（git mv）：该模块自 97a64c5 起同时含 UDP 与 TCP 端到端（`e2e_shared_udp_through_the_tc_rewrite_over_the_kernel`、`e2e_shared_tcp_through_the_tc_rewrite_over_the_kernel`），模块名去掉 `udp`；无用例删除或跳过，测试路径前缀由 `shared_udp_netns_e2e_tests::` 变为 `shared_netns_e2e_tests::`（CI 未按该前缀过滤） |

## core-ebpf：PolicyUpdater 对齐 NetProxy——退役 8fcc403 `reconcilePolicyLocked` 残形（wip/feat/r26-c3，第二十七轮 c3）

决定（用户 2027-01-01 定案「对齐」）：按 NetProxy 出货核心 reF1nd/sing-box e04d310 `protocol/ebpf/inbound_policy.go` 的按 scope
刷新/重试（`refreshDirtyRuleSets` :147-161、`retryRuleSetLocked` :203-234、`refreshRuleSetsLocked` :242-266，即
`config::bypass_rule_set::BypassRuleSetScopes`）。8fcc403 形态的两 scope 合并 reconcile
（`config::ruleset_retry::{RuleSetRetryState, ReconcileStep, reconcile_policy}`、`tc::monitor::RuleSetRetry`，
`run_tc_interface_monitor` 的 `rule_set` 参数）删除；生产路径 N1c 起已不用它们（ext 传 `None`），此处只迁移测试、不删减。
告警文案按钉住版 `refresh <scope>: <err>`（:158）/ `retry <scope>: <err>`（:225）/ `<scope>: revert <backend>: <err>`（:316），
scope 名按 N4 写 kebab-case（见上文 N4 节）。

| 退役用例 | 去向 | 说明 |
|---|---|---|
| `config/src/ruleset_retry.rs` `test_bypass_rule_set_retry_count_only_counts_scheduler_retries` | `config/src/bypass_rule_set_tests.rs` `migrated_retry_count_counts_only_scheduler_retries_after_a_worker_refresh` | inbound_policy_test.go:295；worker 刷新不计 retry，按需重试计一次 |
| `config/src/ruleset_retry.rs` `test_update_bypass_rule_set_wakes_the_scheduler_on_failure` | 同文件 `migrated_update_rule_set_wakes_and_a_failed_refresh_asks_for_a_retry` | inbound_policy_test.go:458；另断言 `refresh local.bypass-rule-set: <err>` 与 notify |
| `config/src/ruleset_retry.rs` `every_recoverable_failure_is_retried_and_rebuild_is_unrecoverable` | 同文件 `migrated_every_failure_is_retried_and_only_rebuild_is_unrecoverable` | :155、:208-230；**行为差异（按钉住版）**：回滚失败（`left inconsistent on`）而无后端 RequiresRebuild 时为 Recoverable 并保留 needsRetry（旧用例断言 Unrecoverable，8fcc403 语义） |
| `tc/src/monitor.rs` `failed_rule_set_is_retried_by_the_interface_round_and_arms_the_timer`（经 `RuleSetRetry` + `run_tc_interface_monitor(.., Some(..))`） | 同名用例改经 `BypassRuleSetScopes` + `run_tc_interface_monitor_with_updater` | 断言不减，另加两条告警文案与每轮 `bypass_rule_set` 分量 |
| `tc/src/monitor.rs` `settled_refresh_does_not_notify_the_loop`（经 `RuleSetRetry`） | 同名用例改经 `BypassRuleSetScopes` | 同上 |
| `tc/src/monitor.rs` `policy_warnings_share_one_ten_second_limiter`、`loop_policy_warnings_share_the_limiter_across_rounds` 中 8fcc403 文案（`compile eBPF dynamic policy:` / `update eBPF policy:` / `revert eBPF policy on TC:`） | 同名用例，只改文本为钉住版三种告警 | 限流逻辑未变 |
| `tc/src/monitor.rs` `healthy_drift_tick_skips_the_update` 的 `run_tc_interface_monitor(.., None)` | 同名用例，去掉 `None` 参数 | 签名变化 |
新增：`config/src/ruleset_retry.rs` `policy_error_displays_its_message_and_starts_recoverable`、`policy_outcomes_are_the_three_retry_results`。

## core-ebpf：CIDR 策略图走 batch 命令，`policy_cidr_*_batch` 不再恒 unknown（wip/feat/r28-c3，第二十八轮 c3）

决定：按 NetProxy sing-ebpf 57b271b `internal/core/policy_runtime.go:192-284`（`replaceCIDRPolicyMap` 先 `updateCIDRMapEntries` /
`deleteCIDRMapEntries` 走 `updateMapBatch` / `deleteMapBatch`，从第一个 EEXIST / ENOENT 起逐条）与 :36-37 两个进程级 support，
`FdPrefixSet` 实现 `PrefixSetMap::insert_batch` / `delete_batch`，`PolicyBatchModes::current()` 读 `BYPASS_CIDR_UPDATE_BATCH_SUPPORT` /
`BYPASS_CIDR_DELETE_BATCH_SUPPORT`。理由：上游这两项在第一次 CIDR 写之后即为 `batch` 或 `per_key`（selection.go:129-130、:174-184），
c1 r27 D1「恒 unknown」与上游不一致。无用例删除。

| 改动的用例 | 原锁定的行为 | 现锁定的行为 |
|---|---|---|
| `tc` `selection_registry::tests::sr5_append_policy_selections` 末段 | `PolicyBatchModes::current()` 的 CIDR 两项恒为 `Unknown`（D1） | 两项等于两个进程级 CIDR batch support 的 mode（policy_runtime.go:35-38） |
新增：`config` `ruleset::tests::rb1`–`rb5`（batch 路径、EEXIST/ENOENT 回落、batch 错误回滚、计数越界、删除失败双向回滚），`tc` `populate_sys::tests::s8_cidr_batch_keys_and_errors`、特权 `s8_kernel_cidr_batch_supports_answer`。

## core-ebpf：退役 sing-ebpf c897f17 `TCBackend.UpdatePolicy` 与 `PolicyError`（wip/feat/r28-c3，第二十八轮 c3，交审查）

决定：删（docs/port-baseline-diff.md B1「tc `UpdatePolicy` 不再接线，是否删除由审查定」的收口）。参考：钉住 sing-ebpf 57b271b 无
`internal/core/policy_update.go`、无 `UpdatePolicy`、无 `ErrPolicyCapacity` / `ErrUnsupportedPolicy` / `ErrImmutablePolicy`（`git grep` 确认）；
reF1nd/sing-box e04d310 运行期只调 `UpdateLocalDestinationDecisions` / `UpdateSharedDestinationDecisions`（inbound_policy.go:53、:62）。
理由：删前全仓无生产调用者——`tc::policy_update::update_tc_policy` 及其 `TcPolicyMaps` / `TcPolicyRecord` / `TcPolicyScope` 只被本文件与
`policy_update_goref.rs` 调用；`tc::error::policy_error`（→ `config::ruleset_retry::PolicyError`）只被 `policy_update.rs` 测试调用（生产的
`policy_error` 是 `tc::policy::policy_error`，返回 `TcError`，保留）；`config::tc_flags::tc_dynamic_policy_flags` 与
`abi::policy_vector::TC_DYNAMIC_POLICY_FLAGS` 只被 `update_tc_policy` 与各自测试用。`TcCidrMap` / `TcPortMap` / `TcMacMap` 有生产调用者，
移到 `tc::populate`（纯移动）。`MAX_SHARED_SOURCE_{CIDR,MAC}_POLICY_ENTRIES` 的 tc 副本删除（生产用 `loader::plan` 的同名常量）。
`config::ruleset_retry::PolicyOutcome` 保留（bypass_rule_set 在用）。

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `tc` `policy_update::tests::applies_maps_in_upstream_order_then_flags` | c897f17 UpdatePolicy：各可变策略图按上游序更新后写 control flags | 无（钉住版无运行期整体策略更新；目的 CIDR 更新由 `tc::policy` W1–W8 与 goref_tc_policy_v2d 差分覆盖） |
| `tc` `policy_update::tests::failed_step_rolls_back_earlier_maps_newest_first` | 事务内 LIFO 回滚 | 无（同上；单图回滚由 `config::ruleset` 的 `replace_cidr_policy_map` 用例与 RB1–RB5 覆盖） |
| `tc` `policy_update::tests::failed_control_write_reverts_the_maps` | control 写失败回退各图 | 无（目的 CIDR 路径对应行为：`tc::policy` W 系列） |
| `tc` `policy_update::tests::failed_revert_requires_a_rebuild` | 回退失败 → invalidate / rebuild required | 无（目的 CIDR 路径对应行为：`tc::policy` W8） |
| `tc` `policy_update::tests::immutable_and_capacity_and_lpm` | ErrImmutablePolicy / ErrPolicyCapacity / LPM 门 | 无（钉住版无前两类；LPM 门在 `tc::policy` / `populate` P5） |
| `tc` `policy_update::tests::policy_error_classification` | `TcError` → `PolicyErrorKind` 分类与 unrecoverable | 无（类型退役） |
| `tc` `policy_update::goref::update_policy_matches_sing_ebpf`（proptest 差分，对 c897f17 `UpdatePolicy`） | 与 c897f17 Go 驱动一致 | 无（被测函数退役；钉住版无对应物） |
| `config` `ruleset_retry::tests::policy_error_displays_its_message_and_starts_recoverable` | `PolicyError` 的 Display 与初始 recoverable | 无（类型退役）；`policy_outcomes_are_the_three_retry_results` 保留 |
| `config` `tc_flags_tests::dynamic_update_keeps_static_bits` | c897f17 `tcDynamicPolicyFlags` 只改动态位 | 无（函数退役） |
| `abi` `policy_vector::tests::dynamic_flags_match_upstream_mask` | `TC_DYNAMIC_POLICY_FLAGS` 掩码 | 无（常量退役） |

## core-ebpf：退役 r9 kited 库 `concord-core-ebpf` + `common/` + `ebpf/`（wip/feat/r30-c1-root-retire，第三十轮 c1，交审查）

决定：删（docs/integration-ext-plan.md §2 第 7 条、G0 protocol.md §14）。删前确认无人依赖：核心的 `Cargo.lock`（补丁 0005 段）
无 `concord-core-ebpf` / `core-ebpf-common`，ext 的 `Cargo.toml` 与源码不引用它；concordd 只依赖 `core-ebpf-config`；xtask、
core-patches、脚本无路径引用。唯一残留 `native/concordd/src/fake6.rs` 以 `include_str!` 读 `common/src/lib.rs` 的
`REDIRECTED6 = 14`、`FAKE6_DROP = 17`，改为本地常量（值不变，`fake6::tests::stat_indices_from_kited` 原样保留并通过）。
CI：release.yml core 作业删「eBPF object (aarch64)」「Inspect the eBPF object」，对象检查不再带 `--core`；core-ebpf 作业删
「Build (eBPF object via build.rs)」、`rustfmt ebpf/src/main.rs`、对象检查的 `--core` 与 artifact 里的旧对象；emulator.yml 删
`ebpf/` 的编译与 `CORE_EBPF_BPF_OBJ`（模拟器用的 `tc.o` / `shared_network.o` / `icmp_echo_reply.o` 等出自 `ebpf-progs/`，不受影响）；
`tools/bpf-golden.sha256` 删 `core-ebpf.bpf.o` 行。

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `stackcheck::tests::selfbypass_golden_images_have_no_r11_and_no_reads_of_unwritten_stack` | asm 的 34 个 self-bypass / process-tracker 金样无 r11、无读未写栈 | 原样迁到 `xtask/src/stackcheck.rs` 同名用例（concordd 作业的 `cargo xtask` 单测） |
| `stackcheck::tests::{written_then_read_is_clean, read_of_unwritten_bytes_is_reported, a_byte_written_on_one_path_only_is_unwritten, helpers_through_a_derived_stack_pointer, getsockopt_writes_its_optval, bpf_to_bpf_calls_and_unknown_sizes, spilled_stack_pointer_is_followed}` | 栈检查分析本身 | `xtask/src/stackcheck.rs` 已有同名同体用例（xtask 是同一分析的副本） |
| `stackcheck::tests::{embedded_object_has_no_reads_of_unwritten_stack, embedded_cgroup_programs_have_no_reads_of_unwritten_stack}` | 根 crate 嵌入的旧单对象 `core-ebpf.bpf.o` 无读未写栈 | 无（对象随 `ebpf/` 退役）；现行对象（ebpf-progs 21 个 + loader fixtures）由 `tools/bpf-objects-check.sh` 的 `xtask stackcheck --functions` 检查 |
| `fake6::tests::fake_address_rules` | fake6 地址规则（根 crate 只转调 `core_ebpf_config::inbound::fake6_addr_ok`） | 原样迁到 `config` `inbound::tests::fake6_address_rule_cases` |
| `fake6::tests::{real_global_addresses, tables_of_networks_without_ipv6, plain_linux_main_table_and_down_links, cleanup_removes_exactly_what_was_added, ula_fake_address, permanent_errors}` | kited 的 dummy 网卡 / 每网络默认路由 | kited 数据面退役时 runtime-core / tc 侧并无实现（fix/cgroup-mark-fallback 确认）；现由 tc `fake6_runtime` F1–F8 承接（`f1_real_global_addresses`、`f2_wanted_tables`、`f6_close_routes_then_link` 等，规划规则同 kited，上行改由路由推出） |
| `config::tests::*`（10 个：`local_plane_in_the_section` … `a_bad_direct_file_leaves_both_lists_out`） | 顶层 `ebpf:` 段解析、reload 判定、direct-cn 文件 | 无（顶层 `ebpf:` 段已不存在，AGENTS.md；listener 配置由 `config` crate `options` / `inbound` / `factory` 用例覆盖） |
| `lib.rs` tests（14 个：`cgroup_plane_options`、`cgroup_feature_line`、`defaults_match_concord_kite`、`flags`、`direct_tables_*`、`cn_exclude_file_from_the_section`、`direct_changes_are_compared_per_family`、`direct_cn_falls_back_to_the_bypass_list`、`a_missing_direct_file_never_fails_the_options`、`backoff_and_pace`、`repeated_log_lines_are_held_back`、`stale_exit_flag`、`bad_flags`） | kited 命令行 / 选项 / 日志限流 | 无（kited 进程与其参数退役） |
| `steer::tests::*`（10 个）、`sys::tests::*`（10 个）、`netlink::tests::*`（6 个）、`cgroup::tests::*`（4 个）、`caps::tests::*`（5 个）、`cidr::tests::*`（6 个）、`cnx::tests::*`（3 个）、`probe::tests::probe_reports_the_capabilities`、`sink::tests::events_keep_kiteds_shape_and_the_last_32` | kited 的 tc filter / 网卡选择 / netlink / cgroup 挂载 / 能力探测 / CIDR / CN 表 / 事件 | 无（kited 数据面退役；现行对应实现各有用例：tc filter 与 slot → `tc`，cgroup 挂载 → `config::cgroup_mount`，能力探测 → `probe`，CIDR 前缀 → `config::prefix`——推断为同意图，未逐条比对） |
| `tests/settings.rs` 检查「core-ebpf: DEFAULT_BYPASS generated from settings.def」（`native/core-ebpf/build.rs` 含 `settings.def`） | 保留地址表没有第二份拷贝 | 同处改为检查 `native/core-ebpf/build.rs` 与 `src/` 不存在（根 crate 的第二个消费者已退役；kite-bypass 读 RESERVED4/6 的检查不变） |

## concordd：状态接口 `fake6` 去掉 kited 时代的读取（wip/feat/r30-c2-fake6，第三十轮 c2，r10 之后）

决定：删（不改接数据源）。`a=status` 的 `fake6` 只留设置投影 `enabled` / `prefer` / `configured`，去掉 `address`、`state`、
`dummyLink`、`tables`、`nets`、`fake6Drop`、`redirected6`；concordd 不再读 `run/kited/state.json`、`run/ebpf.features`、
`run/ebpf.probe.json`，也不再对 `KITED_STATS` 发 bpf(2)。面板「虚拟 IPv6 状态」只显示假地址与优先级。
参考：NetProxy 宿主 dfa07887 没有 fake6，其状态接口不读任何数据面状态，数据面事实只来自核心的
`sing-box tools ebpf status`（`src/netproxyd/internal/inbound/diagnostic.go`，本仓 `a=ebpf_diag`）；docs/ebpf-config.md §5
（fake6 归核心，「concordd 不碰 fake6」；Q6 不保留 `FAKE6_DROP`）。
理由：这四样的写入者（kited、supervisor 的功能事件、`concordd ebpf probe`、r9 kited 库）都已退役（本文件 b3 第 5 步与
上一节），字段恒为空 / null；核心也没有可读的 fake6 状态，没有可改接的数据源，保留只会让面板永远显示「未生效」。

| 退役用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `fake6::tests::stat_indices_from_kited` | `KITED_STATS` 下标 REDIRECTED6=14、FAKE6_DROP=17 | 无（计数读取退役） |
| `fake6::tests::json_reader` | fake6.rs 自带的小 JSON 读取器 | 无（读取器随 state.json 读取退役；concordd 的 JSON 在 `json.rs`，有自己的用例） |
| `fake6::tests::cpus` | `/sys/devices/system/cpu/possible` 解析（per-CPU 计数用） | 无（计数读取退役） |
| `fake6::tests::status_from_files` | 从 state.json / ebpf.features / ebpf.probe.json 组出状态 | 改为 `fake6::tests::status_from_settings`（三个设置键）+ 反向 `no_kited_era_keys`、`reads_no_retired_files` |
| `tests/panel/e2e.py` "fake6: current fake address shown"、"networks with the fake default route shown"、"dummy link support shown"、"feature state shown"、"pending address change shown" | 面板显示 kited 应用结果 | 改为 "fake6: configured fake address shown"、反向 "fake6: no kited-era rows"、"the address follows 优先 IPv6" |
| `tests/api/golden/{status,status-running,status-wifi-hidden,status-wifi-policy,auth-localhost,auth-origin-ok}.body` 的 `fake6` 对象 | 十个键 | 三个键（只删键，不改其余） |

## kite-bypass 不含私有目的网段（fix/audit-config-bypass-private）

决定：`kite_providers` 写 kite-bypass 时去掉 RESERVED4 / RESERVED6 中落在 sing-box 私有目的前缀表（core-ebpf config
`EBPF_PRIVATE_DESTINATION_PREFIXES`，13 个）里的项，只留 `192.0.0.0/24`、`240.0.0.0/4`、`100::/64`、`2001:db8::/32` 与 DNS_UPSTREAMS；
settings.def 的两张表不改。参考：NetProxy dfa0788 `src/defaults/inbound/android.json`（两路各自的 `bypass_private_address`，
`bypass_rule_set` 只有 `geoip/cn`）；sing-box e04d310 `protocol/ebpf/action_policy.go:102-116`、`:141-142`、`:166-167`（私有前缀只在该路
`bypass_private_address` 为真时作为放行决策）。理由：两路的 bypass-rule-set 总含 kite-bypass，而 RESERVED4 / RESERVED6 含全部私有前缀，
`EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS=0` / `EBPF_SHARED_BYPASS_PRIVATE_ADDRESS=0` 因此完全不起作用（局域网等私有目的地址仍直连）。

| 用例 | 原期望 | 新期望 |
|---|---|---|
| `gen.rs::gen_kite_bypass_has_every_reserved_range` | 含 `10.0.0.0/8`、`::/128`、`fc00::/7` 等全部保留段 | 含四个非私有保留段，且不含 `10.0.0.0/8`、`::/128`、`fc00::/7` |
| `gen.rs::gen_kite_providers_merge` | body 含 `10.0.0.0/8` | body 含 `192.0.0.0/24`、不含 `10.0.0.0/8` |
| `gen.rs::gen_kite_providers` | body 含 `10.0.0.0/8` | body 含 `192.0.0.0/24`、不含 `10.0.0.0/8` |
| `gen.rs::gen_kite_providers_empty_upstreams` | 上游为空时 body = RESERVED4 + RESERVED6 全部 | body = 两表中非私有的四项（逐项断言） |
| 新增 `gen.rs::gen_bypass_private_off_is_not_undone_by_kite_bypass` | — | kite-bypass 没有任何一行落在 13 个私有前缀内；DNS_UPSTREAMS 照写；开关为 0 时 listener 仍写 `bypass-private-address: false` 并引用 kite-bypass |
## concordd：cgroup 数据平面不再自动写 ROUTING_MARK（fix/cgroup-mark-fallback）

决定与依据见 docs/ebpf-config.md §12.1（NetProxy 不注入 bypass_mark；Android 15+ netd 使 SO_MARK 探测必然 EPERM）。只改期望，不删用例：

| 用例 | 原期望 | 新期望 |
|---|---|---|
| `gen::tests::gen_listener_projects_every_field`（data-plane cgroup） | `bypass-mark` = ROUTING_MARK + EBPF_LOCAL_BYPASS_MARK | 只有 EBPF_LOCAL_BYPASS_MARK；新增 `gen_cgroup_plane_has_no_routing_mark`（cgroup 无用户标记时不写键；socket_assign 不变） |

## concordd：socket_assign 也不再自动写 ROUTING_MARK（fix/cgroup-mark-fallback 第二步）

决定与依据见 docs/ebpf-config.md §12.1（NetProxy 默认 socket_assign 不注入 bypass_mark；核心套接字由 cookie 自旁路放行，TC tc.bpf.c:960-963）。只改期望，不删用例：

| 用例 / 数据 | 原期望 | 新期望 |
|---|---|---|
| `gen::tests::gen_cgroup_plane_has_no_routing_mark` 末两行（socket_assign 仍写 ROUTING_MARK） | `bypass-mark` = ROUTING_MARK | 移到新用例 `gen_socket_assign_plane_has_no_routing_mark`：socket_assign 不写该键，用户标记照写 |
| `gen::tests::gen_settings_to_listener_defaults` | 默认设置生成 `bypass-mark` = ROUTING_MARK | 不写 `bypass-mark` |
| `tests/gen/golden/*.yaml`（28 个，均为 socket_assign） | `local` 段有 `bypass-mark: [ROUTING_MARK]` | 只删该键（其余不变） |
| `tests/settings/*.out`（12 个）与 `files/scripts/settings.def`、`files/settings.ini` 的两行注释 | 「bypass_mark always includes it」「ROUTING_MARK is always one」 | 「does not add it to local.bypass_mark」「ROUTING_MARK is not added」（注释随定义文件生成） |

## 面板：退役「cgroup 接管状态」读取者（fix/panel-overflow，A5）

决定：删（不改接数据源），同 8b5d8e4（上一节 fake6）。`panel/src/pages/tools.tsx` 的 `localPlaneState` / `LocalPlaneState` 与
`api.ts` `LocalPlaneStatus.state` 去掉；`a=status` 的 `localPlane` 仍只有 `setting`（b3 第 5 步起如此，api 金样不变）。
参考：NetProxy 宿主 dfa07887 状态接口不读数据面状态，数据面事实来自核心预检（本仓 `a=ebpf_diag`）；钩子挂不上时核心
监听器启动失败（`listener kite-ebpf is not started: …`），由状态卡与「上次错误」呈现。
理由：读取者无写入者，该行恒隐藏。

| 退役用例 / 期望 | 原锁定的行为 | 去向 |
|---|---|---|
| （无自动用例）`docs/device-check.md` S1-21「cgroup 生效时『已生效：本机流量由 cgroup 套接字钩子接管』，挂载失败时写原因」 | 面板显示 `localPlane.state` | S1-21 改为不检查该文字、确认无此行；`tests/panel/e2e.py` 新增反向 "local data plane: no cgroup hook state row" |

## 停止超时（fix/audit-life-stop-timeout）

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| `tests/daemon.rs`「stop while the core ignores SIGTERM」：supervisor 1 秒后 SIGKILL，`CONCORDD_LIMIT_STOP=4` 内答复 | 同处 | supervisor 的 SIGTERM 宽限改为 NetProxy `serviceStopTimeout` 10 秒（`lifecycle.go:24`），该段经新增的仅测试用 `CONCORDD_STOP_TIMEOUT_MS=1000` 仍为 1 秒，原断言不变；新增断言强杀写入 service.log 与 `run/last_error`（`ErrForcedTermination`） |
| 无（新增） | `tests/service.rs` 金样之后一段、`src/supervisor.rs` `terminate_*` 单测 | 强杀的 `service stop` 返回 1、`restart` 不再启动、残留核心需强杀时启动失败 |

## diag-fake6-accuracy（2027-01-02）：eBPF 诊断改由 concordd 解读

面板文本与 ok / 422 判定改由 `src/ebpfview.rs` 给出（核心报告仍由 core-ebpf-config `parse_probe_report` 解析，`raw=1` 原样不变），决定见 docs/open-questions.md「eBPF 诊断结论」。

| 原测试 | 现测试 | 变化 |
|---|---|---|
| `src/ebpfdiag.rs::ebpf_diag_parse_and_format` | 同名 | 改断言 concordd 文本（结论四选一：可用 / 可用但有注意事项 / 无法确认 / 不可用）；必要项未确认的报告不再是「尚不能判断」，而是「无法确认：… 查不出」，结论行不含「可用」 |
| `src/ebpfdiag.rs::ebpf_diag_text_unchanged_for_the_stub_report` | 同名 | 期望全文换成新文本（新增「必要检查」统计与已通过清单） |
| `src/ebpfdiag.rs::probe_report_inconclusive`（NetProxy host/ebpf_test.go:52） | 同名 | 期望与 NetProxy 相同：`ebpf.unsupported`（host/ebpf.go:53-55）；已按 NetProxy 对齐（曾短暂改为通过，审查后撤销） |
| `src/ebpfdiag.rs::probe_case` | 同名 | 期望内容由 `format_probe_output` 改为 `ebpfview::view` + 核心 IPv6 行 |
| `src/api.rs::ebpf_diag_answers` | 同名 | 结论文字改为「可用（eBPF 能力预检通过）」；加一段 inconclusive 报告回 422 `ebpf.unsupported`、文本「无法确认：… 查不出」、不含「结论: 可用」 |
| `tests/api/golden/options*.body` | 同名 | 新增 `IPV6_EFFECTIVE` / `IPV6_BY_EBPF` |
| `tests/panel/e2e.py`「覆写 / IPv6」 | 同名 | 先断言 eBPF IPv6 强制开启时开关为开且锁定、点击不写；再关掉两路 IPv6 后点开关写 IPV6=1 |

新增：`src/ebpfview.rs` 的 `device_report_is_usable_with_socket_assign`、`socket_assign_tc_items_do_not_change_the_conclusion`、`missing_veth_is_unusable`、`real_required_unknown_says_what_why_and_how`（必要项未确认为「无法确认」且不通过）、`inconclusive_is_not_a_pass_and_never_reads_usable`（passed ⇔ 结论以「可用」开头；核心 inconclusive 未列项、无法解释的命令错误同样不通过）、`fake6_prefer_ipv4_warns`、`fake6_prefer_ipv6_has_no_warning`、`fake6_not_projected_reasons`、`every_core_sentence_and_feature_is_translated`、`core_ipv6_line`、`host_fact_parsers`；`src/settings.rs::core_ipv6_follows_the_ebpf_paths`；`src/fake6.rs::projected_needs_the_local_path` 加 EBPF_LOCAL_IPV6=0 一例。

## fake6-core-route（2027-01-02）：假 IPv6 路由改放专用表、settings 哈希只看设置行

决定见 docs/open-questions.md「F1d」「F1e」「2027-01-02 静态审查（问题 7、13、14）」。

| 原用例 / 期望 | 现用例 / 期望 | 说明 |
|---|---|---|
| `tests/entries.sh` tree：`./settings.ini`、`./settings.ini.new`、`./scripts/settings.def` 全文 sha256 | 同处：这三个路径改为 `kv:` + 去掉 `#` 注释行与空行后的 sha256（其它文件仍全文哈希）；`tests/entries/golden.txt` 19 行随之重录（只有这三个路径的哈希列） | settings.ini 的注释取自 settings.def，注释逐字仍由 `tests/settings.rs:24-30`（files/settings.ini 由 settings.def 生成，整文件相等）与 `:252-275`（迁移样本 `tests/settings/*.ini` 迁移后逐字节等于 `*.out`）覆盖；任何键 / 值变化仍改 kv 哈希。本次因 `IPV6_FAKE` 注释改动同步了 6 个 `.out` |
| `core-ebpf/tc/src/fake6_runtime_tests.rs` 旧设计「假默认路由进各网络表」：`route_add 1020`、`present_tables(..) == [1020]`、切到移动数据时 `route_del 1020` + `route_add 1030`、关闭时 `route_del 1020`、错误文案「add default route to table 1020」、`fake6_route(90, 1020, ..)` 等约 10 处 | 同文件新设计断言：路由只进专用表 `FAKE6_TABLE`（49350），断言从不 `route_add 1020`；`f2b_rule_priority_after_netd`（规则排在 netd 规则之后、兜底 unreachable 之前）、F4 / F5b（`f5b_rule_request_and_decode`）/ F6 / `f9_reconcile_repairs_concord6`；关闭与切网先删规则（`rule_del 31999 …`）再删路由；旧版本留在各网络表里的假路由（`v6(1020, 90)`）被清掉 | 行为有意改变（F1d：核心自己的 IPv6 出站不进 concord6），不是放松 |
| F8（`f8_system_kernel_in_netns`，特权作业）网络表默认路由 `default via 2001:4860::1 table 1020` | `default dev up0 table 1020`（无网关） | on-link /64 在 main 表，表内网关不可达即 EHOSTUNREACH；断言「真实 IPv6 对核心 / 非核心都优先」不变 |
| `FakeKernel`（6500aa8）无策略规则，没有 `rule_del` | 新增 `rules6` / `rule_add` / `rule_del`：`rule_del` 只删与请求相等的那一条（优先级、选择器、表，同内核），`fail_rule_del` 可注入 ENOENT / EPERM | 假内核随规则设计扩展，按整条规则删比按优先级删更严 |

## panel-upgrade（2027-01-02）：面板模块升级改后台任务（N-1 / BUG-8 / API-7 / B1）

决定见 docs/open-questions.md「N-1 / BUG-8 / API-7」「B1（r12 bughunt）」。

| 原用例 / 期望 | 现用例 / 期望 | 说明 |
|---|---|---|
| 金样 `tests/api/golden/update-module.{meta,body}`：200 `{"ok":true,"message":"模块已是最新（…）"}` | 202 `{"ok":true,"state":"running"}` | `POST ?a=update&op=module` 只启动后台任务；结果改由新接口 `GET ?a=update&op=progress`（读 run/upgrade.json）给出。`update-module` 本在「cgi 对比步的已知漂移」内，数量不变 |
| `tests/daemon.rs`「module upgrade: the reason with host and curl's message」：同步 500 + `读取 update.json 失败：raw.githubusercontent.com：超时` | 202，`op=progress` 的 `state=="error"` 且 `message` 以同一文案开头 | 信息量等价 |
| `tests/daemon.rs`「module upgrade: DNS failure in words」：同步 500 + `…域名解析失败` + `Could not resolve host` | 202，`op=progress` 的 `state=="error"`、同一文案开头且含 `Could not resolve host` | 同上 |
| `tests/panel/e2e.py`「update: module upgrade says a reboot applies it」（横幅「重启手机后生效」） | 「update: module upgrade (background job) says it is applied, no reboot needed」（横幅「并已生效」） | 安装即热生效，只有模块列表的版本号等下次重启 |
| 无（新增） | `tests/daemon.rs`「module upgrade: a background job (202 at once)」、「a second one while it runs is refused (409)」、N-1 端到端（真实 customize.sh + 假 ksud：持锁者为任务且 ≠ 面板后台、`CONCORD_LOCKED`、后台被重启、MODPATH/files 删除、锁释放）、BUG-8「kite-cn download holds no state lock: apply meanwhile runs at once」；`update::tests::failed_install_restores_a_core_that_ran_before`（B1） | 新接口 409：升级任务进行中再 POST |
| `?a=kitecn_update`（6500aa8 无 409） | 新增两种 409：另一处正在下载（`kitecn::BUSY`「正在更新 kite-cn 网段，请稍后再试」，立即回）；列表已下载写好但 `LOCK_WAIT` 内拿不到状态锁（「kite-cn 网段已下载，核心正忙，稍后自动重新加载」，重载记在 run/kite-cn-reload.pending，由 updater 或下次按下补做） | 后者实为部分成功（列表已更新），r12 保持 409，面板按失败提示；是否改 200 + pending 见 r12 接口审查 A10，留 r13 |

## concordd：应用事务中强制终止、恢复预算与 options 单位开关（wip/apply-transaction，r12 R1 / R1-3 / N-5 / B2 / A1–A3，review §271）

无删除、无 `#[ignore]`、无改写旧断言；以下均为新增或有意的行为变化（决定见 docs/open-questions.md「R1（r12）」「R1-3（r12）」「N-5」）。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| 无（新增金样） | `tests/api.rs` `options-bad-v6-multi`、`options-bad-sniffer`，`tests/api/golden/options-bad-{v6-multi,sniffer}.{body,meta}` | A2：`a=options` 的 IPV6 / SNIFFER / SUB_DNS 各自只收空、`0`、`1`；`IPV6=11`、`SNIFFER=10` 由 200 写入改为 400 `{"ok":false,"error":"bad value"}`，不写任何文件（旧 CGI 宽松，推断）。cgi 对比步 run 53292419251 仍为 passed 68 / failed 14，失败集合未变 |
| 无（新相位） | `run/apply.phase` = `cleanup_failed`；新文件 `run/cleanup_failed`（内容为当时的 boot_id） | R1：事务（apply / rollback / reload / apply 内 restart）里核心被强制终止时写入；同一次开机 `service start` 返回 1、last_error 为「核心在应用配置时被强制终止…请重启设备后重试」；`concordd boot` 换了 boot 才删标记，boot_id 读不到时不删（NetProxy config_transaction.go:363-368）。`tests/service.rs` 金样之后一段（同 boot 拒绝、旧 boot 放行），单测 `util.rs` `cleanup_marker_blocks_its_own_boot_only`。M1（§271）：API 事务恢复的 `service start` 失败且清理时强制终止核心，也写这两个文件，`runtime_error` 为同一句（单测 `api.rs` `recovery_start_killed_is_forced`、`util.rs` `cleanup_marker_is_phase_and_boot`，NetProxy config_transaction.go:390-394）；普通手动 start 失败不写 |
| 事务恢复把被强杀的核心再 `service start` | `api.rs` `RuntimeFix::Forced` / `forced_undo`，单测 `forced_kill_is_never_started_again` | R1：只还原文件，应答 `restored:true, runtime:"failed"`，`runtime_error` 为上述文案；不 start、不 re-apply |
| 恢复里的 `service start`（START 120 s）/ 再一整次 apply（APPLY 150 s） | `util.rs` `Limit::Recover` = 90 s，单测 `recover_limit_is_netproxys_rollback_budget`、`recovery_timeout_is_said_with_its_limit` | R1-3：超时应答 `runtime:"failed"`、`runtime_error`「启动超时（90 秒），已终止，未再次启动核心」/「重新应用原设置超时（90 秒）…」。新环境变量 `CONCORDD_LIMIT_RECOVER` 可覆盖（与其他 Limit 同规则） |
| 面板各 POST 的等待（mode 165 s、profile_add 300 s、kitecn 210 s、script 带 url 270 s、core stop 75 s 等） | `panel/src/api.ts` `BACKEND_WORST_SECS` + 30 s，单测 `api.rs` `panel_waits_at_least_the_daemons_worst_case`、`util.rs` `panel_waits_for_the_apply_and_recover_limits` | B2 / A1 / A3：按守护进程的上限推导（锁 20 s + 各步 Limit），只变长不变短 |
| 错误卡标题「启动失败」/ 状态「启动失败」 | `dashboard.tsx` `errorTitle` / `stoppedBadge`，`tests/panel/e2e.py` N-5 两段 | N-5：last_error 以「应用/回滚/重载失败，核心已停止：」开头时标题按原因命名、状态为「已停止」；强制终止为「核心已强制终止」。面板 toast 分开显示「设置文件」与「核心运行」 |

## fix/http-api-icons：恢复 apk.rs 与 `?a=appicon`（用户要求恢复应用图标）

b3 删除的 `src/apk.rs`（只保留图标，应用名不恢复）、`?a=appicon`、`run/icons` 缓存与清理恢复；新增按包名去重、最多 2 个并发读 APK，忙时 404 + Retry-After。

| 用例 | 去向 |
|---|---|
| `tests/daemon.rs` 反向断言 "appicon: gone (unknown action)" | 改回 "appicon: obfuscated names, xxxhdpi bitmap chosen"、"appicon: adaptive icon -> foreground WebP (sparse table)"、"appicon: framework icon -> 404 (panel placeholder)"、"pm list packages -f once for all icons"、"no pm path per package"、"no-icon cache records the APK's mtime"、"updated APK read again despite the no-icon cache"；新增 "appicon: cached icon served with a day's browser cache"、"appicon: bad package refused" |
| `tests/api.rs` `appicon-png`、`appicon-webp`、`appicon-none`、`appicon-bad`、`appicon-noapk` 及 golden | 恢复（golden 与 5d41481^ 相同） |
| `src/apk.rs` `inflate_fixed_and_stored` | 恢复；`image_types` 仍在 `src/api.rs` |
| "apps: labels from the APKs"、"appicon: zh-CN label (X-App-Label)" | 不恢复（只恢复图标） |
| 面板 e2e 反向断言 "access: no icons from the APKs…" | 待面板改动（access.tsx 接 ksu://icon → a=appicon → 占位）时改回正向，见 docs/open-questions.md |

## fix/http-api-icons（r12 审查）：HTTP 方法与静态页

决定：按 NetProxy 处理方法。静态页（/cgi-bin/api 以外）只收 GET 与 HEAD（HEAD 与 GET 同头、无正文），其他方法 405 + `Allow: GET, HEAD`；静态页请求带正文（Content-Length > 0）413，chunked 411，非法长度 400，都在读正文前。/cgi-bin/api 只收 GET 与 POST：Host/Origin、token（错 401）之后，其他任何方法（HEAD、PUT、DELETE、PATCH、OPTIONS…）405 + `Allow: GET, POST`，不执行动作（此前 PUT/DELETE/PATCH/OPTIONS 带 token 会按 GET 执行）。回应 HEAD 的任何答复都不带正文。
参考：NetProxy httpapi/server.go:316-318（面板 GET/HEAD 免 secret）、panel.go:56（http.ServeContent）、server.go:320-324（先验 secret）、:326-329 与 :119-135（不支持的方法 405 + 路由的 Allow）、server_test.go:274。

| 用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `src/api.rs` `static_files_get_only_refused_on_the_headers` | 静态页 HEAD 405、`Allow: GET` | HEAD 放行（带正文 413/411）；其他方法 405 + `Allow: GET, HEAD` |
| `src/api.rs` `head_on_the_api_refused_before_any_action` | 静态页 HEAD 405 | 静态页 HEAD 放行；新增 API 上 PUT/DELETE/PATCH/OPTIONS/TRACE 405 + `Allow: GET, POST`、无 token 先 401 |
| 无（新增） | — | `src/http.rs` `head_on_static_files_is_get_without_the_body`：HEAD 与 GET 头一致、无正文；API HEAD 405 无正文；静态页 DELETE 405 + `Allow: GET, HEAD`；HEAD 带正文 413 无正文 |
| 面板 e2e 反向断言 "access: no icons from the APKs…"（上一节待办） | 无 a=appicon 请求 | 改为正向："access: app icons from the APKs (a=appicon: chat PNG, video adaptive WebP)"、"access: app without an icon -> 404 -> placeholder"、"access: a=appicon once per app" |

## r12 接口登记：两种 503（r12 接口审查 A5 / bughunt2 #8）

合并 fix/http-api-icons 后 HTTP 忙时有两种 503，形状不同，均带 `Retry-After: 1`；r12 不统一，面板不自动重试（A5 留 r13）。

| 情形 | 应答 | 位置 |
|---|---|---|
| 连接槽（MAX_CONN）占满：请求不读，单独线程回答（至多 MAX_BUSY 个，超出直接关闭） | 503 `text/plain` 正文 `busy\n` | `src/http.rs` `refuse_busy` / `busy_response`（6500aa8 已有 text/plain 503，本批加 Retry-After 与 linger） |
| API 请求到达时，被延迟的错密码应答已达上限（`http::held_full`）：Host / Origin 之后先比对 token，token 正确一律放行；只有 token 错误（或缺失）且排队已满时才回 | 503 JSON `{"ok":false,"error":"忙，请稍后重试"}` | `src/api.rs` access / `check_token`（bughunt2 #8 新增；r13 fix/r13-http-hardening 改为先比对 token，原「比对 token 之前」即 503 已退役；旧 CGI 与金样无此应答） |

## concordd / 面板：r13 接口修复（fix/r13-panel-contract，api-review-819ee8f ②⑤⑦⑧⑨⑫）

无删除、无 `#[ignore]`；以下为有意的应答变化（决定见 docs/open-questions.md「r13 接口修复」）。

| 原用例 / 行为 | 新位置 | 说明 |
|---|---|---|
| 金样 `tests/api/golden/settings-apply-{rejected,reapply,untouched}`、`options-apply-rejected`：200 `{"ok":true,…,"restored":true}` | 同名金样：500 `{"ok":false,"error":…,"message":…,"detail":"REJECTED …",…,"restored":true,"runtime":…,"apply":{…}}`（settings 另有 `"changed":""`） | ⑤：撤销的应用按 NetProxy 应用失败回 500（host/config.go:326、httpapi/response.go:44-48）；撤销内容字段不变。单测 `api.rs` `undone_apply_is_an_error_answer` |
| 金样 `tests/api/golden/kitecn-update`：`{"ok":true,"message":…}` | 同名金样加 `"reloaded":true,"pending":false` | ⑨：字段为新增；下载成功而锁忙由 409 改 200 `pending:true`（上节 `?a=kitecn_update` 一行的「留 r13」）。单测 `kitecn_answer_says_reload_and_pending` |
| `tests/panel/e2e.py` N-5 撤销应答替身：200 `ok:true` | 替身改 500 `ok:false`，断言不变并加「红色横幅」一条 | ⑤ |
| store.ts `RUN_LIMIT_MS` 6 min | `RUN_LIMIT_SECS` 620（合入 fix/r13-profile-txn 后 update-all 最坏 560 s：20+300+150+90）、`runLimitFor`；`panel_waits_at_least_the_daemons_worst_case` 加校验 | ② |

## fix/r13-profile-txn（r13 api 审查 #1 #3 #4 #6 #10 #11）：金样重录

决定与 NetProxy 引用见 docs/open-questions.md「r13 接口修复」。没有删除或跳过任何用例。

| 用例 | 原锁定的行为 | 去向 |
|---|---|---|
| `tests/profile.rs` `set P1 interval 12h`（tests/profile/golden.txt） | rc=0，按 digits() 存 interval=12、interval_user=1 | 迁移：rc=1「间隔必须是 0 到 8760 的整数小时」、树不变（#10）；随之后续 update 用订阅头的 interval（6 → 48），golden 对应行重录 |
| `tests/profile.rs` `put-script P1 ftp://x.example/s.js` | err「脚本地址只支持 http 或 https」 | 迁移：「脚本地址要以 http:// 或 https:// 开头」（#11，走 check_url） |
| 无（新增） | — | `tests/api.rs`（daemon）profile-select-rejected、profile-set-mode-rejected、profile-delete-current-rejected（500 + 文件还原，#1）、profile-set-half、profile-set-badurl（400 且不写任何字段，#6/#10）、script-url-and-code、script-url-bad（400，#11）及其 golden |
