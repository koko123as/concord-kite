# settings.ini schema 6

> S0 契约（定稿，2026-12-30）。`files/scripts/settings.def` 从 `@schema 5` 升到 `@schema 6` 的键表与 5→6
> 迁移规则。实现在 B3 分支（`b3-settings`）：键名、类型、默认值以本文为准；两边不一致时先改本文再改实现。
> 新装默认照 NetProxy `src/defaults/inbound/android.json` 与 `src/defaults/netproxy.json`（Q10 已定案，见
> `docs/ebpf-config.md` §13）；投影规则见 `docs/ebpf-config.md` §12。

## 1. 原则

- 5→6 迁移只补键、改名，不动用户值；新装默认只用于补缺失的键，不覆盖迁移来的值。例外两处：brief 指定的
  `HOTSPOT_IFACES` 通配展开（§3）；`WIFI_DIRECT_SSIDS` 改名为 `WIFI_BLACKLIST` 时按原值推出
  `WIFI_POLICY_ENABLED`（§2.2，保持旧行为：有名单即开启）。
  机制沿用 `settings.rs::migrate_text`：新加 `step_6`，之后按 def 顺序补缺失键（带上方注释），最后写
  `SETTINGS_SCHEMA=6`。读取仍是「同名键取第一个」。
- 改名：旧行原地换成新键名，值照搬或按表映射；一个旧键映射到两个新键时，第二个新键插在第一个下面。
  新键已存在（用户手写过）时不覆盖，旧行保留为退役行。
- 退役键：sing-box 没有、按 brief「一、4」删除的功能，其键不再出现在 def 里。迁移**不删用户的行、
  不改值**，def 用 `@retired KEY` 登记，concordd 忽略它们、面板不显示，迁移日志每个写一行
  `INFO: <KEY> 已不再使用（<原因>）`。（推断：沿用 `@virtual DATAPLANE` 的先例；B3 若选择注释掉旧行，
  需回改本条。）
- flags：删掉 `dp`（没有辅助规则了）。凡投影进 `kite-ebpf` listener 或 rule-providers 的键都带
  `regen`：改动后重新生成并让核心重载；listener 规格变化时核心按 `docs/ebpf-config.md` §9 关旧建新。
  不再需要 `restart`（IPv6 不再靠核心 `[::]` 监听）。

## 2. 键表（schema 6）

列：键 | 类型 | flags | 默认 | 投影 / 用途 | 5→6 来源

### 2.1 不变的键

| 键 | 类型 | flags | 默认 | 用途 |
|---|---|---|---|---|
| SUB_URL | str | - | "" | 不变 |
| AUTO_START | bool | edit | 1 | 不变 |
| SUB_DNS | bool | edit,regen | 0 | 不变 |
| APP_MODE | enum:bypass/proxy | edit,regen | "bypass" | bypass = NetProxy blacklist → `local.exclude-uid`；proxy = whitelist → `local.include-uid`，见 §4 |
| BYPASS_PACKAGES | packages | edit,regen | "" | 同上 |
| PROXY_PACKAGES | packages | edit,regen | "" | 同上 |
| DNS_PORT | port | ro | 1153 | concord `dns.listen` |
| CONTROLLER_PORT | port | ro | 9090 | 不变 |
| PROBE_PORT | port | ro | 7894 | 不变 |
| ROUTING_MARK | hex | ro | 0x2000000 | concord `routing-mark`；不投影到 `local.bypass-mark`（fix/cgroup-mark-fallback，同 NetProxy；核心套接字由 self-bypass 放行） |
| CORE_GID | int:1:65535 | ro | 3005 | gidrun 运行核心、profile worker；不再用于 iptables 标记 |
| DNS_UPSTREAMS | ipv4list | edit,regen | "223.5.5.5 119.29.29.29 1.12.12.12" | 内置 DNS 上游；并进 `kite-bypass` 规则集 |
| IPV6_FAKE | bool | edit,regen | 0 | `local.fake6`（开启要求 `EBPF_LOCAL_IPV6=1`，否则 gen 报错并不写） |
| FAKE6_PREFER | enum:ipv4/ipv6 | edit,regen | "ipv4" | fake6 地址选择（ipv4 → `fd00:c0c0::1`，ipv6 → `2001:db8:c0c0::1`） |
| FAKE6 | fake6 | - | "" | 自定 fake6 地址 |
| SUB_UA、WEB_PORT、WEB_AUTO_START、SUB_TLS_VERIFY、SUB_AUTO_UPDATE、SUB_CHECK_MINUTES、HEALTH_TUNE、HEALTH_MIN_INTERVAL、KEEPALIVE_TUNE、SKIP_BAD_NODES、GEO_AUTO_UPDATE、GEO_UPDATE_HOURS、UPDATE_VIA_CORE、REV_KEEP | 同 schema 5 | 同 schema 5 | 同 schema 5 | 不变（GEO 更新后另刷新 `kite-cn`） |

### 2.2 改名 / 映射的键

| 新键 | 类型 | flags | 新装默认 | 投影 | 5→6 来源与映射 |
|---|---|---|---|---|---|
| EBPF_LOCAL_DATA_PLANE | enum:socket_assign/cgroup | edit,regen | "socket_assign" | `local.data-plane` | `EBPF_LOCAL_PLANE`：`tc` → `socket_assign`，`cgroup` → `cgroup` |
| EBPF_LOCAL_DNS_MODE | enum:hijack/respect_policy/off | edit,regen | "respect_policy" | `local.dns-mode`（实际模式 direct 时运行时投影 off） | `DNS_HIJACK`：`1` → `hijack`，`0` → `off` |
| EBPF_SHARED_DNS_MODE | enum:hijack/respect_policy/off | edit,regen | "hijack" | `shared.dns-mode`（同上） | `DNS_HIJACK`：同上 |
| EBPF_LOCAL_IPV6 | bool | edit,regen | 1 | `local.ipv6` | `IPV6_TPROXY` 原值 |
| EBPF_SHARED_IPV6 | bool | edit,regen | 1 | `shared.ipv6` | `IPV6_TPROXY` 原值 |
| EBPF_SHARED_ENABLED | bool | edit,regen | 0 | `shared.enabled` | `PROXY_HOTSPOT` 原值 |
| EBPF_SHARED_INTERFACE | ifnames | edit,regen | "wlan2" | `shared.interface` | `HOTSPOT_IFACES`，通配展开见 §3 |
| EBPF_LOCAL_BYPASS_CN | bool | edit,regen | 1 | local `bypass-rule-set` 加 `kite-cn` | `EBPF_DIRECT_CN`：`1` / `2` → `1`，`0` → `0` |
| EBPF_SHARED_BYPASS_CN | bool | edit,regen | 1 | shared `bypass-rule-set` 加 `kite-cn` | `EBPF_DIRECT_CN`：同上（第二个新键插在第一个下面） |
| EBPF_TC_PRIORITY | int:1:65535 | ro | 1 | `tc-priority` | `EBPF_TC_PRIO` 原值 |
| WIFI_BLACKLIST | ssids | edit | "" | Wi-Fi 策略黑名单（`docs/ebpf-config.md` §12.4） | `WIFI_DIRECT_SSIDS` 原值 |
| WIFI_POLICY_ENABLED | bool | edit | 0 | Wi-Fi 策略开关 | 由 `WIFI_DIRECT_SSIDS` 推出：非空 → `1`，空 → `0`（插在 WIFI_BLACKLIST 上面；旧行为是「有名单即生效、黑名单语义」） |

新装默认的依据：`EBPF_*` 照 android.json 的 `ebpf` 段（local 开、shared 关；两路 socket_assign；local
`respect_policy`、shared `hijack`；两路 IPv6 与私有地址绕过；两路 `bypass_rule_set: ["geoip/cn"]` = `kite-cn`；
shared 接口 `wlan2`）。`WIFI_*` 照 `src/defaults/netproxy.json` 的 `wifi` 段（`enabled: false`、`mode: blacklist`、
两个空名单、`proxy_on_non_wifi: true`）。

`DNS_UPSTREAMS` 与 `@list RESERVED4` / `RESERVED6` 不改名，改为生成 `kite-bypass` 规则集
（`run/providers/kite-bypass.txt`），两路 `bypass-rule-set` 总是以它开头。`ROUTING_MARK` 不作 bypass_mark（fix/cgroup-mark-fallback）。

### 2.3 新增的键（sing-box 各字段对应）

新装默认照 android.json（未写的字段取 sing-box 默认）。

| 新键 | 类型 | flags | 默认 | 投影 |
|---|---|---|---|---|
| EBPF_NETWORK | networks（`tcp` / `udp`，空格分隔；空 = 两者） | - | "tcp udp" | `network`（android.json 显式 `["tcp","udp"]`；空时不写） |
| EBPF_UDP_TIMEOUT | int:5:4294967295:秒:0 | - | 300 | `udp-timeout` |
| EBPF_UDP_FRAGMENT | bool | edit,regen | 0 | `udp-fragment`（1 时写 true） |
| EBPF_FAKEIP_ICMP | enum:off/reply | edit,regen | "off" | `fakeip-icmp` |
| EBPF_LOCAL_ENABLED | bool | edit,regen | 1 | `local.enabled`（0 时 local 只写 `enabled: false`） |
| EBPF_LOCAL_CGROUP_PATH | str（绝对路径，空 = 自动） | - | "" | `local.cgroup-path`（仅 data plane = cgroup） |
| EBPF_LOCAL_NETNS_FILTER | bool | - | 0 | `local.netns-filter` |
| EBPF_LOCAL_BYPASS_MARK | marks（`mark/mask`，空格分隔，十六进制） | - | "" | `local.bypass-mark` 的全部内容（为空不写该键） |
| EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS | bool | edit,regen | 1 | `local.bypass-private-address` |
| EBPF_LOCAL_BYPASS_EXCLUDE | cidrs | edit,regen | "" | `local.bypass-exclude` |
| EBPF_LOCAL_BYPASS_PORT | ports（1–65535，空格分隔） | edit,regen | "" | `local.bypass-port` |
| EBPF_LOCAL_BYPASS_PORT_RANGE | portranges（`START:END`，空格分隔） | edit,regen | "" | `local.bypass-port-range` |
| EBPF_LOCAL_BYPASS_RULE_SET | str（rule-provider 名，空格分隔） | edit,regen | "" | 追加在 `kite-bypass`（和 `kite-cn`）之后 |
| EBPF_LOCAL_INCLUDE_ANDROID_USER | ints | - | "" | `local.include-android-user`（b3 草稿暂无此键，见 §6） |
| EBPF_SHARED_DATA_PLANE | enum:socket_assign/packet_rewrite | edit,regen | "socket_assign" | `shared.data-plane`（brief：两路显式投影 socket_assign） |
| EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE | bool | edit,regen | 0 | `shared.allow-default-upstream-interface` |
| EBPF_SHARED_BYPASS_PRIVATE_ADDRESS | bool | edit,regen | 1 | `shared.bypass-private-address` |
| EBPF_SHARED_BYPASS_EXCLUDE | cidrs | edit,regen | "" | `shared.bypass-exclude` |
| EBPF_SHARED_BYPASS_PORT | ports | edit,regen | "" | `shared.bypass-port` |
| EBPF_SHARED_BYPASS_PORT_RANGE | portranges | edit,regen | "" | `shared.bypass-port-range` |
| EBPF_SHARED_BYPASS_RULE_SET | str | edit,regen | "" | 同 local |
| EBPF_SHARED_INCLUDE_SOURCE_CIDR | cidrs | edit,regen | "" | `shared.include-source-cidr` |
| EBPF_SHARED_EXCLUDE_SOURCE_CIDR | cidrs | edit,regen | "" | `shared.exclude-source-cidr` |
| EBPF_SHARED_INCLUDE_MAC_ADDRESS | macs | edit,regen | "" | `shared.include-mac-address` |
| EBPF_SHARED_EXCLUDE_MAC_ADDRESS | macs | edit,regen | "" | `shared.exclude-mac-address` |
| ROOT_POLICY | enum:default/include/exclude | edit,regen | "include" | 只投影本机 UID 0（`docs/ebpf-config.md` §12.2）；仅 shared 时不应用、改动不重载 |
| WIFI_POLICY_MODE | enum:blacklist/whitelist | edit | "blacklist" | Wi-Fi 策略名单模式；与开关独立，关闭不改它 |
| WIFI_WHITELIST | ssids | edit | "" | Wi-Fi 策略白名单 |
| WIFI_PROXY_ON_NON_WIFI | bool | edit | 1 | 策略开启时非 Wi-Fi 出口：1 = 默认模式，0 = direct |

`WIFI_*` 不带 `regen`：改动后 concordd 立即按 `docs/ebpf-config.md` §12.3 / §12.4 重新判定实际模式（DNS 参数
变化才重新生成并重载，否则只经 API 切模式）。`ssids` 类型沿用 schema 5（含单引号写法），SSID 完整保留空格与大小写。

新类型（settings.def 的 types 行要补）：`networks`、`ifnames`（精确网卡名，拒绝 `+` 与 `lo`）、`marks`（`MARK/MASK`）、
`cidrs`、`ports`、`portranges`、`macs`、`ints`；键名是 sing-box 字段名的全称大写（与 b3 一致）。concordd 的面板校验只做语法；语义校验（容量、
重叠、mask 等）以核心的 listener 工厂为准，gen 不复制一份（核心报错原样经 `concordd service` 展示）。

### 2.4 退役的键（`@retired`，行保留、值不动、被忽略）

| 键 | 原因 |
|---|---|
| BLOCK_IPV6 | 已删除（IPv6 fail-fast 属 iptables 兜底） |
| FAIL_MODE | 已删除（sing-box 没有；FAIL_MODE=closed 的 iptables 拦截例外作废） |
| WATCHDOG、WATCHDOG_MAX | 已删除（崩溃后 concordd 清理与退避重启） |
| TPROXY_MARK、ROUTE_TABLE、RULE_PREF | 已删除（热点 TPROXY 兜底、旧 iptables 数据面遗留查找） |
| EBPF_STEER_MARK、EBPF_ROUTE_TABLE、EBPF_RULE_PREF | 旧 kited lo 重定向架构；只剩 core-ebpf 的一次性清理（Q9 已定案：用旧默认值 0x10000000 / 2026 / 7990，不读这些行） |
| TPROXY_PORT | eBPF 入站自建内部监听，不再用核心的 `tproxy-port`；gen 不再写 `tproxy-port`（建议，B3 确认无其他使用者后生效） |
| PROXY_HOTSPOT、HOTSPOT_IFACES、DNS_HIJACK、IPV6_TPROXY、EBPF_TC_PRIO、EBPF_LOCAL_PLANE、EBPF_DIRECT_CN、WIFI_DIRECT_SSIDS | 被改名（§2.2）；只有新键已存在、旧行未被改写时才作为退役行留下 |

## 3. `HOTSPOT_IFACES` → `EBPF_SHARED_INTERFACE`

- 核心只认精确名（sing-box `shared.interface`）。迁移时：值里不含 `+` 的词原样保留；只要有一个带 `+`
  的通配词，就把所有通配词替换为固定列表 `wlan1 wlan2 swlan0 ap0 rndis0 ncm0 bt-pan`（去重，保留用户
  精确名在前），并写一行 `INFO: HOTSPOT_IFACES 的通配（<原值>）已展开为 <结果>`。
- 面板与 `concordd settings` 写入 `EBPF_SHARED_INTERFACE` 时拒绝 `+`（类型 `ifnames`）；`lo` 拒绝。

## 4. uid、包与 Root（APP_MODE、ROOT_POLICY）

照 NetProxy `ARCHITECTURE.md`「分应用」与 `internal/inbound/runtime.go::BuildWithResolver`，细节见
`docs/ebpf-config.md` §12.2：

- `concordd gen` 在启动 / reload 时解析（不热刷新、不写回、不缓存）：`用户ID:包名` → 该用户下的 uid；
  不带用户 ID 的 `包名` → 每个 Android 用户下的 uid（`apps.rs::pkg_uids` 的解析保留，iptables 部分删除）。
  全部由 concordd 解析，不写 `include-package` / `exclude-package`。
- APP_MODE=bypass：`exclude-uid`。APP_MODE=proxy：`include-uid`；解析后 include uid / range 都为空时写
  `exclude-uid-range: ["0:4294967294"]`（什么都不接管）。不自动加 UID 0。仅 shared 启用时不解析。
- 然后应用 `ROOT_POLICY`（default 不干预；exclude 排除 0；include 去掉对 0 的排除，并在已有 include 或
  APP_MODE=proxy 时把 0 加进 include）。`ROOT_POLICY=include` 且 `EBPF_LOCAL_INCLUDE_ANDROID_USER` 非空但
  不含 0 → gen 报错；分应用开启时 `EBPF_LOCAL_INCLUDE_ANDROID_USER` 非空 → gen 报错（NetProxy 拒绝混用）。

## 5. 迁移样例（应进 `tests/settings/`）

| 用例 | 输入要点 | 期望 |
|---|---|---|
| v5-defaults | schema 5 全默认 | DNS_HIJACK=0 → 两个 DNS_MODE=off；IPV6_TPROXY=0 → 两个 IPV6=0；HOTSPOT_IFACES 默认通配 → 固定列表 + INFO；EBPF_LOCAL_PLANE=tc → socket_assign；EBPF_DIRECT_CN=0 → 两个 *_BYPASS_CN=0；WIFI_DIRECT_SSIDS="" → WIFI_BLACKLIST="" + WIFI_POLICY_ENABLED=0；退役键各一行 INFO；新增键按新装默认补齐（ROOT_POLICY=include、WIFI_POLICY_MODE=blacklist、WIFI_PROXY_ON_NON_WIFI=1 等） |
| fresh-install | `concordd settings ini` | 照 android.json：EBPF_SHARED_DNS_MODE=hijack、EBPF_SHARED_INTERFACE=wlan2、两个 *_BYPASS_CN=1、两路 socket_assign、EBPF_NETWORK="tcp udp" |
| v5-wifi-direct | WIFI_DIRECT_SSIDS='Home Net' | WIFI_POLICY_ENABLED=1、WIFI_BLACKLIST='Home Net'（原样）、WIFI_POLICY_MODE=blacklist |
| v5-hotspot-exact | HOTSPOT_IFACES="wlan1 ap0" | 原样，无 INFO |
| v5-hotspot-mixed | "rndis0 ap+" | "rndis0 wlan1 wlan2 swlan0 ap0 ncm0 bt-pan" + INFO |
| v5-direct-cn-loose / strict | EBPF_DIRECT_CN=2 / 1 | EBPF_LOCAL_BYPASS_CN=1、EBPF_SHARED_BYPASS_CN=1 |
| v5-dns-ipv6-on | DNS_HIJACK=1、IPV6_TPROXY=1 | DNS_MODE=hijack ×2、IPV6=1 ×2 |
| v5-new-key-present | 用户已手写 EBPF_LOCAL_DNS_MODE | 不覆盖，DNS_HIJACK 留作退役行 |
| gen-root-policy（gen 测试） | ROOT_POLICY 三值 × APP_MODE 两值 × 空 / 非空名单；include + include-android-user 不含 0 | 照 NetProxy `filters_test.go` / `config_test.go` 的意图：空白名单 + include 只接管 Root；冲突报错 |
| v4-direct-cn-*（已有） | 4→5→6 连跑 | 同上 |

现有 12 组 `tests/settings/*` 的 `.out` 会因 schema 6 改变，按「只迁移或增加不删减」重录并在
`native/concordd/tests/MIGRATION.md` 写明。

## 6. 与 b3-settings 当前草稿的差异（截至本提交）

键名、类型、范围已按 b3 草稿对齐（全称大写、端口与区间分两个键、规则集为 `str`）。按定案仍需 B3 对齐的：

| 项 | 本文（定稿） | b3 草稿 | 依据 |
|---|---|---|---|
| `EBPF_LOCAL_DATA_PLANE` / `EBPF_SHARED_DATA_PLANE` 新装默认 | 都是 `socket_assign` | `cgroup` / `packet_rewrite`（sing-box 默认） | NetProxy android.json 与「模块两路径缺省均显式投影为 socket_assign」 |
| `EBPF_LOCAL_DNS_MODE` / `EBPF_SHARED_DNS_MODE` | 新增（`DNS_HIJACK` 改名），新装 `respect_policy` / `hijack` | 尚未出现（`DNS_HIJACK` 仍在） | brief「四」；android.json |
| `EBPF_BYPASS_CN` | 拆为 `EBPF_LOCAL_BYPASS_CN` / `EBPF_SHARED_BYPASS_CN`，新装都为 1 | 单键 `EBPF_BYPASS_CN`，默认 0 | android.json 两路 `bypass_rule_set` 各自配置 |
| `EBPF_SHARED_INTERFACE` 新装默认 | `wlan2` | 旧通配展开列表 | android.json；迁移仍展开 `HOTSPOT_IFACES` |
| `EBPF_LOCAL_INCLUDE_ANDROID_USER` | 有 | 无 | brief「四」；NetProxy 保留原生 `include_android_user` 并校验与 Root 策略的冲突 |
| 不带用户 ID 的包名 | concordd 解析为各用户 uid（与 b3 一致） | 同 | 已一致（本文此前写的「交给核心 include-package」作废） |
| `ROOT_POLICY` | 新增，新装 `include` | 无 | NetProxy `root_policy` |
| `WIFI_*` 五键、`WIFI_DIRECT_SSIDS` 改名 | 新增 / 改名 | `WIFI_DIRECT_SSIDS` 仍在 | NetProxy `wifi` 段与 `docs/guide/wifi-policy.md` |
| 退役键（BLOCK_IPV6、FAIL_MODE、WATCHDOG*、TPROXY_MARK、ROUTE_TABLE、RULE_PREF、EBPF_STEER_MARK、EBPF_ROUTE_TABLE、EBPF_RULE_PREF、TPROXY_PORT） | `@retired` | 仍在 def 中 | brief「一、4」 |
| flags | 去掉 `dp`、不用 `restart` | 部分键仍有 `dp` / `restart` | 没有辅助规则；listener 规格变化由核心关旧建新 |
