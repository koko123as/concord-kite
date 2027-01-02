# eBPF 入站：`type: ebpf` listener 契约

> S0 契约（定稿，2026-12-30）。本文是 B1a–B4 的共同依据：配置字段、默认值、校验与报错、concordd
> 怎样投影、核心对象与清理、诊断与预检。G0 提出的 Q1–Q12 已由用户定案：「完全按照 NetProxy 的逻辑」
> （NetProxy-Project/NetProxy main，2026-12-29 推送），NetProxy 直接用上游 Go / C 核心而无对照的几项按
> 原建议；定案表与依据见文末 §13。Q9 的 r9 iptables 链清理方式已由用户确认（§10）。
>
> 上游基准（「照搬」都以这两处源码为准，提交说明写对应的上游文件与函数）：
>
> - reF1nd/sing-box @ `e04d310`（v1.15.0-beta.6-reF1nd.1，NetProxy-Project/NetProxy `dfa0788` 出货的核心）：
>   `option/ebpf.go`、`protocol/ebpf/*`、`route/network_ebpf.go`、`common/dialer/ebpf_self_bypass_linux.go`、
>   `internal/ebpfcleanup`、`box_ebpf_cleanup.go`、`cmd/sing-box/cmd_tools_ebpf.go`
> - reF1nd/sing-ebpf @ `57b271b`：全部 Go 与 `native/*.c` / `*.h`
> - 早期按 `8fcc403` / `c897f17c110c` 移植、钉住版没有的部分按 docs/port-baseline-diff.md 逐项改回或退役
>
> concord 上游提交见 `tools/core.lock`。

## 1. 总则

- eBPF 是核心的一种入站，与 sing-box 的耦合方式相同：concord 配置 `listeners:` 里的一项
  `type: ebpf`，生命周期随入站（sing-box 的 `Initialize` / `Start` / `Close`，见 §9）。
- 行为与实现逻辑和上游完全一致：字段、默认值、校验与报错条件、判决顺序、数据面、自身防回环、
  进程跟踪、预匹配、fakeip_icmp、udp_fragment、UDP NAT 与字节限额、generation 与切网、启动 / 关闭
  顺序与失败回滚、关闭失败登记重试、启动回收遗留与 instance slot 归属证明、内核能力检查与拒绝策略
  （含 6.6.0–6.6.46 LPM 拒绝）、可选能力回退、诊断内容与预检。没有「首期不做」。
- 唯一有意保留的扩展：假 IPv6，字段 `local.fake6`（§5）。
- 两个原版核心本身就不同的地方保持 concord 原样（规则语言、出站模式、YAML 配置格式、重载模型、
  API 传输）。eBPF 入站自己需要、concord 没有的接口，以 `native/core-patches` 补丁加通用扩展点
  （`docs/engine-hooks.rs`），eBPF 逻辑全部在 `native/core-ebpf`。
- 已删除（sing-box 没有）：顶层 `ebpf:` 段、`direct-cn*` / 严格档国内直连 / cngate、FAIL_MODE、
  全部 iptables 兜底、kited 的 lo 重定向架构（`steer-mark` / `table` / `rule-pref` / `proxy-ip` /
  `ifaces` / `exclude-ifaces` / `stale-exit` / `allow-no-listener` / `pin-dir` / `run-dir` /
  `log-file` / `events-file` / `uid-file` 热重读）、旧的 Wi-Fi 自动直连实现（`WIFI_DIRECT_SSIDS` /
  `wifidirect.rs`）、BLOCK_IPV6。
- Wi-Fi 自动切换不在删除之列：按 NetProxy `docs/guide/wifi-policy.md` 的语义由 concordd 恢复（§12.4），
  它只切核心的出站模式，不碰 eBPF 入站本身。

## 2. 位置与唯一性

```yaml
listeners:
  - name: kite-ebpf        # 固定
    type: ebpf
    # 字段见 §3；没有 listen / port
```

- 只认 `listeners:` 里的 `type: ebpf`。顶层 `ebpf:` 不再读取（concord 对未知顶层键只记
  `info unknown_key`，`crates/config/src/raw.rs`）；concordd 的生成器也不再写它。
- name 固定为 `kite-ebpf`。核心侧（core-ebpf 的工厂校验）：一份配置至多一个 `type: ebpf`，name
  不是 `kite-ebpf` 时报 `ebpf listener must be named kite-ebpf`，多于一个时报
  `only one ebpf listener is allowed`（kite 契约，不是 sing-box 语义：sing-box 的 tag 由用户定；
  固定名让面板、诊断与 `IN-NAME` 映射稳定）。
- `listen` / `port` / `ports` 出现即报错 `ebpf listener does not take listen/port`：内部监听像
  sing-box 一样由内核挑端口（`internalListenerSet.start`：第一个监听挑端口，其余复用）。concord
  listener 的通用键 `rule` / `proxy` 按 NetProxy 不带（定案，2026-12-30）：ebpf 监听器的入站连接
  只走全局规则，补丁传给工厂的这两项恒为 `None`；concordd 不写，配置里出现时按未知字段拒绝
  （`unknown field rule in ebpf listener` / `unknown field proxy in ebpf listener`）。
- 订阅自带的 `listeners:` 整段丢弃（gen 现有 `DROP` 行为不变），其中自然包括订阅里的
  `type: ebpf`；订阅里的顶层 `ebpf:` 也丢弃。生成配置只有 concordd 写的两项 listener：
  `concord-probe`（http，面板出口地址）与 `kite-ebpf`。
- 未知字段拒绝（与 sing-box 严格解码一致）：报 `unknown field <名字> in ebpf listener`。

## 3. 字段（照 `option/ebpf.go` + `protocol/ebpf/config.go`）

写法约定：

- 字段名 kebab-case（sing-box `data_plane` → `data-plane`），语义同构。**枚举值保持 sing-box 拼法**
  （`socket_assign`、`packet_rewrite`、`respect_policy`），它们是值不是字段名。
- 列表字段同 sing-box `badoption.Listable`：接受 YAML 列表或单个标量。
- mark：YAML 整数或字符串 `"0x…"`（sing-box `FwMark`）。
- `udp-timeout`：整数按秒（concord `tun.udp-timeout` 的习惯），也接受时长字符串 `"5m"`
  （sing-box `UDPTimeoutCompat`）。
- 报错文本：与上游逐字相同，只做两种替换：字段名写成 kebab-case；只在 sing-box 存在的配置名换成
  concord 对应物（`dns fakeip transport` → `dns.fake-ip-range`，`rule-set` → `rule-provider`）。
  第一条报错必须与 sing-box 同一条件触发（顺序见 §4）。
- 运行期告警与错误同此约定（N4，按 NetProxy：其文案里的字段名与用户 JSON 配置同写 `bypass_rule_set`，即文案跟随用户配置的写法）：
  规则集的 scope 名写 `local.bypass-rule-set` / `shared.bypass-rule-set`（上游 inbound_policy.go:73、:75 为 snake_case），
  如 `refresh local.bypass-rule-set: …`、`retry …`、`… left inconsistent on: …`、启动告警
  `local.bypass-rule-set: no destination IP CIDR rules found in rule-provider: <名>`，以及启动失败
  `initialize TC eBPF bypass-rule-set: …`（lifecycle_start.go:123）。诊断（§11）与内部组件名不转换。

### 3.1 顶层

| 字段 | sing-box | 类型 | 默认 | 校验 / 报错 |
|---|---|---|---|---|
| `network` | `network` | 列表：`tcp` / `udp` | 空 = tcp + udp | 只能是 tcp / udp |
| `udp-timeout` | `udp_timeout` | 秒或时长 | 0 → 5m（`constant/timeout.go` `UDPTimeout`） | `< 5s` → `eBPF UDP timeout must be at least 5s: <值>` |
| `udp-fragment` | `udp_fragment` | bool | 省略 / false = 禁止分片 | — |
| `tc-priority` | `tc_priority` | 1..65535 | 0 / 省略 → 1（`defaultTCPriority`） | 超范围为配置错误；与已有 filter 的冲突按 sing-ebpf 语义处理 |
| `fakeip-icmp` | `fakeip_icmp` | `off` / `reply` | `off` | 其他值 → `parse fakeip-icmp: unknown fakeip-icmp: <值>`；二段校验见 §4 第 13 步 |
| `local` | `local` | 映射 | §3.2 | |
| `shared` | `shared` | 映射 | §3.3 | |
| `dns-hijack` | （kite，§6） | 列表，同 concord `tun.dns-hijack` | 空 | 同 concord `DnsMatcher::parse` |

启用规则（`EffectiveEnablement` / `normalizeEnablement`）：`local.enabled` 与 `shared.enabled` 都没写
时 local = 开、shared = 关；只要写了一个，没写的那个当 false；写了且两个都为 false →
`local.enabled or shared.enabled must be enabled`。

### 3.2 `local`

| 字段 | sing-box | 默认 | 校验 / 报错 |
|---|---|---|---|
| `enabled` | `enabled` | 见启用规则 | 见上 |
| `dns-mode` | `dns_mode` | `respect_policy` | 只能 `hijack` / `respect_policy` / `off`，否则 `parse local.dns-mode: unknown eBPF dns_mode: <值>` |
| `data-plane` | `data_plane` | **`cgroup`** | 只能 `cgroup` / `socket_assign`，否则 `unknown local.data-plane: <值>`；旧名 `tc` 同样报此错（不做别名，上游 `TestLegacyTCNameRequiresMigration`） |
| `cgroup-path` | `cgroup_path` | 空 = sing-ebpf 选 cgroup2 根 | 非 cgroup 数据面写了 → `local.cgroup-path requires local.data-plane=cgroup`；相对路径 → `local.cgroup-path must be absolute`；做 Clean |
| `netns-filter` | `netns_filter` | false | — |
| `bypass-mark` | `bypass_mark` | 空；元素 `{mark, mask}` | mask=0 → `invalid local.bypass-mark: mask must be non-zero`；mark 有 mask 外的位 → `invalid local.bypass-mark: mark has bits outside mask`；去重后 > 16（`MaxBypassMarks`）→ `local.bypass-mark exceeds maximum entries: N > 16` |
| `ipv6` | `ipv6` | true（只在 local 启用时生效） | — |
| `bypass-private-address` | `bypass_private_address` | true | — |
| `bypass-rule-set` | `bypass_rule_set` | 空；引用 concord `rule-providers` 名 | 不存在 → `parse local.bypass-rule-set: rule-provider not found: <名>`；语义见 §7 |
| `bypass-exclude` | `bypass_exclude` | 空；CIDR | 无效 → `invalid local.bypass-exclude prefix`；Masked、去重保序、4in6 且 /≥96 展开为 v4 |
| `include-uid` / `exclude-uid` | `include_uid` / `exclude_uid` | 空 | — |
| `include-uid-range` / `exclude-uid-range` | 同名 | 空；`a:b`（base 0，允许 0x） | `missing ':' in range` / `missing range start` / `missing range end` / `parse range start|end` / `range start is greater than range end`，外层 `parse include-uid-range:` 或 `parse exclude-uid-range:` |
| `include-android-user` | `include_android_user` | 空 | 非 Android → `include-android-user, include-package, and exclude-package are only supported on Android`；<0 或 > (2³²−2−99999)/100000 → `invalid include-android-user: <值>` |
| `include-package` / `exclude-package` | 同名 | 空 | 非 Android 同上；运行期没有包管理信息 → `Android package manager is unavailable`（核心读 `/data/system/packages.list`，语义同 sing-tun，推断）；只在 Start 解析一次，不热刷新 |
| `bypass-port` / `bypass-port-range` | 同名 | 空；`bypass-port-range` 只收十进制 `a:b` | 端口 0 → `local.bypass-port contains port 0`；`local.bypass-port invalid range|invalid range start|invalid range end: <值>`；排序合并（相邻 End+1 也合并）；容量：展开为 `proto<<16|port`，dns-mode≠off 时跳过 53，三种 dns-mode 都另占 53/tcp、53/udp，超过 4096（`TCPolicyPortCapacity`）→ `local bypass-port expands to N port policy entries, exceeding eBPF TC port policy capacity 4096` |
| `fake6` | （kite，§5） | 省略 = 关 | §5 |
| `fake6-core-mark` | （kite，§5） | 省略 = 规则不带 fwmark 条件；concordd 写核心的 routing-mark | 没有 `fake6` → `local.fake6-core-mark requires local.fake6`；0 → `local.fake6-core-mark must not be 0` |

local 未启用却写了 local 字段（`validateLocalOptions`，逐字段顺序照搬）：`local.data-plane requires local
interception`、`local.cgroup-path …`、`local.netns-filter …`（仅 true 时）、`local.bypass-mark …`、
`local.dns-mode …`、`local.ipv6 …`、`local.bypass-private-address …`、`local.bypass-exclude …`，其余
（uid / android / package / port / rule-set）统一 `local options require local interception`。
`local.fake6` 在 local 未启用时报 `local.fake6 requires local interception`（kite，排在 sing-box 各条之后）。

### 3.3 `shared`

| 字段 | sing-box | 默认 | 校验 / 报错 |
|---|---|---|---|
| `enabled` | `enabled` | 见启用规则 | |
| `allow-default-upstream-interface` | `allow_default_upstream_interface` | false：从共享接口里剔除当前默认上游 | — |
| `data-plane` | `data_plane` | **`packet_rewrite`** | 只能 `socket_assign` / `packet_rewrite`，否则 `unknown shared.data-plane: <值>` |
| `dns-mode` | `dns_mode` | `respect_policy` | 同 local（外层 `parse shared.dns-mode:`） |
| `interface` | `interface` | 必填（启用时） | 空 → `shared.interface must not be empty`；trim 后空 → `shared.interface contains an empty interface name`；含 `lo` → `shared.interface must not contain lo`；去重；**只认精确名**（不支持 `+` 通配） |
| `ipv6` | `ipv6` | true | — |
| `bypass-private-address` | 同名 | true | — |
| `bypass-rule-set` | 同名 | 空 | 同 local（`parse shared.bypass-rule-set: …`） |
| `bypass-exclude` | 同名 | 空 | 同 local |
| `include-source-cidr` / `exclude-source-cidr` | 同名 | 空 | `invalid shared.include-source-cidr prefix` 等；只在 shared 启用时规范化 |
| `include-mac-address` / `exclude-mac-address` | 同名 | 空 | 解析失败 → `parse shared.include-mac-address[i]: …`；不是 48 位 → `shared.include-mac-address[i] must be a 48-bit MAC address`；去重 |
| `bypass-port` / `bypass-port-range` | 同名 | 空 | 同 local（`shared.bypass-port …`、`shared bypass-port expands to …`） |

shared 未启用却写了任一 shared 字段 → `shared options require shared interception`。

### 3.4 常量（照搬）

- `defaultTCPriority = 1`；`MaxBypassMarks = 16`；`TCPolicyPortCapacity = 4096`；UDP 超时下限 5s，默认 5m。
- 重定向前缀候选：v4 `127.128.0.0/9`、`127.64.0.0/10`；v6 `fd53:696e:672d:626f::/64`、`fd53:696e:672d:6270::/64`
  （`selectRedirectPrefixes` 避开 FakeIP 段与 `local.fake6` 地址）。
- 私有前缀（`bypass-private-address`，13 个）：v4 `0.0.0.0/8 10/8 100.64/10 127/8 169.254/16 172.16/12 192.168/16 224/4`；
  v6 `::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8`。
- FakeIP 安全前缀（与之重叠即 `overlaps mandatory eBPF safety bypass`）：v4 `0/8 127/8 224/4`；
  v6 `::/128 ::1/128 ::ff00:0:0/104 ff00::/8`。

## 4. 归一化与校验顺序（照 `NewInbound`）

listener 工厂构造 `type: ebpf` 时按此顺序执行，第一条错误即整份配置失败（concord 对 listener 解析
错误本就是硬错误，`parse_listener`）：

1. `normalizeDataPlanes`：启用规则 → local 数据面（含 cgroup-path）→ shared 数据面
2. `validateLocalOptions` → `validateSharedOptions` → `validateAndroidUIDOptions` →（kite）`local.fake6` 的「requires local interception」
3. `normalizeBypassMarks`
4. `normalizeFakeIPICMP`
5. local.dns-mode → shared.dns-mode
6. include uid 区间 → exclude uid 区间
7. shared 启用时 `normalizeSharedOptions`
8. local bypass-port → shared bypass-port → local bypass-exclude → shared bypass-exclude → include MAC → exclude MAC
9. network；端口容量先 local 后 shared
10. 没有网络管理扩展点 → `missing network manager`（concord 里 = engine hooks 未安装，§9）
11. local 启用但自身防回环注册表未准备 → `eBPF self-bypass sockets were not prepared`（socket 注册钩子，§9）
12. tc-priority 0 → 1；从 concord `dns.fake-ip-range` / `dns.fake-ip-range6` 读 FakeIP v4 / v6 段（核心差异：来源字段名）。只传 DNS 真正在用的假 IP 池：`dns.enable` 且 `enhanced-mode: fake-ip` 时才有；v6 段另需顶层 `ipv6` 与 `dns.ipv6`
    （concord `crates/dns/src/build.rs` 建池条件、`DnsConfig::fake_ip_ranges`）；redir-host / normal / DNS 关闭时两段都为空。
    **决定**（fix/audit-config-fakeip，补丁 0002 `listener_fake_ip_ranges`）。**参考**：sing-box e04d310 `protocol/ebpf/inbound.go:369-375`
    （FakeIP 段只来自 DNS 实际运行的 fakeip transport，没有就为空）。**理由**：`fake-ip-range` 有默认值 198.18.0.1/16，以前 redir-host 下也
    被当成 FakeIP 段：`fakeip-icmp=reply` 不报 sing-box 的「requires a FakeIP range」而是替不存在的假 IP 回 ping，并把它当强制接管前缀
13. `normalizeFakeIPPrefixes` → `validateFakeIPICMP`（无 FakeIP 段 → `fakeip-icmp=reply requires a FakeIP range to be configured (dns.fake-ip-range)`；local socket_assign 或任一 shared → 通过；local=cgroup 且 shared 未启用 → cgroup 专门报错；其余 → 通用报错）
14. （kite）`local.fake6` 校验（§5）
15. `warnBypassPortConflicts`：bypass-port 含 53 时按三种 dns-mode 各一条 WARN，不报错
16. 加载 bypass-rule-set：先 local 后 shared，按名去重
17. udp-timeout 校验；udp-fragment
18. 启用 UDP 且（local 启用或 shared=socket_assign）时建空闲 UDP NAT 服务，不起后台任务（只做配置检查时不留任务，`concord -t` 也走到这里）

## 5. `local.fake6`（kite 唯一保留的扩展）

```yaml
local:
  ipv6: true
  fake6: fd00:c0c0::1      # 省略 = 关
  fake6-core-mark: 33685504 # 核心套接字的 routing-mark（ROUTING_MARK|0x20000），concordd 写
```

- 语义：在没有真实全局 IPv6 的网络上，核心建 dummy 链路 `concord6`，地址 `<fake6>/128`（nodad），
  在专用表 `FAKE6_TABLE`（0xc0c6 = 49350）里放 `default dev concord6 src <fake6> metric 4096`，再加一条 IPv6 规则
  `not fwmark <fake6-core-mark>/<fake6-core-mark> lookup 49350`，优先级排在 netd 所有规则之后、兜底 `unreachable` 之前
  （Android 13 netd：默认网络 31000、兜底 32000 → 规则 31999；没有兜底 unreachable 规则时 32768，在 main/default 之后）。
  查路由时只有各网络表都没有 IPv6 路由才会走到这条规则，所以应用在没有真实 IPv6 的网络上看到 IPv6 可用、有真实 IPv6 时
  照走真实路由；核心自己的套接字带 routing-mark，跳过这条规则落到 unreachable，得到内核的 ENETUNREACH（与不开 fake6、
  与 NetProxy 一致）。netd 的各网络表与真实网卡都不动（fix/fake6-core-route；此前假路由加在每个无 IPv6 网络的表里，
  核心只打 routing-mark、netId 为 0，走 netd 默认网络规则进了 concord6，IPv6 节点被当成可达却进 dummy 丢掉）。
  不写 `fake6-core-mark` 时规则不带 fwmark 条件（核心的 IPv6 也进 concord6）。
- 重算时机（ck33 DP-2/4/5）：除协调的切网回调外，fake6 资源自带一个 rtnl 监视器（`NetworkUpdateMonitor`，link/addr/route，
  Android 另加 rule，1 秒去抖），每次更新都重算；重算先查 concord6 是否还在、ifindex 是否一致、是否 up、假地址是否还在，
  不对就重新 ensure（认领/新建、up、加地址）再补路由与规则；关闭后到达的回调（总线与监视器都不等正在执行的回调）直接返回，
  不会把旧后端的程序挂到新 listener 建的 concord6 上。由核心（core-ebpf，Rust netlink）建拆，随 listener 生命周期：Start 时建、Close 时拆，
  切网时按 §9 的 `interface_updated` 重算路由；拆除失败按 sing-box 失败保留语义登记重试。
- 删除：ip6tables 链兜底；concordd 不碰 fake6。
- 实现（fix/cgroup-mark-fallback）：`core_ebpf_tc::fake6_runtime`（F1–F8）+ ext `fake6.rs`：listener 启动成功后建
  concord6 与路由（hook 资源，Close 时先拆），核心的协调切网回调里重算路由；上行 = 带 IPv4 默认路由的 up 接口，
  存在 main/local/default 以外的每网络表时只用这些表（netd 布局），否则用 main。local=socket_assign 时（Q8）
  同一资源再把本次启动 TC 后端的 local egress 程序（Ethernet 分帧；开了 ICMP 回应时连同本机回应过滤器）以 clsact
  egress 挂到 concord6（槽 0、listener 的 tc-priority），拆除时先摘过滤器再拆链路；切网时若 concord6 被重建（ifindex
  变了）就重挂。挂载失败即启动失败（`local.fake6: attach TC eBPF interface concord6: …`）。诊断（GET /ebpf）
  attachments 单列 concord6：role `fake6`，其余字段同 TC 数据面条目（l2、clsact、ICMP 回应、槽 0、framing 选择；
  ext `fake6::fake6_attachment_diagnostics`、diagnostics_snapshot F6），不算作上行的 `local` 附着（等待角色照旧）。

- 校验（kite，报错前缀 `local.fake6`）：
  - local 未启用 → `local.fake6 requires local interception`（§4 第 2 步）
  - `local.ipv6` 为 false → `local.fake6 requires local.ipv6`
  - 地址规则同现有 `fake6::fake_addr_ok`：`::/96`、`::ffff:0:0/96`、link-local、multicast、真实全局地址
    （2000::/3 中 2001:db8::/32 以外）拒绝 → `local.fake6 <地址>: <原因>`
  - 与 FakeIP v6 段或选中的 v6 重定向前缀重叠 → `local.fake6 overlaps <前缀>`
  - 内核没有 dummy（`CONFIG_DUMMY`）→ 启动期能力错误（Start 失败、回滚），不静默关掉
- 与 BPF 的关系（Q6 已定案）：BPF 程序里没有任何 fake6 逻辑（不保留 `FAKE6_DROP`，上游程序逐文件照搬、
  不为 fake6 改动），没被接管的 fake6 流量进 dummy 自然丢弃。依据：NetProxy 没有 fake6（kite 唯一有意
  差异），无可对照，按原建议。
- 与 local socket_assign 的配合（Q8 已定案）：fake6 开启且 local=socket_assign 时，把同一个 local egress
  程序额外挂到 `concord6`，诊断的 attachments 里单列 role（`fake6`）；local=cgroup 时不需要（connect()
  时已改写）。依据同 Q6。
- concordd 投影：`IPV6_FAKE=1` 时写 `local.fake6`，地址由 `FAKE6_PREFER`（ipv4 → `fd00:c0c0::1`，
  ipv6 → `2001:db8:c0c0::1`）或有效的 `FAKE6` 决定（规则同现在的 `settings::fake6_ok`）。

## 6. listener 级 `dns-hijack`（核心差异的接口）

- 内核侧 dns-mode 照搬：53 是端口决策表里的一条（`hijack` = INTERCEPT，绕过 UID；`respect_policy` =
  INTERCEPT|AFTER_SELECTORS，先过 UID / 源选择；`off` = PASS；bypass-port 里的 53 在 dns-mode≠off 时被跳过）。
- 送进核心的 53：sing-box 靠路由规则 `hijack-dns`；concord 用它已有的 tun `dns-hijack` 机制
  （`DnsMatcher` + `DnsHijack` = `Resolver`）。补丁只让 ebpf listener 也能用：listener 上的
  `dns-hijack` 列表与 `tun.dns-hijack` 同语法同语义，命中的 TCP / UDP 流直接交给核心 DNS 应答，
  不进规则；未命中的 53 像其他流量一样走规则。
- concordd：运行时投影后（实际模式 `direct` 时启用路径的 dns-mode 已投影为 `off`，§12.3）任一启用路径的
  dns-mode 不是 `off` 时写 `dns-hijack: [any:53]`，都是 `off` 时不写。

## 7. `bypass-rule-set` 与 concord rule-providers

- 引用 concord 的 `rule-providers` 名。只取目的 IP CIDR 进内核（`ExtractIPSet` 的映射，推断，照搬）：
  `behavior: ipcidr` → 全部；`behavior: classical` → 其中非源的 `IP-CIDR` / `IP-CIDR6`；
  `behavior: domain` → 空，启动时 WARN `no destination IP CIDR rules found in rule-provider`。
- 更新：照 e04d310 `inbound_policy.go`。启动时 `startBypassRuleSets`（lifecycle_start.go:122-124，TC 数据面之后）
  订阅 provider 回调（§9 engine hooks）并按 local → shared 各刷新一次；之后 provider 刷新只标 dirty 并唤醒规则集
  worker（:179-193），worker 刷新 dirty 的作用域（:147-161）。刷新只改目的 bypass 决策：规则集前缀 + 初始目的决策，
  按作用域的后端（:49-69：local = TC、cgroup；shared = TC、packet_rewrite）逐个整表替换，任一后端失败按 LIFO 把已改的
  后端回滚到上一版，回滚失败标 inconsistent（:269-337）。失败一律留给 TC 接口循环每轮重试（:155、:195-234），只有后端
  `RequiresRebuild` 才停止重试；不再有会话、合并编译、指纹与确定性错误分类（8fcc403 的 PolicyUpdater 已退役，N1c/B3）。
  告警走入站唯一的 `policyWarnings` 限流器（inbound.go:106，10 秒）。
- concordd 生成两个保留 provider（名字前缀 `kite-` 归模块所有，订阅里同名 provider 被替换并 WARN）：

  | provider | behavior / 来源 | 何时引用 |
  |---|---|---|
  | `kite-bypass` | `ipcidr`，`type: file`，`run/providers/kite-bypass.txt`：`DNS_UPSTREAMS` + `RESERVED4` / `RESERVED6` 中不在 sing-box 私有目的前缀表里的项（`192.0.0.0/24`、`240.0.0.0/4`、`100::/64`、`2001:db8::/32`；私有前缀只由各路 `bypass-private-address` 决定，见下） | 总是（local 与 shared 的 `bypass-rule-set` 第一项） |
  | `kite-cn` | `ipcidr`，`type: file`，`run/providers/kite-cn.txt`：从 `Country.mmdb` 抽 CN v4 / v6（`mmdb.rs` 的抽取保留） | local：`EBPF_LOCAL_BYPASS_CN=1`；shared：`EBPF_SHARED_BYPASS_CN=1`（新装两者默认 1，对应 NetProxy `android.json` 两路 `bypass_rule_set: ["geoip/cn"]`） |

  `RESERVED6` 不含 `::ffff:0:0/96` 与 `64:ff9b::/96`（r29，模拟器 run 53156709587 确认 IPv4 全部未进核心）。**决定**：两者从
  kite-bypass 去掉。**参考**：sing-ebpf 57b271b `internal/core/policy.go:169-171`（compileCIDRPrefixes 把 /96 及更长的
  IPv4 映射前缀还原成 IPv4：`::ffff:0:0/96` 即 `0.0.0.0/0`；core-ebpf config `policy.rs::compile_cidr_prefixes` 同）；
  sing-box e04d310 `protocol/ebpf/action_policy.go:102-116`（私网目的地址表两者都没有）；RFC 6052（64:ff9b::/96 内嵌公网
  IPv4）。**理由**：经 bypass-rule-set 前者让所有 IPv4 目的地址绕过核心，后者让 NAT64 合成地址（纯 IPv6 网络上的
  IPv4 站点）直连，local 与 shared 两路都受影响。测试 `gen.rs::gen_kite_bypass_never_covers_public_ipv4`。

  私有前缀（fix/audit-config-bypass-private）。**决定**：kite-bypass 不含 RESERVED4 / RESERVED6 里落在 sing-box 私有目的前缀表（§3.4 的 13 个）
  内的项。**参考**：NetProxy dfa0788 `src/defaults/inbound/android.json`（`bypass_private_address` 两路各自设置，`bypass_rule_set` 只有 `geoip/cn`）；
  sing-box e04d310 `protocol/ebpf/action_policy.go:102-116`、`:141-142`、`:166-167`。**理由**：两路总引用 kite-bypass，原来它含全部私有前缀，
  `*_BYPASS_PRIVATE_ADDRESS=0` 形同虚设。测试 `gen.rs::gen_bypass_private_off_is_not_undone_by_kite_bypass`。

  Geo 更新后 concordd 重写 `kite-cn.txt` 并请核心刷新该 provider（Clash API `PUT /providers/rules/kite-cn`，推断 concord 已有）；
  其余由核心的 provider 回调走原位更新。
- 用户自己的规则集：`EBPF_LOCAL_BYPASS_RULE_SET` / `EBPF_SHARED_BYPASS_RULE_SET` 追加在保留 provider 之后。

## 8. 路由规则预匹配（已退役）

- 钉住 e04d310 没有 `pre_match.go`，`compileActionPolicy`（action_policy.go:118-171）只用入站自身选项；
  `config/src/pre_match.rs` 已随 B4 退役（docs/port-baseline-diff.md B4、MIGRATION.md）。下面是退役前的记录，
  结论（对 concord 预匹配恒为空、Q1–Q3）与钉住版行为一致。
- 算法照 `pre_match.go::compilePacketPolicy` / `apply`：只编译有序前缀；只含静态包条件；遇第一条不可
  静态判定的规则即停；端口规则跳过 53、超容量整条回退并停；出现过 drop 后不再收无端口规则；非双协议
  的无端口规则即停；cgroup 上不写 drop 但占位遮蔽后面的 bypass。作用对象是 concord 规则（核心差异）。
- 对 concord 输出恒为空前缀（Q1 / Q2 / Q3 已定案，按 NetProxy）。理由：
  - NetProxy 主配置 `route.rules` 的第一条固定是 `{"clash_mode": "Direct", "action": "route", "outbound": "direct"}`，
    排在 sniff / hijack-dns 之前（NetProxy `docs/config/routing.md`「出站模式」：自定义配置要使用网络匹配时
    保留首条直连规则；`ARCHITECTURE.md`「出站模式与网络策略」：Direct 必须先于 DNS 劫持路由）。
    `clash_mode` 不是静态包条件，sing-box 的 `compilePacketPolicy` 遇到它即停，所以 NetProxy 实际的
    预匹配为空，提前绕过只靠入站自身的 `bypass_private_address` / `bypass_rule_set` / `bypass_port(_range)`
    （推断：由 routing.md 与 sing-box 预匹配算法合起来得出，未在真机抓取 NetProxy 的编译结果）。
  - concord 的出站模式（`rule` / `global` / `direct`）在规则之前生效，作用等同这条首规则：任何一条
    concord 规则能否命中都取决于运行时的模式，不是静态包条件。因此把 concord 规则序列送进照搬的算法时，
    第一条即是屏障，结果恒为空前缀。
- 由此：
  - Q1：不需要 sing-box `bypass` 动作的等价物，不给 concord 加新目标，`sharedBypassFlowCachePossible`
    的规则分支恒为 false。
  - Q2：不需要 concord 规则 → 静态包条件的映射表。预匹配算法（`pre_match.go` 全部函数）与其上游单测照搬
    到 core-ebpf（已随 B4 退役），`docs/engine-hooks.rs` 的 `RuleView` 不需要（engine hooks 不提供规则快照）。
  - Q3：模式切换不触发预匹配重编译，规则启停（`PATCH /rules/disable`）也不触发；`EngineEvent::ModeChanged` /
    `RuleStatusChanged` 不需要。
- 出站模式与 eBPF 入站的关系照 NetProxy `ARCHITECTURE.md`「出站模式与网络策略」：
  - `global`（NetProxy `Proxy`）不能覆盖提前绕过：`bypass-private-address` / `bypass-rule-set` / `bypass-port`
    在内核里先于核心生效，模式管不到。
  - `direct` 时由 concordd 在运行时把启用的 eBPF 路径的 `dns-mode` 投影为 `off`（不改 settings.ini 里保存的
    偏好；NetProxy `internal/inbound/runtime.go::WithDNSBypass`），见 §12.3。

## 9. 生命周期与核心扩展点

接口定义见 `docs/engine-hooks.rs`（与补丁 `0001-ext-registry.patch` 的 `crates/common/src/ext.rs` 一致；落点参照 concord 上游 `crates/config/src/listener/parse.rs`、
`crates/engine/src/inbounds.rs`、`crates/inbound/src/listener.rs`、`crates/tun/src/dns.rs`、
`crates/net/src/sockets.rs`、`crates/platform/src/lib.rs`、`crates/controller/src/routes.rs`、
`bins/desktop/src/main.rs`）。

| sing-box | concord / kite |
|---|---|
| `inbound.Register(TypeEBPF, NewInbound)` | listener 工厂：`parse_listener` 遇到已注册的扩展类型时交给工厂（§4 的校验）；`inbounds::service` 构造扩展 listener |
| `Start(StageInitialize)` | `ExternalListener::initialize`：claim self-bypass → 重试登记的遗留 → 回收重定向路由 / route_localnet → UDP NAT → 选重定向前缀 → startSelfBypass（失败退回 cookie 注册，只记 Debug） |
| `Start(StageStart)` → `startInbound` | `ExternalListener::start`：20 步照 `lifecycle_start.go`；失败 = `combineStartError(err, cleanupStartFailure())` |
| `Close` | `ExternalListener::close`：`retainForRetry` → `closeResources`（固定顺序与屏障，任一后端仍在就不拆重定向路由与 self-bypass）→ 无保留才 `releaseRetained` |
| `NetworkManager` 切网 → `InterfaceUpdated` | engine hooks：`Engine::reset_network` 关完连接之后回调 listener 的 `interface_updated`（唯一清流边界）；Linux/Android 上由 listener 级默认接口监视器在默认接口真变时调 `EngineHooks::reset_network`（启动首检不调，ext `network_reset`，DP-1） |
| `router.RuleSet` | engine hooks：provider 快照 + 更新回调（`RouteRuleStatusSource` / 规则快照 / 模式不需要：预匹配对 concord 恒为空前缀，§8） |
| `NetworkManager.EBPFSelfBypass` / dialer 注册 | socket 注册钩子：concord 自建 socket（出站 TCP / UDP、DNS 上游、入站监听、TProxy 回包、控制器、ICMP 等）创建后注册 cookie，关闭 / 拨号失败时注销 |
| `router.NeedFindProcess` / ProcessInfo | engine hooks：concord `find-process-mode` 与规则里 PROCESS-* / UID 条件 → `need_find_process`；连接元数据带进程信息 |
| `GetEBPFDiagnostics` | 可选的诊断钩子（§11）；主诊断路径是 concordd 执行预检子命令 |
| `sing-box tools ebpf …` | 预检子命令扩展点（§11） |

- 重载：concord 的重载模型保持原样（核心差异）。配置重载后 `kite-ebpf` 的规格（归一化后的字段）
  不变则 listener 原样保留，只经 engine hooks 收到规则 / provider / 模式变化；规格变了则先 `close`
  旧的再 `initialize` + `start` 新的（等价于 sing-box 整箱重启该入站）。不再有 `Handle::reload`。
- 启动失败：listener 内部照 sing-box 回滚；核心进程按 concord 的 listener 故障模型继续运行并记
  `ServiceFault`（`listener kite-ebpf is not started`），原因写核心日志，concordd 记入 `run/last_error`
  并在面板展示（核心差异：sing-box 整箱启动失败）。两者对流量的结果相同：没有任何接管。
- 关闭失败登记重试（`internal/ebpfcleanup`）与启动回收遗留、instance slot 归属证明照 sing-box /
  sing-ebpf；`box_ebpf_cleanup.go` 的进程退出清理挂在核心退出路径上（`standalone::run` 返回前）。
- **self-bypass 槽的回收（⑦，审查 §240）**。
  决定：不接 `NetworkSelfBypass::close_unclaimed`（保留该函数与其单测作为上游 `CloseUnclaimedEBPFSelfBypass`
  的对照），核心现有路径已等价回收。
  参考：sing-box e04d310 `box.go:261-272`（`PrepareEBPFSelfBypass` 之后 `New` 失败即 `CloseUnclaimed`）、
  `box.go:603-609`（`Close` 末尾 `CloseUnclaimed` + 重试保留项）；本仓 `ext/src/factory.rs::prepare_self_bypass`
  （`set` 失败即关自己的 tracker）、`ext/src/listener.rs` `EbpfListener::initialize` / `start` 失败都调 `close`
  → `close_resources` → `network().clear`；concord 核心（补丁 0002）`crates/engine/src/ext.rs`：listener 只在
  `ExtensionListeners::reconcile` 里构建，先 `close` 规格变了或被删的旧 listener，再 `start()` = `build` 后立即
  `initialize`、`start`，任一步失败只记 `ServiceFault`、不回滚其他 listener；`crates/config` 只 `parse` 不 `build`。
  理由：上游需要 `CloseUnclaimed` 是因为整箱 `New` 会在入站已建（tracker 已放进槽）之后、`Start` 之前失败，
  且每个箱子有自己的 network manager。本仓没有「已 build 未 initialize」的窗口：同一配置里别的 listener 构建
  失败不会让 kite-ebpf 处于已建未启，concordd 的「回退到上一份配置」也是一次 reconcile（规格相同则保留，不同
  则先关旧的）。槽是进程级的，留下的唯一差异是关闭时 TC / cgroup 钩子卸不掉（`close_resources` 提前返回、
  tracker 仍在槽内且已 claim）：此时下一次构建报 `eBPF self-bypass tracker is already configured`，直到
  `ebpfcleanup` 重试成功；`close_unclaimed` 不碰已 claim 的 tracker，接上也不改变这一点（推断，仅卸载失败时）。
  **更新（fix/audit-selfbypass-slot，审计）**：上句「直到重试成功」不成立（确认，代码）——保留项只在下一个 listener 的
  `initialize`（`System::retry_retained`）里重试，而下一个 listener 在 `build` 的 `prepare_self_bypass` → `set` 就失败，
  走不到 `initialize`，kite-ebpf 要到核心重启才会再起来。决定：`close_resources`（`close_owned`）在钩子卸不掉而保留时，
  self-bypass 仍留在实例上等下次关闭，但从槽里 `clear` 掉。参考：sing-box e04d310 槽在每个箱子的 network manager 上
  （route/network_ebpf.go），重载即新箱子（cmd/sing-box/cmd_run.go:202-206），新箱子的 `PrepareEBPFSelfBypass`
  （common/dialer/ebpf_self_bypass_linux.go:350-395）在空槽上放自己的 tracker，保留项由新入站 initialize 的
  `retryRetainedInbounds` 重试；NetProxy dfa0788 出货的就是这个核心（host/lifecycle.go reloadPreparedService 发 SIGHUP）。
  理由：进程级槽要等价于「每箱一个槽」，保留项就不能占着槽。测试：`ext/src/listener.rs`
  `retained_close_lets_the_slot_go_for_the_next_listener`。
  测试：`ext/src/socket_hook.rs` 的 `set_refuses_a_second_tracker_until_the_first_is_cleared`、
  `close_unclaimed_releases_an_unclaimed_tracker`、`close_unclaimed_leaves_a_claimed_tracker`。
- concordd 不做崩溃后清理：核心被 SIGKILL 后，遗留由下一次核心启动的回收（slot 归属证明）处理，与
  sing-box 相同。

## 10. 内核对象与旧 kited 遗留

- 内核对象名、map / 程序名、TC filter 身份与优先级标记、instance slot、抽象 unix 套接字名、路由
  偏好值全部照 sing-ebpf **运行时分配**（`sb_*` 等），字节级一致，使同机的 sing-box 与 kite 能按 slot
  互认。不 pin 到 bpffs（只为与 netd 共存时用到 bpffs）。
- 旧 kited 的 `kited_*` / `KITED_*`、tc handle `0x4b49`、`/sys/fs/bpf/kited`、fwmark 规则（表 2026、
  pref 7990、`EBPF_STEER_MARK`）与 `local 0.0.0.0/0 dev lo`、r9 的 `concord6` 只用于**一次性清理**，
  不再创建。
- 旧 kited / r9 内核遗留（Q9，用户 2026-12-30 定：NetProxy 没有的功能直接删除）：core-ebpf 不做一次性清理，
  不写 `run/legacy-kited.done`。这些对象（tc `0x4b49` filter、`/sys/fs/bpf/kited`、表 2026 / pref 7990、
  `local 0.0.0.0/0 dev lo`、r9 的 `concord6`）都不跨重启，模块升级必经重启即消失；concordd 只删自己的旧文件（`run/kited/` 等）。
- r9 的 iptables 遗留（r9 `rules.rs::aux_down` 拆的那一套：iptables / ip6tables 的 mangle / nat / filter 表里
  `CONCORD_EB_*` 命名链及其在内置链的跳转、`CONCORD_EB_FC*`、`run/ebpf.v6fwd` 记录的 FORWARD REJECT）：**已确认（用户 2026-12-30）**：`customize.sh` 在升级安装时一次删除，命令失败忽略，不加任何新规则。
  建议：`customize.sh` 在升级安装时一次性删除（设备 Shell 只允许四个入口脚本，iptables 又不能由
  concordd 执行；安装在系统运行中进行时，这是唯一能在本次开机内清掉它们的位置），只删跳转与这些
  命名链 / 规则、命令失败忽略，不加任何新规则。备选：不清理，靠模块升级必经的重启自然消失（iptables 不跨
  重启），代价是升级到重启之间旧链仍在。用户确认前 B3 / customize.sh 都不实现这一项。
- 统计不再读 pin 的 map，改走诊断（§11）。

## 11. 诊断、预检与能力检查

- 运行时诊断内容（core-ebpf 内部维护，供日志与可选诊断钩子使用）与 schema 照 sing-box：`EBPFRuntimeDiagnostics`（`adapter/ebpf.go`；`schema_version`、
  `instance_id`、`state`：normal / waiting_for_interface / recovering / needs_attention、`attachments`、
  `counters`、`local` / `shared`、`self_bypass`、`tc`、`udp`、`recovery`、`policy`、`counter_samples`），
  `deriveCurrentIssue` / `deriveDiagnosticsState` 的判定顺序、500ms 合并、计数器样本带有效性与实例
  身份——**未知不显示为 0**（`available: false` 时值不可当 0 用）。`EBPFKernelRuntime`：单槽并发闸门、
  5s 缓存、被取消的请求不污染缓存、返回 `status=unknown`。JSON 键保持 sing-box 的 snake_case（诊断不是配置，不做 kebab 转换）。
- 结构化日志事件照搬（`cgroup_runtime`、`tc_runtime`、`tc_local_waiting`、`tc_local_restored`、
  `shared_active`、`shared_waiting`、`shared_attachments_changed`、`tc_attachments_changed`、
  `tc_network_restored`，`name {json}` 形式，10s 限流）。
- 诊断传输（Q4 已定案，按 NetProxy）：NetProxy 只有宿主 API `POST /api/v1/diagnostics/ebpf`，内部执行
  `sing-box tools ebpf status --mode … --json`，解析 `ProbeReport` 输出可读文本，显式 `--raw` 才返回原始 JSON；
  预检通过不代表已挂载，实际接管以启动日志 / 请求记录为准（NetProxy `internal/inbound/diagnostic.go::
  ResolveProbeOptions` / `Args` / `RunProbe` / `ParseProbeReport`，`ARCHITECTURE.md`「入站与应用策略」）。kite 对应：
  - concordd 执行 `concord tools ebpf status --json`（参数由当前 settings 投影，规则同 `ResolveProbeOptions`：
    mode 由两路启用推出 all / local / shared，local 带 `--local-data-plane`（cgroup 且有路径时带 `--cgroup-path`），
    shared 带 `--shared-data-plane` 与第一个 `--interface`，`--network`，IPv6 为假时 `--ipv6=false`，
    `fakeip-icmp=reply` 时 `--fakeip-icmp`），按 `ParseProbeReport` 的校验解析（mode、数据面、`preflight`、
    `result ∈ preflight_passed / inconclusive / unsupported`、finding 状态 ∈ PASS / WARN / FAIL / UNKNOWN），
    经 concordd 自己的 API 暴露：默认给可读中文文本，显式 raw 才给原始 JSON；面板「eBPF 诊断」显示可读文本。
  - 文案明确「预检通过 ≠ 已接管」；实际状态看核心日志里的结构化事件（`tc_runtime` 等，照搬、写日志）。
  - 核心不必新增运行时 `GET /ebpf`：补丁里的诊断钩子（`docs/engine-hooks.rs` ④）降为**可选**扩展点，
    B2 可以不做；若做，内容照 `EBPFRuntimeDiagnostics`，仍只供展示。concordd 不据诊断改任何系统状态。
- 预检：核心子命令，照 `cmd_tools_ebpf.go`：
  - `concord tools ebpf status [--mode all|local|shared] [--local-data-plane …] [--shared-data-plane …]
    [--network tcp,udp] [--interface …] [--local-interface …] [--cgroup-path …] [--ipv6=bool] [--json]
    [--fakeip-icmp] [--process-tracking]`：`ProbeKernel` 报告（`WriteKernelProbeReport[JSON]`），只读，不挂载、不改路由。
  - `concord tools ebpf cleanup-tc --interface X [--apply]`、`concord tools ebpf reclaim [--cgroup-path …]`：
    照搬为显式维护工具；concordd 不自动调用。
  - concordd 的 `service start` 前预检与面板「eBPF 诊断」都调 `concord tools ebpf status --json`（见上）。
- 能力检查照 `checkKernelCapabilities`：`KernelProbeOptions`（mode、两路数据面、network、shared 接口、
  cgroup-path、默认接口、IPv6、`NeedLPMPolicy`、`NeedProcessTracking`、ICMPEchoReply），`RequiredError()`
  非空 → `probe eBPF kernel capabilities`，Start 失败。6.6.0–6.6.46 在需要 LPM 时没有
  `bpf_lpm_trie_key_u8` 的 BTF 证据就拒绝，无绕过开关。SOCKMAP / SK_LOOKUP / SK_STORAGE / TCX / netkit /
  coarse time / redirect_peer / batch 等可选能力各按上游回退。
- map 占用诊断的 `map_count` 对象（Q5 已定案，NetProxy 直接用上游核心、无对照，按原建议）：Rust 手拼
  指令、运行时从 `/sys/kernel/btf/vmlinux` 解析 kfunc id；做不出来时用上游扫描兜底（`map_occupancy.go`），
  `map_count` 报「本机不可用」（`available: false`，未知不显示为 0）。
- BPF 实现形态（Q7 已定案，按原建议）：aya-ebpf Rust 逐文件重写上游 C（Go asm 程序用 Rust 原始指令移植），
  只出 bpfel；验证器行为靠 CI 与真机重验。依据：硬规则 Rust only；NetProxy 用上游 C + Go asm，不可照搬。

## 12. concordd 投影（settings → listener）

concordd 在 `gen`（启动 / reload）时从 settings.ini（schema 6，`docs/settings-schema-6.md`）写出完整
listener。原则同 NetProxy（`ARCHITECTURE.md`「eBPF 与 TUN」）：两路都显式写 `data-plane`（缺省都投影
`socket_assign`，不依赖核心的不同默认值；`cgroup` / `packet_rewrite` 是手动兼容选择，不接受旧 `tc` 别名、
不静默回退）；禁用的一路可保存全部偏好，但运行时只写 `enabled: false`。

### 12.1 新装默认（照 NetProxy `src/defaults/inbound/android.json`，Q10 已定案）

```yaml
listeners:
  - name: concord-probe
    type: http
    # …（不变）
  - name: kite-ebpf
    type: ebpf
    network: [tcp, udp]               # EBPF_NETWORK
    udp-timeout: 300                  # EBPF_UDP_TIMEOUT（android.json "5m"）
    tc-priority: 1                    # EBPF_TC_PRIORITY
    dns-hijack: [any:53]              # 运行时任一启用路径的 dns-mode ≠ off
    local:
      enabled: true                   # EBPF_LOCAL_ENABLED
      data-plane: socket_assign       # EBPF_LOCAL_DATA_PLANE
      dns-mode: respect_policy        # EBPF_LOCAL_DNS_MODE（实际模式 direct 时投影 off，§12.3）
      ipv6: true                      # EBPF_LOCAL_IPV6
      bypass-private-address: true    # EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS（= sing-box 默认，可省略）
      bypass-mark:
        - {mark: 0x100, mask: 0x100}           # 只有 EBPF_LOCAL_BYPASS_MARK（为空不写该键）；ROUTING_MARK 不加，见下
      bypass-rule-set: [kite-bypass, kite-cn]  # kite-cn：EBPF_LOCAL_BYPASS_CN=1；再加 EBPF_LOCAL_BYPASS_RULE_SET
      # include-uid / exclude-uid / exclude-uid-range：分应用与 ROOT_POLICY 的结果（§12.2）
      # fake6: fd00:c0c0::1           # IPV6_FAKE=1
    shared:
      enabled: false                  # EBPF_SHARED_ENABLED=0：运行时只写这一项
rule-providers:
  kite-bypass: {type: file, behavior: ipcidr, format: text, path: ./providers/kite-bypass.txt}
  kite-cn: {type: file, behavior: ipcidr, format: text, path: ./providers/kite-cn.txt}
```

shared 启用时（保存的偏好即 android.json 的 shared 段）：

```yaml
    shared:
      enabled: true
      data-plane: socket_assign       # EBPF_SHARED_DATA_PLANE
      dns-mode: hijack                # EBPF_SHARED_DNS_MODE（新装默认 hijack）
      interface: [wlan2]              # EBPF_SHARED_INTERFACE（新装默认 wlan2）
      ipv6: true                      # EBPF_SHARED_IPV6
      bypass-private-address: true
      bypass-rule-set: [kite-bypass, kite-cn]  # kite-cn：EBPF_SHARED_BYPASS_CN=1
      # allow-default-upstream-interface 默认 false（EBPF_SHARED_ALLOW_DEFAULT_UPSTREAM_INTERFACE=0），不写
```

- `bypass-mark` 与数据平面（fix/cgroup-mark-fallback 定案，两种数据平面相同）：只写 `EBPF_LOCAL_BYPASS_MARK`（为空则不写该键），
  ROUTING_MARK 不再自动加入（它仍是 profile 的 `routing-mark`）。参考 NetProxy dfa0788 从不注入 bypass_mark
  （inbound/ebpf.go、runtime.go；defaults/inbound/android.json 默认 data_plane socket_assign 且无此字段）。
  理由：核心自己的套接字在两种数据平面下都由 self-bypass 放行——0003 对每个核心套接字做 cookie 登记（ext socket_hook），
  该登记表就是 TC 后端的 `tc_self_sockets`（tc prepare_prod.rs:132-149 = sing-ebpf 57b271b access.go:59-78
  `PrepareTCWithSelfBypass`），本机出口程序在 bypass-mark 之后立即查它（ebpf-progs tc.rs:1474-1481 = tc.bpf.c:960-963），
  所以 TC 路径不依赖该 mark 放行核心流量。cgroup 另有一层：非空标记策略必须过 SO_MARK 探测（cgroup_mark_probe.go:22-110，
  只做 multi 挂载），Android 15+ netd 把根 cgroup 的 socket-address 钩子占成单程序模式，整棵树的 multi 挂载一律 EPERM
  （cgroup_netd.go:24-31），监听器永远起不来。
- 升级迁移不套新装默认，按用户原值映射（`DNS_HIJACK=1` → `hijack`、`0` → `off`，两路相同；
  `IPV6_TPROXY` 原值；`PROXY_HOTSPOT` 原值；`EBPF_DIRECT_CN=1/2` → 两路 `*_BYPASS_CN=1`），见 settings 文档 §2.2。
- `HOTSPOT_IFACES` 迁移到 `EBPF_SHARED_INTERFACE` 时通配展开为固定列表（见 settings 文档 §3）；核心只认精确名。

### 12.2 分应用与 Root 策略（照 NetProxy `ARCHITECTURE.md`「分应用」、`internal/inbound/runtime.go::BuildWithResolver`、`filters.go::applyRootPolicy`、`config.go::validateRootUsers`）

- 名单：`BYPASS_PACKAGES` / `PROXY_PACKAGES`。concordd 在启动 / reload 时按用户查 UID（`apps.rs::pkg_uids`），
  合并到 local 的 `exclude-uid`（APP_MODE=bypass，NetProxy blacklist）或 `include-uid`（APP_MODE=proxy，
  NetProxy whitelist），不写回 settings.ini，不维护 UID 缓存，不热刷新（装卸应用、UID 或用户范围变化后
  要 reload）。`用户ID:包名` 只解析该用户；不带用户 ID 的 `包名` 由 concordd 展开为每个 Android 用户下的 UID
  （NetProxy 名单只收 `<user-id>:<package>`，kite 保留旧写法的「所有用户」含义，仍由 concordd 解析，不再写
  `include-package` / `exclude-package`）。找不到的包写一行 WARN，不报错（NetProxy `MissingPackages`）。
- 白名单解析后与 include uid / range 都为空：运行时写 `exclude-uid-range: ["0:4294967294"]`（什么都不接管），
  不生成空 include、不注入占位 UID。不自动加入 UID 0。
- 仅 shared 启用时不查询应用 UID，不把本机名单当成热点客户端过滤器；名单不改变任何 dns-mode。
- gen 先跑 NetProxy BuildWithResolver 的设置检查（runtime.go:150-154）：validateOuter 的 `ROOT_POLICY`（config.go:156-158）与
  `APP_MODE`（kite 值名与文本）、`PROXY_PACKAGES` 再 `BYPASS_PACKAGES` 的逐项包名（config.go:181-187 `ParsePackageRef`，两张名单都查，与 APP_MODE 无关；
  规则仍是 kite 的「包名 或 用户ID:包名」，与面板 API 同文本；以前非法项只被当成未安装忽略），再跑整节 validateEBPF（ebpf.go:13-71；cgroup 路径 :29-31 只在 gen 里查（N1-b 已定（用户 2026-12-31 拍板）：`settings::validate_ebpf_for_gen`，EBPF_LOCAL_CGROUP_PATH 非空时须以 / 开头且本机数据平面为 cgroup，否则报「本机 cgroup 路径必须为绝对路径且使用 cgroup 数据平面」，不改 settings.def），面板 API 写入前用不含该条的
  `settings::validate_ebpf`），文本照 NetProxy；然后才是下面的 Root 用户与分应用冲突检查。手改 settings.ini 的非法值在此报错。
- `EBPF_LOCAL_INCLUDE_ANDROID_USER` 每项 0..=42948（d7 已定（用户 2026-12-31 拍板），sing-box config.go:181-185），超出报 `invalid include-android-user: <值>`（面板 API 与 gen 同一检查；应用名单「用户ID:包名」仍 ≤ 21473，§109）。
- 面板保存设置（d6 已定（用户 2026-12-31 拍板））：改到 regen 键的写入先用候选 settings（run/settings.check.ini）完整生成并跑 `concord -t -c … --android`（`concordd service check-settings`），失败不写并返回错误；参考 NetProxy host/config.go:169-197、config_validation.go:20-41。
- `EBPF_LOCAL_INCLUDE_ANDROID_USER` 非空时与分应用名单混用 → gen 报错，文本照 NetProxy「共用应用策略与原生 package/user 筛选冲突，请关闭应用策略或清理原生筛选」；与下面 Root 用户 0 的检查同时不满足时先报 Root（NetProxy config.go:278-285 先 `validateRootUsers` 后 `validateAppFilters`，
  kite 的「分应用开启」= APP_MODE=proxy，或 APP_MODE=bypass 且名单非空；推断：kite 没有单独的开关）。
- `ROOT_POLICY=default/include/exclude`（新装 `include`），只投影本机 UID 0，在名单合并之后执行：
  - `default`：不干预。
  - `exclude`：`exclude-uid` 加 0。
  - `include`：当已有 include uid / range、或 APP_MODE=proxy 时 `include-uid` 加 0（空 include 本就表示不限
    UID，不为接管 Root 把它收窄为只含 0）；从 `exclude-uid` 去掉 0，`exclude-uid-range` 中以 0 开头的区间改为
    从 1 开始。于是空白名单 + include 只接管 Root。
  - `include` 且 `EBPF_LOCAL_INCLUDE_ANDROID_USER` 非空但不含 0 → gen 报错
    `接管 Root 进程需在原生 include_android_user 中包含 Android 用户 0`（NetProxy config.go:303 原文；原生
    `include_android_user` 即 `EBPF_LOCAL_INCLUDE_ANDROID_USER`；不扩大用户范围）。
  - 仅 shared 时不应用，也不因 ROOT_POLICY 变化重载。

### 12.3 出站模式与运行时 DNS（照 NetProxy `ARCHITECTURE.md`「出站模式与网络策略」、`runtime.go::WithDNSBypass`）

- 默认模式 = 生成配置的 `mode`（订阅 / 覆写决定）；实际模式 = 核心当前模式（`GET /configs`）。Wi-Fi 策略
  （§12.4）只改实际模式，不改默认模式。
- 实际模式为 `direct` 时，gen 把启用路径的 `dns-mode` 投影为 `off`（两路都 off 时不写 `dns-hijack`），
  不改 settings.ini 里保存的偏好；离开 `direct` 恢复保存的偏好。
- 切换顺序：模式保存与网络策略应用都持状态锁串行；只有有效入站 DNS 参数变化才重新生成并重载（listener
  规格变化，核心关旧建新，已有连接可能中断）；DNS 参数不变时只经 Clash API `PATCH /configs` 切模式并
  `GET /configs` 回读确认。API 失败不重载兜底，返回错误、写 service.log，保存的默认模式保留。
- 启动 / 重载按同一份策略生成入站，启动后校准实际模式，避免启动后立刻再重载一次。

### 12.4 Wi-Fi 自动切换（照 NetProxy `docs/guide/wifi-policy.md`、`ARCHITECTURE.md`「出站模式与网络策略」）

- 设置（settings 文档 §2.3）：`WIFI_POLICY_ENABLED`（开关）、`WIFI_POLICY_MODE=blacklist/whitelist`、
  `WIFI_BLACKLIST`、`WIFI_WHITELIST`、`WIFI_PROXY_ON_NON_WIFI`。开关与名单模式独立，关闭不清空名单、不改模式。
- 判定（只在开关为 1 时运行）：按**实际默认出口**判断。默认出口是 Wi-Fi station 时读其 SSID：黑名单命中、
  或白名单未命中 → 实际模式 `direct`；否则 → 默认模式。默认出口不是 Wi-Fi（移动数据、有线）时：
  `WIFI_PROXY_ON_NON_WIFI=1` → 默认模式，`0` → `direct`。热点自身不算上联网。网络暂时未知时保持现状
  （不当作非 Wi-Fi）；开机未知时用默认模式。空黑名单不绕过任何 Wi-Fi，空白名单绕过所有 Wi-Fi。SSID 完整匹配，
  区分大小写与空格。
- 切到 `direct` 按 §12.3 执行（eBPF DNS 临时 off，触发重载）；离开时恢复默认模式与保存的 DNS 偏好。
  不关闭核心，不选节点。
- 事件源：concordd 只在开关为 1 时订阅 rtnetlink（route / link / address）与 nl80211 事件，按实际出口的
  station 读 SSID；不回退到 `cmd` / `dumpsys` 文本，不定时轮询（NetProxy 同）。这是读内核状态，不是执行
  `ip` / `iptables` / `tc`，不违反 concordd 的边界。
- SSID 写日志与诊断前脱敏。旧 `WIFI_DIRECT_SSIDS` 的实现（`wifidirect.rs`：`watch.rs` 驱动、30 秒轮询、
  `cmd` / `dumpsys` 回退、`run/wifi_direct.json` 的手动 / 自动判别）删除，不移植。

### 12.5 边界

- concordd 只生成配置、启停核心、面板、Wi-Fi 策略的模式切换：不执行 `ip` / `iptables` / `ip6tables` / `tc`，
  不碰 fake6、路由、cgroup、bpffs。停止服务由核心关闭清理当前入站的程序、Map、TC 挂载；concordd 只回收
  自己的临时文件（NetProxy `ARCHITECTURE.md`「服务生命周期」）。

## 13. 已定案（2026-12-30，用户：「完全按照 NetProxy 的逻辑来」）

| 编号 | 问题 | 定案 | 依据（NetProxy 对应文件 / 无对照时的理由） | 落点 |
|---|---|---|---|---|
| Q1 | sing-box `bypass` 动作在 concord 里的等价物 | 不需要：预匹配对 concord 恒为空前缀，不加新目标 | `docs/config/routing.md` 首条 `clash_mode: Direct` 规则 + sing-box `pre_match.go::compilePacketPolicy` 遇非静态条件即停（推断 NetProxy 实际预匹配为空） | §8 |
| Q2 | concord 规则 → 静态包条件映射 | 不需要映射表；算法与上游单测照搬 | 同 Q1 | §8、engine-hooks（去掉 `RuleView`） |
| Q3 | 出站模式对预匹配的影响 | 模式即屏障；模式切换 / 规则启停不重编译 | 同 Q1；`ARCHITECTURE.md`「出站模式与网络策略」 | §8、§12.3 |
| Q4 | 诊断传输 | concordd 执行 `concord tools ebpf status --json`，经 concordd API 给可读文本（raw 才给 JSON）；核心诊断钩子可选 | `src/netproxyd/internal/inbound/diagnostic.go`；`ARCHITECTURE.md`「入站与应用策略」（`ebpf status` 是预检，不代表挂载） | §11 |
| Q5 | `map_count` 怎么做 | Rust 手拼指令 + 运行时解析 kfunc id；不行报不可用 | NetProxy 用上游 Go 核心，无对照，按原建议 | §11 |
| Q6 | fake6 的 BPF 兜底 | 不保留 `FAKE6_DROP`，BPF 无 fake6 逻辑 | NetProxy 无 fake6（kite 唯一有意差异），按原建议 | §5 |
| Q7 | BPF 实现形态 | aya-ebpf Rust 逐文件重写，只出 bpfel | NetProxy 用上游 C + Go asm；kite 硬规则 Rust only | §11、AGENTS.md |
| Q8 | fake6 与 local socket_assign | local egress 程序额外挂 `concord6`，诊断单列 role | 同 Q6 | §5 |
| Q9 | 旧 kited / r9 遗留清理 | 内核遗留不清理（NetProxy 无此功能，重启即消失）；r9 iptables 链由 customize.sh 升级时一次删除（用户已确认） | NetProxy 无对应遗留，按原建议 | §10 |
| Q10 | schema 6 新装默认 | 照 android.json：local 开 / shared 关；两路 socket_assign；local `respect_policy`、shared `hijack`；两路 IPv6、私有地址绕过、`kite-cn`（= `geoip/cn`）；shared 接口 `wlan2`；5m / 优先级 1 / tcp+udp；`ROOT_POLICY=include`。迁移按用户原值 | `src/defaults/inbound/android.json`；`ARCHITECTURE.md`「eBPF 与 TUN」「入站与应用策略」 | §12.1、settings 文档 |
| Q11 | 特权上游测试 | release.yml 加 sudo 集成测试 job，其余 `#[ignore]` + `KITE_EBPF_PRIV=1` | NetProxy 无对照，按原建议 | AGENTS.md「验证」 |
| Q12 | `testing/checksumoffload` | 不移植（NetProxy 没有的功能直接删除，用户 2026-12-30） | NetProxy 无此功能 | — |

同批定案（不在 Q 表里，按 NetProxy 一并写入）：`direct` 时运行时 dns-mode=off（§12.3，`runtime.go::WithDNSBypass`）；
分应用与 `ROOT_POLICY`（§12.2，`filters.go`、`config.go`）；Wi-Fi 自动切换按 NetProxy 语义恢复（§12.4，
`docs/guide/wifi-policy.md`），推翻交接文档「Wi-Fi 自动直连已删除」；`shared.allow-default-upstream-interface`
默认 false；停止服务由核心清理入站资源、宿主只回收临时文件。

> 原则补充（用户 2026-12-30）：NetProxy 没有的功能直接删除，唯一例外是假 IPv6（`local.fake6`）。
