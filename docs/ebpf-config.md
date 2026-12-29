# eBPF 入站：`type: ebpf` listener 契约

> S0 契约（定稿，2026-12-30）。本文是 B1a–B4 的共同依据：配置字段、默认值、校验与报错、concordd
> 怎样投影、核心对象与清理、诊断与预检。G0 提出的 Q1–Q12 已由用户定案：「完全按照 NetProxy 的逻辑」
> （NetProxy-Project/NetProxy main，2026-12-29 推送），NetProxy 直接用上游 Go / C 核心而无对照的几项按
> 原建议；定案表与依据见文末 §13。仍待用户确认的只剩 Q9 的 r9 iptables 链清理方式（§10）。
>
> 上游基准（「照搬」都以这两处源码为准，提交说明写对应的上游文件与函数）：
>
> - reF1nd/sing-box 分支 `reF1nd-testing-next` @ `8fcc403`：`option/ebpf.go`、`protocol/ebpf/*`、
>   `route/network_ebpf.go`、`common/dialer/ebpf_self_bypass_linux.go`、`internal/ebpfcleanup`、
>   `box_ebpf_cleanup.go`、`cmd/sing-box/cmd_tools_ebpf.go`
> - reF1nd/sing-ebpf @ `c897f17c110c`：全部 Go 与 `native/*.c` / `*.h`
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
  listener 的通用键 `rule` / `proxy` 按 concord 原样处理（核心差异），concordd 不写。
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
12. tc-priority 0 → 1；从 concord `dns.fake-ip-range` / `dns.fake-ip-range6` 读 FakeIP v4 / v6 段（核心差异：来源字段名）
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
```

- 语义：在没有真实全局 IPv6 的网络上，核心建 dummy 链路 `concord6`，地址 `<fake6>/128`（nodad），
  在每个上行网络的路由表加 `default dev concord6 src <fake6> metric 4096`，让应用以为网络有 IPv6；
  真实网卡不动。由核心（core-ebpf，Rust netlink）建拆，随 listener 生命周期：Start 时建、Close 时拆，
  切网时按 §9 的 `interface_updated` 重算路由；拆除失败按 sing-box 失败保留语义登记重试。
- 删除：ip6tables 链兜底；concordd 不碰 fake6。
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
- concordd：`EBPF_LOCAL_DNS_MODE` 或 `EBPF_SHARED_DNS_MODE` 不是 `off` 时写 `dns-hijack: [any:53]`，
  两者都是 `off` 时不写。

## 7. `bypass-rule-set` 与 concord rule-providers

- 引用 concord 的 `rule-providers` 名。只取目的 IP CIDR 进内核（`ExtractIPSet` 的映射，推断，照搬）：
  `behavior: ipcidr` → 全部；`behavior: classical` → 其中非源的 `IP-CIDR` / `IP-CIDR6`；
  `behavior: domain` → 空，启动时 WARN `no destination IP CIDR rules found in rule-provider`。
- 更新：provider 刷新时经 engine hooks 回调（§9），照 `inbound_policy.go`：先订阅再读快照、
  generation、最多 4 轮合并、指纹变化才升版本、按 TC → cgroup → packet_rewrite 原位改 map、
  任一后端失败按 LIFO 回滚到上一版、回滚失败标 inconsistent（`eBPF policy left inconsistent on: …`）。
- concordd 生成两个保留 provider（名字前缀 `kite-` 归模块所有，订阅里同名 provider 被替换并 WARN）：

  | provider | behavior / 来源 | 何时引用 |
  |---|---|---|
  | `kite-bypass` | `ipcidr`，`type: file`，`run/providers/kite-bypass.txt`：`RESERVED4` + `RESERVED6` + `DNS_UPSTREAMS` | 总是（local 与 shared 的 `bypass-rule-set` 第一项） |
  | `kite-cn` | `ipcidr`，`type: file`，`run/providers/kite-cn.txt`：从 `Country.mmdb` 抽 CN v4 / v6（`mmdb.rs` 的抽取保留） | local：`EBPF_LOCAL_BYPASS_CN=1`；shared：`EBPF_SHARED_BYPASS_CN=1`（新装两者默认 1，对应 NetProxy `android.json` 两路 `bypass_rule_set: ["geoip/cn"]`） |

  Geo 更新后 concordd 重写 `kite-cn.txt` 并请核心刷新该 provider（Clash API `PUT /providers/rules/kite-cn`，推断 concord 已有）；
  其余由核心的 provider 回调走原位更新。
- 用户自己的规则集：`EBPF_LOCAL_BYPASS_RULE_SET` / `EBPF_SHARED_BYPASS_RULE_SET` 追加在保留 provider 之后。

## 8. 路由规则预匹配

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
    到 core-ebpf（单测用 sing-box 形态的规则输入，保证算法本身逐条一致）；core-ebpf 把 concord 规则交给它时
    在第一条之前放一个屏障，`docs/engine-hooks.rs` 的 `RuleView` 因此不再需要（engine hooks 不提供规则快照）。
  - Q3：模式切换不触发预匹配重编译，规则启停（`PATCH /rules/disable`）也不触发；`EngineEvent::ModeChanged` /
    `RuleStatusChanged` 不需要。
- 出站模式与 eBPF 入站的关系照 NetProxy `ARCHITECTURE.md`「出站模式与网络策略」：
  - `global`（NetProxy `Proxy`）不能覆盖提前绕过：`bypass-private-address` / `bypass-rule-set` / `bypass-port`
    在内核里先于核心生效，模式管不到。
  - `direct` 时由 concordd 在运行时把启用的 eBPF 路径的 `dns-mode` 投影为 `off`（不改 settings.ini 里保存的
    偏好；NetProxy `internal/inbound/runtime.go::WithDNSBypass`），见 §12.3。

## 9. 生命周期与核心扩展点

接口定义草案见 `docs/engine-hooks.rs`（落点参照 concord 上游 `crates/config/src/listener/parse.rs`、
`crates/engine/src/inbounds.rs`、`crates/inbound/src/listener.rs`、`crates/tun/src/dns.rs`、
`crates/net/src/sockets.rs`、`crates/platform/src/lib.rs`、`crates/controller/src/routes.rs`、
`bins/desktop/src/main.rs`）。

| sing-box | concord / kite |
|---|---|
| `inbound.Register(TypeEBPF, NewInbound)` | listener 工厂：`parse_listener` 遇到已注册的扩展类型时交给工厂（§4 的校验）；`inbounds::service` 构造扩展 listener |
| `Start(StageInitialize)` | `ExternalListener::initialize`：claim self-bypass → 重试登记的遗留 → 回收重定向路由 / route_localnet → UDP NAT → 选重定向前缀 → startSelfBypass（失败退回 cookie 注册，只记 Debug） |
| `Start(StageStart)` → `startInbound` | `ExternalListener::start`：20 步照 `lifecycle_start.go`；失败 = `combineStartError(err, cleanupStartFailure())` |
| `Close` | `ExternalListener::close`：`retainForRetry` → `closeResources`（固定顺序与屏障，任一后端仍在就不拆重定向路由与 self-bypass）→ 无保留才 `releaseRetained` |
| `NetworkManager` 切网 → `InterfaceUpdated` | engine hooks：`Engine::reset_network` 关完连接之后回调 listener 的 `interface_updated`（唯一清流边界） |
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
- concordd 不做崩溃后清理：核心被 SIGKILL 后，遗留由下一次核心启动的回收（slot 归属证明）处理，与
  sing-box 相同。

## 10. 内核对象与旧 kited 遗留

- 内核对象名、map / 程序名、TC filter 身份与优先级标记、instance slot、抽象 unix 套接字名、路由
  偏好值全部照 sing-ebpf **运行时分配**（`sb_*` 等），字节级一致，使同机的 sing-box 与 kite 能按 slot
  互认。不 pin 到 bpffs（只为与 netd 共存时用到 bpffs）。
- 旧 kited 的 `kited_*` / `KITED_*`、tc handle `0x4b49`、`/sys/fs/bpf/kited`、fwmark 规则（表 2026、
  pref 7990、`EBPF_STEER_MARK`）与 `local 0.0.0.0/0 dev lo`、r9 的 `concord6` 只用于**一次性清理**，
  不再创建。
- 一次性清理（Q9 已定案，NetProxy 无对应遗留，按原建议）：内核对象——tc handle `0x4b49` 的 filter、
  `/sys/fs/bpf/kited`、表 2026 / pref 7990 的 fwmark 规则与该表路由、`local 0.0.0.0/0 dev lo`、r9 的
  `concord6`——由 core-ebpf 在首次 `initialize` 用 netlink / bpf 系统调用清理一次，只用旧默认值
  （steer mark `0x10000000`、表 2026、pref 7990，不读 settings.ini 的退役行），完成后写
  `run/legacy-kited.done`，之后不再执行；concordd 只删自己的旧文件（`run/kited/` 等）。
- r9 的 iptables 链（`CONCORD_EB_*` 及其在 mangle / nat 内置链里的跳转）：**待用户确认**。
  建议：`customize.sh` 在升级安装时一次性删除（设备 Shell 只允许四个入口脚本，iptables 又不能由
  concordd 执行；安装在系统运行中进行时，这是唯一能在本次开机内清掉它们的位置），只删跳转与这些
  命名链、命令失败忽略，不加任何新规则。备选：不清理，靠模块升级必经的重启自然消失（iptables 不跨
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
listener。原则（同 NetProxy）：两路都显式写 `data-plane`（默认都投影 `socket_assign`）；禁用的一路
只写 `enabled: false`；其余字段只写与 sing-box 默认不同或 concordd 必须给出的值。

```yaml
listeners:
  - name: concord-probe
    type: http
    # …（不变）
  - name: kite-ebpf
    type: ebpf
    network: [tcp, udp]               # EBPF_NETWORK
    udp-timeout: 300                  # EBPF_UDP_TIMEOUT
    tc-priority: 1                    # EBPF_TC_PRIORITY
    dns-hijack: [any:53]              # 任一 dns-mode ≠ off
    local:
      enabled: true                   # EBPF_LOCAL_ENABLED
      data-plane: socket_assign       # EBPF_LOCAL_DATA_PLANE
      dns-mode: respect_policy        # EBPF_LOCAL_DNS_MODE
      ipv6: true                      # EBPF_LOCAL_IPV6
      bypass-mark:
        - {mark: 0x2000000, mask: 0x2000000}   # ROUTING_MARK，另加 EBPF_LOCAL_BYPASS_MARK
      bypass-rule-set: [kite-bypass]  # + kite-cn（EBPF_BYPASS_CN=1）+ EBPF_LOCAL_BYPASS_RULE_SET
      exclude-uid: [10123, 1010123]   # APP_MODE=bypass 的「用户ID:包名」解析结果
      exclude-package: [com.example]  # APP_MODE=bypass 的不带用户 ID 的包名
      # fake6: fd00:c0c0::1           # IPV6_FAKE=1
    shared:
      enabled: false                  # EBPF_SHARED_ENABLED=0：只写这一项
rule-providers:
  kite-bypass: {type: file, behavior: ipcidr, format: text, path: ./providers/kite-bypass.txt}
```

- uid / 包（brief「四」）：`用户ID:包名` 由 concordd 在启动 / reload 时解析为 uid（所有用户 → 每个用户的
  uid，同 NetProxy）写进 `include-uid`（APP_MODE=proxy）/ `exclude-uid`（bypass）；不带用户 ID 的 `包名`
  写进 `include-package` / `exclude-package`，由核心按 sing-box 解析（推断：brief「四」两句合起来的分工）。
  `EBPF_LOCAL_INCLUDE_ANDROID_USER` 原样写 `include-android-user`。proxy 模式下解析结果为空（没有任何
  include）时写 `exclude-uid-range: ["0:4294967294"]`（什么都不接管）。不热刷新：装卸应用后要 reload。
- `HOTSPOT_IFACES` 迁移到 `EBPF_SHARED_INTERFACE` 时通配展开为固定列表（见 settings 文档）；核心只认精确名。
- concordd 只生成配置、启停核心、面板：不执行 `ip` / `iptables` / `ip6tables` / `tc`，不碰 fake6、
  路由、cgroup、bpffs。

## 13. 待定清单（等用户答复，不擅自定）

| 编号 | 问题 | 建议方案 | 影响分支 |
|---|---|---|---|
| Q1 | sing-box `bypass` 动作在 concord 里的等价物 | A：无等价物；预匹配只认前导 `REJECT-DROP` 端口丢弃，其余目标即停；shared bypass 流缓存的规则分支恒 false | B1g、B1d、B2 |
| Q2 | concord 规则 → 静态包条件映射；`GEOIP,LAN` 是否算 ip_is_private；sniffer override 是否为屏障 | §8 映射表；`GEOIP,LAN` 不算；override 生效时 IP 条件为屏障 | B1g、B2 |
| Q3 | 出站模式（rule / global / direct）对预匹配的影响 | 只在 rule 模式编译；global / direct 预匹配为空；模式切换与规则启停经 hooks 重编译 | B1g、B2 |
| Q4 | 诊断传输：Clash REST 还是 JSON-RPC | Clash REST：`GET /ebpf`、`GET /ebpf?deep=true` | B1h、B2（0001）、B3、B4 |
| Q5 | `map_count`（iter + kfunc + CO-RE）怎么做 | A：Rust 手拼指令 + 运行时解析 kfunc id；不行退到扫描兜底、报不可用 | B1h |
| Q6 | fake6 的 BPF 兜底（`FAKE6_DROP`）是否保留 | 不保留：BPF 无 fake6 逻辑，dummy 自然丢弃 | B1b、B1e |
| Q7 | BPF 实现形态：aya-ebpf Rust 逐文件重写，还是保留上游 C | aya Rust 重写（Go asm 程序用 Rust 原始指令移植），只出 bpfel；验证器行为靠 CI 与真机重验 | 全部 B1 |
| Q8 | fake6 与 local socket_assign 的配合（G0 第 3 块 Q3） | local egress 程序额外挂到 `concord6`，诊断单列 role | B1b、B1e |
| Q9 | 旧 kited / r9 遗留的一次性清理由谁执行 | 内核对象（tc 0x4b49 filter、`/sys/fs/bpf/kited`、表 2026 / pref 7990 规则与路由、r9 的 `concord6`）由 core-ebpf 在首次 `initialize` 用 netlink / bpf 系统调用清理一次（用旧默认值），完成后写 `run/legacy-kited.done`；r9 的 iptables 链（`CONCORD_EB_*`）不清理——模块升级必经重启，iptables 不跨重启；concordd 只删 `run/kited/` 等文件 | B1e、B3 |
| Q10 | schema 6 新装默认：dns-mode、IPv6、shared 开关 | 新装取 sing-box 默认（`respect_policy`、IPv6=1、shared 关；data plane 例外按 brief 取 socket_assign）；迁移按用户原值映射（DNS_HIJACK=0 → `off`、IPV6_TPROXY=0 → 0），并写 INFO 提示 BLOCK_IPV6 删除后 IPv6 不再快速失败 | B3 |
| Q11 | 需要特权的上游测试（约 180 个）与 benchmark 怎么跑（G0 第 3 块 Q4） | release.yml 加 sudo 集成测试 job 跑托管 runner 能跑的，其余 `#[ignore]` + `KITE_EBPF_PRIV=1` 本机 / 真机跑 | 全部 B1、CI |
| Q12 | `testing/checksumoffload` 手工硬件工具是否移植（G0 第 3 块 Q5） | 移植为 `cargo xtask` 子命令，不进模块 | B1d |
