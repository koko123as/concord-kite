# Concord TProxy

KernelSU / Magisk / APatch 模块：在 Android（arm64）上用 [Concord](https://github.com/concord-net/concord)（Rust 写的 Clash 兼容核心）做**透明代理**，不占用系统 VPN 位置，自带一个本地网页面板，用法接近 FlClash。

- 核心：上游 Concord 固定提交加本仓库补丁、从源码构建的静态 aarch64 程序（不再附 musl 加载器和运行库），随模块更新
- 透明代理：tc eBPF + `bpf_sk_assign`（`bin/kited`），可选 IPv6、热点 / USB 共享代理、按应用分流（见下文「数据面」）；从 r8-fix29 起这是唯一的数据面，iptables TPROXY 数据面已移除
- 面板：`http://127.0.0.1:9091/`，界面仿 FlClash（仪表盘 / 代理 / 配置 / 工具，手机底部导航、宽屏侧边栏，跟随系统深浅色），源码在 `panel/`（Preact + Vite + TypeScript），CI 构建进模块
- 数据目录：`/data/adb/concord`（升级模块时保留设置、订阅、覆写和密码）

最新版本见 [Releases](https://github.com/koko123as/concord-kite/releases)，管理器里也会直接提示更新。

## 安装与第一次使用

1. 在 KernelSU / Magisk / APatch 管理器里刷入 Release 中的 zip。安装时会生成面板密码。
2. 关闭系统设置里的「私人 DNS」。
3. 打开面板：在管理器里点模块的 WebUI，选「在这里打开面板」或「在浏览器打开」，都会自动登录。也可以在 root 终端运行：
   ```sh
   /data/adb/concord/bin/concordd service panel   # 浏览器打开已登录的面板
   /data/adb/concord/bin/concordd service token   # 只显示密码
   ```
4. 还没有订阅时核心以直连模式运行（管理器里点 ▶ 启动，或重启手机自动启动）。到「配置」页添加订阅（URL 或粘贴 YAML），设为当前即可生效。

## 功能

### 配置（订阅）
- 多个配置，点卡片切换，热重载不断网；显示流量、到期时间，可按小时自动更新。
- 两种模式：
  - **完整配置**：用订阅自己的分组、规则和规则集。
  - **仅节点**：只取节点，用模块自带规则（局域网 / GEOSITE cn / GEOIP CN 直连，其余走代理）。
- 端口、控制器、入站等由模块强制，订阅改不动；订阅 DNS 可选用，核心拒绝时自动退回内置 DNS。
- 核心解析不了的节点自动跳过并提示，整份订阅不会因此失败。
- https 订阅默认校验证书（系统证书库），域名经 DoH 解析。订阅和远程覆写脚本由 concordd 降权下载（不以 root 运行，单个订阅最大 20 MB，有超时）；核心运行时直连失败会再经核心试一次。终端：`/data/adb/concord/bin/concordd profile list|update ID|update-all|...`。

### 覆写
- **覆写规则**：每个配置单独的自定义规则，插在最前面。
- **覆写脚本**：写法同 FlClash，`const main = (config) => { …; return config }`，可填代码或远程地址（随订阅更新）。用随包的 QuickJS 以低权限（uid 9999）运行，有 15 秒超时和内存上限；脚本出错只跳过脚本，配置照常应用。
- 全局选项：日志级别、IPv6、嗅探、是否使用订阅 DNS。

### 修订记录与回滚
核心每次接受的配置保留最近 10 份，「配置」页可一键回滚。核心拒绝新配置时自动保留正在运行的那份。

### 网络
- **IPv6**：默认只代理 IPv4，应用的 IPv6 被快速拒绝并回落 IPv4。可开「IPv6 透明代理」；VoLTE（uid 1000-1001）和 464XLAT 不经过。
- **无 IPv6 网络也走 IPv6（实验）**：kited 建一块 dummy 网卡 `concord6`，带一个假 IPv6 地址，在没有 IPv6 的网络的路由表里加一条经它出去的 IPv6 默认路由，让应用的 IPv6 经节点出去；直连的 IPv6 会立刻失败退回 IPv4。不改真实网卡。「IPv6 优先级」（`FAKE6_PREFER`）选假地址的类型：**优先 IPv4**（默认，`fd00:c0c0::1`，ULA）时同时有 IPv4 和 IPv6 的网站走 IPv4（RFC 6724：ULA 源地址比不过 IPv4），只有 IPv6 的网站才走虚拟 IPv6；**优先 IPv6**（`2001:db8:c0c0::1`）时应用优先用 IPv6。出口只有 IPv6 的 VPS 节点两种都能用：核心拿到的是域名（嗅探开着时取自 TLS SNI / HTTP Host / QUIC），由节点去解析和连接。面板「网络」页可看虚拟 IPv6 的状态（是否生效、假地址、哪些网络带假默认路由、计数）。
- **应用分流**：「选中的不走代理」或「只代理选中的」，在「工具 → 访问控制」里选（黑名单模式 / 白名单模式，带应用图标和包名），保存后立即生效，不重启核心。
- **热点 / USB 共享**：共享出去的设备也走代理。
- 可选劫持系统 DNS（53 端口转给核心 fake-ip DNS）。

### 数据面：eBPF
从 r8-fix29 起只有 eBPF 数据面（iptables TPROXY 数据面、`tproxy.sh` / `dataplane.sh` / `v6fake.sh` 已删除）。随包的 `bin/kited`（来自 `native/kited`，CI 构建的静态 aarch64 musl 程序）在上行网卡 tc egress 把本机 TCP/UDP 重定向到 lo，再在 lo ingress 用 `bpf_sk_assign()` 交给核心的 TProxy 监听（7893）。应用分流、热点 / USB 共享、IPv6 透明代理、「无 IPv6 网络也走 IPv6」见下文「可选功能」。

从旧版本升级：`settings.ini` 里留下的 `DATAPLANE`（包括 `DATAPLANE=iptables`）安装时删除、运行时忽略，一律走 eBPF；旧版本留下的 iptables 规则（`CONCORD_*` 链、`ip rule … table 2024 pref 8000/8001`）和旧 `v6fake.sh` 的假地址 / 改过的 `disable_ipv6`、`accept_ra` 在下一次启动或停止时清理一次。r8-fix30 起面板里的「数据面」选项已删除（API 仍接受旧面板发来的 `DATAPLANE` 并提示已忽略）。

**内核要求**：Linux 5.7+（`bpf_sk_assign`），实际上是 Android GKI 5.10 / 5.15 / 6.1 / 6.6；4.19 / 5.4 内核过不了 verifier。需要 clsact（`CONFIG_NET_SCH_INGRESS`、`CONFIG_NET_CLS_BPF`），root 管理器的 su 允许加载 BPF。

**启动检查**：每次启动先跑 `kited probe`（加载并校验 eBPF 程序、试建 lo 的 clsact、检查 tc 优先级与 fwmark 位是否被占用），再检查其他透明代理（启用且在运行的 NetProxy、box_for_root / box_for_magisk，别人的 TPROXY 规则，指向 `local default dev lo` 的别人的 fwmark 策略路由）。任何一项不通过模块就拒绝启动，原因写进面板提示、`run/last_error` 和 `run/service.log`（没有可退回的数据面）。

**挂哪些网卡**：所有处于 up 状态、能走 IP 的网卡（WiFi `wlan*`、移动数据 `rmnet_data*` / `ccmni*`、`eth*`、纯 IPv6 移动网 464XLAT 的 `v4-*`）都挂上，不只是当前默认网络，也不等路由出现。WiFi 和流量同时在线、按应用的默认网络、应用绑定网络、厂商双通道加速、切网后旧网络的过渡期，流量都会经过已经挂好的网卡。排除 lo、VPN（`tun*`）、IMS、dummy（kited 自己的 `concord6` 单独挂）、热点 / USB 共享下游（开了热点代理时 `HOTSPOT_IFACES` 里的网卡挂 ingress，不当上行）、modem 底层设备（`rmnet_ipa*`）。

**生命周期**：`kited` 由 `concordd ebpf` 的小看守（`concordd ebpf run`）拉起，看守读 kited 的事件（不轮询）：
- 网卡挂不上时 kited 按 1/2/4/8/16/30 秒退避重试，`kited status` 标 `STALE`，原因写进 `run/last_error`；30 秒还不行就在进程内重新加载、重挂一遍；再过 30 秒仍不行就以退出码 9 退出，看守立刻重启它（10 分钟内超过 3 次后不再让它退出，保持重试，已挂上的网卡照常接管）。lo 的过滤器丢了同样每次重试。自己挂载产生的 tc 事件会被忽略，不会再刷屏循环。
- 默认网络变化（包括同一个 `wlan0` 换了 WiFi）时，看守通过 Clash API 关闭核心的旧连接（`DELETE /connections`）并清空 DNS 缓存（`POST /cache/dns/flush`），应用马上在新网络上重连。
- kited 意外退出按 2/5/15/60 秒退避重启，重启时不要求核心已在监听；10 分钟内超过 `WATCHDOG_MAX` 次，或遇到内核不支持 / 权限不足（退出码 4/6）才停止，停止时写 `run/last_error` 并执行 `kited down`。
- `FAIL_MODE=closed`：kited 重启期间、停止之后，用 iptables（filter OUTPUT 的 `CONCORD_EB_FC`）拒绝本该被接管的 IPv4，某张网卡挂不上时只拒绝这张网卡，不直连；kited 恢复接管后自动撤掉。`FAIL_MODE=open`（默认）保持原来的直连兜底。
- kited.log 运行中超过 512 KB 会裁剪，重复的错误一分钟最多记一次，时间用手机本地时区。

核心停止、看守在核心崩溃时撤规则（`FAIL_MODE=open`）时执行 `kited down`；`FAIL_MODE=closed` 时保留 eBPF（核心不在时应用断网、不泄漏）。`kited down` 只删除自己的 tc filter（按程序名）、ip rule、路由、sysctl、pin 和假 IPv6 的 dummy 网卡（连同地址和路由，按 `state.json` 记录），不删 clsact qdisc；运行中每次网络事件都对照内核里实际的 filter，被删掉的会重新挂上。

**取值**（都在 `settings.ini`）：TProxy 端口 `TPROXY_PORT=7893`；核心豁免 mark `ROUTING_MARK=0x2000000`（核心 routing-mark `0x2020000`），另把核心 gid 3005 的包在 mangle OUTPUT 打上同一 mark 作为第二道豁免（tc 看不到 gid）；kited 同时看包的 `skb->mark` 和所属 socket 的 SO_MARK（有的手机在 mangle POSTROUTING 等处会改写流量接口上的 `skb->mark`，socket 的 mark 不会被改；只靠 socket mark 拦下的包计入 `bypass_sk_mark`）；eBPF 引流 mark `EBPF_STEER_MARK=0x10000000`（不与热点 TPROXY 兜底的 `0x1000000`、其他模块常用的 `0x4000000`、应用分流链的 `0x8000000` 及 Android netd 的低位重叠）；路由表 / 优先级 `2026` / `7990`；tc 优先级 `EBPF_TC_PRIO=1`（被别人占用时拒绝启动，不和别人共用）。

**可选功能**。每项都是单独的 eBPF 程序（假 IPv6 是 kited 的一部分）：某项被内核（verifier）拒绝时只关掉这一项、改用下面写的兜底，其余照常；没开的功能不加载、不挂载，行为和以前完全一样。`kited status` 的 `feature …` 行、`concordd ebpf status` 和面板首页提示会显示每项是 active / inactive / failed。
- **应用分流**（`APP_MODE` + 名单，所有安卓用户，uid = 用户×100000 + appId）：上行 tc egress 程序 `_u` 用 `bpf_get_socket_uid()` 查 uid 表；DNS 劫持的 nat 链、IPv6 快速拒绝链、`FAIL_MODE=closed` 的拦截链也套同一份名单（被排除的应用 DNS 走系统、IPv6 直连、不被拦截）。名单每次 kited 启动时重新解析，kited 发现 uid 文件变化会重新加载。root（uid 0）不特殊处理。兜底：程序被拒绝时，被排除的应用在 mangle OUTPUT（`CONCORD_EB_APP`）打上核心 mark 让 kited 放过（rmnet 上包 mark 可能被厂商改写，不如 eBPF 可靠）。计数 `bypass_uid`。
- **热点 / USB 共享**（`PROXY_HOTSPOT=1`，`HOTSPOT_IFACES`，`+` 表示前缀）：在下游网卡的 tc **ingress** 挂 `kited_dn_*`，客户端的 TCP/UDP 在被转发之前打上引流 mark（iif 不限的 `ip rule … lookup 2026`）并 `bpf_sk_assign()` 给核心；发往本机 / 保留网段 / 53 端口的放行（`DNS_HIJACK=1` 时 53 由 nat PREROUTING 转 1153）。是当前默认网络的网卡不会当下游。核心停了时客户端收到 RST，不直连。兜底：程序被拒绝时只给下游网卡加 iptables TPROXY（`CONCORD_EB_SHARE`）。计数 `dn_seen` / `dn_assigned` / `dn_no_listener` / `dn_bypass`。
- **IPv6 透明代理**（`IPV6_TPROXY=1`）：上行程序 `_u6` 和 `kited_lo_ingress6` 处理 IPv6（扩展头最多 4 层，分片放行），`ip -6 rule fwmark 0x10000000 iif lo lookup 2026` + `local ::/0 dev lo`。放行 fe80::/10、ff00::/8、fc00::/7、2001:db8::/32、100::/64、::/96、::ffff:0:0/96、本机地址；`64:ff9b::/96`（NAT64）**导入核心**。uid 1000/1001（VoLTE）和 1029（clatd）的 IPv6 不导；clat 翻译出来的包（属于 IPv4 socket）不导。核心必须在 `[::]:7893` 监听（核心开 IPv6）；没监听或程序被拒绝时 IPv6 按快速拒绝处理（不直连）。kited 报 IPv6 active 后看守才撤掉快速拒绝链。开了热点时客户端的 IPv6 也由 `kited_dn_*6` 接管。计数 `seen6` / `redirected6` / `assigned6` / `no_listener6` / `bypass_clat` / `bypass_frag6`。
- **无 IPv6 网络也走 IPv6**（`IPV6_FAKE=1`，需要 IPv6 透明代理，kited `--fake6`，功能名 `fake6`）：kited 自己用 netlink 建 dummy 网卡 `concord6`（up，假地址 `/128 nodad`：`FAKE6_PREFER=ipv4` 为 `fd00:c0c0::1`，`ipv6` 为 `2001:db8:c0c0::1`，`FAKE6` 可手填；地址记在 state.json 和 `run/v6fake.addr`，拆除时按记录的地址删；只改这块网卡自己的 `disable_ipv6` / `accept_ra` / `accept_dad`），在每个上行网络（kited 接管的网卡里带 IPv4 默认路由的那张路由表，即 netd 的每网络表）里、该网络没有真实全局 IPv6（网卡上没有 2000::/3 地址、表里没有别的 IPv6 默认路由；`v4-X` 看 `X`）时加 `default dev concord6 src <假地址> metric 4096`。按 netlink 事件同步（和网卡同一套去抖），网络有了真实 IPv6 或消失就删路由；kited 的 IPv6 不 active 时不加。`concord6` 的 egress 挂同一个上行程序：伪造源地址的 IPv6 照常导入核心，没导的死在 dummy 里（计数 `fake6_drop`）。看守在 kited 报 `fake6` active 时加 `CONCORD_EB_V6FAKE`（只做快速拒绝：核心、routing-mark、uid 1000-1001/1029、被排除的应用、保留目的地址、DNS），应用立刻回落 IPv4。不再改真实网卡的 `disable_ipv6` / `accept_ra`，不再有 5 秒轮询的 `v6fake.sh`。内核没有 dummy（`CONFIG_DUMMY`）时 `fake6` 报 failed 并写明原因，不伪造 IPv6，也不改真实网卡；`kited probe --fake6` 会试建一块 dummy 网卡检查。kited 退出时删掉 dummy 网卡（连同地址和路由），短暂重启期间由快速拒绝链兜底。

**其他限制**：
- 没开 IPv6 透明代理时 IPv6 按「快速拒绝 IPv6」处理；快速拒绝时 IPv6 的 DNS（53 端口）放行，NAT64 地址不放行（应用回落 IPv4 后经 `v4-*` 进核心）。
- 排查：`/data/adb/concord/bin/concordd ebpf diag`（kited 状态与各功能状态、想挂 / 已挂 / 没挂上的网卡、下游网卡的 ingress filter、当前默认网络和网关、ip / ip -6 rule、默认路由、tc filter、IPv6 链、kited 事件和 kited.log）。
- 劫持系统 DNS（`DNS_HIJACK=1`）仍然用 iptables nat 规则把 53 转到 1153；关闭时 53 直连（kited 不碰 53）。
- IPv4 / IPv6 分片直连；私有 DNS（DoT 853）按普通 TCP 代理。
- Linux 6.6.0–6.6.46：LPM trie map 在开了 UBSAN/FORTIFY 的构建上有已知缺陷，kited 的 IPv4 目的绕过表是 LPM（从第一版起就是），新功能没有再用 LPM；`kited probe` 在这些内核上给出警告。

排查：`/data/adb/concord/bin/concordd ebpf status`（含 `kited status` 的计数器），`run/kited.log`，`/data/adb/concord/bin/concordd service diag`。

### 常驻进程 concordd（r8-fix30）
`bin/concordd`（`native/concordd`，Rust，只依赖 std + libc，CI 构建的静态 aarch64 musl 程序）一个进程负责三件事，kited 不变：
- 面板：直接提供 `run/ui` 和面板 API（127.0.0.1:9091，`/cgi-bin/api` 接口、密码 / Host / Origin 校验、返回的 JSON 与以前的 CGI 相同），读操作不再每个请求起一个 shell；启动 / 停止 / 应用等改动以子进程运行 `concordd service ...` 并持有状态锁（到时整组终止）。`index.html`、`sw.js`、`registerSW.js`、manifest 带 `Cache-Control: no-cache`，旧的离线缓存不会再把旧面板钉住。
- 看守：核心是 concordd 的子进程，阻塞等待它退出（不轮询）；意外退出时 `FAIL_MODE=open` 先撤掉 eBPF 数据面保持联网，再按 2/5/15/60 秒退避重启，10 分钟内超过 `WATCHDOG_MAX` 次就停止并写 `last_error`。concordd 重启后会接管仍在运行的核心（pidfd）。concordd 自己被杀（lmkd、崩溃）后不再自动拉起（r9 的看门进程 `concordd guard` 已撤回），面板、看守和自动更新停到下次 `concordd web start` / `service start` 或重启手机，核心不受影响。
- 自动更新：按每个订阅的更新间隔和 Geo 数据的周期算出下一次的时间，定时器到点才醒（CLOCK_BOOTTIME，手机休眠也算时间），面板改了设置或配置会重新计算；失败 30 分钟后重试。
`bin/concordd` 缺失时日志和面板提示里写明，核心不受看守地运行，面板不可用。

### 状态锁
启动 / 停止 / 重启 / 应用 / 重载 / 回滚、Geo 更新、KernelSU 动作按钮、concordd 的面板改动 / 看守重启 / 自动更新共用一把锁（`run/api.lock`）。持锁者通过环境变量 `CONCORD_LOCKED` 把锁传给它调用的脚本（避免自己等自己）；看守和自动更新只尝试拿锁，拿不到就稍后再试。kited 事件触发的连接重置不拿锁。

### 稳定与省电
- 自动测速组按需测速（`lazy`），间隔不短于设定值；放宽 TCP 保活。
- 配置生成（`concordd gen`，Rust，YAML 由 saphyr-parser 解析）按结构处理 YAML（锚点 / 合并键按语义展开，不转换日期），生成的 `run/profile.gen.yaml` 是 JSON 格式（YAML 的子集，核心直接读取）；覆写脚本仍在自带 QuickJS 上运行，以 JSON 收发配置。

### 更新
- 模块：管理器里直接更新，或面板「工具 → 更新」升级模块（下载后核对 sha256 再调管理器安装，重启生效）。
- 核心：随模块更新（上游固定提交 + 本仓库补丁构建，见「核心的源码」）。上游官方 Release 是动态链接、不带 eBPF 的，不能替换模块的核心，`concordd update core` 会拒绝并说明原因，面板不再提供升级核心。
- 检查更新 / 升级默认直连 GitHub；「工具 → 更新 → 检查更新 / 升级经核心」打开后，核心运行时经核心的本机入站（按规则和所选节点）访问。终端：`/data/adb/concord/bin/concordd update check|module|core`。
- Geo 数据：默认每 24 小时从 MetaCubeX meta-rules-dat 更新，核对 sha256 后替换并重载。

## 命令

```sh
/data/adb/concord/bin/concordd service start|stop|restart|status|apply|reload|rollback TS|revisions|diag|token|panel
/data/adb/concord/bin/concordd web start|stop|restart|status
/data/adb/concord/bin/concordd ebpf status|check|diag
```

- `apply`：重新生成配置并热重载。
- 以前的 `sh /data/adb/concord/scripts/concord.sh <命令>`、`web.sh` 和 `ebpf.sh` 已删除（`scripts/` 里只剩数据文件），用法和输出相同，只是入口改为 `bin/concordd service <命令>` / `bin/concordd web <命令>` / `bin/concordd ebpf <命令>`。
- `diag`：写 `/sdcard/concord-diag.txt`（已去掉订阅地址和密码），反馈问题时附上。

## 端口与路径

| 用途 | 值 |
| --- | --- |
| TProxy | 7893 |
| DNS | 1153 |
| 控制器 | 127.0.0.1:9090（secret 为面板密码） |
| 面板 | 127.0.0.1:9091 |
| 核心 gid / routing-mark | 3005 / 33685504 |

- 设置：`settings.ini`（大部分可在面板「工具」的 网络 / DNS / 访问控制 / 覆写 / 常规 / 更新 里改）；所有设置项的类型、默认值、校验和保留地址段统一定义在 `scripts/settings.def`，安装时按 `SETTINGS_SCHEMA` 迁移。settings.ini 只由 concordd 读：同一个键写了多次时第一个生效（开机自启的 `AUTO_START` / `WEB_AUTO_START` 也是；以前开机脚本 source 它时最后一个生效）
- 配置：`profiles/<id>/`，当前配置 `profiles/current`
- 生成的配置：`run/profile.gen.yaml`；核心最后接受的：`run/profile.good.yaml`
- 日志：`run/service.log`、`run/concord.log`、`run/web.log`（concordd）

## 兼容性

- arm64 Android；在 Android 16、内核 5.15、KernelSU 上日常使用。
- 设备上的 Shell 只剩模块管理器的四个入口（`customize.sh`、`service.sh`、`action.sh`、`uninstall.sh`，只调 `bin/concordd install|boot|service action|uninstall`），兼容 mksh 和 busybox sh；不依赖系统 curl、xt_addrtype。
- 数据面（eBPF）：内核 5.7+（GKI 5.10+），更老的内核上模块拒绝启动；未在所有机型验证。
- 开机自启需要 root 管理器开机即生效；临时 root 需提权后手动启动。

## 发布

修改 `module.prop` 的 version / versionCode 和 `update.json`，推送与版本后缀相同的标签（`r9`、`r9-fixN`；versionCode `r9`=900、`r9-fixN`=900+N，必须递增）。工作流会从源码构建 concord 核心（`tools/core.lock` + `native/core-patches`，`cargo xtask build-core`）、`native/core-ebpf`、`native/kited`（过渡期）和 `native/concordd`（静态 aarch64 musl，含格式检查和单元测试），按 `tools/bins.lock` 用 `cargo xtask fetch-bins` 下载并核对固定版本的 curl、qjs（sha256，不再提交到仓库），对四个入口脚本做 dash / mksh / busybox 语法检查并用三种 sh 跑入口测试（`tests/entries.sh`），从源码构建面板（`cargo xtask build-panel`，Node 版本固定），在 arm64 上用打包的 concordd 跑 cargo 集成测试（`native/concordd/tests/`：配置生成的金标准用例、订阅、Geo、启停、面板 API 契约、状态锁、设置定义与迁移、数据面、concordd 看守与自动更新、面板包静态检查、headless Chromium 面板端到端），打包并发布 Release。PR 也会跑同样的构建和测试（不发布）。

## 致谢与许可

- [Concord](https://github.com/concord-net/concord) 核心（GPL-3.0-or-later）

### 核心的源码（GPL）
模块里的 `bin/concord` 不是上游的发布物，而是本仓库构建的：**核心 = 上游 concord-net/concord 在 `tools/core.lock` 固定的提交 + 本仓库 `native/core-patches/*.patch` + 补丁引入的 `native/core-ebpf`**，由 `cargo xtask build-core` 编成静态 aarch64 musl（`CORE_FEATURES=ebpf`；不含 Tailscale）。`bin/concord.tag` 写的版本名（如 `v0.1.1+3-main.7305c41`）带上游提交的前 7 位。

每个发布物（Release 里的模块 zip）都附这份 README 作为源码说明：对应的完整源码是本仓库同名 tag（`r9-fixN`）下的 `tools/core.lock`、`native/core-patches/`、`native/core-ebpf/` 和上游仓库的那个提交；按 `native/core-patches/README.md` 用 `cargo xtask build-core` 可以重新构建。核心以 GPL-3.0-or-later 分发，补丁与 `native/core-ebpf` 同样是 GPL-3.0-or-later。
- 面板界面参考 [FlClash](https://github.com/concord-net/FlClash) 的布局和默认配色（代码和图标为本仓库自写）；用到 [Preact](https://preactjs.com)（MIT）
- [QuickJS-ng](https://github.com/quickjs-ng/quickjs)、[saphyr-parser](https://github.com/saphyr-rs/saphyr)、curl
- Geo 数据来自 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)
