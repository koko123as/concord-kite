# 真机验证清单（handoff 第六节第 6 条）：可执行的 adb / su 命令

> 2026-12-30 起草（对照代理，未在真机上跑过；所有「期望」都是推断，跑完把实际结果填进 §9 的记录表）。
> 优先项：§1a 默认接口（FRA_FWMASK 修复，0667b72），先跑。
> 对应 6 项：① SELinux 是否允许 `unshare(CLONE_NEWNET)` 与建 veth / netkit；② netd 占用 cgroup 钩子；③ `kill -9` 后重启回收；
> ④ 切网与热点开关后 TCP/UDP；⑤ 多用户 / 工作资料 uid；⑥ DNS 三种模式抓包；⑦ 首次升级清理 r9 遗留。
>
> 前提：
> - 一台已 root 的 arm64 Android（Magisk / KernelSU / APatch 任一），USB 调试已开，`adb devices` 可见；主机有 bash 与 `adb`。
> - 第 ①②⑦ 项可在**任何版本**的模块上跑（只读 / 只建临时网卡）；第 ③④⑤⑥ 项要求装的是 eBPF 数据面已接入核心的构建
>   （`docs/next-gaps/03-b1bcd-wiring-checklist.md` 第 4 节第 3 步之后），否则 `concord tools ebpf status --json` 不存在、没有 TC 挂载可查。
> - 可选工具（Android 不自带，按需推到 `/data/local/tmp`，静态 arm64）：`tcpdump`（第 ⑥ 项必需）、`bpftool`（第 ② 项更精确）。
>   busybox 用 root 管理器自带的：Magisk `/data/adb/magisk/busybox`，KernelSU `/data/adb/ksu/bin/busybox`，APatch `/data/adb/ap/bin/busybox`。
> - 路径与端口照模块现状（确认，读 `native/concordd/src/{paths,settings,web,gen}.rs`）：数据目录 `/data/adb/concord`，核心
>   `/data/adb/concord/bin/concord`，宿主 `/data/adb/concord/bin/concordd`，设置 `/data/adb/concord/settings.ini`，控制器
>   `127.0.0.1:${CONTROLLER_PORT:-9090}`，密钥 `/data/adb/concord/token` 首行，面板 `WEB_PORT` 默认 9091，核心日志 `run/concord.log`，
>   服务日志 `run/service.log`，模块目录 `/data/adb/modules/concord_tproxy`。
> - 硬规则提醒：本清单里的 `ip` / `tc` / `iptables` 命令只用于**人工检查**，不得写进模块（设备 Shell 只有 4 个入口脚本、concordd 不执行 ip/iptables/tc）。

## 0. 主机侧辅助函数（先在主机 bash 里粘贴）

```bash
LOG=ck-device-check-$(date +%Y%m%d-%H%M%S).log
# 把 here-doc 当作 root 脚本在手机上跑，输出同时记到 $LOG
dev() {
  local tmp; tmp=$(mktemp)
  cat > "$tmp"
  adb push "$tmp" /data/local/tmp/ck-step.sh >/dev/null && rm -f "$tmp"
  echo "===== $(date '+%F %T') $1" | tee -a "$LOG"
  adb shell su -c 'sh /data/local/tmp/ck-step.sh' 2>&1 | tee -a "$LOG"
}
```

手机侧公共变量（每段脚本开头都 source 一次）：

```bash
dev "common vars" <<'EOF'
cat > /data/local/tmp/ck-env.sh <<'ENV'
C=/data/adb/concord
CORE=$C/bin/concord
CDD=$C/bin/concordd
INI=$C/settings.ini
CTRL=$(sed -n 's/^CONTROLLER_PORT="\{0,1\}\([0-9]*\).*/\1/p' $INI); CTRL=${CTRL:-9090}
TOKEN=$(head -n1 $C/token 2>/dev/null)
for b in /data/adb/magisk/busybox /data/adb/ksu/bin/busybox /data/adb/ap/bin/busybox; do [ -x $b ] && BB=$b && break; done
CURL=$C/bin/curl; [ -x $CURL ] || CURL=curl
api() { $CURL -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$CTRL$1"; }
defif() { ip route get 1.1.1.1 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p'; }
# 第 4 节用：数据面在内核与路由里留下的一切
snap() {
  IF=$(defif); echo "## tc $IF";      tc filter show dev $IF ingress 2>&1; tc filter show dev $IF egress 2>&1
  for i in concord6 $(sed -n 's/^EBPF_SHARED_INTERFACE="\{0,1\}\([^"]*\).*/\1/p' $INI); do
    echo "## tc $i"; tc filter show dev $i ingress 2>&1; tc filter show dev $i egress 2>&1; done
  echo "## links";  ip -o link | grep -Ei 'veth|netkit|concord|sb_' 
  echo "## rules";  ip rule; ip -6 rule
  echo "## routes"; ip route show table all | grep -vE ' table (local|main) ' | head -n 40
  ip -6 route show table all | grep -vE ' table (local|main) ' | head -n 40
  echo "## bpffs";  ls -R /sys/fs/bpf 2>/dev/null | grep -Ei 'concord|kite|sb_' | head -n 40
  echo "## route_localnet"; for f in /proc/sys/net/ipv4/conf/*/route_localnet; do v=$(cat $f); [ "$v" != 0 ] && echo "$f=$v"; done
}
ENV
. /data/local/tmp/ck-env.sh; echo "CTRL=$CTRL BB=$BB CURL=$CURL defif=$(defif)"
EOF
```

## 1. 环境采集（每台机先跑一次，结果贴进记录表）

```bash
dev "env" <<'EOF'
. /data/local/tmp/ck-env.sh
getprop ro.product.model; getprop ro.build.version.release; getprop ro.build.version.sdk
getprop ro.build.version.security_patch; uname -a
echo "selinux=$(getenforce)  su-context=$(cat /proc/self/attr/current)"
magisk -v 2>/dev/null; ksud -V 2>/dev/null; apd -V 2>/dev/null
cat /data/adb/modules/concord_tproxy/module.prop 2>/dev/null | grep -E '^(version|versionCode)='
$CDD version 2>/dev/null; cat $C/bin/concord.tag 2>/dev/null
grep -E ' (cgroup2|bpf) ' /proc/mounts
ls -l /sys/kernel/btf/vmlinux 2>&1
[ -r /proc/config.gz ] && zcat /proc/config.gz | grep -E '^CONFIG_(BPF_SYSCALL|BPF_JIT|CGROUP_BPF|NET_CLS_BPF|NET_ACT_BPF|NET_SCH_INGRESS|VETH|NETKIT|NET_NS|BPF_EVENTS|DEBUG_INFO_BTF|BPF_LSM)='
pid=$(pidof concord); [ -n "$pid" ] && echo "core pid=$pid context=$(cat /proc/$pid/attr/current) uid=$(stat -c %u /proc/$pid)"
[ -x $CORE ] && $CORE tools ebpf status --json 2>&1 | head -c 4000; echo
EOF
```

## 1a. 优先项：FRA_FWMASK 修复后的默认接口（Android 规则表）

**先于第 2–8 节跑。** feat/netproxy-align@0667b72（Q-J）把 `native/core-ebpf/probe/src/default_iface.rs` 的 `FRA_FWMASK` 从 11
（实为 `FRA_FLOW`）改成 16（sagernet/netlink @b006b90 `nl/syscall.go`、linux `fib_rules.h`，确认）。修复前，Android 分支
（sing-tun `monitor_android.go::checkUpdate`：取第一条掩码为 `0xffff` 的规则所指的表，再取该表第一条路由）永远读不到 netd 的
`fwmark 0x0/0xffff` 规则 → 每次都是 ErrNoRoute（推断：真机上 eBPF 监听器自有的默认接口监视器一直拿不到默认接口，TC local
路径停在「waiting for default interface」）。本节确认修复后能拿到、且与系统默认网络一致；第 ③④⑥ 项都依赖它。
只对包含 0667b72 的构建有意义（`$CORE` 的版本串 / `concord.tag` 记进记录表）；装修复前的构建跑一次可作对照。

```bash
dev "default interface (FRA_FWMASK)" <<'EOF2'
. /data/local/tmp/ck-env.sh
echo "--- 1a.1 netd 的默认网络规则（期望恰有一条 fwmark 0x0/0xffff ... lookup <表>）"
ip rule | grep -E 'fwmark 0x0/0xffff'; ip -6 rule | grep -E 'fwmark 0x0/0xffff'
T4=$(ip rule | sed -n 's/.*fwmark 0x0\/0xffff.* lookup \([^ ]*\).*/\1/p' | head -n1)
T6=$(ip -6 rule | sed -n 's/.*fwmark 0x0\/0xffff.* lookup \([^ ]*\).*/\1/p' | head -n1)
echo "v4 table=$T4 v6 table=$T6"
echo "--- 1a.2 该表的第一条路由（monitor_android.go 取 routes[0].LinkIndex）"
[ -n "$T4" ] && ip route show table "$T4" | head -n 3
[ -n "$T6" ] && ip -6 route show table "$T6" | head -n 3
echo "--- 1a.3 VPN 的 0x20000 UID 规则（应被跳过，overrideAndroidVPN 关）"
ip rule | grep -E 'fwmark 0x0/0x20000|uidrange' | head -n 5
echo "--- 1a.4 对照：系统视角的默认接口"
echo "defif(route get)=$(defif)"; dumpsys connectivity 2>/dev/null | grep -m3 -E 'Active default network|InterfaceName'
echo "--- 1a.5 核心视角（default_interface 字段 / 事件）"
grep -E 'tc_local_(waiting|restored)|waiting for default interface|check interface' $C/run/concord.log | tail -n 20
[ -x $CORE ] && $CORE tools ebpf status --json 2>&1 | tr ',' '\n' | grep -iE 'default_interface|interface"' | head -n 20
echo "--- 1a.6 local TC 过滤器应挂在该接口上"
IF=$(defif); tc filter show dev $IF ingress 2>&1 | head -n 10; tc filter show dev $IF egress 2>&1 | head -n 10
EOF2
```

可选（不经核心，直接跑查找本身）：主机上交叉编译 probe 的单测二进制，推到手机跑被忽略的 `live_default_interface`：

```bash
cargo test -p core-ebpf-probe --target aarch64-unknown-linux-musl --no-run -j1   # 输出末行给出测试二进制路径
adb push <测试二进制> /data/local/tmp/ck-probe-test
adb shell su -c '/data/local/tmp/ck-probe-test --ignored --nocapture live_default_interface'   # 打印 default interface: "<名字>"
```

期望（推断）：1a.1 有 netd 规则且表号（如 1021 / `wlan0` 表）非空；1a.2 第一条路由的 `dev` 与 1a.4 的 `defif` 相同；
1a.5 启动后出现 `tc_local_restored` 且 `default_interface` 为该接口，之后没有持续的 `tc_local_waiting`；1a.6 该接口上有本模块的
TC 过滤器；可选测试打印同一名字。再切一次网（第 5 节 `svc wifi disable` / `enable`），每次切换后重跑本段，`default_interface`
应跟着变（wlan0 ↔ rmnet_data*）。若 1a.1 有规则而核心仍 `tc_local_waiting`，记录 `ip rule`、`ip route show table <表>` 全文
与 `concord.log` 里的 `check interface` 行——那就是修复没生效或还有别的解码差异。

## 2. 第 ① 项：SELinux 下 `unshare(CLONE_NEWNET)`、veth、netkit

socket_assign 依赖它们（`config/src/kernel_probe.rs` 第 764 行文案：需要 `CONFIG_NET_NS`、`CONFIG_VETH`、unshare/setns 的
`CAP_SYS_ADMIN`、veth/路由的 `CAP_NET_ADMIN`，启动时验证，确认）。在 su 的上下文里跑；若第 1 节显示核心进程上下文与 su 上下文不同，
第 2.4 步用核心的上下文复测。

```bash
dev "unshare/veth/netkit" <<'EOF'
. /data/local/tmp/ck-env.sh
dmesg -c >/dev/null 2>&1   # 清空，便于只看本次的 avc
echo "--- 2.1 unshare -n"
unshare -n sh -c 'echo inside-netns; ip -o link' ; echo "rc=$?"
echo "--- 2.2 veth in init netns"
ip link add ck_v0 type veth peer name ck_v1; echo "rc=$?"
ip -o link show ck_v0; ip link del ck_v0 2>/dev/null
echo "--- 2.3 veth peer moved into a new netns (what the TC delivery path does)"
unshare -n sleep 20 & P=$!; sleep 1
ip link add ck_v0 type veth peer name ck_v1 && ip link set ck_v1 netns $P; echo "move rc=$?"
nsenter -t $P -n ip -o link; echo "nsenter rc=$?"
ip link del ck_v0 2>/dev/null; kill $P 2>/dev/null
echo "--- 2.4 netkit (kernel >= 6.7 and an iproute2 that knows it)"
ip link add ck_nk0 type netkit 2>&1; echo "rc=$?"; ip link del ck_nk0 2>/dev/null
echo "--- avc denials"
dmesg | grep -i 'avc: *denied' | tail -n 30
logcat -d -b all 2>/dev/null | grep -i 'avc: *denied' | grep -Ei 'unshare|netns|veth|netkit|sys_admin|net_admin|bpf' | tail -n 30
EOF
```

期望（推断）：2.1 只看到 `lo`；2.2 / 2.3 rc=0，nsenter 里看到 `ck_v1`；2.4 在 6.1 / 6.6 GKI 上报 `Unknown device type` 或 `Operation not supported`
（netkit 不是必需，`kernel_probe.rs` 写明「no netkit, redirect_peer or TCX requirement」）；avc 为空。任一 rc≠0 或出现 avc，记录完整报错与 avc 行。
核心上下文复测（若与 su 不同）：`runcon <核心上下文> unshare -n true`（`runcon` 可能被策略拒绝，拒绝本身也要记录）。

## 3. 第 ② 项：netd 占用的 cgroup 钩子

```bash
dev "netd cgroup hooks" <<'EOF'
. /data/local/tmp/ck-env.sh
CG=$(sed -n 's/^[^ ]* \([^ ]*\) cgroup2 .*/\1/p' /proc/mounts | head -n1); echo "cgroup2 root=$CG"
ls /sys/fs/bpf | head -n 50
ls /sys/fs/bpf/netd_shared 2>/dev/null | grep -E '^prog_' | head -n 40
ls /sys/fs/bpf 2>/dev/null | grep -E '^prog_netd' | head -n 40
BT=/data/local/tmp/bpftool
if [ -x $BT ]; then
  $BT cgroup show "$CG"          # attach type / flags (multi | override) / prog name
  $BT cgroup tree "$CG" | head -n 80
  $BT prog show | grep -E 'cgroup_(skb|sock|sock_addr|sockopt)' | head -n 60
else
  echo "no bpftool: rely on 'concord tools ebpf status --json' below"
fi
[ -x $CORE ] && $CORE tools ebpf status --json --local-data-plane cgroup 2>&1 | head -c 6000; echo
dumpsys netd 2>/dev/null | head -n 40
EOF
```

记录：根 cgroup 上已挂哪些附着类型（`ingress`、`egress`、`sock_create`、`connect4/6`、`sendmsg4/6`、`getsockopt` 等）、各自是 `multi` 还是独占；
本模块 local cgroup 数据面与 self-bypass 用到的附着点是否与之冲突（sing-ebpf `internal/core/cgroup_netd.go` 的替换 / 共存路径即为此准备；03 文档 c.3）。
期望（推断）：Android 12+ 的 netd 在根 cgroup 挂 `cgroup_skb` ingress/egress 与 `cgroup_sock` create，多为 `multi`。

## 4. 第 ③ 项：`kill -9` 后重启的回收

先记基线，再分别对核心与 concordd 做 `kill -9`，比较残留与重启后的重复挂载。

```bash
dev "kill -9 baseline" <<'EOF'
. /data/local/tmp/ck-env.sh
IF=$(defif); echo "default if=$IF"
snap > /data/local/tmp/ck-before.txt 2>&1; cat /data/local/tmp/ck-before.txt
EOF

dev "kill -9 core" <<'EOF'
. /data/local/tmp/ck-env.sh
kill -9 $(pidof concord); sleep 2
echo "--- right after kill (what the kernel keeps)"; pidof concord || echo "core gone"
IF=$(defif); tc filter show dev $IF egress 2>&1 | head -n 20
sleep 20
echo "--- after supervisor restart"; echo "pids: $(pidof concord concordd)"; tail -n 40 $C/run/concord.log
tail -n 20 $C/run/service.log
EOF
```

重启完成后取第二份快照并比较：

```bash
dev "kill -9 compare" <<'EOF'
. /data/local/tmp/ck-env.sh
snap > /data/local/tmp/ck-after.txt 2>&1
diff /data/local/tmp/ck-before.txt /data/local/tmp/ck-after.txt && echo "IDENTICAL"
IF=$(defif); [ -x $CORE ] && $CORE tools ebpf cleanup-tc --interface $IF 2>&1   # 不带 --apply：只列出陈旧过滤器
[ -x $CORE ] && $CORE tools ebpf reclaim 2>&1 | head -n 40   # 会真的回收陈旧资源，所以放在 diff 之后；输出应为空
$CURL -sS -o /dev/null -w 'tcp %{http_code} %{time_total}s\n' https://www.gstatic.com/generate_204
EOF
```

再对宿主做一次：`adb shell su -c 'kill -9 $(pidof concordd)'`，等 `service.sh` 不会自动重拉时用 `adb shell su -c '/data/adb/concord/bin/concordd boot &'`
（或面板 / action 按钮启动），然后重复 baseline 比较。期望（推断）：核心被杀后 TC 过滤器、bpffs 无 pin 的 map 随进程消失或在重启的
`initialize`（`ReclaimRedirectRoutes`、`ReclaimSharedRewriteLocalnet`、`closeTCDataPlane`）里被回收；重启后过滤器数量与基线相同、无重复；
`cleanup-tc` 不列出任何陈旧项；`generate_204` 返回 204。

## 5. 第 ④ 项：切网与热点开关后的 TCP / UDP

每次状态切换后跑同一组探测（TCP：`generate_204`；UDP：busybox `ntpd` 查询 NTP；DNS：busybox `nslookup`），并从控制器
`/connections` 看流是否经核心（有记录 = 被接管）。

```bash
cat > /tmp/ck-probe.sh <<'EOF'
. /data/local/tmp/ck-env.sh
echo "defif=$(defif)"
$CURL -sS -m 10 -o /dev/null -w 'tcp4 %{http_code} %{time_total}s\n' https://www.gstatic.com/generate_204
$CURL -6 -sS -m 10 -o /dev/null -w 'tcp6 %{http_code} %{time_total}s\n' https://www.gstatic.com/generate_204 2>&1
$BB ntpd -n -q -p time.google.com 2>&1 | tail -n 2; echo "udp-ntp rc=$?"
$BB nslookup www.example.com 8.8.8.8 2>&1 | tail -n 3
api /connections | tr '{' '\n' | grep -E '"network":"(tcp|udp)"' | grep -Eo '"(network|type|destinationPort|host|sourceIP)":"[^"]*"' | paste -sd' ' | head -c 1500; echo
EOF
probe() { dev "probe: $1" < /tmp/ck-probe.sh; }

probe "baseline"
adb shell su -c 'svc wifi disable'; sleep 8; probe "wifi off (mobile data)"
adb shell su -c 'svc wifi enable';  sleep 12; probe "wifi back"
adb shell su -c 'svc data disable'; sleep 5; probe "data off"
adb shell su -c 'svc data enable';  sleep 5
adb shell su -c 'cmd connectivity airplane-mode enable';  sleep 5
adb shell su -c 'cmd connectivity airplane-mode disable'; sleep 15; probe "after airplane"
```

热点（shared 路径；新装默认 shared 关，测试前打开并 apply）：

```bash
dev "enable shared for the test" <<'EOF'
. /data/local/tmp/ck-env.sh
cp $INI /data/local/tmp/ck-settings.bak
sed -i 's/^EBPF_SHARED_ENABLED=.*/EBPF_SHARED_ENABLED=1/' $INI
$CDD service apply; sleep 5; $CDD service status
EOF
adb shell su -c 'cmd wifi start-softap ckTest wpa2 ck12345678'; sleep 8   # Android 11+；厂商 ROM 可能需在设置里手动开
probe "hotspot on"
# 另一台设备连 ckTest，在它上面打开 https://www.gstatic.com/generate_204 与任意 UDP 应用（如视频通话 / NTP），然后：
dev "hotspot clients seen by core" <<'EOF'
. /data/local/tmp/ck-env.sh
ip -o addr show | grep -E 'wlan[1-9]|ap0|swlan'
api /connections | tr '{' '\n' | grep -Eo '"sourceIP":"[^"]*"' | sort | uniq -c
EOF
adb shell su -c 'cmd wifi stop-softap'; sleep 5; probe "hotspot off"
dev "restore settings" <<'EOF'
. /data/local/tmp/ck-env.sh
cp /data/local/tmp/ck-settings.bak $INI && $CDD service apply
EOF
```

期望（推断）：每次切换后 30 秒内 tcp4 返回 204、udp-ntp rc=0、`/connections` 有对应流；热点开启后控制器里出现热点网段的 `sourceIP`
（热点接口名需与 `EBPF_SHARED_INTERFACE` 一致，默认 `wlan2`，不一致时记录实际名）；关热点后 local 不受影响。任何一步失败时附上
`tail -n 80 $C/run/concord.log`。

## 6. 第 ⑤ 项：多用户 / 工作资料的 uid

Android uid = userId × 100000 + appId（Android 规则；concordd `apps uids` 的投影是否覆盖所有用户以实测为准，推断）。

```bash
dev "users and uids" <<'EOF'
. /data/local/tmp/ck-env.sh
pm list users
for u in $(pm list users | sed -n 's/.*{\([0-9]*\):.*/\1/p'); do
  echo "## user $u"; pm list packages -U --user $u 2>/dev/null | grep -E 'chrome|webview|browser' | head -n 5
done
$CDD apps uids 2>&1 | head -n 40
grep -E '^(ROOT_POLICY|APP_|EBPF_LOCAL_INCLUDE_ANDROID_USER)' $INI
EOF
```

没有工作资料时可临时建一个（部分 ROM 需要 DPC，失败就记录「无法创建」）：

```bash
adb shell su -c 'pm create-user --profileOf 0 --managed ckwork'      # 记下返回的 userId，例如 10
adb shell su -c 'am start-user 10; pm install-existing --user 10 com.android.chrome'
```

用目标 uid 发流量并看核心是否接管（Magisk 的 `su <uid>` 可切 uid；KernelSU / APatch 若不支持，改为在该用户里打开浏览器访问
`https://www.gstatic.com/generate_204`）：

```bash
dev "traffic as other uids" <<'EOF'
. /data/local/tmp/ck-env.sh
for uid in 2000 1010123; do   # 2000=shell；1010123 换成上面查到的工作资料应用 uid
  su $uid -c "$CURL -sS -m 8 -o /dev/null -w 'uid $uid tcp %{http_code}\n' https://www.gstatic.com/generate_204" 2>&1
done
api /connections | tr '{' '\n' | grep -Eo '"(uid|process|processPath|sourceIP)":"?[^",]*' | paste -sd' ' | head -c 1500; echo
EOF
```

期望（推断）：分应用名单（黑 / 白名单）对工作资料 uid 生效与否符合 `ROOT_POLICY` / 应用设置的投影（docs/ebpf-config.md §12.2）；
`root_policy` 只投影 uid 0（定案）。记录每个 uid 是否出现在 `/connections` 与其 `uid` 字段。

## 7. 第 ⑥ 项：DNS 三种模式抓包

需要 `/data/local/tmp/tcpdump`。对 local 路径依次设 `EBPF_LOCAL_DNS_MODE=hijack|respect_policy|off`，每种 apply 后抓默认接口上的
53/853 端口，同时触发三类查询：应用直连明文 DNS（busybox nslookup 指定 8.8.8.8 与 223.5.5.5）、系统解析器（`ping -c1`，经 netd
DnsResolver）。先关掉「私人 DNS」以免全走 853：`settings put global private_dns_mode off`（测完恢复原值）。

```bash
for mode in hijack respect_policy off; do
dev "dns mode $mode" <<EOF
. /data/local/tmp/ck-env.sh
OLD_PD=\$(settings get global private_dns_mode); settings put global private_dns_mode off
sed -i 's/^EBPF_LOCAL_DNS_MODE=.*/EBPF_LOCAL_DNS_MODE="$mode"/' \$INI
\$CDD service apply; sleep 6
IF=\$(defif)
/data/local/tmp/tcpdump -ni \$IF -c 40 -w /data/local/tmp/ck-dns-$mode.pcap 'port 53 or port 853' & T=\$!
sleep 1
\$BB nslookup www.example.com 8.8.8.8 >/dev/null 2>&1
\$BB nslookup www.baidu.com 223.5.5.5 >/dev/null 2>&1
ping -c1 -W2 www.wikipedia.org >/dev/null 2>&1
sleep 4; kill \$T 2>/dev/null; sleep 1
/data/local/tmp/tcpdump -nr /data/local/tmp/ck-dns-$mode.pcap 2>/dev/null | head -n 40
settings put global private_dns_mode \$OLD_PD
EOF
done
adb pull /data/local/tmp/ck-dns-hijack.pcap /data/local/tmp/ck-dns-respect_policy.pcap /data/local/tmp/ck-dns-off.pcap .
```

期望（推断，按 docs/ebpf-config.md 与上游 `dns_mode` 语义）：
- `hijack`：发往 8.8.8.8 / 223.5.5.5 的明文 53 **不**出现在默认接口上；出现的只有核心自己的上游查询（`DNS_UPSTREAMS` 默认
  223.5.5.5 / 119.29.29.29 / 1.12.12.12，经自绕过直出）。
- `respect_policy`：按规则走——直连目标（如国内 223.5.5.5、私有地址）照常明文出站，其余被接管进代理（默认接口上看不到其明文 53）。
- `off`：所有明文 53 原样出现在默认接口上。
- 另测一次出站模式 Direct（面板或 `concordd service` 切模式）：无论 `EBPF_LOCAL_DNS_MODE` 为何，运行时投影为 `off`（定案）。
测完把 `EBPF_LOCAL_DNS_MODE` 改回 `respect_policy` 并 apply（新装默认）。shared 路径（默认 `hijack`）可在第 5 节开热点时用同样命令抓热点接口。

## 8. 第 ⑦ 项：首次升级清理 r9 遗留

只在**仍装着 r9（`versionCode=903` 一类）且系统已运行**的机器上测（清理只在 `BOOTMODE=true` 的安装时执行，确认 b3-settings
`customize.sh`；重启后 iptables 本就清空）。

```bash
dev "r9 leftovers before upgrade" <<'EOF'
for ipt in iptables ip6tables; do for t in mangle nat filter; do
  n=$($ipt -w -t $t -S 2>/dev/null | grep -c CONCORD_EB_); echo "$ipt $t CONCORD_EB_ lines=$n"; done; done
cat /data/adb/concord/run/ebpf.v6fwd 2>/dev/null
ip6tables -w -S FORWARD 2>/dev/null | grep REJECT
ls /sys/fs/bpf/concord_kited 2>&1 | head
EOF
adb push concord_tproxy-<新版本>.zip /data/local/tmp/ck-new.zip
adb shell su -c 'magisk --install-module /data/local/tmp/ck-new.zip || ksud module install /data/local/tmp/ck-new.zip || apd module install /data/local/tmp/ck-new.zip'
dev "r9 leftovers after upgrade (before reboot)" <<'EOF'
for ipt in iptables ip6tables; do for t in mangle nat filter; do
  n=$($ipt -w -t $t -S 2>/dev/null | grep -c CONCORD_EB_); echo "$ipt $t CONCORD_EB_ lines=$n"; done; done
ls /data/adb/concord/run/ebpf.v6fwd 2>&1
ls /sys/fs/bpf/concord_kited 2>&1 | head
EOF
```

期望：升级后、重启前所有 `CONCORD_EB_` 行数为 0，`run/ebpf.v6fwd` 不存在，FORWARD 里记录过的 REJECT 行已删；旧 kited 的
bpffs pin（`/sys/fs/bpf/concord_kited`）**按定案 Q9 不清理**，重启后消失——只记录其存在与否，不算失败。

## 8a. S1：面板按钮真机点按（`docs/interface-sweep.md` 中「需真机」的项）

静态核对已确认这些控件的请求、参数与返回解析两端一致；真机只看「点了之后设备上真的发生了什么」。面板在手机浏览器打开
`http://127.0.0.1:9091/`（或 KernelSU 页的按钮），每步记结果与 `concordd service` 日志（工具 → 模块日志 → 模块）。

| # | 界面路径 → 控件 | 操作 | 期望 | 旁证命令（root 终端） |
|---|---|---|---|---|
| S1-1 | 仪表盘 / 状态卡 → 电源 | 停止→启动→停止 | 卡片「运行中/未运行」跟随；失败时卡内红字 + 重试 | `concordd service status`；`cat /data/adb/concord/run/last_error` |
| S1-2 | 工具 → 关于 → 重启核心 | 点一次 | pid 变化，toast「核心已重启」 | `cat /data/adb/concord/run/concord.pid` 前后对比 |
| S1-3 | 仪表盘 / 出站模式 | 规则→全局→直连→规则 | 分段与核心一致；直连时 DNS 模式投影为关闭 | `curl -s -H "Authorization: Bearer $(cat /data/adb/concord/token)" 127.0.0.1:9090/configs \| grep -o '"mode":"[a-z]*"'` |
| S1-4 | 配置 → 添加（URL）/ 同步 / 全部更新 | 真实订阅链接 | toast「热重载/已添加/已更新」，流量用量显示 | `ls /data/adb/concord/profiles/*/` |
| S1-5 | 代理 → 代理集合 → 更新（HTTP 集合） | 点更新 | toast「已更新」，节点数刷新 | 核心日志 |
| S1-6 | 代理 → 组 → 闪电（组延迟） | 含可用与不可用节点的组；再拔网测一次 | 可用节点显示 ms；全部不通时全部显示「超时」且无红色报错（F3） | — |
| S1-7 | 工具 → 网络 → 各开关 / 数据面 / DNS 模式 | 逐个切换再切回 | 每次 toast 含应用结果；`check-settings` 拒绝时显示原因且 settings.ini 不变 | `grep EBPF_ /data/adb/concord/settings.ini`；§2–§7 的接管验证 |
| S1-8 | 工具 → 网络 → 绕过排除 / 端口 / 共享网卡 | 填值保存，再清空保存 | 清空后确定可点，settings.ini 对应键为空（F1） | `grep -E 'BYPASS_(EXCLUDE\|PORT)\|SHARED_INTERFACE' /data/adb/concord/settings.ini` |
| S1-9 | 工具 → 访问控制 | 勾选一个用户应用（含工作资料芯片），保存 | 保存后该应用按名单走代理/直连 | `concordd apps`；§6 的 uid 验证 |
| S1-10 | 工具 → 资源 → 更新国内网段 | 点一次 | toast「kite-cn 网段已更新（N 条）」 | `ls -l /data/adb/concord/run/kite-cn*` |
| S1-11 | 工具 → 诊断 / eBPF 诊断 | 各跑一次 | 报告出现；eBPF 未通过时也显示报告全文 | `cat /sdcard/concord-diag.txt` |
| S1-12 | 工具 → 更新 → 检查 / 升级 | 有新版时升级 | toast「重启手机后生效」 | `ksud module list` |
| S1-13 | 工具 → 常规 → 开机自启 / 面板后台开机自启 | 各关一次并重启手机 | 对应进程不再自启；再打开恢复 | `pidof concordd concord` |
| S1-14 | 策略组图标 | 含 `icon:` 的订阅 | 图标显示；地址失效时显示首字母 | `ls /data/adb/concord/run/groupicons` |
| S1-15 | KernelSU 页 → 两个按钮 | 各点一次 | 浏览器打开并已登录 | — |
| S1-16 | 模块管理器动作按钮（action.sh） | 运行时点、停止时点 | 停↔启切换，输出面板地址 | `concordd service status` |
| S1-17 | 配置卡「更新」在应用失败时（F2） | 不专门制造；真机遇到应用失败时顺带看（e2e 已用桩覆盖） | 红色 toast 显示应用错误，不再显示成功 | `tail /data/adb/concord/service.log` |
| S1-18 | 工具 → 网络 → 上游 DNS 地址（P1） | 清空保存；再填 `256.1.1.1` | 清空后确定可点、应用成功，settings.ini `DNS_UPSTREAMS=""`，`run/providers/kite-bypass.txt` 只剩保留网段（无 /32）；核心 DNS 仍能解析（打开网页）；`256.1.1.1` 确定禁用 | `grep DNS_UPSTREAMS /data/adb/concord/settings.ini`；`grep -c /32 /data/adb/concord/run/providers/kite-bypass.txt` |
| S1-19 | 工具 → 网络 → 数据面（本机与共享共用）→ UDP 分片 / FakeIP ICMP（P2） | UDP 分片开→关；FakeIP ICMP 选「本机回应」再改回「关闭」 | 每次 toast 含应用结果；UDP 分片开时生成配置有 udp-fragment 为 true；FakeIP ICMP=reply 时 eBPF 入站正常启动并加载 ICMP 回应程序（`tc filter show dev <本机接口> egress` 出现名称含 icmp 的过滤器，ping FakeIP 段地址有回应），改回关闭后该过滤器卸下 | `grep -E 'udp-fragment\|fakeip-icmp' /data/adb/concord/run/profile.gen.yaml`；核心日志 |
| S1-20 | 代理页 → 启动（核心未运行时的空状态按钮） | 先在状态卡停止核心，进代理页点「启动」 | 与 S1-1 相同（同一 `a=core&op=start`）：空状态「核心没有运行」消失，策略组列表出现；失败时 toast 显示原因 | `concordd service status`；`cat /data/adb/concord/run/concord.pid` |
| S1-21 | 工具 → 网络 → 只读状态行（虚拟 IPv6 状态、Wi-Fi 策略「状态」） | ① `EBPF_LOCAL_DATA_PLANE` 切到 cgroup 并应用；② 开 `EBPF_LOCAL_IPV6` 与虚拟 IPv6；③ 开 Wi-Fi 策略，连上名单内 Wi-Fi 再断开。各看一次后切回 | 每行文字与 `a=status` 的 `fake6` / `wifiPolicy` 一致；切到 cgroup 后网络页不再有「cgroup 接管状态」行，不检查「已生效：本机流量由 cgroup 套接字钩子接管」等文字（该行读 `localPlane.state`，concordd 自 b3 起不发，读取者无写入者，已删；钩子是否挂上看「工具 → eBPF 诊断」与核心日志，挂载失败时核心监听器启动失败，由状态卡 / 上次错误显示）；Wi-Fi 行写明名单、当前 Wi-Fi 与实际模式；虚拟 IPv6 行只显示假地址与优先级（`fake6` 只有 enabled / prefer / configured，r10 之后）| `curl -s -H "X-Token: $(cat /data/adb/concord/token)" '127.0.0.1:9091/cgi-bin/api?a=status'` |
| S1-22 | 工具 → 更新 → 自动更新订阅（`SUB_AUTO_UPDATE`） | 给一个 URL 配置设更新间隔 1 小时，打开开关；等一个周期，再关掉开关等一个周期 | 打开时到期后该配置的更新时间刷新、`a=status` 的 `updater` 为 running；关掉后不再按间隔下载（国内网段开着时 updater 仍 running，只是不更新订阅） | `grep updated /data/adb/concord/profiles/*/meta`；`tail /data/adb/concord/service.log` |

## 8b. CI 模拟器近真机测试（`.github/workflows/emulator.yml`，r28 第 0 项）

**决定**：另起独立 workflow（dispatch，或推到 `wip/ci/*-emu*`），在 ubuntu-24.04（x86_64，KVM）上用
reactivecircus/android-emulator-runner 起 `google_apis` x86_64 AVD（API 34 = GKI 6.1 带 BTF，主测；API 30 = 5.4 无
vmlinux BTF，continue-on-error 观察老内核），`adb root` 后按模块管理器约定装模块、`service.sh` 起 concordd，由
`tests/emulator/drive.py` 经 adb forward 调面板 API（X-Token）与核心控制器逐项跑 §8a 和 Q-G，产物为结果表、logcat、
dmesg / avc、`tc filter`、`/sys/fs/bpf`、模块日志、生成配置（secret 打码）。**不**改 release.yml 的七个 job。

**理由 / 依据（probe run 53142884904，确认）**：
- arm64 runner（ubuntu-24.04-arm）没有 `/dev/kvm`，跑不了 arm64 AVD；x86 宿主上的 arm64 AVD 不再受支持。
- x86_64 AVD 虽注册了 ndk_translation 的 arm64 binfmt_misc，但静态 aarch64 程序（bins.lock 的 qjs）段错误（exit 139，
  API 30 与 34 相同）——它只翻译走 bionic 动态链接的应用进程。所以发货的 aarch64 二进制在模拟器里跑不起来。
- 因此模拟器用 **x86_64 构建**：concordd、核心（同一 `xtask build-core`，`TARGET=x86_64-unknown-linux-musl`，eBPF 对象
  `AYA_BPF_TARGET_ARCH=x86_64`）、qjs / curl 取 bins.lock 同版本的 x86_64 发布物（sha256 于 2027-01-01 取得并钉死）、
  gidrun 用 `tests/emulator/gidrun`（Rust，与 224 字节 aarch64 原件同样三个系统调用）。customize.sh 的 arm64 检查由垫片
  以 `ARCH=arm64` 绕过。测的是同一份源码在 x86_64 上的行为，不是发货的字节。
- 没有 Magisk / KernelSU：`/data/adb/modules/*/service.sh` 不会被系统执行，驱动自己执行一次；rootAVD 可补但 CI 中
  需改 ramdisk、冷启动不稳，暂不引入（推断，首版不做）。

**模拟器覆盖不了的（与真机差异）**：
| 项 | 原因 |
|---|---|
| S1-13 开机自启 | 无模块管理器的 late_start service |
| S1-15 KernelSU 页按钮 | 无 KernelSU 管理器加载 webroot |
| S1-12 升级 | 无发布版本可升级（不打 tag / 不发版） |
| S1-17 应用失败 toast | 面板 UI 行为，由 tests/panel e2e 覆盖 |
| 厂商内核差异 | AVD 是 Google GKI（6.1 / 5.4）；厂商补丁、厂商 SELinux 策略、netd 版本、真实 Wi-Fi/蜂窝/热点网卡（AVD 只有 wlan0/虚拟 radio）、rmnet、共享网络（热点 / USB）都不在 |
| aarch64 字节 | 见上，测 x86_64 构建；aarch64 特有问题（JIT、对齐、BPF 验证器在 arm64 的差异）仍需真机 |
| §1a–§8 的内核项 | FRA_FWMASK、netd cgroup 钩子、kill -9 回收、多用户等只做到日志/状态采集，结论仍以真机为准 |

结果表：每次运行的 `emulator-api<N>` 产物里 `results.md`（PASS / FAIL / SKIP + 说明），也写进该 job 的 Summary。

### 8b-1. 结果（r30，RESERVED6 修复后的首次全绿）

被测头 `59f826b` = integrate `cb74707` + RESERVED6 修复（`wip/feat/r29-c3-reserved6@2f98e2a`）+ 接管诊断驱动
（本分支的两个 `tests/emulator/drive.py` 提交）。表由 `results.json` 生成（API 34 与 API 30 各一份，说明列取 API 34）。

结论（均为确认，出自该 run 的 `emulator-api34` / `emulator-api30` 产物）：
- **接管 uid 2000：PASS**。修复前（run 53159418900，同一驱动，无 RESERVED6 修复）FAIL，`seen=False`；修复后请求以
  `inbound=kite-ebpf` 出现在核心 `/connections`。`takeover-diag.json` 中 IPv4 的三项（静态 curl uid 2000 / uid 0、
  Chrome 直连 IPv4 字面量）均为 true，证实 `::ffff:0:0/96` 写进 kite-bypass 后被还原成 `0.0.0.0/0`、IPv4 全部绕过
  核心的缺陷已消除。
- `uid=0`：未开进程追踪时核心不带 uid，与上游 lifecycle_start.go:411/452 一致，不是缺陷。
- `toybox nc as uid 2000` 为 false：nc rc=0、输出为空，`/connections` 轮询（1 秒一次）未看到；可能是短连接在轮询前已
  关闭，也可能 nc 未真正连上（推断，未定位）。它只是诊断项，不计入结果。
- 本头不含 icmp-follow，所以 S1-19 仍是旧的「reply 被拒」项。批 72 的组合（icmp-follow `385dd8d` + RESERVED6
  `2f98e2a`，`wip/ci/c1-emu-2@b836c0b`）另跑 run 53161859622：API 34 PASS 28 / FAIL 0 / SKIP 4 / KNOWN 1，接管
  uid 2000 PASS，S1-19 reply 加载 `sb_icmp_local`、核心日志无 ICMP echo reply 错误、改回 off 后卸下，PASS。
- API 30（5.4）FAIL 12 项都源于 `probe eBPF kernel capabilities: 1 required failure(s)`，listener kite-ebpf 起不来
  （TC 的 `bpf_sk_assign` 缺失），job 为 continue-on-error，run 结论 success。

**运行**：emulator run [53160540862](https://github.com/koko123as/concord-kite/actions/runs/53160540862)，头 `59f826b`。
API 34（主测）：PASS 28 / FAIL 0 / SKIP 4 / KNOWN 1；API 30（continue-on-error）：PASS 17 / FAIL 12 / SKIP 4 / KNOWN 0。

| 项 | API 34 | API 30 | API 34 说明 |
|---|---|---|---|
| install | PASS | PASS | - Installing Concord TProxy to /data/adb/concord - Generated the panel password (/data/adb/concord/token) - P… |
| boot: panel backend up (service.sh -> concordd boot, WEB_AUTO_START) | PASS | PASS | (200, {'running': False, 'pid': 0, 'version': 'v0.1.1+3-r9-fix3', 'dataplane': 'ebpf', 'controllerPort': 9090… |
| S1-4 配置 → 添加（URL） | PASS | PASS | 200 {'ok': True, 'id': 'pb6644c68', 'apply': {'state': 'SAVED', 'message': '核心未运行，启动时生效'}} |
| S1-4 配置 → 同步 / 更新 | PASS | PASS | select 200; update 200 {'ok': True, 'apply': {'state': 'SAVED', 'message': '核心未运行，启动时生效'}} |
| S1-4 配置 → 全部更新 | PASS | PASS | 200 {'ok': True, 'apply': {'state': 'SAVED', 'message': '核心未运行，启动时生效'}} |
| eBPF 入站：默认 EBPF_NETWORK=tcp udp 启动 | PASS | FAIL | 200; no listener error |
| 设置：EBPF_NETWORK=tcp（其余各项在 TCP 下跑） | PASS | PASS | EBPF_NETWORK="tcp" |
| Q-G 核心 listener 端口被占时 a=core start 的应答 | PASS | PASS | HTTP 500 {'ok': False, 'error': '[2027-01-01 15:59:15] ERROR: the core started but its listeners did not: Sta… |
| S1-1 仪表盘 → 电源（启动） | PASS | FAIL | 200 {'ok': True, 'status': 'running pid 4442', 'message': '[2027-01-01 15:59:17] core started (pid 4442) [202… |
| S1-2 关于 → 重启核心 | PASS | FAIL | 200 {'ok': True, 'status': 'running pid 4752', 'message': '[2027-01-01 15:59:18] core stopped [2027-01-01 15:… |
| eBPF: TC programs attached after the start (socket_assign) | PASS | FAIL | see ebpf-state.txt |
| 接管: uid 2000 的 HTTP 请求出现在核心 /connections（本机 eBPF 入站） | PASS | FAIL | speed.cloudflare.com=162.159.140.220 seen=True inbound=kite-ebpf uid=0 host=speed.cloudflare.com curl=rc=28 2… |
| S1-3 出站模式 规则→全局→直连→规则 | PASS | FAIL | global:204:global direct:204:direct rule:204:rule |
| S1-5 代理集合 → 更新（HTTP） | PASS | FAIL | 204 {} |
| S1-6 组 → 闪电（全部不通：504 all proxies timeout，面板记超时） | PASS | FAIL | 504 {'message': 'get delay: all proxies timeout'} |
| S1-6 组 → 闪电（含 DIRECT：有延迟值） | PASS | FAIL | 200 {'DIRECT': 66} |
| S1-14 策略组图标 | PASS | PASS | 200 <PNG 数据> |
| S1-7 网络 → 开关 / DNS 模式（保存 + 应用） | PASS | PASS | EBPF_LOCAL_IPV6=0 -> 200 {'ok': True, 'changed': 'EBPF_LOCAL_IPV6', 'message': '', 'apply': {'state': 'OK', '… |
| S1-8 绕过排除 填值后清空（F1） | PASS | PASS | EBPF_LOCAL_BYPASS_EXCLUDE=10.0.0.0/8 -> 200 {'ok': True, 'changed': 'EBPF_LOCAL_BYPASS_EXCLUDE', 'message': '… |
| S1-19 UDP 分片 开→关（生成配置含 udp-fragment） | PASS | PASS | gen count=1; EBPF_UDP_FRAGMENT=1 -> 200 {'ok': True, 'changed': 'EBPF_UDP_FRAGMENT', 'message': '', 'apply': … |
| S1-19 FakeIP ICMP=reply 被拒（本构建无 ICMP 回应程序） | PASS | FAIL | EBPF_FAKEIP_ICMP=reply -> 200 {'ok': True, 'changed': 'EBPF_FAKEIP_ICMP', 'message': '', 'apply': {'state': '… |
| S1-18 上游 DNS 清空（P1） | PASS | PASS | DNS_UPSTREAMS= -> 200 {'ok': True, 'changed': 'DNS_UPSTREAMS', 'message': '', 'apply': {'state': 'OK', 'messa… |
| S1-9 访问控制（代理名单含一个应用，生成配置带其 uid） | PASS | PASS | apps 200 (200 with own uid); com.google.android.trichromelibrary_567263637 uid=10149; include-uid=['"include-… |
| S1-10 资源 → 更新国内网段（真实下载） | PASS | PASS | 200 {'ok': True, 'message': 'kite-cn 网段已是最新'} |
| S1-11 诊断 | PASS | PASS | 200 (diag.txt) |
| S1-11 eBPF 诊断 | KNOWN | FAIL | 422: report shown, 失败 0 项, unconfirmed: selected TC eBPF object (tools status has no objects: tools/src/lib.r… |
| S1-12 更新 → 检查（升级不测：无发布） | PASS | PASS | 200 {'module': {'installed': 'v0.1.1+3-r9-fix3', 'latest': 'v0.1.1+3-r9-fix3', 'available': False}} |
| S1-16 模块动作按钮 action.sh（运行时点→停，再点→启） | PASS | FAIL | True->False->True; ] core stopped stopped panel running pid 3306 on 127.0.0.1:9091 Panel: http://127.0.0.1:90… |
| S1-1 电源（停止）：核心退出、TC 程序卸下 | PASS | PASS | 200 {'ok': True, 'status': 'stopped', 'message': '[2027-01-01 16:02:07] core stopped '}; tc bpf filters left=0 |
| S1-13 开机自启（重启手机） | SKIP | SKIP | 需要 Magisk/KernelSU 的 late_start service；本 AVD 只有 adb root，没有模块管理器执行 service.sh |
| S1-15 KernelSU 页两个按钮 | SKIP | SKIP | 没有 KernelSU 管理器（webroot 由管理器加载） |
| S1-17 配置卡更新在应用失败时（F2） | SKIP | SKIP | 面板 UI 行为，e2e 已用桩覆盖；本驱动只调 API |
| S1-12 升级 | SKIP | SKIP | 没有可升级的发布版本（不打 tag / 不发版） |

接管诊断（API 34 `takeover-diag.json`，是否出现在核心 /connections）：

| 请求 | 到达核心 |
|---|---|
| static curl as uid 2000 | True |
| static curl as uid 0 | True |
| static curl as uid 2000 over IPv6 | True |
| toybox nc as uid 2000 (bionic, netd fwmark) | False |
| Chrome (app uid, VIEW intent) | True |
| Chrome to an IPv4 literal | True |

## 9. 记录表（每台机一份，填完贴回 handoff / PR）

| 项 | 机型 / Android / 内核 / root 方案 | 结果（通过 / 失败 / 不适用） | 关键输出或报错（含 avc） | 日志 |
|---|---|---|---|---|
| 环境 | | | `getenforce`、su 上下文、核心上下文、`CONFIG_*` | `$LOG` |
| 1a 默认接口（FRA_FWMASK，优先） | | | netd 规则表号、该表首条路由、`default_interface`、`tc_local_*` 事件 | |
| ① unshare / veth / netkit | | | | |
| ② netd cgroup 钩子 | | | 附着类型与 multi/override | |
| ③ kill -9 回收（核心 / concordd） | | | before/after diff、`cleanup-tc` 输出 | |
| ④ 切网 / 热点 TCP/UDP | | | 每个状态的 tcp4/tcp6/udp/dns 与 `/connections` | |
| ⑤ 多用户 / 工作资料 uid | | | 各 uid 是否被接管 | |
| ⑥ DNS 三模式 | | | 三个 pcap 的摘要；Direct 模式结论 | `ck-dns-*.pcap` |
| ⑦ r9 遗留清理 | | | 升级前后 `CONCORD_EB_` 计数 | |
| 8a S1 面板点按（S1-1…S1-22） | | | 每项通过/失败与 toast 文字 | |

收尾：`adb shell su -c 'rm -f /data/local/tmp/ck-*'`（保留已 pull 的 pcap 与主机侧 `$LOG`）。
