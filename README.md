# Concord TProxy（KernelSU / Magisk / APatch 模块）r8

- 核心：concord v0.1.1+3 官方 aarch64-musl（未改动），附 Alpine 3.23 的 musl 加载器 + libstdc++/libgcc_s
- 透明代理：iptables TProxy（7893），DNS 监听 1153，控制器 127.0.0.1:9090（r7 行为全部保留）
- 面板：http://127.0.0.1:9091/ ，由模块后台（busybox httpd，root，只绑 127.0.0.1）提供；
  界面基于 zashboard v3.30.0（MIT，许可见 ui/LICENSE），按 FlClash 的用法改成四页：仪表盘 / 代理 / 配置 / 工具
- 数据目录：/data/adb/concord（升级保留 settings.ini、profile.yaml、profiles/、override/、token）

## 第一次使用
1. 刷入模块（不用重启）。安装时会生成面板密码 `/data/adb/concord/token`（0600），
   并把 settings.ini 里的 SUB_URL（如果有）迁移成配置「默认订阅」（仅节点模式）。
2. 打开面板（已登录）：`su -c 'sh /data/adb/concord/scripts/concord.sh panel'`
   只看密码：`su -c 'sh /data/adb/concord/scripts/concord.sh token'`
3. 关闭系统「私人 DNS」。
4. 在「配置」页添加订阅（URL 或粘贴 YAML），选「完整配置」或「仅节点」，点卡片设为当前。
5. 仪表盘点「启动」。

## 命令
`sh /data/adb/concord/scripts/concord.sh start|stop|restart|status|diag|apply|token|panel|web start|stop|status`
- apply：重新生成配置并热重载（PUT /configs?force=true），控制器不响应才重启核心；核心拒绝时保留正在运行的配置
- diag：写 /sdcard/concord-diag.txt（已去掉订阅地址和密码）

## 配置模式
- 完整配置：用订阅自己的分组/规则/规则集。强制 mixed-port 0、tproxy-port 7893、allow-lan true、bind-address "*"、
  routing-mark 33685504、external-controller 127.0.0.1:9090、secret=面板密码、external-ui ui；删除 tun/listeners/其他入站端口。
  DNS 默认用模块内置（0.0.0.0:1153，ipv6 false）；打开「使用订阅 DNS」时用订阅的 dns，监听和 ipv6 照样强制，
  并去掉引用了不存在的规则集的条目；核心若拒绝订阅 DNS，自动退回内置 DNS。
- 仅节点：profile.yaml 模板（局域网 / GEOSITE cn / GEOIP CN 直连，其余 PROXY），订阅只当 proxy-provider。
- 覆写：每个配置的自定义规则插在最前（目标分组不存在的规则自动跳过）；日志级别、IPv6、嗅探、订阅 DNS 对所有配置生效。

## IPv6
- 默认：只代理 IPv4，应用的 IPv6 被快速拒绝（BLOCK_IPV6=1），应用自动回落 IPv4 走代理。
- 工具 → 模块设置 →「IPv6 透明代理」（IPV6_TPROXY=1）：应用的 IPv6 也用 ip6tables TPROXY 交给核心，核心 IPv6 自动打开；
  uid 1000-1001（VoLTE）与 clatd（464XLAT）不经过。核心没有 IPv6 监听或内核不支持时自动跳过，退回拒绝 IPv6。

- 「无 IPv6 网络也走 IPv6（实验）」（IPV6_FAKE=1，需 IPV6_TPROXY=1）：给没有 IPv6 的上行网卡（多为 Wi-Fi）加 2001:db8:c0c0::1
  和 netd 表里的 IPv6 默认路由，后台每 5 秒检查一次（换网自动补/撤）；带这个源地址的包除交给核心外一律立即拒绝，直连 IPv6 快速失败退回 IPv4。
  该网络有真 IPv6 时自动撤掉。系统把网卡 IPv6 关掉（disable_ipv6=1）时，只为假地址重新打开，并设 accept_ra=0，不接收路由器的地址、路由和 DNS；停止时两项都恢复。`sh /data/adb/concord/scripts/v6fake.sh status` 查看。

## 文件
- profiles/<id>/{meta,url,config.yaml,rules}，profiles/current
- override/options（LOG_LEVEL / IPV6 / SNIFFER；SUB_DNS 仍在 settings.ini）
- run/profile.gen.yaml（当前生成的配置）、run/profile.good.yaml（核心最后一次接受的配置）、run/last_error
- 日志：run/service.log、run/concord.log、run/web.log

## 说明
- 开机自启只在 root 管理器开机即生效时有效；临时 root 需提权后手动 start（start 会顺带启动面板后台）
- 核心自身流量 gid 3005 + routing-mark 豁免；策略路由 fwmark 0x1000000 → table 2024，pref 8000
- r8：多配置管理 + 覆写 + 面板后台（busybox httpd + POSIX sh CGI，X-Token 鉴权，校验 Host/Origin）

## 应用分流（r8-fix11）
面板「模块设置 → 应用分流」列出已装应用（包名），两种模式：
- 选中的不走代理（APP_MODE=bypass，列表存在 BYPASS_PACKAGES）
- 只代理选中的（APP_MODE=proxy，列表存在 PROXY_PACKAGES）；未选中的应用直连，开了劫持 DNS 时它们的 DNS 也不经过核心
两种模式的勾选各自保存；应用分身（/data/user/999 等）按同一包名一起生效。保存后 iptables 规则立即重新应用，不重启核心。

## 更新
- 模块带 `updateJson`，KernelSU / Magisk / APatch 管理器里会直接提示新版本并从本仓库 Release 安装。
- 发布：改 `module.prop` 的 version / versionCode 和 `update.json`，推送 `r8-fixNN` 标签，工作流会做 mksh / busybox 语法检查、打包并发布 Release。
