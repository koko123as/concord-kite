# Changelog

## r8-fix20
- 修复 fix17 起面板在 KernelSU 管理器里空白：面板离线缓存里 index.html 的版本号没更新，管理器一直用旧缓存，指向已删除的脚本文件。
- 管理器页面恢复「在这里打开面板」，并保留「在浏览器打开」，两个都自动登录。
- 打包前检查面板缓存清单，避免再出现同样问题。

## r8-fix19
- KernelSU 管理器里点「打开面板」不再空白：管理器内置网页打不开 http 页面，现在按钮直接在系统浏览器里打开已登录的面板。

## r8-fix18
- 修复模块自带 curl 在手机上一律下载失败（`Could not resolve host`）：它用系统 musl 解析域名，而安卓没有 /etc/resolv.conf；现在改走 DoH（223.5.5.5，失败再用 1.1.1.1），重定向的域名也一样。影响「升级面板」「升级核心」、https 订阅、远程覆写脚本和 Geo 更新。
- 修复证书校验总是失败（`unable to get local issuer certificate`）：安卓证书目录用旧版哈希命名，OpenSSL 3 查不到；现在把系统证书合成一个 PEM 文件再校验，系统证书更新后自动重建。
- 「升级面板」读取 module.prop 里的 updateJson，不再写死分支。

## r8-fix17
- 覆写脚本（同 FlClash 写法 `const main = (config) => { …; return config }`）：在「编辑配置」里填代码或远程脚本地址，生成配置时在强制字段之前运行；用随包的 QuickJS 以 uid 9999 低权限执行，15 秒 / 128 MB 上限；报错只跳过脚本并在应用结果里提示。远程脚本随订阅一起更新，下载失败保留旧脚本。
- 配置修订记录：核心每次接受的配置保留最近 REV_KEEP 份（默认 10），「配置」页可一键回滚。
- Geo 数据自动更新：按 GEO_UPDATE_HOURS（默认 24 小时）从 MetaCubeX meta-rules-dat 下载 GeoIP / GeoSite，核对 sha256 后替换并重载；「资源」页的更新按钮也走这条路。
- 应用结果里的提示改为中文。
- 模块更新地址改为 main 分支。

## r8-fix16
- 订阅里有核心解析不了的节点时自动去掉（同时从代理组里移除，组空了补 DIRECT），配置照常生效，热重载提示里列出被跳过的节点；可在模块设置关闭。
- 随包带静态 curl 8.24.0：https 订阅用系统 CA 校验证书并保留原文（也能拿到流量、到期和更新间隔等响应头）；curl 失败时再用临时核心下载。
- 面板「升级面板」改为更新整个模块：读 update.json，下载后核对 sha256，再调 KernelSU / APatch / Magisk 安装，重启生效。「自动升级面板」只在有新版时安装。
- 面板「升级核心」改为从 concord-net/concord 官方 Release 下载 aarch64-musl 核心：有 SHA256SUMS 就核对，先试运行再替换，重启失败自动回退；Release / Alpha 对应正式版和预发布。模块升级时保留面板升级过的较新核心。
- 应用分流显示图标：KernelSU 管理器里用系统接口（同时显示应用名），浏览器里由后端从 APK 取图标并缓存；搜索可按应用名。

## r8-fix15
- 核心由看守进程作为父进程启动并 `wait`，运行时零轮询；崩溃后先撤规则（FAIL_MODE=open）再按 2/5/15/60 秒退避重启，10 分钟内超过 WATCHDOG_MAX 次则停止。
- 核心拒绝配置直接退出（invalid_params）时也会回退到内置 DNS / 上一份可用配置。
- 省电：自动测速组和 provider 健康检查强制 `lazy: true`，间隔不短于 HEALTH_MIN_INTERVAL（默认 1800 秒）；TCP keep-alive 60/600 秒，关闭 tcp-concurrent。
- 面板「模块设置」新增：核心崩溃自动恢复、订阅自动更新、订阅下载校验证书、按需测速、放宽 TCP 保活、测速最小间隔。
- 面板后端：设置先整体校验再写入（坏值不再写入一半）；status 返回看守与更新器状态；从面板启动核心时不把请求头带进核心环境；页面在后台时不再每 5 秒轮询状态。
- 支持 KernelSU / Magisk 管理器内更新（updateJson）。

## r8-fix14
- https 订阅只用校验证书的方式下载（SUB_TLS_VERIFY=1）。
- 订阅自动更新（每个订阅可设间隔，小时）。
- 核心、httpd、看守、更新器 oom_score_adj=-1000；日志超过 512 KB 自动截断；面板锁按持有者 pid 判断失效。
- 升级不再把 BLOCK_IPV6=0 改回 1。

## r8-fix13
- 延迟测试改成 FlClash 方式：逐节点、全局并发 32、使用设置里的超时（不再限制 2 秒）。
- 新增核心看守。
