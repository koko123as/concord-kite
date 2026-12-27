# Changelog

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
