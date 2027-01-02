# Changelog

## r14（未发布）

- 访问控制与设置（A4-1~A4-11）：保存期间不再丢失勾选；共享网卡清空即为空（开启共享时拒绝，按 NetProxy），不再暗中接管 wlan2；设置保存中输入框与覆写项不可再点，避免 409；本机接管关闭时提示名单不生效；旧版缓存的 SVG 图标会重新读取；搜索框改为「搜索包名」并忽略大小写；未安装的已选应用不再拖慢图标；手写空值的开关按实际生效值显示；虚拟 IPv6 未生效时提示；设置未读到时保存会重读或提示。
- 工具页（f3）：面板内升级模块后台总会重启、消息如实写核心/后台状态，进度步骤显示、刷新后可跟随与看上次结果、完成后自动刷新面板；诊断时限 120 s、空输出报错；eBPF 诊断跨页保留、重测清旧报告；模块日志丢弃过期应答；关于页分列订阅自动更新与国内网段刷新（A3-1…A3-9、A3-11、A1-2）
- 仪表盘与登录（A1-1/4/5/6/7/8/9/11）：点已高亮的出站模式不再把它存成默认模式，Wi-Fi 自动切换保持直连时提示「已把默认模式设为…」；模式切换有忙碌状态、启停期间不可切；核心停止时显示并可修改已保存的默认模式；电源键同一帧双击只发一次；失效密码不再闪一下主界面；登录页只有 401 才说「密码不对」，403/503/核心 external-ui 各有提示；手动停止后清除上次错误，核心意外退出徽章为「异常退出」。
- 修复（A2-1）：订阅自动更新改了当前配置、新订阅被核心拒绝时，恢复原订阅文件并按失败重试，不再把坏订阅留在磁盘上拖累之后的设置保存。
- 修复（A2-2/3/6/7/8/9/10）：配置页——规则保存被核心拒绝已还原时列表与草稿保持原样；规则/脚本读取失败显示「重试」且不能保存（不再误删）；no-resolve 规则目标与参数保留；规则保存中禁止再改；回滚后刷新状态并标明运行的修订来自哪个配置；配置列表首读失败给出「重试」；切换配置中各卡片「更多」仍可用。
- 代理页（A5-1）：策略组测速按成员数等待（核心每轮测 10 个、每个最多 5 s），成员多的组不再在 30 秒时被截断报「核心 30 秒没有回应」。
- 代理页（A5R-2）：核心重启、切换或应用配置后不再显示上一个核心测得的延迟（改显示新核心自己的记录），旧核心上未完成的测速结果也不再写进新核心的显示。
- 代理页（A5R-7）：选节点的请求未完成时不能再点别的节点（不再并发发出多个选择）；选择结束后（成功或被核心拒绝）重新读取策略组，以核心为准，不再本地回滚到可能过时的旧值。
- 代理页（A5R-8）：已显示策略组后再次读取失败时，列表上方提示「无法读取节点」和原因并可重试，不再悄悄显示旧数据。
- 代理集合（A5R-13，代理页与工具页共用）：读取失败时显示「无法读取代理集合」、原因和重试，不再误显示「暂无数据，当前配置没有代理集合」。
- 代理集合（A5R-12）：「测试」（健康检查）最多等 2 分钟（核心要测完集合里全部节点才回应），节点多时不再在 30 秒时误报「核心 30 秒没有回应」。
- 代理页（A5R-5）：单个节点测速被核心判为失败（503）时只在该节点上显示结果，不再弹红色错误条。
- 代理页（A5R-4）：测过但没有延迟的节点显示「失败」（与 NetProxy 一致），不再一律写「超时」。
- 代理页（A5R-3）：延迟颜色分三档：800 ms 以下绿、800–1499 ms 黄、1500 ms 以上红（以前 600 ms 以上一律黄）。
- 代理页（A5R-6）：REJECT 等拒绝类成员不再显示测速按钮、组测速后也不再被标成超时；组里没有可测成员时不显示组测速按钮。
- 代理页（A5R-9）：展开没有成员的策略组时显示「该分组暂时没有节点」，不再一片空白。
- 代理页（A5R-10）：新增节点排序（默认 / 名称 / 协议 / 延迟），记住上次的选择；按延迟排序时没有延迟的节点排在最后。
- 代理页（A5R-11）：浏览器标签页从后台切回时重新读取策略组，自动切换或别处改选的结果不用重进页面就能看到。

## r13（2027-01-03）

> 模块版本 v0.1.5（versionCode 1003）。本版经 CI 验证（含 build 与模拟器集成测试），尚未真机验证；真机点按清单见 `docs/device-check.md`。

- 修复（DP-1）：Android/Linux 上切网（Wi-Fi ↔ 移动数据、换 Wi-Fi、飞行模式）后核心从不重置网络：旧连接不关、DNS 缓存不清、
  QUIC 类节点会话不重置，eBPF 入站的 `interface_updated`（generation、UDP NAT purge、reply socket、cgroup reset）和
  `local.fake6` 的切网重算也从不执行。现在 kite-ebpf listener 的默认接口监视器（提到 listener 级，TC 接口监视器共用同一对）
  在默认接口真的变化时调用 `EngineHooks::reset_network`（sing-box e04d310 route/network.go:720-735）；启动首检、默认接口不变、
  默认路由消失时不调。核心补丁行为不变（0002 只加了一个测试）。
- 修复：eBPF 规则集工作线程创建失败（系统线程数耗尽）时不再让核心 panic，eBPF 监听器按启动失败正常回滚并报错。
- 修复：核心 `GET /ebpf` 诊断在一次内部 panic 之后不再永久失败，深度诊断不再一直报「unknown」；诊断内部出错时回 500 和原因，不再回 404
  （404 只表示没有这个诊断路由）。

### 面板接口（HTTP）
- 有本机应用用错误密码狂刷接口时，面板自己（带正确密码）的请求不再被一并回「忙」（503）：先核对密码，正确的一律放行，只有错误密码在排队满时才立即回 503。
- 连接名额改为分段计算：只连不发数据的连接最多占 32 个，满了新连接会挤掉最早那个；静态文件最多同时 24 个；其余始终留给面板接口。写回应答不再统一等 30 秒，而是按最低速率（5 秒起，每 32 KiB 加 1 秒）判定对方不读了。
- 状态锁（run/api.lock）在持有者异常退出、pid 被别的程序复用或 pid 没写上时，不再导致所有修改一直回「正在执行其他操作」（409）直到重启：pid 为空超过 5 秒、或 pid 不是 concordd 进程即视为遗留锁。
- 系统线程不足时只丢弃这一条连接，不再让整个后台崩溃。
- 正常应答后也先关写端再短暂读掉客户端多发的数据，客户端不会因连接被重置而丢掉应答。
- 应用图标只返回位图（PNG / WebP / JPEG / GIF / ICO），不再返回 APK 里的 SVG。
- 静态文件名里的 `+` 不再被当成空格（以前这类文件 404）。
- `WEB_PORT` 手改为超出 1–65535 的值时按默认 9091 处理，监听端口和接口的 Host 校验用同一个值（以前 70000 会监听 4464 而接口全部 403）；端口为 80 时接受不带端口的 Host / Origin。
- 生成面板密码时取不到系统随机数即报错、不写密码，不再退化成 32 个 0。
- 配置 JSON 解析：高代理项后面跟的不是低代理项时，不再把后一个字符一起吞掉；超出范围的数字（如 1e400）报错，不再悄悄变成 null；键很多的对象解析不再是平方级耗时。

### 面板（设置 / 国内网段 / 超时）
- 访问控制等设置保存后若应用失败、已自动还原，面板不再提示成功，也不再把未生效的勾选当作已保存；保存成功后列表按后台已保存的值刷新。
- 覆写设置（日志级别 / IPv6 / 域名嗅探）保存时保留「跟随配置文件」的日志级别，读取失败时不再用默认值覆盖已保存的设置。
- 更新国内网段：核心重新加载失败时显示红色提示，核心正忙稍后自动加载时显示普通提示，不再一律显示成功或报冲突。
- 切换出站模式时按等锁后的最新设置执行；耗时较长的操作（更新全部订阅、保存设置等）不再在后台完成前提示超时；应用图标加载的等待时间延长到约 45 秒。

### 面板接口（配置增删改 / 订阅）
- 添加、更新、删除、切换配置以及修改当前配置的使用方式时，若应用失败，会把配置文件还原并按原设置恢复核心，面板显示失败原因（以前仍提示成功，实际没有生效）。
- 添加和更新订阅时先下载、后加锁写入，下载期间不再挡住面板的其它操作。
- 「全部更新」中某个订阅失败时，其余订阅照常更新，当前配置有新内容就应用，并列出每个订阅的成败（以前一个失败就全部不应用）。
- 编辑配置时先检查所有字段再保存，不再出现改了名字却因间隔不合法而报错；更新间隔必须是 0～8760 的整数（「12h」之类会被拒绝）；订阅和脚本地址不能含空格、引号、`$`、反斜杠，面板与后台规则一致。
- 脚本同时填写远程地址和代码时会提示只能二选一（以前代码会被静默丢弃）；远程地址按订阅地址的规则检查。

## r12（2027-01-02）

> 模块版本 v0.1.4（versionCode 1002）。本版经 CI 验证（含 build 与模拟器集成测试），尚未真机验证；真机点按清单见 `docs/device-check.md`。

### 服务
- 接管的核心（后台重启后发现核心仍在跑）在系统不支持 pidfd 时不再丢掉 pid：改为每秒经 /proc 看它是否退出（含 pid 被复用），退出照常处理；没有 pid 可停时停止不再删掉 concord.pid。
- 应用 / 回滚 / 重新加载配置期间核心被强制终止（停止超时后 SIGKILL）时，本次开机内不再自动或手动拉起核心（与 NetProxy 一致）：设置文件照常还原，面板显示「核心已强制终止」并提示重启设备后重试；恢复启动失败被强杀时同样处理。
- 应用失败后的恢复阶段最长 90 秒（NetProxy 回滚预算），超时即终止，不再次启动核心。

### 核心 eBPF
- 假 IPv6（`IPV6_FAKE=1`）不再把核心自己的 IPv6 出站送进 concord6：假默认路由改放专用表（49350），由一条排在 netd 所有规则之后、兜底 unreachable 之前的 IPv6 规则（Android 上优先级 31999）引入，规则跳过核心的 routing-mark。没有真实 IPv6 时，应用照旧看到可用的 IPv6；核心连 IPv6 节点立即得到「Network is unreachable」，与不开假 IPv6、与 NetProxy 一致，不再超时或报 EPERM。有真实 IPv6 的网络照走真实路由，netd 的各网络表不再被改动；关闭、切网、退出时删掉规则与路由，旧版本留在各网络表里的假路由也会清掉。IPv6 节点需要真实 IPv6 网络。
- 假 IPv6 不再只在默认网络切换时重算：核心监听网卡、地址、路由（Android 另含策略规则）变化（1 秒去抖）并补回丢失的路由与规则；concord6 被删除或被关掉时自动重建、重新上线并加回假地址，不再一直报 WARN 直到重启。关闭后才到达的网络回调不再动 concord6，重载时不会把旧监听器的程序挂到新建的 concord6 上。

### Wi-Fi 策略
- 判断实际出口改为与 NetProxy 一致（`worker/network_route_unix.go:36-88`）：默认网络规则按优先级逐条试、表内默认路由（IPv4/IPv6 都看）按 metric 排序，跳过 tun / tuntap / wireguard、未启用、回环接口，另排除 concord6 与 `sbt…` 投递接口。IPv6-only Wi-Fi + 464XLAT 时出口不再被算成 clat 的 `v4-wlan0`（非 Wi-Fi），黑 / 白名单恢复生效。
- 等状态锁超过 60 秒或切换核心模式失败时，本次判定不再丢弃：记为待判定，1 分钟后重试、每次翻倍、最长 1 小时（NetProxy `worker/worker.go:25-26`、`:297-350`、`:365` 的瞬时失败退避），期间有网络事件或设置变化仍立即判定；重试成功后状态里的失败说明清掉。
- 网络事件订阅失败或中断时按 1 秒起、最长 30 秒退避重新订阅，订阅先于判定，订阅恢复后补判定一次；状态锁忙时只重新判定、不再无谓执行切换。
- 网络事件持续不断时最晚在第一条事件后 4 秒判定一次（以前要等连续 0.8 秒没有事件，事件不停就一直不判定、挂着的重试也不跑）。

### 面板 / eBPF 诊断
- 「eBPF 诊断」结论给明确判断：可用 / 可用但有注意事项 / 无法确认 / 不可用，不再出现「部分必要检查无法确认，尚不能判断是否可用」。必要检查真的查不出时结论为「无法确认：必要检查「<哪几项>」查不出」，与 NetProxy 一致按能力检查未通过处理（接口回 422），不会写「可用」。之前每台设备都会出现的那 1 项「未确认」是本版核心诊断命令 `concord tools ebpf status` 没有内置 eBPF 程序对象、整体对象加载必然报「not built into this binary」，并非内核缺能力；现改列为「需启动验证」（程序类型与各辅助函数仍逐项用最小程序实测）。
- 套接字分配需要的「TC 私有网络命名空间与 veth」由 concordd 实测：读 /proc/config.gz 的 CONFIG_NET_NS / CONFIG_VETH（读不到时看 /proc/self/ns/net）、/proc/self/status 的 CAP_SYS_ADMIN / CAP_NET_ADMIN，缺一项即判「不可用」，读不到才列「需启动验证」并给出自查命令。「没有指定本机出口网卡」「没有配置共享网卡名」改为「说明」，不再算警告。
- 所有检查项改为中文标题与说明；真正查不到的必要项写明是哪项、系统返回什么、怎么自查。新增「必要检查」统计与「已通过的必要检查」清单。
- 开启假 IPv6（IPV6_FAKE=1）时诊断报告是否生效（未生效写原因：本机路径关闭、本机 IPv6 关闭）、假地址、IPv6 优先级与 CONFIG_DUMMY；假地址是 ULA（「优先 IPv4」或自定义 ULA）时提示双栈目标按 RFC 6724 走 IPv4，要用 IPv6 请在「IPv6 优先级」选「优先 IPv6」。诊断同时报核心 IPv6 的实际状态。
- 状态接口 `fake6.projected` 在 EBPF_LOCAL_IPV6=0 时为 false（此时生成配置会报错，假 IPv6 不生效），以前误报 true。

### 面板 / 覆写
- 「覆写 → 常规 → IPv6」如实显示核心 IPv6：本机或共享 eBPF 路径开启且接管 IPv6 时，核心 IPv6 必然开启，开关显示为开并锁定，副标题注明「已由 eBPF IPv6 接管开启」；`?a=options` 应答新增 `IPV6_EFFECTIVE`、`IPV6_BY_EBPF`（与配置生成同一判断）。以前默认配置下开关显示关，核心实际开着 IPv6。

### 面板 / 应用结果
- 应用没生效时提示条分开写「设置文件：已还原」与「核心运行：已恢复 / 未改动 / 恢复失败：原因」；核心因应用失败被停下时错误卡标题写「应用失败，核心已停止」等，状态徽章为「已停止」。
- 面板等待各项操作（切换模式、添加 / 更新配置、kite-cn、远程脚本地址、设置、启停核心等）的时长改按后台最坏耗时（含等锁）加余量，不再比后台先报超时。
- 覆写里 IPv6、嗅探、订阅 DNS 只接受 0 / 1，写入多位值回 400。

### 面板 / 模块升级
- 面板「升级模块」改为后台任务：点下即返回，面板跟随进度（检查、下载、校验、安装、恢复）直到结束；安装时后台被重启也不中断，结果在重启后仍可读到。升级不再因面板后台自己持锁而卡住 120 秒后失败；安装即生效，不必重启手机（模块列表里的版本号等下次重启更新）。
- 升级安装失败或超时后，升级前在跑的核心会被重新启动，结果里写明核心已恢复 / 仍在运行 / 未能恢复（需在面板手动启动）。
- 订阅与 kite-cn 网段自动更新下载期间不再占用状态锁，慢网络下不会卡住面板的应用、切换模式；下载期间订阅地址被改过时放弃这次结果。kite-cn 列表一次只下载一个，已下载但核心正忙时稍后自动重新加载。

### 应用图标与 HTTP
- concordd：恢复从 APK 读取应用图标（`?a=appicon`，限 2 并发、按 APK 变更失效）；HTTP 在读正文前先鉴权，限制头部 16 KiB、头 5 s/整请求 15 s/写 30 s 期限，拒绝 chunked（411）、非法 Content-Length（400）与 API 的 HEAD（405）；代理组图标下载改为按地址去重、最多 4 并发，忙时立即 404（fix/http-api-icons）。
- 面板：访问控制显示应用图标（管理器 WebUI 有 `ksu://icon` 时先用，否则 `?a=appicon`；进入视野才请求、最多 2 并发、忙时按 Retry-After 重试、无图标记住并显示占位）；代理组图标同样限 4 并发并在忙时重试。concordd：静态页面允许 HEAD（与 GET 同头、无正文，按 NetProxy），HEAD 的任何回应都不带正文；管理接口对 GET/POST 以外的方法（PUT、DELETE、PATCH、OPTIONS…）验过密码后回 405（Allow: GET, POST），不再按 GET 执行；读 APK 图标时各条目按声明大小先行限制，resources.arsc 超过 16 MiB 的应用显示占位图标。

## r11（2027-01-02）

> 模块版本 v0.1.3（versionCode 1001）。本版经 CI 验证（含 build 与模拟器集成测试），尚未真机验证；真机点按清单见 `docs/device-check.md`。

### 服务
- 应用 / 回滚 / 重新加载失败后放回的配置若监听器仍起不来（例如 kite-ebpf 挂载被拒），核心会被停止并在「上次错误」写明原因，面板显示「启动失败」而不是「运行中」（对齐 NetProxy：恢复旧配置也起不来时启动失败）。
- 启动时核心在控制器应答后、就绪前退出，现在算启动失败：`run/last_error` 写「核心在就绪前退出：<核心日志的失败行>」，不再记成已启动、不再把这份配置存为「上次可用配置」；启动前退出同样写真实原因，不再是通用的「核心意外退出」。每次启动先清掉上一次的错误，端口占用、监管进程启动失败、控制器未监听各写自己的原因（NetProxy `lifecycle_process.go:104/:122`、`lifecycle.go:242-249`）。
- 面板保存设置后热重载未通过（如监听器没起来被拒），`settings.ini` 恢复为保存前的内容，应答带 `restored: true`；以前新值留在文件里，下次启动 / 开机必然失败（对齐 NetProxy host/config_transaction.go 的事务恢复）。
- 核心 / 守护进程是否在跑改为按 `/proc/<pid>/exe` 与 `bin/concord`（启动瞬间 `bin/gidrun`）/ concordd 本体全路径比对、排除自身与僵尸进程，并校验 pid 文件写入时的 boot_id；开机时清掉上次开机留下的 `run/concord.pid`、`run/concordd.pid` 与 `run/api.lock`。以前只看命令行含不含 “concord”，重启后 pid 撞号会把 `concordd boot` 等进程当成核心：开机不启动核心，或停止时误杀（对齐 NetProxy service/control.go processMatches）。

### 核心 eBPF
- eBPF 入站关闭时若有钩子卸不掉，不再让下一次应用 / 重载一直报 `eBPF self-bypass tracker is already configured`、kite-ebpf 要到重启核心才恢复：保留项交给下一个入站启动时重试（对齐 sing-box 每次重载新建箱子的行为）。
- 内核能力检查不通过时，kite-ebpf 的启动错误写出是哪一项、为什么（`eBPF capability FAIL: <项目> (<原因>)`，与 sing-box / NetProxy 相同），不再只有「1 required failure(s)」。

### 配置生成
- `EBPF_LOCAL_BYPASS_PRIVATE_ADDRESS=0` / `EBPF_SHARED_BYPASS_PRIVATE_ADDRESS=0` 现在生效：绕过网段 kite-bypass 不再含私有 / 局域网网段（10/8、192.168/16、fc00::/7 等 13 个，与 sing-box 私有目的前缀表相同），它们只由这两个开关决定，照 NetProxy；以前关掉开关后这些目的地址仍然直连。
- eBPF 入站只在 DNS 真正运行假 IP（`enhanced-mode: fake-ip`，v6 段另需 IPv6 开启）时拿到 FakeIP 网段（照 sing-box `protocol/ebpf/inbound.go:369-375`）；以前 redir-host / normal 下也把默认的 198.18.0.1/16 当成 FakeIP 段，`EBPF_FAKEIP_ICMP=reply` 会替不存在的假 IP 回应 ping 而不是报错。

### eBPF 入站
- 本机数据平面为 cgroup 时，生成的 `local.bypass-mark` 不再自动加入 ROUTING_MARK（只写 `EBPF_LOCAL_BYPASS_MARK`），与 NetProxy 一致。此前 Android 15+ 上 cgroup 数据平面必然报「cgroup bypass mark requires bpf_getsockopt(SO_MARK) … attach cgroup SO_MARK probe: Operation not permitted」，监听器起不来。
- socket_assign 数据平面同样不再自动把 ROUTING_MARK 写进 `local.bypass-mark`（两种数据平面都只写用户设置的 `EBPF_LOCAL_BYPASS_MARK`，为空不写该键），与 NetProxy 默认的 socket_assign 配置一致。核心自己的连接照旧不被接管：每个核心套接字按 cookie 登记进自旁路表，TC 本机出口程序先查它再放行（与 NetProxy / sing-box 相同）。
- cgroup 数据平面 SO_MARK 探测挂载失败时的报错改用 Go 文本，与 sing-ebpf 一致：`attach cgroup SO_MARK probe: (create link: operation not permitted | attach program: operation not permitted)`，不再是 Rust 的 `Operation not permitted (os error 1)`。
- 假 IPv6（`local.fake6`）由核心真正建拆：cgroup 数据平面下创建 dummy 网卡 concord6、假地址与每个无真实 IPv6 的上行网络表里的默认路由，切网时重算，关闭时拆除。此前核心只校验该字段、从未创建 concord6，假 IPv6 一直不生效。socket_assign 下同样应用，并把本机出口程序也挂到 concord6（clsact egress），进入 concord6 的应用 IPv6 由核心接管；切网时若 concord6 上的过滤器被外部删掉会补挂，关闭时摘过滤器失败也照样删除 concord6（两处错误一并报告）。「eBPF 诊断」的附着列表单列 concord6，角色为 `fake6`。
- 假 IPv6 开着但本机路径关闭（`IPV6_FAKE=1`、`EBPF_LOCAL_ENABLED=0`）时，生成配置会出一条 WARN 说明 `local.fake6` 未写出（以前静默丢弃）；状态接口 `fake6` 增加 `projected`（生成的配置是否带 `local.fake6`，与生成用同一判断，`EBPF_LOCAL_ENABLED=` 留空按缺省开启计）。

### 面板
- 应用配置被核心拒绝（`REJECTED`：核心接受了配置但监听器没起来、已回退）时，保存设置 / 覆写、「重新生成并应用配置」、配置页的应用提示改为失败（红色），不再显示成功；只有 `OK` / `SAVED` 算成功（对齐 NetProxy：任何应用错误都回滚并报错）。
- 「工具 → 网络 → 虚拟 IPv6 状态」只显示假地址与优先级；状态接口 `fake6` 去掉 `address`、`state`、`dummyLink`、`tables`、`nets`、`fake6Drop`、`redirected6`。这些来自 kited 时代的 `run/kited/state.json`、`run/ebpf.features`、`run/ebpf.probe.json` 和 `KITED_STATS` 计数表，r30 起已无写入者，一直为空（NetProxy 宿主同样不读数据面状态，数据面情况看「eBPF 诊断」）。
- 「工具 → 网络 → 本机」去掉「cgroup 接管状态」行：它读状态接口 `localPlane.state`，concordd 自 b3 起不发这个字段，该行从未显示（钩子状态看「eBPF 诊断」；挂载失败时核心监听器启动失败，`service start` 失败，错误卡显示「启动失败」）。
- 窄屏（360–412px）各页不再横向溢出：长路径 / URL / 节点名 / 错误换行；仪表盘「上次错误」长文本折叠（展开全部 / 复制）；核心未运行且上次错误是监听器故障时错误卡标题为「启动失败」。
- 面板去掉已无调用者的 `localPlaneSetting`（把旧值 `tc` 读成 `socket_assign`，唯一调用者是上面去掉的「cgroup 接管状态」行）：concordd 的 `status.localPlane.setting` 自 b3 起报迁移后的 `EBPF_LOCAL_DATA_PLANE`（socket_assign / cgroup），面板与 concordd 同包发布，不会再收到 `tc`。

### 启动
- `service start` 等核心打出 `[INFO] started` 的上限由 10 秒改为 30 秒，自核心启动起算（照 NetProxy `lifecycle.go:23` `serviceReadyTimeout`）：慢机上晚于 10 秒才报出的监听器故障不再被当成启动成功。

### 停止、重启
- 停止核心时给它 10 秒自己收尾（拆 eBPF 入站、路由等），超时才强杀，照 NetProxy `serviceStopTimeout`；以前 1 秒就强杀，核心自己的退出清理（3 秒）常被打断，留下的残留会让下次启动失败。强杀时 `service stop` 返回失败并写 `run/last_error`「核心已强制终止，无法确认入站及路由清理，请重启设备后重试」（NetProxy `ErrForcedTermination`），`service restart` 此时不再启动新核心；启动前清理的残留核心也同样等待，强杀则本次启动失败。

## r10（2027-01-02）

> 模块版本 v0.1.2（versionCode 1000）。本版经 CI 与 Android 模拟器（API 34）验证；真机点按清单见 `docs/device-check.md` §8a。

### 架构
- **eBPF 数据面对齐 NetProxy 出货核心**（reF1nd/sing-box e04d310 + sing-ebpf 57b271b，宿主 NetProxy dfa07887）：核心里的 eBPF 入站（`native/core-ebpf`，Rust 移植，仓库内不含 Go）按 sing-box 的 `ebpf` 入站字段工作，分本机（local）与共享 / 热点（shared）两条路径；本机接管方式 `EBPF_LOCAL_DATA_PLANE`（默认 `socket_assign`，可选 `cgroup`）；共享路径 `EBPF_SHARED_DATA_PLANE`（默认关；默认 `socket_assign`，可选 `packet_rewrite`）。不再有 TProxy 端口、iptables / ip6tables 辅助规则和按网卡拦截。
- 核心异常退出后 concordd 只记录（service.log、run/last_error），不再自动重启、不再替核心清理 eBPF；遗留由下次启动的 eBPF 入站回收（NetProxy 同样只上报）。
- eBPF 入站的 UDP：默认 TCP+UDP + `socket_assign` 下接上回包套接字池的定时清理（sing-box `lifecycle_start.go:258-260` 的 reply sweeper），以前这一步未接线会让默认配置启动失败；关闭顺序照 `lifecycle_close.go:129-135`（NAT → 清理器 → 套接字池）。
- FakeIP ICMP「本机回应」（`EBPF_FAKEIP_ICMP=reply`）可用：本机 TC 路径与共享 `packet_rewrite` 路径都加载 ICMP echo 回应程序（照 sing-ebpf `tc_icmp_echo_reply.go`、`shared_network_backend.go`），诊断里能看到回应程序状态；以前选它会让 eBPF 入站启动失败。
- 绕过网段 kite-bypass 不再含 `::ffff:0:0/96`、`64:ff9b::/96`：eBPF 入站按 sing-ebpf `policy.go:169-171` 把 /96 的 IPv4 映射前缀还原成 IPv4，前者等于 `0.0.0.0/0`，会让本机与共享的 IPv4 全部绕过核心；后者会让 NAT64 合成地址（纯 IPv6 网络上的 IPv4 站点）直连。

### 启动、应用配置
- 核心起来但有入站监听（listener）没起来时按失败处理（照 NetProxy `lifecycle.go:247-251`）：`service start` 报启动失败、停掉核心、写 `run/last_error`，不记为可用配置；面板 / concordd 的应用、重载、回滚在核心回 2xx 后再读核心日志（最多 16 KiB），发现监听没起就按 REJECTED / ERROR 报告并放回原来运行中的配置。

### 设置（schema 5 → 6）
- 升级时自动迁移，只补键、改名，不改你的值：`DNS_HIJACK` → `EBPF_LOCAL_DNS_MODE` / `EBPF_SHARED_DNS_MODE`；`EBPF_DIRECT_CN` → `EBPF_LOCAL_BYPASS_CN` / `EBPF_SHARED_BYPASS_CN`（原严格 / 宽松两档都迁为开）；`EBPF_LOCAL_PLANE` → `EBPF_LOCAL_DATA_PLANE`（tc → socket_assign）；`HOTSPOT_IFACES` → `EBPF_SHARED_INTERFACE`（通配词展开为固定网卡列表）；`WIFI_DIRECT_SSIDS` → `WIFI_BLACKLIST`（有名单时 `WIFI_POLICY_ENABLED=1`）。新装默认照 NetProxy `android.json`。
- 新增：`ROOT_POLICY`（default / include / exclude，Root 用户是否经代理）、Wi-Fi 策略五键、`EBPF_UDP_FRAGMENT`、`EBPF_FAKEIP_ICMP` 等 sing-box 字段对应的键；写入前按 NetProxy 的校验规则检查，拒绝文本与 NetProxy 一致；保存前先生成并用核心检查候选配置。
- 退役（行保留、值不动、被忽略，迁移日志各记一行 INFO）：`TPROXY_PORT`、`BLOCK_IPV6`、`FAIL_MODE`、`WATCHDOG`、`WATCHDOG_MAX`、`TPROXY_MARK`、`ROUTE_TABLE`、`RULE_PREF`、`EBPF_STEER_MARK`、`EBPF_ROUTE_TABLE`、`EBPF_RULE_PREF`、`SKIP_BAD_NODES`、`HEALTH_TUNE`、`HEALTH_MIN_INTERVAL`、`KEEPALIVE_TUNE`、`UPDATE_VIA_CORE`、`SUB_TLS_VERIFY`、`GEO_AUTO_UPDATE`、`GEO_UPDATE_HOURS`。

### 删除的功能（NetProxy 没有）
- 核心单独更新（`concordd update core`）；核心只随模块更新。
- Geo 数据库单独更新（`concordd geo update`）；Country.mmdb / GeoSite.dat 随模块包更新。国内网段改为规则集 kite-cn，从 MetaCubeX meta-rules-dat 下载、每天刷新，立即刷新用 `concordd kitecn update` 或面板资源页。
- 出口 IP 查询、应用图标 / 应用名读取、订阅节点跳过与健康检查改写、模块更新经核心下载、订阅不校验证书。

### 面板
- 设置页迁到 schema 6：网络设置、Wi-Fi 策略、经 concordd 切模式、eBPF 诊断改为读核心给的文本；去掉出口 IP、应用图标、退役键与核心更新行。
- 修复：可选列表设置可以清空；策略组测速全部超时时显示超时而不是报错；仪表盘更新订阅时应用失败按错误报告；读不到策略组名时可手填自定义规则目标。

### 真机检查
- `docs/device-check.md` §8a 新增面板点按项 S1-18…S1-22：上游 DNS 可清空与校验、UDP 分片 / FakeIP ICMP 开关、代理页空状态「启动」、网络页只读状态行、订阅自动更新。

### 安装
- 覆盖安装时先调用旧版本自己的 `service stop`，失败则恢复服务并中止安装；装前核心在运行的，装完重新 `service start`（照 NetProxy customize.sh）。安装器本身不再运行 iptables。

## r9-fix3（2026-12-29）

### 新增
- **国内直连三档**（`EBPF_DIRECT_CN` 0 关 / 1 严格 / 2 宽松，settings schema 4 → 5，已装的 1 保持严格）：宽松档参考 NetProxy 的 geoip:cn 提前绕过，国内 IP 总在 eBPF 层直连，规则顺序门槛只给告警；`run/cn_direct.json`（状态接口 `cnDirect`）新增 `mode`、`warnings`，面板 工具 → 网络 → 国内直连 改为三档选择并列出被覆盖的规则；全局模式下宽松档国内 IP 仍直连。
- **按应用 uid 保留进程规则**：分应用名单支持 `用户ID:包名`（工作资料 / 应用分身），包名解析为每个 Android 用户的 uid；`GEOIP,CN,DIRECT` 之前的 `PROCESS-NAME,<包名>` / `UID,<n>` 规则在严格档不再挡住国内直连、在宽松档不再列为被覆盖，这些 uid 写进 `run/kited/cn_exclude_uids.txt`，核心 `ebpf:` 段 `direct-cn-exclude-uid-file`，其国内流量仍交给核心按规则走（tc 档与 cgroup 档一致）。`cnDirect` 有覆盖时多 `uidRules` / `excludeUids`；GET /ebpf `cn_exclude_count`，计数器 `cn_excluded`。
- **本机接管方式（实验性）**：`EBPF_LOCAL_PLANE`（`tc` 默认 / `cgroup`）。cgroup 档用 cgroup v2 套接字钩子（connect4/6、sendmsg4/6）按与 tc 档相同的名单、直连表和 DNS 规则在 connect() / sendmsg() 时判定，上行口只搬运被判定的包；需要 Linux 5.7+ 与 cgroup v2，不满足时数据面不启动（不回退 tc）；热点 / USB 共享客户端始终走 tc。默认 tc，生成的配置与数据面不变。无 iptables。
- **Wi-Fi 自动直连**（`WIFI_DIRECT_SSIDS`，空格分隔的 Wi-Fi 名称，默认空=关闭；面板 工具 → 网络 → Wi-Fi 自动直连）：默认网络是名单里的 Wi-Fi 时，concordd 经核心控制接口把模式切到 `direct`，离开后恢复切换前的模式。期间手动改过模式（面板或其他客户端）就不再覆盖，直到离开这个 Wi-Fi；核心重载 / 重启带回配置里的模式时会重新切到直连。SSID 依次从内核 nl80211、`cmd wifi status`、`dumpsys wifi` 读取；Android 10 起未开启定位时系统给出 `<unknown ssid>`，状态里说明原因并保持原状态。状态接口新增 `wifiDirect`。数据面不变：直连模式下流量照旧经 eBPF 交给核心，由核心直连；国内直连等 eBPF 快路径不受影响。未在真机验证。
- **eBPF 能力诊断**：`concordd ebpf probe --json`、面板 API `a=ebpf_probe` 与面板「工具 → eBPF 诊断」，检查 TC、IPv4/IPv6 直连表（LPM）、cgroup v2 套接字钩子、BTF 与冲突，给出中文结论、原因和建议；结果写 run/ebpf.probe.json（「虚拟 IPv6」页的 dummy 网卡支持重新有数据）。
- **启动前预检**：缺少必要 eBPF 能力时 `service start` 不启动核心，原因写 service.log 和 run/last_error，不自动降级。

### 修复
- 严格档国内直连在运行中经核心控制接口切到全局（`PATCH /configs`）后，国内 IP 仍在 eBPF 层直连、绕过核心：现在严格档生成的 `ebpf:` 段带 `direct-cn-modes: [rule, direct]`，核心每次重载（含 `PATCH /configs`）按当前模式取用，全局模式下关掉国内直连（`GET /ebpf` 显示 `direct-cn: false`），切回规则模式自动恢复；Wi-Fi 自动直连切到的 direct 模式保持国内直连。宽松档不变（任何模式都直连）。面板「网络 → 国内直连」在严格档、核心处于全局模式时读核心的 `GET /ebpf` 显示实际状态：核心已暂停国内直连时说明切回规则模式后自动恢复；核心仍在直连（重载未完成或旧核心）时才给警告。未在真机验证。
- 国内直连按 uid 保留进程规则时，排除文件 `run/kited/cn_exclude_uids.txt` 写不出来，门槛以前照样放行，而核心把缺失的文件当作「谁都不排除」，这些应用的国内流量会绕过规则直连。现在写入失败（且有 uid 要排除）时，这些进程规则重新算作阻挡：严格档关闭国内直连并写明是第几条规则，宽松档把它们列为被覆盖，`ebpf:` 段不再写 `direct-cn-exclude-uid-file`，生成日志给出 `WARN`。运行中文件被删时，看守下一轮就重写，不再等应用列表变化。
- Wi-Fi 自动直连在 eBPF 看守持有状态锁时读 Wi-Fi 名称（`cmd wifi status`、`dumpsys wifi`、nl80211 和控制接口调用），繁忙手机上最坏约 16 秒占住锁，面板的启动 / 停止 / 应用要等或返回 409：现在看守同步完数据面就放锁，Wi-Fi 名称和核心模式在锁外读取，只有切换本身（一次 `PATCH /configs`，最多 3 秒）再拿锁；期间有人持锁、规则已撤或核心重载过就放弃这一轮，下一轮重读（F2-4）。
- `WIFI_DIRECT_SSIDS` 以前按每个空格拆分，名称含空格的 Wi-Fi 永远匹配不上：现在含空格的名称用单引号括起来，如 `Home 'My Cafe 5G' 家里`；单引号只在词首开始、在空格或末尾前结束，名称里的撇号（`Bob's`）不用括，原有设置读法不变；单引号没闭合时设置被拒绝，32 字节上限按名称计；settings.ini 里的注释写明这种写法（F2-3）。
- 仪表盘「出站模式」卡片在 Wi-Fi 自动直连切到直连时写明来源（哪个 Wi-Fi、离开后恢复成什么模式、手动切换会暂停自动切换），手动选过时说明自动切换暂停到离开这个 Wi-Fi（F2-5）。
- 读控制接口端口的几处写法不一致，`CONTROLLER_PORT` 超出 1–65535 时各自得到不同端口（70000 被截成 4464、回退 9090 或钳到 65535）：现在 concordd 拨核心控制接口、状态接口的 `controllerPort` 和生成配置里的 `external-controller` 都由同一处读取，非法值回退 9090（以前 0 或非数字会写出 `127.0.0.1:0`）；合法设置行为不变（F1-4）。

## r9-fix2（2026-12-29）

### 修复
- **r9-fix1 所有节点连不上**：源码构建的核心没有带 CA 根证书。上游把 `assets/ca-certificates.crt` 编进核心当信任库，仓库里只是空占位文件，由上游发布流程填入 curl 的 CA 包；`cargo xtask build-core` 没有这一步，而 musl 版核心在手机上又找不到系统证书（它按桌面 Linux 去 `/etc/ssl` 找），于是信任库为空，DoH（dns.google、cloudflare-dns.com 等）和经节点的 HTTPS 全部 `UnknownIssuer`，测速超时、出口查询 502。现在 `build-core` 按 `tools/core.lock` 固定的同一个 curl CA 包（`cacert-2026-09-25.pem`，sha256 校验）填入，编出来的核心少于 100 个证书就报错；concordd 启动核心时再用 `SSL_CERT_DIR` 指向 Android 系统证书目录（`/apex/com.android.conscrypt/cacerts`、`/system/etc/security/cacerts`，存在的才加，和上游 Android 版读的目录一致，不含用户自装证书）。
- 订阅自带的 DNS 走代理组（如 `https://dns.google/dns-query#节点选择`）却没写 `proxy-server-nameserver` 时，节点自己的域名也要经这些 DNS、经节点解析，用域名写的节点永远连不上：生成配置时补上 `proxy-server-nameserver: [223.5.5.5, 119.29.29.29]`（普通 DNS，不经代理），并在订阅日志里提示。订阅自己写了的不动。
- 受看守的核心也拿到 65535 的打开文件数上限（以前只有 `service start` 进程自己和无看守启动的核心有，看守的核心继承 concordd 的上限）。
- 设置页改「热点代理 / 热点网卡 / 分应用模式与名单 / DNS 上游 / 假 IPv6」后，核心的 `ebpf:` 段以前要等别的改动才更新（切换分应用模式在数据面上不生效）；现在这些键会重新生成并应用配置，核心原地重载数据面（连接可能被重置）。
- `FAIL_MODE=closed` 的三处空窗补上：核心崩溃后先全部拦截再清理 eBPF；`service rules up` 等核心报告数据面期间先全部拦截；拦截链切换时先建新链再删旧链。终端里运行 `concordd service rules up|down` 现在也拿状态锁，不再和看守轮询交错。
- 应用 / 回滚 / 重载配置时，`PUT /configs` 的路径做 JSON 转义；核心拒绝回滚某个历史版本时，面板显示核心给的原因。
- 以上未在真机验证。

### 新增
- **国内 IP 在 eBPF 层直连（实验，默认关）**：设置 `EBPF_DIRECT_CN`（面板「网络 → 国内直连」）。打开后 concordd 从 `run/Country.mmdb` 解出中国大陆 IPv4 / IPv6 网段（写到 `run/kited/cn4.txt`、`cn6.txt`），核心把它们放进 eBPF 直连表，这些目的地址不再进核心（参考 daeuniverse/honk 的 routing 设计）。只有配置是规则模式、且规则在 `GEOIP,CN,DIRECT` 之前没有可能把国内地址分到别处的规则（域名 / GEOSITE / RULE-SET / 其他 IP / 进程 / 端口规则、REJECT、策略组）时才生效，否则保持关闭，面板写明是第几条规则挡住的。Geo 数据库更新后网段跟着更新。IPv6 网段写入失败或文件缺失时只记警告，不影响核心启动。运行中在面板把模式切到「全局」不会重新生成配置，国内 IP 仍在 eBPF 层直连（需要全局时请先关这个开关）。未在真机验证。

## r9-fix1（2026-12-29）

### 两进程（未发版）
- 目标：运行时只剩两个常驻进程（参考 NetProxy-Magisk 的 netproxyd + sing-box）：`concordd`（面板接口、订阅调度、网络监听、统计、核心管理）和 concord 核心（代理和分流，同时加载、管理 eBPF 数据面）。去掉 kited 进程、`concordd ebpf run` 看守和 `concordd guard`；核心停止后只剩 concordd。
- **撤回 r9 的「concordd 崩溃后自动拉起」**：看门进程 `concordd guard` 删除，`concordd web start` 直接起 `concordd serve`（新会话、oom_score_adj -1000）。concordd 被杀 / 崩溃后面板、核心看守和自动更新停到下次 `concordd web start` / `service start` 或重启手机；核心不受影响，下次 serve 会接管它。升级后还在运行的 r9 看门进程在第一次 `web stop` 时一并停掉。
- eBPF 数据面从 kited 进程搬进库 `native/core-ebpf`，由打了补丁的核心加载（配置生成写 `ebpf:` 段，订阅自带的 `ebpf:` 段丢弃；状态见核心 `GET /ebpf`；网络切换时核心自己关连接、清 DNS 缓存）。内核里的程序名、tc handle、pin 目录不变，旧 kited 与新核心能互相清理。核心异常退出（含被 SIGKILL / OOM）后 concordd 先清掉 eBPF，再按 `FAIL_MODE` 处理。
- 核心是静态程序，concordd 直接执行它，`lib/`（musl 加载器和运行库）不再随包，安装时删除旧版本留下的 `lib/`。
- 核心随模块更新：上游官方发布物是动态链接、不带 eBPF 的，`concordd update core` 会拒绝替换并说明原因，面板「工具 → 更新」去掉了升级核心按钮；以前从面板升级过的上游核心在安装时被换回随包的核心。
- **终端命令变化**：`concordd ebpf` 只剩 `status` / `diag`（读核心的 `GET /ebpf`）；`check` / `up` / `down` / `ignored` / `legacy-down` 删除，eBPF 配套 ip / ip6tables 规则由内部命令 `concordd service rules up|down` 下发（规则本身不变，`service start / stop` 和看守自动调用）。`run/kited.events`、`run/kited.rc`、`run/ebpf.probe.json` 不再生成。
- concordd 在规则生效期间每 2 秒读一次核心的数据面状态，`FAIL_MODE=closed` 的按网卡拦截、`last_error` 提示和各功能（按应用分流、热点、IPv6、假 IPv6）的兜底跟着核心的状态变化（以前跟着 kited 的事件）。
- 模块不再带 `bin/kited`，安装时删除旧版本留下的；就地升级后仍在运行的 r9 kited / 看守在第一次停止或启动时按 pid 停掉。
- 以上全部未在真机验证。

### 核心
- 核心改为从源码构建：上游 concord-net/concord main 固定提交 `7305c410`（2026-12-25，v0.1.1+3 之后 43 个提交）加本仓库 `native/core-patches/` 的补丁，`cargo xtask build-core` 编成静态 aarch64 musl（不再下载预编译的 v0.1.1+3 发布物，`tools/bins.lock` 不再有核心）。版本名 `v0.1.1+3-main.7305c41`。不含可选的 Tailscale 库（静态核心加载不了，构建也不用 Go）。核心是 GPL-3.0-or-later，补丁与构建方法都在本仓库源码里。

### 开发
- `cargo xtask build-core [--prepare]`：按 `tools/core.lock` 取上游提交、按顺序打补丁（打不上时报出补丁名、提交和 git 的原因）、编译并确认是静态 ELF，放进 `files/bin/concord`（`OUT=` 另放）。CI 新增 core 任务（交叉编译 + 缓存），build 任务用它的产物。

以下只改开发和 CI 用的工具与测试：

### 开发（两进程）
- `native/kited` 和 `cargo xtask build-kited` 删除；CI 的 kited 任务删除，它对 eBPF 对象的检查（llvm-objdump、`cargo xtask stackcheck`）移到 core 任务，对核心嵌入的对象运行；打包时出现 `files/bin/kited` 即失败。测试里读 kited 源码的检查改读 `native/core-ebpf`，检查数不变。

### 开发
- 构建与 CI 脚本改成 `cargo xtask`（在仓库根目录运行）：`tools/build-panel.sh` → `cargo xtask build-panel [--no-install]`，`tools/fetch-bins.sh` → `cargo xtask fetch-bins`，`native/kited/build.sh` → `cargo xtask build-kited`，`native/kited/tools/stackcheck.py` → `cargo xtask stackcheck`；行为、下载地址、校验和输出路径不变。
- 测试替身改成 Rust：订阅服务器、模拟核心控制器、核心探测入站（原 `server.py`、`mock-controller.mjs`、`mock-probe.py`）在 `native/concordd/tests/common/doubles.rs`，测试 APK（原 `mkapk.py`）在 `apk.rs`，配置生成的 YAML 比较（原 `norm.py`）在 `yaml.rs`；新增测试专用依赖 `miniz_oxide`（不进发布的二进制）。
- 多调用桩 `concord-stub`（`tests/common/stub.rs`）按 argv[0] 扮演数据面测试里的 ip / iptables / ip6tables / tc / pidof / kited 和生成器剔除节点用的一次性核心，调用记录在 `$STUB_DIR/calls`；golden 不变、检查数不减。
- 其余测试里按场景写的 Shell 桩（service / ebpf 桩、pm、ksud、curl 包装、gidrun、ping、nc、am、当假核心用的 sleep）也改成 concord-stub 的角色（`common::stub_with`：设置追加在桩文件尾，被复制或在空环境里运行时仍有效）；只剩 `v6fake.sh` 和 api 对照用的冻结 CGI 调用的脚本保持 Shell。
- 测试里内联的 Python 假进程改成 Rust：假核心（TProxy 监听 + 控制器、忽略 SIGTERM 的变体）是 concord-stub 的角色，占端口的监听器、数据面测试的控制器、出口查询的探测入站、Geo / 图标下载源是测试进程里的线程，api 延迟基准是 Rust 客户端。Python 只剩面板端到端的 Playwright 和两处 JSON 比较断言。

## r9（2026-12-29）
模块换代：除 KernelSU / Magisk 要求的 4 个入口（customize.sh、service.sh、action.sh、uninstall.sh，各只剩几行）外，所有脚本都并入常驻程序 `bin/concordd`（Rust），设备上已没有其他 Shell 脚本。面板、透明代理和设置项的用法不变，**终端命令和少数下载 / 设置规则有变化，升级前请看「升级注意」**。同时包含面板第二轮真机修复（检查更新的错误原因、出口 IP 经节点查询等）。版本号从 `r8-fixNN` 改为 `r9`（versionCode 900，管理器会正常提示更新；以后的修复版是 `r9-fixN` / 900+N）。

### 升级注意（请先看）
- **终端命令改了**。旧脚本已删除，没有转发：

  | 以前 | 现在 |
  |---|---|
  | `sh /data/adb/concord/scripts/concord.sh start / stop / restart / status / apply / reload / rollback / panel / token / diag` | `/data/adb/concord/bin/concordd service start / stop / …`（子命令相同） |
  | `concord.sh web …` / `web.sh start / stop / status` | `concordd web start / stop / restart / status` |
  | `upgrade.sh check / module / core` | `concordd update check / module / core [auto / release / alpha]` |
  | `ebpf.sh status / check / diag` | `concordd ebpf status / check / diag` |
  | `geo.sh update [force]` | `concordd geo update [force]` |
  | `profiles.sh …`、`settings.sh …` | `concordd profile …`、`concordd settings …` |
  | `concordd start / stop / status` | `concordd web start / stop / status` |

  自己写的脚本、Tasker 任务或其他模块里调用了旧路径的，请改成新命令。动作按钮、开机自启、KernelSU 管理器页面已经改好，不用动。
- **订阅最大 20 MB**（远程覆写脚本 4 MB）。超过会拒绝并提示，以前不限。Geo 数据库最大 64 MB。
- **下载只用自带 curl**：先直连，失败且核心在运行时再经核心试一次；不再回退到 busybox wget 或临时起一个核心下载。`SUB_TLS_VERIFY=0` 现在表示 curl 不校验证书。下载失败的提示改成统一的中文原因（域名解析 / 连接 / 超时 / TLS / 证书 + curl 原文）。
- **settings.ini 里同一个键写了多次时，第一个生效**，开机、安装、面板和所有命令都一样。以前开机 / 安装脚本用 `.` 读取，是最后一个生效。手工编辑过 settings.ini 的，请检查有没有重复的键，删掉多余的。
- 升级后第一次生成配置（启动 / 应用）时，会重新检查一遍订阅节点能否被核心解析（剔除不可解析节点用的缓存换了校验方式），节点多时这一次会慢几秒；之后照旧用缓存。
- service.log 里记录触发者的行改为 `concordd service restart: by …`、`concordd ebpf up: by …`（以前是 `concord.sh …` / `ebpf.sh …`）；按这些文字过滤日志的，请改一下。
- 检查更新接口总是返回结果，模块和核心两行各自写明成功或失败原因（以前整体超时会显示「检查更新超时」）。
- 从 r8 任一版本直接刷入即可。安装时会删除设备上已不用的旧脚本；旧版本还在运行的 eBPF 看守会在第一次停止或启动时一并停掉。

### 新增
- concordd 自己崩溃（被系统杀掉、异常退出）后自动拉起：由极小的看门进程 `concordd guard` 按 1、2、4…30 秒退避重启，重启后接管仍在运行的核心。以前 concordd 一旦退出，面板、核心看守和自动更新都会停到下次手动启动。
- 设置「检查更新 / 升级经核心」（`UPDATE_VIA_CORE`，默认关，面板「工具 → 更新」）：打开后核心运行时，检查更新和升级经核心按规则 / 所选节点访问 GitHub，适合直连 GitHub 不通的网络。
- 仪表盘的出口 IP / 组织改由模块经核心查询（核心本机入站 `PROBE_PORT`，默认 7894，只监听 127.0.0.1），显示的是所选节点真实的出口；切换节点、模式、配置或重启核心后自动重新查询，失败显示原因和「重试」。
- 安装时 concordd 没能跑完（无法执行等）会直接中止安装，不再装上一个缺文件的模块。

### 修复
- 检查更新只显示「检查更新失败：检查更新失败」、核心一行为空：现在每一部分写明失败的主机和原因，同时写进 service.log。
- 面板所有接口错误都显示「错误：详细原因」（脚本输出、curl 原因、退出码），不再只有泛化文案。
- 仪表盘出口 IP 总是「—」或显示直连的地址（以前是浏览器自己请求 ipinfo.io，是否经代理取决于浏览器）。
- 策略组读取失败时代理页一直转圈、仪表盘为空：现在显示原因和重试；核心重启 / 切换配置 / 重新应用后重新读取策略组和出站模式，旧核心的应答不会覆盖新的；全局模式下仪表盘先显示 GLOBAL；单节点测速超时显示「超时」，其他错误给出原因。
- 模块升级后、重启手机前订阅下载失败。
- 启动时偶尔误报「core exited」（刚起的核心进程短时间读不到命令行）。
- 诊断某一项超时时只杀了直接子进程，可能留下挂住的探测；现在终止整个进程组。
- service.log 记录触发者时，父进程命令行里的换行会把一条记录拆成几行。
- 卸载时先检查数据目录路径再停服务，空 / 相对 / `/` 的路径什么都不删。

### 性能
- 生成配置快约 10 倍、内存少一半以上（沙盒 aarch64：1 万个节点 0.10 s / 15 MB，旧 1.14 s / 63 MB；5 万个节点 0.50 s / 67 MB，旧 5.98 s / 179 MB）。
- 面板的订阅管理、设置、Geo 更新、检查更新、图标下载都在进程内完成，不再每次起 Shell；eBPF 配套的 ip / ip6tables 规则也由 concordd 直接下发，启停和网络切换时不再起 `sh`。

### 安全
- 订阅和远程覆写脚本在降权进程里下载（uid 9999，私有副本），只把检查过、确认是 Clash 配置的内容交给主进程。
- 与核心控制器的通信改为进程内 HTTP，面板密码不经命令行传递。

### 开发
- concordd 的行为测试全部迁成 cargo 集成测试（`native/concordd/tests/`，golden 原样复用、检查数逐项不减）；Shell 测试只剩四个入口的 `tests/entries.sh`（dash / mksh / busybox sh）。

### 真机检查建议（升级后花 5 分钟）
1. 刷入后重启，打开面板：仪表盘状态为运行中，出口 IP 显示节点所在地；切换一个节点，出口 IP 随之变化。
2. 动作按钮停止 / 启动各点一次，面板状态跟着变；`/data/adb/concord/run/service.log` 里能看到 `concordd service stop: by action.sh` 之类的行。
3. root 终端运行 `/data/adb/concord/bin/concordd service status` 和 `/data/adb/concord/bin/concordd ebpf status`：核心运行、kited 挂上了当前上行网卡、没有 `STALE`。
4. WiFi ↔ 移动数据来回切一次，网页仍然走代理（出口 IP 不变成本地）。开了热点 / IPv6 透明代理 / 按应用分流的，各试一下对应场景。
5. 面板「配置」里手动更新一次订阅；「资源 → 全部更新」一次；「工具 → 更新 → 检查更新」看两行结果。
6. 在 root 终端 `kill` 掉 concordd（`pidof concordd`），几秒后面板应能重新打开，核心不中断。
7. 检查 `settings.ini` 有没有重复的键；检查自己的脚本里有没有 `concord.sh`、`upgrade.sh`、`ebpf.sh` 等旧路径。
8. 有问题时附上 `concordd service diag` 的输出和 `run/service.log`、`run/kited/kited.log`。

### 详细改动

#### 面板第二轮真机修复
修复真机上检查更新只显示「检查更新失败：检查更新失败」、核心一行为空，仪表盘出口 IP / 组织总是「—」或显示直连的地址；全面排查错误被吞、只显示泛化文案的地方。
- 修复：面板只取后端 JSON 的 `error`，`detail`（脚本 stderr、curl 原因、退出码）被丢掉；现在所有接口错误都显示 `error：detail`。
- 修复（检查更新）：`upgrade.sh check` 没给出结果时（脚本早退、输出里夹着原始换行等），concordd 只回泛化文案。现在：结果 JSON 从输出里找出并修正（字符串里的原始换行 / 制表符转义）；真没有结果时返回脚本 stderr 最后几行和退出码，同时写进 service.log。`lib.sh json_str` 对换行 / 回车 / 制表符单独判断（不依赖 `[[:cntrl:]]`）；`concord --version` 只取第一行。每个部分失败时写明主机和原因（`curl_why`：域名解析 / 连接 / 超时 / TLS / 证书，附 curl 原文），失败也写进 service.log。两部分各自显示结果或原因，整体失败时两行都写「检查失败」，原因在下方。
- 修复（出口 IP）：原来是浏览器直接请求 `https://ipinfo.io`，是否经代理取决于浏览器本身有没有被代理、广告拦截，失败被吞成「—」，缓存只按「是否运行」。现在由 concordd 经核心查询：生成的配置多一个只监听 127.0.0.1 的 HTTP 入站 `concord-probe`（`PROBE_PORT`，默认 7894，用户 `probe`、密码为面板密码），concordd 通过它请求 `http://ip-api.com/json`（备用 Cloudflare trace），核心按规则 / 模式 / 所选节点转发；核心、配置、模式或任一策略组所选节点变化时重新查询（另外每 5 分钟）；失败显示原因和「重试」。
- 修复：策略组读取失败时代理页一直转圈、仪表盘为空，现在显示原因和重试；核心重启 / 切换配置 / 重新应用后重新读取策略组和出站模式（状态接口新增 `configAt`），旧核心的应答不会覆盖新的；仪表盘与代理页共用出站模式，全局模式下仪表盘先显示 GLOBAL；核心控制接口请求有超时；单节点测速只把超时显示为「超时」，其他错误给出原因；Geo 更新失败写明原因；升级、回滚、生成并应用等脚本没有输出结果时返回 stderr 和退出码。
- 测试：daemon 测试覆盖无结果的检查更新、带原始换行的结果、升级失败的 detail、经假核心入站的出口查询和三种失败；static 测试覆盖 `json_str`、`curl_why` 和真实 `upgrade.sh check` 的失败结果；面板端到端测试覆盖出口 IP 随所选节点变化、出口查询失败与重试、检查更新失败 / 部分失败的显示。

#### Shell 业务迁到 Rust（concordd 单一原生宿主）
- 配置生成改为 `concordd gen OUT`（Rust，`native/concordd/src/gen.rs`），删除 `scripts/gen.sh`、`scripts/gen.mjs` 和 `scripts/js-yaml.mjs`（3851 行）。YAML 由 saphyr-parser 0.5（锁定版本）解析，规则与原来的 js-yaml CORE_SCHEMA + 合并键一致：锚点 / 别名展开（别名展开总量有上限，防别名炸弹）、`<<` 合并键（显式键优先、多个来源先到先得）、不转换日期、重复键后者覆盖、BOM / CRLF、只允许一个文档。输出仍是同样的 JSON 格式；`tests/gen.sh` 32 个用例逐项语义对比全部通过，基准测试输出与旧实现逐字节相同。不可解析节点的剔除（sanitize）和覆写脚本也在 Rust 里：覆写脚本仍在自带 QuickJS 上运行（uid/gid 9999、15 秒、128 MB），现在以 JSON 收发配置；用户脚本本来就拿不到 js-yaml，接口不变（`main(config)`）。
- 耗时（沙盒 aarch64，静态 musl 构建，full 模式，不含 sanitize）：1000 个节点 0.02 s / 6 MB（旧 0.17 s / 29 MB）；1 万个节点 0.10 s / 15 MB（旧 1.14 s / 63 MB）；5 万个节点 0.50 s / 67 MB（旧 5.98 s / 179 MB）。
- 设备路径集中到 `paths::Layout`（`native/concordd/src/paths.rs`），设备上的目录布局不变。
- 模块 / 核心升级改为 `concordd update check|module|core [auto|release|alpha]`（`update.rs`，下载 `fetch.rs`，校验 `sha256.rs`）。`scripts/upgrade.sh` 只剩一行 `exec concordd update "$@"`（原 158 行），终端用法不变；面板的检查 / 升级在 concordd 进程内完成，不再起脚本。下载规则沿用原 vcurl（自带 curl、gidrun、CA、DoH 回退、失败原因文案、统一时限）；模块严格核对 `.sha256` 并确认 zip 里有 `module.prop`（concordd 自己读 zip，不再依赖 unzip / busybox），用 ksud / apd / magisk 安装；核心核对 `SHA256SUMS`、试跑、起不来自动回退。
- 新设置 `UPDATE_VIA_CORE`（默认 0，面板「工具 → 更新 → 检查更新 / 升级经核心」）：打开后核心运行时，检查更新和升级经核心的本机入站（`PROBE_PORT`，按规则和所选节点）访问 GitHub；凭据写进 0600 的 curl 配置文件，不出现在命令行。
- 行为变化：检查更新接口总是返回 200，挂起或失败由每一行自己写明原因（原来整体挂起时是 504「检查更新超时」）；`upgrade.sh` 不再读 `DIR` / `MODDIR` 环境变量，改用 `CONCORD_DIR` / `CONCORD_MODULE_PROP`（与 concordd 一致），`bin/concordd` 缺失时由 Shell 直接报「not found」；非法渠道参数直接报错退出（退出码 2）。
- 测试：面板端到端测试的假 GitHub 也提供模块 zip 与 `.sha256`、假 ksud 核对收到的是校验过的 zip，覆盖从检查到安装的完整链路；static 测试只核对 `upgrade.sh` 原样转发参数和退出码；daemon 测试覆盖检查失败写日志、升级失败的原因和锁释放。
- 代理组图标下载并入 concordd（`fetch::icon`），删除 `scripts/fetchicon.sh`：面板 `a=groupicon` 不再起 Shell。规则不变：连接 5 秒、每次 10 秒、不重试、最大 1 MB；核心运行时先以 root 直连（经 TProxy 规则走核心），再以核心 gid 直连；整个请求不超过 `CONCORDD_LIMIT_ICON`（20 秒）。超过 1 MB 的文件现在由 curl `--max-filesize` 直接拒绝（curl 63，「文件超过大小上限」）。daemon 测试覆盖两条路径、大小上限和不留半截文件。
- 删除 `scripts/upgrade.sh`（上一步只剩一行转发）：终端直接运行 `/data/adb/concord/bin/concordd update check|module|core`，用法和输出不变。今后迁进 concordd 的脚本直接删除，不留过渡薄壳；static 测试核对已删脚本在设备文件里没有调用者。
- 订阅管理并入 concordd：`concordd profile list|add-url|add-yaml|update|update-all|delete|select|set|set-url|get-*|put-*|rules|put-rules|groups|migrate`（`profile.rs`），删除 `scripts/profiles.sh`（335 行）。面板接口和自动更新在进程内调用，不再起脚本；安装时的 r7 迁移改为 `concordd profile migrate`，安装脚本顺带删掉设备上已迁走的旧脚本。命令、输入输出、退出码和文案与旧脚本一致：`tests/profile.sh` 用旧 `profiles.sh` 录制 56 条命令的 golden（输出、错误、`profiles/` 目录树与权限），新实现逐条对照通过。
- 订阅和远程覆写脚本改为降权下载：在 `concordd profile-worker`（本程序和 `bin/curl` 在 `/dev` 下的私有副本）里以 uid 9999 运行（直连用核心的 gid 3005，TProxy 规则放行；经核心那次用 gid 9999），只读 curl 输出的前 20 MB（脚本 4 MB），在 worker 里去 BOM / CR、检查是不是 Clash 配置、取三个响应头；守护进程只把检查过的内容放到位。每次 curl 有连接 / 总时长限制，一次任务 180 秒（`CONCORDD_LIMIT_DOWNLOAD`），全部更新整体 300 秒。concordd 不是 root 时拒绝下载。
- 行为变化：下载只用自带 curl：先直连，失败且核心在运行时再经核心试一次；不再回退到 busybox wget 和一次性核心下载。`SUB_TLS_VERIFY=0` 现在是 curl 不校验证书（原来是改用不校验证书的 wget）。超过 20 MB 的订阅被拒绝（原来不限）。下载失败的原因改为与检查更新相同的 curl 文案（如「下载失败：主机：服务器返回错误（curl 22：…）」，原来是 wget 的英文原文或「没有返回错误信息」）；远程脚本下载失败同样写明主机和原因。`groups` 不再把找不到 `profile.yaml` 的 grep 报错输出到 stderr。用法提示改为 `usage: concordd profile ...`。
- 设置并入 concordd：`concordd settings ini|migrate FILE|list NAME|default KEY|schema`（`settings.rs`，定义仍是 `scripts/settings.def`，编译时嵌入），删除 `scripts/settings.sh`（92 行）。安装脚本改为 `bin/concordd settings migrate`（移到 set_perm 之后，保证 concordd 可执行），并删掉设备上的旧 `settings.sh`；`ebpf.sh` 的保留地址段改由 `concordd settings list RESERVED4|RESERVED6` 读取。输出、迁移结果、退出码与旧脚本一致：`tests/settings/` 收了 10 份历代 settings.ini（r7 无结尾换行、r8-fix28、CRLF、空文件、schema 2 的几种 IPv6 假地址组合、比当前新的 schema、空和非数字的 schema 行），旧 `settings.sh` 迁移后的文件和输出作为 golden，新实现逐字节对照通过。
- 行为变化（设置）：用法提示改为 `usage: concordd settings ...`；文件不存在时报 `concordd settings: FILE missing`；不再读 `SETTINGS_DEF` 环境变量（定义就是编译进去的那份）。
- Geo 数据更新并入 concordd：`concordd geo update [force]`（`geo.rs`），删除 `scripts/geo.sh`；面板「资源 → 全部更新」和自动更新在进程内调用，不再起脚本，安装脚本删掉设备上的旧 `geo.sh`。规则不变：只更新已有的数据库、对照 `.sha256sum`、相同不替换、有更新时重载核心、全部成功才记时间。输出、退出码和文案与旧脚本一致（`tests/geo.sh` 的 golden 由旧 `geo.sh` 录制，只有用法提示不同）。下载经 `fetch.rs`（与检查更新相同的 curl 规则和失败原因文案）。
- `lib.sh` 删去已无 Shell 调用者的部分：`vcurl`、`ca_dirs`、`ca_bundle`、`curl_why`（文案由 concordd `fetch.rs` 的单元测试覆盖）、`meta_get` / `meta_set`、`current_id`、`valid_id`、`opt_get`、`find_bb` / `BB`、`PROF` / `OVR`、`SUB_UA` 默认值。
- 面板后端启停并入 concordd：`concordd web start|stop|restart|status`（`web.rs`），删除 `scripts/web.sh`；service.sh、customize.sh、uninstall.sh、action.sh、KernelSU 页面和 concord.sh 改为直接调用。输出、退出码、service.log 记录与旧脚本一致（新增 `tests/service.sh`，golden 由旧 `web.sh` 录制），只有用法提示改为 `usage: concordd web ...`。
- 新增：concordd 自身崩溃后自动拉起。`web start` 起一个极小的看门进程 `concordd guard`，由它运行 `concordd serve`；serve 被 lmkd 杀掉、panic 或崩溃时按 1、2、4…30 秒退避重启（运行满 1 分钟复位），`web stop`（SIGTERM）才真正停止；重启后的 serve 接管仍在运行的核心。原来 concordd 一旦退出，面板、核心看守和自动更新都会停到下次手动启动。
- 核心启停并入 concordd：`concordd service start|stop|restart|status|apply|reload|rollback TS|revisions|token|panel|diag|web ...`（`service.rs`），删除 `scripts/concord.sh`（320 行）。action.sh 只剩一行 `CONCORD_CALLER=action.sh exec bin/concordd service action`（判断启停、持锁、打印状态都在 Rust 里），service.sh、uninstall.sh、安装脚本、KernelSU 页面、面板登录提示、settings.ini 注释改为直接调用 `bin/concordd service ...`；面板接口、看守调用方、自动更新、Geo 更新后的重载以子进程运行 `concordd service`（保留按操作的时限和整组终止）。concord.sh 原来调用的 `ebpf.sh up/down/status/diag` 仍以子进程调用（下一步迁移）。
- 输出、退出码、service.log 行和写的文件与旧脚本一致：`tests/service.sh` 用假核心（TProxy 监听 + 控制器，可模拟 204 / 400 / DNS 被拒 / 500 / 不应答、核心立即退出、拒绝配置、端口被占、数据面拒绝）跑 46 个用例，golden 由旧 `concord.sh` / `action.sh` 录制；`lock.sh` 的状态锁用例改为测 `concordd service`（等待持锁者、子进程继承 `CONCORD_LOCKED`、他人的 `CONCORD_LOCKED` 不放行、陈旧锁回收、导出给子脚本）。
- 行为变化：service.log 的 caller 行写 `concordd service restart: by …`（原来是 `concord.sh restart: by …`）；用法提示改为 `usage: concordd service …`；`panel` 打不开浏览器时提示 `/data/adb/concord/bin/concordd service token`；动作按钮最后一行提示 `concordd service panel`，端口取 `WEB_PORT`（原来写死 9091）。与核心控制器的通信改为进程内 HTTP（不再经 `bin/curl`）。启动时如果刚起的核心进程在 exec 之间读不到命令行，会再看一次（100 毫秒），不再误报「core exited」。诊断里每个探测的时限到了会终止它的整个进程组（原来只杀直接子进程），命令不存在时报告里是 concordd 的错误文案而不是 shell 的 `not found`。
- `lib.sh` 删去 concord.sh / web.sh / action.sh 专用的部分：`token`、`new_token`、`json_str`、`redact`、`daemon_running`、`daemon_ensure`、状态锁 `take_lock` / `drop_lock`、`wd`；`json_str` 的用例移到 concordd 的单元测试。
- 行为变化（命令行）：`concordd start` 去掉（守护进程只由 `concordd web start` 或 `service start` 拉起）；`concordd stop` / `concordd status` 去掉，改为 `concordd web stop` / `concordd web status`（`web status` 退出码总是 0，同旧 `web.sh`）。
- 行为变化（Geo）：数据库超过 64 MB、校验文件超过 4 KB 时拒绝（原来不限；目前最大的 geoip.dat 约 17 MB）；面板更新失败时原因直接在 `error` 里，不再另附脚本 stderr 作 `detail`；面板请求到时（180 秒）由 concordd 终止 curl 并返回 504，service.log 记 `geo update force timed out after N s, killed`；用法提示改为 `usage: concordd geo update [force]`。
- 测试：新增 `tests/geo.sh`（假 Geo release，9 次运行逐字节对照旧脚本录制的 golden，另测状态锁：自动更新忙时 `ERROR busy`、持锁者的子进程不重复拿锁），CI 三种 Shell 都跑；api 测试的假 curl 提供与 run/ 相同的数据库（仍是「已是最新」），daemon 测试的挂起改由 Geo 下载产生、自动更新失败写日志，面板端到端测试真正下载两个新数据库并确认核心重载。
- eBPF 数据面并入 concordd：`concordd ebpf check|up|down|status|diag|ignored|legacy-down`（`ebpf.rs`，看守是 `concordd ebpf run`）和 `concordd apps uids|filter|apply-unproxied`（`apps.rs`，按应用分流），删除 `scripts/ebpf.sh`、`ebpf-sup.sh`、`ebpf-diag.sh`、`apps.sh`（共 531 行）；`concordd service` 的启停 / 诊断、核心看守、面板改设置后的重新应用直接调 `concordd ebpf`，安装脚本删掉设备上的旧脚本。配套 ip / ip6tables 规则仍是 `scripts/ebpf-rules.sh`（行为不变，concordd 以 `sh -c` 调用其中的函数）。`kited probe` 仍是外部程序，由 concordd 解析它的 JSON 报告；看守与以前一样 nohup 式脱离、不持有状态锁。
- 输出、退出码、service.log 行、`run/` 下的状态文件和每条 ip / iptables / ip6tables / tc / pidof / kited 调用（按顺序）与旧脚本一致：`tests/dataplane.sh` 新增 golden 段，68 个用例（启停、各项功能、应用分流、热点、假 IPv6、FAIL_MODE、kited 事件、拒绝启动、升级遗留清理、诊断）由旧脚本录制，dash / mksh / busybox sh 下逐字对照通过。
- 行为变化：service.log 的 caller 行写 `concordd ebpf up: by …`（原来是 `ebpf.sh up: by …`）；caller 行里父进程命令行中的换行和其他控制字符写成空格（原来 `sh -c` 多行脚本会把一条记录拆成几行）；用法提示改为 `usage: concordd ebpf …`；终端排障改为 `/data/adb/concord/bin/concordd ebpf status|check|diag`。网络切换时的核心连接 / DNS 缓存重置改为进程内 HTTP（`service::clash`，不再经 `bin/curl`）。`down` 也能停掉旧版本留下的 `sh ebpf.sh run` 看守。
- 修复：订阅下载的降权 worker 复制自身时优先用安装的 `bin/concordd`（模块升级后 `/proc/self/exe` 指向已删除的旧文件，原来会导致升级后到重启前订阅下载失败）。
- 测试：daemon / api / 面板端到端 / lock / service 测试的数据面桩改由 `CONCORDD_EBPF_CMD` 注入；lock 测试原来测 `lib.sh api` 的部分改为 concordd 单元测试（`service::clash`：204、多行正文、chunked、空 POST、超时）和 dataplane 测试中网络切换对假控制器的请求（方法、路径、Bearer 令牌、应答码写进日志）。
- 删除 `scripts/lib.sh`：最后的调用者（`ebpf.sh` / `apps.sh`）已迁走，日志、caller 记录、Clash API、`trim_log`、`tz_posix`、`alive` 都在 concordd 里；安装脚本删掉设备上的旧文件。`files/scripts/` 只剩 `ebpf-rules.sh` 和数据文件（之后 `ebpf-rules.sh` 也移进 concordd）。api 测试的旧 CGI 参考模式（`SERVER=cgi`，不进 CI）改用随 r8-fix32 发布的 lib.sh 的测试专用副本 `tests/api/lib-r8-fix32.sh`。

- eBPF 配套 netfilter 规则移植到 concordd（`rules.rs`，`ebpf` 的子模块），删除 `scripts/ebpf-rules.sh`（337 行）：不再为每次启停、每个 kited 事件起 `sh` 并回调 `concordd ebpf log|ignored-add|alive`、`concordd apps filter|apply-unproxied`（这几个内部命令一并去掉）；安装时删掉设备上的旧文件。每条 ip / iptables / ip6tables 命令、参数、顺序、哪路输出被丢弃、退出码的用法、service.log 行和状态文件与旧脚本一致：`tests/dataplane.sh` 的 golden 新增 23 例（91 例），覆盖规则的每个分支（gidrun 不可用、owner 匹配失败、各挂钩失败、热点 TPROXY 兜底不可用、重复事件、FAIL_MODE 按网卡拦截、旧遗留清理的多网卡 / 自定义 FAKE6），桩在 stdout / stderr 都打印、按正则故意失败，由旧脚本录制，新实现逐字一致。
- 行为变化（推断影响极小）：kited 事件消息里的反斜杠原样写进 `run/ebpf.features`（旧脚本的 `echo` 在 dash 下会解释转义）；规则命令不存在时不再有 shell 的 `not found` 提示（退出码照旧按失败处理）。
- CI：`files/scripts/` 下已没有 Shell 脚本，语法检查和打包的 chmod 不再列它。
- 模块管理器的入口压薄，业务移进 concordd（`module.rs`）：`concordd install MODPATH [BOOTMODE]`（原 customize.sh 的全部步骤：保留面板升级过的较新核心、复制程序 / 脚本 / 面板、旧版本遗留清理、保留用户文件并另存新默认、生成令牌、权限与 SELinux 上下文、settings.ini 迁移、r7 SUB_URL 迁移、运行中安装时重启面板后端）、`concordd boot`（原 service.sh：等开机完成再等 10 秒，按 `WEB_AUTO_START` / `AUTO_START` 起面板后端和核心，service.log 的 caller 仍是 `service.sh boot`）、`concordd uninstall`（原 uninstall.sh：停核心和面板后端，删数据目录）。`customize.sh` 只剩架构检查、`set_perm`、把 concordd 的输出逐行交给 `ui_print`、失败时 `abort`；`service.sh`、`uninstall.sh`、`action.sh` 各一行。设备侧已没有其他 Shell。
- 安装器输出、数据目录里每个文件的权限和内容、开机等待、启动的每条命令及 caller、卸载清理与旧入口脚本一致：新增 `tests/entries.sh`（模拟安装器、`getprop`、`sleep`；13 个场景含全新安装、重复安装、从 r7 / r8-fix28 升级、保留较新的面板升级核心、`WEB_AUTO_START=0`、非 arm64、开机的几种设置、模块禁用、动作按钮、卸载），golden 由旧入口脚本录制，dash / mksh / busybox sh 逐字一致，CI 三种 Shell 都跑。
- 行为变化：入口不再 source settings.ini，由 concordd 读：同一个键写了多次时第一个生效（以前开机 / 安装时最后一个生效，现在与 concordd 其他地方一致）；settings.ini 不存在时开机什么都不启动并在 stderr 说明（以前 source 失败同样不启动）。新增：`concordd install` 没跑完（concordd 无法执行等）时安装器 `abort`，不再装上一个缺文件的模块；`concordd uninstall` 遇到空 / 相对 / `/` 的 `CONCORD_DIR` 什么都不做、退出 1。开机等待的进程由 `sh service.sh` 的子 shell 变成 `concordd boot`（caller 行里的父进程命令行随之变化）。
- CI：打包前核对 `files/scripts/` 里只有数据文件（`settings.def`、`override.mjs`、`profile.default.yaml` 都在、没有 `.sh`）。

#### 测试迁到 cargo
- concordd 的行为测试从 Shell 驱动改为 cargo 集成测试（`native/concordd/tests/*.rs`，`cargo test` 一起跑）：`settings`、`lock`、`static_checks`、`gen`、`profile`、`geo`、`service`、`api`、`daemon`、`dataplane`、`panel_e2e`，删除 `tests/` 下对应的 11 个 `.sh`（约 2600 行）。golden 与 fixture 原样复用（`tests/gen/golden`、`tests/api/golden`、`tests/profile/golden.txt`、`tests/geo/golden.txt`、`tests/service/golden.txt`、`tests/dataplane/golden.txt` 一个字节没改），每个检查点一一对应、断言条数不变（逐项计数：静态检查 44、设置 62、锁 13、配置生成 32、订阅 7、Geo 4、启停 18、面板 API 100、看守 100、数据面 191，面板端到端由 `tests/panel/e2e.py` 报告，条数不变）。
- 测试跑的是构建出的二进制：本地是 cargo 刚编出的，CI 用打包进模块的静态 aarch64 版（`CONCORDD`）；端口改为每次取空闲端口，可与其他测试同时跑；`UPDATE_GOLDEN=1` 照旧重录。手机上的程序（curl、ip / iptables / tc、kited、pm、核心加载器等）仍是运行时写进临时目录的小脚本桩，假服务器仍用 python3 / node。新增测试专用依赖 `regex`（dev-dependency，不进二进制，release 体积不变）。
- Shell 测试只剩模块管理器入口 `tests/entries.sh`（dash、mksh、busybox sh）；CI 对四个入口、`tests/*.sh`、`tools/*.sh` 做三种 shell 的 `-n` 语法检查（新增 dash）。面板 API 与 r8-fix29 Shell CGI 的对照（`API_SERVER=cgi`）和延迟测量（`BENCH=1`）保留在 `api` 测试里。
- CI：concordd 任务只跑单元测试并编译集成测试；build 任务装 Rust 后用打包的二进制跑全部集成测试（需要固定版本的 qjs / curl、构建好的面板和 Chromium）。
- 旧驱动里从旧脚本录制 golden 的 `ORIG=REV` 模式没有迁：被录制的旧脚本已全部删除，golden 已冻结。

## r8-fix32（2026-12-28）
修复真机上面板按钮一直灰、诊断永远「正在诊断…」、检查更新永远「检查中…」、暂停没反应、访问控制部分应用没图标、策略组没有图标。
- 修复（共同根因）：面板用一个全局「进行中」标记，几乎所有按钮在任何操作进行时都不能点；请求没有超时，一个不返回的请求（诊断）让标记永远不清。concordd 跑脚本也没有时限，挂住的脚本一直占着状态锁，之后每个修改操作要等 120 秒才报「正在执行其他操作」。现在：
  - concordd 每个脚本在独立进程组里跑，按操作限时（诊断 60 秒、检查更新 30 秒、下载 180 秒、全部更新 300 秒、配置修改 60 秒、生成并应用 90 秒、启动 / 重启 120 秒、停止 45 秒、数据面 60 秒），到时 `kill -9` 整组，接口返回 504 和原因，锁随即释放；等锁最多 20 秒；诊断不再占状态锁；脚本留下的后台进程不会再拖住请求。
  - 面板每个按钮只看自己的操作；每个请求都有超时；暂停 / 启动、诊断、检查更新失败时显示原因和「重试」，状态以模块实际状态刷新。
- 修复：诊断里 `toybox nc -u` 没有 `-q` 时收不到应答就永远不退出。每个探测都有看门狗（`lib.sh` 的 `wd`），toybox 支持时加 `-q 2`。
- 修复：检查更新直连 GitHub（DoH、120 秒、重试一次）可能等几分钟。现在模块和核心两部分并行，每次连接 8 秒、每部分 20 秒、不重试，失败显示 `{error, detail}`。
- 修复：编辑配置的「保存」只看这个表单自己的保存状态、校验结果（错误会显示）和是否有改动；读取订阅链接失败会显示并可重试，不再静默。
- 修复（访问控制）：图标原来靠 `"$BB" unzip`，但 BB 从未传给 concordd，所有应用都失败并缓存「无图标」7 天。现在 concordd 自己读 APK（zip、二进制 AndroidManifest、resources.arsc），按 `android:icon` 取最大密度的 PNG / WebP，自适应图标取前景层，混淆的资源名也能取到；一次 `pm list packages -f` 缓存全部路径；「无图标」缓存跟着 APK 更新时间走。同时取 `android:label`，列表显示应用名（可按应用名搜索）。没有图标的应用显示占位图，不再留空。
- 新增：策略组图标（订阅 `proxy-groups` 的 `icon:`，核心 `/proxies` 返回，面板之前没用）。由 concordd 代为下载（核心运行时先经核心，再直连；5 秒连接、10 秒、最多 1 MB），缓存在 `run/groupicons`，从 9091 同源提供；没有或下载失败时显示首字。
- 测试：daemon 测试用永不结束的脚本、忽略 SIGTERM 的核心、测试 APK（`tests/apk/mkapk.py`）和不设 BB 的环境；面板端到端测试跑真实的 `concord.sh diag`，并覆盖挂起时保存配置、暂停、超时后重试、图标和占位。

## r8-fix31（2026-12-28）
面板换成仿 FlClash 的新界面，从源码构建；修复 IPv6 eBPF 程序在 Linux 6.3 以前的内核上被拒绝；假 IPv6 地址可选，双栈网站默认走 IPv4。
- 修复（kited）：IPv6 透明代理的 eBPF 程序（`kited_egress_{eth,rawip}_u6`、`kited_lo_ingress6`、`kited_dn_{eth,rawip}6`）在 Linux 6.3 以前的内核（GKI 5.10 / 5.15 / 6.1，例如 5.15.119-android13）上被验证器拒绝（`invalid read from stack off -23+0 size 1`），于是 IPv6 透明代理失败、「无 IPv6 网络也走 IPv6」也不生效。原因：IPv6 头解析一次取源 / 目的地址两个值，第一个读取失败的那条路径上 LLVM 仍复制了没写过的栈缓冲区；这条路径实际走不到，但旧内核的验证器证明不了（6.3 起有特权的加载者可以读未初始化的栈，所以新内核不报）。现在每次读取先判断再继续，地址直接读进清零的缓冲区，解析结果不再以带填充字节的枚举传递。新增 `native/kited/tools/stackcheck.py`：对编好的 eBPF 对象做「读栈之前必须先写」的全路径检查（比验证器更严，能复现原来的报错位置），CI 每次构建都跑。
- kited：程序被验证器拒绝时，完整日志写到 `run/kited/verifier-<程序名>.log`（事件和 kited.log 里仍是截短的，附上文件路径）；截短不再可能切在多字节字符中间。
- `kited down` 也带上手机时区（之前「stopping pid」那行是 UTC 时间）。
- 日志：`concord.sh start/stop/restart/apply/reload/rollback` 和 `ebpf.sh up/down` 每次在 service.log 记一行触发者：`CONCORD_CALLER`（concordd 的 `api:<接口>`、`watchdog`、`updater:<任务>`，动作按钮 `action.sh`，开机 `service.sh boot`）和两级父进程（pid、进程名、命令行），没有声明自己的调用方（终端、其他应用或模块）也能看出来。
- 应用分流名单里没装的应用，每次启动只提示一次（之前 3 次：启动、看守第一次拉起 kited、快速拒绝链各查一次）。
- 「无 IPv6 网络也走 IPv6」的假地址可选（新设置 `FAKE6_PREFER`，面板「工具 → 网络 → IPv6 优先级」）：
  - `ipv4`（默认，推荐）：`fd00:c0c0::1`（ULA）。按 RFC 6724 的地址选择，ULA 源地址对全局目的地址比不过 IPv4，所以同时有 IPv4 和 IPv6 的网站走 IPv4；只有 IPv6 的网站（如 ipv6.google.com）仍走虚拟 IPv6 经节点出去。
  - `ipv6`：`2001:db8:c0c0::1`（文档前缀，地址选择当作全局地址），应用优先 IPv6，即 r8-fix30 的行为。
  - 高级：`FAKE6` 可以手填自己的假地址（ULA、2001:db8::/32 等非公网地址），优先于 `FAKE6_PREFER`；`::`、`::1`、链路本地、组播、IPv4 映射和真实公网地址（2000::/3 中 2001:db8::/32 以外）会被拒绝并改用 `FAKE6_PREFER` 的地址（面板「未按设置生效」里写明）。kited `--fake6` 也做同样的检查。
  - 出口只走 IPv6 的 VPS 节点不受影响：核心拿到的是域名（开着嗅探时从 TLS SNI / HTTP Host / QUIC 取得，或 fake-ip DNS），由节点自己解析和连接，应用这边走 IPv4 还是 IPv6 都一样。
  - 运行中切换：面板保存后重新应用数据面（先按旧地址拆、再按新地址建）。kited 按 state.json 记录的地址删 dummy 网卡和路由；IPv6 快速拒绝链挂在 OUTPUT 上的 `-s <假地址>` 规则按 `run/v6fake.addr` 记录的地址删除，两个内置地址也都清一遍，不会留下旧规则；dummy 网卡上如果残留别的假地址，kited 启动时删掉。
  - 设置 schema 3：已安装的 `settings.ini` 安装时补上 `FAKE6_PREFER="ipv4"` 和空的 `FAKE6`（带说明），用户自己写的 `FAKE6` 保留；之前开着 `IPV6_FAKE` 的安装，假地址由 2001:db8:c0c0::1 变为 fd00:c0c0::1（迁移日志里写明，想要原来的行为选「优先 IPv6」）。
  - 面板「网络」页新增「虚拟 IPv6 状态」（开启虚拟 IPv6 时显示）：状态、内核是否支持 dummy 网卡、当前假地址（和设置不一致时提示重新应用后生效）、带假默认路由的网络（路由表和网卡）、`fake6_drop`、`redirected6`。来自状态接口新增的 `fake6` 字段（只增加字段，旧字段不变；计数由 concordd 直接读 kited 固定的统计表）。
- 面板重写（`panel/`，Preact + Vite + TypeScript，依赖版本锁定在 `package-lock.json`）：外观照 FlClash（默认朱红配色、页面 / 卡片 / 色块分层、大圆角、分组列表、底部悬浮导航；宽屏用侧边栏；跟随系统深浅色，可在「工具 → 主题」固定），页面：仪表盘（状态 / 启停、网络速度、出站模式、当前配置、策略组、内存、连接）、代理（策略组折叠列表、选择节点、延迟测试、代理集合）、配置（添加 URL / 文件、切换、编辑、同步、自定义规则、脚本、配置文件、修订记录回滚、删除）、工具（请求、规则、资源、日志；内核：网络、DNS、访问控制、覆写；设置：主题、常规、更新；其他：诊断、模块日志、关于）。模块原有的设置项都在，数据面固定 eBPF，没有任何 iptables 数据面选项。
- 修复 r8-fix30 面板空白：手工改编译包删「数据面」选择时多删了设置卡片的开头，留下了收尾括号，`index-*.js` 解析失败。这个包已整体换成新面板；`tests/static.sh` 用 node 检查每个面板 JS 文件都能解析，CI 里必跑（`REQUIRE_NODE=1`）。
- 删除编译好的 zashboard 面板包（5.2 MB，含背景图、地球、字体）；新面板约 120 KB。`files/run/ui` 不再提交，CI 用固定版本的 Node 构建（`tools/build-panel.sh`），打进模块 zip。
- 旧面板的离线缓存：新面板带一个只做清理的 `sw.js`（清空缓存、注销自己、刷新页面），页面加载时也会注销旧的 service worker。
- 登录：仍是面板密码（存于浏览器 `concord/token`），`concord.sh panel` / 管理器 WebUI 的自动登录链接照旧，面板已打开时也能接收。
- 测试：`tests/panel-e2e.sh` 用真实 concordd + 模拟核心控制器 + headless Chromium 走遍面板的每个接口（登录、启停、配置增删改、节点选择和测速、连接、日志、资源、每个设置项的保存和回读、访问控制、诊断），并检查浏览器控制台没有错误、没有意外失败的请求；CI 里运行。

## r8-fix30
面板后端、看守、自动更新合并为常驻 Rust 进程 concordd；配置生成改为结构化处理；一把状态锁；测试和构建补齐。数据面仍然只有 eBPF。
- 新常驻进程 `bin/concordd`（`native/concordd`，只依赖 std + libc，静态 aarch64 musl）：
  - 面板 API 原生处理，不再每个请求起一个 shell（替换 busybox httpd + `www/cgi-bin/api`）。接口、密码 / Host / Origin 校验、状态码、JSON 结构和提示文字与 r8-fix29 相同（`tests/api.sh` 用 r8-fix29 CGI 录下的 90 多个请求逐一核对），编译好的面板包不用改。改动类操作（切换 / 更新配置、应用、启停核心、Geo 更新、升级、诊断）仍调用模块脚本。沙盒里的读接口延迟：status 0.11 ms（CGI 11.3 ms），settings 0.11 ms（5.3 ms），apps 0.11 ms（8.3 ms），profiles 0.13 ms（12.4 ms）（中位数，同一台机器的相对值）。
  - `index.html`、`sw.js`、`registerSW.js`、manifest 带 `Cache-Control: no-cache`，旧版离线缓存（service worker）不会再把旧面板钉住。
  - 看守（替换 `watchdog.sh`）：核心是 concordd 的子进程，阻塞等待退出；退避、`FAIL_MODE`、`WATCHDOG_MAX` 与以前相同；concordd 自己重启后用 pidfd 接管还在运行的核心。
  - 自动更新（替换 `updater.sh` 每 10 分钟醒一次的循环）：按订阅间隔和 Geo 周期算出下一次时间，CLOCK_BOOTTIME 定时器到点才醒，面板改设置 / 配置时重新计算；失败 30 分钟后重试，同一任务 30 分钟内不会重复跑。
  - `bin/concordd` 缺失时写明原因，核心不受看守地运行，面板不可用。
- 状态锁：启动 / 停止 / 重启 / 应用 / 重载 / 回滚、Geo 更新、动作按钮、concordd 的面板改动 / 看守 / 自动更新共用 `run/api.lock`；持锁者导出 `CONCORD_LOCKED=<pid>`，它调用的脚本不再重复拿锁（不会自己等自己）；看守和自动更新只尝试，忙时稍后重试；kited 事件触发的连接重置不拿锁。
- Clash API 客户端从手写 nc 改为随包 curl：令牌从 0600 的头文件读（`-H @file`，不出现在命令行），`--max-time`，输出格式不变。
- 配置生成：`gen.sh` 只挑输入，YAML 处理改为 `scripts/gen.mjs`（QuickJS + js-yaml）按数据结构处理；订阅只解析一次（锚点 / 合并键按语义展开，日期不转换），生成的 `run/profile.gen.yaml` 改为 JSON 格式（YAML 子集，核心直接读取；js-yaml 在 QuickJS 上输出 YAML 和解析一样慢）。和旧 awk 结果按语义逐项对比（`tests/gen.sh` 32 个用例），旧实现错的地方已改正：用合并键继承 `type: url-test` 的组没有调整测速间隔；订阅里单行写法的 `dns: {...}` 被当成没有 DNS；`rule-set:a,b` 只检查了 a。耗时（沙盒 aarch64）：1000 个节点 0.40 s（旧 0.24 s）；1 万个节点 1.6 s / 93 MB（旧 0.10 s）；5 万个节点 7.0 s / 199 MB（旧 0.33 s）。
- 设置单一定义 `scripts/settings.def`（带 schema 版本）：`settings.ini` 默认文件由它生成，安装时 `settings.sh migrate` 按 `SETTINGS_SCHEMA` 迁移（旧的手写步骤、删除 `DATAPLANE`、补上缺的键和说明，不动用户的值）；面板 API 的可改项 / 只读项 / 默认值 / 校验、`ebpf.sh` 的保留地址段、kited 的默认绕过列表和 DNS 上游都来自它。
- 面板：删掉模块设置里的「数据面」选择（iptables / eBPF）、说明和 eBPF 警告，没有选项再按数据面变灰；资源文件改名，service worker 会重新下载。
- 拆分大文件（只搬代码，行为不变）：`kited/src/main.rs` → `args.rs`、`runner.rs`、`state.rs`、`probe.rs`；`ebpf.sh` → `ebpf.sh`、`ebpf-rules.sh`、`ebpf-sup.sh`、`ebpf-diag.sh`。
- 构建：concord 核心、curl、qjs 不再提交，CI 按 `tools/bins.lock` 下载上游固定版本并核对 sha256（与之前提交的文件逐字节相同）；musl 运行库仍随仓库提交。CI 在 arm64 上用 mksh / busybox sh / dash 跑全部 `tests/`。

## r8-fix29
只保留 eBPF 数据面；「无 IPv6 网络也走 IPv6」改由 kited 用 dummy 网卡实现，事件驱动。
- 删除 iptables TPROXY 数据面：`tproxy.sh`、`dataplane.sh`、设置项 `DATAPLANE` 都去掉了，启动 / 停止 / 看守 / 面板直接调用 `ebpf.sh`。eBPF 检查不通过时模块拒绝启动并写明原因（没有可退回的数据面）。eBPF 数据面自己用的 iptables 辅助规则（核心 gid mark、DNS 劫持、IPv6 快速拒绝、`FAIL_MODE=closed`、应用分流 / 热点兜底）保留。
- 从旧版本升级：`settings.ini` 里的 `DATAPLANE`（包括 `DATAPLANE=iptables`）安装时删除、运行时忽略，一律走 eBPF；旧版本还在运行时留下的 iptables 规则（`CONCORD_*` 链、`ip rule … lookup 2024 pref 8000/8001`、表 2024）在下一次启动或停止时清理一次。面板包里的「数据面」选项暂时还在：后端接受但不生效，选 iptables 会提示已忽略。
- 「无 IPv6 网络也走 IPv6」重写：kited 自己建 dummy 网卡 `concord6`（`2001:db8:c0c0::1/128 nodad`），在没有真实 IPv6 的上行网络的路由表里加 `default dev concord6 src 2001:db8:c0c0::1 metric 4096`，跟着 netlink 事件增删（网络有了 IPv6 或消失就删），不再 5 秒轮询；`concord6` 的 egress 挂 kited 的上行程序，伪造源地址的 IPv6 照常导入核心，没导的死在 dummy 里（计数 `fake6_drop`）。不再改真实网卡的 `disable_ipv6` / `accept_ra`；旧版 `v6fake.sh` 改过的值在升级后恢复一次。kited 记录自己加的网卡、地址、路由，退出 / `kited down` / 崩溃后的下一次启动都只删这些。内核没有 dummy（`CONFIG_DUMMY`）时功能 `fake6` 报 failed 并写明原因，不伪造 IPv6；`kited probe --fake6` 会检查。配套的 `CONCORD_EB_V6FAKE` 只做快速拒绝（kited 不会导的包立即拒绝，应用回落 IPv4）。
- 修复 `v6fake.sh` 停止后 5 秒内再启动的竞态：旧 watcher 的 TERM trap 要等 `sleep 5` 结束才执行，会删掉新的 pid 文件和新加的假地址，留下一个永远在重新添加假 IPv6 的孤儿 watcher（用 dash 复现）。`v6fake.sh` 已删除；升级时旧 watcher 用 SIGKILL 结束（不会再跑它的 trap），新实现是 kited 进程内的事件驱动同步，没有同类竞态。
- `tests/dataplane.sh` 改为只测 eBPF：升级路径（`DATAPLANE=iptables`、旧规则清理、旧 watcher）、假 IPv6 事件、面板 API 忽略 `DATAPLANE`；kited 新增路由表选择、清理计划、netlink 请求、状态文件的单元测试。

## r8-fix28
eBPF 数据面补齐 iptables 模式的四项功能（设置项不变、语义一致）。思路参考 NetProxy 所用 sing-box reF1nd / sing-ebpf 的设计（下游 ingress 直接 sk_assign、按 uid 选流、按功能隔离 verifier 失败），代码是自己实现的。iptables 模式行为不变。
- 应用分流：`APP_MODE`（选中的不走代理 / 只代理选中的）在 eBPF 模式下生效，覆盖所有安卓用户（工作资料、应用分身）。kited 在上行 tc egress 用 `bpf_get_socket_uid()` 查 uid 表；DNS 劫持的 nat 链、IPv6 快速拒绝链、`FAIL_MODE=closed` 拦截链也套用同一份名单（以前 eBPF 模式漏了：被排除应用的 IPv6 被拒绝、只代理模式下其他应用的 DNS 也被劫持）。名单解析逻辑抽到 `scripts/apps.sh`，两种数据面共用。
- 热点 / USB 共享：`PROXY_HOTSPOT=1` 时在 `HOTSPOT_IFACES` 的网卡 tc ingress 上把客户端的 TCP/UDP 直接交给核心（`bpf_sk_assign`），热点 DNS 劫持、`BLOCK_IPV6` 对热点 IPv6 的拒绝与 iptables 模式相同。当前默认网络的网卡不会被当成下游。
- IPv6 透明代理：`IPV6_TPROXY=1` 时 kited 也接管 IPv6（`ip -6 rule` + `local ::/0`），NAT64 地址导入核心，VoLTE / clatd 和 464XLAT 翻译包不动；核心在 `[::]:7893` 监听后才生效，之前及失效时 IPv6 照旧快速拒绝（不直连）。核心在两种数据面下都按 `IPV6_TPROXY` 开 IPv6。
- 无 IPv6 网络也走 IPv6：kited 的 IPv6 生效后才启动 `v6fake.sh`，配套拒绝链只拒绝 kited 不会接管的伪造源地址包；漏网的由 kited 丢弃（计数 `fake6_drop`）。IPv6 失效时自动停掉。
- 按功能隔离：每项功能是独立的 eBPF 程序，逐个加载；某项被内核拒绝只关这一项（应用分流 / 热点改用 iptables 兜底，IPv6 快速拒绝），其余照常，原因写进 `kited status`、`ebpf.sh status`、面板提示。没开的功能不加载，基础程序与以前相同。
- 面板：eBPF 模式下不再把热点、IPv6 透明代理、无 IPv6 走 IPv6 的开关变灰，也不再提示应用分流不生效。
- `kited status` / `ebpf.sh diag` 增加各功能状态、下游网卡、IPv6 监听、IPv6 规则与路由、`CONCORD_EB_V6FAKE`；新计数 `bypass_uid`、`seen6`、`redirected6`、`assigned6`、`no_listener6`、`bypass_clat`、`bypass_frag6`、`fake6_drop`、`dn_seen`、`dn_assigned`、`dn_no_listener`、`dn_bypass`。`kited probe` 在 6.6.0–6.6.46 内核上提示 LPM 风险。

## r8-fix27
只改 eBPF 数据面（iptables 模式不变）。思路参考了 NetProxy 所用 sing-box reF1nd eBPF 入站的重挂 / 退避 / 自愈设计，代码是自己实现的。
- eBPF 模式不再只挂“默认网络”的网卡：所有 up 的上行网卡（WiFi、移动数据、`eth*`、464XLAT 的 `v4-*`）都挂上，网卡一出现就挂。WiFi 和流量同时在线、按应用默认网络、应用绑定网络、厂商双通道、切网过渡期的流量都不再直连。
- 纯 IPv6 移动网（464XLAT）：`v4-*` 当作 raw-IP 上行接管 IPv4；快速拒绝链不再放行 `64:ff9b::/96`（DNS64 合成地址），避免直连；IPv6 的 DNS（53）改为放行，只下发 IPv6 DNS 的网络也能解析。
- 自愈：网卡或 lo 的过滤器挂不上会按 1–30 秒退避重试，`kited status` 标 `STALE`、原因写进 `run/last_error`；30 秒仍不行在进程内重建，再不行以退出码 9 退出由看守重启。lo 重挂失败以后不再“永久不管”。忽略 kited 自己挂载产生的 tc 事件，不再 0.7 秒一次地循环刷日志。
- 看守：kited 意外退出后重启不再因为核心暂时没监听或网卡正在切换而永久停掉；只有内核不支持 / 权限不足才停止，停止时写 `last_error` 并撤掉 kited。`FAIL_MODE=closed` 时，kited 不能接管期间用 iptables 拒绝本该接管的 IPv4（只挂不上某张网卡时只拒绝那张），不直连。
- 默认网络变化时让核心关闭旧连接并清 DNS 缓存（Clash API `DELETE /connections`、`POST /cache/dns/flush`），切网后不必等旧连接超时。
- 开热点时，热点设备的转发包不再被导进核心（与“热点设备直连”的说明一致），计数 `bypass_forwarded`。
- 运行中网卡被别的程序占了 tc 优先级（冲突）会在 status / last_error 里显示，不只记日志。
- eBPF 模式下「IPv6 透明代理」开着时核心也不再开 IPv6（反正会被拒绝，只会多一次失败）。
- kited.log 用手机本地时间、运行中超过 512 KB 会裁剪、重复错误一分钟最多一条；`ebpf.sh diag` 增加 `v4-*` 的 tc filter、当前网关、想挂 / 没挂上的网卡和最近的 kited 事件。

## r8-fix26
- 修复 eBPF 数据面切换 WiFi 接入点（或热点、移动数据来回切）后不再走代理、变成直连，只能关掉内核再开才恢复：系统切网时会删掉网卡上的 clsact/filter（网卡 ifindex 不变），kited 发现后去重挂，但 aya 库里还记着旧的挂载（同一网卡、同一优先级），每次重挂都报 `the program was already attached`，`uplinks: none`。现在内核已经删掉的挂载会先从 aya 里丢掉（不再发 netlink 删除，免得误删别人的 filter）再重挂；lo 和网卡消失的情况同样处理；遇到 `already attached` 也会清掉旧记录重试一次。
- kited.log 在重挂成功时记一行 `re-attached … (re-attach #N)`，方便确认。

## r8-fix25
- eBPF 数据面切换网络更稳：kited 记住每个上行网卡的 ifindex，网卡被系统重建（同名、新 ifindex）或链路类型变了就丢掉旧挂载、重新挂到现在的网卡上；挂载前先清掉自己残留的 filter，避免 EEXIST 挂不上。
- 选上行网卡时只认安卓真正的默认网络规则（`from all fwmark 0x0/0xffff iif lo lookup …`），忽略只对部分应用生效的 `uidrange` / `oif` 规则；该表还没有默认路由时按内核的做法顺延到下一条。
- netlink 事件不断时 resync 最多推迟 2 秒（原来会被持续的事件一直推迟）；另外每 15 秒自检一次，漏掉事件也能跟上。自检时发现 lo 的 `accept_local` / `rp_filter` 被改回去会重新设置（否则被导到 lo 的包会被丢弃）。
- eBPF 模式下开了「IPv6 透明代理」（IPV6_TPROXY=1）但关了「快速拒绝 IPv6」时，应用的 IPv6 以前会直连、绕过所选节点；现在一律快速拒绝，让应用改走 IPv4 代理。
- 诊断：`kited status` 显示当前默认网络（规则优先级、表、网卡 + ifindex）、每个已挂网卡的 ifindex 是否还对得上、filter 是否还在（不对会标 `STALE`）以及 lo 相关 sysctl；kited.log 在默认网络变化时记一行；新增 `sh /data/adb/concord/scripts/ebpf.sh diag`（ip rule、默认路由、tc filter、设置、kited.log），`concord.sh diag` 在 eBPF 模式下也带上这些。

## r8-fix24
- 修复 eBPF 数据面在移动数据（`rmnet_data*`）下核心自己的出站被 kited 又导回核心（日志里大量 `reject loopback connection`、连接 / DNS 超时）：部分机型在 tc egress 之前（mangle POSTROUTING 或厂商 qos）改写了包的 mark，kited 只看包的 mark 就认不出核心流量。现在同时看所属 socket 的 SO_MARK（核心的 routing-mark 设在 socket 上，不会被改写），任一带核心 mark 或引流 mark 就放行。WiFi 下行为不变。
- `kited status` 计数新增 `bypass_sk_mark`：只靠 socket mark 才放行的包数（属于 `bypass_mark` 的一部分），不为 0 说明这台机器确实改写了包 mark。

## r8-fix23
- 新增实验性 eBPF 数据面（`DATAPLANE=ebpf`，面板「模块设置 → 数据面」）：随包 `bin/kited`（源码 `native/kited`，来自 SeasonCat root-mode 的 kited）用 tc eBPF + `bpf_sk_assign` 把本机 IPv4 交给 TProxy 端口，不用 iptables TPROXY。需要内核 5.7+（GKI 5.10+）。默认仍是 iptables，行为不变。
- 启用前跑 `kited probe` 并检查其他透明代理（NetProxy、box_for_root、别人的 TPROXY 规则 / 策略路由、被占用的 tc 优先级），不通过就拒绝并说明原因，不自动退回 iptables；两种数据面互斥，切换时先撤旧的。
- kited 改动：引流 mark 改为 `0x10000000`（不再与模块的 `0x1000000` 冲突）；`down` 只删自己的 filter，不再删除整个 lo clsact；resync 对照内核里实际的 filter 并重挂；tc 优先级被占用时以退出码 8 拒绝，不再顺延；去掉写死的 concord-kite 检查。
- eBPF 模式下热点 / USB 共享、应用分流、IPv6 透明代理不生效，面板开关变灰并提示；IPv6 按「快速拒绝 IPv6」处理，DNS 劫持照常（iptables nat）。
- 启动、停止、看守、面板设置都改为通过 `scripts/dataplane.sh` 操作数据面。
- CI：PR 上也构建 kited 和模块 zip，新增 `tests/dataplane.sh` 脚本测试。

## r8-fix22
- 修复首次安装后核心起不来、面板也进不去的死循环：还没有任何配置时，核心先以直连模式启动（代理组只有 DIRECT），面板就能连上并添加订阅，添加后自动热重载。

## r8-fix21
- 面板后端提速：读取状态、配置列表、模块设置不再每个字段起一个 awk/sh 进程（沙盒实测状态 146→36 ms、配置列表 323→39 ms、设置 331→14 ms，手机上差距更大）。
- 「应用分流」列表缓存系统应用名单（`pm` 每次要启动一个 JVM，约 1 秒），装卸应用后才重新获取；图标缓存清理改为最多 6 小时一次。
- 修复名称里带英文双引号或反斜杠时，面板接口返回坏掉的 JSON（busybox awk 的转义差异）。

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
