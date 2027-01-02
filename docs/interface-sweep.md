# 面板接口 / 按钮全量扫（S1，第二十八轮 c2）

基线：`origin/integrate/ebpf` @ 6d0b7a7，分支 `wip/feat/r28-s1`。范围：`panel/src`（全部页面、路由、二三级 sheet / dialog）、
`webroot/index.html`（KernelSU WebUI）、`action.sh`（模块管理器动作按钮）。调用链：控件 → `panel/src/api.ts`
（concordd `GET/POST /cgi-bin/api?a=`）或 `panel/src/clash.ts`（核心 Clash 控制器 127.0.0.1:CONTROLLER_PORT）→
`native/concordd/src/api.rs` handler →（`profile.rs` / `service.rs` / `mode.rs` / `ebpfdiag.rs` / `kitecn.rs` / `update.rs`）或
核心 `crates/controller/src/routes.rs`（上游 concord-net/concord 7305c41 + `native/core-patches`，本地核对用
`cargo xtask build-core --prepare` 产出的 `target/core-src`）。

状态：OK = 路由存在、方法/参数/返回结构一致、错误路径前端有处理；不一致；死链（点了到不了/无 handler）；未接（handler 是 stub）；
需真机（静态一致，但结果取决于内核 / 安卓 / 真实网络，点按清单见 `docs/device-check.md` §S1）。
备注里每条结论标「确认」（读过两端代码或有 e2e 用例覆盖）或「推断」。e2e = `tests/panel/e2e.py`（headless Chromium +
concordd 真二进制 + `tests/common/doubles.rs` MockController，CI build job 跑）。

## 汇总

- 界面 46 个：一级 5（登录、仪表盘、代理、配置、工具）、二级 23、三级 15（sheet / dialog）、面板外入口 3（webroot 两按钮、action.sh）。
- 控件按组列 82 行（同类开关合并一行，如 网络 页 20 个开关 / 7 个枚举 / 14 个文本）。
- API：concordd `a=` 动作 27 个，面板全部有入口，api.rs 路由表（:241-270）无缺失；核心 Clash 控制器路径 17 个，均在 routes.rs 有路由。
- （P1/P2 定案后，2027-01-01）P2 两键由「未接（前端）」改为已接；P1 由待定改为已定。
- 状态（82 行）：OK 56；需真机 20；不一致→已修 4（F1 F2 F3，其中网络文本行含待定 P1）；死链→已修 2（F4）；未接（stub handler）0。
  另有后端有、前端无入口 5 项（§5）。

## 0. 通用约定（所有 concordd 调用）

| 项 | 前端 | 后端 | 状态 | 备注 |
|---|---|---|---|---|
| 认证 | `X-Token` 头（api.ts:93），401 → 回登录页（api.ts:104-107） | api.rs:228-233 常量时间比较，401 + 1 s 延迟 | OK | 确认 |
| Host / Origin | 同源（面板即 concordd 静态站） | api.rs:216-225 仅 127.0.0.1/localhost:WEB_PORT | OK | 确认；`WEB_PORT` 为 ro 键（settings.def），webroot 经 `concordd web url` 取同一端口（r14 A1-10；以前写死 9091，手改 WEB_PORT 即偏离） |
| 非 2xx | 读 `{error, detail, content}`（api.ts:108-121） | `fail` / `fail_d` / 422 `content`（api.rs:34-43, 1036-1081） | OK | 确认 |
| 超时 | `timeoutFor`（api.ts:55-82）= 后端 Limit + 20 s 锁等待 + 余量；到时 abort 并报「N 秒没有回应」 | util.rs:329-337 Limit；504 `timeout` JSON（api.rs:70-83） | OK | 确认数值：settings POST 240 s ≥ 锁20+检查90+应用90；profile_update(id) 300 s ≥ 20+180+90；update-all 420 s ≥ 20+300+90；kitecn 210 ≥ 200；core start 165 ≥ 20+120+15；diag 90 ≥ 60；ebpf_diag 45 ≥ 15（推断：按最坏路径相加） |
| 409 锁冲突 | 作为普通错误 toast | api.rs:195-202（等 20 s） | OK | 确认 |
| 按钮忙状态 | `run/runOr`（store.ts:667-699）6 分钟兜底清忙 | — | OK | 确认 |

## 1. 一级界面

| 界面层级路径 | 控件 | API | 后端 handler 文件:行 | 状态 | 备注 |
|---|---|---|---|---|---|
| 登录 | 登录按钮（表单提交） | GET `a=status`（api.ts:162-173 tryToken） | api.rs:280 | OK | 确认；e2e「login: wrong password refused / right password」 |
| 启动（全局） | `#/?token=` 自动登录 | —（存 localStorage 后 `a=status`） | api.rs:280 | OK | 确认；e2e「login: #/?token=」 |
| 全局 | 状态轮询 4 s | GET `a=status` → Status | api.rs:280-341 | OK | 确认：字段 running/pid/version/dataplane/controllerPort/current/currentName/mode/lastError/dnsMode/watchdog/updater/fake6/wifiPolicy/localPlane/configAt 与 api.ts:188-214 一致；`localPlane.state` 后端不再发（前端按缺省处理，tools.tsx:171） |
| 侧栏 / 底栏 | 仪表盘 / 代理 / 配置 / 请求 / 日志 / 工具 | 路由（router.ts） | — | OK | 确认：每个 tab/page 在 app.tsx:912-913、tools.tsx:608-645、profiles.tsx:586-593 有分支，未知 page 回退上一级 |
| 仪表盘 / 状态卡 | 电源按钮（启动/停止）、「重试」 | POST `a=core&op=start\|stop` | api.rs:344-393 → service.rs start/stop | 需真机 | 确认契约（200 `{ok,status,message}`，失败 500/504 → 卡片内联错误 + toast）；e2e「core: start」；真实启停依赖核心与内核 |
| 仪表盘 / 网速、内存、连接卡 | 无按钮（连接卡点进 请求） | WS `/traffic` `/memory` `/connections?interval=2000`（data.ts:286-310） | routes.rs:49-56, 337-352 | OK | 确认：`up/down/upTotal`、`inuse`、`connections/uploadTotal/downloadTotal` 字段一致；token 走 `?token=`（controller http.rs:119-127 仅 WebSocket 接受） |
| 仪表盘 / 出站模式 | 规则 / 全局 / 直连 分段 | POST `a=mode&mode=` | api.rs:1084-1160 → mode.rs switch | OK | 确认：失败时后端 500 `persisted:true,runtimeSynced:false`，前端回滚本地选择并 toast、再读 GET /configs（核心真实模式）；e2e「mode: PATCH /configs global」 |
| 仪表盘 / 出站模式 | 「重试」（读模式失败） | 核心 GET `/configs` | routes.rs:498-512 | OK | 确认 |
| 仪表盘 / 配置卡 | 「更新」图标 | POST `a=profile_update&id=` | api.rs:411-424 | 不一致→已修 | 确认：应用失败时后端 200 + `apply.state=ERROR`，卡片曾按成功 toast（配置页同一操作用 applyToast 报错）。F2 cb86ce9，e2e「dashboard: profile update whose apply failed is an error」 |
| 仪表盘 / 配置卡 | 「配置」箭头、「添加配置」、「重试」 | 路由 / GET `a=profiles` | api.rs:243 → profile.rs:249 | OK | 确认：字段与 api.ts Profile 一致（profile.rs:233） |
| 仪表盘 / 策略组卡 | 组行、箭头 | 路由；GET `/proxies` | routes.rs:126-153 | OK | 确认 |
| 仪表盘 / 错误卡 | 「诊断」箭头 | 路由 → 工具/诊断 | — | OK | 确认 |
| 代理 | 启动（核心未运行时） | POST `a=core&op=start` | api.rs:344 | 需真机 | 同状态卡 |
| 代理 | 搜索、展开组（localStorage） | 无 | — | OK | 确认 |
| 代理 / 组 | 选择节点 | 核心 PUT `/proxies/{group}` `{name}` | routes.rs:155-196 | OK | 确认：非 Selector 前端先拦（proxies.tsx:105）；失败回滚 + toast；e2e「select node」 |
| 代理 / 组 | 组延迟测试（闪电） | 核心 GET `/group/{g}/delay?url&timeout=5000` | routes.rs:255-317 | 不一致→已修 | 确认：全部超时时核心 504 `get delay: all proxies timeout`（routes.rs:298-299, 590），前端曾当成错误 toast 且不标超时；单节点测试已把 504/408 当「超时」结果。F3 4da8453，e2e「group 504 marks every member timed out」 |
| 代理 / 组 | 单节点延迟（节点上的延迟徽标） | 核心 GET `/proxies/{n}/delay?url&timeout=5000` | routes.rs:221-253 | OK | 确认：timeout 按 i16 解析，5000 在范围内；504/408 记超时；e2e「single node delay」 |
| 代理 / 组 | 定位 | 无（滚动） | — | OK | 确认 |
| 配置 | 全部更新 | POST `a=profile_update`（无 id） | api.rs:411-424 → profile.rs update-all | 需真机 | 确认契约；e2e「update all」；真实订阅下载需网络 |
| 配置 | 修订记录、添加配置 | 路由 / sheet | — | OK | 确认 |
| 配置 / 卡片 | 点卡片切换 | POST `a=profile_select&id=` | api.rs:439-445 | OK | 确认；apply ERROR 走 applyToast 报错；e2e「select」 |
| 配置 / 卡片 | 「更多」/ 长按 | 打开二级菜单 | — | OK | 确认 |
| 工具 | 12 个入口行 + 退出登录 | 路由；退出只清 localStorage | — | OK | 确认 |

## 2. 二级界面

| 界面层级路径 | 控件 | API | 后端 handler 文件:行 | 状态 | 备注 |
|---|---|---|---|---|---|
| 代理 / 代理集合 | 列表 | 核心 GET `/providers/proxies` | routes.rs:379-430 | OK | 确认：`default`（vehicleType Compatible, shapes.rs:226）被前端滤掉 |
| 代理 / 代理集合 | 测试 | 核心 GET `/providers/proxies/{n}/healthcheck` | routes.rs:444-447 | OK | 确认；e2e |
| 代理 / 代理集合 | 更新（仅 HTTP） | 核心 PUT `/providers/proxies/{n}` | routes.rs:440-443 | 需真机 | 确认契约（503 `{message}` 前端显示）；真实拉取需网络 |
| 配置 / 添加配置 sheet | URL/文件 分段、名称、URL、选择文件、使用方式、保存 | POST `a=profile_add&kind=url\|yaml&name&mode`，body=URL 首行或 YAML | api.rs:397-409 → profile.rs add-url/add-yaml | 需真机（URL） | 确认：kind 只认 yaml，其余按 url（前端只发 url/yaml）；mode full/nodes 与 profile.rs check_mode 一致；e2e「add by URL」「add pasted YAML」 |
| 配置 / 更多菜单 | 编辑 | 打开编辑 sheet | — | OK | 确认 |
| 配置 / 更多菜单 | 同步 | POST `a=profile_update&id=` | api.rs:411 | 需真机 | 确认；e2e「sync」 |
| 配置 / 更多菜单 | 自定义规则 / 脚本 / 查看（编辑）配置文件 | 路由 `#/profiles/{rules\|script\|yaml}/{id}` | — | OK | 确认 |
| 配置 / 更多菜单 | 复制链接 | GET `a=profile_get&id=` → `{ok,url}` | api.rs:447-454 | OK | 确认；剪贴板需安全上下文，127.0.0.1 属于（推断） |
| 配置 / 更多菜单 | 删除（→ 三级确认） | POST `a=profile_delete&id=` | api.rs:426-437 | OK | 确认；e2e「delete」 |
| 配置 / 编辑 sheet | 名称、URL、间隔、使用方式、保存、「重试」×2 | GET `a=profile_get`；POST `a=profile_set&id&name&mode&interval`，body=新 URL | api.rs:456-481 → profile.rs:869-893 | OK | 确认：间隔 0–8760 两端一致；仅 mode 变更且为当前配置时应用；e2e「edit name」「interval round-trips」 |
| 配置 / 自定义规则 | 读取 | GET `a=rules&id=`（text）、GET `a=groups&id=`（JSON 数组） | api.rs:500-507, 529-535 → profile.rs:307-323 | OK | 确认：groups 成功时恒含 DIRECT/REJECT |
| 配置 / 自定义规则 | 编辑文本 → 保存 / 取消 | POST `a=rules&id=` body 每行一条 | api.rs:500 → profile.rs put-rules | OK | 确认；e2e「custom rules saved」 |
| 配置 / 自定义规则 | 添加规则（→ 三级：类型、内容、目标） | 同上 | 同上 | 死链→已修 | 确认：`a=groups` 失败时 toast 说「规则目标只能手填」，但目标曾是空的选项 sheet，流程走不完。F4 9610df9：选项为空时改输入框；e2e「rule target typed in when the group names are missing」 |
| 配置 / 脚本 | URL、代码、保存 | GET/POST `a=script&id=&url=` | api.rs:509-527 → profile.rs put-script | OK | 确认；e2e「script saved」 |
| 配置 / 配置文件 | 保存（仅本地配置） | GET/POST `a=profile_yaml&id=` | api.rs:490-498 → profile.rs put-yaml | OK | 确认；URL 配置只读、无保存按钮；e2e「YAML edited」 |
| 配置 / 修订记录 | 列表、点一条（→ 三级确认）回滚 | GET `a=revisions`；POST `a=revisions&ts=` | api.rs:891-903 → service.rs rollback | OK | 确认；OK/ERROR/REJECTED → 200/500；e2e「rollback」 |
| 工具 / 请求 | 暂停/继续、关闭全部（→ 三级确认）、搜索、活动/已关闭 | WS `/connections?interval=1000`；DELETE `/connections` | routes.rs:337-376 | OK | 确认：连接 id 为十进制串（shapes.rs:490-503），核心按 u64 解析；e2e「close all」 |
| 工具 / 请求 | 行内关闭、点行（→ 三级详情） | DELETE `/connections/{id}` | routes.rs:365-374 | OK | 确认；e2e「close one connection」 |
| 工具 / 规则 | 搜索 | 核心 GET `/rules` | routes.rs:319-323 | OK | 确认；e2e |
| 工具 / 资源 | 更新国内网段 | POST `a=kitecn_update` | api.rs:927-942 → kitecn.rs update_now | 需真机 | 确认契约；e2e「kite-cn update」；真实下载需网络 |
| 工具 / 资源 | 外部资源列表 | GET `a=resources` | api.rs:977-986 | OK | 确认 |
| 工具 / 资源 | 规则集合 更新（仅 HTTP） | 核心 GET `/providers/rules`、PUT `/providers/rules/{n}` | routes.rs:463-481 | OK | 确认；e2e |
| 工具 / 日志 | 等级分段、暂停、清空、搜索 | WS `/logs?level=` | routes.rs:99-107 | OK | 确认：debug/info/warning/error 均为核心可解析等级；e2e「level change reconnects」 |
| 工具 / 网络 | 21 个 Bool 开关（含 P2「数据面（本机与共享共用）」的 UDP 分片 `EBPF_UDP_FRAGMENT`） | POST `a=settings` `KEY=0\|1` | api.rs:604-697（+validate_ebpf、check_before_save:705） | 需真机 | 确认：每个键在 settings.def 为 edit（脚本核对 45/45，P2 后）；regen 键保存前生成+核心检查、保存后 apply；实际接管需真机 |
| 工具 / 网络 | 8 个枚举行（→ 三级 sheet，含 P2 的 FakeIP ICMP `EBPF_FAKEIP_ICMP` off/reply） | 同上 | 同上 | OK | 确认：选项集合与 settings.def enum 完全一致，fallback = 默认值；P2 两控件 e2e 覆盖默认值显示、保存与 regen apply。FakeIP ICMP=reply 在本构建 TC 启动被拒（prepare_prod.rs:209-211 `ICMP_ECHO_REPLY_UNAVAILABLE`、shared_backend_prod.rs:678-680），选项说明里写明（确认） |
| 工具 / 网络 | 14 个文本行（→ 三级输入框） | 同上 | 同上 + settings.rs:171-287 | 不一致→已修 | 确认：可选列表键（绕过排除/端口/端口范围、来源网段、MAC、共享网卡）前端校验曾拒绝空值，确定按钮禁用，清不空；后端空值合法（settings.rs:229-266）。F1 8a78dcc，e2e 清空 EBPF_LOCAL_BYPASS_EXCLUDE。`DNS_UPSTREAMS`：P1 已定（允许空，每项点分四段 0-255 无前导零，前后端同一规则），见 §6 P1 |
| 工具 / 网络 | cgroup 接管状态、虚拟 IPv6 状态、Wi-Fi 状态 | 只读 status | api.rs:280 | 需真机 | 确认：`localPlane.state` 后端不再发，行不显示（推断为有意，b3 注释） |
| 工具 / DNS | 使用订阅的 DNS | POST `a=settings` `SUB_DNS` | api.rs:604 | OK | 确认 |
| 工具 / 访问控制 | 黑/白名单分段、搜索、显示系统应用、行勾选、用户芯片、保存、放弃 | GET `a=apps`；POST `a=settings` APP_MODE/BYPASS_PACKAGES/PROXY_PACKAGES | api.rs:728-779；settings.rs:200-208 | 需真机 | 确认：`{apps:[{p,u,s,us}]}` 与 AppEntry 一致；`user:package` 两端同语义；空名单后端合法；`pm` / packages.list 需真机 |
| 工具 / 访问控制 | 更多（→ 三级：全选/全部取消/反选/排序） | 本地 | — | OK | 确认；搜索框占位写「应用名或包名」，但 b3 后没有应用名，只按包名搜（推断：文案小瑕疵，不改） |
| 工具 / 覆写 | 日志等级（→ 三级 sheet）、IPv6、域名嗅探 | GET/POST `a=options` | api.rs:538-602 | OK | 确认：等级集合一致；POST 总是 apply；e2e 三项 |
| 工具 / 常规 | 开机自启、面板后台开机自启、User-Agent | POST `a=settings` | api.rs:604 | 需真机（自启） | 确认：SUB_UA 前后端同规则（非空、无 "`$\） |
| 工具 / 更新 | 自动更新订阅、检查更新 / 重试、升级（→ 三级确认） | GET `a=update&op=check`；POST `a=update&op=module` | api.rs:944-959 → update.rs | 需真机 | 确认：`{module:{installed,latest,available}\|{error,detail}}` 与 UpdateCheck 一致；e2e「check」「module upgrade」 |
| 工具 / 主题 | 自动/浅色/深色 | 本地 | — | OK | 确认 |
| 工具 / 诊断 | 运行诊断 / 重新诊断 / 重试、复制 | POST `a=diag`（text） | api.rs:988-1005 → service.rs diag | 需真机 | 确认：409 并发、504 超时前端有处理 |
| 工具 / eBPF 诊断 | 进入即检测、重新检测、重试 | GET `a=ebpf_diag` | api.rs:1011-1081 → ebpfdiag.rs | 需真机 | 确认：422 时取 `content` 显示报告（api.ts:345-352），与 NetProxy 一致 |
| 工具 / 模块日志 | 模块/核心/面板 分段、刷新 | GET `a=logs&f=service\|core\|web&n=500` | api.rs:961-975 | OK | 确认：f 其他值回落 service |
| 工具 / 关于 | 重启核心 | POST `a=core&op=restart` | api.rs:344 | 需真机 | 确认 |
| 工具 / 关于 | 重新生成并应用配置 | POST `a=apply` | api.rs:257-261 | OK | 确认：ERROR 状态按错误 toast |
| 工具 / 关于 | 固定参数列表 | GET `a=settings` `.readonly` | api.rs:587-602 | OK | 确认 |
| 策略组图标（代理/仪表盘） | `<img>` 由 blob 加载 | GET `a=groupicon&u=` | api.rs:789-834 | 需真机 | 确认：404 `no icon` → 首字母；e2e 两种情况 |

## 3. 三级界面（sheet / dialog）

| 界面层级路径 | 控件 | API | 后端 handler 文件:行 | 状态 | 备注 |
|---|---|---|---|---|---|
| 配置 / 更多 / 删除确认 | 删除 / 取消 | POST `a=profile_delete` | api.rs:426 | OK | 确认 |
| 配置 / 规则 / 添加 → 类型 sheet | 15 种类型 | 本地 | — | OK | 确认 |
| 配置 / 规则 / 添加 → 内容输入框 | 确定（含逗号/空禁用） | 本地 | — | OK | 确认 |
| 配置 / 规则 / 添加 → 目标 sheet | 策略组名 | 保存走 POST `a=rules` | api.rs:500 | 死链→已修 | F4 9610df9 |
| 配置 / 规则 / 行菜单 | 编辑 / 上移 / 删除 | POST `a=rules` | api.rs:500 | OK | 确认 |
| 配置 / 修订记录 / 回滚确认 | 回滚 | POST `a=revisions&ts=` | api.rs:891 | OK | 确认 |
| 工具 / 请求 / 详情 sheet | 关闭连接 | DELETE `/connections/{id}` | routes.rs:365 | OK | 确认 |
| 工具 / 请求 / 关闭全部确认 | 关闭 | DELETE `/connections` | routes.rs:357 | OK | 确认 |
| 工具 / 网络 / 枚举 sheet ×7 | 选项 | POST `a=settings` | api.rs:604 | OK | 确认 |
| 工具 / 网络 / 文本输入框 ×14 | 确定 / 取消 | POST `a=settings` | api.rs:604 | 不一致→已修（F1）/ 已定（P1） | F1 8a78dcc；P1 5864ec4、6195cd2 |
| 工具 / 网络 / IPv6 优先级 sheet | 优先 IPv4 / IPv6 | POST `a=settings` FAKE6_PREFER | api.rs:604 | OK | 确认；e2e |
| 工具 / 访问控制 / 更多 sheet | 4 项 | 本地 | — | OK | 确认 |
| 工具 / 覆写 / 日志等级 sheet | 5 级 | POST `a=options` | api.rs:538 | OK | 确认 |
| 工具 / 更新 / 升级确认 | 升级 | POST `a=update&op=module` | api.rs:949 | 需真机 | 确认 |
| 工具 / 退出登录确认 | 退出 | 本地 | — | OK | 确认 |

## 4. 面板外入口

| 入口 | 控件 | 调用 | 实现 文件:行 | 状态 | 备注 |
|---|---|---|---|---|---|
| webroot（KernelSU WebUI） | 「在这里打开面板」 | `ksu.exec('concordd web start; concordd web url; cat token')` → `<web url>#/?token=`（r14 A1-10） | web.rs:218；paths.rs:63 | 需真机 | 确认路径一致；管理器无 `ksu.exec` 时退回普通链接 |
| webroot | 「在浏览器打开面板（自动登录）」 | `ksu.exec('concordd service panel')`，成功判据 stdout 含 `opened` | service.rs:1130 → 849 | 需真机 | 确认判据与输出一致 |
| action.sh | 模块管理器动作按钮 | `concordd service action` | service.rs:860-879, 1138 | 需真机 | 确认：停则启、启则停，忙时返回 1 |

## 5. 反方向：后端有、前端无入口

| 接口 | 说明 | 状态 | 备注 |
|---|---|---|---|
| GET `a=mode` | `{defaultMode,actualMode,available,coreMode}` | 不加（决定 D-S2a） | 决定：面板不读 GET `a=mode`。参考：NetProxy @dfa07887 管理端从不 GET `/api/v1/mode`（resources.go:50 有路由；管理端只 PUT，ServiceRepository.kt:49-52），仪表盘模式取自状态流的 outbound_mode / available（DashboardSnapshotReducer.kt:24-25），`configured_outbound_mode` 解码了也不显示（ServiceModels.kt:74）。理由：本面板已从核心 GET /configs 显示实际模式、从 status.wifiPolicy.defaultMode 显示默认模式，`available` 恒为规则/全局/直连三段（api.rs:1098）与分段控件一致，GET 不带来新信息；接口留给命令行/脚本。e2e「mode: the panel only POSTs a=mode, never GETs it」钉住（确认） |
| GET `a=ebpf_diag&scope=&raw=1` | 范围选择与原始 JSON | 不加（决定 D-S2b） | 决定：面板只请求默认 scope（configured）的可读文本，不加范围选择与原始 JSON。参考：NetProxy @dfa07887 后端收 mode=configured/all/local/shared 与 raw（resources.go:123-141，host/ebpf.go:11-52），管理端唯一调用 `ebpfStatus(mode = "configured")` 不带 raw（ConfigRepository.kt:86-89，调用者 InboundRepository.kt:96 `diagnose()`）。理由：与出货面板一致；all/local/shared 与 raw 是排障用的命令行能力（`concordd`/核心 `tools ebpf status`），放进面板只增加无人读的 JSON。e2e「ebpf diag: default scope, readable text only, no scope / raw=1」用替身应答打开 工具→eBPF 诊断 钉住（确认） |
| settings 键 `EBPF_UDP_FRAGMENT`、`EBPF_FAKEIP_ICMP` | 网络 → 数据面（本机与共享共用）→ UDP 分片 / FakeIP ICMP | 已接（P2，c3108ea + 6cb6be2） | 确认：面板 45/45 edit 键；取值/默认值同 settings.def（bool 0；enum off/reply，"off"），走 `a=settings`，e2e 覆盖 |
| 核心 `/ebpf`（补丁 0004 扩展诊断）、`/version` | clash.ts 原有 `getEbpf` / `getVersion`，无页面调用 | 已删（决定 D-S3） | 决定：删 `getEbpf`、`EbpfState`、`getVersion`，不接页面。参考：NetProxy @dfa07887 管理端不请求核心 `/version`、`/ebpf`（src/manager 中 `"/version"` 仅见于配置 schema 校验测试，无 `"/ebpf"`）。理由：版本已由 concordd `a=status` 的 `version` 显示（工具列表「关于」与关于页，tools.tsx:46、595），eBPF 视图走 `a=ebpf_diag`（预检）与 kernel runtime 诊断；`/ebpf` 的 `direct-cn` 随严格 CN 直连（cngate.rs，b3 退役）已无页面语义。e2e 断言 `/ebpf`、`/version` 从不请求；`tsc --noEmit` 通过（确认） |
| 核心 `PATCH /rules/disable`、`/cache/*/flush`、`/dns/query`、`DELETE /proxies/{g}` | 面板无入口 | — | 确认；NetProxy 管理端同样没有（推断） |

## 6. 修复与待定

| 编号 | 内容 | 处理 |
|---|---|---|
| F1 | 可选列表文本键不能清空（前端校验拒空） | 已修 8a78dcc：空值放行，交后端校验；e2e 加清空用例 |
| F2 | 仪表盘配置卡「更新」应用失败仍报成功 | 已修 cb86ce9：按 applyFailed 判定；桩加 `apply.fail` 旗标，e2e 用例 |
| F3 | 组延迟全部超时（504）当错误 | 已修 4da8453：与单节点一致，记为超时不报错；MockController 的 AUTO 组回 504（469c054 修正用例），e2e 用例 |
| F4 | 自定义规则 groups 读取失败时目标无法填写 | 已修 9610df9：选项为空时改用输入框手填；e2e 用 page.route 让 a=groups 返回非 JSON |
| P1 | `DNS_UPSTREAMS` 前端拒空、后端放行 | 已定（用户 2027-01-01）：**决定**：允许为空；非空时每项为点分四段 IPv4（0-255、无前导零，空格分隔），concordd（settings.rs Ipv4List，std `Ipv4Addr`）与面板（tools.tsx ipv4list）同一规则；为空时 kite-bypass 规则集照常生成并被 bypass-rule-set 引用，只含 RESERVED4+RESERVED6，配置的 dns 块不受影响。**参考**：NetProxy dfa0788 `src/netproxyd/internal/host/config_validation.go:125-137`（对 dns.servers 只查 routing_mark，无非空要求）、`internal/inbound/ebpf.go:13-71`（validateEBPF 不校验绕过列表内容）；sing-box e04d310 `box.go:559-566` + `dns/transport_manager.go:45-53`（没有 DNS 服务器时回落 local）；NetProxy 没有「按上游地址豁免」的键，核心自己的查询靠 self-bypass（本仓库：ROUTING_MARK 进 local.bypass_mark，gen.rs ebpf_listener）。**理由**：NetProxy 不强制上游非空，空列表不影响核心 DNS 可用性（核心自身流量按路由标记豁免），前端拒空只是多余限制；后端旧校验只查字符（`1.2.3`、`256.1.1.1` 能存），与前端不一致，一并收紧。提交 5864ec4（后端 + 单测 validation_messages、gen_kite_providers_empty_upstreams）、6195cd2（面板 + e2e 清空与三个非法值）、d79d960（entries golden 哈希）、d87387f（迁移样例 .out 随注释改）；分支 wip/feat/r28-s2b（原 r28-s2 上为 3963ce0、fcd9052、38e5158、330d375） |
| P2 | `EBPF_UDP_FRAGMENT` / `EBPF_FAKEIP_ICMP` 无面板控件 | 已加（用户 2027-01-01）：c3108ea（e2e 选项误点修正 6cb6be2；原 r28-s2 上为 2afdea5、ceb38ac），网络页本机/共享两节之后新节「数据面（本机与共享共用）」：UDP 分片开关、FakeIP ICMP 枚举（关闭/本机回应），默认值与 settings.def 一致，接 `a=settings`（regen）；e2e 覆盖默认显示、切换保存、apply。真机见 device-check §8a S1-18/S1-19 |
