# musl 产物冒烟（CI job `musl-smoke`，r28 空闲可领第 5 项）

模块出货的两个二进制都是静态 aarch64 musl 产物：核心 `concord`（job `core`，x86_64 上用
musl-cross 交叉编译）和 `concordd`（job `concordd`，arm64 上 `--target aarch64-unknown-linux-musl`）。
在此之前 CI 只检查 `file` 显示 statically linked，`concordd version` 在它自己构建的 glibc runner 上
跑过一次，核心从没在 CI 里被执行过。本 job 把两者放到「不是构建它们的」musl 用户态里真正跑起来。

- 脚本：`tests/smoke/musl-smoke.sh <concord> <concordd> [<仓库根>]`（POSIX sh，只用 busybox 的
  `wget`/`mktemp`/`grep`/`cut`；任何一项失败打印相关日志并以 1 退出）。
- job：`.github/workflows/release.yml` 的 `musl-smoke`（`needs: [core, concordd]`），快通道
  `jobs=core,concordd,musl-smoke`；`jobs=all`、push、pull_request 时都跑。
- 本地复现：Alpine minirootfs（3.21.3 aarch64）`chroot` 后
  `sh tests/smoke/musl-smoke.sh /art/concord /art/concordd` 全过；把核心换成 `/bin/false` 时 M1–M3
  报 FAIL、整体退出 1（确认，2027-01-01）。

## 覆盖项

| 编号 | 内容 | 依据（仓库内调用点） |
|---|---|---|
| M1 | `concord --version` 非空、`concordd version` 以 `concordd ` 开头 | concordd `src/main.rs` `version` 分支 |
| M2 | `concord -t -c mini.yaml`（配置检查）退出 0 | concordd `src/service.rs` 配置检查（`-t -c <out>`） |
| M3 | `concord run -c mini.yaml -d <dir>` 起核心：控制器 `GET /version` 返回含 `"version"` 的 JSON；经 mixed 端口（`http_proxy`）再请求一次，走 `MATCH,DIRECT` | concordd `src/service.rs` / `src/supervisor.rs` 起核心的参数 `run -c -d` |
| M4 | `CONCORD_DIR=<临时目录> CONCORD_NO_SUPERVISE=1 concordd serve`：面板 API `a=status` 带 `X-Token` 返回 JSON，不带 token 返回 401 | concordd `src/main.rs` `serve`、`src/api.rs` 访问检查（Host / token） |

mini.yaml 只有 `mixed-port`、`external-controller: 127.0.0.1:<port>`、`proxies: []`、`MATCH,DIRECT`；
`concordd` 的目录只放仓库的 `files/settings.ini` 和一个 token 文件，其余 `CONCORD_*` 路径都指到
临时目录里，不读宿主的 `/data`。

## 决定

- **D-M1 用 Alpine 容器，不用 qemu-user。** 决定：在 `ubuntu-24.04-arm` runner 上 `docker run`
  Alpine（arm64 原生执行）。参考：两个产物都是 aarch64，`core-ebpf`/`concordd`/`panel` 等 job 已在
  `ubuntu-24.04-arm` 上跑。理由：原生执行没有 qemu-user 对 syscall/信号/`/proc` 的模拟差异，
  失败就是产物本身的问题；Alpine 是 musl + busybox，正好是「不是构建它的 libc、没有 bash/curl」
  的最小用户态，接近手机上只有 toybox/busybox 的环境。
- **D-M2 checkout 与下载产物在 runner 上做，脚本在 `docker run` 里跑，而不是 job 级 `container:`。**
  参考：GitHub 文档注明 JavaScript action 在 Alpine 容器里只支持 x64 Linux runner
  （`actions/checkout`、`actions/download-artifact` 都是 JS action）。理由：arm64 runner 上 job 级
  Alpine 容器会让这两步跑不起来；`docker run` 只把要测的部分放进 Alpine，结果相同。
- **D-M3 Alpine 镜像按 digest 钉死（alpine:3.21.3 的 index digest），容器 `--network none`、仓库只读挂载。**
  参考：本 workflow 钉 nightly（`BPF_NIGHTLY`）、musl-cross 校验和的做法。理由：冒烟结果可复现；
  不联网证明最小启动不依赖外网（M3 的请求只回到本机控制器），只读挂载保证脚本不改工作区。
- **D-M4 独立 job，不进 `build` 的 `needs`。** 参考：用户要求「新建独立 job，不影响现有七绿」的
  同类做法（模拟器项另建 workflow）。理由：冒烟失败应当被看见，但不改变打包 / 发版路径；
  快通道可单独点名。它依赖 `core` 和 `concordd` 都成功（否则没有产物可测，跳过而不是报错）。
- **D-M5 concordd 用 `CONCORD_NO_SUPERVISE=1` 起，不起核心。** 参考：`src/main.rs` `serve` 中
  `CONCORD_NO_SUPERVISE` 关闭 supervisor / updater / Wi-Fi 策略。理由：容器里没有 Android 的
  `/data`、包列表、eBPF 能力，起核心的路径由 M3 单独覆盖；M4 只验证 musl 产物能起 HTTP 服务、
  读 settings.ini 与 token、做访问检查。
- **D-M6 下载的产物先按各自 `.sha256` 校验再测。** 理由：测的就是 `build` 要打进 zip 的那两个文件。

## 覆盖不了（交真机 / 模拟器）

- eBPF 数据面（核心的 `kite-ebpf` listener、TC/cgroup 挂载）：容器没有 CAP_BPF/CAP_NET_ADMIN，
  内核也不是参商内核；由 `core-ebpf-privileged-tc` 与真机 `docs/device-check.md` 覆盖。
- Android 专有：`gidrun`、SELinux、`/apex` CA 目录、包列表 / 多用户 uid、`--android` 配置检查。
- 真实订阅 / DNS / 出站代理：最小配置只有 DIRECT。
