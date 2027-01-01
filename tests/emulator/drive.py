#!/usr/bin/env python3
"""Near-device run on an Android emulator (.github/workflows/emulator.yml, docs/device-check.md §8b).

Runs on the GitHub runner with the AVD up (adb root available). Installs the module directory MOD
(an unpacked module zip whose files/bin holds x86_64 builds) the way the module manager would
(customize.sh sourced with its conventions), starts concordd like service.sh, then drives the
panel API (127.0.0.1:9091 through adb forward, X-Token) and the core's controller for the
docs/device-check.md §8a items S1-1..S1-19 and Q-G. Every item ends as PASS / FAIL / SKIP (not
coverable on the emulator, with the reason) / KNOWN (fails for a gap already on record: the item
names it and where it is tracked; it does not fail the run); results go to OUT/results.md and
OUT/results.json, next to logcat, dmesg, the module logs and the eBPF state. Exit 1 on any FAIL.

Environment: MOD (module dir), OUT (artifact dir), SUB_PORT (runner port for the subscription
server, reached from the device through adb reverse)."""

import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MOD = os.environ["MOD"]
OUT = os.environ.get("OUT", "emu-out")
SUB_PORT = int(os.environ.get("SUB_PORT", "18080"))
DIR = "/data/adb/concord"
MODPATH = "/data/adb/modules/concord_tproxy"
PANEL = 9091
CTL = 9090
os.makedirs(OUT, exist_ok=True)
results = []


def log(*a):
    print(*a, flush=True)


def sh(cmd, timeout=120, check=False):
    """adb shell as root; (rc, output)"""
    try:
        p = subprocess.run(["adb", "shell", cmd], capture_output=True, text=True, timeout=timeout)
        out = (p.stdout + p.stderr).strip()
        rc = p.returncode
    except subprocess.TimeoutExpired:
        out, rc = "timeout", 124
    if check and rc != 0:
        raise RuntimeError(f"{cmd}: rc={rc} {out}")
    return rc, out


def adb(*args, timeout=120):
    p = subprocess.run(["adb", *args], capture_output=True, text=True, timeout=timeout)
    return p.returncode, (p.stdout + p.stderr).strip()


def record(item, status, detail):
    detail = " ".join(str(detail).split())[:600]
    results.append({"item": item, "status": status, "detail": detail})
    log(f"{status:4} {item}: {detail}")


def save(name, text):
    with open(os.path.join(OUT, name), "w", encoding="utf-8", errors="replace") as f:
        f.write(text)


TOKEN = ""


def core_log(name=None, wait_for=None, secs=0):
    """run/concord.log (the core's log of its current run); wait up to secs for wait_for in it"""
    text = sh(f"cat {DIR}/run/concord.log")[1]
    end = time.time() + secs
    while wait_for and not any(w in text for w in wait_for) and time.time() < end:
        time.sleep(1)
        text = sh(f"cat {DIR}/run/concord.log")[1]
    if name:
        save(name, text)
    return text


def listener_errors(text):
    return [l for l in text.splitlines() if "is not started" in l or "listener" in l.lower() and "ERROR" in l]


def api(a, q=None, body=None, timeout=200):
    """(http status, parsed json or text)"""
    q = dict(q or {})
    qs = "&".join(f"{k}={urllib.parse.quote(str(v))}" for k, v in {"a": a, **q}.items())
    req = urllib.request.Request(f"http://127.0.0.1:{PANEL}/cgi-bin/api?{qs}", method="POST" if body is not None else "GET")
    req.add_header("X-Token", TOKEN)
    req.add_header("Host", f"127.0.0.1:{PANEL}")
    data = body.encode() if body is not None else None
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as r:
            code, raw = r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read().decode(errors="replace")
    except Exception as e:  # noqa: BLE001 (connection refused, timeout: the item fails with it)
        return 0, f"{type(e).__name__}: {e}"
    try:
        return code, json.loads(raw)
    except ValueError:
        return code, raw


def ctl(method, path, body=None, timeout=30):
    req = urllib.request.Request(f"http://127.0.0.1:{CTL}{path}", method=method)
    req.add_header("Authorization", f"Bearer {TOKEN}")
    data = json.dumps(body).encode() if body is not None else None
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=timeout) as r:
            code, raw = r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read().decode(errors="replace")
    except Exception as e:  # noqa: BLE001
        return 0, f"{type(e).__name__}: {e}"
    try:
        return code, json.loads(raw) if raw else {}
    except ValueError:
        return code, raw


def wait(pred, secs, step=2):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = pred()
        except Exception:  # noqa: BLE001
            v = None
        if v:
            return v
        time.sleep(step)
    return None


# ---------------------------------------------------------------- subscription served to the device
SUB = """proxies:
  - {name: dead-socks, type: socks5, server: 127.0.0.1, port: 1}
proxy-providers:
  p1:
    type: http
    url: http://127.0.0.1:%(port)d/provider.yaml
    interval: 86400
    path: ./providers/p1.yaml
proxy-groups:
  - {name: PROXY, type: select, proxies: [DIRECT, dead-socks], use: [p1], icon: http://127.0.0.1:%(port)d/icon.png}
  - {name: AUTO, type: url-test, proxies: [dead-socks], url: http://www.gstatic.com/generate_204, interval: 600}
rules:
  - MATCH,PROXY
""" % {"port": SUB_PORT}
PROVIDER = "proxies:\n  - {name: dead-http, type: http, server: 127.0.0.1, port: 2}\n"
# a 1x1 PNG
ICON = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d69ca00000000049454e44ae426082"
)


class Sub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body, ct = {"/sub.yaml": (SUB.encode(), "text/yaml"), "/provider.yaml": (PROVIDER.encode(), "text/yaml"), "/icon.png": (ICON, "image/png")}.get(
            self.path.split("?")[0], (b"", "")
        )
        self.send_response(200 if body else 404)
        if body:
            self.send_header("Content-Type", ct)
            self.send_header("subscription-userinfo", "upload=1; download=2; total=1073741824")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def takeover_diag(host, hip):
    """takeover-diag.txt: why a request does or does not reach the core's eBPF listener"""
    out = []

    def sec(title, text):
        out.append(f"== {title}\n{text}\n")

    def tcstats(tag):
        sec(f"tc -s egress/ingress wlan0 ({tag})", sh("tc -s filter show dev wlan0 egress; tc -s filter show dev wlan0 ingress")[1])
        c, r = ctl("GET", "/ebpf")
        sec(f"core GET /ebpf ({tag})", f"{c} " + (json.dumps(r, indent=1, ensure_ascii=False) if isinstance(r, (dict, list)) else str(r))[:20000])

    pid = sh(f"cat {DIR}/run/concord.pid")[1].strip()
    sec("ip rule", sh("ip rule; ip -6 rule")[1])
    if hip:
        for sel in ["uid 2000", "uid 0", "uid 10148", "mark 0x10064 uid 2000", "mark 0x2020000"]:
            sec(f"ip route get {hip} {sel}", sh(f"ip route get {hip} {sel}")[1])
    sec("core process (cgroup, SELinux, status)", sh(f"cat /proc/{pid}/cgroup; cat /proc/{pid}/attr/current; echo; grep -E 'Uid|Gid|Groups' /proc/{pid}/status")[1])
    sec("adb shell / su 2000 context", sh("id; cat /proc/self/cgroup; cat /proc/self/attr/current; echo; su 2000 sh -c 'id; cat /proc/self/cgroup; cat /proc/self/attr/current'")[1])
    sec("cgroup mounts", sh("grep cgroup /proc/mounts; ls /sys/fs/cgroup")[1])
    kb = sh(f"cat {DIR}/run/providers/kite-bypass.txt")[1]
    kc = sh(f"cat {DIR}/run/providers/kite-cn.txt")[1]
    sec("run/providers/kite-bypass.txt", kb)
    sec("kite-cn.txt", f"{len(kc.splitlines())} lines")
    if hip:
        import ipaddress

        a = ipaddress.ip_address(hip)
        for name, text in [("kite-bypass", kb), ("kite-cn", kc)]:
            hits = []
            for line in text.splitlines():
                line = line.strip()
                try:
                    n = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if n.version == a.version and a in n:
                    hits.append(line)
            sec(f"{hip} in {name}", hits or "no")
    sec("core log: ebpf / listener lines", "\n".join(l for l in core_log().splitlines() if "ebpf" in l.lower() or "listener" in l.lower())[-6000:])

    def probe(label, cmd, needles, secs=15):
        tcstats(f"before {label}")
        res = []
        t = threading.Thread(target=lambda: res.append(sh(cmd, timeout=45)), daemon=True)
        t.start()
        time.sleep(3)
        sec(f"ss during {label}", sh(f"ss -tnpie 2>&1 | grep -A1 -E '{needles[-1]}' ; ss -tn state established 2>&1 | head -40")[1])

        def live():
            c = ctl("GET", "/connections")[1]
            hit = [x for x in (c or {}).get("connections") or [] if any(n and n in json.dumps(x) for n in needles)]
            return hit or None

        hit = wait(live, secs, 1)
        sec(f"/connections hit for {label}", json.dumps(hit, indent=1, ensure_ascii=False) if hit else "none")
        t.join(45)
        sec(f"output of {label}", f"rc={res[0][0]} {res[0][1][-1500:]}" if res else "no result")
        tcstats(f"after {label}")
        log(f"DIAG {label}: seen={bool(hit)} inbound={(hit or [{}])[0].get('metadata', {}).get('inboundName')}")
        return bool(hit)

    seen = {}
    if hip:
        path = "/__down?bytes=20000000"
        seen["static curl as uid 2000"] = probe(
            "static curl as uid 2000",
            "su 2000 sh -c 'id; cat /proc/self/cgroup; exec /data/local/tmp/ecurl -s -m 25 --limit-rate 100k"
            f" --resolve {host}:80:{hip} -o /dev/null -w \"%{{http_code}}\" http://{host}{path}'",
            [host, hip],
        )
        seen["static curl as uid 0"] = probe(
            "static curl as uid 0",
            "/data/local/tmp/ecurl -s -m 20 --limit-rate 100k"
            f" --resolve {host}:80:{hip} -o /dev/null -w '%{{http_code}}' 'http://{host}{path}'",
            [host, hip],
        )
        try:
            hip6 = socket.getaddrinfo(host, 80, socket.AF_INET6, socket.SOCK_STREAM)[0][4][0]
        except OSError:
            hip6 = ""
        sec("IPv6 of the host (runner)", hip6 or "none")
        if hip6:
            # same request over IPv6: the app traffic seen taken over so far was all IPv6
            seen["static curl as uid 2000 over IPv6"] = probe(
                "static curl as uid 2000 over IPv6",
                "su 2000 sh -c 'exec /data/local/tmp/ecurl -s -m 20 --limit-rate 100k"
                f" --resolve {host}:80:[{hip6}] -o /dev/null -w \"%{{http_code}}\" http://{host}{path}'",
                [host, hip6],
            )
        req = f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
        seen["toybox nc as uid 2000 (bionic, netd fwmark)"] = probe(
            "toybox nc as uid 2000 (bionic, netd fwmark)",
            f"su 2000 sh -c 'printf \"{req}\" | timeout 25 nc {hip} 80 | (sleep 20; head -c 120)'",
            [host, hip],
        )
    # an app's own socket: Chrome with its first-run screens off (userdebug reads this file)
    sh("echo 'chrome --disable-fre --no-default-browser-check --no-first-run' > /data/local/tmp/chrome-command-line; chmod 644 /data/local/tmp/chrome-command-line")
    sh("am force-stop com.android.chrome")
    seen["Chrome (app uid, VIEW intent)"] = probe(
        "Chrome (app uid, VIEW intent)",
        "am start -W -a android.intent.action.VIEW -d http://example.com/ com.android.chrome; sleep 12; dumpsys package com.android.chrome | grep -m1 userId",
        ["example.com"],
        secs=20,
    )
    sh("am force-stop com.android.chrome")
    if hip:
        # an app socket to an IPv4 literal (no AAAA to prefer): Cloudflare answers a bare IP with an
        # error page, the connection is what counts
        seen["Chrome to an IPv4 literal"] = probe(
            "Chrome to an IPv4 literal",
            f"am start -W -a android.intent.action.VIEW -d http://{hip}/cdn-cgi/trace com.android.chrome; sleep 12",
            [hip],
            secs=20,
        )
        sh("am force-stop com.android.chrome")
    sec("summary", json.dumps(seen, indent=1, ensure_ascii=False))
    save("takeover-diag.txt", "\n".join(out))
    save("takeover-diag.json", json.dumps(seen, indent=1, ensure_ascii=False))


def main():
    global TOKEN
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", SUB_PORT), Sub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    adb("root")
    time.sleep(3)
    adb("wait-for-device")
    env = {k: sh(f"getprop {k}")[1] for k in ["ro.build.fingerprint", "ro.build.version.sdk"]}
    env["uname"] = sh("uname -r")[1]
    env["selinux"] = sh("getenforce")[1]
    save("environment.json", json.dumps(env, indent=1))
    log("environment", env)

    # ---------------------------------------------------------------- install (module manager conventions)
    sh(f"rm -rf {MODPATH} /data/local/tmp/mod; mkdir -p /data/adb/modules")
    rc, o = adb("push", MOD, "/data/local/tmp/mod", timeout=300)
    sh(f"mv /data/local/tmp/mod {MODPATH}")
    shim = (
        "ui_print() { echo \"$@\"; }\n"
        "abort() { echo \"$@\"; exit 1; }\n"
        "set_perm() { chown $2:$3 \"$1\"; chmod $4 \"$1\"; }\n"
        # customize.sh refuses anything but arm64: the emulator build is x86_64 (§8b)
        f"ARCH=arm64; BOOTMODE=true; MODPATH={MODPATH}; TMPDIR=/data/local/tmp\n"
        f". {MODPATH}/customize.sh\n"
        "echo INSTALL_DONE\n"
    )
    save("install-shim.sh", shim)
    adb("push", os.path.join(OUT, "install-shim.sh"), "/data/local/tmp/install-shim.sh")
    rc, o = sh("sh /data/local/tmp/install-shim.sh", timeout=300)
    save("install.log", o)
    ok = "INSTALL_DONE" in o and sh(f"test -x {DIR}/bin/concordd && echo y")[1] == "y"
    record("install", "PASS" if ok else "FAIL", o[-400:])
    if not ok:
        return finish()
    # service.sh (late_start): concordd boot in the background
    sh(f"nohup sh {MODPATH}/service.sh > /dev/null 2>&1 &")
    adb("forward", f"tcp:{PANEL}", f"tcp:{PANEL}")
    adb("forward", f"tcp:{CTL}", f"tcp:{CTL}")
    adb("reverse", f"tcp:{SUB_PORT}", f"tcp:{SUB_PORT}")
    TOKEN = sh(f"cat {DIR}/token")[1].strip()
    up = wait(lambda: api("status")[0] == 200, 120)
    record("boot: panel backend up (service.sh -> concordd boot, WEB_AUTO_START)", "PASS" if up else "FAIL", api("status"))
    if not up:
        return finish()

    # ---------------------------------------------------------------- S1-4 profile add / update
    code, r = api("profile_add", {"kind": "url", "name": "emu", "mode": "full"}, f"http://127.0.0.1:{SUB_PORT}/sub.yaml")
    pid = r.get("id") if isinstance(r, dict) else None
    record("S1-4 配置 → 添加（URL）", "PASS" if code == 200 and pid else "FAIL", f"{code} {r}")
    if pid:
        code2, r2 = api("profile_select", {"id": pid}, "")
        code3, r3 = api("profile_update", {"id": pid}, "")
        record("S1-4 配置 → 同步 / 更新", "PASS" if code3 == 200 else "FAIL", f"select {code2}; update {code3} {r3}")
        code4, r4 = api("profile_update", {}, "")
        record("S1-4 配置 → 全部更新", "PASS" if code4 == 200 else "FAIL", f"{code4} {r4}")

    # ---------------------------------------------------------------- the eBPF listener with the default EBPF_NETWORK
    # settings.def EBPF_NETWORK "tcp udp": UDP with a socket_assign data plane runs the start stage
    # StartUdpReplySweeper (lifecycle_start.go:259), which this port leaves unwired
    # (core-ebpf ext executor.rs `StartUdpReplySweeper => Err(not_wired(stage))`, the UDP NAT service
    # is B1d, docs/next-gaps/03-b1bcd-wiring-checklist.md d.3), so the listener does not start
    c, r = api("core", {"op": "start"}, "")
    log_default = core_log("concord-default-network.log", ["is not started", "started"], 15)
    errs = listener_errors(log_default)
    if not errs:
        record("eBPF 入站：默认 EBPF_NETWORK=tcp udp 启动", "PASS", f"{c}; no listener error")
    elif any("StartUdpReplySweeper" in e for e in errs):
        record("eBPF 入站：默认 EBPF_NETWORK=tcp udp 启动", "KNOWN", f"{c} {r.get('status') if isinstance(r, dict) else r}; {errs[0]} (B1d UDP NAT not ported: executor.rs StartUdpReplySweeper not_wired; docs/next-gaps/03 d.3)")
    else:
        record("eBPF 入站：默认 EBPF_NETWORK=tcp udp 启动", "FAIL", f"{c}; {' | '.join(errs)}")
    api("core", {"op": "stop"}, "")
    # the rest runs TCP only so the listener (and its TC programs) can start (settings.def marks
    # EBPF_NETWORK not editable from the panel: set in settings.ini, as a user would)
    sh(f"sed -i 's/^EBPF_NETWORK=.*/EBPF_NETWORK=\"tcp\"/' {DIR}/settings.ini")
    record("设置：EBPF_NETWORK=tcp（其余各项在 TCP 下跑）", "PASS" if 'EBPF_NETWORK="tcp"' in sh(f"grep ^EBPF_NETWORK= {DIR}/settings.ini")[1] else "FAIL", sh(f"grep ^EBPF_NETWORK= {DIR}/settings.ini")[1])

    # ---------------------------------------------------------------- Q-G: a listener port taken before the start
    # PROBE_PORT 7894 (the core's HTTP listener the panel's exit lookup uses) held by a toybox nc
    sh("nohup toybox nc -L -p 7894 cat > /dev/null 2>&1 &")
    time.sleep(1)
    held = "7894" in sh("cat /proc/net/tcp /proc/net/tcp6 | awk '{print $2}' | grep -i ':1ED6'")[1].upper() or sh("toybox netstat -ltn 2>/dev/null | grep 7894")[1]
    code, r = api("core", {"op": "start"}, "")
    qlog = core_log("concord-qg.log", ["7894", "is not started"], 10)
    st = api("status")[1]
    running = isinstance(st, dict) and bool(st.get("running"))
    qerr = [l for l in qlog.splitlines() if "7894" in l or "concord-probe" in l or "is not started" in l]
    save("qg-start.json", json.dumps({"held": bool(held), "code": code, "answer": r, "status": st, "core_log": qerr}, ensure_ascii=False, indent=1))
    if not held:
        record("Q-G 核心 listener 端口被占时 a=core start 的应答", "SKIP", "could not hold 7894 with toybox nc")
    elif code >= 400:
        record("Q-G 核心 listener 端口被占时 a=core start 的应答", "PASS", f"HTTP {code} {r}")
    else:
        # concordd answered 2xx: what the core did with the busy port decides whose finding it is;
        # handed to the Q-G end-to-end item (queue item 4, c1) with the core log lines
        record("Q-G 核心 listener 端口被占时 a=core start 的应答", "KNOWN", f"HTTP {code} (concordd 2xx; Q-G item 4 / c1) core_running={running}; core log: {' | '.join(qerr) or 'no line about 7894'}")
    sh("pkill -f 'nc -L -p 7894'; toybox pkill -f 'nc -L -p 7894'")
    api("core", {"op": "stop"}, "")

    # ---------------------------------------------------------------- S1-1 power / S1-2 restart
    c1, r1 = api("core", {"op": "start"}, "")
    pid1 = sh(f"cat {DIR}/run/concord.pid")[1].strip()
    alive1 = sh(f"kill -0 {pid1} && echo y")[1] == "y" if pid1 else False
    record("S1-1 仪表盘 → 电源（启动）", "PASS" if c1 == 200 and alive1 else "FAIL", f"{c1} {r1} pid={pid1}")
    if c1 != 200:
        save("start-fail-log.txt", sh(f"tail -n 200 {DIR}/run/concord.log; cat {DIR}/run/last_error")[1])
    c2, r2 = api("core", {"op": "restart"}, "")
    pid2 = wait(lambda: (lambda p: p if p and p != pid1 else None)(sh(f"cat {DIR}/run/concord.pid")[1].strip()), 30)
    record("S1-2 关于 → 重启核心", "PASS" if c2 == 200 and pid2 else "FAIL", f"{c2} {r2} pid {pid1} -> {pid2}")
    ctl_up = wait(lambda: ctl("GET", "/version")[0] == 200, 30)

    # ---------------------------------------------------------------- eBPF state after the start
    ebpf = sh(
        "for d in $(ls /sys/class/net); do echo \"== $d\"; tc filter show dev $d ingress 2>&1; tc filter show dev $d egress 2>&1; done;"
        " echo '== /sys/fs/bpf'; ls -R /sys/fs/bpf 2>&1 | head -200;"
        " echo '== cgroup'; ls /sys/fs/cgroup 2>&1 | head"
    )[1]
    save("ebpf-state.txt", ebpf)
    rlog = core_log("concord-after-restart.log")
    tc_on = "bpf" in ebpf and "direct-action" in ebpf
    record("eBPF: TC programs attached after the start (socket_assign)", "PASS" if tc_on else "FAIL", "see ebpf-state.txt" if tc_on else f"no bpf filter; core: {' | '.join(listener_errors(rlog)) or rlog[-300:]}")

    # ---------------------------------------------------------------- traffic through the local path
    # The static curl has no resolver on Android (no /etc/resolv.conf; fetch.rs resolves over DoH for
    # the same reason), so the name is resolved here on the runner and handed over with --resolve: the
    # request still carries the host name (the core sniffs it as the Host header). /connections only
    # lists live connections, so the download is rate-limited to stay open while it is polled.
    sh("cp /data/adb/concord/bin/curl /data/local/tmp/ecurl; chmod 755 /data/local/tmp/ecurl")
    host = "speed.cloudflare.com"
    try:
        hip = socket.getaddrinfo(host, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError as e:
        hip = ""
        log(f"resolve {host} on the runner: {e}")
    # the request runs blocking in its own adb shell on a runner thread (a process backgrounded inside
    # `adb shell` dies with the session) while this thread polls /connections
    res = []
    if hip:
        cmd = (
            f"su 2000 /data/local/tmp/ecurl -s -m 25 --limit-rate 100k --resolve {host}:80:{hip} -o /dev/null"
            f" -w '%{{http_code}}' 'http://{host}/__down?bytes=20000000'"
        )
        t = threading.Thread(target=lambda: res.append(sh(cmd, timeout=40)), daemon=True)
        t.start()

    def live(c):
        hit = [x for x in (c or {}).get("connections") or [] if host in json.dumps(x) or (hip and hip in json.dumps(x))]
        return hit or None

    conns = wait(lambda: live(ctl("GET", "/connections")[1]), 15, 1) if hip else None
    save("connections.json", json.dumps(ctl("GET", "/connections")[1], indent=1))
    meta = conns[0].get("metadata", {}) if conns else {}
    if hip:
        t.join(45)
    o = f"rc={res[0][0]} {res[0][1][-80:]}" if res else ""
    ok = bool(conns) and meta.get("inboundName") == "kite-ebpf"
    record(
        "接管: uid 2000 的 HTTP 请求出现在核心 /connections（本机 eBPF 入站）",
        "PASS" if ok else "FAIL",
        f"{host}={hip or '?'} seen={bool(conns)} inbound={meta.get('inboundName')} uid={meta.get('uid')} host={meta.get('host')} curl={o or '-'}",
    )

    # ---------------------------------------------------------------- takeover diagnostics (r29)
    # The uid 2000 check failed three runs in a row with the request itself succeeding (HTTP 200)
    # while app traffic was taken over. Keep what decides it: the route the shell's socket gets, the
    # process contexts (cgroup, SELinux, ids), the bypass sets the destination is checked against,
    # the TC filter counters around each request, and the same request from three contexts: the
    # static curl (no netd fwmark), toybox nc (bionic: netd marks the socket like an app's), and an
    # app (Chrome, VIEW intent). Nothing here changes a result; it all goes to takeover-diag.txt.
    # A diagnostic must not cost the items after it: an exception (adb timeout, a probe thread that
    # never returns) is written to takeover-diag-error.txt and the run goes on.
    try:
        takeover_diag(host, hip)
    except Exception as e:  # noqa: BLE001 - diagnostics only
        import traceback
        save("takeover-diag-error.txt", f"{type(e).__name__}: {e}\n{traceback.format_exc()}")
        log("DIAG takeover_diag raised", repr(e))
    finally:
        sh("rm -f /data/local/tmp/chrome-command-line")

    # ---------------------------------------------------------------- S1-3 mode
    mres = []
    for m in ["global", "direct", "rule"]:
        c, r = ctl("PATCH", "/configs", {"mode": m})
        g = ctl("GET", "/configs")[1]
        mres.append(f"{m}:{c}:{g.get('mode') if isinstance(g, dict) else g}")
    record("S1-3 出站模式 规则→全局→直连→规则", "PASS" if ctl_up and all(x.split(":")[0] == x.split(":")[2] for x in mres) else "FAIL", " ".join(mres))

    # ---------------------------------------------------------------- S1-5 provider update, S1-6 group delay, S1-14 icon
    c, r = ctl("PUT", "/providers/proxies/p1")
    record("S1-5 代理集合 → 更新（HTTP）", "PASS" if c in (200, 204) else "FAIL", f"{c} {r}")
    c, r = ctl("GET", "/group/AUTO/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=3000")
    record("S1-6 组 → 闪电（全部不通：504 all proxies timeout，面板记超时）", "PASS" if c == 504 else "FAIL", f"{c} {r}")
    c, r = ctl("GET", "/group/PROXY/delay?url=http%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=5000")
    record("S1-6 组 → 闪电（含 DIRECT：有延迟值）", "PASS" if c == 200 and isinstance(r, dict) and r.get("DIRECT") else "FAIL", f"{c} {r}")
    # the panel asks a=groupicon&u=<the group's icon: address> (api.rs groupicon reads `u`)
    c, r = api("groupicon", {"u": f"http://127.0.0.1:{SUB_PORT}/icon.png"})
    record("S1-14 策略组图标", "PASS" if c == 200 else "FAIL", f"{c} {str(r)[:100]}")

    # ---------------------------------------------------------------- S1-7 / S1-8 / S1-18 / S1-19 settings
    def setting(kv, want_ok=True):
        c, r = api("settings", {}, kv)
        good = (c == 200) == want_ok
        return good, f"{kv} -> {c} {r}"

    items = []
    for kv in ["EBPF_LOCAL_IPV6=0", "EBPF_LOCAL_IPV6=1", "EBPF_LOCAL_DNS_MODE=hijack", "EBPF_LOCAL_DNS_MODE=respect_policy", "EBPF_LOCAL_BYPASS_CN=0", "EBPF_LOCAL_BYPASS_CN=1"]:
        items.append(setting(kv))
    record("S1-7 网络 → 开关 / DNS 模式（保存 + 应用）", "PASS" if all(g for g, _ in items) else "FAIL", "; ".join(d for _, d in items))
    items = [setting("EBPF_LOCAL_BYPASS_EXCLUDE=10.0.0.0/8"), setting("EBPF_LOCAL_BYPASS_EXCLUDE=")]
    cleared = "EBPF_LOCAL_BYPASS_EXCLUDE=\"\"" in sh(f"grep EBPF_LOCAL_BYPASS_EXCLUDE {DIR}/settings.ini")[1] or sh(f"grep EBPF_LOCAL_BYPASS_EXCLUDE= {DIR}/settings.ini")[1].endswith("=")
    record("S1-8 绕过排除 填值后清空（F1）", "PASS" if all(g for g, _ in items) and cleared else "FAIL", "; ".join(d for _, d in items))
    defs = sh(f"grep -E '^(DNS_UPSTREAMS|EBPF_UDP_FRAGMENT|EBPF_FAKEIP_ICMP)' {DIR}/scripts/settings.def")[1]
    if "EBPF_UDP_FRAGMENT" in defs:
        items = [setting("EBPF_UDP_FRAGMENT=1")]
        gen = sh(f"grep -c udp-fragment {DIR}/run/profile.gen.yaml")[1]
        items.append(setting("EBPF_UDP_FRAGMENT=0"))
        record("S1-19 UDP 分片 开→关（生成配置含 udp-fragment）", "PASS" if all(g for g, _ in items) and gen.strip() not in ("", "0") else "FAIL", f"gen count={gen}; " + "; ".join(d for _, d in items))
        # the setting is saved and applied (200); with icmp_echo_reply.o embedded (emulator.yml builds
        # it like release.yml) PrepareTC loads the ICMP echo-reply responder (sing-ebpf 57b271b
        # tc.go:480-487) and the data plane attaches its local egress filter
        # (runtime/tc_dataplane.go:508-519); back to off, the reconcile removes it (tc_reconcile.go:298)
        def icmp_filters():
            out = sh("for d in $(ls /sys/class/net); do tc filter show dev $d egress 2>&1; tc filter show dev $d ingress 2>&1; done")[1]
            return [l.strip() for l in out.splitlines() if "icmp" in l]
        g, d = setting("EBPF_FAKEIP_ICMP=reply")
        on = wait(lambda: icmp_filters() or None, 20) or []
        ilog = core_log("concord-fakeip-reply.log")
        refused = [l for l in ilog.splitlines() if "ICMP echo reply" in l and ("ERROR" in l or "error" in l)]
        g_off, d_off = setting("EBPF_FAKEIP_ICMP=off")
        off = wait(lambda: not icmp_filters() or None, 20)
        record("S1-19 FakeIP ICMP=reply 加载回应程序、改回关闭后卸下", "PASS" if g and on and not refused and g_off and off else "FAIL", f"{d}; icmp filters: {on[:2] or 'none'}; core log: {refused[0] if refused else 'no ICMP echo reply error'}; {d_off}; removed after off: {bool(off)}")
    # S1-18 is on wip/feat/r28-s2 (empty DNS_UPSTREAMS); run it when this build takes an empty value
    ups = ["223.5.5.5", "119.29.29.29", "1.12.12.12"]
    kb_path = sh(f"ls {DIR}/run/providers/kite-bypass* 2>/dev/null | head -1")[1].strip()
    before = [u for u in ups if u in sh(f"cat {kb_path}")[1]]
    g, d = setting("DNS_UPSTREAMS=")
    kb = sh(f"cat {kb_path}")[1]
    after = [u for u in ups if u in kb]
    if g:
        # the rule set is still generated (reserved ranges only) and no longer names the upstreams
        record("S1-18 上游 DNS 清空（P1）", "PASS" if before and not after and kb.strip() else "FAIL", f"{d}; {kb_path}: upstreams before={before} after={after} lines={len(kb.splitlines())}")
    else:
        record("S1-18 上游 DNS 清空（P1）", "SKIP", f"this build refuses it (P1 not merged): {d}")
    setting("DNS_UPSTREAMS=223.5.5.5 119.29.29.29 1.12.12.12")

    # ---------------------------------------------------------------- S1-9 access control
    c, apps = api("apps")
    # an app with its own uid (>= 10000; system apps sharing uid 1000 do not tell anything), as the
    # panel's list gives it (a=apps: p package, u uid from packages.list)
    lst = [a for a in (apps.get("apps", []) if isinstance(apps, dict) else []) if a.get("u", 0) >= 10000]
    lst.sort(key=lambda a: (a.get("s", 1), a["p"]))
    pkg, uid = (lst[0]["p"], str(lst[0]["u"])) if lst else ("", "")
    items = [setting("APP_MODE=proxy"), setting(f"PROXY_PACKAGES={pkg}")] if pkg else []
    gen = sh(f"cat {DIR}/run/profile.gen.yaml")[1]
    inc = [l.strip() for l in gen.splitlines() if "include-uid" in l]
    save("profile-per-app.yaml", gen)
    record("S1-9 访问控制（代理名单含一个应用，生成配置带其 uid）", "PASS" if c == 200 and items and all(g for g, _ in items) and uid in gen and inc else "FAIL", f"apps {c} ({len(lst)} with own uid); {pkg} uid={uid}; include-uid={inc[:1]}; in profile={bool(uid and uid in gen)}")
    setting("PROXY_PACKAGES=")
    setting("APP_MODE=bypass")

    # ---------------------------------------------------------------- S1-10 kite-cn, S1-11 diag, S1-12 update check
    c, r = api("kitecn_update", {}, "")
    record("S1-10 资源 → 更新国内网段（真实下载）", "PASS" if c == 200 else "FAIL", f"{c} {r}")
    c, r = api("diag", {}, "")
    save("diag.txt", json.dumps(r, ensure_ascii=False, indent=1) if not isinstance(r, str) else r)
    record("S1-11 诊断", "PASS" if c == 200 else "FAIL", f"{c} (diag.txt)")
    c, r = api("ebpf_diag")
    save("ebpf-diag.txt", r.get("text", json.dumps(r, ensure_ascii=False)) if isinstance(r, dict) else str(r))
    content = json.dumps(r, ensure_ascii=False) if not isinstance(r, str) else r
    if c == 200:
        record("S1-11 eBPF 诊断", "PASS", f"{c} (ebpf-diag.txt)")
    elif c == 422 and "not built into this binary" in content and "失败 0 项" in content:
        # the readable report came back (NetProxy: an incomplete report is 422, api.rs ebpf_diag_answer);
        # its one unconfirmed check is the exact object load, which `concord tools ebpf status` cannot do
        # until the loader is wired (core-ebpf tools/src/lib.rs:9, probe NoObjects)
        record("S1-11 eBPF 诊断", "KNOWN", f"{c}: report shown, 失败 0 项, unconfirmed: selected TC eBPF object (tools status has no objects: tools/src/lib.rs:9)")
    else:
        record("S1-11 eBPF 诊断", "FAIL", f"{c} (ebpf-diag.txt)")
    c, r = api("update", {"op": "check"})
    record("S1-12 更新 → 检查（升级不测：无发布）", "PASS" if c == 200 else "FAIL", f"{c} {r}")

    # ---------------------------------------------------------------- S1-16 action.sh
    was = sh(f"kill -0 $(cat {DIR}/run/concord.pid) 2>/dev/null && echo up")[1] == "up"
    rc, o = sh(f"sh {MODPATH}/action.sh", timeout=120)
    now = sh(f"kill -0 $(cat {DIR}/run/concord.pid) 2>/dev/null && echo up")[1] == "up"
    rc2, o2 = sh(f"sh {MODPATH}/action.sh", timeout=120)
    back = sh(f"kill -0 $(cat {DIR}/run/concord.pid) 2>/dev/null && echo up")[1] == "up"
    record("S1-16 模块动作按钮 action.sh（运行时点→停，再点→启）", "PASS" if was and not now and back else "FAIL", f"{was}->{now}->{back}; {o[-150:]} | {o2[-150:]}")

    # S1-1 stop
    c, r = api("core", {"op": "stop"}, "")
    gone = wait(lambda: sh(f"pidof {DIR}/bin/concord || echo none")[1] == "none", 20)
    tc_left = sh("for d in $(ls /sys/class/net); do tc filter show dev $d ingress; tc filter show dev $d egress; done 2>/dev/null | grep -c bpf")[1].strip()
    record("S1-1 电源（停止）：核心退出、TC 程序卸下", "PASS" if c == 200 and gone and tc_left == "0" else "FAIL", f"{c} {r}; tc bpf filters left={tc_left}")

    for item, why in [
        ("S1-13 开机自启（重启手机）", "需要 Magisk/KernelSU 的 late_start service；本 AVD 只有 adb root，没有模块管理器执行 service.sh"),
        ("S1-15 KernelSU 页两个按钮", "没有 KernelSU 管理器（webroot 由管理器加载）"),
        ("S1-17 配置卡更新在应用失败时（F2）", "面板 UI 行为，e2e 已用桩覆盖；本驱动只调 API"),
        ("S1-12 升级", "没有可升级的发布版本（不打 tag / 不发版）"),
    ]:
        record(item, "SKIP", why)
    return finish()


def finish():
    # artifacts: logs and kernel-side state whatever happened
    for name, cmd in [
        ("logcat.txt", "logcat -d"),
        ("dmesg.txt", "dmesg"),
        ("avc.txt", "dmesg | grep -i avc; logcat -d | grep -i 'avc:'"),
        ("service.log", f"cat {DIR}/service.log"),
        ("concord.log", f"cat {DIR}/run/concord.log"),
        ("settings.ini", f"cat {DIR}/settings.ini"),
        ("profile.gen.yaml", f"sed -e 's/secret:.*/secret: <redacted>/' {DIR}/run/profile.gen.yaml"),
        ("net.txt", "ip addr; ip rule; ip route show table all"),
    ]:
        save(name, sh(cmd, timeout=60)[1])
    save("results.json", json.dumps(results, ensure_ascii=False, indent=1))
    lines = ["| 项 | 结果 | 说明 |", "|---|---|---|"] + [f"| {r['item']} | {r['status']} | {r['detail'].replace('|', '/')} |" for r in results]
    save("results.md", "\n".join(lines) + "\n")
    n = {s: sum(1 for r in results if r["status"] == s) for s in ("PASS", "FAIL", "SKIP", "KNOWN")}
    log("SUMMARY", n)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    return 1 if n["FAIL"] or not results else 0


if __name__ == "__main__":
    sys.exit(main())
