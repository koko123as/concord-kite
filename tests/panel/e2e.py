#!/usr/bin/env python3
"""Drives the panel in headless Chromium against concordd + the mock controller
(native/concordd/tests/panel_e2e.rs sets the environment). Prints `ok ...` / `FAIL ...` lines; exits non-zero on any failure."""
import json
import os
import re
import sys
import time

from playwright.sync_api import sync_playwright

PORT = os.environ["WEB_PORT"]
TOKEN = os.environ["TOKEN"]
DATA = os.environ["DATA"]
CALLS = os.environ["CALLS"]
CTL_CALLS = os.environ["CTL_CALLS"]
SHOTS = os.environ.get("SHOTS", "")
FLAGS = os.environ.get("FLAGS", "")  # flag files that make `concordd service` diag / stop, the update check (fake curl) hang
BASE = f"http://127.0.0.1:{PORT}/"

failures = 0


def ok(m):
    print("ok   " + m, flush=True)


def fail(m):
    global failures
    failures += 1
    print("FAIL " + m, flush=True)


def check(cond, m):
    (ok if cond else fail)(m)
    return cond


def wait_for(fn, timeout=12.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if fn():
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


def read(p):
    try:
        with open(p, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return ""


def ini(key):
    m = re.search(rf'^{key}="?([^"\n]*)"?$', read(os.path.join(DATA, "settings.ini")), re.M)
    return m.group(1) if m else None


def calls_has(s):
    return s in read(CALLS)


def ctl(pred):
    for line in read(CTL_CALLS).splitlines():
        try:
            if pred(json.loads(line)):
                return True
        except ValueError:
            pass
    return False


def flag(name, on=True):
    p = os.path.join(FLAGS, name)
    if on:
        open(p, "w").close()
    elif os.path.exists(p):
        os.remove(p)


def profile_dirs():
    root = os.path.join(DATA, "profiles")
    return [d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d))]


def main():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, color_scheme="light")
        page = ctx.new_page()
        console_errors, bad_responses, failed_requests = [], [], []
        expected = {"wrong-token": 0, "504": []}

        def on_console(msg):
            if msg.type == "error":
                console_errors.append(msg.text)

        no_content = set()

        def on_response(r):
            if r.status == 204:
                no_content.add((r.request.method, r.url))
            if r.status < 400:
                return
            u = r.url
            if "/cgi-bin/api?a=status" in u and r.status == 401 and r.request.headers.get("x-token") == "wrong-token":
                expected["wrong-token"] += 1
                return
            # the API's documented "this app / group has no icon" answer
            if ("/cgi-bin/api?a=appicon" in u or "/cgi-bin/api?a=groupicon" in u) and r.status == 404:
                return
            # (the exit-address 502 and the strict CN direct GET /ebpf 404 went with exitip.rs and
            # cngate.rs in b3, MIGRATION.md: either is now an unexpected answer)
            # the time limit answers the hung-action tests provoke on purpose (counted below)
            # r14 A5R: answers the test fakes through page.route on purpose (audit/a5r.md)
            if r.headers.get("x-e2e-expected") == "1":
                return
            # S1 F3: the mock core's "all proxies timeout" for AUTO's group delay test, on purpose
            if r.status == 504 and "/group/AUTO/delay" in u:
                return
            if r.status == 504 and re.search(r"a=(diag|core)\b", u):
                expected["504"].append(re.search(r"a=(\w+)", u).group(1))
                return
            # r13: an apply that is undone answers 500 ok:false (NetProxy httpapi/response.go:44-48);
            # the apply.fail profile update and the faked undone options save provoke it on purpose
            if r.status == 500 and r.request.method == "POST" and re.search(r"a=(profile_update|options)\b", u):
                return
            # A2-3 / A2-9 (r14): the failed reads of the rules, the script and the profile list
            # are faked on purpose (503)
            if r.status == 503 and r.request.method == "GET" and re.search(r"a=(rules|script|profiles)\b", u):
                return
            bad_responses.append(f"{r.status} {r.request.method} {u}")

        page.on("console", on_console)
        page.on("pageerror", lambda e: console_errors.append(f"pageerror: {e}"))
        page.on("response", on_response)
        page.on("requestfailed", lambda r: failed_requests.append((r.method, r.url, r.failure)))
        # every concordd API call the panel makes (method, url), for the "backend has it, the
        # panel does not ask" checks (docs/interface-sweep.md §5)
        api_requests = []
        page.on("request", lambda r: api_requests.append((r.method, r.url)) if "/cgi-bin/api?" in r.url else None)
        # no exit address lookup at all since b3 (exitip.rs deleted); the browser never asks an IP
        # service itself either: any request to one from the page is a failure
        page.route("https://ipinfo.io/**", lambda route: (failed_requests.append(("GET", route.request.url, "browser asked ipinfo.io")), route.abort()))

        def shot(name, full=False):
            if SHOTS:
                os.makedirs(SHOTS, exist_ok=True)
                page.wait_for_timeout(350)
                page.screenshot(path=os.path.join(SHOTS, f"{name}.png"), full_page=full)

        def banner(text, timeout=12000):
            try:
                page.locator(".banner", has_text=text).first.wait_for(timeout=timeout)
                return True
            except Exception:
                return False

        def idle():
            page.wait_for_function("!document.documentElement.dataset.busy", timeout=30000)
            page.wait_for_timeout(150)

        def tab(label):
            page.locator(".dock-item", has_text=label).click()
            page.wait_for_timeout(250)

        def open_tool(title):
            tab("工具")
            page.locator(".row", has_text=re.compile("^" + re.escape(title))).first.click()
            page.wait_for_timeout(300)

        def back():
            page.locator(".bar-btn[aria-label='返回']").click()
            page.wait_for_timeout(250)

        def row(title):
            return page.locator(".row", has=page.locator(".row-title", has_text=re.compile("^" + re.escape(title) + "$"))).first

        # ------------------------------------------------------------ login
        page.goto(BASE)
        page.locator("input[name=token]").wait_for()
        shot("00-login")
        page.fill("input[name=token]", "wrong-token")
        page.get_by_role("button", name="登录").click()
        check(page.locator(".field-hint", has_text="密码不对").first.is_visible() or page.wait_for_selector("text=密码不对", timeout=5000) is not None, "login: wrong password refused")
        # r14 A1-9: only a 401 is a wrong password; a 403 (Host) / 503 (busy) says what it is
        # r14 A1-8: the core's controller (external-ui) answers 401 without concordd's `error`
        for code, body, want in [(403, '{"ok":false,"error":"bad host"}', "此地址不能访问模块面板"), (503, '{"ok":false,"error":"忙，请稍后重试"}', "忙，请稍后重试"), (401, '{"message":"Unauthorized"}', "这里不是模块面板的地址")]:
            handler = lambda route, code=code, body=body: route.fulfill(status=code, content_type="application/json", body=body)
            page.route("**/cgi-bin/api?a=status", handler)
            page.get_by_role("button", name="登录").click()
            check(wait_for(lambda: page.locator(".field-hint", has_text=want).count() > 0) and page.locator(".field-hint", has_text="密码不对").count() == 0, f"login: HTTP {code} is not 密码不对 (A1-9)")
            page.unroute("**/cgi-bin/api?a=status", handler)
        # r14 A1-4: a stale stored password goes to the login page without showing the dashboard
        page.evaluate("localStorage.setItem('concord/token', 'stale-token')")
        page.goto(BASE)
        shell_seen = False
        t_end = time.time() + 3
        while time.time() < t_end:
            shell_seen = shell_seen or page.locator(".bar-title").count() > 0
            page.wait_for_timeout(50)
        check(not shell_seen and page.locator("input[name=token]").count() > 0, "login: a stale stored password opens the login page, no dashboard flash (A1-4)")
        page.fill("input[name=token]", TOKEN)
        page.get_by_role("button", name="登录").click()
        check(page.wait_for_selector(".bar-title >> text=仪表盘", timeout=8000) is not None, "login: right password opens the dashboard")
        check(page.evaluate("localStorage.getItem('concord/token')") == TOKEN, "login: token kept in localStorage concord/token")

        # token in the URL (concordd service panel)
        page.evaluate("localStorage.clear()")
        page.goto(BASE + "#/?token=" + TOKEN)
        page.wait_for_selector(".bar-title >> text=仪表盘")
        check(page.evaluate("localStorage.getItem('concord/token')") == TOKEN and "token" not in page.url, "login: #/?token= signs in and leaves the URL")

        # ------------------------------------------------------------ status + start
        page.wait_for_selector(".status-card >> text=未运行")
        ok("status: stopped core shown")
        shot("01-dashboard-stopped")
        page.locator(".power").click()
        check(banner("已启动"), "core: start")
        check(wait_for(lambda: page.locator(".status-card >> text=运行中").count() > 0), "status: running after start")
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "WS" and c.get("p") == "/traffic")), "streams: traffic websocket opened")
        check(wait_for(lambda: page.locator(".speed-block .figure").first.inner_text().strip() not in ("0B/s", "0\nB/s", "0")), "dashboard: live upload speed shown")
        # (b4) the exit IP card is gone with a=exitip (b3); the card shows the saved DNS modes
        # instead (status dnsMode {local, shared}: EBPF_LOCAL_DNS_MODE / EBPF_SHARED_DNS_MODE)
        check(wait_for(lambda: page.locator(".status-meta .meta-value", has_text="本机 遵循策略 · 共享 劫持").count() > 0), "dashboard: DNS modes shown (status dnsMode local / shared)")
        check(page.locator(".status-big", has_text=re.compile(r"\d+\.\d+\.\d+\.\d+")).count() == 0, "dashboard: no exit address card (a=exitip gone)")
        check(wait_for(lambda: page.locator(".mini-row", has_text="PROXY").count() > 0), "dashboard: proxy groups card")
        page.wait_for_timeout(1500)
        shot("02-dashboard")
        shot("02b-dashboard-full", full=True)

        # outbound mode
        page.locator(".seg", has_text="全局").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and c.get("p") == "/configs" and (c.get("b") or {}).get("mode") == "global")), "mode: PATCH /configs global (through concordd a=mode)")
        check(wait_for(lambda: '"saved":"global"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", "")), "mode: default mode saved by concordd (run/mode.json)")
        page.locator(".seg", has_text="规则").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and (c.get("b") or {}).get("mode") == "rule")), "mode: back to rule")
        # r14 A1-6: a second choice while a switch runs is not sent (it would wait on the state lock
        # and come back 409): two clicks in the same tick make one switch
        idle()
        n_direct = sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and '"mode":"direct"' in l.replace(" ", ""))
        page.evaluate("() => { const s = [...document.querySelectorAll('.mode-card .seg')]; s.find((e) => e.textContent.includes('全局')).click(); s.find((e) => e.textContent.includes('直连')).click(); }")
        check(wait_for(lambda: '"saved":"global"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", "")), "mode: the first of two quick choices is switched (A1-6)")
        idle()
        page.wait_for_timeout(1000)
        check(sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and '"mode":"direct"' in l.replace(" ", "")) == n_direct and '"saved":"global"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", ""), "mode: the second choice during a switch is not sent (A1-6)")
        page.locator(".mode-card .seg", has_text="规则").click()
        check(wait_for(lambda: '"saved":"rule"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", "")), "mode: back to rule (A1-6)")
        idle()

        # (the strict CN direct / global-mode checks went with cngate.rs and status cnDirect in b3:
        # kite-cn is a plain bypass rule set of each path, MIGRATION.md; its switches are below)

        # ------------------------------------------------------------ narrow screen + long last error
        # (fix/panel-overflow) a device screenshot (Android portrait, ~412dp) showed a long listener
        # error widening the dashboard's single grid track past the screen: every card clipped on the
        # right, the download block cut in half, the outbound mode's 全局 pushed out. At 360px the
        # cards stay inside the viewport and the error wraps (folded, 展开全部 shows all of it). With
        # the core running, a listener fault in run/last_error is what a refused apply / reload left
        # behind (the running profile was put back, review §251): the card says 上次错误 and the
        # badge stays 运行中.
        long_err = (
            "listener kite-ebpf is not started: cgroup bypass mark requires bpf_getsockopt(SO_MARK) on the selected "
            "connect/sendmsg hooks /sys/fs/cgroup/uid_0/pid_1234/cgroup.procs,cgroup/connect4,cgroup/connect6,"
            "cgroup/sendmsg4,cgroup/sendmsg6,cgroup/recvmsg4,cgroup/recvmsg6: attach cgroup SO_MARK probe: "
            "Operation not permitted (os error 1)"
        )
        page.set_viewport_size({"width": 360, "height": 780})
        with open(os.path.join(DATA, "run/last_error"), "w", encoding="utf-8") as f:
            f.write(long_err + "\n")
        check(wait_for(lambda: page.locator(".error-card", has_text="上次错误").count() > 0), "narrow: long listener error shown in the error card (title 上次错误 while the core runs)")
        check(page.locator(".status-card .chip", has_text="运行中").count() > 0 and page.locator(".status-card .chip", has_text="监听器故障").count() == 0, "narrow: running core keeps its 运行中 badge (a refused apply's listener fault, the running profile was put back)")
        page.wait_for_timeout(400)
        shot("02c-dashboard-narrow-error", full=True)
        overflow = page.evaluate("""() => {
            const vw = document.documentElement.clientWidth, bad = [];
            const out = (el, name) => { const r = el.getBoundingClientRect(); if (r.left < -0.5 || r.right > vw + 0.5) bad.push(`${name} ${Math.round(r.left)}..${Math.round(r.right)} > ${vw}`); };
            document.querySelectorAll('.dash > *').forEach((el, i) => out(el, `card${i}.${el.className}`));
            document.querySelectorAll('.speed-block').forEach((el, i) => out(el, `speed-block${i}`));
            document.querySelectorAll('.mode-card .seg').forEach((el) => out(el, `seg ${el.textContent}`));
            const t = document.querySelector('.error-card .error-text');
            if (!t) bad.push('no error text'); else if (t.scrollWidth > t.clientWidth + 1) bad.push(`error text scrollWidth ${t.scrollWidth} > ${t.clientWidth}`);
            const d = document.querySelector('.dash');
            if (d && d.scrollWidth > d.clientWidth + 1) bad.push(`dash scrollWidth ${d.scrollWidth} > ${d.clientWidth}`);
            return bad;
        }""")
        check(not overflow, f"narrow: dashboard cards, speed blocks and mode buttons inside a 360px viewport, error text wraps ({overflow})")
        check(page.locator(".error-card .error-text.folded").count() == 1, "narrow: long error starts folded")
        folded_h = page.locator(".error-card .error-text").bounding_box()["height"]
        page.locator(".error-card .error-toggle").click()
        check(wait_for(lambda: page.locator(".error-card .error-text.folded").count() == 0), "narrow: 展开全部 unfolds the error")
        check(page.locator(".error-card .error-text").bounding_box()["height"] > folded_h and "os error 1" in page.locator(".error-card .error-text").inner_text(), "narrow: unfolded error readable to its end")
        shot("02d-dashboard-narrow-error-open", full=True)
        os.remove(os.path.join(DATA, "run/last_error"))
        check(wait_for(lambda: page.locator(".error-card").count() == 0 and page.locator(".status-card .chip", has_text="运行中").count() > 0), "narrow: error cleared -> card gone, 运行中 again")
        # N-5: a core stopped by a failed apply / rollback / reload (concordd service.rs stopped_error:
        # `<what>失败，核心已停止：…`) is named after its cause in the error card's title, not 启动失败 / 上次错误
        with open(os.path.join(DATA, "run/last_error"), "w", encoding="utf-8") as f:
            f.write("应用失败，核心已停止：监听器没有启动：listener kite-ebpf is not started: e2e\n")
        check(wait_for(lambda: page.locator(".error-card", has_text="应用失败，核心已停止").count() > 0), "N-5: error card titled 应用失败，核心已停止 (last_error prefix)")
        check(page.locator(".error-card", has_text="启动失败").count() == 0, "N-5: a stop caused by an apply is not called 启动失败")
        os.remove(os.path.join(DATA, "run/last_error"))
        check(wait_for(lambda: page.locator(".error-card").count() == 0), "N-5: error cleared -> card gone")
        page.set_viewport_size({"width": 390, "height": 844})

        # ------------------------------------------------------------ proxies
        tab("代理")
        page.wait_for_selector(".group-head >> text=PROXY")
        # proxy-group icons: PROXY's icon loads (through concordd, same origin), AUTO's address
        # answers 404 -> first letter, GLOBAL has none -> first letter
        check(wait_for(lambda: page.evaluate("""() => { const i = [...document.querySelectorAll('.group-head')].find(h => h.textContent.includes('PROXY') && !h.textContent.includes('GLOBAL'))?.querySelector('img.group-icon');
            return !!i && i.src.startsWith('blob:') && i.complete && i.naturalWidth > 0 }""")), "proxies: group icon shown (icon: from /proxies, via groupicon)")
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/icons/proxy.png")), "proxies: group icon fetched by the module, not the browser")
        check(wait_for(lambda: page.locator(".group-head", has_text="AUTO").locator(".mono-tile").count() == 1 and ctl(lambda c: c.get("p") == "/icons/missing.png")), "proxies: icon that cannot load -> first letter")
        shot("03-proxies-folded")
        page.locator(".group-head", has_text="PROXY").first.click()
        page.wait_for_selector(".proxy-card >> text=JP-02")
        page.locator(".proxy-card", has_text="JP-02").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PUT" and c.get("p") == "/proxies/PROXY" and (c.get("b") or {}).get("name") == "JP-02")), "proxies: select node (PUT /proxies/PROXY)")
        check(wait_for(lambda: "selected" in (page.locator(".proxy-card", has_text="JP-02").get_attribute("class") or "")), "proxies: selection shown")
        page.locator(".group-head", has_text="PROXY").first.locator("[aria-label='延迟测试']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/group/PROXY/delay")), "proxies: group delay test")
        check(wait_for(lambda: page.locator(".proxy-card", has_text="JP-02").locator(".delay.bad").count() > 0), "proxies: timeout shown for a node without delay")
        # S1 F3: a group where no member answers (the core's 504 "all proxies timeout") shows its
        # members as timed out, not an error banner, as a single node's 504 does
        page.locator(".group-head", has_text="AUTO").first.click()
        page.wait_for_selector('.proxy-card[data-proxy^="AUTO"]')
        page.locator(".group-head", has_text="AUTO").first.locator("[aria-label='延迟测试']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/group/AUTO/delay")), "proxies: group delay test (all members time out)")
        check(wait_for(lambda: page.locator('.proxy-card[data-proxy^="AUTO"]', has_text="US 03").locator(".delay.bad").count() > 0), "proxies: group 504 marks every member timed out")
        check(page.locator(".banner", has_text="all proxies timeout").count() == 0, "proxies: group 504 is no error banner")
        page.locator(".group-head", has_text="AUTO").first.click()
        page.locator(".proxy-card", has_text="HK 01").first.locator(".delay").click()
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/proxies/HK 01/delay")), "proxies: single node delay test")
        check(wait_for(lambda: page.locator(".proxy-card", has_text="HK 01").locator(".delay", has_text="88 ms").count() > 0), "proxies: delay value shown")
        page.locator(".proxy-card", has_text="US 03").click()
        page.wait_for_timeout(400)
        shot("04-proxies")
        page.locator(".bar-btn[aria-label='代理集合']").click()
        page.wait_for_selector(".row >> text=sub1")
        page.locator(".row", has_text="sub1").locator("[aria-label='测试']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/providers/proxies/sub1/healthcheck")), "providers: health check")
        page.locator(".row", has_text="sub1").locator("[aria-label='更新']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PUT" and c.get("p") == "/providers/proxies/sub1")), "providers: update")
        shot("05-providers")
        back()
        # r14 A5-1: a group of 21 members is tested 10 at a time (controller routes.rs
        # GROUP_DELAY_CONCURRENCY), up to 3 x 5 s; the panel waits for it (it gave up at 30 s)
        big = [f"BIG-{i:02d}" for i in range(1, 22)]

        def add_big(route):
            r = route.fetch()
            j = r.json()
            for n in big:
                j["proxies"][n] = {"name": n, "type": "Shadowsocks", "udp": True, "history": []}
            j["proxies"]["BIG"] = {"name": "BIG", "type": "Selector", "now": big[0], "all": big, "history": [], "udp": True}
            route.fulfill(response=r, json=j)

        def slow_big(route):
            time.sleep(31.5)
            try:
                route.fulfill(status=200, headers={"Access-Control-Allow-Origin": "*"}, content_type="application/json", body=json.dumps({n: 70 + i for i, n in enumerate(big)}))
            except Exception:
                pass

        rp_all, rp_big = re.compile(r"127\.0\.0\.1:\d+/proxies$"), re.compile(r"/group/BIG/delay\?")
        page.route(rp_all, add_big)
        page.route(rp_big, slow_big)
        tab("仪表盘")
        tab("代理")
        page.locator(".group-head", has_text="BIG").first.click()
        page.wait_for_selector(".proxy-card >> text=BIG-21")
        page.locator(".group-head", has_text="BIG").first.locator("[aria-label='延迟测试']").click()
        check(wait_for(lambda: page.locator(".proxy-card", has_text="BIG-21").locator(".delay", has_text="90 ms").count() > 0, 50), "r14 A5-1: a big group's delay test is waited for")
        check(page.locator(".banner", has_text="没有回应").count() == 0, "r14 A5-1: no time-limit error for a big group")
        page.locator(".group-head", has_text="BIG").first.click()
        page.unroute(rp_big)
        page.unroute(rp_all)
        # ------------------------------------------------------------ r14 A5R (audit/a5r.md)
        # Answers faked through page.route carry x-e2e-expected: 1 (on_response lets them through).
        # Held routes are answered later from here (a handler that sleeps would block this thread).
        ACAO = {"Access-Control-Allow-Origin": "*", "x-e2e-expected": "1"}
        rp_proxies = re.compile(r"127\.0\.0\.1:\d+/proxies$")

        def pc(group, n):
            return page.locator(f'.proxy-card[data-proxy^="{group}"]', has_text=n)

        def ctl_count(pred):
            k = 0
            for line in read(CTL_CALLS).splitlines():
                try:
                    k += 1 if pred(json.loads(line)) else 0
                except ValueError:
                    pass
            return k

        gets = lambda: ctl_count(lambda c: c.get("m") == "GET" and c.get("p") == "/proxies")
        puts = lambda: ctl_count(lambda c: c.get("m") == "PUT" and c.get("p") == "/proxies/PROXY")

        def held_route(store):
            def h(route):
                if route.request.method == "OPTIONS":
                    route.continue_()
                else:
                    store.append(route)
            return h

        def answer(route, status=200, body=None):
            try:
                if body is None:
                    route.fulfill(status=status, headers=ACAO)
                else:
                    route.fulfill(status=status, headers=ACAO, json=body)
            except Exception:
                pass

        tab("仪表盘")
        tab("代理")
        page.wait_for_selector('.proxy-card[data-proxy^="PROXY"]')
        # A5R-2: a delay measured on one core is not shown for another (NetProxy PolicyViewModel.kt:
        # 233-235: another core instance cancels the tests and forgets what was tested), and a test
        # still running on the old core does not write its answer into the new one's view
        check(wait_for(lambda: pc("PROXY", "HK 01").locator(".delay", has_text="88 ms").count() > 0), "r14 A5R-2: (before) HK 01 shows this session's 88 ms")
        held_d = []
        rp_hk = re.compile(r"/proxies/HK%2001/delay\?")
        page.route(rp_hk, held_route(held_d))
        pc("PROXY", "HK 01").locator(".delay").click()
        wait_for(lambda: held_d)

        def bump_status(route):
            try:
                r = route.fetch()
                j = r.json()
                j["configAt"] = (j.get("configAt") or 0) + 777
                route.fulfill(response=r, json=j)
            except Exception:
                pass

        rp_status = re.compile(r"/cgi-bin/api\?a=status")
        page.route(rp_status, bump_status)
        check(wait_for(lambda: pc("PROXY", "HK 01").locator(".delay", has_text="120 ms").count() > 0, 15), "r14 A5R-2: another core instance (configAt changed) shows the core's own delay, not the old session's")
        if held_d:
            answer(held_d[0], 200, {"delay": 77})
        page.wait_for_timeout(800)
        check(pc("PROXY", "HK 01").locator(".delay", has_text="77 ms").count() == 0, "r14 A5R-2: a test answered by the old core is dropped")
        page.unroute(rp_hk)
        page.unroute(rp_status)
        page.wait_for_timeout(4500)
        # A5R-7: one selection at a time; afterwards the groups are read again from the core
        # (NetProxy PolicyViewModel.kt:78-80, 336-375; service/policy.go:286-295)
        held_p = []
        rp_put = re.compile(r"127\.0\.0\.1:\d+/proxies/PROXY$")
        page.route(rp_put, held_route(held_p))
        n0 = puts()
        pc("PROXY", "HK 01").click()
        wait_for(lambda: held_p)
        try:
            pc("PROXY", "DIRECT").click(timeout=1500)
        except Exception:
            pass
        page.wait_for_timeout(600)
        check(len(held_p) == 1, f"r14 A5R-7: no second selection while one is being sent ({len(held_p)} PUT)")
        g0 = gets()
        for r in held_p:
            try:
                r.continue_()
            except Exception:
                pass
        check(wait_for(lambda: puts() >= n0 + 1 and gets() > g0), "r14 A5R-7: after the selection the groups are read again (GET /proxies)")
        check(not ctl(lambda c: c.get("m") == "PUT" and c.get("p") == "/proxies/PROXY" and (c.get("b") or {}).get("name") == "DIRECT"), "r14 A5R-7: the second click sent nothing")
        page.unroute(rp_put)
        held_p.clear()
        page.route(rp_put, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 400, {"message": "Selector update error: e2e"}))
        g1 = gets()
        pc("PROXY", "DIRECT").click()
        check(banner("Selector update error: e2e"), "r14 A5R-7: a refused selection is said")
        check(wait_for(lambda: gets() > g1), "r14 A5R-7: after a refused selection the groups are read again, not rolled back locally")
        check(wait_for(lambda: "selected" in (pc("PROXY", "HK 01").get_attribute("class") or "")), "r14 A5R-7: the core's selection (HK 01) is shown")
        page.unroute(rp_put)
        # A5R-8: a later read that fails is said, with 重试 (NetProxy PolicyScreen.kt:208-216)
        page.route(rp_proxies, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 500, {"message": "e2e boom"}))
        tab("仪表盘")
        tab("代理")
        check(wait_for(lambda: page.locator(".op-error", has_text="无法读取节点").count() > 0 and page.locator(".group-head", has_text="PROXY").count() > 0), "r14 A5R-8: a failed read with groups shown says 无法读取节点")
        page.unroute(rp_proxies)
        if page.locator(".op-error .op-retry").count():
            page.locator(".op-error .op-retry").first.click()
        check(wait_for(lambda: page.locator(".op-error", has_text="无法读取节点").count() == 0), "r14 A5R-8: 重试 reads again")
        # A5R-5 / A5R-4: a node whose test errs (the core's 503) is a result, 失败, no error banner
        # (NetProxy PolicyViewModel.kt:63-69, PolicyNodeCard.kt:165, strings.xml:101)
        rp_us = re.compile(r"/proxies/US%2003/delay\?")
        page.route(rp_us, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 503, {"message": "An error occurred in the delay test"}))
        pc("PROXY", "US 03").locator(".delay").click()
        check(wait_for(lambda: pc("PROXY", "US 03").locator(".delay.bad", has_text="失败").count() > 0), "r14 A5R-4/5: a node whose test errs shows 失败")
        page.wait_for_timeout(500)
        check(page.locator(".banner", has_text="An error occurred in the delay test").count() == 0, "r14 A5R-5: a node's 503 is no error banner")
        page.unroute(rp_us)
        # A5R-3: 0-799 ms good, 800-1499 slow, 1500+ bad (NetProxy PolicyNodeCard.kt:171-175)
        vals = [700, 1200, 1600]
        page.route(rp_hk, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 200, {"delay": vals.pop(0) if vals else 1}))
        for v, cls in ((700, "good"), (1200, "slow"), (1600, "bad")):
            pc("PROXY", "HK 01").locator(".delay").click()
            check(wait_for(lambda: pc("PROXY", "HK 01").locator(f".delay.{cls}", has_text=f"{v} ms").count() > 0), f"r14 A5R-3: {v} ms is {cls}")
        page.unroute(rp_hk)
        # A5R-6 / A5R-9 / A5R-10: groups added to /proxies: REJ (a reject member), ONLYREJ (nothing to
        # test), EMPTY (no members), SORT (to sort)
        def add_groups(route):
            try:
                r = route.fetch()
                j = r.json()
                p = j["proxies"]
                p["S-b"] = {"name": "S-b", "type": "Vmess", "history": [{"time": "2027-01-01T00:00:00Z", "delay": 300}]}
                p["S-a"] = {"name": "S-a", "type": "Trojan", "history": []}
                p["S-c"] = {"name": "S-c", "type": "Shadowsocks", "history": [{"time": "2027-01-01T00:00:00Z", "delay": 100}]}
                p["REJ"] = {"name": "REJ", "type": "Selector", "now": "HK 01", "all": ["REJECT", "HK 01"], "history": []}
                p["ONLYREJ"] = {"name": "ONLYREJ", "type": "Selector", "now": "REJECT", "all": ["REJECT"], "history": []}
                p["EMPTY"] = {"name": "EMPTY", "type": "Selector", "now": "", "all": [], "history": []}
                p["SORT"] = {"name": "SORT", "type": "Selector", "now": "S-b", "all": ["S-b", "S-a", "S-c"], "history": []}
                route.fulfill(response=r, json=j)
            except Exception:
                pass

        page.route(rp_proxies, add_groups)
        rp_rej = re.compile(r"/group/REJ/delay\?")
        page.route(rp_rej, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 200, {"HK 01": 60}))
        tab("仪表盘")
        tab("代理")
        page.locator(".group-head", has_text="PROXY").first.click()
        page.wait_for_selector(".group-head >> text=ONLYREJ")
        page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^REJ$"))).click()
        page.wait_for_selector('.proxy-card[data-proxy^="REJ"]')
        check(pc("REJ", "REJECT").locator(".delay").count() == 0, "r14 A5R-6: a reject member has no delay badge")
        page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^REJ$"))).locator("[aria-label='延迟测试']").click()
        check(wait_for(lambda: pc("REJ", "HK 01").locator(".delay", has_text="60 ms").count() > 0), "r14 A5R-6: (group test answered)")
        check(pc("REJ", "REJECT").locator(".delay").count() == 0, "r14 A5R-6: a group test does not mark a reject member")
        page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^REJ$"))).click()
        only = page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^ONLYREJ$")))
        only.click()
        page.wait_for_timeout(300)
        check(only.locator("[aria-label='延迟测试']").count() == 0, "r14 A5R-6: a group with nothing to test has no delay test button")
        only.click()
        empty = page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^EMPTY$")))
        empty.click()
        check(wait_for(lambda: page.locator("text=该分组暂时没有节点").count() > 0), "r14 A5R-9: an empty group says 该分组暂时没有节点")
        empty.click()
        srt = page.locator(".group-head").filter(has=page.locator("b", has_text=re.compile(r"^SORT$")))
        srt.click()
        page.wait_for_selector('.proxy-card[data-proxy^="SORT"]')
        order = lambda: [t.strip() for t in page.locator('.proxy-card[data-proxy^="SORT"] .proxy-name').all_inner_texts()]
        check(order() == ["S-b", "S-a", "S-c"], f"r14 A5R-10: default order is the config's ({order()})")
        for label, want in (("名称", ["S-a", "S-b", "S-c"]), ("协议", ["S-c", "S-a", "S-b"]), ("延迟", ["S-c", "S-b", "S-a"])):
            if page.locator(".bar-btn[aria-label='排序']").count():
                page.locator(".bar-btn[aria-label='排序']").click()
                page.locator(".sheet .row", has_text=label).first.click()
            check(wait_for(lambda: order() == want, 4), f"r14 A5R-10: sort by {label} ({order()})")
        check(page.evaluate("localStorage.getItem('concord/proxies-sort')") == "delay", "r14 A5R-10: the sort is remembered")
        if page.locator(".bar-btn[aria-label='排序']").count():
            page.locator(".bar-btn[aria-label='排序']").click()
            page.locator(".sheet .row", has_text="默认").first.click()
        srt.click()
        page.unroute(rp_rej)
        page.unroute(rp_proxies)
        # A5R-11: back in the foreground the groups are read again (NetProxy PolicyViewModel.kt:135-151)
        tab("仪表盘")
        tab("代理")
        page.wait_for_timeout(800)
        g2 = gets()
        page.evaluate("""() => { Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
            document.dispatchEvent(new Event('visibilitychange'));
            Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
            document.dispatchEvent(new Event('visibilitychange'));
            delete document.visibilityState; }""")
        check(wait_for(lambda: gets() > g2, 5), "r14 A5R-11: back in the foreground the proxies page reads the groups again")
        # A5R-13 / A5R-12: 代理集合 — a failed read is an error with 重试, not 暂无数据; a health check
        # is waited for up to 2 minutes (NetProxy PolicyScreen.kt:188-194; PolicyViewModel.kt:282)
        rp_prov = re.compile(r"127\.0\.0\.1:\d+/providers/proxies$")
        page.route(rp_prov, lambda route: route.continue_() if route.request.method == "OPTIONS" else answer(route, 500, {"message": "e2e providers"}))
        page.locator(".bar-btn[aria-label='代理集合']").click()
        check(wait_for(lambda: page.locator(".empty", has_text="无法读取代理集合").count() > 0), "r14 A5R-13: a failed read says 无法读取代理集合")
        check(page.locator("text=暂无数据").count() == 0, "r14 A5R-13: a failed read is not 暂无数据")
        page.unroute(rp_prov)
        if page.get_by_role("button", name="重试").count():
            page.get_by_role("button", name="重试").first.click()
        check(wait_for(lambda: page.locator(".row", has_text="sub1").count() > 0), "r14 A5R-13: 重试 reads the providers")
        if not page.locator(".row", has_text="sub1").count():
            back()
            page.locator(".bar-btn[aria-label='代理集合']").click()
            page.wait_for_selector(".row >> text=sub1")
        held_h = []
        rp_hc = re.compile(r"/providers/proxies/sub1/healthcheck$")
        page.route(rp_hc, held_route(held_h))
        page.locator(".row", has_text="sub1").locator("[aria-label='测试']").click()
        wait_for(lambda: held_h)
        page.wait_for_timeout(31500)
        if held_h:
            answer(held_h[0], 204)
        check(banner("sub1 已测试", 8000), "r14 A5R-12: a provider's health check longer than 30 s is waited for")
        check(page.locator(".banner", has_text="没有回应").count() == 0, "r14 A5R-12: no time-limit error for a long health check")
        page.unroute(rp_hc)
        back()
        # (the exit address following the selected node, its failure and retry went with a=exitip)
        tab("仪表盘")
        check(not ctl(lambda c: c.get("p", "").startswith("/ebpf")), "dashboard: the core's GET /ebpf is never asked (kited-era state gone)")
        # §5 decision: clash.ts getEbpf / getVersion deleted (no page used them); the version comes
        # from concordd's status (工具 → 关于), the eBPF view from a=ebpf_diag
        check(not ctl(lambda c: c.get("p", "") == "/version"), "dashboard: the core's GET /version is never asked (version from a=status)")
        check("ipinfo.io" not in json.dumps(failed_requests), "dashboard: the browser never asks an IP service itself")

        # ------------------------------------------------------------ profiles
        tab("配置")
        page.wait_for_selector(".profile-item >> text=机场 A")
        shot("06-profiles")
        page.locator(".bar-btn[aria-label='添加配置']").click()
        page.locator(".sheet input").nth(0).fill("E2E")
        page.locator(".sheet input").nth(1).fill(f"http://127.0.0.1:{int(PORT) + 10000}/sub.yaml")
        shot("07-profile-add")
        page.locator(".sheet .btn", has_text="保存").click()
        check(banner(re.compile("热重载|已添加")), "profiles: add by URL (profile_add, real download)")
        check(wait_for(lambda: ctl(lambda c: c.get("p") == "/sub.yaml")), "profiles: subscription downloaded")
        page.wait_for_selector(".profile-item >> text=E2E")
        # add pasted YAML
        page.locator(".bar-btn[aria-label='添加配置']").click()
        page.locator(".sheet .seg", has_text="文件").click()
        page.locator(".sheet input").nth(0).fill("Pasted")
        page.locator(".sheet textarea").fill(read(os.path.join(DATA, "profiles/pa/config.yaml")))
        page.locator(".sheet .seg", has_text="仅节点").click()
        page.locator(".sheet .btn", has_text="保存").click()
        check(wait_for(lambda: page.locator(".profile-item", has_text="Pasted").count() > 0), "profiles: add pasted YAML (nodes mode)")
        idle()
        # select
        page.locator(".profile-item", has_text="E2E").click()
        check(wait_for(lambda: "selected" in (page.locator(".profile-item", has_text="E2E").get_attribute("class") or "")), "profiles: select (profile_select)")
        idle()
        # edit
        page.locator(".profile-item", has_text="E2E").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="编辑").click()
        page.wait_for_selector(".sheet .field-input")
        page.wait_for_timeout(500)
        page.locator(".sheet input").nth(0).fill("E2E-2")
        page.locator(".sheet input").nth(2).fill("12")
        shot("08-profile-edit")
        page.locator(".sheet .btn", has_text="保存").click()
        check(wait_for(lambda: page.locator(".profile-item", has_text="E2E-2").count() > 0), "profiles: edit name (profile_set)")
        pid = [d for d in profile_dirs() if "name=E2E-2" in read(os.path.join(DATA, "profiles", d, "meta"))]
        check(bool(pid) and "interval=12" in read(os.path.join(DATA, "profiles", pid[0], "meta")), "profiles: edit interval round-trips")
        idle()
        # sync
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="同步").click()
        check(banner(re.compile("热重载|已更新")), "profiles: sync (profile_update)")
        idle()
        # update all
        page.locator(".bar-btn[aria-label='全部更新']").click()
        check(banner(re.compile("热重载|已全部更新")), "profiles: update all")
        idle()
        # rules (raw edit + list)
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="自定义规则").click()
        page.wait_for_selector(".bar-title >> text=自定义规则")
        page.locator(".bar-btn[aria-label='编辑文本']").click()
        page.locator("textarea").fill("DOMAIN-SUFFIX,e2e.example,DIRECT\nMATCH,PROXY")
        page.locator(".save-bar .btn", has_text="保存").click()
        check(wait_for(lambda: page.locator(".row", has_text="e2e.example").count() > 0), "profiles: custom rules saved")
        check("DOMAIN-SUFFIX,e2e.example,DIRECT" in read(os.path.join(DATA, "profiles", pid[0], "rules")), "profiles: rules file written")
        # S1 F4: the group names cannot be read (a=groups answers no JSON): adding a rule still
        # works, the target is typed in (it used to be an empty list, a dead end)
        groups_route = re.compile(r"/cgi-bin/api\?a=groups")
        page.route(groups_route, lambda route: route.fulfill(status=200, content_type="application/json", body="not json"))
        back()
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="自定义规则").click()
        page.wait_for_selector(".bar-title >> text=自定义规则")
        check(banner("读取策略组名失败"), "profiles: rules page says the group names could not be read")
        page.locator(".bar-btn[aria-label='添加规则']").click()
        page.locator(".sheet .row", has=page.locator(".row-title", has_text=re.compile("^DOMAIN-SUFFIX$"))).first.click()
        page.locator(".dialog input").first.fill("f4.example")
        page.locator(".dialog .btn", has_text="确定").click()
        page.wait_for_timeout(300)
        check(page.locator(".dialog", has_text="策略组名").count() > 0, "profiles: rule target typed in when the group names are missing")
        page.locator(".dialog input").first.fill("DIRECT")
        page.locator(".dialog .btn", has_text="确定").click()
        check(wait_for(lambda: "DOMAIN-SUFFIX,f4.example,DIRECT" in read(os.path.join(DATA, "profiles", pid[0], "rules"))), "profiles: rule with a typed target saved")
        idle()
        page.unroute(groups_route)
        shot("09-rules")
        # A2-6 (r14): TYPE,PAYLOAD,TARGET,no-resolve: the target is the third field, the
        # parameter is kept and shown
        page.locator(".bar-btn[aria-label='编辑文本']").click()
        page.locator("textarea").fill("IP-CIDR,1.2.3.0/24,DIRECT,no-resolve\nMATCH,PROXY")
        page.locator(".save-bar .btn", has_text="保存").click()
        check(wait_for(lambda: page.locator(".row", has_text="IP-CIDR → DIRECT · no-resolve").count() > 0), "profiles: no-resolve rule shows its target (A2-6)")
        idle()
        # A2-2 (r14): a save whose apply was undone (200 with restored) keeps the list and the
        # text editor with the draft
        rules_post = re.compile(r"/cgi-bin/api\?a=rules&")
        undone = json.dumps({"ok": True, "message": "应用失败，已恢复原设置（本次修改未保存）", "restored": True, "runtime": "unchanged", "apply": {"state": "REJECTED", "message": "bad rule"}})
        page.route(rules_post, lambda route: route.fulfill(status=200, content_type="application/json", body=undone) if route.request.method == "POST" else route.continue_())
        page.locator(".bar-btn[aria-label='编辑文本']").click()
        page.locator("textarea").fill("DOMAIN,undone.example,DIRECT")
        page.locator(".save-bar .btn", has_text="保存").click()
        check(banner("应用失败"), "profiles: undone rules save is an error (A2-2)")
        idle()
        check(page.locator("textarea").count() == 1 and "undone.example" in page.locator("textarea").input_value(), "profiles: undone rules save keeps the draft open (A2-2)")
        page.locator(".save-bar .btn", has_text="取消").click()
        check(page.locator(".row", has_text="undone.example").count() == 0 and page.locator(".row", has_text="1.2.3.0/24").count() > 0, "profiles: undone rules save keeps the list (A2-2)")
        page.unroute(rules_post)
        back()
        # A2-3 (r14): a failed read of the rules / the script is no empty list: retry, nothing to save
        fail_get = re.compile(r"/cgi-bin/api\?a=(rules|script)&")
        page.route(fail_get, lambda route: route.fulfill(status=503, content_type="application/json", body='{"ok":false,"error":"busy"}') if route.request.method == "GET" else route.continue_())
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="自定义规则").click()
        check(wait_for(lambda: page.locator(".empty", has_text="读取自定义规则失败").count() > 0), "profiles: failed rules read says so with 重试 (A2-3)")
        check(page.locator(".bar-btn[aria-label='添加规则']").is_disabled() and page.locator(".bar-btn[aria-label='编辑文本']").is_disabled(), "profiles: failed rules read: add / text edit off (A2-3)")
        page.unroute(fail_get)
        page.locator(".empty .btn", has_text="重试").click()
        check(wait_for(lambda: page.locator(".row", has_text="1.2.3.0/24").count() > 0), "profiles: rules read again after 重试 (A2-3)")
        back()
        page.route(fail_get, lambda route: route.fulfill(status=503, content_type="application/json", body='{"ok":false,"error":"busy"}') if route.request.method == "GET" else route.continue_())
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="脚本").click()
        check(wait_for(lambda: page.locator(".empty", has_text="读取脚本失败").count() > 0), "profiles: failed script read says so with 重试 (A2-3)")
        check(page.locator(".bar-btn[aria-label='保存']").is_disabled(), "profiles: failed script read: save off (A2-3)")
        page.unroute(fail_get)
        back()
        # script
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="脚本").click()
        page.wait_for_selector("textarea")
        page.locator("textarea").fill("const main = (c) => c")
        page.locator(".bar-btn[aria-label='保存']").click()
        check(wait_for(lambda: "const main" in read(os.path.join(DATA, "profiles", pid[0], "script.js"))), "profiles: script saved")
        back()
        # yaml (view for URL profiles, edit for pasted)
        page.locator(".profile-item", has_text="Pasted").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="编辑配置文件").click()
        page.wait_for_selector("textarea")
        txt = page.locator("textarea").input_value()
        page.locator("textarea").fill(txt + "\n# e2e edit\n")
        page.locator(".bar-btn[aria-label='保存']").click()
        pasted = [d for d in profile_dirs() if "name=Pasted" in read(os.path.join(DATA, "profiles", d, "meta"))]
        check(bool(pasted) and wait_for(lambda: "# e2e edit" in read(os.path.join(DATA, "profiles", pasted[0], "config.yaml"))), "profiles: YAML edited (profile_yaml)")
        back()
        # revisions
        page.locator(".bar-btn[aria-label='修订记录']").click()
        page.wait_for_selector(".row-title >> text=/\\d\\d-\\d\\d \\d\\d:\\d\\d/")
        shot("10-revisions")
        page.locator(".row").nth(1).click()
        page.locator(".dialog .btn", has_text="回滚").click()
        check(wait_for(lambda: calls_has("service rollback")), "profiles: rollback (revisions POST)")
        back()
        # delete
        page.locator(".profile-item", has_text="Pasted").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="删除").click()
        page.locator(".dialog .btn", has_text="删除").click()
        check(wait_for(lambda: page.locator(".profile-item", has_text="Pasted").count() == 0), "profiles: delete (profile_delete)")
        idle()
        shot("06b-profiles")
        # S1 F2: the dashboard's profile card update says when applying the update failed (it
        # used to say success), as the profiles page does
        flag("apply.fail")
        tab("仪表盘")
        page.locator(".card [aria-label='更新']").first.click()
        check(wait_for(lambda: page.locator(".banner.error", has_text="生成配置失败").count() > 0), "dashboard: profile update whose apply failed is an error")
        idle()
        flag("apply.fail", False)
        tab("配置")

        # ------------------------------------------------------------ tools: requests / rules / resources / logs
        tab("工具")
        shot("11-tools")
        shot("11b-tools-full", full=True)
        open_tool("请求")
        page.wait_for_selector(".conn >> text=host1.example.com")
        shot("12-requests")
        page.locator(".conn", has_text="host1.example.com").locator("[aria-label='关闭连接']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "DELETE" and c.get("p") == "/connections/c1")), "requests: close one connection")
        page.locator(".conn", has_text="host2.example.com").click()
        page.wait_for_selector(".sheet >> text=连接详情")
        shot("12b-request-detail")
        page.locator(".sheet .bar-btn[aria-label='关闭']").click()
        page.locator(".bar-btn[aria-label='关闭全部']").click()
        page.locator(".dialog .btn", has_text="关闭").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "DELETE" and c.get("p") == "/connections")), "requests: close all")
        back()
        open_tool("规则")
        check(wait_for(lambda: page.locator(".row", has_text="example.com").count() > 0), "rules: core rules listed (/rules)")
        back()
        open_tool("资源")
        page.wait_for_selector(".row >> text=Country.mmdb")
        shot("13-resources")
        check(page.locator(".btn", has_text="全部更新").count() == 0, "resources: no Geo database update (geo_update gone; the databases ship with the module)")
        page.locator(".btn", has_text="更新国内网段").click()
        check(banner("kite-cn 网段已更新（1000 条）"), "resources: kite-cn update (kitecn_update: the new list's count)")
        check(page.locator(".banner.success", has_text="kite-cn 网段已更新").count() > 0, "r13 ⑨: kite-cn reloaded (reloaded:true, pending:false) is a success banner")
        check(wait_for(lambda: calls_has("service reload")), "resources: core reloaded after the kite-cn update")
        page.locator(".row", has_text="ads").locator("[aria-label='更新']").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PUT" and c.get("p") == "/providers/rules/ads")), "resources: rule provider update")
        back()
        open_tool("日志")
        check(wait_for(lambda: page.locator(".log-item").count() > 0), "logs: core log websocket")
        page.locator(".seg", has_text="debug").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "WS" and c.get("p") == "/logs" and "level=debug" in c.get("q", ""))), "logs: level change reconnects")
        shot("14-logs")
        back()

        # ------------------------------------------------------------ settings round trips
        def toggle(page_title, title, key):
            before = ini(key)
            row(title).click()
            want = "0" if before == "1" else "1"
            good = wait_for(lambda: ini(key) == want)
            idle()
            sw = row(title).locator(".switch")
            ui_on = "on" in (sw.get_attribute("class") or "")
            check(good and ui_on == (want == "1"), f"settings: {page_title} / {title} ({key} {before} -> {want})")

        def text_setting(page_title, title, key, value):
            row(title).click()
            page.locator(".dialog input, .dialog textarea").first.fill(value)
            page.locator(".dialog .btn", has_text="确定").click()
            check(wait_for(lambda: ini(key) == value), f"settings: {page_title} / {title} ({key}={value})")
            idle()

        def pick(page_title, title, label, key, value):
            row(title).click()
            page.locator(".sheet .row", has_text=label).first.click()
            check(wait_for(lambda: ini(key) == value), f"settings: {page_title} / {title} -> {label} ({key}={value})")
            idle()

        def applies():
            return read(CALLS).count("service apply")

        open_tool("网络")
        shot("15-network")
        # schema 6 (b4): the two paths of the eBPF inbound. A regen key is saved, then the profile is
        # generated and applied (the listener is rebuilt by the core's reload); there is no separate
        # data plane command any more (was `ebpf up` after PROXY_HOTSPOT, a dp key)
        n0 = applies()
        toggle("网络", "接管共享流量", "EBPF_SHARED_ENABLED")  # was 代理热点 / USB 共享, PROXY_HOTSPOT
        check(applies() > n0, "settings: the profile is applied again after a regen key (was: data plane re-applied after a dp key)")
        text_setting("网络", "共享网卡", "EBPF_SHARED_INTERFACE", "wlan2 rndis0")  # was HOTSPOT_IFACES=ap+ rndis+
        # exact names only (settings-schema-6 §3): a wildcard is refused in the dialog
        row("共享网卡").click()
        page.locator(".dialog input, .dialog textarea").first.fill("ap+ rndis+")
        check(wait_for(lambda: page.locator(".dialog", has_text="不支持通配").count() > 0, 5) and page.locator(".dialog .btn", has_text="确定").is_disabled(), "settings: 共享网卡 wildcard refused (exact names, was HOTSPOT_IFACES ap+)")
        page.locator(".dialog .btn", has_text="取消").click()
        idle()
        # S1 F1: an optional list (settings.def default "") can be cleared again; concordd takes the
        # empty value (settings.rs validate), the dialog used to keep 确定 disabled for it
        text_setting("网络", "绕过排除", "EBPF_LOCAL_BYPASS_EXCLUDE", "10.0.0.0/8")
        text_setting("网络", "绕过排除", "EBPF_LOCAL_BYPASS_EXCLUDE", "")
        # P2 (user decision 2027-01-01): the listener's udp-fragment / fakeip-icmp (settings.def
        # EBPF_UDP_FRAGMENT bool 0, EBPF_FAKEIP_ICMP enum:off/reply "off") next to the paths, both
        # regen keys saved through a=settings
        check(ini("EBPF_UDP_FRAGMENT") == "0" and ini("EBPF_FAKEIP_ICMP") == "off", "settings: P2 defaults as settings.def (EBPF_UDP_FRAGMENT=0, EBPF_FAKEIP_ICMP=off)")
        check("on" not in (row("UDP 分片").locator(".switch").get_attribute("class") or "") and row("FakeIP ICMP").locator("text=关闭").count() > 0, "settings: P2 controls show the defaults (UDP 分片 off, FakeIP ICMP 关闭)")
        n0 = applies()
        toggle("网络", "UDP 分片", "EBPF_UDP_FRAGMENT")
        check(applies() > n0, "settings: EBPF_UDP_FRAGMENT regenerates the profile (regen)")
        toggle("网络", "UDP 分片", "EBPF_UDP_FRAGMENT")  # back to 0
        n0 = applies()
        # (the 关闭 option's sub must not contain 本机回应: pick() clicks the first row with the text)
        check(page.locator(".sheet .row", has_text="本机回应").count() == 0, "settings: FakeIP ICMP sheet closed before picking")
        pick("网络", "FakeIP ICMP", "本机回应", "EBPF_FAKEIP_ICMP", "reply")
        check(applies() > n0 and row("FakeIP ICMP").locator("text=本机回应").count() > 0, "settings: EBPF_FAKEIP_ICMP=reply shown and regenerates the profile")
        pick("网络", "FakeIP ICMP", "关闭", "EBPF_FAKEIP_ICMP", "off")
        n0 = applies()
        toggle("网络", "IPv6", "EBPF_LOCAL_IPV6")  # was IPv6 透明代理, IPV6_TPROXY
        check(applies() > n0, "settings: EBPF_LOCAL_IPV6 regenerates the profile (was: IPV6_TPROXY restarts the core)")
        toggle("网络", "IPv6", "EBPF_LOCAL_IPV6")  # back on (default 1): 虚拟 IPv6 below needs it
        # fake IPv6 off: the priority tile is there but disabled, no status block
        if ini("IPV6_FAKE") != "1":
            check("disabled" in (row("IPv6 优先级").get_attribute("class") or ""), "fake6: IPv6 优先级 disabled while 虚拟 IPv6 is off")
            check(page.locator(".group-title, .section-title", has_text="虚拟 IPv6 状态").count() == 0 and page.locator("text=虚拟 IPv6 状态").count() == 0, "fake6: no status block while off")
        # kited-era files (nothing writes them since r30): a leftover copy must not show up in the panel
        os.makedirs(os.path.join(DATA, "run/kited"), exist_ok=True)
        with open(os.path.join(DATA, "run/kited/state.json"), "w") as f:
            json.dump({"pid": os.getpid(), "pin_dir": "/nonexistent", "fake6": {"ifname": "concord6", "ifindex": 90, "addr": "fd00:c0c0::1", "link_created": True, "tables": [1020], "metric": 4096, "nets": ["1020 (wlan0)"]}}, f)
        with open(os.path.join(DATA, "run/ebpf.features"), "w") as f:
            f.write("v6=active\nfake6=active\n")
        toggle("网络", "虚拟 IPv6", "IPV6_FAKE")
        if ini("IPV6_FAKE") == "1":
            check(wait_for(lambda: page.locator("text=虚拟 IPv6 状态").count() > 0, 10), "fake6: status block shown when 虚拟 IPv6 is on")
            check(page.locator(".row", has_text="假地址").locator("text=fd00:c0c0::1").count() > 0, "fake6: configured fake address shown")
            check(page.locator("text=1020 (wlan0)").count() == 0 and page.locator("text=fake6_drop").count() == 0 and page.locator("text=内核支持 dummy 网卡").count() == 0, "fake6: no kited-era rows (networks, dummy link, counters; r30 c2)")
            n0 = applies()
            row("IPv6 优先级").click()
            page.locator(".sheet .row", has_text="优先 IPv6").first.click()
            check(wait_for(lambda: ini("FAKE6_PREFER") == "ipv6"), "settings: 网络 / IPv6 优先级 -> 优先 IPv6 (FAKE6_PREFER=ipv6)")
            idle()
            check(applies() > n0, "fake6: changing the priority regenerates the profile (was: re-applies the data plane)")
            check(wait_for(lambda: page.locator(".row", has_text="假地址").locator("text=2001:db8:c0c0::1").count() > 0, 10), "fake6: the address follows 优先 IPv6 (was: pending change vs kited's applied address)")
            shot("15b-network-fake6")
            row("IPv6 优先级").click()
            page.locator(".sheet .row", has_text="优先 IPv4").first.click()
            check(wait_for(lambda: ini("FAKE6_PREFER") == "ipv4"), "settings: 网络 / IPv6 优先级 -> 优先 IPv4（推荐） (FAKE6_PREFER=ipv4)")
            idle()
        # kite-cn (b3): mainland-China destinations go direct in the kernel per path
        # (EBPF_LOCAL_BYPASS_CN / EBPF_SHARED_BYPASS_CN, kite-cn added to bypass_rule_set), no rule-order
        # gate, no strict / loose modes, no status cnDirect (was EBPF_DIRECT_CN 0 / 1 / 2, MIGRATION.md)
        check(row("国内 IP 直连").count() == 0 and page.locator("text=被覆盖的规则").count() == 0, "kite-cn: no strict / loose choice left (EBPF_DIRECT_CN retired)")
        n0 = applies()
        toggle("网络", "绕过中国大陆 IP", "EBPF_LOCAL_BYPASS_CN")
        check(applies() > n0, "kite-cn: switching the local path re-generates the profile (was: cn-direct switching re-generates)")
        toggle("网络", "绕过中国大陆 IP", "EBPF_LOCAL_BYPASS_CN")
        shot("15c-network-kite-cn")
        # the local data plane (was EBPF_LOCAL_PLANE tc / cgroup): socket_assign by default
        check(ini("EBPF_LOCAL_DATA_PLANE") == "socket_assign" and row("数据面").locator("text=socket_assign").count() > 0, "local data plane: choice on 网络, socket_assign by default (was: local-plane tc by default)")
        n0 = applies()
        pick("网络", "数据面", "cgroup", "EBPF_LOCAL_DATA_PLANE", "cgroup")
        check(applies() > n0, "local data plane: cgroup regenerates the profile")
        # A5: no 「cgroup 接管状态」 row: it read status localPlane.state, which concordd has not sent
        # since b3 (no writer; the kernel's view is 工具 → eBPF 诊断)
        check(page.locator(".row-title", has_text="cgroup 接管状态").count() == 0, "local data plane: no cgroup hook state row (status localPlane.state has no writer since b3)")
        pick("网络", "数据面", "socket_assign", "EBPF_LOCAL_DATA_PLANE", "socket_assign")
        # DNS of the phone (was DNS_HIJACK 1 / 0 on DNS): hijack / respect_policy / off per path
        n0 = applies()
        pick("网络", "DNS 模式", "劫持", "EBPF_LOCAL_DNS_MODE", "hijack")
        check(applies() > n0, "dns mode: EBPF_LOCAL_DNS_MODE regenerates the profile")
        check(wait_for(lambda: page.evaluate("fetch('/cgi-bin/api?a=status',{headers:{'X-Token':localStorage.getItem('concord/token')}}).then(r=>r.json()).then(j=>j.dnsMode && j.dnsMode.local)") == "hijack"), "dns mode: status dnsMode.local follows the setting (was dnsHijack)")
        pick("网络", "DNS 模式", "遵循策略", "EBPF_LOCAL_DNS_MODE", "respect_policy")
        # Wi-Fi policy (b3 wifipolicy.rs, NetProxy wifi; was Wi-Fi 自动直连, WIFI_DIRECT_SSIDS): the
        # switch, the list (saved without regenerating anything, concordd reads it) and what its last
        # pass saw and did (status wifiPolicy reads run/mode.json)
        check(row("黑名单").count() > 0 and row("Wi-Fi 名称").count() == 0, "wifi-policy: blacklist on 网络 (was the WIFI_DIRECT_SSIDS list)")
        n0 = applies()
        toggle("网络", "启用", "WIFI_POLICY_ENABLED")
        text_setting("网络", "黑名单", "WIFI_BLACKLIST", "Home 家里")
        check(applies() == n0, "wifi-policy: saving the switch and the list regenerates nothing")
        # findings F2-3: a name with spaces between single quotes, its spaces kept as they are
        text_setting("网络", "黑名单", "WIFI_BLACKLIST", "Home 'My  Cafe 5G' 家里")
        row("黑名单").click()
        page.locator(".dialog input, .dialog textarea").first.fill("Home 'My Cafe")
        check(wait_for(lambda: page.locator(".dialog", has_text="单引号没有闭合").count() > 0, 5) and page.locator(".dialog .btn", has_text="确定").is_disabled(), "wifi-policy: a quote left open is refused")
        page.locator(".dialog .btn", has_text="取消").click()
        idle()
        check(ini("WIFI_BLACKLIST") == "Home 'My  Cafe 5G' 家里", "wifi-policy: refused value not saved")
        mode_file = os.path.join(DATA, "run/mode.json")
        mode_saved = read(mode_file)
        def mode_state(**kv):
            st = {"saved": "rule", "policyDirect": False, "wifi": False, "ssid": "", "note": "", "genDirect": False}
            st.update(kv)
            with open(mode_file, "w") as f:
                json.dump(st, f, ensure_ascii=False)
        mode_state(policyDirect=True, wifi=True, ssid="家里")
        check(wait_for(lambda: page.locator(".row", has_text="实际模式已切到直连").locator("text=/家里/").count() > 0, 10), "wifi-policy: switched state with the Wi-Fi shown (status wifiPolicy)")
        shot("15e-network-wifi-policy")
        mode_state(wifi=True, note="读不到 wlan0 的 Wi-Fi 名称（nl80211 没有给出），保持当前模式")
        check(wait_for(lambda: page.locator(".row", has_text="读不到 wlan0 的 Wi-Fi 名称").count() > 0, 10), "wifi-policy: name not read: the reason shown (status wifiPolicy note)")
        toggle("网络", "启用", "WIFI_POLICY_ENABLED")
        check(wait_for(lambda: page.locator(".row", has_text="未开启").count() > 0, 10), "wifi-policy: off when switched off (the list is kept)")
        check(ini("WIFI_BLACKLIST") == "Home 'My  Cafe 5G' 家里", "wifi-policy: turning it off keeps the list")
        with open(mode_file, "w") as f:
            f.write(mode_saved)
        # BLOCK_IPV6 retired in b3 step 4 (eBPF takes IPv6 per path): no switch left
        check(row("阻止 IPv6").count() == 0, "settings: no 阻止 IPv6 switch (BLOCK_IPV6 retired)")
        # P1 (user decision 2027-01-01, after NetProxy: no floor on DNS servers): DNS_UPSTREAMS can be
        # cleared and concordd takes it (settings.rs Ipv4List); a non-dotted-quad entry is refused in
        # the dialog with the same rule as concordd (0-255, no leading zeros)
        n0 = applies()
        text_setting("网络", "上游 DNS 地址", "DNS_UPSTREAMS", "")
        check(applies() > n0, "settings: empty DNS_UPSTREAMS saved and the profile regenerated (P1)")
        for bad in ["256.1.1.1", "1.2.3", "01.2.3.4"]:
            row("上游 DNS 地址").click()
            page.locator(".dialog input, .dialog textarea").first.fill(bad)
            check(wait_for(lambda: page.locator(".dialog .btn", has_text="确定").is_disabled(), 5), f"settings: DNS_UPSTREAMS {bad} refused in the dialog (P1, as concordd)")
            page.locator(".dialog .btn", has_text="取消").click()
            idle()
        check(ini("DNS_UPSTREAMS") == "", "settings: refused DNS_UPSTREAMS values not written")
        text_setting("网络", "上游 DNS 地址", "DNS_UPSTREAMS", "223.5.5.5 1.12.12.12")
        back()
        open_tool("DNS")
        check(row("接管 DNS").count() == 0, "settings: no 接管 DNS switch on DNS (DNS_HIJACK -> 网络 / DNS 模式)")
        toggle("DNS", "使用订阅的 DNS", "SUB_DNS")
        shot("16-dns")
        back()
        open_tool("覆写")
        shot("17-override")
        row("日志等级").click()
        page.locator(".sheet .row", has_text="debug").click()
        check(wait_for(lambda: "LOG_LEVEL=debug" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / 日志等级 (options LOG_LEVEL)")
        idle()
        # an enabled eBPF path with IPv6 (local and shared IPv6 are on here) turns the core's IPv6 on
        # whatever options IPV6 says (gen.rs): the backend says so (options IPV6_BY_EBPF) and the
        # switch shows on, locked, with the reason
        v6_class = lambda: row("IPv6").get_attribute("class") or ""
        v6_on = lambda: "on" in (row("IPv6").locator(".switch").get_attribute("class") or "")
        check(
            wait_for(lambda: "已由 eBPF IPv6 接管开启" in row("IPv6").inner_text() and "disabled" in v6_class() and v6_on(), 10),
            "settings: 覆写 / IPv6 on and locked while eBPF IPv6 forces it (options IPV6_BY_EBPF)",
        )
        row("IPv6").click(force=True)
        page.wait_for_timeout(500)
        check("IPV6=1" not in read(os.path.join(DATA, "override/options")), "settings: 覆写 / the locked IPv6 switch writes nothing")
        # without an eBPF IPv6 path the switch is the options value again and saves IPV6
        sp = os.path.join(DATA, "settings.ini")
        saved_ini = read(sp)
        no_v6 = saved_ini
        for k in ("EBPF_LOCAL_IPV6", "EBPF_SHARED_IPV6"):
            if re.search(rf"^{k}=", no_v6, re.M):
                no_v6 = re.sub(rf"^{k}=.*$", f'{k}="0"', no_v6, flags=re.M)
            else:
                no_v6 += f'{k}="0"\n'
        with open(sp, "w") as f:
            f.write(no_v6)
        back()
        open_tool("覆写")
        check(
            wait_for(lambda: "已由 eBPF" not in row("IPv6").inner_text() and "disabled" not in v6_class() and not v6_on(), 10),
            "settings: 覆写 / IPv6 follows options IPV6 without an eBPF IPv6 path",
        )
        row("IPv6").click()
        check(wait_for(lambda: "IPV6=1" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / IPv6 (options IPV6)")
        idle()
        with open(sp, "w") as f:
            f.write(saved_ini)
        row("域名嗅探").click()
        check(wait_for(lambda: "SNIFFER=0" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / 域名嗅探 (options SNIFFER)")
        idle()
        check("LOG_LEVEL=debug" in read(os.path.join(DATA, "override/options")), "settings: options keep the other values")
        # N-5: an options apply that was undone answers the files (restored) and the core's runtime
        # (runtime, runtime_error) apart (api.rs Txn::finish / Undo); the toast shows both. r13 ⑤:
        # the answer is an error (500, ok:false, api.rs undone_answer; NetProxy host/config.go:326),
        # the toast an error banner. The answer is a stand-in: the mock core takes every profile
        undone_msg = "应用失败，已恢复原设置（本次修改未保存）；但核心运行恢复失败：e2e-runtime-error，请重启核心"
        undone = {"ok": False, "error": undone_msg, "message": undone_msg, "detail": "REJECTED 核心已接受配置，但监听器没有启动：e2e",
                  "restored": True, "runtime": "failed", "runtime_error": "e2e-runtime-error",
                  "apply": {"state": "REJECTED", "message": "核心已接受配置，但监听器没有启动：e2e"}}
        opt_route = re.compile(r"/cgi-bin/api\?a=options")
        page.route(opt_route, lambda route: route.fulfill(status=500, content_type="application/json", body=json.dumps(undone)) if route.request.method == "POST" else route.continue_())
        row("域名嗅探").click()
        check(wait_for(lambda: page.locator(".banner", has_text="设置文件：已还原").count() > 0), "N-5: undone options apply: toast says the files were restored")
        check(page.locator(".banner", has_text="核心运行：恢复失败：e2e-runtime-error").count() > 0, "N-5: undone options apply: toast says the runtime apart, with its error")
        check(page.locator(".banner.error", has_text="设置文件：已还原").count() > 0, "r13 ⑤: undone options apply (500) is an error banner")
        page.unroute(opt_route)
        idle()
        check("SNIFFER=0" in read(os.path.join(DATA, "override/options")), "N-5: the stand-in answer wrote nothing (options unchanged)")
        # HEALTH_TUNE / HEALTH_MIN_INTERVAL / KEEPALIVE_TUNE / SKIP_BAD_NODES retired in b3 (NetProxy
        # has none, MIGRATION.md): their rows are gone
        check(all(row(t).count() == 0 for t in ["健康检查优化", "最短检查间隔", "保活优化", "跳过无效节点"]), "settings: 覆写 has no retired rows (HEALTH_TUNE, HEALTH_MIN_INTERVAL, KEEPALIVE_TUNE, SKIP_BAD_NODES)")
        back()
        open_tool("常规")
        shot("18-general")
        toggle("常规", "开机自启", "AUTO_START")
        toggle("常规", "面板后台开机自启", "WEB_AUTO_START")
        check(row("核心守护").count() == 0, "settings: no 核心守护 switch (WATCHDOG retired: the core is not restarted)")
        text_setting("常规", "User-Agent", "SUB_UA", "clash.meta e2e")
        check(row("校验证书").count() == 0, "settings: no 校验证书 switch (SUB_TLS_VERIFY retired: always verified)")
        back()
        open_tool("更新")
        toggle("更新", "自动更新订阅", "SUB_AUTO_UPDATE")
        check(row("自动更新 Geo 数据").count() == 0, "settings: no 自动更新 Geo 数据 switch (GEO_AUTO_UPDATE retired with geo.rs)")
        check(row("Geo 更新间隔").count() == 0, "settings: no Geo 更新间隔 row (GEO_UPDATE_HOURS retired with geo.rs)")
        page.locator(".btn", has_text="检查更新").click()
        check(wait_for(lambda: page.locator(".row", has_text="可更新").count() > 0), "update: check (update op=check)")
        # the core ships with the module and has no update of its own (b3): no core row, the section says so
        check(row("核心").count() == 0 and page.locator(".btn", has_text="升级").count() == 1, "update: no core upgrade button (the core ships with the module; no core row since b3)")
        check(page.locator(".section-footer", has_text="核心随模块发布").count() > 0, "update: the section says the core comes with the module")
        page.locator(".row", has_text="模块").locator(".btn", has_text="升级").click()
        page.locator(".dialog .btn", has_text="升级").click()
        check(wait_for(lambda: calls_has("ksud module install")), "update: module upgrade (update op=module) installs the verified zip")
        check(calls_has("curl https://x.invalid/m.zip.sha256"), "update: module upgrade fetched the zip's sha256")
        # N-1: a background job the panel follows (op=progress); the install applies at once
        # r14 A3-1/A3-2: the message says how the backend and the core are left (the stub ksud
        # restarts no backend, so it says the old one still serves); it starts "已安装 <ver>"
        check(banner("已安装 "), "update: module upgrade (background job) says the new version is installed")
        # r14 A1-2 / A3-3: the page then reloads to load the new panel, and the reloaded page reads
        # the job's result again from the backend (op=progress) and shows it
        check(wait_for(lambda: page.locator("[data-testid=upgrade-last]", has_text="上次升级").count() > 0, 15), "update: after the upgrade the page reloads and shows the last upgrade's result (op=progress)")
        idle()
        shot("19-update")
        back()

        # the settings API agrees with settings.ini (nothing sent that it would refuse)
        s = page.evaluate("fetch('/cgi-bin/api?a=settings',{headers:{'X-Token':localStorage.getItem('concord/token')}}).then(r=>r.json())")
        check(s["editable"]["SUB_UA"] == "clash.meta e2e" and "GEO_UPDATE_HOURS" not in s["editable"], "settings: GET settings returns the saved values (no retired GEO_* key)")
        check(not re.search(r"^DATAPLANE=", read(os.path.join(DATA, "settings.ini")), re.M), "settings: no DATAPLANE written")

        # ------------------------------------------------------------ access control
        # every a=appicon answer (package, status): the panel asks once per app, at most two at once
        appicon_answers = []

        def on_appicon(r):
            m = re.search(r"[?&]p=([^&#]+)", r.url)
            if "/cgi-bin/api?" in r.url and re.search(r"[?&]a=appicon(?:[&#]|$)", r.url) and m:
                appicon_answers.append((m.group(1), r.status))

        page.on("response", on_appicon)
        # (what the panel asked, and what never got an answer: tells a panel that did not ask from
        # a module that did not answer)
        appicon_asked, appicon_failed = [], []
        page.on("request", lambda r: "a=appicon" in r.url and appicon_asked.append(r.url.split("?", 1)[-1]))
        page.on("requestfailed", lambda r: "a=appicon" in r.url and appicon_failed.append(f"{r.url.split('?', 1)[-1]}: {r.failure}"))
        open_tool("访问控制")
        page.wait_for_selector(".row >> text=com.example.chat")
        page.locator(".seg", has_text="白名单模式").click()
        page.locator(".row", has_text="com.example.chat").click()
        shot("20-access")
        page.locator(".save-bar .btn", has_text="保存").click()
        check(wait_for(lambda: ini("APP_MODE") == "proxy" and ini("PROXY_PACKAGES") == "com.example.chat"), "access: whitelist mode + package saved")
        idle()
        page.locator(".seg", has_text="黑名单模式").click()
        page.locator(".row", has_text="com.example.video").click()
        page.locator(".save-bar .btn", has_text="保存").click()
        check(wait_for(lambda: ini("APP_MODE") == "bypass" and ini("BYPASS_PACKAGES") == "com.example.video" and ini("PROXY_PACKAGES") == "com.example.chat"), "access: blacklist saved, whitelist kept")
        idle()
        # app icons (r12): no ksu object in this browser, so the module reads them from the test
        # APKs (a=appicon, apk.rs): chat's PNG and video's adaptive-icon WebP are shown as images
        icon_ok = """p => { const i = document.querySelector(`img.app-icon[data-pkg="${p}"]`);
            return !!i && i.src.startsWith('blob:') && i.complete && i.naturalWidth > 0 }"""
        check(wait_for(lambda: page.evaluate(icon_ok, "com.example.chat") and page.evaluate(icon_ok, "com.example.video")), "access: app icons from the APKs (a=appicon: chat PNG, video adaptive WebP)")
        row("显示系统应用").click()
        # an app without a bitmap icon (settings: framework icon): 404 "no icon" -> the placeholder.
        # The page is asked first on every try: Playwright's sync API delivers the "response"
        # events (appicon_answers) only while a Playwright call runs, never during wait_for's
        # time.sleep, so with the list check first (short-circuit) the 404 that had already come
        # was not seen until the wait was over (runs 53287975657 / 53292302460 / 53294238990).
        # 25 s: the panel gives up an a=appicon request after 20 s (api.ts timeoutFor default GET).
        settings_ok = wait_for(lambda: page.evaluate("""() => { const i = document.querySelector('img.app-icon[data-pkg="com.android.settings"]');
            return !!i && i.src.startsWith('data:image/svg') }""") and ("com.android.settings", 404) in appicon_answers, 25)
        settings_img = page.evaluate("""() => { const i = document.querySelector('img.app-icon[data-pkg="com.android.settings"]');
            return i ? i.getAttribute('src').slice(0, 40) + ' ' + JSON.stringify(i.getBoundingClientRect()) : 'no img' }""")
        check(settings_ok, f"access: app without an icon -> 404 -> placeholder (answers {appicon_answers}, asked {appicon_asked}, failed {appicon_failed}, img {settings_img})")
        # one request per app (dedupe + the session cache), none refused as busy (two at once at most)
        per_pkg = {}
        for pkg, _ in appicon_answers:
            per_pkg[pkg] = per_pkg.get(pkg, 0) + 1
        check(all(n == 1 for n in per_pkg.values()) and len(per_pkg) == 3, "access: a=appicon once per app " + str(appicon_answers))
        check(wait_for(lambda: page.evaluate("""() => { const r = [...document.querySelectorAll('.row')].filter(x => x.querySelector('.checkbox'));
            return r.length >= 3 && r.every(x => { const i = x.querySelector('img.app-icon'); const s = i && getComputedStyle(i);
              return i && i.getAttribute('src') && s.visibility !== 'hidden' && s.display !== 'none' && i.complete && i.naturalWidth > 0 }) }""")), "access: every row has a visible icon or the placeholder")
        check(page.locator(".row-title", has_text="聊天").count() == 0 and page.locator(".row-title", has_text=re.compile("^chat$")).count() > 0, "access: the package name shown, no label from the APK (was 聊天)")
        shot("20b-access-icons")
        back()

        # ------------------------------------------------------------ diag / module logs / about
        # ------------------------------------------------------------ hung actions (r8-fix31 on the phone:
        # a diagnosis that never ended kept every button grey and the save button dead)
        open_tool("诊断")
        flag("diag.hang")
        row("运行诊断").click()
        check(wait_for(lambda: page.locator(".row-title", has_text="正在诊断…").count() > 0, 5), "hung: diagnosis running")
        back()
        # another page's form saves meanwhile: interval 0, full -> nodes, a long URL
        tab("配置")
        page.locator(".profile-item", has_text="E2E-2").locator("[aria-label='更多']").click()
        page.locator(".sheet .row", has_text="编辑").click()
        page.wait_for_selector(".sheet .field-input")
        check(wait_for(lambda: page.locator(".sheet input").nth(1).input_value().startswith("http"), 8), "edit: current URL loaded (profile_get)")
        save_btn = page.locator(".sheet .btn", has_text="保存")
        check(save_btn.is_disabled(), "edit: save disabled while nothing changed")
        page.locator(".sheet input").nth(0).fill("")
        check(page.locator(".sheet .field-hint, .sheet .field-error", has_text="名称不能为空").count() > 0 and save_btn.is_disabled(), "edit: empty name shown as an error, save disabled")
        long_url = f"http://127.0.0.1:{int(PORT) + 10000}/sub.yaml?token=" + "a1b2c3d4" * 80
        page.locator(".sheet input").nth(0).fill("E2E-3")
        page.locator(".sheet input").nth(1).fill(long_url)
        page.locator(".sheet input").nth(2).fill("0")
        page.locator(".sheet .seg", has_text="仅节点").click()
        check("正在诊断" in (page.evaluate("document.documentElement.dataset.busy") or "") and save_btn.is_enabled(), "edit: save enabled while a diagnosis hangs")
        save_btn.click()
        check(wait_for(lambda: page.locator(".profile-item", has_text="E2E-3").count() > 0, 15), "edit: saved during the hung diagnosis")
        meta = read(os.path.join(DATA, "profiles", pid[0], "meta"))
        check(all(k in meta.splitlines() for k in ["name=E2E-3", "interval=0", "interval_user=1", "mode=nodes"]), "edit: meta written (name, interval=0, interval_user, mode)")
        check(read(os.path.join(DATA, "profiles", pid[0], "url")).strip() == long_url, "edit: long URL written")
        # the pause button meanwhile
        tab("仪表盘")
        n = read(CALLS).count("service stop")
        # r14 A1-5: an error a running core was left with (a refused reload) is gone after the stop
        with open(os.path.join(DATA, "run/last_error"), "w", encoding="utf-8") as f:
            f.write("监听器没有启动：listener kite-ebpf is not started: e2e\n")
        page.locator(".power").click()
        check(banner("已停止", 15000), "hung: pause works while a diagnosis hangs")
        check(read(CALLS).count("service stop") > n, "hung: service stop really ran")
        check(wait_for(lambda: page.locator(".status-card >> text=未运行").count() > 0), "hung: status refreshed from the module")
        check(not os.path.exists(os.path.join(DATA, "run/last_error")) and page.locator(".status-card .chip", has_text="启动失败").count() == 0, "stop: a user's stop is not badged 启动失败, last_error cleared (A1-5)")
        with open(os.path.join(DATA, "run/last_error"), "w", encoding="utf-8") as f:
            f.write("核心意外退出（状态 1），未自动重启；请查看核心日志后重新启动\n")
        check(wait_for(lambda: page.locator(".status-card .chip", has_text="异常退出").count() > 0, 15), "status: a core that exited by itself is badged 异常退出, not 启动失败 (A1-5)")
        os.remove(os.path.join(DATA, "run/last_error"))
        check(wait_for(lambda: page.locator(".status-card >> text=未运行").count() > 0, 15), "status: 未运行 again")
        # r14 A1-7: a stopped core shows the saved default mode, and it can be chosen (saved only)
        n_global = sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and '"mode":"global"' in l.replace(" ", ""))
        page.locator(".mode-card .seg", has_text="全局").click()
        check(wait_for(lambda: '"saved":"global"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", "")), "mode: chosen while the core is stopped, saved as the default mode (A1-7)")
        idle()
        check(wait_for(lambda: page.locator(".mode-card .seg.on", has_text="全局").count() > 0), "mode: a stopped core highlights the saved default mode (A1-7)")
        check(sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and '"mode":"global"' in l.replace(" ", "")) == n_global, "mode: no core PATCH while stopped (A1-7)")
        page.locator(".mode-card .seg", has_text="规则").click()
        check(wait_for(lambda: '"saved":"rule"' in read(os.path.join(DATA, "run/mode.json")).replace(" ", "")), "mode: back to rule while stopped (A1-7)")
        idle()
        # r14 A1-11: a double click in one frame starts the core once
        n_start = read(CALLS).count("service start")
        page.evaluate("() => { const b = document.querySelector('.power'); b.click(); b.click(); }")
        check(banner("已启动", 15000), "hung: start works while a diagnosis hangs")
        idle()
        check(read(CALLS).count("service start") == n_start + 1 and page.locator(".op-error", has_text="启动失败").count() == 0, "power: a double click in one frame sends one start (A1-11)")
        # the diagnosis ends at its limit with an error and a retry
        open_tool("诊断")
        check(wait_for(lambda: page.locator(".op-error", has_text="诊断超时").count() > 0, 40), "hung: diagnosis times out with an error")
        check("正在诊断" not in (page.evaluate("document.documentElement.dataset.busy") or ""), "hung: busy marker cleared after the timeout")
        shot("21a-diag-timeout")
        flag("diag.hang", False)
        page.locator(".op-retry").click()
        # the real `concordd service diag`: a UDP query that never gets an answer is cut off, the report ends
        check(wait_for(lambda: page.locator(".pre", has_text="-- 6 raw query").count() > 0 and page.locator(".pre", has_text="-- log").count() > 0, 45), "diag: real report finishes although nc never returns (wd / time limits)")
        check(page.locator(".pre", has_text="FAIL").count() > 0, "diag: failed probes reported")
        shot("21-diag")
        back()
        # update check whose downloads never answer: each row says it did not finish in time, the
        # retry works
        open_tool("更新")
        flag("check.hang")
        page.locator(".btn", has_text=re.compile("检查更新|重试")).first.click()
        check(wait_for(lambda: page.locator(".row", has_text="模块").locator("text=秒内没有完成").count() > 0, 20), "hung: the update check row says it did not finish in time (module only since b3)")
        check(row("核心").count() == 0, "hung: no core row waiting (core update gone)")
        flag("check.hang", False)
        page.locator(".btn", has_text="重试").first.click()
        check(wait_for(lambda: page.locator(".row", has_text="可更新").count() > 0, 15), "update: retry after the error works")
        # both parts fail: each row shows its host and curl's reason (none left empty)
        flag("check.fail")
        page.locator(".btn", has_text=re.compile("检查更新|重试")).first.click()
        check(wait_for(lambda: page.locator(".row", has_text="模块").locator("text=curl 28").count() > 0, 15), "update: failed module part shows curl's reason")
        check(row("核心").count() == 0, "update: no core part to fail (core update gone, was: failed core part names its host)")
        shot("19b-update-failed")
        flag("check.fail", False)
        # a failing core download no longer matters: the module row shows its version
        flag("check.partial")
        page.locator(".btn", has_text="重试").first.click()
        check(wait_for(lambda: page.locator(".row", has_text="模块").locator("text=可更新").count() > 0, 15), "update: module part shown although the core release fails (the check asks no core release)")
        flag("check.partial", False)
        # UPDATE_VIA_CORE retired in b3: the check always goes direct
        check(page.locator(".row", has_text="检查更新 / 升级经核心").count() == 0, "update: no via-core switch (UPDATE_VIA_CORE retired)")
        back()
        # pause whose script hangs: error + retry on the dashboard, status from the module
        tab("仪表盘")
        flag("stop.hang")
        page.locator(".power").click()
        check(wait_for(lambda: page.locator(".op-error", has_text="停止核心超时").count() > 0, 20), "hung: pause times out with an error and a retry")
        check(page.locator(".status-card >> text=运行中").count() > 0 and page.locator(".power").is_enabled(), "hung: still running, button usable again")
        shot("02c-pause-timeout")
        flag("stop.hang", False)
        page.locator(".op-retry").click()
        check(banner("已停止", 15000), "pause: retry works")
        page.locator(".power").click()
        check(banner("已启动", 15000), "core: started again")
        # findings F2-5: the 出站模式 card says when the direct mode was set by the Wi-Fi policy (status
        # wifiPolicy from run/mode.json, b3 wifipolicy.rs): a default mode chosen on a Wi-Fi the policy
        # sends direct is saved, the core runs direct, the note says what comes back on leaving.
        # (A manual choice no longer pauses the policy: NetProxy has no manual mark, MIGRATION.md.)
        open_tool("网络")
        toggle("网络", "启用", "WIFI_POLICY_ENABLED")
        back()
        tab("仪表盘")
        mode_file = os.path.join(DATA, "run/mode.json")
        mode_saved = read(mode_file)
        with open(mode_file, "w") as f:
            json.dump({"saved": "rule", "policyDirect": True, "wifi": True, "ssid": "家里", "note": "", "genDirect": True}, f, ensure_ascii=False)
        page.locator(".mode-card .seg", has_text="全局").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and (c.get("b") or {}).get("mode") == "direct")), "mode: the policy keeps the core direct while global is chosen (PATCH direct)")
        check(wait_for(lambda: page.locator(".mode-card .mode-note", has_text="Wi-Fi 自动切换").locator("text=/家里.*全局/").count() > 0, 15), "mode: card names the Wi-Fi policy as the source of direct (F2-5)")
        # r14 A1-1: the POST saved the default mode only; the answer's actualMode (direct) is said
        check(banner("已把默认模式设为「全局」"), "mode: a choice the Wi-Fi policy keeps direct is said to be the default mode only (A1-1)")
        # r14 A1-1: a click on the highlighted 直连 is no change: the saved default mode stays 全局
        check(wait_for(lambda: page.locator(".mode-card .seg.on", has_text="直连").count() > 0, 15), "mode: the core's direct is highlighted")
        page.locator(".mode-card .seg", has_text="直连").click()
        page.wait_for_timeout(1500)
        check('"saved":"global"' in read(mode_file).replace(" ", ""), "mode: clicking the highlighted 直连 does not save direct as the default mode (A1-1)")
        shot("02d-mode-wifi-policy")
        with open(mode_file, "w") as f:
            json.dump({"saved": "global", "policyDirect": False, "wifi": True, "ssid": "Cafe", "note": "", "genDirect": False}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".mode-card .mode-note").count() == 0, 15), "mode: no source note once the policy no longer sends it direct")
        def patches(mode):
            return sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and f'"mode":"{mode}"' in l.replace(" ", ""))
        n_rule = patches("rule")
        page.locator(".mode-card .seg", has_text="规则").click()
        check(wait_for(lambda: patches("rule") > n_rule), "mode: back to rule once the policy lets go")
        with open(mode_file, "w") as f:
            f.write(mode_saved)
        open_tool("网络")
        toggle("网络", "启用", "WIFI_POLICY_ENABLED")
        back()
        tab("仪表盘")
        check(wait_for(lambda: page.locator(".mode-card .mode-note").count() == 0, 15), "mode: no note with the Wi-Fi policy off")
        open_tool("模块日志")
        check(wait_for(lambda: page.locator(".pre", has_text="module started").count() > 0), "module logs: service log")
        page.locator(".seg", has_text="核心").click()
        check(wait_for(lambda: page.locator(".pre", has_text="core line 1").count() > 0), "module logs: core log file")
        page.locator(".seg", has_text="面板").click()
        page.wait_for_timeout(600)
        back()
        # §5 decision: the eBPF diagnosis asks only the default scope's readable report, as
        # NetProxy's manager does (ConfigRepository.kt:86-89 ebpfStatus(mode = "configured"), no
        # raw; its only caller InboundRepository.kt:96); a=ebpf_diag's scope / raw=1 stay for the
        # command line. The core's real pre-check is not run here: the answer is a stand-in.
        ebpf_route = re.compile(r"/cgi-bin/api\?a=ebpf_diag")
        page.route(ebpf_route, lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "text": "e2e eBPF pre-check report"})))
        open_tool("eBPF 诊断")
        check(wait_for(lambda: page.locator("pre.diag-text", has_text="e2e eBPF pre-check report").count() > 0), "ebpf diag: the readable report is shown")
        diag_urls = [u for m, u in api_requests if "a=ebpf_diag" in u]
        check(bool(diag_urls) and all(re.search(r"a=ebpf_diag(&|$)", u) and "scope=" not in u and "raw=" not in u for u in diag_urls), f"ebpf diag: default scope, readable text only, no scope / raw=1 ({diag_urls})")
        page.unroute(ebpf_route)
        back()
        open_tool("关于")
        page.wait_for_selector("text=CONTROLLER_PORT")  # (TPROXY_PORT retired in b3)
        # r14 A3-11: the updater's two jobs each say their own state (no single "自动更新：运行中")
        check(row("订阅自动更新").count() == 1 and row("国内网段每日刷新").count() == 1, "about: subscription auto-update and the daily kite-cn refresh are separate rows")
        shot("22-about")
        n = read(CALLS).count("service restart")
        row("重启核心").click()
        check(wait_for(lambda: read(CALLS).count("service restart") > n), "about: restart core (core op=restart)")
        idle()
        row("重新生成并应用配置").click()
        check(wait_for(lambda: page.locator(".banner", has_text="热重载").count() > 0), "about: apply (apply)")
        idle()
        # BUG-2: an apply the core REJECTED (listeners did not start, old profile back) is an error,
        # not a success (panel api.ts applyFailed; NetProxy host/config.go:325-326)
        flag("apply.reject")
        row("重新生成并应用配置").click()
        check(wait_for(lambda: page.locator(".banner.error", has_text="监听器没有启动").count() > 0), "about: REJECTED apply is an error")
        idle()
        flag("apply.reject", False)
        back()

        # ------------------------------------------------------------ theme + dark screenshots
        open_tool("主题")
        row("深色").click()
        page.wait_for_timeout(300)
        check(page.evaluate("document.documentElement.dataset.theme") == "dark", "theme: dark")
        back()
        tab("仪表盘")
        page.wait_for_timeout(1200)
        shot("30-dark-dashboard")
        tab("代理")
        shot("31-dark-proxies")
        tab("配置")
        shot("32-dark-profiles")
        tab("工具")
        shot("33-dark-tools")
        open_tool("主题")
        row("自动").click()
        back()

        # ------------------------------------------------------------ stop + logout
        tab("仪表盘")
        page.locator(".power").click()
        check(banner("已停止"), "core: stop")
        check(wait_for(lambda: page.locator(".status-card >> text=未运行").count() > 0), "status: stopped after stop")
        page.wait_for_timeout(500)
        open_tool("退出登录")
        page.locator(".dialog .btn", has_text="退出").click()
        check(page.wait_for_selector("input[name=token]", timeout=5000) is not None, "logout: back to the login form")

        # wide layout (sidebar)
        if SHOTS:
            page.fill("input[name=token]", TOKEN)
            page.get_by_role("button", name="登录").click()
            page.wait_for_selector(".bar-title")
            page.set_viewport_size({"width": 1280, "height": 860})
            page.locator(".side-item", has_text="仪表盘").click()
            page.wait_for_timeout(1200)
            shot("40-wide-dashboard")
            page.locator(".side-item", has_text="代理").click()
            page.wait_for_timeout(600)
            shot("41-wide-proxies")

        page.wait_for_timeout(500)
        # §5 decision: the panel never reads GET a=mode (it shows the core's mode from GET /configs
        # and the default mode from status.wifiPolicy), as NetProxy's manager never reads GET
        # /api/v1/mode (only ServiceRepository.kt:49-52 PUT; the dashboard shows the status'
        # outbound mode, DashboardSnapshotReducer.kt:24-25); POST a=mode switches it
        mode_gets = [u for m, u in api_requests if m == "GET" and re.search(r"[?&]a=mode(&|$)", u)]
        check(not mode_gets and any(m == "POST" and "a=mode" in u for m, u in api_requests), f"mode: the panel only POSTs a=mode, never GETs it ({mode_gets[:3]})")
        check(expected["wrong-token"] == 1, "network: exactly one 401 (the wrong password)")
        check(sorted(expected["504"]) == ["core", "diag"], f"network: the provoked time limit answers only ({expected['504']})")
        check(not bad_responses, "network: no unexpected 4xx/5xx" + ("" if not bad_responses else ": " + "; ".join(bad_responses[:8])))
        # Chromium reports the empty body of a 204 answer (the controller's usual reply to PUT /
        # PATCH / DELETE) as net::ERR_ABORTED although fetch() resolved with 204; those are fine
        real_failed = [f"{m} {u} {why}" for m, u, why in failed_requests if not ((m, u) in no_content and "ERR_ABORTED" in str(why))]
        check(not real_failed, "network: no failed requests" + ("" if not real_failed else ": " + "; ".join(real_failed[:8])))
        # Chromium also prints each 4xx/5xx response as a console error; those are judged above
        errs = [e for e in console_errors if not e.startswith("Failed to load resource")]
        check(not errs, "console: no errors" + ("" if not errs else ": " + " | ".join(errs[:8])))
        browser.close()
    return 1 if failures else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # a step that timed out
        fail(f"step failed: {type(e).__name__}: {str(e).splitlines()[0][:300]}")
        sys.exit(1)
