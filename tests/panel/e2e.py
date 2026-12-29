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
            # the failure the error-path tests provoke on purpose (exit address down); the update
            # check always answers 200 with each part's own error
            if r.status == 502 and re.search(r"a=exitip\b", u):
                expected.setdefault("502", []).append(re.search(r"a=(\w+)", u).group(1))
                return
            # strict CN direct in global mode reads the core's GET /ebpf (F3-1); the mock controller
            # has no such route, so the panel falls back to its generic note (counted below)
            if r.status == 404 and r.request.method == "GET" and re.search(r"//127\.0\.0\.1:\d+/ebpf$", u):
                expected["ebpf-404"] = expected.get("ebpf-404", 0) + 1
                return
            # the time limit answers the hung-action tests provoke on purpose (counted below)
            if r.status == 504 and re.search(r"a=(diag|core)\b", u):
                expected["504"].append(re.search(r"a=(\w+)", u).group(1))
                return
            bad_responses.append(f"{r.status} {r.request.method} {u}")

        page.on("console", on_console)
        page.on("pageerror", lambda e: console_errors.append(f"pageerror: {e}"))
        page.on("response", on_response)
        page.on("requestfailed", lambda r: failed_requests.append((r.method, r.url, r.failure)))
        # the exit address is looked up by concordd through the core (doubles::mock_probe), never by the
        # browser: any request to an IP service from the page is a failure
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
        check(wait_for(lambda: page.locator(".status-big", has_text=re.compile(r"203\.0\.113\.")).count() > 0), "dashboard: exit IP card (looked up through the core)")
        check(wait_for(lambda: page.locator(".status-meta .meta-value", has_text="Example Net").count() > 0), "dashboard: organisation shown")
        check(wait_for(lambda: page.locator(".mini-row", has_text="PROXY").count() > 0), "dashboard: proxy groups card")
        page.wait_for_timeout(1500)
        shot("02-dashboard")
        shot("02b-dashboard-full", full=True)

        # outbound mode
        page.locator(".seg", has_text="全局").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and c.get("p") == "/configs" and (c.get("b") or {}).get("mode") == "global")), "mode: PATCH /configs global")
        page.locator(".seg", has_text="规则").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and (c.get("b") or {}).get("mode") == "rule")), "mode: back to rule")

        # strict CN direct and a core switched to global at run time (F3-1): the core pauses CN
        # direct (direct-cn-modes: [rule, direct]); the mock has no GET /ebpf, so the panel says
        # what the core does in global mode without claiming the state it read. Here, while the
        # core runs (the mode buttons are disabled otherwise).
        cn_file = os.path.join(DATA, "run/cn_direct.json")
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "strict", "active": True, "gateOk": True, "reason": "", "index": 0, "rule": "", "warnings": []}, f, ensure_ascii=False)
        def patches(mode):
            return sum(1 for l in read(CTL_CALLS).splitlines() if '"PATCH"' in l and f'"mode":"{mode}"' in l.replace(" ", ""))
        open_tool("网络")
        check(wait_for(lambda: page.locator(".row", has_text="重新生成配置后生效").count() > 0, 10), "cn-direct: the strict generation is read (status cnDirect; setting still off)")
        check(page.locator(".row", has_text="当前是全局模式").count() == 0, "cn-direct: no global-mode note in rule mode (strict)")
        back()  # the dock is hidden on a tool page
        tab("仪表盘")
        n_global = patches("global")
        page.locator(".seg", has_text="全局").click()
        check(wait_for(lambda: patches("global") > n_global), "cn-direct: core switched to global")
        open_tool("网络")
        check(wait_for(lambda: page.locator(".row", has_text="当前是全局模式").locator("text=/切回规则模式后自动恢复/").count() > 0, 10), "cn-direct: strict + global says the core pauses CN direct until rule mode")
        check(page.locator("text=/国内 IP 仍在 eBPF 层直连/").count() == 0, "cn-direct: strict + global no longer claims CN IPs stay direct")
        back()  # the dock is hidden on a tool page
        tab("仪表盘")
        n_rule = patches("rule")
        page.locator(".seg", has_text="规则").click()
        check(wait_for(lambda: patches("rule") > n_rule), "cn-direct: core back to rule")
        open_tool("网络")
        check(wait_for(lambda: page.locator(".row", has_text="当前是全局模式").count() == 0, 10), "cn-direct: global-mode note gone back in rule mode")
        os.remove(cn_file)
        back()
        tab("仪表盘")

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
        page.locator(".proxy-card", has_text="HK 01").locator(".delay").click()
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
        # the node selected last (US 03) is the exit the dashboard shows: looked up again on a switch
        tab("仪表盘")
        check(wait_for(lambda: page.locator(".status-big", has_text="203.0.113.3").count() > 0), "dashboard: exit IP follows the selected node (looked up again)")
        check(page.locator(".status-meta .meta-value", has_text="Example Net US 03").count() > 0, "dashboard: organisation of the selected node")
        # the node fails: the reason is shown, not a dash; retry works once it is back
        flag("exitip.down")
        page.locator(".seg", has_text="全局").click()
        check(wait_for(lambda: page.locator(".status-ip-error", has_text="HTTP 502").count() > 0, 15), "dashboard: exit lookup failure shows the core's answer")
        check(page.locator(".status-big", has_text="查询失败").count() > 0, "dashboard: failed lookup says so instead of a dash")
        shot("02d-exitip-error")
        flag("exitip.down", False)
        page.locator(".status-ip-error .op-retry").click()
        check(wait_for(lambda: page.locator(".status-big", has_text="203.0.113.3").count() > 0, 15), "dashboard: exit lookup retry")
        page.locator(".seg", has_text="规则").click()
        check(wait_for(lambda: ctl(lambda c: c.get("m") == "PATCH" and (c.get("b") or {}).get("mode") == "rule")), "mode: back to rule after the exit tests")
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
        shot("09-rules")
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
        page.locator(".btn", has_text="全部更新").click()
        check(banner("已更新: Country.mmdb GeoSite.dat，核心已重载"), "resources: geo update (geo_update, concordd geo: newer databases)")
        check(wait_for(lambda: calls_has("service reload")), "resources: core reloaded after the geo update")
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

        open_tool("网络")
        shot("15-network")
        n0 = read(CALLS).count("ebpf up")
        toggle("网络", "代理热点 / USB 共享", "PROXY_HOTSPOT")
        check(read(CALLS).count("ebpf up") > n0, "settings: data plane re-applied after a dp key")
        text_setting("网络", "共享网卡", "HOTSPOT_IFACES", "ap+ rndis+")
        toggle("网络", "IPv6 透明代理", "IPV6_TPROXY")
        check(calls_has("service restart"), "settings: IPV6_TPROXY restarts the core")
        # fake IPv6 off: the priority tile is there but disabled, no status block
        if ini("IPV6_FAKE") != "1":
            check("disabled" in (row("IPv6 优先级").get_attribute("class") or ""), "fake6: IPv6 优先级 disabled while 虚拟 IPv6 is off")
            check(page.locator(".group-title, .section-title", has_text="虚拟 IPv6 状态").count() == 0 and page.locator("text=虚拟 IPv6 状态").count() == 0, "fake6: no status block while off")
        # what the core's data plane would have applied (status API fake6 reads these files)
        os.makedirs(os.path.join(DATA, "run/kited"), exist_ok=True)
        with open(os.path.join(DATA, "run/kited/state.json"), "w") as f:
            json.dump({"pid": os.getpid(), "pin_dir": "/nonexistent", "fake6": {"ifname": "concord6", "ifindex": 90, "addr": "fd00:c0c0::1", "link_created": True, "tables": [1020], "metric": 4096, "nets": ["1020 (wlan0)"]}}, f)
        with open(os.path.join(DATA, "run/ebpf.features"), "w") as f:
            f.write("v6=active\nfake6=active\n")
        with open(os.path.join(DATA, "run/ebpf.probe.json"), "w") as f:
            f.write('{"checks":[{"name":"dummy_link","ok":true,"critical":false}],"ok":true}\n')
        toggle("网络", "虚拟 IPv6", "IPV6_FAKE")
        if ini("IPV6_FAKE") == "1":
            check(wait_for(lambda: page.locator("text=虚拟 IPv6 状态").count() > 0, 10), "fake6: status block shown when 虚拟 IPv6 is on")
            check(page.locator(".row", has_text="当前假地址").locator("text=fd00:c0c0::1").count() > 0, "fake6: current fake address shown")
            check(page.locator("text=1020 (wlan0)").count() > 0, "fake6: networks with the fake default route shown")
            check(page.locator(".row", has_text="内核支持 dummy 网卡").locator("text=支持").count() > 0, "fake6: dummy link support shown")
            check(page.locator(".row", has_text="状态").locator("text=已生效").count() > 0, "fake6: feature state shown")
            n0 = read(CALLS).count("ebpf up")
            row("IPv6 优先级").click()
            page.locator(".sheet .row", has_text="优先 IPv6").first.click()
            check(wait_for(lambda: ini("FAKE6_PREFER") == "ipv6"), "settings: 网络 / IPv6 优先级 -> 优先 IPv6 (FAKE6_PREFER=ipv6)")
            idle()
            check(read(CALLS).count("ebpf up") > n0, "fake6: changing the priority re-applies the data plane")
            check(wait_for(lambda: page.locator(".row", has_text="当前假地址").locator("text=重新应用后生效").count() > 0, 10), "fake6: pending address change shown (settings vs applied)")
            shot("15b-network-fake6")
            row("IPv6 优先级").click()
            page.locator(".sheet .row", has_text="优先 IPv4").first.click()
            check(wait_for(lambda: ini("FAKE6_PREFER") == "ipv4"), "settings: 网络 / IPv6 优先级 -> 优先 IPv4（推荐） (FAKE6_PREFER=ipv4)")
            idle()
        # eBPF CN direct (EBPF_DIRECT_CN 0 off / 1 strict / 2 loose): the three-way choice, what the
        # last generation decided with its reason (status API cnDirect reads run/cn_direct.json)
        # and, in loose mode, the overridden rules and the global-mode note
        cn_file = os.path.join(DATA, "run/cn_direct.json")
        check(row("国内 IP 直连").count() > 0, "cn-direct: choice on 网络")
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "strict", "active": False, "gateOk": False, "reason": "第 2 条规则「DOMAIN-SUFFIX,google.com,PROXY」（域名类规则）在 GEOIP,CN,DIRECT 之前，可能把国内 IP 分到代理，国内直连不开启", "index": 2, "rule": "DOMAIN-SUFFIX,google.com,PROXY", "warnings": []}, f, ensure_ascii=False)
        def cn_pick(label, value):
            row("国内 IP 直连").click()
            page.locator(".sheet .row", has_text=label).first.click()
            check(wait_for(lambda: ini("EBPF_DIRECT_CN") == value), f"settings: 网络 / 国内 IP 直连 -> {label} (EBPF_DIRECT_CN={value})")
            idle()
        n0 = read(CALLS).count("service apply")
        cn_pick("严格", "1")
        check(read(CALLS).count("service apply") > n0, "cn-direct: switching it re-generates the profile")
        check(wait_for(lambda: page.locator(".row", has_text="未生效").locator("text=/第 2 条规则/").count() > 0, 10), "cn-direct: reason with the rule shown (status cnDirect)")
        check(page.locator("text=全局模式下国内 IP 仍直连").count() == 0, "cn-direct: no global-mode note in strict mode")
        shot("15c-network-cn-direct")
        # loose: always active, the rules it overrides listed, global mode does not stop it
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "loose", "active": True, "gateOk": False, "reason": "第 2 条规则「DOMAIN-SUFFIX,google.com,PROXY」（域名类规则）在 GEOIP,CN,DIRECT 之前，可能把国内 IP 分到代理，国内直连不开启", "index": 2, "rule": "DOMAIN-SUFFIX,google.com,PROXY", "warnings": ["第 2 条规则「DOMAIN-SUFFIX,google.com,PROXY」（域名类规则）：对国内 IP 不再生效，国内 IP 直接直连"]}, f, ensure_ascii=False)
        n0 = read(CALLS).count("service apply")
        cn_pick("宽松", "2")
        check(read(CALLS).count("service apply") > n0, "cn-direct: loose re-generates the profile")
        check(wait_for(lambda: page.locator(".row", has_text="已生效（宽松）").count() > 0, 10), "cn-direct: loose shown as active")
        check(page.locator("text=全局模式下国内 IP 仍直连").count() > 0, "cn-direct: loose says global mode still sends CN IPs direct")
        check(page.locator(".row", has_text="被覆盖的规则（1）").locator("text=/DOMAIN-SUFFIX,google.com,PROXY/").count() > 0, "cn-direct: loose lists the overridden rule (status cnDirect warnings)")
        shot("15d-network-cn-loose")
        # the title counts rules, not lines: the mode note is no rule, 「另有 K 条」 adds K (P3)
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "loose", "active": True, "gateOk": False, "reason": "", "index": 2, "rule": "DOMAIN-SUFFIX,google.com,PROXY", "warnings": ["配置是 global 模式：国内 IP 仍在 eBPF 层直连，不按这个模式走核心", "第 2 条规则「DOMAIN-SUFFIX,google.com,PROXY」（域名类规则）：对国内 IP 不再生效，国内 IP 直接直连", "第 3 条规则「DOMAIN-SUFFIX,youtube.com,PROXY」（域名类规则）：对国内 IP 不再生效，国内 IP 直接直连", "另有 3 条规则同样对国内 IP 不再生效"]}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".row", has_text="被覆盖的规则（5）").count() > 0, 10), "cn-direct: loose counts the overridden rules, not the warning lines")
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "loose", "active": True, "gateOk": True, "reason": "", "index": 0, "rule": "", "warnings": ["配置是 global 模式：国内 IP 仍在 eBPF 层直连，不按这个模式走核心"]}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".row", has_text="注意事项（1）").count() > 0, 10), "cn-direct: loose notes without rules are not counted as rules")
        cn_pick("关闭", "0")
        check(wait_for(lambda: page.locator(".row", has_text="已关闭，重新生成配置后生效").count() > 0, 10), "cn-direct: pending change shown (settings vs last generation)")
        check(page.locator("text=被覆盖的规则").count() == 0, "cn-direct: no overridden rules once off")
        # process rules handed to the core by uid (#31 cnx: cnDirect uidRules / excludeUids)
        with open(cn_file, "w") as f:
            json.dump({"enabled": True, "mode": "strict", "active": True, "gateOk": True, "reason": "", "index": 0, "rule": "", "warnings": [], "uidRules": [{"index": 1, "rule": "PROCESS-NAME,com.example.vpn,前置节点"}], "excludeUids": 2}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".row", has_text="按应用交给核心的规则（1 条，2 个 uid）").locator("text=/com.example.vpn/").count() > 0, 10), "cn-direct: uid-covered process rules listed (status cnDirect uidRules)")
        # EBPF_LOCAL_PLANE: the choice is on 网络 (tc by default)
        check(row("本机接管方式").count() > 0 and ini("EBPF_LOCAL_PLANE") == "tc", "local-plane: choice on 网络, tc by default")
        # Wi-Fi auto direct (WIFI_DIRECT_SSIDS): the list (saved without regenerating anything, the
        # daemon reads it) and what its last pass saw and did (status API wifiDirect reads
        # run/wifi_direct.json)
        check(row("Wi-Fi 名称").count() > 0, "wifi-direct: list on 网络")
        with open(os.path.join(DATA, "run/wifi_direct.json"), "w") as f:
            json.dump({"active": True, "prevMode": "rule", "manual": False, "wifi": True, "iface": "wlan0", "ssid": "家里", "source": "nl80211", "note": "", "checked": 1798454101, "last": "direct", "lastAt": 1798454101, "error": ""}, f, ensure_ascii=False)
        n0 = read(CALLS).count("service apply")
        text_setting("网络", "Wi-Fi 名称", "WIFI_DIRECT_SSIDS", "Home 家里")
        check(read(CALLS).count("service apply") == n0, "wifi-direct: saving the list regenerates nothing")
        # findings F2-3: a name with spaces between single quotes, its spaces kept as they are
        text_setting("网络", "Wi-Fi 名称", "WIFI_DIRECT_SSIDS", "Home 'My  Cafe 5G' 家里")
        row("Wi-Fi 名称").click()
        page.locator(".dialog input, .dialog textarea").first.fill("Home 'My Cafe")
        check(wait_for(lambda: page.locator(".dialog", has_text="单引号没有闭合").count() > 0, 5) and page.locator(".dialog .btn", has_text="确定").is_disabled(), "wifi-direct: a quote left open is refused")
        page.locator(".dialog .btn", has_text="取消").click()
        idle()
        check(ini("WIFI_DIRECT_SSIDS") == "Home 'My  Cafe 5G' 家里", "wifi-direct: refused value not saved")
        check(wait_for(lambda: page.locator(".row", has_text="已自动切到直连").locator("text=/家里/").count() > 0, 10), "wifi-direct: switched state with the Wi-Fi shown (status wifiDirect)")
        shot("15e-network-wifi-direct")
        with open(os.path.join(DATA, "run/wifi_direct.json"), "w") as f:
            json.dump({"active": False, "manual": False, "wifi": True, "iface": "wlan0", "ssid": "", "note": "系统隐藏了 Wi-Fi 名称（<unknown ssid>）：请打开系统定位", "checked": 1798454101}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".row", has_text="请打开系统定位").count() > 0, 10), "wifi-direct: hidden SSID reason shown (Android 10+ location)")
        text_setting("网络", "Wi-Fi 名称", "WIFI_DIRECT_SSIDS", "")
        check(wait_for(lambda: page.locator(".row", has_text="未开启").count() > 0, 10), "wifi-direct: off when the list is empty")
        os.remove(os.path.join(DATA, "run/wifi_direct.json"))
        toggle("网络", "阻止 IPv6", "BLOCK_IPV6")
        text_setting("网络", "上游 DNS 地址", "DNS_UPSTREAMS", "223.5.5.5 1.12.12.12")
        back()
        open_tool("DNS")
        toggle("DNS", "接管 DNS", "DNS_HIJACK")
        toggle("DNS", "使用订阅的 DNS", "SUB_DNS")
        shot("16-dns")
        back()
        open_tool("覆写")
        shot("17-override")
        row("日志等级").click()
        page.locator(".sheet .row", has_text="debug").click()
        check(wait_for(lambda: "LOG_LEVEL=debug" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / 日志等级 (options LOG_LEVEL)")
        idle()
        row("IPv6").click()
        check(wait_for(lambda: "IPV6=1" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / IPv6 (options IPV6)")
        idle()
        row("域名嗅探").click()
        check(wait_for(lambda: "SNIFFER=0" in read(os.path.join(DATA, "override/options"))), "settings: 覆写 / 域名嗅探 (options SNIFFER)")
        idle()
        check("LOG_LEVEL=debug" in read(os.path.join(DATA, "override/options")), "settings: options keep the other values")
        toggle("覆写", "健康检查优化", "HEALTH_TUNE")
        text_setting("覆写", "最短检查间隔", "HEALTH_MIN_INTERVAL", "3600")
        toggle("覆写", "保活优化", "KEEPALIVE_TUNE")
        toggle("覆写", "跳过无效节点", "SKIP_BAD_NODES")
        back()
        open_tool("常规")
        shot("18-general")
        toggle("常规", "开机自启", "AUTO_START")
        toggle("常规", "面板后台开机自启", "WEB_AUTO_START")
        toggle("常规", "核心守护", "WATCHDOG")
        text_setting("常规", "User-Agent", "SUB_UA", "clash.meta e2e")
        toggle("常规", "校验证书", "SUB_TLS_VERIFY")
        back()
        open_tool("更新")
        toggle("更新", "自动更新订阅", "SUB_AUTO_UPDATE")
        toggle("更新", "自动更新 Geo 数据", "GEO_AUTO_UPDATE")
        text_setting("更新", "Geo 更新间隔", "GEO_UPDATE_HOURS", "48")
        page.locator(".btn", has_text="检查更新").click()
        check(wait_for(lambda: page.locator(".row", has_text="可更新").count() > 0), "update: check (update op=check)")
        # the core ships with the module: no upgrade button on its row, the section says so
        check(page.locator(".row", has_text="核心").locator(".btn", has_text="升级").count() == 0, "update: no core upgrade button (the core ships with the module)")
        check(page.locator(".section-footer", has_text="核心随模块发布").count() > 0, "update: the section says the core comes with the module")
        page.locator(".row", has_text="模块").locator(".btn", has_text="升级").click()
        page.locator(".dialog .btn", has_text="升级").click()
        check(wait_for(lambda: calls_has("ksud module install")), "update: module upgrade (update op=module) installs the verified zip")
        check(calls_has("curl https://x.invalid/m.zip.sha256"), "update: module upgrade fetched the zip's sha256")
        check(banner("重启手机后生效"), "update: module upgrade says a reboot applies it")
        idle()
        shot("19-update")
        back()

        # the settings API agrees with settings.ini (nothing sent that it would refuse)
        s = page.evaluate("fetch('/cgi-bin/api?a=settings',{headers:{'X-Token':localStorage.getItem('concord/token')}}).then(r=>r.json())")
        check(s["editable"]["SUB_UA"] == "clash.meta e2e" and s["editable"]["GEO_UPDATE_HOURS"] == "48", "settings: GET settings returns the saved values")
        check(not re.search(r"^DATAPLANE=", read(os.path.join(DATA, "settings.ini")), re.M), "settings: no DATAPLANE written")

        # ------------------------------------------------------------ access control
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
        check(wait_for(lambda: page.locator("img.app-icon[src^='blob:']").count() >= 2), "access: app icons read from the APKs (appicon, no BB, no cache)")
        row("显示系统应用").click()  # com.android.settings: framework icon only -> placeholder
        check(wait_for(lambda: page.evaluate("""() => { const r = [...document.querySelectorAll('.row')].filter(x => x.querySelector('.checkbox'));
            return r.length >= 3 && r.every(x => { const i = x.querySelector('img.app-icon'); const s = i && getComputedStyle(i);
              return i && i.getAttribute('src') && s.visibility !== 'hidden' && s.display !== 'none' && i.complete && i.naturalWidth > 0 }) }""")), "access: every row has a visible icon or the placeholder")
        check(page.locator(".row-title", has_text="聊天").count() > 0, "access: app label from the APK shown (聊天)")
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
        page.locator(".power").click()
        check(banner("已停止", 15000), "hung: pause works while a diagnosis hangs")
        check(read(CALLS).count("service stop") > n, "hung: service stop really ran")
        check(wait_for(lambda: page.locator(".status-card >> text=未运行").count() > 0), "hung: status refreshed from the module")
        page.locator(".power").click()
        check(banner("已启动", 15000), "hung: start works while a diagnosis hangs")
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
        check(wait_for(lambda: page.locator(".row", has_text="核心").locator("text=秒内没有完成").count() > 0, 20), "hung: update check rows say they did not finish in time")
        check(page.locator(".row", has_text="模块").locator("text=秒内没有完成").count() > 0, "hung: module row has its own reason")
        flag("check.hang", False)
        page.locator(".btn", has_text="重试").first.click()
        check(wait_for(lambda: page.locator(".row", has_text="可更新").count() > 0, 15), "update: retry after the error works")
        # both parts fail: each row shows its host and curl's reason (none left empty)
        flag("check.fail")
        page.locator(".btn", has_text=re.compile("检查更新|重试")).first.click()
        check(wait_for(lambda: page.locator(".row", has_text="模块").locator("text=curl 28").count() > 0, 15), "update: failed module part shows curl's reason")
        check(page.locator(".row", has_text="核心").locator("text=api.github.com").count() > 0, "update: failed core part names its host")
        shot("19b-update-failed")
        flag("check.fail", False)
        # only the core part fails: the module row shows its version, the core row its own reason
        flag("check.partial")
        page.locator(".btn", has_text="重试").first.click()
        check(wait_for(lambda: page.locator(".row", has_text="模块").locator("text=可更新").count() > 0, 15), "update: module part still shown when the core part fails")
        check(page.locator(".row", has_text="核心").locator("text=curl 28").count() > 0, "update: core part's own error with curl's reason")
        flag("check.partial", False)
        # the switch for updates through the core is on this page
        check(page.locator(".row", has_text="检查更新 / 升级经核心").count() > 0, "update: via-core switch shown")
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
        # findings F2-5: the 出站模式 card says when the direct mode was set by Wi-Fi auto direct
        # (status wifiDirect from run/wifi_direct.json) and when a manual choice paused it
        with open(os.path.join(DATA, "run/wifi_direct.json"), "w") as f:
            json.dump({"active": True, "prevMode": "global", "manual": False, "wifi": True, "iface": "wlan0", "ssid": "家里", "source": "nl80211", "note": "", "checked": 1798454101, "last": "direct", "lastAt": 1798454101, "error": ""}, f, ensure_ascii=False)
        page.locator(".mode-card .seg", has_text="直连").click()
        check(wait_for(lambda: page.locator(".mode-card .mode-note", has_text="Wi-Fi 自动直连").locator("text=/家里.*全局/").count() > 0, 15), "mode: card names Wi-Fi auto direct as the source of direct (F2-5)")
        shot("02d-mode-wifi-direct")
        page.locator(".mode-card .seg", has_text="规则").click()
        check(wait_for(lambda: page.locator(".mode-card .mode-note").count() == 0, 10), "mode: no source note while the mode is not the automatic direct")
        with open(os.path.join(DATA, "run/wifi_direct.json"), "w") as f:
            json.dump({"active": False, "prevMode": "", "manual": True, "ssidFor": "家里", "wifi": True, "iface": "wlan0", "ssid": "家里", "source": "nl80211", "note": "", "checked": 1798454101, "last": "direct", "lastAt": 1798454101, "error": ""}, f, ensure_ascii=False)
        check(wait_for(lambda: page.locator(".mode-card .mode-note", has_text="已手动选择").count() > 0, 15), "mode: card says a manual choice paused Wi-Fi auto direct")
        os.remove(os.path.join(DATA, "run/wifi_direct.json"))
        check(wait_for(lambda: page.locator(".mode-card .mode-note").count() == 0, 15), "mode: no note without Wi-Fi auto direct")
        open_tool("模块日志")
        check(wait_for(lambda: page.locator(".pre", has_text="module started").count() > 0), "module logs: service log")
        page.locator(".seg", has_text="核心").click()
        check(wait_for(lambda: page.locator(".pre", has_text="core line 1").count() > 0), "module logs: core log file")
        page.locator(".seg", has_text="面板").click()
        page.wait_for_timeout(600)
        back()
        open_tool("关于")
        page.wait_for_selector("text=TPROXY_PORT")
        shot("22-about")
        n = read(CALLS).count("service restart")
        row("重启核心").click()
        check(wait_for(lambda: read(CALLS).count("service restart") > n), "about: restart core (core op=restart)")
        idle()
        row("重新生成并应用配置").click()
        check(wait_for(lambda: page.locator(".banner", has_text="热重载").count() > 0), "about: apply (apply)")
        idle()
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
        check(expected["wrong-token"] == 1, "network: exactly one 401 (the wrong password)")
        check(sorted(expected["504"]) == ["core", "diag"], f"network: the provoked time limit answers only ({expected['504']})")
        check(expected.get("ebpf-404", 0) >= 1, f"network: strict + global asked the core's GET /ebpf ({expected.get('ebpf-404', 0)} x 404 from the mock)")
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
