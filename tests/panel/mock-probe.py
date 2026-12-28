#!/usr/bin/env python3
"""The core's loopback probe listener (concordd gen: `listeners: concord-probe`) for the panel e2e test:
answers concordd's exit-address lookup (concordd exitip.rs) the way the core would route it, i.e.
by the node selected in the mock controller's PROXY group. FLAGS/exitip.down makes the "node" fail.
  mock-probe.py PORT TOKEN CONTROLLER_PORT FLAGS_DIR LOG"""
import base64, json, os, socket, sys, threading, urllib.request

port, token, ctl, flags, logf = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5]
want = "Basic " + base64.b64encode(f"probe:{token}".encode()).decode()
IPS = {"JP-02": "203.0.113.2", "US 03": "203.0.113.3", "HK 01": "203.0.113.1"}


# straight to the mock controller (never through a proxy from the environment)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def selected():
    r = urllib.request.Request(f"http://127.0.0.1:{ctl}/proxies", headers={"Authorization": f"Bearer {token}"})
    with opener.open(r, timeout=3) as f:
        return json.load(f)["proxies"]["PROXY"].get("now", "")


def handle(c):
    try:
        req = c.recv(8192).decode("latin1")
        with open(logf, "a") as f:
            f.write(req.split("\r\n")[0] + "\n")
        if want not in req:
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
        elif os.path.exists(os.path.join(flags, "exitip.down")):
            c.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\n\r\ndial tcp: node unreachable")
        elif req.startswith("GET http://ip-api.com/json/"):
            now = selected()
            body = json.dumps({"status": "success", "country": "日本", "countryCode": "JP", "city": "Tokyo", "org": f"Example Net {now}", "as": "AS64500 X", "query": IPS.get(now, "203.0.113.42")}).encode()
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        else:
            c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    except Exception as e:  # noqa: BLE001
        with open(logf, "a") as f:
            f.write(f"error {e!r}\n")
        try:
            m = f"probe error: {e!r}".encode()
            c.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: %d\r\n\r\n" % len(m) + m)
        except OSError:
            pass
    finally:
        c.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen()
while True:
    conn, _ = s.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
