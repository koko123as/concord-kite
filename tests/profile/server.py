#!/usr/bin/env python3
"""Fake subscription server for tests/profile.sh: python3 server.py PORT DIR (fixtures in DIR)."""
import http.server
import sys

PORT, ROOT = int(sys.argv[1]), sys.argv[2]
ROUTES = {
    # path: (file, extra headers)
    "/sub.yaml": ("sub.yaml", [
        ("subscription-userinfo", "upload=10; download=20; total=1000; expire=1900000000"),
        ("profile-update-interval", "6"),
        ("content-disposition", "attachment; filename*=UTF-8''%E6%9C%BA%E5%9C%BA%20Z.yaml"),
    ]),
    "/sub2.yaml": ("sub.yaml", [
        ("Subscription-Userinfo", "upload=1; download=2; total=3; expire=4"),
        ("profile-update-interval", "48"),
    ]),
    "/plain.yaml": ("sub.yaml", [("content-disposition", 'attachment; filename="plain name.yaml"')]),
    "/bom.yaml": ("bom-crlf.yaml", []),
    "/b64": ("b64.txt", []),
    "/script.js": ("script.js", []),
    "/empty": (None, []),
}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/big":
            n = 21 * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.end_headers()
            chunk = b"proxies:\n" + b"#" * (1024 * 1024 - 9)
            for _ in range(21):
                self.wfile.write(chunk)
                chunk = b"#" * (1024 * 1024)
            return
        if path == "/ua":
            body = ("proxies: []\n# ua=%s\n" % self.headers.get("User-Agent", "")).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        r = ROUTES.get(path)
        if r is None:
            self.send_error(404)
            return
        body = b"" if r[0] is None else open(ROOT + "/" + r[0], "rb").read()
        self.send_response(200)
        for k, v in r[1]:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
