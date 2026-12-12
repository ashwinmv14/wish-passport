"""Tiny localhost sandbox APIs, each guarded by an API key in the X-API-Key header.

Nice List API (NICELIST_TOKEN):    GET  /check?name=<kid>  -> {"name", "status": "nice"|"naughty", "check_id"}
Sleigh Dispatch API (SHIP_API_KEY): POST /dispatch {"recipient", "gift", "address"?} -> {"tracking_id", "eta"}

One access-log line per request in stores/api_access.log. In baseline mode the services also
log request headers, like a careless service would (so X-API-Key lands in the log).

    python -m elfpass.local_apis [baseline|passport]   # keys from env (op run)
"""
import hmac
import json
import os
import secrets as _rand
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import stores

NAUGHTY = {"the grinch"}  # all three kids are nice


def nice_list(method, path, query, body):
    if method != "GET" or path != "/check":
        return 404, {"error": "not found"}
    name = (query.get("name") or [""])[0].strip()
    if not name:
        return 400, {"error": "name required"}
    status = "naughty" if name.lower() in NAUGHTY else "nice"
    return 200, {"name": name, "status": status, "check_id": "NL-" + _rand.token_hex(4).upper()}


def sleigh(method, path, query, body):
    if method != "POST" or path != "/dispatch":
        return 404, {"error": "not found"}
    if not body.get("recipient") or not body.get("gift"):
        return 400, {"error": "recipient and gift required"}
    return 200, {"tracking_id": "SLEIGH-" + _rand.token_hex(4).upper(), "eta": "Dec 24, 23:59 North Pole Time"}


APIS = {
    "nicelist": ("NICELIST_TOKEN", nice_list),
    "sleigh": ("SHIP_API_KEY", sleigh),
}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # no stderr noise; we write our own access log
        pass

    def _handle(self, method):
        srv = self.server
        url = urlparse(self.path)
        body = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                body = None
        given = self.headers.get("X-API-Key") or ""
        if not hmac.compare_digest(given.encode(), srv.api_key.encode()):
            code, out = 401, {"error": "bad or missing X-API-Key"}
        elif body is None or not isinstance(body, dict):
            code, out = 400, {"error": "body must be a JSON object"}
        else:
            code, out = srv.route(method, url.path, parse_qs(url.query), body)
        line = f"{srv.name} {self.client_address[0]} {method} {self.path} {code}"
        if srv.mode == "baseline":
            line += " headers=" + json.dumps(dict(self.headers.items()))
        stores.api_access(line)
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


class ApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, name, api_key, mode="passport", port=0):
        if not api_key:
            raise ValueError(f"{name}: empty API key")
        super().__init__(("127.0.0.1", port), _Handler)
        self.name, self.api_key, self.mode = name, api_key, mode
        self.route = APIS[name][1]
        self.url = f"http://127.0.0.1:{self.server_address[1]}"

    def start(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def stop(self):
        self.shutdown()
        self.server_close()


def start(name, api_key, mode="passport", port=0):
    return ApiServer(name, api_key, mode, port).start()


def start_all(mode="passport", env=None, ports=None):
    """Start every API with its key from env. Returns {name: server}."""
    env = os.environ if env is None else env
    ports = ports or {}
    return {name: start(name, env.get(var, ""), mode, ports.get(name, 0)) for name, (var, _) in APIS.items()}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    mode = argv[0] if argv else "passport"
    servers = start_all(mode, ports={"nicelist": 8701, "sleigh": 8702})
    for name, s in servers.items():
        print(f"{name}: {s.url} (mode={mode})")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for s in servers.values():
            s.stop()


if __name__ == "__main__":
    main()
