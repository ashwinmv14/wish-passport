"""A tiny local stand-in for fakestoreapi.com (catalog snapshot, login, carts).
Used by the control run (dummy credentials would be refused by the real store) and by tests."""
import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PRODUCTS = json.loads((pathlib.Path(__file__).parent / "data" / "fakestore_products.json").read_text())
SESSION = "eyJhbGciOiJIUzI1NiJ9.dummy-session-token.sig"


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/products":
            return self._send(200, PRODUCTS)
        self._send(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/auth/login":
            return self._send(200 if body.get("username") and body.get("password") else 401, {"token": SESSION})
        if self.path == "/carts":
            ok = self.headers.get("Authorization") == f"Bearer {SESSION}"
            return self._send(201 if ok else 401, {"id": 11})
        self._send(404, {})


def start():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    return srv
