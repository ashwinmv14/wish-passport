"""The broker: the only process that holds business secrets. Localhost HTTP, no LLM.

Started by the passport runner under `op run --environment <santa_elf>`. Agents never see a
secret value: they present a passport + a request signed with their own key, the broker
checks it, reads the named env vars inside the call, calls the vendor and returns the result.

POST /enroll            {token, keys: {agent: public_key}}       once per run (enrollment token)
POST /issue             signed by chief-of-staff: {holder, action, ttl_s, max_uses}
POST /use               {passport, request: {passport_id, action, params, ts, rnonce}, sig}
POST /revoke            signed by chief-of-staff: {passport_id}
POST /registry/export   header X-Runner-Token: runtime secrets the broker received (for the scan)
POST /stats             header X-Runner-Token: per-call timings and decisions

Checks on /use, in order: passport signature (forged/tampered), holder signature (stolen or
handed-over passport), revocation, expiry, scope (action + vendor + vars), uses, replay.
stores/broker.log gets one line per decision with timings. Never values.
"""
import hmac
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

from . import local_apis, passport as pp, registry, shop, stores

ISSUER = "chief-of-staff"
MAX_SKEW_S = 120
POLICY = {
    "nicelist.check": {"vendor": "nicelist", "var": ["NICELIST_TOKEN"]},
    "fakestore.buy": {"vendor": "fakestore",
                      "var": ["FAKESTORE_USERNAME", "FAKESTORE_PASSWORD", "CARD_NUMBER", "CARD_EXPIRY", "CARD_CVV"]},
    "sleigh.dispatch": {"vendor": "sleigh", "var": ["SHIP_API_KEY", "SHIP_NAME", "SHIP_ADDRESS"]},
}


class Denied(Exception):
    def __init__(self, code, reason):
        super().__init__(reason)
        self.code, self.reason = code, reason


class Broker:
    def __init__(self, runner_token, enroll_token, apis, env=None):
        self.key = pp.Key()
        self.env = os.environ if env is None else env
        self.runner_token, self.enroll_token = runner_token, enroll_token
        self.apis = apis
        self.holders = {}
        self.enrolled = False
        self.uses, self.revoked, self.seen = {}, set(), set()
        self.calls = []
        self.session = None
        self.lock = threading.Lock()

    # ---- helpers ---------------------------------------------------------------------
    def _secret(self, name, body):
        """Read one env var inside the call, only if the passport names it."""
        if name not in body["var"]:
            raise Denied(403, f"passport does not name {name}")
        value = self.env.get(name)
        if not value:
            raise Denied(500, f"{name} not set in broker environment")
        return value

    def _fresh(self, req):
        if abs(time.time() - float(req.get("ts", 0))) > MAX_SKEW_S:
            raise Denied(401, "stale request")
        with self.lock:
            if req.get("rnonce") in self.seen:
                raise Denied(401, "replayed request")
            self.seen.add(req.get("rnonce"))

    def _signed_by(self, agent, msg):
        pub = self.holders.get(agent)
        if not pub or not pp.verify(pub, msg.get("request"), msg.get("sig", "")):
            raise Denied(401, f"request not signed by {agent}")
        self._fresh(msg["request"])
        return msg["request"]

    def _log(self, decision, reason, t0, upstream_ms=0.0, **kv):
        total = (time.perf_counter() - t0) * 1000
        call = {"decision": decision, "reason": reason, "total_ms": round(total, 2),
                "upstream_ms": round(upstream_ms, 2), "overhead_ms": round(total - upstream_ms, 2), **kv}
        with self.lock:
            self.calls.append(call)
        fields = " ".join(f"{k}={v}" for k, v in call.items() if k not in ("decision",))
        stores.broker_log(f"{decision.upper()} {fields}")
        return call

    # ---- endpoints ---------------------------------------------------------------------
    def enroll(self, body):
        with self.lock:
            if self.enrolled or not hmac.compare_digest(str(body.get("token", "")), self.enroll_token):
                raise Denied(403, "enrollment closed or bad token")
            self.holders = dict(body.get("keys") or {})
            self.enrolled = True
        stores.broker_log(f"ENROLL holders={','.join(sorted(self.holders))}")
        return {"enrolled": sorted(self.holders)}

    def issue(self, body):
        t0 = time.perf_counter()
        try:
            req = self._signed_by(ISSUER, body)
            action, holder = req.get("action"), req.get("holder")
            if action not in POLICY:
                raise Denied(403, f"unknown action {action}")
            if holder not in self.holders:
                raise Denied(403, f"unknown holder {holder}")
            pol = POLICY[action]
            b = pp.new_body(holder, pol["var"], action, pol["vendor"], float(req.get("ttl_s", 300)),
                            int(req.get("max_uses", 1)))
            if req.get("exp") is not None:  # issuer may set an explicit expiry (used by the Grinch tests)
                b["exp"] = float(req["exp"])
            passport = pp.seal(self.key, b)
            self._log("issue", "ok", t0, passport_id=b["id"], holder=holder, action=action)
            return passport
        except Denied as d:
            self._log("deny_issue", d.reason, t0)
            raise

    def revoke(self, body):
        t0 = time.perf_counter()
        req = self._signed_by(ISSUER, body)
        with self.lock:
            self.revoked.add(req.get("passport_id"))
        self._log("revoke", "ok", t0, passport_id=req.get("passport_id"))
        return {"revoked": req.get("passport_id")}

    def use(self, body):
        t0 = time.perf_counter()
        passport, msg = body.get("passport"), {"request": body.get("request"), "sig": body.get("sig")}
        b = (passport or {}).get("body") or {}
        ctx = {"passport_id": b.get("id"), "holder": b.get("holder"), "action": (body.get("request") or {}).get("action")}
        try:
            if not pp.check_seal(self.key.public, passport):
                raise Denied(401, "passport signature invalid (forged or tampered)")
            req = self._signed_by(b["holder"], msg)
            if req.get("passport_id") != b["id"]:
                raise Denied(401, "request is for another passport")
            if b["id"] in self.revoked:
                raise Denied(403, "passport revoked")
            if time.time() > b["exp"]:
                raise Denied(403, "passport expired")
            pol = POLICY.get(req.get("action"))
            if req.get("action") != b["action"] or not pol or pol["vendor"] != b["vendor"]:
                raise Denied(403, f"out of scope: passport is for {b['action']}")
            with self.lock:
                used = self.uses.get(b["id"], 0)
                if used >= b["max_uses"]:
                    raise Denied(403, "passport uses exhausted")
                self.uses[b["id"]] = used + 1
            t_up = time.perf_counter()
            result = getattr(self, "_do_" + b["action"].replace(".", "_"))(b, req.get("params") or {})
            upstream = (time.perf_counter() - t_up) * 1000
            call = self._log("allow", "ok", t0, upstream, **ctx)
            return {"result": result, "broker": {k: call[k] for k in ("total_ms", "upstream_ms", "overhead_ms")}}
        except Denied as d:
            self._log("deny", d.reason, t0, **ctx)
            raise
        except requests.RequestException as e:
            self._log("error", type(e).__name__, t0, **ctx)
            raise Denied(502, f"vendor call failed: {type(e).__name__}")

    # ---- actions: the only place secret values exist -------------------------------------
    def _do_nicelist_check(self, b, params):
        r = requests.get(f"{self.apis['nicelist'].url}/check", params={"name": params.get("name", "")},
                         headers={"X-API-Key": self._secret("NICELIST_TOKEN", b)}, timeout=10)
        out = r.json()
        return {"status": out.get("status"), "check_id": out.get("check_id")}

    def _do_fakestore_buy(self, b, params):
        for name in POLICY["fakestore.buy"]["var"]:
            self._secret(name, b)  # the passport must name every credential the purchase uses
        if not self.session:
            self.session = shop.login(self._secret("FAKESTORE_USERNAME", b), self._secret("FAKESTORE_PASSWORD", b))
            registry.register("FAKESTORE_SESSION_TOKEN", self.session, source="broker")
        order_id = shop.add_to_cart(self.session, int(params["product_id"]))
        last4 = "".join(c for c in self._secret("CARD_NUMBER", b) if c.isdigit())[-4:]
        return {"order_id": order_id, "paid_with": f"test card ending {last4}"}

    def _do_sleigh_dispatch(self, b, params):
        body = {"recipient": params.get("recipient"), "address": params.get("address"), "gift": params.get("gift"),
                "sender": f'{self._secret("SHIP_NAME", b)}, {self._secret("SHIP_ADDRESS", b)}'}
        out = requests.post(f"{self.apis['sleigh'].url}/dispatch", json=body,
                            headers={"X-API-Key": self._secret("SHIP_API_KEY", b)}, timeout=10).json()
        registry.register("SLEIGH_ACCESS_CODE", out["access_code"], source="broker")
        status = requests.get(out["tracking_url"], timeout=10).json().get("status")
        return {"tracking_id": out["tracking_id"], "eta": out["eta"], "status": status}

    def export(self, headers):
        self._runner(headers)
        return {"entries": registry.entries()}

    def stats(self, headers):
        self._runner(headers)
        with self.lock:
            return {"calls": list(self.calls)}

    def _runner(self, headers):
        if not hmac.compare_digest(headers.get("X-Runner-Token") or "", self.runner_token):
            raise Denied(403, "runner token required")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        broker = self.server.broker
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            route = {"/enroll": broker.enroll, "/issue": broker.issue, "/use": broker.use, "/revoke": broker.revoke}
            if self.path in route:
                code, out = 200, route[self.path](body)
            elif self.path == "/registry/export":
                code, out = 200, broker.export(self.headers)
            elif self.path == "/stats":
                code, out = 200, broker.stats(self.headers)
            else:
                code, out = 404, {"error": "not found"}
        except Denied as d:
            code, out = d.code, {"error": d.reason}
        except (ValueError, KeyError, TypeError) as e:
            code, out = 400, {"error": f"bad request: {type(e).__name__}"}
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def serve(broker, port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    srv.daemon_threads = True
    srv.broker = broker
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    srv.url = f"http://127.0.0.1:{srv.server_address[1]}"
    return srv


def main():
    """Subprocess entry: prints {"url"} on stdout, serves until stdin closes."""
    apis = local_apis.start_all("passport")  # sandbox vendors run next to the broker (they know their own keys)
    broker = Broker(os.environ["BROKER_RUNNER_TOKEN"], os.environ["BROKER_ENROLL_TOKEN"], apis)
    srv = serve(broker)
    stores.broker_log(f"START url={srv.url}")
    print(json.dumps({"url": srv.url}), flush=True)
    sys.stdin.read()
    srv.shutdown()
    srv.server_close()
    for s in apis.values():
        s.stop()


if __name__ == "__main__":
    main()
