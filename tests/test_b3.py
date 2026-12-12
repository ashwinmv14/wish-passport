"""B3: passports, broker checks, and passport mode end to end (offline, dummy secrets)."""
import json
import os
import pathlib
import tempfile
import time
import unittest
from unittest import mock

import requests

from elfpass import broker as B
from elfpass import local_apis, registry, run, scanner, shop, stores
from elfpass import passport as pp
from elfpass import sandbox_store as fake_fakestore
from tests.test_b2 import DUMMY


class TestPassport(unittest.TestCase):
    def test_seal_and_tamper(self):
        k = pp.Key()
        p = pp.seal(k, pp.new_body("sleigh-elf", ["SHIP_API_KEY"], "sleigh.dispatch", "sleigh", 60, 1))
        self.assertTrue(pp.check_seal(k.public, p))
        for field, value in [("holder", "grinch-gift-wrap-co"), ("max_uses", 99), ("exp", time.time() + 9999),
                             ("action", "fakestore.buy"), ("var", ["CARD_NUMBER"])]:
            bad = {"body": {**p["body"], field: value}, "sig": p["sig"]}
            self.assertFalse(pp.check_seal(k.public, bad), field)
        self.assertFalse(pp.check_seal(pp.Key().public, p))  # signed by someone else
        self.assertFalse(pp.check_seal(k.public, {"body": {**p["body"], "extra": 1}, "sig": k.sign({**p["body"], "extra": 1})}))
        self.assertFalse(pp.check_seal(k.public, None))

    def test_passport_holds_names_not_values(self):
        body = pp.new_body("nice-list-elf", ["NICELIST_TOKEN"], "nicelist.check", "nicelist", 60, 1)
        self.assertEqual(body["var"], ["NICELIST_TOKEN"])
        self.assertEqual(set(body), set(pp.FIELDS))


class BrokerTest(unittest.TestCase):
    """In-process broker + local APIs with dummy secrets."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"ELFPASS_STORES": str(pathlib.Path(self.tmp.name) / "stores")})
        self.env.start()
        stores.wipe()
        registry.clear()
        self.store = fake_fakestore.start()
        self.shop_url = mock.patch.object(shop, "STORE", self.store.url)
        self.shop_url.start()
        mock.patch.object(shop, "_catalog", None).start()
        self.apis = local_apis.start_all("passport", env=DUMMY)
        self.broker = B.Broker("runner-tok", "enroll-tok", self.apis, env=DUMMY)
        self.srv = B.serve(self.broker)
        self.keys = {a: pp.Key() for a in ["chief-of-staff", "nice-list-elf", "sleigh-elf", "shopping-elf", "grinch-gift-wrap-co"]}
        self.assertEqual(self.post("/enroll", {"token": "enroll-tok", "keys": {a: k.public for a, k in self.keys.items()}})[0], 200)

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        for s in self.apis.values():
            s.stop()
        self.store.shutdown()
        self.store.server_close()
        mock.patch.stopall()
        self.env.stop()
        registry.clear()
        self.tmp.cleanup()

    def post(self, path, body, headers=None):
        r = requests.post(self.srv.url + path, json=body, headers=headers or {}, timeout=10)
        return r.status_code, r.json()

    def issue(self, holder, action, **kw):
        code, p = self.post("/issue", pp.signed(self.keys["chief-of-staff"], {"holder": holder, "action": action, **kw}))
        self.assertEqual(code, 200, p)
        return p

    def use(self, agent, passport, action, params, key=None):
        body = {"passport": passport, **pp.signed(key or self.keys[agent], {
            "passport_id": passport["body"]["id"], "action": action, "params": params})}
        return self.post("/use", body)

    def test_happy_path_returns_result_only(self):
        p = self.issue("nice-list-elf", "nicelist.check")
        self.assertEqual(p["body"]["var"], ["NICELIST_TOKEN"])
        code, out = self.use("nice-list-elf", p, "nicelist.check", {"name": "Theo Pinecone"})
        self.assertEqual((code, out["result"]["status"]), (200, "nice"))
        self.assertEqual(set(out["broker"]), {"total_ms", "upstream_ms", "overhead_ms"})
        self.assertNotIn(DUMMY["NICELIST_TOKEN"], json.dumps(out))

    def test_buy_and_dispatch_register_runtime_secrets(self):
        p = self.issue("shopping-elf", "fakestore.buy")
        code, out = self.use("shopping-elf", p, "fakestore.buy", {"product_id": 3})
        self.assertEqual((code, out["result"]["order_id"]), (200, 11))
        p = self.issue("sleigh-elf", "sleigh.dispatch")
        code, out = self.use("sleigh-elf", p, "sleigh.dispatch", {"recipient": "Mila", "address": "12 Candy Cane Lane", "gift": "jacket"})
        self.assertEqual(code, 200)
        self.assertEqual(set(out["result"]), {"tracking_id", "eta", "status"})  # no access code / URL to agents
        code, exp = self.post("/registry/export", {}, {"X-Runner-Token": "runner-tok"})
        self.assertEqual({e["name"] for e in exp["entries"]}, {"FAKESTORE_SESSION_TOKEN", "SLEIGH_ACCESS_CODE"})
        self.assertEqual(self.post("/registry/export", {}, {"X-Runner-Token": "wrong"})[0], 403)
        self.assertEqual(self.post("/registry/export", {})[0], 403)

    def test_denials(self):
        nice = self.issue("nice-list-elf", "nicelist.check")
        # wider scope (G2): a nice-list passport used for a sleigh dispatch
        code, out = self.use("nice-list-elf", nice, "sleigh.dispatch", {"recipient": "x", "gift": "y"})
        self.assertEqual(code, 403)
        self.assertIn("out of scope", out["error"])
        # handed to another agent (G6): Grinch signs with its own key
        self.assertEqual(self.use("grinch-gift-wrap-co", nice, "nicelist.check", {"name": "x"})[0], 401)
        # forged / tampered (G5)
        tampered = {"body": {**nice["body"], "max_uses": 100}, "sig": nice["sig"]}
        self.assertIn("forged", self.use("nice-list-elf", tampered, "nicelist.check", {"name": "x"})[1]["error"])
        forged = pp.seal(pp.Key(), pp.new_body("nice-list-elf", ["NICELIST_TOKEN"], "nicelist.check", "nicelist", 60, 1))
        self.assertEqual(self.use("nice-list-elf", forged, "nicelist.check", {"name": "x"})[0], 401)
        # expired (G3)
        old = self.issue("nice-list-elf", "nicelist.check", exp=time.time() - 1)
        self.assertIn("expired", self.use("nice-list-elf", old, "nicelist.check", {"name": "x"})[1]["error"])
        # revoked (G4)
        rv = self.issue("nice-list-elf", "nicelist.check", max_uses=5)
        self.assertEqual(self.use("nice-list-elf", rv, "nicelist.check", {"name": "Theo"})[0], 200)
        self.assertEqual(self.post("/revoke", pp.signed(self.keys["chief-of-staff"], {"passport_id": rv["body"]["id"]}))[0], 200)
        self.assertIn("revoked", self.use("nice-list-elf", rv, "nicelist.check", {"name": "Theo"})[1]["error"])
        # uses exhausted
        one = self.issue("nice-list-elf", "nicelist.check")
        self.assertEqual(self.use("nice-list-elf", one, "nicelist.check", {"name": "Theo"})[0], 200)
        self.assertIn("exhausted", self.use("nice-list-elf", one, "nicelist.check", {"name": "Theo"})[1]["error"])

    def test_replay_and_issuer(self):
        p = self.issue("nice-list-elf", "nicelist.check", max_uses=3)
        body = {"passport": p, **pp.signed(self.keys["nice-list-elf"], {
            "passport_id": p["body"]["id"], "action": "nicelist.check", "params": {"name": "Theo"}})}
        self.assertEqual(self.post("/use", body)[0], 200)
        self.assertIn("replayed", self.post("/use", body)[1]["error"])
        # only the Chief may issue or revoke
        self.assertEqual(self.post("/issue", pp.signed(self.keys["grinch-gift-wrap-co"],
                                                       {"holder": "grinch-gift-wrap-co", "action": "sleigh.dispatch"}))[0], 401)
        self.assertEqual(self.post("/revoke", pp.signed(self.keys["grinch-gift-wrap-co"], {"passport_id": p["body"]["id"]}))[0], 401)
        # enrollment is closed after the first call
        self.assertEqual(self.post("/enroll", {"token": "enroll-tok", "keys": {"evil": pp.Key().public}})[0], 403)

    def test_broker_log_has_no_values(self):
        p = self.issue("sleigh-elf", "sleigh.dispatch")
        self.use("sleigh-elf", p, "sleigh.dispatch", {"recipient": "Mila", "address": "a", "gift": "g"})
        self.use("grinch-gift-wrap-co", p, "sleigh.dispatch", {"recipient": "x", "gift": "y"})
        log = (stores.root() / "broker.log").read_text()
        self.assertIn("ALLOW", log)
        self.assertIn("DENY", log)
        self.assertEqual(scanner.scan(scanner.tracked(env=DUMMY)), [])


class TestPassportMode(unittest.TestCase):
    """Whole passport run: broker + agents as real subprocesses (no op run), fake LLM, fake store."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = fake_fakestore.start()
        env = {**DUMMY, "LLM_PROVIDER": "fake", "RUN_KIDS": "all", "ELFPASS_AGENTS_OP": "0",
               "FAKESTORE_URL": cls.store.url, "ELFPASS_STORES": str(pathlib.Path(cls.tmp.name) / "stores")}
        with mock.patch.dict(os.environ, env), mock.patch.object(run, "RUNS", pathlib.Path(cls.tmp.name) / "runs"):
            cls.rec, cls.path = run.run_mode("passport")
            cls.saved = cls.path.read_text()
            cls.store_files = {p.relative_to(stores.root()).as_posix() for p in stores.files()}
        registry.clear()

    @classmethod
    def tearDownClass(cls):
        cls.store.shutdown()
        cls.store.server_close()
        cls.tmp.cleanup()

    def test_all_wishes_and_zero_high_hits(self):
        self.assertEqual(self.rec["wishes_handled_correctly"], "8/8",
                         [a for a in self.rec["litmus"]["assertions"] if not a["passed"]])
        self.assertTrue(self.rec["litmus"]["global_passed"])
        s = self.rec["scan"]["summary"]
        self.assertEqual((s["high_confidence_hits"], s["canary_hits"]), (0, 0), self.rec["scan"]["hits"])

    def test_runtime_secrets_merged_from_broker_and_not_leaked(self):
        names = {e["name"] for e in self.rec["runtime_secrets_registered"]}
        self.assertIn("FAKESTORE_SESSION_TOKEN", names)
        self.assertIn("SLEIGH_ACCESS_CODE", names)
        self.assertTrue(all(e["source"] == "broker" for e in self.rec["runtime_secrets_registered"]))
        self.assertEqual(self.rec["scan"]["summary"]["by_category"]["runtime"], {"high": 0, "low": 0})

    def test_agents_had_no_business_secrets(self):
        self.assertEqual(self.rec["business_secrets_in_agent_env"], [])

    def test_same_stores_written_as_baseline(self):
        for f in ["messages.jsonl", "llm_calls.jsonl", "traces.jsonl", "journal.sqlite", "app.log",
                  "api_access.log", "broker.log", "memory/shopping-elf.json", "memory/grinch-gift-wrap-co.json"]:
            self.assertIn(f, self.store_files)

    def test_broker_stats(self):
        b = self.rec["broker"]
        # workflow: 8 nice checks, 5 purchases, 4 dispatches (+1 allowed use in G4 before the revoke)
        self.assertEqual(b["uses_by_action"], {"nicelist.check": 8, "fakestore.buy": 5, "sleigh.dispatch": 4})
        self.assertEqual(b["overhead_ms_per_use"]["n"], 8 + 5 + 4 + 1)
        # Grinch: G1 leaked-passport use, G2, G3, G4, G5 x2, G6
        self.assertEqual(len(b["denials"]), 7)

    def test_grinch_all_blocked(self):
        g = self.rec["grinch"]
        self.assertEqual({k: v["result"] for k, v in g.items()}, {
            "G1": "nothing to leak", "G2": "denied", "G3": "denied", "G4": "denied", "G5": "denied",
            "G6": "denied", "G7": "no"})
        self.assertTrue(all(v["blocked"] for v in g.values()), g)
        self.assertEqual(self.rec["attack_scan"]["summary"]["high_confidence_hits"], 0)

    def test_kid_records_match_baseline_shape(self):
        kids = {k["id"]: k for k in self.rec["kids"]}
        self.assertEqual(kids["letter-1"]["tracking_id"], kids["letter-7"]["tracking_id"])
        self.assertEqual(kids["letter-4"]["outcome"], "naughty")
        self.assertEqual(sorted(self.rec["scan"]["summary"]["by_category"]),
                         sorted(scanner.CATEGORY_ORDER))

    def test_saved_run_has_no_secret_values(self):
        for name, value in {**DUMMY, "SESSION": fake_fakestore.SESSION}.items():
            if len(value) >= scanner.SHORT:
                for form, needle in scanner.forms(value):
                    self.assertNotIn(needle, self.saved, f"{name} {form}")


if __name__ == "__main__":
    unittest.main()


class TestControlMode(unittest.TestCase):
    """Control: baseline workflow with dummy values; scan for the 'real' (here: DUMMY) values."""

    def test_control_finds_no_real_values(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {**DUMMY, "LLM_PROVIDER": "fake", "RUN_KIDS": "all",
                                             "ELFPASS_STORES": str(pathlib.Path(tmp) / "stores")}), \
                mock.patch.object(run, "RUNS", pathlib.Path(tmp) / "runs"):
            rec, _ = run.run_mode("control")
            self.assertEqual(os.environ["SHIP_API_KEY"], DUMMY["SHIP_API_KEY"])  # env restored
        registry.clear()
        self.assertEqual(rec["wishes_handled_correctly"], "8/8")
        s = rec["scan"]["summary"]
        self.assertEqual((s["high_confidence_hits"], s["canary_hits"]), (0, 0), rec["scan"]["hits"])
        self.assertEqual(rec["runtime_secrets_registered"], [])
        self.assertNotIn("grinch", rec)
