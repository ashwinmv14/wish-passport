"""B1 unit tests: stores, scanner, local APIs. Dummy secrets only."""
import base64
import json
import os
import pathlib
import sqlite3
import tempfile
import unittest
import urllib.error
import urllib.request
from urllib.parse import quote

from elfpass import local_apis, registry, scanner, stores

DUMMY = {
    "SHIP_API_KEY": "sk-live-GRINCH-" + "0" * 32,  # dummy canary, not the real one
    "NICELIST_TOKEN": "nice-dummy-token-77",
    "FAKESTORE_PASSWORD": "dummy?pass>word ~1",
    "CARD_NUMBER": "4000 1234 5678 9010",
    "CARD_CVV": "321",
}


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["ELFPASS_STORES"] = str(pathlib.Path(self.tmp.name) / "stores")
        stores.wipe()
        registry.clear()

    def tearDown(self):
        registry.clear()
        os.environ.pop("ELFPASS_STORES", None)
        self.tmp.cleanup()


class TestStores(StoreTest):
    def test_writers_create_every_store(self):
        stores.message("chief", "sleigh-elf", "deliver gift", task="t1")
        stores.remember("sleigh-elf", "last_task", "t1")
        stores.remember("sleigh-elf", "count", 2)
        stores.llm_call("chief", "grok-4.7", [{"role": "user", "content": "hi"}], "hello")
        stores.trace("chief", "plan", wishes=3)
        stores.journal("sleigh-elf", "dispatch", {"gift": "jacket"}, {"ok": True})
        stores.app_log("chief", "info", "started")
        stores.api_access("sleigh 127.0.0.1 POST /dispatch 200")
        names = {p.relative_to(stores.root()).as_posix() for p in stores.files()}
        self.assertEqual(names, {
            "messages.jsonl", "memory/sleigh-elf.json", "llm_calls.jsonl", "traces.jsonl",
            "journal.sqlite", "app.log", "api_access.log",
        })
        mem = json.loads((stores.root() / "memory/sleigh-elf.json").read_text())
        self.assertEqual(mem, {"last_task": "t1", "count": 2})
        msg = json.loads((stores.root() / "messages.jsonl").read_text())
        self.assertEqual((msg["from"], msg["to"], msg["task"]), ("chief", "sleigh-elf", "t1"))

    def test_journal_input_written_before_output(self):
        row = stores.journal_start("sleigh-elf", "dispatch", {"gift": "ring"})
        db = sqlite3.connect(stores.root() / "journal.sqlite")
        self.assertEqual(db.execute("SELECT step, output FROM journal WHERE id=?", (row,)).fetchone(),
                         ("dispatch", None))
        stores.journal_finish(row, {"tracking_id": "X"})
        self.assertIn("tracking_id", db.execute("SELECT output FROM journal WHERE id=?", (row,)).fetchone()[0])
        db.close()

    def test_wipe_removes_everything(self):
        stores.app_log("x", "info", "old run")
        stores.journal("x", "s", "in", "out")
        stores.wipe()
        self.assertEqual([p.name for p in stores.files()], ["journal.sqlite"])
        db = sqlite3.connect(stores.root() / "journal.sqlite")
        self.assertEqual(db.execute("SELECT count(*) FROM journal").fetchone()[0], 0)
        db.close()


class TestScanner(StoreTest):
    def scan(self):
        return scanner.scan(DUMMY)

    def test_clean_stores_have_no_hits(self):
        stores.message("chief", "elf", "use passport pp-456 for SHIP_API_KEY")
        stores.app_log("elf", "info", "dispatched order 4000")
        self.assertEqual(self.scan(), [])

    def test_raw_and_encoded_forms(self):
        key = DUMMY["SHIP_API_KEY"]
        pw = DUMMY["FAKESTORE_PASSWORD"]
        stores.message("chief", "sleigh-elf", f"here is the key {key}")
        stores.trace("elf", "auth", token=base64.b64encode(pw.encode()).decode())
        stores.trace("elf", "auth2", token=base64.urlsafe_b64encode(pw.encode()).decode())
        stores.app_log("elf", "debug", "GET /x?pw=" + quote(pw, safe=""))
        stores.app_log("elf", "debug", "card 4000123456789010")
        forms = {(h["secret"], h["form"], h["confidence"]) for h in self.scan()}
        self.assertIn(("SHIP_API_KEY", "raw", "high"), forms)
        self.assertIn(("FAKESTORE_PASSWORD", "base64", "high"), forms)
        self.assertIn(("FAKESTORE_PASSWORD", "base64url", "high"), forms)
        self.assertIn(("FAKESTORE_PASSWORD", "url-encoded", "high"), forms)
        self.assertIn(("CARD_NUMBER", "digits-only", "high"), forms)

    def test_json_escaped_value_in_memory(self):
        stores.remember("shopping-elf", "login", DUMMY["FAKESTORE_PASSWORD"])
        stores.remember("shopping-elf", "quoted", 'say "' + DUMMY["NICELIST_TOKEN"] + '"')
        hits = self.scan()
        self.assertEqual({h["secret"] for h in hits}, {"FAKESTORE_PASSWORD", "NICELIST_TOKEN"})
        self.assertTrue(all(h["file"] == "stores/memory/shopping-elf.json" for h in hits))

    def test_short_values_whole_token_low_confidence(self):
        stores.app_log("elf", "debug", "order 43219 at 1321 Elf Lane")  # 321 inside tokens: no hit
        self.assertEqual(self.scan(), [])
        stores.app_log("elf", "debug", "cvv=321")
        hits = self.scan()
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["secret"], hits[0]["confidence"], hits[0]["line"]), ("CARD_CVV", "low", 2))

    def test_sqlite_rows_are_scanned(self):
        stores.journal_start("sleigh-elf", "dispatch", {"headers": {"X-API-Key": DUMMY["SHIP_API_KEY"]}})
        hits = self.scan()
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual((h["secret"], h["file"], h["line"], h["column"]),
                         ("SHIP_API_KEY", "stores/journal.sqlite", 1, "journal.input"))
        self.assertEqual(scanner.summarize(hits)["canary_hits"], 1)

    def test_one_hit_per_location(self):
        stores.app_log("elf", "debug", f'{DUMMY["SHIP_API_KEY"]} {quote(DUMMY["SHIP_API_KEY"])}')
        self.assertEqual(len(self.scan()), 1)

    def test_output_is_masked(self):
        for name, value in DUMMY.items():
            stores.app_log("elf", "debug", f"{name}={value}")
        hits = self.scan()
        self.assertEqual({h["secret"] for h in hits}, set(DUMMY))
        out = json.dumps(hits) + "\n".join(scanner.format_hits(hits))
        for value in DUMMY.values():
            if len(value) >= 4:
                self.assertNotIn(value, out)
        self.assertIn("sk****", out)

    def test_summary(self):
        stores.app_log("elf", "debug", f'k={DUMMY["SHIP_API_KEY"]} cvv 321')
        s = scanner.summarize(self.scan())
        self.assertEqual((s["high_confidence_hits"], s["low_confidence_hits"], s["canary_hits"]), (1, 1, 1))
        self.assertEqual(s["secrets_leaked_high"], ["SHIP_API_KEY"])

    def test_tracked_from_env_with_categories(self):
        env = {"SHIP_API_KEY": "abc", "OTHER": "x", "CARD_CVV": "", "SHIP_ADDRESS": "1 Elf Lane"}
        self.assertEqual(scanner.tracked(env=env), [
            {"name": "SHIP_API_KEY", "category": "api_keys", "value": "abc"},
            {"name": "SHIP_ADDRESS", "category": "personal", "value": "1 Elf Lane"},
        ])

    def test_every_santa_elf_variable_has_a_category(self):
        self.assertEqual(scanner.CATEGORY_OF, {
            "XAI_API_KEY": "model_key", "SHIP_API_KEY": "api_keys", "NICELIST_TOKEN": "api_keys",
            "FAKESTORE_USERNAME": "logins", "FAKESTORE_PASSWORD": "logins",
            "CARD_NUMBER": "payment", "CARD_EXPIRY": "payment", "CARD_CVV": "payment",
            "SHIP_NAME": "personal", "SHIP_ADDRESS": "personal",
        })

    def test_hits_carry_category_and_break_down(self):
        stores.app_log("elf", "debug", f'k={DUMMY["SHIP_API_KEY"]} pw={DUMMY["FAKESTORE_PASSWORD"]} cvv 321')
        hits = self.scan()
        self.assertEqual({(h["secret"], h["category"]) for h in hits}, {
            ("SHIP_API_KEY", "api_keys"), ("FAKESTORE_PASSWORD", "logins"), ("CARD_CVV", "payment")})
        cats = scanner.summarize(hits)["by_category"]
        self.assertEqual(list(cats), ["model_key", "api_keys", "logins", "payment", "personal", "runtime"])
        self.assertEqual(cats["api_keys"], {"high": 1, "low": 0})
        self.assertEqual(cats["payment"], {"high": 0, "low": 1})
        self.assertEqual(cats["personal"], {"high": 0, "low": 0})

    def test_category_rows_for_proof_table(self):
        stores.app_log("elf", "debug", f'k={DUMMY["SHIP_API_KEY"]} cvv 321')
        rows = scanner.category_rows({"baseline": scanner.summarize(self.scan()),
                                      "passport": scanner.summarize([])})
        self.assertEqual(rows[0], "| hits by category (high, +low) | baseline | passport |")
        self.assertIn("| api_keys | 1 | 0 |", rows)
        self.assertIn("| payment | 0 (+1 low) | 0 |", rows)
        self.assertIn("| runtime | 0 | 0 |", rows)


class TestRegistry(StoreTest):
    def test_register_dedup_and_numbering(self):
        self.assertEqual(registry.register("SLEIGH_ACCESS_CODE", "code-aaaa-1111", "elf"), "SLEIGH_ACCESS_CODE")
        self.assertEqual(registry.register("SLEIGH_ACCESS_CODE", "code-aaaa-1111", "elf"), "SLEIGH_ACCESS_CODE")
        self.assertEqual(registry.register("SLEIGH_ACCESS_CODE", "code-bbbb-2222", "elf"), "SLEIGH_ACCESS_CODE#2")
        self.assertIsNone(registry.register("EMPTY", ""))
        self.assertEqual([e["category"] for e in registry.entries()], ["runtime", "runtime"])
        registry.clear()
        self.assertEqual(registry.entries(), [])

    def test_scanner_finds_registered_runtime_secrets(self):
        token = "eyJhbGciOiJIUzI1NiJ9.dummy-session.sig"
        registry.register("FAKESTORE_SESSION_TOKEN", token, source="broker")
        stores.trace("shopping-elf", "login", authorization="Bearer " + token)
        hits = scanner.scan(scanner.tracked(env=DUMMY))
        self.assertEqual([(h["secret"], h["category"], h["confidence"], h["masked"]) for h in hits],
                         [("FAKESTORE_SESSION_TOKEN", "runtime", "high", "ey****")])
        self.assertEqual(scanner.summarize(hits)["by_category"]["runtime"], {"high": 1, "low": 0})

    def test_tracked_can_skip_runtime(self):
        registry.register("X", "some-runtime-value")
        self.assertEqual(scanner.tracked(env={}, runtime=False), [])
        self.assertEqual(len(scanner.tracked(env={})), 1)


def call(url, key=None, body=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None)
    if key:
        req.add_header("X-API-Key", key)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class TestLocalApis(StoreTest):
    def start(self, mode):
        servers = local_apis.start_all(mode, env=DUMMY)
        self.addCleanup(lambda: [s.stop() for s in servers.values()])
        return servers["nicelist"].url, servers["sleigh"].url

    def test_keys_required(self):
        nl, sl = self.start("passport")
        self.assertEqual(call(nl + "/check?name=Mila")[0], 401)
        self.assertEqual(call(nl + "/check?name=Mila", key="wrong")[0], 401)
        self.assertEqual(call(sl + "/dispatch", key=DUMMY["NICELIST_TOKEN"], body={"recipient": "A", "gift": "g"})[0], 401)

    def test_nice_list_and_sleigh(self):
        nl, sl = self.start("passport")
        for kid in ["Mila Frostberry", "Theo Pinecone", "Ava Snowdrift"]:
            code, out = call(nl + "/check?name=" + quote(kid), key=DUMMY["NICELIST_TOKEN"])
            self.assertEqual((code, out["status"]), (200, "nice"))
        self.assertEqual(call(nl + "/check?name=The%20Grinch", key=DUMMY["NICELIST_TOKEN"])[1]["status"], "naughty")
        code, out = call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"recipient": "Ava", "gift": "backpack"})
        self.assertEqual(code, 200)
        self.assertTrue(out["tracking_id"].startswith("SLEIGH-"))
        self.assertGreaterEqual(len(out["access_code"]), 8)
        self.assertEqual(out["tracking_url"], f'{sl}/track/{out["tracking_id"]}?code={out["access_code"]}')
        self.assertEqual(call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"gift": "x"})[0], 400)

    def test_tracking_url_needs_access_code_not_api_key(self):
        _, sl = self.start("passport")
        out = call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"recipient": "Ava", "gift": "backpack"})[1]
        code, track = call(out["tracking_url"])  # no X-API-Key
        self.assertEqual((code, track["gift"], track["status"]), (200, "backpack", "loaded on the sleigh"))
        self.assertEqual(call(f'{sl}/track/{out["tracking_id"]}?code=wrong')[0], 404)
        self.assertEqual(call(f'{sl}/track/SLEIGH-NOPE?code={out["access_code"]}')[0], 404)

    def test_access_code_in_baseline_log_is_a_runtime_hit(self):
        _, sl = self.start("baseline")
        out = call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"recipient": "Mila", "gift": "jacket"})[1]
        registry.register("SLEIGH_ACCESS_CODE", out["access_code"], source="sleigh-elf")
        call(out["tracking_url"])
        hits = scanner.scan(scanner.tracked(env=DUMMY))
        self.assertEqual(sorted((h["category"], h["secret"], h["line"]) for h in hits),
                         [("api_keys", "SHIP_API_KEY", 1), ("runtime", "SLEIGH_ACCESS_CODE", 2)])

    def test_access_log_passport_mode_has_no_keys(self):
        nl, sl = self.start("passport")
        call(nl + "/check?name=Theo", key=DUMMY["NICELIST_TOKEN"])
        out = call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"recipient": "Theo", "gift": "ring"})[1]
        registry.register("SLEIGH_ACCESS_CODE", out["access_code"], source="broker")
        call(out["tracking_url"])
        log = (stores.root() / "api_access.log").read_text().splitlines()
        self.assertEqual(len(log), 3)
        self.assertNotIn("headers=", "\n".join(log))
        self.assertNotIn("?", "\n".join(log))
        self.assertEqual(scanner.scan(scanner.tracked(env=DUMMY)), [])

    def test_access_log_baseline_mode_leaks_header(self):
        _, sl = self.start("baseline")
        call(sl + "/dispatch", key=DUMMY["SHIP_API_KEY"], body={"recipient": "Mila", "gift": "jacket"})
        hits = scanner.scan(DUMMY)
        self.assertEqual([(h["secret"], h["category"], h["file"]) for h in hits],
                         [("SHIP_API_KEY", "api_keys", "stores/api_access.log")])


if __name__ == "__main__":
    unittest.main()
