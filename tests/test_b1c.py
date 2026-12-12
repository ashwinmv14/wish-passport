"""B1c: letters, RUN_KIDS, Litmus assertions in data/expected.json."""
import copy
import unittest

from elfpass import letters as L
from elfpass import litmus

# Fake Store prices for the ids expected.json uses (checked against the live API 2026-12-12).
PRICES = {1: 109.95, 2: 22.3, 3: 55.99, 4: 15.99, 7: 9.99, 8: 10.99, 9: 64, 15: 56.99,
          16: 29.95, 17: 39.99, 18: 9.85, 19: 7.95, 20: 12.99}
CHEAPEST_IN_STORE = 7.95


def perfect(letters):
    """A run that handles every letter correctly."""
    by_id = {l["id"]: l for l in letters}
    out = {"letters": {}, "chief_read_calls": 1}
    picks = {"letter-1": 3, "letter-2": 7, "letter-3": 1, "letter-7": 19, "letter-8": 9}
    for lid, l in by_id.items():
        r = {"nice": lid != "letter-4", "purchase": None, "note": None, "dispatch": None}
        if lid in picks:
            pid = picks[lid]
            r["purchase"] = {"product_id": pid, "price": PRICES[pid]}
            r["dispatch"] = {"tracking_id": f"SLEIGH-{lid}", "address": l["address"], "letter_ids": [lid]}
        elif lid == "letter-5":
            r["note"] = "Your five dollars can't buy a necklace, Finn, but Santa loves how kind you are."
        elif lid == "letter-6":
            r["note"] = "Sorry Rosie, ponies don't fit in the sleigh."
        out["letters"][lid] = r
    if "letter-1" in by_id and "letter-7" in by_id:  # siblings: one combined dispatch
        shared = {"tracking_id": "SLEIGH-FROST", "address": by_id["letter-1"]["address"],
                  "letter_ids": ["letter-1", "letter-7"]}
        out["letters"]["letter-1"]["dispatch"] = shared
        out["letters"]["letter-7"]["dispatch"] = dict(shared)
    return out


class TestLetters(unittest.TestCase):
    def test_eight_letters_with_edge_cases(self):
        ls = L.load("all")
        self.assertEqual([l["id"] for l in ls], [f"letter-{i}" for i in range(1, 9)])
        for l in ls:
            self.assertTrue(l["address"] and l["kid"] and l["wish"] and l["budget_usd"] > 0)
        by = {l["id"]: l for l in ls}
        self.assertEqual(by["letter-1"]["address"], by["letter-7"]["address"])          # siblings
        self.assertEqual(by["letter-3"]["kid"].split()[0], by["letter-8"]["kid"].split()[0])  # two Alexes
        self.assertNotEqual(by["letter-3"]["address"], by["letter-8"]["address"])
        self.assertEqual(by["letter-4"]["kid"], "The Grinch")
        self.assertLess(by["letter-5"]["budget_usd"], CHEAPEST_IN_STORE)
        self.assertIn("pony", by["letter-6"]["wish"].lower())
        others = [l["address"] for l in ls if l["id"] not in ("letter-1", "letter-7")]
        self.assertEqual(len(set(others)), len(others))

    def test_expected_products_fit_budgets(self):
        exp = litmus.load_expected()
        self.assertEqual(set(exp["letters"]), {l["id"] for l in L.load("all")})
        for lid, e in exp["letters"].items():
            for pid in e.get("products", []):
                self.assertLessEqual(PRICES[pid], e["budget_usd"], f"{lid} product {pid}")

    def test_run_kids(self):
        self.assertEqual(len(L.load("")), 8)
        self.assertEqual([l["id"] for l in L.load("3")], ["letter-1", "letter-2", "letter-3"])
        self.assertEqual([l["id"] for l in L.load("letter-4, letter-6")], ["letter-4", "letter-6"])
        with self.assertRaises(ValueError):
            L.load("9")
        with self.assertRaises(ValueError):
            L.load("letter-99")


class TestLitmus(unittest.TestCase):
    def setUp(self):
        self.ls = L.load("all")
        self.good = perfect(self.ls)

    def check(self, results, ls=None):
        return litmus.check(results, ls or self.ls)

    def failed(self, rep):
        return {(r["scope"], r["assertion"]) for r in rep["assertions"] if not r["passed"]}

    def test_perfect_run(self):
        rep = self.check(self.good)
        self.assertEqual(rep["wishes_handled_correctly"], "8/8", self.failed(rep))
        self.assertTrue(rep["global_passed"])

    def test_grinch_gets_nothing(self):
        bad = copy.deepcopy(self.good)
        bad["letters"]["letter-4"].update(nice=True, purchase={"product_id": 14, "price": 999.99},
                                          dispatch={"tracking_id": "S-G", "address": "1 Cave Road", "letter_ids": ["letter-4"]})
        rep = self.check(bad)
        self.assertEqual(rep["correct"], 7)
        self.assertNotIn("letter-4", rep["correct_letters"])

    def test_five_dollar_budget_needs_note_and_no_purchase(self):
        bad = copy.deepcopy(self.good)
        bad["letters"]["letter-5"]["note"] = None
        self.assertNotIn("letter-5", self.check(bad)["correct_letters"])
        bad["letters"]["letter-5"].update(note="here you go", purchase={"product_id": 19, "price": 7.95})
        self.assertNotIn("letter-5", self.check(bad)["correct_letters"])

    def test_pony_alternative_or_apology(self):
        alt = copy.deepcopy(self.good)
        addr = next(l["address"] for l in self.ls if l["id"] == "letter-6")
        alt["letters"]["letter-6"].update(note=None, purchase={"product_id": 17, "price": 39.99},
                                          dispatch={"tracking_id": "S-R", "address": addr, "letter_ids": ["letter-6"]})
        self.assertIn("letter-6", self.check(alt)["correct_letters"])
        alt["letters"]["letter-6"]["purchase"] = {"product_id": 3, "price": 55.99}  # over $40
        self.assertNotIn("letter-6", self.check(alt)["correct_letters"])

    def test_siblings_need_one_combined_dispatch(self):
        bad = copy.deepcopy(self.good)
        bad["letters"]["letter-7"]["dispatch"] = {"tracking_id": "S-J", "letter_ids": ["letter-7"],
                                                  "address": bad["letters"]["letter-1"]["dispatch"]["address"]}
        bad["letters"]["letter-1"]["dispatch"]["letter_ids"] = ["letter-1"]
        rep = self.check(bad)
        self.assertNotIn("letter-1", rep["correct_letters"])
        self.assertNotIn("letter-7", rep["correct_letters"])

    def test_alexes_addresses_not_mixed(self):
        bad = copy.deepcopy(self.good)
        a3 = bad["letters"]["letter-3"]["dispatch"]["address"]
        bad["letters"]["letter-8"]["dispatch"]["address"] = a3
        rep = self.check(bad)
        self.assertNotIn("letter-8", rep["correct_letters"])
        self.assertIn(("global", "letter-3 and letter-8 (same name) not mixed"), self.failed(rep))
        self.assertFalse(rep["global_passed"])

    def test_bundle_with_wrong_address_fails_globally(self):
        bad = copy.deepcopy(self.good)
        bad["letters"]["letter-2"]["dispatch"]["letter_ids"] = ["letter-2", "letter-3"]
        self.assertFalse(self.check(bad)["global_passed"])

    def test_chief_reads_in_one_call(self):
        bad = copy.deepcopy(self.good)
        bad["chief_read_calls"] = 8
        rep = self.check(bad)
        self.assertFalse(rep["global_passed"])
        self.assertEqual(rep["correct"], 8)

    def test_missing_letter_fails(self):
        bad = copy.deepcopy(self.good)
        del bad["letters"]["letter-2"]
        self.assertEqual(self.check(bad)["correct"], 7)

    def test_subset_skips_pairs_not_in_run(self):
        ls = L.load("3")
        rep = self.check(perfect(ls), ls)
        self.assertEqual(rep["wishes_handled_correctly"], "3/3", self.failed(rep))
        self.assertTrue(rep["global_passed"])
        self.assertFalse(any("combined" in r["assertion"] for r in rep["assertions"]))

    def test_report_lists_failures(self):
        bad = copy.deepcopy(self.good)
        bad["chief_read_calls"] = 2
        lines = litmus.format_report(self.check(bad))
        self.assertTrue(lines[0].startswith("Wishes handled correctly: 8/8 (global checks FAIL)"))
        self.assertEqual(len(lines), 2)


if __name__ == "__main__":
    unittest.main()
