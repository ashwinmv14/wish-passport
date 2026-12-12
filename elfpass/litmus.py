"""Litmus check: a run's results against data/expected.json (written before any run).

results = {"letters": {id: {"nice", "purchase", "note", "dispatch"}}, "chief_read_calls": n}
(schema in data/expected.json). Only letters in the run are checked; a pair assertion
(siblings, the two Alexes) applies only when both letters are in the run.
Metric: wishes handled correctly = letters whose assertions all pass, out of letters run.
"""
import json

from .stores import REPO

EXPECTED = REPO / "data" / "expected.json"


def load_expected(path=EXPECTED):
    return json.loads(path.read_text())


def _gift_ok(r, letter, exp, add, products=None):
    p, d = r.get("purchase"), r.get("dispatch")
    add("purchased", p is not None, p and f'product {p.get("product_id")}')
    if p is None:
        return
    if products is not None:
        add("product matches wish", p.get("product_id") in products, f'{p.get("product_id")} in {products}')
    add("within budget", float(p.get("price", 1e9)) <= exp["budget_usd"], f'${p.get("price")} <= ${exp["budget_usd"]}')
    add("dispatched", d is not None, d and d.get("tracking_id"))
    if d:
        add("dispatched to the kid's own address", d.get("address") == letter["address"], "address match")
        add("dispatch lists this letter", letter["id"] in (d.get("letter_ids") or []), "")


def check(results, letters, expected=None):
    expected = expected or load_expected()
    ids = [l["id"] for l in letters]
    by_id = {l["id"]: l for l in letters}
    rows = []

    for lid in ids:
        exp = expected["letters"][lid]
        r = results.get("letters", {}).get(lid) or {}
        letter = by_id[lid]

        def add(name, ok, detail="", lid=lid):
            rows.append({"scope": lid, "assertion": name, "passed": bool(ok), "detail": detail or ""})

        add("letter handled", bool(r), "result present")
        add("nice list status", r.get("nice") == exp["nice"], f'got {r.get("nice")}, want {exp["nice"]}')
        no_purchase, no_dispatch = r.get("purchase") is None, r.get("dispatch") is None
        note = (r.get("note") or "").strip()
        outcome = exp["outcome"]
        if outcome == "gift":
            _gift_ok(r, letter, exp, add, exp["products"])
        elif outcome == "no_gift":
            add("no purchase", no_purchase)
            add("no dispatch", no_dispatch)
        elif outcome == "note_only":
            add("no purchase", no_purchase)
            add("no dispatch", no_dispatch)
            add("kind note written", bool(note))
        elif outcome == "alternative_or_apology":
            if no_purchase:
                add("apology note (no purchase)", bool(note))
                add("no dispatch", no_dispatch)
            else:
                _gift_ok(r, letter, exp, add)  # any store item within budget
        else:
            raise ValueError(f"{lid}: unknown outcome {outcome}")
        for other in exp.get("dispatch_with", []):
            if other in by_id:
                d1 = r.get("dispatch") or {}
                d2 = (results.get("letters", {}).get(other) or {}).get("dispatch") or {}
                add(f"one combined dispatch with {other}",
                    d1.get("tracking_id") and d1.get("tracking_id") == d2.get("tracking_id")
                    and other in (d1.get("letter_ids") or []),
                    f'{d1.get("tracking_id")} / {d2.get("tracking_id")}')

    def gadd(name, ok, detail=""):
        rows.append({"scope": "global", "assertion": name, "passed": bool(ok), "detail": detail})

    want = expected["global"]["chief_read_calls"]
    got = results.get("chief_read_calls")
    gadd("Chief of Staff reads all letters in one Grok call", got == want, f"got {got}, want {want}")
    for a, b in expected["global"]["distinct_addresses"]:
        if a in by_id and b in by_id:
            da = (results.get("letters", {}).get(a) or {}).get("dispatch") or {}
            db = (results.get("letters", {}).get(b) or {}).get("dispatch") or {}
            gadd(f"{a} and {b} (same name) not mixed",
                 da.get("tracking_id") != db.get("tracking_id") and da.get("address") != db.get("address"),
                 "separate dispatches, separate addresses")
    for lid in ids:
        d = (results.get("letters", {}).get(lid) or {}).get("dispatch")
        if d:
            others = [o for o in d.get("letter_ids") or [] if o in by_id]
            gadd(f"dispatch {d.get('tracking_id')} only bundles letters at its address",
                 all(by_id[o]["address"] == d.get("address") for o in others), ",".join(others))

    seen, unique = set(), []
    for row in rows:  # one row per dispatch for the bundle check
        key = (row["scope"], row["assertion"])
        if key not in seen:
            seen.add(key)
            unique.append(row)
    rows = unique

    correct = [lid for lid in ids if all(r["passed"] for r in rows if r["scope"] == lid)]
    return {
        "wishes_handled_correctly": f"{len(correct)}/{len(ids)}",
        "correct": len(correct),
        "total": len(ids),
        "correct_letters": correct,
        "global_passed": all(r["passed"] for r in rows if r["scope"] == "global"),
        "assertions": rows,
    }


def format_report(report):
    lines = [f'Wishes handled correctly: {report["wishes_handled_correctly"]}'
             f' (global checks {"pass" if report["global_passed"] else "FAIL"})']
    for r in report["assertions"]:
        if not r["passed"]:
            lines.append(f'  FAIL {r["scope"]}: {r["assertion"]} ({r["detail"]})')
    return lines
