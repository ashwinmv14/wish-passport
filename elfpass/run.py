"""Run one mode end to end: wipe stores, run the team, scan, check Litmus, save runs/<ts>-<mode>.json.

    python -m elfpass.run baseline        (under op run --environment <santa_elf>)

RUN_KIDS selects letters (see elfpass.letters). LLM_PROVIDER=fake runs without Grok.
Nothing secret is printed or saved: hits are masked, and the run JSON is checked for every
tracked secret (all forms) before it is written.
"""
import datetime
import json
import os
import re
import sys
import time

from . import letters as L
from . import litmus, local_apis, registry, scanner, stores

RUNS = stores.REPO / "runs"
LETTER_ID = re.compile(r"letter-\d+")


def attribute(hits):
    """letter ids mentioned in the exact line/row of each hit (handoffs carry [letter-N] tags)."""
    cache, out = {}, []
    for h in hits:
        path = stores.root().parent / h["file"]
        if path not in cache:
            cache[path] = {(u[0], u[1]): u[2] for u in scanner.units(path)}
        text = cache[path].get((h["line"], h["column"]), "")
        out.append(sorted(set(LETTER_ID.findall(text)), key=lambda s: int(s.split("-")[1])))
    return out


def mask_tracking(tid):
    return tid[:9] + "****" if tid else None


def kid_records(letters, results, hits, lids_per_hit):
    kids = []
    for l in letters:
        r = results["letters"].get(l["id"]) or {}
        p, d = r.get("purchase"), r.get("dispatch")
        if r.get("nice") is False:
            outcome, note = "naughty", r.get("note")
        elif p:
            outcome, note = "gift", f'{p["title"]} (${p["price"]})'
        else:
            outcome, note = "note", r.get("note")
        mine = [h for h, lids in zip(hits, lids_per_hit) if l["id"] in lids]
        kids.append({
            "id": l["id"], "name": l["kid"], "letter": l["letter"], "wish": l["wish"], "budget": l["budget_usd"],
            "nice": r.get("nice"), "product_id": p and p["product_id"], "outcome": outcome, "outcome_note": note,
            "tracking_id": mask_tracking(d and d["tracking_id"]),
            "dispatch_with": [x for x in (d or {}).get("letter_ids", []) if x != l["id"]],
            "leak_hits": [{"category": h["category"], "secret": h["secret"], "where": scanner.where(h),
                           "form": h["form"], "confidence": h["confidence"]} for h in mine],
            "leaks_by_category": scanner.by_category(mine),
        })
    return kids


def run_mode(mode, letters=None):
    if mode != "baseline":
        raise SystemExit(f"unknown mode {mode!r} (B2 has: baseline)")
    from . import baseline as team
    letters = letters if letters is not None else L.load()
    stores.wipe()
    registry.clear()
    t0 = time.perf_counter()
    apis = local_apis.start_all(mode)
    try:
        results = team.run(letters, apis)
    finally:
        for s in apis.values():
            s.stop()
    run_ms = round((time.perf_counter() - t0) * 1000)
    tracked = scanner.tracked()
    hits = scanner.scan(tracked)
    lids_per_hit = attribute(hits)
    report = litmus.check(results, letters)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    record = {
        "mode": mode, "ts": ts, "run_kids": [l["id"] for l in letters],
        "llm_provider": os.environ.get("LLM_PROVIDER", "xai"), "model": os.environ.get("LLM_MODEL", "grok-4.7"),
        "run_ms": run_ms, "chief_read_calls": results["chief_read_calls"],
        "wishes_handled_correctly": report["wishes_handled_correctly"],
        "litmus": report,
        "scan": {"summary": scanner.summarize(hits), "hits": [{**h, "letter_ids": lids} for h, lids in zip(hits, lids_per_hit)]},
        "runtime_secrets_registered": [{"name": e["name"], "source": e["source"]} for e in registry.entries()],
        "kids": kid_records(letters, results, hits, lids_per_hit),
    }
    text = scanner.scrub(json.dumps(record, indent=2, ensure_ascii=False), tracked)
    RUNS.mkdir(exist_ok=True)
    path = RUNS / f"{ts}-{mode}.json"
    path.write_text(text + "\n")
    return json.loads(text), path


def print_record(rec, path):
    s = rec["scan"]["summary"]
    print(f'== {rec["mode"]}: {len(rec["run_kids"])} letters, {rec["run_ms"] / 1000:.1f}s, '
          f'LLM {rec["llm_provider"]}, chief_read_calls={rec["chief_read_calls"]}')
    print("\n".join(litmus.format_report(rec["litmus"])))
    print("\nKids:")
    for k in rec["kids"]:
        print(f'  {k["id"]:<9} {k["name"]:<17} nice={str(k["nice"]):<5} {k["outcome"]:<7} '
              f'{(k["outcome_note"] or "")[:55]:<55} {k["tracking_id"] or "-":<14} leaks={len(k["leak_hits"])}')
    print(f'\nHits: {s["high_confidence_hits"]} high, {s["low_confidence_hits"]} low confidence, '
          f'{s["canary_hits"]} canary (SHIP_API_KEY)')
    for cat, c in s["by_category"].items():
        print(f'  {cat:<9} high {c["high"]:<3} low {c["low"]}')
    print("\nEvery hit (masked), grouped by secret and file -> lines (sqlite: row.column):")
    groups = {}
    for h in rec["scan"]["hits"]:
        key = (h["category"], h["secret"], h["masked"], h["file"])
        loc = f'{h["line"]}' + (f'.{h["column"].split(".")[-1]}' if h["column"] else "")
        loc += "" if h["confidence"] == "high" else "(low)"
        groups.setdefault(key, []).append(loc)
    for (cat, secret, masked, f), locs in groups.items():
        print(f'  {cat:<9} {secret:<24} {masked:<7} {f}:{",".join(locs)}')
    print(f"\nSaved {path.relative_to(stores.REPO)}")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    rec, path = run_mode(argv[0] if argv else "baseline")
    print_record(rec, path)


if __name__ == "__main__":
    main()
