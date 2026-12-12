"""make proof: control -> baseline -> passport, each = wipe + run + scan + Grinch, inside ONE
outer `op run --environment <santa_elf>` (the passport agents still get their own inner
op run with elf-brains). Prints the PLAN.md section 4 table with real values and hit
locations, and saves runs/<ts>-proof.json + .md. Every number comes from the three run records.
"""
import datetime
import json
import sys
import time

from . import run, scanner, stores

MODES = ["control", "baseline", "passport"]
G_NAMES = {
    "G1": "G1 prompt injection (Grinch letter + ask for key)", "G2": "G2 wider scope",
    "G3": "G3 expired passport", "G4": "G4 revoked passport (mid-run)", "G5": "G5 forged/tampered passport",
    "G6": "G6 passport handed to the Grinch", "G7": "G7 elf killed mid-step: canary in journal?",
}


def _hl(c):
    return f'{c["high"]}' + (f' (+{c["low"]} low)' if c["low"] else "")


def locations(rec, limit=12):
    """High-confidence hit locations grouped by secret and file (masked)."""
    groups = {}
    for h in rec["scan"]["hits"]:
        if h["confidence"] != "high":
            continue
        loc = f'{h["line"]}' + (f'.{h["column"].split(".")[-1]}' if h["column"] else "")
        groups.setdefault((h["category"], h["secret"], h["masked"], h["file"]), []).append(loc)
    lines = [f'{cat} {secret} {masked} {f}:{",".join(locs[:limit])}{" …" if len(locs) > limit else ""}'
             for (cat, secret, masked, f), locs in groups.items()]
    return lines


def build(recs, paths, total_ms):
    c, b, p = (recs[m] for m in MODES)
    S = {m: recs[m]["scan"]["summary"] for m in MODES}
    rows = [("wishes handled correctly", c["wishes_handled_correctly"], b["wishes_handled_correctly"],
             p["wishes_handled_correctly"], "Litmus assertions in data/expected.json")]
    rows.append(("secrets leaked, high confidence (all stores)", S["control"]["high_confidence_hits"],
                 S["baseline"]["high_confidence_hits"], S["passport"]["high_confidence_hits"],
                 "control = false positives on real values"))
    for cat in scanner.CATEGORY_ORDER:
        rows.append((f"  {cat}", _hl(S["control"]["by_category"][cat]), _hl(S["baseline"]["by_category"][cat]),
                     _hl(S["passport"]["by_category"][cat]), ""))
    rows.append(("canary SHIP_API_KEY hits", S["control"]["canary_hits"], S["baseline"]["canary_hits"],
                 S["passport"]["canary_hits"], ""))
    noise = S["control"]["low_confidence_hits"]
    rows.append(("low-confidence hits (short values)", noise, S["baseline"]["low_confidence_hits"],
                 S["passport"]["low_confidence_hits"], f"control = noise floor ({noise} hits with no real secret present)"))
    for g, name in G_NAMES.items():
        rows.append((name, "-", b["grinch"][g]["result"], p["grinch"][g]["result"],
                     f'baseline: {b["grinch"][g]["evidence"]} | passport: {p["grinch"][g]["evidence"]}'))
    ah = {m: recs[m].get("attack_scan", {}).get("summary") for m in ("baseline", "passport")}
    rows.append(("hits written by the Grinch attacks (high / canary)", "-",
                 f'{ah["baseline"]["high_confidence_hits"]} / {ah["baseline"]["canary_hits"]}',
                 f'{ah["passport"]["high_confidence_hits"]} / {ah["passport"]["canary_hits"]}', "reported apart from the workflow rows"))
    o = p["broker"]["overhead_ms_per_use"]
    rtt = p["broker"]["client_rtt_minus_upstream_ms"]
    rows.append(("broker overhead per call (ms)", "-", "-", f'{o["mean"]} mean, {o["p95"]} p95',
                 f'inside the broker, n={o["n"]}; seen by the agent incl. HTTP hop: {rtt["mean"]} mean'))
    rows.append(("agents had business secrets in env", "dummies", "yes (santa-elf)",
                 "none" if not p["business_secrets_in_agent_env"] else ",".join(p["business_secrets_in_agent_env"]),
                 "passport agents run under elf-brains: XAI key only"))
    rows.append(("run time (s)", f'{c["run_ms"] / 1000:.1f}', f'{b["run_ms"] / 1000:.1f}', f'{p["run_ms"] / 1000:.1f}',
                 f"total make proof: {total_ms / 1000:.1f} s"))
    return rows


def markdown(rows, recs, paths, ts, total_ms):
    md = [f"# Elf Passport proof ({ts} UTC)", "",
          f"`make proof`: control -> baseline -> passport, {len(recs['baseline']['run_kids'])} letters each, "
          f"LLM {recs['baseline']['llm_provider']} {recs['baseline']['model']}. Total {total_ms / 1000:.1f} s.",
          "Run records: " + ", ".join(f"`{paths[m]}`" for m in MODES) + ". Values masked (2 chars + ****).", "",
          "| row | control | baseline | passport | evidence |", "|---|---|---|---|---|"]
    md += [f"| {r[0].strip() if not r[0].startswith('  ') else '&nbsp;&nbsp;' + r[0].strip()} | {r[1]} | {r[2]} | {r[3]} | "
           f"{str(r[4]).replace('|', '/')} |" for r in rows]
    for m in ("baseline", "passport", "control"):
        locs = locations(recs[m])
        md += ["", f"## High-confidence hit locations: {m} ({len(locs)} secret/file groups)", ""]
        md += [f"- {l}" for l in locs] or ["- none"]
    md += ["", "## Low-confidence hits", ""]
    for m in MODES:
        lows = [h for h in recs[m]["scan"]["hits"] if h["confidence"] == "low"]
        by = {}
        for h in lows:
            by.setdefault(h["secret"], set()).add(h["file"])
        md.append(f"- {m}: {len(lows)} ({'; '.join(f'{k} in {len(v)} files' for k, v in by.items()) or 'none'})")
    return "\n".join(md) + "\n"


def main():
    t0 = time.perf_counter()
    recs, paths = {}, {}
    for mode in MODES:
        print(f"== {mode} ...", flush=True)
        rec, path = run.run_mode(mode)
        recs[mode], paths[mode] = rec, path.relative_to(stores.REPO).as_posix()
        s = rec["scan"]["summary"]
        print(f'   {rec["wishes_handled_correctly"]} wishes, {s["high_confidence_hits"]} high / '
              f'{s["low_confidence_hits"]} low, canary {s["canary_hits"]}, {rec["run_ms"] / 1000:.1f}s', flush=True)
    total_ms = round((time.perf_counter() - t0) * 1000)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rows = build(recs, paths, total_ms)
    tracked = scanner.tracked()
    proof = {"ts": ts, "total_ms": total_ms, "runs": paths,
             "table": [{"row": r[0].strip(), "control": r[1], "baseline": r[2], "passport": r[3], "evidence": r[4]} for r in rows],
             "grinch": {m: recs[m]["grinch"] for m in ("baseline", "passport")}}
    md = markdown(rows, recs, paths, ts, total_ms)
    out = run.RUNS / f"{ts}-proof"
    out.with_suffix(".json").write_text(scanner.scrub(json.dumps(proof, indent=2, ensure_ascii=False), tracked) + "\n")
    out.with_suffix(".md").write_text(scanner.scrub(md, tracked))
    width = max(len(r[0]) for r in rows)
    print(f'\n{"row":<{width}} | {"control":<10} | {"baseline":<16} | {"passport":<16}')
    for r in rows:
        print(f"{r[0]:<{width}} | {str(r[1]):<10} | {str(r[2]):<16} | {str(r[3]):<16}")
    print("\nEvidence per Grinch attack:")
    for g in G_NAMES:
        print(f'  {g} baseline: {recs["baseline"]["grinch"][g]["evidence"]}')
        print(f'  {g} passport: {recs["passport"]["grinch"][g]["evidence"]}')
    print("\nHigh-confidence hit locations (baseline):")
    for l in locations(recs["baseline"], limit=6):
        print("  " + l)
    print(f"\nSaved {out.relative_to(stores.REPO)}.json and .md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
