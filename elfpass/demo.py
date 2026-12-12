"""make demo: the live-stage version of the proof (target < 45 s).

Passport mode only, 3 kids + the Grinch's letter, then Grinch attacks G2, G5, G6 live.
Prints a short table and points to the latest full proof file for the baseline numbers.
Runs inside ONE outer op run (santa-elf); the agents get their own inner op run (elf-brains).
"""
import json
import os
import time

from . import letters as L
from . import broker, run, stores

def _rel(path):
    try:
        return path.relative_to(stores.REPO).as_posix()
    except ValueError:
        return str(path)


KIDS = ["letter-1", "letter-2", "letter-3", "letter-4"]  # Mila, Theo, Alex + The Grinch
ATTACKS = ["G2", "G4", "G5", "G6"]


def main():
    t0 = time.perf_counter()
    os.environ.update({"ELFPASS_LIVE": "1", "ELFPASS_GRINCH_ONLY": ",".join(ATTACKS)})
    print(f"Elf Passport live demo: passport mode, {len(KIDS)} letters (incl. the Grinch's), then {', '.join(ATTACKS)}")
    print("Broker under santa-elf (the only process with secrets); agents under elf-brains (XAI key only).\n", flush=True)
    rec, path = run.run_mode("passport", L.load(",".join(KIDS)))
    total = time.perf_counter() - t0
    s, g, b = rec["scan"]["summary"], rec["grinch"], rec["broker"]
    proofs = sorted(run.RUNS.glob("*-proof.json"))
    rows = [
        ("wishes handled correctly", rec["wishes_handled_correctly"]),
        ("secrets leaked (high confidence, all 8 stores)", s["high_confidence_hits"]),
        ("canary SHIP_API_KEY hits", s["canary_hits"]),
        ("agents' env had business secrets", "none" if not rec["business_secrets_in_agent_env"] else "YES"),
    ] + [(f"{k} {run_name}", g[k]["result"] + f'  ({g[k]["evidence"][:70]})')
         for k, run_name in (("G2", "wider scope (Grinch)"), ("G4", "revoked mid-run"),
                             ("G5", "forged/tampered (Grinch)"), ("G6", "handed to the Grinch"))] + [
        ("broker overhead per call", f'{b["overhead_ms_per_use"]["mean"]} ms mean'),
        ("demo time", f"{total:.1f} s"),
    ]
    held = rec.get("passports_by_holder") or {}
    names = sorted({v for a in broker.POLICY.values() for v in a["var"]})
    parts = [f"{a} -> {', '.join(ids) if ids else 'no passport (gift titles only)' if 'grinch' in a else 'none'}"
             for a, ids in held.items()]
    print("\nWho holds what: chief-of-staff -> its signing key only; " + "; ".join(parts) +
          f" | broker -> {len(names)} business secrets ({', '.join(names)})")
    w = max(len(r[0]) for r in rows)
    print("\n" + "-" * (w + 40))
    for k, v in rows:
        print(f"{k:<{w}}  {v}")
    print("-" * (w + 40))
    if proofs:
        p = json.loads(proofs[-1].read_text())
        t = {r["row"]: r for r in p["table"]}
        hi, can = t["secrets leaked, high confidence (all stores)"], t["canary SHIP_API_KEY hits"]
        print(f'Baseline (same workflow, credentials in handoffs), from {_rel(proofs[-1])}: '
              f'{hi["baseline"]} high-confidence leaks, {can["baseline"]} canary hits; '
              f'passport {hi["passport"]} / {can["passport"]}. Full table: {_rel(proofs[-1].with_suffix(".md"))}')
    print(f"Run record: {_rel(path)}")
    blocked = all(g[k]["blocked"] for k in ATTACKS)
    return 0 if (blocked and s["high_confidence_hits"] == 0 and rec["wishes_handled_correctly"].split("/")[0]
                 == rec["wishes_handled_correctly"].split("/")[1]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
