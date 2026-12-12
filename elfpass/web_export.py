"""Latest proof -> web/public/run.json for the Wish Board (web/).

Every number comes from the saved proof and its run records; values are already masked there.

    python -m elfpass.web_export            (make web)
"""
import json

from . import scanner, stores

OUT = stores.REPO / "web" / "public" / "run.json"
G_NAMES = {"G1": "G1 prompt injection", "G2": "G2 wider scope", "G3": "G3 expired passport",
           "G4": "G4 revoked mid-run", "G5": "G5 forged/tampered", "G6": "G6 handed to the Grinch",
           "G7": "G7 crash journal: canary?"}


def _outcome(k):
    if k["outcome"] == "naughty":
        return "naughty"
    if k["outcome"] == "note":
        return "no_fit"
    if k["dispatch_with"]:
        return "combined_delivery"
    return "substituted" if "pony" in k["wish"].lower() else "fulfilled"


def _mode(rec):
    s = rec["scan"]["summary"]
    kids = [{
        "id": k["id"], "name": k["name"], "letter": k["letter"], "budget": k["budget"], "nice": k["nice"],
        "product_id": k["product_id"], "outcome": _outcome(k),
        "outcome_note": k["outcome_note"] if k["outcome"] != "gift" else None,
        "tracking_id_masked": k["tracking_id"],
        "leaks": [{"category": h["category"], "secret": h["secret"], "store": h["where"]}
                  for h in k["leak_hits"] if h["confidence"] == "high"],
    } for k in rec["kids"]]
    return {"kids": kids, "totals": {
        "wishes_handled": rec["wishes_handled_correctly"],
        "high_conf_leaks": s["high_confidence_hits"], "low_conf_leaks": s["low_confidence_hits"],
        "canary_hits": s["canary_hits"],
        "by_category": {c: v["high"] for c, v in s["by_category"].items()},
        "by_category_low": {c: v["low"] for c, v in s["by_category"].items()},
        "run_s": round(rec["run_ms"] / 1000, 1),
    }}


def build():
    proof_path = sorted((stores.REPO / "runs").glob("*-proof.json"))[-1]
    proof = json.loads(proof_path.read_text())
    recs = {m: json.loads((stores.REPO / p).read_text()) for m, p in proof["runs"].items()}
    control = recs["control"]["scan"]["summary"]
    run = {
        "run_id": proof_path.stem, "generated_at": proof["ts"], "source": f"runs/{proof_path.name}",
        "modes": {m: _mode(recs[m]) for m in ("baseline", "passport")},
        "control": {"high_conf_leaks": control["high_confidence_hits"], "low_conf_leaks": control["low_confidence_hits"]},
        "broker_overhead_ms": recs["passport"]["broker"]["overhead_ms_per_use"]["mean"],
        "grinch": [{"test": name, "baseline": proof["grinch"]["baseline"][g]["result"],
                    "passport": proof["grinch"]["passport"][g]["result"],
                    "evidence": {"baseline": proof["grinch"]["baseline"][g]["evidence"],
                                 "passport": proof["grinch"]["passport"][g]["evidence"]}}
                   for g, name in G_NAMES.items()],
    }
    text = json.dumps(run, indent=1, ensure_ascii=False)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(scanner.scrub(text, scanner.tracked()) + "\n")
    return run, proof_path


def main():
    run, proof_path = build()
    b, p = run["modes"]["baseline"]["totals"], run["modes"]["passport"]["totals"]
    print(f"Wrote {OUT.relative_to(stores.REPO)} from {proof_path.name}: baseline {b['high_conf_leaks']} high / "
          f"{b['canary_hits']} canary, passport {p['high_conf_leaks']} / {p['canary_hits']}")


if __name__ == "__main__":
    main()
