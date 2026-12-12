"""Build docs/leakmap.html from the latest runs/*-proof.json (baseline + passport run records).

Nodes: secret categories, the 5 agents, the 8 stores, the broker.
Edges: category -> agent ("handed-to") and agent -> store ("wrote-to"), width = high-confidence hits.
Only workflow hits (scan.hits) are drawn; Grinch-attack hits (attack_scan) are reported apart, as in the proof.
Values are masked in the run files already (2 chars + ****); nothing here reads the real secrets.

Attribution of a hit to the agent that put it there follows the code paths in elfpass/baseline.py:
  memory/<agent>.json        -> that agent
  messages.jsonl             -> Chief (its handoffs carry the credentials); runtime secrets -> the elf
                                that obtained them (its reply), per runtime_secrets_registered
  llm_calls.jsonl            -> line 1 = the Chief's plan call, later lines = Grinch gift_tags call
                                (the only two LLM calls in the baseline workflow)
  app.log / journal / traces / api_access.log
                             -> the elf that uses that secret (broker.POLICY owner, or the registered
                                source for runtime secrets); a line holding secrets of several owners is
                                the Grinch's (the only agent handed every credential)
"""
import collections
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from elfpass import broker  # noqa: E402

CHIEF, NICE, SHOP, SLEIGH, GRINCH = ("chief-of-staff", "nice-list-elf", "shopping-elf", "sleigh-elf",
                                     "grinch-gift-wrap-co")
AGENTS = {CHIEF: "Chief of Staff", NICE: "Nice-List Elf", SHOP: "Shopping Elf", SLEIGH: "Sleigh Elf",
          GRINCH: "Grinch Gift-Wrap Co."}
ACTION_OWNER = {"nicelist.check": NICE, "fakestore.buy": SHOP, "sleigh.dispatch": SLEIGH}
OWNER = {v: ACTION_OWNER[a] for a, p in broker.POLICY.items() for v in p["var"]}


def owner(secret, runtime_src):
    base = secret.split("#")[0]
    return runtime_src.get(secret) or runtime_src.get(base) or OWNER.get(base)


def attribute(rec):
    runtime_src = {r["name"]: r["source"] for r in rec["runtime_secrets_registered"]}
    hits = [h for h in rec["scan"]["hits"] if h["confidence"] == "high"]
    by_line = collections.defaultdict(set)
    for h in hits:
        by_line[(h["file"], h["line"])].add(owner(h["secret"], runtime_src))
    out = []
    for h in hits:
        f, rt = h["file"], h["category"] == "runtime"
        if "/memory/" in f:
            a = pathlib.Path(f).stem
        elif f.endswith("messages.jsonl"):
            a = owner(h["secret"], runtime_src) if rt else CHIEF
        elif f.endswith("llm_calls.jsonl"):
            a = CHIEF if h["line"] == 1 else GRINCH
        else:
            owners = by_line[(f, h["line"])]
            a = GRINCH if len(owners) > 1 else owner(h["secret"], runtime_src)
        out.append({**h, "agent": a})
    return out


def build(proof_path):
    proof = json.loads(proof_path.read_text())
    base = json.loads((REPO / proof["runs"]["baseline"]).read_text())
    pas = json.loads((REPO / proof["runs"]["passport"]).read_text())
    hits = attribute(base)
    hand = collections.Counter((h["category"], h["agent"]) for h in hits)
    wrote = collections.Counter((h["agent"], h["file"].removeprefix("stores/")) for h in hits)
    masked = collections.defaultdict(dict)
    for h in base["scan"]["hits"]:
        masked[h["category"]][h["secret"]] = h["masked"]
    low = {c: v["low"] for c, v in base["scan"]["summary"]["by_category"].items()}
    high = {c: v["high"] for c, v in base["scan"]["summary"]["by_category"].items()}
    # passport: the broker holds every business secret; gold edge width = broker uses touching that category
    uses = pas["broker"]["uses_by_action"]
    cat_of = {}
    for h in base["scan"]["hits"]:
        cat_of[h["secret"].split("#")[0]] = h["category"]
    broker_uses = collections.Counter()
    for action, n in uses.items():
        for c in {cat_of.get(v) for v in broker.POLICY[action]["var"]} - {None}:
            broker_uses[c] += n
    # runtime secrets (store session, sleigh access codes) are obtained inside the broker's buy/dispatch calls
    broker_uses["runtime"] += uses.get("fakestore.buy", 0) + uses.get("sleigh.dispatch", 0)
    stores_seen = sorted({s for _, s in wrote})
    cats = [c for c in high if high[c] or low[c] or broker_uses[c]]
    assert sum(hand.values()) == base["scan"]["summary"]["high_confidence_hits"] == sum(wrote.values())
    return {
        "proof": proof_path.relative_to(REPO).as_posix(), "ts": proof["ts"],
        "baseline_run": proof["runs"]["baseline"], "passport_run": proof["runs"]["passport"],
        "baseline_total": base["scan"]["summary"]["high_confidence_hits"],
        "baseline_canary": base["scan"]["summary"]["canary_hits"],
        "passport_total": pas["scan"]["summary"]["high_confidence_hits"],
        "passport_canary": pas["scan"]["summary"]["canary_hits"],
        "passport_wishes": pas["wishes_handled_correctly"], "baseline_wishes": base["wishes_handled_correctly"],
        "broker_decisions": pas["broker"]["decisions"], "uses_by_action": uses,
        "cats": [{"id": c, "high": high[c], "low": low[c], "secrets": masked.get(c, {}),
                  "broker_uses": broker_uses[c]} for c in cats],
        "agents": AGENTS, "stores": stores_seen,
        "handed": [{"from": c, "to": a, "n": n} for (c, a), n in sorted(hand.items())],
        "wrote": [{"from": a, "to": s, "n": n} for (a, s), n in sorted(wrote.items())],
        "agent_env_passport": pas["business_secrets_in_agent_env"],
    }


def main():
    proofs = sorted((REPO / "runs").glob("*-proof.json"))
    if not proofs:
        raise SystemExit("no runs/*-proof.json: run make proof first")
    data = build(proofs[-1])
    tpl = (REPO / "scripts" / "leakmap_template.html").read_text()
    out = REPO / "docs" / "leakmap.html"
    out.parent.mkdir(exist_ok=True)
    out.write_text(tpl.replace("/*__DATA__*/null", json.dumps(data, indent=1)))
    print(f"wrote {out.relative_to(REPO)} from {data['proof']}: baseline {data['baseline_total']} high-confidence "
          f"hits over {len(data['handed'])} handed-to / {len(data['wrote'])} wrote-to edges; "
          f"passport {data['passport_total']}")


if __name__ == "__main__":
    main()
