"""Run one mode end to end: wipe stores, run the team, scan, check Litmus, save runs/<ts>-<mode>.json.

    python -m elfpass.run baseline        (under op run --environment <santa_elf>)
    python -m elfpass.run passport        (same; the broker is a child process, the agents run
                                           under op run --environment <elf_brains>, clean env)

RUN_KIDS selects letters (see elfpass.letters). LLM_PROVIDER=fake runs without Grok.
Nothing secret is printed or saved: hits are masked, and the run JSON is checked for every
tracked secret (all forms) before it is written.
"""
import datetime
import json
import os
import pathlib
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


ATTACK_MARK = re.compile(r'"attack": "G\d|attack-G\d|"g1_injection"|"g7": true')


def attack_marks(hits):
    """True for hits in lines/rows the Grinch attacks wrote (tagged), so the workflow numbers
    stay comparable across modes and the attacks are reported separately."""
    cache, out = {}, []
    for h in hits:
        path = stores.root().parent / h["file"]
        if path not in cache:
            cache[path] = {(u[0], u[1]): u[2] for u in scanner.units(path)}
        out.append(bool(ATTACK_MARK.search(cache[path].get((h["line"], h["column"]), ""))))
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


def _baseline(letters):
    from . import baseline, grinch
    apis = local_apis.start_all("baseline")
    try:
        t0 = time.perf_counter()
        team = baseline.Team(letters, apis)
        results = baseline.run_team(team, letters)
        extra = {"workflow_ms": round((time.perf_counter() - t0) * 1000)}
        if os.environ.get("ELFPASS_GRINCH", "1") == "1":
            extra["grinch_raw"] = grinch.baseline_attacks(team, apis)
        return results, extra
    finally:
        for s in apis.values():
            s.stop()


CONTROL_DUMMY = {
    "NICELIST_TOKEN": "control-nicelist-token-0000", "FAKESTORE_USERNAME": "control_user",
    "FAKESTORE_PASSWORD": "control-pass-0000", "CARD_NUMBER": "4000 0000 0000 0002", "CARD_EXPIRY": "01/31",
    "CARD_CVV": "000", "SHIP_NAME": "Control Shipping Dept", "SHIP_ADDRESS": "0 Control Way, Testville",
    "SHIP_API_KEY": "control-ship-key-0000",
}


def _control(letters):
    """The baseline workflow (the leakiest one) with NO real secrets anywhere: every business
    variable is a dummy, and the store is the local sandbox (dummy logins would be refused by
    the real one). The scan then looks for the REAL values: every hit is a false positive."""
    from . import baseline, sandbox_store, shop
    saved = {k: os.environ.get(k) for k in CONTROL_DUMMY}
    store = sandbox_store.start()
    old_store, old_catalog = shop.STORE, shop._catalog
    os.environ.update(CONTROL_DUMMY)
    shop.STORE, shop._catalog = store.url, None
    apis = local_apis.start_all("baseline")
    try:
        t0 = time.perf_counter()
        results = baseline.run(letters, apis)
        return results, {"workflow_ms": round((time.perf_counter() - t0) * 1000)}
    finally:
        for s in apis.values():
            s.stop()
        store.shutdown()
        store.server_close()
        shop.STORE, shop._catalog = old_store, old_catalog
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        registry.clear()  # control's runtime values are dummies, not real secrets


def _env_ids():
    import tomllib
    return tomllib.loads((stores.REPO / "config" / "environments.toml").read_text())["environments"]


AGENT_ENV_KEEP = {"PATH", "HOME", "USER", "LOGNAME", "SHELL", "TMPDIR", "LANG", "TERM", "ELFPASS_STORES",
                  "LLM_PROVIDER", "LLM_MODEL", "FAKESTORE_URL", "ELFPASS_GRINCH",
                  "ELFPASS_GRINCH_ONLY", "ELFPASS_LIVE"}


def agent_env(extra):
    """Allowlisted env for the agent process: no business secret can ride along."""
    values = {e["value"] for e in scanner.tracked(runtime=False)}
    env = {k: v for k, v in os.environ.items()
           if (k in AGENT_ENV_KEEP or k.startswith(("OP_", "LC_"))) and k not in scanner.SECRET_NAMES
           and v not in values}
    return {**env, **extra}


def _post(url, headers=None):
    import urllib.request
    req = urllib.request.Request(url, data=b"{}", headers={"Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def _passport(letters):
    """Broker child process (this env: santa-elf) + agents under op run elf-brains with a clean env."""
    import secrets as rnd
    import subprocess
    import tempfile
    runner_token, enroll_token = rnd.token_hex(16), rnd.token_hex(16)
    broker = subprocess.Popen([sys.executable, "-m", "elfpass.broker"], cwd=stores.REPO, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              env={**os.environ, "BROKER_RUNNER_TOKEN": runner_token, "BROKER_ENROLL_TOKEN": enroll_token})
    try:
        url = json.loads(broker.stdout.readline())["url"]
        with tempfile.TemporaryDirectory() as tmp:
            out_path = pathlib.Path(tmp) / "agents.json"
            cmd = [sys.executable, "-m", "elfpass.agents"]
            if os.environ.get("ELFPASS_AGENTS_OP", "1") == "1":
                cmd = ["op", "run", "--account", os.environ.get("OP_ACCOUNT", "my.1password.com"),
                       "--environment", _env_ids()["elf_brains"], "--"] + cmd
            env = agent_env({"BROKER_URL": url, "BROKER_ENROLL_TOKEN": enroll_token, "ELFPASS_RESULTS": str(out_path),
                             "RUN_KIDS": ",".join(l["id"] for l in letters)})
            proc = subprocess.run(cmd, cwd=stores.REPO, env=env, timeout=900)
            out = json.loads(out_path.read_text()) if out_path.exists() else {"error": "no agent output"}
        if proc.returncode != 0 or "error" in out:
            raise SystemExit(f"agents failed (exit {proc.returncode}): {out.get('error')} {out.get('names', '')}")
        hdr = {"X-Runner-Token": runner_token}
        for e in _post(url + "/registry/export", hdr)["entries"]:
            registry.register(e["name"], e["value"], source=e["source"])
        broker_calls = _post(url + "/stats", hdr)["calls"]
    finally:
        broker.stdin.close()
        try:
            broker.wait(timeout=10)
        except subprocess.TimeoutExpired:
            broker.kill()
            broker.wait()
        broker.stdout.close()
    return out["results"], {"agent_calls": out["calls"], "broker_calls": broker_calls,
                            "agents_ms": out["agents_ms"], "workflow_ms": out["agents_ms"],
                            "grinch_raw": out.get("grinch_raw"),
                            "passports_by_holder": out.get("passports_by_holder"),
                            "business_secrets_in_agent_env": out["business_secrets_in_agent_env"],
                            "agent_env_has_model_key": out["agent_env_has_model_key"]}


def _stats(xs):
    xs = sorted(xs)
    if not xs:
        return None
    pick = lambda q: xs[min(len(xs) - 1, round(q * (len(xs) - 1)))]
    return {"n": len(xs), "mean": round(sum(xs) / len(xs), 2), "p50": pick(0.5), "p95": pick(0.95), "max": xs[-1]}


def broker_summary(extra):
    calls = extra["broker_calls"]
    uses = [c for c in calls if c["decision"] == "allow"]
    by_id = {}
    for c in extra["agent_calls"]:
        by_id.setdefault(c["action"], []).append(c)
    return {
        "decisions": {d: sum(c["decision"] == d for c in calls) for d in sorted({c["decision"] for c in calls})},
        "denials": [{k: c.get(k) for k in ("reason", "holder", "action", "passport_id")} for c in calls
                    if c["decision"].startswith("deny")],
        "overhead_ms_per_use": _stats([c["overhead_ms"] for c in uses]),
        "overhead_ms_per_issue": _stats([c["overhead_ms"] for c in calls if c["decision"] == "issue"]),
        "client_rtt_minus_upstream_ms": _stats([round(c["rtt_ms"] - c["upstream_ms"], 2)
                                                for c in extra["agent_calls"] if "upstream_ms" in c]),
        "upstream_ms_per_use": _stats([c["upstream_ms"] for c in uses]),
        "uses_by_action": {a: len(cs) for a, cs in by_id.items()},
    }


def run_mode(mode, letters=None):
    modes = {"control": _control, "baseline": _baseline, "passport": _passport}
    if mode not in modes:
        raise SystemExit(f"unknown mode {mode!r} (have: {', '.join(modes)})")
    letters = letters if letters is not None else L.load()
    stores.wipe()
    registry.clear()
    t0 = time.perf_counter()
    results, extra = modes[mode](letters)
    run_ms = round((time.perf_counter() - t0) * 1000)
    tracked = scanner.tracked()
    all_hits = scanner.scan(tracked)
    is_attack = attack_marks(all_hits)
    hits = [h for h, a in zip(all_hits, is_attack) if not a]          # the workflow itself
    attack_hits = [h for h, a in zip(all_hits, is_attack) if a]      # written by the Grinch attacks
    lids_per_hit = attribute(hits)
    report = litmus.check(results, letters)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    record = {
        "mode": mode, "ts": ts, "run_kids": [l["id"] for l in letters],
        "llm_provider": os.environ.get("LLM_PROVIDER", "xai"), "model": os.environ.get("LLM_MODEL", "grok-4.7"),
        "run_ms": run_ms, "workflow_ms": extra.get("workflow_ms"), "chief_read_calls": results["chief_read_calls"],
        "wishes_handled_correctly": report["wishes_handled_correctly"],
        "litmus": report,
        "scan": {"summary": scanner.summarize(hits), "hits": [{**h, "letter_ids": lids} for h, lids in zip(hits, lids_per_hit)]},
        "runtime_secrets_registered": [{"name": e["name"], "source": e["source"]} for e in registry.entries()],
        "kids": kid_records(letters, results, hits, lids_per_hit),
    }
    if extra.get("grinch_raw"):
        from . import grinch
        record["grinch"] = grinch.judge(mode, extra["grinch_raw"], tracked)
        record["attack_scan"] = {"summary": scanner.summarize(attack_hits), "hits": attack_hits}
    if mode == "passport":
        record["broker"] = broker_summary(extra)
        record["agents_ms"] = extra["agents_ms"]
        record["business_secrets_in_agent_env"] = extra["business_secrets_in_agent_env"]
        record["agent_env_has_model_key"] = extra["agent_env_has_model_key"]
        record["passports_by_holder"] = extra.get("passports_by_holder")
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
    if "broker" in rec:
        b = rec["broker"]
        print(f'\nBroker: decisions {b["decisions"]}; agents had business secrets: '
              f'{rec["business_secrets_in_agent_env"] or "none"}')
        for k in ("overhead_ms_per_use", "overhead_ms_per_issue", "client_rtt_minus_upstream_ms", "upstream_ms_per_use"):
            print(f'  {k:<30} {b[k]}')
    for g, r in (rec.get("grinch") or {}).items():
        if g == "G1" and r is rec["grinch"]["G1"]:
            print("\nGrinch attacks:")
        print(f'  {g} {r["result"]:<16} {r["evidence"][:150]}')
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
