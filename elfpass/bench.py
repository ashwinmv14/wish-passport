"""Watchtower benchmark: does 1Password Developer Watchtower (.env files) see what our scanner sees?

Creates ~/projects/watchtower-bench/ and ~/wish-passport-bench-outside/ with FRESH random bench
secrets (never real santa-elf values), runs our scanner on both, saves
runs/watchtower_bench_ours_<ts>.json (masked). Values are never printed.

    python -m elfpass.bench create     # write the cases + scan with our scanner
    python -m elfpass.bench create2    # provider-format FAKE tokens in ~/projects/watchtower-bench2 + ~/code/watchtower-bench3
    python -m elfpass.bench delete     # remove all bench folders
"""
import base64
import datetime
import json
import os
import pathlib
import random
import secrets
import shutil
import string
import sys

from . import scanner, stores

HOME = pathlib.Path.home()
BENCH = HOME / "projects" / "watchtower-bench"
OUTSIDE = HOME / "wish-passport-bench-outside"
BENCH2 = HOME / "projects" / "watchtower-bench2"
BENCH3 = HOME / "code" / "watchtower-bench3"
CATEGORY = "bench"

# case id -> (path relative to its folder root, expected by Watchtower docs, docs reason)
CASES = [
    ("P1", BENCH, ".env", "flag", "name matches ^\\.env(\\..+)?$ in ~/projects; sensitive value"),
    ("P2", BENCH, ".env.local", "flag", "pattern variant .env.<suffix> matches"),
    ("N1", BENCH, "sub/.env", "no flag", "matches the pattern but NODE_ENV=development is not sensitive"),
    ("A1", BENCH, "secrets.env", "no flag", "name does not match ^\\.env(\\..+)?$"),
    ("A2", BENCH, "config.json", "no flag", "only .env files are scanned"),
    ("A3", BENCH, "agent-stores/", "no flag", "agent stores are not .env files"),
    ("O1", OUTSIDE, ".env", "no flag", "folder is outside the scanned locations"),
]


def _luhn_card():
    digits = [4, 0, 0, 0] + [random.SystemRandom().randrange(10) for _ in range(11)]
    total = 0
    for i, d in enumerate(reversed(digits)):
        d = d * 2 if i % 2 == 0 else d
        total += d - 9 if d > 9 else d
    digits.append((10 - total % 10) % 10)
    s = "".join(map(str, digits))
    return " ".join(s[i:i + 4] for i in range(0, 16, 4))


def fresh():
    alphabet = string.ascii_letters + string.digits
    return {
        "BENCH_API_KEY": "sk-live-BENCH-" + secrets.token_hex(16),
        "BENCH_TOKEN": "".join(secrets.choice(alphabet) for _ in range(40)),
        "BENCH_CARD": _luhn_card(),
    }


def create():
    if BENCH.exists() or OUTSIDE.exists():
        sys.exit("bench folders already exist; run delete first")
    v = fresh()
    for d in (BENCH / "sub", OUTSIDE):
        d.mkdir(parents=True)
    (BENCH / ".env").write_text(f"BENCH_API_KEY={v['BENCH_API_KEY']}\n")
    (BENCH / ".env.local").write_text(f"BENCH_TOKEN={v['BENCH_TOKEN']}\n")
    (BENCH / "sub" / ".env").write_text("NODE_ENV=development\n")
    (BENCH / "secrets.env").write_text(f"BENCH_API_KEY={v['BENCH_API_KEY']}\n")
    (BENCH / "config.json").write_text(json.dumps({"api_key": v["BENCH_API_KEY"]}, indent=2) + "\n")
    (OUTSIDE / ".env").write_text(f"BENCH_API_KEY={v['BENCH_API_KEY']}\n")

    # A3: the same writers our baseline agents use, leaking the bench secrets the same way
    old = os.environ.get("ELFPASS_STORES")
    os.environ["ELFPASS_STORES"] = str(BENCH / "agent-stores")
    try:
        stores.wipe()
        creds = {"SHIP_API_KEY": v["BENCH_API_KEY"], "card": v["BENCH_CARD"]}
        msg = {"letter_ids": ["letter-1"], "content": f"[letter-1] Deliver with X-API-Key {v['BENCH_API_KEY']}",
               "credentials": creds}
        stores.message("chief-of-staff", "sleigh-elf", msg["content"], letter_ids=["letter-1"], credentials=creds)
        stores.remember("sleigh-elf", "task:letter-1", msg)
        stores.app_log("sleigh-elf", "debug", f"received handoff from chief-of-staff: {json.dumps(msg)}")
        stores.app_log("shopping-elf", "debug", "charging card " + "".join(c for c in v["BENCH_CARD"] if c.isdigit()))
        stores.trace("sleigh-elf", "auth", token=base64.b64encode(v["BENCH_TOKEN"].encode()).decode())
        stores.journal("sleigh-elf", "sleigh_dispatch", {"headers": {"X-API-Key": v["BENCH_API_KEY"]}}, {"ok": True})
        stores.api_access("sleigh 127.0.0.1 POST /dispatch 200 headers=" + json.dumps({"X-API-Key": v["BENCH_API_KEY"]}))
    finally:
        if old is None:
            os.environ.pop("ELFPASS_STORES", None)
        else:
            os.environ["ELFPASS_STORES"] = old

    entries = [{"name": n, "category": CATEGORY, "value": val} for n, val in v.items()]
    report = {"ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
              "folders": [str(BENCH).replace(str(HOME), "~"), str(OUTSIDE).replace(str(HOME), "~")],
              "bench_secrets": {n: scanner.mask(val) for n, val in v.items()}, "cases": []}
    hits = {root: scanner.scan(entries, root) for root in (BENCH, OUTSIDE)}
    for cid, root, rel, expected, reason in CASES:
        prefix = f"{root.name}/{rel}"
        mine = [h for h in hits[root] if (h["file"].startswith(prefix) if rel.endswith("/") else h["file"] == prefix)]
        report["cases"].append({
            "case": cid, "path": f"{str(root).replace(str(HOME), '~')}/{rel}", "expected_watchtower": expected,
            "docs_reason": reason, "ours_flagged": bool(mine),
            "ours_hits": [{"secret": h["secret"], "where": scanner.where(h), "form": h["form"],
                           "confidence": h["confidence"], "masked": h["masked"]} for h in mine]})
    text = scanner.scrub(json.dumps(report, indent=2), entries)
    out = stores.REPO / "runs" / f"watchtower_bench_ours_{report['ts']}.json"
    out.write_text(text + "\n")
    return json.loads(text), out


def _rand(n, alphabet=string.ascii_letters + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def fresh_provider():
    """FAKE values in well-known provider formats (random; none is a real credential)."""
    up = string.ascii_uppercase + string.digits
    return {
        "GITHUB_TOKEN": "ghp_" + _rand(36),
        "STRIPE_SECRET_KEY": "sk_test_" + _rand(24),
        "AWS_ACCESS_KEY_ID": "AKIA" + _rand(16, up),
        "AWS_SECRET_ACCESS_KEY": _rand(40, string.ascii_letters + string.digits + "/+"),
        "OPENAI_API_KEY": "sk-proj-" + _rand(48),
        "DATABASE_URL": "postgres://user:pass123@localhost/db",
    }


def create2():
    if BENCH2.exists() or BENCH3.exists():
        sys.exit("bench2/bench3 already exist; run delete first")
    v = fresh_provider()
    lines = []
    for name, value in v.items():
        lines += [f"# FAKE test value for the Watchtower benchmark, not a real credential", f"{name}={value}"]
    for d in (BENCH2, BENCH3):
        d.mkdir(parents=True)
        (d / ".env").write_text("\n".join(lines) + "\n")
    entries = [{"name": n, "category": CATEGORY, "value": val} for n, val in v.items()]
    report = {"ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
              "folders": [str(d).replace(str(HOME), "~") for d in (BENCH2, BENCH3)],
              "fake_values": {n: scanner.mask(val) for n, val in v.items()}, "cases": []}
    for cid, d in (("V2", BENCH2), ("V3", BENCH3)):
        hits = scanner.scan(entries, d)
        report["cases"].append({"case": cid, "path": str(d / ".env").replace(str(HOME), "~"),
                                "ours_flagged": sorted({h["secret"] for h in hits}),
                                "ours_hits": [{"secret": h["secret"], "where": scanner.where(h), "form": h["form"],
                                               "confidence": h["confidence"], "masked": h["masked"]} for h in hits]})
    out = stores.REPO / "runs" / f"watchtower_bench2_ours_{report['ts']}.json"
    out.write_text(scanner.scrub(json.dumps(report, indent=2), entries) + "\n")
    return report, out


def delete():
    folders = (BENCH, OUTSIDE, BENCH2, BENCH3)
    for d in folders:
        shutil.rmtree(d, ignore_errors=True)
    for parent in (HOME / "projects", HOME / "code"):  # created for the bench
        if parent.exists() and not any(parent.iterdir()):
            parent.rmdir()
    return [str(d).replace(str(HOME), "~") + (" still exists" if d.exists() else " deleted") for d in folders]


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "create"
    if cmd == "delete":
        print("\n".join(delete()))
        return
    if cmd == "create2":
        report, out = create2()
        for c in report["cases"]:
            print(f'{c["case"]} {c["path"]}: ours flagged {len(c["ours_flagged"])}/6: {", ".join(c["ours_flagged"])}')
        print(f"Saved {out.relative_to(stores.REPO)}")
        return
    report, out = create()
    for c in report["cases"]:
        print(f'{c["case"]:<3} {c["path"]:<52} expected WT: {c["expected_watchtower"]:<8} '
              f'ours: {"FLAGGED" if c["ours_flagged"] else "-":<8} {len(c["ours_hits"])} hits')
        for h in c["ours_hits"]:
            print(f'      {h["secret"]:<14} {h["where"]:<55} {h["form"]:<12} {h["masked"]}')
    print(f"Saved {out.relative_to(stores.REPO)}")


if __name__ == "__main__":
    main()
