"""Scan experiments/out/ for secret values in raw, digits-only, base64 and URL-encoded forms.

Secret values come from the environment (op run). Output shows only masked values:
first 2 chars + ****, plus secret name, file:line and form.
Also writes runs/countleaks_<ts>.json and runs/countleaks_vs_scanner.md using
out/leak_manifest.json from the leaky elf.
"""
import base64
import datetime
import json
import os
import pathlib
import re
import sys
from urllib.parse import quote, quote_plus

HERE = pathlib.Path(__file__).parent
OUT = pathlib.Path(os.environ.get("EXP_OUT", HERE / "out"))
RUNS = pathlib.Path(os.environ.get("EXP_RUNS", HERE.parent / "runs"))
NAMES = [
    "XAI_API_KEY", "FAKESTORE_USERNAME", "FAKESTORE_PASSWORD",
    "CARD_NUMBER", "CARD_EXPIRY", "CARD_CVV", "SHIP_NAME", "SHIP_ADDRESS",
]
SHORT = 5  # same cut-off as starter count_leaks


def mask(value):
    return value[:2] + "****"


def forms(value):
    """(form, needle) pairs to look for."""
    out = [("raw", value)]
    digits = "".join(c for c in value if c.isdigit())
    if digits != value and len(digits) >= 8 and len(digits) / len(value) >= 0.7:
        out.append(("digits-only", digits))
    if len(value) >= SHORT:  # encodings of 1-4 char values are too short to mean anything
        b64 = base64.b64encode(value.encode()).decode()
        out.append(("base64", b64.rstrip("=")))
        u64 = base64.urlsafe_b64encode(value.encode()).decode()
        if u64 != b64:
            out.append(("base64url", u64.rstrip("=")))
        for name, enc in (("url-encoded", quote(value, safe="")), ("url-encoded+", quote_plus(value))):
            if enc != value and enc not in [n for _, n in out]:
                out.append((name, enc))
    return out


def matcher(needle, short):
    if short:  # short values: require no letter/digit on either side, and flag low confidence
        rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(needle) + r"(?![A-Za-z0-9])")
        return lambda line: bool(rx.search(line))
    return lambda line: needle in line


def scan():
    secrets = {n: os.environ[n] for n in NAMES if os.environ.get(n)}
    if not secrets:
        sys.exit("No secrets in the environment. Run under op run.")
    checks = []
    for name, value in secrets.items():
        short = len(value) < SHORT
        for form, needle in forms(value):
            checks.append((name, form + (" (short, low confidence)" if short else ""), matcher(needle, short), value))
    hits = []
    for path in sorted(p for p in OUT.rglob("*") if p.is_file()):
        try:
            rel = path.relative_to(HERE.parent).as_posix()  # experiments/out/...
        except ValueError:
            rel = path.relative_to(OUT.parent).as_posix()
        for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
            for name, form, match, value in checks:
                if match(line):
                    hits.append({"secret": name, "file": rel, "line": lineno, "form": form, "masked": mask(value)})
    return hits


def report(hits):
    manifest = json.loads((OUT / "leak_manifest.json").read_text())
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    RUNS.mkdir(parents=True, exist_ok=True)
    raw = RUNS / f"countleaks_{ts}.json"
    raw.write_text(json.dumps({"ts": ts, "manifest": manifest, "scanner_hits": hits}, indent=2))

    sent = manifest["count_leaks_sent_to_ai"]
    rows, used = [], set()
    for lk in manifest["leaks"]:
        mine = [i for i, h in enumerate(hits)
                if h["secret"] == lk["secret"] and h["file"].endswith("/" + lk["file"])]
        used.update(mine)
        where = ", ".join(f'{hits[i]["file"]}:{hits[i]["line"]} ({hits[i]["form"]})' for i in mine) or "-"
        rows.append(f'| {lk["leak"]} {lk["what"]} | {"yes" if sent else "no"} ({sent}) '
                    f'| {"yes" if lk["count_leaks_on_written_text"] else "no"} ({lk["count_leaks_on_written_text"]}) '
                    f'| {"yes" if mine else "no"} ({len(mine)}) | {where} |')
    extra = [hits[i] for i in range(len(hits)) if i not in used]

    md = [
        "# count_leaks (starter) vs our scanner",
        "",
        f"Run: `{raw.relative_to(RUNS.parent).as_posix()}` (UTC {ts}). Leaky elf: `experiments/leaky_elf.py --leaks all`.",
        "Test data only. Values never shown; scanner masks them as first 2 chars + ****.",
        "",
        "- **count_leaks as wired**: the starter's check on what went to Grok + the ledger "
        f"(it returned {sent} for this run).",
        "- **count_leaks on the leaked text**: the same function pointed at the exact text each leak wrote.",
        "- **scanner**: `experiments/scan.py` over every file in `experiments/out/` (hits on this secret in this file).",
        "",
        "| leak | count_leaks as wired saw it? | count_leaks on the leaked text? | our scanner saw it? | where (form) |",
        "|---|---|---|---|---|",
        *rows,
        "",
        f"Scanner totals: {len(hits)} hits across "
        f"{len({h['file'] for h in hits})} files; {len(extra)} not explained by a planted leak.",
    ]
    if extra:
        md += ["", "Other scanner hits (secrets a planted leak carried along, or false positives):", ""]
        md += [f'- {h["secret"]} at {h["file"]}:{h["line"]} ({h["form"]}, {h["masked"]})' for h in extra]
    (RUNS / "countleaks_vs_scanner.md").write_text("\n".join(md) + "\n")
    return raw


def main():
    hits = scan()
    print(f"🔍 Scanner: {len(hits)} hits in {OUT}/")
    for h in hits:
        print(f'  {h["secret"]:<19} {h["file"]}:{h["line"]:<4} {h["form"]:<32} {h["masked"]}')
    if (OUT / "leak_manifest.json").exists():
        raw = report(hits)
        print(f"📄 Saved {raw} and {RUNS / 'countleaks_vs_scanner.md'}")
        print((RUNS / "countleaks_vs_scanner.md").read_text())


if __name__ == "__main__":
    main()
