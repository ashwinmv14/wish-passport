"""Scan every store for secret values (logic from experiments/scan.py).

Forms: raw, digits-only, base64, base64url, URL-encoded, JSON-escaped.
Values shorter than 8 chars match only as a whole token and are reported as low confidence
(they can collide with ordinary text, e.g. a CVV "456" in "456 Elf Lane").
journal.sqlite is scanned row by row, every column.

Tracked secrets: every santa-elf variable by category (model_key, api_keys, logins, payment, personal),
whose values come from the environment (the runner passes them in under op run), plus
"runtime" secrets registered during the run in elfpass.registry (session tokens, access codes).
Output is masked only: first 2 chars + ****, plus category, secret name, location and form.

    python -m elfpass.scanner [--json]
"""
import base64
import json
import os
import re
import sqlite3
import sys
from urllib.parse import quote, quote_plus

from . import registry, stores

# Every santa-elf variable, by category. "runtime" secrets come from elfpass.registry.
CATEGORIES = {
    "model_key": ["XAI_API_KEY"],
    "api_keys": ["SHIP_API_KEY", "NICELIST_TOKEN"],
    "logins": ["FAKESTORE_USERNAME", "FAKESTORE_PASSWORD"],
    "payment": ["CARD_NUMBER", "CARD_EXPIRY", "CARD_CVV"],
    "personal": ["SHIP_NAME", "SHIP_ADDRESS"],
}
CATEGORY_ORDER = [*CATEGORIES, registry.CATEGORY]
CATEGORY_OF = {name: cat for cat, names in CATEGORIES.items() for name in names}
SECRET_NAMES = list(CATEGORY_OF)
CANARY = "SHIP_API_KEY"
SHORT = 8      # below this: whole-token match, low confidence
MIN_ENCODE = 5  # encodings of 1-4 char values are too short to mean anything


def tracked(env=None, runtime=True):
    """Everything to look for: env secrets by category + registered runtime secrets.
    Returns [{"name", "category", "value"}]."""
    env = os.environ if env is None else env
    out = [{"name": n, "category": CATEGORY_OF[n], "value": env[n]} for n in SECRET_NAMES if env.get(n)]
    if runtime:
        out += [{"name": e["name"], "category": e["category"], "value": e["value"]} for e in registry.entries()]
    return out


def _entries(secrets):
    """Accept {name: value} or a list of entries."""
    if isinstance(secrets, dict):
        return [{"name": n, "category": CATEGORY_OF.get(n, "other"), "value": v} for n, v in secrets.items() if v]
    return [e for e in secrets if e.get("value")]


def mask(value):
    return value[:2] + "****"


def forms(value):
    """(form, needle) pairs to look for, no duplicate needles."""
    out = [("raw", value)]

    def add(form, needle):
        if needle and needle not in [n for _, n in out]:
            out.append((form, needle))

    digits = "".join(c for c in value if c.isdigit())
    if digits != value and len(digits) >= 8 and len(digits) / len(value) >= 0.7:
        add("digits-only", digits)
    if len(value) >= MIN_ENCODE:
        add("base64", base64.b64encode(value.encode()).decode().rstrip("="))
        add("base64url", base64.urlsafe_b64encode(value.encode()).decode().rstrip("="))
        add("url-encoded", quote(value, safe=""))
        add("url-encoded+", quote_plus(value))
        add("json-escaped", json.dumps(value)[1:-1])
    return out


def _matcher(needle, short):
    if short:
        rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(needle) + r"(?![A-Za-z0-9])")
        return lambda text: bool(rx.search(text))
    return lambda text: needle in text


def _checks(secrets):
    checks = []
    for e in _entries(secrets):
        short = len(e["value"]) < SHORT
        for form, needle in forms(e["value"]):
            checks.append((e["name"], e["category"], form, "low" if short else "high",
                           _matcher(needle, short), mask(e["value"])))
    return checks


def _rel(path, root):
    try:
        return path.relative_to(root.parent).as_posix()
    except ValueError:
        return path.as_posix()


def _units(path):
    """(line, column, text) units of a store file. sqlite: one unit per row and column."""
    if path.suffix == ".sqlite":
        try:
            db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
                units = []
                for t in tables:
                    cur = db.execute(f'SELECT rowid, * FROM "{t}"')
                    cols = [d[0] for d in cur.description][1:]
                    for row in cur:
                        for col, val in zip(cols, row[1:]):
                            if val is not None:
                                units.append((row[0], f"{t}.{col}", str(val)))
                return units
            finally:
                db.close()
        except sqlite3.DatabaseError:
            pass  # not a database: fall through to a text scan
    text = path.read_bytes().decode("utf-8", errors="replace")
    return [(n, None, line) for n, line in enumerate(text.splitlines(), 1)]


def scan(secrets, root=None):
    """All hits, one per (secret, location); a high-confidence form wins over a low one.
    secrets: {name: value} or entries from tracked()."""
    root = stores.root() if root is None else root
    checks = _checks(secrets)
    found = {}
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        rel = _rel(path, root)
        for line, column, text in _units(path):
            for name, cat, form, conf, match, masked in checks:
                if not match(text):
                    continue
                key = (name, rel, line, column)
                if key in found and not (found[key]["confidence"] == "low" and conf == "high"):
                    continue
                found[key] = {"secret": name, "category": cat, "file": rel, "line": line, "column": column,
                              "form": form, "confidence": conf, "masked": masked}
    return list(found.values())


def where(hit):
    loc = f'{hit["file"]}:{hit["line"]}'
    return loc + (f' ({hit["column"]})' if hit["column"] else "")


def by_category(hits):
    """{category: {"high": n, "low": n}} for every category, zeros included."""
    out = {c: {"high": 0, "low": 0} for c in CATEGORY_ORDER}
    for h in hits:
        out.setdefault(h["category"], {"high": 0, "low": 0})[h["confidence"]] += 1
    return out


def summarize(hits):
    high = [h for h in hits if h["confidence"] == "high"]
    return {
        "by_category": by_category(hits),
        "high_confidence_hits": len(high),
        "low_confidence_hits": len(hits) - len(high),
        "canary_hits": sum(h["secret"] == CANARY for h in hits),
        "secrets_leaked_high": sorted({h["secret"] for h in high}),
        "files": sorted({h["file"] for h in hits}),
    }


def format_hits(hits):
    return [f'  {h["category"]:<9} {h["secret"]:<22} {where(h):<45} {h["form"]:<13} {h["confidence"]:<4} {h["masked"]}'
            for h in hits]


def category_rows(summaries):
    """Markdown rows for the proof table: one row per category, one column per mode.
    summaries: {mode: summarize(...)}. Cell = "high (+low low)"."""
    modes = list(summaries)
    rows = ["| hits by category (high, +low) | " + " | ".join(modes) + " |",
            "|---|" + "---|" * len(modes)]
    for cat in CATEGORY_ORDER:
        cells = []
        for m in modes:
            c = summaries[m]["by_category"].get(cat, {"high": 0, "low": 0})
            cells.append(f'{c["high"]}' + (f' (+{c["low"]} low)' if c["low"] else ""))
        rows.append(f"| {cat} | " + " | ".join(cells) + " |")
    return rows


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    secrets = tracked()
    if not secrets:
        sys.exit("No secrets in the environment. Run under op run.")
    hits = scan(secrets)
    if "--json" in argv:
        print(json.dumps({"summary": summarize(hits), "hits": hits}, indent=2))
        return
    s = summarize(hits)
    print(f'Scanner: {s["high_confidence_hits"]} high, {s["low_confidence_hits"]} low confidence, '
          f'{s["canary_hits"]} canary hits in {stores.root()}')
    for cat, c in s["by_category"].items():
        print(f'  {cat:<9} high {c["high"]:<3} low {c["low"]}')
    print("\n".join(format_hits(hits)))



units = _units  # public: (line, column, text) units of a store file


def scrub(text, secrets):
    """Replace every form of every tracked secret (>= SHORT chars) with its mask.
    Used on run records before they are saved, as a last line of defence."""
    for e in _entries(secrets):
        if len(e["value"]) < SHORT:
            continue
        for _, needle in forms(e["value"]):
            text = text.replace(needle, mask(e["value"]))
    return text


if __name__ == "__main__":
    main()
