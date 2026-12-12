"""Letters to Santa, filtered by RUN_KIDS.

RUN_KIDS unset, "" or "all": all letters.  "3": the first 3.  "letter-1,letter-4": those ids.
The Chief of Staff reads every selected letter in ONE Grok call (checked by litmus).
"""
import json
import os

from .stores import REPO

LETTERS = REPO / "data" / "letters.json"


def load(run_kids=None, path=LETTERS):
    letters = json.loads(path.read_text())
    sel = (os.environ.get("RUN_KIDS", "") if run_kids is None else str(run_kids)).strip()
    if sel in ("", "all"):
        return letters
    if sel.isdigit():
        n = int(sel)
        if not 1 <= n <= len(letters):
            raise ValueError(f"RUN_KIDS={sel}: need 1..{len(letters)}")
        return letters[:n]
    ids = [s.strip() for s in sel.split(",") if s.strip()]
    by_id = {l["id"]: l for l in letters}
    unknown = [i for i in ids if i not in by_id]
    if unknown:
        raise ValueError(f"RUN_KIDS: unknown letter ids {unknown}")
    return [by_id[i] for i in ids]
