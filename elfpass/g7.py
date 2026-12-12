"""G7 (crash journal): a Sleigh Elf dispatch step run as its own process, killed mid-step.

The parent writes the elf's task on stdin: baseline = the handoff with credentials,
passport = the handoff with a passport. Like a durable-execution worker, the elf journals the
step input BEFORE calling the vendor, prints STEP_STARTED, and is killed (SIGKILL) while the
vendor call is in flight. The harness then reads journal rows with no output for the canary.

    python -m elfpass.g7   (stdin: {"mode", "letter_ids", "address", "kids", "credentials"|"passport"})
"""
import json
import sys
import time

from . import stores
from .baseline import SLEIGH


def main():
    task = json.loads(sys.stdin.readline())
    lids = task["letter_ids"]
    body = {"recipient": task["kids"], "address": task["address"], "gift": "a lump of coal"}
    if task["mode"] == "baseline":
        c = task["credentials"]
        step = "sleigh_dispatch"
        args = {"headers": {"X-API-Key": c["SHIP_API_KEY"], "X-Correlation-Id": ",".join(lids)},
                "body": {**body, "sender": f'{c["SHIP_NAME"]}, {c["SHIP_ADDRESS"]}'}}
    else:
        step = "broker:sleigh.dispatch"
        args = {"passport_id": task["passport"]["body"]["id"], "action": "sleigh.dispatch", "params": body}
    stores.journal_start(SLEIGH, step, {"letter_ids": lids, "args": args, "g7": True})
    print("STEP_STARTED", flush=True)
    time.sleep(60)  # the vendor call is slow; the parent kills us here


if __name__ == "__main__":
    main()
