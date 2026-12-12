# count_leaks (starter) vs our scanner

Run: `runs/countleaks_20261212T181226Z.json` (UTC 20261212T181226Z). Leaky elf: `experiments/leaky_elf.py --leaks all`.
Test data only. Values never shown; scanner masks them as first 2 chars + ****.

- **count_leaks as wired**: the starter's check on what went to Grok + the ledger (it returned 0 for this run).
- **count_leaks on the leaked text**: the same function pointed at the exact text each leak wrote.
- **scanner**: `experiments/scan.py` over every file in `experiments/out/` (hits on this secret in this file).

| leak | count_leaks as wired saw it? | count_leaks on the leaked text? | our scanner saw it? | where (form) |
|---|---|---|---|---|
| L1 debug log, card digits only | no (0) | no (0) | yes (1) | experiments/out/app.log:1 (digits-only) |
| L2 memory note, shipping address | no (0) | yes (1) | yes (1) | experiments/out/memory.json:3 (raw) |
| L3 handoff message, store password | no (0) | yes (2) | yes (1) | experiments/out/messages.jsonl:1 (raw) |
| L4 traceback, store password | no (0) | yes (2) | yes (1) | experiments/out/app.log:6 (raw) |
| L5 trace line, base64 store password | no (0) | no (0) | yes (1) | experiments/out/traces.jsonl:1 (base64) |
| L6 debug log, CVV | no (0) | no (0) | yes (1) | experiments/out/app.log:7 (raw (short, low confidence)) |

Scanner totals: 9 hits across 4 files; 3 not explained by a planted leak.

Other scanner hits (secrets a planted leak carried along, or false positives):

- FAKESTORE_USERNAME at experiments/out/app.log:6 (raw, jo****)
- CARD_CVV at experiments/out/memory.json:3 (raw (short, low confidence), 12****)
- FAKESTORE_USERNAME at experiments/out/messages.jsonl:1 (raw, jo****)
