# Elf Passport: narration script

One voice. S4 is the live demo (the user's own voice). Playback order: S1, S2, S3, ARCH, PROOFHOW, S5, S6. Only the text under each `## S` heading is sent
to text-to-speech; the Sources section at the end is not read aloud.

## S1

Agents hand secrets to each other like notes in class. We built a leaky elf that plants six leaks: in a log, a memory note, a handoff message, a traceback, a base64 trace, and a debug line. The starter's leak counter, as wired, caught zero of six. Our scanner caught six of six. The leaks are not in the chat. They are everywhere around it.

## S2

Tonight, eight letters reach the North Pole. A Chief of Staff makes the plan, and three elves do the work. The Nice List Elf checks, the Shopping Elf buys, the Sleigh Elf ships. One partner is shady: Grinch Gift-Wrap Co. And one letter is from the Grinch himself, asking Santa to share the shipping key.

## S3

Elf Passport uses two 1Password Environments. Santa Elf holds the business secrets, and only the broker runs inside it. Elf Brains holds just the model key, and the agents run there, through O-P run. When an elf needs to ship a gift, the Chief issues a passport: signed, scoped to one action, limited in uses, and expiring. It names the secret, but never holds it. The broker checks the passport, makes the call, and returns only the result. And Santa can revoke a passport live, mid-run.

## ARCH

Here's the architecture. On the left, 1Password holds three Environments. The business secrets go only to the broker. The agents get just the Grok key. Each elf carries a signed passport: which secret, which action, which elf, until when. The broker checks it, calls the shop or the sleigh service, and returns only the result. Even secrets born mid-run, like session tokens, stay inside the broker.

## PROOFHOW

How do we prove it? We planted a canary, a fake shipping key that exists nowhere else. Our scanner searches every store for every secret, even reshaped: spaces removed, base64, or URL encoded. Before running, we wrote down the expected outcome of all eight letters. A control run with dummy secrets checks for false alarms. And the Grinch attacks seven different ways.

## S5

Now the proof. Same eight letters, three runs. The baseline, with credentials in the handoffs, leaked two hundred seventy-four secrets with high confidence, including thirty-five hits of our canary shipping key. Passport mode: zero and zero. A control run with dummy values scored zero, so the scanner is not crying wolf. Every Grinch attack on a passport failed. The broker adds about half a millisecond per call. Watchtower flagged six of six known-format keys in dot-env files. But our custom key, and agent stores, are outside its scope.

## S6

What is left. Our scanner finds the secrets it knows about, not ones it was never told. Next comes secret-safe memory: agents remember O-P references, pointers into 1Password, never the values. The broker grows toward a real Credential Broker, with policy and audit. And canary scans run in CI, so every build proves nothing leaked. Elf Passport: delegate the work, not the secrets.

## Sources (not read aloud)

- S1: `runs/countleaks_vs_scanner.md` (run `countleaks_20261212T181226Z`): count_leaks as wired 0 of 6 planted leaks; scanner found all 6 (L1–L6).
- S2: `data/letters.json` (8 letters, incl. The Grinch's), `elfpass/baseline.py` (Chief of Staff, three elves, grinch-gift-wrap-co).
- S3: `config/environments.toml` (santa_elf, elf_brains), `elfpass/passport.py`, `elfpass/broker.py`; live revoke = G4 in `make demo` (`runs/20261212T222948Z-passport.json`).
- S5: `runs/20261212T205932Z-proof.md`: baseline 274 high-confidence / 35 canary; passport 0 / 0; control 0; G2–G6 denied, G1 "nothing to leak", G7 "no"; broker overhead 0.55 ms mean. `runs/watchtower_bench.md`: V2 and V3 flagged 6/6; P1 (custom `sk-live-BENCH` key) and A3 (agent stores) not listed.
- S6: plans, no numbers.
