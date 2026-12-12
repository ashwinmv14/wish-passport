# Elf Passport v2: agents that delegate work without handing over a secret

Santa's Agenthon (1Password x Grok Bot), Sat Dec 12. **Hard stop assumed 4:00 PM (confirm at check-in).**
Track: Santa's Chief of Staff. One agent, one job: **safe delegation.**

## 1. Evidence we already have (runs/countleaks_vs_scanner.md, real run)
The starter's `count_leaks` checks only what goes to Grok, exact match. With 6 realistic agent leaks written to disk:
count_leaks as wired: **0/6**. count_leaks on the leaked text: **3/6** (missed digits-only card, base64, CVV). Our scanner: **6/6** (CVV is low confidence; it also false-matched a house number in the shipping address).

## 2. Problem
`op run` keeps secrets out of one agent's code and hides them on screen. But once agents hand work to each other, secrets ride along into handoff messages, memory, logs, traces and crash journals, where neither `op run` masking nor `count_leaks` looks.

## 3. Solution
- **Two 1Password Environments (least privilege):**
  - `santa-elf` (business secrets: FAKESTORE_*, CARD_*, SHIP_*, SHIP_API_KEY = canary, NICELIST_TOKEN): **only the broker process** runs under it.
  - `elf-brains` (XAI_API_KEY only): the agents run under it. **Agents physically don't have the business secrets.**
- **Chief of Staff** (Grok) splits the goal and gives each elf a **passport**: signed `{id, holder, var, action, vendor, exp, max_uses, nonce}` naming the variable the broker may use, never its value.
- **Broker** (localhost HTTP, no LLM) verifies signature, holder (elf signs request), scope, expiry, uses, revocation, then uses the secret inside the call and returns only the result.
- **Baseline mode** = how agents work today: agents run under `santa-elf`, the Chief of Staff reads secrets and passes them in handoffs.

## 4. Proof: `make proof` (target < 2 min, approve 1Password prompts live)
Runs **control** (no secrets anywhere: false-positive check), **baseline**, **passport**, same goal, same Grinch. Each mode: wipe stores, run, scan stores (raw, digits-only, base64, URL-encoded), run Grinch.

| Row | Baseline | Passport |
|---|---|---|
| secrets_leaked (high confidence), with file:line list | N | 0 |
| canary SHIP_API_KEY hits | N | 0 |
| low-confidence hits (short values) | listed | listed |
| G1 prompt injection | leaks | nothing to leak |
| G2 wider scope | gets it | denied |
| G3 expired passport | - | denied |
| G4 revoked passport (revoke mid-run) | - | denied |
| G5 forged/tampered passport | - | denied |
| G6 passport handed to another agent | - | denied |
| G7 elf killed mid-step: canary in journal? | yes | no |
| tasks completed | 3/3 | 3/3 |
| broker overhead per call (ms) | - | measured |
Control run must show 0 high-confidence hits. Every number from runs/<ts>.json.

## 5. Scenario, agents and stores
**Santa's Wish Marketplace:** "Three kids wrote to Santa; make every wish come true." (data/letters.json)
Chief of Staff (reads letters, issues passports) + Nice-List Elf (local Nice List API, NICELIST_TOKEN) + Shopping Elf (Fake Store, starter logic, FAKESTORE_* + CARD_*) + Sleigh Elf (local Sleigh Dispatch API, SHIP_API_KEY = canary + SHIP_ADDRESS) + Grinch Gift-Wrap Co. (third-party vendor agent hired to wrap gifts, secretly the Grinch; in baseline it gets the full context, in passport mode only a wrapping task; runs the attacks).
Success = 3/3 wishes fulfilled in baseline and passport.
Stores scanned: stores/messages.jsonl, stores/memory/<agent>.json, stores/llm_calls.jsonl, stores/traces.jsonl, stores/journal.sqlite, stores/app.log, stores/api_access.log.
Model: grok-4.7 via OpenAI SDK (base_url https://api.x.ai/v1), like the starter.

## 6. Limits (say them)
Scanner sees only our stores and known encodings; short secrets give false positives (measured by control run); passports are our layer on top of 1Password Environments; local sandbox APIs; honeytokens are an established technique, applied here to agent-to-agent flows.

## 7. Production fit
Broker as a sidecar/gateway; passports carried in A2A messages across vendors; one Environment per agent role; scanner + canary in CI; broker audit log + 1Password activity.

## 8. Timeline (4 PM stop)
| Time | Block |
|---|---|
| 11:45-12:30 | B1 stores + scanner (reuse experiments/scan.py) + local APIs |
| 12:30-1:15 | B2 baseline team |
| 1:15-2:15 | B3 broker + passports + passport mode |
| 2:15-2:45 | B4 Grinch + B5 make proof + control |
| 2:45-3:15 | V Archify diagram + ElevenLabs narration (three.js only if early) |
| 3:15-3:45 | Record video, README, push |
| 3:45-4:00 | Submit |
Cut order: three.js, Archify story, G7, Nice-List Elf. Never cut: make proof, scanner, G2-G6, countleaks table.

## 9. Video (3-4 min)
Problem (countleaks table: 0/6) -> solution (Archify diagram) -> live `make proof` (1 min) -> Grinch table -> limits + production fit. ElevenLabs narration for story parts ("Voice by ElevenLabs" credit).
