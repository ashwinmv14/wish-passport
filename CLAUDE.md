# Elf Passport: rules for this repo

Hackathon build (Santa's Agenthon, Dec 12). Plan: PLAN.md (read it first).

## How we work
- One block at a time (the user pastes each). Report after each block, then stop.
- Simplest thing that works. Python 3.11+, plain modules, Makefile. No frameworks we don't need.
- Every number in README/table comes from a saved run in runs/. Never invent numbers.
- Grinch attacks are deterministic scripts; LLM use is small and pluggable (LLM_PROVIDER).
- Clean stores/ at the start of every mode so canary hits are from this run only.

## Security rules (we are building a security demo: no exceptions)
- Never print, log or commit OP_SERVICE_ACCOUNT_TOKEN, LLM keys or the real canary value outside the scanner's own report (which shows only a masked prefix + location).
- .env, stores/, runs/raw/ are gitignored. Scan the repo for tokens before every push.
- Passport mode: plaintext secrets exist only inside the broker's tool call, never in LLM context, messages, memory, logs, traces or the journal.
- Synthetic data and local sandbox APIs only.
