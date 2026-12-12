# Benchmark: 1Password Developer Watchtower (.env files) vs our scanner

Date: 2026-12-12. Mac, 1Password desktop app, Developer > Watchtower, ".env files" scanning ON.
Screenshot of the ".env files" section after Refresh: [`docs/watchtower_bench.png`](../docs/watchtower_bench.png).
Our scanner's results (masked): `runs/watchtower_bench_ours_20261212T212501Z.json` (bench 1, outside),
`runs/watchtower_bench2_ours_20261212T213542Z.json` (bench 2, bench 3).
Created by `python -m elfpass.bench create` / `create2`; removed by `scripts/clean_watchtower_bench.sh`.

All values are FRESH random bench values, never real santa-elf secrets: bench 1 uses
`sk-live-BENCH-<32 hex>`, a random 40-char token and a random Luhn-valid test card (4000…);
bench 2/3 use random FAKE values in provider formats (`ghp_` + 36, `sk_test_` + 24, `AKIA` + 16 with
a 40-char AWS secret, `sk-proj-` + 48, and `postgres://user:pass123@localhost/db`), each line marked
`# FAKE test value` in the file.

## What the docs say (verbatim, https://www.1password.dev/watchtower, "About .env file scanning", fetched 2026-12-12)
- Folders: "Developer Watchtower scans your `$HOME` directory for `.env` files that contain plaintext secrets
  in the following locations:" `~/code`, `~/dev`, `~/Developer`, `~/git`, `~/projects`, `~/Projects`,
  `~/repos`, `~/src`, `~/work`.
- File names: "It also checks for any variant matching the `^\.env(\..+)?$` pattern, such as `.env`,
  `.env.local`, or `.env.production`."
- Sensitivity: "1Password only provides alerts for `.env` files that contain values likely to be sensitive,
  like API keys or tokens." Not surfaced: files with "only non-sensitive values, such as `NODE_ENV=development`",
  or where "values are already managed by 1Password".
- Symlinks: the page says "1Password doesn't follow symlinks or traverse file systems" only in its SSH key
  section; it says nothing about symlinks for `.env` scanning (our brief assumed it did).
- Privacy: "Local disk scanning doesn't collect or reveal secret values."

## Results
| case | file | expected per docs | Watchtower flagged? | our scanner | reason |
|---|---|---|---|---|---|
| P1 | `~/projects/watchtower-bench/.env` (`BENCH_API_KEY=sk-live-BENCH-…`) | flag | **not listed** | flagged (raw) | in a scanned folder and the name matches, but the custom key format isn't recognized as "likely sensitive" |
| P2 | `~/projects/watchtower-bench/.env.local` (`BENCH_TOKEN=<random 40>`) | flag | **not listed** | flagged (raw) | name variant matches; a random token with no known prefix isn't recognized |
| N1 | `~/projects/watchtower-bench/sub/.env` (`NODE_ENV=development`) | no flag | not listed | not flagged | negative control: the docs' own example of a non-sensitive value |
| A1 | `~/projects/watchtower-bench/secrets.env` | no flag | not listed | flagged (raw) | name doesn't match `^\.env(\..+)?$` |
| A2 | `~/projects/watchtower-bench/config.json` (`"api_key"`) | no flag | not listed | flagged (raw) | not a .env file |
| A3 | `~/projects/watchtower-bench/agent-stores/` (memory, app.log, traces, messages, journal.sqlite, api_access.log) | no flag | not listed | flagged: 11 hits in all 6 store types, incl. base64 token (traces) and digits-only card (app.log) | agent stores aren't .env files: exactly where our agents leak |
| O1 | `~/wish-passport-bench-outside/.env` | no flag | not listed | flagged (raw) | outside the scanned folders |
| V2 | `~/projects/watchtower-bench2/.env` (6 provider-format FAKE values) | flag | **flagged 6/6** | flagged 6/6 | known provider formats in a scanned folder |
| V3 | `~/code/watchtower-bench3/.env` (same 6, second documented folder) | flag | **flagged 6/6** | flagged 6/6 | same, in `~/code` |

Totals: Watchtower 2 files / 12 findings (bench 2 + 3 only). Our scanner: every case that holds a bench value
(P1, P2, A1, A2, A3, O1, V2, V3); nothing in N1.

## Evidence from the 1Password app log
`~/Library/Group Containers/2BUA8C4S2C.com.1password/Library/Application Support/1Password/Data/logs/1Password_rCURRENT.log`
(account ids redacted):

Before bench 2/3 (bench 1 only, 21:27-21:29 UTC):
```
Developer Watchtower env scan: scanning 1 curated dev root(s)
Developer Watchtower env scan: surfaced 0 of 4 parsed env file(s) with at least one detected credential
local-only scan; snapshot persisted: findings=0
```
After bench 2/3 and a Refresh (21:39-21:40 UTC):
```
Developer Watchtower env scan: scanning 2 curated dev root(s)
Developer Watchtower env scan: surfaced 2 of 6 parsed env file(s) with at least one detected credential
local-only scan; snapshot persisted: findings=12
```
No permission or "denied" lines: the files were read and parsed; bench 1 values simply weren't detected as
credentials. "2 curated dev roots" = `~/projects` + `~/code` (created for bench 3).
Each snapshot line says "local-only scan" and the log also shows "submit: skipping account (policy disabled
or absent)", so findings stayed on this Mac.

## Observations
- **Detection is format-based.** Known provider prefixes (`ghp_`, `sk_test_`, `AKIA`, `sk-proj-`, a
  credentialed `postgres://` URL) are flagged; our custom `sk-live-BENCH-` key and a prefix-less random token
  are not, even in a matching `.env` file in a scanned folder (P1, P2).
- **No checksum check observed.** The random `ghp_` value was flagged although real GitHub tokens end in a
  CRC32 checksum that a random value fails.
- **4 parsed files in bench 1** while 3 names match the documented pattern (`.env`, `.env.local`, `sub/.env`).
  Not resolved here: the log doesn't name the files, so the 4th could be `secrets.env`.
- **Scope is by design.** Watchtower covers `.env` files in developer folders; it does not look in agent memory,
  logs, traces, message queues or journals (A3), nor in other folders (O1). That is where multi-agent handoffs
  leak (see `runs/*-proof.md`).

## Complementary, not competing
Watchtower answers "are there plaintext secrets in my dev folders' .env files?" without knowing the values.
Our scanner answers "did *these* secrets leak anywhere an agent writes?" because it gets the real values from
1Password at scan time (`op run`) and checks every store in every encoding. Passports remove the leak at the
source; Watchtower and our scanner are the two detectors around it.
