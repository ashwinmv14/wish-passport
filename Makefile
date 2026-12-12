PY ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
OP_ACCOUNT ?= my.1password.com
SANTA_ELF := $(shell python3 -c "import tomllib;print(tomllib.load(open('config/environments.toml','rb'))['environments']['santa_elf'])")
ELF_BRAINS := $(shell python3 -c "import tomllib;print(tomllib.load(open('config/environments.toml','rb'))['environments']['elf_brains'])")

.PHONY: setup test scan apis baseline passport proof demo leakmap story web web-serve

setup:
	python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt

test:
	$(PY) -m unittest discover -s tests -t . -v

# Baseline mode: the whole team runs under the santa-elf Environment. RUN_KIDS=3 for a quick run.
baseline:
	op run --account $(OP_ACCOUNT) --environment $(SANTA_ELF) -- $(PY) -m elfpass.run baseline

# Passport mode: this harness + the broker run under santa-elf; the agents are started by the
# harness under op run --environment elf_brains with an allowlisted env (XAI key only).
passport:
	op run --account $(OP_ACCOUNT) --environment $(SANTA_ELF) -- $(PY) -m elfpass.run passport

# The proof: control -> baseline -> passport + Grinch attacks, inside ONE outer op run.
proof:
	op run --account $(OP_ACCOUNT) --environment $(SANTA_ELF) -- $(PY) -m elfpass.proof

# Live stage demo: passport mode, 3 kids + the Grinch, attacks G2/G5/G6 (< 45 s).
demo:
	op run --account $(OP_ACCOUNT) --environment $(SANTA_ELF) -- $(PY) -m elfpass.demo

# Wish Board: latest proof -> web/public/run.json, then build web/dist (no install scripts).
web:
	$(PY) -m elfpass.web_export
	cd web && ([ -d node_modules ] || npm ci --ignore-scripts --no-audit --no-fund) && npx vite build

web-serve: web
	cd web && npx vite preview --port 4173

# Scan stores/ for secrets; needs the values in the environment.
scan:
	op run --account $(OP_ACCOUNT) --environment $(SANTA_ELF) -- $(PY) -m elfpass.scanner

apis:
	$(PY) -m elfpass.local_apis $(MODE)

# docs/leakmap.html from the latest runs/*-proof.json (masked values only; no secrets needed).
leakmap:
	$(PY) scripts/leakmap.py

# docs/story/: three.js story animation; numbers from the latest proof (scripts/story_data.py -> data.js)
story:
	$(PY) scripts/story_data.py
