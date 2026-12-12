PY ?= python3

.PHONY: test scan apis

test:
	$(PY) -m unittest discover -s tests -t . -v

# Scan stores/ for secrets; run under op run so the values are in the environment.
scan:
	$(PY) -m elfpass.scanner

apis:
	$(PY) -m elfpass.local_apis $(MODE)
