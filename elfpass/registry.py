"""In-memory registry of secrets that only exist at run time (category "runtime").

Whoever receives one registers it: the broker in passport mode, the elf in baseline.
Examples: the Fake Store session token from /auth/login, a sleigh tracking access code.
The scanner searches for these too. Values never leave memory; the runner clears the
registry at the start of every mode, next to stores.wipe().
"""
import threading

CATEGORY = "runtime"
_lock = threading.Lock()
_entries = []


def register(name, value, source=""):
    """Track a runtime secret. Same value twice: kept once. Same name, new value: NAME#2, NAME#3..."""
    if not value:
        return None
    value = str(value)
    with _lock:
        for e in _entries:
            if e["value"] == value:
                return e["name"]
        taken = sum(e["name"] == name or e["name"].startswith(name + "#") for e in _entries)
        unique = name if taken == 0 else f"{name}#{taken + 1}"
        _entries.append({"name": unique, "category": CATEGORY, "value": value, "source": source})
        return unique


def entries():
    with _lock:
        return [dict(e) for e in _entries]


def clear():
    with _lock:
        _entries.clear()
