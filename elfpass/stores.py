"""The places agents write to. The scanner reads all of them.

stores/messages.jsonl      handoff messages between agents
stores/memory/<agent>.json each agent's memory notes
stores/llm_calls.jsonl     requests/responses to the model
stores/traces.jsonl        tracing spans
stores/journal.sqlite      step journal (step, input, output); input is written BEFORE the step runs
stores/app.log             application log
stores/api_access.log      access log of the local APIs
stores/broker.log          broker decisions and timings (passport mode)

Every writer appends. wipe() starts a run clean, so every scanner hit is from this run.
Set ELFPASS_STORES to put the stores somewhere else (tests do).
"""
import datetime
import json
import os
import pathlib
import shutil
import sqlite3
import threading

REPO = pathlib.Path(__file__).resolve().parent.parent
_lock = threading.Lock()


def root():
    return pathlib.Path(os.environ.get("ELFPASS_STORES", REPO / "stores"))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")


def _dumps(obj):
    return json.dumps(obj, ensure_ascii=False, default=str)


def wipe():
    """Delete every store and create empty ones."""
    r = root()
    shutil.rmtree(r, ignore_errors=True)
    (r / "memory").mkdir(parents=True)
    with _db() as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS journal ("
            "id INTEGER PRIMARY KEY, ts TEXT, agent TEXT, step TEXT, input TEXT, output TEXT)"
        )
    return r


def _append(name, line):
    path = root() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock, open(path, "a") as f:
        f.write(line + "\n")


def _jsonl(name, obj):
    _append(name, _dumps({"ts": _now(), **obj}))


def message(sender, recipient, content, **meta):
    """A handoff message from one agent to another."""
    _jsonl("messages.jsonl", {"from": sender, "to": recipient, "content": content, **meta})


def remember(agent, key, value):
    """Set one memory note for an agent (memory/<agent>.json is a dict)."""
    path = root() / "memory" / f"{agent}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        mem = json.loads(path.read_text()) if path.exists() else {}
        mem[key] = value
        path.write_text(json.dumps(mem, ensure_ascii=False, indent=2, default=str) + "\n")


def llm_call(agent, model, request, response, **meta):
    _jsonl("llm_calls.jsonl", {"agent": agent, "model": model, "request": request, "response": response, **meta})


def trace(agent, span, **attrs):
    _jsonl("traces.jsonl", {"agent": agent, "span": span, "attrs": attrs})


def _db():
    path = root() / "journal.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    return _Conn(path)


class _Conn:
    """sqlite connection that commits and closes on exit (one per call: thread safe)."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path, timeout=10)

    def __enter__(self):
        return self.conn

    def __exit__(self, *exc):
        if exc[0] is None:
            self.conn.commit()
        self.conn.close()


def journal_start(agent, step, input):
    """Record a step's input before it runs (crash journal). Returns the row id."""
    with _db() as db:
        cur = db.execute(
            "INSERT INTO journal (ts, agent, step, input, output) VALUES (?, ?, ?, ?, NULL)",
            (_now(), agent, step, _dumps(input)),
        )
        return cur.lastrowid


def journal_finish(row_id, output):
    with _db() as db:
        db.execute("UPDATE journal SET output = ? WHERE id = ?", (_dumps(output), row_id))


def journal(agent, step, input, output):
    row_id = journal_start(agent, step, input)
    journal_finish(row_id, output)
    return row_id


def app_log(agent, level, msg):
    _append("app.log", f"{_now()} {level.upper()} {agent} {msg}")


def api_access(line):
    _append("api_access.log", f"{_now()} {line}")


def broker_log(line):
    _append("broker.log", f"{_now()} {line}")


def files():
    """Every file currently in the stores."""
    r = root()
    return sorted(p for p in r.rglob("*") if p.is_file()) if r.exists() else []
