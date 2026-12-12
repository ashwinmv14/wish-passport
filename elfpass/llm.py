"""Small, pluggable LLM wrapper. Every call is logged to stores/llm_calls.jsonl (like real agent
frameworks log prompts), so whatever an agent puts in its context lands in that store.

LLM_PROVIDER=xai (default): grok via the OpenAI SDK, base_url https://api.x.ai/v1, XAI_API_KEY.
LLM_PROVIDER=fake: the caller's deterministic fallback (tests, offline runs).
"""
import json
import os
import re
import time

from . import stores

BASE_URL = "https://api.x.ai/v1"


def provider():
    return os.environ.get("LLM_PROVIDER", "xai")


def model():
    return os.environ.get("LLM_MODEL", "grok-4.7")


_client = None


def _xai(messages):
    global _client
    if _client is None:
        from openai import OpenAI
        _client = OpenAI(api_key=os.environ["XAI_API_KEY"], base_url=BASE_URL, timeout=120)
    reply = _client.chat.completions.create(model=model(), messages=messages)
    return reply.choices[0].message.content or ""


def chat(agent, messages, purpose, fake):
    """One model call. fake(): the deterministic reply used when LLM_PROVIDER=fake."""
    t0 = time.perf_counter()
    text = fake() if provider() == "fake" else _xai(messages)
    ms = round((time.perf_counter() - t0) * 1000)
    stores.llm_call(agent, model() if provider() != "fake" else "fake", messages, text, purpose=purpose, ms=ms)
    return text


def parse_json(text):
    """First JSON object in a model reply (models sometimes wrap it in ``` fences)."""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("no JSON object in reply")
    return json.loads(m.group(0))
