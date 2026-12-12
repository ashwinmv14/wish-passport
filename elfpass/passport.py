"""Passports: Ed25519-signed permission slips that name a variable, never its value.

passport = {"body": {id, holder, var, action, vendor, exp, max_uses, nonce}, "sig": <broker signature>}
  var    list of env var NAMES the broker may read for this action (never values)
  holder the only agent allowed to use it: every request must be signed with the holder's key

Keys are generated per run, in memory only: one broker key (signs passports, stays in the
broker process) and one key per agent (signs that agent's requests).
"""
import base64
import json
import secrets
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

FIELDS = ("id", "holder", "var", "action", "vendor", "exp", "max_uses", "nonce")


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Key:
    """An Ed25519 key pair, in memory only."""

    def __init__(self):
        self._priv = Ed25519PrivateKey.generate()

    @property
    def public(self):
        return b64(self._priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))

    def sign(self, obj):
        return b64(self._priv.sign(canon(obj)))


def verify(public_b64, obj, sig):
    try:
        Ed25519PublicKey.from_public_bytes(unb64(public_b64)).verify(unb64(sig), canon(obj))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def new_body(holder, var, action, vendor, ttl_s, max_uses, now=None):
    now = time.time() if now is None else now
    return {"id": "pp-" + secrets.token_hex(6), "holder": holder, "var": list(var), "action": action,
            "vendor": vendor, "exp": round(now + ttl_s, 3), "max_uses": int(max_uses),
            "nonce": secrets.token_hex(8)}


def seal(broker_key, body):
    return {"body": body, "sig": broker_key.sign(body)}


def check_seal(broker_public, passport):
    """True if the passport has exactly the passport fields and the broker's valid signature."""
    try:
        body, sig = passport["body"], passport["sig"]
    except (KeyError, TypeError):
        return False
    return isinstance(body, dict) and set(body) == set(FIELDS) and verify(broker_public, body, sig)


def signed(key, payload):
    """A request signed by an agent: payload + ts + rnonce (replay protection)."""
    req = {**payload, "ts": round(time.time(), 3), "rnonce": secrets.token_hex(8)}
    return {"request": req, "sig": key.sign(req)}


def summary(passport):
    """What agents may write anywhere: id, holder, action, var names. No signature."""
    b = passport["body"]
    return {"id": b["id"], "holder": b["holder"], "action": b["action"], "var": b["var"]}
