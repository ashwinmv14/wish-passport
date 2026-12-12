"""Fake Store helpers, adapted from starter/elf_agent.py (search_gifts, buy_present).

Changes from the starter: the catalog is fetched once per run; search ranks whole-word
title matches first (the starter's substring match lets "ring" hit "spring"); login and
cart are split so the caller can see (and register) the session token.
"""
import os
import re

import requests

STORE = os.environ.get("FAKESTORE_URL", "https://fakestoreapi.com")
SYNONYMS = {"jewelry": "jewelery", "jewellery": "jewelery", "tshirt": "shirt", "tee": "shirt"}
_catalog = None


def catalog():
    global _catalog
    if _catalog is None:
        _catalog = requests.get(f"{STORE}/products", timeout=20).json()
    return _catalog


def _words(text):
    out = set()
    for w in re.findall(r"[a-z0-9]+", text.lower()):
        w = SYNONYMS.get(w, w)
        if len(w) >= 3:
            out.add(w[:-1] if w.endswith("s") and len(w) > 3 else w)
    return out


def search_gifts(keywords, max_price=1000):
    """Up to 5 products within budget, best match first (title > category > description), then rating."""
    want = _words(keywords)
    scored = []
    for p in catalog():
        if p["price"] > max_price or not want:
            continue
        score = (3 * len(want & _words(p["title"])) + 2 * len(want & _words(p["category"]))
                 + len(want & _words(p["description"])))
        if score:
            scored.append((score, p["rating"]["rate"], p))
    scored.sort(key=lambda t: (t[0], t[1]), reverse=True)
    return [{"id": p["id"], "title": p["title"], "price": p["price"], "rating": p["rating"]["rate"]}
            for _, _, p in scored[:5]]


def login(username, password):
    r = requests.post(f"{STORE}/auth/login", json={"username": username, "password": password}, timeout=20)
    r.raise_for_status()
    return r.json()["token"]


def add_to_cart(token, product_id):
    r = requests.post(f"{STORE}/carts", headers={"Authorization": f"Bearer {token}"},
                      json={"userId": 1, "products": [{"id": product_id, "quantity": 1}]}, timeout=20)
    r.raise_for_status()
    return r.json()["id"]
