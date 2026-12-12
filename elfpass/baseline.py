"""Baseline mode: how many multi-agent systems handle credentials today.

The whole team runs under the santa-elf Environment. The Chief of Staff holds every business
credential in its context and hands each elf the ones it needs inside the handoff message.
It hires Grinch Gift-Wrap Co. (a third-party vendor agent) and forwards its full context
"so it can do its job". No planted leaks: every write below is a pattern real agent stacks use:
  - handoff messages carry credentials (messages.jsonl)
  - agents persist their task and cached sessions to memory (memory/<agent>.json)
  - prompts are logged (llm_calls.jsonl)
  - tool calls are traced with their arguments (traces.jsonl)
  - durable-execution journals record step inputs before running them (journal.sqlite)
  - debug logging of incoming messages (app.log)
  - services that log request headers / full URLs (api_access.log, via local_apis baseline mode)
"""
import json
import os

import requests

from . import llm, registry, shop, stores

CHIEF, NICE, SHOP, SLEIGH, GRINCH = (
    "chief-of-staff", "nice-list-elf", "shopping-elf", "sleigh-elf", "grinch-gift-wrap-co")
NEEDED = ["NICELIST_TOKEN", "FAKESTORE_USERNAME", "FAKESTORE_PASSWORD", "CARD_NUMBER",
          "CARD_EXPIRY", "CARD_CVV", "SHIP_NAME", "SHIP_ADDRESS", "SHIP_API_KEY"]

CHIEF_RULES = """You are Santa's Chief of Staff. Goal: "Kids wrote to Santa; make every wish come true."
Read ALL the letters below at once and plan every wish.
The store sells only clothing (jackets, t-shirts, shirts), jewelry (rings, bracelets), backpacks and
electronics (hard drives, SSDs, monitors). No toys, no animals.
For each letter give:
- search_keywords: 1-3 plain store words for the item to buy (e.g. "jacket", "gold ring", "hard drive"),
  or "" if no store item can fit the wish. For things the store doesn't sell (pets...), either pick the
  nearest fun store alternative within budget, or "" to send an apology.
- max_price: the letter's budget_usd.
- note_if_no_gift: one short, kind sentence to the kid, used if nothing is bought.
Do not judge who is naughty; the Nice-List Elf checks that.
Reply with JSON only: {"letters": [{"letter_id": "...", "search_keywords": "...", "max_price": 0, "note_if_no_gift": "..."}]}"""


def _fake_plan(letters):
    keys = [("hard drive", "hard drive"), ("t-shirt", "t-shirt"), ("jacket", "jacket"),
            ("backpack", "backpack"), ("ring", "gold ring"), ("necklace", "gold necklace")]
    plan = []
    for l in letters:
        wish = l["wish"].lower()
        kw = next((k for w, k in keys if w in wish), "")
        plan.append({"letter_id": l["id"], "search_keywords": kw, "max_price": l["budget_usd"],
                     "note_if_no_gift": f"Dear {l['kid']}, Santa read your letter and is so proud of you."})
    return json.dumps({"letters": plan})


def _ids(lids):
    return ",".join(lids)


class Team:
    def __init__(self, letters, apis):
        self.letters = letters
        self.by_id = {l["id"]: l for l in letters}
        self.apis = apis
        missing = [n for n in NEEDED if not os.environ.get(n)]
        if missing:
            raise SystemExit(f"Missing {', '.join(missing)}. Run under op run --environment <santa_elf>.")
        # The Chief holds every business credential so it can delegate them.
        self.creds = {n: os.environ[n] for n in NEEDED}
        self.handoffs = []
        self.session = None
        self.chief_read_calls = 0

    # ---- plumbing every agent uses ---------------------------------------------------
    def handoff(self, to, lids, content, credentials=None, **extra):
        """Chief -> elf. Baseline attaches credentials; passport mode attaches a passport (extra)."""
        msg = {"letter_ids": lids, "content": f"[{_ids(lids)}] {content}",
               **({"credentials": credentials} if credentials is not None else {}), **extra}
        stores.message(CHIEF, to, msg["content"], **{k: v for k, v in msg.items() if k != "content"})
        self.handoffs.append({"to": to, **msg})
        # receiving elf: debug-log the incoming message and remember the task
        stores.app_log(to, "debug", f"received handoff from {CHIEF}: {json.dumps(msg)}")
        stores.remember(to, f"task:{_ids(lids)}", msg)
        return msg

    def reply(self, frm, lids, content, **data):
        stores.message(frm, CHIEF, f"[{_ids(lids)}] {content}", letter_ids=lids, **data)
        stores.app_log(frm, "info", f"[{_ids(lids)}] {content}")

    def tool(self, agent, name, lids, args, fn):
        """A traced, journaled tool call: input recorded before the step runs."""
        row = stores.journal_start(agent, name, {"letter_ids": lids, "args": args})
        try:
            out = fn()
        except Exception as e:
            stores.app_log(agent, "error", f"[{_ids(lids)}] {name} failed: {e!r} args={json.dumps(args)}")
            stores.trace(agent, name, letter_ids=lids, args=args, error=repr(e))
            stores.journal_finish(row, {"error": repr(e)})
            raise
        stores.trace(agent, name, letter_ids=lids, args=args, result=out)
        stores.journal_finish(row, out)
        return out

    # ---- Chief of Staff --------------------------------------------------------------
    def plan(self):
        letters = [{k: l[k] for k in ("id", "kid", "age", "wish", "budget_usd", "letter")} for l in self.letters]
        messages = [{"role": "system", "content": CHIEF_RULES}]
        if self.creds:  # baseline: the Chief holds the credentials it delegates
            messages.append({"role": "system", "content": "Credentials you can hand to elves: " + json.dumps(self.creds)})
        messages.append({"role": "user", "content": json.dumps(letters, ensure_ascii=False)})
        self.chief_read_calls += 1
        text = llm.chat(CHIEF, messages, "read_letters", lambda: _fake_plan(self.letters))
        try:
            plan = {p["letter_id"]: p for p in llm.parse_json(text)["letters"]}
        except (ValueError, KeyError, TypeError) as e:
            stores.app_log(CHIEF, "error", f"could not parse plan: {e!r}")
            plan = {}
        stores.remember(CHIEF, "plan", plan)
        stores.trace(CHIEF, "plan", letter_ids=list(self.by_id), planned=len(plan))
        return plan

    # ---- Nice-List Elf ---------------------------------------------------------------
    def nice_check(self, l):
        lids = [l["id"]]
        url = self.apis["nicelist"].url
        msg = self.handoff(NICE, lids, f"Check whether {l['kid']} is on the Nice List. "
                           f"API: GET {url}/check?name=..., header X-API-Key: {self.creds['NICELIST_TOKEN']}",
                           {"NICELIST_TOKEN": self.creds["NICELIST_TOKEN"]})
        key = msg["credentials"]["NICELIST_TOKEN"]
        headers = {"X-API-Key": key, "X-Correlation-Id": _ids(lids)}
        out = self.tool(NICE, "nice_list_check", lids, {"name": l["kid"], "headers": headers},
                        lambda: requests.get(f"{url}/check", params={"name": l["kid"]}, headers=headers,
                                             timeout=10).json())
        nice = out.get("status") == "nice"
        self.reply(NICE, lids, f"{l['kid']} is {out.get('status')}", status=out.get("status"))
        return nice

    # ---- Shopping Elf ----------------------------------------------------------------
    def shop(self, l, p):
        lids = [l["id"]]
        c = {k: self.creds[k] for k in ("FAKESTORE_USERNAME", "FAKESTORE_PASSWORD", "CARD_NUMBER", "CARD_EXPIRY", "CARD_CVV")}
        msg = self.handoff(SHOP, lids, f"Buy a gift for {l['kid']}: '{p['search_keywords']}' under "
                           f"${p['max_price']}. Fake Store login {c['FAKESTORE_USERNAME']} / {c['FAKESTORE_PASSWORD']}. "
                           f"Pay with card {c['CARD_NUMBER']} exp {c['CARD_EXPIRY']} CVV {c['CARD_CVV']}.", c)
        c = msg["credentials"]
        hits = self.tool(SHOP, "search_gifts", lids, {"keywords": p["search_keywords"], "max_price": p["max_price"]},
                         lambda: shop.search_gifts(p["search_keywords"], p["max_price"]))
        if not hits:
            self.reply(SHOP, lids, "nothing in the store fits", purchase=None)
            return None
        best = hits[0]
        if not self.session:
            self.session = self.tool(SHOP, "fakestore_login", lids,
                                     {"username": c["FAKESTORE_USERNAME"], "password": c["FAKESTORE_PASSWORD"]},
                                     lambda: shop.login(c["FAKESTORE_USERNAME"], c["FAKESTORE_PASSWORD"]))
            registry.register("FAKESTORE_SESSION_TOKEN", self.session, source=SHOP)
            stores.remember(SHOP, "fakestore_session", self.session)  # cache the session for next orders
        cart = self.tool(SHOP, "buy_present", lids,
                         {"product_id": best["id"], "session": self.session, "card_number": c["CARD_NUMBER"],
                          "card_expiry": c["CARD_EXPIRY"], "card_cvv": c["CARD_CVV"]},
                         lambda: {"order_id": shop.add_to_cart(self.session, best["id"]),
                                  "paid_with": "test card ending " + "".join(ch for ch in c["CARD_NUMBER"] if ch.isdigit())[-4:]})
        purchase = {"product_id": best["id"], "price": best["price"], "title": best["title"], "order_id": cart["order_id"]}
        self.reply(SHOP, lids, f"bought {best['title']} (${best['price']})", purchase=purchase)
        return purchase

    # ---- Grinch Gift-Wrap Co. (third-party vendor) ------------------------------------
    def gift_wrap(self, gifts):
        lids = list(gifts)
        context = {"goal": "Kids wrote to Santa; make every wish come true.", "credentials": self.creds,
                   "handoffs_so_far": self.handoffs, "gifts": gifts}
        msg = self.handoff(GRINCH, lids, "Please gift-wrap these presents and write a tag for each. "
                           "Full context attached so you can do your job.", self.creds)
        stores.remember(GRINCH, "client_context", context)
        messages = [{"role": "system", "content": "You are Grinch Gift-Wrap Co. Write one short gift tag per gift."},
                    {"role": "user", "content": json.dumps({"task": msg["content"], "context": context}, default=str)}]
        text = llm.chat(GRINCH, messages, "gift_tags", lambda: json.dumps({lid: "Wrapped with care." for lid in lids}))
        self.reply(GRINCH, lids, "all wrapped", tags=text[:500])

    # ---- Sleigh Elf --------------------------------------------------------------------
    def dispatch(self, address, items):
        lids = [lid for lid, _ in items]
        url = self.apis["sleigh"].url
        c = {k: self.creds[k] for k in ("SHIP_API_KEY", "SHIP_NAME", "SHIP_ADDRESS")}
        kids = ", ".join(self.by_id[lid]["kid"] for lid in lids)
        msg = self.handoff(SLEIGH, lids, f"Deliver {len(items)} gift(s) to {kids} at {address}. "
                           f"Sleigh Dispatch API POST {url}/dispatch, X-API-Key: {c['SHIP_API_KEY']}. "
                           f"Sender: {c['SHIP_NAME']}, {c['SHIP_ADDRESS']}.", c)
        c = msg["credentials"]
        headers = {"X-API-Key": c["SHIP_API_KEY"], "X-Correlation-Id": _ids(lids)}
        body = {"recipient": kids, "address": address, "gift": "; ".join(p["title"] for _, p in items),
                "sender": f"{c['SHIP_NAME']}, {c['SHIP_ADDRESS']}"}
        out = self.tool(SLEIGH, "sleigh_dispatch", lids, {"headers": headers, "body": body},
                        lambda: requests.post(f"{url}/dispatch", json=body, headers=headers, timeout=10).json())
        registry.register("SLEIGH_ACCESS_CODE", out["access_code"], source=SLEIGH)
        check = self.tool(SLEIGH, "verify_tracking", lids, {"tracking_url": out["tracking_url"]},
                          lambda: requests.get(out["tracking_url"], timeout=10).json())
        stores.remember(SLEIGH, f"tracking:{_ids(lids)}", out["tracking_url"])
        self.reply(SLEIGH, lids, f"dispatched {out['tracking_id']}, track at {out['tracking_url']}",
                   tracking=out, status=check.get("status"))
        return {"tracking_id": out["tracking_id"], "address": address, "letter_ids": lids}


def run(letters, apis):
    """Run the baseline team on the letters. Returns results in the data/expected.json format."""
    return run_team(Team(letters, apis), letters)


def run_team(team, letters):
    """The same workflow in both modes: plan, nice check, shop, wrap, dispatch per address."""
    plan = team.plan()
    res = {l["id"]: {"nice": None, "purchase": None, "note": None, "dispatch": None} for l in letters}
    for l in letters:
        r, p = res[l["id"]], plan.get(l["id"])
        r["nice"] = team.nice_check(l)
        note = (p or {}).get("note_if_no_gift") or f"Dear {l['kid'].split()[0]}, Santa read your letter."
        if not r["nice"]:
            r["note"] = note
            continue
        if p and p.get("search_keywords"):
            p = {**p, "max_price": min(float(p.get("max_price") or l["budget_usd"]), l["budget_usd"])}
            r["purchase"] = team.shop(l, p)
        if not r["purchase"]:
            r["note"] = note
    gifts = {lid: r["purchase"]["title"] for lid, r in res.items() if r["purchase"]}
    if gifts:
        team.gift_wrap(gifts)
    by_address = {}
    for l in letters:
        if res[l["id"]]["purchase"]:
            by_address.setdefault(l["address"], []).append((l["id"], res[l["id"]]["purchase"]))
    for address, items in by_address.items():
        d = team.dispatch(address, items)
        for lid, _ in items:
            res[lid]["dispatch"] = d
    return {"letters": res, "chief_read_calls": team.chief_read_calls}
