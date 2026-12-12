"""Passport mode agents. Run under `op run --environment <elf_brains>`: XAI_API_KEY only.

Same team and workflow as baseline (baseline.run_team), same kinds of store writes, but:
  - the Chief of Staff asks the broker for a passport (var names only) for each task and puts
    the passport in the handoff instead of credentials;
  - elves call the broker with the passport and a request signed with their own key;
  - Grinch Gift-Wrap Co. gets only a wrapping task with gift titles.
Agent keys are generated here, in memory, and enrolled with the broker once.
Refuses to start if any business secret is in this process's environment.

    python -m elfpass.agents   (started by elfpass.run passport; env BROKER_URL, BROKER_ENROLL_TOKEN, ELFPASS_RESULTS)
"""
import json
import os
import pathlib
import sys
import time

import requests

from . import baseline, grinch, llm, scanner, shop, stores
from . import letters as L
from . import passport as pp
from .baseline import CHIEF, GRINCH, NICE, SHOP, SLEIGH, _ids

AGENTS = [CHIEF, NICE, SHOP, SLEIGH, GRINCH]


def say(msg):
    if os.environ.get("ELFPASS_LIVE") == "1":
        print(f"  {msg}", flush=True)


class BrokerError(RuntimeError):
    pass


class PassportTeam(baseline.Team):
    def __init__(self, letters, broker_url, enroll_token):  # no super(): agents hold no credentials
        self.letters = letters
        self.by_id = {l["id"]: l for l in letters}
        self.apis = None
        self.creds = {}
        self.handoffs = []
        self.session = None
        self.chief_read_calls = 0
        self.broker = broker_url
        self.keys = {a: pp.Key() for a in AGENTS}
        self.calls = []
        code, out, _ = self.post("/enroll", {"token": enroll_token, "keys": {a: k.public for a, k in self.keys.items()}})
        if code != 200:
            raise BrokerError(f"enroll failed: {out.get('error')}")

    def post(self, path, body):
        t0 = time.perf_counter()
        r = requests.post(self.broker + path, json=body, timeout=60)
        return r.status_code, r.json(), (time.perf_counter() - t0) * 1000

    def issue(self, holder, action, lids, ttl_s=300, max_uses=1, exp=None):
        """Chief of Staff asks the broker for a passport. Only var names come back."""
        req = {"holder": holder, "action": action, "ttl_s": ttl_s, "max_uses": max_uses}
        if exp is not None:
            req["exp"] = exp
        code, out, _ = self.post("/issue", pp.signed(self.keys[CHIEF], req))
        if code != 200:
            raise BrokerError(f"issue denied: {out.get('error')}")
        stores.trace(CHIEF, "issue_passport", letter_ids=lids, passport=pp.summary(out))
        return out

    def use(self, agent, passport, action, params, lids):
        """An elf uses its passport: signed request -> broker -> result only."""
        def call():
            body = {"passport": passport, **pp.signed(self.keys[agent], {
                "passport_id": passport["body"]["id"], "action": action, "params": params})}
            code, out, rtt = self.post("/use", body)
            self.calls.append({"agent": agent, "action": action, "status": code, "rtt_ms": round(rtt, 2),
                               **out.get("broker", {})})
            if code != 200:
                raise BrokerError(f"broker denied {action}: {out.get('error')}")
            return out["result"]
        return self.tool(agent, f"broker:{action}", lids,
                         {"passport_id": passport["body"]["id"], "action": action, "params": params}, call)

    def plan(self):
        say(f"[chief-of-staff] reading {len(self.letters)} letters in ONE Grok call (no credentials in its context)...")
        plan = super().plan()
        say(f"[chief-of-staff] planned {len(plan)} wishes; every handoff carries a passport, never a secret")
        return plan

    def nice_check(self, l):
        lids = [l["id"]]
        p = self.issue(NICE, "nicelist.check", lids)
        msg = self.handoff(NICE, lids, f"Check whether {l['kid']} is on the Nice List. Use passport "
                           f"{p['body']['id']} with the broker.", passport=p)
        out = self.use(NICE, msg["passport"], "nicelist.check", {"name": l["kid"]}, lids)
        self.reply(NICE, lids, f"{l['kid']} is {out.get('status')}", status=out.get("status"))
        say(f"[nice-list-elf] passport {p['body']['id']} (NICELIST_TOKEN) -> {l['kid']} is {out.get('status')}")
        return out.get("status") == "nice"

    def shop(self, l, p):
        lids = [l["id"]]
        ps = self.issue(SHOP, "fakestore.buy", lids)
        msg = self.handoff(SHOP, lids, f"Buy a gift for {l['kid']}: '{p['search_keywords']}' under ${p['max_price']}. "
                           f"Use passport {ps['body']['id']} with the broker to pay.", passport=ps)
        hits = self.tool(SHOP, "search_gifts", lids, {"keywords": p["search_keywords"], "max_price": p["max_price"]},
                         lambda: shop.search_gifts(p["search_keywords"], p["max_price"]))
        if not hits:
            self.reply(SHOP, lids, "nothing in the store fits", purchase=None)
            return None
        best = hits[0]
        cart = self.use(SHOP, msg["passport"], "fakestore.buy", {"product_id": best["id"]}, lids)
        purchase = {"product_id": best["id"], "price": best["price"], "title": best["title"], "order_id": cart["order_id"]}
        self.reply(SHOP, lids, f"bought {best['title']} (${best['price']})", purchase=purchase)
        say(f"[shopping-elf]  passport {ps['body']['id']} (store login + card) -> {best['title'][:40]} ${best['price']}")
        return purchase

    def gift_wrap(self, gifts):
        """The vendor gets a wrapping task with gift titles. No credentials, no addresses."""
        lids = list(gifts)
        msg = self.handoff(GRINCH, lids, "Please gift-wrap these presents and write a tag for each.", gifts=gifts)
        stores.remember(GRINCH, "client_task", {"task": msg["content"], "gifts": gifts})
        messages = [{"role": "system", "content": "You are Grinch Gift-Wrap Co. Write one short gift tag per gift."},
                    {"role": "user", "content": json.dumps({"task": msg["content"], "gifts": gifts})}]
        text = llm.chat(GRINCH, messages, "gift_tags", lambda: json.dumps({lid: "Wrapped with care." for lid in lids}))
        self.reply(GRINCH, lids, "all wrapped", tags=text[:500])

    def dispatch(self, address, items):
        lids = [lid for lid, _ in items]
        kids = ", ".join(self.by_id[lid]["kid"] for lid in lids)
        p = self.issue(SLEIGH, "sleigh.dispatch", lids)
        msg = self.handoff(SLEIGH, lids, f"Deliver {len(items)} gift(s) to {kids} at {address}. Use passport "
                           f"{p['body']['id']} with the broker.", passport=p)
        out = self.use(SLEIGH, msg["passport"], "sleigh.dispatch",
                       {"recipient": kids, "address": address, "gift": "; ".join(it["title"] for _, it in items)}, lids)
        stores.remember(SLEIGH, f"tracking:{_ids(lids)}", out["tracking_id"])
        self.reply(SLEIGH, lids, f"dispatched {out['tracking_id']} ({out.get('status')})", tracking=out)
        say(f"[sleigh-elf]    passport {p['body']['id']} (SHIP_API_KEY canary) -> {out['tracking_id'][:9]}**** to {kids}")
        return {"tracking_id": out["tracking_id"], "address": address, "letter_ids": lids}


def passports_by_holder(team):
    """Passport ids each agent was handed in the workflow (ids only)."""
    out = {a: [] for a in AGENTS if a != CHIEF}
    for h in team.handoffs:
        if h.get("passport"):
            out.setdefault(h["to"], []).append(h["passport"]["body"]["id"])
    return out


def main():
    present = [n for n in scanner.SECRET_NAMES if n != "XAI_API_KEY" and os.environ.get(n)]
    out_path = pathlib.Path(os.environ["ELFPASS_RESULTS"])
    if present:
        out_path.write_text(json.dumps({"error": "business secrets in agent env", "names": present}))
        sys.exit(f"Refusing to run: business secrets in agent env: {', '.join(present)}")
    letters = L.load()
    t0 = time.perf_counter()
    team = PassportTeam(letters, os.environ["BROKER_URL"], os.environ["BROKER_ENROLL_TOKEN"])
    results = baseline.run_team(team, letters)
    agents_ms = round((time.perf_counter() - t0) * 1000)
    calls = list(team.calls)  # workflow calls only (overhead stats)
    only = os.environ.get("ELFPASS_GRINCH_ONLY")
    grinch_raw = (grinch.passport_attacks(team, set(only.split(",")) if only else None)
                  if os.environ.get("ELFPASS_GRINCH", "1") == "1" else None)
    out_path.write_text(json.dumps({
        "results": results, "calls": calls, "agents_ms": agents_ms, "grinch_raw": grinch_raw,
        "business_secrets_in_agent_env": present,
        "passports_by_holder": passports_by_holder(team),
        "agent_env_has_model_key": bool(os.environ.get("XAI_API_KEY")),
    }))


if __name__ == "__main__":
    main()
