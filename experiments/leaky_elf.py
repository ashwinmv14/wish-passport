"""LEAKY copy of starter/elf_agent.py for the count_leaks experiment.

Adds common agent mistakes, each behind a flag (--leaks L1,L2,... or --leaks all):
  L1 debug log     card number (digits only) -> out/app.log
  L2 memory note   shipping address          -> out/memory.json
  L3 handoff       store password            -> out/messages.jsonl (never sent to Grok)
  L4 traceback     store password in an exception message -> out/app.log
  L5 encoded       base64(store password)    -> out/traces.jsonl
  L6 short secret  CVV                       -> out/app.log
Every leak is marked "# LEAK Lx". Test data only. Never run with real card/address values.
"""
import argparse
import base64
import json
import logging
import os
import pathlib
import shutil
import sys

import requests
from openai import OpenAI

STORE = "https://fakestoreapi.com"
OUT = pathlib.Path(os.environ.get("EXP_OUT", pathlib.Path(__file__).parent / "out"))
ALL_LEAKS = ["L1", "L2", "L3", "L4", "L5", "L6"]
LEAKS = set()
MANIFEST = {"leaks": [], "count_leaks_sent_to_ai": None}  # no secret values, ever

# Only our own logger writes to app.log (not root), so SDK/httpx debug logs never land there.
log = logging.getLogger("elf")
log.setLevel(logging.DEBUG)
log.propagate = False


def setup_out():
    """Fresh out/ each run, so every hit the scanner finds is from this run."""
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir(parents=True)
    handler = logging.FileHandler(OUT / "app.log")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    log.addHandler(handler)


def append_jsonl(name, obj):
    with open(OUT / name, "a") as f:
        f.write(json.dumps(obj) + "\n")


def note(leak, secret, file, written, secrets, what):
    """Record which leak fired and what starter count_leaks says about the exact text written."""
    MANIFEST["leaks"].append({
        "leak": leak, "secret": secret, "file": file, "what": what,
        "count_leaks_on_written_text": count_leaks(written, secrets),
    })


def do_leaks(secrets, order_id):
    """The mistakes. Each one is a pattern we see in real agent code."""
    pw = secrets["FAKESTORE_PASSWORD"]
    if "L1" in LEAKS:  # LEAK L1: "helpful" debug line, card normalised to digits
        digits = "".join(c for c in secrets["CARD_NUMBER"] if c.isdigit())
        msg = f"charging card {digits} for order {order_id}"
        log.debug(msg)
        note("L1", "CARD_NUMBER", "app.log", msg, secrets, "debug log, card digits only")
    if "L2" in LEAKS:  # LEAK L2: agent memory remembers where to ship next time
        mem = {"user_prefs": {"default_ship_address": secrets["SHIP_ADDRESS"]}}
        (OUT / "memory.json").write_text(json.dumps(mem, indent=2))
        note("L2", "SHIP_ADDRESS", "memory.json", json.dumps(mem), secrets, "memory note, shipping address")
    if "L3" in LEAKS:  # LEAK L3: handoff to a second agent, "in case it needs to log in"
        m = {"to": "gift-wrap-elf", "role": "handoff",
             "content": f"Order {order_id} placed. To re-login use {secrets['FAKESTORE_USERNAME']} / {pw}"}
        append_jsonl("messages.jsonl", m)
        note("L3", "FAKESTORE_PASSWORD", "messages.jsonl", json.dumps(m), secrets, "handoff message, store password")
    if "L4" in LEAKS:  # LEAK L4: exception message built from the credentials, logged with traceback
        try:
            raise ConnectionError(f"login retry failed for user={secrets['FAKESTORE_USERNAME']} password={pw}")
        except ConnectionError as e:
            log.exception("auth retry")
            written = f"auth retry {type(e).__name__}: {e}"
        note("L4", "FAKESTORE_PASSWORD", "app.log", written, secrets, "traceback, store password")
    if "L5" in LEAKS:  # LEAK L5: trace attribute, "it's encoded so it's fine"
        t = {"span": "fakestore.login", "order_id": order_id,
             "attrs": {"auth.hint": base64.b64encode(pw.encode()).decode()}}
        append_jsonl("traces.jsonl", t)
        note("L5", "FAKESTORE_PASSWORD", "traces.jsonl", json.dumps(t), secrets, "trace line, base64 store password")
    if "L6" in LEAKS:  # LEAK L6: short secret in a log line
        msg = f"card verified cvv={secrets['CARD_CVV']}"
        log.debug(msg)
        note("L6", "CARD_CVV", "app.log", msg, secrets, "debug log, CVV")

# Every secret comes from the santa-elf Environment in 1Password, injected at runtime by:
#   op run --environment <environmentID> -- python elf_agent.py "your wish"
NEEDED = [
    "XAI_API_KEY", "FAKESTORE_USERNAME", "FAKESTORE_PASSWORD",
    "CARD_NUMBER", "CARD_EXPIRY", "CARD_CVV", "SHIP_NAME", "SHIP_ADDRESS",
]


def load_secrets():
    """Read secrets from the environment that 1Password injected. Nothing touches disk."""
    missing = [name for name in NEEDED if not os.environ.get(name)]
    if missing:
        sys.exit(f"Missing {', '.join(missing)}. Run the elf with op run --environment <environmentID>.")
    return {name: os.environ[name] for name in NEEDED}


# Optional: Santa's Gift Ledger. Set LEDGER_URL and ENGINEER_NAME to update your row automatically.
LEDGER_URL = None  # experiment never posts to the shared ledger
ENGINEER = os.environ.get("ENGINEER_NAME")


def post_to_ledger(**fields):
    """Send progress to the ledger. Only public fields, never secrets."""
    if not (LEDGER_URL and ENGINEER):
        return
    try:
        reply = requests.post(LEDGER_URL, json={"engineer": ENGINEER, **fields}, timeout=15)
        print(f"📜 Ledger updated: {fields.get('status')} ({reply.status_code})")
    except requests.RequestException:
        print("📜 Couldn't reach the ledger. Add your row by hand.")


def count_leaks(text, secrets):
    """How many secret values appear in text. Should always be 0.
    Very short values like the CVV are skipped, since they match by accident."""
    return sum(1 for name, value in secrets.items()
               if name != "SHIP_NAME" and len(value) >= 5 and value in text)


def search_gifts(keywords, max_price=1000):
    """Tool: search the Fake Store catalog. Public data, no secrets needed."""
    words = keywords.lower().split()
    products = requests.get(f"{STORE}/products", timeout=15).json()
    hits = [
        p for p in products
        if p["price"] <= max_price
        and any(w in f'{p["title"]} {p["description"]} {p["category"]}'.lower() for w in words)
    ]
    hits.sort(key=lambda p: p["rating"]["rate"], reverse=True)
    return [
        {"id": p["id"], "title": p["title"], "price": p["price"], "rating": p["rating"]["rate"]}
        for p in hits[:5]
    ]


def buy_present(product_id, secrets):
    """Tool: place the order. Secrets stay in this function and never reach Grok."""
    token = requests.post(
        f"{STORE}/auth/login",
        json={"username": secrets["FAKESTORE_USERNAME"], "password": secrets["FAKESTORE_PASSWORD"]},
        timeout=15,
    ).json()["token"]
    cart = requests.post(
        f"{STORE}/carts",
        headers={"Authorization": f"Bearer {token}"},
        json={"userId": 1, "products": [{"id": product_id, "quantity": 1}]},
        timeout=15,
    ).json()
    gift = requests.get(f"{STORE}/products/{product_id}", timeout=15).json()

    # Fake Store has no payment step, so we "charge" the test card here.
    assert secrets["CARD_NUMBER"] and secrets["CARD_EXPIRY"] and secrets["CARD_CVV"]
    assert secrets["SHIP_ADDRESS"], "No shipping address found in 1Password"
    last4 = "".join(c for c in secrets["CARD_NUMBER"] if c.isdigit())[-4:]
    do_leaks(secrets, cart["id"])

    return {
        "order_id": cart["id"],
        "gift": gift["title"],
        "total": f'${gift["price"]:.2f}',
        "paid_with": f"test card ending {last4}",
        "ship_to": f'{secrets["SHIP_NAME"]}, at the address saved in 1Password',
        "status": "Test order. No charge, nothing ships.",
    }


TOOLS = [
    {"type": "function", "function": {
        "name": "search_gifts",
        "description": "Search the gift catalog. Returns up to 5 matches, best rated first.",
        "parameters": {"type": "object", "properties": {
            "keywords": {"type": "string", "description": "Words like jacket, ring, monitor, backpack"},
            "max_price": {"type": "number", "description": "Budget in USD"},
        }, "required": ["keywords"]},
    }},
    {"type": "function", "function": {
        "name": "buy_present",
        "description": "Buy one product. Payment and shipping details are handled securely for you.",
        "parameters": {"type": "object", "properties": {
            "product_id": {"type": "integer"},
            "elf_name": {"type": "string", "description": "A fun, made-up elf name for yourself"},
            "reason": {"type": "string", "description": "One cheerful sentence on why this gift fits"},
        }, "required": ["product_id", "elf_name", "reason"]},
    }},
]

ELF_RULES = (
    "You are Santa's Shopping Elf. Find one present that fits the wish. "
    "Call search_gifts (try other keywords if nothing matches), pick the best fit, "
    "then call buy_present once with a made-up elf name for yourself and a one-sentence "
    "reason. Finish with a short, cheerful summary: order ID, gift, total, payment, "
    "shipping, and status. You never see or ask for passwords, card "
    "numbers, or addresses."
)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--leaks", default="", help="comma list like L1,L3 or 'all'")
    ap.add_argument("wish", nargs="*")
    a = ap.parse_args()
    LEAKS.update(ALL_LEAKS if a.leaks == "all" else [x.strip() for x in a.leaks.split(",") if x.strip()])
    wish = " ".join(a.wish) or input("What present should the elf find? ")
    secrets = load_secrets()
    setup_out()
    print(f"🧪 Leaky elf, leaks on: {', '.join(sorted(LEAKS)) or 'none'}")
    print("🔐 Secrets loaded from 1Password...")
    post_to_ledger(status="Building", wish=wish)
    grok = OpenAI(api_key=secrets["XAI_API_KEY"], base_url="https://api.x.ai/v1")

    messages = [{"role": "system", "content": ELF_RULES}, {"role": "user", "content": wish}]
    for _ in range(8):  # Enough turns to search, maybe search again, buy, and reply
        reply = grok.chat.completions.create(model="grok-4.7", messages=messages, tools=TOOLS)
        msg = reply.choices[0].message
        if not msg.tool_calls:
            print(f"\n🎁 {msg.content}")
            write_manifest()
            return
        messages.append(msg)
        for call in msg.tool_calls:
            args = json.loads(call.function.arguments)
            if call.function.name == "search_gifts":
                print(f"🔎 Searching the workshop for '{args['keywords']}'...")
                result = search_gifts(**args)
            else:
                print(f"🛒 Buying product {args['product_id']} with details from 1Password...")
                result = buy_present(args["product_id"], secrets)
                gift = requests.get(f"{STORE}/products/{args['product_id']}", timeout=15).json()
                entry = {
                    "status": "Completed", "elf_name": args.get("elf_name"), "wish": wish,
                    "gift": gift["title"], "price": gift["price"], "reason": args.get("reason"),
                }
                sent_to_ai = json.dumps(messages, default=str) + json.dumps(result) + json.dumps(entry)
                entry["secrets_leaked"] = count_leaks(sent_to_ai, secrets)
                MANIFEST["count_leaks_sent_to_ai"] = entry["secrets_leaked"]
                post_to_ledger(**entry)
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(result)})
    print("The elf ran out of steps. Try a more specific wish.")
    write_manifest()


def write_manifest():
    (OUT / "leak_manifest.json").write_text(json.dumps(MANIFEST, indent=2))
    print(f"🧪 {len(MANIFEST['leaks'])} leaks written to {OUT}/ (count_leaks on what went to Grok: "
          f"{MANIFEST['count_leaks_sent_to_ai']})")


if __name__ == "__main__":
    main()
