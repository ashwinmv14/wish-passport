# Elf Passport

Agents can delegate work without ever holding the secrets. Business secrets live in a 1Password
Environment that only a small Python broker can read; agents carry signed, scoped, expiring passports
instead. A leak scanner checks every store the agents write to, and a Grinch tries to break in.

Results come from saved runs only: see the latest `runs/*-proof.md`.

## Run it

```
make setup        # venv + requirements
make test         # unit tests
make proof        # control, baseline and passport runs + Grinch attacks -> runs/<ts>-proof.{json,md}
make demo         # short live passport run for the stage
make web-serve    # Wish Board (web/) from the latest proof
make leakmap      # docs/leakmap.html from the latest proof
make story        # docs/story/ numbers from the latest proof; serve docs/ and open /story/
```

## Credits

- Wish Board UI: ui-division (teammate)
- Voice by ElevenLabs
- 3D: three.js; animation: GSAP; secrets: 1Password Environments + `op run`; model: Grok (xAI API)
- Shop data: Fake Store API
