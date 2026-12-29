# Step 16: The whole system in one command

## Goal

Until now, seeing this project work meant installing Python, training models, running Postgres and finding a log. This step packages it, attacks it through a real web server, and tests the running system instead of its parts.

![Incidents arriving and being reviewed while simulated attackers visit the demo shop](images/demo.gif)

```bash
docker compose up -d --build --wait              # shop, detector, dashboard, Postgres, Redis
docker compose run --rm dashboard user admin     # choose a password
docker compose --profile demo up -d              # simulated visitors and attackers
```

The shop is on http://localhost:8080 and the dashboard on http://localhost:8000. The shop's page has two attack links to try yourself. `docker compose --profile demo down -v` removes everything, stored incidents included.

## How it works

```
traffic ──HTTP──▶ nginx ──▶ access.log ──▶ detector ──▶ Postgres ──▶ dashboard ──▶ you
                              (shared         │
                               volume)      Redis
```

### The image trains its own models

Model files aren't in the repository, so the build creates them: simulate traffic, train, fit the verdict, export. The quality gate from Step 7 is part of that, so **bad models fail the build**. Only the exported models go into the final image; PyTorch and scikit-learn stay behind. It's 408 MB, 98 MB to download.

### Real requests through a real nginx

`ml/replay.py` sends the simulator's sessions over HTTP, keeping their timing and order. Until now the simulator also wrote the log lines itself. Here nginx decides the status, the size and how odd characters are escaped, so a wrong assumption about any of those would show up.

Each simulated visitor has an address of its own in `X-Forwarded-For`, and the detector trusts that header only from the network the traffic comes from.

### As few rights as possible

The detector and dashboard read text written by attackers. So their containers run as an ordinary user, with a read-only file system and no Linux capabilities. The database and Redis are on a network without a way out, and so is the detector: even if someone took it over, it couldn't call home. The published ports listen on this computer only.

## Killed in the middle of an attack

Steps 14 and 15 promised that a crash loses nothing and repeats nothing, and tested that with one process and one file. Now it's tested on the running system. While 150 visitors send 2,731 requests:

1. the detector is killed with SIGKILL and started again five seconds later
2. nginx rotates its log
3. everything in the database is compared with one undisturbed pass over the same log

Both had **the same 964 alerts**, with the same rules and severities.

## Found through the real web server

A second run with other visitors: 2,105 requests from 138 addresses.

| | Addresses | With an incident |
|---|---|---|
| Attackers | 37 | 35 |
| Normal visitors, API clients, crawlers, monitors | 101 | 0 |

The rules don't know the forms the two missed ones used: the cloud metadata address written as one number (`http://2852039166/`), and a redirect to `\/attacker.example`. The models don't help here: without a profile for the site they may not alert alone ([Step 13](13-site-calibration.md)). The visitors and attackers come from my simulator, so this shows that the pieces work together, not how well it detects attacks in the wild.

## Redis was slow where it hurts most

The roadmap had one open question: how fast is it with a real Redis? Requests per second, all on the same GitHub runner. The first and last column are the median of three runs, the middle one is a single run:

| | Memory only | Redis, as built in Step 4 | Redis, now |
|---|---|---|---|
| Rules only | 8,421 | 1,198 | 2,026 |
| Rules + models | 1,889 | 683 | 1,102 |
| Rules + models, 8,000 requests from one IP | 329 | **29** | **360** |

Every request fetched its IP's whole history, up to 5,000 events. On this machine, one attacker sending 30 requests a second could have delayed every other alert.

The detector is the only process that writes this history, so it doesn't have to ask for it back. It now reads from memory, writes to Redis as well, and only fetches an IP's history the first time it sees it, for example after a restart. The same tests run against all three stores.

A flood is now as fast as with memory alone. Ordinary traffic isn't: every request still waits for one write to Redis, which costs about 40% of the speed with models. That's the price of a restart that remembers who was in the middle of an attack.

My first version of this had a bug. After a crash some lines are read again, and Redis recognises them by ID, but the copy in memory counted them twice when they shared a second with other requests. nginx logs whole seconds, so in a flood that's nearly always. A test with 20 requests in five seconds counted 22.

## One IPv6 user, one client

An IPv6 user usually gets a whole `/64` network: 18 quintillion addresses. With a new one for each request, no per-IP limit was ever reached. Limits and incidents now count the `/64` as one client. The exact address is still stored with every alert.

## How it's tested

- `e2e/test_stack.py`: the crash and rotation test above, and attackers found through a real nginx
- `e2e/test_dashboard.py`: the dashboard in a real browser: a wrong password, a live attack, a script in a request that must stay text, reviewing by keyboard, undo, notes, phone width, logout, and a stopped server. Step 15 had only been checked by hand
- `test_replay.py`, `test_window.py`, `test_client_ip.py`: the replay's timing and bytes, the stores against each other, IPv6 networks

CI builds the images and runs all of it on every push. 537 unit tests and 9 on the running system.

```bash
cd backend && uv run --group e2e playwright install chromium
uv run --group e2e pytest ../e2e                                   # needs the running stack
python -m ml.live_benchmark --seconds 5 [--redis redis://localhost:6379/0]
```

## Limitations

- **Attacks from many addresses still get through.** The `/64` part is done, but a password attack from a thousand IPv4 addresses, each trying once, looks like a thousand users. That needs limits per login page, not per client.
- **The log grows for ever.** Nothing in the Compose file rotates it or runs `prune`.
- **It's a demo, not a deployment.** There's no HTTPS, and the database password has a default. It's reachable only inside the internal network, but set `POSTGRES_PASSWORD` anyway.
- **The shop isn't real.** nginx answers everything itself, so an attack never succeeds and "was it successful?" can't be tested.
- **Images are pinned by version, not by checksum,** so a rebuild can pick up a newer Postgres, Redis or Python patch release.
- **One detector per log.** The faster Redis store depends on it.
- **A flood from one IP is still the slowest case.** Its numbers are recalculated for every request.
- **Redis is written once per request.** Writing in batches would win back most of the lost speed.
- **Only tested on Linux x86,** which is what CI runs.
