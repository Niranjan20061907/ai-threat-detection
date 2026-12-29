# Step 15: Database, API and dashboard

## Goal

The live pipeline (Step 14) printed incidents to a terminal and forgot them. This step stores them, and gives a person a page to work through: what was flagged, why, and whether it was right.

![The dashboard with simulated traffic: incidents on the left, the selected one with its requests on the right](images/dashboard.jpg)

```bash
export THREAT_DB_URL=postgresql://user@localhost/threats
python -m app user admin                          # asks for a password
python -m app watch /var/log/nginx/access.log --models models
python -m app serve                               # http://127.0.0.1:8000
python -m app prune --days 90                     # delete old incidents
```

`watch` and `serve` are separate processes that share only the database. The dashboard can crash or restart without the detector noticing.

## How it works

```
app watch ──one transaction──▶ Postgres ──NOTIFY──▶ app serve ──WebSocket──▶ browser
            alerts + incidents                      API            ◀──reviews──
            + log position
```

### Alerts and the log position are saved together

In Step 14 a crash could repeat an alert, because the alert and the position went to two different files. Now both are in **one database transaction**: either both are stored or neither is. After a crash the detector continues exactly where the database is, so nothing is lost **or** repeated. The per-line ID from Step 14 is the primary key, so reading the same log twice doesn't count anything twice either.

Open incidents are loaded at startup, so an attack that's running during a restart stays one incident.

If the database goes away while the detector runs, it waits and tries again. The queues fill, the tailer stops, and the backlog stays in the log file, as in Step 14.

### Live updates without Redis

The plan was Redis pub/sub. Postgres has the same thing built in (`LISTEN`/`NOTIFY`), and it's better here: a notification is only sent **when the transaction commits**, so the dashboard never hears about an alert that isn't stored yet. It's also one service less to run.

Changes are collected for a quarter of a second, because an attack changes its incident many times a second. A browser that falls behind, or reconnects, is told its list may be out of date instead of silently missing something.

### The dashboard is for reviewing

- Open incidents come first, the most severe at the top. `J`/`K` move, `R` marks a real attack, `F` a false alarm, and the next one opens.
- **New incidents wait behind a button.** A list that moves by itself makes you judge the wrong row.
- Each request is shown as it was sent **and** decoded, with the rules that fired and the model scores.
- For every rule it counts how many reviewed incidents were real and how many were false alarms. That's the first measurement of precision on real traffic that this project can make, and the reviews are the labels a later retraining step needs.

I planned React. The page is one list, one detail view and one small chart, so it's plain HTML, CSS and JavaScript (about 650 lines in all) with no build step and no packages to keep up to date.

## Security

The dashboard shows text written by attackers to someone who is logged in. That makes it a target itself.

| Risk | What's done |
|---|---|
| Script in a URL or User-Agent (stored XSS) | the page only creates text nodes, a test forbids `innerHTML` and its relatives, and the content security policy blocks inline scripts anyway |
| Invisible or direction-changing characters that disguise a request | shown by number, like `⟨U+202E⟩` |
| Password guessing | scrypt hashes, at least 12 characters, 10 failed logins per address in 5 minutes, and the same time for unknown names |
| Stolen database | holds hashes of passwords and session tokens, never the originals |
| Another website using your session | `SameSite=Strict`, `HttpOnly` cookie, and an origin check on every change and on the WebSocket |
| SQL injection | every value is a query parameter; sort orders come from a fixed list |

It listens on `127.0.0.1` unless told otherwise.

## Dependencies are locked

`uv.lock` now fixes the exact version and checksum of all 63 packages. CI installs from it and fails if it doesn't match `pyproject.toml`. Before, a new release of any package could break the build, or change model results, without a commit.

## Results

Speed on a laptop, with and without saving (`python -m ml.live_benchmark --seconds 6 [--postgres]`), one run each:

| Requests per second | Without a database | Saving to Postgres |
|---|---|---|
| Rules only | 22,463 | 18,159 |
| Rules + models | 4,340 | 4,400 |
| Rules + models, 8,000 requests from one IP | 914 | 928 |

With models, the difference is smaller than the noise between runs: scoring is the slow part, and alerts are saved in batches. At 2,000 requests a second, an alert is stored a median of 229 ms after its line was written, against 207 ms without the database.

## Bugs found on the way

- **Severity was sorted as text.** `ORDER BY severity` used the text version of the column, and as text MEDIUM comes after HIGH. A test with one of each caught it.
- **A browser that lost its connection wasn't told it had missed anything.** Only visible by stopping the server with the page open.
- **Undo forgot the earlier verdict.** Changing a verdict and undoing it cleared it instead of restoring it.

## How it's tested

The tests use a **real Postgres**, not a fake one: a private one that comes as a Python package on a laptop, and Postgres 17 in CI. Every test gets its own database.

- `test_storage.py`: a save that fails halfway leaves nothing behind, repeated alerts count once, a restart continues the same incident, and hostile text (including NUL bytes) can't stop a save
- `test_web.py`: no endpoint answers without a login, login limits, foreign origins are refused, filters, reviews, live updates over a real WebSocket, and the rules for the dashboard's files above

The dashboard's behaviour was checked by hand in a browser: a script-injection request sent through the whole pipeline, live updates, a stopped server, phone width, dark mode, logout.

511 tests.

## Limitations

- **No automated browser tests.** The API is tested, but the JavaScript is only checked by hand and by the file rules above. [Step 16](16-docker-and-demo.md) adds them.
- **No HTTPS of its own.** To reach it from another machine it needs a reverse proxy with TLS in front, and then the login limit has to see the real client address, or everyone shares one limit.
- **Every user can do everything.** There are no roles, and only the latest review of an incident is kept, not its history.
- **Reviews don't change anything yet.** They're counted per rule. Retraining from them is a later step.
- **Per-rule counts aren't pure.** An incident counts for every rule that fired in it, so a noisy rule looks better when it fires next to a precise one.
- **Visitors' IP addresses are now stored.** `prune` deletes old incidents, but nothing runs it automatically.
- **A power cut or a lost Postgres disk isn't covered** beyond what Postgres itself guarantees.
