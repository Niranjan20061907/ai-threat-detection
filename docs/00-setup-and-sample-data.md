# Step 0: Project setup and ground truth

## Goal

Before writing any detection code, decide how we'll know whether it works.

## What was built

- A Python project (`backend/pyproject.toml`) with pytest, a `tests/` folder, and dependency groups that separate what the live service needs from what's only needed for development or training.
- **`data/sample-logs/sample-access.log`**: 34 nginx log lines written by hand.
- **`data/sample-logs/labels.csv`**: the correct answer for every line: `normal`, `attack` or `malformed`, plus a category (e.g. `sqli`, `brute_force`, `good_bot`) and a note.
- A pytest fixture (`labelled_lines`) that pairs each log line with its label, so any test can check a detector against the ground truth.

The 34 lines: **11 normal, 21 attacks, 2 malformed**.

| Kind | Examples |
|---|---|
| Normal | page views, static assets with a referer, a search, a crawler (Googlebot), a health check, a search term containing a quote |
| Attacks | SQL injection, XSS, path traversal (plain and double-encoded), command injection, Log4Shell in the URL and in the User-Agent, SSRF to cloud metadata, CRLF injection, open redirect, a scanner probing `/.env` and `/.git/config`, a brute-force burst ending in a successful login |
| Malformed | a TLS handshake sent to the HTTP port (binary bytes), a truncated line |

## Why

**Why write the test data first?** A detector without ground truth can't be evaluated, only admired. Writing the expected answers *before* the code means the code can't quietly shape the definition of "correct".

**Why hand-written, and why so small?** 34 lines is for *correctness*, not statistics. Each line exists to test one specific behaviour, so when a test fails, the line tells you exactly what broke. Statistical evaluation came later, with tens of thousands of simulated rows (Step 6).

**Why include tricky normal traffic?** A detector that flags everything catches every attack. The normal lines are chosen to look a little suspicious (a quote in a search term, a bot, a health check hitting the same URL repeatedly) because false alarms are what make analysts stop trusting a tool.

**Why include malformed lines?** Real logs contain garbage: port scanners send TLS handshakes to port 80, disks fill up mid-write. The parser has to survive them (Step 1).

**Why dependency groups?** The production service should install as little as possible: every package is attack surface and image size. Test tools (`dev`) and training tools (`ml`) never go into production.

## How it's used

Every later step tests against this file. For example, the rule engine must flag every attack except the first two brute-force attempts (which can't be told apart from a typo in real time), and must flag none of the normal lines.

The hand-written file later turned out to be the most honest evaluation in the project: in Step 8 it was the only data **not** produced by my own simulator, and it exposed a false-alarm problem the simulated test set hid.

## Limitations

- 34 lines can't measure precision or recall with any confidence; it only proves specific behaviours.
- I wrote both the attacks and the labels, so it reflects my idea of what attacks look like.
