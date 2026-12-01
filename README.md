# AI Web Threat Detection (from nginx logs)

A real-time threat detection engine that reads nginx access logs and decides, request by request, whether the traffic is an attack. It combines **signature rules** (works on day 0) with an **ML ensemble** (autoencoder + random forest + isolation forest) that learns what normal traffic looks like.

I'm building it **from scratch, step by step**, to learn how ML-based intrusion detection works end to end: log parsing, feature engineering, anomaly detection, async pipelines and real-time alerting.

## Architecture

```mermaid
flowchart LR
    LOG["nginx access.log"] --> PARSE["Parser"]
    PARSE --> REQ["Per-request features<br/>29 per request"]
    PARSE --> IPW["Per-IP behaviour<br/>Redis sliding windows"]
    REQ --> RULES["Rule engine<br/>signatures + behaviour"]
    IPW --> RULES
    REQ --> ML["ML ensemble<br/>autoencoder + random forest<br/>+ isolation forest"]
    IPW --> ML
    RULES --> FUSE["Score fusion<br/>LOW / MEDIUM / HIGH"]
    ML --> FUSE
    FUSE --> DB[("PostgreSQL")]
    FUSE --> PUB["Redis pub/sub"] --> WS["WebSocket"] --> UI["Dashboard"]

    classDef done fill:#1f6f43,stroke:#2ea043,color:#fff
    classDef wip fill:#7d5a00,stroke:#d29922,color:#fff
    classDef todo fill:#30363d,stroke:#6e7681,color:#c9d1d9
    class LOG,PARSE,REQ,IPW,RULES done
    class ML,FUSE,DB,PUB,WS,UI todo
```
<sub>🟩 built · ⬜ planned. Interactive map of the code: [GitDiagram](https://gitdiagram.com/Niranjan20061907/ai-threat-detection)</sub>

## Progress

| Step | What | Status |
|---|---|---|
| 0 | Project setup + hand-labelled sample log (34 lines) | ✅ |
| 1 | nginx log parser (never crashes on hostile input) | ✅ |
| 2 | Rule engine: SQLi, XSS, traversal, command injection, Log4Shell, SSRF, CRLF, open redirect, scanners | ✅ |
| 3 | Per-request features: 29 measurements per request (entropy, encoding depth, structure, client) | ✅ |
| 4 | Per-IP behaviour: 13 sliding-window features in Redis + behaviour rules (brute force, error storms, floods) | ✅ |
| 5 | Feature encoding contract (fixed-length numeric vector) | ⏳ |
| 6–9 | Training data, 3-model ensemble, ONNX export, score fusion | |
| 10–11 | Async 4-stage pipeline, log tailer with rotation handling | |
| 12–14 | Postgres + FastAPI, WebSocket live alerts, dashboard | |
| 15–16 | Docker Compose, attack simulator, retraining loop | |

## Try it

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e . --group dev

.venv/bin/pytest -v                                              # 192 tests
.venv/bin/python -m app scan ../data/sample-logs/sample-access.log
.venv/bin/python -m app features ../data/sample-logs/sample-access.log --line 15
```

Example output:

```
LINE  SEV    SCORE  RULES                             IP             REQUEST
  11  HIGH    0.85  SQL_INJECTION                     192.0.2.77     GET /products?id=1'%20OR%201=1--
  16  HIGH    0.95  COMMAND_INJECTION,PATH_TRAVERSAL  192.0.2.77     GET /tools/ping?host=127.0.0.1;cat%20/etc/passwd
  17  HIGH    0.95  LOG4SHELL                         198.51.100.66  GET /
  22  LOW     0.35  SCANNER_UA                        45.33.32.156   GET /.env
  29  MEDIUM  0.60  BRUTE_FORCE                       192.0.2.140    POST /login
  31  HIGH    0.90  LOGIN_AFTER_FAILURES,BRUTE_FORCE  192.0.2.140    POST /login

34 lines | 32 parsed | 2 malformed | flagged: HIGH 9, MEDIUM 5, LOW 5
```

On the labelled sample: every attack is caught with zero false positives on normal traffic. Brute force is caught from the third failed login, and the successful login that follows is HIGH. The first two failures can't be flagged in real time: at that point they look exactly like a user mistyping a password.

## Design highlights so far

- **Tests first.** A hand-labelled log (`data/sample-logs/labels.csv`) is the ground truth every detector is scored against.
- **The parser never raises.** Logs contain attacker-controlled bytes, so bad lines return `None` instead of crashing a 24/7 pipeline.
- **Measured before optimising.** A split-based "fast path" was benchmarked at only ~10% faster than the regex (`strptime` takes ~90% of parse time), so it was removed.
- **Decode before matching.** Repeated URL-decoding defeats double-encoding evasion (`%252e%252e%252f` → `../`).
- **Rules are data.** Each rule declares its regex, severity score and which fields it searches (Log4Shell is checked in the User-Agent and Referer too).
- **Score = max + small boost.** Several weak signals can't outrank one critical one.
- **False-positive tests for every rule.** `rock and roll`, `o'reilly`, `;jsessionid`, curl and Googlebot must stay clean.
- **Features are a typed, frozen dataclass**, not a loose dict. A typo in a feature name is an error, and the field order defines the model's input order.
- **Decode depth as a feature.** How many layers of URL encoding a request uses (`%252e` = 2) is a strong evasion signal; normal traffic is almost always 0.
- **Behaviour in Redis sorted sets.** One sorted set per IP (score = timestamp) makes every sliding window a single range query; five commands run in one atomic round trip, keys expire when an IP goes quiet, and history per IP is capped so a flood can't exhaust memory.
- **Storage behind an interface.** The same contract tests run against an in-memory store and Redis, so the CLI needs no server and the service can share state across workers.
- **Minimum sample sizes for ratios.** One 404 is a 100% error rate; behaviour rules only judge a ratio after enough requests.
- **Precise definitions over library shortcuts.** Python's `is_private` treats documentation ranges like `192.0.2.0/24` as private, and `splitext('/.env')` returns no extension. Both would hide real signals, so both are defined explicitly and tested.

## Layout

```
backend/
  app/
    core/ingestion/parsers.py    nginx combined-format parser
    core/features/patterns.py    attack regexes + URL decoding
    core/features/signatures.py  scanner and crawler User-Agents
    core/features/extractor.py   29 per-request features
    core/features/stats.py       Shannon entropy
    core/features/window.py      13 per-IP sliding-window features
    core/features/event_store.py in-memory and Redis history stores
    core/features/aggregator.py  ties store + window maths together
    core/detection/rules.py      signature + behaviour rules
    core/detection/severity.py   LOW / MEDIUM / HIGH
    __main__.py                  CLI: `scan` and `features` commands
  tests/
data/sample-logs/                hand-labelled sample traffic
```
