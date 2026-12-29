# Build log: how this project was built, and why

This folder documents every step of the project: **what** was built, **why** it was built that way (including the alternatives I rejected), **how** it works, how it's tested, what the measurements showed, and what's still weak.

The project reads nginx access logs and decides, request by request, whether the traffic is an attack. It combines hand-written rules, which work from day 0, with three machine-learning models that learn what normal traffic looks like.

## The pipeline so far

```
access.log line
   │
   ▼
1  Parser ─────────────── one line → typed record; never crashes on hostile input
   │
   ├──▶ 3  Request features ─── 29 measurements of this request alone
   ├──▶ 4  IP behaviour ─────── 13 measurements of this IP's last 1–10 minutes (memory + Redis)
   │
   ├──▶ 2  Rules ────────────── signatures + behaviour rules → score + severity
   │
   ▼
5  Encoder ────────────── 42 named features → 61 numbers + layout fingerprint
   │
   ▼
8  Inference engine ──── 3 ONNX models → 3 scores (or "rules only" if unavailable)
   │
   ▼
10 Score fusion ───────── rules + forest → one verdict; signatures can't be outvoted
   │
   ▼
14 Live pipeline ──────── follows the log, saves alerts and position together
   │
   ▼
15 Postgres ▶ API ▶ dashboard ─ a person reviews incidents, updated live

16 Docker Compose runs all of it behind a real nginx, with simulated visitors and attackers

Training side:  6 simulated traffic → labelled datasets   7 training + quality gate
```

## Steps

| Step | Page | One-line summary |
|---|---|---|
| 0 | [Setup and ground truth](00-setup-and-sample-data.md) | A hand-labelled log that every detector is tested against |
| 1 | [Log parser](01-log-parser.md) | Turns lines into records and never raises on hostile bytes |
| 2 | [Rule engine](02-rule-engine.md) | Decode first, then match; explainable scores from day 0 |
| 3 | [Request features](03-request-features.md) | 29 measurements per request: structure, encoding, client |
| 4 | [IP behaviour](04-ip-behaviour.md) | Sliding windows in Redis sorted sets catch brute force and scanning |
| 5 | [Feature encoding](05-feature-encoding.md) | The contract between features and models, with a fingerprint |
| 6 | [Training data](06-training-data.md) | Simulated sessions replayed through the real pipeline |
| 7 | [Training the models](07-training-models.md) | Three models, leak-free evaluation, and catching shortcut learning |
| 8 | [ONNX and inference](08-onnx-inference.md) | Production runs the models without PyTorch, and degrades safely |
| 9 | [Hardening](09-hardening.md) | Input caps, CI, trusted proxies, more attack types, and proof the forest doesn't copy the rules |
| 10 | [Score fusion](10-score-fusion.md) | One verdict per request; each model has to earn its place, and confirmed signatures can't be outvoted |
| 11 | [Outside data](11-outside-data.md) | CSIC 2010 and 10.4 million real requests: the simulated numbers don't hold, and why |
| 12 | [The method](12-method.md) | How a 0.999 score can be wrong, and the four tests that show it |
| 13 | [Site calibration](13-site-calibration.md) | Rate limits from an incident budget; 10,221 fused incidents a day down to 295, and what that costs |
| 14 | [Live pipeline](14-live-pipeline.md) | Follows the log as it's written; crashes repeat lines but never skip one |
| 15 | [Database, API and dashboard](15-api-and-dashboard.md) | Incidents are stored without loss or repeats, and a person reviews them |
| 16 | [The whole system in one command](16-docker-and-demo.md) | Docker Compose with a real nginx; killed in the middle of an attack, it loses and repeats nothing |

What's still wrong, and the plan from here: [ROADMAP.md](ROADMAP.md).

## Principles that run through every step

- **Tests first.** Each step starts with failing tests that describe the behaviour, then the code that makes them pass. 537 unit tests and 9 on the running system at Step 16.
- **Hostile input is the normal case.** Attackers control the URL, User-Agent and Referer. Nothing that reads them may crash, loop forever, or grow without bound.
- **Measure before deciding.** A parser "fast path" was deleted after benchmarking showed a ~10% gain; batching was adopted after measuring a 26× gain.
- **Distrust good numbers.** An F1 of 0.999 was investigated, not celebrated, and turned out to be shortcut learning (Step 7).
- **One code path for training and production.** Training features are produced by the same parser, extractor, aggregator and encoder that score live traffic.
- **Fail safe.** If the models can't be used, detection continues on rules alone, with a logged reason.

## Reproduce everything

```bash
cd backend
python3 -m venv .venv
.venv/bin/pip install -e . --group dev

.venv/bin/pytest                         # 537 tests
.venv/bin/python -m ml.build_dataset     # ~35 s: simulated logs → data/generated/
.venv/bin/python -m ml.train             # ~20 s: train, evaluate, quality gate → backend/models/
.venv/bin/python -m ml.fusion            # choose and fit the fused verdict
.venv/bin/python -m ml.export            # ONNX export + parity check
.venv/bin/python -m ml.probe             # ~1 min: stealth probe and ablation, 10 seeds
.venv/bin/python -m ml.benchmark         # inference speed by batch size
.venv/bin/python -m ml.live_benchmark    # ~1 min: live pipeline speed and alert delay
.venv/bin/python -m app scan ../data/sample-logs/sample-access.log
.venv/bin/python -m app features ../data/sample-logs/sample-access.log --line 15 --models models
```
