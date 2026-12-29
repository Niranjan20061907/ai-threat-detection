# Roadmap

Where the project stands, what's wrong with it, and the order I'll fix and finish it in. Written after Step 8; items fixed since are marked ✅.

## Where it stands

**Working and tested (Steps 0–9):** log parser, rule engine, 42 features, the 61-column encoding contract, a simulated labelled dataset, three trained models, an ONNX inference engine with a rules-only fallback, and the Step 9 hardening (input caps, CI, trusted proxies, more attack types). 328 tests, run in CI.

**Not working yet:** nothing reads a live log, there is no API or dashboard, and the three model scores aren't combined into a verdict. It's a library and command-line tools, not a running service.

## Shortcomings

Grouped by what they put at risk, most serious first within each group.

### A. Credibility of the ML results

| # | Problem | Evidence | Fix | Where |
|---|---|---|---|---|
| A1 | All training and test data comes from my own simulator | the autoencoder's false-alarm rate is 36% on hand-written normal traffic vs 0.45% on simulated | evaluate on a public labelled dataset (CSIC 2010) and real unlabelled logs; report both next to the simulated numbers | ✅ measured in Step 11 |
| A2 | Possible circularity: `attack_pattern_count` gives the models the rules' answer | not yet measured | retrain without it and report the difference | ✅ Step 9 |
| A3 | Attack types never simulated: open redirect, CRLF injection, file inclusion | the forest misses the hand-written open redirect | add those sessions to the simulator | ✅ Step 9 |
| A4 | Anomaly thresholds are set on simulated normal traffic | see A1 | recalibrate on each deployment's own normal traffic before the anomaly models may alert | ✅ measured in Step 11 |
| A5 | Metrics are per request; an analyst deals in incidents | at 0.1% real attack traffic, a 0.45% false-alarm rate is ~4 false alarms per real one | report alert volume per day and per incident at realistic attack rates | ✅ per day Step 11, per incident Step 12 |
| A6 | ~22% of simulated traffic is attacks, far above reality | — | report precision at realistic base rates (A5) | ✅ measured in Step 11 |
| A7 | Simulated browsers lack ordinary behaviour (found in Step 9) | the forest flags a browser's automatic `/favicon.ico` 404 on the hand-labelled sample | find such gaps on public data, not by tuning to the sample | ✅ measured in Step 11 |

### B. Detection gaps

| # | Problem | Fix | Where |
|---|---|---|---|
| B1 | Behind a proxy or CDN every request has the proxy's IP, so per-IP behaviour merges all users | read the client IP from `X-Forwarded-For`, trusting only configured proxy addresses | ✅ Step 9 |
| B2 | Distributed attacks (credential stuffing from many IPs) and IPv6 address rotation beat per-IP windows | add per-endpoint and per-/64 windows | per /64 ✅ [Step 16](16-docker-and-demo.md); per endpoint: later |
| B3 | POST bodies aren't in access logs, so body payloads are invisible | out of scope for a log-based detector; state it clearly | ✅ Step 12 |
| B4 | No score fusion: three scores, no verdict | one calibrated verdict with a signature override | ✅ Step 10 |
| B5 | The autoencoder and isolation forest add nothing to the fused verdict **on simulated data** (found in Step 10), where the forest is near perfect | re-test whether they earn a place on outside data | ✅ measured in Step 11 |

### C. Engineering

| # | Problem | Fix | Where |
|---|---|---|---|
| C1 | Tests only run on my laptop | GitHub Actions on every push, with a badge | ✅ Step 9 |
| C2 | No linter or type checker | ruff in CI | ✅ Step 9 |
| C3 | No limit on input length: a 4 MB line costs 266 ms of regex time | cap line length and field length in the parser, count what's cut | ✅ Step 9 |
| C4 | No licence, so nobody may legally reuse the code | add a licence file | ✅ Step 9 |
| C5 | Dependencies are ranges, not pinned | a lockfile | ✅ [Step 15](15-api-and-dashboard.md) |
| C6 | Model files aren't versioned | version in the manifest; keep the previous model for rollback | later |
| C7 | Manifest checksums catch accidents, not tampering by someone who can rewrite the manifest | sign artefacts | later |

### D. Product

| # | Problem | Where |
|---|---|---|
| D1 | Nothing runs live: no tailer, pipeline, API or dashboard | tailer and pipeline ✅ [Step 14](14-live-pipeline.md); API and dashboard ✅ [Step 15](15-api-and-dashboard.md) |
| D2 | Can't be tried in one command | ✅ [Step 16](16-docker-and-demo.md) |
| D3 | No demo a reviewer can watch | ✅ Step 16 |
| D4 | A flood from one IP above about 900 requests a second delays everyone's alerts, because its history is recalculated for every request | with Redis it was 29 a second against 329 with memory; now the same as memory ✅ Step 16; updating the numbers step by step: later |

### Found in Step 11

| # | Shortcoming | Evidence | Fix | Where |
|---|---|---|---|---|
| E1 | The supervised forest learned my simulated site's layout and methods, not attacks | on CSIC 2010 it flags 3–70% of normal requests depending on the seed (median 28%), driven by the file type; without layout columns still 26%, driven by the POST method | train on the deployment's own traffic; dropping columns alone isn't enough; never ship a forest trained on one site to another | contained in [Step 13](13-site-calibration.md): it can't alert alone. A forest trained on the site's own labels: later |
| E2 | The rate rule's 100-a-minute limit doesn't fit a real shop | 9.4% of a real shop's requests flagged: browsers loading product images, carrier NAT | rate limits per path class with static assets counted apart; off until the site's baseline is known | ✅ Step 13, except that without a profile the old limit still applies |
| E3 | Error-rate rule fires on automatic icon requests | `/favicon.ico`, `/apple-touch-icon*.png` 404s on the real log | leave known browser-automatic paths out of the error ratio | ✅ Step 13 |
| E4 | 40% of CSIC attacks are only in POST bodies, which access logs never show | CSIC 2010 | state it as a scope limit; body inspection needs a WAF or app hook | ✅ stated in [Step 12](12-method.md#scope-and-limits) |

## The plan

Revised after Step 9. Every ML number so far comes from data my own simulator generated, and the only independent check is a 32-line hand-labelled sample: enough to find gaps, far too small to give a rate. So measuring on outside data now comes before making the system run as a service.

| Step | What | Fixes |
|---|---|---|
| **9 ✅** | **Hardening:** CI + ruff, licence, input-length cap, trusted-proxy client IP, the circularity experiment, open-redirect / CRLF / file-inclusion sessions | A2 A3 B1 C1–C4 |
| **10 ✅** | **Score fusion, kept small:** a calibrated combination fitted on validation data, a signature override, and a measured keep-or-drop decision on the isolation forest | B4 |
| **11 ✅** | **Evaluation on outside data:** (a) CSIC 2010, labelled HTTP requests, with a request-only model, because it has no IPs, status codes or sessions; (b) false-alarm rate of the full model on real, unlabelled access logs; (c) alert volume at realistic attack rates. Reported next to the simulated numbers, whatever they show | A1 A4 A5 A6 A7 B5 |
| **12 ✅** | **[Write-up of the method](12-method.md):** how shortcut learning inflates intrusion-detection scores and how the stealth probe and ablation test for it, repeated over ten seeds | A5 E4 |
| **13 ✅** | **[Calibration to one site](13-site-calibration.md):** rate limits for pages and assets learned from an incident budget, automatic icons ignored, models can't alert alone; measured on the unseen half of the real log | E2 E3, E1 in part |
| **14 ✅** | **[Live pipeline](14-live-pipeline.md):** log tailer that survives rotation, bounded queues, batched inference, using a site profile | D1 |
| **15 ✅** | **[Database, API and dashboard](15-api-and-dashboard.md):** alerts and position in one transaction, live updates, reviews, locked dependencies | D1 C5 |
| **16 ✅** | **[The whole system in one command](16-docker-and-demo.md):** Docker Compose, simulated visitors against a real nginx, tests on the running system and in a browser, Redis measured and fixed | D2 D3, B2 and D4 in part |

Neither outside dataset is perfect: CSIC 2010 is itself generated traffic and can't test the behaviour features, and real logs have no labels, so they measure false alarms but not detection. Together they cover what the simulator can't.

### Next: a running service

Steps 14–16, all done, turn the detector into a running service. They don't change whether the detection results are believable, so they waited for Step 11, and then for the calibration it showed was needed (E1–E3, Step 13).

Next: retraining from reviewed alerts, with the quality gate and rollback (C6), and limits per login page against password attacks from many addresses (B2).

Smaller things left over: user roles, a review history, and running `prune` and log rotation on a schedule.

## Rules for the work

- Tests first; every commit passes the full suite.
- Every number in the docs is measured, and the command that measured it is in the docs.
- A step isn't done until its page in this build log says what it *doesn't* do.
