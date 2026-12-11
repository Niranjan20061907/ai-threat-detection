# Step 6: Training data from simulated sessions

## Goal

Produce a large labelled dataset that behaves like real traffic, without real breach logs, and without making the evaluation meaningless.

## What was built

- `backend/ml/traffic.py`: a session simulator that writes real nginx log lines plus a label for every line.
- `backend/ml/payloads.py`: attack payloads per family, split into **disjoint train and test pools**.
- `backend/ml/build_dataset.py`: `python -m ml.build_dataset` simulates both splits, then **replays the logs through the production pipeline** and saves `X.npy` (rows × 61), `y.npy`, per-row categories, session ids, rule verdicts, notes and `meta.json` (feature names + fingerprint).

The simulated actors (2,000 sessions per split over one week):

| Normal | Attack |
|---|---|
| **browse**: pages, then CSS/JS/images with a referer, ~10 s reading time, sometimes a login (and sometimes a mistyped password first) | **sqli, xss, traversal, cmdi, ssrf**: payload attempts, automated (fast), manual (slow) or stealth (see Step 7) |
| **api**: a mobile app or partner integration polling JSON endpoints | **log4shell**: a few requests with the payload in the User-Agent, query or Referer |
| **crawler**: robots.txt, sitemap, then pages every 0.5–4 s | **scanner**: 30–200 probes for secrets and admin panels at 0.05–0.6 s, mostly 404 |
| **monitor**: an internal health check every 10 s for 20–60 minutes | **bruteforce**: 15–120 login attempts, mostly 401, sometimes ending in success |
| **recon**: an attacker's harmless page views before an attack | |

Result: about **77,000 rows per split, ~22% attacks**, built in ~35 seconds.

## Why

**Why simulate at all?** Supervised learning needs labels, and real labelled attack logs are rare (organisations don't publish their incidents).

**Why simulate *sessions* and write *log lines*, instead of generating feature vectors?** If you generate vectors directly, you also have to invent the per-IP behaviour features, and the easy shortcut is to set them to zero. In production they're never zero, so the model would never learn behaviour, and live traffic would look strange to it just because those columns are non-zero. That's **train/serve skew**. Replaying log lines through the real parser, extractor, window aggregator and encoder means training features are computed by exactly the code that computes live ones. A test checks that the window columns really vary.

**Why disjoint payload pools?** If the same `' OR 1=1--` is in training and test data, a model can score perfectly by memorising strings. The test pools use different *techniques*: tautologies and UNION in training; time-based, blind and comment-obfuscated SQL injection in test; `<script>` vs `<svg onload>`; obfuscated Log4Shell. A test checks that no training payload appears anywhere in the test data.

**Why separate simulations for train and test?** Rows from one session share their window features. Separate seeds mean no session exists in both splits.

**Why "hard negatives"?** Normal traffic that looks suspicious, so a model can't learn lazy shortcuts:
- searches like `o'reilly`, `rock & roll`, `i <3 coffee mug`, `union jack flag`
- ad links with 40-character random `fbclid` tokens (high entropy)
- password-reset links with JWT-like tokens
- API clients using `python-requests`, exactly like many attack scripts
- office IPs shared by many users
- crawlers and health checks that are fast and regular

In the other direction, some attackers use internal IPs and most disguise themselves as browsers. Both classes cover the whole week, so time of day can't give the label away.

## Two problems the data exposed

**1. Circularity, measured.** With the first test pool, the rules caught **98.7%** of the "unseen" attacks. The test set could only confirm what the rules already did, so it couldn't show whether ML adds anything. I added evasions the rules miss to the **test pool only**: SQL comments as spaces (`1/**/oR/**/2>1`), mixed case, `BETWEEN` instead of `=`, an HTML entity hiding `javascript:`, the metadata IP written as a decimal (`2852039166`) or in IPv6 form. A test checks that at least 5 test payloads evade the rules. Now **730 test attacks** get past the rules.

**2. A labelling bug found by breaking down a metric.** The rules flagged 0.30% of "normal" rows. Broken down by category, almost all were *recon* requests sent with the sqlmap User-Agent. The rule was right and my label was wrong: a tool doesn't browse around. Recon now only happens in human-driven sessions, and the rate fell to **0.04%**. The rest are real false positives: several people behind one office IP mistyping passwords looks like brute force.

## How it's tested

`tests/test_dataset.py`: disjoint payload pools; no train payload in test data; deterministic generation; every generated line parses; time order; every category present with the right label; attack share between 5% and 50%; internal IPs in both classes; dataset shape, types and finiteness; window features that vary; attacks differing from normal in the expected columns; stealth sessions labelled correctly.

## Limitations

- It's synthetic, and I wrote both the attacks and the detector. Step 8 shows what that costs: on hand-written traffic the autoencoder's false-alarm rate is far higher than on simulated traffic.
- No open redirect, CRLF or file-inclusion sessions, so the models can't learn those (the random forest misses the hand-written open redirect in Step 8).
- ~22% attacks is far above reality; it gives the models enough examples, but metrics must be read as precision and PR-AUC, never accuracy.
- The next step for credibility is a public labelled dataset (e.g. CSIC 2010) or real, hand-reviewed logs.
