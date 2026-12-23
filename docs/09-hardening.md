# Step 9: Hardening

## Goal

Fix the cheapest real problems from the [roadmap](ROADMAP.md) before building more on top: hostile input sizes, no CI, proxies, missing attack types, and the open question of whether the models just copy the rules.

## What was built

| Change | Files | Roadmap item |
|---|---|---|
| Field-length cap + `OVERSIZED_REQUEST` rule | `parsers.py`, `rules.py` | C3 |
| ruff linter, CI on Python 3.12 and 3.14, MIT licence | `pyproject.toml`, `.github/workflows/ci.yml`, `LICENSE` | C1, C2, C4 |
| The circularity experiment, then acting on it | `ml/ablation.py`, `train.py`, `export.py`, `inference.py` | A2 |
| Real client IP behind trusted proxies | `client_ip.py`, `parsers.py`, `scan --trusted-proxy` | B1 |
| Open redirect, CRLF and file-inclusion sessions | `payloads.py`, `traffic.py` | A3 |

## 1. Capping attacker-controlled input

**Problem, measured:** a 4 MB log line took ~800 ms: 259 ms in the rule regexes, 529 ms in feature extraction (parsing itself: 3 ms). Anyone who can send a request controls how long the detector spends on it.

**Fix:** path, query string, referer, User-Agent and X-Forwarded-For are each cut to **8 KB**, nginx's own default buffer for a request line or header, and the entry is marked `truncated`. The raw line kept as evidence is capped at 32 KB.

**Result:** the same 4 MB line now takes **5 ms**, the same as a 40 KB one.

**Why cut and flag instead of dropping the line?** Dropping would be an evasion: pad the request past the limit and it disappears. Cutting is one too, in a different way: the payload can hide after the cut. So a truncated request triggers a new rule, `OVERSIZED_REQUEST`, at 0.50 (MEDIUM). It isn't HIGH because some clients do send huge query strings, and the payload itself may be gone.

## 2. CI, lint, licence

- **GitHub Actions** runs ruff and all tests on every push, on **Python 3.12** (the oldest supported version) and **3.14** (the one I develop on). The first run passed both in 1 min 33 s. CI installs the CPU-only PyTorch wheel; the default Linux wheel bundles CUDA, ~2.5 GB.
- **ruff** found 31 issues, none a real bug. The useful fix: pairing feature names with values now uses `zip(..., strict=True)`, so a length mismatch fails loudly instead of silently dropping columns. Later it caught a function call in a default argument in new code.
- **MIT licence.** Without a licence, nobody may legally reuse the code.

## 3. Do the models just copy the rules?

Three model inputs are the rule engine's own answers: `attack_pattern_count`, `has_header_attack` and `is_known_scanner`. If the models depend on them, "ML catches what the rules catch" is circular.

`python -m ml.ablation` retrains the forest and the autoencoder with and without those columns, with exactly the training procedure of Step 7, and reports both on the test set. One run could be luck, so I ran three seeds (the seed also changes the validation split):

| Attacks the rules miss, caught | Seed 0 | Seed 1 | Seed 2 |
|---|---|---|---|
| Random forest **with** rule columns | 92.5% | 99.6% | 82.3% |
| Random forest **without** | 98.5% | 99.0% | 94.0% |

| Stealth attackers caught | Seed 0 | Seed 1 | Seed 2 |
|---|---|---|---|
| Autoencoder **with** rule columns | 54% | 66% | 71% |
| Autoencoder **without** | 53% | 59% | 42% |

**The forest doesn't need the rules' answers.** It was better on two of three seeds and much more stable without them. (Step 12 repeated this on the newer dataset: better on **10 of 10** seeds, see [the write-up](12-method.md).) My interpretation: with them, the forest learned "rules fired → attack" as a shortcut and gave less weight to other evidence, which is exactly the evidence needed on rows where no rule fires. The autoencoder is worse without them, so it keeps them.

**Acting on it:** the forest is now trained on 58 columns, the others on 61. Each model's inputs are saved **by name** in `metrics.json` and the ONNX manifest. The inference engine refuses a manifest that names a column it doesn't know, and a manifest without input lists (exported before Step 9) means "all columns", so old models still load.

**What it cost:** the forest's only view *inside* the headers was `has_header_attack`. Without the new attack types below, it then missed the hand-written Log4Shell-in-User-Agent line. The rules catch that line at 0.95, and Step 10's fusion must never let the models pull a confirmed signature down.

## 4. The real client IP behind a proxy

Behind a load balancer or CDN, nginx logs the proxy's address for every request, so per-IP behaviour merges all users into one. The test case: two users behind one load balancer each mistype their password twice. Per proxy IP that's 4 failures, so `BRUTE_FORCE`; per user it's 2 typos each.

nginx's default `main` log format adds `"$http_x_forwarded_for"` after the User-Agent, and the parser now reads it. Whether to *believe* it is a separate decision, in `client_ip.py`:

1. **X-Forwarded-For is just a header**; a client can send `X-Forwarded-For: 1.2.3.4` itself. It's only read when the request came from a proxy listed with `--trusted-proxy`. By default no proxies are trusted and the header is ignored, so spoofing is useless.
2. **Read it right to left.** Each proxy appends the address it received the request from, so the rightmost entries were written by your own proxies and the leftmost by the client. Skip trusted proxies; the first untrusted address is the client. A fake address the client put at the front is never reached.
3. **Stop at garbage.** If an entry isn't an IP address, use the last trusted hop: nothing beyond it can be verified.

The parser only accepts address characters in that last field, and real nginx logs escape `"` inside headers as `\x22`, so a client can't forge the field boundary from its User-Agent.

(The alternative is nginx's `realip` module, which does this inside nginx and rewrites `$remote_addr`. Then no trusted proxies are configured here.)

## 5. Attack types the simulator never generated

Open redirect, CRLF injection and file inclusion now have sessions (automated, manual and stealth, like the other injection families) with disjoint train and test payloads. The test pools include forms the rules miss:

| Family | Test-only evasions |
|---|---|
| Open redirect | `https:attacker.example` (no slashes; browsers still follow it), `https:/attacker.example`, `\/attacker.example` |
| CRLF | a lone LF; `U+560A U+560D`, which some servers truncate to the bytes `0x0A 0x0D` |
| File inclusion | remote inclusion over `http://`, a Windows UNC path `\\host\share\shell.php` |

**Hard negative:** normal users now reach the login page via `/login?next=<the page they were on>`. This exposed something real about the rules: when that page's URL already contains `%27`, nesting it turns it into `%2527`, which looks like double encoding. `DOUBLE_ENCODING` fires on some legitimate return links, a good reason it only scores 0.40 (LOW).

**Two leaks the tests caught while writing this:** a CRLF test payload contained `<script>alert(1)</script>`, which is an XSS *training* payload, and a file-inclusion test payload contained the open-redirect training payload `//attacker.example/`. The "no training payload appears in test data" check works across families, and both were replaced.

## Results

Test set: 76,643 requests, 1,114 attacks that no rule flags.

| | Precision | Recall | False alarms | Stealth attackers | Rule misses caught |
|---|---|---|---|---|---|
| Rules | 0.998 | 0.942 | 0.06% | 70.6% | — |
| Random forest | 0.999 | 0.999 | 0.03% | 98.8% | 99.6% |
| Autoencoder | 0.979 | 0.987 | 0.70% | 56.5% | 91.2% |
| Isolation forest | 0.981 | 0.789 | 0.51% | 0.7% | 51.1% |
| Rules + forest | 0.997 | 1.000 | 0.09% | 99.8% | 99.6% |

The forest catches 100% of every attack type on the test set, including the three new ones. Parity of the exported models: largest difference 4.2e-7.

**On the hand-labelled sample** (the only data my simulator didn't write):

| | Attacks caught (of 21) | False alarms (of 11) |
|---|---|---|
| Rules | 19 | 0 |
| Random forest | **21** (Step 8: 20) | **1** (Step 8: 0) |
| Isolation forest | 14 | 1 |
| Autoencoder | 20 | 5 |

The forest now catches the open redirect and the Log4Shell line. Its new false alarm is line 6: a browser's automatic `GET /favicon.ico` that got a 404, with no referer, as that IP's first request. To the forest, "first request, an error, no referer" looks like a scanner's opening probe (score 0.570, threshold 0.552). My simulated browsers never fetch a favicon.

**I deliberately didn't fix that by adding favicon requests to the simulator and retraining.** That would be tuning the training data until it passes the one check set it didn't write, and the check set would stop being independent. It's recorded instead, and the later evaluation on outside data (Step 11) is the right place to find gaps like it.

## How it's tested

- `test_parsers.py`: oversized fields cut and marked, the exact-limit edge, the capped raw line, a 4 MB line costing under 0.1 s, the `main` format with and without X-Forwarded-For
- `test_rules.py`: a truncated request is MEDIUM `OVERSIZED_REQUEST`; a normal one isn't
- `test_client_ip.py`: 12 cases (no trusted proxies, spoofing, chains, all-trusted, garbage, IPv6, whitespace) and the evidence kept in `raw_line`
- `test_cli.py`: users behind a proxy merge without `--trusted-proxy` and separate with it; a bad network is an error
- `test_ablation.py`, `test_training.py`, `test_inference.py`: the forest trained without the rule columns; per-model inputs in the manifest; unknown inputs refused; old manifests still load
- `test_dataset.py`: each new family is simulated, has rule-visible training payloads and at least one evasion; internal redirects are normal and not flagged as open redirects

328 tests, passing in CI on Python 3.12 and 3.14.

## Limitations

- The 8 KB cap matches nginx's default; a site with larger buffers should raise it.
- `--trusted-proxy` exists on `scan` only; the live pipeline (Step 11) needs the same setting.
- The ablation ran on simulated data; whether the rule columns help or hurt on real traffic is still untested: the real log has no labels.
- The favicon false alarm (above) shows the simulator is still missing ordinary browser behaviour.
