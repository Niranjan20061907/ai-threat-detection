# Step 3: Per-request features

## Goal

Describe each request with numbers a model can learn from, using what a security engineer knows about attacks.

## What was built

`backend/app/core/features/extractor.py`: `extract_request_features(entry)` returns a frozen `RequestFeatures` dataclass with **29 fields**, plus `stats.py` for Shannon entropy.

| Group | Features | What they catch |
|---|---|---|
| Request line | `http_method`, `http_protocol` | unusual methods, old or odd protocols |
| Path | `path_length`, `path_depth`, `path_entropy`, `path_special_char_ratio`, `file_extension` | traversal, probing for `.env` / `.php` / backups |
| Query | `query_length`, `query_param_count`, `query_entropy`, `query_special_char_ratio` | where most injection payloads live |
| Encoding | `encoded_char_count`, `decode_depth`, `has_double_encoding` | evasion by encoding |
| Response | `status_code`, `status_class`, `response_size` | what the server *did*: a 500 after a payload, a huge 200 |
| Time | `hour_of_day`, `day_of_week` | off-hours activity |
| Client | `ua_length`, `ua_entropy`, `ua_missing`, `is_known_bot`, `is_known_scanner`, `has_referer`, `is_internal_ip`, `country_code` | tools, bots, missing headers, insiders |
| Rule summary | `attack_pattern_count`, `has_header_attack` | how many attack families match; a payload in a header |

## Why

**Why hand-made features instead of feeding the raw URL to a model?** The models planned here (random forest, isolation forest, a small autoencoder) need a fixed-length vector of numbers. Features are where domain knowledge goes in ("how many layers of encoding?"). Learning from raw text needs far more data and far bigger models, and it's much harder to explain an alert.

**Why a dataclass and not a dict?** A typo like `f["qeury_length"]` silently creates a key or fails much later. With a frozen dataclass it's an error immediately, the editor autocompletes names, and the declared field order is a single source of truth for the model's input order.

**Why Shannon entropy?** `H = -Σ p·log2(p)` over character frequencies measures how unpredictable a string is: `aaaa` is 0 bits, `abcd` is 2. Encoded or random payloads use many different characters. *But* the measurements showed it's weaker than expected on its own: a normal `?category=shoes&page=2` scored higher (3.69) than a SQL injection (3.35), because entropy grows with length. So length is kept as a separate feature, and no single feature is trusted alone.

**Why decode depth?** How many decoding rounds until the text stops changing. Normal traffic is 0 or 1; `%252e` is 2. Almost no legitimate client double-encodes, so it's a strong evasion signal that costs nothing to compute.

**Why a special-character *ratio*, and which characters?** A ratio compares short and long strings fairly. Normal URL punctuation (`/ - _ . = &` and space) is excluded, so only characters attacks need (`' " < > ; ( ) $ { |`) count.

**Why are the features stateless?** They depend only on the current request: a pure function that's deterministic, easy to test and safe to run in parallel. Behaviour over time is a separate, stateful concern (Step 4).

## Two library definitions that were *almost* right

- **"Is this IP internal?"** Python's `ipaddress.is_private` returns True for *documentation* ranges like `192.0.2.0/24`, so most attackers in the test data would have been labelled internal. I wrote an explicit list of the ranges I mean (RFC 1918, loopback, link-local, IPv6 unique-local), with tests.
- **"What's the file extension?"** `posixpath.splitext('/.env')` returns *no* extension. Probing for `.env` and `.htaccess` is a classic scanner move, so hidden files are treated as their own extension.

Lesson: when a library's definition is close to yours, check that it's actually the same.

## How it's tested

`tests/test_features.py`: exact values for hand-computed examples, edge cases (empty query, missing User-Agent, IPv6), entropy maths (including a test that checks the *sign* of zero: entropy of one symbol came out as `-0.0` and printed as "-0.000"), and averages over the labelled sample.

## Results

On the sample log, the groups separate as expected: average query entropy 0.65 (normal) vs 3.94 (attack), encoded characters 0 vs 2.4, decode depth 0 vs 0.8. Path entropy barely differs (2.67 vs 2.86), which is useful to know.

## Limitations

- `attack_pattern_count` is the rules again. It's a useful hint, but it risks **circularity**: a model could learn to copy the rules. Step 6 checks this by putting attacks the rules miss into the test set.
- `country_code` is always empty: there's no GeoIP database yet.
