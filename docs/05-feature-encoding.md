# Step 5: The feature encoding contract

## Goal

Turn the 42 named features (29 per request + 13 per IP) into the fixed list of numbers a model reads, and make sure that list can never silently change meaning.

## What was built

`backend/app/core/features/encoder.py`:
- **`COLUMNS`**: an ordered list of 61 columns. Each one has a name (e.g. `http_method=POST`), the feature it comes from, and how it's converted.
- **`encode(request, window) -> tuple[float, ...]`**: the model input, always 61 numbers in the same order.
- **`EXCLUDED_FEATURES`**: features deliberately left out, each with a written reason.
- **`SCHEMA_FINGERPRINT`**: a 16-character SHA-256 of every column's name and conversion, in order.
- The `features` command prints the encoded vector: `python -m app features access.log --line 15`.

| Conversion | Used for | Example |
|---|---|---|
| One-hot + `other` | method (8 columns), protocol (4), file-extension group (6), status class (5) | `POST` → `http_method=POST` = 1, the rest 0 |
| Grouping | file extensions → none, static, page, script, sensitive, other | `.env`, `.bak`, `.pem` → sensitive |
| sin / cos | hour (period 24), weekday (period 7) | 06:00 → sin 1.0, cos 0.0 |
| log(1 + x) | lengths, counts, sizes, timings | 1 GB response → 20.7 |
| 0 / 1 | booleans | `has_double_encoding` |
| as is | ratios, entropies, small bounded values | `error_rate_5m` |

## Why

**Why is this a "contract"?** A model never sees names, only positions: to it, column 22 *is* query length, forever. If training and production ever put features in a different order, the model returns wrong scores without any error. So one function, used by both, defines the layout.

**Why one-hot instead of GET=1, POST=2?** Numbers invent an order and a distance that don't exist: is DELETE "five times" GET? One-hot gives each value its own 0/1 column.

**Why an `other` column?** Attackers send methods nobody listed (`PROPFIND`, made-up verbs). Without `other`, an unknown method would be all zeros, indistinguishable from "no information".

**Why group file extensions?** A model can't learn from hundreds of rare extensions, but "this request asks for a sensitive file" is strong and learnable.

**Why sin and cos for time?** As numbers, 23:00 and 00:00 are 23 apart; on a clock they're neighbours. Placing the hour on a circle fixes that. Both values are needed: sin alone gives 01:00 and 11:00 the same value.

**Why log(1 + x)?** Sizes and counts are heavy-tailed and attacker-controlled. Without it, one huge response dominates every distance-based model. `log1p` keeps order, compresses the tail, and maps 0 to 0 (plain `log` would make 0 into −∞).

**Why exclude `status_code` and `country_code`?**
- `status_code`: codes are labels, not quantities (404 isn't "more" than 401). The status-class columns and the per-IP 401/403/404 counts carry the information.
- `country_code`: always empty until there's a GeoIP database; later it needs grouping or frequency encoding, never a number like US = 1.

**Why a fingerprint?** It's saved with every dataset and every trained model. If anyone reorders, renames or removes a column, the fingerprint changes, and loading old data or an old model fails loudly instead of feeding numbers into the wrong positions.

**Why no scaling here?** Scaling to similar ranges needs statistics (median, IQR) *learned from data*. Computing them before the train/test split would leak test information into training. Only fixed conversions, which need no data, live in the encoder; the scaler is fitted in Step 7 on training rows only.

## How it's tested

`tests/test_encoder.py`:
- **every feature is either encoded or excluded with a reason**, so adding a feature without deciding how to encode it fails the build
- 61 unique names, and every value a finite float on every sample line
- exactly one hot column per one-hot group, on every sample line
- unknown method → `other`, extension groups, status classes
- 23:00 is exactly as close to 00:00 as 00:00 is to 01:00
- the fingerprint changes when two columns are swapped or one is removed

## Example

Line 15 of the sample (a double-encoded path traversal) becomes, among others: `decode_depth` = 2, `has_double_encoding` = 1, `status_class=4xx` = 1, `error_rate_5m` = 0.6, `query_length_log` = 3.912.

One honest observation from that line: `query_special_char_ratio` is **0**, because the decoded traversal `file=../../etc/shadow` only contains characters counted as safe. That feature misses path traversal; decode depth and the pattern count catch it instead. Features cover each other's gaps.
