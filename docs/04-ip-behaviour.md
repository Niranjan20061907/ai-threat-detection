# Step 4: Per-IP behaviour with Redis sliding windows

## Goal

Catch attacks that are invisible one request at a time: brute force, scanning, floods.

## What was built

- `backend/app/core/features/window.py`: an `Event` (a compact record of one request) and `compute_window_features(events, now)`, a pure function returning **13 features**.
- `backend/app/core/features/event_store.py`: an `EventStore` interface with two implementations, `InMemoryEventStore` and `RedisEventStore`.
- `backend/app/core/features/aggregator.py`: `WindowAggregator.observe(entry)` records the request and returns that IP's features.
- Four behaviour rules added to the rule engine.

| Group | Features |
|---|---|
| Volume | `req_count_1m`, `req_count_5m`, `req_count_10m` |
| Server answers | `error_rate_5m`, `auth_failure_count_5m` (401/403), `not_found_count_5m` |
| What was asked | `unique_paths_5m`, `top_path_share_5m` |
| Who's asking | `unique_uas_10m`, `method_entropy_5m`, `avg_response_size_5m` |
| Rhythm | `inter_request_mean_ms`, `inter_request_std_ms` |

| Behaviour rule | Score | Condition |
|---|---|---|
| LOGIN_AFTER_FAILURES | 0.80 | a successful POST (2xx/3xx) while the IP has ≥ 3 auth failures in 5 minutes |
| BRUTE_FORCE | 0.60 | ≥ 3 auth failures in 5 minutes |
| HIGH_ERROR_RATE | 0.30 | > 50% errors, only after ≥ 5 requests |
| RATE_ANOMALY | 0.30 | > 100 requests per minute |

## Why

**Why behaviour at all?** One failed login is a typo; four in two seconds from one IP is brute force. One 404 is a broken link; dozens of different admin pages in a second is a scanner. A Step 2 test documented that rules alone miss brute force.

**Why Redis, and why a sorted set?** One sorted set per IP: each member is an encoded event, and its score is the request's timestamp. Sorted sets keep members ordered by score, so "everything in the last 5 minutes" is one range query, and old entries are deleted by score range too. Redis is shared between worker processes (a brute-force attempt split across workers is still counted once), in memory, and expires idle keys by itself.

**Why five commands in one pipeline transaction?** Each request runs add → trim by time → cap by count → set expiry → read window. A pipeline sends them in one network round trip; the transaction (MULTI/EXEC) means two workers updating the same IP can't interleave.

**Why these memory limits?** The attacker controls the input, so every structure must be bounded:
- history older than 10 minutes is deleted on every write
- each IP keeps at most **5,000 events**, so a flood from one IP is bounded
- each key expires after **15 minutes** of silence, so one-off visitors disappear on their own

**Why store hashes, not paths?** Each event stores the timestamp, a unique request ID, status, method, size, and 8-byte BLAKE2b hashes of the path and User-Agent. Equality is all that's needed ("same path again?"); hashing bounds the size and keeps raw URLs, which can contain tokens or personal data, out of Redis.

**Why a unique request ID?** A sorted set stores each member once. Two identical requests in the same second would collapse into one and the count would be wrong. There's a test for exactly that.

**Why the log's timestamp, not the wall clock?** Replaying an old log then produces exactly the features live traffic did. That makes the system reproducible and testable, and it's what makes Step 6 (replaying simulated logs) possible.

**Why the standard deviation of request gaps?** People are irregular: they read and think. Scripts are metronomes. A high rate with very low variance points to automation even when every request looks legitimate.

**Why 600,000 ms, not 0, for "time since previous request" on an IP's first request?** Zero would tell a model "machine-speed bot", the opposite of the truth. The window length means "at least that long ago".

**Why a minimum sample size for the error rate?** One 404 out of one request is a 100% error rate: a browser asking for a missing `favicon.ico` would trigger it. Ratios are only judged after 5 requests.

**Why a storage interface with two implementations?** The same *contract tests* run against both stores, so the CLI and the tests need no server, and the service can still share state through Redis. Redis tests use fakeredis, an in-memory Redis.

## How it's tested

`tests/test_window.py` and `tests/test_behaviour.py`: window maths as pure functions; the store contract (history, isolation between IPs, trimming, the cap, identical simultaneous requests, round-tripping) run against both stores; and the brute-force timeline on the sample log.

## Results: the brute-force timeline

| Line | Request | Verdict |
|---|---|---|
| 27 | failed login | not flagged |
| 28 | failed login | not flagged |
| 29 | failed login | MEDIUM: BRUTE_FORCE |
| 30 | failed login | MEDIUM: BRUTE_FORCE |
| 31 | **successful** login | **HIGH**: LOGIN_AFTER_FAILURES |

The first two failures *should not* be flagged: at that moment they're indistinguishable from someone mistyping a password. The successful login after the burst is the alert an analyst needs most: the attacker probably has the password.

## Limitations

- Thresholds (3 failures, 100 requests per minute) are starting points; they should come from each endpoint's measured normal baseline.
- Per-IP windows miss **distributed** attacks: credential stuffing from thousands of IPs, one attempt each. Per-username or per-endpoint windows would be needed.
- An attacker with a huge number of IPs can still grow Redis; a global memory limit and eviction policy belong in the Redis configuration.
