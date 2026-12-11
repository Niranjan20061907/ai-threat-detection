# Step 2: The rule engine

## Goal

Detect known attacks from day 0, before any model exists, and explain every decision.

## What was built

- `backend/app/core/features/patterns.py`: URL decoding plus one compiled regex per attack family.
- `backend/app/core/features/signatures.py`: User-Agent substrings of attack tools (sqlmap, Nikto, Nuclei...) and of crawlers (Googlebot, Bingbot...).
- `backend/app/core/detection/rules.py`: `RuleEngine.score(entry)` returns a score from 0 to 1, a severity, and the list of rules that matched with the field each one matched in.
- `backend/app/core/detection/severity.py`: `LOW` / `MEDIUM` (≥ 0.5) / `HIGH` (≥ 0.7).
- A command-line scanner: `python -m app scan access.log`.

The 11 rules and their scores:

| Rule | Score | Searched in |
|---|---|---|
| Log4Shell | 0.95 | URI, User-Agent, Referer |
| Command injection | 0.90 | URI |
| SQL injection | 0.85 | URI |
| XSS | 0.80 | URI |
| File inclusion | 0.75 | URI |
| SSRF | 0.70 | URI |
| CRLF injection | 0.65 | URI |
| Path traversal | 0.60 | URI |
| Open redirect | 0.55 | redirect-named parameters |
| Double encoding | 0.40 | raw URI |
| Scanner User-Agent | 0.35 | User-Agent |

## Why

**Why rules if the project is about ML?** The cold-start problem: on day 0 there's no trained model. Rules give immediate, explainable coverage of known attacks. They also become a baseline the models must beat, and later a second opinion that's fused with the models' scores.

**Why decode before matching?** Attacks arrive URL-encoded: `' OR 1=1` is logged as `%27%20OR%201%3D1`. Attackers also *double*-encode (`%252e` → `%2e` → `.`), so a filter that decodes once sees harmless text while the application decodes twice. The decoder repeats until the text stops changing, **capped at 5 rounds** so hostile input can't keep it busy. A separate DOUBLE_ENCODING rule looks at the *raw* URI, because decoding destroys that evidence.

**Why replace `+` with a space only once?** In query strings `+` means space, but only in the original text. Decoding with `unquote_plus` on every round turned an *encoded* plus (`%2B`) into a space on the next round. So `+` is replaced once up front, then `%xx` is decoded repeatedly.

**Why score = highest + 0.05 per extra rule?** Summing would let three weak signals (scanner 0.35 + double encoding 0.40 + open redirect 0.55) outrank one confirmed Log4Shell at 0.95. Taking the maximum anchors the score to the worst thing seen, and the small boost rewards corroborating evidence, capped at 1.0.

**How were the scores chosen?** By worst realistic impact: remote code execution > data theft > attacks on other users > internal access > reconnaissance. They're judgement calls (priors), not learned values.

**Why does each rule say which fields it searches?** Log4Shell payloads often arrive in headers: one sample line has a clean `GET /` with the payload in the User-Agent. Searching every field for every rule would add false positives (SQL keywords in browser User-Agents) for nothing.

**Why aren't curl and python-requests flagged as scanners?** Legitimate automation uses them constantly: health checks, integrations, deploy scripts. Flagging them would bury real alerts.

## How it works: examples

- **SQL tautology**: a quote or digit, then `OR`/`AND`, then `X = X`, using a **backreference** so `1=1` and `'a'='a'` match but `1=2` doesn't. It matches the *structure* of "always true", not a keyword.
- **Command injection**: `;`, `|`, `&&`, `$( )` or backticks followed by a known command. A lookahead stops `;id=5` (a URL parameter) from matching `;id` (a shell command).
- **Open redirect**: only parameters named like `next`, `redirect` or `return_to`, pointing at another host.

## How it's tested

`tests/test_rules.py` has positive *and* negative tests for every rule. The negatives are the important ones: `rock and roll` (contains "and"), `o'reilly` (a quote), `select a gift`, `/api/items;jsessionid=...` (a `;`), `100%25 cotton` (a real percent sign), curl, Googlebot.

**A test that was wrong:** I expected `?url=https://evil.example` to be an open redirect while `?url=https://cdn.example.com/a.png` was normal. Same shape, opposite labels: the two tests contradicted each other. The only real signal is the parameter's *name*, so the rule now checks redirect-named parameters only. The test was wrong, not the code.

**A documented gap:** a test asserts that the rules **miss** the brute-force lines. Five innocent `POST /login` requests can't be judged one at a time. Step 4 closes that gap.

## Results

On the sample log: every attack flagged except the behaviour-only ones, and **zero false positives** on normal traffic.

## Limitations

- Regexes can be evaded: SQL comments as spaces (`UNION/**/SELECT`), mixed case, HTML entities, IPs written in decimal. Step 6 deliberately puts such evasions in the test set, and Step 7 measures that the models catch over 90% of them.
- Scores are hand-picked and should be calibrated against real labelled traffic.
- Attacks in POST bodies are invisible in access logs.
