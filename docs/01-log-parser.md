# Step 1: The log parser

## Goal

Turn one line of an nginx access log into a typed record, without ever crashing, because the input is written partly by attackers.

## What was built

`backend/app/core/ingestion/parsers.py`:

- **`ParsedLogEntry`**: a frozen, slotted dataclass with `ip`, `timestamp` (timezone-aware), `method`, `path`, `query_string`, `protocol`, `status_code`, `response_size`, `referer`, `user_agent` and `raw_line`.
- **`parse_line(line) -> ParsedLogEntry | None`**: returns `None` for anything that isn't a valid line.

An nginx "combined" line looks like this:

```
203.0.113.5 - - [01/Dec/2026:10:00:00 +0000] "GET /search?q=shoes HTTP/1.1" 200 5120 "https://shop.example.com/" "Mozilla/5.0 ..."
```

The client controls the URI, the Referer and the User-Agent, so those three fields are treated as hostile.

## Why

**Why return `None` instead of raising?** The pipeline runs 24/7. A single unexpected line, such as a TLS handshake sent to the HTTP port or a line cut short by a full disk, must not stop processing every line after it. Returning `None` lets the caller count malformed lines, which is a useful metric in its own right (a spike means something odd is hitting the server).

**Why a frozen dataclass with `slots`?**
- *Frozen* makes records immutable. Later stages run concurrently, and none of them can modify a record another stage is reading.
- *Slots* cut per-object memory, which matters when thousands of entries wait in queues.
- Typed fields catch typos at once (`entry.stauts` is an error, not a silent `None`).

**Why keep `raw_line`?** Evidence. An analyst investigating an alert wants the original bytes, not only my interpretation of them.

**Why one regex instead of a faster hand-written splitter?** My first version had two code paths: a fast `str.split()` path and a regex fallback. I benchmarked them. The split path was only about **10% faster** at finding fields, and **`strptime` (date parsing) took about 90% of the total time** anyway. At ~200,000 lines per second, parsing would never be the bottleneck, so I deleted the fast path. One code path means one behaviour to test and no way for the two to disagree.

## How it works

Validation happens in three layers:

1. **One regex must match the whole line** (`fullmatch`). The User-Agent is matched greedily up to the *last* quote, so an unescaped `"` inside a User-Agent still parses.
2. **The request line must look like a request**: an uppercase method of 1–16 letters, a non-empty URI, and a protocol starting with `HTTP/`. This is what rejects a binary TLS handshake.
3. **Conversions sit inside `try/except ValueError`**: status code, response size (`-` becomes 0) and the timestamp.

The URI is split at the first `?` into path and query string.

## How it's tested

`tests/test_parsers.py` covers:
- every field of a valid line, the timezone kept on the timestamp, and that records can't be modified
- edge cases of valid lines: no query string, an empty query (`/a?`), only the first `?` splitting path from query, `-` placeholders for size and referer, an IPv6 client, a trailing newline, a raw quote inside the User-Agent
- bad input returning `None`: an empty line, a blank line, garbage, a binary request (TLS handshake), an impossible date, a non-numeric status, a truncated line
- every line of the sample log against its label (valid lines parse, malformed ones don't)

## Results

- All 32 well-formed sample lines parse, and both malformed lines are rejected.
- A hand-built file of hostile lines was scanned without a crash: 7 lines, 2 parsed, 5 rejected, in 0.2 seconds.
- ~200,000 lines per second on a laptop.

## Limitations and next ideas

- Only nginx's "combined" format. Custom formats (with request time or upstream fields) would need a configurable pattern.
- If parsing ever became a bottleneck, the fix is clear from the profile: parse the fixed-format timestamp with slicing and a month table instead of `strptime`.
- Request bodies aren't in access logs at all, so attacks in POST bodies are invisible to every later step. That's a limit of log-based detection, not of this parser.
