"""
Tests for the nginx combined-format parser (Step 1).

Written BEFORE the parser: they describe the behaviour we want, so when
they pass we know we're done, and if they ever fail we know what broke.
"""

from datetime import UTC, datetime

import pytest

from app.core.ingestion.parsers import ParsedLogEntry, parse_line

NORMAL = (
    '203.0.113.10 - - [01/Dec/2026:10:00:09 +0000] '
    '"GET /products?category=shoes&page=2 HTTP/1.1" 200 12877 '
    '"https://shop.example.com/" "Mozilla/5.0 (Macintosh)"'
)


# ---- the happy path: every field lands in the right place -------------------

def test_parses_every_field():
    e = parse_line(NORMAL)

    assert isinstance(e, ParsedLogEntry)
    assert e.ip == "203.0.113.10"
    assert e.timestamp == datetime(2026, 12, 1, 10, 0, 9, tzinfo=UTC)
    assert e.method == "GET"
    assert e.path == "/products"
    assert e.query_string == "category=shoes&page=2"
    assert e.protocol == "HTTP/1.1"
    assert e.status_code == 200
    assert e.response_size == 12877
    assert e.referer == "https://shop.example.com/"
    assert e.user_agent == "Mozilla/5.0 (Macintosh)"
    assert e.raw_line == NORMAL


def test_timestamp_keeps_its_timezone():
    e = parse_line(NORMAL.replace("+0000", "+0530"))
    assert e.timestamp.utcoffset().total_seconds() == 5.5 * 3600


def test_entry_is_immutable():
    e = parse_line(NORMAL)
    with pytest.raises(AttributeError):
        e.ip = "1.2.3.4"


# ---- edge cases inside valid lines ------------------------------------------

def test_no_query_string():
    e = parse_line(NORMAL.replace("/products?category=shoes&page=2", "/about"))
    assert (e.path, e.query_string) == ("/about", "")


def test_question_mark_with_empty_query():
    e = parse_line(NORMAL.replace("/products?category=shoes&page=2", "/search?"))
    assert (e.path, e.query_string) == ("/search", "")


def test_only_first_question_mark_splits():
    # A second '?' belongs to the query (e.g. a URL passed as a parameter).
    e = parse_line(NORMAL.replace("/products?category=shoes&page=2",
                                  "/go?next=/a?b=1"))
    assert (e.path, e.query_string) == ("/go", "next=/a?b=1")


def test_dash_placeholders_become_empty_values():
    line = ('10.0.0.5 - - [01/Dec/2026:10:01:20 +0000] "GET /health HTTP/1.1" '
            '204 - "-" "kube-probe/1.31"')
    e = parse_line(line)
    assert e.response_size == 0
    assert e.referer == ""


def test_ipv6_client():
    e = parse_line(NORMAL.replace("203.0.113.10", "2001:db8::1f"))
    assert e.ip == "2001:db8::1f"


def test_trailing_newline_is_ignored():
    assert parse_line(NORMAL + "\n").raw_line == NORMAL


def test_raw_quote_inside_user_agent():
    # nginx normally escapes " as \x22, but with `escape=none` (or other
    # log shippers) a raw quote can appear. The greedy UA group handles it.
    line = NORMAL.replace("Mozilla/5.0 (Macintosh)", 'evil" UA')
    e = parse_line(line)
    assert e is not None
    assert e.user_agent == 'evil" UA'


# ---- input that must be rejected, never crash -------------------------------

@pytest.mark.parametrize(
    "line",
    [
        "",
        "   ",
        "this is not an nginx log line at all",
        # TLS handshake sent to the HTTP port: binary request line
        '198.51.100.200 - - [01/Dec/2026:10:07:00 +0000] '
        '"\\x16\\x03\\x01\\x00\\xca" 400 157 "-" "-"',
        # impossible date
        NORMAL.replace("01/Dec/2026", "99/Foo/2026"),
        # status is not a number
        NORMAL.replace(" 200 ", " abc "),
        # cut off halfway (e.g. disk full while writing)
        NORMAL[:60],
    ],
    ids=["empty", "blank", "garbage", "binary-request", "bad-date",
         "bad-status", "truncated"],
)
def test_rejects_bad_input_with_none(line):
    assert parse_line(line) is None


# ---- the whole labelled sample file from Step 0 -----------------------------

def test_sample_log_against_labels(labelled_lines):
    for sample in labelled_lines:
        result = parse_line(sample.text)
        if sample.label == "malformed":
            assert result is None, f"line {sample.line_no} should be rejected"
        else:
            assert result is not None, f"line {sample.line_no} failed: {sample.text}"


# ---- hostile sizes: cap what an attacker controls (Step 9) ------------------

from app.core.ingestion.parsers import MAX_FIELD_LENGTH, MAX_RAW_LINE_LENGTH  # noqa: E402


def _line(uri: str = "/a", ua: str = "Mozilla/5.0", referer: str = "-") -> str:
    return (f'198.51.100.7 - - [01/Dec/2026:10:00:00 +0000] "GET {uri} HTTP/1.1" '
            f'200 10 "{referer}" "{ua}"')


def test_normal_line_is_not_marked_truncated():
    assert parse_line(NORMAL).truncated is False


@pytest.mark.parametrize("field", ["path", "query_string", "user_agent", "referer"])
def test_oversized_fields_are_cut_and_marked(field):
    huge = "A" * (MAX_FIELD_LENGTH * 50)
    line = {
        "path": _line(uri="/" + huge),
        "query_string": _line(uri="/a?q=" + huge),
        "user_agent": _line(ua=huge),
        "referer": _line(referer="https://x/" + huge),
    }[field]
    entry = parse_line(line)
    assert entry is not None, "an oversized request is still a request: never drop it"
    assert entry.truncated is True
    assert len(getattr(entry, field)) == MAX_FIELD_LENGTH


def test_field_exactly_at_the_limit_is_kept_whole():
    ua = "A" * MAX_FIELD_LENGTH
    entry = parse_line(_line(ua=ua))
    assert entry.user_agent == ua
    assert entry.truncated is False


def test_raw_line_evidence_is_capped():
    entry = parse_line(_line(ua="A" * (MAX_RAW_LINE_LENGTH * 10)))
    assert len(entry.raw_line) <= MAX_RAW_LINE_LENGTH


def test_huge_line_is_cheap():
    # Before the cap, a 4 MB line cost ~0.8 s in rules + features.
    import time

    from app.core.detection.rules import RuleEngine
    from app.core.features.extractor import extract_request_features

    line = _line(uri="/a?q=" + "%27" * 1_000_000, ua="A" * 1_000_000)
    start = time.perf_counter()
    entry = parse_line(line)
    RuleEngine().score(entry)
    extract_request_features(entry)
    assert time.perf_counter() - start < 0.1


# ---- nginx "main" format: combined + "$http_x_forwarded_for" (Step 9) --------

def test_combined_line_has_no_forwarded_for():
    assert parse_line(NORMAL).forwarded_for == ""


def test_main_format_forwarded_for_is_parsed():
    entry = parse_line(NORMAL + ' "203.0.113.9, 10.0.0.7"')
    assert entry.forwarded_for == "203.0.113.9, 10.0.0.7"
    assert entry.user_agent == "Mozilla/5.0 (Macintosh)"     # not swallowed into the UA


def test_main_format_dash_means_no_forwarded_for():
    entry = parse_line(NORMAL + ' "-"')
    assert entry.forwarded_for == ""
    assert entry.user_agent == "Mozilla/5.0 (Macintosh)"


def test_oversized_forwarded_for_is_cut():
    entry = parse_line(NORMAL + ' "' + "1.2.3.4, " * 5000 + '1.2.3.4"')
    assert len(entry.forwarded_for) == MAX_FIELD_LENGTH and entry.truncated
