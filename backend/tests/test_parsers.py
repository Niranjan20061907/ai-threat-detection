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
    for l in labelled_lines:
        result = parse_line(l.text)
        if l.label == "malformed":
            assert result is None, f"line {l.line_no} should be rejected"
        else:
            assert result is not None, f"line {l.line_no} failed: {l.text}"
