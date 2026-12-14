"""
Parser for nginx "combined" access log lines.

    IP - user [time] "METHOD URI PROTOCOL" status bytes "referer" "user-agent"

and nginx's default "main" format, which adds "$http_x_forwarded_for" at the
end. That field is only stored here; whether to believe it is decided in
client_ip.py, against the list of trusted proxies.

Design rules:
  * Never raise. Logs contain attacker-controlled bytes; a bad line returns
    None and the caller counts it. One weird line must not stop the pipeline.
  * One compiled regex finds the fields. We measured a hand-written
    str.split() version: it was only ~10% faster at finding fields, and
    strptime() takes ~90% of the total time anyway, so it wasn't worth
    having two code paths.
  * Bound what an attacker controls. Path, query, referer and User-Agent are
    cut to MAX_FIELD_LENGTH and the entry is marked `truncated`. A 4 MB line
    used to cost ~0.8 s in rules and features; capped, it costs ~1 ms.
    Truncated requests are never dropped: padding a request past what a
    detector inspects is a known evasion, so the rule engine flags them.
"""

import re
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class ParsedLogEntry:
    """One HTTP request, as structured data."""

    ip: str
    timestamp: datetime  # timezone-aware
    method: str
    path: str  # URI before '?'
    query_string: str  # URI after the first '?', "" if none
    protocol: str  # e.g. "HTTP/1.1"
    status_code: int
    response_size: int  # 0 when nginx logged "-"
    referer: str  # "" when nginx logged "-"
    user_agent: str
    raw_line: str  # original evidence, kept for analysts (capped)
    truncated: bool = False  # True if any field was cut to MAX_FIELD_LENGTH
    forwarded_for: str = ""  # X-Forwarded-For ("main" format only), "" if none


# The user-agent is matched greedily (.*) up to the LAST quote on the line,
# so an unescaped " inside the UA still parses.
_LINE_RE = re.compile(
    r'(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" '
    r'(?P<status>\S+) (?P<size>\S+) '
    r'"(?P<referer>[^"]*)" '
    r'"(?P<ua>.*)"'
)
_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"  # 01/Dec/2026:10:00:09 +0000
_METHOD_RE = re.compile(r"[A-Z]{1,16}")
# '..." "<x-forwarded-for>' at the end of the greedy user-agent group. Only
# characters that can appear in an address list, so a UA containing '" "'
# isn't misread; real nginx logs escape '"' inside headers as \x22 anyway.
_UA_THEN_XFF_RE = re.compile(r'(?P<ua>.*)" "(?P<xff>[0-9A-Za-z.:,\[\] _-]*)')

# 8 KB: nginx's default buffer for a request line or one header
# (large_client_header_buffers 4 8k). Legitimate traffic stays far below it.
MAX_FIELD_LENGTH = 8192
MAX_RAW_LINE_LENGTH = 4 * MAX_FIELD_LENGTH


def _cap(value: str) -> tuple[str, bool]:
    if len(value) <= MAX_FIELD_LENGTH:
        return value, False
    return value[:MAX_FIELD_LENGTH], True


def parse_line(line: str) -> ParsedLogEntry | None:
    """Parse one nginx combined-format line. Returns None if it's not valid."""
    line = line.rstrip("\r\n")
    m = _LINE_RE.fullmatch(line)
    if m is None:
        return None

    # "GET /a?b=1 HTTP/1.1": method is before the first space, protocol after
    # the last one. Anything in between is the URI (even if it has spaces).
    method, _, rest = m["request"].partition(" ")
    uri, _, protocol = rest.rpartition(" ")
    if not _METHOD_RE.fullmatch(method) or not uri or not protocol.startswith("HTTP/"):
        return None  # binary junk, TLS handshake, or a broken request line

    path, _, query_string = uri.partition("?")
    referer = "" if m["referer"] == "-" else m["referer"]
    path, cut_path = _cap(path)
    query_string, cut_query = _cap(query_string)
    referer, cut_referer = _cap(referer)
    ua, forwarded_for = m["ua"], ""
    if (split := _UA_THEN_XFF_RE.fullmatch(ua)) is not None:
        ua, forwarded_for = split["ua"], split["xff"]
        if forwarded_for == "-":
            forwarded_for = ""
    user_agent, cut_ua = _cap(ua)
    forwarded_for, cut_xff = _cap(forwarded_for)

    try:
        timestamp = datetime.strptime(m["time"], _TIME_FORMAT)
        status_code = int(m["status"])
        response_size = 0 if m["size"] == "-" else int(m["size"])
    except ValueError:
        return None

    return ParsedLogEntry(
        ip=m["ip"],
        timestamp=timestamp,
        method=method,
        path=path,
        query_string=query_string,
        protocol=protocol,
        status_code=status_code,
        response_size=response_size,
        referer=referer,
        user_agent=user_agent,
        raw_line=line[:MAX_RAW_LINE_LENGTH],
        truncated=cut_path or cut_query or cut_referer or cut_ua or cut_xff,
        forwarded_for=forwarded_for,
    )
