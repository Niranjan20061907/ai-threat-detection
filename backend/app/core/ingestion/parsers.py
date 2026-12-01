"""
Parser for nginx "combined" access log lines.

    IP - user [time] "METHOD URI PROTOCOL" status bytes "referer" "user-agent"

Design rules:
  * Never raise. Logs contain attacker-controlled bytes; a bad line returns
    None and the caller counts it. One weird line must not stop the pipeline.
  * One compiled regex finds the fields. We measured a hand-written
    str.split() version: it was only ~10% faster at finding fields, and
    strptime() takes ~90% of the total time anyway, so it wasn't worth
    having two code paths.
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
    raw_line: str  # original evidence, kept for analysts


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
        referer="" if m["referer"] == "-" else m["referer"],
        user_agent=m["ua"],
        raw_line=line,
    )
