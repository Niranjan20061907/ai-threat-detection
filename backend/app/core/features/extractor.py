"""
Per-request ("stateless") feature extraction.

Turns ONE parsed log entry into 29 named measurements. "Stateless" means
the result depends only on this request, never on earlier ones, so it's
a pure function: easy to test, and safe to run in parallel.

Behaviour across many requests (rate, error ratio...) is Step 4.
Turning these values into one fixed list of numbers for the models is Step 5.
"""

import ipaddress
import posixpath
import re
from dataclasses import dataclass, fields

from app.core.features.patterns import (
    DOUBLE_ENCODED,
    ENCODED_CHAR,
    LOG4SHELL,
    URI_ATTACK_PATTERNS,
    decode_uri,
    decode_uri_layers,
)
from app.core.features.signatures import BOT_USER_AGENTS, SCANNER_USER_AGENTS
from app.core.features.stats import shannon_entropy
from app.core.ingestion.parsers import ParsedLogEntry


@dataclass(frozen=True, slots=True)
class RequestFeatures:
    # --- request line ---
    http_method: str                  # GET, POST... (encoded to a number in Step 5)
    http_protocol: str                # HTTP/1.0 is rare from browsers, common in scripts

    # --- path ---
    path_length: int
    path_depth: int                   # /a/b/c -> 3
    path_entropy: float               # randomness of the raw path
    path_special_char_ratio: float    # share of chars like ' " < > ; ( ) $ { |
    file_extension: str               # .php on a Python site = probing

    # --- query string (where most injection payloads live) ---
    query_length: int
    query_param_count: int
    query_entropy: float
    query_special_char_ratio: float

    # --- encoding (evasion signals) ---
    encoded_char_count: int           # number of %xx sequences
    decode_depth: int                 # layers of encoding (2+ is very unusual)
    has_double_encoding: bool

    # --- response (what the server did) ---
    status_code: int
    status_class: str                 # "4xx": groups related codes
    response_size: int                # unusually big = possible data dump

    # --- time ---
    hour_of_day: int                  # 0-23
    day_of_week: int                  # Monday=0 .. Sunday=6

    # --- client ---
    ua_length: int
    ua_entropy: float
    ua_missing: bool                  # no User-Agent at all: almost never a browser
    is_known_bot: bool
    is_known_scanner: bool
    has_referer: bool                 # direct hits on deep URLs have none
    is_internal_ip: bool
    country_code: str                 # from GeoIP later; "" if unknown

    # --- summary of attack signatures ---
    attack_pattern_count: int         # how many attack FAMILIES match the URI
    has_header_attack: bool           # Log4Shell-style payload in UA or referer


# Field names in declaration order. Step 5 builds its feature order from this.
FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in fields(RequestFeatures))

# Characters that are normal in URLs and shouldn't count as "special".
_SAFE_CHARS = frozenset("/-_.=& ")

# Our own definition of "internal". Python's ip.is_private also returns True
# for documentation and other reserved ranges (192.0.2.0/24...), which is
# not what we mean. Say exactly what you mean instead of borrowing a
# definition that's close enough.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918 private
    "127.0.0.0/8", "::1/128",                         # loopback
    "169.254.0.0/16", "fe80::/10",                    # link-local
    "fc00::/7",                                       # IPv6 private (ULA)
))

_SCANNER_UA = re.compile("|".join(map(re.escape, SCANNER_USER_AGENTS)), re.IGNORECASE)
_BOT_UA = re.compile("|".join(map(re.escape, BOT_USER_AGENTS)), re.IGNORECASE)


def special_char_ratio(text: str) -> float:
    """Share of characters that are neither letters/digits nor normal URL punctuation."""
    if not text:
        return 0.0
    special = sum(1 for c in text if not c.isalnum() and c not in _SAFE_CHARS)
    return special / len(text)


def file_extension(path: str) -> str:
    """
    Lowercased extension of the LAST path segment.
    Hidden files (.env, .htaccess) count as their own extension, because
    probing for them is a classic scanner move, and posixpath.splitext
    would return "" for them.
    """
    last = path.rsplit("/", 1)[-1].lower()
    if last.startswith(".") and last.count(".") == 1:
        return last
    return posixpath.splitext(last)[1]


def is_internal_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETWORKS if net.version == addr.version)


def extract_request_features(entry: ParsedLogEntry, country_code: str = "") -> RequestFeatures:
    raw_uri = entry.path + ("?" + entry.query_string if entry.query_string else "")
    decoded_uri, decode_depth = decode_uri_layers(raw_uri)
    decoded_path = decode_uri(entry.path)
    decoded_query = decode_uri(entry.query_string)
    ua = entry.user_agent

    return RequestFeatures(
        http_method=entry.method,
        http_protocol=entry.protocol,

        path_length=len(entry.path),
        path_depth=sum(1 for segment in entry.path.split("/") if segment),
        path_entropy=shannon_entropy(entry.path),
        path_special_char_ratio=special_char_ratio(decoded_path),
        file_extension=file_extension(decoded_path),

        query_length=len(entry.query_string),
        query_param_count=sum(1 for p in entry.query_string.split("&") if p),
        query_entropy=shannon_entropy(entry.query_string),
        query_special_char_ratio=special_char_ratio(decoded_query),

        encoded_char_count=len(ENCODED_CHAR.findall(raw_uri)),
        decode_depth=decode_depth,
        has_double_encoding=bool(DOUBLE_ENCODED.search(raw_uri)),

        status_code=entry.status_code,
        status_class=f"{entry.status_code // 100}xx",
        response_size=entry.response_size,

        hour_of_day=entry.timestamp.hour,
        day_of_week=entry.timestamp.weekday(),

        ua_length=len(ua),
        ua_entropy=shannon_entropy(ua),
        ua_missing=ua in ("", "-"),
        is_known_bot=bool(_BOT_UA.search(ua)),
        is_known_scanner=bool(_SCANNER_UA.search(ua)),
        has_referer=bool(entry.referer),
        is_internal_ip=is_internal_ip(entry.ip),
        country_code=country_code,

        attack_pattern_count=sum(1 for p in URI_ATTACK_PATTERNS if p.search(decoded_uri)),
        has_header_attack=bool(LOG4SHELL.search(ua) or LOG4SHELL.search(decode_uri(entry.referer))),
    )
