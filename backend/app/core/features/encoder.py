"""
Feature encoding: named features -> the fixed list of numbers models read.

A model never sees names, only positions: to it, column 17 IS "query
entropy", forever. So this module is a CONTRACT. It decides, for every
feature from Steps 3 and 4, exactly how it becomes number(s) and where
they go, and it fingerprints that layout so a model trained on one layout
can refuse to run on another.

Only FIXED transforms happen here (they need no data to decide):
  * booleans      -> 0.0 / 1.0
  * categories    -> one-hot: one 0/1 column per known value, plus "other"
  * time of day   -> sin/cos, so 23:00 and 00:00 end up next to each other
  * counts, sizes -> log(1 + x), so a 1 GB response isn't a million times
                     "more" than a 1 KB one
Scaling to similar ranges (e.g. median/IQR) must be LEARNED from training
data, so it belongs to training (Step 7), fitted on the training split only.
"""

import hashlib
import math
from collections.abc import Callable
from dataclasses import dataclass, fields

from app.core.features.extractor import RequestFeatures
from app.core.features.window import WindowFeatures

# ---------------------------------------------------------------------------
# Column definitions
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Column:
    name: str                          # what this position means
    source: str                        # which named feature it is computed from
    kind: str                          # how (part of the fingerprint)
    transform: Callable[[object], float]


def _raw(source: str) -> Column:
    # For values that are already small and bounded (ratios, entropies, depth <= 5).
    return Column(source, source, "raw", lambda v: float(v))


def _log(source: str) -> Column:
    # For counts and sizes an attacker can make arbitrarily large.
    return Column(f"{source}_log", source, "log1p", lambda v: math.log1p(max(float(v), 0.0)))


def _flag(source: str) -> Column:
    return Column(source, source, "flag", lambda v: 1.0 if v else 0.0)


def _one_hot(source: str, vocabulary: tuple[str, ...],
             key: Callable[[object], str] = str) -> list[Column]:
    """One column per known value, plus 'other' for anything unseen."""
    columns = [Column(f"{source}={item}", source, "onehot",
                      lambda v, item=item: 1.0 if key(v) == item else 0.0)
               for item in vocabulary]
    columns.append(Column(f"{source}=other", source, "onehot",
                          lambda v: 0.0 if key(v) in vocabulary else 1.0))
    return columns


def cyclic_pair(value: float, period: float) -> tuple[float, float]:
    """Place a value on a circle: (sin, cos). The end of the cycle meets the start."""
    angle = 2 * math.pi * value / period
    return math.sin(angle), math.cos(angle)


def _cyclic(source: str, period: int) -> list[Column]:
    return [Column(f"{source}_sin", source, f"sin/{period}", lambda v: cyclic_pair(v, period)[0]),
            Column(f"{source}_cos", source, f"cos/{period}", lambda v: cyclic_pair(v, period)[1])]


# File extensions, grouped by what they mean for security. A model can't
# learn from 300 rare extensions, but it can learn from 6 meaningful groups.
_EXTENSION_GROUPS: dict[str, frozenset[str]] = {
    "static": frozenset({".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                         ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".pdf"}),
    "page": frozenset({".html", ".htm", ".txt", ".xml", ".json"}),
    "script": frozenset({".php", ".asp", ".aspx", ".jsp", ".cgi", ".pl", ".py", ".sh", ".exe"}),
    "sensitive": frozenset({".env", ".git", ".svn", ".htaccess", ".htpasswd", ".ini", ".conf",
                            ".config", ".yml", ".yaml", ".bak", ".old", ".orig", ".swp",
                            ".sql", ".db", ".sqlite", ".log", ".key", ".pem", ".zip",
                            ".tar", ".gz", ".rar", ".7z"}),
}


def extension_group(ext: str) -> str:
    if not ext:
        return "none"
    for group, members in _EXTENSION_GROUPS.items():
        if ext in members:
            return group
    return "other"


COLUMNS: tuple[Column, ...] = (
    # --- per request (48 columns) ---
    *_one_hot("http_method", ("GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS")),
    *_one_hot("http_protocol", ("HTTP/1.0", "HTTP/1.1", "HTTP/2.0")),
    _log("path_length"),
    _log("path_depth"),
    _raw("path_entropy"),
    _raw("path_special_char_ratio"),
    *_one_hot("file_extension", ("none", "static", "page", "script", "sensitive"),
              key=lambda v: extension_group(str(v))),
    _log("query_length"),
    _log("query_param_count"),
    _raw("query_entropy"),
    _raw("query_special_char_ratio"),
    _log("encoded_char_count"),
    _raw("decode_depth"),
    _flag("has_double_encoding"),
    *_one_hot("status_class", ("2xx", "3xx", "4xx", "5xx")),
    _log("response_size"),
    *_cyclic("hour_of_day", 24),
    *_cyclic("day_of_week", 7),
    _log("ua_length"),
    _raw("ua_entropy"),
    _flag("ua_missing"),
    _flag("is_known_bot"),
    _flag("is_known_scanner"),
    _flag("has_referer"),
    _flag("is_internal_ip"),
    _raw("attack_pattern_count"),
    _flag("has_header_attack"),
    # --- per IP, from the sliding windows (13 columns) ---
    _log("req_count_1m"),
    _log("req_count_5m"),
    _log("req_count_10m"),
    _raw("error_rate_5m"),
    _log("auth_failure_count_5m"),
    _log("not_found_count_5m"),
    _log("unique_paths_5m"),
    _raw("top_path_share_5m"),
    _log("unique_uas_10m"),
    _raw("method_entropy_5m"),
    _log("avg_response_size_5m"),
    _log("inter_request_mean_ms"),
    _log("inter_request_std_ms"),
)

# Features deliberately left out of the vector, and why. A test checks that
# every feature is either encoded or listed here, so nothing is lost silently.
EXCLUDED_FEATURES: dict[str, str] = {
    "status_code": "Codes are labels, not quantities: 404 isn't 'more' than 401. "
                   "status_class (one-hot) and the 401/403/404 window counts carry it.",
    "country_code": "No GeoIP yet, so always empty. When added, ~250 values need "
                    "grouping or frequency encoding, never a numeric code like US=555.",
}

ENCODED_FEATURE_NAMES: tuple[str, ...] = tuple(c.name for c in COLUMNS)

# Columns that are the rule engine's own answers. The random forest is trained
# WITHOUT them: in the Step 9 ablation (3 seeds) it caught 94-99% of the
# attacks the rules miss without them vs 82-99.6% with them. They were a
# crutch that made it less stable. The autoencoder keeps them: without them
# it caught fewer stealth attackers.
RULE_DERIVED_FEATURES: tuple[str, ...] = (
    "attack_pattern_count", "has_header_attack", "is_known_scanner")

_REQUEST_FIELDS = frozenset(f.name for f in fields(RequestFeatures))


def schema_fingerprint(columns: tuple[Column, ...]) -> str:
    """
    Short hash of the layout (names + transforms, in order). Saved next to
    every trained model; if it doesn't match at load time, the model was
    trained on a different layout and must not be used.
    """
    layout = "\n".join(f"{c.name}:{c.kind}" for c in columns)
    return hashlib.sha256(layout.encode()).hexdigest()[:16]


SCHEMA_FINGERPRINT = schema_fingerprint(COLUMNS)


def encode(request: RequestFeatures, window: WindowFeatures) -> tuple[float, ...]:
    """The model input vector, in ENCODED_FEATURE_NAMES order."""
    return tuple(
        column.transform(getattr(request if column.source in _REQUEST_FIELDS else window,
                                 column.source))
        for column in COLUMNS
    )
