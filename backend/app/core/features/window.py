"""
Per-IP behaviour over sliding time windows: the maths.

Some attacks are invisible one request at a time. One failed login is a
typo; four in two seconds is brute force. One 404 is a broken link; five
different missing admin pages in one second is a scanner. To see that, we
remember recent requests per IP and summarise them.

This module is PURE: it takes a list of events and returns numbers. Where
the events are stored (memory or Redis) is event_store.py's job. Keeping
them apart means the maths is tested without any database.

Time comes from the LOG's timestamps, not the wall clock. Replaying an old
log file then gives exactly the same features as live traffic did.
"""

import hashlib
from collections import Counter
from dataclasses import dataclass, fields
from itertools import pairwise
from statistics import mean, pstdev

from app.core.features.path_class import ASSET, AUTOMATIC, PAGE, path_class
from app.core.features.stats import shannon_entropy
from app.core.ingestion.parsers import ParsedLogEntry

WINDOW_1M = 60
WINDOW_5M = 300
WINDOW_10M = 600
RETENTION_SECONDS = WINDOW_10M   # nothing older than the largest window is needed
KEY_TTL_SECONDS = 900            # idle IPs are forgotten after 15 minutes
MAX_EVENTS_PER_IP = 5000         # memory cap for one IP, even under a flood

# The inter-request gap when an IP has no earlier request in the window:
# "at least the whole window". Using 0 would tell a model "machine-speed",
# which is the opposite of the truth for someone's first request.
NO_PREVIOUS_GAP_MS = WINDOW_10M * 1000.0

_AUTH_FAILURE_STATUSES = frozenset({401, 403})


def _short_hash(text: str) -> str:
    # Fixed 16-char fingerprint: bounded size in storage, no '|' that could
    # break our encoding, and raw paths/User-Agents never sit in Redis.
    return hashlib.blake2b(text.encode(), digest_size=8).hexdigest()


@dataclass(frozen=True, slots=True)
class Event:
    """The minimum we remember about one request."""

    ts: float          # unix seconds, from the log line
    request_id: str    # makes every event unique, even with identical fields
    status: int
    method: str
    size: int
    path_hash: str
    ua_hash: str
    kind: str = PAGE   # page, asset or automatic (path_class.py)

    @classmethod
    def create(cls, *, ts: float, status: int, method: str, size: int,
               path: str, user_agent: str, request_id: str,
               asset_prefixes: tuple[str, ...] = ()) -> "Event":
        return cls(ts, request_id, status, method, size,
                   _short_hash(path), _short_hash(user_agent),
                   path_class(method, path, asset_prefixes))

    @classmethod
    def from_entry(cls, entry: ParsedLogEntry, request_id: str,
                   asset_prefixes: tuple[str, ...] = ()) -> "Event":
        return cls.create(ts=entry.timestamp.timestamp(), status=entry.status_code,
                          method=entry.method, size=entry.response_size,
                          path=entry.path, user_agent=entry.user_agent,
                          request_id=request_id, asset_prefixes=asset_prefixes)

    def encode(self) -> str:
        """Everything except the timestamp, as one string (Redis stores ts as the score)."""
        return "|".join((self.request_id, str(self.status), self.method,
                         str(self.size), self.path_hash, self.ua_hash,
                         self.kind))

    @classmethod
    def decode(cls, member: str, ts: float) -> "Event":
        request_id, status, method, size, path_hash, ua_hash, kind = member.split("|")
        return cls(ts, request_id, int(status), method, int(size), path_hash, ua_hash, kind)


@dataclass(frozen=True, slots=True)
class WindowFeatures:
    # --- volume ---
    req_count_1m: int
    req_count_5m: int
    req_count_10m: int
    # --- what the server answered ---
    error_rate_5m: float          # share of 4xx/5xx
    auth_failure_count_5m: int    # 401/403: failed logins, forbidden areas
    not_found_count_5m: int       # 404: probing for things that don't exist
    # --- what was requested ---
    unique_paths_5m: int          # scanners: many different paths
    top_path_share_5m: float      # brute force / floods: the SAME path again and again
    # --- who is asking ---
    unique_uas_10m: int           # User-Agent rotation to dodge blocks
    method_entropy_5m: float      # mix of GET/POST/PUT...
    avg_response_size_5m: float
    # --- rhythm ---
    inter_request_mean_ms: float  # how fast
    inter_request_std_ms: float   # how regular: humans are irregular, scripts aren't
    # --- for the behaviour rules only, not model inputs (Step 13) ---
    is_asset: bool                # this request: image, script, style...
    asset_count_1m: int           # of req_count_1m, how many were assets
    automatic_count_5m: int       # icons the browser asked for by itself
    automatic_errors_5m: int      # ... that got a 4xx/5xx


WINDOW_FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in fields(WindowFeatures))


def _within(events: list[Event], now: float, seconds: int) -> list[Event]:
    """Events in the window (now - seconds, now]. Future events are excluded."""
    start = now - seconds
    return [e for e in events if start < e.ts <= now]


def compute_window_features(events: list[Event], now: float,
                            current: Event | None = None) -> WindowFeatures:
    w1 = _within(events, now, WINDOW_1M)
    w5 = _within(events, now, WINDOW_5M)
    w10 = _within(events, now, WINDOW_10M)

    n5 = len(w5)
    path_counts = Counter(e.path_hash for e in w5)

    timestamps = sorted(e.ts for e in w10)
    gaps_ms = [(b - a) * 1000 for a, b in pairwise(timestamps)]

    return WindowFeatures(
        req_count_1m=len(w1),
        req_count_5m=n5,
        req_count_10m=len(w10),
        error_rate_5m=sum(e.status >= 400 for e in w5) / n5 if n5 else 0.0,
        auth_failure_count_5m=sum(e.status in _AUTH_FAILURE_STATUSES for e in w5),
        not_found_count_5m=sum(e.status == 404 for e in w5),
        unique_paths_5m=len(path_counts),
        top_path_share_5m=max(path_counts.values()) / n5 if n5 else 0.0,
        unique_uas_10m=len({e.ua_hash for e in w10}),
        method_entropy_5m=shannon_entropy([e.method for e in w5]),
        avg_response_size_5m=mean(e.size for e in w5) if n5 else 0.0,
        inter_request_mean_ms=mean(gaps_ms) if gaps_ms else NO_PREVIOUS_GAP_MS,
        inter_request_std_ms=pstdev(gaps_ms) if len(gaps_ms) >= 2 else 0.0,
        is_asset=current is not None and current.kind == ASSET,
        asset_count_1m=sum(e.kind == ASSET for e in w1),
        automatic_count_5m=sum(e.kind == AUTOMATIC for e in w5),
        automatic_errors_5m=sum(e.kind == AUTOMATIC and e.status >= 400 for e in w5),
    )
