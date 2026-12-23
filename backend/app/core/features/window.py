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

import bisect
import hashlib
from collections import Counter
from dataclasses import dataclass, fields
from itertools import pairwise
from math import fsum, sqrt
from operator import attrgetter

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


_BY_TIME = attrgetter("ts")


def _within(events: list[Event], now: float, seconds: int) -> list[Event]:
    """
    Events in the window (now - seconds, now]. Future events are excluded.
    `events` must be in time order: a binary search finds both ends.
    """
    return events[bisect.bisect_right(events, now - seconds, key=_BY_TIME):
                  bisect.bisect_right(events, now, key=_BY_TIME)]


# statistics.mean and pstdev calculate with exact fractions. This runs for
# every request over up to 5,000 events, where that made one busy IP slow
# down everybody's detection. fsum is as good and many times faster.
def _mean(values: list[float]) -> float:
    return fsum(values) / len(values)


def _std(values: list[float], mean: float) -> float:
    return sqrt(fsum([(v - mean) ** 2 for v in values]) / len(values))


def compute_window_features(events: list[Event], now: float,
                            current: Event | None = None) -> WindowFeatures:
    # Stores return time order already; sorting a sorted list is one quick pass.
    w10 = _within(sorted(events, key=_BY_TIME), now, WINDOW_10M)
    w5 = _within(w10, now, WINDOW_5M)
    w1 = _within(w5, now, WINDOW_1M)

    n5 = len(w5)
    path_counts = Counter([e.path_hash for e in w5])
    statuses = Counter([e.status for e in w5])
    kinds = Counter([e.kind for e in w5])

    timestamps = [e.ts for e in w10]
    gaps_ms = [(b - a) * 1000 for a, b in pairwise(timestamps)]
    gap_mean = _mean(gaps_ms) if gaps_ms else NO_PREVIOUS_GAP_MS

    return WindowFeatures(
        req_count_1m=len(w1),
        req_count_5m=n5,
        req_count_10m=len(w10),
        error_rate_5m=sum(n for s, n in statuses.items() if s >= 400) / n5 if n5 else 0.0,
        auth_failure_count_5m=sum(statuses[s] for s in _AUTH_FAILURE_STATUSES),
        not_found_count_5m=statuses[404],
        unique_paths_5m=len(path_counts),
        top_path_share_5m=max(path_counts.values()) / n5 if n5 else 0.0,
        unique_uas_10m=len({e.ua_hash for e in w10}),
        method_entropy_5m=shannon_entropy([e.method for e in w5]),
        avg_response_size_5m=_mean([e.size for e in w5]) if n5 else 0.0,
        inter_request_mean_ms=gap_mean,
        inter_request_std_ms=_std(gaps_ms, gap_mean) if len(gaps_ms) >= 2 else 0.0,
        is_asset=current is not None and current.kind == ASSET,
        asset_count_1m=[e.kind for e in w1].count(ASSET),
        automatic_count_5m=kinds[AUTOMATIC],
        automatic_errors_5m=sum(e.kind == AUTOMATIC and e.status >= 400 for e in w5),
    )
