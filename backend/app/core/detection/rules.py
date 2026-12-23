"""
Rule engine: signature-based detection that works from day 0.

Two kinds of rule:
  * PatternRule: (name, regex, score, fields to search) on ONE request.
  * BehaviourRule: (name, score, condition) on the request PLUS its IP's
    recent history (WindowFeatures). Catches brute force, floods, probing.

All matches combine into one score:

    score = highest matched score + 0.05 for every additional rule (max 1.0)
"""

import re
from collections.abc import Callable
from dataclasses import dataclass

from app.core.detection.severity import Severity, classify_severity
from app.core.detection.site_profile import SiteProfile
from app.core.features.patterns import (
    COMMAND_INJECTION,
    CRLF_INJECTION,
    DOUBLE_ENCODED,
    FILE_INCLUSION,
    LOG4SHELL,
    OPEN_REDIRECT,
    PATH_TRAVERSAL,
    SQLI,
    SSRF,
    XSS,
    decode_uri,
)
from app.core.features.signatures import SCANNER_USER_AGENTS
from app.core.features.window import WindowFeatures
from app.core.ingestion.parsers import ParsedLogEntry

BOOST_PER_EXTRA_RULE = 0.05

# Behaviour thresholds. Starting points, not truths: tune them against your
# own traffic's baseline (a login API used by a mobile app retries more).
AUTH_FAILURES_FOR_BRUTE_FORCE = 3    # failed logins (401/403) in 5 minutes
MIN_REQUESTS_FOR_ERROR_RATE = 5      # don't judge a ratio from 1-2 requests
HIGH_ERROR_RATE = 0.5                # more than half of answers are errors
MAX_REQUESTS_PER_MINUTE = 100

# A request the parser had to cut (a field over 8 KB). Padding past an
# inspection limit is a known way to hide a payload, so the cut itself is
# evidence. MEDIUM, not HIGH: some clients do send huge tracking cookies or
# query strings, and the payload itself may be gone.
OVERSIZED_REQUEST_SCORE = 0.50


@dataclass(frozen=True, slots=True)
class PatternRule:
    name: str
    pattern: re.Pattern[str]
    score: float  # how dangerous a match is, 0..1
    fields: tuple[str, ...] = ("uri",)  # where to look


@dataclass(frozen=True, slots=True)
class BehaviourRule:
    name: str
    score: float
    condition: Callable[[ParsedLogEntry, WindowFeatures], bool]


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule: str
    score: float
    field: str  # which field matched, so an analyst knows where to look


@dataclass(frozen=True, slots=True)
class RuleResult:
    score: float
    severity: Severity
    matches: tuple[RuleMatch, ...] = ()  # tuple, so the frozen result is truly immutable


_SCANNER_UA = re.compile("|".join(re.escape(s) for s in SCANNER_USER_AGENTS),
                         re.IGNORECASE)

# Ordered by score. Scores reflect worst realistic impact:
# remote code execution > data theft > tricking users > reconnaissance.
DEFAULT_RULES: tuple[PatternRule, ...] = (
    PatternRule("LOG4SHELL", LOG4SHELL, 0.95, ("uri", "user_agent", "referer")),
    PatternRule("COMMAND_INJECTION", COMMAND_INJECTION, 0.90),
    PatternRule("SQL_INJECTION", SQLI, 0.85),
    PatternRule("XSS", XSS, 0.80),
    PatternRule("FILE_INCLUSION", FILE_INCLUSION, 0.75),
    PatternRule("SSRF", SSRF, 0.70),
    PatternRule("CRLF_INJECTION", CRLF_INJECTION, 0.65),
    PatternRule("PATH_TRAVERSAL", PATH_TRAVERSAL, 0.60),
    PatternRule("OPEN_REDIRECT", OPEN_REDIRECT, 0.55),
    PatternRule("DOUBLE_ENCODING", DOUBLE_ENCODED, 0.40, ("raw_uri",)),
    PatternRule("SCANNER_UA", _SCANNER_UA, 0.35, ("user_agent",)),
)


def _login_after_failures(e: ParsedLogEntry, w: WindowFeatures) -> bool:
    # A successful POST right after repeated failures: the attacker may now
    # be logged in. The most important brute-force alert.
    return (w.auth_failure_count_5m >= AUTH_FAILURES_FOR_BRUTE_FORCE
            and e.method == "POST" and 200 <= e.status_code < 400)


def _high_error_rate(e: ParsedLogEntry, w: WindowFeatures) -> bool:
    # Icons a browser asks for by itself count neither as errors nor as
    # requests, so missing ones don't look like probing and present ones
    # can't be used to dilute real probing.
    chosen = w.req_count_5m - w.automatic_count_5m
    errors = round(w.error_rate_5m * w.req_count_5m) - w.automatic_errors_5m
    return chosen >= MIN_REQUESTS_FOR_ERROR_RATE and errors / chosen > HIGH_ERROR_RATE


def rate_rule(profile: SiteProfile | None) -> BehaviourRule:
    """More than the limit in one minute. A profile has one limit for pages, one for assets."""
    def exceeded(e: ParsedLogEntry, w: WindowFeatures) -> bool:
        if profile is None:
            return w.req_count_1m > MAX_REQUESTS_PER_MINUTE
        if w.is_asset:
            return w.asset_count_1m > profile.assets_per_minute
        return w.req_count_1m - w.asset_count_1m > profile.pages_per_minute
    return BehaviourRule("RATE_ANOMALY", 0.30, exceeded)


DEFAULT_BEHAVIOUR_RULES: tuple[BehaviourRule, ...] = (
    BehaviourRule("LOGIN_AFTER_FAILURES", 0.80, _login_after_failures),
    BehaviourRule("BRUTE_FORCE", 0.60,
                  lambda e, w: w.auth_failure_count_5m >= AUTH_FAILURES_FOR_BRUTE_FORCE),
    BehaviourRule("HIGH_ERROR_RATE", 0.30, _high_error_rate),
    rate_rule(None),
)


class RuleEngine:
    def __init__(self, rules: tuple[PatternRule, ...] = DEFAULT_RULES,
                 behaviour_rules: tuple[BehaviourRule, ...] = DEFAULT_BEHAVIOUR_RULES,
                 profile: SiteProfile | None = None) -> None:
        # Rules are injectable: tests or users can supply their own set.
        self._rules = rules
        self._behaviour_rules = behaviour_rules
        if profile is not None:         # this site's own rate limits
            self._behaviour_rules = tuple(
                rate_rule(profile) if r.name == "RATE_ANOMALY" else r for r in behaviour_rules)

    def score(self, entry: ParsedLogEntry, behaviour: WindowFeatures | None = None) -> RuleResult:
        """
        Score one request. Pass `behaviour` (this IP's window features) to
        also run the behaviour rules; without it, only signatures are checked.
        """
        raw_uri = entry.path
        if entry.query_string:
            raw_uri += "?" + entry.query_string

        # Prepare every searchable field once, not once per rule.
        texts = {
            "raw_uri": raw_uri,
            "uri": decode_uri(raw_uri),
            "user_agent": entry.user_agent,  # not URL-encoded, so not decoded
            "referer": decode_uri(entry.referer),
        }

        matches: list[RuleMatch] = []
        for rule in self._rules:
            for field in rule.fields:
                if rule.pattern.search(texts[field]):
                    matches.append(RuleMatch(rule.name, rule.score, field))
                    break  # count each rule once, even if several fields match

        if entry.truncated:
            matches.append(RuleMatch("OVERSIZED_REQUEST", OVERSIZED_REQUEST_SCORE, "length"))

        if behaviour is not None:
            for brule in self._behaviour_rules:
                if brule.condition(entry, behaviour):
                    matches.append(RuleMatch(brule.name, brule.score, "behaviour"))

        if not matches:
            return RuleResult(score=0.0, severity=Severity.LOW)

        best = max(m.score for m in matches)
        score = min(best + BOOST_PER_EXTRA_RULE * (len(matches) - 1), 1.0)
        return RuleResult(score=score, severity=classify_severity(score),
                          matches=tuple(matches))
