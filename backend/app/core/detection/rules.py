"""
Rule engine: signature-based detection that works from day 0.

Each rule = (name, regex, score, which fields to search). The engine runs
every rule over a request and combines the matches into one score:

    score = highest matched score + 0.05 for every additional rule (max 1.0)

Behaviour-based rules (request rate, error rate) need per-IP history,
which arrives in Step 4.
"""

import re
from dataclasses import dataclass

from app.core.detection.severity import Severity, classify_severity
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
from app.core.ingestion.parsers import ParsedLogEntry

BOOST_PER_EXTRA_RULE = 0.05


@dataclass(frozen=True, slots=True)
class PatternRule:
    name: str
    pattern: re.Pattern[str]
    score: float  # how dangerous a match is, 0..1
    fields: tuple[str, ...] = ("uri",)  # where to look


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


class RuleEngine:
    def __init__(self, rules: tuple[PatternRule, ...] = DEFAULT_RULES) -> None:
        # Rules are injectable: tests or users can supply their own set.
        self._rules = rules

    def score(self, entry: ParsedLogEntry) -> RuleResult:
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

        if not matches:
            return RuleResult(score=0.0, severity=Severity.LOW)

        best = max(m.score for m in matches)
        score = min(best + BOOST_PER_EXTRA_RULE * (len(matches) - 1), 1.0)
        return RuleResult(score=score, severity=classify_severity(score),
                          matches=tuple(matches))
