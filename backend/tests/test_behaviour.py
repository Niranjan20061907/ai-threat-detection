"""
Tests for Step 4: behaviour rules, which use per-IP window features.

This is where brute force, invisible to every per-request rule, finally
gets caught. Read test_brute_force_detection_timeline: it shows the most
important limit of real-time detection.
"""

from datetime import UTC, datetime, timedelta

from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.features.aggregator import WindowAggregator
from app.core.features.event_store import InMemoryEventStore
from app.core.ingestion.parsers import parse_line


async def score_sample(labelled_lines):
    aggregator = WindowAggregator(InMemoryEventStore())
    engine = RuleEngine()
    results = {}
    for sample in labelled_lines:
        entry = parse_line(sample.text)
        if entry is None:
            continue
        behaviour = await aggregator.observe(entry)
        results[sample.line_no] = (sample, engine.score(entry, behaviour=behaviour))
    return results


def rule_names(result):
    return {m.rule for m in result.matches}


async def test_brute_force_detection_timeline(labelled_lines):
    r = await score_sample(labelled_lines)

    # Lines 27 and 28: the first failed logins look like a user mistyping a
    # password. In real time you CAN'T know a burst is starting yet.
    assert rule_names(r[27][1]) == set()
    assert rule_names(r[28][1]) == set()

    # Lines 29-30: third and fourth failures within 5 minutes, now it's a pattern.
    for line in (29, 30):
        assert rule_names(r[line][1]) == {"BRUTE_FORCE"}
        assert r[line][1].severity == Severity.MEDIUM

    # Line 31: a SUCCESSFUL login right after the failures. This is the alert
    # that matters most: the attacker probably has the password now.
    assert "LOGIN_AFTER_FAILURES" in rule_names(r[31][1])
    assert r[31][1].severity == Severity.HIGH


async def test_no_false_positives_on_normal_traffic(labelled_lines):
    # Includes line 6: a single 404 on /favicon.ico. That IP's error rate is
    # 100% (1 of 1), so a naive "error rate > 50%" rule would fire on it.
    for line, (sample, result) in (await score_sample(labelled_lines)).items():
        if sample.label == "normal":
            assert result.matches == (), f"false positive on line {line}"


async def test_scanner_burst_triggers_error_rate(labelled_lines):
    r = await score_sample(labelled_lines)
    assert "HIGH_ERROR_RATE" in rule_names(r[26][1])   # 5th 404 in a row
    assert "HIGH_ERROR_RATE" not in rule_names(r[22][1])  # 1st: too few requests yet


async def test_request_flood_triggers_rate_anomaly():
    aggregator = WindowAggregator(InMemoryEventStore())
    engine = RuleEngine()
    start = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
    for i in range(101):  # 101 requests in ~50 seconds
        ts = (start + timedelta(seconds=i * 0.5)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        entry = parse_line(f'198.51.100.9 - - [{ts}] "GET /api/items HTTP/1.1" '
                           f'200 512 "-" "Mozilla/5.0"')
        behaviour = await aggregator.observe(entry)
    result = engine.score(entry, behaviour=behaviour)
    assert "RATE_ANOMALY" in rule_names(result)


async def test_behaviour_matches_are_labelled_as_behaviour(labelled_lines):
    r = await score_sample(labelled_lines)
    assert all(m.field == "behaviour" for m in r[29][1].matches)


def test_engine_still_works_without_behaviour():
    # Signature-only scoring (no per-IP history) must keep working.
    entry = parse_line('192.0.2.1 - - [01/Dec/2026:10:00:00 +0000] '
                       '"GET /?q=%3Cscript%3E HTTP/1.1" 200 1 "-" "x"')
    assert rule_names(RuleEngine().score(entry)) == {"XSS"}
