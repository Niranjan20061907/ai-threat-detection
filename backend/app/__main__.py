"""
Command-line entry point:
    python -m app scan <logfile> [--all] [--redis URL] [--site-profile FILE]
    python -m app features <logfile> [--line N] [--models DIR]

`python -m app` runs this file because it's the package's __main__ module.

Per-IP history is kept in memory by default, so no setup is needed. Pass
--redis redis://localhost:6379/0 to keep it in a real Redis server instead.
"""

import argparse
import asyncio
import sys
from collections import Counter
from pathlib import Path

import redis.asyncio as aioredis

from app.core.detection.inference import load_engine
from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.detection.site_profile import SiteProfile
from app.core.features.aggregator import WindowAggregator
from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT, encode
from app.core.features.event_store import EventStore, InMemoryEventStore, RedisEventStore
from app.core.features.extractor import FEATURE_NAMES, extract_request_features
from app.core.features.window import WINDOW_FEATURE_NAMES
from app.core.ingestion.client_ip import NO_TRUSTED_PROXIES, TrustedProxies, resolve_client
from app.core.ingestion.parsers import parse_line

_MAX_REQUEST_WIDTH = 70


def _print_value(name: str, value: object) -> None:
    shown = f"{value:.3f}" if isinstance(value, float) else repr(value)
    print(f"  {name:<30} {shown}")


async def _scan(path: Path, show_all: bool, store: EventStore,
                trusted: TrustedProxies = NO_TRUSTED_PROXIES,
                profile: SiteProfile | None = None) -> int:
    engine = RuleEngine(profile=profile)
    aggregator = WindowAggregator(store, profile.asset_prefixes if profile else ())
    total = malformed = 0
    flagged: Counter[Severity] = Counter()

    print(f"{'LINE':>4}  {'SEV':<6} {'SCORE':>5}  {'RULES':<50} {'IP':<15} REQUEST")
    with path.open(encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            total += 1
            entry = parse_line(line)
            if entry is None:
                malformed += 1
                continue
            entry = resolve_client(entry, trusted)

            behaviour = await aggregator.observe(entry)
            result = engine.score(entry, behaviour=behaviour)
            if result.matches:
                flagged[result.severity] += 1
            elif not show_all:
                continue

            rules = ",".join(m.rule for m in result.matches) or "-"
            request = f"{entry.method} {entry.path}"
            if entry.query_string:
                request += "?" + entry.query_string
            if len(request) > _MAX_REQUEST_WIDTH:
                request = request[:_MAX_REQUEST_WIDTH - 3] + "..."
            print(f"{line_no:>4}  {result.severity:<6} {result.score:>5.2f}  "
                  f"{rules:<50} {entry.ip:<15} {request}")

    print(f"\n{total} lines | {total - malformed} parsed | {malformed} malformed | "
          f"flagged: HIGH {flagged[Severity.HIGH]}, MEDIUM {flagged[Severity.MEDIUM]}, "
          f"LOW {flagged[Severity.LOW]}")
    return 0


async def _scan_with_store(path: Path, show_all: bool, redis_url: str | None,
                           trusted: TrustedProxies,
                           profile: SiteProfile | None) -> int:
    if redis_url is None:
        return await _scan(path, show_all, InMemoryEventStore(), trusted, profile)
    client = aioredis.from_url(redis_url, decode_responses=True)
    try:
        return await _scan(path, show_all, RedisEventStore(client), trusted, profile)
    finally:
        await client.aclose()


def scan(path: Path, show_all: bool, redis_url: str | None = None,
         trusted: TrustedProxies = NO_TRUSTED_PROXIES,
         profile: SiteProfile | None = None) -> int:
    return asyncio.run(_scan_with_store(path, show_all, redis_url, trusted, profile))


async def _show_features(path: Path, line_no: int, models: Path | None = None) -> int:
    with path.open(encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    if not 1 <= line_no <= len(lines):
        print(f"error: line {line_no} out of range (file has {len(lines)} lines)",
              file=sys.stderr)
        return 2

    target = parse_line(lines[line_no - 1])
    if target is None:
        print(f"line {line_no} is not a valid log line")
        return 1

    # Window features depend on history, so replay every line up to this one.
    aggregator = WindowAggregator(InMemoryEventStore())
    for line in lines[:line_no]:
        entry = parse_line(line)
        if entry is not None:
            behaviour = await aggregator.observe(entry)

    print(lines[line_no - 1])
    print("\nPer-request features:")
    request_features = extract_request_features(target)
    for name in FEATURE_NAMES:
        _print_value(name, getattr(request_features, name))
    print(f"\nPer-IP window features ({target.ip}, replayed from line 1):")
    for name in WINDOW_FEATURE_NAMES:
        _print_value(name, getattr(behaviour, name))
    print(f"\nModel input vector ({len(ENCODED_FEATURE_NAMES)} numbers, "
          f"schema fingerprint {SCHEMA_FINGERPRINT}):")
    vector = encode(request_features, behaviour)
    for name, value in zip(ENCODED_FEATURE_NAMES, vector, strict=True):
        _print_value(name, value)

    if models is not None:
        engine, reason = load_engine(models)
        if engine is None:
            print(f"\nML models not used, rules only: {reason}")
        else:
            scores = engine.predict([vector])
            print(f"\nModel scores ({reason}):")
            for name in ("random_forest", "isolation_forest", "autoencoder"):
                flagged = "ATTACK" if getattr(scores, f"{name}_flag")[0] else "normal"
                print(f"  {name:<30} {getattr(scores, name)[0]:>8.4f}  "
                      f"threshold {engine.thresholds[name]:.4f}  -> {flagged}")
            rule_result = RuleEngine().score(target, behaviour=behaviour)
            verdict = engine.verdict([vector], [rule_result.score])
            if verdict is not None:
                note = ("  (signature override: a critical rule matched)"
                        if verdict.overridden[0] else "")
                print(f"\nFused verdict: {verdict.score[0]:.4f} {verdict.severity[0]}{note}")
                print(f"  rules {rule_result.score:.2f} "
                      f"({', '.join(m.rule for m in rule_result.matches) or 'no match'}), "
                      f"fusion inputs: {', '.join(engine.fusion.inputs)}")
    return 0


def show_features(path: Path, line_no: int, models: Path | None = None) -> int:
    return asyncio.run(_show_features(path, line_no, models))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app",
                                     description="Web threat detection")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="scan an nginx access log with the rule engine")
    scan_cmd.add_argument("logfile", type=Path)
    scan_cmd.add_argument("--all", action="store_true",
                          help="also show requests that matched no rule")
    scan_cmd.add_argument("--redis", metavar="URL",
                          help="keep per-IP history in Redis (default: in memory)")
    scan_cmd.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR",
                          help="a proxy/load balancer network whose X-Forwarded-For is "
                               "believed (repeatable; default: none, header ignored)")
    scan_cmd.add_argument("--site-profile", type=Path, metavar="FILE",
                          help="rate limits learned from this site (python -m ml.calibrate)")

    feat_cmd = sub.add_parser("features", help="show the extracted features of one log line")
    feat_cmd.add_argument("logfile", type=Path)
    feat_cmd.add_argument("--line", type=int, default=1, help="line number (default: 1)")
    feat_cmd.add_argument("--models", type=Path, metavar="DIR",
                          help="also score the line with the exported models in DIR")

    args = parser.parse_args(argv)
    if not args.logfile.is_file():
        print(f"error: {args.logfile} is not a file", file=sys.stderr)
        return 2
    if args.command == "features":
        return show_features(args.logfile, args.line, args.models)
    try:
        trusted = TrustedProxies.parse(args.trusted_proxy)
    except ValueError as exc:
        print(f"error: --trusted-proxy: {exc}", file=sys.stderr)
        return 2
    profile = None
    if args.site_profile is not None:
        try:
            profile = SiteProfile.load(args.site_profile)
        except (OSError, ValueError) as exc:
            print(f"error: --site-profile: {exc}", file=sys.stderr)
            return 2
    return scan(args.logfile, args.all, args.redis, trusted, profile)


if __name__ == "__main__":
    sys.exit(main())
