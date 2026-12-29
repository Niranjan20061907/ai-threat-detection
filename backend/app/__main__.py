"""
Command-line entry point:
    python -m app scan <logfile> [--all] [--redis URL] [--site-profile FILE]
    python -m app features <logfile> [--line N] [--models DIR]
    python -m app watch <logfile> [--models DIR] [--site-profile FILE]
                        [--db URL | --state FILE] [--alerts FILE] [--redis URL]
    python -m app serve [--db URL] [--host 127.0.0.1] [--port 8000]
    python -m app user <name> [--db URL]        create a user or change the password
    python -m app prune --days N [--db URL]     delete old incidents

--db is a Postgres address: postgresql://user@host/name. Put one with a
password in the environment variable THREAT_DB_URL instead, because every
user of the machine can see the arguments of a running command.

`python -m app` runs this file because it's the package's __main__ module.

Per-IP history is kept in memory by default, so no setup is needed. Pass
--redis redis://localhost:6379/0 to keep it in a real Redis server instead.
"""

import argparse
import asyncio
import getpass
import json
import os
import signal
import sys
from collections import Counter
from pathlib import Path
from typing import TextIO

import psycopg
import redis.asyncio as aioredis

from app.core.detection.incidents import Incident
from app.core.detection.inference import load_engine
from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.detection.site_profile import SiteProfile
from app.core.features.aggregator import WindowAggregator
from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT, encode
from app.core.features.event_store import (
    EventStore,
    InMemoryEventStore,
    RedisEventStore,
    RememberedEventStore,
)
from app.core.features.extractor import FEATURE_NAMES, extract_request_features
from app.core.features.window import WINDOW_FEATURE_NAMES
from app.core.ingestion.client_ip import NO_TRUSTED_PROXIES, TrustedProxies, resolve_client
from app.core.ingestion.parsers import ParsedLogEntry, parse_line
from app.core.ingestion.tailer import LogTailer, Position
from app.pipeline import Alert, Pipeline, Stats
from app.storage import queries, users
from app.storage.alert_store import AlertStore, PatientStore
from app.storage.database import create_pool, migrate

_MAX_REQUEST_WIDTH = 70


def _print_value(name: str, value: object) -> None:
    shown = f"{value:.3f}" if isinstance(value, float) else repr(value)
    print(f"  {name:<30} {shown}")


def _request_text(entry: ParsedLogEntry) -> str:
    """One short line. An attacker wrote this text: no control codes reach the terminal."""
    request = f"{entry.method} {entry.path}"
    if entry.query_string:
        request += "?" + entry.query_string
    if len(request) > _MAX_REQUEST_WIDTH:
        request = request[:_MAX_REQUEST_WIDTH - 3] + "..."
    return "".join(c if c.isprintable() else "?" for c in request)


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
            print(f"{line_no:>4}  {result.severity:<6} {result.score:>5.2f}  "
                  f"{rules:<50} {entry.ip:<15} {_request_text(entry)}")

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


def _print_alert(alert: Alert) -> None:
    if not alert.news:                  # same incident, no worse than before
        return
    e = alert.entry
    rules = ",".join(alert.rules) or "models"
    print(f"{e.timestamp:%Y-%m-%d %H:%M:%S}  {alert.severity:<6} {alert.score:>5.2f}  "
          f"{rules:<50} {e.ip:<15} {_request_text(e)}", flush=True)


def _ends_with_newline(path: Path) -> bool:
    with path.open("rb") as f:
        f.seek(-1, 2)
        return f.read() == b"\n"


def _open_alerts(path: Path) -> TextIO:
    torn = path.exists() and path.stat().st_size and not _ends_with_newline(path)
    f = path.open("a", encoding="utf-8", buffering=1)       # written out after every line
    if torn:                            # power failed half way through the last alert
        f.write("\n")
    return f


def _print_summary(stats: Stats, incidents: int) -> None:
    print(f"\n{stats.lines} lines | {stats.malformed} malformed | {stats.alerts} alerts in "
          f"{incidents} incidents | half judged within {stats.latency(0.5) * 1000:.0f} ms, "
          f"99% within {stats.latency(0.99) * 1000:.0f} ms")
    for count, what in ((stats.failed, "lines failed with an unexpected error"),
                        (stats.without_history, "judged without per-IP history"),
                        (stats.without_models, "judged without the models")):
        if count:
            print(f"warning: {count} {what} (last error: {stats.last_error})", file=sys.stderr)


async def _watch_with_database(args: argparse.Namespace, trusted: TrustedProxies,
                               profile: SiteProfile | None) -> int:
    async with create_pool(args.db) as pool:
        await migrate(pool)
        return await _watch(args, trusted, profile, None,
                            AlertStore(pool, str(args.logfile.resolve())))


async def _set_user(url: str, name: str, password: str) -> None:
    async with create_pool(url) as pool:
        await migrate(pool)
        await users.set_password(pool, name, password)


async def _prune(url: str, days: int) -> int:
    async with create_pool(url) as pool:
        await migrate(pool)
        return await queries.prune(pool, days)


def _database_command(args: argparse.Namespace) -> int:
    """serve, user and prune."""
    if not args.db:
        print("error: give --db or set THREAT_DB_URL", file=sys.stderr)
        return 2
    if args.command == "serve":
        import uvicorn

        from app.web.server import create_app
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print("warning: other machines can reach this. Put it behind HTTPS, or passwords "
                  "and visitors' addresses travel unencrypted.", file=sys.stderr)
        uvicorn.run(create_app(args.db), host=args.host, port=args.port, log_level="warning")
    elif args.command == "user":
        password = getpass.getpass(f"New password for {args.name}: ")
        if password != getpass.getpass("Again: "):
            print("error: the passwords differ", file=sys.stderr)
            return 2
        try:
            asyncio.run(_set_user(args.db, args.name, password))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{args.name} can log in")
    else:
        print(f"{asyncio.run(_prune(args.db, args.days))} incidents deleted")
    return 0


async def _watch(args: argparse.Namespace, trusted: TrustedProxies,
                 profile: SiteProfile | None, position: Position | None,
                 database: AlertStore | None = None) -> int:
    open_incidents: list[Incident] = []
    if database is not None:
        position, open_incidents = await database.load()
    engine = None
    if args.models is not None:
        engine, reason = load_engine(args.models)
        print(f"models: {reason}" if engine else f"models not used, rules only: {reason}",
              file=sys.stderr)
    if profile is None:
        print("no --site-profile: the default rate limits may not fit this site "
              "(python -m ml.calibrate)", file=sys.stderr)

    tailer = LogTailer(args.logfile, position=position, from_start=args.from_start)
    if tailer.lost_position:
        print("warning: the saved position is in a file that no longer exists; lines written "
              "in between were missed. Reading the current file from its start.",
              file=sys.stderr)

    # Give up on Redis quickly: rules without history beat waiting.
    client = (aioredis.from_url(args.redis, decode_responses=True, socket_timeout=1,
                                socket_connect_timeout=1) if args.redis else None)
    store = RememberedEventStore(RedisEventStore(client)) if client else InMemoryEventStore()
    alerts = _open_alerts(args.alerts) if args.alerts else None

    def on_alert(alert: Alert) -> None:
        if alerts is not None:
            alerts.write(json.dumps(alert.to_dict()) + "\n")
        _print_alert(alert)

    patient = PatientStore(database, lambda: pipeline.stopping) if database else None
    pipeline = Pipeline(tailer, store, on_alert, engine, profile, trusted,
                        (lambda p: p.save(args.state)) if args.state else None,
                        save_batch=patient.save if patient else None,
                        open_incidents=open_incidents)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, pipeline.stop)
    try:
        stats = await pipeline.run(until_caught_up=args.once)
    finally:
        tailer.close()
        if alerts is not None:
            alerts.close()
        if client is not None:
            await client.aclose()
    _print_summary(stats, pipeline.incidents.opened)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app",
                                     description="Web threat detection")
    sub = parser.add_subparsers(dest="command", required=True)

    shared = argparse.ArgumentParser(add_help=False)        # options of scan and watch
    shared.add_argument("--redis", metavar="URL",
                          help="keep per-IP history in Redis (default: in memory)")
    shared.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR",
                          help="a proxy/load balancer network whose X-Forwarded-For is "
                               "believed (repeatable; default: none, header ignored)")
    shared.add_argument("--site-profile", type=Path, metavar="FILE",
                          help="rate limits learned from this site (python -m ml.calibrate)")

    scan_cmd = sub.add_parser("scan", parents=[shared],
                              help="scan an nginx access log with the rule engine")
    scan_cmd.add_argument("logfile", type=Path)
    scan_cmd.add_argument("--all", action="store_true",
                          help="also show requests that matched no rule")

    feat_cmd = sub.add_parser("features", help="show the extracted features of one log line")
    feat_cmd.add_argument("logfile", type=Path)
    feat_cmd.add_argument("--line", type=int, default=1, help="line number (default: 1)")
    feat_cmd.add_argument("--models", type=Path, metavar="DIR",
                          help="also score the line with the exported models in DIR")

    watch_cmd = sub.add_parser("watch", parents=[shared],
                               help="follow a live log and report incidents")
    watch_cmd.add_argument("logfile", type=Path)
    watch_cmd.add_argument("--models", type=Path, metavar="DIR",
                           help="exported models to use (default: rules only)")
    watch_cmd.add_argument("--state", type=Path, metavar="FILE",
                           help="remember the position here, to continue after a restart")
    watch_cmd.add_argument("--alerts", type=Path, metavar="FILE",
                           help="append every alert to this file, one JSON object per line")
    watch_cmd.add_argument("--from-start", action="store_true",
                           help="begin with what's already in the log (default: only new lines)")
    watch_cmd.add_argument("--once", action="store_true",
                           help="stop at the end of the log instead of waiting for more")

    with_db = argparse.ArgumentParser(add_help=False)
    with_db.add_argument("--db", metavar="URL", default=os.environ.get("THREAT_DB_URL"),
                         help="Postgres address (default: $THREAT_DB_URL)")
    serve_cmd = sub.add_parser("serve", parents=[with_db], help="run the API and the dashboard")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8000)
    user_cmd = sub.add_parser("user", parents=[with_db],
                              help="create a dashboard user or change the password")
    user_cmd.add_argument("name")
    prune_cmd = sub.add_parser("prune", parents=[with_db],
                               help="delete incidents older than N days")
    prune_cmd.add_argument("--days", type=int, required=True)
    watch_cmd.add_argument("--db", metavar="URL", help="save alerts, incidents and the position "
                           "in this Postgres database (default: $THREAT_DB_URL)",
                           default=os.environ.get("THREAT_DB_URL"))

    args = parser.parse_args(argv)
    if args.command in ("serve", "user", "prune"):
        try:
            return _database_command(args)
        except psycopg.Error as exc:
            print(f"error: database: {exc}", file=sys.stderr)
            return 1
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
    if args.command == "watch":
        if args.db and args.state:
            print("error: --state isn't needed with a database: it keeps the position itself",
                  file=sys.stderr)
            return 2
        if args.db:
            try:
                return asyncio.run(_watch_with_database(args, trusted, profile))
            except psycopg.Error as exc:
                print(f"error: database: {exc}", file=sys.stderr)
                return 1
        try:
            position = Position.load(args.state) if args.state else None
        except ValueError as exc:
            print(f"error: --state: {exc}", file=sys.stderr)
            return 2
        return asyncio.run(_watch(args, trusted, profile, position))
    return scan(args.logfile, args.all, args.redis, trusted, profile)


if __name__ == "__main__":
    sys.exit(main())
