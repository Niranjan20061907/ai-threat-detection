"""
Send simulated visitors and attackers to a real web server.

    python -m ml.replay http://localhost:8080 --minutes 3 --sessions 80
    python -m ml.replay http://nginx --report $THREAT_DB_URL

The simulator (ml/traffic.py) writes log lines itself, so it also decides
what a log line looks like. Here nginx decides: it parses the request, picks
the status and the size, and escapes what it logs. Whatever the simulator got
wrong about that shows up as a difference in detection.

Sessions keep their own pace but all start within the given minutes instead
of a week; what doesn't fit is cut off. Every actor has an address of its own,
sent in X-Forwarded-For as a load balancer would, so the detector needs
--trusted-proxy for the network this runs in. Only send this to a server
that is yours.

--report compares what was sent with the incidents in the database.
"""

import argparse
import asyncio
import contextlib
import random
import sys
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from app.core.ingestion.parsers import ParsedLogEntry, parse_line
from ml.traffic import Record, generate

_TIMEOUT = 5.0
_AT_ONCE = 50


@dataclass(frozen=True, slots=True)
class Request:
    at: float               # seconds after the start
    entry: ParsedLogEntry
    record: Record


def schedule(records: Iterable[Record], seconds: float, seed: int = 1) -> list[Request]:
    """Every session starts at a random moment in the window and keeps its own pace."""
    rng = random.Random(seed)
    sessions: dict[int, list[Record]] = defaultdict(list)
    for record in records:
        sessions[record.session].append(record)
    planned = []
    for number in sorted(sessions):
        first = sessions[number][0].ts
        start = rng.uniform(0, seconds * 0.8)       # the last ones get some time too
        for record in sessions[number]:
            at = start + (record.ts - first).total_seconds()
            entry = parse_line(record.line)
            if at <= seconds and entry is not None:
                planned.append(Request(at, entry, record))
    return sorted(planned, key=lambda r: r.at)


def to_bytes(entry: ParsedLogEntry, host: str) -> bytes:
    """
    The request exactly as the attacker wrote it. HTTP libraries tidy up URLs
    ("/a/../b" becomes "/b"), which would remove the attack.
    """
    uri = entry.path + (f"?{entry.query_string}" if entry.query_string else "")
    headers = {"Host": host, "X-Forwarded-For": entry.ip, "Connection": "close"}
    if entry.user_agent != "-":
        headers["User-Agent"] = entry.user_agent
    if entry.referer:
        headers["Referer"] = entry.referer
    if entry.method == "POST":
        headers["Content-Length"] = "0"
        if entry.status_code == 302:                # this visitor knows the password
            headers["X-Demo-Password"] = "right"
    lines = [f"{entry.method} {uri} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items())]
    if any("\r" in line or "\n" in line for line in lines):
        raise ValueError("a line break would end the header early")
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


async def _send(host: str, port: int, name: str, entry: ParsedLogEntry) -> int:
    """Returns the status, or 0 when there was no proper answer."""
    async with asyncio.timeout(_TIMEOUT):
        reader, writer = await asyncio.open_connection(host, port)
        try:
            writer.write(to_bytes(entry, name))
            answer = await reader.read()            # until the server closes
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
    parts = answer[:20].split()
    return int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0


async def replay(url: str, requests: list[Request]) -> tuple[int, int]:
    """Returns (answered, failed)."""
    target = urlsplit(url)
    if target.scheme != "http" or not target.hostname:
        raise ValueError(f"{url} isn't an http:// address")
    port = target.port or 80
    loop = asyncio.get_running_loop()
    start = loop.time()
    limit = asyncio.Semaphore(_AT_ONCE)
    done = failed = 0

    async def one(request: Request) -> None:
        nonlocal done, failed
        async with limit:
            try:
                status = await _send(target.hostname, port, target.netloc, request.entry)
            except (OSError, TimeoutError):
                status = 0
        if status:
            done += 1
        else:
            failed += 1

    async with asyncio.TaskGroup() as group:
        for request in requests:
            await asyncio.sleep(max(0.0, start + request.at - loop.time()))
            group.create_task(one(request))
    return done, failed


@dataclass(slots=True)
class Row:
    sessions: int = 0
    flagged: int = 0


def compare(requests: list[Request], flagged: set[str]) -> dict[str, Row]:
    """
    Per kind of actor: how many there were, and how many have an incident.
    An attacker whose session was cut off before the first attack is left out.
    """
    actors: dict[str, set[str]] = defaultdict(set)
    attacker = {r.record.session: r.record.category for r in requests
                if r.record.label == "attack"}
    recon = {r.record.session for r in requests if r.record.category == "recon"}
    for r in requests:
        kind = attacker.get(r.record.session)
        if kind is None and r.record.session in recon:
            continue
        actors[kind or r.record.category].add(r.entry.ip)
    return {kind: Row(len(ips), len(ips & flagged)) for kind, ips in sorted(actors.items())}


def print_report(rows: dict[str, Row]) -> None:
    normal = ("api", "browse", "crawler", "monitor")
    print(f"\n{'actor':<16}{'addresses':>10}{'with an incident':>18}")
    for kinds, title in (([k for k in rows if k not in normal], "attackers"),
                         ([k for k in rows if k in normal], "normal")):
        for kind in kinds:
            print(f"{kind:<16}{rows[kind].sessions:>10}{rows[kind].flagged:>18}")
        print(f"{'all ' + title:<16}{sum(rows[k].sessions for k in kinds):>10}"
              f"{sum(rows[k].flagged for k in kinds):>18}\n")


async def _incident_ips(db: str) -> set[str]:
    from app.storage.database import create_pool
    async with create_pool(db) as pool, pool.connection() as conn:
        rows = await (await conn.execute("SELECT DISTINCT ip FROM incidents")).fetchall()
    return {r["ip"] for r in rows}


async def _run(args: argparse.Namespace) -> int:
    seed = args.seed
    while True:
        requests = schedule(generate("test", args.sessions, seed), args.minutes * 60, seed)
        print(f"sending {len(requests):,} requests from {args.sessions} actors "
              f"in {args.minutes:g} minutes", flush=True)
        done, failed = await replay(args.url, requests)
        print(f"{done:,} answered, {failed:,} without an answer", flush=True)
        if args.report:
            await asyncio.sleep(5)                  # the last lines are still on their way
            print_report(compare(requests, await _incident_ips(args.report)))
        if not args.forever:
            return 1 if failed > done else 0
        seed += 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.replay",
                                     description="Send simulated traffic to a real web server")
    parser.add_argument("url", help="http://host:port of a server that is yours")
    parser.add_argument("--minutes", type=float, default=3)
    parser.add_argument("--sessions", type=int, default=80, help="simulated actors")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--forever", action="store_true", help="start again with new actors")
    parser.add_argument("--report", metavar="DB_URL",
                        help="then compare with the incidents in this database")
    args = parser.parse_args(argv)
    with contextlib.suppress(KeyboardInterrupt):
        return asyncio.run(_run(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
