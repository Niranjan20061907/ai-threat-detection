"""
How fast is the live pipeline, and how soon does an alert come out?

    python -m ml.live_benchmark [--models models] [--seconds 8] [--postgres] [--redis URL]

  * backlog: simulated traffic is already in the log; requests per second
    until it's worked off
  * flood: the same, but every request comes from ONE address within a
    minute. The worst case: each request looks at that address's history
  * live: another process appends to the log at a fixed rate. One line in 20
    is an attack that carries the moment it was written, so the delay is
    measured from the write to the alert, waiting for the poll included

With --postgres, alerts are also saved to a private Postgres that is started
for this and deleted afterwards. The delay then ends once an alert is stored.
With --redis, per-IP history is also kept there, as `watch --redis` does. Use an empty
one: its keys aren't deleted (they expire within minutes).
"""

import argparse
import asyncio
import contextlib
import multiprocessing
import re
import sys
import tempfile
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import numpy as np
import redis.asyncio as aioredis

from app.core.detection.inference import InferenceEngine, load_engine
from app.core.features.event_store import (
    EventStore,
    InMemoryEventStore,
    RedisEventStore,
    RememberedEventStore,
)
from app.core.ingestion.tailer import LogTailer
from app.pipeline import Alert, Pipeline, SaveBatch
from app.storage.alert_store import AlertStore
from app.storage.database import create_pool, migrate
from ml.export import DEFAULT_MODELS
from ml.traffic import generate

RATES = (25, 500, 2000)
FLOODS = (1000, 8000)
ATTACK_EVERY = 20
_TIME = re.compile(r"\[[^\]]+\]")
_WRITTEN = re.compile(r"UNION%20SELECT%20(\d+)")


def _attack(neighbour: str, i: int) -> str:
    stamp = _TIME.search(neighbour)[0]
    return (f"10.{i >> 16 & 255}.{i >> 8 & 255}.{i & 255} - - {stamp} \"GET /p?id=1%27%20"
            f"UNION%20SELECT%20{time.time_ns()} HTTP/1.1\" 200 1 \"-\" \"Mozilla/5.0\"")


def _flood(n: int) -> list[str]:
    return [f'10.0.0.1 - - [01/Dec/2026:10:00:{i * 50 // n:02d} +0000] "GET /p{i % 40} '
            'HTTP/1.1" 200 1 "-" "Mozilla/5.0"' for i in range(n)]


def _write(path: Path, lines: list[str], rate: int, seconds: float) -> None:
    """Append `rate` lines a second, in small portions, as nginx would."""
    start, written = time.perf_counter(), 0
    with path.open("a", encoding="utf-8") as f:
        while (passed := time.perf_counter() - start) < seconds:
            due = min(int(passed * rate), len(lines))
            for i in range(written, due):
                f.write((_attack(lines[i], i) if i % ATTACK_EVERY == 0 else lines[i]) + "\n")
            f.flush()
            written = due
            time.sleep(0.002)


@contextlib.asynccontextmanager
async def saving(db: str | None) -> AsyncIterator[SaveBatch | None]:
    if db is None:
        yield None
        return
    async with create_pool(db) as pool:
        await migrate(pool)
        yield AlertStore(pool, uuid.uuid4().hex).save       # every run is a log of its own


@contextlib.asynccontextmanager
async def history(url: str | None) -> AsyncIterator[EventStore]:
    if url is None:
        yield InMemoryEventStore()
        return
    client = aioredis.from_url(url, decode_responses=True)
    try:
        yield RememberedEventStore(
            RedisEventStore(client, key_prefix=f"benchmark:{uuid.uuid4().hex}:"))
    finally:
        await client.aclose()


async def backlog(path: Path, engine: InferenceEngine | None, db: str | None = None,
                  redis: str | None = None) -> float:
    async with saving(db) as save, history(redis) as store:
        pipeline = Pipeline(LogTailer(path, from_start=True), store,
                            lambda alert: None, engine, save_batch=save)
        start = time.perf_counter()
        stats = await pipeline.run(until_caught_up=True)
        return stats.lines / (time.perf_counter() - start)


async def live(path: Path, engine: InferenceEngine | None, lines: list[str], rate: int,
               seconds: float, db: str | None = None, redis: str | None = None) -> np.ndarray:
    path.write_text("")
    delays: list[float] = []

    def on_alert(alert: Alert) -> None:
        if (match := _WRITTEN.search(alert.entry.query_string)) is not None:
            delays.append((time.time_ns() - int(match[1])) / 1e6)

    async with saving(db) as save, history(redis) as store:
        pipeline = Pipeline(LogTailer(path), store, on_alert, engine, save_batch=save)
        task = asyncio.create_task(pipeline.run())
        writer = multiprocessing.Process(target=_write, args=(path, lines, rate, seconds))
        writer.start()
        while writer.is_alive():
            await asyncio.sleep(0.1)
        await asyncio.sleep(1)
        pipeline.stop()
        await task
    return np.asarray(delays)


@contextlib.contextmanager
def _postgres(wanted: bool, folder: str) -> Iterator[str | None]:
    if not wanted:
        yield None
        return
    import pixeltable_pgserver  # a development dependency
    server = pixeltable_pgserver.get_server(Path(folder) / "pg", cleanup_mode="delete")
    try:
        yield server.get_uri()
    finally:
        server.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.live_benchmark")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--seconds", type=float, default=8, help="per rate")
    parser.add_argument("--sessions", type=int, default=600, help="simulated visitors")
    parser.add_argument("--postgres", action="store_true", help="also save to a database")
    parser.add_argument("--redis", metavar="URL", help="keep per-IP history in this Redis")
    parser.add_argument("--rates", type=int, nargs="+", default=RATES)
    args = parser.parse_args(argv)

    engine, reason = load_engine(args.models)
    if engine is None:
        print(f"error: {reason}", file=sys.stderr)
        return 1
    lines = [r.line for r in generate("test", args.sessions)]

    with tempfile.TemporaryDirectory() as folder, _postgres(args.postgres, folder) as db:
        path = Path(folder) / "access.log"
        path.write_text("".join(text + "\n" for text in lines), encoding="utf-8")
        print(f"Backlog of {len(lines):,} simulated requests:")
        for name, e in (("rules only", None), ("rules + models", engine)):
            speed = asyncio.run(backlog(path, e, db, args.redis))
            print(f"  {name:<16}{speed:>8,.0f} requests/second")

        print("\nFlood from one address, rules + models:")
        for n in FLOODS:
            path.write_text("".join(text + "\n" for text in _flood(n)), encoding="utf-8")
            speed = asyncio.run(backlog(path, engine, db, args.redis))
            print(f"  {n:>6,} in a minute {speed:>8,.0f} requests/second")

        print("\nLive, rules + models, milliseconds from the write to the alert:")
        print(f"  {'requests/second':>15} {'alerts':>7} {'median':>8} {'99%':>8} {'worst':>8}")
        for rate in args.rates:
            ms = asyncio.run(live(path, engine, lines, rate, args.seconds, db, args.redis))
            if len(ms) == 0:
                print(f"  {rate:>15,} {0:>7}")
                continue
            print(f"  {rate:>15,} {len(ms):>7,} {np.median(ms):>8.0f} "
                  f"{np.percentile(ms, 99):>8.0f} {ms.max():>8.0f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
