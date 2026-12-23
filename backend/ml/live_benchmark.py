"""
How fast is the live pipeline, and how soon does an alert come out?

    python -m ml.live_benchmark [--models models] [--seconds 8]

  * backlog: simulated traffic is already in the log; requests per second
    until it's worked off
  * flood: the same, but every request comes from ONE address within a
    minute. The worst case: each request looks at that address's history
  * live: another process appends to the log at a fixed rate. One line in 20
    is an attack that carries the moment it was written, so the delay is
    measured from the write to the alert, waiting for the poll included
"""

import argparse
import asyncio
import multiprocessing
import re
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

from app.core.detection.inference import InferenceEngine, load_engine
from app.core.features.event_store import InMemoryEventStore
from app.core.ingestion.tailer import LogTailer
from app.pipeline import Alert, Pipeline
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


async def backlog(path: Path, engine: InferenceEngine | None) -> float:
    pipeline = Pipeline(LogTailer(path, from_start=True), InMemoryEventStore(),
                        lambda alert: None, engine)
    start = time.perf_counter()
    stats = await pipeline.run(until_caught_up=True)
    return stats.lines / (time.perf_counter() - start)


async def live(path: Path, engine: InferenceEngine | None, lines: list[str], rate: int,
               seconds: float) -> np.ndarray:
    path.write_text("")
    delays: list[float] = []

    def on_alert(alert: Alert) -> None:
        if (match := _WRITTEN.search(alert.entry.query_string)) is not None:
            delays.append((time.time_ns() - int(match[1])) / 1e6)

    pipeline = Pipeline(LogTailer(path), InMemoryEventStore(), on_alert, engine)
    task = asyncio.create_task(pipeline.run())
    writer = multiprocessing.Process(target=_write, args=(path, lines, rate, seconds))
    writer.start()
    while writer.is_alive():
        await asyncio.sleep(0.1)
    await asyncio.sleep(1)
    pipeline.stop()
    await task
    return np.asarray(delays)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.live_benchmark")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--seconds", type=float, default=8, help="per rate")
    parser.add_argument("--sessions", type=int, default=600, help="simulated visitors")
    parser.add_argument("--rates", type=int, nargs="+", default=RATES)
    args = parser.parse_args(argv)

    engine, reason = load_engine(args.models)
    if engine is None:
        print(f"error: {reason}", file=sys.stderr)
        return 1
    lines = [r.line for r in generate("test", args.sessions)]

    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "access.log"
        path.write_text("".join(text + "\n" for text in lines), encoding="utf-8")
        print(f"Backlog of {len(lines):,} simulated requests:")
        for name, e in (("rules only", None), ("rules + models", engine)):
            print(f"  {name:<16}{asyncio.run(backlog(path, e)):>8,.0f} requests/second")

        print("\nFlood from one address, rules + models:")
        for n in FLOODS:
            path.write_text("".join(text + "\n" for text in _flood(n)), encoding="utf-8")
            print(f"  {n:>6,} in a minute {asyncio.run(backlog(path, engine)):>8,.0f} "
                  "requests/second")

        print("\nLive, rules + models, milliseconds from the write to the alert:")
        print(f"  {'requests/second':>15} {'alerts':>7} {'median':>8} {'99%':>8} {'worst':>8}")
        for rate in args.rates:
            ms = asyncio.run(live(path, engine, lines, rate, args.seconds))
            if len(ms) == 0:
                print(f"  {rate:>15,} {0:>7}")
                continue
            print(f"  {rate:>15,} {len(ms):>7,} {np.median(ms):>8.0f} "
                  f"{np.percentile(ms, 99):>8.0f} {ms.max():>8.0f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
