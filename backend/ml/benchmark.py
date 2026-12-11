"""
How fast is inference, and does batching help?

    python -m ml.benchmark [--models backend/models] [--data ../data/generated]

Scores the same test rows with all three ONNX models at different batch
sizes and reports the cost per request. Every call into onnxruntime has a
fixed overhead (Python -> C++ -> back, input checks, thread hand-off), so
scoring one request per call pays it every time; a batch shares it.
"""

import argparse
import sys
import time
from pathlib import Path

import numpy as np

from app.core.detection.inference import load_engine
from ml.export import DEFAULT_DATA, DEFAULT_MODELS

BATCH_SIZES = (1, 10, 50, 200, 1000)


def time_per_row(predict, rows: np.ndarray, batch: int, repeat: int = 3) -> float:
    """Best-of-`repeat` microseconds per row when scoring `rows` in chunks of `batch`."""
    best = float("inf")
    for _ in range(repeat):
        start = time.perf_counter()
        for i in range(0, len(rows), batch):
            predict(rows[i:i + batch])
        best = min(best, time.perf_counter() - start)
    return best / len(rows) * 1e6


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.benchmark")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--rows", type=int, default=2000)
    args = parser.parse_args(argv)

    engine, reason = load_engine(args.models, require_gate=False)
    if engine is None:
        print(f"error: {reason}", file=sys.stderr)
        return 1
    rows = np.load(args.data / "test" / "X.npy")[:args.rows]
    engine.predict(rows[:10])                       # warm-up: first call allocates

    print(f"All three models, {len(rows)} rows:")
    print(f"  {'batch size':>10} {'µs per request':>15} {'requests / second':>18}")
    baseline = None
    for batch in BATCH_SIZES:
        us = time_per_row(engine.predict, rows, batch)
        baseline = baseline or us
        print(f"  {batch:>10} {us:>15.1f} {1e6 / us:>18,.0f}   ({baseline / us:.1f}x)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
