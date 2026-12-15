"""
Build the training and test datasets:

    python -m ml.build_dataset [--sessions 2000] [--seed 1] [--out ../data/generated]

For each split (train, test) it:
  1. simulates traffic (ml/traffic.py) and writes a real access.log + labels.csv
  2. REPLAYS that log through the production code: parse_line ->
     extract_request_features -> WindowAggregator -> encode
  3. saves X.npy (rows x 61 float32), y.npy (1 = attack), categories.npy,
     sessions.npy (which simulated actor sent each row), rule_scores.npy
     (the rule engine's score, 0 = no match), rule_flagged.npy
     (did the rule engine flag it?), notes.npy (e.g. "sqli attempt (stealth)")
     and meta.json (feature names + schema
     fingerprint)

Step 2 is the important one. Training features come from exactly the code
that will compute live features, so they can't drift apart (train/serve
skew). The two splits use different seeds AND different attack payloads,
and no session spans both, so the test set is genuinely unseen.
"""

import argparse
import asyncio
import csv
import json
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from app.core.detection.rules import RuleEngine
from app.core.features.aggregator import WindowAggregator
from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT, encode
from app.core.features.event_store import InMemoryEventStore
from app.core.features.extractor import extract_request_features
from app.core.ingestion.parsers import parse_line
from ml.traffic import generate, write_log

DEFAULT_OUT = Path(__file__).resolve().parents[2] / "data" / "generated"

# Columns shown in the sanity check: where attacks SHOULD differ from normal.
SANITY_COLUMNS = ("attack_pattern_count", "decode_depth", "query_entropy", "error_rate_5m",
                  "req_count_1m_log", "not_found_count_5m_log", "auth_failure_count_5m_log")


@dataclass(frozen=True)
class Dataset:
    X: np.ndarray               # (rows, 61) float32, ENCODED_FEATURE_NAMES order
    y: np.ndarray               # (rows,) int8, 1 = attack
    categories: tuple[str, ...]
    rule_flagged: np.ndarray    # (rows,) bool: did the Step 2/4 rule engine flag it?
    sessions: np.ndarray        # (rows,) int: simulated session id, -1 if unknown
    notes: tuple[str, ...] = ()  # generator's note per row, e.g. "xss attempt (stealth)"
    rule_scores: np.ndarray | None = None  # (rows,) float32: rule score, 0 if no match


async def _replay(log_path: Path, labels_path: Path) -> Dataset:
    with labels_path.open(newline="", encoding="utf-8") as f:
        labels = {int(row["line"]): row for row in csv.DictReader(f)}

    aggregator = WindowAggregator(InMemoryEventStore())
    engine = RuleEngine()
    rows, y, categories, scores, sessions, notes = [], [], [], [], [], []
    with log_path.open(encoding="utf-8", errors="replace") as f:
        for line_no, line in enumerate(f, start=1):
            entry = parse_line(line)
            if entry is None:
                continue        # same as production: malformed lines are skipped
            behaviour = await aggregator.observe(entry, request_id=str(line_no))
            rows.append(encode(extract_request_features(entry), behaviour))
            y.append(labels[line_no]["label"] == "attack")
            categories.append(labels[line_no]["category"])
            sessions.append(int(labels[line_no].get("session") or -1))
            notes.append(labels[line_no].get("note") or "")
            scores.append(engine.score(entry, behaviour=behaviour).score)

    return Dataset(np.asarray(rows, dtype=np.float32).reshape(-1, len(ENCODED_FEATURE_NAMES)),
                   np.asarray(y, dtype=np.int8), tuple(categories),
                   np.asarray(scores) > 0, np.asarray(sessions, dtype=np.int32),
                   tuple(notes), np.asarray(scores, dtype=np.float32))


def build_dataset(log_path: Path, labels_path: Path) -> Dataset:
    return asyncio.run(_replay(log_path, labels_path))


def save(dataset: Dataset, folder: Path, **meta: object) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    np.save(folder / "X.npy", dataset.X)
    np.save(folder / "y.npy", dataset.y)
    np.save(folder / "categories.npy", np.asarray(dataset.categories))
    np.save(folder / "sessions.npy", dataset.sessions)
    np.save(folder / "rule_flagged.npy", dataset.rule_flagged)
    if dataset.rule_scores is not None:
        np.save(folder / "rule_scores.npy", dataset.rule_scores)
    np.save(folder / "notes.npy", np.asarray(dataset.notes))
    (folder / "meta.json").write_text(json.dumps({
        **meta,
        "rows": len(dataset.y),
        "attack_rows": int(dataset.y.sum()),
        "categories": dict(sorted(Counter(dataset.categories).items())),
        "schema_fingerprint": SCHEMA_FINGERPRINT,
        "feature_names": list(ENCODED_FEATURE_NAMES),
    }, indent=2) + "\n", encoding="utf-8")


def _report(split: str, d: Dataset) -> None:
    attack, normal = d.y == 1, d.y == 0
    caught = d.rule_flagged[attack].mean() if attack.any() else 0.0
    false_alarms = d.rule_flagged[normal].mean() if normal.any() else 0.0
    print(f"{split:<5} {len(d.y):>7} rows | {int(normal.sum()):>7} normal | "
          f"{int(attack.sum()):>6} attack ({attack.mean():.1%}) | "
          f"rules catch {caught:.1%} of attacks, flag {false_alarms:.2%} of normal")


def _sanity(d: Dataset) -> None:
    print(f"\n  {'column (train)':<28} {'normal mean':>12} {'attack mean':>12}")
    for name in SANITY_COLUMNS:
        values = d.X[:, ENCODED_FEATURE_NAMES.index(name)]
        print(f"  {name:<28} {values[d.y == 0].mean():>12.3f} {values[d.y == 1].mean():>12.3f}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.build_dataset",
                                     description="Generate traffic and build train/test datasets")
    parser.add_argument("--sessions", type=int, default=2000, help="sessions per split")
    parser.add_argument("--seed", type=int, default=1, help="train seed (test uses seed + 1)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    built = {}
    for split, seed in (("train", args.seed), ("test", args.seed + 1)):
        folder = args.out / split
        records = generate(split, sessions=args.sessions, seed=seed)
        write_log(records, folder / "access.log", folder / "labels.csv")
        built[split] = build_dataset(folder / "access.log", folder / "labels.csv")
        save(built[split], folder, split=split, seed=seed, sessions=args.sessions)
        _report(split, built[split])
    _sanity(built["train"])
    print(f"\nsaved to {args.out}  (schema {SCHEMA_FINGERPRINT})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
