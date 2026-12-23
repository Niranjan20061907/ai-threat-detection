"""
The stealth probe and the rule-column ablation, repeated over several seeds.

    python -m ml.probe [--seeds 10]

Three random forests, trained on the same session splits:

  no stealth in training   what a first simulator would produce: every
                           attacker is noisy
  stealth in training      attackers who browse normally and slip in payloads
                           are part of the training data (the model that ships)
  stealth + rule columns   the same, plus the rules' own answers as inputs

Each is scored on two views of the same test set: the ORDINARY one, with the
stealth sessions left out, which is all an evaluation without a probe would
report, and the PROBE, the payload requests of the stealth attackers only.
A shortcut shows up as a high ordinary score and a low probe score.

The seed changes the forest and the validation split that sets its threshold.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from app.core.features.encoder import ENCODED_FEATURE_NAMES, RULE_DERIVED_FEATURES
from ml.data import Split, group_split, load_split
from ml.forests import train_random_forest
from ml.metrics import best_f1_threshold
from ml.train import DEFAULT_DATA

DEFAULT_OUT = Path(__file__).resolve().parents[1] / "models" / "probe.json"
ALL = list(range(len(ENCODED_FEATURE_NAMES)))
NO_RULES = [i for i in ALL if ENCODED_FEATURE_NAMES[i] not in RULE_DERIVED_FEATURES]
# name -> (train on stealth sessions?, columns)
ARMS = {"no stealth in training": (False, NO_RULES),
        "stealth in training": (True, NO_RULES),
        "stealth + rule columns": (True, ALL)}
MEASURES = ("ordinary_f1", "false_alarms", "stealth_recall", "rule_misses_caught")


def stealth_sessions(split: Split) -> np.ndarray:
    """Every row of a session that contains a stealth payload."""
    return np.isin(split.sessions, np.unique(split.sessions[split.stealth]))


def _f1(y: np.ndarray, flagged: np.ndarray) -> float:
    tp = int((flagged & (y == 1)).sum())
    wrong = int((flagged != (y == 1)).sum())
    return 2 * tp / max(2 * tp + wrong, 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.probe", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seeds", type=int, default=10)
    parser.add_argument("--trees", type=int, default=200)
    args = parser.parse_args(argv)

    train, test = load_split(args.data / "train"), load_split(args.data / "test")
    train_stealth, ordinary = stealth_sessions(train), ~stealth_sessions(test)
    missed = (test.y == 1) & ~test.rule_flagged
    print(f"test: {int(ordinary.sum()):,} ordinary rows, {int(test.stealth.sum()):,} stealth "
          f"payloads, {int(missed.sum()):,} attacks no rule flags")

    runs: dict[str, list[dict]] = {}
    for arm, (use_stealth, columns) in ARMS.items():
        runs[arm] = []
        for seed in range(args.seeds):
            tr, va = group_split(train.y, train.sessions, 0.15, seed)
            if not use_stealth:
                tr, va = tr[~train_stealth[tr]], va[~train_stealth[va]]
            model = train_random_forest(train.X[tr][:, columns], train.y[tr], seed, args.trees)
            threshold = best_f1_threshold(
                train.y[va], model.predict_proba(train.X[va][:, columns])[:, 1])
            flagged = model.predict_proba(test.X[:, columns])[:, 1] >= threshold
            runs[arm].append({
                "seed": seed,
                "ordinary_f1": _f1(test.y[ordinary], flagged[ordinary]),
                "false_alarms": float(flagged[test.y == 0].mean()),
                "stealth_recall": float(flagged[test.stealth].mean()),
                "rule_misses_caught": float(flagged[missed].mean())})

    print(f"\n{'median [min - max] over ' + str(args.seeds) + ' seeds':<34}"
          f"{'F1, ordinary test':>24}{'false alarms':>24}{'stealth caught':>24}"
          f"{'rule misses caught':>24}")
    for arm, rows in runs.items():
        cells = []
        for key in MEASURES:
            v = [r[key] for r in rows]
            f = ".3f" if key == "ordinary_f1" else ".2%" if key == "false_alarms" else ".1%"
            cells.append(f"{np.median(v):{f}} [{min(v):{f}} - {max(v):{f}}]")
        print(f"{arm:<34}" + "".join(f"{c:>24}" for c in cells))
    base, extra = runs["stealth in training"], runs["stealth + rule columns"]
    better = sum(b["rule_misses_caught"] > e["rule_misses_caught"]
                 for b, e in zip(base, extra, strict=True))
    print(f"\nWithout the rule columns the forest catches more rule misses on "
          f"{better} of {args.seeds} seeds")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"runs": runs}, indent=2) + "\n")
    print(f"saved {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
