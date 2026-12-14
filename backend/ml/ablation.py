"""
The circularity experiment: do the models just repeat the rules?

    python -m ml.ablation [--data ../data/generated] [--out ablation.json]

Three model inputs are the rules' own answers:

    attack_pattern_count  how many attack-pattern families match the URI
    has_header_attack     a Log4Shell payload in the User-Agent or Referer
    is_known_scanner      a scanner tool's User-Agent

If the models depend on them, "ML catches what the rules catch" is partly
circular. This retrains the random forest and the autoencoder twice, with
and without those columns, using exactly the training procedure of
ml.train (session-grouped validation, scaler on training rows, thresholds
on validation), and reports both on the test set.

What matters most is "rule misses caught": the attacks the rules miss.
Rule-derived columns are zero on those rows anyway, so if that number
holds up without them, the models' added value doesn't come from the rules.

Both variants train their own forest on the columns given, so this keeps
measuring the comparison even though ml.train now drops the columns for the
forest (the result of running this).
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np

from app.core.features.encoder import ENCODED_FEATURE_NAMES, RULE_DERIVED_FEATURES
from ml.autoencoder import reconstruction_error, train_autoencoder
from ml.data import Split, group_split, load_split
from ml.forests import train_random_forest
from ml.metrics import best_f1_threshold
from ml.scaling import RobustScaler
from ml.train import DEFAULT_DATA, NOVELTY_PERCENTILE, _report

RULE_DERIVED = RULE_DERIVED_FEATURES
VARIANTS = ("with_rule_columns", "without_rule_columns")


def drop_columns(X: np.ndarray, names: tuple[str, ...] | list[str],
                 drop: tuple[str, ...]) -> tuple[np.ndarray, list[str]]:
    """Remove the named columns. Returns the smaller matrix and its column names."""
    unknown = set(drop) - set(names)
    if unknown:
        raise ValueError(f"unknown columns: {sorted(unknown)}")
    keep = [i for i, name in enumerate(names) if name not in drop]
    return X[:, keep], [names[i] for i in keep]


def _train_and_report(train: Split, test: Split, tr: np.ndarray, va: np.ndarray,
                      seed: int, trees: int, epochs: int) -> dict[str, dict]:
    """Train both models on train.X as given; report each on the test set."""
    scaler = RobustScaler.fit(train.X[tr])
    X_tr, y_tr = scaler.transform(train.X[tr]), train.y[tr]
    X_va, y_va = scaler.transform(train.X[va]), train.y[va]
    X_te = scaler.transform(test.X)

    rf = train_random_forest(X_tr, y_tr, seed, trees)
    rf_threshold = best_f1_threshold(y_va, rf.predict_proba(X_va)[:, 1])

    ae, _ = train_autoencoder(X_tr[y_tr == 0], X_va[y_va == 0], epochs=epochs, seed=seed)
    ae_threshold = float(np.percentile(reconstruction_error(ae, X_va[y_va == 0]),
                                       NOVELTY_PERCENTILE))
    return {
        "random_forest": _report(test, rf.predict_proba(X_te)[:, 1], rf_threshold),
        "autoencoder": _report(test, reconstruction_error(ae, X_te), ae_threshold),
    }


def _without(split: Split, drop: tuple[str, ...]) -> Split:
    X, _ = drop_columns(split.X, ENCODED_FEATURE_NAMES, drop)
    return Split(X, split.y, split.categories, split.sessions, split.rule_flagged,
                 split.stealth)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.ablation", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=None, help="write the report as JSON")
    parser.add_argument("--epochs", type=int, default=40)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--val-fraction", type=float, default=0.15)
    args = parser.parse_args(argv)

    train, test = load_split(args.data / "train"), load_split(args.data / "test")
    tr, va = group_split(train.y, train.sessions, args.val_fraction, args.seed)

    runs = {}
    for variant, (trn, tst) in {
        "with_rule_columns": (train, test),
        "without_rule_columns": (_without(train, RULE_DERIVED), _without(test, RULE_DERIVED)),
    }.items():
        print(f"training {variant.replace('_', ' ')} ({trn.X.shape[1]} columns) ...")
        runs[variant] = _train_and_report(trn, tst, tr, va, args.seed, args.trees, args.epochs)

    report: dict = {"dropped": list(RULE_DERIVED), "test_rows": len(test.y)}
    print(f"\nTest set, {len(test.y)} rows. Dropped: {', '.join(RULE_DERIVED)}")
    print(f"  {'model':<14} {'variant':<22} {'precision':>9} {'recall':>7} {'PR-AUC':>7} "
          f"{'false alarms':>12} {'stealth':>8} {'rule misses caught':>19}")
    for model in ("random_forest", "autoencoder"):
        report[model] = {}
        for variant in VARIANTS:
            m = runs[variant][model]
            m["false_alarm_rate"] = m["fp"] / max(m["fp"] + m["tn"], 1)
            report[model][variant] = m
            print(f"  {model:<14} {variant.replace('_', ' '):<22} {m['precision']:>9.3f} "
                  f"{m['recall']:>7.3f} {m['pr_auc']:>7.3f} "
                  f"{m['false_alarm_rate']:>12.2%} {m['stealth_recall']:>8.1%} "
                  f"{m['rule_misses_caught']:>19.1%}")

    if args.out:
        args.out.write_text(json.dumps(report, indent=2))
        print(f"\nreport written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
