"""
Fit the score fusion and decide which models it uses:

    python -m ml.fusion [--data ../data/generated] [--models models]

  1. rebuild the exact validation split ml.train used (same seed and fraction)
  2. score validation and test rows with the trained models
  3. for each candidate set of inputs, 5-fold cross-validate a logistic
     regression on VALIDATION rows, folds grouped by session
  4. choose by a rule fixed before looking at any result: the smallest set
     whose cross-validated log loss is within 2% of the best. A model has to
     earn its place; "three models" isn't automatically better than two.
  5. fit the chosen set on all validation rows, save models/fusion.json
  6. report every candidate, with and without the signature override, on
     the test set. Nothing is chosen on the test set.

Why log loss: it rewards ranking AND calibrated probabilities, which is what
a fused score is for. Why validation rows: the models were trained on the
training rows, so their scores there are over-confident.

One caveat on calibration: ~22% of simulated traffic is attacks, far more
than in reality, so these probabilities are calibrated to the simulator's
attack rate. Step 11 looks at realistic rates.
"""

import argparse
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import log_loss
from sklearn.model_selection import GroupKFold

from app.core.detection.fusion import Fusion, stack_inputs
from ml.data import Split, group_split, load_split
from ml.export import native_scores
from ml.train import DEFAULT_DATA, DEFAULT_OUT, _report

CANDIDATES: dict[str, tuple[str, ...]] = {
    "rules + forest": ("random_forest", "rules"),
    "rules + forest + autoencoder": ("random_forest", "autoencoder", "rules"),
    "rules + all three": ("random_forest", "autoencoder", "isolation_forest", "rules"),
}
TOLERANCE = 0.02   # within 2% of the best cross-validated log loss counts as "as good"
FOLDS = 5


def choose(cv_losses: dict[str, float]) -> str:
    """Smallest candidate whose loss is within TOLERANCE of the best."""
    best = min(cv_losses.values())
    good = [name for name, loss in cv_losses.items() if loss <= best * (1 + TOLERANCE)]
    return min(good, key=lambda name: len(CANDIDATES.get(name, name.split(" + "))))


def _model(C: float = 1.0) -> LogisticRegression:
    return LogisticRegression(C=C, max_iter=1000)


def fit_fusion(inputs: tuple[str, ...], model_scores: dict[str, np.ndarray],
               rule_scores: np.ndarray, y: np.ndarray,
               thresholds: dict[str, float]) -> Fusion:
    X = stack_inputs(inputs, model_scores, rule_scores, thresholds)
    lr = _model().fit(X, y)
    return Fusion(inputs, tuple(float(w) for w in lr.coef_[0]), float(lr.intercept_[0]),
                  {k: v for k, v in thresholds.items() if k in inputs})


def cv_log_loss(inputs: tuple[str, ...], model_scores: dict[str, np.ndarray],
                rule_scores: np.ndarray, y: np.ndarray, sessions: np.ndarray,
                thresholds: dict[str, float]) -> float:
    X = stack_inputs(inputs, model_scores, rule_scores, thresholds)
    losses = []
    for fit_idx, held_idx in GroupKFold(n_splits=FOLDS).split(X, y, groups=sessions):
        lr = _model().fit(X[fit_idx], y[fit_idx])
        losses.append(log_loss(y[held_idx], lr.predict_proba(X[held_idx])[:, 1],
                               labels=[0, 1]))
    return float(np.mean(losses))


def _subset(split: Split, idx: np.ndarray) -> Split:
    return Split(split.X[idx], split.y[idx], split.categories[idx], split.sessions[idx],
                 split.rule_flagged[idx], split.stealth[idx], split.rule_scores[idx])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.fusion", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--models", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    metrics = json.loads((args.models / "metrics.json").read_text())
    params = metrics["params"]
    thresholds = {name: t["value"] for name, t in
                  json.loads((args.models / "thresholds.json").read_text()).items()}

    train, test = load_split(args.data / "train"), load_split(args.data / "test")
    if train.rule_scores is None or test.rule_scores is None:
        print("error: dataset has no rule_scores.npy; rebuild it: python -m ml.build_dataset",
              file=sys.stderr)
        return 2
    _, va = group_split(train.y, train.sessions, params["val_fraction"], params["seed"])
    val = _subset(train, va)
    val_scores = native_scores(args.models, val.X)
    test_scores = native_scores(args.models, test.X)

    cv = {name: cv_log_loss(inputs, val_scores, val.rule_scores, val.y, val.sessions,
                            thresholds)
          for name, inputs in CANDIDATES.items()}
    chosen = choose(cv)
    fusion = fit_fusion(CANDIDATES[chosen], val_scores, val.rule_scores, val.y, thresholds)

    print(f"validation: {len(val.y)} rows, {len(set(val.sessions))} sessions; "
          f"{FOLDS}-fold cross-validation grouped by session")
    print(f"  {'candidate':<30} {'CV log loss':>11}")
    for name, loss in cv.items():
        mark = "  <- chosen" if name == chosen else ""
        print(f"  {name:<30} {loss:>11.4f}{mark}")
    print(f"rule: smallest set within {TOLERANCE:.0%} of the best loss")
    print("weights: " + ", ".join(f"{n} {w:+.2f}" for n, w in
                                  zip(fusion.inputs, fusion.weights, strict=True))
          + f", intercept {fusion.intercept:+.2f}")

    rows: dict[str, dict] = {
        "rules alone": _report(test, test.rule_scores, 1e-9),
        "forest alone": _report(test, test_scores["random_forest"],
                                thresholds["random_forest"]),
    }
    for name, inputs in CANDIDATES.items():
        candidate = (fusion if name == chosen else
                     fit_fusion(inputs, val_scores, val.rule_scores, val.y, thresholds))
        p = candidate.probability(test_scores, test.rule_scores)
        rows[f"{name} (no override)"] = _report(test, p, 0.5)
        verdict = candidate.verdict(test_scores, test.rule_scores)
        rows[f"{name} + signature override"] = _report(test, verdict.score, 0.5)

    chosen_verdict = fusion.verdict(test_scores, test.rule_scores)
    print(f"\nTest set, {len(test.y)} rows (fused verdicts flag at score >= 0.5):")
    print(f"  {'':<54} {'precision':>9} {'recall':>7} {'PR-AUC':>7} {'false alarms':>12} "
          f"{'stealth':>8} {'rule misses':>11}")
    for name, m in rows.items():
        fa = m["fp"] / max(m["fp"] + m["tn"], 1)
        mark = " *" if name in (f"{chosen} (no override)",
                                f"{chosen} + signature override") else ""
        print(f"  {name + mark:<54} {m['precision']:>9.3f} {m['recall']:>7.3f} "
              f"{m['pr_auc']:>7.3f} {fa:>11.2%} {m['stealth_recall']:>8.1%} "
              f"{m['rule_misses_caught']:>11.1%}")
    print(f"  * chosen; the signature override set {int(chosen_verdict.overridden.sum())} "
          f"test scores")

    (args.models / "fusion.json").write_text(json.dumps({
        "chosen": chosen, "cv_log_loss": cv, "tolerance": TOLERANCE,
        "fusion": fusion.to_dict(),
        "test": {k: {m: v[m] for m in ("precision", "recall", "f1", "pr_auc",
                                       "stealth_recall", "rule_misses_caught")}
                 for k, v in rows.items()},
    }, indent=2) + "\n")
    print(f"saved {args.models / 'fusion.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
