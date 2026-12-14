"""
Train and evaluate the three models:

    python -m ml.train [--data ../data/generated] [--out models] [--epochs 40]

  1. load train/ and test/ (refusing a dataset built for another feature layout)
  2. split train/ into train + validation BY SESSION
  3. fit the robust scaler on the training rows only
  4. train the random forest (all rows), isolation forest and autoencoder
     (normal rows only)
  5. choose every threshold on VALIDATION data:
       random forest     best F1
       isolation forest  99.5th percentile of normal validation scores
       autoencoder       99.5th percentile of normal validation errors
     (the last two accept ~0.5% false alarms on normal traffic by design)
  6. report on test/: separate simulations with attack payloads never seen
     in training, including evasions the rules miss
  7. apply the quality gate, save artefacts and append a run record

The test set is used exactly once, at the end, for reporting. Nothing is
chosen on it.
"""

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import torch

from app.core.features.encoder import (
    ENCODED_FEATURE_NAMES,
    RULE_DERIVED_FEATURES,
    SCHEMA_FINGERPRINT,
)
from ml.autoencoder import reconstruction_error, train_autoencoder
from ml.data import Split, group_split, load_split
from ml.forests import isolation_score, train_isolation_forest, train_random_forest
from ml.metrics import best_f1_threshold, evaluate
from ml.scaling import RobustScaler

DEFAULT_DATA = Path(__file__).resolve().parents[2] / "data" / "generated"
DEFAULT_OUT = Path(__file__).resolve().parents[1] / "models"
NOVELTY_PERCENTILE = 99.5

# A retrain that does worse than this must not replace a working model.
# Applied to the random forest on the held-out test set. Stealth recall is
# in the gate because the first model scored F1 0.999 while catching only
# 68% of attackers who browse normally: it had learned "noisy session =
# attack" instead of recognising malicious requests.
GATE = {"min_f1": 0.80, "min_pr_auc": 0.85, "min_stealth_recall": 0.80}

MODELS = ("random_forest", "isolation_forest", "autoencoder")

# Which encoded columns each model reads (all of them unless listed here).
# Saved with the models and carried into the ONNX manifest.
MODEL_INPUTS: dict[str, list[str]] = {
    "random_forest": [n for n in ENCODED_FEATURE_NAMES if n not in RULE_DERIVED_FEATURES],
    "isolation_forest": list(ENCODED_FEATURE_NAMES),
    "autoencoder": list(ENCODED_FEATURE_NAMES),
}
_RF_COLUMNS = [ENCODED_FEATURE_NAMES.index(n) for n in MODEL_INPUTS["random_forest"]]


def _report(split: Split, scores: np.ndarray, threshold: float) -> dict:
    """Metrics, plus the two numbers that say what the model ADDS."""
    result = evaluate(split.y, scores, threshold).to_dict()
    flagged = scores >= threshold
    missed_by_rules = (split.y == 1) & ~split.rule_flagged
    result["rule_misses"] = int(missed_by_rules.sum())
    result["rule_misses_caught"] = (float(flagged[missed_by_rules].mean())
                                    if missed_by_rules.any() else float("nan"))
    result["stealth_recall"] = (float(flagged[split.stealth].mean())
                                if split.stealth.any() else float("nan"))
    result["recall_by_category"] = {
        str(c): float(flagged[split.categories == c].mean())
        for c in sorted(set(split.categories[split.y == 1]))
    }
    result["flag_rate_by_normal_category"] = {
        str(c): float(flagged[(split.categories == c) & (split.y == 0)].mean())
        for c in sorted(set(split.categories[split.y == 0]))
    }
    return result


def _print_table(title: str, rows: dict[str, dict]) -> None:
    print(f"\n{title}")
    print(f"  {'model':<18} {'precision':>9} {'recall':>7} {'F1':>6} {'PR-AUC':>7} "
          f"{'false alarms':>12} {'stealth':>8} {'rule misses caught':>19}")
    for name, m in rows.items():
        fa = m["fp"] / max(m["fp"] + m["tn"], 1)
        caught = m.get("rule_misses_caught", float("nan"))
        print(f"  {name:<18} {m['precision']:>9.3f} {m['recall']:>7.3f} {m['f1']:>6.3f} "
              f"{m['pr_auc']:>7.3f} {fa:>12.2%} {m['stealth_recall']:>8.1%} "
              f"{'' if caught != caught else f'{caught:.1%} of {m['rule_misses']}':>19}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m ml.train",
                                     description="Train and evaluate the detection models")
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--epochs", type=int, default=40)
    parser.add_argument("--trees", type=int, default=200)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--val-fraction", type=float, default=0.15)
    args = parser.parse_args(argv)
    params = {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()}

    train, test = load_split(args.data / "train"), load_split(args.data / "test")
    tr, va = group_split(train.y, train.sessions, args.val_fraction, args.seed)
    val = Split(train.X[va], train.y[va], train.categories[va], train.sessions[va],
                train.rule_flagged[va], train.stealth[va])
    print(f"train {len(tr)} rows | validation {len(va)} rows "
          f"({len(set(train.sessions[va]))} whole sessions) | test {len(test.y)} rows")

    scaler = RobustScaler.fit(train.X[tr])
    X_tr, y_tr = scaler.transform(train.X[tr]), train.y[tr]
    X_va, X_te = scaler.transform(val.X), scaler.transform(test.X)
    normal_tr, normal_va = X_tr[y_tr == 0], X_va[val.y == 0]

    print("training random forest ...")
    rf = train_random_forest(X_tr[:, _RF_COLUMNS], y_tr, args.seed, args.trees)
    print("training isolation forest (normal traffic only) ...")
    iso = train_isolation_forest(normal_tr, args.seed, args.trees)
    print("training autoencoder (normal traffic only) ...")
    ae, history = train_autoencoder(normal_tr, normal_va, epochs=args.epochs, seed=args.seed)
    print(f"  best epoch {history['best_epoch'] + 1} of {len(history['val_loss'])}, "
          f"val loss {min(history['val_loss']):.4f}")

    score = {
        "random_forest": lambda X: rf.predict_proba(X[:, _RF_COLUMNS])[:, 1],
        "isolation_forest": lambda X: isolation_score(iso, X),
        "autoencoder": lambda X: reconstruction_error(ae, X),
    }
    val_scores = {name: score[name](X_va) for name in MODELS}
    thresholds: dict[str, dict] = {
        "random_forest": {"value": best_f1_threshold(val.y, val_scores["random_forest"]),
                          "chosen_by": "best F1 on validation"},
    }
    for name in ("isolation_forest", "autoencoder"):
        normal = val_scores[name][val.y == 0]
        t = float(np.percentile(normal, NOVELTY_PERCENTILE))
        thresholds[name] = {"value": t, "percentile": NOVELTY_PERCENTILE,
                            "chosen_by": "percentile of normal validation traffic",
                            "val_normal_above": float((normal >= t).mean())}

    test_scores = {name: score[name](X_te) for name in MODELS}
    results = {
        "validation": {n: _report(val, val_scores[n], thresholds[n]["value"]) for n in MODELS},
        "test": {n: _report(test, test_scores[n], thresholds[n]["value"]) for n in MODELS},
    }
    results["test"]["rules (baseline)"] = _report(test, test.rule_flagged.astype(float), 0.5)
    combined = np.maximum(test.rule_flagged.astype(float),
                          (test_scores["random_forest"]
                           >= thresholds["random_forest"]["value"]).astype(float))
    results["test"]["rules + forest"] = _report(test, combined, 0.5)

    rf_test = results["test"]["random_forest"]
    gate = {**GATE, "model": "random_forest", "f1": rf_test["f1"], "pr_auc": rf_test["pr_auc"],
            "stealth_recall": rf_test["stealth_recall"],
            "passed": (rf_test["f1"] >= GATE["min_f1"]
                       and rf_test["pr_auc"] >= GATE["min_pr_auc"]
                       and rf_test["stealth_recall"] >= GATE["min_stealth_recall"])}

    importance = sorted(zip(MODEL_INPUTS["random_forest"], rf.feature_importances_.tolist(),
                            strict=True),
                        key=lambda item: -item[1])[:10]

    # ---- save -----------------------------------------------------------------------
    args.out.mkdir(parents=True, exist_ok=True)
    joblib.dump(rf, args.out / "random_forest.joblib")
    joblib.dump(iso, args.out / "isolation_forest.joblib")
    torch.save({"config": ae.config, "state_dict": ae.state_dict()}, args.out / "autoencoder.pt")
    (args.out / "scaler.json").write_text(json.dumps(scaler.to_dict()) + "\n")
    (args.out / "thresholds.json").write_text(json.dumps(thresholds, indent=2) + "\n")
    record = {
        "trained_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "schema_fingerprint": SCHEMA_FINGERPRINT,
        "feature_names": list(ENCODED_FEATURE_NAMES),
        "model_inputs": MODEL_INPUTS,
        "params": params,
        "rows": {"train": len(tr), "validation": len(va), "test": len(test.y),
                 "train_categories": dict(Counter(map(str, train.categories[tr])))},
        "autoencoder_history": history,
        "feature_importance_top10": importance,
        "gate": gate,
        **results,
    }
    (args.out / "metrics.json").write_text(json.dumps(record, indent=2) + "\n")
    summary = {"trained_at": record["trained_at"], "params": params, "gate": gate,
               "test": {n: {k: results["test"][n][k] for k in ("precision", "recall", "f1",
                                                              "pr_auc", "stealth_recall",
                                                              "rule_misses_caught")}
                        for n in results["test"]}}
    with (args.out / "runs.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(summary) + "\n")

    # ---- report ---------------------------------------------------------------------
    _print_table("Validation (same payloads as training, unseen sessions):",
                 results["validation"])
    _print_table("Test (unseen sessions AND unseen attack payloads):", results["test"])
    print("\nRecall by attack type on test:")
    for name in MODELS:
        recall = results["test"][name]["recall_by_category"]
        print(f"  {name:<18} " + "  ".join(f"{c} {v:.0%}" for c, v in recall.items()))
    print("\nTop random forest features:")
    for name, weight in importance[:6]:
        print(f"  {name:<28} {weight:.3f}")
    verdict = "PASSED" if gate["passed"] else "FAILED (models saved but must not be deployed)"
    print(f"\nQuality gate (random forest on test: F1 >= {GATE['min_f1']}, "
          f"PR-AUC >= {GATE['min_pr_auc']}, stealth recall >= {GATE['min_stealth_recall']}): "
          f"{verdict}")
    print(f"artefacts in {args.out}")
    return 0 if gate["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
