"""
Score fusion: the rule score and the model scores -> one verdict per request.

The scores can't simply be averaged: the random forest gives a probability,
the autoencoder a reconstruction error, the isolation forest an isolation
score, each with its own threshold. So each is first put on one scale,
"how far past its own threshold, in log-odds-like units":

    random_forest     logit(p) - logit(threshold)
    autoencoder       log(error / threshold)
    isolation_forest  log(score / threshold)
    rules             the rule score as is (0 = no match)

Every model AT its threshold maps to 0. A logistic regression fitted on
VALIDATION data (ml/fusion.py) weights these into a probability of attack.
Validation, not training rows: on rows a model was trained on, its scores
are over-confident, and the weights would learn to trust it too much.

Then the signature override: if a critical rule matched (score >= 0.85:
SQL injection, command injection, Log4Shell), the final score is at least
that rule score. The models can raise a confirmed signature, never lower it.

numpy only: this runs in the service, where scikit-learn isn't installed.
"""

from dataclasses import dataclass

import numpy as np

from app.core.detection.severity import MEDIUM_THRESHOLD, Severity, classify_severity

CRITICAL_RULE_SCORE = 0.85
KNOWN_INPUTS = ("random_forest", "autoencoder", "isolation_forest", "rules")
_EPS = 1e-6
_BELOW_ALERT = MEDIUM_THRESHOLD - 0.01


def _logit(p: np.ndarray) -> np.ndarray:
    p = np.clip(p, _EPS, 1 - _EPS)
    return np.log(p / (1 - p))


def stack_inputs(inputs: tuple[str, ...], model_scores: dict[str, np.ndarray],
                 rule_scores: np.ndarray, thresholds: dict[str, float]) -> np.ndarray:
    """(rows, len(inputs)) matrix of scores on the common scale."""
    columns = []
    for name in inputs:
        if name == "rules":
            columns.append(np.asarray(rule_scores, dtype=np.float64))
        elif name == "random_forest":
            p = np.asarray(model_scores[name], dtype=np.float64)
            columns.append(_logit(p) - _logit(np.asarray(thresholds[name])))
        else:
            s = np.asarray(model_scores[name], dtype=np.float64)
            columns.append(np.log(np.maximum(s, _EPS) / thresholds[name]))
    return np.column_stack(columns)


@dataclass(frozen=True)
class FusedVerdict:
    score: np.ndarray           # final score per row, 0..1
    overridden: np.ndarray      # True where a critical signature set the score
    severity: tuple[Severity, ...]


@dataclass(frozen=True)
class Fusion:
    inputs: tuple[str, ...]
    weights: tuple[float, ...]
    intercept: float
    thresholds: dict[str, float]  # model thresholds, for the common scale

    def __post_init__(self) -> None:
        unknown = set(self.inputs) - set(KNOWN_INPUTS)
        if unknown:
            raise ValueError(f"unknown fusion inputs: {sorted(unknown)}")
        if len(self.weights) != len(self.inputs):
            raise ValueError("one weight per input")

    def probability(self, model_scores: dict[str, np.ndarray],
                    rule_scores: np.ndarray) -> np.ndarray:
        X = stack_inputs(self.inputs, model_scores, rule_scores, self.thresholds)
        z = X @ np.asarray(self.weights) + self.intercept
        return 1.0 / (1.0 + np.exp(-z))

    def verdict(self, model_scores: dict[str, np.ndarray],
                rule_scores: np.ndarray, models_alert_alone: bool = True) -> FusedVerdict:
        """
        models_alert_alone=False is for a site the forest wasn't trained on:
        it can still raise a request some rule flagged, but where no rule
        fired the score stays below the alert line.
        """
        rule_scores = np.asarray(rule_scores, dtype=np.float64)
        p = self.probability(model_scores, rule_scores)
        if not models_alert_alone:
            p = np.where(rule_scores > 0, p, np.minimum(p, _BELOW_ALERT))
        critical = rule_scores >= CRITICAL_RULE_SCORE
        overridden = critical & (rule_scores > p)
        score = np.where(overridden, rule_scores, p)
        return FusedVerdict(score, overridden,
                            tuple(classify_severity(float(s)) for s in score))

    def to_dict(self) -> dict:
        return {"inputs": list(self.inputs), "weights": list(self.weights),
                "intercept": self.intercept, "thresholds": dict(self.thresholds),
                "critical_rule_score": CRITICAL_RULE_SCORE}

    @classmethod
    def from_dict(cls, d: dict) -> "Fusion":
        return cls(tuple(d["inputs"]), tuple(float(w) for w in d["weights"]),
                   float(d["intercept"]), {k: float(v) for k, v in d["thresholds"].items()})
