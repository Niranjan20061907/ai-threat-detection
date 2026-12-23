"""
Evaluation metrics for a rare positive class.

Accuracy is reported only to show why it's useless here: when 1% of
traffic is attacks, "always normal" is 99% accurate. What matters:
  precision  of the requests we flag, how many really are attacks
             (low precision = analysts drown in false alarms)
  recall     of the real attacks, how many we flag
  F1         one number balancing the two, at a chosen threshold
  PR-AUC     average precision over ALL thresholds: how well the scores
             rank attacks above normal traffic, independent of threshold
"""

from dataclasses import asdict, dataclass

import numpy as np
from sklearn.metrics import average_precision_score, precision_recall_curve


@dataclass(frozen=True)
class Metrics:
    threshold: float
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    accuracy: float
    pr_auc: float

    def to_dict(self) -> dict[str, float]:
        return asdict(self)


def evaluate(y: np.ndarray, scores: np.ndarray, threshold: float) -> Metrics:
    """Flag a row when its score >= threshold."""
    y = np.asarray(y).astype(bool)
    flagged = np.asarray(scores) >= threshold
    tp, fp = int((flagged & y).sum()), int((flagged & ~y).sum())
    fn, tn = int((~flagged & y).sum()), int((~flagged & ~y).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    pr_auc = (float(average_precision_score(y, scores)) if 0 < y.sum() < len(y)
              else float("nan"))
    return Metrics(float(threshold), tp, fp, fn, tn, precision, recall, f1,
                   (tp + tn) / len(y), pr_auc)


_SAME_SCORE = 1e-9   # scores closer than this differ only by rounding


def best_f1_threshold(y: np.ndarray, scores: np.ndarray) -> float:
    """
    The score cut-off with the best F1. Call it on VALIDATION data only:
    choosing a threshold on the test set is tuning on the exam answers.

    The result lies halfway between the best cut-off and the next lower score,
    never ON a score. A forest adds up its trees across threads, so the same
    row can differ in the last bit from call to call, and rows sitting exactly
    on the threshold would flip between normal and attack.
    """
    scores = np.asarray(scores, dtype=np.float64)
    precision, recall, thresholds = precision_recall_curve(y, scores)
    p, r = precision[:-1], recall[:-1]
    f1 = np.divide(2 * p * r, p + r, out=np.zeros_like(p), where=(p + r) > 0)
    chosen = float(thresholds[int(np.argmax(f1))])
    below = scores[scores < chosen - _SAME_SCORE]
    return (chosen + float(below.max())) / 2 if len(below) else chosen - _SAME_SCORE
