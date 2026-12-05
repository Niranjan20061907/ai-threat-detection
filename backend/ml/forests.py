"""
The two tree models.

Random forest (supervised): learns "attack vs normal" from labels. Strong
on the kinds of attack it was shown, and it explains itself through
feature importance. Weakness: it can only recognise what it was taught.

Isolation forest (unsupervised): trained on NORMAL traffic only. It builds
random trees that split on random values; unusual rows get isolated after
only a few splits. Short average path = anomaly. It needs no attack labels,
so it can flag novel traffic, at the cost of more false alarms (unusual is
not the same as malicious).
"""

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier


def train_random_forest(X: np.ndarray, y: np.ndarray, seed: int = 0,
                        n_estimators: int = 200) -> RandomForestClassifier:
    # class_weight="balanced": an error on the rare class costs more, so the
    # model can't win by mostly answering "normal". We use this INSTEAD of
    # oversampling (SMOTE); using both would correct the imbalance twice.
    return RandomForestClassifier(
        n_estimators=n_estimators,
        min_samples_leaf=2,          # no leaf for a single row: less memorising
        class_weight="balanced",
        n_jobs=-1,
        random_state=seed,
    ).fit(X, y)


def train_isolation_forest(X_normal: np.ndarray, seed: int = 0,
                           n_estimators: int = 200) -> IsolationForest:
    return IsolationForest(
        n_estimators=n_estimators,
        max_samples=256,             # the original paper's default: small samples isolate better
        n_jobs=-1,
        random_state=seed,
    ).fit(X_normal)


def isolation_score(model: IsolationForest, X: np.ndarray) -> np.ndarray:
    """Higher = more unusual. (sklearn's score_samples is the opposite.)"""
    return -model.score_samples(X)
