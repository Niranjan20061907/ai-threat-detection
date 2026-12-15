"""
Loading a built dataset split, and splitting it without leaks.

Why split by SESSION and not by row? Rows from one session share their
per-IP window features (same request counts, same error rate, same
timing). If a scanner's rows land on both sides of a random row split, the
model is tested on rows it has effectively already seen, and the score is
inflated. So whole sessions go to one side, the way unseen attackers would
arrive in production.
"""

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT


@dataclass(frozen=True)
class Split:
    X: np.ndarray             # (rows, 61) float32
    y: np.ndarray             # (rows,) 1 = attack
    categories: np.ndarray    # (rows,) str
    sessions: np.ndarray      # (rows,) int
    rule_flagged: np.ndarray  # (rows,) bool
    # (rows,) bool: a payload from an attacker who otherwise browses normally
    stealth: np.ndarray
    rule_scores: np.ndarray | None = None  # (rows,) float, 0 = no rule matched


def load_split(folder: Path) -> Split:
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    if (meta["schema_fingerprint"] != SCHEMA_FINGERPRINT
            or meta["feature_names"] != list(ENCODED_FEATURE_NAMES)):
        raise ValueError(f"{folder} was built with feature layout fingerprint "
                         f"{meta['schema_fingerprint']}, but the code now uses "
                         f"{SCHEMA_FINGERPRINT}. Rebuild it: python -m ml.build_dataset")
    load = lambda name: np.load(folder / f"{name}.npy")  # noqa: E731
    stealth = np.char.endswith(load("notes").astype(str), "(stealth)")
    scores = load("rule_scores") if (folder / "rule_scores.npy").is_file() else None
    return Split(load("X"), load("y"), load("categories"), load("sessions"),
                 load("rule_flagged"), stealth, scores)


def group_split(y: np.ndarray, sessions: np.ndarray, val_fraction: float = 0.15,
                seed: int = 0) -> tuple[np.ndarray, np.ndarray]:
    """
    Row indices (train, val). Whole sessions go to one side, and attack
    sessions and normal sessions are split separately so both sides get
    the same share of each (stratified by session).
    """
    rng = np.random.default_rng(seed)
    attack_sessions = np.unique(sessions[y == 1])
    normal_sessions = np.setdiff1d(np.unique(sessions), attack_sessions)
    val: list[np.ndarray] = []
    for group in (attack_sessions, normal_sessions):
        shuffled = rng.permutation(group)
        val.append(shuffled[:max(1, round(len(group) * val_fraction))])
    in_val = np.isin(sessions, np.concatenate(val))
    return np.flatnonzero(~in_val), np.flatnonzero(in_val)
