"""
Tests for score fusion (Step 10): rules + models -> one verdict.

The three model scores live on different scales (a probability, two
reconstruction/isolation scores with their own thresholds), so they can't
just be averaged. Each is turned into a comparable "how far past its own
threshold" number, and a small logistic regression, fitted on validation
data, combines them into a probability of attack. A confirmed critical
signature can never be lowered by the models.
"""

import math

import numpy as np
import pytest

from app.core.detection.fusion import CRITICAL_RULE_SCORE, Fusion, stack_inputs
from app.core.detection.severity import Severity

THRESHOLDS = {"random_forest": 0.5, "autoencoder": 0.2, "isolation_forest": 0.6}


def scores(rf=0.5, ae=0.2, iso=0.6):
    return {"random_forest": np.array([rf]), "autoencoder": np.array([ae]),
            "isolation_forest": np.array([iso])}


# ---- putting every score on one scale ---------------------------------------

def test_every_model_at_its_threshold_maps_to_zero():
    X = stack_inputs(("random_forest", "autoencoder", "isolation_forest"),
                     scores(), np.array([0.0]), THRESHOLDS)
    assert np.allclose(X, 0.0)


def test_scores_above_the_threshold_are_positive_and_below_negative():
    names = ("random_forest", "autoencoder", "isolation_forest")
    high = stack_inputs(names, scores(0.9, 2.0, 0.9), np.array([0.0]), THRESHOLDS)
    low = stack_inputs(names, scores(0.1, 0.02, 0.3), np.array([0.0]), THRESHOLDS)
    assert (high > 0).all() and (low < 0).all()


def test_extreme_scores_stay_finite():
    names = ("random_forest", "autoencoder", "isolation_forest")
    X = stack_inputs(names, scores(1.0, 0.0, 0.0), np.array([0.0]), THRESHOLDS)
    assert np.isfinite(X).all()


def test_rule_score_is_used_as_is():
    X = stack_inputs(("rules",), {}, np.array([0.85]), THRESHOLDS)
    assert X.tolist() == [[0.85]]


# ---- the fused probability ---------------------------------------------------

FUSION = Fusion(inputs=("random_forest", "rules"), weights=(2.0, 3.0), intercept=-1.0,
                thresholds=THRESHOLDS)


def test_probability_is_the_logistic_of_the_weighted_sum():
    p = FUSION.probability(scores(rf=0.5), np.array([0.0]))
    assert p[0] == pytest.approx(1 / (1 + math.exp(1.0)))     # 2*0 + 3*0 - 1


def test_critical_signature_wins_when_the_models_disagree():
    result = FUSION.verdict(scores(rf=0.01), np.array([0.95]))
    assert result.score[0] == pytest.approx(0.95)
    assert result.overridden[0]


def test_models_can_still_raise_a_critical_signature():
    result = FUSION.verdict(scores(rf=0.9999), np.array([0.95]))
    assert result.score[0] > 0.95 and not result.overridden[0]


def test_non_critical_rule_is_not_an_override():
    assert CRITICAL_RULE_SCORE > 0.60
    result = FUSION.verdict(scores(rf=0.01), np.array([0.60]))
    p = FUSION.probability(scores(rf=0.01), np.array([0.60]))[0]
    assert result.score[0] == pytest.approx(p) and not result.overridden[0]


def test_verdict_has_a_severity_per_row():
    result = FUSION.verdict(
        {"random_forest": np.array([0.999, 0.001])}, np.array([0.0, 0.0]))
    assert result.severity == (Severity.HIGH, Severity.LOW)


def test_round_trips_through_json():
    assert Fusion.from_dict(FUSION.to_dict()) == FUSION


def test_unknown_input_is_rejected():
    with pytest.raises(ValueError, match="unknown"):
        Fusion(inputs=("random_forest", "nope"), weights=(1.0, 1.0), intercept=0.0,
               thresholds=THRESHOLDS)
