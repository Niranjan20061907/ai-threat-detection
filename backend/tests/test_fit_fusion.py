"""
Tests for fitting the fusion and choosing its inputs (Step 10).

Which models to combine is decided on validation data with session-grouped
cross-validation, by a rule fixed in advance: the smallest set of inputs
whose cross-validated log loss is within 2% of the best. A model has to
earn its place; the test set is never used to choose.
"""

import json

import numpy as np
import pytest

from app.core.detection.fusion import Fusion
from ml.build_dataset import main as build_main
from ml.fusion import CANDIDATES, choose, fit_fusion
from ml.fusion import main as fusion_main
from ml.train import main as train_main

THRESHOLDS = {"random_forest": 0.5, "autoencoder": 1.0, "isolation_forest": 1.0}


def test_choose_prefers_fewer_inputs_when_they_are_about_as_good():
    losses = {"rules + forest": 0.1005, "rules + forest + autoencoder": 0.100,
              "rules + all three": 0.099}
    assert choose(losses) == "rules + forest"


def test_choose_takes_more_inputs_when_they_clearly_help():
    losses = {"rules + forest": 0.200, "rules + forest + autoencoder": 0.100,
              "rules + all three": 0.099}
    assert choose(losses) == "rules + forest + autoencoder"


def test_fit_learns_to_trust_the_informative_score():
    rng = np.random.default_rng(0)
    y = rng.integers(0, 2, 2000)
    scores = {"random_forest": np.where(y == 1, rng.uniform(0.6, 1, 2000),
                                        rng.uniform(0, 0.4, 2000)),
              "autoencoder": rng.uniform(0.5, 2.0, 2000)}          # pure noise
    fusion = fit_fusion(("random_forest", "autoencoder"), scores, np.zeros(2000), y,
                        THRESHOLDS)
    assert isinstance(fusion, Fusion)
    rf_weight, ae_weight = fusion.weights
    assert rf_weight > 1.0 and abs(ae_weight) < 0.3


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    root = tmp_path_factory.mktemp("fusion")
    build_main(["--sessions", "150", "--out", str(root / "data")])
    train_main(["--data", str(root / "data"), "--out", str(root / "models"),
                "--epochs", "4", "--trees", "30"])
    return root


def test_fusion_command_chooses_fits_and_reports(trained, capsys):
    code = fusion_main(["--data", str(trained / "data"), "--models", str(trained / "models")])
    assert code == 0
    saved = json.loads((trained / "models" / "fusion.json").read_text())
    assert saved["chosen"] in CANDIDATES
    assert set(saved["cv_log_loss"]) == set(CANDIDATES)
    fusion = Fusion.from_dict(saved["fusion"])
    assert fusion.inputs == CANDIDATES[saved["chosen"]]
    assert "rules" in fusion.inputs
    out = capsys.readouterr().out
    assert "signature override" in out and "chosen" in out
