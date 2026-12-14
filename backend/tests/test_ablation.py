"""
Tests for the circularity experiment (Step 9).

Some model inputs are the rules' own answers (how many attack patterns
match, a Log4Shell payload in a header, a known scanner User-Agent). If the
models lean on those, "ML catches what rules catch" is partly circular. The
ablation retrains without them and reports what changes.
"""

import json

import numpy as np
import pytest

from app.core.features.encoder import ENCODED_FEATURE_NAMES
from ml.ablation import RULE_DERIVED, drop_columns
from ml.ablation import main as ablation_main
from ml.build_dataset import main as build_main


def test_rule_derived_columns_exist_in_the_encoding():
    assert set(RULE_DERIVED) <= set(ENCODED_FEATURE_NAMES)


def test_drop_columns_removes_exactly_those_columns():
    X = np.arange(2 * len(ENCODED_FEATURE_NAMES), dtype=np.float32).reshape(2, -1)
    kept, names = drop_columns(X, ENCODED_FEATURE_NAMES, RULE_DERIVED)
    assert kept.shape == (2, len(ENCODED_FEATURE_NAMES) - len(RULE_DERIVED))
    assert not set(RULE_DERIVED) & set(names)
    # the remaining columns are unchanged and in order
    first_kept = ENCODED_FEATURE_NAMES.index(names[0])
    assert kept[0, 0] == X[0, first_kept]


def test_drop_columns_rejects_unknown_names():
    X = np.zeros((1, len(ENCODED_FEATURE_NAMES)), dtype=np.float32)
    with pytest.raises(ValueError, match="unknown"):
        drop_columns(X, ENCODED_FEATURE_NAMES, ("no_such_column",))


@pytest.fixture(scope="module")
def data_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("data")
    assert build_main(["--sessions", "120", "--out", str(out)]) == 0
    return out


def test_ablation_command_reports_both_variants(data_dir, tmp_path, capsys):
    report_path = tmp_path / "ablation.json"
    code = ablation_main(["--data", str(data_dir), "--epochs", "2", "--trees", "20",
                          "--out", str(report_path)])
    assert code == 0
    report = json.loads(report_path.read_text())
    assert report["dropped"] == list(RULE_DERIVED)
    for model in ("random_forest", "autoencoder"):
        for variant in ("with_rule_columns", "without_rule_columns"):
            metrics = report[model][variant]
            assert 0.0 <= metrics["recall"] <= 1.0
            assert "rule_misses_caught" in metrics and "stealth_recall" in metrics
    assert "without rule columns" in capsys.readouterr().out
