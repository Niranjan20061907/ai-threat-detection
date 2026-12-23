"""
Tests for Step 7: splitting, scaling, the three models and evaluation.

ML code fails quietly: a leaky split or a wrong threshold still produces
a model and a number, just a meaningless one. So the tests target the
mistakes that don't crash: sessions leaking across splits, scalers fitted
on the wrong rows, metrics that reward "always normal", thresholds that
don't mean what they claim, and artefacts saved for a different layout.
"""

import json

import joblib
import numpy as np
import pytest

from app.core.features.encoder import ENCODED_FEATURE_NAMES, RULE_DERIVED_FEATURES
from ml.autoencoder import reconstruction_error, train_autoencoder
from ml.build_dataset import main as build_main
from ml.data import group_split, load_split
from ml.forests import isolation_score, train_isolation_forest, train_random_forest
from ml.metrics import best_f1_threshold, evaluate
from ml.scaling import RobustScaler
from ml.train import main as train_main


@pytest.fixture(scope="module")
def data_dir(tmp_path_factory):
    out = tmp_path_factory.mktemp("data")
    assert build_main(["--sessions", "120", "--out", str(out)]) == 0
    return out


@pytest.fixture(scope="module")
def train(data_dir):
    return load_split(data_dir / "train")


# ---- loading and splitting ----------------------------------------------------------

def test_load_split_reads_everything(train):
    n = len(train.y)
    assert train.X.shape == (n, len(ENCODED_FEATURE_NAMES))
    assert len(train.categories) == len(train.sessions) == len(train.rule_flagged) == n


def test_load_split_refuses_a_different_feature_layout(data_dir, tmp_path):
    folder = tmp_path / "old"
    folder.mkdir()
    for f in (data_dir / "train").iterdir():
        (folder / f.name).write_bytes(f.read_bytes())
    meta = json.loads((folder / "meta.json").read_text())
    meta["schema_fingerprint"] = "0000000000000000"
    (folder / "meta.json").write_text(json.dumps(meta))
    with pytest.raises(ValueError, match="fingerprint"):
        load_split(folder)


def test_group_split_keeps_sessions_whole(train):
    tr, va = group_split(train.y, train.sessions, val_fraction=0.2, seed=0)
    assert set(train.sessions[tr]).isdisjoint(train.sessions[va])
    assert len(tr) + len(va) == len(train.y)
    assert set(train.y[va]) == {0, 1}          # both classes in validation


def test_group_split_is_roughly_stratified(train):
    tr, va = group_split(train.y, train.sessions, val_fraction=0.2, seed=0)
    attack_sessions = {s for s, y in zip(train.sessions, train.y, strict=True) if y}
    def share(idx):
        sessions = set(train.sessions[idx])
        return len(sessions & attack_sessions) / len(sessions)
    assert abs(share(tr) - share(va)) < 0.1


# ---- scaling ------------------------------------------------------------------------------

def test_robust_scaler_uses_median_and_iqr():
    X = np.array([[1.0, 0.0], [2.0, 0.0], [3.0, 0.0], [4.0, 0.0], [1000.0, 1.0]])
    s = RobustScaler.fit(X)
    assert s.center[0] == 3.0                        # median ignores the 1000
    assert s.scale[0] == pytest.approx(2.0)          # IQR: 4 - 2
    assert s.scale[1] == 1.0                         # zero IQR (a rare flag) -> leave as is
    assert s.transform(X)[:, 1].tolist() == [0, 0, 0, 0, 1]


def test_robust_scaler_round_trips_through_json():
    X = np.random.default_rng(0).normal(size=(50, 4))
    s = RobustScaler.fit(X)
    again = RobustScaler.from_dict(json.loads(json.dumps(s.to_dict())))
    assert np.allclose(again.transform(X), s.transform(X))


# ---- metrics ------------------------------------------------------------------------------

def test_metrics_on_a_known_example():
    y = np.array([1, 1, 1, 1, 0, 0, 0, 0, 0, 0])
    scores = np.array([.9, .8, .7, .2, .6, .1, .1, .1, .1, .1])
    m = evaluate(y, scores, threshold=0.5)
    assert (m.tp, m.fp, m.fn) == (3, 1, 1)
    assert m.precision == pytest.approx(0.75) and m.recall == pytest.approx(0.75)
    assert m.f1 == pytest.approx(0.75)


def test_always_normal_scores_well_on_accuracy_but_zero_on_what_matters():
    y = np.array([1] + [0] * 99)
    m = evaluate(y, np.zeros(100), threshold=0.5)
    assert m.accuracy == pytest.approx(0.99)
    assert m.recall == 0.0 and m.f1 == 0.0


def test_best_f1_threshold_is_chosen_from_the_scores():
    y = np.array([0, 0, 1, 1])
    t = best_f1_threshold(y, np.array([0.1, 0.4, 0.35, 0.8]))
    assert evaluate(y, np.array([0.1, 0.4, 0.35, 0.8]), t).f1 == pytest.approx(0.8)


# ---- the models ----------------------------------------------------------------------------

@pytest.fixture(scope="module")
def scaled(train):
    tr, va = group_split(train.y, train.sessions, val_fraction=0.2, seed=0)
    scaler = RobustScaler.fit(train.X[tr])
    return scaler.transform(train.X[tr]), train.y[tr], scaler.transform(train.X[va]), train.y[va]


def test_random_forest_separates_known_attacks(scaled):
    X_tr, y_tr, X_va, y_va = scaled
    rf = train_random_forest(X_tr, y_tr, seed=0, n_estimators=50)
    assert evaluate(y_va, rf.predict_proba(X_va)[:, 1], 0.5).pr_auc > 0.9


def test_isolation_forest_ranks_attacks_as_more_unusual(scaled):
    X_tr, y_tr, X_va, y_va = scaled
    iso = train_isolation_forest(X_tr[y_tr == 0], seed=0)     # normal traffic only
    s = isolation_score(iso, X_va)
    assert s[y_va == 1].mean() > s[y_va == 0].mean()


def test_autoencoder_learns_normal_and_flags_attacks(scaled):
    X_tr, y_tr, X_va, y_va = scaled
    model, history = train_autoencoder(X_tr[y_tr == 0], X_va[y_va == 0], epochs=15, seed=0)
    assert history["val_loss"][-1] < history["val_loss"][0]   # it learned something
    err = reconstruction_error(model, X_va)
    assert err[y_va == 1].mean() > 2 * err[y_va == 0].mean()


def test_autoencoder_training_is_reproducible(scaled):
    X_tr, y_tr, X_va, y_va = scaled
    a, _ = train_autoencoder(X_tr[y_tr == 0][:2000], X_va[y_va == 0], epochs=2, seed=3)
    b, _ = train_autoencoder(X_tr[y_tr == 0][:2000], X_va[y_va == 0], epochs=2, seed=3)
    assert np.allclose(reconstruction_error(a, X_va), reconstruction_error(b, X_va))


# ---- the training command -------------------------------------------------------------------

def test_train_command_saves_artefacts_and_a_run_record(data_dir, tmp_path, capsys):
    out = tmp_path / "models"
    code = train_main(["--data", str(data_dir), "--out", str(out), "--epochs", "8",
                       "--trees", "50"])
    assert code in (0, 1)                       # 1 = trained fine but failed the gate
    for name in ("random_forest.joblib", "isolation_forest.joblib", "autoencoder.pt",
                 "scaler.json", "thresholds.json", "metrics.json"):
        assert (out / name).is_file(), name

    metrics = json.loads((out / "metrics.json").read_text())
    assert metrics["schema_fingerprint"]
    assert set(metrics["test"]) >= {"random_forest", "isolation_forest", "autoencoder"}
    assert "rule_misses_caught" in metrics["test"]["random_forest"]
    assert 0.0 <= metrics["test"]["random_forest"]["stealth_recall"] <= 1.0
    assert "min_stealth_recall" in metrics["gate"]
    assert metrics["gate"]["passed"] == (code == 0)
    runs = (out / "runs.jsonl").read_text().splitlines()
    assert len(runs) == 1 and json.loads(runs[0])["params"]["epochs"] == 8

    printed = capsys.readouterr().out
    assert "PR-AUC" in printed and "gate" in printed.lower()


def test_forest_is_trained_without_the_rules_own_answers(data_dir, tmp_path):
    # Step 9's ablation: the forest was better and more stable without the
    # rule-derived columns, the autoencoder worse. So only the forest drops them.
    out = tmp_path / "m"
    train_main(["--data", str(data_dir), "--out", str(out), "--epochs", "2", "--trees", "10"])
    inputs = json.loads((out / "metrics.json").read_text())["model_inputs"]
    assert not set(RULE_DERIVED_FEATURES) & set(inputs["random_forest"])
    assert inputs["random_forest"] == [n for n in ENCODED_FEATURE_NAMES
                                       if n not in RULE_DERIVED_FEATURES]
    assert inputs["autoencoder"] == list(ENCODED_FEATURE_NAMES)
    assert inputs["isolation_forest"] == list(ENCODED_FEATURE_NAMES)
    rf = joblib.load(out / "random_forest.joblib")
    assert rf.n_features_in_ == len(ENCODED_FEATURE_NAMES) - len(RULE_DERIVED_FEATURES)


def test_autoencoder_threshold_matches_its_definition(data_dir, tmp_path):
    # The threshold claims "99.5% of normal validation traffic is below me".
    out = tmp_path / "m"
    train_main(["--data", str(data_dir), "--out", str(out), "--epochs", "5", "--trees", "20"])
    t = json.loads((out / "thresholds.json").read_text())
    assert t["autoencoder"]["percentile"] == 99.5
    # With ~400 normal validation rows here one row is ~0.25%, and >= counts
    # the row AT the threshold too, so allow about one row either side.
    assert 0.002 <= t["autoencoder"]["val_normal_above"] <= 0.008


def test_threshold_is_never_exactly_on_a_score():
    # A forest sums its trees across threads, so the same row can differ in the
    # last bit between calls. With the threshold ON a score, identical rows
    # flip between normal and attack; halfway to the next score, they can't.
    y = np.array([0, 0, 0, 1, 1, 1])
    scores = np.array([0.1, 0.1, 0.4, 0.8, 0.8, 0.9])
    t = best_f1_threshold(y, scores)
    assert t == pytest.approx(0.6)
    wobble = scores + np.array([1, -1, 1, -1, 1, -1]) * 4e-16
    assert ((wobble >= t) == (scores >= t)).all()


def test_threshold_treats_rounding_differences_as_the_same_score():
    y = np.array([0, 1, 1])
    assert best_f1_threshold(y, np.array([0.2, 0.8 - 4e-16, 0.8])) == pytest.approx(0.5)


def test_threshold_when_everything_should_be_flagged():
    assert best_f1_threshold(np.array([1, 1]), np.array([0.5, 0.7])) <= 0.5
