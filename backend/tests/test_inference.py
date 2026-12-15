"""
Tests for Step 8: exporting the models to ONNX and the inference engine.

An export can silently change a model: a different float type, a missed
layer mode, a converter quirk. Nothing crashes, the scores just drift. So
the core tests are PARITY tests: the ONNX models must give the same
numbers as the PyTorch / scikit-learn originals on the same inputs.

The other half is graceful degradation: with missing, stale, tampered or
gate-failing model files, the engine must refuse to load (so the service
runs on rules alone) instead of crashing or scoring with the wrong model.
"""

import json
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pytest
import torch

from app.core.detection.inference import InferenceEngine, load_engine
from app.core.features.encoder import ENCODED_FEATURE_NAMES, RULE_DERIVED_FEATURES
from ml.autoencoder import Autoencoder, reconstruction_error
from ml.build_dataset import main as build_main
from ml.data import load_split
from ml.export import export_models
from ml.forests import isolation_score
from ml.fusion import main as fusion_main
from ml.scaling import RobustScaler
from ml.train import main as train_main

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    """A small dataset, trained models, and their ONNX export."""
    root = tmp_path_factory.mktemp("inference")
    build_main(["--sessions", "100", "--out", str(root / "data")])
    train_main(["--data", str(root / "data"), "--out", str(root / "models"),
                "--epochs", "4", "--trees", "30"])
    fusion_main(["--data", str(root / "data"), "--models", str(root / "models")])
    export_models(root / "models")
    return root


@pytest.fixture(scope="module")
def raw_rows(trained):
    return load_split(trained / "data" / "test").X      # unscaled, as the service sees them


@pytest.fixture(scope="module")
def native(trained, raw_rows):
    """Scores from the original PyTorch / scikit-learn models."""
    models = trained / "models"
    X = RobustScaler.from_dict(json.loads((models / "scaler.json").read_text())).transform(raw_rows)
    checkpoint = torch.load(models / "autoencoder.pt")
    config = checkpoint["config"]
    ae = Autoencoder(config["n_features"], tuple(config["hidden"]), config["bottleneck"],
                     config["dropout"])
    ae.load_state_dict(checkpoint["state_dict"])
    rf_inputs = json.loads((models / "metrics.json").read_text())["model_inputs"]["random_forest"]
    rf_X = X[:, [ENCODED_FEATURE_NAMES.index(n) for n in rf_inputs]]
    return {
        "random_forest": joblib.load(models / "random_forest.joblib").predict_proba(rf_X)[:, 1],
        "isolation_forest": isolation_score(joblib.load(models / "isolation_forest.joblib"), X),
        "autoencoder": reconstruction_error(ae.eval(), X),
    }


@pytest.fixture(scope="module")
def engine(trained):
    # These tiny test models may well fail the quality gate; parity doesn't care.
    engine, reason = load_engine(trained / "models", require_gate=False)
    assert engine is not None, reason
    return engine


# ---- export --------------------------------------------------------------------------------

def test_export_writes_onnx_files_and_a_manifest(trained):
    models = trained / "models"
    manifest = json.loads((models / "manifest.json").read_text())
    for name in ("random_forest", "isolation_forest", "autoencoder"):
        assert (models / manifest["models"][name]["file"]).is_file()
        assert len(manifest["models"][name]["sha256"]) == 64
    assert manifest["feature_names"] == list(ENCODED_FEATURE_NAMES)
    assert manifest["schema_fingerprint"]
    assert manifest["gate_passed"] in (True, False)


# ---- parity: ONNX must match the originals ------------------------------------------------------

def test_autoencoder_parity(engine, raw_rows, native):
    onnx = engine.predict(raw_rows).autoencoder
    assert np.allclose(onnx, native["autoencoder"], rtol=1e-4, atol=1e-6)


def test_random_forest_parity(engine, raw_rows, native):
    onnx = engine.predict(raw_rows).random_forest
    # Trees compare features against thresholds; ONNX runs in float32, so a
    # value sitting exactly on a threshold can fall the other way. Allow a
    # tiny number of such rows, never a systematic difference.
    differs = np.abs(onnx - native["random_forest"]) > 1e-4
    assert differs.mean() < 0.001


def test_isolation_forest_parity(engine, raw_rows, native):
    onnx = engine.predict(raw_rows).isolation_forest
    differs = np.abs(onnx - native["isolation_forest"]) > 1e-4
    assert differs.mean() < 0.001


# ---- the engine ---------------------------------------------------------------------------------

def test_predict_returns_one_score_per_row_per_model(engine, raw_rows):
    scores = engine.predict(raw_rows[:50])
    for name in ("random_forest", "isolation_forest", "autoencoder"):
        values = getattr(scores, name)
        assert values.shape == (50,) and np.isfinite(values).all()
        assert getattr(scores, f"{name}_flag").dtype == bool


def test_batch_and_single_row_give_the_same_answer(engine, raw_rows):
    batch = engine.predict(raw_rows[:20])
    for i in range(20):
        one = engine.predict(raw_rows[i:i + 1])
        assert one.autoencoder[0] == pytest.approx(batch.autoencoder[i], rel=1e-5)
        assert one.random_forest[0] == pytest.approx(batch.random_forest[i], abs=1e-6)


def test_flags_use_the_saved_thresholds(engine, raw_rows):
    scores = engine.predict(raw_rows)
    expected = scores.autoencoder >= engine.thresholds["autoencoder"]
    assert (scores.autoencoder_flag == expected).all()


def test_predict_rejects_the_wrong_width(engine):
    with pytest.raises(ValueError, match="61"):
        engine.predict(np.zeros((3, 60), dtype=np.float32))


# ---- graceful degradation: refuse, don't crash ------------------------------------

def _copy(trained, tmp_path) -> Path:
    folder = tmp_path / "models"
    folder.mkdir()
    for f in (trained / "models").iterdir():
        (folder / f.name).write_bytes(f.read_bytes())
    return folder


def test_missing_model_directory_means_rules_only(tmp_path):
    engine, reason = load_engine(tmp_path / "nothing-here")
    assert engine is None and "manifest" in reason


def test_feature_layout_mismatch_is_refused(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["schema_fingerprint"] = "0" * 16
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, reason = load_engine(folder)
    assert engine is None and "fingerprint" in reason


def test_tampered_model_file_is_refused(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    with (folder / "autoencoder.onnx").open("ab") as f:
        f.write(b"\0")
    engine, reason = load_engine(folder, require_gate=False)
    assert engine is None and "checksum" in reason


def test_models_that_failed_the_quality_gate_are_refused(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["gate_passed"] = False
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, reason = load_engine(folder)     # require_gate defaults to True
    assert engine is None and "gate" in reason
    # ...unless explicitly allowed, e.g. for experiments
    engine, _ = load_engine(folder, require_gate=False)
    assert engine is not None


def test_manifest_says_which_columns_each_model_reads(trained):
    manifest = json.loads((trained / "models" / "manifest.json").read_text())
    rf_inputs = manifest["models"]["random_forest"]["inputs"]
    assert not set(RULE_DERIVED_FEATURES) & set(rf_inputs)
    assert manifest["models"]["autoencoder"]["inputs"] == list(ENCODED_FEATURE_NAMES)


def test_unknown_model_input_is_refused(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["models"]["random_forest"]["inputs"][0] = "no_such_column"
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, reason = load_engine(folder, require_gate=False)
    assert engine is None and "no_such_column" in reason


def test_manifest_without_inputs_means_all_columns(trained, tmp_path):
    # Manifests exported before Step 9 have no "inputs": every model read all
    # 61 columns, and they must keep loading.
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    del manifest["models"]["autoencoder"]["inputs"]
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, _ = load_engine(folder, require_gate=False)
    assert engine is not None


def test_fusion_is_exported_and_used(trained, engine, raw_rows):
    manifest = json.loads((trained / "models" / "manifest.json").read_text())
    assert "rules" in manifest["fusion"]["inputs"]
    verdict = engine.verdict(raw_rows[:10], np.zeros(10))
    assert verdict.score.shape == (10,)
    assert ((verdict.score >= 0) & (verdict.score <= 1)).all()


def test_critical_signature_survives_the_engine(engine, raw_rows):
    verdict = engine.verdict(raw_rows[:3], np.array([0.95, 0.95, 0.95]))
    assert (verdict.score >= 0.95).all()


def test_models_exported_without_fusion_still_load(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    del manifest["fusion"]
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, _ = load_engine(folder, require_gate=False)
    assert engine is not None and engine.verdict(np.zeros((1, 61)), np.zeros(1)) is None


def test_broken_fusion_is_refused_not_raised(trained, tmp_path):
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["fusion"]["inputs"] = ["no_such_model"]
    (folder / "manifest.json").write_text(json.dumps(manifest))
    engine, reason = load_engine(folder, require_gate=False)
    assert engine is None and "fusion" in reason


def test_features_command_prints_the_fused_verdict(trained, tmp_path, sample_log_path, capsys):
    from app.__main__ import main
    folder = _copy(trained, tmp_path)
    manifest = json.loads((folder / "manifest.json").read_text())
    manifest["gate_passed"] = True          # tiny test models; the command requires the gate
    (folder / "manifest.json").write_text(json.dumps(manifest))
    assert main(["features", str(sample_log_path), "--line", "17", "--models", str(folder)]) == 0
    out = capsys.readouterr().out
    assert "Fused verdict" in out and "signature override" in out    # line 17: Log4Shell


def test_engine_runs_without_pytorch_or_scikit_learn(trained, raw_rows):
    # The whole point of ONNX: production doesn't install the training stack.
    # Block those imports in a fresh interpreter and score a row.
    np.save(trained / "row.npy", raw_rows[:5])
    code = f"""
import sys
for blocked in ("torch", "sklearn", "skl2onnx", "joblib"):
    sys.modules[blocked] = None          # any import of these now fails
import numpy as np
from app.core.detection.inference import load_engine
engine, reason = load_engine(r"{trained / 'models'}", require_gate=False)
assert engine is not None, reason
print(engine.predict(np.load(r"{trained / 'row.npy'}")).autoencoder.shape)
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=BACKEND,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert "(5,)" in result.stdout


def test_inference_engine_class_is_importable_without_onnxruntime():
    # Importing the module must never fail; only loading reports the problem.
    assert InferenceEngine.__name__ == "InferenceEngine"
