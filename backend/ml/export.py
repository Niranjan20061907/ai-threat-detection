"""
Export the trained models to ONNX:

    python -m ml.export [--models backend/models] [--data ../data/generated]

ONNX is a framework-neutral model format: a graph of standard operations.
One runtime (onnxruntime, 85 MB installed) runs models that came from
PyTorch AND scikit-learn, so the live service doesn't install PyTorch
(634 MB) or scikit-learn (47 MB) at all.

What gets written next to the trained models:
  autoencoder.onnx       input: scaled features -> output: reconstruction
                         error per row (the error maths is part of the
                         graph, so the service can't compute it differently)
  random_forest.onnx     -> probability of "attack"
  isolation_forest.onnx  -> sklearn's decision score; converted to our
                         "higher = more unusual" with the saved offset
  manifest.json          everything the service needs and nothing else:
                         feature layout + fingerprint, scaler, thresholds,
                         quality-gate result, and a SHA-256 of every file

The checksums let the service refuse a file that was swapped, truncated
or corrupted, instead of silently scoring with it.

Exports can change behaviour without any error, so the command finishes
with a parity check: ONNX vs original outputs on real rows.
"""

import argparse
import hashlib
import json
import logging
import sys
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np
import torch
from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType
from torch import nn

from ml.autoencoder import Autoencoder, reconstruction_error
from ml.forests import isolation_score
from ml.scaling import RobustScaler

DEFAULT_MODELS = Path(__file__).resolve().parents[1] / "models"
DEFAULT_DATA = Path(__file__).resolve().parents[2] / "data" / "generated"
OPSET = 18                      # ONNX operator-set version (what operations exist)
ML_OPSET = 3                    # version of the tree-ensemble operators
INPUT = "features"


class _ReconstructionError(nn.Module):
    """Wraps the autoencoder so the exported graph outputs the error directly."""

    def __init__(self, autoencoder: Autoencoder) -> None:
        super().__init__()
        self.autoencoder = autoencoder

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return ((self.autoencoder(x) - x) ** 2).mean(dim=1)


def load_autoencoder(path: Path) -> Autoencoder:
    checkpoint = torch.load(path)
    config = checkpoint["config"]
    model = Autoencoder(config["n_features"], tuple(config["hidden"]),
                        config["bottleneck"], config["dropout"])
    model.load_state_dict(checkpoint["state_dict"])
    return model.eval()        # eval mode: BatchNorm uses saved stats, Dropout is off


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _export_autoencoder(model: Autoencoder, path: Path) -> None:
    n = model.config["n_features"]
    # The exporter logs that optional torchvision operators are unavailable;
    # this model uses none of them.
    logging.getLogger("torch.onnx").setLevel(logging.ERROR)
    # torch.export traces the model with an example input; the batch size is
    # declared dynamic so the graph accepts 1 row or 10,000.
    program = torch.onnx.export(
        _ReconstructionError(model).eval(),
        (torch.zeros(4, n),),
        input_names=[INPUT],
        output_names=["error"],
        dynamic_shapes=({0: torch.export.Dim("batch")},),
        opset_version=OPSET,
        dynamo=True,
        verbose=False,
    )
    program.save(str(path), external_data=False)    # one self-contained file


def _export_sklearn(model: object, n_features: int, path: Path, zipmap: bool) -> None:
    options = {id(model): {"zipmap": False}} if zipmap else None
    onnx_model = convert_sklearn(
        model,
        initial_types=[(INPUT, FloatTensorType([None, n_features]))],
        options=options,
        target_opset={"": OPSET, "ai.onnx.ml": ML_OPSET},
    )
    path.write_bytes(onnx_model.SerializeToString())


def export_models(model_dir: Path) -> dict:
    """Write the .onnx files and manifest.json into model_dir; return the manifest."""
    metrics = json.loads((model_dir / "metrics.json").read_text())
    thresholds = json.loads((model_dir / "thresholds.json").read_text())
    scaler = json.loads((model_dir / "scaler.json").read_text())
    names = metrics["feature_names"]
    # Saved since Step 9; older training runs fed every model every column.
    inputs = metrics.get("model_inputs") or {m: names for m in
                                             ("random_forest", "isolation_forest", "autoencoder")}

    rf = joblib.load(model_dir / "random_forest.joblib")
    iso = joblib.load(model_dir / "isolation_forest.joblib")
    ae = load_autoencoder(model_dir / "autoencoder.pt")

    _export_autoencoder(ae, model_dir / "autoencoder.onnx")
    _export_sklearn(rf, len(inputs["random_forest"]), model_dir / "random_forest.onnx",
                    zipmap=True)
    _export_sklearn(iso, len(inputs["isolation_forest"]), model_dir / "isolation_forest.onnx",
                    zipmap=False)

    def entry(name: str, **extra: object) -> dict:
        file = model_dir / f"{name}.onnx"
        return {"file": file.name, "sha256": _sha256(file),
                "threshold": thresholds[name]["value"], "inputs": inputs[name], **extra}

    manifest = {
        "exported_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "trained_at": metrics["trained_at"],
        "schema_fingerprint": metrics["schema_fingerprint"],
        "feature_names": metrics["feature_names"],
        "gate_passed": metrics["gate"]["passed"],
        "opset": OPSET,
        "input_name": INPUT,
        "scaler": scaler,
        "models": {
            "random_forest": entry("random_forest", output="probabilities", column=1),
            # sklearn: decision_function = score_samples - offset_. Our score is
            # -score_samples, so the service computes -(decision + offset).
            "isolation_forest": entry("isolation_forest", output="scores",
                                      offset=float(iso.offset_)),
            "autoencoder": entry("autoencoder", output="error"),
        },
    }
    fusion_path = model_dir / "fusion.json"       # from python -m ml.fusion (Step 10)
    if fusion_path.is_file():
        manifest["fusion"] = json.loads(fusion_path.read_text())["fusion"]
    (model_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


def native_scores(model_dir: Path, raw_rows: np.ndarray) -> dict[str, np.ndarray]:
    """Scores from the original PyTorch / scikit-learn models, for parity checks."""
    X = RobustScaler.from_dict(json.loads((model_dir / "scaler.json").read_text())).transform(
        raw_rows)
    metrics = json.loads((model_dir / "metrics.json").read_text())
    names = metrics["feature_names"]
    rf_inputs = metrics.get("model_inputs", {}).get("random_forest", names)
    rf_columns = [names.index(n) for n in rf_inputs]
    rf = joblib.load(model_dir / "random_forest.joblib")
    return {
        "random_forest": rf.predict_proba(X[:, rf_columns])[:, 1],
        "isolation_forest": isolation_score(joblib.load(model_dir / "isolation_forest.joblib"), X),
        "autoencoder": reconstruction_error(load_autoencoder(model_dir / "autoencoder.pt"), X),
    }


def main(argv: list[str] | None = None) -> int:
    from app.core.detection.inference import load_engine  # the service's own loader

    parser = argparse.ArgumentParser(prog="python -m ml.export",
                                     description="Export trained models to ONNX")
    parser.add_argument("--models", type=Path, default=DEFAULT_MODELS)
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA,
                        help="dataset whose test rows are used for the parity check")
    args = parser.parse_args(argv)

    manifest = export_models(args.models)
    for entry in manifest["models"].values():
        size = (args.models / entry["file"]).stat().st_size
        print(f"  {entry['file']:<24} {size / 1024:>9.1f} KB  sha256 {entry['sha256'][:12]}...")

    engine, reason = load_engine(args.models, require_gate=False)
    if engine is None:
        print(f"error: the exported models don't load: {reason}", file=sys.stderr)
        return 1
    rows = np.load(args.data / "test" / "X.npy")[:5000]
    onnx, native = engine.predict(rows), native_scores(args.models, rows)
    print(f"\nParity on {len(rows)} test rows (ONNX vs original):")
    worst = 0.0
    for name, original in native.items():
        diff = np.abs(getattr(onnx, name) - original)
        worst = max(worst, float(np.quantile(diff, 0.999)))
        print(f"  {name:<18} max |difference| {diff.max():.2e}   "
              f"rows differing by > 1e-4: {(diff > 1e-4).mean():.3%}")
    if not manifest["gate_passed"]:
        print("\nwarning: these models FAILED the quality gate; the service will refuse them")
    print(f"\nmanifest: {args.models / 'manifest.json'}")
    return 0 if worst <= 1e-4 else 1


if __name__ == "__main__":
    sys.exit(main())
