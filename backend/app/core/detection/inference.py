"""
The inference engine: runs the exported ONNX models inside the service.

    engine, reason = load_engine(Path("models"))
    if engine is None:
        log.warning("ML disabled, rules only: %s", reason)
    else:
        scores = engine.predict(batch_of_encoded_rows)   # shape (n, 61)

Design rules:
  * Needs only numpy + onnxruntime. No PyTorch, no scikit-learn.
  * Never crashes the service. If anything is wrong (runtime not installed,
    no models, stale feature layout, a file that doesn't match its checksum,
    models that failed the quality gate), load_engine returns None and a
    reason, and detection carries on with the rules alone. A threat detector
    that's down detects nothing; one in rules-only mode still catches most
    attacks.
  * Batches. One call scores many rows: the per-call overhead (Python ->
    C++ -> back) is paid once per batch instead of once per request.
"""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT

if TYPE_CHECKING:
    from app.core.detection.fusion import FusedVerdict

try:                                    # optional: without these, rules-only mode
    import numpy as np
    import onnxruntime as ort
except ImportError:                     # pragma: no cover - depends on the install
    np = None  # type: ignore[assignment]
    ort = None

MODEL_NAMES = ("random_forest", "isolation_forest", "autoencoder")


@dataclass(frozen=True)
class ModelScores:
    """One score per row per model, plus whether it crossed that model's threshold."""

    random_forest: "np.ndarray"        # probability of attack, 0..1
    isolation_forest: "np.ndarray"     # higher = more unusual
    autoencoder: "np.ndarray"          # reconstruction error, higher = less like normal
    random_forest_flag: "np.ndarray"
    isolation_forest_flag: "np.ndarray"
    autoencoder_flag: "np.ndarray"


class InferenceEngine:
    def __init__(self, manifest: dict, sessions: dict[str, "ort.InferenceSession"]) -> None:
        self._manifest = manifest
        self._sessions = sessions
        self._input = manifest["input_name"]
        self._center = np.asarray(manifest["scaler"]["center"], dtype=np.float64)
        self._scale = np.asarray(manifest["scaler"]["scale"], dtype=np.float64)
        self.thresholds = {n: float(manifest["models"][n]["threshold"]) for n in MODEL_NAMES}
        # Column positions each model reads; load_engine has checked the names.
        self._columns = {n: _input_columns(manifest["models"][n]) for n in MODEL_NAMES}
        # Step 10's fused verdict; None for models exported before it.
        from app.core.detection.fusion import Fusion  # numpy, present when we get here
        self.fusion = Fusion.from_dict(manifest["fusion"]) if "fusion" in manifest else None

    def _run(self, name: str, X: "np.ndarray") -> "np.ndarray":
        entry = self._manifest["models"][name]
        out = self._sessions[name].run([entry["output"]],
                                       {self._input: X[:, self._columns[name]]})[0]
        return out[:, entry["column"]] if "column" in entry else out.reshape(-1)

    def predict(self, rows: "np.ndarray") -> ModelScores:
        """rows: encoded feature vectors, NOT scaled (the engine applies the saved scaler)."""
        X = np.asarray(rows, dtype=np.float64)
        if X.ndim == 1:
            X = X.reshape(1, -1)
        if X.shape[1] != len(ENCODED_FEATURE_NAMES):
            raise ValueError(f"expected {len(ENCODED_FEATURE_NAMES)} features per row, "
                             f"got {X.shape[1]}")
        X = ((X - self._center) / self._scale).astype(np.float32)

        rf = self._run("random_forest", X).astype(np.float64)
        offset = self._manifest["models"]["isolation_forest"]["offset"]
        iso = -(self._run("isolation_forest", X).astype(np.float64) + offset)
        ae = self._run("autoencoder", X).astype(np.float64)
        t = self.thresholds
        return ModelScores(rf, iso, ae, rf >= t["random_forest"],
                           iso >= t["isolation_forest"], ae >= t["autoencoder"])

    def verdict(self, rows: "np.ndarray", rule_scores: "np.ndarray",
                models_alert_alone: bool = True) -> "FusedVerdict | None":
        """
        One fused verdict per row (Step 10): the model scores combined with
        each row's rule score. None if these models were exported without
        a fusion; the caller then falls back to the rule score alone.
        """
        return self.score(rows, rule_scores, models_alert_alone)[1]

    def score(self, rows: "np.ndarray", rule_scores: "np.ndarray",
              models_alert_alone: bool = True) -> "tuple[ModelScores, FusedVerdict | None]":
        """Model scores and the verdict from one run of the models."""
        s = self.predict(rows)
        if self.fusion is None:
            return s, None
        return s, self.fusion.verdict({"random_forest": s.random_forest,
                                    "autoencoder": s.autoencoder,
                                    "isolation_forest": s.isolation_forest}, rule_scores,
                                      models_alert_alone)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _input_columns(entry: dict) -> list[int]:
    """Positions of a model's input columns. No "inputs" (before Step 9) = all."""
    names = entry.get("inputs", ENCODED_FEATURE_NAMES)
    return [ENCODED_FEATURE_NAMES.index(n) for n in names]


def load_engine(model_dir: Path | str,
                require_gate: bool = True) -> tuple[InferenceEngine | None, str]:
    """
    Returns (engine, "loaded ...") or (None, why not). Never raises:
    every failure means "run on rules only" with a reason to log.
    """
    model_dir = Path(model_dir)
    if np is None or ort is None:
        return None, "onnxruntime is not installed"
    manifest_path = model_dir / "manifest.json"
    if not manifest_path.is_file():
        return None, f"no manifest at {manifest_path} (train and export models first)"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"unreadable manifest: {exc}"

    if (manifest.get("schema_fingerprint") != SCHEMA_FINGERPRINT
            or manifest.get("feature_names") != list(ENCODED_FEATURE_NAMES)):
        return None, (f"feature layout fingerprint {manifest.get('schema_fingerprint')} "
                      f"doesn't match the code ({SCHEMA_FINGERPRINT}); retrain")
    if require_gate and not manifest.get("gate_passed"):
        return None, "these models failed the quality gate at training time"

    sessions = {}
    for name in MODEL_NAMES:
        entry = manifest.get("models", {}).get(name)
        if entry is None:
            return None, f"manifest has no {name}"
        unknown = set(entry.get("inputs", ())) - set(ENCODED_FEATURE_NAMES)
        if unknown:
            return None, f"{name} reads unknown columns {sorted(unknown)}"
        path = model_dir / entry["file"]
        if not path.is_file():
            return None, f"missing model file {path.name}"
        if _sha256(path) != entry["sha256"]:
            return None, f"checksum mismatch for {path.name} (file changed since export)"
        try:
            sessions[name] = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        except Exception as exc:  # any loader failure means rules-only
            return None, f"onnxruntime can't load {path.name}: {exc}"

    try:
        engine = InferenceEngine(manifest, sessions)
    except (KeyError, TypeError, ValueError) as exc:
        return None, f"invalid fusion or model settings in the manifest: {exc}"
    return engine, (
        f"loaded {len(sessions)} models trained {manifest.get('trained_at', '?')}")
