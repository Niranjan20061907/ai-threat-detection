"""
Robust scaling: (x - median) / IQR, per column.

Why learned here and not in the encoder (Step 5)? The median and IQR are
statistics OF THE DATA. They're fitted on the training rows only; fitting
on everything would let the test set leak into training.

Why median/IQR and not mean/std? Attack traffic is full of extreme values.
One giant outlier moves the mean and blows up the std, squashing every
normal value into a tiny range. The median and the middle 50% don't move.

Columns whose IQR is 0 (rare flags, one-hot columns) are left unscaled
(scale 1); dividing by ~0 would turn a single 1 into a huge number.

It's plain numbers, not a pickled sklearn object, so it can be saved as
JSON and applied by the inference service without scikit-learn.
"""

from dataclasses import dataclass

import numpy as np


@dataclass(frozen=True)
class RobustScaler:
    center: np.ndarray
    scale: np.ndarray

    @classmethod
    def fit(cls, X: np.ndarray) -> "RobustScaler":
        q25, median, q75 = np.percentile(X, [25, 50, 75], axis=0)
        iqr = q75 - q25
        return cls(median.astype(np.float64), np.where(iqr > 1e-12, iqr, 1.0))

    def transform(self, X: np.ndarray) -> np.ndarray:
        return ((X - self.center) / self.scale).astype(np.float32)

    def to_dict(self) -> dict[str, list[float]]:
        return {"center": self.center.tolist(), "scale": self.scale.tolist()}

    @classmethod
    def from_dict(cls, d: dict[str, list[float]]) -> "RobustScaler":
        return cls(np.asarray(d["center"], dtype=np.float64),
                   np.asarray(d["scale"], dtype=np.float64))
