"""
What the detector has to know about ONE site, learned from its own traffic.

Fixed numbers don't travel between sites: 100 requests a minute is a flood on
a small API and one page view with images on a shop. ml/calibrate.py learns
these from the site's first days of log; the service loads them from JSON.

Using a profile also means the random forest is no longer trusted to raise an
alert by itself: it was trained on a simulated site, not on this one.
"""

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

ANOMALY_MODELS = ("autoencoder", "isolation_forest")


@dataclass(frozen=True)
class SiteProfile:
    asset_prefixes: tuple[str, ...] = ()
    pages_per_minute: int = 100          # per IP; more is RATE_ANOMALY
    assets_per_minute: int = 100
    thresholds: dict[str, float] = field(default_factory=dict)   # anomaly models
    learned_from: dict = field(default_factory=dict)             # for the record

    def __post_init__(self) -> None:
        if min(self.pages_per_minute, self.assets_per_minute) < 1:
            raise ValueError("rate limits must be at least 1")
        for p in self.asset_prefixes:
            if not p.startswith("/") or p.endswith("/"):
                raise ValueError(f"asset prefix {p!r} must look like /images")
        unknown = set(self.thresholds) - set(ANOMALY_MODELS)
        if unknown:
            raise ValueError(f"unknown models in the profile: {sorted(unknown)}")

    def to_dict(self) -> dict:
        return asdict(self) | {"asset_prefixes": list(self.asset_prefixes)}

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "SiteProfile":
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            return cls(**(d | {"asset_prefixes": tuple(d["asset_prefixes"])}))
        except (KeyError, TypeError) as exc:
            raise ValueError(f"not a site profile: {path}: {exc}") from exc
