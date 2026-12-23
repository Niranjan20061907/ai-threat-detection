"""
Tests for Step 13: calibrating the detector to one site.

Step 11 showed that fixed behaviour thresholds and simulator-trained models
bury a real site in alerts. A site profile holds what has to be learned from
the site's own traffic.
"""

import json
from datetime import UTC, datetime, timedelta

import numpy as np
import pytest

from app.core.detection.fusion import Fusion
from app.core.detection.rules import RuleEngine
from app.core.detection.severity import Severity
from app.core.detection.site_profile import SiteProfile
from app.core.features.aggregator import WindowAggregator
from app.core.features.event_store import InMemoryEventStore
from app.core.features.path_class import ASSET, AUTOMATIC, PAGE, path_class
from app.core.ingestion.parsers import parse_line

START = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize("path, expected", [
    ("/style.css", ASSET), ("/img/Logo.PNG", ASSET),
    ("/image/123", ASSET), ("/image", ASSET),       # the site says /image is assets
    ("/images-admin", PAGE),                        # a prefix is a whole path segment
    ("/image/../admin", PAGE),                      # can't hide behind the prefix
    ("/image/%2e%2e/admin", PAGE),
    ("/", PAGE), ("/login", PAGE),
    ("/favicon.ico", AUTOMATIC),
    ("/apple-touch-icon.png", AUTOMATIC),
    ("/apple-touch-icon-120x120-precomposed.png", AUTOMATIC),
    ("/admin/favicon.ico", ASSET),                  # browsers only ask at the root
])
def test_path_classes(path, expected):
    assert path_class("GET", path, ("/image",)) == expected


def test_only_reads_are_assets():
    assert path_class("POST", "/image/1", ("/image",)) == PAGE
    assert path_class("POST", "/favicon.ico", ()) == PAGE


async def _run(requests, profile=None):
    """requests: (second, method, path, status). Returns the rules fired per request."""
    aggregator = WindowAggregator(InMemoryEventStore(),
                                  profile.asset_prefixes if profile else ())
    engine, fired = RuleEngine(profile=profile), []
    for second, method, path, status in requests:
        ts = (START + timedelta(seconds=second)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        entry = parse_line(f'198.51.100.9 - - [{ts}] "{method} {path} HTTP/1.1" {status} '
                           f'512 "-" "Mozilla/5.0"')
        behaviour = await aggregator.observe(entry)
        fired.append({m.rule for m in engine.score(entry, behaviour=behaviour).matches})
    return fired


PROFILE = SiteProfile(asset_prefixes=("/image",), pages_per_minute=100, assets_per_minute=400)


async def test_a_page_full_of_images_is_not_a_flood_with_a_profile():
    page = [(i * 0.1, "GET", f"/image/{i}", 200) for i in range(150)]
    assert "RATE_ANOMALY" in (await _run(page))[-1]             # no profile: as before
    assert not any(await _run(page, PROFILE))


async def test_floods_of_either_kind_are_still_caught():
    pages = [(i * 0.1, "GET", "/api/items", 200) for i in range(101)]
    assert "RATE_ANOMALY" in (await _run(pages, PROFILE))[-1]
    assets = [(i * 0.1, "GET", f"/image/{i}", 200) for i in range(401)]
    assert "RATE_ANOMALY" in (await _run(assets, PROFILE))[-1]


async def test_only_the_kind_of_request_that_is_flooding_is_flagged():
    flood = [(i * 0.1, "GET", "/api/items", 200) for i in range(101)]
    assert "RATE_ANOMALY" not in (await _run([*flood, (11, "GET", "/a.css", 200)], PROFILE))[-1]


async def test_missing_icons_are_not_an_error_burst():
    icons = [(i, "GET", p, 404) for i, p in enumerate(
        ("/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png") * 3)]
    assert not any(await _run(icons))


async def test_icons_cannot_dilute_a_real_error_burst():
    # 5 probes that all fail, hidden among 20 successful icon requests: the
    # plain ratio is 20%, the ratio of requests somebody chose to make is 100%
    icons = [(i, "GET", "/favicon.ico", 200) for i in range(20)]
    probes = [(20 + i, "GET", f"/admin{i}", 404) for i in range(5)]
    assert "HIGH_ERROR_RATE" in (await _run([*icons, *probes]))[-1]


FUSION = Fusion(("random_forest", "rules"), (2.0, 1.8), -0.5, {"random_forest": 0.5})


def test_a_model_alone_cannot_alert_when_told_so():
    forest = {"random_forest": np.array([0.999, 0.999, 0.01])}
    rules = np.array([0.0, 0.3, 0.95])
    alone = FUSION.verdict(forest, rules)
    assert alone.severity[0] == Severity.HIGH                   # trained on this site: may
    v = FUSION.verdict(forest, rules, models_alert_alone=False)
    assert v.severity == (Severity.LOW, Severity.HIGH, Severity.HIGH)
    assert v.score[1] == alone.score[1]                         # it can still raise a rule
    assert v.score[0] < 0.5


def test_profile_round_trip_and_refusals(tmp_path):
    p = SiteProfile(("/image",), 120, 900, {"autoencoder": 0.9}, {"days": 2.5})
    p.save(tmp_path / "p.json")
    assert SiteProfile.load(tmp_path / "p.json") == p
    for bad in ({"pages_per_minute": 0}, {"asset_prefixes": ["image"]},
                {"asset_prefixes": ["/"]}, {"thresholds": {"nope": 1.0}}):
        (tmp_path / "bad.json").write_text(json.dumps(p.to_dict() | bad))
        with pytest.raises(ValueError):
            SiteProfile.load(tmp_path / "bad.json")
