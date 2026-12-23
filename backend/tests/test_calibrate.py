"""Tests for learning a site profile from the first part of a log (Step 13)."""

import json

import numpy as np
import pytest

from app.core.detection.site_profile import SiteProfile
from ml.calibrate import learn_limit
from ml.calibrate import main as calibrate_main
from tests.test_reallogs import _line, setup  # noqa: F401  (fixture)


def test_limit_is_the_lowest_that_fits_the_budget():
    # five clients, each bursting once, at 150, 250, ... 550 requests a minute
    clients, times = np.arange(5), np.zeros(5)
    counts = np.array([150, 250, 350, 450, 550])
    assert learn_limit(clients, times, counts, budget=5) == 100   # the floor
    assert learn_limit(clients, times, counts, budget=2) == 350   # 450 and 550 remain
    assert learn_limit(clients, times, counts, budget=0) == 550


def test_limit_with_no_traffic_is_the_floor():
    empty = np.array([])
    assert learn_limit(empty, empty, empty, budget=1) == 100


def test_calibrate_learns_on_the_first_half_only(setup, capsys):  # noqa: F811
    # The second half has one client hammering a page. If that leaked into the
    # learning half, the limit would rise to let it through.
    quiet = [_line(i, f"/image/{i}") for i in range(300)]
    flood = [f'9.9.9.9 - - [22/Jan/2019:04:00:{i // 10:02d} +0330] "GET /api HTTP/1.1" 200 5 '
             f'"-" "Mozilla/5.0" "-"' for i in range(300)]
    log = setup / "site.log"
    log.write_text("\n".join(quiet + flood) + "\n")
    profile, report = setup / "profile.json", setup / "report.json"
    assert calibrate_main([str(log), "--models", str(setup / "models"), "--asset-prefix",
                           "/image", "--profile", str(profile), "--out", str(report)]) == 0
    p = SiteProfile.load(profile)
    assert p.asset_prefixes == ("/image",) and p.pages_per_minute == 100
    assert set(p.thresholds) == {"autoencoder", "isolation_forest"}
    saved = json.loads(report.read_text())
    assert saved["measured_lines"] == 300
    assert saved["rules_fired"]["with profile"]["RATE_ANOMALY"] == 200
    per_day = saved["incidents_per_day_by_rule"]            # one burst from one client
    assert per_day["RATE_ANOMALY, pages"] * saved["measured_days"] == pytest.approx(1)
    assert "RATE_ANOMALY, assets" not in per_day
    assert "9.9.9" not in report.read_text() + profile.read_text()   # no IPs
    assert "with profile" in capsys.readouterr().out
