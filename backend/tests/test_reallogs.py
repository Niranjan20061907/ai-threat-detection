"""
Tests for the real-log evaluation (Step 11).

Real access logs have no labels, so they can't measure detection. They do
measure how many alerts a real site would get, and which requests the models
flag that no rule explains: an upper bound on false alarms.
"""

import json

import numpy as np
import pytest

from ml.build_dataset import main as build_main
from ml.export import export_models
from ml.fusion import main as fusion_main
from ml.reallogs import count_incidents, path_pattern, recalibrated_threshold
from ml.reallogs import main as reallogs_main
from ml.train import main as train_main


@pytest.mark.parametrize("path, pattern", [
    ("/image/123/productModel/200x200", "/image/#/productModel/#x#"),
    ("/m/filter/b2,p6", "/m/filter/b#,p#"),
    ("/", "/"),
    ("/product/9876?utm=abc", "/product/#"),
    ("/static/images/a" + "b" * 200, "/static/images/" + "a" + "b" * 47 + "…"),
])
def test_path_pattern_masks_numbers_and_drops_the_query(path, pattern):
    assert path_pattern(path) == pattern


def test_recalibration_uses_only_the_first_part_and_unflagged_rows():
    scores = np.r_[np.linspace(0, 1, 1000), np.full(1000, 50.0)]
    flagged = np.zeros(2000, bool)
    flagged[990:1000] = True                   # top of the first half: rule-flagged
    first = np.r_[np.ones(1000, bool), np.zeros(1000, bool)]
    t = recalibrated_threshold(scores, flagged, first, percentile=99.5)
    assert t == pytest.approx(np.percentile(scores[:990], 99.5))


@pytest.mark.parametrize("clients, minutes, flagged, expected", [
    ([1, 1, 1], [0, 10, 20], [1, 1, 1], 1),          # one burst
    ([1, 1, 1], [0, 25, 50], [1, 1, 1], 1),          # gaps count from the LAST alert
    ([1, 1], [0, 31], [1, 1], 2),                    # quiet for over 30 minutes
    ([1, 1], [0, 30], [1, 1], 1),                    # exactly 30 still joins
    ([1, 2], [0, 1], [1, 1], 2),                     # different clients
    ([1, 2, 1, 2], [0, 1, 2, 3], [1, 1, 1, 1], 2),   # interleaved clients
    ([1, 1, 1], [0, 20, 40], [1, 0, 1], 2),          # unflagged requests don't bridge a gap
    ([1, 1], [5, 0], [1, 1], 1),                     # out-of-order lines
    ([1, 1], [0, 1], [0, 0], 0),
])
def test_incidents_group_alerts_by_client_and_time(clients, minutes, flagged, expected):
    assert count_incidents(np.array(clients), np.array(minutes) * 60.0,
                           np.array(flagged, bool)) == expected


def _line(i, path, status=200, ua="Mozilla/5.0 (Windows NT 10.0) Chrome/120"):
    return (f'5.{i % 7}.{i % 5}.{i % 3} - - [22/Jan/2019:03:{(i // 60) % 60:02d}:{i % 60:02d} '
            f'+0330] "GET {path} HTTP/1.1" {status} 512 "-" "{ua}" "-"')


@pytest.fixture(scope="module")
def setup(tmp_path_factory):
    root = tmp_path_factory.mktemp("reallogs")
    build_main(["--sessions", "100", "--out", str(root / "data")])
    train_main(["--data", str(root / "data"), "--out", str(root / "models"),
                "--epochs", "3", "--trees", "20"])
    fusion_main(["--data", str(root / "data"), "--models", str(root / "models")])
    export_models(root / "models")
    manifest = json.loads((root / "models" / "manifest.json").read_text())
    manifest["gate_passed"] = True          # tiny test models
    (root / "models" / "manifest.json").write_text(json.dumps(manifest))
    lines = [_line(i, f"/product/{i}") for i in range(400)]
    lines.append(_line(400, "/search?q=%27%20UNION%20SELECT%20password%20FROM%20users--"))
    lines.append("this is not a log line")
    (root / "access.log").write_text("\n".join(lines) + "\n")
    return root


def test_reallogs_command_reports_alert_volume(setup, capsys):
    out_json = setup / "real.json"
    code = reallogs_main([str(setup / "access.log"), "--models", str(setup / "models"),
                          "--out", str(out_json)])
    assert code == 0
    out = capsys.readouterr().out
    for text in ("402 lines, 401 parsed", "per million requests", "fused verdict",
                 "Rules that fired",
                 "no rule fired", "recalibrated"):
        assert text in out, text
    saved = json.loads(out_json.read_text())
    assert saved["parsed"] == 401
    for name in ("rules", "fused verdict"):
        assert 1 <= saved["alerts"][name]["incidents"] <= saved["alerts"][name]["count"]
    assert "incidents_per_day_after" in saved["recalibration"]["autoencoder"]
    assert saved["alerts"]["rules"]["count"] >= 1          # the UNION SELECT line
    assert saved["rules_fired"].get("SQL_INJECTION", 0) >= 1
    text = out_json.read_text()
    assert "5.1." not in text and "UNION" not in text      # no IPs, no queries saved


def test_reallogs_stops_at_the_limit(setup, capsys):
    assert reallogs_main([str(setup / "access.log"), "--models", str(setup / "models"),
                          "--limit", "100", "--out", str(setup / "r.json")]) == 0
    assert "100 lines" in capsys.readouterr().out


def test_reallogs_refuses_missing_models(setup, capsys):
    assert reallogs_main([str(setup / "access.log"), "--models",
                          str(setup / "nope")]) == 2
    assert "error" in capsys.readouterr().err


def test_splitting_the_log_by_client_changes_nothing(setup, capsys):
    # The behaviour windows are per IP, so clients can be scored in separate
    # processes. The report has to be identical to a single pass.
    reports = []
    for workers in ("1", "3"):
        out = setup / f"w{workers}.json"
        assert reallogs_main([str(setup / "access.log"), "--models", str(setup / "models"),
                              "--workers", workers, "--out", str(out)]) == 0
        reports.append(json.loads(out.read_text()))
    assert reports[0] == reports[1]
