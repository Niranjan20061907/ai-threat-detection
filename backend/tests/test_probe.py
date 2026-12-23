"""Tests for the stealth probe: does an ordinary test set hide a shortcut?"""

import json

import numpy as np

from ml.build_dataset import main as build_main
from ml.data import Split
from ml.probe import main as probe_main
from ml.probe import stealth_sessions


def _split(sessions, stealth):
    n = len(sessions)
    return Split(np.zeros((n, 1)), np.zeros(n, int), np.array(["x"] * n), np.array(sessions),
                 np.zeros(n, bool), np.array(stealth, bool))


def test_every_row_of_a_stealth_session_is_marked():
    # the attacker's innocent page views go with the payload, or the model
    # would still see half of the session
    split = _split([1, 1, 1, 2, 2], [0, 1, 0, 0, 0])
    assert stealth_sessions(split).tolist() == [True, True, True, False, False]


def test_no_stealth_sessions_marks_nothing():
    assert not stealth_sessions(_split([1, 2], [0, 0])).any()


def test_command_reports_every_arm_and_seed(tmp_path, capsys):
    build_main(["--sessions", "200", "--out", str(tmp_path / "data")])
    out = tmp_path / "probe.json"
    assert probe_main(["--data", str(tmp_path / "data"), "--seeds", "2", "--trees", "10",
                       "--out", str(out)]) == 0
    saved = json.loads(out.read_text())
    assert set(saved["runs"]) == {"no stealth in training", "stealth in training",
                                  "stealth + rule columns"}
    for runs in saved["runs"].values():
        assert [r["seed"] for r in runs] == [0, 1]
        for r in runs:
            assert 0 <= r["ordinary_f1"] <= 1 and 0 <= r["stealth_recall"] <= 1
    assert "median" in capsys.readouterr().out
