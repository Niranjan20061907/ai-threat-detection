"""Tests for the `python -m app scan` command."""

from app.__main__ import main


def test_scan_sample_log(sample_log_path, capsys):
    exit_code = main(["scan", str(sample_log_path)])
    out = capsys.readouterr().out

    assert exit_code == 0
    assert "34 lines | 32 parsed | 2 malformed" in out
    assert "LOG4SHELL" in out
    assert "/products/42" not in out  # normal lines are hidden by default


def test_scan_all_shows_normal_lines(sample_log_path, capsys):
    main(["scan", str(sample_log_path), "--all"])
    assert "/products/42" in capsys.readouterr().out


def test_missing_file_returns_error_code(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope.log")]) == 2
    assert "not a file" in capsys.readouterr().err


def test_features_command_prints_every_feature(sample_log_path, capsys):
    assert main(["features", str(sample_log_path), "--line", "15"]) == 0
    out = capsys.readouterr().out
    assert "decode_depth" in out and "has_double_encoding" in out
    assert out.count("\n  ") == 29 + 13 + 61  # request + window features + encoded vector
    assert "fingerprint" in out
    assert "auth_failure_count_5m" in out


def test_features_command_replays_history(sample_log_path, capsys):
    main(["features", str(sample_log_path), "--line", "31"])  # brute-force success
    out = capsys.readouterr().out
    row = next(text for text in out.splitlines() if text.split()[:1] == ["auth_failure_count_5m"])
    assert row.split()[1] == "4"


def test_scan_catches_brute_force(sample_log_path, capsys):
    main(["scan", str(sample_log_path)])
    out = capsys.readouterr().out
    assert "LOGIN_AFTER_FAILURES" in out


def test_features_command_rejects_bad_lines(sample_log_path, capsys):
    assert main(["features", str(sample_log_path), "--line", "34"]) == 1   # junk line
    assert main(["features", str(sample_log_path), "--line", "999"]) == 2  # out of range


def test_features_command_falls_back_to_rules_when_models_are_missing(sample_log_path, tmp_path,
                                                                      capsys):
    assert main(["features", str(sample_log_path), "--line", "15",
                 "--models", str(tmp_path / "none")]) == 0
    assert "rules only" in capsys.readouterr().out
