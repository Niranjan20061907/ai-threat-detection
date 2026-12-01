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
