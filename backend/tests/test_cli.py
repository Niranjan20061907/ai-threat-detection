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
    assert out.count("\n  ") == 29 + 17 + 61  # request + window features + encoded vector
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


# ---- behind a proxy (Step 9) ---------------------------------------------------

def _proxied_failed_logins(tmp_path):
    # Two users behind one load balancer (10.0.0.5), each mistypes twice.
    lines = [
        f'10.0.0.5 - - [01/Dec/2026:10:00:0{i} +0000] "POST /login HTTP/1.1" 401 0 '
        f'"-" "Mozilla/5.0" "{client}"'
        for i, client in enumerate(["203.0.113.1", "198.51.100.2"] * 2)
    ]
    log = tmp_path / "proxied.log"
    log.write_text("\n".join(lines) + "\n")
    return log


def test_without_trusted_proxy_users_behind_it_merge_into_one(tmp_path, capsys):
    main(["scan", str(_proxied_failed_logins(tmp_path))])
    assert "BRUTE_FORCE" in capsys.readouterr().out     # 4 failures "from" 10.0.0.5


def test_trusted_proxy_separates_the_users(tmp_path, capsys):
    main(["scan", str(_proxied_failed_logins(tmp_path)), "--all",
          "--trusted-proxy", "10.0.0.0/8"])
    out = capsys.readouterr().out
    assert "BRUTE_FORCE" not in out                     # 2 failures each: typos
    assert "203.0.113.1" in out and "198.51.100.2" in out


def test_bad_trusted_proxy_is_an_error(tmp_path, capsys):
    code = main(["scan", str(_proxied_failed_logins(tmp_path)), "--trusted-proxy", "nope"])
    assert code == 2 and "trusted-proxy" in capsys.readouterr().err


def test_scan_with_a_site_profile(tmp_path, capsys):
    from app.core.detection.site_profile import SiteProfile
    log = tmp_path / "a.log"
    log.write_text("".join(
        f'198.51.100.9 - - [01/Dec/2026:10:00:{i // 10:02d} +0000] "GET /image/{i} HTTP/1.1" '
        '200 1 "-" "Mozilla/5.0"\n' for i in range(150)))
    SiteProfile(("/image",), 100, 500).save(tmp_path / "p.json")
    assert main(["scan", str(log)]) == 0
    assert "RATE_ANOMALY" in capsys.readouterr().out
    assert main(["scan", str(log), "--site-profile", str(tmp_path / "p.json")]) == 0
    assert "RATE_ANOMALY" not in capsys.readouterr().out


def test_scan_refuses_a_broken_site_profile(tmp_path, sample_log_path, capsys):
    (tmp_path / "p.json").write_text("{}")
    assert main(["scan", str(sample_log_path), "--site-profile", str(tmp_path / "p.json")]) == 2
    assert "error" in capsys.readouterr().err
