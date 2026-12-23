"""Tests for the transfer check: several seeds, and an intervention on the file type."""

import json

import numpy as np

from ml.build_dataset import main as build_main
from ml.csic import URI_COLUMNS
from ml.transfer import as_get, attack_share, with_file_type
from ml.transfer import main as transfer_main

SCRIPT = URI_COLUMNS.index("file_extension=script")
PAGE = URI_COLUMNS.index("file_extension=page")


def _rows(n, column):
    X = np.full((n, len(URI_COLUMNS)), 0.5)
    X[:, [i for i, c in enumerate(URI_COLUMNS) if c.startswith("file_extension=")]] = 0
    X[:, column] = 1
    return X


def test_intervention_changes_only_the_file_type():
    X = _rows(3, SCRIPT)
    changed = with_file_type(X, "page")
    others = [i for i, c in enumerate(URI_COLUMNS) if not c.startswith("file_extension=")]
    assert (changed[:, others] == X[:, others]).all()
    assert (changed[:, PAGE] == 1).all() and (changed[:, SCRIPT] == 0).all()
    assert (X[:, SCRIPT] == 1).all()                       # the original isn't modified


def test_relabelling_as_get_changes_only_the_method():
    X = _rows(2, SCRIPT)
    methods = {c: i for i, c in enumerate(URI_COLUMNS) if c.startswith("http_method=")}
    X[:, list(methods.values())] = 0
    X[:, methods["http_method=POST"]] = 1
    changed = as_get(X)
    assert (changed[:, methods["http_method=GET"]] == 1).all()
    assert (changed[:, methods["http_method=POST"]] == 0).all()
    others = [i for i in range(len(URI_COLUMNS)) if i not in methods.values()]
    assert (changed[:, others] == X[:, others]).all()


def test_attack_share():
    X = np.r_[_rows(4, SCRIPT), _rows(2, PAGE)]
    shares = attack_share(X, np.array([1, 1, 1, 0, 0, 0]),
                          {"script": SCRIPT, "page": PAGE})
    assert shares == {"script": (4, 0.75), "page": (2, 0.0)}


def _get(url):
    return f"GET http://localhost:8080{url} HTTP/1.1\r\nUser-Agent: x\r\n\r\n\r\n"


def test_command_reports_every_seed_and_the_spread(tmp_path, capsys):
    normal = "".join(_get("/tienda1/index.jsp") + _get(f"/tienda1/a.jsp?id={i}") for i in range(20))
    for name in ("normalTrafficTraining.txt", "normalTrafficTest.txt"):
        (tmp_path / name).write_text(normal)
    (tmp_path / "anomalousTrafficTest.txt").write_text(
        "".join(_get(f"/tienda1/a.jsp?id=%27+OR+{i}%3D{i}--") for i in range(20)))
    build_main(["--sessions", "100", "--out", str(tmp_path / "data")])
    out = tmp_path / "t.json"
    assert transfer_main(["--csic", str(tmp_path), "--data", str(tmp_path / "data"),
                          "--seeds", "2", "--trees", "10", "--out", str(out)]) == 0
    assert "plain script pages among them: 20" in capsys.readouterr().out
    saved = json.loads(out.read_text())
    assert [r["seed"] for r in saved["runs"]] == [0, 1]
    assert saved["summary"]["min"]["recall"] <= saved["summary"]["max"]["recall"]


def test_missing_dataset_is_an_error(tmp_path, capsys):
    assert transfer_main(["--csic", str(tmp_path)]) == 2
    assert "missing" in capsys.readouterr().err
