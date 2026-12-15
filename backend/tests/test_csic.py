"""
Tests for the CSIC 2010 evaluation (Step 11).

CSIC 2010 is a public, labelled set of HTTP requests to a test shop. It has no
IPs, sessions, status codes or times, so only features computed from the
request line can be used, and an access log never shows a POST body, so the
body is scored separately as an upper bound.
"""

import numpy as np
import pytest

from app.core.features.encoder import ENCODED_FEATURE_NAMES, RULE_DERIVED_FEATURES
from ml.build_dataset import main as build_main
from ml.csic import (
    LAYOUT_COLUMNS,
    URI_COLUMNS,
    CsicRequest,
    attack_groups,
    features,
    parse_csic,
    precision_at,
    to_entry,
)
from ml.csic import main as csic_main

CRLF = "\r\n"


def _request(first: str, body: str = "") -> str:
    headers = [first, "User-Agent: Mozilla/5.0 (compatible; Konqueror/3.5; Linux)",
               "Host: localhost:8080", "Cookie: JSESSIONID=ABC", "Connection: close"]
    if body:
        headers += ["Content-Type: application/x-www-form-urlencoded",
                    f"Content-Length: {len(body)}"]
    return CRLF.join(headers) + CRLF + CRLF + body + CRLF + (CRLF if body else "")


SAMPLE = (
    _request("GET http://localhost:8080/tienda1/publico/anadir.jsp?id=2&cantidad=%27+OR+1%3D1 "
             "HTTP/1.1")
    + _request("POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1",
               "id=2&cantidad=%27+OR+1%3D1")
    + _request("GET http://localhost:8080/tienda1/index.jsp HTTP/1.1")
    + _request("PUT http://localhost:8080/tienda1/publico/caracteristicas.jsp HTTP/1.1",
               "id=3")
)


def test_parse_splits_requests_and_keeps_bodies():
    requests = parse_csic(SAMPLE)
    assert [r.method for r in requests] == ["GET", "POST", "GET", "PUT"]
    assert requests[0].url.endswith("cantidad=%27+OR+1%3D1")
    assert requests[1].body == "id=2&cantidad=%27+OR+1%3D1"
    assert requests[2].body == ""
    assert requests[3].body == "id=3"
    assert requests[0].user_agent.startswith("Mozilla/5.0")


def test_access_log_view_never_sees_the_body():
    post = parse_csic(SAMPLE)[1]
    entry = to_entry(post, include_body=False)
    assert entry.path == "/tienda1/publico/anadir.jsp"
    assert entry.query_string == ""


def test_body_view_appends_the_body_to_the_query():
    get, post = parse_csic(SAMPLE)[:2]
    assert to_entry(post, include_body=True).query_string == "id=2&cantidad=%27+OR+1%3D1"
    assert to_entry(get, include_body=True).query_string == "id=2&cantidad=%27+OR+1%3D1"


def test_uri_columns_use_only_the_request_line():
    assert set(URI_COLUMNS) <= set(ENCODED_FEATURE_NAMES)
    banned = ("status", "response", "hour", "day", "ua_", "bot", "scanner", "referer",
              "internal_ip", "_5m", "_1m", "_10m", "_ms")
    assert not [c for c in URI_COLUMNS if any(b in c for b in banned)]
    assert not set(URI_COLUMNS) & set(RULE_DERIVED_FEATURES)
    assert {"query_length_log", "path_entropy", "decode_depth"} <= set(URI_COLUMNS)


def test_layout_columns_describe_the_site_not_the_payload():
    assert set(LAYOUT_COLUMNS) < set(URI_COLUMNS)
    assert "path_special_char_ratio" not in LAYOUT_COLUMNS      # traversal is payload
    assert not [c for c in LAYOUT_COLUMNS if c.startswith(("query_", "http_method"))]
    assert "file_extension=page" in LAYOUT_COLUMNS


def test_features_have_one_row_per_request():
    X = features([to_entry(r, include_body=True) for r in parse_csic(SAMPLE)])
    assert X.shape == (4, len(URI_COLUMNS)) and np.isfinite(X).all()


def test_get_and_post_versions_of_one_attack_share_a_group():
    get, post, index, _ = parse_csic(SAMPLE)
    groups = attack_groups([get, post, index])
    assert groups[0] == groups[1] != groups[2]


@pytest.mark.parametrize("recall, false_alarms, rate, expected", [
    (1.0, 0.0, 0.01, 1.0),
    (0.5, 0.01, 0.5, 0.5 / 0.51),
    (0.9, 0.001, 0.001, 0.0009 / (0.0009 + 0.000999)),
])
def test_precision_at_a_realistic_attack_rate(recall, false_alarms, rate, expected):
    assert precision_at(recall, false_alarms, rate) == pytest.approx(expected)


def test_csic_request_is_a_plain_record():
    r = CsicRequest("GET", "http://localhost:8080/", "", "")
    assert r.method == "GET"


@pytest.fixture(scope="module")
def tiny_csic(tmp_path_factory):
    root = tmp_path_factory.mktemp("csic")
    rng = np.random.default_rng(0)
    normal = lambda i: _request(  # noqa: E731
        f"GET http://localhost:8080/tienda1/publico/pagar.jsp?modo={i}&precio={rng.integers(9, 99)}"
        " HTTP/1.1")
    attack = lambda i: (  # noqa: E731
        _request(f"GET http://localhost:8080/tienda1/publico/anadir.jsp?id={i}"
                 f"&cantidad=%27+UNION+SELECT+{i}+FROM+usuarios-- HTTP/1.1")
        + _request("POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1",
                   f"id={i}&cantidad=%3Cscript%3Ealert({i})%3C%2Fscript%3E"))
    (root / "normalTrafficTraining.txt").write_text("".join(normal(i) for i in range(400)))
    (root / "normalTrafficTest.txt").write_text("".join(normal(i) for i in range(400, 600)))
    (root / "anomalousTrafficTest.txt").write_text("".join(attack(i) for i in range(80)))
    build_main(["--sessions", "120", "--out", str(root / "data")])
    return root


def test_csic_command_reports_every_method_and_view(tiny_csic, capsys):
    code = csic_main(["--csic", str(tiny_csic), "--data", str(tiny_csic / "data"),
                      "--epochs", "3", "--trees", "20",
                      "--out", str(tiny_csic / "csic.json")])
    assert code == 0
    out = capsys.readouterr().out
    for name in ("rules", "simulator-trained forest", "payload columns only", "autoencoder",
                 "isolation forest",
                 "CSIC-trained forest", "access-log view", "with POST bodies",
                 "attack rate"):
        assert name in out, name
    assert (tiny_csic / "csic.json").is_file()
