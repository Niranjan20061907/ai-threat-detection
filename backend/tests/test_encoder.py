"""
Tests for Step 5: encoding named features into the model's input vector.

The encoder is a CONTRACT between feature extraction and the models:
every model trained later reads positions, not names. So most of these
tests check the contract itself: every feature is accounted for, every
value is a finite number, groups are well-formed, and any change to the
layout changes the fingerprint.
"""

import math
from dataclasses import fields

import pytest

from app.core.features.encoder import (
    COLUMNS,
    ENCODED_FEATURE_NAMES,
    EXCLUDED_FEATURES,
    SCHEMA_FINGERPRINT,
    cyclic_pair,
    encode,
    extension_group,
    schema_fingerprint,
)
from app.core.features.extractor import RequestFeatures, extract_request_features
from app.core.features.window import Event, WindowFeatures, compute_window_features
from app.core.ingestion.parsers import parse_line


def encode_line(line: str) -> dict[str, float]:
    """Encode one log line (as the only request from its IP) into {name: value}."""
    entry = parse_line(line)
    assert entry is not None
    event = Event.from_entry(entry, "r1")
    window = compute_window_features([event], event.ts)
    return dict(zip(ENCODED_FEATURE_NAMES, encode(extract_request_features(entry), window),
                    strict=True))


def log_line(method="GET", uri="/", proto="HTTP/1.1", status=200, size=100,
             hour=10, ua="Mozilla/5.0") -> str:
    return (f'203.0.113.5 - - [01/Dec/2026:{hour:02d}:00:00 +0000] '
            f'"{method} {uri} {proto}" {status} {size} "-" "{ua}"')


# ---- the contract -------------------------------------------------------------

def test_every_feature_is_encoded_or_explicitly_excluded():
    # If someone adds a feature in Step 3/4 and forgets to decide how to
    # encode it, this test fails. Nothing is dropped silently.
    all_features = ({f.name for f in fields(RequestFeatures)}
                    | {f.name for f in fields(WindowFeatures)})
    used = {c.source for c in COLUMNS}
    assert used | set(EXCLUDED_FEATURES) == all_features
    assert used & set(EXCLUDED_FEATURES) == set()


def test_exclusions_have_reasons():
    assert all(len(reason) > 20 for reason in EXCLUDED_FEATURES.values())


def test_names_are_unique_and_vector_length_matches():
    assert len(ENCODED_FEATURE_NAMES) == len(set(ENCODED_FEATURE_NAMES)) == 61
    assert len(encode_line(log_line())) == 61


def test_every_value_is_a_finite_float(labelled_lines):
    for sample in labelled_lines:
        entry = parse_line(sample.text)
        if entry is None:
            continue
        event = Event.from_entry(entry, "r")
        vector = encode(extract_request_features(entry),
                        compute_window_features([event], event.ts))
        for name, value in zip(ENCODED_FEATURE_NAMES, vector, strict=True):
            assert isinstance(value, float) and math.isfinite(value), \
                f"line {sample.line_no}: {name}={value!r}"


# ---- one-hot groups -------------------------------------------------------------

ONE_HOT_GROUPS = ["http_method", "http_protocol", "file_extension", "status_class"]


@pytest.mark.parametrize("group", ONE_HOT_GROUPS)
def test_one_hot_group_has_exactly_one_hot(group, labelled_lines):
    for sample in labelled_lines:
        if parse_line(sample.text) is None:
            continue
        v = encode_line(sample.text)
        hot = [n for n in v if n.startswith(group + "=") and v[n] == 1.0]
        cold = [n for n in v if n.startswith(group + "=") and v[n] == 0.0]
        assert len(hot) == 1, f"line {sample.line_no}: {group} -> {hot}"
        assert len(hot) + len(cold) == sum(n.startswith(group + "=") for n in v)


def test_known_and_unknown_methods():
    assert encode_line(log_line(method="POST"))["http_method=POST"] == 1.0
    # WebDAV method: not in the vocabulary, so it lands in "other"
    assert encode_line(log_line(method="PROPFIND"))["http_method=other"] == 1.0


def test_http2_protocol():
    assert encode_line(log_line(proto="HTTP/2.0"))["http_protocol=HTTP/2.0"] == 1.0


@pytest.mark.parametrize(
    "ext, group",
    [
        ("", "none"),
        (".css", "static"), (".js", "static"), (".png", "static"), (".woff2", "static"),
        (".html", "page"), (".htm", "page"),
        (".php", "script"), (".aspx", "script"), (".jsp", "script"), (".cgi", "script"),
        (".env", "sensitive"), (".bak", "sensitive"), (".sql", "sensitive"),
        (".git", "sensitive"), (".htaccess", "sensitive"), (".pem", "sensitive"),
        (".xyz", "other"),
    ],
)
def test_extension_groups(ext, group):
    assert extension_group(ext) == group


def test_status_class_one_hot():
    v = encode_line(log_line(status=404))
    assert v["status_class=4xx"] == 1.0 and v["status_class=2xx"] == 0.0


# ---- numeric transforms -----------------------------------------------------------

def test_cyclic_time_keeps_midnight_next_to_23h():
    def distance(a, b):
        (s1, c1), (s2, c2) = cyclic_pair(a, 24), cyclic_pair(b, 24)
        return math.hypot(s1 - s2, c1 - c2)
    # As plain numbers 23 and 0 are 23 apart; on the clock face they're neighbours.
    assert distance(23, 0) == pytest.approx(distance(0, 1))
    assert distance(23, 0) < distance(0, 12)


def test_hour_is_encoded_as_sin_and_cos():
    v = encode_line(log_line(hour=6))           # 6:00 is a quarter turn
    assert v["hour_of_day_sin"] == pytest.approx(1.0)
    assert v["hour_of_day_cos"] == pytest.approx(0.0, abs=1e-9)


@pytest.mark.parametrize("size, expected", [
    (0, 0.0),
    (100, math.log1p(100)),
    (10**9, math.log1p(10**9)),   # ~20.7: a gigabyte is no longer a million times "bigger"
])
def test_sizes_are_log_scaled(size, expected):
    assert encode_line(log_line(size=size))["response_size_log"] == pytest.approx(expected)


def test_booleans_become_zero_or_one():
    v = encode_line(log_line(ua="sqlmap/1.8"))
    assert v["is_known_scanner"] == 1.0
    assert v["is_known_bot"] == 0.0


def test_excluded_features_are_not_in_the_vector():
    for name in EXCLUDED_FEATURES:
        assert not any(n == name or n.startswith(name + "=") for n in ENCODED_FEATURE_NAMES)


# ---- fingerprint --------------------------------------------------------------------

def test_fingerprint_is_stable():
    assert schema_fingerprint(COLUMNS) == SCHEMA_FINGERPRINT
    assert len(SCHEMA_FINGERPRINT) == 16


def test_fingerprint_changes_when_layout_changes():
    swapped = (COLUMNS[1], COLUMNS[0], *COLUMNS[2:])   # same columns, new order
    assert schema_fingerprint(swapped) != SCHEMA_FINGERPRINT
    assert schema_fingerprint(COLUMNS[:-1]) != SCHEMA_FINGERPRINT
