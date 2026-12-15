"""
Tests for Step 6: synthetic traffic and the training dataset.

Three properties matter more than anything else here:
  1. Train and test use DIFFERENT attack payloads, so a good test score
     means the model generalises instead of memorising strings.
  2. The dataset is built by replaying log lines through the SAME parser,
     feature extractor, window aggregator and encoder as production, so
     training features can't silently differ from live ones.
  3. The per-IP window features are real (non-zero, varied), because
     sessions have realistic timing. A model can't learn "fast scanner"
     or "brute force" from columns that are always zero.
"""

import json
from collections import Counter
from urllib.parse import quote

import numpy as np
import pytest

from app.core.detection.rules import RuleEngine
from app.core.features.encoder import ENCODED_FEATURE_NAMES, SCHEMA_FINGERPRINT
from app.core.features.patterns import decode_uri
from app.core.ingestion.parsers import parse_line
from ml.build_dataset import build_dataset, main
from ml.payloads import INJECTION_FAMILIES, PAYLOADS, pool
from ml.traffic import ATTACK_CATEGORIES, NORMAL_CATEGORIES, generate, write_log

SMALL = 150  # sessions: enough for every category to appear, still fast


@pytest.fixture(scope="module")
def train_records():
    return generate("train", sessions=SMALL, seed=1)


@pytest.fixture(scope="module")
def test_records():
    return generate("test", sessions=SMALL, seed=2)


# ---- payload pools --------------------------------------------------------------

def test_every_family_has_disjoint_train_and_test_payloads():
    for family, split in PAYLOADS.items():
        assert split["train"] and split["test"], family
        assert not set(split["train"]) & set(split["test"]), family


def test_pool_rejects_unknown_split():
    with pytest.raises(ValueError):
        pool("sqli", "validation")


def test_test_split_never_contains_a_train_payload(test_records):
    # The point of the split: the test set measures generalisation.
    decoded = [decode_uri(r.line) for r in test_records if r.label == "attack"]
    for family in INJECTION_FAMILIES:
        for payload in pool(family, "train"):
            assert not any(payload in d for d in decoded), (family, payload)


# ---- generated traffic -------------------------------------------------------------

def test_generation_is_deterministic():
    assert generate("train", sessions=40, seed=7) == generate("train", sessions=40, seed=7)
    assert generate("train", sessions=40, seed=7) != generate("train", sessions=40, seed=8)


def test_every_generated_line_parses(train_records):
    # If the generator wrote lines our parser rejects, the dataset would
    # quietly lose rows. Zero tolerance.
    assert all(parse_line(r.line) is not None for r in train_records)


def test_records_are_in_time_order(train_records):
    # The window features assume time moves forward, like a real log.
    times = [r.ts for r in train_records]
    assert times == sorted(times)


def test_every_category_appears_with_the_right_label(train_records):
    seen = Counter((r.label, r.category) for r in train_records)
    for category in NORMAL_CATEGORIES:
        assert seen[("normal", category)] > 0, category
    for category in ATTACK_CATEGORIES:
        assert seen[("attack", category)] > 0, category


def test_attacks_are_a_minority(train_records):
    share = sum(r.label == "attack" for r in train_records) / len(train_records)
    assert 0.05 < share < 0.5


def test_ips_are_shared_between_normal_and_attack_traffic(train_records):
    # Some attackers sit on internal addresses and some normal users share
    # an office IP, so "is_internal_ip" can't be a shortcut to the label.
    internal = [r for r in train_records if parse_line(r.line).ip.startswith("10.")]
    assert {r.label for r in internal} == {"normal", "attack"}


def test_write_log_produces_matching_label_file(tmp_path, train_records):
    log, labels = tmp_path / "t.log", tmp_path / "t.csv"
    write_log(train_records, log, labels)
    assert len(log.read_text().splitlines()) == len(train_records)
    rows = labels.read_text().splitlines()
    assert rows[0] == "line,label,category,session,note"
    assert len(rows) == len(train_records) + 1


# ---- the dataset ---------------------------------------------------------------------

@pytest.fixture(scope="module")
def dataset(tmp_path_factory, train_records):
    folder = tmp_path_factory.mktemp("ds")
    write_log(train_records, folder / "train.log", folder / "train.csv")
    return build_dataset(folder / "train.log", folder / "train.csv")


def test_dataset_shape_and_types(dataset, train_records):
    assert dataset.X.shape == (len(train_records), len(ENCODED_FEATURE_NAMES))
    assert dataset.X.dtype == np.float32
    assert np.isfinite(dataset.X).all()
    assert dataset.y.tolist() == [int(r.label == "attack") for r in train_records]
    assert len(dataset.categories) == len(train_records)
    assert dataset.sessions.tolist() == [r.session for r in train_records]


def test_rule_scores_are_saved_next_to_the_verdicts(dataset, tmp_path):
    # Step 10's fusion learns from the rule engine's score, not just yes/no.
    assert dataset.rule_scores.shape == dataset.y.shape
    assert ((dataset.rule_scores >= 0) & (dataset.rule_scores <= 1)).all()
    assert ((dataset.rule_scores > 0) == dataset.rule_flagged).all()
    from ml.build_dataset import save
    from ml.data import load_split
    save(dataset, tmp_path / "d", schema_fingerprint=SCHEMA_FINGERPRINT,
         feature_names=list(ENCODED_FEATURE_NAMES))
    assert np.array_equal(load_split(tmp_path / "d").rule_scores, dataset.rule_scores)


def column(dataset, name):
    return dataset.X[:, ENCODED_FEATURE_NAMES.index(name)]


def test_window_features_are_real(dataset):
    # In a dataset built from isolated requests these would all be one value.
    for name in ["req_count_1m_log", "error_rate_5m", "inter_request_mean_ms_log",
                 "unique_paths_5m_log"]:
        assert column(dataset, name).std() > 0.1, name


@pytest.mark.parametrize("name", [
    "attack_pattern_count",   # payloads in the URL
    "decode_depth",           # encoding layers
    "error_rate_5m",          # scanners and brute force mostly get errors
    "req_count_1m_log",       # automated tools are fast
])
def test_attacks_differ_from_normal_where_expected(dataset, name):
    values = column(dataset, name)
    attack, normal = values[dataset.y == 1].mean(), values[dataset.y == 0].mean()
    assert attack > normal, f"{name}: attack {attack:.3f} vs normal {normal:.3f}"


def test_scanner_sessions_are_fast_and_full_of_errors(dataset):
    scanners = np.array([c == "scanner" for c in dataset.categories])
    browsing = np.array([c == "browse" for c in dataset.categories])
    assert column(dataset, "req_count_1m_log")[scanners].mean() > \
        column(dataset, "req_count_1m_log")[browsing].mean() + 1.0
    assert column(dataset, "not_found_count_5m_log")[scanners].mean() > 1.0


# ---- the command ------------------------------------------------------------------------

def test_command_writes_both_splits_with_metadata(tmp_path, capsys):
    assert main(["--sessions", "60", "--out", str(tmp_path)]) == 0
    for split in ("train", "test"):
        X = np.load(tmp_path / split / "X.npy")
        y = np.load(tmp_path / split / "y.npy")
        assert X.shape[0] == y.shape[0] > 0
        assert X.shape[1] == len(ENCODED_FEATURE_NAMES)
        meta = json.loads((tmp_path / split / "meta.json").read_text())
        assert meta["schema_fingerprint"] == SCHEMA_FINGERPRINT
        assert meta["feature_names"] == list(ENCODED_FEATURE_NAMES)
        assert (tmp_path / split / "access.log").is_file()
        for name in ("categories", "sessions", "rule_flagged", "notes"):
            assert len(np.load(tmp_path / split / f"{name}.npy")) == len(y)
    out = capsys.readouterr().out
    assert "train" in out and "test" in out and "rules catch" in out


def test_recon_is_never_sent_by_an_attack_tool(train_records):
    tools = set(pool("tool_user_agents", "train"))
    for r in train_records:
        if r.category == "recon":
            assert parse_line(r.line).user_agent not in tools


def test_test_split_includes_attacks_the_rules_miss():
    # Without these, the test set could only confirm what the rules already
    # do; Step 7 needs them to measure what ML adds.
    engine = RuleEngine()

    def caught(payload):
        line = (f'1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] "GET /x?q={quote(payload, safe="")} '
                f'HTTP/1.1" 200 1 "-" "Mozilla/5.0"')
        return bool(engine.score(parse_line(line)).matches)

    missed = [p for f in INJECTION_FAMILIES for p in pool(f, "test") if not caught(p)]
    assert len(missed) >= 5, missed


def test_stealth_attackers_browse_normally_between_payloads(train_records):
    # Their page views are labelled normal; only the payload requests are attacks.
    stealth = {r.session for r in train_records if r.note.endswith("(stealth)")}
    assert stealth
    rows = [r for r in train_records if r.session in stealth]
    assert {r.label for r in rows} == {"normal", "attack"}
    assert all(r.label == "attack" for r in rows if r.note.endswith("(stealth)"))
    assert all(parse_line(r.line).status_code < 400 for r in rows if r.label == "normal")


# ---- attack types added in Step 9 ----------------------------------------------

NEW_FAMILIES = ("open_redirect", "crlf", "file_inclusion")


def _caught_at_target(family: str, payload: str) -> bool:
    from ml.traffic import TARGETS
    engine = RuleEngine()
    for path, param in TARGETS[family]:
        line = (f'1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] '
                f'"GET {path}?{param}={quote(payload, safe="")} HTTP/1.1" 200 1 "-" "Mozilla/5.0"')
        if not engine.score(parse_line(line)).matches:
            return False
    return True


@pytest.mark.parametrize("family", NEW_FAMILIES)
def test_new_family_is_simulated(family, train_records):
    assert family in ATTACK_CATEGORIES and family in INJECTION_FAMILIES
    assert any(r.category == family and r.label == "attack" for r in train_records)


@pytest.mark.parametrize("family", NEW_FAMILIES)
def test_new_family_has_known_payloads_and_evasions(family):
    # Training payloads are the textbook forms the rules know; the test pool
    # must also hold forms they don't, or it only re-measures the rules.
    assert all(_caught_at_target(family, p) for p in pool(family, "train"))
    assert not all(_caught_at_target(family, p) for p in pool(family, "test"))


def test_internal_redirects_are_normal_and_unflagged(train_records):
    # Hard negative for open redirect: a login link that returns to our own page.
    engine = RuleEngine()
    internal = [r for r in train_records if r.category == "browse" and "/login?next=" in r.line]
    assert internal and all(r.label == "normal" for r in internal)
    assert all("next=%2F" in r.line and "next=%2F%2F" not in r.line for r in internal)
    # Only the open-redirect rule is judged here. DOUBLE_ENCODING (LOW) does
    # fire on some: a return URL that contains %27 is nested as %2527.
    assert not any("OPEN_REDIRECT" in {m.rule for m in engine.score(parse_line(r.line)).matches}
                   for r in internal)
