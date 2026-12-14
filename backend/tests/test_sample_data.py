"""
Sanity checks on the hand-written test data.

Later steps trust these labels as ground truth, so the labels themselves
need a test: a wrong label would make a correct detector look broken.
"""

import csv
from collections import Counter

from tests.conftest import DATA_DIR


def test_every_line_has_exactly_one_label(sample_log_path):
    n_lines = len(sample_log_path.read_text(encoding="utf-8").splitlines())
    with open(DATA_DIR / "labels.csv", newline="", encoding="utf-8") as f:
        label_lines = [int(row["line"]) for row in csv.DictReader(f)]

    assert label_lines == list(range(1, n_lines + 1))


def test_labels_use_known_values(labelled_lines):
    assert {sample.label for sample in labelled_lines} <= {"normal", "attack", "malformed"}


def test_dataset_has_a_useful_mix(labelled_lines):
    counts = Counter(sample.label for sample in labelled_lines)
    assert counts["normal"] >= 10
    assert counts["attack"] >= 10
    assert counts["malformed"] >= 1


def test_well_formed_lines_have_three_quoted_fields(labelled_lines):
    # The combined format has exactly 3 quoted fields (request, referer, UA),
    # so splitting on '"' gives 7 parts. Catches typos in the hand-written log.
    for sample in labelled_lines:
        if sample.label != "malformed":
            assert len(sample.text.split('"')) == 7, f"line {sample.line_no}: {sample.text}"
