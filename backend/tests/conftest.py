"""
Shared pytest fixtures.

pytest automatically loads conftest.py, and any test can ask for a fixture
just by naming it as a function argument.
"""

import csv
from dataclasses import dataclass
from pathlib import Path

import pytest

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "sample-logs"


@dataclass(frozen=True)
class LabelledLine:
    line_no: int
    text: str
    label: str  # "normal" | "attack" | "malformed"
    category: str  # e.g. "sqli", "scanner", "browse"


@pytest.fixture(scope="session")
def sample_log_path() -> Path:
    return DATA_DIR / "sample-access.log"


@pytest.fixture(scope="session")
def labelled_lines(sample_log_path: Path) -> list[LabelledLine]:
    """Every sample log line paired with its ground-truth label."""
    lines = sample_log_path.read_text(encoding="utf-8").splitlines()
    with open(DATA_DIR / "labels.csv", newline="", encoding="utf-8") as f:
        labels = {int(row["line"]): row for row in csv.DictReader(f)}

    return [
        LabelledLine(
            line_no=i,
            text=text,
            label=labels[i]["label"],
            category=labels[i]["category"],
        )
        for i, text in enumerate(lines, start=1)
    ]
