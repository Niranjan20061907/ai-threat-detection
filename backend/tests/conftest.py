"""
Shared pytest fixtures.

pytest automatically loads conftest.py, and any test can ask for a fixture
just by naming it as a function argument.
"""

import csv
import os
import uuid
from dataclasses import dataclass
from pathlib import Path

import psycopg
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


@pytest.fixture(scope="session")
def postgres_url(tmp_path_factory):
    """
    A real Postgres: the one in TEST_DATABASE_URL (CI), or a private one
    started from a Python package and stopped after the tests.
    """
    if url := os.environ.get("TEST_DATABASE_URL"):
        yield url
        return
    import pixeltable_pgserver
    server = pixeltable_pgserver.get_server(tmp_path_factory.mktemp("pg"), cleanup_mode="delete")
    yield server.get_uri()
    server.cleanup()


@pytest.fixture
def database_url(postgres_url):
    """An empty database of its own for each test."""
    name = f"test_{uuid.uuid4().hex[:12]}"
    with psycopg.connect(postgres_url, autocommit=True) as conn:
        conn.execute(f"CREATE DATABASE {name}")
    yield psycopg.conninfo.make_conninfo(postgres_url, dbname=name)
    with psycopg.connect(postgres_url, autocommit=True) as conn:
        conn.execute(f"DROP DATABASE {name} WITH (FORCE)")
