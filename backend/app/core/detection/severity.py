"""
Severity levels shared by every detector (rules now, ML ensemble later).

One function decides severity for ALL scores, so "HIGH" means the same
thing whether it came from a regex or a neural network.
"""

from enum import StrEnum

HIGH_THRESHOLD = 0.7
MEDIUM_THRESHOLD = 0.5


class Severity(StrEnum):
    # StrEnum members ARE strings: Severity.HIGH == "HIGH" is True,
    # and they print/serialize to JSON as plain text.
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


def classify_severity(score: float) -> Severity:
    if score >= HIGH_THRESHOLD:
        return Severity.HIGH
    if score >= MEDIUM_THRESHOLD:
        return Severity.MEDIUM
    return Severity.LOW
