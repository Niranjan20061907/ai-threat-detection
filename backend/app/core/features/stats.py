"""
Small statistics helpers shared by the feature extractors.
"""

import math
from collections import Counter
from collections.abc import Iterable


def shannon_entropy(symbols: Iterable[str]) -> float:
    """
    Shannon entropy in bits:  H = -sum(p * log2(p))  over each distinct symbol.

    It measures how unpredictable a sequence is:
        "aaaa"  -> 0.0   (one symbol, no surprise)
        "abcd"  -> 2.0   (4 equally likely symbols = 2 bits each)
    Readable paths like /products/shoes reuse a few letters (low entropy);
    encoded payloads like %3Cscript%3E use many different characters (higher).

    Works on any sequence: a string (characters) or a list (e.g. HTTP methods).
    Note: the maximum possible value is log2(len), so very short strings
    always score low. That's why we also keep length as its own feature.
    """
    counts = Counter(symbols)
    total = sum(counts.values())
    if total == 0:
        return 0.0
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    # One symbol gives -(1 * log2(1)) = -0.0 ("negative zero" in IEEE floats).
    # It equals 0.0 in comparisons but prints as "-0.0", so normalise it.
    return entropy if entropy > 0 else 0.0
