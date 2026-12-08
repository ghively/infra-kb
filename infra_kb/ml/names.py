"""Spelling-tolerant name matching with RapidFuzz.

Infrastructure names are letters plus numbers: db-prod-02, cache-prod-01. A typo in
the letters ("cahce") is usually harmless, but a different number is a different
machine. So the number parts must match exactly, and only the letter parts are
compared by spelling. "db-prod-04" never matches "db-prod-03", however close it looks.
"""

from __future__ import annotations

import re

THRESHOLD = 85.0  # minimum RapidFuzz ratio (0-100) for the letter parts
MARGIN = 3.0  # the best candidate must beat the runner-up by this much, or nothing matches


def parts(name: str) -> tuple[str, tuple[int, ...]]:
    low = name.lower()
    return "".join(re.findall(r"[a-z]+", low)), tuple(int(n) for n in re.findall(r"\d+", low))


class SpellingMatcher:
    def __init__(self, threshold: float = THRESHOLD, margin: float = MARGIN):
        from rapidfuzz import fuzz  # imported here so the core never needs it

        self.ratio, self.threshold, self.margin = fuzz.ratio, threshold, margin

    def match(self, raw: str, candidates) -> tuple[str, float] | None:
        """Return (candidate, score) for the single clear match, or None."""
        letters, numbers = parts(raw)
        scored = sorted(
            ((self.ratio(letters, parts(c)[0]), c) for c in candidates if parts(c)[1] == numbers),
            key=lambda s: (-s[0], s[1]),
        )
        if not scored or scored[0][0] < self.threshold:
            return None
        if len(scored) > 1 and scored[0][0] - scored[1][0] < self.margin:
            return None  # two candidates are about as close: do not guess
        return scored[0][1], round(scored[0][0], 1)
