"""Answer check: HHEM-2.1-Open scores each answer line against the lines it cites.

HHEM is a hallucination detector. Given a premise (here, the cited source lines)
and a hypothesis (here, one line of the answer), it returns a score from 0 to 1 for
how well the premise supports it. infra-kb builds its answers from cited facts, so
the check should pass; it is there to catch a collector or sentence template that
says something its source does not. It only reports, it never changes an answer.
"""

from __future__ import annotations

import re

THRESHOLD = 0.5
# The model repo's own code runs on load (trust_remote_code), so it is pinned to the
# commit that was read and tested in CI (Dec 2026). Change it only after reading the new code.
REVISION = "de9a5e6ba9ba49531a022dba17e35ffeb2a6fad8"
# The kind in brackets ("(host)") comes from another source, so it is left out of the claim.
_KIND = re.compile(r" \((host|service|database|cache|team|runbook|unknown)\)")


class HHEMJudge:
    def __init__(self, model_id: str, revision: str | None = REVISION):
        from transformers import AutoModelForSequenceClassification

        # HHEM ships its own small model class (modeling_hhem_v2.py in the model repo),
        # which is why trust_remote_code is needed, and why REVISION pins it.
        self.model_id = model_id
        self.model = AutoModelForSequenceClassification.from_pretrained(
            model_id, trust_remote_code=True, revision=revision)

    def score(self, pairs: list[tuple[str, str]]) -> list[float]:
        return [float(s) for s in self.model.predict(pairs)]


def claim(text: str) -> str:
    return _KIND.sub("", text)


def check_answer(ans, judge) -> None:
    """Fill in line.check for every line that makes a claim and has evidence."""
    todo = [line for line in ans.lines if line.evidence and line.claim]
    if not todo:
        return
    scores = judge.score([("\n".join(line.evidence), claim(line.text)) for line in todo])
    for line, score in zip(todo, scores):
        line.check = round(score, 2)
