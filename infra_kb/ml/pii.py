"""Personal-data scrub: a GLiNER2 privacy model finds names, phone numbers, emails and
street addresses in runbook and document text, and they are masked before the store keeps it.

Runbooks collect escalation contacts over the years. Those are useful to the person who
wrote them and a liability once they are searchable by everyone and served to AI agents.
The secret scan (infra_kb.secrets) catches keys by their format; people's details have
no fixed format, which is what the model is for.
"""

from __future__ import annotations

import re

LABELS = {
    "person": "a person's full name",
    "phone_number": "a telephone number",
    "email": "an email address",
    "address": "a street or postal address",
}
# At 0.5 the model also marked "a Kestrel Freight employee" (a company, 0.62) as a person in
# the sample data; real names and numbers there score 1.00.
THRESHOLD = 0.7
_SYSTEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


class PiiFinder:
    def __init__(self, model_id: str):
        from gliner2 import GLiNER2

        self.model_id = model_id
        self.model = GLiNER2.from_pretrained(model_id)

    def find(self, text: str) -> list[tuple[int, int, str, float]]:
        """Return (start, end, label, confidence) for each piece of personal data in text."""
        result = self.model.extract_entities(text, LABELS, threshold=THRESHOLD,
                                             include_confidence=True, include_spans=True)
        return spans(result, text)


def spans(result, text: str) -> list[tuple[int, int, str, float]]:
    """Read GLiNER2 output into character spans. Items without offsets are found by their text."""
    found = []
    for label, items in (result.get("entities") or {}).items():
        for item in items or []:
            if not isinstance(item, dict):
                item = {"text": str(item)}
            value = str(item.get("text", "")).strip()
            if not value:
                continue
            start, end = item.get("start"), item.get("end")
            if not isinstance(start, int) or not isinstance(end, int) or text[start:end].strip() != value:
                start = text.find(value)
                if start < 0:
                    continue
                end = start + len(value)
            found.append((start, end, label, float(item.get("confidence", 1.0))))
    return found


def scrub(text: str, finder) -> tuple[str, list[tuple[str, int, float]]]:
    """Mask personal data. Returns the new text and (label, line, score) for each mask."""
    keep = []
    for start, end, label, score in sorted(finder.find(text)):
        value = text[start:end]
        # A host or service name is never personal data, whatever the model thinks.
        if label in ("person", "address") and _SYSTEM.match(value) and any(c.isdigit() or c == "-" for c in value):
            continue
        if keep and start < keep[-1][1]:  # overlapping spans: keep the first
            continue
        keep.append((start, end, label, score))
    out, found, last = [], [], 0
    for start, end, label, score in keep:
        out.append(text[last:start])
        out.append(f"[personal data removed: {label}]")
        found.append((label, text.count("\n", 0, start) + 1, round(score, 2)))
        last = end
    out.append(text[last:])
    return "".join(out), found
