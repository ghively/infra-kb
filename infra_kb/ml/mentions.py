"""Runbook reading: GLiNER2.5 small finds the systems and teams a runbook talks about.

Exact matching can only find names that some source already lists. The model also
finds names nobody lists, such as a standby host that was never added to the CMDB,
which is exactly what a reviewer wants to know about.
"""

from __future__ import annotations

# Each label carries a short description: in CI, plain labels ("host") missed the standby
# host and called "redis-cli FLUSHDB" a service. With descriptions the small model found
# both cache hosts (0.94 and 0.75) and put the command under "command".
LABELS = {
    "server": "a server or virtual machine hostname such as web-01",
    "team": "a team or on-call group",
    "service": "an application or service name",
    "database": "a database name",
    "command": "a shell command or command-line tool",
}
# "command" is there to soak up tool names; they are never reported as unknown systems.
IGNORED_LABELS = {"command"}
THRESHOLD = 0.5


class GlinerExtractor:
    def __init__(self, model_id: str):
        from gliner2 import AutoExtractor

        self.model_id = model_id
        self.model = AutoExtractor.from_pretrained(model_id)

    def extract(self, text: str) -> list[tuple[str, str, float]]:
        """Return (span text, label, confidence) for each entity found."""
        result = self.model.extract_entities(text, LABELS, threshold=THRESHOLD, include_confidence=True)
        return parse(result)


def parse(result) -> list[tuple[str, str, float]]:
    """Accept GLiNER2 output with or without confidences."""
    found = []
    for label, items in (result.get("entities") or {}).items():
        for item in items or []:
            if isinstance(item, dict):
                found.append((str(item.get("text", "")), label, float(item.get("confidence", 1.0))))
            else:
                found.append((str(item), label, 1.0))
    return [f for f in found if f[0].strip()]
