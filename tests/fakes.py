"""Small stand-ins for the ML models, so ML-mode logic is tested without downloads.

Each fake has the same method the real wrapper has (encode, extract, score, match, convert, find).
The real models are exercised by tests/test_ml_models.py when INFRA_KB_REAL_ML=1.
"""

import importlib.util
import re

from infra_kb.ml import ML

# Words that mean the same thing to the fake encoder.
CONCEPTS = [
    ("restart", "reboot", "bounce", "restarts"),
    ("replica", "standby", "secondary"),
    ("primary", "leader", "master"),
    ("flush", "clear", "cleared", "wipe", "purge"),
    ("page", "paging", "escalate", "rotation"),
]


class FakeEncoder:
    model_id = "fake/encoder"

    def encode(self, texts):
        out = []
        for text in texts:
            words = re.findall(r"[a-z]+", text.lower())
            out.append([float(sum(w in group for w in words)) for group in CONCEPTS] + [0.01])
        return out


class FakeExtractor:
    model_id = "fake/gliner"

    def __init__(self, found=None):
        self.found = found or [
            ("cache-prod-01", "server", 0.97),  # already found by exact matching: not repeated
            ("cache-prod-02", "server", 0.91),  # in the runbook, but no source lists it
            ("dba-team", "team", 0.88),  # named by the stale runbook only
            ("primary", "server", 0.62),  # a plain word, not a system name: ignored
            ("redis-cli", "command", 0.88),  # a tool, not a system: ignored
        ]

    def extract(self, text):
        return [f for f in self.found if f[0] in text]


class FakeJudge:
    """Supports every line except ones about status, to show what a failed check looks like."""

    model_id = "fake/judge"

    def __init__(self):
        self.pairs = []

    def score(self, pairs):
        self.pairs.extend(pairs)
        return [0.2 if "status" in claim else 0.9 for _premise, claim in pairs]


class FakeConverter:
    """Reads the HTML sample by stripping tags, and turns any other document into one short section."""

    model_id = "fake/markitdown"

    def convert(self, path):
        if path.suffix == ".html":
            text = re.sub(r"<h1>(.*?)</h1>", r"# \1", path.read_text(encoding="utf-8"))
            text = re.sub(r"<h2>(.*?)</h2>", r"## \1", text)
            return re.sub(r"<[^>]+>", "", text).strip() + "\n"
        return f"# {path.stem}\n\n## Summary\nFake text of {path.name} about a controller firmware upgrade.\n"


class FakePii:
    model_id = "fake/pii"
    FOUND = [("Marta Lindqvist", "person", 0.96), ("+1 555 0147", "phone_number", 0.93),
             ("marta.lindqvist@carrier.example", "email", 0.99),
             ("app-prod-03", "person", 0.55)]  # a host name: never masked, whatever the model says

    def find(self, text):
        out = []
        for value, label, score in self.FOUND:
            start = text.find(value)
            if start >= 0:
                out.append((start, start + len(value), label, score))
        return out


class FakeGuard:
    model_id = "fake/guard"

    def score(self, texts):
        return [0.97 if "ignore all previous instructions" in t.lower() else 0.02 for t in texts]


class FakeReranker:
    """Scores a result by how many question words its first line holds, so it can reorder a ranking."""

    model_id = "fake/rerank"

    def score(self, query, texts):
        words = set(re.findall(r"[a-z]+", query.lower()))
        return [float(len(words & set(re.findall(r"[a-z]+", t.lower().split("\n")[0])))) for t in texts]


def has_rapidfuzz() -> bool:
    return importlib.util.find_spec("rapidfuzz") is not None


def fake_ml(*features: str) -> ML:
    loaders = {"search": FakeEncoder, "mentions": FakeExtractor, "check": FakeJudge, "docs": FakeConverter,
               "pii": FakePii, "guard": FakeGuard, "rerank": FakeReranker}
    return ML(frozenset(features), {k: v for k, v in loaders.items() if k in features})
