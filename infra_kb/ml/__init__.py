"""Optional ML mode.

The core of infra-kb uses only the Python standard library. ML mode adds small, CPU-only
models and libraries on top, each one optional and each one switched off unless you ask
for it with --ml:

  names     RapidFuzz              ties misspelled host names in one source to known hosts
  search    blink-8M               finds runbook sections by meaning, blended with keyword search
  rerank    MiniLM cross-encoder   reorders the top search results by reading question and text together
  mentions  GLiNER2.5 small        reads runbook text and finds systems that no source lists
  docs      MarkItDown             reads PDF, Word, PowerPoint and web pages as runbooks
  pii       GLiNER2 privacy        masks people's names, phone numbers, emails and addresses
  guard     Prompt Injection Guard flags text that reads like instructions to an AI agent
  check     HHEM-2.1-Open          scores whether each answer line is supported by its cited lines

None of them can add a fact on its own say: matches and mentions are recorded with the
method and score that produced them, masks and flags are listed by `check`, and the
answer check only reports. (The secret scan in infra_kb.secrets needs nothing, so it is
always on.)
"""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass, field
from typing import Callable


@dataclass(frozen=True)
class Feature:
    key: str
    title: str
    tool: str
    packages: tuple[str, ...]
    model: str | None
    licence: str
    link: str


FEATURES = {
    "names": Feature("names", "Name matching", "RapidFuzz", ("rapidfuzz",), None, "MIT",
                     "https://github.com/rapidfuzz/RapidFuzz"),
    "search": Feature("search", "Meaning search", "blink-8M via Model2Vec", ("model2vec",), "minishlab/blink-8M",
                      "MIT", "https://huggingface.co/minishlab/blink-8M"),
    "rerank": Feature("rerank", "Reranking", "MiniLM-L6 cross-encoder", ("transformers", "torch"),
                      "cross-encoder/ms-marco-MiniLM-L6-v2", "Apache-2.0",
                      "https://huggingface.co/cross-encoder/ms-marco-MiniLM-L6-v2"),
    "mentions": Feature("mentions", "Runbook reading", "GLiNER2.5 small", ("gliner2", "torch", "transformers"),
                        "fastino/gliner2.5-small-v1", "Apache-2.0", "https://huggingface.co/fastino/gliner2.5-small-v1"),
    "docs": Feature("docs", "Document import", "MarkItDown", ("markitdown",), None, "MIT",
                    "https://github.com/microsoft/markitdown"),
    "pii": Feature("pii", "Personal-data scrub", "GLiNER2 privacy filter", ("gliner2", "torch", "transformers"),
                   "fastino/gliner2-privacy-filter-PII-multi", "Apache-2.0",
                   "https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi"),
    "guard": Feature("guard", "Injection guard", "Prompt Injection Guard (small)", ("transformers", "torch"),
                     "Horizon-Labs/prompt-injection-guard-small", "Apache-2.0",
                     "https://huggingface.co/Horizon-Labs/prompt-injection-guard-small"),
    "check": Feature("check", "Answer check", "HHEM-2.1-Open", ("transformers", "torch"),
                     "vectara/hallucination_evaluation_model", "Apache-2.0",
                     "https://huggingface.co/vectara/hallucination_evaluation_model"),
}

INSTALL_HINT = 'pip install -e ".[ml]"  (see README, "ML mode")'


def missing_packages(key: str) -> list[str]:
    return [p for p in FEATURES[key].packages if importlib.util.find_spec(p) is None]


class MLUnavailable(Exception):
    pass


@dataclass
class ML:
    """Which ML features are on, and lazy access to their models.

    loaders maps a feature key to a zero-argument function that returns the model
    object. Tests pass small fakes here so the logic can be checked without downloads.
    """

    features: frozenset[str]
    loaders: dict[str, Callable[[], object]] = field(default_factory=dict)
    _loaded: dict[str, object] = field(default_factory=dict, repr=False)

    def has(self, key: str) -> bool:
        return key in self.features

    def model(self, key: str):
        if key not in self._loaded:
            loader = self.loaders.get(key) or _DEFAULT_LOADERS[key]
            self._loaded[key] = loader()
        return self._loaded[key]

    @property
    def label(self) -> str:
        return ",".join(sorted(self.features))

    @classmethod
    def from_request(cls, request: str) -> tuple["ML", list[str]]:
        """Turn --ml / --ml names,search into an ML object. Returns it and any warnings.

        Features whose packages are missing are skipped with a warning; asking for ML
        mode with nothing installed is an error.
        """
        wanted = list(FEATURES) if request in ("", "all") else [k.strip() for k in request.split(",") if k.strip()]
        unknown = [k for k in wanted if k not in FEATURES]
        if unknown:
            raise MLUnavailable(f"unknown ML feature {', '.join(unknown)}; choose from {', '.join(FEATURES)}")
        on, warnings = [], []
        for key in wanted:
            gone = missing_packages(key)
            if gone:
                warnings.append(f"ML {key}: skipped, {', '.join(gone)} not installed")
            else:
                on.append(key)
        if not on:
            raise MLUnavailable(f"no ML feature can run here. Install them with: {INSTALL_HINT}")
        return cls(frozenset(on)), warnings


def _names():
    from infra_kb.ml.names import SpellingMatcher
    return SpellingMatcher()


def _search():
    from infra_kb.ml.embed import Model2VecEncoder
    return Model2VecEncoder(FEATURES["search"].model)


def _mentions():
    from infra_kb.ml.mentions import GlinerExtractor
    return GlinerExtractor(FEATURES["mentions"].model)


def _check():
    from infra_kb.ml.grounding import HHEMJudge
    return HHEMJudge(FEATURES["check"].model)


def _rerank():
    from infra_kb.ml.rerank import CrossEncoderReranker
    return CrossEncoderReranker(FEATURES["rerank"].model)


def _docs():
    from infra_kb.ml.docs import DocConverter
    return DocConverter()


def _pii():
    from infra_kb.ml.pii import PiiFinder
    return PiiFinder(FEATURES["pii"].model)


def _guard():
    from infra_kb.ml.guard import InjectionGuard
    return InjectionGuard(FEATURES["guard"].model)


_DEFAULT_LOADERS = {"names": _names, "search": _search, "rerank": _rerank, "mentions": _mentions, "docs": _docs,
                    "pii": _pii, "guard": _guard, "check": _check}
