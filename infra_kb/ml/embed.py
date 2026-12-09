"""Meaning search: blink-8M static embeddings (via Model2Vec), blended with keyword search.

The vectors are stored in the same SQLite file as everything else. Search ranks every
row by keyword (FTS5 bm25) and by meaning (cosine similarity), then blends the two
rankings with reciprocal rank fusion, a common way to combine a keyword ranking with a
vector ranking.
Pure Python math, so it needs nothing beyond the model itself.
"""

from __future__ import annotations

import math
from array import array

RRF_K = 60  # standard reciprocal rank fusion constant
DEPTH = 20  # how many results from each ranking take part in the blend


class Model2VecEncoder:
    def __init__(self, model_id: str):
        from model2vec import StaticModel

        self.model_id = model_id
        self.model = StaticModel.from_pretrained(model_id)

    def encode(self, texts: list[str]) -> list[list[float]]:
        return self.model.encode(list(texts)).tolist()


def pack(vector: list[float]) -> bytes:
    return array("f", vector).tobytes()


def unpack(blob: bytes) -> list[float]:
    values = array("f")
    values.frombytes(blob)
    return values.tolist()


def cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    norm = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return dot / norm if norm else 0.0


def rrf(rankings: list[list], k: int = RRF_K) -> list[tuple[object, float]]:
    """Blend several ranked lists of keys into one, best first."""
    scores: dict[object, float] = {}
    for ranking in rankings:
        for rank, key in enumerate(ranking[:DEPTH], start=1):
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)
    return sorted(scores.items(), key=lambda item: -item[1])
