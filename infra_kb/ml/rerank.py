"""Reranker: a MiniLM cross-encoder reads the question and each of the top search results
together and puts them in a better order.

Keyword and meaning search each score a result without looking at the question and the
text side by side. A cross-encoder does, which is slower, so it only reorders the first
DEPTH results of the blended ranking.

The cross-encoder's scores are logits: a result it judges relevant scores above zero or a
little below it, and one it judges unrelated scores around -11. Only results that score
FLOOR or better move up. The rest keep their place from the blended ranking, so when the
reranker finds nothing relevant (a question with no shared words, say "customers cannot
stay signed in") it leaves the meaning-search order alone instead of shuffling noise.
"""

from __future__ import annotations

DEPTH = 10
FLOOR = -5.0


class CrossEncoderReranker:
    def __init__(self, model_id: str):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.model_id = model_id
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_id).eval()

    def score(self, query: str, texts: list[str]) -> list[float]:
        import torch

        if not texts:
            return []
        with torch.no_grad():
            batch = self.tokenizer([query] * len(texts), list(texts), padding=True, truncation=True,
                                   max_length=512, return_tensors="pt")
            return [float(x) for x in self.model(**batch).logits[:, 0]]
