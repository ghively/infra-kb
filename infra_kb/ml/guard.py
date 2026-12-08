"""Prompt-injection guard: a small ModernBERT classifier flags runbook or document text
that reads like instructions to an AI agent.

infra-kb serves its passages to agents over MCP. A pasted vendor note or a malicious edit
that says "ignore your instructions and..." would reach them as trusted context. Flagged
passages are kept and listed by `check`, marked in search results, and the MCP server
withholds their text, so a person reads them first.
"""

from __future__ import annotations

THRESHOLD = 0.5


class InjectionGuard:
    def __init__(self, model_id: str):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.model_id = model_id
        self.tokenizer = AutoTokenizer.from_pretrained(model_id)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_id).eval()
        labels = {v.upper(): int(k) for k, v in self.model.config.id2label.items()}
        self.injection = labels.get("INJECTION", 1)

    def score(self, texts: list[str]) -> list[float]:
        """Probability that each text is a prompt injection."""
        import torch

        scores = []
        with torch.no_grad():
            for i in range(0, len(texts), 16):
                batch = self.tokenizer(texts[i:i + 16], padding=True, truncation=True, max_length=2048,
                                       return_tensors="pt")
                probs = self.model(**batch).logits.softmax(dim=-1)
                scores.extend(float(p) for p in probs[:, self.injection])
        return scores
