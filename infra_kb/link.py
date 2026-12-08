"""Tie names written in one source to the systems other sources define.

Two jobs run after every source is collected:

1. Rows about names nobody defined (a backup report that writes
   "DB-PROD-02.kestrel.internal") are matched to known hosts. Without ML only exact
   and short-name matches are made; with ML name matching, RapidFuzz also fixes
   spelling slips. Anything still unmatched is reported, never guessed.
2. Runbook text is scanned for the systems it mentions, so a runbook that still
   tells you to log in to a retired host can be flagged. Without ML this finds known
   names exactly; with ML runbook reading, GLiNER2 also finds names no source lists.

Every match is recorded with its method and score (Fact.how and the name_links table).
"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from infra_kb.collectors import _front_matter, source_files
from infra_kb.model import Collected, Entity, Fact, NameLink, Source
from infra_kb.ml.mentions import IGNORED_LABELS

MENTION_SKIP_KINDS = ("runbook", "unknown")
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


def _known(collected: Collected, kinds: tuple[str, ...] | None = None) -> list[str]:
    return [e.name for e in collected.entities.values()
            if e.kind not in MENTION_SKIP_KINDS and (kinds is None or e.kind in kinds)]


def match_name(raw: str, candidates: list[str], ml=None) -> tuple[str | None, str, float | None]:
    """Return (entity, method, score). method is exact, short name, spelling or none."""
    low = raw.strip().lower()
    by_lower = {c.lower(): c for c in candidates}
    if low in by_lower:
        return by_lower[low], "exact", None
    short = low.split(".", 1)[0]
    if short in by_lower:
        return by_lower[short], "short name", None
    if ml is not None and ml.has("names"):
        found = ml.model("names").match(raw, candidates)
        if found:
            return found[0], "spelling", found[1]
    return None, "none", None


def _describe(source_id: str, raw: str, method: str, score: float | None) -> str:
    detail = f", score {score:g}" if score is not None else ""
    return f'{source_id} writes "{raw}"; matched by {method}{detail}'


def resolve_subjects(collected: Collected, ml=None) -> None:
    """Match the subject of every fact whose subject no source defined."""
    hosts = _known(collected, ("host",))
    decided: dict[str, tuple[str | None, str, float | None]] = {}
    facts = []
    for fact in collected.facts:
        if fact.subject in collected.entities:
            facts.append(fact)
            continue
        raw = fact.subject
        if raw not in decided:
            decided[raw] = match_name(raw, hosts, ml)
        entity, method, score = decided[raw]
        collected.links.append(NameLink(raw, entity, method, score, fact.source_id, fact.path, fact.line, "subject"))
        if entity is None:
            facts.append(fact)
        else:
            how = "" if method == "exact" and raw == entity else _describe(fact.source_id, raw, method, score)
            facts.append(replace(fact, subject=entity, how=how))
    for raw, (entity, _method, _score) in decided.items():
        if entity is None:
            collected.entities[raw] = Entity(raw, "unknown")
    collected.facts = facts


def _word(name: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", re.IGNORECASE)


def _system_like(name: str) -> bool:
    # A bare number ("410", an HTTP status) is not a system name.
    return (bool(_IDENTIFIER.match(name)) and any(ch.isalpha() for ch in name)
            and ("-" in name or any(ch.isdigit() for ch in name)))


def find_mentions(collected: Collected, data_dir: Path, sources: list[Source], ml=None) -> None:
    """Record a `mentions` fact for each system a runbook names, at the line it names it."""
    known = _known(collected)
    # Only names that look like system names are scanned for. A team called "payments"
    # would otherwise match every sentence that uses the word.
    patterns = {name: _word(name) for name in known if _system_like(name)}
    use_model = ml is not None and ml.has("mentions")
    for source in sources:
        if source.collector != "runbooks_md":
            continue
        for file in source_files(data_dir, source):
            rel = file.relative_to(data_dir).as_posix()
            if rel not in collected.texts:  # a document that was skipped
                continue
            doc = file.stem
            lines = collected.texts[rel][2].splitlines()
            _meta, body_start = _front_matter(lines)
            reviewed = next((f.observed_at for f in collected.facts if f.subject == doc and f.predicate == "last_reviewed"),
                            source.collected_at)
            seen: set[str] = set()

            def add(value: str, line: int, how: str = "") -> None:
                seen.add(value.lower())
                collected.facts.append(Fact(doc, "mentions", value, source.id, rel, line, reviewed, how))

            for i in range(body_start, len(lines)):
                for name, pattern in patterns.items():
                    if name.lower() not in seen and pattern.search(lines[i]):
                        add(name, i + 1)
                        collected.links.append(NameLink(name, name, "exact", None, source.id, rel, i + 1, "mention"))
            if not use_model:
                continue
            body = "\n".join(lines[body_start:])
            candidates: list[tuple[str, str, float]] = []
            for text, label, score in ml.model("mentions").extract(body):
                if label in IGNORED_LABELS:
                    continue
                # A span can carry extra words ("the standby cache-prod-02"): keep the system-like ones.
                for span in (word.strip(" .,:;`'\"()") for word in text.split()):
                    if span and span.lower() not in seen and _system_like(span):
                        candidates.append((span, label, score))
            for span, label, score in candidates:
                if span.lower() in seen:
                    continue
                line = next((i + 1 for i in range(body_start, len(lines)) if _word(span).search(lines[i])), None)
                if line is None:
                    continue
                entity, method, match_score = match_name(span, known, ml)
                found_by = f"found by {ml.model('mentions').model_id.split('/')[-1]} as a {label} ({score:.2f})"
                if entity is not None:
                    if entity.lower() not in seen:
                        how = found_by
                        if method != "exact":
                            how += f'; written "{span}", ' + _describe(source.id, span, method, match_score).split("; ", 1)[1]
                        add(entity, line, how)
                        collected.links.append(NameLink(span, entity, "model", round(score, 2), source.id, rel, line, "mention", label))
                else:
                    add(span, line, found_by)
                    collected.links.append(NameLink(span, None, "model", round(score, 2), source.id, rel, line, "mention", label))
                    if span not in collected.entities:
                        collected.entities[span] = Entity(span, "unknown")
