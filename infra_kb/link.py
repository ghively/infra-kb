"""Tie names written in one source to the systems other sources define.

Three jobs run after every source is collected:

1. Hosts that several inventories define under different spellings (DB-PROD-02 in the CMDB,
   db-prod-02 in DNS, db-prod-02.corp.internal in monitoring) become one host. When it is
   not clear that they are the same machine they stay apart, and that is reported.
2. Rows about names nobody defined (a backup report that writes
   "DB-PROD-02.kestrel.internal") are matched to known hosts. Without ML only exact
   and short-name matches are made; with ML name matching, RapidFuzz also fixes
   spelling slips. Anything still unmatched is reported, never guessed.
3. Runbook text is scanned for the systems it mentions, so a runbook that still
   tells you to log in to a retired host can be flagged. Without ML this finds known
   names exactly; with ML runbook reading, GLiNER2 also finds names no source lists.

Every match is recorded with its method and score (Fact.how and the name_links table).
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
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


def _short(name: str) -> str:
    """The part of a host name before the first dot, in lower case. An IP address has none."""
    low = name.strip().lower()
    try:
        ipaddress.ip_address(low)
        return low
    except ValueError:
        return low.split(".", 1)[0]


def match_name(raw: str, candidates: list[str], ml=None) -> tuple[str | None, str, float | None]:
    """Return (entity, method, score). method is exact, short name, spelling or none."""
    low = raw.strip().lower()
    by_lower = {c.lower(): c for c in candidates}
    if low in by_lower:
        return by_lower[low], "exact", None
    if _short(low) in by_lower:
        return by_lower[_short(low)], "short name", None
    longer = [c for c in candidates if _short(c) == low]
    if len(longer) == 1:  # only the full name is known, and it can only be this one
        return longer[0], "short name", None
    if ml is not None and ml.has("names"):
        found = ml.model("names").match(raw, candidates)
        if found:
            return found[0], "spelling", found[1]
    return None, "none", None


def _describe(source_id: str, raw: str, method: str, score: float | None) -> str:
    detail = f", score {score:g}" if score is not None else ""
    return f'{source_id} writes "{raw}"; matched by {method}{detail}'


def merge_hosts(collected: Collected) -> None:
    """Give each host one name, however the sources that define it spell it.

    Spellings that differ only in case are one host. A short name and one full name are one
    host too, unless one source lists both, which means it tells them apart. Two full names
    with the same first part (web-1.a.corp, web-1.b.corp) are never merged."""
    groups: dict[str, list[str]] = defaultdict(list)
    for entity in collected.entities.values():
        if entity.kind == "host":
            groups[_short(entity.name)].append(entity.name)
    first: dict[str, dict[str, Fact]] = defaultdict(dict)  # {host: {source id: its first fact}}
    for fact in collected.facts:
        if fact.subject in collected.entities:
            first[fact.subject].setdefault(fact.source_id, fact)

    renamed: dict[str, str] = {}
    for names in groups.values():
        by_case: dict[str, list[str]] = defaultdict(list)
        for name in names:
            by_case[name.lower()].append(name)
        listed = {low: {source for n in spelled for source in first[n]} for low, spelled in by_case.items()}
        everyone = set().union(*listed.values())
        told_apart = [low for low in listed if any(listed[low] & listed[other] for other in listed if other != low)]
        if len(by_case) == 1 or (not told_apart and sum("." in low for low in by_case) == 1):
            merged = [names]
        else:
            merged = list(by_case.values())
        kept = [min(group, key=lambda n: (len(n), n != n.lower())) for group in merged]
        for name, group in zip(kept, merged):
            renamed.update({other: name for other in group if other != name})
        if len(merged) > 1 and any(sources != everyone for sources in listed.values()):
            # Some source knows only one of them, so it could mean either.
            fact = next(iter(first[kept[0]].values()), None)
            if fact:
                collected.links.append(NameLink(kept[0], None, "ambiguous", None, fact.source_id, fact.path, fact.line,
                                                "subject", ", ".join(kept[1:])))

    hosts = [n for n in _known(collected, ("host",)) if n not in renamed]
    owners = {f.value for f in collected.facts if f.predicate == "owned_by"}  # teams, not hosts
    for entity in collected.entities.values():  # names only used in links, such as runs_on = ["DB-PROD-02"]
        if entity.kind == "unknown" and entity.name not in owners:
            match, _method, _score = match_name(entity.name, hosts)
            if match:
                renamed[entity.name] = match
    if not renamed:
        return

    facts, noted = [], set()
    for fact in collected.facts:
        how = []
        for part in ("subject", "value") if fact.is_edge else ("subject",):
            raw = getattr(fact, part)
            if raw not in renamed:
                continue
            method = "exact" if raw.lower() == renamed[raw].lower() else "short name"
            fact = replace(fact, **{part: renamed[raw]})
            how.append(_describe(fact.source_id, raw, method, None))
            if (raw, fact.source_id) not in noted:
                noted.add((raw, fact.source_id))
                collected.links.append(NameLink(raw, renamed[raw], method, None, fact.source_id, fact.path, fact.line,
                                                "subject"))
        facts.append(replace(fact, how="; ".join(how)) if how else fact)
    collected.facts = facts
    for raw, name in renamed.items():
        old, new = collected.entities.pop(raw), collected.entities[name]
        aliases = tuple(dict.fromkeys((*new.aliases, raw, *old.aliases)))
        collected.entities[name] = replace(new, aliases=aliases)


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
            lines = collected.texts[rel][2].split("\n")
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
